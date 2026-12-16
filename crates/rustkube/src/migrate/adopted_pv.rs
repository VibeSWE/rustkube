//! RC16FA-11 (r11): the import-time record of every adopted
//! `rancher.io/local-path` PersistentVolume, and the rollback export built
//! from it.
//!
//! Import keeps an adopted local-path PV in its K3s source form (the kubelet
//! adopts it in memory), and writes next to it, in the same import
//! transaction, one record under [`ADOPTED_PV_PREFIX`]: the exact stored
//! value plus the PV's name, uid, claimRef uid and pinned node. The record
//! lives in RustKube's server-private key space: no API resource owns it (it
//! is never served or listed), import skips it from foreign sources and
//! carries it from RustKube ones, and export never writes it to K3s.
//!
//! Rollback derives every exported local PV from API state alone. An adopted
//! PV goes back to K3s as the ORIGINAL object its record holds, only while
//! the live PV still is that object ([`check_live`]: everything but status,
//! the ownership-handoff annotation and server bookkeeping must be equal);
//! anything else refuses the export. The exported form is a `Retain`
//! `hostPath` of type `Directory` ([`export_original`]), so K3s's kubelet
//! refuses to mount it when the directory is missing on its node instead of
//! creating an empty one.
//!
//! A store imported before this record existed has none, so its adopted PVs
//! refuse the export with a hint naming the cause. That is deliberate: no
//! production store predates it (the first cutover imports fresh with this
//! build), and a PV without its recorded original has no trustworthy rollback
//! form.

use std::collections::BTreeMap;

use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::PersistentVolume;
use rk_csi_local::local_path::OWNERSHIP_HANDOFF_ANNOTATION;
use serde_json::{Map, Value};

use super::export_convert::{
    ConvertedLocalPv, LOCAL_PATH_PROVISIONER, PROVISIONED_BY_ANNOTATION, check_local_path_identity,
    single_hostname_node, storage_opts,
};
use super::plan::decode_typed;

/// Key prefix of the adoption records (`<prefix><pv name>`): RustKube
/// server-private state, never served, listed or exported to K3s.
pub const ADOPTED_PV_PREFIX: &str = "/registry/rustkube.internal/adopted-pvs/";

/// Format tag of a record value.
pub const RECORD_FORMAT: &str = "rustkube.io/adopted-local-path-pv/v1";

/// `true` for a PV import adopts in place and records: a
/// `rancher.io/local-path` PV (its provisioner annotation or the
/// `local-path` class, exactly the adoption predicate) whose source is
/// `hostPath` or `local`. CSI PVs (RustKube's own class is also named
/// `local-path`) never are.
#[must_use]
pub fn is_adopted_local_path(pv: &PersistentVolume) -> bool {
    let src = &pv.spec.persistent_volume_source;
    let provisioned_by = pv
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(PROVISIONED_BY_ANNOTATION))
        .map(String::as_str);
    src.csi.is_none()
        && (src.host_path.is_some() || src.local.is_some())
        && (provisioned_by == Some(LOCAL_PATH_PROVISIONER)
            || pv.spec.storage_class_name == "local-path")
}

/// The import-time record of one adopted PV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdoptedPvRecord {
    /// PV `metadata.name`.
    pub name: String,
    /// PV `metadata.uid`.
    pub uid: String,
    /// `spec.claimRef.uid` (empty when unbound).
    pub claim_uid: String,
    /// The node its affinity pins it to (empty when it pins none).
    pub node: String,
    /// The PV's stored value at import, byte for byte.
    pub value: Vec<u8>,
}

impl AdoptedPvRecord {
    /// The record of `pv`, stored as `value` by the import.
    #[must_use]
    pub fn new(pv: &PersistentVolume, value: &[u8]) -> Self {
        Self {
            name: pv.metadata.name.clone(),
            uid: pv.metadata.uid.clone(),
            claim_uid: claim_uid(pv).to_owned(),
            node: single_hostname_node(pv).unwrap_or_default(),
            value: value.to_vec(),
        }
    }

    /// The record's storage key.
    #[must_use]
    pub fn key(&self) -> Vec<u8> {
        format!("{ADOPTED_PV_PREFIX}{}", self.name).into_bytes()
    }

    /// The record's stored value (JSON).
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let mut o = Map::new();
        o.insert("format".to_owned(), Value::from(RECORD_FORMAT));
        o.insert("name".to_owned(), Value::from(self.name.as_str()));
        o.insert("uid".to_owned(), Value::from(self.uid.as_str()));
        o.insert("claim_uid".to_owned(), Value::from(self.claim_uid.as_str()));
        o.insert("node".to_owned(), Value::from(self.node.as_str()));
        o.insert(
            "value_hex".to_owned(),
            Value::from(rk_raft_store_snapshot::hex(&self.value)),
        );
        Value::Object(o).to_string().into_bytes()
    }

    /// Parses the record stored under `key`.
    ///
    /// # Errors
    /// Why the record is unusable (never guessed around).
    pub fn parse(key: &[u8], raw: &[u8]) -> Result<Self, String> {
        let name = key
            .strip_prefix(ADOPTED_PV_PREFIX.as_bytes())
            .and_then(|n| core::str::from_utf8(n).ok())
            .filter(|n| !n.is_empty() && !n.contains('/'))
            .ok_or_else(|| "malformed adoption record key".to_owned())?;
        let v: Value =
            serde_json::from_slice(raw).map_err(|e| format!("adoption record of `{name}`: {e}"))?;
        let field = |f: &str| {
            v.get(f)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("adoption record of `{name}` has no string `{f}`"))
        };
        if field("format")? != RECORD_FORMAT {
            return Err(format!(
                "adoption record of `{name}` has format {:?}, not {RECORD_FORMAT:?}",
                field("format")?
            ));
        }
        if field("name")? != name {
            return Err(format!(
                "adoption record under `{name}` names PV `{}`",
                field("name")?
            ));
        }
        let rec = Self {
            name: name.to_owned(),
            uid: field("uid")?.to_owned(),
            claim_uid: field("claim_uid")?.to_owned(),
            node: field("node")?.to_owned(),
            value: unhex(field("value_hex")?)
                .ok_or_else(|| format!("adoption record of `{name}` has a malformed value_hex"))?,
        };
        let (pv, _) = decode_typed::<PersistentVolume>(&rec.value)
            .map_err(|e| format!("adoption record of `{name}`: recorded PV: {e}"))?;
        if Self::new(&pv, &rec.value) != rec {
            return Err(format!(
                "adoption record of `{name}`: its name, uid, claim uid or node disagree with the \
                 recorded PV"
            ));
        }
        Ok(rec)
    }
}

fn claim_uid(pv: &PersistentVolume) -> &str {
    pv.spec.claim_ref.as_ref().map_or("", |c| c.uid.as_str())
}

/// Checks that the live adopted PV `live` still is the object `rec` recorded
/// at import: same name, uid, claimRef uid and node pin, and every other
/// field equal except `status`, the [`OWNERSHIP_HANDOFF_ANNOTATION`] and the
/// server's bookkeeping (`resourceVersion`, `managedFields`).
///
/// # Errors
/// The first difference, naming the PV and the field.
pub(crate) fn check_live(rec: &AdoptedPvRecord, live: &PersistentVolume) -> Result<(), String> {
    let name = &rec.name;
    let pinned = single_hostname_node(live).unwrap_or_default();
    for (field, now, then) in [
        ("metadata.name", live.metadata.name.as_str(), name.as_str()),
        ("metadata.uid", live.metadata.uid.as_str(), rec.uid.as_str()),
        ("spec.claimRef.uid", claim_uid(live), rec.claim_uid.as_str()),
        ("node pin", pinned.as_str(), rec.node.as_str()),
    ] {
        if now != then {
            return Err(changed(name, field, &Value::from(then), &Value::from(now)));
        }
    }
    let (original, _) = decode_typed::<PersistentVolume>(&rec.value)
        .map_err(|e| format!("adoption record of PV `{name}`: {e}"))?;
    let (then, now) = (comparable(&original)?, comparable(live)?);
    match first_difference(&then, &now, String::new()) {
        None => Ok(()),
        Some((path, a, b)) => Err(changed(name, &path, &a, &b)),
    }
}

fn changed(name: &str, field: &str, then: &Value, now: &Value) -> String {
    format!(
        "adopted PV `{name}`: {field} is {now}, but the import recorded {then}: the live PV is no \
         longer the K3s object adopted at import (recreated or changed), so it has no \
         trustworthy rollback form"
    )
}

/// `pv` as JSON with the fields [`check_live`] ignores removed.
fn comparable(pv: &PersistentVolume) -> Result<Value, String> {
    let mut pv = pv.clone();
    pv.status = rk_api_core::PersistentVolumeStatus::default();
    pv.metadata.resource_version.clear();
    pv.metadata.managed_fields.clear();
    if let Some(a) = pv.metadata.annotations.as_mut() {
        a.remove(OWNERSHIP_HANDOFF_ANNOTATION);
        if a.is_empty() {
            pv.metadata.annotations = None;
        }
    }
    pv.stamp_type_meta();
    let mut buf = Vec::new();
    rk_wire::encode_json(&pv, &mut buf).map_err(|e| format!("PV JSON encode: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("PV JSON parse: {e}"))
}

/// The first JSON path where `a` and `b` differ, with both values.
fn first_difference(a: &Value, b: &Value, path: String) -> Option<(String, Value, Value)> {
    let join = |k: &str| {
        if path.is_empty() {
            k.to_owned()
        } else {
            format!("{path}.{k}")
        }
    };
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            keys.into_iter().find_map(|k| {
                let (va, vb) = (
                    x.get(k).unwrap_or(&Value::Null),
                    y.get(k).unwrap_or(&Value::Null),
                );
                first_difference(va, vb, join(k))
            })
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => x
            .iter()
            .zip(y)
            .enumerate()
            .find_map(|(i, (va, vb))| first_difference(va, vb, format!("{path}[{i}]"))),
        _ => (a != b).then(|| (path, a.clone(), b.clone())),
    }
}

/// The rollback form of an adopted PV: its recorded ORIGINAL K3s object,
/// changed only where K3s needs it to fail closed. A recorded `hostPath` of
/// type `DirectoryOrCreate` or unset becomes type `Directory`, which K3s's
/// kubelet refuses to mount when the directory is missing on its node
/// (upstream's hostPath plugin checks the path type before mounting,
/// `pkg/volume/hostpath/host_path.go:481-489`); the rewrite is reported
/// ([`ConvertedLocalPv::rewritten_from`]). A recorded `spec.local` source
/// already fails closed and goes out unchanged (ROLLBACK-PV-LOCAL-SPEC):
/// upstream's local plugin only creates the pod's target directory and
/// bind-mounts the global path, which fails when the source is missing
/// (`pkg/volume/local/local.go` `SetUpAt`, :576 and :590). Data identity at
/// mount after rollback is then K3s's responsibility; the RustKube driver's
/// inode / subvolume checks protect RustKube's own mounts. The record bytes
/// go out verbatim when nothing needs changing.
///
/// # Errors
/// Why the original cannot be rolled back (no `Retain`, no single-node pin,
/// a non-directory `hostPath`, or a directory named for another volume).
pub(crate) fn export_original(
    rec: &AdoptedPvRecord,
) -> Result<(Vec<u8>, ConvertedLocalPv), String> {
    let name = &rec.name;
    let (mut pv, _) = decode_typed::<PersistentVolume>(&rec.value)
        .map_err(|e| format!("adoption record of PV `{name}`: {e}"))?;
    if pv.spec.persistent_volume_reclaim_policy != "Retain" {
        return Err(format!(
            "adopted PV `{name}` was recorded with reclaimPolicy {:?}: K3s's \
             local-path-provisioner could delete its directory",
            pv.spec.persistent_volume_reclaim_policy
        ));
    }
    let node = single_hostname_node(&pv)
        .map_err(|why| format!("adopted PV `{name}` {why}: refusing to export it"))?;
    let src = &mut pv.spec.persistent_volume_source;
    let (path, kind, rewritten_from) = if let Some(hp) = src.host_path.as_mut() {
        let from = hp.type_.clone().unwrap_or_default();
        let rewritten_from = match from.as_str() {
            "Directory" => None,
            "" | "DirectoryOrCreate" => Some(from),
            other => {
                return Err(format!(
                    "adopted PV `{name}` has hostPath type {other:?} (only a directory volume \
                     can be rolled back)"
                ));
            }
        };
        hp.type_ = Some("Directory".to_owned());
        (hp.path.clone(), "hostPath", rewritten_from)
    } else if let Some(local) = src.local.as_ref() {
        (local.path.clone(), "local", None)
    } else {
        return Err(format!(
            "adopted PV `{name}` was recorded with neither spec.hostPath nor spec.local"
        ));
    };
    if !path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "adopted PV `{name}` has no clean absolute path ({path:?})"
        ));
    }
    check_local_path_identity(&pv, &path)?;
    let out = if rewritten_from.is_some() {
        pv.metadata.resource_version.clear();
        pv.stamp_type_meta();
        let mut out = Vec::with_capacity(rec.value.len());
        pv.encode_for_storage(&mut out)
            .map_err(|e| format!("adopted PV `{name}` encode: {e}"))?;
        PersistentVolume::decode_from_storage(&out, &storage_opts())
            .map_err(|e| format!("adopted PV `{name}` self-check decode: {e}"))?;
        out
    } else {
        rec.value.clone()
    };
    Ok((
        out,
        ConvertedLocalPv {
            name: name.clone(),
            uid: rec.uid.clone(),
            target_kind: kind.to_owned(),
            path,
            node,
            rancher: true,
            rewritten_from,
        },
    ))
}

/// The adoption records of a source keyspace by PV name (a malformed one is
/// kept as its error, so the PV it covers refuses the export).
pub(crate) fn collect<'a>(
    kvs: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> BTreeMap<String, Result<AdoptedPvRecord, String>> {
    let mut out = BTreeMap::new();
    for (key, value) in kvs {
        let Some(name) = key.strip_prefix(ADOPTED_PV_PREFIX.as_bytes()) else {
            continue;
        };
        let name = String::from_utf8_lossy(name).into_owned();
        out.insert(name, AdoptedPvRecord::parse(key, value));
    }
    out
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let digit = |c: u8| char::from(c).to_digit(16);
            match *p {
                [hi, lo] => u8::try_from(digit(hi)? * 16 + digit(lo)?).ok(),
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_refuses_garbage() {
        let b = [0u8, 1, 0xab, 0xff];
        assert_eq!(unhex(&rk_raft_store_snapshot::hex(&b)).unwrap(), b);
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
    }

    /// The records are never served or listed: no built-in resource prefix
    /// and no custom-resource prefix overlaps their key space.
    #[test]
    fn records_live_outside_every_served_prefix() {
        let overlaps =
            |p: &str| ADOPTED_PV_PREFIX.starts_with(p) || p.starts_with(ADOPTED_PV_PREFIX);
        for def in rk_apiserver::registry::ALL {
            assert!(!overlaps(def.prefix), "{}", def.prefix);
        }
        assert!(!overlaps(rk_crd::CR_STORAGE_ROOT));
    }

    #[test]
    fn first_difference_names_the_path() {
        let a = serde_json::json!({"spec": {"x": [1, {"y": "a"}]}, "z": 1});
        let b = serde_json::json!({"spec": {"x": [1, {"y": "b"}]}, "z": 1});
        let (p, va, vb) = first_difference(&a, &b, String::new()).unwrap();
        assert_eq!(p, "spec.x[1].y");
        assert_eq!((va, vb), (Value::from("a"), Value::from("b")));
        assert!(first_difference(&a, &a, String::new()).is_none());
    }
}
