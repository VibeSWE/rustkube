//! RC16FA-11 (r11): the import-time record of every adopted
//! `rancher.io/local-path` PersistentVolume.
//!
//! Import keeps an adopted local-path PV in its K3s source form (the kubelet
//! adopts it in memory), and writes next to it, in the same import
//! transaction, one record under [`ADOPTED_PV_PREFIX`]: the exact stored
//! value plus the PV's name, uid, claimRef uid and pinned node. The record
//! lives in RustKube's server-private key space: no API resource owns it (it
//! is never served or listed), import skips it from foreign sources and
//! carries it from RustKube ones, and export never writes it to K3s. It is
//! the only trustworthy source of the PV's rollback form: the live PV may
//! have been recreated or changed since.
//!
//! A store imported before this record existed has none. That is
//! deliberate: no production store predates it (the first cutover imports
//! fresh with this build).

use rk_apiserver::kind::types::PersistentVolume;
use serde_json::{Map, Value};

use super::export_convert::{
    LOCAL_PATH_PROVISIONER, PROVISIONED_BY_ANNOTATION, single_hostname_node,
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

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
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
}
