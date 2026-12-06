//! `ControllerRevision` history shared by the DaemonSet and StatefulSet
//! controllers (upstream `pkg/controller/history`).
//!
//! * A revision's `data` is the upstream strategic-merge "replace" patch
//!   `{"spec":{"template":{"$patch":"replace",...}}}` of the pod template,
//!   canonicalised to match upstream `getPatch` (`json.Marshal` of
//!   `map[string]interface{}`: keys sorted lexicographically by UTF-8 bytes
//!   at every level, Go HTML-safe string escaping, Go float formatting for
//!   StatefulSet `encoding/json` at
//!   `pkg/controller/statefulset/stateful_set_utils.go:552-571` and
//!   int64-preserving JSON for DaemonSet `apimachinery/pkg/util/json` at
//!   `pkg/controller/daemon/update.go:505-526`).
//! * Revisions are matched by data equality ([`equal_data`]: byte-equal like
//!   upstream `history.EqualRevision` / `FindEqualRevisions` at
//!   `pkg/controller/history/controller_history.go:155-172`, or both patches
//!   decode to equal `PodTemplateSpec`s like upstream
//!   `setMatchesLatestExistingRevision` at
//!   `pkg/controller/statefulset/stateful_set_control.go:238-262`), so a
//!   revision written by another encoder or under an older name never
//!   triggers a spurious rollout.
//! * Names are `<parent>-<hash>` (with 223-byte prefix truncation for
//!   StatefulSet per `ControllerRevisionName` at
//!   `pkg/controller/history/controller_history.go:95-101`). StatefulSets
//!   use upstream `HashControllerRevision` (`controller_history.go:134-146`):
//!   FNV-1 (32-bit) over the patch followed by the DECIMAL `collisionCount`
//!   probe when non-nil, rendered through `rand.SafeEncodeString`, and label
//!   the revision with `controller.kubernetes.io/hash` (`controller_history.go:49,128`).
//!   DaemonSets use the pod-template hash (`controller.ComputeHash`,
//!   [`compute_hash`]) and label the revision with `controller-revision-hash`
//!   exactly like upstream `dsc.snapshot` (`pkg/controller/daemon/update.go:528-545`).
//! * [`sync_update_revision`] reuses the newest equal revision, rolls back
//!   by bumping an older equal revision's number, or creates a new one —
//!   bumping `collisionCount` (persisted by the caller in `status`) when a
//!   DIFFERENT revision already holds the name.
//! * [`truncate_history`] deletes the oldest non-live revisions beyond
//!   `revisionHistoryLimit` with UID preconditions.

use std::sync::Arc;

use rk_api_apps::{ControllerRevision, StatefulSet};
use rk_api_core::PodTemplateSpec;
use rk_api_meta::{RawExtension, write_json_float, write_json_string};
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{ControllerError, WriteSink};
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::{Map, Value};

use crate::resource::{ApiKind, Kube};
use crate::util::{
    ControllerContext, client_err, compute_hash, controller_ref, is_already_exists,
    new_controller_ref, safe_encode_string,
};
use crate::workloads::common::{delete_with_uid, with_labels};

/// `controller-revision-hash` (DaemonSet revisions and StatefulSet/DaemonSet pods).
pub const CONTROLLER_REVISION_HASH_LABEL: &str = "controller-revision-hash";
/// `controller.kubernetes.io/hash` (StatefulSet revisions,
/// `pkg/controller/history/controller_history.go:49`).
pub const CONTROLLER_HASH_LABEL: &str = "controller.kubernetes.io/hash";
/// Upstream `ControllerRevisionName` maximum prefix length
/// (`pkg/controller/history/controller_history.go:95-101`).
const MAX_REVISION_PREFIX_LEN: usize = 223;
/// Upstream default `revisionHistoryLimit`.
pub const DEFAULT_REVISION_HISTORY_LIMIT: i32 = 10;
/// Upper bound on collision retries within ONE sync.
const MAX_COLLISION_RETRIES: i32 = 32;

/// Cached `ControllerRevision`.
pub type CrObj = Kube<ControllerRevision>;

/// Serializes `value` with Go `encoding/json.Marshal` rules over a
/// `map[string]interface{}` tree:
///
/// * object keys sorted lexicographically by UTF-8 bytes at every depth;
/// * strings HTML-escaped via [`write_json_string`] (`\u003c`, `\u003e`,
///   `\u0026`, `\u2028`, `\u2029`);
/// * numbers formatted either as Go `float64` (`preserve_ints == false`,
///   matching stdlib `encoding/json.Unmarshal` into `map[string]interface{}`
///   used by StatefulSet `getPatch`) or preserving `int64` (`preserve_ints ==
///   true`, matching `k8s.io/apimachinery/pkg/util/json.Unmarshal` used by
///   DaemonSet `getPatch`);
/// * empty arrays outside `fieldsV1` emitted as `null`, matching KCM's
///   protobuf-decoded structs where empty non-`omitempty` slices arrive as
///   `nil`.
fn write_go_json_value(value: &Value, preserve_ints: bool, in_fields_v1: bool, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => {
            if preserve_ints {
                if let Some(i) = n.as_i64() {
                    out.extend_from_slice(i.to_string().as_bytes());
                    return;
                }
                if let Some(u) = n.as_u64() {
                    out.extend_from_slice(u.to_string().as_bytes());
                    return;
                }
            }
            if let Some(f) = n.as_f64() {
                write_json_float(f, out);
            } else {
                out.extend_from_slice(n.to_string().as_bytes());
            }
        }
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            if items.is_empty() && !in_fields_v1 {
                out.extend_from_slice(b"null");
                return;
            }
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_go_json_value(item, preserve_ints, in_fields_v1, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push(b'{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_json_string(k, out);
                out.push(b':');
                write_go_json_value(v, preserve_ints, in_fields_v1 || k == "fieldsV1", out);
            }
            out.push(b'}');
        }
    }
}

fn encode_revision_patch(template: &PodTemplateSpec, preserve_ints: bool) -> Vec<u8> {
    let mut tmpl_raw = Vec::new();
    let mut tmpl_map = if rk_wire::encode_json(template, &mut tmpl_raw).is_ok() {
        match serde_json::from_slice::<Value>(&tmpl_raw) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        }
    } else {
        Map::new()
    };
    tmpl_map.insert("$patch".to_owned(), Value::String("replace".to_owned()));
    let mut spec_map = Map::new();
    spec_map.insert("template".to_owned(), Value::Object(tmpl_map));
    let mut root = Map::new();
    root.insert("spec".to_owned(), Value::Object(spec_map));
    let mut out = Vec::with_capacity(tmpl_raw.len() + 48);
    write_go_json_value(&Value::Object(root), preserve_ints, false, &mut out);
    out
}

/// Encodes `template` as the upstream StatefulSet strategic-merge "replace"
/// patch stored in a revision's `data`
/// (`pkg/controller/statefulset/stateful_set_utils.go:552-571`, `getPatch`).
#[must_use]
pub fn revision_patch(template: &PodTemplateSpec) -> Vec<u8> {
    encode_revision_patch(template, false)
}

/// Encodes `template` as the upstream DaemonSet strategic-merge "replace"
/// patch stored in a revision's `data`
/// (`pkg/controller/daemon/update.go:505-526`, `getPatch`).
#[must_use]
pub fn daemon_revision_patch(template: &PodTemplateSpec) -> Vec<u8> {
    encode_revision_patch(template, true)
}

/// Decodes the pod template stored in a revision (`None` if undecodable).
#[must_use]
pub fn template_from_revision(cr: &ControllerRevision) -> Option<PodTemplateSpec> {
    decode_patch(cr.data.raw()?)
}

/// Decodes a `{"spec":{"template":...}}` patch into its pod template.
#[must_use]
pub fn decode_patch(raw: &[u8]) -> Option<PodTemplateSpec> {
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        ..DecodeOptions::default()
    };
    let mut warnings = Vec::new();
    rk_wire::decode_json::<StatefulSet>(raw, &opts, &mut warnings)
        .ok()
        .map(|s| s.spec.template)
}

/// FNV-1 32-bit (`hash/fnv.New32`: multiply, THEN xor).
#[must_use]
pub fn fnv32(chunks: &[&[u8]]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for chunk in chunks {
        for &b in *chunk {
            h = h.wrapping_mul(0x0100_0193);
            h ^= u32::from(b);
        }
    }
    h
}

/// Upstream `history.ControllerRevisionName(prefix, hash)`
/// (`pkg/controller/history/controller_history.go:95-101`): truncates `prefix`
/// to 223 bytes before appending `-{hash}`.
#[must_use]
pub fn controller_revision_name(prefix: &str, hash: &str) -> String {
    let mut end = prefix.len().min(MAX_REVISION_PREFIX_LEN);
    while end > 0 && !prefix.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = prefix.get(..end).unwrap_or_default();
    format!("{truncated}-{hash}")
}

/// Upstream `history.HashControllerRevision(revision, probe)`
/// (`pkg/controller/history/controller_history.go:134-146`): FNV-1 over
/// `data.Raw`, followed by `strconv.FormatInt(int64(*probe), 10)` only when
/// `probe` is `Some`, rendered through `rand.SafeEncodeString`.
#[must_use]
pub fn hash_controller_revision(data: &[u8], probe: Option<i32>) -> String {
    let sum = match probe {
        Some(c) => {
            let decimal = c.to_string();
            fnv32(&[data, decimal.as_bytes()])
        }
        None => fnv32(&[data]),
    };
    safe_encode_string(&sum.to_string())
}

/// Upstream `HashControllerRevision(revision, &collisionCount)`: FNV-1 over
/// `data.Raw`, then `strconv.FormatInt(probe, 10)`.
#[must_use]
pub fn revision_hash(data: &[u8], collision_count: i32) -> String {
    hash_controller_revision(data, Some(collision_count))
}

/// How a controller names, hashes, encodes and labels its revisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevisionNaming {
    /// StatefulSet: [`revision_patch`], [`revision_hash`] (probe always
    /// present), 223-byte name truncation, and `controller.kubernetes.io/hash`
    /// label (`pkg/controller/history/controller_history.go:95-146`).
    StatefulSet,
    /// DaemonSet: [`daemon_revision_patch`], the pod-template hash
    /// ([`compute_hash`]; a `None` `collisionCount` writes no probe), and
    /// `controller-revision-hash` label (`pkg/controller/daemon/update.go:505-545`).
    DaemonSet,
}

impl RevisionNaming {
    /// Strategic-merge patch bytes stored in `ControllerRevision.data`.
    #[must_use]
    pub fn patch(self, template: &PodTemplateSpec) -> Vec<u8> {
        match self {
            Self::StatefulSet => revision_patch(template),
            Self::DaemonSet => daemon_revision_patch(template),
        }
    }

    /// The hash for `template` / its encoded `data` under `collision_count`.
    #[must_use]
    pub fn hash(
        self,
        template: &PodTemplateSpec,
        data: &[u8],
        collision_count: Option<i32>,
    ) -> String {
        match self {
            Self::StatefulSet => revision_hash(data, collision_count.unwrap_or(0)),
            Self::DaemonSet => compute_hash(template, collision_count),
        }
    }

    /// The `ControllerRevision.metadata.name` for `parent_name` and `hash`.
    #[must_use]
    pub fn revision_name(self, parent_name: &str, hash: &str) -> String {
        match self {
            Self::StatefulSet => controller_revision_name(parent_name, hash),
            Self::DaemonSet => format!("{parent_name}-{hash}"),
        }
    }

    /// The hash label key written onto the `ControllerRevision`.
    #[must_use]
    pub const fn hash_label_key(self) -> &'static str {
        match self {
            Self::StatefulSet => CONTROLLER_HASH_LABEL,
            Self::DaemonSet => CONTROLLER_REVISION_HASH_LABEL,
        }
    }
}

/// The hash label carried by `cr` (`""` when absent).
#[must_use]
pub fn hash_of(cr: &ControllerRevision) -> &str {
    cr.metadata
        .label(CONTROLLER_REVISION_HASH_LABEL)
        .unwrap_or_default()
}

/// `true` when `a` stores the same pod template as the patch `b`:
/// byte-equal, or both decode to equal `PodTemplateSpec`s (key order,
/// whitespace and other encoding differences are irrelevant).
#[must_use]
pub fn equal_data(a: &ControllerRevision, b: &[u8]) -> bool {
    matches_data(a, b, decode_patch(b).as_ref())
}

/// [`equal_data`] with the already-decoded `canon` form of `b`.
fn matches_data(a: &ControllerRevision, b: &[u8], canon: Option<&PodTemplateSpec>) -> bool {
    let Some(raw) = a.data.raw() else {
        return false;
    };
    raw == b || canon.is_some_and(|c| decode_patch(raw).as_ref() == Some(c))
}

/// Result of [`sync_update_revision`].
#[derive(Debug)]
pub struct RevisionSync {
    /// The update revision (the one matching the current template).
    pub update: Arc<CrObj>,
    /// Every claimed revision (including `update`), sorted by revision.
    pub revisions: Vec<Arc<CrObj>>,
    /// `collisionCount` to persist in status.
    pub collision_count: i32,
}

fn sort_revisions(revisions: &mut [Arc<CrObj>]) {
    revisions.sort_by(|a, b| {
        a.revision
            .cmp(&b.revision)
            .then_with(|| {
                a.metadata
                    .creation_timestamp
                    .cmp(&b.metadata.creation_timestamp)
            })
            .then_with(|| a.metadata.name.cmp(&b.metadata.name))
    });
}

/// Upstream `getStatefulSetRevisions`
/// (`pkg/controller/statefulset/stateful_set_control.go:270-332`) /
/// `constructHistory` (`pkg/controller/daemon/update.go:299-354`): resolves
/// (and if needed creates or rolls back) the revision matching `template`.
///
/// Existing revisions are matched by data equality (byte-equal like
/// `history.FindEqualRevisions` at
/// `pkg/controller/history/controller_history.go:155-172`, or decoding to
/// the same `PodTemplateSpec` like `setMatchesLatestExistingRevision` at
/// `pkg/controller/statefulset/stateful_set_control.go:238-262`), never by
/// name, so a revision created under a different hash/name is reused with
/// zero pod churn.
pub async fn sync_update_revision<C, S, O>(
    ctx: &ControllerContext<C, S>,
    owner: &O,
    template: &PodTemplateSpec,
    mut revisions: Vec<Arc<CrObj>>,
    collision_count: Option<i32>,
    naming: RevisionNaming,
) -> Result<RevisionSync, ControllerError>
where
    C: RkClient,
    S: WriteSink,
    O: ApiKind,
{
    sort_revisions(&mut revisions);
    let data = naming.patch(template);
    let canon = decode_patch(&data);
    let next = revisions.last().map_or(1, |r| r.revision.saturating_add(1));
    let last_equal = revisions
        .iter()
        .rposition(|r| matches_data(r, &data, canon.as_ref()));
    let update = match last_equal {
        Some(i) if i + 1 == revisions.len() => revisions.get(i).map(Arc::clone),
        Some(i) => match revisions.get(i) {
            Some(old) => {
                // Roll back: the equal revision becomes the newest.
                let mut bumped = (**old).clone();
                bumped.revision = next;
                let fresh = ctx
                    .sink
                    .update_typed(&ctx.request, &bumped, &UpdateOptions::default())
                    .await?;
                let fresh = Arc::new(fresh);
                if let Some(slot) = revisions.get_mut(i) {
                    *slot = Arc::clone(&fresh);
                }
                Some(fresh)
            }
            None => None,
        },
        None => None,
    };
    let (update, collision_count) = match update {
        Some(u) => (u, collision_count.unwrap_or(0)),
        None => {
            let (cr, cc) =
                create_revision(ctx, owner, template, data, next, collision_count, naming).await?;
            let cr = Arc::new(cr);
            revisions.push(Arc::clone(&cr));
            (cr, cc)
        }
    };
    sort_revisions(&mut revisions);
    Ok(RevisionSync {
        update,
        revisions,
        collision_count,
    })
}

/// Upstream `realHistory.CreateControllerRevision`
/// (`pkg/controller/history/controller_history.go:293-321`) /
/// `DaemonSetsController.snapshot` (`pkg/controller/daemon/update.go:528-586`):
/// creates `<parent>-<hash>`; an existing DIFFERENT revision under that name
/// is a hash collision (bump `collisionCount` and retry), an existing EQUAL
/// one owned by `owner` is reused.
async fn create_revision<C, S, O>(
    ctx: &ControllerContext<C, S>,
    owner: &O,
    template: &PodTemplateSpec,
    data: Vec<u8>,
    revision: i64,
    mut collision_count: Option<i32>,
    naming: RevisionNaming,
) -> Result<(CrObj, i32), ControllerError>
where
    C: RkClient,
    S: WriteSink,
    O: ApiKind,
{
    let meta = owner.meta();
    let label_key = naming.hash_label_key();
    for _ in 0..MAX_COLLISION_RETRIES {
        let hash = naming.hash(template, &data, collision_count);
        let mut cr = ControllerRevision::default();
        cr.metadata.name = naming.revision_name(&meta.name, &hash);
        cr.metadata.namespace.clone_from(&meta.namespace);
        cr.metadata.labels = Some(with_labels(
            template.metadata.labels.as_ref(),
            &[(label_key, &hash)],
        ));
        if let Some(ann) = meta.annotations.as_ref().filter(|m| !m.is_empty()) {
            cr.metadata.annotations = Some(ann.clone());
        }
        cr.metadata.owner_references = vec![new_controller_ref(owner)];
        cr.data = RawExtension::new(data.clone());
        cr.revision = revision;
        let obj = Kube::new(cr);
        match ctx
            .sink
            .create_typed(&ctx.request, &obj, &CreateOptions::default())
            .await
        {
            Ok(created) => return Ok((created, collision_count.unwrap_or(0))),
            Err(e) if is_already_exists(&e) => {
                let existing: CrObj = ctx
                    .client
                    .get_typed(
                        &ctx.request,
                        NamespaceScope::namespaced(meta.namespace.clone()),
                        &obj.metadata.name,
                        &GetOptions::default(),
                    )
                    .await
                    .map_err(client_err)?;
                let ours = controller_ref(&existing.metadata).is_some_and(|r| r.uid == meta.uid);
                if ours && equal_data(&existing, &data) {
                    return Ok((existing, collision_count.unwrap_or(0)));
                }
                collision_count = Some(collision_count.unwrap_or(0).saturating_add(1));
            }
            Err(e) => return Err(e),
        }
    }
    Err(ControllerError::reconcile(format!(
        "{} {}/{}: no free ControllerRevision name after {MAX_COLLISION_RETRIES} collisions",
        O::KIND,
        meta.namespace,
        meta.name
    )))
}

/// Upstream `truncateHistory`: deletes the oldest revisions that are not
/// `live` until at most `limit` non-live revisions remain.
pub async fn truncate_history<C, S>(
    ctx: &ControllerContext<C, S>,
    revisions: &[Arc<CrObj>],
    live: impl Fn(&ControllerRevision) -> bool,
    limit: Option<i32>,
) -> Result<(), ControllerError>
where
    S: WriteSink,
{
    let limit =
        usize::try_from(limit.unwrap_or(DEFAULT_REVISION_HISTORY_LIMIT).max(0)).unwrap_or(0);
    let history: Vec<&Arc<CrObj>> = revisions.iter().filter(|r| !live(r)).collect();
    let excess = history.len().saturating_sub(limit);
    for cr in history.into_iter().take(excess) {
        delete_with_uid::<C, S, ControllerRevision>(ctx, &cr.metadata).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rk_api_core::Container;

    use super::*;

    #[test]
    fn patch_round_trips_and_is_byte_stable() {
        let mut t = PodTemplateSpec::default();
        t.metadata.labels = Some([("app".to_owned(), "web".to_owned())].into());
        t.spec.hostname = "h".to_owned();
        let a = revision_patch(&t);
        assert_eq!(a, revision_patch(&t));
        assert!(a.starts_with(b"{\"spec\":{\"template\":{\"$patch\":\"replace\","));
        let cr = ControllerRevision {
            data: RawExtension::new(a.clone()),
            ..ControllerRevision::default()
        };
        assert_eq!(template_from_revision(&cr), Some(t.clone()));
        let empty = revision_patch(&PodTemplateSpec::default());
        assert_eq!(
            std::str::from_utf8(&empty).unwrap(),
            r#"{"spec":{"template":{"$patch":"replace","metadata":{},"spec":{"containers":null}}}}"#
        );
        let mut cr = ControllerRevision {
            data: RawExtension::new(empty),
            ..ControllerRevision::default()
        };
        assert_eq!(
            template_from_revision(&cr),
            Some(PodTemplateSpec::default())
        );
        cr.data = RawExtension::new(b"not json".to_vec());
        assert_eq!(template_from_revision(&cr), None);
        t.spec.hostname = "other".to_owned();
        assert_ne!(a, revision_patch(&t));
    }

    #[test]
    fn patch_sorts_keys_escapes_html_and_matches_go_number_semantics() {
        let mut t = PodTemplateSpec::default();
        t.spec.restart_policy = "Always".to_owned();
        t.spec.dns_policy = "ClusterFirst".to_owned();
        t.spec.termination_grace_period_seconds = Some(i64::MAX);
        t.spec.containers = Some(vec![Container {
            name: "app".to_owned(),
            image: "nginx:1.27".to_owned(),
            args: vec!["a < b && c > d".to_owned()],
            ..Container::default()
        }]);
        let sts = std::str::from_utf8(&revision_patch(&t)).unwrap().to_owned();
        let ds = std::str::from_utf8(&daemon_revision_patch(&t))
            .unwrap()
            .to_owned();
        // Container fields sorted alphabetically: args, image, name, resources (not struct order).
        assert!(
            sts.contains(r#"{"args":["a \u003c b \u0026\u0026 c \u003e d"],"image":"nginx:1.27","name":"app","resources":{}}"#),
            "unexpected sts patch: {sts}"
        );
        // PodSpec fields sorted: containers, dnsPolicy, restartPolicy, terminationGracePeriodSeconds.
        assert!(
            sts.contains(r#""dnsPolicy":"ClusterFirst","restartPolicy":"Always","terminationGracePeriodSeconds":9223372036854776000"#),
            "unexpected sts float64 encoding: {sts}"
        );
        // DaemonSet uses apimachinery/pkg/util/json (preserves int64).
        assert!(
            ds.contains(r#""terminationGracePeriodSeconds":9223372036854775807"#),
            "unexpected ds int64 encoding: {ds}"
        );
    }

    #[test]
    fn hash_depends_on_collision_count_and_nil_probe() {
        let d = b"{}";
        assert_eq!(revision_hash(d, 0), revision_hash(d, 0));
        assert_ne!(revision_hash(d, 0), revision_hash(d, 1));
        assert_ne!(
            hash_controller_revision(d, None),
            hash_controller_revision(d, Some(0))
        );
        assert_eq!(
            hash_controller_revision(d, None),
            safe_encode_string(&fnv32(&[d]).to_string())
        );
        assert_eq!(
            hash_controller_revision(d, Some(-1)),
            safe_encode_string(&fnv32(&[d, b"-1"]).to_string())
        );
    }

    #[test]
    fn controller_revision_name_truncates_at_223_bytes() {
        let short = controller_revision_name("web", "abc");
        assert_eq!(short, "web-abc");
        let long_prefix = "a".repeat(250);
        let name = controller_revision_name(&long_prefix, "786d6bf8f7");
        assert_eq!(name.len(), 223 + 1 + 10);
        assert!(name.ends_with("-786d6bf8f7"));
    }

    #[test]
    fn revision_naming_labels_match_upstream() {
        assert_eq!(
            RevisionNaming::StatefulSet.hash_label_key(),
            CONTROLLER_HASH_LABEL
        );
        assert_eq!(
            RevisionNaming::DaemonSet.hash_label_key(),
            CONTROLLER_REVISION_HASH_LABEL
        );
    }

    /// Astra R1 P1-STS-5: FNV-1 (not 1a) reference vectors, the decimal
    /// probe (`"10"` hashes differently from LE bytes), and the DaemonSet
    /// pod-template hash.
    #[test]
    fn revision_hash_is_upstream_fnv1_with_decimal_probe() {
        assert_eq!(fnv32(&[b""]), 0x811c_9dc5);
        assert_eq!(fnv32(&[b"a"]), 0x050c_5d7e);
        assert_eq!(fnv32(&[b"foobar"]), 0x31f0_b262);
        let d = b"{\"spec\":{}}";
        assert_eq!(
            revision_hash(d, 10),
            safe_encode_string(&fnv32(&[d, b"10"]).to_string())
        );
        let t = PodTemplateSpec::default();
        assert_eq!(
            RevisionNaming::DaemonSet.hash(&t, d, None),
            compute_hash(&t, None)
        );
        assert_eq!(
            RevisionNaming::StatefulSet.hash(&t, d, None),
            revision_hash(d, 0)
        );
    }

    /// Astra R1 P1-STS-5: a revision whose patch uses a different key order
    /// / whitespace is still the same revision.
    #[test]
    fn revisions_compare_semantically() {
        let mut t = PodTemplateSpec::default();
        t.metadata.labels = Some([("app".to_owned(), "web".to_owned())].into());
        t.spec.hostname = "h".to_owned();
        let ours = revision_patch(&t);
        let theirs = br#"{ "spec" : { "template" : { "spec": {"hostname":"h"}, "metadata": {"labels":{"app":"web"}}, "$patch":"replace" } } }"#;
        assert_ne!(ours.as_slice(), theirs.as_slice());
        let cr = ControllerRevision {
            data: RawExtension::new(theirs.to_vec()),
            ..ControllerRevision::default()
        };
        assert!(equal_data(&cr, &ours));
        t.spec.hostname = "other".to_owned();
        assert!(!equal_data(&cr, &revision_patch(&t)));
        let junk = ControllerRevision {
            data: RawExtension::new(b"nope".to_vec()),
            ..ControllerRevision::default()
        };
        assert!(!equal_data(&junk, &ours));
    }
}
