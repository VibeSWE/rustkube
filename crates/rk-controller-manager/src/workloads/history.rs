//! `ControllerRevision` history shared by the DaemonSet and StatefulSet
//! controllers (upstream `pkg/controller/history`).
//!
//! * A revision's `data` is the upstream strategic-merge "replace" patch
//!   `{"spec":{"template":{"$patch":"replace",...}}}` of the pod template.
//!   Revisions are matched SEMANTICALLY ([`equal_data`]: both patches are
//!   decoded into a `PodTemplateSpec` and compared), so a revision written
//!   by another encoder (different key order / whitespace) never triggers a
//!   spurious rollout.
//! * Names are `<parent>-<hash>`. StatefulSets use upstream
//!   `HashControllerRevision`: FNV-1 (32-bit) over the patch followed by
//!   the DECIMAL `collisionCount` probe, rendered through
//!   `rand.SafeEncodeString`. DaemonSets use the pod-template hash
//!   (`controller.ComputeHash(&ds.Spec.Template, ds.Status.CollisionCount)`,
//!   [`compute_hash`]) exactly like upstream `dsc.snapshot`.
//! * [`sync_update_revision`] reuses the newest equal revision, rolls back
//!   by bumping an older equal revision's number, or creates a new one —
//!   bumping `collisionCount` (persisted by the caller in `status`) when a
//!   DIFFERENT revision already holds the name.
//! * [`truncate_history`] deletes the oldest non-live revisions beyond
//!   `revisionHistoryLimit` with UID preconditions.

use std::sync::Arc;

use rk_api_apps::{ControllerRevision, StatefulSet};
use rk_api_core::PodTemplateSpec;
use rk_api_meta::RawExtension;
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{ControllerError, WriteSink};
use rk_wire::{DecodeOptions, FieldValidation};

use crate::resource::{ApiKind, Kube};
use crate::util::{
    ControllerContext, client_err, compute_hash, controller_ref, is_already_exists,
    new_controller_ref, safe_encode_string,
};
use crate::workloads::common::{delete_with_uid, with_labels};

/// `controller-revision-hash` (pods and revisions).
pub const CONTROLLER_REVISION_HASH_LABEL: &str = "controller-revision-hash";
/// `controller.kubernetes.io/hash` (revisions).
pub const CONTROLLER_HASH_LABEL: &str = "controller.kubernetes.io/hash";
/// Upstream default `revisionHistoryLimit`.
pub const DEFAULT_REVISION_HISTORY_LIMIT: i32 = 10;
/// Upper bound on collision retries within ONE sync.
const MAX_COLLISION_RETRIES: i32 = 32;

/// Cached `ControllerRevision`.
pub type CrObj = Kube<ControllerRevision>;

/// Encodes `template` as the upstream "replace" patch stored in a
/// revision's `data`.
#[must_use]
pub fn revision_patch(template: &PodTemplateSpec) -> Vec<u8> {
    let mut tmpl = Vec::new();
    if rk_wire::encode_json(template, &mut tmpl).is_err() {
        tmpl.clear();
    }
    let body = tmpl
        .strip_prefix(b"{")
        .and_then(|rest| rest.strip_suffix(b"}"))
        .unwrap_or_default();
    let mut out = Vec::with_capacity(body.len() + 48);
    out.extend_from_slice(b"{\"spec\":{\"template\":{\"$patch\":\"replace\"");
    if !body.is_empty() {
        out.push(b',');
        out.extend_from_slice(body);
    }
    out.extend_from_slice(b"}}}");
    out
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

/// Upstream `HashControllerRevision(revision, &collisionCount)`: FNV-1 over
/// `data.Raw`, then `strconv.FormatInt(probe, 10)`.
#[must_use]
pub fn revision_hash(data: &[u8], collision_count: i32) -> String {
    let probe = collision_count.to_string();
    safe_encode_string(&fnv32(&[data, probe.as_bytes()]).to_string())
}

/// How a controller names its revisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevisionNaming {
    /// StatefulSet: [`revision_hash`] over the patch (probe always present).
    StatefulSet,
    /// DaemonSet: the pod-template hash ([`compute_hash`]); a `None`
    /// `collisionCount` writes no probe, exactly like upstream.
    DaemonSet,
}

impl RevisionNaming {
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

/// Upstream `getStatefulSetRevisions` / `constructHistory`: resolves (and if
/// needed creates or rolls back) the revision matching `template`.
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
    let data = revision_patch(template);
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

/// Upstream `realHistory.CreateControllerRevision`: creates
/// `<parent>-<hash>`; an existing DIFFERENT revision under that name is a
/// hash collision (bump `collisionCount` and retry), an existing EQUAL one
/// owned by `owner` is reused.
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
    for _ in 0..MAX_COLLISION_RETRIES {
        let hash = naming.hash(template, &data, collision_count);
        let mut cr = ControllerRevision::default();
        cr.metadata.name = format!("{}-{hash}", meta.name);
        cr.metadata.namespace.clone_from(&meta.namespace);
        cr.metadata.labels = Some(with_labels(
            template.metadata.labels.as_ref(),
            &[
                (CONTROLLER_REVISION_HASH_LABEL, &hash),
                (CONTROLLER_HASH_LABEL, &hash),
            ],
        ));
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
        assert!(empty.starts_with(b"{\"spec\":{\"template\":{\"$patch\":\"replace\""));
        assert!(empty.ends_with(b"}}}"));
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
    fn hash_depends_on_collision_count() {
        let d = b"{}";
        assert_eq!(revision_hash(d, 0), revision_hash(d, 0));
        assert_ne!(revision_hash(d, 0), revision_hash(d, 1));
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
