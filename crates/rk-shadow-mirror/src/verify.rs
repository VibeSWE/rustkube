//! Built-in read-only equality verifier comparing source vs target across all
//! mirrored GVRs and producing a structured diff report.

use core::fmt;
use std::collections::BTreeMap;

use rk_client_api::GroupVersionResource;
use rk_informer::ObjectKey;
use serde::Serialize;
use serde_json::Value;

use crate::discovery::{DiscoveredResource, DiscoveryFilter, discover_source};
use crate::error::MirrorError;
use crate::normalize::{
    canonicalize_for_compare, diff_json_paths, extract_identity, object_uid, strip_source_uid,
};
use crate::owners::{GroupKind, owner_ref_group_kind};
use crate::source::ReadOnlySource;
use crate::target::{TargetClient, crd_is_established};

/// `(group, kind, namespace, name)` -> target uid index.
type TargetUidIndex = BTreeMap<(String, String, String, String), String>;

/// One owner reference on a target dependent awaiting resolution.
struct OwnerCheck {
    gvr: String,
    key: ObjectKey,
    owner: (String, String, String, String),
    uid: String,
}

/// Maximum differing JSON paths reported per mismatched object.
const MAX_DIFF_PATHS_PER_OBJECT: usize = 32;

/// Kind of object drift detected between source and target.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObjectDiffKind {
    /// Object exists on source but is missing on target.
    MissingOnTarget,
    /// Object exists on target but does not exist on source (orphan).
    ExtraOnTarget,
    /// Object exists on both clusters but normalized fields differ.
    ContentMismatch {
        /// Differing JSON field paths.
        paths: Vec<String>,
    },
    /// GVR exists on source but could not be listed on target.
    TargetGvrUnavailable {
        /// Diagnostic error message from target.
        reason: String,
    },
    /// A non-excluded source group/version failed discovery: its resources
    /// could not be compared, so equality is NOT claimed (P1-2).
    SourceDiscoveryFailed {
        /// Diagnostic error message from source.
        reason: String,
    },
    /// A target dependent's `ownerReferences[].uid` does not resolve to the
    /// actual target UID of the referenced owner (P1-5).
    DanglingOwnerReference {
        /// Owner as `<group>/<kind>/<namespace>/<name>`.
        owner: String,
        /// UID recorded on the target dependent.
        uid: String,
    },
    /// A target CRD violates `status.storedVersions` / `Established`
    /// invariants (P2-3).
    CrdInvariantViolation {
        /// Which invariant failed.
        reason: String,
    },
}

/// One structured drift item emitted by [`verify_mirror`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ObjectDiff {
    /// Resource GVR (`group/version/resource` or `version/resource`).
    pub gvr: String,
    /// Object namespace (empty for cluster-scoped or GVR-level drift).
    pub namespace: String,
    /// Object name (empty for GVR-level drift).
    pub name: String,
    /// Specific drift classification.
    pub detail: ObjectDiffKind,
}

/// Complete verification report produced by [`verify_mirror`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct VerifyReport {
    /// Number of GVRs compared.
    pub checked_gvrs: usize,
    /// Total source objects compared across all GVRs.
    pub checked_source_objects: usize,
    /// Total target objects compared across all GVRs.
    pub checked_target_objects: usize,
    /// All detected differences (empty when source and target are equal).
    pub diffs: Vec<ObjectDiff>,
}

impl VerifyReport {
    /// Returns `true` when zero differences were detected.
    #[inline]
    #[must_use]
    pub fn is_equal(&self) -> bool {
        self.diffs.is_empty()
    }

    /// Serializes this report as pretty-printed JSON.
    #[must_use]
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_owned())
    }
}

impl fmt::Display for VerifyReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "verify: gvrs={} source_objects={} target_objects={} diffs={}",
            self.checked_gvrs,
            self.checked_source_objects,
            self.checked_target_objects,
            self.diffs.len()
        )?;
        for diff in &self.diffs {
            let obj_label = if diff.namespace.is_empty() {
                diff.name.clone()
            } else {
                format!("{}/{}", diff.namespace, diff.name)
            };
            match &diff.detail {
                ObjectDiffKind::MissingOnTarget => {
                    writeln!(f, "  MISSING_ON_TARGET {} {}", diff.gvr, obj_label)?;
                }
                ObjectDiffKind::ExtraOnTarget => {
                    writeln!(f, "  EXTRA_ON_TARGET   {} {}", diff.gvr, obj_label)?;
                }
                ObjectDiffKind::ContentMismatch { paths } => {
                    writeln!(
                        f,
                        "  CONTENT_MISMATCH  {} {} [{}]",
                        diff.gvr,
                        obj_label,
                        paths.join(", ")
                    )?;
                }
                ObjectDiffKind::TargetGvrUnavailable { reason } => {
                    writeln!(f, "  TARGET_GVR_ERR    {} ({reason})", diff.gvr)?;
                }
                ObjectDiffKind::SourceDiscoveryFailed { reason } => {
                    writeln!(f, "  SOURCE_DISCOVERY  {} ({reason})", diff.gvr)?;
                }
                ObjectDiffKind::DanglingOwnerReference { owner, uid } => {
                    writeln!(
                        f,
                        "  DANGLING_OWNER    {} {} -> {owner} uid={uid}",
                        diff.gvr, obj_label
                    )?;
                }
                ObjectDiffKind::CrdInvariantViolation { reason } => {
                    writeln!(
                        f,
                        "  CRD_INVARIANT     {} {} ({reason})",
                        diff.gvr, obj_label
                    )?;
                }
            }
        }
        Ok(())
    }
}

/// Read-only equality check across every mirrored GVR on `source` vs `target`.
///
/// * Custom resources are compared at the same CRD storage-version policy
///   the engine uses.
/// * Normalizes only server-generated fields (`uid`, `resourceVersion`,
///   `creationTimestamp`, `generation`, `managedFields`, `selfLink`, CRD
///   condition timestamps and `storedVersions`, the internal source-UID
///   annotation) and compares deletion lifecycle state (terminating vs live),
///   never raw deletion timestamps.
/// * `ownerReferences[].uid` is NOT compared literally: every target
///   reference must resolve to the actual target UID of the referenced owner.
/// * Failed source discovery group/versions are reported as drift, so the
///   report never claims equality for a group that could not be read.
/// * Target CRDs must list their current storage version in
///   `status.storedVersions` and be `Established`.
pub async fn verify_mirror(
    source: &ReadOnlySource,
    target: &TargetClient,
    filter: &DiscoveryFilter,
    page_limit: i64,
    max_objects_per_gvr: usize,
) -> Result<VerifyReport, MirrorError> {
    let mut discovered = discover_source(source, filter).await?;
    let mut report = VerifyReport::default();
    for failure in &discovered.failures {
        report.diffs.push(ObjectDiff {
            gvr: failure.group_version.clone(),
            namespace: String::new(),
            name: String::new(),
            detail: ObjectDiffKind::SourceDiscoveryFailed {
                reason: failure.reason.clone(),
            },
        });
    }
    if let Some(crd_res) = discovered.crds.clone() {
        let crds = source
            .list_all_json(&crd_res.gvr, page_limit, max_objects_per_gvr)
            .await?;
        discovered.apply_crd_version_policy(&crds.items, filter);
    }
    let kinds = discovered.kind_index();
    let resources = discovered.all_phased();

    let mut ctx = CompareCtx {
        kinds: &kinds,
        target_uids: TargetUidIndex::new(),
        owner_checks: Vec::new(),
    };
    for res in &resources {
        Box::pin(compare_gvr(
            source,
            target,
            res,
            page_limit,
            max_objects_per_gvr,
            &mut ctx,
            &mut report,
        ))
        .await?;
    }
    check_owner_references(&ctx, &mut report);
    Ok(report)
}

struct CompareCtx<'a> {
    kinds: &'a BTreeMap<GroupKind, DiscoveredResource>,
    target_uids: TargetUidIndex,
    owner_checks: Vec<OwnerCheck>,
}

async fn compare_gvr(
    source: &ReadOnlySource,
    target: &TargetClient,
    res: &DiscoveredResource,
    page_limit: i64,
    max_objects_per_gvr: usize,
    ctx: &mut CompareCtx<'_>,
    report: &mut VerifyReport,
) -> Result<(), MirrorError> {
    let src_listed = source
        .list_all_json(&res.gvr, page_limit, max_objects_per_gvr)
        .await?;
    report.checked_gvrs += 1;

    let tgt_listed = match target
        .list_all_json(&res.gvr, page_limit, max_objects_per_gvr)
        .await
    {
        Ok(listed) => listed,
        Err(err) => {
            report.diffs.push(ObjectDiff {
                gvr: res.gvr.to_string(),
                namespace: String::new(),
                name: String::new(),
                detail: ObjectDiffKind::TargetGvrUnavailable {
                    reason: err.to_string(),
                },
            });
            return Ok(());
        }
    };

    for item in &tgt_listed.items {
        record_target_identity(item, res, ctx)?;
        if res.is_crd() {
            check_crd_invariants(item, res, report)?;
        }
    }

    let src_map = index_by_key(&src_listed.items, res, ctx.kinds)?;
    let tgt_map = index_by_key(&tgt_listed.items, res, ctx.kinds)?;
    report.checked_source_objects += src_map.len();
    report.checked_target_objects += tgt_map.len();

    diff_object_maps(&res.gvr, res, &src_map, &tgt_map, &mut report.diffs);
    Ok(())
}

/// Records a target object's uid and queues its owner references for
/// resolution against the actual target owners.
fn record_target_identity(
    item: &Value,
    res: &DiscoveredResource,
    ctx: &mut CompareCtx<'_>,
) -> Result<(), MirrorError> {
    let id = extract_identity(item, res.namespaced)?;
    let ns = id.namespace.clone().unwrap_or_default();
    ctx.target_uids.insert(
        (
            res.gvr.group.clone(),
            res.kind.clone(),
            ns.clone(),
            id.name.clone(),
        ),
        object_uid(item).to_owned(),
    );
    let refs = item
        .get("metadata")
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array);
    for owner_ref in refs.into_iter().flatten() {
        let Some((group, kind)) = owner_ref_group_kind(owner_ref) else {
            continue;
        };
        let Some(owner_res) = ctx.kinds.get(&(group.clone(), kind.clone())) else {
            continue;
        };
        let owner_ns = if owner_res.namespaced {
            ns.clone()
        } else {
            String::new()
        };
        let name = owner_ref
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let uid = owner_ref
            .get("uid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        ctx.owner_checks.push(OwnerCheck {
            gvr: res.gvr.to_string(),
            key: id.key(),
            owner: (group, kind, owner_ns, name),
            uid,
        });
    }
    Ok(())
}

fn check_owner_references(ctx: &CompareCtx<'_>, report: &mut VerifyReport) {
    for check in &ctx.owner_checks {
        let resolved = ctx.target_uids.get(&check.owner);
        if resolved.is_some_and(|uid| *uid == check.uid) {
            continue;
        }
        let (group, kind, ns, name) = &check.owner;
        report.diffs.push(ObjectDiff {
            gvr: check.gvr.clone(),
            namespace: check.key.namespace().to_owned(),
            name: check.key.name().to_owned(),
            detail: ObjectDiffKind::DanglingOwnerReference {
                owner: format!("{group}/{kind}/{ns}/{name}"),
                uid: check.uid.clone(),
            },
        });
    }
}

/// Target CRD invariants (P2-3): the current storage version is present in
/// `status.storedVersions`, and the CRD is `Established`.
fn check_crd_invariants(
    crd: &Value,
    res: &DiscoveredResource,
    report: &mut VerifyReport,
) -> Result<(), MirrorError> {
    let id = extract_identity(crd, false)?;
    let storage = crd
        .get("spec")
        .and_then(|s| s.get("versions"))
        .and_then(Value::as_array)
        .and_then(|vs| {
            vs.iter()
                .find(|v| v.get("storage").and_then(Value::as_bool) == Some(true))
        })
        .and_then(|v| v.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let stored = crd
        .get("status")
        .and_then(|s| s.get("storedVersions"))
        .and_then(Value::as_array);
    let mut problems = Vec::new();
    if !stored.is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(storage))) {
        problems.push(format!(
            "storage version {storage:?} missing from status.storedVersions"
        ));
    }
    if !crd_is_established(crd) {
        problems.push("not Established".to_owned());
    }
    if !problems.is_empty() {
        report.diffs.push(ObjectDiff {
            gvr: res.gvr.to_string(),
            namespace: String::new(),
            name: id.name,
            detail: ObjectDiffKind::CrdInvariantViolation {
                reason: problems.join("; "),
            },
        });
    }
    Ok(())
}

/// Verifier canonical form: [`canonicalize_for_compare`] minus the internal
/// source-UID annotation, with owner references to unmirrored kinds dropped
/// and every reference's `uid` removed (resolved separately).
fn canonicalize_for_verify(
    item: &Value,
    res: &DiscoveredResource,
    kinds: &BTreeMap<GroupKind, DiscoveredResource>,
) -> Value {
    let mut canon = canonicalize_for_compare(item, res);
    strip_source_uid(&mut canon);
    let Some(meta) = canon.get_mut("metadata").and_then(Value::as_object_mut) else {
        return canon;
    };
    let now_empty = match meta
        .get_mut("ownerReferences")
        .and_then(Value::as_array_mut)
    {
        Some(refs) => {
            refs.retain(|r| owner_ref_group_kind(r).is_some_and(|gk| kinds.contains_key(&gk)));
            for r in refs.iter_mut() {
                if let Some(m) = r.as_object_mut() {
                    m.remove("uid");
                }
            }
            refs.is_empty()
        }
        None => false,
    };
    if now_empty {
        meta.remove("ownerReferences");
    }
    canon
}

fn index_by_key(
    items: &[Value],
    res: &DiscoveredResource,
    kinds: &BTreeMap<GroupKind, DiscoveredResource>,
) -> Result<BTreeMap<ObjectKey, Value>, MirrorError> {
    let mut map = BTreeMap::new();
    for item in items {
        let id = extract_identity(item, res.namespaced)?;
        let canon = canonicalize_for_verify(item, res, kinds);
        map.insert(id.key(), canon);
    }
    Ok(map)
}

fn diff_object_maps(
    gvr: &GroupVersionResource,
    _res: &DiscoveredResource,
    src: &BTreeMap<ObjectKey, Value>,
    tgt: &BTreeMap<ObjectKey, Value>,
    diffs: &mut Vec<ObjectDiff>,
) {
    let gvr_str = gvr.to_string();

    for (key, src_val) in src {
        match tgt.get(key) {
            None => diffs.push(ObjectDiff {
                gvr: gvr_str.clone(),
                namespace: key.namespace().to_owned(),
                name: key.name().to_owned(),
                detail: ObjectDiffKind::MissingOnTarget,
            }),
            Some(tgt_val) => {
                if src_val != tgt_val {
                    let paths = diff_json_paths(src_val, tgt_val, MAX_DIFF_PATHS_PER_OBJECT);
                    diffs.push(ObjectDiff {
                        gvr: gvr_str.clone(),
                        namespace: key.namespace().to_owned(),
                        name: key.name().to_owned(),
                        detail: ObjectDiffKind::ContentMismatch { paths },
                    });
                }
            }
        }
    }

    for key in tgt.keys() {
        if !src.contains_key(key) {
            diffs.push(ObjectDiff {
                gvr: gvr_str.clone(),
                namespace: key.namespace().to_owned(),
                name: key.name().to_owned(),
                detail: ObjectDiffKind::ExtraOnTarget,
            });
        }
    }
}
