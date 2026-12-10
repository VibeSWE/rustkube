//! Built-in read-only equality verifier comparing source vs target across all
//! mirrored GVRs and producing a structured diff report.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use rk_informer::ObjectKey;
use serde::Serialize;
use serde_json::Value;

use crate::discovery::{
    DiscoveredResource, DiscoveryFilter, discover_source, resolve_filter_against_clusters,
};
use crate::error::MirrorError;
use crate::normalize::{
    canonicalize_for_compare, diff_json_paths, extract_identity, object_uid, source_uid_annotation,
    strip_source_uid,
};
use crate::owners::{GroupKind, owner_ref_group_kind};
use crate::pager::{ListEndpoint, Pager};
use crate::source::ReadOnlySource;
use crate::target::{TargetClient, crd_is_established};

/// `(group, kind, namespace, name)` identity of a referenced owner.
type OwnerId = (String, String, String, String);

/// Target owner identity -> `(target uid, source-uid annotation)`.
type TargetOwnerIndex = BTreeMap<OwnerId, (String, Option<String>)>;

/// `(dependent gvr, dependent key, owner)` -> the SOURCE dependent's
/// `ownerReferences[].uid` for that owner.
type SourceOwnerRefs = BTreeMap<(String, ObjectKey, OwnerId), String>;

/// One owner reference on a target dependent awaiting resolution.
struct OwnerCheck {
    gvr: String,
    key: ObjectKey,
    owner: OwnerId,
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
    /// A target dependent's owner reference resolves to a target owner that
    /// mirrors a DIFFERENT source owner incarnation than the one the source
    /// dependent references (R2 P2-1).
    OwnerIncarnationMismatch {
        /// Owner as `<group>/<kind>/<namespace>/<name>`.
        owner: String,
        /// Owner uid referenced by the SOURCE dependent.
        expected_source_uid: String,
        /// Source-uid annotation of the resolved TARGET owner (`""` if none).
        target_owner_source_uid: String,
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
                ObjectDiffKind::OwnerIncarnationMismatch {
                    owner,
                    expected_source_uid,
                    target_owner_source_uid,
                } => {
                    writeln!(
                        f,
                        "  OWNER_INCARNATION {} {} -> {owner} source_uid={expected_source_uid} target_owner_source_uid={target_owner_source_uid}",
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
///   reference must resolve to the actual target UID of the referenced
///   owner, AND that target owner's source-uid annotation must equal the
///   uid the SOURCE dependent references (same owner incarnation, R2 P2-1).
/// * Memory is bounded per GVR (R2 P2-2): source pages are streamed into
///   compact per-key canonical summaries (serialized canonical JSON) and
///   target pages are streamed and compared against them; full decoded
///   lists are never retained.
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
    let mut resolved_filter = filter.clone();
    resolve_filter_against_clusters(&mut resolved_filter, source, target).await?;
    let mut discovered = discover_source(source, &resolved_filter).await?;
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
        discovered.apply_crd_version_policy(&crds.items, &resolved_filter);
    }
    let kinds = discovered.kind_index();
    let resources = discovered.all_phased();

    let mut ctx = CompareCtx {
        kinds: &kinds,
        target_owners: TargetOwnerIndex::new(),
        source_refs: SourceOwnerRefs::new(),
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
    target_owners: TargetOwnerIndex,
    source_refs: SourceOwnerRefs,
    owner_checks: Vec<OwnerCheck>,
}

/// Per-GVR target-side observations, discarded and rebuilt if the target
/// pager restarts its snapshot.
#[derive(Default)]
struct TargetPass {
    diffs: Vec<ObjectDiff>,
    matched: BTreeSet<ObjectKey>,
    owners: Vec<(OwnerId, (String, Option<String>))>,
    checks: Vec<OwnerCheck>,
    objects: usize,
}

fn encode_canonical(canon: &Value) -> Result<String, MirrorError> {
    serde_json::to_string(canon)
        .map_err(|e| MirrorError::codec(format!("encode canonical verify summary: {e}")))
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
    let gvr_str = res.gvr.to_string();

    // 1. Stream source pages into compact canonical summaries.
    let mut summaries: BTreeMap<ObjectKey, String> = BTreeMap::new();
    let mut src_refs: SourceOwnerRefs = BTreeMap::new();
    let mut src_pager = Pager::new(
        ListEndpoint::Source(source),
        &res.gvr,
        page_limit,
        max_objects_per_gvr,
    );
    while let Some(chunk) = Box::pin(src_pager.next_page()).await? {
        if chunk.restarted {
            summaries.clear();
            src_refs.clear();
        }
        for item in &chunk.items {
            let id = extract_identity(item, res.namespaced)?;
            let key = id.key();
            for (owner, uid) in owner_refs_of(item, ctx.kinds, &key) {
                src_refs.insert((gvr_str.clone(), key.clone(), owner), uid);
            }
            let canon = canonicalize_for_verify(item, res, ctx.kinds);
            summaries.insert(key, encode_canonical(&canon)?);
        }
    }
    report.checked_gvrs += 1;

    // 2. Stream target pages, comparing each item against its summary.
    let mut pass = TargetPass::default();
    let mut tgt_pager = Pager::new(
        ListEndpoint::Target(target),
        &res.gvr,
        page_limit,
        max_objects_per_gvr,
    );
    loop {
        let chunk = match Box::pin(tgt_pager.next_page()).await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(err) => {
                report.diffs.push(ObjectDiff {
                    gvr: gvr_str,
                    namespace: String::new(),
                    name: String::new(),
                    detail: ObjectDiffKind::TargetGvrUnavailable {
                        reason: err.to_string(),
                    },
                });
                return Ok(());
            }
        };
        if chunk.restarted {
            pass = TargetPass::default();
        }
        for item in &chunk.items {
            compare_target_item(item, res, &gvr_str, &summaries, ctx.kinds, &mut pass)?;
        }
    }

    for key in summaries.keys() {
        if !pass.matched.contains(key) {
            pass.diffs.push(ObjectDiff {
                gvr: gvr_str.clone(),
                namespace: key.namespace().to_owned(),
                name: key.name().to_owned(),
                detail: ObjectDiffKind::MissingOnTarget,
            });
        }
    }
    report.checked_source_objects += summaries.len();
    report.checked_target_objects += pass.objects;
    report.diffs.append(&mut pass.diffs);
    ctx.target_owners.extend(pass.owners);
    ctx.owner_checks.append(&mut pass.checks);
    ctx.source_refs.append(&mut src_refs);
    Ok(())
}

/// Compares one target item against the source summary for its key and
/// records its owner identity / owner-reference checks.
fn compare_target_item(
    item: &Value,
    res: &DiscoveredResource,
    gvr_str: &str,
    summaries: &BTreeMap<ObjectKey, String>,
    kinds: &BTreeMap<GroupKind, DiscoveredResource>,
    pass: &mut TargetPass,
) -> Result<(), MirrorError> {
    let id = extract_identity(item, res.namespaced)?;
    let key = id.key();
    pass.objects += 1;
    pass.owners.push((
        (
            res.gvr.group.clone(),
            res.kind.clone(),
            key.namespace().to_owned(),
            id.name.clone(),
        ),
        (
            object_uid(item).to_owned(),
            source_uid_annotation(item).map(str::to_owned),
        ),
    ));
    for (owner, uid) in owner_refs_of(item, kinds, &key) {
        pass.checks.push(OwnerCheck {
            gvr: gvr_str.to_owned(),
            key: key.clone(),
            owner,
            uid,
        });
    }
    if res.is_crd() {
        check_crd_invariants(item, res, &mut pass.diffs)?;
    }

    let Some(src_summary) = summaries.get(&key) else {
        pass.diffs.push(ObjectDiff {
            gvr: gvr_str.to_owned(),
            namespace: key.namespace().to_owned(),
            name: key.name().to_owned(),
            detail: ObjectDiffKind::ExtraOnTarget,
        });
        return Ok(());
    };
    let _first = pass.matched.insert(key.clone());
    let tgt_canon = canonicalize_for_verify(item, res, kinds);
    if encode_canonical(&tgt_canon)? == *src_summary {
        return Ok(());
    }
    // Slow path (mismatching serializations only): structural comparison
    // and differing paths.
    let src_canon: Value = serde_json::from_str(src_summary)
        .map_err(|e| MirrorError::codec(format!("decode canonical verify summary: {e}")))?;
    if src_canon != tgt_canon {
        let paths = diff_json_paths(&src_canon, &tgt_canon, MAX_DIFF_PATHS_PER_OBJECT);
        pass.diffs.push(ObjectDiff {
            gvr: gvr_str.to_owned(),
            namespace: key.namespace().to_owned(),
            name: key.name().to_owned(),
            detail: ObjectDiffKind::ContentMismatch { paths },
        });
    }
    Ok(())
}

/// Owner references of `item` (a dependent with `key`) to MIRRORED owner
/// kinds, as `(owner identity, referenced uid)`.
fn owner_refs_of(
    item: &Value,
    kinds: &BTreeMap<GroupKind, DiscoveredResource>,
    key: &ObjectKey,
) -> Vec<(OwnerId, String)> {
    let refs = item
        .get("metadata")
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array);
    let mut out = Vec::new();
    for owner_ref in refs.into_iter().flatten() {
        let Some((group, kind)) = owner_ref_group_kind(owner_ref) else {
            continue;
        };
        let Some(owner_res) = kinds.get(&(group.clone(), kind.clone())) else {
            continue;
        };
        let owner_ns = if owner_res.namespaced {
            key.namespace().to_owned()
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
        out.push(((group, kind, owner_ns, name), uid));
    }
    out
}

fn check_owner_references(ctx: &CompareCtx<'_>, report: &mut VerifyReport) {
    for check in &ctx.owner_checks {
        let (group, kind, ns, name) = &check.owner;
        let owner_label = format!("{group}/{kind}/{ns}/{name}");
        let resolved = ctx
            .target_owners
            .get(&check.owner)
            .filter(|(uid, _)| *uid == check.uid);
        let Some((_uid, target_owner_source_uid)) = resolved else {
            report.diffs.push(ObjectDiff {
                gvr: check.gvr.clone(),
                namespace: check.key.namespace().to_owned(),
                name: check.key.name().to_owned(),
                detail: ObjectDiffKind::DanglingOwnerReference {
                    owner: owner_label,
                    uid: check.uid.clone(),
                },
            });
            continue;
        };
        // R2 P2-1: the resolved target owner must mirror the SAME source
        // owner incarnation the source dependent references.
        let Some(expected) =
            ctx.source_refs
                .get(&(check.gvr.clone(), check.key.clone(), check.owner.clone()))
        else {
            // No such reference on the source dependent: reported as a
            // content mismatch / extra object instead.
            continue;
        };
        if target_owner_source_uid.as_deref() != Some(expected.as_str()) {
            report.diffs.push(ObjectDiff {
                gvr: check.gvr.clone(),
                namespace: check.key.namespace().to_owned(),
                name: check.key.name().to_owned(),
                detail: ObjectDiffKind::OwnerIncarnationMismatch {
                    owner: owner_label,
                    expected_source_uid: expected.clone(),
                    target_owner_source_uid: target_owner_source_uid.clone().unwrap_or_default(),
                },
            });
        }
    }
}

/// Target CRD invariants (P2-3): the current storage version is present in
/// `status.storedVersions`, and the CRD is `Established`.
fn check_crd_invariants(
    crd: &Value,
    res: &DiscoveredResource,
    diffs: &mut Vec<ObjectDiff>,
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
        diffs.push(ObjectDiff {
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
