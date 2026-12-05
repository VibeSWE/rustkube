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
use crate::normalize::{canonicalize_for_compare, diff_json_paths, extract_identity};
use crate::source::ReadOnlySource;
use crate::target::TargetClient;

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
            }
        }
        Ok(())
    }
}

/// Read-only equality check across every mirrored GVR on `source` vs `target`.
///
/// Normalizes only server-generated fields (`uid`, `resourceVersion`,
/// `creationTimestamp`, `generation`, `managedFields`, `selfLink`, and CRD
/// condition transition timestamps) and verifies full equality of keys,
/// labels, annotations, ownerReferences, finalizers, specs, data, and `/status`.
pub async fn verify_mirror(
    source: &ReadOnlySource,
    target: &TargetClient,
    filter: &DiscoveryFilter,
    page_limit: i64,
    max_objects_per_gvr: usize,
) -> Result<VerifyReport, MirrorError> {
    let discovered = discover_source(source, filter).await?;
    let resources = discovered.all_phased();
    let mut report = VerifyReport::default();

    for res in &resources {
        compare_gvr(
            source,
            target,
            res,
            page_limit,
            max_objects_per_gvr,
            &mut report,
        )
        .await?;
    }

    Ok(report)
}

async fn compare_gvr(
    source: &ReadOnlySource,
    target: &TargetClient,
    res: &DiscoveredResource,
    page_limit: i64,
    max_objects_per_gvr: usize,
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

    let src_map = index_by_key(&src_listed.items, res)?;
    let tgt_map = index_by_key(&tgt_listed.items, res)?;
    report.checked_source_objects += src_map.len();
    report.checked_target_objects += tgt_map.len();

    diff_object_maps(&res.gvr, res, &src_map, &tgt_map, &mut report.diffs);
    Ok(())
}

fn index_by_key(
    items: &[Value],
    res: &DiscoveredResource,
) -> Result<BTreeMap<ObjectKey, Value>, MirrorError> {
    let mut map = BTreeMap::new();
    for item in items {
        let id = extract_identity(item, res.namespaced)?;
        let canon = canonicalize_for_compare(item, res);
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
