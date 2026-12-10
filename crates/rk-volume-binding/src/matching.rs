//! `volume/util.FindMatchingVolume` and the PV controller's
//! `findBestMatchForClaim` (access-mode-indexed, smallest-mode-set first).

use std::collections::BTreeMap;

use rk_api_core::{PersistentVolume, PersistentVolumeClaim};
use rk_api_meta::LabelSelector;

use crate::claims::{
    access_modes_satisfied, attributes_class_matches, claim_class, claim_request_nanos,
    has_annotation, is_volume_bound_to_claim, pv_capacity_nanos, pv_class, volume_mode_mismatch,
};
use crate::consts::{ANN_BOUND_BY_CONTROLLER, VOLUME_AVAILABLE};
use crate::topology::pv_node_affinity_matches;

/// Candidate node for the scheduler path (`node != nil` upstream).
#[derive(Copy, Clone, Debug)]
pub struct MatchNode<'a> {
    /// Node name.
    pub name: &'a str,
    /// Node labels.
    pub labels: &'a BTreeMap<String, String>,
}

/// `FindMatchingVolume(claim, volumes, node, excludedVolumes, delayBinding)`.
///
/// * A volume pre-bound to the claim (`claimRef` name/namespace and empty or
///   equal UID) wins immediately — unless its node affinity rejects `node`,
///   in which case nothing matches.
/// * Otherwise the smallest sufficient `Available` volume of the claim's
///   class whose labels satisfy the claim selector, whose volume mode and
///   `VolumeAttributesClass` agree, which is not being deleted, (scheduler
///   path) whose node affinity admits `node` and whose access modes cover
///   the claim's.
/// * `delay_binding` without a node (controller path for
///   `WaitForFirstConsumer`) only honours pre-bound volumes.
#[must_use]
pub fn find_matching_volume<'v, I>(
    claim: &PersistentVolumeClaim,
    volumes: I,
    node: Option<MatchNode<'_>>,
    excluded: &dyn Fn(&str) -> bool,
    delay_binding: bool,
) -> Option<&'v PersistentVolume>
where
    I: IntoIterator<Item = &'v PersistentVolume>,
{
    find_matching_in(
        claim,
        &mut volumes.into_iter(),
        node,
        excluded,
        delay_binding,
    )
}

/// Non-generic kernel of [`find_matching_volume`].
fn find_matching_in<'v>(
    claim: &PersistentVolumeClaim,
    volumes: &mut dyn Iterator<Item = &'v PersistentVolume>,
    node: Option<MatchNode<'_>>,
    excluded: &dyn Fn(&str) -> bool,
    delay_binding: bool,
) -> Option<&'v PersistentVolume> {
    if claim.metadata.deletion_timestamp.is_some() {
        return None;
    }
    let requested = claim_request_nanos(claim);
    let class = claim_class(claim);
    // An invalid selector matches nothing (upstream returns an error).
    let selector: Option<&LabelSelector> = claim.spec.selector.as_deref();
    let mut best: Option<(&'v PersistentVolume, i128)> = None;
    for pv in volumes {
        if excluded(&pv.metadata.name) {
            continue;
        }
        if pv.spec.claim_ref.is_some() && !is_volume_bound_to_claim(pv, claim) {
            continue;
        }
        let capacity = pv_capacity_nanos(pv);
        if capacity < requested
            || volume_mode_mismatch(claim, pv)
            || pv.metadata.deletion_timestamp.is_some()
        {
            continue;
        }
        if let Some(sel) = selector {
            let empty = BTreeMap::new();
            let labels = pv.metadata.labels.as_ref().unwrap_or(&empty);
            if !sel.matches(labels).unwrap_or(false) {
                continue;
            }
        }
        let affinity_ok = node.is_none_or(|n| pv_node_affinity_matches(pv, n.labels, n.name));
        if is_volume_bound_to_claim(pv, claim) {
            // A controller/scheduler-bound PV (`bound-by-controller`) must still
            // match the claim's StorageClass (protects against a speculative
            // scheduler PreBind on an omitted-class PVC racing with retroactive
            // default class assignment to a newer default class). User-prebound
            // PVs keep upstream `FindMatchingVolume` parity (`pv_helpers.go:268`).
            if has_annotation(&pv.metadata, ANN_BOUND_BY_CONTROLLER) && pv_class(pv) != class {
                continue;
            }
            return affinity_ok.then_some(pv);
        }
        if node.is_none() && delay_binding {
            continue;
        }
        if pv.status.phase != VOLUME_AVAILABLE {
            continue;
        }
        if pv_class(pv) != class || !attributes_class_matches(claim, pv) || !affinity_ok {
            continue;
        }
        if node.is_some() && !access_modes_satisfied(claim, pv) {
            continue;
        }
        if best.is_none_or(|(_, q)| q > capacity) {
            best = Some((pv, capacity));
        }
    }
    best.map(|(pv, _)| pv)
}

/// PV controller `findBestMatchForClaim`: volumes whose access modes are a
/// superset of the claim's, tried in groups of ascending mode-set size (the
/// upstream `persistentVolumeOrderedIndex.allPossibleMatchingAccessModes`),
/// each group through [`find_matching_volume`] without a node.
#[must_use]
pub fn find_best_match_for_claim<'v>(
    claim: &PersistentVolumeClaim,
    volumes: &[&'v PersistentVolume],
    delay_binding: bool,
) -> Option<&'v PersistentVolume> {
    let mut sizes: Vec<usize> = volumes
        .iter()
        .filter(|pv| access_modes_satisfied(claim, pv))
        .map(|pv| distinct_modes(pv))
        .collect();
    sizes.sort_unstable();
    sizes.dedup();
    for size in sizes {
        let group = volumes
            .iter()
            .copied()
            .filter(|pv| access_modes_satisfied(claim, pv) && distinct_modes(pv) == size);
        if let Some(pv) = find_matching_volume(claim, group, None, &|_| false, delay_binding) {
            return Some(pv);
        }
    }
    None
}

fn distinct_modes(pv: &PersistentVolume) -> usize {
    let m = &pv.spec.access_modes;
    m.iter()
        .enumerate()
        .filter(|(i, x)| !m.iter().take(*i).any(|y| y == *x))
        .count()
}
