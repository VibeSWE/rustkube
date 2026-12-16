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
        // Upstream `pkg/controller/volume/persistentvolume/pv_controller.go`:
        // a PVC with `spec.dataSource` or `spec.dataSourceRef` never binds to
        // an unbound static PV (it must be dynamically provisioned/populated,
        // whose resulting PV carries `spec.claimRef` and matches above).
        if claim_has_data_source(claim) {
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

/// Upstream `pkg/controller/volume/persistentvolume/pv_controller.go`:
/// a PVC with a non-empty `spec.dataSource` or `spec.dataSourceRef` must be
/// dynamically provisioned / populated rather than statically bound to an
/// existing unbound `PersistentVolume`.
#[must_use]
pub const fn claim_has_data_source(claim: &PersistentVolumeClaim) -> bool {
    claim.spec.data_source.is_some() || claim.spec.data_source_ref.is_some()
}

/// PV controller `findBestMatchForClaim`: volumes whose access modes are a
/// superset of the claim's, tried in groups of ascending mode-set size (the
/// upstream `persistentVolumeOrderedIndex.allPossibleMatchingAccessModes`),
/// each group through [`find_matching_volume`] without a node.
///
/// Claims carrying `spec.dataSource` or `spec.dataSourceRef` never match a
/// static unbound PV (`None`), leaving them for dynamic provisioning/population.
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

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{TypedLocalObjectReference, TypedObjectReference};
    use rk_api_meta::wellknown::{Format, Quantity};
    use std::collections::BTreeMap;

    fn sample_pv(name: &str) -> PersistentVolume {
        let mut pv = PersistentVolume::default();
        pv.metadata.name = name.to_owned();
        pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pv.spec.capacity = Some(BTreeMap::from([(
            "storage".to_owned(),
            Quantity::new(1024, Format::BinarySI),
        )]));
        pv.status.phase = "Available".to_owned();
        pv
    }

    fn sample_pvc() -> PersistentVolumeClaim {
        let mut pvc = PersistentVolumeClaim::default();
        pvc.metadata.name = "c1".to_owned();
        pvc.metadata.namespace = "default".to_owned();
        pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pvc.spec.resources.requests = Some(BTreeMap::from([(
            "storage".to_owned(),
            Quantity::new(512, Format::BinarySI),
        )]));
        pvc
    }

    #[test]
    fn pvc_with_data_source_or_data_source_ref_never_binds_to_static_pv() {
        let pv = sample_pv("pv-static");
        let plain = sample_pvc();
        assert!(find_best_match_for_claim(&plain, &[&pv], false).is_some());

        let mut with_ds = sample_pvc();
        with_ds.spec.data_source = Some(Box::new(TypedLocalObjectReference {
            api_group: Some("snapshot.storage.k8s.io".to_owned()),
            kind: "VolumeSnapshot".to_owned(),
            name: "snap-1".to_owned(),
        }));
        assert!(claim_has_data_source(&with_ds));
        assert!(find_best_match_for_claim(&with_ds, &[&pv], false).is_none());

        let mut with_dsr = sample_pvc();
        with_dsr.spec.data_source_ref = Some(Box::new(TypedObjectReference {
            api_group: Some("populator.example.com".to_owned()),
            kind: "DataPopulator".to_owned(),
            name: "pop-1".to_owned(),
            namespace: Some("default".to_owned()),
        }));
        assert!(claim_has_data_source(&with_dsr));
        assert!(find_best_match_for_claim(&with_dsr, &[&pv], false).is_none());

        // A dynamically provisioned PV pre-bound to the PVC via claimRef still matches.
        let mut provisioned = sample_pv("pv-cloned");
        provisioned.spec.claim_ref = Some(Box::new(rk_api_core::ObjectReference {
            namespace: with_ds.metadata.namespace.clone(),
            name: with_ds.metadata.name.clone(),
            ..rk_api_core::ObjectReference::default()
        }));
        assert_eq!(
            find_best_match_for_claim(&with_ds, &[&pv, &provisioned], false)
                .map(|v| v.metadata.name.as_str()),
            Some("pv-cloned")
        );
    }
}
