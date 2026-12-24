//! Node allocatable resources of the pod's DRA devices
//! (`DRANodeAllocatableResources`) against the node's free capacity.

use super::Nominees;
use crate::diagnosis::{Diagnosis, FailReason, Plugin};
use crate::info::{NodeInfo, PodInfo, ResourceVec};
use crate::intern::Sym;
use crate::snapshot::NodeSlot;

/// The pod, the node and who else counts on it in one Filter pass.
#[derive(Copy, Clone)]
struct Usage<'a> {
    pod: &'a PodInfo,
    slot: &'a NodeSlot,
    node: &'a NodeInfo,
    removed: &'a [&'a PodInfo],
    nom: Option<Nominees<'a>>,
}

const _: () = assert!(core::mem::size_of::<Usage<'_>>() <= 80);

impl Usage<'_> {
    /// `more` of a resource on top of the pod's requests fits the node
    /// without the removed pods and with the nominees.
    fn fits(self, more: i128, amount: impl Fn(&ResourceVec) -> i128) -> bool {
        if more == 0 {
            // `NodeResourcesFit` passed already.
            return true;
        }
        let add = |sum: i128, p: &PodInfo| sum.saturating_add(amount(&p.requests));
        let removed = self.removed.iter().fold(0, |sum, p| add(sum, *p));
        let nominated = self.nom.map_or(0, |n| n.iter().fold(0, add));
        let demand = amount(&self.pod.requests).saturating_add(more);
        let used = amount(&self.slot.requested)
            .saturating_sub(removed)
            .saturating_add(nominated);
        demand <= amount(&self.node.allocatable).saturating_sub(used)
    }
}

/// `DynamicResources.nodeFitsResources`: the pod's requests plus the node
/// allocatable resources (`extra`) of its devices fit the node. The caller
/// ran `NodeResourcesFit` before, so only the resources of `extra` need a
/// check. The reasons are `NodeResourcesFit`'s, both plugins count as
/// rejecting.
pub(super) fn extra_fits(
    pod: &PodInfo,
    extra: &ResourceVec,
    slot: &NodeSlot,
    node: &NodeInfo,
    removed: &[&PodInfo],
    nom: Option<Nominees<'_>>,
    diag: Option<&mut Diagnosis>,
) -> bool {
    let usage = Usage {
        pod,
        slot,
        node,
        removed,
        nom,
    };
    let cpu = usage.fits(extra.milli_cpu, |r| r.milli_cpu);
    let memory = usage.fits(extra.memory, |r| r.memory);
    let storage = usage.fits(extra.ephemeral_storage, |r| r.ephemeral_storage);
    let scalar = |&(name, more): &(Sym, i128)| usage.fits(more, |r| r.scalar(name));
    let fits = cpu && memory && storage && extra.scalars.iter().all(scalar);
    if let (false, Some(diag)) = (fits, diag) {
        for (ok, reason) in [
            (cpu, FailReason::InsufficientCpu),
            (memory, FailReason::InsufficientMemory),
            (storage, FailReason::InsufficientEphemeralStorage),
        ] {
            if !ok {
                diag.record(reason);
            }
        }
        for s in extra.scalars.iter().filter(|s| !scalar(*s)) {
            diag.record_scalar(s.0);
        }
        diag.mark_failed(Plugin::DynamicResources);
    }
    fits
}
