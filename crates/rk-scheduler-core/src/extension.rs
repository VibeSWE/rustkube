//! Statically dispatched out-of-kernel Filter / Score extension point.
//!
//! The kernel stays zero-dependency: plugins whose state lives outside the
//! interned [`crate::ClusterSnapshot`] (Track 09 `VolumeBinding` /
//! `NodeVolumeLimits`, driven by `rk-scheduler` over `rk-volume-binding`)
//! plug in through a generic [`NodeExtension`] passed to
//! [`crate::GenericScheduler::schedule_pod_with`]. The call is monomorphized
//! (no `&dyn` per node); [`crate::GenericScheduler::schedule_pod`] uses
//! [`NoExtension`], whose inactive `filter` / `score` compile away, so the
//! zero-allocation hot path is unchanged.

use crate::diagnosis::FailReason;
use crate::info::ResourceVec;
use crate::snapshot::NodeId;

/// Extension Filter verdict: a set of [`FailReason`]s (empty = feasible).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct ExtVerdict(u32);

const _: () = assert!(core::mem::size_of::<ExtVerdict>() == 4);
const _: () = assert!(FailReason::ALL.len() <= 32);

impl ExtVerdict {
    /// Feasible.
    pub const PASS: Self = Self(0);

    /// Verdict failing with `reason`.
    #[must_use]
    pub const fn fail(reason: FailReason) -> Self {
        Self(1 << (reason as u8))
    }

    /// Adds `reason`.
    #[must_use]
    pub const fn with(self, reason: FailReason) -> Self {
        Self(self.0 | (1 << (reason as u8)))
    }

    /// `true` when feasible.
    #[must_use]
    pub const fn is_pass(self) -> bool {
        self.0 == 0
    }

    /// Reasons, in [`FailReason`] order.
    pub fn reasons(self) -> impl Iterator<Item = FailReason> {
        FailReason::ALL
            .into_iter()
            .filter(move |r| self.0 & (1 << (*r as u8)) != 0)
    }
}

/// Out-of-kernel plugin(s) evaluated inside the scheduling cycle.
///
/// `filter` runs for every node that passed `NodeResourcesFit` (upstream
/// default-profile position of `NodeVolumeLimits` / `VolumeBinding`) and
/// before `PodTopologySpread` / `InterPodAffinity`; with nominated pods it
/// runs once per pass, so implementations should memoize per node. `score`
/// returns the already-weighted contribution added to a feasible node's
/// total (only when scoring runs, i.e. more than one feasible node).
pub trait NodeExtension {
    /// `false` skips the extension for this cycle (upstream PreFilter `Skip`).
    fn active(&self) -> bool;

    /// Filter verdict for `node` (`name` is its node name).
    fn filter(&mut self, node: NodeId, name: &str) -> ExtVerdict;

    /// Filter verdict for `node` during preemption simulation when the pods
    /// with UIDs in `removed_pod_uids` are hypothetically removed from `node`.
    ///
    /// Default implementation delegates to [`Self::filter`]; plugins whose
    /// feasibility depends on pods occupying resources on the node (e.g. CSI
    /// volume limits) override this to account for resources freed by
    /// `removed_pod_uids`.
    fn filter_without_pods(
        &mut self,
        node: NodeId,
        name: &str,
        _removed_pod_uids: &[&str],
    ) -> ExtVerdict {
        self.filter(node, name)
    }

    /// Late-stage Filter verdict evaluated AFTER `PodTopologySpread` and
    /// `InterPodAffinity` (upstream default-profile position of
    /// `DynamicResources`, immediately before `DefaultPreemption`).
    #[inline]
    fn filter_late(&mut self, _node: NodeId, _name: &str) -> ExtVerdict {
        ExtVerdict::PASS
    }

    /// Late-stage Filter verdict during preemption simulation when
    /// `removed_pod_uids` are hypothetically removed from `node`.
    ///
    /// Default delegates to [`Self::filter_late`] (`DynamicResources` never
    /// frees devices when pods are hypothetically removed).
    #[inline]
    fn filter_late_without_pods(
        &mut self,
        node: NodeId,
        name: &str,
        _removed_pod_uids: &[&str],
    ) -> ExtVerdict {
        self.filter_late(node, name)
    }

    /// Node allocatable resources that the pod uses on `node` on top of its
    /// own requests, through the devices the last passing
    /// [`Self::filter_late`] picked there (`DRANodeAllocatableResources`,
    /// the pod-level `status.extraNodeAllocatableResources` entry). The
    /// kernel checks them against the node's free capacity and counts them
    /// in the `NodeResourcesFit` / `NodeResourcesBalancedAllocation` scores.
    #[inline]
    fn extra_requests(&self, _node: NodeId) -> Option<&ResourceVec> {
        None
    }

    /// `true` when scalar resource `name` is backed by a DRA `DeviceClass`
    /// mapping (explicit `spec.extendedResourceName` or implicit
    /// `deviceclass.resource.kubernetes.io/<class>`) and should be delegated
    /// from `NodeResourcesFit` to `DynamicResources` when the node has zero
    /// allocatable for it (upstream `shouldDelegateResourceToDRA`).
    #[inline]
    fn is_dra_extended_resource(&self, _name: &str) -> bool {
        false
    }

    /// Called once before [`Self::score`] with every feasible node's
    /// [`NodeId::index`] (so a plugin can normalize its raw scores across the
    /// feasible set, like upstream `NormalizeScore`).
    fn prepare_score(&mut self, _feasible_node_indices: &[u32]) {}

    /// Weighted score contribution for a feasible `node`.
    fn score(&mut self, _node: NodeId, _name: &str) -> i64 {
        0
    }

    /// Takes the dynamic failure detail of the most recent failed Filter
    /// verdict on `node` (e.g. `<driver> CSI driver is not installed on the
    /// node`). Called only after a rejecting verdict, so a feasible node's
    /// hot path never invokes it and stays allocation-free.
    #[inline]
    fn take_failure_detail(&mut self, _node: NodeId, _name: &str) -> Option<String> {
        None
    }
}

/// The empty extension (plain kernel cycle).
#[derive(Copy, Clone, Debug, Default)]
pub struct NoExtension;

impl NodeExtension for NoExtension {
    #[inline]
    fn active(&self) -> bool {
        false
    }

    #[inline]
    fn filter(&mut self, _node: NodeId, _name: &str) -> ExtVerdict {
        ExtVerdict::PASS
    }
}
