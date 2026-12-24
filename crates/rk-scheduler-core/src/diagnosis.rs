//! Plugin identities, upstream-exact failure reasons and the per-cycle
//! [`Diagnosis`] histogram behind `0/N nodes are available: ...`.

use crate::intern::{Interner, Sym};

/// Built-in plugins in upstream default-profile Filter order.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum Plugin {
    /// `NodeName`.
    NodeName = 0,
    /// `NodeUnschedulable`.
    NodeUnschedulable = 1,
    /// `TaintToleration`.
    TaintToleration = 2,
    /// `NodeAffinity`.
    NodeAffinity = 3,
    /// `NodePorts`.
    NodePorts = 4,
    /// `NodeResourcesFit`.
    NodeResourcesFit = 5,
    /// `PodTopologySpread`.
    PodTopologySpread = 6,
    /// `InterPodAffinity`.
    InterPodAffinity = 7,
    /// `VolumeBinding` (out-of-kernel [`crate::NodeExtension`]).
    VolumeBinding = 8,
    /// `NodeVolumeLimits` (CSI `allocatable.count`, out-of-kernel
    /// [`crate::NodeExtension`]).
    NodeVolumeLimits = 9,
    /// `DynamicResources` (DRA `resource.k8s.io/v1`, out-of-kernel
    /// [`crate::NodeExtension`]).
    DynamicResources = 10,
}

impl Plugin {
    /// All plugins in Filter order (upstream default profile:
    /// `NodeResourcesFit`, `NodeVolumeLimits`, `VolumeBinding`,
    /// `DynamicResources`, `PodTopologySpread`, `InterPodAffinity`).
    pub const ALL: [Self; 11] = [
        Self::NodeName,
        Self::NodeUnschedulable,
        Self::TaintToleration,
        Self::NodeAffinity,
        Self::NodePorts,
        Self::NodeResourcesFit,
        Self::NodeVolumeLimits,
        Self::VolumeBinding,
        Self::DynamicResources,
        Self::PodTopologySpread,
        Self::InterPodAffinity,
    ];

    /// Upstream plugin name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NodeName => "NodeName",
            Self::NodeUnschedulable => "NodeUnschedulable",
            Self::TaintToleration => "TaintToleration",
            Self::NodeAffinity => "NodeAffinity",
            Self::NodePorts => "NodePorts",
            Self::NodeResourcesFit => "NodeResourcesFit",
            Self::PodTopologySpread => "PodTopologySpread",
            Self::InterPodAffinity => "InterPodAffinity",
            Self::VolumeBinding => "VolumeBinding",
            Self::NodeVolumeLimits => "NodeVolumeLimits",
            Self::DynamicResources => "DynamicResources",
        }
    }

    #[inline]
    const fn bit(self) -> u16 {
        1 << (self as u8)
    }
}

/// Bit set of [`Plugin`]s (`Diagnosis.UnschedulablePlugins`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct PluginSet(u16);

const _: () = assert!(core::mem::size_of::<PluginSet>() == 2);

impl PluginSet {
    /// Empty set.
    pub const EMPTY: Self = Self(0);

    /// Inserts a plugin.
    #[inline]
    pub fn insert(&mut self, p: Plugin) {
        self.0 |= p.bit();
    }

    /// Membership.
    #[inline]
    #[must_use]
    pub const fn contains(self, p: Plugin) -> bool {
        self.0 & p.bit() != 0
    }

    /// `true` when empty.
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Raw bits.
    #[inline]
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Plugins in the set, Filter order.
    pub fn iter(self) -> impl Iterator<Item = Plugin> {
        Plugin::ALL.into_iter().filter(move |p| self.contains(*p))
    }

    /// Builds a set from plugins.
    #[must_use]
    pub fn of(plugins: &[Plugin]) -> Self {
        let mut s = Self::EMPTY;
        for &p in plugins {
            s.insert(p);
        }
        s
    }
}

/// Upstream filter failure reasons (scalar `Insufficient <name>` reasons are
/// tracked separately by resource symbol).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum FailReason {
    /// `nodename.ErrReason`.
    NodeNameMismatch = 0,
    /// `nodeunschedulable.ErrReasonUnschedulable`.
    NodeUnschedulable = 1,
    /// `TaintToleration` filter.
    UntoleratedTaint = 2,
    /// `nodeaffinity.ErrReasonPod`.
    NodeAffinityMismatch = 3,
    /// `nodeports.ErrReason`.
    NodePortsConflict = 4,
    /// `Too many pods`.
    TooManyPods = 5,
    /// `Insufficient cpu`.
    InsufficientCpu = 6,
    /// `Insufficient memory`.
    InsufficientMemory = 7,
    /// `Insufficient ephemeral-storage`.
    InsufficientEphemeralStorage = 8,
    /// `podtopologyspread.ErrReasonNodeLabelNotMatch`.
    SpreadMissingLabel = 9,
    /// `podtopologyspread.ErrReasonConstraintsNotMatch`.
    SpreadConstraintsNotMatch = 10,
    /// `interpodaffinity.ErrReasonAffinityRulesNotMatch`.
    AffinityRulesNotMatch = 11,
    /// `interpodaffinity.ErrReasonAntiAffinityRulesNotMatch`.
    AntiAffinityRulesNotMatch = 12,
    /// `interpodaffinity.ErrReasonExistingAntiAffinityRulesNotMatch`.
    ExistingAntiAffinityRulesNotMatch = 13,
    /// `volumebinding.ErrReasonNodeConflict`.
    VolumeNodeConflict = 14,
    /// `volumebinding.ErrReasonBindConflict`.
    VolumeBindConflict = 15,
    /// `volumebinding.ErrReasonNotEnoughSpace`.
    VolumeNotEnoughSpace = 16,
    /// `volumebinding.ErrReasonPVNotExist`.
    VolumePvNotExist = 17,
    /// `nodevolumelimits.ErrReasonMaxVolumeCountExceeded`.
    MaxVolumeCountExceeded = 18,
    /// `dynamicresources`: referenced `ResourceClaim` missing or terminating.
    DraClaimNotFound = 19,
    /// `dynamicresources`: already-allocated claim's `nodeSelector` does not match node.
    DraNodeMismatch = 20,
    /// `dynamicresources`: cannot allocate dynamic resources on node.
    DraCannotAllocate = 21,
    /// `dynamicresources`: allocated claim's `status.reservedFor` is at capacity.
    DraReservedForFull = 22,
    /// `dynamicresources`: an allocated claim's device binding failed
    /// (`bindingFailureConditions`) or timed out waiting for its
    /// `bindingConditions` (upstream `resourceclaim not available on the
    /// node`).
    DraClaimNotAvailable = 23,
    /// `dynamicresources`: a `/status` write of this scheduler on the claim
    /// has an unknown outcome and is still being settled / rolled back.
    DraClaimWriteUnsettled = 24,
    /// `dynamicresources`: a `resourceClaimTemplateName` slot of the pod is
    /// not published in `pod.status.resourceClaimStatuses` yet (upstream
    /// `resourceclaim.ErrClaimNotFound`).
    DraClaimNotCreated = 25,
    /// `volumerestrictions`: `ReadWriteOncePod` PVC already used by another pod.
    VolumeConflict = 26,
    /// `nodevolumelimits/csi.go`: a CSI driver with
    /// `preventPodSchedulingIfMissing` is not installed on the node (the
    /// dynamic detail is `<driver> CSI driver is not installed on the node`).
    CsiDriverNotInstalled = 27,
    /// `dynamicresources` (`DRANodeAllocatableResources`): the pod's devices
    /// use node allocatable resources that it cannot have on this node (the
    /// dynamic detail says why).
    DraNodeAllocatable = 28,
}

const REASON_COUNT: usize = 29;

impl FailReason {
    /// All reasons.
    pub const ALL: [Self; REASON_COUNT] = [
        Self::NodeNameMismatch,
        Self::NodeUnschedulable,
        Self::UntoleratedTaint,
        Self::NodeAffinityMismatch,
        Self::NodePortsConflict,
        Self::TooManyPods,
        Self::InsufficientCpu,
        Self::InsufficientMemory,
        Self::InsufficientEphemeralStorage,
        Self::SpreadMissingLabel,
        Self::SpreadConstraintsNotMatch,
        Self::AffinityRulesNotMatch,
        Self::AntiAffinityRulesNotMatch,
        Self::ExistingAntiAffinityRulesNotMatch,
        Self::VolumeNodeConflict,
        Self::VolumeBindConflict,
        Self::VolumeNotEnoughSpace,
        Self::VolumePvNotExist,
        Self::MaxVolumeCountExceeded,
        Self::DraClaimNotFound,
        Self::DraNodeMismatch,
        Self::DraCannotAllocate,
        Self::DraReservedForFull,
        Self::DraClaimNotAvailable,
        Self::DraClaimWriteUnsettled,
        Self::DraClaimNotCreated,
        Self::VolumeConflict,
        Self::CsiDriverNotInstalled,
        Self::DraNodeAllocatable,
    ];

    /// Upstream status reason string.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::NodeNameMismatch => "node(s) didn't match the requested node name",
            Self::NodeUnschedulable => "node(s) were unschedulable",
            Self::UntoleratedTaint => "node(s) had untolerated taint(s)",
            Self::NodeAffinityMismatch => "node(s) didn't match Pod's node affinity/selector",
            Self::NodePortsConflict => "node(s) didn't have free ports for the requested pod ports",
            Self::TooManyPods => "Too many pods",
            Self::InsufficientCpu => "Insufficient cpu",
            Self::InsufficientMemory => "Insufficient memory",
            Self::InsufficientEphemeralStorage => "Insufficient ephemeral-storage",
            Self::SpreadMissingLabel => {
                "node(s) didn't match pod topology spread constraints (missing required label)"
            }
            Self::SpreadConstraintsNotMatch => {
                "node(s) didn't match pod topology spread constraints"
            }
            Self::AffinityRulesNotMatch => "node(s) didn't match pod affinity rules",
            Self::AntiAffinityRulesNotMatch => "node(s) didn't match pod anti-affinity rules",
            Self::ExistingAntiAffinityRulesNotMatch => {
                "node(s) didn't satisfy existing pods anti-affinity rules"
            }
            Self::VolumeNodeConflict => "node(s) had volume node affinity conflict",
            Self::VolumeBindConflict => "node(s) didn't find available persistent volumes to bind",
            Self::VolumeNotEnoughSpace => "node(s) did not have enough free storage",
            Self::VolumePvNotExist => {
                "node(s) unavailable due to one or more pvc(s) bound to non-existent pv(s)"
            }
            Self::MaxVolumeCountExceeded => "node(s) exceed max volume count",
            Self::DraClaimNotFound => "cannot allocate dynamic resources: resource claim not found",
            Self::DraNodeMismatch => "node(s) didn't match allocated resource claim node selector",
            Self::DraCannotAllocate => "cannot allocate dynamic resources",
            Self::DraReservedForFull => "resource claim reservedFor is full",
            Self::DraClaimNotAvailable => "resourceclaim not available on the node",
            Self::DraClaimWriteUnsettled => {
                "resource claim has a status write whose outcome is still being settled"
            }
            Self::DraClaimNotCreated => "ResourceClaim not created yet",
            Self::VolumeConflict => "node(s) have volume that is already mounted by another pod",
            Self::CsiDriverNotInstalled => "CSI driver is not installed on the node",
            Self::DraNodeAllocatable => {
                "node allocatable resource claim cannot be used on the node"
            }
        }
    }

    /// Plugin that produces this reason.
    #[must_use]
    pub const fn plugin(self) -> Plugin {
        match self {
            Self::NodeNameMismatch => Plugin::NodeName,
            Self::NodeUnschedulable => Plugin::NodeUnschedulable,
            Self::UntoleratedTaint => Plugin::TaintToleration,
            Self::NodeAffinityMismatch => Plugin::NodeAffinity,
            Self::NodePortsConflict => Plugin::NodePorts,
            Self::TooManyPods
            | Self::InsufficientCpu
            | Self::InsufficientMemory
            | Self::InsufficientEphemeralStorage => Plugin::NodeResourcesFit,
            Self::SpreadMissingLabel | Self::SpreadConstraintsNotMatch => Plugin::PodTopologySpread,
            Self::AffinityRulesNotMatch
            | Self::AntiAffinityRulesNotMatch
            | Self::ExistingAntiAffinityRulesNotMatch => Plugin::InterPodAffinity,
            Self::VolumeNodeConflict
            | Self::VolumeBindConflict
            | Self::VolumeNotEnoughSpace
            | Self::VolumePvNotExist
            | Self::VolumeConflict => Plugin::VolumeBinding,
            Self::MaxVolumeCountExceeded | Self::CsiDriverNotInstalled => Plugin::NodeVolumeLimits,
            Self::DraClaimNotFound
            | Self::DraNodeMismatch
            | Self::DraCannotAllocate
            | Self::DraReservedForFull
            | Self::DraClaimNotAvailable
            | Self::DraClaimWriteUnsettled
            | Self::DraClaimNotCreated
            | Self::DraNodeAllocatable => Plugin::DynamicResources,
        }
    }
}

/// Upstream `ErrNoNodesAvailable`.
pub const ERR_NO_NODES_AVAILABLE: &str = "no nodes available to schedule pods";

/// Upstream `nodeaffinity.errReasonConflict` (PreFilter rejection when every
/// required term pins conflicting `metadata.name` values).
pub const ERR_REASON_NODE_AFFINITY_CONFLICT: &str = "pod affinity terms conflict";

/// Structured per-cycle failure breakdown (`framework.Diagnosis`).
#[derive(Clone, Debug, Default)]
pub struct Diagnosis {
    counts: [u32; REASON_COUNT],
    scalar_counts: Vec<(Sym, u32)>,
    /// Failure-only dynamic reasons (e.g. `<driver> CSI driver is not
    /// installed on the node`), with per-reason node counts. Never touched
    /// on the feasible hot path (zero allocations).
    dynamic_reasons: Vec<(String, u32)>,
    failed: PluginSet,
    num_all_nodes: u32,
    prefilter_msg: Option<&'static str>,
}

impl Diagnosis {
    pub(crate) fn reset(&mut self, num_all_nodes: u32) {
        self.counts = [0; REASON_COUNT];
        if self.scalar_counts.capacity() * core::mem::size_of::<(Sym, u32)>()
            > crate::cycle::SCRATCH_RETAIN_BYTES
        {
            self.scalar_counts = Vec::new();
        }
        self.scalar_counts.clear();
        if self.dynamic_reasons.capacity() * core::mem::size_of::<(String, u32)>()
            > crate::cycle::SCRATCH_RETAIN_BYTES
        {
            self.dynamic_reasons = Vec::new();
        }
        self.dynamic_reasons.clear();
        self.failed = PluginSet::EMPTY;
        self.num_all_nodes = num_all_nodes;
        self.prefilter_msg = None;
    }

    /// Records an `UnschedulableAndUnresolvable` PreFilter rejection
    /// (`Diagnosis.PreFilterMsg`): every node shares this status.
    pub(crate) fn reject_prefilter(&mut self, plugin: Plugin, msg: &'static str) {
        self.failed.insert(plugin);
        self.prefilter_msg = Some(msg);
    }

    /// PreFilter rejection message (`Diagnosis.PreFilterMsg`), if any.
    #[must_use]
    pub fn prefilter_message(&self) -> Option<&'static str> {
        self.prefilter_msg
    }

    #[inline]
    pub(crate) fn record(&mut self, reason: FailReason) {
        if let Some(c) = self.counts.get_mut(reason as usize) {
            *c += 1;
        }
        self.failed.insert(reason.plugin());
    }

    /// Records every reason of an extension verdict (upstream appends each
    /// `Status` reason to the per-node histogram).
    #[inline]
    pub(crate) fn record_verdict(&mut self, verdict: crate::extension::ExtVerdict) {
        for r in verdict.reasons() {
            self.record(r);
        }
    }

    /// Records every reason of an extension verdict and, on a failure, its
    /// optional dynamic detail (one entry per distinct message).
    #[inline]
    pub(crate) fn record_verdict_detail(
        &mut self,
        verdict: crate::extension::ExtVerdict,
        detail: Option<String>,
    ) {
        self.record_verdict(verdict);
        if let Some(msg) = detail {
            self.record_text(msg);
        }
    }

    /// Records a dynamic reason text of one node.
    pub(crate) fn record_text(&mut self, msg: String) {
        if let Some(e) = self.dynamic_reasons.iter_mut().find(|(m, _)| *m == msg) {
            e.1 += 1;
        } else {
            // PERF-ALLOW(hot-loop-alloc): failure-only dynamic reason text.
            self.dynamic_reasons.push((msg, 1));
        }
    }

    /// Adds `plugin` to the rejecting plugins of a reason that another
    /// plugin shares.
    #[inline]
    pub(crate) fn mark_failed(&mut self, plugin: Plugin) {
        self.failed.insert(plugin);
    }

    #[inline]
    pub(crate) fn record_scalar(&mut self, name: Sym) {
        if let Some(e) = self.scalar_counts.iter_mut().find(|(n, _)| *n == name) {
            e.1 += 1;
        } else {
            self.scalar_counts.push((name, 1));
        }
        self.failed.insert(Plugin::NodeResourcesFit);
    }

    /// Nodes failing with `reason`.
    #[must_use]
    pub fn count(&self, reason: FailReason) -> u32 {
        self.counts.get(reason as usize).copied().unwrap_or(0)
    }

    /// Nodes failing with `Insufficient <name>` for scalar resource `name`.
    #[must_use]
    pub fn scalar_count(&self, name: Sym) -> u32 {
        self.scalar_counts
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |&(_, c)| c)
    }

    /// Plugins that rejected at least one node (`UnschedulablePlugins`).
    #[must_use]
    pub fn failed_plugins(&self) -> PluginSet {
        self.failed
    }

    /// `NumAllNodes`.
    #[must_use]
    pub fn num_all_nodes(&self) -> u32 {
        self.num_all_nodes
    }

    /// `(reason, node count)` histogram (cold, allocating).
    #[must_use]
    pub fn reasons(&self, interner: &Interner) -> Vec<(String, u32)> {
        // These reasons always come with a dynamic detail that replaces them.
        let detailed = |r: FailReason| {
            matches!(
                r,
                FailReason::CsiDriverNotInstalled | FailReason::DraNodeAllocatable
            ) && !self.dynamic_reasons.is_empty()
        };
        let mut out: Vec<(String, u32)> = FailReason::ALL
            .iter()
            .filter_map(|&r| {
                let c = self.count(r);
                if c == 0 || detailed(r) {
                    return None;
                }
                Some((r.message().to_owned(), c))
            })
            .collect();
        out.extend(self.dynamic_reasons.iter().cloned());
        out.extend(
            self.scalar_counts
                .iter()
                .map(|&(n, c)| (format!("Insufficient {}", interner.resolve(n)), c)),
        );
        out
    }

    /// Upstream `FitError.Error()`:
    /// `0/N nodes are available: <count> <reason>, ... .` with the
    /// `"<count> <reason>"` strings sorted lexicographically.
    #[must_use]
    pub fn message(&self, interner: &Interner) -> String {
        if self.num_all_nodes == 0 {
            return ERR_NO_NODES_AVAILABLE.to_owned();
        }
        if let Some(pre) = self.prefilter_msg {
            // `FitError.Error()`: PreFilter messages replace the histogram.
            return format!("0/{} nodes are available: {pre}.", self.num_all_nodes);
        }
        let mut parts: Vec<String> = self
            .reasons(interner)
            .into_iter()
            .map(|(r, c)| format!("{c} {r}"))
            .collect();
        parts.sort();
        let mut msg = format!("0/{} nodes are available:", self.num_all_nodes);
        if !parts.is_empty() {
            msg.push(' ');
            msg.push_str(&parts.join(", "));
            msg.push('.');
        }
        msg
    }
}
