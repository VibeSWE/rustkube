//! Node IPAM: one non-overlapping `spec.podCIDR` block per Node, carved
//! from the cluster pod CIDR (`--pod-cidr`) in `--node-cidr-mask-size`
//! blocks (upstream kube-controller-manager `--allocate-node-cidrs` with
//! the range allocator; default `/24` for IPv4).
//!
//! The node controller ([`crate::controllers::run_node_controller_with_join`],
//! leader-only in HA) owns one [`SharedIpam`] per run (per Lease term in
//! HA), shared with the server's own Node claim. F-326 D8: there is ONE
//! allocator and every allocation runs alone
//! ([`SharedIpam::begin_allocation`]): it takes the allocator's turn
//! before its LIST and keeps it through its reservation and the outcome of
//! the write carrying it. Occupancy is never maintained incrementally:
//! each allocation replaces it from one fresh, complete LIST of all Nodes
//! ([`AllocationGuard::refresh`]) whose `resourceVersion` must never go
//! back (an older LIST is re-LISTed, never applied). Every Node counts,
//! whatever its membership, cordon or lease state, and every IPv4 range it
//! names counts (scalar, each list entry, inconsistent fields, each masked
//! to its network, [`node_ipv4_claims`]). Informer delivery never changes
//! the allocator: it only reports ([`NodeCidrAllocator::report_snapshot`]).
//!
//! The blocks this allocator handed out that no snapshot shows yet stay
//! reserved. F-326 D9, as upstream retains an allocation whose Node update
//! failed for an unknown reason
//! (`pkg/controller/nodeipam/ipam/range_allocator.go:437-451`, v1.37.3):
//! a Node has at most ONE outstanding write. It is released only on a
//! DEFINITE non-commit ([`WriteOutcome::Rejected`]: `409`, a `4xx`
//! validation or authorization refusal). An ambiguous result
//! ([`WriteOutcome::Uncertain`]: `504` / `UncertainWrite`, a timeout, a
//! transport error) keeps its block reserved for that Node, and the Node
//! is NOT written again (F-326 D13/D14): it is settled when a snapshot
//! shows the Node naming a range, or changed (or gone) without one, or by
//! a FENCE ([`Assignment::Fence`]): an update of the Node that names no
//! range, preconditioned on the `resourceVersion` the old write was
//! preconditioned on. Stores apply an update by compare-and-swap on that
//! `resourceVersion` (`ExpectRev::Exact`), so at most one of the two can
//! commit: once the fence commits, the old write never can, its block is
//! freed and the Node is recomputed from a fresh snapshot that checks
//! every holder. A refused fence frees nothing. D19: a fence counts as
//! committed only on EVIDENCE: the `resourceVersion` it returns is greater
//! than the one it was preconditioned on. A success that returns the old
//! `resourceVersion` (an identical update the API server elides without a
//! store write, or one admission turned back into the stored object)
//! proves nothing, so the write stays pending until a snapshot settles it.
//! Each fence writes a value the Node does not carry yet
//! ([`AllocationGuard::fence_value`]), so it is never identical by
//! construction. In HA a new Lease term
//! starts a new allocator, and the old term's writes are fenced at the
//! store (`lease_fence`). The controller writes the target Node from its
//! allocation's snapshot under that `resourceVersion`; a conflict
//! recomputes from a new snapshot. A Node naming no range gets the lowest
//! free block. A block is reused only after every Node naming it is gone.
//! Overlapping or exhausted assignments are queued as [`IpamReport`]s
//! (logged and posted as Node Events by the controller loop), never
//! silently fixed: `spec.podCIDRs` is set-once.
//!
//! Residual window, as upstream: a THIRD party (an admin, or a kubelet
//! registering with an explicit `--pod-cidr`) that writes a range onto
//! another Node after the controller's snapshot and before its write is
//! not seen by that allocation. Upstream's range allocator has the same
//! window: it picks from its in-memory set and patches only the target
//! Node (`pkg/controller/nodeipam/ipam/range_allocator.go:316-336` and
//! `:391-436`, v1.37.3), and its occupy step silently accepts an
//! overlapping existing range (`:290-310`). Here the next snapshot reports
//! such an overlap on both Nodes ([`REASON_POD_CIDR_OVERLAP`]), the managed
//! network refuses the ambiguous range ([`NodeCidrAllocator::claim_problem`],
//! [`crate::node_network::own_block_problem`]), and neither list is undone.
//! In HA, a leader that lost its term between snapshot and write cannot
//! commit: every write is fenced on the Lease at the store
//! (`lease_fence`).
//!
//! F-131: a Node holding more than one block (a release before node IPAM
//! stored the whole cluster pod CIDR on the server's own Node) is never
//! narrowed or reassigned here: `spec.podCIDR` is set-once and its pods may
//! hold addresses anywhere in it. Expansion is refused instead: nodes
//! that find no free block get a `CIDRNotAvailable` report naming the
//! holder and the workload-safe steps to re-register it with one block
//! ([`legacy_pod_cidr_steps`]), and the server logs the same at start
//! ([`NodeCidrAllocator::multi_block_hint`]).
//!
//! F-326 D2: ONE routing rule everywhere ([`node_primary_pod_cidr`],
//! shared with the kubelet's adoption check): a Node's primary pod CIDR
//! is `spec.podCIDRs[0]`, else `spec.podCIDR`. A Node imported from
//! another distribution may carry the dual-stack list alone; the list is
//! never rewritten, and only a Node with NEITHER field gets a block. The
//! routing primary is kept separate from the collision set (every named
//! IPv4 range). Both fields set but disagreeing is refused for that Node
//! alone ([`REASON_POD_CIDR_INCONSISTENT`]), never repaired.
//!
//! The server's own Node claims its block after the controller's initial
//! pass, through the same turn and a fresh snapshot, so on a fresh cluster
//! it is the first block (`10.244.0.0/24`), where the old single-node
//! host-local range handed out its first addresses. F-326 D15/D18: that
//! block (claimed fresh, or the primary an existing Node names) is PINNED
//! for as long as the embedded kubelet may create or re-create its Node
//! with it ([`AllocationGuard::pin`]), whatever snapshots show (the Node
//! observed, or deleted), and released only when that kubelet is withheld,
//! abandoned or stopped ([`AllocationGuard::unpin`]), which requeues the
//! Nodes waiting for a block.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::{Event, EventSource, Node, ObjectReference};
use rk_client_api::{
    ClientError, CreateOptions, ListOptions, NamespaceScope, RequestContext, RkClient,
};
use rk_controller_manager::Kube;

use crate::config::Ipv4Cidr;
use crate::pod_cidr_migration::{self as migration, DaemonSetScan};

/// Default `--node-cidr-mask-size` for IPv4 (upstream default `/24`).
pub const DEFAULT_NODE_CIDR_MASK: u8 = 24;
/// Largest accepted node block prefix (a `/30` still holds two pod IPs).
pub const MAX_NODE_CIDR_MASK: u8 = 30;
/// Event reason: no free block for a Node (upstream `CIDRNotAvailable`).
pub const REASON_CIDR_NOT_AVAILABLE: &str = "CIDRNotAvailable";
/// Event reason: a Node's `spec.podCIDR` overlaps another Node's.
pub const REASON_POD_CIDR_OVERLAP: &str = "PodCIDROverlap";
/// Event reason (F-326 D2): a Node's `spec.podCIDR` and `spec.podCIDRs[0]`
/// are both set and disagree; the controller refuses that Node.
pub const REASON_POD_CIDR_INCONSISTENT: &str = "PodCIDRInconsistent";

/// F-326 D2: the primary pod CIDR of `node`, by the one rule the kubelet's
/// adoption check uses too ([`rk_kubelet::node::stored_primary_pod_cidr`]):
/// `spec.podCIDRs[0]` (the list may be populated alone), else
/// `spec.podCIDR`; `Ok(None)` when neither is set.
///
/// # Errors
/// The disagreeing `(spec.podCIDR, spec.podCIDRs[0])` when both are set.
pub fn node_primary_pod_cidr(node: &Node) -> Result<Option<&str>, (&str, &str)> {
    rk_kubelet::node::stored_primary_pod_cidr(node)
}

/// F-326 D7: `s` as an IPv4 network for OCCUPANCY and collision checks:
/// any valid IPv4 `address/prefix`, masked to its network
/// (`10.244.0.7/24` occupies `10.244.0.0/24`), as upstream parses a Node's
/// CIDR with `ParseCIDRSloppy` before `cidrSet.Occupy`
/// (`pkg/controller/nodeipam/ipam/range_allocator.go:296-306`, v1.37.3).
/// The stored value is never rewritten, and a routing claim still needs
/// the canonical form ([`parse_pod_cidr`]). `None`: not IPv4.
#[must_use]
pub fn ipv4_network(s: &str) -> Option<Ipv4Cidr> {
    let (ip, bits) = s.trim().split_once('/')?;
    let addr: Ipv4Addr = ip.parse().ok()?;
    let prefix: u8 = bits.parse().ok().filter(|p| *p <= 32)?;
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    Some(Ipv4Cidr {
        addr: Ipv4Addr::from(u32::from(addr) & mask),
        prefix,
    })
}

/// F-326 D6/D7: every IPv4 range `node` names, for COLLISION and
/// occupancy (never for routing): each `spec.podCIDRs` entry and
/// `spec.podCIDR`, whether or not they agree, masked ([`ipv4_network`]),
/// deduplicated, in field order.
#[must_use]
pub fn node_ipv4_claims(node: &Node) -> Vec<Ipv4Cidr> {
    let mut out: Vec<Ipv4Cidr> = Vec::new();
    let fields = node
        .spec
        .pod_cidrs
        .iter()
        .chain(core::iter::once(&node.spec.pod_cidr));
    for net in fields.filter_map(|c| ipv4_network(c)) {
        if !out.contains(&net) {
            out.push(net);
        }
    }
    out
}

/// The cluster pod CIDR and the per-Node block size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeCidrPolicy {
    /// Cluster pod CIDR (`--pod-cidr`).
    pub cluster: Ipv4Cidr,
    /// Per-Node block prefix length (`--node-cidr-mask-size`).
    pub mask: u8,
}

impl NodeCidrPolicy {
    /// `mask` must lie in `cluster.prefix..=`[`MAX_NODE_CIDR_MASK`].
    ///
    /// # Errors
    /// A human-readable message for an invalid combination.
    pub fn new(cluster: Ipv4Cidr, mask: u8) -> Result<Self, String> {
        if mask < cluster.prefix || mask > MAX_NODE_CIDR_MASK {
            return Err(format!(
                "--node-cidr-mask-size {mask} must be between the --pod-cidr prefix ({}) and \
                 {MAX_NODE_CIDR_MASK}",
                cluster.prefix
            ));
        }
        Ok(Self { cluster, mask })
    }

    /// The default block size for `cluster`: `/24`, or the cluster prefix
    /// itself when the cluster CIDR is smaller than a `/24`.
    #[must_use]
    pub fn default_mask(cluster: Ipv4Cidr) -> u8 {
        DEFAULT_NODE_CIDR_MASK.max(cluster.prefix)
    }

    /// Number of blocks (`2^(mask - prefix)`, at most `2^30`).
    #[must_use]
    pub fn blocks(self) -> u64 {
        1u64 << (self.mask - self.cluster.prefix)
    }

    fn host_bits(self) -> u32 {
        32 - u32::from(self.mask)
    }

    /// Block number `idx` (caller keeps `idx < blocks()`).
    #[must_use]
    pub fn block(self, idx: u32) -> Ipv4Cidr {
        let base = u64::from(u32::from(self.cluster.addr));
        let addr = base + (u64::from(idx) << self.host_bits());
        Ipv4Cidr {
            addr: Ipv4Addr::from(u32::try_from(addr).unwrap_or(u32::MAX)),
            prefix: self.mask,
        }
    }

    /// Inclusive block-index span of the blocks `c` touches inside the
    /// cluster CIDR (`None`: disjoint from it).
    #[must_use]
    pub fn span(self, c: Ipv4Cidr) -> Option<(u32, u32)> {
        let (cs, ce) = range(self.cluster);
        let (s, e) = range(c);
        let (lo, hi) = (s.max(cs), e.min(ce));
        if lo > hi {
            return None;
        }
        let first = u32::try_from((lo - cs) >> self.host_bits()).ok()?;
        let last = u32::try_from((hi - cs) >> self.host_bits()).ok()?;
        Some((first, last))
    }
}

/// `[first, last]` addresses of `c` as `u64`.
fn range(c: Ipv4Cidr) -> (u64, u64) {
    let start = u64::from(u32::from(c.addr));
    let size = 1u64 << (32 - u32::from(c.prefix.min(32)));
    (start, start + size - 1)
}

/// Parses a Node `spec.podCIDR` as an IPv4 CIDR (host bits must be zero).
#[must_use]
pub fn parse_pod_cidr(s: &str) -> Option<Ipv4Cidr> {
    s.parse::<Ipv4Cidr>().ok()
}

/// What [`NodeCidrAllocator::observe`] found for a Node's `spec.podCIDR`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Observe {
    /// Recorded (or already recorded) with no overlap.
    Held,
    /// Not an IPv4 CIDR or outside the cluster pod CIDR: nothing reserved.
    Outside,
    /// Recorded, but it overlaps blocks of these other Nodes.
    Overlap(Vec<String>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Held {
    cidr: String,
    span: Option<(u32, u32)>,
}

/// A problem for the controller loop to log and post as a Node Event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IpamReport {
    /// Node name.
    pub node: String,
    /// [`REASON_CIDR_NOT_AVAILABLE`], [`REASON_POD_CIDR_OVERLAP`] or
    /// [`REASON_POD_CIDR_INCONSISTENT`].
    pub reason: &'static str,
    /// Actionable message.
    pub message: String,
    /// F-223: the legacy multi-block holder whose re-registration steps
    /// the message carries (the controller re-renders them with the
    /// tolerating DaemonSets it finds, [`no_free_block_legacy_message`]).
    pub migration: Option<LegacyHolder>,
}

/// A Node holding a pre-IPAM multi-block `spec.podCIDR`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyHolder {
    /// Node name.
    pub holder: String,
    /// Its `spec.podCIDR`.
    pub cidr: String,
}

/// What became of the Node write that carried an assignment (F-326 D9).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteOutcome {
    /// Committed: the next snapshot shows it.
    Committed,
    /// Definitely NOT committed: `409 Conflict` or another `4xx` (validation,
    /// authorization, not found), except `408`.
    Rejected,
    /// May still commit: `5xx` (a `504` / `UncertainWrite` whose Raft entry
    /// is still live), `408`, a transport error or a timeout.
    Uncertain,
}

impl WriteOutcome {
    /// Classifies a write result.
    #[must_use]
    pub fn of<T>(res: &Result<T, ClientError>) -> Self {
        match res {
            Ok(_) => Self::Committed,
            Err(e) => Self::of_error(e),
        }
    }

    fn of_error(e: &ClientError) -> Self {
        match e.status_code() {
            Some(c) if (400..500).contains(&c) && c != 408 => Self::Rejected,
            _ => Self::Uncertain,
        }
    }

    /// F-326 D27: classifies the write that carried `cidr` onto a Node at
    /// `target_rv`. A success counts as [`Self::Committed`] only on
    /// evidence: its response advanced the `resourceVersion`
    /// ([`fence_committed`]) AND names exactly `cidr`. A success at the
    /// unchanged `resourceVersion` was elided (nothing applied, nothing in
    /// flight), and a newer Node naming anything else committed without
    /// the block: both are [`Self::Rejected`], so the block is freed now.
    #[must_use]
    pub fn of_assignment(res: Result<&Node, &ClientError>, target_rv: &str, cidr: &str) -> Self {
        match res {
            Ok(n) => {
                let advanced = fence_committed(target_rv, &n.metadata.resource_version);
                let names = n.spec.pod_cidr == cidr && n.spec.pod_cidrs.as_slice() == [cidr];
                if advanced && names {
                    Self::Committed
                } else {
                    Self::Rejected
                }
            }
            Err(e) => Self::of_error(e),
        }
    }
}

/// The ONE outstanding controller write carrying a block for a Node that
/// no authoritative snapshot shows yet (F-326 D9/D13/D14).
#[derive(Clone, Debug, Eq, PartialEq)]
struct Pending {
    held: Held,
    /// The target Node's `resourceVersion` the write was preconditioned on.
    target_rv: String,
    /// `true`: the write committed ([`WriteOutcome::Committed`]) and only
    /// waits for a snapshot to show it. `false`: its outcome is unknown (in
    /// flight, or [`WriteOutcome::Uncertain`]): it may still commit at
    /// `target_rv`, so the Node is never written again until it is settled
    /// ([`Assignment::Fence`]).
    committed: bool,
}

/// What one allocation decided for a Node naming no range
/// ([`AllocationGuard::allocate`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Assignment {
    /// Write this block onto the Node, preconditioned on the snapshot's
    /// `resourceVersion` (recorded as the Node's one outstanding write).
    Write(String),
    /// F-326 D13/D14: an earlier write for this Node may still commit at
    /// this `resourceVersion` (the snapshot still shows the Node at it).
    /// The Node is NOT written again: fence the old write first with an
    /// update preconditioned on this `resourceVersion` that names no range
    /// ([`fence_node`]). Stores apply updates by compare-and-swap on it, so
    /// once the fence commits the old write can never commit:
    /// [`AllocationGuard::fenced`] frees its block and the Node is
    /// recomputed from a fresh snapshot.
    Fence(String),
    /// An earlier write for this Node committed but no snapshot shows it
    /// yet: nothing to write.
    Settling,
    /// Nothing may be written: no free block (reported once), or the
    /// block pinned for the server's own kubelet is now named by another
    /// Node (reported by the snapshot report).
    Unavailable,
}

/// The annotation a fencing update sets ([`Assignment::Fence`]): the
/// `resourceVersion` it fenced and this allocator's fence counter
/// (`<rv>:<n>`, [`AllocationGuard::fence_value`]). Nothing reads it.
pub const FENCE_ANNOTATION: &str = "rustkube.io/pod-cidr-write-fence";

/// F-326 D13/D14/D19: the fencing update of `node` ([`Assignment::Fence`]):
/// `node` as the snapshot showed it at `fenced_rv`, naming no range, with
/// [`FENCE_ANNOTATION`] set to `value` (one the Node does not carry:
/// [`AllocationGuard::fence_value`]). Sent as an update carrying that
/// `resourceVersion`, it commits only if nothing (the old write included)
/// changed the Node since.
#[must_use]
pub fn fence_node(mut node: Node, fenced_rv: &str, value: String) -> Node {
    node.metadata.resource_version = fenced_rv.to_owned();
    node.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(FENCE_ANNOTATION.to_owned(), value);
    node
}

/// F-326 D19: `true` when a fence's response proves it committed: its
/// `resourceVersion` is greater than the fenced one (both revisions).
#[must_use]
pub fn fence_committed(fenced_rv: &str, returned_rv: &str) -> bool {
    match (fenced_rv.parse::<u64>(), returned_rv.parse::<u64>()) {
        (Ok(fenced), Ok(returned)) => returned > fenced,
        _ => false,
    }
}

/// Why a snapshot was not applied ([`NodeCidrAllocator::apply_snapshot`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotError {
    /// Older than the last applied snapshot (a lagging replica): re-LIST.
    Regressed {
        /// The last applied `resourceVersion`.
        applied: u64,
        /// The rejected one.
        got: u64,
    },
    /// Not a numeric `resourceVersion`.
    Unparsable(String),
}

/// Block occupancy for allocation: the last AUTHORITATIVE snapshot plus the
/// outstanding assignments. Only an allocation holding the allocation lock
/// changes it ([`SharedIpam::begin_allocation`]); informer delivery never
/// does (it only reports, [`Self::report_snapshot`]).
///
/// F-326: five parts. `held` is each Node's PRIMARY (routing) range,
/// [`node_primary_pod_cidr`]. `extra` is every other IPv4 span the Node
/// names ([`node_ipv4_claims`]: a secondary list entry, an inconsistent
/// scalar, a non-canonical value masked to its network), part of the
/// collision set but never a routing claim. Both are replaced from scratch
/// by each snapshot, whose `resourceVersion` must never go back
/// ([`SnapshotError::Regressed`]). `pending` is each Node's ONE outstanding
/// controller write that no snapshot shows yet; one leaves only when a
/// snapshot shows its Node naming a range, when its write was definitely
/// rejected ([`WriteOutcome::Rejected`]: an attempt is only ever made for a
/// Node with no unsettled write, so the refusal frees nothing older), when
/// a snapshot shows the target Node changed (or gone) without it, or when
/// a fence proved it can never commit ([`Assignment::Fence`]): the write
/// was preconditioned on the Node's `resourceVersion` and is applied by
/// compare-and-swap (D9/D13/D14). `pins` is the block in the server's own
/// kubelet configuration (D15/D18): held for as long as that kubelet may
/// create or re-create its Node, whatever snapshots show, and released
/// only when the kubelet is withheld, abandoned or stopped
/// ([`AllocationGuard::unpin`]). A block is free only when none of them
/// holds any part of it.
#[derive(Debug)]
pub struct NodeCidrAllocator {
    policy: NodeCidrPolicy,
    held: BTreeMap<String, Held>,
    extra: BTreeMap<String, Vec<(u32, u32)>>,
    pending: BTreeMap<String, Pending>,
    pins: BTreeMap<String, Held>,
    /// Nodes whose `spec.podCIDR` and `spec.podCIDRs[0]` disagree.
    inconsistent: BTreeMap<String, (String, String)>,
    /// `resourceVersion` of the last applied snapshot (`0`: none yet).
    snapshot_rv: u64,
    /// Fences issued by this allocator ([`AllocationGuard::fence_value`]).
    fences: u64,
    /// Problems already reported, per `(Node, reason)`: the Node
    /// incarnation (`metadata.uid`) and message (B2).
    reported: BTreeMap<(String, &'static str), (String, String)>,
    reports: Vec<IpamReport>,
}

impl NodeCidrAllocator {
    /// An empty allocator.
    #[must_use]
    pub fn new(policy: NodeCidrPolicy) -> Self {
        Self {
            policy,
            held: BTreeMap::new(),
            extra: BTreeMap::new(),
            pending: BTreeMap::new(),
            pins: BTreeMap::new(),
            inconsistent: BTreeMap::new(),
            snapshot_rv: 0,
            fences: 0,
            reported: BTreeMap::new(),
            reports: Vec::new(),
        }
    }

    /// The policy.
    #[must_use]
    pub const fn policy(&self) -> NodeCidrPolicy {
        self.policy
    }

    /// The CIDR recorded for `node` (its primary, else an outstanding
    /// write, else its pinned block).
    #[must_use]
    pub fn assigned(&self, node: &str) -> Option<&str> {
        self.claim_of(node).map(|h| h.cidr.as_str())
    }

    fn claim_of(&self, node: &str) -> Option<&Held> {
        self.held
            .get(node)
            .or_else(|| self.pending.get(node).map(|p| &p.held))
            .or_else(|| self.pins.get(node))
    }

    /// The block span `cidr` occupies (masked, [`ipv4_network`]).
    fn span_of(&self, cidr: &str) -> Option<(u32, u32)> {
        ipv4_network(cidr).and_then(|c| self.policy.span(c))
    }

    /// F-326 D3/D4/D6/D7/D8/D9: replaces the snapshot part of the occupancy
    /// with what `nodes` (ONE complete LIST of EVERY Node at `rv`, whatever
    /// their membership, cordon or lease) name, and settles the outstanding
    /// assignments against it. Refused (nothing changes) when `rv` is older
    /// than the last applied snapshot: the caller re-LISTs. `Ok(true)`: a
    /// reserved block was freed without its Node naming it (the Node
    /// changed or is gone: F-326 D23, waiting Nodes are requeued).
    ///
    /// # Errors
    /// [`SnapshotError`].
    fn apply_snapshot(&mut self, nodes: &[Node], rv: &str) -> Result<bool, SnapshotError> {
        let got: u64 = rv
            .parse()
            .map_err(|_e: core::num::ParseIntError| SnapshotError::Unparsable(rv.to_owned()))?;
        if got < self.snapshot_rv {
            return Err(SnapshotError::Regressed {
                applied: self.snapshot_rv,
                got,
            });
        }
        self.held.clear();
        self.extra.clear();
        self.inconsistent.clear();
        let mut seen: BTreeMap<&str, (bool, &str)> = BTreeMap::new();
        for n in nodes {
            let names = self.record(n);
            seen.insert(
                n.metadata.name.as_str(),
                (names, n.metadata.resource_version.as_str()),
            );
        }
        // Pins are never settled here: the server's own kubelet may still
        // (re-)create its Node with the pinned block.
        let mut freed = false;
        self.pending
            .retain(|name, p| match seen.get(name.as_str()) {
                // Observed: the snapshot holds whatever the Node names.
                Some((true, _)) => false,
                // Unchanged target: a late commit of our write is still
                // possible. Changed (a preconditioned write can no longer
                // commit, the same evidence a fence gives) or gone: freed.
                Some((false, rv)) if p.target_rv == *rv => true,
                Some((false, _)) | None => {
                    freed = true;
                    false
                }
            });
        self.snapshot_rv = got;
        Ok(freed)
    }

    /// Settles `node`'s outstanding write after it returned: a definite
    /// rejection frees the block now (the attempt was the Node's only
    /// write: [`Self::allocate_for`] never makes one while an older one is
    /// unsettled); a committed write waits for a snapshot to show it; an
    /// uncertain one keeps its block and fences the Node
    /// ([`Assignment::Fence`]). A pin is never touched here.
    fn record_outcome(&mut self, node: &str, outcome: WriteOutcome) {
        match outcome {
            WriteOutcome::Rejected => {
                self.pending.remove(node);
            }
            WriteOutcome::Committed => {
                if let Some(p) = self.pending.get_mut(node) {
                    p.committed = true;
                }
            }
            WriteOutcome::Uncertain => {}
        }
    }

    /// F-326 D13/D14: a fence of `node` at `fenced_rv` committed: an
    /// outstanding write preconditioned on that `resourceVersion` can never
    /// commit, so its block is freed. `true` when one was freed.
    fn settle_fenced(&mut self, node: &str, fenced_rv: &str) -> bool {
        if self
            .pending
            .get(node)
            .is_some_and(|p| !p.committed && p.target_rv == fenced_rv)
        {
            self.pending.remove(node);
            return true;
        }
        false
    }

    /// F-326 D15: pins `node`'s block for its own kubelet's lifetime: the
    /// primary it names in the last snapshot, else its outstanding write's
    /// block, else the lowest free block. Idempotent. `None` when every
    /// block is taken (reported once).
    fn pin(&mut self, node: &str) -> Option<String> {
        if let Some(h) = self.pins.get(node) {
            return Some(h.cidr.clone());
        }
        let held = match self
            .held
            .get(node)
            .or_else(|| self.pending.get(node).map(|p| &p.held))
        {
            Some(h) => h.clone(),
            None => self.free_block(node)?,
        };
        let cidr = held.cidr.clone();
        self.pins.insert(node.to_owned(), held);
        Some(cidr)
    }

    /// F-326 D15/D18: drops `node`'s pin; `true` when it held one. Its
    /// outstanding write (if any) is untouched.
    fn unpin(&mut self, node: &str) -> bool {
        self.pins.remove(node).is_some()
    }

    /// Frees everything `node` holds (tests: a deletion without a snapshot).
    #[cfg(test)]
    pub fn release(&mut self, node: &str) {
        self.held.remove(node);
        self.extra.remove(node);
        self.pending.remove(node);
        self.pins.remove(node);
        self.inconsistent.remove(node);
    }

    /// Records everything `node` names; `true` when it names any range.
    fn record(&mut self, node: &Node) -> bool {
        let name = node.metadata.name.as_str();
        let primary = match node_primary_pod_cidr(node) {
            Ok(p) => p,
            Err((scalar, first)) => {
                self.inconsistent
                    .insert(name.to_owned(), (scalar.to_owned(), first.to_owned()));
                Some(first)
            }
        };
        let primary_span = primary.and_then(|p| self.span_of(p));
        if let Some(p) = primary {
            self.held.insert(
                name.to_owned(),
                Held {
                    cidr: p.to_owned(),
                    span: primary_span,
                },
            );
        }
        let mut extra: Vec<(u32, u32)> = node_ipv4_claims(node)
            .into_iter()
            .filter_map(|c| self.policy.span(c))
            .filter(|s| Some(*s) != primary_span)
            .collect();
        extra.dedup();
        if !extra.is_empty() {
            self.extra.insert(name.to_owned(), extra);
        }
        let named = |c: &str| !c.trim().is_empty();
        named(&node.spec.pod_cidr) || node.spec.pod_cidrs.iter().any(|c| named(c))
    }

    /// Records `node`'s `spec.podCIDR` `cidr` as its primary (tests: a Node
    /// without a snapshot).
    #[cfg(test)]
    pub fn observe(&mut self, node: &str, cidr: &str) -> Observe {
        let span = self.span_of(cidr);
        self.held.insert(
            node.to_owned(),
            Held {
                cidr: cidr.to_owned(),
                span,
            },
        );
        self.pending.remove(node);
        if span.is_none() {
            return Observe::Outside;
        }
        self.overlap_of(node)
    }

    /// Every block span `node` names, holds outstanding or has pinned.
    fn spans_of(&self, node: &str) -> Vec<(u32, u32)> {
        let mut spans: Vec<(u32, u32)> = self
            .held
            .get(node)
            .and_then(|h| h.span)
            .into_iter()
            .chain(self.pending.get(node).and_then(|p| p.held.span))
            .chain(self.pins.get(node).and_then(|h| h.span))
            .chain(self.extra.get(node).into_iter().flatten().copied())
            .collect();
        spans.sort_unstable();
        spans.dedup();
        spans
    }

    /// The other Nodes naming (or holding outstanding) any block of `spans`.
    fn overlapping(&self, node: &str, spans: &[(u32, u32)]) -> Vec<String> {
        let hits = |other: &[(u32, u32)]| {
            other
                .iter()
                .any(|(os, oe)| spans.iter().any(|(s, e)| os <= e && s <= oe))
        };
        let mut names: Vec<String> = self
            .held
            .keys()
            .chain(self.extra.keys())
            .chain(self.pending.keys())
            .chain(self.pins.keys())
            .filter(|n| n.as_str() != node)
            .filter(|n| hits(&self.spans_of(n)))
            .cloned()
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    /// `node`'s primary against every range of every other Node.
    #[cfg(test)]
    fn overlap_of(&self, node: &str) -> Observe {
        let Some(span) = self.held.get(node).and_then(|h| h.span) else {
            return Observe::Outside;
        };
        let others = self.overlapping(node, &[span]);
        if others.is_empty() {
            Observe::Held
        } else {
            Observe::Overlap(others)
        }
    }

    /// F-326 B2: reports every inconsistent Node and every pair of Nodes
    /// naming intersecting IPv4 ranges in `nodes` (one complete snapshot,
    /// e.g. the informer's store), naming the ACTUAL intersecting ranges.
    /// Reporting never changes the allocation state. Each problem is
    /// reported once per Node incarnation (`metadata.uid`), reason and
    /// message; a problem the snapshot no longer shows is cleared, so it is
    /// reported again if it comes back.
    pub fn report_snapshot(&mut self, nodes: &[&Node]) {
        let mut found: Vec<(String, String, &'static str, String)> = Vec::new();
        for n in nodes {
            if let Err((scalar, first)) = node_primary_pod_cidr(n) {
                found.push((
                    n.metadata.name.clone(),
                    n.metadata.uid.clone(),
                    REASON_POD_CIDR_INCONSISTENT,
                    inconsistent_message(&n.metadata.name, scalar, first),
                ));
            }
        }
        let claims: Vec<(&Node, Vec<(String, Ipv4Cidr)>)> = nodes
            .iter()
            .map(|n| (*n, node_ipv4_claim_texts(n)))
            .collect();
        for (n, mine) in &claims {
            let mut pairs: Vec<String> = Vec::new();
            for (other, theirs) in &claims {
                if other.metadata.name == n.metadata.name {
                    continue;
                }
                for (mt, mc) in mine {
                    for (tt, tc) in theirs {
                        if mc.contains_cidr(*tc) || tc.contains_cidr(*mc) {
                            pairs.push(format!("{mt} with {tt} of node {}", other.metadata.name));
                        }
                    }
                }
            }
            if !pairs.is_empty() {
                pairs.sort_unstable();
                pairs.dedup();
                found.push((
                    n.metadata.name.clone(),
                    n.metadata.uid.clone(),
                    REASON_POD_CIDR_OVERLAP,
                    format!(
                        "pod CIDRs overlap: {}. Pods on these nodes can get the same IPs and \
                         no route to an ambiguous range is installed. spec.podCIDRs is \
                         set-once, so nothing is rewritten; delete and re-register the newer \
                         node without an explicit pod CIDR so the controller assigns a free \
                         block",
                        pairs.join("; ")
                    ),
                ));
            }
        }
        // Clear what this snapshot no longer shows (allocation reports,
        // CIDRNotAvailable, are cleared by a successful allocation).
        self.reported.retain(|(node, reason), _| {
            if *reason == REASON_CIDR_NOT_AVAILABLE {
                nodes.iter().any(|n| n.metadata.name == *node)
            } else {
                found.iter().any(|(n, _, r, _)| n == node && r == reason)
            }
        });
        for (node, uid, reason, message) in found {
            self.report_as(&node, &uid, reason, message, None);
        }
    }

    /// A block for `node` with no write (tests): [`Self::pin`].
    #[cfg(test)]
    pub fn allocate(&mut self, node: &str) -> Option<String> {
        self.pin(node)
    }

    /// The decision for `node`, which names no range in the snapshot just
    /// applied (only an [`AllocationGuard`] calls this): an unsettled
    /// earlier write is fenced, never retried ([`Assignment::Fence`]), and
    /// a committed one awaited ([`Assignment::Settling`]); otherwise its
    /// pinned block, else the lowest free one, is recorded as its one
    /// outstanding write preconditioned on `target_rv`
    /// ([`Assignment::Write`]).
    fn allocate_for(&mut self, node: &str, target_rv: &str) -> Assignment {
        if let Some(p) = self.pending.get(node) {
            return if p.committed {
                Assignment::Settling
            } else {
                Assignment::Fence(p.target_rv.clone())
            };
        }
        let held = if let Some(pin) = self.pins.get(node) {
            if pin
                .span
                .is_some_and(|s| !self.overlapping(node, &[s]).is_empty())
            {
                return Assignment::Unavailable;
            }
            pin.clone()
        } else {
            match self.free_block(node) {
                Some(h) => h,
                None => return Assignment::Unavailable,
            }
        };
        let cidr = held.cidr.clone();
        self.pending.insert(
            node.to_owned(),
            Pending {
                held,
                target_rv: target_rv.to_owned(),
                committed: false,
            },
        );
        Assignment::Write(cidr)
    }

    /// The lowest free block for `node` (not recorded), or `None` after
    /// reporting `CIDRNotAvailable` once.
    fn free_block(&mut self, node: &str) -> Option<Held> {
        let Some(idx) = self.lowest_free() else {
            let legacy = self
                .multi_block_holder(node)
                .map(|(holder, cidr)| LegacyHolder {
                    holder: holder.to_owned(),
                    cidr: cidr.to_owned(),
                });
            let msg = if let Some(h) = &legacy {
                no_free_block_legacy_message(self.policy, h, None)
            } else {
                format!(
                    "no free /{} block left in the cluster pod CIDR {} ({} blocks): delete \
                     unused Nodes or restart the control plane with a larger --pod-cidr or a \
                     longer --node-cidr-mask-size",
                    self.policy.mask,
                    self.policy.cluster,
                    self.policy.blocks()
                )
            };
            self.report_as(node, "", REASON_CIDR_NOT_AVAILABLE, msg, legacy);
            return None;
        };
        self.reported
            .remove(&(node.to_owned(), REASON_CIDR_NOT_AVAILABLE));
        Some(Held {
            cidr: self.policy.block(idx).to_string(),
            span: Some((idx, idx)),
        })
    }

    /// F-131: the steps to free `node`'s multi-block `spec.podCIDR`
    /// (`None`: it holds at most one block, or nothing).
    #[must_use]
    pub fn multi_block_hint(&self, node: &str) -> Option<String> {
        self.multi_block_hint_with(node, None)
    }

    /// F-223: [`Self::multi_block_hint`] naming the tolerating DaemonSets
    /// a [`migration::scan_tolerating_daemonsets`] found.
    #[must_use]
    pub fn multi_block_hint_with(
        &self,
        node: &str,
        scan: Option<&DaemonSetScan>,
    ) -> Option<String> {
        let h = self.held.get(node)?;
        let (s, e) = h.span?;
        (e > s).then(|| legacy_pod_cidr_steps_with(node, &h.cidr, self.policy, scan))
    }

    /// `true` when the last snapshot shows `node` with disagreeing pod
    /// CIDR fields (F-326 D5).
    #[must_use]
    pub fn is_inconsistent(&self, node: &str) -> bool {
        self.inconsistent.contains_key(node)
    }

    /// F-141: why `node`'s claim must not hand out pod addresses (`None`:
    /// it may, or it has none). F-326 D5/D6: its pod CIDR fields disagree;
    /// its primary is not a canonical IPv4 CIDR inside the cluster pod
    /// CIDR; or it overlaps ANY range another Node names (a primary, a
    /// secondary, an inconsistent scalar, an outstanding assignment). A
    /// pre-IPAM multi-block claim alone is allowed: it holds every block it
    /// touches ([`Self::multi_block_hint`]).
    #[must_use]
    pub fn claim_problem(&self, node: &str) -> Option<String> {
        if let Some((scalar, first)) = self.inconsistent.get(node) {
            return Some(inconsistent_message(node, scalar, first));
        }
        let h = self.claim_of(node)?;
        let Some(own) = parse_pod_cidr(&h.cidr) else {
            return Some(format!(
                "spec.podCIDR {} is not a canonical IPv4 CIDR (host bits set, or not IPv4)",
                h.cidr
            ));
        };
        // A supernet of the cluster range has a span too (it touches every
        // block) but would hand out addresses outside the pod network.
        if h.span.is_none() || !self.policy.cluster.contains_cidr(own) {
            return Some(format!(
                "spec.podCIDR {} is outside the cluster pod CIDR {}",
                h.cidr, self.policy.cluster
            ));
        }
        let others = h
            .span
            .map(|s| self.overlapping(node, &[s]))
            .unwrap_or_default();
        (!others.is_empty()).then(|| {
            format!(
                "spec.podCIDR {} overlaps the pod CIDR of node(s) {}",
                h.cidr,
                others.join(", ")
            )
        })
    }

    /// The first other Node (by name) holding more than one block.
    fn multi_block_holder(&self, except: &str) -> Option<(&str, &str)> {
        self.held
            .iter()
            .find(|(n, h)| n.as_str() != except && h.span.is_some_and(|(s, e)| e > s))
            .map(|(n, h)| (n.as_str(), h.cidr.as_str()))
    }

    fn lowest_free(&self) -> Option<u32> {
        let mut spans: Vec<(u32, u32)> = self
            .held
            .values()
            .chain(self.pending.values().map(|p| &p.held))
            .chain(self.pins.values())
            .filter_map(|h| h.span)
            .chain(self.extra.values().flatten().copied())
            .collect();
        spans.sort_unstable();
        let mut cursor: u64 = 0;
        for (s, e) in spans {
            if cursor < u64::from(s) {
                break;
            }
            cursor = cursor.max(u64::from(e) + 1);
        }
        if cursor < self.policy.blocks() {
            u32::try_from(cursor).ok()
        } else {
            None
        }
    }

    fn report_as(
        &mut self,
        node: &str,
        uid: &str,
        reason: &'static str,
        message: String,
        migration: Option<LegacyHolder>,
    ) {
        let key = (node.to_owned(), reason);
        if self
            .reported
            .get(&key)
            .is_some_and(|(u, m)| u == uid && *m == message)
        {
            return;
        }
        self.reported.insert(key, (uid.to_owned(), message.clone()));
        self.reports.push(IpamReport {
            node: node.to_owned(),
            reason,
            message,
            migration,
        });
    }

    /// Takes the queued reports.
    pub fn take_reports(&mut self) -> Vec<IpamReport> {
        core::mem::take(&mut self.reports)
    }
}

/// The `PodCIDRInconsistent` text: both fields and the repair.
fn inconsistent_message(node: &str, scalar: &str, first: &str) -> String {
    format!(
        "spec.podCIDR {scalar} differs from spec.podCIDRs[0] {first}: the node controller \
         leaves this Node's pod CIDRs untouched and reserves both ranges, and its kubelet and \
         pod network are withheld; repair: set spec.podCIDR to {first} (kubectl patch node \
         {node} --type merge -p '{{\"spec\":{{\"podCIDR\":\"{first}\"}}}}'), then restart its \
         agent or server"
    )
}

/// Every IPv4 range `node` names as stored, with its masked network, in
/// field order (deduplicated by network): the ranges [`node_ipv4_claims`]
/// counts, for messages.
#[must_use]
pub fn node_ipv4_claim_texts(node: &Node) -> Vec<(String, Ipv4Cidr)> {
    let mut out: Vec<(String, Ipv4Cidr)> = Vec::new();
    let fields = node
        .spec
        .pod_cidrs
        .iter()
        .chain(core::iter::once(&node.spec.pod_cidr));
    for text in fields {
        if let Some(net) = ipv4_network(text) {
            if !out.iter().any(|(_, n)| *n == net) {
                out.push((text.trim().to_owned(), net));
            }
        }
    }
    out
}

/// F-131: why `holder`'s multi-block `spec.podCIDR` `cidr` blocks new
/// nodes, and the workload-safe way to re-register it with one block.
///
/// `spec.podCIDR` is set-once and a running kubelet re-registers a deleted
/// Node from its own (stale) configuration, so the Node is deleted while no
/// kubelet runs on it (`--disable-agent`), and only after no pod holds an
/// address of the old range. F-146: the steps never discard node-local
/// data on the operator's behalf: `kubectl drain` without
/// `--delete-emptydir-data` stops at such pods so their data can be copied
/// off first. F-166: every pod other than a DaemonSet's leaves through the
/// drain (the Eviction API, so PodDisruptionBudgets apply); nothing uses a
/// `NoExecute` taint, whose eviction deletes any untolerating pod outside
/// the Eviction API. DaemonSet pods tolerate `unschedulable` and come back
/// after a drain, so only once the drain succeeded a `NoSchedule` taint
/// stops their re-creation (an existing daemon pod keeps running under it)
/// and the operator evicts exactly the pods a DaemonSet owns, one at a
/// time, by submitting a `policy/v1` Eviction to `pods/eviction` (rc6
/// residual: reading a budget's allowed disruptions and then deleting
/// reserves nothing, so concurrent maintenance could spend the same
/// allowance first; the apiserver checks and charges each selecting budget
/// atomically, or refuses with `429 TooManyRequests` and disrupts nothing;
/// each Eviction carries a `uid` precondition, so a re-run never evicts a
/// pod re-created under the same name).
/// A refused eviction is re-run, with a bounded wait before the budget's
/// owner is asked to make room; the steps deliberately offer no direct
/// `kubectl delete pod` override (that would bypass the budget), and a pod
/// the drain left that no DaemonSet owns is never evicted here: its owner
/// moves it. RustKube nodes run no static pods
/// (there is no manifest directory), so no mirror pod can hold an address.
/// Before the Node is deleted, the API shows no pod on it and the node's
/// host-local IPAM directory holds no address reservation. A new Node
/// object carries neither the cordon nor the taint.
///
/// F-223: a DaemonSet that tolerates every taint ignores the migration
/// taint and re-creates its pod, so the steps list such DaemonSets and
/// give the explicit, opt-in nodeAffinity exclusion with its undo
/// ([`crate::pod_cidr_migration`]); only hostNetwork pods (no pod-CIDR
/// address) may be named out of the zero-pods count.
#[must_use]
pub fn legacy_pod_cidr_steps(holder: &str, cidr: &str, policy: NodeCidrPolicy) -> String {
    legacy_pod_cidr_steps_with(holder, cidr, policy, None)
}

/// `CIDRNotAvailable` message for a node that finds no free block while
/// `h` holds a legacy multi-block CIDR (`scan`: the tolerating DaemonSets
/// found on `h`, `None`: not looked up).
#[must_use]
pub fn no_free_block_legacy_message(
    policy: NodeCidrPolicy,
    h: &LegacyHolder,
    scan: Option<&DaemonSetScan>,
) -> String {
    format!(
        "no free /{} block left in the cluster pod CIDR {}: {}",
        policy.mask,
        policy.cluster,
        legacy_pod_cidr_steps_with(&h.holder, &h.cidr, policy, scan)
    )
}

/// [`legacy_pod_cidr_steps`], naming the tolerating DaemonSets `scan`
/// found (with their exact exclusion and undo patches) in steps (3), (4)
/// and (6).
#[must_use]
pub fn legacy_pod_cidr_steps_with(
    holder: &str,
    cidr: &str,
    policy: NodeCidrPolicy,
    scan: Option<&DaemonSetScan>,
) -> String {
    let (detected3, detected4, detected6) = scan.map_or_else(Default::default, |sc| {
        (
            migration::step3_detected(holder, sc),
            migration::step4_detected(sc),
            migration::step6_detected(sc),
        )
    });
    format!(
        "node {holder} holds spec.podCIDR {cidr}, more than one /{mask} block of {cluster} \
         (assigned by a release before per-node pod CIDRs); a podCIDR cannot change in place, \
         so no block is free for new nodes. To re-register {holder} with one block: \
         (1) copy off any data its pods keep only on this node (emptyDir, hostPath, local \
         volumes): it does not move with them; \
         (2) `kubectl drain {holder} --ignore-daemonsets` until it succeeds (evictions honor \
         PodDisruptionBudgets, so it waits while a budget allows no disruption; it stops at \
         pods with emptyDir data: back those up, then re-run with --delete-emptydir-data; \
         never add --force or --disable-eviction: have the owner of a pod it refuses move it); \
         (3) only after the drain succeeded, `kubectl taint node {holder} \
         rustkube.io/pod-cidr-migration=:NoSchedule` so DaemonSets stop re-creating their pods \
         there{guide3}{detected3}; then remove the pods the drain left: evict only pods owned by \
         a DaemonSet \
         (`kubectl get pods -A --field-selector spec.nodeName={holder} -o \
         custom-columns=NS:.metadata.namespace,NAME:.metadata.name,UID:.metadata.uid,\
         OWNER:.metadata.ownerReferences[0].kind` \
         shows OWNER DaemonSet), one at a time through the Eviction API, which checks and \
         charges their PodDisruptionBudgets atomically, pinned to the UID listed so a pod \
         re-created under the same name is never evicted by a re-run: `echo \
         '{{\"apiVersion\":\"policy/v1\",\"kind\":\"Eviction\",\"metadata\":\
         {{\"name\":\"NAME\",\"namespace\":\"NS\"}},\"deleteOptions\":\
         {{\"preconditions\":{{\"uid\":\"UID\"}}}}}}' | kubectl create --raw \
         /api/v1/namespaces/NS/pods/NAME/eviction -f -` (a Conflict (409) means that pod is \
         gone: list again); a TooManyRequests (429) refusal disrupted nothing: either a budget \
         allows no disruption now or the apiserver is throttling requests, and re-running is \
         right in both cases: re-run the same eviction every minute; refused for 30 minutes, \
         have the budget's owner make room (scale the workload up, relax the budget, or, when \
         the pod is not ready and the budget uses the default IfHealthyBudget, set its \
         unhealthyPodEvictionPolicy: AlwaysAllow), then re-run it; a pod is never deleted \
         directly (that bypasses its budget); a pod no DaemonSet owns is never evicted here: \
         have its owner move it; \
         (4) wait until `kubectl get pods -A --field-selector spec.nodeName={holder}` lists \
         none{guide4}{detected4}, and on {holder} its data directory's cni/ipam/rustkube holds \
         no file named after an IP address (each is an address still in use); \
         (5) restart its rustkube server once with --disable-agent (an agent: stop it) so no \
         kubelet re-registers the old range, then `kubectl delete node {holder}`; \
         (6) start it again normally (an agent: without --pod-cidr): it re-registers with one \
         block, without the cordon and taint, and workloads are scheduled again{guide6}\
         {detected6}. Waiting nodes then get their blocks automatically",
        mask = policy.mask,
        cluster = policy.cluster,
        guide3 = migration::step3_guidance(holder, scan),
        guide4 = migration::step4_guidance(),
        guide6 = migration::step6_guidance(),
    )
}

/// A [`NodeCidrAllocator`] shared by the node controller and the server's
/// own Node claim. Its state lock is never held across an `.await`; every
/// ALLOCATION additionally runs alone ([`Self::begin_allocation`]).
#[derive(Clone, Debug)]
pub struct SharedIpam {
    state: Arc<Mutex<NodeCidrAllocator>>,
    /// F-326 D8: one allocation at a time, from before its LIST through its
    /// reservation and the outcome of the write carrying it.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// F-326 D18: signalled whenever a block is freed outside a snapshot
    /// (a pin dropped, a fenced or refused write), so the node controller
    /// requeues the Nodes still waiting for one ([`Self::released`]).
    released: Arc<tokio::sync::Notify>,
}

/// Re-LISTs before an allocation gives up on a snapshot that keeps
/// lagging the last applied one ([`SnapshotError::Regressed`]).
const SNAPSHOT_ATTEMPTS: usize = 3;

impl SharedIpam {
    /// An empty shared allocator.
    #[must_use]
    pub fn new(policy: NodeCidrPolicy) -> Self {
        Self {
            state: Arc::new(Mutex::new(NodeCidrAllocator::new(policy))),
            turn: Arc::new(tokio::sync::Mutex::new(())),
            released: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Resolves once a block was freed outside a snapshot since the last
    /// call returned (one permit is kept while nobody waits).
    pub async fn released(&self) {
        self.released.notified().await;
    }

    /// Runs `f` under the state lock (reads and reports; an allocation goes
    /// through [`Self::begin_allocation`]).
    pub fn with<T>(&self, f: impl FnOnce(&mut NodeCidrAllocator) -> T) -> T {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }

    /// A fresh allocator for `config`'s [`crate::config::ServerConfig::node_cidr_policy`]
    /// (the default block size if it does not validate).
    #[must_use]
    pub fn for_config(config: &crate::config::ServerConfig) -> Self {
        let policy = config.node_cidr_policy().unwrap_or(NodeCidrPolicy {
            cluster: config.pod_cidr,
            mask: NodeCidrPolicy::default_mask(config.pod_cidr),
        });
        Self::new(policy)
    }

    /// F-326 D8: waits for this allocator's turn. Every allocation, the
    /// node controller's and the server's own claim alike (each retry
    /// included), takes it BEFORE its LIST and keeps it through its
    /// reservation and its write outcome, so no two allocations ever
    /// compute from interleaved snapshots.
    pub async fn begin_allocation(&self) -> AllocationGuard {
        let turn = Arc::clone(&self.turn).lock_owned().await;
        AllocationGuard {
            ipam: self.clone(),
            _turn: turn,
        }
    }

    /// One whole allocation for `node` without a snapshot (tests).
    #[cfg(test)]
    #[must_use]
    pub fn allocate(&self, node: &str) -> Option<String> {
        self.with(|a| a.allocate(node))
    }
}

/// One allocation's exclusive turn ([`SharedIpam::begin_allocation`]):
/// released on drop.
#[derive(Debug)]
pub struct AllocationGuard {
    ipam: SharedIpam,
    _turn: tokio::sync::OwnedMutexGuard<()>,
}

impl AllocationGuard {
    /// F-326 D3/D4/D8: replaces the snapshot part of the occupancy with ONE
    /// fresh LIST of every Node (`resourceVersion` unset: the most recent,
    /// consistent read, never a cache that may lag a relist) and returns
    /// it. A LIST older than the last applied one is never applied: it is
    /// re-LISTed ([`SnapshotError::Regressed`]).
    ///
    /// # Errors
    /// The LIST failed, or kept lagging (nothing changed).
    pub async fn refresh<C: RkClient>(
        &mut self,
        client: &C,
        ctx: &RequestContext,
    ) -> Result<Vec<Node>, ClientError> {
        let mut lag = None;
        for _ in 0..SNAPSHOT_ATTEMPTS {
            let list = client
                .list_typed::<Kube<Node>>(ctx, NamespaceScope::Cluster, &ListOptions::default())
                .await?;
            let rv = list.metadata.resource_version.clone();
            let nodes: Vec<Node> = list.items.into_iter().map(|n| n.0).collect();
            match self.ipam.with(|a| a.apply_snapshot(&nodes, &rv)) {
                Ok(freed) => {
                    if freed {
                        self.ipam.released.notify_one();
                    }
                    return Ok(nodes);
                }
                Err(SnapshotError::Regressed { applied, got }) => lag = Some((applied, got)),
                Err(SnapshotError::Unparsable(rv)) => {
                    return Err(ClientError::codec(format!(
                        "node list resourceVersion {rv:?} is not a revision"
                    )));
                }
            }
        }
        let (applied, got) = lag.unwrap_or_default();
        Err(ClientError::timeout(format!(
            "node list resourceVersion {got} stayed behind the applied snapshot {applied}"
        )))
    }

    /// The decision for `node`, which names no range in the snapshot just
    /// applied ([`Self::refresh`]), its write to be preconditioned on
    /// `target_rv` ([`Assignment`]).
    pub fn allocate(&mut self, node: &str, target_rv: &str) -> Assignment {
        self.ipam.with(|a| a.allocate_for(node, target_rv))
    }

    /// F-326 D9/D13: settles `node`'s write after it returned: only
    /// [`WriteOutcome::Rejected`] frees the block now; a committed write
    /// waits for a snapshot to show it; an uncertain one keeps its block
    /// until a snapshot shows the Node naming a range, changed or gone, or a
    /// fence proves it can never commit.
    pub fn record_outcome(&mut self, node: &str, outcome: WriteOutcome) {
        self.ipam.with(|a| a.record_outcome(node, outcome));
        if outcome == WriteOutcome::Rejected {
            self.ipam.released.notify_one();
        }
    }

    /// F-326 D19: a [`FENCE_ANNOTATION`] value for a fence of a Node at
    /// `fenced_rv` that differs from `current` (the value the Node carries,
    /// if any), so the fence is never an identical (elidable) update.
    pub fn fence_value(&mut self, fenced_rv: &str, current: Option<&str>) -> String {
        self.ipam.with(|a| {
            loop {
                a.fences += 1;
                let value = format!("{fenced_rv}:{}", a.fences);
                if current != Some(value.as_str()) {
                    break value;
                }
            }
        })
    }

    /// F-326 D13/D14/D19: the fence of `node` at `fenced_rv`
    /// ([`Assignment::Fence`]) returned `returned_rv`. Only when that proves
    /// it committed ([`fence_committed`]) can the old write never commit:
    /// its block is freed (`true`) and `node` must be recomputed from a
    /// fresh snapshot. A response at the old `resourceVersion` (an elided
    /// or reverted update) frees nothing: the write stays pending until a
    /// snapshot settles it.
    pub fn fenced(&mut self, node: &str, fenced_rv: &str, returned_rv: &str) -> bool {
        if !fence_committed(fenced_rv, returned_rv) {
            return false;
        }
        let freed = self.ipam.with(|a| a.settle_fenced(node, fenced_rv));
        if freed {
            self.ipam.released.notify_one();
        }
        freed
    }

    /// F-326 D15: pins the block of the server's own kubelet configuration
    /// (after [`Self::refresh`]): the primary its Node names, else the
    /// lowest free block. It stays held whatever later snapshots show,
    /// until [`Self::unpin`]. `None` when every block is taken (reported).
    pub fn pin(&mut self, node: &str) -> Option<String> {
        self.ipam.with(|a| a.pin(node))
    }

    /// F-326 D15/D18: releases `node`'s pin (its kubelet was withheld,
    /// abandoned or stopped) without touching any outstanding controller
    /// write, and wakes the Nodes waiting for a block. `true` when one was
    /// held.
    pub fn unpin(&mut self, node: &str) -> bool {
        let freed = self.ipam.with(|a| a.unpin(node));
        if freed {
            self.ipam.released.notify_one();
        }
        freed
    }

    /// Runs `f` under the state lock.
    pub fn with<T>(&self, f: impl FnOnce(&mut NodeCidrAllocator) -> T) -> T {
        self.ipam.with(f)
    }
}

/// Best-effort legacy `core/v1` Warning Event about Node `node` (involved
/// object uid = node name, as the kubelet does, so `kubectl describe node`
/// lists it). Returns the Event's name once created (`None`: logged).
pub async fn post_node_event<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node: &str,
    component: &str,
    reason: &str,
    message: String,
) -> Option<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    let nanos = i64::try_from(now.as_nanos()).unwrap_or(i64::MAX);
    let at = rk_api_meta::Time::from_unix_seconds(secs);
    let mut ev = Event::default();
    ev.metadata.name = rk_controller_manager::util::generate_event_name(node, nanos);
    ev.metadata.namespace = "default".to_owned();
    ev.involved_object = ObjectReference {
        kind: "Node".to_owned(),
        name: node.to_owned(),
        uid: node.to_owned(),
        api_version: "v1".to_owned(),
        ..ObjectReference::default()
    };
    ev.reason = reason.to_owned();
    ev.message = message;
    ev.source = EventSource {
        component: component.to_owned(),
        host: String::new(),
    };
    ev.first_timestamp = at;
    ev.last_timestamp = at;
    ev.count = 1;
    ev.type_ = "Warning".to_owned();
    ev.reporting_component = component.to_owned();
    let name = ev.metadata.name.clone();
    let ev = Kube::new(ev);
    match Box::pin(client.create_typed(ctx, &ev, &CreateOptions::default())).await {
        Ok(_) => Some(name),
        Err(e) => {
            crate::log::warn(
                "node-network",
                "event_failed",
                format!(
                    "node={} reason={reason} error={}",
                    crate::log::quote_value(node),
                    crate::log::quote_value(&e.to_string())
                ),
            );
            None
        }
    }
}

#[cfg(test)]
#[path = "node_ipam_gate_client.rs"]
pub(crate) mod gate_client;

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Ipv4Cidr {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn alloc(cluster: &str, mask: u8) -> NodeCidrAllocator {
        NodeCidrAllocator::new(
            NodeCidrPolicy::new(cidr(cluster), mask).unwrap_or_else(|e| panic!("{e}")),
        )
    }

    #[test]
    fn policy_validates_the_mask_and_defaults_to_slash_24() {
        assert!(NodeCidrPolicy::new(cidr("10.244.0.0/16"), 15).is_err());
        assert!(NodeCidrPolicy::new(cidr("10.244.0.0/16"), 31).is_err());
        assert!(NodeCidrPolicy::new(cidr("10.244.0.0/16"), 16).is_ok());
        assert_eq!(NodeCidrPolicy::default_mask(cidr("10.244.0.0/16")), 24);
        assert_eq!(NodeCidrPolicy::default_mask(cidr("10.244.0.0/26")), 26);
        let p = NodeCidrPolicy::new(cidr("10.244.0.0/16"), 24).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(p.blocks(), 256);
        assert_eq!(p.block(0).to_string(), "10.244.0.0/24");
        assert_eq!(p.block(255).to_string(), "10.244.255.0/24");
        assert_eq!(p.span(cidr("10.244.3.128/25")), Some((3, 3)));
        assert_eq!(p.span(cidr("10.244.0.0/16")), Some((0, 255)));
        assert_eq!(p.span(cidr("10.0.0.0/8")), Some((0, 255)));
        assert_eq!(p.span(cidr("10.245.0.0/24")), None);
        let whole = NodeCidrPolicy::new(cidr("0.0.0.0/0"), 24).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(whole.block(0xff_ffff).to_string(), "255.255.255.0/24");
    }

    #[test]
    fn claim_problem_refuses_outside_wider_and_overlapping_claims() {
        // F-141: the local default CNI config hands out only a claim
        // inside the cluster range that no other Node shares.
        let mut a = alloc("10.244.0.0/16", 24);
        assert_eq!(a.claim_problem("cp"), None, "no claim yet");
        assert_eq!(a.allocate("cp").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(a.claim_problem("cp"), None);
        // An rc2 whole-pool claim alone is fine (F-131 handles expansion).
        let mut legacy = alloc("10.244.0.0/16", 24);
        assert_eq!(legacy.observe("cp", "10.244.0.0/16"), Observe::Held);
        assert_eq!(legacy.claim_problem("cp"), None);

        let mut out = alloc("10.244.0.0/16", 24);
        assert_eq!(out.observe("cp", "10.245.0.0/24"), Observe::Outside);
        let why = out.claim_problem("cp").unwrap_or_default();
        assert!(
            why.contains("outside the cluster pod CIDR 10.244.0.0/16"),
            "{why}"
        );
        assert_eq!(out.observe("wide", "10.0.0.0/8"), Observe::Held);
        let why = out.claim_problem("wide").unwrap_or_default();
        assert!(why.contains("outside the cluster pod CIDR"), "{why}");
        assert_eq!(out.observe("v6", "fd00::/64"), Observe::Outside);
        assert!(out.claim_problem("v6").is_some());

        let mut dup = alloc("10.244.0.0/16", 24);
        assert_eq!(dup.observe("w1", "10.244.3.0/24"), Observe::Held);
        assert_eq!(
            dup.observe("cp", "10.244.3.0/24"),
            Observe::Overlap(vec!["w1".to_owned()])
        );
        let why = dup.claim_problem("cp").unwrap_or_default();
        assert!(why.contains("overlaps the pod CIDR of node(s) w1"), "{why}");
    }

    fn node(name: &str, scalar: &str, list: &[&str]) -> Node {
        let mut n = Node::default();
        n.metadata.name = name.to_owned();
        n.metadata.uid = format!("uid-{name}");
        n.metadata.resource_version = "1".to_owned();
        n.spec.pod_cidr = scalar.to_owned();
        n.spec.pod_cidrs = list.iter().map(|c| (*c).to_owned()).collect();
        n
    }

    fn snap(a: &mut NodeCidrAllocator, nodes: &[Node], rv: &str) {
        a.apply_snapshot(nodes, rv)
            .unwrap_or_else(|e| panic!("snapshot {rv}: {e:?}"));
    }

    fn with_rv(mut n: Node, rv: &str) -> Node {
        n.metadata.resource_version = rv.to_owned();
        n
    }

    #[test]
    fn a_snapshot_older_than_the_applied_one_is_never_applied() {
        // F-326 D8: a lagging LIST (an older replica, a paused request)
        // never replaces newer occupancy.
        let mut a = alloc("10.244.0.0/16", 24);
        snap(&mut a, &[node("w1", "", &["10.244.0.0/24"])], "7");
        assert_eq!(
            a.apply_snapshot(&[], "6"),
            Err(SnapshotError::Regressed { applied: 7, got: 6 })
        );
        assert_eq!(a.assigned("w1"), Some("10.244.0.0/24"), "unchanged");
        assert_eq!(a.allocate("n").as_deref(), Some("10.244.1.0/24"));
        assert!(matches!(
            a.apply_snapshot(&[], ""),
            Err(SnapshotError::Unparsable(_))
        ));
        // The same revision again is fine (nothing changed in between).
        snap(&mut a, &[node("w1", "", &["10.244.0.0/24"])], "7");
    }

    #[test]
    fn only_a_definite_rejection_frees_an_outstanding_block() {
        // F-326 D9: an ambiguous write (504) keeps its block through a
        // snapshot that does not show it yet; its late commit then never
        // collides with a later allocation.
        let w = |c: &str| Assignment::Write(c.to_owned());
        let mut a = alloc("10.244.0.0/16", 24);
        snap(&mut a, &[node("a", "", &[]), node("b", "", &[])], "10");
        assert_eq!(a.allocate_for("a", "1"), w("10.244.0.0/24"));
        a.record_outcome("a", WriteOutcome::Uncertain);
        snap(&mut a, &[node("a", "", &[]), node("b", "", &[])], "11");
        assert_eq!(a.assigned("a"), Some("10.244.0.0/24"), "held: may commit");
        assert_eq!(a.allocate_for("b", "1"), w("10.244.1.0/24"));
        a.record_outcome("b", WriteOutcome::Committed);
        // The late commit of a's write, and b's.
        let both = [
            with_rv(node("a", "", &["10.244.0.0/24"]), "12"),
            with_rv(node("b", "", &["10.244.1.0/24"]), "13"),
        ];
        snap(&mut a, &both, "13");
        a.report_snapshot(&both.iter().collect::<Vec<_>>());
        assert!(a.take_reports().is_empty(), "disjoint");

        // A definite refusal frees the block at once (capacity on a
        // one-block pool).
        let mut one = alloc("10.244.0.0/24", 24);
        snap(&mut one, &[node("c", "", &[]), node("d", "", &[])], "1");
        assert_eq!(one.allocate_for("c", "1"), w("10.244.0.0/24"));
        one.record_outcome("c", WriteOutcome::Rejected);
        assert_eq!(one.allocate_for("d", "1"), w("10.244.0.0/24"));
        one.record_outcome("d", WriteOutcome::Uncertain);
        assert_eq!(
            one.allocate_for("c", "1"),
            Assignment::Unavailable,
            "d's block held"
        );
        // d changed without naming a range: its write can no longer
        // commit (compare-and-swap on resourceVersion 1), so it is freed.
        snap(
            &mut one,
            &[node("c", "", &[]), with_rv(node("d", "", &[]), "2")],
            "2",
        );
        assert_eq!(one.assigned("d"), None);
        assert_eq!(one.allocate_for("c", "1"), w("10.244.0.0/24"));
        // A deleted target frees it too.
        one.record_outcome("c", WriteOutcome::Uncertain);
        snap(&mut one, &[], "3");
        assert_eq!(one.assigned("c"), None);
    }

    #[test]
    fn an_unsettled_write_is_fenced_never_retried_or_freed_by_a_refusal() {
        // F-326 D13: after an ambiguous write, the Node is never written
        // again: a retry is a fence, and a refused fence frees nothing.
        let w = |c: &str| Assignment::Write(c.to_owned());
        let mut a = alloc("10.244.0.0/16", 24);
        snap(&mut a, &[node("a", "", &[]), node("b", "", &[])], "5");
        assert_eq!(a.allocate_for("a", "1"), w("10.244.0.0/24"));
        a.record_outcome("a", WriteOutcome::Uncertain);
        snap(&mut a, &[node("a", "", &[]), node("b", "", &[])], "6");
        // Retrying a is a fence (a refused fence records nothing: the block
        // stays held), and b never gets a's block.
        assert_eq!(a.allocate_for("a", "1"), Assignment::Fence("1".to_owned()));
        assert_eq!(a.allocate_for("a", "1"), Assignment::Fence("1".to_owned()));
        assert_eq!(a.allocate_for("b", "1"), w("10.244.1.0/24"));
        assert!(
            !a.settle_fenced("a", "0"),
            "a fence at another revision proves nothing"
        );
        assert!(a.settle_fenced("a", "1"));
        assert_eq!(a.assigned("a"), None);
        // A committed write is awaited, never fenced.
        a.record_outcome("b", WriteOutcome::Committed);
        assert_eq!(a.allocate_for("b", "1"), Assignment::Settling);
        assert!(!a.settle_fenced("b", "1"));
    }

    #[test]
    fn a_fence_frees_a_block_a_fresh_list_shows_held_elsewhere() {
        // F-326 D14: a's write (503) may not have reached storage; a third
        // party then names the same block on b. a is fenced, never handed
        // b's block again, and gets a disjoint one once fenced.
        let mut a = alloc("10.244.0.0/16", 24);
        snap(&mut a, &[node("a", "", &[])], "3");
        assert_eq!(
            a.allocate_for("a", "1"),
            Assignment::Write("10.244.0.0/24".to_owned())
        );
        a.record_outcome("a", WriteOutcome::Uncertain);
        let both = [node("a", "", &[]), node("b", "", &["10.244.0.0/24"])];
        snap(&mut a, &both, "4");
        assert_eq!(a.allocate_for("a", "1"), Assignment::Fence("1".to_owned()));
        assert!(a.settle_fenced("a", "1"));
        snap(
            &mut a,
            &[with_rv(node("a", "", &[]), "2"), both[1].clone()],
            "5",
        );
        assert_eq!(
            a.allocate_for("a", "2"),
            Assignment::Write("10.244.1.0/24".to_owned())
        );
    }

    #[test]
    fn the_local_kubelets_block_stays_pinned_until_released() {
        // F-326 D15/D18: the block in the server's own kubelet config is
        // held whatever snapshots show (its Node observed, deleted), never
        // given to another Node, and freed only by unpin.
        let mut a = alloc("10.244.0.0/24", 24);
        snap(&mut a, &[node("cp", "", &["10.244.0.0/24"])], "1");
        assert_eq!(a.pin("cp").as_deref(), Some("10.244.0.0/24"), "inherited");
        snap(&mut a, &[node("w", "", &[])], "2");
        assert_eq!(a.allocate_for("w", "1"), Assignment::Unavailable);
        assert_eq!(a.pin("cp").as_deref(), Some("10.244.0.0/24"), "idempotent");
        // The controller writing cp itself uses the pinned block.
        snap(&mut a, &[node("cp", "", &[]), node("w", "", &[])], "3");
        assert_eq!(
            a.allocate_for("cp", "1"),
            Assignment::Write("10.244.0.0/24".to_owned())
        );
        a.record_outcome("cp", WriteOutcome::Rejected);
        assert_eq!(
            a.assigned("cp"),
            Some("10.244.0.0/24"),
            "a refusal keeps the pin"
        );
        assert!(a.unpin("cp"));
        assert!(!a.unpin("cp"));
        snap(&mut a, &[node("w", "", &[])], "4");
        assert_eq!(
            a.allocate_for("w", "1"),
            Assignment::Write("10.244.0.0/24".to_owned())
        );
        // Unpinning leaves an outstanding controller write alone.
        let mut b = alloc("10.244.0.0/24", 24);
        snap(&mut b, &[node("cp", "", &[])], "1");
        assert_eq!(b.pin("cp").as_deref(), Some("10.244.0.0/24"), "fresh");
        assert_eq!(
            b.allocate_for("cp", "1"),
            Assignment::Write("10.244.0.0/24".to_owned())
        );
        b.record_outcome("cp", WriteOutcome::Uncertain);
        assert!(b.unpin("cp"));
        assert_eq!(
            b.assigned("cp"),
            Some("10.244.0.0/24"),
            "the write still holds it"
        );
    }

    #[test]
    fn write_outcomes_split_definite_refusals_from_ambiguous_results() {
        let status = |code: i32| {
            Err::<(), _>(ClientError::from_status(rk_api_meta::Status::failure(
                code, "Reason", "x",
            )))
        };
        assert_eq!(
            WriteOutcome::of(&Ok::<(), ClientError>(())),
            WriteOutcome::Committed
        );
        for code in [400, 403, 404, 409, 422] {
            assert_eq!(
                WriteOutcome::of(&status(code)),
                WriteOutcome::Rejected,
                "{code}"
            );
        }
        for code in [408, 500, 503, 504] {
            assert_eq!(
                WriteOutcome::of(&status(code)),
                WriteOutcome::Uncertain,
                "{code}"
            );
        }
        for e in [
            ClientError::timeout("t"),
            ClientError::transport("reset"),
            ClientError::codec("bad body"),
        ] {
            assert_eq!(WriteOutcome::of(&Err::<(), _>(e)), WriteOutcome::Uncertain);
        }
    }

    /// F-326 B3: one Node with both an inconsistent scalar and an overlap
    /// is warned about both, once each; an unchanged snapshot warns again
    /// about neither.
    #[test]
    fn one_node_inconsistent_and_overlapping_gets_both_warnings_once() {
        let mut a = alloc("10.244.0.0/16", 24);
        let nodes = [
            node("a", "", &["10.244.1.0/24"]),
            node("both", "10.244.7.0/24", &["10.244.1.0/24"]),
        ];
        let refs: Vec<&Node> = nodes.iter().collect();
        a.report_snapshot(&refs);
        let first = a.take_reports();
        let mut on_both: Vec<&str> = first
            .iter()
            .filter(|r| r.node == "both")
            .map(|r| r.reason)
            .collect();
        on_both.sort_unstable();
        let mut want = [REASON_POD_CIDR_INCONSISTENT, REASON_POD_CIDR_OVERLAP];
        want.sort_unstable();
        assert_eq!(on_both, want, "{first:?}");
        assert!(
            first.iter().any(|r| r.node == "both"
                && r.reason == REASON_POD_CIDR_OVERLAP
                && r.message.contains("of node a")),
            "{first:?}"
        );
        a.report_snapshot(&refs);
        let again = a.take_reports();
        assert!(again.is_empty(), "{again:?}");
    }

    #[test]
    fn snapshot_reports_name_the_ranges_and_repeat_only_on_change() {
        // F-326 B2 (B3: b is a valid dual-stack list, IPv6 first).
        let mut a = alloc("10.244.0.0/16", 24);
        let nodes = [
            node("a", "", &["10.244.1.0/24"]),
            node("b", "", &["fd00:2::/64", "10.244.1.128/25"]),
            node("bad", "10.244.5.0/24", &["10.244.6.0/24"]),
        ];
        let refs: Vec<&Node> = nodes.iter().collect();
        a.report_snapshot(&refs);
        let first = a.take_reports();
        let msg = |node: &str, reason: &str| {
            first
                .iter()
                .find(|r| r.node == node && r.reason == reason)
                .unwrap_or_else(|| panic!("{node} {reason}: {first:?}"))
                .message
                .clone()
        };
        let ma = msg("a", REASON_POD_CIDR_OVERLAP);
        assert!(
            ma.contains("10.244.1.0/24 with 10.244.1.128/25 of node b"),
            "{ma}"
        );
        let mb = msg("b", REASON_POD_CIDR_OVERLAP);
        assert!(
            mb.contains("10.244.1.128/25 with 10.244.1.0/24 of node a"),
            "{mb}"
        );
        assert!(!mb.contains("fd00:2::/64"), "{mb}");
        assert!(msg("bad", REASON_POD_CIDR_INCONSISTENT).contains("10.244.6.0/24"));
        assert_eq!(first.len(), 3, "{first:?}");
        // An unchanged snapshot reports nothing new.
        a.report_snapshot(&refs);
        assert!(a.take_reports().is_empty());
        // A resolved problem is cleared, and reported again if it returns.
        let fixed = [
            nodes[0].clone(),
            node("bad", "10.244.6.0/24", &["10.244.6.0/24"]),
        ];
        a.report_snapshot(&fixed.iter().collect::<Vec<_>>());
        assert!(a.take_reports().is_empty());
        a.report_snapshot(&refs);
        assert_eq!(a.take_reports().len(), 3);
        // A new incarnation (re-registered Node) is reported again.
        let mut again = nodes.clone();
        again[2].metadata.uid = "uid-bad-2".to_owned();
        a.report_snapshot(&again.iter().collect::<Vec<_>>());
        let r = a.take_reports();
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(
            (r[0].node.as_str(), r[0].reason),
            ("bad", REASON_POD_CIDR_INCONSISTENT)
        );
    }

    #[test]
    fn the_primary_pod_cidr_is_the_first_list_entry_else_the_scalar() {
        fn p(n: &Node) -> Result<Option<String>, (&str, &str)> {
            node_primary_pod_cidr(n).map(|c| c.map(str::to_owned))
        }
        assert_eq!(p(&node("n", "", &[])), Ok(None));
        assert_eq!(
            p(&node("n", "10.244.1.0/24", &[])),
            Ok(Some("10.244.1.0/24".into()))
        );
        assert_eq!(
            p(&node("n", "", &["10.244.1.0/24"])),
            Ok(Some("10.244.1.0/24".into()))
        );
        let dual = node("n", "", &["10.244.1.0/24", "fd00:1::/64"]);
        assert_eq!(p(&dual), Ok(Some("10.244.1.0/24".into())));
        let k3s = node("n", "10.244.1.0/24", &["10.244.1.0/24", "fd00:1::/64"]);
        assert_eq!(p(&k3s), Ok(Some("10.244.1.0/24".into())));
        let bad = node("n", "10.244.1.0/24", &["10.244.2.0/24"]);
        assert_eq!(
            node_primary_pod_cidr(&bad),
            Err(("10.244.1.0/24", "10.244.2.0/24"))
        );
    }

    #[test]
    fn occupancy_masks_host_bits_but_routing_claims_stay_strict() {
        assert_eq!(ipv4_network("10.244.0.7/24"), Some(cidr("10.244.0.0/24")));
        assert_eq!(ipv4_network(" 10.244.3.0/24 "), Some(cidr("10.244.3.0/24")));
        assert_eq!(ipv4_network("0.0.0.0/0"), Some(cidr("0.0.0.0/0")));
        assert_eq!(ipv4_network("10.1.2.3/32"), Some(cidr("10.1.2.3/32")));
        for bad in ["fd00::/64", "10.244.0.0", "10.244.0.0/33", "x/24", ""] {
            assert_eq!(ipv4_network(bad), None, "{bad}");
        }
        assert_eq!(
            parse_pod_cidr("10.244.0.7/24"),
            None,
            "strict for own claims"
        );
        let n = node(
            "n",
            "10.244.9.1/24",
            &["10.244.8.0/24", "fd00::/64", "10.244.8.5/24"],
        );
        assert_eq!(
            node_ipv4_claims(&n),
            [cidr("10.244.8.0/24"), cidr("10.244.9.0/24")]
        );
    }

    #[test]
    fn a_snapshot_rebuilds_occupancy_from_every_named_range() {
        let mut a = alloc("10.244.0.0/16", 24);
        let snapshot = [
            node("fresh", "", &[]),
            node("single", "", &["10.244.1.0/24"]),
            node("dual", "", &["10.244.2.0/24", "fd00:2::/64"]),
            // A non-IPv4 primary routes nothing; its IPv4 entry still counts.
            node("v6first", "", &["fd00:4::/64", "10.244.4.0/24"]),
            // Disagreeing fields: the list's first entry is the primary and
            // the scalar is reserved too.
            node("bad", "10.244.5.0/24", &["10.244.6.0/24"]),
            // Non-canonical values occupy their networks.
            node("loose", "", &["10.244.7.9/24"]),
        ];
        snap(&mut a, &snapshot, "1");
        assert_eq!(a.assigned("single"), Some("10.244.1.0/24"));
        assert_eq!(a.assigned("bad"), Some("10.244.6.0/24"));
        assert_eq!(a.assigned("fresh"), None);
        let got: Vec<_> = ["n0", "n3", "n8"]
            .iter()
            .filter_map(|n| a.allocate(n))
            .collect();
        assert_eq!(got, ["10.244.0.0/24", "10.244.3.0/24", "10.244.8.0/24"]);
        a.report_snapshot(&snapshot.iter().collect::<Vec<_>>());
        let reports = a.take_reports();
        let bad: Vec<_> = reports
            .iter()
            .filter(|r| r.reason == REASON_POD_CIDR_INCONSISTENT)
            .collect();
        assert_eq!(bad.len(), 1, "{reports:?}");
        assert_eq!(bad[0].node, "bad");

        // A later snapshot replaces everything: a deleted Node's ranges are
        // free again, while outstanding assignments stay until their Node
        // names a range.
        let later = [
            node("single", "", &["10.244.1.0/24"]),
            node("n3", "", &["10.244.3.0/24"]),
        ];
        snap(&mut a, &later, "2");
        assert_eq!(a.assigned("n0"), Some("10.244.0.0/24"), "still outstanding");
        assert_eq!(a.assigned("n3"), Some("10.244.3.0/24"), "now recorded");
        let got: Vec<_> = ["m2", "m4"].iter().filter_map(|n| a.allocate(n)).collect();
        assert_eq!(got, ["10.244.2.0/24", "10.244.4.0/24"]);
    }

    #[test]
    fn claim_problem_checks_every_range_other_nodes_name() {
        // F-326 D5/D6: an inconsistent Node is refused; a primary colliding
        // with ANOTHER Node's secondary, inconsistent scalar or masked
        // range is refused; unrelated Nodes stay usable.
        let mut a = alloc("10.244.0.0/16", 24);
        let snapshot = [
            node("bad", "10.244.1.0/24", &["10.244.2.0/24"]),
            node("hits-scalar", "", &["10.244.1.0/24"]),
            node("hits-first", "10.244.2.0/24", &[]),
            node("v6first", "", &["fd00:3::/64", "10.244.3.0/24"]),
            node("hits-secondary", "", &["10.244.3.0/24"]),
            node("loose", "", &["10.244.4.1/24"]),
            node("hits-loose", "10.244.4.0/24", &[]),
            node("fine", "", &["10.244.9.0/24", "fd00:9::/64"]),
            node("noncanonical", "10.244.5.3/24", &[]),
        ];
        snap(&mut a, &snapshot, "1");
        let why = |a: &NodeCidrAllocator, n: &str| a.claim_problem(n).unwrap_or_default();
        assert!(
            why(&a, "bad").contains("differs from spec.podCIDRs[0]"),
            "{}",
            why(&a, "bad")
        );
        for (n, other) in [
            ("hits-scalar", "bad"),
            ("hits-first", "bad"),
            ("hits-secondary", "v6first"),
            ("hits-loose", "loose"),
        ] {
            let w = why(&a, n);
            assert!(w.contains("overlaps") && w.contains(other), "{n}: {w}");
        }
        assert_eq!(a.claim_problem("fine"), None);
        assert!(why(&a, "noncanonical").contains("not a canonical"));
        // Every overlap is reported on both sides; nothing is rewritten.
        a.report_snapshot(&snapshot.iter().collect::<Vec<_>>());
        let overlaps: Vec<String> = a
            .take_reports()
            .into_iter()
            .filter(|r| r.reason == REASON_POD_CIDR_OVERLAP)
            .map(|r| r.node)
            .collect();
        for n in [
            "bad",
            "hits-scalar",
            "hits-first",
            "v6first",
            "hits-secondary",
        ] {
            assert!(overlaps.contains(&n.to_owned()), "{n}: {overlaps:?}");
        }
        assert!(!overlaps.contains(&"fine".to_owned()));
        // A new Node never gets a block any of them names.
        assert_eq!(a.allocate("new").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(a.allocate("new2").as_deref(), Some("10.244.6.0/24"));
    }

    #[test]
    fn allocates_lowest_free_ipv4_block_idempotently_per_node() {
        let mut a = alloc("10.244.0.0/16", 24);
        assert_eq!(a.allocate("cp").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(a.allocate("w1").as_deref(), Some("10.244.1.0/24"));
        assert_eq!(a.allocate("cp").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(a.assigned("w1"), Some("10.244.1.0/24"));
        let mut b = alloc("10.42.0.0/16", 26);
        assert_eq!(b.allocate("a").as_deref(), Some("10.42.0.0/26"));
        assert_eq!(b.allocate("b").as_deref(), Some("10.42.0.64/26"));
        assert!(a.take_reports().is_empty());
    }

    #[test]
    fn exhaustion_is_reported_once_and_release_frees_the_block() {
        let mut a = alloc("10.244.0.0/23", 24);
        assert_eq!(a.allocate("a").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(a.allocate("b").as_deref(), Some("10.244.1.0/24"));
        assert_eq!(a.allocate("c"), None);
        assert_eq!(a.allocate("c"), None);
        let reports = a.take_reports();
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert_eq!(
            reports.first().map(|r| r.reason),
            Some(REASON_CIDR_NOT_AVAILABLE)
        );
        // No reuse while the Node exists; released on delete.
        a.release("a");
        assert_eq!(a.allocate("c").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(a.allocate("a"), None);
    }

    #[test]
    fn a_pre_ipam_node_holding_the_whole_pool_refuses_expansion_with_safe_steps() {
        // F-131: an rc2 server stored the cluster CIDR on its own Node.
        let mut a = alloc("10.244.0.0/16", 24);
        assert_eq!(a.observe("cp", "10.244.0.0/16"), Observe::Held);
        // Kept as is (set-once; its pods may use any address of it).
        assert_eq!(a.allocate("cp").as_deref(), Some("10.244.0.0/16"));
        let hint = a
            .multi_block_hint("cp")
            .unwrap_or_else(|| panic!("no hint"));
        for want in [
            "node cp holds spec.podCIDR 10.244.0.0/16",
            "copy off any data",
            "kubectl drain cp --ignore-daemonsets`",
            "PodDisruptionBudgets",
            "rustkube.io/pod-cidr-migration=:NoSchedule",
            "evict only pods owned by a DaemonSet",
            "spec.nodeName=cp",
            "cni/ipam/rustkube",
            "--disable-agent",
            "kubectl delete node cp",
        ] {
            assert!(hint.contains(want), "{want:?} missing: {hint}");
        }
        // F-146: no up-front emptyDir discard.
        assert!(
            !hint.contains("--ignore-daemonsets --delete-emptydir-data"),
            "{hint}"
        );
        // F-166: no NoExecute taint (it evicts any pod outside the Eviction
        // API, bypassing PodDisruptionBudgets) and no direct pod deletion:
        // DaemonSet pods are evicted after the PDB-honoring drain succeeded.
        assert!(!hint.contains("NoExecute"), "{hint}");
        assert!(!hint.contains("delete pods"), "{hint}");
        assert!(!hint.contains("kubectl delete pod"), "{hint}");
        let order: Vec<usize> = [
            "(1)",
            "(2)",
            "until it succeeds",
            "(3)",
            "only after the drain succeeded",
            ":NoSchedule",
            "evict only pods owned by a DaemonSet",
            "/eviction -f -",
            "(4)",
            "(5)",
            "kubectl delete node",
        ]
        .iter()
        .map(|m| {
            hint.find(m)
                .unwrap_or_else(|| panic!("{m} missing: {hint}"))
        })
        .collect();
        assert!(order.is_sorted(), "{hint}");
        // A joining worker finds no block, and its report names the holder
        // and the steps instead of "use a larger --pod-cidr".
        assert_eq!(a.allocate("w1"), None);
        let reports = a.take_reports();
        let [r] = reports.as_slice() else {
            panic!("{reports:?}");
        };
        assert_eq!(
            (r.node.as_str(), r.reason),
            ("w1", REASON_CIDR_NOT_AVAILABLE)
        );
        assert!(r.message.contains(&hint), "{}", r.message);
        assert!(!r.message.contains("larger --pod-cidr"), "{}", r.message);
        // After the steps: re-registered with one block, workers get theirs.
        a.release("cp");
        assert_eq!(a.allocate("w1").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(a.allocate("cp").as_deref(), Some("10.244.1.0/24"));
        assert_eq!(a.multi_block_hint("cp"), None);
        assert_eq!(a.multi_block_hint("w1"), None);
        assert_eq!(a.multi_block_hint("absent"), None);
        // Plain exhaustion keeps the plain advice.
        let mut b = alloc("10.244.0.0/24", 24);
        assert_eq!(b.allocate("a").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(b.allocate("b"), None);
        assert!(
            b.take_reports()
                .first()
                .is_some_and(|r| r.message.contains("larger --pod-cidr"))
        );
    }

    #[test]
    fn preset_pod_cidrs_are_kept_skipped_and_overlaps_flagged() {
        let mut a = alloc("10.244.0.0/16", 24);
        assert_eq!(a.observe("w1", "10.244.1.0/24"), Observe::Held);
        assert_eq!(a.observe("w2", "10.244.2.0/24"), Observe::Held);
        // Idempotent re-observe.
        assert_eq!(a.observe("w1", "10.244.1.0/24"), Observe::Held);
        assert_eq!(a.allocate("cp").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(a.allocate("w3").as_deref(), Some("10.244.3.0/24"));
        // Outside the cluster range or not IPv4: nothing reserved.
        assert_eq!(a.observe("x", "198.51.100.0/24"), Observe::Outside);
        assert_eq!(a.observe("v6", "fd00::/64"), Observe::Outside);
        assert_eq!(a.allocate("w4").as_deref(), Some("10.244.4.0/24"));
        // A sub-block overlaps (reported from snapshots,
        // `report_snapshot`).
        assert_eq!(
            a.observe("bad", "10.244.1.128/25"),
            Observe::Overlap(vec!["w1".to_owned()])
        );
        assert_eq!(
            a.observe("bad", "10.244.1.128/25"),
            Observe::Overlap(vec!["w1".to_owned()])
        );
        let mut legacy = alloc("10.244.0.0/16", 24);
        assert_eq!(legacy.observe("cp", "10.244.0.0/16"), Observe::Held);
        assert_eq!(legacy.allocate("cp").as_deref(), Some("10.244.0.0/16"));
        assert_eq!(
            legacy.allocate("w1"),
            None,
            "a legacy /16 Node holds every block"
        );
        // Both overlapping Nodes keep the block reserved until both are gone.
        a.release("w1");
        assert_eq!(a.allocate("w5").as_deref(), Some("10.244.5.0/24"));
        a.release("bad");
        assert_eq!(a.allocate("w6").as_deref(), Some("10.244.1.0/24"));
    }

    #[test]
    fn residual_daemonset_pods_leave_through_the_eviction_api() {
        // F-166 (rc6): reading a budget's ALLOWED DISRUPTIONS reserves
        // nothing, so a later direct `kubectl delete pod` can spend an
        // allowance concurrent maintenance already took. Each residual
        // DaemonSet pod is submitted as a policy/v1 Eviction instead (the
        // apiserver checks and charges the budget atomically, or refuses
        // with 429 and disrupts nothing), and a refusal is re-run, never
        // turned into a delete.
        let policy =
            NodeCidrPolicy::new(cidr("10.244.0.0/16"), 24).unwrap_or_else(|e| panic!("{e}"));
        let hint = legacy_pod_cidr_steps("cp", "10.244.0.0/16", policy);
        for want in [
            "kubectl create --raw /api/v1/namespaces/NS/pods/NAME/eviction -f -",
            r#"{"apiVersion":"policy/v1","kind":"Eviction","metadata":{"name":"NAME","namespace":"NS"},"deleteOptions":{"preconditions":{"uid":"UID"}}}"#,
            "UID:.metadata.uid",
            "TooManyRequests (429)",
            "throttling",
            "unhealthyPodEvictionPolicy: AlwaysAllow",
            "re-run the same eviction",
            "never deleted directly",
        ] {
            assert!(hint.contains(want), "{want:?} missing: {hint}");
        }
        assert!(
            !hint.contains("kubectl delete pod"),
            "residual pods must not be deleted outside the Eviction API: {hint}"
        );
        assert!(
            !hint.contains("ALLOWED DISRUPTIONS"),
            "a budget read must not gate a disruption: {hint}"
        );
        let order: Vec<usize> = [
            "only after the drain succeeded",
            ":NoSchedule",
            "/eviction -f -",
            "TooManyRequests",
            "(4)",
        ]
        .iter()
        .map(|m| {
            hint.find(m)
                .unwrap_or_else(|| panic!("{m} missing: {hint}"))
        })
        .collect();
        assert!(order.is_sorted(), "{hint}");
    }

    #[test]
    fn shared_handle_serializes_claims() {
        let ipam = SharedIpam::new(
            NodeCidrPolicy::new(cidr("10.244.0.0/16"), 24).unwrap_or_else(|e| panic!("{e}")),
        );
        let other = ipam.clone();
        assert_eq!(ipam.allocate("cp").as_deref(), Some("10.244.0.0/24"));
        assert_eq!(other.allocate("w").as_deref(), Some("10.244.1.0/24"));
        assert_eq!(
            other
                .with(|a| a.assigned("cp").map(str::to_owned))
                .as_deref(),
            Some("10.244.0.0/24")
        );
    }
}
