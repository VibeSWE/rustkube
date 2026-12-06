//! Porcupine-style linearizability checker (Wing–Gong–Lowe + bitset memoization).
//!
//! A pure-Rust port of Anish Athalye's Porcupine / upstream Kubernetes & etcd
//! `correctness.Model` checker with:
//!
//! * Non-deterministic [`Model::steps`] support (essential for ambiguous
//!   `Unknown` writes under injected faults, leader failover, or network
//!   timeouts, where an operation may either have committed or not committed).
//! * Optional [`Model::partition`] splitting so independent key histories check
//!   in near-linear time while multi-key operations (`List`) check jointly.
//! * Iterative Wing–Gong–Lowe (WGL) doubly-linked event-list DFS with exact
//!   `(BitSet, State)` memoization (zero recursion stack overflow, zero hash
//!   collisions).
//! * Deterministic step-count, memo-table-size, and optional wall-clock timeout
//!   budget guards returning [`CheckResult::Unknown`] instead of hanging or
//!   falsely reporting linearizability.
//! * Rich [`Counterexample`] witness reporting on [`CheckResult::Illegal`]:
//!   deepest linearizable prefix and the exact blocking frontier operations.

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::hash::Hash;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// A single timed client operation in a concurrent history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Operation<I, O> {
    /// Unique operation identifier within the history.
    pub id: usize,
    /// Logical client/worker identifier that issued the operation.
    pub client_id: usize,
    /// Request input.
    pub input: I,
    /// Invocation timestamp (monotonic nanoseconds).
    pub call: u64,
    /// Observed response output.
    pub output: O,
    /// Completion timestamp (monotonic nanoseconds, `>= call`).
    pub return_: u64,
}

/// Sequential specification checked by Porcupine.
///
/// Mirrors upstream Go Porcupine's `Model` / etcd robustness `NonDeterministicModel`.
pub trait Model {
    /// Model state; must support exact equality and hashing for DFS memoization.
    type State: Clone + Eq + Hash + fmt::Debug;
    /// Request input type.
    type Input: Clone + fmt::Debug;
    /// Observed response type.
    type Output: Clone + fmt::Debug;

    /// Initial sequential state before any recorded operation.
    fn init(&self) -> Self::State;

    /// Appends all valid successor states reachable from `state` when applying
    /// `(input, output)`.
    ///
    /// Deterministic models push 0 or 1 states; non-deterministic models (e.g.
    /// ambiguous `Unknown` write outcomes) push all admissible outcomes.
    fn steps(
        &self,
        state: &Self::State,
        input: &Self::Input,
        output: &Self::Output,
        out: &mut Vec<Self::State>,
    );

    /// Operation-aware transition hook receiving the full [`Operation`] (including
    /// `id`, `call`, and `return_`). Defaults to [`Self::steps`].
    fn steps_op(
        &self,
        state: &Self::State,
        op: &Operation<Self::Input, Self::Output>,
        out: &mut Vec<Self::State>,
    ) {
        self.steps(state, &op.input, &op.output, out);
    }

    /// Returns the effective WGL linearization upper-bound timestamp for `op`.
    ///
    /// Defaults to `op.return_.max(op.call)`. Models may:
    /// * Extend indeterminate / timed-out writes' horizon (e.g. `u64::MAX`) while
    ///   preserving `op.return_` intact for diagnostics.
    /// * Tighten writes' commit deadline to an earlier watch receipt timestamp
    ///   (`t_recv`), or return a value `< op.call` to flag impossible causality.
    fn effective_return(&self, op: &Operation<Self::Input, Self::Output>) -> u64 {
        op.return_.max(op.call)
    }

    /// Optional hook marking a completed final state as inconclusive rather than
    /// fully verified (e.g. when a read could only be explained by unmodeled
    /// pre-epoch historical state or undecidable revision bounds).
    fn inconclusive_reason(&self, _state: &Self::State) -> Option<UnknownReason> {
        None
    }

    /// Optional hook rejecting a complete witness whose final state leaves an
    /// obligation of the history unmet (e.g. an externally observed commit
    /// that no linearized operation produced). Returns the reason; the search
    /// then backtracks exactly as if the last transition had been illegal.
    fn final_state_rejection(&self, _state: &Self::State) -> Option<String> {
        None
    }

    /// Splits operation indices into independent partitions checked separately.
    ///
    /// Default implementation places all operations in a single partition.
    fn partition(&self, ops: &[Operation<Self::Input, Self::Output>]) -> Vec<Vec<usize>> {
        if ops.is_empty() {
            Vec::new()
        } else {
            vec![(0..ops.len()).collect()]
        }
    }
}

/// Resource and time budgets for [`check_operations`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckConfig {
    /// Optional wall-clock timeout across the entire check.
    pub timeout: Option<Duration>,
    /// Maximum DFS state transitions before returning [`CheckResult::Unknown`].
    pub max_steps: usize,
    /// Maximum memoization cache entries before returning [`CheckResult::Unknown`].
    pub max_cache_entries: usize,
}

impl Default for CheckConfig {
    fn default() -> Self {
        Self {
            timeout: Some(Duration::from_secs(30)),
            max_steps: 2_000_000,
            max_cache_entries: 500_000,
        }
    }
}

/// Reason why a linearizability check terminated inconclusively.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum UnknownReason {
    /// Wall-clock timeout budget was exceeded.
    Timeout,
    /// Deterministic DFS step budget (`CheckConfig::max_steps`) was exceeded.
    StepBudgetExceeded,
    /// Memoization table budget (`CheckConfig::max_cache_entries`) was exceeded.
    CacheBudgetExceeded,
    /// History depended on unmodeled pre-epoch historical state (`rv < initial_rev`
    /// or stale `rv=0` snapshot predating the baseline).
    PreEpochHistory,
    /// Hidden revision intervals were undecidable within model bounds.
    UndecidableRevisionBounds,
}

impl fmt::Display for UnknownReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("timeout exceeded"),
            Self::StepBudgetExceeded => f.write_str("DFS step budget exceeded"),
            Self::CacheBudgetExceeded => f.write_str("memoization cache budget exceeded"),
            Self::PreEpochHistory => f.write_str("unverifiable pre-epoch historical state"),
            Self::UndecidableRevisionBounds => {
                f.write_str("undecidable revision bounds within model constraints")
            }
        }
    }
}

/// Counterexample diagnostic returned when a history is NOT linearizable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Counterexample<I, O> {
    /// Zero-based partition index that failed.
    pub partition_index: usize,
    /// Operation IDs of the deepest linearizable prefix reached before search stalled.
    pub max_linearized_prefix: Vec<usize>,
    /// Unlinearized operations at the deepest frontier (up to the earliest
    /// unlinearized return boundary) that could not extend the prefix.
    pub blocking_ops: Vec<Operation<I, O>>,
    /// Human-readable diagnostic summary.
    pub summary: String,
    /// Total DFS transitions explored.
    pub steps: usize,
    /// Memoization cache hits.
    pub cache_hits: usize,
}

impl<I: fmt::Debug, O: fmt::Debug> fmt::Display for Counterexample<I, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "non-linearizable history (partition {}, steps={}, cache_hits={}): {}",
            self.partition_index, self.steps, self.cache_hits, self.summary
        )
    }
}

/// Outcome of [`check_operations`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CheckResult<I, O> {
    /// A valid linearization witness (ordered operation IDs) was found.
    Linearizable {
        /// Ordered operation IDs forming a valid sequential execution.
        linearization: Vec<usize>,
        /// Total DFS transitions explored.
        steps: usize,
        /// Memoization cache hits.
        cache_hits: usize,
    },
    /// No valid linearization exists; carries a witness counterexample.
    Illegal(Box<Counterexample<I, O>>),
    /// Search stopped early due to a configured budget guard.
    Unknown {
        /// Which budget guard tripped.
        reason: UnknownReason,
        /// Total DFS transitions explored prior to stopping.
        steps: usize,
        /// Memoization cache hits prior to stopping.
        cache_hits: usize,
    },
}

impl<I, O> CheckResult<I, O> {
    /// Returns `true` iff the history was proven linearizable.
    #[must_use]
    pub const fn is_linearizable(&self) -> bool {
        matches!(self, Self::Linearizable { .. })
    }

    /// Returns `true` iff the history was proven non-linearizable.
    #[must_use]
    pub const fn is_illegal(&self) -> bool {
        matches!(self, Self::Illegal(_))
    }
}

/// Compact bitset representing the set of linearized operation indices within a partition.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn new(bits: usize) -> Self {
        let words = bits.div_ceil(64);
        Self {
            words: vec![0u64; words],
        }
    }

    fn set(&mut self, bit: usize) {
        let word = bit / 64;
        let offset = bit % 64;
        if let Some(w) = self.words.get_mut(word) {
            *w |= 1u64 << offset;
        }
    }

    fn clear(&mut self, bit: usize) {
        let word = bit / 64;
        let offset = bit % 64;
        if let Some(w) = self.words.get_mut(word) {
            *w &= !(1u64 << offset);
        }
    }
}

const NONE: usize = usize::MAX;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum EventKind {
    Call,
    Return,
}

#[derive(Clone, Debug)]
struct Node {
    kind: EventKind,
    /// Local operation index within the partition (`0..n`).
    local_op: usize,
    /// Partner node index (`Call` -> `Return`, `Return` -> `Call`).
    partner: usize,
    prev: usize,
    next: usize,
}

/// Doubly-linked list of call/return endpoints for Wing–Gong–Lowe DFS.
struct EventList {
    head: usize,
    nodes: Vec<Node>,
}

impl EventList {
    fn build<I, O>(ops: &[&Operation<I, O>], effective_returns: &[u64]) -> Self {
        let n = ops.len();
        let mut raw: Vec<(u64, u8, usize, EventKind)> = Vec::with_capacity(n * 2);
        for (local_idx, op) in ops.iter().enumerate() {
            let ret = effective_returns
                .get(local_idx)
                .copied()
                .unwrap_or(op.return_)
                .max(op.call);
            // Put Call (0) before Return (1) at identical timestamps so zero-duration
            // ops have Call before Return and touching ops remain concurrent.
            raw.push((op.call, 0, local_idx, EventKind::Call));
            raw.push((ret, 1, local_idx, EventKind::Return));
        }
        raw.sort_by_key(|&(t, k, idx, _)| (t, k, idx));

        // Node 0 is the sentinel head.
        let mut nodes = Vec::with_capacity(raw.len() + 1);
        nodes.push(Node {
            kind: EventKind::Call,
            local_op: NONE,
            partner: NONE,
            prev: NONE,
            next: if raw.is_empty() { NONE } else { 1 },
        });

        let mut call_pos = vec![NONE; n];
        let mut ret_pos = vec![NONE; n];
        for (i, &(_, _, local_op, kind)) in raw.iter().enumerate() {
            let node_idx = i + 1;
            match kind {
                EventKind::Call => call_pos[local_op] = node_idx,
                EventKind::Return => ret_pos[local_op] = node_idx,
            }
            let prev = i; // sentinel is 0
            let next = if i + 1 < raw.len() {
                node_idx + 1
            } else {
                NONE
            };
            nodes.push(Node {
                kind,
                local_op,
                partner: NONE,
                prev,
                next,
            });
        }
        for local_op in 0..n {
            let c = call_pos[local_op];
            let r = ret_pos[local_op];
            nodes[c].partner = r;
            nodes[r].partner = c;
        }
        Self { head: 0, nodes }
    }

    fn is_empty(&self) -> bool {
        self.nodes[self.head].next == NONE
    }

    fn first(&self) -> usize {
        self.nodes[self.head].next
    }

    /// Unlinks both the `Call` node and its matching `Return` node in O(1).
    fn lift(&mut self, call_idx: usize) {
        let ret_idx = self.nodes[call_idx].partner;
        self.unlink(call_idx);
        self.unlink(ret_idx);
    }

    /// Re-links both nodes in exact reverse order of [`Self::lift`].
    fn unlift(&mut self, call_idx: usize) {
        let ret_idx = self.nodes[call_idx].partner;
        self.relink(ret_idx);
        self.relink(call_idx);
    }

    fn unlink(&mut self, idx: usize) {
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        if prev != NONE {
            self.nodes[prev].next = next;
        }
        if next != NONE {
            self.nodes[next].prev = prev;
        }
    }

    fn relink(&mut self, idx: usize) {
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        if prev != NONE {
            self.nodes[prev].next = idx;
        }
        if next != NONE {
            self.nodes[next].prev = idx;
        }
    }

    /// Collects local operation indices from `head.next` up to the first
    /// unlinearized `Return` boundary (the minimal blocking frontier).
    fn frontier_ops(&self) -> Vec<usize> {
        let mut out = Vec::new();
        let mut cur = self.first();
        while cur != NONE {
            let node = &self.nodes[cur];
            match node.kind {
                EventKind::Call => out.push(node.local_op),
                EventKind::Return => break,
            }
            cur = node.next;
        }
        out
    }
}

struct Frame<S> {
    call_idx: usize,
    local_op: usize,
    saved_state: S,
    /// Remaining alternative successor states for this same `call_idx` (for
    /// non-deterministic models such as `Unknown` writes).
    alt_states: Vec<S>,
}

/// One operation and the resulting model state along an accepted linearization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WitnessStep<S> {
    /// Operation ID linearized at this step.
    pub op_id: usize,
    /// Model state immediately after applying `op_id`.
    pub state_after: S,
}

/// Checks whether a concurrent history `ops` is linearizable with respect to `model`.
pub fn check_operations<M: Model>(
    model: &M,
    ops: &[Operation<M::Input, M::Output>],
    config: &CheckConfig,
) -> CheckResult<M::Input, M::Output> {
    check_operations_with_witness(model, ops, config).0
}

/// Return type of [`check_operations_with_witness`]: the Porcupine verdict plus
/// the optional single-partition witness trace.
pub type CheckWithWitness<M> = (
    CheckResult<<M as Model>::Input, <M as Model>::Output>,
    Option<Vec<WitnessStep<<M as Model>::State>>>,
);

/// Like [`check_operations`], and when the history is linearizable in a single
/// partition (as [`crate::kv_model::KvModel`] always uses) also returns the
/// exact sequence of `(op_id, state_after)` steps from the accepted witness.
///
/// The witness trace is reconstructed directly from the WGL DFS stack without
/// adding any path-dependent data to [`Model::State`], preserving exact
/// `(BitSet, State)` memoization.
#[allow(clippy::too_many_lines)]
pub fn check_operations_with_witness<M: Model>(
    model: &M,
    ops: &[Operation<M::Input, M::Output>],
    config: &CheckConfig,
) -> CheckWithWitness<M> {
    let deadline = config.timeout.map(|d| Instant::now() + d);
    if let Some(dl) = deadline {
        if Instant::now() >= dl {
            return (
                CheckResult::Unknown {
                    reason: UnknownReason::Timeout,
                    steps: 0,
                    cache_hits: 0,
                },
                None,
            );
        }
    }

    let partitions = model.partition(ops);
    let single_partition = partitions.len() <= 1;
    let mut part_witnesses: Vec<Vec<usize>> = Vec::with_capacity(partitions.len());
    let mut single_witness_steps: Option<Vec<WitnessStep<M::State>>> = None;
    let mut total_steps = 0usize;
    let mut total_cache_hits = 0usize;

    // A history without a single operation still has one witness, the empty
    // one, and its final state is the initial state. The model's terminal
    // obligations (and its inconclusive marker) apply to that witness exactly
    // as they do to any other; no partition search would ever evaluate them.
    if partitions
        .iter()
        .all(|indices| indices.iter().all(|&i| i >= ops.len()))
    {
        let initial = model.init();
        if let Some(why) = model.final_state_rejection(&initial) {
            return (
                CheckResult::Illegal(Box::new(Counterexample {
                    partition_index: 0,
                    max_linearized_prefix: Vec::new(),
                    blocking_ops: Vec::new(),
                    summary: format!(
                        "empty history: the initial state leaves an obligation unmet: {why}"
                    ),
                    steps: 0,
                    cache_hits: 0,
                })),
                None,
            );
        }
        if let Some(reason) = model.inconclusive_reason(&initial) {
            return (
                CheckResult::Unknown {
                    reason,
                    steps: 0,
                    cache_hits: 0,
                },
                None,
            );
        }
        single_witness_steps = Some(Vec::new());
    }

    for (part_idx, indices) in partitions.into_iter().enumerate() {
        let valid_indices: Vec<usize> = indices.into_iter().filter(|&i| i < ops.len()).collect();
        let part_ops: Vec<&Operation<M::Input, M::Output>> =
            valid_indices.iter().map(|&i| &ops[i]).collect();
        if part_ops.is_empty() {
            continue;
        }
        let remaining_steps = config.max_steps.saturating_sub(total_steps);
        let sub_cfg = CheckConfig {
            timeout: deadline.map(|dl| dl.saturating_duration_since(Instant::now())),
            max_steps: remaining_steps,
            max_cache_entries: config.max_cache_entries,
        };
        match check_partition(model, &part_ops, part_idx, &sub_cfg, deadline) {
            PartitionOutcome::Linearizable {
                local_order,
                witness_steps,
                steps,
                cache_hits,
            } => {
                total_steps = total_steps.saturating_add(steps);
                total_cache_hits = total_cache_hits.saturating_add(cache_hits);
                let global_order: Vec<usize> =
                    local_order.into_iter().map(|l| valid_indices[l]).collect();
                part_witnesses.push(global_order);
                if single_partition {
                    single_witness_steps = Some(witness_steps);
                }
            }
            PartitionOutcome::Illegal(mut ce) => {
                ce.steps = ce.steps.saturating_add(total_steps);
                ce.cache_hits = ce.cache_hits.saturating_add(total_cache_hits);
                return (CheckResult::Illegal(ce), None);
            }
            PartitionOutcome::Unknown {
                reason,
                steps,
                cache_hits,
            } => {
                return (
                    CheckResult::Unknown {
                        reason,
                        steps: total_steps.saturating_add(steps),
                        cache_hits: total_cache_hits.saturating_add(cache_hits),
                    },
                    None,
                );
            }
        }
    }

    let combined_linearization = merge_partition_witnesses(ops, &part_witnesses);

    if let Some(dl) = deadline {
        if Instant::now() >= dl {
            return (
                CheckResult::Unknown {
                    reason: UnknownReason::Timeout,
                    steps: total_steps,
                    cache_hits: total_cache_hits,
                },
                None,
            );
        }
    }

    (
        CheckResult::Linearizable {
            linearization: combined_linearization,
            steps: total_steps,
            cache_hits: total_cache_hits,
        },
        single_witness_steps,
    )
}

/// Merges per-partition global-index linearizations into a single total order
/// preserving BOTH every partition's internal sequential order AND global
/// real-time happens-before order (`x.return_ < y.call => x before y`).
fn merge_partition_witnesses<I, O>(
    ops: &[Operation<I, O>],
    part_witnesses: &[Vec<usize>],
) -> Vec<usize> {
    if part_witnesses.len() <= 1 {
        return part_witnesses
            .first()
            .map(|seq| seq.iter().map(|&idx| ops[idx].id).collect())
            .unwrap_or_default();
    }
    let total_len: usize = part_witnesses.iter().map(Vec::len).sum();
    let mut tagged: Vec<(u64, usize, usize, usize)> = Vec::with_capacity(total_len);
    for (part_idx, seq) in part_witnesses.iter().enumerate() {
        let mut earliest_lin = 0u64;
        for (pos, &global_idx) in seq.iter().enumerate() {
            let op = &ops[global_idx];
            earliest_lin = earliest_lin.max(op.call);
            tagged.push((earliest_lin, part_idx, pos, op.id));
        }
    }
    tagged.sort_by_key(|&(lin_t, part_idx, pos, _)| (lin_t, part_idx, pos));
    tagged.into_iter().map(|(_, _, _, id)| id).collect()
}

enum PartitionOutcome<S, I, O> {
    Linearizable {
        local_order: Vec<usize>,
        witness_steps: Vec<WitnessStep<S>>,
        steps: usize,
        cache_hits: usize,
    },
    Illegal(Box<Counterexample<I, O>>),
    Unknown {
        reason: UnknownReason,
        steps: usize,
        cache_hits: usize,
    },
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn check_partition<M: Model>(
    model: &M,
    ops: &[&Operation<M::Input, M::Output>],
    partition_index: usize,
    config: &CheckConfig,
    deadline: Option<Instant>,
) -> PartitionOutcome<M::State, M::Input, M::Output> {
    if let Some(dl) = deadline {
        if Instant::now() >= dl {
            return PartitionOutcome::Unknown {
                reason: UnknownReason::Timeout,
                steps: 0,
                cache_hits: 0,
            };
        }
    }

    let n = ops.len();
    let mut effective_returns = Vec::with_capacity(n);
    for op in ops {
        let eff_ret = model.effective_return(op);
        if eff_ret < op.call {
            let blocking = vec![(*op).clone()];
            let summary = format!(
                "partition {partition_index}: impossible causality on op#{} (effective_return {eff_ret} < call {})",
                op.id, op.call
            );
            return PartitionOutcome::Illegal(Box::new(Counterexample {
                partition_index,
                max_linearized_prefix: Vec::new(),
                blocking_ops: blocking,
                summary,
                steps: 0,
                cache_hits: 0,
            }));
        }
        effective_returns.push(eff_ret);
    }

    let mut list = EventList::build(ops, &effective_returns);
    let mut linearized = BitSet::new(n);
    let mut state = model.init();
    let mut visited: HashSet<(BitSet, M::State)> = HashSet::new();
    let mut stack: Vec<Frame<M::State>> = Vec::with_capacity(n);
    let mut path_local: Vec<usize> = Vec::with_capacity(n);
    let mut path_ids: Vec<usize> = Vec::with_capacity(n);
    let mut next_states: Vec<M::State> = Vec::with_capacity(4);

    let mut steps = 0usize;
    let mut cache_hits = 0usize;
    let mut best_prefix: Vec<usize> = Vec::new();
    let mut best_frontier: Vec<usize> = list.frontier_ops();
    let mut found_inconclusive: Option<UnknownReason> = None;
    let mut final_rejection: Option<String> = None;
    let mut cur = list.first();

    loop {
        if list.is_empty() {
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return PartitionOutcome::Unknown {
                        reason: UnknownReason::Timeout,
                        steps,
                        cache_hits,
                    };
                }
            }
            if let Some(why) = model.final_state_rejection(&state) {
                // Every operation is linearized, but this witness is not
                // admissible: backtrack and keep searching.
                final_rejection.get_or_insert(why);
            } else if let Some(reason) = model.inconclusive_reason(&state) {
                found_inconclusive.get_or_insert(reason);
                // Keep searching for a strictly verified linearization before
                // falling back to `Unknown`.
            } else {
                let mut witness_steps = Vec::with_capacity(path_ids.len());
                for (i, &op_id) in path_ids.iter().enumerate() {
                    let state_after = if let Some(next_frame) = stack.get(i + 1) {
                        next_frame.saved_state.clone()
                    } else {
                        state.clone()
                    };
                    witness_steps.push(WitnessStep { op_id, state_after });
                }
                return PartitionOutcome::Linearizable {
                    local_order: path_local,
                    witness_steps,
                    steps,
                    cache_hits,
                };
            }
        }

        if steps >= config.max_steps {
            return PartitionOutcome::Unknown {
                reason: UnknownReason::StepBudgetExceeded,
                steps,
                cache_hits,
            };
        }
        if (steps & 0x3FF) == 0 {
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return PartitionOutcome::Unknown {
                        reason: UnknownReason::Timeout,
                        steps,
                        cache_hits,
                    };
                }
            }
        }

        let advanced = if !list.is_empty() && cur != NONE && list.nodes[cur].kind == EventKind::Call
        {
            let local_op = list.nodes[cur].local_op;
            let op = ops[local_op];
            steps += 1;
            next_states.clear();
            model.steps_op(&state, op, &mut next_states);

            let mut candidate_iter = next_states.drain(..);
            let mut chosen: Option<M::State> = None;
            let mut alts: Vec<M::State> = Vec::new();
            linearized.set(local_op);
            for ns in candidate_iter.by_ref() {
                if visited.contains(&(linearized.clone(), ns.clone())) {
                    cache_hits += 1;
                } else if chosen.is_none() {
                    chosen = Some(ns);
                } else {
                    alts.push(ns);
                }
            }
            if let Some(next_state) = chosen {
                list.lift(cur);
                let saved_state = std::mem::replace(&mut state, next_state);
                stack.push(Frame {
                    call_idx: cur,
                    local_op,
                    saved_state,
                    alt_states: alts,
                });
                path_local.push(local_op);
                path_ids.push(op.id);
                if path_ids.len() > best_prefix.len() {
                    best_prefix.clone_from(&path_ids);
                    best_frontier = list.frontier_ops();
                }
                cur = list.first();
                true
            } else {
                linearized.clear(local_op);
                cur = list.nodes[cur].next;
                false
            }
        } else {
            // Reached a Return boundary, end, or inconclusive leaf without finding
            // a verified extension: memoize non-leaf dead states and backtrack.
            if !list.is_empty() {
                if visited.len() >= config.max_cache_entries {
                    return PartitionOutcome::Unknown {
                        reason: UnknownReason::CacheBudgetExceeded,
                        steps,
                        cache_hits,
                    };
                }
                visited.insert((linearized.clone(), state.clone()));
            }

            let mut resumed = false;
            while let Some(mut frame) = stack.pop() {
                if let Some(alt_state) = frame.alt_states.pop() {
                    if !visited.contains(&(linearized.clone(), alt_state.clone())) {
                        state = alt_state;
                        stack.push(frame);
                        cur = list.first();
                        resumed = true;
                        break;
                    }
                    cache_hits += 1;
                    // Keep checking remaining alt_states for this frame.
                    stack.push(frame);
                    continue;
                }
                path_local.pop();
                path_ids.pop();
                linearized.clear(frame.local_op);
                list.unlift(frame.call_idx);
                state = frame.saved_state;
                cur = list.nodes[frame.call_idx].next;
                resumed = true;
                break;
            }
            if !resumed {
                if let Some(reason) = found_inconclusive {
                    return PartitionOutcome::Unknown {
                        reason,
                        steps,
                        cache_hits,
                    };
                }
                let blocking_ops: Vec<Operation<M::Input, M::Output>> =
                    best_frontier.iter().map(|&idx| ops[idx].clone()).collect();
                let mut summary = format_counterexample_summary(
                    &best_prefix,
                    &blocking_ops,
                    ops.len(),
                    partition_index,
                );
                if let Some(why) = final_rejection {
                    let _written = write!(
                        summary,
                        "; every complete ordering reached was rejected at its final state: {why}"
                    );
                }
                return PartitionOutcome::Illegal(Box::new(Counterexample {
                    partition_index,
                    max_linearized_prefix: best_prefix,
                    blocking_ops,
                    summary,
                    steps,
                    cache_hits,
                }));
            }
            true
        };
        let _ = advanced;
    }
}

fn format_counterexample_summary<I: fmt::Debug, O: fmt::Debug>(
    prefix: &[usize],
    blocking: &[Operation<I, O>],
    total: usize,
    partition: usize,
) -> String {
    let mut s = format!(
        "partition {partition}: linearized at most {}/{total} ops (prefix={prefix:?}); blocking frontier ({} op(s)): ",
        prefix.len(),
        blocking.len()
    );
    for (idx, op) in blocking.iter().take(6).enumerate() {
        if idx > 0 {
            s.push_str("; ");
        }
        let _written = write!(
            s,
            "op#{} [c={}, {}..{}] {:?} -> {:?}",
            op.id, op.client_id, op.call, op.return_, op.input, op.output
        );
    }
    if blocking.len() > 6 {
        let _written = write!(s, " ... (+{} more)", blocking.len() - 6);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Classic single-register model used to sanity-check Porcupine WGL DFS.
    struct RegisterModel;

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum RegIn {
        Read,
        Write(u64),
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum RegOut {
        Val(u64),
        Ok,
        Unknown,
    }

    impl Model for RegisterModel {
        type State = u64;
        type Input = RegIn;
        type Output = RegOut;

        fn init(&self) -> u64 {
            0
        }

        fn steps(&self, state: &u64, input: &RegIn, output: &RegOut, out: &mut Vec<u64>) {
            match (input, output) {
                (RegIn::Read, RegOut::Val(v)) => {
                    if v == state {
                        out.push(*state);
                    }
                }
                (RegIn::Write(v), RegOut::Ok) => out.push(*v),
                (RegIn::Write(v), RegOut::Unknown) => {
                    out.push(*state);
                    out.push(*v);
                }
                _ => {}
            }
        }
    }

    #[test]
    fn concurrent_register_history_is_linearizable() {
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: RegIn::Write(100),
                call: 0,
                output: RegOut::Ok,
                return_: 100,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: RegIn::Read,
                call: 25,
                output: RegOut::Val(100),
                return_: 75,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: RegIn::Read,
                call: 30,
                output: RegOut::Val(0),
                return_: 60,
            },
        ];
        let res = check_operations(&RegisterModel, &ops, &CheckConfig::default());
        assert!(res.is_linearizable(), "{res:?}");
    }

    #[test]
    fn stale_read_after_write_is_illegal_with_counterexample() {
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: RegIn::Write(100),
                call: 0,
                output: RegOut::Ok,
                return_: 50,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: RegIn::Read,
                call: 60,
                output: RegOut::Val(0),
                return_: 90,
            },
        ];
        let res = check_operations(&RegisterModel, &ops, &CheckConfig::default());
        match res {
            CheckResult::Illegal(ce) => {
                assert_eq!(ce.max_linearized_prefix, vec![0]);
                assert_eq!(ce.blocking_ops.len(), 1);
                assert_eq!(ce.blocking_ops[0].id, 1);
                assert!(ce.summary.contains("op#1"));
            }
            other => panic!("expected Illegal, got {other:?}"),
        }
    }

    #[test]
    fn unknown_write_nondeterminism_linearizes_both_committed_and_uncommitted() {
        let committed_ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: RegIn::Write(42),
                call: 0,
                output: RegOut::Unknown,
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: RegIn::Read,
                call: 30,
                output: RegOut::Val(42),
                return_: 40,
            },
        ];
        assert!(
            check_operations(&RegisterModel, &committed_ops, &CheckConfig::default())
                .is_linearizable()
        );

        let uncommitted_ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: RegIn::Write(42),
                call: 0,
                output: RegOut::Unknown,
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: RegIn::Read,
                call: 30,
                output: RegOut::Val(0),
                return_: 40,
            },
        ];
        assert!(
            check_operations(&RegisterModel, &uncommitted_ops, &CheckConfig::default())
                .is_linearizable()
        );
    }

    #[test]
    fn step_budget_guard_returns_unknown() {
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: RegIn::Write(1),
                call: 0,
                output: RegOut::Ok,
                return_: 10,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: RegIn::Read,
                call: 20,
                output: RegOut::Val(1),
                return_: 30,
            },
        ];
        let cfg = CheckConfig {
            timeout: None,
            max_steps: 1,
            max_cache_entries: 1024,
        };
        assert!(matches!(
            check_operations(&RegisterModel, &ops, &cfg),
            CheckResult::Unknown {
                reason: UnknownReason::StepBudgetExceeded,
                ..
            }
        ));
    }

    #[test]
    fn partitioned_witness_preserves_realtime_order() {
        struct TwoPartReg;
        impl Model for TwoPartReg {
            type State = u64;
            type Input = (usize, RegIn);
            type Output = RegOut;

            fn init(&self) -> u64 {
                0
            }

            fn steps(
                &self,
                state: &u64,
                input: &(usize, RegIn),
                output: &RegOut,
                out: &mut Vec<u64>,
            ) {
                RegisterModel.steps(state, &input.1, output, out);
            }

            fn partition(&self, ops: &[Operation<Self::Input, Self::Output>]) -> Vec<Vec<usize>> {
                let mut p0 = Vec::new();
                let mut p1 = Vec::new();
                for (i, op) in ops.iter().enumerate() {
                    if op.input.0 == 0 {
                        p0.push(i);
                    } else {
                        p1.push(i);
                    }
                }
                vec![p0, p1]
            }
        }

        // Partition 0 runs at t=100..110, Partition 1 runs strictly earlier at t=10..20.
        let ops = vec![
            Operation {
                id: 10,
                client_id: 0,
                input: (0, RegIn::Write(1)),
                call: 100,
                output: RegOut::Ok,
                return_: 110,
            },
            Operation {
                id: 20,
                client_id: 1,
                input: (1, RegIn::Write(2)),
                call: 10,
                output: RegOut::Ok,
                return_: 20,
            },
            Operation {
                id: 21,
                client_id: 1,
                input: (1, RegIn::Read),
                call: 30,
                output: RegOut::Val(2),
                return_: 40,
            },
        ];
        match check_operations(&TwoPartReg, &ops, &CheckConfig::default()) {
            CheckResult::Linearizable { linearization, .. } => {
                // Ops 20 and 21 completed strictly before op 10 was invoked.
                assert_eq!(linearization, vec![20, 21, 10]);
            }
            other => panic!("expected Linearizable, got {other:?}"),
        }
    }

    // R5 finding 5: the empty history has exactly one witness (the empty
    // one), so a model's terminal obligation is evaluated on the initial
    // state instead of being skipped along with the partition search.
    #[test]
    fn r5_p0_5_empty_history_still_evaluates_terminal_obligations() {
        struct Obligated {
            unmet: bool,
            inconclusive: bool,
        }
        impl Model for Obligated {
            type State = u64;
            type Input = RegIn;
            type Output = RegOut;

            fn init(&self) -> u64 {
                0
            }

            fn steps(&self, state: &u64, input: &RegIn, output: &RegOut, out: &mut Vec<u64>) {
                RegisterModel.steps(state, input, output, out);
            }

            fn final_state_rejection(&self, _state: &u64) -> Option<String> {
                self.unmet.then(|| "obligation".to_owned())
            }

            fn inconclusive_reason(&self, _state: &u64) -> Option<UnknownReason> {
                self.inconclusive.then_some(UnknownReason::PreEpochHistory)
            }
        }
        let check = |unmet, inconclusive| {
            check_operations(
                &Obligated {
                    unmet,
                    inconclusive,
                },
                &[],
                &CheckConfig::default(),
            )
        };
        match check(true, false) {
            CheckResult::Illegal(ce) => {
                assert!(ce.max_linearized_prefix.is_empty());
                assert!(ce.summary.contains("obligation"), "{}", ce.summary);
            }
            other => panic!("expected Illegal for an unmet terminal obligation, got {other:?}"),
        }
        // A proved rejection outranks an inconclusive marker.
        assert!(check(true, true).is_illegal());
        assert!(matches!(
            check(false, true),
            CheckResult::Unknown {
                reason: UnknownReason::PreEpochHistory,
                ..
            }
        ));
        match check(false, false) {
            CheckResult::Linearizable { linearization, .. } => assert!(linearization.is_empty()),
            other => panic!("the empty history with no obligation must pass, got {other:?}"),
        }
    }

    #[test]
    fn expired_deadline_never_returns_success_witness() {
        let ops = vec![Operation {
            id: 0,
            client_id: 0,
            input: RegIn::Write(1),
            call: 0,
            output: RegOut::Ok,
            return_: 10,
        }];
        let cfg = CheckConfig {
            timeout: Some(Duration::ZERO),
            max_steps: 1024,
            max_cache_entries: 1024,
        };
        assert!(matches!(
            check_operations(&RegisterModel, &ops, &cfg),
            CheckResult::Unknown {
                reason: UnknownReason::Timeout,
                ..
            }
        ));
    }
}
