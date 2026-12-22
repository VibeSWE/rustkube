//! Exit criterion 1: seeded DST of 3- and 5-voter clusters under partitions (symmetric,
//! asymmetric, leader isolation), leader / follower crash + restart, message drop,
//! duplication and reordering and fsync stalls, with a concurrent workload of put /
//! create / CAS update / delete / multi-key batch / compaction / linearizable get /
//! linearizable range.
//!
//! Checked per seed (any failure prints the seed):
//! * **election safety** — at most one leader per term, ever;
//! * **agreement** — every replica applies the identical change set at every revision;
//! * **linearizability** — every acknowledged write is in the history at its revision
//!   **with the value the client submitted** (never merely "the response agrees with the
//!   watch") and ordered after everything that completed before it was invoked; every
//!   read / conflict observed the exact history state at its revision, which is at least
//!   the frontier at invocation; a `NotFound` delete is checked against the model (the
//!   key was absent at some revision in its window); a write answered with a definite
//!   failure never appears;
//! * **convergence** — after healing, every replica applies the same index, the history
//!   is gap-free up to the head, and every replica's keyspace equals the history's.

use std::collections::BTreeMap;

use bytes::Bytes;
use rk_raft_store::ha::Request;
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::{Proposal, ProposalResult};
use rk_store_api::{
    BatchOp, BatchTxnRequest, INITIAL_REVISION, KvEntry, Revision, StoreError, TxnOutcome,
    TxnRequest,
};

use crate::sim::{Cluster, ClusterSpec};

const KEYS: u64 = 8;

#[derive(Clone, Debug)]
enum Op {
    Put { key: Bytes, val: Bytes },
    Create { key: Bytes, val: Bytes },
    Update { key: Bytes, expect: u64, val: Bytes },
    Delete { key: Bytes, expect: Option<u64> },
    Batch { ops: Vec<(Bytes, Option<Bytes>)> },
    Compact,
    Get { key: Bytes },
    List,
}

impl Op {
    fn is_write(&self) -> bool {
        !matches!(self, Op::Get { .. } | Op::List)
    }
}

#[derive(Debug)]
struct Pending {
    op: Op,
    node: u64,
    lo: u64,
}

#[derive(Debug)]
enum Observed {
    Txn(TxnOutcome),
    Batch {
        rev: u64,
        mutated: bool,
        results: Vec<bool>,
    },
    Get {
        entry: Option<KvEntry>,
        rev: u64,
    },
    List {
        entries: Vec<KvEntry>,
        rev: u64,
    },
    Compact,
    /// `delete` of a key the leader found absent (a linearizable read outcome).
    NotFound,
}

#[derive(Debug)]
struct Done {
    op: Op,
    lo: u64,
    hi: u64,
    obs: Observed,
}

#[derive(Default)]
pub struct Workload {
    any_node_writes: bool,
    max_pending: usize,
    /// Issues reads only.
    pub reads_only: bool,
    next_id: ReqId,
    next_val: u64,
    pending: BTreeMap<ReqId, Pending>,
    done: Vec<Done>,
    failed_values: Vec<Bytes>,
    frontier: u64,
    last_seen: BTreeMap<Bytes, u64>,
    uncertain: u64,
    ok: u64,
    rejected: u64,
}

fn key(i: u64) -> Bytes {
    Bytes::from(format!("/k/{i}"))
}

impl Workload {
    fn val(&mut self) -> Bytes {
        self.next_val += 1;
        Bytes::from(format!("v{}", self.next_val))
    }

    fn gen_op(&mut self, c: &mut Cluster) -> Op {
        let k = key(c.rng.gen_range(0..KEYS));
        match c.rng.gen_range(0..100) {
            0..=19 => Op::Put {
                key: k,
                val: self.val(),
            },
            20..=27 => Op::Create {
                key: k,
                val: self.val(),
            },
            28..=39 => {
                let expect = self
                    .last_seen
                    .get(&k)
                    .copied()
                    .unwrap_or(INITIAL_REVISION + 1);
                Op::Update {
                    key: k,
                    expect,
                    val: self.val(),
                }
            }
            40..=47 => {
                let expect = if c.rng.gen_bool() {
                    self.last_seen.get(&k).copied()
                } else {
                    None
                };
                Op::Delete { key: k, expect }
            }
            48..=55 => {
                let n = c.rng.gen_range(1..4);
                let mut ops = Vec::new();
                for _ in 0..n {
                    let k = key(c.rng.gen_range(0..KEYS));
                    if ops.iter().any(|(x, _): &(Bytes, Option<Bytes>)| *x == k) {
                        continue;
                    }
                    let v = if c.rng.chance(3, 4) {
                        Some(self.val())
                    } else {
                        None
                    };
                    ops.push((k, v));
                }
                Op::Batch { ops }
            }
            56..=58 => Op::Compact,
            59..=84 => Op::Get { key: k },
            _ => Op::List,
        }
    }

    fn request(&self, op: &Op, compact_to: u64) -> Request {
        let p = match op {
            Op::Put { key, val } => Proposal::Txn(TxnRequest::put(key.clone(), val.clone())),
            Op::Create { key, val } => Proposal::Txn(TxnRequest::create(key.clone(), val.clone())),
            Op::Update { key, expect, val } => Proposal::Txn(TxnRequest::update(
                key.clone(),
                Revision(*expect),
                val.clone(),
            )),
            Op::Delete { key, expect } => {
                Proposal::Txn(TxnRequest::delete(key.clone(), expect.map(Revision)))
            }
            Op::Batch { ops } => Proposal::Batch(BatchTxnRequest::new(
                ops.iter()
                    .map(|(k, v)| match v {
                        Some(v) => BatchOp::put(k.clone(), v.clone()),
                        None => BatchOp::delete(k.clone()),
                    })
                    .collect(),
            )),
            Op::Compact => Proposal::Compact(Revision(compact_to)),
            Op::Get { .. } | Op::List => return Request::Read,
        };
        Request::Propose(p)
    }

    pub fn issue(&mut self, c: &mut Cluster) {
        let op = if self.reads_only {
            Op::Get {
                key: key(c.rng.gen_range(0..KEYS)),
            }
        } else {
            self.gen_op(c)
        };
        let alive = c.alive();
        let any = self.any_node_writes && c.rng.chance(1, 3);
        let node = if op.is_write() && !any {
            c.leader()
                .unwrap_or_else(|| *c.rng.choose(&alive).unwrap_or(&1))
        } else {
            *c.rng.choose(&alive).unwrap_or(&1)
        };
        let compact_to = self.frontier.saturating_sub(c.rng.gen_range(0..30));
        let req = self.request(&op, compact_to);
        self.next_id += 1;
        let id = self.next_id;
        if c.submit(node, id, req) {
            self.pending.insert(
                id,
                Pending {
                    op,
                    node,
                    lo: self.frontier,
                },
            );
        }
    }

    /// Clients that do not wait for each other: requests stuck at a cut-off replica never
    /// keep new ones from being sent. `any_node_writes` sends a third of the writes to any
    /// live replica (write forwarding) instead of the leader.
    pub fn open_loop(any_node_writes: bool) -> Self {
        Workload {
            any_node_writes,
            max_pending: 1_000,
            ..Workload::default()
        }
    }

    pub fn has_room(&self) -> bool {
        self.pending.len() < self.max_pending
    }

    /// Requests sent to a crashed replica never get an answer: their fate is unknown.
    pub fn forget_node(&mut self, node: u64) {
        let before = self.pending.len();
        self.pending.retain(|_, p| p.node != node);
        self.uncertain += (before - self.pending.len()) as u64;
    }

    fn head(c: &Cluster) -> u64 {
        c.nodes
            .values()
            .filter_map(|n| n.replica().map(|r| r.mvcc().current_revision().get()))
            .max()
            .unwrap_or(0)
    }

    pub fn collect(&mut self, c: &mut Cluster) {
        let hi = Self::head(c);
        for (node, id, resp) in core::mem::take(&mut c.responses) {
            let Some(p) = self.pending.remove(&id) else {
                continue;
            };
            let obs = match (&p.op, resp) {
                (Op::Get { key }, Response::Read(Ok(_))) => {
                    let m = c.replica(node).unwrap().mvcc();
                    let (entry, rev) = m.get_sync(key, None).unwrap();
                    Observed::Get {
                        entry,
                        rev: rev.get(),
                    }
                }
                (Op::List, Response::Read(Ok(_))) => {
                    let m = c.replica(node).unwrap().mvcc();
                    let page = m.list_page_counted(b"/k/", None, 1000, None).unwrap().page;
                    Observed::List {
                        entries: page.entries,
                        rev: page.rev.get(),
                    }
                }
                (_, Response::Proposal(Ok(ProposalResult::Txn(o)))) => Observed::Txn(o),
                (_, Response::Proposal(Ok(ProposalResult::Batch(b)))) => Observed::Batch {
                    rev: b.rev.get(),
                    mutated: b.mutated,
                    results: b.results.iter().map(|r| r.mutated).collect(),
                },
                (_, Response::Proposal(Ok(ProposalResult::Compact(_)))) => Observed::Compact,
                (_, Response::Proposal(Err(StoreError::UncertainWrite))) => {
                    self.uncertain += 1;
                    continue;
                }
                (
                    Op::Delete { expect: None, .. },
                    Response::Proposal(Err(StoreError::NotFound)),
                ) => Observed::NotFound,
                (op, Response::Proposal(Err(_))) => {
                    // A definite refusal: the write must never take effect.
                    self.rejected += 1;
                    match op {
                        Op::Put { val, .. } | Op::Create { val, .. } | Op::Update { val, .. } => {
                            self.failed_values.push(val.clone());
                        }
                        Op::Batch { ops } => self
                            .failed_values
                            .extend(ops.iter().filter_map(|(_, v)| v.clone())),
                        _ => {}
                    }
                    continue;
                }
                (_, Response::Read(Err(_))) => {
                    self.rejected += 1;
                    continue;
                }
                (op, other) => panic!("unexpected answer {other:?} to {op:?}"),
            };
            self.ok += 1;
            let seen = match &obs {
                Observed::Txn(TxnOutcome::Committed { rev, current, .. }) => {
                    if let (Some(e), Some(k)) = (current, op_key(&p.op)) {
                        self.last_seen.insert(k.clone(), e.mod_rev.get());
                    }
                    rev.get()
                }
                Observed::Txn(TxnOutcome::Conflict { rev, current }) => {
                    if let (Some(e), Some(k)) = (current, op_key(&p.op)) {
                        self.last_seen.insert(k.clone(), e.mod_rev.get());
                    }
                    rev.get()
                }
                Observed::Batch { rev, .. } => *rev,
                Observed::Get { entry, rev } => {
                    if let Some(e) = entry {
                        self.last_seen.insert(e.key.clone(), e.mod_rev.get());
                    }
                    *rev
                }
                Observed::List { rev, .. } => *rev,
                Observed::Compact | Observed::NotFound => 0,
            };
            self.frontier = self.frontier.max(seen);
            self.done.push(Done {
                op: p.op,
                lo: p.lo,
                hi,
                obs,
            });
        }
    }
}

fn op_key(op: &Op) -> Option<&Bytes> {
    match op {
        Op::Put { key, .. }
        | Op::Create { key, .. }
        | Op::Update { key, .. }
        | Op::Delete { key, .. }
        | Op::Get { key } => Some(key),
        _ => None,
    }
}

fn check_entry(
    h: &crate::sim::History,
    key: &[u8],
    rev: u64,
    got: Option<&KvEntry>,
) -> Result<(), String> {
    let want = h.state_at(key, rev);
    match (got, want) {
        (None, None) => Ok(()),
        (Some(e), Some((v, r))) if e.value == v && e.mod_rev.get() == r => Ok(()),
        (g, w) => Err(format!(
            "key {:?} at rev {rev}: observed {:?}, history has {w:?}",
            String::from_utf8_lossy(key),
            g.map(|e| (e.value.clone(), e.mod_rev.get()))
        )),
    }
}

/// The value a committed single-key write must leave at its revision.
fn submitted(op: &Op) -> Option<&Bytes> {
    match op {
        Op::Put { val, .. } | Op::Create { val, .. } | Op::Update { val, .. } => Some(val),
        _ => None,
    }
}

fn check_done(h: &crate::sim::History, d: &Done) -> Result<(), String> {
    match (&d.op, &d.obs) {
        (op, Observed::Txn(TxnOutcome::Committed { rev, current, .. })) => {
            let rev = rev.get();
            if rev <= d.lo {
                return Err(format!(
                    "write {op:?} committed at {rev} <= frontier {}",
                    d.lo
                ));
            }
            let key = op_key(op).unwrap();
            check_entry(h, key, rev, current.as_ref())?;
            // The history at `rev` holds exactly what the client submitted (a put whose
            // response and watch agree on a *different* value is a lost write).
            let at = h.state_at(key, rev);
            let want = submitted(op);
            if at.as_ref().map(|s| &s.0) != want || at.as_ref().is_some_and(|s| s.1 != rev) {
                return Err(format!(
                    "{op:?} acknowledged at {rev} but the history holds {at:?} there"
                ));
            }
            if let (Some(cur), Some(want)) = (current, want) {
                if cur.value != *want {
                    return Err(format!(
                        "{op:?} answered value {:?}, submitted {want:?}",
                        cur.value
                    ));
                }
            }
            let before = h.state_at(key, rev - 1);
            match op {
                Op::Create { .. } if before.is_some() => {
                    Err(format!("create of existing {key:?} at {rev}"))
                }
                Op::Update { expect, .. } if before.as_ref().map(|b| b.1) != Some(*expect) => Err(
                    format!("update {op:?} committed at {rev} but before it {before:?}"),
                ),
                Op::Delete {
                    expect: Some(x), ..
                } if before.as_ref().map(|b| b.1) != Some(*x) => Err(format!(
                    "delete {op:?} committed at {rev} but before it {before:?}"
                )),
                Op::Delete { .. } if before.is_none() => {
                    Err(format!("delete of absent {key:?} committed at {rev}"))
                }
                _ => match h.revs.get(&rev) {
                    Some(set) if set.len() == 1 => Ok(()),
                    other => Err(format!("rev {rev} of {op:?} has change set {other:?}")),
                },
            }
        }
        (op, Observed::Txn(TxnOutcome::Conflict { rev, current })) => {
            let rev = rev.get();
            if rev < d.lo || rev > d.hi {
                return Err(format!(
                    "conflict of {op:?} at {rev} outside [{}, {}]",
                    d.lo, d.hi
                ));
            }
            let key = op_key(op).unwrap();
            check_entry(h, key, rev, current.as_ref())?;
            let cur = h.state_at(key, rev).map(|s| s.1);
            let holds = match op {
                Op::Create { .. } => cur.is_none(),
                Op::Update { expect, .. }
                | Op::Delete {
                    expect: Some(expect),
                    ..
                } => cur == Some(*expect),
                Op::Delete { expect: None, .. } => cur.is_some(),
                _ => false,
            };
            if holds {
                Err(format!(
                    "{op:?} reported a conflict at {rev} although its precondition held"
                ))
            } else {
                Ok(())
            }
        }
        (
            Op::Batch { ops },
            Observed::Batch {
                rev,
                mutated,
                results,
            },
        ) => {
            let rev = *rev;
            if *mutated {
                if rev <= d.lo {
                    return Err(format!("batch committed at {rev} <= frontier {}", d.lo));
                }
                let set = h
                    .revs
                    .get(&rev)
                    .ok_or_else(|| format!("batch rev {rev} missing from history"))?;
                let want: Vec<(Bytes, Option<Bytes>)> = ops
                    .iter()
                    .zip(results)
                    .filter(|(_, m)| **m)
                    .map(|(o, _)| o.clone())
                    .collect();
                let mut want = want;
                want.sort();
                if *set != want {
                    return Err(format!(
                        "batch at {rev}: history {set:?}, expected {want:?}"
                    ));
                }
            } else {
                if rev < d.lo || rev > d.hi {
                    return Err(format!("no-op batch at {rev} outside [{}, {}]", d.lo, d.hi));
                }
                for (k, _) in ops {
                    if h.state_at(k, rev).is_some() {
                        return Err(format!("no-op batch at {rev} but {k:?} was live"));
                    }
                }
            }
            Ok(())
        }
        (Op::Get { key }, Observed::Get { entry, rev }) => {
            if *rev < d.lo || *rev > d.hi {
                return Err(format!(
                    "get at {rev} outside [{}, {}] (stale read)",
                    d.lo, d.hi
                ));
            }
            check_entry(h, key, *rev, entry.as_ref())
        }
        (Op::List, Observed::List { entries, rev }) => {
            if *rev < d.lo || *rev > d.hi {
                return Err(format!(
                    "list at {rev} outside [{}, {}] (stale read)",
                    d.lo, d.hi
                ));
            }
            let got: Vec<(Bytes, Bytes, u64)> = entries
                .iter()
                .map(|e| (e.key.clone(), e.value.clone(), e.mod_rev.get()))
                .collect();
            let want = h.live_at(b"/k/", *rev);
            if got == want {
                Ok(())
            } else {
                Err(format!("list at {rev}: observed {got:?}, history {want:?}"))
            }
        }
        (Op::Compact, Observed::Compact) => Ok(()),
        (Op::Delete { key, expect: None }, Observed::NotFound) => {
            // Linearizable: the key was absent at some revision of the request's window.
            let hi = d.hi.max(d.lo);
            if (d.lo..=hi).any(|r| h.state_at(key, r).is_none()) {
                Ok(())
            } else {
                Err(format!(
                    "delete {key:?} answered NotFound but the key was live throughout [{}, {hi}]",
                    d.lo
                ))
            }
        }
        (op, obs) => Err(format!("mismatched observation {obs:?} for {op:?}")),
    }
}

/// Seeded fault schedule state.
#[derive(Default)]
struct Chaos {
    heal_at: Option<u64>,
    restart_at: BTreeMap<u64, u64>,
}

impl Chaos {
    fn step(&mut self, c: &mut Cluster, w: &mut Workload, max_down: usize) {
        let now = c.now;
        if self.heal_at.is_some_and(|t| t <= now) {
            c.net.heal_all();
            self.heal_at = None;
        }
        let due: Vec<u64> = self
            .restart_at
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            self.restart_at.remove(&id);
            c.start(id);
        }
        let ids: Vec<u64> = c.nodes.keys().copied().collect();
        if self.heal_at.is_none() && c.rng.chance(1, 700) {
            let a = *c.rng.choose(&ids).unwrap();
            match c.rng.gen_range(0..4) {
                0 => c
                    .net
                    .isolate(usize::try_from(c.leader().unwrap_or(a)).unwrap()),
                1 => c.net.isolate(usize::try_from(a).unwrap()),
                2 => {
                    // Asymmetric: `a` hears nobody, everybody hears `a`.
                    for &b in &ids {
                        if b != a {
                            c.net.partition(
                                usize::try_from(b).unwrap(),
                                usize::try_from(a).unwrap(),
                            );
                        }
                    }
                }
                _ => {
                    // Split into two random groups.
                    let mut shuffled = ids.clone();
                    c.rng.shuffle(&mut shuffled);
                    let cut = 1 + c.rng.gen_index(shuffled.len() - 1);
                    let (x, y) = shuffled.split_at(cut);
                    for &p in x {
                        for &q in y {
                            c.net.partition(
                                usize::try_from(p).unwrap(),
                                usize::try_from(q).unwrap(),
                            );
                            c.net.partition(
                                usize::try_from(q).unwrap(),
                                usize::try_from(p).unwrap(),
                            );
                        }
                    }
                }
            }
            self.heal_at = Some(now + c.rng.gen_range(100..1500));
        }
        if self.restart_at.len() < max_down && c.rng.chance(1, 900) {
            let victim = if c.rng.gen_bool() {
                c.leader()
            } else {
                c.rng.choose(&c.alive()).copied()
            };
            if let Some(v) = victim {
                c.crash(v);
                w.forget_node(v);
                self.restart_at.insert(v, now + c.rng.gen_range(50..1200));
            }
        }
        if c.rng.chance(1, 1500) {
            let v = *c.rng.choose(&ids).unwrap();
            let n = c.nodes.get_mut(&v).unwrap();
            n.stall_until = now + c.rng.gen_range(50..600);
        }
    }
}

#[derive(Debug, Default)]
pub struct SeedReport {
    pub ok: u64,
    pub uncertain: u64,
    pub rejected: u64,
    pub head: u64,
    pub elections: u64,
    pub restarts: u64,
}

fn tune(cfg: &mut rk_raft_store::ha::HaConfig) {
    cfg.checkpoint_every_entries = 300;
    cfg.log_retain_entries = 64;
    cfg.node.snapshot_chunk_bytes = 2048;
    cfg.node.max_append_entries = 64;
}

pub fn run_seed(voters: usize, seed: u64, chaos_ms: u64) -> Result<SeedReport, String> {
    let ids: Vec<u64> = (1..=voters as u64).collect();
    let mut spec = ClusterSpec::new(&ids, seed);
    spec.max_delay = 6;
    spec.tune = tune;
    let mut c = Cluster::new(&spec);
    let mut w = Workload {
        max_pending: 24,
        ..Workload::default()
    };
    let mut chaos = Chaos::default();
    c.set_net_faults(true, 30, 20);
    let max_down = (voters - 1) / 2;
    for _ in 0..chaos_ms {
        chaos.step(&mut c, &mut w, max_down);
        if w.has_room() && c.rng.chance(1, 2) {
            w.issue(&mut c);
        }
        c.step();
        w.collect(&mut c);
    }
    settle_and_check(&mut c, &mut w)
}

/// The replicas the current leader's configuration contains (every replica without one).
fn members(c: &Cluster) -> Vec<u64> {
    match c.leader().and_then(|l| c.replica(l)) {
        Some(l) => l.node().membership().members().collect(),
        None => c.nodes.keys().copied().collect(),
    }
}

/// Heals every fault, waits for convergence and checks the whole recorded history.
pub fn settle_and_check(c: &mut Cluster, w: &mut Workload) -> Result<SeedReport, String> {
    c.set_net_faults(false, 0, 0);
    c.net.heal_all();
    let down: Vec<u64> = c
        .nodes
        .values()
        .filter(|n| !n.alive())
        .map(|n| n.id)
        .collect();
    for id in down {
        c.start(id);
    }
    for n in c.nodes.values_mut() {
        n.stall_until = 0;
    }
    let settled = c.run_until(30_000, |c| {
        c.converged()
            && members(c).into_iter().all(|id| {
                c.replica(id)
                    .is_some_and(|r| r.node().persisted() >= r.node().commit())
            })
    });
    w.collect(c);
    // Everything still pending is answered within the proposal / read timeouts.
    c.run(2_000);
    w.collect(c);
    c.flush_history();
    let mut errs: Vec<String> = c.violations.clone();
    errs.extend(c.history.disagreements.iter().cloned());
    errs.extend(c.audit.iter().flat_map(|a| a.violations.iter().cloned()));
    if !settled {
        errs.push(format!(
            "no convergence (now {}):\n    {}",
            c.now,
            c.describe()
        ));
    }
    let head = Workload::head(c);
    // Gap-free history up to the head.
    for rev in INITIAL_REVISION + 1..=head {
        if !c.history.revs.contains_key(&rev) {
            errs.push(format!(
                "revision {rev} missing from every replica's history"
            ));
            break;
        }
    }
    // Every replica's keyspace equals the history's final state.
    let want = c.history.live_at(b"", head);
    for id in members(c) {
        let r = c.replica(id).unwrap();
        let page = r
            .mvcc()
            .list_page_counted(b"", None, 100_000, None)
            .unwrap()
            .page;
        let got: Vec<(Bytes, Bytes, u64)> = page
            .entries
            .iter()
            .map(|e| (e.key.clone(), e.value.clone(), e.mod_rev.get()))
            .collect();
        if page.rev.get() != head || got != want {
            errs.push(format!(
                "replica {} diverged at rev {}: {got:?} vs {want:?}",
                id,
                page.rev.get()
            ));
        }
    }
    for d in &w.done {
        if let Err(e) = check_done(&c.history, d) {
            errs.push(e);
        }
    }
    for v in &w.failed_values {
        if c.history.contains_value(v) {
            errs.push(format!(
                "value {v:?} of a write answered with a definite failure was applied"
            ));
        }
    }
    if errs.is_empty() {
        let elections = c
            .nodes
            .values()
            .filter_map(|n| n.replica().map(|r| r.node().stats().elections))
            .sum();
        Ok(SeedReport {
            ok: w.ok,
            uncertain: w.uncertain,
            rejected: w.rejected,
            head: head - INITIAL_REVISION,
            elections,
            restarts: c.nodes.values().map(|n| n.restarts).sum(),
        })
    } else {
        errs.truncate(12);
        Err(errs.join("\n  "))
    }
}

fn seeds(default: u64) -> u64 {
    std::env::var("HA_DST_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

/// `HA_DST_BASE` shifts every sweep to unexplored seeds.
fn base(b: u64) -> u64 {
    b + std::env::var("HA_DST_BASE")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn sweep(voters: usize, base: u64, n: u64, chaos_ms: u64) -> String {
    let mut total = SeedReport {
        ok: 0,
        uncertain: 0,
        rejected: 0,
        head: 0,
        elections: 0,
        restarts: 0,
    };
    for i in 0..n {
        let seed = base + i;
        match run_seed(voters, seed, chaos_ms) {
            Ok(r) => {
                total.ok += r.ok;
                total.uncertain += r.uncertain;
                total.rejected += r.rejected;
                total.head += r.head;
                total.elections += r.elections;
                total.restarts += r.restarts;
            }
            Err(e) => panic!("{voters}-voter DST seed {seed:#x} failed:\n  {e}"),
        }
    }
    assert!(total.ok > n * 100, "workload too thin: {} ok ops", total.ok);
    format!(
        "{voters} voters x {n} seeds: {} ok ops, {} uncertain, {} rejected, {} revisions, {} elections, {} restarts",
        total.ok, total.uncertain, total.rejected, total.head, total.elections, total.restarts
    )
}

/// Disjoint seed ranges in small tests so the sweep parallelises (`HA_DST_SEEDS`
/// overrides the per-test count, `HA_DST_BASE` shifts every range).
macro_rules! chaos_sweeps {
    ($($name:ident: $voters:expr, $base:expr, $n:expr;)*) => {$(
        #[test]
        fn $name() {
            eprintln!("{}", sweep($voters, base($base), seeds($n), 6_000));
        }
    )*};
}

chaos_sweeps! {
    dst_three_voters_linearizable_under_chaos_0: 3, 0x3A00, 12;
    dst_three_voters_linearizable_under_chaos_1: 3, 0x3B00_0000, 12;
    dst_three_voters_linearizable_under_chaos_2: 3, 0x3C00_0000_0000, 12;
    dst_three_voters_linearizable_under_chaos_3: 3, 0x3D00_0000_0000_0000, 12;
    dst_five_voters_linearizable_under_chaos_0: 5, 0x5A00, 8;
    dst_five_voters_linearizable_under_chaos_1: 5, 0x5B00_0000, 8;
    dst_five_voters_linearizable_under_chaos_2: 5, 0x5C00_0000_0000, 8;
    dst_five_voters_linearizable_under_chaos_3: 5, 0x5D00_0000_0000_0000, 8;
}

/// `HA_DST_ONE=<voters>:<seed>` replays one seed (debugging aid; no-op otherwise).
#[test]
fn dst_replay_one_seed_from_env() {
    let Some(spec) = std::env::var("HA_DST_ONE").ok() else {
        return;
    };
    let (v, s) = spec.split_once(':').unwrap();
    let seed = u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    if let Err(e) = run_seed(v.parse().unwrap(), seed, 6_000) {
        panic!("seed {seed:#x}:\n  {e}");
    }
}

#[test]
fn dst_is_deterministic_per_seed() {
    let a = run_seed(3, 0xDE7, 2_000).unwrap();
    let b = run_seed(3, 0xDE7, 2_000).unwrap();
    assert_eq!(
        (a.ok, a.uncertain, a.rejected, a.head),
        (b.ok, b.uncertain, b.rejected, b.head)
    );
}

/// P2-4: the checker itself rejects a lost / substituted put value and a `NotFound`
/// the history does not justify (and accepts the honest observations).
#[test]
fn checker_rejects_wrong_put_values_and_unjustified_not_found() {
    let k = key(1);
    let mut h = crate::sim::History::default();
    h.add(1, 2, vec![(k.clone(), Some(Bytes::from("real")))]);
    h.add(1, 3, vec![(key(2), Some(Bytes::from("other")))]);
    let entry = |v: &str| KvEntry {
        key: k.clone(),
        value: Bytes::from(v.to_owned()),
        create_rev: Revision(2),
        mod_rev: Revision(2),
        version: 1,
    };
    let put = |val: &str, seen: &str| Done {
        op: Op::Put {
            key: k.clone(),
            val: Bytes::from(val.to_owned()),
        },
        lo: 1,
        hi: 2,
        obs: Observed::Txn(TxnOutcome::Committed {
            rev: Revision(2),
            prev: None,
            current: Some(entry(seen)),
        }),
    };
    assert_eq!(check_done(&h, &put("real", "real")), Ok(()));
    // Response and history agree on a value the client never submitted.
    let e = check_done(&h, &put("mine", "real")).unwrap_err();
    assert!(e.contains("history holds"), "{e}");

    let not_found = |lo, hi| Done {
        op: Op::Delete {
            key: k.clone(),
            expect: None,
        },
        lo,
        hi,
        obs: Observed::NotFound,
    };
    // Absent before rev 2: justified.
    assert_eq!(check_done(&h, &not_found(1, 3)), Ok(()));
    // Live throughout [2, 3]: a NotFound there is not linearizable.
    let e = check_done(&h, &not_found(2, 3)).unwrap_err();
    assert!(e.contains("live throughout"), "{e}");
}
