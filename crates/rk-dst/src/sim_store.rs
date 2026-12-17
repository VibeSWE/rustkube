//! `SimKvStore`: a deterministic, fault-injectable in-memory [`KvStore`].
//!
//! * Full MVCC history: every key keeps its versions so `get`/`list_page` can read
//!   at any revision `>=` the compaction floor.
//! * Dense revisions starting at [`INITIAL_REVISION`]; each commit is `+1`.
//! * Compaction floor: reads, list continuations and watches below it fail with
//!   [`StoreError::Compacted`] (HTTP `410 Gone`).
//! * Watches carry `prev` on `Modified`/`Deleted`; [`KvStore::watch_list`] implements
//!   `sendInitialEvents=true` with the `initial-events-end` bookmark.
//! * Every operation yields a seeded number of logical ticks before evaluating and
//!   after committing, so concurrent actors interleave by seed.
//! * [`FaultPlan`] hooks: `TransientRead`, `WriteNotCommitted`, `CommittedThenError`,
//!   `CompactionJump`.
//!
//! TTLs are accepted and ignored (expiry is a leader-proposed delete in RustKube).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use bytes::Bytes;
use rk_store_api::{
    BatchOpResult, BatchTxnRequest, BatchTxnResponse, ExpectRev, INITIAL_REVISION, KvEntry,
    KvStore, ListBound, ListPage, ListPageOpts, MAX_REVISION, Revision, StoreError, TxnOutcome,
    TxnRequest, WatchCursor, WatchEvent, WriteOp,
};

use crate::faults::{Fault, FaultPlan, FaultPoint};
use crate::rng::DstRng;
use crate::scheduler::yield_ticks;
use crate::trace::Trace;

#[derive(Debug)]
struct Inner {
    rev: u64,
    compacted: u64,
    /// Per-key version chain `(rev, value-or-tombstone)`, ascending.
    versions: BTreeMap<Bytes, Vec<(u64, Option<KvEntry>)>>,
    /// Watch history (compactable), ascending by revision.
    history: Vec<WatchEvent>,
    /// Full never-compacted commit log for test oracles.
    audit: Vec<WatchEvent>,
    rng: DstRng,
    faults: FaultPlan,
    trace: Trace,
    max_latency: u32,
}

fn show(key: &[u8]) -> String {
    String::from_utf8_lossy(key).into_owned()
}

impl Inner {
    fn live(&self, key: &[u8]) -> Option<&KvEntry> {
        self.versions
            .get(key)
            .and_then(|v| v.last())
            .and_then(|(_, e)| e.as_ref())
    }

    fn at(&self, key: &[u8], at: u64) -> Option<&KvEntry> {
        let chain = self.versions.get(key)?;
        let idx = chain.partition_point(|(r, _)| *r <= at);
        if idx == 0 {
            None
        } else {
            chain[idx - 1].1.as_ref()
        }
    }

    fn check_read_rev(&self, at: Option<Revision>) -> Result<u64, StoreError> {
        let at = at.map_or(self.rev, Revision::get);
        if at < self.compacted {
            return Err(StoreError::Compacted {
                requested: Revision(at),
                compacted: Revision(self.compacted),
            });
        }
        if at > self.rev {
            return Err(StoreError::Transient("requested revision is in the future"));
        }
        Ok(at)
    }

    fn compact_to(&mut self, rev: u64) -> u64 {
        let rev = rev.min(self.rev);
        if rev <= self.compacted {
            return self.compacted;
        }
        self.compacted = rev;
        let cut = self.history.partition_point(|e| e.rev().get() <= rev);
        self.history.drain(..cut);
        self.versions.retain(|_, chain| {
            // Keep the newest version <= floor (still visible at the floor) and all newer ones.
            let idx = chain.partition_point(|(r, _)| *r <= rev);
            if idx > 1 {
                chain.drain(..idx - 1);
            }
            !(chain.len() == 1 && chain[0].1.is_none())
        });
        self.trace.push(format!("compact floor={rev}"));
        rev
    }

    /// Consult the fault plan; applies `CompactionJump` inline and returns other faults.
    fn fault(&mut self, point: FaultPoint, key: Option<&[u8]>) -> Option<Fault> {
        let f = self.faults.take(point, key, &mut self.rng)?;
        if f == Fault::CompactionJump {
            let floor = self.rev;
            self.compact_to(floor);
            self.trace.count(f.name());
            self.trace
                .push(format!("FAULT compaction_jump floor={floor}"));
            return None;
        }
        Some(f)
    }

    fn latency(&mut self) -> u32 {
        if self.max_latency == 0 {
            0
        } else {
            u32::try_from(self.rng.gen_range(0..u64::from(self.max_latency) + 1)).unwrap_or(0)
        }
    }
}

/// Deterministic simulated store. Clones share state.
#[derive(Clone, Debug)]
pub struct SimKvStore {
    inner: Arc<Mutex<Inner>>,
}

impl SimKvStore {
    /// New empty store at [`INITIAL_REVISION`].
    pub fn new(rng: DstRng, trace: Trace, faults: FaultPlan) -> Self {
        SimKvStore {
            inner: Arc::new(Mutex::new(Inner {
                rev: INITIAL_REVISION,
                compacted: INITIAL_REVISION,
                versions: BTreeMap::new(),
                history: Vec::new(),
                audit: Vec::new(),
                rng,
                faults,
                trace,
                max_latency: 3,
            })),
        }
    }

    /// Fault-free store with zero latency (unit tests, golden replays).
    pub fn quiet() -> Self {
        let s = Self::new(DstRng::new(0), Trace::new(), FaultPlan::none());
        s.set_max_latency(0);
        s
    }

    /// Maximum seeded latency (ticks) before/after each operation.
    pub fn set_max_latency(&self, ticks: u32) {
        self.lock().max_latency = ticks;
    }

    /// Replace the fault plan.
    pub fn set_faults(&self, plan: FaultPlan) {
        self.lock().faults = plan;
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn pre_latency(&self) -> u32 {
        self.lock().latency()
    }

    /// Live key/value snapshot (oracle helper; no latency, no faults).
    pub fn snapshot_live(&self) -> BTreeMap<Bytes, KvEntry> {
        let g = self.lock();
        g.versions
            .iter()
            .filter_map(|(k, chain)| {
                chain
                    .last()
                    .and_then(|(_, e)| e.clone())
                    .map(|e| (k.clone(), e))
            })
            .collect()
    }

    /// Every committed event ever, ignoring compaction (oracle helper).
    pub fn audit_log(&self) -> Vec<WatchEvent> {
        self.lock().audit.clone()
    }

    fn commit(g: &mut Inner, req: &TxnRequest) -> Result<TxnOutcome, StoreError> {
        if req.op.is_check() {
            return Err(StoreError::Transient(rk_store_api::CHECK_IN_TXN));
        }
        let prev = g.live(&req.key).cloned();
        let ok = match req.expect {
            ExpectRev::Any => true,
            ExpectRev::Absent => prev.is_none(),
            ExpectRev::Exact(r) => prev.as_ref().is_some_and(|p| p.mod_rev == r),
        };
        if !ok {
            g.trace.push(format!(
                "txn {} expect={:?} -> 409 (current={:?})",
                show(&req.key),
                req.expect,
                prev.as_ref().map(|p| p.mod_rev.0)
            ));
            return Ok(TxnOutcome::Conflict {
                rev: Revision(g.rev),
                current: prev,
            });
        }
        if matches!(req.op, WriteOp::Delete) && prev.is_none() {
            g.trace
                .push(format!("txn delete {} -> 404", show(&req.key)));
            return Err(StoreError::NotFound);
        }
        if g.rev >= MAX_REVISION {
            return Err(StoreError::Transient("revision space exhausted"));
        }
        g.rev += 1;
        let rev = Revision(g.rev);
        let (current, ev) = match &req.op {
            WriteOp::Put {
                value, rv_offset, ..
            } => {
                let stored_val = match rv_offset {
                    Some(off) => {
                        let mut buf = value.to_vec();
                        if rev.patch_fixed_ascii(&mut buf, *off as usize).is_err() {
                            return Err(StoreError::Transient("invalid rv_offset"));
                        }
                        Bytes::from(buf)
                    }
                    None => value.clone(),
                };
                let entry = KvEntry {
                    key: req.key.clone(),
                    value: stored_val,
                    create_rev: prev.as_ref().map_or(rev, |p| p.create_rev),
                    mod_rev: rev,
                    version: prev.as_ref().map_or(1, |p| p.version + 1),
                };
                let ev = match &prev {
                    Some(p) => WatchEvent::Modified {
                        entry: entry.clone(),
                        prev: Arc::new(p.clone()),
                    },
                    None => WatchEvent::Added {
                        entry: entry.clone(),
                    },
                };
                (Some(entry), ev)
            }
            WriteOp::Delete | WriteOp::Check => (
                None,
                WatchEvent::Deleted {
                    prev: prev.clone().expect("checked above"),
                    rev,
                },
            ),
        };
        g.versions
            .entry(req.key.clone())
            .or_default()
            .push((rev.get(), current.clone()));
        g.history.push(ev.clone());
        g.audit.push(ev);
        g.trace.push(format!(
            "txn {} {} expect={:?} -> commit rev={}",
            if current.is_some() { "put" } else { "delete" },
            show(&req.key),
            req.expect,
            rev
        ));
        Ok(TxnOutcome::Committed {
            rev,
            prev: if req.return_flags.return_prev {
                prev
            } else {
                None
            },
            current: if req.return_flags.return_current {
                current
            } else {
                None
            },
        })
    }

    fn commit_batch(g: &mut Inner, req: &BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        if let Err(e) = req.check_head(Revision(g.rev)) {
            g.trace
                .push(format!("batch_txn ops={} -> HEAD CONFLICT", req.ops.len()));
            return Err(e);
        }
        if req.ops.is_empty() {
            return Ok(BatchTxnResponse {
                rev: Revision(g.rev),
                mutated: false,
                results: Vec::new(),
            });
        }
        // Per-op preconditions against the pre-batch state: all-or-nothing.
        for op in &req.ops {
            if let Err(e) = op.expect.check(g.live(&op.key).map(|e| e.mod_rev)) {
                g.trace
                    .push(format!("batch_txn ops={} -> CONFLICT", req.ops.len()));
                return Err(e);
            }
        }
        let any_mutates = req.ops.iter().any(|op| match op.op {
            WriteOp::Put { .. } => true,
            WriteOp::Delete => g.live(&op.key).is_some(),
            WriteOp::Check => false,
        });
        if !any_mutates {
            let results = req
                .ops
                .iter()
                .map(|_| BatchOpResult {
                    mutated: false,
                    prev: None,
                    current: None,
                })
                .collect();
            return Ok(BatchTxnResponse {
                rev: Revision(g.rev),
                mutated: false,
                results,
            });
        }
        if g.rev >= MAX_REVISION {
            return Err(StoreError::Transient("revision space exhausted"));
        }
        let next_rev = Revision(g.rev + 1);
        let prepared_vals = Self::prepare_batch_values(&req.ops, next_rev)?;

        g.rev = next_rev.get();
        let mut results = Vec::with_capacity(req.ops.len());
        for (op, stored_val) in req.ops.iter().zip(prepared_vals) {
            if op.op.is_check() {
                // Compare-only: evaluated above, never written.
                results.push(BatchOpResult {
                    mutated: false,
                    prev: None,
                    current: None,
                });
                continue;
            }
            results.push(Self::apply_batch_op(
                g,
                &op.key,
                stored_val,
                next_rev,
                req.return_flags,
            ));
        }
        g.trace.push(format!(
            "batch_txn ops={} -> commit rev={next_rev}",
            req.ops.len()
        ));
        Ok(BatchTxnResponse {
            rev: next_rev,
            mutated: true,
            results,
        })
    }

    fn prepare_batch_values(
        ops: &[rk_store_api::BatchOp],
        next_rev: Revision,
    ) -> Result<Vec<Option<Bytes>>, StoreError> {
        let mut prepared = Vec::with_capacity(ops.len());
        for op in ops {
            match &op.op {
                WriteOp::Put {
                    value, rv_offset, ..
                } => {
                    let stored_val = match rv_offset {
                        Some(off) => {
                            let mut buf = value.to_vec();
                            if next_rev.patch_fixed_ascii(&mut buf, *off as usize).is_err() {
                                return Err(StoreError::Transient("invalid rv_offset"));
                            }
                            Bytes::from(buf)
                        }
                        None => value.clone(),
                    };
                    prepared.push(Some(stored_val));
                }
                WriteOp::Delete | WriteOp::Check => prepared.push(None),
            }
        }
        Ok(prepared)
    }

    fn apply_batch_op(
        g: &mut Inner,
        key: &Bytes,
        stored_val: Option<Bytes>,
        next_rev: Revision,
        flags: rk_store_api::TxnReturnFlags,
    ) -> BatchOpResult {
        let prev = g.live(key).cloned();
        match stored_val {
            Some(val) => {
                let entry = KvEntry {
                    key: key.clone(),
                    value: val,
                    create_rev: prev.as_ref().map_or(next_rev, |p| p.create_rev),
                    mod_rev: next_rev,
                    version: prev.as_ref().map_or(1, |p| p.version + 1),
                };
                let ev = match &prev {
                    Some(p) => WatchEvent::Modified {
                        entry: entry.clone(),
                        prev: Arc::new(p.clone()),
                    },
                    None => WatchEvent::Added {
                        entry: entry.clone(),
                    },
                };
                g.versions
                    .entry(key.clone())
                    .or_default()
                    .push((next_rev.get(), Some(entry.clone())));
                g.history.push(ev.clone());
                g.audit.push(ev);
                BatchOpResult {
                    mutated: true,
                    prev: if flags.return_prev {
                        prev.map(Arc::new)
                    } else {
                        None
                    },
                    current: if flags.return_current {
                        Some(entry)
                    } else {
                        None
                    },
                }
            }
            None => {
                if let Some(p) = prev {
                    let ev = WatchEvent::Deleted {
                        prev: p.clone(),
                        rev: next_rev,
                    };
                    g.versions
                        .entry(key.clone())
                        .or_default()
                        .push((next_rev.get(), None));
                    g.history.push(ev.clone());
                    g.audit.push(ev);
                    BatchOpResult {
                        mutated: true,
                        prev: if flags.return_prev {
                            Some(Arc::new(p))
                        } else {
                            None
                        },
                        current: None,
                    }
                } else {
                    BatchOpResult {
                        mutated: false,
                        prev: None,
                        current: None,
                    }
                }
            }
        }
    }
}

impl KvStore for SimKvStore {
    type Watch = SimWatch;

    fn current_revision(&self) -> Revision {
        Revision(self.lock().rev)
    }

    fn compacted_revision(&self) -> Revision {
        Revision(self.lock().compacted)
    }

    async fn read_index(&self) -> Result<Revision, StoreError> {
        yield_ticks(self.pre_latency()).await;
        let mut g = self.lock();
        if let Some(f) = g.fault(FaultPoint::Read, None) {
            g.trace.count(f.name());
            g.trace.push("read_index -> FAULT transient_read");
            return Err(StoreError::Transient("injected read failure"));
        }
        Ok(Revision(g.rev))
    }

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        yield_ticks(self.pre_latency()).await;
        let mut g = self.lock();
        if let Some(f) = g.fault(FaultPoint::Read, Some(key)) {
            g.trace.count(f.name());
            g.trace
                .push(format!("get {} -> FAULT {}", show(key), f.name()));
            return Err(StoreError::Transient("injected read failure"));
        }
        let at = match g.check_read_rev(at) {
            Ok(a) => a,
            Err(e) => {
                g.trace.push(format!("get {} -> {e}", show(key)));
                return Err(e);
            }
        };
        let entry = g.at(key, at).cloned();
        g.trace.push(format!(
            "get {}@{at} -> {:?}",
            show(key),
            entry.as_ref().map(|e| e.mod_rev.0)
        ));
        Ok((entry, Revision(at)))
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.list_page_opts(
            prefix,
            ListPageOpts {
                bound: start_after.map_or(ListBound::Prefix, ListBound::After),
                limit,
                at,
                require_lease: start_after.is_some() && at.is_some(),
            },
        )
        .await
    }

    async fn list_page_opts(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> Result<ListPage, StoreError> {
        yield_ticks(self.pre_latency()).await;
        let mut g = self.lock();
        if let Some(f) = g.fault(FaultPoint::Read, Some(prefix)) {
            g.trace.count(f.name());
            g.trace
                .push(format!("list {} -> FAULT {}", show(prefix), f.name()));
            return Err(StoreError::Transient("injected read failure"));
        }
        let at = g.check_read_rev(opts.at)?;
        let limit = if opts.limit == 0 {
            usize::MAX
        } else {
            opts.limit
        };
        let mut entries = Vec::new();
        let mut continue_after = None;
        let mut remaining = 0u64;
        let start_slice = match opts.bound {
            ListBound::From(s) | ListBound::After(s) if s >= prefix => s,
            ListBound::Prefix | ListBound::From(_) | ListBound::After(_) => prefix,
        };
        let start = Bytes::copy_from_slice(start_slice);
        for (k, _) in g.versions.range(start..) {
            if !k.starts_with(prefix) {
                break;
            }
            if let ListBound::After(s) = opts.bound {
                if k.as_ref() <= s {
                    continue;
                }
            }
            if let Some(e) = g.at(k, at) {
                if entries.len() == limit {
                    if continue_after.is_none() {
                        continue_after = entries.last().map(|e: &KvEntry| e.key.clone());
                    }
                    remaining += 1;
                } else {
                    entries.push(e.clone());
                }
            }
        }
        g.trace.push(format!(
            "list {}@{at} -> {} entries more={}",
            show(prefix),
            entries.len(),
            continue_after.is_some()
        ));
        Ok(ListPage {
            entries,
            rev: Revision(at),
            continue_after,
            remaining_item_count: Some(remaining),
        })
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        yield_ticks(self.pre_latency()).await;
        let (result, post) = {
            let mut g = self.lock();
            let fault = g.fault(FaultPoint::Write, Some(&req.key));
            if fault == Some(Fault::WriteNotCommitted) {
                g.trace.count("write_not_committed");
                g.trace.push(format!(
                    "txn {} -> FAULT write_not_committed",
                    show(&req.key)
                ));
                return Err(StoreError::Transient("injected: write not committed"));
            }
            let mut result = Self::commit(&mut g, &req);
            if fault == Some(Fault::CommittedThenError) {
                if matches!(result, Ok(TxnOutcome::Committed { .. })) {
                    // Count only when a commit really happened before the error.
                    g.trace.count("committed_then_error");
                    g.trace.push(format!(
                        "txn {} -> FAULT committed_then_error",
                        show(&req.key)
                    ));
                } else {
                    g.trace.count("uncertain_not_committed");
                }
                result = Err(StoreError::UncertainWrite);
            }
            let post = g.latency();
            (result, post)
        };
        yield_ticks(post).await;
        result
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        yield_ticks(self.pre_latency()).await;
        let (result, post) = {
            let mut g = self.lock();
            let first_key = req.ops.first().map(|o| o.key.as_ref());
            let fault = g.fault(FaultPoint::Write, first_key);
            if fault == Some(Fault::WriteNotCommitted) {
                g.trace.count("write_not_committed");
                g.trace.push("batch_txn -> FAULT write_not_committed");
                return Err(StoreError::Transient("injected: write not committed"));
            }
            let mut result = Self::commit_batch(&mut g, &req);
            if fault == Some(Fault::CommittedThenError) {
                if matches!(result, Ok(BatchTxnResponse { mutated: true, .. })) {
                    g.trace.count("committed_then_error");
                    g.trace.push("batch_txn -> FAULT committed_then_error");
                } else {
                    g.trace.count("uncertain_not_committed");
                }
                result = Err(StoreError::UncertainWrite);
            }
            let post = g.latency();
            (result, post)
        };
        yield_ticks(post).await;
        result
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        yield_ticks(self.pre_latency()).await;
        let mut g = self.lock();
        let floor = g.compact_to(rev.get());
        g.trace.count("compactions");
        Ok(Revision(floor))
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<SimWatch, StoreError> {
        let g = self.lock();
        if from_rev.get() < g.compacted {
            g.trace
                .push(format!("watch {} from={from_rev} -> 410", show(prefix)));
            return Err(StoreError::Compacted {
                requested: from_rev,
                compacted: Revision(g.compacted),
            });
        }
        g.trace
            .push(format!("watch {} from={from_rev}", show(prefix)));
        Ok(SimWatch {
            inner: self.inner.clone(),
            prefix: Bytes::copy_from_slice(prefix),
            after: from_rev.get(),
            pending: VecDeque::new(),
            more_in_rev: false,
        })
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<SimWatch, StoreError> {
        // `SimKvStore::subscribe` natively honors future `from_rev` as `after`
        // without clamping or bounded-queue overflow.
        self.subscribe_prefixes(prefixes, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<SimWatch, StoreError> {
        let g = self.lock();
        let mut pending = VecDeque::new();
        for (k, chain) in g.versions.range(Bytes::copy_from_slice(prefix)..) {
            if !k.starts_with(prefix) {
                break;
            }
            if let Some((_, Some(e))) = chain.last() {
                pending.push_back(WatchEvent::Added { entry: e.clone() });
            }
        }
        pending.push_back(WatchEvent::Bookmark {
            rev: Revision(g.rev),
            initial_events_end: true,
        });
        g.trace.push(format!(
            "watch_list {} -> {} initial events @ {}",
            show(prefix),
            pending.len() - 1,
            g.rev
        ));
        Ok(SimWatch {
            inner: self.inner.clone(),
            prefix: Bytes::copy_from_slice(prefix),
            after: g.rev,
            pending,
            more_in_rev: false,
        })
    }
}

/// Watch cursor over the [`SimKvStore`] history.
#[derive(Debug)]
pub struct SimWatch {
    inner: Arc<Mutex<Inner>>,
    prefix: Bytes,
    after: u64,
    pending: VecDeque<WatchEvent>,
    /// The last delivered event is followed by more events of its revision.
    more_in_rev: bool,
}

impl SimWatch {
    /// Revision the cursor has delivered through.
    pub fn position(&self) -> Revision {
        Revision(self.after)
    }
}

impl WatchCursor for SimWatch {
    fn rev_has_more(&self) -> bool {
        self.more_in_rev
    }

    fn confirmed_progress(&self, store_progress: Revision) -> Option<Revision> {
        if !self.pending.is_empty() || self.more_in_rev {
            return None;
        }
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.after < g.compacted {
            return None;
        }
        Some(Revision(self.after.min(g.rev).min(store_progress.get())))
    }

    fn poll_event(&mut self, _cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        if let Some(ev) = self.pending.pop_front() {
            let more_same_rev = self
                .pending
                .front()
                .is_some_and(|next| next.rev() == ev.rev());
            if !more_same_rev {
                self.after = self.after.max(ev.rev().get());
            }
            self.more_in_rev = more_same_rev && !matches!(ev, WatchEvent::Bookmark { .. });
            return Poll::Ready(Ok(ev));
        }
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.after < g.compacted {
            return Poll::Ready(Err(StoreError::Compacted {
                requested: Revision(self.after),
                compacted: Revision(g.compacted),
            }));
        }
        let start = g.history.partition_point(|e| e.rev().get() <= self.after);
        if let Some(rel_idx) = g.history[start..]
            .iter()
            .position(|e| e.key().is_some_and(|k| k.starts_with(&self.prefix)))
        {
            let first_idx = start + rel_idx;
            let target_rev = g.history[first_idx].rev().get();
            let first = g.history[first_idx].clone();
            for ev in &g.history[first_idx + 1..] {
                if ev.rev().get() != target_rev {
                    break;
                }
                if ev.key().is_some_and(|k| k.starts_with(&self.prefix)) {
                    self.pending.push_back(ev.clone());
                }
            }
            if self.pending.is_empty() {
                self.after = target_rev;
            }
            self.more_in_rev = !self.pending.is_empty();
            return Poll::Ready(Ok(first));
        }
        // Nothing for this prefix in (after, rev]: advance so compaction of
        // unrelated revisions does not spuriously expire this watcher.
        self.after = self.after.max(g.rev);
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::block_on;

    #[test]
    fn mvcc_cas_watch_and_compaction() {
        let s = SimKvStore::quiet();
        let c = block_on(s.txn(TxnRequest::create("/r/a", "v1"))).unwrap();
        let r1 = c.committed_rev().unwrap();
        assert_eq!(r1, Revision(INITIAL_REVISION + 1));
        assert!(matches!(
            block_on(s.txn(TxnRequest::create("/r/a", "dup"))).unwrap(),
            TxnOutcome::Conflict { .. }
        ));
        let r2 = block_on(s.txn(TxnRequest::update("/r/a", r1, "v2")))
            .unwrap()
            .committed_rev()
            .unwrap();
        assert!(matches!(
            block_on(s.txn(TxnRequest::update("/r/a", r1, "v3"))).unwrap(),
            TxnOutcome::Conflict { .. }
        ));
        let (old, _) = block_on(s.get(b"/r/a", Some(r1))).unwrap();
        assert_eq!(old.unwrap().value, Bytes::from_static(b"v1"));
        let mut w = s.subscribe(b"/r/", Revision::INITIAL).unwrap();
        assert!(matches!(
            w.try_next().unwrap(),
            Some(WatchEvent::Added { .. })
        ));
        match w.try_next().unwrap() {
            Some(WatchEvent::Modified { entry, prev }) => {
                assert_eq!((entry.mod_rev, prev.mod_rev), (r2, r1));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(w.try_next().unwrap(), None);
        block_on(s.compact(r2)).unwrap();
        assert!(matches!(
            s.subscribe(b"/r/", r1),
            Err(StoreError::Compacted { .. })
        ));
        assert!(matches!(
            block_on(s.get(b"/r/a", Some(r1))),
            Err(StoreError::Compacted { .. })
        ));
        assert_eq!(
            block_on(s.get(b"/r/a", Some(r2)))
                .unwrap()
                .0
                .unwrap()
                .version,
            2
        );
        let mut wl = s.watch_list(b"/r/").unwrap();
        assert!(matches!(
            wl.try_next().unwrap(),
            Some(WatchEvent::Added { .. })
        ));
        assert_eq!(
            wl.try_next().unwrap(),
            Some(WatchEvent::Bookmark {
                rev: r2,
                initial_events_end: true
            })
        );
        assert_eq!(
            block_on(s.txn(TxnRequest::delete("/r/zz", None))),
            Err(StoreError::NotFound)
        );
    }

    #[test]
    fn batch_check_ops_fence_without_writing() {
        use rk_store_api::{BatchOp, ExpectRev};
        let s = SimKvStore::quiet();
        let fence = block_on(s.txn(TxnRequest::create("/k/crd", "v")))
            .unwrap()
            .committed_rev()
            .unwrap();
        let stale = ExpectRev::Exact(Revision(fence.get() + 1));
        let e = block_on(s.batch_txn(BatchTxnRequest::new(vec![
            BatchOp::put(&b"/k/o"[..], &b"x"[..]),
            BatchOp::check(&b"/k/crd"[..], stale),
        ])))
        .unwrap_err();
        assert_eq!(
            e,
            StoreError::Conflict {
                current: Some(fence)
            }
        );
        let ok = block_on(s.batch_txn(BatchTxnRequest::new(vec![
            BatchOp::put(&b"/k/o"[..], &b"x"[..]),
            BatchOp::check(&b"/k/crd"[..], ExpectRev::Exact(fence)),
        ])))
        .unwrap();
        assert_eq!(ok.results.len(), 2);
        assert!(ok.results[0].mutated && !ok.results[1].mutated);
        let crd = block_on(s.get(b"/k/crd", None)).unwrap().0.unwrap();
        assert_eq!(crd.mod_rev, fence);
        let only = block_on(s.batch_txn(BatchTxnRequest::new(vec![BatchOp::check(
            &b"/k/crd"[..],
            ExpectRev::Exact(fence),
        )])))
        .unwrap();
        assert!(!only.mutated);
        let mut t = TxnRequest::put("/k/crd", "v");
        t.op = WriteOp::Check;
        assert_eq!(
            block_on(s.txn(t)),
            Err(StoreError::Transient(rk_store_api::CHECK_IN_TXN))
        );
    }

    #[test]
    fn list_pagination_is_snapshot_consistent() {
        let s = SimKvStore::quiet();
        for i in 0..5 {
            block_on(s.txn(TxnRequest::create(format!("/p/{i}"), "x"))).unwrap();
        }
        let p1 = block_on(s.list_page(b"/p/", None, 2, None)).unwrap();
        block_on(s.txn(TxnRequest::create("/p/9", "late"))).unwrap();
        let p2 =
            block_on(s.list_page(b"/p/", p1.continue_after.as_deref(), 10, Some(p1.rev))).unwrap();
        assert_eq!(
            p1.entries.len() + p2.entries.len(),
            5,
            "pinned snapshot excludes the late write"
        );
        assert!(p2.continue_after.is_none());
    }

    #[test]
    fn watch_position_does_not_advance_mid_revision() {
        use rk_store_api::BatchOp;

        let s = SimKvStore::quiet();
        let r0 = s.current_revision();
        let mut live = s.subscribe(b"/b/", r0).unwrap();

        let res = block_on(s.batch_txn(BatchTxnRequest::new(vec![
            BatchOp::put("/b/1", "v1"),
            BatchOp::put("/b/2", "v2"),
        ])))
        .unwrap();
        let r1 = res.rev;
        assert_eq!(r1.get(), r0.get() + 1);

        // Consuming 1 of 2 same-revision events leaves position() < r1!
        let ev1 = live.try_next().unwrap().unwrap();
        assert_eq!(ev1.rev(), r1);
        assert!(live.position() < r1, "position must stay < r1 mid-revision");

        // Resubscribing from cursor.position() returns BOTH events (never 0!).
        let mut resumed = s.subscribe(b"/b/", live.position()).unwrap();
        let mut resumed_evs = Vec::new();
        while let Some(ev) = resumed.try_next().unwrap() {
            resumed_evs.push(ev);
        }
        assert_eq!(resumed_evs.len(), 2);
        assert!(resumed_evs.iter().all(|e| e.rev() == r1));

        // Consuming the 2nd (last) event advances position() to r1!
        let ev2 = live.try_next().unwrap().unwrap();
        assert_eq!(ev2.rev(), r1);
        assert_eq!(live.position(), r1);
        assert_eq!(live.try_next().unwrap(), None);
    }
}
