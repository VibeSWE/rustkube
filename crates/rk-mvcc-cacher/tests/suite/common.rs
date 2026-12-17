//! Shared harness for running the `rk-dst` suites against the real [`MvccCacher`].
//!
//! [`DstMvcc`] is a thin `KvStore` adapter that *only* adds the simulator's seeded
//! latency and the exact same `FaultPlan` fault points `SimKvStore` uses
//! (`TransientRead`, `WriteNotCommitted`, `CommittedThenError`, `CompactionJump`), so
//! the unmodified scenario logic and its anti-vacuity coverage gates apply. Every
//! piece of MVCC, CAS, history, compaction and watch semantics comes from
//! `MvccCacher` itself.
//!
//! The oracle commit log ([`DstMvcc::audit_log`]) is reconstructed independently from
//! acknowledged-or-ambiguous `TxnOutcome`s, never from the store's watch machinery.

#![allow(clippy::cast_possible_truncation)]
#![allow(dead_code, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use rk_dst::{DstRng, Fault, FaultPlan, FaultPoint, Trace, yield_ticks};
use rk_mvcc_cacher::{MvccCacher, MvccWatch};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, Bytes, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest, WatchEvent,
};

#[derive(Debug)]
struct Ctl {
    rng: DstRng,
    faults: FaultPlan,
    trace: Trace,
    max_latency: u32,
    audit: Vec<WatchEvent>,
}

/// `MvccCacher` + simulator latency/fault injection. Clones share state.
#[derive(Clone, Debug)]
pub(crate) struct DstMvcc {
    pub(crate) store: MvccCacher,
    ctl: Arc<Mutex<Ctl>>,
}

fn show(key: &[u8]) -> String {
    String::from_utf8_lossy(key).into_owned()
}

impl DstMvcc {
    pub(crate) fn new(store: MvccCacher, rng: DstRng, trace: Trace, faults: FaultPlan) -> Self {
        DstMvcc {
            store,
            ctl: Arc::new(Mutex::new(Ctl {
                rng,
                faults,
                trace,
                max_latency: 3,
                audit: Vec::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Ctl> {
        self.ctl
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn set_faults(&self, plan: FaultPlan) {
        self.lock().faults = plan;
    }

    pub(crate) fn set_max_latency(&self, ticks: u32) {
        self.lock().max_latency = ticks;
    }

    fn latency(&self) -> u32 {
        let mut g = self.lock();
        let max = u64::from(g.max_latency);
        if max == 0 {
            0
        } else {
            g.rng.gen_range(0..max + 1) as u32
        }
    }

    /// Mirrors `SimKvStore::fault`: applies `CompactionJump` inline (compacting the
    /// real store to its head) and returns any other fault.
    fn fault(&self, point: FaultPoint, key: Option<&[u8]>) -> Option<Fault> {
        let mut g = self.lock();
        let Ctl { faults, rng, .. } = &mut *g;
        let f = faults.take(point, key, rng)?;
        if f == Fault::CompactionJump {
            let floor = self.store.compact_sync(self.store.current_revision());
            g.trace.count(f.name());
            g.trace.push(format!("FAULT compaction_jump floor={floor}"));
            return None;
        }
        Some(f)
    }

    /// Live key/value snapshot straight from `MvccCacher` (head `LIST` of everything).
    pub(crate) fn snapshot_live(&self) -> BTreeMap<Bytes, KvEntry> {
        let page = self
            .store
            .list_page_counted(b"", None, 0, None)
            .expect("head list never fails");
        page.page
            .entries
            .into_iter()
            .map(|e| (e.key.clone(), e))
            .collect()
    }

    /// Every committed event, rebuilt from transaction outcomes (independent oracle).
    pub(crate) fn audit_log(&self) -> Vec<WatchEvent> {
        let mut log = self.lock().audit.clone();
        log.sort_by_key(WatchEvent::rev);
        log
    }

    fn record(&self, outcome: &TxnOutcome) {
        if let TxnOutcome::Committed { rev, prev, current } = outcome {
            let ev = match (prev, current) {
                (None, Some(e)) => WatchEvent::Added { entry: e.clone() },
                (Some(p), Some(e)) => WatchEvent::Modified {
                    entry: e.clone(),
                    prev: Arc::new(p.clone()),
                },
                (Some(p), None) => WatchEvent::Deleted {
                    prev: p.clone(),
                    rev: *rev,
                },
                (None, None) => panic!("committed outcome without prev/current at {rev}"),
            };
            self.lock().audit.push(ev);
        }
    }

    fn trace(&self, line: String) {
        self.lock().trace.push(line);
    }
}

impl KvStore for DstMvcc {
    type Watch = MvccWatch;

    fn current_revision(&self) -> Revision {
        self.store.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.store.compacted_revision()
    }

    async fn read_index(&self) -> Result<Revision, StoreError> {
        yield_ticks(self.latency()).await;
        if let Some(f) = self.fault(FaultPoint::Read, None) {
            self.lock().trace.count(f.name());
            return Err(StoreError::Transient("injected read failure"));
        }
        self.store.read_index().await
    }

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        yield_ticks(self.latency()).await;
        if let Some(f) = self.fault(FaultPoint::Read, Some(key)) {
            self.lock().trace.count(f.name());
            self.trace(format!("get {} -> FAULT {}", show(key), f.name()));
            return Err(StoreError::Transient("injected read failure"));
        }
        let r = self.store.get(key, at).await;
        self.trace(format!(
            "get {}@{at:?} -> {:?}",
            show(key),
            r.as_ref().map(|(e, _)| e.as_ref().map(|e| e.mod_rev.0))
        ));
        r
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        yield_ticks(self.latency()).await;
        if let Some(f) = self.fault(FaultPoint::Read, Some(prefix)) {
            self.lock().trace.count(f.name());
            return Err(StoreError::Transient("injected read failure"));
        }
        self.store.list_page(prefix, start_after, limit, at).await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        yield_ticks(self.latency()).await;
        let fault = self.fault(FaultPoint::Write, Some(&req.key));
        if fault == Some(Fault::WriteNotCommitted) {
            self.lock().trace.count("write_not_committed");
            self.trace(format!(
                "txn {} -> FAULT write_not_committed",
                show(&req.key)
            ));
            return Err(StoreError::Transient("injected: write not committed"));
        }
        let key = req.key.clone();
        let mut result = self.store.txn(req).await;
        if let Ok(out) = &result {
            self.record(out);
            self.trace(format!("txn {} -> {:?}", show(&key), out.committed_rev()));
        }
        if fault == Some(Fault::CommittedThenError) {
            if matches!(result, Ok(TxnOutcome::Committed { .. })) {
                self.lock().trace.count("committed_then_error");
                self.trace(format!("txn {} -> FAULT committed_then_error", show(&key)));
            } else {
                self.lock().trace.count("uncertain_not_committed");
            }
            result = Err(StoreError::UncertainWrite);
        }
        yield_ticks(self.latency()).await;
        result
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        yield_ticks(self.latency()).await;
        let first_key = req.ops.first().map(|o| o.key.as_ref());
        let fault = self.fault(FaultPoint::Write, first_key);
        if fault == Some(Fault::WriteNotCommitted) {
            self.lock().trace.count("write_not_committed");
            return Err(StoreError::Transient("injected: write not committed"));
        }
        let mut result = self.store.batch_txn(req).await;
        if let Ok(resp) = &result {
            if resp.mutated {
                let mut g = self.lock();
                for item in &resp.results {
                    if !item.mutated {
                        continue;
                    }
                    let ev = match (&item.prev, &item.current) {
                        (None, Some(e)) => WatchEvent::Added { entry: e.clone() },
                        (Some(p), Some(e)) => WatchEvent::Modified {
                            entry: e.clone(),
                            prev: Arc::clone(p),
                        },
                        (Some(p), None) => WatchEvent::Deleted {
                            prev: KvEntry::clone(p),
                            rev: resp.rev,
                        },
                        (None, None) => continue,
                    };
                    g.audit.push(ev);
                }
            }
        }
        if fault == Some(Fault::CommittedThenError) {
            if matches!(result, Ok(BatchTxnResponse { mutated: true, .. })) {
                self.lock().trace.count("committed_then_error");
            } else {
                self.lock().trace.count("uncertain_not_committed");
            }
            result = Err(StoreError::UncertainWrite);
        }
        yield_ticks(self.latency()).await;
        result
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        yield_ticks(self.latency()).await;
        let floor = self.store.compact(rev).await;
        self.lock().trace.count("compactions");
        floor
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<MvccWatch, StoreError> {
        let r = self.store.subscribe(prefix, from_rev);
        self.trace(format!(
            "watch {} from={from_rev} -> {}",
            show(prefix),
            if r.is_ok() { "ok" } else { "410" }
        ));
        r
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<MvccWatch, StoreError> {
        self.trace(format!(
            "watch_list {} @ {}",
            show(prefix),
            self.store.current_revision()
        ));
        self.store.watch_list(prefix)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<MvccWatch, StoreError> {
        self.store
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}
