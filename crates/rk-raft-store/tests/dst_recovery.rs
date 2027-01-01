//! Deterministic crash-recovery simulation of the whole single-voter store.
//!
//! The **real** `RaftCore` (codec, staging, `rk-wal` engine, `rk-mvcc-cacher` apply,
//! checkpoints, recovery) runs over:
//! * `SimWalStore`: `rk-wal`'s `BlockStore` over `rk_dst::SimBlockDevice` (512 B / 4 KiB
//!   sectors; unflushed sectors independently persist, vanish or — under `TornWrite` —
//!   are garbled at a power cut);
//! * `SimCkptStore`: a `CheckpointStore` with the tmp → sync → rename → fsync(dir)
//!   crash model (power cut before / after the rename, `EIO`).
//!
//! Each seed draws a ring geometry and store config, then runs several *lives*. A life
//! opens the store (possibly with a power cut armed inside open itself, possibly after
//! corrupting the newest checkpoint), verifies the recovered state against the reference
//! model, then runs random group-commit rounds of `Put`, CAS update / create, `Conflict`,
//! `Delete`, multi-key `Batch` and `Compact` proposals interleaved with checkpoints, until
//! an armed fault fires: a power cut before / during (unflushed) / after (flushed, not
//! acknowledged) a WAL write, an `EIO` on a WAL write, or a power cut / `EIO` while
//! publishing a checkpoint.
//!
//! Properties checked after **every** round and every restart:
//! 1. every acknowledged write is present with the exact `(value, create_rev, mod_rev,
//!    version)` — the recovered state equals the model;
//! 2. nothing unacknowledged is ever visible before restart; after restart a failed round
//!    resurfaces as an exact **prefix** of its entries, at least everything `rk-wal`
//!    reported durable and nothing whose bytes never reached the device (`EIO`,
//!    cut-before-write);
//! 3. checkpoint + WAL replay reproduces the model exactly (revision, every entry);
//! 4. the explicit compaction floor never moves backwards and reads below it fail with `410`;
//! 5. outcomes (`Committed` / `Conflict` / `NotFound`, revisions, `prev`, `current`) match
//!    the model exactly; a `Conflict` burns no revision;
//! 6. terms strictly increase across opens; the same seed reproduces the same run.
//!
//! `DST_SEED` / `DST_ITERS` select the sweep (default: 200 seeds, coverage enforced).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::cast_lossless,
    clippy::match_same_arms,
    clippy::needless_pass_by_value
)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use bytes::Bytes;
use rk_dst::{
    DstConfig, DstRng, Fault, FaultPlan, SimBlockConfig, SimBlockDevice, Sweep, Trace, dst_always,
    dst_sometimes,
};
use rk_mvcc_cacher::MvccConfig;
use rk_raft_store::{
    CheckpointStore, ErrorKind, OpenReport, Proposal, ProposalOutcome, ProposalResult, RaftConfig,
    RaftCore, Slot,
};
use rk_store_api::{
    BatchOp, BatchOpResult, BatchTxnRequest, BatchTxnResponse, ExpectRev, INITIAL_REVISION,
    KvEntry, Revision, StoreError, TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp,
};
use rk_wal::error::err;
use rk_wal::{BLOCK, BlockStore, ChainBreakPolicy, Geometry, WalErrorKind};

// ---------------------------------------------------------------------- machine

/// Where an armed WAL fault hits, relative to the triggering durable write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalCut {
    /// Power cut before the write reaches the device.
    Before,
    /// Write reached the cache, power cut before the flush.
    Unflushed,
    /// Write flushed, power cut before the engine sees success.
    Flushed,
    /// The device rejects the write (nothing written), power stays on.
    Eio,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CkptFault {
    /// Partial tmp written, `EIO` returned, power stays on.
    Eio,
    /// Power cut after a partial tmp write (no rename).
    CrashTmp,
    /// Power cut right after the rename; whether it persisted is a coin flip.
    CrashRename,
}

#[derive(Debug, Default)]
struct Machine {
    off: Cell<bool>,
    wal_arm: Cell<Option<(u64, WalCut)>>,
    ckpt_arm: Cell<Option<(u32, CkptFault)>>,
    fired_wal: Cell<Option<WalCut>>,
    fired_ckpt: Cell<Option<CkptFault>>,
    rng: RefCell<Option<DstRng>>,
}

impl Machine {
    fn coin(&self) -> bool {
        self.rng.borrow_mut().as_mut().unwrap().gen_bool()
    }
}

struct SimWalStore {
    dev: SimBlockDevice,
    geo: Geometry,
    m: Rc<Machine>,
}

impl BlockStore for SimWalStore {
    fn geometry(&self) -> Geometry {
        self.geo
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
        if self.m.off.get() {
            return Err(err(WalErrorKind::Io, "powered off"));
        }
        self.dev
            .read_sectors(slot as usize, offset as usize, buf)
            .map_err(|_e| err(WalErrorKind::Io, "sim read"))
    }

    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
        if self.m.off.get() {
            return Err(err(WalErrorKind::Io, "powered off"));
        }
        assert!(
            offset.is_multiple_of(BLOCK as u64) && data.len().is_multiple_of(BLOCK),
            "BLOCK contract"
        );
        let (file, off) = (slot as usize, offset as usize);
        let io = |_e: rk_dst::SimIoError| err(WalErrorKind::Io, "sim write");
        let cut = match self.m.wal_arm.get() {
            Some((0, cut)) => Some(cut),
            Some((n, cut)) => {
                self.m.wal_arm.set(Some((n - 1, cut)));
                None
            }
            None => None,
        };
        let Some(cut) = cut else {
            self.dev.write_sectors(file, off, data).map_err(io)?;
            return self.dev.flush(file).map_err(io);
        };
        self.m.wal_arm.set(None);
        self.m.fired_wal.set(Some(cut));
        match cut {
            WalCut::Eio => return Err(err(WalErrorKind::Io, "injected EIO")),
            WalCut::Before => {}
            WalCut::Unflushed => self.dev.write_sectors(file, off, data).map_err(io)?,
            WalCut::Flushed => {
                self.dev.write_sectors(file, off, data).map_err(io)?;
                self.dev.flush(file).map_err(io)?;
            }
        }
        self.m.off.set(true);
        Err(err(WalErrorKind::Io, "power cut"))
    }
}

#[derive(Debug, Default)]
struct CkptMedia {
    files: BTreeMap<u64, Vec<u8>>,
    tmp: BTreeMap<u64, Vec<u8>>,
}

struct SimCkptStore {
    media: Rc<RefCell<CkptMedia>>,
    m: Rc<Machine>,
    owner: u64,
}

fn off_err() -> io::Error {
    io::Error::other("powered off")
}

impl CheckpointStore for SimCkptStore {
    fn bind(&mut self, owner: u64) {
        self.owner = owner;
    }

    fn bound_owner(&self) -> u64 {
        self.owner
    }

    fn list(&mut self) -> io::Result<Vec<u64>> {
        if self.m.off.get() {
            return Err(off_err());
        }
        Ok(self.media.borrow().files.keys().copied().collect())
    }

    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
        if self.m.off.get() {
            return Err(off_err());
        }
        let media = self.media.borrow();
        let f = media
            .files
            .get(&index)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        if f.len() as u64 > max_len {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        Ok(f.clone())
    }

    fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
        if self.m.off.get() {
            return Err(off_err());
        }
        let fault = match self.m.ckpt_arm.get() {
            Some((0, f)) => Some(f),
            Some((n, f)) => {
                self.m.ckpt_arm.set(Some((n - 1, f)));
                None
            }
            None => None,
        };
        let mut media = self.media.borrow_mut();
        let Some(fault) = fault else {
            media.files.insert(index, bytes.to_vec());
            return Ok(());
        };
        self.m.ckpt_arm.set(None);
        self.m.fired_ckpt.set(Some(fault));
        let torn = bytes[..bytes.len() / 2].to_vec();
        match fault {
            CkptFault::Eio => {
                media.tmp.insert(index, torn);
                return Err(io::Error::other("injected EIO"));
            }
            CkptFault::CrashTmp => {
                media.tmp.insert(index, torn);
            }
            CkptFault::CrashRename => {
                if self.m.coin() {
                    media.files.insert(index, bytes.to_vec());
                } else {
                    media.tmp.insert(index, bytes.to_vec());
                }
            }
        }
        self.m.off.set(true);
        Err(off_err())
    }

    fn remove(&mut self, index: u64) -> io::Result<()> {
        if self.m.off.get() {
            return Err(off_err());
        }
        self.media.borrow_mut().files.remove(&index);
        Ok(())
    }
}

// ---------------------------------------------------------------------- model

/// Reference model: the exact Kubernetes / etcd single-key + batch semantics.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Model {
    rev: u64,
    /// The store's live compaction floor (explicit compactions *and* the implicit
    /// floor a checkpoint restore starts at); used for expected `Compact` results.
    floor: u64,
    /// The highest explicitly committed `Compact` target: the floor that must survive
    /// every restart (falling back to an older checkpoint may lower only the implicit part).
    explicit: u64,
    kv: BTreeMap<Bytes, KvEntry>,
}

fn patched(value: &Bytes, rev: u64, rv_offset: Option<u32>) -> Bytes {
    let Some(off) = rv_offset else {
        return value.clone();
    };
    let mut v = value.to_vec();
    Revision(rev)
        .patch_fixed_ascii(&mut v, off as usize)
        .unwrap();
    Bytes::from(v)
}

impl Model {
    fn new() -> Self {
        Model {
            rev: INITIAL_REVISION,
            floor: INITIAL_REVISION,
            explicit: INITIAL_REVISION,
            kv: BTreeMap::new(),
        }
    }

    /// Expected outcome of `p`, and whether it appends a log entry.
    fn apply(&mut self, p: &Proposal) -> (ProposalOutcome, bool) {
        match p {
            Proposal::Txn(req) => self.txn(req),
            Proposal::Batch(req) => self.batch(req),
            Proposal::Compact(r) => {
                // Logged iff above the *replicated* (explicit) floor — also when the live
                // floor (a checkpoint restore's implicit floor) already covers it, so a
                // fallback to an older checkpoint + replay still reproduces it.
                let target = r.get().min(self.rev);
                if target <= self.explicit {
                    (Ok(ProposalResult::Compact(Revision(self.floor))), false)
                } else {
                    self.floor = self.floor.max(target);
                    self.explicit = target;
                    (Ok(ProposalResult::Compact(Revision(self.floor))), true)
                }
            }
        }
    }

    fn txn(&mut self, req: &TxnRequest) -> (ProposalOutcome, bool) {
        if req.op.is_check() {
            // Mirrors the store: a compare-only op is batch-only.
            return (
                Err(StoreError::Transient(rk_store_api::CHECK_IN_TXN)),
                false,
            );
        }
        let prev = self.kv.get(&req.key).cloned();
        let holds = match req.expect {
            ExpectRev::Any => true,
            ExpectRev::Absent => prev.is_none(),
            ExpectRev::Exact(r) => prev.as_ref().is_some_and(|p| p.mod_rev == r),
        };
        if !holds {
            let c = TxnOutcome::Conflict {
                rev: Revision(self.rev),
                current: prev,
            };
            return (Ok(ProposalResult::Txn(c)), false);
        }
        if matches!(req.op, WriteOp::Delete) && prev.is_none() {
            return (Err(StoreError::NotFound), false);
        }
        let rev = self.rev + 1;
        self.rev = rev;
        let f = req.return_flags;
        let current = match &req.op {
            WriteOp::Put {
                value, rv_offset, ..
            } => {
                let cur = KvEntry {
                    key: req.key.clone(),
                    value: patched(value, rev, *rv_offset),
                    create_rev: prev.as_ref().map_or(Revision(rev), |p| p.create_rev),
                    mod_rev: Revision(rev),
                    version: prev.as_ref().map_or(1, |p| p.version + 1),
                };
                self.kv.insert(req.key.clone(), cur.clone());
                Some(cur)
            }
            WriteOp::Delete => {
                self.kv.remove(&req.key);
                None
            }
            WriteOp::Check => None,
        };
        let out = TxnOutcome::Committed {
            rev: Revision(rev),
            prev: prev.filter(|_| f.return_prev),
            current: current.filter(|_| f.return_current),
        };
        (Ok(ProposalResult::Txn(out)), true)
    }

    fn batch(&mut self, req: &BatchTxnRequest) -> (ProposalOutcome, bool) {
        let mutates = req.ops.iter().any(|op| match op.op {
            WriteOp::Put { .. } => true,
            WriteOp::Delete => self.kv.contains_key(&op.key),
            WriteOp::Check => false,
        });
        let f = req.return_flags;
        if !mutates {
            let results = req
                .ops
                .iter()
                .map(|_| BatchOpResult {
                    mutated: false,
                    prev: None,
                    current: None,
                })
                .collect();
            let r = BatchTxnResponse {
                rev: Revision(self.rev),
                mutated: false,
                results,
            };
            return (Ok(ProposalResult::Batch(r)), false);
        }
        let rev = self.rev + 1;
        self.rev = rev;
        let mut results = Vec::new();
        for op in &req.ops {
            let prev = self.kv.get(&op.key).cloned();
            match &op.op {
                WriteOp::Put {
                    value, rv_offset, ..
                } => {
                    let cur = KvEntry {
                        key: op.key.clone(),
                        value: patched(value, rev, *rv_offset),
                        create_rev: prev.as_ref().map_or(Revision(rev), |p| p.create_rev),
                        mod_rev: Revision(rev),
                        version: prev.as_ref().map_or(1, |p| p.version + 1),
                    };
                    self.kv.insert(op.key.clone(), cur.clone());
                    results.push(BatchOpResult {
                        mutated: true,
                        prev: prev.filter(|_| f.return_prev).map(Arc::new),
                        current: f.return_current.then_some(cur),
                    });
                }
                WriteOp::Delete => {
                    let mutated = self.kv.remove(&op.key).is_some();
                    results.push(BatchOpResult {
                        mutated,
                        prev: prev.filter(|_| f.return_prev && mutated).map(Arc::new),
                        current: None,
                    });
                }
                WriteOp::Check => results.push(BatchOpResult {
                    mutated: false,
                    prev: None,
                    current: None,
                }),
            }
        }
        let r = BatchTxnResponse {
            rev: Revision(rev),
            mutated: true,
            results,
        };
        (Ok(ProposalResult::Batch(r)), true)
    }

    fn same_state<S: BlockStore>(&self, core: &RaftCore<S>) -> bool {
        let snap = core.mvcc().snapshot();
        snap.revision().get() == self.rev
            && snap.len() == self.kv.len()
            && snap
                .iter_prefix(b"")
                .zip(self.kv.values())
                .all(|(a, b)| **a == *b)
    }
}

// ---------------------------------------------------------------------- workload

const KEYS: u64 = 12;

fn key(i: u64) -> Bytes {
    Bytes::from(format!("/registry/k/{i:02}"))
}

fn value(rng: &mut DstRng, life: u32, rv_slot: bool) -> (Bytes, Option<u32>) {
    if rv_slot {
        return (
            Bytes::from(format!("{{\"l\":{life},\"rv\":\"0000000000000\"}}")),
            Some(format!("{{\"l\":{life},\"rv\":\"").len() as u32),
        );
    }
    let len = rng.gen_range(0..220) as usize;
    let salt = rng.gen_u64();
    let v: Vec<u8> = (0..len)
        .map(|i| (salt >> (i % 8 * 8)) as u8 ^ life as u8)
        .collect();
    (Bytes::from(v), None)
}

fn flags(rng: &mut DstRng) -> TxnReturnFlags {
    if rng.chance(1, 5) {
        TxnReturnFlags {
            return_prev: rng.gen_bool(),
            return_current: rng.gen_bool(),
        }
    } else {
        TxnReturnFlags::default()
    }
}

fn put_op(rng: &mut DstRng, life: u32) -> WriteOp {
    let rv_slot = rng.chance(1, 10);
    let (value, rv_offset) = value(rng, life, rv_slot);
    WriteOp::Put {
        value,
        ttl_secs: rng.chance(1, 8).then(|| rng.gen_range(1..3600) as u32),
        rv_offset,
    }
}

fn proposal(rng: &mut DstRng, model: &Model, life: u32) -> Proposal {
    let k = key(rng.gen_range(0..KEYS));
    let cur = model.kv.get(&k).map(|e| e.mod_rev);
    let roll = rng.gen_range(0..100);
    let req = |expect, op, rng: &mut DstRng| TxnRequest {
        key: k.clone(),
        expect,
        op,
        return_flags: flags(rng),
    };
    match roll {
        0..=34 => Proposal::Txn(req(ExpectRev::Any, put_op(rng, life), rng)),
        35..=54 => {
            // CAS update: correct precondition 3 times in 4, else a stale one (Conflict).
            let expect = match cur {
                Some(r) if rng.chance(3, 4) => ExpectRev::Exact(r),
                Some(r) => ExpectRev::Exact(Revision(r.get().saturating_sub(1))),
                None => ExpectRev::Exact(Revision(model.rev)),
            };
            Proposal::Txn(req(expect, put_op(rng, life), rng))
        }
        55..=64 => Proposal::Txn(req(ExpectRev::Absent, put_op(rng, life), rng)),
        65..=79 => {
            let expect = match cur {
                Some(r) if rng.chance(1, 2) => ExpectRev::Exact(r),
                _ if rng.chance(1, 4) => ExpectRev::Exact(Revision(INITIAL_REVISION)),
                _ => ExpectRev::Any,
            };
            Proposal::Txn(req(expect, WriteOp::Delete, rng))
        }
        80..=91 => {
            let n = rng.gen_range(0..5);
            let ops = (0..n)
                .map(|_| BatchOp {
                    key: key(rng.gen_range(0..KEYS)),
                    op: if rng.chance(2, 3) {
                        put_op(rng, life)
                    } else {
                        WriteOp::Delete
                    },
                    expect: ExpectRev::Any,
                })
                .collect();
            Proposal::Batch(BatchTxnRequest {
                ops,
                return_flags: flags(rng),
                expect_head: None,
            })
        }
        _ => {
            let span = model.rev - model.floor + 3;
            Proposal::Compact(Revision(model.floor + rng.gen_range(0..span)))
        }
    }
}

// ---------------------------------------------------------------------- harness

/// A round that failed with `UncertainWrite`: the model states after `k` of its log
/// entries, and the bounds on `k` that recovery must respect.
#[derive(Debug)]
struct Uncertain {
    candidates: Vec<Model>,
    k_min: usize,
    k_max: usize,
}

struct Env {
    dev: SimBlockDevice,
    geo: Geometry,
    m: Rc<Machine>,
    media: Rc<RefCell<CkptMedia>>,
}

impl Env {
    fn wal(&self) -> SimWalStore {
        SimWalStore {
            dev: self.dev.clone(),
            geo: self.geo,
            m: Rc::clone(&self.m),
        }
    }

    fn ckpts(&self) -> SimCkptStore {
        SimCkptStore {
            media: Rc::clone(&self.media),
            m: Rc::clone(&self.m),
            owner: 0,
        }
    }
}

type Opened = (RaftCore<SimWalStore>, SimCkptStore, OpenReport);

/// Opens the store. `Ok(None)` = a power cut or `EIO` hit during open (restart again).
fn open(env: &Env, cfg: RaftConfig, trace: &Trace) -> Result<Option<Opened>, String> {
    let digest = env.dev.digest();
    let mut ck = env.ckpts();
    let e = match RaftCore::open(env.wal(), &mut ck, cfg) {
        Ok((core, report)) => return Ok(Some((core, ck, report))),
        Err(_) if env.m.off.get() || env.m.fired_wal.get().is_some() => return Ok(None),
        Err(e) => e,
    };
    let chain_break =
        e.kind() == ErrorKind::Wal && e.wal().is_some_and(|w| w.kind() == WalErrorKind::Corrupt);
    if !chain_break {
        return Err(format!("open failed: {e}"));
    }
    dst_always!(
        env.dev.digest() == digest,
        "a refused chain break writes nothing"
    );
    trace.count("chain_break_truncated");
    dst_sometimes!(true, "a torn segment activation was truncated on open");
    let cfg = RaftConfig {
        chain_break: ChainBreakPolicy::TruncateToPrefix,
        ..cfg
    };
    let mut ck = env.ckpts();
    match RaftCore::open(env.wal(), &mut ck, cfg) {
        Ok((core, report)) => Ok(Some((core, ck, report))),
        Err(_) if env.m.off.get() || env.m.fired_wal.get().is_some() => Ok(None),
        Err(e) => Err(format!("truncating open failed: {e}")),
    }
}

/// The floor invariant: no checkpoint left on disk needs a record the WAL may recycle,
/// so whichever ones a later open selects (even after the newest rots) can replay.
fn check_floor_covers_files(env: &Env, core: &RaftCore<SimWalStore>) -> Result<(), String> {
    let floor = core.wal_compacted_index();
    let media = env.media.borrow();
    let oldest = media.files.keys().next().copied();
    dst_always!(
        oldest.is_none_or(|o| o >= floor),
        "every checkpoint on disk sits at or above the WAL floor",
        "oldest checkpoint {oldest:?} < WAL floor {floor}"
    );
    Ok(())
}

fn check_reads(core: &RaftCore<SimWalStore>, model: &Model) -> Result<(), String> {
    let mvcc = core.mvcc();
    for i in 0..KEYS {
        let k = key(i);
        let (got, _) = mvcc.get_sync(&k, None).map_err(|e| format!("get: {e}"))?;
        if got.as_ref() != model.kv.get(&k) {
            return Err(format!(
                "key {i}: store {got:?} != model {:?}",
                model.kv.get(&k)
            ));
        }
    }
    let floor = mvcc.compacted_revision().get();
    if floor > INITIAL_REVISION {
        let below = mvcc.get_sync(&key(0), Some(Revision(floor - 1)));
        dst_always!(
            matches!(below, Err(StoreError::Compacted { .. })),
            "reads below the compaction floor are 410",
            "{below:?}"
        );
    }
    Ok(())
}

/// Verifies a freshly opened store against the model (or the uncertain candidates).
fn verify_recovery(
    core: &RaftCore<SimWalStore>,
    model: &mut Model,
    uncertain: Option<Uncertain>,
    trace: &Trace,
) -> Result<(), String> {
    if let Some(u) = uncertain {
        let hit = (u.k_min..=u.k_max).find(|&k| u.candidates[k].same_state(core));
        let Some(k) = hit else {
            return Err(format!(
                "recovered state (rev {}) matches no prefix k in {}..={} of the failed round",
                core.mvcc().current_revision(),
                u.k_min,
                u.k_max
            ));
        };
        dst_sometimes!(
            k > u.k_min,
            "an unacknowledged write resurfaced after restart"
        );
        dst_sometimes!(
            k < u.candidates.len() - 1,
            "an unacknowledged write vanished on restart"
        );
        trace.push(format!("uncertain round resolved to k={k}"));
        *model = u.candidates[k].clone();
    }
    dst_always!(
        model.same_state(core),
        "checkpoint + WAL replay reproduces the model exactly",
        "store rev {} != model rev {}",
        core.mvcc().current_revision(),
        model.rev
    );
    let floor = core.mvcc().compacted_revision().get();
    dst_always!(
        floor >= model.explicit && floor <= model.rev,
        "the compaction floor never moves backwards across restart",
        "floor {floor} explicit floor {} rev {}",
        model.explicit,
        model.rev
    );
    model.floor = floor;
    check_reads(core, model)
}

#[derive(Debug, PartialEq, Eq)]
struct Fingerprint {
    digest: u64,
    rev: u64,
    keys: usize,
    term: u64,
}

fn run(seed: u64, trace: &Trace) -> Result<Fingerprint, String> {
    let mut rng = DstRng::new(seed);
    let segment_len = [16u64, 24, 32][rng.gen_index(3)] * 1024;
    let slots = 3 + rng.gen_range(0..3) as u32;
    let sector = if rng.gen_bool() { 512 } else { 4096 };
    let faults = FaultPlan::none().rate(Fault::TornWrite, 1, 3);
    let dev = SimBlockDevice::new(
        SimBlockConfig {
            files: slots as usize,
            file_len: segment_len as usize,
            sector,
        },
        rng.fork(1),
        trace.clone(),
        faults,
    );
    let m = Rc::new(Machine::default());
    *m.rng.borrow_mut() = Some(rng.fork(2));
    let env = Env {
        dev,
        geo: Geometry { segment_len, slots },
        m,
        media: Rc::new(RefCell::new(CkptMedia::default())),
    };
    let cfg = RaftConfig {
        mvcc: MvccConfig {
            ring_max_events: 1 << 20,
            ring_max_bytes: 1 << 30,
            ..MvccConfig::default()
        },
        checkpoint_every_entries: 4 + rng.gen_range(0..40),
        retain_checkpoints: 1 + rng.gen_index(2),
        ..RaftConfig::default()
    };
    let mut model = Model::new();
    let mut uncertain: Option<Uncertain> = None;
    let mut last_term = 0u64;
    let lives = 4 + rng.gen_range(0..4) as u32;
    let mut life = 0u32;
    let mut attempts = 0u32;
    while life < lives {
        attempts += 1;
        if attempts > 4 * lives + 8 {
            return Err("store never came back up".to_owned());
        }
        env.m.off.set(false);
        env.m.wal_arm.set(None);
        env.m.ckpt_arm.set(None);
        env.m.fired_wal.set(None);
        env.m.fired_ckpt.set(None);
        let corrupted = maybe_corrupt_newest(&env, cfg, &mut rng);
        if rng.chance(1, 10) {
            env.m
                .wal_arm
                .set(Some((rng.gen_range(0..3), cut_kind(&mut rng))));
        }
        let Some((mut core, mut ck, report)) = open(&env, cfg, trace)? else {
            trace.count("fault_during_open");
            dst_sometimes!(true, "a power cut or EIO hit while opening");
            env.dev.crash();
            continue;
        };
        env.m.wal_arm.set(None);
        if let Some(bad) = corrupted {
            dst_always!(
                report.skipped_checkpoints.contains(&bad),
                "a corrupt newest checkpoint is skipped",
                "{report:?}"
            );
            dst_sometimes!(
                report.checkpoint_index.is_some(),
                "recovered from an older checkpoint after a corrupt newest one"
            );
        }
        dst_always!(
            report.term > last_term,
            "terms strictly increase across opens"
        );
        last_term = report.term;
        dst_sometimes!(
            report.checkpoint_index.is_some() && report.replayed_entries > 0,
            "recovery loaded a checkpoint and replayed the WAL tail"
        );
        verify_recovery(&core, &mut model, uncertain.take(), trace)?;
        check_floor_covers_files(&env, &core)?;
        life += 1;
        arm_life_faults(&env, &mut rng);
        uncertain = run_life(&env, &mut core, &mut ck, &mut model, &mut rng, life, trace)?;
        if core.wal().stats().recycled > 0 {
            dst_sometimes!(true, "the WAL recycled a checkpoint-covered segment");
        }
        drop(core);
        env.dev.crash();
    }
    Ok(Fingerprint {
        digest: env.dev.digest(),
        rev: model.rev,
        keys: model.kv.len(),
        term: last_term,
    })
}

fn cut_kind(rng: &mut DstRng) -> WalCut {
    [
        WalCut::Before,
        WalCut::Unflushed,
        WalCut::Flushed,
        WalCut::Eio,
    ][rng.gen_index(4)]
}

fn arm_life_faults(env: &Env, rng: &mut DstRng) {
    match rng.gen_range(0..10) {
        0..=5 => env
            .m
            .wal_arm
            .set(Some((rng.gen_range(0..40), cut_kind(rng)))),
        6..=7 => {
            let f = [CkptFault::Eio, CkptFault::CrashTmp, CkptFault::CrashRename][rng.gen_index(3)];
            env.m.ckpt_arm.set(Some((rng.gen_range(0..4) as u32, f)));
        }
        _ => {}
    }
}

/// Flips a byte of the newest checkpoint when an older one is retained to fall back on.
fn maybe_corrupt_newest(env: &Env, cfg: RaftConfig, rng: &mut DstRng) -> Option<u64> {
    let mut media = env.media.borrow_mut();
    if cfg.retain_checkpoints < 2 || media.files.len() < 2 || !rng.chance(1, 5) {
        return None;
    }
    let (&idx, raw) = media.files.iter_mut().next_back()?;
    let at = rng.gen_index(raw.len());
    raw[at] ^= 0x40;
    Some(idx)
}

/// One life of rounds. Returns the failed round's candidates if it ended uncertain.
fn run_life(
    env: &Env,
    core: &mut RaftCore<SimWalStore>,
    ck: &mut SimCkptStore,
    model: &mut Model,
    rng: &mut DstRng,
    life: u32,
    trace: &Trace,
) -> Result<Option<Uncertain>, String> {
    let rounds = 20 + rng.gen_range(0..60);
    for _ in 0..rounds {
        let n = 1 + rng.gen_range(0..6) as usize;
        let mut tentative = model.clone();
        let mut expected = Vec::with_capacity(n);
        let mut candidates = vec![model.clone()];
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            let p = proposal(rng, &tentative, life);
            let (o, appends) = tentative.apply(&p);
            if appends {
                candidates.push(tentative.clone());
            }
            expected.push(o);
            slots.push(Slot::new(p));
        }
        let base_index = core.next_index();
        let ring_full_before = core.wal().stats().ring_full;
        core.propose(&mut slots, ck);
        if core.wal().stats().ring_full > ring_full_before {
            dst_sometimes!(
                true,
                "WAL RingFull forced a checkpoint and the round retried"
            );
        }
        let outcomes: Vec<ProposalOutcome> =
            slots.iter().map(|s| s.outcome.clone().unwrap()).collect();
        let any_uncertain = outcomes
            .iter()
            .any(|o| matches!(o, Err(StoreError::UncertainWrite)));
        let any_transient = outcomes
            .iter()
            .any(|o| matches!(o, Err(StoreError::Transient(_))));
        if any_uncertain {
            // Every waiter of the failed WAL commit — including outcomes evaluated against
            // its tentative state — is `504`; only slots of a later window (after a prefix
            // split) may see the poisoned store's `503`.
            let last_uncertain = outcomes
                .iter()
                .rposition(|o| matches!(o, Err(StoreError::UncertainWrite)))
                .unwrap();
            for (i, (o, e)) in outcomes.iter().zip(&expected).enumerate() {
                dst_always!(
                    o == e
                        || matches!(o, Err(StoreError::UncertainWrite))
                        || (i > last_uncertain && matches!(o, Err(StoreError::Transient(_)))),
                    "every waiter of a failed WAL commit gets 504",
                    "slot {i}: {o:?} vs {e:?}"
                );
            }
            // Committed prefix windows (if the round was split) are visible; nothing of
            // the failed commit is.
            let applied = (core.applied_index() + 1 - base_index) as usize;
            dst_always!(
                applied < candidates.len() && candidates[applied].same_state(core),
                "nothing of a failed WAL write is ever visible before restart"
            );
            let durable = core.wal_durable_index();
            let appended = candidates.len() - 1;
            let k_min = (0..appended)
                .filter(|j| base_index + *j as u64 <= durable)
                .count();
            let cut = env.m.fired_wal.get();
            let k_max = if matches!(cut, Some(WalCut::Eio | WalCut::Before)) {
                k_min
            } else {
                appended
            };
            trace.count("uncertain_rounds");
            dst_sometimes!(
                cut == Some(WalCut::Eio),
                "an EIO poisoned the store mid-round"
            );
            dst_sometimes!(
                cut == Some(WalCut::Unflushed),
                "a power cut tore an unflushed WAL write"
            );
            return Ok(Some(Uncertain {
                candidates,
                k_min,
                k_max,
            }));
        }
        if any_transient {
            for (o, e) in outcomes.iter().zip(&expected) {
                dst_always!(
                    o == e || matches!(o, Err(StoreError::Transient(_))),
                    "a refused round only answers model outcomes or 503",
                    "{o:?} vs {e:?}"
                );
            }
            // A round split into fitting prefixes may have committed some windows before
            // a later relief failed: exactly that many entries, nothing else.
            let applied = (core.applied_index() + 1 - base_index) as usize;
            dst_always!(
                applied < candidates.len() && candidates[applied].same_state(core),
                "a refused round changes nothing"
            );
            *model = candidates[applied].clone();
            if env.m.off.get() {
                return Ok(None);
            }
            continue;
        }
        for (i, (o, e)) in outcomes.iter().zip(&expected).enumerate() {
            dst_always!(
                o == e,
                "acknowledged outcomes match the model exactly",
                "slot {i}: store {o:?} != model {e:?}"
            );
            if matches!(o, Ok(ProposalResult::Txn(TxnOutcome::Conflict { .. }))) {
                dst_sometimes!(
                    slots[i].early,
                    "a conflict was answered before the WAL write"
                );
                dst_sometimes!(
                    !slots[i].early,
                    "a conflict on tentative state waited for durability"
                );
            }
        }
        *model = tentative;
        dst_always!(
            model.same_state(core),
            "the store equals the model after every round"
        );
        if rng.chance(1, 12) || core.checkpoint_due() {
            let before = core.checkpoint_index();
            match core.checkpoint_sync(ck) {
                Ok(done) => {
                    dst_always!(
                        done.index() == core.applied_index() && core.checkpoint_index() >= before,
                        "a checkpoint covers the applied index"
                    );
                    dst_always!(
                        core.wal_compacted_index() <= done.index(),
                        "the WAL floor never passes a retained checkpoint"
                    );
                    check_floor_covers_files(env, core)?;
                }
                Err(_) if env.m.off.get() => {
                    dst_sometimes!(true, "a power cut hit a checkpoint publish");
                    return Ok(None);
                }
                Err(_) => {
                    dst_sometimes!(true, "a checkpoint EIO left the store writable");
                    dst_always!(
                        !core.is_poisoned(),
                        "a checkpoint failure never poisons the WAL"
                    );
                }
            }
        }
        if env.m.off.get() {
            return Ok(None);
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------- sweep

const SOMETIMES: &[&str] = &[
    "a power cut or EIO hit while opening",
    "recovery loaded a checkpoint and replayed the WAL tail",
    "an unacknowledged write resurfaced after restart",
    "an unacknowledged write vanished on restart",
    "an EIO poisoned the store mid-round",
    "a power cut tore an unflushed WAL write",
    "WAL RingFull forced a checkpoint and the round retried",
    "the WAL recycled a checkpoint-covered segment",
    "a conflict was answered before the WAL write",
    "a conflict on tentative state waited for durability",
    "a power cut hit a checkpoint publish",
    "a checkpoint EIO left the store writable",
    "recovered from an older checkpoint after a corrupt newest one",
];

const ALWAYS: &[&str] = &[
    "checkpoint + WAL replay reproduces the model exactly",
    "the compaction floor never moves backwards across restart",
    "acknowledged outcomes match the model exactly",
    "the store equals the model after every round",
    "nothing of a failed WAL write is ever visible before restart",
    "every waiter of a failed WAL commit gets 504",
    "terms strictly increase across opens",
    "every checkpoint on disk sits at or above the WAL floor",
    "same seed reproduces the same run",
];

fn sweep_config() -> DstConfig {
    let mut cfg = DstConfig::from_env();
    if std::env::var_os("DST_ITERS").is_none() {
        cfg.iters = 200;
        cfg.require_coverage = true;
    }
    cfg
}

#[test]
fn dst_raft_store_crash_recovery() {
    Sweep::new("dst_raft_store_crash_recovery")
        .config(sweep_config())
        .expect_sometimes(SOMETIMES)
        .expect_always(ALWAYS)
        .run(|ctx| {
            let a = run(ctx.seed, &ctx.trace)?;
            if ctx.seed % 8 == 0 {
                let b = run(ctx.seed, &Trace::new())?;
                dst_always!(
                    a == b,
                    "same seed reproduces the same run",
                    "{a:?} != {b:?}"
                );
            }
            Ok(())
        });
}

/// Model-free sanity: an idle restart loop keeps bumping the term and loses nothing.
#[test]
fn idle_reopen_bumps_term_and_keeps_state() {
    let dev = SimBlockDevice::new(
        SimBlockConfig {
            files: 3,
            file_len: 32 * 1024,
            sector: 4096,
        },
        DstRng::new(7),
        Trace::new(),
        FaultPlan::none(),
    );
    let env = Env {
        dev,
        geo: Geometry {
            segment_len: 32 * 1024,
            slots: 3,
        },
        m: Rc::new(Machine::default()),
        media: Rc::new(RefCell::new(CkptMedia::default())),
    };
    let cfg = RaftConfig::default();
    let mut terms = Vec::new();
    let mut ck = env.ckpts();
    let (mut core, _) = RaftCore::open(env.wal(), &mut ck, cfg).unwrap();
    let mut slots = vec![Slot::new(Proposal::Txn(TxnRequest::create("/a", "1")))];
    core.propose(&mut slots, &mut ck);
    assert!(matches!(
        slots[0].outcome,
        Some(Ok(ProposalResult::Txn(TxnOutcome::Committed { .. })))
    ));
    terms.push(core.term());
    drop(core);
    for _ in 0..40 {
        let (core, report) = RaftCore::open(env.wal(), &mut ck, cfg).unwrap();
        terms.push(report.term);
        let (got, _) = core.mvcc().get_sync(b"/a", None).unwrap();
        assert_eq!(got.unwrap().mod_rev, Revision(INITIAL_REVISION + 1));
    }
    assert!(terms.windows(2).all(|w| w[1] == w[0] + 1), "{terms:?}");
}

#[test]
fn single_node_open_replays_in_one_wal_pass_and_batches_mvcc_apply() {
    use rk_raft_store::checkpoint::MemCheckpointStore;
    use rk_wal::MemStore;

    struct ReadCountingStore {
        inner: MemStore,
        per_slot: [u64; 4],
    }
    impl BlockStore for ReadCountingStore {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
            if let Some(c) = self.per_slot.get_mut(slot as usize) {
                *c += buf.len() as u64;
            }
            self.inner.read_at(slot, offset, buf)
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            self.inner.write_durable(slot, offset, data)
        }
        fn write_staged(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            self.inner.write_staged(slot, offset, data)
        }
        fn sync_slot(&mut self, slot: u32) -> rk_wal::Result<()> {
            self.inner.sync_slot(slot)
        }
        fn prepare_for_writes(&mut self) -> rk_wal::Result<()> {
            self.inner.prepare_for_writes()
        }
    }

    let seg_len = 2 << 20;
    let mut store = ReadCountingStore {
        inner: MemStore::new(Geometry {
            segment_len: seg_len,
            slots: 4,
        })
        .unwrap(),
        per_slot: [0; 4],
    };
    let mut ck = MemCheckpointStore::default();
    let cfg = RaftConfig {
        checkpoint_every_entries: 0,
        retain_checkpoints: 1,
        ..RaftConfig::default()
    };
    let (mut core, _) = RaftCore::open(&mut store, &mut ck, cfg).unwrap();
    let mut rev_at_300 = Revision(INITIAL_REVISION);
    for i in 0..600u32 {
        let mut slots = vec![Slot::new(Proposal::Txn(TxnRequest::put(
            format!("/k/{i:04}"),
            vec![b'v'; 200],
        )))];
        core.propose(&mut slots, &mut ck);
        let rev = match slots[0].outcome.take() {
            Some(Ok(ProposalResult::Txn(TxnOutcome::Committed { rev, .. }))) => rev,
            other => panic!("unexpected put outcome: {other:?}"),
        };
        if i == 299 {
            rev_at_300 = rev;
            let mut cslots = vec![Slot::new(Proposal::Compact(rev_at_300))];
            core.propose(&mut cslots, &mut ck);
            assert!(matches!(
                cslots[0].outcome.take(),
                Some(Ok(ProposalResult::Compact(_)))
            ));
        }
    }
    let expected_rev = core.mvcc().current_revision();
    drop(core);

    store.per_slot = [0; 4];
    let (reopened, report) = RaftCore::open(&mut store, &mut ck, cfg).unwrap();
    assert_eq!(report.replayed_entries, 602);
    assert_eq!(reopened.mvcc().current_revision(), expected_rev);
    assert_eq!(reopened.compacted_rev(), rev_at_300);
    for i in [0u32, 299, 300, 599] {
        let (entry, _) = reopened
            .mvcc()
            .get_sync(format!("/k/{i:04}").as_bytes(), None)
            .unwrap();
        assert_eq!(entry.unwrap().value.as_ref(), &[b'v'; 200]);
    }
    // 602 proposals (4 KiB each) span 2 live segments (slots 0 & 1). With single-pass
    // scan+replay and window reuse into `scan_tail`, each live segment is read at most once.
    assert!(
        store.per_slot[0] <= seg_len + 16 * 1024 && store.per_slot[1] <= seg_len + 16 * 1024,
        "expected <= 1 pass per live segment, per_slot={:?}",
        store.per_slot
    );
}
