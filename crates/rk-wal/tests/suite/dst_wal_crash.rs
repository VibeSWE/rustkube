//! Deterministic power-loss simulation of the real `rk-wal` engine.
//!
//! `SimWalStore` implements [`BlockStore`] over [`rk_dst::SimBlockDevice`], a sector-granular
//! device whose unflushed sectors independently persist or vanish at a power cut (and, under
//! the `TornWrite` fault, are garbled). The engine's own on-disk format — segment headers,
//! epochs, CRC32C frames, recycling, scrubbing — is exercised byte-for-byte.
//!
//! Each seed draws a geometry (512 B or 4 KiB sectors, 16–32 KiB segments, 3–5 slots) and runs
//! several *lives*. Every life opens the ring with the model's compaction floor (`Refuse`; on a
//! chain break it checks that the refusal wrote nothing, then — often with a power cut armed
//! inside the two-phase scrub — reopens with `TruncateToPrefix`), verifies the recovered log
//! against the model, then commits random batches while advancing the compaction floor, until
//! an armed power cut fires *before*, *during* (written, not flushed) or *after* (flushed, not
//! acknowledged) a durable write — possibly during open-time scrubbing — or the life ends idle.
//! Every transfer must be [`BLOCK`]-aligned (`SimWalStore` refuses anything else, on top of
//! the device's own sector check).
//!
//! Two sweeps share the harness:
//! * `dst_wal_crash` drives [`WalEngine::commit`] directly;
//! * `dst_wal_wrapper_crash` drives the public [`Wal`] wrapper — group-commit leader path,
//!   `append` / `append_many` with groups large enough to split into several frames (and
//!   segments), and `RingFull` rejection with index release and retry.
//!
//! Properties (`dst_always!`):
//! * (a) every acknowledged record above the compaction floor survives bit-for-bit;
//! * (b) the recovered log is gap-free, starts at or below `compacted + 1` and ends at
//!   `durable_index`, and appends continue at exactly `durable_index + 1`;
//! * (c) no stale frame is resurrected: every recovered record equals the newest bytes
//!   written for its index (payloads carry the life number);
//! * (d) indexes are monotonic and never reused once durable;
//! * (e) the same seed reproduces the same device digest and trace;
//! * (f) a power cut at any point of the two-phase scrub never resurrects an orphan record
//!   (covered by (c), with `scrub_cuts >= 1` enforced by the coverage gate);
//! * (g) `Wal`: a rejected (`RingFull`) group wrote nothing and its indexes are handed to the
//!   next caller; a group cut mid-way recovers as a prefix.
//!
//! `DST_SEED` / `DST_ITERS` select the sweep (default: 128 seeds from 0, coverage enforced).

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::rc::Rc;

use rk_dst::{
    DstConfig, DstRng, Fault, FaultPlan, SimBlockConfig, SimBlockDevice, Sweep, Trace, dst_always,
    dst_sometimes,
};
use rk_wal::error::err;
use rk_wal::{
    BLOCK, BatchBuf, BlockStore, ChainBreakPolicy, EngineOptions, FrameError, Geometry, StopReason,
    Wal, WalEngine, WalErrorKind, WalRecordKind,
};

/// Which API a life drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Driver {
    Engine,
    Wal,
}

/// When the armed power cut hits, relative to the triggering durable write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CutAt {
    /// Before the write reaches the device cache.
    Before,
    /// After the write reached the cache, before the flush.
    Unflushed,
    /// After the flush, before the engine sees success (durable but unacknowledged).
    Flushed,
}

#[derive(Clone, Copy, Debug)]
struct Arm {
    /// Fire on the `n`-th durable write from now.
    after: u64,
    at: CutAt,
    /// Count only block-0 writes (segment activations and the last step of a scrub).
    header_only: bool,
}

/// The write a power cut interrupted: `(slot, offset, len)`.
type InFlight = Rc<Cell<Option<(u32, u64, usize)>>>;

/// `BlockStore` adapter: every `write_durable` is `write` + `flush` on the simulated device.
struct SimWalStore {
    dev: SimBlockDevice,
    geo: Geometry,
    arm: Rc<Cell<Option<Arm>>>,
    fired: Rc<Cell<bool>>,
    inflight: InFlight,
}

impl SimWalStore {
    fn file(slot: u32) -> usize {
        slot as usize
    }

    /// The `BlockStore` alignment contract (every offset and length a multiple of `BLOCK`).
    fn aligned(offset: u64, len: usize) -> rk_wal::Result<()> {
        if !offset.is_multiple_of(BLOCK as u64) || !len.is_multiple_of(BLOCK) {
            return Err(err(
                WalErrorKind::InvalidConfig,
                "misaligned transfer reached the block store",
            ));
        }
        Ok(())
    }
}

impl BlockStore for SimWalStore {
    fn geometry(&self) -> Geometry {
        self.geo
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
        if self.fired.get() {
            return Err(err(WalErrorKind::Io, "device is powered off"));
        }
        Self::aligned(offset, buf.len())?;
        self.dev
            .read_sectors(Self::file(slot), offset as usize, buf)
            .map_err(|_e| err(WalErrorKind::Io, "sim read out of range"))
    }

    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
        if self.fired.get() {
            return Err(err(WalErrorKind::Io, "device is powered off"));
        }
        Self::aligned(offset, data.len())?;
        let file = Self::file(slot);
        let off = offset as usize;
        let cut = match self.arm.get() {
            Some(a) if a.header_only && offset != 0 => None,
            Some(a) if a.after == 0 => Some(a.at),
            Some(a) => {
                self.arm.set(Some(Arm {
                    after: a.after - 1,
                    ..a
                }));
                None
            }
            None => None,
        };
        let io =
            |_: rk_dst::SimIoError| err(WalErrorKind::Io, "sim write misaligned / out of range");
        match cut {
            None => {
                self.dev.write_sectors(file, off, data).map_err(io)?;
                self.dev.flush(file).map_err(io)?;
                Ok(())
            }
            Some(at) => {
                if at != CutAt::Before {
                    self.dev.write_sectors(file, off, data).map_err(io)?;
                }
                if at == CutAt::Unflushed {
                    self.inflight.set(Some((slot, offset, data.len())));
                }
                if at == CutAt::Flushed {
                    self.dev.flush(file).map_err(io)?;
                }
                self.arm.set(None);
                self.fired.set(true);
                Err(err(WalErrorKind::Io, "power cut"))
            }
        }
    }
}

/// The test's view of the log.
#[derive(Default)]
struct Model {
    /// Newest bytes written (or attempted) for every index not yet proven lost.
    written: BTreeMap<u64, (WalRecordKind, Vec<u8>)>,
    /// Highest acknowledged index.
    acked: u64,
    /// Compaction floor handed to the engine (durable checkpoint in a real node).
    compacted: u64,
    /// Highest index ever recovered as durable (indexes `<=` this are never reassigned).
    ever_durable: u64,
}

fn payload(rng: &mut DstRng, life: u32, index: u64, max: usize) -> Vec<u8> {
    let len = if rng.chance(1, 12) {
        max
    } else {
        rng.gen_range(0..1500) as usize
    };
    sized_payload(rng, life, index, len)
}

fn sized_payload(rng: &mut DstRng, life: u32, index: u64, len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len.max(12));
    v.extend_from_slice(&life.to_le_bytes());
    v.extend_from_slice(&index.to_le_bytes());
    let salt = rng.gen_u64();
    v.extend((0..len.saturating_sub(12)).map(|i| (salt >> (i % 8 * 8)) as u8 ^ i as u8));
    v.truncate(len.max(12));
    v
}

/// Outcome of one seeded run (for the determinism check).
#[derive(Debug, PartialEq, Eq)]
struct RunDigest {
    device: u64,
    counters: Vec<(String, u64)>,
    acked: u64,
}

fn open_life(
    store: SimWalStore,
    dev: &SimBlockDevice,
    model: &Model,
    trace: &Trace,
    rng: &mut DstRng,
) -> Result<Option<WalEngine<SimWalStore>>, String> {
    let opts = EngineOptions {
        chain_break: ChainBreakPolicy::Refuse,
        compacted_index: model.compacted,
    };
    let arm = Rc::clone(&store.arm);
    let fired = Rc::clone(&store.fired);
    let inflight = Rc::clone(&store.inflight);
    let geo = store.geo;
    let before = dev.digest();
    let first = WalEngine::open(store, opts);
    dst_sometimes!(
        matches!(&first, Err(e) if e.kind() == WalErrorKind::Corrupt),
        "a chain break was refused before any write"
    );
    // A garbled in-flight write (sectors persisted half-written or bit-flipped, the
    // `TornWrite` fault and `power_cut`'s flip) breaks the extent rule's assumption that a
    // cut leaves each sector whole, a byte prefix or absent: a garbled frame header byte
    // contradicts the expected frame, so it is refused as tail damage
    // (`rk_wal::InteriorDamage`, "garbled in-flight sectors"): a false alarm on an
    // unacknowledged write, always refused with nothing written, then truncated by the
    // `TruncateToPrefix` fallback below without losing an acknowledged record.
    dst_sometimes!(
        matches!(&first, Err(e) if e.damaged_frame_location().is_some()),
        "a garbled in-flight write was refused as tail damage"
    );
    match first {
        Ok(e) => return Ok(Some(e)),
        Err(e) if e.kind() == WalErrorKind::Corrupt => {
            if e.damaged_frame_location().is_some() {
                trace.count("refused_tail_damage");
            } else {
                trace.count("refused_chain_break");
            }
            dst_always!(
                dev.digest() == before,
                "a refused chain break or tail damage writes nothing"
            );
        }
        Err(e) if e.kind() == WalErrorKind::Io && fired.get() => {
            trace.count("cut_during_open");
            return Ok(None);
        }
        Err(e) => return Err(format!("open: {e}")),
    }
    let store = SimWalStore {
        dev: dev.clone(),
        geo,
        arm: Rc::clone(&arm),
        fired: Rc::clone(&fired),
        inflight,
    };
    let opts = EngineOptions {
        chain_break: ChainBreakPolicy::TruncateToPrefix,
        ..opts
    };
    // Often land a power cut inside the two-phase scrub (data phase or header phase).
    if rng.chance(1, 2) {
        arm.set(Some(Arm {
            after: rng.gen_range(0..6),
            at: *rng
                .choose(&[CutAt::Before, CutAt::Unflushed, CutAt::Flushed])
                .unwrap(),
            header_only: false,
        }));
    }
    let res = WalEngine::open(store, opts);
    dst_sometimes!(
        matches!(&res, Err(e) if e.kind() == WalErrorKind::Io) && fired.get(),
        "a power cut landed during open-time scrubbing"
    );
    match res {
        Ok(e) => {
            trace.count("truncated_chain_break");
            Ok(Some(e))
        }
        Err(e) if e.kind() == WalErrorKind::Io && fired.get() => {
            trace.count("scrub_cuts");
            Ok(None)
        }
        Err(e) => Err(format!("open(TruncateToPrefix): {e}")),
    }
}

fn verify_recovery(
    eng: &mut WalEngine<SimWalStore>,
    model: &mut Model,
    trace: &Trace,
) -> Result<(), String> {
    let rep = *eng.recovery();
    let durable = eng.durable_index();
    let first = eng.first_index();
    dst_always!(
        durable >= model.acked,
        "every acknowledged write survives power loss",
        "durable {durable} < acked {}",
        model.acked
    );
    dst_always!(
        durable >= model.ever_durable,
        "a recovered prefix never shrinks in a later life",
        "durable {durable} < previously recovered {}",
        model.ever_durable
    );
    dst_always!(
        durable < first || first <= model.compacted + 1,
        "recovered log starts at or below the compaction floor",
        "first {first} compacted {} acked {}",
        model.compacted,
        model.acked
    );
    dst_always!(
        eng.next_index() == durable + 1,
        "appends continue at durable_index + 1"
    );
    // Recycled slots are cleared before reuse (`WalEngine::prepare_step`): no previous life's
    // frame can follow the newest segment's frames any more.
    dst_always!(
        rep.tail_stop != Some(StopReason::Frame(FrameError::StaleEpoch)),
        "a recycled segment holds no frame of its previous life"
    );
    if let Some(StopReason::Frame(
        FrameError::BadCrc | FrameError::Truncated | FrameError::BadMagic,
    )) = rep.tail_stop
    {
        trace.count("torn_tail_truncated");
    }
    dst_sometimes!(
        matches!(
            rep.tail_stop,
            Some(StopReason::Frame(
                FrameError::BadCrc | FrameError::Truncated | FrameError::BadMagic
            ))
        ),
        "a torn frame ended the log"
    );
    dst_sometimes!(
        durable > model.acked,
        "unacknowledged write survived the crash"
    );
    let attempted = model.written.keys().next_back().copied().unwrap_or(0);
    dst_sometimes!(
        durable < attempted,
        "unacknowledged writes lost in the crash"
    );
    dst_always!(
        durable <= attempted.max(model.ever_durable),
        "nothing past the last attempted record is recovered (no invented records)"
    );

    let mut expect = first;
    let mut bad = None;
    if durable >= first {
        let st = eng
            .replay(first, durable, |r| {
                if r.index != expect {
                    bad = Some(format!("gap: got {} expected {expect}", r.index));
                    return ControlFlow::Break(());
                }
                expect += 1;
                match model.written.get(&r.index) {
                    Some((k, d)) if *k == r.kind && d.as_slice() == r.data => {}
                    Some(_) => {
                        bad = Some(format!("index {} holds stale or foreign bytes", r.index));
                        return ControlFlow::Break(());
                    }
                    None if r.index <= model.compacted => {}
                    None => {
                        bad = Some(format!(
                            "index {} was never written in this history",
                            r.index
                        ));
                        return ControlFlow::Break(());
                    }
                }
                ControlFlow::Continue(())
            })
            .map_err(|e| format!("replay: {e}"))?;
        dst_always!(
            st.records == durable - first + 1,
            "recovered log is gap-free up to durable_index"
        );
    }
    dst_always!(
        bad.is_none(),
        "no torn, stale or resurrected record is ever replayed",
        "{}",
        bad.clone().unwrap_or_default()
    );
    if let Some(b) = bad {
        return Err(b);
    }
    // Records above the recovered prefix are lost for good: their indexes may be reassigned.
    model.written.retain(|&i, _| i <= durable);
    model.ever_durable = model.ever_durable.max(durable);
    model.acked = durable;
    Ok(())
}

/// Power cut; with probability 1/3 one bit of the interrupted (unflushed) write is also
/// garbled on media — a torn sector of an *unacknowledged* write, never of acknowledged data.
fn power_cut(dev: &SimBlockDevice, inflight: &InFlight, rng: &mut DstRng) {
    let rep = dev.crash();
    dst_sometimes!(
        rep.persisted_sectors > 0 && rep.persisted_sectors < rep.dirty_sectors,
        "power cut persisted only part of an in-flight write"
    );
    let mut garbled = rep.garbled_sectors > 0;
    if let Some((slot, off, len)) = inflight.take() {
        if rng.chance(1, 3) {
            // Aim block-0 flips at the 52 meaningful header bytes, and half of the others at
            // the 48-byte frame header: a flip in a frame's payload or CRC is truncated like
            // any interrupted append (audit RC16FA-01-R5 ruling), so only a garbled header
            // byte still exercises the refusal and the `TruncateToPrefix` fallback.
            let span = if off == 0 {
                len.min(52)
            } else if rng.chance(1, 2) {
                len.min(48)
            } else {
                len
            };
            let at = off as usize + rng.gen_index(span.max(1));
            dev.flip_bit(slot as usize, at, rng.gen_index(8) as u8)
                .unwrap();
            garbled = true;
        }
    }
    dst_sometimes!(garbled, "power cut garbled persisted sectors");
}

/// Random commits and compaction advances until `ops` run out or the armed cut fires.
fn drive_life(
    eng: &mut WalEngine<SimWalStore>,
    rng: &mut DstRng,
    model: &mut Model,
    trace: &Trace,
    dev: &SimBlockDevice,
    fired: &Cell<bool>,
    life: u32,
) -> Result<(), String> {
    let max_rec = (eng.max_record_len() as usize).min(4000);
    let ops = rng.gen_range(5..40);
    let mut batch = BatchBuf::new();
    for _ in 0..ops {
        if rng.chance(1, 4) {
            let d = eng.durable_index();
            let to = rng.gen_range(model.compacted..d + 1);
            eng.advance_compacted_index(to)
                .map_err(|e| format!("compact: {e}"))?;
            model.compacted = model.compacted.max(to);
            continue;
        }
        batch.reset();
        let n = rng.gen_range(1..6);
        let first = eng.next_index();
        dst_always!(
            first == eng.durable_index() + 1 && first > model.ever_durable,
            "indexes are never reused once durable"
        );
        let mut pending = Vec::new();
        for i in 0..n {
            let k = *rng.choose(&WalRecordKind::ALL).unwrap();
            let d = payload(rng, life, first + i, max_rec);
            assert!(batch.push(k, &d));
            pending.push((first + i, (k, d)));
        }
        let writes_before = dev.counters().0;
        // Attempted records may survive even if the commit fails: record them first.
        for (i, kd) in &pending {
            model.written.insert(*i, kd.clone());
        }
        match eng.commit(&batch) {
            Ok(info) => {
                dst_always!(
                    info.first_index == first && info.last_index == first + n - 1,
                    "committed batch gets consecutive indexes"
                );
                model.acked = info.last_index;
                trace.count("batches_acked");
            }
            Err(e) if e.kind() == WalErrorKind::RingFull => {
                trace.count("ring_full");
                dst_always!(dev.counters().0 == writes_before, "RingFull writes nothing");
                for (i, _) in &pending {
                    model.written.remove(i);
                }
                let d = eng.durable_index();
                eng.advance_compacted_index(d)
                    .map_err(|e| format!("compact: {e}"))?;
                model.compacted = d;
            }
            Err(e) if e.kind() == WalErrorKind::Io && fired.get() => {
                trace.count("cut_during_commit");
                break;
            }
            Err(e) => return Err(format!("commit: {e}")),
        }
    }
    Ok(())
}

/// `Wal` life: single deterministic appender (every call leads its own group commit) mixing
/// `append`, multi-frame `append_many` groups and compaction; `RingFull` releases the group's
/// indexes, which the retry after raising the floor must get back.
fn drive_wal_life(
    wal: &Wal<SimWalStore>,
    rng: &mut DstRng,
    model: &mut Model,
    trace: &Trace,
    dev: &SimBlockDevice,
    fired: &Cell<bool>,
    life: u32,
) -> Result<(), String> {
    let big = (wal.max_record_len() as usize).min(12_000);
    for _ in 0..rng.gen_range(5..40) {
        if rng.chance(1, 4) {
            let d = wal.durable_index();
            let to = rng.gen_range(model.compacted..d + 1);
            wal.advance_compacted_index(to)
                .map_err(|e| format!("compact: {e}"))?;
            model.compacted = model.compacted.max(to);
            continue;
        }
        let n = if rng.chance(1, 3) {
            rng.gen_range(2..7)
        } else {
            1
        };
        let first = wal.durable_index() + 1;
        dst_always!(
            first > model.ever_durable,
            "indexes are never reused once durable"
        );
        let mut group = Vec::new();
        for i in 0..n {
            let k = *rng.choose(&WalRecordKind::ALL).unwrap();
            let len = if n > 1 {
                rng.gen_range(1000..big as u64 + 1) as usize
            } else {
                rng.gen_range(0..1500) as usize
            };
            group.push((first + i, k, sized_payload(rng, life, first + i, len)));
        }
        if !wal_group(wal, model, trace, dev, fired, &group)? {
            break;
        }
    }
    Ok(())
}

/// Appends one group (retrying once after `RingFull`). `Ok(false)` when the power cut fired.
fn wal_group(
    wal: &Wal<SimWalStore>,
    model: &mut Model,
    trace: &Trace,
    dev: &SimBlockDevice,
    fired: &Cell<bool>,
    group: &[(u64, WalRecordKind, Vec<u8>)],
) -> Result<bool, String> {
    let first = group[0].0;
    let n = group.len() as u64;
    let refs: Vec<(WalRecordKind, &[u8])> = group.iter().map(|(_, k, d)| (*k, &d[..])).collect();
    for attempt in 0..2 {
        for (i, k, d) in group {
            model.written.insert(*i, (*k, d.clone()));
        }
        let writes_before = dev.counters().0;
        let frames_before = wal.engine_stats().frames;
        let res = if n == 1 {
            wal.append(refs[0].0, refs[0].1).map(|i| (i, i))
        } else {
            wal.append_many(&refs)
        };
        match res {
            Ok((a, b)) => {
                dst_always!(
                    a == first && b == first + n - 1,
                    "committed batch gets consecutive indexes"
                );
                dst_sometimes!(
                    attempt == 1,
                    "a RingFull-released index was handed back on retry"
                );
                let frames = wal.engine_stats().frames - frames_before;
                dst_sometimes!(
                    n > 1 && frames > 1,
                    "an append_many group was split across frames"
                );
                model.acked = b;
                trace.count("wal_groups_acked");
                return Ok(true);
            }
            Err(e) if e.kind() == WalErrorKind::RingFull => {
                trace.count("ring_full");
                dst_always!(dev.counters().0 == writes_before, "RingFull writes nothing");
                dst_always!(
                    wal.durable_index() + 1 == first,
                    "RingFull releases the group's indexes"
                );
                for (i, _, _) in group {
                    model.written.remove(i);
                }
                let d = wal.durable_index();
                wal.advance_compacted_index(d)
                    .map_err(|e| format!("compact: {e}"))?;
                model.compacted = d;
            }
            Err(e) if e.kind().is_sticky() && fired.get() => {
                trace.count("cut_during_wal_append");
                dst_sometimes!(n > 1, "a power cut interrupted an append_many group");
                return Ok(false);
            }
            Err(e) => return Err(format!("wal append: {e}")),
        }
    }
    Ok(true)
}

fn run(seed: u64, trace: &Trace, driver: Driver) -> Result<RunDigest, String> {
    let mut rng = DstRng::new(seed);
    let sector = *rng.choose(&[512usize, 4096]).unwrap();
    let segment_len = *rng.choose(&[16 * 1024u64, 24 * 1024, 32 * 1024]).unwrap();
    let slots = rng.gen_range(3..6) as u32;
    let geo = Geometry { segment_len, slots };
    let faults = FaultPlan::none().rate(Fault::TornWrite, 1, 2);
    let dev = SimBlockDevice::new(
        SimBlockConfig {
            files: slots as usize,
            file_len: segment_len as usize,
            sector,
        },
        rng.fork(0xB10C),
        trace.clone(),
        faults,
    );
    let arm = Rc::new(Cell::new(None));
    let inflight: InFlight = Rc::new(Cell::new(None));
    let mut model = Model::default();
    let lives = rng.gen_range(4..8) as u32;
    for life in 0..lives {
        trace.push(format!("life {life}"));
        let fired = Rc::new(Cell::new(false));
        // Sometimes arm the cut so it can land inside open-time scrubbing.
        if rng.chance(1, 6) {
            arm.set(Some(Arm {
                after: rng.gen_range(0..3),
                at: *rng
                    .choose(&[CutAt::Before, CutAt::Unflushed, CutAt::Flushed])
                    .unwrap(),
                header_only: false,
            }));
        }
        let store = SimWalStore {
            dev: dev.clone(),
            geo,
            arm: Rc::clone(&arm),
            fired: Rc::clone(&fired),
            inflight: Rc::clone(&inflight),
        };
        let Some(mut eng) = open_life(store, &dev, &model, trace, &mut rng)? else {
            arm.set(None);
            power_cut(&dev, &inflight, &mut rng);
            continue;
        };
        arm.set(None);
        verify_recovery(&mut eng, &mut model, trace)?;
        trace.count("lives_opened");

        // Arm this life's power cut (or let it end idle).
        if rng.chance(4, 5) {
            let header_only = rng.chance(1, 3);
            arm.set(Some(Arm {
                after: if header_only { 0 } else { rng.gen_range(0..30) },
                at: *rng
                    .choose(&[
                        CutAt::Before,
                        CutAt::Unflushed,
                        CutAt::Unflushed,
                        CutAt::Flushed,
                    ])
                    .unwrap(),
                header_only,
            }));
        }
        let recycled = match driver {
            Driver::Engine => {
                drive_life(&mut eng, &mut rng, &mut model, trace, &dev, &fired, life)?;
                eng.stats().recycled
            }
            Driver::Wal => {
                let wal = Wal::from_engine(eng);
                drive_wal_life(&wal, &mut rng, &mut model, trace, &dev, &fired, life)?;
                wal.engine_stats().recycled
            }
        };
        if recycled > 0 {
            trace.count("recycled");
        }
        dst_sometimes!(recycled > 0, "a compacted segment was recycled");
        arm.set(None);
        power_cut(&dev, &inflight, &mut rng);
    }
    // Final clean open: everything acknowledged is still there.
    let store = SimWalStore {
        dev: dev.clone(),
        geo,
        arm: Rc::new(Cell::new(None)),
        fired: Rc::new(Cell::new(false)),
        inflight: Rc::new(Cell::new(None)),
    };
    if let Some(mut eng) = open_life(store, &dev, &model, trace, &mut rng)? {
        verify_recovery(&mut eng, &mut model, trace)?;
    }
    Ok(RunDigest {
        device: dev.digest(),
        counters: trace.counts().into_iter().collect(),
        acked: model.acked,
    })
}

const SHARED_SOMETIMES: &[&str] = &[
    "a garbled in-flight write was refused as tail damage",
    "a torn frame ended the log",
    "unacknowledged write survived the crash",
    "unacknowledged writes lost in the crash",
    "a compacted segment was recycled",
    "power cut persisted only part of an in-flight write",
    "power cut garbled persisted sectors",
    "a chain break was refused before any write",
    "a power cut landed during open-time scrubbing",
];

const SHARED_ALWAYS: &[&str] = &[
    "every acknowledged write survives power loss",
    "no torn, stale or resurrected record is ever replayed",
    "appends continue at durable_index + 1",
    "indexes are never reused once durable",
    "RingFull writes nothing",
    "a refused chain break or tail damage writes nothing",
    "a recycled segment holds no frame of its previous life",
    "same seed reproduces the same run",
];

fn sweep(name: &'static str, driver: Driver, sometimes: &[&'static str], always: &[&'static str]) {
    Sweep::new(name)
        .config(sweep_config())
        .expect_sometimes(SHARED_SOMETIMES)
        .expect_sometimes(sometimes)
        .expect_always(SHARED_ALWAYS)
        .expect_always(always)
        .run(|ctx| {
            let a = run(ctx.seed, &ctx.trace, driver)?;
            let b = run(ctx.seed, &Trace::new(), driver)?;
            dst_always!(
                a == b,
                "same seed reproduces the same run",
                "{a:?} != {b:?}"
            );
            Ok(())
        });
}

fn sweep_config() -> DstConfig {
    let mut cfg = DstConfig::from_env();
    if std::env::var_os("DST_ITERS").is_none() {
        cfg.iters = 128;
        cfg.require_coverage = true;
    }
    cfg
}

#[test]
fn dst_wal_crash() {
    sweep("dst_wal_crash", Driver::Engine, &[], &[]);
}

#[test]
fn dst_wal_wrapper_crash() {
    sweep(
        "dst_wal_wrapper_crash",
        Driver::Wal,
        &[
            "an append_many group was split across frames",
            "a RingFull-released index was handed back on retry",
            "a power cut interrupted an append_many group",
        ],
        &[
            "committed batch gets consecutive indexes",
            "RingFull releases the group's indexes",
        ],
    );
}
