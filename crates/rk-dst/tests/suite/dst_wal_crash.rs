//! Power-loss crash/recovery of the single sequential WAL.
//!
//! Each seed runs 2–4 power cycles. In every cycle 2–3 writer actors append frames
//! of random size and group-commit with `fdatasync` (which may stall like a DRAM-less
//! NVMe). A write is **acknowledged only when an `fdatasync` that started after it
//! completes**. At a seeded instant the power is cut (in-flight syncs are abandoned),
//! the un-synced tail is partially lost and possibly corrupted (`TornWrite`), and the
//! device is recovered.
//!
//! Properties:
//! * every acknowledged write survives every subsequent power loss, byte-for-byte;
//! * the recovered log is a contiguous prefix `1..=n` of what was appended (no torn,
//!   corrupted, or resurrected frame is ever accepted);
//! * recovery is idempotent and the writer resumes exactly after the last valid frame.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::panic)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use rk_dst::{
    DstCtx, DstRng, Fault, FaultPlan, SimWalDevice, Sweep, WalConfig, WalError, dst_always,
    dst_sometimes, yield_ticks,
};

struct Model {
    /// seq -> payload for every frame appended since the last recovery point.
    appended: RefCell<BTreeMap<u64, Vec<u8>>>,
    /// Sequence numbers acknowledged durable.
    acked: RefCell<BTreeSet<u64>>,
    /// fdatasync calls currently awaiting completion.
    in_flight_syncs: Cell<u32>,
}

async fn writer(dev: SimWalDevice, mut rng: DstRng, frames: usize, m: &Model) {
    let mut mine = Vec::new();
    for i in 0..frames {
        let len = rng.gen_range(1..90) as usize;
        let payload: Vec<u8> = (0..len).map(|_| rng.gen_u64() as u8).collect();
        match dev.append(&payload) {
            Ok(seq) => {
                m.appended.borrow_mut().insert(seq, payload);
                mine.push(seq);
            }
            Err(WalError::Full) => return,
            Err(e) => panic!("append failed: {e:?}"),
        }
        yield_ticks(rng.gen_range(0..3) as u32).await;
        if rng.chance(1, 3) || i + 1 == frames {
            m.in_flight_syncs.set(m.in_flight_syncs.get() + 1);
            let synced = dev
                .fdatasync()
                .await
                .expect("power cuts drop futures instead of failing them");
            m.in_flight_syncs.set(m.in_flight_syncs.get() - 1);
            let mut acked = m.acked.borrow_mut();
            for s in mine.drain(..) {
                dst_always!(
                    s <= synced,
                    "fdatasync covers every frame appended before it started"
                );
                acked.insert(s);
            }
            dst_sometimes!(true, "group commit acknowledged writes");
        }
    }
}

fn scenario(ctx: &mut DstCtx) -> Result<(), String> {
    let faults = FaultPlan::none()
        .rate(Fault::FsyncStall { ticks: 12 }, 1, 4)
        .rate(Fault::FsyncStall { ticks: 40 }, 1, 20)
        .rate(Fault::TornWrite, 1, 2);
    let dev = SimWalDevice::new(
        WalConfig {
            segment_size: 512,
            segments: 64,
            block_align: 0,
        },
        ctx.fork_rng(1),
        ctx.trace.clone(),
        faults,
    );
    let model = Model {
        appended: RefCell::new(BTreeMap::new()),
        acked: RefCell::new(BTreeSet::new()),
        in_flight_syncs: Cell::new(0),
    };
    let cycles = 2 + ctx.rng.gen_index(3);
    for cycle in 0..cycles {
        model.in_flight_syncs.set(0);
        let writers = 2 + ctx.rng.gen_index(2);
        let mut sched = ctx.scheduler();
        for wid in 0..writers {
            let frames = 3 + ctx.rng.gen_index(10);
            sched.spawn(
                format!("c{cycle}w{wid}"),
                writer(dev.clone(), ctx.fork_rng(100 + wid as u64), frames, &model),
            );
        }
        let cut_at = ctx.rng.gen_range(2..40);
        let stats = sched.run_for(cut_at);
        dst_sometimes!(stats.unfinished > 0, "power cut while writers were active");
        dst_sometimes!(
            model.in_flight_syncs.get() > 0,
            "power cut during an in-flight fdatasync"
        );
        dst_sometimes!(
            cycle > 0 && !model.appended.borrow().is_empty(),
            "writes continued after a recovery"
        );

        let crash = dev.crash();
        dst_sometimes!(
            crash.unsynced_bytes > crash.survived_bytes,
            "un-fsynced tail rolled back by power loss"
        );
        dst_sometimes!(
            crash.survived_bytes > 0,
            "part of the un-fsynced tail reached the media"
        );
        let rec = dev.recover();
        dst_sometimes!(
            rec.torn_tail_truncated,
            "torn trailing frame detected and truncated"
        );

        let appended = model.appended.borrow();
        for (i, (seq, payload)) in rec.frames.iter().enumerate() {
            dst_always!(
                *seq == i as u64 + 1,
                "recovered log is contiguous from seq 1",
                "frame {i} has seq {seq}"
            );
            dst_always!(
                appended.get(seq) == Some(payload),
                "no torn, corrupted or resurrected frame is accepted",
                "seq {seq}: recovered {} bytes that were never appended with this seq",
                payload.len()
            );
        }
        let recovered = rec.frames.len() as u64;
        for seq in model.acked.borrow().iter() {
            dst_always!(
                *seq <= recovered,
                "every acknowledged write survives power loss",
                "acked seq {seq} lost (recovered {recovered})"
            );
        }
        let max_acked = model.acked.borrow().last().copied().unwrap_or(0);
        dst_sometimes!(
            recovered > max_acked,
            "unacknowledged write survived the crash"
        );
        dst_sometimes!(
            (recovered as usize) < appended.len(),
            "unacknowledged writes lost in the crash"
        );
        drop(appended);

        dst_always!(
            dev.synced_seq() == recovered,
            "recovered frames are durable after truncation"
        );
        let again = dev.recover();
        dst_always!(
            again.frames == rec.frames && !again.torn_tail_truncated,
            "recovery is idempotent"
        );

        // Frames past the recovery point are gone for good; their seqs will be reused.
        model.appended.borrow_mut().retain(|s, _| *s <= recovered);
    }
    Ok(())
}

#[test]
fn dst_wal_crash() {
    Sweep::new("dst_wal_crash")
        .expect_sometimes(&[
            "group commit acknowledged writes",
            "power cut while writers were active",
            "power cut during an in-flight fdatasync",
            "writes continued after a recovery",
            "un-fsynced tail rolled back by power loss",
            "part of the un-fsynced tail reached the media",
            "torn trailing frame detected and truncated",
            "unacknowledged write survived the crash",
            "unacknowledged writes lost in the crash",
        ])
        .expect_always(&[
            "every acknowledged write survives power loss",
            "no torn, corrupted or resurrected frame is accepted",
        ])
        .run(scenario);
}

#[test]
fn dst_wal_block_aligned_and_streaming_recovery() {
    let scenario_aligned = |ctx: &mut DstCtx| -> Result<(), String> {
        let faults = FaultPlan::none()
            .rate(Fault::FsyncStall { ticks: 8 }, 1, 4)
            .rate(Fault::TornWrite, 1, 2);
        let dev = SimWalDevice::new(
            WalConfig {
                segment_size: 2048,
                segments: 16,
                block_align: 256,
            },
            ctx.fork_rng(1),
            ctx.trace.clone(),
            faults,
        );
        let model = Model {
            appended: RefCell::new(BTreeMap::new()),
            acked: RefCell::new(BTreeSet::new()),
            in_flight_syncs: Cell::new(0),
        };
        for cycle in 0..3 {
            model.in_flight_syncs.set(0);
            let mut sched = ctx.scheduler();
            for wid in 0u64..2 {
                sched.spawn(
                    format!("a{cycle}w{wid}"),
                    writer(dev.clone(), ctx.fork_rng(200 + wid), 4, &model),
                );
            }
            sched.run_for(ctx.rng.gen_range(2..24));
            let prev_epoch = dev.epoch();
            dev.crash();
            let mut streamed = Vec::new();
            let rec = dev.recover_streaming(|seq, payload| streamed.push((seq, payload.to_vec())));
            dst_always!(
                rec.next_epoch > prev_epoch,
                "recovery monotonically advances WAL epoch"
            );
            let appended = model.appended.borrow();
            for (i, (seq, payload)) in streamed.iter().enumerate() {
                dst_always!(
                    *seq == i as u64 + 1,
                    "block-aligned recovered log is contiguous"
                );
                dst_always!(
                    appended.get(seq) == Some(payload),
                    "block-aligned recovered payload matches"
                );
            }
            let recovered = streamed.len() as u64;
            for seq in model.acked.borrow().iter() {
                dst_always!(
                    *seq <= recovered,
                    "every acknowledged write survives aligned power loss"
                );
            }
            drop(appended);
            model.appended.borrow_mut().retain(|s, _| *s <= recovered);
        }
        Ok(())
    };
    Sweep::new("dst_wal_block_aligned")
        .expect_always(&[
            "recovery monotonically advances WAL epoch",
            "block-aligned recovered log is contiguous",
            "block-aligned recovered payload matches",
            "every acknowledged write survives aligned power loss",
        ])
        .run(scenario_aligned);
}
