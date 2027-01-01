//! Logical per-peer bounds, independent of the socket and negotiated compression.
//!
//! Charge the sealed message plus its u32 prefix, 192 bytes for the queue slot
//! and allocation overhead, and 80 per compacted HaEntry (including Bytes
//! overhead). Even the densest valid append fits: each entry carries at least
//! term + index + length (20 bytes), so metadata adds at most 4x the 8 MiB
//! wire limit. One such frame may exceed the normal 1 MiB / 64 frame batch.
//!
//! A stalled write can coexist with a refilled queue. Per sender allow one
//! queue budget plus one batch (at most another queue budget), plus up to
//! 8 MiB + 4 each for encoded bodies and framing. Compression has its own
//! output ceiling. Enqueue may transiently own one more detached message.
//! These are logical bounds, excluding allocator rounding, deque spare slots,
//! TLS/socket buffers, zstd context and the caller's original storage.

use super::{MAX_MESSAGE_BYTES, Message, MsgBody};
use bytes::Bytes;
use std::collections::VecDeque;

const SLOT_BYTES: usize = 192;
const ENTRY_BYTES: usize = 80;
const QUEUE_BYTES: usize = 5 * MAX_MESSAGE_BYTES + 4 + SLOT_BYTES;
const _: () = assert!(ENTRY_BYTES <= 4 * 20);
const BATCH_BYTES: usize = 1 << 20;
const BATCH_FRAMES: usize = 64;

#[derive(Debug)]
pub(super) struct Pending {
    msg: Message,
    charge: usize,
}

const _: () = assert!(size_of::<Pending>() <= SLOT_BYTES);

impl Pending {
    pub(super) fn new(mut msg: Message) -> Option<Self> {
        let len = msg.encoded_len();
        if len > MAX_MESSAGE_BYTES {
            return None;
        }
        let mut charge = len + 4 + SLOT_BYTES;
        // Bytes may be a tiny view into a whole snapshot (up to 1 GiB),
        // a log segment or a forwarded request. Never pin the owner.
        match &mut msg.body {
            MsgBody::Append { entries, .. } => {
                charge = charge.checked_add(entries.len().checked_mul(ENTRY_BYTES)?)?;
                if charge > QUEUE_BYTES {
                    return None;
                }
                entries.shrink_to_fit();
                for entry in entries {
                    entry.raw = Bytes::copy_from_slice(&entry.raw);
                }
            }
            MsgBody::Snapshot(chunk) => chunk.data = Bytes::copy_from_slice(&chunk.data),
            MsgBody::Forward { data, .. } | MsgBody::ForwardResp { data, .. } => {
                *data = Bytes::copy_from_slice(data);
            }
            MsgBody::AppendResp { .. }
            | MsgBody::Vote { .. }
            | MsgBody::VoteResp { .. }
            | MsgBody::Heartbeat { .. }
            | MsgBody::HeartbeatResp { .. }
            | MsgBody::SnapshotResp { .. }
            | MsgBody::ReadIndex { .. }
            | MsgBody::ReadIndexResp { .. }
            | MsgBody::TimeoutNow => {}
        }
        Some(Self { msg, charge })
    }
}

/// Logical charges for one peer since registration, including framing and
/// metadata allowances. Batch charges remain live through writes and retries.
/// These counters do not measure RSS or compressed traffic.
#[derive(Clone, Copy, Debug, Default)]
pub struct OutboundStats {
    /// Waiting bytes.
    pub queue_bytes: usize,
    /// Maximum waiting bytes.
    pub peak_queue_bytes: usize,
    /// Waiting frames.
    pub queue_frames: usize,
    /// Maximum waiting frames.
    pub peak_queue_frames: usize,
    /// Bytes held by the sender.
    pub batch_bytes: usize,
    /// Maximum bytes held by the sender.
    pub peak_batch_bytes: usize,
    /// Frames held by the sender.
    pub batch_frames: usize,
    /// Maximum frames held by the sender.
    pub peak_batch_frames: usize,
    /// Oldest frames evicted for byte pressure (including simultaneous count pressure).
    pub byte_drops: u64,
    /// Oldest frames evicted solely for count pressure.
    pub count_drops: u64,
}

#[derive(Debug, Default)]
pub(super) struct Outbound {
    queue: VecDeque<Pending>,
    pub(super) stats: OutboundStats,
}

impl Outbound {
    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    fn pop(&mut self) -> Option<Pending> {
        let frame = self.queue.pop_front()?;
        self.stats.queue_bytes -= frame.charge;
        self.stats.queue_frames -= 1;
        Some(frame)
    }

    pub(super) fn clear(&mut self) {
        self.queue = VecDeque::new();
        self.stats.queue_bytes = 0;
        self.stats.queue_frames = 0;
    }

    pub(super) fn push(&mut self, frame: Pending, capacity: usize) -> u64 {
        let mut dropped = 0;
        while self.queue.len() >= capacity.max(1)
            || self.stats.queue_bytes > QUEUE_BYTES - frame.charge
        {
            if self.stats.queue_bytes > QUEUE_BYTES - frame.charge {
                self.stats.byte_drops += 1;
            } else {
                self.stats.count_drops += 1;
            }
            self.pop();
            dropped += 1;
        }
        let s = &mut self.stats;
        s.queue_bytes += frame.charge;
        s.queue_frames += 1;
        s.peak_queue_bytes = s.peak_queue_bytes.max(s.queue_bytes);
        s.peak_queue_frames = s.peak_queue_frames.max(s.queue_frames);
        self.queue.push_back(frame);
        dropped
    }

    pub(super) fn take_batch(&mut self, raw: &mut Vec<Message>) {
        debug_assert!(raw.is_empty());
        debug_assert_eq!(self.stats.batch_frames, 0);
        while let Some(next) = self.queue.front() {
            if raw.len() >= BATCH_FRAMES
                || (!raw.is_empty()
                    && next.charge > BATCH_BYTES.saturating_sub(self.stats.batch_bytes))
            {
                break;
            }
            if let Some(frame) = self.pop() {
                self.stats.batch_bytes += frame.charge;
                raw.push(frame.msg);
            }
        }
        let s = &mut self.stats;
        s.batch_frames = raw.len();
        s.peak_batch_bytes = s.peak_batch_bytes.max(s.batch_bytes);
        s.peak_batch_frames = s.peak_batch_frames.max(s.batch_frames);
    }

    pub(super) fn finish_batch(&mut self) {
        self.stats.batch_bytes = 0;
        self.stats.batch_frames = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Counters, encode_messages, frame_batch, shrink_sender_scratch};
    use super::*;
    use crate::codec::EntryKind;
    use crate::ha::{log::HaEntry, msg::SnapshotChunk};
    use rk_dst::{DstRng, FaultPlan, SimNetwork, Trace};

    fn message(term: u64, body: MsgBody) -> Message {
        Message {
            cluster_id: 1,
            from: 1,
            to: 2,
            term,
            lineage_id: 9,
            body,
        }
    }

    fn snapshot(data: Bytes) -> MsgBody {
        MsgBody::Snapshot(SnapshotChunk {
            index: 1,
            term: 1,
            total_len: data.len() as u64,
            total_crc: 0,
            offset: 0,
            data,
        })
    }

    fn append(raw: Bytes) -> MsgBody {
        MsgBody::Append {
            prev_index: 0,
            prev_term: 0,
            commit: 1,
            entries: vec![HaEntry::from_raw(raw).expect("valid entry")],
        }
    }

    fn check(q: &Outbound, cap: usize) {
        let s = q.stats;
        assert_eq!(s.queue_frames, q.queue.len());
        assert_eq!(
            s.queue_bytes,
            q.queue.iter().map(|p| p.charge).sum::<usize>()
        );
        assert!(s.queue_frames <= s.peak_queue_frames && s.peak_queue_frames <= cap);
        assert!(s.queue_bytes <= s.peak_queue_bytes && s.peak_queue_bytes <= QUEUE_BYTES);
        assert!(s.batch_frames <= s.peak_batch_frames && s.peak_batch_frames <= BATCH_FRAMES);
        assert!(s.batch_bytes <= s.peak_batch_bytes && s.peak_batch_bytes <= QUEUE_BYTES);
        assert!(s.batch_bytes <= BATCH_BYTES || s.batch_frames == 1);
    }

    fn pending(term: u64, body: MsgBody) -> Pending {
        Pending::new(message(term, body)).expect("legal message")
    }

    #[test]
    fn stalled_follower_seed_5eed_f011() {
        const CAP: usize = 4096;
        let mut rng = DstRng::new(0x5eed_f011);
        let trace = Trace::new();
        let net = SimNetwork::new(4, 1, 1, rng.clone(), trace.clone(), FaultPlan::none());
        net.partition(1, 2);
        let mut slow = Outbound::default();
        let mut healthy = Outbound::default();
        let mut blocked = vec![];
        slow.push(pending(1, snapshot(Bytes::from(vec![1; 300_000]))), CAP);
        slow.take_batch(&mut blocked);
        let held = slow.stats.batch_bytes;
        assert!(held >= 300_000);
        let noop = HaEntry::store(1, 1, EntryKind::Noop).expect("noop");
        let mut expected = VecDeque::new();
        let mut old_frames = VecDeque::new();
        let mut progress = 0;
        let mut raw = vec![];
        for i in 2..=321 {
            let body = match rng.gen_index(4) {
                0 => append(noop.raw.clone()),
                1 => MsgBody::Heartbeat { commit: i, ctx: i },
                _ => snapshot(Bytes::from(vec![7; 256_000 + rng.gen_index(256_000)])),
            };
            let p = pending(i, body);
            old_frames.push_back(p.msg.encoded_len() + 4);
            let drops = slow.push(p, CAP);
            for _ in 0..drops {
                expected.pop_front().expect("evicted oldest");
            }
            expected.push_back(i);
            check(&slow, CAP);
            assert_eq!(slow.stats.batch_bytes, held);
            let mut ping = pending(i, MsgBody::Heartbeat { commit: i, ctx: i });
            ping.msg.to = 3;
            assert_eq!(healthy.push(ping, CAP), 0);
            healthy.take_batch(&mut raw);
            net.send(1, 3, raw.pop().expect("healthy batch"));
            net.tick();
            assert_eq!(net.recv(3).expect("healthy delivery").1.term, i);
            healthy.finish_batch();
            check(&healthy, CAP);
            progress += 1;
        }
        // Negative control: the old 4096-slot queue retains all 320 messages
        // and transfers every one to a single write after the stall.
        assert_eq!(progress, 320);
        assert!(old_frames.len() < CAP);
        assert!(old_frames.iter().sum::<usize>() > QUEUE_BYTES);
        let old_batch = old_frames.drain(..);
        assert!(old_batch.len() > BATCH_FRAMES);
        assert!(old_batch.sum::<usize>() > BATCH_BYTES);
        assert!(slow.stats.byte_drops > 0 && slow.stats.count_drops == 0);
        assert_eq!(slow.stats.byte_drops + expected.len() as u64, progress);

        // Lose the held write, then reconnect the simulated link. No more
        // notifications: the surviving suffix must drain on its own.
        net.send(1, 2, blocked.pop().expect("held write"));
        net.tick();
        assert!(net.recv(2).is_none());
        assert_eq!(trace.counts().get("partition_drops"), Some(&1));
        slow.finish_batch();
        net.heal(1, 2);
        drain_healed(slow, &net, expected);
    }

    fn drain_healed(mut slow: Outbound, net: &SimNetwork<Message>, mut expected: VecDeque<u64>) {
        let mut raw = vec![];
        let mut byte_splits = 0;
        let mut encoded = vec![];
        let mut out = vec![];
        let counters = Counters::default();
        while !slow.is_empty() {
            slow.take_batch(&mut raw);
            assert!(!raw.is_empty());
            check(&slow, 4096);
            if let Some(next) = slow.queue.front() {
                assert!(slow.stats.batch_bytes + next.charge > BATCH_BYTES);
                byte_splits += 1;
            }
            let n = raw.len();
            encode_messages(&counters, &mut raw, &mut encoded);
            assert_eq!(frame_batch(&encoded, true, true, &mut out), (n as u64, 0));
            assert!(out.len() <= slow.stats.batch_bytes);
            for frame in encoded.drain(..) {
                let msg = Message::decode(&frame.body).expect("receiver");
                net.send(1, 2, msg);
            }
            net.tick();
            for _ in 0..n {
                assert_eq!(
                    Some(net.recv(2).expect("healed").1.term),
                    expected.pop_front()
                );
            }
            slow.finish_batch();
        }
        assert!(byte_splits > 0 && expected.is_empty());
        assert_eq!(slow.stats.queue_bytes + slow.stats.batch_bytes, 0);
        assert_eq!(slow.stats.queue_frames + slow.stats.batch_frames, 0);
    }

    #[test]
    fn detached_payloads_and_clear_during_write() {
        let noop = HaEntry::store(1, 1, EntryKind::Noop).expect("noop");
        let mut storage = Vec::with_capacity(1 << 20);
        storage.extend_from_slice(&noop.raw);
        let owner = Bytes::from(storage);
        let mut q = Outbound::default();
        for body in [
            snapshot(owner.clone()),
            append(owner.clone()),
            MsgBody::Forward {
                ctx: 1,
                boot: 2,
                data: owner.clone(),
            },
            MsgBody::ForwardResp {
                ctx: 1,
                boot: 2,
                index: 3,
                data: owner.clone(),
            },
        ] {
            let p = pending(1, body);
            let data = match &p.msg.body {
                MsgBody::Snapshot(c) => Some(&c.data),
                MsgBody::Append { entries, .. } => entries.first().map(|e| &e.raw),
                MsgBody::Forward { data, .. } | MsgBody::ForwardResp { data, .. } => Some(data),
                _ => None,
            }
            .expect("detached payload");
            assert_eq!(data, &owner);
            assert_ne!(data.as_ptr(), owner.as_ptr());
            q.push(p, 4);
        }
        let mut raw = vec![];
        q.take_batch(&mut raw);
        q.push(pending(2, MsgBody::TimeoutNow), 4);
        q.clear();
        assert_eq!(q.stats.queue_bytes, 0);
        assert_eq!(q.stats.batch_frames, 4);
        raw.clear();
        q.finish_batch();
        assert_eq!(q.stats.batch_bytes, 0);
    }

    #[test]
    fn count_pressure_and_ready_prefix() {
        let mut q = Outbound::default();
        let cap = BATCH_FRAMES + 1;
        for i in 0..100 {
            q.push(pending(i, MsgBody::TimeoutNow), cap);
            check(&q, cap);
        }
        assert_eq!(q.stats.count_drops, 100 - cap as u64);
        let mut raw = vec![];
        q.take_batch(&mut raw);
        assert_eq!(raw.len(), BATCH_FRAMES);
        assert_eq!(raw.first().expect("oldest").term, q.stats.count_drops);
        raw.clear();
        q.finish_batch();
        q.take_batch(&mut raw);
        assert_eq!(raw.pop().expect("remaining").term, 99);
        q.finish_batch();
        assert_eq!(q.stats.batch_bytes + q.stats.queue_bytes, 0);
    }

    #[test]
    fn maximum_frame_progress_and_scratch_release() {
        let mut q = Outbound::default();
        let len = MAX_MESSAGE_BYTES - message(2, snapshot(Bytes::new())).encoded_len();
        assert!(Pending::new(message(2, snapshot(Bytes::from(vec![0; len + 1])))).is_none());
        q.push(pending(1, MsgBody::TimeoutNow), 3);
        q.push(pending(2, snapshot(Bytes::from(vec![0; len]))), 3);
        q.push(pending(3, MsgBody::TimeoutNow), 3);
        let (mut raw, mut encoded, mut out, mut wire) = (vec![], vec![], vec![], vec![]);
        for i in 1..=3 {
            q.take_batch(&mut raw);
            check(&q, 3);
            assert_eq!(raw.len(), 1);
            assert_eq!(raw.first().expect("progress").term, i);
            encode_messages(&Counters::default(), &mut raw, &mut encoded);
            frame_batch(&encoded, true, true, &mut out);
            if i == 2 {
                assert_eq!(out.len(), MAX_MESSAGE_BYTES + 4);
                super::super::zstd_append_raw_frame(&out, &mut wire).expect("max frame");
                assert!(wire.len() > out.len());
            }
            shrink_sender_scratch(&mut raw, &mut encoded, &mut out, &mut wire);
            assert!(wire.capacity() <= 65536 && out.capacity() <= 65536);
            q.finish_batch();
        }
        assert!(q.is_empty());
    }
}
