//! Deterministic single-threaded `rk-dst` simulation hook verification for `raft-rs` (`0.7.0`).
//!
//! Proves zero wall-clock `sleep` / `Instant::now()` usage:
//! - `SimClock` drives every `RawNode::tick()`.
//! - `DstRng` drives per-node election-timeout jitter while neutralizing `raft-rs`'s internal
//!   `rand::thread_rng()` via `max_election_tick = min_election_tick + 1`.
//! - `SimNetwork<RaftMessage>` injects delays, reordering, drops, and directional partitions.
//! - `SimWalDevice` models buffered writes, asynchronous `fdatasync` delays / 200-tick stalls,
//!   and full power-loss crash + CRC32C recovery.

#![cfg(feature = "raft-rs-engine")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    clippy::map_err_ignore,
    clippy::cast_possible_truncation
)]

use std::collections::{BTreeMap, VecDeque};

use prost::Message as ProstMessage;
use raft::eraftpb::{Entry, HardState, Message as RaftMessage};
use raft::{Config as RaftConfig, RawNode, StateRole, Storage};
use rk_dst::{
    DstRng, Fault, FaultPlan, SimClock, SimNetwork, SimWalDevice, Sweep, TICK_NS, Trace, WalConfig,
    dst_always, dst_sometimes,
};
use rk_raft_spike::raft_rs_node::{SpikeRaftStorage, discard_logger};
use rk_store_api::Clock;

const NODE_IDS: [u64; 3] = [1, 2, 3];
const WAL_TAG_HARDSTATE: u8 = 1;
const WAL_TAG_ENTRY: u8 = 2;

struct PendingSimPersist {
    rd_number: u64,
    ready_at_tick: u64,
    persisted_msgs: Vec<RaftMessage>,
}

struct SimRaftNode {
    id: u64,
    election_tick: usize,
    raw: RawNode<SpikeRaftStorage>,
    storage: SpikeRaftStorage,
    wal: SimWalDevice,
    pending_persists: VecDeque<PendingSimPersist>,
    applied: u64,
    applied_values: BTreeMap<u64, Vec<u8>>,
    /// Extra deterministic stall ticks added to WAL `fdatasync`.
    extra_stall_ticks: u64,
    crashed: bool,
    election_jitter_ticks: u64,
    ticks_since_reset: u64,
}

impl SimRaftNode {
    fn new(id: u64, election_tick: usize, rng: &mut DstRng, trace: Trace) -> Self {
        let storage = SpikeRaftStorage::new_with_voters(&NODE_IDS);
        let wal = SimWalDevice::new(
            WalConfig {
                segment_size: 256 * 1024,
                ..WalConfig::default()
            },
            rng.fork(0xA000 + id),
            trace,
            FaultPlan::none(),
        );
        let raw = build_deterministic_raw_node(id, election_tick, storage.clone());
        let jitter = rng.gen_range(0..6);
        Self {
            id,
            election_tick,
            raw,
            storage,
            wal,
            pending_persists: VecDeque::new(),
            applied: 0,
            applied_values: BTreeMap::new(),
            extra_stall_ticks: 0,
            crashed: false,
            election_jitter_ticks: jitter,
            ticks_since_reset: 0,
        }
    }

    /// Simulates an abrupt power cut: drops RAM state and volatile WAL tail, then recovers
    /// purely from CRC32C-verified frames stored in [`SimWalDevice`], preserving the node's
    /// configured `election_tick`.
    fn crash_and_recover(&mut self) -> usize {
        self.pending_persists.clear();
        let _crash_report = self.wal.crash();
        let storage = SpikeRaftStorage::new_with_voters(&NODE_IDS);
        let mut recovered_entries = 0_usize;

        let _recovery = self.wal.recover_streaming(|_seq, frame| {
            let Some((&tag, body)) = frame.split_first() else {
                return;
            };
            match tag {
                WAL_TAG_HARDSTATE => {
                    if let Ok(hs) = HardState::decode(body) {
                        storage.set_hard_state(hs);
                    }
                }
                WAL_TAG_ENTRY => {
                    if let Ok(ent) = Entry::decode(body) {
                        storage.append_entries(&[ent]);
                        recovered_entries += 1;
                    }
                }
                _ => {}
            }
        });

        self.storage = storage.clone();
        self.raw = build_deterministic_raw_node(self.id, self.election_tick, storage);
        self.applied = 0;
        self.applied_values.clear();
        self.crashed = false;
        self.ticks_since_reset = 0;
        recovered_entries
    }
}

fn build_deterministic_raw_node(
    id: u64,
    election_tick: usize,
    storage: SpikeRaftStorage,
) -> RawNode<SpikeRaftStorage> {
    // Setting `max_election_tick = min_election_tick + 1` neutralizes `raft-rs`'s internal
    // `rand::thread_rng().gen_range(min..max)` so elections are 100% deterministic under `rk-dst`.
    let cfg = RaftConfig {
        id,
        heartbeat_tick: 2,
        election_tick,
        min_election_tick: election_tick,
        max_election_tick: election_tick + 1,
        check_quorum: true,
        pre_vote: true,
        max_size_per_msg: 64 * 1024,
        max_inflight_msgs: 64,
        ..RaftConfig::default()
    };
    cfg.validate().expect("valid deterministic raft-rs config");
    RawNode::new(&cfg, storage, &discard_logger()).expect("RawNode::new")
}

/// Deterministic 64-bit transcript hash (FNV-1a 64-bit, independent of `RandomState`).
fn hash_transcript(events: &[(u64, &'static str, u64, u64, u64)]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for &(tick, tag, node_id, term, idx) in events {
        mix(&mut h, &tick.to_le_bytes());
        mix(&mut h, tag.as_bytes());
        mix(&mut h, &[0xff]);
        mix(&mut h, &node_id.to_le_bytes());
        mix(&mut h, &term.to_le_bytes());
        mix(&mut h, &idx.to_le_bytes());
    }
    h
}

struct SimCluster {
    clock: SimClock,
    net: SimNetwork<RaftMessage>,
    nodes: BTreeMap<u64, SimRaftNode>,
    rng: DstRng,
    tick_now: u64,
    /// Persistent election-safety map across the ENTIRE simulation (never cleared).
    leaders_by_term: BTreeMap<u64, u64>,
    /// Deterministic transcript of `(tick, event_tag, node_id, term, index)` for replay checks.
    transcript: Vec<(u64, &'static str, u64, u64, u64)>,
}

impl SimCluster {
    fn new(mut rng: DstRng, trace: &Trace, net_faults: FaultPlan) -> Self {
        let clock = SimClock::new(0, 1_700_000_000_000_000_000);
        let net = SimNetwork::new(3, 1, 3, rng.fork(0x1111), trace.clone(), net_faults);
        let mut nodes = BTreeMap::new();
        for (i, &id) in NODE_IDS.iter().enumerate() {
            // Distinct base election ticks seeded from `DstRng` provide deterministic tie-breaking.
            let base_election = 10 + i * 3 + (rng.gen_range(0..3) as usize);
            let node = SimRaftNode::new(id, base_election, &mut rng, trace.clone());
            nodes.insert(id, node);
        }
        Self {
            clock,
            net,
            nodes,
            rng,
            tick_now: 0,
            leaders_by_term: BTreeMap::new(),
            transcript: Vec::new(),
        }
    }

    fn leader_id(&self) -> Option<u64> {
        self.nodes
            .values()
            .find(|n| !n.crashed && n.raw.raft.state == StateRole::Leader)
            .map(|n| n.id)
    }

    fn max_term(&self) -> u64 {
        self.nodes
            .values()
            .map(|n| n.raw.raft.term)
            .max()
            .unwrap_or(0)
    }

    fn check_safety_invariants(&mut self) {
        // 1. Persistent Election Safety: at most one leader per term across the entire run.
        for node in self.nodes.values() {
            if !node.crashed && node.raw.raft.state == StateRole::Leader {
                let term = node.raw.raft.term;
                if let Some(&other) = self.leaders_by_term.get(&term) {
                    dst_always!(
                        other == node.id,
                        "raft-rs single leader per term (persistent)",
                        "two leaders in term {term}: {other} and {}",
                        node.id
                    );
                } else {
                    self.leaders_by_term.insert(term, node.id);
                    self.transcript.push((
                        self.tick_now,
                        "elect",
                        node.id,
                        term,
                        node.raw.raft.raft_log.committed,
                    ));
                }
            }
        }

        // 2. State-Machine & Committed Log-Matching Agreement across all live nodes.
        let live: Vec<&SimRaftNode> = self.nodes.values().filter(|n| !n.crashed).collect();
        for node in &live {
            let durable_committed = node
                .raw
                .raft
                .raft_log
                .committed
                .min(node.raw.raft.raft_log.persisted);
            for idx in 1..=durable_committed {
                let term_res = node.storage.term(idx);
                dst_always!(
                    term_res.is_ok(),
                    "raft-rs live node term lookup succeeds for committed log index",
                    "node {} failed term lookup at durable committed idx={idx}: {term_res:?}",
                    node.id
                );
            }
        }
        for i in 0..live.len() {
            for j in (i + 1)..live.len() {
                let a = live[i];
                let b = live[j];
                for (&idx, val_a) in &a.applied_values {
                    if let Some(val_b) = b.applied_values.get(&idx) {
                        dst_always!(
                            val_a == val_b,
                            "raft-rs state machine agreement across live nodes",
                            "divergence at idx={idx} between nodes {} and {}",
                            a.id,
                            b.id
                        );
                    }
                }
                let common_durable_committed = a
                    .raw
                    .raft
                    .raft_log
                    .committed
                    .min(a.raw.raft.raft_log.persisted)
                    .min(b.raw.raft.raft_log.committed)
                    .min(b.raw.raft.raft_log.persisted);
                for idx in 1..=common_durable_committed {
                    let ta = a.storage.term(idx);
                    let tb = b.storage.term(idx);
                    dst_always!(
                        ta.is_ok() && tb.is_ok(),
                        "raft-rs committed log-matching term lookups succeed",
                        "term lookup failed at committed idx={idx}: node {}={ta:?} vs node {}={tb:?}",
                        a.id,
                        b.id
                    );
                    if let (Ok(ta), Ok(tb)) = (ta, tb) {
                        dst_always!(
                            ta == tb,
                            "raft-rs committed log-matching agreement",
                            "term mismatch at committed idx={idx}: node {} term={ta} vs node {} term={tb}",
                            a.id,
                            b.id
                        );
                    }
                }
            }
        }
    }

    fn step_one_tick(&mut self) {
        self.tick_now += 1;
        self.clock.advance_ticks(1);
        self.net.tick();

        // Advance every live node in deterministic seeded order.
        let mut order = NODE_IDS;
        self.rng.shuffle(&mut order);

        for id in order {
            let Some(node) = self.nodes.get_mut(&id) else {
                continue;
            };
            if node.crashed {
                continue;
            }

            // 1. Complete any WAL fsyncs due at `self.tick_now` (strict FIFO).
            while let Some(front) = node.pending_persists.front() {
                if front.ready_at_tick > self.tick_now {
                    break;
                }
                if let Some(done) = node.pending_persists.pop_front() {
                    // Synchronously finish the SimWalDevice fdatasync marker (no OS I/O).
                    let _ = rk_dst::block_on(node.wal.fdatasync());
                    for msg in done.persisted_msgs {
                        self.net.send((id - 1) as usize, (msg.to - 1) as usize, msg);
                    }
                    node.raw.on_persist_ready(done.rd_number);
                    self.transcript.push((
                        self.tick_now,
                        "persist",
                        id,
                        node.raw.raft.term,
                        node.raw.raft.raft_log.persisted,
                    ));
                }
            }

            // 2. Deliver all arrived network messages for this node.
            while let Some((_from, msg)) = self.net.recv((id - 1) as usize) {
                let _ = node.raw.step(msg);
            }

            // 3. Drive deterministic clock tick (with seeded startup jitter).
            node.ticks_since_reset += 1;
            if node.ticks_since_reset > node.election_jitter_ticks {
                node.raw.tick();
            }

            // 4. Drain Ready using true parallel leader WAL write + network send.
            drain_sim_ready(
                node,
                &self.net,
                self.tick_now,
                &mut self.rng,
                &mut self.transcript,
            );
        }

        self.check_safety_invariants();
    }

    fn propose_and_wait(&mut self, leader: u64, payload: Vec<u8>, max_ticks: u64) -> Option<u64> {
        let expected_payload = payload.clone();
        let idx = {
            let node = self.nodes.get_mut(&leader)?;
            if node.raw.raft.state != StateRole::Leader {
                return None;
            }
            node.raw.propose(Vec::new(), payload).ok()?;
            let idx = node.raw.raft.raft_log.last_index();
            drain_sim_ready(
                node,
                &self.net,
                self.tick_now,
                &mut self.rng,
                &mut self.transcript,
            );
            idx
        };

        for _ in 0..max_ticks {
            self.step_one_tick();
            if let Some(n) = self.nodes.get(&leader) {
                if n.applied >= idx {
                    // Durability bound: acknowledged index MUST be persisted on leader AND a quorum
                    // with the EXACT matching entry (same term and data payload).
                    let leader_persisted = n.raw.raft.raft_log.persisted;
                    dst_always!(
                        leader_persisted >= idx,
                        "raft-rs acked index is persisted on leader",
                        "acked idx={idx} > persisted={leader_persisted}"
                    );
                    let leader_entry = n
                        .storage
                        .entries(idx, idx + 1, None, raft::GetEntriesContext::empty(false))
                        .ok()
                        .and_then(|mut v| v.pop());
                    dst_always!(
                        leader_entry
                            .as_ref()
                            .is_some_and(|e| e.data == expected_payload),
                        "raft-rs leader persisted exact acked entry",
                        "leader {leader} missing or mismatched entry at idx={idx}: {leader_entry:?}"
                    );
                    let expected_term = leader_entry.as_ref().map_or(0, |e| e.term);
                    let quorum_persisted = self
                        .nodes
                        .values()
                        .filter(|node| {
                            !node.crashed
                                && node.raw.raft.raft_log.persisted >= idx
                                && node
                                    .storage
                                    .entries(
                                        idx,
                                        idx + 1,
                                        None,
                                        raft::GetEntriesContext::empty(false),
                                    )
                                    .ok()
                                    .and_then(|mut v| v.pop())
                                    .is_some_and(|e| {
                                        e.term == expected_term && e.data == expected_payload
                                    })
                        })
                        .count();
                    dst_always!(
                        quorum_persisted >= 2,
                        "raft-rs acked index persisted with matching term and data on quorum",
                        "only {quorum_persisted} nodes persisted matching (term={expected_term}) entry at idx={idx}"
                    );
                    return Some(idx);
                }
            }
        }
        None
    }
}

fn drain_sim_ready(
    node: &mut SimRaftNode,
    net: &SimNetwork<RaftMessage>,
    tick_now: u64,
    rng: &mut DstRng,
    transcript: &mut Vec<(u64, &'static str, u64, u64, u64)>,
) {
    while node.raw.has_ready() {
        let mut rd = node.raw.ready();
        let rd_number = rd.number();

        // Parallel network replication BEFORE disk sync.
        for msg in rd.take_messages() {
            net.send((node.id - 1) as usize, (msg.to - 1) as usize, msg);
        }

        let prev_applied = node.applied;
        for ent in rd.take_committed_entries() {
            node.applied = node.applied.max(ent.index);
            if !ent.data.is_empty() {
                node.applied_values.insert(ent.index, ent.data.clone());
                transcript.push((tick_now, "apply", node.id, node.raw.raft.term, ent.index));
            }
        }
        if node.applied > prev_applied {
            node.raw.advance_apply_to(node.applied);
        }

        let mut needs_sync = false;
        if !rd.entries().is_empty() {
            for ent in rd.entries() {
                let mut frame = Vec::with_capacity(1 + ent.encoded_len());
                frame.push(WAL_TAG_ENTRY);
                let _ = ent.encode(&mut frame);
                let _ = node.wal.append(&frame);
            }
            node.storage.append_entries(rd.entries());
            needs_sync = true;
        }
        if let Some(hs) = rd.hs() {
            let mut frame = Vec::with_capacity(1 + hs.encoded_len());
            frame.push(WAL_TAG_HARDSTATE);
            let _ = hs.encode(&mut frame);
            let _ = node.wal.append(&frame);
            node.storage.set_hard_state(hs.clone());
            if rd.must_sync() {
                needs_sync = true;
            }
        }

        let persisted_msgs = rd.take_persisted_messages();
        node.raw.advance_append_async(rd);

        if needs_sync {
            let base_delay = rng.gen_range(1..3);
            let delay = base_delay + node.extra_stall_ticks;
            let ready_at_tick = if let Some(back) = node.pending_persists.back() {
                back.ready_at_tick + base_delay
            } else {
                tick_now + delay
            };
            node.pending_persists.push_back(PendingSimPersist {
                rd_number,
                ready_at_tick,
                persisted_msgs,
            });
        } else if node.pending_persists.is_empty() {
            for msg in persisted_msgs {
                net.send((node.id - 1) as usize, (msg.to - 1) as usize, msg);
            }
            node.raw.on_persist_ready(rd_number);
        } else {
            let last_eta = node
                .pending_persists
                .back()
                .map_or(tick_now, |p| p.ready_at_tick);
            node.pending_persists.push_back(PendingSimPersist {
                rd_number,
                ready_at_tick: last_eta,
                persisted_msgs,
            });
        }
    }
}

#[test]
fn dst_raft_rs_election_partition_stall_and_crash_recovery() {
    Sweep::new("dst_raft_rs_election_partition_stall_and_crash_recovery")
        .expect_sometimes(&[
            "leader elected under SimClock",
            "write committed during 200-tick follower disk stall",
            "new leader elected after old leader isolated",
            "crashed node recovered WAL and converged",
        ])
        .run(|ctx| {
            let net_faults =
                FaultPlan::none()
                    .rate(Fault::PacketDrop, 1, 40)
                    .rate(Fault::PacketReorder, 1, 25);
            let mut cluster = SimCluster::new(ctx.fork_rng(1), &ctx.trace, net_faults);

            // 1. Elect initial leader purely on SimClock ticks.
            let mut initial_leader = None;
            for _ in 0..120 {
                cluster.step_one_tick();
                if let Some(l) = cluster.leader_id() {
                    initial_leader = Some(l);
                    break;
                }
            }
            dst_sometimes!(
                initial_leader.is_some() && cluster.max_term() >= 1,
                "leader elected under SimClock"
            );
            let leader = initial_leader.ok_or_else(|| "no initial raft-rs leader".to_owned())?;
            dst_always!(
                cluster.tick_now > 0
                    && cluster.clock.now_monotonic_ns() == cluster.tick_now * TICK_NS,
                "SimClock advances in lockstep with simulation ticks"
            );

            // 2. Inject a 200-tick WAL stall on one follower and verify quorum commits rapidly
            //    without triggering a spurious leader election.
            let stalled_follower = NODE_IDS.into_iter().find(|&id| id != leader).unwrap();
            let term_before_stall = cluster.max_term();
            if let Some(f) = cluster.nodes.get_mut(&stalled_follower) {
                f.extra_stall_ticks = 200;
            }

            let t0 = cluster.tick_now;
            let idx1 = cluster
                .propose_and_wait(leader, b"val-during-stall-1".to_vec(), 60)
                .ok_or_else(|| "write 1 failed during follower stall".to_owned())?;
            let stall_commit_ticks = cluster.tick_now - t0;
            dst_always!(
                stall_commit_ticks < 60,
                "quorum commits without waiting for 200-tick stalled follower",
                "took {stall_commit_ticks} ticks"
            );
            dst_always!(
                cluster.max_term() == term_before_stall,
                "no spurious leader election during follower disk stall",
                "term jumped {} -> {}",
                term_before_stall,
                cluster.max_term()
            );
            dst_sometimes!(
                stall_commit_ticks < 60,
                "write committed during 200-tick follower disk stall"
            );

            // Heal the stall and let stalled follower catch up.
            if let Some(f) = cluster.nodes.get_mut(&stalled_follower) {
                f.extra_stall_ticks = 0;
            }
            for _ in 0..220 {
                cluster.step_one_tick();
            }

            // 3. Isolate the current leader; verify majority elects a new leader and commits.
            cluster.net.isolate((leader - 1) as usize);
            let mut new_leader = None;
            for _ in 0..160 {
                cluster.step_one_tick();
                if let Some(l) = cluster.nodes.values().find(|n| {
                    n.id != leader
                        && !n.crashed
                        && n.raw.raft.state == StateRole::Leader
                        && n.raw.raft.term > term_before_stall
                }) {
                    new_leader = Some(l.id);
                    break;
                }
            }
            dst_sometimes!(
                new_leader.is_some(),
                "new leader elected after old leader isolated"
            );
            let new_leader =
                new_leader.ok_or_else(|| "majority failed to elect new leader".to_owned())?;

            let idx2 = cluster
                .propose_and_wait(new_leader, b"val-after-partition".to_vec(), 80)
                .ok_or_else(|| "write after partition failed".to_owned())?;

            // 4. Heal partition, abruptly crash old leader, recover from SimWalDevice preserving
            //    its configured election_tick, and verify convergence with zero lost writes.
            cluster.net.heal_all();
            let recovered_entries = cluster.nodes.get_mut(&leader).unwrap().crash_and_recover();
            dst_always!(
                recovered_entries > 0,
                "SimWalDevice recovered persisted entries"
            );

            for _ in 0..160 {
                cluster.step_one_tick();
            }

            let converged = cluster.nodes.values().all(|n| {
                n.applied_values.get(&idx1).map(Vec::as_slice)
                    == Some(b"val-during-stall-1".as_slice())
                    && n.applied_values.get(&idx2).map(Vec::as_slice)
                        == Some(b"val-after-partition".as_slice())
            });
            dst_always!(
                converged,
                "all 3 nodes converge with zero lost acknowledged writes"
            );
            dst_sometimes!(converged, "crashed node recovered WAL and converged");
            Ok(())
        });
}

#[test]
fn dst_raft_rs_seed_determinism_is_bit_for_bit_identical() {
    let run_once = |seed: u64| {
        let mut cluster = SimCluster::new(
            DstRng::new(seed),
            &Trace::new(),
            FaultPlan::none().rate(Fault::PacketDrop, 1, 30),
        );
        for _ in 0..80 {
            cluster.step_one_tick();
            if cluster.leader_id().is_some() {
                break;
            }
        }
        let leader = cluster.leader_id().expect("leader elected");
        for seq in 0..5_u64 {
            let payload = format!("det-{seq}").into_bytes();
            let _ = cluster.propose_and_wait(leader, payload, 40);
        }
        let transcript_hash = hash_transcript(&cluster.transcript);
        assert!(
            !cluster.transcript.is_empty(),
            "transcript must record simulation events"
        );
        (
            cluster.tick_now,
            cluster.clock.now_monotonic_ns(),
            cluster.max_term(),
            transcript_hash,
            cluster.transcript,
        )
    };

    let first = run_once(42);
    let second = run_once(42);
    assert_eq!(
        first.3, second.3,
        "same seed must produce identical full event-transcript hash"
    );
    assert_eq!(
        first, second,
        "same seed must replay bit-for-bit identically"
    );
}
