//! RC17 audit2 `RC16FA-01-A2-2`: two of three HA voters lose the **same acknowledged
//! WAL entry at once** (one payload byte of its frame damaged on media, later frames
//! intact, so `TruncateToPrefix` cuts the log there), with the third voter either up to
//! date or lagging.
//!
//! * Up to date: it stays the only electable replica, re-replicates the lost suffix to
//!   both, never commits on a stale match while the repair is pending, and every
//!   acknowledged write is readable on every voter afterwards. Any stale-match finding of
//!   the harness after the repair still fails the test.
//! * Lagging: no replica holding the entry survives. Both truncated voters sit below their
//!   own durable watermark (`ha::durability`), never campaign and refuse the lagging voter,
//!   so no leader is elected and nothing is acknowledged or served from a log that misses
//!   the entry. Availability is lost; safety is kept.
//!
//! * Repair window (audit2 `RC16FA-01-R2-3`, `R3-4`): while both victims' repair persistence
//!   is held back, a new write and a linearizable read on a victim are submitted. The
//!   leader's stale pre-crash match must never advance the commit index and the write must
//!   not succeed while held. Success schedule: once one victim is released, commit stays
//!   durably backed by it and the write succeeds; the read's first response is `Ok` at a
//!   revision covering every earlier acknowledged write, with the lost entry served by the
//!   victim at that moment. Timeout schedule: the reader is cut off and its read times out
//!   (never `Ok`). Either way the repaired pair is crashed and reopened.
//!
//! Each case runs with and without the design-C mark slots in the snapshot store.

use bytes::Bytes;
use rk_raft_store::Proposal;
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::ha::{HaConfig, Request};
use rk_store_api::TxnRequest;
use rk_wal::frame::{BLOCK, FRAME_HEADER_LEN, decode_segment_header, peek_frame_len};

use crate::sim::{Cluster, ClusterSpec, TICK_MS, call};

const VOTERS: [u64; 3] = [1, 2, 3];

fn put(key: &str, val: &str) -> Request {
    Request::Propose(Proposal::Txn(TxnRequest::put(
        Bytes::from(key.to_owned()),
        Bytes::from(val.to_owned()),
    )))
}

fn ok_write(c: &mut Cluster, node: u64, key: &str, val: &str, ids: &mut ReqId) {
    let resp = call(c, node, put(key, val), ids, 3_000);
    assert!(
        matches!(resp, Some(Response::Proposal(Ok(_)))),
        "write {key}: {resp:?}\n    {}",
        c.describe()
    );
}

fn value(c: &Cluster, id: u64, key: &str) -> Option<Bytes> {
    let r = c.replica(id)?;
    r.mvcc()
        .get_sync(key.as_bytes(), None)
        .unwrap()
        .0
        .map(|e| e.value)
}

/// No snapshot ever covers the damaged entry: the WAL is its only local copy.
fn no_checkpoints(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = 0;
}

fn spec(seed: u64, marks: bool) -> ClusterSpec {
    let mut s = ClusterSpec::new(&VOTERS, seed ^ u64::from(marks));
    s.tune = no_checkpoints;
    s.marks = marks;
    s
}

/// Flips one payload byte of the oldest WAL frame (segment epoch, then offset) of stopped
/// replica `id` that holds `needle`: a media fault inside acknowledged data, every later
/// frame left intact.
fn damage_frame_holding(c: &Cluster, id: u64, needle: &[u8]) {
    let mut st = c.nodes[&id].disk.store();
    let mut found: Option<(u64, usize, usize)> = None;
    for (slot, img) in st.images().iter().enumerate() {
        let Some(h) = img.get(..BLOCK).and_then(decode_segment_header) else {
            continue;
        };
        let mut off = BLOCK;
        while let Some(flen) = img.get(off..).and_then(peek_frame_len) {
            let Some(frame) = img.get(off..off + flen) else {
                break;
            };
            let older = found.is_none_or(|(e, _, o)| (h.epoch, off) < (e, o));
            if older && frame.windows(needle.len()).any(|w| w == needle) {
                found = Some((h.epoch, slot, off));
            }
            off += flen;
        }
    }
    let (_, slot, off) =
        found.unwrap_or_else(|| panic!("replica {id}: no WAL frame holds the entry"));
    st.image_mut(u32::try_from(slot).unwrap()).unwrap()[off + FRAME_HEADER_LEN + 1] ^= 0x01;
}

/// Crashes `victims`, damages the frame holding `needle` on each, restarts them and checks
/// each lost the entry below its durable watermark.
fn truncate_same_entry(c: &mut Cluster, victims: &[u64], needle: &[u8]) {
    for &v in victims {
        c.crash(v);
    }
    for &v in victims {
        damage_frame_holding(c, v, needle);
    }
    for &v in victims {
        c.start(v);
    }
    // The lost suffix is the scenario under test, not a harness violation.
    c.violations.retain(|s| !s.contains("lost durable entries"));
    for &v in victims {
        assert!(
            c.replica(v).unwrap().node().behind_watermark(),
            "replica {v} did not lose the acknowledged suffix: {}",
            c.describe()
        );
    }
}

#[test]
fn a2_2_two_voters_lose_the_same_acked_entry_an_up_to_date_third_repairs_both() {
    for marks in [false, true] {
        let mut c = Cluster::new(&spec(0xA22_0001, marks));
        let mut ids: ReqId = 0;
        let l = c.wait_leader(5_000);
        let writes = [
            ("/a22/1", "rc17-a22-up-1"),
            ("/a22/2", "rc17-a22-up-2-lost"),
            ("/a22/3", "rc17-a22-up-3"),
        ];
        for (k, v) in writes {
            ok_write(&mut c, l, k, v, &mut ids);
        }
        assert!(c.run_until(3_000, Cluster::converged), "{}", c.describe());

        let victims: Vec<u64> = VOTERS.into_iter().filter(|&id| id != l).collect();
        let commit_before = c.replica(l).unwrap().node().commit();
        truncate_same_entry(&mut c, &victims, b"rc17-a22-up-2-lost");

        // Repair window. The leader cannot observe remote media loss: its match index for a
        // truncated victim stays stale until that victim's first rejection, which the
        // harness's crash-only invariant flags. Safety needs the stale match never to be
        // *used*: the commit index must not pass `commit_before` unless a victim really
        // holds the entry again, and both victims must climb back to their watermark.
        let mut unsafe_commit = None;
        let repaired = c.run_until(20_000, |c| {
            if let Some(lr) = c.leader().and_then(|x| c.replica(x)) {
                let commit = lr.node().commit();
                let held = victims.iter().any(|&v| {
                    c.replica(v)
                        .is_some_and(|r| r.node().log().last_index() >= commit)
                });
                if commit > commit_before && !held {
                    unsafe_commit.get_or_insert(commit);
                }
            }
            victims
                .iter()
                .all(|&v| c.replica(v).is_some_and(|r| !r.node().behind_watermark()))
        });
        assert!(
            repaired,
            "marks={marks}: victims never repaired: {}",
            c.describe()
        );
        assert_eq!(
            unsafe_commit, None,
            "marks={marks}: commit advanced on a stale match with no victim holding it"
        );
        drop_stale_match_findings(&mut c, &victims);

        // A new write needs one repaired victim: it is acknowledged only after the repair.
        let leader = c.wait_leader(10_000);
        assert_eq!(leader, l, "only the intact replica is electable");
        ok_write(&mut c, leader, "/a22/4", "rc17-a22-up-4", &mut ids);
        assert!(c.run_until(10_000, Cluster::converged), "{}", c.describe());
        for id in VOTERS {
            for (k, v) in writes.iter().chain(&[("/a22/4", "rc17-a22-up-4")]) {
                assert_eq!(
                    value(&c, id, k).as_deref(),
                    Some(v.as_bytes()),
                    "marks={marks}: replica {id} key {k}\n    {}",
                    c.describe()
                );
            }
            let resp = call(&mut c, id, Request::Read, &mut ids, 3_000);
            assert!(matches!(resp, Some(Response::Read(Ok(_)))), "{resp:?}");
        }
        assert!(c.violations.is_empty(), "{:?}", c.violations);
    }
}

#[test]
fn a2_2_two_voters_lose_the_same_acked_entry_a_lagging_third_never_wins() {
    for marks in [false, true] {
        let mut c = Cluster::new(&spec(0xA22_0002, marks));
        let mut ids: ReqId = 0;
        let l = c.wait_leader(5_000);
        ok_write(&mut c, l, "/b22/0", "rc17-a22-lag-0", &mut ids);
        assert!(c.run_until(3_000, Cluster::converged), "{}", c.describe());
        let lag = VOTERS.into_iter().find(|&id| id != l).unwrap();
        let peer = VOTERS.into_iter().find(|&id| id != l && id != lag).unwrap();

        // `lag` misses the next writes; `l` + `peer` acknowledge them.
        c.partition(&[lag], &[l, peer]);
        for (k, v) in [
            ("/b22/1", "rc17-a22-lag-1"),
            ("/b22/2", "rc17-a22-lag-2-lost"),
            ("/b22/3", "rc17-a22-lag-3"),
        ] {
            ok_write(&mut c, l, k, v, &mut ids);
        }
        assert!(
            value(&c, lag, "/b22/1").is_none(),
            "lag must miss the writes"
        );

        truncate_same_entry(&mut c, &[l, peer], b"rc17-a22-lag-2-lost");
        c.heal();

        // No replica holds an intact copy: no leader, so nothing is acknowledged or read.
        assert!(
            !c.run_until(8_000, |c| c.leader().is_some()),
            "marks={marks}: a leader was elected without the acknowledged entry: {}",
            c.describe()
        );
        for id in VOTERS {
            let resp = call(&mut c, id, put("/b22/x", "never"), &mut ids, 1_000);
            assert!(
                !matches!(resp, Some(Response::Proposal(Ok(_)))),
                "marks={marks}: write acknowledged by {id} without the entry: {resp:?}"
            );
            let resp = call(&mut c, id, Request::Read, &mut ids, 1_000);
            assert!(
                !matches!(resp, Some(Response::Read(Ok(_)))),
                "marks={marks}: linearizable read served by {id} without the entry: {resp:?}"
            );
        }
        for id in [l, peer] {
            assert!(c.replica(id).unwrap().node().behind_watermark());
        }
        assert!(c.violations.is_empty(), "{:?}", c.violations);
    }
}

/// Drops the harness's crash-only stale-match finding for `victims`: the leader cannot see
/// remote media loss, so its match index for a truncated victim stays stale until that
/// victim's first rejection. Each test asserts instead that the stale match is never used.
fn drop_stale_match_findings(c: &mut Cluster, victims: &[u64]) {
    c.violations.retain(|s| {
        !victims
            .iter()
            .any(|v| s.contains(&format!("believes replica {v} matches")))
    });
}

fn response(c: &Cluster, rid: ReqId) -> Option<&Response> {
    c.responses
        .iter()
        .find(|(_, r, _)| *r == rid)
        .map(|(_, _, resp)| resp)
}

fn mod_rev(c: &Cluster, id: u64, key: &str) -> Option<u64> {
    let r = c.replica(id)?;
    r.mvcc()
        .get_sync(key.as_bytes(), None)
        .unwrap()
        .0
        .map(|e| e.mod_rev.0)
}

/// The R2-3 repair window, set up: three acknowledged writes, both followers lose the second
/// one (`TruncateToPrefix` below their watermark), both victims' persistence is held back,
/// `v1` learns the leader again, and a new write goes to the leader and a linearizable read
/// to `v1` while the truncations are visible. With `isolate_reader`, `v1` is cut off from
/// the leader and `v2` just before its read, so the read barrier can only time out.
struct Window {
    c: Cluster,
    ids: ReqId,
    leader: u64,
    victims: [u64; 2],
    commit_before: u64,
    /// `mod_rev` of the last write acknowledged before the read was submitted.
    acked_rev: u64,
    wid: ReqId,
    rid: ReqId,
    start: u64,
    /// `v1`'s failed read barriers just before the read was submitted.
    barriers_failed: u64,
    /// The read's first response, when it arrived (ms after submission) and `v1`'s values of
    /// the lost key and the last acknowledged key at that step.
    read: Option<FirstRead>,
}

#[derive(Debug)]
struct FirstRead {
    resp: Response,
    ms: u64,
    lost: Option<Bytes>,
    last: Option<Bytes>,
}

const R23_WRITES: [(&str, &str); 3] = [
    ("/r23/1", "rc17-r23-1"),
    ("/r23/2", "rc17-r23-2-lost"),
    ("/r23/3", "rc17-r23-3"),
];

fn open_repair_window(seed: u64, marks: bool, isolate_reader: bool) -> Window {
    let mut c = Cluster::new(&spec(seed, marks));
    let mut ids: ReqId = 0;
    let leader = c.wait_leader(5_000);
    for (k, v) in R23_WRITES {
        ok_write(&mut c, leader, k, v, &mut ids);
    }
    assert!(c.run_until(3_000, Cluster::converged), "{}", c.describe());
    let acked_rev = mod_rev(&c, leader, "/r23/3").unwrap();
    let v: Vec<u64> = VOTERS.into_iter().filter(|&id| id != leader).collect();
    let victims = [v[0], v[1]];
    let commit_before = c.replica(leader).unwrap().node().commit();
    truncate_same_entry(&mut c, &victims, b"rc17-r23-2-lost");
    let hold = c.now + 1_000_000;
    for &v in &victims {
        c.nodes.get_mut(&v).unwrap().stall_until = hold;
    }
    // A just-restarted follower fails a read at once until it hears from the leader; wait
    // for that (disks still held) so the read really goes through the barrier.
    assert!(
        c.run_until(3_000, |c| c
            .replica(victims[0])
            .is_some_and(|r| r.node().leader() == leader)),
        "marks={marks}: victim {} never learned the leader: {}",
        victims[0],
        c.describe()
    );
    if isolate_reader {
        c.partition(&[victims[0]], &[leader, victims[1]]);
    }
    ids += 1;
    let wid = ids;
    assert!(c.submit(leader, wid, put("/r23/4", "rc17-r23-4-window")));
    ids += 1;
    let rid = ids;
    let barriers_failed = c.replica(victims[0]).unwrap().read_barriers_failed();
    assert!(c.submit(victims[0], rid, Request::Read));
    let start = c.now;
    Window {
        c,
        ids,
        leader,
        victims,
        commit_before,
        acked_rev,
        wid,
        rid,
        start,
        barriers_failed,
        read: None,
    }
}

impl Window {
    /// Records the read's first response with `v1`'s state at that very step.
    fn observe_read(&mut self) {
        if self.read.is_some() {
            return;
        }
        if let Some(resp) = response(&self.c, self.rid).cloned() {
            let v1 = self.victims[0];
            self.read = Some(FirstRead {
                resp,
                ms: self.c.now - self.start,
                lost: value(&self.c, v1, "/r23/2"),
                last: value(&self.c, v1, "/r23/3"),
            });
        }
    }

    /// Runs `steps` ms with both victims held: the commit index never moves past the stale
    /// pre-crash match and the write is never acknowledged.
    fn hold(&mut self, steps: u64, marks: bool) {
        for _ in 0..steps {
            self.c.run_until(1, |_| false);
            self.observe_read();
            let commit = self.c.replica(self.leader).map_or(0, |r| r.node().commit());
            assert!(
                commit <= self.commit_before,
                "marks={marks}: commit {commit} > {} with no victim persisting the repair: {}",
                self.commit_before,
                self.c.describe()
            );
            assert!(
                !matches!(response(&self.c, self.wid), Some(Response::Proposal(Ok(_)))),
                "marks={marks}: write acknowledged with no victim persisting the repair: {}",
                self.c.describe()
            );
        }
        for &v in &self.victims {
            let r = self.c.replica(v).unwrap().node();
            assert!(
                r.persisted() < self.commit_before,
                "marks={marks}: victim {v} persisted {} while held",
                r.persisted()
            );
        }
    }

    /// Commit never runs ahead of what the leader and a victim durably hold: any commit
    /// above the pre-crash index is persisted by some victim with the leader's term there.
    fn check_commit_backed(&self, marks: bool) {
        let lr = self.c.replica(self.leader).unwrap().node();
        let commit = lr.commit();
        if commit <= self.commit_before {
            return;
        }
        let backed = self.victims.iter().any(|&v| {
            let vr = self.c.replica(v).unwrap().node();
            vr.persisted() >= commit && vr.log().term(commit) == lr.log().term(commit)
        });
        assert!(
            backed,
            "marks={marks}: commit {commit} not durably held by a victim: {}",
            self.c.describe()
        );
    }

    /// Heals, releases both victims, converges, checks the read was answered exactly once
    /// (its first response, never a second one after the heal), crashes and reopens both
    /// victims, writes once more and checks every voter serves `expect` and a fresh
    /// linearizable read.
    fn finish(mut self, marks: bool, expect: &[(&str, &str)]) {
        self.c.heal();
        self.c.nodes.get_mut(&self.victims[1]).unwrap().stall_until = 0;
        self.c.nodes.get_mut(&self.victims[0]).unwrap().stall_until = 0;
        assert!(
            self.c.run_until(10_000, Cluster::converged),
            "{}",
            self.c.describe()
        );
        let answers: Vec<&Response> = self
            .c
            .responses
            .iter()
            .filter(|(_, r, _)| *r == self.rid)
            .map(|(_, _, resp)| resp)
            .collect();
        assert_eq!(
            answers.len(),
            1,
            "marks={marks}: read answered {answers:?} through the heal"
        );
        drop_stale_match_findings(&mut self.c, &self.victims);
        for &v in &self.victims {
            self.c.crash(v);
        }
        for &v in &self.victims {
            self.c.start(v);
        }
        let c = &mut self.c;
        let leader = c.wait_leader(10_000);
        ok_write(c, leader, "/r23/5", "rc17-r23-5", &mut self.ids);
        assert!(c.run_until(10_000, Cluster::converged), "{}", c.describe());
        let window = value(c, leader, "/r23/4");
        for id in VOTERS {
            assert!(
                !c.replica(id).unwrap().node().behind_watermark(),
                "marks={marks}: replica {id} behind after reopen"
            );
            for &(k, v) in expect.iter().chain(&[("/r23/5", "rc17-r23-5")]) {
                assert_eq!(
                    value(c, id, k).as_deref(),
                    Some(v.as_bytes()),
                    "marks={marks}: replica {id} key {k}\n    {}",
                    c.describe()
                );
            }
            assert_eq!(
                value(c, id, "/r23/4"),
                window,
                "marks={marks}: replica {id}"
            );
            let resp = call(c, id, Request::Read, &mut self.ids, 3_000);
            assert!(matches!(resp, Some(Response::Read(Ok(_)))), "{resp:?}");
        }
        assert!(c.violations.is_empty(), "{:?}", c.violations);
    }
}

/// Success schedule: both victims held for 100 ms (inside the 1 s proposal timeout), then
/// `v1` released. While held the commit index never moves and the write is never
/// acknowledged; from the release to the acknowledgement every step checks that commit is
/// durably backed by a victim, and at the acknowledgement commit is past the pre-crash
/// index (audit RC16FA-01-R4-B1). The read may complete before or after the release (a
/// follower may apply entries the cluster committed before it re-persists them), but its
/// **first** response must be `Read(Ok(rev))` with `rev` covering the last write
/// acknowledged before it was submitted, and at that very step `v1` already serves the lost
/// entry and the last acknowledged one: never a stale read.
#[test]
fn r2_3_repair_window_holds_a_new_write_and_a_victim_read_until_a_victim_persists() {
    for marks in [false, true] {
        let mut w = open_repair_window(0xA22_0003, marks, false);
        w.hold(100, marks);
        let v1 = w.victims[0];
        w.c.nodes.get_mut(&v1).unwrap().stall_until = 0;
        let mut acked = false;
        for _ in 0..20_000 {
            w.c.run_until(1, |_| false);
            w.check_commit_backed(marks);
            w.observe_read();
            if !acked && matches!(response(&w.c, w.wid), Some(Response::Proposal(Ok(_)))) {
                acked = true;
                let commit = w.c.replica(w.leader).unwrap().node().commit();
                assert!(
                    commit > w.commit_before,
                    "marks={marks}: write acknowledged at commit {commit} <= {}: {}",
                    w.commit_before,
                    w.c.describe()
                );
            }
            if acked && w.read.is_some() {
                break;
            }
        }
        assert!(
            acked,
            "marks={marks}: write never acknowledged: {}",
            w.c.describe()
        );
        let read = w
            .read
            .take()
            .unwrap_or_else(|| panic!("marks={marks}: read never answered"));
        let Response::Read(Ok(rev)) = &read.resp else {
            panic!("marks={marks}: first read response {read:?}, want Read(Ok)");
        };
        assert!(
            rev.0 >= w.acked_rev,
            "marks={marks}: read revision {} below acknowledged {} ({read:?})",
            rev.0,
            w.acked_rev
        );
        assert_eq!(
            (read.lost.as_deref(), read.last.as_deref()),
            (Some(&b"rc17-r23-2-lost"[..]), Some(&b"rc17-r23-3"[..])),
            "marks={marks}: victim {v1} state when its read completed ({read:?})"
        );
        let mut expect = R23_WRITES.to_vec();
        expect.push(("/r23/4", "rc17-r23-4-window"));
        w.finish(marks, &expect);
    }
}

/// Timeout schedule: as above, but `v1` is cut off from the leader and `v2` just before its
/// read, and both victims stay held for 1.5 s, past the read barrier (300 ms) and proposal
/// (1 s) timeouts. The read's first response is a failure of `v1`'s own read barrier
/// (its failed-barrier count rises), from the 30-tick read expiry (300 ms, one tick of
/// phase plus delivery allowed) rather than the 100-tick request fallback (1 s); it is
/// never `Ok`, and no second response follows through the heal (audit RC16FA-01-R4-B2).
/// Commit never moves and the write is never acknowledged. After the heal and release
/// every voter agrees on whether the timed-out write committed.
#[test]
fn r2_3_repair_window_times_out_a_held_read_without_serving_it() {
    for marks in [false, true] {
        let mut w = open_repair_window(0xA22_0004, marks, true);
        w.hold(1_500, marks);
        let read = w.read.take();
        let window = 30 * TICK_MS - TICK_MS..=30 * TICK_MS + 5 * TICK_MS;
        assert!(
            matches!(&read, Some(FirstRead { resp: Response::Read(Err(_)), ms, .. }) if window.contains(ms)),
            "marks={marks}: held read {read:?}, want the barrier expiry in {window:?} ms"
        );
        let failed = w.c.replica(w.victims[0]).unwrap().read_barriers_failed();
        assert!(
            failed > w.barriers_failed,
            "marks={marks}: read barrier failures {} -> {failed}: not a barrier expiry",
            w.barriers_failed
        );
        w.finish(marks, &R23_WRITES);
    }
}
