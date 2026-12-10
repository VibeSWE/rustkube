//! F-046: the committed state of stopped voters, rebuilt offline (`ha::offline`): the
//! acknowledged marker survives with no snapshot at all, above a snapshot (the WAL
//! tail is included) and across recycled WAL prefixes; a majority of the voters is
//! required; conflicting payloads fail closed.

use rk_raft_store::Proposal;
use rk_raft_store::checkpoint::DEFAULT_MAX_CHECKPOINT_BYTES;
use rk_raft_store::codec::EntryKind;
use rk_raft_store::ha::log::HaEntry;
use rk_raft_store::ha::offline::{
    CommittedState, OfflineFailure, OfflineVoter, check_distinct_members, recover_committed,
};
use rk_raft_store::ha::persist::WalWriter;
use rk_raft_store::ha::replica::ReqId;
use rk_raft_store::ha::{Request, Response};
use rk_store_api::TxnRequest;
use rk_wal::ChainBreakPolicy;

use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, call};

const VOTERS: [u64; 3] = [1, 2, 3];
const MARKER: &str = "/registry/configmaps/default/fence-marker";

fn put(key: &str, value: String) -> Request {
    Request::Propose(Proposal::Txn(TxnRequest::put(key.to_owned(), value)))
}

fn cluster(seed: u64, tune: fn(&mut rk_raft_store::ha::HaConfig)) -> Cluster {
    let mut spec = ClusterSpec::new(&VOTERS, seed);
    spec.marks = true;
    spec.tune = tune;
    Cluster::new(&spec)
}

/// Writes `n` keys (values of `value_len` bytes) through the leader, each acknowledged.
fn write(c: &mut Cluster, from: u64, n: u64, value_len: usize, next: &mut ReqId) {
    let leader = c.wait_leader(5_000);
    for i in from..from + n {
        let key = format!("/registry/pods/default/p{i}");
        let resp = call(c, leader, put(&key, "x".repeat(value_len)), next, 2_000);
        assert!(
            matches!(resp, Some(Response::Proposal(Ok(_)))),
            "write {key}: {resp:?}\n{}",
            c.describe()
        );
    }
}

/// Writes the marker (acknowledged), lets every voter apply it and its disk drain, then
/// stops every voter.
fn write_marker_and_stop(c: &mut Cluster, next: &mut ReqId) {
    let leader = c.wait_leader(5_000);
    let resp = call(c, leader, put(MARKER, "fenced".to_owned()), next, 2_000);
    assert!(
        matches!(resp, Some(Response::Proposal(Ok(_)))),
        "marker acknowledged: {resp:?}"
    );
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    c.run(200);
    for id in VOTERS {
        c.crash(id);
    }
}

/// Loads the stopped voters `ids` through their own (shared) disks and snapshot stores.
fn load(c: &mut Cluster, ids: &[u64]) -> Vec<OfflineVoter> {
    ids.iter()
        .map(|id| {
            let n = c.nodes.get_mut(id).unwrap();
            let mut disk = n.disk.clone();
            OfflineVoter::load(&mut disk, &mut n.ckpts, DEFAULT_MAX_CHECKPOINT_BYTES)
                .unwrap_or_else(|e| panic!("voter {id}: {e}"))
        })
        .collect()
}

fn keys(state: &CommittedState) -> Vec<String> {
    state
        .capture
        .snapshot
        .iter_prefix(b"")
        .map(|e| String::from_utf8(e.key.to_vec()).unwrap())
        .collect()
}

/// Astra rc1 #6: no voter ever published a snapshot (no application checkpoint at all):
/// the committed WAL alone holds the acknowledged marker. Without a snapshot the
/// membership is recorded nowhere, so the voter count must be given.
#[test]
fn without_any_snapshot_the_committed_wal_holds_the_acknowledged_marker() {
    let mut c = cluster(0xF046_0001, |h| h.checkpoint_every_entries = 0);
    let mut next = 0;
    write(&mut c, 0, 12, 16, &mut next);
    write_marker_and_stop(&mut c, &mut next);
    let voters = load(&mut c, &VOTERS);
    assert!(voters.iter().all(|v| v.snapshot.is_none()));

    let e = recover_committed(&voters, None).unwrap_err();
    assert_eq!(e.kind(), OfflineFailure::Refused, "{e}");
    let state = recover_committed(&voters, Some(3)).unwrap();
    assert_eq!((state.base_index, state.voters), (0, 3));
    let keys = keys(&state);
    assert_eq!(keys.len(), 13, "{keys:?}");
    assert!(keys.iter().any(|k| k == MARKER));
    assert!(state.index >= 14, "noop + 13 puts: {}", state.index);
}

/// A snapshot that precedes the acknowledged marker: the save continues it with the
/// committed WAL tail (never the snapshot alone), and takes the voter count from the
/// snapshot's membership (a contradicting count is refused).
#[test]
fn a_snapshot_before_the_marker_is_continued_by_the_committed_wal_tail() {
    let mut c = cluster(0xF046_0002, |h| h.checkpoint_every_entries = 0);
    let mut next = 0;
    write(&mut c, 0, 20, 16, &mut next);
    assert!(c.run_until(2_000, Cluster::converged), "{}", c.describe());
    for id in VOTERS {
        c.replica_mut(id).unwrap().request_snapshot();
    }
    assert!(c.run_until(2_000, |c| VOTERS.iter().all(|&id| {
        let r = c.replica(id).unwrap();
        r.latest_snapshot().is_some_and(|b| b.index == r.applied())
    })));
    write(&mut c, 20, 5, 16, &mut next);
    write_marker_and_stop(&mut c, &mut next);

    let voters = load(&mut c, &VOTERS);
    let snap_at = voters
        .iter()
        .filter_map(|v| v.snapshot.as_ref().map(|(m, _)| m.index))
        .max()
        .unwrap();
    let state = recover_committed(&voters, None).unwrap();
    assert_eq!((state.base_index, state.voters), (snap_at, 3));
    assert!(state.index > snap_at + 5, "{} vs {snap_at}", state.index);
    let keys = keys(&state);
    assert_eq!(keys.len(), 26, "{keys:?}");
    assert!(keys.iter().any(|k| k == MARKER));
    assert!(keys.iter().any(|k| k == "/registry/pods/default/p24"));

    let e = recover_committed(&voters, Some(5)).unwrap_err();
    assert_eq!(e.kind(), OfflineFailure::Refused, "{e}");
    assert_eq!(
        recover_committed(&voters, Some(3)).unwrap().index,
        state.index
    );
}

/// HA voters recycle their WAL prefix behind periodic snapshots: the committed state is
/// the newest snapshot plus the merged tail, never a demand for history from index 1.
#[test]
fn recycled_wal_prefixes_merge_above_the_newest_snapshot() {
    let mut spec = ClusterSpec::new(&VOTERS, 0xF046_0003);
    spec.marks = true;
    spec.disk = (128 * 1024, 4);
    spec.tune = |h| h.checkpoint_every_entries = 32;
    let mut c = Cluster::new(&spec);
    let mut next = 0;
    write(&mut c, 0, 350, 2048, &mut next);
    write_marker_and_stop(&mut c, &mut next);

    let recycled = VOTERS
        .iter()
        .filter(|id| {
            let mut disk: Disk = c.nodes[*id].disk.clone();
            WalWriter::<Disk>::scan_entries_read_only(&mut disk, ChainBreakPolicy::TruncateToPrefix)
                .unwrap()
                .first_wal_index
                > 1
        })
        .count();
    assert!(recycled > 0, "no voter recycled its WAL prefix");
    let voters = load(&mut c, &VOTERS);
    let state = recover_committed(&voters, None).unwrap();
    assert!(state.base_index > 0);
    let keys = keys(&state);
    assert_eq!(keys.len(), 351);
    assert!(keys.iter().any(|k| k == MARKER));
}

/// One voter of three is not a majority (refused); any two are.
#[test]
fn a_majority_of_the_voters_is_required() {
    let mut c = cluster(0xF046_0004, |h| h.checkpoint_every_entries = 0);
    let mut next = 0;
    write(&mut c, 0, 4, 16, &mut next);
    write_marker_and_stop(&mut c, &mut next);

    let one = load(&mut c, &[2]);
    let e = recover_committed(&one, Some(3)).unwrap_err();
    assert_eq!(e.kind(), OfflineFailure::Refused, "{e}");
    let two = load(&mut c, &[2, 3]);
    let state = recover_committed(&two, Some(3)).unwrap();
    assert!(keys(&state).iter().any(|k| k == MARKER));
    let all = load(&mut c, &VOTERS);
    let e = recover_committed(&all, Some(1)).unwrap_err();
    assert_eq!(
        e.kind(),
        OfflineFailure::Refused,
        "more stores than voters: {e}"
    );
}

/// Two voters holding different payloads for one committed `(index, term)` cannot both
/// be right: the merge fails closed instead of picking one.
#[test]
fn conflicting_committed_payloads_fail_closed() {
    let mut c = cluster(0xF046_0005, |h| h.checkpoint_every_entries = 0);
    let mut next = 0;
    write(&mut c, 0, 4, 16, &mut next);
    write_marker_and_stop(&mut c, &mut next);

    let mut voters = load(&mut c, &VOTERS);
    let v = &mut voters[1];
    let (idx, term) = v
        .log
        .entries
        .last_key_value()
        .map(|(i, e)| (*i, e.term))
        .unwrap();
    v.log
        .entries
        .insert(idx, HaEntry::store(term, idx, EntryKind::Noop).unwrap());
    let e = recover_committed(&voters, Some(3)).unwrap_err();
    assert_eq!(e.kind(), OfflineFailure::Unprovable, "{e}");
}

/// F-100 (Astra rc2 #3): two loads of voter 1's store (a copied backup) are one member.
/// They must not reach a majority of three, while two distinct members do. A member ID
/// outside the snapshot's membership, and another cluster's identities, are refused.
#[test]
fn copies_of_one_voter_are_one_member() {
    let mut c = cluster(0xF100_0001, |h| h.checkpoint_every_entries = 0);
    let mut next = 0;
    write(&mut c, 0, 8, 16, &mut next);
    assert!(c.run_until(2_000, Cluster::converged), "{}", c.describe());
    for id in VOTERS {
        c.replica_mut(id).unwrap().request_snapshot();
    }
    assert!(c.run_until(2_000, |c| VOTERS.iter().all(|&id| {
        let r = c.replica(id).unwrap();
        r.latest_snapshot().is_some_and(|b| b.index == r.applied())
    })));
    write_marker_and_stop(&mut c, &mut next);

    let copies = load(&mut c, &[1, 1]);
    let e = check_distinct_members(&copies, &[1, 1], Some(CLUSTER)).unwrap_err();
    assert_eq!(e.kind(), OfflineFailure::Refused, "{e}");
    assert!(e.to_string().contains("more than once"), "{e}");
    let distinct = load(&mut c, &[1, 3]);
    let e = check_distinct_members(&distinct, &[1, 9], Some(CLUSTER)).unwrap_err();
    assert!(e.to_string().contains("not a voter"), "{e}");
    let e = check_distinct_members(&distinct, &[1, 3], Some(CLUSTER + 1)).unwrap_err();
    assert!(e.to_string().contains("cluster"), "{e}");
    assert!(check_distinct_members(&distinct, &[1], Some(CLUSTER)).is_err());
    check_distinct_members(&distinct, &[1, 3], Some(CLUSTER)).unwrap();
    recover_committed(&distinct, None).unwrap();
}
