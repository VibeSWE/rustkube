//! Soak lane #2: a slow hard-state sidecar `fsync` on the WAL thread never stalls the
//! event loop. Three threaded `HaRaftStore`s on an in-process loopback transport; once
//! the leader is elected every sidecar publish (`HARD_STATE_INDEX`, once per WAL batch)
//! sleeps for longer than a second while the WAL thread holds the checkpoint-store lock.
//! Heartbeats, votes, `Append`s and ReadIndex rounds keep flowing: no loop stall, no
//! step-down, no new election, and every write and linearizable read succeeds.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_raft_store::ha::persist::HARD_STATE_INDEX;
use rk_raft_store::ha::tls::Inbound;
use rk_raft_store::ha::{
    HaConfig, HaRaftStore, HaStoreConfig, Message, NodeId, RaftObservation, RaftObserver,
    RaftTransport,
};
use rk_raft_store::{CheckpointStore, MemCheckpointStore};
use rk_store_api::{KvStore, StoreError, TxnOutcome, TxnRequest};

use crate::sim::{CLUSTER, Disk};

const TICK_MS: u64 = 20;
/// Longer than the loop-stall threshold (`max(5 ticks, 500 ms)`) and than one
/// randomized election timeout (`[20, 40)` ticks of 20 ms).
const SIDECAR_STALL: Duration = Duration::from_millis(1_150);
/// How long writes and reads run against the slow sidecar.
const LOAD: Duration = Duration::from_secs(6);

type Peers = Arc<RwLock<BTreeMap<NodeId, Inbound>>>;
type Seen = Arc<Mutex<Vec<RaftObservation>>>;

/// Delivers every message straight into the target replica's inbound queue.
struct Loopback(Peers);

impl RaftTransport for Loopback {
    fn send(&self, msg: Message) {
        let deliver = self.0.read().unwrap().get(&msg.to).cloned();
        if let Some(deliver) = deliver {
            deliver(msg);
        }
    }
}

/// [`MemCheckpointStore`] whose hard-state sidecar publish sleeps [`SIDECAR_STALL`]
/// while `armed` (a slow `fsync` + `rename` + directory `fsync` of the `HL` file).
struct SlowSidecarCkpts {
    inner: MemCheckpointStore,
    armed: Arc<AtomicBool>,
}

impl CheckpointStore for SlowSidecarCkpts {
    fn bind(&mut self, owner: u64) {
        self.inner.bind(owner);
    }
    fn bound_owner(&self) -> u64 {
        self.inner.bound_owner()
    }
    fn list(&mut self) -> io::Result<Vec<u64>> {
        self.inner.list()
    }
    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
        self.inner.read(index, max_len)
    }
    fn read_prefix(&mut self, index: u64, len: usize) -> io::Result<Option<Vec<u8>>> {
        self.inner.read_prefix(index, len)
    }
    fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
        if index == HARD_STATE_INDEX && self.armed.load(Ordering::Acquire) {
            thread::sleep(SIDECAR_STALL);
        }
        self.inner.publish(index, bytes)
    }
    fn remove(&mut self, index: u64) -> io::Result<()> {
        self.inner.remove(index)
    }
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        thread::park_timeout(Duration::from_millis(20));
    }
}

fn open(id: NodeId, peers: &Peers, armed: &Arc<AtomicBool>, seen: &Seen) -> HaRaftStore {
    let mut ha = HaConfig::new(CLUSTER, id, &[1, 2, 3]);
    ha.node.election_ticks = 20;
    ha.node.seed = 0x5eed ^ id;
    // Commits and reads wait on the slow sidecar: only consensus may fail them here.
    ha.node.read_timeout_ticks = 1_000;
    ha.proposal_timeout_ticks = 1_000;
    let mut cfg = HaStoreConfig::new(ha);
    cfg.tick = Duration::from_millis(TICK_MS);
    let sink = Arc::clone(seen);
    cfg.observer = Some(RaftObserver::new(move |o| sink.lock().unwrap().push(*o)));
    let ckpts = SlowSidecarCkpts {
        inner: MemCheckpointStore::default(),
        armed: Arc::clone(armed),
    };
    let peers = Arc::clone(peers);
    HaRaftStore::open(cfg, Disk::new(256 << 10, 4), ckpts, move |inbound| {
        peers.write().unwrap().insert(id, inbound);
        Ok(Loopback(peers))
    })
    .unwrap()
}

fn put(s: &HaRaftStore, key: String, val: String) -> Result<u64, String> {
    match block_on(s.txn(TxnRequest::put(Bytes::from(key), Bytes::from(val)))) {
        Ok(TxnOutcome::Committed { rev, .. }) => Ok(rev.get()),
        other => Err(format!("{other:?}")),
    }
}

fn get(s: &HaRaftStore, key: &str) -> Result<Option<Bytes>, StoreError> {
    block_on(s.get(key.as_bytes(), None)).map(|(e, _)| e.map(|e| e.value))
}

/// The leader all three replicas agree on, with its term.
fn wait_leader(stores: &BTreeMap<NodeId, HaRaftStore>) -> (NodeId, u64) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let leaders: Vec<NodeId> = stores.values().map(HaRaftStore::leader_hint).collect();
        let leader = leaders.first().copied().unwrap_or(0);
        if leader != 0 && leaders.iter().all(|&l| l == leader) {
            return (leader, stores[&leader].term_hint());
        }
        assert!(Instant::now() < deadline, "no agreed leader: {leaders:?}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Transitions a stable leader never produces.
const CHURN: [&str; 3] = [
    "leader_stepped_down",
    "election_started",
    "pre_vote_started",
];

fn is_campaign_or_step_down(o: &RaftObservation) -> bool {
    matches!(o, RaftObservation::Transition(t) if CHURN.contains(&t.transition.event()))
}

#[test]
// The readers are collected so all of them run before the first join.
#[allow(clippy::needless_collect)]
fn slow_sidecar_fsync_never_stalls_the_event_loop() {
    let peers: Peers = Arc::default();
    let armed = Arc::new(AtomicBool::new(false));
    let seen: Seen = Arc::default();
    let stores: BTreeMap<NodeId, HaRaftStore> = (1..=3)
        .map(|id| (id, open(id, &peers, &armed, &seen)))
        .collect();
    let (leader, term) = wait_leader(&stores);
    // The term-start entry and a first write commit before the disk turns slow.
    let deadline = Instant::now() + Duration::from_secs(10);
    while let Err(e) = put(&stores[&leader], "/warm".to_owned(), "up".to_owned()) {
        assert!(Instant::now() < deadline, "no warm-up write: {e}");
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(wait_leader(&stores), (leader, term));
    let mark = seen.lock().unwrap().len();
    armed.store(true, Ordering::Release);

    let started = Instant::now();
    let (writes, reads) = thread::scope(|s| {
        let writer = s.spawn(|| {
            let mut n = 0u32;
            while started.elapsed() < LOAD {
                put(&stores[&leader], format!("/k/{n}"), format!("v{n}"))
                    .unwrap_or_else(|e| panic!("write /k/{n} failed: {e}"));
                n += 1;
            }
            n
        });
        let readers: Vec<_> = stores
            .keys()
            .map(|&id| {
                let store = &stores[&id];
                s.spawn(move || {
                    let mut n = 0u32;
                    while started.elapsed() < LOAD {
                        let v = get(store, "/warm")
                            .unwrap_or_else(|e| panic!("linearizable read on {id}: {e:?}"));
                        assert_eq!(v, Some(Bytes::from("up")), "replica {id}");
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        let reads: Vec<u32> = readers.into_iter().map(|h| h.join().unwrap()).collect();
        (writer.join().unwrap(), reads)
    });
    armed.store(false, Ordering::Release);
    assert!(writes >= 2, "only {writes} writes in {LOAD:?}");
    assert!(
        reads.iter().all(|&n| n >= 1),
        "reads per replica: {reads:?}"
    );
    for (id, store) in &stores {
        let n = writes.saturating_sub(1);
        assert_eq!(
            get(store, &format!("/k/{n}")).unwrap(),
            Some(Bytes::from(format!("v{n}"))),
            "replica {id} reads the last write"
        );
    }
    let (now_leader, now_term) = wait_leader(&stores);
    for store in stores.values() {
        store.shutdown();
    }
    peers.write().unwrap().clear();

    let seen = seen.lock().unwrap();
    let after = &seen[mark..];
    let slow: Vec<u64> = after
        .iter()
        .filter_map(|o| match o {
            RaftObservation::SlowPersist { fsync_ms, .. } => Some(*fsync_ms),
            _ => None,
        })
        .collect();
    assert!(
        slow.iter().any(|&ms| ms >= 1_100),
        "the slow sidecar never ran (fail closed): wal_slow_persist {slow:?}"
    );
    let stalls: Vec<_> = after
        .iter()
        .filter(|o| matches!(o, RaftObservation::LoopStall { .. }))
        .collect();
    assert!(stalls.is_empty(), "event_loop_stalled: {stalls:?}");
    let churn: Vec<_> = after
        .iter()
        .filter(|o| is_campaign_or_step_down(o))
        .collect();
    assert!(churn.is_empty(), "leadership churned: {churn:?}");
    assert_eq!(
        (now_leader, now_term),
        (leader, term),
        "leader / term moved"
    );
}
