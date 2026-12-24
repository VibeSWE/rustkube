//! Deterministic multi-replica harness: every replica is an [`HaDriver`] over
//! `rk-dst`'s [`SimNetwork`] (with seeded drop / duplicate / delay-reorder) and a shared
//! [`SimClock`]; each replica's WAL is a simulated disk with seeded latency and
//! injectable fsync stalls (jobs complete strictly in order; a crash loses every job
//! not yet completed), its snapshots a [`MemCheckpointStore`] that survives crashes
//! (wrapped in [`SimCkpts`] for injectable read / remove failures). Every (re)start gets
//! a fresh deterministic ReadIndex boot nonce.
//!
//! The harness also builds the **reference history**: every replica's state machine is
//! watched from its current revision; each revision's change set is recorded once and
//! every other replica that applies it must produce the identical set (agreement).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rk_dst::{DstRng, FaultPlan, SimClock, SimNetwork, Trace};
use rk_mvcc_cacher::MvccWatch;
use rk_raft_store::ha::node::{PersistJob, Role};
use rk_raft_store::ha::persist::{HARD_STATE_INDEX, PersistFailure, WalWriter, superseded_jobs};
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::ha::snapshot::{SnapshotTask, decode_snapshot_meta};
use rk_raft_store::ha::{HaConfig, HaDriver, Message, RaftTransport, Replica, Request};
use rk_raft_store::{CheckpointStore, MemCheckpointStore, ambiguous_publish};
use rk_store_api::{WatchCursor, WatchEvent};
use rk_wal::{BlockStore, Geometry, MemStore};

use crate::audit::Audit;

pub const CLUSTER: u64 = 0xC1u64 << 32 | 0x5eed;
pub const TICK_MS: u64 = 10;

/// Per-replica election-timer seed. `RaftNode` XORs `id * 0x9E37_79B9_7F4A_7C15` (and
/// the cluster ID) into `NodeConfig::seed` itself, so a seed derived with that same
/// linear term cancels it and hands EVERY replica the same jitter stream: identical
/// randomized timeouts, so two surviving voters keep splitting their votes (terms
/// climbing for many rounds after a leader crash). A non-linear mix keeps the streams
/// independent.
fn election_seed(seed: u64, id: u64) -> u64 {
    fn splitmix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^ (x >> 31)
    }
    splitmix64(seed ^ splitmix64(id))
}

// ---------------------------------------------------------------------- network

#[derive(Debug)]
pub struct NetFaults {
    rng: DstRng,
    pub enabled: bool,
    /// Drop probability (per mille).
    pub drop_pm: u64,
    /// Duplicate probability (per mille).
    pub dup_pm: u64,
    /// Replicas whose connections advertise no WAL v3 support (a pre-v3 release in a
    /// rolling upgrade, [`RaftTransport::peer_wal_v3`]).
    pub pre_wal_v3: BTreeSet<u64>,
}

#[derive(Clone, Debug)]
pub struct SimTransport {
    net: SimNetwork<Message>,
    me: usize,
    nodes: usize,
    faults: Arc<Mutex<NetFaults>>,
}

impl RaftTransport for SimTransport {
    fn send(&self, m: Message) {
        let Ok(to) = usize::try_from(m.to) else {
            return;
        };
        if to >= self.nodes {
            return;
        }
        let dup = {
            let mut f = self.faults.lock().unwrap();
            if f.enabled {
                let (d, u) = (f.drop_pm, f.dup_pm);
                if f.rng.chance(d, 1000) {
                    return;
                }
                f.rng.chance(u, 1000)
            } else {
                false
            }
        };
        if dup {
            self.net.send(self.me, to, m.clone());
        }
        self.net.send(self.me, to, m);
    }

    fn peer_wal_v3(&self, id: u64) -> bool {
        !self.faults.lock().unwrap().pre_wal_v3.contains(&id)
    }
}

// ---------------------------------------------------------------------- disk

/// A `MemStore` that outlives the replica using it (survives crashes).
#[derive(Clone, Debug)]
pub struct Disk(Arc<Mutex<MemStore>>);

impl Disk {
    pub fn new(segment_len: u64, slots: u32) -> Self {
        Disk(Arc::new(Mutex::new(
            MemStore::new(Geometry { segment_len, slots }).unwrap(),
        )))
    }

    /// An independent copy of the device as it is now (a crash image).
    pub fn fork(&self) -> Self {
        Disk(Arc::new(Mutex::new(self.store().clone())))
    }

    /// The raw device (fault injection: `image_mut(slot)`).
    pub fn store(&self) -> std::sync::MutexGuard<'_, MemStore> {
        self.0.lock().unwrap()
    }
}

impl BlockStore for Disk {
    fn geometry(&self) -> Geometry {
        self.0.lock().unwrap().geometry()
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
        self.0.lock().unwrap().read_at(slot, offset, buf)
    }

    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
        self.0.lock().unwrap().write_durable(slot, offset, data)
    }
}

// ---------------------------------------------------------------------- snapshots

/// A crash-surviving snapshot store with injectable faults.
#[derive(Debug, Default)]
pub struct SimCkpts {
    pub inner: MemCheckpointStore,
    /// `read` of a snapshot (not the hard-state sidecar) fails with an `EIO`-like
    /// error (a transient I/O failure).
    pub fail_snapshot_reads: bool,
    /// `remove` fails (an obsolete snapshot that cannot be pruned).
    pub fail_remove: bool,
    /// `list` fails.
    pub fail_list: bool,
    /// A snapshot `publish` (not the hard-state sidecar) makes the file visible, then
    /// fails like a directory `fsync` after the `rename` ([`ambiguous_publish`]).
    pub ambiguous_publish: bool,
    /// A snapshot `publish` (not the hard-state sidecar) fails before anything becomes
    /// visible, like `ENOSPC` while writing the temporary file (a transient failure).
    pub fail_publish: bool,
    /// Forwards the design-C hard-state mark slots to `inner` (off by default: every
    /// other test keeps the sidecar-republish path of a store without mark slots).
    pub marks: bool,
    /// Snapshots that became visible since the last [`Self::take_published`]: their last
    /// index, and whether they void the WAL (`requires_reset`).
    pub published: Vec<(u64, bool)>,
}

impl SimCkpts {
    fn take_published(&mut self) -> Vec<(u64, bool)> {
        core::mem::take(&mut self.published)
    }
}

impl CheckpointStore for SimCkpts {
    fn bind(&mut self, owner: u64) {
        self.inner.bind(owner);
    }
    fn bound_owner(&self) -> u64 {
        self.inner.bound_owner()
    }
    fn list(&mut self) -> io::Result<Vec<u64>> {
        if self.fail_list {
            return Err(io::Error::other("injected list failure"));
        }
        self.inner.list()
    }
    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
        if self.fail_snapshot_reads && index != HARD_STATE_INDEX {
            return Err(io::Error::other("injected EIO"));
        }
        self.inner.read(index, max_len)
    }
    fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
        if self.fail_publish && index != HARD_STATE_INDEX {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected ENOSPC before rename",
            ));
        }
        self.inner.publish(index, bytes)?;
        if index != HARD_STATE_INDEX {
            // A test may also store bytes that are no snapshot.
            if let Ok((meta, ..)) = decode_snapshot_meta(bytes) {
                self.published.push((meta.index, meta.requires_reset));
            }
        }
        if self.ambiguous_publish && index != HARD_STATE_INDEX {
            return Err(ambiguous_publish(io::Error::other(
                "injected fsync(dir) EIO",
            )));
        }
        Ok(())
    }
    fn remove(&mut self, index: u64) -> io::Result<()> {
        if self.fail_remove {
            return Err(io::Error::other("injected remove failure"));
        }
        self.inner.remove(index)
    }
    fn supports_mark_slots(&self) -> bool {
        self.marks
    }
    fn read_mark_slots(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.marks {
            self.inner.read_mark_slots()
        } else {
            Ok(None)
        }
    }
    fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> io::Result<()> {
        if self.marks {
            self.inner.write_mark_slot(slot, bytes)
        } else {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
}

// ---------------------------------------------------------------------- history

/// One revision's change set: `(key, Some(value) | None for a delete)`, key-sorted.
pub type ChangeSet = Vec<(Bytes, Option<Bytes>)>;

#[derive(Debug, Default)]
pub struct History {
    pub revs: BTreeMap<u64, ChangeSet>,
    by_key: BTreeMap<Bytes, BTreeMap<u64, Option<Bytes>>>,
    pub disagreements: Vec<String>,
}

impl History {
    pub fn add(&mut self, node: u64, rev: u64, mut set: ChangeSet) {
        set.sort();
        if let Some(have) = self.revs.get(&rev) {
            if *have != set {
                self.disagreements.push(format!(
                    "replica {node} applied rev {rev} as {set:?}, another replica as {have:?}"
                ));
            }
            return;
        }
        for (k, v) in &set {
            self.by_key
                .entry(k.clone())
                .or_default()
                .insert(rev, v.clone());
        }
        self.revs.insert(rev, set);
    }

    /// `(value, mod_rev)` of `key` as of `rev` (`None`: absent / deleted).
    pub fn state_at(&self, key: &[u8], rev: u64) -> Option<(Bytes, u64)> {
        let (r, v) = self.by_key.get(key)?.range(..=rev).next_back()?;
        v.clone().map(|v| (v, *r))
    }

    /// Live keys under `prefix` as of `rev`.
    pub fn live_at(&self, prefix: &[u8], rev: u64) -> Vec<(Bytes, Bytes, u64)> {
        self.by_key
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .filter_map(|(k, h)| {
                let (r, v) = h.range(..=rev).next_back()?;
                v.clone().map(|v| (k.clone(), v, *r))
            })
            .collect()
    }

    pub fn contains_value(&self, value: &[u8]) -> bool {
        self.revs
            .values()
            .any(|set| set.iter().any(|(_, v)| v.as_deref() == Some(value)))
    }
}

// ---------------------------------------------------------------------- node

pub struct SimNode {
    pub id: u64,
    pub cfg: HaConfig,
    pub disk: Disk,
    pub ckpts: SimCkpts,
    pub driver: Option<HaDriver<SimTransport, SimClock>>,
    pub wal: Option<WalWriter<Disk>>,
    disk_q: VecDeque<(u64, PersistJob)>,
    snap_q: Option<(u64, SnapshotTask)>,
    /// Disk completes nothing before this time (fsync stall).
    pub stall_until: u64,
    pub disk_latency: (u64, u64),
    watch: Option<MvccWatch>,
    partial: Option<(u64, ChangeSet)>,
    pub restarts: u64,
    /// `(persisted index, term at it)` when the replica last crashed.
    durable_at_crash: Option<(u64, u64)>,
    /// Network partition: every message from these replicas is dropped on delivery.
    pub cut_from: BTreeSet<u64>,
    /// This replica's own clock and its rate error in ppm (`None`: the shared clock).
    drift: Option<(SimClock, i64)>,
    /// Planted fault: the disk reports writes durable that a power cut loses.
    pub lying_disk: Option<LyingDisk>,
}

/// A device that acknowledges flushes it did not do: a power cut takes WAL and snapshots
/// back to the last real flush, `every_ms` apart.
#[derive(Debug)]
pub struct LyingDisk {
    pub every_ms: u64,
    flushed: Option<(Disk, MemCheckpointStore)>,
}

impl LyingDisk {
    pub fn new(every_ms: u64) -> Self {
        LyingDisk {
            every_ms,
            flushed: None,
        }
    }
}

impl SimNode {
    /// The configuration of the next (re)start: a fresh, deterministic boot nonce.
    pub fn boot_cfg(&self) -> HaConfig {
        let mut cfg = self.cfg.clone();
        let mut x = self.cfg.node.seed ^ (self.restarts + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 31;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        cfg.node.boot_nonce = (x ^ (x >> 29)) | 1;
        // The simulated cluster exercises design C from the first watermark on (the
        // explicit F-050 transition); `persist`'s unit tests cover the `"HL"` default.
        cfg.mark_slots_from_start = true;
        cfg
    }

    pub fn replica(&self) -> Option<&Replica> {
        self.driver.as_ref().map(HaDriver::replica)
    }

    pub fn alive(&self) -> bool {
        self.driver.is_some()
    }

    fn flush_partial(&mut self, h: &mut History) {
        if let Some((rev, set)) = self.partial.take() {
            h.add(self.id, rev, set);
        }
    }

    fn observe(&mut self, h: &mut History) {
        if self.driver.is_none() {
            return;
        }
        if self.watch.is_none() {
            self.flush_partial(h);
            let m = self.driver.as_ref().map(HaDriver::replica).unwrap().mvcc();
            self.watch = m.subscribe(b"", m.current_revision()).ok();
        }
        let mut closed = false;
        if let Some(w) = self.watch.as_mut() {
            loop {
                match w.try_next() {
                    Ok(Some(ev)) => {
                        let (rev, key, val) = match ev {
                            WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => {
                                (entry.mod_rev.get(), entry.key, Some(entry.value))
                            }
                            WatchEvent::Deleted { prev, rev } => (rev.get(), prev.key, None),
                            WatchEvent::Bookmark { .. } => continue,
                        };
                        match self.partial.as_mut() {
                            Some((r, set)) if *r == rev => set.push((key, val)),
                            _ => {
                                if let Some((r, set)) = self.partial.take() {
                                    h.add(self.id, r, set);
                                }
                                self.partial = Some((rev, vec![(key, val)]));
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        closed = true;
                        break;
                    }
                }
            }
        }
        if closed {
            self.watch = None;
            self.flush_partial(h);
        }
    }
}

// ---------------------------------------------------------------------- cluster

pub struct ClusterSpec {
    pub voters: Vec<u64>,
    /// Replicas started with no membership (joining later as learners).
    pub joiners: Vec<u64>,
    pub seed: u64,
    pub min_delay: u64,
    pub max_delay: u64,
    pub disk_latency: (u64, u64),
    /// WAL geometry `(segment_len, slots)` of every replica.
    pub disk: (u64, u32),
    pub tune: fn(&mut HaConfig),
    /// Every replica's snapshot store holds the design-C mark slots ([`SimCkpts::marks`]).
    pub marks: bool,
    /// Clock-rate errors in ppm per replica (absent: the shared, exact clock).
    pub drift_ppm: BTreeMap<u64, i64>,
}

impl ClusterSpec {
    pub fn new(voters: &[u64], seed: u64) -> Self {
        ClusterSpec {
            voters: voters.to_vec(),
            joiners: Vec::new(),
            seed,
            min_delay: 1,
            max_delay: 4,
            disk_latency: (1, 3),
            disk: (256 * 1024, 64),
            tune: |_| {},
            marks: false,
            drift_ppm: BTreeMap::new(),
        }
    }
}

/// Delivery hook: sees every message about to be delivered (after partitions);
/// returning `false` drops it.
pub type Intercept = Box<dyn FnMut(&Message) -> bool>;

pub struct Cluster {
    /// Test hook on delivery ([`Intercept`]).
    pub intercept: Option<Intercept>,
    pub clock: SimClock,
    pub net: SimNetwork<Message>,
    pub faults: Arc<Mutex<NetFaults>>,
    pub nodes: BTreeMap<u64, SimNode>,
    pub rng: DstRng,
    pub now: u64,
    pub responses: Vec<(u64, ReqId, Response)>,
    pub history: History,
    leaders: BTreeMap<u64, u64>,
    pub violations: Vec<String>,
    /// Raft-level invariants checked after every message, disk completion and poll.
    pub audit: Option<Audit>,
    size: usize,
}

impl Cluster {
    pub fn new(spec: &ClusterSpec) -> Self {
        let mut rng = DstRng::new(spec.seed);
        let max_id = spec
            .voters
            .iter()
            .chain(&spec.joiners)
            .copied()
            .max()
            .unwrap();
        let size = usize::try_from(max_id).unwrap() + 1;
        let net = SimNetwork::new(
            size,
            spec.min_delay,
            spec.max_delay,
            rng.fork(1),
            Trace::new(),
            FaultPlan::none(),
        );
        let faults = Arc::new(Mutex::new(NetFaults {
            rng: rng.fork(2),
            enabled: false,
            drop_pm: 0,
            dup_pm: 0,
            pre_wal_v3: BTreeSet::new(),
        }));
        let clock = SimClock::new(1_000_000_000, 1_700_000_000_000_000_000);
        let mut c = Cluster {
            intercept: None,
            clock,
            net,
            faults,
            nodes: BTreeMap::new(),
            rng,
            now: 0,
            responses: Vec::new(),
            history: History::default(),
            leaders: BTreeMap::new(),
            violations: Vec::new(),
            audit: None,
            size,
        };
        for (&id, voters) in spec
            .voters
            .iter()
            .map(|id| (id, spec.voters.as_slice()))
            .chain(spec.joiners.iter().map(|id| (id, &[][..])))
        {
            let mut cfg = HaConfig::new(CLUSTER, id, voters);
            cfg.node.seed = election_seed(spec.seed, id);
            cfg.max_entry_bytes = 64 << 10;
            (spec.tune)(&mut cfg);
            let node = SimNode {
                id,
                cfg,
                disk: Disk::new(spec.disk.0, spec.disk.1),
                ckpts: SimCkpts {
                    marks: spec.marks,
                    ..SimCkpts::default()
                },
                driver: None,
                wal: None,
                disk_q: VecDeque::new(),
                snap_q: None,
                stall_until: 0,
                disk_latency: spec.disk_latency,
                watch: None,
                partial: None,
                restarts: 0,
                durable_at_crash: None,
                cut_from: BTreeSet::new(),
                drift: spec.drift_ppm.get(&id).map(|&ppm| {
                    let own = SimClock::new(1_000_000_000, 1_700_000_000_000_000_000);
                    (own, ppm)
                }),
                lying_disk: None,
            };
            c.nodes.insert(id, node);
            c.start(id);
        }
        c
    }

    fn transport(&self, id: u64) -> SimTransport {
        SimTransport {
            net: self.net.clone(),
            me: usize::try_from(id).unwrap(),
            nodes: self.size,
            faults: Arc::clone(&self.faults),
        }
    }

    /// (Re)opens replica `id` from its disk + snapshots.
    pub fn start(&mut self, id: u64) {
        let t = self.transport(id);
        let shared = self.clock.clone();
        let n = self.nodes.get_mut(&id).unwrap();
        let clock = n.drift.as_ref().map_or(shared, |(own, _)| own.clone());
        assert!(n.driver.is_none());
        let (replica, wal) = Replica::open(n.boot_cfg(), n.disk.clone(), &mut n.ckpts)
            .unwrap_or_else(|e| panic!("replica {id} failed to reopen: {e}"));
        if let Some((p, term)) = n.durable_at_crash.take() {
            let nd = replica.node();
            let kept = nd.log().last_index() >= p && nd.log().term(p).is_none_or(|t| t == term);
            // Terms never fall along a log, so `(p, term)` extends no log that holds a
            // snapshot entry of a newer term: it was a deposed leader's uncommitted suffix.
            let snap = nd.log().snapshot_index();
            let superseded = nd.log().term(snap).is_some_and(|t| t > term);
            if !kept && snap < p && !superseded {
                self.violations.push(format!(
                    "replica {id} lost durable entries: persisted {p} (term {term}) before the crash, recovered log [{}..={}] term@{p}={:?}",
                    nd.log().first_index(),
                    nd.log().last_index(),
                    nd.log().term(p)
                ));
            }
        }
        n.wal = Some(wal);
        // Opening only rewrites the header of the snapshot it recovered.
        n.ckpts.take_published();
        if let Some(a) = self.audit.as_mut() {
            a.started(id, &replica);
        }
        n.driver = Some(HaDriver::new(replica, t, clock, TICK_MS));
    }

    /// Checks the Raft-level invariants from now on ([`Audit`]).
    pub fn enable_audit(&mut self, traced: bool) {
        let ids: Vec<u64> = self.nodes.keys().copied().collect();
        let mut a = Audit::new(&ids, traced);
        for n in self.nodes.values() {
            if let Some(r) = n.replica() {
                a.started(n.id, r);
            }
        }
        self.audit = Some(a);
    }

    /// Replaces stopped replica `id`'s WAL disk and snapshot store (an offline seed or
    /// restore): its pre-crash durability no longer applies.
    pub fn replace_storage(&mut self, id: u64, ckpts: SimCkpts, disk: Disk) {
        let n = self.nodes.get_mut(&id).unwrap();
        assert!(n.driver.is_none(), "replica {id} must be stopped");
        n.ckpts = ckpts;
        n.disk = disk;
        n.durable_at_crash = None;
    }

    /// Power cut: everything not yet durable is lost.
    pub fn crash(&mut self, id: u64) {
        if let Some(a) = self.audit.as_mut() {
            a.crashed(id);
        }
        let n = self.nodes.get_mut(&id).unwrap();
        n.durable_at_crash = n.replica().map(|r| {
            let p = r.node().persisted();
            (p, r.node().log().term(p).unwrap_or(0))
        });
        n.driver = None;
        n.wal = None;
        n.disk_q.clear();
        n.snap_q = None;
        n.watch = None;
        n.restarts += 1;
        if let Some((disk, ckpts)) = n.lying_disk.as_ref().and_then(|l| l.flushed.as_ref()) {
            n.disk = disk.fork();
            n.ckpts.inner = ckpts.clone();
            // The client-visible checks must find the loss, not this harness shortcut.
            n.durable_at_crash = None;
        }
        let h = &mut self.history;
        n.flush_partial(h);
    }

    pub fn alive(&self) -> Vec<u64> {
        self.nodes
            .values()
            .filter(|n| n.alive())
            .map(|n| n.id)
            .collect()
    }

    pub fn replica(&self, id: u64) -> Option<&Replica> {
        self.nodes.get(&id).and_then(SimNode::replica)
    }

    pub fn replica_mut(&mut self, id: u64) -> Option<&mut Replica> {
        self.nodes
            .get_mut(&id)
            .and_then(|n| n.driver.as_mut())
            .map(HaDriver::replica_mut)
    }

    /// Reads the raw on-disk snapshot bytes for replica `id`'s latest snapshot.
    pub fn latest_snapshot_bytes(&mut self, id: u64) -> Option<Vec<u8>> {
        let n = self.nodes.get_mut(&id)?;
        let idx = n.replica()?.latest_snapshot()?.index;
        n.ckpts.read(idx, u64::MAX).ok()
    }

    /// Loads replica `id`'s latest snapshot in wire form on demand.
    pub fn load_latest_wire_snapshot(
        &mut self,
        id: u64,
    ) -> Option<Arc<rk_raft_store::ha::snapshot::SnapshotBlob>> {
        let n = self.nodes.get_mut(&id)?;
        let r = n.driver.as_ref()?.replica();
        r.load_latest_wire_snapshot(&mut n.ckpts).ok().flatten()
    }

    /// The live leader with the highest term.
    pub fn leader(&self) -> Option<u64> {
        self.nodes
            .values()
            .filter_map(|n| {
                let r = n.replica()?;
                (r.node().role() == Role::Leader).then(|| (r.node().term(), n.id))
            })
            .max()
            .map(|(_, id)| id)
    }

    pub fn submit(&mut self, id: u64, req_id: ReqId, req: Request) -> bool {
        match self.nodes.get_mut(&id).and_then(|n| n.driver.as_mut()) {
            Some(d) => {
                d.submit(req_id, req);
                if let Some(a) = self.audit.as_mut() {
                    a.observe(id, d.replica());
                }
                true
            }
            None => false,
        }
    }

    /// Delivers `m` to `m.to` now (a replayed or forged frame), bypassing the network
    /// and the [`Intercept`]; `false` when that replica is down.
    pub fn inject(&mut self, m: Message) -> bool {
        let to = m.to;
        match self.nodes.get_mut(&to).and_then(|n| n.driver.as_mut()) {
            Some(d) => {
                d.on_message(m);
                if let Some(a) = self.audit.as_mut() {
                    a.observe(to, d.replica());
                }
                true
            }
            None => false,
        }
    }

    pub fn set_net_faults(&self, enabled: bool, drop_pm: u64, dup_pm: u64) {
        let mut f = self.faults.lock().unwrap();
        f.enabled = enabled;
        f.drop_pm = drop_pm;
        f.dup_pm = dup_pm;
    }

    /// One millisecond of simulated time.
    pub fn step(&mut self) {
        self.now += 1;
        self.clock.advance(1_000_000);
        for (own, ppm) in self.nodes.values().filter_map(|n| n.drift.as_ref()) {
            own.advance((1_000_000 + ppm).unsigned_abs());
        }
        self.net.tick();
        let ids: Vec<u64> = self.nodes.keys().copied().collect();
        for id in ids {
            self.step_node(id);
        }
        // Leader progress never runs ahead of a same-term follower's log.
        let mut found = Vec::new();
        if let Some(l) = self.leader().and_then(|l| self.replica(l)) {
            for n in self.nodes.values() {
                let Some(f) = n.replica() else { continue };
                if f.node().id() == l.node().id() || f.node().term() != l.node().term() {
                    continue;
                }
                if let Some(m) = l.node().match_index(n.id) {
                    if m > f.node().log().last_index() && self.violations.len() < 4 {
                        found.push(format!(
                            "t={} leader {} believes replica {} matches {m}, its log ends at {}:\n    {}",
                            self.now,
                            l.node().id(),
                            n.id,
                            f.node().log().last_index(),
                            self.describe()
                        ));
                    }
                }
            }
        }
        self.violations.extend(found);
        // Election safety: one leader per term, ever.
        for n in self.nodes.values() {
            let Some(r) = n.replica() else { continue };
            if r.node().role() == Role::Leader {
                let term = r.node().term();
                match self.leaders.get(&term) {
                    Some(&l) if l != n.id => self.violations.push(format!(
                        "split brain: replicas {l} and {} both lead term {term}",
                        n.id
                    )),
                    Some(_) => {}
                    None => {
                        self.leaders.insert(term, n.id);
                    }
                }
            }
        }
    }

    /// Cuts every link between `a` and `b` (both directions).
    pub fn partition(&mut self, a: &[u64], b: &[u64]) {
        for (x, y) in [(a, b), (b, a)] {
            for id in x {
                self.nodes.get_mut(id).unwrap().cut_from.extend(y);
            }
        }
    }

    /// Restores every link.
    pub fn heal(&mut self) {
        for n in self.nodes.values_mut() {
            n.cut_from.clear();
        }
    }

    fn step_node(&mut self, id: u64) {
        let now = self.now;
        let idx = usize::try_from(id).unwrap();
        let n = self.nodes.get_mut(&id).unwrap();
        let Some(d) = n.driver.as_mut() else {
            while self.net.recv(idx).is_some() {}
            return;
        };
        while let Some((_, m)) = self.net.recv(idx) {
            if n.cut_from.contains(&m.from) {
                continue;
            }
            if let Some(hook) = self.intercept.as_mut() {
                if !hook(&m) {
                    continue;
                }
            }
            if let Some(a) = self.audit.as_mut() {
                a.delivered(&m);
            }
            d.on_message(m);
            if let Some(a) = self.audit.as_mut() {
                a.observe(id, d.replica());
            }
        }
        if let Some(l) = n.lying_disk.as_mut() {
            if l.flushed.is_none() || now.is_multiple_of(l.every_ms) {
                l.flushed = Some((n.disk.fork(), n.ckpts.inner.clone()));
            }
        }
        let wal = n.wal.as_mut().unwrap();
        let superseded = superseded_jobs(n.disk_q.iter().map(|(_, j)| j));
        n.disk_q.drain(..superseded);
        if let Some(a) = self.audit.as_mut() {
            a.superseded(id, superseded);
        }
        while now >= n.stall_until && n.disk_q.front().is_some_and(|(due, _)| *due <= now) {
            let (due, job) = n.disk_q.pop_front().unwrap();
            // Sidecar hard state → WAL → sidecar watermark, then report (production order).
            match wal.persist(&job, &mut n.ckpts) {
                Ok(done) => {
                    if let Some(a) = self.audit.as_mut() {
                        a.flushed(id);
                    }
                    d.on_persisted(Ok(done));
                    if let Some(a) = self.audit.as_mut() {
                        a.observe(id, d.replica());
                    }
                }
                Err(PersistFailure::RingFull) => {
                    n.disk_q.push_front((due, job));
                    d.on_persisted(Err(PersistFailure::RingFull));
                    break;
                }
                Err(fatal) => {
                    self.violations
                        .push(format!("replica {id}: fatal WAL failure {fatal:?}"));
                    d.on_persisted(Err(fatal));
                    n.disk_q.clear();
                    break;
                }
            }
        }
        // Idle WAL next-slot preparation, one bounded step per idle millisecond (the
        // production writer's idle loop).
        if n.disk_q.is_empty() && now >= n.stall_until && wal.needs_prepare() {
            if let Err(e) = wal.prepare_step() {
                self.violations
                    .push(format!("replica {id}: WAL slot preparation failed: {e}"));
            }
        }
        if n.snap_q.as_ref().is_some_and(|(due, _)| *due <= now) {
            let (_, task) = n.snap_q.take().unwrap();
            d.on_snapshot_done(task.run(&mut n.ckpts));
        }
        let own = n.ckpts.take_published();
        let ready = d.poll(&mut n.ckpts).ready;
        let polled = n.ckpts.take_published();
        if let Some(a) = self.audit.as_mut() {
            for (index, voids_wal) in own.into_iter().chain(polled) {
                a.published(id, index, voids_wal, d.replica());
            }
            a.observe(id, d.replica());
            a.cut(id, ready.persist.len());
        }
        // Floor before the new jobs, exactly like the production event loop.
        if let Some(f) = ready.wal_floor {
            if let Err(e) = wal.advance_floor(f) {
                self.violations
                    .push(format!("replica {id}: WAL floor {f} refused: {e}"));
            }
        }
        for job in ready.persist {
            let lat = self.rng.gen_range(n.disk_latency.0..n.disk_latency.1 + 1);
            let after = n.disk_q.back().map_or(now, |(d, _)| *d).max(now);
            n.disk_q.push_back((after + lat, job));
        }
        if let Some(task) = ready.snapshot {
            n.snap_q = Some((now + 2, task));
        }
        for (rid, resp) in ready.responses {
            self.responses.push((id, rid, resp));
        }
        n.observe(&mut self.history);
    }

    pub fn run(&mut self, steps: u64) {
        for _ in 0..steps {
            self.step();
        }
    }

    /// Steps until `pred` holds (checked every step); `false` on timeout.
    pub fn run_until(&mut self, max_steps: u64, mut pred: impl FnMut(&Cluster) -> bool) -> bool {
        for _ in 0..max_steps {
            if pred(self) {
                return true;
            }
            self.step();
        }
        pred(self)
    }

    /// Runs until a request's answer arrives (removing it from `responses`).
    pub fn await_response(&mut self, req_id: ReqId, max_steps: u64) -> Option<Response> {
        for _ in 0..max_steps {
            if let Some(pos) = self.responses.iter().position(|(_, r, _)| *r == req_id) {
                return Some(self.responses.swap_remove(pos).2);
            }
            self.step();
        }
        None
    }

    pub fn wait_leader(&mut self, max_steps: u64) -> u64 {
        assert!(
            self.run_until(max_steps, |c| c.leader().is_some_and(|l| c
                .replica(l)
                .is_some_and(
                    |r| r.node().can_propose() && r.applied() >= r.node().term_start()
                ))),
            "no leader elected within {max_steps} ms"
        );
        self.leader().unwrap()
    }

    /// `true` when every live replica applied the same index as the leader's commit.
    pub fn converged(&self) -> bool {
        let Some(l) = self.leader() else {
            return false;
        };
        let Some(commit) = self.replica(l).map(|r| r.node().commit()) else {
            return false;
        };
        let members = self.replica(l).unwrap().node().membership().clone();
        self.nodes
            .values()
            .filter(|n| members.contains(n.id))
            .all(|n| {
                n.replica().is_some_and(|r| {
                    r.applied() == commit && r.node().commit() == commit && r.node().leader() == l
                })
            })
    }

    pub fn flush_history(&mut self) {
        let ids: Vec<u64> = self.nodes.keys().copied().collect();
        for id in ids {
            let n = self.nodes.get_mut(&id).unwrap();
            n.observe(&mut self.history);
            n.flush_partial(&mut self.history);
        }
    }
}

/// A one-shot request helper: submits to `node`, waits for the answer.
pub fn call(
    c: &mut Cluster,
    node: u64,
    req: Request,
    next_id: &mut ReqId,
    max_steps: u64,
) -> Option<Response> {
    *next_id += 1;
    let id = *next_id;
    if !c.submit(node, id, req) {
        return None;
    }
    c.await_response(id, max_steps)
}

impl Cluster {
    /// One line per replica for failure messages.
    pub fn describe(&self) -> String {
        let leader = self.leader().and_then(|l| self.replica(l));
        self.nodes
            .values()
            .map(|n| match n.replica() {
                None => format!("{}: down", n.id),
                Some(r) => {
                    let nd = r.node();
                    format!(
                        "{}: restarts{} {:?} t{} lead{} commit{} applied{} persisted{} log[{}..={}] snap{} poisoned{} diskq{} stall{} installing{} pr{:?} active{} stats{:?}",
                        n.id,
                        n.restarts,
                        nd.role(),
                        nd.term(),
                        nd.leader(),
                        nd.commit(),
                        r.applied(),
                        nd.persisted(),
                        nd.log().first_index(),
                        nd.log().last_index(),
                        r.latest_snapshot().map_or(0, |b| b.index),
                        r.is_poisoned(),
                        n.disk_q.len(),
                        n.stall_until,
                        nd.installing_snapshot(),
                        leader.and_then(|l| l.node().progress(n.id)),
                        leader.is_some_and(|l| l.node().recently_active(n.id)),
                        r.stats(),
                    )
                }
            })
            .collect::<Vec<_>>()
            .join("\n    ")
    }
}
