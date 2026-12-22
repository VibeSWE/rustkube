//! A harsher fault schedule than [`crate::dst`], and proof that the checks can fail.
//!
//! Every seed fixes its own cluster ([`Plan::from_seed`]): 3 or 5 voters, spare replicas for
//! membership changes, clocks that run up to 10 % fast or slow, write forwarding, and a
//! rolling-upgrade mix of replicas without WAL v3. The schedule adds to partitions,
//! crashes, message faults and fsync stalls:
//!
//! * single broken links (one or both directions) and the bridge pattern: a leader reaches a
//!   bare quorum, then exactly those followers restart within milliseconds and it may lose
//!   them too, just when the replicas it lost want an election. Writes may pause meanwhile:
//!   under load the lost replicas fall behind and cannot win;
//! * restarts faster than an election timeout, and whole-cluster power loss;
//! * leadership transfer, and learners added, promoted and removed under load;
//! * snapshot stores that fail reads, listing, publishing or pruning, before or after the
//!   rename.
//!
//! [`crate::audit`] checks the Raft-level invariants after every event; the client-visible
//! checks are the ones of [`crate::dst`].
//!
//! [`Planted`] faults are bugs a correct checker must report: a disk that lies about
//! `fsync`, a voter that votes twice, a voter that ignores the log comparison, and lease
//! reads without restart fencing (why [`NodeConfig::lease_read`] is off by default: old and new leader hold a
//! lease at once). The
//! `planted_*` tests fail when a bug goes unnoticed.
//!
//! [`NodeConfig::lease_read`]: rk_raft_store::ha::NodeConfig::lease_read

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rk_dst::DstRng;
use rk_raft_store::ha::{ConfChange, HaConfig, Message, MsgBody, Request, TRANSFER_TO_BEST};

use crate::dst::{SeedReport, Workload, settle_and_check};
use crate::sim::{Cluster, ClusterSpec, LyingDisk, TICK_MS};

const CHAOS_MS: u64 = 6_000;
/// Request ids of the nemesis' own requests (their answers are not part of the workload).
const ADMIN_REQ: u64 = 1 << 62;

/// A deliberately broken component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Planted {
    /// Disks report a flush up to 400 ms before it happens; power cuts reveal it.
    LyingDisk,
    /// A voter that already voted grants its vote again in the same term.
    DoubleVote,
    /// A voter grants candidates whose log is behind its own.
    StaleLogVote,
    /// Leader-lease reads although a restarted follower forgets the lease it granted.
    UnfencedLease,
}

/// Everything about a run that its seed decides.
#[derive(Debug)]
struct Plan {
    voters: u64,
    spares: u64,
    reconfigure: bool,
    snapshot_faults: bool,
    forward: bool,
    drift: bool,
    pre_v3: bool,
    planted: Option<Planted>,
}

impl Plan {
    fn from_seed(rng: &mut DstRng, planted: Option<Planted>) -> Self {
        let reconfigure = rng.gen_bool();
        Plan {
            voters: if rng.chance(2, 3) { 3 } else { 5 },
            spares: if reconfigure { 2 } else { 0 },
            reconfigure,
            snapshot_faults: rng.chance(2, 3),
            forward: rng.gen_bool(),
            drift: rng.chance(2, 3),
            pre_v3: rng.chance(1, 3),
            planted,
        }
    }

    /// A plain 3- or 5-voter cluster that keeps its whole log: what the formal model covers.
    fn traced(rng: &mut DstRng, planted: Option<Planted>) -> Self {
        Plan {
            voters: if rng.gen_bool() { 3 } else { 5 },
            spares: 0,
            reconfigure: false,
            snapshot_faults: false,
            forward: false,
            drift: rng.gen_bool(),
            pre_v3: false,
            planted,
        }
    }
}

fn tune(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = 300;
    cfg.log_retain_entries = 64;
    cfg.node.snapshot_chunk_bytes = 2048;
    cfg.node.max_append_entries = 64;
}

fn tune_forward(cfg: &mut HaConfig) {
    tune(cfg);
    cfg.forward_writes = true;
}

/// Like production, the lease outlasts many round trips: long enough for a new leader to be
/// elected and to commit while the old one still trusts its lease.
fn tune_lease(cfg: &mut HaConfig) {
    tune(cfg);
    cfg.node.election_ticks = 40;
    cfg.node.lease_read = true;
}

/// The planted voters answer real votes: pre-votes would hide them behind honest refusals.
fn tune_no_pre_vote(cfg: &mut HaConfig) {
    tune(cfg);
    cfg.node.pre_vote = false;
}

fn keep_log(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = u64::MAX;
    cfg.checkpoint_every_bytes = u64::MAX;
}

fn tune_traced(cfg: &mut HaConfig) {
    tune(cfg);
    keep_log(cfg);
}

fn tune_traced_no_pre_vote(cfg: &mut HaConfig) {
    tune_no_pre_vote(cfg);
    keep_log(cfg);
}

/// How often each fault was injected.
#[derive(Clone, Copy, Debug, Default)]
pub struct Faults {
    pub partitions: u64,
    pub links: u64,
    pub bridges: u64,
    pub crashes: u64,
    pub power_losses: u64,
    pub stalls: u64,
    pub transfers: u64,
    pub conf_changes: u64,
    pub snapshot_faults: u64,
    pub stopped_replicas: u64,
}

impl Faults {
    fn rows(&self) -> [(&'static str, u64); 10] {
        [
            ("partitions", self.partitions),
            ("broken_links", self.links),
            ("bridge_restarts", self.bridges),
            ("crashes", self.crashes),
            ("cluster_power_losses", self.power_losses),
            ("fsync_stalls", self.stalls),
            ("leader_transfers", self.transfers),
            ("membership_changes", self.conf_changes),
            ("snapshot_store_faults", self.snapshot_faults),
            ("replicas_stopped_by_faults", self.stopped_replicas),
        ]
    }

    fn add(&mut self, o: &Faults) {
        self.partitions += o.partitions;
        self.links += o.links;
        self.bridges += o.bridges;
        self.crashes += o.crashes;
        self.power_losses += o.power_losses;
        self.stalls += o.stalls;
        self.transfers += o.transfers;
        self.conf_changes += o.conf_changes;
        self.snapshot_faults += o.snapshot_faults;
        self.stopped_replicas += o.stopped_replicas;
    }
}

type Links = Vec<(usize, usize)>;

/// The leader keeps only `bridges`, which then restart at once.
struct Bridge {
    leader: u64,
    lost: Vec<u64>,
    bridges: Vec<u64>,
    cut_at: u64,
    bounce_at: u64,
}

struct Nemesis {
    plan: Plan,
    /// Cut links and when each group heals.
    cuts: Vec<(u64, Links)>,
    restart_at: BTreeMap<u64, u64>,
    bridge: Option<Bridge>,
    /// The workload only reads until then.
    quiet_until: u64,
    /// Snapshot-store fault windows.
    ckpt_heal: BTreeMap<u64, u64>,
    next_admin: u64,
    faults: Faults,
}

fn both(a: u64, b: u64) -> Links {
    let (a, b) = (usize::try_from(a).unwrap(), usize::try_from(b).unwrap());
    vec![(a, b), (b, a)]
}

impl Nemesis {
    fn new(plan: Plan) -> Self {
        Nemesis {
            plan,
            cuts: Vec::new(),
            restart_at: BTreeMap::new(),
            bridge: None,
            quiet_until: 0,
            ckpt_heal: BTreeMap::new(),
            next_admin: ADMIN_REQ,
            faults: Faults::default(),
        }
    }

    fn cut(&mut self, c: &Cluster, links: Links, until: u64) {
        for &(a, b) in &links {
            c.net.partition(a, b);
        }
        self.cuts.push((until, links));
    }

    fn crash(&mut self, c: &mut Cluster, w: &mut Workload, id: u64, down_ms: u64) {
        if !c.nodes[&id].alive() {
            return;
        }
        c.crash(id);
        w.forget_node(id);
        self.clear_ckpt_faults(c, id);
        self.restart_at.insert(id, c.now + down_ms);
    }

    fn clear_ckpt_faults(&mut self, c: &mut Cluster, id: u64) {
        self.ckpt_heal.remove(&id);
        let k = &mut c.nodes.get_mut(&id).unwrap().ckpts;
        k.fail_snapshot_reads = false;
        k.fail_remove = false;
        k.fail_list = false;
        k.ambiguous_publish = false;
        k.fail_publish = false;
    }

    fn admin(&mut self, c: &mut Cluster, to: u64, req: Request) {
        self.next_admin += 1;
        c.submit(to, self.next_admin, req);
    }

    fn expire(&mut self, c: &mut Cluster) {
        let now = c.now;
        let (due, rest): (Vec<_>, Vec<_>) = core::mem::take(&mut self.cuts)
            .into_iter()
            .partition(|(t, _)| *t <= now);
        self.cuts = rest;
        for (a, b) in due.into_iter().flat_map(|(_, l)| l) {
            // Another group may still hold this link down.
            if !self.cuts.iter().any(|(_, l)| l.contains(&(a, b))) {
                c.net.heal(a, b);
            }
        }
        let due: Vec<u64> = self
            .restart_at
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            self.restart_at.remove(&id);
            c.start(id);
        }
        let due: Vec<u64> = self
            .ckpt_heal
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            self.clear_ckpt_faults(c, id);
        }
    }

    fn step(&mut self, c: &mut Cluster, w: &mut Workload) {
        self.expire(c);
        let now = c.now;
        // A replica that stopped on a storage error is restarted by its supervisor.
        for id in c.alive() {
            if c.replica(id)
                .is_some_and(rk_raft_store::ha::Replica::is_poisoned)
            {
                self.faults.stopped_replicas += 1;
                let down = c.rng.gen_range(100..500);
                self.crash(c, w, id, down);
            }
        }
        if let Some(b) = self.bridge.as_ref().filter(|b| b.cut_at == now) {
            let links = b.lost.iter().flat_map(|&x| both(b.leader, x)).collect();
            let until = b.bounce_at + c.rng.gen_range(50..400);
            self.cut(c, links, until);
        }
        if let Some(b) = self.bridge.take_if(|b| b.bounce_at <= now) {
            if self.hunts_leases() || c.rng.gen_bool() {
                let links = b.bridges.iter().flat_map(|&x| both(b.leader, x)).collect();
                let until = now + c.rng.gen_range(50..400);
                self.cut(c, links, until);
            }
            for id in b.bridges {
                let down = c.rng.gen_range(1..20);
                self.crash(c, w, id, down);
            }
        }
        let ids: Vec<u64> = c.nodes.keys().copied().collect();
        self.break_network(c, &ids);
        let max_down = usize::try_from((self.plan.voters - 1) / 2).unwrap();
        if self.restart_at.len() < max_down && c.rng.chance(1, 700) {
            let victim = if c.rng.gen_bool() {
                c.leader()
            } else {
                c.rng.choose(&c.alive()).copied()
            };
            let down = if c.rng.gen_bool() {
                c.rng.gen_range(1..40)
            } else {
                c.rng.gen_range(50..1200)
            };
            if let Some(v) = victim {
                self.faults.crashes += 1;
                self.crash(c, w, v, down);
            }
        }
        if c.rng.chance(1, 5_000) {
            self.faults.power_losses += 1;
            for id in c.alive() {
                let down = c.rng.gen_range(1..300);
                self.crash(c, w, id, down);
            }
        }
        if c.rng.chance(1, 1_200) {
            self.faults.stalls += 1;
            let v = *c.rng.choose(&ids).unwrap();
            let until = now + c.rng.gen_range(50..600);
            c.nodes.get_mut(&v).unwrap().stall_until = until;
        }
        self.administer(c);
        if self.plan.snapshot_faults && c.rng.chance(1, 600) {
            self.break_snapshots(c);
        }
    }

    fn hunts_leases(&self) -> bool {
        self.plan.planted == Some(Planted::UnfencedLease)
    }

    fn break_network(&mut self, c: &mut Cluster, ids: &[u64]) {
        let now = c.now;
        if self.cuts.len() < 2 && c.rng.chance(1, 900) {
            self.faults.partitions += 1;
            let mut shuffled = ids.to_vec();
            c.rng.shuffle(&mut shuffled);
            let one_way = c.rng.chance(1, 3);
            let split = if c.rng.gen_bool() {
                1
            } else {
                1 + c.rng.gen_index(shuffled.len() - 1)
            };
            if let Some(l) = c.leader().filter(|_| split == 1 && c.rng.gen_bool()) {
                let at = shuffled.iter().position(|&x| x == l).unwrap();
                shuffled.swap(0, at);
            }
            let (x, y) = shuffled.split_at(split);
            let mut links = Links::new();
            for &a in x {
                for &b in y {
                    let two = both(a, b);
                    links.extend(if one_way { &two[1..] } else { &two[..] });
                }
            }
            let until = now + c.rng.gen_range(100..1500);
            self.cut(c, links, until);
        }
        if self.cuts.len() < 3 && c.rng.chance(1, 500) {
            self.faults.links += 1;
            let mut pair = ids.to_vec();
            c.rng.shuffle(&mut pair);
            let mut links = both(pair[0], pair[1]);
            links.truncate(if c.rng.gen_bool() { 1 } else { 2 });
            let until = now + c.rng.gen_range(50..2000);
            self.cut(c, links, until);
        }
        let leader = c.leader();
        let odds = if self.hunts_leases() { 150 } else { 1_500 };
        if let Some(l) = leader.filter(|_| self.bridge.is_none() && c.rng.chance(1, odds)) {
            self.faults.bridges += 1;
            let voters = c.replica(l).unwrap().node().membership().voters();
            let quorum = voters.len() / 2 + 1;
            let mut lost: Vec<u64> = voters.iter().copied().filter(|&x| x != l).collect();
            c.rng.shuffle(&mut lost);
            let bridges = lost.split_off(lost.len() - (quorum - 1).min(lost.len()));
            let election_ms = u64::from(c.nodes[&l].cfg.node.election_ticks) * TICK_MS;
            let cut_at = now + 100;
            let bounce_at = cut_at + c.rng.gen_range(election_ms * 4 / 5..election_ms * 13 / 5);
            if self.hunts_leases() || c.rng.gen_bool() {
                self.quiet_until = bounce_at + 40;
            }
            self.bridge = Some(Bridge {
                leader: l,
                lost,
                bridges,
                cut_at,
                bounce_at,
            });
        }
    }

    fn administer(&mut self, c: &mut Cluster) {
        let Some(l) = c.leader() else { return };
        if c.rng.chance(1, 1_500) {
            self.faults.transfers += 1;
            self.admin(c, l, Request::Transfer(TRANSFER_TO_BEST));
        }
        if !self.plan.reconfigure || !c.rng.chance(1, 250) {
            return;
        }
        let m = c.replica(l).unwrap().node().membership().clone();
        let absent = c.nodes.keys().copied().find(|&id| !m.contains(id));
        let change = match (absent, m.learners().first().copied()) {
            (_, Some(x)) if c.rng.chance(3, 4) => ConfChange::PromoteLearner(x),
            (Some(x), _) if c.rng.gen_bool() => ConfChange::AddLearner(x),
            _ if m.voters().len() > 2 => {
                let voters = m.voters().to_vec();
                ConfChange::RemoveMember(*c.rng.choose(&voters).unwrap())
            }
            _ => return,
        };
        self.faults.conf_changes += 1;
        self.admin(
            c,
            l,
            Request::Conf {
                change,
                force: false,
            },
        );
    }

    fn break_snapshots(&mut self, c: &mut Cluster) {
        let Some(id) = c.rng.choose(&c.alive()).copied() else {
            return;
        };
        self.faults.snapshot_faults += 1;
        let kind = c.rng.gen_range(0..5);
        let until = c.now + c.rng.gen_range(50..900);
        let k = &mut c.nodes.get_mut(&id).unwrap().ckpts;
        match kind {
            0 => k.fail_snapshot_reads = true,
            1 => k.fail_remove = true,
            2 => k.fail_list = true,
            3 => k.ambiguous_publish = true,
            _ => k.fail_publish = true,
        }
        self.ckpt_heal.insert(id, until);
    }
}

/// Refused votes seen on delivery, for the planted voters to turn into grants.
type Refusals = Rc<RefCell<Vec<Message>>>;

/// The grant a broken voter sends instead of refusal `m` (`None`: it refuses honestly).
fn forged_grant(c: &Cluster, planted: Planted, mut m: Message) -> Option<Message> {
    let voter = c.replica(m.from)?.node();
    if voter.term() != m.term {
        return None;
    }
    let vote = voter.hard_state().vote;
    let wrong = match planted {
        // It still refuses a candidate whose log is behind its own.
        Planted::DoubleVote => {
            let candidate = c.replica(m.to)?.node();
            vote != 0 && vote != m.to && candidate.last_mark() >= voter.last_mark()
        }
        Planted::StaleLogVote => vote == 0 && voter.leader() == 0,
        Planted::LyingDisk | Planted::UnfencedLease => false,
    };
    m.body = MsgBody::VoteResp {
        pre: false,
        granted: true,
    };
    wrong.then_some(m)
}

struct Outcome {
    result: Result<SeedReport, String>,
    faults: Faults,
    commits: u64,
    trace: Option<String>,
}

fn run(seed: u64, planted: Option<Planted>, traced: bool, chaos_ms: u64) -> Outcome {
    let mut rng = DstRng::new(seed ^ 0x6e65_6d65_7369_7300);
    let plan = if traced {
        Plan::traced(&mut rng, planted)
    } else {
        Plan::from_seed(&mut rng, planted)
    };
    let voters: Vec<u64> = (1..=plan.voters).collect();
    let mut spec = ClusterSpec::new(&voters, seed);
    spec.joiners = (plan.voters + 1..=plan.voters + plan.spares).collect();
    spec.max_delay = 1 + rng.gen_range(2..12);
    let votes = matches!(planted, Some(Planted::DoubleVote | Planted::StaleLogVote));
    spec.tune = match (traced, planted) {
        (true, _) if votes => tune_traced_no_pre_vote,
        (true, _) => tune_traced,
        (false, _) if votes => tune_no_pre_vote,
        (false, Some(Planted::UnfencedLease)) => tune_lease,
        (false, _) if plan.forward => tune_forward,
        (false, _) => tune,
    };
    if plan.drift {
        for id in voters.iter().chain(&spec.joiners) {
            let ppm = i64::try_from(rng.gen_range(0..200_001)).unwrap() - 100_000;
            spec.drift_ppm.insert(*id, ppm);
        }
    }
    let mut c = Cluster::new(&spec);
    c.enable_audit(traced);
    if plan.pre_v3 {
        let old: Vec<u64> = c.nodes.keys().copied().filter(|_| rng.gen_bool()).collect();
        c.faults.lock().unwrap().pre_wal_v3.extend(old);
    }
    if planted == Some(Planted::LyingDisk) {
        for n in c.nodes.values_mut() {
            n.lying_disk = Some(LyingDisk::new(400));
        }
    }
    let refusals = Refusals::default();
    if votes {
        let seen = Rc::clone(&refusals);
        c.intercept = Some(Box::new(move |m| {
            if let MsgBody::VoteResp {
                pre: false,
                granted: false,
            } = m.body
            {
                seen.borrow_mut().push(m.clone());
            }
            true
        }));
    }
    let mut w = Workload::open_loop(plan.forward);
    c.set_net_faults(true, 30, 20);
    let mut nemesis = Nemesis::new(plan);
    for t in 0..chaos_ms {
        nemesis.step(&mut c, &mut w);
        if t == chaos_ms / 2 {
            // The rolling upgrade finishes.
            c.faults.lock().unwrap().pre_wal_v3.clear();
        }
        w.reads_only = c.now < nemesis.quiet_until;
        if w.has_room() && !c.alive().is_empty() && c.rng.chance(1, 2) {
            w.issue(&mut c);
        }
        c.step();
        for m in refusals.take() {
            if let Some(m) = planted.and_then(|p| forged_grant(&c, p, m)) {
                c.inject(m);
            }
        }
        w.collect(&mut c);
        if planted.is_some() && !(c.violations.is_empty() && bad(&c).is_none()) {
            break;
        }
    }
    let result = match bad(&c).filter(|_| planted.is_some()) {
        // A cluster that already broke Raft may panic or hang while it settles.
        Some(v) => Err(v),
        None => {
            let ids: Vec<u64> = c.nodes.keys().copied().collect();
            for id in ids {
                nemesis.clear_ckpt_faults(&mut c, id);
                // Its supervisor restarts it, as during the schedule; settling starts it.
                if c.replica(id)
                    .is_some_and(rk_raft_store::ha::Replica::is_poisoned)
                {
                    c.crash(id);
                    w.forget_node(id);
                }
            }
            settle_and_check(&mut c, &mut w)
        }
    };
    let audit = c.audit.take().unwrap();
    Outcome {
        result,
        faults: nemesis.faults,
        commits: audit.commits,
        trace: audit.trace,
    }
}

/// The first Raft-level violation recorded so far.
fn bad(c: &Cluster) -> Option<String> {
    let a = c.audit.as_ref()?;
    a.violations.first().or(c.violations.first()).cloned()
}

fn replay(seed: u64) -> String {
    format!(
        "HA_NEMESIS_ONE={seed:#x} cargo test -p rk-raft-store --test ha_suite nemesis::replay_one_seed_from_env -- --exact --nocapture"
    )
}

fn sweep(base: u64, n: u64) -> String {
    let mut faults = Faults::default();
    let mut ok = 0;
    for seed in base..base + n {
        let o = run(seed, None, false, CHAOS_MS);
        match o.result {
            Ok(r) => ok += r.ok,
            Err(e) => panic!("nemesis seed {seed:#x} failed ({}):\n  {e}", replay(seed)),
        }
        faults.add(&o.faults);
    }
    assert!(ok > n * 100, "workload too thin: {ok} ok ops");
    format!("{n} seeds: {ok} ok ops, {faults:?}")
}

macro_rules! nemesis_sweeps {
    ($($name:ident: $base:expr;)*) => {$(
        #[test]
        fn $name() {
            eprintln!("{}", sweep($base, 10));
        }
    )*};
}

nemesis_sweeps! {
    nemesis_sweep_0: 0x4E00;
    nemesis_sweep_1: 0x4E00_0000;
    nemesis_sweep_2: 0x4E00_0000_0000;
    nemesis_sweep_3: 0x4E00_0000_0000_0000;
}

/// `HA_NEMESIS_ONE=<hex seed>` replays one seed (no-op otherwise).
#[test]
fn replay_one_seed_from_env() {
    let Ok(s) = std::env::var("HA_NEMESIS_ONE") else {
        return;
    };
    let seed = u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    let o = run(seed, None, false, CHAOS_MS);
    eprintln!("{:?}", o.faults);
    if let Err(e) = o.result {
        panic!("nemesis seed {seed:#x}:\n  {e}");
    }
}

/// Seeds campaigns failed on, all fixed: acknowledged entries voided by a late snapshot
/// (`regress_held_snapshot`), a snapshot confirmed before its entries were durable, and a
/// replica the harness left stopped.
const FOUND: [u64; 13] = [
    0xbe_5681_80f0_0bef,
    0xbe_5681_80f0_247f,
    0xbe_5681_80f0_27c0,
    0xbe_5681_80f0_2fa6,
    0xbe_5681_80f0_2fbd,
    0xbe_5681_80f0_31b0,
    0xbe_5681_80f0_3d10,
    0xbe_5ecc_20e0_19bf,
    0xbe_5ecc_20e0_2037,
    0xbe_5ecc_20e0_2391,
    0xbe_5ecc_20e0_2e60,
    0xbe_5ecc_20e0_4004,
    0xbe_5ecc_20e0_597d,
];

#[test]
fn seeds_that_found_a_bug_pass() {
    for seed in FOUND {
        if let Err(e) = run(seed, None, false, CHAOS_MS).result {
            panic!("nemesis seed {seed:#x} failed ({}):\n  {e}", replay(seed));
        }
    }
}

#[test]
fn nemesis_is_deterministic_per_seed() {
    let mut seen = Vec::new();
    for _ in 0..2 {
        let o = run(0xDE7, None, true, 1_500);
        let r = o.result.unwrap();
        seen.push((r.ok, r.uncertain, r.rejected, r.head, o.trace.unwrap()));
    }
    assert!(seen[0] == seen[1], "two runs of one seed differ");
}

/// Runs seeds until the planted bug is reported with one of `symptoms`: `(seeds, report)`.
fn catch(planted: Planted, base: u64, seeds: u64, symptoms: &[&str]) -> (u64, String) {
    for i in 0..seeds {
        if let Err(e) = run(base + i, Some(planted), false, CHAOS_MS).result {
            assert!(
                symptoms.iter().any(|s| e.contains(s)),
                "{planted:?} (seed {:#x}) was reported, but not as {symptoms:?}:\n  {e}",
                base + i
            );
            return (i + 1, e.lines().next().unwrap_or_default().to_owned());
        }
    }
    panic!("{planted:?} survived {seeds} seeds unnoticed");
}

const CONTROLS: [(Planted, &[&str]); 4] = [
    (
        Planted::LyingDisk,
        &[
            "double vote",
            "commit safety",
            "leader completeness",
            "believes replica",
        ],
    ),
    // Two leaders in one term: seen directly, or as two different entries with one term.
    (Planted::DoubleVote, &["split brain", "holds another entry"]),
    (Planted::StaleLogVote, &["leader completeness"]),
    (Planted::UnfencedLease, &["stale read"]),
];

fn planted(i: usize) -> String {
    let (p, symptoms) = CONTROLS[i];
    let (n, e) = catch(p, 0xBAD_0000, 60, symptoms);
    format!("{p:?} caught after {n} seeds: {e}")
}

#[test]
fn planted_lying_disk_is_caught() {
    eprintln!("{}", planted(0));
}

#[test]
fn planted_double_vote_is_caught() {
    eprintln!("{}", planted(1));
}

#[test]
fn planted_stale_log_vote_is_caught() {
    eprintln!("{}", planted(2));
}

#[test]
fn planted_unfenced_lease_read_is_caught() {
    eprintln!("{}", planted(3));
}

fn env(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                write!(out, "\\u{:04x}", u32::from(c)).unwrap();
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Default)]
struct Totals {
    seeds: u64,
    ok: u64,
    uncertain: u64,
    commits: u64,
    elections: u64,
    restarts: u64,
    faults: Faults,
    /// `(seed, first lines)` of failed seeds.
    failures: Vec<(u64, String)>,
}

impl Totals {
    fn add(&mut self, seed: u64, o: Outcome) {
        self.seeds += 1;
        self.commits += o.commits;
        self.faults.add(&o.faults);
        match o.result {
            Ok(r) => {
                self.ok += r.ok;
                self.uncertain += r.uncertain;
                self.elections += r.elections;
                self.restarts += r.restarts;
            }
            Err(e) => self.failures.push((seed, e)),
        }
    }

    fn json(&self, base: u64, secs: u64, controls: &[(Planted, u64, String)]) -> String {
        let faults: Vec<String> = self
            .faults
            .rows()
            .iter()
            .map(|(k, v)| format!("\"{k}\": {v}"))
            .collect();
        let controls: Vec<String> = controls
            .iter()
            .map(|(p, n, e)| {
                format!(
                    "{{\"planted\": \"{p:?}\", \"seeds_until_caught\": {n}, \"reported_as\": {}}}",
                    json_str(e)
                )
            })
            .collect();
        let failures: Vec<String> = self
            .failures
            .iter()
            .map(|(s, e)| {
                format!(
                    "{{\"seed\": \"{s:#x}\", \"replay\": {}, \"error\": {}}}",
                    json_str(&replay(*s)),
                    json_str(e)
                )
            })
            .collect();
        format!(
            "{{\n \"schema\": 1,\n \"passed\": {},\n \"base_seed\": \"{base:#x}\",\n \"wall_seconds\": {secs},\n \"seeds\": {},\n \"simulated_seconds\": {},\n \"acknowledged_ops\": {},\n \"unknown_outcome_ops\": {},\n \"committed_entries\": {},\n \"elections\": {},\n \"restarts\": {},\n \"faults\": {{{}}},\n \"controls\": [{}],\n \"failures\": [{}]\n}}\n",
            self.failures.is_empty() && self.seeds > 0,
            self.seeds,
            self.seeds * CHAOS_MS / 1000,
            self.ok,
            self.uncertain,
            self.commits,
            self.elections,
            self.restarts,
            faults.join(", "),
            controls.join(", "),
            failures.join(", ")
        )
    }
}

/// The CI campaign: fresh seeds on every core for `HA_DST_SECS` seconds, after the planted
/// bugs were caught. `HA_DST_BASE` picks the seeds, `HA_DST_REPORT` receives the JSON
/// report and `HA_RAFT_TRACE_DIR` the traces for the formal model.
#[test]
#[ignore = "a campaign of minutes to hours: ha-3node.yml (raft-dst)"]
fn campaign() {
    let secs = env("HA_DST_SECS").unwrap_or(60);
    // Room for a million seeds between two consecutive bases.
    let base = env("HA_DST_BASE").unwrap_or(0) << 20;
    let controls: Vec<(Planted, u64, String)> = CONTROLS
        .iter()
        .map(|&(p, symptoms)| {
            let (n, e) = catch(p, base, 200, symptoms);
            (p, n, e)
        })
        .collect();
    if let Ok(dir) = std::env::var("HA_RAFT_TRACE_DIR") {
        write_traces(std::path::Path::new(&dir), base);
    }
    let next = AtomicU64::new(base);
    let totals = Mutex::new(Totals::default());
    let start = Instant::now();
    let limit = Duration::from_secs(secs);
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(2, usize::from) {
            s.spawn(|| {
                while start.elapsed() < limit && totals.lock().unwrap().failures.len() < 10 {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    let o = std::panic::catch_unwind(|| run(seed, None, false, CHAOS_MS))
                        .unwrap_or_else(|_| Outcome {
                            result: Err("a replica panicked (see the log)".to_owned()),
                            faults: Faults::default(),
                            commits: 0,
                            trace: None,
                        });
                    totals.lock().unwrap().add(seed, o);
                }
            });
        }
    });
    let t = totals.into_inner().unwrap();
    let json = t.json(base, start.elapsed().as_secs(), &controls);
    eprintln!("{json}");
    if let Ok(path) = std::env::var("HA_DST_REPORT") {
        std::fs::write(path, &json).unwrap();
    }
    assert!(t.failures.is_empty(), "{} seeds failed", t.failures.len());
}

/// `ok-*.trace`: runs the formal model must accept. `bad-*.trace`: runs with a planted bug
/// that broke a Raft invariant, which it must reject.
fn write_traces(dir: &std::path::Path, base: u64) {
    std::fs::create_dir_all(dir).unwrap();
    for seed in base..base + 40 {
        let o = run(seed, None, true, 3_000);
        if let Err(e) = o.result {
            panic!("traced seed {seed:#x} failed:\n  {e}");
        }
        std::fs::write(dir.join(format!("ok-{seed:x}.trace")), o.trace.unwrap()).unwrap();
    }
    for p in [
        Planted::LyingDisk,
        Planted::DoubleVote,
        Planted::StaleLogVote,
    ] {
        let broken = (base..base + 200).filter_map(|seed| {
            let o = run(seed, Some(p), true, CHAOS_MS);
            o.result.is_err().then(|| (seed, o.trace.unwrap()))
        });
        for (seed, trace) in broken.take(5) {
            std::fs::write(dir.join(format!("bad-{p:?}-{seed:x}.trace")), trace).unwrap();
        }
    }
}
