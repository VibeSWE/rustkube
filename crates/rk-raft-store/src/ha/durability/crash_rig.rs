//! VM crash rig behind the three `#[ignore = "gboat crash harness"]` tests of
//! [`super`] (module docs §5). Test-only (`#![cfg(test)]`): production code is untouched.
//! Driven on a disposable VM by `tools/raft-crash-rig/run.sh`; every test is a no-op
//! (it prints `SKIPPED`) unless `RK_CRASH_RIG_DIR` names a scratch directory on a real
//! ext4 / xfs filesystem.
//!
//! * **Child.** A test re-runs its own binary (`current_exe() --exact <test> --ignored`)
//!   with `RK_CRASH_RIG_ROLE=replica`. The child runs ONE real [`HaRaftStore`] over the
//!   production stores (`LinuxDirectStore` WAL + `DirCheckpointStore`) on
//!   `RK_CRASH_RIG_DATA` and talks to the parent over a Unix socket in
//!   `len u32 | tag u8 | body` frames: `M` Raft message, `P` put, `G` get, `T` leadership
//!   transfer, `X` exit; replies `R`, status `S` (every 20 ms). kill -9 hits a real process.
//! * **Hub.** The parent routes every Raft message. Before a message *from* the watched
//!   child is delivered, each new acknowledged mark (`AppendResp`) and each vote it gave
//!   (`VoteResp { granted }`, or its own `Vote` as a candidate) is appended to `acks.log`
//!   and `fdatasync`ed (under power loss also stamped into the dm-log-writes log as mark
//!   `e<seq>`). `Append`s *to* it give the entry term of every acked index. Every
//!   `Append` / `Heartbeat` names its sender the leader of its term: a second leader in a
//!   term, or a second vote of the watched voter in a term, is a violation.
//! * **Kill points** ([`kill9`]). `op`: [`KillWal`] / [`KillCkpts`] wrap the two durable
//!   stores in the child and SIGKILL it right before (or right after) its Nth durable op:
//!   WAL frame / header write, `prepare_for_writes`, sidecar or snapshot publish, remove,
//!   mark-slot write, directory sync, tmp sweep. `strace`: `strace -f -e
//!   inject=SYS:signal=KILL:when=N` for `fdatasync`, `fsync`, `pwrite64` / `pwritev2` and
//!   `renameat` / `renameat2` (strace counts per thread). N = 0, 1, 2, ... until a whole
//!   workload runs without reaching N.
//! * **Checks** after every kill, on a copy of the crashed directory: it opens
//!   (`Replica::open`: crash-only faults never fail closed); `(term, vote)` covers every
//!   logged vote; the watermark and the log tip cover the highest logged ack; a competing
//!   candidate in the vote's term and a candidate behind the ack in the next term are
//!   refused, one ahead is granted. Every `RK_CRASH_RIG_CORRUPT_EVERY`-th (default 3rd)
//!   check also runs [`corruption_suite`] on the crashed directory.
//!
//! Knobs: `RK_CRASH_RIG_MODES` (`op-before,op-after,strace`), `RK_CRASH_RIG_STRACE`
//! (`;`-separated syscall sets), `RK_CRASH_RIG_STRIDE`, `RK_CRASH_RIG_MAX_N`,
//! `RK_CRASH_RIG_SYNC` (`rwf-dsync` default, `odsync`, `direct-fdatasync`, `fdatasync`),
//! `RK_CRASH_RIG_FS`, `RK_CRASH_RIG_MAX_POINTS`, `RK_CRASH_RIG_REPLAY_LOG`,
//! `RK_CRASH_RIG_SOAK_SECS` (600), `RK_CRASH_RIG_SEED`.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::exit,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::needless_pass_by_value
)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rk_store_api::{KvStore, StoreError, TxnOutcome, TxnRequest};
use rk_wal::{
    BlockStore, Geometry, LinuxDirectStore, LinuxStoreConfig, MemStore, SyncChoice, SyncMode,
};

use crate::checkpoint::{
    CheckpointStore, DirCheckpointStore, MARK_FILE_NAME, MARK_SLOT_LEN, MemCheckpointStore,
};
use crate::error::{ErrorKind, Result};
use crate::ha::conf::NodeId;
use crate::ha::driver::RaftTransport;
use crate::ha::msg::{Message, MsgBody};
use crate::ha::node::{LogMark, Role};
use crate::ha::persist::{MARK_SLOT_VERSION, load_hard_state};
use crate::ha::replica::{HaConfig, Replica};
use crate::ha::store::{HaRaftStore, HaStoreConfig, ReadConsistency};
use crate::ha::tls::Inbound;

const ROLE: &str = "RK_CRASH_RIG_ROLE";
const CLUSTER: u64 = 0x00C4_A5E1;
const VOTERS: [NodeId; 3] = [1, 2, 3];
/// The replica the kill -9 and power-loss checks are about (a child process).
const WATCHED: NodeId = 1;
const GEO: Geometry = Geometry {
    segment_len: 1 << 20,
    slots: 4,
};
/// Child-side log of every completed WAL `write_durable` (`slot offset len`): where the
/// corruption suite finds real frames to rot.
const WRITE_LOG: &str = "wal-writes.log";
const ROUNDS: u64 = 3;
const WRITES: u64 = 4;

const OK: u8 = 0;
const ABSENT: u8 = 1;
const RETRY: u8 = 2;
const UNCERTAIN: u8 = 3;
const FAILED: u8 = 4;

// ------------------------------------------------------------------- helpers

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_nanos() as u64)
}

fn xs(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

/// Little-endian `u64` at byte offset `at`.
fn le(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn u64s(v: &[u64]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn run(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|st| st.success())
}

fn sh(cmd: &str, args: &[&str]) {
    assert!(run(cmd, args), "`{cmd} {}` failed", args.join(" "));
}

fn sh_out(cmd: &str, args: &[&str]) -> String {
    let o = Command::new(cmd).args(args).output().unwrap();
    assert!(o.status.success(), "`{cmd} {}` failed", args.join(" "));
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}

fn have(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()))
}

/// The same refusal as `tools/raft-crash-rig/run.sh`, for direct `cargo nextest` runs:
/// kill -9 / fsync storms never run next to K3s etcd (homelab mini PCs, rk-test VMs).
fn refuse_unless_disposable_vm() {
    assert!(
        std::env::var_os("RK_CRASH_RIG_I_AM_A_DISPOSABLE_VM").is_some_and(|v| v == "1"),
        "crash rig: REFUSED: set RK_CRASH_RIG_I_AM_A_DISPOSABLE_VM=1 (disposable VMs only)"
    );
    let host = fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    assert!(
        !host.starts_with("ajs-mini-pc") && !host.starts_with("rk-test-node"),
        "crash rig: REFUSED: hostname {host:?} is a homelab host"
    );
    assert!(
        !Path::new("/var/lib/rancher/k3s").exists(),
        "crash rig: REFUSED: /var/lib/rancher/k3s exists (K3s host)"
    );
}

/// `RK_CRASH_RIG_DIR/<name>`, emptied; `None` (test skipped) when the variable is unset.
fn rig_dir(name: &str) -> Option<PathBuf> {
    let Some(base) = std::env::var_os("RK_CRASH_RIG_DIR") else {
        eprintln!(
            "crash rig: RK_CRASH_RIG_DIR unset: SKIPPED (VM only: tools/raft-crash-rig/run.sh)"
        );
        return None;
    };
    refuse_unless_disposable_vm();
    let d = PathBuf::from(base).join(name);
    drop(fs::remove_dir_all(&d));
    fs::create_dir_all(&d).unwrap();
    Some(d)
}

/// Copies a replica directory (the crash image a kill -9 leaves is the page cache).
fn copy_tree(src: &Path, dst: &Path) {
    drop(fs::remove_dir_all(dst));
    fs::create_dir_all(dst).unwrap();
    let Ok(rd) = fs::read_dir(src) else { return };
    for e in rd {
        let e = e.unwrap();
        let to = dst.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &to);
        } else {
            fs::copy(e.path(), &to).unwrap();
        }
    }
}

fn xor_range(path: &Path, off: u64, len: u64) {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut buf = vec![0u8; usize::try_from(len).unwrap()];
    f.read_exact_at(&mut buf, off).unwrap();
    for b in &mut buf {
        *b ^= 0x5A;
    }
    f.write_all_at(&buf, off).unwrap();
}

fn write_at(path: &Path, off: u64, bytes: &[u8]) {
    let f = OpenOptions::new().write(true).open(path).unwrap();
    f.write_all_at(bytes, off).unwrap();
}

fn read_extents(path: &Path) -> Vec<(u32, u64, u64)> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace().map(str::parse::<u64>);
            match (it.next(), it.next(), it.next()) {
                (Some(Ok(slot)), Some(Ok(off)), Some(Ok(len))) => {
                    Some((u32::try_from(slot).ok()?, off, len))
                }
                _ => None,
            }
        })
        .collect()
}

struct Unpark(thread::Thread);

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
        thread::park_timeout(Duration::from_millis(50));
    }
}

fn store_cfg(id: NodeId, forward: bool, boot: u64) -> HaStoreConfig {
    let mut ha = HaConfig::new(CLUSTER, id, &VOTERS);
    ha.checkpoint_every_entries = 8;
    ha.forward_writes = forward;
    // Design C under test from the first watermark on (F-050 explicit transition).
    ha.mark_slots_from_start = true;
    ha.node.seed = 0xA11CE ^ id;
    ha.node.boot_nonce = boot;
    let mut cfg = HaStoreConfig::new(ha);
    cfg.tick = Duration::from_millis(10);
    cfg
}

fn wal_cfg(dir: &Path) -> LinuxStoreConfig {
    let mode = match std::env::var("RK_CRASH_RIG_SYNC").as_deref() {
        Ok("odsync") => SyncMode::DirectODsync,
        Ok("direct-fdatasync") => SyncMode::DirectFdatasync,
        Ok("fdatasync") => SyncMode::BufferedFdatasync,
        _ => SyncMode::DirectRwfDsync,
    };
    LinuxStoreConfig {
        geometry: GEO,
        sync: SyncChoice::Fixed(mode),
        ..LinuxStoreConfig::new(dir)
    }
}

fn put_frame(w: &Mutex<UnixStream>, tag: u8, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len() + 1).map_err(|_too_big| io::Error::other("frame"))?;
    let mut buf = Vec::with_capacity(body.len() + 5);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.push(tag);
    buf.extend_from_slice(body);
    lock(w).write_all(&buf)
}

fn get_frame(r: &mut UnixStream) -> io::Result<(u8, Vec<u8>)> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = usize::try_from(u32::from_le_bytes(len)).unwrap();
    if len == 0 {
        return Err(io::Error::other("empty frame"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let tag = buf.remove(0);
    Ok((tag, buf))
}

// --------------------------------------------------------------- the child

/// `true` in a re-executed replica child ([`child_main`] must run instead of the test).
pub(super) fn child_requested() -> bool {
    std::env::var_os(ROLE).is_some()
}

/// Op-level kill plan of a child: `RK_CRASH_RIG_KILL_OP=<n>:<before|after>`.
struct KillPlan {
    at: u64,
    after: bool,
    done: AtomicU64,
}

impl KillPlan {
    fn from_env() -> Self {
        let spec = std::env::var("RK_CRASH_RIG_KILL_OP").unwrap_or_default();
        let (n, when) = spec.split_once(':').unwrap_or(("", ""));
        KillPlan {
            at: n.parse().unwrap_or(u64::MAX),
            after: when == "after",
            done: AtomicU64::new(0),
        }
    }

    /// Runs one durable op, dying right before or right after it when it is the Nth.
    fn op<T>(&self, f: impl FnOnce() -> T) -> T {
        let n = self.done.fetch_add(1, Ordering::SeqCst);
        if n == self.at && !self.after {
            die();
        }
        let r = f();
        if n == self.at && self.after {
            die();
        }
        r
    }
}

fn die() -> ! {
    let _ignored =
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL);
    std::process::abort()
}

/// The production WAL store, counted by the kill plan; logs where each write landed.
struct KillWal {
    inner: LinuxDirectStore,
    plan: Arc<KillPlan>,
    writes: File,
}

impl BlockStore for KillWal {
    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
        self.inner.read_at(slot, offset, buf)
    }

    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
        let inner = &mut self.inner;
        self.plan.op(|| inner.write_durable(slot, offset, data))?;
        drop(writeln!(self.writes, "{slot} {offset} {}", data.len()));
        Ok(())
    }

    fn prepare_for_writes(&mut self) -> rk_wal::Result<()> {
        let inner = &mut self.inner;
        self.plan.op(|| inner.prepare_for_writes())
    }
}

/// The production snapshot store (sidecar, mark slots, snapshots), counted.
struct KillCkpts {
    inner: DirCheckpointStore,
    plan: Arc<KillPlan>,
}

impl CheckpointStore for KillCkpts {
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
        let inner = &mut self.inner;
        self.plan.op(|| inner.publish(index, bytes))
    }
    fn remove(&mut self, index: u64) -> io::Result<()> {
        let inner = &mut self.inner;
        self.plan.op(|| inner.remove(index))
    }
    fn sync(&mut self) -> io::Result<()> {
        let inner = &mut self.inner;
        self.plan.op(|| inner.sync())
    }
    fn sweep_tmp(&mut self) -> io::Result<()> {
        let inner = &mut self.inner;
        self.plan.op(|| inner.sweep_tmp())
    }
    fn supports_mark_slots(&self) -> bool {
        self.inner.supports_mark_slots()
    }
    fn read_mark_slots(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.inner.read_mark_slots()
    }
    fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> io::Result<()> {
        let inner = &mut self.inner;
        self.plan.op(|| inner.write_mark_slot(slot, bytes))
    }
}

/// Child → parent Raft messages.
struct Pipe(Arc<Mutex<UnixStream>>);

impl RaftTransport for Pipe {
    fn send(&self, msg: Message) {
        if let Ok(b) = msg.encode() {
            drop(put_frame(&self.0, b'M', &b));
        }
    }
}

/// The replica child: connects, opens one real replica, serves frames until `X` / EOF.
pub(super) fn child_main() -> ! {
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_unset| panic!("crash rig: {k} unset"));
    let id: NodeId = var("RK_CRASH_RIG_NODE").parse().unwrap();
    let data = PathBuf::from(var("RK_CRASH_RIG_DATA"));
    let mut rx = UnixStream::connect(var("RK_CRASH_RIG_SOCK")).unwrap();
    let tx = Arc::new(Mutex::new(rx.try_clone().unwrap()));
    let plan = Arc::new(KillPlan::from_env());
    fs::create_dir_all(&data).unwrap();
    let writes = OpenOptions::new()
        .create(true)
        .append(true)
        .open(data.join(WRITE_LOG))
        .unwrap();
    let wal = KillWal {
        inner: LinuxDirectStore::open(wal_cfg(&data.join("wal"))).unwrap(),
        plan: Arc::clone(&plan),
        writes,
    };
    let ckpts = KillCkpts {
        inner: DirCheckpointStore::open(data.join("snap")).unwrap(),
        plan,
    };
    let mut inbound: Option<Inbound> = None;
    let out = Arc::clone(&tx);
    let boot = nanos() ^ u64::from(std::process::id());
    let store = HaRaftStore::open(store_cfg(id, false, boot), wal, ckpts, |inb| {
        inbound = Some(inb);
        Ok(Pipe(out))
    })
    .unwrap_or_else(|e| panic!("crash rig: replica {id} refused to open: {e:?}"));
    let store = Arc::new(store);
    let inbound = inbound.unwrap();
    let (st, stx) = (Arc::clone(&store), Arc::clone(&tx));
    thread::spawn(move || {
        while let Ok(h) = st.status() {
            let b = u64s(&[
                u64::from(h.role == Role::Leader),
                h.term,
                h.commit,
                h.applied,
            ]);
            if put_frame(&stx, b'S', &b).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    while let Ok((tag, body)) = get_frame(&mut rx) {
        match tag {
            b'M' => {
                if let Ok(m) = Message::decode(&body) {
                    inbound(m);
                }
            }
            b'P' | b'G' | b'T' if body.len() >= 8 => {
                let (st, t) = (Arc::clone(&store), Arc::clone(&tx));
                thread::spawn(move || serve(&st, &t, tag, &body));
            }
            _ => break,
        }
    }
    store.shutdown();
    std::process::exit(0)
}

fn code_of(e: &StoreError) -> u8 {
    match e {
        StoreError::Transient(_) => RETRY,
        StoreError::UncertainWrite => UNCERTAIN,
        _ => FAILED,
    }
}

/// One client request: `P` (`klen u64 | key | value`), `G` (`linearizable u8 | key`),
/// `T` (`to u64`), each after the request id; answered `R` (`id | code | value`).
fn serve(st: &HaRaftStore, tx: &Mutex<UnixStream>, tag: u8, body: &[u8]) {
    let (req, rest) = body.split_at(8);
    let (code, val) = match tag {
        b'P' => {
            let klen = usize::try_from(le(rest, 0)).unwrap();
            let (k, v) = rest[8..].split_at(klen);
            let put = TxnRequest::put(Bytes::copy_from_slice(k), Bytes::copy_from_slice(v));
            match block_on(st.txn(put)) {
                Ok(TxnOutcome::Committed { .. }) => (OK, Vec::new()),
                Ok(_) => (FAILED, Vec::new()),
                Err(e) => (code_of(&e), Vec::new()),
            }
        }
        b'G' => {
            let c = if rest[0] == 1 {
                ReadConsistency::Linearizable
            } else {
                ReadConsistency::Serializable
            };
            match block_on(st.get_with(&rest[1..], None, c)) {
                Ok((Some(e), _)) => (OK, e.value.to_vec()),
                Ok((None, _)) => (ABSENT, Vec::new()),
                Err(e) => (code_of(&e), Vec::new()),
            }
        }
        _ => match block_on(st.transfer_leadership(le(rest, 0))) {
            Ok(_) => (OK, Vec::new()),
            Err(e) => (code_of(&e), Vec::new()),
        },
    };
    let mut out = req.to_vec();
    out.push(code);
    out.extend_from_slice(&val);
    drop(put_frame(tx, b'R', &out));
}

// ----------------------------------------------------------------- the hub

#[derive(Clone)]
enum Route {
    Local(Inbound),
    Child(Arc<Mutex<UnixStream>>),
}

/// What the watched replica promised, in send order.
#[derive(Clone, Copy, Debug)]
enum Event {
    /// An `AppendResp` acknowledging the log up to this mark.
    Ack(LogMark),
    /// A vote `(term, candidate)` (its own, as a candidate, included).
    Vote(u64, NodeId),
}

#[derive(Clone, Copy, Debug, Default)]
struct Status {
    leading: bool,
    term: u64,
    commit: u64,
    applied: u64,
}

#[derive(Default)]
struct Obs {
    /// `(message term, index) -> entry term` of every `Append` sent to the watched voter.
    entry_terms: BTreeMap<(u64, u64), u64>,
    events: Vec<Event>,
    best_ack: LogMark,
    votes: BTreeMap<u64, NodeId>,
    leaders: BTreeMap<u64, NodeId>,
    unknown_acks: u64,
    violations: Vec<String>,
}

enum Reply {
    Got(u8, Vec<u8>),
    Unsent,
    Lost,
}

struct Hub {
    routes: Mutex<BTreeMap<NodeId, Route>>,
    watch: Option<NodeId>,
    obs: Mutex<Obs>,
    ack_log: Mutex<Option<File>>,
    /// dm-log-writes device to stamp every event into (power loss).
    dm: Option<String>,
    status: Mutex<BTreeMap<NodeId, Status>>,
    replies: Mutex<BTreeMap<u64, (u8, Vec<u8>)>>,
    replied: Condvar,
    next_req: AtomicU64,
}

impl Hub {
    fn new(watch: Option<NodeId>, ack_log: Option<&Path>, dm: Option<String>) -> Arc<Self> {
        let file = ack_log.map(|p| File::create(p).unwrap());
        Arc::new(Hub {
            routes: Mutex::new(BTreeMap::new()),
            watch,
            obs: Mutex::new(Obs::default()),
            ack_log: Mutex::new(file),
            dm,
            status: Mutex::new(BTreeMap::new()),
            replies: Mutex::new(BTreeMap::new()),
            replied: Condvar::new(),
            next_req: AtomicU64::new(1),
        })
    }

    fn route(&self, m: Message) {
        self.observe(&m);
        let r = lock(&self.routes).get(&m.to).cloned();
        match r {
            Some(Route::Local(f)) => f(m),
            Some(Route::Child(sock)) => {
                if let Ok(b) = m.encode() {
                    drop(put_frame(&sock, b'M', &b));
                }
            }
            None => {}
        }
    }

    /// Records leaders, entry terms and the watched voter's promises; a promise is
    /// durable in `acks.log` (and the dm log) before the message carrying it leaves.
    fn observe(&self, m: &Message) {
        let mut o = lock(&self.obs);
        if matches!(m.body, MsgBody::Append { .. } | MsgBody::Heartbeat { .. }) {
            let first = *o.leaders.entry(m.term).or_insert(m.from);
            if first != m.from {
                let v = format!("two leaders in term {}: {first} and {}", m.term, m.from);
                o.violations.push(v);
            }
        }
        let Some(w) = self.watch else { return };
        if m.to == w {
            if let MsgBody::Append {
                prev_index,
                prev_term,
                entries,
                ..
            } = &m.body
            {
                o.entry_terms.insert((m.term, *prev_index), *prev_term);
                for e in entries {
                    o.entry_terms.insert((m.term, e.index), e.term);
                }
            }
            return;
        }
        if m.from != w {
            return;
        }
        let ev = match &m.body {
            MsgBody::AppendResp {
                reject: false,
                index,
                ..
            } if *index > 0 => {
                let exact = o.entry_terms.get(&(m.term, *index)).copied();
                let et = exact.or_else(|| {
                    let before = o.entry_terms.range(..(m.term, *index));
                    before.rev().find(|((_, i), _)| i == index).map(|(_, t)| *t)
                });
                let Some(et) = et else {
                    o.unknown_acks += 1;
                    return;
                };
                let mark = LogMark::at(*index, et);
                if mark <= o.best_ack {
                    return;
                }
                o.best_ack = mark;
                Event::Ack(mark)
            }
            MsgBody::VoteResp {
                pre: false,
                granted: true,
            } => match vote(&mut o, m.term, m.to) {
                Some(e) => e,
                None => return,
            },
            MsgBody::Vote { pre: false, .. } => match vote(&mut o, m.term, m.from) {
                Some(e) => e,
                None => return,
            },
            _ => return,
        };
        let seq = o.events.len();
        o.events.push(ev);
        if let Some(f) = lock(&self.ack_log).as_mut() {
            writeln!(f, "{seq} {ev:?}").unwrap();
            f.sync_data().unwrap();
        }
        if let Some(dev) = &self.dm {
            sh(
                "dmsetup",
                &["message", dev, "0", "mark", &format!("e{seq}")],
            );
        }
    }

    fn reply(&self, req: u64, code: u8, body: Vec<u8>) {
        lock(&self.replies).insert(req, (code, body));
        self.replied.notify_all();
    }

    fn request(&self, to: NodeId, tag: u8, body: &[u8], wait: Duration) -> Reply {
        let tx = match lock(&self.routes).get(&to) {
            Some(Route::Child(sock)) => Arc::clone(sock),
            _ => return Reply::Unsent,
        };
        let req = self.next_req.fetch_add(1, Ordering::SeqCst);
        let mut frame = req.to_le_bytes().to_vec();
        frame.extend_from_slice(body);
        if put_frame(&tx, tag, &frame).is_err() {
            return Reply::Unsent;
        }
        let end = Instant::now() + wait;
        let mut r = lock(&self.replies);
        loop {
            if let Some((code, v)) = r.remove(&req) {
                return Reply::Got(code, v);
            }
            let Some(left) = end.checked_duration_since(Instant::now()) else {
                return Reply::Lost;
            };
            r = self
                .replied
                .wait_timeout(r, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The child that reports leadership in the highest term.
    fn leader(&self) -> Option<NodeId> {
        let st = lock(&self.status);
        let mut leading: Vec<_> = st.iter().filter(|(_, x)| x.leading).collect();
        leading.sort_by_key(|(_, x)| x.term);
        leading.last().map(|(id, _)| **id)
    }
}

fn vote(o: &mut Obs, term: u64, cand: NodeId) -> Option<Event> {
    match o.votes.get(&term).copied() {
        None => {
            o.votes.insert(term, cand);
            Some(Event::Vote(term, cand))
        }
        Some(c) if c == cand => None,
        Some(c) => {
            let v = format!("the watched voter voted twice in term {term}: {c} and {cand}");
            o.violations.push(v);
            None
        }
    }
}

/// In-process voters route through the hub.
struct HubTransport(Arc<Hub>);

impl RaftTransport for HubTransport {
    fn send(&self, msg: Message) {
        self.0.route(msg);
    }
}

fn open_peer(hub: &Arc<Hub>, id: NodeId) -> HaRaftStore {
    let h = Arc::clone(hub);
    let wal = MemStore::new(GEO).unwrap();
    HaRaftStore::open(
        store_cfg(id, true, id),
        wal,
        MemCheckpointStore::default(),
        move |inb| {
            lock(&h.routes).insert(id, Route::Local(inb));
            Ok(HubTransport(Arc::clone(&h)))
        },
    )
    .unwrap()
}

// ---------------------------------------------------------------- children

#[derive(Clone, Debug)]
enum Kill {
    Never,
    /// SIGKILL itself before (`false`) or after (`true`) its Nth durable op.
    Op(u64, bool),
    /// `strace` kills it at the Nth call (per thread) of a syscall in the set.
    Strace(String, u64),
}

impl Kill {
    fn at(&self, n: u64) -> Kill {
        match self {
            Kill::Never => Kill::Never,
            Kill::Op(_, after) => Kill::Op(n, *after),
            Kill::Strace(set, _) => Kill::Strace(set.clone(), n),
        }
    }
}

fn strace_flags() -> Vec<&'static str> {
    static BPF: OnceLock<bool> = OnceLock::new();
    let bpf = *BPF.get_or_init(|| {
        let probe = [
            "--seccomp-bpf",
            "-f",
            "-qq",
            "-o",
            "/dev/null",
            "-e",
            "trace=fsync",
            "true",
        ];
        run("strace", &probe)
    });
    let mut f = vec!["-f", "-qq", "-o", "/dev/null"];
    if bpf {
        f.push("--seccomp-bpf");
    }
    f
}

fn strace_sets() -> Vec<String> {
    std::env::var("RK_CRASH_RIG_STRACE").map_or_else(
        |_unset| {
            [
                "fdatasync",
                "fsync",
                "?pwrite64,?pwritev2",
                "?renameat,?renameat2",
            ]
            .map(str::to_owned)
            .to_vec()
        },
        |v| v.split(';').map(str::to_owned).collect(),
    )
}

struct Kid {
    id: NodeId,
    proc: Child,
    alive: Arc<AtomicBool>,
    tx: Option<Arc<Mutex<UnixStream>>>,
    reader: Option<JoinHandle<()>>,
}

impl Kid {
    fn alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn kill9(&mut self) {
        drop(self.proc.kill());
    }

    fn stop(&mut self) {
        if let Some(tx) = &self.tx {
            drop(put_frame(tx, b'X', &[]));
        }
    }

    fn reap(&mut self) -> ExitStatus {
        let st = self.proc.wait().unwrap();
        if let Some(r) = self.reader.take() {
            drop(r.join());
        }
        st
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        drop(self.proc.kill());
        drop(self.proc.wait());
    }
}

/// Starts replica `id` as a child on `data` (socket in `socks`) under `kill`.
fn spawn_kid(
    hub: &Arc<Hub>,
    data: &Path,
    socks: &Path,
    id: NodeId,
    kill: &Kill,
    test: &str,
) -> Kid {
    let sock = socks.join(format!("n{id}.sock"));
    drop(fs::remove_file(&sock));
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut cmd = if let Kill::Strace(set, n) = kill {
        let mut c = Command::new("strace");
        c.args(strace_flags())
            .arg("-e")
            .arg(format!("trace={set}"))
            .arg("-e")
            .arg(format!("inject={set}:signal=KILL:when={n}"))
            .arg("--")
            .arg(&exe);
        c
    } else {
        Command::new(&exe)
    };
    cmd.args([
        "--exact",
        test,
        "--ignored",
        "--nocapture",
        "--test-threads",
        "1",
    ])
    .env(ROLE, "replica")
    .env("RK_CRASH_RIG_NODE", id.to_string())
    .env("RK_CRASH_RIG_DATA", data)
    .env("RK_CRASH_RIG_SOCK", &sock)
    .env_remove("RK_CRASH_RIG_KILL_OP")
    .stdin(Stdio::null())
    .stdout(Stdio::null());
    if let Kill::Op(n, after) = kill {
        let when = if *after { "after" } else { "before" };
        cmd.env("RK_CRASH_RIG_KILL_OP", format!("{n}:{when}"));
    }
    let proc = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("spawn replica {id}: {e}"));
    let mut kid = Kid {
        id,
        proc,
        alive: Arc::new(AtomicBool::new(false)),
        tx: None,
        reader: None,
    };
    let t0 = Instant::now();
    let stream = loop {
        match listener.accept() {
            Ok((st, _)) => break st,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if kid.proc.try_wait().unwrap().is_some() {
                    return kid; // died before it connected (e.g. strace killed it early)
                }
                assert!(
                    t0.elapsed() < Duration::from_secs(120),
                    "replica {id} never connected"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("accept replica {id}: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    let tx = Arc::new(Mutex::new(stream.try_clone().unwrap()));
    lock(&hub.routes).insert(id, Route::Child(Arc::clone(&tx)));
    kid.alive.store(true, Ordering::SeqCst);
    let (h, alive, mut rd) = (Arc::clone(hub), Arc::clone(&kid.alive), stream);
    kid.reader = Some(thread::spawn(move || {
        while let Ok((tag, body)) = get_frame(&mut rd) {
            match tag {
                b'M' => {
                    if let Ok(m) = Message::decode(&body) {
                        h.route(m);
                    }
                }
                b'R' if body.len() > 8 => h.reply(le(&body, 0), body[8], body[9..].to_vec()),
                b'S' if body.len() >= 32 => {
                    let st = Status {
                        leading: le(&body, 0) == 1,
                        term: le(&body, 8),
                        commit: le(&body, 16),
                        applied: le(&body, 24),
                    };
                    lock(&h.status).insert(id, st);
                }
                _ => {}
            }
        }
        alive.store(false, Ordering::SeqCst);
        lock(&h.routes).remove(&id);
        lock(&h.status).remove(&id);
    }));
    kid.tx = Some(tx);
    kid
}

// ---------------------------------------------------------------- checks

/// Coverage counters (the corruption suite must actually have run every case).
#[derive(Debug, Default)]
struct Checks {
    kills: u64,
    verified: u64,
    wal_truncated: u64,
    wal_fail_closed: u64,
    x1: u64,
    marks_deleted: u64,
    slot_flips: u64,
    both_slots: u64,
    version_refused: u64,
}

/// What a recovered replica must cover: every vote, and the highest ack.
#[derive(Debug, Default)]
struct Required {
    votes: Vec<(u64, NodeId)>,
    ack: LogMark,
}

fn required<'e>(events: impl IntoIterator<Item = &'e Event>) -> Required {
    let mut r = Required::default();
    for e in events {
        match *e {
            Event::Ack(m) => r.ack = r.ack.max(m),
            Event::Vote(t, c) => r.votes.push((t, c)),
        }
    }
    r
}

/// Recovery exactly as a restart runs it, on a (copied) replica directory.
fn open_replica(dir: &Path) -> Result<(Replica, DirCheckpointStore)> {
    let wal = LinuxDirectStore::open(wal_cfg(&dir.join("wal")))
        .unwrap_or_else(|e| panic!("open WAL dir of {}: {e:?}", dir.display()));
    let mut ck = DirCheckpointStore::open(dir.join("snap"))?;
    let (rep, _writer) = Replica::open(store_cfg(WATCHED, false, 1).ha, wal, &mut ck)?;
    Ok((rep, ck))
}

fn log_terms(rep: &Replica) -> BTreeMap<u64, u64> {
    let log = rep.node().log();
    (log.first_index()..=log.last_index())
        .filter_map(|i| log.term(i).map(|t| (i, t)))
        .collect()
}

/// Would the recovered replica grant `cand`'s vote in `term` for a log ending at `last`?
fn grants(
    rep: &mut Replica,
    ck: &mut DirCheckpointStore,
    cand: NodeId,
    term: u64,
    last: LogMark,
) -> bool {
    let lineage_id = rep.node().lineage_id();
    rep.step(Message {
        cluster_id: CLUSTER,
        from: cand,
        to: WATCHED,
        term,
        lineage_id,
        body: MsgBody::Vote {
            pre: false,
            force: false,
            last_index: last.index,
            last_term: last.term,
        },
    });
    let ready = rep.advance(ck);
    let granted = |m: &Message| {
        m.to == cand
            && matches!(
                m.body,
                MsgBody::VoteResp {
                    pre: false,
                    granted: true
                }
            )
    };
    ready.messages.iter().any(granted)
        || ready
            .persist
            .iter()
            .any(|j| (j.hard_state.term, j.hard_state.vote) == (term, cand))
}

/// No lost vote, no lost ack, no second vote, no vote for a laggard (`tip`: the log
/// itself, not only the watermark, must still reach the ack: crash-only faults).
fn assert_safety(
    rep: &mut Replica,
    ck: &mut DirCheckpointStore,
    req: &Required,
    at: &str,
    tip: bool,
) {
    let hs = rep.node().hard_state();
    for &(t, c) in &req.votes {
        assert!(
            hs.term > t || (hs.term == t && hs.vote == c),
            "{at}: lost the vote ({t}, {c}); recovered ({}, {})",
            hs.term,
            hs.vote
        );
    }
    let (mark, last) = (rep.node().watermark(), rep.node().last_mark());
    assert!(
        mark >= req.ack,
        "{at}: watermark {mark:?} below the ack {:?}",
        req.ack
    );
    if tip {
        assert!(
            last >= req.ack,
            "{at}: log tip {last:?} below the ack {:?}",
            req.ack
        );
    }
    let ahead = LogMark::at(1 << 40, hs.term.max(mark.term));
    if hs.vote != 0 {
        let rival = if hs.vote == 2 { 3 } else { 2 };
        assert!(
            !grants(rep, ck, rival, hs.term, ahead),
            "{at}: granted a second vote in term {}",
            hs.term
        );
    }
    if req.ack.index > 0 {
        let next = hs.term + 1;
        let behind = LogMark::at(req.ack.index - 1, req.ack.term);
        assert!(
            !grants(rep, ck, 3, next, behind),
            "{at}: voted for a candidate behind the ack {:?}",
            req.ack
        );
        assert!(
            grants(rep, ck, 3, next, ahead),
            "{at}: control vote refused"
        );
    }
}

fn check_open(dir: &Path, req: &Required, at: &str) -> BTreeMap<u64, u64> {
    let (mut rep, mut ck) = open_replica(dir)
        .unwrap_or_else(|e| panic!("{at}: a crash-only fault failed the open: {e:?}"));
    let log = log_terms(&rep);
    assert_safety(&mut rep, &mut ck, req, at, true);
    log
}

fn expect_err(r: Result<(Replica, DirCheckpointStore)>, want: ErrorKind, at: &str) {
    match r {
        Ok(_) => panic!("{at}: the replica opened; want {want:?}"),
        Err(e) => assert_eq!(e.kind(), want, "{at}: {e:?}"),
    }
}

/// Faults kill -9 cannot make, on copies (`c`) of a crashed directory (`pristine`):
///
/// * the last (tail) and a middle (mid-ring) WAL write rotted, i.e. acked frames lost
///   after the ack (X1): the `TruncateToPrefix` open keeps a prefix of the clean log
///   (never resurrects, rewrites or skips an entry) and the mark slots still cover every
///   ack and refuse every laggard, or the open fails closed;
/// * `hard-state.marks` deleted: `CheckpointCorrupt` under `"HK"`;
/// * one slot flipped: never trusted (CRC), the other generation or the tip covers;
/// * both slots flipped: `CheckpointCorrupt`;
/// * a slot of an unknown version: `UnsupportedFormat` (refuses to start).
fn corruption_suite(
    pristine: &Path,
    c: &Path,
    req: &Required,
    clean: &BTreeMap<u64, u64>,
    at: &str,
    k: &mut Checks,
) {
    let ext = read_extents(&pristine.join(WRITE_LOG));
    for (what, e) in [("tail", ext.last()), ("mid-ring", ext.get(ext.len() / 2))] {
        let Some(&(slot, off, len)) = e else { continue };
        copy_tree(pristine, c);
        xor_range(&c.join("wal").join(format!("seg-{slot:04}.wal")), off, len);
        let at = format!("{at}; {what} WAL write rotted");
        match open_replica(c) {
            Ok((mut rep, mut ck)) => {
                for (i, t) in log_terms(&rep) {
                    assert_eq!(
                        clean.get(&i),
                        Some(&t),
                        "{at}: entry {i} is not the clean log's"
                    );
                }
                k.x1 += u64::from(rep.node().last_mark() < req.ack);
                assert_safety(&mut rep, &mut ck, req, &at, false);
                k.wal_truncated += 1;
            }
            Err(e) => {
                eprintln!("crash rig: {at}: open failed closed: {e:?}");
                k.wal_fail_closed += 1;
            }
        }
    }
    let marks = |d: &Path| d.join("snap").join(MARK_FILE_NAME);
    if !marks(pristine).exists() {
        return;
    }
    let side =
        load_hard_state(&mut DirCheckpointStore::open(pristine.join("snap")).unwrap()).unwrap();
    let slot_len = u64::try_from(MARK_SLOT_LEN).unwrap();

    copy_tree(pristine, c);
    fs::remove_file(marks(c)).unwrap();
    let gone = format!("{at}; mark file deleted");
    if side.marks_required {
        expect_err(open_replica(c), ErrorKind::CheckpointCorrupt, &gone);
        k.marks_deleted += 1;
    } else {
        let (mut rep, mut ck) = open_replica(c).unwrap_or_else(|e| panic!("{gone}: {e:?}"));
        assert_safety(&mut rep, &mut ck, req, &gone, true);
    }

    for slot in 0..2u64 {
        copy_tree(pristine, c);
        xor_range(&marks(c), slot * slot_len + 12, 1);
        let at = format!("{at}; mark slot {slot} flipped");
        let loaded = load_hard_state(&mut DirCheckpointStore::open(c.join("snap")).unwrap());
        match loaded {
            Ok(sc) => {
                let g = sc.mark_generation;
                assert!(
                    g == 0 || g % 2 != slot,
                    "{at}: trusted a CRC-broken slot (gen {g})"
                );
                let (mut rep, mut ck) = open_replica(c).unwrap_or_else(|e| panic!("{at}: {e:?}"));
                assert_safety(&mut rep, &mut ck, req, &at, true);
            }
            Err(e) => assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt, "{at}: {e:?}"),
        }
        k.slot_flips += 1;
    }

    copy_tree(pristine, c);
    xor_range(&marks(c), 12, 1);
    xor_range(&marks(c), slot_len + 12, 1);
    let both = format!("{at}; both mark slots flipped");
    expect_err(open_replica(c), ErrorKind::CheckpointCorrupt, &both);
    k.both_slots += 1;

    let version = MARK_SLOT_VERSION + 1;
    for slot in 0..2u64 {
        copy_tree(pristine, c);
        let mut head = b"WM".to_vec();
        head.extend_from_slice(&version.to_le_bytes());
        write_at(&marks(c), slot * slot_len, &head);
        let v = format!("{at}; mark slot {slot} has version {version}");
        expect_err(open_replica(c), ErrorKind::UnsupportedFormat, &v);
        k.version_refused += 1;
    }
}

// --------------------------------------------- kill -9 / power-loss workload

/// Replica 1 as a child on `data`, voters 2 and 3 in-process (in-memory stores).
struct Rig<'a> {
    hub: Arc<Hub>,
    data: PathBuf,
    /// Sockets and verification copies.
    work: PathBuf,
    test: &'a str,
    peers: BTreeMap<NodeId, HaRaftStore>,
    kid: Option<Kid>,
    kill: Kill,
    /// Incarnations still started under the kill plan (the first and its restart).
    armed: u32,
    kills: u32,
    checks: &'a mut Checks,
}

impl<'a> Rig<'a> {
    fn new(
        hub: Arc<Hub>,
        data: PathBuf,
        work: PathBuf,
        test: &'a str,
        kill: Kill,
        checks: &'a mut Checks,
    ) -> Self {
        let peers = VOTERS
            .iter()
            .filter(|&&id| id != WATCHED)
            .map(|&id| (id, open_peer(&hub, id)))
            .collect();
        Rig {
            hub,
            data,
            work,
            test,
            peers,
            kid: None,
            kill,
            armed: 2,
            kills: 0,
            checks,
        }
    }

    fn start(&mut self) {
        let kill = if self.armed > 0 {
            self.kill.clone()
        } else {
            Kill::Never
        };
        self.armed = self.armed.saturating_sub(1);
        let kid = spawn_kid(&self.hub, &self.data, &self.work, WATCHED, &kill, self.test);
        self.kid = Some(kid);
    }

    fn revive(&mut self) {
        if self.kid.as_ref().is_some_and(Kid::alive) {
            return;
        }
        self.reap();
        self.start();
    }

    fn reap(&mut self) {
        let Some(mut kid) = self.kid.take() else {
            return;
        };
        let st = kid.reap();
        match st.signal() {
            Some(9) => {
                self.kills += 1;
                self.checks.kills += 1;
                let at = format!("{:?}, kill {}", self.kill, self.kills);
                self.verify(&at);
            }
            None if st.success() => {}
            _ => panic!(
                "replica {} exited with {st} under {:?} (refused to open after a crash?)",
                kid.id, self.kill
            ),
        }
    }

    /// Checks a copy of the replica directory as it is now (after a kill or an exit).
    fn verify(&mut self, at: &str) {
        let events = lock(&self.hub.obs).events.clone();
        let req = required(&events);
        let pristine = self.work.join("pristine");
        copy_tree(&self.data, &pristine);
        let v = self.work.join("verify");
        copy_tree(&pristine, &v);
        let clean = check_open(&v, &req, at);
        self.checks.verified += 1;
        if self
            .checks
            .verified
            .is_multiple_of(env_u64("RK_CRASH_RIG_CORRUPT_EVERY", 3).max(1))
        {
            let c = self.work.join("corrupt");
            corruption_suite(&pristine, &c, &req, &clean, at, self.checks);
        }
    }

    fn put(&self, key: &str) {
        let t0 = Instant::now();
        loop {
            for p in self.peers.values() {
                let req = TxnRequest::put(Bytes::from(key.to_owned()), Bytes::from_static(b"v"));
                if matches!(block_on(p.txn(req)), Ok(TxnOutcome::Committed { .. })) {
                    return;
                }
            }
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "write {key} never committed"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn leader(&self) -> NodeId {
        self.peers
            .values()
            .filter_map(|p| p.status().ok())
            .map(|st| st.leader)
            .find(|&l| l != 0)
            .unwrap_or(0)
    }

    fn transfer(&self, to: NodeId) {
        let leader = self.leader();
        if let Some(p) = self.peers.get(&leader) {
            drop(block_on(p.transfer_leadership(to)));
        } else if leader == WATCHED {
            let wait = Duration::from_secs(3);
            drop(self.hub.request(WATCHED, b'T', &to.to_le_bytes(), wait));
        }
    }

    fn wait_leader(&self) {
        let t0 = Instant::now();
        while self.leader() == 0 {
            assert!(t0.elapsed() < Duration::from_secs(60), "no leader");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Writes, leadership moves to 1 (the child campaigns), 2 and 3 (it votes), with a
    /// restart (and a check) after every kill, then a clean exit (and a check).
    fn workload(&mut self) {
        self.start();
        for round in 0..ROUNDS {
            for w in 0..WRITES {
                self.revive();
                self.put(&format!("/rig/{round}/{w}"));
            }
            self.revive();
            self.transfer(VOTERS[usize::try_from(round).unwrap() % VOTERS.len()]);
            self.wait_leader();
        }
        self.revive();
        let t0 = Instant::now();
        let target = self
            .peers
            .values()
            .filter_map(|p| p.status().ok())
            .map(|x| x.commit)
            .max();
        while t0.elapsed() < Duration::from_secs(5)
            && lock(&self.hub.status)
                .get(&WATCHED)
                .is_none_or(|x| Some(x.commit) < target)
        {
            thread::sleep(Duration::from_millis(10));
        }
        if let Some(k) = &mut self.kid {
            k.stop();
        }
        self.reap();
        self.verify("clean exit");
        let o = lock(&self.hub.obs);
        assert!(o.violations.is_empty(), "{:?}", o.violations);
        if o.unknown_acks > 0 {
            eprintln!(
                "crash rig: {} acks of an unknown entry term",
                o.unknown_acks
            );
        }
    }
}

impl Drop for Rig<'_> {
    fn drop(&mut self) {
        self.kid = None;
        lock(&self.hub.routes).clear();
    }
}

/// kill -9 at every durable op / syscall (module docs).
pub(super) fn kill9(test: &str) {
    let Some(work) = rig_dir("kill9") else { return };
    let stride = env_u64("RK_CRASH_RIG_STRIDE", 1).max(1);
    let max_n = env_u64("RK_CRASH_RIG_MAX_N", 5_000);
    let modes = std::env::var("RK_CRASH_RIG_MODES")
        .unwrap_or_else(|_unset| "op-before,op-after,strace".to_owned());
    let mut plans = Vec::new();
    for m in modes.split(',') {
        match m.trim() {
            "op-before" => plans.push(Kill::Op(0, false)),
            "op-after" => plans.push(Kill::Op(0, true)),
            "strace" if have("strace") => {
                plans.extend(strace_sets().into_iter().map(|set| Kill::Strace(set, 1)));
            }
            "strace" => eprintln!(
                "crash rig: strace not found: syscall-level kill points SKIPPED (op-level only)"
            ),
            other => panic!("RK_CRASH_RIG_MODES: unknown mode {other:?}"),
        }
    }
    let mut checks = Checks::default();
    for plan in plans {
        // strace's `when=` counts from 1.
        let mut n = u64::from(matches!(plan, Kill::Strace(..)));
        loop {
            let kill = plan.at(n);
            let dir = work.join("run");
            drop(fs::remove_dir_all(&dir));
            fs::create_dir_all(&dir).unwrap();
            let hub = Hub::new(Some(WATCHED), Some(&dir.join("acks.log")), None);
            let kills = {
                let mut rig = Rig::new(
                    hub,
                    dir.join("n1"),
                    dir.clone(),
                    test,
                    kill.clone(),
                    &mut checks,
                );
                rig.workload();
                rig.kills
            };
            eprintln!("crash rig kill9: {kill:?}: {kills} kill(s); {checks:?}");
            if kills == 0 {
                break;
            }
            n += stride;
            assert!(n <= max_n, "{plan:?}: still killing at N = {n}");
        }
    }
    eprintln!("crash rig kill9: done: {checks:?}");
    assert!(checks.kills > 0, "no kill point was ever hit");
    assert!(
        checks.marks_deleted > 0,
        "never deleted the mark file of an \"HK\" store"
    );
    assert!(checks.slot_flips > 0 && checks.both_slots > 0 && checks.version_refused > 0);
    assert!(
        checks.wal_truncated > 0,
        "no rotted WAL ever reopened with its prefix"
    );
    assert!(
        checks.x1 > 0,
        "rotting acked WAL frames never cut the log below an ack (X1)"
    );
}

// ---------------------------------------------------------------- power loss

const LW_MAGIC: u64 = 0x006A_7366_7773_6872;
const LW_FLUSH: u64 = 1;
const LW_FUA: u64 = 2;
const LW_DISCARD: u64 = 4;
const LW_MARK: u64 = 8;

/// One dm-log-writes entry: a header sector, then `nr` data sectors (none for a discard).
struct LwEntry {
    sector: u64,
    nr: u64,
    flags: u64,
    data_at: u64,
    mark: Option<String>,
}

/// A dm-log-writes log (`drivers/md/dm-log-writes.c`): super at byte 0
/// (`magic, version, nr_entries u64, sectorsize u32`), entries from sector 1.
struct LwLog {
    path: PathBuf,
    file: File,
    sector: u64,
    entries: Vec<LwEntry>,
}

impl LwLog {
    fn parse(path: &Path) -> Self {
        let file = File::open(path).unwrap();
        let mut sup = [0u8; 28];
        file.read_exact_at(&mut sup, 0).unwrap();
        assert_eq!(
            le(&sup, 0),
            LW_MAGIC,
            "{}: not a dm-log-writes log",
            path.display()
        );
        assert_eq!(le(&sup, 8), 1, "unknown dm-log-writes log version");
        let sector = u64::from(u32::from_le_bytes(sup[24..28].try_into().unwrap()));
        assert!(sector == 512 || sector == 4096, "log sector size {sector}");
        let mut hdr = vec![0u8; usize::try_from(sector).unwrap()];
        let (mut pos, mut entries) = (sector, Vec::new());
        for _ in 0..le(&sup, 16) {
            file.read_exact_at(&mut hdr, pos).unwrap();
            let (nr, flags) = (le(&hdr, 8), le(&hdr, 16));
            let mark = (flags & LW_MARK != 0).then(|| {
                let len = usize::try_from(le(&hdr, 24)).unwrap().min(hdr.len() - 32);
                String::from_utf8_lossy(&hdr[32..32 + len])
                    .trim_end_matches('\0')
                    .to_owned()
            });
            let data_at = pos + sector;
            pos = data_at
                + if flags & LW_DISCARD == 0 {
                    nr * sector
                } else {
                    0
                };
            entries.push(LwEntry {
                sector: le(&hdr, 0),
                nr,
                flags,
                data_at,
                mark,
            });
        }
        LwLog {
            path: path.to_path_buf(),
            file,
            sector,
            entries,
        }
    }

    /// Replays `e` onto `img`, only its first `cap` bytes when given (a torn write).
    fn apply(&self, e: &LwEntry, img: &File, cap: Option<u64>) {
        if e.flags & LW_MARK != 0 || e.nr == 0 {
            return;
        }
        let (at, full) = (e.sector * self.sector, e.nr * self.sector);
        let len = cap.map_or(full, |c| c.min(full));
        let mut buf = vec![0u8; usize::try_from(len.min(1 << 22)).unwrap()];
        let mut done = 0;
        while done < len {
            let n = (len - done).min(1 << 22);
            let b = &mut buf[..usize::try_from(n).unwrap()];
            if e.flags & LW_DISCARD == 0 {
                self.file.read_exact_at(b, e.data_at + done).unwrap();
            } else {
                b.fill(0);
            }
            img.write_all_at(b, at + done).unwrap();
            done += n;
        }
    }
}

/// `data.img` + `log.img` loop devices under a `log-writes` target, formatted, mounted.
struct LwDev {
    name: String,
    loops: Vec<String>,
    mnt: PathBuf,
    mounted: bool,
}

impl LwDev {
    fn create(work: &Path, kind: &str, len: u64) -> Self {
        let mut dev = LwDev {
            name: String::new(),
            loops: Vec::new(),
            mnt: work.join("mnt"),
            mounted: false,
        };
        for (img, size) in [("data.img", len), ("log.img", 8 << 30)] {
            let p = work.join(img);
            File::create(&p).unwrap().set_len(size).unwrap();
            dev.loops
                .push(sh_out("losetup", &["--find", "--show", s(&p)]));
        }
        let name = format!("rkcr-lw-{}", std::process::id());
        let table = format!(
            "0 {} log-writes {} {}",
            len / 512,
            dev.loops[0],
            dev.loops[1]
        );
        sh("dmsetup", &["create", &name, "--table", &table]);
        dev.name = name;
        let node = format!("/dev/mapper/{}", dev.name);
        if kind == "xfs" {
            sh("mkfs.xfs", &["-f", "-q", "-K", &node]);
        } else {
            let opts = "nodiscard,lazy_itable_init=0,lazy_journal_init=0";
            sh("mkfs.ext4", &["-F", "-q", "-E", opts, &node]);
        }
        dev.mark("mkfs");
        fs::create_dir_all(&dev.mnt).unwrap();
        sh("mount", &[&node, s(&dev.mnt)]);
        dev.mounted = true;
        dev
    }

    fn mark(&self, m: &str) {
        sh("dmsetup", &["message", &self.name, "0", "mark", m]);
    }

    fn teardown(&mut self) {
        if self.mounted {
            sh("umount", &[s(&self.mnt)]);
            self.mounted = false;
        }
        if !self.name.is_empty() {
            sh("dmsetup", &["remove", "--retry", &self.name]);
            self.name.clear();
        }
        for l in core::mem::take(&mut self.loops) {
            sh("losetup", &["-d", &l]);
        }
    }
}

impl Drop for LwDev {
    fn drop(&mut self) {
        if self.mounted {
            run("umount", &["-l", s(&self.mnt)]);
        }
        if !self.name.is_empty() {
            run("dmsetup", &["remove", "--force", &self.name]);
        }
        for l in &self.loops {
            run("losetup", &["-d", l]);
        }
    }
}

struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        if !run("umount", &[s(&self.0)]) {
            run("umount", &["-l", s(&self.0)]);
        }
    }
}

fn power_loss_unavailable(kind: &str) -> Option<String> {
    if !rustix::process::geteuid().is_root() {
        return Some("needs root (losetup, dmsetup, mount)".to_owned());
    }
    let mkfs = format!("mkfs.{kind}");
    for t in ["losetup", "dmsetup", "mount", "umount", "cp", mkfs.as_str()] {
        if !have(t) {
            return Some(format!("`{t}` not found in PATH"));
        }
    }
    if replay_log().is_none() {
        return Some(
            "replay-log (xfstests src/log-writes) not found: run \
             tools/raft-crash-rig/setup-vm.sh or set RK_CRASH_RIG_REPLAY_LOG"
                .to_owned(),
        );
    }
    let target = || {
        Command::new("dmsetup")
            .arg("targets")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("log-writes"))
    };
    if !target() {
        run("modprobe", &["dm-log-writes"]);
    }
    (!target())
        .then(|| "the dm-log-writes target is unavailable (modprobe dm-log-writes)".to_owned())
}

fn replay_log() -> Option<String> {
    std::env::var("RK_CRASH_RIG_REPLAY_LOG")
        .ok()
        .or_else(|| have("replay-log").then(|| "replay-log".to_owned()))
}

/// Creates `p` and makes its entry durable in its parent.
fn durable_dir(p: &Path) {
    fs::create_dir_all(p).unwrap();
    File::open(p.parent().unwrap()).unwrap().sync_all().unwrap();
}

/// Where replay points are checked.
struct Points<'a> {
    log: &'a LwLog,
    img: PathBuf,
    point: PathBuf,
    rmnt: PathBuf,
    xfs: bool,
    events: &'a [Event],
    /// Log entry of each event's mark.
    at: Vec<usize>,
}

impl Points<'_> {
    /// Mounts the image replayed through entry `limit - 1` (plus `torn`'s first 512 B)
    /// and checks the replica on it against every event marked before `limit`. `false`:
    /// the filesystem itself refused to mount.
    fn check(&self, limit: usize, torn: Option<&LwEntry>) -> bool {
        sh(
            "cp",
            &[
                "--reflink=auto",
                "--sparse=always",
                s(&self.img),
                s(&self.point),
            ],
        );
        if let Some(e) = torn {
            let f = OpenOptions::new().write(true).open(&self.point).unwrap();
            self.log.apply(e, &f, Some(512));
        }
        let opts = if self.xfs { "loop,nouuid" } else { "loop" };
        if !run("mount", &["-o", opts, s(&self.point), s(&self.rmnt)]) {
            return false;
        }
        let _mounted = Mounted(self.rmnt.clone());
        let marked = self.events.iter().zip(&self.at);
        let req = required(marked.filter(|(_, at)| **at < limit).map(|(e, _)| e));
        let torn = if torn.is_some() {
            ", next write torn at 512 B"
        } else {
            ""
        };
        let at = format!("power cut after log entry {}{torn}", limit - 1);
        let n1 = self.rmnt.join("rig").join("n1");
        if n1.join("wal").exists() {
            check_open(&n1, &req, &at);
        } else {
            assert!(
                req.votes.is_empty() && req.ack == LogMark::default(),
                "{at}: the replica directory is gone"
            );
        }
        true
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    let (fa, fb) = (File::open(a).unwrap(), File::open(b).unwrap());
    let len = fa.metadata().unwrap().len();
    if fb.metadata().unwrap().len() != len {
        return false;
    }
    let (mut x, mut y) = (vec![0u8; 1 << 22], vec![0u8; 1 << 22]);
    let mut off = 0;
    while off < len {
        let n = (len - off).min(1 << 22);
        let k = usize::try_from(n).unwrap();
        fa.read_exact_at(&mut x[..k], off).unwrap();
        fb.read_exact_at(&mut y[..k], off).unwrap();
        if x[..k] != y[..k] {
            return false;
        }
        off += n;
    }
    true
}

/// Power loss at every FLUSH / FUA of a real workload (module docs).
pub(super) fn power_loss(test: &str) {
    let Some(work) = rig_dir("power-loss") else {
        return;
    };
    let kind = std::env::var("RK_CRASH_RIG_FS").unwrap_or_else(|_unset| "ext4".to_owned());
    if let Some(why) = power_loss_unavailable(&kind) {
        eprintln!("crash rig: power-loss test SKIPPED: {why}");
        return;
    }
    let len: u64 = if kind == "xfs" { 512 << 20 } else { 256 << 20 };
    let mut dev = LwDev::create(&work, &kind, len);
    let data = dev.mnt.join("rig").join("n1");
    durable_dir(&dev.mnt.join("rig"));
    durable_dir(&data);
    let hub = Hub::new(
        Some(WATCHED),
        Some(&work.join("acks.log")),
        Some(dev.name.clone()),
    );
    dev.mark("rig-start");
    let mut checks = Checks::default();
    Rig::new(
        Arc::clone(&hub),
        data,
        work.clone(),
        test,
        Kill::Never,
        &mut checks,
    )
    .workload();
    let events = lock(&hub.obs).events.clone();
    dev.teardown();

    let log = LwLog::parse(&work.join("log.img"));
    let marks: BTreeMap<&str, usize> = (log.entries.iter().enumerate())
        .filter_map(|(i, e)| e.mark.as_deref().map(|m| (m, i)))
        .collect();
    let start = *marks
        .get("rig-start")
        .expect("no rig-start mark: the log did not parse");
    let at = (0..events.len())
        .map(|n| {
            *marks
                .get(format!("e{n}").as_str())
                .unwrap_or_else(|| panic!("mark e{n} missing"))
        })
        .collect();
    let p = Points {
        log: &log,
        img: work.join("replay.img"),
        point: work.join("point.img"),
        rmnt: work.join("rmnt"),
        xfs: kind == "xfs",
        events: &events,
        at,
    };
    fs::create_dir_all(&p.rmnt).unwrap();
    File::create(&p.img).unwrap().set_len(len).unwrap();
    let img = OpenOptions::new().write(true).open(&p.img).unwrap();
    let max = env_u64("RK_CRASH_RIG_MAX_POINTS", u64::MAX);
    let (mut points, mut torn, mut refused) = (0u64, 0u64, 0u64);
    for (i, e) in log.entries.iter().enumerate() {
        log.apply(e, &img, None);
        if i <= start || e.flags & (LW_FLUSH | LW_FUA) == 0 || points >= max {
            continue;
        }
        points += 1;
        assert!(
            p.check(i + 1, None),
            "the replayed prefix through entry {i} does not mount"
        );
        let mut rest = log.entries.iter().enumerate().skip(i + 1);
        let next = rest.find(|(_, n)| n.flags & (LW_MARK | LW_DISCARD) == 0 && n.nr > 0);
        if let Some((j, n)) = next {
            torn += 1;
            refused += u64::from(!p.check(j, Some(n)));
        }
    }
    drop(img);
    // Oracle for the parser above: xfstests' replay-log replays the whole log too.
    let oracle = work.join("oracle.img");
    File::create(&oracle).unwrap().set_len(len).unwrap();
    let lp = sh_out("losetup", &["--find", "--show", s(&oracle)]);
    let ok = run(
        &replay_log().unwrap(),
        &["--log", s(&log.path), "--replay", &lp],
    );
    sh("losetup", &["-d", &lp]);
    assert!(ok, "replay-log failed");
    assert!(
        same_file(&p.img, &oracle),
        "this rig's dm-log-writes replay disagrees with replay-log"
    );
    eprintln!(
        "crash rig power loss ({kind}): {} log entries, {points} flush/FUA points, {torn} \
         torn variants ({refused} refused by the filesystem), {} events",
        log.entries.len(),
        events.len()
    );
    assert!(points > 0 && !events.is_empty(), "nothing was checked");
}

// ---------------------------------------------------------------------- soak

enum Put {
    Ok,
    Failed,
    Uncertain,
}

fn soak_put(hub: &Hub, key: &str, val: &[u8]) -> Put {
    let mut body = u64::try_from(key.len()).unwrap().to_le_bytes().to_vec();
    body.extend_from_slice(key.as_bytes());
    body.extend_from_slice(val);
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(5) {
        if let Some(l) = hub.leader() {
            match hub.request(l, b'P', &body, Duration::from_secs(3)) {
                Reply::Got(OK, _) => return Put::Ok,
                Reply::Got(RETRY, _) | Reply::Unsent => {}
                Reply::Got(UNCERTAIN, _) | Reply::Lost => return Put::Uncertain,
                Reply::Got(code, _) => panic!("put {key}: reply code {code}"),
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    Put::Failed
}

/// `Some(value)` (`Some(None)`: absent) from `to`, else from the leader.
fn soak_get(hub: &Hub, to: Option<NodeId>, key: &str, lin: bool) -> Option<Option<Vec<u8>>> {
    let mut body = vec![u8::from(lin)];
    body.extend_from_slice(key.as_bytes());
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(10) {
        if let Some(t) = to.or_else(|| hub.leader()) {
            match hub.request(t, b'G', &body, Duration::from_secs(3)) {
                Reply::Got(OK, v) => return Some(Some(v)),
                Reply::Got(ABSENT, _) => return Some(None),
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    None
}

/// One sequential client: unique-key puts (each acked one must survive) and a register
/// written with increasing values and read linearizably. With one sequential writer a
/// linearizable read returns at least the last acked write, at most the last invoked
/// one, and never less than an earlier read.
#[derive(Default)]
struct Client {
    next_key: u64,
    acked: Vec<String>,
    uncertain: u64,
    invoked: u64,
    reg_acked: u64,
    last_read: u64,
    reads: u64,
}

impl Client {
    fn op(&mut self, hub: &Hub, rng: &mut u64) {
        match xs(rng) % 4 {
            0 | 1 => {
                let key = format!("/soak/k{}", self.next_key);
                self.next_key += 1;
                match soak_put(hub, &key, b"x") {
                    Put::Ok => self.acked.push(key),
                    Put::Uncertain => self.uncertain += 1,
                    Put::Failed => {}
                }
            }
            2 => {
                self.invoked += 1;
                match soak_put(hub, "/soak/reg", self.invoked.to_string().as_bytes()) {
                    Put::Ok => self.reg_acked = self.invoked,
                    Put::Uncertain => self.uncertain += 1,
                    Put::Failed => {}
                }
            }
            _ => self.read(hub),
        }
    }

    fn read(&mut self, hub: &Hub) {
        let Some(v) = soak_get(hub, None, "/soak/reg", true) else {
            return;
        };
        let r = v.map_or(0, |b| {
            String::from_utf8_lossy(&b).parse().unwrap_or(u64::MAX)
        });
        assert!(
            r >= self.reg_acked && r >= self.last_read && r <= self.invoked,
            "non-linearizable register read {r}: last acked write {}, last read {}, \
             last invoked write {}",
            self.reg_acked,
            self.last_read,
            self.invoked
        );
        self.last_read = r;
        self.reads += 1;
    }
}

fn converged(hub: &Hub) -> bool {
    let st = lock(&hub.status);
    let first = st.values().next().map(|x| x.commit);
    st.len() == VOTERS.len()
        && st
            .values()
            .all(|x| Some(x.commit) == first && x.applied >= x.commit)
}

/// Three child voters on real directories; random kill -9, sometimes a rotted WAL tail
/// before the restart, under a client workload (module docs).
pub(super) fn soak(test: &str) {
    let Some(root) = rig_dir("soak") else { return };
    let secs = env_u64("RK_CRASH_RIG_SOAK_SECS", 600);
    let mut rng = env_u64("RK_CRASH_RIG_SEED", nanos()) | 1;
    eprintln!("crash rig soak: seed {rng}, {secs} s");
    let hub = Hub::new(None, None, None);
    let spawn = |id: NodeId| {
        let data = root.join(format!("n{id}"));
        spawn_kid(&hub, &data, &root, id, &Kill::Never, test)
    };
    let mut kids: BTreeMap<NodeId, Kid> = VOTERS.iter().map(|&id| (id, spawn(id))).collect();
    let mut c = Client::default();
    let end = Instant::now() + Duration::from_secs(secs);
    let (mut rounds, mut rotted) = (0u64, 0u64);
    while Instant::now() < end {
        for k in kids.values_mut() {
            if !k.alive() {
                let st = k.reap();
                panic!("voter {} died on its own: {st}", k.id);
            }
        }
        for _ in 0..5 + xs(&mut rng) % 20 {
            c.op(&hub, &mut rng);
        }
        let quiet = converged(&hub);
        let v = VOTERS[usize::try_from(xs(&mut rng) % 3).unwrap()];
        let mut kid = kids.remove(&v).unwrap();
        kid.kill9();
        let _status = kid.reap();
        drop(kid);
        // Post-ack loss on one voter at a time, and only once all three caught up: two
        // voters behind their own watermarks would only cost liveness.
        if quiet && xs(&mut rng).is_multiple_of(2) {
            let dir = root.join(format!("n{v}"));
            if let Some(&(slot, off, len)) = read_extents(&dir.join(WRITE_LOG)).last() {
                xor_range(
                    &dir.join("wal").join(format!("seg-{slot:04}.wal")),
                    off,
                    len,
                );
                rotted += 1;
            }
        }
        for _ in 0..xs(&mut rng) % 8 {
            c.op(&hub, &mut rng);
        }
        kids.insert(v, spawn(v));
        rounds += 1;
        if rounds % 20 == 0 {
            eprintln!(
                "crash rig soak: {rounds} kills ({rotted} rotted), {} acked writes, {} reads",
                c.acked.len(),
                c.reads
            );
        }
    }
    let t0 = Instant::now();
    while hub.leader().is_none() || !converged(&hub) {
        let st = lock(&hub.status).clone();
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "never converged: {st:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
    for key in &c.acked {
        let got = soak_get(&hub, None, key, true);
        assert!(
            matches!(got, Some(Some(_))),
            "committed write {key} disappeared: {got:?}"
        );
        for &id in &VOTERS {
            let got = soak_get(&hub, Some(id), key, false);
            assert!(
                matches!(got, Some(Some(_))),
                "committed write {key} missing on {id}"
            );
        }
    }
    c.read(&hub);
    let violations = lock(&hub.obs).violations.clone();
    assert!(violations.is_empty(), "{violations:?}");
    for k in kids.values_mut() {
        k.stop();
        let _status = k.reap();
    }
    eprintln!(
        "crash rig soak: {rounds} kills ({rotted} with a rotted WAL tail), {} acked writes, \
         {} uncertain, {} register reads: no committed write lost, one leader per term",
        c.acked.len(),
        c.uncertain,
        c.reads
    );
    assert!(rounds > 0 && !c.acked.is_empty() && c.reads > 0);
}
