//! `server --ha-voter`: three real `rustkube-server-single` voter processes (durable
//! `rk-raft-store-ha` WAL + mTLS peer transport) form one Raft quorum.
//!
//! * elect exactly one leader and replicate acknowledged writes to every voter;
//! * survive `SIGKILL` of the leader: re-election, zero acknowledged-write loss,
//!   continued writes, and a clean rejoin + catch-up of the killed voter;
//! * an isolated (minority) old leader never acknowledges a write and never gives a
//!   definitive (`2xx`/`3xx`/`404`/...) answer to a linearizable read — only a retriable
//!   `503`/`504` or a transport error/timeout — the majority keeps committing, and after
//!   the partition heals every voter converges with none of the minority's
//!   unacknowledged writes;
//! * `coordination.k8s.io/v1` Lease fencing on the real store: RV-guarded
//!   (`?if_mod_rev=`) acquire / renew / takeover, where a deposed or partitioned holder's
//!   stale-RV renewal is rejected with `409 Conflict`, and a controller write fenced on
//!   the holder's Lease token (`?fence_key=&fence_mod_rev=`, one atomic `batch_txn`) is
//!   rejected once the Lease was taken over, even before the new holder wrote the object.
//!
//! Partitions use per-direction TCP proxies between voters (each voter's
//! `--initial-cluster` points at the proxies), so blocking a link is a real dropped
//! TCP connection under the TLS transport.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_rustkube-server-single");
const IDS: [u64; 3] = [1, 2, 3];

/// Named-before-bound loopback address (F-188): see [`crate::free_addr_outside_ephemeral`].
fn free_addr() -> SocketAddr {
    crate::free_addr_outside_ephemeral()
}

/// One HTTP/1.1 request with `Connection: close`: `(status, body)` or `None` on any
/// transport error / timeout.
fn http(addr: SocketAddr, method: &str, path: &str, body: &[u8]) -> Option<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: rk\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).ok()?;
    s.write_all(body).ok()?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, body.to_owned()))
}

fn json_of(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or(serde_json::Value::Null)
}

/// Test hook run on the accept thread between the upstream connect and the registration
/// of the relay pair (lets a test race `set_blocked(true)` into exactly that window).
type AcceptHook = Arc<dyn Fn() + Send + Sync>;

/// A one-directional TCP relay `voter i -> voter j` that can drop the link.
struct Link {
    addr: SocketAddr,
    blocked: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    conns: Arc<Mutex<Vec<TcpStream>>>,
}

fn pump(mut from: TcpStream, mut to: TcpStream) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    drop(to.shutdown(Shutdown::Both));
    drop(from.shutdown(Shutdown::Both));
}

/// Registers a freshly connected relay pair, re-checking `blocked` UNDER the registry
/// lock: `set_blocked(true)` raises the flag before it drains the registry under the
/// same lock, so a pair is either drained by it or refused here — a connection accepted
/// before a partition can never survive the partition. `false` = caller closes both.
fn register_pair(
    blocked: &AtomicBool,
    conns: &Mutex<Vec<TcpStream>>,
    client: &TcpStream,
    upstream: &TcpStream,
) -> bool {
    let mut g = conns.lock().unwrap();
    if blocked.load(Ordering::SeqCst) {
        return false;
    }
    let (Ok(c2), Ok(u2)) = (client.try_clone(), upstream.try_clone()) else {
        return false;
    };
    g.push(c2);
    g.push(u2);
    true
}

impl Link {
    fn start(target: SocketAddr) -> Self {
        Self::start_with_hook(target, None)
    }

    fn start_with_hook(target: SocketAddr, hook: Option<AcceptHook>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let link = Link {
            addr,
            blocked: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            conns: Arc::new(Mutex::new(Vec::new())),
        };
        let (blocked, stop, conns) = (
            Arc::clone(&link.blocked),
            Arc::clone(&link.stop),
            Arc::clone(&link.conns),
        );
        thread::spawn(move || {
            for c in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(c) = c else { continue };
                if blocked.load(Ordering::SeqCst) {
                    drop(c.shutdown(Shutdown::Both));
                    continue;
                }
                let Ok(up) = TcpStream::connect_timeout(&target, Duration::from_millis(500)) else {
                    drop(c.shutdown(Shutdown::Both));
                    continue;
                };
                if let Some(h) = &hook {
                    h();
                }
                if !register_pair(&blocked, &conns, &c, &up) {
                    drop(c.shutdown(Shutdown::Both));
                    drop(up.shutdown(Shutdown::Both));
                    continue;
                }
                let (Ok(c2), Ok(up2)) = (c.try_clone(), up.try_clone()) else {
                    drop(c.shutdown(Shutdown::Both));
                    drop(up.shutdown(Shutdown::Both));
                    continue;
                };
                thread::spawn(move || pump(c, up));
                thread::spawn(move || pump(up2, c2));
            }
        });
        link
    }

    /// Raises/clears `blocked` BEFORE draining the registry under its lock (see
    /// [`register_pair`] for the other half of the race-free handshake).
    fn set_blocked(&self, on: bool) {
        self.blocked.store(on, Ordering::SeqCst);
        if on {
            for c in self.conns.lock().unwrap().drain(..) {
                drop(c.shutdown(Shutdown::Both));
            }
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.set_blocked(true);
        drop(TcpStream::connect_timeout(
            &self.addr,
            Duration::from_millis(200),
        ));
    }
}

struct Voter {
    raft: SocketAddr,
    client: SocketAddr,
    child: Option<Child>,
}

/// Three voter processes plus (optionally) a full mesh of per-direction proxies.
struct Cluster {
    root: PathBuf,
    voters: BTreeMap<u64, Voter>,
    links: BTreeMap<(u64, u64), Link>,
}

impl Cluster {
    fn new(proxied: bool) -> Self {
        let root = tempfile::Builder::new()
            .prefix("rk-ha-voter-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap()
            .keep();
        let pki = root.join("pki");
        let out = Command::new(BIN)
            .args(["ha-pki", "--out"])
            .arg(&pki)
            .args(["--voters", "1,2,3"])
            .output()
            .unwrap();
        assert!(out.status.success(), "ha-pki: {out:?}");
        let mut voters = BTreeMap::new();
        for id in IDS {
            voters.insert(
                id,
                Voter {
                    raft: free_addr(),
                    client: free_addr(),
                    child: None,
                },
            );
        }
        let mut links = BTreeMap::new();
        if proxied {
            for from in IDS {
                for to in IDS.iter().copied().filter(|t| *t != from) {
                    links.insert((from, to), Link::start(voters[&to].raft));
                }
            }
        }
        let mut c = Cluster {
            root,
            voters,
            links,
        };
        for id in IDS {
            c.spawn(id);
        }
        c
    }

    fn initial_cluster(&self, me: u64) -> String {
        IDS.iter()
            .map(|&j| {
                let addr = match self.links.get(&(me, j)) {
                    Some(l) if j != me => l.addr,
                    _ => self.voters[&j].raft,
                };
                format!("{j}={addr}")
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    fn data_dir(&self, id: u64) -> PathBuf {
        self.root.join(format!("node-{id}"))
    }

    fn spawn(&mut self, id: u64) {
        let log = std::fs::File::create(self.root.join(format!("node-{id}.log"))).unwrap();
        let child = self.command(id).stderr(log).spawn().unwrap();
        self.voters.get_mut(&id).unwrap().child = Some(child);
    }

    fn command(&self, id: u64) -> Command {
        let spec = self.initial_cluster(id);
        let v = &self.voters[&id];
        let mut cmd = Command::new(BIN);
        cmd.args(["server", "--ha-voter", "--node-id", &id.to_string()])
            .args(["--initial-cluster", &spec])
            .args(["--raft-bind-addr", &v.raft.to_string()])
            .args(["--client-bind-addr", &v.client.to_string()])
            .arg("--data-dir")
            .arg(self.data_dir(id))
            .arg("--raft-tls-dir")
            .arg(self.root.join("pki"))
            .args(["--cluster-id", "ha-voter-suite", "--wal-fdatasync"])
            .args(["--wal-segment-mib", "4", "--wal-slots", "8"])
            .args(["--raft-tick-ms", "50", "--write-timeout-ms", "2000"])
            .stdout(Stdio::null());
        cmd
    }

    fn sigkill(&mut self, id: u64) {
        let mut child = self.voters.get_mut(&id).unwrap().child.take().unwrap();
        child.kill().unwrap(); // SIGKILL
        child.wait().unwrap();
    }

    fn client(&self, id: u64) -> SocketAddr {
        self.voters[&id].client
    }

    fn status(&self, id: u64) -> Option<serde_json::Value> {
        match http(self.client(id), "GET", "/raft/status", b"")? {
            (200, b) => Some(json_of(&b)),
            _ => None,
        }
    }

    /// Waits until every voter in `among` reports the same leader (`!= 0`, in `among`)
    /// and that leader reports itself `leader`.
    fn wait_leader(&self, among: &[u64], timeout: Duration) -> u64 {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let leaders: Vec<u64> = among
                .iter()
                .filter_map(|&id| self.status(id))
                .filter_map(|s| s["leader"].as_u64())
                .collect();
            if let Some(&l) = leaders.first() {
                let agreed = leaders.len() == among.len() && leaders.iter().all(|x| *x == l);
                if agreed
                    && among.contains(&l)
                    && self.status(l).is_some_and(|s| s["role"] == "leader")
                {
                    return l;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "no agreed leader among {among:?} within {timeout:?}: {:?}",
            among.iter().map(|&i| self.status(i)).collect::<Vec<_>>()
        );
    }

    fn put(&self, id: u64, key: &str, value: &str) -> Option<(u16, String)> {
        http(
            self.client(id),
            "PUT",
            &format!("/kv/{key}"),
            value.as_bytes(),
        )
    }

    /// Serializable (local) view of `prefix` on voter `id`.
    fn local_items(&self, id: u64, prefix: &str) -> Option<BTreeMap<String, String>> {
        let (st, body) = http(
            self.client(id),
            "GET",
            &format!("/kv?prefix={prefix}&consistency=serializable"),
            b"",
        )?;
        if st != 200 {
            return None;
        }
        let v = json_of(&body);
        Some(
            v["items"]
                .as_object()?
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                .collect(),
        )
    }

    /// Waits until every voter in `ids` holds exactly `expected` under `prefix`.
    fn wait_converged(&self, ids: &[u64], prefix: &str, expected: &BTreeMap<String, String>) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let views: Vec<_> = ids.iter().map(|&i| self.local_items(i, prefix)).collect();
            if views.iter().all(|v| v.as_ref() == Some(expected)) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "voters {ids:?} did not converge on {} keys: counts {:?}",
                expected.len(),
                views
                    .iter()
                    .map(|v| v.as_ref().map(BTreeMap::len))
                    .collect::<Vec<_>>()
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn isolate(&self, id: u64, on: bool) {
        for ((from, to), link) in &self.links {
            if *from == id || *to == id {
                link.set_blocked(on);
            }
        }
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for v in self.voters.values_mut() {
            if let Some(mut c) = v.child.take() {
                drop(c.kill());
                drop(c.wait());
            }
        }
        self.links.clear();
        if !thread::panicking() {
            drop(std::fs::remove_dir_all(&self.root));
        }
    }
}

fn wait_healthy(c: &Cluster, id: u64) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if matches!(http(c.client(id), "GET", "/healthz", b""), Some((200, _))) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "voter {id} never became healthy; see {}",
        log_path(&c.root, id).display()
    );
}

/// `cmd` with `SIGXFSZ` ignored (an ignored signal survives `exec`), so that
/// [`fail_writes`] makes its file writes fail instead of killing it.
#[cfg(target_os = "linux")]
pub(super) fn with_failable_writes(cmd: &Command) -> Command {
    let mut sh = Command::new("bash");
    sh.args(["-c", r#"trap '' XFSZ; exec "$@""#, "bash"])
        .arg(cmd.get_program())
        .args(cmd.get_args());
    sh
}

/// Makes every later file write of `child` ([`with_failable_writes`]) fail in
/// the kernel, as on a full disk (`EFBIG` instead of `ENOSPC`). Pipes and
/// sockets keep working.
#[cfg(target_os = "linux")]
pub(super) fn fail_writes(child: &Child) {
    use rustix::process::{Pid, Resource, Rlimit, prlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    prlimit(Some(Pid::from_child(child)), Resource::Fsize, none).unwrap();
}

/// Copies `child`'s piped stderr to `log` until it exits: [`fail_writes`] would
/// stop the child from writing that file itself.
#[cfg(target_os = "linux")]
pub(super) fn copy_stderr(child: &mut Child, log: &Path) -> thread::JoinHandle<()> {
    let mut err = child.stderr.take().unwrap();
    let mut log = std::fs::File::create(log).unwrap();
    thread::spawn(move || {
        std::io::copy(&mut err, &mut log).unwrap();
    })
}

/// Waits up to `limit` for `child` to exit by itself.
#[cfg(target_os = "linux")]
pub(super) fn wait_exit(child: &mut Child, limit: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        thread::sleep(Duration::from_millis(50));
    }
    None
}

fn log_path(root: &Path, id: u64) -> PathBuf {
    root.join(format!("node-{id}.log"))
}

/// Writes `n` keys `prefix/<start..start+n>` through `leader`, asserting each is acked.
fn write_acked(
    c: &Cluster,
    leader: u64,
    prefix: &str,
    range: core::ops::Range<u32>,
    acked: &mut BTreeMap<String, String>,
) {
    for i in range {
        let (k, v) = (format!("{prefix}/w-{i:05}"), format!("v{i}"));
        let r = c.put(leader, &k, &v);
        assert!(
            matches!(r, Some((200, _))),
            "write {k} via leader {leader}: {r:?}"
        );
        acked.insert(k, v);
    }
}

/// An isolated minority leader must answer a linearizable read only with a retriable
/// unavailability (`503`/`504`) or not at all (transport error / timeout). Any other
/// answer — `200`, a stale `404`, any `2xx`/`3xx`/`4xx` — is a definitive (possibly
/// stale) read and fails the fencing check.
fn minority_read_fenced(r: Option<&(u16, String)>) -> bool {
    matches!(r, None | Some((503 | 504, _)))
}

const LEASE: &str = "leases/kube-system/kube-scheduler";

/// RV-guarded `coordination.k8s.io/v1` Lease write (`if_mod_rev = 0` = acquire-by-create).
fn lease_put(c: &Cluster, id: u64, holder: &str, if_mod_rev: u64) -> Option<(u16, String)> {
    let body = serde_json::json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": "kube-scheduler", "namespace": "kube-system"},
        "spec": {"holderIdentity": holder, "leaseDurationSeconds": 15},
    })
    .to_string();
    http(
        c.client(id),
        "PUT",
        &format!("/kv/{LEASE}?if_mod_rev={if_mod_rev}"),
        body.as_bytes(),
    )
}

/// The object a Lease holder's controller writes under its fencing token.
const PROTECTED: &str = "chaos/lease-fencing/kube-scheduler";

/// A controller write of [`PROTECTED`] fenced on the writer's Lease token (the Lease
/// `mod_rev` it holds) and guarded on the object's own `mod_rev` (`0` = create).
fn fenced_put(
    c: &Cluster,
    id: u64,
    writer: &str,
    token: u64,
    if_mod_rev: u64,
) -> Option<(u16, String)> {
    let path =
        format!("/kv/{PROTECTED}?if_mod_rev={if_mod_rev}&fence_key={LEASE}&fence_mod_rev={token}");
    http(c.client(id), "PUT", &path, writer.as_bytes())
}

/// The committed revision of a `200` lease write (panics with the answer otherwise).
fn lease_ok(r: Option<(u16, String)>, what: &str) -> u64 {
    match r {
        Some((200, body)) => json_of(&body)["revision"]
            .as_u64()
            .unwrap_or_else(|| panic!("{what}: no revision in {body}")),
        other => panic!("{what}: expected 200, got {other:?}"),
    }
}

/// Asserts a lease write was fenced with `409 Conflict` reporting `current` as the
/// key's live `mod_rev`.
fn assert_lease_conflict(r: Option<(u16, String)>, current: u64, what: &str) {
    match r {
        Some((409, body)) => assert_eq!(
            json_of(&body)["mod_rev"].as_u64(),
            Some(current),
            "{what}: {body}"
        ),
        other => panic!("{what}: expected 409 Conflict, got {other:?}"),
    }
}

fn closed_by_peer(s: &mut TcpStream) -> bool {
    let mut buf = [0u8; 8];
    match s.read(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
        ),
    }
}

#[test]
fn minority_read_fencing_rejects_every_definitive_answer() {
    assert!(minority_read_fenced(None));
    for st in [503, 504] {
        assert!(minority_read_fenced(Some(&(st, String::new()))), "{st}");
    }
    for st in [200, 201, 204, 301, 304, 400, 404, 409, 500] {
        assert!(
            !minority_read_fenced(Some(&(st, String::new()))),
            "{st} must fail the minority read fencing check"
        );
    }
}

/// P1-4 regression: an `isolate()` that lands between the proxy's upstream connect and
/// the relay registration must still drop that connection (never relayed, never left
/// registered).
#[test]
fn link_rechecks_blocked_under_registry_lock_before_relaying() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let (up_tx, up_rx) = mpsc::sync_channel::<TcpStream>(4);
    thread::spawn(move || {
        for s in upstream.incoming().flatten() {
            if up_tx.send(s).is_err() {
                break;
            }
        }
    });
    let (at_tx, at_rx) = mpsc::sync_channel::<()>(1);
    let (go_tx, go_rx) = mpsc::sync_channel::<()>(1);
    let (at_tx, go_rx) = (Mutex::new(at_tx), Mutex::new(go_rx));
    let hook: AcceptHook = Arc::new(move || {
        let _parked = at_tx.lock().unwrap().send(()).is_ok();
        let _released = go_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(10))
            .is_ok();
    });
    let link = Link::start_with_hook(up_addr, Some(hook));
    let mut client = TcpStream::connect(link.addr).unwrap();
    // Parked after the upstream connect, before registration.
    at_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let mut up = up_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    link.set_blocked(true); // the concurrent `isolate()`: drains an empty registry
    go_tx.send(()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    drop(client.write_all(b"ping"));
    assert!(
        closed_by_peer(&mut client),
        "client half of a raced connection survived the partition"
    );
    assert!(
        closed_by_peer(&mut up),
        "upstream half of a raced connection survived the partition"
    );
    assert!(
        link.conns.lock().unwrap().is_empty(),
        "raced pair was registered"
    );
}

#[test]
fn ha_voters_elect_replicate_and_survive_leader_sigkill() {
    let mut c = Cluster::new(false);
    for id in IDS {
        wait_healthy(&c, id);
    }
    let leader = c.wait_leader(&IDS, Duration::from_secs(20));
    let mut acked = BTreeMap::new();
    write_acked(&c, leader, "kill", 0..40, &mut acked);

    // A follower refuses writes (503 + leader hint) and serves linearizable reads.
    let follower = IDS.into_iter().find(|i| *i != leader).unwrap();
    let (st, body) = c.put(follower, "kill/refused", "x").unwrap();
    assert_eq!(st, 503, "follower write: {body}");
    assert_eq!(json_of(&body)["leader"].as_u64(), Some(leader));
    let (st, body) = http(c.client(follower), "GET", "/kv/kill/w-00039", b"").unwrap();
    assert_eq!(st, 200, "{body}");
    assert_eq!(json_of(&body)["value"], "v39");
    // Non-UTF-8 PUT bodies are rejected with 400 and never appear in point or list reads.
    let (st, body) = http(c.client(leader), "PUT", "/kv/kill/bad-utf8", &[0xff]).unwrap();
    assert_eq!(st, 400, "invalid UTF-8 PUT must be rejected: {body}");
    let (st, body) = http(c.client(leader), "GET", "/kv/kill/bad-utf8", b"").unwrap();
    assert_eq!(st, 404, "rejected invalid UTF-8 key must not exist: {body}");
    c.wait_converged(&IDS, "kill", &acked);

    // Lease fencing: RV-guarded acquire / renew / takeover on the replicated store.
    let r1 = lease_ok(lease_put(&c, leader, "sched-a", 0), "acquire by create");
    assert_lease_conflict(
        lease_put(&c, leader, "sched-b", 0),
        r1,
        "second create of a held lease",
    );
    let r2 = lease_ok(lease_put(&c, leader, "sched-a", r1), "renew");
    assert!(r2 > r1, "renew must advance the lease RV: {r1} -> {r2}");
    assert_lease_conflict(
        lease_put(&c, leader, "sched-a", r1),
        r2,
        "stale-RV renew by the holder",
    );
    let p1 = lease_ok(
        fenced_put(&c, leader, "sched-a", r2, 0),
        "holder's fenced controller write",
    );
    let r3 = lease_ok(lease_put(&c, leader, "sched-b", r2), "takeover");
    assert_lease_conflict(
        lease_put(&c, leader, "sched-a", r2),
        r3,
        "stale-RV renew by the deposed holder",
    );
    // The deposed holder's delayed controller write lands AFTER the takeover and BEFORE
    // the new holder touched the object (its `if_mod_rev` still matches): the stale Lease
    // token alone must fence it, atomically, without modifying the object.
    assert_lease_conflict(
        fenced_put(&c, leader, "sched-a-delayed", r2, p1),
        r3,
        "deposed holder's delayed fenced write",
    );
    let (st, body) = http(c.client(leader), "GET", &format!("/kv/{PROTECTED}"), b"").unwrap();
    assert_eq!(st, 200, "{body}");
    assert_eq!(json_of(&body)["mod_rev"].as_u64(), Some(p1), "{body}");
    assert_eq!(json_of(&body)["value"], "sched-a", "{body}");
    let p2 = lease_ok(
        fenced_put(&c, leader, "sched-b", r3, p1),
        "new holder's fenced controller write",
    );
    assert!(
        p2 > p1,
        "fenced write must advance the object RV: {p1} -> {p2}"
    );
    let (st, body) = http(
        c.client(leader),
        "PUT",
        &format!("/kv/{PROTECTED}?fence_key={LEASE}"),
        b"x",
    )
    .unwrap();
    assert_eq!(
        st, 400,
        "fence_key without fence_mod_rev must be rejected: {body}"
    );
    let (st, body) = http(
        c.client(leader),
        "PUT",
        &format!("/kv/{LEASE}?if_mod_rev=abc"),
        b"{}",
    )
    .unwrap();
    assert_eq!(st, 400, "malformed if_mod_rev must be rejected: {body}");
    let (st, body) = http(c.client(follower), "GET", &format!("/kv/{LEASE}"), b"").unwrap();
    assert_eq!(st, 200, "{body}");
    let v = json_of(&body);
    assert_eq!(v["mod_rev"].as_u64(), Some(r3), "{body}");
    assert!(
        v["value"].as_str().unwrap_or_default().contains("sched-b"),
        "{body}"
    );

    // SIGKILL the leader: the survivors elect a new one and keep committing.
    let killed_at = Instant::now();
    c.sigkill(leader);
    let rest: Vec<u64> = IDS.into_iter().filter(|i| *i != leader).collect();
    let new_leader = c.wait_leader(&rest, Duration::from_secs(15));
    let failover = killed_at.elapsed();
    assert_ne!(new_leader, leader);
    assert!(
        failover < Duration::from_secs(10),
        "failover took {failover:?}"
    );
    write_acked(&c, new_leader, "kill", 40..80, &mut acked);
    c.wait_converged(&rest, "kill", &acked);

    // The killed voter restarts on its own WAL, rejoins as a follower and catches up.
    c.spawn(leader);
    wait_healthy(&c, leader);
    c.wait_converged(&IDS, "kill", &acked);
    let (st, body) = http(c.client(leader), "GET", "/kv/kill/w-00079", b"").unwrap();
    assert_eq!(st, 200, "linearizable read on the rejoined voter: {body}");
    assert_eq!(json_of(&body)["value"], "v79");
    let s = c.status(leader).unwrap();
    assert_eq!(s["leader"].as_u64(), Some(new_leader), "{s}");
}

#[test]
fn ha_isolated_minority_leader_never_acks_and_heals_without_stale_writes() {
    let c = Cluster::new(true);
    for id in IDS {
        wait_healthy(&c, id);
    }
    let old = c.wait_leader(&IDS, Duration::from_secs(20));
    let mut acked = BTreeMap::new();
    write_acked(&c, old, "part", 0..20, &mut acked);
    c.wait_converged(&IDS, "part", &acked);
    // `sched-a` holds the Lease through the soon-to-be-isolated leader.
    let held = lease_ok(lease_put(&c, old, "sched-a", 0), "acquire before partition");

    // Isolate the leader: it is now a minority of one.
    c.isolate(old, true);
    let mut stale = Vec::new();
    for i in 0..3 {
        let k = format!("part/stale-{i}");
        let r = c.put(old, &k, "stale");
        assert!(
            !matches!(r, Some((200, _))),
            "isolated minority acknowledged {k}: {r:?}"
        );
        stale.push(k);
    }
    // The partitioned holder's renew through the minority is never acknowledged.
    let r = lease_put(&c, old, "sched-a", held);
    assert!(
        !matches!(r, Some((200, _))),
        "isolated minority acknowledged a lease renew: {r:?}"
    );
    let majority: Vec<u64> = IDS.into_iter().filter(|i| *i != old).collect();
    let new_leader = c.wait_leader(&majority, Duration::from_secs(15));
    assert_ne!(new_leader, old);
    write_acked(&c, new_leader, "part", 20..40, &mut acked);
    // The minority cannot serve a linearizable read either: neither `200` nor a stale
    // `404` for the acknowledged key — only `503`/`504` or a transport error/timeout.
    let r = http(c.client(old), "GET", "/kv/part/w-00000", b"");
    assert!(
        minority_read_fenced(r.as_ref()),
        "minority linearizable read gave a definitive answer: {r:?}"
    );
    let r = http(c.client(old), "GET", "/kv/part/w-00039", b"");
    assert!(
        minority_read_fenced(r.as_ref()),
        "minority linearizable read of a majority-only key gave a definitive answer: {r:?}"
    );
    // `sched-b` takes the Lease over on the majority (RV-guarded on the holder's RV).
    let taken = lease_ok(
        lease_put(&c, new_leader, "sched-b", held),
        "takeover on the majority",
    );

    // Heal: every voter converges on exactly the acknowledged writes.
    c.isolate(old, false);
    c.wait_converged(&IDS, "part", &acked);
    // The deposed, formerly partitioned holder's stale-RV renew is fenced with 409.
    let leader_now = c.wait_leader(&IDS, Duration::from_secs(10));
    assert_lease_conflict(
        lease_put(&c, leader_now, "sched-a", held),
        taken,
        "stale-RV renew by the healed, deposed holder",
    );
    for id in IDS {
        let items = c.local_items(id, "part").unwrap();
        for k in &stale {
            assert!(!items.contains_key(k), "voter {id} holds unacked {k}");
        }
    }
    assert_eq!(leader_now, new_leader);
}

/// A leader whose WAL write fails cannot resume in the same process, so it must
/// exit with a failure (and be restarted) instead of staying up without serving.
/// The other voters take over, and the restarted voter rejoins with every
/// acknowledged write.
#[cfg(target_os = "linux")]
#[test]
fn failed_wal_write_ends_the_voter_and_a_restart_rejoins() {
    let mut c = Cluster::new(false);
    let mut acked = BTreeMap::new();
    c.wait_leader(&IDS, Duration::from_secs(20));
    for id in IDS {
        c.sigkill(id);
    }
    let mut logs = BTreeMap::new();
    for id in IDS {
        let mut child = with_failable_writes(&c.command(id))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        logs.insert(id, copy_stderr(&mut child, &log_path(&c.root, id)));
        c.voters.get_mut(&id).unwrap().child = Some(child);
    }
    let leader = c.wait_leader(&IDS, Duration::from_secs(20));
    write_acked(&c, leader, "full", 0..20, &mut acked);

    let mut child = c.voters.get_mut(&leader).unwrap().child.take().unwrap();
    fail_writes(&child);
    // The two followers alone are a quorum, so the leader may still acknowledge
    // this write. An acknowledged write must survive; any other is undecided.
    let last = c.put(leader, "last/w", "v");
    let status = wait_exit(&mut child, Duration::from_secs(15));
    drop(child.kill());
    drop(child.wait());
    logs.remove(&leader).unwrap().join().unwrap();
    let log = std::fs::read_to_string(log_path(&c.root, leader)).unwrap();
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(1),
        "the stopped voter must exit with a failure: {status:?}\n{log}"
    );
    assert!(log.contains("event=replica_stopped"), "{log}");

    let rest: Vec<u64> = IDS.into_iter().filter(|id| *id != leader).collect();
    let next = c.wait_leader(&rest, Duration::from_secs(20));
    write_acked(&c, next, "full", 20..40, &mut acked);
    c.spawn(leader);
    c.wait_leader(&IDS, Duration::from_secs(20));
    c.wait_converged(&IDS, "full", &acked);
    if matches!(last, Some((200, _))) {
        let kept = BTreeMap::from([("last/w".to_owned(), "v".to_owned())]);
        c.wait_converged(&IDS, "last", &kept);
    }
}
