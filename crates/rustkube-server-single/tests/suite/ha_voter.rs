//! `server --ha-voter`: three real `rustkube-server-single` voter processes (durable
//! `rk-raft-store-ha` WAL + mTLS peer transport) form one Raft quorum.
//!
//! * elect exactly one leader and replicate acknowledged writes to every voter;
//! * survive `SIGKILL` of the leader: re-election, zero acknowledged-write loss,
//!   continued writes, and a clean rejoin + catch-up of the killed voter;
//! * an isolated (minority) old leader never acknowledges a write, the majority keeps
//!   committing, and after the partition heals every voter converges with none of the
//!   minority's unacknowledged writes.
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
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_rustkube-server-single");
const IDS: [u64; 3] = [1, 2, 3];

fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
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

impl Link {
    fn start(target: SocketAddr) -> Self {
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
                    drop(c);
                    continue;
                }
                let Ok(up) = TcpStream::connect_timeout(&target, Duration::from_millis(500)) else {
                    continue;
                };
                {
                    let mut g = conns.lock().unwrap();
                    g.push(c.try_clone().unwrap());
                    g.push(up.try_clone().unwrap());
                }
                let (c2, up2) = (c.try_clone().unwrap(), up.try_clone().unwrap());
                thread::spawn(move || pump(c, up));
                thread::spawn(move || pump(up2, c2));
            }
        });
        link
    }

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
            .tempdir()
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
        let spec = self.initial_cluster(id);
        let v = &self.voters[&id];
        let log = std::fs::File::create(self.root.join(format!("node-{id}.log"))).unwrap();
        let child = Command::new(BIN)
            .args(["server", "--ha-voter", "--node-id", &id.to_string()])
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
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.voters.get_mut(&id).unwrap().child = Some(child);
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
    let majority: Vec<u64> = IDS.into_iter().filter(|i| *i != old).collect();
    let new_leader = c.wait_leader(&majority, Duration::from_secs(15));
    assert_ne!(new_leader, old);
    write_acked(&c, new_leader, "part", 20..40, &mut acked);
    // The minority cannot serve a linearizable read either.
    let r = http(c.client(old), "GET", "/kv/part/w-00000", b"");
    assert!(
        !matches!(r, Some((200, _))),
        "minority linearizable read: {r:?}"
    );

    // Heal: every voter converges on exactly the acknowledged writes.
    c.isolate(old, false);
    c.wait_converged(&IDS, "part", &acked);
    for id in IDS {
        let items = c.local_items(id, "part").unwrap();
        for k in &stale {
            assert!(!items.contains_key(k), "voter {id} holds unacked {k}");
        }
    }
    assert_eq!(c.wait_leader(&IDS, Duration::from_secs(10)), new_leader);
}
