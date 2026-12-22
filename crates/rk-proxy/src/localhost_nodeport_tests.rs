//! Endpoint choice against a model under virtual time, and the listeners over
//! real loopback sockets under seeded churn.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rk_proxy_model::BackendEndpoint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

use super::{LocalhostNodePortProxy, LocalhostTarget, Picker};

const WAIT: Duration = Duration::from_secs(10);

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap_or(0)
    }

    /// A non-empty subset.
    fn some<T: Copy>(&mut self, xs: &[T]) -> Vec<T> {
        let mut out: Vec<T> = xs.iter().copied().filter(|_| self.below(2) == 0).collect();
        if out.is_empty() {
            out.extend(xs.get(self.below(xs.len())).copied());
        }
        out
    }
}

fn target(endpoints: &[BackendEndpoint], affinity: Option<Duration>) -> LocalhostTarget {
    LocalhostTarget {
        endpoints: Arc::from(endpoints),
        affinity,
    }
}

fn pod(n: u8) -> BackendEndpoint {
    BackendEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 244, 0, n)), 8080)
}

/// Upstream's contract (`localnodeportproxy` `pickEndpoint` / `update`) as a
/// model, over random picks, endpoint and affinity changes and time steps.
#[test]
fn picks_follow_the_affinity_contract() {
    let pods: Vec<BackendEndpoint> = (1..=4).map(pod).collect();
    let (mut kept, mut expired, mut evicted) = (0u32, 0u32, 0u32);
    for seed in 0..2_000 {
        let mut rng = Rng(seed);
        let mut now = Instant::now();
        let mut eps = rng.some(&pods);
        let mut affinity = None;
        let mut picker = Picker::new(target(&eps, affinity));
        // The pin the contract says is in force: endpoint and last use.
        let mut pin: Option<(BackendEndpoint, Instant)> = None;
        for step in 0..40 {
            match rng.below(6) {
                0 => {
                    eps = rng.some(&pods);
                    picker.update(&target(&eps, affinity));
                }
                1 => {
                    let new = [None, Some(10), Some(60)].get(rng.below(3)).copied();
                    let new = new.flatten().map(Duration::from_secs);
                    if new != affinity {
                        pin = None;
                    }
                    affinity = new;
                    picker.update(&target(&eps, affinity));
                }
                2 => {
                    now += Duration::from_secs([1, 10, 11, 60].get(rng.below(4)).map_or(1, |s| *s));
                }
                _ => {
                    let got = picker.pick(now).expect("endpoints exist");
                    let ctx = format!("seed {seed} step {step}");
                    assert!(eps.contains(&got), "{ctx}: {got:?} not in {eps:?}");
                    if let (Some(timeout), Some((ep, used))) = (affinity, pin) {
                        if now - used > timeout {
                            expired += 1;
                        } else if eps.contains(&ep) {
                            assert_eq!(got, ep, "{ctx}: left a live pin");
                            kept += 1;
                        } else {
                            evicted += 1;
                        }
                    }
                    pin = affinity.map(|_| (got, now));
                }
            }
        }
    }
    assert!(kept > 1_000 && expired > 1_000 && evicted > 1_000);
}

#[test]
fn picks_without_affinity_cover_every_endpoint() {
    let pods: Vec<BackendEndpoint> = (1..=5).map(pod).collect();
    let mut picker = Picker::new(target(&pods, None));
    let now = Instant::now();
    let picked: BTreeSet<_> = (0..pods.len()).filter_map(|_| picker.pick(now)).collect();
    assert_eq!(picked, pods.iter().copied().collect());
    assert_eq!(Picker::new(target(&[], None)).pick(now), None);
}

/// A loopback address no other test (or process) uses.
fn own_loopback(test: u8) -> IpAddr {
    let [_, _, hi, lo] = std::process::id().to_be_bytes();
    IpAddr::V4(Ipv4Addr::new(127, 64 | (hi & 0x3f), lo, test))
}

/// Sends its id byte, then echoes until EOF.
struct Backend {
    ep: BackendEndpoint,
    task: JoinHandle<()>,
}

impl Backend {
    async fn start(ip: IpAddr, id: u8) -> Self {
        let l = TcpListener::bind((ip, 0)).await.expect("bind backend");
        let port = l.local_addr().expect("addr").port();
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    if s.write_all(&[id]).await.is_ok() {
                        let (mut r, mut w) = s.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await.ok();
                        let _ = w.shutdown().await.ok();
                    }
                });
            }
        });
        Self {
            ep: BackendEndpoint::new(ip, port),
            task,
        }
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn open(addr: SocketAddr) -> (TcpStream, u8) {
    let mut s = timeout(WAIT, TcpStream::connect(addr))
        .await
        .expect("connect timeout")
        .expect("connect");
    let id = timeout(WAIT, s.read_u8())
        .await
        .expect("id timeout")
        .expect("id");
    (s, id)
}

/// Sends `payload`, half-closes, and returns everything echoed back.
async fn echo(s: TcpStream, payload: Vec<u8>) -> Vec<u8> {
    let (mut r, mut w) = s.into_split();
    let send = tokio::spawn(async move {
        w.write_all(&payload).await.expect("send");
        w.shutdown().await.expect("half-close");
        w
    });
    let mut got = Vec::new();
    timeout(WAIT, r.read_to_end(&mut got))
        .await
        .expect("echo timeout")
        .expect("echo");
    drop(send.await.expect("sender"));
    got
}

async fn assert_closed(mut s: TcpStream, ctx: &str) {
    let r = timeout(WAIT, s.read_u8()).await;
    let r = r.unwrap_or_else(|e| panic!("{ctx}: still open ({e})"));
    assert!(r.is_err(), "{ctx}: read {r:?} from a closed connection");
}

/// Real sockets under churn: the listening set is exactly the desired set,
/// each connection reaches a current endpoint and carries its bytes intact,
/// open connections survive endpoint changes and die with their port.
#[tokio::test]
async fn listeners_track_desired_state_under_churn() {
    let ip = own_loopback(1);
    let mut backends = Vec::new();
    for id in 0..4 {
        backends.push(Backend::start(ip, id).await);
    }
    let eps: Vec<BackendEndpoint> = backends.iter().map(|b| b.ep).collect();
    let id_of = |ep: &BackendEndpoint| eps.iter().position(|e| e == ep).expect("known");
    let front = own_loopback(2);
    let ports: Vec<SocketAddr> = (30_001..30_005)
        .map(|p| SocketAddr::new(front, p))
        .collect();

    for seed in 0..8 {
        let mut rng = Rng(seed);
        let mut proxy = LocalhostNodePortProxy::default();
        let mut desired: BTreeMap<SocketAddr, LocalhostTarget> = BTreeMap::new();
        let mut held: Vec<(SocketAddr, TcpStream)> = Vec::new();
        for step in 0..60 {
            let ctx = format!("seed {seed} step {step}");
            let port = *ports.get(rng.below(ports.len())).expect("port");
            if rng.below(3) == 0 {
                desired.remove(&port);
            } else {
                let affinity = (rng.below(2) == 0).then_some(Duration::from_secs(60));
                desired.insert(port, target(&rng.some(&eps), affinity));
            }
            proxy.sync(&desired).await;
            assert_eq!(
                proxy.listening(),
                desired.keys().copied().collect::<Vec<_>>(),
                "{ctx}"
            );

            // Held connections: gone with their port, else still relaying.
            for (addr, mut s) in core::mem::take(&mut held) {
                if desired.contains_key(&addr) {
                    s.write_all(b"x").await.expect("held write");
                    let b = timeout(WAIT, s.read_u8()).await.expect("held timeout");
                    assert_eq!(b.expect("held read"), b'x', "{ctx}");
                    held.push((addr, s));
                } else {
                    assert_closed(s, &ctx).await;
                }
            }
            for addr in &ports {
                let Some(t) = desired.get(addr) else {
                    let e = TcpStream::connect(addr).await.expect_err("no listener");
                    assert_eq!(e.kind(), ErrorKind::ConnectionRefused, "{ctx}");
                    continue;
                };
                let (s, id) = open(*addr).await;
                let allowed: Vec<usize> = t.endpoints.iter().map(&id_of).collect();
                assert!(
                    allowed.contains(&usize::from(id)),
                    "{ctx}: {id} not in {allowed:?}"
                );
                if t.affinity.is_some() {
                    assert_eq!(open(*addr).await.1, id, "{ctx}: affinity");
                }
                if rng.below(4) == 0 {
                    held.push((*addr, s));
                } else {
                    let payload: Vec<u8> = (0..rng.below(100_000))
                        .map(|i| i.to_le_bytes().first().copied().unwrap_or(0))
                        .collect();
                    assert!(
                        echo(s, payload.clone()).await == payload,
                        "{ctx}: bytes differ"
                    );
                }
            }
        }
        proxy.shutdown().await;
        for (_, s) in held {
            assert_closed(s, "after shutdown").await;
        }
        assert!(proxy.listening().is_empty());
        for addr in &ports {
            drop(TcpListener::bind(addr).await.expect("port is free again"));
        }
        assert_eq!(proxy.bind_failures(), 0);
    }
}

/// A port another process holds neither fails nor blocks the sync of the
/// others, and is taken over once released.
#[tokio::test]
async fn port_in_use_is_retried_in_the_background() {
    let ip = own_loopback(3);
    let backend = Backend::start(ip, 7).await;
    let squatter = TcpListener::bind((ip, 30_001)).await.expect("squat");
    let busy = squatter.local_addr().expect("addr");
    let free = SocketAddr::new(ip, 30_002);
    let t = target(&[backend.ep], None);
    let desired = BTreeMap::from([(busy, t.clone()), (free, t)]);

    let mut proxy = LocalhostNodePortProxy::default();
    proxy.sync(&desired).await;
    assert_eq!(proxy.listening(), vec![free]);
    assert_eq!(proxy.bind_failures(), 1);
    assert_eq!(open(free).await.1, 7);
    proxy.sync(&desired).await;
    assert_eq!(proxy.bind_failures(), 1, "one failure per wanted port");

    drop(squatter);
    timeout(WAIT, async {
        while proxy.listening().len() != 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("port never taken over");
    assert_eq!(open(busy).await.1, 7);
    proxy.shutdown().await;
}

/// A dead backend and a backend that dies mid-reply both surface as a reset:
/// a clean EOF would pass a truncated reply off as complete.
#[tokio::test]
async fn backend_failures_reset_the_client() {
    let ip = own_loopback(4);
    let front = SocketAddr::new(ip, 30_001);
    let mut proxy = LocalhostNodePortProxy::default();

    let gone = Backend::start(ip, 0).await.ep;
    // Dropped above: wait until its port refuses.
    timeout(WAIT, async {
        while TcpStream::connect((gone.ip, gone.port)).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("backend still up");
    proxy
        .sync(&BTreeMap::from([(front, target(&[gone], None))]))
        .await;
    let mut s = TcpStream::connect(front).await.expect("connect");
    let e = timeout(WAIT, s.read_u8()).await.expect("timeout");
    assert_eq!(
        e.expect_err("no backend").kind(),
        ErrorKind::ConnectionReset
    );

    let l = TcpListener::bind((ip, 0)).await.expect("bind");
    let ep = BackendEndpoint::new(ip, l.local_addr().expect("addr").port());
    proxy
        .sync(&BTreeMap::from([(front, target(&[ep], None))]))
        .await;
    let mut s = TcpStream::connect(front).await.expect("connect");
    let (mut b, _) = l.accept().await.expect("accept");
    b.write_all(b"half").await.expect("write");
    let mut buf = [0u8; 4];
    timeout(WAIT, s.read_exact(&mut buf))
        .await
        .expect("timeout")
        .expect("first half");
    super::abort(&b);
    drop(b);
    let e = timeout(WAIT, s.read_u8()).await.expect("timeout");
    assert_eq!(e.expect_err("cut reply").kind(), ErrorKind::ConnectionReset);
    proxy.shutdown().await;
}
