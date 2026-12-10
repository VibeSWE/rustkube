//! Real sockets: three `HaRaftStore`s (`LinuxDirectStore` WAL + `DirCheckpointStore`)
//! over TCP + rustls TLS 1.3 mutual auth on loopback — election, writes, leader kill,
//! failover, linearizable reads everywhere, learner catch-up from a snapshot, promote,
//! clean shutdown — plus the transport's identity / cluster / CA rejection paths, peer
//! re-addressing, the first frame after a peer restart (F-053) and shutdown under
//! concurrent inbound connections.

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, LeafKeyUsage, SystemClock};
use rk_raft_store::ha::observe::{ForeignMismatch, RaftObservation, RaftObserver};
use rk_raft_store::ha::tls::{
    ALPN_RAFT, ALPN_RAFT_FWD, ALPN_RAFT_FWD_WAL3, TlsIdentity, TlsTransport, TlsTransportConfig,
    peer_dns_name,
};
use rk_raft_store::ha::{
    HaConfig, HaRaftStore, HaStoreConfig, Message, MsgBody, RaftTransport, ReadConsistency, Role,
};
use rk_raft_store::{DirCheckpointOptions, DirCheckpointStore};
use rk_store_api::{KvStore, StoreError, TxnOutcome, TxnRequest};
use rk_wal::{Geometry, LinuxDirectStore, LinuxStoreConfig, SyncChoice, SyncMode};

const CLUSTER: u64 = 0x7155;
const SUFFIX: &str = "raft.test.local";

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
        thread::park_timeout(Duration::from_millis(50));
    }
}

fn test_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rk-raft-ha-{name}-{}", std::process::id()));
    drop(fs::remove_dir_all(&d));
    fs::create_dir_all(&d).unwrap();
    d
}

struct Pki {
    ca: ClusterCa,
}

impl Pki {
    fn new() -> Self {
        Pki {
            ca: ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap(),
        }
    }

    fn identity(&self, cert_for: u64) -> TlsIdentity {
        let mut spec = LeafCertSpec::server(
            format!("node-{cert_for}"),
            vec![peer_dns_name(cert_for, SUFFIX)],
            Vec::new(),
        );
        spec.usages = LeafKeyUsage::ClientAndServerAuth;
        let leaf = self.ca.sign_leaf(&spec, &SystemClock).unwrap();
        TlsIdentity {
            ca_der: self.ca.cert_der().to_vec(),
            cert_chain_der: vec![leaf.cert_der.clone()],
            key_pkcs8_der: leaf.key_pkcs8_der.to_vec(),
        }
    }
}

fn transport_cfg(
    id: u64,
    identity: TlsIdentity,
    peers: &BTreeMap<u64, SocketAddr>,
) -> TlsTransportConfig {
    let mut t = TlsTransportConfig::new(CLUSTER, id, identity);
    t.dns_suffix = SUFFIX.to_owned();
    t.peers = peers
        .iter()
        .filter(|(p, _)| **p != id)
        .map(|(p, a)| (*p, *a))
        .collect();
    t.backoff_min = Duration::from_millis(20);
    t.backoff_max = Duration::from_millis(200);
    t.thread_stack_bytes = 512 * 1024;
    t
}

fn open_node(
    root: &Path,
    id: u64,
    voters: &[u64],
    pki: &Pki,
    listener: TcpListener,
    peers: &BTreeMap<u64, SocketAddr>,
) -> HaRaftStore {
    let dir = root.join(format!("n{id}"));
    fs::create_dir_all(&dir).unwrap();
    let wal = LinuxStoreConfig {
        geometry: Geometry {
            segment_len: 1 << 20,
            slots: 8,
        },
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        ..LinuxStoreConfig::new(dir.join("wal"))
    };
    let wal = LinuxDirectStore::open(wal).unwrap();
    let ckpts = DirCheckpointStore::open_with(
        dir.join("snap"),
        DirCheckpointOptions {
            allow_volatile: true,
        },
    )
    .unwrap();
    let mut ha = HaConfig::new(CLUSTER, id, voters);
    ha.checkpoint_every_entries = 0;
    ha.log_retain_entries = 4;
    ha.node.snapshot_chunk_bytes = 8 * 1024;
    ha.node.seed = 0xA11CE ^ id;
    let mut cfg = HaStoreConfig::new(ha);
    cfg.tick = Duration::from_millis(20);
    let tcfg = transport_cfg(id, pki.identity(id), peers);
    HaRaftStore::open(cfg, wal, ckpts, move |inbound| {
        TlsTransport::start(tcfg, listener, inbound)
    })
    .unwrap()
}

fn wait_for<T>(what: &str, timeout: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(start.elapsed() < timeout, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_leader(stores: &BTreeMap<u64, HaRaftStore>) -> u64 {
    wait_for(
        "a leader known to every replica",
        Duration::from_secs(15),
        || {
            let st: Vec<_> = stores.values().filter_map(|s| s.status().ok()).collect();
            let leader = st.iter().find(|s| s.role == Role::Leader)?;
            st.iter()
                .all(|s| s.leader == leader.id && s.term == leader.term)
                .then_some(leader.id)
        },
    )
}

fn write(s: &HaRaftStore, key: &str, val: &str) -> u64 {
    wait_for(
        "a committed write",
        Duration::from_secs(10),
        || match block_on(s.txn(TxnRequest::put(
            Bytes::from(key.to_owned()),
            Bytes::from(val.to_owned()),
        ))) {
            Ok(TxnOutcome::Committed { rev, .. }) => Some(rev.get()),
            Ok(other) => panic!("put {key}: {other:?}"),
            Err(StoreError::Transient(_)) => None,
            Err(e) => panic!("put {key}: {e:?}"),
        },
    )
}

fn read(s: &HaRaftStore, key: &str) -> Option<Bytes> {
    wait_for(
        "a linearizable read",
        Duration::from_secs(10),
        || match block_on(s.get(key.as_bytes(), None)) {
            Ok((e, _)) => Some(e.map(|e| e.value)),
            Err(StoreError::Transient(_)) => None,
            Err(e) => panic!("get {key}: {e:?}"),
        },
    )
}

#[test]
fn mtls_three_replicas_failover_learner_catchup_and_clean_shutdown() {
    let root = test_dir("mtls3");
    let pki = Pki::new();
    let listeners: BTreeMap<u64, TcpListener> = (1..=4)
        .map(|id| (id, TcpListener::bind("127.0.0.1:0").unwrap()))
        .collect();
    let peers: BTreeMap<u64, SocketAddr> = listeners
        .iter()
        .map(|(id, l)| (*id, l.local_addr().unwrap()))
        .collect();
    let mut listeners = listeners;
    let mut stores: BTreeMap<u64, HaRaftStore> = BTreeMap::new();
    // The voters do not know replica 4's address yet (it is added at runtime).
    let mut voters_peers = peers.clone();
    voters_peers.remove(&4);
    for id in 1..=3 {
        let l = listeners.remove(&id).unwrap();
        stores.insert(id, open_node(&root, id, &[1, 2, 3], &pki, l, &voters_peers));
    }
    let t0 = Instant::now();
    let leader = wait_leader(&stores);
    eprintln!("mTLS: leader {leader} elected in {:?}", t0.elapsed());

    // Writes through the leader; followers refuse writes but serve linearizable reads.
    let t0 = Instant::now();
    for i in 0..60 {
        write(&stores[&leader], &format!("/a/{i}"), &format!("v{i}"));
    }
    eprintln!("mTLS: 60 sequential writes in {:?}", t0.elapsed());
    let follower = *stores.keys().find(|&&id| id != leader).unwrap();
    assert!(matches!(
        block_on(stores[&follower].txn(TxnRequest::put(Bytes::from("/x"), Bytes::from("x")))),
        Err(StoreError::Transient(_))
    ));
    for id in 1..=3 {
        assert_eq!(
            read(&stores[&id], "/a/59"),
            Some(Bytes::from("v59")),
            "replica {id}"
        );
    }
    let ser =
        block_on(stores[&follower].get_with(b"/a/0", None, ReadConsistency::Serializable)).unwrap();
    assert_eq!(ser.0.map(|e| e.value), Some(Bytes::from("v0")));

    // Kill the leader: the other two elect a new one and keep serving.
    let old = stores.remove(&leader).unwrap();
    old.shutdown();
    assert!(old.is_closed());
    assert!(block_on(old.get(b"/a/0", None)).is_err());
    drop(old);
    let t0 = Instant::now();
    let leader2 = wait_leader(&stores);
    eprintln!("mTLS: failover {leader} -> {leader2} in {:?}", t0.elapsed());
    assert_ne!(leader2, leader);
    for i in 0..40 {
        write(&stores[&leader2], &format!("/b/{i}"), &format!("w{i}"));
    }
    for s in stores.values() {
        assert_eq!(read(s, "/a/10"), Some(Bytes::from("v10")));
        assert_eq!(read(s, "/b/39"), Some(Bytes::from("w39")));
    }

    // Snapshot + log compaction on the survivors, then a learner joins from the snapshot.
    for s in stores.values() {
        s.request_snapshot().unwrap();
    }
    wait_for(
        "snapshots on the survivors",
        Duration::from_secs(10),
        || {
            stores
                .values()
                .all(|s| s.status().is_ok_and(|st| st.stats.snapshots_published >= 1))
                .then_some(())
        },
    );
    let l4 = listeners.remove(&4).unwrap();
    let learner = open_node(&root, 4, &[], &pki, l4, &peers);
    for s in stores.values() {
        s.set_peer_addr(4, peers[&4]).unwrap();
    }
    let m = wait_for("add_learner", Duration::from_secs(10), || {
        block_on(stores[&leader2].add_learner(4)).ok()
    });
    assert!(m.is_learner(4));
    let target = stores[&leader2].status().unwrap().commit;
    wait_for("learner catch-up", Duration::from_secs(15), || {
        learner
            .status()
            .is_ok_and(|st| st.applied >= target)
            .then_some(())
    });
    let st4 = learner.status().unwrap();
    assert_eq!(
        st4.stats.snapshots_installed, 1,
        "learner did not install a snapshot: {st4:?}"
    );
    let m = block_on(stores[&leader2].promote_to_voter(4)).unwrap();
    assert!(m.is_voter(4));
    stores.insert(4, learner);
    for s in stores.values() {
        assert_eq!(read(s, "/a/0"), Some(Bytes::from("v0")));
        assert_eq!(read(s, "/b/0"), Some(Bytes::from("w0")));
    }
    let page = |s: &HaRaftStore| block_on(s.list_page(b"/", None, 10_000, None)).unwrap();
    let want = page(&stores[&leader2]);
    assert_eq!(want.entries.len(), 100);
    assert_eq!(page(&stores[&4]).entries, want.entries);

    // Clean shutdown: every thread joins, every later call fails closed.
    let t0 = Instant::now();
    for (_, s) in stores {
        s.shutdown();
        assert!(s.is_closed());
        assert!(s.status().is_err());
    }
    eprintln!("mTLS: clean shutdown in {:?}", t0.elapsed());
    drop(fs::remove_dir_all(&root));
}

type Received = Arc<Mutex<Vec<Message>>>;

fn sink() -> (Received, rk_raft_store::ha::tls::Inbound) {
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = Arc::clone(&got);
    (got, Arc::new(move |m| g.lock().unwrap().push(m)))
}

fn hb(cluster: u64, from: u64, to: u64) -> Message {
    Message {
        cluster_id: cluster,
        from,
        to,
        term: 1,
        lineage_id: 0,
        body: MsgBody::HeartbeatResp { ctx: 7 },
    }
}

#[test]
fn mtls_transport_rejects_impostors_foreign_clusters_and_foreign_cas() {
    let pki = Pki::new();
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let peers: BTreeMap<u64, SocketAddr> = [(1, a1)].into_iter().collect();
    let (got, inbound) = sink();
    let seen: Arc<Mutex<Vec<RaftObservation>>> = Arc::default();
    let mut cfg1 = transport_cfg(1, pki.identity(1), &BTreeMap::new());
    let s = Arc::clone(&seen);
    cfg1.observer = Some(RaftObserver::new(move |o| s.lock().unwrap().push(*o)));
    let t1 = TlsTransport::start(cfg1, l1, inbound).unwrap();
    let client = |id: u64, identity: TlsIdentity| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let (_, nothing) = sink();
        TlsTransport::start(transport_cfg(id, identity, &peers), l, nothing).unwrap()
    };
    let delivered = |n: usize| {
        wait_for("delivery", Duration::from_secs(5), || {
            (got.lock().unwrap().len() >= n).then_some(())
        });
    };

    // A legitimate replica.
    let t2 = client(2, pki.identity(2));
    t2.send(hb(CLUSTER, 2, 1));
    delivered(1);
    assert_eq!(got.lock().unwrap()[0].from, 2);

    // A valid cluster certificate for replica 9 claiming to be replica 3.
    let imp = client(3, pki.identity(9));
    imp.send(hb(CLUSTER, 3, 1));
    // A legitimate replica 3 speaking for another cluster.
    let foreign = client(3, pki.identity(3));
    foreign.send(hb(CLUSTER + 1, 3, 1));
    // A replica-3 certificate from another CA.
    let rogue = client(3, Pki::new().identity(3));
    rogue.send(hb(CLUSTER, 3, 1));
    wait_for("three rejections", Duration::from_secs(5), || {
        (t1.stats().rejected >= 3).then_some(())
    });
    // The legitimate peer still works; none of the impostors got through.
    t2.send(hb(CLUSTER, 2, 1));
    delivered(2);
    thread::sleep(Duration::from_millis(100));
    let froms: Vec<u64> = got.lock().unwrap().iter().map(|m| m.from).collect();
    assert_eq!(froms, vec![2, 2]);
    assert!(t2.stats().connects >= 1 && t2.stats().frames_sent >= 2);
    // F-060: the foreign cluster ID was reported once (rate-limited), naming both IDs.
    let reports: Vec<RaftObservation> = seen.lock().unwrap().clone();
    assert!(
        matches!(
            reports.as_slice(),
            [RaftObservation::ForeignPeer {
                node_id: 1,
                from: 3,
                mismatch: ForeignMismatch::ClusterId,
                ours: CLUSTER,
                theirs,
                count: 1..,
            }] if *theirs == CLUSTER + 1
        ),
        "{reports:?}"
    );
    for t in [&t1, &t2, &imp, &foreign, &rogue] {
        t.shutdown();
    }
}

#[test]
fn mtls_transport_follows_peer_readdress_and_joins_accepted_workers_on_shutdown() {
    let pki = Pki::new();
    // Replica 1 moves: two listeners, both presenting replica 1's certificate.
    let (la, lb) = (
        TcpListener::bind("127.0.0.1:0").unwrap(),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    );
    let (a, b) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    let none = BTreeMap::new();
    let (got_a, in_a) = sink();
    let (got_b, in_b) = sink();
    let old = TlsTransport::start(transport_cfg(1, pki.identity(1), &none), la, in_a).unwrap();
    let new = TlsTransport::start(transport_cfg(1, pki.identity(1), &none), lb, in_b).unwrap();
    let peers: BTreeMap<u64, SocketAddr> = [(1, a)].into_iter().collect();
    let (_, nothing) = sink();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let t2 = TlsTransport::start(transport_cfg(2, pki.identity(2), &peers), l2, nothing).unwrap();
    let count = |g: &Received| g.lock().unwrap().len();
    t2.send(hb(CLUSTER, 2, 1));
    wait_for(
        "delivery to the old address",
        Duration::from_secs(5),
        || (count(&got_a) == 1).then_some(()),
    );
    // Re-address: the live connection to the old address is dropped, the next frame goes
    // to the new one (the old listener is still up and would accept it).
    t2.set_peer(1, b);
    t2.send(hb(CLUSTER, 2, 1));
    wait_for(
        "delivery to the new address",
        Duration::from_secs(5),
        || (count(&got_b) == 1).then_some(()),
    );
    t2.send(hb(CLUSTER, 2, 1));
    wait_for("second delivery", Duration::from_secs(5), || {
        (count(&got_b) == 2).then_some(())
    });
    assert_eq!(count(&got_a), 1, "frames still reach the old address");
    t2.shutdown();
    new.shutdown();

    // Shutdown while raw TCP clients keep connecting (and stalling the handshake): every
    // accepted worker is joined, none outlives the transport.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hammer: Vec<_> = (0..4)
        .map(|_| {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let mut held = Vec::new();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if let Ok(s) = TcpStream::connect_timeout(&a, Duration::from_millis(50)) {
                        held.push(s);
                    }
                    if held.len() > 16 {
                        held.remove(0);
                    }
                }
            })
        })
        .collect();
    wait_for("inbound workers", Duration::from_secs(5), || {
        (old.stats().open_connections >= 4).then_some(())
    });
    old.shutdown();
    assert_eq!(old.stats().open_connections, 0);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for h in hammer {
        h.join().unwrap();
    }
    assert_eq!(old.stats().open_connections, 0);
}

/// F-053: the first frame to a peer that restarted since our last frame is delivered.
/// The dialed direction is write-only, so the dead process's FIN was never read: the
/// next write succeeded into the dead socket and the frame (in production: the first
/// pre-vote or vote grant between two surviving followers) was silently lost, costing
/// a whole election timeout. The sender now probes an idle connection and redials.
#[test]
fn mtls_first_frame_after_peer_restart_reaches_the_new_process() {
    let pki = Pki::new();
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let none = BTreeMap::new();
    let (got_old, in_old) = sink();
    let old = TlsTransport::start(transport_cfg(1, pki.identity(1), &none), l1, in_old).unwrap();
    let peers: BTreeMap<u64, SocketAddr> = [(1, a1)].into_iter().collect();
    let (_, nothing) = sink();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let t2 = TlsTransport::start(transport_cfg(2, pki.identity(2), &peers), l2, nothing).unwrap();
    t2.send(hb(CLUSTER, 2, 1));
    wait_for(
        "delivery to the first process",
        Duration::from_secs(5),
        || (got_old.lock().unwrap().len() == 1).then_some(()),
    );
    assert_eq!(t2.stats().connects, 1);

    // Replica 1 restarts on the same address; replica 2 stays quiet meanwhile (a
    // follower never talks to another follower between elections).
    old.shutdown();
    let l1b = TcpListener::bind(a1).unwrap();
    let (got_new, in_new) = sink();
    let new = TlsTransport::start(transport_cfg(1, pki.identity(1), &none), l1b, in_new).unwrap();
    thread::sleep(Duration::from_millis(300));

    // ONE frame, no retry: it must reach the new process.
    t2.send(hb(CLUSTER, 2, 1));
    wait_for(
        "first frame after the peer restart",
        Duration::from_secs(3),
        || (got_new.lock().unwrap().len() == 1).then_some(()),
    );
    assert_eq!(t2.stats().connects, 2, "redialed once");
    t2.shutdown();
    new.shutdown();
}

fn custom_tls_client(id: &TlsIdentity, alpn: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(id.ca_der.clone()))
        .unwrap();
    let chain = id
        .cert_chain_der
        .iter()
        .map(|c| rustls::pki_types::CertificateDer::from(c.clone()))
        .collect();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        id.key_pkcs8_der.clone(),
    ));
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .unwrap();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn custom_tls_server(id: &TlsIdentity, alpn: Vec<Vec<u8>>) -> Arc<rustls::ServerConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(id.ca_der.clone()))
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let chain = id
        .cert_chain_der
        .iter()
        .map(|c| rustls::pki_types::CertificateDer::from(c.clone()))
        .collect();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        id.key_pkcs8_der.clone(),
    ));
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

/// Strict canonical ALPN (`ALPN_RAFT = "rk-raft/1"`):
///
/// * acceptor rejects clients offering a mismatched ALPN (`"rk-raft/2"`, `"h2"`) or no
///   ALPN at all, never delivering any frame;
/// * dialer rejects servers offering a mismatched ALPN or no ALPN at all (`connects == 0`);
/// * a peer negotiating `ALPN_RAFT` connects and delivers frames cleanly.
#[test]
fn mtls_strict_alpn_rejects_mismatched_and_missing_alpn() {
    use std::io::{Read, Write};

    let pki = Pki::new();
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let (got1, in1) = sink();
    let t1 =
        TlsTransport::start(transport_cfg(1, pki.identity(1), &BTreeMap::new()), l1, in1).unwrap();

    // 1. Clients with mismatched or missing ALPN are rejected by acceptor `t1`.
    let id2 = pki.identity(2);
    let server_name = rustls::pki_types::ServerName::try_from(peer_dns_name(1, SUFFIX)).unwrap();
    let frame = hb(CLUSTER, 2, 1).encode().unwrap();
    let mut framed = (frame.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(&frame);

    for bad_alpn in [
        vec![b"rk-raft/2".to_vec()],
        vec![b"h2".to_vec()],
        Vec::new(),
    ] {
        let cfg = custom_tls_client(&id2, bad_alpn.clone());
        let tcp = TcpStream::connect_timeout(&a1, Duration::from_secs(2)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        let conn = rustls::ClientConnection::new(cfg, server_name.clone()).unwrap();
        let mut s = rustls::StreamOwned::new(conn, tcp);
        let hs_res: std::io::Result<()> = (|| {
            while s.conn.is_handshaking() {
                s.conn.complete_io(&mut s.sock)?;
            }
            Ok(())
        })();
        if bad_alpn.is_empty() {
            // Client offered no ALPN: TLS handshake may complete with `alpn == None`,
            // then acceptor closes the stream immediately without accepting any frame.
            if hs_res.is_ok() {
                assert_eq!(s.conn.alpn_protocol(), None);
                drop(s.write_all(&framed));
                drop(s.flush());
                let mut buf = [0u8; 16];
                let res = s.read(&mut buf);
                assert!(
                    matches!(res, Ok(0) | Err(_)),
                    "acceptor kept missing-ALPN connection open: {res:?}"
                );
            }
        } else {
            assert!(
                hs_res.is_err(),
                "mismatched ALPN {bad_alpn:?} passed TLS handshake"
            );
        }
    }

    wait_for(
        "three ALPN rejections on acceptor",
        Duration::from_secs(5),
        || (t1.stats().rejected >= 3).then_some(()),
    );
    assert!(
        got1.lock().unwrap().is_empty(),
        "frame delivered from rejected ALPN peer"
    );

    // 2. Dialer rejects servers with mismatched or missing ALPN (`connects == 0`).
    let id1 = pki.identity(1);
    for bad_alpn in [vec![b"rk-raft/2".to_vec()], Vec::new()] {
        let srv_cfg = custom_tls_server(&id1, bad_alpn);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            let conn = rustls::ServerConnection::new(srv_cfg).unwrap();
            let mut s = rustls::StreamOwned::new(conn, tcp);
            while s.conn.is_handshaking() {
                if s.conn.complete_io(&mut s.sock).is_err() {
                    return;
                }
            }
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap_or(0);
            assert_eq!(n, 0, "dialer wrote frames to non-ALPN server");
        });

        let peers: BTreeMap<u64, SocketAddr> = [(1, srv_addr)].into_iter().collect();
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let (_, nothing) = sink();
        let dialer =
            TlsTransport::start(transport_cfg(2, pki.identity(2), &peers), l2, nothing).unwrap();
        dialer.send(hb(CLUSTER, 2, 1));
        srv.join().unwrap();
        assert_eq!(dialer.stats().connects, 0);
        assert_eq!(dialer.stats().frames_sent, 0);
        dialer.shutdown();
    }

    // 3. Legitimate peer negotiating `ALPN_RAFT` works cleanly.
    assert_eq!(ALPN_RAFT, b"rk-raft/1");
    let peers: BTreeMap<u64, SocketAddr> = [(1, a1)].into_iter().collect();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let (_, nothing) = sink();
    let t2 = TlsTransport::start(transport_cfg(2, pki.identity(2), &peers), l2, nothing).unwrap();
    t2.send(hb(CLUSTER, 2, 1));
    wait_for("legitimate ALPN delivery", Duration::from_secs(5), || {
        (got1.lock().unwrap().len() == 1).then_some(())
    });
    assert_eq!(t2.stats().connects, 1);
    t2.shutdown();
    t1.shutdown();
}

fn fwd_frame(from: u64, to: u64) -> Message {
    Message {
        cluster_id: CLUSTER,
        from,
        to,
        term: 1,
        lineage_id: 0,
        body: MsgBody::Forward {
            ctx: 1,
            boot: 2,
            data: Bytes::from_static(b"\x01\x00payload"),
        },
    }
}

fn fwd_resp_frame(from: u64, to: u64) -> Message {
    Message {
        cluster_id: CLUSTER,
        from,
        to,
        term: 1,
        lineage_id: 0,
        body: MsgBody::ForwardResp {
            ctx: 1,
            boot: 2,
            index: 0,
            data: Bytes::new(),
        },
    }
}

fn framed(m: &Message) -> Vec<u8> {
    let frame = m.encode().unwrap();
    let mut out = u32::try_from(frame.len()).unwrap().to_le_bytes().to_vec();
    out.extend_from_slice(&frame);
    out
}

/// Backward-compatible capability negotiation (Astra R1 P1 of `three-node-ha`): the
/// write-forwarding frames (tags 12 / 13, unknown to an `a0a78db3` decoder) only ever
/// travel on a stream that negotiated [`ALPN_RAFT_FWD`]. Against a peer that speaks
/// only [`ALPN_RAFT`]:
///
/// * as the dialer, they are withheld (counted dropped) — the old peer's decoder sees
///   only frames it knows, on one connection that is never torn down;
/// * as the acceptor, a forwarding frame on such a stream is ignored without closing
///   it (the frames after it still arrive).
#[test]
fn mtls_forwarding_frames_never_reach_a_peer_without_the_fwd_alpn() {
    use std::io::{Read, Write};

    assert_ne!(ALPN_RAFT_FWD, ALPN_RAFT);
    let pki = Pki::new();

    // 1. Dialer → legacy (v1-only) acceptor.
    let id1 = pki.identity(1);
    let srv_cfg = custom_tls_server(&id1, vec![ALPN_RAFT.to_vec()]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let legacy = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_millis(1_500)))
            .unwrap();
        let conn = rustls::ServerConnection::new(srv_cfg).unwrap();
        let mut s = rustls::StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            s.conn.complete_io(&mut s.sock).unwrap();
        }
        assert_eq!(s.conn.alpn_protocol(), Some(ALPN_RAFT));
        // What an old decoder would do: every frame must be one it knows.
        let mut tags = Vec::new();
        loop {
            let mut len = [0u8; 4];
            if s.read_exact(&mut len).is_err() {
                break;
            }
            let mut buf = vec![0u8; u32::from_le_bytes(len) as usize];
            s.read_exact(&mut buf).unwrap();
            let m = Message::decode(&buf).unwrap();
            tags.push(m.body.name());
        }
        tags
    });
    let peers: BTreeMap<u64, SocketAddr> = [(1, srv_addr)].into_iter().collect();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let (_, nothing) = sink();
    let dialer =
        TlsTransport::start(transport_cfg(2, pki.identity(2), &peers), l2, nothing).unwrap();
    dialer.send(hb(CLUSTER, 2, 1));
    wait_for("legacy connect", Duration::from_secs(5), || {
        (dialer.stats().frames_sent >= 1).then_some(())
    });
    dialer.send(fwd_frame(2, 1));
    dialer.send(fwd_resp_frame(2, 1));
    dialer.send(hb(CLUSTER, 2, 1));
    wait_for("second heartbeat", Duration::from_secs(5), || {
        (dialer.stats().frames_sent >= 2).then_some(())
    });
    let tags = legacy.join().unwrap();
    assert!(
        tags.iter().all(|t| *t == hb(CLUSTER, 2, 1).body.name()),
        "a legacy peer received {tags:?}"
    );
    assert_eq!(tags.len(), 2, "{tags:?}");
    let st = dialer.stats();
    assert_eq!(st.connects, 1, "{st:?}");
    assert_eq!(st.frames_sent, 2, "{st:?}");
    assert!(st.frames_dropped >= 2, "{st:?}");
    dialer.shutdown();

    // 2. Legacy (v1-only) dialer → acceptor: a forwarding frame on its stream is ignored
    // and the stream stays up.
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let (got1, in1) = sink();
    let t1 =
        TlsTransport::start(transport_cfg(1, pki.identity(1), &BTreeMap::new()), l1, in1).unwrap();
    let cfg = custom_tls_client(&pki.identity(2), vec![ALPN_RAFT.to_vec()]);
    let server_name = rustls::pki_types::ServerName::try_from(peer_dns_name(1, SUFFIX)).unwrap();
    let tcp = TcpStream::connect_timeout(&a1, Duration::from_secs(2)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let conn = rustls::ClientConnection::new(cfg, server_name).unwrap();
    let mut s = rustls::StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).unwrap();
    }
    assert_eq!(s.conn.alpn_protocol(), Some(ALPN_RAFT));
    for m in [
        hb(CLUSTER, 2, 1),
        fwd_frame(2, 1),
        fwd_resp_frame(2, 1),
        hb(CLUSTER, 2, 1),
    ] {
        s.write_all(&framed(&m)).unwrap();
    }
    s.flush().unwrap();
    wait_for("both heartbeats", Duration::from_secs(5), || {
        (got1.lock().unwrap().len() >= 2).then_some(())
    });
    thread::sleep(Duration::from_millis(100));
    {
        let got = got1.lock().unwrap();
        assert_eq!(got.len(), 2);
        assert!(
            got.iter()
                .all(|m| matches!(m.body, MsgBody::HeartbeatResp { .. }))
        );
    }
    assert_eq!(t1.stats().rejected, 0);
    // Still open: another frame on the same stream is delivered.
    s.write_all(&framed(&hb(CLUSTER, 2, 1))).unwrap();
    s.flush().unwrap();
    wait_for("third heartbeat", Duration::from_secs(5), || {
        (got1.lock().unwrap().len() == 3).then_some(())
    });
    drop(s);
    t1.shutdown();
}

/// F-022 capability advertisement: a dialed connection to a release that persists WAL
/// format-v3 segments negotiates [`ALPN_RAFT_FWD_WAL3`] and reports `peer_wal_v3`; a
/// pre-v3 acceptor (offering only [`ALPN_RAFT_FWD`] / [`ALPN_RAFT`]) negotiates
/// [`ALPN_RAFT_FWD`] on the same transport, frames still flow, and the peer is reported
/// as not v3-capable — as is a peer never connected.
#[test]
fn mtls_wal_v3_capability_follows_the_negotiated_alpn() {
    use std::io::Read;

    let pki = Pki::new();
    // 1. A pre-v3 acceptor.
    let srv_cfg = custom_tls_server(
        &pki.identity(1),
        vec![ALPN_RAFT_FWD.to_vec(), ALPN_RAFT.to_vec()],
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let legacy = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_millis(1_500)))
            .unwrap();
        let conn = rustls::ServerConnection::new(srv_cfg).unwrap();
        let mut s = rustls::StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            s.conn.complete_io(&mut s.sock).unwrap();
        }
        let alpn = s.conn.alpn_protocol().map(<[u8]>::to_vec);
        let mut frames = 0;
        let mut len = [0u8; 4];
        while s.read_exact(&mut len).is_ok() {
            let mut buf = vec![0u8; u32::from_le_bytes(len) as usize];
            s.read_exact(&mut buf).unwrap();
            Message::decode(&buf).unwrap();
            frames += 1;
        }
        (alpn, frames)
    });
    let peers: BTreeMap<u64, SocketAddr> = [(1, srv_addr)].into_iter().collect();
    let (_, nothing) = sink();
    let dialer = TlsTransport::start(
        transport_cfg(2, pki.identity(2), &peers),
        TcpListener::bind("127.0.0.1:0").unwrap(),
        nothing,
    )
    .unwrap();
    assert!(!dialer.peer_wal_v3(1), "never connected: not v3-capable");
    dialer.send(hb(CLUSTER, 2, 1));
    wait_for("legacy connect", Duration::from_secs(5), || {
        (dialer.stats().frames_sent >= 1).then_some(())
    });
    assert!(!dialer.peer_wal_v3(1), "a pre-v3 peer is not v3-capable");
    assert!(!dialer.peer_wal_v3(9), "an unknown peer is not v3-capable");
    dialer.shutdown();
    let (alpn, frames) = legacy.join().unwrap();
    assert_eq!(alpn.as_deref(), Some(ALPN_RAFT_FWD));
    assert_eq!(frames, 1);

    // 2. Two current transports negotiate the v3 protocol.
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = l1.local_addr().unwrap();
    let (got1, in1) = sink();
    let t1 =
        TlsTransport::start(transport_cfg(1, pki.identity(1), &BTreeMap::new()), l1, in1).unwrap();
    let peers: BTreeMap<u64, SocketAddr> = [(1, a1)].into_iter().collect();
    let (_, nothing) = sink();
    let t2 = TlsTransport::start(
        transport_cfg(2, pki.identity(2), &peers),
        TcpListener::bind("127.0.0.1:0").unwrap(),
        nothing,
    )
    .unwrap();
    t2.send(hb(CLUSTER, 2, 1));
    wait_for("v3 connect", Duration::from_secs(5), || {
        (!got1.lock().unwrap().is_empty()).then_some(())
    });
    assert_ne!(ALPN_RAFT_FWD_WAL3, ALPN_RAFT_FWD);
    assert!(t2.peer_wal_v3(1), "a current peer advertises WAL v3");
    t2.shutdown();
    t1.shutdown();
}
