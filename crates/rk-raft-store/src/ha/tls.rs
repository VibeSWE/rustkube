//! [`TlsTransport`]: the production [`RaftTransport`] — TCP + `rustls` mutual TLS on
//! plain OS threads (no async runtime).
//!
//! * **Strict TLS 1.3**, `ring` provider, one pinned cluster CA for both directions.
//! * **Node identity:** every replica's certificate carries the SAN DNS name
//!   [`peer_dns_name`]`(id, suffix)`. The dialer verifies the server for the replica it
//!   dials; the acceptor binds a connection to the first message's `from` only if the
//!   client certificate is valid for that replica's name, and drops the connection on
//!   any later `from` mismatch — a peer can never speak for another replica.
//! * **Strict framing:** `u32 len | Message` with `len <= MAX_MESSAGE_BYTES`; every
//!   frame is CRC-verified by [`Message::decode`]; a foreign cluster ID or a wrong
//!   destination closes the connection.
//! * **Bounded everything:** per-peer send queues (oldest dropped when full — Raft
//!   retransmits), connection cap, handshake / I/O timeouts, exponential reconnect
//!   backoff, explicit thread stacks; [`TlsTransport::shutdown`] stops and joins every
//!   thread — the acceptor first, then every sender and every accepted worker (workers
//!   are spawned and registered under the same lock shutdown takes, so none is missed).
//! * **Strict ALPN:** a connection must negotiate [`ALPN_RAFT_FWD_WAL3_ZSTD`]
//!   (`"rk-raft/1+fwd+wal3+zstd"`), [`ALPN_RAFT_FWD_WAL3`] (`"rk-raft/1+fwd+wal3"`),
//!   [`ALPN_RAFT_FWD`] (`"rk-raft/1+fwd"`), or the canonical [`ALPN_RAFT`]
//!   (`"rk-raft/1"`); any peer that negotiates none of these (missing or mismatched ALPN)
//!   is rejected. Both sides prefer the newest protocol they support; older releases
//!   advertise only their supported protocols, so TLS negotiates the highest common one
//!   for zero-downtime rolling upgrades.
//! * **WAL v3 capability:** a release whose `rk-wal` reads format-v3 segments (log
//!   entries over [`rk_wal::LEGACY_MAX_FRAME_BYTES`]) advertises [`ALPN_RAFT_FWD_WAL3_ZSTD`]
//!   and [`ALPN_RAFT_FWD_WAL3`]; the protocol a dialed connection negotiated is the peer's
//!   advertisement ([`RaftTransport::peer_wal_v3`]), so a leader never replicates an entry
//!   an older peer cannot persist (F-022).
//! * **Persistent streaming `zstd` framing:** a connection that negotiates
//!   [`ALPN_RAFT_FWD_WAL3_ZSTD`] carries a continuous `zstd` stream over TLS (bounded
//!   sliding window, flushed immediately after every write batch so Raft commit latency is
//!   unaffected). The decompressed byte stream is the exact `u32 len | Message` framing
//!   used by earlier protocols, decoded incrementally under the same [`MAX_MESSAGE_BYTES`]
//!   cap and CRC32C verification.
//! * **Forwarding frames only on a negotiated stream:** `Forward` / `ForwardResp`
//!   (tags a release without write forwarding refuses as a corrupt frame, closing the
//!   connection) are written only on a connection that negotiated [`ALPN_RAFT_FWD`];
//!   on any other they are dropped before the wire (the prober then sees no
//!   acknowledgement and keeps the plain `503`), and an acceptor ignores them on a
//!   stream that did not negotiate it.
//! * **Re-addressing:** [`TlsTransport::set_peer`] with a new address drops the open
//!   connection to the old one at once and reconnects to the new one.

mod outbound;
pub use outbound::OutboundStats;
use outbound::{Outbound, Pending};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

use crate::error::{ErrorKind, Result, err};
use crate::ha::conf::NodeId;
use crate::ha::driver::RaftTransport;
use crate::ha::msg::{MAX_MESSAGE_BYTES, Message, MsgBody};
use crate::ha::observe::{
    FOREIGN_PEER_REPORT_MS, ForeignMismatch, RaftObservation, RaftObserver, millis,
};

/// Canonical TLS 1.3 ALPN protocol for `rk-raft-store-ha`.
pub const ALPN_RAFT: &[u8] = b"rk-raft/1";

/// [`ALPN_RAFT`] framing plus the write-forwarding frames (`Forward` /
/// `ForwardResp`). Preferred by both sides; never selected by a release that predates
/// write forwarding (it only knows [`ALPN_RAFT`]).
pub const ALPN_RAFT_FWD: &[u8] = b"rk-raft/1+fwd";

/// [`ALPN_RAFT_FWD`] from a release that persists WAL format-v3 segments (log entries
/// over [`rk_wal::LEGACY_MAX_FRAME_BYTES`]). Same framing; the negotiated protocol is the
/// capability advertisement.
pub const ALPN_RAFT_FWD_WAL3: &[u8] = b"rk-raft/1+fwd+wal3";

/// [`ALPN_RAFT_FWD_WAL3`] over a persistent streaming `zstd` peer connection.
///
/// The TLS application stream carries a continuous `zstd` stream (bounded sliding window,
/// flushed after every write batch) whose decompressed payload is the canonical
/// `u32 len | Message` framing. Older peers negotiate [`ALPN_RAFT_FWD_WAL3`],
/// [`ALPN_RAFT_FWD`], or [`ALPN_RAFT`] instead.
pub const ALPN_RAFT_FWD_WAL3_ZSTD: &[u8] = b"rk-raft/1+fwd+wal3+zstd";

/// Default streaming `zstd` compression level on [`ALPN_RAFT_FWD_WAL3_ZSTD`] connections.
/// Level 1 keeps CPU overhead negligible even for already-compressed snapshot chunks
/// while achieving strong compression across repeated Kubernetes object updates.
pub const DEFAULT_ZSTD_LEVEL: i32 = 1;

/// Default streaming `zstd` sliding window log (`17` = 128 KiB) per peer connection.
pub const DEFAULT_ZSTD_WINDOW_LOG: u32 = 17;

/// Minimum allowed streaming `zstd` window log (`10` = 1 KiB, libzstd minimum).
const MIN_ZSTD_WINDOW_LOG: u32 = 10;

/// Maximum allowed streaming `zstd` window log (`20` = 1 MiB) accepted by the decoder,
/// bounding per-connection decompression memory against malicious window requests.
const MAX_ZSTD_WINDOW_LOG: u32 = 20;

/// Protocols this transport offers and accepts, most preferred first.
fn alpn_protocols() -> Vec<Vec<u8>> {
    vec![
        ALPN_RAFT_FWD_WAL3_ZSTD.to_vec(),
        ALPN_RAFT_FWD_WAL3.to_vec(),
        ALPN_RAFT_FWD.to_vec(),
        ALPN_RAFT.to_vec(),
    ]
}

/// Capabilities implied by a negotiated ALPN protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Negotiated {
    fwd: bool,
    wal_v3: bool,
    zstd: bool,
}

/// `Some(Negotiated { fwd, wal_v3, zstd })` for a negotiated protocol this transport
/// speaks.
fn negotiated(alpn: Option<&[u8]>) -> Option<Negotiated> {
    match alpn {
        Some(p) if p == ALPN_RAFT_FWD_WAL3_ZSTD => Some(Negotiated {
            fwd: true,
            wal_v3: true,
            zstd: true,
        }),
        Some(p) if p == ALPN_RAFT_FWD_WAL3 => Some(Negotiated {
            fwd: true,
            wal_v3: true,
            zstd: false,
        }),
        Some(p) if p == ALPN_RAFT_FWD => Some(Negotiated {
            fwd: true,
            wal_v3: false,
            zstd: false,
        }),
        Some(p) if p == ALPN_RAFT => Some(Negotiated {
            fwd: false,
            wal_v3: false,
            zstd: false,
        }),
        _ => None,
    }
}

/// `true` for a write-forwarding frame (only on an [`ALPN_RAFT_FWD`] stream).
fn is_forwarding(body: &MsgBody) -> bool {
    matches!(body, MsgBody::Forward { .. } | MsgBody::ForwardResp { .. })
}

/// SAN DNS name of replica `id` (`node-<id>.<suffix>`).
#[must_use]
pub fn peer_dns_name(id: NodeId, suffix: &str) -> String {
    format!("node-{id}.{suffix}")
}

/// DER material of one replica.
#[derive(Clone)]
pub struct TlsIdentity {
    /// The pinned cluster CA certificate.
    pub ca_der: Vec<u8>,
    /// This replica's chain (leaf first), valid for [`peer_dns_name`] with both
    /// `serverAuth` and `clientAuth`.
    pub cert_chain_der: Vec<Vec<u8>>,
    /// PKCS#8 private key of the leaf.
    pub key_pkcs8_der: Vec<u8>,
}

impl core::fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("chain_len", &self.cert_chain_der.len())
            .field("key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Transport configuration.
#[derive(Clone, Debug)]
pub struct TlsTransportConfig {
    /// Cluster identity (frames of another cluster close the connection).
    pub cluster_id: u64,
    /// This replica.
    pub id: NodeId,
    /// Peer addresses.
    pub peers: BTreeMap<NodeId, SocketAddr>,
    /// Certificates and key.
    pub identity: TlsIdentity,
    /// SAN suffix of [`peer_dns_name`].
    pub dns_suffix: String,
    /// TCP connect + TLS handshake bound.
    pub connect_timeout: Duration,
    /// Per-write timeout (a stuck peer never blocks the sender for longer).
    pub io_timeout: Duration,
    /// First reconnect delay.
    pub backoff_min: Duration,
    /// Largest reconnect delay.
    pub backoff_max: Duration,
    /// Frames queued per peer (default 4096, minimum one). Evict oldest
    /// until both this limit and the 40 MiB + 196 logical byte budget fit.
    /// The sender takes at most 64 frames and 1 MiB per batch, except
    /// that one larger legal frame can travel alone. See [`OutboundStats`].
    pub queue_capacity: usize,
    /// Accepted connections served at once.
    pub max_connections: usize,
    /// Stack size of every transport thread.
    pub thread_stack_bytes: usize,
    /// Streaming `zstd` compression level used when [`ALPN_RAFT_FWD_WAL3_ZSTD`] is
    /// negotiated (default: [`DEFAULT_ZSTD_LEVEL`]).
    pub zstd_level: i32,
    /// Streaming `zstd` sliding window log (`2^n` bytes, clamped to `10..=20`, default:
    /// [`DEFAULT_ZSTD_WINDOW_LOG`] = 128 KiB).
    pub zstd_window_log: u32,
    /// Receives [`RaftObservation::ForeignPeer`] for frames of another cluster ID
    /// (rate-limited, [`FOREIGN_PEER_REPORT_MS`]).
    pub observer: Option<RaftObserver>,
}

impl TlsTransportConfig {
    /// Defaults for replica `id`.
    #[must_use]
    pub fn new(cluster_id: u64, id: NodeId, identity: TlsIdentity) -> Self {
        TlsTransportConfig {
            cluster_id,
            id,
            peers: BTreeMap::new(),
            identity,
            dns_suffix: "raft.rustkube.local".to_owned(),
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(5),
            backoff_min: Duration::from_millis(50),
            backoff_max: Duration::from_secs(2),
            queue_capacity: 4096,
            max_connections: 64,
            thread_stack_bytes: 256 * 1024,
            zstd_level: DEFAULT_ZSTD_LEVEL,
            zstd_window_log: DEFAULT_ZSTD_WINDOW_LOG,
            observer: None,
        }
    }
}

/// Transport counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportStats {
    /// Frames written.
    pub frames_sent: u64,
    /// Frames received and delivered.
    pub frames_received: u64,
    /// Frames dropped (queue full / peer unreachable / unknown peer, or a
    /// write-forwarding frame for a peer that did not negotiate [`ALPN_RAFT_FWD`]).
    pub frames_dropped: u64,
    /// Uncompressed framed bytes written (before stream compression).
    pub bytes_raw_sent: u64,
    /// Wire bytes written to TLS streams (after stream compression when negotiated).
    pub bytes_wire_sent: u64,
    /// Uncompressed framed bytes decoded from inbound TLS streams.
    pub bytes_raw_received: u64,
    /// Wire bytes read from inbound TLS streams (before decompression when negotiated).
    pub bytes_wire_received: u64,
    /// Successful outbound connections (handshakes).
    pub connects: u64,
    /// Inbound connections refused (identity, ALPN, framing, cluster, TLS).
    pub rejected: u64,
    /// Accepted connections currently served (`0` after [`TlsTransport::shutdown`]).
    pub open_connections: u64,
}

#[derive(Debug, Default)]
struct Counters {
    sent: AtomicU64,
    received: AtomicU64,
    dropped: AtomicU64,
    bytes_raw_sent: AtomicU64,
    bytes_wire_sent: AtomicU64,
    bytes_raw_received: AtomicU64,
    bytes_wire_received: AtomicU64,
    connects: AtomicU64,
    rejected: AtomicU64,
}

/// One queued outbound frame with its ALPN routing and pre-compression flags.
#[derive(Debug)]
struct QueuedFrame {
    body: Vec<u8>,
    fwd: bool,
    /// `true` for `MsgBody::Append` carrying at least one WAL-v3-sized entry
    /// (`> LEGACY_WAL_ENTRY_BYTES`), which must never be sent to a peer whose
    /// negotiated ALPN lacks WAL v3 support.
    needs_wal_v3: bool,
    /// `true` for already zstd-compressed payloads (`MsgBody::Snapshot`) that bypass
    /// streaming re-compression via RFC 8878 `Raw_Block` frames.
    precompressed: bool,
}

#[derive(Debug)]
struct PeerQueue {
    /// Address and its generation (bumped on every change).
    addr: Mutex<(SocketAddr, u64)>,
    /// Outbound Raft messages queued for the peer sender thread (encoded off
    /// `rk-raft-ha-loop` on the per-peer sender thread).
    frames: Mutex<Outbound>,
    ready: Condvar,
    removed: AtomicBool,
    /// Generation of `addr` (read lock-free by the sender between batches).
    addr_gen: AtomicU64,
    /// Monotonic counter bumped whenever an authenticated inbound mTLS connection from
    /// this peer is accepted, letting a disconnected sender clear reconnect backoff
    /// immediately once the peer comes back online.
    inbound_gen: AtomicU64,
    /// The current dialed connection negotiated [`ALPN_RAFT_FWD_WAL3`] or
    /// [`ALPN_RAFT_FWD_WAL3_ZSTD`] (`false` while disconnected: an unknown peer is never
    /// assumed to read WAL v3).
    wal_v3: AtomicBool,
    /// The current dialed connection negotiated [`ALPN_RAFT_FWD_WAL3_ZSTD`].
    zstd: AtomicBool,
}

/// Callback receiving every verified inbound message.
pub type Inbound = Arc<dyn Fn(Message) + Send + Sync>;

struct Inner {
    cfg: TlsTransportConfig,
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    peers: Mutex<BTreeMap<NodeId, Arc<PeerQueue>>>,
    /// Every sender / worker thread. Spawning and registering happen under this lock
    /// after re-checking `stop`, which shutdown sets under the same lock.
    threads: Mutex<Vec<JoinHandle<()>>>,
    acceptor: Mutex<Option<JoinHandle<()>>>,
    stop: AtomicBool,
    conns: AtomicUsize,
    counters: Counters,
    inbound: Inbound,
    /// Foreign-cluster frames not reported yet, and when the last report went out.
    foreign: (AtomicU64, Mutex<Option<Instant>>),
    /// Monotonic generation bumped whenever any peer's `wal_v3` capability or the peer
    /// set changes (starts at 1; lets `HaDriver` skip locking `peers` on steady-state calls).
    wal_v3_gen: AtomicU64,
}

impl core::fmt::Debug for Inner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TlsTransport")
            .field("id", &self.cfg.id)
            .finish_non_exhaustive()
    }
}

fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The mTLS transport (see the module docs). Dropping it shuts it down.
#[derive(Debug)]
pub struct TlsTransport {
    inner: Arc<Inner>,
    local: SocketAddr,
}

fn tls_err(_e: rustls::Error) -> crate::error::Error {
    err(ErrorKind::Transport, "invalid TLS identity / configuration")
}

fn build_configs(id: &TlsIdentity) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    // `ring` is the workspace's non-FIPS provider (aws-lc-rs is FIPS-gated by
    // `xtask dep-lint`); its deprecation only notes the missing post-quantum KEMs.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(id.ca_der.clone()))
        .map_err(tls_err)?;
    let roots = Arc::new(roots);
    let chain: Vec<CertificateDer<'static>> = id
        .cert_chain_der
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.key_pkcs8_der.clone()));
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
            .build()
            .map_err(|_bad| err(ErrorKind::Transport, "client certificate verifier"))?;
    let mut server = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain.clone(), key.clone_key())
        .map_err(tls_err)?;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(tls_err)?;
    client.alpn_protocols = alpn_protocols();
    server.alpn_protocols = alpn_protocols();
    Ok((Arc::new(client), Arc::new(server)))
}

fn spawn(name: &str, stack: usize, f: impl FnOnce() + Send + 'static) -> Option<JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(stack)
        .spawn(f)
        .ok()
}

impl TlsTransport {
    /// Starts the acceptor on `listener` and one sender per configured peer. Every
    /// verified inbound message is handed to `inbound`.
    pub fn start(cfg: TlsTransportConfig, listener: TcpListener, inbound: Inbound) -> Result<Self> {
        let (client, server) = build_configs(&cfg.identity)?;
        let local = listener
            .local_addr()
            .map_err(|_io| err(ErrorKind::Transport, "listener address"))?;
        // Blocking accept: shutdown wakes it with a loopback self-connect.
        listener
            .set_nonblocking(false)
            .map_err(|_io| err(ErrorKind::Transport, "listener blocking mode"))?;
        let peers = cfg.peers.clone();
        let inner = Arc::new(Inner {
            cfg,
            client,
            server,
            peers: Mutex::new(BTreeMap::new()),
            threads: Mutex::new(Vec::new()),
            acceptor: Mutex::new(None),
            stop: AtomicBool::new(false),
            conns: AtomicUsize::new(0),
            counters: Counters::default(),
            inbound,
            foreign: (AtomicU64::new(0), Mutex::new(None)),
            wal_v3_gen: AtomicU64::new(1),
        });
        let t = TlsTransport { inner, local };
        let acceptor = Arc::clone(&t.inner);
        let h = spawn(
            "rk-raft-accept",
            t.inner.cfg.thread_stack_bytes,
            move || {
                accept_loop(&acceptor, &listener);
            },
        )
        .ok_or_else(|| err(ErrorKind::Transport, "spawn acceptor"))?;
        *lock(&t.inner.acceptor) = Some(h);
        for (id, addr) in peers {
            t.set_peer(id, addr);
        }
        Ok(t)
    }

    /// Address the acceptor listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Adds (or re-addresses) peer `id`. A changed address closes the connection to the
    /// old one immediately; the next frame dials the new one (no backoff carried over).
    pub fn set_peer(&self, id: NodeId, addr: SocketAddr) {
        if id == self.inner.cfg.id {
            return;
        }
        let mut peers = lock(&self.inner.peers);
        if let Some(q) = peers.get(&id) {
            let mut a = lock(&q.addr);
            if a.0 != addr {
                *a = (addr, a.1 + 1);
                q.addr_gen.store(a.1, Ordering::Release);
                // Clear capabilities synchronously so immediate proposals never
                // observe the previous endpoint's WAL v3 advertisement before
                // the sender loop wakes up.
                clear_peer_caps(&self.inner, q);
                drop(a);
                q.ready.notify_all();
            }
            return;
        }
        let q = Arc::new(PeerQueue {
            addr: Mutex::new((addr, 0)),
            frames: Mutex::new(Outbound::default()),
            ready: Condvar::new(),
            removed: AtomicBool::new(false),
            addr_gen: AtomicU64::new(0),
            inbound_gen: AtomicU64::new(0),
            wal_v3: AtomicBool::new(false),
            zstd: AtomicBool::new(false),
        });
        let inner = Arc::clone(&self.inner);
        let worker_q = Arc::clone(&q);
        let name = format!("rk-raft-peer-{id}");
        let mut threads = lock(&self.inner.threads);
        if self.inner.stop.load(Ordering::Acquire) {
            return;
        }
        if let Some(h) = spawn(&name, self.inner.cfg.thread_stack_bytes, move || {
            sender_loop(&inner, id, &worker_q);
        }) {
            threads.push(h);
            peers.insert(id, q);
            self.inner.wal_v3_gen.fetch_add(1, Ordering::Release);
        }
    }

    /// Current and peak logical outbound charges for a registered peer.
    #[must_use]
    pub fn outbound_stats(&self, id: NodeId) -> Option<OutboundStats> {
        let q = lock(&self.inner.peers).get(&id).cloned()?;
        Some(lock(&q.frames).stats)
    }

    /// Stops sending to peer `id`.
    pub fn remove_peer(&self, id: NodeId) {
        if let Some(q) = lock(&self.inner.peers).remove(&id) {
            q.removed.store(true, Ordering::Release);
            lock(&q.frames).clear();
            q.ready.notify_all();
            self.inner.wal_v3_gen.fetch_add(1, Ordering::Release);
        }
    }

    /// `true` when the currently dialed connection to peer `id` negotiated
    /// [`ALPN_RAFT_FWD_WAL3_ZSTD`] (`false` while disconnected or on older ALPNs).
    #[must_use]
    pub fn peer_zstd(&self, id: NodeId) -> bool {
        lock(&self.inner.peers)
            .get(&id)
            .is_some_and(|q| q.zstd.load(Ordering::Acquire))
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> TransportStats {
        let c = &self.inner.counters;
        TransportStats {
            frames_sent: c.sent.load(Ordering::Relaxed),
            frames_received: c.received.load(Ordering::Relaxed),
            frames_dropped: c.dropped.load(Ordering::Relaxed),
            bytes_raw_sent: c.bytes_raw_sent.load(Ordering::Relaxed),
            bytes_wire_sent: c.bytes_wire_sent.load(Ordering::Relaxed),
            bytes_raw_received: c.bytes_raw_received.load(Ordering::Relaxed),
            bytes_wire_received: c.bytes_wire_received.load(Ordering::Relaxed),
            connects: c.connects.load(Ordering::Relaxed),
            rejected: c.rejected.load(Ordering::Relaxed),
            open_connections: self.inner.conns.load(Ordering::Acquire) as u64,
        }
    }

    /// Stops every thread and joins it (idempotent): the acceptor first (no worker can
    /// be spawned after it), then every sender and accepted worker.
    pub fn shutdown(&self) {
        // Under the threads lock: a concurrent spawner either registered its thread
        // already (joined below) or sees `stop` and spawns nothing.
        let first = {
            let _spawners = lock(&self.inner.threads);
            !self.inner.stop.swap(true, Ordering::AcqRel)
        };
        if first {
            // Wake the blocking acceptor.
            let mut wake = self.local;
            if wake.ip().is_unspecified() {
                wake.set_ip(match wake {
                    SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
                    SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
                });
            }
            drop(TcpStream::connect_timeout(
                &wake,
                self.inner.cfg.connect_timeout,
            ));
        }
        for q in lock(&self.inner.peers).values() {
            lock(&q.frames).clear();
            q.ready.notify_all();
        }
        let me = std::thread::current().id();
        let join = |h: JoinHandle<()>| {
            if h.thread().id() != me {
                drop(h.join());
            }
        };
        if let Some(h) = lock(&self.inner.acceptor).take() {
            join(h);
        }
        loop {
            let handles = core::mem::take(&mut *lock(&self.inner.threads));
            if handles.is_empty() {
                break;
            }
            handles.into_iter().for_each(join);
        }
    }
}

impl Drop for TlsTransport {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl RaftTransport for TlsTransport {
    fn set_peer(&self, id: NodeId, addr: SocketAddr) {
        TlsTransport::set_peer(self, id, addr);
    }

    fn remove_peer(&self, id: NodeId) {
        TlsTransport::remove_peer(self, id);
    }

    fn peer_wal_v3(&self, id: NodeId) -> bool {
        lock(&self.inner.peers)
            .get(&id)
            .is_some_and(|q| q.wal_v3.load(Ordering::Acquire))
    }

    fn wal_v3_generation(&self) -> u64 {
        self.inner.wal_v3_gen.load(Ordering::Acquire)
    }

    fn send(&self, msg: Message) {
        let c = &self.inner.counters;
        let Some(q) = lock(&self.inner.peers).get(&msg.to).cloned() else {
            c.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some(frame) = Pending::new(msg) else {
            c.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mut frames = lock(&q.frames);
        if self.inner.stop.load(Ordering::Acquire) || q.removed.load(Ordering::Acquire) {
            c.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let dropped = frames.push(frame, self.inner.cfg.queue_capacity);
        if dropped != 0 {
            c.dropped.fetch_add(dropped, Ordering::Relaxed);
        }
        drop(frames);
        q.ready.notify_one();
    }
}

type ClientStream = StreamOwned<ClientConnection, TcpStream>;

/// A dialed connection, its negotiated capabilities, and its persistent streaming `zstd`
/// encoder when [`ALPN_RAFT_FWD_WAL3_ZSTD`] was negotiated.
struct Dialed {
    stream: ClientStream,
    fwd: bool,
    wal_v3: bool,
    zstd: Option<zstd::stream::raw::Encoder<'static>>,
    /// `true` once at least one batch has been pushed into `zstd`, so clean shutdown
    /// emits the 3-byte `Last_Block` trailer before TLS `close_notify`.
    zstd_started: bool,
    /// When this TLS session finished handshaking.
    connected_at: Instant,
    /// `true` once we have run a non-blocking read to pull post-handshake TLS 1.3
    /// `NewSessionTicket` messages into `rustls`'s client resumption cache.
    tickets_drained: bool,
}

fn new_zstd_encoder(
    level: i32,
    window_log: u32,
) -> io::Result<zstd::stream::raw::Encoder<'static>> {
    let mut enc = zstd::stream::raw::Encoder::new(level)?;
    enc.set_parameter(zstd::stream::raw::CParameter::WindowLog(
        window_log.clamp(MIN_ZSTD_WINDOW_LOG, MAX_ZSTD_WINDOW_LOG),
    ))?;
    Ok(enc)
}

/// Compresses `src` into the persistent `zstd` stream and flushes immediately so the
/// peer can decode every frame in `src` without waiting for subsequent batches.
fn zstd_compress_batch(
    enc: &mut zstd::stream::raw::Encoder<'static>,
    src: &[u8],
    dst: &mut Vec<u8>,
) -> io::Result<()> {
    dst.clear();
    zstd_compress_append(enc, src, dst)
}

// Allow twice the largest framed input plus 64 KiB for flushes, headers
// and block boundaries (at most 64 runs, or one large frame). Bound growth
// explicitly even if the streaming compressor keeps requesting space.
const MAX_WIRE: usize = 2 * (MAX_MESSAGE_BYTES + 4) + 64 * 1024;

fn wire_space(dst: &mut Vec<u8>, extra: usize) -> io::Result<()> {
    let needed = dst.len().saturating_add(extra);
    if needed > MAX_WIRE {
        return Err(invalid("oversized compressed raft batch"));
    }
    if needed > dst.capacity() {
        let target = needed.max(dst.capacity().saturating_mul(2)).min(MAX_WIRE);
        dst.reserve_exact(target - dst.len());
    }
    Ok(())
}

/// Appends a standalone RFC 8878 Zstandard frame carrying `src` verbatim in `Raw_Block`s
/// (`Block_Type = 0`, 128 KiB window / max block size, no content checksum).
///
/// Any standard streaming `zstd` decoder (`ZstdRecv`, including unmodified mixed-version
/// peers) decodes concatenated frames and raw blocks at memcpy speed, avoiding wasted
/// double-compression CPU on already zstd-compressed `MsgBody::Snapshot` chunks.
fn zstd_append_raw_frame(src: &[u8], dst: &mut Vec<u8>) -> io::Result<()> {
    const MAX_RAW_BLOCK: usize = 128 * 1024;
    // Zstd magic (0xFD2FB528 LE) | FHD = 0x00 (Window_Descriptor present, no FCS/dict/cksum)
    // | Window_Descriptor = 0x38 (exponent 7 => 1 << 17 = 128 KiB <= MAX_ZSTD_WINDOW_LOG).
    const HEADER: [u8; 6] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x38];
    if src.is_empty() {
        return Ok(());
    }
    let blocks = src.len().div_ceil(MAX_RAW_BLOCK);
    wire_space(dst, HEADER.len() + blocks * 3 + src.len())?;
    dst.extend_from_slice(&HEADER);
    let mut rem = src;
    while !rem.is_empty() {
        let take = rem.len().min(MAX_RAW_BLOCK);
        let (chunk, rest) = rem.split_at(take);
        let last_block: u32 = u32::from(rest.is_empty());
        let len_u32 = u32::try_from(chunk.len()).unwrap_or(0);
        let hdr = (last_block | (len_u32 << 3)).to_le_bytes();
        if let Some(h3) = hdr.get(..3) {
            dst.extend_from_slice(h3);
        }
        dst.extend_from_slice(chunk);
        rem = rest;
    }
    Ok(())
}

/// Writes the `zstd` end-of-frame marker so the acceptor sees a clean stream boundary
/// before EOF (or before an uncompressed raw-block frame).
fn zstd_finish_append(
    enc: &mut zstd::stream::raw::Encoder<'static>,
    dst: &mut Vec<u8>,
) -> io::Result<()> {
    use zstd::stream::raw::{Operation, OutBuffer};

    loop {
        wire_space(dst, 64)?;
        let start = dst.len();
        let mut out_buf = OutBuffer::around_pos(dst, start);
        if enc.finish(&mut out_buf, true)? == 0 {
            break;
        }
    }
    Ok(())
}

/// Appends compressed `src` into `dst` via the persistent `zstd` encoder and flushes.
fn zstd_compress_append(
    enc: &mut zstd::stream::raw::Encoder<'static>,
    src: &[u8],
    dst: &mut Vec<u8>,
) -> io::Result<()> {
    use zstd::stream::raw::{InBuffer, Operation, OutBuffer};

    let initial = src.len().clamp(4096, 64 * 1024);
    wire_space(dst, initial)?;
    let mut in_buf = InBuffer::around(src);
    while in_buf.pos < src.len() {
        wire_space(dst, 4096)?;
        let start = dst.len();
        let mut out_buf = OutBuffer::around_pos(dst, start);
        enc.run(&mut in_buf, &mut out_buf)?;
    }
    loop {
        wire_space(dst, 4096)?;
        let start = dst.len();
        let mut out_buf = OutBuffer::around_pos(dst, start);
        if enc.flush(&mut out_buf)? == 0 {
            break;
        }
    }
    Ok(())
}

/// Writes the `zstd` end-of-frame marker into cleared `dst`.
fn zstd_finish(enc: &mut zstd::stream::raw::Encoder<'static>, dst: &mut Vec<u8>) -> io::Result<()> {
    dst.clear();
    zstd_finish_append(enc, dst)
}

/// Connects to peer `to` at `addr` and returns the dialed stream plus its negotiated
/// capabilities.
fn connect(inner: &Inner, to: NodeId, addr: SocketAddr) -> io::Result<(Dialed, Negotiated)> {
    let cfg = &inner.cfg;
    let tcp = TcpStream::connect_timeout(&addr, cfg.connect_timeout)?;
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(cfg.connect_timeout))?;
    tcp.set_write_timeout(Some(cfg.io_timeout))?;
    let name = ServerName::try_from(peer_dns_name(to, &cfg.dns_suffix))
        .map_err(|_bad| io::Error::new(io::ErrorKind::InvalidInput, "peer name"))?;
    let conn = ClientConnection::new(Arc::clone(&inner.client), name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut s = StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock)?;
    }
    let Some(cap) = negotiated(s.conn.alpn_protocol()) else {
        close(s);
        return Err(invalid("peer did not negotiate canonical Raft ALPN"));
    };
    let zstd = if cap.zstd {
        Some(new_zstd_encoder(cfg.zstd_level, cfg.zstd_window_log)?)
    } else {
        None
    };
    Ok((
        Dialed {
            stream: s,
            fwd: cap.fwd,
            wal_v3: cap.wal_v3,
            zstd,
            zstd_started: false,
            connected_at: Instant::now(),
            tickets_drained: false,
        },
        cap,
    ))
}

/// A dialed connection idle at least this long is probed for a peer close before the
/// next batch is written ([`peer_closed`]). Busy replication streams skip the probe; idle
/// ones (follower to follower: only election traffic) always pay it.
const STALE_PROBE_IDLE: Duration = Duration::from_millis(100);
/// Wait briefly after handshake before draining post-handshake TLS 1.3
/// `NewSessionTicket` messages once on a busy write-only outbound link.
const TICKET_DRAIN_DELAY: Duration = Duration::from_millis(5);

/// `true` when the peer closed or reset a dialed connection (F-053).
///
/// The dialed direction is write-only, so nothing ever reads the peer's FIN /
/// `close_notify` after it exits: the next `write_all` still succeeds into the kernel
/// buffer of the dead socket and the frame is silently lost (only the write after it
/// fails). Followers talk to each other only to vote, so after any peer restart the
/// first (pre-)vote or grant between two survivors vanished and the round waited a
/// whole re-randomized election timeout (2-4 s) for its retry: leader failover blew the
/// 5 s budget. A non-blocking read drains whatever the peer sent (TLS session tickets;
/// the acceptor never sends application data) and reports EOF, `close_notify`, a reset
/// or a TLS error as closed; `WouldBlock` means alive.
fn peer_closed(s: &mut ClientStream) -> bool {
    if s.sock.set_nonblocking(true).is_err() {
        return true;
    }
    let mut sink = [0u8; 512];
    let closed = loop {
        match s.conn.read_tls(&mut s.sock) {
            Ok(0) => break true,
            Ok(_) => match s.conn.process_new_packets() {
                Ok(st) if st.peer_has_closed() => break true,
                Ok(st) if st.plaintext_bytes_to_read() > 0 => {
                    if s.conn.reader().read(&mut sink).is_err() {
                        break true;
                    }
                }
                Ok(_) => {}
                Err(_) => break true,
            },
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break false,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break true,
        }
    };
    closed || s.sock.set_nonblocking(false).is_err()
}

fn close(mut s: ClientStream) {
    s.conn.send_close_notify();
    drop(s.flush());
    drop(s.sock.shutdown(Shutdown::Both));
}

fn close_dialed(mut d: Dialed) {
    if d.zstd_started {
        if let Some(mut enc) = d.zstd.take() {
            let mut trailer = Vec::with_capacity(64);
            if zstd_finish(&mut enc, &mut trailer).is_ok() && !trailer.is_empty() {
                drop(d.stream.write_all(&trailer));
                drop(d.stream.flush());
            }
        }
    }
    close(d.stream);
}

fn clear_peer_caps(inner: &Inner, q: &PeerQueue) {
    let prev = q.wal_v3.swap(false, Ordering::Release);
    q.zstd.store(false, Ordering::Release);
    if prev {
        inner.wal_v3_gen.fetch_add(1, Ordering::Release);
    }
}

/// Returns `true` if `f` cannot be sent on a peer connection with `(fwd_ok, wal_v3_ok)`.
#[inline]
const fn frame_withheld(f: &QueuedFrame, fwd_ok: bool, wal_v3_ok: bool) -> bool {
    (f.fwd && !fwd_ok) || (f.needs_wal_v3 && !wal_v3_ok)
}

/// Frames every sendable message in `batch` into `out` (`u32 len | Message`), returning
/// `(written_frames, withheld_frames)`.
fn frame_batch(
    batch: &[QueuedFrame],
    fwd_ok: bool,
    wal_v3_ok: bool,
    out: &mut Vec<u8>,
) -> (u64, u64) {
    out.clear();
    let mut written = 0u64;
    let mut withheld = 0u64;
    for f in batch {
        if frame_withheld(f, fwd_ok, wal_v3_ok) {
            withheld += 1;
            continue;
        }
        out.extend_from_slice(
            &u32::try_from(f.body.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&f.body);
        written += 1;
    }
    (written, withheld)
}

/// Writes `batch` over `d`: when `zstd` is negotiated, normal messages stream through the
/// persistent `zstd` encoder while already-compressed `MsgBody::Snapshot` frames bypass
/// double-compression via RFC 8878 `Raw_Block` frames (100% wire-compatible with standard
/// streaming `zstd` decoders). Returns `(written, withheld, raw_bytes, wire_bytes)`.
fn write_queued_batch(
    d: &mut Dialed,
    batch: &[QueuedFrame],
    out: &mut Vec<u8>,
    wire: &mut Vec<u8>,
) -> io::Result<(u64, u64, u64, u64)> {
    out.clear();
    out.reserve_exact(batch.iter().map(|f| 4 + f.body.len()).sum());
    let fwd_ok = d.fwd;
    let wal_v3_ok = d.wal_v3;
    if d.zstd.is_none()
        || !batch
            .iter()
            .any(|f| f.precompressed && !frame_withheld(f, fwd_ok, wal_v3_ok))
    {
        let (written, withheld) = frame_batch(batch, fwd_ok, wal_v3_ok, out);
        if written == 0 {
            return Ok((0, withheld, 0, 0));
        }
        let (raw_bytes, wire_bytes) = write_batch(d, out, wire)?;
        return Ok((written, withheld, raw_bytes, wire_bytes));
    }
    // Mixed or snapshot-only batch on a zstd stream: group contiguous runs of normal vs
    // pre-compressed frames so snapshot chunks travel as RFC 8878 raw blocks.
    wire.clear();
    let mut written = 0u64;
    let mut withheld = 0u64;
    let mut raw_bytes = 0u64;
    let mut idx = 0usize;
    while idx < batch.len() {
        let Some(first) = batch.get(idx) else {
            break;
        };
        if frame_withheld(first, fwd_ok, wal_v3_ok) {
            withheld += 1;
            idx += 1;
            continue;
        }
        let precomp = first.precompressed;
        out.clear();
        while let Some(f) = batch.get(idx) {
            if frame_withheld(f, fwd_ok, wal_v3_ok) {
                withheld += 1;
                idx += 1;
                continue;
            }
            if f.precompressed != precomp {
                break;
            }
            out.extend_from_slice(
                &u32::try_from(f.body.len())
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend_from_slice(&f.body);
            written += 1;
            idx += 1;
        }
        if out.is_empty() {
            continue;
        }
        raw_bytes = raw_bytes.saturating_add(out.len() as u64);
        if let Some(enc) = d.zstd.as_mut() {
            if precomp {
                if d.zstd_started {
                    zstd_finish_append(enc, wire)?;
                    d.zstd_started = false;
                }
                zstd_append_raw_frame(out, wire)?;
            } else {
                zstd_compress_append(enc, out, wire)?;
                d.zstd_started = true;
            }
        }
    }
    if written == 0 {
        return Ok((0, withheld, 0, 0));
    }
    d.stream.write_all(wire)?;
    d.stream.flush()?;
    Ok((written, withheld, raw_bytes, wire.len() as u64))
}

/// Writes an already-framed batch `out` over `d`, compressing via its persistent `zstd`
/// encoder when negotiated. Returns `(raw_bytes, wire_bytes)` on success.
fn write_batch(d: &mut Dialed, out: &[u8], wire: &mut Vec<u8>) -> io::Result<(u64, u64)> {
    let raw_bytes = out.len() as u64;
    if let Some(enc) = d.zstd.as_mut() {
        zstd_compress_batch(enc, out, wire)?;
        d.zstd_started = true;
        d.stream.write_all(wire)?;
        d.stream.flush()?;
        Ok((raw_bytes, wire.len() as u64))
    } else {
        d.stream.write_all(out)?;
        d.stream.flush()?;
        Ok((raw_bytes, raw_bytes))
    }
}

fn dial_peer(
    inner: &Inner,
    to: NodeId,
    q: &PeerQueue,
    conn_gen: &mut u64,
    backoff: &mut Duration,
    retry_at: &mut Instant,
) -> Option<Dialed> {
    let cfg = &inner.cfg;
    let (addr, generation) = *lock(&q.addr);
    *conn_gen = generation;
    match connect(inner, to, addr) {
        Ok((d, cap)) => {
            inner.counters.connects.fetch_add(1, Ordering::Relaxed);
            *backoff = cfg.backoff_min;
            // Hold `q.addr` across generation validation and capability
            // publication so a concurrent `set_peer` (which also holds
            // `q.addr` while incrementing the generation and clearing
            // capabilities) can never interleave and have stale
            // capabilities published onto the replacement endpoint.
            let accepted = {
                let a = lock(&q.addr);
                if a.1 == generation {
                    let prev = q.wal_v3.swap(cap.wal_v3, Ordering::Release);
                    q.zstd.store(cap.zstd, Ordering::Release);
                    if prev != cap.wal_v3 {
                        inner.wal_v3_gen.fetch_add(1, Ordering::Release);
                    }
                    true
                } else {
                    false
                }
            };
            if accepted {
                Some(d)
            } else {
                close_dialed(d);
                None
            }
        }
        Err(_unreachable) => {
            *retry_at = Instant::now() + *backoff;
            *backoff = (*backoff * 2).min(cfg.backoff_max);
            None
        }
    }
}

fn encode_messages(
    counters: &Counters,
    raw_batch: &mut Vec<Message>,
    batch: &mut Vec<QueuedFrame>,
) {
    batch.clear();
    for msg in raw_batch.drain(..) {
        let fwd = is_forwarding(&msg.body);
        let needs_wal_v3 = matches!(
            &msg.body,
            MsgBody::Append { entries, .. }
                if entries
                    .iter()
                    .any(|e| e.raw.len() > crate::ha::replica::LEGACY_WAL_ENTRY_BYTES)
        );
        let precompressed = matches!(msg.body, MsgBody::Snapshot(_));
        match msg.encode() {
            Ok(body) => batch.push(QueuedFrame {
                body,
                fwd,
                needs_wal_v3,
                precompressed,
            }),
            Err(_) => {
                counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn sender_loop(inner: &Inner, to: NodeId, q: &PeerQueue) {
    let cfg = &inner.cfg;
    let mut conn: Option<Dialed> = None;
    let mut conn_gen = q.addr_gen.load(Ordering::Acquire);
    let mut last_inbound_gen = q.inbound_gen.load(Ordering::Acquire);
    let mut backoff = cfg.backoff_min;
    let mut retry_at = Instant::now();
    let mut last_write = Instant::now();
    let mut out = Vec::new();
    let mut wire = Vec::new();
    let mut raw_batch: Vec<Message> = Vec::new();
    let mut batch: Vec<QueuedFrame> = Vec::new();
    loop {
        // Every path (including failed dials, encode errors and redials)
        // returns here before waiting or taking another prefix.
        shrink_sender_scratch(&mut raw_batch, &mut batch, &mut out, &mut wire);
        {
            let mut frames = lock(&q.frames);
            frames.finish_batch();
            while frames.is_empty()
                && !inner.stop.load(Ordering::Acquire)
                && !q.removed.load(Ordering::Acquire)
                && q.addr_gen.load(Ordering::Acquire) == conn_gen
            {
                frames = q
                    .ready
                    .wait_timeout(frames, Duration::from_millis(500))
                    .map_or_else(|p| p.into_inner().0, |(g, _)| g);
            }
            if inner.stop.load(Ordering::Acquire) || q.removed.load(Ordering::Acquire) {
                break;
            }
            frames.take_batch(&mut raw_batch);
        }
        let generation = q.addr_gen.load(Ordering::Acquire);
        if generation != conn_gen {
            // Re-addressed: never keep talking to (or backing off from) the old address.
            conn_gen = generation;
            clear_peer_caps(inner, q);
            if let Some(c) = conn.take() {
                close_dialed(c);
            }
            backoff = cfg.backoff_min;
            retry_at = Instant::now();
        }
        let inbound_gen = q.inbound_gen.load(Ordering::Acquire);
        if inbound_gen != last_inbound_gen {
            last_inbound_gen = inbound_gen;
            if conn.is_none() {
                backoff = cfg.backoff_min;
                retry_at = Instant::now();
            }
        }
        if raw_batch.is_empty() {
            continue;
        }
        if let Some(c) = conn.as_mut() {
            let idle_probe = last_write.elapsed() >= STALE_PROBE_IDLE;
            let ticket_probe = !c.tickets_drained && c.connected_at.elapsed() >= TICKET_DRAIN_DELAY;
            if idle_probe || ticket_probe {
                if peer_closed(&mut c.stream) {
                    // The peer went away since our last frame (e.g. it restarted): redial now
                    // instead of losing this batch in the dead socket.
                    clear_peer_caps(inner, q);
                    conn = None;
                } else if ticket_probe {
                    c.tickets_drained = true;
                }
            }
        }
        let mut freshly_connected = false;
        if conn.is_none() {
            if Instant::now() < retry_at {
                inner
                    .counters
                    .dropped
                    .fetch_add(raw_batch.len() as u64, Ordering::Relaxed);
                continue;
            }
            conn = dial_peer(inner, to, q, &mut conn_gen, &mut backoff, &mut retry_at);
            if conn.is_none() {
                inner
                    .counters
                    .dropped
                    .fetch_add(raw_batch.len() as u64, Ordering::Relaxed);
                continue;
            }
            freshly_connected = true;
        }
        encode_messages(&inner.counters, &mut raw_batch, &mut batch);
        if batch.is_empty() {
            continue;
        }
        while let Some(d) = conn.as_mut() {
            let res = write_queued_batch(d, &batch, &mut out, &mut wire);
            last_write = Instant::now();
            match res {
                Ok((written, withheld, raw_bytes, wire_bytes)) => {
                    inner
                        .counters
                        .dropped
                        .fetch_add(withheld, Ordering::Relaxed);
                    if written > 0 {
                        inner.counters.sent.fetch_add(written, Ordering::Relaxed);
                        inner
                            .counters
                            .bytes_raw_sent
                            .fetch_add(raw_bytes, Ordering::Relaxed);
                        inner
                            .counters
                            .bytes_wire_sent
                            .fetch_add(wire_bytes, Ordering::Relaxed);
                    }
                    break;
                }
                Err(_) => {
                    clear_peer_caps(inner, q);
                    conn = None;
                    // On a pre-existing connection (e.g. peer restarted during active
                    // traffic, bypassing `STALE_PROBE_IDLE`), try one immediate redial
                    // before dropping this batch and entering backoff.
                    if !freshly_connected
                        && !inner.stop.load(Ordering::Acquire)
                        && !q.removed.load(Ordering::Acquire)
                        && q.addr_gen.load(Ordering::Acquire) == conn_gen
                    {
                        freshly_connected = true;
                        conn = dial_peer(inner, to, q, &mut conn_gen, &mut backoff, &mut retry_at);
                        if conn.is_some() {
                            continue;
                        }
                    } else {
                        retry_at = Instant::now() + cfg.backoff_min;
                    }
                    inner
                        .counters
                        .dropped
                        .fetch_add(batch.len() as u64, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
    if let Some(c) = conn {
        close_dialed(c);
    }
}

fn shrink_sender_scratch(
    raw_batch: &mut Vec<Message>,
    batch: &mut Vec<QueuedFrame>,
    out: &mut Vec<u8>,
    wire: &mut Vec<u8>,
) {
    raw_batch.clear();
    if raw_batch.capacity() > 64 {
        raw_batch.shrink_to(64);
    }
    batch.clear();
    if batch.capacity() > 64 {
        batch.shrink_to(64);
    }
    out.clear();
    if out.capacity() > 64 * 1024 {
        *out = Vec::new();
    }
    if wire.capacity() > 64 * 1024 {
        *wire = Vec::new();
    }
}

fn accept_loop(inner: &Arc<Inner>, listener: &TcpListener) {
    while !inner.stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok(_) if inner.stop.load(Ordering::Acquire) => break,
            Ok((sock, _)) => {
                if inner.conns.load(Ordering::Acquire) >= inner.cfg.max_connections {
                    inner.counters.rejected.fetch_add(1, Ordering::Relaxed);
                    drop(sock.shutdown(Shutdown::Both));
                    continue;
                }
                // Spawn + register under the lock shutdown sets `stop` under.
                let mut threads = lock(&inner.threads);
                if inner.stop.load(Ordering::Acquire) {
                    drop(sock.shutdown(Shutdown::Both));
                    break;
                }
                threads.retain(|t| !t.is_finished());
                inner.conns.fetch_add(1, Ordering::AcqRel);
                let worker = Arc::clone(inner);
                let spawned = spawn("rk-raft-conn", inner.cfg.thread_stack_bytes, move || {
                    if serve(&worker, sock).is_err() {
                        worker.counters.rejected.fetch_add(1, Ordering::Relaxed);
                    }
                    worker.conns.fetch_sub(1, Ordering::AcqRel);
                });
                match spawned {
                    Some(h) => threads.push(h),
                    None => {
                        inner.conns.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            }
            // EMFILE / ECONNABORTED and friends: back off instead of spinning.
            Err(_transient) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

fn timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn invalid(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// Per-connection streaming `zstd` decoder state on [`ALPN_RAFT_FWD_WAL3_ZSTD`]
/// inbound streams.
struct ZstdRecv {
    dec: zstd::stream::raw::Decoder<'static>,
    /// Fixed 64 KiB heap buffer for bounded incremental decompression (never on the
    /// thread stack; bounds peak memory even against high-ratio zip bombs).
    scratch: Vec<u8>,
    /// `true` while inside an unfinished `zstd` frame (`remaining != 0`).
    in_frame: bool,
}

impl ZstdRecv {
    fn new() -> io::Result<Self> {
        let mut dec = zstd::stream::raw::Decoder::new()?;
        dec.set_parameter(zstd::stream::raw::DParameter::WindowLogMax(
            MAX_ZSTD_WINDOW_LOG,
        ))?;
        Ok(Self {
            dec,
            scratch: vec![0u8; 64 * 1024],
            in_frame: false,
        })
    }
}

/// Incrementally decompresses `wire_slice` into `buf` in bounded 64 KiB chunks, parsing
/// and verifying every complete frame immediately so oversized frames or zip bombs are
/// rejected without unbounded buffering.
fn decode_zstd_chunk(
    inner: &Inner,
    z: &mut ZstdRecv,
    wire_slice: &[u8],
    buf: &mut Vec<u8>,
    peer_cert: &CertificateDer<'_>,
    authed: &mut Option<NodeId>,
    fwd: bool,
) -> io::Result<()> {
    use zstd::stream::raw::{InBuffer, Operation, OutBuffer};

    let mut in_buf = InBuffer::around(wire_slice);
    loop {
        let before_in = in_buf.pos;
        let out_cap = z.scratch.len();
        let mut out_buf = OutBuffer::around(z.scratch.as_mut_slice());
        let remaining = z
            .dec
            .run(&mut in_buf, &mut out_buf)
            .map_err(|_zstd| invalid("corrupt zstd stream"))?;
        z.in_frame = remaining != 0;
        let produced = out_buf.pos();
        if produced > 0 {
            inner
                .counters
                .bytes_raw_received
                .fetch_add(produced as u64, Ordering::Relaxed);
            let slice = z.scratch.get(..produced).unwrap_or_default();
            buf.extend_from_slice(slice);
            let consumed = deliver_frames(inner, buf, peer_cert, authed, fwd)?;
            buf.drain(..consumed);
            if buf.len() > 4 + MAX_MESSAGE_BYTES {
                return Err(invalid("frame over the message cap"));
            }
        }
        if in_buf.pos == wire_slice.len() && produced < out_cap {
            return Ok(());
        }
        if in_buf.pos == before_in && produced == 0 {
            return Err(invalid("stalled zstd stream"));
        }
    }
}

/// Serves one inbound connection until EOF, an error, a violation or shutdown.
fn serve(inner: &Inner, sock: TcpStream) -> io::Result<()> {
    sock.set_nonblocking(false)?;
    sock.set_nodelay(true)?;
    sock.set_read_timeout(Some(Duration::from_millis(200)))?;
    sock.set_write_timeout(Some(inner.cfg.io_timeout))?;
    let conn = ServerConnection::new(Arc::clone(&inner.server))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut s = StreamOwned::new(conn, sock);
    let deadline = Instant::now() + inner.cfg.connect_timeout;
    while s.conn.is_handshaking() {
        if inner.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        match s.conn.complete_io(&mut s.sock) {
            Ok(_) => {}
            Err(e) if timed_out(&e) && Instant::now() < deadline => {}
            Err(e) => return Err(e),
        }
    }
    let Some(cap) = negotiated(s.conn.alpn_protocol()) else {
        s.conn.send_close_notify();
        drop(s.flush());
        return Err(invalid("peer did not negotiate canonical Raft ALPN"));
    };
    let peer_cert = s
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .cloned()
        .ok_or_else(|| invalid("no client certificate"))?;
    let mut zstd_recv = if cap.zstd {
        Some(ZstdRecv::new()?)
    } else {
        None
    };
    let mut authed: Option<NodeId> = None;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    while !inner.stop.load(Ordering::Acquire) {
        let n = match s.read(&mut chunk) {
            Ok(0) => {
                if !buf.is_empty() || zstd_recv.as_ref().is_some_and(|z| z.in_frame) {
                    return Err(invalid("truncated peer stream"));
                }
                return Ok(());
            }
            Ok(n) => n,
            Err(e) if timed_out(&e) => continue,
            Err(e) => return Err(e),
        };
        let wire_slice = chunk.get(..n).unwrap_or_default();
        inner
            .counters
            .bytes_wire_received
            .fetch_add(n as u64, Ordering::Relaxed);
        if let Some(z) = zstd_recv.as_mut() {
            decode_zstd_chunk(
                inner,
                z,
                wire_slice,
                &mut buf,
                &peer_cert,
                &mut authed,
                cap.fwd,
            )?;
        } else {
            inner
                .counters
                .bytes_raw_received
                .fetch_add(n as u64, Ordering::Relaxed);
            buf.extend_from_slice(wire_slice);
            let consumed = deliver_frames(inner, &buf, &peer_cert, &mut authed, cap.fwd)?;
            buf.drain(..consumed);
        }
        if buf.is_empty() {
            if buf.capacity() > 64 * 1024 {
                buf = Vec::new();
            }
        } else if buf.capacity() > 2 * MAX_MESSAGE_BYTES {
            buf.shrink_to(MAX_MESSAGE_BYTES);
        }
    }
    s.conn.send_close_notify();
    drop(s.flush());
    Ok(())
}

/// Counts a frame of another cluster ID and reports the interval's count to the
/// observer at most once per [`FOREIGN_PEER_REPORT_MS`] (a rejected peer reconnects with
/// backoff, so this runs a few times per second at most).
#[cold]
#[inline(never)]
fn report_foreign(inner: &Inner, from: NodeId, theirs: u64) {
    inner.foreign.0.fetch_add(1, Ordering::Relaxed);
    let Some(obs) = &inner.cfg.observer else {
        return;
    };
    let now = Instant::now();
    {
        let mut last = lock(&inner.foreign.1);
        if last.is_some_and(|at| millis(now.saturating_duration_since(at)) < FOREIGN_PEER_REPORT_MS)
        {
            return;
        }
        *last = Some(now);
    }
    obs.emit(&RaftObservation::ForeignPeer {
        node_id: inner.cfg.id,
        from,
        mismatch: ForeignMismatch::ClusterId,
        ours: inner.cfg.cluster_id,
        theirs,
        count: inner.foreign.0.swap(0, Ordering::Relaxed),
    });
}

/// Parses and delivers every complete frame of `buf`; returns the bytes consumed.
fn deliver_frames(
    inner: &Inner,
    buf: &[u8],
    peer_cert: &CertificateDer<'_>,
    authed: &mut Option<NodeId>,
    fwd: bool,
) -> io::Result<usize> {
    let mut at = 0usize;
    loop {
        let Some(len_bytes) = buf.get(at..at + 4) else {
            return Ok(at);
        };
        let mut raw = [0u8; 4];
        raw.copy_from_slice(len_bytes);
        let len = usize::try_from(u32::from_le_bytes(raw)).unwrap_or(usize::MAX);
        if len > MAX_MESSAGE_BYTES {
            return Err(invalid("frame over the message cap"));
        }
        let Some(frame) = buf.get(at + 4..at + 4 + len) else {
            return Ok(at);
        };
        let m = Message::decode(frame).map_err(|_bad| invalid("corrupt frame"))?;
        if m.cluster_id != inner.cfg.cluster_id {
            report_foreign(inner, m.from, m.cluster_id);
            return Err(invalid("foreign cluster id"));
        }
        if m.to != inner.cfg.id {
            return Err(invalid("frame for another replica"));
        }
        match *authed {
            Some(from) if from == m.from => {}
            Some(_) => return Err(invalid("peer changed identity")),
            None => {
                verify_identity(peer_cert, m.from, &inner.cfg.dns_suffix)?;
                *authed = Some(m.from);
                if let Some(q) = lock(&inner.peers).get(&m.from).cloned() {
                    q.inbound_gen.fetch_add(1, Ordering::Release);
                    q.ready.notify_one();
                }
            }
        }
        if !fwd && is_forwarding(&m.body) {
            // Never negotiated on this stream: ignored (the connection stays up).
            inner.counters.dropped.fetch_add(1, Ordering::Relaxed);
        } else {
            inner.counters.received.fetch_add(1, Ordering::Relaxed);
            (inner.inbound)(m);
        }
        at += 4 + len;
    }
}

/// The client certificate (already chain-verified by rustls) must name replica `from`.
fn verify_identity(cert: &CertificateDer<'_>, from: NodeId, suffix: &str) -> io::Result<()> {
    let name =
        ServerName::try_from(peer_dns_name(from, suffix)).map_err(|_bad| invalid("peer name"))?;
    let ee = webpki::EndEntityCert::try_from(cert).map_err(|_bad| invalid("client certificate"))?;
    ee.verify_is_valid_for_subject_name(&name)
        .map_err(|_bad| invalid("client certificate does not name the sending replica"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_capability_matrix_and_preference_order() {
        let offered = alpn_protocols();
        assert_eq!(
            offered,
            vec![
                ALPN_RAFT_FWD_WAL3_ZSTD.to_vec(),
                ALPN_RAFT_FWD_WAL3.to_vec(),
                ALPN_RAFT_FWD.to_vec(),
                ALPN_RAFT.to_vec(),
            ]
        );
        assert_eq!(
            negotiated(Some(ALPN_RAFT_FWD_WAL3_ZSTD)),
            Some(Negotiated {
                fwd: true,
                wal_v3: true,
                zstd: true,
            })
        );
        assert_eq!(
            negotiated(Some(ALPN_RAFT_FWD_WAL3)),
            Some(Negotiated {
                fwd: true,
                wal_v3: true,
                zstd: false,
            })
        );
        assert_eq!(
            negotiated(Some(ALPN_RAFT_FWD)),
            Some(Negotiated {
                fwd: true,
                wal_v3: false,
                zstd: false,
            })
        );
        assert_eq!(
            negotiated(Some(ALPN_RAFT)),
            Some(Negotiated {
                fwd: false,
                wal_v3: false,
                zstd: false,
            })
        );
        assert_eq!(negotiated(Some(b"rk-raft/2")), None);
        assert_eq!(negotiated(None), None);
    }

    #[test]
    fn zstd_raw_frame_round_trips_interleaved_with_compressed_frames() {
        use zstd::stream::raw::{InBuffer, Operation, OutBuffer};

        let mut enc = zstd::stream::raw::Encoder::new(1).expect("encoder");
        let mut wire = Vec::new();
        let a = b"first compressed frame payload repeated repeated repeated";
        // >128 KiB to exercise multi-block raw-frame splitting.
        let mut raw_payload = vec![0u8; 196 * 1024 + 17];
        for (i, b) in raw_payload.iter_mut().enumerate() {
            *b = u8::try_from((i * 31 + 7) & 0xFF).unwrap_or(0);
        }
        let b = b"second compressed frame payload after raw snapshot chunk";

        // 1. Compressed frame (finished before raw frame).
        zstd_compress_append(&mut enc, a, &mut wire).expect("compress a");
        zstd_finish_append(&mut enc, &mut wire).expect("finish a");
        // 2. Precompressed raw frame (multi-block, zero double compression).
        zstd_append_raw_frame(&raw_payload, &mut wire).expect("raw frame");
        // 3. Another compressed frame on the same stream.
        zstd_compress_append(&mut enc, b, &mut wire).expect("compress b");
        zstd_finish_append(&mut enc, &mut wire).expect("finish b");

        let mut dec = ZstdRecv::new().expect("decoder");
        let mut decoded = Vec::new();
        let mut in_buf = InBuffer::around(&wire);
        loop {
            let before = in_buf.pos;
            let mut out_buf = OutBuffer::around(dec.scratch.as_mut_slice());
            let _rem = dec.dec.run(&mut in_buf, &mut out_buf).expect("decode");
            let produced = out_buf.pos();
            decoded.extend_from_slice(&dec.scratch[..produced]);
            if in_buf.pos == wire.len() && produced < dec.scratch.len() {
                break;
            }
            assert!(in_buf.pos > before || produced > 0, "decoder stalled");
        }

        let mut expected = Vec::with_capacity(a.len() + raw_payload.len() + b.len());
        expected.extend_from_slice(a);
        expected.extend_from_slice(&raw_payload);
        expected.extend_from_slice(b);
        assert_eq!(decoded, expected);
    }
}
