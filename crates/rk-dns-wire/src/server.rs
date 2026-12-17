//! Zero-allocation steady-state UDP (`recvmmsg`/`sendmmsg` 32-packet slab) and
//! bounded-concurrency RFC 1035 TCP DNS server with live atomic catalog
//! hot-swap, isolated upstream UDP/TCP forwarding, and RFC 5452 / RFC 5625
//! compliance.

#![forbid(unsafe_code)]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, IoSlice, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crate::cache::{UpstreamCache, UpstreamCacheConfig, query_is_cacheable};
use crate::catalog::{
    DnsCatalog, OUTCOME_FLAG_CHASE_CNAME, OUTCOME_FLAG_NODATA, OUTCOME_FLAG_TRUNCATED,
    ResolveOutcome,
};
use crate::error::DnsError;
use crate::mmsg::{PollSet, UdpBatchSlab, WakePipe, connect_tcp_cancellable, fill_os_random};
use crate::scratch::ScratchBuf;
use crate::wire::{
    AppendOutcome, DNS_HEADER_LEN, DnsClass, DnsHeader, MAX_EDNS_UDP_PAYLOAD,
    MAX_EDNS_UDP_PAYLOAD_U16, MAX_NAME_WIRE_LEN, MAX_TCP_MESSAGE_LEN, MAX_UDP_PAYLOAD_LEGACY,
    MAX_UDP_PAYLOAD_LEGACY_U16, ParseOutcome, ParsedQuery, Rcode, RecordType, ResponseBuilder,
    Transport, WireName, clamp_query_edns_udp_size, encode_error_response, encode_query,
    parse_query, read_u16_be, write_u16_be,
};

/// Explicit worker OS thread stack size (`256 KiB`) to stay well under ADR-023
/// RSS budgets and avoid unbounded 8 MiB glibc default stacks.
const WORKER_THREAD_STACK_BYTES: usize = 256 * 1024;

/// Default socket read timeout for clean idle wakeup (< 1/s) and shutdown.
const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_secs(1);

/// Default per-upstream forwarding / TCP frame timeout.
const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);

/// Short I/O poll slice so blocked forwarding or TCP I/O observes `shutdown`
/// promptly without waiting for a multi-second deadline.
const SHUTDOWN_POLL_SLICE: Duration = Duration::from_millis(50);

/// Maximum number of sequential DNS queries served over a single TCP connection.
const MAX_TCP_QUERIES_PER_CONN: usize = 64;

/// Maximum concurrent in-flight upstream UDP queries multiplexed on the single
/// non-blocking `poll(2)` forwarder thread (`rk-dns-fwd`).
pub const UDP_FORWARD_MAX_INFLIGHT: usize = 256;

/// Number of pre-allocated fixed-size packet slots (`32 × 1,232 B = 39,424 B`)
/// in [`UdpForwardPool`] for zero-allocation UDP upstream offloading.
pub const UDP_FORWARD_SLOTS: usize = 32;

/// Receive buffer size for upstream UDP responses (`4096 B`) so replies larger
/// than the client's downstream UDP budget (`512..=1232 B`) are detected cleanly
/// and answered with a well-formed `TC = 1` response instead of clipped bytes.
const UPSTREAM_UDP_RX_BUF_LEN: usize = 4096;

/// Bounded TCP worker pool size for concurrent TCP DNS connections.
const TCP_WORKER_COUNT: usize = 4;

/// Steady-state per-buffer heap retention threshold (`4 KiB`) for TCP workers.
///
/// Covers >99.9% of TCP DNS queries/responses with zero reallocation while
/// immediately releasing transient >4 KiB allocations (up to `65,535 B`) right
/// after each frame so aggregate server buffers stay far below `< 0.65 MiB`.
pub const TCP_RETAIN_BYTES: usize = 4 * 1024;

/// Bounded pending TCP connection queue depth.
const TCP_CONN_QUEUE_CAP: usize = 32;

/// Wait-free steady-state handle for atomic [`DnsCatalog`] snapshot swaps.
///
/// Worker threads check a single `AtomicU64` generation counter per batch/frame
/// and only acquire the read lock when an update has been published via
/// [`Self::swap`].
#[derive(Clone, Debug)]
pub struct CatalogHandle {
    inner: Arc<CatalogHandleInner>,
}

const _: () = assert!(core::mem::size_of::<CatalogHandle>() <= 16);

#[derive(Debug)]
struct CatalogHandleInner {
    generation: AtomicU64,
    current: RwLock<Arc<DnsCatalog>>,
}

impl CatalogHandle {
    /// Creates a new handle seeded with `initial` at generation `1`.
    #[must_use]
    pub fn new(initial: Arc<DnsCatalog>) -> Self {
        Self {
            inner: Arc::new(CatalogHandleInner {
                generation: AtomicU64::new(1),
                current: RwLock::new(initial),
            }),
        }
    }

    /// Atomically publishes a new immutable [`DnsCatalog`] snapshot.
    pub fn swap(&self, next: Arc<DnsCatalog>) {
        let mut guard = self
            .inner
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = next;
        drop(guard);
        self.inner.generation.fetch_add(1, Ordering::Release);
    }

    /// Returns the current monotonic catalog generation.
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// Loads the current snapshot `Arc`.
    #[must_use]
    pub fn load(&self) -> Arc<DnsCatalog> {
        let guard = self
            .inner
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&guard)
    }
}

/// Per-worker cached catalog avoiding any lock or `Arc::clone` on steady state.
struct WorkerCatalogCache {
    generation: u64,
    catalog: Arc<DnsCatalog>,
}

impl WorkerCatalogCache {
    fn new(handle: &CatalogHandle) -> Self {
        let generation = handle.generation();
        let catalog = handle.load();
        Self {
            generation,
            catalog,
        }
    }

    #[inline]
    fn refresh(&mut self, handle: &CatalogHandle) {
        let live_gen = handle.generation();
        if live_gen != self.generation {
            self.reload(handle, live_gen);
        }
    }

    #[inline]
    fn current(&mut self, handle: &CatalogHandle) -> &DnsCatalog {
        self.refresh(handle);
        &self.catalog
    }

    #[cold]
    #[inline(never)]
    fn reload(&mut self, handle: &CatalogHandle, new_gen: u64) {
        self.catalog = handle.load();
        self.generation = new_gen;
    }
}

/// Packed 8-byte atomic runtime counters for [`DnsServer`].
#[derive(Debug, Default)]
pub struct ServerStats {
    /// Total UDP queries processed.
    pub udp_queries: AtomicU64,
    /// Total TCP queries processed.
    pub tcp_queries: AtomicU64,
    /// Total UDP batches received via `recvmmsg` / `recv_from`.
    pub udp_batches: AtomicU64,
    /// Total `NXDOMAIN` responses emitted.
    pub nxdomain: AtomicU64,
    /// Total `NOERROR` NODATA responses emitted.
    pub nodata: AtomicU64,
    /// Total truncated (`TC = 1`) UDP responses emitted.
    pub truncated: AtomicU64,
    /// Total malformed/rejected (`FORMERR` / `NOTIMP` / `BADVERS`) responses.
    pub malformed: AtomicU64,
    /// Total external queries forwarded to upstream resolvers.
    pub upstream_forwarded: AtomicU64,
    /// Total upstream forwarding failures (`SERVFAIL`).
    pub upstream_errors: AtomicU64,
    /// Total external queries answered directly from the upstream TTL cache.
    pub upstream_cache_hits: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<ServerStats>() <= 80);

/// Plain value snapshot of [`ServerStats`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerStatsSnapshot {
    /// Total UDP queries processed.
    pub udp_queries: u64,
    /// Total TCP queries processed.
    pub tcp_queries: u64,
    /// Total UDP batches received.
    pub udp_batches: u64,
    /// Total `NXDOMAIN` responses emitted.
    pub nxdomain: u64,
    /// Total `NOERROR` NODATA responses emitted.
    pub nodata: u64,
    /// Total truncated (`TC = 1`) UDP responses emitted.
    pub truncated: u64,
    /// Total malformed/rejected responses emitted.
    pub malformed: u64,
    /// Total queries forwarded upstream.
    pub upstream_forwarded: u64,
    /// Total upstream forwarding failures.
    pub upstream_errors: u64,
    /// Total external queries answered directly from the upstream TTL cache.
    pub upstream_cache_hits: u64,
}

const _: () = assert!(core::mem::size_of::<ServerStatsSnapshot>() <= 80);

impl ServerStats {
    /// Captures a relaxed point-in-time snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> ServerStatsSnapshot {
        ServerStatsSnapshot {
            udp_queries: self.udp_queries.load(Ordering::Relaxed),
            tcp_queries: self.tcp_queries.load(Ordering::Relaxed),
            udp_batches: self.udp_batches.load(Ordering::Relaxed),
            nxdomain: self.nxdomain.load(Ordering::Relaxed),
            nodata: self.nodata.load(Ordering::Relaxed),
            truncated: self.truncated.load(Ordering::Relaxed),
            malformed: self.malformed.load(Ordering::Relaxed),
            upstream_forwarded: self.upstream_forwarded.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            upstream_cache_hits: self.upstream_cache_hits.load(Ordering::Relaxed),
        }
    }

    #[inline]
    fn record_outcome(&self, rcode: Rcode, flags: u8) {
        if rcode == Rcode::NXDOMAIN {
            self.nxdomain.fetch_add(1, Ordering::Relaxed);
        } else if rcode == Rcode::FORMERR
            || rcode == Rcode::NOTIMP
            || rcode == Rcode::BADVERS
            || rcode == Rcode::REFUSED
        {
            self.malformed.fetch_add(1, Ordering::Relaxed);
        }
        if (flags & OUTCOME_FLAG_NODATA) != 0 {
            self.nodata.fetch_add(1, Ordering::Relaxed);
        }
        if (flags & OUTCOME_FLAG_TRUNCATED) != 0 {
            self.truncated.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Configuration for [`DnsServer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsServerConfig {
    /// UDP socket bind address (e.g. `127.0.0.1:0` or `<kube-dns-ip>:53`).
    pub udp_bind: SocketAddr,
    /// Optional TCP listener bind address for RFC 1035 `TC = 1` retries.
    pub tcp_bind: Option<SocketAddr>,
    /// Optional upstream UDP/TCP resolvers for non-cluster external names.
    pub upstreams: Vec<SocketAddr>,
    /// Timeout per upstream attempt and per framed TCP query (default `2s`).
    pub upstream_timeout: Duration,
    /// EDNS0 UDP payload cap advertised and enforced (clamped to `512..=1232`).
    pub edns_udp_payload_size: u16,
    /// RCODE returned for external queries when `upstreams` is empty
    /// (default [`Rcode::REFUSED`]).
    pub no_upstream_rcode: Rcode,
    /// Socket read/poll timeout for idle wakeup hygiene (default `1s`).
    pub socket_poll_timeout: Duration,
    /// Bounded TTL-respecting upstream DNS response cache configuration.
    pub upstream_cache: UpstreamCacheConfig,
}

const _: () = assert!(core::mem::size_of::<DnsServerConfig>() <= 160);

impl DnsServerConfig {
    /// Creates a loopback UDP-only config bound to `udp_bind`.
    #[must_use]
    pub fn new(udp_bind: SocketAddr) -> Self {
        Self {
            udp_bind,
            tcp_bind: None,
            upstreams: Vec::new(),
            upstream_timeout: DEFAULT_UPSTREAM_TIMEOUT,
            edns_udp_payload_size: MAX_EDNS_UDP_PAYLOAD_U16,
            no_upstream_rcode: Rcode::REFUSED,
            socket_poll_timeout: DEFAULT_POLL_TIMEOUT,
            upstream_cache: UpstreamCacheConfig::default(),
        }
    }

    #[inline]
    fn clamped_edns_cap(&self) -> u16 {
        self.edns_udp_payload_size
            .clamp(MAX_UDP_PAYLOAD_LEGACY_U16, MAX_EDNS_UDP_PAYLOAD_U16)
    }
}

/// Node-local zero-alloc UDP + optional TCP Kubernetes cluster DNS server.
pub struct DnsServer {
    udp_addr: SocketAddr,
    tcp_addr: Option<SocketAddr>,
    catalog: CatalogHandle,
    stats: Arc<ServerStats>,
    retained_pool_bytes: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    runtime: Box<ServerRuntime>,
}

const _: () = assert!(core::mem::size_of::<DnsServer>() <= 192);

struct ServerRuntime {
    udp_thread: Option<JoinHandle<()>>,
    fwd_pool: Option<Arc<UdpForwardPool>>,
    fwd_wake: Option<Arc<WakePipe>>,
    fwd_thread: Option<JoinHandle<()>>,
    tcp_accept_thread: Option<JoinHandle<()>>,
    tcp_queue: Option<Arc<BoundedQueue<TcpStream>>>,
    tcp_workers: Vec<JoinHandle<()>>,
}

impl ServerRuntime {
    fn empty() -> Self {
        Self {
            udp_thread: None,
            fwd_pool: None,
            fwd_wake: None,
            fwd_thread: None,
            tcp_accept_thread: None,
            tcp_queue: None,
            tcp_workers: Vec::new(),
        }
    }
}

impl DnsServer {
    /// Binds sockets and launches the UDP (and optional TCP / forwarder) worker threads.
    ///
    /// If spawning any worker thread fails partway through startup, RAII cleanup
    /// automatically signals shutdown, wakes bound sockets, and joins every
    /// already-spawned thread before returning the error.
    pub fn start(config: DnsServerConfig, catalog: Arc<DnsCatalog>) -> Result<Self, DnsError> {
        let udp_socket =
            UdpSocket::bind(config.udp_bind).map_err(|e| DnsError::io("bind udp dns socket", e))?;
        udp_socket
            .set_read_timeout(Some(config.socket_poll_timeout))
            .map_err(|e| DnsError::io("set udp read timeout", e))?;
        let udp_addr = udp_socket
            .local_addr()
            .map_err(|e| DnsError::io("udp local_addr", e))?;

        let (tcp_listener, tcp_addr) = match config.tcp_bind {
            Some(bind_addr) => {
                let listener = TcpListener::bind(bind_addr)
                    .map_err(|e| DnsError::io("bind tcp dns listener", e))?;
                let addr = listener
                    .local_addr()
                    .map_err(|e| DnsError::io("tcp local_addr", e))?;
                (Some(listener), Some(addr))
            }
            None => (None, None),
        };

        let catalog_handle = CatalogHandle::new(catalog);
        let stats = Arc::new(ServerStats::default());
        let retained_pool_bytes = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let edns_cap = config.clamped_edns_cap();

        let ctx = Arc::new(WorkerCtx {
            catalog: catalog_handle.clone(),
            stats: Arc::clone(&stats),
            retained_pool_bytes: Arc::clone(&retained_pool_bytes),
            shutdown: Arc::clone(&shutdown),
            upstreams: config.upstreams,
            upstream_timeout: config.upstream_timeout,
            edns_cap,
            no_upstream_rcode: config.no_upstream_rcode,
            upstream_cache: UpstreamCache::new(config.upstream_cache),
        });

        // Build `server` before spawning any threads so Drop rolls back cleanly
        // if any subsequent `thread::Builder::spawn` fails.
        let mut server = Self {
            udp_addr,
            tcp_addr,
            catalog: catalog_handle,
            stats,
            retained_pool_bytes,
            shutdown,
            runtime: Box::new(ServerRuntime::empty()),
        };

        // 1. Optional isolated single-thread non-blocking `poll(2)` UDP upstream
        //    multiplexer supporting up to `UDP_FORWARD_MAX_INFLIGHT` (256) concurrent
        //    in-flight external queries without stalling the authoritative loop.
        let (fwd_pool, fwd_wake) = if ctx.upstreams.is_empty() {
            (None, None)
        } else {
            let pool = Arc::new(UdpForwardPool::new(UDP_FORWARD_SLOTS));
            let wake = Arc::new(
                WakePipe::new().map_err(|e| DnsError::io("create forwarder wake pipe", e))?,
            );
            server.runtime.fwd_pool = Some(Arc::clone(&pool));
            server.runtime.fwd_wake = Some(Arc::clone(&wake));

            let reply_sock = udp_socket
                .try_clone()
                .map_err(|e| DnsError::io("clone udp socket for forwarder", e))?;
            let worker_pool = Arc::clone(&pool);
            let worker_wake = Arc::clone(&wake);
            let worker_ctx = Arc::clone(&ctx);
            let handle = thread::Builder::new()
                .name("rk-dns-fwd".to_owned())
                .stack_size(WORKER_THREAD_STACK_BYTES)
                .spawn(move || {
                    run_udp_forward_mux(&reply_sock, &worker_pool, &worker_wake, &worker_ctx);
                })
                .map_err(|e| DnsError::io("spawn rk-dns-fwd thread", e))?;
            server.runtime.fwd_thread = Some(handle);
            (Some(pool), Some(wake))
        };

        // 2. Main authoritative UDP `recvmmsg`/`sendmmsg` worker thread.
        let udp_ctx = Arc::clone(&ctx);
        let udp_thread = thread::Builder::new()
            .name("rk-dns-udp".to_owned())
            .stack_size(WORKER_THREAD_STACK_BYTES)
            .spawn(move || {
                run_udp_worker(
                    &udp_socket,
                    &udp_ctx,
                    fwd_pool.as_deref(),
                    fwd_wake.as_deref(),
                );
            })
            .map_err(|e| DnsError::io("spawn rk-dns-udp thread", e))?;
        server.runtime.udp_thread = Some(udp_thread);

        // 3. Optional bounded-concurrency TCP worker pool + accept thread.
        if let Some(listener) = tcp_listener {
            let tcp_queue = Arc::new(BoundedQueue::new(TCP_CONN_QUEUE_CAP));
            server.runtime.tcp_queue = Some(Arc::clone(&tcp_queue));

            for idx in 0..TCP_WORKER_COUNT {
                let worker_queue = Arc::clone(&tcp_queue);
                let worker_ctx = Arc::clone(&ctx);
                let handle = thread::Builder::new()
                    .name(format!("rk-dns-tcp-{idx}"))
                    .stack_size(WORKER_THREAD_STACK_BYTES)
                    .spawn(move || run_tcp_pool_worker(&worker_queue, &worker_ctx))
                    .map_err(|e| DnsError::io("spawn rk-dns-tcp worker thread", e))?;
                server.runtime.tcp_workers.push(handle);
            }

            let accept_ctx = Arc::clone(&ctx);
            let accept_queue = Arc::clone(&tcp_queue);
            let accept_thread = thread::Builder::new()
                .name("rk-dns-tcp".to_owned())
                .stack_size(WORKER_THREAD_STACK_BYTES)
                .spawn(move || run_tcp_accept_worker(&listener, &accept_queue, &accept_ctx))
                .map_err(|e| DnsError::io("spawn rk-dns-tcp accept thread", e))?;
            server.runtime.tcp_accept_thread = Some(accept_thread);
        }

        Ok(server)
    }

    /// Returns the actual bound UDP socket address.
    #[inline]
    #[must_use]
    pub const fn udp_local_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    /// Returns the actual bound TCP listener address, if TCP was enabled.
    #[inline]
    #[must_use]
    pub const fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Returns a clone of the atomic [`CatalogHandle`].
    #[inline]
    #[must_use]
    pub fn catalog_handle(&self) -> CatalogHandle {
        self.catalog.clone()
    }

    /// Atomically swaps the live [`DnsCatalog`] snapshot.
    #[inline]
    pub fn swap_catalog(&self, next: Arc<DnsCatalog>) {
        self.catalog.swap(next);
    }

    /// Returns a reference to the live [`ServerStats`] counters.
    #[inline]
    #[must_use]
    pub fn stats(&self) -> &ServerStats {
        &self.stats
    }

    /// Returns total currently retained packet/scratch buffer capacity in bytes
    /// across all active server pools (UDP slab, UDP forwarder slot pool +
    /// workers, and TCP workers).
    #[inline]
    #[must_use]
    pub fn retained_pool_bytes(&self) -> usize {
        let pool_bytes = self
            .runtime
            .fwd_pool
            .as_ref()
            .map_or(0, |p| p.buffer_bytes());
        self.retained_pool_bytes.load(Ordering::Relaxed) + pool_bytes
    }

    /// Signals shutdown, wakes blocked sockets, and joins all worker threads.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            if let Some(pool) = &self.runtime.fwd_pool {
                pool.close();
            }
            if let Some(wake) = &self.runtime.fwd_wake {
                wake.wake();
            }
            if let Some(q) = &self.runtime.tcp_queue {
                q.close();
            }
            wake_udp_socket(self.udp_addr);
            if let Some(tcp) = self.tcp_addr {
                wake_tcp_listener(tcp);
            }
        }
        if let Some(handle) = self.runtime.udp_thread.take() {
            drop(handle.join());
        }
        if let Some(handle) = self.runtime.tcp_accept_thread.take() {
            drop(handle.join());
        }
        if let Some(handle) = self.runtime.fwd_thread.take() {
            drop(handle.join());
        }
        for handle in self.runtime.tcp_workers.drain(..) {
            drop(handle.join());
        }
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

struct WorkerCtx {
    catalog: CatalogHandle,
    stats: Arc<ServerStats>,
    retained_pool_bytes: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    upstreams: Vec<SocketAddr>,
    upstream_timeout: Duration,
    edns_cap: u16,
    no_upstream_rcode: Rcode,
    upstream_cache: UpstreamCache,
}

/// Leak-proof RAII tracker synchronizing a worker's live retained heap buffer
/// capacity with [`WorkerCtx::retained_pool_bytes`].
struct PoolBytesGuard<'a> {
    counter: &'a AtomicUsize,
    tracked: usize,
}

impl<'a> PoolBytesGuard<'a> {
    fn new(counter: &'a AtomicUsize, initial: usize) -> Self {
        if initial > 0 {
            counter.fetch_add(initial, Ordering::Relaxed);
        }
        Self {
            counter,
            tracked: initial,
        }
    }

    #[inline]
    fn update(&mut self, current: usize) {
        if current > self.tracked {
            self.counter
                .fetch_add(current - self.tracked, Ordering::Relaxed);
        } else if current < self.tracked {
            self.counter
                .fetch_sub(self.tracked - current, Ordering::Relaxed);
        }
        self.tracked = current;
    }
}

impl Drop for PoolBytesGuard<'_> {
    fn drop(&mut self) {
        if self.tracked > 0 {
            self.counter.fetch_sub(self.tracked, Ordering::Relaxed);
        }
    }
}

// ============================================================================
// Bounded Condvar FIFO Queue (shared by UDP forwarder pool & TCP worker pool)
// ============================================================================

struct QueueState<T> {
    items: VecDeque<T>,
    closed: bool,
}

struct BoundedQueue<T> {
    cap: usize,
    state: Mutex<QueueState<T>>,
    ready: Condvar,
}

impl<T> BoundedQueue<T> {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            state: Mutex::new(QueueState {
                items: VecDeque::with_capacity(cap),
                closed: false,
            }),
            ready: Condvar::new(),
        }
    }

    fn try_push(&self, item: T) -> Result<(), T> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed || guard.items.len() >= self.cap {
            return Err(item);
        }
        guard.items.push_back(item);
        drop(guard);
        self.ready.notify_one();
        Ok(())
    }

    fn pop(&self) -> Option<T> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if guard.closed {
                return None;
            }
            if let Some(item) = guard.items.pop_front() {
                return Some(item);
            }
            guard = self
                .ready
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn close(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closed = true;
        guard.items.clear();
        drop(guard);
        self.ready.notify_all();
    }
}

// ============================================================================
// Pre-Allocated Zero-Alloc UDP Forward Slot Pool (32 × 1,232 B = 39,424 B)
// ============================================================================

struct UdpForwardSlot {
    peer: SocketAddr,
    len: u16,
    chase_cname: u8,
    buf: Box<[u8]>,
}

struct ForwardPoolState {
    free: VecDeque<UdpForwardSlot>,
    ready: VecDeque<UdpForwardSlot>,
    closed: bool,
}

/// Pre-allocated fixed-size packet slot pool (`slot_count × 1,232 B`) for
/// zero-allocation steady-state UDP upstream offloading.
///
/// Allocated once at startup: the authoritative UDP worker pops a free slot,
/// copies the query bytes into its pre-allocated `[u8; 1232]` buffer, and
/// enqueues it with **0 heap allocations**. When saturated (no free slots),
/// [`Self::enqueue_or_servfail`] returns an immediate `SERVFAIL` response into
/// the caller's TX buffer with **0 heap allocations**. Workers lease slots via
/// [`UdpForwardLease`], whose `Drop` implementation always returns the slot to
/// the free list even on error, abort, or shutdown.
pub struct UdpForwardPool {
    slot_count: usize,
    state: Mutex<ForwardPoolState>,
    ready_cv: Condvar,
}

const _: () = assert!(core::mem::size_of::<UdpForwardPool>() <= 192);

/// RAII lease on a pre-allocated slot from [`UdpForwardPool`].
///
/// Automatically returns the slot buffer to the pool's free list on drop so
/// slots can never leak on upstream errors, shutdown aborts, or unwinds.
pub struct UdpForwardLease<'a> {
    pool: &'a UdpForwardPool,
    slot: Option<UdpForwardSlot>,
}

const _: () = assert!(core::mem::size_of::<UdpForwardLease<'static>>() <= 72);

impl UdpForwardLease<'_> {
    /// Returns the downstream client's UDP socket address.
    #[inline]
    #[must_use]
    pub fn peer(&self) -> SocketAddr {
        self.slot.as_ref().map_or_else(
            || SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            |s| s.peer,
        )
    }

    /// Borrows the exact forwarded query packet bytes.
    #[inline]
    #[must_use]
    pub fn query(&self) -> &[u8] {
        let Some(slot) = self.slot.as_ref() else {
            return &[];
        };
        slot.buf.get(..usize::from(slot.len)).unwrap_or(&[])
    }

    /// Returns `true` when this slot is an out-of-zone `ExternalName` CNAME chase.
    #[inline]
    #[must_use]
    pub fn is_cname_chase(&self) -> bool {
        self.slot.as_ref().is_some_and(|s| s.chase_cname != 0)
    }
}

impl Drop for UdpForwardLease<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            self.pool.release_slot(slot);
        }
    }
}

impl UdpForwardPool {
    /// Pre-allocates `slot_count` fixed `1,232 B` packet slots on the heap once.
    #[must_use]
    pub fn new(slot_count: usize) -> Self {
        let mut free = VecDeque::with_capacity(slot_count);
        let placeholder_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        // PERF-ALLOW(hot-loop-alloc): one-time startup pre-allocation of fixed UDP forward pool slots
        for _ in 0..slot_count {
            free.push_back(UdpForwardSlot {
                peer: placeholder_peer,
                len: 0,
                chase_cname: 0,
                buf: vec![0u8; MAX_EDNS_UDP_PAYLOAD].into_boxed_slice(),
            });
        }
        Self {
            slot_count,
            state: Mutex::new(ForwardPoolState {
                free,
                ready: VecDeque::with_capacity(slot_count),
                closed: false,
            }),
            ready_cv: Condvar::new(),
        }
    }

    /// Returns the fixed number of pre-allocated packet slots in this pool.
    #[inline]
    #[must_use]
    pub const fn slot_count(&self) -> usize {
        self.slot_count
    }

    /// Returns total heap packet-buffer bytes owned by this pool
    /// (`slot_count × MAX_EDNS_UDP_PAYLOAD`).
    #[inline]
    #[must_use]
    pub const fn buffer_bytes(&self) -> usize {
        self.slot_count * MAX_EDNS_UDP_PAYLOAD
    }

    /// Copies `query` into a pre-allocated free slot and enqueues it for the
    /// forwarder workers with **zero heap allocations**.
    ///
    /// Returns `false` (without allocating) if the pool is closed, saturated,
    /// or `query.len() > MAX_EDNS_UDP_PAYLOAD`.
    pub fn try_enqueue(&self, peer: SocketAddr, query: &[u8]) -> bool {
        self.try_enqueue_flagged(peer, query, 0)
    }

    fn try_enqueue_cname_chase(&self, peer: SocketAddr, query: &[u8]) -> bool {
        self.try_enqueue_flagged(peer, query, 1)
    }

    fn try_enqueue_flagged(&self, peer: SocketAddr, query: &[u8], chase_cname: u8) -> bool {
        let Ok(len_u16) = u16::try_from(query.len()) else {
            return false;
        };
        if query.len() > MAX_EDNS_UDP_PAYLOAD {
            return false;
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed {
            return false;
        }
        let Some(mut slot) = guard.free.pop_front() else {
            return false;
        };
        let Some(dst) = slot.buf.get_mut(..query.len()) else {
            guard.free.push_back(slot);
            return false;
        };
        dst.copy_from_slice(query);
        slot.peer = peer;
        slot.len = len_u16;
        slot.chase_cname = chase_cname;
        guard.ready.push_back(slot);
        drop(guard);
        self.ready_cv.notify_one();
        true
    }

    /// Enqueues `query` into a pre-allocated slot (returning `None` when
    /// handed off asynchronously) or immediately encodes a `SERVFAIL` fallback
    /// response into `tx_out` on saturation with **zero heap allocations**.
    pub fn enqueue_or_servfail(
        &self,
        peer: Option<SocketAddr>,
        query: &[u8],
        edns_cap: u16,
        tx_out: &mut [u8],
        stats: &ServerStats,
    ) -> Option<usize> {
        if let Some(peer_addr) = peer {
            if self.try_enqueue(peer_addr, query) {
                return None;
            }
        }
        stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        build_fallback_rcode(
            query,
            Transport::Udp,
            edns_cap,
            true,
            Rcode::SERVFAIL,
            tx_out,
            stats,
        )
    }

    /// Blocks until a queued slot is ready or the pool is closed, returning an
    /// RAII [`UdpForwardLease`] that returns the slot on drop.
    pub fn pop(&self) -> Option<UdpForwardLease<'_>> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if guard.closed {
                return None;
            }
            if let Some(slot) = guard.ready.pop_front() {
                return Some(UdpForwardLease {
                    pool: self,
                    slot: Some(slot),
                });
            }
            guard = self
                .ready_cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Non-blocking pop for tests and polling callers; returns `None` if no
    /// slot is queued or the pool is closed.
    #[must_use]
    pub fn try_pop(&self) -> Option<UdpForwardLease<'_>> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed {
            return None;
        }
        guard.ready.pop_front().map(|slot| UdpForwardLease {
            pool: self,
            slot: Some(slot),
        })
    }

    /// Marks the pool closed, drops queued packets, and wakes all workers.
    pub fn close(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closed = true;
        guard.ready.clear();
        guard.free.clear();
        drop(guard);
        self.ready_cv.notify_all();
    }

    fn release_slot(&self, mut slot: UdpForwardSlot) {
        slot.len = 0;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.closed {
            guard.free.push_back(slot);
        }
    }
}

// ============================================================================
// OS CSPRNG TXID Generator (RFC 5452 §9.2) & Upstream Forwarder (UDP + TCP)
// ============================================================================

type EntropyFillFn = fn(&mut [u8]) -> io::Result<()>;

fn fill_os_entropy(dst: &mut [u8]) -> io::Result<()> {
    if fill_os_random(dst) {
        return Ok(());
    }
    File::open("/dev/urandom")?.read_exact(dst)
}

/// Zero-allocation buffered OS CSPRNG TXID generator (`getrandom(2)` on Linux,
/// `/dev/urandom` fallback) refilling 64 bytes (32 TXIDs) at a time.
///
/// Never falls back to a non-cryptographic PRNG: if both `getrandom(2)` and
/// `/dev/urandom` fail, refill propagates `Err` so upstream forwarding fails
/// closed and returns `SERVFAIL` (RFC 5452 §9.2).
struct TxidRng {
    buf: [u8; 64],
    pos: usize,
    fill_fn: EntropyFillFn,
}

impl TxidRng {
    const fn new() -> Self {
        Self::with_filler(fill_os_entropy)
    }

    const fn with_filler(fill_fn: EntropyFillFn) -> Self {
        Self {
            buf: [0u8; 64],
            pos: 64,
            fill_fn,
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        (self.fill_fn)(&mut self.buf)?;
        self.pos = 0;
        Ok(())
    }

    fn next_u16(&mut self) -> io::Result<u16> {
        if self.pos + 2 > self.buf.len() {
            self.refill()?;
        }
        let Some([b0, b1]) = self.buf.get(self.pos..self.pos + 2) else {
            return Err(io::Error::other("txid rng buffer exhausted"));
        };
        self.pos += 2;
        Ok(u16::from_le_bytes([*b0, *b1]))
    }

    fn next_txid(&mut self, avoid: u16) -> io::Result<u16> {
        for _ in 0..4 {
            let val = self.next_u16()?;
            if val != avoid {
                return Ok(val);
            }
        }
        self.next_u16()
    }
}

enum ForwardOutcome {
    Reply(usize),
    Failed,
    Aborted,
}

struct UpstreamForwarder {
    tx_scratch: ScratchBuf,
    rx_scratch: ScratchBuf,
    rng: TxidRng,
}

impl UpstreamForwarder {
    const fn new_tcp() -> Self {
        Self {
            tx_scratch: ScratchBuf::new(),
            rx_scratch: ScratchBuf::new(),
            rng: TxidRng::new(),
        }
    }

    #[inline]
    fn retained_bytes(&self) -> usize {
        self.tx_scratch.capacity() + self.rx_scratch.capacity()
    }

    #[inline]
    fn reset_capped(&mut self, max_retained: usize) {
        self.tx_scratch.reset_capped(max_retained);
        self.rx_scratch.reset_capped(max_retained);
    }

    fn forward_tcp(
        &mut self,
        query: &[u8],
        ctx: &WorkerCtx,
        out_buf: &mut ScratchBuf,
    ) -> ForwardOutcome {
        let ParseOutcome::Query(parsed_q) = parse_query(query) else {
            return ForwardOutcome::Failed;
        };

        self.tx_scratch.resize_zeroed(query.len());
        self.tx_scratch.as_mut_slice().copy_from_slice(query);

        for &upstream in &ctx.upstreams {
            if ctx.shutdown.load(Ordering::Acquire) {
                return ForwardOutcome::Aborted;
            }
            let Ok(remapped_id) = self.rng.next_txid(parsed_q.header.id) else {
                return ForwardOutcome::Failed;
            };
            let deadline = Instant::now() + ctx.upstream_timeout;
            let Ok(mut stream) =
                connect_tcp_cancellable(upstream, deadline, &ctx.shutdown, SHUTDOWN_POLL_SLICE)
            else {
                if ctx.shutdown.load(Ordering::Acquire) {
                    return ForwardOutcome::Aborted;
                }
                continue;
            };
            if ctx.shutdown.load(Ordering::Acquire) {
                return ForwardOutcome::Aborted;
            }
            drop(stream.set_nodelay(true));

            write_u16_be(self.tx_scratch.as_mut_slice(), 0, remapped_id);

            if !write_framed_deadline(
                &mut stream,
                self.tx_scratch.as_slice(),
                deadline,
                &ctx.shutdown,
            ) {
                if ctx.shutdown.load(Ordering::Acquire) {
                    return ForwardOutcome::Aborted;
                }
                continue;
            }

            let mut resp_len_hdr = [0u8; 2];
            if !read_exact_deadline(&mut stream, &mut resp_len_hdr, deadline, &ctx.shutdown) {
                if ctx.shutdown.load(Ordering::Acquire) {
                    return ForwardOutcome::Aborted;
                }
                continue;
            }
            let resp_len = usize::from(u16::from_be_bytes(resp_len_hdr));
            if !(DNS_HEADER_LEN..=MAX_TCP_MESSAGE_LEN).contains(&resp_len) {
                continue;
            }
            out_buf.resize_zeroed(resp_len);
            let resp_dst = out_buf.as_mut_slice();
            if !read_exact_deadline(&mut stream, resp_dst, deadline, &ctx.shutdown) {
                if ctx.shutdown.load(Ordering::Acquire) {
                    return ForwardOutcome::Aborted;
                }
                continue;
            }
            if validate_upstream_reply(resp_dst, remapped_id, &parsed_q).is_none() {
                continue;
            }
            write_u16_be(resp_dst, 0, parsed_q.header.id);
            return ForwardOutcome::Reply(resp_len);
        }
        ForwardOutcome::Failed
    }
}

/// Maximum queued queries admitted per mux loop iteration before servicing
/// ready responses and deadlines (prevents admission starvation under floods).
const UDP_MUX_MAX_ADMIT_PER_TICK: usize = 32;

/// Maximum datagrams drained from a single ready upstream socket per poll tick
/// (prevents one noisy socket from monopolizing the mux thread).
const UDP_MUX_MAX_RECV_PER_SLOT: usize = 16;

/// Saved original query + catalog CNAME-chain reply for an in-flight out-of-zone
/// `ExternalName` chase.
struct CnameChaseCtx {
    orig_parsed: ParsedQuery,
    cname_resp: Box<[u8]>,
}

/// One active non-blocking upstream UDP query tracked by [`UdpMuxForwarder`].
struct InflightUdpQuery {
    sock: UdpSocket,
    client_peer: SocketAddr,
    upstream: SocketAddr,
    parsed_q: ParsedQuery,
    raw_query: Box<[u8]>,
    deadline: Instant,
    effective_budget: u16,
    remapped_id: u16,
    upstream_idx: usize,
    cacheable: u8,
    cname_chase: Option<Box<CnameChaseCtx>>,
}

/// Single-threaded non-blocking `poll(2)` multiplexed upstream UDP forwarder
/// supporting up to [`UDP_FORWARD_MAX_INFLIGHT`] (256) simultaneous external
/// queries with per-query ephemeral UDP sockets and CSPRNG TXIDs (RFC 5452).
struct UdpMuxForwarder {
    inflight: Vec<InflightUdpQuery>,
    poll_set: PollSet,
    tx_scratch: ScratchBuf,
    rx_scratch: ScratchBuf,
    reply_buf: Box<[u8]>,
    rng: TxidRng,
}

impl UdpMuxForwarder {
    fn new() -> Self {
        Self::with_rng(TxidRng::new())
    }

    fn with_rng(rng: TxidRng) -> Self {
        Self {
            inflight: Vec::with_capacity(16),
            poll_set: PollSet::with_capacity(17),
            tx_scratch: ScratchBuf::with_capacity(1280),
            rx_scratch: ScratchBuf::with_capacity(UPSTREAM_UDP_RX_BUF_LEN),
            reply_buf: vec![0u8; MAX_EDNS_UDP_PAYLOAD].into_boxed_slice(),
            rng,
        }
    }

    #[inline]
    fn retained_bytes(&self) -> usize {
        let inflight_queries: usize = self.inflight.iter().map(|q| q.raw_query.len()).sum();
        let inflight_vec = self
            .inflight
            .capacity()
            .saturating_mul(core::mem::size_of::<InflightUdpQuery>());
        self.reply_buf.len()
            + self.tx_scratch.capacity()
            + self.rx_scratch.capacity()
            + self.poll_set.retained_bytes()
            + inflight_vec
            + inflight_queries
    }

    #[inline]
    fn shrink_if_idle(&mut self) {
        if self.inflight.is_empty() {
            if self.inflight.capacity() > 32 {
                self.inflight.shrink_to(16);
            }
            self.poll_set.shrink_if_idle();
        }
    }

    /// Starts sending `query` to the first reachable upstream starting at
    /// `start_idx`, returning `Some(InflightUdpQuery)` on success or `None` if
    /// CSPRNG/parse/all upstreams failed.
    fn dispatch_upstream(
        &mut self,
        query: &[u8],
        parsed_q: &ParsedQuery,
        effective_budget: u16,
        start_idx: usize,
        ctx: &WorkerCtx,
    ) -> Option<(UdpSocket, SocketAddr, u16, usize, Instant)> {
        self.tx_scratch.resize_zeroed(query.len());
        self.tx_scratch.as_mut_slice().copy_from_slice(query);
        if parsed_q.has_edns() {
            clamp_query_edns_udp_size(self.tx_scratch.as_mut_slice(), effective_budget);
        }

        let upstreams_tail = ctx.upstreams.get(start_idx..)?;
        for (rel_idx, &upstream) in upstreams_tail.iter().enumerate() {
            if ctx.shutdown.load(Ordering::Acquire) {
                return None;
            }
            let Ok(remapped_id) = self.rng.next_txid(parsed_q.header.id) else {
                return None;
            };
            write_u16_be(self.tx_scratch.as_mut_slice(), 0, remapped_id);

            // RFC 5452 §9.2: bind a fresh ephemeral non-blocking UDP socket per
            // forwarded query so the kernel randomizes source ports per query.
            let bind_addr = match upstream.ip() {
                IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let Ok(sock) = UdpSocket::bind(bind_addr) else {
                continue;
            };
            if sock.set_nonblocking(true).is_err() {
                continue;
            }
            if sock.send_to(self.tx_scratch.as_slice(), upstream).is_err() {
                continue;
            }
            let deadline = Instant::now() + ctx.upstream_timeout;
            return Some((sock, upstream, remapped_id, start_idx + rel_idx, deadline));
        }
        None
    }

    /// Admits one queued UDP query into the multiplexed in-flight table (or
    /// answers directly from the cache / emits immediate `SERVFAIL` on saturation
    /// or dispatch failure).
    #[allow(clippy::too_many_lines)]
    fn admit_query(
        &mut self,
        reply_socket: &UdpSocket,
        client_peer: SocketAddr,
        query: &[u8],
        is_cname_chase: bool,
        ctx: &WorkerCtx,
    ) -> bool {
        let mut chase_query_buf = [0u8; MAX_EDNS_UDP_PAYLOAD];
        let mut cname_chase: Option<Box<CnameChaseCtx>> = None;
        let effective_query: &[u8] = if is_cname_chase {
            let ParseOutcome::Query(orig_parsed) = parse_query(query) else {
                return false;
            };
            let catalog = ctx.catalog.load();
            let mut cname_buf = [0u8; MAX_EDNS_UDP_PAYLOAD];
            let outcome =
                catalog.resolve_packet(query, Transport::Udp, ctx.edns_cap, true, &mut cname_buf);
            drop(catalog);
            let ResolveOutcome::Responded { len, .. } = outcome else {
                return false;
            };
            let Some(cname_slice) = cname_buf.get(..len) else {
                return false;
            };
            let Some(target) = extract_terminal_cname_target(cname_slice) else {
                crate::mmsg::send_udp_nonblocking(reply_socket, cname_slice, client_peer);
                return false;
            };
            let edns = orig_parsed.has_edns().then_some(ctx.edns_cap);
            let Ok(chase_len) = encode_query(
                orig_parsed.header.id,
                &target,
                orig_parsed.qtype,
                orig_parsed.qclass,
                edns,
                &mut chase_query_buf,
            ) else {
                crate::mmsg::send_udp_nonblocking(reply_socket, cname_slice, client_peer);
                return false;
            };
            let Some(chase_slice) = chase_query_buf.get(..chase_len) else {
                crate::mmsg::send_udp_nonblocking(reply_socket, cname_slice, client_peer);
                return false;
            };
            cname_chase = Some(Box::new(CnameChaseCtx {
                orig_parsed,
                cname_resp: Box::from(cname_slice),
            }));
            chase_slice
        } else {
            query
        };

        let ParseOutcome::Query(parsed_q) = parse_query(effective_query) else {
            ctx.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            self.send_servfail(reply_socket, client_peer, query, ctx);
            return false;
        };

        let downstream_budget = if parsed_q.has_edns() {
            parsed_q.edns.effective_udp_payload(ctx.edns_cap)
        } else {
            MAX_UDP_PAYLOAD_LEGACY
        };
        let effective_budget = downstream_budget.min(self.reply_buf.len());
        let budget_u16 = u16::try_from(effective_budget).unwrap_or(MAX_UDP_PAYLOAD_LEGACY_U16);

        // Coalesce duplicate burst misses if an earlier in-flight query populated the cache.
        if ctx.upstream_cache.is_enabled() {
            if let Some(chase) = cname_chase.as_deref() {
                let mut cached_upstream = [0u8; MAX_EDNS_UDP_PAYLOAD];
                if let Some(hit) = ctx.upstream_cache.lookup(
                    effective_query,
                    &parsed_q,
                    effective_budget,
                    &mut cached_upstream,
                    Instant::now(),
                ) {
                    ctx.stats
                        .upstream_cache_hits
                        .fetch_add(1, Ordering::Relaxed);
                    let stitched = cached_upstream.get(..hit.len).and_then(|up| {
                        stitch_cname_and_upstream(
                            &chase.orig_parsed,
                            &chase.cname_resp,
                            up,
                            Transport::Udp,
                            ctx.edns_cap,
                            &mut self.reply_buf,
                        )
                    });
                    if let Some((out_len, rcode, truncated)) = stitched {
                        if truncated {
                            ctx.stats.truncated.fetch_add(1, Ordering::Relaxed);
                        }
                        ctx.stats.record_outcome(rcode, 0);
                        if let Some(payload) = self.reply_buf.get(..out_len) {
                            crate::mmsg::send_udp_nonblocking(reply_socket, payload, client_peer);
                        }
                    } else {
                        ctx.stats.record_outcome(Rcode::NOERROR, 0);
                        crate::mmsg::send_udp_nonblocking(
                            reply_socket,
                            &chase.cname_resp,
                            client_peer,
                        );
                    }
                    return true;
                }
            } else if let Some(hit) = ctx.upstream_cache.lookup(
                effective_query,
                &parsed_q,
                effective_budget,
                &mut self.reply_buf,
                Instant::now(),
            ) {
                ctx.stats
                    .upstream_cache_hits
                    .fetch_add(1, Ordering::Relaxed);
                ctx.stats.record_outcome(hit.rcode, hit.outcome_flags);
                if let Some(payload) = self.reply_buf.get(..hit.len) {
                    crate::mmsg::send_udp_nonblocking(reply_socket, payload, client_peer);
                }
                return true;
            }
        }

        if self.inflight.len() >= UDP_FORWARD_MAX_INFLIGHT {
            ctx.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            if let Some(chase) = cname_chase {
                crate::mmsg::send_udp_nonblocking(reply_socket, &chase.cname_resp, client_peer);
            } else {
                self.send_servfail(reply_socket, client_peer, query, ctx);
            }
            return false;
        }

        ctx.stats.upstream_forwarded.fetch_add(1, Ordering::Relaxed);

        let Some((sock, upstream, remapped_id, used_idx, deadline)) =
            self.dispatch_upstream(effective_query, &parsed_q, budget_u16, 0, ctx)
        else {
            if !ctx.shutdown.load(Ordering::Acquire) {
                ctx.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                if let Some(chase) = cname_chase {
                    crate::mmsg::send_udp_nonblocking(reply_socket, &chase.cname_resp, client_peer);
                } else {
                    self.send_servfail(reply_socket, client_peer, query, ctx);
                }
            }
            return false;
        };

        let cacheable = u8::from(
            ctx.upstream_cache.is_enabled() && query_is_cacheable(effective_query, &parsed_q),
        );
        self.inflight.push(InflightUdpQuery {
            sock,
            client_peer,
            upstream,
            parsed_q,
            raw_query: Box::from(effective_query),
            deadline,
            effective_budget: budget_u16,
            remapped_id,
            upstream_idx: used_idx,
            cacheable,
            cname_chase,
        });
        true
    }

    fn send_servfail(
        &mut self,
        reply_socket: &UdpSocket,
        client_peer: SocketAddr,
        query: &[u8],
        ctx: &WorkerCtx,
    ) {
        if let Some(len) = build_fallback_rcode(
            query,
            Transport::Udp,
            ctx.edns_cap,
            true,
            Rcode::SERVFAIL,
            &mut self.reply_buf,
            &ctx.stats,
        ) {
            if let Some(payload) = self.reply_buf.get(..len) {
                crate::mmsg::send_udp_nonblocking(reply_socket, payload, client_peer);
            }
        }
    }

    /// Retries slot `idx` on the next configured upstream, or emits `SERVFAIL`
    /// and removes the slot if all upstreams are exhausted.
    fn fail_or_advance_slot(&mut self, idx: usize, reply_socket: &UdpSocket, ctx: &WorkerCtx) {
        let Some(slot) = self.inflight.get(idx) else {
            return;
        };
        let next_idx = slot.upstream_idx.saturating_add(1);
        if next_idx < ctx.upstreams.len() {
            let parsed_q = slot.parsed_q;
            let budget_u16 = slot.effective_budget;
            let raw_copy = slot.raw_query.clone();
            if let Some((sock, upstream, remapped_id, used_idx, deadline)) =
                self.dispatch_upstream(&raw_copy, &parsed_q, budget_u16, next_idx, ctx)
            {
                if let Some(mut_slot) = self.inflight.get_mut(idx) {
                    mut_slot.sock = sock;
                    mut_slot.upstream = upstream;
                    mut_slot.remapped_id = remapped_id;
                    mut_slot.upstream_idx = used_idx;
                    mut_slot.deadline = deadline;
                    return;
                }
            }
        }

        let removed = self.inflight.swap_remove(idx);
        if !ctx.shutdown.load(Ordering::Acquire) {
            ctx.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            if let Some(chase) = removed.cname_chase {
                crate::mmsg::send_udp_nonblocking(
                    reply_socket,
                    &chase.cname_resp,
                    removed.client_peer,
                );
            } else {
                self.send_servfail(reply_socket, removed.client_peer, &removed.raw_query, ctx);
            }
        }
    }

    /// Expires any in-flight queries whose deadline has elapsed at `now`.
    fn expire_deadlines(&mut self, now: Instant, reply_socket: &UdpSocket, ctx: &WorkerCtx) {
        let mut idx = self.inflight.len();
        while idx > 0 {
            idx -= 1;
            let expired = self.inflight.get(idx).is_some_and(|s| now >= s.deadline);
            if expired {
                self.fail_or_advance_slot(idx, reply_socket, ctx);
            }
        }
    }

    /// Drains up to [`UDP_MUX_MAX_RECV_PER_SLOT`] readable datagrams on
    /// in-flight slot `idx`, returning `true` if deferred work remains on the
    /// socket so the caller polls with zero timeout.
    #[allow(clippy::too_many_lines)]
    fn handle_ready_slot(&mut self, idx: usize, reply_socket: &UdpSocket, ctx: &WorkerCtx) -> bool {
        enum SlotAction {
            Continue {
                budget_hit: bool,
            },
            Done,
            Completed {
                reply_len: usize,
                cache_insert: bool,
            },
            FailAdvance,
        }

        self.rx_scratch.resize_zeroed(UPSTREAM_UDP_RX_BUF_LEN);
        let action = {
            let Self {
                inflight,
                rx_scratch,
                reply_buf,
                ..
            } = self;
            let mut processed = 0usize;
            loop {
                if ctx.shutdown.load(Ordering::Acquire) {
                    break SlotAction::Done;
                }
                if processed >= UDP_MUX_MAX_RECV_PER_SLOT {
                    break SlotAction::Continue { budget_hit: true };
                }
                let Some(slot) = inflight.get(idx) else {
                    break SlotAction::Done;
                };
                if Instant::now() >= slot.deadline {
                    break SlotAction::FailAdvance;
                }
                processed += 1;
                match slot.sock.recv_from(rx_scratch.as_mut_slice()) {
                    Ok((n, peer)) => {
                        if peer != slot.upstream {
                            continue;
                        }
                        let Some(reply) = rx_scratch.as_slice().get(..n) else {
                            continue;
                        };
                        let Some(resp_hdr) =
                            validate_upstream_reply(reply, slot.remapped_id, &slot.parsed_q)
                        else {
                            continue;
                        };

                        let effective_budget =
                            usize::from(slot.effective_budget).min(reply_buf.len());
                        if let Some(chase) = slot.cname_chase.as_deref() {
                            if let Some((out_len, rcode, truncated)) = stitch_cname_and_upstream(
                                &chase.orig_parsed,
                                &chase.cname_resp,
                                reply,
                                Transport::Udp,
                                ctx.edns_cap,
                                reply_buf,
                            ) {
                                if truncated || resp_hdr.tc() {
                                    ctx.stats.truncated.fetch_add(1, Ordering::Relaxed);
                                }
                                ctx.stats.record_outcome(rcode, 0);
                                if let Some(payload) = reply_buf.get(..out_len) {
                                    crate::mmsg::send_udp_nonblocking(
                                        reply_socket,
                                        payload,
                                        slot.client_peer,
                                    );
                                }
                                break SlotAction::Completed {
                                    reply_len: n,
                                    cache_insert: slot.cacheable != 0 && !resp_hdr.tc(),
                                };
                            }
                            ctx.stats.record_outcome(Rcode::NOERROR, 0);
                            crate::mmsg::send_udp_nonblocking(
                                reply_socket,
                                &chase.cname_resp,
                                slot.client_peer,
                            );
                            break SlotAction::Completed {
                                reply_len: 0,
                                cache_insert: false,
                            };
                        }
                        if n <= effective_budget {
                            if let Some(dst) = reply_buf.get_mut(..n) {
                                dst.copy_from_slice(reply);
                                write_u16_be(dst, 0, slot.parsed_q.header.id);
                                if resp_hdr.tc() {
                                    ctx.stats.truncated.fetch_add(1, Ordering::Relaxed);
                                }
                                crate::mmsg::send_udp_nonblocking(
                                    reply_socket,
                                    dst,
                                    slot.client_peer,
                                );
                                break SlotAction::Completed {
                                    reply_len: n,
                                    cache_insert: slot.cacheable != 0 && !resp_hdr.tc(),
                                };
                            }
                            break SlotAction::Completed {
                                reply_len: 0,
                                cache_insert: false,
                            };
                        }

                        // Upstream answer exceeded downstream UDP budget: emit well-formed TC=1.
                        if let Some(mut rb) = ResponseBuilder::new(
                            reply_buf,
                            &slot.parsed_q,
                            Transport::Udp,
                            ctx.edns_cap,
                            false,
                            true,
                        ) {
                            rb.set_rcode(resp_hdr.rcode_low4());
                            rb.set_truncated();
                            let len = rb.finish();
                            ctx.stats.truncated.fetch_add(1, Ordering::Relaxed);
                            if let Some(payload) = reply_buf.get(..len) {
                                crate::mmsg::send_udp_nonblocking(
                                    reply_socket,
                                    payload,
                                    slot.client_peer,
                                );
                            }
                        }
                        break SlotAction::Completed {
                            reply_len: 0,
                            cache_insert: false,
                        };
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        break SlotAction::Continue { budget_hit: false };
                    }
                    Err(_) => break SlotAction::FailAdvance,
                }
            }
        };

        match action {
            SlotAction::Continue { budget_hit } => budget_hit,
            SlotAction::Done => false,
            SlotAction::Completed {
                reply_len,
                cache_insert,
            } => {
                let removed = self.inflight.swap_remove(idx);
                if cache_insert {
                    let cache_src = if removed.cname_chase.is_some() {
                        self.rx_scratch.as_slice().get(..reply_len)
                    } else {
                        self.reply_buf.get(..reply_len)
                    };
                    if let Some(payload) = cache_src {
                        ctx.upstream_cache.insert(
                            &removed.raw_query,
                            &removed.parsed_q,
                            payload,
                            Instant::now(),
                        );
                    }
                }
                false
            }
            SlotAction::FailAdvance => {
                self.fail_or_advance_slot(idx, reply_socket, ctx);
                false
            }
        }
    }

    /// Computes the `poll(2)` timeout in milliseconds (`-1` when idle so the
    /// thread sleeps with zero CPU wakeups until `wake_pipe` fires).
    fn next_poll_timeout_ms(&self, now: Instant) -> i32 {
        let Some(earliest) = self.inflight.iter().map(|s| s.deadline).min() else {
            return -1;
        };
        let Some(remaining) = earliest.checked_duration_since(now) else {
            return 0;
        };
        if remaining.is_zero() {
            return 0;
        }
        let max_i32 = u128::try_from(i32::MAX).unwrap_or(2_147_483_647);
        i32::try_from(remaining.as_millis().max(1).min(max_i32)).unwrap_or(50)
    }
}

/// Validates an upstream DNS reply per RFC 5452 §§9.1–9.2:
/// `QR == 1`, matching remapped TXID, `QDCOUNT == 1`, and matching Question
/// (`QNAME` case-insensitively, `QTYPE`, `QCLASS`).
fn validate_upstream_reply(
    reply: &[u8],
    expected_txid: u16,
    expected_query: &ParsedQuery,
) -> Option<DnsHeader> {
    let hdr = DnsHeader::parse(reply)?;
    if !hdr.is_response() || hdr.id != expected_txid || hdr.qdcount != 1 {
        return None;
    }
    let (resp_qname, after_name) = WireName::decode_from_packet(reply, DNS_HEADER_LEN).ok()?;
    let qtype_raw = read_u16_be(reply, after_name)?;
    let qclass_raw = read_u16_be(reply, after_name + 2)?;
    if qtype_raw != expected_query.qtype.code() || qclass_raw != expected_query.qclass.code() {
        return None;
    }
    if !resp_qname.eq_wire_ignore_ascii_case(expected_query.qname.wire_bytes()) {
        return None;
    }
    Some(hdr)
}

// ============================================================================
// Authoritative UDP `recvmmsg`/`sendmmsg` Worker & Isolated Forwarder Workers
// ============================================================================

fn run_udp_worker(
    socket: &UdpSocket,
    ctx: &WorkerCtx,
    fwd_pool: Option<&UdpForwardPool>,
    fwd_wake: Option<&WakePipe>,
) {
    let mut slab = UdpBatchSlab::new();
    let _mem_guard = PoolBytesGuard::new(&ctx.retained_pool_bytes, slab.packet_slab_bytes());
    let mut cache = WorkerCatalogCache::new(&ctx.catalog);
    let recursion_available = !ctx.upstreams.is_empty();

    while !ctx.shutdown.load(Ordering::Acquire) {
        let received = match slab.recv_batch(socket) {
            Ok(0) => {
                // Idle poll timeout: refresh so an idle UDP worker never pins a
                // stale `Arc<DnsCatalog>` longer than one poll interval.
                cache.refresh(&ctx.catalog);
                continue;
            }
            Ok(n) => n,
            Err(_) => {
                if ctx.shutdown.load(Ordering::Acquire) {
                    break;
                }
                cache.refresh(&ctx.catalog);
                continue;
            }
        };

        if ctx.shutdown.load(Ordering::Acquire) {
            break;
        }

        ctx.stats.udp_batches.fetch_add(1, Ordering::Relaxed);
        let catalog = cache.current(&ctx.catalog);
        let mut tx_count: usize = 0;
        let mut enqueued_upstream = false;

        for rx_idx in 0..received {
            // Check Linux `MSG_TRUNC`: never parse a kernel-clipped datagram as a full query.
            if slab.rx_is_truncated(rx_idx) {
                let (rx, tx_buf) = slab.split_rx_tx_mut(rx_idx, tx_count);
                if let Some(hdr) = DnsHeader::parse(rx) {
                    if !hdr.is_response() {
                        ctx.stats.udp_queries.fetch_add(1, Ordering::Relaxed);
                        let len = encode_error_response(
                            hdr.id,
                            hdr.flags,
                            Rcode::FORMERR,
                            false,
                            ctx.edns_cap,
                            tx_buf,
                        );
                        if len > 0 {
                            ctx.stats.record_outcome(Rcode::FORMERR, 0);
                            slab.commit_tx(tx_count, rx_idx, len);
                            tx_count += 1;
                        }
                    }
                }
                continue;
            }

            // Skip internal 1-byte shutdown wake datagrams cleanly.
            let packet_len = slab.rx_packet(rx_idx).len();
            if packet_len < DNS_HEADER_LEN {
                continue;
            }
            ctx.stats.udp_queries.fetch_add(1, Ordering::Relaxed);

            let outcome = resolve_slab_slot(
                catalog,
                &mut slab,
                rx_idx,
                tx_count,
                ctx.edns_cap,
                recursion_available,
            );
            match outcome {
                ResolveOutcome::Responded { len, rcode, flags } => {
                    if recursion_available && (flags & OUTCOME_FLAG_CHASE_CNAME) != 0 {
                        if let Some(stitched_len) =
                            try_serve_cached_cname_udp(&mut slab, rx_idx, tx_count, len, ctx)
                        {
                            slab.commit_tx(tx_count, rx_idx, stitched_len);
                            tx_count += 1;
                            continue;
                        }
                        if try_enqueue_cname_chase_udp(&mut slab, rx_idx, fwd_pool) {
                            enqueued_upstream = true;
                            continue;
                        }
                    }
                    ctx.stats.record_outcome(rcode, flags);
                    slab.commit_tx(tx_count, rx_idx, len);
                    tx_count += 1;
                }
                ResolveOutcome::Upstream => {
                    if let Some(len) = try_serve_cached_udp(&mut slab, rx_idx, tx_count, ctx) {
                        slab.commit_tx(tx_count, rx_idx, len);
                        tx_count += 1;
                    } else if let Some(len) =
                        enqueue_or_fallback_upstream_udp(&mut slab, rx_idx, tx_count, ctx, fwd_pool)
                    {
                        slab.commit_tx(tx_count, rx_idx, len);
                        tx_count += 1;
                    } else {
                        enqueued_upstream = true;
                    }
                }
                ResolveOutcome::Drop => {}
            }
        }

        if enqueued_upstream {
            if let Some(wake) = fwd_wake {
                wake.wake();
            }
        }
        if tx_count > 0 {
            drop(slab.send_batch(socket, tx_count));
        }
        // Release any catalog superseded during batch processing immediately
        // before returning to block in `recv_batch`.
        cache.refresh(&ctx.catalog);
    }
}

fn try_serve_cached_udp(
    slab: &mut UdpBatchSlab,
    rx_idx: usize,
    tx_idx: usize,
    ctx: &WorkerCtx,
) -> Option<usize> {
    if ctx.upstreams.is_empty() || !ctx.upstream_cache.is_enabled() {
        return None;
    }
    let (rx, tx_buf) = slab.split_rx_tx_mut(rx_idx, tx_idx);
    let ParseOutcome::Query(parsed_q) = parse_query(rx) else {
        return None;
    };
    let budget = if parsed_q.has_edns() {
        parsed_q.edns.effective_udp_payload(ctx.edns_cap)
    } else {
        MAX_UDP_PAYLOAD_LEGACY
    };
    let hit = ctx
        .upstream_cache
        .lookup(rx, &parsed_q, budget, tx_buf, Instant::now())?;
    ctx.stats
        .upstream_cache_hits
        .fetch_add(1, Ordering::Relaxed);
    ctx.stats.record_outcome(hit.rcode, hit.outcome_flags);
    Some(hit.len)
}

fn resolve_slab_slot(
    catalog: &DnsCatalog,
    slab: &mut UdpBatchSlab,
    rx_idx: usize,
    tx_idx: usize,
    edns_cap: u16,
    recursion_available: bool,
) -> ResolveOutcome {
    let (rx, tx) = slab.split_rx_tx_mut(rx_idx, tx_idx);
    catalog.resolve_packet(rx, Transport::Udp, edns_cap, recursion_available, tx)
}

fn enqueue_or_fallback_upstream_udp(
    slab: &mut UdpBatchSlab,
    rx_idx: usize,
    tx_idx: usize,
    ctx: &WorkerCtx,
    fwd_pool: Option<&UdpForwardPool>,
) -> Option<usize> {
    let Some(pool) = fwd_pool else {
        let (rx, tx_buf) = slab.split_rx_tx_mut(rx_idx, tx_idx);
        return build_fallback_rcode(
            rx,
            Transport::Udp,
            ctx.edns_cap,
            false,
            ctx.no_upstream_rcode,
            tx_buf,
            &ctx.stats,
        );
    };

    let peer = slab.rx_peer_addr(rx_idx);
    let (rx, tx_buf) = slab.split_rx_tx_mut(rx_idx, tx_idx);
    pool.enqueue_or_servfail(peer, rx, ctx.edns_cap, tx_buf, &ctx.stats)
}

fn run_udp_forward_mux(
    reply_socket: &UdpSocket,
    pool: &UdpForwardPool,
    wake_pipe: &WakePipe,
    ctx: &WorkerCtx,
) {
    let mut mux = UdpMuxForwarder::new();
    let mut mem_guard = PoolBytesGuard::new(&ctx.retained_pool_bytes, mux.retained_bytes());

    let mut deferred_work = false;
    while !ctx.shutdown.load(Ordering::Acquire) {
        // 1. Admit a bounded batch of newly queued queries so sustained traffic
        //    cannot starve ready upstream responses or deadline expiration.
        let mut admitted = 0usize;
        let mut admit_budget_hit = false;
        while let Some(lease) = pool.try_pop() {
            if ctx.shutdown.load(Ordering::Acquire) {
                return;
            }
            mux.admit_query(
                reply_socket,
                lease.peer(),
                lease.query(),
                lease.is_cname_chase(),
                ctx,
            );
            admitted += 1;
            if admitted >= UDP_MUX_MAX_ADMIT_PER_TICK {
                admit_budget_hit = true;
                break;
            }
        }

        // 2. Expire any in-flight queries that have hit their per-upstream timeout.
        let now = Instant::now();
        mux.expire_deadlines(now, reply_socket, ctx);
        mux.shrink_if_idle();
        mem_guard.update(mux.retained_bytes());

        if ctx.shutdown.load(Ordering::Acquire) {
            break;
        }

        // 3. Register wake pipe + all active in-flight UDP sockets in `poll(2)`.
        mux.poll_set.clear();
        mux.poll_set.push_read(wake_pipe.read_raw_fd());
        for entry in &mux.inflight {
            mux.poll_set.push_read(entry.sock.as_raw_fd());
        }
        let timeout_ms = if admit_budget_hit || deferred_work {
            0
        } else {
            mux.next_poll_timeout_ms(Instant::now())
        };
        deferred_work = false;
        if mux.poll_set.poll(timeout_ms).is_err() {
            if ctx.shutdown.load(Ordering::Acquire) {
                break;
            }
            continue;
        }

        if ctx.shutdown.load(Ordering::Acquire) {
            break;
        }

        if mux.poll_set.is_readable(0) {
            wake_pipe.drain();
        }

        // 4. Process ready in-flight sockets in reverse order so `swap_remove(idx)`
        //    never invalidates indices `< idx` still pending inspection in `poll_set`.
        let mut idx = mux.inflight.len();
        while idx > 0 {
            idx -= 1;
            let poll_idx = idx + 1;
            if (mux.poll_set.is_readable(poll_idx) || mux.poll_set.has_error(poll_idx))
                && mux.handle_ready_slot(idx, reply_socket, ctx)
            {
                deferred_work = true;
            }
        }
        mux.shrink_if_idle();
        mem_guard.update(mux.retained_bytes());
    }
}

fn build_fallback_rcode(
    packet: &[u8],
    transport: Transport,
    edns_cap: u16,
    recursion_available: bool,
    rcode: Rcode,
    out: &mut [u8],
    stats: &ServerStats,
) -> Option<usize> {
    match parse_query(packet) {
        ParseOutcome::Query(q) | ParseOutcome::QueryError { query: q, .. } => {
            let mut rb =
                ResponseBuilder::new(out, &q, transport, edns_cap, false, recursion_available)?;
            rb.set_rcode(rcode);
            let len = rb.finish();
            stats.record_outcome(rcode, 0);
            Some(len)
        }
        ParseOutcome::ErrorResponse {
            id,
            flags,
            include_edns,
            ..
        } => {
            let len = encode_error_response(id, flags, rcode, include_edns != 0, edns_cap, out);
            (len > 0).then_some(len)
        }
        ParseOutcome::Drop => None,
    }
}

// ============================================================================
// Bounded-Concurrency TCP Accept & Pooled Connection Workers (RFC 1035 / 5625)
// ============================================================================

fn run_tcp_accept_worker(listener: &TcpListener, queue: &BoundedQueue<TcpStream>, ctx: &WorkerCtx) {
    for incoming in listener.incoming() {
        if ctx.shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok(stream) = incoming else {
            if ctx.shutdown.load(Ordering::Acquire) {
                break;
            }
            continue;
        };
        if ctx.shutdown.load(Ordering::Acquire) {
            break;
        }
        // Bounded concurrency cap: drop excess connections cleanly if saturated.
        drop(queue.try_push(stream));
    }
}

fn reset_tcp_worker_buffers(
    rx_buf: &mut ScratchBuf,
    tx_buf: &mut ScratchBuf,
    forwarder: &mut UpstreamForwarder,
    mem_guard: &mut PoolBytesGuard<'_>,
) {
    rx_buf.reset_capped(TCP_RETAIN_BYTES);
    tx_buf.reset_capped(TCP_RETAIN_BYTES);
    forwarder.reset_capped(TCP_RETAIN_BYTES);
    mem_guard.update(rx_buf.capacity() + tx_buf.capacity() + forwarder.retained_bytes());
}

fn run_tcp_pool_worker(queue: &BoundedQueue<TcpStream>, ctx: &WorkerCtx) {
    let mut forwarder = UpstreamForwarder::new_tcp();
    let mut rx_buf = ScratchBuf::with_capacity(2048);
    let mut tx_buf = ScratchBuf::with_capacity(TCP_RETAIN_BYTES);
    let mut mem_guard = PoolBytesGuard::new(
        &ctx.retained_pool_bytes,
        rx_buf.capacity() + tx_buf.capacity() + forwarder.retained_bytes(),
    );

    while let Some(mut stream) = queue.pop() {
        if ctx.shutdown.load(Ordering::Acquire) {
            break;
        }
        drop(stream.set_nodelay(true));
        serve_tcp_connection(
            &mut stream,
            ctx,
            &mut forwarder,
            &mut rx_buf,
            &mut tx_buf,
            &mut mem_guard,
        );
        reset_tcp_worker_buffers(&mut rx_buf, &mut tx_buf, &mut forwarder, &mut mem_guard);
    }
}

fn serve_tcp_connection(
    stream: &mut TcpStream,
    ctx: &WorkerCtx,
    forwarder: &mut UpstreamForwarder,
    rx_buf: &mut ScratchBuf,
    tx_buf: &mut ScratchBuf,
    mem_guard: &mut PoolBytesGuard<'_>,
) {
    let recursion_available = !ctx.upstreams.is_empty();
    let mut len_hdr = [0u8; 2];

    for _ in 0..MAX_TCP_QUERIES_PER_CONN {
        if ctx.shutdown.load(Ordering::Acquire) {
            return;
        }
        let frame_deadline = Instant::now() + ctx.upstream_timeout;
        if !read_exact_deadline(stream, &mut len_hdr, frame_deadline, &ctx.shutdown) {
            return;
        }
        let msg_len = usize::from(u16::from_be_bytes(len_hdr));
        if msg_len == 0 {
            return;
        }
        rx_buf.resize_zeroed(msg_len);
        if !read_exact_deadline(stream, rx_buf.as_mut_slice(), frame_deadline, &ctx.shutdown) {
            reset_tcp_worker_buffers(rx_buf, tx_buf, forwarder, mem_guard);
            return;
        }
        ctx.stats.tcp_queries.fetch_add(1, Ordering::Relaxed);

        // Load the live catalog per framed TCP request and drop the `Arc` right
        // after resolution so neither idle TCP pool workers nor idle persistent
        // connections pin stale `Arc<DnsCatalog>` snapshots across swaps.
        let catalog = ctx.catalog.load();

        // Start in the steady-state 4 KiB buffer (covers >99.9% of TCP DNS
        // replies with zero reallocation); only grow transiently to 65,535 B
        // when an authoritative reply truncates or an upstream frame is larger.
        tx_buf.resize_zeroed(TCP_RETAIN_BYTES);
        let initial_outcome = catalog.resolve_packet(
            rx_buf.as_slice(),
            Transport::Tcp,
            ctx.edns_cap,
            recursion_available,
            tx_buf.as_mut_slice(),
        );
        let outcome = match initial_outcome {
            ResolveOutcome::Responded { flags, .. } if (flags & OUTCOME_FLAG_TRUNCATED) != 0 => {
                tx_buf.resize_zeroed(MAX_TCP_MESSAGE_LEN);
                catalog.resolve_packet(
                    rx_buf.as_slice(),
                    Transport::Tcp,
                    ctx.edns_cap,
                    recursion_available,
                    tx_buf.as_mut_slice(),
                )
            }
            other => other,
        };
        drop(catalog);

        let resp_len = match outcome {
            ResolveOutcome::Responded { len, rcode, flags } => {
                if recursion_available && (flags & OUTCOME_FLAG_CHASE_CNAME) != 0 {
                    match chase_cname_tcp(rx_buf.as_slice(), len, ctx, forwarder, tx_buf) {
                        ForwardOutcome::Reply(n) => Some(n),
                        ForwardOutcome::Aborted => {
                            reset_tcp_worker_buffers(rx_buf, tx_buf, forwarder, mem_guard);
                            return;
                        }
                        ForwardOutcome::Failed => {
                            ctx.stats.record_outcome(rcode, flags);
                            Some(len)
                        }
                    }
                } else {
                    ctx.stats.record_outcome(rcode, flags);
                    Some(len)
                }
            }
            ResolveOutcome::Upstream => {
                match handle_tcp_upstream(rx_buf.as_slice(), ctx, forwarder, tx_buf) {
                    ForwardOutcome::Reply(n) => Some(n),
                    ForwardOutcome::Aborted => {
                        reset_tcp_worker_buffers(rx_buf, tx_buf, forwarder, mem_guard);
                        return;
                    }
                    ForwardOutcome::Failed => None,
                }
            }
            ResolveOutcome::Drop => {
                reset_tcp_worker_buffers(rx_buf, tx_buf, forwarder, mem_guard);
                return;
            }
        };

        let write_ok = resp_len.is_some_and(|len| {
            tx_buf.as_slice().get(..len).is_some_and(|payload| {
                let write_deadline = Instant::now() + ctx.upstream_timeout;
                write_framed_deadline(stream, payload, write_deadline, &ctx.shutdown)
            })
        });

        // Release any transient >4 KiB buffers right after the frame completes.
        reset_tcp_worker_buffers(rx_buf, tx_buf, forwarder, mem_guard);

        if !write_ok {
            return;
        }
    }
}

fn read_u32_be_opt(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([
        *b.first()?,
        *b.get(1)?,
        *b.get(2)?,
        *b.get(3)?,
    ]))
}

/// Walks the Answer section of a catalog-produced `ExternalName` CNAME chain
/// response and returns the terminal CNAME target `WireName`.
fn extract_terminal_cname_target(resp: &[u8]) -> Option<WireName> {
    let hdr = DnsHeader::parse(resp)?;
    if hdr.qdcount != 1 || hdr.ancount == 0 {
        return None;
    }
    let (_, after_qname) = WireName::decode_from_packet(resp, DNS_HEADER_LEN).ok()?;
    let mut pos = after_qname.checked_add(4)?;
    let mut last_target: Option<WireName> = None;
    for _ in 0..hdr.ancount {
        let (_, after_owner) = WireName::decode_from_packet(resp, pos).ok()?;
        let rtype = read_u16_be(resp, after_owner)?;
        let rclass = read_u16_be(resp, after_owner.checked_add(2)?)?;
        let rdlen = usize::from(read_u16_be(resp, after_owner.checked_add(8)?)?);
        let rdata_start = after_owner.checked_add(10)?;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > resp.len() {
            return None;
        }
        if rtype == RecordType::CNAME.code() && rclass == DnsClass::IN.code() {
            let (target, _) = WireName::decode_from_packet(resp, rdata_start).ok()?;
            last_target = Some(target);
        }
        pos = rdata_end;
    }
    last_target
}

/// Re-encodes `cname_resp`'s CNAME chain followed by `upstream_resp`'s Answer
/// records into `out` as a single recursive reply (`AA=0, RA=1`) for `orig_q`.
/// Returns `Some((len, rcode, truncated))`.
fn stitch_cname_and_upstream(
    orig_q: &ParsedQuery,
    cname_resp: &[u8],
    upstream_resp: &[u8],
    transport: Transport,
    edns_cap: u16,
    out: &mut [u8],
) -> Option<(usize, Rcode, bool)> {
    let cname_hdr = DnsHeader::parse(cname_resp)?;
    let up_hdr = DnsHeader::parse(upstream_resp)?;
    if cname_hdr.qdcount != 1 || cname_hdr.ancount == 0 || up_hdr.qdcount != 1 {
        return None;
    }
    let mut rb = ResponseBuilder::new(out, orig_q, transport, edns_cap, false, true)?;
    let rcode = up_hdr.rcode_low4();
    rb.set_rcode(rcode);
    let mut truncated = up_hdr.tc();
    if truncated {
        rb.set_truncated();
    }

    // 1. Re-emit the authoritative CNAME chain from `cname_resp`.
    let (_, after_cq) = WireName::decode_from_packet(cname_resp, DNS_HEADER_LEN).ok()?;
    let mut cpos = after_cq.checked_add(4)?;
    for idx in 0..cname_hdr.ancount {
        let (owner, after_owner) = WireName::decode_from_packet(cname_resp, cpos).ok()?;
        let rtype = read_u16_be(cname_resp, after_owner)?;
        let rclass = read_u16_be(cname_resp, after_owner.checked_add(2)?)?;
        let ttl = read_u32_be_opt(cname_resp, after_owner.checked_add(4)?)?;
        let rdlen = usize::from(read_u16_be(cname_resp, after_owner.checked_add(8)?)?);
        let rdata_start = after_owner.checked_add(10)?;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > cname_resp.len() {
            return None;
        }
        if rtype == RecordType::CNAME.code() && rclass == DnsClass::IN.code() {
            let (target, _) = WireName::decode_from_packet(cname_resp, rdata_start).ok()?;
            let owner_opt = (idx > 0).then_some(owner.wire_bytes());
            if rb.add_answer_cname(owner_opt, ttl, target.wire_bytes()) == AppendOutcome::Truncated
            {
                truncated = true;
                break;
            }
        }
        cpos = rdata_end;
    }

    // 2. Append all Answer RRs from `upstream_resp`, decompressing domain-name
    //    RDATA fields so no stale pointers from the upstream packet leak.
    if !truncated && !append_upstream_answer_rrs(upstream_resp, up_hdr.ancount, &mut rb)? {
        truncated = true;
    }

    let len = rb.finish();
    Some((len, rcode, truncated))
}

/// Copies `ancount` Answer RRs from `upstream_resp` into `rb`, returning
/// `Some(true)` if all fit or `Some(false)` if truncated.
fn append_upstream_answer_rrs(
    upstream_resp: &[u8],
    ancount: u16,
    rb: &mut ResponseBuilder<'_>,
) -> Option<bool> {
    let (_, after_uq) = WireName::decode_from_packet(upstream_resp, DNS_HEADER_LEN).ok()?;
    let mut upos = after_uq.checked_add(4)?;
    for _ in 0..ancount {
        let (owner, after_owner) = WireName::decode_from_packet(upstream_resp, upos).ok()?;
        let rtype = RecordType(read_u16_be(upstream_resp, after_owner)?);
        let rclass = DnsClass(read_u16_be(upstream_resp, after_owner.checked_add(2)?)?);
        let ttl = read_u32_be_opt(upstream_resp, after_owner.checked_add(4)?)?;
        let rdlen = usize::from(read_u16_be(upstream_resp, after_owner.checked_add(8)?)?);
        let rdata_start = after_owner.checked_add(10)?;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        let rdata = upstream_resp.get(rdata_start..rdata_end)?;

        let outcome = match rtype {
            RecordType::CNAME => {
                let (target, _) = WireName::decode_from_packet(upstream_resp, rdata_start).ok()?;
                rb.add_answer_cname(Some(owner.wire_bytes()), ttl, target.wire_bytes())
            }
            RecordType::NS | RecordType::PTR => {
                let (target, _) = WireName::decode_from_packet(upstream_resp, rdata_start).ok()?;
                rb.add_answer_raw_owned(owner.wire_bytes(), rtype, rclass, ttl, target.wire_bytes())
            }
            RecordType::SRV => {
                let prio = read_u16_be(upstream_resp, rdata_start)?;
                let weight = read_u16_be(upstream_resp, rdata_start.checked_add(2)?)?;
                let port = read_u16_be(upstream_resp, rdata_start.checked_add(4)?)?;
                let (target, _) =
                    WireName::decode_from_packet(upstream_resp, rdata_start.checked_add(6)?)
                        .ok()?;
                rb.add_answer_srv_owned(
                    owner.wire_bytes(),
                    ttl,
                    prio,
                    weight,
                    port,
                    target.wire_bytes(),
                )
            }
            // MX (15): 2-byte preference + compressed domain name.
            RecordType(15) => {
                let pref = read_u16_be(upstream_resp, rdata_start)?;
                let (exch, _) =
                    WireName::decode_from_packet(upstream_resp, rdata_start.checked_add(2)?)
                        .ok()?;
                let mut mx_buf = [0u8; 2 + MAX_NAME_WIRE_LEN];
                let exch_bytes = exch.wire_bytes();
                let total = 2 + exch_bytes.len();
                write_u16_be(&mut mx_buf, 0, pref);
                if let Some(dst) = mx_buf.get_mut(2..total) {
                    dst.copy_from_slice(exch_bytes);
                }
                let mx_slice = mx_buf.get(..total)?;
                rb.add_answer_raw_owned(owner.wire_bytes(), rtype, rclass, ttl, mx_slice)
            }
            _ => rb.add_answer_raw_owned(owner.wire_bytes(), rtype, rclass, ttl, rdata),
        };
        if outcome == AppendOutcome::Truncated {
            return Some(false);
        }
        upos = rdata_end;
    }
    Some(true)
}

fn try_serve_cached_cname_udp(
    slab: &mut UdpBatchSlab,
    rx_idx: usize,
    tx_idx: usize,
    cname_len: usize,
    ctx: &WorkerCtx,
) -> Option<usize> {
    if ctx.upstreams.is_empty() || !ctx.upstream_cache.is_enabled() {
        return None;
    }
    let (rx, tx_buf) = slab.split_rx_tx_mut(rx_idx, tx_idx);
    let ParseOutcome::Query(orig_q) = parse_query(rx) else {
        return None;
    };
    if !orig_q.header.rd() {
        return None;
    }
    let cname_slice = tx_buf.get(..cname_len)?;
    let target = extract_terminal_cname_target(cname_slice)?;
    let mut chase_q_buf = [0u8; MAX_EDNS_UDP_PAYLOAD];
    let edns = orig_q.has_edns().then_some(ctx.edns_cap);
    let chase_len = encode_query(
        orig_q.header.id,
        &target,
        orig_q.qtype,
        orig_q.qclass,
        edns,
        &mut chase_q_buf,
    )
    .ok()?;
    let chase_q = chase_q_buf.get(..chase_len)?;
    let ParseOutcome::Query(parsed_chase) = parse_query(chase_q) else {
        return None;
    };
    let budget = if parsed_chase.has_edns() {
        parsed_chase.edns.effective_udp_payload(ctx.edns_cap)
    } else {
        MAX_UDP_PAYLOAD_LEGACY
    };
    let mut up_buf = [0u8; MAX_EDNS_UDP_PAYLOAD];
    let hit =
        ctx.upstream_cache
            .lookup(chase_q, &parsed_chase, budget, &mut up_buf, Instant::now())?;
    let up_slice = up_buf.get(..hit.len)?;
    let mut cname_copy = [0u8; MAX_EDNS_UDP_PAYLOAD];
    cname_copy
        .get_mut(..cname_len)?
        .copy_from_slice(cname_slice);
    let (out_len, rcode, truncated) = stitch_cname_and_upstream(
        &orig_q,
        cname_copy.get(..cname_len)?,
        up_slice,
        Transport::Udp,
        ctx.edns_cap,
        tx_buf,
    )?;
    ctx.stats
        .upstream_cache_hits
        .fetch_add(1, Ordering::Relaxed);
    if truncated {
        ctx.stats.truncated.fetch_add(1, Ordering::Relaxed);
    }
    ctx.stats.record_outcome(rcode, 0);
    Some(out_len)
}

fn try_enqueue_cname_chase_udp(
    slab: &mut UdpBatchSlab,
    rx_idx: usize,
    fwd_pool: Option<&UdpForwardPool>,
) -> bool {
    let Some(pool) = fwd_pool else {
        return false;
    };
    let Some(peer) = slab.rx_peer_addr(rx_idx) else {
        return false;
    };
    let rx = slab.rx_packet(rx_idx);
    let ParseOutcome::Query(orig_q) = parse_query(rx) else {
        return false;
    };
    if !orig_q.header.rd() {
        return false;
    }
    pool.try_enqueue_cname_chase(peer, rx)
}

fn chase_cname_tcp(
    orig_query: &[u8],
    cname_len: usize,
    ctx: &WorkerCtx,
    forwarder: &mut UpstreamForwarder,
    tx_buf: &mut ScratchBuf,
) -> ForwardOutcome {
    let ParseOutcome::Query(orig_q) = parse_query(orig_query) else {
        return ForwardOutcome::Failed;
    };
    if !orig_q.header.rd() {
        return ForwardOutcome::Failed;
    }
    let Some(cname_slice) = tx_buf.as_slice().get(..cname_len) else {
        return ForwardOutcome::Failed;
    };
    let Some(target) = extract_terminal_cname_target(cname_slice) else {
        return ForwardOutcome::Failed;
    };
    let cname_copy: Box<[u8]> = Box::from(cname_slice);
    let mut chase_q_buf = [0u8; MAX_EDNS_UDP_PAYLOAD];
    let edns = orig_q.has_edns().then_some(ctx.edns_cap);
    let Ok(chase_len) = encode_query(
        orig_q.header.id,
        &target,
        orig_q.qtype,
        orig_q.qclass,
        edns,
        &mut chase_q_buf,
    ) else {
        return ForwardOutcome::Failed;
    };
    let Some(chase_q) = chase_q_buf.get(..chase_len) else {
        return ForwardOutcome::Failed;
    };

    ctx.stats.upstream_forwarded.fetch_add(1, Ordering::Relaxed);
    let up_len = match forwarder.forward_tcp(chase_q, ctx, tx_buf) {
        ForwardOutcome::Reply(n) => n,
        ForwardOutcome::Aborted => return ForwardOutcome::Aborted,
        ForwardOutcome::Failed => {
            ctx.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            // Restore CNAME-only reply in `tx_buf` on upstream failure.
            tx_buf.resize_zeroed(cname_copy.len());
            tx_buf.as_mut_slice().copy_from_slice(&cname_copy);
            return ForwardOutcome::Failed;
        }
    };
    let Some(up_slice) = tx_buf.as_slice().get(..up_len) else {
        return ForwardOutcome::Failed;
    };
    let up_copy: Box<[u8]> = Box::from(up_slice);
    let stitch_cap = (cname_copy.len() + up_copy.len() + 256).min(MAX_TCP_MESSAGE_LEN);
    tx_buf.resize_zeroed(stitch_cap.max(TCP_RETAIN_BYTES));
    let Some((out_len, rcode, _truncated)) = stitch_cname_and_upstream(
        &orig_q,
        &cname_copy,
        &up_copy,
        Transport::Tcp,
        ctx.edns_cap,
        tx_buf.as_mut_slice(),
    ) else {
        tx_buf.resize_zeroed(cname_copy.len());
        tx_buf.as_mut_slice().copy_from_slice(&cname_copy);
        return ForwardOutcome::Failed;
    };
    ctx.stats.record_outcome(rcode, 0);
    ForwardOutcome::Reply(out_len)
}

fn handle_tcp_upstream(
    query: &[u8],
    ctx: &WorkerCtx,
    forwarder: &mut UpstreamForwarder,
    tx_buf: &mut ScratchBuf,
) -> ForwardOutcome {
    if ctx.upstreams.is_empty() {
        tx_buf.resize_zeroed(TCP_RETAIN_BYTES);
        return build_fallback_rcode(
            query,
            Transport::Tcp,
            ctx.edns_cap,
            false,
            ctx.no_upstream_rcode,
            tx_buf.as_mut_slice(),
            &ctx.stats,
        )
        .map_or(ForwardOutcome::Failed, ForwardOutcome::Reply);
    }

    // RFC 5625 §4.4.1: forward downstream TCP queries over upstream TCP!
    ctx.stats.upstream_forwarded.fetch_add(1, Ordering::Relaxed);
    match forwarder.forward_tcp(query, ctx, tx_buf) {
        ForwardOutcome::Reply(n) => ForwardOutcome::Reply(n),
        ForwardOutcome::Aborted => ForwardOutcome::Aborted,
        ForwardOutcome::Failed => {
            ctx.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            tx_buf.resize_zeroed(TCP_RETAIN_BYTES);
            build_fallback_rcode(
                query,
                Transport::Tcp,
                ctx.edns_cap,
                true,
                Rcode::SERVFAIL,
                tx_buf.as_mut_slice(),
                &ctx.stats,
            )
            .map_or(ForwardOutcome::Failed, ForwardOutcome::Reply)
        }
    }
}

/// Updates `stream`'s read timeout only when the effective slice changed
/// (avoids a `setsockopt` syscall on every partial read while `remaining >= SHUTDOWN_POLL_SLICE`).
fn sync_read_timeout(stream: &TcpStream, cur: &mut Option<Duration>, next: Duration) -> bool {
    if *cur == Some(next) {
        return true;
    }
    if stream.set_read_timeout(Some(next)).is_err() {
        return false;
    }
    *cur = Some(next);
    true
}

/// Updates `stream`'s write timeout only when the effective slice changed.
fn sync_write_timeout(stream: &TcpStream, cur: &mut Option<Duration>, next: Duration) -> bool {
    if *cur == Some(next) {
        return true;
    }
    if stream.set_write_timeout(Some(next)).is_err() {
        return false;
    }
    *cur = Some(next);
    true
}

/// Reads exactly `dst.len()` bytes before an absolute `deadline`, polling in
/// short timeout slices so server `shutdown` interrupts idle/slow peers promptly.
fn read_exact_deadline(
    stream: &mut TcpStream,
    mut dst: &mut [u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> bool {
    let mut applied_timeout = None;
    while !dst.is_empty() {
        if shutdown.load(Ordering::Acquire) {
            return false;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        if remaining.is_zero() {
            return false;
        }
        let slice_timeout = remaining.min(SHUTDOWN_POLL_SLICE);
        if !sync_read_timeout(stream, &mut applied_timeout, slice_timeout) {
            return false;
        }
        match stream.read(dst) {
            Ok(0) => return false,
            Ok(n) => {
                let Some(rest) = dst.get_mut(n..) else {
                    return false;
                };
                dst = rest;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return false,
        }
    }
    true
}

/// Writes a 2-byte big-endian length prefix followed by `payload` before an
/// absolute `deadline` using vectored I/O (keeping the prefix out of `ScratchBuf`).
fn write_framed_deadline(
    stream: &mut TcpStream,
    payload: &[u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> bool {
    let Ok(len_u16) = u16::try_from(payload.len()) else {
        return false;
    };
    let len_hdr = len_u16.to_be_bytes();
    let total = 2 + payload.len();
    let mut written: usize = 0;
    let mut applied_timeout = None;

    while written < total {
        if shutdown.load(Ordering::Acquire) {
            return false;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        if remaining.is_zero() {
            return false;
        }
        let slice_timeout = remaining.min(SHUTDOWN_POLL_SLICE);
        if !sync_write_timeout(stream, &mut applied_timeout, slice_timeout) {
            return false;
        }

        let res = if written < 2 {
            let hdr_rem = len_hdr.get(written..).unwrap_or(&[]);
            let bufs = [IoSlice::new(hdr_rem), IoSlice::new(payload)];
            stream.write_vectored(&bufs)
        } else {
            let body_rem = payload.get(written - 2..).unwrap_or(&[]);
            stream.write(body_rem)
        };

        match res {
            Ok(0) => return false,
            Ok(n) => written += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return false,
        }
    }
    true
}

fn wake_target(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
        IpAddr::V6(v6) if v6.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
        }
        _ => addr,
    }
}

fn wake_udp_socket(addr: SocketAddr) {
    let target = wake_target(addr);
    let bind_ip = match target.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    if let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)) {
        drop(sock.send_to(&[0u8], target));
    }
}

fn wake_tcp_listener(addr: SocketAddr) {
    let target = wake_target(addr);
    drop(TcpStream::connect_timeout(
        &target,
        Duration::from_millis(100),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{DnsClass, RecordType, encode_query};

    fn failing_csprng(_dst: &mut [u8]) -> io::Result<()> {
        Err(io::Error::other("injected csprng failure"))
    }

    fn test_worker_ctx() -> WorkerCtx {
        WorkerCtx {
            catalog: CatalogHandle::new(Arc::new(DnsCatalog::empty())),
            upstreams: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)],
            upstream_timeout: Duration::from_millis(200),
            edns_cap: MAX_EDNS_UDP_PAYLOAD_U16,
            no_upstream_rcode: Rcode::REFUSED,
            shutdown: Arc::new(AtomicBool::new(false)),
            stats: Arc::new(ServerStats::default()),
            retained_pool_bytes: Arc::new(AtomicUsize::new(0)),
            upstream_cache: UpstreamCache::new(UpstreamCacheConfig::disabled()),
        }
    }

    #[test]
    fn txid_rng_propagates_csprng_failure_and_yields_servfail() {
        let mut rng = TxidRng::with_filler(failing_csprng);
        assert!(
            rng.refill().is_err(),
            "CSPRNG failure must return Err instead of falling back to SplitMix64"
        );
        assert!(
            rng.next_txid(0x1234).is_err(),
            "next_txid must propagate Err on CSPRNG failure"
        );
        assert!(
            rng.next_txid(0x5678).is_err(),
            "subsequent calls must keep returning Err while CSPRNG fails"
        );

        let qname = WireName::from_dotted("external.example.org").expect("valid test qname");
        let mut query = [0u8; 128];
        let qlen = encode_query(
            0x4A4B,
            &qname,
            RecordType::A,
            DnsClass::IN,
            Some(MAX_EDNS_UDP_PAYLOAD_U16),
            &mut query,
        )
        .expect("encode query");
        let query_bytes = query.get(..qlen).expect("query slice");

        let ctx = test_worker_ctx();

        // Multiplexed UDP forwarder fails closed on CSPRNG failure -> emits SERVFAIL.
        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client sock");
        client_sock
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("set timeout");
        let reply_sock = UdpSocket::bind("127.0.0.1:0").expect("bind reply sock");
        let mut udp_mux = UdpMuxForwarder::with_rng(TxidRng::with_filler(failing_csprng));
        assert!(
            !udp_mux.admit_query(
                &reply_sock,
                client_sock.local_addr().expect("client addr"),
                query_bytes,
                false,
                &ctx
            ),
            "CSPRNG failure must not admit in-flight UDP query"
        );
        let mut udp_out = [0u8; MAX_EDNS_UDP_PAYLOAD];
        let (udp_sf_len, _) = client_sock.recv_from(&mut udp_out).expect("recv SERVFAIL");
        let udp_hdr = DnsHeader::parse(udp_out.get(..udp_sf_len).expect("udp servfail slice"))
            .expect("valid header");
        assert_eq!(udp_hdr.id, 0x4A4B);
        assert!(udp_hdr.is_response());
        assert_eq!(udp_hdr.rcode_low4(), Rcode::SERVFAIL);
        assert_eq!(ctx.stats.upstream_errors.load(Ordering::Relaxed), 1);

        // TCP upstream handler directly fails closed to SERVFAIL without connecting.
        let mut tcp_fwd = UpstreamForwarder {
            tx_scratch: ScratchBuf::new(),
            rx_scratch: ScratchBuf::new(),
            rng: TxidRng::with_filler(failing_csprng),
        };
        let mut tcp_out = ScratchBuf::with_capacity(TCP_RETAIN_BYTES);
        let tcp_sf_len = match handle_tcp_upstream(query_bytes, &ctx, &mut tcp_fwd, &mut tcp_out) {
            ForwardOutcome::Reply(n) => Some(n),
            ForwardOutcome::Failed | ForwardOutcome::Aborted => None,
        }
        .expect("handle_tcp_upstream must return SERVFAIL Reply on CSPRNG failure");
        let tcp_hdr = DnsHeader::parse(
            tcp_out
                .as_slice()
                .get(..tcp_sf_len)
                .expect("tcp servfail slice"),
        )
        .expect("valid tcp servfail header");
        assert_eq!(tcp_hdr.id, 0x4A4B);
        assert!(tcp_hdr.is_response());
        assert_eq!(tcp_hdr.rcode_low4(), Rcode::SERVFAIL);
        assert_eq!(ctx.stats.upstream_errors.load(Ordering::Relaxed), 2);
    }

    fn build_single_svc_catalog(svc_name: &str, ip: Ipv4Addr) -> Arc<DnsCatalog> {
        let mut b = crate::catalog::CatalogBuilder::new();
        b.add_service(crate::catalog::ServiceRecord::cluster_ip(
            "default",
            svc_name,
            vec![IpAddr::V4(ip)],
            vec![],
        ));
        Arc::new(b.build().expect("catalog builds"))
    }

    fn encode_a_query(id: u16, fqdn: &str) -> Vec<u8> {
        let qname = WireName::from_dotted(fqdn).expect("valid qname");
        let mut buf = vec![0u8; 128];
        let n = encode_query(
            id,
            &qname,
            RecordType::A,
            DnsClass::IN,
            Some(MAX_EDNS_UDP_PAYLOAD_U16),
            &mut buf,
        )
        .expect("encode query");
        buf.truncate(n);
        buf
    }

    fn send_tcp_frame_and_check_noerror(stream: &mut TcpStream, query: &[u8]) {
        let len_u16 = u16::try_from(query.len()).expect("query fits u16");
        stream
            .write_all(&len_u16.to_be_bytes())
            .expect("write tcp len");
        stream.write_all(query).expect("write tcp body");
        let mut hdr_len = [0u8; 2];
        stream.read_exact(&mut hdr_len).expect("read tcp resp len");
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(hdr_len))];
        stream.read_exact(&mut body).expect("read tcp resp body");
        let hdr = DnsHeader::parse(&body).expect("valid tcp dns header");
        assert_eq!(hdr.rcode_low4(), Rcode::NOERROR);
    }

    fn wait_weak_dropped(weak: &std::sync::Weak<DnsCatalog>, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if weak.upgrade().is_none() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        weak.upgrade().is_none()
    }

    #[test]
    fn idle_udp_and_tcp_workers_release_stale_catalog_after_swap() {
        let cat1 = build_single_svc_catalog("svc-v1", Ipv4Addr::new(10, 96, 1, 1));
        let weak1 = Arc::downgrade(&cat1);

        let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
        cfg.tcp_bind = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
        cfg.socket_poll_timeout = Duration::from_millis(25);
        let server = DnsServer::start(cfg, cat1).expect("start dns server");

        let q1 = encode_a_query(0x1001, "svc-v1.default.svc.cluster.local");

        // Warm up the UDP worker on cat1.
        let udp_client = UdpSocket::bind("127.0.0.1:0").expect("bind udp client");
        udp_client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set udp client timeout");
        udp_client
            .send_to(&q1, server.udp_local_addr())
            .expect("send udp query");
        let mut udp_resp = [0u8; MAX_EDNS_UDP_PAYLOAD];
        let (n, _) = udp_client.recv_from(&mut udp_resp).expect("recv udp resp");
        let udp_hdr = DnsHeader::parse(udp_resp.get(..n).expect("udp slice")).expect("udp header");
        assert_eq!(udp_hdr.rcode_low4(), Rcode::NOERROR);

        // Warm up a TCP pool worker (short-lived) and keep a persistent TCP
        // connection open and idle across the upcoming catalog swap.
        let tcp_addr = server.tcp_local_addr().expect("tcp enabled");
        {
            let mut short_tcp = TcpStream::connect(tcp_addr).expect("connect short tcp");
            send_tcp_frame_and_check_noerror(&mut short_tcp, &q1);
        }
        let mut idle_persistent_tcp = TcpStream::connect(tcp_addr).expect("connect persistent tcp");
        send_tcp_frame_and_check_noerror(&mut idle_persistent_tcp, &q1);

        // Swap cat1 -> cat2 with zero subsequent queries; all idle workers
        // (4 TCP workers + 1 idle persistent TCP conn + 1 idle UDP worker) must
        // drop every strong reference to cat1 within a couple poll timeouts.
        let cat2 = build_single_svc_catalog("svc-v2", Ipv4Addr::new(10, 96, 2, 2));
        let weak2 = Arc::downgrade(&cat2);
        server.swap_catalog(cat2);
        assert!(
            wait_weak_dropped(&weak1, Duration::from_secs(2)),
            "stale cat1 Arc remained pinned by an idle worker after swap"
        );

        // Swap cat2 -> cat3 while completely idle and verify cat2 is also freed.
        let cat3 = build_single_svc_catalog("svc-v3", Ipv4Addr::new(10, 96, 3, 3));
        server.swap_catalog(cat3);
        assert!(
            wait_weak_dropped(&weak2, Duration::from_secs(2)),
            "stale cat2 Arc remained pinned by an idle worker after second swap"
        );

        drop(idle_persistent_tcp);
        server.shutdown();
    }

    fn udp_query_roundtrip(server_addr: SocketAddr, query: &[u8]) -> Vec<u8> {
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind udp client");
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set read timeout");
        client.send_to(query, server_addr).expect("send udp query");
        let mut resp = vec![0u8; MAX_EDNS_UDP_PAYLOAD];
        let (n, _) = client.recv_from(&mut resp).expect("recv udp response");
        resp.truncate(n);
        resp
    }

    fn first_answer_ttl(packet: &[u8]) -> Option<u32> {
        let hdr = DnsHeader::parse(packet)?;
        if hdr.ancount == 0 {
            return None;
        }
        let (_qname, after_name) = WireName::decode_from_packet(packet, DNS_HEADER_LEN).ok()?;
        let rr_start = after_name + 4;
        let (_rr_name, after_rr_name) = WireName::decode_from_packet(packet, rr_start).ok()?;
        crate::wire::read_u32_be(packet, after_rr_name + 4)
    }

    #[test]
    fn upstream_ttl_cache_hit_txid_rewrite_ttl_decrement_and_cd_bypass() {
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock upstream");
        upstream_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set upstream timeout");
        let upstream_addr = upstream_sock.local_addr().expect("upstream addr");
        let stop_mock = Arc::new(AtomicBool::new(false));
        let upstream_hits = Arc::new(AtomicUsize::new(0));

        let mock_stop = Arc::clone(&stop_mock);
        let mock_hits = Arc::clone(&upstream_hits);
        let mock_thread = thread::Builder::new()
            .name("mock-cache-upstream".to_owned())
            .stack_size(WORKER_THREAD_STACK_BYTES)
            .spawn(move || {
                let mut b =
                    crate::catalog::CatalogBuilder::with_config(crate::catalog::CatalogConfig {
                        cluster_domain: "example".to_owned(),
                        default_ttl: 60,
                        negative_ttl: 30,
                        ..crate::catalog::CatalogConfig::default()
                    });
                b.add_service(crate::catalog::ServiceRecord::cluster_ip(
                    "ext",
                    "cached",
                    vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))],
                    vec![],
                ));
                let mock_cat = b.build().expect("mock catalog");
                let mut rx = [0u8; 2048];
                let mut tx = [0u8; 2048];
                while !mock_stop.load(Ordering::Acquire) {
                    if let Ok((n, peer)) = upstream_sock.recv_from(&mut rx) {
                        if let Some(pkt) = rx.get(..n) {
                            mock_hits.fetch_add(1, Ordering::Relaxed);
                            if let ResolveOutcome::Responded { len, .. } =
                                mock_cat.resolve_packet(pkt, Transport::Udp, 1232, true, &mut tx)
                            {
                                if let Some(out) = tx.get(..len) {
                                    drop(upstream_sock.send_to(out, peer));
                                }
                            }
                        }
                    }
                }
            })
            .expect("spawn mock upstream");

        let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
        cfg.upstreams = vec![upstream_addr];
        cfg.upstream_timeout = Duration::from_secs(2);
        let server =
            DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).expect("start dns server");

        // 1. Cold miss populates the cache.
        let q1 = encode_a_query(0x1111, "cached.ext.svc.example");
        let r1 = udp_query_roundtrip(server.udp_local_addr(), &q1);
        let h1 = DnsHeader::parse(&r1).expect("r1 header");
        assert_eq!(h1.id, 0x1111);
        assert_eq!(h1.rcode_low4(), Rcode::NOERROR);
        assert_eq!(first_answer_ttl(&r1), Some(60));
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);

        // 2. Immediate repeat with different TXID & mixed QNAME case hits cache (0 new upstream hits).
        let q2 = encode_a_query(0x2222, "CACHED.Ext.Svc.Example");
        let r2 = udp_query_roundtrip(server.udp_local_addr(), &q2);
        let h2 = DnsHeader::parse(&r2).expect("r2 header");
        assert_eq!(h2.id, 0x2222);
        assert_eq!(h2.rcode_low4(), Rcode::NOERROR);
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);
        assert_eq!(server.stats().snapshot().upstream_cache_hits, 1);

        // 3. After >1 second, cached answer's TTL decrements cleanly.
        thread::sleep(Duration::from_millis(1100));
        let q3 = encode_a_query(0x3333, "cached.ext.svc.example");
        let r3 = udp_query_roundtrip(server.udp_local_addr(), &q3);
        let h3 = DnsHeader::parse(&r3).expect("r3 header");
        assert_eq!(h3.id, 0x3333);
        let ttl3 = first_answer_ttl(&r3).expect("r3 answer ttl");
        assert!(
            (50..60).contains(&ttl3),
            "cached answer TTL must decrement with elapsed time, got {ttl3}"
        );
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);
        assert_eq!(server.stats().snapshot().upstream_cache_hits, 2);

        // 4. Query with CD=1 (Checking Disabled) MUST bypass cache and hit upstream!
        let mut q_cd = encode_a_query(0x4444, "cached.ext.svc.example");
        if let Some(flags_lo) = q_cd.get_mut(3) {
            *flags_lo |= 0x10; // CD bit (0x0010)
        }
        let r_cd = udp_query_roundtrip(server.udp_local_addr(), &q_cd);
        let h_cd = DnsHeader::parse(&r_cd).expect("cd header");
        assert_eq!(h_cd.id, 0x4444);
        assert_eq!(h_cd.rcode_low4(), Rcode::NOERROR);
        assert_eq!(
            upstream_hits.load(Ordering::Relaxed),
            2,
            "CD=1 query must bypass cache and reach upstream"
        );

        // 5. Negative NXDOMAIN response (with SOA) is cached and served from cache on repeat.
        let q_nx1 = encode_a_query(0x5555, "missing.ext.svc.example");
        let r_nx1 = udp_query_roundtrip(server.udp_local_addr(), &q_nx1);
        assert_eq!(
            DnsHeader::parse(&r_nx1).expect("nx1 hdr").rcode_low4(),
            Rcode::NXDOMAIN
        );
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 3);

        let q_nx2 = encode_a_query(0x6666, "missing.ext.svc.example");
        let r_nx2 = udp_query_roundtrip(server.udp_local_addr(), &q_nx2);
        let h_nx2 = DnsHeader::parse(&r_nx2).expect("nx2 hdr");
        assert_eq!(h_nx2.id, 0x6666);
        assert_eq!(h_nx2.rcode_low4(), Rcode::NXDOMAIN);
        assert_eq!(
            upstream_hits.load(Ordering::Relaxed),
            3,
            "negative NXDOMAIN must be served from cache"
        );
        assert_eq!(server.stats().snapshot().upstream_cache_hits, 3);

        server.shutdown();
        stop_mock.store(true, Ordering::Release);
        drop(mock_thread.join());
    }

    #[test]
    fn multiplexed_forwarder_never_stalls_fast_queries_behind_slow_domains() {
        // Mock upstream that blackholes `slow-*.ext.svc.example` and immediately
        // replies to `fast-*.ext.svc.example`. With 12 simultaneous slow queries
        // in-flight (3x the old 4-worker blocking pool!), all 12 fast queries must
        // still complete rapidly without waiting for slow timeouts!
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock mux upstream");
        upstream_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set read timeout");
        let upstream_addr = upstream_sock.local_addr().expect("upstream addr");
        let stop_mock = Arc::new(AtomicBool::new(false));
        let slow_seen = Arc::new(AtomicUsize::new(0));

        let mock_stop = Arc::clone(&stop_mock);
        let mock_slow = Arc::clone(&slow_seen);
        let mock_thread = thread::Builder::new()
            .name("mock-slow-fast-upstream".to_owned())
            .stack_size(WORKER_THREAD_STACK_BYTES)
            .spawn(move || {
                let mut rx = [0u8; 2048];
                let mut tx = [0u8; 2048];
                while !mock_stop.load(Ordering::Acquire) {
                    if let Ok((n, peer)) = upstream_sock.recv_from(&mut rx) {
                        let Some(pkt) = rx.get(..n) else {
                            continue;
                        };
                        let ParseOutcome::Query(pq) = parse_query(pkt) else {
                            continue;
                        };
                        let first_label = pq.qname.label(0).unwrap_or(&[]);
                        if first_label.starts_with(b"slow-") {
                            mock_slow.fetch_add(1, Ordering::Relaxed);
                            // Intentionally drop (blackhole) to keep this query in-flight!
                            continue;
                        }
                        if let Some(mut rb) =
                            ResponseBuilder::new(&mut tx, &pq, Transport::Udp, 1232, false, true)
                        {
                            let _ = rb.add_answer_a(60, Ipv4Addr::new(198, 51, 100, 88));
                            let len = rb.finish();
                            if let Some(out) = tx.get(..len) {
                                drop(upstream_sock.send_to(out, peer));
                            }
                        }
                    }
                }
            })
            .expect("spawn slow/fast mock");

        let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
        cfg.upstreams = vec![upstream_addr];
        cfg.upstream_timeout = Duration::from_secs(3);
        let server = DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).expect("start server");

        // Fire 12 distinct slow queries (would completely wedge 4 blocking workers for 9s!).
        let slow_client = UdpSocket::bind("127.0.0.1:0").expect("bind slow client");
        for i in 0u16..12u16 {
            let q = encode_a_query(0x7000 + i, &format!("slow-{i}.ext.svc.example"));
            slow_client
                .send_to(&q, server.udp_local_addr())
                .expect("send slow query");
        }

        // Wait until all 12 slow queries are actively in-flight at the upstream.
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while slow_seen.load(Ordering::Relaxed) < 12 && Instant::now() < wait_deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            slow_seen.load(Ordering::Relaxed),
            12,
            "all 12 slow queries must be simultaneously in-flight in the mux forwarder"
        );

        // Now send 12 distinct fast queries while all 12 slow queries are stuck in-flight!
        let fast_start = Instant::now();
        for i in 0u16..12u16 {
            let cid = 0x7100 + i;
            let q = encode_a_query(cid, &format!("fast-{i}.ext.svc.example"));
            let resp = udp_query_roundtrip(server.udp_local_addr(), &q);
            let hdr = DnsHeader::parse(&resp).expect("fast resp header");
            assert_eq!(hdr.id, cid);
            assert_eq!(hdr.rcode_low4(), Rcode::NOERROR);
            assert_eq!(hdr.ancount, 1);
        }
        let fast_elapsed = fast_start.elapsed();
        assert!(
            fast_elapsed < Duration::from_secs(1),
            "12 fast queries stalled behind 12 slow in-flight queries (took {fast_elapsed:?})"
        );

        // Shutdown must also wake `poll(2)` immediately with 12 slow queries still in-flight!
        let shut_start = Instant::now();
        server.shutdown();
        let shut_elapsed = shut_start.elapsed();
        assert!(
            shut_elapsed < Duration::from_millis(500),
            "shutdown stalled with 12 in-flight mux queries (took {shut_elapsed:?})"
        );

        stop_mock.store(true, Ordering::Release);
        drop(mock_thread.join());
    }

    #[test]
    fn multiplexed_forwarder_fails_over_from_timed_out_upstream_to_secondary() {
        let dead_upstream = UdpSocket::bind("127.0.0.1:0").expect("bind dead upstream");
        let dead_addr = dead_upstream.local_addr().expect("dead addr");

        let live_upstream = UdpSocket::bind("127.0.0.1:0").expect("bind live upstream");
        live_upstream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set live timeout");
        let live_addr = live_upstream.local_addr().expect("live addr");
        let stop_mock = Arc::new(AtomicBool::new(false));
        let mock_stop = Arc::clone(&stop_mock);
        let mock_thread = thread::Builder::new()
            .name("mock-failover-upstream".to_owned())
            .stack_size(WORKER_THREAD_STACK_BYTES)
            .spawn(move || {
                let mut rx = [0u8; 2048];
                let mut tx = [0u8; 2048];
                while !mock_stop.load(Ordering::Acquire) {
                    if let Ok((n, peer)) = live_upstream.recv_from(&mut rx) {
                        if let Some(pkt) = rx.get(..n) {
                            if let ParseOutcome::Query(pq) = parse_query(pkt) {
                                if let Some(mut rb) = ResponseBuilder::new(
                                    &mut tx,
                                    &pq,
                                    Transport::Udp,
                                    1232,
                                    false,
                                    true,
                                ) {
                                    let _ = rb.add_answer_a(45, Ipv4Addr::new(203, 0, 113, 99));
                                    let len = rb.finish();
                                    if let Some(out) = tx.get(..len) {
                                        drop(live_upstream.send_to(out, peer));
                                    }
                                }
                            }
                        }
                    }
                }
            })
            .expect("spawn failover mock");

        let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
        cfg.upstreams = vec![dead_addr, live_addr];
        cfg.upstream_timeout = Duration::from_millis(150);
        let server = DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).expect("start server");

        let q = encode_a_query(0x9999, "failover.ext.svc.example");
        let resp = udp_query_roundtrip(server.udp_local_addr(), &q);
        let hdr = DnsHeader::parse(&resp).expect("failover resp header");
        assert_eq!(hdr.id, 0x9999);
        assert_eq!(hdr.rcode_low4(), Rcode::NOERROR);
        assert_eq!(hdr.ancount, 1);

        drop(dead_upstream);
        server.shutdown();
        stop_mock.store(true, Ordering::Release);
        drop(mock_thread.join());
    }
}
