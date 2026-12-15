//! [`MetricsApi`]: on-demand sampling over the pluggable sources, the rate
//! store and the read API.
//!
//! # Sampling policy
//!
//! * **On demand, cached, never blocking on a warm store.** Every metrics
//!   request calls [`MetricsApi::ensure_fresh_for`]. At most once per
//!   [`MetricsConfig::min_scrape_interval`] it starts a single-flight
//!   *refresh* in a background task (a burst of `kubectl top` calls shares
//!   one refresh instead of thrashing `/sys/fs/cgroup` or the kubelets). When
//!   the store already holds a current (within [`MetricsConfig::max_window`])
//!   sample for what the request reads, the request is answered at once from
//!   the store while the refresh runs — a slow or unreachable kubelet never
//!   delays it.
//! * **Cold start / staleness.** A rate needs two readings no more than
//!   `max_window` apart, the newer one no older than `max_window`. Only when
//!   there is no usable sample yet does a request wait for the refresh, at
//!   most [`MetricsConfig::max_request_wait`]. Readiness is per [`Want`]:
//!   a node list needs any node rate, a named node that node's rate, a pod
//!   list any current pod scrape (never a node rate), a named pod that
//!   pod's rate — on its host node (`spec.nodeName`) when known, never a
//!   reading of the same name cached on another node. A cold named node
//!   waits only for that node's own scrape, a cold named pod until it
//!   appears (on its host node, when known) or that node finished
//!   scraping, a list for the refresh. A named node, or a named pod's host
//!   node, is moved to the front of the refresh's scrape queue (also when a
//!   refresh is already running). A wall clock that moved backwards makes a
//!   refresh due at once. Per node, when a scrape leaves it
//!   without a node-level rate (first scrape, a new node, an idle period
//!   longer than `max_window`), [`ColdStart::Sample`] waits the configured
//!   short delay (clamped to `10ms..=5s`) and scrapes that node again, so
//!   the first answer already carries a real rate over that short window;
//!   [`ColdStart::Omit`] instead reports only what already has a rate (like
//!   metrics-server right after it starts).
//! * **Bounded concurrency and memory.** A refresh scrapes at most
//!   [`MetricsConfig::max_nodes`] sources with at most
//!   [`MetricsConfig::max_concurrent_scrapes`] scrapes in flight
//!   engine-wide: a [`ScrapePermit`] is taken before each scrape and held
//!   until the scrape's work really ended — a [`crate::TextSource`] closure
//!   that outlived its timeout keeps its slot until it returns. No slot is
//!   held during the cold-start delay. Admission waits for a slot as long
//!   as any admitted scrape is still in flight (each ends within its own
//!   [`MetricsConfig::scrape_timeout`], so a timed-out kubelet never makes
//!   the healthy nodes queued behind it fail). Only when every slot is held
//!   by work that outlived its scrape (detached blocking closures) and none
//!   frees up within the scrape timeout does the rest of the refresh fail
//!   fast instead of queueing behind wedged scrapes. Each node's scrape is
//!   ingested into the store as soon as it finishes — parsed expositions
//!   are never buffered until the slowest kubelet answers. Each exposition
//!   is bounded by [`ParseLimits`] (bytes and container series); containers
//!   missing from a node's latest scrape and nodes no source covers anymore
//!   are pruned every refresh.
//! * **Zero persistence.** Everything lives in process memory; nothing is
//!   written to storage.
//!
//! [`MetricsApi::run`] optionally keeps the store warm from a background
//! task instead (metrics-server's fixed resolution).

use core::pin::pin;
use core::task::Poll;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use tokio::sync::{Notify, Semaphore, watch};

use crate::error::{ErrorKind, err_cold};
use crate::prom::ParseLimits;
use crate::select::{Labeled, ObjectInfo, Selector, select_nodes, select_pods};
use crate::source::{Clock, MetricsSource, ScrapePermit, SystemClock};
use crate::store::{NodeUsage, PodUsage, PreparedScrape, Store};

/// What the first request does when there is no rate yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdStart {
    /// Take a second reading after this delay (clamped to `10ms..=5s`).
    Sample(Duration),
    /// Report only series that already have a rate.
    Omit,
}

/// Sampling configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetricsConfig {
    /// A request within this of the last refresh's start reuses it.
    pub min_scrape_interval: Duration,
    /// Longest window (and oldest newer reading) a rate may span.
    pub max_window: Duration,
    /// Cold-start policy.
    pub cold_start: ColdStart,
    /// Deadline of one source's scrape.
    pub scrape_timeout: Duration,
    /// Most sources (nodes) scraped.
    pub max_nodes: usize,
    /// Most scrapes in flight at once (at least 1).
    pub max_concurrent_scrapes: usize,
    /// Longest a request without any usable sample waits for a refresh.
    pub max_request_wait: Duration,
    /// Per-scrape bounds (bytes, container series).
    pub limits: ParseLimits,
}

/// Default [`MetricsConfig::max_concurrent_scrapes`].
pub const MAX_CONCURRENT_SCRAPES: usize = 32;

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            min_scrape_interval: Duration::from_secs(5),
            max_window: Duration::from_secs(90),
            cold_start: ColdStart::Sample(Duration::from_secs(1)),
            scrape_timeout: Duration::from_secs(10),
            max_nodes: 5_000,
            max_concurrent_scrapes: MAX_CONCURRENT_SCRAPES,
            max_request_wait: Duration::from_secs(20),
            limits: ParseLimits::default(),
        }
    }
}

/// What a request is about to read (decides whether it may be answered
/// from the store at once, what a cold request waits for and which node is
/// scraped first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want<'a> {
    /// A node list: ready when any node has a rate; waits, when cold, for
    /// the whole refresh.
    NodeList,
    /// One node: ready when that node has a rate; waits, when cold, only for
    /// that node's scrape (scraped first).
    Node(&'a str),
    /// A pod list (`None`: all namespaces): ready when a matching pod has a
    /// rate or any node holds a current two-scrape history (never gated on
    /// node rates); waits, when cold, for the whole refresh.
    PodList {
        /// Namespace filter.
        namespace: Option<&'a str>,
    },
    /// One pod: ready when that pod has a rate — on `node_name` when known
    /// (a reading of the same `(namespace, name)` cached on another node,
    /// e.g. the deleted predecessor of a pod rescheduled elsewhere, is never
    /// taken); waits, when cold, until it has one or its host node (when
    /// known) finished scraping.
    Pod {
        /// Namespace.
        namespace: &'a str,
        /// Name.
        name: &'a str,
        /// The node the pod is bound to (`spec.nodeName`), when known: it is
        /// scraped first, and only its readings count.
        node_name: Option<&'a str>,
    },
}

impl<'a> Want<'a> {
    /// The node this request is about, if any (scraped first).
    #[must_use]
    pub const fn node(self) -> Option<&'a str> {
        match self {
            Self::Node(n) => Some(n),
            Self::Pod { node_name, .. } => node_name,
            Self::NodeList | Self::PodList { .. } => None,
        }
    }
}

fn ns_of(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Source list snapshot.
type Sources = Arc<[Arc<dyn MetricsSource>]>;

/// Error of a scrape that never got a slot.
const NO_SLOT: &str = "no scrape slot freed within the scrape timeout (earlier scrapes outlived their timeout and still hold every slot)";

/// Moves `node`'s source to the front of `q`, if it is still queued.
fn move_to_front(q: &mut VecDeque<Arc<dyn MetricsSource>>, node: &str) {
    if let Some(i) = q.iter().position(|s| s.node_name() == node) {
        if let Some(s) = q.remove(i) {
            q.push_front(s);
        }
    }
}

/// Admitted scrapes whose (cancellable) scrape future is still running.
/// Each ends within `scrape_timeout` and frees its slot then — unless the
/// source moved the slot into work that outlives the future (a
/// [`crate::TextSource`] closure), which no longer counts as in flight.
#[derive(Debug, Default)]
struct Flight {
    count: AtomicUsize,
    /// Bumped on every admission (a slot taken) and every slot freed (a
    /// [`ScrapePermit`] dropped, before the slot is handed on): an idle
    /// admission timer that saw it change was overtaken and re-arms.
    admissions: Arc<AtomicU64>,
    /// Woken whenever an in-flight scrape ends.
    ended: Notify,
}

/// One in-flight scrape, from admission until its scrape future ended
/// (dropping it wakes the admissions waiting for a slot).
struct InFlight(Arc<Flight>);

impl InFlight {
    fn new(flight: &Arc<Flight>) -> Self {
        let _gen = flight.admissions.fetch_add(1, Ordering::SeqCst);
        let _prev = flight.count.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(flight))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let _prev = self.0.count.fetch_sub(1, Ordering::SeqCst);
        self.0.ended.notify_waiters();
    }
}

/// An admitted scrape: its slot and its in-flight registration.
struct Admitted {
    permit: ScrapePermit,
    flight: InFlight,
}

/// What an admission wait observed.
enum Step {
    /// A slot (`None`: the semaphore closed).
    Slot(Option<tokio::sync::OwnedSemaphorePermit>),
    /// An in-flight scrape ended: re-evaluate.
    Ended,
    /// No slot within the scrape timeout while nothing was in flight.
    Expired,
}

/// Single-flight refresh bookkeeping.
#[derive(Debug, Default)]
struct Refresh {
    /// Id of the latest started refresh (`0`: none yet).
    started: u64,
    /// A refresh is in progress.
    running: bool,
    /// Clock time the latest refresh started.
    last_start_ns: Option<u64>,
}

/// State shared with the background refresh tasks.
struct Inner {
    cfg: MetricsConfig,
    clock: Arc<dyn Clock>,
    sources: RwLock<Sources>,
    store: RwLock<Store>,
    refresh: Mutex<Refresh>,
    /// Engine-wide scrape slots (`max_concurrent_scrapes`).
    slots: Arc<Semaphore>,
    /// Admitted scrapes still in flight.
    flight: Arc<Flight>,
    /// Sources the running refresh has not dispatched yet, in order.
    pending: Mutex<VecDeque<Arc<dyn MetricsSource>>>,
    /// Bumped whenever a node scrape lands or a refresh ends.
    progress: watch::Sender<u64>,
    /// Completed refreshes.
    rounds: AtomicU64,
}

/// The built-in `metrics.k8s.io` engine.
pub struct MetricsApi {
    inner: Arc<Inner>,
}

impl core::fmt::Debug for MetricsApi {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MetricsApi")
            .field("cfg", &self.inner.cfg)
            .field("rounds", &self.inner.rounds.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for MetricsApi {
    fn default() -> Self {
        Self::new(MetricsConfig::default())
    }
}

/// Ends a refresh even when its task is cancelled or panics.
struct FinishGuard(Arc<Inner>);

impl Drop for FinishGuard {
    fn drop(&mut self) {
        let _done = self.0.rounds.fetch_add(1, Ordering::SeqCst);
        self.0
            .refresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .running = false;
        self.0.bump();
    }
}

impl Inner {
    fn sources(&self) -> Sources {
        Arc::clone(&self.sources.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn bump(&self) {
        self.progress.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn round_done(&self, id: u64) -> bool {
        self.rounds.load(Ordering::SeqCst) >= id
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, VecDeque<Arc<dyn MetricsSource>>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a refresh unless one is running (`(its id, false)`) or the
    /// last one started within `min_scrape_interval` and `force` is unset
    /// (`None`). A new refresh returns `(id, true)`. On-demand refreshes
    /// (not `force`d) apply the cold-start policy; forced ones
    /// ([`MetricsApi::scrape_now`], [`MetricsApi::run`]) scrape each node
    /// exactly once. `priority` (when still queued) is scraped first, also
    /// by a refresh already running. A clock earlier than the last start
    /// (the wall clock was corrected backwards) makes a refresh due.
    fn start_refresh(self: &Arc<Self>, force: bool, priority: Option<&str>) -> Option<(u64, bool)> {
        let mut st = self.refresh.lock().unwrap_or_else(PoisonError::into_inner);
        if st.running {
            let id = st.started;
            drop(st);
            if let Some(node) = priority {
                move_to_front(&mut self.pending(), node);
            }
            return Some((id, false));
        }
        let now = self.clock.now_unix_ns();
        let interval = ns_of(self.cfg.min_scrape_interval);
        let cached = st
            .last_start_ns
            .is_some_and(|t| now.checked_sub(t).is_some_and(|elapsed| elapsed < interval));
        if !force && cached {
            return None;
        }
        st.started += 1;
        st.running = true;
        st.last_start_ns = Some(now);
        let id = st.started;
        let sources = self.sources();
        {
            let mut q = self.pending();
            q.clear();
            q.extend(sources.iter().take(self.cfg.max_nodes).cloned());
            if let Some(node) = priority {
                move_to_front(&mut q, node);
            }
        }
        drop(st);
        let guard = FinishGuard(Arc::clone(self));
        drop(tokio::spawn(async move {
            Arc::clone(&guard.0).round(id, !force, sources).await;
            drop(guard);
        }));
        Some((id, true))
    }

    /// Takes a scrape slot. While any admitted scrape is in flight it
    /// waits for a slot or for such a scrape to end (each is bounded by its
    /// own `scrape_timeout`, so this never gives up on a slot about to be
    /// freed by a timed-out scrape). Only while none is in flight — every
    /// slot held by work that outlived its scrape — does a finite deadline
    /// (`scrape_timeout` from then) apply: `None` when it expires without a
    /// free slot while still nothing is in flight and no slot was freed or
    /// taken since it was armed (a freed slot handed to another waiter, e.g.
    /// a cold-start retry, re-arms it instead — even before that waiter ran).
    async fn admit(&self) -> Option<Admitted> {
        // When nothing was last seen in flight, and the admission count then.
        let mut idle_since: Option<(tokio::time::Instant, u64)> = None;
        loop {
            // Registered before `count` is read: an end in between wakes it.
            let mut ended = pin!(self.flight.ended.notified());
            let _registered = ended.as_mut().enable();
            let admissions = self.flight.admissions.load(Ordering::SeqCst);
            idle_since = if self.flight.count.load(Ordering::SeqCst) > 0 {
                None
            } else {
                Some(idle_since.unwrap_or_else(|| (tokio::time::Instant::now(), admissions)))
            };
            let deadline = idle_since.and_then(|(t, _)| t.checked_add(self.cfg.scrape_timeout));
            let mut acquire = pin!(Arc::clone(&self.slots).acquire_owned());
            let mut expiry = pin!(async move {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => core::future::pending::<()>().await,
                }
            });
            let step = core::future::poll_fn(|cx| {
                if let Poll::Ready(p) = acquire.as_mut().poll(cx) {
                    return Poll::Ready(Step::Slot(p.ok()));
                }
                if ended.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Step::Ended);
                }
                if expiry.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Step::Expired);
                }
                Poll::Pending
            })
            .await;
            match step {
                Step::Slot(Some(p)) => {
                    return Some(Admitted {
                        permit: ScrapePermit::new(p, Arc::clone(&self.flight.admissions)),
                        flight: InFlight::new(&self.flight),
                    });
                }
                Step::Slot(None) => return None,
                Step::Expired => {
                    let admissions = self.flight.admissions.load(Ordering::SeqCst);
                    if self.flight.count.load(Ordering::SeqCst) == 0
                        && idle_since.is_some_and(|(_, armed)| armed == admissions)
                    {
                        return None;
                    }
                    // Overtaken: wait for that scrape, then a fresh timer.
                    idle_since = None;
                }
                Step::Ended => {}
            }
        }
    }

    /// Waits until refresh `id` ended.
    async fn wait_round(&self, id: u64) {
        let mut rx = self.progress.subscribe();
        while !self.round_done(id) {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// One refresh: every queued source (up to `max_nodes`, the queue
    /// [`Self::start_refresh`] built), at most `max_concurrent_scrapes`
    /// scrapes in flight engine-wide, each ingested as it lands.
    async fn round(self: Arc<Self>, id: u64, cold_sample: bool, sources: Sources) {
        let live: BTreeSet<&str> = sources
            .iter()
            .take(self.cfg.max_nodes)
            .map(|s| s.node_name())
            .collect();
        self.store
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .retain_nodes(|n| live.contains(n));
        let mut set = tokio::task::JoinSet::new();
        while !self.pending().is_empty() {
            // The slot is taken before the scrape task exists (never more
            // than `max_concurrent_scrapes` scrapes or parsed expositions at
            // once), and the node is picked only then, so a request that
            // prioritizes a node meanwhile still moves it ahead.
            let admitted = self.admit().await;
            let Some(s) = self.pending().pop_front() else {
                break;
            };
            let Some(admitted) = admitted else {
                let mut rest = vec![s];
                rest.extend(self.pending().drain(..));
                self.fail_unadmitted(&rest, id);
                break;
            };
            while set.try_join_next().is_some() {}
            let inner = Arc::clone(&self);
            // PERF-ALLOW(spawn-in-loop): one task per node scrape, bounded by the scrape slots.
            set.spawn(async move {
                inner
                    .scrape_node(s.as_ref(), id, cold_sample, admitted)
                    .await;
            });
        }
        while set.join_next().await.is_some() {}
    }

    /// Settles `sources` for refresh `id` as failed: with no scrape in
    /// flight, no slot freed up within the scrape timeout (work outliving
    /// its scrape holds them all), so the refresh ends instead of queueing
    /// behind it.
    #[cold]
    #[inline(never)]
    fn fail_unadmitted(&self, sources: &[Arc<dyn MetricsSource>], id: u64) {
        let mut store = self.store.write().unwrap_or_else(PoisonError::into_inner);
        for s in sources {
            store.scrape_failed(s.node_name(), NO_SLOT.to_owned());
            store.settle(s.node_name(), id);
        }
        drop(store);
        self.bump();
    }

    /// Scrapes one node (twice on a cold start with [`ColdStart::Sample`]
    /// when `cold_sample`) and marks it settled for refresh `id`. The slot
    /// is released during the cold-start delay (other nodes scrape
    /// meanwhile) and taken again for the second reading.
    async fn scrape_node(
        &self,
        s: &dyn MetricsSource,
        id: u64,
        cold_sample: bool,
        admitted: Admitted,
    ) {
        let node = s.node_name();
        self.scrape_once(s, admitted).await;
        if let (true, ColdStart::Sample(delay)) = (cold_sample, self.cfg.cold_start) {
            let rateless = self
                .store
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .node_without_rate(node, self.clock.now_unix_ns(), ns_of(self.cfg.max_window));
            if rateless {
                let delay = delay.clamp(Duration::from_millis(10), Duration::from_secs(5));
                self.clock.sleep(delay).await;
                match self.admit().await {
                    Some(admitted) => self.scrape_once(s, admitted).await,
                    None => self
                        .store
                        .write()
                        .unwrap_or_else(PoisonError::into_inner)
                        .scrape_failed(node, NO_SLOT.to_owned()),
                }
            }
        }
        self.store
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .settle(node, id);
        self.bump();
    }

    /// One scrape, ingested at once; the readings are stamped with the
    /// midpoint of the scrape unless the exposition carries its own
    /// timestamps.
    /// The slot is handed to the source, which holds it until its work
    /// really ended (even past the timeout); the scrape stops counting as in
    /// flight once its future ended (completed or dropped on timeout).
    async fn scrape_once(&self, s: &dyn MetricsSource, admitted: Admitted) {
        let Admitted { permit, flight } = admitted;
        let t0 = self.clock.now_unix_ns();
        let scrape = s.scrape_with_permit(permit);
        let r = match tokio::time::timeout(self.cfg.scrape_timeout, scrape).await {
            Ok(r) => r,
            Err(_elapsed) => Err(err_cold(
                ErrorKind::Scrape,
                format!("scraping node {} timed out", s.node_name()),
            )),
        };
        // The scrape future (and with it a slot it held) is gone.
        drop(flight);
        let t1 = self.clock.now_unix_ns().max(t0);
        let ts = t0 + (t1 - t0) / 2;
        // Pre-validate pod completeness and timestamp skew outside the global
        // store write lock so scrape validation never blocks concurrent readers.
        let prepared = r.map(|sample| PreparedScrape::from_sample(sample, ts));
        let mut store = self.store.write().unwrap_or_else(PoisonError::into_inner);
        match prepared {
            Ok(prepared) => {
                let _ingested = store.ingest_prepared(
                    s.node_name(),
                    ts,
                    &prepared,
                    self.cfg.limits.max_containers,
                );
            }
            Err(e) => store.scrape_failed(s.node_name(), e.message().to_owned()),
        }
        drop(store);
        self.bump();
    }
}

impl MetricsApi {
    /// An engine without sources, on the system clock.
    #[must_use]
    pub fn new(cfg: MetricsConfig) -> Self {
        let slots = cfg.max_concurrent_scrapes.clamp(1, Semaphore::MAX_PERMITS);
        Self {
            inner: Arc::new(Inner {
                cfg,
                clock: Arc::new(SystemClock),
                sources: RwLock::new(Arc::from(Vec::new())),
                store: RwLock::new(Store::default()),
                refresh: Mutex::new(Refresh::default()),
                slots: Arc::new(Semaphore::new(slots)),
                flight: Arc::new(Flight::default()),
                pending: Mutex::new(VecDeque::new()),
                progress: watch::Sender::new(0),
                rounds: AtomicU64::new(0),
            }),
        }
    }

    /// Replaces the clock (a builder step: it has no effect once a refresh
    /// task holds the engine).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.clock = clock;
        }
        self
    }

    /// Adds a source.
    #[must_use]
    pub fn with_source(self, source: Arc<dyn MetricsSource>) -> Self {
        let mut v: Vec<Arc<dyn MetricsSource>> = self.inner.sources().iter().cloned().collect();
        v.push(source);
        self.set_sources(v);
        self
    }

    /// Replaces the sources (nodes no longer covered are pruned on the next
    /// refresh).
    pub fn set_sources(&self, sources: Vec<Arc<dyn MetricsSource>>) {
        *self
            .inner
            .sources
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::from(sources);
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &MetricsConfig {
        &self.inner.cfg
    }

    /// The clock.
    #[must_use]
    pub fn now_unix_ns(&self) -> u64 {
        self.inner.clock.now_unix_ns()
    }

    /// Completed refreshes.
    #[must_use]
    pub fn scrape_rounds(&self) -> u64 {
        self.inner.rounds.load(Ordering::SeqCst)
    }

    /// The last scrape error per node.
    #[must_use]
    pub fn scrape_errors(&self) -> BTreeMap<String, String> {
        self.inner
            .store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .errors()
    }

    /// `(nodes, container series)` held in memory.
    #[must_use]
    pub fn tracked(&self) -> (usize, usize) {
        self.inner
            .store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .tracked()
    }

    /// [`Self::ensure_fresh_for`] a node list ([`Want::NodeList`]).
    pub async fn ensure_fresh(&self) {
        self.ensure_fresh_for(Want::NodeList).await;
    }

    /// Starts a refresh when the cache expired and, only when the store has
    /// no usable sample for `want`, waits (bounded) for it — see the
    /// module's sampling policy. Never waits on a warm store.
    pub async fn ensure_fresh_for(&self, want: Want<'_>) {
        let mut rx = self.inner.progress.subscribe();
        let Some((id, _new)) = self.inner.start_refresh(false, want.node()) else {
            return;
        };
        if self.usable(want) {
            return;
        }
        let wait = async {
            while !(self.inner.round_done(id) || self.settled_for(want, id)) {
                if rx.changed().await.is_err() {
                    return;
                }
            }
        };
        let _in_time = tokio::time::timeout(self.inner.cfg.max_request_wait, wait).await;
    }

    /// Whether the store already answers `want` without waiting.
    fn usable(&self, want: Want<'_>) -> bool {
        self.read(|s, now, w| match want {
            Want::NodeList => s.any_node_rate(now, w),
            Want::Node(name) => s.node(name, now, w).is_some(),
            Want::PodList { namespace } => {
                s.any_warm_scrape(now, w) || !s.pods(namespace, None, now, w).is_empty()
            }
            Want::Pod {
                namespace,
                name,
                node_name: Some(node),
            } => s.pod_on_node(node, namespace, name, now, w).is_some(),
            Want::Pod {
                namespace,
                name,
                node_name: None,
            } => !s.pods(Some(namespace), Some(name), now, w).is_empty(),
        })
    }

    /// Whether `node` finished refresh `id` (or no source scrapes it).
    fn node_settled(&self, node: &str, id: u64) -> bool {
        let scraped = self
            .inner
            .sources()
            .iter()
            .take(self.inner.cfg.max_nodes)
            .any(|s| s.node_name() == node);
        !scraped || self.read(|s, _, _| s.settled(node, id))
    }

    /// Whether a cold `want` may stop waiting for refresh `id` early.
    fn settled_for(&self, want: Want<'_>, id: u64) -> bool {
        match want {
            Want::NodeList | Want::PodList { .. } => false,
            Want::Node(name) => self.node_settled(name, id),
            Want::Pod {
                namespace,
                name,
                node_name: Some(node),
            } => {
                self.pod_metrics_on_node(namespace, name, node).is_some()
                    || self.node_settled(node, id)
            }
            Want::Pod {
                namespace,
                name,
                node_name: None,
            } => self.pod(namespace, name).is_some(),
        }
    }

    /// Scrapes every source once, now (ignores the cache interval and the
    /// cold-start policy; waits for a refresh already running first).
    pub async fn scrape_now(&self) {
        loop {
            let Some((id, new)) = self.inner.start_refresh(true, None) else {
                return;
            };
            self.inner.wait_round(id).await;
            if new {
                return;
            }
        }
    }

    /// Waits for the refresh in progress, if any.
    pub async fn wait_for_refresh(&self) {
        let (running, id) = {
            let st = self
                .inner
                .refresh
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (st.running, st.started)
        };
        if running {
            self.inner.wait_round(id).await;
        }
    }

    /// Keeps the store warm: one refresh every `interval` until `stop`
    /// completes (metrics-server's fixed resolution).
    pub async fn run(
        self: Arc<Self>,
        interval: Duration,
        stop: impl core::future::Future<Output = ()> + Send,
    ) {
        let mut stop = Box::pin(stop);
        loop {
            self.scrape_now().await;
            if tokio::time::timeout(interval, &mut stop).await.is_ok() {
                return;
            }
        }
    }

    fn read<T>(&self, f: impl FnOnce(&Store, u64, u64) -> T) -> T {
        let store = self
            .inner
            .store
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        f(
            &store,
            self.inner.clock.now_unix_ns(),
            ns_of(self.inner.cfg.max_window),
        )
    }

    /// One node's usage (no scraping).
    #[must_use]
    pub fn node(&self, name: &str) -> Option<NodeUsage> {
        self.read(|s, now, w| s.node(name, now, w))
    }

    /// Every node with a rate (no scraping).
    #[must_use]
    pub fn nodes(&self) -> Vec<NodeUsage> {
        self.read(Store::nodes)
    }

    /// One pod's usage (no scraping).
    #[must_use]
    pub fn pod(&self, namespace: &str, name: &str) -> Option<PodUsage> {
        self.read(|s, now, w| s.pods(Some(namespace), Some(name), now, w))
            .into_iter()
            .next()
    }

    /// One pod's usage as reported by `node_name` (the pod's
    /// `spec.nodeName`) only — never a reading of the same `(namespace,
    /// name)` cached on another node (no scraping).
    #[must_use]
    pub fn pod_metrics_on_node(
        &self,
        namespace: &str,
        name: &str,
        node_name: &str,
    ) -> Option<PodUsage> {
        self.read(|s, now, w| s.pod_on_node(node_name, namespace, name, now, w))
    }

    /// Pods of `namespace` (`None`: all) with a rate (no scraping).
    #[must_use]
    pub fn pods(&self, namespace: Option<&str>) -> Vec<PodUsage> {
        self.read(|s, now, w| s.pods(namespace, None, now, w))
    }

    /// Nodes to report (see [`select_nodes`]).
    #[must_use]
    pub fn select_nodes(
        &self,
        inventory: Option<&[ObjectInfo]>,
        sel: &Selector,
    ) -> Vec<Labeled<NodeUsage>> {
        select_nodes(self.nodes(), inventory, sel)
    }

    /// Pods of `namespace` to report (see [`select_pods`]).
    #[must_use]
    pub fn select_pods(
        &self,
        namespace: Option<&str>,
        inventory: Option<&[ObjectInfo]>,
        sel: &Selector,
    ) -> Vec<Labeled<PodUsage>> {
        select_pods(self.pods(namespace), inventory, sel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Polls `fut` exactly once with the test task's context.
    async fn poll_once<F: core::future::Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
        core::future::poll_fn(|cx| Poll::Ready(core::pin::Pin::new(&mut *fut).poll(cx))).await
    }

    /// Astra R5 P1: a detached (timed-out) scrape frees the only slot just
    /// before the dispatcher's idle timer expires; the semaphore hands it to
    /// the queued cold retry, but the dispatcher is polled past its expiry
    /// before the woken retry runs (`count == 0`, retry not admitted yet).
    /// The freed permit already bumped the admission generation, so the
    /// dispatcher re-arms instead of returning `None` (which would drain
    /// every healthy queued node). Every poll is driven by hand on paused
    /// time: deterministic.
    #[tokio::test(start_paused = true)]
    async fn slot_freed_to_an_unpolled_retry_rearms_the_idle_timer() {
        const TIMEOUT: Duration = Duration::from_secs(10);
        let api = MetricsApi::new(MetricsConfig {
            max_concurrent_scrapes: 1,
            scrape_timeout: TIMEOUT,
            ..MetricsConfig::default()
        });
        let inner = &api.inner;
        // A scrape whose future timed out while its work keeps the slot.
        let Admitted { permit, flight } = inner.admit().await.unwrap();
        drop(flight);
        assert_eq!(inner.flight.count.load(Ordering::SeqCst), 0);
        // The cold retry queues for the slot first, then the dispatcher;
        // both arm their idle timers now.
        let mut retry = Box::pin(inner.admit());
        let mut dispatcher = Box::pin(inner.admit());
        assert!(poll_once(&mut retry).await.is_pending());
        assert!(poll_once(&mut dispatcher).await.is_pending());
        // Just before expiry the detached work ends: the slot goes to the
        // retry (FIFO), which is woken but not polled.
        tokio::time::advance(TIMEOUT - Duration::from_millis(1)).await;
        drop(permit);
        assert_eq!(inner.slots.available_permits(), 0, "slot not handed on");
        // Past the dispatcher's expiry, polled ahead of the woken retry.
        tokio::time::advance(Duration::from_millis(2)).await;
        assert!(
            poll_once(&mut dispatcher).await.is_pending(),
            "idle timer expired on a slot freed to an unpolled retry"
        );
        // The retry now runs, scrapes and ends: the dispatcher admits next.
        let admitted = match poll_once(&mut retry).await {
            Poll::Ready(a) => a.unwrap(),
            Poll::Pending => panic!("retry not admitted"),
        };
        assert!(poll_once(&mut dispatcher).await.is_pending());
        drop(admitted);
        let admitted = match poll_once(&mut dispatcher).await {
            Poll::Ready(a) => a,
            Poll::Pending => panic!("dispatcher not admitted"),
        };
        assert!(admitted.is_some(), "dispatcher drained");
    }
}
