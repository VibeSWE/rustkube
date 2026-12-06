//! Pluggable metric sources (one per node) and the clock.

use core::future::Future;
use core::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::OwnedSemaphorePermit;

use crate::error::{ErrorKind, Result, err_cold};
use crate::prom::{ParseLimits, ResourceSample, parse_resource_metrics};

/// A boxed, `Send` future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Wall clock + sleeping (injectable for deterministic tests).
pub trait Clock: Send + Sync + 'static {
    /// Now, as Unix nanoseconds.
    fn now_unix_ns(&self) -> u64;
    /// Completes after `d`.
    fn sleep(&self, d: Duration) -> BoxFuture<'static, ()>;
}

/// [`SystemTime`] + `tokio::time::sleep`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_ns(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
    }

    fn sleep(&self, d: Duration) -> BoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(d))
    }
}

/// A manual clock: [`Clock::sleep`] advances it instantly.
#[derive(Debug, Default)]
pub struct ManualClock {
    now: AtomicU64,
}

impl ManualClock {
    /// A clock at `unix_ns`.
    #[must_use]
    pub fn at(unix_ns: u64) -> Arc<Self> {
        Arc::new(Self {
            now: AtomicU64::new(unix_ns),
        })
    }

    /// Moves the clock forward.
    pub fn advance(&self, d: Duration) {
        let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        let _prev = self.now.fetch_add(ns, Ordering::SeqCst);
    }

    /// Sets the clock to `unix_ns` (may move it backwards, like an NTP
    /// step correction of the wall clock).
    pub fn set(&self, unix_ns: u64) {
        self.now.store(unix_ns, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix_ns(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn sleep(&self, d: Duration) -> BoxFuture<'static, ()> {
        self.advance(d);
        Box::pin(core::future::ready(()))
    }
}

/// One of the engine-wide [`crate::MetricsConfig::max_concurrent_scrapes`]
/// scrape slots. Whoever holds it is a scrape in flight: the slot is free
/// again only when it is dropped.
#[derive(Debug)]
#[must_use = "dropping the permit frees the scrape slot"]
pub struct ScrapePermit {
    /// Held only for its `Drop` (which frees the slot).
    _slot: OwnedSemaphorePermit,
    /// The engine's admission generation, bumped in [`Drop`] before
    /// `_slot` (a field, dropped after `drop` returns) hands the slot on.
    generation: Arc<AtomicU64>,
}

impl ScrapePermit {
    pub(crate) const fn new(slot: OwnedSemaphorePermit, generation: Arc<AtomicU64>) -> Self {
        Self {
            _slot: slot,
            generation,
        }
    }
}

/// Astra R5 P1: an idle admission timer armed before this slot was freed
/// sees the generation change and re-arms, even if it is polled before the
/// waiter the slot went to (which has not counted itself in flight yet).
impl Drop for ScrapePermit {
    fn drop(&mut self) {
        let _gen = self.generation.fetch_add(1, Ordering::SeqCst);
    }
}

/// One node's `/metrics/resource`.
pub trait MetricsSource: Send + Sync + 'static {
    /// The node the readings belong to.
    fn node_name(&self) -> &str;
    /// Scrapes once.
    fn scrape(&self) -> BoxFuture<'_, Result<ResourceSample>>;
    /// Scrapes once while holding the engine's scrape slot `permit`. The
    /// engine drops the returned future when the scrape times out, so a
    /// source whose work can outlive its future (a blocking thread) must
    /// move `permit` into that work and release it only when the work
    /// actually ends. The default holds it for the future's lifetime
    /// (right for cancellable async I/O).
    fn scrape_with_permit(&self, permit: ScrapePermit) -> BoxFuture<'_, Result<ResourceSample>> {
        let fut = self.scrape();
        Box::pin(async move {
            let r = fut.await;
            drop(permit);
            r
        })
    }
}

/// An in-process source: a closure returning the kubelet's Prometheus
/// exposition — e.g. `rk_kubelet_streaming::stats::encode` over a
/// `CgroupV2StatsSource` on the same host, so local and remote nodes share
/// one parser and one set of cgroup v2 semantics. The closure runs on the
/// blocking pool (cgroup / procfs reads); under [`crate::MetricsApi`] it
/// keeps its scrape slot until the closure returns, even after the scrape
/// timed out, so slow closures never exceed
/// [`crate::MetricsConfig::max_concurrent_scrapes`].
pub struct TextSource<F> {
    node: String,
    limits: ParseLimits,
    render: Arc<F>,
}

impl<F> core::fmt::Debug for TextSource<F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TextSource")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl<F> TextSource<F>
where
    F: Fn() -> String + Send + Sync + 'static,
{
    /// A source for `node` rendering through `render`.
    #[must_use]
    pub fn new(node: impl Into<String>, render: F) -> Self {
        Self {
            node: node.into(),
            limits: ParseLimits::default(),
            render: Arc::new(render),
        }
    }

    /// Overrides the parse limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: ParseLimits) -> Self {
        self.limits = limits;
        self
    }
}

impl<F> MetricsSource for TextSource<F>
where
    F: Fn() -> String + Send + Sync + 'static,
{
    fn node_name(&self) -> &str {
        &self.node
    }

    fn scrape(&self) -> BoxFuture<'_, Result<ResourceSample>> {
        self.render_parse(None)
    }

    fn scrape_with_permit(&self, permit: ScrapePermit) -> BoxFuture<'_, Result<ResourceSample>> {
        self.render_parse(Some(permit))
    }
}

impl<F> TextSource<F>
where
    F: Fn() -> String + Send + Sync + 'static,
{
    /// Renders and parses on the blocking pool; `permit` moves into the
    /// blocking closure and is released only when `render` *and* the parse
    /// of its exposition returned (dropping the returned future cannot stop
    /// the thread, so it must not free the slot, and a second render never
    /// starts while this exposition is still being parsed).
    fn render_parse(&self, permit: Option<ScrapePermit>) -> BoxFuture<'_, Result<ResourceSample>> {
        blocking_scrape(
            Arc::clone(&self.render),
            self.limits,
            permit,
            parse_resource_metrics,
        )
    }
}

/// [`TextSource`]'s blocking scrape with the parser injectable (tests).
fn blocking_scrape<F, P>(
    render: Arc<F>,
    limits: ParseLimits,
    permit: Option<ScrapePermit>,
    parse: P,
) -> BoxFuture<'static, Result<ResourceSample>>
where
    F: Fn() -> String + Send + Sync + 'static,
    P: FnOnce(&[u8], &ParseLimits) -> Result<ResourceSample> + Send + 'static,
{
    Box::pin(async move {
        tokio::task::spawn_blocking(move || {
            let text = render();
            let sample = parse(text.as_bytes(), &limits);
            drop(text);
            drop(permit);
            sample
        })
        .await
        .map_err(|e| err_cold(ErrorKind::Scrape, format!("render task failed: {e}")))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Semaphore;

    /// Astra R3 P1-4: the scrape slot is still held while the exposition is
    /// parsed, and freed once the parse returned.
    #[tokio::test]
    async fn text_source_holds_its_permit_until_the_parse_returned() {
        let slots = Arc::new(Semaphore::new(1));
        let permit = ScrapePermit::new(
            Arc::clone(&slots).acquire_owned().await.unwrap(),
            Arc::default(),
        );
        let probe = Arc::clone(&slots);
        let render = Arc::new(|| {
            "node_cpu_usage_seconds_total 1\nnode_memory_working_set_bytes 2\n".to_owned()
        });
        let parse = move |text: &[u8], limits: &ParseLimits| {
            assert_eq!(
                probe.available_permits(),
                0,
                "scrape slot freed before the exposition was parsed"
            );
            parse_resource_metrics(text, limits)
        };
        let sample = blocking_scrape(render, ParseLimits::default(), Some(permit), parse)
            .await
            .unwrap();
        assert_eq!(sample.node.memory_bytes, Some(2));
        assert_eq!(slots.available_permits(), 1, "slot freed after the parse");
    }
}
