//! The per-node layer-2 speaker (`--lb-mode=l2`).
//!
//! Every [`TICK`] it recomputes what THIS node announces
//! ([`rk_lb::announce::targets`]: the controller's per-address choice,
//! re-checked against the Service status, the pools and ownership) and
//! hands it to the [`Responder`], which answers ARP / neighbor
//! solicitations for exactly that set and announces newly taken addresses.
//!
//! **Self-fencing.** The controller moves an address away from a node whose
//! lease stops advancing. A node that cannot reach the API server would
//! otherwise keep answering for it after the move (two nodes answering the
//! same address). So the speaker reads its own node Lease every [`TICK`]
//! (each read bounded by [`TICK`]: a stalled connection counts as no
//! progress) and goes quiet once it has not seen the lease change for half
//! the failover timeout: before the controller (which waits the whole
//! timeout) can have moved anything. It starts quiet and only answers after
//! it has seen the lease advance once, so a stale lease read at startup
//! never makes it speak. It resumes when the lease advances again.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use rk_api_coordination::Lease;
use rk_api_core::Service;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};
use rk_controller_manager::Kube;
use rk_informer::{InformerConfig, SharedInformerFactory, ShutdownSignal};
use rk_lb::PoolSet;
use rk_lb::responder::Responder;
use rk_lb::svc::FINALIZER;

use crate::log;

/// How often the speaker re-plans and reads its lease.
pub(crate) const TICK: Duration = rk_lb::mode::SPEAKER_TICK;
/// Node Lease namespace.
const LEASE_NAMESPACE: &str = "kube-node-lease";

/// Speaker settings.
#[derive(Clone, Debug)]
pub struct SpeakerConfig {
    /// This node.
    pub node_name: String,
    /// The pools (an address outside them is never answered for).
    pub pools: PoolSet,
    /// Where to answer (`None`: the interface routing to the first pool).
    pub interface: Option<String>,
    /// `--lb-failover-timeout`.
    pub failover_timeout: Duration,
}

/// Fence state: when the node's own lease was last seen to change.
struct Fence {
    /// The last lease marker read (`renewTime`).
    marker: Option<String>,
    /// When the marker last changed; `None` until a change was seen (the
    /// first read only sets the baseline).
    changed_at: Option<Instant>,
    quiet: bool,
}

impl Fence {
    /// Quiet until the lease is seen to advance.
    const fn new() -> Self {
        Self {
            marker: None,
            changed_at: None,
            quiet: true,
        }
    }

    fn observe(&mut self, marker: Option<String>, now: Instant) {
        if marker.is_some() && marker != self.marker {
            if self.marker.is_some() {
                self.changed_at = Some(now);
            }
            self.marker = marker;
        }
    }

    fn fenced(&self, now: Instant, window: Duration) -> bool {
        self.changed_at
            .is_none_or(|t| now.saturating_duration_since(t) > window)
    }

    /// Records the latest lease marker and returns whether the speaker must
    /// stay quiet, logging each fenced/unfenced transition once.
    fn update(&mut self, marker: Option<String>, now: Instant, window: Duration) -> bool {
        self.observe(marker, now);
        let quiet = self.fenced(now, window);
        if quiet != self.quiet {
            self.quiet = quiet;
            if quiet {
                log::warn(
                    "lb-speaker",
                    "fenced",
                    format!(
                        "node lease unchanged for over {}ms: not answering for any address \
                         until it advances (another node takes them over)",
                        window.as_millis()
                    ),
                );
            } else {
                log::info("lb-speaker", "unfenced", "node lease advancing again");
            }
        }
        quiet
    }
}

/// Waits at most `limit` for one lease read; a read that fails or does not
/// finish in time is `None` (no progress), so a stalled API connection
/// cannot hold the fence open.
async fn lease_marker<F>(read: F, limit: Duration) -> Option<String>
where
    F: Future<Output = Option<String>>,
{
    tokio::time::timeout(limit, read).await.ok().flatten()
}

/// Strips unread metadata and spec fields from cached `v1/Service` objects in
/// the L2 speaker. It keeps what [`rk_lb::announce::targets_of`] reads: the
/// class, `annotations` (the announcing node), `status.loadBalancer` (the
/// addresses) and RustKube's own finalizer, without which the speaker takes
/// every Service for someone else's and answers for nothing.
fn strip_service_for_lb(svc: &mut Kube<Service>) {
    let s = &mut svc.0;
    s.metadata.managed_fields = Vec::new();
    s.metadata.labels = None;
    s.metadata.owner_references = Vec::new();
    s.metadata.finalizers.retain(|f| f == FINALIZER);
    s.metadata.finalizers.shrink_to_fit();
    s.spec.selector = None;
    s.spec.cluster_ip.clear();
    s.spec.cluster_ips.clear();
    s.spec.ports.clear();
}

/// Runs the speaker until `shutdown`; the responder stops (answers
/// nothing) on return.
pub async fn run_speaker<C>(
    client: C,
    request: RequestContext,
    cfg: SpeakerConfig,
    ready: tokio::sync::watch::Sender<bool>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + 'static,
{
    let Some(ifname) = super::speaker_interface(cfg.interface.as_deref(), &cfg.pools) else {
        log::error(
            "lb-speaker",
            "no_interface",
            "no route to the first --lb-pool address; set --lb-interface to the LAN interface \
             the pools belong to",
        );
        return;
    };
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::default()
            .with_request_context(request.clone())
            .with_strip_managed_fields(true),
    );
    let services = match factory.informer_with_transform::<Kube<Service>>(
        InformerConfig::default()
            .with_request_context(request.clone())
            .with_strip_managed_fields(true),
        std::sync::Arc::new(strip_service_for_lb),
    ) {
        Ok(i) => i,
        Err(e) => {
            log::error("lb-speaker", "informer_failed", e.to_string());
            return;
        }
    };
    let handle = match factory.start() {
        Ok(h) => h,
        Err(e) => {
            log::error("lb-speaker", "informer_failed", e.to_string());
            return;
        }
    };
    let responder = match Responder::start(&ifname) {
        Ok(r) => r,
        Err(e) => {
            log::error(
                "lb-speaker",
                "start_failed",
                format!(
                    "interface={} error={} (needs CAP_NET_RAW; check --lb-interface)",
                    log::quote_value(&ifname),
                    log::quote_value(&e.to_string())
                ),
            );
            handle.shutdown();
            return;
        }
    };
    log::info(
        "lb-speaker",
        "started",
        format!(
            "node={} interface={} mac={}",
            log::quote_value(&cfg.node_name),
            log::quote_value(&ifname),
            rk_lb::wire::mac_string(responder.mac())
        ),
    );
    let lister = services.lister();
    let window = rk_lb::mode::speaker_quiet_window(cfg.failover_timeout);
    let mut fence = Fence::new();
    let mut current: BTreeSet<IpAddr> = BTreeSet::new();
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(TICK) => {}
        }
        let read = async {
            client
                .get_typed::<Kube<Lease>>(
                    &request,
                    NamespaceScope::namespaced(LEASE_NAMESPACE.to_owned()),
                    &cfg.node_name,
                    &GetOptions::default(),
                )
                .await
                .ok()
                .and_then(|l| l.spec.renew_time.as_ref().map(ToString::to_string))
        };
        let lease = lease_marker(read, TICK).await;
        let quiet = fence.update(lease, Instant::now(), window);
        let active = !quiet && factory.all_synced();
        ready.send_replace(active);
        let want = if !active {
            BTreeSet::new()
        } else {
            let all = lister.list_all();
            rk_lb::announce::targets(all.iter().map(|s| &***s), &cfg.node_name, &cfg.pools)
        };
        if want != current {
            let added = responder.set(want.clone());
            for ip in &added {
                log::info(
                    "lb-speaker",
                    "announce",
                    format!("ip={ip} node={}", log::quote_value(&cfg.node_name)),
                );
            }
            for ip in current.difference(&want) {
                log::info("lb-speaker", "withdraw", format!("ip={ip}"));
            }
            current = want;
        }
    }
    drop(ready);
    responder.stop();
    handle.shutdown();
    log::info("lb-speaker", "stopped", String::new());
}

#[cfg(test)]
mod tests {
    use rk_api_core::LoadBalancerIngress;
    use rk_lb::svc::ANNOTATION_ANNOUNCED_BY;

    use super::*;

    /// The cached Service must announce exactly what the full one does.
    #[test]
    fn a_stripped_service_is_still_announced_by_its_node() {
        let pools = PoolSet::parse_flags(&["default=10.9.0.10-10.9.0.11".to_owned()], false)
            .expect("valid pool");
        let mut svc = Kube::new(Service::default());
        let s = &mut svc.0;
        "LoadBalancer".clone_into(&mut s.spec.type_);
        s.metadata.finalizers = vec!["example.com/other".to_owned(), FINALIZER.to_owned()];
        s.metadata.annotations = Some(std::collections::BTreeMap::from([(
            ANNOTATION_ANNOUNCED_BY.to_owned(),
            "10.9.0.10=node-a".to_owned(),
        )]));
        s.status.load_balancer.ingress.push(LoadBalancerIngress {
            ip: "10.9.0.10".to_owned(),
            ..LoadBalancerIngress::default()
        });
        let ip: IpAddr = "10.9.0.10".parse().expect("valid address");
        let targets =
            |svc: &Kube<Service>, node: &str| rk_lb::announce::targets([&**svc], node, &pools);
        assert_eq!(targets(&svc, "node-a"), BTreeSet::from([ip]));

        strip_service_for_lb(&mut svc);
        assert_eq!(svc.metadata.finalizers, [FINALIZER]);
        assert_eq!(targets(&svc, "node-a"), BTreeSet::from([ip]));
        assert_eq!(targets(&svc, "node-b"), BTreeSet::new());
    }

    #[test]
    fn fence_starts_quiet_until_the_lease_advances() {
        let t0 = Instant::now();
        let w = Duration::from_secs(5);
        let mut f = Fence::new();
        assert!(f.fenced(t0, w));
        // The first read is only a baseline: a stale lease never unfences.
        f.observe(Some("stale".to_owned()), t0);
        assert!(f.fenced(t0 + Duration::from_secs(1), w));
        f.observe(None, t0 + Duration::from_secs(2));
        assert!(f.fenced(t0 + Duration::from_secs(2), w));
        f.observe(Some("next".to_owned()), t0 + Duration::from_secs(3));
        assert!(!f.fenced(t0 + Duration::from_secs(3), w));
    }

    #[test]
    fn fence_trips_after_the_window_and_clears_on_change() {
        let t0 = Instant::now();
        let w = Duration::from_secs(5);
        let mut f = Fence::new();
        f.observe(Some("z".to_owned()), t0);
        f.observe(Some("a".to_owned()), t0);
        assert!(!f.fenced(t0 + Duration::from_secs(4), w));
        // The same marker (or a failed read) does not count as progress.
        f.observe(Some("a".to_owned()), t0 + Duration::from_secs(4));
        f.observe(None, t0 + Duration::from_secs(5));
        assert!(f.fenced(t0 + Duration::from_secs(6), w));
        f.observe(Some("b".to_owned()), t0 + Duration::from_secs(6));
        assert!(!f.fenced(t0 + Duration::from_secs(7), w));
    }

    /// audit2 P2: a lease read that never answers (stalled API connection)
    /// must count as no progress within one [`TICK`], so the fence trips
    /// after its window instead of the speaker answering on.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_lease_read_is_no_progress_and_fences() {
        let bounded = tokio::time::timeout(
            TICK * 4,
            lease_marker(std::future::pending::<Option<String>>(), TICK),
        )
        .await;
        assert_eq!(bounded, Ok(None), "the lease read must give up after TICK");
        assert_eq!(
            lease_marker(std::future::ready(Some("r".to_owned())), TICK).await,
            Some("r".to_owned())
        );

        let w = TICK * 2;
        let mut f = Fence::new();
        let t0 = Instant::now();
        f.observe(Some("a".to_owned()), t0);
        f.observe(Some("b".to_owned()), t0);
        assert!(!f.fenced(t0, w));
        let mut now = t0;
        for _ in 0..3 {
            let m = lease_marker(std::future::pending::<Option<String>>(), TICK).await;
            now += TICK;
            f.observe(m, now);
        }
        assert!(
            f.fenced(now, w),
            "stalled reads past the window fence the speaker"
        );
    }
}
