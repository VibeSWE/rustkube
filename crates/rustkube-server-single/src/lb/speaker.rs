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
//! and goes quiet once it has not seen the lease change for half the
//! failover timeout: before the controller (which waits the whole timeout)
//! can have moved anything. It resumes when the lease advances again.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use rk_api_coordination::Lease;
use rk_api_core::Service;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};
use rk_controller_manager::Kube;
use rk_informer::{InformerConfig, SharedInformerFactory, ShutdownSignal};
use rk_lb::PoolSet;
use rk_lb::responder::Responder;

use crate::log;

/// How often the speaker re-plans and reads its lease.
pub(crate) const TICK: Duration = Duration::from_millis(500);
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
    marker: Option<String>,
    changed_at: Instant,
    quiet: bool,
}

impl Fence {
    fn observe(&mut self, marker: Option<String>, now: Instant) {
        if marker.is_some() && marker != self.marker {
            self.marker = marker;
            self.changed_at = now;
        }
    }

    fn fenced(&self, now: Instant, window: Duration) -> bool {
        now.saturating_duration_since(self.changed_at) > window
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

/// Runs the speaker until `shutdown`; the responder stops (answers
/// nothing) on return.
pub async fn run_speaker<C>(
    client: C,
    request: RequestContext,
    cfg: SpeakerConfig,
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
        InformerConfig::default().with_request_context(request.clone()),
    );
    let services = match factory.informer::<Kube<Service>>() {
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
    let window = cfg.failover_timeout / 2;
    let mut fence = Fence {
        marker: None,
        changed_at: Instant::now(),
        quiet: false,
    };
    let mut current: BTreeSet<IpAddr> = BTreeSet::new();
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(TICK) => {}
        }
        let lease = client
            .get_typed::<Kube<Lease>>(
                &request,
                NamespaceScope::namespaced(LEASE_NAMESPACE.to_owned()),
                &cfg.node_name,
                &GetOptions::default(),
            )
            .await
            .ok()
            .and_then(|l| l.spec.renew_time.as_ref().map(ToString::to_string));
        let quiet = fence.update(lease, Instant::now(), window);
        let want = if quiet || !factory.all_synced() {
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
    responder.stop();
    handle.shutdown();
    log::info("lb-speaker", "stopped", String::new());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fence_trips_after_the_window_and_clears_on_change() {
        let t0 = Instant::now();
        let w = Duration::from_secs(5);
        let mut f = Fence {
            marker: None,
            changed_at: t0,
            quiet: false,
        };
        f.observe(Some("a".to_owned()), t0);
        assert!(!f.fenced(t0 + Duration::from_secs(4), w));
        // The same marker (or a failed read) does not count as progress.
        f.observe(Some("a".to_owned()), t0 + Duration::from_secs(4));
        f.observe(None, t0 + Duration::from_secs(5));
        assert!(f.fenced(t0 + Duration::from_secs(6), w));
        f.observe(Some("b".to_owned()), t0 + Duration::from_secs(6));
        assert!(!f.fenced(t0 + Duration::from_secs(7), w));
    }
}
