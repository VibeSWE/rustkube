//! Node-scoped `ResourceSlice` cleanup for DRA drivers that are gone (M1).
//!
//! Upstream `DRAPluginManager` (`pkg/kubelet/cm/dra/plugin/dra_plugin_manager.go`)
//! wipes the node's slices at startup and `wipingDelay` after a driver's last
//! plugin deregistered, retrying each `DeleteCollection` with exponential
//! backoff (1s, factor 2, 5m cap, 100 steps). This task does the same:
//!
//! * startup: one wipe of every slice of this node whose driver is not
//!   registered (`spec.nodeName=<node>,spec.driver!=<registered>…`), so a
//!   driver that vanished while the kubelet was offline leaves nothing behind;
//! * deregistration of a driver's last plugin schedules its wipe after
//!   `wipe_delay`; a re-registration cancels it (and an already due wipe
//!   re-checks the registry right before deleting);
//! * a failed `DeleteCollection` is retried with bounded backoff; `NotFound`
//!   counts as done;
//! * a lagged event stream (`RecvError::Lagged`) is resynchronized from the
//!   registry: drivers seen registered earlier that are gone now get a wipe.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rk_client_api::{
    CollectionRef, DeleteCollectionOptions, DeleteOptions, ListOptions, RequestContext,
    ResourceObject, RkClient,
};
use rk_csi_node::{DraPluginRegistry, DraRegistryEvent};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

use crate::api::ResourceSliceObj;

/// First retry delay of a failed wipe (upstream `wait.Backoff.Duration`).
pub(super) const WIPE_RETRY_INITIAL: Duration = Duration::from_secs(1);
/// Retry delay cap (upstream `wait.Backoff.Cap`).
const WIPE_RETRY_CAP: Duration = Duration::from_secs(5 * 60);
/// Attempts before a wipe is given up (upstream `wait.Backoff.Steps`).
const WIPE_MAX_ATTEMPTS: u32 = 100;

/// What a pending wipe deletes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum WipeTarget {
    /// Every slice of this node whose driver is not registered (startup).
    Unregistered,
    /// The slices of one driver.
    Driver(String),
}

#[derive(Clone, Copy, Debug)]
struct PendingWipe {
    at: Instant,
    attempt: u32,
}

/// Retry delay after `attempt` failures: `1s · 2^(attempt-1)`, capped.
fn retry_delay(attempt: u32) -> Duration {
    let factor = 1u32
        .checked_shl(attempt.saturating_sub(1))
        .unwrap_or(u32::MAX);
    WIPE_RETRY_INITIAL
        .checked_mul(factor)
        .map_or(WIPE_RETRY_CAP, |d| d.min(WIPE_RETRY_CAP))
}

pub(super) struct SliceCleaner<C> {
    registry: DraPluginRegistry,
    client: Arc<C>,
    ctx: RequestContext,
    node_name: String,
    wipe_delay: Duration,
    pending: BTreeMap<WipeTarget, PendingWipe>,
    /// Drivers seen registered (to detect deregistrations lost to `Lagged`).
    known: BTreeSet<String>,
}

impl<C: RkClient + 'static> SliceCleaner<C> {
    pub(super) fn new(
        registry: DraPluginRegistry,
        client: Arc<C>,
        ctx: RequestContext,
        node_name: String,
        wipe_delay: Duration,
    ) -> Self {
        Self {
            registry,
            client,
            ctx,
            node_name,
            wipe_delay,
            pending: BTreeMap::new(),
            known: BTreeSet::new(),
        }
    }

    fn registered(&self) -> BTreeSet<String> {
        self.registry
            .entries()
            .into_iter()
            .map(|(d, _)| d)
            .collect()
    }

    /// Re-reads the registry: cancels wipes of drivers that are back and
    /// schedules wipes of drivers that disappeared unseen.
    fn resync(&mut self, now: Instant) {
        let live = self.registered();
        self.pending.retain(|t, _| match t {
            WipeTarget::Driver(d) => !live.contains(d),
            WipeTarget::Unregistered => true,
        });
        for gone in self.known.difference(&live) {
            self.pending
                .entry(WipeTarget::Driver(gone.clone()))
                .or_insert(PendingWipe {
                    at: now + self.wipe_delay,
                    attempt: 0,
                });
        }
        self.known = live;
    }

    pub(super) async fn run(mut self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let mut rx = self.registry.subscribe();
        let now = Instant::now();
        self.known = self.registered();
        self.pending.insert(
            WipeTarget::Unregistered,
            PendingWipe {
                at: now,
                attempt: 0,
            },
        );
        loop {
            let next_deadline = self.pending.values().map(|p| p.at).min();
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                ev = rx.recv() => match ev {
                    Ok(DraRegistryEvent::Registered { driver, .. }) => {
                        self.pending.remove(&WipeTarget::Driver(driver.clone()));
                        self.known.insert(driver);
                    }
                    Ok(DraRegistryEvent::Deregistered { driver, remaining: 0, .. }) => {
                        self.known.remove(&driver);
                        self.pending.insert(
                            WipeTarget::Driver(driver),
                            PendingWipe { at: Instant::now() + self.wipe_delay, attempt: 0 },
                        );
                    }
                    Ok(DraRegistryEvent::Deregistered { .. }) => {}
                    Err(RecvError::Lagged(_)) => self.resync(Instant::now()),
                    Err(RecvError::Closed) => break,
                },
                () = async {
                    match next_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => core::future::pending::<()>().await,
                    }
                } => self.run_due().await,
            }
        }
    }

    async fn run_due(&mut self) {
        let now = Instant::now();
        let due: Vec<(WipeTarget, PendingWipe)> = self
            .pending
            .iter()
            .filter(|(_, p)| p.at <= now)
            .map(|(t, p)| (t.clone(), *p))
            .collect();
        for (target, p) in due {
            let selector = match &target {
                WipeTarget::Driver(d) if self.registry.has_driver(d) => {
                    // Came back since: nothing to wipe.
                    self.pending.remove(&target);
                    continue;
                }
                WipeTarget::Driver(d) => {
                    format!("spec.nodeName={},spec.driver={d}", self.node_name)
                }
                WipeTarget::Unregistered => {
                    let mut sel = format!("spec.nodeName={}", self.node_name);
                    for live in self.registered() {
                        sel.push_str(",spec.driver!=");
                        sel.push_str(&live);
                    }
                    sel
                }
            };
            match self.wipe(&selector).await {
                Ok(()) => {
                    self.pending.remove(&target);
                }
                Err(e) => {
                    let attempt = p.attempt.saturating_add(1);
                    if attempt >= WIPE_MAX_ATTEMPTS {
                        super::warn(format_args!(
                            "giving up deleting ResourceSlices ({selector}) after {attempt} attempts: {e}"
                        ));
                        self.pending.remove(&target);
                    } else {
                        let delay = retry_delay(attempt);
                        super::warn(format_args!(
                            "deleting ResourceSlices ({selector}) failed, retrying in {delay:?}: {e}"
                        ));
                        self.pending.insert(
                            target,
                            PendingWipe {
                                at: Instant::now() + delay,
                                attempt,
                            },
                        );
                    }
                }
            }
        }
    }

    /// Upstream kubelet uses `DeleteCollection` with field selectors:
    /// `system:node` may `deletecollection` its own `resource.k8s.io/resourceslices`
    /// (`NodeRestriction` admits per object).
    async fn wipe(&self, field_selector: &str) -> Result<(), rk_client_api::ClientError> {
        let opts = DeleteCollectionOptions {
            list: ListOptions {
                field_selector: field_selector.to_owned(),
                ..ListOptions::default()
            },
            delete: DeleteOptions::default(),
        };
        match self
            .client
            .delete_collection(
                &self.ctx,
                &CollectionRef::cluster(ResourceSliceObj::gvr()),
                &opts,
            )
            .await
        {
            Ok(_deleted) => Ok(()),
            Err(e) if e.is_not_found() => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_doubles_and_caps() {
        assert_eq!(retry_delay(1), Duration::from_secs(1));
        assert_eq!(retry_delay(2), Duration::from_secs(2));
        assert_eq!(retry_delay(4), Duration::from_secs(8));
        assert_eq!(retry_delay(9), Duration::from_secs(256));
        assert_eq!(retry_delay(10), WIPE_RETRY_CAP);
        assert_eq!(retry_delay(99), WIPE_RETRY_CAP);
    }
}
