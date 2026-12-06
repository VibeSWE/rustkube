//! Keeps a [`ResourceRegistry`] that has an authoritative discovery source
//! ([`ResourceRegistry::set_discovery_source`]) current while the manager
//! runs (upstream `GarbageCollector.Sync`, which re-reads discovery every
//! 30 s and resyncs its monitors):
//!
//! * once at start-up, retried with backoff until it succeeds;
//! * on every `CustomResourceDefinition` event (creation, establishment, a
//!   version served or withdrawn, deletion) — the watch is opened BEFORE
//!   discovery is read, so no change between the two is lost;
//! * every [`RESYNC`] as a fallback (no CRD watch, or a missed event).
//!
//! New kinds are registered through [`ResourceRegistry::register`], which
//! raises the collector's gate and attaches a monitor synchronously. The
//! Namespace controller additionally refreshes before each deletion pass.

use std::time::Duration;

use rk_client_api::{
    ClientWatchEvent, CollectionRef, GroupVersionResource, NamespaceScope, RequestContext,
    RkClient, WatchOptions, WatchStream,
};
use rk_informer::ShutdownSignal;

use crate::gc::GcState;
use crate::registry::ResourceRegistry;

/// Fallback period (upstream `garbagecollector` discovery sync period).
pub const RESYNC: Duration = Duration::from_secs(30);
const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Holds the garbage collector's initial-sync gate raised until discovery has
/// succeeded (and re-raises it while discovery is failing), always lowering on
/// drop so shutdown never leaves the collector gated.
struct DiscoveryGate {
    gc_state: Option<GcState>,
    synced: bool,
}

impl DiscoveryGate {
    fn mark_synced(&mut self) {
        if !self.synced {
            self.synced = true;
            if let Some(state) = &self.gc_state {
                state.monitor_synced();
            }
        }
    }

    fn mark_unsynced(&mut self) {
        if self.synced {
            self.synced = false;
            if let Some(state) = &self.gc_state {
                state.monitor_started();
            }
        }
    }
}

impl Drop for DiscoveryGate {
    fn drop(&mut self) {
        self.mark_synced();
    }
}

/// Runs until `shutdown`; returns at once when `registry` has no source.
///
/// When `gc_state` is `Some`, the caller MUST have already called
/// `gc_state.monitor_started()` synchronously before starting any controller;
/// this task lowers that gate only after the first successful discovery
/// refresh (after every discovered kind's own monitor gate has been raised by
/// [`ResourceRegistry::register`]) and re-raises it whenever discovery fails.
pub(crate) async fn run<C>(
    client: C,
    request: RequestContext,
    registry: ResourceRegistry,
    gc_state: Option<GcState>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let mut gate = DiscoveryGate {
        gc_state,
        synced: false,
    };
    if !registry.has_discovery_source() {
        return;
    }
    let crds = CollectionRef::new(
        GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions"),
        NamespaceScope::Cluster,
    );
    let mut backoff = INITIAL_BACKOFF;
    loop {
        // Watch first, read second: a CRD change after the read below is
        // delivered by this watch.
        let opts = WatchOptions::default();
        let opened = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            w = client.watch(&request, &crds, &opts) => w,
        };
        let mut stream = opened.ok();
        loop {
            let refreshed = tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                r = registry.refresh() => r,
            };
            // Unknown surface: retry soon (the registry reports the failure
            // meanwhile, which holds namespace finalization; the discovery
            // gate holds GC until a clean refresh registers every served kind).
            let wait = if refreshed.is_ok() {
                gate.mark_synced();
                backoff = INITIAL_BACKOFF;
                RESYNC
            } else {
                gate.mark_unsynced();
                let w = backoff;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                w
            };
            let timer = tokio::time::sleep(wait);
            tokio::pin!(timer);
            // Wait for a CRD change, the timer, or the end of the watch.
            let reopen = loop {
                let Some(s) = stream.as_mut() else {
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => return,
                        () = &mut timer => break true,
                    }
                };
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return,
                    () = &mut timer => break false,
                    ev = s.next_event() => match ev {
                        Some(Ok(ClientWatchEvent::Bookmark { .. })) => {}
                        Some(Ok(
                            ClientWatchEvent::Added(_)
                            | ClientWatchEvent::Modified(_)
                            | ClientWatchEvent::Deleted(_),
                        )) => break false,
                        // In-band error, stream error or clean end.
                        Some(Ok(ClientWatchEvent::Error(_)) | Err(_)) | None => break true,
                    },
                }
            };
            if reopen {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_gate_holds_gc_until_synced_and_releases_on_drop() {
        let state = GcState::default();
        assert!(state.monitors_synced());
        state.monitor_started();
        assert!(!state.monitors_synced());

        {
            let mut gate = DiscoveryGate {
                gc_state: Some(state.clone()),
                synced: false,
            };
            assert!(!state.monitors_synced());
            gate.mark_synced();
            assert!(state.monitors_synced());
            // Idempotent repeat.
            gate.mark_synced();
            assert!(state.monitors_synced());
            // Subsequent discovery failure re-raises gate.
            gate.mark_unsynced();
            assert!(!state.monitors_synced());
            // Dropping while unsynced lowers the gate so shutdown never hangs.
        }
        assert!(state.monitors_synced());
    }
}
