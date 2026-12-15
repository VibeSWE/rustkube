//! Store-fed [`NodeGraph`] maintenance for the Node authorizer.
//!
//! [`run_node_graph_feeder`] runs ONE `watch_list` over the Pod, PVC, PV,
//! VolumeAttachment and `PodCertificateRequest` key prefixes and applies
//! every event to the shared [`NodeGraph`] in O(edges of the changed
//! object). The graph's applied revision only advances on completed store
//! revisions (never mid-batch).
//!
//! [`NodeGraphFeed::is_current`] compares that applied revision with the
//! feeder watch's [`WatchProbe`] — the newest Pod / PVC / PV /
//! VolumeAttachment / PCR revision the store matched to it, recorded before
//! the write is acknowledged — so
//! [`crate::authz`] knows *exactly* when the graph may be stale (and only
//! then pays for an authoritative single-snapshot check); unrelated writes
//! (Lease heartbeats, Events, …) never make it look stale. Any cursor fault
//! (compaction, overflow) clears the graph and relists.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use rk_api_certificates::PodCertificateRequest;
use rk_api_core::{PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_storage::VolumeAttachment;
use rk_authz::NodeGraph;
use rk_informer::ShutdownSignal;
use rk_raft_store::WatchProbe;
use rk_store_api::{KvEntry, WatchCursor, WatchEvent};

use crate::store::ControlPlaneStore;

/// The Node authorizer's [`NodeGraph`] plus the probe of the watch feeding it.
#[derive(Debug)]
pub struct NodeGraphFeed {
    graph: Arc<NodeGraph>,
    probe: RwLock<Option<WatchProbe>>,
}

impl NodeGraphFeed {
    /// A feed over `graph` (not current until [`run_node_graph_feeder`] synced it).
    #[must_use]
    pub fn new(graph: Arc<NodeGraph>) -> Self {
        Self {
            graph,
            probe: RwLock::new(None),
        }
    }

    /// The graph.
    #[must_use]
    pub fn graph(&self) -> &Arc<NodeGraph> {
        &self.graph
    }

    fn set_probe(&self, probe: Option<WatchProbe>) {
        *self.probe.write().unwrap_or_else(PoisonError::into_inner) = probe;
    }

    /// `true` iff the graph has applied every **acknowledged** Pod / PVC / PV /
    /// VolumeAttachment / PCR write: it finished its initial sync, its watch
    /// is alive, and its applied revision is at least the newest revision the store matched to
    /// that watch. `false` during startup, relists and while events are
    /// queued but not yet applied.
    #[must_use]
    pub fn is_current(&self) -> bool {
        let applied = self.graph.revision();
        if applied == 0 {
            return false;
        }
        self.probe
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|p| !p.is_dead() && p.last_matched().0 <= applied)
    }
}

/// Pod key prefix (`/registry/pods/<ns>/<name>`).
pub const PREFIX_PODS: &[u8] = b"/registry/pods/";
/// PVC key prefix (`/registry/persistentvolumeclaims/<ns>/<name>`).
pub const PREFIX_PVCS: &[u8] = b"/registry/persistentvolumeclaims/";
/// PV key prefix (`/registry/persistentvolumes/<name>`).
pub const PREFIX_PVS: &[u8] = b"/registry/persistentvolumes/";
/// VolumeAttachment key prefix (`/registry/volumeattachments/<name>`).
pub const PREFIX_VOLUME_ATTACHMENTS: &[u8] = b"/registry/volumeattachments/";
/// `PodCertificateRequest` key prefix
/// (`/registry/podcertificaterequests/<ns>/<name>`).
pub const PREFIX_PCRS: &[u8] = b"/registry/podcertificaterequests/";

/// Pause between relist attempts after a cursor fault.
const RELIST_BACKOFF: Duration = Duration::from_millis(100);

/// Splits `<prefix><ns>/<name>` (namespaced) into `(ns, name)`.
fn ns_name<'a>(key: &'a [u8], prefix: &[u8]) -> Option<(&'a str, &'a str)> {
    let rest = core::str::from_utf8(key.strip_prefix(prefix)?).ok()?;
    rest.split_once('/')
}

/// Applies one live or initial upsert.
fn apply_upsert(graph: &NodeGraph, entry: &KvEntry) {
    let opts = rk_wire::DecodeOptions::default();
    let key = entry.key.as_ref();
    if key.starts_with(PREFIX_PODS) {
        match rk_wire::decode_protobuf::<Pod>(&entry.value, &opts) {
            Ok(pod) => graph.upsert_pod(&pod),
            Err(_) => apply_delete(graph, key),
        }
    } else if key.starts_with(PREFIX_PVCS) {
        match rk_wire::decode_protobuf::<PersistentVolumeClaim>(&entry.value, &opts) {
            Ok(pvc) => graph.upsert_pvc(&pvc),
            Err(_) => apply_delete(graph, key),
        }
    } else if key.starts_with(PREFIX_PVS) {
        match rk_wire::decode_protobuf::<PersistentVolume>(&entry.value, &opts) {
            Ok(pv) => graph.upsert_pv(&pv),
            Err(_) => apply_delete(graph, key),
        }
    } else if key.starts_with(PREFIX_VOLUME_ATTACHMENTS) {
        match rk_wire::decode_protobuf::<VolumeAttachment>(&entry.value, &opts) {
            Ok(va) => apply_volume_attachment(graph, &va),
            Err(_) => apply_delete(graph, key),
        }
    } else if key.starts_with(PREFIX_PCRS) {
        match rk_wire::decode_protobuf::<PodCertificateRequest>(&entry.value, &opts) {
            Ok(pcr) => upsert_pcr(graph, &pcr),
            Err(_) => apply_delete(graph, key),
        }
    }
}

/// Records the attachment -> node edge of `va` (`spec.nodeName`).
pub(crate) fn apply_volume_attachment(graph: &NodeGraph, va: &VolumeAttachment) {
    graph.upsert_volume_attachment(&va.metadata.name, &va.spec.node_name);
}

/// Records `pcr`'s owning node (`spec.nodeName`) in `graph`.
pub fn upsert_pcr(graph: &NodeGraph, pcr: &PodCertificateRequest) {
    graph.upsert_pod_certificate_request(
        &pcr.metadata.namespace,
        &pcr.metadata.name,
        &pcr.spec.node_name,
    );
}

/// Applies a deletion of `key` (also used for undecodable values: an
/// object the graph cannot read grants nothing).
fn apply_delete(graph: &NodeGraph, key: &[u8]) {
    if let Some((ns, name)) = ns_name(key, PREFIX_PODS) {
        graph.delete_pod(ns, name);
    } else if let Some((ns, name)) = ns_name(key, PREFIX_PVCS) {
        graph.delete_pvc(ns, name);
    } else if let Some((ns, name)) = ns_name(key, PREFIX_PCRS) {
        graph.delete_pod_certificate_request(ns, name);
    } else if let Some(name) = key
        .strip_prefix(PREFIX_PVS)
        .and_then(|n| core::str::from_utf8(n).ok())
    {
        graph.delete_pv(name);
    } else if let Some(name) = key
        .strip_prefix(PREFIX_VOLUME_ATTACHMENTS)
        .and_then(|n| core::str::from_utf8(n).ok())
    {
        graph.delete_volume_attachment(name);
    }
}

/// Keep the HA watch consumer off the API workers. During bulk Pod changes
/// a lagging graph forces synchronous snapshot scans on those workers. If
/// the consumer queues behind the scans it cannot catch up, prolonging lag.
/// One blocking worker drives the same watch, revision fence and shutdown
/// future. The server signals and joins it before closing the store.
pub(crate) fn spawn_ha_node_graph_feeder<S>(
    store: S,
    feed: Arc<NodeGraphFeed>,
    shutdown: ShutdownSignal,
) -> tokio::task::JoinHandle<()>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        runtime.block_on(run_node_graph_feeder(store, feed, shutdown));
    })
}

/// Feeds `feed`'s graph from `store` until `shutdown` fires.
pub async fn run_node_graph_feeder<S>(
    store: S,
    feed: Arc<NodeGraphFeed>,
    mut shutdown: ShutdownSignal,
) where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let graph = Arc::clone(feed.graph());
    loop {
        graph.clear();
        feed.set_probe(None);
        if let Ok((mut cursor, probe)) = store.watch_list_prefixes_with_probe(&[
            PREFIX_PODS,
            PREFIX_PVCS,
            PREFIX_PVS,
            PREFIX_VOLUME_ATTACHMENTS,
            PREFIX_PCRS,
        ]) {
            feed.set_probe(Some(probe));
            let mut synced = false;
            loop {
                let ev = tokio::select! {
                    () = shutdown.cancelled() => return,
                    ev = cursor.next_event() => ev,
                };
                let Ok(ev) = ev else { break };
                let rev = match &ev {
                    WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => {
                        apply_upsert(&graph, entry);
                        entry.mod_rev
                    }
                    WatchEvent::Deleted { prev, rev } => {
                        apply_delete(&graph, prev.key.as_ref());
                        *rev
                    }
                    WatchEvent::Bookmark {
                        rev,
                        initial_events_end,
                    } => {
                        synced |= *initial_events_end;
                        *rev
                    }
                };
                if synced && !cursor.rev_has_more() {
                    graph.set_revision(rev.0);
                }
            }
        }
        feed.set_probe(None);
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(RELIST_BACKOFF) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ha_graph_tracks_bind_and_delete_without_api_worker_turns() {
        use rk_informer::ShutdownController;
        use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
        use rk_store_api::{KvStore, TxnRequest};
        use rk_wal::{Geometry, MemStore};

        const KEY: &[u8] = b"/registry/pods/default/p1";
        let (store, _) = RaftStore::open(
            MemStore::new(Geometry {
                segment_len: 4 << 20,
                slots: 4,
            })
            .unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .unwrap();
        let feed = Arc::new(NodeGraphFeed::new(Arc::new(NodeGraph::new())));
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        // Enter the API runtime to register the task but never drive its
        // worker. The writer and the timeout run on an independent runtime.
        let api = runtime();
        let stop = ShutdownController::new();
        let task = {
            let _entered = api.enter();
            spawn_ha_node_graph_feeder(store.clone(), Arc::clone(&feed), stop.signal())
        };
        runtime().block_on(async {
            let current = async |count| {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !feed.is_current() || feed.graph().pod_count() != count {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("graph stalled behind occupied API worker");
            };
            let mut pod = Pod::default();
            "default".clone_into(&mut pod.metadata.namespace);
            "p1".clone_into(&mut pod.metadata.name);
            "node-a".clone_into(&mut pod.spec.node_name);
            let mut value = Vec::new();
            rk_wire::encode_protobuf(&pod, &mut value).unwrap();
            store.txn(TxnRequest::create(KEY, value)).await.unwrap();
            current(1).await;
            let bound = feed.graph().revision();
            store.txn(TxnRequest::delete(KEY, None)).await.unwrap();
            current(0).await;
            assert!(feed.graph().revision() > bound);
            stop.shutdown();
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
        });
        store.shutdown();
    }

    #[test]
    fn splits_namespaced_keys() {
        assert_eq!(
            ns_name(b"/registry/pods/default/p1", PREFIX_PODS),
            Some(("default", "p1"))
        );
        assert_eq!(ns_name(b"/registry/pods/", PREFIX_PODS), None);
        assert_eq!(ns_name(b"/registry/secrets/a/b", PREFIX_PODS), None);
    }
}
