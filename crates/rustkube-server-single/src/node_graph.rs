//! Store-fed [`NodeGraph`] maintenance for the Node authorizer.
//!
//! [`run_node_graph_feeder`] runs ONE `watch_list` over the Pod, PVC and PV
//! key prefixes and applies every event to the shared [`NodeGraph`] in
//! O(edges of the changed object). The graph's applied revision only
//! advances on completed store revisions (never mid-batch) so
//! [`crate::authz`] can detect lag and fall back to an authoritative store
//! scan. Any cursor fault (compaction, overflow) clears the graph and
//! relists.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{PersistentVolume, PersistentVolumeClaim, Pod};
use rk_authz::NodeGraph;
use rk_informer::ShutdownSignal;
use rk_raft_store::RaftStore;
use rk_store_api::{KvEntry, KvStore, WatchCursor, WatchEvent};

/// Pod key prefix (`/registry/pods/<ns>/<name>`).
pub const PREFIX_PODS: &[u8] = b"/registry/pods/";
/// PVC key prefix (`/registry/persistentvolumeclaims/<ns>/<name>`).
pub const PREFIX_PVCS: &[u8] = b"/registry/persistentvolumeclaims/";
/// PV key prefix (`/registry/persistentvolumes/<name>`).
pub const PREFIX_PVS: &[u8] = b"/registry/persistentvolumes/";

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
    }
}

/// Applies a deletion of `key` (also used for undecodable values: an
/// object the graph cannot read grants nothing).
fn apply_delete(graph: &NodeGraph, key: &[u8]) {
    if let Some((ns, name)) = ns_name(key, PREFIX_PODS) {
        graph.delete_pod(ns, name);
    } else if let Some((ns, name)) = ns_name(key, PREFIX_PVCS) {
        graph.delete_pvc(ns, name);
    } else if let Some(name) = key
        .strip_prefix(PREFIX_PVS)
        .and_then(|n| core::str::from_utf8(n).ok())
    {
        graph.delete_pv(name);
    }
}

/// Feeds `graph` from `store` until `shutdown` fires.
pub async fn run_node_graph_feeder(
    store: RaftStore,
    graph: Arc<NodeGraph>,
    mut shutdown: ShutdownSignal,
) {
    loop {
        graph.clear();
        if let Ok(mut cursor) = store.watch_list_prefixes(&[PREFIX_PODS, PREFIX_PVCS, PREFIX_PVS]) {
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
    fn splits_namespaced_keys() {
        assert_eq!(
            ns_name(b"/registry/pods/default/p1", PREFIX_PODS),
            Some(("default", "p1"))
        );
        assert_eq!(ns_name(b"/registry/pods/", PREFIX_PODS), None);
        assert_eq!(ns_name(b"/registry/secrets/a/b", PREFIX_PODS), None);
    }
}
