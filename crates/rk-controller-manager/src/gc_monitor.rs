//! Garbage-collector metadata monitors for registry kinds without a typed
//! shared informer (upstream `GraphBuilder` monitors over metadata
//! informers, attached for every discovered deletable resource and re-synced
//! whenever discovery changes).
//!
//! Every [`ResourceInfo`] in the [`ResourceRegistry`] that is not already fed
//! by a typed informer gets one monitor task: a cluster-wide metadata
//! `LIST` (diffed against the previous snapshot) followed by a `WATCH` from
//! the list's `resourceVersion`, relisting on any watch error or end. Each
//! observation feeds the [`DependencyGraph`](crate::gc::DependencyGraph) and
//! enqueues the resulting work items. Kinds registered after start (e.g. CRDs)
//! are picked up through [`ResourceRegistry::subscribe`].
//!
//! The collector defers all work until every started monitor completed its
//! first `LIST` ([`GcState::monitors_synced`]), so a dependent of a
//! non-built-in kind (e.g. a `Job` blocking a `ConfigMap` owner) is always in
//! the graph before a `foregroundDeletion` finalizer could be removed.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use rk_api_meta::ObjectMeta;
use rk_client_api::{
    ClientWatchEvent, CollectionRef, GroupVersionResource, ListOptions, NamespaceScope,
    RequestContext, RkClient, WatchOptions, WatchStream,
};
use rk_informer::ShutdownSignal;
use tokio::task::JoinSet;

use crate::gc::GcState;
use crate::registry::{ResourceInfo, ResourceRegistry};
use crate::resource::decode_object_meta;

const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Sleeps for `d` unless `shutdown` fires first (returns `false` on shutdown).
async fn sleep_or_shutdown(d: Duration, shutdown: &mut ShutdownSignal) -> bool {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => false,
        () = tokio::time::sleep(d) => true,
    }
}

struct Monitor<C> {
    client: C,
    request: RequestContext,
    info: ResourceInfo,
    api_version: String,
    state: GcState,
    cache: HashMap<String, ObjectMeta>,
    synced: bool,
}

impl<C: RkClient> Monitor<C> {
    fn mark_synced(&mut self) {
        if !self.synced {
            self.synced = true;
            self.state.monitor_synced();
        }
    }

    fn apply_list(&mut self, items: Vec<ObjectMeta>) {
        let fresh: HashMap<String, ObjectMeta> =
            items.into_iter().map(|m| (m.uid.clone(), m)).collect();
        let (api_version, kind) = (&self.api_version, &self.info.kind);
        let cache = &self.cache;
        let keys = self.state.with_graph(|g| {
            let mut keys = Vec::new();
            for (uid, old) in cache {
                if !fresh.contains_key(uid) {
                    keys.extend(g.observe_deleted(old));
                }
            }
            for (uid, meta) in &fresh {
                keys.extend(g.observe(meta, cache.get(uid), api_version, kind));
            }
            keys
        });
        self.cache = fresh;
        self.state.enqueue_all(keys);
    }

    fn apply_event(&mut self, ev: ClientWatchEvent<rk_client_api::RawObject>) -> bool {
        let (raw, deleted) = match ev {
            ClientWatchEvent::Added(raw) | ClientWatchEvent::Modified(raw) => (raw, false),
            ClientWatchEvent::Deleted(raw) => (raw, true),
            ClientWatchEvent::Bookmark { .. } => return true,
            ClientWatchEvent::Error(_) => return false,
        };
        let Ok(meta) = decode_object_meta(&raw.body) else {
            return true;
        };
        let keys = if deleted {
            self.cache.remove(&meta.uid);
            self.state.with_graph(|g| g.observe_deleted(&meta))
        } else {
            let old = self.cache.insert(meta.uid.clone(), meta.clone());
            let (api_version, kind) = (&self.api_version, &self.info.kind);
            self.state
                .with_graph(|g| g.observe(&meta, old.as_ref(), api_version, kind))
        };
        self.state.enqueue_all(keys);
        true
    }

    async fn run(mut self, mut shutdown: ShutdownSignal) {
        let collection = CollectionRef::new(self.info.gvr.clone(), NamespaceScope::Cluster);
        let list_opts = ListOptions::default();
        let mut backoff = INITIAL_BACKOFF;
        while !shutdown.is_triggered() {
            let listed = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                r = self.client.list(&self.request, &collection, &list_opts) => r,
            };
            let list = match listed {
                Ok(l) => l,
                Err(e) => {
                    if e.is_not_found() || e.is_method_not_allowed() {
                        // Not served: nothing of this kind can exist yet.
                        self.mark_synced();
                    }
                    if !sleep_or_shutdown(backoff, &mut shutdown).await {
                        break;
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            };
            backoff = INITIAL_BACKOFF;
            let rv = list.metadata.resource_version.clone();
            let metas = list
                .items
                .iter()
                .filter_map(|raw| decode_object_meta(&raw.body).ok())
                .collect();
            self.apply_list(metas);
            self.mark_synced();
            let opts = WatchOptions {
                resource_version: rv,
                allow_watch_bookmarks: true,
                ..WatchOptions::default()
            };
            let watched = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                w = self.client.watch(&self.request, &collection, &opts) => w,
            };
            let Ok(mut stream) = watched else {
                if !sleep_or_shutdown(backoff, &mut shutdown).await {
                    break;
                }
                continue;
            };
            loop {
                let next = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return self.finish(),
                    ev = stream.next_event() => ev,
                };
                match next {
                    Some(Ok(ev)) => {
                        if !self.apply_event(ev) {
                            break;
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
        }
        self.finish();
    }

    fn finish(&mut self) {
        // Never leave the collector gated on a monitor that stopped.
        self.mark_synced();
    }
}

/// Spawns metadata monitors for every registry kind not in `typed`, then
/// keeps attaching monitors for newly registered kinds until `shutdown`.
///
/// `initial` monitors must already be counted with
/// [`GcState::monitor_started`] by the caller (so the collector is gated
/// before its first reconcile).
pub(crate) async fn supervise<C>(
    client: C,
    request: RequestContext,
    registry: ResourceRegistry,
    state: GcState,
    typed: Vec<GroupVersionResource>,
    initial: Vec<ResourceInfo>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let mut rx = registry.subscribe();
    let mut attached: HashSet<GroupVersionResource> = typed.into_iter().collect();
    let mut set = JoinSet::new();
    let spawn = |set: &mut JoinSet<()>, info: ResourceInfo, shutdown: ShutdownSignal| {
        let m = Monitor {
            client: client.clone(),
            request: request.clone(),
            api_version: info.api_version(),
            info,
            state: state.clone(),
            cache: HashMap::new(),
            synced: false,
        };
        set.spawn(m.run(shutdown));
    };
    for info in initial {
        if attached.insert(info.gvr.clone()) {
            spawn(&mut set, info, shutdown.clone());
        } else {
            state.monitor_synced();
        }
    }
    loop {
        rx.borrow_and_update();
        for info in registry.all() {
            if attached.insert(info.gvr.clone()) {
                state.monitor_started();
                spawn(&mut set, info, shutdown.clone());
            }
        }
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            changed = rx.changed() => {
                if changed.is_err() {
                    shutdown.cancelled().await;
                    break;
                }
            }
        }
    }
    while set.join_next().await.is_some() {}
}

/// Registry kinds that need a metadata monitor (everything not in `typed`).
#[must_use]
pub(crate) fn untyped_kinds(
    registry: &ResourceRegistry,
    typed: &[GroupVersionResource],
) -> Vec<ResourceInfo> {
    registry
        .all()
        .into_iter()
        .filter(|i| !typed.contains(&i.gvr))
        .collect()
}
