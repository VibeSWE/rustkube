//! Garbage-collector metadata monitors for registry kinds without a typed
//! shared informer (upstream `GraphBuilder` monitors over metadata
//! informers, attached for every discovered deletable resource and re-synced
//! whenever discovery changes).
//!
//! Every [`ResourceInfo`] in the [`ResourceRegistry`] that is not already fed
//! by a typed informer gets one monitor task: a cluster-wide, PAGED metadata
//! `LIST` ([`LIST_PAGE_SIZE`] items per page, following `continue` tokens and
//! restarting from page 1 on `410 Expired`) diffed against the previous
//! snapshot, followed by a `WATCH` from the list's `resourceVersion`,
//! relisting on any watch error or end. Each observation feeds the
//! [`DependencyGraph`](crate::gc::DependencyGraph) and enqueues the resulting
//! work items.
//!
//! # Initial-sync gate (fail closed)
//!
//! The collector defers all work while any monitor is unsynced
//! ([`GcState::monitors_synced`]), so a dependent of a non-built-in kind
//! (e.g. a `Job` blocking a `ConfigMap` owner) is always in the graph before
//! a `foregroundDeletion` finalizer could be removed:
//!
//! * the gate is raised SYNCHRONOUSLY for every kind — for initial kinds by
//!   [`install_gate`] before any controller runs, and for kinds registered
//!   later by a [`ResourceRegistry`] registration hook that runs inside
//!   [`ResourceRegistry::register`] (never asynchronously by the
//!   supervisor);
//! * a monitor lowers its gate only after a COMPLETE paged `LIST` whose
//!   every item decoded with a non-empty `metadata.uid`; a single
//!   undecodable (or UID-less) item aborts the relist without touching the
//!   graph (no synthesized deletions of known blockers) and is retried with
//!   backoff;
//! * a clean end of a `WATCH` stream (`None`) resumes `watch_metadata` from
//!   the latest observed event/bookmark `resourceVersion` without re-gating
//!   or relisting; an in-band `ERROR` event (e.g. `410 Expired`), an
//!   undecodable or UID-less event, a wire-level stream error (e.g. a
//!   malformed frame surfacing as `ClientError::codec`), a failure to open
//!   the `WATCH`, or any failed relist (other than `404` / `405`) re-raises
//!   the gate BEFORE relisting: objects created meanwhile are invisible until
//!   the replacement LIST completes, so the graph may be missing a blocker;
//! * a paged `LIST` must be ONE snapshot: page 1 of a paginated LIST must
//!   carry a `resourceVersion` and every continuation page must report the
//!   exact same one, otherwise the partial snapshot is discarded and the
//!   monitor stays unsynced until a consistent LIST completes;
//! * a relist answered `404 NotFound` (the CRD — or just this served
//!   version — was deleted) withdraws THIS version's observations only:
//!   objects still observed through another served version stay in the
//!   graph, while objects nobody observes any more are deleted from it, so
//!   vanished custom resources can not hold foreground owners forever;
//! * every time a monitor (re)syncs, the virtual owners of its kind are
//!   requeued so references to owners of a just-registered (possibly empty)
//!   kind are verified immediately.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_meta::ObjectMeta;
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, GroupVersionResource, ListOptions,
    NamespaceScope, RawObject, RequestContext, RkClient, WatchOptions, WatchStream,
};
use rk_informer::{ShutdownController, ShutdownSignal};
use tokio::task::JoinSet;

use crate::gc::{GcState, is_stale_rv};
use crate::registry::{RegisterHookGuard, ResourceInfo, ResourceRegistry};
use crate::resource::decode_object_meta;

const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Items requested per metadata `LIST` page (upstream reflector paging keeps
/// every response far below the apiserver's response-size limits).
pub(crate) const LIST_PAGE_SIZE: i64 = 500;
/// Consecutive `410 Expired` continuations tolerated before backing off.
const MAX_EXPIRED_RESTARTS: usize = 3;

/// Sleeps for `d` unless `shutdown` or `retire` fires first (returns `false` on stop).
async fn sleep_or_stop(
    d: Duration,
    shutdown: &mut ShutdownSignal,
    retire: &mut ShutdownSignal,
) -> bool {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => false,
        () = retire.cancelled() => false,
        () = tokio::time::sleep(d) => true,
    }
}

/// Decodes an item's metadata and extracts any decodable numeric RV from the
/// envelope or decoded metadata BEFORE rejecting missing/empty `metadata.uid`.
///
/// Strips `labels`, `annotations`, and `managed_fields` before returning:
/// GC only reads `uid`, `namespace`, `name`, `resource_version`,
/// `owner_references`, `deletion_timestamp`, and `finalizers`.
fn decode_meta_and_rv(raw: &RawObject) -> (Option<ObjectMeta>, Option<u64>) {
    let mut rv = raw.resource_version.parse::<u64>().ok();
    let Ok(mut meta) = decode_object_meta(&raw.body) else {
        return (None, rv);
    };
    if let Ok(n) = meta.resource_version.parse::<u64>() {
        rv = Some(rv.map_or(n, |cur| cur.max(n)));
    }
    if meta.uid.is_empty() {
        (None, rv)
    } else {
        meta.labels = None;
        meta.annotations = None;
        meta.managed_fields = Vec::new();
        (Some(meta), rv)
    }
}

/// Decodes an item's metadata, treating a missing / empty `metadata.uid`
/// as a decode (integrity) failure.
#[cfg(test)]
fn decode_meta_with_uid(raw: &RawObject) -> Option<ObjectMeta> {
    decode_meta_and_rv(raw).0
}

/// `true` when `incoming` is stale relative to `existing` in the metadata
/// monitor: either both are numeric with `incoming < existing`, or `existing`
/// carries a valid numeric RV while `incoming` is empty or non-numeric.
fn is_stale_monitor_item_rv(incoming: &str, existing: &str) -> bool {
    match (incoming.parse::<u64>(), existing.parse::<u64>()) {
        (Ok(i), Ok(e)) => i < e,
        (Err(_), Ok(_)) => true,
        _ => false,
    }
}

/// Why a paged relist did not produce a complete snapshot.
enum ListFailure {
    /// The FIRST page failed (the only error whose `404` / `405` describes
    /// the resource itself).
    Client(ClientError),
    /// A CONTINUATION page failed (never "unserved" / "unlistable").
    Continuation,
    /// At least one item's metadata did not decode, or had no UID.
    Decode,
    /// The pages do not belong to ONE snapshot: a paginated LIST whose
    /// first page carried no `resourceVersion`, or a continuation page
    /// reporting a different (or no) `resourceVersion` than the first.
    Inconsistent,
}

/// Outcome of applying one watch event.
enum EventOutcome {
    /// Event applied.
    Applied,
    /// Watch-level error event: relist.
    Relist,
    /// Undecodable (or UID-less) event: an observation was lost; re-gate
    /// and relist.
    Corrupt,
}

struct Monitor<C> {
    client: C,
    request: RequestContext,
    info: ResourceInfo,
    api_version: String,
    source_id: u64,
    state: GcState,
    cache: HashMap<String, ObjectMeta>,
    /// Secondary `(namespace -> name -> uids)` index for O(1) coordinate lookups
    /// during watch events.
    by_coord: HashMap<String, HashMap<String, Vec<String>>>,
    max_seen_rv: Option<u64>,
    synced: bool,
}

impl<C: RkClient> Monitor<C> {
    fn coord_uids(&self, ns: &str, name: &str) -> &[String] {
        self.by_coord
            .get(ns)
            .and_then(|by_name| by_name.get(name))
            .map_or(&[], Vec::as_slice)
    }

    fn coord_insert(&mut self, ns: &str, name: &str, uid: &str) {
        let uids = if let Some(by_name) = self.by_coord.get_mut(ns) {
            if let Some(uids) = by_name.get_mut(name) {
                uids
            } else {
                by_name.entry(name.to_owned()).or_default()
            }
        } else {
            self.by_coord
                .entry(ns.to_owned())
                .or_default()
                .entry(name.to_owned())
                .or_default()
        };
        if !uids.iter().any(|existing| existing == uid) {
            uids.push(uid.to_owned());
        }
    }

    fn coord_remove(&mut self, ns: &str, name: &str, uid: &str) {
        let mut ns_empty = false;
        if let Some(by_name) = self.by_coord.get_mut(ns) {
            let mut name_empty = false;
            if let Some(uids) = by_name.get_mut(name) {
                uids.retain(|existing| existing != uid);
                name_empty = uids.is_empty();
            }
            if name_empty {
                by_name.remove(name);
            }
            ns_empty = by_name.is_empty();
        }
        if ns_empty {
            self.by_coord.remove(ns);
        }
    }

    fn rebuild_by_coord(&mut self) {
        self.by_coord.clear();
        for (uid, meta) in &self.cache {
            let by_name = if let Some(m) = self.by_coord.get_mut(meta.namespace.as_str()) {
                m
            } else {
                self.by_coord.entry(meta.namespace.clone()).or_default()
            };
            let uids = if let Some(u) = by_name.get_mut(meta.name.as_str()) {
                u
            } else {
                by_name.entry(meta.name.clone()).or_default()
            };
            uids.push(uid.clone());
        }
    }

    fn record_rv(&mut self, rv: &str) {
        if let Ok(n) = rv.parse::<u64>() {
            self.record_rv_num(n);
        }
    }

    /// Folds numeric RV `n` into the persistent [`Self::max_seen_rv`]
    /// watermark (monotonic: never lowered).
    fn record_rv_num(&mut self, n: u64) {
        self.max_seen_rv = Some(self.max_seen_rv.map_or(n, |cur| cur.max(n)));
    }

    /// `true` when a `LIST` response's `list_rv` is strictly older than any
    /// numeric RV already observed by this monitor (or empty/non-numeric after
    /// a numeric RV watermark has been established). Applying a stale `LIST`
    /// could roll back a replacement object `B@20` to its predecessor `A@10`
    /// and prematurely reopen GC.
    ///
    /// Every item stored in `self.cache` has its numeric RV folded into
    /// `self.max_seen_rv`, so this check is O(1).
    fn is_stale_list(&self, list_rv: &str) -> bool {
        if list_rv.is_empty() {
            return self.max_seen_rv.is_some();
        }
        let Ok(rv) = list_rv.parse::<u64>() else {
            return self.max_seen_rv.is_some();
        };
        self.max_seen_rv.is_some_and(|max| rv < max)
    }
    /// Lowers this monitor's gate (once per sync) after requeueing every
    /// virtual owner of this kind, so dangling references to owners of a
    /// newly served (even empty) kind are verified right away.
    fn mark_synced(&mut self) {
        if !self.synced {
            let keys = self
                .state
                .with_graph(|g| g.virtual_owner_keys(&self.api_version, &self.info.kind));
            self.state.enqueue_all(keys);
            self.synced = true;
            self.state.monitor_synced();
        }
    }

    /// Re-raises this monitor's gate: the graph may be missing observations.
    fn mark_unsynced(&mut self) {
        if self.synced {
            self.synced = false;
            self.state.monitor_started();
        }
    }

    fn apply_list(&mut self, list_rv: &str, items: Vec<ObjectMeta>) {
        self.record_rv(list_rv);
        let mut fresh: HashMap<String, ObjectMeta> = HashMap::with_capacity(items.len());
        for m in items {
            self.record_rv(&m.resource_version);
            let replace = fresh.get(&m.uid).is_none_or(|prev| {
                !is_stale_monitor_item_rv(&m.resource_version, &prev.resource_version)
            });
            if replace {
                fresh.insert(m.uid.clone(), m);
            }
        }
        // Index existing cached items by `(namespace, name)` so a fresh
        // collection RV carrying a stale predecessor `A@10` at the same
        // coordinate as cached `B@20` NEVER withdraws `B@20` or reinstalls
        // `A@10` across UIDs.
        let mut cached_by_coord: HashMap<(&str, &str), Vec<&ObjectMeta>> =
            HashMap::with_capacity(self.cache.len());
        for existing in self.cache.values() {
            cached_by_coord
                .entry((existing.namespace.as_str(), existing.name.as_str()))
                .or_default()
                .push(existing);
        }

        let mut effective_fresh: HashMap<String, ObjectMeta> = HashMap::with_capacity(fresh.len());
        let mut accepted_coords: HashSet<(String, String)> = HashSet::with_capacity(fresh.len());
        let mut rejected_incoming_coords: HashSet<(String, String)> = HashSet::new();
        let mut preserved_uids: HashSet<String> = HashSet::new();

        for (uid, meta) in fresh {
            if let Some(existing) = self.cache.get(&uid) {
                if is_stale_monitor_item_rv(&meta.resource_version, &existing.resource_version) {
                    rejected_incoming_coords.insert((meta.namespace.clone(), meta.name));
                    continue;
                }
            }
            if let Some(existing_at_coord) =
                cached_by_coord.get(&(meta.namespace.as_str(), meta.name.as_str()))
            {
                let stale_against_coord = existing_at_coord.iter().any(|existing| {
                    existing.uid != uid
                        && is_stale_monitor_item_rv(
                            &meta.resource_version,
                            &existing.resource_version,
                        )
                });
                if stale_against_coord {
                    rejected_incoming_coords.insert((meta.namespace.clone(), meta.name.clone()));
                    continue;
                }
            }
            accepted_coords.insert((meta.namespace.clone(), meta.name.clone()));
            effective_fresh.insert(uid, meta);
        }

        // Preserve every existing cached entry at a coordinate where a stale
        // incoming item (same UID or predecessor UID) was rejected and no newer
        // replacement at that coordinate was accepted.
        for (uid, existing) in &self.cache {
            let coord = (existing.namespace.clone(), existing.name.clone());
            if rejected_incoming_coords.contains(&coord) && !accepted_coords.contains(&coord) {
                preserved_uids.insert(uid.clone());
                effective_fresh
                    .entry(uid.clone())
                    .or_insert_with(|| existing.clone());
            }
        }

        let (source_id, api_version, kind) = (self.source_id, &self.api_version, &self.info.kind);
        let cache = &self.cache;
        let (keys, graph_rejected_coords) = self.state.with_graph(|g| {
            let mut keys = Vec::new();
            let mut graph_rejected: HashSet<(String, String)> = HashSet::new();
            // 1. Ingest accepted replacements BEFORE withdrawing absent cached
            //    entries so there is never a 0-blocker window.
            for (uid, meta) in &effective_fresh {
                if preserved_uids.contains(uid) {
                    continue;
                }
                let (accepted, k) = g.observe_checked_from_source(
                    source_id,
                    meta,
                    cache.get(uid),
                    api_version,
                    kind,
                );
                keys.extend(k);
                if !accepted {
                    graph_rejected.insert((meta.namespace.clone(), meta.name.clone()));
                }
            }
            // 2. Withdraw only cached items truly absent from the list and NOT
            //    preserved by a rejected stale predecessor at their coordinate.
            for (uid, old) in cache {
                if !effective_fresh.contains_key(uid)
                    && !graph_rejected.contains(&(old.namespace.clone(), old.name.clone()))
                {
                    // Only THIS monitor stops observing the UID.
                    keys.extend(g.observe_deleted_by_source(source_id, api_version, old));
                }
            }
            (keys, graph_rejected)
        });
        if !graph_rejected_coords.is_empty() {
            effective_fresh.retain(|_, m| {
                !graph_rejected_coords.contains(&(m.namespace.clone(), m.name.clone()))
            });
            for (uid, old) in &self.cache {
                if graph_rejected_coords.contains(&(old.namespace.clone(), old.name.clone())) {
                    effective_fresh.insert(uid.clone(), old.clone());
                }
            }
        }
        self.cache = effective_fresh;
        self.rebuild_by_coord();
        self.state.enqueue_all(keys);
    }

    fn apply_event(&mut self, ev: ClientWatchEvent<RawObject>) -> EventOutcome {
        let (raw, deleted, is_modified) = match ev {
            ClientWatchEvent::Added(raw) => (raw, false, false),
            ClientWatchEvent::Modified(raw) => (raw, false, true),
            ClientWatchEvent::Deleted(raw) => (raw, true, false),
            ClientWatchEvent::Bookmark {
                resource_version, ..
            } => {
                self.record_rv(&resource_version);
                return EventOutcome::Applied;
            }
            ClientWatchEvent::Error(_) => return EventOutcome::Relist,
        };
        // Record any decodable numeric RV BEFORE validating/rejecting an empty
        // UID or malformed body so a UID-less watch event at RV 20 advances the
        // watermark and prevents a stale LIST at RV 15 from reopening GC.
        let (decoded, rv_num) = decode_meta_and_rv(&raw);
        if let Some(n) = rv_num {
            self.record_rv_num(n);
        }
        let Some(meta) = decoded else {
            return EventOutcome::Corrupt;
        };
        let keys = if deleted {
            if let Some(removed) = self.cache.remove(&meta.uid) {
                self.coord_remove(&removed.namespace, &removed.name, &removed.uid);
            } else {
                let to_remove: Vec<String> = self
                    .coord_uids(&meta.namespace, &meta.name)
                    .iter()
                    .filter(|uid| {
                        self.cache.get(*uid).is_some_and(|m| {
                            !is_stale_rv(&meta.resource_version, &m.resource_version)
                        })
                    })
                    .cloned()
                    .collect();
                for uid in to_remove {
                    if let Some(removed) = self.cache.remove(&uid) {
                        self.coord_remove(&removed.namespace, &removed.name, &removed.uid);
                    }
                }
            }
            let (source_id, api_version, kind) =
                (self.source_id, &self.api_version, &self.info.kind);
            self.state.with_graph(|g| {
                g.observe_deleted_for_source(source_id, api_version, kind, &meta, None)
            })
        } else {
            let stale_by_uid = self.cache.get(&meta.uid).is_some_and(|existing| {
                is_stale_monitor_item_rv(&meta.resource_version, &existing.resource_version)
            });
            let stale_by_coord = !stale_by_uid
                && self
                    .coord_uids(&meta.namespace, &meta.name)
                    .iter()
                    .any(|uid| {
                        self.cache.get(uid).is_some_and(|existing| {
                            is_stale_monitor_item_rv(
                                &meta.resource_version,
                                &existing.resource_version,
                            )
                        })
                    });
            if stale_by_uid || stale_by_coord {
                Vec::new()
            } else {
                // Fast path for steady-state heartbeats (e.g. Node Lease renewals)
                // whose GC-relevant metadata is unchanged: update RV in place in
                // both the monitor cache and the graph without cloning `ObjectMeta`
                // / `GcNode` or running full graph edge reconciliation.
                let sole_at_coord = matches!(
                    self.coord_uids(&meta.namespace, &meta.name),
                    [only] if only.as_str() == meta.uid.as_str()
                );
                if is_modified && sole_at_coord {
                    if let Some(existing) = self.cache.get_mut(&meta.uid) {
                        if existing.namespace == meta.namespace
                            && existing.name == meta.name
                            && existing.owner_references == meta.owner_references
                            && existing.deletion_timestamp == meta.deletion_timestamp
                            && existing.finalizers == meta.finalizers
                        {
                            let (source_id, api_version) = (self.source_id, &self.api_version);
                            if self.state.with_graph(|g| {
                                g.touch_rv_if_sole_observer(
                                    source_id,
                                    api_version,
                                    &meta.uid,
                                    &meta.resource_version,
                                )
                            }) {
                                existing.resource_version = meta.resource_version;
                                return EventOutcome::Applied;
                            }
                        }
                    }
                }
                let replaced_uids: Vec<String> = self
                    .coord_uids(&meta.namespace, &meta.name)
                    .iter()
                    .filter(|uid| uid.as_str() != meta.uid.as_str())
                    .cloned()
                    .collect();
                for uid in replaced_uids {
                    if let Some(removed) = self.cache.remove(&uid) {
                        self.coord_remove(&removed.namespace, &removed.name, &removed.uid);
                    }
                }
                let old = self.cache.insert(meta.uid.clone(), meta.clone());
                if let Some(ref prev) = old {
                    if prev.namespace != meta.namespace || prev.name != meta.name {
                        self.coord_remove(&prev.namespace, &prev.name, &prev.uid);
                    }
                }
                self.coord_insert(&meta.namespace, &meta.name, &meta.uid);
                let (source_id, api_version, kind) =
                    (self.source_id, &self.api_version, &self.info.kind);
                self.state.with_graph(|g| {
                    g.observe_from_source(source_id, &meta, old.as_ref(), api_version, kind)
                })
            }
        };
        self.state.enqueue_all(keys);
        EventOutcome::Applied
    }

    /// One complete paged `LIST`: every page is fetched (following
    /// `continue`) and every item decoded before anything is returned. A
    /// `410 Expired` continuation restarts from page 1. Returns `None` on
    /// shutdown; otherwise the FIRST page's `resourceVersion` (the snapshot
    /// every later page belongs to) and all items.
    ///
    /// Every RECEIVED page is evidence of server state, even one that is then
    /// rejected: its collection `resourceVersion` and EVERY decodable item RV
    /// (UID-less or not) are folded into [`Self::max_seen_rv`] as soon as the
    /// page arrives — BEFORE any `Inconsistent` / `Decode` rejection and
    /// independently of later pages — so neither a rejected page nor a
    /// `410 Expired` restart on page 2+ can discard a newer watermark and let
    /// a stale retry (e.g. an empty LIST at RV 15 after an item at RV 20 was
    /// seen) withdraw a cached blocker and reopen GC.
    async fn list_paged(
        &mut self,
        collection: &CollectionRef,
        shutdown: &mut ShutdownSignal,
        retire: &mut ShutdownSignal,
    ) -> Option<Result<(String, Vec<ObjectMeta>), ListFailure>> {
        let mut expired_restarts = 0usize;
        'restart: loop {
            let mut items = Vec::new();
            let mut rv = String::new();
            let mut cont = String::new();
            loop {
                let opts = ListOptions {
                    limit: LIST_PAGE_SIZE,
                    continue_: cont.clone(),
                    ..ListOptions::default()
                };
                let page = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return None,
                    () = retire.cancelled() => return None,
                    r = self.client.list_metadata(&self.request, collection, &opts) => r,
                };
                let page = match page {
                    Ok(p) => p,
                    Err(e) if !cont.is_empty() && e.is_gone() => {
                        expired_restarts += 1;
                        if expired_restarts > MAX_EXPIRED_RESTARTS {
                            return Some(Err(ListFailure::Continuation));
                        }
                        continue 'restart;
                    }
                    Err(_) if !cont.is_empty() => return Some(Err(ListFailure::Continuation)),
                    Err(e) => return Some(Err(ListFailure::Client(e))),
                };
                // Record the page envelope AND every decodable item RV into the
                // persistent watermark FIRST (never into a page-local
                // accumulator a rejection or a `410` restart could drop).
                self.record_rv(&page.metadata.resource_version);
                let decoded: Vec<Option<ObjectMeta>> = page
                    .items
                    .iter()
                    .map(|raw| {
                        let (m, rv_num) = decode_meta_and_rv(raw);
                        if let Some(n) = rv_num {
                            self.record_rv_num(n);
                        }
                        m
                    })
                    .collect();
                if cont.is_empty() {
                    rv.clone_from(&page.metadata.resource_version);
                    if rv.is_empty() && !page.metadata.continue_.is_empty() {
                        // A paginated snapshot must name its revision.
                        return Some(Err(ListFailure::Inconsistent));
                    }
                } else if page.metadata.resource_version != rv {
                    // Mixed-revision pages: a continuation served from
                    // another snapshot may miss objects (e.g. a blocker)
                    // that the WATCH from page 1's revision will never
                    // replay. Discard the partial snapshot; the caller
                    // stays unsynced and restarts from page 1.
                    return Some(Err(ListFailure::Inconsistent));
                }
                for m in decoded {
                    let Some(m) = m else {
                        return Some(Err(ListFailure::Decode));
                    };
                    items.push(m);
                }
                if page.metadata.continue_.is_empty() {
                    return Some(Ok((rv, items)));
                }
                cont.clone_from(&page.metadata.continue_);
            }
        }
    }

    /// Withdraws every observation recorded by THIS monitor's `source_id`
    /// from the dependency graph (leaving observations from any replacement
    /// monitor untouched).
    fn withdraw_all(&mut self) {
        if self.cache.is_empty() {
            return;
        }
        let (source_id, api_version) = (self.source_id, &self.api_version);
        let cache = core::mem::take(&mut self.cache);
        self.by_coord.clear();
        let keys = self.state.with_graph(|g| {
            let mut keys = Vec::new();
            for old in cache.values() {
                keys.extend(g.observe_deleted_by_source(source_id, api_version, old));
            }
            keys
        });
        self.state.enqueue_all(keys);
    }

    /// Opens and drains a `WATCH` starting at `rv`. On any watch termination
    /// (including clean EOF, `410 Gone`, `Corrupt`, or wire error), immediately
    /// re-gates GC (`mark_unsynced`) and returns `false` so foreground deletion
    /// can never drop `foregroundDeletion` while the monitor is disconnected
    /// between watch streams (R4 P1-2). Returns `true` when stopped by
    /// `shutdown` / `retire`.
    async fn watch_stream(
        &mut self,
        collection: &CollectionRef,
        rv: String,
        backoff: Duration,
        shutdown: &mut ShutdownSignal,
        retire: &mut ShutdownSignal,
    ) -> bool {
        let opts = WatchOptions {
            resource_version: rv,
            allow_watch_bookmarks: true,
            ..WatchOptions::default()
        };
        let watched = tokio::select! {
            biased;
            () = shutdown.cancelled() => return true,
            () = retire.cancelled() => return true,
            w = self.client.watch_metadata(&self.request, collection, &opts) => w,
        };
        let Ok(mut stream) = watched else {
            self.mark_unsynced();
            return !sleep_or_stop(backoff, shutdown, retire).await;
        };
        loop {
            let next = tokio::select! {
                biased;
                () = shutdown.cancelled() => return true,
                () = retire.cancelled() => return true,
                ev = stream.next_event() => ev,
            };
            match next {
                Some(Ok(ev)) => match self.apply_event(ev) {
                    EventOutcome::Applied => {}
                    EventOutcome::Relist | EventOutcome::Corrupt => break,
                },
                Some(Err(_)) | None => break,
            }
        }
        // R4 P1-2: re-gate (and bump the epoch) BEFORE starting the replacement
        // LIST so foreground deletion cannot run against an incomplete graph.
        self.mark_unsynced();
        false
    }

    async fn run(mut self, mut shutdown: ShutdownSignal, mut retire: ShutdownSignal) {
        let collection = CollectionRef::new(self.info.gvr.clone(), NamespaceScope::Cluster);
        let mut backoff = INITIAL_BACKOFF;
        while !shutdown.is_triggered() && !retire.is_triggered() {
            let Some(listed) = self
                .list_paged(&collection, &mut shutdown, &mut retire)
                .await
            else {
                break;
            };
            let rv = match listed {
                Ok((rv, _items)) if self.is_stale_list(&rv) => {
                    self.mark_unsynced();
                    if !sleep_or_stop(backoff, &mut shutdown, &mut retire).await {
                        break;
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
                Ok((rv, items)) => {
                    self.apply_list(&rv, items);
                    self.mark_synced();
                    rv
                }
                Err(failure) => {
                    self.handle_list_failure(failure);
                    if !sleep_or_stop(backoff, &mut shutdown, &mut retire).await {
                        break;
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            };
            backoff = INITIAL_BACKOFF;
            if self
                .watch_stream(&collection, rv, backoff, &mut shutdown, &mut retire)
                .await
            {
                break;
            }
        }
        if retire.is_triggered() && !shutdown.is_triggered() {
            self.withdraw_all();
        }
        self.finish();
    }

    fn handle_list_failure(&mut self, failure: ListFailure) {
        match failure {
            ListFailure::Client(e) if e.is_not_found() => {
                // This version is not served (e.g. the CRD was deleted):
                // withdraw ITS observations; objects still served through
                // another version stay.
                self.withdraw_all();
                self.mark_synced();
            }
            ListFailure::Client(e) if e.is_method_not_allowed() => {
                // Not listable: the collector can never observe this kind, so
                // it must not wait for it.
                self.mark_synced();
            }
            // Codec / transport / server errors (or any failure on a
            // continuation page): fail closed until a clean relist.
            ListFailure::Client(_)
            | ListFailure::Continuation
            | ListFailure::Decode
            | ListFailure::Inconsistent => self.mark_unsynced(),
        }
    }

    fn finish(&mut self) {
        // Never leave the collector gated on a monitor that stopped (shutdown
        // or retirement).
        self.mark_synced();
    }
}

/// Shared handoff between [`install_gate_with_tracker`] (synchronous registry
/// hook) and [`supervise`] (asynchronous monitor task lifecycle).
#[derive(Debug, Default)]
pub(crate) struct MonitorGateTracker {
    inner: Mutex<GateTrackerInner>,
}

impl MonitorGateTracker {
    /// Clears `id` from `claimed` and `retired` once its monitor task exits so
    /// neither set grows unboundedly under CRD churn.
    fn mark_finished(&self, id: u64) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.claimed.remove(&id);
        g.retired.remove(&id);
    }

    /// Prunes retired entry IDs that never spawned a monitor (no longer in
    /// `claimed`) after `supervise` finishes processing its current snapshot.
    fn prune_retired(&self) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let GateTrackerInner {
            claimed, retired, ..
        } = &mut *g;
        retired.retain(|id| claimed.contains(id));
    }

    #[cfg(test)]
    fn counts(&self) -> (usize, usize, usize) {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        (g.unclaimed.len(), g.claimed.len(), g.retired.len())
    }
}

#[derive(Debug, Default)]
struct GateTrackerInner {
    /// Entry IDs whose gate was raised synchronously by the hook/snapshot and
    /// not yet claimed by a spawned monitor.
    unclaimed: BTreeSet<u64>,
    /// Entry IDs already claimed by a spawned monitor (that monitor owns
    /// lowering the gate when synced or retired).
    claimed: BTreeSet<u64>,
    /// Entry IDs already retired by discovery reconciliation.
    retired: BTreeSet<u64>,
}

/// Resource filter shared between [`install_gate_with_tracker`] and
/// [`supervise`]: excludes resources already fed by typed shared informers and
/// resources in the garbage collector's ignored set (upstream
/// `pkg/controller/garbagecollector/graph_builder.go:254-257`).
#[derive(Clone, Debug, Default)]
pub(crate) struct MonitorFilter {
    typed: Arc<HashSet<GroupVersionResource>>,
    ignored: Arc<[(String, String)]>,
}

impl MonitorFilter {
    pub(crate) fn new(typed: Vec<GroupVersionResource>, ignored: Vec<(String, String)>) -> Self {
        Self {
            typed: Arc::new(typed.into_iter().collect()),
            ignored: Arc::from(ignored),
        }
    }

    pub(crate) fn should_monitor(&self, gvr: &GroupVersionResource) -> bool {
        !self.typed.contains(gvr) && !crate::gc::is_ignored_resource(gvr, &self.ignored)
    }
}

/// Raises the collector's initial-sync gate for every registry kind allowed by
/// `filter`, NOW and — through a synchronous [`ResourceRegistry`] change hook —
/// for every kind added or replaced later, before `register()` / `refresh()`
/// returns. Also balances gates for entries retired before [`supervise`]
/// spawns their monitor.
pub(crate) fn install_gate_with_tracker(
    registry: &ResourceRegistry,
    state: &GcState,
    filter: &MonitorFilter,
) -> (RegisterHookGuard, Arc<MonitorGateTracker>) {
    let tracker = Arc::new(MonitorGateTracker::default());
    let (hook_filter, hook_tracker, hook_state) =
        (filter.clone(), Arc::clone(&tracker), state.clone());
    // Hook FIRST, snapshot second: a kind registered in between is gated by
    // the hook and found already gated by the snapshot (counted once).
    let guard = registry.add_change_hook(Arc::new(
        move |added: &[(u64, ResourceInfo)], removed: &[(u64, ResourceInfo)]| {
            let mut g = hook_tracker
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (id, info) in added {
                if hook_filter.should_monitor(&info.gvr)
                    && !g.claimed.contains(id)
                    && !g.retired.contains(id)
                    && g.unclaimed.insert(*id)
                {
                    hook_state.monitor_started();
                }
            }
            for (id, info) in removed {
                if !hook_filter.should_monitor(&info.gvr) {
                    continue;
                }
                g.retired.insert(*id);
                if g.unclaimed.remove(id) {
                    hook_state.monitor_synced();
                }
            }
            if !removed.is_empty() {
                hook_state.bump_sync_epoch();
            }
        },
    ));
    let entries = registry.entries();
    let mut g = tracker.inner.lock().unwrap_or_else(PoisonError::into_inner);
    for (id, info) in entries {
        if filter.should_monitor(&info.gvr)
            && !g.claimed.contains(&id)
            && !g.retired.contains(&id)
            && g.unclaimed.insert(id)
        {
            state.monitor_started();
        }
    }
    drop(g);
    (guard, tracker)
}

/// Raises the collector's initial-sync gate for every registry kind not in
/// `typed` (or [`crate::gc::DEFAULT_IGNORED_RESOURCES`]), NOW and — through a
/// synchronous [`ResourceRegistry`] change hook — for every kind registered
/// later.
#[cfg(test)]
pub(crate) fn install_gate(
    registry: &ResourceRegistry,
    state: &GcState,
    typed: &[GroupVersionResource],
) -> RegisterHookGuard {
    let filter = MonitorFilter::new(typed.to_vec(), crate::gc::default_ignored_resources());
    install_gate_with_tracker(registry, state, &filter).0
}

/// Spawns one metadata monitor for every active registry entry allowed by
/// `filter`, retires monitors whose entries vanished from discovery, and
/// attaches fresh monitors for added or replacement entries until `shutdown`.
///
/// The gate of every newly monitored entry was already raised synchronously by
/// [`install_gate_with_tracker`].
pub(crate) async fn supervise<C>(
    client: C,
    request: RequestContext,
    registry: ResourceRegistry,
    state: GcState,
    filter: MonitorFilter,
    tracker: Arc<MonitorGateTracker>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let mut rx = registry.subscribe();
    let mut running: BTreeMap<u64, ShutdownController> = BTreeMap::new();
    let mut set = JoinSet::new();
    loop {
        rx.borrow_and_update();
        while set.try_join_next().is_some() {}
        let current: BTreeMap<u64, ResourceInfo> = registry.entries().into_iter().collect();
        // Retire monitors for entries absent from the current snapshot.
        running.retain(|id, stop| {
            if current.contains_key(id) {
                true
            } else {
                stop.shutdown();
                false
            }
        });
        // Spawn monitors for newly discovered / replacement entries.
        for (id, info) in current {
            if !filter.should_monitor(&info.gvr) || running.contains_key(&id) {
                continue;
            }
            let should_spawn = {
                let mut g = tracker.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if g.retired.contains(&id) {
                    false
                } else if g.unclaimed.remove(&id) {
                    g.claimed.insert(id);
                    true
                } else if g.claimed.insert(id) {
                    state.monitor_started();
                    true
                } else {
                    false
                }
            };
            if !should_spawn {
                continue;
            }
            let retire = ShutdownController::new();
            let retire_sig = retire.signal();
            running.insert(id, retire);
            let m = Monitor {
                client: client.clone(),
                request: request.clone(),
                api_version: info.api_version(),
                source_id: state.next_source_id(),
                info,
                state: state.clone(),
                cache: HashMap::new(),
                by_coord: HashMap::new(),
                max_seen_rv: None,
                synced: false,
            };
            let done_tracker = Arc::clone(&tracker);
            let shutdown_sig = shutdown.clone();
            // PERF-ALLOW(spawn-in-loop): one long-lived monitor per registered kind
            set.spawn(async move {
                struct FinishGuard {
                    id: u64,
                    tracker: Arc<MonitorGateTracker>,
                }
                impl Drop for FinishGuard {
                    fn drop(&mut self) {
                        self.tracker.mark_finished(self.id);
                    }
                }
                let _finish = FinishGuard {
                    id,
                    tracker: done_tracker,
                };
                m.run(shutdown_sig, retire_sig).await;
            });
        }
        // Any entry retired before being spawned can never appear in a later
        // `registry.entries()` snapshot; prune it now so `retired` stays
        // bounded to currently-exiting monitors.
        tracker.prune_retired();
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            Some(_) = set.join_next(), if !set.is_empty() => {}
            changed = rx.changed() => {
                if changed.is_err() {
                    shutdown.cancelled().await;
                    break;
                }
            }
        }
    }
    for (_, stop) in running {
        stop.shutdown();
    }
    while set.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::PartialObjectMetadata;
    use rk_client_api::ContentFormat;

    fn raw(uid: &str) -> RawObject {
        let m = PartialObjectMetadata {
            metadata: ObjectMeta {
                name: "w".to_owned(),
                uid: uid.to_owned(),
                ..ObjectMeta::default()
            },
            ..PartialObjectMetadata::default()
        };
        let Ok(body) = crate::resource::encode_message(&m, ContentFormat::Json) else {
            panic!("encode failed");
        };
        RawObject::from_body(body)
    }

    /// R3 P1-4: an item without `metadata.uid` is an integrity failure.
    #[test]
    fn r3_p1_4_uid_less_metadata_is_a_decode_failure() {
        assert!(decode_meta_with_uid(&raw("u1")).is_some());
        assert!(decode_meta_with_uid(&raw("")).is_none());
    }

    #[test]
    fn decode_meta_strips_labels_annotations_and_managed_fields() {
        use rk_api_meta::{ManagedFieldsEntry, OwnerReference, Time};

        let m = PartialObjectMetadata {
            metadata: ObjectMeta {
                name: "w".to_owned(),
                namespace: "ns".to_owned(),
                uid: "u1".to_owned(),
                resource_version: "42".to_owned(),
                labels: Some(BTreeMap::from([("app".to_owned(), "demo".to_owned())])),
                annotations: Some(BTreeMap::from([("note".to_owned(), "big".to_owned())])),
                managed_fields: vec![ManagedFieldsEntry {
                    manager: "kubectl".to_owned(),
                    ..ManagedFieldsEntry::default()
                }],
                owner_references: vec![OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                    name: "owner".to_owned(),
                    uid: "u-owner".to_owned(),
                    block_owner_deletion: Some(true),
                    ..OwnerReference::default()
                }],
                deletion_timestamp: Some(Time::from_unix_seconds(10)),
                finalizers: vec![crate::gc::FINALIZER_FOREGROUND.to_owned()],
                ..ObjectMeta::default()
            },
            ..PartialObjectMetadata::default()
        };
        let Ok(body) = crate::resource::encode_message(&m, ContentFormat::Json) else {
            panic!("encode failed");
        };
        let (meta, rv) = decode_meta_and_rv(&RawObject::from_body(body));
        assert_eq!(rv, Some(42));
        let Some(meta) = meta else {
            panic!("expected decoded metadata");
        };
        assert_eq!(meta.uid, "u1");
        assert_eq!(meta.namespace, "ns");
        assert_eq!(meta.name, "w");
        assert_eq!(meta.resource_version, "42");
        assert_eq!(meta.owner_references.len(), 1);
        assert!(meta.deletion_timestamp.is_some());
        assert_eq!(meta.finalizers, vec![crate::gc::FINALIZER_FOREGROUND]);
        assert!(meta.labels.is_none());
        assert!(meta.annotations.is_none());
        assert!(meta.managed_fields.is_empty());
    }

    /// R3 P2-4: the gate hook is owned by the returned guard; dropping it
    /// unregisters the hook and releases the captured GC state, and later
    /// registrations no longer touch it.
    #[test]
    fn r3_p2_4_gate_guard_releases_the_gc_state() {
        let registry = ResourceRegistry::empty();
        for _ in 0..3 {
            let state = GcState::default();
            let guard = install_gate(&registry, &state, &[]);
            assert_eq!(registry.register_hook_count(), 1);
            let graph = Arc::downgrade(&state.graph);
            drop(guard);
            assert_eq!(registry.register_hook_count(), 0);
            let epoch = state.sync_epoch();
            registry.register(ResourceInfo::new(
                "example.com",
                "v1",
                "widgets",
                "Widget",
                true,
            ));
            assert_eq!(state.sync_epoch(), epoch, "a dropped hook still ran");
            drop(state);
            assert!(graph.upgrade().is_none(), "stopped GC graph retained");
        }
    }

    /// R4 P2-1: under repeated CRD churn (adding and retiring many plurals),
    /// `MonitorGateTracker` prunes retired and finished monitor IDs so neither
    /// `claimed` nor `retired` grows unboundedly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retired_and_claimed_monitor_sets_stay_bounded_under_crd_churn() {
        use rk_client_api::mock::MockClient;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let registry = ResourceRegistry::empty();
        let plural_step = Arc::new(AtomicUsize::new(0));
        let plural_step2 = Arc::clone(&plural_step);
        registry.set_discovery_source(Arc::new(move || {
            let n = plural_step2.load(Ordering::SeqCst);
            Box::pin(async move {
                Ok(vec![ResourceInfo::new(
                    "example.com",
                    "v1",
                    &format!("widgets{n}"),
                    "Widget",
                    true,
                )])
            })
        }));

        let state = GcState::default();
        let filter = MonitorFilter::new(Vec::new(), crate::gc::default_ignored_resources());
        let (guard, tracker) = install_gate_with_tracker(&registry, &state, &filter);
        let stop = ShutdownController::new();
        let client = MockClient::with_format(ContentFormat::Json);
        let sup = tokio::spawn(supervise(
            client,
            RequestContext::default(),
            registry.clone(),
            state.clone(),
            filter,
            Arc::clone(&tracker),
            stop.signal(),
        ));

        for step in 0..40 {
            plural_step.store(step, Ordering::SeqCst);
            assert_eq!(registry.refresh().await, Ok(()));
            // Alternate between immediate churn (retiring before spawn) and
            // letting the monitor spawn and retire.
            if step % 2 == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        // Wait for all retired monitors to finish exiting and be pruned.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let (unclaimed, claimed, retired) = tracker.counts();
            if unclaimed == 0 && claimed <= 1 && retired == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "tracker sets did not bound after CRD churn: unclaimed={unclaimed}, claimed={claimed}, retired={retired}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(tracker.counts(), (0, 1, 0));

        stop.shutdown();
        sup.await
            .unwrap_or_else(|e| panic!("supervise panicked: {e}"));
        drop(guard);
        assert_eq!(tracker.counts(), (0, 0, 0));
    }

    /// LEAK-2: GC neither raises initial-sync gates nor spawns metadata
    /// monitors for `""/events` or `events.k8s.io/events` (any version), while
    /// `ResourceRegistry` retains both for Namespace deletion and other
    /// consumers (upstream
    /// `pkg/controller/garbagecollector/graph_builder.go:254-257,411-421`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ignored_events_are_not_gated_or_monitored() {
        use rk_client_api::mock::MockClient;

        let builtin = ResourceRegistry::builtin();
        builtin.register(ResourceInfo::new(
            "events.k8s.io",
            "v1beta1",
            "events",
            "Event",
            true,
        ));
        let filter = MonitorFilter::new(Vec::new(), crate::gc::default_ignored_resources());
        let monitored: Vec<GroupVersionResource> = builtin
            .entries()
            .into_iter()
            .map(|(_, info)| info.gvr)
            .filter(|gvr| filter.should_monitor(gvr))
            .collect();
        assert!(
            !monitored
                .iter()
                .any(|g| (g.group.is_empty() || g.group == "events.k8s.io")
                    && g.resource == "events"),
            "monitored set must exclude both Event groups: {monitored:?}"
        );
        assert!(
            monitored
                .iter()
                .any(|g| g.group == "batch" && g.resource == "jobs"),
            "non-ignored resources must remain monitored"
        );
        // Namespace deletion still sees both Event resources in the registry.
        let namespaced = builtin.namespaced();
        assert!(
            namespaced
                .iter()
                .any(|r| r.gvr.group.is_empty() && r.gvr.resource == "events"),
            "registry must keep core v1/events for Namespace deletion"
        );
        assert!(
            namespaced
                .iter()
                .any(|r| r.gvr.group == "events.k8s.io" && r.gvr.resource == "events"),
            "registry must keep events.k8s.io/v1/events for Namespace deletion"
        );

        // An Event-only registry (including dynamic discovery refreshes) raises
        // zero gates and spawns zero monitor tasks.
        let ev_registry = ResourceRegistry::empty();
        let event_resources = vec![
            ResourceInfo::new("", "v1", "events", "Event", true),
            ResourceInfo::new("events.k8s.io", "v1", "events", "Event", true),
            ResourceInfo::new("events.k8s.io", "v1beta1", "events", "Event", true),
        ];
        for r in &event_resources {
            ev_registry.register(r.clone());
        }
        let refresh_list = event_resources.clone();
        ev_registry.set_discovery_source(Arc::new(move || {
            let list = refresh_list.clone();
            Box::pin(async move { Ok(list) })
        }));

        let state = GcState::default();
        let (guard, tracker) = install_gate_with_tracker(&ev_registry, &state, &filter);
        assert!(
            state.monitors_synced(),
            "ignored Event resources must not raise the GC sync gate"
        );
        assert_eq!(tracker.counts(), (0, 0, 0));

        let stop = ShutdownController::new();
        let client = MockClient::with_format(ContentFormat::Json);
        let sup = tokio::spawn(supervise(
            client,
            RequestContext::default(),
            ev_registry.clone(),
            state.clone(),
            filter,
            Arc::clone(&tracker),
            stop.signal(),
        ));

        assert_eq!(ev_registry.refresh().await, Ok(()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(state.monitors_synced());
        assert_eq!(
            tracker.counts(),
            (0, 0, 0),
            "no monitor may be claimed or spawned for ignored Event resources"
        );

        stop.shutdown();
        sup.await
            .unwrap_or_else(|e| panic!("supervise panicked: {e}"));
        drop(guard);
    }

    #[derive(Clone)]
    struct SpyMetaClient {
        inner: rk_client_api::mock::MockClient,
        full_lists: Arc<std::sync::atomic::AtomicUsize>,
        meta_lists: Arc<std::sync::atomic::AtomicUsize>,
        full_watches: Arc<std::sync::atomic::AtomicUsize>,
        meta_watches: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl RkClient for SpyMetaClient {
        type Watch = rk_client_api::mock::MockWatchStream;
        type TypedWatch<T: rk_client_api::ResourceObject> =
            rk_client_api::MappedWatchStream<Self::Watch, T>;

        fn get(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            opts: &rk_client_api::GetOptions,
        ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner.get(ctx, target, opts)
        }
        fn list(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            opts: &ListOptions,
        ) -> impl core::future::Future<
            Output = Result<rk_client_api::ListResult<RawObject>, ClientError>,
        > + Send {
            self.full_lists
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.list(ctx, collection, opts)
        }
        fn list_metadata(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            opts: &ListOptions,
        ) -> impl core::future::Future<
            Output = Result<rk_client_api::ListResult<RawObject>, ClientError>,
        > + Send {
            self.meta_lists
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.list(ctx, collection, opts)
        }
        fn create(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            body: rk_client_api::EncodedBody,
            opts: &rk_client_api::CreateOptions,
        ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner.create(ctx, collection, body, opts)
        }
        fn update(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            body: rk_client_api::EncodedBody,
            opts: &rk_client_api::UpdateOptions,
        ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner.update(ctx, target, body, opts)
        }
        fn patch(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            patch: rk_client_api::PatchBody,
            opts: &rk_client_api::PatchOptions,
        ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner.patch(ctx, target, patch, opts)
        }
        fn delete(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            opts: &rk_client_api::DeleteOptions,
        ) -> impl core::future::Future<
            Output = Result<rk_client_api::DeleteResult<RawObject>, ClientError>,
        > + Send {
            self.inner.delete(ctx, target, opts)
        }
        fn delete_collection(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            opts: &rk_client_api::DeleteCollectionOptions,
        ) -> impl core::future::Future<
            Output = Result<rk_client_api::DeleteCollectionResult, ClientError>,
        > + Send {
            self.inner.delete_collection(ctx, collection, opts)
        }
        fn watch(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            opts: &WatchOptions,
        ) -> impl core::future::Future<Output = Result<Self::Watch, ClientError>> + Send {
            self.full_watches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.watch(ctx, collection, opts)
        }
        fn watch_metadata(
            &self,
            ctx: &RequestContext,
            collection: &CollectionRef,
            opts: &WatchOptions,
        ) -> impl core::future::Future<Output = Result<Self::Watch, ClientError>> + Send {
            self.meta_watches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.watch(ctx, collection, opts)
        }
        fn watch_typed<T: rk_client_api::ResourceObject>(
            &self,
            ctx: &RequestContext,
            namespace: NamespaceScope,
            opts: &WatchOptions,
        ) -> impl core::future::Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
        {
            rk_client_api::watch_typed_mapped(self, ctx, namespace, opts)
        }
        fn get_subresource(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            opts: &rk_client_api::GetOptions,
        ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner.get_subresource(ctx, target, subresource, opts)
        }
        fn update_subresource(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            body: rk_client_api::EncodedBody,
            opts: &rk_client_api::UpdateOptions,
        ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner
                .update_subresource(ctx, target, subresource, body, opts)
        }
        fn patch_subresource(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            patch: rk_client_api::PatchBody,
            opts: &rk_client_api::PatchOptions,
        ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner
                .patch_subresource(ctx, target, subresource, patch, opts)
        }
        fn create_subresource(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            body: rk_client_api::EncodedBody,
            opts: &rk_client_api::CreateOptions,
        ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
            self.inner
                .create_subresource(ctx, target, subresource, body, opts)
        }
    }

    /// Verifies `Monitor` decodes Protobuf & JSON `PartialObjectMetadata` items
    /// and invokes `RkClient::list_metadata` + `RkClient::watch_metadata`
    /// rather than full `list` / `watch`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn monitor_uses_metadata_list_and_watch_verbs() {
        use rk_client_api::ObjectRef;
        use rk_client_api::mock::{MockClient, MockWatchStream};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let inner = MockClient::with_format(ContentFormat::Protobuf);
        let gvr = GroupVersionResource::new("example.com", "v1", "widgets");
        let target = ObjectRef::namespaced(gvr.clone(), "default", "w1");
        let item = PartialObjectMetadata {
            type_meta: rk_api_meta::TypeMeta::new("meta.k8s.io/v1", "PartialObjectMetadata"),
            metadata: ObjectMeta {
                name: "w1".to_owned(),
                namespace: "default".to_owned(),
                uid: "uid-w1".to_owned(),
                resource_version: "1".to_owned(),
                ..ObjectMeta::default()
            },
        };
        let Ok(proto_body) = crate::resource::encode_message(&item, ContentFormat::Protobuf) else {
            panic!("protobuf encode failed");
        };
        assert!(
            inner
                .seed_object(
                    &target,
                    RawObject::from_body(proto_body).with_resource_version("1")
                )
                .is_ok()
        );
        let (_wh, ws) = MockWatchStream::pair();
        inner.enqueue_watch(ws);

        let spy = SpyMetaClient {
            inner,
            full_lists: Arc::new(AtomicUsize::new(0)),
            meta_lists: Arc::new(AtomicUsize::new(0)),
            full_watches: Arc::new(AtomicUsize::new(0)),
            meta_watches: Arc::new(AtomicUsize::new(0)),
        };

        let registry = ResourceRegistry::empty();
        registry.register(ResourceInfo::new(
            "example.com",
            "v1",
            "widgets",
            "Widget",
            true,
        ));
        let state = GcState::default();
        let filter = MonitorFilter::new(Vec::new(), crate::gc::default_ignored_resources());
        let (guard, tracker) = install_gate_with_tracker(&registry, &state, &filter);
        let stop = ShutdownController::new();
        let sup = tokio::spawn(supervise(
            spy.clone(),
            RequestContext::default(),
            registry,
            state.clone(),
            filter,
            tracker,
            stop.signal(),
        ));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !state.monitors_synced() || spy.meta_watches.load(Ordering::SeqCst) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "monitor never synced via metadata verbs"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(spy.full_lists.load(Ordering::SeqCst), 0);
        assert_eq!(spy.full_watches.load(Ordering::SeqCst), 0);
        assert!(spy.meta_lists.load(Ordering::SeqCst) >= 1);
        assert!(spy.meta_watches.load(Ordering::SeqCst) >= 1);

        stop.shutdown();
        sup.await
            .unwrap_or_else(|e| panic!("supervise panicked: {e}"));
        drop(guard);
    }

    #[test]
    fn modified_event_with_unchanged_gc_meta_updates_rv_in_place() {
        use rk_client_api::mock::MockClient;

        let info = ResourceInfo::new("coordination.k8s.io", "v1", "leases", "Lease", true);
        let state = GcState::default();
        let mut mon = Monitor {
            client: MockClient::default(),
            request: RequestContext::default(),
            info,
            api_version: "coordination.k8s.io/v1".to_owned(),
            source_id: 7,
            state: state.clone(),
            cache: HashMap::new(),
            by_coord: HashMap::new(),
            max_seen_rv: None,
            synced: true,
        };
        let raw_meta = |rv: &str, finalizers: Vec<String>| {
            let item = PartialObjectMetadata {
                type_meta: rk_api_meta::TypeMeta::new("meta.k8s.io/v1", "PartialObjectMetadata"),
                metadata: ObjectMeta {
                    name: "node-1".to_owned(),
                    namespace: "kube-node-lease".to_owned(),
                    uid: "uid-lease-1".to_owned(),
                    resource_version: rv.to_owned(),
                    finalizers,
                    ..ObjectMeta::default()
                },
            };
            let body = crate::resource::encode_message(&item, ContentFormat::Json).unwrap();
            RawObject::from_body(body).with_resource_version(rv)
        };

        assert!(matches!(
            mon.apply_event(ClientWatchEvent::Added(raw_meta("10", Vec::new()))),
            EventOutcome::Applied
        ));
        assert!(matches!(
            mon.apply_event(ClientWatchEvent::Modified(raw_meta("11", Vec::new()))),
            EventOutcome::Applied
        ));
        assert_eq!(
            mon.cache
                .get("uid-lease-1")
                .map(|m| m.resource_version.as_str()),
            Some("11")
        );
        let graph_rv = state.with_graph(|g| {
            g.node("uid-lease-1")
                .and_then(|n| n.observations.get_by(7, "coordination.k8s.io/v1").cloned())
                .map(|o| o.resource_version)
        });
        assert_eq!(graph_rv.as_deref(), Some("11"));

        // A subsequent GC-relevant change (finalizer added) still takes the full path.
        assert!(matches!(
            mon.apply_event(ClientWatchEvent::Modified(raw_meta(
                "12",
                vec!["example.com/keep".to_owned()]
            ))),
            EventOutcome::Applied
        ));
        assert_eq!(
            mon.cache
                .get("uid-lease-1")
                .map(|m| m.finalizers.as_slice()),
            Some(&["example.com/keep".to_owned()][..])
        );
    }
}
