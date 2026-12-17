//! `dst_watch_conformance` with the simulator swapped out for the real [`MvccCacher`].
//!
//! Identical writers, compactor (+ seeded `CompactionJump`), unfiltered and
//! `app=web` informers, WatchList relists, resumes and oracles as
//! `crates/rk-dst/tests/dst_watch_conformance.rs`. The store under test is
//! `MvccCacher` behind [`crate::common::DstMvcc`], configured with a small seeded per-watcher
//! queue capacity (2–6 events) so paused informers overflow their bounded queue and
//! must observe a deterministic mid-stream `410 Gone` — and still never miss or
//! duplicate an event across resumes (exit criterion 2).
//!
//! Original module docs follow.
//!
//! Watch conformance under concurrent mutation and compaction.
//!
//! Writers create/relabel/delete pods (`app` flips between `web` and `db`), a
//! compactor advances the compaction floor (plus seeded `CompactionJump` faults), and
//! two client-go-style informers consume watches:
//!
//! * an unfiltered informer, and
//! * a `labelSelector=app=web` informer fed through [`SelectorWatchFilter`], which must
//!   synthesise `ADDED` on selector enter and `DELETED` (previous object) on exit.
//!
//! Informers start with WatchList (`sendInitialEvents=true` → `ADDED`… + the
//! `initial-events-end` BOOKMARK), randomly pause (falling behind compaction), drop
//! and resume their watch from the last delivered RV, and relist on `410 Gone`.
//! Properties: strictly increasing event RVs per watch, no gaps/duplicates across
//! resumes (checked against the store's full commit log), `prev` consistency, exact
//! selector-transition semantics, and final cache convergence to the store.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::panic, clippy::unreachable)]

use std::cell::Cell;
use std::collections::BTreeMap;

use crate::common::DstMvcc;
use rk_dst::oracle::FilteredEvent;
use rk_dst::{
    DstCtx, DstRng, Fault, FaultPlan, SelectorWatchFilter, Sweep, dst_always, dst_sometimes,
    dst_unreachable, yield_now, yield_ticks,
};
use rk_meta_soa::LabelSelector;
use rk_mvcc_cacher::{MvccCacher, MvccConfig, MvccWatch};
use rk_store_api::{Bytes, KvStore, Revision, StoreError, TxnRequest, WatchCursor, WatchEvent};
use serde_json::json;

const PREFIX: &[u8] = b"/registry/pods/default/";

struct Informer {
    filter: Option<SelectorWatchFilter>,
    state: BTreeMap<Bytes, (Bytes, Revision)>,
    last_rev: Revision,
    /// Unbroken watch segments: (resume point, delivered event RVs).
    segments: Vec<(Revision, Vec<Revision>)>,
}

impl Informer {
    fn new(filter: Option<SelectorWatchFilter>) -> Self {
        Informer {
            filter,
            state: BTreeMap::new(),
            last_rev: Revision(0),
            segments: Vec::new(),
        }
    }

    fn passes(&self, raw: &[u8]) -> bool {
        self.filter.as_ref().is_none_or(|f| f.matches(raw))
    }

    fn map(&self, ev: &WatchEvent) -> Option<FilteredEvent> {
        match &self.filter {
            Some(f) => f.apply(ev),
            None => {
                let object = match ev {
                    WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => {
                        Some(entry.clone())
                    }
                    WatchEvent::Deleted { prev, .. } => Some(prev.clone()),
                    WatchEvent::Bookmark { .. } => None,
                };
                Some(FilteredEvent {
                    kind: ev.type_str(),
                    object,
                    rev: ev.rev(),
                })
            }
        }
    }

    /// WatchList relist: initial ADDED events then the initial-events-end bookmark.
    fn relist(&mut self, store: &DstMvcc) -> MvccWatch {
        let mut w = store.watch_list(PREFIX).expect("watch_list never fails");
        self.state.clear();
        let mut max_initial = Revision(0);
        loop {
            match w.try_next().expect("initial events are buffered") {
                Some(WatchEvent::Added { entry }) => {
                    max_initial = max_initial.max(entry.mod_rev);
                    if self.passes(&entry.value) {
                        self.state.insert(entry.key, (entry.value, entry.mod_rev));
                    }
                }
                Some(WatchEvent::Bookmark {
                    rev,
                    initial_events_end: true,
                }) => {
                    dst_always!(
                        rev >= max_initial,
                        "initial-events-end bookmark covers the snapshot"
                    );
                    dst_sometimes!(true, "watchlist initial-events-end bookmark delivered");
                    self.last_rev = rev;
                    self.segments.push((rev, Vec::new()));
                    return w;
                }
                other => dst_unreachable!(
                    "unexpected event during WatchList initial events",
                    "{other:?}"
                ),
            }
        }
    }

    fn apply(&mut self, ev: &WatchEvent) {
        let Some(fe) = self.map(ev) else { return };
        dst_always!(
            fe.rev > self.last_rev,
            "watch events strictly increase after resume point",
            "{} <= {}",
            fe.rev,
            self.last_rev
        );
        self.last_rev = fe.rev;
        self.segments.last_mut().expect("segment").1.push(fe.rev);
        let obj = fe.object.expect("no bookmarks after initial events");
        let raw_modified = matches!(ev, WatchEvent::Modified { .. });
        match fe.kind {
            "ADDED" => {
                dst_always!(
                    !self.state.contains_key(&obj.key),
                    "ADDED only for objects absent from the cache"
                );
                if raw_modified {
                    dst_sometimes!(true, "selector enter synthesized ADDED");
                }
                self.state.insert(obj.key, (obj.value, fe.rev));
            }
            "MODIFIED" => {
                let prev = match ev {
                    WatchEvent::Modified { prev, .. } => prev.mod_rev,
                    _ => unreachable!(),
                };
                let cached = self.state.get(&obj.key).map(|v| v.1);
                dst_always!(
                    cached == Some(prev),
                    "MODIFIED prev matches the informer cache",
                    "{cached:?} vs {prev}"
                );
                self.state.insert(obj.key, (obj.value, fe.rev));
            }
            "DELETED" => {
                let cached = self.state.remove(&obj.key);
                dst_always!(
                    cached.is_some_and(|c| c.1 == obj.mod_rev),
                    "DELETED carries the cached previous object"
                );
                if raw_modified {
                    dst_sometimes!(true, "selector exit synthesized DELETED");
                }
            }
            other => dst_unreachable!("unknown event kind", "{other}"),
        }
    }
}

async fn run_informer(
    store: DstMvcc,
    mut inf: Informer,
    mut rng: DstRng,
    done: &Cell<usize>,
    producers: usize,
) -> Informer {
    let mut w = inf.relist(&store);
    loop {
        if rng.chance(1, 5) {
            yield_ticks(rng.gen_range(0..12) as u32).await;
        }
        if rng.chance(1, 8) {
            match store.subscribe(PREFIX, inf.last_rev) {
                Ok(nw) => {
                    w = nw;
                    inf.segments.push((inf.last_rev, Vec::new()));
                    dst_sometimes!(true, "watch resumed from last delivered RV");
                }
                Err(StoreError::Compacted { .. }) => {
                    dst_sometimes!(true, "410 Gone on stale resume forces relist");
                    w = inf.relist(&store);
                }
                Err(e) => panic!("subscribe failed: {e}"),
            }
        }
        match w.try_next() {
            Ok(Some(ev)) => inf.apply(&ev),
            Ok(None) if done.get() == producers => return inf,
            Ok(None) => yield_now().await,
            Err(StoreError::Transient(why)) if why == rk_store_api::WATCH_OVERFLOWED => {
                dst_sometimes!(true, "slow-consumer overflow closes watcher without 410");
                match store.subscribe(PREFIX, inf.last_rev) {
                    Ok(nw) => {
                        w = nw;
                        inf.segments.push((inf.last_rev, Vec::new()));
                    }
                    Err(StoreError::Compacted { .. }) => {
                        w = inf.relist(&store);
                    }
                    Err(e) => panic!("resubscribe after overflow failed: {e}"),
                }
            }
            Err(StoreError::Compacted {
                requested,
                compacted,
            }) => {
                dst_always!(
                    requested < compacted,
                    "410 names a revision past the last delivered one"
                );
                dst_always!(
                    requested >= inf.last_rev,
                    "410 is reported at or after the informer's resume point",
                    "{requested} < {}",
                    inf.last_rev
                );
                dst_sometimes!(true, "410 Gone mid-stream forces relist");
                w = inf.relist(&store);
            }
            Err(e) => panic!("watch failed: {e}"),
        }
    }
}

async fn writer(store: DstMvcc, mut rng: DstRng, ops: usize, done: &Cell<usize>) {
    for generation in 0..ops {
        let key = format!("/registry/pods/default/p{}", rng.gen_index(5));
        let current = match store.get(key.as_bytes(), None).await {
            Ok((cur, _)) => cur,
            Err(StoreError::Transient(_)) => continue,
            Err(e) => panic!("{e}"),
        };
        let app = if rng.gen_bool() { "web" } else { "db" };
        let value =
            serde_json::to_vec(&json!({"metadata": {"labels": {"app": app}}, "gen": generation}))
                .expect("json");
        let req = match current {
            None => TxnRequest::create(key, value),
            Some(cur) if rng.chance(1, 4) => TxnRequest::delete(key, Some(cur.mod_rev)),
            Some(cur) => TxnRequest::update(key, cur.mod_rev, value),
        };
        // Conflicts are expected under concurrency; the write is simply dropped.
        match store.txn(req).await {
            Ok(_) | Err(StoreError::NotFound) => {}
            Err(e) => panic!("{e}"),
        }
    }
    done.set(done.get() + 1);
}

async fn compactor(store: DstMvcc, mut rng: DstRng, done: &Cell<usize>, writers: usize) {
    while done.get() < writers {
        yield_ticks(2 + rng.gen_range(0..6) as u32).await;
        let cur = store.current_revision().get();
        let lag = rng.gen_range(0..4);
        let target = cur.saturating_sub(lag).max(Revision::INITIAL.get());
        store.compact(Revision(target)).await.expect("compact");
    }
    done.set(done.get() + 1);
}

fn check_segments(name: &str, inf: &Informer, audit: &[WatchEvent]) {
    for (start, revs) in &inf.segments {
        let Some(end) = revs.last() else { continue };
        let expected: Vec<Revision> = audit
            .iter()
            .filter(|e| {
                e.rev() > *start
                    && e.rev() <= *end
                    && e.key().is_some_and(|k| k.starts_with(PREFIX))
            })
            .filter(|e| inf.map(e).is_some())
            .map(WatchEvent::rev)
            .collect();
        dst_always!(
            &expected == revs,
            "resumed watch delivers every event exactly once",
            "{name}: segment from {start}: expected {expected:?}, delivered {revs:?}"
        );
    }
}

fn scenario(ctx: &mut DstCtx) -> Result<(), String> {
    let plan =
        FaultPlan::none()
            .rate(Fault::TransientRead, 1, 10)
            .rate(Fault::CompactionJump, 1, 40);
    let queue_capacity = 2 + ctx.rng.gen_index(5);
    let cfg = MvccConfig {
        watch_queue_capacity: queue_capacity,
        ..MvccConfig::default()
    };
    let store = DstMvcc::new(
        MvccCacher::with_config(cfg),
        ctx.fork_rng(1),
        ctx.trace.clone(),
        plan,
    );
    let writers = 2;
    let producers = writers + 1;
    let done = Cell::new(0usize);
    let selector = SelectorWatchFilter::new(LabelSelector::parse("app=web").expect("selector"));
    let (all, web) = (std::cell::RefCell::new(None), std::cell::RefCell::new(None));
    let mut sched = ctx.scheduler().max_rounds(100_000);
    for i in 0..writers {
        let ops = 10 + ctx.rng.gen_index(10);
        sched.spawn(
            format!("writer{i}"),
            writer(store.clone(), ctx.fork_rng(10 + i as u64), ops, &done),
        );
    }
    sched.spawn(
        "compactor",
        compactor(store.clone(), ctx.fork_rng(20), &done, writers),
    );
    let (s1, r1, d1, all_ref) = (store.clone(), ctx.fork_rng(30), &done, &all);
    sched.spawn("informer-all", async move {
        *all_ref.borrow_mut() =
            Some(run_informer(s1, Informer::new(None), r1, d1, producers).await);
    });
    let (s2, r2, d2, web_ref) = (store.clone(), ctx.fork_rng(31), &done, &web);
    sched.spawn("informer-app=web", async move {
        *web_ref.borrow_mut() =
            Some(run_informer(s2, Informer::new(Some(selector)), r2, d2, producers).await);
    });
    sched.run().map_err(|l| format!("livelock: {l:?}"))?;

    let audit = store.audit_log();
    let live = store.snapshot_live();
    for (name, cell) in [("informer-all", &all), ("informer-app=web", &web)] {
        let inf = cell.borrow_mut().take().expect("informer finished");
        check_segments(name, &inf, &audit);
        let expected: BTreeMap<Bytes, (Bytes, Revision)> = live
            .iter()
            .filter(|(_, e)| inf.passes(&e.value))
            .map(|(k, e)| (k.clone(), (e.value.clone(), e.mod_rev)))
            .collect();
        dst_always!(
            inf.state == expected,
            "informer cache converges to the store",
            "{name}: {:?} vs {:?}",
            inf.state.keys(),
            expected.keys()
        );
    }
    let stats = store.store.stats();
    dst_sometimes!(
        stats.watch_overflows > 0,
        "bounded watcher queue overflowed into 410"
    );
    dst_always!(
        stats.watchers == 0,
        "dropped/overflowed cursors are deregistered",
        "{} watchers",
        stats.watchers
    );
    Ok(())
}

#[test]
fn mvcc_cacher_dst_watch_conformance() {
    Sweep::new("mvcc_cacher_dst_watch_conformance")
        .expect_sometimes(&[
            "watchlist initial-events-end bookmark delivered",
            "watch resumed from last delivered RV",
            "410 Gone on stale resume forces relist",
            "410 Gone mid-stream forces relist",
            "selector enter synthesized ADDED",
            "selector exit synthesized DELETED",
            "bounded watcher queue overflowed into 410",
        ])
        .run(scenario);
}
