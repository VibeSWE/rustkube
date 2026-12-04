//! System-default `PodTopologySpread` selector sources (upstream
//! `helper.DefaultSelector`): `Service`s whose selector matches the pod, plus
//! the pod's controlling `ReplicationController` / `ReplicaSet` /
//! `StatefulSet`. A pod with no `topologySpreadConstraints` of its own gets the
//! system-default constraints (`hostname` maxSkew 3, `zone` maxSkew 5,
//! `ScheduleAnyway`) over this selector; an empty selector means no default
//! constraints.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use rk_api_core::core_v1::Pod;
use rk_informer::InformerEvent;
use rk_scheduler_core::LabelSelectorInput;

use crate::objects::{
    ReplicaSetObject, ReplicationControllerObject, ServiceObject, StatefulSetObject,
};
use crate::rv::RvTracker;
use crate::translate::label_selector;

type Selector = Vec<(String, String)>;
type NsName = (String, String);

/// Cached selector sources, keyed by namespace / name. Every change bumps
/// [`Self::generation`] (part of the compiled-pod cache key).
///
/// Like Nodes / Namespaces / Pods, every source kind is admitted by
/// `(uid, resourceVersion)` with the seed list's `resourceVersion` as the
/// floor for unknown keys ([`Self::seal`]), so a buffered stale `Added` /
/// `Modified` can never overwrite a newer seeded selector and a late
/// `Deleted` of a previous incarnation never removes the live one.
#[derive(Debug, Default)]
pub struct DefaultSpreadSources {
    services: HashMap<String, HashMap<String, Selector>>,
    rcs: HashMap<NsName, Selector>,
    rss: HashMap<NsName, LabelSelectorInput>,
    sss: HashMap<NsName, LabelSelectorInput>,
    rv: [RvTracker; 4],
    generation: u64,
}

/// Selector-source kind (one `resourceVersion` domain each).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SpreadSourceKind {
    /// `core/v1` `Service`.
    Service,
    /// `core/v1` `ReplicationController`.
    ReplicationController,
    /// `apps/v1` `ReplicaSet`.
    ReplicaSet,
    /// `apps/v1` `StatefulSet`.
    StatefulSet,
}

impl SpreadSourceKind {
    const fn index(self) -> usize {
        match self {
            Self::Service => 0,
            Self::ReplicationController => 1,
            Self::ReplicaSet => 2,
            Self::StatefulSet => 3,
        }
    }
}

/// One selector-source informer event.
#[derive(Debug)]
pub enum SpreadSourceEvent {
    /// `core/v1` `Service`.
    Service(InformerEvent<ServiceObject>),
    /// `core/v1` `ReplicationController`.
    ReplicationController(InformerEvent<ReplicationControllerObject>),
    /// `apps/v1` `ReplicaSet`.
    ReplicaSet(InformerEvent<ReplicaSetObject>),
    /// `apps/v1` `StatefulSet`.
    StatefulSet(InformerEvent<StatefulSetObject>),
}

impl SpreadSourceEvent {
    /// Source kind.
    #[must_use]
    pub fn kind(&self) -> SpreadSourceKind {
        match self {
            Self::Service(_) => SpreadSourceKind::Service,
            Self::ReplicationController(_) => SpreadSourceKind::ReplicationController,
            Self::ReplicaSet(_) => SpreadSourceKind::ReplicaSet,
            Self::StatefulSet(_) => SpreadSourceKind::StatefulSet,
        }
    }

    /// `(namespace/name, uid, resourceVersion, is_delete)`.
    fn admission(&self) -> (String, &str, &str, bool) {
        fn of(m: &rk_api_meta::ObjectMeta, del: bool) -> (String, &str, &str, bool) {
            (
                format!("{}/{}", m.namespace, m.name),
                m.uid.as_str(),
                m.resource_version.as_str(),
                del,
            )
        }
        match self {
            Self::Service(e) => {
                let (o, del) = split(e);
                of(&o.0.metadata, del)
            }
            Self::ReplicationController(e) => {
                let (o, del) = split(e);
                of(&o.0.metadata, del)
            }
            Self::ReplicaSet(e) => {
                let (o, del) = split(e);
                of(&o.0.metadata, del)
            }
            Self::StatefulSet(e) => {
                let (o, del) = split(e);
                of(&o.0.metadata, del)
            }
        }
    }
}

fn split<T>(e: &InformerEvent<T>) -> (&Arc<T>, bool) {
    match e {
        InformerEvent::Deleted(o) => (o, true),
        InformerEvent::Added(o)
        | InformerEvent::Resync(o)
        | InformerEvent::Modified { new: o, .. } => (o, false),
    }
}

fn key(ns: &str, name: &str) -> NsName {
    (ns.to_owned(), name.to_owned())
}

impl DefaultSpreadSources {
    /// Change counter.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Raises the `resourceVersion` floor of `kind` to the seed list's
    /// `list_rv` (call after seeding that kind from its lister snapshot).
    pub fn seal(&mut self, kind: SpreadSourceKind, list_rv: &str) {
        if let Some(t) = self.rv.get_mut(kind.index()) {
            t.seal(list_rv);
        }
    }

    /// Applies a selector-source event; returns `true` when it changed state.
    /// Stale events (not newer than the last applied `resourceVersion` of
    /// the key / the seed floor, or a delete of another UID) are dropped.
    pub fn apply(&mut self, event: &SpreadSourceEvent) -> bool {
        let (rv_key, uid, rv, del) = event.admission();
        let Some(tracker) = self.rv.get_mut(event.kind().index()) else {
            return false;
        };
        let admitted = if del {
            tracker.admit_delete(&rv_key, uid, rv)
        } else {
            tracker.admit_upsert(&rv_key, uid, rv)
        };
        if !admitted {
            return false;
        }
        let changed = match event {
            SpreadSourceEvent::Service(e) => {
                let (o, del) = split(e);
                let m = &o.0.metadata;
                // `nil` selectors match nothing; empty ones contribute nothing.
                let sel = (!del)
                    .then(|| o.0.spec.selector.as_ref())
                    .flatten()
                    .filter(|s| !s.is_empty())
                    .map(pairs);
                let ns = self.services.entry(m.namespace.clone()).or_default();
                let changed = match sel {
                    Some(sel) if ns.get(&m.name) == Some(&sel) => false,
                    Some(sel) => {
                        ns.insert(m.name.clone(), sel);
                        true
                    }
                    None => ns.remove(&m.name).is_some(),
                };
                if ns.is_empty() {
                    self.services.remove(&m.namespace);
                }
                changed
            }
            SpreadSourceEvent::ReplicationController(e) => {
                let (o, del) = split(e);
                let m = &o.0.metadata;
                let sel = (!del)
                    .then(|| o.0.spec.selector.as_ref().map(pairs))
                    .flatten();
                update(&mut self.rcs, key(&m.namespace, &m.name), sel)
            }
            SpreadSourceEvent::ReplicaSet(e) => {
                let (o, del) = split(e);
                let m = &o.0.metadata;
                let sel = (!del)
                    .then(|| label_selector(o.0.spec.selector.as_deref()))
                    .flatten();
                update(&mut self.rss, key(&m.namespace, &m.name), sel)
            }
            SpreadSourceEvent::StatefulSet(e) => {
                let (o, del) = split(e);
                let m = &o.0.metadata;
                let sel = (!del)
                    .then(|| label_selector(o.0.spec.selector.as_deref()))
                    .flatten();
                update(&mut self.sss, key(&m.namespace, &m.name), sel)
            }
        };
        if changed {
            self.generation += 1;
        }
        changed
    }

    /// Upstream `DefaultSelector(pod)`; `None` when empty (no defaults).
    #[must_use]
    pub fn selector_for(&self, pod: &Pod) -> Option<LabelSelectorInput> {
        let meta = &pod.metadata;
        let has = |k: &str, v: &str| {
            meta.labels
                .as_ref()
                .is_some_and(|l| l.get(k).is_some_and(|x| x == v))
        };
        let mut set: BTreeMap<&str, &str> = BTreeMap::new();
        if let Some(svcs) = self.services.get(&meta.namespace) {
            for sel in svcs.values() {
                if sel.iter().all(|(k, v)| has(k, v)) {
                    set.extend(sel.iter().map(|(k, v)| (k.as_str(), v.as_str())));
                }
            }
        }
        let mut out = LabelSelectorInput::default();
        let owner = meta
            .owner_references
            .iter()
            .find(|o| o.controller == Some(true));
        if let Some(owner) = owner {
            let k = key(&meta.namespace, &owner.name);
            match (owner.api_version.as_str(), owner.kind.as_str()) {
                ("v1", "ReplicationController") => {
                    if let Some(sel) = self.rcs.get(&k) {
                        set.extend(sel.iter().map(|(k, v)| (k.as_str(), v.as_str())));
                    }
                }
                ("apps/v1", "ReplicaSet") => extend(&mut out, self.rss.get(&k)),
                ("apps/v1", "StatefulSet") => extend(&mut out, self.sss.get(&k)),
                _ => {}
            }
        }
        let mut labels: Selector = set
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        labels.append(&mut out.match_labels);
        out.match_labels = labels;
        (!out.match_labels.is_empty() || !out.match_expressions.is_empty()).then_some(out)
    }
}

fn pairs(m: &BTreeMap<String, String>) -> Selector {
    m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn update<V: PartialEq>(map: &mut HashMap<NsName, V>, k: NsName, v: Option<V>) -> bool {
    match v {
        Some(v) if map.get(&k) == Some(&v) => false,
        Some(v) => {
            map.insert(k, v);
            true
        }
        None => map.remove(&k).is_some(),
    }
}

/// `selector.Add(LabelSelectorAsSelector(sel).Requirements()...)`.
fn extend(out: &mut LabelSelectorInput, sel: Option<&LabelSelectorInput>) {
    if let Some(sel) = sel {
        out.match_labels.extend(sel.match_labels.iter().cloned());
        out.match_expressions
            .extend(sel.match_expressions.iter().cloned());
    }
}
