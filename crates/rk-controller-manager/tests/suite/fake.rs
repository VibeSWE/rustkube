//! In-memory fake kube-apiserver implementing [`RkClient`] (and
//! [`FencedWriteClient`]) with the semantics the controllers depend on:
//! UID / `resourceVersion` / `generateName` / `creationTimestamp` assignment,
//! optimistic concurrency, `/status` and `/finalize` subresources, generation
//! bumps on spec changes, finalizer-gated deletion with
//! `Orphan` / `Foreground` / `Background` propagation finalizers, namespace
//! lifecycle admission, JSON merge patch (with `uid` / `resourceVersion`
//! preconditions), resumable watches, and an optional instant kubelet.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_apps::{Deployment, ReplicaSet};
use rk_api_coordination::Lease;
use rk_api_core::{
    ConfigMap, Namespace, Node, Pod, PodCondition, PodIP, Secret, Service, ServiceAccount,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::{ListMeta, ObjectMeta, Status, Time};
use rk_client_api::mock::{MockWatchHandle, MockWatchStream};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, ListOptions, ListResult, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    PatchType, RawObject, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions,
    WatchOptions, watch_typed_mapped,
};
use rk_controller_manager::{ApiKind, Kube};
use rk_controller_runtime::{ControllerError, FencedWriteClient, FencingToken};

// ---------------------------------------------------------------------------
// Erased typed objects
// ---------------------------------------------------------------------------

pub(crate) trait Obj: Send + Sync + Any {
    fn meta(&self) -> &ObjectMeta;
    fn meta_mut(&mut self) -> &mut ObjectMeta;
    fn encode_json(&self) -> EncodedBody;
    fn clone_box(&self) -> Box<dyn Obj>;
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    /// Copies `from`'s status into `self`.
    fn take_status(&mut self, from: &dyn Obj);
    /// `true` when spec is unchanged.
    fn spec_eq(&self, other: &dyn Obj) -> bool;
}

fn encode_kube<T: ApiKind>(o: &Kube<T>) -> EncodedBody {
    o.encode(ContentFormat::Json).unwrap()
}

macro_rules! obj_impl {
    ($t:ty, $($mode:ident)?) => {
        impl Obj for Kube<$t> {
            fn meta(&self) -> &ObjectMeta {
                &self.0.metadata
            }
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.0.metadata
            }
            fn encode_json(&self) -> EncodedBody {
                encode_kube(self)
            }
            fn clone_box(&self) -> Box<dyn Obj> {
                Box::new(self.clone())
            }
            fn as_any(&self) -> &dyn Any {
                self
            }
            fn as_any_mut(&mut self) -> &mut dyn Any {
                self
            }
            obj_impl!(@status $t, $($mode)?);
        }
    };
    (@status $t:ty, status) => {
        fn take_status(&mut self, from: &dyn Obj) {
            if let Some(o) = from.as_any().downcast_ref::<Self>() {
                self.0.status = o.0.status.clone();
            }
        }
        fn spec_eq(&self, other: &dyn Obj) -> bool {
            other.as_any().downcast_ref::<Self>().is_some_and(|o| o.0.spec == self.0.spec)
        }
    };
    (@status $t:ty, spec) => {
        fn take_status(&mut self, _from: &dyn Obj) {}
        fn spec_eq(&self, other: &dyn Obj) -> bool {
            other.as_any().downcast_ref::<Self>().is_some_and(|o| o.0.spec == self.0.spec)
        }
    };
    (@status $t:ty, ) => {
        fn take_status(&mut self, _from: &dyn Obj) {}
        fn spec_eq(&self, _other: &dyn Obj) -> bool {
            true
        }
    };
}

obj_impl!(Pod, status);
obj_impl!(ReplicaSet, status);
obj_impl!(Deployment, status);
obj_impl!(Service, status);
obj_impl!(Node, status);
obj_impl!(Namespace, status);
obj_impl!(Lease, spec);
obj_impl!(ConfigMap,);
obj_impl!(Secret,);
obj_impl!(ServiceAccount,);
obj_impl!(EndpointSlice,);

type DecodeFn = fn(&EncodedBody) -> Result<Box<dyn Obj>, ClientError>;

fn decode_box<T: ApiKind>(body: &EncodedBody) -> Result<Box<dyn Obj>, ClientError>
where
    Kube<T>: Obj,
{
    Kube::<T>::decode(body).map(|o| Box::new(o) as Box<dyn Obj>)
}

struct KindStore {
    decode: DecodeFn,
    namespaced: bool,
    objects: BTreeMap<(String, String), Box<dyn Obj>>,
    events: Vec<(u64, u8, String, EncodedBody)>,
    watchers: Vec<(Option<String>, MockWatchHandle)>,
}

const EV_ADDED: u8 = 0;
const EV_MODIFIED: u8 = 1;
const EV_DELETED: u8 = 2;

fn gvr_key(group: &str, resource: &str) -> String {
    format!("{group}/{resource}")
}

type Observer = Box<dyn Fn(&[Pod]) + Send + Sync>;
type RsObserver = Box<dyn Fn(&[ReplicaSet]) + Send + Sync>;

struct State {
    rv: u64,
    uid_seq: u64,
    kinds: HashMap<String, KindStore>,
}

/// Fake API server (cheaply cloneable handle).
#[derive(Clone)]
pub(crate) struct FakeServer {
    state: Arc<Mutex<State>>,
    kubelet: Arc<AtomicBool>,
    observer: Arc<Mutex<Option<Observer>>>,
    rs_observer: Arc<Mutex<Option<RsObserver>>>,
    /// Fenced writes rejected because the token was stale.
    pub(crate) fenced_rejections: Arc<AtomicUsize>,
    /// Mutations served (create/update/patch/delete).
    pub(crate) writes: Arc<AtomicUsize>,
    lease_target: Arc<Mutex<Option<(String, String)>>>,
}

fn status_err(code: i32, reason: &str, message: String) -> ClientError {
    ClientError::from_status(Status {
        status: "Failure".to_owned(),
        message,
        reason: reason.to_owned(),
        code,
        ..Status::default()
    })
}

pub(crate) fn not_found(what: &str) -> ClientError {
    status_err(404, "NotFound", format!("{what} not found"))
}

fn conflict(msg: String) -> ClientError {
    status_err(409, "Conflict", msg)
}

fn now() -> Time {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Time::from_unix_seconds(i64::try_from(secs).unwrap_or(0))
}

fn scope_ns(scope: &NamespaceScope) -> Option<String> {
    match scope {
        NamespaceScope::Namespaced(ns) => Some(ns.clone()),
        _ => None,
    }
}

impl Default for FakeServer {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeServer {
    pub(crate) fn new() -> Self {
        let mut kinds = HashMap::new();
        let mut reg = |group: &str, resource: &str, decode: DecodeFn, namespaced: bool| {
            kinds.insert(
                gvr_key(group, resource),
                KindStore {
                    decode,
                    namespaced,
                    objects: BTreeMap::new(),
                    events: Vec::new(),
                    watchers: Vec::new(),
                },
            );
        };
        reg("", "pods", decode_box::<Pod>, true);
        reg("", "services", decode_box::<Service>, true);
        reg("", "nodes", decode_box::<Node>, false);
        reg("", "namespaces", decode_box::<Namespace>, false);
        reg("", "configmaps", decode_box::<ConfigMap>, true);
        reg("", "secrets", decode_box::<Secret>, true);
        reg("", "serviceaccounts", decode_box::<ServiceAccount>, true);
        reg("apps", "replicasets", decode_box::<ReplicaSet>, true);
        reg("apps", "deployments", decode_box::<Deployment>, true);
        reg(
            "discovery.k8s.io",
            "endpointslices",
            decode_box::<EndpointSlice>,
            true,
        );
        reg("coordination.k8s.io", "leases", decode_box::<Lease>, true);
        Self {
            state: Arc::new(Mutex::new(State {
                rv: 1,
                uid_seq: 0,
                kinds,
            })),
            kubelet: Arc::new(AtomicBool::new(true)),
            observer: Arc::default(),
            rs_observer: Arc::default(),
            fenced_rejections: Arc::default(),
            writes: Arc::default(),
            lease_target: Arc::default(),
        }
    }

    /// Installs a hook invoked with every live pod after each pod mutation.
    pub(crate) fn set_observer(&self, f: impl Fn(&[Pod]) + Send + Sync + 'static) {
        *self.observer.lock().unwrap() = Some(Box::new(f));
    }

    /// Installs a hook invoked with every ReplicaSet after each ReplicaSet mutation.
    pub(crate) fn set_rs_observer(&self, f: impl Fn(&[ReplicaSet]) + Send + Sync + 'static) {
        *self.rs_observer.lock().unwrap() = Some(Box::new(f));
    }

    /// Lease validated by the [`FencedWriteClient`] implementation.
    pub(crate) fn set_fencing_lease(&self, ns: &str, name: &str) {
        *self.lease_target.lock().unwrap() = Some((ns.to_owned(), name.to_owned()));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // ----- typed test helpers -------------------------------------------------

    pub(crate) fn get<T: ApiKind>(&self, ns: &str, name: &str) -> Option<T>
    where
        Kube<T>: Obj,
    {
        let st = self.lock();
        let ks = st.kinds.get(&gvr_key(T::GROUP, T::RESOURCE))?;
        let ns = if T::NAMESPACED { ns } else { "" };
        ks.objects
            .get(&(ns.to_owned(), name.to_owned()))
            .and_then(|o| o.as_any().downcast_ref::<Kube<T>>())
            .map(|k| k.0.clone())
    }

    pub(crate) fn list<T: ApiKind>(&self, ns: Option<&str>) -> Vec<T>
    where
        Kube<T>: Obj,
    {
        let st = self.lock();
        let Some(ks) = st.kinds.get(&gvr_key(T::GROUP, T::RESOURCE)) else {
            return Vec::new();
        };
        ks.objects
            .iter()
            .filter(|((n, _), _)| ns.is_none_or(|want| want == n))
            .filter_map(|(_, o)| o.as_any().downcast_ref::<Kube<T>>())
            .map(|k| k.0.clone())
            .collect()
    }

    pub(crate) async fn create_obj<T: ApiKind>(&self, obj: T) -> T
    where
        Kube<T>: Obj,
    {
        let ctx = RequestContext::default();
        self.create_typed(&ctx, &Kube::new(obj), &CreateOptions::default())
            .await
            .unwrap()
            .0
    }

    pub(crate) async fn update_obj<T: ApiKind>(&self, obj: T) -> Result<T, ClientError>
    where
        Kube<T>: Obj,
    {
        let ctx = RequestContext::default();
        self.update_typed(&ctx, &Kube::new(obj), &UpdateOptions::default())
            .await
            .map(|k| k.0)
    }

    pub(crate) async fn delete_obj<T: ApiKind>(
        &self,
        ns: &str,
        name: &str,
        policy: Option<&str>,
    ) -> Result<(), ClientError>
    where
        Kube<T>: Obj,
    {
        let ctx = RequestContext::default();
        let scope = if T::NAMESPACED {
            NamespaceScope::namespaced(ns.to_owned())
        } else {
            NamespaceScope::Cluster
        };
        let opts = DeleteOptions {
            propagation_policy: policy.map(str::to_owned),
            ..DeleteOptions::default()
        };
        self.delete(&ctx, &ObjectRef::new(Kube::<T>::gvr(), scope, name), &opts)
            .await
            .map(|_| ())
    }

    /// Debug dump of every stored object in `ns` (JSON, truncated).
    pub(crate) fn dump(&self, ns: &str) -> String {
        let st = self.lock();
        let mut out = String::new();
        let mut keys: Vec<&String> = st.kinds.keys().collect();
        keys.sort();
        for k in keys {
            for ((n, name), o) in &st.kinds[k].objects {
                if !n.is_empty() && n != ns {
                    continue;
                }
                let body = o.encode_json();
                let json = String::from_utf8_lossy(body.as_slice());
                let json: String = json.chars().take(1500).collect();
                write!(out, "\n## {k} {n}/{name}: {json}").unwrap();
            }
        }
        out
    }

    // ----- core mechanics -----------------------------------------------------

    fn emit(ks: &mut KindStore, rv: u64, ev: u8, obj: &dyn Obj) {
        let body = obj.encode_json();
        let ns = obj.meta().namespace.clone();
        ks.watchers.retain(|(filter, h)| {
            if filter.as_ref().is_some_and(|f| *f != ns) {
                return true;
            }
            let raw = RawObject::from_body(body.clone()).with_resource_version(rv.to_string());
            let event = match ev {
                EV_ADDED => ClientWatchEvent::Added(raw),
                EV_MODIFIED => ClientWatchEvent::Modified(raw),
                _ => ClientWatchEvent::Deleted(raw),
            };
            h.push_event(event)
        });
        ks.events.push((rv, ev, ns, body));
    }

    fn notify(&self, key: &str) {
        if key == gvr_key("apps", "replicasets") {
            let rss = self.list::<ReplicaSet>(None);
            if let Some(f) = self.rs_observer.lock().unwrap().as_ref() {
                f(&rss);
            }
            return;
        }
        if key != gvr_key("", "pods") {
            return;
        }
        let pods = self.list::<Pod>(None);
        let pods: Vec<Pod> = pods
            .into_iter()
            .filter(|p| p.metadata.deletion_timestamp.is_none())
            .collect();
        if let Some(f) = self.observer.lock().unwrap().as_ref() {
            f(&pods);
        }
    }

    fn kubelet_run(&self, obj: &mut dyn Obj, seq: u64) {
        if !self.kubelet.load(Ordering::SeqCst) {
            return;
        }
        if let Some(pod) = obj.as_any_mut().downcast_mut::<Kube<Pod>>() {
            let t = now();
            pod.status.phase = "Running".to_owned();
            let ip = format!(
                "10.{}.{}.{}",
                (seq >> 16) & 0xff,
                (seq >> 8) & 0xff,
                seq & 0xff
            );
            pod.status.pod_ip.clone_from(&ip);
            pod.status.pod_ips = vec![PodIP { ip }];
            pod.status.start_time = Some(t);
            pod.status.conditions = vec![PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                last_transition_time: t,
                ..PodCondition::default()
            }];
        }
    }

    /// Commits `obj` (already validated) and handles finalizer-gated removal.
    fn commit(st: &mut State, key: &str, mut obj: Box<dyn Obj>, ev: u8) -> Box<dyn Obj> {
        st.rv += 1;
        let rv = st.rv;
        obj.meta_mut().resource_version = rv.to_string();
        let ks = st.kinds.get_mut(key).unwrap();
        let k = (obj.meta().namespace.clone(), obj.meta().name.clone());
        let ns_fin_empty = obj
            .as_any()
            .downcast_ref::<Kube<Namespace>>()
            .is_none_or(|n| n.spec.finalizers.is_empty());
        if obj.meta().deletion_timestamp.is_some()
            && obj.meta().finalizers.is_empty()
            && ns_fin_empty
        {
            ks.objects.remove(&k);
            Self::emit(ks, rv, EV_DELETED, obj.as_ref());
            return obj;
        }
        Self::emit(ks, rv, ev, obj.as_ref());
        ks.objects.insert(k, obj.clone_box());
        obj
    }

    fn kind_key(gvr: &rk_client_api::GroupVersionResource) -> String {
        gvr_key(&gvr.group, &gvr.resource)
    }

    fn do_create(
        &self,
        collection: &CollectionRef,
        body: &EncodedBody,
    ) -> Result<RawObject, ClientError> {
        let key = Self::kind_key(&collection.gvr);
        let mut st = self.lock();
        let ns = scope_ns(&collection.namespace).unwrap_or_default();
        let (decode, namespaced) = {
            let ks = st.kinds.get(&key).ok_or_else(|| not_found(&key))?;
            (ks.decode, ks.namespaced)
        };
        let mut obj = decode(body)?;
        if namespaced {
            obj.meta_mut().namespace.clone_from(&ns);
            let nss = st.kinds.get(&gvr_key("", "namespaces")).unwrap();
            match nss.objects.get(&(String::new(), ns.clone())) {
                None => return Err(not_found(&format!("namespaces \"{ns}\""))),
                Some(n) if n.meta().deletion_timestamp.is_some() => {
                    return Err(status_err(
                        403,
                        "Forbidden",
                        format!(
                            "unable to create new content in namespace {ns} because it is being terminated"
                        ),
                    ));
                }
                Some(_) => {}
            }
        } else {
            obj.meta_mut().namespace.clear();
        }
        st.uid_seq += 1;
        let seq = st.uid_seq;
        if obj.meta().name.is_empty() {
            if obj.meta().generate_name.is_empty() {
                return Err(status_err(
                    422,
                    "Invalid",
                    "name or generateName is required".to_owned(),
                ));
            }
            let suffix: String = format!("{:05x}", seq.wrapping_mul(2_654_435_761) & 0xf_ffff)
                .chars()
                .map(|c| {
                    if c.is_ascii_digit() {
                        (b'b' + (c as u8 - b'0')) as char
                    } else {
                        c
                    }
                })
                .collect();
            let name = format!("{}{suffix}", obj.meta().generate_name);
            obj.meta_mut().name = name;
        }
        let ks = st.kinds.get(&key).unwrap();
        let k = (obj.meta().namespace.clone(), obj.meta().name.clone());
        if ks.objects.contains_key(&k) {
            return Err(status_err(
                409,
                "AlreadyExists",
                format!("{key} \"{}\" already exists", k.1),
            ));
        }
        {
            let m = obj.meta_mut();
            m.uid = format!("uid-{seq:06}");
            m.creation_timestamp = now();
            m.generation = 1;
            m.deletion_timestamp = None;
        }
        if let Some(n) = obj.as_any_mut().downcast_mut::<Kube<Namespace>>() {
            if n.spec.finalizers.is_empty() {
                n.spec.finalizers = vec!["kubernetes".to_owned()];
            }
            n.status.phase = "Active".to_owned();
            n.status.conditions.clear();
        }
        self.kubelet_run(obj.as_mut(), seq);
        let out = Self::commit(&mut st, &key, obj, EV_ADDED);
        drop(st);
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.notify(&key);
        Ok(RawObject::from_body(out.encode_json())
            .with_resource_version(out.meta().resource_version.clone()))
    }

    fn existing(st: &State, key: &str, target: &ObjectRef) -> Result<Box<dyn Obj>, ClientError> {
        let ks = st.kinds.get(key).ok_or_else(|| not_found(key))?;
        let ns = if ks.namespaced {
            scope_ns(&target.namespace).unwrap_or_default()
        } else {
            String::new()
        };
        ks.objects
            .get(&(ns, target.name.clone()))
            .map(|o| o.clone_box())
            .ok_or_else(|| not_found(&format!("{key} \"{}\"", target.name)))
    }

    /// Shared update path. `sub`: `None` main, `Some(Status)`, `Some(Finalize)`.
    fn do_update(
        &self,
        target: &ObjectRef,
        mut incoming: Box<dyn Obj>,
        sub: Option<&Subresource>,
        check_rv: bool,
    ) -> Result<RawObject, ClientError> {
        let key = Self::kind_key(&target.gvr);
        let mut st = self.lock();
        let old = Self::existing(&st, &key, target)?;
        if check_rv
            && !incoming.meta().resource_version.is_empty()
            && incoming.meta().resource_version != old.meta().resource_version
        {
            return Err(conflict(format!(
                "Operation cannot be fulfilled on {key} \"{}\": the object has been modified; please apply your changes to the latest version and try again",
                target.name
            )));
        }
        if !incoming.meta().uid.is_empty() && incoming.meta().uid != old.meta().uid {
            return Err(conflict(format!(
                "Precondition failed: UID in precondition: {}, UID in object meta: {}",
                incoming.meta().uid,
                old.meta().uid
            )));
        }
        let merged: Box<dyn Obj> = match sub {
            None => {
                let spec_same = incoming.spec_eq(old.as_ref());
                incoming.take_status(old.as_ref());
                let m = incoming.meta_mut();
                let om = old.meta();
                m.uid.clone_from(&om.uid);
                m.namespace.clone_from(&om.namespace);
                m.name.clone_from(&om.name);
                m.creation_timestamp = om.creation_timestamp;
                m.deletion_timestamp = om.deletion_timestamp;
                m.generation = if spec_same {
                    om.generation
                } else {
                    om.generation + 1
                };
                if let (Some(n), Some(o)) = (
                    incoming.as_any_mut().downcast_mut::<Kube<Namespace>>(),
                    old.as_any().downcast_ref::<Kube<Namespace>>(),
                ) {
                    n.spec.finalizers.clone_from(&o.spec.finalizers);
                }
                incoming
            }
            Some(Subresource::Status) => {
                let mut m = old.clone_box();
                m.take_status(incoming.as_ref());
                m
            }
            Some(Subresource::Finalize) => {
                let mut m = old.clone_box();
                let fins = incoming
                    .as_any()
                    .downcast_ref::<Kube<Namespace>>()
                    .map(|n| n.spec.finalizers.clone())
                    .ok_or_else(|| {
                        status_err(
                            405,
                            "MethodNotAllowed",
                            "finalize only on namespaces".to_owned(),
                        )
                    })?;
                if let Some(n) = m.as_any_mut().downcast_mut::<Kube<Namespace>>() {
                    n.spec.finalizers = fins;
                }
                m
            }
            Some(_) => {
                return Err(status_err(
                    405,
                    "MethodNotAllowed",
                    "unsupported subresource".to_owned(),
                ));
            }
        };
        let out = Self::commit(&mut st, &key, merged, EV_MODIFIED);
        drop(st);
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.notify(&key);
        Ok(RawObject::from_body(out.encode_json())
            .with_resource_version(out.meta().resource_version.clone()))
    }

    fn decode_for(
        &self,
        gvr: &rk_client_api::GroupVersionResource,
        body: &EncodedBody,
    ) -> Result<Box<dyn Obj>, ClientError> {
        let key = Self::kind_key(gvr);
        let decode = self
            .lock()
            .kinds
            .get(&key)
            .map(|k| k.decode)
            .ok_or_else(|| not_found(&key))?;
        decode(body)
    }

    fn do_patch(
        &self,
        target: &ObjectRef,
        patch: &PatchBody,
        sub: Option<&Subresource>,
    ) -> Result<RawObject, ClientError> {
        if patch.patch_type != PatchType::MergePatch {
            return Err(status_err(
                415,
                "UnsupportedMediaType",
                "only merge patch supported".to_owned(),
            ));
        }
        let key = Self::kind_key(&target.gvr);
        let (old_json, old_rv) = {
            let st = self.lock();
            let old = Self::existing(&st, &key, target)?;
            (old.encode_json(), old.meta().resource_version.clone())
        };
        let doc = rk_ssa::DynDoc::parse(old_json.as_slice())
            .map_err(|e| ClientError::codec(e.to_string()))?;
        let patched =
            rk_ssa::merge_patch::apply(&doc, &patch.bytes, &rk_ssa::PatchLimits::default())
                .map_err(|e| status_err(422, "Invalid", e.to_string()))?;
        let mut out = Vec::new();
        patched.encode_canonical(&mut out);
        let incoming = self.decode_for(&target.gvr, &EncodedBody::new(ContentFormat::Json, out))?;
        if incoming.meta().resource_version != old_rv {
            return Err(conflict(format!(
                "the object {} has been modified",
                target.name
            )));
        }
        self.do_update(target, incoming, sub, true)
    }

    fn do_delete(
        &self,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        let key = Self::kind_key(&target.gvr);
        let mut st = self.lock();
        let mut obj = Self::existing(&st, &key, target)?;
        if let Some(p) = &opts.preconditions {
            if p.uid.as_ref().is_some_and(|u| *u != obj.meta().uid) {
                return Err(conflict(format!(
                    "Precondition failed: UID in precondition: {:?}",
                    p.uid
                )));
            }
            if p.resource_version
                .as_ref()
                .is_some_and(|rv| *rv != obj.meta().resource_version)
            {
                return Err(conflict("Precondition failed: resourceVersion".to_owned()));
            }
        }
        let policy = opts.propagation_policy.as_deref();
        let add = match policy {
            Some("Orphan") => Some("orphan"),
            Some("Foreground") => Some("foregroundDeletion"),
            _ => None,
        };
        let m = obj.meta_mut();
        if let Some(f) = add {
            if !m.finalizers.iter().any(|x| x == f) {
                m.finalizers.push(f.to_owned());
            }
        }
        if m.deletion_timestamp.is_none() {
            m.deletion_timestamp = Some(now());
        }
        if let Some(n) = obj.as_any_mut().downcast_mut::<Kube<Namespace>>() {
            n.status.phase = "Terminating".to_owned();
        }
        let out = Self::commit(&mut st, &key, obj, EV_MODIFIED);
        drop(st);
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.notify(&key);
        Ok(DeleteResult::Object(
            RawObject::from_body(out.encode_json())
                .with_resource_version(out.meta().resource_version.clone()),
        ))
    }

    fn do_list(&self, collection: &CollectionRef) -> Result<ListResult<RawObject>, ClientError> {
        let key = Self::kind_key(&collection.gvr);
        let st = self.lock();
        let ks = st.kinds.get(&key).ok_or_else(|| not_found(&key))?;
        let ns = scope_ns(&collection.namespace);
        let items = ks
            .objects
            .iter()
            .filter(|((n, _), _)| ns.as_ref().is_none_or(|want| want == n))
            .map(|(_, o)| {
                RawObject::from_body(o.encode_json())
                    .with_resource_version(o.meta().resource_version.clone())
            })
            .collect();
        Ok(ListResult::new(
            ListMeta {
                resource_version: st.rv.to_string(),
                ..ListMeta::default()
            },
            items,
        ))
    }

    fn do_watch(
        &self,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<MockWatchStream, ClientError> {
        let key = Self::kind_key(&collection.gvr);
        let mut st = self.lock();
        let current = st.rv;
        let ks = st.kinds.get_mut(&key).ok_or_else(|| not_found(&key))?;
        let ns = scope_ns(&collection.namespace);
        let from = opts.resource_version.parse::<u64>().unwrap_or(current);
        let (handle, stream) = MockWatchStream::pair();
        for (rv, ev, ev_ns, body) in &ks.events {
            if *rv <= from || ns.as_ref().is_some_and(|n| n != ev_ns) {
                continue;
            }
            let raw = RawObject::from_body(body.clone()).with_resource_version(rv.to_string());
            handle.push_event(match *ev {
                EV_ADDED => ClientWatchEvent::Added(raw),
                EV_MODIFIED => ClientWatchEvent::Modified(raw),
                _ => ClientWatchEvent::Deleted(raw),
            });
        }
        ks.watchers.push((ns, handle));
        Ok(stream)
    }

    fn check_token(&self, token: &FencingToken) -> Result<(), ControllerError> {
        let target = self.lease_target.lock().unwrap().clone();
        let Some((ns, name)) = target else {
            return Ok(());
        };
        let lease = self.get::<Lease>(&ns, &name);
        let ok = lease.is_some_and(|l| {
            l.metadata.uid == token.lease_uid.as_ref()
                && l.spec.holder_identity.as_deref() == Some(token.holder_identity.as_ref())
                && l.spec.lease_transitions.unwrap_or(0) == token.lease_transitions
        });
        if ok {
            Ok(())
        } else {
            self.fenced_rejections.fetch_add(1, Ordering::SeqCst);
            Err(ControllerError::fencing_rejected("stale fencing token"))
        }
    }
}

impl RkClient for FakeServer {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = rk_client_api::MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        ContentFormat::Json
    }

    async fn get(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        _opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        let key = Self::kind_key(&target.gvr);
        let st = self.lock();
        let o = Self::existing(&st, &key, target)?;
        Ok(RawObject::from_body(o.encode_json())
            .with_resource_version(o.meta().resource_version.clone()))
    }

    async fn list(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        _opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.do_list(collection)
    }

    async fn create(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.do_create(collection, &body)
    }

    async fn update(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        let obj = self.decode_for(&target.gvr, &body)?;
        self.do_update(target, obj, None, true)
    }

    async fn patch(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.do_patch(target, &patch, None)
    }

    async fn delete(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        self.do_delete(target, opts)
    }

    async fn delete_collection(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        _opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        let list = self.do_list(collection)?;
        for raw in &list.items {
            let meta = rk_controller_manager::resource::decode_object_meta(&raw.body)?;
            let target = ObjectRef::new(
                collection.gvr.clone(),
                collection.namespace.clone(),
                meta.name,
            );
            self.do_delete(&target, &DeleteOptions::default())?;
        }
        Ok(DeleteCollectionResult::List(list))
    }

    async fn watch(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.do_watch(collection, opts)
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        match subresource {
            Subresource::Status => RkClient::get(self, ctx, target, opts).await,
            _ => Err(status_err(
                405,
                "MethodNotAllowed",
                "unsupported".to_owned(),
            )),
        }
    }

    async fn update_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        let obj = self.decode_for(&target.gvr, &body)?;
        self.do_update(target, obj, Some(subresource), true)
    }

    async fn patch_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.do_patch(target, &patch, Some(subresource))
    }

    async fn create_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        Err(status_err(
            405,
            "MethodNotAllowed",
            "unsupported".to_owned(),
        ))
    }

    async fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> Result<Self::TypedWatch<T>, ClientError> {
        watch_typed_mapped(self, ctx, namespace, opts).await
    }
}

impl FencedWriteClient for FakeServer {
    fn preferred_format(&self) -> ContentFormat {
        ContentFormat::Json
    }

    async fn create_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        collection: &CollectionRef,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_token(token)?;
        Ok(self.do_create(collection, &body)?)
    }

    async fn update_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_token(token)?;
        let obj = self.decode_for(&target.gvr, &body)?;
        Ok(self.do_update(target, obj, None, true)?)
    }

    async fn patch_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_token(token)?;
        Ok(self.do_patch(target, &patch, None)?)
    }

    async fn delete_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ControllerError> {
        self.check_token(token)?;
        Ok(self.do_delete(target, opts)?)
    }

    async fn create_subresource_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_token(token)?;
        Err(status_err(405, "MethodNotAllowed", "unsupported".to_owned()).into())
    }

    async fn update_subresource_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_token(token)?;
        let obj = self.decode_for(&target.gvr, &body)?;
        Ok(self.do_update(target, obj, Some(subresource), true)?)
    }

    async fn patch_subresource_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        self.check_token(token)?;
        Ok(self.do_patch(target, &patch, Some(subresource))?)
    }
}
