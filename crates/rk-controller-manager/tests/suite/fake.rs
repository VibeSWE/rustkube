//! In-memory fake kube-apiserver implementing [`RkClient`] (and
//! [`FencedWriteClient`]) with the semantics the controllers depend on:
//! UID / `resourceVersion` / `generateName` / `creationTimestamp` assignment,
//! optimistic concurrency, `/status` and `/finalize` subresources, generation
//! bumps on spec changes, finalizer-gated deletion with
//! `Orphan` / `Foreground` / `Background` propagation finalizers, namespace
//! lifecycle admission, JSON merge patch (with `uid` / `resourceVersion`
//! preconditions), resumable watches, paged LISTs (`limit` / `continue`,
//! optional server-side page cap and `410 Expired` continuations), fault
//! injection (LIST `405`/`500`, undecodable or UID-less objects, malformed
//! watch frames / LIST responses, slow LISTs, hanging / paused /
//! `resourceVersion`-less GETs, kinds or single versions that stop being
//! served), atomic `deletecollection`, fail-closed commit-boundary fencing
//! against the live `Lease`, and an optional instant kubelet that binds Pods
//! to the pre-created [`FAKE_NODE`].

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_admissionregistration::ValidatingAdmissionPolicy;
use rk_api_apps::{ControllerRevision, DaemonSet, Deployment, ReplicaSet, StatefulSet};
use rk_api_batch::{CronJob, Job};
use rk_api_certificates::CertificateSigningRequest;
use rk_api_coordination::Lease;
use rk_api_core::{
    ConfigMap, Endpoints, Event, Namespace, Node, PersistentVolume, PersistentVolumeClaim, Pod,
    PodCondition, PodIP, ReplicationController, ResourceQuota, Secret, Service, ServiceAccount,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::{
    ListMeta, ObjectMeta, PartialObjectMetadata, Status, StatusCause, StatusDetails, Time, TypeMeta,
};
use rk_api_policy::PodDisruptionBudget;
use rk_api_rbac::ClusterRole;
use rk_api_resource::{ResourceClaim, ResourceClaimTemplate};
use rk_api_storage::{CSIDriver, CSINode, StorageClass, VolumeAttachment, VolumeAttributesClass};
use rk_api_storagemigration::StorageVersionMigration;
use rk_client_api::mock::{MockWatchHandle, MockWatchStream};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, ListOptions, ListResult, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    PatchType, RawObject, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions,
    WatchOptions, watch_typed_mapped,
};
use rk_controller_manager::resource::{decode_object_meta, encode_message};
use rk_controller_manager::{ApiKind, FencedCollectionWriteClient, Kube};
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
    (@status $t:ty, deployment) => {
        fn take_status(&mut self, from: &dyn Obj) {
            if let Some(o) = from.as_any().downcast_ref::<Self>() {
                self.0.status = o.0.status.clone();
            }
        }
        fn spec_eq(&self, other: &dyn Obj) -> bool {
            other.as_any().downcast_ref::<Self>().is_some_and(|o| {
                o.0.spec == self.0.spec
                    && o.0.metadata.annotations.as_ref().filter(|a| !a.is_empty())
                        == self
                            .0
                            .metadata
                            .annotations
                            .as_ref()
                            .filter(|a| !a.is_empty())
            })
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
obj_impl!(Deployment, deployment);
obj_impl!(Service, status);
obj_impl!(Endpoints,);
obj_impl!(Node, status);
obj_impl!(Namespace, status);
obj_impl!(Lease, spec);
obj_impl!(ConfigMap,);
obj_impl!(Event,);
obj_impl!(Secret,);
obj_impl!(ServiceAccount,);
obj_impl!(EndpointSlice,);
obj_impl!(PersistentVolume, status);
obj_impl!(PersistentVolumeClaim, status);
obj_impl!(StorageClass,);
obj_impl!(CSINode, spec);
obj_impl!(CSIDriver, spec);
obj_impl!(VolumeAttachment, status);
obj_impl!(VolumeAttributesClass,);
obj_impl!(StatefulSet, status);
obj_impl!(DaemonSet, status);
obj_impl!(ControllerRevision,);
obj_impl!(Job, status);
obj_impl!(CronJob, status);
obj_impl!(
    rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler,
    status
);
obj_impl!(ReplicationController, status);
obj_impl!(ResourceQuota, status);
obj_impl!(PodDisruptionBudget, status);
obj_impl!(CertificateSigningRequest, status);
obj_impl!(ResourceClaim, status);
obj_impl!(ResourceClaimTemplate, spec);
obj_impl!(StorageVersionMigration, status);
obj_impl!(ClusterRole,);
obj_impl!(ValidatingAdmissionPolicy, status);

/// Metadata-only object of a kind without a typed model (e.g. `batch/v1`
/// `Job`), served so the garbage collector's metadata monitors have
/// something to watch beyond the typed informers.
#[derive(Clone)]
pub(crate) struct Generic(pub(crate) PartialObjectMetadata);

impl Obj for Generic {
    fn meta(&self) -> &ObjectMeta {
        &self.0.metadata
    }
    fn meta_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }
    fn encode_json(&self) -> EncodedBody {
        encode_message(&self.0, ContentFormat::Json).unwrap()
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
    fn take_status(&mut self, _from: &dyn Obj) {}
    fn spec_eq(&self, _other: &dyn Obj) -> bool {
        true
    }
}

/// `batch/v1` `Job` as a [`Generic`] metadata-only object.
pub(crate) fn job(ns: &str, name: &str) -> Generic {
    Generic(PartialObjectMetadata {
        type_meta: TypeMeta {
            api_version: "batch/v1".to_owned(),
            kind: "Job".to_owned(),
        },
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
    })
}

fn decode_generic(body: &EncodedBody) -> Result<Box<dyn Obj>, ClientError> {
    let mut g = job("", "");
    g.0.metadata = decode_object_meta(body)?;
    Ok(Box::new(g))
}

type DecodeFn = fn(&EncodedBody) -> Result<Box<dyn Obj>, ClientError>;

fn decode_box<T: ApiKind>(body: &EncodedBody) -> Result<Box<dyn Obj>, ClientError>
where
    Kube<T>: Obj,
{
    Kube::<T>::decode(body).map(|o| Box::new(o) as Box<dyn Obj>)
}

/// Node every Pod is bound to by the instant kubelet (created up front).
pub(crate) const FAKE_NODE: &str = "fake-node";

/// One recorded watch event: `(rv, type, namespace, name, body)`.
type StoredEvent = (u64, u8, String, String, EncodedBody);

struct Watcher {
    namespace: Option<String>,
    version: String,
    /// A watch opened during a hold may already have listed some held events.
    from: u64,
    handle: MockWatchHandle,
}

struct KindStore {
    decode: DecodeFn,
    namespaced: bool,
    objects: BTreeMap<(String, String), Box<dyn Obj>>,
    events: Vec<StoredEvent>,
    watchers: Vec<Watcher>,
    /// Names whose LIST items / watch events are served undecodable.
    corrupt: Vec<String>,
    /// Names whose LIST items / watch events are served without
    /// `metadata.uid` (decodable, but UID-less).
    blank_uid: Vec<String>,
    /// Names whose watch events arrive as a wire-level
    /// `ClientError::codec` stream error (a malformed frame) instead.
    codec_watch: Vec<String>,
    /// Client LISTs fail with a wire-level `ClientError::codec`.
    codec_list: bool,
    /// Served versions answering `404` (e.g. a CRD version removed).
    unserved_versions: Vec<String>,
    /// LIST answers `405 MethodNotAllowed` (collection DELETE still works).
    list_not_allowed: bool,
    /// Server-side cap on items per page when the client sends `limit`.
    max_page: usize,
    /// Unpaged (`limit == 0`) cluster-wide LISTs of more than `max_page`
    /// items fail (models a response over the apiserver size limit).
    require_paging: bool,
    /// The next LIST carrying a `continue` token fails `410 Expired`.
    expire_next_continue: bool,
    /// `(limit, continue)` of every client LIST.
    list_log: Vec<(i64, String)>,
    /// Collection DELETEs that matched objects answer an EMPTY page whose
    /// `metadata.continue` is set (the matched objects are on "later
    /// pages").
    paged_collection_delete: bool,
    /// Continuation pages of client LISTs are served from this older
    /// snapshot: they report it as `resourceVersion` and omit every object
    /// whose `resourceVersion` is newer.
    stale_continue_rv: Option<u64>,
    /// Namespace-scoped client LISTs that start at page 1 answer an EMPTY
    /// page carrying a `continue` token (the matching objects are all on
    /// page 2+) whenever any object matches.
    empty_first_page: bool,
    /// Client LISTs carrying a `continue` token answer `404` (the
    /// continuation fails after page 1 was served).
    not_found_continue: bool,
    /// Scripted client LIST responses served (FIFO) before any real page:
    /// models arbitrary page envelopes (empty collection RVs, continuation
    /// tokens, `410` on page 2+, UID-less items at chosen RVs).
    scripted_lists: VecDeque<Result<ListResult<RawObject>, ClientError>>,
    /// While `Some`, watch events of the kind are queued here instead of
    /// being delivered (a lagging informer: the server state moves on, the
    /// caches do not); released in order by `release_watch_events`.
    held: Option<Vec<HeldEvent>>,
    /// While `Some((version, queue))`, watch events of the kind reach every
    /// OTHER version's watchers at once but are queued for `version`'s
    /// (one version's monitor lags another's); released in order by
    /// `release_version_watch_events`.
    held_version: Option<(String, Vec<HeldEvent>)>,
}

/// A held watch event: `(rv, kind, namespace, body, malformed)`.
type HeldEvent = (u64, u8, String, EncodedBody, bool);

impl KindStore {
    fn new(decode: DecodeFn, namespaced: bool) -> Self {
        Self {
            decode,
            namespaced,
            objects: BTreeMap::new(),
            events: Vec::new(),
            watchers: Vec::new(),
            corrupt: Vec::new(),
            blank_uid: Vec::new(),
            codec_watch: Vec::new(),
            codec_list: false,
            unserved_versions: Vec::new(),
            list_not_allowed: false,
            max_page: 0,
            require_paging: false,
            expire_next_continue: false,
            list_log: Vec::new(),
            paged_collection_delete: false,
            stale_continue_rv: None,
            empty_first_page: false,
            not_found_continue: false,
            scripted_lists: VecDeque::new(),
            held: None,
            held_version: None,
        }
    }
}

fn garbage_body() -> EncodedBody {
    EncodedBody::json(b"{\"metadata\": <undecodable>".to_vec())
}

/// `obj` encoded with `metadata.uid` cleared.
fn uid_less_body(obj: &dyn Obj) -> EncodedBody {
    let mut o = obj.clone_box();
    o.meta_mut().uid.clear();
    o.encode_json()
}

/// `obj` encoded with `metadata.resourceVersion` cleared.
fn rv_less_body(obj: &dyn Obj) -> EncodedBody {
    let mut o = obj.clone_box();
    o.meta_mut().resource_version.clear();
    o.encode_json()
}

fn malformed_frame() -> ClientError {
    ClientError::codec("malformed watch frame: unexpected end of JSON input")
}

const EV_ADDED: u8 = 0;
const EV_MODIFIED: u8 = 1;
const EV_DELETED: u8 = 2;

fn gvr_key(group: &str, resource: &str) -> String {
    format!("{group}/{resource}")
}

type Observer = Box<dyn Fn(&[Pod]) + Send + Sync>;
type FenceHook = Box<dyn FnOnce() + Send>;
/// One-shot paused GET: `(kind key, name, release)`.
type PausedGet = (String, String, Arc<tokio::sync::Notify>);
/// One-shot paused LIST: `(kind key, version, entered, release)`.
type PausedList = (
    String,
    String,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
);
type WriteHook = Box<dyn FnOnce(&FakeServer) + Send>;
/// One-shot paused CREATE: `(kind key, entered, release)`.
type PausedCreate = (String, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);
/// `(kind key, namespace)` of an injected LIST failure.
type ListFault = (String, Option<String>);
/// `(kind key, name, rewrite)`: GETs of that object return its metadata
/// passed through `rewrite` (e.g. a cleared UID or another name).
type MangledGet = (String, String, fn(&mut ObjectMeta));

/// How an injected per-object create fault fails (see
/// [`FakeServer::fail_creates_of`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateFault {
    /// `500 InternalError` BEFORE anything is committed.
    Before,
    /// The create is applied (committed, or `AlreadyExists`), then its
    /// response is lost: the client gets an undecodable body.
    LoseResponse,
    /// `403 Forbidden` BEFORE anything is committed (a definitive
    /// rejection).
    Forbidden,
    /// The client times out while the server has NOT committed (yet): the
    /// POST may still be processed later (see [`FakeServer::create_now`]).
    Timeout,
}

/// How an injected per-object DELETE fault fails (see
/// [`FakeServer::fail_deletes_of`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeleteFault {
    /// `500 InternalError` BEFORE anything is applied.
    Before,
    /// `403 Forbidden` BEFORE anything is applied.
    Forbidden,
}

/// `(kind key, name, mode, hits)` of an injected DELETE fault.
type DeleteFaultEntry = (String, String, DeleteFault, Arc<AtomicUsize>);

/// `(node, status.volumesAttached names)` recorded after a node write.
type NodeReport = (String, Vec<String>);
/// `(kind key, name, mode, hits)` of an injected create fault.
type CreateFaultEntry = (String, String, CreateFault, Arc<AtomicUsize>);
/// One-shot GET answered from state read at arrival, held until released:
/// `(kind key, name, entered, release)`.
type PausedGetResponse = (
    String,
    String,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
);

/// Internal write error: an API status, or a commit-boundary fencing
/// rejection (only produced for [`FencedWriteClient`] calls).
enum WriteErr {
    Client(ClientError),
    Fenced,
}

impl From<ClientError> for WriteErr {
    fn from(e: ClientError) -> Self {
        Self::Client(e)
    }
}

fn plain<T>(r: Result<T, WriteErr>) -> Result<T, ClientError> {
    r.map_err(|e| match e {
        WriteErr::Client(c) => c,
        WriteErr::Fenced => status_err(500, "InternalError", "unexpected fencing".to_owned()),
    })
}

fn fenced<T>(r: Result<T, WriteErr>) -> Result<T, ControllerError> {
    r.map_err(|e| match e {
        WriteErr::Client(c) => c.into(),
        WriteErr::Fenced => ControllerError::fencing_rejected("stale fencing token"),
    })
}
type RsObserver = Box<dyn Fn(&[ReplicaSet]) + Send + Sync>;

struct State {
    rv: u64,
    uid_seq: u64,
    kinds: HashMap<String, KindStore>,
}

/// One recorded collection DELETE: `(collection, propagationPolicy)`.
pub(crate) type CollectionDelete = (String, Option<String>);

/// An injected `GET` failure: `(group/resource, name, hit counter)`.
type GetFault = (String, String, Arc<AtomicUsize>);

/// Fake API server (cheaply cloneable handle).
#[derive(Clone)]
pub(crate) struct FakeServer {
    state: Arc<Mutex<State>>,
    kubelet: Arc<AtomicBool>,
    /// Runs the `rk-admission` `StorageObjectInUseProtection` plugin on
    /// every create (off by default, like the real chain).
    storage_admission: Arc<AtomicBool>,
    observer: Arc<Mutex<Option<Observer>>>,
    rs_observer: Arc<Mutex<Option<RsObserver>>>,
    /// Fenced writes rejected because the token was stale.
    pub(crate) fenced_rejections: Arc<AtomicUsize>,
    /// Mutations served (create/update/patch/delete).
    pub(crate) writes: Arc<AtomicUsize>,
    /// Fenced (commit-boundary validated) write requests received.
    pub(crate) fenced_writes: Arc<AtomicUsize>,
    lease_target: Arc<Mutex<Option<(String, String)>>>,
    /// One-shot hook run when a fenced write arrives, *after* any pre-dispatch
    /// gate and *before* the commit lock (models a lease takeover racing the
    /// write).
    fence_hook: Arc<Mutex<Option<FenceHook>>>,
    /// `(kind key, namespace)` LISTs that fail with `500` (`None` = every
    /// LIST of the kind; `Some(ns)` = only LISTs scoped to `ns`, so
    /// cluster-wide informer LISTs keep working).
    list_faults: Arc<Mutex<Vec<ListFault>>>,
    /// Kind keys whose creates fail with a plain quota `403`.
    create_faults: Arc<Mutex<Vec<String>>>,
    /// Kind keys whose updates (incl. patches) fail with `500`.
    update_faults: Arc<Mutex<Vec<String>>>,
    /// `(kind key, object name, status_only)` pairs whose updates fail with `403`.
    named_update_faults: Arc<Mutex<Vec<(String, String, bool)>>>,
    /// One-shot `(kind key, name)` hooks run when a DELETE, PATCH or PUT of that
    /// object arrives, before it is applied (models a concurrent writer
    /// racing the controller between its read and its write).
    write_hooks: Arc<Mutex<Vec<(String, String, WriteHook)>>>,
    /// `(kind key, delay)`: client LISTs of the kind are delayed.
    list_delays: Arc<Mutex<Vec<(String, Duration)>>>,
    /// Client LISTs carrying a label selector, per kind (F-133).
    selector_lists: Arc<Mutex<HashMap<String, usize>>>,
    /// `(kind key, name)`: GETs of that object never return.
    hang_gets: Arc<Mutex<Vec<(String, String)>>>,
    /// `(kind key, name, hits)`: GETs of that object answer `500`.
    get_faults: Arc<Mutex<Vec<GetFault>>>,
    /// GETs currently parked by [`Self::hang_get`].
    pub(crate) hung_gets: Arc<AtomicUsize>,
    /// Kind keys whose CREATEs stay pending indefinitely.
    hang_creates: Arc<Mutex<Vec<String>>>,
    /// CREATEs parked by [`Self::hang_creates`].
    pub(crate) hung_creates: Arc<AtomicUsize>,
    /// `(kind key, namespace)` of every collection DELETE served.
    collection_deletes: Arc<Mutex<Vec<CollectionDelete>>>,
    /// One-shot hook run when a collection DELETE (plain or fenced)
    /// arrives, after any pre-dispatch gate and before the commit lock.
    collection_delete_hook: Arc<Mutex<Option<FenceHook>>>,
    /// One-shot GETs parked until released (see [`Self::pause_get`]).
    paused_gets: Arc<Mutex<Vec<PausedGet>>>,
    /// One-shot LISTs parked until released (see [`Self::pause_list`]).
    paused_lists: Arc<Mutex<Vec<PausedList>>>,
    /// One-shot CREATEs parked (before commit) until released (see
    /// [`Self::pause_create`]).
    paused_creates: Arc<Mutex<Vec<PausedCreate>>>,
    /// `(kind key, name)`: GETs return the object WITHOUT a
    /// `resourceVersion`.
    rv_less_gets: Arc<Mutex<Vec<(String, String)>>>,
    /// GETs answered with rewritten metadata (see [`Self::mangle_get`]).
    mangled_gets: Arc<Mutex<Vec<MangledGet>>>,
    /// Requests answered `404` because their version is not served.
    pub(crate) unserved_hits: Arc<AtomicUsize>,
    /// Per-object create faults (see [`Self::fail_creates_of`]).
    named_create_faults: Arc<Mutex<Vec<CreateFaultEntry>>>,
    /// One-shot GETs whose (stale) response is held after the read.
    paused_get_responses: Arc<Mutex<Vec<PausedGetResponse>>>,
    /// `(kind key, name)` of every GET served.
    get_log: Arc<Mutex<Vec<(String, String)>>>,
    /// Caller usernames of every LIST / WATCH served (informer identity).
    pub(crate) reader_users: Arc<Mutex<BTreeSet<String>>>,
    /// One-shot `(kind key, name)`: the DELETE is applied, then answered
    /// `500` (response lost).
    lost_deletes: Arc<Mutex<Vec<(String, String)>>>,
    /// `(node, status.volumesAttached names)` after every node write.
    node_reports: Arc<Mutex<Vec<NodeReport>>>,
    /// Per-object DELETE faults (see [`Self::fail_deletes_of`]).
    named_delete_faults: Arc<Mutex<Vec<DeleteFaultEntry>>>,
    /// `(kind key, namespace, name)` -> `(uid, replicas)` served by the
    /// `/scale` subresource (see [`Self::set_scale`]).
    scales: Arc<Mutex<HashMap<String, (String, i32)>>>,
    /// `(kind key, name)` of every DELETE received.
    delete_log: Arc<Mutex<Vec<(String, String)>>>,
}

/// A `410 Expired` LIST error (e.g. an expired `continue` token).
pub(crate) fn gone_err() -> ClientError {
    status_err(
        410,
        "Expired",
        "The provided continue parameter is too old".to_owned(),
    )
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
            kinds.insert(gvr_key(group, resource), KindStore::new(decode, namespaced));
        };
        reg("", "pods", decode_box::<Pod>, true);
        reg("", "services", decode_box::<Service>, true);
        reg("", "endpoints", decode_box::<Endpoints>, true);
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
        reg("apps", "statefulsets", decode_box::<StatefulSet>, true);
        reg("apps", "daemonsets", decode_box::<DaemonSet>, true);
        reg(
            "apps",
            "controllerrevisions",
            decode_box::<ControllerRevision>,
            true,
        );
        reg("batch", "jobs", decode_box::<Job>, true);
        reg("batch", "cronjobs", decode_box::<CronJob>, true);
        reg(
            "autoscaling",
            "horizontalpodautoscalers",
            decode_box::<rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler>,
            true,
        );
        reg(
            "",
            "replicationcontrollers",
            decode_box::<ReplicationController>,
            true,
        );
        reg("", "resourcequotas", decode_box::<ResourceQuota>, true);
        reg(
            "policy",
            "poddisruptionbudgets",
            decode_box::<PodDisruptionBudget>,
            true,
        );
        reg(
            "certificates.k8s.io",
            "certificatesigningrequests",
            decode_box::<CertificateSigningRequest>,
            false,
        );
        // Track 09 storage kinds (+ what the scheduler writes / watches).
        reg(
            "",
            "persistentvolumes",
            decode_box::<PersistentVolume>,
            false,
        );
        reg(
            "",
            "persistentvolumeclaims",
            decode_box::<PersistentVolumeClaim>,
            true,
        );
        reg(
            "storage.k8s.io",
            "storageclasses",
            decode_box::<StorageClass>,
            false,
        );
        reg("storage.k8s.io", "csinodes", decode_box::<CSINode>, false);
        reg(
            "storage.k8s.io",
            "csidrivers",
            decode_box::<CSIDriver>,
            false,
        );
        reg(
            "storage.k8s.io",
            "volumeattachments",
            decode_box::<VolumeAttachment>,
            false,
        );
        reg(
            "storage.k8s.io",
            "volumeattributesclasses",
            decode_box::<VolumeAttributesClass>,
            false,
        );
        reg(
            "storage.k8s.io",
            "csistoragecapacities",
            decode_generic,
            true,
        );
        reg(
            "resource.k8s.io",
            "resourceclaims",
            decode_box::<ResourceClaim>,
            true,
        );
        reg(
            "resource.k8s.io",
            "resourceclaimtemplates",
            decode_box::<ResourceClaimTemplate>,
            true,
        );
        reg(
            "storagemigration.k8s.io",
            "storageversionmigrations",
            decode_box::<StorageVersionMigration>,
            false,
        );
        reg(
            "rbac.authorization.k8s.io",
            "clusterroles",
            decode_box::<ClusterRole>,
            false,
        );
        reg(
            "admissionregistration.k8s.io",
            "validatingadmissionpolicies",
            decode_box::<ValidatingAdmissionPolicy>,
            false,
        );
        reg("", "events", decode_box::<Event>, true);
        let server = Self {
            state: Arc::new(Mutex::new(State {
                rv: 1,
                uid_seq: 0,
                kinds,
            })),
            kubelet: Arc::new(AtomicBool::new(true)),
            storage_admission: Arc::default(),
            observer: Arc::default(),
            rs_observer: Arc::default(),
            fenced_rejections: Arc::default(),
            writes: Arc::default(),
            fenced_writes: Arc::default(),
            lease_target: Arc::default(),
            fence_hook: Arc::default(),
            list_faults: Arc::default(),
            create_faults: Arc::default(),
            update_faults: Arc::default(),
            named_update_faults: Arc::default(),
            write_hooks: Arc::default(),
            list_delays: Arc::default(),
            selector_lists: Arc::default(),
            hang_gets: Arc::default(),
            get_faults: Arc::default(),
            hung_gets: Arc::default(),
            hang_creates: Arc::default(),
            hung_creates: Arc::default(),
            collection_deletes: Arc::default(),
            collection_delete_hook: Arc::default(),
            paused_gets: Arc::default(),
            paused_creates: Arc::default(),
            paused_lists: Arc::default(),
            rv_less_gets: Arc::default(),
            mangled_gets: Arc::default(),
            unserved_hits: Arc::default(),
            named_create_faults: Arc::default(),
            paused_get_responses: Arc::default(),
            get_log: Arc::default(),
            reader_users: Arc::default(),
            lost_deletes: Arc::default(),
            node_reports: Arc::default(),
            named_delete_faults: Arc::default(),
            delete_log: Arc::default(),
            scales: Arc::default(),
        };
        server.create_now(Node {
            metadata: ObjectMeta {
                name: FAKE_NODE.to_owned(),
                ..ObjectMeta::default()
            },
            ..Node::default()
        });
        server
    }

    /// Serves `GET .../<resource>/<name>/scale` for any (even unregistered,
    /// custom) resource as an `autoscaling/v1` `Scale`.
    pub(crate) fn set_scale(
        &self,
        group: &str,
        resource: &str,
        ns: &str,
        name: &str,
        uid: &str,
        replicas: i32,
    ) {
        self.scales.lock().unwrap().insert(
            format!("{}/{ns}/{name}", gvr_key(group, resource)),
            (uid.to_owned(), replicas),
        );
    }

    fn with_kind<R>(&self, group: &str, resource: &str, f: impl FnOnce(&mut KindStore) -> R) -> R {
        let mut st = self.lock();
        f(st.kinds.get_mut(&gvr_key(group, resource)).unwrap())
    }

    /// Serves `name`'s LIST items and watch events undecodable (or stops).
    pub(crate) fn corrupt(&self, group: &str, resource: &str, name: &str, on: bool) {
        self.with_kind(group, resource, |ks| {
            ks.corrupt.retain(|n| n != name);
            if on {
                ks.corrupt.push(name.to_owned());
            }
        });
    }

    /// Client LISTs of `group/resource` that carried a label selector (the
    /// informers list without one).
    pub(crate) fn selector_lists(&self, group: &str, resource: &str) -> usize {
        self.selector_lists
            .lock()
            .unwrap()
            .get(&gvr_key(group, resource))
            .copied()
            .unwrap_or(0)
    }

    /// Holds every watch event of `group/resource` (open watchers see
    /// nothing; reads and LISTs stay current) until
    /// [`Self::release_watch_events`].
    pub(crate) fn hold_watch_events(&self, group: &str, resource: &str) {
        self.with_kind(group, resource, |ks| {
            ks.held.get_or_insert_with(Vec::new);
        });
    }

    /// Holds the watch events of `group/resource` for watchers of
    /// `version` only (every other version's watchers stay current) until
    /// [`Self::release_version_watch_events`].
    pub(crate) fn hold_version_watch_events(&self, group: &str, version: &str, resource: &str) {
        self.with_kind(group, resource, |ks| {
            ks.held_version = Some((version.to_owned(), Vec::new()));
        });
    }

    /// Delivers the version-held watch events in order and stops holding.
    pub(crate) fn release_version_watch_events(&self, group: &str, resource: &str) {
        self.with_kind(group, resource, |ks| {
            if let Some((version, q)) = ks.held_version.take() {
                for (rv, ev, ns, body, malformed) in q {
                    Self::deliver_to(
                        &mut ks.watchers,
                        |v| v == version,
                        (rv, ev, &ns, &body, malformed),
                    );
                }
            }
        });
    }

    /// Delivers the held watch events in order and stops holding.
    pub(crate) fn release_watch_events(&self, group: &str, resource: &str) {
        self.with_kind(group, resource, |ks| {
            for (rv, ev, ns, body, malformed) in ks.held.take().unwrap_or_default() {
                Self::deliver(&mut ks.watchers, rv, ev, &ns, &body, malformed);
            }
        });
    }

    /// Serves `name`'s LIST items and watch events without `metadata.uid`.
    pub(crate) fn blank_uid(&self, group: &str, resource: &str, name: &str, on: bool) {
        self.with_kind(group, resource, |ks| {
            ks.blank_uid.retain(|n| n != name);
            if on {
                ks.blank_uid.push(name.to_owned());
            }
        });
    }

    /// Delivers `name`'s watch events as a wire-level `ClientError::codec`
    /// stream error (a malformed frame) instead of the event.
    pub(crate) fn codec_watch(&self, group: &str, resource: &str, name: &str, on: bool) {
        self.with_kind(group, resource, |ks| {
            ks.codec_watch.retain(|n| n != name);
            if on {
                ks.codec_watch.push(name.to_owned());
            }
        });
    }

    /// Makes client LISTs of the kind fail with a wire-level codec error
    /// (a malformed LIST response).
    pub(crate) fn codec_list(&self, group: &str, resource: &str, on: bool) {
        self.with_kind(group, resource, |ks| ks.codec_list = on);
    }

    /// Number of currently open watches on `group/resource`.
    pub(crate) fn watcher_count(&self, group: &str, resource: &str) -> usize {
        self.with_kind(group, resource, |ks| ks.watchers.len())
    }

    /// Ends every open watch of the kind (cleanly: the stream returns `None`).
    pub(crate) fn end_watches(&self, group: &str, resource: &str) {
        let handles: Vec<MockWatchHandle> = self.with_kind(group, resource, |ks| {
            ks.watchers.drain(..).map(|w| w.handle).collect()
        });
        for h in handles {
            h.close();
        }
    }

    /// Delivers an in-band watch `ERROR` event (`410 Expired`) to every
    /// open watch of the kind (the consumer is expected to relist).
    pub(crate) fn error_watches(&self, group: &str, resource: &str) {
        let handles: Vec<MockWatchHandle> = self.with_kind(group, resource, |ks| {
            ks.watchers.drain(..).map(|w| w.handle).collect()
        });
        for h in handles {
            h.push_event(ClientWatchEvent::error(Status {
                status: "Failure".to_owned(),
                message: "too old resource version".to_owned(),
                reason: "Expired".to_owned(),
                code: 410,
                ..Status::default()
            }));
        }
    }

    /// Collection DELETEs of the kind that match objects answer an empty
    /// page carrying a `metadata.continue` token (or stop doing so).
    pub(crate) fn page_collection_delete(&self, group: &str, resource: &str, on: bool) {
        self.with_kind(group, resource, |ks| ks.paged_collection_delete = on);
    }

    /// Serves LIST continuation pages of the kind from the snapshot at
    /// `rv` (or stops doing so): mixed-revision pages.
    pub(crate) fn stale_continue_pages(&self, group: &str, resource: &str, rv: Option<u64>) {
        self.with_kind(group, resource, |ks| ks.stale_continue_rv = rv);
    }

    /// Requests to ONE version of the kind answer `404` while its open
    /// watches stay open (a version retired before its watchers notice).
    pub(crate) fn fail_version_reads(&self, group: &str, version: &str, resource: &str) {
        self.with_kind(group, resource, |ks| {
            ks.unserved_versions.push(version.to_owned());
        });
    }

    /// Stops serving ONE version of the kind (its requests answer `404`
    /// and its open watches end); other versions keep serving the same
    /// objects.
    pub(crate) fn unserve_version(&self, group: &str, version: &str, resource: &str) {
        let handles: Vec<MockWatchHandle> = self.with_kind(group, resource, |ks| {
            ks.unserved_versions.push(version.to_owned());
            let (gone, keep): (Vec<Watcher>, Vec<Watcher>) =
                ks.watchers.drain(..).partition(|w| w.version == version);
            ks.watchers = keep;
            gone.into_iter().map(|w| w.handle).collect()
        });
        for h in handles {
            h.close();
        }
    }

    /// The NEXT GET of `group/resource` `name` parks until the returned
    /// [`tokio::sync::Notify`] is notified (counted in `hung_gets`).
    pub(crate) fn pause_get(
        &self,
        group: &str,
        resource: &str,
        name: &str,
    ) -> Arc<tokio::sync::Notify> {
        let release = Arc::new(tokio::sync::Notify::new());
        self.paused_gets.lock().unwrap().push((
            gvr_key(group, resource),
            name.to_owned(),
            Arc::clone(&release),
        ));
        release
    }

    /// The NEXT CREATE of `group/resource` notifies `entered` and parks --
    /// before anything is committed -- until `release` is notified (models
    /// a create RPC still in flight).
    pub(crate) fn pause_create(
        &self,
        group: &str,
        resource: &str,
    ) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        self.paused_creates.lock().unwrap().push((
            gvr_key(group, resource),
            Arc::clone(&entered),
            Arc::clone(&release),
        ));
        (entered, release)
    }

    /// Every CREATE of `group/resource` named `name` fails with `mode`
    /// until [`Self::clear_create_faults`] (the latest fault installed for
    /// a name wins); the returned counter counts the faulted creates.
    pub(crate) fn fail_creates_of(
        &self,
        group: &str,
        resource: &str,
        name: &str,
        mode: CreateFault,
    ) -> Arc<AtomicUsize> {
        let hits = Arc::new(AtomicUsize::new(0));
        self.named_create_faults.lock().unwrap().push((
            gvr_key(group, resource),
            name.to_owned(),
            mode,
            Arc::clone(&hits),
        ));
        hits
    }

    /// Removes every [`Self::fail_creates_of`] fault.
    pub(crate) fn clear_create_faults(&self) {
        self.named_create_faults.lock().unwrap().clear();
    }

    /// The NEXT GET of `group/resource` `name` reads the object when it
    /// arrives, notifies `entered`, and only answers -- with that possibly
    /// stale read (e.g. a `404`) -- once `release` is notified.
    pub(crate) fn pause_get_response(
        &self,
        group: &str,
        resource: &str,
        name: &str,
    ) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        self.paused_get_responses.lock().unwrap().push((
            gvr_key(group, resource),
            name.to_owned(),
            Arc::clone(&entered),
            Arc::clone(&release),
        ));
        (entered, release)
    }

    /// Number of GETs of `group/resource` `name` served so far.
    pub(crate) fn gets_of(&self, group: &str, resource: &str, name: &str) -> usize {
        let key = gvr_key(group, resource);
        self.get_log
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, n)| *k == key && n == name)
            .count()
    }

    /// Every DELETE of `group/resource` named `name` fails with `mode`
    /// (nothing applied) until [`Self::clear_delete_faults`]; the returned
    /// counter counts the faulted DELETEs.
    pub(crate) fn fail_deletes_of(
        &self,
        group: &str,
        resource: &str,
        name: &str,
        mode: DeleteFault,
    ) -> Arc<AtomicUsize> {
        let hits = Arc::new(AtomicUsize::new(0));
        self.named_delete_faults.lock().unwrap().push((
            gvr_key(group, resource),
            name.to_owned(),
            mode,
            Arc::clone(&hits),
        ));
        hits
    }

    /// Removes every [`Self::fail_deletes_of`] fault.
    pub(crate) fn clear_delete_faults(&self) {
        self.named_delete_faults.lock().unwrap().clear();
    }

    /// Number of DELETEs of `group/resource` `name` received so far.
    pub(crate) fn deletes_of(&self, group: &str, resource: &str, name: &str) -> usize {
        let key = gvr_key(group, resource);
        self.delete_log
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, n)| *k == key && n == name)
            .count()
    }

    /// The NEXT DELETE of `group/resource` `name` is applied, then answered
    /// `500` (the response is lost).
    pub(crate) fn lose_delete_response(&self, group: &str, resource: &str, name: &str) {
        self.lost_deletes
            .lock()
            .unwrap()
            .push((gvr_key(group, resource), name.to_owned()));
    }

    /// `status.volumesAttached` names of `node` after every node write
    /// since the last [`Self::clear_node_reports`].
    pub(crate) fn node_reports(&self, node: &str) -> Vec<Vec<String>> {
        self.node_reports
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n == node)
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// Forgets the recorded node writes.
    pub(crate) fn clear_node_reports(&self) {
        self.node_reports.lock().unwrap().clear();
    }

    fn record_node_write(&self, target: &ObjectRef) {
        if Self::kind_key(&target.gvr) != gvr_key("", "nodes") {
            return;
        }
        if let Some(n) = self.get::<Node>("", &target.name) {
            let names = n
                .status
                .volumes_attached
                .iter()
                .map(|v| v.name.clone())
                .collect();
            self.node_reports
                .lock()
                .unwrap()
                .push((target.name.clone(), names));
        }
    }

    /// `do_create` with the [`Self::fail_creates_of`] faults applied.
    fn create_faulted(
        &self,
        collection: &CollectionRef,
        body: &EncodedBody,
        token: Option<&FencingToken>,
    ) -> Result<RawObject, WriteErr> {
        let key = Self::kind_key(&collection.gvr);
        let fault = {
            let faults = self.named_create_faults.lock().unwrap();
            if faults.iter().any(|(k, _, _, _)| *k == key) {
                let decode = self.lock().kinds.get(&key).map(|ks| ks.decode);
                let name = decode
                    .and_then(|d| d(body).ok())
                    .map(|o| o.meta().name.clone())
                    .unwrap_or_default();
                faults
                    .iter()
                    .rev()
                    .find(|(k, n, _, _)| *k == key && *n == name)
                    .map(|(_, _, m, hits)| (*m, Arc::clone(hits)))
            } else {
                None
            }
        };
        let Some((mode, hits)) = fault else {
            return self.do_create(collection, body, token);
        };
        hits.fetch_add(1, Ordering::SeqCst);
        match mode {
            CreateFault::Before => Err(status_err(
                500,
                "InternalError",
                "injected create failure (nothing committed)".to_owned(),
            )
            .into()),
            CreateFault::LoseResponse => {
                // Applied server-side (or AlreadyExists); the response is
                // lost on the way back.
                // Committed or AlreadyExists: either way the client never
                // learns which.
                if let Err(e) = self.do_create(collection, body, token) {
                    drop(e);
                }
                Ok(RawObject::from_body(EncodedBody::json(
                    b"{\"lost\": <undecodable>".to_vec(),
                )))
            }
            CreateFault::Forbidden => Err(status_err(
                403,
                "Forbidden",
                "injected create rejection (nothing committed)".to_owned(),
            )
            .into()),
            CreateFault::Timeout => Err(ClientError::timeout(
                "injected: client timed out, server still processing",
            )
            .into()),
        }
    }

    /// `do_delete` with a pending [`Self::lose_delete_response`] applied.
    fn delete_faulted(
        &self,
        target: &ObjectRef,
        opts: &DeleteOptions,
        token: Option<&FencingToken>,
    ) -> Result<DeleteResult<RawObject>, WriteErr> {
        let key = Self::kind_key(&target.gvr);
        self.delete_log
            .lock()
            .unwrap()
            .push((key.clone(), target.name.clone()));
        let fault = self
            .named_delete_faults
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(k, n, _, _)| *k == key && *n == target.name)
            .map(|(_, _, m, hits)| (*m, Arc::clone(hits)));
        if let Some((mode, hits)) = fault {
            hits.fetch_add(1, Ordering::SeqCst);
            let (code, reason) = match mode {
                DeleteFault::Before => (500, "InternalError"),
                DeleteFault::Forbidden => (403, "Forbidden"),
            };
            return Err(status_err(code, reason, "injected delete failure".to_owned()).into());
        }
        let lost = {
            let mut l = self.lost_deletes.lock().unwrap();
            l.iter()
                .position(|(k, n)| *k == key && *n == target.name)
                .map(|i| l.remove(i))
                .is_some()
        };
        let res = self.do_delete(target, opts, token);
        if lost && res.is_ok() {
            return Err(status_err(
                500,
                "InternalError",
                "injected: delete applied, response lost".to_owned(),
            )
            .into());
        }
        res
    }

    /// The (synchronous) read half of [`RkClient::get`].
    fn read_for_get(&self, key: &str, target: &ObjectRef) -> Result<RawObject, ClientError> {
        let rv_less = self
            .rv_less_gets
            .lock()
            .unwrap()
            .iter()
            .any(|(k, n)| *k == key && *n == target.name);
        let mangle = self
            .mangled_gets
            .lock()
            .unwrap()
            .iter()
            .find(|(k, n, _)| *k == key && *n == target.name)
            .map(|(_, _, f)| *f);
        let st = self.lock();
        if let Some(ks) = st.kinds.get(key) {
            self.check_version(ks, &target.gvr)?;
        }
        let mut o = Self::existing(&st, key, target)?;
        if let Some(f) = mangle {
            f(o.meta_mut());
        }
        if rv_less {
            return Ok(RawObject::from_body(rv_less_body(o.as_ref())));
        }
        Ok(RawObject::from_body(o.encode_json())
            .with_resource_version(o.meta().resource_version.clone()))
    }

    async fn park_create(&self, collection: &CollectionRef) {
        let key = Self::kind_key(&collection.gvr);
        let hang = self.hang_creates.lock().unwrap().contains(&key);
        if hang {
            self.hung_creates.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        let parked = {
            let mut p = self.paused_creates.lock().unwrap();
            p.iter()
                .position(|(k, _, _)| *k == key)
                .map(|i| p.remove(i))
        };
        if let Some((_, entered, release)) = parked {
            entered.notify_one();
            release.notified().await;
        }
    }

    /// The NEXT LIST of `group/resource` at `version` notifies `entered` and
    /// parks until `release` is notified.
    pub(crate) fn pause_list(
        &self,
        group: &str,
        version: &str,
        resource: &str,
    ) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        self.paused_lists.lock().unwrap().push((
            gvr_key(group, resource),
            version.to_owned(),
            Arc::clone(&entered),
            Arc::clone(&release),
        ));
        (entered, release)
    }

    /// Injects a raw watch event directly onto every open watcher for
    /// `(group, version, resource)`.
    pub(crate) fn push_raw_watch_event(
        &self,
        group: &str,
        version: &str,
        resource: &str,
        ev: &ClientWatchEvent<RawObject>,
    ) {
        let handles: Vec<MockWatchHandle> = self.with_kind(group, resource, |ks| {
            ks.watchers
                .iter()
                .filter(|w| w.version == version)
                .map(|w| w.handle.clone())
                .collect()
        });
        for h in handles {
            h.push_event(ev.clone());
        }
    }

    /// Removes `(ns, name)` from `group/resource` WITHOUT emitting a watch
    /// event (simulating a watch gap before a relist).
    pub(crate) fn remove_silent(&self, group: &str, resource: &str, ns: &str, name: &str) {
        self.with_kind(group, resource, |ks| {
            ks.objects.remove(&(ns.to_owned(), name.to_owned()));
        });
    }

    /// GETs of `group/resource` `name` return it without a
    /// `resourceVersion` (or stop doing so).
    pub(crate) fn rv_less_get(&self, group: &str, resource: &str, name: &str, on: bool) {
        let key = (gvr_key(group, resource), name.to_owned());
        let mut v = self.rv_less_gets.lock().unwrap();
        v.retain(|k| *k != key);
        if on {
            v.push(key);
        }
    }

    /// GETs of `group/resource` `name` (through ANY served version) return
    /// its metadata passed through `rewrite` (`None` stops doing so).
    pub(crate) fn mangle_get(
        &self,
        group: &str,
        resource: &str,
        name: &str,
        rewrite: Option<fn(&mut ObjectMeta)>,
    ) {
        let key = gvr_key(group, resource);
        let mut v = self.mangled_gets.lock().unwrap();
        v.retain(|(k, n, _)| !(*k == key && n == name));
        if let Some(f) = rewrite {
            v.push((key, name.to_owned(), f));
        }
    }

    /// Namespace-scoped client LISTs of the kind start with an EMPTY page
    /// carrying a `continue` token when objects match (or stop doing so).
    pub(crate) fn empty_first_page(&self, group: &str, resource: &str, on: bool) {
        self.with_kind(group, resource, |ks| ks.empty_first_page = on);
    }

    /// Client LISTs of the kind carrying a `continue` token answer `404`
    /// (or stop doing so).
    pub(crate) fn not_found_continue(&self, group: &str, resource: &str, on: bool) {
        self.with_kind(group, resource, |ks| ks.not_found_continue = on);
    }

    /// Installs a one-shot hook run when the next collection DELETE arrives
    /// (after any pre-dispatch gate, before the commit lock).
    pub(crate) fn set_collection_delete_hook(&self, f: impl FnOnce() + Send + 'static) {
        *self.collection_delete_hook.lock().unwrap() = Some(Box::new(f));
    }

    fn fire_collection_delete_hook(&self) {
        let hook = self.collection_delete_hook.lock().unwrap().take();
        if let Some(h) = hook {
            h();
        }
    }

    /// `404` for a request to a version of `ks` that is no longer served.
    fn check_version(
        &self,
        ks: &KindStore,
        gvr: &rk_client_api::GroupVersionResource,
    ) -> Result<(), ClientError> {
        if ks.unserved_versions.contains(&gvr.version) {
            self.unserved_hits.fetch_add(1, Ordering::SeqCst);
            return Err(not_found(&format!(
                "{}/{} {}",
                gvr.group, gvr.version, gvr.resource
            )));
        }
        Ok(())
    }

    /// Makes client LISTs of the kind answer `405` (collection DELETE and
    /// object verbs keep working: a "delete-only" resource).
    pub(crate) fn forbid_list(&self, group: &str, resource: &str, on: bool) {
        self.with_kind(group, resource, |ks| ks.list_not_allowed = on);
    }

    /// Caps pages at `max_page` items; with `require_paging`, an unpaged
    /// cluster-wide LIST of more items fails `500` (response too large).
    pub(crate) fn page_kind(
        &self,
        group: &str,
        resource: &str,
        max_page: usize,
        require_paging: bool,
    ) {
        self.with_kind(group, resource, |ks| {
            ks.max_page = max_page;
            ks.require_paging = require_paging;
        });
    }

    /// The next LIST of the kind carrying a `continue` token fails `410`.
    pub(crate) fn expire_next_continue(&self, group: &str, resource: &str) {
        self.with_kind(group, resource, |ks| ks.expire_next_continue = true);
    }

    /// Queues `responses` to answer the next client LISTs of the kind (one
    /// per LIST, in order) before any real page is served.
    pub(crate) fn script_lists(
        &self,
        group: &str,
        resource: &str,
        responses: Vec<Result<ListResult<RawObject>, ClientError>>,
    ) {
        self.with_kind(group, resource, |ks| ks.scripted_lists.extend(responses));
    }

    /// Scripted client LISTs of the kind not yet served.
    pub(crate) fn scripted_lists_pending(&self, group: &str, resource: &str) -> usize {
        self.with_kind(group, resource, |ks| ks.scripted_lists.len())
    }

    /// `(limit, continue)` of every client LIST of the kind so far.
    pub(crate) fn list_log(&self, group: &str, resource: &str) -> Vec<(i64, String)> {
        self.with_kind(group, resource, |ks| ks.list_log.clone())
    }

    /// Delays every client LIST of the kind by `d`.
    pub(crate) fn delay_list(&self, group: &str, resource: &str, d: Duration) {
        self.list_delays
            .lock()
            .unwrap()
            .push((gvr_key(group, resource), d));
    }

    /// Every GET of `group/resource` `name` answers `500 InternalError`
    /// until [`Self::clear_get_faults`]; the returned counter counts them.
    pub(crate) fn fail_gets_of(&self, group: &str, resource: &str, name: &str) -> Arc<AtomicUsize> {
        let hits = Arc::new(AtomicUsize::new(0));
        self.get_faults.lock().unwrap().push((
            gvr_key(group, resource),
            name.to_owned(),
            Arc::clone(&hits),
        ));
        hits
    }

    /// Removes every [`Self::fail_gets_of`] fault.
    pub(crate) fn clear_get_faults(&self) {
        self.get_faults.lock().unwrap().clear();
    }

    /// GETs of `group/resource` `name` never return (a wedged read).
    pub(crate) fn hang_get(&self, group: &str, resource: &str, name: &str) {
        self.hang_gets
            .lock()
            .unwrap()
            .push((gvr_key(group, resource), name.to_owned()));
    }

    /// CREATEs of `group/resource` stay pending indefinitely (`std::future::pending()`).
    pub(crate) fn hang_creates(&self, group: &str, resource: &str) {
        self.hang_creates
            .lock()
            .unwrap()
            .push(gvr_key(group, resource));
    }

    /// Stops serving the kind (e.g. its CRD was deleted): its objects are
    /// dropped, open watches end, and every later request answers `404`.
    pub(crate) fn unserve(&self, group: &str, resource: &str) {
        let removed = self.lock().kinds.remove(&gvr_key(group, resource));
        for w in removed.into_iter().flat_map(|ks| ks.watchers) {
            w.handle.close();
        }
    }

    /// `(kind key, namespace)` of every collection DELETE served so far.
    pub(crate) fn collection_deletes(&self) -> Vec<CollectionDelete> {
        self.collection_deletes.lock().unwrap().clone()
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

    /// Installs a one-shot hook run at the commit boundary of the next fenced
    /// write (see [`Self::fence_hook`]).
    pub(crate) fn set_fence_hook(&self, f: impl FnOnce() + Send + 'static) {
        *self.fence_hook.lock().unwrap() = Some(Box::new(f));
    }

    fn fire_fence_hook(&self) {
        self.fenced_writes.fetch_add(1, Ordering::SeqCst);
        let hook = self.fence_hook.lock().unwrap().take();
        if let Some(h) = hook {
            h();
        }
    }

    /// Makes LISTs of `group/resource` fail (in `ns`, or everywhere).
    pub(crate) fn fail_list(&self, group: &str, resource: &str, ns: Option<&str>) {
        self.list_faults
            .lock()
            .unwrap()
            .push((gvr_key(group, resource), ns.map(str::to_owned)));
    }

    /// Clears every injected LIST fault.
    pub(crate) fn clear_list_faults(&self) {
        self.list_faults.lock().unwrap().clear();
    }

    /// Makes creates of `group/resource` fail with a quota `403` (no
    /// `NamespaceTerminating` cause), or clears the fault.
    pub(crate) fn forbid_create(&self, group: &str, resource: &str, on: bool) {
        let key = gvr_key(group, resource);
        let mut f = self.create_faults.lock().unwrap();
        f.retain(|k| *k != key);
        if on {
            f.push(key);
        }
    }

    /// Makes updates/patches of `group/resource` fail with `500`, or clears it.
    pub(crate) fn fail_update(&self, group: &str, resource: &str, on: bool) {
        let key = gvr_key(group, resource);
        let mut f = self.update_faults.lock().unwrap();
        f.retain(|k| *k != key);
        if on {
            f.push(key);
        }
    }

    /// Makes updates/status updates of one specific `group/resource` object
    /// `name` fail with `403 Forbidden`, or clears it.
    pub(crate) fn fail_update_of(&self, group: &str, resource: &str, name: &str, on: bool) {
        let entry = (gvr_key(group, resource), name.to_owned(), false);
        let mut f = self.named_update_faults.lock().unwrap();
        f.retain(|p| *p != entry);
        if on {
            f.push(entry);
        }
    }

    /// Makes ONLY `/status` updates of one specific `group/resource` object
    /// `name` fail with `403 Forbidden` (leaving main spec/taint updates
    /// allowed), or clears it.
    pub(crate) fn fail_status_update_of(&self, group: &str, resource: &str, name: &str, on: bool) {
        let entry = (gvr_key(group, resource), name.to_owned(), true);
        let mut f = self.named_update_faults.lock().unwrap();
        f.retain(|p| *p != entry);
        if on {
            f.push(entry);
        }
    }

    /// Installs a one-shot hook fired when a DELETE, PATCH or PUT of
    /// `group/resource` `name` arrives (see [`Self::write_hooks`]).
    pub(crate) fn on_write(
        &self,
        group: &str,
        resource: &str,
        name: &str,
        f: impl FnOnce(&FakeServer) + Send + 'static,
    ) {
        self.write_hooks.lock().unwrap().push((
            gvr_key(group, resource),
            name.to_owned(),
            Box::new(f),
        ));
    }

    /// Installs a one-shot hook fired when a main-resource PUT (not
    /// `/status`) of `group/resource` `name` arrives, before it is applied.
    pub(crate) fn on_update(
        &self,
        group: &str,
        resource: &str,
        name: &str,
        f: impl FnOnce(&FakeServer) + Send + 'static,
    ) {
        self.write_hooks.lock().unwrap().push((
            format!("{}#update", gvr_key(group, resource)),
            name.to_owned(),
            Box::new(f),
        ));
    }

    /// Unlike on_write, an intervening PATCH or PUT must not consume this hook.
    pub(crate) fn on_delete(
        &self,
        group: &str,
        resource: &str,
        name: &str,
        f: impl FnOnce(&FakeServer) + Send + 'static,
    ) {
        self.write_hooks.lock().unwrap().push((
            format!("DELETE {}", gvr_key(group, resource)),
            name.to_owned(),
            Box::new(f),
        ));
    }

    fn fire_write_hook(&self, key: &str, name: &str) {
        let hook = {
            let mut hooks = self.write_hooks.lock().unwrap();
            hooks
                .iter()
                .position(|(k, n, _)| k == key && n == name)
                .map(|i| hooks.remove(i).2)
        };
        if let Some(h) = hook {
            h(self);
        }
    }

    /// Serves an extra metadata-only kind (e.g. a CRD registered at runtime).
    pub(crate) fn serve_generic(&self, group: &str, resource: &str, namespaced: bool) {
        self.lock().kinds.insert(
            gvr_key(group, resource),
            KindStore::new(decode_generic, namespaced),
        );
    }

    /// Synchronous typed create (for use inside hooks).
    pub(crate) fn create_now<T: ApiKind>(&self, obj: T) -> T
    where
        Kube<T>: Obj,
    {
        let collection = CollectionRef::new(
            Kube::<T>::gvr(),
            if T::NAMESPACED {
                NamespaceScope::namespaced(obj.meta().namespace.clone())
            } else {
                NamespaceScope::Cluster
            },
        );
        let body = Kube::new(obj).encode(ContentFormat::Json).unwrap();
        let raw = plain(self.do_create(&collection, &body, None)).unwrap();
        Kube::<T>::decode(&raw.body).unwrap().0
    }

    /// Synchronous typed update (for use inside hooks).
    /// Turns the instant kubelet (auto-bind + `Running` on pod create) on/off.
    pub(crate) fn set_kubelet(&self, on: bool) {
        self.kubelet.store(on, Ordering::SeqCst);
    }

    /// Enables the built-in `StorageObjectInUseProtection` mutating
    /// admission plugin (`rk-admission`) on the create path.
    pub(crate) fn set_storage_admission(&self, on: bool) {
        self.storage_admission.store(on, Ordering::SeqCst);
    }

    /// Runs the opt-in mutating admission chain on a create.
    fn admit_create(&self, gvr: &rk_client_api::GroupVersionResource, obj: &mut Box<dyn Obj>) {
        if !self.storage_admission.load(Ordering::SeqCst) {
            return;
        }
        use rk_admission::{
            AdmissionAttributes, AdmissionChain, AdmissionConfig, AdmissionObject,
            AdmissionOperation, BuiltinPlugin, FakeClusterState,
        };
        let chain = AdmissionChain::with_config(AdmissionConfig::only(
            BuiltinPlugin::StorageObjectInUseProtection,
        ));
        let attrs = AdmissionAttributes::new(
            gvr.clone(),
            AdmissionOperation::Create,
            rk_client_api::Identity::apiserver(),
        )
        .with_namespace(obj.meta().namespace.clone())
        .with_name(obj.meta().name.clone());
        let mut adm = AdmissionObject::other(obj.meta().clone());
        chain
            .admit_mutate(&attrs, &mut adm, None, &FakeClusterState::with_defaults())
            .expect("StorageObjectInUseProtection never rejects");
        *obj.meta_mut() = adm.metadata().clone();
    }

    /// Synchronous typed `/status` update (no `resourceVersion` check).
    pub(crate) fn update_status_now<T: ApiKind>(&self, mut obj: T) -> T
    where
        Kube<T>: Obj,
    {
        let target = ObjectRef::new(
            Kube::<T>::gvr(),
            if T::NAMESPACED {
                NamespaceScope::namespaced(obj.meta().namespace.clone())
            } else {
                NamespaceScope::Cluster
            },
            obj.meta().name.clone(),
        );
        obj.meta_mut().resource_version.clear();
        let incoming: Box<dyn Obj> = Box::new(Kube::new(obj));
        let raw = plain(self.do_update(&target, incoming, Some(&Subresource::Status), false, None))
            .unwrap();
        Kube::<T>::decode(&raw.body).unwrap().0
    }

    /// `pods/<name>/binding`: sets `spec.nodeName` once (`409` when bound).
    fn bind_pod(&self, target: &ObjectRef, body: &EncodedBody) -> Result<RawObject, ClientError> {
        let binding = rk_scheduler::BindingObject::decode(body)?;
        // `on_write("", "pods/binding", name, ..)` observes the state the
        // binding is about to commit against.
        self.fire_write_hook(&gvr_key("", "pods/binding"), &target.name);
        let ns = scope_ns(&target.namespace).unwrap_or_default();
        let Some(mut pod) = self.get::<Pod>(&ns, &target.name) else {
            return Err(not_found(&format!("pods {:?}", target.name)));
        };
        if !binding.0.metadata.uid.is_empty() && binding.0.metadata.uid != pod.metadata.uid {
            return Err(conflict("binding UID precondition failed".to_owned()));
        }
        if !pod.spec.node_name.is_empty() {
            return Err(conflict(format!(
                "pod {} is already assigned to node {:?}",
                target.name, pod.spec.node_name
            )));
        }
        pod.spec.node_name.clone_from(&binding.0.target.name);
        let out = self.update_now(pod);
        Ok(RawObject::from_body(encode_kube(&Kube::new(out))))
    }

    /// Synchronous RV-checked typed update (`Err` on conflict).
    pub(crate) fn try_update_now<T: ApiKind>(&self, obj: T) -> Result<T, ClientError>
    where
        Kube<T>: Obj,
    {
        let target = ObjectRef::new(
            Kube::<T>::gvr(),
            if T::NAMESPACED {
                NamespaceScope::namespaced(obj.meta().namespace.clone())
            } else {
                NamespaceScope::Cluster
            },
            obj.meta().name.clone(),
        );
        let incoming: Box<dyn Obj> = Box::new(Kube::new(obj));
        let raw = plain(self.do_update(&target, incoming, None, true, None))?;
        Ok(Kube::<T>::decode(&raw.body).unwrap().0)
    }

    pub(crate) fn update_now<T: ApiKind>(&self, obj: T) -> T
    where
        Kube<T>: Obj,
    {
        let target = ObjectRef::new(
            Kube::<T>::gvr(),
            if T::NAMESPACED {
                NamespaceScope::namespaced(obj.meta().namespace.clone())
            } else {
                NamespaceScope::Cluster
            },
            obj.meta().name.clone(),
        );
        let incoming: Box<dyn Obj> = Box::new(Kube::new(obj));
        let raw = plain(self.do_update(&target, incoming, None, true, None)).unwrap();
        Kube::<T>::decode(&raw.body).unwrap().0
    }

    /// Synchronous typed delete (for use inside hooks).
    pub(crate) fn delete_now<T: ApiKind>(&self, ns: &str, name: &str)
    where
        Kube<T>: Obj,
    {
        let scope = if T::NAMESPACED {
            NamespaceScope::namespaced(ns.to_owned())
        } else {
            NamespaceScope::Cluster
        };
        let target = ObjectRef::new(Kube::<T>::gvr(), scope, name);
        plain(self.do_delete(&target, &DeleteOptions::default(), None)).unwrap();
    }

    /// Overrides an existing object's `metadata.creationTimestamp` (bumping RV).
    pub(crate) fn set_creation_timestamp<T: ApiKind>(&self, ns: &str, name: &str, ts: Time)
    where
        Kube<T>: Obj,
    {
        let gvr = Kube::<T>::gvr();
        let key = gvr_key(&gvr.group, &gvr.resource);
        let mut st = self.lock();
        let Some(mut obj) = st
            .kinds
            .get(&key)
            .and_then(|ks| ks.objects.get(&(ns.to_owned(), name.to_owned())))
            .map(|o| o.clone_box())
        else {
            return;
        };
        obj.meta_mut().creation_timestamp = ts;
        Self::commit(&mut st, &key, obj, EV_MODIFIED);
    }

    /// Mutates the stored `Lease` in place (bumping `resourceVersion`).
    pub(crate) fn mutate_lease(&self, ns: &str, name: &str, f: impl FnOnce(&mut Lease)) {
        let key = gvr_key("coordination.k8s.io", "leases");
        let mut st = self.lock();
        let Some(mut obj) = st
            .kinds
            .get(&key)
            .and_then(|ks| ks.objects.get(&(ns.to_owned(), name.to_owned())))
            .map(|o| o.clone_box())
        else {
            return;
        };
        if let Some(l) = obj.as_any_mut().downcast_mut::<Kube<Lease>>() {
            f(&mut l.0);
        }
        Self::commit(&mut st, &key, obj, EV_MODIFIED);
    }

    /// Generic (metadata-only) object helpers.
    pub(crate) async fn create_generic(
        &self,
        group: &str,
        version: &str,
        resource: &str,
        obj: Generic,
    ) -> ObjectMeta {
        let gvr = rk_client_api::GroupVersionResource::new(group, version, resource);
        let collection = CollectionRef::new(
            gvr,
            NamespaceScope::namespaced(obj.0.metadata.namespace.clone()),
        );
        let raw = plain(self.do_create(&collection, &obj.encode_json(), None)).unwrap();
        decode_object_meta(&raw.body).unwrap()
    }

    /// Reads a generic object's metadata.
    pub(crate) fn get_meta(
        &self,
        group: &str,
        resource: &str,
        ns: &str,
        name: &str,
    ) -> Option<ObjectMeta> {
        let st = self.lock();
        st.kinds
            .get(&gvr_key(group, resource))?
            .objects
            .get(&(ns.to_owned(), name.to_owned()))
            .map(|o| o.meta().clone())
    }

    /// Replaces a generic object's metadata (finalizers / ownerRefs), RV-checked.
    pub(crate) fn update_meta(
        &self,
        group: &str,
        version: &str,
        resource: &str,
        meta: ObjectMeta,
    ) -> Result<(), ClientError> {
        let gvr = rk_client_api::GroupVersionResource::new(group, version, resource);
        let target = ObjectRef::new(
            gvr,
            NamespaceScope::namespaced(meta.namespace.clone()),
            meta.name.clone(),
        );
        let mut g = job("", "");
        g.0.metadata = meta;
        plain(self.do_update(&target, Box::new(g), None, true, None)).map(|_| ())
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
        let name = obj.meta().name.clone();
        let body = if ks.corrupt.contains(&name) {
            garbage_body()
        } else if ks.blank_uid.contains(&name) {
            uid_less_body(obj)
        } else {
            obj.encode_json()
        };
        let ns = obj.meta().namespace.clone();
        let malformed = ks.codec_watch.contains(&name);
        match (ks.held.as_mut(), ks.held_version.as_mut()) {
            (Some(q), _) => q.push((rv, ev, ns.clone(), body.clone(), malformed)),
            (None, Some((held, q))) => {
                let held = held.as_str();
                Self::deliver_to(
                    &mut ks.watchers,
                    |v| v != held,
                    (rv, ev, &ns, &body, malformed),
                );
                q.push((rv, ev, ns.clone(), body.clone(), malformed));
            }
            (None, None) => Self::deliver(&mut ks.watchers, rv, ev, &ns, &body, malformed),
        }
        ks.events.push((rv, ev, ns, name, body));
    }

    fn deliver(
        watchers: &mut Vec<Watcher>,
        rv: u64,
        ev: u8,
        ns: &str,
        body: &EncodedBody,
        malformed: bool,
    ) {
        Self::deliver_to(watchers, |_| true, (rv, ev, ns, body, malformed));
    }

    /// [`Self::deliver`] to the watchers whose version passes `version_ok`.
    fn deliver_to(
        watchers: &mut Vec<Watcher>,
        version_ok: impl Fn(&str) -> bool,
        (rv, ev, ns, body, malformed): (u64, u8, &str, &EncodedBody, bool),
    ) {
        watchers.retain(|watch| {
            if rv <= watch.from
                || !version_ok(&watch.version)
                || watch.namespace.as_ref().is_some_and(|f| *f != ns)
            {
                return true;
            }
            let h = &watch.handle;
            if malformed {
                return h.push_error(malformed_frame());
            }
            let raw = RawObject::from_body(body.clone()).with_resource_version(rv.to_string());
            let event = match ev {
                EV_ADDED => ClientWatchEvent::Added(raw),
                EV_MODIFIED => ClientWatchEvent::Modified(raw),
                _ => ClientWatchEvent::Deleted(raw),
            };
            h.push_event(event)
        });
    }

    /// Runs the observer on a snapshot listed while holding the observer
    /// lock, so concurrent writers deliver snapshots in list order (a stale
    /// snapshot never follows a newer one).
    fn notify(&self, key: &str) {
        if key == gvr_key("apps", "replicasets") {
            let guard = self.rs_observer.lock().unwrap();
            if let Some(f) = guard.as_ref() {
                f(&self.list::<ReplicaSet>(None));
            }
            return;
        }
        if key != gvr_key("", "pods") {
            return;
        }
        let guard = self.observer.lock().unwrap();
        if let Some(f) = guard.as_ref() {
            let pods: Vec<Pod> = self
                .list::<Pod>(None)
                .into_iter()
                .filter(|p| p.metadata.deletion_timestamp.is_none())
                .collect();
            f(&pods);
        }
    }

    fn kubelet_run(&self, obj: &mut dyn Obj, seq: u64) {
        if !self.kubelet.load(Ordering::SeqCst) {
            return;
        }
        if let Some(pod) = obj.as_any_mut().downcast_mut::<Kube<Pod>>() {
            let t = now();
            "Running".clone_into(&mut pod.status.phase);
            let ip = format!(
                "10.{}.{}.{}",
                (seq >> 16) & 0xff,
                (seq >> 8) & 0xff,
                seq & 0xff
            );
            pod.status.pod_ip.clone_from(&ip);
            pod.status.pod_ips = vec![PodIP { ip }];
            if pod.spec.node_name.is_empty() {
                // Instant scheduler: a DaemonSet pod goes to its
                // `metadata.name` affinity target, everything else to
                // the fake node.
                let node = rk_controller_manager::workloads::daemonset::target_node(pod)
                    .unwrap_or(FAKE_NODE)
                    .to_owned();
                pod.spec.node_name = node;
            }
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
        token: Option<&FencingToken>,
    ) -> Result<RawObject, WriteErr> {
        let key = Self::kind_key(&collection.gvr);
        if self.create_faults.lock().unwrap().contains(&key) {
            return Err(status_err(
                403,
                "Forbidden",
                format!("{key} is forbidden: exceeded quota: compute-resources"),
            )
            .into());
        }
        let mut st = self.lock();
        self.check_token_locked(&st, token)?;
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
                None => return Err(not_found(&format!("namespaces \"{ns}\"")).into()),
                Some(n) if n.meta().deletion_timestamp.is_some() => {
                    return Err(namespace_terminating(&ns).into());
                }
                Some(_) => {}
            }
        } else {
            obj.meta_mut().namespace.clear();
        }
        self.admit_create(&collection.gvr, &mut obj);
        st.uid_seq += 1;
        let seq = st.uid_seq;
        if obj.meta().name.is_empty() {
            if obj.meta().generate_name.is_empty() {
                return Err(status_err(
                    422,
                    "Invalid",
                    "name or generateName is required".to_owned(),
                )
                .into());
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
            )
            .into());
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
            "Active".clone_into(&mut n.status.phase);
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
        token: Option<&FencingToken>,
    ) -> Result<RawObject, WriteErr> {
        let key = Self::kind_key(&target.gvr);
        if matches!(sub, Some(Subresource::Status)) {
            let status_key = gvr_key(
                &target.gvr.group,
                &format!("{}/status", target.gvr.resource),
            );
            self.fire_write_hook(&status_key, &target.name);
        } else if sub.is_none() {
            let update_key = format!(
                "{}#update",
                gvr_key(&target.gvr.group, &target.gvr.resource)
            );
            self.fire_write_hook(&update_key, &target.name);
        }
        if self.update_faults.lock().unwrap().contains(&key) {
            return Err(status_err(
                500,
                "InternalError",
                format!("injected update failure for {key}"),
            )
            .into());
        }
        if self
            .named_update_faults
            .lock()
            .unwrap()
            .iter()
            .any(|(k, n, status_only)| {
                *k == key
                    && n == &target.name
                    && (!*status_only || matches!(sub, Some(Subresource::Status)))
            })
        {
            return Err(status_err(
                403,
                "Forbidden",
                format!("injected forbidden update for {key}/{}", target.name),
            )
            .into());
        }
        let mut st = self.lock();
        self.check_token_locked(&st, token)?;
        let old = Self::existing(&st, &key, target)?;
        if check_rv
            && !incoming.meta().resource_version.is_empty()
            && incoming.meta().resource_version != old.meta().resource_version
        {
            return Err(conflict(format!(
                "Operation cannot be fulfilled on {key} \"{}\": the object has been modified; please apply your changes to the latest version and try again",
                target.name
            ))
            .into());
        }
        if !incoming.meta().uid.is_empty() && incoming.meta().uid != old.meta().uid {
            return Err(conflict(format!(
                "Precondition failed: UID in precondition: {}, UID in object meta: {}",
                incoming.meta().uid,
                old.meta().uid
            ))
            .into());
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
                // Match upstream `deploymentStatusStrategy.PrepareForUpdate`
                // (`pkg/registry/apps/deployment/strategy.go:159-177`):
                // `/status` keeps the stored `spec` and `metadata.labels` (plus
                // immutable server-owned metadata without bumping `generation`),
                // while accepting status and metadata changes such as
                // `metadata.annotations` and `metadata.finalizers`.
                if let (Some(dst), Some(src)) = (
                    incoming.as_any_mut().downcast_mut::<Kube<Deployment>>(),
                    old.as_any().downcast_ref::<Kube<Deployment>>(),
                ) {
                    dst.0.spec.clone_from(&src.0.spec);
                    dst.0.metadata.labels.clone_from(&src.0.metadata.labels);
                    dst.0.metadata.uid.clone_from(&src.0.metadata.uid);
                    dst.0
                        .metadata
                        .namespace
                        .clone_from(&src.0.metadata.namespace);
                    dst.0.metadata.name.clone_from(&src.0.metadata.name);
                    dst.0.metadata.creation_timestamp = src.0.metadata.creation_timestamp;
                    dst.0.metadata.deletion_timestamp = src.0.metadata.deletion_timestamp;
                    dst.0.metadata.generation = src.0.metadata.generation;
                    incoming
                } else {
                    let mut m = old.clone_box();
                    m.take_status(incoming.as_ref());
                    m
                }
            }
            Some(Subresource::Custom(s)) if s == "approval" => {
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
                )
                .into());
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
        token: Option<&FencingToken>,
    ) -> Result<RawObject, WriteErr> {
        if patch.patch_type != PatchType::MergePatch {
            return Err(status_err(
                415,
                "UnsupportedMediaType",
                "only merge patch supported".to_owned(),
            )
            .into());
        }
        let key = Self::kind_key(&target.gvr);
        self.fire_write_hook(&key, &target.name);
        let (old_json, old_rv) = {
            let st = self.lock();
            if let Some(ks) = st.kinds.get(&key) {
                self.check_version(ks, &target.gvr)?;
            }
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
            return Err(conflict(format!("the object {} has been modified", target.name)).into());
        }
        self.do_update(target, incoming, sub, true, token)
    }

    fn do_delete(
        &self,
        target: &ObjectRef,
        opts: &DeleteOptions,
        token: Option<&FencingToken>,
    ) -> Result<DeleteResult<RawObject>, WriteErr> {
        let key = Self::kind_key(&target.gvr);
        self.fire_write_hook(&format!("DELETE {key}"), &target.name);
        self.fire_write_hook(&key, &target.name);
        let mut st = self.lock();
        self.check_token_locked(&st, token)?;
        if let Some(ks) = st.kinds.get(&key) {
            self.check_version(ks, &target.gvr)?;
        }
        let mut obj = Self::existing(&st, &key, target)?;
        if let Some(p) = &opts.preconditions {
            if p.uid.as_ref().is_some_and(|u| *u != obj.meta().uid) {
                return Err(conflict(format!(
                    "Precondition failed: UID in precondition: {:?}",
                    p.uid
                ))
                .into());
            }
            if p.resource_version
                .as_ref()
                .is_some_and(|rv| *rv != obj.meta().resource_version)
            {
                return Err(conflict("Precondition failed: resourceVersion".to_owned()).into());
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
            "Terminating".clone_into(&mut n.status.phase);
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

    /// Upstream generic-registry `DeleteCollection`: deletes every matching
    /// object in ONE critical section (fencing token checked first, under
    /// the same lock) and returns the `List` of the deleted objects as the
    /// delete left them — an object held by a finalizer comes back
    /// terminating (`deletionTimestamp` set, finalizers intact) and stays
    /// stored. Only an empty list means nothing matched.
    fn do_delete_collection(
        &self,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
        token: Option<&FencingToken>,
    ) -> Result<DeleteCollectionResult, WriteErr> {
        let key = Self::kind_key(&collection.gvr);
        let ns = scope_ns(&collection.namespace);
        let mut st = self.lock();
        self.check_token_locked(&st, token)?;
        let ks = st.kinds.get(&key).ok_or_else(|| not_found(&key))?;
        self.check_version(ks, &collection.gvr)?;
        let paged = ks.paged_collection_delete;
        let targets: Vec<Box<dyn Obj>> = ks
            .objects
            .iter()
            .filter(|((n, _), _)| ns.as_ref().is_none_or(|want| want == n))
            .map(|(_, o)| o.clone_box())
            .collect();
        self.collection_deletes
            .lock()
            .unwrap()
            .push((key.clone(), ns.clone()));
        let policy = opts.delete.propagation_policy.as_deref();
        let mut items = Vec::with_capacity(targets.len());
        for mut obj in targets {
            let m = obj.meta_mut();
            let add = match policy {
                Some("Orphan") => Some("orphan"),
                Some("Foreground") => Some("foregroundDeletion"),
                _ => None,
            };
            if let Some(f) = add {
                if !m.finalizers.iter().any(|x| x == f) {
                    m.finalizers.push(f.to_owned());
                }
            }
            if m.deletion_timestamp.is_none() {
                m.deletion_timestamp = Some(now());
            }
            let out = Self::commit(&mut st, &key, obj, EV_MODIFIED);
            items.push(
                RawObject::from_body(out.encode_json())
                    .with_resource_version(out.meta().resource_version.clone()),
            );
        }
        let rv = st.rv;
        drop(st);
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.notify(&key);
        let continue_ = if paged && !items.is_empty() {
            items.clear();
            "page-2".to_owned()
        } else {
            String::new()
        };
        Ok(DeleteCollectionResult::List(ListResult::new(
            ListMeta {
                resource_version: rv.to_string(),
                continue_,
                ..ListMeta::default()
            },
            items,
        )))
    }

    /// Serves a LIST. `client == None` is an internal listing: no paging,
    /// no `405`, no corruption, not logged.
    fn do_list(
        &self,
        collection: &CollectionRef,
        client: Option<&ListOptions>,
    ) -> Result<ListResult<RawObject>, ClientError> {
        let key = Self::kind_key(&collection.gvr);
        let ns = scope_ns(&collection.namespace);
        let faulted = self
            .list_faults
            .lock()
            .unwrap()
            .iter()
            .any(|(k, fns)| *k == key && (fns.is_none() || ns.as_ref() == fns.as_ref()));
        if faulted {
            return Err(status_err(
                500,
                "InternalError",
                format!("injected LIST failure for {key}"),
            ));
        }
        let mut st = self.lock();
        let rv = st.rv;
        let ks = st.kinds.get_mut(&key).ok_or_else(|| not_found(&key))?;
        self.check_version(ks, &collection.gvr)?;
        let (limit, cont) = client.map_or((0, String::new()), |o| (o.limit, o.continue_.clone()));
        if client.is_some() {
            ks.list_log.push((limit, cont.clone()));
            if let Some(scripted) = ks.scripted_lists.pop_front() {
                return scripted;
            }
            if ks.codec_list {
                return Err(ClientError::codec(
                    "malformed LIST response: unexpected end of JSON input",
                ));
            }
            if ks.list_not_allowed {
                return Err(status_err(
                    405,
                    "MethodNotAllowed",
                    format!("list is not supported on {key}"),
                ));
            }
            if !cont.is_empty() && ks.not_found_continue {
                return Err(not_found(&format!("{key} continuation {cont}")));
            }
            if !cont.is_empty() && core::mem::take(&mut ks.expire_next_continue) {
                return Err(status_err(
                    410,
                    "Expired",
                    "The provided continue parameter is too old".to_owned(),
                ));
            }
            if ks.require_paging && limit <= 0 && ns.is_none() && ks.objects.len() > ks.max_page {
                return Err(status_err(
                    500,
                    "InternalError",
                    format!("response for {key} exceeds the maximum response size"),
                ));
            }
        }
        let after = cont
            .split_once('/')
            .map(|(n, name)| (n.to_owned(), name.to_owned()));
        let page = match usize::try_from(limit) {
            Ok(l) if l > 0 && ks.max_page > 0 => l.min(ks.max_page),
            Ok(l) if l > 0 => l,
            _ => usize::MAX,
        };
        if client.is_some()
            && ks.empty_first_page
            && cont.is_empty()
            && ns.is_some()
            && ks
                .objects
                .keys()
                .any(|(n, _)| ns.as_ref().is_some_and(|want| want == n))
        {
            // "/" sorts before every `(namespace, name)` key: page 2 starts
            // at the first object.
            return Ok(ListResult::new(
                ListMeta {
                    resource_version: rv.to_string(),
                    continue_: "/".to_owned(),
                    ..ListMeta::default()
                },
                Vec::new(),
            ));
        }
        let stale = ks
            .stale_continue_rv
            .filter(|_| client.is_some() && !cont.is_empty());
        let mut matching = ks
            .objects
            .iter()
            .filter(|((n, _), _)| ns.as_ref().is_none_or(|want| want == n))
            .filter(|(k, _)| after.as_ref().is_none_or(|a| *k > a))
            .filter(|(_, o)| {
                stale.is_none_or(|s| {
                    o.meta()
                        .resource_version
                        .parse::<u64>()
                        .is_ok_and(|r| r <= s)
                })
            });
        let mut items = Vec::new();
        let mut last = None;
        for (k, o) in matching.by_ref().take(page) {
            let body = if client.is_some() && ks.corrupt.contains(&o.meta().name) {
                garbage_body()
            } else if client.is_some() && ks.blank_uid.contains(&o.meta().name) {
                uid_less_body(o.as_ref())
            } else {
                o.encode_json()
            };
            items.push(
                RawObject::from_body(body).with_resource_version(o.meta().resource_version.clone()),
            );
            last = Some(k);
        }
        let more = matching.next().is_some();
        let continue_ = match (more, last) {
            (true, Some((n, name))) => format!("{n}/{name}"),
            _ => String::new(),
        };
        Ok(ListResult::new(
            ListMeta {
                resource_version: stale.unwrap_or(rv).to_string(),
                continue_,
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
        self.check_version(ks, &collection.gvr)?;
        let ns = scope_ns(&collection.namespace);
        let from = opts.resource_version.parse::<u64>().unwrap_or(current);
        let (handle, stream) = MockWatchStream::pair();
        // F-183: A hold applies to replay too. Informers can report LIST sync
        // before opening this watch. Release will deliver the held suffix.
        let held_from = ks
            .held
            .iter()
            .chain(
                ks.held_version
                    .iter()
                    .filter(|(v, _)| *v == collection.gvr.version)
                    .map(|(_, q)| q),
            )
            .filter_map(|q| q.first().map(|event| event.0))
            .min();
        for (rv, ev, ev_ns, name, body) in &ks.events {
            if held_from.is_some_and(|first| *rv >= first) {
                break;
            }
            if *rv <= from || ns.as_ref().is_some_and(|n| n != ev_ns) {
                continue;
            }
            if ks.codec_watch.contains(name) {
                handle.push_error(malformed_frame());
                continue;
            }
            let raw = RawObject::from_body(body.clone()).with_resource_version(rv.to_string());
            handle.push_event(match *ev {
                EV_ADDED => ClientWatchEvent::Added(raw),
                EV_MODIFIED => ClientWatchEvent::Modified(raw),
                _ => ClientWatchEvent::Deleted(raw),
            });
        }
        ks.watchers.push(Watcher {
            namespace: ns,
            version: collection.gvr.version.clone(),
            from,
            handle,
        });
        Ok(stream)
    }

    /// Validates the full fencing token against the live `Lease` while the
    /// caller holds the store lock, so the check and the mutation are one
    /// atomic step (no takeover can interleave between them).
    ///
    /// Fails CLOSED: without an explicit [`Self::set_fencing_lease`] target
    /// the token is validated against the live `Lease` it names (by UID); a
    /// token naming no stored `Lease` is rejected, never waved through.
    fn check_token_locked(&self, st: &State, token: Option<&FencingToken>) -> Result<(), WriteErr> {
        let Some(token) = token else {
            return Ok(());
        };
        let target = self.lease_target.lock().unwrap().clone();
        let leases = st.kinds.get(&gvr_key("coordination.k8s.io", "leases"));
        let lease = match target {
            Some((ns, name)) => leases.and_then(|ks| ks.objects.get(&(ns, name))),
            None => leases.and_then(|ks| {
                ks.objects
                    .values()
                    .find(|o| o.meta().uid == token.lease_uid.as_ref())
            }),
        }
        .and_then(|o| o.as_any().downcast_ref::<Kube<Lease>>());
        let ok = lease.is_some_and(|l| {
            l.metadata.uid == token.lease_uid.as_ref()
                && l.spec.holder_identity.as_deref() == Some(token.holder_identity.as_ref())
                && l.spec.lease_transitions.unwrap_or(0) == token.lease_transitions
                && l.spec.acquire_time.as_ref() == Some(&token.acquire_time)
        });
        if ok {
            Ok(())
        } else {
            self.fenced_rejections.fetch_add(1, Ordering::SeqCst);
            Err(WriteErr::Fenced)
        }
    }
}

/// Namespace-lifecycle admission rejection carrying the
/// `NamespaceTerminating` status cause (upstream `errors.NewForbidden` +
/// `v1.NamespaceTerminatingCause`).
fn namespace_terminating(ns: &str) -> ClientError {
    ClientError::from_status(Status {
        status: "Failure".to_owned(),
        message: format!(
            "unable to create new content in namespace {ns} because it is being terminated"
        ),
        reason: "Forbidden".to_owned(),
        code: 403,
        details: Some(Box::new(StatusDetails {
            causes: vec![StatusCause {
                reason: "NamespaceTerminating".to_owned(),
                message: format!("namespace {ns} is being terminated"),
                field: "metadata.namespace".to_owned(),
            }],
            ..StatusDetails::default()
        })),
        ..Status::default()
    })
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
        let hang = self
            .hang_gets
            .lock()
            .unwrap()
            .iter()
            .any(|(k, n)| *k == key && *n == target.name);
        if hang {
            self.hung_gets.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        let paused = {
            let mut p = self.paused_gets.lock().unwrap();
            p.iter()
                .position(|(k, n, _)| *k == key && *n == target.name)
                .map(|i| p.remove(i).2)
        };
        if let Some(release) = paused {
            self.hung_gets.fetch_add(1, Ordering::SeqCst);
            release.notified().await;
        }
        self.get_log
            .lock()
            .unwrap()
            .push((key.clone(), target.name.clone()));
        let fault = self
            .get_faults
            .lock()
            .unwrap()
            .iter()
            .find(|(k, n, _)| *k == key && *n == target.name)
            .map(|(_, _, hits)| Arc::clone(hits));
        if let Some(hits) = fault {
            hits.fetch_add(1, Ordering::SeqCst);
            return Err(status_err(
                500,
                "InternalError",
                "injected get failure".to_owned(),
            ));
        }
        let held = {
            let mut p = self.paused_get_responses.lock().unwrap();
            p.iter()
                .position(|(k, n, _, _)| *k == key && *n == target.name)
                .map(|i| {
                    let (_, _, entered, release) = p.remove(i);
                    (entered, release)
                })
        };
        let res = self.read_for_get(&key, target);
        if let Some((entered, release)) = held {
            entered.notify_one();
            release.notified().await;
        }
        res
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.reader_users
            .lock()
            .unwrap()
            .insert(ctx.caller_identity().username.clone());
        let key = Self::kind_key(&collection.gvr);
        if !opts.label_selector.is_empty() {
            *self
                .selector_lists
                .lock()
                .unwrap()
                .entry(key.clone())
                .or_default() += 1;
        }
        let paused = {
            let mut p = self.paused_lists.lock().unwrap();
            p.iter()
                .position(|(k, v, _, _)| *k == key && *v == collection.gvr.version)
                .map(|i| {
                    let (_, _, entered, release) = p.remove(i);
                    (entered, release)
                })
        };
        if let Some((entered, release)) = paused {
            entered.notify_waiters();
            release.notified().await;
        }
        let delay = self
            .list_delays
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, d)| *d);
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        self.do_list(collection, Some(opts))
    }

    async fn create(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        if collection.gvr.group == "authorization.k8s.io"
            && collection.gvr.resource == "subjectaccessreviews"
        {
            let mut sar = Kube::<rk_api_authorization::SubjectAccessReview>::decode(&body)?;
            if let Some(ra) = sar.0.spec.resource_attributes.as_deref() {
                let allowed = match (
                    ra.group.as_str(),
                    ra.resource.as_str(),
                    ra.subresource.as_str(),
                    ra.verb.as_str(),
                ) {
                    (
                        "certificates.k8s.io",
                        "certificatesigningrequests",
                        "selfnodeclient",
                        "create",
                    ) => sar.0.spec.groups.iter().any(|g| g == "system:nodes"),
                    (
                        "certificates.k8s.io",
                        "certificatesigningrequests",
                        "nodeclient",
                        "create",
                    ) => sar
                        .0
                        .spec
                        .groups
                        .iter()
                        .any(|g| g == "system:bootstrappers"),
                    _ => false,
                };
                sar.0.status.allowed = allowed;
            }
            let encoded = sar.encode(ContentFormat::Json)?;
            return Ok(RawObject {
                body: encoded,
                resource_version: String::new(),
            });
        }
        Box::pin(self.park_create(collection)).await;
        plain(self.create_faulted(collection, &body, None))
    }

    async fn update(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.fire_write_hook(&Self::kind_key(&target.gvr), &target.name);
        let obj = self.decode_for(&target.gvr, &body)?;
        plain(self.do_update(target, obj, None, true, None))
    }

    async fn patch(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        plain(self.do_patch(target, &patch, None, None))
    }

    async fn delete(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        plain(self.delete_faulted(target, opts, None))
    }

    async fn delete_collection(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        self.fire_collection_delete_hook();
        plain(self.do_delete_collection(collection, opts, None))
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.reader_users
            .lock()
            .unwrap()
            .insert(ctx.caller_identity().username.clone());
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
            Subresource::Scale => {
                let ns = scope_ns(&target.namespace).unwrap_or_default();
                let key = format!(
                    "{}/{ns}/{}",
                    gvr_key(&target.gvr.group, &target.gvr.resource),
                    target.name
                );
                let Some((uid, replicas)) = self.scales.lock().unwrap().get(&key).cloned() else {
                    return Err(not_found(&target.name));
                };
                let mut scale = rk_api_autoscaling::Scale::default();
                scale.metadata.name.clone_from(&target.name);
                scale.metadata.namespace = ns;
                scale.metadata.uid = uid;
                scale.spec.replicas = replicas;
                Ok(RawObject::from_body(encode_kube(&Kube::new(scale))))
            }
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
        plain(self.do_update(target, obj, Some(subresource), true, None))
    }

    async fn patch_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        let res = plain(self.do_patch(target, &patch, Some(subresource), None));
        if res.is_ok() {
            self.record_node_write(target);
        }
        res
    }

    async fn create_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        if target.gvr.resource == "pods" && matches!(subresource, Subresource::Binding) {
            return self.bind_pod(target, &body);
        }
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

impl FencedCollectionWriteClient for FakeServer {
    async fn delete_collection_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ControllerError> {
        self.fenced_writes.fetch_add(1, Ordering::SeqCst);
        self.fire_collection_delete_hook();
        fenced(self.do_delete_collection(collection, opts, Some(token)))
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
        Box::pin(self.park_create(collection)).await;
        self.fire_fence_hook();
        fenced(self.create_faulted(collection, &body, Some(token)))
    }

    async fn update_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.fire_fence_hook();
        self.fire_write_hook(&Self::kind_key(&target.gvr), &target.name);
        let obj = self.decode_for(&target.gvr, &body)?;
        fenced(self.do_update(target, obj, None, true, Some(token)))
    }

    async fn patch_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        self.fire_fence_hook();
        fenced(self.do_patch(target, &patch, None, Some(token)))
    }

    async fn delete_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ControllerError> {
        self.fire_fence_hook();
        fenced(self.delete_faulted(target, opts, Some(token)))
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
        let _ = token;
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
        self.fire_fence_hook();
        let obj = self.decode_for(&target.gvr, &body)?;
        fenced(self.do_update(target, obj, Some(subresource), true, Some(token)))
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
        self.fire_fence_hook();
        let res = fenced(self.do_patch(target, &patch, Some(subresource), Some(token)));
        if res.is_ok() {
            self.record_node_write(target);
        }
        res
    }
}
