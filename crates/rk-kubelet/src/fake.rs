//! Deterministic in-memory implementations of every kubelet boundary, for
//! unit, integration and failure-injection tests:
//!
//! * [`FakeApiServer`]: an `RkClient` with real `resourceVersion` semantics
//!   (`409 Conflict` on stale updates, UID preconditions), the `/status`
//!   subresource, graceful pod deletion (`deletionTimestamp`), the
//!   `serviceaccounts/<sa>/token` subresource, a replayable watch log with
//!   `spec.nodeName` / `metadata.name` field selectors, a call log and
//!   one-shot fault injection.
//! * [`FakeRuntime`]: sandboxes + containers with scripted exits, `SIGTERM`
//!   handling (exit `143`) or `SIGKILL` escalation after the grace period
//!   (exit `137`), scripted `exec` results, an op log and lifecycle events.
//! * [`FakeImages`] (private images gated on pull-secret credentials, slow
//!   pulls), [`FakeVolumes`], [`FakeNetwork`] with setup / teardown failure
//!   injection; runtime health, sandbox loss and teardown failures on
//!   [`FakeRuntime`].
//!
//! Everything runs on tokio time, so `start_paused` tests are fully
//! deterministic.

use core::future::{Future, ready};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use rk_api_authentication::TokenRequest;
use rk_api_certificates::{ClusterTrustBundle, PodCertificateRequest};
use rk_api_coordination::Lease;
use rk_api_core::core_v1 as v1;
use rk_api_meta::{GroupResource, ListMeta, Status};
use rk_api_node::RuntimeClass;
use rk_api_resource::{ResourceClaim, ResourceSlice};
use rk_api_storage::{CSIDriver, VolumeAttachment};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef, PatchBody,
    PatchOptions, PatchType, RawObject, RequestContext, ResourceObject, RkClient, Subresource,
    UpdateOptions, WatchOptions, WatchStream, watch_typed_mapped,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::api::{KubeKind, Typed, decode_message, encode_message, system_time_ns, to_time};
use crate::clock::SharedClock;
use crate::context::KubeletEnv;
use crate::error::{ErrorKind, Result, err};
use crate::runtime::{
    ContainerConfig, ContainerExit, ContainerInfo, ContainerRunState, ExecResult, ImageAccess,
    ImageRef, ImageService, LeakedRootfsInventory, NetworkAttachment, PodIps, PodNetwork,
    PodRuntime, RegistryAuth, RuntimeEvent, RuntimeEventKind, SandboxConfig, SandboxInfo,
    SandboxNetworkMode, TeardownHold, VolumeHandle, fnv1a64, parse_attempt,
};
use crate::volumes::{PodVolumes, VolumeKind, VolumeManager, VolumePlan};

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ============================================================================
// FakeApiServer
// ============================================================================

/// Serial of every fake `TokenRequest` issued (process-wide).
static TOKEN_SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Verbs recorded / faultable on a [`FakeApiServer`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FakeVerb {
    /// `GET`.
    Get,
    /// `LIST`.
    List,
    /// `POST`.
    Create,
    /// `PUT`.
    Update,
    /// `PUT …/status`.
    UpdateStatus,
    /// `DELETE`.
    Delete,
    /// `WATCH`.
    Watch,
    /// `POST …/<subresource>` (e.g. `serviceaccounts/token`).
    CreateSubresource,
    /// `PATCH` (`events`, `leases`).
    Patch,
    /// `PATCH …/status` (`nodes`, `pods`).
    PatchStatus,
}

/// One recorded API call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FakeCall {
    /// Verb.
    pub verb: FakeVerb,
    /// Resource (`pods`, `leases`, …).
    pub resource: String,
    /// Namespace (empty for cluster scope).
    pub namespace: String,
    /// Object name (empty for collections).
    pub name: String,
}

/// Kinds a [`FakeApiServer`] can store.
pub trait FakeKind: KubeKind {
    /// `spec.nodeName` (pods, slices) for field selectors.
    fn node_name(&self) -> &str {
        ""
    }
    /// `spec.driver` (`ResourceSlice`) for field selectors.
    fn driver_name(&self) -> &str {
        ""
    }
    /// Replaces `self.status` with `other.status` (`/status` writes), returning
    /// `false` if the kind has no status subresource.
    fn copy_status_from(&mut self, _other: &Self) -> bool {
        false
    }
    /// Graceful-deletion period for `DELETE` (`None` = remove immediately).
    fn graceful_seconds(&self, _requested: Option<i64>) -> Option<i64> {
        None
    }
}

impl FakeKind for v1::Pod {
    fn node_name(&self) -> &str {
        &self.spec.node_name
    }
    fn copy_status_from(&mut self, other: &Self) -> bool {
        self.status = other.status.clone();
        true
    }
    fn graceful_seconds(&self, requested: Option<i64>) -> Option<i64> {
        // Unscheduled pods and terminal pods are removed immediately, like upstream.
        if self.spec.node_name.is_empty()
            || matches!(self.status.phase.as_str(), "Succeeded" | "Failed")
        {
            return None;
        }
        let g = requested
            .or(self.metadata.deletion_grace_period_seconds)
            .or(self.spec.termination_grace_period_seconds)
            .unwrap_or(crate::config::defaults::TERMINATION_GRACE_SECONDS);
        (g > 0).then_some(g)
    }
}

impl FakeKind for v1::Node {
    fn copy_status_from(&mut self, other: &Self) -> bool {
        self.status = other.status.clone();
        true
    }
}

impl FakeKind for v1::Event {}
impl FakeKind for v1::ConfigMap {}
impl FakeKind for v1::Secret {}
impl FakeKind for v1::Service {}
impl FakeKind for v1::PersistentVolumeClaim {
    fn copy_status_from(&mut self, other: &Self) -> bool {
        self.status = other.status.clone();
        true
    }
}
impl FakeKind for v1::PersistentVolume {
    fn copy_status_from(&mut self, other: &Self) -> bool {
        self.status = other.status.clone();
        true
    }
}
impl FakeKind for Lease {}
impl FakeKind for v1::ServiceAccount {}
impl FakeKind for ClusterTrustBundle {}
impl FakeKind for RuntimeClass {}
impl FakeKind for CSIDriver {}
impl FakeKind for VolumeAttachment {
    fn copy_status_from(&mut self, other: &Self) -> bool {
        self.status = other.status.clone();
        true
    }
}
impl FakeKind for PodCertificateRequest {
    fn copy_status_from(&mut self, other: &Self) -> bool {
        self.status = other.status.clone();
        true
    }
}
impl FakeKind for ResourceClaim {
    fn copy_status_from(&mut self, other: &Self) -> bool {
        self.status = other.status.clone();
        true
    }
}
impl FakeKind for ResourceSlice {
    fn node_name(&self) -> &str {
        self.spec.node_name.as_deref().unwrap_or("")
    }
    fn driver_name(&self) -> &str {
        self.spec.driver.as_str()
    }
}

type Key = (String, String, String);

#[derive(Clone, Debug)]
struct Stored {
    body: EncodedBody,
    rv: u64,
    node_name: String,
    driver_name: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LogKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Clone, Debug)]
struct LogEntry {
    rv: u64,
    resource: String,
    namespace: String,
    name: String,
    node_name: String,
    kind: LogKind,
    body: EncodedBody,
}

#[derive(Debug, Default)]
struct ApiState {
    rv: u64,
    uid_seq: u64,
    /// UID stamped on the next created object of the named resource (test
    /// knob: admit a pod whose UID matches pre-existing node state).
    forced_uid: Option<(String, String)>,
    objects: BTreeMap<Key, Stored>,
    log: Vec<LogEntry>,
    wakers: Vec<Waker>,
    faults: VecDeque<(FakeVerb, String, ClientError)>,
    /// Writes committed and then failed (the response is lost).
    lost_responses: VecDeque<(FakeVerb, String, ClientError)>,
    /// Faults armed the moment a lost response fires
    /// ([`FakeApiServer::fault_after_lost_response`]).
    after_lost: Vec<(FakeVerb, String, ClientError)>,
    /// Injected faults consumed by `RkClient` calls (`(verb, resource)`).
    faults_taken: Vec<(FakeVerb, String)>,
    calls: Vec<FakeCall>,
    request_bytes: Vec<(FakeVerb, String, usize)>,
    watch_epoch: u64,
    open_watches: usize,
    /// Per-resource `GET` latency (tokio time).
    get_delays: HashMap<String, Duration>,
    /// One-shot `events` create latencies: the next create whose body
    /// contains the needle is answered (and stored) after the delay.
    event_holds: Vec<(String, Duration)>,
    /// [`FakeApiServer::hold_event_patch`].
    event_patch_holds: Vec<(Vec<String>, Duration)>,
    /// Maximum `TokenRequest` lifetime the server grants (seconds).
    token_ttl_cap: Option<i64>,
}

fn status_response(
    st: &mut ApiState,
    verb: FakeVerb,
    res: &str,
    raw: RawObject,
) -> Result<RawObject, ClientError> {
    let lost = st
        .lost_responses
        .iter()
        .position(|(v, r, _)| *v == verb && r == res);
    match lost.and_then(|i| st.lost_responses.remove(i)) {
        Some((_, _, error)) => {
            st.faults.extend(std::mem::take(&mut st.after_lost));
            Err(error)
        }
        None => Ok(raw),
    }
}

struct ApiInner {
    state: Mutex<ApiState>,
    clock: SharedClock,
}

/// In-memory API server (see module docs). Cheap to clone (shared state).
#[derive(Clone)]
pub struct FakeApiServer {
    inner: Arc<ApiInner>,
}

impl core::fmt::Debug for FakeApiServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let st = lock(&self.inner.state);
        f.debug_struct("FakeApiServer")
            .field("rv", &st.rv)
            .field("objects", &st.objects.len())
            .finish_non_exhaustive()
    }
}

fn gr(resource: &str) -> GroupResource<'_> {
    GroupResource {
        group: "",
        resource,
    }
}

fn not_found(resource: &str, name: &str) -> ClientError {
    ClientError::from_status(Status::not_found(gr(resource), name))
}

fn conflict(resource: &str, name: &str, msg: &str) -> ClientError {
    ClientError::from_status(Status::conflict(gr(resource), name, msg))
}

fn unsupported(resource: &str, action: &str) -> ClientError {
    ClientError::from_status(Status::method_not_allowed(gr(resource), action))
}

fn ns_of(scope: &NamespaceScope) -> String {
    scope.as_deref().unwrap_or("").to_owned()
}

const STALE_RV: &str =
    "the object has been modified; please apply your changes to the latest version and try again";

fn selector_matches(selector: &str, name: &str, namespace: &str, node: &str, driver: &str) -> bool {
    selector
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .all(|req| {
            let (field, want, negate) = if let Some((f, v)) = req.split_once("!=") {
                (f, v, true)
            } else if let Some((f, v)) = req.split_once("==") {
                (f, v, false)
            } else if let Some((f, v)) = req.split_once('=') {
                (f, v, false)
            } else {
                return true;
            };
            let have = match field.trim() {
                "spec.nodeName" => node,
                "spec.driver" => driver,
                "metadata.name" => name,
                "metadata.namespace" => namespace,
                _ => return true,
            };
            (have == want.trim()) != negate
        })
}

impl ApiState {
    fn bump(&mut self) -> u64 {
        self.rv += 1;
        self.rv
    }

    fn push_log(&mut self, e: LogEntry) {
        self.log.push(e);
        for w in self.wakers.drain(..) {
            w.wake();
        }
    }

    fn take_fault(&mut self, verb: FakeVerb, resource: &str) -> Option<ClientError> {
        let i = self
            .faults
            .iter()
            .position(|(v, r, _)| *v == verb && (r.is_empty() || r == resource))?;
        let (_, _, err) = self.faults.remove(i)?;
        self.faults_taken.push((verb, resource.to_owned()));
        Some(err)
    }

    fn record(&mut self, verb: FakeVerb, resource: &str, namespace: &str, name: &str) {
        self.calls.push(FakeCall {
            verb,
            resource: resource.to_owned(),
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        });
    }
}

fn raw_of(body: EncodedBody, rv: u64) -> RawObject {
    RawObject::from_body(body).with_resource_version(rv.to_string())
}

fn store_obj<T: FakeKind>(
    st: &mut ApiState,
    key: Key,
    mut obj: T,
    kind: LogKind,
) -> Result<RawObject, ClientError> {
    let rv = st.bump();
    obj.meta_mut().resource_version = rv.to_string();
    let body = encode_message(&obj, ContentFormat::Protobuf)?;
    let node_name = obj.node_name().to_owned();
    let driver_name = obj.driver_name().to_owned();
    st.push_log(LogEntry {
        rv,
        resource: key.0.clone(),
        namespace: key.1.clone(),
        name: key.2.clone(),
        node_name: node_name.clone(),
        kind,
        body: body.clone(),
    });
    if kind == LogKind::Deleted {
        st.objects.remove(&key);
    } else {
        st.objects.insert(
            key,
            Stored {
                body: body.clone(),
                rv,
                node_name,
                driver_name,
            },
        );
    }
    Ok(raw_of(body, rv))
}

fn op_create<T: FakeKind>(
    st: &mut ApiState,
    now: SystemTime,
    coll: &CollectionRef,
    body: &EncodedBody,
) -> Result<RawObject, ClientError> {
    let mut obj: T = decode_message(body)?;
    let ns = ns_of(&coll.namespace);
    st.uid_seq += 1;
    let seq = st.uid_seq;
    let m = obj.meta_mut();
    if T::NAMESPACED {
        m.namespace.clone_from(&ns);
    }
    if m.name.is_empty() {
        if m.generate_name.is_empty() {
            return Err(ClientError::from_status(Status::bad_request(
                "name or generateName is required",
            )));
        }
        m.name = format!("{}{seq:05x}", m.generate_name);
    }
    let key = (T::RESOURCE.to_owned(), ns, m.name.clone());
    if st.objects.contains_key(&key) {
        return Err(ClientError::from_status(Status::already_exists(
            gr(T::RESOURCE),
            &key.2,
        )));
    }
    m.uid = match st.forced_uid.take() {
        Some((resource, uid)) if resource == T::RESOURCE => uid,
        other => {
            st.forced_uid = other;
            format!("{}-{seq:08x}", T::RESOURCE.trim_end_matches('s'))
        }
    };
    m.creation_timestamp = to_time(now);
    m.deletion_timestamp = None;
    m.deletion_grace_period_seconds = None;
    m.generation = 1;
    store_obj(st, key, obj, LogKind::Added)
}

fn key_of<T: FakeKind>(target: &ObjectRef) -> Key {
    (
        T::RESOURCE.to_owned(),
        ns_of(&target.namespace),
        target.name.clone(),
    )
}

fn load<T: FakeKind>(st: &ApiState, key: &Key) -> Result<(T, u64), ClientError> {
    let s = st
        .objects
        .get(key)
        .ok_or_else(|| not_found(T::RESOURCE, &key.2))?;
    Ok((decode_message(&s.body)?, s.rv))
}

fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while let Some(&b) = s.get(i) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn read_json_string(s: &[u8], i: usize) -> Option<(String, usize)> {
    if s.get(i) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut j = i + 1;
    while let Some(&b) = s.get(j) {
        if b == b'"' {
            return Some((out, j + 1));
        }
        if b == b'\\' {
            j += 1;
            let esc = *s.get(j)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0c'),
                _ => out.push(char::from(esc)),
            }
            j += 1;
        } else {
            out.push(char::from(b));
            j += 1;
        }
    }
    None
}

fn skip_json_value(s: &[u8], i: usize) -> Option<usize> {
    let i = skip_ws(s, i);
    match *s.get(i)? {
        b'"' => read_json_string(s, i).map(|(_, next)| next),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            while let Some(&b) = s.get(j) {
                match b {
                    b'"' => {
                        let (_, next) = read_json_string(s, j)?;
                        j = next;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        j += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        j += 1;
                        if depth == 0 {
                            return Some(j);
                        }
                    }
                    _ => j += 1,
                }
            }
            None
        }
        _ => {
            let mut j = i;
            while let Some(&b) = s.get(j) {
                if matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                    break;
                }
                j += 1;
            }
            Some(j)
        }
    }
}

fn collect_object_keys(s: &[u8], i: usize) -> Option<(BTreeSet<String>, usize)> {
    let mut j = skip_ws(s, i);
    if s.get(j) != Some(&b'{') {
        return None;
    }
    j = skip_ws(s, j + 1);
    let mut keys = BTreeSet::new();
    if s.get(j) == Some(&b'}') {
        return Some((keys, j + 1));
    }
    loop {
        j = skip_ws(s, j);
        let (k, next) = read_json_string(s, j)?;
        j = skip_ws(s, next);
        if s.get(j) != Some(&b':') {
            return None;
        }
        j = skip_json_value(s, j + 1)?;
        keys.insert(k);
        j = skip_ws(s, j);
        match s.get(j) {
            Some(&b',') => j += 1,
            Some(&b'}') => return Some((keys, j + 1)),
            _ => return None,
        }
    }
}

fn json_nested_object_keys(s: &[u8], parent_key: &str) -> BTreeSet<String> {
    let mut j = skip_ws(s, 0);
    if s.get(j) != Some(&b'{') {
        return BTreeSet::new();
    }
    j = skip_ws(s, j + 1);
    if s.get(j) == Some(&b'}') {
        return BTreeSet::new();
    }
    loop {
        j = skip_ws(s, j);
        let Some((k, next)) = read_json_string(s, j) else {
            return BTreeSet::new();
        };
        j = skip_ws(s, next);
        if s.get(j) != Some(&b':') {
            return BTreeSet::new();
        }
        j = skip_ws(s, j + 1);
        if k == parent_key {
            return collect_object_keys(s, j).map_or_else(BTreeSet::new, |(keys, _)| keys);
        }
        let Some(next) = skip_json_value(s, j) else {
            return BTreeSet::new();
        };
        j = skip_ws(s, next);
        match s.get(j) {
            Some(&b',') => j += 1,
            _ => return BTreeSet::new(),
        }
    }
}

fn json_nested_object_null_keys(s: &[u8], path: &[&str]) -> BTreeSet<String> {
    let mut j = 0;
    for &key in path {
        j = skip_ws(s, j);
        if s.get(j) != Some(&b'{') {
            return BTreeSet::new();
        }
        j = skip_ws(s, j + 1);
        let mut found = None;
        while s.get(j) != Some(&b'}') {
            let Some((k, next)) = read_json_string(s, j) else {
                return BTreeSet::new();
            };
            j = skip_ws(s, next);
            if s.get(j) != Some(&b':') {
                return BTreeSet::new();
            }
            j = skip_ws(s, j + 1);
            if k == key {
                found = Some(j);
                break;
            }
            let Some(next) = skip_json_value(s, j) else {
                return BTreeSet::new();
            };
            j = skip_ws(s, next);
            match s.get(j) {
                Some(&b',') => j = skip_ws(s, j + 1),
                _ => return BTreeSet::new(),
            }
        }
        let Some(pos) = found else {
            return BTreeSet::new();
        };
        j = pos;
    }
    let mut nulls = BTreeSet::new();
    j = skip_ws(s, j);
    if s.get(j) != Some(&b'{') {
        return nulls;
    }
    j = skip_ws(s, j + 1);
    while s.get(j) != Some(&b'}') {
        let Some((k, next)) = read_json_string(s, j) else {
            return nulls;
        };
        j = skip_ws(s, next);
        if s.get(j) != Some(&b':') {
            return nulls;
        }
        j = skip_ws(s, j + 1);
        if s.get(j..j + 4) == Some(b"null") {
            nulls.insert(k);
        }
        let Some(next) = skip_json_value(s, j) else {
            return nulls;
        };
        j = skip_ws(s, next);
        match s.get(j) {
            Some(&b',') => j = skip_ws(s, j + 1),
            _ => break,
        }
    }
    nulls
}

fn check_patch_preconditions<T: FakeKind>(
    incoming: &T,
    current: &T,
    rv: u64,
    name: &str,
) -> Result<(), ClientError> {
    let want_rv = incoming.meta().resource_version.as_str();
    if !want_rv.is_empty() && want_rv != rv.to_string() {
        return Err(conflict(T::RESOURCE, name, STALE_RV));
    }
    let want_uid = incoming.meta().uid.as_str();
    if !want_uid.is_empty() && want_uid != current.meta().uid {
        return Err(conflict(
            T::RESOURCE,
            name,
            &format!(
                "Precondition failed: UID in precondition: {want_uid}, UID in object meta: {}",
                current.meta().uid
            ),
        ));
    }
    Ok(())
}

fn op_patch_event(
    st: &mut ApiState,
    target: &ObjectRef,
    patch: &PatchBody,
) -> Result<RawObject, ClientError> {
    let p: v1::Event = decode_message(&EncodedBody::json(patch.bytes.clone()))?;
    let key = key_of::<v1::Event>(target);
    let (mut cur, _rv) = load::<v1::Event>(st, &key)?;
    if p.count != 0 {
        cur.count = p.count;
    }
    if !p.last_timestamp.is_zero() {
        cur.last_timestamp = p.last_timestamp;
    }
    if !p.message.is_empty() {
        cur.message = p.message;
    }
    store_obj(st, key, cur, LogKind::Modified)
}

fn op_patch_lease(
    st: &mut ApiState,
    target: &ObjectRef,
    patch: &PatchBody,
) -> Result<RawObject, ClientError> {
    let p: Lease = decode_message(&EncodedBody::json(patch.bytes.clone()))?;
    let key = key_of::<Lease>(target);
    let (mut cur, rv) = load::<Lease>(st, &key)?;
    check_patch_preconditions(&p, &cur, rv, &key.2)?;
    if p.spec.holder_identity.is_some() {
        cur.spec.holder_identity = p.spec.holder_identity;
    }
    if p.spec.lease_duration_seconds.is_some() {
        cur.spec.lease_duration_seconds = p.spec.lease_duration_seconds;
    }
    if p.spec.acquire_time.is_some() {
        cur.spec.acquire_time = p.spec.acquire_time;
    }
    if p.spec.renew_time.is_some() {
        cur.spec.renew_time = p.spec.renew_time;
    }
    if p.spec.lease_transitions.is_some() {
        cur.spec.lease_transitions = p.spec.lease_transitions;
    }
    if p.spec.strategy.is_some() {
        cur.spec.strategy = p.spec.strategy;
    }
    if p.spec.preferred_holder.is_some() {
        cur.spec.preferred_holder = p.spec.preferred_holder;
    }
    store_obj(st, key, cur, LogKind::Modified)
}

fn op_patch_node_status(
    st: &mut ApiState,
    target: &ObjectRef,
    patch: &PatchBody,
) -> Result<RawObject, ClientError> {
    let p: v1::Node = decode_message(&EncodedBody::json(patch.bytes.clone()))?;
    let keys = json_nested_object_keys(&patch.bytes, "status");
    let key = key_of::<v1::Node>(target);
    let (mut cur, rv) = load::<v1::Node>(st, &key)?;
    check_patch_preconditions(&p, &cur, rv, &key.2)?;
    if keys.contains("capacity") {
        if let Some(cap) = p.status.capacity {
            cur.status
                .capacity
                .get_or_insert_with(BTreeMap::new)
                .extend(cap);
        } else {
            cur.status.capacity = None;
        }
    }
    if keys.contains("allocatable") {
        let null_keys = json_nested_object_null_keys(&patch.bytes, &["status", "allocatable"]);
        if let Some(alloc) = p.status.allocatable {
            let map = cur.status.allocatable.get_or_insert_with(BTreeMap::new);
            map.extend(alloc);
            for k in &null_keys {
                map.remove(k);
            }
        } else if !null_keys.is_empty() {
            if let Some(map) = cur.status.allocatable.as_mut() {
                for k in &null_keys {
                    map.remove(k);
                }
            }
        } else {
            cur.status.allocatable = None;
        }
    }
    if keys.contains("conditions") {
        if patch.patch_type == PatchType::StrategicMergePatch {
            for nc in p.status.conditions {
                if let Some(slot) = cur
                    .status
                    .conditions
                    .iter_mut()
                    .find(|c| c.type_ == nc.type_)
                {
                    *slot = nc;
                } else {
                    cur.status.conditions.push(nc);
                }
            }
        } else {
            cur.status.conditions = p.status.conditions;
        }
    }
    if keys.contains("addresses") {
        cur.status.addresses = p.status.addresses;
    }
    if keys.contains("nodeInfo") {
        cur.status.node_info = p.status.node_info;
    }
    if keys.contains("daemonEndpoints") {
        cur.status.daemon_endpoints = p.status.daemon_endpoints;
    }
    if keys.contains("volumesInUse") {
        cur.status.volumes_in_use = p.status.volumes_in_use;
    }
    if keys.contains("runtimeHandlers") {
        cur.status.runtime_handlers = p.status.runtime_handlers;
    }
    if keys.contains("features") {
        cur.status.features = p.status.features;
    }
    store_obj(st, key, cur, LogKind::Modified)
}

fn op_patch_pod_status(
    st: &mut ApiState,
    target: &ObjectRef,
    patch: &PatchBody,
) -> Result<RawObject, ClientError> {
    let p: v1::Pod = decode_message(&EncodedBody::json(patch.bytes.clone()))?;
    let keys = json_nested_object_keys(&patch.bytes, "status");
    let key = key_of::<v1::Pod>(target);
    let (mut cur, rv) = load::<v1::Pod>(st, &key)?;
    check_patch_preconditions(&p, &cur, rv, &key.2)?;
    apply_pod_status_patch(&mut cur.status, p.status, &keys, patch.patch_type);
    store_obj(st, key, cur, LogKind::Modified)
}

fn apply_pod_status_patch(
    cur: &mut v1::PodStatus,
    p: v1::PodStatus,
    keys: &BTreeSet<String>,
    patch_type: PatchType,
) {
    apply_pod_status_scalars(cur, &p, keys);
    apply_pod_status_collections(cur, p, keys, patch_type);
}

fn apply_pod_status_scalars(cur: &mut v1::PodStatus, p: &v1::PodStatus, keys: &BTreeSet<String>) {
    if keys.contains("observedGeneration") {
        cur.observed_generation = p.observed_generation;
    }
    if keys.contains("phase") {
        cur.phase.clone_from(&p.phase);
    }
    if keys.contains("message") {
        cur.message.clone_from(&p.message);
    }
    if keys.contains("reason") {
        cur.reason.clone_from(&p.reason);
    }
    if keys.contains("nominatedNodeName") {
        cur.nominated_node_name.clone_from(&p.nominated_node_name);
    }
    if keys.contains("hostIP") {
        cur.host_ip.clone_from(&p.host_ip);
    }
    if keys.contains("podIP") {
        cur.pod_ip.clone_from(&p.pod_ip);
    }
    if keys.contains("startTime") {
        cur.start_time = p.start_time;
    }
    if keys.contains("qosClass") {
        cur.qos_class.clone_from(&p.qos_class);
    }
    if keys.contains("resize") {
        cur.resize.clone_from(&p.resize);
    }
}

fn apply_pod_status_collections(
    cur: &mut v1::PodStatus,
    p: v1::PodStatus,
    keys: &BTreeSet<String>,
    patch_type: PatchType,
) {
    if keys.contains("hostIPs") {
        cur.host_ips = p.host_ips;
    }
    if keys.contains("podIPs") {
        cur.pod_ips = p.pod_ips;
    }
    if keys.contains("initContainerStatuses") {
        cur.init_container_statuses = p.init_container_statuses;
    }
    if keys.contains("containerStatuses") {
        cur.container_statuses = p.container_statuses;
    }
    if keys.contains("ephemeralContainerStatuses") {
        cur.ephemeral_container_statuses = p.ephemeral_container_statuses;
    }
    if keys.contains("allocatedResources") {
        cur.allocated_resources = p.allocated_resources;
    }
    if keys.contains("resources") {
        cur.resources = p.resources;
    }
    if keys.contains("resourceClaimStatuses") {
        cur.resource_claim_statuses = p.resource_claim_statuses;
    }
    if keys.contains("extendedResourceClaimStatus") {
        cur.extended_resource_claim_status = p.extended_resource_claim_status;
    }
    if keys.contains("nodeAllocatableResourceClaimStatuses") {
        cur.node_allocatable_resource_claim_statuses = p.node_allocatable_resource_claim_statuses;
    }
    if keys.contains("volumeHealth") {
        cur.volume_health = p.volume_health;
    }
    if keys.contains("conditions") {
        if patch_type == PatchType::StrategicMergePatch {
            for nc in p.conditions {
                if let Some(slot) = cur.conditions.iter_mut().find(|c| c.type_ == nc.type_) {
                    *slot = nc;
                } else {
                    cur.conditions.push(nc);
                }
            }
        } else {
            cur.conditions = p.conditions;
        }
    }
}

fn op_update<T: FakeKind>(
    st: &mut ApiState,
    target: &ObjectRef,
    body: &EncodedBody,
    status_only: bool,
) -> Result<RawObject, ClientError> {
    let incoming: T = decode_message(body)?;
    let key = key_of::<T>(target);
    let (current, rv) = load::<T>(st, &key)?;
    let want_rv = incoming.meta().resource_version.as_str();
    if !want_rv.is_empty() && want_rv != rv.to_string() {
        return Err(conflict(T::RESOURCE, &key.2, STALE_RV));
    }
    let want_uid = incoming.meta().uid.as_str();
    if !want_uid.is_empty() && want_uid != current.meta().uid {
        return Err(conflict(
            T::RESOURCE,
            &key.2,
            &format!(
                "Precondition failed: UID in precondition: {want_uid}, UID in object meta: {}",
                current.meta().uid
            ),
        ));
    }
    let next = if status_only {
        let mut n = current;
        if !n.copy_status_from(&incoming) {
            return Err(unsupported(T::RESOURCE, "update status"));
        }
        n
    } else {
        let mut n = incoming;
        let cm = current.meta();
        let m = n.meta_mut();
        m.uid.clone_from(&cm.uid);
        m.creation_timestamp = cm.creation_timestamp;
        m.deletion_timestamp = cm.deletion_timestamp;
        m.deletion_grace_period_seconds = cm.deletion_grace_period_seconds;
        m.namespace.clone_from(&cm.namespace);
        // Main-resource writes never change status (status subresource).
        let _has_status = n.copy_status_from(&current);
        n
    };
    store_obj(st, key, next, LogKind::Modified)
}

fn op_delete<T: FakeKind>(
    st: &mut ApiState,
    now: SystemTime,
    target: &ObjectRef,
    opts: &DeleteOptions,
) -> Result<DeleteResult<RawObject>, ClientError> {
    let key = key_of::<T>(target);
    let (mut current, rv) = load::<T>(st, &key)?;
    if let Some(pre) = opts.preconditions.as_deref() {
        if let Some(uid) = pre.uid.as_deref() {
            if uid != current.meta().uid {
                return Err(conflict(
                    T::RESOURCE,
                    &key.2,
                    &format!(
                        "Precondition failed: UID in precondition: {uid}, UID in object meta: {}",
                        current.meta().uid
                    ),
                ));
            }
        }
        if let Some(want) = pre.resource_version.as_deref() {
            if want != rv.to_string() {
                return Err(conflict(T::RESOURCE, &key.2, STALE_RV));
            }
        }
    }
    match current.graceful_seconds(opts.grace_period_seconds) {
        Some(g) => {
            let shorter = current
                .meta()
                .deletion_grace_period_seconds
                .is_none_or(|old| g < old);
            if current.meta().deletion_timestamp.is_some() && !shorter {
                let s = st
                    .objects
                    .get(&key)
                    .ok_or_else(|| not_found(T::RESOURCE, &key.2))?;
                return Ok(DeleteResult::Object(raw_of(s.body.clone(), s.rv)));
            }
            let secs = u64::try_from(g).unwrap_or(0);
            let m = current.meta_mut();
            m.deletion_timestamp = Some(to_time(now + Duration::from_secs(secs)));
            m.deletion_grace_period_seconds = Some(g);
            store_obj(st, key, current, LogKind::Modified).map(DeleteResult::Object)
        }
        None if !current.meta().finalizers.is_empty() => {
            let m = current.meta_mut();
            if m.deletion_timestamp.is_none() {
                m.deletion_timestamp = Some(to_time(now));
            }
            m.deletion_grace_period_seconds = Some(0);
            store_obj(st, key, current, LogKind::Modified).map(DeleteResult::Object)
        }
        None => store_obj(st, key, current, LogKind::Deleted).map(DeleteResult::Object),
    }
}

fn op_list<T: FakeKind>(
    st: &ApiState,
    coll: &CollectionRef,
    opts: &ListOptions,
) -> ListResult<RawObject> {
    let ns = coll.namespace.as_deref();
    let items = st
        .objects
        .iter()
        .filter(|((r, n, name), s)| {
            r == T::RESOURCE
                && ns.is_none_or(|want| want == n)
                && selector_matches(&opts.field_selector, name, n, &s.node_name, &s.driver_name)
        })
        .map(|(_, s)| raw_of(s.body.clone(), s.rv))
        .collect();
    ListResult::new(
        ListMeta {
            resource_version: st.rv.to_string(),
            ..ListMeta::default()
        },
        items,
    )
}

macro_rules! dispatch {
    ($res:expr, $f:ident, $($arg:expr),*) => {
        match $res {
            "pods" => $f::<v1::Pod>($($arg),*),
            "nodes" => $f::<v1::Node>($($arg),*),
            "events" => $f::<v1::Event>($($arg),*),
            "configmaps" => $f::<v1::ConfigMap>($($arg),*),
            "secrets" => $f::<v1::Secret>($($arg),*),
            "services" => $f::<v1::Service>($($arg),*),
            "persistentvolumeclaims" => $f::<v1::PersistentVolumeClaim>($($arg),*),
            "persistentvolumes" => $f::<v1::PersistentVolume>($($arg),*),
            "leases" => $f::<Lease>($($arg),*),
            "serviceaccounts" => $f::<v1::ServiceAccount>($($arg),*),
            "clustertrustbundles" => $f::<ClusterTrustBundle>($($arg),*),
            "podcertificaterequests" => $f::<PodCertificateRequest>($($arg),*),
            "runtimeclasses" => $f::<RuntimeClass>($($arg),*),
            "csidrivers" => $f::<CSIDriver>($($arg),*),
            "volumeattachments" => $f::<VolumeAttachment>($($arg),*),
            "resourceclaims" => $f::<ResourceClaim>($($arg),*),
            "resourceslices" => $f::<ResourceSlice>($($arg),*),
            other => Err(unsupported(other, "access")),
        }
    };
}

fn list_dyn(
    st: &ApiState,
    coll: &CollectionRef,
    opts: &ListOptions,
) -> Result<ListResult<RawObject>, ClientError> {
    fn ok<T: FakeKind>(
        st: &ApiState,
        coll: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        Ok(op_list::<T>(st, coll, opts))
    }
    dispatch!(coll.gvr.resource.as_str(), ok, st, coll, opts)
}

impl FakeApiServer {
    /// New, empty server stamping times from `clock`.
    #[must_use]
    pub fn new(clock: SharedClock) -> Self {
        Self {
            inner: Arc::new(ApiInner {
                state: Mutex::new(ApiState::default()),
                clock,
            }),
        }
    }

    fn now(&self) -> SystemTime {
        self.inner.clock.now()
    }

    /// The next created object of `resource` (e.g. `"pods"`) gets `uid`
    /// instead of a generated one.
    pub fn force_next_uid(&self, resource: &str, uid: &str) {
        lock(&self.inner.state).forced_uid = Some((resource.to_owned(), uid.to_owned()));
    }

    fn begin(
        &self,
        verb: FakeVerb,
        resource: &str,
        namespace: &str,
        name: &str,
    ) -> Result<std::sync::MutexGuard<'_, ApiState>, ClientError> {
        let mut st = lock(&self.inner.state);
        st.record(verb, resource, namespace, name);
        match st.take_fault(verb, resource) {
            Some(e) => Err(e),
            None => Ok(st),
        }
    }

    /// Fails the next `verb` on `resource` (`""` = any resource) with `error`.
    pub fn inject_fault(&self, verb: FakeVerb, resource: &str, error: ClientError) {
        lock(&self.inner.state)
            .faults
            .push_back((verb, resource.to_owned(), error));
    }

    /// Holds the next `events` create whose encoded body contains `needle`
    /// (e.g. an event message) for `d` (tokio time) before it is stored and
    /// answered; later creates are not held.
    pub fn hold_event_create(&self, needle: &str, d: Duration) {
        lock(&self.inner.state)
            .event_holds
            .push((needle.to_owned(), d));
    }

    /// Holds the next `events` merge patch whose body contains every one
    /// of `needles` (e.g. `"count":2,` and an event message) for `d` (tokio
    /// time) before it is applied and answered; later patches are not held.
    pub fn hold_event_patch(&self, needles: &[&str], d: Duration) {
        let needles = needles.iter().map(|n| (*n).to_owned()).collect();
        lock(&self.inner.state).event_patch_holds.push((needles, d));
    }

    /// Drops every injected fault not taken yet ([`Self::inject_fault`]).
    pub fn clear_faults(&self) {
        let mut st = lock(&self.inner.state);
        st.faults.clear();
        st.lost_responses.clear();
        st.after_lost.clear();
    }

    /// The next [`FakeVerb::UpdateStatus`] or [`FakeVerb::PatchStatus`] on
    /// `resource` is APPLIED and then answered with `error`: a response
    /// lost after the server committed the write (timeout, dropped
    /// connection) — the caller cannot tell whether it took effect.
    pub fn lose_next_response(&self, verb: FakeVerb, resource: &str, error: ClientError) {
        lock(&self.inner.state)
            .lost_responses
            .push_back((verb, resource.to_owned(), error));
    }

    /// Arms `error` for the next `verb` on `resource` the moment a lost
    /// response ([`Self::lose_next_response`]) fires, atomically with that
    /// write: the caller's retry cannot slip in before it.
    pub fn fault_after_lost_response(&self, verb: FakeVerb, resource: &str, error: ClientError) {
        lock(&self.inner.state)
            .after_lost
            .push((verb, resource.to_owned(), error));
    }

    /// Number of injected faults consumed by `RkClient` calls matching
    /// `(verb, resource)` (test-side snapshots such as [`Self::history`] never
    /// consume faults).
    #[must_use]
    pub fn faults_taken(&self, verb: FakeVerb, resource: &str) -> usize {
        lock(&self.inner.state)
            .faults_taken
            .iter()
            .filter(|(v, r)| *v == verb && r == resource)
            .count()
    }

    /// Force the next pod status patch off the lister path, then stall
    /// its live retry. Returns the previous number of pod reads so tests
    /// can witness entry into the delayed GET.
    #[must_use]
    pub fn delay_pod_status_retry(&self, name: &str, delay: Duration) -> usize {
        let reads = self.count(FakeVerb::Get, "pods");
        self.delay_gets("pods", delay);
        self.inject_fault(
            FakeVerb::PatchStatus,
            "pods",
            ClientError::from_status(rk_api_meta::Status::conflict(
                rk_api_meta::GroupResource {
                    group: "",
                    resource: "pods",
                },
                name,
                "retry against live status",
            )),
        );
        reads
    }

    /// Delays every `GET` of `resource` by `d` (tokio time; the call is
    /// logged and faults are taken when it arrives, the object is read when
    /// the delay elapsed). `Duration::ZERO` removes the delay.
    pub fn delay_gets(&self, resource: &str, d: Duration) {
        let mut st = lock(&self.inner.state);
        if d.is_zero() {
            st.get_delays.remove(resource);
        } else {
            st.get_delays.insert(resource.to_owned(), d);
        }
    }

    /// Grants at most `seconds` per `TokenRequest` (like an API server with
    /// `--service-account-max-token-expiration`), whatever was requested.
    pub fn cap_token_ttl(&self, seconds: i64) {
        lock(&self.inner.state).token_ttl_cap = Some(seconds);
    }

    /// Every call received so far.
    #[must_use]
    pub fn calls(&self) -> Vec<FakeCall> {
        lock(&self.inner.state).calls.clone()
    }

    /// Number of calls matching `verb` / `resource`.
    #[must_use]
    pub fn count(&self, verb: FakeVerb, resource: &str) -> usize {
        lock(&self.inner.state)
            .calls
            .iter()
            .filter(|c| c.verb == verb && c.resource == resource)
            .count()
    }

    /// Total request body bytes sent for calls matching `verb` / `resource`.
    #[must_use]
    pub fn request_bytes(&self, verb: FakeVerb, resource: &str) -> usize {
        lock(&self.inner.state)
            .request_bytes
            .iter()
            .filter(|(v, r, _)| *v == verb && r == resource)
            .map(|(_, _, n)| *n)
            .sum()
    }

    /// Request body bytes of the most recent call matching `verb` / `resource`.
    #[must_use]
    pub fn last_request_bytes(&self, verb: FakeVerb, resource: &str) -> Option<usize> {
        lock(&self.inner.state)
            .request_bytes
            .iter()
            .rev()
            .find(|(v, r, _)| *v == verb && r == resource)
            .map(|(_, _, n)| *n)
    }

    /// Current global `resourceVersion`.
    #[must_use]
    pub fn resource_version(&self) -> u64 {
        lock(&self.inner.state).rv
    }

    /// Ends every open watch stream (clients must re-list / re-watch).
    pub fn close_watches(&self) {
        let mut st = lock(&self.inner.state);
        st.watch_epoch += 1;
        for w in st.wakers.drain(..) {
            w.wake();
        }
    }

    /// Open watch streams.
    #[must_use]
    pub fn open_watches(&self) -> usize {
        lock(&self.inner.state).open_watches
    }

    // ----- typed test helpers (bypass faults / call log) -----

    /// Creates `obj` (server assigns UID / RV / creationTimestamp).
    ///
    /// # Errors
    /// `AlreadyExists` / codec failures.
    pub fn create<T: FakeKind>(&self, obj: &T) -> Result<T, ClientError> {
        let coll = CollectionRef::new(
            Typed::<T>::gvr(),
            if T::NAMESPACED {
                NamespaceScope::namespaced(obj.meta().namespace.clone())
            } else {
                NamespaceScope::Cluster
            },
        );
        let body = encode_message(obj, ContentFormat::Protobuf)?;
        let now = self.now();
        let raw = op_create::<T>(&mut lock(&self.inner.state), now, &coll, &body)?;
        decode_message(&raw.body)
    }

    /// Reads an object.
    #[must_use]
    pub fn get<T: FakeKind>(&self, namespace: &str, name: &str) -> Option<T> {
        let key = (
            T::RESOURCE.to_owned(),
            namespace.to_owned(),
            name.to_owned(),
        );
        load::<T>(&lock(&self.inner.state), &key)
            .ok()
            .map(|(o, _)| o)
    }

    /// Lists every object of a kind.
    #[must_use]
    pub fn list<T: FakeKind>(&self) -> Vec<T> {
        let coll = CollectionRef::cluster(Typed::<T>::gvr());
        let st = lock(&self.inner.state);
        op_list::<T>(&st, &coll, &ListOptions::default())
            .items
            .iter()
            .filter_map(|r| decode_message(&r.body).ok())
            .collect()
    }

    /// Every stored version of an object (watch-log order), including the
    /// final state of a deletion.
    #[must_use]
    pub fn history<T: FakeKind>(&self, namespace: &str, name: &str) -> Vec<T> {
        lock(&self.inner.state)
            .log
            .iter()
            .filter(|e| e.resource == T::RESOURCE && e.namespace == namespace && e.name == name)
            .filter_map(|e| decode_message(&e.body).ok())
            .collect()
    }

    /// Replaces an object, ignoring its `resourceVersion` (out-of-band writer).
    ///
    /// # Errors
    /// `NotFound` / codec failures.
    pub fn force_update<T: FakeKind>(&self, obj: &T) -> Result<T, ClientError> {
        let mut o = obj.clone();
        o.meta_mut().resource_version.clear();
        let target = ObjectRef::new(
            Typed::<T>::gvr(),
            if T::NAMESPACED {
                NamespaceScope::namespaced(o.meta().namespace.clone())
            } else {
                NamespaceScope::Cluster
            },
            o.meta().name.clone(),
        );
        let body = encode_message(&o, ContentFormat::Protobuf)?;
        let raw = op_update::<T>(&mut lock(&self.inner.state), &target, &body, false)?;
        decode_message(&raw.body)
    }

    /// Replaces an object's `/status` subresource, ignoring `resourceVersion`
    /// (out-of-band status writer for tests).
    ///
    /// # Errors
    /// `NotFound` / `Unsupported` / codec failures.
    pub fn force_update_status<T: FakeKind>(&self, obj: &T) -> Result<T, ClientError> {
        let mut o = obj.clone();
        o.meta_mut().resource_version.clear();
        let target = ObjectRef::new(
            Typed::<T>::gvr(),
            if T::NAMESPACED {
                NamespaceScope::namespaced(o.meta().namespace.clone())
            } else {
                NamespaceScope::Cluster
            },
            o.meta().name.clone(),
        );
        let body = encode_message(&o, ContentFormat::Protobuf)?;
        let raw = op_update::<T>(&mut lock(&self.inner.state), &target, &body, true)?;
        decode_message(&raw.body)
    }

    /// `DELETE` with an optional grace period, as a user would issue it.
    ///
    /// # Errors
    /// `NotFound`.
    pub fn delete<T: FakeKind>(
        &self,
        namespace: &str,
        name: &str,
        grace_seconds: Option<i64>,
    ) -> Result<(), ClientError> {
        let target = ObjectRef::new(
            Typed::<T>::gvr(),
            if T::NAMESPACED {
                NamespaceScope::namespaced(namespace)
            } else {
                NamespaceScope::Cluster
            },
            name,
        );
        let opts = DeleteOptions {
            grace_period_seconds: grace_seconds,
            ..DeleteOptions::default()
        };
        let now = self.now();
        op_delete::<T>(&mut lock(&self.inner.state), now, &target, &opts).map(|_| ())
    }
}

/// Watch stream over the [`FakeApiServer`] log.
pub struct FakeWatch {
    inner: Arc<ApiInner>,
    resource: String,
    namespace: Option<String>,
    selector: String,
    cursor: u64,
    epoch: u64,
}

impl core::fmt::Debug for FakeWatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeWatch")
            .field("resource", &self.resource)
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}

impl Drop for FakeWatch {
    fn drop(&mut self) {
        let mut st = lock(&self.inner.state);
        st.open_watches = st.open_watches.saturating_sub(1);
    }
}

impl WatchStream for FakeWatch {
    type Item = RawObject;

    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ClientWatchEvent<RawObject>, ClientError>>> {
        let this = self.get_mut();
        let mut st = lock(&this.inner.state);
        if st.watch_epoch != this.epoch {
            return Poll::Ready(None);
        }
        let start = st.log.partition_point(|e| e.rv <= this.cursor);
        let found = st.log.get(start..).and_then(|tail| {
            tail.iter().find(|e| {
                e.resource == this.resource
                    && this.namespace.as_deref().is_none_or(|n| n == e.namespace)
                    && selector_matches(&this.selector, &e.name, &e.namespace, &e.node_name, "")
            })
        });
        if let Some(e) = found {
            let raw = raw_of(e.body.clone(), e.rv);
            let ev = match e.kind {
                LogKind::Added => ClientWatchEvent::Added(raw),
                LogKind::Modified => ClientWatchEvent::Modified(raw),
                LogKind::Deleted => ClientWatchEvent::Deleted(raw),
            };
            this.cursor = e.rv;
            return Poll::Ready(Some(Ok(ev)));
        }
        if let Some(last) = st.log.last() {
            this.cursor = this.cursor.max(last.rv);
        }
        st.wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

impl RkClient for FakeApiServer {
    type Watch = FakeWatch;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<FakeWatch, T>;

    fn get(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        _opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = target.gvr.resource.clone();
        let ns = ns_of(&target.namespace);
        let name = target.name.clone();
        let arrived = self
            .begin(FakeVerb::Get, &res, &ns, &name)
            .map(|st| st.get_delays.get(&res).copied());
        let this = self.clone();
        async move {
            if let Some(d) = arrived? {
                tokio::time::sleep(d).await;
            }
            let st = lock(&this.inner.state);
            let key = (res.clone(), ns, name.clone());
            st.objects
                .get(&key)
                .map(|s| raw_of(s.body.clone(), s.rv))
                .ok_or_else(|| not_found(&res, &name))
        }
    }

    fn list(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        let res = collection.gvr.resource.as_str();
        let out = self
            .begin(FakeVerb::List, res, &ns_of(&collection.namespace), "")
            .and_then(|st| list_dyn(&st, collection, opts));
        ready(out)
    }

    fn create(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = collection.gvr.resource.as_str();
        let held = (res == "events")
            .then(|| {
                let mut st = lock(&self.inner.state);
                let i = st.event_holds.iter().position(|(needle, _)| {
                    body.bytes
                        .windows(needle.len().max(1))
                        .any(|w| w == needle.as_bytes())
                })?;
                Some(st.event_holds.remove(i).1)
            })
            .flatten();
        let len = body.as_slice().len();
        let this = self.clone();
        let collection = collection.clone();
        async move {
            if let Some(d) = held {
                tokio::time::sleep(d).await;
            }
            let res = collection.gvr.resource.as_str();
            let now = this.now();
            this.begin(FakeVerb::Create, res, &ns_of(&collection.namespace), "")
                .and_then(|mut st| {
                    st.request_bytes
                        .push((FakeVerb::Create, res.to_owned(), len));
                    dispatch!(res, op_create, &mut st, now, &collection, &body)
                })
        }
    }

    fn update(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = target.gvr.resource.as_str();
        let len = body.as_slice().len();
        let out = self
            .begin(
                FakeVerb::Update,
                res,
                &ns_of(&target.namespace),
                &target.name,
            )
            .and_then(|mut st| {
                st.request_bytes
                    .push((FakeVerb::Update, res.to_owned(), len));
                dispatch!(res, op_update, &mut st, target, &body, false)
            });
        ready(out)
    }

    /// Supports merge / strategic-merge patches for `events` and `leases`.
    fn patch(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let held = (target.gvr.resource == "events")
            .then(|| {
                let mut st = lock(&self.inner.state);
                let i = st.event_patch_holds.iter().position(|(needles, _)| {
                    needles.iter().all(|needle| {
                        patch
                            .bytes
                            .windows(needle.len().max(1))
                            .any(|w| w == needle.as_bytes())
                    })
                })?;
                Some(st.event_patch_holds.remove(i).1)
            })
            .flatten();
        let len = patch.bytes.len();
        let this = self.clone();
        let target = target.clone();
        async move {
            if let Some(d) = held {
                tokio::time::sleep(d).await;
            }
            let res = target.gvr.resource.as_str();
            this.begin(
                FakeVerb::Patch,
                res,
                &ns_of(&target.namespace),
                &target.name,
            )
            .and_then(|mut st| {
                st.request_bytes
                    .push((FakeVerb::Patch, res.to_owned(), len));
                let merge = matches!(
                    patch.patch_type,
                    PatchType::MergePatch | PatchType::StrategicMergePatch
                );
                if !merge {
                    return Err(unsupported(res, "patch"));
                }
                match res {
                    "events" => op_patch_event(&mut st, &target, &patch),
                    "leases" => op_patch_lease(&mut st, &target, &patch),
                    _ => Err(unsupported(res, "patch")),
                }
            })
        }
    }

    fn delete(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        let res = target.gvr.resource.as_str();
        let now = self.now();
        let out = self
            .begin(
                FakeVerb::Delete,
                res,
                &ns_of(&target.namespace),
                &target.name,
            )
            .and_then(|mut st| dispatch!(res, op_delete, &mut st, now, target, opts));
        ready(out)
    }

    fn delete_collection(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        let (res, ns, sel) = (
            collection.gvr.resource.as_str(),
            collection.namespace.as_deref(),
            &opts.list.field_selector,
        );
        let out = self
            .begin(FakeVerb::Delete, res, &ns_of(&collection.namespace), "")
            .map(|mut st| {
                let keys: Vec<Key> = st
                    .objects
                    .iter()
                    .filter(|((r, n, name), s)| {
                        r == res
                            && ns.is_none_or(|w| w == n)
                            && selector_matches(sel, name, n, &s.node_name, &s.driver_name)
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                let mut items = Vec::with_capacity(keys.len());
                for k in keys {
                    if let Some(s) = st.objects.remove(&k) {
                        let rv = st.bump();
                        let body = s.body.clone();
                        st.push_log(LogEntry {
                            rv,
                            resource: k.0,
                            namespace: k.1,
                            name: k.2,
                            node_name: s.node_name,
                            kind: LogKind::Deleted,
                            body,
                        });
                        items.push(raw_of(s.body, rv));
                    }
                }
                DeleteCollectionResult::list(ListResult::new(
                    ListMeta {
                        resource_version: st.rv.to_string(),
                        ..ListMeta::default()
                    },
                    items,
                ))
            });
        ready(out)
    }

    fn watch(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        let res = collection.gvr.resource.as_str();
        let out = self
            .begin(FakeVerb::Watch, res, &ns_of(&collection.namespace), "")
            .map(|mut st| {
                st.open_watches += 1;
                let cursor = opts
                    .resource_version
                    .parse::<u64>()
                    .ok()
                    .filter(|rv| *rv > 0)
                    .unwrap_or(st.rv);
                FakeWatch {
                    inner: Arc::clone(&self.inner),
                    resource: res.to_owned(),
                    namespace: collection.namespace.as_deref().map(str::to_owned),
                    selector: opts.field_selector.clone(),
                    cursor,
                    epoch: st.watch_epoch,
                }
            });
        ready(out)
    }

    fn get_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        _subresource: &Subresource,
        _opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        ready(Err(unsupported(&target.gvr.resource, "get subresource")))
    }

    fn update_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = target.gvr.resource.as_str();
        let len = body.as_slice().len();
        let out = if *subresource == Subresource::Status {
            self.begin(
                FakeVerb::UpdateStatus,
                res,
                &ns_of(&target.namespace),
                &target.name,
            )
            .and_then(|mut st| {
                st.request_bytes
                    .push((FakeVerb::UpdateStatus, res.to_owned(), len));
                let raw = dispatch!(res, op_update, &mut st, target, &body, true)?;
                status_response(&mut st, FakeVerb::UpdateStatus, res, raw)
            })
        } else {
            Err(unsupported(res, subresource.as_str()))
        };
        ready(out)
    }

    fn patch_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = target.gvr.resource.as_str();
        let len = patch.bytes.len();
        let out = if *subresource == Subresource::Status {
            self.begin(
                FakeVerb::PatchStatus,
                res,
                &ns_of(&target.namespace),
                &target.name,
            )
            .and_then(|mut st| {
                st.request_bytes
                    .push((FakeVerb::PatchStatus, res.to_owned(), len));
                let merge = matches!(
                    patch.patch_type,
                    PatchType::MergePatch | PatchType::StrategicMergePatch
                );
                if !merge {
                    return Err(unsupported(res, "patch subresource"));
                }
                let raw = match res {
                    "nodes" => op_patch_node_status(&mut st, target, &patch),
                    "pods" => op_patch_pod_status(&mut st, target, &patch),
                    _ => Err(unsupported(res, "patch subresource")),
                }?;
                status_response(&mut st, FakeVerb::PatchStatus, res, raw)
            })
        } else {
            Err(unsupported(res, subresource.as_str()))
        };
        ready(out)
    }

    fn create_subresource(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let res = target.gvr.resource.as_str();
        let ns = ns_of(&target.namespace);
        let now = self.now();
        let out = if res == "serviceaccounts" && *subresource == Subresource::Token {
            self.begin(FakeVerb::CreateSubresource, res, &ns, &target.name)
                .and_then(|st| {
                    let mut req: TokenRequest = decode_message(&body)?;
                    let requested = req.spec.expiration_seconds.unwrap_or(3600);
                    let exp = st.token_ttl_cap.map_or(requested, |c| requested.min(c));
                    let aud = req
                        .spec
                        .audiences
                        .as_ref()
                        .and_then(|a| a.first().cloned())
                        .unwrap_or_default();
                    let bound = req
                        .spec
                        .bound_object_ref
                        .as_deref()
                        .map(|b| b.name.clone())
                        .unwrap_or_default();
                    // Every issue is distinct (like a real JWT's `iat` / `jti`),
                    // so a test can tell a rotated token from a re-delivered one.
                    let serial = TOKEN_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    req.status.token = format!(
                        "fake-token:{ns}/{}:{aud}:{exp}:{bound}:#{serial}",
                        target.name
                    );
                    req.status.expiration_timestamp =
                        to_time(now + Duration::from_secs(u64::try_from(exp).unwrap_or(0)));
                    Ok(RawObject::from_body(encode_message(
                        &req,
                        ContentFormat::Protobuf,
                    )?))
                })
        } else {
            Err(unsupported(res, subresource.as_str()))
        };
        ready(out)
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped::<Self, T>(self, ctx, namespace, opts)
    }
}

// ============================================================================
// FakeRuntime
// ============================================================================

/// Exec handler: `cmd → (delay, exit code, output)`.
pub type ExecHandler = Arc<dyn Fn(&[String]) -> (Duration, i32, String) + Send + Sync>;

/// Behaviour of every container with a given name.
#[derive(Clone)]
pub struct ContainerScript {
    /// Exit on its own this long after starting (`None` = runs forever).
    pub exit_after: Option<Duration>,
    /// Exit codes per attempt (the last one repeats; empty = `0`).
    pub exit_codes: Vec<i32>,
    /// Time to exit after `SIGTERM` (`None` = ignores `SIGTERM`: killed at grace).
    pub sigterm_exit_after: Option<Duration>,
    /// Exit code on a cooperative `SIGTERM` exit (default `143`).
    pub sigterm_exit_code: i32,
    /// `create_container` fails.
    pub fail_create: bool,
    /// `create_container` fails with this error kind (e.g. a CRI backend's
    /// [`ErrorKind::ImageNeverPull`] from its own image check).
    pub create_error: Option<ErrorKind>,
    /// `create_container` fails like a runtime whose registry rejected the
    /// pull and echoed the request's credential (password and
    /// `Authorization: Basic` header) in its error text.
    pub create_error_echoes_auth: bool,
    /// `exec` handler (default: exit 0 immediately).
    pub exec: Option<ExecHandler>,
}

impl Default for ContainerScript {
    fn default() -> Self {
        Self {
            exit_after: None,
            exit_codes: Vec::new(),
            sigterm_exit_after: Some(Duration::ZERO),
            sigterm_exit_code: 143,
            fail_create: false,
            create_error: None,
            create_error_echoes_auth: false,
            exec: None,
        }
    }
}

impl core::fmt::Debug for ContainerScript {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ContainerScript")
            .field("exit_after", &self.exit_after)
            .field("exit_codes", &self.exit_codes)
            .field("sigterm_exit_after", &self.sigterm_exit_after)
            .field("fail_create", &self.fail_create)
            .field("create_error", &self.create_error)
            .finish_non_exhaustive()
    }
}

impl ContainerScript {
    /// Runs for `d`, then exits with `code` (every attempt).
    #[must_use]
    pub fn exits_after(d: Duration, code: i32) -> Self {
        Self {
            exit_after: Some(d),
            exit_codes: vec![code],
            ..Self::default()
        }
    }

    /// Ignores `SIGTERM` (requires `SIGKILL` after the grace period).
    #[must_use]
    pub fn ignoring_sigterm(mut self) -> Self {
        self.sigterm_exit_after = None;
        self
    }

    /// Exits `0` on `SIGTERM` (graceful shutdown handler).
    #[must_use]
    pub fn exiting_cleanly_on_sigterm(mut self) -> Self {
        self.sigterm_exit_code = 0;
        self
    }

    /// Sets the exec handler.
    #[must_use]
    pub fn with_exec(
        mut self,
        f: impl Fn(&[String]) -> (Duration, i32, String) + Send + Sync + 'static,
    ) -> Self {
        self.exec = Some(Arc::new(f));
        self
    }

    fn code_for(&self, attempt: u32) -> i32 {
        let i = usize::try_from(attempt).unwrap_or(usize::MAX);
        self.exit_codes
            .get(i)
            .or_else(|| self.exit_codes.last())
            .copied()
            .unwrap_or(0)
    }
}

/// One scripted `list_containers(Some(pod_uid))` answer
/// ([`FakeRuntime::script_container_listing`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListingStep {
    /// Fails at once.
    Fail,
    /// Stays pending this long (tokio time), then fails.
    Pending(Duration),
    /// Stays pending this long (tokio time), then answers normally (the
    /// containers as they were when it was called).
    Slow(Duration),
}

/// One runtime operation (for ordering assertions).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeOp {
    /// Tokio time of the op.
    pub at: Instant,
    /// `create_sandbox <uid>`, `start <name>#<attempt>`, `stop <name> grace=<ms>`, …
    pub op: String,
}

#[derive(Debug)]
struct FakeContainer {
    info: ContainerInfo,
    cfg: ContainerConfig,
    exit_task: Option<JoinHandle<()>>,
}

#[derive(Debug)]
struct RtState {
    /// `pod_uid -> (config, ready, created_ns, observed_runtime_handler)`.
    /// `observed_runtime_handler == None` models a legacy sandbox whose
    /// handler provenance was never recorded.
    sandboxes: BTreeMap<String, (SandboxConfig, bool, u64, Option<String>)>,
    /// The last `create_sandbox` request per pod (also refused ones).
    sandbox_requests: BTreeMap<String, SandboxConfig>,
    /// Pod IPs the runtime itself assigns (a CRI runtime running CNI):
    /// `Some` makes [`PodRuntime::sandbox_ips`] report them for every
    /// existing sandbox ([`FakeRuntime::manage_network`]).
    managed_ips: Option<Vec<String>>,
    containers: BTreeMap<String, FakeContainer>,
    scripts: HashMap<String, ContainerScript>,
    ops: Vec<RuntimeOp>,
    fail_sandbox: u32,
    fail_remove_sandbox: u32,
    /// Real-time delay of a held (`remove_sandbox_held`) removal per pod:
    /// the removal then runs on its own thread, like `RtPodRuntime`'s
    /// `spawn_blocking` job, and outlives a dropped caller future.
    remove_sandbox_delay: BTreeMap<String, Duration>,
    unhealthy: bool,
    /// `list_sandboxes` never answers (see [`FakeRuntime::set_wedged`]).
    wedged: bool,
    /// Delay applied to `list_sandboxes` until one call actually completes
    /// sleeping through it (cancelling the future leaves the delay armed).
    first_list_sandboxes_delay: Option<Duration>,
    /// Tokio-time latency of every `create_sandbox` reply (a slow runtime
    /// launch), see [`FakeRuntime::delay_sandbox_creates`].
    create_sandbox_delay: Option<Duration>,
    /// `create_sandbox` calls currently waiting out that latency.
    creates_in_flight: usize,
    /// High-water mark of [`Self::creates_in_flight`].
    max_creates_in_flight: usize,
    /// Total number of `list_sandboxes` calls started.
    list_sandboxes_started: u64,
    events: Option<mpsc::Sender<RuntimeEvent>>,
    /// No event is delivered (a CRI runtime without an event stream).
    events_muted: bool,
    /// Pods with a leaked container rootfs (no sandbox record).
    leaked: BTreeSet<String>,
    /// Remaining injected `start_container` failures per container name.
    fail_starts: HashMap<String, u32>,
    /// F340-R4-11: a stop of an exited container fails.
    reject_stop_exited: bool,
    rolled_back_starts: HashMap<String, u32>,
    /// F-301: remaining device-cgroup start refusals per container name.
    devcg_refusals: HashMap<String, u32>,
    /// F-301: the reported device cgroup answer (`None` = not reported).
    device_cgroup: Option<bool>,
    /// Remaining `start_container` calls per container name that start the
    /// container but then lose the reply (F-119).
    lose_start_replies: HashMap<String, u32>,
    /// F340-R4-12: an Unknown container (by id) exits with this code on
    /// its stop, before the stop returns.
    unknown_stop_exits: HashMap<String, i32>,
    /// F-340: like `lose_start_replies`, and the container already exited
    /// (its script's code) when the reply is lost.
    exit_before_lost_start_replies: HashMap<String, u32>,
    exit_after_start_replies: HashMap<String, u32>,
    /// `list_containers` failures armed by every lost start reply (the
    /// runtime is still unreachable right after it).
    list_outage_after_lost_start: u32,
    /// `remove_container` refuses a running container (like `rustkube-rt`).
    refuse_remove_running: bool,
    fail_removals: HashMap<String, u32>,
    failed_create_delay: Duration,
    successful_create_delay: Duration,
    lose_create_reply: Option<(String, bool)>,
    pending_create: Option<FakeContainer>,
    lost_create_id: Option<String>,
    remove_reply_delay: Duration,
    start_requests: Vec<String>,
    outage_on_failed_removal: bool,
    /// F-303: `Some` models a runtime that applies (or definitively lacks,
    /// or cannot yet tell) `Localhost` `AppArmor` and reports each running
    /// container's label; `None` = no `Localhost` support, nothing reported.
    localhost_apparmor: Option<crate::runtime::LocalhostAppArmorSupport>,
    /// F-303: label overrides per container id (else derived from the
    /// created config: `<name> (enforce)` or `unconfined`).
    apparmor_labels: HashMap<String, String>,
    /// F-303: remaining injected label-read failures.
    fail_apparmor_label_reads: u32,
    /// Remaining injected `stop_container` failures per container name
    /// (the container keeps running, like a stuck `SIGKILL`).
    fail_stops: HashMap<String, u32>,
    /// `list_containers` calls (a spinning worker shows up here).
    list_calls: u64,
    /// Remaining injected `list_leaked_pod_uids` failures (unreadable
    /// rootfs owner marker).
    fail_leaked_listing: u32,
    /// `supports_resource_update` (default `true`).
    resource_update: bool,
    /// `supports_user_namespaces` (default `false`).
    user_namespaces: bool,
    /// `supports_recursive_read_only_for_handler("")` (default `false`).
    recursive_read_only: bool,
    /// `supports_pid_target` (default `true`).
    pid_target: bool,
    /// `device_mappings_support` (default `true`).
    device_mappings: bool,
    /// `supplemental_groups_policy_support` (default `Some(true)`).
    supplemental_groups_policy: Option<bool>,
    /// Remaining injected `update_container_resources` failures per name.
    fail_updates: HashMap<String, u32>,
    /// Leaked rootfs whose owner marker is unreadable (owner unknown):
    /// reported as [`LeakedRootfsInventory::unreadable_markers`], never
    /// released by any `remove_sandbox`.
    unreadable_markers: usize,
    /// Leaked rootfs whose owner marker becomes unreadable right before
    /// `remove_sandbox` of that pod runs (between the orphan inventory and
    /// the cleanup): like the real runtime, `remove_sandbox` then no longer
    /// finds the rootfs (owner unknown) and succeeds, while it stays leaked
    /// as an unreadable marker.
    unreadable_on_remove: HashSet<String>,
    /// Leaked rootfs whose owner marker is unreadable only WHILE its
    /// `remove_sandbox` runs: the rootfs is skipped (owner unknown at that
    /// moment, not released) and the marker is readable again afterwards,
    /// so the next inventory attributes it to the pod again (and reports
    /// zero unreadable markers).
    transient_unreadable_on_remove: HashSet<String>,
    /// Container IDs whose `logs_drained` stays `Some(false)` after exit until
    /// [`FakeRuntime::finish_log_drain`] is called (simulates pipe drain lag).
    hold_log_drain: HashSet<String>,
    /// Container IDs that simulate a protocol v1 runtime peer (`logs_drained = None`).
    unknown_log_drain: HashSet<String>,
    /// Pod UID -> provenance of a Ready sandbox that "appears" (created by
    /// another actor) right before that pod's next `create_sandbox` runs.
    create_races: BTreeMap<String, Option<String>>,
    /// Pod UID -> `(host_pid, host_ipc, share_pid, host_network)` of the
    /// `create_races` sandbox (default: the request's own modes).
    race_modes: BTreeMap<String, (bool, bool, bool, bool)>,
    /// Remaining injected transient `list_sandboxes` failures.
    fail_list_sandboxes: u32,
    fail_list_containers: u32,
    /// Pods whose `list_containers(Some(uid))` keeps failing (see
    /// [`FakeRuntime::fail_container_listing_of`]).
    fail_listing_of: BTreeSet<String>,
    /// Scripted answers of `list_containers(Some(pod_uid))`, per pod.
    listing_script: HashMap<String, VecDeque<ListingStep>>,
    /// Exits armed by [`FakeRuntime::exit_on_listing`], per pod: listings
    /// still to pass, container name, exit code.
    exit_on_listing: HashMap<String, (u32, String, i32)>,
    list_containers_failures: u32,
    arm_fail_list_containers_on_stop: HashMap<String, u32>,
    /// Like `RtPodRuntime`: `hostUsers: false` sandboxes are refused by
    /// `check_sandbox` / `create_sandbox` (see
    /// [`FakeRuntime::reject_user_namespaces`]). Default `false`: the fake
    /// establishes user namespaces when given a valid mapping.
    reject_user_namespaces: bool,
    /// Like `CriPodRuntime::list_sandboxes`: report `user_namespace: None`
    /// from whole-node `list_sandboxes` and only return the actual mapping
    /// from per-pod `pod_sandbox`.
    omit_user_namespace_in_list: bool,
    /// Pod UIDs whose CURRENT sandbox reports `host_network: None` (a
    /// legacy backend that never recorded it) until that sandbox is removed.
    unobserved_host_network: HashSet<String>,
    /// Current pod-level cgroup limits recorded by `update_pod_resources`.
    pod_resources: HashMap<String, crate::runtime::ResourceLimits>,
    /// Remaining partial `update_container_resources` failures per container
    /// name: writes `memory_max` then returns a CPU write error (simulating
    /// a mid-update kernel failure for Finding 30 tests).
    fail_updates_partial: HashMap<String, u32>,
    /// One-shot barrier `(entered, release)` per container name held inside
    /// `update_container_resources` (for Finding 6 visibility tests).
    update_barriers: HashMap<String, (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    /// Configured non-default runtime handlers -> whether each supports userns.
    runtime_handlers: BTreeMap<String, bool>,
    /// Remaining injected `update_pod_resources` failures.
    fail_pod_updates: u32,
    /// Seccomp profile support flags (`RuntimeDefault`, `Localhost`).
    seccomp_runtime_default: bool,
    seccomp_localhost: bool,
    /// Number of `reclaim_rootfs_cache` calls observed.
    rootfs_cache_reclaims: u64,
    /// One-shot barrier `(entered, release)` held inside `list_leaked_pod_uids`.
    list_leaked_barrier: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    /// `Some(root)`: sandboxes get netns pin files `<root>/<uid>/net`
    /// ([`FakeRuntime::pin_netns_under`]).
    netns_root: Option<PathBuf>,
}

/// Side effect of another actor run when a `create_races` sandbox appears.
type RaceHook = Box<dyn FnOnce() + Send>;

struct RtInner {
    state: Mutex<RtState>,
    clock: SharedClock,
    /// Pod UID -> hook run right after that pod's raced sandbox appeared
    /// (outside the state lock), e.g. the other actor attaching its network.
    race_hooks: Mutex<HashMap<String, RaceHook>>,
    /// Number of currently in-flight `list_sandboxes` futures.
    active_list_sandboxes: Arc<AtomicUsize>,
}

/// One delayed `create_sandbox` in flight ([`FakeRuntime::delay_sandbox_creates`]).
struct CreateInFlight(Arc<RtInner>);

impl Drop for CreateInFlight {
    fn drop(&mut self) {
        let mut st = lock(&self.0.state);
        st.creates_in_flight = st.creates_in_flight.saturating_sub(1);
    }
}

/// Fake [`PodRuntime`] (see module docs). Share it across kubelet restarts via `Arc`.
pub struct FakeRuntime {
    inner: Arc<RtInner>,
}

impl core::fmt::Debug for FakeRuntime {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let st = lock(&self.inner.state);
        f.debug_struct("FakeRuntime")
            .field("sandboxes", &st.sandboxes.len())
            .field("containers", &st.containers.len())
            .finish_non_exhaustive()
    }
}

fn rt_err(msg: impl Into<String>) -> crate::error::Error {
    err(ErrorKind::Runtime, msg)
}

fn user_namespace_unsupported() -> crate::error::Error {
    err(
        ErrorKind::Config,
        "hostUsers: false requires user-namespace isolation, which this runtime cannot establish",
    )
}

impl RtInner {
    /// [`FakeRuntime::resolve_unknown`].
    fn resolve_unknown(&self, id: &str, code: i32) {
        let now = self.now_ns();
        let mut st = lock(&self.state);
        let held = st.hold_log_drain.contains(id);
        let unknown = st.unknown_log_drain.contains(id);
        let Some(c) = st.containers.get_mut(id) else {
            return;
        };
        if c.info.state != ContainerRunState::Unknown {
            return;
        }
        c.info.state = ContainerRunState::Exited;
        c.info.logs_drained = if unknown { None } else { Some(!held) };
        c.info.exit = Some(ContainerExit {
            code,
            signal: 0,
            reason: if code == 0 { "Completed" } else { "Error" }.to_owned(),
            finished_ns: now,
        });
        let (uid, name, attempt) = (c.info.pod_uid.clone(), c.info.name.clone(), c.info.attempt);
        RtInner::op(&mut st, format!("exited {name}#{attempt} code={code}"));
        RtInner::emit(&st, &uid, id, RuntimeEventKind::ContainerExited);
    }

    fn now_ns(&self) -> u64 {
        system_time_ns(self.clock.now())
    }

    fn op(st: &mut RtState, op: String) {
        st.ops.push(RuntimeOp {
            at: Instant::now(),
            op,
        });
    }

    fn emit(st: &RtState, pod_uid: &str, id: &str, kind: RuntimeEventKind) {
        if let Some(tx) = st.events.as_ref().filter(|_| !st.events_muted) {
            let _full = tx
                .try_send(RuntimeEvent {
                    pod_uid: pod_uid.to_owned(),
                    container_id: id.to_owned(),
                    kind,
                })
                .is_err();
        }
    }

    /// Marks `id` exited (if still running).
    fn exit(&self, id: &str, code: i32, signal: i32) {
        let now = self.now_ns();
        let mut st = lock(&self.state);
        let held = st.hold_log_drain.contains(id);
        let unknown = st.unknown_log_drain.contains(id);
        let Some(c) = st.containers.get_mut(id) else {
            return;
        };
        if c.info.state != ContainerRunState::Running {
            return;
        }
        c.info.state = ContainerRunState::Exited;
        c.info.logs_drained = if unknown { None } else { Some(!held) };
        c.info.exit = Some(ContainerExit {
            code,
            signal,
            reason: if code == 0 { "Completed" } else { "Error" }.to_owned(),
            finished_ns: now,
        });
        if let Some(t) = c.exit_task.take() {
            t.abort();
        }
        let (uid, name, attempt) = (c.info.pod_uid.clone(), c.info.name.clone(), c.info.attempt);
        Self::op(&mut st, format!("exited {name}#{attempt} code={code}"));
        Self::emit(&st, &uid, id, RuntimeEventKind::ContainerExited);
    }
}

impl Default for FakeRuntime {
    fn default() -> Self {
        Self::new(Arc::new(crate::clock::SystemClock))
    }
}

impl FakeRuntime {
    /// New runtime stamping times from `clock`.
    #[must_use]
    pub fn new(clock: SharedClock) -> Self {
        Self {
            inner: Arc::new(RtInner {
                state: Mutex::new(RtState {
                    sandboxes: BTreeMap::new(),
                    sandbox_requests: BTreeMap::new(),
                    managed_ips: None,
                    containers: BTreeMap::new(),
                    scripts: HashMap::new(),
                    ops: Vec::new(),
                    fail_sandbox: 0,
                    fail_remove_sandbox: 0,
                    remove_sandbox_delay: BTreeMap::new(),
                    unhealthy: false,
                    wedged: false,
                    first_list_sandboxes_delay: None,
                    create_sandbox_delay: None,
                    creates_in_flight: 0,
                    max_creates_in_flight: 0,
                    list_sandboxes_started: 0,
                    events: None,
                    events_muted: false,
                    leaked: BTreeSet::new(),
                    fail_starts: HashMap::new(),
                    reject_stop_exited: false,
                    rolled_back_starts: HashMap::new(),
                    devcg_refusals: HashMap::new(),
                    device_cgroup: None,
                    lose_start_replies: HashMap::new(),
                    unknown_stop_exits: HashMap::new(),
                    exit_before_lost_start_replies: HashMap::new(),
                    exit_after_start_replies: HashMap::new(),
                    list_outage_after_lost_start: 0,
                    refuse_remove_running: false,
                    fail_removals: HashMap::new(),
                    failed_create_delay: Duration::ZERO,
                    successful_create_delay: Duration::ZERO,
                    lose_create_reply: None,
                    pending_create: None,
                    lost_create_id: None,
                    remove_reply_delay: Duration::ZERO,
                    start_requests: Vec::new(),
                    outage_on_failed_removal: false,
                    localhost_apparmor: None,
                    apparmor_labels: HashMap::new(),
                    fail_apparmor_label_reads: 0,
                    fail_stops: HashMap::new(),
                    list_calls: 0,
                    fail_leaked_listing: 0,
                    resource_update: true,
                    user_namespaces: false,
                    recursive_read_only: false,
                    pid_target: true,
                    device_mappings: true,
                    supplemental_groups_policy: Some(true),
                    fail_updates: HashMap::new(),
                    unreadable_markers: 0,
                    unreadable_on_remove: HashSet::new(),
                    transient_unreadable_on_remove: HashSet::new(),
                    hold_log_drain: HashSet::new(),
                    unknown_log_drain: HashSet::new(),
                    create_races: BTreeMap::new(),
                    race_modes: BTreeMap::new(),
                    fail_list_sandboxes: 0,
                    fail_list_containers: 0,
                    fail_listing_of: BTreeSet::new(),
                    listing_script: HashMap::new(),
                    exit_on_listing: HashMap::new(),
                    list_containers_failures: 0,
                    arm_fail_list_containers_on_stop: HashMap::new(),
                    reject_user_namespaces: false,
                    omit_user_namespace_in_list: false,
                    unobserved_host_network: HashSet::new(),
                    pod_resources: HashMap::new(),
                    fail_updates_partial: HashMap::new(),
                    update_barriers: HashMap::new(),
                    runtime_handlers: BTreeMap::new(),
                    fail_pod_updates: 0,
                    seccomp_runtime_default: true,
                    seccomp_localhost: false,
                    rootfs_cache_reclaims: 0,
                    list_leaked_barrier: None,
                    netns_root: None,
                }),
                clock,
                race_hooks: Mutex::new(HashMap::new()),
                active_list_sandboxes: Arc::new(AtomicUsize::new(0)),
            }),
        }
    }

    /// Whether the runtime can update container resources in place.
    pub fn set_resource_update(&self, v: bool) {
        lock(&self.inner.state).resource_update = v;
    }

    /// Whether the runtime supports `hostUsers: false` pods on the default handler.
    pub fn set_user_namespaces(&self, v: bool) {
        lock(&self.inner.state).user_namespaces = v;
    }

    /// Whether the default handler binds read-only mounts recursively
    /// read-only (`supports_recursive_read_only_for_handler("")`).
    pub fn set_recursive_read_only(&self, v: bool) {
        lock(&self.inner.state).recursive_read_only = v;
    }

    /// Registers a non-default runtime handler (`RuntimeClass.handler`) and
    /// whether it supports `hostUsers: false` user namespaces.
    pub fn set_runtime_handler(&self, handler: &str, supports_user_namespaces: bool) {
        lock(&self.inner.state)
            .runtime_handlers
            .insert(handler.to_owned(), supports_user_namespaces);
    }

    /// Fails the next `n` `update_pod_resources` calls (pod-level parent cgroup).
    pub fn fail_pod_resource_updates(&self, n: u32) {
        lock(&self.inner.state).fail_pod_updates = n;
    }

    /// Configures whether the fake runtime enforces `RuntimeDefault` and
    /// `Localhost` seccomp profiles.
    pub fn set_seccomp_support(&self, runtime_default: bool, localhost: bool) {
        let mut st = lock(&self.inner.state);
        st.seccomp_runtime_default = runtime_default;
        st.seccomp_localhost = localhost;
    }

    /// Number of `reclaim_rootfs_cache` calls observed.
    #[must_use]
    pub fn rootfs_cache_reclaims(&self) -> u64 {
        lock(&self.inner.state).rootfs_cache_reclaims
    }

    /// Installs a one-shot `(entered, release)` barrier inside
    /// `list_leaked_pod_uids` so tests can pause an orphan sweep mid-pass.
    pub fn arm_list_leaked_barrier(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        lock(&self.inner.state).list_leaked_barrier =
            Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }

    /// Whether the runtime honours `ContainerConfig::devices`.
    pub fn set_device_mappings(&self, v: bool) {
        lock(&self.inner.state).device_mappings = v;
    }

    /// Whether the runtime honours `ContainerConfig::pid_target`.
    pub fn set_pid_target(&self, v: bool) {
        lock(&self.inner.state).pid_target = v;
    }

    /// The next `n` `update_container_resources` of containers named
    /// `name` fail (e.g. a memory limit below current usage).
    pub fn fail_updates(&self, name: &str, n: u32) {
        lock(&self.inner.state)
            .fail_updates
            .insert(name.to_owned(), n);
    }

    /// The next `n` `update_container_resources` calls for `name` mutate
    /// `memory_max` in the runtime and then fail on CPU write (partial failure).
    pub fn fail_updates_partial(&self, name: &str, n: u32) {
        lock(&self.inner.state)
            .fail_updates_partial
            .insert(name.to_owned(), n);
    }

    /// Installs a one-shot barrier inside `update_container_resources` for
    /// container `name`: returns `(entered, release)` so tests can observe
    /// in-flight API status before releasing the runtime RPC.
    #[must_use]
    pub fn block_updates(
        &self,
        name: &str,
    ) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        lock(&self.inner.state).update_barriers.insert(
            name.to_owned(),
            (Arc::clone(&entered), Arc::clone(&release)),
        );
        (entered, release)
    }

    /// Current effective [`crate::runtime::ResourceLimits`] of container `id`.
    #[must_use]
    pub fn container_resources(&self, id: &str) -> Option<crate::runtime::ResourceLimits> {
        lock(&self.inner.state)
            .containers
            .get(id)
            .map(|c| c.cfg.resources)
    }

    /// Configured `oom_score_adj` passed to `create_container` for `id`.
    #[must_use]
    pub fn container_oom_score_adj(&self, id: &str) -> Option<i32> {
        lock(&self.inner.state)
            .containers
            .get(id)
            .and_then(|c| c.cfg.oom_score_adj)
    }

    /// Current effective pod-level [`crate::runtime::ResourceLimits`] of `pod_uid`.
    #[must_use]
    pub fn pod_resources(&self, pod_uid: &str) -> Option<crate::runtime::ResourceLimits> {
        lock(&self.inner.state).pod_resources.get(pod_uid).copied()
    }

    /// Scripts every container named `name`.
    pub fn script(&self, name: &str, s: ContainerScript) {
        lock(&self.inner.state).scripts.insert(name.to_owned(), s);
    }

    /// Models `rustkube-rt`'s netns pins under `root`:
    /// [`PodRuntime::sandbox_netns`] is `<root>/<uid>/net`, a (non-
    /// `hostNetwork`) `create_sandbox` creates that pin as an empty regular
    /// file BEFORE the sandbox is published — exactly what a DETACHED pin
    /// (its `nsfs` bind mount gone) looks like; unprivileged tests cannot
    /// mount `nsfs` — and `stop_sandbox` /
    /// `remove_sandbox` / `release_pod_offline` unpin it (unlink), like
    /// `rustkube-rt`'s `unpin_sandbox`.
    pub fn pin_netns_under(&self, root: PathBuf) {
        lock(&self.inner.state).netns_root = Some(root);
    }

    /// The pin of `pod_uid` under [`Self::pin_netns_under`]'s root (`Ok(None)`
    /// without one). `Err` unless `pod_uid` is exactly ONE normal path
    /// component (no `/`, `.`, `..`, NUL or empty): no filesystem operation
    /// ever reaches outside `<root>/<uid>/`.
    fn netns_pin(st: &RtState, pod_uid: &str) -> Result<Option<PathBuf>> {
        let Some(root) = &st.netns_root else {
            return Ok(None);
        };
        let mut comps = std::path::Path::new(pod_uid).components();
        match (comps.next(), comps.next()) {
            (Some(std::path::Component::Normal(c)), None)
                if c == std::ffi::OsStr::new(pod_uid) && !pod_uid.contains('\0') =>
            {
                Ok(Some(root.join(pod_uid).join("net")))
            }
            _ => Err(err(
                ErrorKind::Invalid,
                format!("pod uid {pod_uid:?} is not a single path component"),
            )),
        }
    }

    /// Opens `<root>/<uid>` fd-anchored: `<root>` with `O_DIRECTORY`, then
    /// (`create`: `mkdirat`, `EEXIST` tolerated) `openat(root, uid,
    /// O_DIRECTORY | O_NOFOLLOW)` — a `<uid>` that is a symlink (or anything
    /// but a directory) is refused, so no pin is ever created or removed
    /// outside the root. `uid` must already be validated ([`Self::netns_pin`]).
    #[cfg(target_os = "linux")]
    fn open_pin_dir(
        root: &std::path::Path,
        uid: &str,
        create: bool,
    ) -> std::io::Result<std::os::fd::OwnedFd> {
        use rk_mount::rustix::fs::{CWD, Mode, OFlags, mkdirat, openat};
        let dir = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        if create {
            std::fs::create_dir_all(root)?;
        }
        let root_fd = openat(CWD, root, dir, Mode::empty())?;
        if create {
            match mkdirat(&root_fd, uid, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(rk_mount::rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(openat(
            &root_fd,
            uid,
            dir | OFlags::NOFOLLOW,
            Mode::empty(),
        )?)
    }

    /// Creates the (non-`hostNetwork`) sandbox's pin, anchored on the
    /// verified `<root>/<uid>` dirfd ([`Self::open_pin_dir`]):
    /// `openat(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW)`; an already
    /// existing `net` (a sandbox re-created over its pin) is kept only when
    /// `fstatat(AT_SYMLINK_NOFOLLOW)` shows a REGULAR file — a planted
    /// symlink or anything else fails.
    #[cfg(target_os = "linux")]
    fn pin_netns(st: &RtState, cfg: &SandboxConfig) -> Result<()> {
        use rk_mount::rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
        if cfg.host_network {
            return Ok(());
        }
        let (Some(root), Some(pin)) = (&st.netns_root, Self::netns_pin(st, &cfg.pod_uid)?) else {
            return Ok(());
        };
        let made = Self::open_pin_dir(root, &cfg.pod_uid, true).and_then(|dir| {
            match openat(
                &dir,
                "net",
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            ) {
                Ok(_) => Ok(()),
                Err(rk_mount::rustix::io::Errno::EXIST) => {
                    let meta = statat(&dir, "net", AtFlags::SYMLINK_NOFOLLOW)?;
                    if FileType::from_raw_mode(meta.st_mode) == FileType::RegularFile {
                        Ok(())
                    } else {
                        Err(std::io::Error::other("existing pin is not a regular file"))
                    }
                }
                Err(e) => Err(e.into()),
            }
        });
        made.map_err(|e| rt_err(format!("pin netns {}: {e}", pin.display())))
    }

    /// Unpins (`unlinkat(<root>/<uid> dirfd, "net")`) through the verified
    /// `O_NOFOLLOW` dirfd ([`Self::open_pin_dir`]); never follows a link.
    #[cfg(not(target_os = "linux"))]
    fn pin_netns(_st: &RtState, _cfg: &SandboxConfig) -> Result<()> { Ok(()) }
    #[cfg(target_os = "linux")]
    fn unpin_netns(st: &RtState, pod_uid: &str) {
        let (Some(root), Ok(Some(_))) = (&st.netns_root, Self::netns_pin(st, pod_uid)) else {
            return;
        };
        if let Ok(dir) = Self::open_pin_dir(root, pod_uid, false) {
            let _gone =
                rk_mount::rustix::fs::unlinkat(&dir, "net", rk_mount::rustix::fs::AtFlags::empty())
                    .is_err();
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn unpin_netns(_st: &RtState, _pod_uid: &str) {}

    /// `reject = true`: the runtime cannot establish user namespaces (like
    /// `RtPodRuntime`), so `hostUsers: false` sandboxes fail
    /// `check_sandbox` and `create_sandbox` with [`ErrorKind::Config`].
    /// Existing sandboxes are kept (an upgrade over a sandbox created
    /// before the check existed).
    pub fn reject_user_namespaces(&self, reject: bool) {
        lock(&self.inner.state).reject_user_namespaces = reject;
    }

    /// `omit = true`: mimics `CriPodRuntime`, where whole-node
    /// `list_sandboxes` reports `user_namespace: None` and only per-pod
    /// `pod_sandbox` reports the verified `SandboxInfo::user_namespace`.
    pub fn omit_user_namespace_in_list(&self, omit: bool) {
        lock(&self.inner.state).omit_user_namespace_in_list = omit;
    }

    /// `pod_uid`'s current sandbox reports `host_network: None` (unknown,
    /// e.g. created by a legacy backend) from `pod_sandbox` /
    /// `list_sandboxes` until it is removed; a replacement reports its own.
    pub fn hide_sandbox_host_network(&self, pod_uid: &str) {
        lock(&self.inner.state)
            .unobserved_host_network
            .insert(pod_uid.to_owned());
    }

    /// Fails the next `n` sandbox creations.
    pub fn fail_sandbox_creates(&self, n: u32) {
        lock(&self.inner.state).fail_sandbox = n;
    }

    /// Fails the next `n` `list_sandboxes` calls (a transient runtime
    /// observation error).
    pub fn fail_list_sandboxes(&self, n: u32) {
        lock(&self.inner.state).fail_list_sandboxes = n;
    }

    /// `list_containers` decided at call time: an optional reply delay
    /// ([`ListingStep::Pending`]) and the result.
    fn list_containers_now(
        &self,
        pod_uid: Option<&str>,
    ) -> (Option<Duration>, Result<Vec<ContainerInfo>>) {
        if let Some((id, code)) = pod_uid.and_then(|u| self.exit_due(u)) {
            self.inner.exit(&id, code, 0);
        }
        let mut st = lock(&self.inner.state);
        st.list_calls += 1;
        let step = pod_uid
            .and_then(|u| st.listing_script.get_mut(u))
            .and_then(VecDeque::pop_front);
        let slow = match step {
            Some(ListingStep::Slow(d)) => Some(d),
            Some(step) => {
                st.list_containers_failures += 1;
                let delay = match step {
                    ListingStep::Pending(d) => Some(d),
                    ListingStep::Fail | ListingStep::Slow(_) => None,
                };
                return (
                    delay,
                    Err(err(ErrorKind::Runtime, "scripted list_containers failure")),
                );
            }
            None => None,
        };
        if pod_uid.is_some_and(|u| st.fail_listing_of.contains(u)) {
            st.list_containers_failures += 1;
            return (
                None,
                Err(err(
                    ErrorKind::Runtime,
                    "injected list_containers failure for this pod",
                )),
            );
        }
        if st.fail_list_containers > 0 {
            st.fail_list_containers -= 1;
            st.list_containers_failures += 1;
            return (
                None,
                Err(err(ErrorKind::Runtime, "injected list_containers failure")),
            );
        }
        if let (Some(uid), Some(id)) = (pod_uid, &st.lost_create_id) {
            let pending = st.pending_create.as_ref().filter(|c| c.info.pod_uid == uid);
            let visible = st.containers.get(id).filter(|c| c.info.pod_uid == uid);
            if let Some(c) = pending.or(visible) {
                let state = if pending.is_some() {
                    "pending"
                } else {
                    "visible"
                };
                let op = format!("relist_{state} {}#{}", c.info.name, c.info.attempt);
                RtInner::op(&mut st, op);
            }
        }
        let out = st
            .containers
            .values()
            .filter(|c| pod_uid.is_none_or(|u| u == c.info.pod_uid))
            .map(|c| c.info.clone())
            .collect();
        (slow, Ok(out))
    }

    /// Answers the next `list_containers(Some(pod_uid))` calls with `steps`,
    /// one per call, before any other listing fault applies; afterwards
    /// listings are normal again.
    pub fn script_container_listing(&self, pod_uid: &str, steps: &[ListingStep]) {
        lock(&self.inner.state)
            .listing_script
            .insert(pod_uid.to_owned(), steps.iter().copied().collect());
    }

    /// F340-R5-4: the running container `name` of `pod_uid` exits with
    /// `code` just before the `n`-th `list_containers(Some(pod_uid))` call
    /// from now (`n` = 1: the next one) is answered, so that listing is the
    /// first to report the exit.
    pub fn exit_on_listing(&self, pod_uid: &str, name: &str, n: u32, code: i32) {
        lock(&self.inner.state)
            .exit_on_listing
            .insert(pod_uid.to_owned(), (n, name.to_owned(), code));
    }

    /// Counts a listing of `pod_uid` against [`Self::exit_on_listing`]: the
    /// id and code of the running container due to exit now, if any.
    fn exit_due(&self, pod_uid: &str) -> Option<(String, i32)> {
        let mut st = lock(&self.inner.state);
        let (left, _, _) = st.exit_on_listing.get_mut(pod_uid)?;
        *left = left.saturating_sub(1);
        if *left > 0 {
            return None;
        }
        let (_, name, code) = st.exit_on_listing.remove(pod_uid)?;
        let id = st
            .containers
            .values()
            .find(|c| {
                c.info.pod_uid == pod_uid
                    && c.info.name == name
                    && c.info.state == ContainerRunState::Running
            })
            .map(|c| c.info.id.clone())?;
        Some((id, code))
    }

    /// Scripted listing answers of `pod_uid` not yet given.
    #[must_use]
    pub fn listing_steps_left(&self, pod_uid: &str) -> usize {
        lock(&self.inner.state)
            .listing_script
            .get(pod_uid)
            .map_or(0, VecDeque::len)
    }

    /// While `fail` is set, `list_containers(Some(pod_uid))` fails (the
    /// runtime cannot confirm that pod's containers are stopped); listings
    /// of other pods and of all pods are unaffected.
    pub fn fail_container_listing_of(&self, pod_uid: &str, fail: bool) {
        let mut st = lock(&self.inner.state);
        if fail {
            st.fail_listing_of.insert(pod_uid.to_owned());
        } else {
            st.fail_listing_of.remove(pod_uid);
        }
    }

    /// Stops (`true`) or resumes delivering lifecycle events, like a CRI
    /// runtime without an event stream: the kubelet then only learns of
    /// container exits from its own listings.
    pub fn mute_events(&self, muted: bool) {
        lock(&self.inner.state).events_muted = muted;
    }

    /// Fails the next `n` `list_containers` calls (a transient runtime
    /// observation error).
    pub fn fail_list_containers(&self, n: u32) {
        lock(&self.inner.state).fail_list_containers = n;
    }

    /// Arms `fail_list_containers(n)` once when `stop_sandbox(pod_uid)` runs,
    /// allowing `kill_pod` to succeed and forcing the subsequent
    /// `write_terminating_status` container listing to fail.
    pub fn fail_list_containers_after_stop_sandbox(&self, pod_uid: &str, n: u32) {
        lock(&self.inner.state)
            .arm_fail_list_containers_on_stop
            .insert(pod_uid.to_owned(), n);
    }

    /// Number of injected `list_containers` failures observed so far.
    #[must_use]
    pub fn list_containers_failures(&self) -> u32 {
        lock(&self.inner.state).list_containers_failures
    }

    /// Inserts a Running container out of band (another actor started it in
    /// an already-existing sandbox): not recorded as a kubelet `create` /
    /// `start`. Returns its [`crate::runtime::container_id`].
    #[must_use]
    pub fn start_container_out_of_band(
        &self,
        pod_uid: &str,
        pod_name: &str,
        pod_namespace: &str,
        name: &str,
        image: &str,
    ) -> String {
        let now = self.inner.now_ns();
        let id = crate::runtime::container_id(pod_uid, name, 0);
        let cfg = ContainerConfig {
            pod_uid: pod_uid.to_owned(),
            pod_name: pod_name.to_owned(),
            pod_namespace: pod_namespace.to_owned(),
            name: name.to_owned(),
            attempt: 0,
            id: id.clone(),
            image: FakeImages::image_ref(image),
            argv: vec!["/bin/entry".to_owned()],
            working_dir: "/".to_owned(),
            log_path: format!("/fake/logs/{pod_uid}/{name}-0.log"),
            ..ContainerConfig::default()
        };
        let mut st = lock(&self.inner.state);
        st.containers.insert(
            id.clone(),
            FakeContainer {
                info: ContainerInfo {
                    id: id.clone(),
                    pod_uid: pod_uid.to_owned(),
                    name: name.to_owned(),
                    attempt: 0,
                    state: ContainerRunState::Running,
                    created_ns: now,
                    started_ns: now,
                    exit: None,
                    logs_drained: Some(false),
                },
                cfg,
                exit_task: None,
            },
        );
        id
    }

    /// Configures a non-default CRI runtime handler as supported by this fake
    /// runtime (empty/default handler `""` is always supported; any other
    /// handler is rejected with [`ErrorKind::Unsupported`] unless allowed here).
    pub fn allow_runtime_handler(&self, handler: impl Into<String>) {
        lock(&self.inner.state)
            .runtime_handlers
            .entry(handler.into())
            .or_insert(false);
    }

    /// Stored [`SandboxConfig`] for `pod_uid`, if created.
    #[must_use]
    pub fn sandbox_config(&self, pod_uid: &str) -> Option<SandboxConfig> {
        lock(&self.inner.state)
            .sandboxes
            .get(pod_uid)
            .map(|(cfg, _, _, _)| cfg.clone())
    }

    /// Overrides the observed runtime handler provenance reported by
    /// `list_sandboxes` for `pod_uid` (`None` simulates a legacy sandbox
    /// created before handler provenance was recorded).
    pub fn set_sandbox_handler_provenance(&self, pod_uid: &str, handler: Option<String>) {
        if let Some(sb) = lock(&self.inner.state).sandboxes.get_mut(pod_uid) {
            sb.3 = handler;
        }
    }

    /// Overrides the observed user-namespace mapping reported by
    /// `list_sandboxes` for `pod_uid` (`None` simulates a sandbox running in
    /// the host user namespace).
    pub fn set_sandbox_user_namespace(
        &self,
        pod_uid: &str,
        mapping: Option<crate::runtime::UserNamespaceMapping>,
    ) {
        if let Some(sb) = lock(&self.inner.state).sandboxes.get_mut(pod_uid) {
            sb.0.user_ns = mapping
                .as_ref()
                .and_then(crate::runtime::UserNamespaceMapping::to_user_ns);
            sb.0.user_namespace = mapping;
        }
    }

    /// Models a race: right before `pod_uid`'s NEXT `create_sandbox` runs, a
    /// Ready sandbox for that UID appears with observed handler provenance
    /// `handler` (`None` = legacy, unknown). The idempotent create then
    /// succeeds WITHOUT replacing it (recorded as `race_sandbox <uid>`).
    pub fn race_sandbox_on_next_create(&self, pod_uid: &str, handler: Option<String>) {
        lock(&self.inner.state)
            .create_races
            .insert(pod_uid.to_owned(), handler);
    }

    /// [`Self::race_sandbox_on_next_create`] (default handler), but the
    /// raced sandbox has the given `(host_pid, host_ipc, share_pid,
    /// host_network)` namespace modes instead of the request's.
    pub fn race_sandbox_modes_on_next_create(
        &self,
        pod_uid: &str,
        modes: (bool, bool, bool, bool),
    ) {
        let mut st = lock(&self.inner.state);
        st.race_modes.insert(pod_uid.to_owned(), modes);
        st.create_races
            .insert(pod_uid.to_owned(), Some(String::new()));
    }

    /// [`Self::race_sandbox_on_next_create`], and the racing actor also runs
    /// `hook` right after its sandbox appeared (e.g. attaches the pod network
    /// via [`FakeNetwork::attach_out_of_band`]).
    pub fn race_sandbox_on_next_create_then(
        &self,
        pod_uid: &str,
        handler: Option<String>,
        hook: impl FnOnce() + Send + 'static,
    ) {
        lock(&self.inner.race_hooks).insert(pod_uid.to_owned(), Box::new(hook));
        self.race_sandbox_on_next_create(pod_uid, handler);
    }

    /// F340-R4-11: when `reject`, every stop of an already exited container
    /// fails and is logged (`stop_exited <name>#<attempt>`): a kubelet acting
    /// on a stale snapshot (running its `preStop` again) is caught. Opt-in:
    /// teardown legitimately stops whatever is listed, and a real runtime
    /// treats that as done.
    pub fn reject_stops_of_exited(&self, reject: bool) {
        lock(&self.inner.state).reject_stop_exited = reject;
    }

    /// Fails the next `n` `start_container` calls of containers named `name`;
    /// the container stays `Created`: the runtime's definite never-launched
    /// result (`rustkube-rt`: the launcher was never spawned, F340-R3-4).
    pub fn fail_starts(&self, name: &str, n: u32) {
        lock(&self.inner.state)
            .fail_starts
            .insert(name.to_owned(), n);
    }

    /// F340-R3-4: the next `n` `start_container` calls of containers named
    /// `name` fail like `rustkube-rt`'s launch rollback once a launcher ran
    /// (a payload may have run): no `ContainerStarted`, the container is
    /// `Exited` with the synthesized start-failure code 128 and no start
    /// time, and the call fails.
    pub fn roll_back_starts(&self, name: &str, n: u32) {
        lock(&self.inner.state)
            .rolled_back_starts
            .insert(name.to_owned(), n);
    }

    /// F-301: the next `n` `start_container` calls of containers named
    /// `name` are refused like `rustkube-rt` refuses a non-privileged
    /// `hostPath` device bind without the device program
    /// ([`ErrorKind::DeviceCgroupUnavailable`]).
    pub fn refuse_starts_device_cgroup(&self, name: &str, n: u32) {
        lock(&self.inner.state)
            .devcg_refusals
            .insert(name.to_owned(), n);
    }

    /// F-301: models a runtime that attaches (`Some(true)`) or does not
    /// attach (`Some(false)`) the device cgroup program; `None`: not reported.
    pub fn set_device_cgroup(&self, attached: Option<bool>) {
        lock(&self.inner.state).device_cgroup = attached;
    }

    /// KEP-3619: models whether the runtime advertises
    /// `SupplementalGroupsPolicy` support (`None`: feature not reported).
    pub fn set_supplemental_groups_policy(&self, supported: Option<bool>) {
        lock(&self.inner.state).supplemental_groups_policy = supported;
    }

    /// The next `n` `start_container` calls of containers named `name`
    /// really start the container (`ContainerStarted` is emitted) but then
    /// return a [`ErrorKind::Timeout`] error: the reply was lost (adapter
    /// receive timeout, runtime restart between commit and reply).
    pub fn lose_start_replies(&self, name: &str, n: u32) {
        lock(&self.inner.state)
            .lose_start_replies
            .insert(name.to_owned(), n);
    }

    /// F-340: the next `n` `start_container` calls of containers named
    /// `name` really start the container, which exits at once with its
    /// script's code; then the reply is lost ([`ErrorKind::Timeout`]): the
    /// next listing reports it exited.
    pub fn exit_before_lost_start_replies(&self, name: &str, n: u32) {
        lock(&self.inner.state)
            .exit_before_lost_start_replies
            .insert(name.to_owned(), n);
    }

    /// F340-R3-1: the next `n` `start_container` calls of containers named
    /// `name` succeed, and the container has already exited with its
    /// script's code when the reply arrives: the end-of-sync listing is the
    /// first to report the exit.
    pub fn exit_after_start_replies(&self, name: &str, n: u32) {
        lock(&self.inner.state)
            .exit_after_start_replies
            .insert(name.to_owned(), n);
    }

    /// F-340: the sandbox of `pod_uid` turns not-ready (e.g. its namespace
    /// pins are gone) while its containers keep running.
    pub fn fail_sandbox_keeping_containers(&self, pod_uid: &str) {
        let mut st = lock(&self.inner.state);
        if let Some(s) = st.sandboxes.get_mut(pod_uid) {
            s.1 = false;
        }
        RtInner::emit(&st, pod_uid, "", RuntimeEventKind::SandboxChanged);
    }

    /// Fail the next `n` removals of this ID without changing its state.
    pub fn fail_removals(&self, id: &str, n: u32) {
        lock(&self.inner.state)
            .fail_removals
            .insert(id.to_owned(), n);
    }

    /// Every lost start reply ([`Self::lose_start_replies`]) also fails the
    /// next `n` `list_containers` calls (the runtime is still restarting).
    pub fn list_outage_after_lost_start(&self, n: u32) {
        lock(&self.inner.state).list_outage_after_lost_start = n;
    }

    /// `remove_container` of a running container fails instead of removing
    /// it, like `rustkube-rt` (which only removes stopped containers).
    pub fn refuse_remove_running(&self, on: bool) {
        lock(&self.inner.state).refuse_remove_running = on;
    }

    /// Fails the next `n` `stop_container` calls of running containers
    /// named `name`: the container keeps running (still alive after the
    /// stop timeout).
    pub fn fail_stops(&self, name: &str, n: u32) {
        lock(&self.inner.state)
            .fail_stops
            .insert(name.to_owned(), n);
    }

    /// Fails the next `n` leaked-rootfs inventories
    /// ([`PodRuntime::list_leaked_pod_uids`]), like an unreadable marker.
    pub fn fail_leaked_listing(&self, n: u32) {
        lock(&self.inner.state).fail_leaked_listing = n;
    }

    /// `list_containers` calls so far.
    #[must_use]
    pub fn list_calls(&self) -> u64 {
        lock(&self.inner.state).list_calls
    }

    /// Fails the next `n` `remove_sandbox` calls.
    pub fn fail_sandbox_removals(&self, n: u32) {
        lock(&self.inner.state).fail_remove_sandbox = n;
    }

    fn remove_sandbox_now(inner: &RtInner, pod_uid: &str) -> Result<()> {
        let mut st = lock(&inner.state);
        RtInner::op(&mut st, format!("remove_sandbox {pod_uid}"));
        if st.fail_remove_sandbox > 0 {
            st.fail_remove_sandbox -= 1;
            drop(st);
            return Err(rt_err("injected sandbox removal failure"));
        }
        // Like the `rustkube-rt` supervisor: a sandbox with live containers
        // is never removed (no detached workload may outlive it).
        if st
            .containers
            .values()
            .any(|c| c.info.pod_uid == pod_uid && c.info.is_running())
        {
            drop(st);
            return Err(rt_err(format!(
                "sandbox {pod_uid} still has running containers"
            )));
        }
        st.sandboxes.remove(pod_uid);
        st.unobserved_host_network.remove(pod_uid);
        Self::unpin_netns(&st, pod_uid);
        // Like `rustkube-rt`: removing the sandbox removes its pod parent
        // cgroup, so a replacement sandbox starts with default limits.
        st.pod_resources.remove(pod_uid);
        if st.unreadable_on_remove.remove(pod_uid) && st.leaked.remove(pod_uid) {
            // Owner now unknown: the rootfs stays leaked, unattributed.
            st.unreadable_markers += 1;
        }
        if !st.transient_unreadable_on_remove.remove(pod_uid) {
            st.leaked.remove(pod_uid);
        }
        let ids: Vec<String> = st
            .containers
            .values()
            .filter(|c| c.info.pod_uid == pod_uid)
            .map(|c| c.info.id.clone())
            .collect();
        for id in ids {
            if let Some(mut c) = st.containers.remove(&id) {
                if let Some(t) = c.exit_task.take() {
                    t.abort();
                }
            }
        }
        RtInner::emit(&st, pod_uid, "", RuntimeEventKind::SandboxChanged);
        drop(st);
        Ok(())
    }

    /// Makes held removals of `pod_uid`'s sandbox
    /// ([`PodRuntime::remove_sandbox_held`]) run on a separate thread that
    /// sleeps `d` of real time BEFORE removing (and only then drops its
    /// hold) — modelling a queued / slow `spawn_blocking` removal that
    /// outlives a dropped caller future.
    pub fn delay_sandbox_removal_of(&self, pod_uid: &str, d: Duration) {
        lock(&self.inner.state)
            .remove_sandbox_delay
            .insert(pod_uid.to_owned(), d);
    }

    /// `false` makes `list_sandboxes` fail (runtime health check).
    pub fn set_healthy(&self, healthy: bool) {
        lock(&self.inner.state).unhealthy = !healthy;
    }

    /// `true` makes `list_sandboxes` hang forever (a WEDGED runtime: alive,
    /// but its API never answers).
    pub fn set_wedged(&self, wedged: bool) {
        lock(&self.inner.state).wedged = wedged;
    }

    /// Delays `list_sandboxes` by `delay` (tokio time) until a call actually
    /// sleeps to completion; a cancelled call leaves the delay armed so a
    /// caller that aborts before `delay` elapses never observes completion.
    pub fn delay_first_list_sandboxes(&self, delay: Duration) {
        lock(&self.inner.state).first_list_sandboxes_delay = Some(delay);
    }

    /// Makes every `create_sandbox` answer only after `d` of tokio time
    /// (a slow sandbox launch); concurrent creates overlap.
    pub fn delay_sandbox_creates(&self, d: Duration) {
        lock(&self.inner.state).create_sandbox_delay = Some(d);
    }

    /// Most `create_sandbox` calls ever in flight at once (with
    /// [`Self::delay_sandbox_creates`]): proves independent pods start
    /// concurrently.
    #[must_use]
    pub fn max_concurrent_sandbox_creates(&self) -> usize {
        lock(&self.inner.state).max_creates_in_flight
    }

    /// Total number of `list_sandboxes` calls started on this runtime.
    #[must_use]
    pub fn list_sandboxes_started(&self) -> u64 {
        lock(&self.inner.state).list_sandboxes_started
    }

    /// Number of currently in-flight `list_sandboxes` futures on this runtime.
    #[must_use]
    pub fn active_list_sandboxes(&self) -> usize {
        self.inner.active_list_sandboxes.load(Ordering::Acquire)
    }

    /// Simulates an out-of-band sandbox loss (e.g. runtime restart): the
    /// sandbox becomes not-ready and its running containers are killed.
    pub fn lose_sandbox(&self, pod_uid: &str) {
        let running: Vec<String> = {
            let mut st = lock(&self.inner.state);
            if let Some(s) = st.sandboxes.get_mut(pod_uid) {
                s.1 = false;
            }
            st.containers
                .values()
                .filter(|c| c.info.pod_uid == pod_uid && c.info.is_running())
                .map(|c| c.info.id.clone())
                .collect()
        };
        for id in running {
            self.inner.exit(&id, 137, 9);
        }
        let st = lock(&self.inner.state);
        RtInner::emit(&st, pod_uid, "", RuntimeEventKind::SandboxChanged);
    }

    /// Simulates a crash that left only a container overlay rootfs (with
    /// its `pod-uid` marker) of `pod_uid` on disk: no sandbox, containers
    /// or volumes remain. Released by `remove_sandbox`.
    pub fn leak_rootfs(&self, pod_uid: &str) {
        lock(&self.inner.state).leaked.insert(pod_uid.to_owned());
    }

    /// Sets the number of leaked rootfs whose owner marker is unreadable
    /// (an unknown owner: no `remove_sandbox` releases them).
    pub fn set_unreadable_markers(&self, n: usize) {
        lock(&self.inner.state).unreadable_markers = n;
    }

    /// The owner marker of `pod_uid`'s leaked rootfs becomes unreadable
    /// just before its `remove_sandbox` (see `RtState::unreadable_on_remove`).
    pub fn unreadable_marker_on_remove(&self, pod_uid: &str) {
        lock(&self.inner.state)
            .unreadable_on_remove
            .insert(pod_uid.to_owned());
    }

    /// The owner marker of `pod_uid`'s leaked rootfs is unreadable only
    /// while its `remove_sandbox` runs (see
    /// `RtState::transient_unreadable_on_remove`).
    pub fn transient_unreadable_marker_on_remove(&self, pod_uid: &str) {
        lock(&self.inner.state)
            .transient_unreadable_on_remove
            .insert(pod_uid.to_owned());
    }

    /// Pods whose leaked rootfs was not released yet.
    #[must_use]
    pub fn leaked_rootfs(&self) -> Vec<String> {
        lock(&self.inner.state).leaked.iter().cloned().collect()
    }

    /// Appends an externally observed op (e.g. a CNI call, see
    /// [`FakeNetwork::log_ops_to`]) to the op log, for ordering assertions.
    pub fn record_op(&self, op: impl Into<String>) {
        let mut st = lock(&self.inner.state);
        RtInner::op(&mut st, op.into());
    }

    /// `Some(ready)` while a sandbox record exists for `pod_uid`.
    #[must_use]
    pub fn sandbox_ready(&self, pod_uid: &str) -> Option<bool> {
        lock(&self.inner.state).sandboxes.get(pod_uid).map(|s| s.1)
    }

    /// Makes the runtime own pod networking (like a CRI runtime running
    /// CNI itself): every existing sandbox reports `ips` through
    /// [`PodRuntime::sandbox_ips`]. `None` restores kubelet-managed CNI.
    pub fn manage_network(&self, ips: Option<Vec<String>>) {
        lock(&self.inner.state).managed_ips = ips;
    }

    /// The last `create_sandbox` request of `pod_uid`, including one the
    /// runtime refused (e.g. `hostUsers: false` without a valid mapping).
    #[must_use]
    pub fn sandbox_request(&self, pod_uid: &str) -> Option<SandboxConfig> {
        lock(&self.inner.state)
            .sandbox_requests
            .get(pod_uid)
            .cloned()
    }

    /// Op log.
    #[must_use]
    pub fn ops(&self) -> Vec<RuntimeOp> {
        lock(&self.inner.state).ops.clone()
    }

    /// Op strings only.
    #[must_use]
    pub fn op_names(&self) -> Vec<String> {
        lock(&self.inner.state)
            .ops
            .iter()
            .map(|o| o.op.clone())
            .collect()
    }

    /// Containers (all pods).
    #[must_use]
    pub fn containers(&self) -> Vec<ContainerInfo> {
        lock(&self.inner.state)
            .containers
            .values()
            .map(|c| c.info.clone())
            .collect()
    }

    /// F-303: models a runtime whose `Localhost` `AppArmor` support is
    /// `support` (`None` = no support, labels not reported).
    pub fn set_localhost_apparmor(
        &self,
        support: Option<crate::runtime::LocalhostAppArmorSupport>,
    ) {
        lock(&self.inner.state).localhost_apparmor = support;
    }

    /// F-303: running container `id`'s reported `AppArmor` label (e.g.
    /// `unconfined` for one an older runtime started); `None` restores the
    /// label derived from its config.
    pub fn set_apparmor_label(&self, id: &str, label: Option<&str>) {
        let mut st = lock(&self.inner.state);
        match label {
            Some(l) => st.apparmor_labels.insert(id.to_owned(), l.to_owned()),
            None => st.apparmor_labels.remove(id),
        };
    }

    /// F-303: the next `n` label reads fail.
    pub fn fail_apparmor_label_reads(&self, n: u32) {
        lock(&self.inner.state).fail_apparmor_label_reads = n;
    }

    /// Container configs as created (env / argv / mounts / security).
    #[must_use]
    pub fn container_config(&self, id: &str) -> Option<ContainerConfig> {
        lock(&self.inner.state)
            .containers
            .get(id)
            .map(|c| c.cfg.clone())
    }

    /// Sandbox UIDs.
    #[must_use]
    pub fn sandbox_uids(&self) -> Vec<String> {
        lock(&self.inner.state).sandboxes.keys().cloned().collect()
    }

    /// Makes a running container exit now with `code` (crash simulation).
    pub fn crash(&self, id: &str, code: i32) {
        self.inner.exit(id, code, 0);
    }

    /// Report the runtime's loss of a container as an unknown exit 137.
    pub fn lose_container_status(&self, id: &str) {
        self.inner.exit(id, 137, 0);
        if let Some(exit) = lock(&self.inner.state)
            .containers
            .get_mut(id)
            .and_then(|c| c.info.exit.as_mut())
        {
            crate::status::REASON_STATUS_UNKNOWN.clone_into(&mut exit.reason);
        }
    }

    /// Hold successful removal replies after the record disappears.
    pub fn delay_remove_replies(&self, delay: Duration) {
        lock(&self.inner.state).remove_reply_delay = delay;
    }

    /// Requests received, even when the runtime never launched a payload.
    pub fn start_requests(&self) -> Vec<String> {
        lock(&self.inner.state).start_requests.clone()
    }

    /// Lose one successful Create reply. A late Create remains invisible
    /// until the test completes it after an empty worker inventory.
    pub fn lose_create_reply(&self, name: &str, late: bool) {
        lock(&self.inner.state).lose_create_reply = Some((name.to_owned(), late));
    }

    /// Finish a Create whose caller already received a transport error.
    pub fn finish_late_create(&self) {
        let mut st = lock(&self.inner.state);
        if let Some(c) = st.pending_create.take() {
            RtInner::emit(
                &st,
                &c.info.pod_uid,
                &c.info.id,
                RuntimeEventKind::ResyncAll,
            );
            st.containers.insert(c.info.id.clone(), c);
        }
    }

    /// Delay the create reply after the Created record is visible.
    pub fn delay_successful_creates(&self, delay: Duration) {
        lock(&self.inner.state).successful_create_delay = delay;
    }

    /// Prevent further observations after the next failed removal until
    /// the test restores listings at the simulated process boundary.
    pub fn outage_on_failed_removal(&self) {
        lock(&self.inner.state).outage_on_failed_removal = true;
    }

    /// Hold failed creates before replying, with no runtime record.
    pub fn delay_failed_creates(&self, delay: Duration) {
        lock(&self.inner.state).failed_create_delay = delay;
    }

    /// Causes `id` to report `logs_drained = Some(false)` after exiting until
    /// [`Self::finish_log_drain`] is called (simulates runtime pipe drain after exit).
    pub fn hold_log_drain(&self, id: &str) {
        let mut st = lock(&self.inner.state);
        st.unknown_log_drain.remove(id);
        st.hold_log_drain.insert(id.to_owned());
        if let Some(c) = st.containers.get_mut(id) {
            c.info.logs_drained = Some(false);
        }
    }

    /// Causes `id` to report `logs_drained = None` (simulating a protocol v1 runtime peer
    /// that does not transmit pipe-drain completion).
    pub fn set_unknown_log_drain(&self, id: &str) {
        let mut st = lock(&self.inner.state);
        st.hold_log_drain.remove(id);
        st.unknown_log_drain.insert(id.to_owned());
        if let Some(c) = st.containers.get_mut(id) {
            c.info.logs_drained = None;
        }
    }

    /// Marks `id`'s output pipes fully drained (sets `logs_drained = Some(true)` if exited).
    pub fn finish_log_drain(&self, id: &str) {
        let mut st = lock(&self.inner.state);
        st.hold_log_drain.remove(id);
        st.unknown_log_drain.remove(id);
        if let Some(c) = st.containers.get_mut(id) {
            if c.info.state == ContainerRunState::Exited {
                c.info.logs_drained = Some(true);
            }
        }
    }

    /// Puts container `id` into the indeterminate
    /// [`ContainerRunState::Unknown`] state (CRI `CONTAINER_UNKNOWN`, e.g. a
    /// dead shim) with no exit record; `stop_container` leaves it there
    /// until [`Self::resolve_unknown`].
    pub fn set_unknown(&self, id: &str) {
        let mut st = lock(&self.inner.state);
        if let Some(c) = st.containers.get_mut(id) {
            c.info.state = ContainerRunState::Unknown;
            c.info.exit = None;
            if let Some(t) = c.exit_task.take() {
                t.abort();
            }
        }
    }

    /// Resolves an [`ContainerRunState::Unknown`] container `id` to a
    /// definite exit with `code`.
    pub fn resolve_unknown(&self, id: &str, code: i32) {
        self.inner.resolve_unknown(id, code);
    }

    /// F340-R4-12: when the kubelet stops [`ContainerRunState::Unknown`]
    /// container `id`, it exits with `code` at once (the stop returns after
    /// the exit is recorded): a clean exit seen right after the stop.
    pub fn exit_unknown_on_stop(&self, id: &str, code: i32) {
        lock(&self.inner.state)
            .unknown_stop_exits
            .insert(id.to_owned(), code);
    }

    fn remove_container_now(&self, id: &str) -> Result<Duration> {
        let mut st = lock(&self.inner.state);
        if let Some(n) = st.fail_removals.get_mut(id).filter(|n| **n > 0) {
            *n -= 1;
            RtInner::op(&mut st, format!("remove_failed {id}"));
            if core::mem::take(&mut st.outage_on_failed_removal) {
                st.fail_list_containers = u32::MAX;
            }
            drop(st);
            return Err(rt_err(format!("injected remove failure for {id}")));
        }
        if st.refuse_remove_running && st.containers.get(id).is_some_and(|c| c.info.is_running()) {
            RtInner::op(&mut st, format!("remove_refused {id}"));
            drop(st);
            return Err(rt_err(format!("container {id} is running; stop it first")));
        }
        if let Some(mut c) = st.containers.remove(id) {
            if let Some(t) = c.exit_task.take() {
                t.abort();
            }
            RtInner::op(
                &mut st,
                format!("remove {}#{}", c.info.name, c.info.attempt),
            );
            RtInner::emit(&st, &c.info.pod_uid, id, RuntimeEventKind::ContainerRemoved);
        }
        Ok(st.remove_reply_delay)
    }

    fn arm_exit(&self, id: &str, script: &ContainerScript, attempt: u32) -> Option<JoinHandle<()>> {
        let after = script.exit_after?;
        let code = script.code_for(attempt);
        let inner = Arc::clone(&self.inner);
        let id = id.to_owned();
        Some(tokio::spawn(async move {
            tokio::time::sleep(after).await;
            inner.exit(&id, code, 0);
        }))
    }
}

impl PodRuntime for FakeRuntime {
    fn create_sandbox(&self, cfg: &SandboxConfig) -> impl Future<Output = Result<()>> + Send {
        let now = self.inner.now_ns();
        let mut st = lock(&self.inner.state);
        if let Some(handler) = st.create_races.remove(&cfg.pod_uid) {
            RtInner::op(&mut st, format!("race_sandbox {}", cfg.pod_uid));
            let mut raced = cfg.clone();
            raced.runtime_handler = handler.clone().unwrap_or_default();
            if let Some((hp, hi, sp, hn)) = st.race_modes.remove(&cfg.pod_uid) {
                raced.host_pid = hp;
                raced.host_ipc = hi;
                raced.share_pid = sp;
                raced.host_network = hn;
            }
            st.sandboxes
                .entry(cfg.pod_uid.clone())
                .or_insert((raced, true, now, handler));
            let hook = lock(&self.inner.race_hooks).remove(&cfg.pod_uid);
            if let Some(hook) = hook {
                drop(st);
                hook();
                st = lock(&self.inner.state);
            }
        }
        RtInner::op(&mut st, format!("create_sandbox {}", cfg.pod_uid));
        st.sandbox_requests.insert(cfg.pod_uid.clone(), cfg.clone());
        let handler_ok = cfg.runtime_handler.is_empty()
            || st.runtime_handlers.contains_key(&cfg.runtime_handler);
        let userns_supported = if cfg.runtime_handler.is_empty() {
            st.user_namespaces
        } else {
            st.runtime_handlers
                .get(&cfg.runtime_handler)
                .copied()
                .unwrap_or(false)
        };
        let mapping_ok = cfg
            .user_namespace
            .as_ref()
            .is_none_or(crate::runtime::UserNamespaceMapping::is_valid)
            && (!cfg.user_namespace_required
                || cfg.user_namespace.is_some()
                || cfg.user_ns.is_some());
        let out = if st.reject_user_namespaces
            && (cfg.user_namespace_required
                || cfg.user_namespace.is_some()
                || cfg.user_ns.is_some())
        {
            Err(user_namespace_unsupported())
        } else if st.fail_sandbox > 0 {
            st.fail_sandbox -= 1;
            Err(rt_err("injected sandbox creation failure"))
        } else if !handler_ok {
            Err(err(
                ErrorKind::Unsupported,
                format!(
                    "runtime handler {:?} is not supported by this runtime",
                    cfg.runtime_handler
                ),
            ))
        } else if cfg.user_ns.is_some() && !userns_supported {
            Err(err(
                ErrorKind::Unsupported,
                format!(
                    "user namespaces are not supported by runtime handler {:?}",
                    cfg.runtime_handler
                ),
            ))
        } else if cfg.user_ns.is_some() && cfg.host_network {
            Err(err(
                ErrorKind::Invalid,
                "user namespaces are incompatible with hostNetwork",
            ))
        } else if cfg.user_ns.is_some() && (cfg.host_pid || cfg.host_ipc) {
            Err(err(
                ErrorKind::Invalid,
                "user namespaces are incompatible with hostPID / hostIPC",
            ))
        } else if cfg.host_pid && cfg.share_pid {
            Err(err(
                ErrorKind::Invalid,
                "shareProcessNamespace and hostPID cannot both be enabled",
            ))
        } else if let Some(u) = cfg.user_ns.filter(|u| {
            u.length == 0 || u.host_start == 0 || u.host_start.checked_add(u.length).is_none()
        }) {
            Err(err(
                ErrorKind::Invalid,
                format!("invalid user namespace mapping {u:?}"),
            ))
        } else if !mapping_ok {
            // The `SandboxConfig::user_namespace_required` contract: no
            // valid mapping, no sandbox (never the host user namespace).
            Err(err(
                ErrorKind::Config,
                format!(
                    "pod {}: hostUsers: false requires a valid user-namespace mapping",
                    cfg.pod_uid
                ),
            ))
        } else if let Err(e) = Self::pin_netns(&st, cfg) {
            // Never published: no sandbox without its pin.
            Err(e)
        } else {
            st.sandboxes
                .entry(cfg.pod_uid.clone())
                .and_modify(|s| s.1 = true)
                .or_insert_with(|| (cfg.clone(), true, now, Some(cfg.runtime_handler.clone())));
            Ok(())
        };
        let delay = st.create_sandbox_delay;
        if delay.is_some() {
            st.creates_in_flight += 1;
            st.max_creates_in_flight = st.max_creates_in_flight.max(st.creates_in_flight);
        }
        drop(st);
        // Created before the future is first polled: dropping it unpolled
        // still releases the in-flight count.
        let in_flight = delay.map(|_| CreateInFlight(Arc::clone(&self.inner)));
        async move {
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            drop(in_flight);
            out
        }
    }

    fn check_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        if (cfg.user_namespace_required || cfg.user_namespace.is_some())
            && lock(&self.inner.state).reject_user_namespaces
        {
            return Err(user_namespace_unsupported());
        }
        Ok(())
    }

    fn stop_sandbox(
        &self,
        pod_uid: &str,
        _grace: Duration,
    ) -> impl Future<Output = Result<()>> + Send {
        let running: Vec<String> = {
            let mut st = lock(&self.inner.state);
            RtInner::op(&mut st, format!("stop_sandbox {pod_uid}"));
            if let Some(n) = st.arm_fail_list_containers_on_stop.remove(pod_uid) {
                st.fail_list_containers = n;
            }
            if let Some(s) = st.sandboxes.get_mut(pod_uid) {
                s.1 = false;
            }
            Self::unpin_netns(&st, pod_uid);
            st.containers
                .values()
                .filter(|c| c.info.pod_uid == pod_uid && c.info.is_running())
                .map(|c| c.info.id.clone())
                .collect()
        };
        for id in running {
            self.inner.exit(&id, 137, 9);
        }
        let st = lock(&self.inner.state);
        RtInner::emit(&st, pod_uid, "", RuntimeEventKind::SandboxChanged);
        drop(st);
        ready(Ok(()))
    }

    fn remove_sandbox(&self, pod_uid: &str) -> impl Future<Output = Result<()>> + Send {
        ready(Self::remove_sandbox_now(&self.inner, pod_uid))
    }

    fn release_container_filesystems(
        &self,
        pod_uid: &str,
    ) -> impl Future<Output = Result<()>> + Send {
        let mut st = lock(&self.inner.state);
        RtInner::op(&mut st, format!("release_container_filesystems {pod_uid}"));
        drop(st);
        ready(Ok(()))
    }

    fn unstage_all_staging_mounts(&self) -> impl Future<Output = Result<()>> + Send {
        let mut st = lock(&self.inner.state);
        RtInner::op(&mut st, "unstage_all_staging_mounts".to_owned());
        drop(st);
        ready(Ok(()))
    }

    fn remove_sandbox_held(
        &self,
        pod_uid: &str,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        let delay = lock(&self.inner.state)
            .remove_sandbox_delay
            .get(pod_uid)
            .copied();
        let (immediate, rx) = match delay {
            None => {
                let r = Self::remove_sandbox_now(&self.inner, pod_uid);
                drop(hold);
                (Some(r), None)
            }
            Some(d) => {
                // Like `RtPodRuntime`: the removal job owns `hold` and runs
                // to completion even when the caller's future is dropped.
                let inner = Arc::clone(&self.inner);
                let uid = pod_uid.to_owned();
                let (tx, rx) = tokio::sync::oneshot::channel();
                drop(
                    std::thread::Builder::new()
                        .name("fake-rm-sandbox".to_owned())
                        .stack_size(512 * 1024)
                        .spawn(move || {
                            std::thread::sleep(d);
                            let r = Self::remove_sandbox_now(&inner, &uid);
                            drop(hold);
                            drop(tx.send(r));
                        }),
                );
                (None, Some(rx))
            }
        };
        async move {
            match (immediate, rx) {
                (Some(r), _) => r,
                (None, Some(rx)) => rx
                    .await
                    .unwrap_or_else(|_| Err(rt_err("sandbox removal job vanished"))),
                (None, None) => Err(rt_err("sandbox removal job vanished")),
            }
        }
    }

    fn list_sandboxes(&self) -> impl Future<Output = Result<Vec<SandboxInfo>>> + Send {
        let inner = Arc::clone(&self.inner);
        let delay = {
            let mut st = lock(&inner.state);
            st.list_sandboxes_started += 1;
            st.first_list_sandboxes_delay
        };
        let active = Arc::clone(&inner.active_list_sandboxes);
        async move {
            struct ActiveGuard(Arc<AtomicUsize>);
            impl Drop for ActiveGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            active.fetch_add(1, Ordering::AcqRel);
            let _guard = ActiveGuard(active);
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
                lock(&inner.state).first_list_sandboxes_delay = None;
            }
            let out = {
                let mut st = lock(&inner.state);
                if st.wedged {
                    None
                } else if st.unhealthy {
                    Some(Err(rt_err("runtime is down")))
                } else if st.fail_list_sandboxes > 0 {
                    st.fail_list_sandboxes -= 1;
                    RtInner::op(&mut st, "list_sandboxes_failed".to_owned());
                    Some(Err(rt_err("injected list_sandboxes failure")))
                } else {
                    Some(Ok(st
                        .sandboxes
                        .values()
                        .map(|(cfg, ready_, created, handler)| SandboxInfo {
                            pod_uid: cfg.pod_uid.clone(),
                            name: cfg.name.clone(),
                            namespace: cfg.namespace.clone(),
                            ready: *ready_,
                            created_ns: *created,
                            runtime_handler: handler.clone(),
                            user_namespace: if st.omit_user_namespace_in_list {
                                None
                            } else {
                                cfg.user_namespace.clone().or_else(|| {
                                    cfg.user_ns
                                        .map(crate::runtime::UserNsMapping::to_user_namespace)
                                })
                            },
                            user_ns: if st.omit_user_namespace_in_list {
                                None
                            } else {
                                cfg.user_ns.or_else(|| {
                                    cfg.user_namespace
                                        .as_ref()
                                        .and_then(crate::runtime::UserNamespaceMapping::to_user_ns)
                                })
                            },
                            host_pid: Some(cfg.host_pid),
                            host_ipc: Some(cfg.host_ipc),
                            share_pid: Some(cfg.share_pid),
                            host_network: (!st.unobserved_host_network.contains(&cfg.pod_uid))
                                .then_some(cfg.host_network),
                        })
                        .collect()))
                }
            };
            match out {
                Some(r) => r,
                // Wedged: never answers.
                None => core::future::pending().await,
            }
        }
    }

    fn pod_sandbox(
        &self,
        pod_uid: &str,
        _runtime_handler: &str,
    ) -> impl Future<Output = Result<Option<SandboxInfo>>> + Send {
        let mut st = lock(&self.inner.state);
        let out = if st.wedged {
            None
        } else if st.unhealthy {
            Some(Err(rt_err("runtime is down")))
        } else if st.fail_list_sandboxes > 0 {
            st.fail_list_sandboxes -= 1;
            RtInner::op(&mut st, "list_sandboxes_failed".to_owned());
            Some(Err(rt_err("injected list_sandboxes failure")))
        } else {
            Some(Ok(st.sandboxes.get(pod_uid).map(
                |(cfg, ready_, created, handler)| SandboxInfo {
                    pod_uid: cfg.pod_uid.clone(),
                    name: cfg.name.clone(),
                    namespace: cfg.namespace.clone(),
                    ready: *ready_,
                    created_ns: *created,
                    runtime_handler: handler.clone(),
                    user_namespace: cfg.user_namespace.clone().or_else(|| {
                        cfg.user_ns
                            .map(crate::runtime::UserNsMapping::to_user_namespace)
                    }),
                    user_ns: cfg.user_ns.or_else(|| {
                        cfg.user_namespace
                            .as_ref()
                            .and_then(crate::runtime::UserNamespaceMapping::to_user_ns)
                    }),
                    host_pid: Some(cfg.host_pid),
                    host_ipc: Some(cfg.host_ipc),
                    share_pid: Some(cfg.share_pid),
                    host_network: (!st.unobserved_host_network.contains(pod_uid))
                        .then_some(cfg.host_network),
                },
            )))
        };
        drop(st);
        async move {
            match out {
                Some(r) => r,
                // Wedged: never answers.
                None => core::future::pending().await,
            }
        }
    }

    fn create_container(&self, cfg: &ContainerConfig) -> impl Future<Output = Result<()>> + Send {
        let now = self.inner.now_ns();
        let mut st = lock(&self.inner.state);
        RtInner::op(&mut st, format!("create {}#{}", cfg.name, cfg.attempt));
        let script = st.scripts.get(&cfg.name).cloned().unwrap_or_default();
        let target_err = cfg.pid_target.as_deref().and_then(|target_id| {
            if !st.pid_target {
                return Some(err(
                    ErrorKind::Unsupported,
                    "pid_target is not supported by fake runtime",
                ));
            }
            if target_id == cfg.id {
                return Some(err(
                    ErrorKind::Invalid,
                    "pid_target cannot reference the container itself",
                ));
            }
            match st.containers.get(target_id) {
                Some(t) if t.info.pod_uid != cfg.pod_uid => Some(err(
                    ErrorKind::Invalid,
                    format!("pid_target {target_id} belongs to a different pod"),
                )),
                Some(t) if t.info.is_running() => None,
                Some(_) => Some(rt_err(format!(
                    "pid_target container {target_id} is not running"
                ))),
                None => Some(err(
                    ErrorKind::NotFound,
                    format!("pid_target container {target_id} not found"),
                )),
            }
        });
        let out = if script.create_error_echoes_auth {
            let a = cfg.pull_auth.clone().unwrap_or_default();
            Err(rt_err(format!(
                "pull access denied for {:?}: registry said password {:?} identity {:?} (Authorization: Basic dXNlcjp{})",
                cfg.image.image, a.password, a.identity_token, a.password
            )))
        } else if let Some(kind) = script.create_error {
            Err(err(
                kind,
                format!("injected {kind:?} create failure for {:?}", cfg.name),
            ))
        } else if script.fail_create {
            Err(rt_err(format!(
                "injected create failure for {:?}",
                cfg.name
            )))
        } else if let Some(e) = target_err {
            Err(e)
        } else if !st.sandboxes.get(&cfg.pod_uid).is_some_and(|s| s.1) {
            Err(rt_err(format!("sandbox {} not ready", cfg.pod_uid)))
        } else if st.containers.contains_key(&cfg.id) {
            Err(rt_err(format!("container {} already exists", cfg.id)))
        } else {
            st.containers.insert(
                cfg.id.clone(),
                FakeContainer {
                    info: ContainerInfo {
                        id: cfg.id.clone(),
                        pod_uid: cfg.pod_uid.clone(),
                        name: cfg.name.clone(),
                        attempt: parse_attempt(&cfg.id),
                        state: ContainerRunState::Created,
                        created_ns: now,
                        started_ns: 0,
                        exit: None,
                        logs_drained: Some(false),
                    },
                    cfg: cfg.clone(),
                    exit_task: None,
                },
            );
            if st
                .lose_create_reply
                .as_ref()
                .is_some_and(|(name, _)| *name == cfg.name)
            {
                if let Some((_, true)) = st.lose_create_reply.take() {
                    st.pending_create = st.containers.remove(&cfg.id);
                }
                st.lost_create_id = Some(cfg.id.clone());
                RtInner::op(
                    &mut st,
                    format!("create_reply_lost {}#{}", cfg.name, cfg.attempt),
                );
                Err(rt_err("injected lost Create reply"))
            } else {
                Ok(())
            }
        };
        let delay = if out.is_err() {
            st.failed_create_delay
        } else {
            st.successful_create_delay
        };
        drop(st);
        async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            out
        }
    }

    fn start_container(&self, id: &str) -> impl Future<Output = Result<()>> + Send {
        let now = self.inner.now_ns();
        let mut st = lock(&self.inner.state);
        st.start_requests.push(id.to_owned());
        let name_of = st.containers.get(id).map(|c| c.info.name.clone());
        if let Some(name) = name_of {
            if let Some(n) = st.fail_starts.get_mut(&name).filter(|n| **n > 0) {
                *n -= 1;
                RtInner::op(&mut st, format!("start_failed {name}"));
                drop(st);
                return ready(Err(rt_err(format!("injected start failure for {name:?}"))));
            }
            if let Some(n) = st.rolled_back_starts.get_mut(&name).filter(|n| **n > 0) {
                *n -= 1;
                RtInner::op(&mut st, format!("start_rolled_back {name}"));
                if let Some(c) = st
                    .containers
                    .get_mut(id)
                    .filter(|c| c.info.state == ContainerRunState::Created)
                {
                    c.info.state = ContainerRunState::Exited;
                    c.info.logs_drained = Some(true);
                    c.info.exit = Some(ContainerExit {
                        code: 128,
                        signal: 0,
                        // As the rt adapter renders it (F340-R4-9).
                        reason: "StartError".to_owned(),
                        finished_ns: now,
                    });
                    let uid = c.info.pod_uid.clone();
                    RtInner::emit(&st, &uid, id, RuntimeEventKind::ContainerExited);
                }
                drop(st);
                return ready(Err(rt_err(format!("launch failed for {name:?}"))));
            }
            if let Some(n) = st.devcg_refusals.get_mut(&name).filter(|n| **n > 0) {
                *n -= 1;
                RtInner::op(&mut st, format!("start_failed {name}"));
                drop(st);
                return ready(Err(err(
                    ErrorKind::DeviceCgroupUnavailable,
                    "rustkube-rt start container: mount /dev/fake: device access needs the \
                     device cgroup, which is not attached; refusing"
                        .to_owned(),
                )));
            }
        }
        let pid_target_check = st.containers.get(id).and_then(|c| {
            let target_id = c.cfg.pid_target.as_deref()?;
            match st.containers.get(target_id) {
                Some(t) if t.info.pod_uid == c.info.pod_uid && t.info.is_running() => None,
                Some(_) => Some(rt_err(format!(
                    "pid_target container {target_id} is not running"
                ))),
                None => Some(err(
                    ErrorKind::NotFound,
                    format!("pid_target container {target_id} not found"),
                )),
            }
        });
        if let Some(e) = pid_target_check {
            drop(st);
            return ready(Err(e));
        }
        let out = match st.containers.get_mut(id) {
            Some(c) if c.info.state == ContainerRunState::Created => {
                c.info.state = ContainerRunState::Running;
                c.info.started_ns = now;
                let (uid, name, attempt) =
                    (c.info.pod_uid.clone(), c.info.name.clone(), c.info.attempt);
                RtInner::op(&mut st, format!("start {name}#{attempt}"));
                RtInner::emit(&st, &uid, id, RuntimeEventKind::ContainerStarted);
                let script = st.scripts.get(&name).cloned().unwrap_or_default();
                drop(st);
                let task = self.arm_exit(id, &script, attempt);
                let mut st = lock(&self.inner.state);
                if let Some(c) = st.containers.get_mut(id) {
                    c.exit_task = task;
                }
                if let Some(n) = st
                    .exit_before_lost_start_replies
                    .get_mut(&name)
                    .filter(|n| **n > 0)
                {
                    *n -= 1;
                    RtInner::op(&mut st, format!("start_reply_lost {name}#{attempt}"));
                    st.fail_list_containers += st.list_outage_after_lost_start;
                    drop(st);
                    self.inner.exit(id, script.code_for(attempt), 0);
                    return ready(Err(err(
                        ErrorKind::Timeout,
                        format!("injected lost start reply for {name:?}"),
                    )));
                }
                if let Some(n) = st.lose_start_replies.get_mut(&name).filter(|n| **n > 0) {
                    *n -= 1;
                    RtInner::op(&mut st, format!("start_reply_lost {name}#{attempt}"));
                    st.fail_list_containers += st.list_outage_after_lost_start;
                    drop(st);
                    return ready(Err(err(
                        ErrorKind::Timeout,
                        format!("injected lost start reply for {name:?}"),
                    )));
                }
                if let Some(n) = st
                    .exit_after_start_replies
                    .get_mut(&name)
                    .filter(|n| **n > 0)
                {
                    *n -= 1;
                    drop(st);
                    self.inner.exit(id, script.code_for(attempt), 0);
                }
                return ready(Ok(()));
            }
            Some(_) => Err(rt_err(format!("container {id} is not in Created state"))),
            None => Err(rt_err(format!("container {id} not found"))),
        };
        drop(st);
        ready(out)
    }

    fn stop_container(&self, id: &str, grace: Duration) -> impl Future<Output = Result<()>> + Send {
        let inner = Arc::clone(&self.inner);
        let id = id.to_owned();
        async move {
            let script = {
                let mut st = lock(&inner.state);
                let Some(c) = st.containers.get(&id) else {
                    return Ok(());
                };
                if c.info.state == ContainerRunState::Unknown {
                    let op = format!("stop_unknown {}#{}", c.info.name, c.info.attempt);
                    RtInner::op(&mut st, op);
                    let exit = st.unknown_stop_exits.remove(&id);
                    drop(st);
                    if let Some(code) = exit {
                        inner.resolve_unknown(&id, code);
                    }
                    return Ok(());
                }
                if c.info.state == ContainerRunState::Exited && st.reject_stop_exited {
                    let op = format!("stop_exited {}#{}", c.info.name, c.info.attempt);
                    RtInner::op(&mut st, op);
                    return Err(rt_err(format!("container {id} already exited")));
                }
                if c.info.state != ContainerRunState::Running {
                    return Ok(());
                }
                let name = c.info.name.clone();
                let attempt = c.info.attempt;
                RtInner::op(
                    &mut st,
                    format!("stop {name}#{attempt} grace={}s", grace.as_secs()),
                );
                if let Some(n) = st.fail_stops.get_mut(&name).filter(|n| **n > 0) {
                    *n -= 1;
                    RtInner::op(&mut st, format!("stop_failed {name}#{attempt}"));
                    return Err(rt_err(format!("container {id} still running after stop")));
                }
                st.scripts.get(&name).cloned().unwrap_or_default()
            };
            match script.sigterm_exit_after {
                Some(d) if d < grace => {
                    if !d.is_zero() {
                        tokio::time::sleep(d).await;
                    }
                    inner.exit(&id, script.sigterm_exit_code, 15);
                }
                _ => {
                    tokio::time::sleep(grace).await;
                    {
                        let mut st = lock(&inner.state);
                        if st.containers.get(&id).is_some_and(|c| c.info.is_running()) {
                            RtInner::op(&mut st, format!("sigkill {id}"));
                        }
                    }
                    inner.exit(&id, 137, 9);
                }
            }
            Ok(())
        }
    }

    fn supports_resource_update(&self) -> bool {
        lock(&self.inner.state).resource_update
    }

    fn supports_user_namespaces(&self) -> bool {
        lock(&self.inner.state).user_namespaces
    }

    fn supports_runtime_handler(&self, runtime_handler: &str) -> bool {
        runtime_handler.is_empty()
            || lock(&self.inner.state)
                .runtime_handlers
                .contains_key(runtime_handler)
    }

    fn supports_recursive_read_only_for_handler(&self, runtime_handler: &str) -> bool {
        runtime_handler.is_empty() && lock(&self.inner.state).recursive_read_only
    }

    fn runtime_handler_names(&self) -> Vec<String> {
        core::iter::once(String::new())
            .chain(lock(&self.inner.state).runtime_handlers.keys().cloned())
            .collect()
    }

    fn supports_user_namespaces_for_handler(&self, runtime_handler: &str) -> bool {
        let st = lock(&self.inner.state);
        if runtime_handler.is_empty() {
            st.user_namespaces
        } else {
            st.runtime_handlers
                .get(runtime_handler)
                .copied()
                .unwrap_or(false)
        }
    }

    fn supports_seccomp_profile(&self, profile: &crate::runtime::SeccompProfile) -> bool {
        let st = lock(&self.inner.state);
        match profile {
            crate::runtime::SeccompProfile::Unconfined => true,
            crate::runtime::SeccompProfile::RuntimeDefault => st.seccomp_runtime_default,
            crate::runtime::SeccompProfile::Localhost(_) => st.seccomp_localhost,
        }
    }

    fn device_mappings_support(&self) -> impl Future<Output = Option<bool>> + Send {
        ready(Some(lock(&self.inner.state).device_mappings))
    }

    fn reclaim_rootfs_cache(&self) -> impl Future<Output = Result<usize>> + Send {
        lock(&self.inner.state).rootfs_cache_reclaims += 1;
        ready(Ok(1))
    }

    fn supports_pid_target(&self) -> bool {
        lock(&self.inner.state).pid_target
    }

    fn supports_apparmor_profile(&self, profile: &crate::runtime::AppArmorProfile) -> bool {
        use crate::runtime::AppArmorProfile as P;
        matches!(profile, P::Unset | P::Unconfined)
            || lock(&self.inner.state).localhost_apparmor.is_some()
    }

    fn device_cgroup_support(&self) -> impl Future<Output = Option<bool>> + Send {
        ready(lock(&self.inner.state).device_cgroup)
    }

    fn supplemental_groups_policy_support(&self) -> impl Future<Output = Option<bool>> + Send {
        ready(lock(&self.inner.state).supplemental_groups_policy)
    }

    fn localhost_apparmor_support(
        &self,
    ) -> impl Future<Output = crate::runtime::LocalhostAppArmorSupport> + Send {
        ready(
            lock(&self.inner.state)
                .localhost_apparmor
                .clone()
                .unwrap_or(crate::runtime::LocalhostAppArmorSupport::Applies),
        )
    }

    fn apparmor_confinement(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<crate::runtime::AppArmorConfinement>> + Send {
        use crate::runtime::{AppArmorConfinement as C, AppArmorProfile as P};
        let mut st = lock(&self.inner.state);
        let r = if st.localhost_apparmor.is_none() {
            Ok(C::NotReported)
        } else if st.fail_apparmor_label_reads > 0 {
            st.fail_apparmor_label_reads -= 1;
            Err(rt_err(format!(
                "read AppArmor label of {id}: injected failure"
            )))
        } else {
            match st.containers.get(id) {
                Some(c) if c.info.state == ContainerRunState::Running => Ok(C::Label(
                    st.apparmor_labels.get(id).cloned().unwrap_or_else(|| {
                        match &c.cfg.security.apparmor_profile {
                            P::Localhost(n) => format!("{n} (enforce)"),
                            _ => "unconfined".to_owned(),
                        }
                    }),
                )),
                _ => Err(err(
                    ErrorKind::NotFound,
                    format!("container {id} not running"),
                )),
            }
        };
        ready(r)
    }

    fn update_container_resources(
        &self,
        id: &str,
        limits: &crate::runtime::ResourceLimits,
    ) -> impl Future<Output = Result<()>> + Send {
        let inner = Arc::clone(&self.inner);
        let id = id.to_owned();
        let limits = *limits;
        async move {
            let barrier = {
                let mut st = lock(&inner.state);
                let name = st.containers.get(&id).map(|c| c.info.name.clone());
                name.and_then(|n| st.update_barriers.remove(&n))
            };
            if let Some((entered, release)) = barrier {
                entered.notify_one();
                release.notified().await;
            }
            let mut st = lock(&inner.state);
            match st
                .containers
                .get(&id)
                .map(|c| (c.info.clone(), c.info.is_running()))
            {
                None => Err(rt_err(format!("container {id} not found"))),
                Some((_, false)) => Err(rt_err(format!("container {id} is not running"))),
                Some((info, true)) => {
                    let (name, attempt) = (info.name, info.attempt);
                    RtInner::op(
                        &mut st,
                        format!(
                            "update {name}#{attempt} memory={} cpu={}/{} shares={}",
                            limits.memory_max,
                            limits.cpu_quota_us,
                            limits.cpu_period_us,
                            limits.cpu_shares
                        ),
                    );
                    if let Some(n) = st.fail_updates.get_mut(&name).filter(|n| **n > 0) {
                        *n -= 1;
                        Err(err(
                            ErrorKind::Invalid,
                            format!(
                                "attempting to set container {name} memory limit below current usage"
                            ),
                        ))
                    } else if let Some(n) =
                        st.fail_updates_partial.get_mut(&name).filter(|n| **n > 0)
                    {
                        *n -= 1;
                        if let Some(c) = st.containers.get_mut(&id) {
                            // Simulates memory.max written before cpu.max fails.
                            c.cfg.resources.memory_max = limits.memory_max;
                        }
                        Err(rt_err(format!(
                            "partial cgroup update for {name}: cpu.max write failed after memory.max"
                        )))
                    } else {
                        if let Some(c) = st.containers.get_mut(&id) {
                            c.cfg.resources = limits;
                        }
                        Ok(())
                    }
                }
            }
        }
    }

    fn update_pod_resources(
        &self,
        pod_uid: &str,
        limits: &crate::runtime::ResourceLimits,
    ) -> impl Future<Output = Result<()>> + Send {
        let mut st = lock(&self.inner.state);
        let out = if st.fail_pod_updates > 0 {
            st.fail_pod_updates -= 1;
            Err(rt_err("injected pod cgroup update failure"))
        } else if !st.sandboxes.contains_key(pod_uid) {
            Err(rt_err(format!("sandbox {pod_uid} not found")))
        } else {
            RtInner::op(
                &mut st,
                format!(
                    "update-pod {pod_uid} memory={} cpu={}/{} shares={}",
                    limits.memory_max, limits.cpu_quota_us, limits.cpu_period_us, limits.cpu_shares
                ),
            );
            st.pod_resources.insert(pod_uid.to_owned(), *limits);
            Ok(())
        };
        drop(st);
        core::future::ready(out)
    }

    fn remove_container(&self, id: &str) -> impl Future<Output = Result<()>> + Send {
        let result = self.remove_container_now(id);
        async move {
            let delay = result?;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Ok(())
        }
    }

    fn list_containers(
        &self,
        pod_uid: Option<&str>,
    ) -> impl Future<Output = Result<Vec<ContainerInfo>>> + Send {
        let (delay, out) = self.list_containers_now(pod_uid);
        async move {
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            out
        }
    }

    fn exec_sync(
        &self,
        id: &str,
        cmd: &[String],
        timeout: Duration,
    ) -> impl Future<Output = Result<ExecResult>> + Send {
        let inner = Arc::clone(&self.inner);
        let id = id.to_owned();
        let cmd = cmd.to_vec();
        async move {
            let handler = {
                let mut st = lock(&inner.state);
                let Some(c) = st.containers.get(&id) else {
                    return Err(rt_err(format!("container {id} not found")));
                };
                if !c.info.is_running() {
                    return Err(rt_err(format!("container {id} is not running")));
                }
                let name = c.info.name.clone();
                RtInner::op(&mut st, format!("exec {name} {}", cmd.join(" ")));
                st.scripts.get(&name).and_then(|s| s.exec.clone())
            };
            let (delay, code, output) =
                handler.map_or((Duration::ZERO, 0, String::new()), |h| h(&cmd));
            if delay >= timeout {
                tokio::time::sleep(timeout).await;
                return Ok(ExecResult {
                    exit_code: -1,
                    output: Vec::new(),
                    timed_out: true,
                });
            }
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Ok(ExecResult {
                exit_code: code,
                output: output.into_bytes(),
                timed_out: false,
            })
        }
    }

    fn list_leaked_pod_uids(&self) -> impl Future<Output = Result<LeakedRootfsInventory>> + Send {
        let inner = Arc::clone(&self.inner);
        async move {
            let barrier = lock(&inner.state).list_leaked_barrier.take();
            if let Some((entered, release)) = barrier {
                entered.notify_one();
                release.notified().await;
            }
            let (pod_uids, unreadable_markers) = {
                let mut st = lock(&inner.state);
                if st.fail_leaked_listing > 0 {
                    st.fail_leaked_listing -= 1;
                    return Err(rt_err(
                        "list container rootfs: input/output error (injected)",
                    ));
                }
                (st.leaked.iter().cloned().collect(), st.unreadable_markers)
            };
            Ok(LeakedRootfsInventory {
                pod_uids,
                unreadable_markers,
            })
        }
    }

    /// The on-host inventory of a dead runtime: every sandbox still held.
    fn list_offline_pod_uids(&self) -> impl Future<Output = Result<Vec<String>>> + Send {
        ready(Ok(self.sandbox_uids()))
    }

    /// Kills the pod's running containers without the runtime (like a
    /// `cgroup.kill` of its pod cgroup).
    fn kill_pod_offline(
        &self,
        pod_uid: &str,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        drop(hold);
        let running: Vec<String> = {
            let mut st = lock(&self.inner.state);
            RtInner::op(&mut st, format!("kill_pod_offline {pod_uid}"));
            st.containers
                .values()
                .filter(|c| c.info.pod_uid == pod_uid && c.info.is_running())
                .map(|c| c.info.id.clone())
                .collect()
        };
        for id in running {
            self.inner.exit(&id, 137, 9);
        }
        ready(Ok(()))
    }

    /// Releases the pod's sandbox state (netns pins, rootfs, pod cgroup)
    /// without the runtime.
    fn release_pod_offline(
        &self,
        pod_uid: &str,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        drop(hold);
        let mut st = lock(&self.inner.state);
        RtInner::op(&mut st, format!("release_pod_offline {pod_uid}"));
        if st
            .containers
            .values()
            .any(|c| c.info.pod_uid == pod_uid && c.info.is_running())
        {
            drop(st);
            return ready(Err(rt_err(format!(
                "pod {pod_uid} still has running processes"
            ))));
        }
        st.sandboxes.remove(pod_uid);
        st.unobserved_host_network.remove(pod_uid);
        Self::unpin_netns(&st, pod_uid);
        st.leaked.remove(pod_uid);
        let ids: Vec<String> = st
            .containers
            .values()
            .filter(|c| c.info.pod_uid == pod_uid)
            .map(|c| c.info.id.clone())
            .collect();
        for id in ids {
            if let Some(mut c) = st.containers.remove(&id) {
                if let Some(t) = c.exit_task.take() {
                    t.abort();
                }
            }
        }
        drop(st);
        ready(Ok(()))
    }

    /// The recorded network mode of a held sandbox — on-host state, so it
    /// answers while the runtime is unhealthy too. A missing (already removed)
    /// sandbox reports [`SandboxNetworkMode::Unknown`], never `Pod`.
    fn sandbox_network_mode(
        &self,
        pod_uid: &str,
    ) -> impl Future<Output = Result<SandboxNetworkMode>> + Send {
        let mode = match lock(&self.inner.state).sandboxes.get(pod_uid) {
            Some((cfg, ..)) if cfg.host_network => SandboxNetworkMode::Host,
            Some(_) => SandboxNetworkMode::Pod,
            None => SandboxNetworkMode::Unknown,
        };
        ready(Ok(mode))
    }

    fn sandbox_ips(
        &self,
        pod_uid: &str,
    ) -> impl Future<Output = Result<Option<Vec<String>>>> + Send {
        let st = lock(&self.inner.state);
        let out = match &st.managed_ips {
            None => Ok(None),
            Some(_) if !st.sandboxes.contains_key(pod_uid) => Err(err(
                ErrorKind::NotFound,
                format!("sandbox {pod_uid} not found"),
            )),
            Some(ips) => Ok(Some(ips.clone())),
        };
        drop(st);
        ready(out)
    }

    /// Each call replaces the previous subscriber (a restarted kubelet re-subscribes).
    fn take_events(&self) -> Option<mpsc::Receiver<RuntimeEvent>> {
        let (tx, rx) = mpsc::channel(1024);
        lock(&self.inner.state).events = Some(tx);
        Some(rx)
    }

    /// `<root>/<uid>/net` under [`FakeRuntime::pin_netns_under`] (empty —
    /// refused by `ADD` — for a uid that is not one path component); else
    /// the `rustkube-rt` default layout.
    fn sandbox_netns(&self, pod_uid: &str) -> PathBuf {
        match Self::netns_pin(&lock(&self.inner.state), pod_uid) {
            Ok(Some(pin)) => pin,
            Ok(None) => PathBuf::from(crate::runtime::DEFAULT_RUN_DIR)
                .join("sandboxes")
                .join(pod_uid)
                .join("net"),
            Err(_) => PathBuf::new(),
        }
    }
}

// ============================================================================
// FakeImages / FakeVolumes / FakeNetwork
// ============================================================================

/// Fake [`ImageService`].
///
/// Credential ids are `cred-<fnv1a64(secret)>`; a pod's pull secrets are
/// merged in order so only the **last** one is presented (the effective
/// credential). A private image (see [`Self::make_private`]) only pulls when
/// that effective credential is its secret and records it (pull provenance).
#[derive(Debug, Default)]
pub struct FakeImages {
    present: Mutex<BTreeMap<String, ImageRef>>,
    failures: Mutex<HashMap<String, u32>>,
    pulls: Mutex<Vec<String>>,
    private: Mutex<HashMap<String, String>>,
    delays: Mutex<HashMap<String, Duration>>,
    reclaimed: Mutex<Vec<String>>,
}

impl FakeImages {
    /// Synthetic image metadata for `image`.
    #[must_use]
    pub fn image_ref(image: &str) -> ImageRef {
        let h = fnv1a64(&[image.as_bytes()]);
        let repo = image.split(['@', ':']).next().unwrap_or(image);
        ImageRef {
            image: image.to_owned(),
            image_id: format!("{repo}@sha256:{h:016x}{h:016x}{h:016x}{h:016x}"),
            entrypoint: vec!["/bin/entry".to_owned()],
            cmd: vec!["serve".to_owned()],
            env: vec![
                "PATH=/usr/local/bin:/usr/bin:/bin".to_owned(),
                format!("IMAGE={image}"),
            ],
            working_dir: "/".to_owned(),
            user: String::new(),
            stop_signal: None,
            access: ImageAccess::Public,
            // Shaped like a real store layer (`layers/sha256/<diff_id>/rootfs`).
            layers: vec![PathBuf::from(format!(
                "/fake/images/layers/sha256/{h:016x}{h:016x}{h:016x}{h:016x}/rootfs"
            ))],
        }
    }

    /// The credential id a pull secret maps to.
    #[must_use]
    pub fn credential_id(secret: &[u8]) -> String {
        format!("cred-{:016x}", fnv1a64(&[secret]))
    }

    /// Marks `image` as already present (pulled anonymously).
    pub fn preload(&self, image: &str) {
        lock(&self.present).insert(image.to_owned(), Self::image_ref(image));
    }

    /// Marks `image` present with a custom image config (e.g. `USER`).
    pub fn preload_ref(&self, r: ImageRef) {
        lock(&self.present).insert(r.image.clone(), r);
    }

    /// Makes `image` private: pulls need the pull secret `secret`. If the
    /// image is already present it is re-labelled as pulled with that secret.
    pub fn make_private(&self, image: &str, secret: &[u8]) {
        let id = Self::credential_id(secret);
        if let Some(r) = lock(&self.present).get_mut(image) {
            r.access = ImageAccess::Credentials(vec![id.clone()]);
        }
        lock(&self.private).insert(image.to_owned(), id);
    }

    /// Delays every pull of `image` by `d` (tokio time).
    pub fn delay_pulls(&self, image: &str, d: Duration) {
        lock(&self.delays).insert(image.to_owned(), d);
    }

    /// Fails the next `n` pulls of `image` (`u32::MAX` = forever).
    pub fn fail_pulls(&self, image: &str, n: u32) {
        lock(&self.failures).insert(image.to_owned(), n);
    }

    /// Images pulled so far (in order).
    #[must_use]
    pub fn pulls(&self) -> Vec<String> {
        lock(&self.pulls).clone()
    }

    /// Unused images reclaimed by eviction disk GC so far.
    #[must_use]
    pub fn reclaimed(&self) -> Vec<String> {
        lock(&self.reclaimed).clone()
    }

    fn pull_now(&self, image: &str, ids: &[String]) -> Result<ImageRef> {
        let fail = {
            let mut f = lock(&self.failures);
            match f.get_mut(image) {
                Some(n) if *n > 0 => {
                    if *n != u32::MAX {
                        *n -= 1;
                    }
                    true
                }
                _ => false,
            }
        };
        if fail {
            return Err(err(
                ErrorKind::Image,
                format!("failed to pull and unpack image {image:?}: not found"),
            ));
        }
        let needed = lock(&self.private).get(image).cloned();
        if let Some(id) = &needed {
            if !ids.contains(id) {
                return Err(err(
                    ErrorKind::Image,
                    format!("failed to pull image {image:?}: pull access denied"),
                ));
            }
        }
        let mut r = Self::image_ref(image);
        r.access = match needed {
            Some(id) => ImageAccess::Credentials(vec![id]),
            None if ids.is_empty() => ImageAccess::Public,
            None => ImageAccess::Credentials(ids.to_vec()),
        };
        let mut present = lock(&self.present);
        if let Some(prev) = present.get(image) {
            r.user.clone_from(&prev.user);
        }
        present.insert(image.to_owned(), r.clone());
        Ok(r)
    }
}

impl ImageService for FakeImages {
    fn image_status(&self, image: &str) -> impl Future<Output = Result<Option<ImageRef>>> + Send {
        ready(Ok(lock(&self.present).get(image).cloned()))
    }

    /// Like the production adapter, only the **effective** credential is
    /// presented: Secrets are merged in order and the last one wins.
    fn credential_ids(&self, _image: &str, pull_secrets: &[Vec<u8>]) -> Vec<String> {
        pull_secrets
            .last()
            .map(|s| vec![Self::credential_id(s)])
            .unwrap_or_default()
    }

    /// The effective (last) Secret as the credential: username
    /// [`Self::credential_id`] of it, password the Secret payload.
    fn registry_auth(&self, _image: &str, pull_secrets: &[Vec<u8>]) -> Option<RegistryAuth> {
        pull_secrets.last().map(|s| RegistryAuth {
            username: Self::credential_id(s),
            password: String::from_utf8_lossy(s).into_owned(),
            auth: String::new(),
            server_address: String::new(),
            identity_token: String::new(),
            registry_token: String::new(),
        })
    }

    fn pull_image(
        &self,
        image: &str,
        pull_secrets: &[Vec<u8>],
    ) -> impl Future<Output = Result<ImageRef>> + Send {
        lock(&self.pulls).push(image.to_owned());
        let ids = self.credential_ids(image, pull_secrets);
        let delay = lock(&self.delays).get(image).copied();
        let image = image.to_owned();
        async move {
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            self.pull_now(&image, &ids)
        }
    }

    fn reclaim_unused(
        &self,
        in_use: &HashSet<String>,
    ) -> impl Future<Output = Result<usize>> + Send {
        let mut present = lock(&self.present);
        let unused: Vec<String> = present
            .iter()
            .filter(|(k, v)| {
                !in_use.contains(k.as_str())
                    && !in_use.contains(v.image.as_str())
                    && !in_use.contains(v.image_id.as_str())
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in &unused {
            present.remove(k);
        }
        drop(present);
        let count = unused.len();
        if count > 0 {
            lock(&self.reclaimed).extend(unused);
        }
        ready(Ok(count))
    }
}

/// Fake [`VolumeManager`].
#[derive(Debug, Default)]
pub struct FakeVolumes {
    active: Mutex<BTreeMap<String, Vec<VolumePlan>>>,
    teardowns: Mutex<Vec<String>>,
    fail_setups: Mutex<u32>,
    /// [`Self::block_setups`]: whether setups wait, and how many wait now.
    setup_gate: Mutex<(bool, u32)>,
    setup_gate_cv: std::sync::Condvar,
    fail_teardowns: Mutex<u32>,
    setups: Mutex<HashMap<String, u32>>,
    teardown_delay: Mutex<Duration>,
    /// Per-pod extra teardown delay (real time, blocking-pool thread).
    teardown_delay_of: Mutex<HashMap<String, Duration>>,
    /// Pods whose teardown keeps failing until healed.
    failing_teardowns: Mutex<BTreeSet<String>>,
    /// Remaining injected `list_pods` failures.
    fail_list_pods: Mutex<u32>,
    /// Pods whose memory-backed volumes were released (in order).
    memory_releases: Mutex<Vec<String>>,
    /// The trusted memory `emptyDir` names each release received (latest
    /// per pod UID).
    memory_release_trusted: Mutex<BTreeMap<String, BTreeSet<String>>>,
    /// Termination-message files `(pod_uid, file)` → contents (what the
    /// container "wrote").
    termination_logs: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    /// [`VolumeManager::write_termination_source`] records (they survive a
    /// simulated kubelet restart, like the host manager's files).
    termination_sources: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    /// [`Self::with_termination_log_mounts`]: hand out a (synthetic) pinned
    /// handle so the container config carries the termination-message mount.
    termination_log_mounts: Mutex<bool>,
    /// [`Self::with_pinned_host_paths`]: `hostPath` volumes get a real
    /// pinned `O_PATH` handle on their (existing) host path.
    pin_host_paths: Mutex<bool>,
    /// Recorded `image` volumes by pod UID (like the host manager's
    /// records: written by setup, kept across a simulated kubelet restart,
    /// dropped by teardown).
    image_records: Mutex<BTreeMap<String, BTreeMap<String, crate::volumes::ImageVolume>>>,
    /// Weak refs to `VolumeHandle`s returned by [`VolumeManager::setup`] per
    /// pod UID, inspected when [`VolumeManager::teardown`] runs.
    #[cfg(target_os = "linux")]
    issued_handles: Mutex<BTreeMap<String, Vec<std::sync::Weak<std::os::fd::OwnedFd>>>>,
    #[cfg(not(target_os = "linux"))]
    issued_handles: Mutex<BTreeMap<String, Vec<std::sync::Weak<PathBuf>>>>,
    /// Number of issued `VolumeHandle`s still alive when
    /// [`VolumeManager::teardown`] ran for each pod UID.
    live_handles_at_teardown: Mutex<BTreeMap<String, usize>>,
    /// `(pod uid, volume name)` of every CSI volume set up and not torn
    /// down (like the host's publications: kept across a simulated kubelet
    /// restart).
    csi_published: Mutex<BTreeSet<(String, String)>>,
    /// [`VolumeManager::refresh_csi`] calls per pod UID: the CSI plans of
    /// each call.
    csi_refreshes: Mutex<BTreeMap<String, Vec<Vec<VolumePlan>>>>,
    /// [`VolumeManager::hold_csi_targets`] calls per pod UID (PR52-A2-04-R4-01/02).
    csi_held_targets: Mutex<BTreeMap<String, Vec<BTreeSet<String>>>>,
    /// Every setup with a CSI plan fails (a held CSI publication) while set.
    fail_csi_setups: Mutex<bool>,
    /// Every setup with a `hostPath` plan fails (its source directory is
    /// gone) while set.
    fail_host_path_setups: Mutex<bool>,
}

impl FakeVolumes {
    /// Plans of an active pod.
    #[must_use]
    pub fn plans(&self, pod_uid: &str) -> Option<Vec<VolumePlan>> {
        lock(&self.active).get(pod_uid).cloned()
    }

    /// Pods torn down (in order).
    #[must_use]
    pub fn teardowns(&self) -> Vec<String> {
        lock(&self.teardowns).clone()
    }

    /// Pods whose memory-backed volumes were released (in order), see
    /// [`VolumeManager::release_memory_volumes`].
    #[must_use]
    pub fn memory_releases(&self) -> Vec<String> {
        lock(&self.memory_releases).clone()
    }

    /// The `trusted_memory_empty_dirs` the latest
    /// [`VolumeManager::release_memory_volumes`] of `pod_uid` received
    /// (`None`: never released).
    #[must_use]
    pub fn memory_release_trusted(&self, pod_uid: &str) -> Option<BTreeSet<String>> {
        lock(&self.memory_release_trusted).get(pod_uid).cloned()
    }

    /// Termination-message files created so far (`(pod_uid, file)`, sorted).
    #[must_use]
    pub fn termination_logs(&self) -> Vec<(String, String)> {
        lock(&self.termination_logs).keys().cloned().collect()
    }

    /// Simulates the container writing `data` to its termination-message
    /// file `file` (see [`crate::termination::file_name`]).
    pub fn write_termination_log(&self, pod_uid: &str, file: &str, data: &[u8]) {
        lock(&self.termination_logs).insert((pod_uid.to_owned(), file.to_owned()), data.to_vec());
    }

    /// Makes [`VolumeManager::create_termination_log`] return a host path
    /// with a synthetic pinned handle (`/dev/null`), so container configs
    /// carry the termination-message bind mount.
    pub fn with_termination_log_mounts(&self) {
        *lock(&self.termination_log_mounts) = true;
    }

    /// Makes `setup` pin every existing `hostPath` volume root (`O_PATH`),
    /// like the host manager, so mounts of it resolve real host files.
    pub fn with_pinned_host_paths(&self) {
        *lock(&self.pin_host_paths) = true;
    }

    /// Fails the next `n` setups.
    pub fn fail_setups(&self, n: u32) {
        *lock(&self.fail_setups) = n;
    }

    /// F340-R5-4: while `block` is set, every setup waits (its
    /// blocking-pool thread parked) before doing anything; clearing it lets
    /// the waiting setups go on. Clear it before the test's runtime ends.
    pub fn block_setups(&self, block: bool) {
        lock(&self.setup_gate).0 = block;
        self.setup_gate_cv.notify_all();
    }

    /// Setups waiting on [`Self::block_setups`] now.
    #[must_use]
    pub fn setups_blocked(&self) -> u32 {
        lock(&self.setup_gate).1
    }

    /// While `fail`, every setup that includes a CSI plan fails (as the CSI
    /// host holding a publication), other setups succeed.
    pub fn fail_csi_setups(&self, fail: bool) {
        *lock(&self.fail_csi_setups) = fail;
    }

    /// While `fail`, every setup that includes a `hostPath` plan (a
    /// `local` claim included) fails, as the host manager does when the
    /// source directory is missing; other setups succeed.
    pub fn fail_host_path_setups(&self, fail: bool) {
        *lock(&self.fail_host_path_setups) = fail;
    }

    /// Fails the next `n` teardowns.
    pub fn fail_teardowns(&self, n: u32) {
        *lock(&self.fail_teardowns) = n;
    }

    /// Makes every teardown block its (blocking-pool) thread for `d` of
    /// real time (`Duration::ZERO` = none): keeps a teardown in flight.
    pub fn delay_teardowns(&self, d: Duration) {
        *lock(&self.teardown_delay) = d;
    }

    /// Makes teardowns of `pod_uid` block for `d` of real time.
    pub fn delay_teardown_of(&self, pod_uid: &str, d: Duration) {
        lock(&self.teardown_delay_of).insert(pod_uid.to_owned(), d);
    }

    /// `true`: every teardown of `pod_uid` fails (after its delay) until
    /// called again with `false`.
    pub fn fail_teardowns_of(&self, pod_uid: &str, fail: bool) {
        let mut f = lock(&self.failing_teardowns);
        if fail {
            f.insert(pod_uid.to_owned());
        } else {
            f.remove(pod_uid);
        }
    }

    /// Fails the next `n` `list_pods` (an unreadable pods directory).
    pub fn fail_list_pods(&self, n: u32) {
        *lock(&self.fail_list_pods) = n;
    }

    /// Simulate the loss of a CSI publication without dropping the worker's handles.
    pub fn lose_csi_publication(&self, pod_uid: &str, volume_name: &str) {
        assert!(lock(&self.csi_published).remove(&(pod_uid.to_owned(), volume_name.to_owned())));
    }

    /// The CSI plans of every [`VolumeManager::refresh_csi`] of `pod_uid`
    /// so far, in order.
    #[must_use]
    pub fn csi_refreshes(&self, pod_uid: &str) -> Vec<Vec<VolumePlan>> {
        lock(&self.csi_refreshes)
            .get(pod_uid)
            .cloned()
            .unwrap_or_default()
    }

    /// Marks `(pod_uid, volume_name)` as published on the CSI host (simulates
    /// a partially completed CSI setup where one volume published before a
    /// sibling failed or timed out).
    pub fn mark_csi_published(&self, pod_uid: &str, volume_name: &str) {
        lock(&self.csi_published).insert((pod_uid.to_owned(), volume_name.to_owned()));
    }

    /// Per-target CSI holds recorded via [`VolumeManager::hold_csi_targets`]
    /// for `pod_uid`, in order.
    #[must_use]
    pub fn csi_held_targets(&self, pod_uid: &str) -> Vec<BTreeSet<String>> {
        lock(&self.csi_held_targets)
            .get(pod_uid)
            .cloned()
            .unwrap_or_default()
    }

    /// Successful setups (materialisations) of `pod_uid` so far.
    #[must_use]
    pub fn setup_count(&self, pod_uid: &str) -> u32 {
        lock(&self.setups).get(pod_uid).copied().unwrap_or(0)
    }

    /// Number of `VolumeHandle`s issued by [`VolumeManager::setup`] that were
    /// still alive when [`VolumeManager::teardown`] ran for `pod_uid`.
    #[must_use]
    pub fn live_handles_at_teardown(&self, pod_uid: &str) -> Option<usize> {
        lock(&self.live_handles_at_teardown).get(pod_uid).copied()
    }
}

impl VolumeManager for FakeVolumes {
    #[allow(clippy::too_many_lines)]
    fn setup(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<PodVolumes> {
        {
            let mut g = lock(&self.setup_gate);
            if g.0 {
                g.1 += 1;
                while g.0 {
                    g = self
                        .setup_gate_cv
                        .wait(g)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                g.1 -= 1;
            }
        }
        {
            let mut f = lock(&self.fail_setups);
            if *f > 0 {
                *f -= 1;
                return Err(err(ErrorKind::Volume, "injected volume setup failure"));
            }
        }
        if *lock(&self.fail_csi_setups)
            && plans.iter().any(|p| matches!(p.kind, VolumeKind::Csi(_)))
        {
            return Err(err(ErrorKind::Volume, "injected CSI publication hold"));
        }
        if *lock(&self.fail_host_path_setups)
            && plans
                .iter()
                .any(|p| matches!(p.kind, VolumeKind::HostPath { .. } | VolumeKind::Local(_)))
        {
            return Err(err(
                ErrorKind::Volume,
                "injected hostPath failure: source directory missing",
            ));
        }
        lock(&self.active).insert(pod_uid.to_owned(), plans.to_vec());
        *lock(&self.setups).entry(pod_uid.to_owned()).or_insert(0) += 1;
        lock(&self.csi_published).extend(
            plans
                .iter()
                .filter(|p| matches!(p.kind, VolumeKind::Csi(_)))
                .map(|p| (pod_uid.to_owned(), p.name.clone())),
        );
        for p in plans {
            if let VolumeKind::Image(iv) = &p.kind {
                lock(&self.image_records)
                    .entry(pod_uid.to_owned())
                    .or_default()
                    .insert(p.name.clone(), iv.as_ref().clone());
            }
        }
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut handles = BTreeMap::new();
        #[cfg(target_os = "linux")]
        if *lock(&self.pin_host_paths) {
            use rk_mount::rustix::fs::{CWD, Mode, OFlags, openat};
            for p in plans {
                if let crate::volumes::VolumeKind::HostPath { path, .. } = &p.kind {
                    if let Ok(fd) = openat(
                        CWD,
                        path.as_str(),
                        OFlags::PATH | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        let handle = VolumeHandle::new(fd);
                        lock(&self.issued_handles)
                            .entry(pod_uid.to_owned())
                            .or_default()
                            .push(handle.downgrade());
                        handles.insert(p.name.clone(), handle);
                    }
                }
            }
        }
        Ok(PodVolumes {
            handles,
            managed: plans
                .iter()
                .filter(|p| p.kubelet_managed())
                .map(|p| p.name.clone())
                .collect(),
            kubelet_managed: plans
                .iter()
                .filter(|p| {
                    !matches!(p.kind, VolumeKind::HostPath { .. } | VolumeKind::Image(_))
                        && !matches!(&p.kind, VolumeKind::Local(lv) if lv.block)
                })
                .map(|p| p.name.clone())
                .collect(),
            host_paths: plans
                .iter()
                .filter(|p| matches!(p.kind, VolumeKind::HostPath { .. }))
                .map(|p| p.name.clone())
                .collect(),
            images: plans
                .iter()
                .filter(|p| matches!(p.kind, VolumeKind::Image(_)))
                .map(|p| p.name.clone())
                .collect(),
            read_only: plans
                .iter()
                .filter(|p| {
                    matches!(
                        p.kind,
                        VolumeKind::HostPath {
                            read_only: true,
                            ..
                        }
                    ) || matches!(&p.kind, VolumeKind::Local(lv) if lv.read_only)
                        || matches!(&p.kind, VolumeKind::Nfs(nv) if nv.read_only)
                })
                .map(|p| p.name.clone())
                .collect(),
            paths: plans
                .iter()
                .map(|p| {
                    let path = match &p.kind {
                        crate::volumes::VolumeKind::HostPath { path, .. } => PathBuf::from(path),
                        crate::volumes::VolumeKind::Local(lv) if lv.block => {
                            PathBuf::from(&lv.path)
                        }
                        _ => PathBuf::from(format!("/fake/pods/{pod_uid}/volumes/{}", p.name)),
                    };
                    (p.name.clone(), path)
                })
                .collect(),
        })
    }

    fn teardown(&self, pod_uid: &str) -> Result<()> {
        let delay = *lock(&self.teardown_delay);
        let delay = delay.max(
            lock(&self.teardown_delay_of)
                .get(pod_uid)
                .copied()
                .unwrap_or_default(),
        );
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        if lock(&self.failing_teardowns).contains(pod_uid) {
            return Err(err(
                ErrorKind::Volume,
                "injected volume teardown failure (pod)",
            ));
        }
        {
            let mut f = lock(&self.fail_teardowns);
            if *f > 0 {
                *f -= 1;
                return Err(err(ErrorKind::Volume, "injected volume teardown failure"));
            }
        }
        let live = lock(&self.issued_handles)
            .get(pod_uid)
            .map_or(0, |ws| ws.iter().filter(|w| w.upgrade().is_some()).count());
        lock(&self.live_handles_at_teardown).insert(pod_uid.to_owned(), live);
        lock(&self.active).remove(pod_uid);
        lock(&self.csi_published).retain(|(p, _)| p != pod_uid);
        lock(&self.image_records).remove(pod_uid);
        // Like `HostVolumeManager`, which removes the whole pod directory:
        // the termination-message files and their recorded sources go too.
        lock(&self.termination_logs).retain(|(uid, _), _| uid != pod_uid);
        lock(&self.termination_sources).retain(|(uid, _), _| uid != pod_uid);
        lock(&self.teardowns).push(pod_uid.to_owned());
        Ok(())
    }

    fn csi_published(
        &self,
        pod_uid: &str,
        volume_name: &str,
        _volume: &crate::volumes::CsiVolume,
    ) -> bool {
        lock(&self.csi_published).contains(&(pod_uid.to_owned(), volume_name.to_owned()))
    }

    fn refresh_csi(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<()> {
        lock(&self.csi_refreshes)
            .entry(pod_uid.to_owned())
            .or_default()
            .push(plans.to_vec());
        Ok(())
    }

    fn hold_csi_targets(&self, pod_uid: &str, volumes: &BTreeSet<String>) {
        lock(&self.csi_held_targets)
            .entry(pod_uid.to_owned())
            .or_default()
            .push(volumes.clone());
    }

    fn recorded_image_volumes(
        &self,
        pod_uid: &str,
    ) -> Result<BTreeMap<String, crate::volumes::ImageVolume>> {
        Ok(lock(&self.image_records)
            .get(pod_uid)
            .cloned()
            .unwrap_or_default())
    }

    fn image_volume_gc_roots(&self) -> Result<Vec<String>> {
        let records = lock(&self.image_records);
        let mut out = Vec::new();
        for iv in records.values().flat_map(BTreeMap::values) {
            out.extend(crate::image_volume::gc_roots(iv, None)?);
        }
        drop(records);
        Ok(out)
    }

    fn release_memory_volumes(
        &self,
        pod_uid: &str,
        trusted_memory_empty_dirs: &BTreeSet<String>,
    ) -> Result<usize> {
        let n = lock(&self.active).get(pod_uid).map_or(0, |plans| {
            plans
                .iter()
                // Payload mounts only: a memory `emptyDir` survives the
                // shutdown release (see `HostVolumeManager`).
                .filter(|p| matches!(&p.kind, VolumeKind::Payload { memory: true, .. }))
                .count()
        });
        lock(&self.memory_releases).push(pod_uid.to_owned());
        lock(&self.memory_release_trusted)
            .insert(pod_uid.to_owned(), trusted_memory_empty_dirs.clone());
        Ok(n)
    }

    fn create_termination_log(
        &self,
        pod_uid: &str,
        file: &str,
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        lock(&self.termination_logs).insert((pod_uid.to_owned(), file.to_owned()), Vec::new());
        lock(&self.termination_sources).remove(&(pod_uid.to_owned(), file.to_owned()));
        if !*lock(&self.termination_log_mounts) {
            return Ok(None);
        }
        let p = PathBuf::from(format!("/fake/pods/{pod_uid}/{}/{file}", crate::termination::TERMINATION_LOG_DIR));
        #[cfg(target_os = "linux")]
        let h = VolumeHandle::new(std::fs::File::open("/dev/null").map_err(|e| err(ErrorKind::Volume, format!("open /dev/null: {e}")))?.into());
        #[cfg(not(target_os = "linux"))]
        let h = VolumeHandle::new(p.clone());
        Ok(Some((p, h)))
    }

    fn read_termination_log(
        &self,
        pod_uid: &str,
        file: &str,
        max: usize,
    ) -> Result<Option<Vec<u8>>> {
        Ok(lock(&self.termination_logs)
            .get(&(pod_uid.to_owned(), file.to_owned()))
            .map(|d| {
                d.get(d.len().saturating_sub(max)..)
                    .unwrap_or_default()
                    .to_vec()
            }))
    }

    fn write_termination_source(&self, pod_uid: &str, file: &str, record: &[u8]) -> Result<()> {
        lock(&self.termination_sources)
            .insert((pod_uid.to_owned(), file.to_owned()), record.to_vec());
        Ok(())
    }

    fn read_termination_source(&self, pod_uid: &str, file: &str) -> Result<Option<Vec<u8>>> {
        Ok(lock(&self.termination_sources)
            .get(&(pod_uid.to_owned(), file.to_owned()))
            .cloned())
    }

    fn existing_volume_root(
        &self,
        _pod_uid: &str,
        _volume: &str,
        host_path: Option<&str>,
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        let Some(path) = host_path.filter(|_| *lock(&self.pin_host_paths)) else { return Ok(None); };
        #[cfg(target_os = "linux")]
        {
            use rk_mount::rustix::fs::{CWD, Mode, OFlags, openat};
            Ok(openat(CWD, path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).ok().map(|fd| (PathBuf::from(path), VolumeHandle::new(fd))))
        }
        #[cfg(not(target_os = "linux"))]
        Ok(Some((PathBuf::from(path), VolumeHandle::new(PathBuf::from(path)))))
    }

    fn volumes_in_use(&self) -> Vec<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        for plans in lock(&self.active).values() {
            for p in plans {
                if let VolumeKind::Csi(v) = &p.kind {
                    out.insert(rk_volume_binding::csi_unique_volume_name(
                        &v.driver,
                        &v.volume_handle,
                    ));
                }
            }
        }
        out.into_iter().collect()
    }

    fn list_pods(&self) -> Result<Vec<String>> {
        {
            let mut f = lock(&self.fail_list_pods);
            if *f > 0 {
                *f -= 1;
                return Err(err(
                    ErrorKind::Volume,
                    "list pod volume dirs: input/output error (injected)",
                ));
            }
        }
        Ok(lock(&self.active).keys().cloned().collect())
    }
}

/// Fake [`PodNetwork`] (`10.88.0.N/16`, or host addresses of an IPv4 pod
/// CIDR set by [`FakeNetwork::with_pod_cidr`]).
#[derive(Debug, Default)]
pub struct FakeNetwork {
    attached: Mutex<BTreeMap<String, PodIps>>,
    next: Mutex<u32>,
    /// `(network, host mask)` of the IPv4 pod CIDR, if any.
    pod_cidr: Option<(u32, u32)>,
    fail_setups: Mutex<u32>,
    fail_teardowns: Mutex<u32>,
    not_ready: Mutex<bool>,
    setups: Mutex<Vec<String>>,
    teardowns: Mutex<Vec<String>>,
    /// Interrupted `DEL`s: the committed attachment is gone but a deleting
    /// intent remains (`status` = `None`, `attached` = `true`).
    deleting: Mutex<BTreeSet<String>>,
    fail_midway: Mutex<u32>,
    fail_setups_partial: Mutex<u32>,
    stale_adds: Mutex<u32>,
    /// Remaining injected `status` failures (inconclusive journal reads).
    fail_status: Mutex<u32>,
    /// Runtime whose op log also records `cni_add` / `cni_del` calls.
    op_log: Mutex<Option<Arc<FakeRuntime>>>,
    /// `hostPort` forwards of the latest `ADD` of each pod UID.
    port_mappings: Mutex<BTreeMap<String, Vec<crate::runtime::HostPortMapping>>>,
    /// F-158's `ADD` gate, applied exactly as [`crate::adapters::CniNetwork`]
    /// applies it ([`crate::adapters::CniAddGate::admits`]).
    add_gate: Mutex<Option<crate::adapters::CniAddGate>>,
    /// Monotonic readiness epoch bumped on [`Self::set_ready`] and
    /// [`Self::set_add_gate`] (combined with the attached gate's epoch).
    ready_epoch: AtomicU64,
    /// Wakes [`PodNetwork::wait_ready_changed`] on `set_ready` / `set_add_gate`.
    ready_changed: tokio::sync::Notify,
}

impl FakeNetwork {
    /// Allocates pod IPs from the IPv4 `cidr` (`a.b.c.d/len`, `len <= 30`)
    /// instead of `10.88.0.0/16`, so fake workers with distinct
    /// `spec.podCIDR`s never hand out the same Pod IP. An unparseable or
    /// IPv6 CIDR keeps the default range.
    #[must_use]
    pub fn with_pod_cidr(mut self, cidr: &str) -> Self {
        self.pod_cidr = cidr.split_once('/').and_then(|(ip, len)| {
            let ip: std::net::Ipv4Addr = ip.parse().ok()?;
            let len: u32 = len.parse().ok().filter(|l| *l <= 30)?;
            let host = u32::MAX.checked_shr(len).unwrap_or(0);
            Some((u32::from(ip) & !host, host))
        });
        self
    }

    fn ip_for(&self, n: u32) -> String {
        match self.pod_cidr {
            // Skip the network (.0) and gateway (.1) addresses; wrap within
            // the usable host range.
            Some((net, host)) => {
                let usable = host.saturating_sub(2).max(1);
                std::net::Ipv4Addr::from(net | (n.saturating_sub(1) % usable + 2)).to_string()
            }
            None => format!("10.88.{}.{}", (n / 250) % 250, n % 250 + 2),
        }
    }

    /// Also records every `ADD` / `DEL` in `rt`'s op log as
    /// `cni_add <uid>` / `cni_del <uid> sandbox=<live|stopped|gone>`
    /// (the runtime sandbox state at the time of the call), for ordering
    /// assertions against runtime ops.
    pub fn log_ops_to(&self, rt: Arc<FakeRuntime>) {
        *lock(&self.op_log) = Some(rt);
    }

    fn log_op(&self, op: &str, pod_uid: &str) {
        if let Some(rt) = lock(&self.op_log).as_ref() {
            let sandbox = match rt.sandbox_ready(pod_uid) {
                Some(true) => "live",
                Some(false) => "stopped",
                None => "gone",
            };
            rt.record_op(format!("{op} {pod_uid} sandbox={sandbox}"));
        }
    }

    /// Fails the next `n` `DEL`s.
    pub fn fail_teardowns(&self, n: u32) {
        *lock(&self.fail_teardowns) = n;
    }

    /// Fails the next `n` `DEL`s *midway*: the committed attachment is
    /// dropped but a deleting intent is left behind (like an interrupted
    /// `rk-cni` DEL), so only [`PodNetwork::attached`] still sees it.
    pub fn fail_teardowns_midway(&self, n: u32) {
        *lock(&self.fail_midway) = n;
    }

    /// `ADD`s issued while an interrupted `DEL` of the same pod was still
    /// unfinished (a kubelet bug: ADD over stale CNI state).
    #[must_use]
    pub fn stale_adds(&self) -> u32 {
        *lock(&self.stale_adds)
    }

    /// Pods with an unfinished (interrupted) `DEL`.
    #[must_use]
    pub fn deleting(&self) -> BTreeSet<String> {
        lock(&self.deleting).clone()
    }

    /// Gates new `ADD`s like [`crate::adapters::CniNetwork::with_add_gate`]:
    /// while `gate` is closed, `setup` is refused before it reaches the
    /// plugin (not recorded in [`Self::setups`]) and `ready` is `false`;
    /// `teardown` is never gated.
    pub fn set_add_gate(&self, gate: crate::adapters::CniAddGate) {
        let mut slot = lock(&self.add_gate);
        let old = slot.replace(gate);
        let bump = old.as_ref().map_or(1, |g| g.epoch().wrapping_add(1));
        self.ready_epoch.fetch_add(bump, Ordering::SeqCst);
        drop(slot);
        self.ready_changed.notify_waiters();
    }

    fn add_admitted(&self) -> bool {
        crate::adapters::CniAddGate::admits(lock(&self.add_gate).as_ref())
    }

    /// Default-network readiness reported by [`PodNetwork::ready`].
    pub fn set_ready(&self, ready_: bool) {
        let mut nr = lock(&self.not_ready);
        if *nr != !ready_ {
            *nr = !ready_;
            drop(nr);
            self.ready_epoch.fetch_add(1, Ordering::SeqCst);
            self.ready_changed.notify_waiters();
        }
    }

    /// Attaches `pod_uid` out of band (another actor ran `ADD`): not
    /// recorded as a kubelet `setup` / `cni_add`.
    pub fn attach_out_of_band(&self, pod_uid: &str) {
        let mut n = lock(&self.next);
        *n += 1;
        let ips = PodIps {
            ips: vec![self.ip_for(*n)],
        };
        drop(n);
        lock(&self.attached).insert(pod_uid.to_owned(), ips);
    }

    /// Current IPs attached to `pod_uid`, if any.
    #[must_use]
    pub fn ips(&self, pod_uid: &str) -> Option<Vec<String>> {
        lock(&self.attached).get(pod_uid).map(|p| p.ips.clone())
    }

    /// Forgets `pod_uid`'s attachment out of band (e.g. CNI state wiped).
    pub fn forget(&self, pod_uid: &str) {
        lock(&self.attached).remove(pod_uid);
    }

    /// Fails the next `n` `ADD`s *partway*: like an interrupted `rk-cni`
    /// ADD, unfinished attachment state is left behind (`attached` = `true`,
    /// `status` = `None`) until a `DEL` succeeds.
    pub fn fail_setups_partially(&self, n: u32) {
        *lock(&self.fail_setups_partial) = n;
    }

    /// Fails the next `n` `status` calls (a transient journal read error:
    /// inconclusive, not "no attachment").
    pub fn fail_status(&self, n: u32) {
        *lock(&self.fail_status) = n;
    }

    /// Fails the next `n` `ADD`s.
    pub fn fail_setups(&self, n: u32) {
        *lock(&self.fail_setups) = n;
    }

    /// Pods attached right now.
    #[must_use]
    pub fn attached(&self) -> BTreeSet<String> {
        lock(&self.attached).keys().cloned().collect()
    }

    /// `ADD` calls (pod UIDs, in order).
    #[must_use]
    pub fn setups(&self) -> Vec<String> {
        lock(&self.setups).clone()
    }

    /// `DEL` calls (pod UIDs, in order).
    #[must_use]
    pub fn teardowns(&self) -> Vec<String> {
        lock(&self.teardowns).clone()
    }

    /// The `hostPort` forwards (CNI `portMappings`) the latest `ADD` of
    /// `pod_uid` carried (`None`: never attached).
    #[must_use]
    pub fn port_mappings(&self, pod_uid: &str) -> Option<Vec<crate::runtime::HostPortMapping>> {
        lock(&self.port_mappings).get(pod_uid).cloned()
    }
}

impl PodNetwork for FakeNetwork {
    fn setup(&self, att: &NetworkAttachment) -> impl Future<Output = Result<PodIps>> + Send {
        if !self.add_admitted() {
            return ready(Err(err(
                ErrorKind::Network,
                "CNI ADD withheld: the node's pod-CIDR ownership is not confirmed yet (retry)",
            )));
        }
        self.log_op("cni_add", &att.pod_uid);
        lock(&self.setups).push(att.pod_uid.clone());
        lock(&self.port_mappings).insert(att.pod_uid.clone(), att.port_mappings.clone());
        if lock(&self.deleting).contains(&att.pod_uid) {
            *lock(&self.stale_adds) += 1;
        }
        let partial = {
            let mut f = lock(&self.fail_setups_partial);
            let fail = *f > 0;
            *f = f.saturating_sub(1);
            fail
        };
        if partial {
            lock(&self.deleting).insert(att.pod_uid.clone());
            return ready(Err(err(
                ErrorKind::Network,
                "plugin type=\"bridge\" failed (add): interrupted",
            )));
        }
        let fail = {
            let mut f = lock(&self.fail_setups);
            let fail = *f > 0;
            *f = f.saturating_sub(1);
            fail
        };
        let out = if fail {
            Err(err(
                ErrorKind::Network,
                "plugin type=\"bridge\" failed (add): injected failure",
            ))
        } else {
            let mut a = lock(&self.attached);
            let ips = if let Some(existing) = a.get(&att.pod_uid) {
                existing.clone()
            } else {
                let mut n = lock(&self.next);
                *n += 1;
                let ips = PodIps {
                    ips: vec![self.ip_for(*n)],
                };
                a.insert(att.pod_uid.clone(), ips.clone());
                ips
            };
            Ok(ips)
        };
        ready(out)
    }

    fn teardown(&self, att: &NetworkAttachment) -> impl Future<Output = Result<()>> + Send {
        self.log_op("cni_del", &att.pod_uid);
        lock(&self.teardowns).push(att.pod_uid.clone());
        {
            let mut f = lock(&self.fail_teardowns);
            if *f > 0 {
                *f -= 1;
                return ready(Err(err(
                    ErrorKind::Network,
                    "plugin type=\"bridge\" failed (delete): injected failure",
                )));
            }
        }
        {
            let mut f = lock(&self.fail_midway);
            if *f > 0 {
                *f -= 1;
                lock(&self.attached).remove(&att.pod_uid);
                lock(&self.deleting).insert(att.pod_uid.clone());
                return ready(Err(err(
                    ErrorKind::Network,
                    "plugin type=\"bridge\" failed (delete): interrupted",
                )));
            }
        }
        lock(&self.attached).remove(&att.pod_uid);
        lock(&self.deleting).remove(&att.pod_uid);
        ready(Ok(()))
    }

    fn status(&self, pod_uid: &str) -> impl Future<Output = Result<Option<PodIps>>> + Send {
        {
            let mut f = lock(&self.fail_status);
            if *f > 0 {
                *f -= 1;
                return ready(Err(err(
                    ErrorKind::Network,
                    "CNI journal: read: input/output error (injected)",
                )));
            }
        }
        ready(Ok(lock(&self.attached).get(pod_uid).cloned()))
    }

    fn attached(&self, pod_uid: &str) -> impl Future<Output = Result<bool>> + Send {
        ready(Ok(
            lock(&self.attached).contains_key(pod_uid) || lock(&self.deleting).contains(pod_uid)
        ))
    }

    fn ready(&self) -> impl Future<Output = bool> + Send {
        ready(!*lock(&self.not_ready) && self.add_admitted())
    }

    fn ready_epoch(&self) -> u64 {
        let slot = lock(&self.add_gate);
        let own = self.ready_epoch.load(Ordering::SeqCst);
        let gate = slot.as_ref().map_or(0, crate::adapters::CniAddGate::epoch);
        own.wrapping_add(gate)
    }

    async fn wait_ready_changed(&self, seen: u64) {
        loop {
            let own_notified = self.ready_changed.notified();
            tokio::pin!(own_notified);
            own_notified.as_mut().enable();
            let (gate, gate_epoch, cur) = {
                let slot = lock(&self.add_gate);
                let own = self.ready_epoch.load(Ordering::SeqCst);
                let gate = slot.clone();
                let gate_epoch = gate.as_ref().map_or(0, crate::adapters::CniAddGate::epoch);
                (gate, gate_epoch, own.wrapping_add(gate_epoch))
            };
            if cur != seen {
                return;
            }
            match gate {
                Some(g) => {
                    tokio::select! {
                        () = own_notified => {}
                        () = g.wait_changed(gate_epoch) => {}
                    }
                }
                None => own_notified.await,
            }
        }
    }
}

/// All-fake [`KubeletEnv`].
#[derive(Debug)]
pub struct FakeEnv;

impl KubeletEnv for FakeEnv {
    type Client = FakeApiServer;
    type Runtime = FakeRuntime;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = FakeNetwork;
}

#[cfg(test)]
#[path = "fake_tests.rs"]
mod tests;
