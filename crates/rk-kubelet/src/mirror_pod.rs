//! Mirror Pod metadata, trusted `static_uid <-> mirror_uid` translation, and
//! API client operations (`CreateMirrorPod` / `DeleteMirrorPod`).
//!
//! Security boundary:
//! * `PodSource::Static` is NEVER inferred from API annotations; only pods
//!   ingested through [`crate::static_pods`] carry `PodSource::Static`.
//! * Mirror pods created by this kubelet always satisfy `NodeRestriction`:
//!   `kubernetes.io/config.hash`, `kubernetes.io/config.mirror` (equal),
//!   `kubernetes.io/config.source = "file"`, `spec.nodeName = <node>`, and
//!   a single controlling `v1/Node` `ownerReference` with this node's live UID.
//! * Deletions always supply a `Preconditions.uid` so a recreated mirror pod
//!   is never deleted by a stale generation.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Mutex, PoisonError};

use rk_api_core::core_v1 as v1;
use rk_api_meta::{OwnerReference, Preconditions, TypeMeta};
use rk_client_api::{
    CreateOptions, DeleteOptions, GetOptions, NamespaceScope, RequestContext, RkClient,
};

use crate::api::{PodObj, Typed};
use crate::error::{Error, Result};
use crate::status::{is_terminal_phase, restart_policy};

/// Upstream `pkg/kubelet/types.ConfigSourceAnnotationKey`.
pub const CONFIG_SOURCE_ANNOTATION_KEY: &str = "kubernetes.io/config.source";
/// Upstream `pkg/kubelet/types.ConfigHashAnnotationKey`.
pub const CONFIG_HASH_ANNOTATION_KEY: &str = "kubernetes.io/config.hash";
/// Upstream `pkg/kubelet/types.ConfigMirrorAnnotationKey`.
pub const CONFIG_MIRROR_ANNOTATION_KEY: &str = "kubernetes.io/config.mirror";
/// Upstream `pkg/kubelet/types.FileSource`.
pub const FILE_SOURCE: &str = "file";

/// Annotation marking a synthetic control-plane metrics pod maintained by the
/// server (never a workload pod; ignored by the kubelet pod worker/eviction).
pub const CONTROL_PLANE_METRICS_ANNOTATION_KEY: &str = "rustkube.io/control-plane-metrics";

/// Returns `true` for the server-maintained synthetic control-plane pods
/// (`kube-system/kube-controller-manager-<node>` and
/// `kube-system/kube-scheduler-<node>`): `hostNetwork`, labeled by component,
/// carrying [`CONTROL_PLANE_METRICS_ANNOTATION_KEY`].
#[must_use]
pub fn is_synthetic_control_plane_pod(pod: &v1::Pod) -> bool {
    if pod.metadata.namespace != "kube-system" {
        return false;
    }
    let is_cm = pod.metadata.name.starts_with("kube-controller-manager-");
    let is_sched = pod.metadata.name.starts_with("kube-scheduler-");
    if !(is_cm || is_sched) {
        return false;
    }
    let annotated = pod
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(CONTROL_PLANE_METRICS_ANNOTATION_KEY));
    let labeled = pod.metadata.labels.as_ref().is_some_and(|l| {
        l.get("component").map(String::as_str)
            == Some(if is_cm {
                "kube-controller-manager"
            } else {
                "kube-scheduler"
            })
    });
    annotated && labeled && pod.spec.host_network
}

/// Returns `true` when `pod` carries the `kubernetes.io/config.mirror` annotation.
#[must_use]
pub fn has_mirror_annotation(pod: &v1::Pod) -> bool {
    pod.metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(CONFIG_MIRROR_ANNOTATION_KEY))
}

/// Returns the non-empty `kubernetes.io/config.mirror` hash annotation, if set.
#[must_use]
pub fn mirror_hash(pod: &v1::Pod) -> Option<&str> {
    pod.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(CONFIG_MIRROR_ANNOTATION_KEY))
        .map(String::as_str)
        .filter(|h| !h.is_empty())
}

/// Returns the non-empty `kubernetes.io/config.hash` annotation, if set.
#[must_use]
pub fn config_hash(pod: &v1::Pod) -> Option<&str> {
    pod.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(CONFIG_HASH_ANNOTATION_KEY))
        .map(String::as_str)
        .filter(|h| !h.is_empty())
}

/// Returns `true` iff `pod` carries a single controlling `v1/Node`
/// `ownerReference` matching `(node_name, node_uid)`.
#[must_use]
pub fn has_node_controller_owner_ref(pod: &v1::Pod, node_name: &str, node_uid: &str) -> bool {
    if node_uid.is_empty() {
        return false;
    }
    matches!(
        pod.metadata.owner_references.as_slice(),
        [owner]
            if owner.api_version == "v1"
                && owner.kind == "Node"
                && owner.name == node_name
                && owner.uid == node_uid
                && owner.controller == Some(true)
                && owner.block_owner_deletion != Some(true)
    )
}

#[derive(Debug, Default)]
struct MirrorUidState {
    /// Active `(namespace, name)` keys owned by the static pod controller.
    managed_names: HashSet<(String, String)>,
    /// Active or terminating static worker UIDs (protects against orphan sweeps
    /// and prevents `StatusManager` from marking missing-mirror static pods gone).
    static_uids: HashSet<String>,
    /// `static_uid -> mirror_uid`.
    static_to_mirror: HashMap<String, String>,
    /// `mirror_uid -> static_uid`.
    mirror_to_static: HashMap<String, String>,
    /// Live Node UID registered with the API server.
    node_uid: String,
}

/// Trusted bi-directional `static_uid <-> mirror_uid` registry shared across
/// the static pod controller, [`crate::status::StatusManager`], and
/// [`crate::status::KubeletPodLookup`].
#[derive(Debug, Default)]
pub struct MirrorUidMap {
    inner: Mutex<MirrorUidState>,
}

impl MirrorUidMap {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MirrorUidState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Updates this node's live `v1/Node` UID (called after node registration
    /// and re-registration).
    pub fn set_node_uid(&self, uid: &str) {
        uid.clone_into(&mut self.lock().node_uid);
    }

    /// Returns this node's live `v1/Node` UID.
    #[must_use]
    pub fn node_uid(&self) -> String {
        self.lock().node_uid.clone()
    }

    /// Marks `(namespace, name)` as owned by the static pod controller.
    pub fn register_static_name(&self, namespace: &str, name: &str) {
        self.lock()
            .managed_names
            .insert((namespace.to_owned(), name.to_owned()));
    }

    /// Releases `(namespace, name)` once no static pod worker or pending
    /// mirror pod remains for it.
    pub fn unregister_static_name(&self, namespace: &str, name: &str) {
        self.lock()
            .managed_names
            .remove(&(namespace.to_owned(), name.to_owned()));
    }

    /// Marks `static_uid` as a live/terminating static pod worker UID.
    pub fn register_static_uid(&self, static_uid: &str) {
        self.lock().static_uids.insert(static_uid.to_owned());
    }

    /// Releases `static_uid` after its worker has finished.
    pub fn unregister_static_uid(&self, static_uid: &str) {
        let mut g = self.lock();
        g.static_uids.remove(static_uid);
        if let Some(old_mirror) = g.static_to_mirror.remove(static_uid) {
            if g.mirror_to_static.get(&old_mirror).map(String::as_str) == Some(static_uid) {
                g.mirror_to_static.remove(&old_mirror);
            }
        }
    }

    /// Returns `true` if `uid` is an active static pod worker UID.
    #[must_use]
    pub fn is_static_uid(&self, uid: &str) -> bool {
        self.lock().static_uids.contains(uid)
    }

    /// Snapshot of every active static pod worker UID (for orphan sweeps).
    #[must_use]
    pub fn static_uids(&self) -> HashSet<String> {
        self.lock().static_uids.clone()
    }

    /// How many static pods have a mirror pod.
    #[must_use]
    pub fn mirror_count(&self) -> usize {
        self.lock().static_to_mirror.len()
    }

    /// Atomically binds `static_uid <-> mirror_uid`, replacing any previous
    /// binding on either side.
    pub fn bind(&self, static_uid: &str, mirror_uid: &str) {
        let mut g = self.lock();
        if let Some(prev_mirror) = g
            .static_to_mirror
            .insert(static_uid.to_owned(), mirror_uid.to_owned())
        {
            if prev_mirror != mirror_uid
                && g.mirror_to_static.get(&prev_mirror).map(String::as_str) == Some(static_uid)
            {
                g.mirror_to_static.remove(&prev_mirror);
            }
        }
        if let Some(prev_static) = g
            .mirror_to_static
            .insert(mirror_uid.to_owned(), static_uid.to_owned())
        {
            if prev_static != static_uid
                && g.static_to_mirror.get(&prev_static).map(String::as_str) == Some(mirror_uid)
            {
                g.static_to_mirror.remove(&prev_static);
            }
        }
    }

    /// Removes the binding for `static_uid`, returning any previously bound `mirror_uid`.
    pub fn unbind_static(&self, static_uid: &str) -> Option<String> {
        let mut g = self.lock();
        let mirror = g.static_to_mirror.remove(static_uid)?;
        if g.mirror_to_static.get(&mirror).map(String::as_str) == Some(static_uid) {
            g.mirror_to_static.remove(&mirror);
        }
        Some(mirror)
    }

    /// Removes the binding for `mirror_uid`, returning any previously bound `static_uid`.
    pub fn unbind_mirror(&self, mirror_uid: &str) -> Option<String> {
        let mut g = self.lock();
        let static_uid = g.mirror_to_static.remove(mirror_uid)?;
        if g.static_to_mirror.get(&static_uid).map(String::as_str) == Some(mirror_uid) {
            g.static_to_mirror.remove(&static_uid);
        }
        Some(static_uid)
    }

    /// Returns the currently bound `mirror_uid` for `static_uid`, if any.
    #[must_use]
    pub fn mirror_uid_for_static(&self, static_uid: &str) -> Option<String> {
        self.lock().static_to_mirror.get(static_uid).cloned()
    }

    /// Returns the currently bound `static_uid` for `mirror_uid`, if any.
    #[must_use]
    pub fn static_uid_for_mirror(&self, mirror_uid: &str) -> Option<String> {
        self.lock().mirror_to_static.get(mirror_uid).cloned()
    }

    /// Resolves the API Pod UID that `StatusManager` should patch for `local_uid`.
    ///
    /// Returns `(target_api_uid, is_static)` with zero heap allocation on the
    /// steady-state regular API pod path (`Cow::Borrowed`):
    /// * For a regular API pod: `(Some(Cow::Borrowed(local_uid)), false)`.
    /// * For a static pod with a bound mirror: `(Some(Cow::Owned(mirror_uid)), true)`.
    /// * For a static pod whose mirror does not exist yet (or was deleted and
    ///   is awaiting recreation): `(None, true)`.
    #[must_use]
    pub fn resolve_status_target<'a>(&self, local_uid: &'a str) -> (Option<Cow<'a, str>>, bool) {
        let g = self.lock();
        if g.static_uids.contains(local_uid) {
            (
                g.static_to_mirror.get(local_uid).cloned().map(Cow::Owned),
                true,
            )
        } else {
            (Some(Cow::Borrowed(local_uid)), false)
        }
    }

    /// Maps an API Pod UID (mirror or regular) to the local runtime/status UID
    /// without allocating on the regular API pod path.
    #[must_use]
    pub fn runtime_uid_for_api<'a>(&self, api_uid: &'a str) -> Cow<'a, str> {
        let g = self.lock();
        match g.mirror_to_static.get(api_uid) {
            Some(static_uid) => Cow::Owned(static_uid.clone()),
            None => Cow::Borrowed(api_uid),
        }
    }

    /// Returns `true` when an API-watched `pod` is a mirror pod that must be
    /// routed to the mirror pod reconciler instead of spawning a
    /// `PodSource::Api` runtime worker.
    ///
    /// Preserves strict security isolation: forged `kubernetes.io/config.mirror`
    /// annotations on unrelated API pods without a matching local static pod
    /// (and without a valid controlling `v1/Node` ownerReference when static
    /// pods are enabled) are NOT treated as static or mirror pods.
    #[must_use]
    pub fn is_managed_mirror_pod(
        &self,
        pod: &v1::Pod,
        static_pods_enabled: bool,
        node_name: &str,
    ) -> bool {
        if !has_mirror_annotation(pod) {
            return false;
        }
        let g = self.lock();
        if g.mirror_to_static.contains_key(&pod.metadata.uid) {
            return true;
        }
        let key = (pod.metadata.namespace.clone(), pod.metadata.name.clone());
        if g.managed_names.contains(&key) {
            return true;
        }
        static_pods_enabled && has_node_controller_owner_ref(pod, node_name, &g.node_uid)
    }
}

/// Builds the API mirror `v1::Pod` payload for `static_pod`.
#[must_use]
pub fn build_mirror_pod(static_pod: &v1::Pod, node_name: &str, node_uid: &str) -> v1::Pod {
    let mut mirror = static_pod.clone();
    mirror.type_meta = TypeMeta {
        api_version: "v1".to_owned(),
        kind: "Pod".to_owned(),
    };
    mirror.metadata.uid.clear();
    mirror.metadata.resource_version.clear();
    mirror.metadata.generation = 0;
    mirror.metadata.creation_timestamp = rk_api_meta::wellknown::Time::default();
    mirror.metadata.deletion_timestamp = None;
    mirror.metadata.deletion_grace_period_seconds = None;
    mirror.metadata.managed_fields.clear();
    node_name.clone_into(&mut mirror.spec.node_name);
    mirror.status = v1::PodStatus::default();

    let hash = config_hash(static_pod).unwrap_or_default().to_owned();
    let ann = mirror
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new);
    ann.insert(CONFIG_HASH_ANNOTATION_KEY.to_owned(), hash.clone());
    ann.insert(CONFIG_MIRROR_ANNOTATION_KEY.to_owned(), hash);
    ann.insert(
        CONFIG_SOURCE_ANNOTATION_KEY.to_owned(),
        FILE_SOURCE.to_owned(),
    );

    mirror.metadata.owner_references = vec![OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Node".to_owned(),
        name: node_name.to_owned(),
        uid: node_uid.to_owned(),
        controller: Some(true),
        block_owner_deletion: None,
    }];
    mirror
}

/// Creates (or adopts a matching live) mirror pod for `static_pod` in the API
/// server, returning the API pod with its server-assigned `metadata.uid`.
///
/// # Errors
/// API errors or missing live node UID.
pub async fn create_mirror_pod<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    static_pod: &v1::Pod,
    node_name: &str,
    node_uid: &str,
) -> Result<v1::Pod> {
    if node_uid.is_empty() {
        return Err(crate::error::err(
            crate::error::ErrorKind::Api,
            "cannot create mirror pod before node UID is known",
        ));
    }
    let mirror = build_mirror_pod(static_pod, node_name, node_uid);
    let ns = mirror.metadata.namespace.clone();
    let name = mirror.metadata.name.clone();
    let desired_hash = config_hash(&mirror).unwrap_or_default().to_owned();

    match client
        .create_typed::<PodObj>(ctx, &Typed(mirror.clone()), &CreateOptions::default())
        .await
    {
        Ok(created) => Ok(created.0),
        Err(e) if e.is_already_exists() => {
            let existing = client
                .get_typed::<PodObj>(
                    ctx,
                    NamespaceScope::namespaced(ns.as_str()),
                    &name,
                    &GetOptions::default(),
                )
                .await
                .map_err(|ge| Error::api("get existing mirror pod", ge))?
                .0;
            if existing.metadata.deletion_timestamp.is_none()
                && mirror_hash(&existing) == Some(desired_hash.as_str())
                && !is_terminal_phase(&existing.status.phase)
                && restart_policy(&existing) != "Never"
            {
                return Ok(existing);
            }
            if !existing.metadata.uid.is_empty() {
                let _deleted =
                    delete_mirror_pod(client, ctx, &ns, &name, &existing.metadata.uid).await?;
            }
            let recreated = client
                .create_typed::<PodObj>(ctx, &Typed(mirror), &CreateOptions::default())
                .await
                .map_err(|ce| Error::api("recreate mirror pod", ce))?;
            Ok(recreated.0)
        }
        Err(e) => Err(Error::api("create mirror pod", e)),
    }
}

/// Deletes mirror pod `(namespace, name)` with `gracePeriodSeconds=0` and an
/// explicit `Preconditions.uid` so a newer mirror incarnation is never deleted.
///
/// Returns `Ok(true)` if deleted, `Ok(false)` on `404 NotFound` or `409 Conflict`
/// (UID precondition mismatch).
///
/// # Errors
/// Transport / API errors other than `404` and `409`.
pub async fn delete_mirror_pod<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    namespace: &str,
    name: &str,
    mirror_uid: &str,
) -> Result<bool> {
    if mirror_uid.is_empty() {
        return Ok(false);
    }
    let opts = DeleteOptions {
        grace_period_seconds: Some(0),
        preconditions: Some(Box::new(Preconditions {
            uid: Some(mirror_uid.to_owned()),
            resource_version: None,
        })),
        ..DeleteOptions::default()
    };
    match client
        .delete_typed::<PodObj>(ctx, NamespaceScope::namespaced(namespace), name, &opts)
        .await
    {
        Ok(_) => Ok(true),
        Err(e) if e.is_not_found() || e.is_conflict() => Ok(false),
        Err(e) => Err(Error::api("delete mirror pod", e)),
    }
}
