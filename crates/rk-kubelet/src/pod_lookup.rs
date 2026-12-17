//! Read-only view of the kubelet's current Pods, cached `PodStatus`es, and
//! trusted `mirror_uid -> static_uid` runtime UID translation.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::core_v1 as v1;

use crate::api::PodObj;
use crate::mirror_pod::MirrorUidMap;

type StaticPodMap = HashMap<(String, String), Arc<PodObj>>;

#[derive(Clone, Debug)]
enum PodLookupSource {
    Informer(rk_informer::Lister<PodObj>),
    Static(Arc<Mutex<StaticPodMap>>),
}

type FrozenPodMap = HashMap<(String, String), (Arc<PodObj>, v1::PodStatus)>;

/// Read-only view of the kubelet's current Pod objects and cached `PodStatus`es
/// (matching upstream `kl.GetPodByName` + `kl.statusManager.GetPodStatus`),
/// plus trusted `mirror_uid -> static_uid` translation for container logs and
/// streaming endpoints.
#[derive(Clone, Debug)]
pub struct KubeletPodLookup {
    source: PodLookupSource,
    observed: Arc<Mutex<HashMap<String, Arc<v1::PodStatus>>>>,
    frozen: Arc<Mutex<FrozenPodMap>>,
    mirrors: Arc<MirrorUidMap>,
    volume_metrics: Arc<crate::volume_metrics::VolumeMetricsState>,
}

impl KubeletPodLookup {
    /// Creates a lookup handle from a pod informer lister and a shared status cache.
    #[must_use]
    pub fn new(
        lister: rk_informer::Lister<PodObj>,
        observed: Arc<Mutex<HashMap<String, Arc<v1::PodStatus>>>>,
    ) -> Self {
        Self {
            source: PodLookupSource::Informer(lister),
            observed,
            frozen: Arc::new(Mutex::new(HashMap::new())),
            mirrors: Arc::new(MirrorUidMap::new()),
            volume_metrics: Arc::new(crate::volume_metrics::VolumeMetricsState::new()),
        }
    }

    /// Attaches the kubelet's shared resolved-volume metrics state.
    #[must_use]
    pub fn with_volume_metrics(
        mut self,
        volume_metrics: Arc<crate::volume_metrics::VolumeMetricsState>,
    ) -> Self {
        self.volume_metrics = volume_metrics;
        self
    }

    /// Resolved volume metadata of the pod with API UID `api_uid`.
    #[must_use]
    pub fn resolved_volumes(
        &self,
        api_uid: &str,
    ) -> Vec<crate::volume_metrics::ResolvedVolumeMetric> {
        let runtime_uid = self.mirrors.runtime_uid_for_api(api_uid);
        self.volume_metrics.pod_volumes(runtime_uid.as_ref())
    }

    /// Attaches the kubelet's trusted `static_uid <-> mirror_uid` registry.
    #[must_use]
    pub fn with_mirrors(mut self, mirrors: Arc<MirrorUidMap>) -> Self {
        self.mirrors = mirrors;
        self
    }

    /// Registers a single `mirror_uid -> static_uid` binding on an in-memory
    /// lookup handle (for unit tests).
    #[must_use]
    pub fn with_mirror_uid(self, mirror_uid: &str, static_uid: &str) -> Self {
        self.mirrors.register_static_uid(static_uid);
        self.mirrors.bind(static_uid, mirror_uid);
        self
    }

    /// Creates an in-memory lookup handle seeded with `pods` (for tests).
    #[must_use]
    pub fn from_pods(pods: Vec<v1::Pod>) -> Self {
        let mut by_name = HashMap::with_capacity(pods.len());
        let mut observed = HashMap::with_capacity(pods.len());
        for pod in pods {
            let key = (pod.metadata.namespace.clone(), pod.metadata.name.clone());
            observed.insert(pod.metadata.uid.clone(), Arc::new(pod.status.clone()));
            by_name.insert(key, Arc::new(crate::api::Typed(pod)));
        }
        Self {
            source: PodLookupSource::Static(Arc::new(Mutex::new(by_name))),
            observed: Arc::new(Mutex::new(observed)),
            frozen: Arc::new(Mutex::new(HashMap::new())),
            mirrors: Arc::new(MirrorUidMap::new()),
            volume_metrics: Arc::new(crate::volume_metrics::VolumeMetricsState::new()),
        }
    }

    /// Translates an API Pod UID (`mirror_uid` for a mirror pod, or the pod's
    /// own UID for a regular pod) to the local runtime/log Pod UID
    /// (`static_uid` for a static pod, else `api_uid`).
    #[must_use]
    pub fn runtime_uid(&self, api_uid: &str) -> String {
        self.mirrors.runtime_uid_for_api(api_uid).into_owned()
    }

    /// Pins the currently observed `(Pod, PodStatus)` for `(namespace, name)` so later
    /// [`Self::pod_and_status`] lookups continue seeing that stale revision even after
    /// the informer advances (deterministic stale-informer test seam).
    #[must_use]
    pub fn freeze_pod(&self, namespace: &str, name: &str) -> bool {
        let Some(current) = self.pod_and_status(namespace, name) else {
            return false;
        };
        self.frozen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((namespace.to_owned(), name.to_owned()), current);
        true
    }

    /// Releases all pinned stale pod views installed by [`Self::freeze_pod`].
    pub fn clear_frozen(&self) {
        self.frozen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Returns the kubelet's current Pod for `(namespace, name)` and its latest cached
    /// `PodStatus` (falling back to `pod.status` when not yet cached, matching upstream
    /// `pkg/kubelet/kubelet_pods.go:1633-1659`).
    #[must_use]
    pub fn pod_and_status(
        &self,
        namespace: &str,
        name: &str,
    ) -> Option<(Arc<PodObj>, v1::PodStatus)> {
        if let Some(pinned) = self
            .frozen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(namespace.to_owned(), name.to_owned()))
            .cloned()
        {
            return Some(pinned);
        }
        let pod = match &self.source {
            PodLookupSource::Informer(lister) => lister.get(namespace, name)?,
            PodLookupSource::Static(map) => map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(namespace.to_owned(), name.to_owned()))
                .cloned()?,
        };
        let lookup_uid = self.mirrors.runtime_uid_for_api(&pod.metadata.uid);
        let status = {
            let observed = self.observed.lock().unwrap_or_else(PoisonError::into_inner);
            observed
                .get(lookup_uid.as_ref())
                .or_else(|| observed.get(&pod.metadata.uid))
                .map_or_else(|| pod.0.status.clone(), |s| (**s).clone())
        };
        Some((pod, status))
    }

    /// Every Pod the kubelet currently sees as shared `Arc`s paired with its
    /// latest cached `Arc<v1::PodStatus>` (if observed), avoiding deep clones
    /// of the full `v1::Pod` spec.
    #[must_use]
    pub fn pods_with_status(&self) -> Vec<(Arc<PodObj>, Option<Arc<v1::PodStatus>>)> {
        let objs: Vec<Arc<PodObj>> = match &self.source {
            PodLookupSource::Informer(lister) => lister.list_all(),
            PodLookupSource::Static(map) => map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .cloned()
                .collect(),
        };
        let observed = self.observed.lock().unwrap_or_else(PoisonError::into_inner);
        objs.into_iter()
            .map(|obj| {
                let lookup_uid = self.mirrors.runtime_uid_for_api(&obj.metadata.uid);
                let st = observed
                    .get(lookup_uid.as_ref())
                    .or_else(|| observed.get(&obj.metadata.uid))
                    .cloned();
                (obj, st)
            })
            .collect()
    }

    /// Every Pod the kubelet currently sees, each carrying its latest cached
    /// `PodStatus` (falling back to `pod.status`, like [`Self::pod_and_status`];
    /// pinned stale revisions are a log-resolution seam and are ignored here).
    /// Backs the kubelet endpoint's `/metrics/resource` pod inventory.
    #[must_use]
    pub fn pods(&self) -> Vec<v1::Pod> {
        let objs: Vec<Arc<PodObj>> = match &self.source {
            PodLookupSource::Informer(lister) => lister.list_all(),
            PodLookupSource::Static(map) => map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .cloned()
                .collect(),
        };
        let observed = self.observed.lock().unwrap_or_else(PoisonError::into_inner);
        objs.into_iter()
            .map(|obj| {
                let mut pod = obj.0.clone();
                let lookup_uid = self.mirrors.runtime_uid_for_api(&pod.metadata.uid);
                if let Some(status) = observed
                    .get(lookup_uid.as_ref())
                    .or_else(|| observed.get(&pod.metadata.uid))
                {
                    pod.status = (**status).clone();
                }
                pod
            })
            .collect()
    }
}
