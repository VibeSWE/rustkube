//! Kubelet Dynamic Resource Allocation (DRA) claim preparation, CDI injection,
//! unpreparation, and delayed `ResourceSlice` cleanup (`resource.k8s.io/v1`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_resource::ResourceClaim;
use rk_client_api::{
    CollectionRef, DeleteCollectionOptions, DeleteOptions, GetOptions, ListOptions, NamespaceScope,
    RequestContext, ResourceObject, RkClient,
};
use rk_csi_node::{DraClaim, DraDevice, DraPluginRegistry, DraRegistryEvent};

use crate::api::{ResourceClaimObj, ResourceSliceObj};
use crate::cdi::{DEFAULT_CDI_SPEC_DIRS, resolve_in_dirs};
use crate::devices::DeviceRunOptions;
use crate::error::{Error, ErrorKind, Result, err};

/// Upstream `wipingDelay` (`pkg/kubelet/cm/dra/plugin/dra_plugin_manager.go`):
/// wait 30s after the last plugin for a driver deregisters before deleting its
/// node-scoped `ResourceSlice`s (gives rolling DaemonSet restarts time to re-register).
pub const DEFAULT_RESOURCE_SLICE_WIPE_DELAY: Duration = Duration::from_secs(30);

/// Internal pod-claim key used for KEP-5004 `extendedResourceClaimStatus`.
const EXTENDED_CLAIM_KEY: &str = "__extended__";

/// One prepared DRA device entry for kubelet's `PodResourcesLister` API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PodClaimResource {
    pub cdi_devices: Vec<String>,
    pub driver_name: String,
    pub pool_name: String,
    pub device_name: String,
    pub share_id: String,
}

/// Prepared DRA claim resources attached to a container (`PodResourcesLister`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PodDynamicResource {
    pub claim_name: String,
    pub claim_namespace: String,
    pub claim_resources: Vec<PodClaimResource>,
}

#[derive(Clone, Debug)]
struct PreparedClaim {
    namespace: String,
    name: String,
    uid: String,
    /// Per-driver prepared devices returned by `NodePrepareResources`.
    drivers: BTreeMap<String, Vec<DraDevice>>,
    /// Active pod UIDs referencing this claim.
    pods: BTreeSet<String>,
}

#[derive(Default)]
struct DraState {
    /// Prepared claims keyed by `ResourceClaim.metadata.uid`.
    claims: HashMap<String, PreparedClaim>,
    /// Per-pod mapping from `pod.spec.resourceClaims[].name` (or
    /// `EXTENDED_CLAIM_KEY`) to `ResourceClaim.metadata.uid`.
    pod_claims: HashMap<String, BTreeMap<String, String>>,
}

/// Manages kubelet-side DRA `NodePrepareResources` / `NodeUnprepareResources`
/// and CDI resolution into container runtime configs.
#[derive(Clone)]
pub struct DraManager {
    registry: DraPluginRegistry,
    cdi_dirs: Vec<PathBuf>,
    kubelet_root: Option<PathBuf>,
    state: Arc<Mutex<DraState>>,
}

impl core::fmt::Debug for DraManager {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DraManager")
            .field("cdi_dirs", &self.cdi_dirs)
            .finish_non_exhaustive()
    }
}

impl DraManager {
    /// Creates a DRA manager backed by `registry` and default CDI spec dirs.
    #[must_use]
    pub fn new(registry: DraPluginRegistry) -> Self {
        Self::with_cdi_dirs(
            registry,
            DEFAULT_CDI_SPEC_DIRS.iter().map(PathBuf::from).collect(),
        )
    }

    /// Creates a DRA manager with custom CDI spec directories (tests).
    #[must_use]
    pub fn with_cdi_dirs(registry: DraPluginRegistry, cdi_dirs: Vec<PathBuf>) -> Self {
        Self {
            registry,
            cdi_dirs,
            kubelet_root: None,
            state: Arc::new(Mutex::new(DraState::default())),
        }
    }

    /// Configures the kubelet root used to remap `/var/lib/kubelet/...` CDI
    /// mount host paths into the server's actual `<root>/csi/plugins/...` tree.
    #[must_use]
    pub fn with_kubelet_root(mut self, root: PathBuf) -> Self {
        self.kubelet_root = Some(root);
        self
    }

    /// Builds a [`DraManager`] from [`crate::KubeletConfig`] when DRA plugins are enabled.
    #[must_use]
    pub fn from_config(config: &crate::KubeletConfig) -> Option<Self> {
        let reg = config.dra_plugins.clone()?;
        let mgr = match config.cdi_spec_dirs.clone() {
            Some(dirs) => Self::with_cdi_dirs(reg, dirs),
            None => Self::new(reg),
        };
        Some(mgr.with_kubelet_root(config.root_dir.clone()))
    }

    /// Spawns the delayed `ResourceSlice` cleaner for a running kubelet's shared state.
    pub(crate) fn spawn_for_kubelet<E: crate::context::KubeletEnv>(
        &self,
        sh: &crate::context::Shared<E>,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_resource_slice_cleaner(
            Arc::clone(&sh.deps.client),
            sh.ctx.clone(),
            sh.config.node_name.clone(),
            DEFAULT_RESOURCE_SLICE_WIPE_DELAY,
            sh.shutdown.clone(),
        )
    }

    /// Resolves and merges container DRA CDI options onto `base`.
    ///
    /// # Errors
    /// Missing prepared claim, invalid CDI spec, or conflicting device/mount options.
    pub(crate) async fn apply_container_options(
        &self,
        base: DeviceRunOptions,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> Result<DeviceRunOptions> {
        let dra_opts = self.run_options(pod, container).await.map_err(|e| {
            err(
                ErrorKind::Config,
                format!("container {:?}: {e}", container.name),
            )
        })?;
        merge_run_options(base, dra_opts).map_err(|e| {
            err(
                ErrorKind::Config,
                format!("container {:?}: {e}", container.name),
            )
        })
    }

    /// Underlying plugin registry.
    #[must_use]
    pub fn registry(&self) -> &DraPluginRegistry {
        &self.registry
    }

    /// Snapshot of DRA devices allocated to `container` inside `pod`, backing
    /// kubelet's `PodResourcesLister` (`DynamicResource`).
    #[must_use]
    pub(crate) fn container_dynamic_resources(
        &self,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> Vec<PodDynamicResource> {
        let pod_uid = pod.metadata.uid.as_str();
        let container_claims = container.resources.claims.as_deref().unwrap_or(&[]);
        if container_claims.is_empty() {
            return Vec::new();
        }
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(pod_map) = st.pod_claims.get(pod_uid) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for claim_ref in container_claims {
            let Some(claim_uid) = pod_map.get(&claim_ref.name) else {
                continue;
            };
            let Some(prepared) = st.claims.get(claim_uid) else {
                continue;
            };
            let mut resources = Vec::new();
            for (driver, devices) in &prepared.drivers {
                for dev in devices {
                    let matches = claim_ref.request.is_empty()
                        || dev.request_names.is_empty()
                        || dev.request_names.iter().any(|r| r == &claim_ref.request);
                    if matches {
                        resources.push(PodClaimResource {
                            cdi_devices: dev.cdi_device_ids.clone(),
                            driver_name: driver.clone(),
                            pool_name: dev.pool_name.clone(),
                            device_name: dev.device_name.clone(),
                            share_id: dev.share_id.clone(),
                        });
                    }
                }
            }
            if !resources.is_empty() {
                out.push(PodDynamicResource {
                    claim_name: prepared.name.clone(),
                    claim_namespace: prepared.namespace.clone(),
                    claim_resources: resources,
                });
            }
        }
        out
    }

    /// Returns `true` if `pod` references any `ResourceClaim` (direct,
    /// template-backed, or extended-resource-backed).
    #[must_use]
    pub fn pod_has_claims(pod: &v1::Pod) -> bool {
        !pod.spec.resource_claims.is_empty()
            || pod
                .status
                .extended_resource_claim_status
                .as_deref()
                .is_some_and(|s| !s.resource_claim_name.is_empty())
    }

    /// Prepares every `ResourceClaim` referenced by `pod` (even if no
    /// container uses it, matching upstream `PrepareResources`).
    ///
    /// # Errors
    /// API failures, unallocated claims, unregistered DRA drivers, or failed
    /// `NodePrepareResources` RPCs.
    pub async fn prepare_pod<C: RkClient>(
        &self,
        client: &C,
        ctx: &RequestContext,
        pod: &v1::Pod,
    ) -> Result<()> {
        if !Self::pod_has_claims(pod) {
            return Ok(());
        }
        let pod_uid = pod.metadata.uid.clone();
        let ns = pod.metadata.namespace.as_str();
        let refs = resolve_pod_claim_names(pod)?;
        let mut resolved_uids: BTreeMap<String, String> = BTreeMap::new();

        for (pod_claim_name, k8s_claim_name) in refs {
            let claim = client
                .get_typed::<ResourceClaimObj>(
                    ctx,
                    NamespaceScope::Namespaced(ns.to_owned()),
                    &k8s_claim_name,
                    &GetOptions::default(),
                )
                .await
                .map_err(|e| Error::api("get ResourceClaim", e))?
                .0;
            let claim_uid = claim.metadata.uid.clone();
            if claim_uid.is_empty() {
                return Err(err(
                    ErrorKind::Config,
                    format!("ResourceClaim {ns}/{k8s_claim_name} has empty UID"),
                ));
            }
            let drivers = allocated_drivers(&claim, ns, &k8s_claim_name)?;
            let missing_drivers: Vec<String> = {
                let st = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match st.claims.get(&claim_uid) {
                    Some(existing) => drivers
                        .iter()
                        .filter(|d| !existing.drivers.contains_key(*d))
                        .cloned()
                        .collect(),
                    None => drivers,
                }
            };

            let mut newly_prepared: BTreeMap<String, Vec<DraDevice>> = BTreeMap::new();
            for driver in missing_drivers {
                let plugin = self.registry.get(&driver).ok_or_else(|| {
                    err(
                        ErrorKind::Config,
                        format!(
                            "DRA driver {driver:?} is not registered for ResourceClaim {ns}/{k8s_claim_name}"
                        ),
                    )
                })?;
                let req = vec![DraClaim {
                    namespace: ns.to_owned(),
                    uid: claim_uid.clone(),
                    name: k8s_claim_name.clone(),
                }];
                let resp = plugin
                    .client
                    .node_prepare_resources(req)
                    .await
                    .map_err(|s| {
                        err(
                            ErrorKind::Runtime,
                            format!(
                                "DRA driver {driver:?} NodePrepareResources failed for {ns}/{k8s_claim_name}: {s}"
                            ),
                        )
                    })?;
                let Some(result) = resp.claims.get(&claim_uid) else {
                    return Err(err(
                        ErrorKind::Runtime,
                        format!(
                            "DRA driver {driver:?} omitted claim UID {claim_uid} from NodePrepareResourcesResponse"
                        ),
                    ));
                };
                if !result.error.is_empty() {
                    return Err(err(
                        ErrorKind::Runtime,
                        format!(
                            "DRA driver {driver:?} failed to prepare {ns}/{k8s_claim_name}: {}",
                            result.error
                        ),
                    ));
                }
                newly_prepared.insert(driver, result.devices.clone());
            }

            let claim_ns = ns.to_owned();
            {
                let mut st = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entry = st
                    .claims
                    .entry(claim_uid.clone())
                    .or_insert_with(|| PreparedClaim {
                        namespace: claim_ns,
                        name: k8s_claim_name.clone(),
                        uid: claim_uid.clone(),
                        drivers: BTreeMap::new(),
                        pods: BTreeSet::new(),
                    });
                for (driver, devs) in newly_prepared {
                    entry.drivers.insert(driver, devs);
                }
                entry.pods.insert(pod_uid.clone());
            }
            resolved_uids.insert(pod_claim_name, claim_uid);
        }

        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.pod_claims.insert(pod_uid, resolved_uids);
        Ok(())
    }

    /// Resolves the CDI devices, mounts, and env vars for `container` from the
    /// pod's prepared DRA claims.
    ///
    /// # Errors
    /// Missing prepared claim or invalid/missing CDI spec.
    pub async fn run_options(
        &self,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> std::result::Result<DeviceRunOptions, String> {
        let cdi_ids = self.collect_container_cdi_ids(pod, container)?;
        if cdi_ids.is_empty() {
            return Ok(DeviceRunOptions::default());
        }
        let dirs = self.cdi_dirs.clone();
        let kubelet_root = self.kubelet_root.clone();
        tokio::task::spawn_blocking(move || {
            let mut opts = resolve_in_dirs(&dirs, &cdi_ids)?;
            if let Some(root) = kubelet_root.as_deref() {
                for m in &mut opts.mounts {
                    let mapped = crate::volumes_local::host_path_for(root, &m.host_path);
                    m.host_path = mapped.to_string_lossy().into_owned();
                }
            }
            Ok(opts)
        })
        .await
        .map_err(|e| format!("DRA CDI resolution task failed: {e}"))?
    }

    fn collect_container_cdi_ids(
        &self,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> std::result::Result<Vec<String>, String> {
        let pod_uid = pod.metadata.uid.as_str();
        let ext_requests: Vec<String> = pod
            .status
            .extended_resource_claim_status
            .as_deref()
            .and_then(|s| s.request_mappings.as_deref())
            .map(|mappings| {
                mappings
                    .iter()
                    .filter(|m| m.container_name == container.name)
                    .map(|m| m.request_name.clone())
                    .collect()
            })
            .unwrap_or_default();

        let container_claims = container.resources.claims.as_deref().unwrap_or(&[]);
        if container_claims.is_empty() && ext_requests.is_empty() {
            return Ok(Vec::new());
        }

        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(pod_map) = st.pod_claims.get(pod_uid) else {
            drop(st);
            return Err(format!(
                "DRA claims for pod {}/{} ({pod_uid}) are not prepared",
                pod.metadata.namespace, pod.metadata.name
            ));
        };

        let mut cdi_ids = Vec::new();
        for claim_ref in container_claims {
            let Some(claim_uid) = pod_map.get(&claim_ref.name) else {
                if pod_claim_waived(pod, &claim_ref.name) {
                    // Upstream `GetResources`: no claim was generated for this
                    // slot on purpose, so the container gets no devices from it.
                    continue;
                }
                drop(st);
                return Err(format!(
                    "DRA claim {:?} referenced by container {:?} is not prepared",
                    claim_ref.name, container.name
                ));
            };
            let Some(prepared) = st.claims.get(claim_uid) else {
                let missing_uid = claim_uid.clone();
                drop(st);
                return Err(format!(
                    "DRA claim {:?} ({missing_uid}) missing prepared state",
                    claim_ref.name
                ));
            };
            collect_matching_cdi(prepared, &claim_ref.request, &mut cdi_ids);
        }

        if !ext_requests.is_empty() {
            if let Some(ext_uid) = pod_map.get(EXTENDED_CLAIM_KEY) {
                if let Some(prepared) = st.claims.get(ext_uid) {
                    for req_name in &ext_requests {
                        collect_matching_cdi(prepared, req_name, &mut cdi_ids);
                    }
                }
            }
        }
        Ok(cdi_ids)
    }

    /// Releases `pod_uid`'s references to all prepared DRA claims and calls
    /// `NodeUnprepareResources` for any claim no longer referenced by any pod.
    pub async fn unprepare_pod(&self, pod_uid: &str) {
        let to_unprepare: Vec<PreparedClaim> = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _removed_pod = st.pod_claims.remove(pod_uid);
            let mut empty_uids = Vec::new();
            for (uid, claim) in &mut st.claims {
                claim.pods.remove(pod_uid);
                if claim.pods.is_empty() {
                    empty_uids.push(uid.clone());
                }
            }
            empty_uids
                .into_iter()
                .filter_map(|uid| st.claims.remove(&uid))
                .collect()
        };

        for claim in to_unprepare {
            for driver in claim.drivers.keys() {
                let Some(plugin) = self.registry.get(driver) else {
                    continue;
                };
                let req = vec![DraClaim {
                    namespace: claim.namespace.clone(),
                    uid: claim.uid.clone(),
                    name: claim.name.clone(),
                }];
                let _res = plugin.client.node_unprepare_resources(req).await;
            }
        }
    }

    /// Spawns a background task that watches [`DraPluginRegistry`] for driver
    /// deregistrations and deletes stale node-scoped `ResourceSlice`s after
    /// `wipe_delay` if no plugin for that driver re-registered.
    #[must_use]
    pub fn spawn_resource_slice_cleaner<C: RkClient + 'static>(
        &self,
        client: Arc<C>,
        ctx: RequestContext,
        node_name: String,
        wipe_delay: Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let registry = self.registry.clone();
        let mut rx = registry.subscribe();
        tokio::spawn(async move {
            let mut pending: BTreeMap<String, tokio::time::Instant> = BTreeMap::new();
            loop {
                let next_deadline = pending.values().copied().min();
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    ev = rx.recv() => match ev {
                        Ok(DraRegistryEvent::Registered { driver, .. }) => {
                            pending.remove(&driver);
                        }
                        Ok(DraRegistryEvent::Deregistered { driver, remaining: 0, .. }) => {
                            pending.insert(driver, tokio::time::Instant::now() + wipe_delay);
                        }
                        Ok(DraRegistryEvent::Deregistered { .. })
                        | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                    () = async {
                        match next_deadline {
                            Some(deadline) => tokio::time::sleep_until(deadline).await,
                            None => core::future::pending::<()>().await,
                        }
                    } => {
                        let now = tokio::time::Instant::now();
                        let due: Vec<String> = pending
                            .iter()
                            .filter(|(_, at)| **at <= now)
                            .map(|(driver, _)| driver.clone())
                            .collect();
                        for driver in due {
                            pending.remove(&driver);
                            if !registry.has_driver(&driver) {
                                wipe_driver_resource_slices(&*client, &ctx, &node_name, &driver)
                                    .await;
                            }
                        }
                    }
                }
            }
        })
    }
}

async fn wipe_driver_resource_slices<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node_name: &str,
    driver: &str,
) {
    // Upstream kubelet (`pkg/kubelet/cm/dra/plugin/dra_plugin_manager.go`) uses
    // `DeleteCollection` with `spec.nodeName` + `spec.driver` field selectors:
    // `system:node` RBAC grants only `deletecollection` (not `list`/`delete`) on
    // `resource.k8s.io/resourceslices`.
    let opts = DeleteCollectionOptions {
        list: ListOptions {
            field_selector: format!("spec.nodeName={node_name},spec.driver={driver}"),
            ..ListOptions::default()
        },
        delete: DeleteOptions::default(),
    };
    let _deleted = client
        .delete_collection(ctx, &CollectionRef::cluster(ResourceSliceObj::gvr()), &opts)
        .await;
}

fn collect_matching_cdi(prepared: &PreparedClaim, request: &str, out: &mut Vec<String>) {
    for devices in prepared.drivers.values() {
        for dev in devices {
            let matches = request.is_empty()
                || dev.request_names.is_empty()
                || dev.request_names.iter().any(|r| r == request);
            if matches {
                for id in &dev.cdi_device_ids {
                    if !out.contains(id) {
                        out.push(id.clone());
                    }
                }
            }
        }
    }
}

/// Upstream `resourceclaim.Name` returning a nil name: `pod_claim_name` is a
/// template-backed slot whose `status.resourceClaimStatuses` entry records no
/// `resourceClaimName`, i.e. the claim is not needed and the pod runs without it.
fn pod_claim_waived(pod: &v1::Pod, pod_claim_name: &str) -> bool {
    pod.spec.resource_claims.iter().any(|c| {
        c.name == pod_claim_name
            && c.resource_claim_name.as_deref().is_none_or(str::is_empty)
            && c.resource_claim_template_name
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            && pod
                .status
                .resource_claim_statuses
                .iter()
                .any(|s| s.name == pod_claim_name && s.resource_claim_name.is_none())
    })
}

/// Pairs each `pod.spec.resourceClaims` slot with the `ResourceClaim` it uses.
/// A template-backed slot without a status entry is not created yet (error);
/// one whose entry records no name is waived and skipped (upstream
/// `resourceclaim.Name` → nil, e2e "runs a pod without a generated resource claim").
fn resolve_pod_claim_names(pod: &v1::Pod) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for c in &pod.spec.resource_claims {
        if let Some(name) = c.resource_claim_name.as_deref().filter(|s| !s.is_empty()) {
            out.push((c.name.clone(), name.to_owned()));
        } else if c
            .resource_claim_template_name
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        {
            let status = pod
                .status
                .resource_claim_statuses
                .iter()
                .find(|s| s.name == c.name);
            if status.is_some_and(|s| s.resource_claim_name.is_none()) {
                continue;
            }
            let resolved = status
                .and_then(|s| s.resource_claim_name.as_deref())
                .filter(|s| !s.is_empty());
            match resolved {
                Some(name) => out.push((c.name.clone(), name.to_owned())),
                None => {
                    return Err(err(
                        ErrorKind::Config,
                        format!(
                            "pod {}/{}: ResourceClaim for template {:?} not created yet",
                            pod.metadata.namespace, pod.metadata.name, c.name
                        ),
                    ));
                }
            }
        }
    }
    if let Some(ext) = pod.status.extended_resource_claim_status.as_deref() {
        if !ext.resource_claim_name.is_empty() {
            out.push((
                EXTENDED_CLAIM_KEY.to_owned(),
                ext.resource_claim_name.clone(),
            ));
        }
    }
    Ok(out)
}

fn allocated_drivers(claim: &ResourceClaim, ns: &str, name: &str) -> Result<Vec<String>> {
    let Some(alloc) = claim.status.allocation.as_deref() else {
        return Err(err(
            ErrorKind::Config,
            format!("ResourceClaim {ns}/{name} is not allocated yet"),
        ));
    };
    let mut seen = BTreeSet::new();
    for r in &alloc.devices.results {
        if !r.driver.is_empty() {
            seen.insert(r.driver.clone());
        }
    }
    Ok(seen.into_iter().collect())
}

/// Merges two [`DeviceRunOptions`] (device plugins + DRA CDI), preserving
/// device/mount deduplication and env ordering.
///
/// # Errors
/// Conflicting container device paths across device plugins and DRA.
pub fn merge_run_options(
    mut base: DeviceRunOptions,
    extra: DeviceRunOptions,
) -> std::result::Result<DeviceRunOptions, String> {
    for d in extra.devices {
        match base
            .devices
            .iter()
            .find(|x| x.container_path == d.container_path)
        {
            Some(existing) if *existing == d => {}
            Some(existing) => {
                return Err(format!(
                    "device {} mapped from both {} and {}",
                    d.container_path, existing.host_path, d.host_path
                ));
            }
            None => base.devices.push(d),
        }
    }
    for m in extra.mounts {
        if !base
            .mounts
            .iter()
            .any(|x| x.container_path == m.container_path && x.host_path == m.host_path)
        {
            base.mounts.push(m);
        }
    }
    for (k, v) in extra.envs {
        match base.envs.iter_mut().find(|(ek, _)| *ek == k) {
            Some(slot) => slot.1 = v,
            None => base.envs.push((k, v)),
        }
    }
    base.warnings.extend(extra.warnings);
    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLOT: &str = "my-inline-claim";

    /// Upstream DRA e2e "runs a pod without a generated resource claim": a
    /// template-backed slot whose container uses it; `status` is the slot's
    /// `resourceClaimStatuses` entry (`None`: no entry yet).
    fn template_pod(status: Option<Option<&str>>) -> v1::Pod {
        let mut pod = v1::Pod::default();
        pod.metadata.namespace = "dra-1".to_owned();
        pod.metadata.name = "tester-1".to_owned();
        pod.metadata.uid = "pod-uid".to_owned();
        pod.spec.resource_claims = vec![v1::PodResourceClaim {
            name: SLOT.to_owned(),
            resource_claim_name: None,
            resource_claim_template_name: Some("tmpl".to_owned()),
        }];
        pod.spec.containers = Some(vec![claim_container(SLOT)]);
        if let Some(name) = status {
            pod.status.resource_claim_statuses = vec![v1::PodResourceClaimStatus {
                name: SLOT.to_owned(),
                resource_claim_name: name.map(str::to_owned),
            }];
        }
        pod
    }

    fn claim_container(claim: &str) -> v1::Container {
        v1::Container {
            name: "c0".to_owned(),
            resources: v1::ResourceRequirements {
                claims: Some(vec![v1::ResourceClaim {
                    name: claim.to_owned(),
                    request: String::new(),
                }]),
                ..v1::ResourceRequirements::default()
            },
            ..v1::Container::default()
        }
    }

    #[test]
    fn resolve_pod_claim_names_follows_upstream_resourceclaim_name() {
        let names = |status| resolve_pod_claim_names(&template_pod(status));
        // No status entry yet: the claim controller has not run.
        let e = names(None).unwrap_err().to_string();
        assert!(e.contains("not created yet"), "{e}");
        // Entry without a name: the claim is not needed (waived).
        assert_eq!(names(Some(None)).unwrap(), Vec::new());
        // An empty name is not a claim.
        assert!(names(Some(Some(""))).is_err());
        assert_eq!(
            names(Some(Some("tester-1-my-inline-claim-x"))).unwrap(),
            [(SLOT.to_owned(), "tester-1-my-inline-claim-x".to_owned())]
        );
        assert!(pod_claim_waived(&template_pod(Some(None)), SLOT));
        assert!(!pod_claim_waived(&template_pod(None), SLOT));
        assert!(!pod_claim_waived(&template_pod(Some(Some("c"))), SLOT));
    }

    #[tokio::test]
    async fn pod_with_waived_template_claim_prepares_and_runs_without_it() {
        let clock: crate::clock::SharedClock = Arc::new(crate::clock::SystemClock);
        let api = crate::fake::FakeApiServer::new(clock);
        let ctx = RequestContext::new(rk_client_api::Identity::node("n1").expect("id"));
        let mgr = DraManager::new(DraPluginRegistry::new());

        let waived = template_pod(Some(None));
        assert!(DraManager::pod_has_claims(&waived));
        mgr.prepare_pod(&api, &ctx, &waived).await.expect("prepare");
        assert!(api.calls().is_empty(), "{:?}", api.calls());
        let c = &waived.spec.containers.as_ref().expect("containers")[0];
        let opts = mgr.run_options(&waived, c).await.expect("run_options");
        assert_eq!(opts, DeviceRunOptions::default());
        assert!(mgr.container_dynamic_resources(&waived, c).is_empty());

        // Not created yet: still an error, retried by the pod worker.
        let pending = template_pod(None);
        let e = mgr.prepare_pod(&api, &ctx, &pending).await.unwrap_err();
        assert!(e.to_string().contains("not created yet"), "{e}");
        // A container claim that is neither prepared nor waived fails.
        let other = claim_container("other");
        let e = mgr.run_options(&waived, &other).await.unwrap_err();
        assert!(e.contains("is not prepared"), "{e}");
    }

    #[test]
    fn collect_matching_cdi_filters_by_request_name() {
        let mut drivers = BTreeMap::new();
        drivers.insert(
            "test.dra.io".to_owned(),
            vec![
                DraDevice {
                    request_names: vec!["req-a".to_owned()],
                    pool_name: "p".to_owned(),
                    device_name: "d0".to_owned(),
                    cdi_device_ids: vec!["test.dra.io/dev=d0".to_owned()],
                    share_id: String::new(),
                },
                DraDevice {
                    request_names: vec!["req-b".to_owned()],
                    pool_name: "p".to_owned(),
                    device_name: "d1".to_owned(),
                    cdi_device_ids: vec!["test.dra.io/dev=d1".to_owned()],
                    share_id: String::new(),
                },
                DraDevice {
                    request_names: Vec::new(),
                    pool_name: "p".to_owned(),
                    device_name: "d-all".to_owned(),
                    cdi_device_ids: vec!["test.dra.io/dev=all".to_owned()],
                    share_id: String::new(),
                },
            ],
        );
        let prepared = PreparedClaim {
            namespace: "default".to_owned(),
            name: "c1".to_owned(),
            uid: "uid-1".to_owned(),
            drivers,
            pods: BTreeSet::new(),
        };
        let mut only_a = Vec::new();
        collect_matching_cdi(&prepared, "req-a", &mut only_a);
        assert_eq!(only_a, vec!["test.dra.io/dev=d0", "test.dra.io/dev=all"]);

        let mut all = Vec::new();
        collect_matching_cdi(&prepared, "", &mut all);
        assert_eq!(
            all,
            vec![
                "test.dra.io/dev=d0",
                "test.dra.io/dev=d1",
                "test.dra.io/dev=all"
            ]
        );
    }

    #[tokio::test]
    async fn cdi_mounts_remap_kubelet_plugin_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cdi_path = dir.path().join("meta.json");
        std::fs::write(
            &cdi_path,
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "dra.example.com/meta",
              "devices": [{
                "name": "d0",
                "containerEdits": {
                  "mounts": [
                    {
                      "hostPath": "/var/lib/kubelet/plugins/dra.example.com/dra-device-metadata/c/r/metadata.json",
                      "containerPath": "/var/run/kubernetes.io/dra-device-attributes/metadata.json",
                      "options": ["ro", "bind"]
                    },
                    {
                      "hostPath": "/tmp/custom-host-file",
                      "containerPath": "/custom"
                    }
                  ]
                }
              }]
            }"#,
        )
        .expect("write cdi");

        let kubelet_root = PathBuf::from("/var/lib/rustkube/node-1/kubelet");
        let mgr = DraManager::with_cdi_dirs(DraPluginRegistry::new(), vec![dir.path().to_owned()])
            .with_kubelet_root(kubelet_root.clone());
        {
            let mut st = mgr.state.lock().expect("lock");
            let mut drivers = BTreeMap::new();
            drivers.insert(
                "dra.example.com".to_owned(),
                vec![DraDevice {
                    request_names: vec!["req0".to_owned()],
                    pool_name: "p".to_owned(),
                    device_name: "d0".to_owned(),
                    cdi_device_ids: vec!["dra.example.com/meta=d0".to_owned()],
                    share_id: String::new(),
                }],
            );
            st.claims.insert(
                "claim-uid".to_owned(),
                PreparedClaim {
                    namespace: "default".to_owned(),
                    name: "c".to_owned(),
                    uid: "claim-uid".to_owned(),
                    drivers,
                    pods: BTreeSet::from(["pod-uid".to_owned()]),
                },
            );
            st.pod_claims.insert(
                "pod-uid".to_owned(),
                BTreeMap::from([("rc".to_owned(), "claim-uid".to_owned())]),
            );
        }
        let mut pod = v1::Pod::default();
        pod.metadata.uid = "pod-uid".to_owned();
        let container = v1::Container {
            name: "c0".to_owned(),
            resources: v1::ResourceRequirements {
                claims: Some(vec![v1::ResourceClaim {
                    name: "rc".to_owned(),
                    request: "req0".to_owned(),
                }]),
                ..v1::ResourceRequirements::default()
            },
            ..v1::Container::default()
        };

        let opts = mgr
            .run_options(&pod, &container)
            .await
            .expect("run_options");
        assert_eq!(opts.mounts.len(), 2);
        assert_eq!(
            opts.mounts[0].host_path,
            kubelet_root
                .join("csi/plugins/dra.example.com/dra-device-metadata/c/r/metadata.json")
                .to_string_lossy()
        );
        assert_eq!(opts.mounts[1].host_path, "/tmp/custom-host-file");
    }
}
