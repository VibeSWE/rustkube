//! Operation-time gate of the node CSI stack (rc16 shard C RC16FC-02,
//! RC16FC-05, RC16FC-06; rc17 audit2 rounds 1 and 2).
//!
//! The volume manager retries `NodeStageVolume` / `NodePublishVolume` on
//! its own (backoff, driver outages) from the spec it was handed. Upstream
//! re-derives the inputs inside **every** mount attempt
//! (`operationGenerator` `checkNodeAffinity`, `csiAttacher.MountDevice` /
//! `csiMountMgr.SetUpAt` `getFSGroupPolicy` and
//! `getCredentialsFromSecret`), so [`GatedBackend::refresh_spec`] re-derives
//! the **whole** decision from current state right before each of those
//! operations of a kubelet PVC publication, retries included:
//!
//! * the publication is looked up per **pod and volume** (a stage uses one
//!   of its consumers): two PVs naming one volume handle on this node are
//!   refused when the second pod registers, so one pod's retry can never
//!   run with another PV's identity or Secret;
//! * the bound PV is re-read as the node: it must still be the PV (UID)
//!   the kubelet resolved, and the kubelet's own derivation
//!   ([`operation_csi_volume`]) must still yield a CSI volume of this
//!   driver / handle. An adopted local-path PV that left `Retain` holds;
//!   the local volume context (with the ownership handoff the PV
//!   **currently** carries), the `fsGroupPolicy` (current `CSIDriver`) and
//!   the access modes replace the planned ones;
//! * its required `nodeAffinity` must admit this node's **current** labels
//!   (only new stages / publications are gated: one already in place is
//!   never re-run, so drift never touches a running pod);
//! * only the Secret of the operation is read, from the PV's current
//!   reference: `nodeStageSecretRef` for an actual stage,
//!   `nodePublishSecretRef` for each publication attempt.
//!
//! A failed check fails only that attempt (`UNAVAILABLE`, retried with the
//! manager's backoff, the message carrying no Secret value) before anything
//! is written or sent: nothing already staged or published is touched.
//!
//! Driver errors of a request that carried node secrets are reduced to the
//! RPC name and gRPC code ([`redacted_status`]) before the volume manager
//! stores them: a driver may echo a rejected credential, and these errors
//! reach `last_error`, mount timeouts and `FailedMount` events.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::core_v1 as v1;
use rk_client_api::{GetOptions, Identity, NamespaceScope, RequestContext, RkClient};
use rk_csi_node::csi::{
    NodeExpandVolumeRequest, NodePublishVolumeRequest, NodeStageVolumeRequest,
    NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest,
};
use rk_csi_node::{Code, NodeCapabilities, Status};
use rk_kubelet::api::PvObj;
use rk_kubelet::volumes::{
    CsiVolume, SecretRef, node_affinity_hold, node_secrets, operation_csi_volume,
};
use rk_volume_manager::{CsiOperation, CsiVolumeSpec, PodUid, VolumeBackend, redacted_status};

/// What the kubelet resolved one pod's PV-backed CSI publication from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GateEntry {
    pv_name: String,
    pv_uid: String,
    stage_ref: Option<SecretRef>,
    publish_ref: Option<SecretRef>,
}

impl GateEntry {
    fn of(volume: &CsiVolume) -> Self {
        Self {
            pv_name: volume.pv_name.clone(),
            pv_uid: volume.pv_uid.clone(),
            stage_ref: volume.node_stage_secret_ref.clone(),
            publish_ref: volume.node_publish_secret_ref.clone(),
        }
    }

    /// Same PV identity (name, and UID when both are known).
    fn same_pv(&self, other: &Self) -> bool {
        self.pv_name == other.pv_name
            && (self.pv_uid.is_empty() || other.pv_uid.is_empty() || self.pv_uid == other.pv_uid)
    }
}

/// The gated RPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateOp {
    /// `NodeStageVolume`.
    Stage,
    /// `NodePublishVolume`.
    Publish,
}

impl GateOp {
    const fn rpc(self) -> &'static str {
        match self {
            Self::Stage => "NodeStageVolume",
            Self::Publish => "NodePublishVolume",
        }
    }

    const fn field(self) -> &'static str {
        match self {
            Self::Stage => "nodeStageSecretRef",
            Self::Publish => "nodePublishSecretRef",
        }
    }
}

/// A held attempt: `UNAVAILABLE` (retried by the volume manager; never the
/// `FAILED_PRECONDITION` that makes a publish re-stage).
#[cold]
#[inline(never)]
fn hold(op: GateOp, why: impl core::fmt::Display) -> Status {
    Status::new(Code::Unavailable, format!("{} held: {why}", op.rpc()))
}

/// The decision of one operation, re-derived from current state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fresh {
    /// The volume context (for an adopted local-path PV: path, origin and
    /// the ownership handoff the PV carries now).
    volume_attributes: BTreeMap<String, String>,
    /// `CSIDriver.spec.fsGroupPolicy`, or the adopted `local` policy.
    fs_group_policy: String,
    /// The PV's current `accessModes`.
    access_modes: Vec<String>,
    /// The node secrets of this operation only.
    secrets: BTreeMap<String, String>,
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Re-validates a PV publication and re-derives one operation's inputs.
pub(crate) trait OpResolver: Send + Sync + 'static {
    /// The current decision for `op` on `driver` / `volume_id`, or the hold.
    fn resolve<'a>(
        &'a self,
        driver: &'a str,
        volume_id: &'a str,
        entry: &'a GateEntry,
        op: GateOp,
    ) -> BoxFuture<'a, Result<Fresh, Status>>;
}

/// [`OpResolver`] over the API, as `system:node:<node>` (the node
/// authorizer admits exactly the PVs and Secrets of this node's pods).
pub(crate) struct ApiResolver<C> {
    client: C,
    ctx: RequestContext,
    node: String,
}

impl<C> ApiResolver<C> {
    /// Resolver for `node` through `client`.
    ///
    /// # Errors
    /// `node` is not a valid identity component.
    pub(crate) fn new(client: C, node: &str) -> Result<Self, String> {
        let identity = Identity::node(node).map_err(|e| format!("CSI gate identity: {e}"))?;
        Ok(Self {
            client,
            ctx: RequestContext::new(identity),
            node: node.to_owned(),
        })
    }
}

/// Why `pv` is no longer the PV of `entry` serving `driver` / `volume_id`.
fn identity_mismatch(
    entry: &GateEntry,
    driver: &str,
    volume_id: &str,
    pv: &v1::PersistentVolume,
) -> Option<String> {
    let name = &entry.pv_name;
    if !entry.pv_uid.is_empty() && pv.metadata.uid != entry.pv_uid {
        return Some(format!(
            "persistentvolume {name} was replaced (uid {} is not {})",
            pv.metadata.uid, entry.pv_uid
        ));
    }
    let src = &pv.spec.persistent_volume_source;
    let same = match src.csi.as_deref() {
        Some(csi) => csi.driver == driver && csi.volume_handle == volume_id,
        // An adopted local-path PV: served under its own name.
        None => volume_id == name && (src.local.is_some() || src.host_path.is_some()),
    };
    (!same).then(|| format!("persistentvolume {name} no longer names volume {driver}/{volume_id}"))
}

impl<C: RkClient + Send + Sync + 'static> ApiResolver<C> {
    async fn check(
        &self,
        driver: &str,
        volume_id: &str,
        entry: &GateEntry,
        op: GateOp,
    ) -> Result<Fresh, Status> {
        let pv_name = entry.pv_name.as_str();
        let got = Box::pin(self.client.get_typed::<PvObj>(
            &self.ctx,
            NamespaceScope::Cluster,
            pv_name,
            &GetOptions::default(),
        ))
        .await;
        let pv = match got {
            Ok(pv) => pv.0,
            Err(e) if e.is_not_found() => {
                return Err(hold(op, format!("persistentvolume {pv_name} not found")));
            }
            Err(e) => return Err(hold(op, format!("read persistentvolume {pv_name}: {e}"))),
        };
        if let Some(why) = identity_mismatch(entry, driver, volume_id, &pv) {
            return Err(hold(op, why));
        }
        let derived =
            match Box::pin(operation_csi_volume(&self.client, &self.ctx, pv_name, &pv)).await {
                Ok(Ok(v)) => v,
                Ok(Err(why)) => return Err(hold(op, why)),
                Err(e) => return Err(hold(op, e)),
            };
        // An adopted local-path PV is identified by its name and source kind
        // (checked above); a CSI PV also by its driver.
        let csi_pv = pv.spec.persistent_volume_source.csi.is_some();
        if derived.volume_handle != volume_id || (csi_pv && derived.driver != driver) {
            return Err(hold(
                op,
                format!("persistentvolume {pv_name} no longer names volume {driver}/{volume_id}"),
            ));
        }
        match Box::pin(node_affinity_hold(
            &self.client,
            &self.ctx,
            pv_name,
            &pv,
            &self.node,
        ))
        .await
        {
            Ok(None) => {}
            Ok(Some(why)) => return Err(hold(op, why)),
            Err(e) => return Err(hold(op, e)),
        }
        let src = pv.spec.persistent_volume_source.csi.as_deref();
        let reference = src.and_then(|c| match op {
            GateOp::Stage => c.node_stage_secret_ref.as_deref(),
            GateOp::Publish => c.node_publish_secret_ref.as_deref(),
        });
        let secrets = match Box::pin(node_secrets(
            &self.client,
            &self.ctx,
            pv_name,
            op.field(),
            reference,
        ))
        .await
        {
            Ok(Ok(secrets)) => secrets.0,
            Ok(Err(why)) => return Err(hold(op, why)),
            Err(e) => return Err(hold(op, e)),
        };
        Ok(Fresh {
            volume_attributes: derived.volume_attributes,
            fs_group_policy: derived.fs_group_policy,
            access_modes: derived.access_modes,
            secrets,
        })
    }
}

impl<C: RkClient + Send + Sync + 'static> OpResolver for ApiResolver<C> {
    fn resolve<'a>(
        &'a self,
        driver: &'a str,
        volume_id: &'a str,
        entry: &'a GateEntry,
        op: GateOp,
    ) -> BoxFuture<'a, Result<Fresh, Status>> {
        Box::pin(self.check(driver, volume_id, entry, op))
    }
}

/// `(pod uid, driver, volume handle)`.
type EntryKey = (String, String, String);

/// A pod's registered entries, kept to restore them when the volume
/// manager refuses the pod ([`Gate::restore`]).
pub(crate) type Registered = Vec<(EntryKey, GateEntry)>;

/// The kubelet PV publications the node CSI stack serves, per pod and
/// volume, and how to re-derive their operations.
pub(crate) struct Gate {
    entries: Mutex<BTreeMap<EntryKey, GateEntry>>,
    resolver: Option<Arc<dyn OpResolver>>,
}

impl core::fmt::Debug for Gate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Gate")
            .field("api", &self.resolver.is_some())
            .finish_non_exhaustive()
    }
}

impl Gate {
    /// A gate re-validating through `resolver` (`None`: no API client; a
    /// configured node Secret reference then holds its operation).
    pub(crate) fn new(resolver: Option<Arc<dyn OpResolver>>) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            resolver,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<EntryKey, GateEntry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces pod `pod`'s entries with the PVs of `volumes` (before they
    /// are handed to the volume manager) and returns the previous ones.
    /// Inline volumes (no PV) are not gated.
    ///
    /// # Errors
    /// Another pod on this node uses one of these volume handles through a
    /// different PV: nothing changes (upstream would serve two PVs of one
    /// handle as one device; here they could not be told apart per
    /// operation).
    pub(crate) fn register(
        &self,
        pod: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<Registered, String> {
        let mut entries = self.lock();
        let mut next = BTreeMap::new();
        for (_, v) in volumes.iter().filter(|(_, v)| !v.pv_name.is_empty()) {
            let entry = GateEntry::of(v);
            let conflict = entries.iter().find(|((p, d, h), e)| {
                p != pod && *d == v.driver && *h == v.volume_handle && !e.same_pv(&entry)
            });
            if let Some(((other, _, _), e)) = conflict {
                return Err(format!(
                    "volume {}/{} of persistentvolume {} is already in use on this node by \
                     pod {other} through persistentvolume {}",
                    v.driver, v.volume_handle, v.pv_name, e.pv_name
                ));
            }
            next.insert(
                (pod.to_owned(), v.driver.clone(), v.volume_handle.clone()),
                entry,
            );
        }
        let previous = Self::take(&mut entries, pod);
        entries.extend(next);
        Ok(previous)
    }

    /// Puts back what [`Self::register`] replaced.
    pub(crate) fn restore(&self, pod: &str, previous: Registered) {
        let mut entries = self.lock();
        Self::take(&mut entries, pod);
        entries.extend(previous);
    }

    /// Drops pod `pod`'s entries (once its volumes are torn down).
    pub(crate) fn retire(&self, pod: &str) {
        Self::take(&mut self.lock(), pod);
    }

    fn take(entries: &mut BTreeMap<EntryKey, GateEntry>, pod: &str) -> Registered {
        let keys: Vec<EntryKey> = entries
            .keys()
            .filter(|(p, _, _)| p == pod)
            .cloned()
            .collect();
        keys.into_iter()
            .filter_map(|k| entries.remove(&k).map(|e| (k, e)))
            .collect()
    }

    /// The entry `op` runs for: the publishing pod's, or (stage) the first
    /// consumer's (one PV per handle, see [`Self::register`]).
    fn entry_for(&self, op: &CsiOperation, driver: &str, handle: &str) -> Option<GateEntry> {
        let entries = self.lock();
        let get = |pod: &PodUid| {
            entries
                .get(&(
                    pod.as_str().to_owned(),
                    driver.to_owned(),
                    handle.to_owned(),
                ))
                .cloned()
        };
        match op {
            CsiOperation::Publish { pod } => get(pod),
            CsiOperation::Stage { consumers } => consumers.iter().find_map(get),
        }
    }

    /// `spec` re-derived for `op` (`Ok(None)`: an inline volume, sent
    /// unchanged), or the hold.
    pub(crate) async fn refresh(
        &self,
        op: &CsiOperation,
        spec: &CsiVolumeSpec,
    ) -> Result<Option<CsiVolumeSpec>, Status> {
        if spec.ephemeral || spec.pv_name.as_deref().is_none_or(str::is_empty) {
            return Ok(None);
        }
        let kind = match op {
            CsiOperation::Stage { .. } => GateOp::Stage,
            CsiOperation::Publish { .. } => GateOp::Publish,
        };
        let (driver, handle) = (spec.driver.as_str(), spec.volume_handle.as_str());
        let Some(entry) = self.entry_for(op, driver, handle) else {
            return Err(hold(
                kind,
                format!("volume {driver}/{handle} has no current kubelet publication"),
            ));
        };
        let Some(resolver) = &self.resolver else {
            let reference = match kind {
                GateOp::Stage => entry.stage_ref.as_ref(),
                GateOp::Publish => entry.publish_ref.as_ref(),
            };
            return match reference {
                Some(r) => Err(hold(
                    kind,
                    format!(
                        "{} {}/{} of persistentvolume {} cannot be resolved: this node CSI \
                         stack has no API client",
                        kind.field(),
                        r.namespace,
                        r.name,
                        entry.pv_name
                    ),
                )),
                None => Ok(None),
            };
        };
        let fresh = resolver.resolve(driver, handle, &entry, kind).await?;
        let mut next = spec.clone();
        next.volume_attributes = fresh.volume_attributes;
        next.fs_group_policy = crate::csi::fs_group_policy(&fresh.fs_group_policy);
        next.pv_access_modes_rwo = Some(crate::csi::has_read_write_once(&fresh.access_modes));
        match kind {
            GateOp::Stage => {
                next.stage_secrets = fresh.secrets;
                next.publish_secrets.clear();
            }
            GateOp::Publish => {
                next.publish_secrets = fresh.secrets;
                next.stage_secrets.clear();
            }
        }
        Ok(Some(next))
    }
}

/// `status`, reduced to the RPC name and code when the request carried
/// node secrets.
fn scrub(rpc: &str, status: Status, secret_bearing: bool) -> Status {
    if secret_bearing {
        redacted_status(rpc, &status)
    } else {
        status
    }
}

/// [`VolumeBackend`] that runs every `NodeStageVolume` /
/// `NodePublishVolume` of a gated PV publication through [`Gate`] (see the
/// module docs); every other call goes to `inner` unchanged.
pub(crate) struct GatedBackend<B> {
    inner: B,
    gate: Arc<Gate>,
}

impl<B> GatedBackend<B> {
    pub(crate) fn new(inner: B, gate: Arc<Gate>) -> Self {
        Self { inner, gate }
    }
}

impl<B: VolumeBackend> VolumeBackend for GatedBackend<B> {
    async fn node_capabilities(&self, driver: &str) -> Result<NodeCapabilities, Status> {
        Box::pin(self.inner.node_capabilities(driver)).await
    }

    async fn refresh_spec(
        &self,
        op: CsiOperation,
        spec: &CsiVolumeSpec,
    ) -> Result<Option<CsiVolumeSpec>, Status> {
        Box::pin(self.gate.refresh(&op, spec)).await
    }

    async fn node_stage_volume(
        &self,
        driver: &str,
        req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        let bearing = !req.secrets.is_empty();
        Box::pin(self.inner.node_stage_volume(driver, req))
            .await
            .map_err(|s| scrub(GateOp::Stage.rpc(), s, bearing))
    }

    async fn node_unstage_volume(
        &self,
        driver: &str,
        req: NodeUnstageVolumeRequest,
    ) -> Result<(), Status> {
        Box::pin(self.inner.node_unstage_volume(driver, req)).await
    }

    async fn node_publish_volume(
        &self,
        driver: &str,
        req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        let bearing = !req.secrets.is_empty();
        Box::pin(self.inner.node_publish_volume(driver, req))
            .await
            .map_err(|s| scrub(GateOp::Publish.rpc(), s, bearing))
    }

    async fn node_unpublish_volume(
        &self,
        driver: &str,
        req: NodeUnpublishVolumeRequest,
    ) -> Result<(), Status> {
        Box::pin(self.inner.node_unpublish_volume(driver, req)).await
    }

    async fn node_expand_volume(
        &self,
        driver: &str,
        req: NodeExpandVolumeRequest,
    ) -> Result<i64, Status> {
        let bearing = !req.secrets.is_empty();
        Box::pin(self.inner.node_expand_volume(driver, req))
            .await
            .map_err(|s| scrub("NodeExpandVolume", s, bearing))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> GateEntry {
        GateEntry {
            pv_name: "pv-a".into(),
            pv_uid: "uid-1".into(),
            stage_ref: None,
            publish_ref: None,
        }
    }

    fn csi_pv(uid: &str, driver: &str, handle: &str) -> v1::PersistentVolume {
        let mut pv = v1::PersistentVolume::default();
        pv.metadata.uid = uid.into();
        pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
            driver: driver.into(),
            volume_handle: handle.into(),
            ..v1::CSIPersistentVolumeSource::default()
        }));
        pv
    }

    #[test]
    fn identity_follows_pv_uid_driver_and_handle() {
        let e = entry();
        assert_eq!(
            identity_mismatch(&e, "d", "h", &csi_pv("uid-1", "d", "h")),
            None
        );
        assert!(identity_mismatch(&e, "d", "h", &csi_pv("uid-2", "d", "h")).is_some());
        assert!(identity_mismatch(&e, "d", "h", &csi_pv("uid-1", "d", "other")).is_some());
        assert!(identity_mismatch(&e, "d", "h", &csi_pv("uid-1", "x", "h")).is_some());
        let mut local = v1::PersistentVolume::default();
        local.metadata.uid = "uid-1".into();
        local.spec.persistent_volume_source.local = Some(Box::default());
        assert_eq!(identity_mismatch(&e, "d", "pv-a", &local), None);
        assert!(identity_mismatch(&e, "d", "pv-b", &local).is_some());
    }

    #[test]
    fn scrubbed_errors_keep_the_code_only() {
        let s = Status::new(Code::PermissionDenied, "rejected password hunter2");
        let kept = scrub("NodeStageVolume", s.clone(), false);
        assert!(kept.to_string().contains("hunter2"));
        let scrubbed = scrub("NodeStageVolume", s, true);
        assert_eq!(scrubbed.code(), Code::PermissionDenied);
        assert!(!scrubbed.to_string().contains("hunter2"), "{scrubbed}");
    }

    fn volume(pv: &str, uid: &str, handle: &str) -> CsiVolume {
        CsiVolume {
            pv_name: pv.into(),
            pv_uid: uid.into(),
            driver: "d".into(),
            volume_handle: handle.into(),
            ..CsiVolume::default()
        }
    }

    fn spec(pv: &str, handle: &str) -> CsiVolumeSpec {
        CsiVolumeSpec {
            driver: "d".into(),
            volume_handle: handle.into(),
            pv_name: Some(pv.into()),
            ..CsiVolumeSpec::default()
        }
    }

    fn publish(pod: &str) -> CsiOperation {
        CsiOperation::Publish {
            pod: PodUid::new(pod).unwrap(),
        }
    }

    #[tokio::test]
    async fn without_an_api_client_a_secret_reference_holds_its_operation_only() {
        let gate = Gate::new(None);
        let mut v = volume("pv-a", "uid-1", "h");
        v.node_stage_secret_ref = Some(SecretRef {
            namespace: "ns".into(),
            name: "stage".into(),
        });
        gate.register("pod-a", &[("data", &v)]).unwrap();
        let stage = CsiOperation::Stage {
            consumers: vec![PodUid::new("pod-a").unwrap()],
        };
        let held = gate.refresh(&stage, &spec("pv-a", "h")).await.unwrap_err();
        assert_eq!(held.code(), Code::Unavailable);
        assert_eq!(
            gate.refresh(&publish("pod-a"), &spec("pv-a", "h"))
                .await
                .unwrap(),
            None
        );
        let mut inline = spec("", "inline");
        inline.pv_name = None;
        assert_eq!(gate.refresh(&stage, &inline).await.unwrap(), None);
    }

    /// rc17 audit2 RC16FC-02-C: entries are per pod; a second PV naming a
    /// handle already registered by another pod is refused without
    /// changing anything, and an unregistered pod's operation holds.
    #[tokio::test]
    async fn entries_are_per_pod_and_conflicting_pvs_are_refused() {
        let gate = Gate::new(None);
        let a = volume("pv-a", "uid-a", "h");
        let b = volume("pv-b", "uid-b", "h");
        gate.register("pod-a", &[("data", &a)]).unwrap();
        let err = gate.register("pod-b", &[("data", &b)]).unwrap_err();
        assert!(err.contains("pv-a"), "{err}");
        assert!(gate.entry_for(&publish("pod-b"), "d", "h").is_none());
        assert_eq!(
            gate.entry_for(&publish("pod-a"), "d", "h").unwrap().pv_name,
            "pv-a"
        );
        let held = gate
            .refresh(&publish("pod-b"), &spec("pv-b", "h"))
            .await
            .unwrap_err();
        assert_eq!(held.code(), Code::Unavailable);
        // The same PV may serve a second pod; retiring pod-a frees the
        // handle for another PV.
        gate.register("pod-c", &[("data", &a)]).unwrap();
        gate.retire("pod-a");
        gate.retire("pod-c");
        let prev = gate.register("pod-b", &[("data", &b)]).unwrap();
        assert!(prev.is_empty());
        gate.restore("pod-b", prev);
        assert!(gate.entry_for(&publish("pod-b"), "d", "h").is_none());
    }
}
