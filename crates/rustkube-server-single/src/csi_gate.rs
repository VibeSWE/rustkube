//! Operation-time gate of the node CSI stack (rc16 shard C RC16FC-02-A,
//! RC16FC-06-A, RC16FC-06-B).
//!
//! The volume manager retries `NodeStageVolume` / `NodePublishVolume` on
//! its own (backoff, driver outages) from the spec it was handed. Upstream
//! re-derives the inputs on **every** mount attempt
//! (`operationGenerator` `checkNodeAffinity`, `csiAttacher.MountDevice` /
//! `csiMountMgr.SetUpAt` `getCredentialsFromSecret`), so
//! [`GatedBackend`] does the same right before each of those RPCs of a
//! kubelet PVC publication, retries included:
//!
//! * the bound PV is re-read: it must still be the PV (UID) the kubelet
//!   resolved and still name this driver / volume handle;
//! * its required `nodeAffinity` must admit this node's **current** labels
//!   (a label change while a driver was unavailable suspends the pending
//!   setup instead of letting the stale attempt stage or publish);
//! * only the Secret of the operation is read: `nodeStageSecretRef` for an
//!   actual stage, `nodePublishSecretRef` for each publication attempt, so
//!   a publish-only driver or an already staged volume never waits on the
//!   stage Secret, and a rotated or deleted Secret is honoured on retries.
//!
//! A failed check fails only that attempt (`UNAVAILABLE`, retried with the
//! manager's backoff, the message carrying no Secret value): nothing that
//! is already staged or published is touched, and the kubelet's periodic
//! refresh (projected tokens, other volumes) never blocks on it.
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
use rk_kubelet::volumes::{CsiVolume, SecretRef, node_affinity_hold, node_secrets};
use rk_volume_manager::{VolumeBackend, redacted_status};

/// What the kubelet resolved a PV-backed CSI publication from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GateEntry {
    pv_name: String,
    pv_uid: String,
    stage_ref: Option<SecretRef>,
    publish_ref: Option<SecretRef>,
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

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Re-validates a PV publication and resolves the Secret of one operation.
pub(crate) trait OpResolver: Send + Sync + 'static {
    /// The node secrets of `op` on `driver` / `volume_id`, or the hold.
    fn resolve<'a>(
        &'a self,
        driver: &'a str,
        volume_id: &'a str,
        entry: &'a GateEntry,
        op: GateOp,
    ) -> BoxFuture<'a, Result<BTreeMap<String, String>, Status>>;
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
    ) -> Result<BTreeMap<String, String>, Status> {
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
        match Box::pin(node_secrets(
            &self.client,
            &self.ctx,
            pv_name,
            op.field(),
            reference,
        ))
        .await
        {
            Ok(Ok(secrets)) => Ok(secrets.0),
            Ok(Err(why)) => Err(hold(op, why)),
            Err(e) => Err(hold(op, e)),
        }
    }
}

impl<C: RkClient + Send + Sync + 'static> OpResolver for ApiResolver<C> {
    fn resolve<'a>(
        &'a self,
        driver: &'a str,
        volume_id: &'a str,
        entry: &'a GateEntry,
        op: GateOp,
    ) -> BoxFuture<'a, Result<BTreeMap<String, String>, Status>> {
        Box::pin(self.check(driver, volume_id, entry, op))
    }
}

/// The kubelet PV publications the node CSI stack serves, keyed by
/// `(driver, volume handle)`, and how to re-validate them.
pub(crate) struct Gate {
    entries: Mutex<BTreeMap<(String, String), GateEntry>>,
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

    /// Records the PV `volume` was resolved from (before it is handed to
    /// the volume manager). Inline volumes (no PV) are not gated.
    pub(crate) fn register(&self, volume: &CsiVolume) {
        if volume.pv_name.is_empty() {
            return;
        }
        let entry = GateEntry {
            pv_name: volume.pv_name.clone(),
            pv_uid: volume.pv_uid.clone(),
            stage_ref: volume.node_stage_secret_ref.clone(),
            publish_ref: volume.node_publish_secret_ref.clone(),
        };
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((volume.driver.clone(), volume.volume_handle.clone()), entry);
    }

    fn entry(&self, driver: &str, volume_id: &str) -> Option<GateEntry> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(driver.to_owned(), volume_id.to_owned()))
            .cloned()
    }

    /// The secrets for `op` (`Ok(None)`: not a gated publication, the
    /// request goes out unchanged), or the hold.
    async fn secrets(
        &self,
        driver: &str,
        volume_id: &str,
        op: GateOp,
    ) -> Result<Option<BTreeMap<String, String>>, Status> {
        let Some(entry) = self.entry(driver, volume_id) else {
            return Ok(None);
        };
        if let Some(r) = &self.resolver {
            return r.resolve(driver, volume_id, &entry, op).await.map(Some);
        }
        let reference = match op {
            GateOp::Stage => entry.stage_ref.as_ref(),
            GateOp::Publish => entry.publish_ref.as_ref(),
        };
        match reference {
            Some(r) => Err(hold(
                op,
                format!(
                    "{} {}/{} of persistentvolume {} cannot be resolved: this node CSI \
                     stack has no API client",
                    op.field(),
                    r.namespace,
                    r.name,
                    entry.pv_name
                ),
            )),
            None => Ok(Some(BTreeMap::new())),
        }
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

    async fn node_stage_volume(
        &self,
        driver: &str,
        mut req: NodeStageVolumeRequest,
    ) -> Result<(), Status> {
        let op = GateOp::Stage;
        if let Some(secrets) = Box::pin(self.gate.secrets(driver, &req.volume_id, op)).await? {
            req.secrets = secrets;
        }
        let bearing = !req.secrets.is_empty();
        Box::pin(self.inner.node_stage_volume(driver, req))
            .await
            .map_err(|s| scrub(op.rpc(), s, bearing))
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
        mut req: NodePublishVolumeRequest,
    ) -> Result<(), Status> {
        let op = GateOp::Publish;
        if let Some(secrets) = Box::pin(self.gate.secrets(driver, &req.volume_id, op)).await? {
            req.secrets = secrets;
        }
        let bearing = !req.secrets.is_empty();
        Box::pin(self.inner.node_publish_volume(driver, req))
            .await
            .map_err(|s| scrub(op.rpc(), s, bearing))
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

    #[tokio::test]
    async fn without_an_api_client_a_secret_reference_holds_its_operation_only() {
        let gate = Gate::new(None);
        let mut v = CsiVolume {
            pv_name: "pv-a".into(),
            driver: "d".into(),
            volume_handle: "h".into(),
            ..CsiVolume::default()
        };
        v.node_stage_secret_ref = Some(SecretRef {
            namespace: "ns".into(),
            name: "stage".into(),
        });
        gate.register(&v);
        let held = gate.secrets("d", "h", GateOp::Stage).await.unwrap_err();
        assert_eq!(held.code(), Code::Unavailable);
        assert_eq!(
            gate.secrets("d", "h", GateOp::Publish).await.unwrap(),
            Some(BTreeMap::new())
        );
        assert_eq!(
            gate.secrets("d", "inline", GateOp::Stage).await.unwrap(),
            None
        );
    }
}
