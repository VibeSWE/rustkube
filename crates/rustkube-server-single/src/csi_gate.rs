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
//!   `nodePublishSecretRef` for each publication attempt;
//! * the publish context is the CURRENT attachment's (upstream
//!   `csiAttacher.MountDevice` / `csiMountMgr.SetUpAt` read the
//!   `VolumeAttachment` in every attempt): for a driver that requires
//!   attachment, a missing or detached `VolumeAttachment` holds the
//!   attempt (an existing mount is kept), and its current
//!   `attachmentMetadata` replaces the planned context (rc17 audit2
//!   RC16FC-06-C).
//!
//! A failed check fails only that attempt (`UNAVAILABLE`, retried with the
//! manager's backoff, the message carrying no Secret value) before anything
//! is written or sent: nothing already staged or published is touched.
//!
//! Driver errors of a request that carried node secrets are reduced to the
//! RPC name and gRPC code ([`redacted_status`]) before the volume manager
//! stores them: a driver may echo a rejected credential, and these errors
//! reach `last_error`, mount timeouts and `FailedMount` events.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::core_v1 as v1;
use rk_client_api::{GetOptions, Identity, ListOptions, NamespaceScope, RequestContext, RkClient};
use rk_csi_node::csi::{
    NodeExpandVolumeRequest, NodePublishVolumeRequest, NodeStageVolumeRequest,
    NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest,
};
use rk_csi_node::{Code, NodeCapabilities, Status};
use rk_kubelet::api::{CsiDriverObj, PodObj, PvObj, PvcObj, VolumeAttachmentObj};
use rk_kubelet::volumes::{
    CsiVolume, SecretRef, node_affinity_hold, node_secrets, operation_csi_volume, volume_claim,
};
use rk_volume_manager::{
    CsiOperation, CsiVolumeSpec, PodUid, RecoveredVolume, VolumeBackend, redacted_status,
};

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
    /// `NodePublishVolume` for new device use.
    Publish,
    /// An existing live target.
    Republish,
}

impl GateOp {
    const fn rpc(self) -> &'static str {
        match self {
            Self::Stage => "NodeStageVolume",
            Self::Publish | Self::Republish => "NodePublishVolume",
        }
    }

    const fn field(self) -> &'static str {
        match self {
            Self::Stage => "nodeStageSecretRef",
            Self::Publish | Self::Republish => "nodePublishSecretRef",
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
    /// The current attachment's `attachmentMetadata` (`None`: an adopted
    /// local PV, never attached).
    publish_context: Option<BTreeMap<String, String>>,
    /// Whether the driver requires attachment (`CSIDriver.spec.
    /// attachRequired` not `false`): the volume's stage then waits for a
    /// node status update reporting it in use (rc17 audit2 r10 (A)).
    attach_required: bool,
}

#[cfg(test)]
impl Fresh {
    /// A decision with no context, policy or secrets and these access
    /// modes (unit tests of the node CSI stack).
    pub(crate) fn for_tests(access_modes: &[&str]) -> Self {
        Self {
            volume_attributes: BTreeMap::new(),
            fs_group_policy: String::new(),
            access_modes: access_modes.iter().map(|m| (*m).to_owned()).collect(),
            secrets: BTreeMap::new(),
            publish_context: None,
            attach_required: false,
        }
    }
}

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A `(volume handle, PV name, PV UID)` referenced by a pod assigned to this
/// node (`pv_uid` is empty when unresolved or unknown).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WantedHandle {
    pub(crate) handle: String,
    pub(crate) pv_name: String,
    pub(crate) pv_uid: String,
}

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

    /// Every `(volume handle, PV name)` the pods currently assigned to this
    /// node name
    /// (rc17 audit2 r9 R9-2, RC16FC-05-D-sync): one complete, fresh list
    /// (`spec.nodeName=<node>`), and for each pod that has not terminated
    /// every claim it references (a `persistentVolumeClaim`, or the derived
    /// claim of a generic `ephemeral` volume) resolved to its bound PV and
    /// that PV's volume handle (CSI) or name (an adopted `local` /
    /// `hostPath` PV). A
    /// pod waiting between its stage and its first publication, or a new
    /// UID of the same pod name, wants its handles whether or not its
    /// worker registered it yet. A partial or failed list is an error: the
    /// whole pass is deferred, nothing is confirmed.
    ///
    /// Per volume, like upstream population (rc17 audit2 r10 (B),
    /// RC16FC-05-R9-05; `desired_state_of_world_populator.go:287-305`
    /// skips a volume no container uses and one whose claim fails, and
    /// completes the pass): a volume no container mounts or attaches is
    /// skipped, and a claim that is authoritatively unbound, or cannot be
    /// read, does not fail the pass. [parity] Stricter than upstream: such
    /// an unresolved claim keeps (returns as wanted) every `candidates`
    /// stage `(volume handle, PV)` it might own: one whose PV's `claimRef`
    /// names it, whose PV cannot be read, or whose PV is unknown (empty).
    /// Every other volume proceeds.
    fn wanted_handles<'a>(
        &'a self,
        candidates: &'a [(String, String)],
    ) -> BoxFuture<'a, Result<BTreeSet<(String, String)>, String>>;

    /// Like [`Self::wanted_handles`], returning [`WantedHandle`] entries with
    /// an empty `pv_uid` when unknown or unresolved.
    fn wanted_handles_with_uids<'a>(
        &'a self,
        candidates: &'a [(String, String)],
    ) -> BoxFuture<'a, Result<BTreeSet<WantedHandle>, String>> {
        Box::pin(async move {
            Ok(self
                .wanted_handles(candidates)
                .await?
                .into_iter()
                .map(|(handle, pv_name)| WantedHandle {
                    handle,
                    pv_name,
                    pv_uid: String::new(),
                })
                .collect())
        })
    }

    /// Whether the PV `pv_name` exists and still names `driver` /
    /// `volume_id` (and matches `pv_uid` when non-empty; `false` also when
    /// it cannot be read).
    fn names_volume<'a>(
        &'a self,
        pv_name: &'a str,
        pv_uid: &'a str,
        driver: &'a str,
        volume_id: &'a str,
    ) -> BoxFuture<'a, bool>;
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
    /// The `(volume handle, PV name, PV UID)` claim `ns/claim` is bound to
    /// (r9 R9-2): its PV's CSI handle, or the PV name of an adopted `local` /
    /// `hostPath` PV. `Ok(None)`: the claim is authoritatively unbound (r10
    /// R9-05).
    async fn claim_handle(&self, ns: &str, claim: &str) -> Result<Option<WantedHandle>, String> {
        let pvc = Box::pin(self.client.get_typed::<PvcObj>(
            &self.ctx,
            NamespaceScope::namespaced(ns),
            claim,
            &GetOptions::default(),
        ))
        .await
        .map_err(|e| format!("get persistentvolumeclaim {ns}/{claim}: {e}"))?;
        let pv_name = pvc.0.spec.volume_name.clone();
        if pv_name.is_empty() {
            return Ok(None);
        }
        let pv = Box::pin(self.client.get_typed::<PvObj>(
            &self.ctx,
            NamespaceScope::Cluster,
            &pv_name,
            &GetOptions::default(),
        ))
        .await
        .map_err(|e| format!("get persistentvolume {pv_name}: {e}"))?;
        let handle =
            pv.0.spec
                .persistent_volume_source
                .csi
                .as_deref()
                .map_or_else(|| pv_name.clone(), |c| c.volume_handle.clone());
        Ok(Some(WantedHandle {
            handle,
            pv_name,
            pv_uid: pv.0.metadata.uid,
        }))
    }

    /// The candidate stages an unresolved claim (`ns/name` in `claims`)
    /// might own (r10 R9-05): a PV that is unknown, cannot be read (a
    /// refusal or absence aside), or whose `claimRef` names one of them.
    async fn kept_candidates(
        &self,
        candidates: &[(String, String)],
        claims: &BTreeSet<(String, String)>,
    ) -> BTreeSet<(String, String)> {
        let mut kept = BTreeSet::new();
        for (handle, pv_name) in candidates {
            let keep =
                if pv_name.is_empty() {
                    true
                } else {
                    match Box::pin(self.client.get_typed::<PvObj>(
                        &self.ctx,
                        NamespaceScope::Cluster,
                        pv_name,
                        &GetOptions::default(),
                    ))
                    .await
                    {
                        Ok(pv) => pv.0.spec.claim_ref.as_deref().is_some_and(|r| {
                            claims.contains(&(r.namespace.clone(), r.name.clone()))
                        }),
                        // The node authorizer admits the PV of every claim a
                        // pod of this node names: one it refuses (or that is
                        // gone) is no unresolved claim's. Any other failure
                        // keeps it.
                        Err(e) => !(e.is_forbidden() || e.is_not_found()),
                    }
                };
            if keep {
                kept.insert((handle.clone(), pv_name.clone()));
            }
        }
        kept
    }

    /// The publish context of `driver` / `volume_id` on this node right
    /// now: empty for a driver that needs no attachment, the attached
    /// `VolumeAttachment`'s `attachmentMetadata` otherwise; a missing or
    /// detached attachment holds the attempt (rc17 audit2 RC16FC-06-C).
    /// Also returns whether the driver requires attachment.
    async fn attachment(
        &self,
        driver: &str,
        volume_id: &str,
        pv_name: &str,
        op: GateOp,
    ) -> Result<(bool, BTreeMap<String, String>), Status> {
        let got = Box::pin(self.client.get_typed::<CsiDriverObj>(
            &self.ctx,
            NamespaceScope::Cluster,
            driver,
            &GetOptions::default(),
        ))
        .await;
        let csi_driver = match got {
            Ok(d) => Some(d.0),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(hold(op, format!("read csidriver {driver}: {e}"))),
        };
        if !rk_volume_binding::attach_required(csi_driver.as_ref()) {
            return Ok((false, BTreeMap::new()));
        }
        let name = rk_volume_binding::volume_attachment_name(volume_id, driver, &self.node);
        let got = Box::pin(self.client.get_typed::<VolumeAttachmentObj>(
            &self.ctx,
            NamespaceScope::Cluster,
            &name,
            &GetOptions::default(),
        ))
        .await;
        let va = match got {
            Ok(va) => va.0,
            Err(e) if e.is_not_found() => {
                return Err(hold(
                    op,
                    format!(
                        "volumeattachment {name} of persistentvolume {pv_name} not found: the \
                         volume is not attached to this node"
                    ),
                ));
            }
            Err(e) => return Err(hold(op, format!("read volumeattachment {name}: {e}"))),
        };
        let spec_pv = va.spec.source.persistent_volume_name.as_deref();
        if va.spec.attacher != driver || va.spec.node_name != self.node || spec_pv != Some(pv_name)
        {
            return Err(hold(
                op,
                format!("volumeattachment {name} does not attach persistentvolume {pv_name} here"),
            ));
        }
        if va.metadata.deletion_timestamp.is_some() {
            return Err(hold(op, format!("volumeattachment {name} is deleting")));
        }
        if !va.status.attached {
            let detail = va
                .status
                .attach_error
                .as_ref()
                .map_or_else(String::new, |err| format!(": {}", err.message));
            return Err(hold(
                op,
                format!(
                    "volumeattachment {name} of persistentvolume {pv_name} is not attached{detail}"
                ),
            ));
        }
        // RC16FC-05-R10-02. An attached VA can outlive the Node's
        // current attachment. New use requires both observations.
        if !matches!(op, GateOp::Republish) {
            let node = Box::pin(self.client.get_typed::<rk_kubelet::api::NodeObj>(
                &self.ctx,
                NamespaceScope::Cluster,
                &self.node,
                &GetOptions::default(),
            ))
            .await
            .map_err(|e| hold(op, format!("read node {}: {e}", self.node)))?;
            let unique = rk_volume_manager::UniqueVolumeName::csi(driver, volume_id);
            if !node
                .0
                .status
                .volumes_attached
                .iter()
                .any(|a| a.name == unique.as_str())
            {
                return Err(hold(
                    op,
                    format!("{} missing from node volumesAttached", unique.as_str()),
                ));
            }
        }
        Ok((true, va.status.attachment_metadata.unwrap_or_default()))
    }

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
            GateOp::Publish | GateOp::Republish => c.node_publish_secret_ref.as_deref(),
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
        // An adopted local PV is never attached.
        let (attach_required, publish_context) = if csi_pv {
            let (required, context) =
                Box::pin(self.attachment(driver, volume_id, pv_name, op)).await?;
            (required, Some(context))
        } else {
            (false, None)
        };
        Ok(Fresh {
            volume_attributes: derived.volume_attributes,
            fs_group_policy: derived.fs_group_policy,
            access_modes: derived.access_modes,
            secrets,
            publish_context,
            attach_required,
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

    fn wanted_handles<'a>(
        &'a self,
        candidates: &'a [(String, String)],
    ) -> BoxFuture<'a, Result<BTreeSet<(String, String)>, String>> {
        Box::pin(async move {
            Ok(self
                .wanted_handles_with_uids(candidates)
                .await?
                .into_iter()
                .map(|w| (w.handle, w.pv_name))
                .collect())
        })
    }

    fn wanted_handles_with_uids<'a>(
        &'a self,
        candidates: &'a [(String, String)],
    ) -> BoxFuture<'a, Result<BTreeSet<WantedHandle>, String>> {
        Box::pin(async move {
            let opts = ListOptions {
                field_selector: format!("spec.nodeName={}", self.node),
                ..ListOptions::default()
            };
            let list = Box::pin(self.client.list_typed::<PodObj>(
                &self.ctx,
                NamespaceScope::Cluster,
                &opts,
            ))
            .await
            .map_err(|e| format!("list the pods of node {}: {e}", self.node))?;
            if !list.metadata.continue_.is_empty() {
                // Never decide "unowned" from a partial page.
                return Err(format!("the pod list of node {} is incomplete", self.node));
            }
            let mut wanted = BTreeSet::new();
            let mut unresolved = BTreeSet::new();
            let mut seen_claims = BTreeSet::new();
            for pod in list.items.iter().map(|p| &p.0) {
                if matches!(pod.status.phase.as_str(), "Succeeded" | "Failed") {
                    continue;
                }
                let ns = pod.metadata.namespace.as_str();
                let used = used_volume_names(pod);
                for vol in &pod.spec.volumes {
                    if !used.contains(vol.name.as_str()) {
                        continue;
                    }
                    let Some((claim, _)) = volume_claim(pod, vol) else {
                        continue;
                    };
                    if !seen_claims.insert((ns, claim.clone())) {
                        continue;
                    }
                    match self.claim_handle(ns, &claim).await {
                        Ok(Some(entry)) => {
                            wanted.insert(entry);
                        }
                        Ok(None) => {
                            unresolved.insert((ns.to_owned(), claim));
                        }
                        Err(why) => {
                            crate::log::warn("csi", "consumer_claim_unresolved", why);
                            unresolved.insert((ns.to_owned(), claim));
                        }
                    }
                }
            }
            if !unresolved.is_empty() {
                wanted.extend(
                    self.kept_candidates(candidates, &unresolved)
                        .await
                        .into_iter()
                        .map(|(handle, pv_name)| WantedHandle {
                            handle,
                            pv_name,
                            pv_uid: String::new(),
                        }),
                );
            }
            Ok(wanted)
        })
    }

    fn names_volume<'a>(
        &'a self,
        pv_name: &'a str,
        pv_uid: &'a str,
        driver: &'a str,
        volume_id: &'a str,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let got = Box::pin(self.client.get_typed::<PvObj>(
                &self.ctx,
                NamespaceScope::Cluster,
                pv_name,
                &GetOptions::default(),
            ))
            .await;
            let entry = GateEntry {
                pv_name: pv_name.to_owned(),
                pv_uid: pv_uid.to_owned(),
                stage_ref: None,
                publish_ref: None,
            };
            got.is_ok_and(|pv| identity_mismatch(&entry, driver, volume_id, &pv.0).is_none())
        })
    }
}

/// Names of the volumes some (init, regular or ephemeral) container of
/// `pod` mounts or attaches as a device (upstream `GetPodVolumeNames`;
/// the populator skips every other volume).
fn used_volume_names(pod: &v1::Pod) -> BTreeSet<&str> {
    let spec = &pod.spec;
    let mut names = BTreeSet::new();
    for c in spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
    {
        names.extend(c.volume_mounts.iter().map(|m| m.name.as_str()));
        names.extend(c.volume_devices.iter().map(|d| d.name.as_str()));
    }
    for e in &spec.ephemeral_containers {
        let c = &e.ephemeral_container_common;
        names.extend(c.volume_mounts.iter().map(|m| m.name.as_str()));
        names.extend(c.volume_devices.iter().map(|d| d.name.as_str()));
    }
    names
}

/// A recovered volume identity reserved before new registrations
/// ([`Gate::reserve`]).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reservation {
    /// Known PV UID (from a registered entry, durable `rkPvUID`, or provisional
    /// `rkPendingPvUID`; empty when absent in an older journal — never invented).
    uid: String,
    /// Whether [`Self::uid`] is established (from a durable `rkPvUID` journal or
    /// an accepted registration) rather than only provisional `rkPendingPvUID`.
    /// Pending UIDs still reject mismatched UIDs and detect conflicts, but do
    /// not authorize non-holder publishing while recovery is incomplete.
    uid_established: bool,
    conflict: bool,
    /// The journaled PV, verified against the API (`None`: unknown: no
    /// recorded PV name, several, or the PV no longer names this volume).
    pv_name: Option<String>,
    /// The single journaled PV while it is not verified (rc17 audit2 r10
    /// (B), RC16FC-05-R9-04): re-verified against the driver, handle and
    /// known UID ([`Gate::reverify`]) until it is, then it becomes
    /// [`Self::pv_name`]; any other PV is refused meanwhile.
    candidate: Option<String>,
    /// Pods holding it (publication or stage pin) when recovered, as long
    /// as the volume manager still holds the volume for them
    /// ([`Gate::reconcile`]).
    holders: BTreeSet<String>,
    /// Pods recovered from journals lacking `pv_name`: non-holder admission
    /// stays held until these holders depart or are attributed.
    unnamed_holders: BTreeSet<String>,
    /// A recovered stage (or unattributed unnamed journal) lacked `pv_name`:
    /// non-holder admission stays held until the volume leaves the node.
    unnamed_stage: bool,
}

impl Reservation {
    fn has_unknown_holder(&self) -> bool {
        self.unnamed_stage || !self.unnamed_holders.is_empty()
    }

    fn known_name(&self) -> Option<&str> {
        self.pv_name.as_deref().or(self.candidate.as_deref())
    }

    fn remember(&mut self, pod: &str, entry: &GateEntry) {
        if self
            .known_name()
            .is_some_and(|n| n != entry.pv_name.as_str())
            || self.rejects_uid(entry)
        {
            self.conflict = true;
            return;
        }
        self.unnamed_holders.remove(pod);
        if self.pv_name.is_none() && self.candidate.is_none() {
            if self.has_unknown_holder() {
                self.candidate = Some(entry.pv_name.clone());
            } else {
                self.pv_name = Some(entry.pv_name.clone());
            }
        }
        if !entry.pv_uid.is_empty() {
            self.uid.clone_from(&entry.pv_uid);
            if !self.has_unknown_holder() {
                self.uid_established = true;
            }
        }
    }

    fn rejects_uid(&self, entry: &GateEntry) -> bool {
        !self.uid.is_empty() && self.uid != entry.pv_uid
    }
}

/// `(pod uid, driver, volume handle)`.
type EntryKey = (String, String, String);

/// A pod's registered entries, kept to restore them when the volume
/// manager refuses the pod ([`Gate::restore`]).
pub(crate) type Registered = Vec<(EntryKey, GateEntry)>;

#[derive(Default)]
struct GateState {
    scanning: bool,
    generation: u64,
    incomplete: bool,
    entries: BTreeMap<EntryKey, GateEntry>,
    /// Recovered identities by `(driver, volume handle)`.
    reserved: BTreeMap<(String, String), Reservation>,
}

/// The kubelet PV publications the node CSI stack serves, per pod and
/// volume, and how to re-derive their operations.
pub(crate) struct Gate {
    state: Mutex<GateState>,
    resolver: Option<Arc<dyn OpResolver>>,
}

impl core::fmt::Debug for Gate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Gate")
            .field("api", &self.resolver.is_some())
            .finish_non_exhaustive()
    }
}

pub(crate) struct Scan<'a>(&'a Gate);
impl Drop for Scan<'_> {
    fn drop(&mut self) {
        self.0.lock().scanning = false;
    }
}

impl Gate {
    /// Cover the manager's disk-to-state merge, including its actor wakeups.
    /// Only the local scan is fenced. API resolution follows the merge.
    pub(crate) fn scanning(&self) -> Scan<'_> {
        let mut st = self.lock();
        st.generation = st.generation.wrapping_add(1);
        st.scanning = true;
        Scan(self)
    }

    #[cfg(test)]
    async fn reserve(&self, volumes: &[RecoveredVolume], incomplete: bool) {
        self.merge(volumes, incomplete);
        self.reverify(None).await;
    }

    /// A gate re-validating through `resolver` (`None`: no API client; a
    /// configured node Secret reference then holds its operation).
    pub(crate) fn new(resolver: Option<Arc<dyn OpResolver>>) -> Self {
        Self {
            state: Mutex::new(GateState::default()),
            resolver,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The resolver, if this gate re-validates through the API.
    pub(crate) fn resolver(&self) -> Option<&Arc<dyn OpResolver>> {
        self.resolver.as_ref()
    }

    /// Drops a wanted `(handle, pv_name, pv_uid)` entry only when `pv_uid` is
    /// authoritatively non-empty and every reservation for `handle` holds a
    /// different non-empty, non-conflicting PV UID with no live or unknown
    /// holders (requiring an established UID while recovery is still
    /// incomplete, and allowing a clean ownerless pending UID once recovery
    /// has synced so a pod assigned to a recreated PV incarnation cannot
    /// deadlock unstaging of the old held stage it is forbidden from mounting).
    pub(crate) fn filter_wanted_for_unstage(
        &self,
        wanted: BTreeSet<WantedHandle>,
    ) -> BTreeSet<(String, String)> {
        let st = self.lock();
        let mut out = BTreeSet::new();
        for w in wanted {
            let mut matched_res = false;
            let mut keeps = false;
            if w.pv_uid.is_empty() {
                keeps = true;
            } else {
                for ((_, h), r) in &st.reserved {
                    if *h != w.handle {
                        continue;
                    }
                    matched_res = true;
                    if r.conflict
                        || r.uid.is_empty()
                        || (st.incomplete && !r.uid_established)
                        || r.uid == w.pv_uid
                        || !r.holders.is_empty()
                        || r.has_unknown_holder()
                    {
                        keeps = true;
                        break;
                    }
                }
            }
            if keeps || !matched_res {
                out.insert((w.handle, w.pv_name));
            }
        }
        out
    }

    /// Reserves every recovered PV-backed volume (live stages and
    /// publications found at startup) for the pods holding it, before any
    /// new registration is accepted: a pod that is not a holder may only
    /// register the same handle through the journaled PV, and only once
    /// that PV is verified to still name the volume. An unknown or
    /// conflicting identity holds every other pod conservatively until the
    /// reservation's last holder is gone ([`Self::reconcile`]). A
    /// recovered stage no pod pins is reserved too, with no holder (rc17
    /// audit2 RC16FC-05-D): until its own unstage and cleanup succeed, only
    /// its verified journaled PV may use the handle.
    pub(crate) fn merge(&self, volumes: &[RecoveredVolume], incomplete: bool) {
        let mut st = self.lock();
        st.generation = st.generation.wrapping_add(1);
        st.incomplete = incomplete;
        for v in volumes {
            let key = (v.driver.clone(), v.volume_handle.clone());
            let mut unnamed_holders: BTreeSet<String> = v
                .unnamed_pods
                .iter()
                .map(|p| p.as_str().to_owned())
                .collect();
            let mut unnamed_stage = v.unnamed_stage;
            if v.unnamed && unnamed_holders.is_empty() && !unnamed_stage {
                if v.pods.is_empty() {
                    unnamed_stage = true;
                } else {
                    unnamed_holders = v.pods.iter().map(|p| p.as_str().to_owned()).collect();
                }
            }
            let all_uids: BTreeSet<String> = v
                .pv_uids
                .iter()
                .chain(v.pending_pv_uids.iter())
                .cloned()
                .collect();
            let conflict = v.pv_names.len() > 1
                || all_uids.len() > 1
                || (v.unnamed && !v.pending_pv_uids.is_empty());
            let mut r = Reservation {
                uid: if all_uids.len() == 1 {
                    all_uids.first().cloned().unwrap_or_default()
                } else {
                    String::new()
                },
                uid_established: !conflict && v.pv_uids.len() == 1 && all_uids.len() == 1,
                conflict,
                pv_name: None,
                candidate: v.pv_names.first().cloned(),
                holders: v.pods.iter().map(|p| p.as_str().to_owned()).collect(),
                unnamed_holders,
                unnamed_stage,
            };
            if let Some(old) = st.reserved.remove(&key) {
                let old_had_uid = !old.uid.is_empty();
                r.holders.extend(old.holders);
                r.unnamed_holders.extend(old.unnamed_holders);
                r.unnamed_stage |= old.unnamed_stage;
                if old_had_uid && !r.uid.is_empty() && old.uid != r.uid {
                    r.conflict = true;
                }
                if r.uid.is_empty() {
                    r.uid = old.uid;
                }
                r.uid_established |= old.uid_established;
                let prior = old.pv_name.as_ref().or(old.candidate.as_ref());
                let current = r.pv_name.as_ref().or(r.candidate.as_ref());
                r.conflict |= old.conflict || prior.zip(current).is_some_and(|(a, b)| a != b);
                if r.conflict {
                    r.uid_established = false;
                }
                if current.is_none() || old.pv_name.is_some() {
                    if old.pv_name.is_some() && !old_had_uid && !r.uid.is_empty() {
                        // Newly learned UID requires re-verification against the
                        // API rather than keeping a weaker name-only verification.
                        r.pv_name = None;
                        r.candidate = old.pv_name;
                    } else {
                        r.pv_name = old.pv_name;
                        r.candidate = old.candidate;
                    }
                }
            }
            for ((p, d, h), entry) in &st.entries {
                if *d == key.0 && *h == key.1 {
                    r.remember(p, entry);
                }
            }
            st.reserved.insert(key, r);
        }
    }

    /// Verifies again every reservation's unverified journaled PV (rc17
    /// audit2 r10 (B), RC16FC-05-R9-04): one that names the driver and
    /// handle now resolves it (a later registration through that PV is
    /// accepted); one that does not stays unverified and is retried.
    /// `only`: just these `(driver, handle, PV)` (a registration about to
    /// be checked), `None`: all.
    pub(crate) async fn reverify(&self, only: Option<&[(String, String, String)]>) {
        let Some(r) = &self.resolver else {
            return;
        };
        let generation = self.lock().generation;
        let pending: Vec<((String, String), String, String)> = self
            .lock()
            .reserved
            .iter()
            .filter(|(_, res)| !res.conflict && res.pv_name.is_none())
            .filter_map(|(k, res)| {
                res.candidate
                    .clone()
                    .map(|c| (k.clone(), c, res.uid.clone()))
            })
            .filter(|((d, h), c, _)| {
                only.is_none_or(|o| o.iter().any(|(od, oh, op)| od == d && oh == h && op == c))
            })
            .collect();
        for ((driver, handle), name, uid) in pending {
            if r.names_volume(&name, &uid, &driver, &handle).await {
                let mut st = self.lock();
                if st.generation != generation {
                    return;
                }
                if let Some(res) = st.reserved.get_mut(&(driver, handle)) {
                    if !res.conflict
                        && res.candidate.as_deref() == Some(name.as_str())
                        && res.uid == uid
                    {
                        res.pv_name = Some(name);
                        res.candidate = None;
                    }
                }
            }
        }
    }

    /// Keeps each reservation only for what the volume manager still holds
    /// (`holders`: [`rk_volume_manager::VolumeManager::csi_holders`]): a
    /// pod leaves a reservation once its own teardown of THAT volume
    /// succeeded, and a reservation goes once its volume is gone from the
    /// node (unstaged and cleaned up). Never released earlier, never by a
    /// pod's teardown of another volume (rc17 audit2 RC16FC-05-D, -02-C).
    /// A volume the manager still holds for nobody (an unowned stage)
    /// keeps its reservation: no registration owns the handle meanwhile.
    pub(crate) fn reconcile(
        &self,
        pod: Option<&str>,
        mut collect: impl FnMut() -> BTreeMap<(String, String), BTreeSet<PodUid>>,
    ) {
        loop {
            let generation = self.lock().generation;
            let holders = collect();
            let mut st = self.lock();
            if generation != st.generation {
                continue;
            }
            if let Some(pod) = pod {
                Self::retire_held(&mut st, pod, &holders);
            }
            Self::prune(&mut st, &holders);
            return;
        }
    }

    #[cfg(test)]
    fn sync_reservations(&self, holders: &BTreeMap<(String, String), BTreeSet<PodUid>>) {
        self.reconcile(None, || holders.clone());
    }

    fn prune(st: &mut GateState, holders: &BTreeMap<(String, String), BTreeSet<PodUid>>) {
        st.reserved.retain(|key, r| {
            let Some(live) = holders.get(key) else {
                return false;
            };
            r.holders.retain(|p| live.iter().any(|l| l.as_str() == p));
            r.unnamed_holders
                .retain(|p| live.iter().any(|l| l.as_str() == p));
            true
        });
    }

    /// Replaces pod `pod`'s entries with the PVs of `volumes` (before they
    /// are handed to the volume manager) and returns the previous ones.
    /// Inline volumes (no PV) are not gated.
    ///
    /// # Errors
    /// Another pod on this node uses one of these volume handles through a
    /// different PV (upstream would serve two PVs of one handle as one
    /// device; here they could not be told apart per operation), or a
    /// volume recovered at startup is reserved for its holders through
    /// another (or an unknown) PV ([`Self::merge`]): nothing changes.
    pub(crate) fn register(
        &self,
        pod: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<Registered, String> {
        self.register_with(pod, volumes, true)
    }

    /// [`Self::register`] of `volumes` only: the pod's other entries stay
    /// (a refresh of some of its publications, rc17 audit2 RC16FC-06-D).
    /// Returns all of the pod's previous entries.
    ///
    /// # Errors
    /// As [`Self::register`].
    pub(crate) fn register_more(
        &self,
        pod: &str,
        volumes: &[(&str, &CsiVolume)],
    ) -> Result<Registered, String> {
        self.register_with(pod, volumes, false)
    }

    fn register_with(
        &self,
        pod: &str,
        volumes: &[(&str, &CsiVolume)],
        replace: bool,
    ) -> Result<Registered, String> {
        let mut st = self.lock();
        let GateState {
            entries,
            reserved,
            incomplete,
            ..
        } = &mut *st;
        let mut next = BTreeMap::new();

        for (_, v) in volumes.iter().filter(|(_, v)| !v.pv_name.is_empty()) {
            let key = (v.driver.clone(), v.volume_handle.clone());
            let mut entry = GateEntry::of(v);
            let existing = entries.get(&(pod.to_owned(), key.0.clone(), key.1.clone()));
            if let Some(old) =
                existing.filter(|e| e.pv_name == entry.pv_name && entry.pv_uid.is_empty())
            {
                entry.pv_uid.clone_from(&old.pv_uid);
            }
            let reservation = reserved.get(&key);
            let uid_conflict = reservation.is_some_and(|r| {
                r.rejects_uid(&entry) && !r.pv_name.as_deref().is_some_and(|name| name != v.pv_name)
            });
            if reservation.is_some_and(|r| r.conflict)
                || uid_conflict
                || existing.is_some_and(|e| !e.same_pv(&entry))
                || next
                    .get(&(pod.to_owned(), key.0.clone(), key.1.clone()))
                    .is_some_and(|e: &GateEntry| !e.same_pv(&entry))
                || (*incomplete
                    && !existing.is_some_and(|e| e.same_pv(&entry))
                    && !reservation.is_some_and(|r| {
                        // A verified stage with an established UID and no
                        // unknown holder can serve a successor through the
                        // same PV even while another journal is held. A
                        // returning holder matching its known PV constraint
                        // can also re-register.
                        (!r.has_unknown_holder()
                            && r.pv_name.as_ref() == Some(&v.pv_name)
                            && !r.uid.is_empty()
                            && r.uid_established)
                            || (r.holders.contains(pod)
                                && r.known_name() == Some(v.pv_name.as_str()))
                    }))
            {
                return Err(format!(
                    "volume {}/{} may be in use: incomplete or conflicting recovery evidence",
                    v.driver, v.volume_handle
                ));
            }
            if let Some(r) = reservation {
                let holder = r.holders.contains(pod);
                if r.has_unknown_holder() && !holder {
                    return Err(format!(
                        "volume {}/{} of persistentvolume {} is still in use on this node \
                         (pods {}) through an unverified holder",
                        v.driver,
                        v.volume_handle,
                        v.pv_name,
                        r.holders.iter().cloned().collect::<Vec<_>>().join(", "),
                    ));
                }
                match &r.pv_name {
                    Some(name) if *name == v.pv_name => {}
                    // A returning holder names the PV of an unknown identity
                    // (never against an unverified journaled one).
                    None if holder && r.candidate.as_ref().is_none_or(|c| *c == v.pv_name) => {
                        // Learn only after the manager accepts the registration.
                    }
                    known => {
                        return Err(format!(
                            "volume {}/{} of persistentvolume {} is still in use on this node \
                             (pods {}) through {}",
                            v.driver,
                            v.volume_handle,
                            v.pv_name,
                            r.holders.iter().cloned().collect::<Vec<_>>().join(", "),
                            known.as_ref().map_or_else(
                                || r.candidate.as_ref().map_or_else(
                                    || "a persistentvolume that is not verified".to_owned(),
                                    |c| format!("persistentvolume {c}, not verified yet")
                                ),
                                |n| format!("persistentvolume {n}")
                            ),
                        ));
                    }
                }
            }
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
        let previous = if replace {
            Self::take(entries, pod)
        } else {
            entries
                .iter()
                .filter(|((p, _, _), _)| p == pod)
                .map(|(k, e)| (k.clone(), e.clone()))
                .collect()
        };
        entries.extend(next);
        Ok(previous)
    }

    pub(crate) fn accepted(&self, pod: &str) {
        let mut st = self.lock();
        let GateState {
            entries, reserved, ..
        } = &mut *st;
        for ((p, d, h), e) in entries.iter() {
            if p == pod {
                if let Some(r) = reserved.get_mut(&(d.clone(), h.clone())) {
                    r.remember(p, e);
                }
            }
        }
    }

    /// Puts back what [`Self::register`] replaced.
    pub(crate) fn restore(&self, pod: &str, previous: Registered) {
        let mut st = self.lock();
        Self::take(&mut st.entries, pod);
        st.entries.extend(previous);
    }

    /// Drops pod `pod`'s entries (once its own volumes are torn down). Its
    /// reservation holds follow the volume manager
    /// ([`Self::reconcile`]). The gate is keyed on the stage, never
    /// on the pod (rc17 audit2 r9 R9-1): a volume the manager still holds
    /// (`held`: [`rk_volume_manager::VolumeManager::csi_holders`], e.g. a
    /// stage whose unstage is pending or failing) that no other pod's entry
    /// names keeps the retired entry's PV as a holderless reservation, so
    /// only that PV may use its handle until the stage is unstaged and
    /// cleaned up.
    #[cfg(test)]
    fn retire(&self, pod: &str, held: &BTreeMap<(String, String), BTreeSet<PodUid>>) {
        self.reconcile(Some(pod), || held.clone());
    }

    fn retire_held(
        st: &mut GateState,
        pod: &str,
        held: &BTreeMap<(String, String), BTreeSet<PodUid>>,
    ) {
        for ((_, driver, handle), entry) in Self::take(&mut st.entries, pod) {
            let key = (driver, handle);
            if held.contains_key(&key) {
                st.reserved
                    .entry(key)
                    .or_insert_with(|| Reservation {
                        uid: String::new(),
                        uid_established: false,
                        conflict: false,
                        pv_name: None,
                        candidate: None,
                        holders: BTreeSet::new(),
                        unnamed_holders: BTreeSet::new(),
                        unnamed_stage: false,
                    })
                    .remember(pod, &entry);
            }
        }
    }

    fn take(entries: &mut BTreeMap<EntryKey, GateEntry>, pod: &str) -> Registered {
        let (mine, rest): (BTreeMap<_, _>, BTreeMap<_, _>) = core::mem::take(entries)
            .into_iter()
            .partition(|((p, _, _), _)| p == pod);
        *entries = rest;
        mine.into_iter().collect()
    }

    pub(crate) fn check_conflict(
        &self,
        driver: &str,
        handle: &str,
        op: GateOp,
    ) -> Result<(), Status> {
        let st = self.lock();
        if st.scanning
            || st
                .reserved
                .get(&(driver.to_owned(), handle.to_owned()))
                .is_some_and(|r| r.conflict)
        {
            return Err(hold(op, "conflicting recovered volume identities"));
        }
        Ok(())
    }

    /// The entry `op` runs for: the publishing pod's, or (stage) the first
    /// consumer's (one PV per handle, see [`Self::register`]).
    fn entry_for(&self, op: &CsiOperation, driver: &str, handle: &str) -> Option<GateEntry> {
        let st = self.lock();
        if st.scanning
            || st
                .reserved
                .get(&(driver.to_owned(), handle.to_owned()))
                .is_some_and(|r| r.conflict)
        {
            return None;
        }
        let entries = &st.entries;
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
            CsiOperation::Publish { pod, .. } => get(pod),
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
            CsiOperation::Publish { live: true, .. } => GateOp::Republish,
            CsiOperation::Publish { .. } => GateOp::Publish,
        };
        let (driver, handle) = (spec.driver.as_str(), spec.volume_handle.as_str());
        let generation = self.lock().generation;
        let Some(entry) = self.entry_for(op, driver, handle) else {
            return Err(hold(
                kind,
                format!("volume {driver}/{handle} has no current kubelet publication"),
            ));
        };
        let Some(resolver) = &self.resolver else {
            let reference = match kind {
                GateOp::Stage => entry.stage_ref.as_ref(),
                GateOp::Publish | GateOp::Republish => entry.publish_ref.as_ref(),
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
        if self.lock().generation != generation
            || !self
                .entry_for(op, driver, handle)
                .is_some_and(|current| current.same_pv(&entry))
        {
            return Err(hold(kind, "publication changed during lookup".to_owned()));
        }
        let mut next = spec.clone();
        // The PV's attributes re-read now, filtered like the kubelet's plan
        // (no PV may set the kubelet-managed pod identity or token keys);
        // the per-pod `publish_attributes` stay and reach only
        // `NodePublishVolume` (rc17 audit2 PR52-A2-N1).
        next.volume_attributes = fresh.volume_attributes;
        rk_kubelet::volumes::strip_reserved_csi_attrs(&mut next.volume_attributes);
        next.fs_group_policy = crate::csi::fs_group_policy(&fresh.fs_group_policy);
        next.pv_access_modes_rwo = Some(crate::csi::has_read_write_once(&fresh.access_modes));
        if let Some(context) = fresh.publish_context {
            next.publish_context = context;
        }
        next.attachable = Some(fresh.attach_required);
        match kind {
            GateOp::Stage => {
                next.stage_secrets = fresh.secrets;
                next.publish_secrets.clear();
            }
            GateOp::Publish | GateOp::Republish => {
                // The node publish secrets are re-resolved; the projected
                // service account tokens the kubelet minted for this
                // publication (`serviceAccountTokenInSecrets`) stay.
                let tokens = spec
                    .publish_secrets
                    .get(rk_kubelet::volumes::CSI_ATTR_SERVICE_ACCOUNT_TOKENS)
                    .cloned();
                next.publish_secrets = fresh.secrets;
                if let Some(t) = tokens {
                    next.publish_secrets.insert(
                        rk_kubelet::volumes::CSI_ATTR_SERVICE_ACCOUNT_TOKENS.to_owned(),
                        t,
                    );
                }
                next.stage_secrets.clear();
            }
        }
        Ok(Some(next))
    }
}

/// Whether a `NodePublishVolume` request carries credentials: node publish
/// secrets, or projected service account tokens in its volume context
/// (rc17 audit2 PR52-A2-N1).
fn publish_bears_credentials(req: &NodePublishVolumeRequest) -> bool {
    !req.secrets.is_empty()
        || req
            .volume_context
            .contains_key(rk_kubelet::volumes::CSI_ATTR_SERVICE_ACCOUNT_TOKENS)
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

    fn publication_link(
        &self,
        driver: &str,
        volume_id: &str,
        target: &std::path::Path,
    ) -> Option<std::path::PathBuf> {
        self.inner.publication_link(driver, volume_id, target)
    }

    fn allows_directory_publication(&self, driver: &str) -> bool {
        self.inner.allows_directory_publication(driver)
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
        self.gate
            .check_conflict(driver, &req.volume_id, GateOp::Stage)?;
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
        self.gate
            .check_conflict(driver, &req.volume_id, GateOp::Publish)?;
        let bearing = publish_bears_credentials(&req);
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

    // RC16FC-05-R10-02. Freeze the two API observations independently
    // so the attach controller cannot repair the fixture between GETs.
    async fn attachment_check(attached_on_node: bool, deleting: bool) -> Result<(), Status> {
        use rk_client_api::{CreateOptions, mock::MockClient};
        use rk_kubelet::api::Typed;
        let api = MockClient::new();
        let resolver = ApiResolver::new(api.clone(), "node").unwrap();
        let opts = CreateOptions::default();
        let mut va = rk_api_storage::VolumeAttachment::default();
        va.metadata.name = rk_volume_binding::volume_attachment_name("h", "test.csi", "node");
        if deleting {
            va.metadata.deletion_timestamp = Some(rk_api_meta::Time::from_unix_seconds(1234));
            va.metadata.finalizers.push("test.csi/held".to_owned());
        }
        va.spec.attacher = "test.csi".into();
        va.spec.node_name = "node".into();
        va.spec.source.persistent_volume_name = Some("pv".into());
        va.status.attached = true;
        api.enqueue_create_name(va.metadata.name.clone()).unwrap();
        api.create_typed(&resolver.ctx, &Typed(va), &opts)
            .await
            .unwrap();
        let mut node = v1::Node::default();
        node.metadata.name = "node".into();
        if attached_on_node {
            node.status.volumes_attached.push(v1::AttachedVolume {
                name: "kubernetes.io/csi/test.csi^h".to_owned(),
                device_path: String::new(),
            });
        }
        api.enqueue_create_name("node").unwrap();
        api.create_typed(&resolver.ctx, &Typed(node), &opts)
            .await
            .unwrap();
        resolver
            .attachment("test.csi", "h", "pv", GateOp::Stage)
            .await
            .map(drop)
    }

    #[tokio::test]
    async fn r12_02_stage_waits_for_node_attachment() {
        assert!(
            Box::pin(attachment_check(false, false)).await.is_err(),
            "stage admitted without Node attachment"
        );
        Box::pin(attachment_check(true, false)).await.unwrap();
    }

    #[tokio::test]
    async fn r12_02_stage_refuses_deleting_attachment() {
        assert!(
            Box::pin(attachment_check(true, true)).await.is_err(),
            "stage admitted deleting attachment"
        );
        Box::pin(attachment_check(true, false)).await.unwrap();
    }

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

    /// rc17 audit2 PR52-A2-N1: a gated `NodePublishVolume` failure whose
    /// driver message echoes a projected token in the volume context keeps
    /// the code only.
    #[test]
    fn a_token_in_the_volume_context_scrubs_the_publish_error() {
        let mut req = NodePublishVolumeRequest::default();
        assert!(!publish_bears_credentials(&req));
        req.volume_context.insert(
            rk_kubelet::volumes::CSI_ATTR_SERVICE_ACCOUNT_TOKENS.to_owned(),
            "TOKEN-BYTES-1".to_owned(),
        );
        assert!(publish_bears_credentials(&req));
        let s = Status::new(Code::Internal, "bad token TOKEN-BYTES-1");
        let out = scrub("NodePublishVolume", s, publish_bears_credentials(&req));
        assert_eq!(out.code(), Code::Internal);
        assert!(!out.to_string().contains("TOKEN-BYTES-1"), "{out}");
    }

    /// Re-derives operations from a PV whose attributes spoof the
    /// kubelet-managed keys, with fresh node secrets per operation.
    struct SpoofingResolver;

    impl OpResolver for SpoofingResolver {
        fn resolve<'a>(
            &'a self,
            _driver: &'a str,
            _volume_id: &'a str,
            _entry: &'a GateEntry,
            op: GateOp,
        ) -> BoxFuture<'a, Result<Fresh, Status>> {
            Box::pin(async move {
                let mut f = Fresh::for_tests(&["ReadWriteOnce"]);
                f.volume_attributes = BTreeMap::from([
                    ("user".to_owned(), "v".to_owned()),
                    (
                        rk_kubelet::volumes::CSI_ATTR_POD_NAME.to_owned(),
                        "spoofed".to_owned(),
                    ),
                    (
                        rk_kubelet::volumes::CSI_ATTR_SERVICE_ACCOUNT_TOKENS.to_owned(),
                        "spoofed-token".to_owned(),
                    ),
                ]);
                let key = if matches!(op, GateOp::Stage) {
                    "stage-key"
                } else {
                    "publish-key"
                };
                f.secrets = BTreeMap::from([(key.to_owned(), "fresh".to_owned())]);
                Ok(f)
            })
        }

        fn wanted_handles<'a>(
            &'a self,
            _candidates: &'a [(String, String)],
        ) -> BoxFuture<'a, Result<BTreeSet<(String, String)>, String>> {
            Box::pin(async { Ok(BTreeSet::new()) })
        }

        fn names_volume<'a>(
            &'a self,
            pv_name: &'a str,
            pv_uid: &'a str,
            _driver: &'a str,
            _volume_id: &'a str,
        ) -> BoxFuture<'a, bool> {
            if pv_name == "stall" {
                return Box::pin(std::future::pending());
            }
            let ok = pv_uid.is_empty() || pv_uid == "uid-a";
            Box::pin(async move { ok })
        }
    }

    /// rc17 audit2 PR52-A2-N1: the PV attributes re-read before an
    /// operation are filtered like the kubelet's plan (no spoofed pod
    /// identity or token), the per-pod publish attributes stay, and a
    /// publication's kubelet-minted tokens (`serviceAccountTokenInSecrets`)
    /// are combined with the fresh node publish secrets; a stage carries
    /// no publish secrets.
    #[tokio::test]
    async fn refreshed_pv_attributes_are_filtered_and_minted_tokens_kept() {
        use rk_kubelet::volumes::{CSI_ATTR_POD_NAME, CSI_ATTR_SERVICE_ACCOUNT_TOKENS};
        let gate = Gate::new(Some(Arc::new(SpoofingResolver)));
        gate.register("pod-a", &[("data", &volume("pv-a", "uid-1", "h"))])
            .unwrap();
        let mut s = spec("pv-a", "h");
        s.publish_attributes =
            BTreeMap::from([(CSI_ATTR_POD_NAME.to_owned(), "pod-a-name".to_owned())]);
        s.publish_secrets = BTreeMap::from([
            (
                CSI_ATTR_SERVICE_ACCOUNT_TOKENS.to_owned(),
                "minted".to_owned(),
            ),
            ("stale".to_owned(), "old".to_owned()),
        ]);
        let user = BTreeMap::from([("user".to_owned(), "v".to_owned())]);
        let p = gate
            .refresh(&publish("pod-a"), &s)
            .await
            .unwrap()
            .expect("re-derived");
        assert_eq!(p.volume_attributes, user);
        assert_eq!(p.publish_attributes, s.publish_attributes);
        assert_eq!(
            p.publish_secrets,
            BTreeMap::from([
                (
                    CSI_ATTR_SERVICE_ACCOUNT_TOKENS.to_owned(),
                    "minted".to_owned()
                ),
                ("publish-key".to_owned(), "fresh".to_owned()),
            ])
        );
        let stage = CsiOperation::Stage {
            consumers: vec![PodUid::new("pod-a").unwrap()],
        };
        let st = gate.refresh(&stage, &s).await.unwrap().expect("re-derived");
        assert_eq!(st.volume_attributes, user);
        assert!(st.publish_secrets.is_empty());
        assert_eq!(
            st.stage_secrets,
            BTreeMap::from([("stage-key".to_owned(), "fresh".to_owned())])
        );
    }

    #[tokio::test]
    async fn r13_04_a_later_scan_cannot_hide_a_conflicting_holder() {
        let gate = Gate::new(None);
        let first = volume("a", "uid-a", "shared");
        let evidence = |pv: &str, pod: &str| RecoveredVolume {
            driver: "d".into(),
            volume_handle: "shared".into(),
            pv_names: BTreeSet::from([pv.into()]),
            pods: BTreeSet::from([PodUid::new(pod).unwrap()]),
            unnamed: false,
            ..RecoveredVolume::default()
        };
        gate.reserve(&[evidence("a", "one")], true).await;
        gate.register("one", &[("data", &first)]).unwrap();
        gate.reserve(&[evidence("b", "two")], false).await;
        assert!(gate.register("one", &[("data", &first)]).is_err());
        assert!(gate.entry_for(&publish("one"), "d", "shared").is_none());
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
            live: false,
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
        let none = BTreeMap::new();
        gate.retire("pod-a", &none);
        gate.retire("pod-c", &none);
        let prev = gate.register("pod-b", &[("data", &b)]).unwrap();
        assert!(prev.is_empty());
        gate.restore("pod-b", prev);
        assert!(gate.entry_for(&publish("pod-b"), "d", "h").is_none());
    }

    /// rc17 audit2 r9 R9-1: a pod retired while its stage is still held
    /// leaves the stage reserved for its PV: another PV of the handle is
    /// refused, the same PV is accepted, until the stage is gone.
    #[tokio::test]
    async fn a_retired_pod_leaves_its_held_stage_reserved_for_its_pv() {
        let gate = Gate::new(None);
        let a = volume("pv-a", "uid-a", "h");
        let b = volume("pv-b", "uid-b", "h");
        gate.register("pod-a", &[("data", &a)]).unwrap();
        let mut held = BTreeMap::new();
        held.insert(("d".to_owned(), "h".to_owned()), BTreeSet::new());
        gate.retire("pod-a", &held);
        gate.sync_reservations(&held);
        let err = gate.register("pod-b", &[("data", &b)]).unwrap_err();
        assert!(err.contains("persistentvolume pv-a"), "{err}");
        let prev = gate.register("pod-c", &[("data", &a)]).unwrap();
        gate.restore("pod-c", prev);
        gate.sync_reservations(&BTreeMap::new());
        gate.register("pod-b", &[("data", &b)]).unwrap();
    }

    fn r14_volume(pv: &str, pod: &str) -> RecoveredVolume {
        RecoveredVolume {
            driver: "d".into(),
            volume_handle: "h".into(),
            pv_names: BTreeSet::from([pv.into()]),
            pods: BTreeSet::from([PodUid::new(pod).unwrap()]),
            unnamed: false,
            ..RecoveredVolume::default()
        }
    }

    #[tokio::test]
    async fn r14_01_stale_retirement_cannot_erase_recovery() {
        let gate = Gate::new(Some(Arc::new(SpoofingResolver)));
        gate.reserve(&[], true).await;
        let mut first = true;
        gate.reconcile(Some("other"), || {
            if std::mem::take(&mut first) {
                let stale = BTreeMap::new();
                gate.merge(&[r14_volume("a", "one")], false);
                stale
            } else {
                BTreeMap::from([(
                    ("d".into(), "h".into()),
                    BTreeSet::from([PodUid::new("one").unwrap()]),
                )])
            }
        });
        let b = volume("b", "uid-b", "h");
        assert!(
            gate.register("two", &[("data", &b)]).is_err(),
            "old retirement erased A"
        );
        gate.sync_reservations(&BTreeMap::new());
        gate.register("two", &[("data", &b)]).unwrap();
    }

    #[tokio::test]
    async fn r14_02_conflict_visible_before_unrelated_lookup() {
        let gate = Gate::new(Some(Arc::new(SpoofingResolver)));
        let a = volume("a", "uid-a", "h");
        let y = volume("y", "uid-y", "y");
        gate.register("one", &[("data", &a), ("other", &y)])
            .unwrap();
        gate.reserve(&[r14_volume("a", "one")], true).await;
        let mut other = r14_volume("stall", "three");
        other.volume_handle = "z".into();
        let evidence = [r14_volume("b", "two"), other];
        let reserve = gate.reserve(&evidence, false);
        tokio::pin!(reserve);
        let stalled = tokio::select! {
            biased;
            () = &mut reserve => false,
            () = std::future::ready(()) => true
        };
        assert!(stalled);
        assert!(
            gate.check_conflict("d", "h", GateOp::Publish).is_err(),
            "conflict invisible during lookup"
        );
        assert!(gate.entry_for(&publish("one"), "d", "h").is_none());
        assert!(
            gate.refresh(&publish("one"), &spec("a", "h"))
                .await
                .is_err()
        );
        assert!(gate.refresh(&publish("one"), &spec("y", "y")).await.is_ok());
    }

    #[tokio::test]
    async fn r14_03_unnamed_holder_cannot_override_a_known_pv() {
        for split in [false, true] {
            let gate = Gate::new(None);
            let mut recovered = r14_volume("a", "one");
            recovered.pods.insert(PodUid::new("two").unwrap());
            recovered.unnamed = true;
            if split {
                let mut unknown = recovered.clone();
                unknown.pv_names.clear();
                gate.reserve(&[unknown], true).await;
            }
            gate.reserve(&[recovered], false).await;
            let b = volume("b", "uid-b", "h");
            assert!(
                gate.register("two", &[("v", &b)]).is_err(),
                "unnamed holder overrode A"
            );
            let old = gate
                .register("one", &[("v", &volume("a", "uid-a", "h"))])
                .unwrap();
            gate.restore("one", old);
            assert!(gate.register("two", &[("v", &b)]).is_err());
            gate.sync_reservations(&BTreeMap::new());
            gate.register("two", &[("v", &b)]).unwrap();
        }
    }

    #[tokio::test]
    async fn r14_04_held_stage_retains_incarnation() {
        for incomplete in [false, true] {
            let gate = Gate::new(None);
            let a = volume("a", "uid-a", "h");
            let b = volume("a", "uid-b", "h");
            let held = BTreeMap::from([(("d".into(), "h".into()), BTreeSet::new())]);
            gate.register("one", &[("v", &a)]).unwrap();
            gate.retire("one", &held);
            gate.reserve(&[r14_volume("a", "one")], incomplete).await;
            gate.sync_reservations(&held);
            assert!(
                gate.register("two", &[("v", &b)]).is_err(),
                "retired stage forgot UID"
            );
            let old = gate.register("two", &[("v", &a)]).unwrap();
            gate.restore("two", old);
            gate.reserve(&[], false).await;
            gate.sync_reservations(&BTreeMap::new());
            gate.register("two", &[("v", &b)]).unwrap();
        }
    }

    #[tokio::test]
    async fn r15_01_cold_restart_uid_rejects_candidate_and_weak_incomplete() {
        // Known durable UID blocks incompatible UIDs even before reverify
        // (while still in candidate) and fails reverify when live PV UID moved.
        let gate = Gate::new(Some(Arc::new(SpoofingResolver)));
        let mut stale_uid = r14_volume("a", "one");
        stale_uid.pv_uids.insert("uid-old".into());
        gate.merge(&[stale_uid], false);
        assert!(
            gate.register("one", &[("v", &volume("a", "uid-new", "h"))])
                .is_err(),
            "candidate accepted incompatible UID"
        );
        gate.reverify(None).await;
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-new", "h"))])
                .is_err(),
            "reverify admitted recreated UID"
        );
        gate.sync_reservations(&BTreeMap::new());

        // Matching durable UID verifies and admits same-incarnation successor
        // even during an unrelated incomplete scan, while still rejecting UID mismatch.
        let mut good_uid = r14_volume("a", "one");
        good_uid.pv_uids.insert("uid-a".into());
        gate.reserve(&[good_uid], true).await;
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-b", "h"))])
                .is_err(),
            "durable UID admitted recreated successor"
        );
        let prev = gate
            .register("two", &[("v", &volume("a", "uid-a", "h"))])
            .unwrap();
        gate.restore("two", prev);
        gate.sync_reservations(&BTreeMap::new());

        // Older journal with absent UID: name+handle verification works on a
        // clean scan, but does NOT unlock the incomplete-scan non-holder exception.
        gate.reserve(&[r14_volume("a", "one")], true).await;
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-a", "h"))])
                .is_err(),
            "absent UID unlocked incomplete-scan non-holder admission"
        );
        gate.reserve(&[r14_volume("a", "one")], false).await;
        let prev = gate
            .register("two", &[("v", &volume("a", "uid-a", "h"))])
            .unwrap();
        gate.restore("two", prev);
    }

    #[tokio::test]
    async fn r15_02_mixed_named_and_unnamed_holds_non_holder_until_departed() {
        let gate = Gate::new(Some(Arc::new(SpoofingResolver)));
        let mut recovered = r14_volume("a", "one");
        recovered.pv_uids.insert("uid-a".into());
        recovered.pods.insert(PodUid::new("two").unwrap());
        recovered.unnamed = true;
        recovered.unnamed_pods.insert(PodUid::new("two").unwrap());
        gate.reserve(&[recovered], false).await;

        let a = volume("a", "uid-a", "h");
        let b = volume("b", "uid-b", "h");
        // Unnamed holder cannot choose another PV, and non-holder cannot share
        // while the unnamed holder is still live.
        assert!(gate.register("two", &[("v", &b)]).is_err());
        assert!(
            gate.register("three", &[("v", &a)]).is_err(),
            "non-holder admitted while unnamed holder still live"
        );
        // Returning named holder may still refresh/re-register without lifting
        // the unnamed holder's restriction on non-holders.
        gate.register("one", &[("v", &a)]).unwrap();
        gate.accepted("one");
        assert!(
            gate.register("three", &[("v", &a)]).is_err(),
            "named holder accept lifted unnamed holder restriction"
        );
        // Once the unnamed holder departs, non-holder on the verified PV succeeds.
        let held_by_one = BTreeMap::from([(
            ("d".into(), "h".into()),
            BTreeSet::from([PodUid::new("one").unwrap()]),
        )]);
        gate.sync_reservations(&held_by_one);
        gate.register("three", &[("v", &a)]).unwrap();
    }

    #[tokio::test]
    async fn r15_01_api_resolver_names_volume_checks_pv_uid() {
        use rk_client_api::{CreateOptions, mock::MockClient};
        use rk_kubelet::api::Typed;
        let api = MockClient::new();
        let resolver = ApiResolver::new(api.clone(), "node").unwrap();
        let mut pv = csi_pv("uid-recreated", "d", "h");
        pv.metadata.name = "pv-a".into();
        api.enqueue_create_name("pv-a").unwrap();
        api.create_typed(&resolver.ctx, &Typed(pv), &CreateOptions::default())
            .await
            .unwrap();
        // Known old UID is rejected against recreated PV; matching UID or
        // absent UID (legacy rkFormat=1) matches name+driver+handle.
        assert!(
            !resolver
                .names_volume("pv-a", "uid-original", "d", "h")
                .await,
            "ApiResolver::names_volume accepted recreated PV UID"
        );
        assert!(
            resolver
                .names_volume("pv-a", "uid-recreated", "d", "h")
                .await
        );
        assert!(resolver.names_volume("pv-a", "", "d", "h").await);
    }

    #[test]
    fn r16_04_filter_wanted_unblocks_recreated_uid_conservatively() {
        let gate = Gate::new(None);
        gate.merge(
            &[
                RecoveredVolume {
                    driver: "d".into(),
                    volume_handle: "h-held".into(),
                    pv_names: BTreeSet::from(["pv-a".into()]),
                    pv_uids: BTreeSet::from(["uid-1".into()]),
                    ..RecoveredVolume::default()
                },
                RecoveredVolume {
                    driver: "d".into(),
                    volume_handle: "h-legacy".into(),
                    pv_names: BTreeSet::from(["pv-b".into()]),
                    ..RecoveredVolume::default()
                },
                RecoveredVolume {
                    driver: "d".into(),
                    volume_handle: "h-live".into(),
                    pv_names: BTreeSet::from(["pv-c".into()]),
                    pv_uids: BTreeSet::from(["uid-1".into()]),
                    pods: BTreeSet::from([PodUid::new("p1").unwrap()]),
                    ..RecoveredVolume::default()
                },
            ],
            false,
        );
        let w = |h: &str, pv: &str, uid: &str| WantedHandle {
            handle: h.into(),
            pv_name: pv.into(),
            pv_uid: uid.into(),
        };
        let wanted = BTreeSet::from([
            w("h-held", "pv-a", "uid-2"),
            w("h-legacy", "pv-b", "uid-2"),
            w("h-live", "pv-c", "uid-2"),
            w("h-held", "pv-a", ""),
        ]);
        // Only the authoritatively mismatched non-empty UID on a holderless
        // known-UID reservation is dropped; empty/unresolved UIDs, legacy
        // empty-UID reservations, and live-holder reservations are kept.
        let filtered = gate.filter_wanted_for_unstage(wanted);
        assert!(filtered.contains(&("h-legacy".into(), "pv-b".into())));
        assert!(filtered.contains(&("h-live".into(), "pv-c".into())));
        assert!(filtered.contains(&("h-held".into(), "pv-a".into())));

        let only_recreated = BTreeSet::from([w("h-held", "pv-a", "uid-2")]);
        assert!(gate.filter_wanted_for_unstage(only_recreated).is_empty());

        let same_uid = BTreeSet::from([w("h-held", "pv-a", "uid-1")]);
        assert_eq!(
            gate.filter_wanted_for_unstage(same_uid),
            BTreeSet::from([("h-held".into(), "pv-a".into())])
        );
    }

    #[tokio::test]
    async fn r16_05_rescanned_conflict_and_unnamed_merge_blocks_admission() {
        // 1) Rescanned conflicting UID overrides an already-verified reservation
        // and blocks both incarnations until the volume leaves the node.
        let gate = Gate::new(Some(Arc::new(SpoofingResolver)));
        let mut initial = r14_volume("a", "one");
        initial.pv_uids.insert("uid-a".into());
        gate.reserve(&[initial], true).await;
        let prev = gate
            .register("two", &[("v", &volume("a", "uid-a", "h"))])
            .unwrap();
        gate.restore("two", prev);

        let mut rescanned_conflict = r14_volume("a", "other");
        rescanned_conflict.pv_uids.insert("uid-b".into());
        gate.merge(&[rescanned_conflict], false);
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-a", "h"))])
                .is_err(),
            "rescanned conflicting UID failed to block previously verified UID"
        );
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-b", "h"))])
                .is_err(),
            "rescanned conflicting UID admitted the new UID"
        );
        gate.sync_reservations(&BTreeMap::new());
        let prev = gate
            .register("two", &[("v", &volume("a", "uid-b", "h"))])
            .unwrap();
        gate.restore("two", prev);

        // 2) Rescanned unnamed holder blocks non-holders until it departs.
        let mut clean = r14_volume("a", "one");
        clean.pv_uids.insert("uid-a".into());
        gate.reserve(&[clean], true).await;
        let rescanned_unnamed = RecoveredVolume {
            driver: "d".into(),
            volume_handle: "h".into(),
            pods: BTreeSet::from([PodUid::new("hidden").unwrap()]),
            unnamed: true,
            unnamed_pods: BTreeSet::from([PodUid::new("hidden").unwrap()]),
            ..RecoveredVolume::default()
        };
        gate.merge(&[rescanned_unnamed], false);
        assert!(
            gate.register("three", &[("v", &volume("a", "uid-a", "h"))])
                .is_err(),
            "rescanned unnamed holder did not hold non-holder admission"
        );
        let held_by_one = BTreeMap::from([(
            ("d".into(), "h".into()),
            BTreeSet::from([PodUid::new("one").unwrap()]),
        )]);
        gate.sync_reservations(&held_by_one);
        gate.register("three", &[("v", &volume("a", "uid-a", "h"))])
            .unwrap();
    }

    #[tokio::test]
    async fn r16_06_pending_pv_uid_rejects_mismatch_without_unlocking_incomplete_publish() {
        let gate = Gate::new(Some(Arc::new(SpoofingResolver)));
        let pending_only = RecoveredVolume {
            driver: "d".into(),
            volume_handle: "h".into(),
            pv_names: BTreeSet::from(["a".into()]),
            pending_pv_uids: BTreeSet::from(["uid-a".into()]),
            ..RecoveredVolume::default()
        };
        // Pending UID alone must NOT unlock incomplete-scan non-holder publish,
        // and must still reject a changed UID and keep wanted handles for unstage.
        gate.reserve(std::slice::from_ref(&pending_only), true)
            .await;
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-a", "h"))])
                .is_err(),
            "pending UID unlocked publish while ownership was ambiguous"
        );
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-b", "h"))])
                .is_err(),
            "pending UID admitted changed UID"
        );
        let recreated = BTreeSet::from([WantedHandle {
            handle: "h".into(),
            pv_name: "a".into(),
            pv_uid: "uid-b".into(),
        }]);
        assert!(
            !gate.filter_wanted_for_unstage(recreated).is_empty(),
            "pending-only UID dropped wanted handle before UID was established"
        );

        // Once recovery is clean, pending UID still rejects uid-b and admits uid-a.
        gate.reserve(&[pending_only], false).await;
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-b", "h"))])
                .is_err(),
            "pending UID admitted changed UID after hold cleared"
        );
        let prev = gate
            .register("two", &[("v", &volume("a", "uid-a", "h"))])
            .unwrap();
        gate.restore("two", prev);

        // A rescanned conflicting pod UID turns the pending reservation into conflict.
        let mut hidden_conflict = r14_volume("a", "hidden");
        hidden_conflict.pv_uids.insert("uid-b".into());
        gate.merge(&[hidden_conflict], false);
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-a", "h"))])
                .is_err()
        );
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-b", "h"))])
                .is_err()
        );
    }

    #[tokio::test]
    async fn r16_07_filter_wanted_drops_recreated_uid_for_clean_pending_ownerless_stage() {
        let gate = Gate::new(Some(Arc::new(SpoofingResolver)));
        let pending_only = RecoveredVolume {
            driver: "d".into(),
            volume_handle: "h".into(),
            pv_names: BTreeSet::from(["a".into()]),
            pending_pv_uids: BTreeSet::from(["uid-a".into()]),
            ..RecoveredVolume::default()
        };
        let recreated = BTreeSet::from([WantedHandle {
            handle: "h".into(),
            pv_name: "a".into(),
            pv_uid: "uid-b".into(),
        }]);
        let same_uid = BTreeSet::from([WantedHandle {
            handle: "h".into(),
            pv_name: "a".into(),
            pv_uid: "uid-a".into(),
        }]);
        let empty_uid = BTreeSet::from([WantedHandle {
            handle: "h".into(),
            pv_name: "a".into(),
            pv_uid: String::new(),
        }]);

        // While incomplete, pending UID keeps recreated wanted handle conservatively.
        gate.reserve(std::slice::from_ref(&pending_only), true)
            .await;
        assert!(!gate.filter_wanted_for_unstage(recreated.clone()).is_empty());

        // Once recovery is clean and ownerless, pending UID drops differing recreated UID
        // so the old stage can unstage, while keeping same-UID/empty-UID and rejecting uid-b.
        gate.reserve(std::slice::from_ref(&pending_only), false)
            .await;
        assert!(
            gate.filter_wanted_for_unstage(recreated.clone()).is_empty(),
            "clean ownerless pending stage wedged recreated PV unstage"
        );
        assert!(!gate.filter_wanted_for_unstage(same_uid).is_empty());
        assert!(!gate.filter_wanted_for_unstage(empty_uid).is_empty());
        assert!(
            gate.register("two", &[("v", &volume("a", "uid-b", "h"))])
                .is_err(),
            "recreated UID must stay refused until old stage unstages"
        );

        // Live holder, unnamed stage, or conflict keeps recreated wanted handle even when clean.
        let gate_live = Gate::new(Some(Arc::new(SpoofingResolver)));
        let mut with_holder = pending_only.clone();
        with_holder.pods.insert(PodUid::new("one").unwrap());
        gate_live.reserve(&[with_holder], false).await;
        assert!(
            !gate_live
                .filter_wanted_for_unstage(recreated.clone())
                .is_empty()
        );

        let gate_unnamed = Gate::new(Some(Arc::new(SpoofingResolver)));
        let mut unnamed_pending = pending_only;
        unnamed_pending.unnamed = true;
        unnamed_pending.unnamed_stage = true;
        gate_unnamed.reserve(&[unnamed_pending], false).await;
        assert!(
            !gate_unnamed
                .filter_wanted_for_unstage(recreated.clone())
                .is_empty()
        );

        let mut conflict_rescan = r14_volume("a", "hidden");
        conflict_rescan.pv_uids.insert("uid-b".into());
        gate.merge(&[conflict_rescan], false);
        let third_uid = BTreeSet::from([WantedHandle {
            handle: "h".into(),
            pv_name: "a".into(),
            pv_uid: "uid-c".into(),
        }]);
        assert!(!gate.filter_wanted_for_unstage(third_uid).is_empty());
    }
}
