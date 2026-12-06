//! In-process dynamic provisioner of the built-in `local.csi.rustkube.io`
//! driver (the job `csi-provisioner` / `local-path-provisioner` do as
//! side-car pods elsewhere), also serving `rancher.io/local-path`
//! StorageClasses as a compatibility shim.
//!
//! The PV binder (`rk-controller-manager`) hands a claim to a provisioner by
//! annotating it with `volume.kubernetes.io/storage-provisioner`; this
//! controller watches PVCs, PVs and StorageClasses and, for claims handed to
//! [`PROVISIONERS`]:
//!
//! * **provision**: `CreateVolume(name = "pvc-<claim uid>")` on the shared
//!   [`LocalDriver`] (idempotent by name; the driver confines every volume
//!   to `<data-dir>/csi-local/volumes/<id>` with `openat2(RESOLVE_BENEATH)`
//!   and `O_NOFOLLOW`, so a planted symlink or `..` never escapes), then a CSI
//!   PV pre-bound to the claim (`claimRef` with UID), the class's reclaim
//!   policy / mount options, `kubernetes.io/hostname` node affinity and
//!   `pv.kubernetes.io/provisioned-by`; the binder completes the binding.
//!   `WaitForFirstConsumer` claims are provisioned only once the scheduler
//!   selected **this** node. An existing `rancher.io/local-path` directory
//!   `<pv>_<ns>_<pvc>` is adopted in place (CSI `--extra-create-metadata`).
//! * **delete** (`reclaimPolicy: Delete`): a `Released` PV — or a PV being
//!   deleted that carries [`PV_DELETION_FINALIZER`] — gets `DeleteVolume`,
//!   then its finalizer is dropped and the PV object deleted (UID
//!   precondition). Only a PV whose `volumeHandle` equals its own name is
//!   ever deleted through the driver: a forged PV can never delete another
//!   volume's data. `Retain` keeps the data and the PV (`Released`).
//! * **register**: the node's `CSINode` lists the driver (what the kubelet's
//!   plugin registration does for external drivers), so the scheduler's
//!   `VolumeBinding` plugin accepts the node for the driver's classes.
//!
//! Failures are reported as `ProvisioningFailed` / `VolumeFailedDelete`
//! warning Events on the claim / volume and retried with backoff.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rk_api_core::{
    CSIPersistentVolumeSource, Event, EventSource, Node, NodeSelector, NodeSelectorRequirement,
    NodeSelectorTerm, ObjectReference, PersistentVolume, PersistentVolumeClaim,
    PersistentVolumeSource, PersistentVolumeSpec, VolumeNodeAffinity,
};
use rk_api_meta::{Format, ObjectMeta, OwnerReference, Quantity, Time};
use rk_api_storage::{CSIDriver, CSIDriverSpec, CSINode, CSINodeDriver, StorageClass};
use rk_client_api::{
    ClientError, CreateOptions, DeleteOptions, GROUP_SYSTEM_AUTHENTICATED, GetOptions, Identity,
    NamespaceScope, Preconditions, RequestContext, RkClient, UpdateOptions,
};
use rk_controller_manager::Kube;
use rk_csi_local::local_path::{
    LOCAL_PATH_PROVISIONER, PARAM_PVC_NAME, PARAM_PVC_NAMESPACE, PROVISIONED_BY_ANNOTATION,
};
use rk_csi_local::proto::{CreateVolumeRequest, DeleteVolumeRequest, Volume};
use rk_csi_local::{DRIVER_NAME, LocalDriver};
use rk_csi_node::csi::{AccessModeKind, CapacityRange, VolumeCapability};
use rk_informer::{
    InformerConfig, OverflowPolicy, SharedInformerFactory, ShutdownSignal, SubscriptionConfig,
};

/// Provisioner names served by the built-in driver.
pub const PROVISIONERS: [&str; 2] = [DRIVER_NAME, LOCAL_PATH_PROVISIONER];

/// Default StorageClass of the `rancher.io/local-path` compatibility shim
/// (the K3s default class, same name and settings).
pub const STORAGE_CLASS_LOCAL_PATH: &str = "local-path";
/// StorageClass of the built-in driver under its own provisioner name.
pub const STORAGE_CLASS_LOCAL_CSI: &str = "local-csi";

/// Username of the in-process provisioner.
pub const USER_LOCAL_CSI_PROVISIONER: &str = "system:rk-local-csi-provisioner";
/// ClusterRole / ClusterRoleBinding of the in-process provisioner.
pub const ROLE_LOCAL_CSI_PROVISIONER: &str = "system:rk-local-csi-provisioner";

/// Finalizer the provisioner puts on `Delete`-policy PVs it created, so the
/// backing data is removed even when the PV object is deleted directly
/// (upstream `external-provisioner` with `HonorPVReclaimPolicy`).
pub const PV_DELETION_FINALIZER: &str = "external-provisioner.volume.kubernetes.io/finalizer";

/// `persistentvolume-binder` hand-off annotation.
pub const ANN_STORAGE_PROVISIONER: &str = "volume.kubernetes.io/storage-provisioner";
/// Beta spelling of [`ANN_STORAGE_PROVISIONER`].
pub const ANN_BETA_STORAGE_PROVISIONER: &str = "volume.beta.kubernetes.io/storage-provisioner";
/// Node chosen by the scheduler for a `WaitForFirstConsumer` claim.
pub const ANN_SELECTED_NODE: &str = "volume.kubernetes.io/selected-node";
/// `storageclass.kubernetes.io/is-default-class`.
pub const ANN_DEFAULT_CLASS: &str = "storageclass.kubernetes.io/is-default-class";
/// `kubernetes.io/hostname` node label.
pub const LABEL_HOSTNAME: &str = "kubernetes.io/hostname";

/// StorageClass parameter prefix reserved for the CO (stripped before
/// `CreateVolume`, as `external-provisioner` does).
const RESERVED_PARAM_PREFIX: &str = "csi.storage.k8s.io/";
/// StorageClass parameter naming the PV `fsType`.
const PARAM_FS_TYPE: &str = "csi.storage.k8s.io/fstype";

/// Resync of a quiet controller (level-triggered safety net).
pub const RESYNC: Duration = Duration::from_secs(30);
/// First retry after a failed operation.
const RETRY_INITIAL: Duration = Duration::from_millis(500);
/// Retry cap.
const RETRY_MAX: Duration = Duration::from_secs(10);
const _: () = assert!(RETRY_INITIAL.as_millis() < RETRY_MAX.as_millis());
const _: () = assert!(RETRY_MAX.as_millis() < RESYNC.as_millis());

/// Least-privilege identity of the in-process provisioner.
#[must_use]
pub fn provisioner_identity() -> Identity {
    Identity::new(USER_LOCAL_CSI_PROVISIONER).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

fn annotation<'a>(meta: &'a ObjectMeta, key: &str) -> Option<&'a str> {
    meta.annotations
        .as_ref()
        .and_then(|a| a.get(key))
        .map(String::as_str)
}

fn is_ours(provisioner: &str) -> bool {
    PROVISIONERS.contains(&provisioner)
}

/// The two StorageClasses bootstrapped when the built-in driver is enabled:
/// [`STORAGE_CLASS_LOCAL_PATH`] (`rancher.io/local-path`, the default class,
/// exactly like K3s) and [`STORAGE_CLASS_LOCAL_CSI`]
/// (`local.csi.rustkube.io`); both `Delete` + `WaitForFirstConsumer`.
#[must_use]
pub fn default_storage_classes() -> [StorageClass; 2] {
    let mk = |name: &str, provisioner: &str, default: bool| {
        let annotations =
            default.then(|| BTreeMap::from([(ANN_DEFAULT_CLASS.to_owned(), "true".to_owned())]));
        StorageClass {
            type_meta: rk_api_meta::TypeMeta {
                api_version: "storage.k8s.io/v1".to_owned(),
                kind: "StorageClass".to_owned(),
            },
            metadata: ObjectMeta {
                name: name.to_owned(),
                annotations,
                ..ObjectMeta::default()
            },
            provisioner: provisioner.to_owned(),
            reclaim_policy: Some("Delete".to_owned()),
            volume_binding_mode: Some("WaitForFirstConsumer".to_owned()),
            ..StorageClass::default()
        }
    };
    [
        mk(STORAGE_CLASS_LOCAL_PATH, LOCAL_PATH_PROVISIONER, true),
        mk(STORAGE_CLASS_LOCAL_CSI, DRIVER_NAME, false),
    ]
}

/// The `CSIDriver` object of the built-in driver: no attach step (node-local
/// volumes, so the attach-detach controller creates no `VolumeAttachment`),
/// no pod info on mount, persistent volumes only.
#[must_use]
pub fn csi_driver_object() -> CSIDriver {
    CSIDriver {
        type_meta: rk_api_meta::TypeMeta {
            api_version: "storage.k8s.io/v1".to_owned(),
            kind: "CSIDriver".to_owned(),
        },
        metadata: ObjectMeta {
            name: DRIVER_NAME.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(false),
            pod_info_on_mount: Some(false),
            volume_lifecycle_modes: vec!["Persistent".to_owned()],
            storage_capacity: Some(false),
            ..CSIDriverSpec::default()
        },
    }
}

/// `pvc-<claim uid>`: the PV name and CSI volume id of a provisioned claim
/// (`external-provisioner`'s default `--volume-name-prefix`).
#[must_use]
pub fn volume_name_for(pvc: &PersistentVolumeClaim) -> Option<String> {
    let uid = pvc.metadata.uid.as_str();
    let ok = !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    ok.then(|| format!("pvc-{uid}"))
}

/// Why a claim is (not) provisioned now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimDecision {
    /// Not handed to one of [`PROVISIONERS`], already bound / provisioned,
    /// or being deleted.
    Skip,
    /// Ours, but not yet: unknown class or the scheduler has not picked a
    /// node (`WaitForFirstConsumer`).
    Wait,
    /// Ours, but another node was selected: a node-local volume cannot be
    /// provisioned for it.
    WrongNode(String),
    /// Provision with this provisioner name.
    Provision(String),
}

/// Decides what to do with `pvc` given its (cached) class, the existing
/// PV names and this `node`.
#[must_use]
pub fn decide_claim(
    pvc: &PersistentVolumeClaim,
    class: Option<&StorageClass>,
    existing_pvs: &BTreeSet<String>,
    node: &str,
) -> ClaimDecision {
    let handed = annotation(&pvc.metadata, ANN_STORAGE_PROVISIONER)
        .or_else(|| annotation(&pvc.metadata, ANN_BETA_STORAGE_PROVISIONER));
    let Some(handed) = handed.filter(|p| is_ours(p)) else {
        return ClaimDecision::Skip;
    };
    if pvc.metadata.deletion_timestamp.is_some()
        || !pvc.spec.volume_name.is_empty()
        || pvc.status.phase == "Bound"
    {
        return ClaimDecision::Skip;
    }
    let Some(name) = volume_name_for(pvc) else {
        return ClaimDecision::Skip;
    };
    if existing_pvs.contains(&name) {
        return ClaimDecision::Skip;
    }
    let Some(class) = class else {
        return ClaimDecision::Wait;
    };
    if class.provisioner != handed {
        return ClaimDecision::Wait;
    }
    let delayed = class.volume_binding_mode.as_deref() == Some("WaitForFirstConsumer");
    match annotation(&pvc.metadata, ANN_SELECTED_NODE) {
        Some(n) if n != node => ClaimDecision::WrongNode(n.to_owned()),
        None if delayed => ClaimDecision::Wait,
        _ => ClaimDecision::Provision(handed.to_owned()),
    }
}

fn storage_request_bytes(pvc: &PersistentVolumeClaim) -> Result<i64, String> {
    let q = pvc
        .spec
        .resources
        .requests
        .as_ref()
        .and_then(|r| r.get("storage"));
    let Some(q) = q else {
        return Err("the claim requests no storage".to_owned());
    };
    q.as_bytes_i64()
        .filter(|b| *b >= 0)
        .ok_or_else(|| format!("unusable storage request {q}"))
}

fn access_mode(modes: &[String]) -> AccessModeKind {
    match modes.first().map(String::as_str) {
        Some("ReadWriteOncePod") => AccessModeKind::SingleNodeSingleWriter,
        Some("ReadOnlyMany") => AccessModeKind::MultiNodeReaderOnly,
        Some("ReadWriteMany") => AccessModeKind::MultiNodeMultiWriter,
        _ => AccessModeKind::SingleNodeWriter,
    }
}

/// The `CreateVolume` request for `pvc` in `class`: CO-reserved
/// `csi.storage.k8s.io/*` class parameters are dropped and the claim's
/// name / namespace added (`--extra-create-metadata`, which also lets the
/// driver adopt an existing `rancher.io/local-path` directory in place).
///
/// # Errors
/// A claim without a usable storage request or in block mode.
pub fn create_volume_request(
    name: &str,
    pvc: &PersistentVolumeClaim,
    class: &StorageClass,
) -> Result<CreateVolumeRequest, String> {
    if pvc.spec.volume_mode.as_deref() == Some("Block") {
        return Err(format!("{DRIVER_NAME} does not support volumeMode Block"));
    }
    let bytes = storage_request_bytes(pvc)?;
    let mut parameters: BTreeMap<String, String> = class
        .parameters
        .iter()
        .flatten()
        .filter(|(k, _)| !k.starts_with(RESERVED_PARAM_PREFIX))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    parameters.insert(PARAM_PVC_NAME.to_owned(), pvc.metadata.name.clone());
    parameters.insert(
        PARAM_PVC_NAMESPACE.to_owned(),
        pvc.metadata.namespace.clone(),
    );
    let fs_type = fs_type_of(class);
    Ok(CreateVolumeRequest {
        name: name.to_owned(),
        capacity_range: Some(CapacityRange {
            required_bytes: bytes,
            limit_bytes: 0,
        }),
        volume_capabilities: vec![VolumeCapability::mount(
            &fs_type,
            class.mount_options.clone(),
            access_mode(&pvc.spec.access_modes),
        )],
        parameters,
        ..CreateVolumeRequest::default()
    })
}

fn fs_type_of(class: &StorageClass) -> String {
    class
        .parameters
        .as_ref()
        .and_then(|p| p.get(PARAM_FS_TYPE))
        .cloned()
        .unwrap_or_default()
}

/// The PV for a provisioned `volume`: pre-bound to `pvc` (UID included),
/// the class's reclaim policy (default `Delete`) and mount options,
/// `kubernetes.io/hostname In [node]` affinity, `provisioned-by` =
/// `provisioner`, and [`PV_DELETION_FINALIZER`] for `Delete`.
#[must_use]
pub fn build_pv(
    pvc: &PersistentVolumeClaim,
    class: &StorageClass,
    volume: &Volume,
    provisioner: &str,
    node: &str,
) -> PersistentVolume {
    let reclaim = class
        .reclaim_policy
        .clone()
        .unwrap_or_else(|| "Delete".to_owned());
    let requested = storage_request_bytes(pvc).unwrap_or(0);
    let bytes = if volume.capacity_bytes > 0 {
        volume.capacity_bytes
    } else {
        requested
    };
    let finalizers = if reclaim == "Delete" {
        vec![PV_DELETION_FINALIZER.to_owned()]
    } else {
        Vec::new()
    };
    let context = (!volume.volume_context.is_empty()).then(|| volume.volume_context.clone());
    PersistentVolume {
        type_meta: rk_api_meta::TypeMeta {
            api_version: "v1".to_owned(),
            kind: "PersistentVolume".to_owned(),
        },
        metadata: ObjectMeta {
            name: volume.volume_id.clone(),
            annotations: Some(BTreeMap::from([(
                PROVISIONED_BY_ANNOTATION.to_owned(),
                provisioner.to_owned(),
            )])),
            finalizers,
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            capacity: Some(BTreeMap::from([(
                "storage".to_owned(),
                Quantity::new(bytes, Format::BinarySI),
            )])),
            persistent_volume_source: PersistentVolumeSource {
                csi: Some(Box::new(CSIPersistentVolumeSource {
                    driver: DRIVER_NAME.to_owned(),
                    volume_handle: volume.volume_id.clone(),
                    fs_type: fs_type_of(class),
                    volume_attributes: context,
                    ..CSIPersistentVolumeSource::default()
                })),
                ..PersistentVolumeSource::default()
            },
            access_modes: pvc.spec.access_modes.clone(),
            claim_ref: Some(Box::new(ObjectReference {
                kind: "PersistentVolumeClaim".to_owned(),
                api_version: "v1".to_owned(),
                namespace: pvc.metadata.namespace.clone(),
                name: pvc.metadata.name.clone(),
                uid: pvc.metadata.uid.clone(),
                resource_version: pvc.metadata.resource_version.clone(),
                ..ObjectReference::default()
            })),
            persistent_volume_reclaim_policy: reclaim,
            storage_class_name: class.metadata.name.clone(),
            mount_options: class.mount_options.clone(),
            volume_mode: Some(
                pvc.spec
                    .volume_mode
                    .clone()
                    .unwrap_or_else(|| "Filesystem".to_owned()),
            ),
            node_affinity: Some(Box::new(VolumeNodeAffinity {
                required: Some(Box::new(NodeSelector {
                    node_selector_terms: Some(vec![NodeSelectorTerm {
                        match_expressions: vec![NodeSelectorRequirement {
                            key: LABEL_HOSTNAME.to_owned(),
                            operator: "In".to_owned(),
                            values: vec![node.to_owned()],
                        }],
                        match_fields: Vec::new(),
                    }]),
                })),
            })),
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    }
}

/// What to do with a PV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VolumeDecision {
    /// Not ours, still in use, or `Retain`ed.
    Skip,
    /// `DeleteVolume(volume id)`, then drop the finalizer and delete the PV.
    Delete(String),
    /// `Retain` (or a foreign volume handle) on a PV being deleted: only
    /// drop [`PV_DELETION_FINALIZER`] (never the data).
    ReleaseFinalizer,
    /// Our `Delete` PV whose `volumeHandle` is not its own name: refused
    /// (it could name another PV's data).
    Forged(String),
}

/// Decides what to do with `pv` (provisioned by one of [`PROVISIONERS`]
/// for the built-in driver).
#[must_use]
pub fn decide_volume(pv: &PersistentVolume) -> VolumeDecision {
    let provisioned_by = annotation(&pv.metadata, PROVISIONED_BY_ANNOTATION);
    let Some(csi) = pv.spec.persistent_volume_source.csi.as_deref() else {
        return VolumeDecision::Skip;
    };
    if !provisioned_by.is_some_and(is_ours) || csi.driver != DRIVER_NAME {
        return VolumeDecision::Skip;
    }
    let deleting = pv.metadata.deletion_timestamp.is_some();
    let has_finalizer = pv
        .metadata
        .finalizers
        .iter()
        .any(|f| f == PV_DELETION_FINALIZER);
    let released = pv.status.phase == "Released";
    let delete_policy = pv.spec.persistent_volume_reclaim_policy == "Delete";
    if !delete_policy {
        return if deleting && has_finalizer {
            VolumeDecision::ReleaseFinalizer
        } else {
            VolumeDecision::Skip
        };
    }
    // `Delete`: when the claim is gone (`Released`), or when the PV object is
    // being deleted directly and only our finalizer still holds it (the
    // `kubernetes.io/pv-protection` finalizer keeps a bound PV alive).
    let only_ours = deleting
        && has_finalizer
        && pv
            .metadata
            .finalizers
            .iter()
            .all(|f| f == PV_DELETION_FINALIZER);
    if !(released || only_ours) {
        return VolumeDecision::Skip;
    }
    if csi.volume_handle != pv.metadata.name {
        return if deleting && has_finalizer {
            VolumeDecision::ReleaseFinalizer
        } else {
            VolumeDecision::Forged(csi.volume_handle.clone())
        };
    }
    VolumeDecision::Delete(csi.volume_handle.clone())
}

/// The node's `CSINode` with the built-in driver listed (no topology keys:
/// provisioned PVs use `kubernetes.io/hostname` affinity). `None` when it
/// already lists it.
#[must_use]
pub fn csi_node_with_driver(existing: Option<&CSINode>, node: &str) -> Option<CSINode> {
    let mut c = existing.cloned().unwrap_or_else(|| CSINode {
        type_meta: rk_api_meta::TypeMeta {
            api_version: "storage.k8s.io/v1".to_owned(),
            kind: "CSINode".to_owned(),
        },
        metadata: ObjectMeta {
            name: node.to_owned(),
            ..ObjectMeta::default()
        },
        ..CSINode::default()
    });
    let drivers = c.spec.drivers.get_or_insert_with(Vec::new);
    if drivers.iter().any(|d| d.name == DRIVER_NAME) {
        return None;
    }
    drivers.push(CSINodeDriver {
        name: DRIVER_NAME.to_owned(),
        node_id: node.to_owned(),
        topology_keys: None,
        allocatable: None,
    });
    Some(c)
}

type PvcObj = Kube<PersistentVolumeClaim>;
type PvObj = Kube<PersistentVolume>;
type ClassObj = Kube<StorageClass>;

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

fn now() -> Time {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    Time::from_unix_seconds(secs)
}

/// Per-object retry state (bounded exponential backoff) and the last
/// warning reported, so a stuck object does not flood Events.
#[derive(Default)]
struct Retries {
    due: BTreeMap<String, (tokio::time::Instant, Duration)>,
    reported: BTreeMap<String, String>,
}

impl Retries {
    fn ready(&self, key: &str) -> bool {
        self.due
            .get(key)
            .is_none_or(|(at, _)| *at <= tokio::time::Instant::now())
    }

    fn failed(&mut self, key: &str) {
        let next = self
            .due
            .get(key)
            .map_or(RETRY_INITIAL, |(_, b)| (*b * 2).min(RETRY_MAX));
        self.due
            .insert(key.to_owned(), (tokio::time::Instant::now() + next, next));
    }

    fn succeeded(&mut self, key: &str) {
        self.due.remove(key);
        self.reported.remove(key);
    }

    /// `true` when `message` differs from the last one reported for `key`.
    fn report(&mut self, key: &str, message: &str) -> bool {
        if self.reported.get(key).is_some_and(|m| m == message) {
            return false;
        }
        self.reported.insert(key.to_owned(), message.to_owned());
        true
    }

    fn next_due(&self) -> Option<tokio::time::Instant> {
        self.due.values().map(|(at, _)| *at).min()
    }
}

struct Provisioner<C> {
    client: C,
    ctx: RequestContext,
    driver: LocalDriver,
    node: String,
    retries: Retries,
    csi_node_registered: bool,
}

#[cold]
#[inline(never)]
fn client_msg(what: &str, e: &ClientError) -> String {
    format!("{what}: {e}")
}

impl<C: RkClient + Clone + Send + Sync + 'static> Provisioner<C> {
    async fn event(
        &self,
        involved: ObjectReference,
        event_type: &str,
        reason: &str,
        message: String,
    ) {
        let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let t = now();
        let ns = if involved.namespace.is_empty() {
            "default".to_owned()
        } else {
            involved.namespace.clone()
        };
        let mut ev = Event::default();
        ev.metadata.name = format!(
            "{}.{:x}{:x}",
            involved.name,
            t.unix_seconds(),
            (u64::from(std::process::id()) << 32) | seq
        );
        ev.metadata.namespace = ns;
        ev.involved_object = involved;
        ev.reason = reason.to_owned();
        ev.message = message;
        ev.source = EventSource {
            component: format!("{DRIVER_NAME}_{}", self.node),
            host: self.node.clone(),
        };
        ev.first_timestamp = t;
        ev.last_timestamp = t;
        ev.count = 1;
        ev.type_ = event_type.to_owned();
        ev.reporting_component = DRIVER_NAME.to_owned();
        ev.reporting_instance = self.node.clone();
        // Best effort: an Event that cannot be written is not an error.
        drop(
            self.client
                .create_typed(&self.ctx, &Kube::new(ev), &CreateOptions::default())
                .await,
        );
    }

    async fn warn(&mut self, key: &str, involved: ObjectReference, reason: &str, message: String) {
        self.retries.failed(key);
        if self.retries.report(key, &message) {
            self.event(involved, "Warning", reason, message).await;
        }
    }

    /// Lists the driver in this node's `CSINode` (once per process).
    /// One level-triggered pass over the informer caches: provision every
    /// claim handed to us, reclaim every volume due for deletion.
    async fn pass(&mut self, classes: &[Arc<ClassObj>], pvs: &[Arc<PvObj>], pvcs: &[Arc<PvcObj>]) {
        let classes: BTreeMap<&str, &StorageClass> = classes
            .iter()
            .map(|c| (c.0.metadata.name.as_str(), &c.0))
            .collect();
        let pv_names: BTreeSet<String> = pvs.iter().map(|v| v.0.metadata.name.clone()).collect();
        for pvc in pvcs {
            let pvc = &pvc.0;
            let class = pvc
                .spec
                .storage_class_name
                .as_deref()
                .and_then(|n| classes.get(n).copied());
            let key = format!("pvc/{}/{}", pvc.metadata.namespace, pvc.metadata.name);
            match decide_claim(pvc, class, &pv_names, &self.node) {
                ClaimDecision::Provision(prov) if self.retries.ready(&key) => {
                    if let (Some(class), Some(name)) = (class, volume_name_for(pvc)) {
                        self.provision(pvc, class, &prov, &name).await;
                    }
                }
                ClaimDecision::WrongNode(other) if self.retries.ready(&key) => {
                    let msg = format!(
                        "{DRIVER_NAME} volumes are local to node {}; node {other} was selected",
                        self.node
                    );
                    self.warn(&key, claim_ref(pvc), "ProvisioningFailed", msg)
                        .await;
                }
                _ => {}
            }
        }
        for pv in pvs {
            let key = format!("pv/{}", pv.0.metadata.name);
            let decision = decide_volume(&pv.0);
            if decision != VolumeDecision::Skip && self.retries.ready(&key) {
                self.reclaim(&pv.0, decision).await;
            }
        }
    }

    async fn ensure_csi_node(&mut self) -> bool {
        if self.csi_node_registered {
            return true;
        }
        let existing = match self
            .client
            .get_typed::<Kube<CSINode>>(
                &self.ctx,
                NamespaceScope::Cluster,
                &self.node,
                &GetOptions::default(),
            )
            .await
        {
            Ok(c) => Some(c.0),
            Err(e) if e.is_not_found() => None,
            Err(_) => return false,
        };
        let Some(mut desired) = csi_node_with_driver(existing.as_ref(), &self.node) else {
            self.csi_node_registered = true;
            return true;
        };
        let res = if existing.is_some() {
            self.client
                .update_typed(&self.ctx, &Kube::new(desired), &UpdateOptions::default())
                .await
                .map(drop)
        } else {
            // Owned by the Node (garbage-collected with it), like the
            // kubelet's own CSINode.
            if let Ok(node) = self
                .client
                .get_typed::<Kube<Node>>(
                    &self.ctx,
                    NamespaceScope::Cluster,
                    &self.node,
                    &GetOptions::default(),
                )
                .await
            {
                desired.metadata.owner_references = vec![OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "Node".to_owned(),
                    name: node.0.metadata.name.clone(),
                    uid: node.0.metadata.uid.clone(),
                    ..OwnerReference::default()
                }];
            }
            self.client
                .create_typed(&self.ctx, &Kube::new(desired), &CreateOptions::default())
                .await
                .map(drop)
        };
        self.csi_node_registered = res.is_ok();
        self.csi_node_registered
    }

    async fn provision(
        &mut self,
        pvc: &PersistentVolumeClaim,
        class: &StorageClass,
        provisioner: &str,
        name: &str,
    ) {
        let key = format!("pvc/{}/{}", pvc.metadata.namespace, pvc.metadata.name);
        let involved = claim_ref(pvc);
        let req = match create_volume_request(name, pvc, class) {
            Ok(r) => r,
            Err(why) => {
                self.warn(&key, involved, "ProvisioningFailed", why).await;
                return;
            }
        };
        let driver = self.driver.clone();
        let created = tokio::task::spawn_blocking(move || driver.create_volume(&req)).await;
        let volume = match created {
            Ok(Ok(resp)) => resp.volume,
            Ok(Err(status)) => {
                let msg = format!(
                    "failed to provision volume with StorageClass {:?}: {:?}: {}",
                    class.metadata.name,
                    status.code(),
                    status.message()
                );
                self.warn(&key, involved, "ProvisioningFailed", msg).await;
                return;
            }
            Err(e) => {
                let msg = format!("CreateVolume task failed: {e}");
                self.warn(&key, involved, "ProvisioningFailed", msg).await;
                return;
            }
        };
        let Some(volume) = volume.filter(|v| v.volume_id == name) else {
            let msg = format!("CreateVolume for {name} returned an unexpected volume");
            self.warn(&key, involved, "ProvisioningFailed", msg).await;
            return;
        };
        let pv = build_pv(pvc, class, &volume, provisioner, &self.node);
        match self
            .client
            .create_typed(&self.ctx, &Kube::new(pv), &CreateOptions::default())
            .await
        {
            Ok(_) => {
                self.retries.succeeded(&key);
                self.event(
                    involved,
                    "Normal",
                    "ProvisioningSucceeded",
                    format!("Successfully provisioned volume {name}"),
                )
                .await;
            }
            Err(e) if e.is_already_exists() => self.retries.succeeded(&key),
            Err(e) => {
                let msg = client_msg(&format!("create PersistentVolume {name}"), &e);
                self.warn(&key, involved, "ProvisioningFailed", msg).await;
            }
        }
    }

    async fn reclaim(&mut self, pv: &PersistentVolume, decision: VolumeDecision) {
        let name = pv.metadata.name.clone();
        let key = format!("pv/{name}");
        let involved = pv_ref(pv);
        match decision {
            VolumeDecision::Skip => {}
            VolumeDecision::Forged(handle) => {
                let msg = format!(
                    "refusing to delete volume {handle:?} of PersistentVolume {name}: a \
                     provisioned volume's handle is always its PV name"
                );
                self.warn(&key, involved, "VolumeFailedDelete", msg).await;
            }
            VolumeDecision::ReleaseFinalizer => {
                if let Err(msg) = self.drop_finalizer(pv).await {
                    self.warn(&key, involved, "VolumeFailedDelete", msg).await;
                } else {
                    self.retries.succeeded(&key);
                }
            }
            VolumeDecision::Delete(volume_id) => {
                let driver = self.driver.clone();
                let req = DeleteVolumeRequest {
                    volume_id,
                    ..DeleteVolumeRequest::default()
                };
                let deleted = tokio::task::spawn_blocking(move || driver.delete_volume(&req)).await;
                let res = match deleted {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(status)) => Err(format!(
                        "DeleteVolume {name}: {:?}: {}",
                        status.code(),
                        status.message()
                    )),
                    Err(e) => Err(format!("DeleteVolume task failed: {e}")),
                };
                let res = match res {
                    Ok(()) => self.remove_pv(pv).await,
                    Err(e) => Err(e),
                };
                match res {
                    Ok(()) => self.retries.succeeded(&key),
                    Err(msg) => self.warn(&key, involved, "VolumeFailedDelete", msg).await,
                }
            }
        }
    }

    /// Drops [`PV_DELETION_FINALIZER`] (`resourceVersion`-guarded).
    async fn drop_finalizer(&self, pv: &PersistentVolume) -> Result<(), String> {
        if !pv
            .metadata
            .finalizers
            .iter()
            .any(|f| f == PV_DELETION_FINALIZER)
        {
            return Ok(());
        }
        let mut c = pv.clone();
        c.metadata.finalizers.retain(|f| f != PV_DELETION_FINALIZER);
        match self
            .client
            .update_typed(&self.ctx, &Kube::new(c), &UpdateOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.is_not_found() => Ok(()),
            Err(e) => Err(client_msg(
                &format!("remove finalizer of PersistentVolume {}", pv.metadata.name),
                &e,
            )),
        }
    }

    /// The data is gone: release the PV object (finalizer, then a
    /// UID-preconditioned delete).
    async fn remove_pv(&self, pv: &PersistentVolume) -> Result<(), String> {
        self.drop_finalizer(pv).await?;
        if pv.metadata.deletion_timestamp.is_some() {
            return Ok(());
        }
        let opts = DeleteOptions {
            preconditions: Some(Box::new(Preconditions {
                uid: (!pv.metadata.uid.is_empty()).then(|| pv.metadata.uid.clone()),
                resource_version: None,
            })),
            ..DeleteOptions::default()
        };
        match self
            .client
            .delete_typed::<PvObj>(&self.ctx, NamespaceScope::Cluster, &pv.metadata.name, &opts)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.is_not_found() => Ok(()),
            Err(e) => Err(client_msg(
                &format!("delete PersistentVolume {}", pv.metadata.name),
                &e,
            )),
        }
    }
}

fn claim_ref(pvc: &PersistentVolumeClaim) -> ObjectReference {
    ObjectReference {
        kind: "PersistentVolumeClaim".to_owned(),
        api_version: "v1".to_owned(),
        namespace: pvc.metadata.namespace.clone(),
        name: pvc.metadata.name.clone(),
        uid: pvc.metadata.uid.clone(),
        resource_version: pvc.metadata.resource_version.clone(),
        ..ObjectReference::default()
    }
}

fn pv_ref(pv: &PersistentVolume) -> ObjectReference {
    ObjectReference {
        kind: "PersistentVolume".to_owned(),
        api_version: "v1".to_owned(),
        name: pv.metadata.name.clone(),
        uid: pv.metadata.uid.clone(),
        resource_version: pv.metadata.resource_version.clone(),
        ..ObjectReference::default()
    }
}

/// Runs the provisioner (see the module docs) until `shutdown`, as
/// [`provisioner_identity`] through `client`. Informer start-up failures
/// are retried with backoff.
pub async fn run_local_csi_provisioner<C>(
    client: C,
    driver: LocalDriver,
    node: String,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let mut backoff = RETRY_INITIAL;
    while !shutdown.is_triggered() {
        let ran = Box::pin(run_once(&client, &driver, &node, &mut shutdown)).await;
        if ran {
            return;
        }
        let wait = backoff;
        backoff = (backoff * 2).min(RETRY_MAX);
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// One informer generation; `true` once `shutdown` fired, `false` when the
/// informers could not start or sync (retried by the caller).
async fn run_once<C>(
    client: &C,
    driver: &LocalDriver,
    node: &str,
    shutdown: &mut ShutdownSignal,
) -> bool
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(provisioner_identity());
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let sub = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);
    let (Ok(pvc_inf), Ok(pv_inf), Ok(sc_inf)) = (
        factory.informer::<PvcObj>(),
        factory.informer::<PvObj>(),
        factory.informer::<ClassObj>(),
    ) else {
        return false;
    };
    let (Ok(mut pvc_sub), Ok(mut pv_sub), Ok(mut sc_sub)) = (
        pvc_inf.subscribe(sub),
        pv_inf.subscribe(sub),
        sc_inf.subscribe(sub),
    ) else {
        return false;
    };
    let Ok(handle) = factory.start() else {
        return false;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => None,
        res = handle.wait_for_cache_sync() => Some(res.is_ok()),
    };
    match synced {
        None => {
            handle.shutdown_and_join().await;
            return true;
        }
        Some(false) => {
            handle.shutdown_and_join().await;
            return false;
        }
        Some(true) => {}
    }

    let mut p = Provisioner {
        client: client.clone(),
        ctx,
        driver: driver.clone(),
        node: node.to_owned(),
        retries: Retries::default(),
        csi_node_registered: false,
    };
    loop {
        let csi_node_ok = p.ensure_csi_node().await;
        p.pass(
            &sc_inf.lister().snapshot().list_all(),
            &pv_inf.lister().snapshot().list_all(),
            &pvc_inf.lister().snapshot().list_all(),
        )
        .await;

        let wait = match (p.retries.next_due(), csi_node_ok) {
            (_, false) => tokio::time::Instant::now() + RETRY_MAX,
            (Some(at), true) => at,
            (None, true) => tokio::time::Instant::now() + RESYNC,
        };
        let woke = tokio::select! {
            () = shutdown.cancelled() => false,
            () = tokio::time::sleep_until(wait) => true,
            ev = pvc_sub.recv() => ev.is_some(),
            ev = pv_sub.recv() => ev.is_some(),
            ev = sc_sub.recv() => ev.is_some(),
        };
        if !woke {
            handle.shutdown_and_join().await;
            return shutdown.is_triggered();
        }
        // Coalesce a burst of informer events into one pass.
        while pvc_sub.try_recv().is_ok() || pv_sub.try_recv().is_ok() || sc_sub.try_recv().is_ok() {
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pvc(class: &str, ann: &[(&str, &str)]) -> PersistentVolumeClaim {
        let mut c = PersistentVolumeClaim::default();
        c.metadata.name = "data".to_owned();
        c.metadata.namespace = "ns1".to_owned();
        c.metadata.uid = "0b0e1c2d-1111-2222-3333-444455556666".to_owned();
        c.metadata.annotations = Some(
            ann.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        c.spec.storage_class_name = Some(class.to_owned());
        c.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        c.spec.resources.requests = Some(BTreeMap::from([(
            "storage".to_owned(),
            Quantity::parse("64Mi").expect("quantity"),
        )]));
        c
    }

    fn class(name: &str, prov: &str, wffc: bool) -> StorageClass {
        StorageClass {
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            provisioner: prov.to_owned(),
            reclaim_policy: Some("Retain".to_owned()),
            volume_binding_mode: Some(
                if wffc {
                    "WaitForFirstConsumer"
                } else {
                    "Immediate"
                }
                .to_owned(),
            ),
            mount_options: vec!["noatime".to_owned()],
            parameters: Some(BTreeMap::from([
                (
                    "csi.storage.k8s.io/pvc/name".to_owned(),
                    "../evil".to_owned(),
                ),
                (PARAM_FS_TYPE.to_owned(), "xfs".to_owned()),
                ("tier".to_owned(), "fast".to_owned()),
            ])),
            ..StorageClass::default()
        }
    }

    #[test]
    fn default_classes_match_k3s_local_path_and_the_builtin_driver() {
        let [lp, lc] = default_storage_classes();
        assert_eq!(lp.metadata.name, "local-path");
        assert_eq!(lp.provisioner, "rancher.io/local-path");
        assert_eq!(annotation(&lp.metadata, ANN_DEFAULT_CLASS), Some("true"));
        assert_eq!(lc.metadata.name, "local-csi");
        assert_eq!(lc.provisioner, DRIVER_NAME);
        assert_eq!(annotation(&lc.metadata, ANN_DEFAULT_CLASS), None);
        for c in [&lp, &lc] {
            assert_eq!(c.reclaim_policy.as_deref(), Some("Delete"));
            assert_eq!(
                c.volume_binding_mode.as_deref(),
                Some("WaitForFirstConsumer")
            );
        }
        let d = csi_driver_object();
        assert_eq!(d.metadata.name, DRIVER_NAME);
        assert_eq!(d.spec.attach_required, Some(false));
    }

    #[test]
    fn claims_are_provisioned_only_when_handed_to_us_and_for_this_node() {
        let none = BTreeSet::new();
        let imm = class("fast", DRIVER_NAME, false);
        let wffc = class("lazy", LOCAL_PATH_PROVISIONER, true);
        // Not handed to a provisioner (or to a foreign one).
        assert_eq!(
            decide_claim(&pvc("fast", &[]), Some(&imm), &none, "n1"),
            ClaimDecision::Skip
        );
        let foreign = pvc("fast", &[(ANN_STORAGE_PROVISIONER, "ebs.csi.aws.com")]);
        assert_eq!(
            decide_claim(&foreign, Some(&imm), &none, "n1"),
            ClaimDecision::Skip
        );
        // Immediate.
        let c = pvc("fast", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        assert_eq!(
            decide_claim(&c, Some(&imm), &none, "n1"),
            ClaimDecision::Provision(DRIVER_NAME.to_owned())
        );
        assert_eq!(decide_claim(&c, None, &none, "n1"), ClaimDecision::Wait);
        // Already provisioned / bound / deleting.
        let name = volume_name_for(&c).expect("name");
        assert_eq!(name, "pvc-0b0e1c2d-1111-2222-3333-444455556666");
        assert_eq!(
            decide_claim(&c, Some(&imm), &BTreeSet::from([name]), "n1"),
            ClaimDecision::Skip
        );
        let mut bound = c.clone();
        bound.spec.volume_name = "pv-x".to_owned();
        assert_eq!(
            decide_claim(&bound, Some(&imm), &none, "n1"),
            ClaimDecision::Skip
        );
        let mut gone = c.clone();
        gone.metadata.deletion_timestamp = Some(now());
        assert_eq!(
            decide_claim(&gone, Some(&imm), &none, "n1"),
            ClaimDecision::Skip
        );
        // The class names another provisioner than the hand-off: wait.
        assert_eq!(
            decide_claim(&c, Some(&wffc), &none, "n1"),
            ClaimDecision::Wait
        );
        // WaitForFirstConsumer (local-path shim, beta annotation).
        let lazy = pvc(
            "lazy",
            &[(ANN_BETA_STORAGE_PROVISIONER, LOCAL_PATH_PROVISIONER)],
        );
        assert_eq!(
            decide_claim(&lazy, Some(&wffc), &none, "n1"),
            ClaimDecision::Wait
        );
        let mut picked = lazy.clone();
        picked
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(ANN_SELECTED_NODE.to_owned(), "n1".to_owned());
        assert_eq!(
            decide_claim(&picked, Some(&wffc), &none, "n1"),
            ClaimDecision::Provision(LOCAL_PATH_PROVISIONER.to_owned())
        );
        assert_eq!(
            decide_claim(&picked, Some(&wffc), &none, "n2"),
            ClaimDecision::WrongNode("n1".to_owned())
        );
        // A uid that is not a UUID never becomes a volume id.
        let mut odd = c;
        odd.metadata.uid = "../../etc".to_owned();
        assert_eq!(volume_name_for(&odd), None);
        assert_eq!(
            decide_claim(&odd, Some(&imm), &none, "n1"),
            ClaimDecision::Skip
        );
    }

    #[test]
    fn create_request_strips_reserved_parameters_and_adds_claim_metadata() {
        let c = pvc("fast", &[]);
        let req = create_volume_request("pvc-1", &c, &class("fast", DRIVER_NAME, false))
            .expect("request");
        assert_eq!(req.name, "pvc-1");
        assert_eq!(
            req.capacity_range.as_ref().map(|r| r.required_bytes),
            Some(64 << 20)
        );
        assert_eq!(
            req.parameters.get(PARAM_PVC_NAME).map(String::as_str),
            Some("data")
        );
        assert_eq!(
            req.parameters.get(PARAM_PVC_NAMESPACE).map(String::as_str),
            Some("ns1")
        );
        assert_eq!(req.parameters.get("tier").map(String::as_str), Some("fast"));
        assert!(!req.parameters.contains_key(PARAM_FS_TYPE));
        assert_eq!(req.volume_capabilities.len(), 1);
        let mut block = pvc("fast", &[]);
        block.spec.volume_mode = Some("Block".to_owned());
        assert!(create_volume_request("pvc-1", &block, &class("f", DRIVER_NAME, false)).is_err());
        let mut empty = pvc("fast", &[]);
        empty.spec.resources.requests = None;
        assert!(create_volume_request("pvc-1", &empty, &class("f", DRIVER_NAME, false)).is_err());
    }

    #[test]
    fn provisioned_pv_is_prebound_node_local_and_carries_the_class_policy() {
        let c = pvc("fast", &[]);
        let sc = class("fast", DRIVER_NAME, false);
        let vol = Volume {
            capacity_bytes: 64 << 20,
            volume_id: "pvc-1".to_owned(),
            volume_context: BTreeMap::from([("k".to_owned(), "v".to_owned())]),
            ..Volume::default()
        };
        let pv = build_pv(&c, &sc, &vol, DRIVER_NAME, "n1");
        assert_eq!(pv.metadata.name, "pvc-1");
        assert_eq!(
            annotation(&pv.metadata, PROVISIONED_BY_ANNOTATION),
            Some(DRIVER_NAME)
        );
        // Retain: no deletion finalizer.
        assert!(pv.metadata.finalizers.is_empty());
        assert_eq!(pv.spec.persistent_volume_reclaim_policy, "Retain");
        assert_eq!(pv.spec.storage_class_name, "fast");
        assert_eq!(pv.spec.mount_options, ["noatime"]);
        let cr = pv.spec.claim_ref.as_deref().expect("claimRef");
        assert_eq!((cr.namespace.as_str(), cr.name.as_str()), ("ns1", "data"));
        assert_eq!(cr.uid, c.metadata.uid);
        let csi = pv
            .spec
            .persistent_volume_source
            .csi
            .as_deref()
            .expect("csi");
        assert_eq!(
            (csi.driver.as_str(), csi.volume_handle.as_str()),
            (DRIVER_NAME, "pvc-1")
        );
        assert_eq!(csi.fs_type, "xfs");
        let term = pv
            .spec
            .node_affinity
            .as_deref()
            .and_then(|a| a.required.as_deref())
            .and_then(|r| r.node_selector_terms.clone())
            .expect("affinity");
        assert_eq!(term.len(), 1);
        assert_eq!(
            term.first().map(|t| t.match_expressions.clone()),
            Some(vec![NodeSelectorRequirement {
                key: LABEL_HOSTNAME.to_owned(),
                operator: "In".to_owned(),
                values: vec!["n1".to_owned()],
            }])
        );
        let mut del = sc;
        del.reclaim_policy = None;
        let pv = build_pv(&c, &del, &vol, DRIVER_NAME, "n1");
        assert_eq!(pv.spec.persistent_volume_reclaim_policy, "Delete");
        assert_eq!(pv.metadata.finalizers, [PV_DELETION_FINALIZER]);
    }

    fn our_pv(phase: &str, policy: &str, handle: &str) -> PersistentVolume {
        let c = pvc("fast", &[]);
        let mut sc = class("fast", DRIVER_NAME, false);
        sc.reclaim_policy = Some(policy.to_owned());
        let vol = Volume {
            volume_id: "pvc-1".to_owned(),
            ..Volume::default()
        };
        let mut pv = build_pv(&c, &sc, &vol, DRIVER_NAME, "n1");
        if let Some(csi) = pv.spec.persistent_volume_source.csi.as_deref_mut() {
            handle.clone_into(&mut csi.volume_handle);
        }
        phase.clone_into(&mut pv.status.phase);
        pv
    }

    #[test]
    fn only_released_delete_volumes_named_after_their_pv_are_deleted() {
        assert_eq!(
            decide_volume(&our_pv("Released", "Delete", "pvc-1")),
            VolumeDecision::Delete("pvc-1".to_owned())
        );
        assert_eq!(
            decide_volume(&our_pv("Bound", "Delete", "pvc-1")),
            VolumeDecision::Skip
        );
        assert_eq!(
            decide_volume(&our_pv("Released", "Retain", "pvc-1")),
            VolumeDecision::Skip
        );
        // A forged PV naming another volume (or a traversal) is refused.
        for handle in ["pvc-other", "../../etc"] {
            assert_eq!(
                decide_volume(&our_pv("Released", "Delete", handle)),
                VolumeDecision::Forged(handle.to_owned())
            );
        }
        // Not ours.
        let mut foreign = our_pv("Released", "Delete", "pvc-1");
        foreign.metadata.annotations = None;
        assert_eq!(decide_volume(&foreign), VolumeDecision::Skip);
        let mut other_driver = our_pv("Released", "Delete", "pvc-1");
        if let Some(csi) = other_driver
            .spec
            .persistent_volume_source
            .csi
            .as_deref_mut()
        {
            "ebs.csi.aws.com".clone_into(&mut csi.driver);
        }
        assert_eq!(decide_volume(&other_driver), VolumeDecision::Skip);
        // Deleted directly: data removed once only our finalizer holds it.
        let mut deleting = our_pv("Bound", "Delete", "pvc-1");
        deleting.metadata.deletion_timestamp = Some(now());
        assert_eq!(
            decide_volume(&deleting),
            VolumeDecision::Delete("pvc-1".to_owned())
        );
        deleting
            .metadata
            .finalizers
            .push("kubernetes.io/pv-protection".to_owned());
        assert_eq!(decide_volume(&deleting), VolumeDecision::Skip);
        let mut retained = our_pv("Released", "Retain", "pvc-1");
        retained.metadata.deletion_timestamp = Some(now());
        retained.metadata.finalizers = vec![PV_DELETION_FINALIZER.to_owned()];
        assert_eq!(decide_volume(&retained), VolumeDecision::ReleaseFinalizer);
    }

    #[test]
    fn csi_node_lists_the_driver_once() {
        let fresh = csi_node_with_driver(None, "n1").expect("created");
        assert_eq!(fresh.metadata.name, "n1");
        let drivers = fresh.spec.drivers.clone().unwrap_or_default();
        assert_eq!(drivers.len(), 1);
        assert!(
            drivers
                .iter()
                .all(|d| d.name == DRIVER_NAME && d.node_id == "n1")
        );
        assert!(csi_node_with_driver(Some(&fresh), "n1").is_none());
        let mut other = fresh;
        other.spec.drivers = Some(vec![CSINodeDriver {
            name: "ext.csi.example.com".to_owned(),
            node_id: "n1".to_owned(),
            ..CSINodeDriver::default()
        }]);
        let merged = csi_node_with_driver(Some(&other), "n1").expect("merged");
        assert_eq!(merged.spec.drivers.map(|d| d.len()), Some(2));
    }

    #[test]
    fn retries_back_off_and_report_each_message_once() {
        let mut r = Retries::default();
        assert!(r.ready("k"));
        r.failed("k");
        assert!(!r.ready("k"));
        assert!(r.report("k", "boom"));
        assert!(!r.report("k", "boom"));
        assert!(r.report("k", "other"));
        let first = r.due.get("k").map(|(_, b)| *b);
        r.failed("k");
        assert_eq!(r.due.get("k").map(|(_, b)| *b), first.map(|b| b * 2));
        r.succeeded("k");
        assert!(r.ready("k") && r.next_due().is_none());
    }
}
