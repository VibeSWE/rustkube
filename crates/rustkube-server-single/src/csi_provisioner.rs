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
    LOCAL_PATH_PROVISIONER, PARAM_CLAIM_UID, PARAM_PVC_NAME, PARAM_PVC_NAMESPACE,
    PARAM_UNCOMMITTED, PROVISIONED_BY_ANNOTATION,
};
use rk_csi_local::proto::{CreateVolumeRequest, DeleteVolumeRequest, Volume};
use rk_csi_local::{DRIVER_NAME, LocalDriver, TOPOLOGY_KEY};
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
/// Beta spelling of [`ANN_DEFAULT_CLASS`].
pub const ANN_BETA_DEFAULT_CLASS: &str = "storageclass.beta.kubernetes.io/is-default-class";
/// Legacy `volume.beta.kubernetes.io/storage-class` PVC annotation.
pub const ANN_BETA_STORAGE_CLASS: &str = "volume.beta.kubernetes.io/storage-class";
/// Optimistic RV-guarded reclaim marker written to a `Released`/`Delete` PV
/// before `DeleteVolume` is invoked (closes stale-cache `Retain` races).
pub const ANN_RECLAIM_IN_PROGRESS: &str = "local.csi.rustkube.io/reclaim-in-progress";
/// `kubernetes.io/hostname` node label.
pub const LABEL_HOSTNAME: &str = "kubernetes.io/hostname";

/// StorageClass parameter prefix reserved for the CO (stripped before
/// `CreateVolume`, as `external-provisioner` does).
const RESERVED_PARAM_PREFIX: &str = "csi.storage.k8s.io/";
/// Driver-reserved parameter prefix (never accepted from StorageClass params).
const DRIVER_PARAM_PREFIX: &str = "local.csi.rustkube.io/";
/// StorageClass parameter naming the PV `fsType`.
const PARAM_FS_TYPE: &str = "csi.storage.k8s.io/fstype";

/// Resync of a quiet controller (level-triggered safety net).
pub const RESYNC: Duration = Duration::from_secs(30);
/// Periodic `CSINode` registration reconciliation interval.
const CSI_NODE_RESYNC: Duration = Duration::from_secs(5);
/// First retry after a failed operation.
const RETRY_INITIAL: Duration = Duration::from_millis(500);
/// Retry cap.
const RETRY_MAX: Duration = Duration::from_secs(10);
const _: () = assert!(RETRY_INITIAL.as_millis() < RETRY_MAX.as_millis());
const _: () = assert!(RETRY_MAX.as_millis() < RESYNC.as_millis());
const _: () = assert!(CSI_NODE_RESYNC.as_millis() < RESYNC.as_millis());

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

fn is_default_class(sc: &StorageClass) -> bool {
    annotation(&sc.metadata, ANN_DEFAULT_CLASS) == Some("true")
        || annotation(&sc.metadata, ANN_BETA_DEFAULT_CLASS) == Some("true")
}

/// Resolves `pvc`'s `StorageClass`: beta annotation or explicit
/// `spec.storageClassName` (`Some("")` explicitly opts out), or when
/// `spec.storageClassName` is `None` (omitted), the unique default
/// `StorageClass` (`is-default-class: "true"`).
#[must_use]
pub fn resolve_claim_class<'a>(
    pvc: &PersistentVolumeClaim,
    classes: &'a BTreeMap<&'a str, &'a StorageClass>,
) -> Option<&'a StorageClass> {
    if let Some(name) = annotation(&pvc.metadata, ANN_BETA_STORAGE_CLASS) {
        return (!name.is_empty())
            .then(|| classes.get(name).copied())
            .flatten();
    }
    match pvc.spec.storage_class_name.as_deref() {
        Some("") => None,
        Some(name) => classes.get(name).copied(),
        None => {
            let mut found: Option<&'a StorageClass> = None;
            for sc in classes.values().copied() {
                if is_default_class(sc) {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(sc);
                }
            }
            found
        }
    }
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
/// `csi.storage.k8s.io/*` and driver-reserved `local.csi.rustkube.io/*`
/// class parameters are dropped, and the claim's name / namespace / UID
/// plus the uncommitted marker are added (`--extra-create-metadata`, which
/// also lets the driver adopt an existing `rancher.io/local-path` directory
/// in place).
///
/// # Errors
/// A claim without a usable storage request, in block mode, or carrying an
/// unsupported `dataSource`, `dataSourceRef`, or label `selector`.
pub fn create_volume_request(
    name: &str,
    pvc: &PersistentVolumeClaim,
    class: &StorageClass,
) -> Result<CreateVolumeRequest, String> {
    if pvc.spec.volume_mode.as_deref() == Some("Block") {
        return Err(format!("{DRIVER_NAME} does not support volumeMode Block"));
    }
    if pvc.spec.data_source.is_some() || pvc.spec.data_source_ref.is_some() {
        return Err(format!(
            "{DRIVER_NAME} does not support dynamic provisioning from dataSource or dataSourceRef"
        ));
    }
    if pvc.spec.selector.is_some() {
        return Err(format!(
            "{DRIVER_NAME} does not support dynamic provisioning for claims with a label selector"
        ));
    }
    let bytes = storage_request_bytes(pvc)?;
    let mut parameters: BTreeMap<String, String> = class
        .parameters
        .iter()
        .flatten()
        .filter(|(k, _)| {
            !k.starts_with(RESERVED_PARAM_PREFIX) && !k.starts_with(DRIVER_PARAM_PREFIX)
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    parameters.insert(PARAM_PVC_NAME.to_owned(), pvc.metadata.name.clone());
    parameters.insert(
        PARAM_PVC_NAMESPACE.to_owned(),
        pvc.metadata.namespace.clone(),
    );
    if !pvc.metadata.uid.is_empty() {
        parameters.insert(PARAM_CLAIM_UID.to_owned(), pvc.metadata.uid.clone());
    }
    parameters.insert(PARAM_UNCOMMITTED.to_owned(), "true".to_owned());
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

/// Whether a PV's required `nodeAffinity` pins it to `node`, another node,
/// or specifies no hostname/topology affinity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NodeOwnership {
    Local,
    OtherNode,
    Unspecified,
}

fn pv_node_ownership(pv: &PersistentVolume, node: &str) -> NodeOwnership {
    let terms = pv
        .spec
        .node_affinity
        .as_deref()
        .and_then(|a| a.required.as_deref())
        .and_then(|r| r.node_selector_terms.as_deref());
    let Some(terms) = terms.filter(|t| !t.is_empty()) else {
        return NodeOwnership::Unspecified;
    };
    let mut saw_node_key = false;
    for term in terms {
        let mut term_has_key = false;
        let mut term_matches = true;
        for req in &term.match_expressions {
            if req.key != LABEL_HOSTNAME && req.key != TOPOLOGY_KEY {
                continue;
            }
            saw_node_key = true;
            term_has_key = true;
            let matched = match req.operator.as_str() {
                "In" => req.values.iter().any(|v| v == node),
                "NotIn" => req.values.iter().all(|v| v != node),
                "Exists" => true,
                // Includes "DoesNotExist" and unknown operators.
                _ => false,
            };
            if !matched {
                term_matches = false;
                break;
            }
        }
        if term_has_key && term_matches {
            return NodeOwnership::Local;
        }
    }
    if saw_node_key {
        NodeOwnership::OtherNode
    } else {
        NodeOwnership::Unspecified
    }
}

/// Decides what to do with `pv` (provisioned by one of [`PROVISIONERS`]
/// for the built-in driver) on `node`.
#[must_use]
pub fn decide_volume(pv: &PersistentVolume, node: &str) -> VolumeDecision {
    let provisioned_by = annotation(&pv.metadata, PROVISIONED_BY_ANNOTATION);
    let Some(csi) = pv.spec.persistent_volume_source.csi.as_deref() else {
        return VolumeDecision::Skip;
    };
    if !provisioned_by.is_some_and(is_ours) || csi.driver != DRIVER_NAME {
        return VolumeDecision::Skip;
    }
    let ownership = pv_node_ownership(pv, node);
    // Never touch, delete, or release finalizers for a PV pinned to another node.
    if ownership == NodeOwnership::OtherNode {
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
    if csi.volume_handle != pv.metadata.name || ownership != NodeOwnership::Local {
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
/// already lists it with this `node`'s id.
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
    if let Some(d) = drivers.iter_mut().find(|d| d.name == DRIVER_NAME) {
        if d.node_id == node {
            return None;
        }
        d.node_id = node.to_owned();
        return Some(c);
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

    /// Drops retry / report entries for objects that were deleted or are no
    /// longer eligible for provisioning or reclaim, preventing stale past
    /// deadlines from triggering a zero-delay rescan spin loop.
    fn prune(&mut self, active: &BTreeSet<String>) {
        self.due.retain(|k, _| active.contains(k));
        self.reported.retain(|k, _| active.contains(k));
    }
}

struct Provisioner<C> {
    client: C,
    ctx: RequestContext,
    driver: LocalDriver,
    node: String,
    retries: Retries,
    csi_node_next_check: Option<tokio::time::Instant>,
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

    /// One level-triggered pass over the informer caches: provision every
    /// claim handed to us, reconcile uncommitted volumes, reclaim every
    /// volume due for deletion, and prune retry state for deleted /
    /// ineligible objects.
    async fn pass(&mut self, classes: &[Arc<ClassObj>], pvs: &[Arc<PvObj>], pvcs: &[Arc<PvcObj>]) {
        let classes: BTreeMap<&str, &StorageClass> = classes
            .iter()
            .map(|c| (c.0.metadata.name.as_str(), &c.0))
            .collect();
        let pv_names: BTreeSet<String> = pvs.iter().map(|v| v.0.metadata.name.clone()).collect();
        let mut active_keys = BTreeSet::new();

        for pvc in pvcs {
            let pvc = &pvc.0;
            let class = resolve_claim_class(pvc, &classes);
            let key = format!("pvc/{}/{}", pvc.metadata.namespace, pvc.metadata.name);
            match decide_claim(pvc, class, &pv_names, &self.node) {
                ClaimDecision::Provision(prov) => {
                    active_keys.insert(key.clone());
                    if self.retries.ready(&key) {
                        if let (Some(class), Some(name)) = (class, volume_name_for(pvc)) {
                            Box::pin(self.provision(pvc, class, &prov, &name)).await;
                        }
                    }
                }
                ClaimDecision::WrongNode(other) => {
                    active_keys.insert(key.clone());
                    if self.retries.ready(&key) {
                        let msg = format!(
                            "{DRIVER_NAME} volumes are local to node {}; node {other} was selected",
                            self.node
                        );
                        self.warn(&key, claim_ref(pvc), "ProvisioningFailed", msg)
                            .await;
                    }
                }
                ClaimDecision::Skip | ClaimDecision::Wait => {}
            }
        }
        for pv in pvs {
            self.heal_bound_pv_owner(&pv.0).await;
            let key = format!("pv/{}", pv.0.metadata.name);
            let decision = decide_volume(&pv.0, &self.node);
            if decision != VolumeDecision::Skip {
                active_keys.insert(key.clone());
                if self.retries.ready(&key) {
                    Box::pin(self.reclaim(&pv.0)).await;
                }
            }
        }
        self.retries.prune(&active_keys);
    }

    /// If a crash happened right between `create_typed(PV)` and
    /// `commit_volume_owner`, heals the driver's PV UID binding once the
    /// bound PV is observed on this node.
    async fn heal_bound_pv_owner(&self, pv: &PersistentVolume) {
        if pv.status.phase != "Bound" || pv.metadata.uid.is_empty() {
            return;
        }
        if pv_node_ownership(pv, &self.node) != NodeOwnership::Local {
            return;
        }
        let Some(csi) = pv.spec.persistent_volume_source.csi.as_deref() else {
            return;
        };
        if csi.driver != DRIVER_NAME || csi.volume_handle != pv.metadata.name {
            return;
        }
        let Some(claim_uid) = pv
            .spec
            .claim_ref
            .as_deref()
            .map(|r| r.uid.as_str())
            .filter(|u| !u.is_empty())
        else {
            return;
        };
        let needs_bind = self
            .driver
            .volume(&pv.metadata.name)
            .is_some_and(|rec| rec.pv_uid.is_none() && rec.claim_uid.as_deref() == Some(claim_uid));
        if needs_bind {
            let driver = self.driver.clone();
            let vol_id = pv.metadata.name.clone();
            let pv_uid = pv.metadata.uid.clone();
            let cuid = claim_uid.to_owned();
            drop(
                tokio::task::spawn_blocking(move || {
                    driver.commit_volume_owner(&vol_id, &pv_uid, &cuid)
                })
                .await,
            );
        }
    }

    /// Reconciles volumes left `uncommitted` after a crash or failed PV
    /// creation: binds ownership if a matching PV exists, or reaps the
    /// uncommitted backing volume if no PV exists. Established and retained
    /// volumes are never uncommitted and are never touched.
    async fn reconcile_uncommitted(&self) {
        let pending = self.driver.uncommitted_volumes();
        for rec in pending {
            let Some(claim_uid) = rec.claim_uid.clone().filter(|u| !u.is_empty()) else {
                continue;
            };
            match self
                .client
                .get_typed::<PvObj>(
                    &self.ctx,
                    NamespaceScope::Cluster,
                    &rec.id,
                    &GetOptions::default(),
                )
                .await
            {
                Ok(pv) => {
                    let pv = pv.0;
                    let matches_pv = pv
                        .spec
                        .persistent_volume_source
                        .csi
                        .as_deref()
                        .is_some_and(|c| c.driver == DRIVER_NAME && c.volume_handle == rec.id)
                        && pv
                            .spec
                            .claim_ref
                            .as_deref()
                            .is_some_and(|r| r.uid == claim_uid);
                    if matches_pv && !pv.metadata.uid.is_empty() {
                        let driver = self.driver.clone();
                        let vol_id = rec.id.clone();
                        let pv_uid = pv.metadata.uid.clone();
                        drop(
                            tokio::task::spawn_blocking(move || {
                                driver.commit_volume_owner(&vol_id, &pv_uid, &claim_uid)
                            })
                            .await,
                        );
                    }
                }
                Err(e) if e.is_not_found() => {
                    self.cleanup_uncommitted(&rec.id, &claim_uid).await;
                }
                Err(_) => {}
            }
        }
    }

    async fn cleanup_uncommitted(&self, volume_id: &str, claim_uid: &str) {
        if claim_uid.is_empty() {
            return;
        }
        let driver = self.driver.clone();
        let vol_id = volume_id.to_owned();
        let cuid = claim_uid.to_owned();
        drop(
            tokio::task::spawn_blocking(move || driver.delete_uncommitted_volume(&vol_id, &cuid))
                .await,
        );
    }

    /// Re-verifies and heals this node's `CSINode` registration whenever
    /// `force` is set or the periodic reconcile deadline has elapsed (so a
    /// deleted or modified `CSINode` is automatically healed without
    /// restarting the server).
    async fn ensure_csi_node(&mut self, force: bool) -> (bool, tokio::time::Instant) {
        let now_inst = tokio::time::Instant::now();
        if !force {
            if let Some(next) = self.csi_node_next_check {
                if now_inst < next {
                    return (true, next);
                }
            }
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
            Err(_) => {
                let next = now_inst + RETRY_MAX;
                self.csi_node_next_check = Some(next);
                return (false, next);
            }
        };
        let Some(mut desired) = csi_node_with_driver(existing.as_ref(), &self.node) else {
            let next = now_inst + CSI_NODE_RESYNC;
            self.csi_node_next_check = Some(next);
            return (true, next);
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
        let ok = res.is_ok();
        let next = now_inst + if ok { CSI_NODE_RESYNC } else { RETRY_MAX };
        self.csi_node_next_check = Some(next);
        (ok, next)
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
            self.cleanup_uncommitted(name, &pvc.metadata.uid).await;
            let msg = format!("CreateVolume for {name} returned an unexpected volume");
            self.warn(&key, involved, "ProvisioningFailed", msg).await;
            return;
        };

        let Some(live_pvc) = self.verify_live_pvc(pvc, class, name, &key).await else {
            return;
        };

        let pv = build_pv(&live_pvc, class, &volume, provisioner, &self.node);
        match self
            .client
            .create_typed(&self.ctx, &Kube::new(pv), &CreateOptions::default())
            .await
        {
            Ok(created_pv) => {
                self.commit_owner(
                    &volume.volume_id,
                    &created_pv.0.metadata.uid,
                    &live_pvc.metadata.uid,
                )
                .await;
                self.retries.succeeded(&key);
                self.event(
                    claim_ref(&live_pvc),
                    "Normal",
                    "ProvisioningSucceeded",
                    format!("Successfully provisioned volume {name}"),
                )
                .await;
            }
            Err(e) if e.is_already_exists() => {
                self.verify_existing_pv(&live_pvc, name, &key).await;
            }
            Err(e) => {
                self.cleanup_uncommitted(name, &live_pvc.metadata.uid).await;
                let msg = client_msg(&format!("create PersistentVolume {name}"), &e);
                self.warn(&key, claim_ref(&live_pvc), "ProvisioningFailed", msg)
                    .await;
            }
        }
    }

    async fn commit_owner(&self, vol_id: &str, pv_uid: &str, claim_uid: &str) {
        if pv_uid.is_empty() || claim_uid.is_empty() {
            return;
        }
        let driver = self.driver.clone();
        let vol_id = vol_id.to_owned();
        let pv_uid = pv_uid.to_owned();
        let claim_uid = claim_uid.to_owned();
        drop(
            tokio::task::spawn_blocking(move || {
                driver.commit_volume_owner(&vol_id, &pv_uid, &claim_uid)
            })
            .await,
        );
    }

    /// Re-verifies the live PVC immediately before publishing the PV: cleans up
    /// the newly created uncommitted backing volume if the claim vanished,
    /// changed UID, started deleting, bound elsewhere, or its `selected-node`
    /// changed/cleared while `CreateVolume` was in flight.
    async fn verify_live_pvc(
        &mut self,
        pvc: &PersistentVolumeClaim,
        class: &StorageClass,
        name: &str,
        key: &str,
    ) -> Option<PersistentVolumeClaim> {
        let live_pvc = match self
            .client
            .get_typed::<PvcObj>(
                &self.ctx,
                NamespaceScope::namespaced(&pvc.metadata.namespace),
                &pvc.metadata.name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(c) => c.0,
            Err(e) if e.is_not_found() => {
                self.cleanup_uncommitted(name, &pvc.metadata.uid).await;
                self.retries.succeeded(key);
                return None;
            }
            Err(e) => {
                self.cleanup_uncommitted(name, &pvc.metadata.uid).await;
                let msg = client_msg(
                    &format!(
                        "re-verify PersistentVolumeClaim {}/{}",
                        pvc.metadata.namespace, pvc.metadata.name
                    ),
                    &e,
                );
                self.warn(key, claim_ref(pvc), "ProvisioningFailed", msg)
                    .await;
                return None;
            }
        };
        let delayed = class.volume_binding_mode.as_deref() == Some("WaitForFirstConsumer");
        let selected_ok = match annotation(&live_pvc.metadata, ANN_SELECTED_NODE) {
            Some(n) if n != self.node => false,
            None if delayed => false,
            _ => true,
        };
        let still_eligible = live_pvc.metadata.uid == pvc.metadata.uid
            && live_pvc.metadata.deletion_timestamp.is_none()
            && live_pvc.spec.volume_name.is_empty()
            && live_pvc.status.phase != "Bound"
            && selected_ok;
        if !still_eligible {
            self.cleanup_uncommitted(name, &pvc.metadata.uid).await;
            self.retries.succeeded(key);
            return None;
        }
        Some(live_pvc)
    }

    /// On `AlreadyExists`, verifies the existing PV actually matches `live_pvc`
    /// (`claimRef.uid`, namespace/name) and `volumeHandle` before declaring
    /// success.
    async fn verify_existing_pv(
        &mut self,
        live_pvc: &PersistentVolumeClaim,
        name: &str,
        key: &str,
    ) {
        match self
            .client
            .get_typed::<PvObj>(
                &self.ctx,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(existing) => {
                let epv = existing.0;
                let matches_handle = epv
                    .spec
                    .persistent_volume_source
                    .csi
                    .as_deref()
                    .is_some_and(|c| c.driver == DRIVER_NAME && c.volume_handle == name);
                let matches_claim = epv.spec.claim_ref.as_deref().is_some_and(|r| {
                    r.uid == live_pvc.metadata.uid
                        && r.name == live_pvc.metadata.name
                        && r.namespace == live_pvc.metadata.namespace
                });
                if matches_handle && matches_claim {
                    self.commit_owner(name, &epv.metadata.uid, &live_pvc.metadata.uid)
                        .await;
                    self.retries.succeeded(key);
                } else {
                    self.cleanup_uncommitted(name, &live_pvc.metadata.uid).await;
                    let msg = format!(
                        "PersistentVolume {name} already exists with mismatched claimRef or volumeHandle"
                    );
                    self.warn(key, claim_ref(live_pvc), "ProvisioningFailed", msg)
                        .await;
                }
            }
            Err(ge) => {
                let msg = client_msg(&format!("verify existing PersistentVolume {name}"), &ge);
                self.warn(key, claim_ref(live_pvc), "ProvisioningFailed", msg)
                    .await;
            }
        }
    }

    async fn reclaim(&mut self, cached_pv: &PersistentVolume) {
        let name = cached_pv.metadata.name.clone();
        let key = format!("pv/{name}");
        // Always perform a live GET before acting on a PV so stale cached
        // `Released/Delete` state can never delete backing data after an
        // administrator switched the PV to `Retain` (or recreated the PV).
        let live_pv = match self
            .client
            .get_typed::<PvObj>(
                &self.ctx,
                NamespaceScope::Cluster,
                &name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(pv) => pv.0,
            Err(e) if e.is_not_found() => {
                self.retries.succeeded(&key);
                return;
            }
            Err(e) => {
                let msg = client_msg(&format!("get live PersistentVolume {name}"), &e);
                self.warn(&key, pv_ref(cached_pv), "VolumeFailedDelete", msg)
                    .await;
                return;
            }
        };
        if !cached_pv.metadata.uid.is_empty() && live_pv.metadata.uid != cached_pv.metadata.uid {
            self.retries.succeeded(&key);
            return;
        }
        let involved = pv_ref(&live_pv);
        match decide_volume(&live_pv, &self.node) {
            VolumeDecision::Skip => self.retries.succeeded(&key),
            VolumeDecision::Forged(handle) => {
                let msg = format!(
                    "refusing to delete volume {handle:?} of PersistentVolume {name}: a \
                     provisioned volume's handle must match its PV name and node affinity"
                );
                self.warn(&key, involved, "VolumeFailedDelete", msg).await;
            }
            VolumeDecision::ReleaseFinalizer => {
                if let Err(msg) = self.drop_finalizer(&live_pv).await {
                    self.warn(&key, involved, "VolumeFailedDelete", msg).await;
                } else {
                    self.retries.succeeded(&key);
                }
            }
            VolumeDecision::Delete(volume_id) => {
                self.reclaim_delete(&live_pv, volume_id, &key).await;
            }
        }
    }

    async fn reclaim_delete(&mut self, live_pv: &PersistentVolume, volume_id: String, key: &str) {
        let name = &live_pv.metadata.name;
        let claim_uid = live_pv
            .spec
            .claim_ref
            .as_deref()
            .map(|r| r.uid.as_str())
            .filter(|u| !u.is_empty())
            .map(str::to_owned);
        if !self
            .check_driver_ownership(live_pv, &volume_id, claim_uid.as_deref(), key)
            .await
        {
            return;
        }
        let Some(live_pv) = self.stamp_reclaim_in_progress(live_pv, key).await else {
            return;
        };
        if decide_volume(&live_pv, &self.node) != VolumeDecision::Delete(volume_id.clone()) {
            self.retries.succeeded(key);
            return;
        }
        let driver = self.driver.clone();
        let req = DeleteVolumeRequest {
            volume_id,
            ..DeleteVolumeRequest::default()
        };
        let pv_uid = live_pv.metadata.uid.clone();
        let deleted = tokio::task::spawn_blocking(move || {
            driver.delete_volume_owned(&req, &pv_uid, claim_uid.as_deref())
        })
        .await;
        let res = match deleted {
            Ok(Ok(_)) => self.remove_pv(&live_pv).await,
            Ok(Err(status)) => Err(format!(
                "DeleteVolume {name}: {:?}: {}",
                status.code(),
                status.message()
            )),
            Err(e) => Err(format!("DeleteVolume task failed: {e}")),
        };
        match res {
            Ok(()) => self.retries.succeeded(key),
            Err(msg) => {
                self.warn(key, pv_ref(&live_pv), "VolumeFailedDelete", msg)
                    .await;
            }
        }
    }

    /// Checks persisted driver ownership (`pv_uid` / `claim_uid`) before
    /// deleting backing data; refuses replacement PVs reusing a retained PV's
    /// name/handle.
    async fn check_driver_ownership(
        &mut self,
        live_pv: &PersistentVolume,
        volume_id: &str,
        claim_uid: Option<&str>,
        key: &str,
    ) -> bool {
        let Some(rec) = self.driver.volume(volume_id) else {
            return true;
        };
        let pv_mismatch = rec
            .pv_uid
            .as_deref()
            .is_some_and(|u| u != live_pv.metadata.uid);
        let claim_mismatch = rec
            .claim_uid
            .as_deref()
            .is_some_and(|c| claim_uid != Some(c));
        if !live_pv.metadata.uid.is_empty() && !pv_mismatch && !claim_mismatch {
            return true;
        }
        let involved = pv_ref(live_pv);
        if live_pv.metadata.deletion_timestamp.is_some()
            && live_pv
                .metadata
                .finalizers
                .iter()
                .any(|f| f == PV_DELETION_FINALIZER)
        {
            if let Err(msg) = self.drop_finalizer(live_pv).await {
                self.warn(key, involved, "VolumeFailedDelete", msg).await;
            } else {
                self.retries.succeeded(key);
            }
            return false;
        }
        let msg = format!(
            "refusing to delete volume {volume_id:?} of PersistentVolume {}: \
             driver ownership (pv_uid/claim_uid) does not match this PV",
            live_pv.metadata.name
        );
        self.warn(key, involved, "VolumeFailedDelete", msg).await;
        false
    }

    /// Optimistic RV-guarded reclaim-in-progress stamp: if an administrator
    /// concurrently changed `reclaimPolicy` to `Retain`, this update conflicts
    /// before `DeleteVolume` is invoked.
    async fn stamp_reclaim_in_progress(
        &mut self,
        live_pv: &PersistentVolume,
        key: &str,
    ) -> Option<PersistentVolume> {
        if annotation(&live_pv.metadata, ANN_RECLAIM_IN_PROGRESS) == Some("true") {
            return Some(live_pv.clone());
        }
        let mut stamped = live_pv.clone();
        stamped
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(ANN_RECLAIM_IN_PROGRESS.to_owned(), "true".to_owned());
        match self
            .client
            .update_typed(&self.ctx, &Kube::new(stamped), &UpdateOptions::default())
            .await
        {
            Ok(updated) => Some(updated.0),
            Err(e) if e.is_not_found() => {
                self.retries.succeeded(key);
                None
            }
            Err(e) => {
                let msg = client_msg(
                    &format!("lock reclaim on PersistentVolume {}", live_pv.metadata.name),
                    &e,
                );
                self.warn(key, pv_ref(live_pv), "VolumeFailedDelete", msg)
                    .await;
                None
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
        csi_node_next_check: None,
    };
    // Reconcile any uncommitted volumes left by a previous process crash
    // before entering the steady-state loop.
    p.reconcile_uncommitted().await;
    let mut timer_woke = true;
    loop {
        let (_, csi_next) = p.ensure_csi_node(timer_woke).await;
        if timer_woke {
            p.reconcile_uncommitted().await;
        }
        p.pass(
            &sc_inf.lister().snapshot().list_all(),
            &pv_inf.lister().snapshot().list_all(),
            &pvc_inf.lister().snapshot().list_all(),
        )
        .await;

        let resync_at = tokio::time::Instant::now() + RESYNC;
        let mut wait = resync_at.min(csi_next);
        if let Some(due) = p.retries.next_due() {
            wait = wait.min(due);
        }
        let woke = tokio::select! {
            () = shutdown.cancelled() => None,
            () = tokio::time::sleep_until(wait) => Some(true),
            ev = pvc_sub.recv() => ev.map(|_| false),
            ev = pv_sub.recv() => ev.map(|_| false),
            ev = sc_sub.recv() => ev.map(|_| false),
        };
        let Some(from_timer) = woke else {
            handle.shutdown_and_join().await;
            return shutdown.is_triggered();
        };
        timer_woke = from_timer;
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
            decide_volume(&our_pv("Released", "Delete", "pvc-1"), "n1"),
            VolumeDecision::Delete("pvc-1".to_owned())
        );
        // Astra R1 P1-3: a PV pinned to node `n1` is NEVER processed or deleted by node `n2`.
        assert_eq!(
            decide_volume(&our_pv("Released", "Delete", "pvc-1"), "n2"),
            VolumeDecision::Skip
        );
        // Missing nodeAffinity is refused (cannot prove owning node).
        let mut no_aff = our_pv("Released", "Delete", "pvc-1");
        no_aff.spec.node_affinity = None;
        assert_eq!(
            decide_volume(&no_aff, "n1"),
            VolumeDecision::Forged("pvc-1".to_owned())
        );
        assert_eq!(
            decide_volume(&our_pv("Bound", "Delete", "pvc-1"), "n1"),
            VolumeDecision::Skip
        );
        assert_eq!(
            decide_volume(&our_pv("Released", "Retain", "pvc-1"), "n1"),
            VolumeDecision::Skip
        );
        // A forged PV naming another volume (or a traversal) is refused.
        for handle in ["pvc-other", "../../etc"] {
            assert_eq!(
                decide_volume(&our_pv("Released", "Delete", handle), "n1"),
                VolumeDecision::Forged(handle.to_owned())
            );
        }
        // Not ours.
        let mut foreign = our_pv("Released", "Delete", "pvc-1");
        foreign.metadata.annotations = None;
        assert_eq!(decide_volume(&foreign, "n1"), VolumeDecision::Skip);
        let mut other_driver = our_pv("Released", "Delete", "pvc-1");
        if let Some(csi) = other_driver
            .spec
            .persistent_volume_source
            .csi
            .as_deref_mut()
        {
            "ebs.csi.aws.com".clone_into(&mut csi.driver);
        }
        assert_eq!(decide_volume(&other_driver, "n1"), VolumeDecision::Skip);
        // Deleted directly: data removed once only our finalizer holds it.
        let mut deleting = our_pv("Bound", "Delete", "pvc-1");
        deleting.metadata.deletion_timestamp = Some(now());
        assert_eq!(
            decide_volume(&deleting, "n1"),
            VolumeDecision::Delete("pvc-1".to_owned())
        );
        // Deleting on another node is still skipped!
        assert_eq!(decide_volume(&deleting, "n2"), VolumeDecision::Skip);
        deleting
            .metadata
            .finalizers
            .push("kubernetes.io/pv-protection".to_owned());
        assert_eq!(decide_volume(&deleting, "n1"), VolumeDecision::Skip);
        let mut retained = our_pv("Released", "Retain", "pvc-1");
        retained.metadata.deletion_timestamp = Some(now());
        retained.metadata.finalizers = vec![PV_DELETION_FINALIZER.to_owned()];
        assert_eq!(
            decide_volume(&retained, "n1"),
            VolumeDecision::ReleaseFinalizer
        );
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

    /// Astra R1 P1-5: omitted `storageClassName` (`None`) resolves to the
    /// unique default StorageClass; explicit `Some("")` opts out; ambiguous
    /// defaults (2 default classes) resolve to `None`.
    #[test]
    fn resolve_claim_class_handles_omitted_optout_and_ambiguous_defaults() {
        let [lp, lc] = default_storage_classes();
        let classes = BTreeMap::from([
            (lp.metadata.name.as_str(), &lp),
            (lc.metadata.name.as_str(), &lc),
        ]);
        let mut omitted = pvc("local-path", &[]);
        omitted.spec.storage_class_name = None;
        assert_eq!(
            resolve_claim_class(&omitted, &classes).map(|c| c.metadata.name.as_str()),
            Some("local-path")
        );
        let mut optout = pvc("", &[]);
        optout.spec.storage_class_name = Some(String::new());
        assert!(resolve_claim_class(&optout, &classes).is_none());

        // Ambiguous: two default classes -> None.
        let mut lc_def = lc.clone();
        lc_def.metadata.annotations = Some(BTreeMap::from([(
            ANN_DEFAULT_CLASS.to_owned(),
            "true".to_owned(),
        )]));
        let ambiguous = BTreeMap::from([
            (lp.metadata.name.as_str(), &lp),
            (lc_def.metadata.name.as_str(), &lc_def),
        ]);
        assert!(resolve_claim_class(&omitted, &ambiguous).is_none());
    }

    /// Astra R1 P1-7: `create_volume_request` rejects `dataSource`,
    /// `dataSourceRef`, and `selector` early instead of provisioning an empty
    /// volume, and strips `local.csi.rustkube.io/*` from StorageClass params.
    #[test]
    fn create_request_rejects_data_source_and_selector() {
        let sc = class("fast", DRIVER_NAME, false);
        let mut ds = pvc("fast", &[]);
        ds.spec.data_source = Some(Box::new(rk_api_core::TypedLocalObjectReference {
            api_group: None,
            kind: "PersistentVolumeClaim".to_owned(),
            name: "source-pvc".to_owned(),
        }));
        assert!(create_volume_request("pvc-1", &ds, &sc).is_err());

        let mut dsr = pvc("fast", &[]);
        dsr.spec.data_source_ref = Some(Box::new(rk_api_core::TypedObjectReference {
            api_group: Some("snapshot.storage.k8s.io".to_owned()),
            kind: "VolumeSnapshot".to_owned(),
            name: "snap-1".to_owned(),
            namespace: None,
        }));
        assert!(create_volume_request("pvc-1", &dsr, &sc).is_err());

        let mut sel = pvc("fast", &[]);
        sel.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
            match_labels: Some(BTreeMap::from([("tier".to_owned(), "gold".to_owned())])),
            match_expressions: Vec::new(),
        }));
        assert!(create_volume_request("pvc-1", &sel, &sc).is_err());
    }

    fn test_driver(tmp: &tempfile::TempDir) -> LocalDriver {
        let mut cfg = rk_csi_local::LocalDriverConfig::new("n1", tmp.path().join("csi-local"));
        cfg.storage_base = Some(tmp.path().to_path_buf());
        cfg.allowed_target_roots = vec![tmp.path().join("kubelet/csi")];
        cfg.local_path_roots.clear();
        LocalDriver::open(cfg).expect("open driver")
    }

    fn mock_provisioner(
        tmp: &tempfile::TempDir,
    ) -> (
        rk_client_api::mock::MockClient,
        Provisioner<rk_client_api::mock::MockClient>,
    ) {
        let client =
            rk_client_api::mock::MockClient::with_format(rk_client_api::ContentFormat::Json);
        let driver = test_driver(tmp);
        let prov = Provisioner {
            client: client.clone(),
            ctx: RequestContext::new(provisioner_identity()),
            driver,
            node: "n1".to_owned(),
            retries: Retries::default(),
            csi_node_next_check: None,
        };
        (client, prov)
    }

    /// Astra R1 P1-2: stale cached `Released`/`Delete` PV must NEVER delete
    /// backing data once live API state is `Retain`, or when the RV-guarded
    /// reclaim stamp conflicts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reclaim_verifies_live_pv_and_rv_before_deleting_backing_data() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = mock_provisioner(&tmp);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        let claim = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&claim).expect("vol name");
        let req = create_volume_request(&vol_name, &claim, &sc).expect("req");
        p.driver.create_volume(&req).expect("create vol");
        p.driver
            .commit_volume_owner(&vol_name, "pv-uid-1", &claim.metadata.uid)
            .expect("commit owner");
        let vol_path = p.driver.volume(&vol_name).expect("vol rec").path;
        std::fs::write(vol_path.join("precious"), b"do-not-delete").expect("write");

        let mut cached_pv = build_pv(
            &claim,
            &sc,
            &Volume {
                volume_id: vol_name.clone(),
                ..Volume::default()
            },
            DRIVER_NAME,
            "n1",
        );
        cached_pv.metadata.uid = "pv-uid-1".to_owned();
        cached_pv.status.phase = "Released".to_owned();
        cached_pv.spec.persistent_volume_reclaim_policy = "Delete".to_owned();

        // Live API server now has `reclaimPolicy: Retain`.
        let mut live_retain = cached_pv.clone();
        live_retain.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        client
            .create_typed(&p.ctx, &Kube::new(live_retain), &CreateOptions::default())
            .await
            .expect("seed retain pv");

        Box::pin(p.reclaim(&cached_pv)).await;
        assert!(
            vol_path.join("precious").is_file(),
            "live Retain must prevent DeleteVolume despite stale Released/Delete cache"
        );
        assert!(p.driver.volume(&vol_name).is_some());

        // Switch live PV back to Delete, then inject an API conflict before delete.
        let mut live_del = cached_pv.clone();
        live_del.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
        client
            .update_typed(&p.ctx, &Kube::new(live_del), &UpdateOptions::default())
            .await
            .expect("update delete pv");
        client.inject_error(
            format!("/api/v1/persistentvolumes/{vol_name}"),
            ClientError::from_status(rk_api_meta::Status::failure(409, "Conflict", "rv conflict")),
        );
        Box::pin(p.reclaim(&cached_pv)).await;
        assert!(
            vol_path.join("precious").is_file(),
            "API conflict/error must prevent DeleteVolume"
        );
    }

    /// Astra R1 P1-9: live PVC re-verification before PV creation cleans up
    /// the newly created uncommitted backing volume when `selected-node`
    /// changed/cleared or PVC was deleted while `CreateVolume` was in flight.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provision_cleans_up_uncommitted_volume_when_live_pvc_drifts_or_disappears() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = mock_provisioner(&tmp);
        let mut sc = class("wffc", DRIVER_NAME, true);
        sc.mount_options.clear();

        // Case 1: PVC deleted before PV publish (not present in API server).
        let claim = pvc(
            "wffc",
            &[
                (ANN_STORAGE_PROVISIONER, DRIVER_NAME),
                (ANN_SELECTED_NODE, "n1"),
            ],
        );
        let vol_name = volume_name_for(&claim).expect("vol name");
        Box::pin(p.provision(&claim, &sc, DRIVER_NAME, &vol_name)).await;
        assert!(
            p.driver.volume(&vol_name).is_none(),
            "uncommitted volume must be cleaned up when PVC vanished"
        );
        assert!(
            client
                .get_typed::<PvObj>(
                    &p.ctx,
                    NamespaceScope::Cluster,
                    &vol_name,
                    &GetOptions::default()
                )
                .await
                .is_err(),
            "no PV may be created for a vanished PVC"
        );

        // Case 2: PVC's selected-node changed to another node while CreateVolume ran.
        let mut drifted = claim.clone();
        drifted
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(ANN_SELECTED_NODE.to_owned(), "n2".to_owned());
        client
            .create_typed(&p.ctx, &Kube::new(drifted), &CreateOptions::default())
            .await
            .expect("seed drifted pvc");
        Box::pin(p.provision(&claim, &sc, DRIVER_NAME, &vol_name)).await;
        assert!(
            p.driver.volume(&vol_name).is_none(),
            "uncommitted volume must be cleaned up when selected-node drifted to n2"
        );
        assert!(
            client
                .get_typed::<PvObj>(
                    &p.ctx,
                    NamespaceScope::Cluster,
                    &vol_name,
                    &GetOptions::default()
                )
                .await
                .is_err()
        );
    }

    /// Astra R1 P1-10: PV creation failure cleans up uncommitted backing
    /// volume; `AlreadyExists` with mismatched `claimRef`/`volumeHandle` fails
    /// cleanly without declaring success; `reconcile_uncommitted` reaps
    /// uncommitted orphans without touching established volumes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provision_pv_failure_and_already_exists_verification() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = mock_provisioner(&tmp);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        let claim = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&claim).expect("vol name");
        client
            .create_typed(&p.ctx, &Kube::new(claim.clone()), &CreateOptions::default())
            .await
            .expect("seed pvc");

        // Inject PV creation error -> uncommitted backing volume must be deleted.
        client.inject_error(
            "/api/v1/persistentvolumes",
            ClientError::from_status(rk_api_meta::Status::failure(500, "InternalError", "boom")),
        );
        Box::pin(p.provision(&claim, &sc, DRIVER_NAME, &vol_name)).await;
        assert!(
            p.driver.volume(&vol_name).is_none(),
            "uncommitted backing volume must be deleted on PV create failure"
        );

        // Pre-create a mismatched PV with the same name -> AlreadyExists must NOT declare success.
        let mut wrong_pv = build_pv(
            &claim,
            &sc,
            &Volume {
                volume_id: vol_name.clone(),
                ..Volume::default()
            },
            DRIVER_NAME,
            "n1",
        );
        wrong_pv.metadata.uid = "pv-other".to_owned();
        if let Some(cr) = wrong_pv.spec.claim_ref.as_deref_mut() {
            cr.uid = "different-claim-uid".to_owned();
        }
        client
            .create_typed(&p.ctx, &Kube::new(wrong_pv), &CreateOptions::default())
            .await
            .expect("seed wrong pv");
        let key = format!("pvc/{}/{}", claim.metadata.namespace, claim.metadata.name);
        Box::pin(p.provision(&claim, &sc, DRIVER_NAME, &vol_name)).await;
        assert!(
            !p.retries.ready(&key),
            "AlreadyExists with mismatched claimRef must fail with backoff, not succeed"
        );
        assert!(
            p.driver.volume(&vol_name).is_none(),
            "uncommitted volume cleaned up on mismatched AlreadyExists"
        );

        // `reconcile_uncommitted` reaps uncommitted orphan (no PV) while preserving committed volume.
        let mut kept_req = create_volume_request("pvc-kept", &claim, &sc).expect("kept req");
        kept_req
            .parameters
            .insert(PARAM_CLAIM_UID.to_owned(), "c-kept".to_owned());
        p.driver.create_volume(&kept_req).expect("create kept");
        p.driver
            .commit_volume_owner("pvc-kept", "pv-kept", "c-kept")
            .expect("commit kept");
        let mut orphan_req = create_volume_request("pvc-orphan", &claim, &sc).expect("orphan req");
        orphan_req
            .parameters
            .insert(PARAM_CLAIM_UID.to_owned(), "c-orphan".to_owned());
        p.driver.create_volume(&orphan_req).expect("create orphan");
        p.reconcile_uncommitted().await;
        assert!(
            p.driver.volume("pvc-orphan").is_none(),
            "uncommitted orphan reaped"
        );
        assert!(
            p.driver.volume("pvc-kept").is_some(),
            "committed volume preserved"
        );
    }

    /// Astra R1 P1-11: retry-backoff entries for deleted or ineligible PVCs
    /// are pruned on the next `pass`, preventing a zero-delay rescan spin loop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pass_prunes_retry_entries_for_deleted_or_ineligible_claims() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_client, mut p) = mock_provisioner(&tmp);
        let sc = Arc::new(Kube::new(class("imm", DRIVER_NAME, false)));
        let mut bad = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        bad.spec.volume_mode = Some("Block".to_owned());
        let bad_arc = Arc::new(Kube::new(bad));
        p.pass(&[Arc::clone(&sc)], &[], &[bad_arc]).await;
        assert!(
            p.retries.next_due().is_some(),
            "failed unsupported PVC schedules a retry"
        );
        // Now the unsupported PVC is deleted: next pass MUST prune it.
        p.pass(&[sc], &[], &[]).await;
        assert!(
            p.retries.next_due().is_none(),
            "deleted PVC retry entry must be pruned to prevent spin loop"
        );
    }

    /// Astra R1 P1-12: `ensure_csi_node` does not permanently skip after one
    /// success; a deleted or stripped `CSINode` is automatically healed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ensure_csi_node_heals_deleted_or_modified_csi_node() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = mock_provisioner(&tmp);
        assert!(p.ensure_csi_node(true).await.0);
        let got = client
            .get_typed::<Kube<CSINode>>(
                &p.ctx,
                NamespaceScope::Cluster,
                "n1",
                &GetOptions::default(),
            )
            .await
            .expect("CSINode created");
        assert!(
            got.0
                .spec
                .drivers
                .iter()
                .flatten()
                .any(|d| d.name == DRIVER_NAME)
        );
        // Delete CSINode out of band, then re-verify: must be recreated without restart.
        client
            .delete_typed::<Kube<CSINode>>(
                &p.ctx,
                NamespaceScope::Cluster,
                "n1",
                &DeleteOptions::default(),
            )
            .await
            .expect("delete csinode");
        assert!(p.ensure_csi_node(true).await.0);
        let healed = client
            .get_typed::<Kube<CSINode>>(
                &p.ctx,
                NamespaceScope::Cluster,
                "n1",
                &GetOptions::default(),
            )
            .await
            .expect("CSINode healed after deletion");
        assert!(
            healed
                .0
                .spec
                .drivers
                .iter()
                .flatten()
                .any(|d| d.name == DRIVER_NAME && d.node_id == "n1")
        );
    }
}
