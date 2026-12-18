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
//!   For a PVC clone, resolve the live source binding and verify exclusive
//!   local ownership before giving its handle to `CreateVolume`.
//! * **delete** (`reclaimPolicy: Delete`): a `Released` PV — or a PV being
//!   deleted that carries [`PV_DELETION_FINALIZER`] — gets `DeleteVolume`,
//!   then its finalizer is dropped and the PV object deleted (UID
//!   precondition). Only a PV whose `volumeHandle` equals its own name is
//!   ever deleted through the driver: a forged PV can never delete another
//!   volume's data. `Retain` keeps the data and the PV (`Released`).
//! * **resize** ([`resize`]): a bound claim of this node's volume whose
//!   storage request grew gets `ControllerExpandVolume`, then the PV
//!   capacity and the claim's resize status (the `external-resizer`'s job
//!   elsewhere).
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
use rk_api_storage::{CSIDriver, CSIDriverSpec, CSINode, StorageClass};
use rk_client_api::{
    ClientError, CreateOptions, DeleteOptions, GROUP_SYSTEM_AUTHENTICATED, GetOptions, Identity,
    ListOptions, NamespaceScope, Preconditions, RequestContext, RkClient, UpdateOptions,
};
use rk_controller_manager::Kube;
use rk_csi_local::local_path::{
    LOCAL_PATH_PROVISIONER, PARAM_CLAIM_UID, PARAM_PVC_NAME, PARAM_PVC_NAMESPACE,
    PARAM_UNCOMMITTED, PROVISIONED_BY_ANNOTATION,
};
use rk_csi_local::proto::{CreateVolumeRequest, DeleteVolumeRequest, Volume, VolumeContentSource};
use rk_csi_local::state::Phase;
use rk_csi_local::{DRIVER_NAME, LocalDriver, TOPOLOGY_KEY};
use rk_csi_node::csi::{AccessModeKind, CapacityRange, VolumeCapability};
use rk_informer::{
    InformerConfig, OverflowPolicy, SharedInformerFactory, ShutdownSignal, SubscriptionConfig,
};

pub mod resize;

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
/// API-enforced, RV-guarded reclaim transition marker written to a
/// `Released`/`Delete` PV before `DeleteVolume` is invoked (closes stale-cache
/// and concurrent `Retain` races).
pub const ANN_RECLAIM_IN_PROGRESS: &str = rk_apiserver::kind::PV_RECLAIM_IN_PROGRESS_ANNOTATION;
/// Free-text description annotation of the built-in StorageClasses.
pub const ANN_DESCRIPTION: &str = "kubernetes.io/description";
/// What the built-in classes' capacity means (see [`resize`]).
pub const CLASS_DESCRIPTION: &str = "Node-local volume of the built-in local.csi.rustkube.io driver. \
On a btrfs data directory with quotas (server running as root) it is a subvolume whose size is \
an enforced qgroup limit, raised in place by expansion; otherwise it is a plain directory and \
its requested or expanded capacity is nominal (not enforced).";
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
/// Periodic `CSINode` registration reconciliation interval. Matches [`RESYNC`]
/// because `CsiNodeSync` already reconciles the built-in driver entry every
/// 10 s; a tighter 5 s timer here only duplicated `GET csinodes` and forced
/// extra full `pass` runs (including `LIST nodes` on pending Immediate PVCs).
const CSI_NODE_RESYNC: Duration = Duration::from_secs(30);
/// First retry after a failed operation.
const RETRY_INITIAL: Duration = Duration::from_millis(500);
/// Retry cap.
const RETRY_MAX: Duration = Duration::from_secs(10);
const _: () = assert!(RETRY_INITIAL.as_millis() < RETRY_MAX.as_millis());
const _: () = assert!(RETRY_MAX.as_millis() < RESYNC.as_millis());
const _: () = assert!(CSI_NODE_RESYNC.as_millis() <= RESYNC.as_millis());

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
/// (`local.csi.rustkube.io`); both `Delete` + `WaitForFirstConsumer`, and
/// both `allowVolumeExpansion: true` (the driver expands online through
/// [`resize`]; K3s's own `local-path` class cannot be expanded) with a
/// [`CLASS_DESCRIPTION`] of what that capacity means. Created only when
/// absent: an existing class, edited or older, is never rewritten.
#[must_use]
pub fn default_storage_classes() -> [StorageClass; 2] {
    let mk = |name: &str, provisioner: &str, default: bool| {
        let mut annotations =
            BTreeMap::from([(ANN_DESCRIPTION.to_owned(), CLASS_DESCRIPTION.to_owned())]);
        if default {
            annotations.insert(ANN_DEFAULT_CLASS.to_owned(), "true".to_owned());
        }
        let annotations = Some(annotations);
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
            allow_volume_expansion: Some(true),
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
            fs_group_policy: Some("File".to_owned()),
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

/// Whether `pvc` references a custom (non-PVC, non-snapshot) volume data
/// source, e.g. `dataSourceRef: {apiGroup: hello.example.com, kind: Hello}`.
/// Such claims are populated by the generic volume-populator flow: a prime
/// PVC is provisioned by this driver and its PV is rebound to the claim; the
/// claim itself must be ignored here (not failed with ProvisioningFailed).
fn has_custom_data_source(pvc: &PersistentVolumeClaim) -> bool {
    fn custom(group: Option<&str>, kind: &str) -> bool {
        let group = group.unwrap_or_default();
        !(group.is_empty() && kind == "PersistentVolumeClaim")
            && !(group == "snapshot.storage.k8s.io" && kind == "VolumeSnapshot")
    }
    pvc.spec
        .data_source_ref
        .as_deref()
        .is_some_and(|d| custom(d.api_group.as_deref(), &d.kind))
        || pvc
            .spec
            .data_source
            .as_deref()
            .is_some_and(|d| custom(d.api_group.as_deref(), &d.kind))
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
        || has_custom_data_source(pvc)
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

fn topology_terms_match(
    terms: &[rk_api_core::TopologySelectorTerm],
    labels: &BTreeMap<String, String>,
) -> bool {
    if terms.is_empty() {
        return true;
    }
    terms
        .iter()
        .filter(|t| !t.match_label_expressions.is_empty())
        .any(|t| {
            t.match_label_expressions.iter().all(|r| {
                labels.get(&r.key).is_some_and(|v| {
                    r.values
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .any(|x| x == v)
                })
            })
        })
}

/// Node chosen for an immediate-binding local volume: the lexicographically
/// smallest Node whose labels satisfy `StorageClass.allowedTopologies`
/// (`fallback` when no Node list is available). Every per-node provisioner
/// computes the same choice, so exactly one creates the node-local volume.
#[must_use]
pub fn select_provision_node(nodes: &[Node], class: &StorageClass, fallback: &str) -> String {
    let empty = BTreeMap::new();
    nodes
        .iter()
        .filter(|n| {
            !n.metadata.name.is_empty()
                && topology_terms_match(
                    &class.allowed_topologies,
                    n.metadata.labels.as_ref().unwrap_or(&empty),
                )
        })
        .map(|n| n.metadata.name.as_str())
        .min()
        .unwrap_or(fallback)
        .to_owned()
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

/// Kubernetes may mirror one reference into the other. Validate both so
/// an unsupported or conflicting reference never falls back to empty storage.
fn clone_source_name(pvc: &PersistentVolumeClaim) -> Result<Option<&str>, String> {
    fn validate<'a>(group: Option<&str>, kind: &str, name: &'a str) -> Result<&'a str, String> {
        if kind != "PersistentVolumeClaim" || !group.unwrap_or_default().is_empty() {
            return Err(format!(
                "{DRIVER_NAME} supports only core PersistentVolumeClaim data sources, got {kind} in group {group:?}"
            ));
        }
        if name.is_empty() {
            return Err("clone source PVC name is required".to_owned());
        }
        Ok(name)
    }

    let mut source = None;
    if let Some(ds) = pvc.spec.data_source.as_deref() {
        source = Some(validate(ds.api_group.as_deref(), &ds.kind, &ds.name)?);
    }
    if let Some(ds) = pvc.spec.data_source_ref.as_deref() {
        if ds
            .namespace
            .as_ref()
            .is_some_and(|ns| *ns != pvc.metadata.namespace)
        {
            return Err(format!(
                "{DRIVER_NAME} does not support cross-namespace dataSourceRef"
            ));
        }
        let name = validate(ds.api_group.as_deref(), &ds.kind, &ds.name)?;
        if source.is_some_and(|s| s != name) {
            return Err("dataSource and dataSourceRef name different PVCs".to_owned());
        }
        source = Some(name);
    }
    Ok(source)
}

fn claim_requirements(pvc: &PersistentVolumeClaim) -> Result<(i64, Option<&str>), String> {
    if let Some(mode) = pvc
        .spec
        .volume_mode
        .as_deref()
        .filter(|m| *m != "Filesystem")
    {
        return Err(format!("{DRIVER_NAME} does not support volumeMode {mode}"));
    }
    if pvc.spec.selector.is_some() {
        return Err(format!(
            "{DRIVER_NAME} does not support dynamic provisioning for claims with a label selector"
        ));
    }
    Ok((storage_request_bytes(pvc)?, clone_source_name(pvc)?))
}

fn volume_capability(pvc: &PersistentVolumeClaim, class: &StorageClass) -> VolumeCapability {
    VolumeCapability::mount(
        &fs_type_of(class),
        class.mount_options.clone(),
        access_mode(&pvc.spec.access_modes),
    )
}

/// The source-free `CreateVolume` request for `pvc` in `class`: CO-reserved
/// `csi.storage.k8s.io/*` and driver-reserved `local.csi.rustkube.io/*`
/// class parameters are dropped, and the claim's name / namespace / UID
/// plus the uncommitted marker are added (`--extra-create-metadata`, which
/// also lets the driver adopt an existing `rancher.io/local-path` directory
/// in place).
///
/// # Errors
/// Invalid claim or a data source requiring live resolution by the provisioner.
pub fn create_volume_request(
    name: &str,
    pvc: &PersistentVolumeClaim,
    class: &StorageClass,
) -> Result<CreateVolumeRequest, String> {
    let (bytes, source) = claim_requirements(pvc)?;
    if source.is_some() {
        return Err("PVC cloning requires a resolved source volume".to_owned());
    }
    Ok(volume_request(name, pvc, class, bytes, None))
}

fn volume_request(
    name: &str,
    pvc: &PersistentVolumeClaim,
    class: &StorageClass,
    bytes: i64,
    volume_content_source: Option<VolumeContentSource>,
) -> CreateVolumeRequest {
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
    CreateVolumeRequest {
        name: name.to_owned(),
        capacity_range: Some(CapacityRange {
            required_bytes: bytes,
            limit_bytes: 0,
        }),
        volume_capabilities: vec![volume_capability(pvc, class)],
        volume_content_source,
        parameters,
        ..CreateVolumeRequest::default()
    }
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

/// Whether a PV's required `nodeAffinity` positively and exclusively pins it
/// to `node`, strictly excludes `node` (pins to other node(s)), or does not
/// establish exclusive ownership (missing, empty/contradictory, unbounded, or
/// multi-node affinity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NodeOwnership {
    ExclusiveLocal,
    OtherNode,
    NotExclusive,
}

/// How one `nodeSelectorTerm` relates to `node`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TermOwnership {
    /// The term can match no node (empty, contradictory, or unsatisfiable).
    Empty,
    /// A single key positively pins the term to exactly `[node]`.
    Exclusive,
    /// The term can never match `node`.
    Excludes,
    /// The term may match `node` and possibly other nodes.
    Shared,
}

/// Constraints collected for one node-identifying key. Every constraint stays
/// attached to its own key: a `NotIn` on one key never narrows an `In` set on
/// another (an absent label satisfies `NotIn` on any node that does not carry
/// it, exactly as the scheduler's `MatchNodeSelectorTerms` evaluates it).
#[derive(Default)]
struct KeyConstraint<'a> {
    allowed: Option<BTreeSet<&'a str>>,
    excluded: BTreeSet<&'a str>,
}

impl<'a> KeyConstraint<'a> {
    fn add_in(&mut self, values: &'a [String]) {
        let vals: BTreeSet<&str> = values.iter().map(String::as_str).collect();
        match &mut self.allowed {
            Some(cur) => cur.retain(|v| vals.contains(v)),
            None => self.allowed = Some(vals),
        }
    }

    fn add_not_in(&mut self, values: &'a [String]) {
        self.excluded.extend(values.iter().map(String::as_str));
    }

    /// The node names this key alone admits (`None`: unbounded).
    fn admitted(&self) -> Option<BTreeSet<&'a str>> {
        self.allowed.as_ref().map(|set| {
            set.iter()
                .copied()
                .filter(|v| !self.excluded.contains(v))
                .collect()
        })
    }
}

/// Key ids for the per-key constraint map: (`is_field`, key).
const KEY_HOSTNAME: (bool, &str) = (false, LABEL_HOSTNAME);
const KEY_TOPOLOGY: (bool, &str) = (false, TOPOLOGY_KEY);
const KEY_NODE_NAME: (bool, &str) = (true, "metadata.name");

/// Classifies `term` against `node`. Only `kubernetes.io/hostname`,
/// [`TOPOLOGY_KEY`] (label values are node names) and the `metadata.name`
/// field identify nodes; any other requirement can only narrow the term and
/// is ignored (never widening the inferred node set). Exclusive ownership is
/// proven only when a *single* key positively pins the term to `[node]`.
fn term_ownership(term: &NodeSelectorTerm, node: &str) -> TermOwnership {
    if term.match_expressions.is_empty() && term.match_fields.is_empty() {
        return TermOwnership::Empty;
    }
    let mut keys: BTreeMap<(bool, &str), KeyConstraint<'_>> = BTreeMap::new();
    let mut absent_keys: BTreeSet<&str> = BTreeSet::new();
    let mut present_keys: BTreeSet<&str> = BTreeSet::new();

    for req in &term.match_expressions {
        let id = if req.key == LABEL_HOSTNAME {
            KEY_HOSTNAME
        } else if req.key == TOPOLOGY_KEY {
            KEY_TOPOLOGY
        } else {
            continue;
        };
        match req.operator.as_str() {
            "In" => {
                if req.values.is_empty() {
                    return TermOwnership::Empty;
                }
                present_keys.insert(req.key.as_str());
                keys.entry(id).or_default().add_in(&req.values);
            }
            "NotIn" => keys.entry(id).or_default().add_not_in(&req.values),
            "Exists" | "Gt" | "Lt" => {
                present_keys.insert(req.key.as_str());
            }
            // Satisfiable by any node lacking the label (the scheduler's
            // `MatchNodeSelectorTerms` never assumes `kubernetes.io/hostname`
            // is set), so it is only `Empty` when the same term also requires
            // the key to be present (`In`/`Exists`/`Gt`/`Lt`, checked below).
            "DoesNotExist" => {
                absent_keys.insert(req.key.as_str());
            }
            _ => return TermOwnership::Empty,
        }
    }

    for req in &term.match_fields {
        if req.key != "metadata.name" {
            // Only `metadata.name` is populated on Node field selectors; other
            // keys evaluate as missing (`None`).
            match req.operator.as_str() {
                "NotIn" | "DoesNotExist" => continue,
                _ => return TermOwnership::Empty,
            }
        }
        match req.operator.as_str() {
            "In" => {
                if req.values.is_empty() {
                    return TermOwnership::Empty;
                }
                keys.entry(KEY_NODE_NAME).or_default().add_in(&req.values);
            }
            "NotIn" => keys
                .entry(KEY_NODE_NAME)
                .or_default()
                .add_not_in(&req.values),
            "Exists" | "Gt" | "Lt" => {}
            _ => return TermOwnership::Empty,
        }
    }

    if present_keys.iter().any(|k| absent_keys.contains(k)) {
        return TermOwnership::Empty;
    }

    let mut pins_local = false;
    let mut excludes_local = false;
    for (id, c) in &keys {
        if let Some(set) = c.admitted() {
            if set.is_empty() {
                return TermOwnership::Empty;
            }
            let admits_local = set.contains(node);
            excludes_local |= !admits_local;
            pins_local |= admits_local && set.len() == 1;
        } else if *id != KEY_TOPOLOGY
            && (id.0 || !absent_keys.contains(id.1))
            && c.excluded.contains(node)
        {
            // `NotIn` alone only excludes `node` for keys every node is
            // expected to carry (`metadata.name`, and the kubelet-set
            // hostname label); an absent topology label satisfies it, as
            // does a hostname this term requires to be absent.
            excludes_local = true;
        }
    }
    if excludes_local {
        TermOwnership::Excludes
    } else if pins_local {
        TermOwnership::Exclusive
    } else {
        TermOwnership::Shared
    }
}

fn pv_node_ownership(pv: &PersistentVolume, node: &str) -> NodeOwnership {
    let terms = pv
        .spec
        .node_affinity
        .as_deref()
        .and_then(|a| a.required.as_deref())
        .and_then(|r| r.node_selector_terms.as_deref());
    let Some(terms) = terms.filter(|t| !t.is_empty()) else {
        return NodeOwnership::NotExclusive;
    };
    let mut any_non_empty = false;
    let mut all_exclude_node = true;
    let mut all_exclusive = true;

    for term in terms {
        match term_ownership(term, node) {
            TermOwnership::Empty => {}
            TermOwnership::Exclusive => {
                any_non_empty = true;
                all_exclude_node = false;
            }
            TermOwnership::Excludes => {
                any_non_empty = true;
                all_exclusive = false;
            }
            TermOwnership::Shared => {
                any_non_empty = true;
                all_exclude_node = false;
                all_exclusive = false;
            }
        }
    }

    if !any_non_empty {
        return NodeOwnership::NotExclusive;
    }
    if all_exclude_node {
        return NodeOwnership::OtherNode;
    }
    if all_exclusive {
        NodeOwnership::ExclusiveLocal
    } else {
        NodeOwnership::NotExclusive
    }
}

fn pv_matches_claim(epv: &PersistentVolume, live_pvc: &PersistentVolumeClaim, name: &str) -> bool {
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
    matches_handle && matches_claim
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
    // Require positive, exclusive node ownership before reclaim OR finalizer removal.
    if ownership != NodeOwnership::ExclusiveLocal {
        let only_ours = deleting
            && has_finalizer
            && pv
                .metadata
                .finalizers
                .iter()
                .all(|f| f == PV_DELETION_FINALIZER);
        return if delete_policy && (released || only_ours) {
            VolumeDecision::Forged(csi.volume_handle.clone())
        } else {
            VolumeDecision::Skip
        };
    }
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

/// Whether the provisioning-relevant fields of two `StorageClass` versions
/// agree (`provisioner`, `parameters`, `reclaimPolicy`, `mountOptions`,
/// `volumeBindingMode`, `allowVolumeExpansion`, `allowedTopologies`), with
/// API defaults applied so an absent value equals its default.
fn class_provisioning_matches(a: &StorageClass, b: &StorageClass) -> bool {
    fn params(c: &StorageClass) -> Option<&BTreeMap<String, String>> {
        c.parameters.as_ref().filter(|p| !p.is_empty())
    }
    fn reclaim(c: &StorageClass) -> &str {
        c.reclaim_policy.as_deref().unwrap_or("Delete")
    }
    fn binding(c: &StorageClass) -> &str {
        c.volume_binding_mode.as_deref().unwrap_or("Immediate")
    }
    a.provisioner == b.provisioner
        && params(a) == params(b)
        && reclaim(a) == reclaim(b)
        && a.mount_options == b.mount_options
        && binding(a) == binding(b)
        && a.allow_volume_expansion.unwrap_or(false) == b.allow_volume_expansion.unwrap_or(false)
        && a.allowed_topologies == b.allowed_topologies
}

/// Why the live `StorageClass` must not be used to publish the PV of the
/// volume `name` just allocated from `cached` (`None` = safe): it changed in
/// a provisioning-relevant way, or the request it yields for `live_pvc` is
/// rejected by the driver's own capability validation (e.g. unsupported
/// `mountOptions`, which would fail at `NodeStageVolume`).
fn live_class_drift(
    cached: &StorageClass,
    live: &StorageClass,
    live_pvc: &PersistentVolumeClaim,
    name: &str,
) -> Option<String> {
    if !class_provisioning_matches(cached, live) {
        return Some(format!(
            "StorageClass {:?} changed while volume {name} was being provisioned; \
             rolled back to retry against the updated class",
            live.metadata.name
        ));
    }
    if let Err(why) = claim_requirements(live_pvc) {
        return Some(why);
    }
    rk_csi_local::volume_capability_error(&volume_capability(live_pvc, live))
        .map(|why| format!("StorageClass {:?}: {why}", live.metadata.name))
}

/// The node's `CSINode` after one step converging it to the built-in
/// driver's canonical entry ([`crate::csi_node_sync::builtin_driver_step`]:
/// one [`TOPOLOGY_KEY`], no `allocatable`; mutable drift is cleared in place, an
/// entry with another `nodeID` / topology keys is removed first). `None`
/// when already canonical.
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
    // One definition of the entry and its convergence, shared with the
    // node's own sync (RC16FC-01-B).
    let drivers = crate::csi_node_sync::builtin_driver_step(
        c.spec.drivers.as_deref().unwrap_or_default(),
        node,
    )?;
    c.spec.drivers = Some(drivers);
    Some(c)
}

type PvcObj = Kube<PersistentVolumeClaim>;
type PvObj = Kube<PersistentVolume>;
type ClassObj = Kube<StorageClass>;

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static RECLAIM_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_definite_pre_write_rejection(e: &ClientError) -> bool {
    e.status()
        .is_some_and(|s| matches!(s.code, 400 | 401 | 403 | 404 | 422))
}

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
        DRIVER_NAME.clone_into(&mut ev.reporting_component);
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

    /// Whether this per-node provisioner owns provisioning `pvc` now.
    /// Immediate-binding claims pick the lexicographically smallest Node
    /// matching `class.allowed_topologies`. If the provisioner role predates
    /// the `list nodes` grant (upgrade compatibility), fall back to checking
    /// this node's own labels via `get nodes`, which the role always had.
    async fn should_provision_here(
        &mut self,
        pvc: &PersistentVolumeClaim,
        class: &StorageClass,
        key: &str,
        nodes: &mut Option<Vec<Node>>,
        nodes_list_denied: &mut bool,
    ) -> bool {
        if !*nodes_list_denied && nodes.is_none() {
            match self
                .client
                .list_typed::<Kube<Node>>(
                    &self.ctx,
                    NamespaceScope::Cluster,
                    &ListOptions::default(),
                )
                .await
            {
                Ok(list) => {
                    *nodes = Some(list.items.into_iter().map(|n| n.0).collect::<Vec<_>>());
                }
                Err(e) if e.is_forbidden() => *nodes_list_denied = true,
                Err(e) => {
                    self.warn(
                        key,
                        claim_ref(pvc),
                        "ProvisioningFailed",
                        format!("list nodes for topology selection: {e}"),
                    )
                    .await;
                    return false;
                }
            }
        }
        if *nodes_list_denied {
            return match self
                .client
                .get_typed::<Kube<Node>>(
                    &self.ctx,
                    NamespaceScope::Cluster,
                    &self.node,
                    &GetOptions::default(),
                )
                .await
            {
                Ok(node) => {
                    let empty = BTreeMap::new();
                    topology_terms_match(
                        &class.allowed_topologies,
                        node.0.metadata.labels.as_ref().unwrap_or(&empty),
                    )
                }
                Err(e) => {
                    self.warn(
                        key,
                        claim_ref(pvc),
                        "ProvisioningFailed",
                        format!("get node for topology selection: {e}"),
                    )
                    .await;
                    false
                }
            };
        }
        let chosen = nodes.as_deref().map_or_else(
            || self.node.clone(),
            |ns| select_provision_node(ns, class, &self.node),
        );
        chosen == self.node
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

        // Retry unfinished uncommitted rollback deletions and heal pending
        // owner commits before provisioning so a released ID resumes in the
        // same pass without waiting for restart.
        Box::pin(self.reconcile_uncommitted(&mut active_keys)).await;

        // Fetched lazily only when an immediate-binding claim must be assigned
        // to one node deterministically across per-node local provisioners.
        let mut nodes: Option<Vec<Node>> = None;
        let mut nodes_list_denied = false;
        for pvc in pvcs {
            let pvc = &pvc.0;
            let class = resolve_claim_class(pvc, &classes);
            let key = format!("pvc/{}/{}", pvc.metadata.namespace, pvc.metadata.name);
            match decide_claim(pvc, class, &pv_names, &self.node) {
                ClaimDecision::Provision(prov) => {
                    if let Some(class) = class {
                        let delayed =
                            class.volume_binding_mode.as_deref() == Some("WaitForFirstConsumer");
                        if !delayed
                            && annotation(&pvc.metadata, ANN_SELECTED_NODE).is_none()
                            && !Box::pin(self.should_provision_here(
                                pvc,
                                class,
                                &key,
                                &mut nodes,
                                &mut nodes_list_denied,
                            ))
                            .await
                        {
                            continue;
                        }
                    }
                    active_keys.insert(key.clone());
                    if self.retries.ready(&key) {
                        if let (Some(class), Some(name)) = (class, volume_name_for(pvc)) {
                            Box::pin(self.provision(pvc, class, &prov, &name)).await;
                        }
                    }
                }
                // Another worker node was selected for this claim: silently
                // skip reconciliation so only the selected node provisions it
                // (never emit spurious ProvisioningFailed warnings from every
                // non-selected worker). Placement enforcement stays intact in
                // `decide_claim` and `live_pvc_eligible`.
                ClaimDecision::WrongNode(_) | ClaimDecision::Skip | ClaimDecision::Wait => {}
            }
        }
        let pv_by_name: BTreeMap<&str, &PersistentVolume> = pvs
            .iter()
            .map(|v| (v.0.metadata.name.as_str(), &v.0))
            .collect();
        for pvc in pvcs {
            let pvc = &pvc.0;
            let Some(pv) = pv_by_name.get(pvc.spec.volume_name.as_str()) else {
                continue;
            };
            if resize::decide_resize(pvc, pv, &self.node).is_some() {
                let key = format!("resize/{}/{}", pvc.metadata.namespace, pvc.metadata.name);
                active_keys.insert(key.clone());
                if self.retries.ready(&key) {
                    Box::pin(self.resize(pvc, &key)).await;
                }
            }
            if resize::pre_resize_cleanup_needed(pvc, pv, &self.node) {
                let key = format!(
                    "resize-cleanup/{}/{}",
                    pvc.metadata.namespace, pvc.metadata.name
                );
                active_keys.insert(key.clone());
                if self.retries.ready(&key) {
                    Box::pin(self.cleanup_pre_resize(pvc, &key)).await;
                }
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
        if pv_node_ownership(pv, &self.node) != NodeOwnership::ExclusiveLocal {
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
            return;
        }
        drop(self.reconcile_rebound_pv_owner(pv).await);
    }

    /// Reconciles a committed driver record when the exact same PersistentVolume
    /// (`rec.pv_uid == pv.metadata.uid`, exclusively owned by this node) has been
    /// rebound to a new `claimRef.uid` (for example, a volume populator rebinding
    /// a prime PV to the target PVC). Replacement PVs with a different `pv.uid`
    /// or legacy records without a committed `pv_uid` are never rebound.
    pub(super) async fn reconcile_rebound_pv_owner(
        &self,
        pv: &PersistentVolume,
    ) -> Result<(), String> {
        if pv.metadata.uid.is_empty() {
            return Ok(());
        }
        if pv_node_ownership(pv, &self.node) != NodeOwnership::ExclusiveLocal {
            return Ok(());
        }
        let Some(csi) = pv.spec.persistent_volume_source.csi.as_deref() else {
            return Ok(());
        };
        if csi.driver != DRIVER_NAME || csi.volume_handle != pv.metadata.name {
            return Ok(());
        }
        let Some(new_claim_uid) = pv
            .spec
            .claim_ref
            .as_deref()
            .map(|r| r.uid.as_str())
            .filter(|u| !u.is_empty())
        else {
            return Ok(());
        };
        let Some(old_claim_uid) = self.driver.volume(&pv.metadata.name).and_then(|rec| {
            let same_pv = rec.pv_uid.as_deref() == Some(pv.metadata.uid.as_str());
            let old = rec
                .claim_uid
                .filter(|c| !c.is_empty() && c != new_claim_uid);
            (rec.phase == rk_csi_local::Phase::Ready && same_pv).then_some(old)?
        }) else {
            return Ok(());
        };
        let driver = self.driver.clone();
        let vol_id = pv.metadata.name.clone();
        let pv_uid = pv.metadata.uid.clone();
        let new_uid = new_claim_uid.to_owned();
        tokio::task::spawn_blocking(move || {
            driver.rebind_volume_claim_owner(&vol_id, &pv_uid, &old_claim_uid, &new_uid)
        })
        .await
        .map_err(|e| format!("rebind claim owner task failed: {e}"))?
        .map_err(|s| {
            format!(
                "rebind claim owner for {}: {:?}: {}",
                pv.metadata.name,
                s.code(),
                s.message()
            )
        })
    }

    /// Reconciles volumes left `uncommitted` after a crash, failed PV
    /// creation, or transient rollback failure:
    /// * unfinished `Phase::Deleting` rollbacks are retried with backoff and
    ///   their errors surfaced so allocations are never stranded until restart;
    /// * `Phase::Ready` uncommitted volumes with a matching exclusively-local
    ///   PV have ownership committed (propagating errors with backoff);
    /// * `Phase::Ready` uncommitted volumes with `404 NotFound` are only reaped
    ///   when `!publish_attempted` — volumes whose PV may have been published
    ///   (e.g. a `Retain` PV removed after a failed owner commit or lost create
    ///   acknowledgement) are preserved.
    async fn reconcile_uncommitted(&mut self, active_keys: &mut BTreeSet<String>) {
        let pending = self.driver.uncommitted_volumes();
        for rec in pending {
            let Some(claim_uid) = rec.claim_uid.clone().filter(|u| !u.is_empty()) else {
                continue;
            };
            let u_key = format!("uncommitted/{}", rec.id);
            active_keys.insert(u_key.clone());
            if !self.retries.ready(&u_key) {
                continue;
            }
            Box::pin(self.reconcile_one_uncommitted(&rec, &claim_uid, &u_key)).await;
        }
    }

    async fn reconcile_one_uncommitted(
        &mut self,
        rec: &rk_csi_local::VolumeRecord,
        claim_uid: &str,
        u_key: &str,
    ) {
        let pv_obj_ref = ObjectReference {
            kind: "PersistentVolume".to_owned(),
            api_version: "v1".to_owned(),
            name: rec.id.clone(),
            ..ObjectReference::default()
        };
        if rec.phase == Phase::Deleting {
            match self.cleanup_uncommitted(&rec.id, claim_uid, false).await {
                Ok(_) => self.retries.succeeded(u_key),
                Err(msg) => {
                    self.warn(u_key, pv_obj_ref, "ProvisioningFailed", msg)
                        .await;
                }
            }
            return;
        }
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
                let matches_pv = pv_node_ownership(&pv, &self.node)
                    == NodeOwnership::ExclusiveLocal
                    && pv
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
                    match self
                        .commit_owner(&rec.id, &pv.metadata.uid, claim_uid)
                        .await
                    {
                        Ok(()) => self.retries.succeeded(u_key),
                        Err(msg) => {
                            self.warn(u_key, pv_ref(&pv), "ProvisioningFailed", msg)
                                .await;
                        }
                    }
                } else if !rec.publish_attempted {
                    match self.cleanup_uncommitted(&rec.id, claim_uid, false).await {
                        Ok(_) => self.retries.succeeded(u_key),
                        Err(msg) => {
                            self.warn(u_key, pv_ref(&pv), "ProvisioningFailed", msg)
                                .await;
                        }
                    }
                } else {
                    // Possibly-published volume behind a mismatched PV: the
                    // data is preserved, and a deadline armed by an earlier
                    // transient lookup error must not stay expired (every
                    // `sleep_until` would wake immediately and re-GET).
                    self.retries.succeeded(u_key);
                }
            }
            Err(e) if e.is_not_found() => {
                if rec.publish_attempted {
                    // `404` for a possibly-published volume: preserve the data
                    // and disarm any expired retry deadline (see above).
                    self.retries.succeeded(u_key);
                } else {
                    match self.cleanup_uncommitted(&rec.id, claim_uid, false).await {
                        Ok(_) => self.retries.succeeded(u_key),
                        Err(msg) => {
                            self.warn(u_key, pv_obj_ref, "ProvisioningFailed", msg)
                                .await;
                        }
                    }
                }
            }
            Err(_) => self.retries.failed(u_key),
        }
    }

    async fn cleanup_uncommitted(
        &self,
        volume_id: &str,
        claim_uid: &str,
        rejected_create: bool,
    ) -> Result<bool, String> {
        if claim_uid.is_empty() {
            return Ok(false);
        }
        let driver = self.driver.clone();
        let vol_id = volume_id.to_owned();
        let cuid = claim_uid.to_owned();
        let res = tokio::task::spawn_blocking(move || {
            if rejected_create {
                driver.delete_rejected_uncommitted_volume(&vol_id, &cuid)
            } else {
                driver.delete_uncommitted_volume(&vol_id, &cuid)
            }
        })
        .await;
        match res {
            Ok(Ok(deleted)) => Ok(deleted),
            Ok(Err(status)) => Err(format!(
                "rollback uncommitted volume {volume_id}: {:?}: {}",
                status.code(),
                status.message()
            )),
            Err(e) => Err(format!(
                "rollback uncommitted volume {volume_id} task failed: {e}"
            )),
        }
    }

    async fn rollback_uncommitted(
        &mut self,
        volume_id: &str,
        claim_uid: &str,
        rejected_create: bool,
        involved: ObjectReference,
    ) -> bool {
        match self
            .cleanup_uncommitted(volume_id, claim_uid, rejected_create)
            .await
        {
            Ok(_) => {
                self.retries.succeeded(&format!("uncommitted/{volume_id}"));
                true
            }
            Err(msg) => {
                let u_key = format!("uncommitted/{volume_id}");
                self.warn(&u_key, involved, "ProvisioningFailed", msg).await;
                false
            }
        }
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
        let removed_drift = !desired
            .spec
            .drivers
            .iter()
            .flatten()
            .any(|d| d.name == DRIVER_NAME);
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
                    uid: node.0.metadata.uid,
                    ..OwnerReference::default()
                }];
            }
            self.client
                .create_typed(&self.ctx, &Kube::new(desired), &CreateOptions::default())
                .await
                .map(drop)
        };
        let ok = res.is_ok();
        // An entry with immutable drift was removed: append the canonical
        // one right away, over a fresh read.
        let next = if !ok {
            now_inst + RETRY_MAX
        } else if removed_drift {
            now_inst
        } else {
            now_inst + CSI_NODE_RESYNC
        };
        self.csi_node_next_check = Some(next);
        (ok, next)
    }

    async fn get_claim(&self, ns: &str, name: &str) -> Result<PersistentVolumeClaim, ClientError> {
        self.client
            .get_typed::<Kube<PersistentVolumeClaim>>(
                &self.ctx,
                NamespaceScope::namespaced(ns),
                name,
                &GetOptions::default(),
            )
            .await
            .map(|k| k.0)
    }

    /// Read both ends of the binding live, only for a clone that is ready
    /// to provision. Missing objects and incomplete bindings use the same
    /// bounded retry path as transient driver failures.
    async fn resolve_clone_source(
        &self,
        pvc: &PersistentVolumeClaim,
        name: &str,
        bytes: i64,
    ) -> Result<Option<VolumeContentSource>, String> {
        let ns = &pvc.metadata.namespace;
        let source = self
            .get_claim(ns, name)
            .await
            .map_err(|e| client_msg(&format!("get clone source PVC {ns}/{name}"), &e))?;
        if source.metadata.namespace != *ns
            || source.metadata.name != name
            || source.metadata.uid.is_empty()
            || source.metadata.deletion_timestamp.is_some()
        {
            return Err(format!(
                "clone source PVC {ns}/{name} is invalid or being deleted"
            ));
        }
        let id = &source.spec.volume_name;
        if source.status.phase != "Bound" || id.is_empty() {
            return Err(format!(
                "waiting for clone source PVC {ns}/{name} to be Bound"
            ));
        }
        let pv = self
            .client
            .get_typed::<PvObj>(
                &self.ctx,
                NamespaceScope::Cluster,
                id,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| client_msg(&format!("get clone source PV {id}"), &e))?
            .0;
        self.check_clone_source(
            &source,
            &pv,
            bytes,
            annotation(&pvc.metadata, ANN_SELECTED_NODE),
        )
    }

    /// `None` leaves an Immediate claim to the source node. A selected
    /// node cannot defer to another node, so report that conflict instead.
    fn check_clone_source(
        &self,
        source: &PersistentVolumeClaim,
        pv: &PersistentVolume,
        bytes: i64,
        selected: Option<&str>,
    ) -> Result<Option<VolumeContentSource>, String> {
        let id = &source.spec.volume_name;
        if pv.metadata.name != *id
            || pv.metadata.uid.is_empty()
            || pv.metadata.deletion_timestamp.is_some()
            || pv.status.phase != "Bound"
            || !pv_matches_claim(pv, source, id)
        {
            return Err(format!(
                "clone source PV {id} must be Bound to the source PVC with matching claimRef, {DRIVER_NAME} driver and volumeHandle"
            ));
        }
        match pv_node_ownership(pv, &self.node) {
            NodeOwnership::OtherNode if selected.is_none() => return Ok(None),
            NodeOwnership::OtherNode => {
                return Err(format!(
                    "clone source PV {id} is on another node, incompatible with selected node {}",
                    self.node
                ));
            }
            NodeOwnership::NotExclusive => {
                return Err(format!(
                    "clone source PV {id} lacks exclusive node affinity"
                ));
            }
            NodeOwnership::ExclusiveLocal => {}
        }
        for mode in [
            source.spec.volume_mode.as_deref(),
            pv.spec.volume_mode.as_deref(),
        ] {
            if mode.unwrap_or("Filesystem") != "Filesystem" {
                return Err(format!("clone source {id} must use volumeMode Filesystem"));
            }
        }
        // During expansion the PV and PVC may temporarily disagree.
        let capacity = [pv.spec.capacity.as_ref(), source.status.capacity.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("storage"))
            .max()
            .and_then(Quantity::as_bytes_i64)
            .filter(|n| *n > 0)
            .ok_or_else(|| format!("clone source {id} has no usable storage capacity"))?;
        if bytes < capacity {
            return Err(format!(
                "requested {bytes} bytes is smaller than clone source {id} capacity {capacity} bytes"
            ));
        }
        // A replacement PV can reuse a retained handle. Require the same
        // durable ownership proof as expansion before exposing its data.
        let owned = self.driver.volume(id).is_some_and(|rec| {
            rec.phase == Phase::Ready
                && !rec.uncommitted
                && rec.pv_uid.as_deref() == Some(pv.metadata.uid.as_str())
                && rec.claim_uid.as_deref() == Some(source.metadata.uid.as_str())
        });
        if !owned {
            return Err(format!(
                "clone source {id} lacks matching committed PV/claim ownership"
            ));
        }
        Ok(Some(VolumeContentSource::volume(id)))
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
        let (bytes, source) = match claim_requirements(pvc) {
            Ok(r) => r,
            Err(why) => {
                self.warn(&key, involved, "ProvisioningFailed", why).await;
                return;
            }
        };
        let content = if let Some(source) = source {
            match Box::pin(self.resolve_clone_source(pvc, source, bytes)).await {
                Ok(Some(content)) => Some(content),
                Ok(None) => {
                    self.retries.succeeded(&key);
                    return;
                }
                Err(why) => {
                    self.warn(&key, involved, "ProvisioningFailed", why).await;
                    return;
                }
            }
        } else {
            None
        };
        let req = volume_request(name, pvc, class, bytes, content);
        let driver = self.driver.clone();
        let created = tokio::task::spawn_blocking(move || driver.create_volume(&req)).await;
        let volume = match created {
            Ok(Ok(resp)) => resp.volume,
            // A writable source or a concurrent source operation can defer
            // a clone. Retry with backoff even if no API object changes.
            Ok(Err(status)) if source.is_some() && status.code() == rk_csi_node::Code::Aborted => {
                self.retries.failed(&key);
                return;
            }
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
            self.rollback_uncommitted(name, &pvc.metadata.uid, false, involved.clone())
                .await;
            let msg = format!("CreateVolume for {name} returned an unexpected volume");
            self.warn(&key, involved, "ProvisioningFailed", msg).await;
            return;
        };

        let Some((live_pvc, live_class)) =
            Box::pin(self.verify_live_pvc(pvc, class, provisioner, name, &key)).await
        else {
            return;
        };

        Box::pin(self.publish_pv(&live_pvc, &live_class, &volume, provisioner, name, &key)).await;
    }

    async fn publish_pv(
        &mut self,
        live_pvc: &PersistentVolumeClaim,
        live_class: &StorageClass,
        volume: &Volume,
        provisioner: &str,
        name: &str,
        key: &str,
    ) {
        // Durably mark `publish_attempted` BEFORE sending the PV Create RPC so
        // an ambiguous error or failed owner commit on a `Retain` PV can never
        // be mistaken for an unpublished allocation and deleted on recovery.
        let was_already_attempted = match self
            .mark_publish_attempted(&volume.volume_id, &live_pvc.metadata.uid)
            .await
        {
            Ok(already) => already,
            Err(msg) => {
                self.rollback_uncommitted(
                    &volume.volume_id,
                    &live_pvc.metadata.uid,
                    false,
                    claim_ref(live_pvc),
                )
                .await;
                self.warn(key, claim_ref(live_pvc), "ProvisioningFailed", msg)
                    .await;
                return;
            }
        };

        let pv = build_pv(live_pvc, live_class, volume, provisioner, &self.node);
        match self
            .client
            .create_typed(&self.ctx, &Kube::new(pv), &CreateOptions::default())
            .await
        {
            Ok(created_pv) => {
                if let Err(msg) = self
                    .commit_owner(
                        &volume.volume_id,
                        &created_pv.0.metadata.uid,
                        &live_pvc.metadata.uid,
                    )
                    .await
                {
                    self.retries
                        .failed(&format!("uncommitted/{}", volume.volume_id));
                    self.warn(key, claim_ref(live_pvc), "ProvisioningFailed", msg)
                        .await;
                    return;
                }
                self.retries.succeeded(key);
                self.event(
                    claim_ref(live_pvc),
                    "Normal",
                    "ProvisioningSucceeded",
                    format!("Successfully provisioned volume {name}"),
                )
                .await;
            }
            Err(e) if e.is_already_exists() => {
                Box::pin(self.verify_existing_pv(live_pvc, name, key, was_already_attempted)).await;
            }
            Err(e) if is_definite_pre_write_rejection(&e) => {
                if !was_already_attempted {
                    self.rollback_uncommitted(
                        name,
                        &live_pvc.metadata.uid,
                        true,
                        claim_ref(live_pvc),
                    )
                    .await;
                }
                let msg = client_msg(&format!("create PersistentVolume {name}"), &e);
                self.warn(key, claim_ref(live_pvc), "ProvisioningFailed", msg)
                    .await;
            }
            Err(e) => {
                // Ambiguous create failure (transport / timeout / 5xx):
                // reconcile live API state first — a lost create
                // acknowledgement must commit ownership rather than deleting
                // the backing volume, and a `publish_attempted` volume is
                // never rolled back without proof that no PV was published.
                Box::pin(self.reconcile_ambiguous_create(live_pvc, name, key, &e)).await;
            }
        }
    }

    async fn mark_publish_attempted(&self, vol_id: &str, claim_uid: &str) -> Result<bool, String> {
        if claim_uid.is_empty() {
            return Err(format!(
                "cannot mark volume {vol_id} publish-attempted without claim UID"
            ));
        }
        let driver = self.driver.clone();
        let vol_id_owned = vol_id.to_owned();
        let claim_uid_owned = claim_uid.to_owned();
        match tokio::task::spawn_blocking(move || {
            driver.mark_volume_publish_attempted(&vol_id_owned, &claim_uid_owned)
        })
        .await
        {
            Ok(Ok(already)) => Ok(already),
            Ok(Err(status)) => Err(format!(
                "mark publish-attempted for volume {vol_id}: {:?}: {}",
                status.code(),
                status.message()
            )),
            Err(e) => Err(format!(
                "mark publish-attempted task for volume {vol_id} failed: {e}"
            )),
        }
    }

    async fn commit_owner(
        &self,
        vol_id: &str,
        pv_uid: &str,
        claim_uid: &str,
    ) -> Result<(), String> {
        if pv_uid.is_empty() || claim_uid.is_empty() {
            return Err(format!(
                "cannot commit owner for volume {vol_id}: missing PV UID or claim UID"
            ));
        }
        let driver = self.driver.clone();
        let vol_id_owned = vol_id.to_owned();
        let pv_uid_owned = pv_uid.to_owned();
        let claim_uid_owned = claim_uid.to_owned();
        match tokio::task::spawn_blocking(move || {
            driver.commit_volume_owner(&vol_id_owned, &pv_uid_owned, &claim_uid_owned)
        })
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(status)) => Err(format!(
                "commit owner for volume {vol_id}: {:?}: {}",
                status.code(),
                status.message()
            )),
            Err(e) => Err(format!("commit owner task for volume {vol_id} failed: {e}")),
        }
    }

    /// Re-verifies the live PVC (and its live provisioner handoff + effective
    /// `StorageClass`) immediately before publishing the PV: cleans up the
    /// unpublished backing volume if the claim vanished, changed UID, started
    /// deleting, bound elsewhere, lost or reassigned its storage-provisioner
    /// handoff, changed effective class, or its `selected-node` changed/cleared
    /// while `CreateVolume` was in flight.
    async fn verify_live_pvc(
        &mut self,
        pvc: &PersistentVolumeClaim,
        class: &StorageClass,
        provisioner: &str,
        name: &str,
        key: &str,
    ) -> Option<(PersistentVolumeClaim, StorageClass)> {
        let live_pvc = match self
            .get_claim(&pvc.metadata.namespace, &pvc.metadata.name)
            .await
        {
            Ok(c) => c,
            Err(e) if e.is_not_found() => {
                if self
                    .rollback_uncommitted(name, &pvc.metadata.uid, false, claim_ref(pvc))
                    .await
                {
                    self.retries.succeeded(key);
                }
                return None;
            }
            Err(e) => {
                self.rollback_uncommitted(name, &pvc.metadata.uid, false, claim_ref(pvc))
                    .await;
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
        let live_class = match Box::pin(self.resolve_live_class(&live_pvc)).await {
            Ok(Some(sc)) => sc,
            Ok(None) => {
                if self
                    .rollback_uncommitted(name, &pvc.metadata.uid, false, claim_ref(&live_pvc))
                    .await
                {
                    self.retries.succeeded(key);
                }
                return None;
            }
            Err(e) => {
                self.rollback_uncommitted(name, &pvc.metadata.uid, false, claim_ref(&live_pvc))
                    .await;
                let msg = client_msg(
                    &format!(
                        "re-verify StorageClass for PersistentVolumeClaim {}/{}",
                        pvc.metadata.namespace, pvc.metadata.name
                    ),
                    &e,
                );
                self.warn(key, claim_ref(&live_pvc), "ProvisioningFailed", msg)
                    .await;
                return None;
            }
        };
        if !self.live_pvc_eligible(pvc, &live_pvc, class, &live_class, provisioner) {
            if self
                .rollback_uncommitted(name, &pvc.metadata.uid, false, claim_ref(&live_pvc))
                .await
            {
                self.retries.succeeded(key);
            }
            return None;
        }
        // The PV is built from the live class: a provisioning-relevant edit
        // made while `CreateVolume` was in flight (e.g. `mountOptions` added,
        // `reclaimPolicy` / `parameters` changed) must never be published
        // unverified. Roll the unpublished volume back and retry (with
        // backoff) against the updated class.
        if let Some(why) = live_class_drift(class, &live_class, &live_pvc, name) {
            self.rollback_uncommitted(name, &pvc.metadata.uid, false, claim_ref(&live_pvc))
                .await;
            self.warn(key, claim_ref(&live_pvc), "ProvisioningFailed", why)
                .await;
            return None;
        }
        Some((live_pvc, live_class))
    }

    fn live_pvc_eligible(
        &self,
        cached_pvc: &PersistentVolumeClaim,
        live_pvc: &PersistentVolumeClaim,
        cached_class: &StorageClass,
        live_class: &StorageClass,
        provisioner: &str,
    ) -> bool {
        let live_handoff_ok = if annotation(&cached_pvc.metadata, ANN_STORAGE_PROVISIONER).is_some()
        {
            annotation(&live_pvc.metadata, ANN_STORAGE_PROVISIONER) == Some(provisioner)
        } else {
            annotation(&live_pvc.metadata, ANN_STORAGE_PROVISIONER)
                .or_else(|| annotation(&live_pvc.metadata, ANN_BETA_STORAGE_PROVISIONER))
                == Some(provisioner)
        } && is_ours(provisioner);
        let class_ok = live_class.metadata.name == cached_class.metadata.name
            && live_class.provisioner == provisioner;
        let delayed = live_class.volume_binding_mode.as_deref() == Some("WaitForFirstConsumer");
        let selected_ok = match annotation(&live_pvc.metadata, ANN_SELECTED_NODE) {
            Some(n) if n != self.node => false,
            None if delayed => false,
            _ => true,
        };
        live_pvc.metadata.uid == cached_pvc.metadata.uid
            && live_pvc.metadata.deletion_timestamp.is_none()
            && live_pvc.spec.volume_name.is_empty()
            && live_pvc.status.phase != "Bound"
            && live_pvc.spec.volume_mode.as_deref() != Some("Block")
            && live_pvc.spec.data_source == cached_pvc.spec.data_source
            && live_pvc.spec.data_source_ref == cached_pvc.spec.data_source_ref
            && live_pvc.spec.resources.requests == cached_pvc.spec.resources.requests
            && live_pvc.spec.selector.is_none()
            && live_handoff_ok
            && class_ok
            && selected_ok
    }

    /// Resolves the live effective `StorageClass` of `live_pvc` directly from
    /// the API server (beta annotation, explicit `spec.storageClassName`, or
    /// unique cluster default when omitted; explicit `Some("")` opts out).
    async fn resolve_live_class(
        &self,
        live_pvc: &PersistentVolumeClaim,
    ) -> Result<Option<StorageClass>, ClientError> {
        let explicit = if let Some(name) = annotation(&live_pvc.metadata, ANN_BETA_STORAGE_CLASS) {
            Some(name)
        } else {
            live_pvc.spec.storage_class_name.as_deref()
        };
        if let Some(name) = explicit {
            if name.is_empty() {
                return Ok(None);
            }
            return match self
                .client
                .get_typed::<ClassObj>(
                    &self.ctx,
                    NamespaceScope::Cluster,
                    name,
                    &GetOptions::default(),
                )
                .await
            {
                Ok(sc) => Ok(Some(sc.0)),
                Err(e) if e.is_not_found() => Ok(None),
                Err(e) => Err(e),
            };
        }
        let list = self
            .client
            .list_typed::<ClassObj>(&self.ctx, NamespaceScope::Cluster, &ListOptions::default())
            .await?;
        let map: BTreeMap<&str, &StorageClass> = list
            .items
            .iter()
            .map(|c| (c.0.metadata.name.as_str(), &c.0))
            .collect();
        Ok(resolve_claim_class(live_pvc, &map).cloned())
    }

    fn pv_matches_local_claim(
        &self,
        epv: &PersistentVolume,
        live_pvc: &PersistentVolumeClaim,
        name: &str,
    ) -> bool {
        pv_matches_claim(epv, live_pvc, name)
            && pv_node_ownership(epv, &self.node) == NodeOwnership::ExclusiveLocal
    }

    /// On `AlreadyExists`, verifies the existing PV actually matches `live_pvc`
    /// (`claimRef.uid`, namespace/name), `volumeHandle`, and exclusive local
    /// node ownership before committing ownership and declaring success.
    async fn verify_existing_pv(
        &mut self,
        live_pvc: &PersistentVolumeClaim,
        name: &str,
        key: &str,
        was_already_attempted: bool,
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
                if self.pv_matches_local_claim(&epv, live_pvc, name) {
                    if let Err(msg) = self
                        .commit_owner(name, &epv.metadata.uid, &live_pvc.metadata.uid)
                        .await
                    {
                        self.retries.failed(&format!("uncommitted/{name}"));
                        self.warn(key, claim_ref(live_pvc), "ProvisioningFailed", msg)
                            .await;
                    } else {
                        self.retries.succeeded(key);
                    }
                } else {
                    if !was_already_attempted {
                        self.rollback_uncommitted(
                            name,
                            &live_pvc.metadata.uid,
                            true,
                            claim_ref(live_pvc),
                        )
                        .await;
                    }
                    let msg = format!(
                        "PersistentVolume {name} already exists with mismatched claimRef, \
                         volumeHandle, or nodeAffinity"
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

    /// Reconciles an ambiguous PV `Create` failure (e.g. lost acknowledgement,
    /// timeout, or 5xx): performs a live `GET` and commits ownership if the
    /// matching exclusively-local PV was actually written; never rolls back a
    /// `publish_attempted` volume on an ambiguous error.
    async fn reconcile_ambiguous_create(
        &mut self,
        live_pvc: &PersistentVolumeClaim,
        name: &str,
        key: &str,
        create_err: &ClientError,
    ) {
        if let Ok(existing) = self
            .client
            .get_typed::<PvObj>(
                &self.ctx,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
        {
            let epv = existing.0;
            if self.pv_matches_local_claim(&epv, live_pvc, name) {
                if let Err(msg) = self
                    .commit_owner(name, &epv.metadata.uid, &live_pvc.metadata.uid)
                    .await
                {
                    self.retries.failed(&format!("uncommitted/{name}"));
                    self.warn(key, claim_ref(live_pvc), "ProvisioningFailed", msg)
                        .await;
                } else {
                    self.retries.succeeded(key);
                    self.event(
                        claim_ref(live_pvc),
                        "Normal",
                        "ProvisioningSucceeded",
                        format!("Successfully provisioned volume {name}"),
                    )
                    .await;
                }
                return;
            }
        }
        let msg = client_msg(&format!("create PersistentVolume {name}"), create_err);
        self.warn(key, claim_ref(live_pvc), "ProvisioningFailed", msg)
            .await;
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
                Box::pin(self.reclaim_delete(&live_pv, volume_id, &key)).await;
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
        if let Err(msg) = self.reconcile_rebound_pv_owner(live_pv).await {
            self.warn(key, pv_ref(live_pv), "VolumeFailedDelete", msg)
                .await;
            return;
        }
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
    /// deleting backing data: requires positive proof of BOTH committed `pv_uid`
    /// and `claim_uid` so unverifiable legacy R1 records and replacement PVs
    /// reusing a retained PV's name/handle never delete backing data.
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
        let pv_matches = !live_pv.metadata.uid.is_empty()
            && rec.pv_uid.as_deref() == Some(live_pv.metadata.uid.as_str());
        let claim_matches = rec
            .claim_uid
            .as_deref()
            .is_some_and(|c| claim_uid == Some(c));
        if pv_matches && claim_matches {
            return true;
        }
        let involved = pv_ref(live_pv);
        if live_pv.metadata.deletion_timestamp.is_some()
            && pv_node_ownership(live_pv, &self.node) == NodeOwnership::ExclusiveLocal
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
             driver record lacks matching committed PV/claim ownership proof",
            live_pv.metadata.name
        );
        self.warn(key, involved, "VolumeFailedDelete", msg).await;
        false
    }

    /// API-enforced, optimistic RV-guarded reclaim transition: always writes a
    /// fresh distinct non-empty token to [`ANN_RECLAIM_IN_PROGRESS`] (including
    /// on retry when a marker is already present) so the API server enforces
    /// optimistic RV concurrency and freezes `reclaimPolicy` at `Delete` before
    /// `DeleteVolume` is invoked.
    async fn stamp_reclaim_in_progress(
        &mut self,
        live_pv: &PersistentVolume,
        key: &str,
    ) -> Option<PersistentVolume> {
        let prev = annotation(&live_pv.metadata, ANN_RECLAIM_IN_PROGRESS);
        let mut token = format!(
            "{}:{}:{}",
            self.node,
            std::process::id(),
            RECLAIM_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        if prev == Some(token.as_str()) {
            token = format!(
                "{}:{}:{}",
                self.node,
                std::process::id(),
                RECLAIM_SEQ.fetch_add(1, Ordering::Relaxed)
            );
        }
        let mut stamped = live_pv.clone();
        stamped
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(ANN_RECLAIM_IN_PROGRESS.to_owned(), token);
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
    shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    run_local_csi_provisioner_inner(client, driver, node, shutdown, false).await;
}

/// [`run_local_csi_provisioner`] for a joined node (`rustkube agent`) whose
/// only credential is the node's own client certificate: every request
/// impersonates [`provisioner_identity`] (the server authorizes a node to
/// impersonate exactly that user in agent-join mode), so the existing
/// least-privilege provisioner role applies unchanged.
pub async fn run_local_csi_provisioner_impersonating<C>(
    client: C,
    driver: LocalDriver,
    node: String,
    shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    run_local_csi_provisioner_inner(client, driver, node, shutdown, true).await;
}

async fn run_local_csi_provisioner_inner<C>(
    client: C,
    driver: LocalDriver,
    node: String,
    mut shutdown: ShutdownSignal,
    impersonate: bool,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let mut backoff = RETRY_INITIAL;
    while !shutdown.is_triggered() {
        let ran = Box::pin(run_once(
            &client,
            &driver,
            &node,
            &mut shutdown,
            impersonate,
        ))
        .await;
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
    impersonate: bool,
) -> bool
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = if impersonate {
        // No groups on the impersonation target: the server defaults
        // `system:authenticated` after authorizing the username alone.
        RequestContext::new(provisioner_identity())
            .with_impersonate(Identity::new(USER_LOCAL_CSI_PROVISIONER))
    } else {
        RequestContext::new(provisioner_identity())
    };
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new()
            .with_request_context(ctx.clone())
            .with_strip_managed_fields(true),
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
    loop {
        // Respect `csi_node_next_check` (initially `None`, and reset to `now`
        // immediately after removing immutable drift) so retry-timer wakeups
        // do not force premature `GET csinodes` polls.
        let (_, csi_next) = p.ensure_csi_node(false).await;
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
            () = tokio::time::sleep_until(wait) => Some(()),
            ev = pvc_sub.recv() => ev.map(|_| ()),
            ev = pv_sub.recv() => ev.map(|_| ()),
            ev = sc_sub.recv() => ev.map(|_| ()),
        };
        if woke.is_none() {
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
    use rk_api_storage::CSINodeDriver;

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
        assert_eq!(d.spec.fs_group_policy.as_deref(), Some("File"));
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
        let mut picked = lazy;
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
    fn custom_volume_data_source_claims_are_left_to_the_populator() {
        let none = BTreeSet::new();
        let imm = class("fast", DRIVER_NAME, false);
        let mut c = pvc("fast", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        c.spec.data_source_ref = Some(Box::new(rk_api_core::TypedObjectReference {
            api_group: Some("hello.example.com".to_owned()),
            kind: "Hello".to_owned(),
            name: "example-hello".to_owned(),
            namespace: None,
        }));
        assert_eq!(
            decide_claim(&c, Some(&imm), &none, "n1"),
            ClaimDecision::Skip
        );
        // The prime claim the populator creates has no data source and is
        // provisioned normally.
        let prime = pvc("fast", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        assert_eq!(
            decide_claim(&prime, Some(&imm), &none, "n1"),
            ClaimDecision::Provision(DRIVER_NAME.to_owned())
        );
    }

    #[test]
    fn immediate_provisioning_node_honors_allowed_topologies_deterministically() {
        use rk_api_core::{TopologySelectorLabelRequirement, TopologySelectorTerm};
        let node = |name: &str, topo: &str| {
            let mut n = Node::default();
            n.metadata.name = name.to_owned();
            n.metadata.labels = Some(BTreeMap::from([(TOPOLOGY_KEY.to_owned(), topo.to_owned())]));
            n
        };
        let nodes = [node("wk", "worker"), node("cp", "control-plane")];
        let mut sc = class("fast", DRIVER_NAME, false);
        assert_eq!(select_provision_node(&nodes, &sc, "cp"), "cp");
        sc.allowed_topologies = vec![TopologySelectorTerm {
            match_label_expressions: vec![TopologySelectorLabelRequirement {
                key: TOPOLOGY_KEY.to_owned(),
                values: Some(vec!["worker".to_owned()]),
            }],
        }];
        assert_eq!(select_provision_node(&nodes, &sc, "cp"), "wk");
        sc.allowed_topologies[0].match_label_expressions[0].values =
            Some(vec!["control-plane".to_owned()]);
        assert_eq!(select_provision_node(&nodes, &sc, "wk"), "cp");
        sc.allowed_topologies[0].match_label_expressions[0].values = Some(vec!["other".to_owned()]);
        assert_eq!(select_provision_node(&nodes, &sc, "wk"), "wk");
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
        assert_eq!(
            drivers[0].topology_keys.as_deref(),
            Some(&[TOPOLOGY_KEY.to_owned()][..])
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
    fn csi_node_with_driver_preserves_external_drivers_verbatim() {
        // What `crate::csi_node_sync` publishes for external drivers.
        let ext = |name: &str, id: &str| CSINodeDriver {
            name: name.to_owned(),
            node_id: id.to_owned(),
            topology_keys: Some(vec!["topology.example.com/zone".to_owned()]),
            allocatable: Some(Box::new(rk_api_storage::VolumeNodeResources {
                count: Some(7),
            })),
        };
        let mut live = csi_node_with_driver(None, "n1").expect("created");
        live.metadata.resource_version = "42".to_owned();
        live.metadata.annotations = Some(BTreeMap::from([("k".to_owned(), "v".to_owned())]));
        // External drivers registered before the built-in entry was (re-)added.
        live.spec.drivers = Some(vec![ext("a.csi", "a"), ext("b.csi", "b")]);
        let merged = csi_node_with_driver(Some(&live), "n1").expect("adds the built-in");
        let drivers = merged.spec.drivers.clone().unwrap_or_default();
        assert_eq!(drivers.len(), 3);
        assert_eq!(drivers[0], ext("a.csi", "a"));
        assert_eq!(drivers[1], ext("b.csi", "b"));
        assert_eq!(drivers[2].name, DRIVER_NAME);
        // Optimistic concurrency: the update carries the read version.
        assert_eq!(merged.metadata.resource_version, "42");
        assert_eq!(merged.metadata.annotations, live.metadata.annotations);
        // Already listed: no write at all (external entries untouched).
        assert!(csi_node_with_driver(Some(&merged), "n1").is_none());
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
    fn create_request_rejects_unresolved_sources_and_selectors() {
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

    fn clone_claim() -> PersistentVolumeClaim {
        let mut target = claim_named("copy", "aabbcc");
        target.spec.data_source_ref = Some(Box::new(rk_api_core::TypedObjectReference {
            api_group: Some(String::new()),
            kind: "PersistentVolumeClaim".to_owned(),
            name: "original".to_owned(),
            namespace: Some("ns1".to_owned()),
        }));
        target
    }

    #[test]
    fn clone_references_must_agree_and_name_a_local_core_pvc() {
        let mut c = clone_claim();
        assert_eq!(clone_source_name(&c).expect("ref"), Some("original"));
        c.spec.data_source = Some(Box::new(rk_api_core::TypedLocalObjectReference {
            api_group: None,
            kind: "PersistentVolumeClaim".to_owned(),
            name: "original".to_owned(),
        }));
        assert_eq!(clone_source_name(&c).expect("mirrored"), Some("original"));
        c.spec.data_source_ref.as_mut().expect("ref").name = "other".to_owned();
        assert!(clone_source_name(&c).is_err());
        c.spec.data_source_ref.as_mut().expect("ref").namespace = Some("other".to_owned());
        assert!(
            clone_source_name(&c)
                .expect_err("cross namespace")
                .contains("cross-namespace")
        );
        c.spec.data_source_ref = None;
        assert_eq!(clone_source_name(&c).expect("local"), Some("original"));
        c.spec.data_source.as_mut().expect("ds").api_group = Some("other".to_owned());
        assert!(clone_source_name(&c).is_err());
        let ds = c.spec.data_source.as_mut().expect("ds");
        ds.api_group = None;
        ds.name.clear();
        assert!(clone_source_name(&c).is_err());
        let mut c = clone_claim();
        c.spec.volume_mode = Some("Block".to_owned());
        assert!(claim_requirements(&c).is_err());
    }

    fn clone_fixture(
        driver: &LocalDriver,
        sc: &StorageClass,
    ) -> (PersistentVolumeClaim, PersistentVolume) {
        let mut source = claim_named("original", "deadbeef");
        let id = volume_name_for(&source).expect("id");
        let req = create_volume_request(&id, &source, sc).expect("request");
        let vol = driver
            .create_volume(&req)
            .expect("create")
            .volume
            .expect("volume");
        let mut pv = build_pv(&source, sc, &vol, DRIVER_NAME, "n1");
        pv.metadata.uid = "uid-source-pv".to_owned();
        pv.status.phase = "Bound".to_owned();
        driver
            .commit_volume_owner(&id, &pv.metadata.uid, &source.metadata.uid)
            .expect("commit");
        source.status.phase = "Bound".to_owned();
        source.spec.volume_name = id;
        (source, pv)
    }

    #[test]
    fn clone_requires_exclusive_local_ownership_binding_and_capacity() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_, p) = mock_provisioner(&tmp);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        let (mut source, pv) = clone_fixture(&p.driver, &sc);
        let bytes = storage_request_bytes(&source).expect("bytes");
        let check = |pv: &PersistentVolume| p.check_clone_source(&source, pv, bytes, None);
        assert_eq!(
            check(&pv).expect("eligible"),
            Some(VolumeContentSource::volume(&pv.metadata.name))
        );
        assert!(
            p.check_clone_source(&source, &pv, bytes - 1, None)
                .expect_err("undersized")
                .contains("smaller")
        );
        let mut other = pv.clone();
        other.spec.node_affinity = build_pv(&source, &sc, &Volume::default(), DRIVER_NAME, "n2")
            .spec
            .node_affinity;
        assert_eq!(check(&other).expect("defer Immediate"), None);
        assert!(
            p.check_clone_source(&source, &other, bytes, Some("n1"))
                .expect_err("wrong node")
                .contains("selected node n1")
        );
        other.spec.node_affinity = None;
        assert!(check(&other).is_err());
        let mut forged = pv.clone();
        forged.metadata.uid = "replacement".to_owned();
        assert!(
            check(&forged)
                .expect_err("retained handle")
                .contains("ownership")
        );
        let mut forged = pv.clone();
        forged.spec.claim_ref.as_mut().expect("claimRef").uid = "different".to_owned();
        assert!(check(&forged).is_err());
        let mut forged = pv.clone();
        forged
            .spec
            .persistent_volume_source
            .csi
            .as_mut()
            .expect("CSI")
            .driver = "foreign".to_owned();
        assert!(check(&forged).is_err());
        let mut forged = pv.clone();
        forged
            .spec
            .persistent_volume_source
            .csi
            .as_mut()
            .expect("CSI")
            .volume_handle = "different".to_owned();
        assert!(check(&forged).is_err());
        let mut block = pv.clone();
        block.spec.volume_mode = Some("Block".to_owned());
        assert!(check(&block).is_err());
        source.spec.volume_mode = Some("Block".to_owned());
        assert!(p.check_clone_source(&source, &pv, bytes, None).is_err());
        source.spec.volume_mode = None;
        source.status.capacity = Some(BTreeMap::from([(
            "storage".to_owned(),
            Quantity::new(bytes + 1, Format::BinarySI),
        )]));
        assert!(
            p.check_clone_source(&source, &pv, bytes, None)
                .expect_err("status capacity")
                .contains("smaller")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clone_retries_until_bound_and_reuses_the_populated_volume() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = hook_provisioner(&tmp, false);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        let target = clone_claim();
        let id = volume_name_for(&target).expect("id");
        client
            .create_typed(&p.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("class");
        client
            .create_typed(
                &p.ctx,
                &Kube::new(target.clone()),
                &CreateOptions::default(),
            )
            .await
            .expect("target");
        let key = "pvc/ns1/copy";
        Box::pin(p.provision(&target, &sc, DRIVER_NAME, &id)).await;
        assert!(!p.retries.ready(key));
        assert!(p.driver.volume(&id).is_none());
        let (source, pv) = clone_fixture(&p.driver, &sc);
        let mut pending = source.clone();
        pending.status.phase = "Pending".to_owned();
        pending.spec.volume_name.clear();
        client
            .create_typed(&p.ctx, &Kube::new(pending), &CreateOptions::default())
            .await
            .expect("pending");
        Box::pin(p.provision(&target, &sc, DRIVER_NAME, &id)).await;
        assert!(
            p.retries
                .reported
                .get(key)
                .expect("waiting")
                .contains("to be Bound")
        );
        assert!(p.driver.volume(&id).is_none());
        let source_id = &pv.metadata.name;
        let original = p
            .driver
            .volume(source_id)
            .expect("source")
            .path
            .join("file");
        std::fs::write(&original, b"old").expect("write");
        client
            .update_typed(&p.ctx, &Kube::new(source), &UpdateOptions::default())
            .await
            .expect("bound");
        client
            .create_typed(&p.ctx, &Kube::new(pv.clone()), &CreateOptions::default())
            .await
            .expect("pv");
        Box::pin(p.provision(&target, &sc, DRIVER_NAME, &id)).await;
        assert!(p.retries.ready(key), "{:?}", p.retries.reported);
        let rec = p.driver.volume(&id).expect("clone");
        assert!(!rec.uncommitted);
        let copy = rec.path.join("file");
        assert_eq!(std::fs::read(&copy).expect("read"), b"old");
        let created = client
            .get_typed::<PvObj>(&p.ctx, NamespaceScope::Cluster, &id, &GetOptions::default())
            .await
            .expect("clone PV")
            .0;
        assert!(p.pv_matches_local_claim(&created, &target, &id));
        let volume = p
            .driver
            .list_volumes(&rk_csi_local::proto::ListVolumesRequest::default())
            .expect("list")
            .entries
            .into_iter()
            .filter_map(|e| e.volume)
            .find(|v| v.volume_id == id)
            .expect("clone");
        assert_eq!(
            volume.content_source,
            Some(VolumeContentSource::volume(source_id))
        );

        std::fs::write(original, b"changed").expect("write");
        Box::pin(p.provision(&target, &sc, DRIVER_NAME, &id)).await;
        assert!(p.retries.ready(key), "{:?}", p.retries.reported);
        assert_eq!(p.driver.volume(&id).expect("same clone"), rec);
        assert_eq!(std::fs::read(copy).expect("read"), b"old");
    }

    const COPY_KEY: &str = "pvc/ns1/copy";

    struct PortableClone {
        p: Provisioner<HookClient>,
        class: StorageClass,
        target: PersistentVolumeClaim,
        id: String,
        source: rk_csi_local::VolumeRecord,
    }

    impl PortableClone {
        async fn new(tmp: &tempfile::TempDir) -> Self {
            let mut cfg = test_driver_config(tmp);
            cfg.backend = rk_csi_local::BackendSelection::Portable;
            cfg.stage_unstage = false;
            cfg.publish_mode = rk_csi_local::PublishMode::Symlink;
            let (client, p) =
                provisioner_with_driver(LocalDriver::open(cfg).expect("portable"), false);
            let mut class = class("imm", DRIVER_NAME, false);
            class.mount_options.clear();
            let target = clone_claim();
            let id = volume_name_for(&target).expect("id");
            let (claim, pv) = clone_fixture(&p.driver, &class);
            let source = p.driver.volume(&pv.metadata.name).expect("source");
            let opts = CreateOptions::default();
            client
                .create_typed(&p.ctx, &Kube::new(class.clone()), &opts)
                .await
                .expect("class");
            client
                .create_typed(&p.ctx, &Kube::new(target.clone()), &opts)
                .await
                .expect("target");
            client
                .create_typed(&p.ctx, &Kube::new(claim), &opts)
                .await
                .expect("source");
            client
                .create_typed(&p.ctx, &Kube::new(pv), &opts)
                .await
                .expect("source PV");
            Self {
                p,
                class,
                target,
                id,
                source,
            }
        }

        async fn reconcile(&mut self) {
            let classes = [Arc::new(Kube::new(self.class.clone()))];
            let claims = [Arc::new(Kube::new(self.target.clone()))];
            Box::pin(self.p.pass(&classes, &[], &claims)).await;
        }

        async fn assert_pending(&self) {
            assert!(self.p.retries.due.contains_key(COPY_KEY));
            assert!(self.p.driver.volume(&self.id).is_none());
            let volumes = self.source.path.parent().expect("volumes");
            assert_eq!(std::fs::read_dir(volumes).expect("volumes").count(), 1);
            assert!(
                self.p
                    .client
                    .get_typed::<PvObj>(
                        &self.p.ctx,
                        NamespaceScope::Cluster,
                        &self.id,
                        &GetOptions::default(),
                    )
                    .await
                    .is_err_and(|e| e.is_not_found())
            );
        }

        async fn retry(&mut self) -> std::path::PathBuf {
            tokio::time::advance(RETRY_INITIAL).await;
            self.reconcile().await;
            assert!(
                !self.p.retries.due.contains_key(COPY_KEY),
                "{:?}",
                self.p.retries.reported
            );
            let rec = self.p.driver.volume(&self.id).expect("clone");
            assert_eq!(rec.phase, Phase::Ready);
            assert!(!rec.uncommitted);
            let pv = self
                .p
                .client
                .get_typed::<PvObj>(
                    &self.p.ctx,
                    NamespaceScope::Cluster,
                    &self.id,
                    &GetOptions::default(),
                )
                .await
                .expect("clone PV");
            assert!(self.p.pv_matches_local_claim(&pv.0, &self.target, &self.id));
            rec.path
        }
    }

    #[tokio::test(start_paused = true)]
    async fn portable_clone_waits_for_writer_to_unpublish() {
        use rk_csi_node::csi::{NodePublishVolumeRequest, NodeUnpublishVolumeRequest};
        use std::io::Write;

        let tmp = tempfile::tempdir().expect("tempdir");
        let mut c = Box::pin(PortableClone::new(&tmp)).await;
        std::fs::create_dir_all(tmp.path().join("kubelet/csi")).expect("target root");
        let mount = tmp.path().join("kubelet/csi/pod");
        let target_path = mount.to_string_lossy().into_owned();
        c.p.driver
            .node_publish_volume(&NodePublishVolumeRequest {
                volume_id: c.source.id.clone(),
                target_path: target_path.clone(),
                volume_capability: Some(volume_capability(&c.target, &c.class)),
                ..NodePublishVolumeRequest::default()
            })
            .expect("publish read-write");
        let mut writer = std::fs::File::create(mount.join("data")).expect("open");
        writer.write_all(b"first").expect("partial update");
        c.reconcile().await;
        c.assert_pending().await;
        assert!(!c.p.retries.reported.contains_key(COPY_KEY));
        writer.write_all(b" second").expect("complete update");
        drop(writer);
        c.p.driver
            .node_unpublish_volume(&NodeUnpublishVolumeRequest {
                volume_id: c.source.id.clone(),
                target_path,
            })
            .expect("unpublish");
        let cloned = c.retry().await;
        assert_eq!(
            std::fs::read(cloned.join("data")).expect("read"),
            b"first second"
        );
    }

    /// [PR52-A2-08-R4-01] In a stage-disabled driver configuration, repeating
    /// `NodePublishVolume` at an already-writable target with `readonly=true`
    /// fails in symlink mode and must NOT overwrite the persisted writable
    /// publication record: cloning must remain deferred until unpublish.
    #[tokio::test(start_paused = true)]
    async fn portable_clone_conflicting_ro_retry_keeps_writer_deferred() {
        use rk_csi_node::csi::{NodePublishVolumeRequest, NodeUnpublishVolumeRequest};
        use std::io::Write;

        let tmp = tempfile::tempdir().expect("tempdir");
        let mut c = Box::pin(PortableClone::new(&tmp)).await;
        std::fs::create_dir_all(tmp.path().join("kubelet/csi")).expect("target root");
        let mount = tmp.path().join("kubelet/csi/pod");
        let target_path = mount.to_string_lossy().into_owned();
        c.p.driver
            .node_publish_volume(&NodePublishVolumeRequest {
                volume_id: c.source.id.clone(),
                target_path: target_path.clone(),
                volume_capability: Some(volume_capability(&c.target, &c.class)),
                ..NodePublishVolumeRequest::default()
            })
            .expect("publish read-write");
        let mut writer = std::fs::File::create(mount.join("data")).expect("open");
        writer.write_all(b"first").expect("partial update");

        // Conflicting read-only retry on the same writable target is refused
        // in symlink mode and must leave the writable record intact.
        let err =
            c.p.driver
                .node_publish_volume(&NodePublishVolumeRequest {
                    volume_id: c.source.id.clone(),
                    target_path: target_path.clone(),
                    readonly: true,
                    volume_capability: Some(volume_capability(&c.target, &c.class)),
                    ..NodePublishVolumeRequest::default()
                })
                .expect_err("symlink mode must refuse readonly=true");
        assert_eq!(err.code(), rk_csi_node::Code::FailedPrecondition);

        c.reconcile().await;
        c.assert_pending().await;
        writer.write_all(b" second").expect("complete update");
        drop(writer);
        c.p.driver
            .node_unpublish_volume(&NodeUnpublishVolumeRequest {
                volume_id: c.source.id.clone(),
                target_path,
            })
            .expect("unpublish");
        let cloned = c.retry().await;
        assert_eq!(
            std::fs::read(cloned.join("data")).expect("read"),
            b"first second"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn portable_clone_rejects_socket_and_rolls_back() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut c = Box::pin(PortableClone::new(&tmp)).await;
        let socket = c.source.path.join("service.sock");
        drop(std::os::unix::net::UnixListener::bind(&socket).expect("socket"));
        c.reconcile().await;
        c.assert_pending().await;
        assert!(
            c.p.retries
                .reported
                .get(COPY_KEY)
                .expect("reported error")
                .contains("Socket")
        );
        std::fs::remove_file(socket).expect("unlink socket");
        c.retry().await;
    }

    #[tokio::test(start_paused = true)]
    async fn portable_clone_waits_for_install_directory_sync() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let mut c = Box::pin(PortableClone::new(&tmp)).await;
        let volumes = c.source.path.parent().expect("volumes").to_owned();
        let original = volumes.metadata().expect("metadata").permissions();
        // O_PATH lookup, mkdir and rename still work. Reopening "." for
        // fsync fails without read permission when unprivileged; under
        // privilege (CAP_DAC_OVERRIDE), arm the explicit sync_dir_fd fault
        // hook so the durability failure branch is ALWAYS exercised.
        std::fs::set_permissions(&volumes, std::fs::Permissions::from_mode(0o300)).expect("chmod");
        let bypass = std::fs::File::open(&volumes).is_ok();
        let _fault = if bypass {
            std::fs::set_permissions(&volumes, original.clone()).expect("restore");
            Some(rk_csi_local::state::inject_sync_dir_failure(
                volumes.clone(),
            ))
        } else {
            None
        };
        c.reconcile().await;
        drop(_fault);
        if !bypass {
            std::fs::set_permissions(&volumes, original).expect("restore");
        }
        c.assert_pending().await;
        assert!(
            c.p.retries
                .reported
                .get(COPY_KEY)
                .expect("reported error")
                .contains(&format!("fsync {}", volumes.display()))
        );
        c.retry().await;
    }

    fn test_driver_config(tmp: &tempfile::TempDir) -> rk_csi_local::LocalDriverConfig {
        let mut cfg = rk_csi_local::LocalDriverConfig::new("n1", tmp.path().join("csi-local"));
        cfg.storage_base = Some(tmp.path().to_path_buf());
        cfg.allowed_target_roots = vec![tmp.path().join("kubelet/csi")];
        cfg.local_path_roots.clear();
        cfg
    }

    fn test_driver(tmp: &tempfile::TempDir) -> LocalDriver {
        LocalDriver::open(test_driver_config(tmp)).expect("open driver")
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

    /// Verb-aware test wrapper around [`rk_client_api::mock::MockClient`] that
    /// enforces `rk_apiserver::kind::validate_pv_update` + optimistic RV checks
    /// on PV updates, stamps synthetic RV/UID on PV writes, and lets tests
    /// intercept specific verbs (`update`, `create`) without `GET` consuming
    /// injected errors.
    #[derive(Clone)]
    struct HookClient {
        inner: rk_client_api::mock::MockClient,
        state: Arc<std::sync::Mutex<HookState>>,
    }

    type BeforeUpdateFn = Box<dyn FnOnce(&rk_client_api::mock::MockClient) + Send>;
    type AfterCreateFn =
        Box<dyn FnOnce(&rk_client_api::mock::MockClient, &mut PersistentVolume) + Send>;

    #[derive(Default)]
    struct HookState {
        update_errors: std::collections::VecDeque<ClientError>,
        before_update: std::collections::VecDeque<BeforeUpdateFn>,
        after_create: std::collections::VecDeque<AfterCreateFn>,
        create_after_write_error: Option<ClientError>,
        pv_update_calls: usize,
        rv_seq: u64,
        enforce_pv_api: bool,
    }

    impl HookClient {
        fn new(enforce_pv_api: bool) -> Self {
            Self {
                inner: rk_client_api::mock::MockClient::with_format(
                    rk_client_api::ContentFormat::Json,
                ),
                state: Arc::new(std::sync::Mutex::new(HookState {
                    enforce_pv_api,
                    ..HookState::default()
                })),
            }
        }

        fn next_rv(&self) -> String {
            let mut g = self.state.lock().expect("lock");
            g.rv_seq += 1;
            g.rv_seq.to_string()
        }

        fn push_update_error(&self, err: ClientError) {
            self.state
                .lock()
                .expect("lock")
                .update_errors
                .push_back(err);
        }

        fn push_before_update(
            &self,
            f: impl FnOnce(&rk_client_api::mock::MockClient) + Send + 'static,
        ) {
            self.state
                .lock()
                .expect("lock")
                .before_update
                .push_back(Box::new(f));
        }

        fn push_after_create(
            &self,
            f: impl FnOnce(&rk_client_api::mock::MockClient, &mut PersistentVolume) + Send + 'static,
        ) {
            self.state
                .lock()
                .expect("lock")
                .after_create
                .push_back(Box::new(f));
        }

        fn set_create_after_write_error(&self, err: ClientError) {
            self.state.lock().expect("lock").create_after_write_error = Some(err);
        }

        fn pv_update_calls(&self) -> usize {
            self.state.lock().expect("lock").pv_update_calls
        }
    }

    fn encode_pv_raw(pv: &PersistentVolume, rv: &str) -> rk_client_api::RawObject {
        use rk_client_api::ResourceObject as _;
        let mut stamped = pv.clone();
        stamped.metadata.resource_version = rv.to_owned();
        let body = Kube::new(stamped)
            .encode(rk_client_api::ContentFormat::Json)
            .expect("encode pv");
        rk_client_api::RawObject::from_body(body).with_resource_version(rv.to_owned())
    }

    fn decode_pv_body(body: &rk_client_api::EncodedBody) -> PersistentVolume {
        use rk_client_api::ResourceObject as _;
        PvObj::decode(body).expect("decode pv").0
    }

    impl RkClient for HookClient {
        type Watch = <rk_client_api::mock::MockClient as RkClient>::Watch;
        type TypedWatch<T: rk_client_api::ResourceObject> =
            <rk_client_api::mock::MockClient as RkClient>::TypedWatch<T>;

        fn preferred_format(&self) -> rk_client_api::ContentFormat {
            self.inner.preferred_format()
        }

        fn get(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            opts: &GetOptions,
        ) -> impl core::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner.get(ctx, target, opts)
        }

        fn list(
            &self,
            ctx: &RequestContext,
            collection: &rk_client_api::CollectionRef,
            opts: &ListOptions,
        ) -> impl core::future::Future<
            Output = Result<rk_client_api::ListResult<rk_client_api::RawObject>, ClientError>,
        > + Send {
            self.inner.list(ctx, collection, opts)
        }

        fn create(
            &self,
            ctx: &RequestContext,
            collection: &rk_client_api::CollectionRef,
            body: rk_client_api::EncodedBody,
            opts: &CreateOptions,
        ) -> impl core::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            let this = self.clone();
            let ctx = ctx.clone();
            let collection = collection.clone();
            let opts = opts.clone();
            async move {
                if collection.gvr.resource != "persistentvolumes" {
                    return this.inner.create(&ctx, &collection, body, &opts).await;
                }
                let mut pv = decode_pv_body(&body);
                let rv = this.next_rv();
                pv.metadata.resource_version.clone_from(&rv);
                if pv.metadata.uid.is_empty() {
                    pv.metadata.uid = format!("uid-pv-{rv}");
                }
                let encoded = encode_pv_raw(&pv, &rv).body;
                let res = this.inner.create(&ctx, &collection, encoded, &opts).await;
                let mut raw = match res {
                    Ok(r) => r,
                    Err(e) => return Err(e),
                };
                let (hook, err) = {
                    let mut g = this.state.lock().expect("lock");
                    (
                        g.after_create.pop_front(),
                        g.create_after_write_error.take(),
                    )
                };
                if let Some(h) = hook {
                    h(&this.inner, &mut pv);
                    let target = rk_client_api::ObjectRef::cluster(
                        rk_client_api::GroupVersionResource::core_v1("persistentvolumes"),
                        &pv.metadata.name,
                    );
                    let updated = encode_pv_raw(&pv, &pv.metadata.resource_version);
                    this.inner
                        .seed_object(&target, updated.clone())
                        .expect("re-seed pv after create hook");
                    raw = updated;
                }
                if let Some(e) = err {
                    return Err(e);
                }
                Ok(raw)
            }
        }

        fn update(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            body: rk_client_api::EncodedBody,
            opts: &UpdateOptions,
        ) -> impl core::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            let this = self.clone();
            let ctx = ctx.clone();
            let target = target.clone();
            let opts = opts.clone();
            async move {
                if target.gvr.resource != "persistentvolumes" {
                    return this.inner.update(&ctx, &target, body, &opts).await;
                }
                let (hook, err, enforce) = {
                    let mut g = this.state.lock().expect("lock");
                    g.pv_update_calls += 1;
                    (
                        g.before_update.pop_front(),
                        g.update_errors.pop_front(),
                        g.enforce_pv_api,
                    )
                };
                if let Some(h) = hook {
                    h(&this.inner);
                }
                if let Some(e) = err {
                    return Err(e);
                }
                let mut new_pv = decode_pv_body(&body);
                if enforce {
                    let old_raw = this
                        .inner
                        .get(&ctx, &target, &GetOptions::default())
                        .await?;
                    let old_pv = decode_pv_body(&old_raw.body);
                    if !new_pv.metadata.resource_version.is_empty()
                        && !old_pv.metadata.resource_version.is_empty()
                        && new_pv.metadata.resource_version != old_pv.metadata.resource_version
                    {
                        return Err(ClientError::from_status(rk_api_meta::Status::failure(
                            409,
                            "Conflict",
                            "resourceVersion conflict",
                        )));
                    }
                    let errs = rk_apiserver::kind::validate_pv_update(&new_pv, &old_pv);
                    if !errs.is_empty() {
                        return Err(ClientError::from_status(rk_api_meta::Status::failure(
                            422,
                            "Invalid",
                            format!("{errs:?}"),
                        )));
                    }
                }
                let rv = this.next_rv();
                new_pv.metadata.resource_version.clone_from(&rv);
                let encoded = encode_pv_raw(&new_pv, &rv).body;
                this.inner.update(&ctx, &target, encoded, &opts).await
            }
        }

        fn patch(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            patch: rk_client_api::PatchBody,
            opts: &rk_client_api::PatchOptions,
        ) -> impl core::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner.patch(ctx, target, patch, opts)
        }

        fn delete(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            opts: &DeleteOptions,
        ) -> impl core::future::Future<
            Output = Result<rk_client_api::DeleteResult<rk_client_api::RawObject>, ClientError>,
        > + Send {
            self.inner.delete(ctx, target, opts)
        }

        fn delete_collection(
            &self,
            ctx: &RequestContext,
            collection: &rk_client_api::CollectionRef,
            opts: &rk_client_api::DeleteCollectionOptions,
        ) -> impl core::future::Future<
            Output = Result<rk_client_api::DeleteCollectionResult, ClientError>,
        > + Send {
            self.inner.delete_collection(ctx, collection, opts)
        }

        fn watch(
            &self,
            ctx: &RequestContext,
            collection: &rk_client_api::CollectionRef,
            opts: &rk_client_api::WatchOptions,
        ) -> impl core::future::Future<Output = Result<Self::Watch, ClientError>> + Send {
            self.inner.watch(ctx, collection, opts)
        }

        fn watch_typed<T: rk_client_api::ResourceObject>(
            &self,
            ctx: &RequestContext,
            namespace: rk_client_api::NamespaceScope,
            opts: &rk_client_api::WatchOptions,
        ) -> impl core::future::Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send
        {
            self.inner.watch_typed(ctx, namespace, opts)
        }

        fn get_subresource(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            opts: &GetOptions,
        ) -> impl core::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner.get_subresource(ctx, target, subresource, opts)
        }

        fn update_subresource(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            body: rk_client_api::EncodedBody,
            opts: &UpdateOptions,
        ) -> impl core::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner
                .update_subresource(ctx, target, subresource, body, opts)
        }

        fn patch_subresource(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            patch: rk_client_api::PatchBody,
            opts: &rk_client_api::PatchOptions,
        ) -> impl core::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner
                .patch_subresource(ctx, target, subresource, patch, opts)
        }

        fn create_subresource(
            &self,
            ctx: &RequestContext,
            target: &rk_client_api::ObjectRef,
            subresource: &rk_client_api::Subresource,
            body: rk_client_api::EncodedBody,
            opts: &CreateOptions,
        ) -> impl core::future::Future<Output = Result<rk_client_api::RawObject, ClientError>> + Send
        {
            self.inner
                .create_subresource(ctx, target, subresource, body, opts)
        }
    }

    fn hook_provisioner(
        tmp: &tempfile::TempDir,
        enforce_pv_api: bool,
    ) -> (HookClient, Provisioner<HookClient>) {
        provisioner_with_driver(test_driver(tmp), enforce_pv_api)
    }

    fn provisioner_with_driver(
        driver: LocalDriver,
        enforce_pv_api: bool,
    ) -> (HookClient, Provisioner<HookClient>) {
        let client = HookClient::new(enforce_pv_api);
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

    /// Astra R1 P1-2 & Astra R2 P1-2: stale cached `Released`/`Delete` PV never
    /// deletes backing data once live API state is `Retain`; API-enforced
    /// reclaim transition guarantees either `Retain` wins (preserving data) or
    /// reclaim wins (rejecting conflicting `Retain` updates), and retries with
    /// the marker already present STILL issue an RV-guarded UPDATE.
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reclaim_verifies_live_pv_and_rv_before_deleting_backing_data() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = hook_provisioner(&tmp, true);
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

        // Case 1: Live API server already has `reclaimPolicy: Retain`.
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

        // Case 2 (Ordering A — Retain wins concurrently between GET and UPDATE):
        // Live PV is Delete during GET, then an admin switches it to Retain
        // before the provisioner's RV-guarded reclaim-stamp UPDATE lands.
        let mut live_del = client
            .get_typed::<PvObj>(
                &p.ctx,
                NamespaceScope::Cluster,
                &vol_name,
                &GetOptions::default(),
            )
            .await
            .expect("get pv")
            .0;
        live_del.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
        let seeded_del = client
            .update_typed(&p.ctx, &Kube::new(live_del), &UpdateOptions::default())
            .await
            .expect("update delete pv")
            .0;
        let pv_ref_obj = rk_client_api::ObjectRef::cluster(
            rk_client_api::GroupVersionResource::core_v1("persistentvolumes"),
            &vol_name,
        );
        let mut concurrent_retain = seeded_del.clone();
        concurrent_retain.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        let next_rv = client.next_rv();
        let retain_raw = encode_pv_raw(&concurrent_retain, &next_rv);
        let target_clone = pv_ref_obj.clone();
        client.push_before_update(move |inner| {
            inner
                .seed_object(&target_clone, retain_raw)
                .expect("concurrent admin Retain wins");
        });
        let updates_before = client.pv_update_calls();
        Box::pin(p.reclaim(&cached_pv)).await;
        assert_eq!(
            client.pv_update_calls(),
            updates_before + 1,
            "UPDATE verb must actually be attempted (not skipped on GET)"
        );
        assert!(
            vol_path.join("precious").is_file(),
            "concurrent Retain update winning must preserve backing data"
        );
        assert!(p.driver.volume(&vol_name).is_some());

        // Case 3 (Ordering B — Reclaim wins, conflicting Retain update rejected,
        // AND retry with marker already present STILL issues RV-guarded UPDATE):
        let mut back_to_del = client
            .get_typed::<PvObj>(
                &p.ctx,
                NamespaceScope::Cluster,
                &vol_name,
                &GetOptions::default(),
            )
            .await
            .expect("get pv")
            .0;
        back_to_del.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
        let del_pv = client
            .update_typed(&p.ctx, &Kube::new(back_to_del), &UpdateOptions::default())
            .await
            .expect("reset to Delete")
            .0;
        // Reclaim transitions the PV into reclaim-in-progress via API update.
        let mut marked = del_pv.clone();
        marked
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(ANN_RECLAIM_IN_PROGRESS.to_owned(), "n1:prior".to_owned());
        let marked_live = client
            .update_typed(&p.ctx, &Kube::new(marked), &UpdateOptions::default())
            .await
            .expect("reclaim transition succeeds")
            .0;
        // Now an admin fetches the latest RV and attempts to flip to Retain -> REJECTED!
        let mut admin_retain = marked_live.clone();
        admin_retain.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        let reject_err = client
            .update_typed(&p.ctx, &Kube::new(admin_retain), &UpdateOptions::default())
            .await
            .unwrap_err();
        assert_eq!(
            reject_err.status().map(|s| s.code),
            Some(422),
            "API must reject Retain change once reclaim is in progress: {reject_err}"
        );

        // Retry with marker ALREADY present: inject an UPDATE-only 409 Conflict
        // (GET succeeds!). Retry MUST attempt the RV-guarded UPDATE (not bypass
        // it) and MUST NOT delete data when UPDATE conflicts.
        client.push_update_error(ClientError::from_status(rk_api_meta::Status::failure(
            409,
            "Conflict",
            "retry rv conflict",
        )));
        let updates_before_retry = client.pv_update_calls();
        Box::pin(p.reclaim(&cached_pv)).await;
        assert_eq!(
            client.pv_update_calls(),
            updates_before_retry + 1,
            "retry with marker already present must still issue RV-guarded UPDATE"
        );
        assert!(
            vol_path.join("precious").is_file(),
            "UPDATE conflict on retry with existing marker must prevent DeleteVolume"
        );

        // Once the RV-guarded retry UPDATE succeeds, reclaim completes cleanly.
        Box::pin(p.reclaim(&cached_pv)).await;
        assert!(
            !vol_path.exists(),
            "reclaim deletes backing directory after RV-guarded transition succeeds"
        );
        assert!(p.driver.volume(&vol_name).is_none());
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
        client
            .create_typed(&p.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("seed sc");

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

    /// Astra R1 P1-10: definite PV creation rejection cleans up uncommitted
    /// backing volume; `AlreadyExists` with mismatched `claimRef`/`volumeHandle`
    /// fails cleanly without declaring success; `reconcile_uncommitted` reaps
    /// unpublished orphans without touching established volumes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provision_pv_failure_and_already_exists_verification() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = mock_provisioner(&tmp);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        client
            .create_typed(&p.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("seed sc");
        let claim = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&claim).expect("vol name");
        client
            .create_typed(&p.ctx, &Kube::new(claim.clone()), &CreateOptions::default())
            .await
            .expect("seed pvc");

        // Inject definite pre-write PV creation rejection (403 Forbidden) ->
        // unpublished backing volume must be deleted.
        client.inject_error(
            "/api/v1/persistentvolumes",
            ClientError::from_status(rk_api_meta::Status::failure(403, "Forbidden", "denied")),
        );
        Box::pin(p.provision(&claim, &sc, DRIVER_NAME, &vol_name)).await;
        assert!(
            p.driver.volume(&vol_name).is_none(),
            "unpublished backing volume must be deleted on definite PV create rejection"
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

        // `reconcile_uncommitted` reaps unpublished orphan (no PV) while preserving committed volume.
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
        p.reconcile_uncommitted(&mut BTreeSet::new()).await;
        assert!(
            p.driver.volume("pvc-orphan").is_none(),
            "uncommitted orphan reaped"
        );
        assert!(
            p.driver.volume("pvc-kept").is_some(),
            "committed volume preserved"
        );
    }

    /// Astra R2 P1-1: an actual R1-format volume record (no `pvUid`/`claimUid`)
    /// survives replacement-PV reclaim through `Provisioner::reclaim`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reclaim_preserves_legacy_r1_record_without_owner_uids() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let driver = test_driver(&tmp);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        let claim = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&claim).expect("vol name");
        let mut req = create_volume_request(&vol_name, &claim, &sc).expect("req");
        req.parameters.remove(PARAM_CLAIM_UID);
        req.parameters.remove(PARAM_UNCOMMITTED);
        driver.create_volume(&req).expect("create vol");
        let rec = driver.volume(&vol_name).expect("rec");
        std::fs::write(rec.path.join("legacy.txt"), b"r1-data").expect("write");
        drop(driver);

        // Write actual R1-format JSON without `claimUid`, `pvUid`, `uncommitted`.
        let r1_json = serde_json::json!({
            "id": rec.id,
            "path": rec.path,
            "subvolume": rec.subvolume,
            "origin": { "kind": "provisioned" },
            "capacityBytes": rec.capacity_bytes,
            "quotaEnforced": rec.quota_enforced,
            "source": null,
            "identity": { "dev": rec.identity.dev, "ino": rec.identity.ino },
            "fsid": rec.fsid,
            "phase": "ready",
            "createdUnix": rec.created_unix
        });
        std::fs::write(
            tmp.path()
                .join("csi-local/state/volumes")
                .join(format!("{vol_name}.json")),
            serde_json::to_vec_pretty(&r1_json).expect("json"),
        )
        .expect("write r1");

        let client =
            rk_client_api::mock::MockClient::with_format(rk_client_api::ContentFormat::Json);
        let mut p = Provisioner {
            client: client.clone(),
            ctx: RequestContext::new(provisioner_identity()),
            driver: test_driver(&tmp),
            node: "n1".to_owned(),
            retries: Retries::default(),
            csi_node_next_check: None,
        };
        let loaded = p.driver.volume(&vol_name).expect("loaded");
        assert!(loaded.pv_uid.is_none() && loaded.claim_uid.is_none());

        let mut replacement = build_pv(
            &claim,
            &sc,
            &Volume {
                volume_id: vol_name.clone(),
                ..Volume::default()
            },
            DRIVER_NAME,
            "n1",
        );
        replacement.metadata.uid = "replacement-pv-uid".to_owned();
        replacement.status.phase = "Released".to_owned();
        replacement.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
        client
            .create_typed(
                &p.ctx,
                &Kube::new(replacement.clone()),
                &CreateOptions::default(),
            )
            .await
            .expect("seed replacement pv");

        Box::pin(p.reclaim(&replacement)).await;
        assert_eq!(
            std::fs::read(rec.path.join("legacy.txt")).expect("legacy data survived"),
            b"r1-data"
        );
        assert!(p.driver.volume(&vol_name).is_some());
    }

    /// Astra R2 P1-3: positive, exclusive node ownership check across field-only,
    /// mixed (`hostname Exists` + `matchFields metadata.name In [other]`), and
    /// multi-node affinity before reclaim, finalizer removal, and owner commit
    /// (including `AlreadyExists` and `reconcile_uncommitted` for a matching
    /// claim+handle PV on another node).
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exclusive_node_ownership_enforced_for_reclaim_finalizer_and_owner_commit() {
        let with_terms = |terms: Vec<NodeSelectorTerm>| {
            let mut pv = our_pv("Released", "Delete", "pvc-1");
            pv.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
                required: Some(Box::new(NodeSelector {
                    node_selector_terms: Some(terms),
                })),
            }));
            pv
        };

        // 1. Field-only affinity: `metadata.name In ["n1"]` exclusively owns n1.
        let field_only = with_terms(vec![NodeSelectorTerm {
            match_expressions: Vec::new(),
            match_fields: vec![NodeSelectorRequirement {
                key: "metadata.name".to_owned(),
                operator: "In".to_owned(),
                values: vec!["n1".to_owned()],
            }],
        }]);
        assert_eq!(
            decide_volume(&field_only, "n1"),
            VolumeDecision::Delete("pvc-1".to_owned())
        );
        assert_eq!(decide_volume(&field_only, "n2"), VolumeDecision::Skip);

        // 2. Mixed affinity: `hostname Exists` + `matchFields metadata.name In ["n2"]`.
        // Must be classified as OtherNode on `n1` (Skip — NEVER Delete or ReleaseFinalizer!).
        let mut mixed = with_terms(vec![NodeSelectorTerm {
            match_expressions: vec![NodeSelectorRequirement {
                key: LABEL_HOSTNAME.to_owned(),
                operator: "Exists".to_owned(),
                values: Vec::new(),
            }],
            match_fields: vec![NodeSelectorRequirement {
                key: "metadata.name".to_owned(),
                operator: "In".to_owned(),
                values: vec!["n2".to_owned()],
            }],
        }]);
        assert_eq!(decide_volume(&mixed, "n1"), VolumeDecision::Skip);
        assert_eq!(
            decide_volume(&mixed, "n2"),
            VolumeDecision::Delete("pvc-1".to_owned())
        );
        mixed.metadata.deletion_timestamp = Some(now());
        mixed.metadata.finalizers = vec![PV_DELETION_FINALIZER.to_owned()];
        assert_eq!(decide_volume(&mixed, "n1"), VolumeDecision::Skip);

        // 3. Multi-node affinity (multiple values in one term, AND multiple ORed terms):
        // Neither node exclusively owns it -> NEVER Delete and NEVER ReleaseFinalizer!
        let multi_val = with_terms(vec![NodeSelectorTerm {
            match_expressions: vec![NodeSelectorRequirement {
                key: LABEL_HOSTNAME.to_owned(),
                operator: "In".to_owned(),
                values: vec!["n1".to_owned(), "n2".to_owned()],
            }],
            match_fields: Vec::new(),
        }]);
        assert_eq!(
            decide_volume(&multi_val, "n1"),
            VolumeDecision::Forged("pvc-1".to_owned())
        );
        assert_eq!(
            decide_volume(&multi_val, "n2"),
            VolumeDecision::Forged("pvc-1".to_owned())
        );
        let mut multi_retain_del = multi_val.clone();
        multi_retain_del.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        multi_retain_del.metadata.deletion_timestamp = Some(now());
        multi_retain_del.metadata.finalizers = vec![PV_DELETION_FINALIZER.to_owned()];
        assert_eq!(decide_volume(&multi_retain_del, "n1"), VolumeDecision::Skip);

        let multi_terms = with_terms(vec![
            NodeSelectorTerm {
                match_expressions: vec![NodeSelectorRequirement {
                    key: LABEL_HOSTNAME.to_owned(),
                    operator: "In".to_owned(),
                    values: vec!["n1".to_owned()],
                }],
                match_fields: Vec::new(),
            },
            NodeSelectorTerm {
                match_expressions: vec![NodeSelectorRequirement {
                    key: LABEL_HOSTNAME.to_owned(),
                    operator: "In".to_owned(),
                    values: vec!["n2".to_owned()],
                }],
                match_fields: Vec::new(),
            },
        ]);
        assert_eq!(
            decide_volume(&multi_terms, "n1"),
            VolumeDecision::Forged("pvc-1".to_owned())
        );

        // 4. Matching claimRef + volumeHandle PV pinned to ANOTHER node (`n2`):
        // Both `AlreadyExists` and `reconcile_uncommitted` on `n1` MUST refuse
        // to commit ownership to `n2`'s PV.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = mock_provisioner(&tmp);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        client
            .create_typed(&p.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("seed sc");
        let claim = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&claim).expect("vol name");
        client
            .create_typed(&p.ctx, &Kube::new(claim.clone()), &CreateOptions::default())
            .await
            .expect("seed pvc");
        let mut other_node_pv = build_pv(
            &claim,
            &sc,
            &Volume {
                volume_id: vol_name.clone(),
                ..Volume::default()
            },
            DRIVER_NAME,
            "n2",
        );
        other_node_pv.metadata.uid = "pv-on-n2".to_owned();
        client
            .create_typed(&p.ctx, &Kube::new(other_node_pv), &CreateOptions::default())
            .await
            .expect("seed n2 pv");

        let key = format!("pvc/{}/{}", claim.metadata.namespace, claim.metadata.name);
        Box::pin(p.provision(&claim, &sc, DRIVER_NAME, &vol_name)).await;
        assert!(
            !p.retries.ready(&key),
            "AlreadyExists PV owned by n2 must fail on n1, not commit/succeed"
        );
        assert!(p.driver.volume(&vol_name).is_none());

        // Restart reconciliation (`reconcile_uncommitted`) with a publish_attempted
        // record on n1 and matching claim+handle PV on n2: MUST NOT commit owner!
        let req = create_volume_request(&vol_name, &claim, &sc).expect("req");
        p.driver.create_volume(&req).expect("create local vol");
        p.driver
            .mark_volume_publish_attempted(&vol_name, &claim.metadata.uid)
            .expect("mark publish attempted");
        p.reconcile_uncommitted(&mut BTreeSet::new()).await;
        let rec = p.driver.volume(&vol_name).expect("rec kept");
        assert!(
            rec.pv_uid.is_none(),
            "reconcile_uncommitted must NOT commit ownership to another node's PV"
        );
    }

    /// Astra R2 P1-8: live PVC verification re-evaluates provisioner handoff
    /// and effective StorageClass before publishing a PV; removal or
    /// reassignment of the handoff during allocation publishes no PV and
    /// cleans up the unpublished volume.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provision_aborts_when_handoff_removed_or_reassigned_during_allocation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = mock_provisioner(&tmp);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        client
            .create_typed(&p.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("seed sc");

        // Cached claim had handoff to DRIVER_NAME.
        let cached = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&cached).expect("vol name");

        // Case 1: handoff annotation removed on the live PVC.
        let live_removed = pvc("imm", &[]);
        client
            .create_typed(&p.ctx, &Kube::new(live_removed), &CreateOptions::default())
            .await
            .expect("seed live pvc without handoff");
        Box::pin(p.provision(&cached, &sc, DRIVER_NAME, &vol_name)).await;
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
            "stale provisioner must publish NO PV after handoff removal"
        );
        assert!(p.driver.volume(&vol_name).is_none());

        // Case 2: handoff annotation reassigned to another provisioner on live PVC.
        let live_reassigned = pvc("imm", &[(ANN_STORAGE_PROVISIONER, "ebs.csi.aws.com")]);
        client
            .update_typed(
                &p.ctx,
                &Kube::new(live_reassigned),
                &UpdateOptions::default(),
            )
            .await
            .expect("update reassigned pvc");
        Box::pin(p.provision(&cached, &sc, DRIVER_NAME, &vol_name)).await;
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
            "stale provisioner must publish NO PV after handoff reassignment"
        );
        assert!(p.driver.volume(&vol_name).is_none());
    }

    /// Astra R2 P1-9: lost PV create acknowledgement commits ownership instead
    /// of rolling back; failed owner commit propagates error (no
    /// `ProvisioningSucceeded`) and subsequent removal of a `Retain` PV never
    /// deletes the backing volume during recovery (in-process or across restart).
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provision_handles_lost_create_ack_and_failed_owner_commit_on_retain_pv() {
        // Part 1: Lost create acknowledgement (PV actually persisted, client gets timeout).
        let tmp1 = tempfile::tempdir().expect("tempdir");
        let (client1, mut p1) = hook_provisioner(&tmp1, false);
        let mut sc = class("imm-retain", DRIVER_NAME, false);
        sc.mount_options.clear();
        sc.reclaim_policy = Some("Retain".to_owned());
        client1
            .create_typed(&p1.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("seed sc");
        let claim = pvc("imm-retain", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&claim).expect("vol name");
        client1
            .create_typed(
                &p1.ctx,
                &Kube::new(claim.clone()),
                &CreateOptions::default(),
            )
            .await
            .expect("seed pvc");
        // Set a hook to stamp a known PV UID on the persisted PV and then
        // return an ambiguous timeout error (lost create acknowledgement!).
        client1.push_after_create(move |_inner, created| {
            created.metadata.uid = "pv-uid-lost-ack".to_owned();
        });
        client1.set_create_after_write_error(ClientError::timeout("lost create ack"));
        Box::pin(p1.provision(&claim, &sc, DRIVER_NAME, &vol_name)).await;
        let rec1 = p1
            .driver
            .volume(&vol_name)
            .expect("volume must NOT be rolled back on lost create ack");
        assert_eq!(rec1.pv_uid.as_deref(), Some("pv-uid-lost-ack"));
        assert!(!rec1.uncommitted);
        assert!(!rec1.publish_attempted);

        // Part 2: Failed owner commit followed by removal of a `Retain` PV.
        let tmp2 = tempfile::tempdir().expect("tempdir");
        let (client2, mut p2) = hook_provisioner(&tmp2, false);
        client2
            .create_typed(&p2.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("seed sc");
        client2
            .create_typed(
                &p2.ctx,
                &Kube::new(claim.clone()),
                &CreateOptions::default(),
            )
            .await
            .expect("seed pvc");
        let state_vols = tmp2.path().join("csi-local/state/volumes");
        let state_bak = tmp2.path().join("state-volumes-bak");
        let state_vols_hook = state_vols.clone();
        let state_bak_hook = state_bak.clone();
        client2.push_after_create(move |_inner, created| {
            // Stamp PV UID on the created Retain PV, then back up and remove
            // `state/volumes` so `commit_volume_owner` fails with ENOENT even as root.
            created.metadata.uid = "pv-uid-retain-fail".to_owned();
            std::fs::create_dir_all(&state_bak_hook).expect("bak dir");
            for entry in std::fs::read_dir(&state_vols_hook).expect("read state vols") {
                let entry = entry.expect("entry");
                std::fs::copy(entry.path(), state_bak_hook.join(entry.file_name()))
                    .expect("copy rec");
            }
            std::fs::remove_dir_all(&state_vols_hook).expect("unlink state vols");
        });

        let key = format!("pvc/{}/{}", claim.metadata.namespace, claim.metadata.name);
        Box::pin(p2.provision(&claim, &sc, DRIVER_NAME, &vol_name)).await;
        assert!(
            !p2.retries.ready(&key),
            "failed owner commit MUST propagate failure with backoff"
        );
        let events = client2
            .list_typed::<Kube<Event>>(
                &p2.ctx,
                NamespaceScope::namespaced(&claim.metadata.namespace),
                &ListOptions::default(),
            )
            .await
            .expect("list events");
        assert!(
            !events
                .items
                .iter()
                .any(|e| e.0.reason == "ProvisioningSucceeded"),
            "ProvisioningSucceeded MUST NOT be emitted when owner commit fails"
        );
        let rec2 = p2.driver.volume(&vol_name).expect("volume kept");
        assert!(rec2.uncommitted && rec2.publish_attempted && rec2.pv_uid.is_none());
        std::fs::write(rec2.path.join("precious.txt"), b"retain-must-survive").expect("write");

        // Remove the Retain PV from the API server (GET PV now returns 404).
        client2
            .delete_typed::<PvObj>(
                &p2.ctx,
                NamespaceScope::Cluster,
                &vol_name,
                &DeleteOptions::default(),
            )
            .await
            .expect("delete retain pv");

        // Recovery sees missing PV, MUST NOT delete the `publish_attempted` volume.
        p2.reconcile_uncommitted(&mut BTreeSet::new()).await;
        assert_eq!(
            std::fs::read(rec2.path.join("precious.txt")).expect("data survives in-process"),
            b"retain-must-survive"
        );
        assert!(p2.driver.volume(&vol_name).is_some());

        // Restore persisted state (with `publishAttempted: true`) and reopen driver:
        // restart recovery MUST ALSO preserve the backing volume on 404!
        std::fs::rename(&state_bak, &state_vols).expect("restore state vols");
        drop(p2);
        let mut p2_restarted = Provisioner {
            client: client2,
            ctx: RequestContext::new(provisioner_identity()),
            driver: test_driver(&tmp2),
            node: "n1".to_owned(),
            retries: Retries::default(),
            csi_node_next_check: None,
        };
        let rec_reloaded = p2_restarted
            .driver
            .volume(&vol_name)
            .expect("reloaded record");
        assert!(rec_reloaded.publish_attempted);
        p2_restarted
            .reconcile_uncommitted(&mut BTreeSet::new())
            .await;
        assert_eq!(
            std::fs::read(rec2.path.join("precious.txt")).expect("data survives restart"),
            b"retain-must-survive"
        );
    }

    /// Astra R2 P1-10: a one-time removal failure during uncommitted rollback
    /// surfaces the error, schedules backoff retry, and in the same process
    /// `pass()` finishes the deletion, releases the allocation, and resumes
    /// provisioning without restart.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transient_rollback_failure_retries_and_resumes_provisioning_in_same_process() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fake = rk_csi_local::testing::FakeBtrfs::new();
        let mut cfg = rk_csi_local::LocalDriverConfig::new("n1", tmp.path().join("csi-local"));
        cfg.storage_base = Some(tmp.path().to_path_buf());
        cfg.allowed_target_roots = vec![tmp.path().join("kubelet/csi")];
        cfg.local_path_roots.clear();
        cfg.backend = rk_csi_local::BackendSelection::Btrfs;
        cfg.require_quota = true;
        let driver = LocalDriver::open_with_runner(cfg, Arc::new(fake.clone())).expect("open fake");

        let client =
            rk_client_api::mock::MockClient::with_format(rk_client_api::ContentFormat::Json);
        let mut p = Provisioner {
            client: client.clone(),
            ctx: RequestContext::new(provisioner_identity()),
            driver,
            node: "n1".to_owned(),
            retries: Retries::default(),
            csi_node_next_check: None,
        };
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        client
            .create_typed(&p.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("seed sc");
        let claim = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&claim).expect("vol name");
        client
            .create_typed(&p.ctx, &Kube::new(claim.clone()), &CreateOptions::default())
            .await
            .expect("seed pvc");

        // Trigger definite PV create rejection + one-time rollback removal failure.
        client.inject_error(
            "/api/v1/persistentvolumes",
            ClientError::from_status(rk_api_meta::Status::failure(403, "Forbidden", "denied")),
        );
        fake.fail_next(&["property", "set", "-ts"], 1, "transient removal failure");

        Box::pin(p.provision(&claim, &sc, DRIVER_NAME, &vol_name)).await;
        let u_key = format!("uncommitted/{vol_name}");
        assert!(
            !p.retries.ready(&u_key),
            "failed rollback must schedule backoff retry for unfinished uncommitted deletion"
        );
        assert_eq!(
            p.driver.volume(&vol_name).expect("still Deleting").phase,
            Phase::Deleting
        );

        // Advance past backoff deadline and run `pass()` in the SAME process:
        // unfinished rollback completes, allocation is released, and provisioning
        // resumes and creates the PV in the same pass!
        p.retries.due.clear();
        let sc_arc = Arc::new(Kube::new(sc));
        let pvc_arc = Arc::new(Kube::new(claim));
        Box::pin(p.pass(&[sc_arc], &[], &[pvc_arc])).await;

        assert!(
            client
                .get_typed::<PvObj>(
                    &p.ctx,
                    NamespaceScope::Cluster,
                    &vol_name,
                    &GetOptions::default()
                )
                .await
                .is_ok(),
            "provisioning must resume and create the PV in the same process once rollback completes"
        );
        assert_eq!(
            p.driver.volume(&vol_name).expect("re-provisioned").phase,
            Phase::Ready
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ensure_csi_node_unforced_respects_resync_interval() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = mock_provisioner(&tmp);
        // First unforced call runs because `csi_node_next_check` starts as `None`.
        let (ok, first_next) = p.ensure_csi_node(false).await;
        assert!(ok);
        // Delete CSINode out of band, then call unforced before `CSI_NODE_RESYNC`:
        // it must skip the GET/create rather than polling prematurely.
        client
            .delete_typed::<Kube<CSINode>>(
                &p.ctx,
                NamespaceScope::Cluster,
                "n1",
                &DeleteOptions::default(),
            )
            .await
            .expect("delete csinode");
        let (ok2, second_next) = p.ensure_csi_node(false).await;
        assert!(ok2);
        assert_eq!(first_next, second_next);
        assert!(
            client
                .get_typed::<Kube<CSINode>>(
                    &p.ctx,
                    NamespaceScope::Cluster,
                    "n1",
                    &GetOptions::default(),
                )
                .await
                .unwrap_err()
                .is_not_found()
        );
        // Once forced (or after `CSI_NODE_RESYNC`), it heals immediately.
        assert!(p.ensure_csi_node(true).await.0);
        assert!(
            client
                .get_typed::<Kube<CSINode>>(
                    &p.ctx,
                    NamespaceScope::Cluster,
                    "n1",
                    &GetOptions::default(),
                )
                .await
                .is_ok()
        );
        assert_eq!(CSI_NODE_RESYNC, RESYNC);
    }

    fn node_req(key: &str, op: &str, values: &[&str]) -> NodeSelectorRequirement {
        NodeSelectorRequirement {
            key: key.to_owned(),
            operator: op.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }
    }

    fn pv_with_terms(terms: Vec<NodeSelectorTerm>) -> PersistentVolume {
        let mut pv = our_pv("Released", "Delete", "pvc-1");
        pv.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
            required: Some(Box::new(NodeSelector {
                node_selector_terms: Some(terms),
            })),
        }));
        pv
    }

    /// Astra R3 P1-2: constraints stay attached to their own key. For
    /// `hostname In [n1, n2]` + `topology.local.csi.rustkube.io/node NotIn
    /// [n2]`, a node without the topology label satisfies the `NotIn`, so the
    /// scheduler matches BOTH n1 and n2: reclaim must never infer
    /// `ExclusiveLocal(n1)` (nor `OtherNode` on n2).
    #[test]
    fn node_ownership_never_intersects_not_in_across_keys() {
        let astra = pv_with_terms(vec![NodeSelectorTerm {
            match_expressions: vec![
                node_req(LABEL_HOSTNAME, "In", &["n1", "n2"]),
                node_req(TOPOLOGY_KEY, "NotIn", &["n2"]),
            ],
            match_fields: Vec::new(),
        }]);
        assert_eq!(pv_node_ownership(&astra, "n1"), NodeOwnership::NotExclusive);
        assert_eq!(pv_node_ownership(&astra, "n2"), NodeOwnership::NotExclusive);
        assert_eq!(
            decide_volume(&astra, "n1"),
            VolumeDecision::Forged("pvc-1".to_owned()),
            "multi-node PV must never be reclaimed as exclusively local"
        );
        let mut astra_retain = astra;
        astra_retain.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        astra_retain.metadata.deletion_timestamp = Some(now());
        astra_retain.metadata.finalizers = vec![PV_DELETION_FINALIZER.to_owned()];
        assert_eq!(decide_volume(&astra_retain, "n1"), VolumeDecision::Skip);

        // `matchFields metadata.name NotIn [n2]` likewise never narrows the
        // hostname set: n1 is not exclusive; n2 is excluded (every node has
        // a name).
        let field_not_in = pv_with_terms(vec![NodeSelectorTerm {
            match_expressions: vec![node_req(LABEL_HOSTNAME, "In", &["n1", "n2"])],
            match_fields: vec![node_req("metadata.name", "NotIn", &["n2"])],
        }]);
        assert_eq!(
            pv_node_ownership(&field_not_in, "n1"),
            NodeOwnership::NotExclusive
        );
        assert_eq!(
            pv_node_ownership(&field_not_in, "n2"),
            NodeOwnership::OtherNode
        );

        // A `NotIn` on the SAME key still narrows that key's `In` set.
        let same_key = pv_with_terms(vec![NodeSelectorTerm {
            match_expressions: vec![
                node_req(LABEL_HOSTNAME, "In", &["n1", "n2"]),
                node_req(LABEL_HOSTNAME, "NotIn", &["n2"]),
            ],
            match_fields: Vec::new(),
        }]);
        assert_eq!(
            pv_node_ownership(&same_key, "n1"),
            NodeOwnership::ExclusiveLocal
        );
        assert_eq!(pv_node_ownership(&same_key, "n2"), NodeOwnership::OtherNode);

        // A single key pinning exactly `[node]` proves exclusivity even when
        // another key admits more nodes.
        let pinned = pv_with_terms(vec![NodeSelectorTerm {
            match_expressions: vec![
                node_req(LABEL_HOSTNAME, "In", &["n1", "n2"]),
                node_req(TOPOLOGY_KEY, "In", &["n1"]),
            ],
            match_fields: Vec::new(),
        }]);
        assert_eq!(
            pv_node_ownership(&pinned, "n1"),
            NodeOwnership::ExclusiveLocal
        );

        // A topology-label `NotIn` alone never excludes `node` (absent label).
        let topo_not_in = pv_with_terms(vec![NodeSelectorTerm {
            match_expressions: vec![node_req(TOPOLOGY_KEY, "NotIn", &["n1"])],
            match_fields: Vec::new(),
        }]);
        assert_eq!(
            pv_node_ownership(&topo_not_in, "n1"),
            NodeOwnership::NotExclusive
        );

        // The provisioner's own PVs (`hostname In [n1]`) stay exclusive.
        let own = our_pv("Released", "Delete", "pvc-1");
        assert_eq!(pv_node_ownership(&own, "n1"), NodeOwnership::ExclusiveLocal);
        assert_eq!(pv_node_ownership(&own, "n2"), NodeOwnership::OtherNode);
    }

    /// Astra R4 P1 (Rule 1): `metadata.name In [n1]` OR `kubernetes.io/hostname
    /// DoesNotExist` — the scheduler admits n1 AND every node missing the
    /// hostname label, so the second term is satisfiable (never discarded as
    /// empty) and reclaim / finalizer removal must never treat the PV as
    /// `ExclusiveLocal(n1)`. Only a truly contradictory term is `Empty`.
    #[test]
    fn hostname_does_not_exist_term_is_satisfiable_never_exclusive() {
        use rk_volume_binding::pv_node_affinity_matches;

        let name_term = NodeSelectorTerm {
            match_expressions: Vec::new(),
            match_fields: vec![node_req("metadata.name", "In", &["n1"])],
        };
        let absent_term = NodeSelectorTerm {
            match_expressions: vec![node_req(LABEL_HOSTNAME, "DoesNotExist", &[])],
            match_fields: Vec::new(),
        };
        let astra = pv_with_terms(vec![name_term.clone(), absent_term]);

        // Scheduler: n1 and a label-less n2 both match; a labelled n3 does not.
        let no_labels = BTreeMap::new();
        let n3_labels = BTreeMap::from([(LABEL_HOSTNAME.to_owned(), "n3".to_owned())]);
        assert!(pv_node_affinity_matches(&astra, &no_labels, "n1"));
        assert!(pv_node_affinity_matches(&astra, &no_labels, "n2"));
        assert!(!pv_node_affinity_matches(&astra, &n3_labels, "n3"));

        // Provisioner: never exclusive to n1, never "other node" for n2.
        assert_eq!(pv_node_ownership(&astra, "n1"), NodeOwnership::NotExclusive);
        assert_eq!(pv_node_ownership(&astra, "n2"), NodeOwnership::NotExclusive);
        assert_eq!(
            decide_volume(&astra, "n1"),
            VolumeDecision::Forged("pvc-1".to_owned()),
            "a PV the scheduler can place on other nodes must never be reclaimed"
        );
        let mut deleting = astra;
        deleting.metadata.deletion_timestamp = Some(now());
        deleting.metadata.finalizers = vec![PV_DELETION_FINALIZER.to_owned()];
        assert!(!matches!(
            decide_volume(&deleting, "n1"),
            VolumeDecision::Delete(_) | VolumeDecision::ReleaseFinalizer
        ));
        let mut retain = deleting;
        retain.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        assert_eq!(decide_volume(&retain, "n1"), VolumeDecision::Skip);

        // A hostname `NotIn [n1]` inside a term that also requires the label
        // absent never excludes n1 (n1 may lack the label).
        let absent_not_in = pv_with_terms(vec![NodeSelectorTerm {
            match_expressions: vec![
                node_req(LABEL_HOSTNAME, "DoesNotExist", &[]),
                node_req(LABEL_HOSTNAME, "NotIn", &["n1"]),
            ],
            match_fields: Vec::new(),
        }]);
        assert!(pv_node_affinity_matches(&absent_not_in, &no_labels, "n1"));
        assert_eq!(
            pv_node_ownership(&absent_not_in, "n1"),
            NodeOwnership::NotExclusive
        );

        // Every other operator that can admit another node keeps n1 shared.
        let other_ops = [
            node_req(LABEL_HOSTNAME, "Exists", &[]),
            node_req(LABEL_HOSTNAME, "NotIn", &["n1"]),
            node_req(LABEL_HOSTNAME, "Gt", &["0"]),
            node_req(LABEL_HOSTNAME, "Lt", &["9"]),
            node_req("example.com/rack", "DoesNotExist", &[]),
            node_req("example.com/rack", "NotIn", &["r1"]),
        ];
        for req in other_ops {
            let op = format!("{} {}", req.key, req.operator);
            let pv = pv_with_terms(vec![
                name_term.clone(),
                NodeSelectorTerm {
                    match_expressions: vec![req],
                    match_fields: Vec::new(),
                },
            ]);
            assert_eq!(
                pv_node_ownership(&pv, "n1"),
                NodeOwnership::NotExclusive,
                "{op}"
            );
        }

        // Truly unsatisfiable second terms (scheduler admits only n1) are
        // still discarded, so `metadata.name In [n1]` stays exclusive.
        let contradictory = [
            vec![
                node_req(LABEL_HOSTNAME, "In", &["a"]),
                node_req(LABEL_HOSTNAME, "In", &["b"]),
            ],
            vec![
                node_req(LABEL_HOSTNAME, "DoesNotExist", &[]),
                node_req(LABEL_HOSTNAME, "Exists", &[]),
            ],
            vec![
                node_req(LABEL_HOSTNAME, "DoesNotExist", &[]),
                node_req(LABEL_HOSTNAME, "In", &["n2"]),
            ],
        ];
        for exprs in contradictory {
            let pv = pv_with_terms(vec![
                name_term.clone(),
                NodeSelectorTerm {
                    match_expressions: exprs,
                    match_fields: Vec::new(),
                },
            ]);
            for (labels, node) in [
                (no_labels.clone(), "n2"),
                (
                    BTreeMap::from([(LABEL_HOSTNAME.to_owned(), "n2".to_owned())]),
                    "n2",
                ),
                (
                    BTreeMap::from([(LABEL_HOSTNAME.to_owned(), "a".to_owned())]),
                    "n2",
                ),
            ] {
                assert!(!pv_node_affinity_matches(&pv, &labels, node));
            }
            assert_eq!(pv_node_ownership(&pv, "n1"), NodeOwnership::ExclusiveLocal);
        }
    }

    fn claim_named(name: &str, uid: &str) -> PersistentVolumeClaim {
        let mut c = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        c.metadata.name = name.to_owned();
        c.metadata.uid = uid.to_owned();
        c
    }

    /// Astra R3 P1-1: an uncommitted record written by R2 (no
    /// `publishAttempted` field) may belong to a published `Retain` PV whose
    /// owner commit failed, so a `404` on upgrade recovery preserves its
    /// backing directory; a record carrying an explicit `publishAttempted:
    /// false` (R4+) is proven unpublished and rolls back cleanly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn legacy_record_without_publish_attempted_survives_404_explicit_false_rolls_back() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, p) = mock_provisioner(&tmp);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        let legacy_claim = claim_named("legacy", "1e9a0000-0000-0000-0000-000000000001");
        let fresh_claim = claim_named("fresh", "1e9a0000-0000-0000-0000-000000000002");
        let legacy_vol = volume_name_for(&legacy_claim).expect("vol name");
        let fresh_vol = volume_name_for(&fresh_claim).expect("vol name");
        for (claim, vol) in [(&legacy_claim, &legacy_vol), (&fresh_claim, &fresh_vol)] {
            let req = create_volume_request(vol, claim, &sc).expect("req");
            p.driver
                .create_volume(&req)
                .expect("create uncommitted vol");
        }
        let legacy_path = p.driver.volume(&legacy_vol).expect("legacy rec").path;
        let fresh_path = p.driver.volume(&fresh_vol).expect("fresh rec").path;
        std::fs::write(legacy_path.join("precious.txt"), b"r2-retain").expect("write");
        drop(p);

        let state_vols = tmp.path().join("csi-local/state/volumes");
        let fresh_json =
            std::fs::read_to_string(state_vols.join(format!("{fresh_vol}.json"))).expect("read");
        assert!(
            fresh_json.contains("\"publishAttempted\": false"),
            "R4+ records must persist an explicit publishAttempted=false: {fresh_json}"
        );
        // Rewrite the legacy record exactly as R2 persisted it: uncommitted,
        // no `pvUid`, and no `publishAttempted` field at all.
        let legacy_file = state_vols.join(format!("{legacy_vol}.json"));
        let mut doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&legacy_file).expect("read")).expect("json");
        let obj = doc.as_object_mut().expect("object");
        assert!(obj.remove("publishAttempted").is_some());
        assert_eq!(obj.get("uncommitted"), Some(&serde_json::Value::Bool(true)));
        std::fs::write(
            &legacy_file,
            serde_json::to_vec_pretty(&doc).expect("encode"),
        )
        .expect("write legacy record");

        // Upgrade restart: no PV exists for either record (GET -> 404).
        let mut p = Provisioner {
            client,
            ctx: RequestContext::new(provisioner_identity()),
            driver: test_driver(&tmp),
            node: "n1".to_owned(),
            retries: Retries::default(),
            csi_node_next_check: None,
        };
        let legacy_rec = p.driver.volume(&legacy_vol).expect("legacy reloaded");
        assert!(legacy_rec.uncommitted && legacy_rec.publish_attempted);
        let fresh_rec = p.driver.volume(&fresh_vol).expect("fresh reloaded");
        assert!(fresh_rec.uncommitted && !fresh_rec.publish_attempted);

        p.reconcile_uncommitted(&mut BTreeSet::new()).await;
        assert_eq!(
            std::fs::read(legacy_path.join("precious.txt")).expect("legacy data survives"),
            b"r2-retain"
        );
        assert!(p.driver.volume(&legacy_vol).is_some());
        assert!(
            p.driver.volume(&fresh_vol).is_none(),
            "explicit publishAttempted=false record must roll back on 404"
        );
        assert!(
            !fresh_path.exists(),
            "unpublished backing directory removed"
        );
        assert!(
            p.retries.next_due().is_none(),
            "preserved legacy volume must not arm a retry deadline"
        );
    }

    /// Astra R3 P1-5: a transient PV lookup error arms a retry deadline;
    /// when the next lookup returns `404` (or a mismatched PV) for a
    /// `publish_attempted` record, the data is preserved AND the expired
    /// deadline is cleared, so `sleep_until(next_due)` cannot wake
    /// immediately forever and hammer the API server.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn preserved_uncommitted_volume_clears_retry_deadline() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = mock_provisioner(&tmp);
        let mut sc = class("imm", DRIVER_NAME, false);
        sc.mount_options.clear();
        let claim = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&claim).expect("vol name");
        let req = create_volume_request(&vol_name, &claim, &sc).expect("req");
        p.driver.create_volume(&req).expect("create vol");
        p.driver
            .mark_volume_publish_attempted(&vol_name, &claim.metadata.uid)
            .expect("mark publish attempted");
        let data = p.driver.volume(&vol_name).expect("rec").path;
        std::fs::write(data.join("precious.txt"), b"keep").expect("write");
        let u_key = format!("uncommitted/{vol_name}");
        let pv_path = format!("/api/v1/persistentvolumes/{vol_name}");

        // 1. Transient lookup error: backoff deadline armed.
        client.inject_error(pv_path.clone(), ClientError::timeout("transient"));
        p.reconcile_uncommitted(&mut BTreeSet::new()).await;
        assert!(p.retries.due.contains_key(&u_key));
        // Let the deadline expire.
        p.retries
            .due
            .insert(u_key.clone(), (tokio::time::Instant::now(), RETRY_INITIAL));

        // 2. Next lookup returns 404: data preserved, deadline cleared.
        p.reconcile_uncommitted(&mut BTreeSet::new()).await;
        assert!(p.driver.volume(&vol_name).is_some());
        assert_eq!(
            std::fs::read(data.join("precious.txt")).expect("data"),
            b"keep"
        );
        assert!(
            p.retries.next_due().is_none(),
            "404-preserved volume must not leave an expired retry deadline"
        );

        // 3. Transient error again, then a mismatched PV (other claim UID).
        client.inject_error(pv_path, ClientError::timeout("transient"));
        p.reconcile_uncommitted(&mut BTreeSet::new()).await;
        assert!(p.retries.due.contains_key(&u_key));
        p.retries
            .due
            .insert(u_key.clone(), (tokio::time::Instant::now(), RETRY_INITIAL));
        let other = claim_named("other", "0e0e0000-0000-0000-0000-00000000000f");
        let mut mismatched = build_pv(
            &other,
            &sc,
            &Volume {
                volume_id: vol_name.clone(),
                ..Volume::default()
            },
            DRIVER_NAME,
            "n1",
        );
        mismatched.metadata.uid = "pv-other-claim".to_owned();
        client
            .create_typed(&p.ctx, &Kube::new(mismatched), &CreateOptions::default())
            .await
            .expect("seed mismatched pv");
        p.reconcile_uncommitted(&mut BTreeSet::new()).await;
        let rec = p.driver.volume(&vol_name).expect("preserved");
        assert!(rec.pv_uid.is_none());
        assert_eq!(
            std::fs::read(data.join("precious.txt")).expect("data"),
            b"keep"
        );
        assert!(
            p.retries.next_due().is_none(),
            "mismatched-PV-preserved volume must not leave an expired retry deadline"
        );
    }

    /// Astra R3 P1-4: the PV is built from the live `StorageClass`, so an
    /// edit made during allocation (here: `mountOptions` added, which
    /// `local.csi.rustkube.io` cannot honour at staging; and a
    /// `reclaimPolicy` change) is re-validated: no PV is published, the
    /// unpublished volume is rolled back, and the claim retries with backoff
    /// against the updated class.
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_storage_class_edit_during_allocation_rolls_back_without_publishing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = hook_provisioner(&tmp, false);
        let mut cached = class("imm", DRIVER_NAME, false);
        cached.mount_options.clear();
        let mut live = cached.clone();
        live.mount_options = vec!["noatime".to_owned()];
        client
            .create_typed(&p.ctx, &Kube::new(live.clone()), &CreateOptions::default())
            .await
            .expect("seed live sc with mountOptions");
        let claim = pvc("imm", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        let vol_name = volume_name_for(&claim).expect("vol name");
        client
            .create_typed(&p.ctx, &Kube::new(claim.clone()), &CreateOptions::default())
            .await
            .expect("seed pvc");
        let key = format!("pvc/{}/{}", claim.metadata.namespace, claim.metadata.name);
        let pv_absent = |client: HookClient, ctx: RequestContext| {
            let vol_name = vol_name.clone();
            async move {
                client
                    .get_typed::<PvObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        &vol_name,
                        &GetOptions::default(),
                    )
                    .await
                    .is_err()
            }
        };

        // Case 1: `mountOptions` added to the live class mid-allocation.
        Box::pin(p.provision(&claim, &cached, DRIVER_NAME, &vol_name)).await;
        assert!(
            pv_absent(client.clone(), p.ctx.clone()).await,
            "PV with unsupported mountOptions must NOT be published"
        );
        assert!(
            p.driver.volume(&vol_name).is_none(),
            "unpublished allocation must be rolled back"
        );
        assert!(!p.retries.ready(&key), "drift must retry with backoff");
        assert!(live_class_drift(&cached, &live, &claim, &vol_name).is_some());
        // Even if the cache caught up, the driver's own capability check
        // rejects the class rather than publishing an unmountable PV.
        assert!(
            live_class_drift(&live, &live, &claim, &vol_name)
                .is_some_and(|why| why.contains("mount_flags")),
        );

        // Case 2: `reclaimPolicy` changed mid-allocation (Retain -> Delete).
        p.retries.succeeded(&key);
        let mut live2 = cached.clone();
        live2.reclaim_policy = Some("Delete".to_owned());
        live2.metadata.resource_version.clear();
        client
            .update_typed(&p.ctx, &Kube::new(live2.clone()), &UpdateOptions::default())
            .await
            .expect("update live sc reclaim policy");
        Box::pin(p.provision(&claim, &cached, DRIVER_NAME, &vol_name)).await;
        assert!(pv_absent(client.clone(), p.ctx.clone()).await);
        assert!(p.driver.volume(&vol_name).is_none());

        // Retry against the updated class publishes a PV carrying it.
        p.retries.succeeded(&key);
        Box::pin(p.provision(&claim, &live2, DRIVER_NAME, &vol_name)).await;
        let pv = client
            .get_typed::<PvObj>(
                &p.ctx,
                NamespaceScope::Cluster,
                &vol_name,
                &GetOptions::default(),
            )
            .await
            .expect("PV published against the updated class")
            .0;
        assert_eq!(pv.spec.persistent_volume_reclaim_policy, "Delete");
        assert!(pv.spec.mount_options.is_empty());
        let rec = p.driver.volume(&vol_name).expect("committed volume");
        assert!(!rec.uncommitted && rec.pv_uid.as_deref() == Some(pv.metadata.uid.as_str()));
        assert!(p.retries.ready(&key));
    }

    /// Wave 5 multi-node WFFC regression: when a `WaitForFirstConsumer` PVC has
    /// `volume.kubernetes.io/selected-node` pointing to another worker, a
    /// non-selected worker's local CSI provisioner must silently skip the claim
    /// (zero `ProvisioningFailed` warning events, zero backing volume created,
    /// zero PV published) while preserving placement enforcement.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_selected_node_silently_skips_wffc_claim_without_warning_event() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = hook_provisioner(&tmp, false);
        // `hook_provisioner` runs as node `"n1"`; claim selects `"n2"`.
        let sc = class("wffc-retain", DRIVER_NAME, true);
        let claim = pvc(
            "wffc-retain",
            &[
                (ANN_STORAGE_PROVISIONER, DRIVER_NAME),
                (ANN_SELECTED_NODE, "n2"),
            ],
        );
        let vol_name = volume_name_for(&claim).expect("vol name");
        client
            .create_typed(&p.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("seed sc");
        client
            .create_typed(&p.ctx, &Kube::new(claim.clone()), &CreateOptions::default())
            .await
            .expect("seed pvc");

        Box::pin(p.pass(
            &[Arc::new(Kube::new(sc))],
            &[],
            &[Arc::new(Kube::new(claim))],
        ))
        .await;

        assert!(
            p.driver.volume(&vol_name).is_none(),
            "non-selected node must not allocate backing storage"
        );
        assert!(
            client
                .get_typed::<PvObj>(
                    &p.ctx,
                    NamespaceScope::Cluster,
                    &vol_name,
                    &GetOptions::default(),
                )
                .await
                .is_err(),
            "non-selected node must not publish a PV"
        );
        let events = client
            .list_typed::<Kube<Event>>(
                &p.ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                &rk_client_api::ListOptions::default(),
            )
            .await
            .expect("list events");
        assert!(
            events.items.is_empty(),
            "non-selected node must not emit ProvisioningFailed events: {:?}",
            events
                .items
                .iter()
                .map(|e| (&e.0.reason, &e.0.message))
                .collect::<Vec<_>>()
        );
    }

    /// External Storage Gap A (`any volume data source`): a volume populator
    /// creates a prime PVC, RustKube provisions & commits `(pv_uid, prime_uid)`,
    /// then the populator rebinds the exact same PV (`pv_uid`) to `target_uid`.
    /// When the target PVC is deleted and the PV becomes `Released`, reclaim
    /// must reconcile the rebound claim owner, delete the backing volume, and
    /// remove the PV — while still refusing a replacement PV with a different
    /// `pv_uid`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reclaim_deletes_populator_rebound_pv_and_refuses_replacement_pv_uid() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (client, mut p) = hook_provisioner(&tmp, false);
        let mut sc = class("imm-del", DRIVER_NAME, false);
        sc.reclaim_policy = Some("Delete".to_owned());
        sc.mount_options.clear();
        let mut prime = pvc("imm-del", &[(ANN_STORAGE_PROVISIONER, DRIVER_NAME)]);
        prime.metadata.name = "prime-target".to_owned();
        let prime_uid = prime.metadata.uid.clone();
        let vol_name = volume_name_for(&prime).expect("vol name");

        client
            .create_typed(&p.ctx, &Kube::new(sc.clone()), &CreateOptions::default())
            .await
            .expect("seed sc");
        client
            .create_typed(&p.ctx, &Kube::new(prime.clone()), &CreateOptions::default())
            .await
            .expect("seed prime pvc");
        Box::pin(p.provision(&prime, &sc, DRIVER_NAME, &vol_name)).await;

        let mut pv = client
            .get_typed::<PvObj>(
                &p.ctx,
                NamespaceScope::Cluster,
                &vol_name,
                &GetOptions::default(),
            )
            .await
            .expect("provisioned pv")
            .0;
        let orig_pv_uid = pv.metadata.uid.clone();
        let vol_path = p.driver.volume(&vol_name).expect("driver rec").path;
        std::fs::write(vol_path.join("hello.txt"), b"populated").expect("write");

        // Negative guard: a replacement PV with a DIFFERENT pv_uid must NOT
        // rebind or delete the backing volume.
        let mut replacement = pv.clone();
        replacement.metadata.uid = "replacement-pv-uid".to_owned();
        replacement.status.phase = "Released".to_owned();
        if let Some(cref) = replacement.spec.claim_ref.as_deref_mut() {
            cref.uid = "target-uid-2".to_owned();
            cref.name = "target-pvc".to_owned();
        }
        p.reconcile_rebound_pv_owner(&replacement)
            .await
            .expect("no-op for different pv uid");
        assert_eq!(
            p.driver.volume(&vol_name).and_then(|r| r.claim_uid),
            Some(prime_uid),
            "different pv_uid must not rebind claim owner"
        );

        // Populator rebinds the exact same PV (`orig_pv_uid`) to target PVC,
        // then target PVC is deleted so PV transitions to `Released`.
        if let Some(cref) = pv.spec.claim_ref.as_deref_mut() {
            cref.uid = "target-uid-2".to_owned();
            cref.name = "target-pvc".to_owned();
        }
        pv.status.phase = "Released".to_owned();
        pv.metadata.resource_version.clear();
        let pv = client
            .update_typed(&p.ctx, &Kube::new(pv), &UpdateOptions::default())
            .await
            .expect("update pv to rebound released")
            .0;
        assert_eq!(pv.metadata.uid, orig_pv_uid);

        Box::pin(p.reclaim(&pv)).await;

        assert!(
            p.driver.volume(&vol_name).is_none(),
            "driver volume must be deleted after populator rebind"
        );
        assert!(!vol_path.exists(), "backing directory must be removed");
        assert!(
            client
                .get_typed::<PvObj>(
                    &p.ctx,
                    NamespaceScope::Cluster,
                    &vol_name,
                    &GetOptions::default(),
                )
                .await
                .is_err(),
            "PV must be deleted from API server"
        );
    }
}
