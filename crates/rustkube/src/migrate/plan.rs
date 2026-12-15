//! Classification, validation and re-keying of a [`Source`] into the exact
//! keyspace a RustKube single-node store serves.
//!
//! * **CRDs first.** Every `CustomResourceDefinition` is decoded through the API
//!   server's own storage codec, defaulted, validated (`rk_crd::validation`) and
//!   compiled (`rk_crd::compile`) before any custom resource is looked at; a custom
//!   resource is only accepted for a CRD that compiled, under one of its declared
//!   versions, and when it validates against that version's structural schema.
//! * **Built-ins** are decoded with the served kind's own `ApiKind` storage codec
//!   (protobuf envelopes pass through byte-for-byte; JSON-stored objects —
//!   `--storage-media-type=application/json` or a bundle — are transcoded to the
//!   storage protobuf and decoded back), and their `metadata` must match the key.
//! * **Custom resources** move from upstream's `/registry/<group>/<plural>/…` to
//!   RustKube's isolated [`rk_crd::CR_STORAGE_ROOT`]; values (JSON) are unchanged.
//! * **Revisions** keep their order and spacing: RustKube revisions are fixed-width
//!   13-digit numbers starting above [`INITIAL_REVISION`], so a source whose
//!   revisions lie below it is shifted by exactly `INITIAL_REVISION`
//!   (`resourceVersion = 10^12 + source revision`); a source already in that range
//!   (another RustKube) keeps them verbatim. `uid`, labels, spec and status are the
//!   source bytes.
//! * Service ClusterIP / NodePort reservations are synthesized for every imported
//!   Service (owner token `<namespace>/<uid>`).
//! * **Bootstrap state.** A K3s / upstream source (or a RustKube one whose first
//!   boot never completed) gets the server-private bootstrap marker `in-progress`, so
//!   the first boot runs the full, idempotent bootstrap (creating RustKube's own roles
//!   next to the imported ones). A RustKube source that already carries a bootstrap
//!   marker past `in-progress` (`v3-complete`, …) keeps it — and its one-time RBAC
//!   migration markers ([`SERVER_MARKER_KEYS`]) — verbatim, so the server plans
//!   exactly what it would have planned on the source and never recreates default
//!   roles or bindings an administrator deleted (e.g. `system:basic-user`).
//! * `HorizontalPodAutoscaler`s keep their `autoscaling/v2` storage version (shared
//!   with upstream); an `autoscaling/v1` value is converted to it exactly like
//!   upstream's v1 conversion (see [`super::hpa`]).
//!
//! Keys that are not portable are **skipped** with a reason (Events and other
//! lease-bound keys, allocator state, server-owned `default/kubernetes`, the exact
//! etcd health probe key, built-in resources this build does not serve, K3s
//! bootstrap data, server-managed local `APIService`s); anything else that cannot
//! be imported faithfully is a **reject**. A remote or user-owned `APIService`
//! (its `spec.service`, `caBundle` and `uid`) is imported (RC16FA-06), unless it is
//! bound to an etcd lease: then it is a mandatory reject.

use std::collections::BTreeMap;

use bytes::Bytes;
use rk_api_meta::ObjectMeta;
use rk_apiserver::ApiKind;
use rk_apiserver::aggregation::EXTENSION_AUTH_MANAGED_KEYS;
use rk_apiserver::aggregation::imported_trust::{
    self, IMPORTED_INSECURE_PREFIX, ImportedInsecureApiService,
};
use rk_apiserver::alloc::{owner_token, reservation_keys};
use rk_apiserver::kind::types::{
    APIService, CSIDriver, CSINode, CSIStorageCapacity, CertificateSigningRequest, ClusterRole,
    ClusterRoleBinding, ClusterTrustBundle, ConfigMap, ControllerRevision, CronJob,
    CustomResourceDefinition, DaemonSet, Deployment, DeviceClass, DeviceTaintRule, EndpointSlice,
    Endpoints, Event, EventV1, FlowSchema, HorizontalPodAutoscaler, HorizontalPodAutoscalerV2,
    IPAddress, Ingress, IngressClass, Job, Lease, LimitRange, MutatingAdmissionPolicy,
    MutatingAdmissionPolicyBinding, MutatingWebhookConfiguration, Namespace, NetworkPolicy, Node,
    PersistentVolume, PersistentVolumeClaim, Pod, PodCertificateRequest, PodDisruptionBudget,
    PodTemplate, PriorityClass, PriorityLevelConfiguration, ReplicaSet, ReplicationController,
    ResourceClaim, ResourceClaimTemplate, ResourceQuota, ResourceSlice, Role, RoleBinding,
    RuntimeClass, Secret, Service, ServiceAccount, ServiceCIDR, StatefulSet, StorageClass,
    StorageVersionMigration, ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
    ValidatingWebhookConfiguration, VolumeAttachment, VolumeAttributesClass,
};
use rk_apiserver::registry::{self, ResourceDef, ResourceId};
use rk_crd::compile::{CompiledCrd, compile_crd};
use rk_csi_local::local_path::{
    EXPORTED_LOCAL_PV_ANNOTATION, ExportedLocalPv, restore_exported_pv, verify_exported_marker,
};
use rk_store_api::{INITIAL_REVISION, KvEntry, MAX_REVISION, Revision};
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::Value;

use super::adopted_pv::{ADOPTED_PV_PREFIX, AdoptedPvRecord, is_adopted_local_path};
use super::import_baseline::{self, BASELINE_COMPLETE_KEY, BASELINE_FORMAT, BASELINE_PREFIX};
use super::source::{Source, SourceKv};

/// `rustkube_server_single::authz::KEY_BOOTSTRAP_MARKER` (pinned by a test).
pub const BOOTSTRAP_MARKER_KEY: &[u8] = b"/registry/rustkube.internal/single-node-bootstrap";
/// `rustkube_server_single::authz::MARKER_IN_PROGRESS` (pinned by a test).
pub const BOOTSTRAP_MARKER_IN_PROGRESS: &[u8] = b"in-progress";

/// The server-private one-shot markers a RustKube source carries over verbatim: the
/// bootstrap marker ([`BOOTSTRAP_MARKER_KEY`]) and every one-time RBAC migration
/// marker (`rustkube_server_single::authz::{KEY_RBAC_MIGRATION_MARKER,
/// KEY_KUBELET_CLIENT_RBAC_MIGRATION, KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER,
/// KEY_DRA_PDB_RBAC_MIGRATED, KEY_LOCAL_CSI_RBAC_MARKER}`,
/// `node_role::KEY_NODE_ROLE_MIGRATION_MARKER`; pinned by a test). Each records
/// a grant applied once; dropping it would re-apply the grant on first boot.
pub const SERVER_MARKER_KEYS: [&[u8]; 7] = [
    BOOTSTRAP_MARKER_KEY,
    b"/registry/rustkube.internal/single-node-rbac-migration",
    b"/registry/rustkube.internal/single-node-kubelet-client-rbac-migration",
    b"/registry/rustkube.internal/single-node-bootstrap-rbac-migration",
    b"/registry/rustkube.internal/single-node-node-role-migration",
    b"/registry/rustkube.internal/single-node-dra-pdb-rbac",
    b"/registry/rustkube.internal/single-node-local-csi-provisioner-rbac",
];

/// The exact key of the API server's etcd health probe (`<prefix>/health`).
pub const HEALTH_PROBE_KEY: &str = "/registry/health";

/// Upstream keys of the server-owned `default/kubernetes` objects.
const SERVER_OWNED: [&str; 3] = [
    "/registry/services/specs/default/kubernetes",
    "/registry/services/endpoints/default/kubernetes",
    "/registry/endpointslices/default/kubernetes",
];

/// One skipped or rejected key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The source key (or bundle item).
    pub key: String,
    /// Why.
    pub reason: String,
    /// When `true`, `--skip-rejects` cannot override this reject.
    pub mandatory: bool,
}

/// One `ClusterTrustBundle` converted from `certificates.k8s.io/v1beta1` to
/// `certificates.k8s.io/v1` during import planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvertedClusterTrustBundle {
    /// The source key (`/registry/clustertrustbundles/<name>`).
    pub key: String,
    /// `metadata.name`.
    pub name: String,
    /// `spec.signerName` (empty when the bundle is not tied to a signer).
    pub signer_name: String,
    /// Source storage version (`certificates.k8s.io/v1beta1`).
    pub from_version: String,
}

/// One PersistentVolume that fails the D-7b / R1 B3 local-path adoption
/// precheck guard (e.g. `persistentVolumeReclaimPolicy != Retain`, or a
/// classless `spec.local`/`spec.hostPath` PV that the adoption path cannot
/// serve).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PvAdoptionIssue {
    /// PV name (`metadata.name`).
    pub name: String,
    /// `spec.storageClassName`, or `"<none>"` when unset.
    pub storage_class: String,
    /// `spec.persistentVolumeReclaimPolicy`, or `"<unset>"` when empty.
    pub reclaim_policy: String,
    /// Volume source form (`"hostPath"`, `"local"`, `"csi"`, or `"<none>"`).
    pub source_form: String,
    /// Host path (or `"<none>"` if absent).
    pub path: String,
    /// Actionable failure reason.
    pub reason: String,
}

/// F-077: a restored exported PV whose directory lives on another node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingExportedPv {
    /// PV name.
    pub name: String,
    /// Node named by the marker (and the PV's hostname node affinity).
    pub node: String,
    /// Data directory named by the marker, on `node`.
    pub path: String,
}

/// A K3s `helm.cattle.io` `HelmChart` / `HelmChartConfig` object: imported, but
/// nothing processes it after cutover (RustKube runs no Helm controller), so the
/// release keeps running and upgrades must go through `helm` directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelmChartItem {
    /// `HelmChart` or `HelmChartConfig`.
    pub kind: String,
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `spec.chart` (empty for a `HelmChartConfig`).
    pub chart: String,
    /// `spec.version` (may be empty).
    pub version: String,
    /// `spec.repo` (may be empty).
    pub repo: String,
}

/// The API group of K3s's Helm controller objects.
pub const HELM_CATTLE_GROUP: &str = "helm.cattle.io";

/// What the planner did, per category.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Live keys read from the source.
    pub source_keys: u64,
    /// Imported objects per resource (`configmaps`, `widgets.example.com`, …).
    pub resources: BTreeMap<String, u64>,
    /// Imported CustomResourceDefinition names.
    pub crds: Vec<String>,
    /// Imported built-in objects (CRDs included).
    pub builtin_objects: u64,
    /// Imported custom resources.
    pub custom_resources: u64,
    /// Synthesized Service IP / port reservations.
    pub reservations: u64,
    /// Protobuf values copied byte-for-byte.
    pub passthrough: u64,
    /// JSON values transcoded to the storage protobuf.
    pub transcoded: u64,
    /// `ClusterTrustBundle`s converted from `certificates.k8s.io/v1beta1` to
    /// `certificates.k8s.io/v1`.
    pub converted_cluster_trust_bundles: Vec<ConvertedClusterTrustBundle>,
    /// CustomResourceDefinitions converted from upstream's
    /// `apiextensions.k8s.io/v1beta1` storage version to `v1` (F-329; see
    /// [`super::crd_v1beta1`]).
    pub converted_crds: Vec<String>,
    /// Not portable (with reasons).
    pub skipped: Vec<Item>,
    /// Not importable faithfully (with reasons).
    pub rejects: Vec<Item>,
    /// PersistentVolumes failing the local-path adoption precheck guard
    /// (sorted by PV name).
    pub pv_adoption_issues: Vec<PvAdoptionIssue>,
    /// F-036: PVs carrying a verified `rustkube.io/exported-local-pv` marker,
    /// restored to their `local.csi.rustkube.io` CSI form (sorted).
    pub restored_exported_pvs: Vec<String>,
    /// F-077: the subset of [`Report::restored_exported_pvs`] whose directory
    /// this import did NOT check, because the marker names a node other than
    /// the importing one (`--node-name`; every exported PV without it). Their
    /// node's `local.csi.rustkube.io` verifies them at mount instead: it
    /// serves the volume only from its own Ready record for that id at that
    /// path, else `NOT_FOUND` / `FAILED_PRECONDITION` (sorted by name).
    pub exported_pvs_pending_node_verification: Vec<PendingExportedPv>,
    /// Imported K3s `HelmChart` / `HelmChartConfig` objects (cutover warning only;
    /// sorted by namespace/name).
    pub helm_charts: Vec<HelmChartItem>,
    /// Added to every source revision.
    pub revision_offset: u64,
    /// The bootstrap marker payload written (`in-progress`, or a RustKube source's
    /// own completed marker, preserved).
    pub bootstrap_marker: String,
    /// Server-private markers carried over verbatim from a RustKube source.
    pub preserved_markers: Vec<String>,
    /// RC16FA-07: legacy ServiceAccount token Secrets (`<ns>/<name>`) whose
    /// source-signed `token` was cleared for RustKube to reissue
    /// (`--reissue-legacy-sa-tokens`; sorted).
    pub reissued_legacy_sa_tokens: Vec<String>,
    /// RC16FA-11: adopted local-path PVs whose adoption record this import
    /// writes ([`super::adopted_pv`]; sorted).
    pub adopted_pv_records: Vec<String>,
    /// ROLLBACK-RBAC-RESIDUE: import baseline records this import writes
    /// ([`super::import_baseline`]).
    pub import_baseline_records: u64,
    /// MIGRATE-METRICS-APISERVICE: imported `insecureSkipTLSVerify: true`
    /// APIServices whose import record this import writes, so the aggregator
    /// still dials them ([`imported_trust`]; sorted). Each needs
    /// [`imported_trust::REMEDY`].
    pub imported_insecure_api_services: Vec<String>,
    /// MIGRATE-METRICS-APISERVICE: the source API server's own trust keys
    /// ([`EXTENSION_AUTH_MANAGED_KEYS`]) this import dropped from a non-RustKube
    /// source's `kube-system/extension-apiserver-authentication` (sorted). Its
    /// import baseline keeps the original for the rollback export.
    pub dropped_source_trust_keys: Vec<String>,
}

/// The planned keyspace.
#[derive(Debug)]
pub struct Plan {
    /// Entries in strictly ascending key order.
    pub entries: Vec<KvEntry>,
    /// Store head revision.
    pub head_rev: u64,
    /// Store compaction floor (`0` = never compacted).
    pub compacted_rev: u64,
    /// The source's own head revision.
    pub source_head_rev: u64,
    /// Category counts, skips and rejects.
    pub report: Report,
}

/// A compiled CRD (or the reason it was rejected), by `(group, plural)`.
type Crds = BTreeMap<(String, String), Result<CompiledCrd, String>>;

/// Reservation key → (owner token, create, mod).
type Reservations = BTreeMap<String, (String, Revision, Revision)>;

fn storage_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// RC16FA-06-D: why `a`'s name, group or version could never be registered, if so:
/// rk-apiserver's `APIService` validation (`aggregation::validation`, upstream
/// kube-aggregator's) — a path-segment name, a DNS-1123 subdomain group (empty only
/// for the legacy core `v1.`) and a DNS-1035 label version. A registration with such
/// a name is never skipped as server-managed: the server could not re-create it.
fn invalid_registration(a: &APIService) -> Option<String> {
    use rk_api_meta::validation::{
        is_dns1035_label, is_dns1123_subdomain, validate_path_segment_name,
    };
    let mut why = validate_path_segment_name(&a.metadata.name, false);
    if a.spec.group.is_empty() {
        if a.spec.version != "v1" {
            why.push("only v1 may have an empty group (the legacy core group)".to_owned());
        }
    } else {
        why.extend(is_dns1123_subdomain(&a.spec.group));
    }
    why.extend(is_dns1035_label(&a.spec.version));
    (!why.is_empty()).then(|| why.join("; "))
}

/// Every `apiregistration.k8s.io` storage key ([`Planner::api_service`]).
const APIREGISTRATION_PREFIX: &[u8] = b"/registry/apiregistration.k8s.io/";

/// Why `key` is not portable, if it is not.
fn static_skip(key: &str) -> Option<&'static str> {
    // RC16FA-06: `/registry/apiregistration.k8s.io/` is NOT skipped wholesale:
    // only server-managed local registrations are (see `Planner::api_service`); a
    // remote APIService (spec.service, caBundle) is user data.
    const RULES: [(&str, &str); 5] = [
        (
            "/registry/rustkube.internal/",
            "server-private RustKube state (re-seeded on import)",
        ),
        (
            "/registry/masterleases/",
            "apiserver endpoint lease (re-created by the server)",
        ),
        (
            "/registry/ranges/",
            "IP / port allocator state (rebuilt from the imported Services)",
        ),
        ("/registry/events/", "Events are TTL-bound and not migrated"),
        (
            "/registry/events.k8s.io/",
            "Events are TTL-bound and not migrated",
        ),
    ];
    if !key.starts_with("/registry/") {
        return Some("not a Kubernetes API object key (e.g. K3s bootstrap data)");
    }
    // Exactly the probe key: `/registry/healthcare.gcp.upbound.io/…` is a real
    // custom resource.
    if key == HEALTH_PROBE_KEY {
        return Some("etcd health probe key");
    }
    if SERVER_OWNED.contains(&key) {
        return Some("server-owned `default/kubernetes` object (re-created by the server)");
    }
    RULES
        .iter()
        .find(|(p, _)| key.starts_with(p))
        .map(|&(_, r)| r)
}

/// The built-in resource of an upstream key (longest prefix).
pub(crate) fn builtin_def(key: &str) -> Option<&'static ResourceDef> {
    registry::ALL
        .iter()
        .copied()
        .filter(|d| key.starts_with(d.prefix))
        .max_by_key(|d| d.prefix.len())
}

/// Splits the part of a key after its resource prefix into `(namespace, name)`.
pub(crate) fn split_rest(rest: &str, namespaced: bool) -> Result<(&str, &str), String> {
    let parts = if namespaced {
        rest.split_once('/')
    } else {
        Some(("", rest))
    };
    match parts {
        Some((ns, name))
            if !name.is_empty() && !name.contains('/') && (namespaced != ns.is_empty()) =>
        {
            Ok((ns, name))
        }
        _ => Err(format!("malformed object key suffix `{rest}`")),
    }
}

/// A decoded built-in value: the bytes to store and the object's metadata.
pub(crate) struct Decoded {
    pub(crate) value: Vec<u8>,
    pub(crate) meta: ObjectMeta,
    pub(crate) transcoded: bool,
    pub(crate) converted_ctb: Option<super::ctb::ConvertedBundle>,
}

pub(crate) fn decode_typed<K: ApiKind>(raw: &[u8]) -> Result<(K, Decoded), String> {
    let opts = storage_opts();
    if raw.starts_with(b"k8s\0") {
        let obj =
            K::decode_from_storage(raw, &opts).map_err(|e| format!("protobuf decode: {e}"))?;
        let meta = obj.meta().clone();
        return Ok((
            obj,
            Decoded {
                value: raw.to_vec(),
                meta,
                transcoded: false,
                converted_ctb: None,
            },
        ));
    }
    if raw.starts_with(b"k8s:enc:") {
        return Err(
            "encrypted at rest (`k8s:enc:`): decrypt the source (or migrate with its keys) first"
                .to_owned(),
        );
    }
    if raw.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err("value is neither a Kubernetes protobuf envelope nor JSON".to_owned());
    }
    let mut warnings = Vec::new();
    let mut obj: K =
        rk_wire::decode_json(raw, &opts, &mut warnings).map_err(|e| format!("JSON decode: {e}"))?;
    let tm = obj.type_meta_mut();
    let want = K::DEF.api_version();
    if !tm.api_version.is_empty() && (tm.api_version != want || tm.kind != K::DEF.kind) {
        return Err(format!(
            "stored as {} {}, but RustKube stores {} as {want} {}",
            tm.api_version,
            tm.kind,
            K::DEF.resource,
            K::DEF.kind
        ));
    }
    obj.meta_mut().resource_version.clear();
    obj.stamp_type_meta();
    let mut out = Vec::with_capacity(raw.len());
    obj.encode_for_storage(&mut out)
        .map_err(|e| format!("protobuf encode: {e}"))?;
    let back = K::decode_from_storage(&out, &opts)
        .map_err(|e| format!("transcoded value does not decode: {e}"))?;
    let meta = back.meta().clone();
    Ok((
        back,
        Decoded {
            value: out,
            meta,
            transcoded: true,
            converted_ctb: None,
        },
    ))
}

/// An HPA value in RustKube's `autoscaling/v2` storage form; see [`super::hpa`].
fn decode_hpa(raw: &[u8]) -> Result<Decoded, String> {
    use super::hpa::StoredHpa;
    match super::hpa::stored_version(raw) {
        StoredHpa::V2 => decode_typed::<HorizontalPodAutoscalerV2>(raw).map(|(_, d)| d),
        // `decode_typed` keeps a protobuf value verbatim: rewrite it as v2 (the v1
        // kind's storage codec converts).
        StoredHpa::V1Protobuf => {
            let opts = storage_opts();
            let mut v1: HorizontalPodAutoscaler = rk_wire::decode_protobuf(raw, &opts)
                .map_err(|e| format!("autoscaling/v1 protobuf decode: {e}"))?;
            let mut value = Vec::with_capacity(raw.len());
            v1.encode_for_storage(&mut value)
                .map_err(|e| format!("protobuf encode: {e}"))?;
            let back = HorizontalPodAutoscalerV2::decode_from_storage(&value, &opts)
                .map_err(|e| format!("transcoded value does not decode: {e}"))?;
            Ok(Decoded {
                value,
                meta: back.meta().clone(),
                transcoded: true,
                converted_ctb: None,
            })
        }
        // v1 JSON: the v1 kind's storage codec writes v2.
        StoredHpa::Other => decode_typed::<HorizontalPodAutoscaler>(raw).map(|(_, d)| d),
    }
}

/// Decodes a built-in value with the served kind's own storage codec.
pub(crate) fn decode_builtin(id: ResourceId, raw: &[u8]) -> Result<Decoded, String> {
    macro_rules! go {
        ($t:ty) => {
            decode_typed::<$t>(raw).map(|(_, d)| d)
        };
    }
    match id {
        ResourceId::Pods => go!(Pod),
        ResourceId::Services => go!(Service),
        ResourceId::Endpoints => go!(Endpoints),
        ResourceId::ConfigMaps => go!(ConfigMap),
        ResourceId::Secrets => go!(Secret),
        ResourceId::ServiceAccounts => go!(ServiceAccount),
        ResourceId::Namespaces => go!(Namespace),
        ResourceId::Nodes => go!(Node),
        ResourceId::PersistentVolumes => go!(PersistentVolume),
        ResourceId::PersistentVolumeClaims => go!(PersistentVolumeClaim),
        ResourceId::Events => go!(Event),
        ResourceId::LimitRanges => go!(LimitRange),
        ResourceId::ResourceQuotas => go!(ResourceQuota),
        ResourceId::ReplicationControllers => go!(ReplicationController),
        ResourceId::PodTemplates => go!(PodTemplate),
        ResourceId::Deployments => go!(Deployment),
        ResourceId::ReplicaSets => go!(ReplicaSet),
        ResourceId::DaemonSets => go!(DaemonSet),
        ResourceId::StatefulSets => go!(StatefulSet),
        ResourceId::ControllerRevisions => go!(ControllerRevision),
        ResourceId::Leases => go!(Lease),
        ResourceId::EndpointSlices => go!(EndpointSlice),
        ResourceId::EventsV1 => go!(EventV1),
        ResourceId::Roles => go!(Role),
        ResourceId::RoleBindings => go!(RoleBinding),
        ResourceId::ClusterRoles => go!(ClusterRole),
        ResourceId::ClusterRoleBindings => go!(ClusterRoleBinding),
        ResourceId::Ingresses => go!(Ingress),
        ResourceId::NetworkPolicies => go!(NetworkPolicy),
        ResourceId::IngressClasses => go!(IngressClass),
        ResourceId::IpAddresses => go!(IPAddress),
        ResourceId::ServiceCidrs => go!(ServiceCIDR),
        ResourceId::PodDisruptionBudgets => go!(PodDisruptionBudget),
        // Both served versions share one storage prefix (and `builtin_def` picks
        // either on the tie): route by the stored value, not the key.
        ResourceId::HorizontalPodAutoscalers | ResourceId::HorizontalPodAutoscalersV2 => {
            decode_hpa(raw)
        }
        ResourceId::PriorityClasses => go!(PriorityClass),
        ResourceId::CertificateSigningRequests => go!(CertificateSigningRequest),
        ResourceId::ClusterTrustBundles => match super::ctb::v1beta1_as_v1_storage(raw)? {
            Some((v1, value, info)) => Ok(Decoded {
                value,
                meta: v1.metadata,
                transcoded: true,
                converted_ctb: Some(info),
            }),
            None => go!(ClusterTrustBundle),
        },
        ResourceId::PodCertificateRequests => go!(PodCertificateRequest),
        ResourceId::Jobs => go!(Job),
        ResourceId::StorageClasses => go!(StorageClass),
        ResourceId::CsiDrivers => go!(CSIDriver),
        ResourceId::CsiNodes => go!(CSINode),
        ResourceId::CsiStorageCapacities => go!(CSIStorageCapacity),
        ResourceId::VolumeAttachments => go!(VolumeAttachment),
        ResourceId::VolumeAttributesClasses => go!(VolumeAttributesClass),
        ResourceId::RuntimeClasses => go!(RuntimeClass),
        ResourceId::MutatingWebhookConfigurations => go!(MutatingWebhookConfiguration),
        ResourceId::ValidatingWebhookConfigurations => go!(ValidatingWebhookConfiguration),
        ResourceId::ValidatingAdmissionPolicies => go!(ValidatingAdmissionPolicy),
        ResourceId::ValidatingAdmissionPolicyBindings => go!(ValidatingAdmissionPolicyBinding),
        ResourceId::MutatingAdmissionPolicies => go!(MutatingAdmissionPolicy),
        ResourceId::MutatingAdmissionPolicyBindings => go!(MutatingAdmissionPolicyBinding),
        ResourceId::CustomResourceDefinitions => go!(CustomResourceDefinition),
        ResourceId::ApiServices => go!(APIService),
        ResourceId::DeviceClasses => go!(DeviceClass),
        ResourceId::ResourceClaims => go!(ResourceClaim),
        ResourceId::ResourceClaimTemplates => go!(ResourceClaimTemplate),
        ResourceId::ResourceSlices => go!(ResourceSlice),
        ResourceId::DeviceTaintRules => go!(DeviceTaintRule),
        ResourceId::StorageVersionMigrations => go!(StorageVersionMigration),
        ResourceId::FlowSchemas => go!(FlowSchema),
        ResourceId::PriorityLevelConfigurations => go!(PriorityLevelConfiguration),
        ResourceId::CronJobs => go!(CronJob),
    }
}

fn valid_clean_abs_pv_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\0') {
        return false;
    }
    let p = std::path::Path::new(raw);
    p.is_absolute()
        && p.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
}

const LOCAL_PATH_PROVISIONER: &str = "rancher.io/local-path";
const PROVISIONED_BY_ANNOTATION: &str = "pv.kubernetes.io/provisioned-by";
const LOCAL_CSI_DRIVER: &str = "local.csi.rustkube.io";
const CTX_ORIGIN: &str = "local.csi.rustkube.io/origin";
const CTX_PATH: &str = "local.csi.rustkube.io/path";

fn check_host_or_local_pv(
    name: String,
    storage_class: String,
    reclaim_policy: String,
    is_retain: bool,
    is_local_path: bool,
    source_form: &str,
    raw_path: &str,
) -> Option<PvAdoptionIssue> {
    if is_local_path {
        if !valid_clean_abs_pv_path(raw_path) {
            return Some(PvAdoptionIssue {
                name,
                storage_class,
                reclaim_policy,
                source_form: source_form.to_owned(),
                path: if raw_path.is_empty() {
                    "<none>".to_owned()
                } else {
                    raw_path.to_owned()
                },
                reason: format!(
                    "spec.{source_form}.path {raw_path:?} is not a clean absolute path"
                ),
            });
        }
        if !is_retain {
            return Some(PvAdoptionIssue {
                name,
                storage_class,
                reclaim_policy: reclaim_policy.clone(),
                source_form: source_form.to_owned(),
                path: raw_path.to_owned(),
                reason: format!(
                    "reclaimPolicy is {reclaim_policy} (must be Retain before cutover so the \
                     source K3s local-path-provisioner cannot delete the directory RustKube \
                     serves; patch the source PV to Retain while bound)"
                ),
            });
        }
        return None;
    }
    let path = if raw_path.is_empty() {
        "<none>".to_owned()
    } else {
        raw_path.to_owned()
    };
    let reason = if is_retain {
        format!(
            "not adoptable by {LOCAL_CSI_DRIVER}: spec.{source_form} PV has no \
             storageClassName=local-path and no {PROVISIONED_BY_ANNOTATION}=\
             {LOCAL_PATH_PROVISIONER} annotation"
        )
    } else {
        format!(
            "not adoptable by {LOCAL_CSI_DRIVER}: spec.{source_form} PV has no \
             storageClassName=local-path and no {PROVISIONED_BY_ANNOTATION}=\
             {LOCAL_PATH_PROVISIONER} annotation, and reclaimPolicy is {reclaim_policy} \
             (must be Retain)"
        )
    };
    Some(PvAdoptionIssue {
        name,
        storage_class,
        reclaim_policy,
        source_form: source_form.to_owned(),
        path,
        reason,
    })
}

/// F-036 verdict on a `rustkube.io/exported-local-pv` marker.
enum MarkerCheck {
    /// No marker: the plain D-7b rules apply.
    Absent,
    /// Verified, and either the directory exists here (the marker names
    /// this node) or it is another node's to verify (F-077): restored on
    /// import.
    Restorable,
    /// Present but not acceptable (reason).
    Refused(String),
}

/// F-036: a marker is accepted only when it matches the PV spec (node
/// affinity, path, uid, `Retain`; see [`verify_exported_marker`]).
///
/// F-077: the directory is checked only when the marker names `local_node`
/// (the node this import runs on): there it must exist as a real directory
/// (not a symlink). Another node's directory cannot be seen from here, so
/// such a PV is neither accepted as verified nor refused: it is restored and
/// reported pending, and its node's `local.csi.rustkube.io` verifies it at
/// mount (see [`Report::exported_pvs_pending_node_verification`]).
fn check_exported_marker(
    pv: &PersistentVolume,
    source_form: &str,
    local_node: Option<&str>,
) -> MarkerCheck {
    match verify_exported_marker(pv) {
        Ok(None) => MarkerCheck::Absent,
        Err(why) => MarkerCheck::Refused(format!(
            "{EXPORTED_LOCAL_PV_ANNOTATION} marker refused: {why}"
        )),
        Ok(Some(e)) if local_node != Some(e.node.as_str()) => MarkerCheck::Restorable,
        Ok(Some(e)) => {
            let here = std::fs::symlink_metadata(&e.path).is_ok_and(|m| m.is_dir());
            if here {
                MarkerCheck::Restorable
            } else {
                MarkerCheck::Refused(format!(
                    "exported RustKube volume directory {} (spec.{source_form}, node {}) does \
                     not exist as a directory on this node; import where the data lives, \
                     or drop --node-name to leave it to that node's check",
                    e.path, e.node
                ))
            }
        }
    }
}

/// F-036: the storage bytes of `pv` restored to its `local.csi.rustkube.io`
/// CSI form (marker dropped), with its verified marker, when it passed the
/// guard with one; `None` for every other PV (stored unchanged).
fn restore_exported(pv: &PersistentVolume) -> Result<Option<(Vec<u8>, ExportedLocalPv)>, String> {
    let src = &pv.spec.persistent_volume_source;
    if src.csi.is_some() || (src.local.is_none() && src.host_path.is_none()) {
        return Ok(None);
    }
    let Ok(Some(marker)) = verify_exported_marker(pv) else {
        return Ok(None);
    };
    let mut out = restore_exported_pv(pv, LOCAL_CSI_DRIVER)
        .map_err(|e| format!("restoring exported PV: {}", e.message()))?;
    out.metadata.resource_version.clear();
    out.stamp_type_meta();
    let mut buf = Vec::new();
    out.encode_for_storage(&mut buf)
        .map_err(|e| format!("restored PV protobuf encode: {e}"))?;
    Ok(Some((buf, marker)))
}

/// Evaluates one `PersistentVolume` against the D-7b / R1 B3 local-path
/// adoption guard:
///
/// - A `rancher.io/local-path` (`storageClassName: local-path` or
///   `pv.kubernetes.io/provisioned-by: rancher.io/local-path`) PV with
///   `spec.hostPath` or `spec.local` passes only when
///   `spec.persistentVolumeReclaimPolicy == "Retain"` and its path is a clean
///   absolute path. Otherwise it fails so a snapshot taken before patching
///   source K3s PVs to `Retain` is flagged explicitly.
/// - A `spec.local` or `spec.hostPath` PV WITHOUT `storageClassName: local-path`
///   and WITHOUT `pv.kubernetes.io/provisioned-by: rancher.io/local-path`
///   (e.g., a classless `spec.local` PV with `Retain`) is NEVER silently
///   dropped: it is reported with its own reason because the built-in
///   `local.csi.rustkube.io` adoption path cannot serve it. The one exception
///   (F-036) is a PV carrying a `rustkube.io/exported-local-pv` marker that
///   matches its spec and whose directory exists here: the import restores
///   it to its `local.csi.rustkube.io` CSI form. A mismatching marker, or a
///   missing directory when the marker names `local_node`, is reported like
///   any other issue; a marker naming another node (or any node when
///   `local_node` is `None`) is left to that node's driver (F-077).
/// - A migrated `spec.csi` PV for `local.csi.rustkube.io` carrying
///   `local.csi.rustkube.io/origin = "local-path"` must also have `Retain`.
#[must_use]
pub fn check_pv_adoption_guard(
    pv: &PersistentVolume,
    local_node: Option<&str>,
) -> Option<PvAdoptionIssue> {
    let name = pv.metadata.name.clone();
    let storage_class = if pv.spec.storage_class_name.is_empty() {
        "<none>".to_owned()
    } else {
        pv.spec.storage_class_name.clone()
    };
    let reclaim_policy = if pv.spec.persistent_volume_reclaim_policy.is_empty() {
        "<unset>".to_owned()
    } else {
        pv.spec.persistent_volume_reclaim_policy.clone()
    };
    let is_retain = pv.spec.persistent_volume_reclaim_policy == "Retain";
    let provisioned_by = pv
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(PROVISIONED_BY_ANNOTATION))
        .map(String::as_str);
    let is_local_path = provisioned_by == Some(LOCAL_PATH_PROVISIONER)
        || pv.spec.storage_class_name == "local-path";
    let src = &pv.spec.persistent_volume_source;

    if let Some(csi) = src.csi.as_deref() {
        let is_adopted_csi = csi.driver == LOCAL_CSI_DRIVER
            && csi
                .volume_attributes
                .as_ref()
                .and_then(|a| a.get(CTX_ORIGIN))
                .map(String::as_str)
                == Some("local-path");
        if is_adopted_csi && !is_retain {
            let path = csi
                .volume_attributes
                .as_ref()
                .and_then(|a| a.get(CTX_PATH))
                .cloned()
                .unwrap_or_else(|| "<none>".to_owned());
            return Some(PvAdoptionIssue {
                name,
                storage_class,
                reclaim_policy: reclaim_policy.clone(),
                source_form: "csi".to_owned(),
                path,
                reason: format!(
                    "reclaimPolicy is {reclaim_policy} (must be Retain before cutover so the \
                     source K3s local-path-provisioner cannot delete the directory RustKube serves)"
                ),
            });
        }
        return None;
    }

    let host_or_local = src
        .host_path
        .as_deref()
        .map(|h| ("hostPath", h.path.as_str()))
        .or_else(|| src.local.as_deref().map(|l| ("local", l.path.as_str())));

    match host_or_local {
        // F-036: an export marker is checked first, whatever the class (RustKube's
        // own default class is also named `local-path`).
        Some((source_form, raw_path)) => match check_exported_marker(pv, source_form, local_node) {
            MarkerCheck::Absent => check_host_or_local_pv(
                name,
                storage_class,
                reclaim_policy,
                is_retain,
                is_local_path,
                source_form,
                raw_path,
            ),
            MarkerCheck::Restorable => None,
            MarkerCheck::Refused(reason) => Some(PvAdoptionIssue {
                name,
                storage_class,
                reclaim_policy,
                source_form: source_form.to_owned(),
                path: if raw_path.is_empty() {
                    "<none>".to_owned()
                } else {
                    raw_path.to_owned()
                },
                reason,
            }),
        },
        None if is_local_path => Some(PvAdoptionIssue {
            name,
            storage_class,
            reclaim_policy,
            source_form: "<none>".to_owned(),
            path: "<none>".to_owned(),
            reason: "local-path PV has neither spec.hostPath nor spec.local source".to_owned(),
        }),
        None => None,
    }
}

pub(crate) fn check_meta(meta: &ObjectMeta, ns: &str, name: &str) -> Result<(), String> {
    if meta.name != name || meta.namespace != ns {
        return Err(format!(
            "metadata `{}/{}` does not match its key `{ns}/{name}`",
            meta.namespace, meta.name
        ));
    }
    if meta.uid.is_empty() {
        return Err("missing metadata.uid".to_owned());
    }
    Ok(())
}

/// MIGRATE-METRICS-APISERVICE: `value` (a stored
/// `kube-system/extension-apiserver-authentication`) without the source API
/// server's own trust ([`EXTENSION_AUTH_MANAGED_KEYS`]), and the keys dropped.
/// Every RustKube voter publishes the union of the stored and its own trust
/// (as upstream's `ClusterAuthenticationTrustController` does), so a K3s
/// request-header or client CA left here would stay trusted by every
/// aggregated API server after cutover. Other keys are kept.
fn strip_source_trust(value: &[u8]) -> Result<(Vec<u8>, Vec<String>), String> {
    let (mut cm, _) = decode_typed::<ConfigMap>(value)?;
    let mut dropped = Vec::new();
    if let Some(data) = cm.data.as_mut() {
        data.retain(|k, _| {
            let managed = EXTENSION_AUTH_MANAGED_KEYS.contains(&k.as_str());
            if managed {
                dropped.push(k.clone());
            }
            !managed
        });
    }
    cm.metadata.resource_version.clear();
    cm.stamp_type_meta();
    let mut buf = Vec::with_capacity(value.len());
    cm.encode_for_storage(&mut buf)
        .map_err(|e| format!("protobuf encode: {e}"))?;
    Ok((buf, dropped))
}

/// Maps source revisions into RustKube's fixed-width revision space.
fn map_revs(kv: &SourceKv, offset: u64) -> Result<(Revision, Revision, u64), String> {
    let (Some(c), Some(m)) = (
        kv.create_rev.checked_add(offset),
        kv.mod_rev.checked_add(offset),
    ) else {
        return Err("revision out of range".to_owned());
    };
    if c <= INITIAL_REVISION || c > m || m > MAX_REVISION {
        return Err(format!(
            "revisions create={} mod={} cannot be mapped into RustKube's revision space",
            kv.create_rev, kv.mod_rev
        ));
    }
    Ok((Revision(c), Revision(m), kv.version.max(1)))
}

fn entry(key: Vec<u8>, value: Vec<u8>, c: Revision, m: Revision, version: u64) -> KvEntry {
    KvEntry {
        key: Bytes::from(key),
        value: Bytes::from(value),
        create_rev: c,
        mod_rev: m,
        version,
    }
}

struct Planner {
    offset: u64,
    crds: Crds,
    reservations: Reservations,
    /// Server-private markers of a RustKube source, by key.
    markers: BTreeMap<Vec<u8>, SourceKv>,
    entries: Vec<KvEntry>,
    report: Report,
    /// F-077: the node this import runs on (`--node-name`).
    local_node: Option<String>,
    /// RC16FA-07: clear source-signed legacy ServiceAccount tokens for
    /// reissue instead of refusing them.
    reissue_legacy_sa_tokens: bool,
    /// RC16FA-11: the source's own adoption records by PV name (a RustKube
    /// source carries them; see [`super::adopted_pv`]).
    source_adopted: BTreeMap<String, SourceKv>,
    /// RC16FA-11: the source is a RustKube store (it has server markers or
    /// adoption records): its adopted PVs keep the records it carries, and
    /// none is minted from a PV it may have changed since its own import.
    rustkube_source: bool,
    /// ROLLBACK-RBAC-RESIDUE: the source's own import baseline records by
    /// record key, and its complete marker (a RustKube source carries them).
    source_baseline: BTreeMap<Vec<u8>, SourceKv>,
    source_baseline_complete: Option<SourceKv>,
    /// MIGRATE-METRICS-APISERVICE: the source's own imported-insecure records
    /// by APIService name (a RustKube source carries them).
    source_imported_insecure: BTreeMap<String, SourceKv>,
    /// MIGRATE-METRICS-APISERVICE: every imported APIService the import
    /// records, with its revisions; written once the source kind is known
    /// ([`Planner::record_imported_insecure`]).
    insecure_api_services: Vec<(ImportedInsecureApiService, (Revision, Revision, u64))>,
}

impl Planner {
    fn skip(&mut self, key: &str, reason: impl Into<String>) {
        self.report.skipped.push(Item {
            key: key.to_owned(),
            reason: reason.into(),
            mandatory: false,
        });
    }

    fn reject_mandatory(&mut self, key: &str, reason: impl Into<String>) {
        self.report.rejects.push(Item {
            key: key.to_owned(),
            reason: reason.into(),
            mandatory: true,
        });
    }

    fn reject(&mut self, key: &str, reason: impl Into<String>) {
        self.report.rejects.push(Item {
            key: key.to_owned(),
            reason: reason.into(),
            mandatory: false,
        });
    }

    fn count(&mut self, resource: String) {
        *self.report.resources.entry(resource).or_insert(0) += 1;
    }

    /// Imports a CRD (or records its reject). F-329: every failure here is a
    /// mandatory reject (A2-R8-1), through a successful compile and insert: a value
    /// that cannot be read as a CRD (whatever its form: upstream's `v1beta1` JSON,
    /// `v1` JSON or protobuf, a bundle item; empty, damaged or undecodable), a
    /// legacy non-pruning CRD, a bad name or key, missing metadata, divergent
    /// accepted names (a pending rename included), a validation or compile
    /// failure. Skipping one would silently drop the CRD and every object of it,
    /// so `--skip-rejects` never publishes a target without a rejected CRD.
    fn crd(&mut self, kv: &SourceKv, key: &str) {
        let name = key.strip_prefix(rk_crd::CRD_PREFIX).unwrap_or_default();
        let (plural, group) = name.split_once('.').unwrap_or((name, ""));
        let gp = (group.to_owned(), plural.to_owned());
        let r = self.crd_inner(kv, name);
        self.crds.insert(
            gp,
            r.clone()
                .map_err(|e| format!("its CustomResourceDefinition `{name}` was rejected: {e}")),
        );
        if let Err(e) = r {
            self.reject_mandatory(key, e);
        }
    }

    fn crd_inner(&mut self, kv: &SourceKv, name: &str) -> Result<CompiledCrd, String> {
        let (c, m, v) = map_revs(kv, self.offset)?;
        let converted = super::crd_v1beta1::v1beta1_to_v1(&kv.value)
            .map_err(|e| format!("cannot convert from upstream storage: {e}"))?;
        let raw = converted.as_ref().map_or(kv.value.as_slice(), |c| &c.json);
        let (mut crd, d) = decode_typed::<CustomResourceDefinition>(raw)?;
        super::crd_v1beta1::encoded_v1_has_no_repeated_members(&crd)?;
        // Whatever the source form (v1beta1, v1 JSON or protobuf, bundle).
        if crd.spec.preserve_unknown_fields {
            return Err(super::crd_v1beta1::PRESERVE_UNKNOWN_FIELDS_REASON.to_owned());
        }
        // F-329-A2-R5-1/R6-1: the definition's identity by rk-crd's own rules (`metadata.name` = `<plural>.<group>`, a DNS-1035
        // plural, a dotted DNS-1123 group) and the key naming exactly it.
        let errs = rk_crd::validation::validate_identity(&crd);
        if !errs.is_empty() {
            return Err(format!("invalid CustomResourceDefinition name: {errs}"));
        }
        if crd.metadata.name != name {
            return Err(format!(
                "metadata.name `{}` does not match its key name `{name}`",
                crd.metadata.name
            ));
        }
        check_meta(&d.meta, "", name)?;
        // RC16FA-04-T/U/V: the bundle reader's accepted-names check.
        let (spec, accepted) = (&crd.spec.names, &crd.status.accepted_names);
        let mismatch = super::bundle::accepted_names_mismatch(
            &super::bundle::CrdNames {
                kind: spec.kind.clone(),
                plural: spec.plural.clone(),
                list_kind: spec.list_kind.clone(),
                other_set: false,
            },
            &super::bundle::CrdNames {
                kind: accepted.kind.clone(),
                plural: accepted.plural.clone(),
                list_kind: accepted.list_kind.clone(),
                other_set: !accepted.singular.is_empty()
                    || !accepted.short_names.is_empty()
                    || !accepted.categories.is_empty(),
            },
        );
        if let Some(e) = mismatch {
            return Err(e);
        }
        rk_crd::validation::set_defaults(&mut crd);
        let errs = rk_crd::validation::validate_crd(&crd);
        if !errs.is_empty() {
            return Err(format!("invalid CustomResourceDefinition: {errs}"));
        }
        let compiled = compile_crd(&crd).map_err(|e| format!("does not compile: {e}"))?;
        if compiled.group != crd.spec.group || compiled.spec_plural != crd.spec.names.plural {
            return Err("compiled names differ from spec".to_owned());
        }
        self.note_value(d.transcoded);
        self.entries.push(entry(kv.key.clone(), d.value, c, m, v));
        if converted.is_some() {
            self.report.converted_crds.push(name.to_owned());
        }
        self.report.crds.push(name.to_owned());
        self.report.builtin_objects += 1;
        self.count("customresourcedefinitions.apiextensions.k8s.io".to_owned());
        Ok(compiled)
    }

    fn note_value(&mut self, transcoded: bool) {
        if transcoded {
            self.report.transcoded += 1;
        } else {
            self.report.passthrough += 1;
        }
    }

    fn builtin(&mut self, kv: &SourceKv, key: &str, def: &ResourceDef) -> Result<(), String> {
        let rest = key.get(def.prefix.len()..).unwrap_or_default();
        let (ns, name) = split_rest(rest, def.namespaced)?;
        let (c, m, v) = map_revs(kv, self.offset)?;
        let mut d = if def.id == ResourceId::PersistentVolumes {
            let (pv, mut d) = decode_typed::<PersistentVolume>(&kv.value)?;
            check_meta(&d.meta, ns, name)?;
            let local_node = self.local_node.as_deref();
            if let Some(issue) = check_pv_adoption_guard(&pv, local_node) {
                self.report.pv_adoption_issues.push(issue);
            } else if let Some((value, marker)) = restore_exported(&pv)? {
                d.value = value;
                d.transcoded = true;
                self.report.restored_exported_pvs.push(name.to_owned());
                if local_node != Some(marker.node.as_str()) {
                    self.report
                        .exported_pvs_pending_node_verification
                        .push(PendingExportedPv {
                            name: name.to_owned(),
                            node: marker.node,
                            path: marker.path,
                        });
                }
            } else if is_adopted_local_path(&pv) {
                self.record_adopted(&pv, &d.value, (c, m, v));
            }
            d
        } else if def.id == ResourceId::Secrets {
            let (mut sec, mut d) = decode_typed::<Secret>(&kv.value)?;
            check_meta(&d.meta, ns, name)?;
            // RC16FA-07-A: stored in the API server's canonical form, so no
            // `stringData` can bring a cleared token back on read.
            let mut rewrite = normalize_secret(&mut sec);
            if self.reissue_legacy_sa_tokens && legacy_sa_token(&sec) {
                if let Some(data) = sec.data.as_mut() {
                    data.remove(LEGACY_TOKEN_KEY);
                }
                rewrite = true;
                self.report
                    .reissued_legacy_sa_tokens
                    .push(format!("{ns}/{name}"));
            }
            if rewrite {
                sec.metadata.resource_version.clear();
                sec.stamp_type_meta();
                let mut buf = Vec::with_capacity(d.value.len());
                sec.encode_for_storage(&mut buf)
                    .map_err(|e| format!("protobuf encode: {e}"))?;
                d.value = buf;
                d.transcoded = true;
            }
            d
        } else {
            let d = decode_builtin(def.id, &kv.value)?;
            check_meta(&d.meta, ns, name)?;
            d
        };
        let original = self.drop_source_trust(def.id, key, &mut d)?;
        if def.id == ResourceId::Services {
            self.reserve(&d.value, c, m)?;
        }
        if let Some(info) = d.converted_ctb {
            self.report
                .converted_cluster_trust_bundles
                .push(ConvertedClusterTrustBundle {
                    key: key.to_owned(),
                    name: info.name,
                    signer_name: info.signer_name,
                    from_version: info.from_version,
                });
        }
        self.note_value(d.transcoded);
        if import_baseline::is_baselined(def.id, key) {
            // The source's own bytes: a rollback export restores them.
            self.record_baseline(key, original.as_deref().unwrap_or(&d.value), (c, m, v));
        }
        self.entries.push(entry(kv.key.clone(), d.value, c, m, v));
        self.report.builtin_objects += 1;
        let res = if def.group.is_empty() {
            def.resource.to_owned()
        } else {
            format!("{}.{}", def.resource, def.group)
        };
        self.count(res);
        Ok(())
    }

    /// MIGRATE-METRICS-APISERVICE: drops a non-RustKube source's own trust
    /// keys from `kube-system/extension-apiserver-authentication` (decoded as
    /// `d`; see [`strip_source_trust`]). Returns the original value, for the
    /// import baseline, when it did.
    fn drop_source_trust(
        &mut self,
        id: ResourceId,
        key: &str,
        d: &mut Decoded,
    ) -> Result<Option<Vec<u8>>, String> {
        if id != ResourceId::ConfigMaps
            || key != import_baseline::EXTENSION_AUTH_KEY
            || self.rustkube_source
        {
            return Ok(None);
        }
        let (value, dropped) = strip_source_trust(&d.value)?;
        self.report.dropped_source_trust_keys = dropped;
        d.transcoded = true;
        Ok(Some(core::mem::replace(&mut d.value, value)))
    }

    /// RC16FA-11: writes the adoption record of the adopted local-path PV
    /// `pv` (stored as `value` at `revs`) in this import, next to the PV. A
    /// RustKube source's own record is carried verbatim instead (it holds the
    /// original K3s object); a RustKube source without one leaves the PV
    /// unrecorded, so its export refuses rather than trust a PV that may have
    /// changed since its first import.
    fn record_adopted(
        &mut self,
        pv: &PersistentVolume,
        value: &[u8],
        revs: (Revision, Revision, u64),
    ) {
        let name = &pv.metadata.name;
        let (key, value, (c, m, v)) = if self.rustkube_source {
            let Some(kv) = self.source_adopted.get(name) else {
                return;
            };
            let revs = map_revs(kv, self.offset).unwrap_or(revs);
            (kv.key.clone(), kv.value.clone(), revs)
        } else {
            let rec = AdoptedPvRecord::new(pv, value);
            (rec.key(), rec.to_json(), revs)
        };
        self.entries.push(entry(key, value, c, m, v));
        self.report.adopted_pv_records.push(name.clone());
    }

    /// ROLLBACK-RBAC-RESIDUE: writes the import baseline record of the
    /// object stored at `key` (as `value`, at `revs`) next to it. A RustKube
    /// source carries the record it holds (its own import's original) and
    /// mints none: an object it created or changed since is window state.
    fn record_baseline(&mut self, key: &str, value: &[u8], revs: (Revision, Revision, u64)) {
        let Some(rec) = import_baseline::record_key(key) else {
            return;
        };
        let e = if self.rustkube_source {
            let Some(kv) = self.source_baseline.get(rec.as_bytes()) else {
                return;
            };
            let (c, m, v) = map_revs(kv, self.offset).unwrap_or(revs);
            entry(kv.key.clone(), kv.value.clone(), c, m, v)
        } else {
            let (c, m, v) = revs;
            entry(rec.into_bytes(), value.to_vec(), c, m, v)
        };
        self.entries.push(e);
        self.report.import_baseline_records += 1;
    }

    /// MIGRATE-METRICS-APISERVICE: writes the import record of every imported
    /// `insecureSkipTLSVerify: true` APIService next to it, in this import's
    /// checkpoint ([`imported_trust`]). A RustKube source carries the record it
    /// holds and mints none: an APIService it registered or changed since its
    /// own import keeps its server's policy.
    fn record_imported_insecure(&mut self) {
        for (rec, (c, m, v)) in core::mem::take(&mut self.insecure_api_services) {
            if self.rustkube_source {
                let Some(kv) = self.source_imported_insecure.get(&rec.name) else {
                    continue;
                };
                let (c, m, v) = map_revs(kv, self.offset).unwrap_or((c, m, v));
                self.entries
                    .push(entry(kv.key.clone(), kv.value.clone(), c, m, v));
                // Preserve the original bytes, but never report a stale or
                // unreadable record as allowing a replacement registration.
                if ImportedInsecureApiService::parse(&kv.key, &kv.value).as_ref() != Ok(&rec) {
                    continue;
                }
            } else {
                self.entries.push(entry(rec.key(), rec.to_json(), c, m, v));
            }
            self.report.imported_insecure_api_services.push(rec.name);
        }
    }

    /// Records the ClusterIP / NodePort reservations of an imported Service.
    fn reserve(&mut self, value: &[u8], c: Revision, m: Revision) -> Result<(), String> {
        let svc = <Service as ApiKind>::decode_from_storage(value, &storage_opts())
            .map_err(|e| format!("protobuf decode: {e}"))?;
        let owner = owner_token(&svc);
        let keys = reservation_keys(&svc);
        if let Some((k, (o, _, _))) = keys
            .iter()
            .find_map(|k| self.reservations.get(k).map(|v| (k, v)))
        {
            return Err(format!("`{k}` is already held by Service `{o}`"));
        }
        for k in keys {
            self.reservations.insert(k, (owner.clone(), c, m));
        }
        Ok(())
    }

    fn custom(&mut self, kv: &SourceKv, key: &str) -> Option<Result<(), String>> {
        let rest = key.strip_prefix("/registry/")?;
        // A RustKube source (etcd shim) already uses the isolated root.
        let rest = rest.strip_prefix("crds/").unwrap_or(rest);
        let mut it = rest.splitn(3, '/');
        let (group, plural, tail) = (it.next()?, it.next()?, it.next()?);
        let crd = match self.crds.get(&(group.to_owned(), plural.to_owned()))? {
            Ok(c) => c.clone(),
            Err(e) => return Some(Err(e.clone())),
        };
        Some(self.custom_inner(kv, &crd, tail))
    }

    fn custom_inner(&mut self, kv: &SourceKv, crd: &CompiledCrd, tail: &str) -> Result<(), String> {
        let (ns, name) = split_rest(tail, crd.namespaced)?;
        let (c, m, v) = map_revs(kv, self.offset)?;
        let obj: Value = serde_json::from_slice(&kv.value)
            .map_err(|e| format!("custom resources must be stored as JSON: {e}"))?;
        let av = obj
            .get("apiVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let kind = obj.get("kind").and_then(Value::as_str).unwrap_or_default();
        let (g, ver) = av.rsplit_once('/').unwrap_or(("", av));
        let version = crd
            .version(ver)
            .filter(|_| g == crd.group)
            .ok_or_else(|| format!("apiVersion `{av}` is not a version of `{}`", crd.name))?;
        if kind != crd.names.kind {
            return Err(format!("kind `{kind}` is not `{}`", crd.names.kind));
        }
        let meta = obj.get("metadata");
        let s = |f: &str| {
            meta.and_then(|m| m.get(f))
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        if s("name") != name || s("namespace") != ns {
            return Err(format!(
                "metadata `{}/{}` does not match its key `{ns}/{name}`",
                s("namespace"),
                s("name")
            ));
        }
        if s("uid").is_empty() {
            return Err("missing metadata.uid".to_owned());
        }
        let doc = version
            .schema
            .decode_and_prune(&kv.value, rk_schema::FieldValidation::Ignore)
            .map_err(|e| format!("does not decode against the `{ver}` schema: {e}"))?;
        let errs = version.schema.validate(&doc.doc);
        if !errs.is_empty() {
            let detail: Vec<String> = errs.iter().map(ToString::to_string).collect();
            return Err(format!(
                "fails `{}/{ver}` schema validation: {}",
                crd.name,
                detail.join("; ")
            ));
        }
        let mut new_key = rk_crd::storage_prefix(&crd.group, &crd.spec_plural);
        new_key.push_str(tail);
        self.report.passthrough += 1;
        self.entries
            .push(entry(new_key.into_bytes(), kv.value.clone(), c, m, v));
        self.report.custom_resources += 1;
        self.count(format!("{}.{}", crd.spec_plural, crd.group));
        if crd.group == HELM_CATTLE_GROUP && matches!(kind, "HelmChart" | "HelmChartConfig") {
            let spec = |f: &str| {
                obj.get("spec")
                    .and_then(|sp| sp.get(f))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            self.report.helm_charts.push(HelmChartItem {
                kind: kind.to_owned(),
                namespace: ns.to_owned(),
                name: name.to_owned(),
                chart: spec("chart"),
                version: spec("version"),
                repo: spec("repo"),
            });
        }
        Ok(())
    }

    /// RC16FA-06-A / RC16FA-06-C: a key under `/registry/apiregistration.k8s.io/`,
    /// handled before the UTF-8 reject, static skips and the lease/TTL skip. The
    /// exporter's narrow predicate, inbound: only an automanaged local registration
    /// whose stored name is its key's is skipped (the server re-creates it), whatever
    /// its lease. A malformed key (not UTF-8, not `apiservices/<name>`), a value that
    /// does not decode, a name that does not match its key and a name, group or
    /// version that could never be registered (RC16FA-06-D) are mandatory rejects.
    /// RC16FA-06: an unleased remote or user-owned registration is imported with its
    /// uid, `spec.service` backend and `caBundle`; one bound to an etcd lease is a
    /// mandatory reject (never imported as permanent, never dropped), and so is one
    /// the API server's codecs refuse.
    fn api_service(&mut self, kv: &SourceKv) {
        let key = String::from_utf8_lossy(&kv.key);
        let name = core::str::from_utf8(&kv.key)
            .ok()
            .and_then(|k| k.strip_prefix(registry::APISERVICES.prefix))
            .filter(|n| !n.is_empty() && !n.contains('/'));
        let Some(name) = name else {
            self.reject_mandatory(
                &key,
                "malformed APIService key (not UTF-8, or not \
                 /registry/apiregistration.k8s.io/apiservices/<name>): a registration is never \
                 dropped",
            );
            return;
        };
        let a = match decode_typed::<APIService>(&kv.value) {
            Ok((a, _)) => a,
            Err(e) => return self.reject_mandatory(&key, format!("APIService: {e}")),
        };
        if a.metadata.name != name {
            self.reject_mandatory(
                &key,
                format!(
                    "APIService stored as `{}` under the key of `{name}`",
                    a.metadata.name
                ),
            );
        } else if let Some(why) = invalid_registration(&a) {
            self.reject_mandatory(
                &key,
                format!(
                    "APIService `{name}` has an invalid name, group or version ({why}): a \
                     registration is never dropped"
                ),
            );
        } else if super::export::is_server_managed_api_service(&a) {
            self.skip(
                &key,
                "server-managed local APIService (automanaged; re-registered by the server)",
            );
        } else if kv.lease != 0 {
            self.reject_mandatory(
                &key,
                format!(
                    "remote or user-owned APIService bound to etcd lease {}: a lease-bound \
                     registration is neither imported as permanent nor dropped; re-register it \
                     on the target after the import",
                    kv.lease
                ),
            );
        } else if let Err(e) = self.builtin(kv, &key, &registry::APISERVICES) {
            self.reject_mandatory(&key, format!("APIService: {e}"));
        } else if imported_trust::qualifies(&a)
            && a.spec.ca_bundle.as_ref().is_none_or(Vec::is_empty)
        {
            // MIGRATE-METRICS-APISERVICE: upstream dials it without
            // verification; the record keeps that for exactly this object.
            if let Ok(revs) = map_revs(kv, self.offset) {
                self.insecure_api_services
                    .push((ImportedInsecureApiService::new(&a), revs));
            }
        }
    }

    fn other(&mut self, kv: &SourceKv, key: &str) {
        if let Some(def) = builtin_def(key) {
            // RC16FA-07-A: classified as the API server would serve it
            // (`stringData` merged over `data`).
            let legacy = (def.id == ResourceId::Secrets)
                .then(|| decode_typed::<Secret>(&kv.value).ok())
                .flatten()
                .map(|(mut sec, _)| {
                    normalize_secret(&mut sec);
                    sec
                })
                .filter(legacy_sa_token)
                .map(|sec| sec.immutable == Some(true));
            if let Some(immutable) = legacy {
                // RC16FA-07: never dropped by --skip-rejects either.
                if !self.reissue_legacy_sa_tokens {
                    self.reject_mandatory(key, LEGACY_TOKEN_REASON);
                    return;
                }
                // RC16FA-07-A: the token controller can never refill an
                // immutable Secret, so clearing it would import an unusable one.
                if immutable {
                    self.reject_mandatory(key, IMMUTABLE_LEGACY_TOKEN_REASON);
                    return;
                }
            }
            if let Err(e) = self.builtin(kv, key, def) {
                self.reject(key, e);
            }
            return;
        }
        match self.custom(kv, key) {
            Some(Ok(())) => {}
            Some(Err(e)) => self.reject(key, e),
            None => match unserved_upstream(key) {
                Some(seg) => self.skip(
                    key,
                    format!("built-in resource `{seg}` is not served by this RustKube build"),
                ),
                None => self.reject(
                    key,
                    "no served resource or imported CustomResourceDefinition owns this key",
                ),
            },
        }
    }
}

/// `type` of a legacy ServiceAccount token Secret.
const LEGACY_TOKEN_TYPE: &str = "kubernetes.io/service-account-token";
/// Its `data` key holding the source-signed JWT.
const LEGACY_TOKEN_KEY: &str = "token";
/// RC16FA-07: why a populated legacy token Secret is refused by default.
const LEGACY_TOKEN_REASON: &str = "legacy ServiceAccount token Secret with a populated `token`: it \
is signed by the source cluster's ServiceAccount key, which RustKube does not trust, so every \
consumer of these bytes would get 401 Unauthorized after cutover. Pass \
--reissue-legacy-sa-tokens to clear the token so RustKube's token controller signs a new one \
(then roll every consumer: re-read the Secret or restart pods using it as an env var)";

/// RC16FA-07-A: why an immutable populated legacy token Secret is refused
/// even with `--reissue-legacy-sa-tokens`.
const IMMUTABLE_LEGACY_TOKEN_REASON: &str = "immutable legacy ServiceAccount token Secret with a \
populated `token`: --reissue-legacy-sa-tokens cannot clear it, because RustKube's token controller \
can never write a new token into an immutable Secret. On the source cluster, replace it with a \
mutable Secret (delete and recreate it without `immutable: true`, or under a new name), roll every \
consumer to the replacement, then take the snapshot again";

/// RC16FA-07-A: folds `stringData` into `data` with the API server's
/// precedence (a `stringData` key wins, as on every write and read: upstream
/// `core/v1` conversion) and drops it. Returns whether `sec` changed.
fn normalize_secret(sec: &mut Secret) -> bool {
    let Some(strings) = sec.string_data.take() else {
        return false;
    };
    let data = sec.data.get_or_insert_with(BTreeMap::new);
    for (k, v) in strings {
        data.insert(k, Some(v.into_bytes()));
    }
    true
}

/// A `kubernetes.io/service-account-token` Secret carrying a token.
fn legacy_sa_token(sec: &Secret) -> bool {
    sec.type_ == LEGACY_TOKEN_TYPE
        && sec
            .data
            .as_ref()
            .and_then(|d| d.get(LEGACY_TOKEN_KEY))
            .and_then(Option::as_ref)
            .is_some_and(|t| !t.is_empty())
}

/// Why an encrypted (`k8s:enc:<provider>:v1:<key>:`) source value is a
/// mandatory reject, naming its envelope (never its payload).
fn encrypted_source_reason(value: &[u8]) -> String {
    let head = value.get(..value.len().min(96)).unwrap_or_default();
    let label: String = head
        .split(|&b| b == b':')
        .take(5)
        .map(|seg| {
            seg.iter()
                .map(|&b| {
                    if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
                        char::from(b)
                    } else {
                        '?'
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(":");
    format!(
        "encrypted at rest (`{label}`): import cannot decrypt the source's envelopes and never \
         drops them (--skip-rejects does not apply); decrypt the source first (K3s: \
         `k3s secrets-encrypt disable`, then `k3s secrets-encrypt reencrypt`) and take a new \
         snapshot. The target's own KMS is set with --kms-key-file / --kms-config / --kms-socket"
    )
}

/// The first key segment when it names an upstream built-in resource or group.
fn unserved_upstream(key: &str) -> Option<&str> {
    let seg = key.strip_prefix("/registry/")?.split('/').next()?;
    rk_crd::reserved::UPSTREAM
        .iter()
        .any(|b| b.plural == seg || (!b.group.is_empty() && b.group == seg))
        .then_some(seg)
}

/// Plans the import of `src` without knowing which node it runs on: every
/// exported RustKube volume is left to its node's check (F-077).
#[must_use]
pub fn plan(src: &Source) -> Plan {
    plan_on_node(src, None)
}

/// Plans the import of `src` on `local_node` (`--node-name`): an exported
/// RustKube volume pinned to `local_node` must exist here as a directory;
/// one pinned elsewhere is restored pending its node's check (F-077).
#[must_use]
pub fn plan_on_node(src: &Source, local_node: Option<&str>) -> Plan {
    plan_with(src, local_node, false)
}

/// [`plan_on_node`]; with `reissue_legacy_sa_tokens` a populated legacy
/// ServiceAccount token Secret is imported with its `token` cleared (for
/// RustKube's token controller to reissue) instead of being a mandatory
/// reject (RC16FA-07).
#[must_use]
pub fn plan_with(src: &Source, local_node: Option<&str>, reissue_legacy_sa_tokens: bool) -> Plan {
    let offset = if !src.kvs.is_empty() && src.kvs.iter().all(|kv| kv.create_rev > INITIAL_REVISION)
    {
        0
    } else {
        INITIAL_REVISION
    };
    let mut p = Planner {
        offset,
        crds: Crds::new(),
        reservations: Reservations::new(),
        markers: BTreeMap::new(),
        entries: Vec::with_capacity(src.kvs.len() + 1),
        local_node: local_node.map(str::to_owned),
        reissue_legacy_sa_tokens,
        source_adopted: BTreeMap::new(),
        rustkube_source: false,
        source_baseline: BTreeMap::new(),
        source_baseline_complete: None,
        source_imported_insecure: BTreeMap::new(),
        insecure_api_services: Vec::new(),
        report: Report {
            source_keys: u64::try_from(src.kvs.len()).unwrap_or(u64::MAX),
            revision_offset: offset,
            ..Report::default()
        },
    };
    for r in &src.rejects {
        if r.mandatory {
            p.reject_mandatory(&r.key, r.reason.clone());
        } else {
            p.reject(&r.key, r.reason.clone());
        }
    }
    let mut kvs: Vec<&SourceKv> = src.kvs.iter().collect();
    kvs.sort_by(|a, b| a.key.cmp(&b.key));
    let mut rest = Vec::with_capacity(kvs.len());
    for kv in kvs {
        // DRA storage-prefix gate runs FIRST in pass 1 — before UTF-8, markers,
        // static_skip, lease/TTL, CRDs, and built-ins — so leased,
        // invalid-UTF-8-suffix, or unserved DRA keys always fail closed
        // (mandatory exit 6).
        if super::dra::has_dra_storage_prefix(&kv.key) {
            let key = String::from_utf8_lossy(&kv.key);
            p.reject_mandatory(&key, super::dra::reject_reason(&key));
            continue;
        }
        // RC16FA-06-C: next to the DRA gate, so a leased, undecodable or malformed
        // APIService key is never skipped or ordinarily rejected.
        if kv.key.starts_with(APIREGISTRATION_PREFIX) {
            p.api_service(kv);
            continue;
        }
        // F-329: likewise for CRDs. A CRD key with a malformed (non-UTF-8) name
        // or an unexpected lease is a mandatory reject: rejecting it ordinarily
        // or skipping it would drop the CRD and all of its objects unread, and
        // a leased CRD is never imported as a permanent one.
        if kv.key.starts_with(rk_crd::CRD_PREFIX.as_bytes()) {
            match core::str::from_utf8(&kv.key) {
                Err(_) => p.reject_mandatory(
                    &String::from_utf8_lossy(&kv.key),
                    "CustomResourceDefinition key is not UTF-8 (a malformed name): the \
                     definition and all of its objects cannot be imported",
                ),
                Ok(key) if kv.lease != 0 => p.reject_mandatory(
                    key,
                    "CustomResourceDefinition bound to an etcd lease (TTL): upstream never \
                     leases a definition, and RustKube does not import it as a permanent one",
                ),
                Ok(key) => p.crd(kv, key),
            }
            continue;
        }
        let Ok(key) = core::str::from_utf8(&kv.key) else {
            p.reject(&String::from_utf8_lossy(&kv.key), "key is not UTF-8");
            continue;
        };
        if SERVER_MARKER_KEYS.contains(&kv.key.as_slice()) {
            p.markers.insert(kv.key.clone(), kv.clone());
        } else if let Some(name) = key.strip_prefix(ADOPTED_PV_PREFIX) {
            p.source_adopted.insert(name.to_owned(), kv.clone());
        } else if key == BASELINE_COMPLETE_KEY {
            p.source_baseline_complete = Some(kv.clone());
        } else if key.starts_with(BASELINE_PREFIX) {
            p.source_baseline.insert(kv.key.clone(), kv.clone());
        } else if let Some(name) = key.strip_prefix(IMPORTED_INSECURE_PREFIX) {
            p.source_imported_insecure
                .insert(name.to_owned(), kv.clone());
        } else if let Some(reason) = static_skip(key) {
            p.skip(key, reason);
        } else if kv.lease != 0 {
            p.skip(key, "bound to an etcd lease (TTL); not migrated");
        } else if kv.value.starts_with(super::import_kms::ENC_PREFIX) {
            // RC16FA-05: an encrypted source value is never dropped by
            // `--skip-rejects` (that would silently lose the object).
            p.reject_mandatory(key, encrypted_source_reason(&kv.value));
        } else {
            rest.push((kv, key));
        }
    }
    p.rustkube_source = !p.markers.is_empty()
        || !p.source_adopted.is_empty()
        || p.source_baseline_complete.is_some()
        || !p.source_imported_insecure.is_empty();
    p.record_imported_insecure();
    for (kv, key) in rest {
        p.other(kv, key);
    }
    finish(p, src)
}

/// `true` when a bootstrap marker payload records a bootstrap past `in-progress`
/// (`v3-complete`, `v2-complete`, `v2-upgrade-pending`, a legacy version marker):
/// the server never runs the full bootstrap again for it.
#[must_use]
pub fn bootstrap_marker_completed(payload: &[u8]) -> bool {
    payload.trim_ascii() != BOOTSTRAP_MARKER_IN_PROGRESS
}

/// Writes the bootstrap marker (and a RustKube source's migration markers).
fn seed_markers(p: &mut Planner, head: u64) {
    let completed = p
        .markers
        .get(BOOTSTRAP_MARKER_KEY)
        .is_some_and(|kv| bootstrap_marker_completed(&kv.value));
    let markers = core::mem::take(&mut p.markers);
    for (key, kv) in markers {
        if key == BOOTSTRAP_MARKER_KEY && !completed {
            continue;
        }
        let (c, m, v) = map_revs(&kv, p.offset)
            .unwrap_or_else(|_| (Revision(head), Revision(head), kv.version.max(1)));
        let (c, m) = if m.get() > head {
            (Revision(head), Revision(head))
        } else {
            (c, m)
        };
        p.report
            .preserved_markers
            .push(String::from_utf8_lossy(&key).into_owned());
        if key == BOOTSTRAP_MARKER_KEY {
            p.report.bootstrap_marker = String::from_utf8_lossy(&kv.value).into_owned();
        }
        p.entries.push(entry(key, kv.value, c, m, v));
    }
    if !completed {
        p.report.bootstrap_marker =
            String::from_utf8_lossy(BOOTSTRAP_MARKER_IN_PROGRESS).into_owned();
        p.entries.push(entry(
            BOOTSTRAP_MARKER_KEY.to_vec(),
            BOOTSTRAP_MARKER_IN_PROGRESS.to_vec(),
            Revision(head),
            Revision(head),
            1,
        ));
    }
}

/// ROLLBACK-RBAC-RESIDUE: marks the import baseline complete. A RustKube
/// source carries its own marker (none if it has none: its export refuses).
fn seed_baseline_complete(p: &mut Planner, head: u64) {
    let kv = if p.rustkube_source {
        let Some(kv) = p.source_baseline_complete.take() else {
            return;
        };
        let (c, m, v) =
            map_revs(&kv, p.offset).unwrap_or((Revision(head), Revision(head), kv.version.max(1)));
        entry(kv.key, kv.value, c, m, v)
    } else {
        entry(
            BASELINE_COMPLETE_KEY.as_bytes().to_vec(),
            BASELINE_FORMAT.to_vec(),
            Revision(head),
            Revision(head),
            1,
        )
    };
    p.entries.push(kv);
}

fn finish(mut p: Planner, src: &Source) -> Plan {
    let max_mod = p.entries.iter().map(|e| e.mod_rev.get()).max().unwrap_or(0);
    let head = src
        .head_rev
        .saturating_add(p.offset)
        .max(max_mod)
        .clamp(INITIAL_REVISION + 1, MAX_REVISION);
    for (k, (owner, c, m)) in core::mem::take(&mut p.reservations) {
        p.entries
            .push(entry(k.into_bytes(), owner.into_bytes(), c, m, 1));
        p.report.reservations += 1;
    }
    seed_markers(&mut p, head);
    seed_baseline_complete(&mut p, head);
    p.entries.sort_by(|a, b| a.key.cmp(&b.key));
    p.entries.dedup_by(|a, b| a.key == b.key);
    p.report
        .converted_cluster_trust_bundles
        .sort_by(|a, b| a.key.cmp(&b.key));
    p.report.skipped.sort_by(|a, b| a.key.cmp(&b.key));
    p.report.rejects.sort_by(|a, b| a.key.cmp(&b.key));
    p.report
        .pv_adoption_issues
        .sort_by(|a, b| a.name.cmp(&b.name));
    p.report.restored_exported_pvs.sort();
    p.report.reissued_legacy_sa_tokens.sort();
    p.report.adopted_pv_records.sort();
    p.report.imported_insecure_api_services.sort();
    p.report
        .exported_pvs_pending_node_verification
        .sort_by(|a, b| a.name.cmp(&b.name));
    p.report
        .helm_charts
        .sort_by(|a, b| (&a.namespace, &a.name, &a.kind).cmp(&(&b.namespace, &b.name, &b.kind)));
    let compacted = if src.compacted_rev == 0 {
        0
    } else {
        src.compacted_rev.saturating_add(p.offset).min(head)
    };
    Plan {
        entries: p.entries,
        head_rev: head,
        compacted_rev: compacted,
        source_head_rev: src.head_rev,
        report: p.report,
    }
}

/// F-036: the D-7b precheck and the import restore of RustKube-exported PVs.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod f036_tests {
    use rk_api_core::{
        LocalVolumeSource, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
        VolumeNodeAffinity,
    };

    use super::*;

    const MARKER: &str = "rustkube.io/exported-local-pv";
    const MARKER_UID: &str = "rustkube.io/exported-local-pv-uid";

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("rk-f036-{tag}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&d));
        std::fs::create_dir_all(d.join("pvc-rk-0")).unwrap();
        d
    }

    /// A classless `spec.local` PV as `export-snapshot` writes it; `marker`
    /// is the `<node>:<path>` value (or `None` for no annotations).
    fn local_pv(path: &str, marker: Option<String>) -> PersistentVolume {
        let mut pv = PersistentVolume::default();
        pv.metadata.name = "pvc-rk-0".to_owned();
        pv.metadata.uid = "uid-pv".to_owned();
        pv.metadata.annotations = marker.map(|m| {
            BTreeMap::from([
                (MARKER.to_owned(), m),
                (MARKER_UID.to_owned(), "uid-pv".to_owned()),
            ])
        });
        pv.spec.persistent_volume_source.local = Some(Box::new(LocalVolumeSource {
            path: path.to_owned(),
            ..LocalVolumeSource::default()
        }));
        pv.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
            required: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: vec![NodeSelectorRequirement {
                        key: "kubernetes.io/hostname".to_owned(),
                        operator: "In".to_owned(),
                        values: vec!["node-1".to_owned()],
                    }],
                    match_fields: Vec::new(),
                }]),
            })),
        }));
        pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        pv
    }

    #[test]
    fn verified_marker_with_an_existing_directory_passes_and_is_restored() {
        let d = scratch("ok");
        let path = d.join("pvc-rk-0").to_str().unwrap().to_owned();
        let pv = local_pv(&path, Some(format!("node-1:{path}")));
        assert!(check_pv_adoption_guard(&pv, Some("node-1")).is_none());
        let (bytes, marker) = restore_exported(&pv).unwrap().unwrap();
        assert_eq!(
            (marker.node.as_str(), marker.path.as_str()),
            ("node-1", path.as_str())
        );
        let back = PersistentVolume::decode_from_storage(&bytes, &storage_opts()).unwrap();
        let csi = back.spec.persistent_volume_source.csi.as_ref().unwrap();
        assert_eq!(csi.driver, LOCAL_CSI_DRIVER);
        assert_eq!(csi.volume_handle, "pvc-rk-0");
        let attrs = csi.volume_attributes.as_ref().unwrap();
        assert_eq!(attrs.get(CTX_PATH), Some(&path));
        assert_eq!(
            attrs.get(CTX_ORIGIN).map(String::as_str),
            Some("provisioned")
        );
        // F-084: what the marker node's driver needs to re-seed its record.
        for (k, v) in [
            (rk_csi_local::local_path::CTX_RESTORED_NODE, "node-1"),
            (rk_csi_local::local_path::CTX_RESTORED_PV_UID, "uid-pv"),
        ] {
            assert_eq!(attrs.get(k).map(String::as_str), Some(v), "{k}");
        }
        assert!(back.spec.persistent_volume_source.local.is_none());
        assert!(back.metadata.annotations.is_none(), "the marker is dropped");
        assert_eq!(back.metadata.uid, "uid-pv");
        assert_eq!(back.spec.persistent_volume_reclaim_policy, "Retain");
        // RustKube's default class is also named `local-path`: the marker decides.
        let mut classed = pv.clone();
        classed.spec.storage_class_name = "local-path".to_owned();
        assert!(check_pv_adoption_guard(&classed, Some("node-1")).is_none());
        let (bytes, _) = restore_exported(&classed).unwrap().unwrap();
        let back = PersistentVolume::decode_from_storage(&bytes, &storage_opts()).unwrap();
        assert!(back.spec.persistent_volume_source.csi.is_some());
        assert_eq!(back.spec.storage_class_name, "local-path");
        drop(std::fs::remove_dir_all(&d));
    }

    #[test]
    fn tampered_marker_missing_directory_and_unmarked_pv_are_refused() {
        let d = scratch("neg");
        let path = d.join("pvc-rk-0").to_str().unwrap().to_owned();
        let other = d.to_str().unwrap().to_owned();
        let missing = d.join("gone").to_str().unwrap().to_owned();
        let mut wrong_uid = local_pv(&path, Some(format!("node-1:{path}")));
        wrong_uid.metadata.uid = "uid-other".to_owned();
        let mut symlinked = local_pv(&d.join("link").to_string_lossy(), None);
        std::os::unix::fs::symlink(&path, d.join("link")).unwrap();
        let link = d.join("link").to_str().unwrap().to_owned();
        symlinked.metadata.annotations = Some(BTreeMap::from([
            (MARKER.to_owned(), format!("node-1:{link}")),
            (MARKER_UID.to_owned(), "uid-pv".to_owned()),
        ]));
        for (what, pv, needle) in [
            (
                "wrong node",
                local_pv(&path, Some(format!("node-2:{path}"))),
                "marker refused",
            ),
            (
                "wrong path",
                local_pv(&path, Some(format!("node-1:{other}"))),
                "marker refused",
            ),
            ("wrong uid", wrong_uid, "marker refused"),
            (
                "missing directory",
                local_pv(&missing, Some(format!("node-1:{missing}"))),
                "does not exist",
            ),
            ("symlinked directory", symlinked, "does not exist"),
            ("unmarked", local_pv(&path, None), "not adoptable"),
            (
                "local-path class, tampered",
                {
                    let mut pv = local_pv(&path, Some(format!("node-2:{path}")));
                    pv.spec.storage_class_name = "local-path".to_owned();
                    pv
                },
                "marker refused",
            ),
        ] {
            let issue = check_pv_adoption_guard(&pv, Some("node-1"))
                .unwrap_or_else(|| panic!("{what} passed"));
            assert!(issue.reason.contains(needle), "{what}: {}", issue.reason);
            assert_eq!(issue.source_form, "local", "{what}");
            if what != "missing directory" && what != "symlinked directory" {
                assert_eq!(restore_exported(&pv).unwrap(), None, "{what} restored");
            }
        }
        drop(std::fs::remove_dir_all(&d));
    }
    /// F-077: the import checks a marker's directory only on the node the
    /// marker names. Before, it checked the IMPORTING host's disk: a PV
    /// pinned to node-2 was "verified" by an unrelated same-path directory on
    /// node-1, and a valid PV whose data lives on node-2 was refused there.
    #[test]
    fn f077_marker_directory_is_checked_only_on_the_marker_node() {
        let d = scratch("f077");
        let here = d.join("pvc-rk-0").to_str().unwrap().to_owned();
        let gone = d.join("gone").to_str().unwrap().to_owned();
        let on_node = |node: &str, path: &str| {
            let mut pv = local_pv(path, Some(format!("{node}:{path}")));
            let terms = pv
                .spec
                .node_affinity
                .as_mut()
                .unwrap()
                .required
                .as_mut()
                .unwrap();
            terms.node_selector_terms.as_mut().unwrap()[0].match_expressions[0].values =
                vec![node.to_owned()];
            pv
        };
        // node-2's PV whose path happens to exist on this (node-1) host is
        // not "verified" here: restored, but pending node-2's own check.
        // node-2's PV whose path does not exist here is not refused either.
        for (what, pv) in [
            ("same path exists here", on_node("node-2", &here)),
            ("absent here", on_node("node-2", &gone)),
        ] {
            for local in [Some("node-1"), None] {
                assert_eq!(
                    check_pv_adoption_guard(&pv, local),
                    None,
                    "{what} {local:?}"
                );
                let (_, m) = restore_exported(&pv).unwrap().unwrap();
                assert_eq!(m.node, "node-2", "{what}");
                assert_ne!(
                    local,
                    Some(m.node.as_str()),
                    "{what}: must be reported pending"
                );
            }
        }
        // On the marker's own node the directory is still required.
        let issue = check_pv_adoption_guard(&on_node("node-2", &gone), Some("node-2"))
            .expect("missing directory on its own node passed");
        assert!(issue.reason.contains("does not exist"), "{}", issue.reason);
        assert!(check_pv_adoption_guard(&on_node("node-2", &here), Some("node-2")).is_none());
        // A marker contradicting its own spec is refused wherever it is checked.
        let mut tampered = on_node("node-2", &here);
        tampered.metadata.uid = "uid-other".to_owned();
        for local in [Some("node-1"), Some("node-2"), None] {
            let issue = check_pv_adoption_guard(&tampered, local).expect("tampered passed");
            assert!(issue.reason.contains("marker refused"), "{}", issue.reason);
            assert_eq!(restore_exported(&tampered).unwrap(), None);
        }
        drop(std::fs::remove_dir_all(&d));
    }
}
