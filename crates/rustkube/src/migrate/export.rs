//! Reverse export planner & verifier: verified RustKube `RKSNAP` archive ->
//! K3s-restorable etcd v3 snapshot + integrity manifest (F-023, zero-loss
//! rollback).
//!
//! * **Input verification (export time).** Every `RKSNAP` archive is streamed
//!   through [`rk_raft_store_snapshot::SnapshotReader`] (header CRC32C,
//!   per-record CRC32C, key order, record count, value bytes, whole-file
//!   SHA-256 trailer, EOF).
//! * **Key & value normalization for K3s.** RustKube-only keys are skipped;
//!   CRs move `/registry/crds/<group>/<plural>/…` -> `/registry/<group>/<plural>/…`;
//!   CTB (`v1` -> `v1beta1`), HPA (`v1` -> `v2`), and `local.csi.rustkube.io`
//!   PVs are converted via [`super::export_convert`]; CRDs are written as the
//!   `apiextensions.k8s.io/v1beta1` JSON upstream stores
//!   ([`super::crd_v1beta1`]); encrypted Secrets fail closed unless decrypted
//!   by [`SecretPolicy`].
//! * **Export-time self-check.** [`encode_and_verify`] encodes the bbolt
//!   snapshot ([`super::export_bolt`]), builds the [`ExportManifest`]
//!   ([`super::export_manifest`]), runs [`verify_export_bytes`], and compares
//!   every decoded entry 1:1 against the plan.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::Path;

use rk_apiserver::aggregation::{AUTOMANAGED_LABEL, AUTOMANAGED_ON_START, AUTOMANAGED_TRUE};
use rk_apiserver::kind::types::{APIService, CustomResourceDefinition, Secret};
use rk_apiserver::registry::{APISERVICES, ResourceDef, ResourceId};
use rk_crd::compile::{CompiledCrd, compile_crd};
use rk_raft_store_snapshot::{ErrorKind as SnapErrKind, SnapshotReader};
use serde_json::Value;

use super::export_bolt::{EtcdSnapshotStats, ExportKv, ExportLease, write_etcd_snapshot};
use super::export_convert::{ConvertedLocalPv, export_csi_node, export_ctb, export_hpa, export_pv};
use super::export_manifest::{
    ExportManifest, MANIFEST_FORMAT_VERSION, corrupt_export, verify_export_bytes,
};
use super::export_secrets::SecretPipeline;
use super::plan::{
    HEALTH_PROBE_KEY, Item, ValueFindings, builtin_def, check_meta, decode_builtin, decode_typed,
    split_rest,
};
use super::source::SourceKv;
use super::{Error, ErrorKind, bolt};

const SERVER_OWNED: [&str; 3] = [
    "/registry/services/specs/default/kubernetes",
    "/registry/services/endpoints/default/kubernetes",
    "/registry/endpointslices/default/kubernetes",
];

const SKIPPED_LEADER_LEASES: [&str; 2] = [
    "/registry/leases/kube-system/kube-controller-manager",
    "/registry/leases/kube-system/kube-scheduler",
];

/// Verified contents of one RustKube `RKSNAP` archive.
#[derive(Debug)]
pub struct RkSnapSource {
    /// Whole-file SHA-256 of the source `RKSNAP` archive.
    pub sha256: [u8; 32],
    /// Source head revision.
    pub head_rev: u64,
    /// Source compaction floor (`0` = never compacted).
    pub compacted_rev: u64,
    /// Live keys in strictly ascending key order.
    pub kvs: Vec<ExportKv>,
    /// Archived lease TTLs (`key -> ttl_secs`) of TTL-bound keys.
    pub ttls: BTreeMap<Vec<u8>, u32>,
}

/// How Secrets are transformed between RustKube storage and K3s etcd storage.
#[derive(Debug, Default)]
pub enum SecretPolicy {
    /// No K3s target Secrets encryption mode was explicitly configured.
    /// Succeeds only when the snapshot exports zero Secrets; fails closed
    /// (mandatory reject, nothing written) if any Secret is present.
    #[default]
    NoTarget,
    /// Explicit K3s target Secrets encryption configuration (`identity`,
    /// `aescbc`, `secretbox`, or `aesgcm`) plus optional RustKube KMS decryptor.
    Configured(Box<SecretPipeline>),
}

impl SecretPolicy {
    /// Explicit `identity` (plaintext) target with no RustKube KMS decryptor.
    #[must_use]
    pub fn identity() -> Self {
        Self::Configured(Box::new(SecretPipeline::identity_no_kms()))
    }

    /// Stable mode name recorded in the manifest (`"none"`, `"identity"`,
    /// `"aescbc:v1:<k>"`, `"secretbox:v1:<k>"`, …).
    #[must_use]
    pub fn mode_name(&self) -> String {
        match self {
            Self::NoTarget => "none".to_owned(),
            Self::Configured(p) => p.mode_name(),
        }
    }

    /// Expected value prefix for every exported Secret (`None` = plaintext or none).
    #[must_use]
    pub fn expected_prefix(&self) -> Option<String> {
        match self {
            Self::NoTarget => None,
            Self::Configured(p) => p.expected_prefix(),
        }
    }

    /// Decrypts `raw` if encrypted; returns `(plaintext, was_encrypted)`.
    /// Fails closed if no K3s target was configured.
    pub fn decrypt(&mut self, storage_key: &[u8], raw: &[u8]) -> Result<(Vec<u8>, bool), String> {
        match self {
            Self::NoTarget => Err(
                "export contains Secret(s) but no K3s Secrets target was specified: pass --k3s-encryption-config PATH or --target-provider identity|aescbc|secretbox"
                    .to_owned(),
            ),
            Self::Configured(p) => p.decrypt(storage_key, raw),
        }
    }

    /// Encodes one exported non-Secret value of `resource.group` for the K3s
    /// target key `storage_key` with the first matching target encryption
    /// rule (F-048); returns it with its expected `k8s:enc:` prefix (`None` =
    /// plaintext). Without a target configuration values stay plaintext.
    pub fn encode_resource(
        &self,
        group: &str,
        resource: &str,
        storage_key: &[u8],
        value: Vec<u8>,
    ) -> Result<(Vec<u8>, Option<String>), String> {
        match self {
            Self::NoTarget => Ok((value, None)),
            Self::Configured(p) => p.encode_resource(group, resource, storage_key, value),
        }
    }

    /// Encodes `plaintext` for K3s storage. Fails closed if no target was configured.
    pub fn encrypt(&mut self, storage_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::NoTarget => Err(
                "export contains Secret(s) but no K3s Secrets target was specified: pass --k3s-encryption-config PATH or --target-provider identity|aescbc|secretbox"
                    .to_owned(),
            ),
            Self::Configured(p) => p.encrypt(storage_key, plaintext),
        }
    }
}

/// Category counts, conversions, skips and rejects of an export plan.
#[derive(Clone, Debug, Default)]
pub struct ExportReport {
    /// Hex SHA-256 of the source `RKSNAP` archive.
    pub source_rksnap_sha256: String,
    /// Live keys read from the source `RKSNAP`.
    pub source_keys: u64,
    /// Source head revision.
    pub source_head_rev: u64,
    /// Source compaction floor.
    pub source_compacted_rev: u64,
    /// Exported live keys written to the etcd `key` bucket.
    pub exported_keys: u64,
    /// Exported etcd head revision.
    pub head_rev: u64,
    /// Exported etcd compaction floor.
    pub compacted_rev: u64,
    /// Exported built-in objects (CRDs included).
    pub builtin_objects: u64,
    /// Exported custom resources (remapped from `/registry/crds/`).
    pub custom_resources: u64,
    /// Exported CRD names.
    pub crds: Vec<String>,
    /// Exported objects per resource.
    pub resources: BTreeMap<String, u64>,
    /// `ClusterTrustBundle`s converted `certificates.k8s.io/v1` -> `v1beta1`.
    pub converted_ctbs: Vec<String>,
    /// `HorizontalPodAutoscaler`s converted `autoscaling/v1` -> `autoscaling/v2`.
    pub converted_hpas: Vec<String>,
    /// Node-local PVs exported as `Retain` `hostPath` of type `Directory` (RC16FA-11).
    pub converted_local_pvs: Vec<ConvertedLocalPv>,
    /// ROLLBACK-RBAC-RESIDUE: whether the source carries a complete import
    /// baseline. Missing history cannot establish ownership of listed grants.
    pub import_baseline: bool,
    /// RBAC objects exported as their
    /// import-baseline bytes instead of RustKube's version.
    pub rbac_restored: Vec<String>,
    /// ConfigMaps exported after reversing publisher-owned fields.
    pub configmaps_rewritten: Vec<String>,
    /// Objects named like a RustKube control-plane grant but without its
    /// bootstrap label: kept as an administrator's object.
    pub rbac_kept_unlabelled: Vec<String>,
    /// ROLLBACK-RBAC-RESIDUE / ROLLBACK-RESIDUE-STORAGECLASS /
    /// ROLLBACK-RESIDUE-NODECONFIG: every object left out as RustKube's own
    /// residue (also in [`Self::skipped`]).
    pub residue_dropped: Vec<ResidueDrop>,
    /// ROLLBACK-RESIDUE-CSINODE: each CSINode from which the export removed
    /// `local.csi.rustkube.io` or its remaining field ownership, once per node.
    pub csinode_drivers_stripped: Vec<String>,
    /// K3s `/bootstrap/...` keys copied from an optional pre-cutover snapshot.
    pub k3s_bootstrap_keys: u64,
    /// Secrets decrypted from RustKube KMS.
    pub secrets_decrypted: u64,
    /// Events exported bound to an etcd lease carrying their TTL (F-047).
    pub leased_events: u64,
    /// Target K3s Secrets encryption mode (`"identity"`, `"aescbc:v1:<name>"`, …).
    pub secrets_encryption_mode: String,
    /// Expected prefix on exported Secrets (`None` for plaintext `identity`).
    pub secrets_expected_prefix: Option<String>,
    /// F-048: target key prefix -> expected `k8s:enc:` value prefix of every
    /// other resource the target encryption configuration encrypts.
    pub encrypted_prefixes: BTreeMap<String, String>,
    /// Skipped RustKube-only / non-portable keys.
    pub skipped: Vec<Item>,
    /// Rejected keys (fail closed).
    pub rejects: Vec<Item>,
    /// Custom resources exported unchanged that fail current value checks
    /// (report-only).
    pub value_findings: ValueFindings,
}

/// One object a rollback export left out as RustKube's own residue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidueDrop {
    /// Its kind (`ClusterRole`, `StorageClass`, …).
    pub kind: &'static str,
    /// `<namespace>/<name>`, or `<name>` when cluster-scoped.
    pub name: String,
    /// Why it was left out.
    pub reason: &'static str,
}

/// The planned etcd keyspace ready to encode.
#[derive(Debug)]
pub struct ExportPlan {
    /// Exported live keys.
    pub kvs: Vec<ExportKv>,
    /// etcd leases the leased keys of [`Self::kvs`] are bound to.
    pub leases: Vec<ExportLease>,
    /// Target head revision.
    pub head_rev: u64,
    /// Target compaction floor.
    pub compacted_rev: u64,
    /// Detailed report.
    pub report: ExportReport,
}

/// Complete, self-verified exported etcd snapshot ready to publish.
#[derive(Debug)]
pub struct ExportedSnapshot {
    /// Raw etcd v3 snapshot bytes (bbolt DB + 32-byte SHA-256 trailer).
    pub bytes: Vec<u8>,
    /// Encoded bbolt stats.
    pub stats: EtcdSnapshotStats,
    /// Integrity manifest to write alongside the snapshot.
    pub manifest: ExportManifest,
    /// Export plan and report.
    pub plan: ExportPlan,
}

fn map_snap_err(e: &rk_raft_store_snapshot::Error) -> Error {
    let kind = match e.kind() {
        SnapErrKind::Corrupt => ErrorKind::Corrupt,
        SnapErrKind::Refused | SnapErrKind::InvalidArgument => ErrorKind::Refused,
        SnapErrKind::Unsupported => ErrorKind::Unsupported,
        SnapErrKind::Io | SnapErrKind::Store => ErrorKind::Io,
    };
    Error::new(kind, format!("source RKSNAP: {e}"))
}

fn read_rksnap_reader(inp: &mut dyn io::Read) -> Result<RkSnapSource, Error> {
    let mut reader = SnapshotReader::open(inp).map_err(|e| map_snap_err(&e))?;
    let head_rev = reader.header().head_rev.get();
    let compacted_rev = reader.header().compacted_rev.get();
    let mut kvs = Vec::with_capacity(usize::try_from(reader.header().key_count).unwrap_or(0));
    let mut ttls = BTreeMap::new();
    while let Some(rec) = reader.next_record().map_err(|e| map_snap_err(&e))? {
        if let Some(ttl) = rec.ttl_secs {
            ttls.insert(rec.entry.key.to_vec(), ttl);
        }
        kvs.push(ExportKv {
            key: rec.entry.key.to_vec(),
            value: rec.entry.value.to_vec(),
            create_rev: rec.entry.create_rev.get(),
            mod_rev: rec.entry.mod_rev.get(),
            version: rec.entry.version,
            lease: 0,
        });
    }
    let sha256 = reader
        .sha256()
        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "source RKSNAP missing verified SHA-256"))?;
    Ok(RkSnapSource {
        sha256,
        head_rev,
        compacted_rev,
        kvs,
        ttls,
    })
}

/// Streams and fully verifies a RustKube `RKSNAP` archive from `bytes`.
pub fn read_rksnap_bytes(bytes: &[u8]) -> Result<RkSnapSource, Error> {
    let mut cursor = io::Cursor::new(bytes);
    read_rksnap_reader(&mut cursor)
}

/// Opens and fully verifies a RustKube `RKSNAP` archive file at `path`.
pub fn read_rksnap(path: &Path) -> Result<RkSnapSource, Error> {
    let f = File::open(path)
        .map_err(|e| Error::new(ErrorKind::Io, format!("open `{}`: {e}", path.display())))?;
    let mut inp = BufReader::with_capacity(256 * 1024, f);
    read_rksnap_reader(&mut inp)
}

/// Extracts K3s `/bootstrap/...` keys from a verified pre-cutover K3s etcd snapshot.
pub fn read_k3s_bootstrap_keys(etcd_snap_path: &Path) -> Result<Vec<SourceKv>, Error> {
    let data = fs::read(etcd_snap_path).map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!(
                "read K3s bootstrap snapshot `{}`: {e}",
                etcd_snap_path.display()
            ),
        )
    })?;
    let src = bolt::read_etcd(&data)?;
    Ok(src
        .kvs
        .into_iter()
        .filter(|kv| kv.key.starts_with(b"/bootstrap/"))
        .collect())
}

fn export_static_skip(key: &str) -> Option<&'static str> {
    const PREFIXES: [(&str, &str); 5] = [
        (
            "/registry/rustkube.internal/",
            "RustKube server-private marker (not exported to K3s)",
        ),
        (
            "/registry/ranges/",
            "RustKube Service IP / NodePort allocator state (rebuilt by K3s)",
        ),
        (
            "/registry/masterleases/",
            "apiserver endpoint lease (re-created by K3s)",
        ),
        (
            "/registry/masterleases-vtep-peers/",
            "RustKube server-private VXLAN routed-peer record (not exported to K3s)",
        ),
        (
            "/registry/events.k8s.io/",
            "pre-unification events.k8s.io storage copy (K3s serves Events from /registry/events/)",
        ),
    ];
    if key == HEALTH_PROBE_KEY {
        return Some("etcd health probe key");
    }
    if SERVER_OWNED.contains(&key) {
        return Some("server-owned `default/kubernetes` object (re-created by K3s)");
    }
    if SKIPPED_LEADER_LEASES.contains(&key) {
        return Some("RustKube control-plane leader lease (not exported to K3s)");
    }
    if key == "/registry/csidrivers/local.csi.rustkube.io" {
        return Some("RustKube-only built-in local CSI driver (not exported to K3s)");
    }
    PREFIXES
        .iter()
        .find(|(p, _)| key.starts_with(p))
        .map(|&(_, r)| r)
}

/// F-044: whether one stored `APIService` is a server-managed *local*
/// registration that the target re-creates by itself, and must therefore be
/// skipped (every other `APIService` is exported verbatim: spec, metadata,
/// `caBundle` / `insecureSkipTLSVerify` and `spec.service`).
///
/// Server-managed means exactly what upstream `autoregister` /
/// `crdregistration` own (kube-aggregator
/// `pkg/controllers/autoregister/autoregister_controller.go`, label
/// `kube-aggregator.kubernetes.io/automanaged` = `onstart` | `true`): a
/// local registration (`spec.service: null`) named `<version>.<group>` of
/// its own `spec`. K3s re-registers each group-version it serves and deletes
/// automanaged ones it does not. A user-created `APIService`, one whose
/// label was dropped (user-owned), or any remote one (a `spec.service`
/// backend, e.g. a metrics-server takeover of an `onstart` name) is user
/// data the target cannot reconstruct, so it is exported.
fn server_managed_api_service(a: &APIService) -> Option<&'static str> {
    is_server_managed_api_service(a)
        .then_some("server-managed local APIService (automanaged; re-registered by K3s)")
}

/// The predicate of [`server_managed_api_service`], shared with the import
/// direction (RC16FA-06): only an automanaged (`onstart` / `true`) local
/// registration named `<version>.<group>` of its own spec is re-created by
/// the target; every other `APIService` is user data.
pub(crate) fn is_server_managed_api_service(a: &APIService) -> bool {
    let managed = a
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(AUTOMANAGED_LABEL))
        .map(String::as_str);
    let local = a.spec.service.is_none();
    let own_name = a.metadata.name == format!("{}.{}", a.spec.version, a.spec.group);
    matches!(managed, Some(AUTOMANAGED_ON_START | AUTOMANAGED_TRUE)) && local && own_name
}

struct ExportPlanner<'p> {
    secret_policy: &'p mut SecretPolicy,
    crds: BTreeMap<(String, String), Result<CompiledCrd, String>>,
    kvs: Vec<ExportKv>,
    /// `ttl_secs -> lease ID`: one lease per distinct TTL, like upstream's
    /// lease reuse for Events (`storage/etcd3/lease_manager.go`).
    leases: BTreeMap<u32, i64>,
    /// Lease ID base derived from the source archive digest (low 16 bits
    /// zero), so restored IDs never repeat across exports.
    lease_base: i64,
    /// RC16FA-11: the source's adoption records by PV name.
    adopted: BTreeMap<String, Result<super::adopted_pv::AdoptedPvRecord, String>>,
    /// ROLLBACK-RBAC-RESIDUE: the import baseline and RustKube's own RBAC.
    rbac: super::export_rbac::RbacRollback,
    report: ExportReport,
}

impl ExportPlanner<'_> {
    fn skip(&mut self, key: &str, reason: impl Into<String>) {
        self.report.skipped.push(Item {
            key: key.to_owned(),
            reason: reason.into(),
            mandatory: false,
        });
    }

    fn reject(&mut self, key: &str, reason: impl Into<String>, mandatory: bool) {
        self.report.rejects.push(Item {
            key: key.to_owned(),
            reason: reason.into(),
            mandatory,
        });
    }

    fn count(&mut self, resource: String) {
        *self.report.resources.entry(resource).or_insert(0) += 1;
    }

    /// F-048: encodes one exported value of `resource.group` stored at the
    /// target key `target_key` (under `key_prefix`) with the first matching
    /// target encryption rule. A failure is a mandatory reject: a value the
    /// target requires encrypted is never written in plaintext.
    fn encode(
        &mut self,
        key: &str,
        (group, resource): (&str, &str),
        target_key: &[u8],
        key_prefix: String,
        value: Vec<u8>,
    ) -> Option<Vec<u8>> {
        match self
            .secret_policy
            .encode_resource(group, resource, target_key, value)
        {
            Ok((v, Some(prefix))) => {
                self.report
                    .encrypted_prefixes
                    .entry(key_prefix)
                    .or_insert(prefix);
                Some(v)
            }
            Ok((v, None)) => Some(v),
            Err(e) => {
                self.reject(key, format!("target encryption failed: {e}"), true);
                None
            }
        }
    }

    /// F-047: exports one TTL-bound source key. Only Kubernetes Events are
    /// TTL-bound in RustKube (registry `ttl`; upstream `TTLFunc` of
    /// `pkg/registry/core/event/storage`), so they are exported bound to an
    /// etcd lease of the same TTL; any other TTL-bearing key (or a zero
    /// TTL) is unknown and fails closed as a mandatory reject.
    fn process_leased(&mut self, kv: &ExportKv, key: &str, ttl: u32) {
        let def = builtin_def(key)
            .filter(|d| matches!(d.id, ResourceId::Events | ResourceId::EventsV1) && ttl > 0);
        let Some(def) = def else {
            let why = if ttl == 0 {
                "carries a zero lease TTL (unsupported)".to_owned()
            } else {
                format!(
                    "carries a {ttl}s lease TTL but is not a Kubernetes Event: TTL export is supported only for Events"
                )
            };
            self.reject(key, why, true);
            return;
        };
        let before = self.kvs.len();
        self.process_builtin(kv, key, def);
        if self.kvs.len() == before {
            return;
        }
        let next = i64::try_from(self.leases.len()).unwrap_or(i64::MAX) + 1;
        let id = *self.leases.entry(ttl).or_insert(self.lease_base | next);
        if let Some(out) = self.kvs.last_mut() {
            out.lease = id;
        }
        self.report.leased_events += 1;
    }

    /// F-044 / RC16FA-06: every key under `/registry/apiregistration.k8s.io/`
    /// is handled explicitly and fails closed (`mandatory = true`) on malformed
    /// keys, decode errors, metadata mismatches, or invalid registration names
    /// — symmetric with [`super::plan::Planner::api_service`]. Only individually
    /// identified automanaged local registrations are skipped; every remote or
    /// user-owned `APIService` is exported verbatim.
    fn process_api_service(&mut self, kv: &ExportKv, key: &str) {
        let Some(name) = key
            .strip_prefix(APISERVICES.prefix)
            .filter(|n| !n.is_empty() && !n.contains('/'))
        else {
            self.reject(
                key,
                "malformed APIService key (not /registry/apiregistration.k8s.io/apiservices/<name>): a registration is never dropped",
                true,
            );
            return;
        };
        let (svc, d) = match decode_typed::<APIService>(&kv.value) {
            Ok(pair) => pair,
            Err(e) => {
                self.reject(key, format!("APIService: {e}"), true);
                return;
            }
        };
        if let Err(e) = check_meta(&d.meta, "", name) {
            self.reject(key, format!("APIService: {e}"), true);
            return;
        }
        if let Some(why) = super::plan::invalid_registration(&svc) {
            self.reject(
                key,
                format!(
                    "APIService `{name}` has an invalid name, group or version ({why}): a \
                     registration is never dropped"
                ),
                true,
            );
            return;
        }
        if let Some(reason) = server_managed_api_service(&svc) {
            self.skip(key, reason);
            return;
        }
        let Some(out_value) = self.encode(
            key,
            (APISERVICES.group, APISERVICES.resource),
            &kv.key,
            APISERVICES.prefix.to_owned(),
            d.value,
        ) else {
            return;
        };
        self.kvs.push(ExportKv {
            key: kv.key.clone(),
            value: out_value,
            create_rev: kv.create_rev,
            mod_rev: kv.mod_rev,
            version: kv.version,
            lease: 0,
        });
        self.report.builtin_objects += 1;
        self.count(format!("{}.{}", APISERVICES.resource, APISERVICES.group));
    }

    fn process_crd(&mut self, kv: &ExportKv, key: &str) {
        let name = key.strip_prefix(rk_crd::CRD_PREFIX).unwrap_or_default();
        let (plural, group) = name.split_once('.').unwrap_or((name, ""));
        let gp = (group.to_owned(), plural.to_owned());
        let res = (|| -> Result<CompiledCrd, String> {
            super::crd_v1beta1::no_repeated_members(&kv.value)?;
            let (mut crd, d) = decode_typed::<CustomResourceDefinition>(&kv.value)?;
            check_meta(&d.meta, "", name)?;
            rk_crd::validation::set_defaults(&mut crd);
            // Persisted objects: F-320 ratcheting keeps CRDs an older release admitted.
            let errs = rk_crd::validation::validate_stored_crd(&crd);
            if !errs.is_empty() {
                return Err(format!("invalid CustomResourceDefinition: {errs}"));
            }
            let compiled = compile_crd(&crd).map_err(|e| format!("does not compile: {e}"))?;
            // F-329: upstream's CRD storage form (v1beta1 JSON).
            let stored = super::crd_v1beta1::v1_to_v1beta1_storage(&d.value)
                .map_err(|e| format!("cannot convert to upstream storage: {e}"))?;
            let value = self
                .encode(
                    key,
                    ("apiextensions.k8s.io", "customresourcedefinitions"),
                    &kv.key,
                    rk_crd::CRD_PREFIX.to_owned(),
                    stored,
                )
                .ok_or_else(|| "target encryption failed".to_owned())?;
            self.kvs.push(ExportKv {
                key: kv.key.clone(),
                value,
                create_rev: kv.create_rev,
                mod_rev: kv.mod_rev,
                version: kv.version,
                lease: 0,
            });
            self.report.crds.push(name.to_owned());
            self.report.builtin_objects += 1;
            self.count("customresourcedefinitions.apiextensions.k8s.io".to_owned());
            Ok(compiled)
        })();
        let err_msg = res.as_ref().err().cloned();
        self.crds.insert(
            gp,
            res.map_err(|e| format!("its CustomResourceDefinition `{name}` was rejected: {e}")),
        );
        // F-329: failing to export ANY CRD (decode, metadata, validation,
        // compile, conversion) is mandatory: a rollback snapshot without it
        // would silently lose the CRD and every object of it.
        if let Some(e) = err_msg {
            self.reject(key, e, true);
        }
    }

    fn process_cr(&mut self, kv: &ExportKv, key: &str) {
        let Some(rest) = key.strip_prefix(rk_crd::CR_STORAGE_ROOT) else {
            self.reject(key, "not under /registry/crds/", false);
            return;
        };
        let mut it = rest.splitn(3, '/');
        let (Some(group), Some(plural), Some(tail)) = (it.next(), it.next(), it.next()) else {
            self.reject(key, "malformed custom resource storage key", false);
            return;
        };
        let crd = match self.crds.get(&(group.to_owned(), plural.to_owned())) {
            Some(Ok(c)) => c.clone(),
            Some(Err(e)) => {
                self.reject(key, e.clone(), false);
                return;
            }
            None => {
                self.reject(
                    key,
                    format!("no CustomResourceDefinition `{plural}.{group}` in snapshot"),
                    false,
                );
                return;
            }
        };
        let target_key = format!("/registry/{group}/{plural}/{tail}");
        if export_builtin_def(&target_key).is_some() {
            self.reject(
                key,
                format!(
                    "remapped custom resource key `{target_key}` collides with a built-in prefix"
                ),
                true,
            );
            return;
        }
        let res = (|| -> Result<(), String> {
            let (ns, name) = split_rest(tail, crd.namespaced)?;
            let obj: Value = serde_json::from_slice(&kv.value)
                .map_err(|e| format!("custom resource is not valid JSON: {e}"))?;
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
                    "metadata `{}/{}` does not match key `{ns}/{name}`",
                    s("namespace"),
                    s("name")
                ));
            }
            if s("uid").is_empty() {
                return Err("missing metadata.uid".to_owned());
            }
            let mut doc = version
                .schema
                .decode_and_prune_stored(&kv.value, rk_schema::FieldValidation::Ignore)
                .map_err(|e| format!("fails `{ver}` schema decode: {e}"))?;
            // Report-only (F-320 audit2 R7-3): the bytes are exported unchanged.
            let resource = format!("{}.{}", crd.spec_plural, crd.group);
            let errs = version.schema.validate_persisted(&doc.doc);
            if !errs.is_empty() {
                let detail: Vec<String> = errs.iter().map(ToString::to_string).collect();
                return Err(format!(
                    "is not a stored custom resource: {}",
                    detail.join("; ")
                ));
            }
            // Compare with schema enums in Go's number domain. Only this
            // temporary view changes, never the transferred kv.value.
            doc.doc.normalize_go_numbers();
            let errs = version.schema.persisted_value_findings(&doc.doc);
            self.report
                .value_findings
                .note(&resource, kind, (ns, name), &errs);
            let Some(value) = self.encode(
                key,
                (&crd.group, &crd.spec_plural),
                target_key.as_bytes(),
                format!("/registry/{group}/{plural}/"),
                kv.value.clone(),
            ) else {
                return Ok(());
            };
            self.kvs.push(ExportKv {
                key: target_key.into_bytes(),
                value,
                create_rev: kv.create_rev,
                mod_rev: kv.mod_rev,
                version: kv.version,
                lease: 0,
            });
            self.report.custom_resources += 1;
            self.count(format!("{}.{}", crd.spec_plural, crd.group));
            Ok(())
        })();
        if let Err(e) = res {
            self.reject(key, e, false);
        }
    }

    fn process_secret(
        &mut self,
        kv: &ExportKv,
        key: &str,
        ns: &str,
        name: &str,
    ) -> Option<Vec<u8>> {
        let (plain, was_enc) = match self.secret_policy.decrypt(&kv.key, &kv.value) {
            Ok(v) => v,
            Err(e) => {
                self.reject(key, e, true);
                return None;
            }
        };
        let (secret, d) = match decode_typed::<Secret>(&plain) {
            Ok(v) => v,
            Err(e) => {
                self.reject(key, e, true);
                return None;
            }
        };
        if let Err(e) = check_meta(&d.meta, ns, name) {
            self.reject(key, e, true);
            return None;
        }
        // A restored controller will not replace a populated token signed
        // by the other cluster. Check both stored forms before encryption.
        if super::plan::legacy_sa_token(&secret)
            || (secret.type_ == super::plan::LEGACY_TOKEN_TYPE
                && secret
                    .string_data
                    .as_ref()
                    .and_then(|data| data.get("token"))
                    .is_some_and(|value| !value.is_empty()))
        {
            self.reject(key, format!("legacy ServiceAccount token Secret {ns}/{name} blocks rollback: replace it with projected credentials, roll out consumers and remove the populated Secret before exporting again"), true);
            return None;
        }
        if was_enc {
            self.report.secrets_decrypted += 1;
        }
        match self.secret_policy.encrypt(&kv.key, &d.value) {
            Ok(v) => Some(v),
            Err(e) => {
                self.reject(key, e, true);
                None
            }
        }
    }

    /// Converts one built-in object into its upstream storage value, or
    /// records the reject / skip and returns `None`.
    fn builtin_value(
        &mut self,
        kv: &ExportKv,
        key: &str,
        def: &ResourceDef,
        ns: &str,
        name: &str,
    ) -> Option<Vec<u8>> {
        if super::import_baseline::residue(def.id, key).is_some() {
            return self.rbac_value(kv, key, def, ns, name);
        }
        Some(match def.id {
            ResourceId::Secrets => self.process_secret(kv, key, ns, name)?,
            ResourceId::ClusterTrustBundles => match export_ctb(&kv.value) {
                Ok((val, meta, converted)) => {
                    if let Err(e) = check_meta(&meta, ns, name) {
                        self.reject(key, e, false);
                        return None;
                    }
                    if converted {
                        self.report.converted_ctbs.push(name.to_owned());
                    }
                    val
                }
                Err(e) => {
                    self.reject(key, e, false);
                    return None;
                }
            },
            ResourceId::HorizontalPodAutoscalers | ResourceId::HorizontalPodAutoscalersV2 => {
                match export_hpa(&kv.value) {
                    Ok((val, meta, converted)) => {
                        if let Err(e) = check_meta(&meta, ns, name) {
                            self.reject(key, e, false);
                            return None;
                        }
                        if converted {
                            self.report.converted_hpas.push(format!("{ns}/{name}"));
                        }
                        val
                    }
                    Err(e) => {
                        self.reject(key, e, false);
                        return None;
                    }
                }
            }
            ResourceId::PersistentVolumes => match export_pv(&kv.value, name, &self.adopted) {
                Ok((val, meta, converted)) => {
                    if let Err(e) = check_meta(&meta, ns, name) {
                        self.reject(key, e, false);
                        return None;
                    }
                    if let Some(info) = converted {
                        self.report.converted_local_pvs.push(info);
                    }
                    val
                }
                Err(e) => {
                    self.reject(key, e, true);
                    return None;
                }
            },
            ResourceId::ApiServices => match decode_typed::<APIService>(&kv.value) {
                Ok((svc, d)) => {
                    if let Err(e) = check_meta(&d.meta, ns, name) {
                        self.reject(key, format!("APIService: {e}"), true);
                        return None;
                    }
                    if let Some(why) = super::plan::invalid_registration(&svc) {
                        self.reject(
                            key,
                            format!(
                                "APIService `{name}` has an invalid name, group or version ({why}): \
                                 a registration is never dropped"
                            ),
                            true,
                        );
                        return None;
                    }
                    if let Some(reason) = server_managed_api_service(&svc) {
                        self.skip(key, reason);
                        return None;
                    }
                    d.value
                }
                Err(e) => {
                    self.reject(key, format!("APIService: {e}"), true);
                    return None;
                }
            },
            // ROLLBACK-RESIDUE-CSINODE: RustKube's built-in driver entry
            // (registered by its agents) is removed; the object stays.
            ResourceId::CsiNodes => match export_csi_node(&kv.value) {
                Ok((val, meta, stripped)) => {
                    if let Err(e) = check_meta(&meta, ns, name) {
                        self.reject(key, e, true);
                        return None;
                    }
                    if stripped {
                        self.report.csinode_drivers_stripped.push(name.to_owned());
                    }
                    val
                }
                Err(e) => {
                    // Skipping the whole CSINode would lose external drivers.
                    self.reject(key, e, true);
                    return None;
                }
            },
            // F-123: every other built-in, every StorageClass included, is
            // exported as stored. The built-in `local-csi` class is not left
            // out either once edited or held: bootstrap only creates it when
            // absent, so a restored copy (with its UID, finalizers and owner
            // references) is kept on a later return to RustKube. Only the
            // class exactly as bootstrap made it, absent from the import
            // baseline, is left out (ROLLBACK-RESIDUE-STORAGECLASS, in
            // `rbac_value`).
            _ => self.as_stored(def.id, &kv.value, key, ns, name)?,
        })
    }

    /// A built-in value exported as stored (re-encoded for the target).
    fn as_stored(
        &mut self,
        id: ResourceId,
        raw: &[u8],
        key: &str,
        ns: &str,
        name: &str,
    ) -> Option<Vec<u8>> {
        match decode_builtin(id, raw) {
            Ok(d) => {
                if let Err(e) = check_meta(&d.meta, ns, name) {
                    self.reject(key, e, false);
                    return None;
                }
                Some(d.value)
            }
            Err(e) => {
                self.reject(key, e, false);
                None
            }
        }
    }

    /// ROLLBACK-RBAC-RESIDUE: an RBAC object or the trust ConfigMap (see
    /// [`super::export_rbac`]).
    fn rbac_value(
        &mut self,
        kv: &ExportKv,
        key: &str,
        def: &ResourceDef,
        ns: &str,
        name: &str,
    ) -> Option<Vec<u8>> {
        use super::export_rbac::Decision;
        match self.rbac.decide(def.id, key, ns, name, &kv.value) {
            Decision::Live => self.as_stored(def.id, &kv.value, key, ns, name),
            Decision::KeepUnlabelled => {
                self.report.rbac_kept_unlabelled.push(key.to_owned());
                self.as_stored(def.id, &kv.value, key, ns, name)
            }
            Decision::Rewrite(bytes) => {
                let out = self.as_stored(def.id, &bytes, key, ns, name)?;
                self.report.configmaps_rewritten.push(key.to_owned());
                Some(out)
            }
            Decision::Baseline => {
                let base = self.rbac.baseline_value(key).unwrap_or_default().to_vec();
                let out = self.as_stored(def.id, &base, key, ns, name)?;
                self.report.rbac_restored.push(key.to_owned());
                Some(out)
            }
            Decision::Drop(residue) => {
                self.skip(key, residue.reason);
                self.report.residue_dropped.push(ResidueDrop {
                    kind: residue.kind,
                    name: if ns.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{ns}/{name}")
                    },
                    reason: residue.reason,
                });
                None
            }
            Decision::Refuse(reason) => {
                self.reject(key, reason, true);
                None
            }
        }
    }

    fn process_builtin(&mut self, kv: &ExportKv, key: &str, def: &ResourceDef) {
        let rest = key.get(def.prefix.len()..).unwrap_or_default();
        let (ns, name) = match split_rest(rest, def.namespaced) {
            Ok(pair) => pair,
            Err(e) => {
                self.reject(key, e, false);
                return;
            }
        };
        let Some(out_value) = self.builtin_value(kv, key, def, ns, name) else {
            return;
        };
        let out_value = if def.id == ResourceId::Secrets {
            out_value
        } else {
            // Upstream stores `events.k8s.io` Events as core `events`.
            let group = if def.id == ResourceId::EventsV1 {
                ""
            } else {
                def.group
            };
            let Some(v) = self.encode(
                key,
                (group, def.resource),
                &kv.key,
                def.prefix.to_owned(),
                out_value,
            ) else {
                return;
            };
            v
        };
        self.kvs.push(ExportKv {
            key: kv.key.clone(),
            value: out_value,
            create_rev: kv.create_rev,
            mod_rev: kv.mod_rev,
            version: kv.version,
            lease: 0,
        });
        self.report.builtin_objects += 1;
        let res = if def.group.is_empty() {
            def.resource.to_owned()
        } else {
            format!("{}.{}", def.resource, def.group)
        };
        self.count(res);
    }
}

/// The built-in resource owning an exported key: every always-served
/// resource ([`builtin_def`]) plus the opt-in `apiservices` (F-044: the
/// aggregation layer is optional on RustKube but always present on K3s, so
/// stored `APIService`s are exported whenever they exist).
fn export_builtin_def(key: &str) -> Option<&'static ResourceDef> {
    builtin_def(key).or_else(|| key.starts_with(APISERVICES.prefix).then_some(&APISERVICES))
}

/// F-046 (export side, Astra rc1 #6): a rollback export is published only
/// when the snapshot provably covers the fenced API revision `fence_rev`:
/// its verified header `head_rev` (the evidence; the `RKSNAP` format is
/// unchanged) must be `>= fence_rev`. Otherwise it fails closed
/// ([`ErrorKind::Refused`], nothing written), naming both revisions.
pub fn check_fence(head_rev: u64, fence_rev: u64) -> Result<(), Error> {
    if head_rev >= fence_rev {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::Refused,
        format!(
            "snapshot head revision {head_rev} does not cover the fenced revision {fence_rev}: \
             acknowledged writes after {head_rev} would be lost. Re-save the snapshot from the \
             stopped voters (HA: `rustkube ctl snapshot save <out> --ha-data-dirs d1,d2,d3 \
             --fence-rev {fence_rev}`; single node: `rustkube ctl snapshot save <out> --data-dir DIR`) \
             and export again"
        ),
    ))
}

/// Plans the reverse export of a verified RustKube `RKSNAP` archive into K3s
/// etcd v3 storage keys and values.
#[must_use]
pub fn plan_export(
    src: &RkSnapSource,
    k3s_bootstrap: &[SourceKv],
    secret_policy: &mut SecretPolicy,
) -> ExportPlan {
    let mode_name = secret_policy.mode_name();
    let expected_prefix = secret_policy.expected_prefix();
    let digest_hi = src
        .sha256
        .first_chunk::<8>()
        .map_or(0, |b| i64::from_be_bytes(*b));
    let baseline = super::import_baseline::collect(
        src.kvs
            .iter()
            .map(|kv| (kv.key.as_slice(), kv.value.as_slice())),
    );
    let has_baseline = baseline.is_some();
    let mut p = ExportPlanner {
        secret_policy,
        crds: BTreeMap::new(),
        kvs: Vec::with_capacity(src.kvs.len() + k3s_bootstrap.len()),
        leases: BTreeMap::new(),
        // Positive, non-zero, low 16 bits free for the per-TTL index.
        lease_base: (digest_hi & 0x3FFF_FFFF_FFFF_0000) | 0x1000_0000_0000_0000,
        adopted: super::adopted_pv::collect(
            src.kvs
                .iter()
                .map(|kv| (kv.key.as_slice(), kv.value.as_slice())),
        ),
        rbac: super::export_rbac::RbacRollback::new(baseline.unwrap_or_default()),
        report: ExportReport {
            source_rksnap_sha256: rk_raft_store_snapshot::hex(&src.sha256),
            source_keys: u64::try_from(src.kvs.len()).unwrap_or(u64::MAX),
            source_head_rev: src.head_rev,
            source_compacted_rev: src.compacted_rev,
            secrets_encryption_mode: mode_name,
            secrets_expected_prefix: expected_prefix,
            import_baseline: has_baseline,
            ..ExportReport::default()
        },
    };

    p.rbac.index_roles(src);
    p.rbac.index_publications(src);
    let mut rest: Vec<(&ExportKv, &str)> = Vec::with_capacity(src.kvs.len());
    for kv in &src.kvs {
        let Ok(key) = core::str::from_utf8(&kv.key) else {
            // F-329 / RC16FA-06: a CRD or APIService key with a malformed name is
            // mandatory, as on import.
            let mandatory = kv.key.starts_with(rk_crd::CRD_PREFIX.as_bytes())
                || kv.key.starts_with(super::plan::APIREGISTRATION_PREFIX);
            p.reject(
                &String::from_utf8_lossy(&kv.key),
                "key is not UTF-8",
                mandatory,
            );
            continue;
        };
        if let Some(reason) = export_static_skip(key) {
            p.skip(key, reason);
        } else if let Some(&ttl) = src.ttls.get(&kv.key) {
            p.process_leased(kv, key, ttl);
        } else if !key.starts_with("/registry/") {
            p.skip(key, "not under /registry/");
        } else if kv.key.starts_with(super::plan::APIREGISTRATION_PREFIX) {
            p.process_api_service(kv, key);
        } else if key.starts_with(rk_crd::CRD_PREFIX) {
            p.process_crd(kv, key);
        } else {
            rest.push((kv, key));
        }
    }

    for (kv, key) in rest {
        if key.starts_with(rk_crd::CR_STORAGE_ROOT) {
            p.process_cr(kv, key);
        } else if let Some(def) = export_builtin_def(key) {
            p.process_builtin(kv, key, def);
        } else {
            p.reject(
                key,
                "no served Kubernetes resource or CustomResourceDefinition owns this key",
                false,
            );
        }
    }

    let head = src.head_rev.max(1);
    for bkv in k3s_bootstrap {
        if !bkv.key.starts_with(b"/bootstrap/") {
            continue;
        }
        let c = bkv.create_rev.clamp(1, head);
        let m = bkv.mod_rev.clamp(c, head);
        p.kvs.push(ExportKv {
            key: bkv.key.clone(),
            value: bkv.value.clone(),
            create_rev: c,
            mod_rev: m,
            version: bkv.version.max(1),
            lease: 0,
        });
        p.report.k3s_bootstrap_keys += 1;
    }

    p.report.skipped.sort_by(|a, b| a.key.cmp(&b.key));
    p.report.rejects.sort_by(|a, b| a.key.cmp(&b.key));
    p.report.converted_ctbs.sort();
    p.report.converted_hpas.sort();
    p.report.csinode_drivers_stripped.sort();
    p.report
        .converted_local_pvs
        .sort_by(|a, b| a.name.cmp(&b.name));
    p.report.exported_keys = u64::try_from(p.kvs.len()).unwrap_or(u64::MAX);
    p.report.head_rev = head;
    p.report.compacted_rev = src.compacted_rev.min(head);

    let leases = p
        .leases
        .iter()
        .map(|(&ttl, &id)| ExportLease {
            id,
            ttl_secs: i64::from(ttl),
        })
        .collect();
    ExportPlan {
        kvs: p.kvs,
        leases,
        head_rev: head,
        compacted_rev: src.compacted_rev.min(head),
        report: p.report,
    }
}

/// The first few `key: reason` pairs of a refused export, so the operator
/// sees which object to fix without a second run.
fn reject_details<'a>(rejects: impl Iterator<Item = &'a Item>) -> String {
    const SHOWN: usize = 5;
    let mut out = String::new();
    let mut more = 0usize;
    for (i, r) in rejects.enumerate() {
        if i >= SHOWN {
            more += 1;
            continue;
        }
        if i > 0 {
            out.push_str("; ");
        }
        out.push_str(&r.key);
        out.push_str(": ");
        out.push_str(&r.reason);
    }
    if more > 0 {
        out.push_str("; (+");
        out.push_str(&more.to_string());
        out.push_str(" more)");
    }
    out
}

/// Encodes `plan` into a K3s-restorable etcd v3 snapshot, constructs its
/// [`ExportManifest`], and runs full export-time self-verification (both the
/// restore-prep check and a 1:1 key/value/revision check against `plan`).
pub fn encode_and_verify(
    mut plan: ExportPlan,
    skip_rejects: bool,
) -> Result<ExportedSnapshot, Error> {
    let mandatory = plan.report.rejects.iter().filter(|r| r.mandatory).count();
    if mandatory > 0 {
        let why = reject_details(plan.report.rejects.iter().filter(|r| r.mandatory));
        return Err(Error::new(
            ErrorKind::Rejected,
            format!(
                "{mandatory} mandatory export reject(s) cannot be overridden by --skip-rejects; nothing was exported: {why}"
            ),
        ));
    }
    if !plan.report.rejects.is_empty() && !skip_rejects {
        let n = plan.report.rejects.len();
        let why = reject_details(plan.report.rejects.iter());
        return Err(Error::new(
            ErrorKind::Rejected,
            format!("{n} key(s) rejected during export; nothing was exported: {why}"),
        ));
    }

    let (bytes, stats) =
        write_etcd_snapshot(&plan.kvs, &plan.leases, plan.head_rev, plan.compacted_rev)?;
    plan.head_rev = stats.head_rev;
    plan.compacted_rev = stats.compacted_rev;
    plan.report.head_rev = stats.head_rev;
    plan.report.compacted_rev = stats.compacted_rev;
    plan.report.exported_keys = u64::try_from(stats.key_count).unwrap_or(u64::MAX);

    let manifest = ExportManifest {
        format_version: MANIFEST_FORMAT_VERSION,
        source_rksnap_sha256: plan.report.source_rksnap_sha256.clone(),
        snapshot_sha256: rk_raft_store_snapshot::hex(&stats.file_sha256),
        snapshot_db_sha256: rk_raft_store_snapshot::hex(&stats.db_sha256),
        snapshot_bytes: u64::try_from(stats.total_bytes).unwrap_or(u64::MAX),
        exported_keys: u64::try_from(stats.key_count).unwrap_or(u64::MAX),
        head_rev: stats.head_rev,
        compacted_rev: stats.compacted_rev,
        secrets_encryption_mode: plan.report.secrets_encryption_mode.clone(),
        secrets_expected_prefix: plan.report.secrets_expected_prefix.clone(),
        encrypted_prefixes: plan.report.encrypted_prefixes.clone(),
        resources: plan.report.resources.clone(),
    };

    let manifest_json = manifest.to_json();
    let _verified = verify_export_bytes(&bytes, manifest_json.as_bytes())?;
    let back = bolt::read_etcd(&bytes)?;
    let mut expected: BTreeMap<&[u8], &ExportKv> = BTreeMap::new();
    for kv in &plan.kvs {
        expected.insert(kv.key.as_slice(), kv);
    }
    if back.kvs.len() != expected.len() {
        return Err(corrupt_export(
            "export self-check: decoded key count differs from plan",
        ));
    }
    for got in &back.kvs {
        let Some(want) = expected.get(got.key.as_slice()) else {
            return Err(corrupt_export("export self-check: unexpected key decoded"));
        };
        if got.value != want.value
            || got.create_rev != want.create_rev
            || got.mod_rev != want.mod_rev
            || got.version != want.version
            || got.lease != want.lease
        {
            return Err(corrupt_export(format!(
                "export self-check: entry `{}` differs after encode",
                String::from_utf8_lossy(&got.key)
            )));
        }
    }

    let want_leases: BTreeMap<i64, i64> = plan.leases.iter().map(|l| (l.id, l.ttl_secs)).collect();
    if bolt::read_etcd_leases(&bytes)? != want_leases {
        return Err(corrupt_export(
            "export self-check: decoded leases differ from plan",
        ));
    }

    Ok(ExportedSnapshot {
        bytes,
        stats,
        manifest,
        plan,
    })
}

#[cfg(test)]
#[path = "export_tests.rs"]
mod tests;
