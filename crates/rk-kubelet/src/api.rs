//! [`Typed<T>`]: the zero-dependency bridge between generated `rk-api-*`
//! structs and [`rk_client_api::ResourceObject`], encoding with `rk-wire`'s
//! descriptor-driven protobuf / JSON codecs. The same bridge serves `Loopback`
//! (in-process RustKube) and `Remote` (K3s) transports.

use core::ops::{Deref, DerefMut};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_api_authentication::TokenRequest;
use rk_api_certificates::{ClusterTrustBundle, PodCertificateRequest};
use rk_api_coordination::Lease;
use rk_api_core::core_v1 as v1;
use rk_api_meta::schema::Message;
use rk_api_meta::wellknown::{MicroTime, Time};
use rk_api_meta::{ObjectMeta, TypeMeta};
use rk_api_node::RuntimeClass;
use rk_api_resource::{ResourceClaim, ResourceSlice};
use rk_api_storage::{CSIDriver, VolumeAttachment};
use rk_client_api::{
    ClientError, ContentFormat, EncodedBody, GroupVersionKind, GroupVersionResource, ResourceObject,
};
use rk_wire::DecodeOptions;

/// Static routing facts for a generated Kubernetes kind.
pub trait KubeKind: Message + Clone + PartialEq + Send + Sync + Unpin + 'static {
    /// API group (`""` = core).
    const GROUP: &'static str;
    /// API version.
    const VERSION: &'static str;
    /// Lower-case plural resource.
    const RESOURCE: &'static str;
    /// Kind.
    const KIND: &'static str;
    /// Namespaced?
    const NAMESPACED: bool;
    /// Borrows `metadata`.
    fn meta(&self) -> &ObjectMeta;
    /// Mutably borrows `metadata`.
    fn meta_mut(&mut self) -> &mut ObjectMeta;
    /// Borrows the inline `TypeMeta`.
    fn type_meta(&self) -> &TypeMeta;
    /// Mutably borrows the inline `TypeMeta`.
    fn type_meta_mut(&mut self) -> &mut TypeMeta;
}

macro_rules! kube_kind {
    ($ty:ty, $group:expr, $version:expr, $resource:expr, $kind:expr, $ns:expr) => {
        impl KubeKind for $ty {
            const GROUP: &'static str = $group;
            const VERSION: &'static str = $version;
            const RESOURCE: &'static str = $resource;
            const KIND: &'static str = $kind;
            const NAMESPACED: bool = $ns;
            fn meta(&self) -> &ObjectMeta {
                &self.metadata
            }
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.metadata
            }
            fn type_meta(&self) -> &TypeMeta {
                &self.type_meta
            }
            fn type_meta_mut(&mut self) -> &mut TypeMeta {
                &mut self.type_meta
            }
        }
    };
}

kube_kind!(v1::Pod, "", "v1", "pods", "Pod", true);
kube_kind!(v1::Node, "", "v1", "nodes", "Node", false);
kube_kind!(v1::Event, "", "v1", "events", "Event", true);
kube_kind!(v1::ConfigMap, "", "v1", "configmaps", "ConfigMap", true);
kube_kind!(v1::Secret, "", "v1", "secrets", "Secret", true);
kube_kind!(v1::Service, "", "v1", "services", "Service", true);
kube_kind!(
    v1::ServiceAccount,
    "",
    "v1",
    "serviceaccounts",
    "ServiceAccount",
    true
);
kube_kind!(
    ClusterTrustBundle,
    "certificates.k8s.io",
    "v1",
    "clustertrustbundles",
    "ClusterTrustBundle",
    false
);
kube_kind!(
    PodCertificateRequest,
    "certificates.k8s.io",
    "v1",
    "podcertificaterequests",
    "PodCertificateRequest",
    true
);
kube_kind!(
    ResourceClaim,
    "resource.k8s.io",
    "v1",
    "resourceclaims",
    "ResourceClaim",
    true
);
kube_kind!(
    ResourceSlice,
    "resource.k8s.io",
    "v1",
    "resourceslices",
    "ResourceSlice",
    false
);
kube_kind!(
    v1::PersistentVolumeClaim,
    "",
    "v1",
    "persistentvolumeclaims",
    "PersistentVolumeClaim",
    true
);
kube_kind!(
    v1::PersistentVolume,
    "",
    "v1",
    "persistentvolumes",
    "PersistentVolume",
    false
);
kube_kind!(Lease, "coordination.k8s.io", "v1", "leases", "Lease", true);
kube_kind!(
    TokenRequest,
    "authentication.k8s.io",
    "v1",
    "serviceaccounts",
    "TokenRequest",
    true
);
kube_kind!(
    RuntimeClass,
    "node.k8s.io",
    "v1",
    "runtimeclasses",
    "RuntimeClass",
    false
);
kube_kind!(
    CSIDriver,
    "storage.k8s.io",
    "v1",
    "csidrivers",
    "CSIDriver",
    false
);
kube_kind!(
    VolumeAttachment,
    "storage.k8s.io",
    "v1",
    "volumeattachments",
    "VolumeAttachment",
    false
);

/// A generated API object usable with every typed [`rk_client_api::RkClient`] verb.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Typed<T>(pub T);

/// `Typed<v1::Pod>`.
pub type PodObj = Typed<v1::Pod>;
/// `Typed<v1::Node>`.
pub type NodeObj = Typed<v1::Node>;
/// `Typed<Lease>`.
pub type LeaseObj = Typed<Lease>;
/// `Typed<v1::Event>`.
pub type EventObj = Typed<v1::Event>;
/// `Typed<v1::ConfigMap>`.
pub type ConfigMapObj = Typed<v1::ConfigMap>;
/// `Typed<v1::Secret>`.
pub type SecretObj = Typed<v1::Secret>;
/// `Typed<v1::Service>` (service-link environment variables).
pub type ServiceObj = Typed<v1::Service>;
/// `Typed<ResourceClaim>` (`resource.k8s.io/v1`).
pub type ResourceClaimObj = Typed<ResourceClaim>;
/// `Typed<ResourceSlice>` (`resource.k8s.io/v1`).
pub type ResourceSliceObj = Typed<ResourceSlice>;

/// Builds a kubelet `Service` informer with `managedFields` and unused fields
/// stripped on ingest (preserving only `metadata.name`, `metadata.namespace`,
/// `spec.clusterIP`, and `spec.ports` for service-link env vars).
pub(crate) fn new_service_informer(
    ctx: rk_client_api::RequestContext,
) -> Option<rk_informer::SharedIndexInformer<ServiceObj>> {
    let mut scfg = rk_informer::InformerConfig::new().with_strip_managed_fields(true);
    scfg.request_context = ctx;
    rk_informer::SharedIndexInformer::with_transform(
        scfg,
        std::sync::Arc::new(strip_service_for_env),
    )
    .ok()
}

/// Strips fields unused by kubelet service-link env generation (`metadata.name`,
/// `metadata.namespace`, `spec.clusterIP`, `spec.ports` are preserved).
pub(crate) fn strip_service_for_env(svc: &mut ServiceObj) {
    let s = &mut svc.0;
    s.metadata.managed_fields = Vec::new();
    s.metadata.labels = None;
    s.metadata.annotations = None;
    s.metadata.owner_references = Vec::new();
    s.metadata.finalizers = Vec::new();
    let cluster_ip = core::mem::take(&mut s.spec.cluster_ip);
    let ports = core::mem::take(&mut s.spec.ports);
    s.spec = v1::ServiceSpec {
        cluster_ip,
        ports,
        ..v1::ServiceSpec::default()
    };
    s.status = Default::default();
}
/// `Typed<v1::ServiceAccount>`.
pub type ServiceAccountObj = Typed<v1::ServiceAccount>;
/// `Typed<ClusterTrustBundle>`.
pub type ClusterTrustBundleObj = Typed<ClusterTrustBundle>;
/// `Typed<PodCertificateRequest>`.
pub type PodCertificateRequestObj = Typed<PodCertificateRequest>;
/// `Typed<v1::PersistentVolumeClaim>`.
pub type PvcObj = Typed<v1::PersistentVolumeClaim>;
/// `Typed<v1::PersistentVolume>`.
pub type PvObj = Typed<v1::PersistentVolume>;
/// `Typed<TokenRequest>`.
pub type TokenRequestObj = Typed<TokenRequest>;
/// `Typed<RuntimeClass>` (`node.k8s.io/v1`).
pub type RuntimeClassObj = Typed<RuntimeClass>;
/// `Typed<CSIDriver>`.
pub type CsiDriverObj = Typed<CSIDriver>;
/// `Typed<VolumeAttachment>`.
pub type VolumeAttachmentObj = Typed<VolumeAttachment>;

impl<T> Deref for Typed<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for Typed<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

/// Decoder limits for objects read from the API server.
#[must_use]
pub fn decode_options() -> DecodeOptions {
    DecodeOptions::default()
}

/// Encodes `m` in `format`.
///
/// # Errors
/// Codec failure; `Cbor` is not implemented by `rk-wire` and is rejected
/// explicitly (never silently re-labelled as JSON).
pub fn encode_message<M: Message>(
    m: &M,
    format: ContentFormat,
) -> Result<EncodedBody, ClientError> {
    let mut out = Vec::new();
    match format {
        ContentFormat::Protobuf => {
            rk_wire::encode_protobuf(m, &mut out).map_err(|e| ClientError::codec(e.to_string()))?;
            Ok(EncodedBody::protobuf(out))
        }
        ContentFormat::Json => {
            rk_wire::encode_json(m, &mut out).map_err(|e| ClientError::codec(e.to_string()))?;
            Ok(EncodedBody::json(out))
        }
        ContentFormat::Cbor => Err(cbor_unsupported()),
    }
}

#[cold]
#[inline(never)]
fn cbor_unsupported() -> ClientError {
    ClientError::codec("unsupported content format: CBOR (rk-kubelet speaks protobuf / JSON)")
}

/// Decodes `body` into `M` according to its declared format.
///
/// # Errors
/// Codec failure; `Cbor` bodies are rejected explicitly.
pub fn decode_message<M: Message>(body: &EncodedBody) -> Result<M, ClientError> {
    let opts = decode_options();
    match body.format {
        ContentFormat::Protobuf => rk_wire::decode_protobuf(body.as_slice(), &opts)
            .map_err(|e| ClientError::codec(e.to_string())),
        ContentFormat::Json => {
            let mut warnings = Vec::new();
            rk_wire::decode_json(body.as_slice(), &opts, &mut warnings)
                .map_err(|e| ClientError::codec(e.to_string()))
        }
        ContentFormat::Cbor => Err(cbor_unsupported()),
    }
}

impl<T: KubeKind> ResourceObject for Typed<T> {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::new(T::GROUP, T::VERSION, T::RESOURCE)
    }

    fn gvk() -> GroupVersionKind {
        GroupVersionKind::new(T::GROUP, T::VERSION, T::KIND)
    }

    fn is_namespaced() -> bool {
        T::NAMESPACED
    }

    fn metadata(&self) -> &ObjectMeta {
        self.0.meta()
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        self.0.meta_mut()
    }

    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        // The envelope is always the canonical `apiVersion` / `kind` of `T`,
        // whatever the in-memory object carried (empty, stale or foreign).
        let tm = self.0.type_meta();
        let api_version = Self::gvk().api_version();
        if tm.api_version == api_version && tm.kind == T::KIND {
            return encode_message(&self.0, format);
        }
        let mut stamped = self.0.clone();
        *stamped.type_meta_mut() = TypeMeta {
            api_version,
            kind: T::KIND.to_owned(),
        };
        encode_message(&stamped, format)
    }

    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        decode_message(body).map(Typed)
    }
}

/// Wall-clock `SystemTime` → `metav1.Time` (second precision, like upstream).
#[must_use]
pub fn to_time(t: SystemTime) -> Time {
    Time::from_system_time(t).truncate_to_seconds()
}

/// Wall-clock `SystemTime` → `metav1.MicroTime`.
#[must_use]
pub fn to_micro_time(t: SystemTime) -> MicroTime {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    MicroTime::from_unix(
        i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        i64::from(d.subsec_nanos()),
    )
    .truncate_to_micros()
}

/// Nanoseconds since the epoch → `metav1.Time` (`0` → zero time).
#[must_use]
pub fn ns_to_time(ns: u64) -> Time {
    if ns == 0 {
        return Time::default();
    }
    let secs = i64::try_from(ns / 1_000_000_000).unwrap_or(i64::MAX);
    Time::from_unix_seconds(secs)
}

/// `SystemTime` → nanoseconds since the epoch (saturating).
#[must_use]
pub fn system_time_ns(t: SystemTime) -> u64 {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// `metav1.Time` → `SystemTime` (`None` for the zero time).
#[must_use]
pub fn time_to_system(t: &Time) -> Option<SystemTime> {
    if t.is_zero() {
        None
    } else {
        t.to_system_time()
    }
}

/// `"<namespace>/<name>"`.
#[must_use]
pub fn full_name(meta: &ObjectMeta) -> String {
    format!("{}/{}", meta.namespace, meta.name)
}

/// Writes `s` as an RFC 8259 JSON string literal (including quotes) into `out`.
pub(crate) fn write_json_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for b in s.bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\x08' => out.extend_from_slice(b"\\b"),
            b'\x0c' => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c if c < 0x20 => {
                let hex = |n: u8| if n < 10 { b'0' + n } else { b'a' + (n - 10) };
                out.extend_from_slice(b"\\u00");
                out.push(hex(c >> 4));
                out.push(hex(c & 0x0f));
            }
            c => out.push(c),
        }
    }
    out.push(b'"');
}

/// Appends `"<key>":<raw_value>` inside a JSON object buffer ending in `}`.
pub(crate) fn append_json_field(obj: &mut Vec<u8>, key: &str, raw_value: &[u8]) {
    if obj.last() != Some(&b'}') {
        return;
    }
    obj.pop();
    if obj.last() != Some(&b'{') {
        obj.push(b',');
    }
    write_json_str(key, obj);
    obj.push(b':');
    obj.extend_from_slice(raw_value);
    obj.push(b'}');
}

/// Encodes `m` as compact Kubernetes JSON bytes.
pub(crate) fn encode_json_bytes<M: Message>(m: &M) -> Result<Vec<u8>, ClientError> {
    let mut out = Vec::new();
    rk_wire::encode_json(m, &mut out).map_err(|e| ClientError::codec(e.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_round_trips_protobuf_and_json() {
        let mut pod = v1::Pod::default();
        pod.metadata.name = "web".to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.metadata.uid = "u-1".to_owned();
        pod.spec.node_name = "n1".to_owned();
        pod.status.phase = "Running".to_owned();
        let obj = Typed(pod);
        for format in [ContentFormat::Protobuf, ContentFormat::Json] {
            let body = obj.encode(format).expect("encode");
            let back = PodObj::decode(&body).expect("decode");
            assert_eq!(back.0.metadata.name, "web");
            assert_eq!(back.0.spec.node_name, "n1");
            assert_eq!(back.0.status.phase, "Running");
        }
        assert_eq!(PodObj::gvr().api_version(), "v1");
        assert_eq!(LeaseObj::gvr().api_version(), "coordination.k8s.io/v1");
    }

    #[test]
    fn encode_always_stamps_canonical_type_meta_and_rejects_cbor() {
        let mut pod = v1::Pod::default();
        pod.metadata.name = "web".to_owned();
        pod.type_meta = TypeMeta {
            api_version: "apps/v1".to_owned(),
            kind: "Deployment".to_owned(),
        };
        let body = Typed(pod).encode(ContentFormat::Json).expect("encode");
        let back = PodObj::decode(&body).expect("decode");
        assert_eq!(back.0.type_meta.api_version, "v1");
        assert_eq!(back.0.type_meta.kind, "Pod");
        let lease = LeaseObj::default();
        let back =
            LeaseObj::decode(&lease.encode(ContentFormat::Json).expect("encode")).expect("decode");
        assert_eq!(back.0.type_meta.api_version, "coordination.k8s.io/v1");
        assert_eq!(back.0.type_meta.kind, "Lease");
        assert!(lease.encode(ContentFormat::Cbor).is_err());
        let json = lease.encode(ContentFormat::Json).expect("encode");
        let cbor = EncodedBody {
            format: ContentFormat::Cbor,
            ..json
        };
        assert!(LeaseObj::decode(&cbor).is_err());
    }

    #[test]
    fn time_helpers() {
        assert!(ns_to_time(0).is_zero());
        assert_eq!(ns_to_time(5_500_000_000).unix_seconds(), 5);
        let t = UNIX_EPOCH + Duration::from_millis(1_500);
        assert_eq!(to_time(t).unix_seconds(), 1);
        assert_eq!(system_time_ns(t), 1_500_000_000);
    }
}
