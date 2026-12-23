//! Typed bridge between generated `rk-api-*` structs and
//! [`rk_client_api::ResourceObject`].
//!
//! The generated API groups intentionally do not depend on `rk-client-api`, so
//! this module provides a single zero-cost newtype [`Kube<T>`] implementing
//! [`ResourceObject`] for every kind that implements the local [`ApiKind`]
//! descriptor trait, encoding through `rk-wire` (JSON and `k8s\0` protobuf).

use core::ops::{Deref, DerefMut};

use rk_api_admissionregistration::ValidatingAdmissionPolicy;
use rk_api_apps::{ControllerRevision, DaemonSet, Deployment, ReplicaSet, StatefulSet};
use rk_api_authentication::TokenReview;
use rk_api_authorization::SubjectAccessReview;
use rk_api_autoscaling::Scale;
use rk_api_batch::{CronJob, Job};
use rk_api_certificates::CertificateSigningRequest;
use rk_api_coordination::Lease;
use rk_api_core::{
    ConfigMap, Endpoints, Event, Namespace, Node, PersistentVolume, PersistentVolumeClaim, Pod,
    ReplicationController, ResourceQuota, Secret, Service, ServiceAccount,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::schema::Message;
use rk_api_meta::{ObjectMeta, PartialObjectMetadata, TypeMeta};
use rk_api_networking::{IPAddress, ServiceCIDR};
use rk_api_policy::PodDisruptionBudget;
use rk_api_rbac::ClusterRole;
use rk_api_resource::{
    DeviceClass, DeviceTaintRule, ResourceClaim, ResourceClaimTemplate, ResourceSlice,
};
use rk_api_storage::{CSIDriver, CSINode, StorageClass, VolumeAttachment, VolumeAttributesClass};
use rk_api_storagemigration::StorageVersionMigration;
use rk_client_api::{
    ClientError, ContentFormat, EncodedBody, GroupVersionKind, GroupVersionResource, ResourceObject,
};
use rk_wire::{DecodeOptions, FieldValidation, ScratchBuf, WireFormat};

/// Static descriptor of a served Kubernetes kind (`group/version`, kind,
/// plural resource, scope) plus metadata accessors.
pub trait ApiKind: Message + Clone + Send + Sync + Unpin + 'static {
    /// API group (`""` for the legacy core group).
    const GROUP: &'static str;
    /// API version.
    const VERSION: &'static str;
    /// Kind name.
    const KIND: &'static str;
    /// Plural lower-case resource name.
    const RESOURCE: &'static str;
    /// `true` for namespaced kinds.
    const NAMESPACED: bool;
    /// `apiVersion` string (`group/version` or `version`).
    const API_VERSION: &'static str;

    /// Borrows `metadata`.
    fn meta(&self) -> &ObjectMeta;
    /// Mutably borrows `metadata`.
    fn meta_mut(&mut self) -> &mut ObjectMeta;
    /// Mutably borrows the inline `TypeMeta`.
    fn type_meta_mut(&mut self) -> &mut TypeMeta;
    /// Borrows the inline `TypeMeta`.
    fn type_meta_ref(&self) -> &TypeMeta;
}

macro_rules! api_kind {
    ($ty:ty, $group:literal, $version:literal, $api_version:literal, $kind:literal, $resource:literal, $namespaced:literal) => {
        impl ApiKind for $ty {
            const GROUP: &'static str = $group;
            const VERSION: &'static str = $version;
            const KIND: &'static str = $kind;
            const RESOURCE: &'static str = $resource;
            const NAMESPACED: bool = $namespaced;
            const API_VERSION: &'static str = $api_version;

            #[inline]
            fn meta(&self) -> &ObjectMeta {
                &self.metadata
            }

            #[inline]
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.metadata
            }

            #[inline]
            fn type_meta_mut(&mut self) -> &mut TypeMeta {
                &mut self.type_meta
            }

            #[inline]
            fn type_meta_ref(&self) -> &TypeMeta {
                &self.type_meta
            }
        }
    };
}

api_kind!(Pod, "", "v1", "v1", "Pod", "pods", true);
api_kind!(
    ServiceCIDR,
    "networking.k8s.io",
    "v1",
    "networking.k8s.io/v1",
    "ServiceCIDR",
    "servicecidrs",
    false
);
api_kind!(
    IPAddress,
    "networking.k8s.io",
    "v1",
    "networking.k8s.io/v1",
    "IPAddress",
    "ipaddresses",
    false
);
api_kind!(
    ValidatingAdmissionPolicy,
    "admissionregistration.k8s.io",
    "v1",
    "admissionregistration.k8s.io/v1",
    "ValidatingAdmissionPolicy",
    "validatingadmissionpolicies",
    false
);
api_kind!(
    CertificateSigningRequest,
    "certificates.k8s.io",
    "v1",
    "certificates.k8s.io/v1",
    "CertificateSigningRequest",
    "certificatesigningrequests",
    false
);
api_kind!(
    TokenReview,
    "authentication.k8s.io",
    "v1",
    "authentication.k8s.io/v1",
    "TokenReview",
    "tokenreviews",
    false
);
api_kind!(
    SubjectAccessReview,
    "authorization.k8s.io",
    "v1",
    "authorization.k8s.io/v1",
    "SubjectAccessReview",
    "subjectaccessreviews",
    false
);
api_kind!(
    Lease,
    "coordination.k8s.io",
    "v1",
    "coordination.k8s.io/v1",
    "Lease",
    "leases",
    true
);
api_kind!(Service, "", "v1", "v1", "Service", "services", true);
api_kind!(Endpoints, "", "v1", "v1", "Endpoints", "endpoints", true);
api_kind!(Namespace, "", "v1", "v1", "Namespace", "namespaces", false);
api_kind!(Node, "", "v1", "v1", "Node", "nodes", false);
api_kind!(ConfigMap, "", "v1", "v1", "ConfigMap", "configmaps", true);
api_kind!(Event, "", "v1", "v1", "Event", "events", true);
api_kind!(Secret, "", "v1", "v1", "Secret", "secrets", true);
api_kind!(
    ServiceAccount,
    "",
    "v1",
    "v1",
    "ServiceAccount",
    "serviceaccounts",
    true
);
api_kind!(
    ReplicaSet,
    "apps",
    "v1",
    "apps/v1",
    "ReplicaSet",
    "replicasets",
    true
);
api_kind!(
    Deployment,
    "apps",
    "v1",
    "apps/v1",
    "Deployment",
    "deployments",
    true
);
api_kind!(
    StatefulSet,
    "apps",
    "v1",
    "apps/v1",
    "StatefulSet",
    "statefulsets",
    true
);
api_kind!(
    DaemonSet,
    "apps",
    "v1",
    "apps/v1",
    "DaemonSet",
    "daemonsets",
    true
);
api_kind!(
    ControllerRevision,
    "apps",
    "v1",
    "apps/v1",
    "ControllerRevision",
    "controllerrevisions",
    true
);
api_kind!(Job, "batch", "v1", "batch/v1", "Job", "jobs", true);
api_kind!(
    CronJob, "batch", "v1", "batch/v1", "CronJob", "cronjobs", true
);
api_kind!(
    rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler,
    "autoscaling",
    "v2",
    "autoscaling/v2",
    "HorizontalPodAutoscaler",
    "horizontalpodautoscalers",
    true
);
api_kind!(
    ReplicationController,
    "",
    "v1",
    "v1",
    "ReplicationController",
    "replicationcontrollers",
    true
);
api_kind!(
    ResourceQuota,
    "",
    "v1",
    "v1",
    "ResourceQuota",
    "resourcequotas",
    true
);
// The `/scale` subresource body of any scalable kind (generic PDB scale
// lookup); its served resource is the parent's.
api_kind!(
    Scale,
    "autoscaling",
    "v1",
    "autoscaling/v1",
    "Scale",
    "scale",
    true
);
api_kind!(
    PodDisruptionBudget,
    "policy",
    "v1",
    "policy/v1",
    "PodDisruptionBudget",
    "poddisruptionbudgets",
    true
);
api_kind!(
    EndpointSlice,
    "discovery.k8s.io",
    "v1",
    "discovery.k8s.io/v1",
    "EndpointSlice",
    "endpointslices",
    true
);

api_kind!(
    PersistentVolume,
    "",
    "v1",
    "v1",
    "PersistentVolume",
    "persistentvolumes",
    false
);
api_kind!(
    PersistentVolumeClaim,
    "",
    "v1",
    "v1",
    "PersistentVolumeClaim",
    "persistentvolumeclaims",
    true
);
api_kind!(
    StorageClass,
    "storage.k8s.io",
    "v1",
    "storage.k8s.io/v1",
    "StorageClass",
    "storageclasses",
    false
);
api_kind!(
    CSINode,
    "storage.k8s.io",
    "v1",
    "storage.k8s.io/v1",
    "CSINode",
    "csinodes",
    false
);
api_kind!(
    CSIDriver,
    "storage.k8s.io",
    "v1",
    "storage.k8s.io/v1",
    "CSIDriver",
    "csidrivers",
    false
);
api_kind!(
    VolumeAttachment,
    "storage.k8s.io",
    "v1",
    "storage.k8s.io/v1",
    "VolumeAttachment",
    "volumeattachments",
    false
);
api_kind!(
    VolumeAttributesClass,
    "storage.k8s.io",
    "v1",
    "storage.k8s.io/v1",
    "VolumeAttributesClass",
    "volumeattributesclasses",
    false
);
api_kind!(
    DeviceClass,
    "resource.k8s.io",
    "v1",
    "resource.k8s.io/v1",
    "DeviceClass",
    "deviceclasses",
    false
);
api_kind!(
    ResourceClaim,
    "resource.k8s.io",
    "v1",
    "resource.k8s.io/v1",
    "ResourceClaim",
    "resourceclaims",
    true
);
api_kind!(
    ResourceClaimTemplate,
    "resource.k8s.io",
    "v1",
    "resource.k8s.io/v1",
    "ResourceClaimTemplate",
    "resourceclaimtemplates",
    true
);
api_kind!(
    ResourceSlice,
    "resource.k8s.io",
    "v1",
    "resource.k8s.io/v1",
    "ResourceSlice",
    "resourceslices",
    false
);
api_kind!(
    DeviceTaintRule,
    "resource.k8s.io",
    "v1",
    "resource.k8s.io/v1",
    "DeviceTaintRule",
    "devicetaintrules",
    false
);
api_kind!(
    StorageVersionMigration,
    "storagemigration.k8s.io",
    "v1",
    "storagemigration.k8s.io/v1",
    "StorageVersionMigration",
    "storageversionmigrations",
    false
);
api_kind!(
    ClusterRole,
    "rbac.authorization.k8s.io",
    "v1",
    "rbac.authorization.k8s.io/v1",
    "ClusterRole",
    "clusterroles",
    false
);

/// Zero-cost [`ResourceObject`] newtype over a generated [`ApiKind`] struct.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Kube<T>(pub T);

impl<T: ApiKind> Kube<T> {
    /// Wraps `obj`, stamping its `apiVersion`/`kind` when empty.
    #[must_use]
    pub fn new(mut obj: T) -> Self {
        stamp_type_meta::<T>(obj.type_meta_mut());
        Self(obj)
    }

    /// Unwraps the inner object.
    #[inline]
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Kube<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for Kube<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

fn stamp_type_meta<T: ApiKind>(tm: &mut TypeMeta) {
    if tm.api_version.is_empty() {
        T::API_VERSION.clone_into(&mut tm.api_version);
    }
    if tm.kind.is_empty() {
        T::KIND.clone_into(&mut tm.kind);
    }
}

/// Maps a client [`ContentFormat`] onto an `rk-wire` [`WireFormat`].
pub fn wire_format(format: ContentFormat) -> Result<WireFormat, ClientError> {
    match format {
        ContentFormat::Json => Ok(WireFormat::Json),
        ContentFormat::Protobuf => Ok(WireFormat::Protobuf),
        other => Err(unsupported_format(other)),
    }
}

#[cold]
#[inline(never)]
fn unsupported_format(format: ContentFormat) -> ClientError {
    ClientError::codec(format!("unsupported wire format: {format}"))
}

#[cold]
#[inline(never)]
fn codec_err(err: &rk_wire::WireError) -> ClientError {
    ClientError::codec(err.to_string())
}

/// Encodes any [`Message`] in `format`.
pub fn encode_message<M: Message>(
    m: &M,
    format: ContentFormat,
) -> Result<EncodedBody, ClientError> {
    let wire = wire_format(format)?;
    let mut scratch = ScratchBuf::new();
    let mut out = Vec::new();
    rk_wire::encode(m, wire, false, &mut out, &mut scratch).map_err(|e| codec_err(&e))?;
    Ok(EncodedBody::new(format, out))
}

/// Decodes any [`Message`] from `body`.
pub fn decode_message<M: Message>(body: &EncodedBody) -> Result<M, ClientError> {
    let wire = wire_format(body.format)?;
    let mut warnings = Vec::new();
    rk_wire::decode(
        body.as_slice(),
        wire,
        &DecodeOptions::default(),
        &mut warnings,
    )
    .map_err(|e| codec_err(&e))
}

impl<T: ApiKind> ResourceObject for Kube<T> {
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
        let tm = self.0.type_meta_ref();
        if tm.api_version.is_empty() || tm.kind.is_empty() {
            let mut stamped = self.0.clone();
            stamp_type_meta::<T>(stamped.type_meta_mut());
            return encode_message(&stamped, format);
        }
        encode_message(&self.0, format)
    }

    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        decode_message::<T>(body).map(Self)
    }
}

/// Decodes only `metadata` from an arbitrary object payload (any kind), the
/// moral equivalent of a `PartialObjectMetadata` metadata-only client.
pub fn decode_object_meta(body: &EncodedBody) -> Result<ObjectMeta, ClientError> {
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        ..DecodeOptions::default()
    };
    let partial: PartialObjectMetadata = match body.format {
        ContentFormat::Json => {
            let mut warnings = Vec::new();
            rk_wire::decode_json(body.as_slice(), &opts, &mut warnings)
                .map_err(|e| codec_err(&e))?
        }
        ContentFormat::Protobuf => {
            let unknown = rk_wire::parse_unknown(body.as_slice()).map_err(|e| codec_err(&e))?;
            rk_wire::decode_protobuf_body(unknown.raw, &opts).map_err(|e| codec_err(&e))?
        }
        other => return Err(unsupported_format(other)),
    };
    Ok(partial.metadata)
}

/// Builds the `apiVersion` string for a [`GroupVersionResource`].
#[must_use]
pub fn api_version_of(gvr: &GroupVersionResource) -> String {
    gvr.api_version()
}

const _: () = assert!(core::mem::size_of::<Kube<Pod>>() == core::mem::size_of::<Pod>());
