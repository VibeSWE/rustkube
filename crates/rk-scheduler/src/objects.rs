//! [`ResourceObject`] newtypes over the generated types the scheduler watches
//! (`Pod`, `Node`, `Namespace`, plus the `Service` / `ReplicationController` /
//! `apps/v1` `ReplicaSet` / `StatefulSet` sources of the system-default
//! topology-spread selector, and the Track 09 `VolumeBinding` inputs
//! `PersistentVolumeClaim` / `PersistentVolume` / `StorageClass` /
//! `CSINode` / `CSIDriver` / `CSIStorageCapacity` / `VolumeAttachment`) and
//! writes (`Binding`,
//! `Event`, PreBind PV / PVC updates), encoded with
//! `rk-wire` (Kubernetes protobuf envelope or JSON).

use rk_api_apps::apps_v1::{ReplicaSet, StatefulSet};
use rk_api_coordination::Lease;
use rk_api_core::core_v1::{ReplicationController, Service};
use rk_api_core::{Binding, Event, Namespace, Node, PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_meta::ObjectMeta;
use rk_api_meta::schema::Message;
use rk_api_policy::PodDisruptionBudget;
use rk_api_resource::{
    DeviceClass, DeviceTaintRule, ResourceClaim, ResourceClaimTemplate, ResourceSlice,
};
use rk_api_scheduling::PriorityClass;
use rk_api_storage::{CSIDriver, CSINode, CSIStorageCapacity, StorageClass, VolumeAttachment};
use rk_client_api::{
    ClientError, ContentFormat, EncodedBody, GroupVersionKind, GroupVersionResource, ResourceObject,
};
use rk_wire::DecodeOptions;

/// Encodes `m` as `format` stamping `gvk` (protobuf envelope `TypeMeta`).
fn encode_message<M: Message>(
    m: &M,
    gvk: &GroupVersionKind,
    format: ContentFormat,
) -> Result<EncodedBody, ClientError> {
    let mut out = Vec::new();
    let res = match format {
        ContentFormat::Protobuf => {
            rk_wire::encode_protobuf_as(m, &gvk.api_version(), &gvk.kind, &mut out)
        }
        ContentFormat::Json => rk_wire::encode_json(m, &mut out),
        ContentFormat::Cbor => return Err(unsupported(format)),
    };
    res.map_err(|e| ClientError::codec(e.to_string()))?;
    Ok(EncodedBody::new(format, out))
}

/// Decodes a protobuf or JSON body into `M`.
fn decode_message<M: Message>(body: &EncodedBody) -> Result<M, ClientError> {
    let opts = DecodeOptions::default();
    let res = match body.format {
        ContentFormat::Protobuf => rk_wire::decode_protobuf(body.as_slice(), &opts),
        ContentFormat::Json => {
            let mut warnings = Vec::new();
            rk_wire::decode_json(body.as_slice(), &opts, &mut warnings)
        }
        ContentFormat::Cbor => return Err(unsupported(body.format)),
    };
    res.map_err(|e| ClientError::codec(e.to_string()))
}

#[cold]
#[inline(never)]
fn unsupported(format: ContentFormat) -> ClientError {
    ClientError::codec(format!(
        "rk-scheduler objects do not support {}",
        format.content_type()
    ))
}

macro_rules! core_object {
    ($(#[$doc:meta])* $name:ident($inner:ty), $resource:literal, $kind:literal, $namespaced:literal) => {
        typed_object!(
            $(#[$doc])* $name($inner),
            "", "v1", $resource, $kind, $namespaced
        );
    };
}

macro_rules! typed_object {
    ($(#[$doc:meta])* $name:ident($inner:ty), $group:literal, $version:literal, $resource:literal, $kind:literal, $namespaced:literal) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Default, PartialEq)]
        pub struct $name(pub $inner);

        impl ResourceObject for $name {
            fn gvr() -> GroupVersionResource {
                GroupVersionResource::new($group, $version, $resource)
            }

            fn gvk() -> GroupVersionKind {
                GroupVersionKind::new($group, $version, $kind)
            }

            fn is_namespaced() -> bool {
                $namespaced
            }

            fn metadata(&self) -> &ObjectMeta {
                &self.0.metadata
            }

            fn metadata_mut(&mut self) -> &mut ObjectMeta {
                &mut self.0.metadata
            }

            fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
                if format == ContentFormat::Json && self.0.type_meta.kind.is_empty() {
                    let mut stamped = self.0.clone();
                    stamped.type_meta = Self::type_meta();
                    return encode_message(&stamped, &Self::gvk(), format);
                }
                encode_message(&self.0, &Self::gvk(), format)
            }

            fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
                decode_message(body).map(Self)
            }
        }

        impl From<$inner> for $name {
            fn from(v: $inner) -> Self {
                Self(v)
            }
        }
    };
}

core_object!(
    /// `core/v1` `Pod` (`pods`).
    PodObject(Pod),
    "pods",
    "Pod",
    true
);
core_object!(
    /// `core/v1` `Node` (`nodes`, cluster-scoped).
    NodeObject(Node),
    "nodes",
    "Node",
    false
);
core_object!(
    /// `core/v1` `Namespace` (`namespaces`, cluster-scoped).
    NamespaceObject(Namespace),
    "namespaces",
    "Namespace",
    false
);
typed_object!(
    /// `coordination.k8s.io/v1` `Lease` (`leases`): the node Leases in
    /// `kube-node-lease` the renewal gate watches
    /// ([`crate::SchedulerOptions::renewal_gate`]).
    LeaseObject(Lease),
    "coordination.k8s.io",
    "v1",
    "leases",
    "Lease",
    true
);
core_object!(
    /// `core/v1` `Binding` (`pods/binding` request body).
    BindingObject(Binding),
    "bindings",
    "Binding",
    true
);
core_object!(
    /// `core/v1` `Event` (`events`).
    EventObject(Event),
    "events",
    "Event",
    true
);
core_object!(
    /// `core/v1` `Service` (`services`): default-spread selector source.
    ServiceObject(Service),
    "services",
    "Service",
    true
);
core_object!(
    /// `core/v1` `ReplicationController` (`replicationcontrollers`).
    ReplicationControllerObject(ReplicationController),
    "replicationcontrollers",
    "ReplicationController",
    true
);
typed_object!(
    /// `apps/v1` `ReplicaSet` (`replicasets`).
    ReplicaSetObject(ReplicaSet),
    "apps",
    "v1",
    "replicasets",
    "ReplicaSet",
    true
);
typed_object!(
    /// `apps/v1` `StatefulSet` (`statefulsets`).
    StatefulSetObject(StatefulSet),
    "apps",
    "v1",
    "statefulsets",
    "StatefulSet",
    true
);
core_object!(
    /// `core/v1` `PersistentVolumeClaim` (`persistentvolumeclaims`).
    PvcObject(PersistentVolumeClaim),
    "persistentvolumeclaims",
    "PersistentVolumeClaim",
    true
);
core_object!(
    /// `core/v1` `PersistentVolume` (`persistentvolumes`, cluster-scoped).
    PvObject(PersistentVolume),
    "persistentvolumes",
    "PersistentVolume",
    false
);
typed_object!(
    /// `storage.k8s.io/v1` `StorageClass` (`storageclasses`).
    StorageClassObject(StorageClass),
    "storage.k8s.io",
    "v1",
    "storageclasses",
    "StorageClass",
    false
);
typed_object!(
    /// `storage.k8s.io/v1` `CSINode` (`csinodes`).
    CsiNodeObject(CSINode),
    "storage.k8s.io",
    "v1",
    "csinodes",
    "CSINode",
    false
);
typed_object!(
    /// `storage.k8s.io/v1` `CSIDriver` (`csidrivers`).
    CsiDriverObject(CSIDriver),
    "storage.k8s.io",
    "v1",
    "csidrivers",
    "CSIDriver",
    false
);
typed_object!(
    /// `storage.k8s.io/v1` `CSIStorageCapacity` (`csistoragecapacities`).
    CsiStorageCapacityObject(CSIStorageCapacity),
    "storage.k8s.io",
    "v1",
    "csistoragecapacities",
    "CSIStorageCapacity",
    true
);
typed_object!(
    /// `storage.k8s.io/v1` `VolumeAttachment` (`volumeattachments`): a live
    /// attachment occupies a CSI slot on its node (`NodeVolumeLimits`).
    VolumeAttachmentObject(VolumeAttachment),
    "storage.k8s.io",
    "v1",
    "volumeattachments",
    "VolumeAttachment",
    false
);
typed_object!(
    /// `policy/v1` `PodDisruptionBudget` (`poddisruptionbudgets`): PDB-aware
    /// preemption victim selection (`DefaultPreemption`).
    PdbObject(PodDisruptionBudget),
    "policy",
    "v1",
    "poddisruptionbudgets",
    "PodDisruptionBudget",
    true
);
typed_object!(
    /// `scheduling.k8s.io/v1` `PriorityClass` (`priorityclasses`): priority
    /// value and `preemptionPolicy` resolution.
    PriorityClassObject(PriorityClass),
    "scheduling.k8s.io",
    "v1",
    "priorityclasses",
    "PriorityClass",
    false
);
typed_object!(
    /// `resource.k8s.io/v1` `DeviceClass` (`deviceclasses`): DRA device class
    /// CEL selectors.
    DeviceClassObject(DeviceClass),
    "resource.k8s.io",
    "v1",
    "deviceclasses",
    "DeviceClass",
    false
);
typed_object!(
    /// `resource.k8s.io/v1` `DeviceTaintRule` (`devicetaintrules`, KEP-5055):
    /// taints applied to the selected published devices.
    DeviceTaintRuleObject(DeviceTaintRule),
    "resource.k8s.io",
    "v1",
    "devicetaintrules",
    "DeviceTaintRule",
    false
);
typed_object!(
    /// `resource.k8s.io/v1` `ResourceSlice` (`resourceslices`): DRA device
    /// pools and node visibility.
    ResourceSliceObject(ResourceSlice),
    "resource.k8s.io",
    "v1",
    "resourceslices",
    "ResourceSlice",
    false
);
typed_object!(
    /// `resource.k8s.io/v1` `ResourceClaim` (`resourceclaims`): DRA claim
    /// specs, `status.allocation` and `status.reservedFor`.
    ResourceClaimObject(ResourceClaim),
    "resource.k8s.io",
    "v1",
    "resourceclaims",
    "ResourceClaim",
    true
);
typed_object!(
    /// `resource.k8s.io/v1` `ResourceClaimTemplate` (`resourceclaimtemplates`):
    /// DRA pod-owned claim template definitions.
    ResourceClaimTemplateObject(ResourceClaimTemplate),
    "resource.k8s.io",
    "v1",
    "resourceclaimtemplates",
    "ResourceClaimTemplate",
    true
);
