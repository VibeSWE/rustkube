//! Kubernetes storage.k8s.io/v1 Table printers.
use rk_api_meta::{ListMeta, Table};
use rk_api_storage::{
    CSIDriver, CSINode, CSIStorageCapacity, StorageClass, TokenRequest, VolumeAttachment,
    VolumeAttributesClass,
};
use rk_wire::table::{AGE, Column, NAME, col};
use rk_wire::{TableOptions, WireError};

use super::dispatch;

const STORAGE_CLASS_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Provisioner",
        "string",
        "provisioner indicates the type of the provisioner.",
    ),
    col(
        "ReclaimPolicy",
        "string",
        "reclaimPolicy controls the reclaimPolicy for dynamically provisioned PersistentVolumes of this storage class. Defaults to Delete.",
    ),
    col(
        "VolumeBindingMode",
        "string",
        "volumeBindingMode indicates how PersistentVolumeClaims should be provisioned and bound.  When unset, VolumeBindingImmediate is used. This field is only honored by servers that enable the VolumeScheduling feature.",
    ),
    col(
        "AllowVolumeExpansion",
        "string",
        "allowVolumeExpansion shows whether the storage class allow volume expand.",
    ),
    AGE,
];

/// `storageutil.IsDefaultAnnotation`.
fn is_default_storage_class(sc: &StorageClass) -> bool {
    let annotation = |k: &str| {
        sc.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(k))
            .is_some_and(|v| v == "true")
    };
    annotation("storageclass.kubernetes.io/is-default-class")
        || annotation("storageclass.beta.kubernetes.io/is-default-class")
}

/// `getEffectiveDefaultStorageClass`: of the classes carrying the default
/// annotation, the most recently created one (ties: the smallest name).
fn effective_default_storage_class(items: &[StorageClass]) -> Option<&str> {
    items
        .iter()
        .filter(|sc| is_default_storage_class(sc))
        .min_by(|a, b| {
            b.metadata
                .creation_timestamp
                .cmp(&a.metadata.creation_timestamp)
                .then_with(|| a.metadata.name.cmp(&b.metadata.name))
        })
        .map(|sc| sc.metadata.name.as_str())
        .filter(|name| !name.is_empty())
}

/// Server-side `Table` for `storage.k8s.io/v1` `StorageClass` (upstream
/// `printStorageClass` / `printStorageClassList`: only a LIST marks the
/// effective default class with ` (default)`).
pub fn storage_class(
    items: &[StorageClass],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    let default = match list {
        Some(_) => effective_default_storage_class(items),
        None => None,
    };
    dispatch(items, list, STORAGE_CLASS_COLUMNS, opts, |sc, now, row| {
        if default == Some(sc.metadata.name.as_str()) {
            row.push_formatted(format_args!("{} (default)", sc.metadata.name));
        } else {
            row.push_str(&sc.metadata.name);
        }
        row.push_str(&sc.provisioner);
        row.push_str(sc.reclaim_policy.as_deref().unwrap_or("Delete"));
        row.push_str(sc.volume_binding_mode.as_deref().unwrap_or("Immediate"));
        row.push_bool(sc.allow_volume_expansion.unwrap_or(false));
        row.push_age(&sc.metadata.creation_timestamp, now);
    })
}

const CSI_DRIVER_COLUMNS: &[Column] = &[
    NAME,
    col(
        "AttachRequired",
        "boolean",
        "attachRequired indicates this CSI volume driver requires an attach operation (because it implements the CSI ControllerPublishVolume() method), and that the Kubernetes attach detach controller should call the attach volume interface which checks the volumeattachment status and waits until the volume is attached before proceeding to mounting. The CSI external-attacher coordinates with CSI volume driver and updates the volumeattachment status when the attach operation is complete. If the value is specified to false, the attach operation will be skipped. Otherwise the attach operation will be called.\n\nThis field is immutable.",
    ),
    col(
        "PodInfoOnMount",
        "boolean",
        "podInfoOnMount indicates this CSI volume driver requires additional pod information (like podName, podUID, etc.) during mount operations, if set to true. If set to false, pod information will not be passed on mount. Default is false.\n\nThe CSI driver specifies podInfoOnMount as part of driver deployment. If true, Kubelet will pass pod information as VolumeContext in the CSI NodePublishVolume() calls. The CSI driver is responsible for parsing and validating the information passed in as VolumeContext.\n\nThe following VolumeContext will be passed if podInfoOnMount is set to true. This list might grow, but the prefix will be used. \"csi.storage.k8s.io/pod.name\": pod.Name \"csi.storage.k8s.io/pod.namespace\": pod.Namespace \"csi.storage.k8s.io/pod.uid\": string(pod.UID) \"csi.storage.k8s.io/ephemeral\": \"true\" if the volume is an ephemeral inline volume\n                                defined by a CSIVolumeSource, otherwise \"false\"\n\n\"csi.storage.k8s.io/ephemeral\" is a new feature in Kubernetes 1.16. It is only required for drivers which support both the \"Persistent\" and \"Ephemeral\" VolumeLifecycleMode. Other drivers can leave pod info disabled and/or ignore this field. As Kubernetes 1.15 doesn't support this field, drivers can only support one mode when deployed on such a cluster and the deployment determines which mode that is, for example via a command line parameter of the driver.\n\nThis field was immutable in Kubernetes < 1.29 and now is mutable.",
    ),
    col(
        "StorageCapacity",
        "boolean",
        "storageCapacity indicates that the CSI volume driver wants pod scheduling to consider the storage capacity that the driver deployment will report by creating CSIStorageCapacity objects with capacity information, if set to true.\n\nThe check can be enabled immediately when deploying a driver. In that case, provisioning new volumes with late binding will pause until the driver deployment has published some suitable CSIStorageCapacity object.\n\nAlternatively, the driver can be deployed with the field unset or false and it can be flipped later when storage capacity information has been published.\n\nThis field was immutable in Kubernetes <= 1.22 and now is mutable.",
    ),
    col(
        "TokenRequests",
        "string",
        "tokenRequests indicates the CSI driver needs pods' service account tokens it is mounting volume for to do necessary authentication. Kubelet will pass the tokens in VolumeContext in the CSI NodePublishVolume calls. The CSI driver should parse and validate the following VolumeContext: \"csi.storage.k8s.io/serviceAccount.tokens\": {\n  \"<audience>\": {\n    \"token\": <token>,\n    \"expirationTimestamp\": <expiration timestamp in RFC3339>,\n  },\n  ...\n}\n\nNote: Audience in each TokenRequest should be different and at most one token is empty string. To receive a new token after expiry, RequiresRepublish can be used to trigger NodePublishVolume periodically.",
    ),
    col(
        "RequiresRepublish",
        "boolean",
        "requiresRepublish indicates the CSI driver wants `NodePublishVolume` being periodically called to reflect any possible change in the mounted volume. This field defaults to false.\n\nNote: After a successful initial NodePublishVolume call, subsequent calls to NodePublishVolume should only update the contents of the volume. New mount points will not be seen by a running container.",
    ),
    col(
        "Modes",
        "string",
        "volumeLifecycleModes defines what kind of volumes this CSI volume driver supports. The default if the list is empty is \"Persistent\", which is the usage defined by the CSI specification and implemented in Kubernetes via the usual PV/PVC mechanism.\n\nThe other mode is \"Ephemeral\". In this mode, volumes are defined inline inside the pod spec with CSIVolumeSource and their lifecycle is tied to the lifecycle of that pod. A driver has to be aware of this because it is only going to get a NodePublishVolume call for such a volume.\n\nFor more information about implementing this mode, see https://kubernetes-csi.github.io/docs/ephemeral-local-volumes.html A driver can support one or more of these modes and more modes may be added in the future.\n\nThis field is beta. This field is immutable.",
    ),
    AGE,
];

struct Audiences<'a>(&'a [TokenRequest]);

impl std::fmt::Display for Audiences<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, request) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            f.write_str(&request.audience)?;
        }
        Ok(())
    }
}

/// Server-side `Table` for `storage.k8s.io/v1` `CSIDriver` (upstream
/// `printCSIDriver`).
pub fn csi_driver(
    items: &[CSIDriver],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, CSI_DRIVER_COLUMNS, opts, |d, now, row| {
        let spec = &d.spec;
        row.push_str(&d.metadata.name);
        row.push_bool(spec.attach_required.unwrap_or(true));
        row.push_bool(spec.pod_info_on_mount.unwrap_or(false));
        row.push_bool(spec.storage_capacity.unwrap_or(false));
        match spec.token_requests.as_slice() {
            [] => row.push_str("<unset>"),
            [only] => row.push_str(&only.audience),
            many => row.push_formatted(format_args!("{}", Audiences(many))),
        }
        row.push_bool(spec.requires_republish.unwrap_or(false));
        match spec.volume_lifecycle_modes.as_slice() {
            [] => row.push_str("<none>"),
            [one] if one.is_empty() => row.push_str("<none>"),
            [one] => row.push_str(one),
            [a, b] => row.push_formatted(format_args!("{a},{b}")),
            other => row.push_str(&other.join(",")),
        }
        row.push_age(&d.metadata.creation_timestamp, now);
    })
}

const CSI_NODE_COLUMNS: &[Column] = &[
    NAME,
    col(
        "Drivers",
        "integer",
        "Drivers indicates the number of CSI drivers registered on the node",
    ),
    AGE,
];

/// Server-side `Table` for `storage.k8s.io/v1` `CSINode` (upstream
/// `printCSINode`).
pub fn csi_node(
    items: &[CSINode],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(items, list, CSI_NODE_COLUMNS, opts, |n, now, row| {
        let drivers = n.spec.drivers.as_deref().map_or(0, <[_]>::len);
        row.push_str(&n.metadata.name);
        row.push_int(i64::try_from(drivers).unwrap_or(i64::MAX));
        row.push_age(&n.metadata.creation_timestamp, now);
    })
}

const CSI_STORAGE_CAPACITY_COLUMNS: &[Column] = &[
    NAME,
    col(
        "StorageClassName",
        "string",
        "storageClassName represents the name of the StorageClass that the reported capacity applies to. It must meet the same requirements as the name of a StorageClass object (non-empty, DNS subdomain). If that object no longer exists, the CSIStorageCapacity object is obsolete and should be removed by its creator. This field is immutable.",
    ),
    col(
        "Capacity",
        "string",
        "capacity is the value reported by the CSI driver in its GetCapacityResponse for a GetCapacityRequest with topology and parameters that match the previous fields.\n\nThe semantic is currently (CSI spec 1.2) defined as: The available capacity, in bytes, of the storage that can be used to provision volumes. If not set, that information is currently unavailable.",
    ),
];

/// Kubernetes `printCSIStorageCapacity` distinguishes absent capacity from zero.
pub fn csi_storage_capacity(
    items: &[CSIStorageCapacity],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(
        items,
        list,
        CSI_STORAGE_CAPACITY_COLUMNS,
        opts,
        |capacity, _, row| {
            row.push_str(&capacity.metadata.name);
            row.push_str(&capacity.storage_class_name);
            row.push_str(capacity.capacity.as_ref().map_or("<unset>", |q| q.as_str()));
        },
    )
}

const VOLUME_ATTACHMENT_COLUMNS: &[Column] = &[
    NAME,
    Column {
        name: "Attacher",
        type_: "string",
        format: "name",
        description: "attacher indicates the name of the volume driver that MUST handle this request. This is the name returned by GetPluginName().",
        priority: 0,
    },
    col(
        "PV",
        "string",
        "persistentVolumeName represents the name of the persistent volume to attach.",
    ),
    col(
        "Node",
        "string",
        "nodeName represents the node that the volume should be attached to.",
    ),
    col(
        "Attached",
        "boolean",
        "attached indicates the volume is successfully attached. This field must only be set by the entity completing the attach operation, i.e. the external-attacher.",
    ),
    AGE,
];

/// Server-side `Table` for `storage.k8s.io/v1` `VolumeAttachment`
/// (upstream `printVolumeAttachment`).
pub fn volume_attachment(
    items: &[VolumeAttachment],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(
        items,
        list,
        VOLUME_ATTACHMENT_COLUMNS,
        opts,
        |va, now, row| {
            row.push_str(&va.metadata.name);
            row.push_str(&va.spec.attacher);
            row.push_str(
                va.spec
                    .source
                    .persistent_volume_name
                    .as_deref()
                    .unwrap_or(""),
            );
            row.push_str(&va.spec.node_name);
            row.push_bool(va.status.attached);
            row.push_age(&va.metadata.creation_timestamp, now);
        },
    )
}

const VOLUME_ATTRIBUTES_CLASS_COLUMNS: &[Column] = &[
    NAME,
    col(
        "DriverName",
        "string",
        "driverName is the name of the CSI driver This field is immutable.",
    ),
    AGE,
];

/// Server-side `Table` for `storage.k8s.io/v1` `VolumeAttributesClass`
/// (upstream `printVolumeAttributesClass`).
pub fn volume_attributes_class(
    items: &[VolumeAttributesClass],
    list: Option<&ListMeta>,
    opts: &TableOptions,
) -> Result<Table, WireError> {
    dispatch(
        items,
        list,
        VOLUME_ATTRIBUTES_CLASS_COLUMNS,
        opts,
        |c, now, row| {
            row.push_str(&c.metadata.name);
            row.push_str(&c.driver_name);
            row.push_age(&c.metadata.creation_timestamp, now);
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::Time;

    #[test]
    fn storage_class_table_uses_full_timestamp_then_name_for_list_default() {
        let mut a = StorageClass::default();
        a.metadata.name = "a".into();
        a.metadata.annotations = Some(
            [(
                "storageclass.beta.kubernetes.io/is-default-class".into(),
                "true".into(),
            )]
            .into(),
        );
        a.metadata.creation_timestamp = Time::from_unix(10, 1);
        let mut z = a.clone();
        z.metadata.name = "z".into();
        z.metadata.annotations = Some(
            [(
                "storageclass.kubernetes.io/is-default-class".into(),
                "true".into(),
            )]
            .into(),
        );
        z.metadata.creation_timestamp = Time::from_unix(10, 2);
        let names = |items: &[StorageClass], list| {
            let t = storage_class(items, list, &TableOptions::at(25)).unwrap();
            t.rows
                .unwrap()
                .into_iter()
                .map(|r| r.cells.unwrap().first().unwrap().as_json().to_vec())
                .collect::<Vec<_>>()
        };
        let meta = ListMeta::default();
        assert_eq!(
            names(std::slice::from_ref(&z), None),
            [br#""z""#.as_slice()]
        );
        assert_eq!(
            names(&[a.clone(), z.clone()], Some(&meta)),
            [br#""a""#.as_slice(), br#""z (default)""#]
        );
        a.metadata.creation_timestamp = z.metadata.creation_timestamp;
        assert_eq!(
            names(&[z, a], Some(&meta)),
            [br#""z""#.as_slice(), br#""a (default)""#]
        );
    }

    #[test]
    fn driver_table_preserves_empty_audience_and_lifecycle_order() {
        let mut driver = CSIDriver::default();
        driver.spec.token_requests = ["", "vault"]
            .map(|audience| TokenRequest {
                audience: audience.into(),
                ..Default::default()
            })
            .to_vec();
        driver.spec.volume_lifecycle_modes = vec!["Persistent".into(), "Ephemeral".into()];
        let cells = |driver: &CSIDriver| {
            csi_driver(std::slice::from_ref(driver), None, &TableOptions::at(25))
                .unwrap()
                .rows
                .unwrap()
                .pop()
                .unwrap()
                .cells
                .unwrap()
        };
        let printed = cells(&driver);
        assert_eq!(printed.get(4).unwrap().as_json(), br#"",vault""#);
        assert_eq!(
            printed.get(6).unwrap().as_json(),
            br#""Persistent,Ephemeral""#
        );
        driver.spec.token_requests.pop();
        driver.spec.volume_lifecycle_modes = vec![String::new()];
        let printed = cells(&driver);
        assert_eq!(printed.get(4).unwrap().as_json(), br#""""#);
        assert_eq!(printed.get(6).unwrap().as_json(), br#""\u003cnone\u003e""#);
    }
}
