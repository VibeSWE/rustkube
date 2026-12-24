//! @generated from `apigen/ir/v1.38.0` by `template_hash::tests::spew_table_is_generated_from_apigen_ir`
//! (`RK_BLESS_SPEW_TABLE=1 cargo test -p rk-controller-manager --lib spew_table`).
//! Do not edit. Go struct layouts reachable from `core/v1.PodTemplateSpec`.

use super::{Field, Kind, Msg, Shape};

/// `core/v1.AWSElasticBlockStoreVolumeSource`.
pub(super) static CORE_V1_AWS_ELASTIC_BLOCK_STORE_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "VolumeID", json: "volumeID", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Partition", json: "partition", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.Affinity`.
pub(super) static CORE_V1_AFFINITY: Msg = Msg { fields: &[
    Field { go: "NodeAffinity", json: "nodeAffinity", go_type: "*v1.NodeAffinity", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_NODE_AFFINITY), inline: false },
    Field { go: "PodAffinity", json: "podAffinity", go_type: "*v1.PodAffinity", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_POD_AFFINITY), inline: false },
    Field { go: "PodAntiAffinity", json: "podAntiAffinity", go_type: "*v1.PodAntiAffinity", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_POD_ANTI_AFFINITY), inline: false },
] };
/// `core/v1.AppArmorProfile`.
pub(super) static CORE_V1_APP_ARMOR_PROFILE: Msg = Msg { fields: &[
    Field { go: "Type", json: "type", go_type: "v1.AppArmorProfileType", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "LocalhostProfile", json: "localhostProfile", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.AzureDiskVolumeSource`.
pub(super) static CORE_V1_AZURE_DISK_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "DiskName", json: "diskName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "DataDiskURI", json: "diskURI", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "CachingMode", json: "cachingMode", go_type: "*v1.AzureDataDiskCachingMode", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "Kind", json: "kind", go_type: "*v1.AzureDataDiskKind", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.AzureFileVolumeSource`.
pub(super) static CORE_V1_AZURE_FILE_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "SecretName", json: "secretName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ShareName", json: "shareName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.CSIVolumeSource`.
pub(super) static CORE_V1_CSI_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Driver", json: "driver", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "VolumeAttributes", json: "volumeAttributes", go_type: "map[string]string", shape: Shape::Map, kind: Kind::Str, inline: false },
    Field { go: "NodePublishSecretRef", json: "nodePublishSecretRef", go_type: "*v1.LocalObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: false },
] };
/// `core/v1.Capabilities`.
pub(super) static CORE_V1_CAPABILITIES: Msg = Msg { fields: &[
    Field { go: "Add", json: "add", go_type: "[]v1.Capability", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "Drop", json: "drop", go_type: "[]v1.Capability", shape: Shape::List, kind: Kind::Str, inline: false },
] };
/// `core/v1.CephFSVolumeSource`.
pub(super) static CORE_V1_CEPH_FS_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Monitors", json: "monitors", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "User", json: "user", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SecretFile", json: "secretFile", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SecretRef", json: "secretRef", go_type: "*v1.LocalObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.CgroupOptions`.
pub(super) static CORE_V1_CGROUP_OPTIONS: Msg = Msg { fields: &[
    Field { go: "MountMode", json: "mountMode", go_type: "*v1.CgroupMountMode", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.CinderVolumeSource`.
pub(super) static CORE_V1_CINDER_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "VolumeID", json: "volumeID", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "SecretRef", json: "secretRef", go_type: "*v1.LocalObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: false },
] };
/// `core/v1.ClusterTrustBundleProjection`.
pub(super) static CORE_V1_CLUSTER_TRUST_BUNDLE_PROJECTION: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "SignerName", json: "signerName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "LabelSelector", json: "labelSelector", go_type: "*v1.LabelSelector", shape: Shape::Ptr, kind: Kind::Msg(&META_V1_LABEL_SELECTOR), inline: false },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "User", json: "user", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.ConfigMapEnvSource`.
pub(super) static CORE_V1_CONFIG_MAP_ENV_SOURCE: Msg = Msg { fields: &[
    Field { go: "LocalObjectReference", json: "", go_type: "v1.LocalObjectReference", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: true },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
] };
/// `core/v1.ConfigMapKeySelector`.
pub(super) static CORE_V1_CONFIG_MAP_KEY_SELECTOR: Msg = Msg { fields: &[
    Field { go: "LocalObjectReference", json: "", go_type: "v1.LocalObjectReference", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: true },
    Field { go: "Key", json: "key", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
] };
/// `core/v1.ConfigMapProjection`.
pub(super) static CORE_V1_CONFIG_MAP_PROJECTION: Msg = Msg { fields: &[
    Field { go: "LocalObjectReference", json: "", go_type: "v1.LocalObjectReference", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: true },
    Field { go: "Items", json: "items", go_type: "[]v1.KeyToPath", shape: Shape::List, kind: Kind::Msg(&CORE_V1_KEY_TO_PATH), inline: false },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
] };
/// `core/v1.ConfigMapVolumeSource`.
pub(super) static CORE_V1_CONFIG_MAP_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "LocalObjectReference", json: "", go_type: "v1.LocalObjectReference", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: true },
    Field { go: "Items", json: "items", go_type: "[]v1.KeyToPath", shape: Shape::List, kind: Kind::Msg(&CORE_V1_KEY_TO_PATH), inline: false },
    Field { go: "DefaultMode", json: "defaultMode", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "DefaultUser", json: "defaultUser", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.Container`.
pub(super) static CORE_V1_CONTAINER: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Image", json: "image", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Command", json: "command", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "Args", json: "args", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "WorkingDir", json: "workingDir", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Ports", json: "ports", go_type: "[]v1.ContainerPort", shape: Shape::List, kind: Kind::Msg(&CORE_V1_CONTAINER_PORT), inline: false },
    Field { go: "EnvFrom", json: "envFrom", go_type: "[]v1.EnvFromSource", shape: Shape::List, kind: Kind::Msg(&CORE_V1_ENV_FROM_SOURCE), inline: false },
    Field { go: "Env", json: "env", go_type: "[]v1.EnvVar", shape: Shape::List, kind: Kind::Msg(&CORE_V1_ENV_VAR), inline: false },
    Field { go: "Resources", json: "resources", go_type: "v1.ResourceRequirements", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_RESOURCE_REQUIREMENTS), inline: false },
    Field { go: "ResizePolicy", json: "resizePolicy", go_type: "[]v1.ContainerResizePolicy", shape: Shape::List, kind: Kind::Msg(&CORE_V1_CONTAINER_RESIZE_POLICY), inline: false },
    Field { go: "RestartPolicy", json: "restartPolicy", go_type: "*v1.ContainerRestartPolicy", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "RestartPolicyRules", json: "restartPolicyRules", go_type: "[]v1.ContainerRestartRule", shape: Shape::List, kind: Kind::Msg(&CORE_V1_CONTAINER_RESTART_RULE), inline: false },
    Field { go: "VolumeMounts", json: "volumeMounts", go_type: "[]v1.VolumeMount", shape: Shape::List, kind: Kind::Msg(&CORE_V1_VOLUME_MOUNT), inline: false },
    Field { go: "VolumeDevices", json: "volumeDevices", go_type: "[]v1.VolumeDevice", shape: Shape::List, kind: Kind::Msg(&CORE_V1_VOLUME_DEVICE), inline: false },
    Field { go: "LivenessProbe", json: "livenessProbe", go_type: "*v1.Probe", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PROBE), inline: false },
    Field { go: "ReadinessProbe", json: "readinessProbe", go_type: "*v1.Probe", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PROBE), inline: false },
    Field { go: "StartupProbe", json: "startupProbe", go_type: "*v1.Probe", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PROBE), inline: false },
    Field { go: "Lifecycle", json: "lifecycle", go_type: "*v1.Lifecycle", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LIFECYCLE), inline: false },
    Field { go: "TerminationMessagePath", json: "terminationMessagePath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "TerminationMessagePolicy", json: "terminationMessagePolicy", go_type: "v1.TerminationMessagePolicy", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ImagePullPolicy", json: "imagePullPolicy", go_type: "v1.PullPolicy", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SecurityContext", json: "securityContext", go_type: "*v1.SecurityContext", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECURITY_CONTEXT), inline: false },
    Field { go: "HostCgroupNamespace", json: "hostCgroupNamespace", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "Stdin", json: "stdin", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "StdinOnce", json: "stdinOnce", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "TTY", json: "tty", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.ContainerPort`.
pub(super) static CORE_V1_CONTAINER_PORT: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "HostPort", json: "hostPort", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "ContainerPort", json: "containerPort", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "Protocol", json: "protocol", go_type: "v1.Protocol", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "HostIP", json: "hostIP", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.ContainerResizePolicy`.
pub(super) static CORE_V1_CONTAINER_RESIZE_POLICY: Msg = Msg { fields: &[
    Field { go: "ResourceName", json: "resourceName", go_type: "v1.ResourceName", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "RestartPolicy", json: "restartPolicy", go_type: "v1.ResourceResizeRestartPolicy", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.ContainerRestartRule`.
pub(super) static CORE_V1_CONTAINER_RESTART_RULE: Msg = Msg { fields: &[
    Field { go: "Action", json: "action", go_type: "v1.ContainerRestartRuleAction", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ExitCodes", json: "exitCodes", go_type: "*v1.ContainerRestartRuleOnExitCodes", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CONTAINER_RESTART_RULE_ON_EXIT_CODES), inline: false },
] };
/// `core/v1.ContainerRestartRuleOnExitCodes`.
pub(super) static CORE_V1_CONTAINER_RESTART_RULE_ON_EXIT_CODES: Msg = Msg { fields: &[
    Field { go: "Operator", json: "operator", go_type: "v1.ContainerRestartRuleOnExitCodesOperator", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Values", json: "values", go_type: "[]int32", shape: Shape::List, kind: Kind::Int, inline: false },
] };
/// `core/v1.DownwardAPIProjection`.
pub(super) static CORE_V1_DOWNWARD_API_PROJECTION: Msg = Msg { fields: &[
    Field { go: "Items", json: "items", go_type: "[]v1.DownwardAPIVolumeFile", shape: Shape::List, kind: Kind::Msg(&CORE_V1_DOWNWARD_API_VOLUME_FILE), inline: false },
] };
/// `core/v1.DownwardAPIVolumeFile`.
pub(super) static CORE_V1_DOWNWARD_API_VOLUME_FILE: Msg = Msg { fields: &[
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FieldRef", json: "fieldRef", go_type: "*v1.ObjectFieldSelector", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_OBJECT_FIELD_SELECTOR), inline: false },
    Field { go: "ResourceFieldRef", json: "resourceFieldRef", go_type: "*v1.ResourceFieldSelector", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_RESOURCE_FIELD_SELECTOR), inline: false },
    Field { go: "Mode", json: "mode", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "User", json: "user", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.DownwardAPIVolumeSource`.
pub(super) static CORE_V1_DOWNWARD_API_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Items", json: "items", go_type: "[]v1.DownwardAPIVolumeFile", shape: Shape::List, kind: Kind::Msg(&CORE_V1_DOWNWARD_API_VOLUME_FILE), inline: false },
    Field { go: "DefaultMode", json: "defaultMode", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "DefaultUser", json: "defaultUser", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.EmptyDirVolumeSource`.
pub(super) static CORE_V1_EMPTY_DIR_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Medium", json: "medium", go_type: "v1.StorageMedium", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SizeLimit", json: "sizeLimit", go_type: "*resource.Quantity", shape: Shape::Ptr, kind: Kind::Quantity, inline: false },
    Field { go: "Mode", json: "mode", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.EnvFromSource`.
pub(super) static CORE_V1_ENV_FROM_SOURCE: Msg = Msg { fields: &[
    Field { go: "Prefix", json: "prefix", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ConfigMapRef", json: "configMapRef", go_type: "*v1.ConfigMapEnvSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CONFIG_MAP_ENV_SOURCE), inline: false },
    Field { go: "SecretRef", json: "secretRef", go_type: "*v1.SecretEnvSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECRET_ENV_SOURCE), inline: false },
] };
/// `core/v1.EnvVar`.
pub(super) static CORE_V1_ENV_VAR: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Value", json: "value", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ValueFrom", json: "valueFrom", go_type: "*v1.EnvVarSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_ENV_VAR_SOURCE), inline: false },
] };
/// `core/v1.EnvVarSource`.
pub(super) static CORE_V1_ENV_VAR_SOURCE: Msg = Msg { fields: &[
    Field { go: "FieldRef", json: "fieldRef", go_type: "*v1.ObjectFieldSelector", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_OBJECT_FIELD_SELECTOR), inline: false },
    Field { go: "ResourceFieldRef", json: "resourceFieldRef", go_type: "*v1.ResourceFieldSelector", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_RESOURCE_FIELD_SELECTOR), inline: false },
    Field { go: "ConfigMapKeyRef", json: "configMapKeyRef", go_type: "*v1.ConfigMapKeySelector", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CONFIG_MAP_KEY_SELECTOR), inline: false },
    Field { go: "SecretKeyRef", json: "secretKeyRef", go_type: "*v1.SecretKeySelector", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECRET_KEY_SELECTOR), inline: false },
    Field { go: "FileKeyRef", json: "fileKeyRef", go_type: "*v1.FileKeySelector", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_FILE_KEY_SELECTOR), inline: false },
] };
/// `core/v1.EphemeralContainer`.
pub(super) static CORE_V1_EPHEMERAL_CONTAINER: Msg = Msg { fields: &[
    Field { go: "EphemeralContainerCommon", json: "", go_type: "v1.EphemeralContainerCommon", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_EPHEMERAL_CONTAINER_COMMON), inline: true },
    Field { go: "TargetContainerName", json: "targetContainerName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.EphemeralContainerCommon`.
pub(super) static CORE_V1_EPHEMERAL_CONTAINER_COMMON: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Image", json: "image", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Command", json: "command", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "Args", json: "args", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "WorkingDir", json: "workingDir", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Ports", json: "ports", go_type: "[]v1.ContainerPort", shape: Shape::List, kind: Kind::Msg(&CORE_V1_CONTAINER_PORT), inline: false },
    Field { go: "EnvFrom", json: "envFrom", go_type: "[]v1.EnvFromSource", shape: Shape::List, kind: Kind::Msg(&CORE_V1_ENV_FROM_SOURCE), inline: false },
    Field { go: "Env", json: "env", go_type: "[]v1.EnvVar", shape: Shape::List, kind: Kind::Msg(&CORE_V1_ENV_VAR), inline: false },
    Field { go: "Resources", json: "resources", go_type: "v1.ResourceRequirements", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_RESOURCE_REQUIREMENTS), inline: false },
    Field { go: "ResizePolicy", json: "resizePolicy", go_type: "[]v1.ContainerResizePolicy", shape: Shape::List, kind: Kind::Msg(&CORE_V1_CONTAINER_RESIZE_POLICY), inline: false },
    Field { go: "RestartPolicy", json: "restartPolicy", go_type: "*v1.ContainerRestartPolicy", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "RestartPolicyRules", json: "restartPolicyRules", go_type: "[]v1.ContainerRestartRule", shape: Shape::List, kind: Kind::Msg(&CORE_V1_CONTAINER_RESTART_RULE), inline: false },
    Field { go: "VolumeMounts", json: "volumeMounts", go_type: "[]v1.VolumeMount", shape: Shape::List, kind: Kind::Msg(&CORE_V1_VOLUME_MOUNT), inline: false },
    Field { go: "VolumeDevices", json: "volumeDevices", go_type: "[]v1.VolumeDevice", shape: Shape::List, kind: Kind::Msg(&CORE_V1_VOLUME_DEVICE), inline: false },
    Field { go: "LivenessProbe", json: "livenessProbe", go_type: "*v1.Probe", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PROBE), inline: false },
    Field { go: "ReadinessProbe", json: "readinessProbe", go_type: "*v1.Probe", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PROBE), inline: false },
    Field { go: "StartupProbe", json: "startupProbe", go_type: "*v1.Probe", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PROBE), inline: false },
    Field { go: "Lifecycle", json: "lifecycle", go_type: "*v1.Lifecycle", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LIFECYCLE), inline: false },
    Field { go: "TerminationMessagePath", json: "terminationMessagePath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "TerminationMessagePolicy", json: "terminationMessagePolicy", go_type: "v1.TerminationMessagePolicy", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ImagePullPolicy", json: "imagePullPolicy", go_type: "v1.PullPolicy", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SecurityContext", json: "securityContext", go_type: "*v1.SecurityContext", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECURITY_CONTEXT), inline: false },
    Field { go: "HostCgroupNamespace", json: "hostCgroupNamespace", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "Stdin", json: "stdin", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "StdinOnce", json: "stdinOnce", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "TTY", json: "tty", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.EphemeralVolumeSource`.
pub(super) static CORE_V1_EPHEMERAL_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "VolumeClaimTemplate", json: "volumeClaimTemplate", go_type: "*v1.PersistentVolumeClaimTemplate", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PERSISTENT_VOLUME_CLAIM_TEMPLATE), inline: false },
] };
/// `core/v1.EvictionResponder`.
pub(super) static CORE_V1_EVICTION_RESPONDER: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Priority", json: "priority", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.ExecAction`.
pub(super) static CORE_V1_EXEC_ACTION: Msg = Msg { fields: &[
    Field { go: "Command", json: "command", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
] };
/// `core/v1.FCVolumeSource`.
pub(super) static CORE_V1_FC_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "TargetWWNs", json: "targetWWNs", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "Lun", json: "lun", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "WWIDs", json: "wwids", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
] };
/// `core/v1.FileKeySelector`.
pub(super) static CORE_V1_FILE_KEY_SELECTOR: Msg = Msg { fields: &[
    Field { go: "VolumeName", json: "volumeName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Key", json: "key", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
] };
/// `core/v1.FlexVolumeSource`.
pub(super) static CORE_V1_FLEX_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Driver", json: "driver", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SecretRef", json: "secretRef", go_type: "*v1.LocalObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "Options", json: "options", go_type: "map[string]string", shape: Shape::Map, kind: Kind::Str, inline: false },
] };
/// `core/v1.FlockerVolumeSource`.
pub(super) static CORE_V1_FLOCKER_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "DatasetName", json: "datasetName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "DatasetUUID", json: "datasetUUID", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.GCEPersistentDiskVolumeSource`.
pub(super) static CORE_V1_GCE_PERSISTENT_DISK_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "PDName", json: "pdName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Partition", json: "partition", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.GRPCAction`.
pub(super) static CORE_V1_GRPC_ACTION: Msg = Msg { fields: &[
    Field { go: "Port", json: "port", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "Service", json: "service", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "Mode", json: "mode", go_type: "*v1.GRPCProbeMode", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.GitRepoVolumeSource`.
pub(super) static CORE_V1_GIT_REPO_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Repository", json: "repository", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Revision", json: "revision", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Directory", json: "directory", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.GlusterfsVolumeSource`.
pub(super) static CORE_V1_GLUSTERFS_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "EndpointsName", json: "endpoints", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.HTTPGetAction`.
pub(super) static CORE_V1_HTTP_GET_ACTION: Msg = Msg { fields: &[
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Port", json: "port", go_type: "intstr.IntOrString", shape: Shape::Value, kind: Kind::IntOrString, inline: false },
    Field { go: "Host", json: "host", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Scheme", json: "scheme", go_type: "v1.URIScheme", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "HTTPHeaders", json: "httpHeaders", go_type: "[]v1.HTTPHeader", shape: Shape::List, kind: Kind::Msg(&CORE_V1_HTTP_HEADER), inline: false },
    Field { go: "Protocol", json: "protocol", go_type: "*v1.HTTPProtocol", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.HTTPHeader`.
pub(super) static CORE_V1_HTTP_HEADER: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Value", json: "value", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.HostAlias`.
pub(super) static CORE_V1_HOST_ALIAS: Msg = Msg { fields: &[
    Field { go: "IP", json: "ip", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Hostnames", json: "hostnames", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
] };
/// `core/v1.HostPathVolumeSource`.
pub(super) static CORE_V1_HOST_PATH_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Type", json: "type", go_type: "*v1.HostPathType", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.ISCSIVolumeSource`.
pub(super) static CORE_V1_ISCSI_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "TargetPortal", json: "targetPortal", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "IQN", json: "iqn", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Lun", json: "lun", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "ISCSIInterface", json: "iscsiInterface", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "Portals", json: "portals", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "DiscoveryCHAPAuth", json: "chapAuthDiscovery", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "SessionCHAPAuth", json: "chapAuthSession", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "SecretRef", json: "secretRef", go_type: "*v1.LocalObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: false },
    Field { go: "InitiatorName", json: "initiatorName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.ImageVolumeSource`.
pub(super) static CORE_V1_IMAGE_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Reference", json: "reference", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "PullPolicy", json: "pullPolicy", go_type: "v1.PullPolicy", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.KeyToPath`.
pub(super) static CORE_V1_KEY_TO_PATH: Msg = Msg { fields: &[
    Field { go: "Key", json: "key", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Mode", json: "mode", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "User", json: "user", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.Lifecycle`.
pub(super) static CORE_V1_LIFECYCLE: Msg = Msg { fields: &[
    Field { go: "PostStart", json: "postStart", go_type: "*v1.LifecycleHandler", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LIFECYCLE_HANDLER), inline: false },
    Field { go: "PreStop", json: "preStop", go_type: "*v1.LifecycleHandler", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LIFECYCLE_HANDLER), inline: false },
    Field { go: "StopSignal", json: "stopSignal", go_type: "*v1.Signal", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.LifecycleHandler`.
pub(super) static CORE_V1_LIFECYCLE_HANDLER: Msg = Msg { fields: &[
    Field { go: "Exec", json: "exec", go_type: "*v1.ExecAction", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_EXEC_ACTION), inline: false },
    Field { go: "HTTPGet", json: "httpGet", go_type: "*v1.HTTPGetAction", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_HTTP_GET_ACTION), inline: false },
    Field { go: "TCPSocket", json: "tcpSocket", go_type: "*v1.TCPSocketAction", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_TCP_SOCKET_ACTION), inline: false },
    Field { go: "Sleep", json: "sleep", go_type: "*v1.SleepAction", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SLEEP_ACTION), inline: false },
] };
/// `core/v1.LocalObjectReference`.
pub(super) static CORE_V1_LOCAL_OBJECT_REFERENCE: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.NFSVolumeSource`.
pub(super) static CORE_V1_NFS_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Server", json: "server", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.NodeAffinity`.
pub(super) static CORE_V1_NODE_AFFINITY: Msg = Msg { fields: &[
    Field { go: "RequiredDuringSchedulingIgnoredDuringExecution", json: "requiredDuringSchedulingIgnoredDuringExecution", go_type: "*v1.NodeSelector", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_NODE_SELECTOR), inline: false },
    Field { go: "PreferredDuringSchedulingIgnoredDuringExecution", json: "preferredDuringSchedulingIgnoredDuringExecution", go_type: "[]v1.PreferredSchedulingTerm", shape: Shape::List, kind: Kind::Msg(&CORE_V1_PREFERRED_SCHEDULING_TERM), inline: false },
] };
/// `core/v1.NodeSelector`.
pub(super) static CORE_V1_NODE_SELECTOR: Msg = Msg { fields: &[
    Field { go: "NodeSelectorTerms", json: "nodeSelectorTerms", go_type: "[]v1.NodeSelectorTerm", shape: Shape::List, kind: Kind::Msg(&CORE_V1_NODE_SELECTOR_TERM), inline: false },
] };
/// `core/v1.NodeSelectorRequirement`.
pub(super) static CORE_V1_NODE_SELECTOR_REQUIREMENT: Msg = Msg { fields: &[
    Field { go: "Key", json: "key", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Operator", json: "operator", go_type: "v1.NodeSelectorOperator", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Values", json: "values", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
] };
/// `core/v1.NodeSelectorTerm`.
pub(super) static CORE_V1_NODE_SELECTOR_TERM: Msg = Msg { fields: &[
    Field { go: "MatchExpressions", json: "matchExpressions", go_type: "[]v1.NodeSelectorRequirement", shape: Shape::List, kind: Kind::Msg(&CORE_V1_NODE_SELECTOR_REQUIREMENT), inline: false },
    Field { go: "MatchFields", json: "matchFields", go_type: "[]v1.NodeSelectorRequirement", shape: Shape::List, kind: Kind::Msg(&CORE_V1_NODE_SELECTOR_REQUIREMENT), inline: false },
] };
/// `core/v1.ObjectFieldSelector`.
pub(super) static CORE_V1_OBJECT_FIELD_SELECTOR: Msg = Msg { fields: &[
    Field { go: "APIVersion", json: "apiVersion", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FieldPath", json: "fieldPath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.PersistentVolumeClaimSpec`.
pub(super) static CORE_V1_PERSISTENT_VOLUME_CLAIM_SPEC: Msg = Msg { fields: &[
    Field { go: "AccessModes", json: "accessModes", go_type: "[]v1.PersistentVolumeAccessMode", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "Selector", json: "selector", go_type: "*v1.LabelSelector", shape: Shape::Ptr, kind: Kind::Msg(&META_V1_LABEL_SELECTOR), inline: false },
    Field { go: "Resources", json: "resources", go_type: "v1.VolumeResourceRequirements", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_VOLUME_RESOURCE_REQUIREMENTS), inline: false },
    Field { go: "VolumeName", json: "volumeName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "StorageClassName", json: "storageClassName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "VolumeMode", json: "volumeMode", go_type: "*v1.PersistentVolumeMode", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "DataSource", json: "dataSource", go_type: "*v1.TypedLocalObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_TYPED_LOCAL_OBJECT_REFERENCE), inline: false },
    Field { go: "DataSourceRef", json: "dataSourceRef", go_type: "*v1.TypedObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_TYPED_OBJECT_REFERENCE), inline: false },
    Field { go: "VolumeAttributesClassName", json: "volumeAttributesClassName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.PersistentVolumeClaimTemplate`.
pub(super) static CORE_V1_PERSISTENT_VOLUME_CLAIM_TEMPLATE: Msg = Msg { fields: &[
    Field { go: "ObjectMeta", json: "metadata", go_type: "v1.ObjectMeta", shape: Shape::Value, kind: Kind::Msg(&META_V1_OBJECT_META), inline: false },
    Field { go: "Spec", json: "spec", go_type: "v1.PersistentVolumeClaimSpec", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_PERSISTENT_VOLUME_CLAIM_SPEC), inline: false },
] };
/// `core/v1.PersistentVolumeClaimVolumeSource`.
pub(super) static CORE_V1_PERSISTENT_VOLUME_CLAIM_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "ClaimName", json: "claimName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.PhotonPersistentDiskVolumeSource`.
pub(super) static CORE_V1_PHOTON_PERSISTENT_DISK_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "PdID", json: "pdID", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodAffinity`.
pub(super) static CORE_V1_POD_AFFINITY: Msg = Msg { fields: &[
    Field { go: "RequiredDuringSchedulingIgnoredDuringExecution", json: "requiredDuringSchedulingIgnoredDuringExecution", go_type: "[]v1.PodAffinityTerm", shape: Shape::List, kind: Kind::Msg(&CORE_V1_POD_AFFINITY_TERM), inline: false },
    Field { go: "PreferredDuringSchedulingIgnoredDuringExecution", json: "preferredDuringSchedulingIgnoredDuringExecution", go_type: "[]v1.WeightedPodAffinityTerm", shape: Shape::List, kind: Kind::Msg(&CORE_V1_WEIGHTED_POD_AFFINITY_TERM), inline: false },
] };
/// `core/v1.PodAffinityTerm`.
pub(super) static CORE_V1_POD_AFFINITY_TERM: Msg = Msg { fields: &[
    Field { go: "LabelSelector", json: "labelSelector", go_type: "*v1.LabelSelector", shape: Shape::Ptr, kind: Kind::Msg(&META_V1_LABEL_SELECTOR), inline: false },
    Field { go: "Namespaces", json: "namespaces", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "TopologyKey", json: "topologyKey", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "NamespaceSelector", json: "namespaceSelector", go_type: "*v1.LabelSelector", shape: Shape::Ptr, kind: Kind::Msg(&META_V1_LABEL_SELECTOR), inline: false },
    Field { go: "MatchLabelKeys", json: "matchLabelKeys", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "MismatchLabelKeys", json: "mismatchLabelKeys", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodAntiAffinity`.
pub(super) static CORE_V1_POD_ANTI_AFFINITY: Msg = Msg { fields: &[
    Field { go: "RequiredDuringSchedulingIgnoredDuringExecution", json: "requiredDuringSchedulingIgnoredDuringExecution", go_type: "[]v1.PodAffinityTerm", shape: Shape::List, kind: Kind::Msg(&CORE_V1_POD_AFFINITY_TERM), inline: false },
    Field { go: "PreferredDuringSchedulingIgnoredDuringExecution", json: "preferredDuringSchedulingIgnoredDuringExecution", go_type: "[]v1.WeightedPodAffinityTerm", shape: Shape::List, kind: Kind::Msg(&CORE_V1_WEIGHTED_POD_AFFINITY_TERM), inline: false },
] };
/// `core/v1.PodCertificateProjection`.
pub(super) static CORE_V1_POD_CERTIFICATE_PROJECTION: Msg = Msg { fields: &[
    Field { go: "SignerName", json: "signerName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "KeyType", json: "keyType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "MaxExpirationSeconds", json: "maxExpirationSeconds", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "CredentialBundlePath", json: "credentialBundlePath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "KeyPath", json: "keyPath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "CertificateChainPath", json: "certificateChainPath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "UserAnnotations", json: "userAnnotations", go_type: "map[string]string", shape: Shape::Map, kind: Kind::Str, inline: false },
    Field { go: "User", json: "user", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.PodDNSConfig`.
pub(super) static CORE_V1_POD_DNS_CONFIG: Msg = Msg { fields: &[
    Field { go: "Nameservers", json: "nameservers", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "Searches", json: "searches", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "Options", json: "options", go_type: "[]v1.PodDNSConfigOption", shape: Shape::List, kind: Kind::Msg(&CORE_V1_POD_DNS_CONFIG_OPTION), inline: false },
] };
/// `core/v1.PodDNSConfigOption`.
pub(super) static CORE_V1_POD_DNS_CONFIG_OPTION: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Value", json: "value", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodOS`.
pub(super) static CORE_V1_POD_OS: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "v1.OSName", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodReadinessGate`.
pub(super) static CORE_V1_POD_READINESS_GATE: Msg = Msg { fields: &[
    Field { go: "ConditionType", json: "conditionType", go_type: "v1.PodConditionType", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodResourceClaim`.
pub(super) static CORE_V1_POD_RESOURCE_CLAIM: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ResourceClaimName", json: "resourceClaimName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "ResourceClaimTemplateName", json: "resourceClaimTemplateName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodSchedulingGate`.
pub(super) static CORE_V1_POD_SCHEDULING_GATE: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodSchedulingGroup`.
pub(super) static CORE_V1_POD_SCHEDULING_GROUP: Msg = Msg { fields: &[
    Field { go: "PodGroupName", json: "podGroupName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodSecurityContext`.
pub(super) static CORE_V1_POD_SECURITY_CONTEXT: Msg = Msg { fields: &[
    Field { go: "SELinuxOptions", json: "seLinuxOptions", go_type: "*v1.SELinuxOptions", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SE_LINUX_OPTIONS), inline: false },
    Field { go: "WindowsOptions", json: "windowsOptions", go_type: "*v1.WindowsSecurityContextOptions", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_WINDOWS_SECURITY_CONTEXT_OPTIONS), inline: false },
    Field { go: "RunAsUser", json: "runAsUser", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "RunAsGroup", json: "runAsGroup", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "RunAsNonRoot", json: "runAsNonRoot", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "SupplementalGroups", json: "supplementalGroups", go_type: "[]int64", shape: Shape::List, kind: Kind::Int, inline: false },
    Field { go: "SupplementalGroupsPolicy", json: "supplementalGroupsPolicy", go_type: "*v1.SupplementalGroupsPolicy", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "FSGroup", json: "fsGroup", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "Sysctls", json: "sysctls", go_type: "[]v1.Sysctl", shape: Shape::List, kind: Kind::Msg(&CORE_V1_SYSCTL), inline: false },
    Field { go: "FSGroupChangePolicy", json: "fsGroupChangePolicy", go_type: "*v1.PodFSGroupChangePolicy", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "SeccompProfile", json: "seccompProfile", go_type: "*v1.SeccompProfile", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECCOMP_PROFILE), inline: false },
    Field { go: "AppArmorProfile", json: "appArmorProfile", go_type: "*v1.AppArmorProfile", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_APP_ARMOR_PROFILE), inline: false },
    Field { go: "SELinuxChangePolicy", json: "seLinuxChangePolicy", go_type: "*v1.PodSELinuxChangePolicy", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodSpec`.
pub(super) static CORE_V1_POD_SPEC: Msg = Msg { fields: &[
    Field { go: "Volumes", json: "volumes", go_type: "[]v1.Volume", shape: Shape::List, kind: Kind::Msg(&CORE_V1_VOLUME), inline: false },
    Field { go: "InitContainers", json: "initContainers", go_type: "[]v1.Container", shape: Shape::List, kind: Kind::Msg(&CORE_V1_CONTAINER), inline: false },
    Field { go: "Containers", json: "containers", go_type: "[]v1.Container", shape: Shape::List, kind: Kind::Msg(&CORE_V1_CONTAINER), inline: false },
    Field { go: "EphemeralContainers", json: "ephemeralContainers", go_type: "[]v1.EphemeralContainer", shape: Shape::List, kind: Kind::Msg(&CORE_V1_EPHEMERAL_CONTAINER), inline: false },
    Field { go: "RestartPolicy", json: "restartPolicy", go_type: "v1.RestartPolicy", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "TerminationGracePeriodSeconds", json: "terminationGracePeriodSeconds", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "ActiveDeadlineSeconds", json: "activeDeadlineSeconds", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "DNSPolicy", json: "dnsPolicy", go_type: "v1.DNSPolicy", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "NodeSelector", json: "nodeSelector", go_type: "map[string]string", shape: Shape::Map, kind: Kind::Str, inline: false },
    Field { go: "ServiceAccountName", json: "serviceAccountName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "DeprecatedServiceAccount", json: "serviceAccount", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "AutomountServiceAccountToken", json: "automountServiceAccountToken", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "NodeName", json: "nodeName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "HostNetwork", json: "hostNetwork", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "HostPID", json: "hostPID", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "HostIPC", json: "hostIPC", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "ShareProcessNamespace", json: "shareProcessNamespace", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "SecurityContext", json: "securityContext", go_type: "*v1.PodSecurityContext", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_POD_SECURITY_CONTEXT), inline: false },
    Field { go: "ImagePullSecrets", json: "imagePullSecrets", go_type: "[]v1.LocalObjectReference", shape: Shape::List, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: false },
    Field { go: "Hostname", json: "hostname", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Subdomain", json: "subdomain", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Affinity", json: "affinity", go_type: "*v1.Affinity", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_AFFINITY), inline: false },
    Field { go: "SchedulerName", json: "schedulerName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Tolerations", json: "tolerations", go_type: "[]v1.Toleration", shape: Shape::List, kind: Kind::Msg(&CORE_V1_TOLERATION), inline: false },
    Field { go: "HostAliases", json: "hostAliases", go_type: "[]v1.HostAlias", shape: Shape::List, kind: Kind::Msg(&CORE_V1_HOST_ALIAS), inline: false },
    Field { go: "PriorityClassName", json: "priorityClassName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Priority", json: "priority", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "DNSConfig", json: "dnsConfig", go_type: "*v1.PodDNSConfig", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_POD_DNS_CONFIG), inline: false },
    Field { go: "ReadinessGates", json: "readinessGates", go_type: "[]v1.PodReadinessGate", shape: Shape::List, kind: Kind::Msg(&CORE_V1_POD_READINESS_GATE), inline: false },
    Field { go: "RuntimeClassName", json: "runtimeClassName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "EnableServiceLinks", json: "enableServiceLinks", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "PreemptionPolicy", json: "preemptionPolicy", go_type: "*v1.PreemptionPolicy", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "Overhead", json: "overhead", go_type: "v1.ResourceList", shape: Shape::Map, kind: Kind::Quantity, inline: false },
    Field { go: "TopologySpreadConstraints", json: "topologySpreadConstraints", go_type: "[]v1.TopologySpreadConstraint", shape: Shape::List, kind: Kind::Msg(&CORE_V1_TOPOLOGY_SPREAD_CONSTRAINT), inline: false },
    Field { go: "SetHostnameAsFQDN", json: "setHostnameAsFQDN", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "OS", json: "os", go_type: "*v1.PodOS", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_POD_OS), inline: false },
    Field { go: "HostUsers", json: "hostUsers", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "SchedulingGates", json: "schedulingGates", go_type: "[]v1.PodSchedulingGate", shape: Shape::List, kind: Kind::Msg(&CORE_V1_POD_SCHEDULING_GATE), inline: false },
    Field { go: "ResourceClaims", json: "resourceClaims", go_type: "[]v1.PodResourceClaim", shape: Shape::List, kind: Kind::Msg(&CORE_V1_POD_RESOURCE_CLAIM), inline: false },
    Field { go: "Resources", json: "resources", go_type: "*v1.ResourceRequirements", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_RESOURCE_REQUIREMENTS), inline: false },
    Field { go: "HostnameOverride", json: "hostnameOverride", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "SchedulingGroup", json: "schedulingGroup", go_type: "*v1.PodSchedulingGroup", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_POD_SCHEDULING_GROUP), inline: false },
    Field { go: "EvictionResponders", json: "evictionResponders", go_type: "[]v1.EvictionResponder", shape: Shape::List, kind: Kind::Msg(&CORE_V1_EVICTION_RESPONDER), inline: false },
    Field { go: "PodNetwork", json: "podNetwork", go_type: "*v1.PodNetwork", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.PodTemplateSpec`.
pub(super) static CORE_V1_POD_TEMPLATE_SPEC: Msg = Msg { fields: &[
    Field { go: "ObjectMeta", json: "metadata", go_type: "v1.ObjectMeta", shape: Shape::Value, kind: Kind::Msg(&META_V1_OBJECT_META), inline: false },
    Field { go: "Spec", json: "spec", go_type: "v1.PodSpec", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_POD_SPEC), inline: false },
] };
/// `core/v1.PortworxVolumeSource`.
pub(super) static CORE_V1_PORTWORX_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "VolumeID", json: "volumeID", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.PreferredSchedulingTerm`.
pub(super) static CORE_V1_PREFERRED_SCHEDULING_TERM: Msg = Msg { fields: &[
    Field { go: "Weight", json: "weight", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "Preference", json: "preference", go_type: "v1.NodeSelectorTerm", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_NODE_SELECTOR_TERM), inline: false },
] };
/// `core/v1.Probe`.
pub(super) static CORE_V1_PROBE: Msg = Msg { fields: &[
    Field { go: "ProbeHandler", json: "", go_type: "v1.ProbeHandler", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_PROBE_HANDLER), inline: true },
    Field { go: "InitialDelaySeconds", json: "initialDelaySeconds", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "TimeoutSeconds", json: "timeoutSeconds", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "PeriodSeconds", json: "periodSeconds", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "SuccessThreshold", json: "successThreshold", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "FailureThreshold", json: "failureThreshold", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "TerminationGracePeriodSeconds", json: "terminationGracePeriodSeconds", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.ProbeHandler`.
pub(super) static CORE_V1_PROBE_HANDLER: Msg = Msg { fields: &[
    Field { go: "Exec", json: "exec", go_type: "*v1.ExecAction", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_EXEC_ACTION), inline: false },
    Field { go: "HTTPGet", json: "httpGet", go_type: "*v1.HTTPGetAction", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_HTTP_GET_ACTION), inline: false },
    Field { go: "TCPSocket", json: "tcpSocket", go_type: "*v1.TCPSocketAction", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_TCP_SOCKET_ACTION), inline: false },
    Field { go: "GRPC", json: "grpc", go_type: "*v1.GRPCAction", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_GRPC_ACTION), inline: false },
] };
/// `core/v1.ProjectedVolumeSource`.
pub(super) static CORE_V1_PROJECTED_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Sources", json: "sources", go_type: "[]v1.VolumeProjection", shape: Shape::List, kind: Kind::Msg(&CORE_V1_VOLUME_PROJECTION), inline: false },
    Field { go: "DefaultMode", json: "defaultMode", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "DefaultUser", json: "defaultUser", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.QuobyteVolumeSource`.
pub(super) static CORE_V1_QUOBYTE_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Registry", json: "registry", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Volume", json: "volume", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "User", json: "user", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Group", json: "group", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Tenant", json: "tenant", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.RBDVolumeSource`.
pub(super) static CORE_V1_RBD_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "CephMonitors", json: "monitors", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "RBDImage", json: "image", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "RBDPool", json: "pool", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "RadosUser", json: "user", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Keyring", json: "keyring", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SecretRef", json: "secretRef", go_type: "*v1.LocalObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.ResourceClaim`.
pub(super) static CORE_V1_RESOURCE_CLAIM: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Request", json: "request", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.ResourceFieldSelector`.
pub(super) static CORE_V1_RESOURCE_FIELD_SELECTOR: Msg = Msg { fields: &[
    Field { go: "ContainerName", json: "containerName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Resource", json: "resource", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Divisor", json: "divisor", go_type: "resource.Quantity", shape: Shape::Value, kind: Kind::Quantity, inline: false },
] };
/// `core/v1.ResourceRequirements`.
pub(super) static CORE_V1_RESOURCE_REQUIREMENTS: Msg = Msg { fields: &[
    Field { go: "Limits", json: "limits", go_type: "v1.ResourceList", shape: Shape::Map, kind: Kind::Quantity, inline: false },
    Field { go: "Requests", json: "requests", go_type: "v1.ResourceList", shape: Shape::Map, kind: Kind::Quantity, inline: false },
    Field { go: "Claims", json: "claims", go_type: "[]v1.ResourceClaim", shape: Shape::List, kind: Kind::Msg(&CORE_V1_RESOURCE_CLAIM), inline: false },
] };
/// `core/v1.SELinuxOptions`.
pub(super) static CORE_V1_SE_LINUX_OPTIONS: Msg = Msg { fields: &[
    Field { go: "User", json: "user", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Role", json: "role", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Type", json: "type", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Level", json: "level", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.ScaleIOVolumeSource`.
pub(super) static CORE_V1_SCALE_IO_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "Gateway", json: "gateway", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "System", json: "system", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SecretRef", json: "secretRef", go_type: "*v1.LocalObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: false },
    Field { go: "SSLEnabled", json: "sslEnabled", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "ProtectionDomain", json: "protectionDomain", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "StoragePool", json: "storagePool", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "StorageMode", json: "storageMode", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "VolumeName", json: "volumeName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
] };
/// `core/v1.SeccompProfile`.
pub(super) static CORE_V1_SECCOMP_PROFILE: Msg = Msg { fields: &[
    Field { go: "Type", json: "type", go_type: "v1.SeccompProfileType", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "LocalhostProfile", json: "localhostProfile", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "OCI", json: "oci", go_type: "*v1.SecurityProfileOCI", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECURITY_PROFILE_OCI), inline: false },
] };
/// `core/v1.SecretEnvSource`.
pub(super) static CORE_V1_SECRET_ENV_SOURCE: Msg = Msg { fields: &[
    Field { go: "LocalObjectReference", json: "", go_type: "v1.LocalObjectReference", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: true },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
] };
/// `core/v1.SecretKeySelector`.
pub(super) static CORE_V1_SECRET_KEY_SELECTOR: Msg = Msg { fields: &[
    Field { go: "LocalObjectReference", json: "", go_type: "v1.LocalObjectReference", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: true },
    Field { go: "Key", json: "key", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
] };
/// `core/v1.SecretProjection`.
pub(super) static CORE_V1_SECRET_PROJECTION: Msg = Msg { fields: &[
    Field { go: "LocalObjectReference", json: "", go_type: "v1.LocalObjectReference", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: true },
    Field { go: "Items", json: "items", go_type: "[]v1.KeyToPath", shape: Shape::List, kind: Kind::Msg(&CORE_V1_KEY_TO_PATH), inline: false },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
] };
/// `core/v1.SecretVolumeSource`.
pub(super) static CORE_V1_SECRET_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "SecretName", json: "secretName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Items", json: "items", go_type: "[]v1.KeyToPath", shape: Shape::List, kind: Kind::Msg(&CORE_V1_KEY_TO_PATH), inline: false },
    Field { go: "DefaultMode", json: "defaultMode", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "Optional", json: "optional", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "DefaultUser", json: "defaultUser", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.SecurityContext`.
pub(super) static CORE_V1_SECURITY_CONTEXT: Msg = Msg { fields: &[
    Field { go: "Capabilities", json: "capabilities", go_type: "*v1.Capabilities", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CAPABILITIES), inline: false },
    Field { go: "Privileged", json: "privileged", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "SELinuxOptions", json: "seLinuxOptions", go_type: "*v1.SELinuxOptions", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SE_LINUX_OPTIONS), inline: false },
    Field { go: "WindowsOptions", json: "windowsOptions", go_type: "*v1.WindowsSecurityContextOptions", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_WINDOWS_SECURITY_CONTEXT_OPTIONS), inline: false },
    Field { go: "RunAsUser", json: "runAsUser", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "RunAsGroup", json: "runAsGroup", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "RunAsNonRoot", json: "runAsNonRoot", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "ReadOnlyRootFilesystem", json: "readOnlyRootFilesystem", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "AllowPrivilegeEscalation", json: "allowPrivilegeEscalation", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "ProcMount", json: "procMount", go_type: "*v1.ProcMountType", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "SeccompProfile", json: "seccompProfile", go_type: "*v1.SeccompProfile", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECCOMP_PROFILE), inline: false },
    Field { go: "AppArmorProfile", json: "appArmorProfile", go_type: "*v1.AppArmorProfile", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_APP_ARMOR_PROFILE), inline: false },
    Field { go: "CgroupOptions", json: "cgroupOptions", go_type: "*v1.CgroupOptions", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CGROUP_OPTIONS), inline: false },
] };
/// `core/v1.SecurityProfileOCI`.
pub(super) static CORE_V1_SECURITY_PROFILE_OCI: Msg = Msg { fields: &[
    Field { go: "Ref", json: "ref", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "BaseProfile", json: "baseProfile", go_type: "*v1.SecurityProfileOCIBase", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECURITY_PROFILE_OCI_BASE), inline: false },
] };
/// `core/v1.SecurityProfileOCIBase`.
pub(super) static CORE_V1_SECURITY_PROFILE_OCI_BASE: Msg = Msg { fields: &[
    Field { go: "Type", json: "type", go_type: "v1.SecurityProfileOCIBaseType", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "LocalhostProfile", json: "localhostProfile", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.ServiceAccountTokenProjection`.
pub(super) static CORE_V1_SERVICE_ACCOUNT_TOKEN_PROJECTION: Msg = Msg { fields: &[
    Field { go: "Audience", json: "audience", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ExpirationSeconds", json: "expirationSeconds", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "Path", json: "path", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "User", json: "user", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.SleepAction`.
pub(super) static CORE_V1_SLEEP_ACTION: Msg = Msg { fields: &[
    Field { go: "Seconds", json: "seconds", go_type: "int64", shape: Shape::Value, kind: Kind::Int, inline: false },
] };
/// `core/v1.StorageOSVolumeSource`.
pub(super) static CORE_V1_STORAGE_OS_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "VolumeName", json: "volumeName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "VolumeNamespace", json: "volumeNamespace", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "SecretRef", json: "secretRef", go_type: "*v1.LocalObjectReference", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_LOCAL_OBJECT_REFERENCE), inline: false },
] };
/// `core/v1.Sysctl`.
pub(super) static CORE_V1_SYSCTL: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Value", json: "value", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.TCPSocketAction`.
pub(super) static CORE_V1_TCP_SOCKET_ACTION: Msg = Msg { fields: &[
    Field { go: "Port", json: "port", go_type: "intstr.IntOrString", shape: Shape::Value, kind: Kind::IntOrString, inline: false },
    Field { go: "Host", json: "host", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.Toleration`.
pub(super) static CORE_V1_TOLERATION: Msg = Msg { fields: &[
    Field { go: "Key", json: "key", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Operator", json: "operator", go_type: "v1.TolerationOperator", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Value", json: "value", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Effect", json: "effect", go_type: "v1.TaintEffect", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "TolerationSeconds", json: "tolerationSeconds", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
] };
/// `core/v1.TopologySpreadConstraint`.
pub(super) static CORE_V1_TOPOLOGY_SPREAD_CONSTRAINT: Msg = Msg { fields: &[
    Field { go: "MaxSkew", json: "maxSkew", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "TopologyKey", json: "topologyKey", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "WhenUnsatisfiable", json: "whenUnsatisfiable", go_type: "v1.UnsatisfiableConstraintAction", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "LabelSelector", json: "labelSelector", go_type: "*v1.LabelSelector", shape: Shape::Ptr, kind: Kind::Msg(&META_V1_LABEL_SELECTOR), inline: false },
    Field { go: "MinDomains", json: "minDomains", go_type: "*int32", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "NodeAffinityPolicy", json: "nodeAffinityPolicy", go_type: "*v1.NodeInclusionPolicy", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "NodeTaintsPolicy", json: "nodeTaintsPolicy", go_type: "*v1.NodeInclusionPolicy", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "MatchLabelKeys", json: "matchLabelKeys", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
] };
/// `core/v1.TypedLocalObjectReference`.
pub(super) static CORE_V1_TYPED_LOCAL_OBJECT_REFERENCE: Msg = Msg { fields: &[
    Field { go: "APIGroup", json: "apiGroup", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "Kind", json: "kind", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.TypedObjectReference`.
pub(super) static CORE_V1_TYPED_OBJECT_REFERENCE: Msg = Msg { fields: &[
    Field { go: "APIGroup", json: "apiGroup", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "Kind", json: "kind", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Namespace", json: "namespace", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
] };
/// `core/v1.Volume`.
pub(super) static CORE_V1_VOLUME: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "VolumeSource", json: "", go_type: "v1.VolumeSource", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_VOLUME_SOURCE), inline: true },
] };
/// `core/v1.VolumeDevice`.
pub(super) static CORE_V1_VOLUME_DEVICE: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "DevicePath", json: "devicePath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.VolumeMount`.
pub(super) static CORE_V1_VOLUME_MOUNT: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ReadOnly", json: "readOnly", go_type: "bool", shape: Shape::Value, kind: Kind::Bool, inline: false },
    Field { go: "RecursiveReadOnly", json: "recursiveReadOnly", go_type: "*v1.RecursiveReadOnlyMode", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "MountPath", json: "mountPath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SubPath", json: "subPath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "MountPropagation", json: "mountPropagation", go_type: "*v1.MountPropagationMode", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "SubPathExpr", json: "subPathExpr", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "BindMountOptions", json: "bindMountOptions", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
] };
/// `core/v1.VolumeProjection`.
pub(super) static CORE_V1_VOLUME_PROJECTION: Msg = Msg { fields: &[
    Field { go: "Secret", json: "secret", go_type: "*v1.SecretProjection", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECRET_PROJECTION), inline: false },
    Field { go: "DownwardAPI", json: "downwardAPI", go_type: "*v1.DownwardAPIProjection", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_DOWNWARD_API_PROJECTION), inline: false },
    Field { go: "ConfigMap", json: "configMap", go_type: "*v1.ConfigMapProjection", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CONFIG_MAP_PROJECTION), inline: false },
    Field { go: "ServiceAccountToken", json: "serviceAccountToken", go_type: "*v1.ServiceAccountTokenProjection", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SERVICE_ACCOUNT_TOKEN_PROJECTION), inline: false },
    Field { go: "ClusterTrustBundle", json: "clusterTrustBundle", go_type: "*v1.ClusterTrustBundleProjection", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CLUSTER_TRUST_BUNDLE_PROJECTION), inline: false },
    Field { go: "PodCertificate", json: "podCertificate", go_type: "*v1.PodCertificateProjection", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_POD_CERTIFICATE_PROJECTION), inline: false },
] };
/// `core/v1.VolumeResourceRequirements`.
pub(super) static CORE_V1_VOLUME_RESOURCE_REQUIREMENTS: Msg = Msg { fields: &[
    Field { go: "Limits", json: "limits", go_type: "v1.ResourceList", shape: Shape::Map, kind: Kind::Quantity, inline: false },
    Field { go: "Requests", json: "requests", go_type: "v1.ResourceList", shape: Shape::Map, kind: Kind::Quantity, inline: false },
] };
/// `core/v1.VolumeSource`.
pub(super) static CORE_V1_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "HostPath", json: "hostPath", go_type: "*v1.HostPathVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_HOST_PATH_VOLUME_SOURCE), inline: false },
    Field { go: "EmptyDir", json: "emptyDir", go_type: "*v1.EmptyDirVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_EMPTY_DIR_VOLUME_SOURCE), inline: false },
    Field { go: "GCEPersistentDisk", json: "gcePersistentDisk", go_type: "*v1.GCEPersistentDiskVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_GCE_PERSISTENT_DISK_VOLUME_SOURCE), inline: false },
    Field { go: "AWSElasticBlockStore", json: "awsElasticBlockStore", go_type: "*v1.AWSElasticBlockStoreVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_AWS_ELASTIC_BLOCK_STORE_VOLUME_SOURCE), inline: false },
    Field { go: "GitRepo", json: "gitRepo", go_type: "*v1.GitRepoVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_GIT_REPO_VOLUME_SOURCE), inline: false },
    Field { go: "Secret", json: "secret", go_type: "*v1.SecretVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SECRET_VOLUME_SOURCE), inline: false },
    Field { go: "NFS", json: "nfs", go_type: "*v1.NFSVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_NFS_VOLUME_SOURCE), inline: false },
    Field { go: "ISCSI", json: "iscsi", go_type: "*v1.ISCSIVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_ISCSI_VOLUME_SOURCE), inline: false },
    Field { go: "Glusterfs", json: "glusterfs", go_type: "*v1.GlusterfsVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_GLUSTERFS_VOLUME_SOURCE), inline: false },
    Field { go: "PersistentVolumeClaim", json: "persistentVolumeClaim", go_type: "*v1.PersistentVolumeClaimVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PERSISTENT_VOLUME_CLAIM_VOLUME_SOURCE), inline: false },
    Field { go: "RBD", json: "rbd", go_type: "*v1.RBDVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_RBD_VOLUME_SOURCE), inline: false },
    Field { go: "FlexVolume", json: "flexVolume", go_type: "*v1.FlexVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_FLEX_VOLUME_SOURCE), inline: false },
    Field { go: "Cinder", json: "cinder", go_type: "*v1.CinderVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CINDER_VOLUME_SOURCE), inline: false },
    Field { go: "CephFS", json: "cephfs", go_type: "*v1.CephFSVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CEPH_FS_VOLUME_SOURCE), inline: false },
    Field { go: "Flocker", json: "flocker", go_type: "*v1.FlockerVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_FLOCKER_VOLUME_SOURCE), inline: false },
    Field { go: "DownwardAPI", json: "downwardAPI", go_type: "*v1.DownwardAPIVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_DOWNWARD_API_VOLUME_SOURCE), inline: false },
    Field { go: "FC", json: "fc", go_type: "*v1.FCVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_FC_VOLUME_SOURCE), inline: false },
    Field { go: "AzureFile", json: "azureFile", go_type: "*v1.AzureFileVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_AZURE_FILE_VOLUME_SOURCE), inline: false },
    Field { go: "ConfigMap", json: "configMap", go_type: "*v1.ConfigMapVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CONFIG_MAP_VOLUME_SOURCE), inline: false },
    Field { go: "VsphereVolume", json: "vsphereVolume", go_type: "*v1.VsphereVirtualDiskVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_VSPHERE_VIRTUAL_DISK_VOLUME_SOURCE), inline: false },
    Field { go: "Quobyte", json: "quobyte", go_type: "*v1.QuobyteVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_QUOBYTE_VOLUME_SOURCE), inline: false },
    Field { go: "AzureDisk", json: "azureDisk", go_type: "*v1.AzureDiskVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_AZURE_DISK_VOLUME_SOURCE), inline: false },
    Field { go: "PhotonPersistentDisk", json: "photonPersistentDisk", go_type: "*v1.PhotonPersistentDiskVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PHOTON_PERSISTENT_DISK_VOLUME_SOURCE), inline: false },
    Field { go: "Projected", json: "projected", go_type: "*v1.ProjectedVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PROJECTED_VOLUME_SOURCE), inline: false },
    Field { go: "PortworxVolume", json: "portworxVolume", go_type: "*v1.PortworxVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_PORTWORX_VOLUME_SOURCE), inline: false },
    Field { go: "ScaleIO", json: "scaleIO", go_type: "*v1.ScaleIOVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_SCALE_IO_VOLUME_SOURCE), inline: false },
    Field { go: "StorageOS", json: "storageos", go_type: "*v1.StorageOSVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_STORAGE_OS_VOLUME_SOURCE), inline: false },
    Field { go: "CSI", json: "csi", go_type: "*v1.CSIVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_CSI_VOLUME_SOURCE), inline: false },
    Field { go: "Ephemeral", json: "ephemeral", go_type: "*v1.EphemeralVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_EPHEMERAL_VOLUME_SOURCE), inline: false },
    Field { go: "Image", json: "image", go_type: "*v1.ImageVolumeSource", shape: Shape::Ptr, kind: Kind::Msg(&CORE_V1_IMAGE_VOLUME_SOURCE), inline: false },
] };
/// `core/v1.VsphereVirtualDiskVolumeSource`.
pub(super) static CORE_V1_VSPHERE_VIRTUAL_DISK_VOLUME_SOURCE: Msg = Msg { fields: &[
    Field { go: "VolumePath", json: "volumePath", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FSType", json: "fsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "StoragePolicyName", json: "storagePolicyName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "StoragePolicyID", json: "storagePolicyID", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `core/v1.WeightedPodAffinityTerm`.
pub(super) static CORE_V1_WEIGHTED_POD_AFFINITY_TERM: Msg = Msg { fields: &[
    Field { go: "Weight", json: "weight", go_type: "int32", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "PodAffinityTerm", json: "podAffinityTerm", go_type: "v1.PodAffinityTerm", shape: Shape::Value, kind: Kind::Msg(&CORE_V1_POD_AFFINITY_TERM), inline: false },
] };
/// `core/v1.WindowsSecurityContextOptions`.
pub(super) static CORE_V1_WINDOWS_SECURITY_CONTEXT_OPTIONS: Msg = Msg { fields: &[
    Field { go: "GMSACredentialSpecName", json: "gmsaCredentialSpecName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "GMSACredentialSpec", json: "gmsaCredentialSpec", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "RunAsUserName", json: "runAsUserName", go_type: "*string", shape: Shape::Ptr, kind: Kind::Str, inline: false },
    Field { go: "HostProcess", json: "hostProcess", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
] };
/// `meta/v1.LabelSelector`.
pub(super) static META_V1_LABEL_SELECTOR: Msg = Msg { fields: &[
    Field { go: "MatchLabels", json: "matchLabels", go_type: "map[string]string", shape: Shape::Map, kind: Kind::Str, inline: false },
    Field { go: "MatchExpressions", json: "matchExpressions", go_type: "[]v1.LabelSelectorRequirement", shape: Shape::List, kind: Kind::Msg(&META_V1_LABEL_SELECTOR_REQUIREMENT), inline: false },
] };
/// `meta/v1.LabelSelectorRequirement`.
pub(super) static META_V1_LABEL_SELECTOR_REQUIREMENT: Msg = Msg { fields: &[
    Field { go: "Key", json: "key", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Operator", json: "operator", go_type: "v1.LabelSelectorOperator", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Values", json: "values", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
] };
/// `meta/v1.ManagedFieldsEntry`.
pub(super) static META_V1_MANAGED_FIELDS_ENTRY: Msg = Msg { fields: &[
    Field { go: "Manager", json: "manager", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Operation", json: "operation", go_type: "v1.ManagedFieldsOperationType", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "APIVersion", json: "apiVersion", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Time", json: "time", go_type: "*v1.Time", shape: Shape::Ptr, kind: Kind::Time, inline: false },
    Field { go: "FieldsType", json: "fieldsType", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "FieldsV1", json: "fieldsV1", go_type: "*v1.FieldsV1", shape: Shape::Ptr, kind: Kind::FieldsV1, inline: false },
    Field { go: "Subresource", json: "subresource", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
] };
/// `meta/v1.ObjectMeta`.
pub(super) static META_V1_OBJECT_META: Msg = Msg { fields: &[
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "GenerateName", json: "generateName", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Namespace", json: "namespace", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "SelfLink", json: "selfLink", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "UID", json: "uid", go_type: "types.UID", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "ResourceVersion", json: "resourceVersion", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Generation", json: "generation", go_type: "int64", shape: Shape::Value, kind: Kind::Int, inline: false },
    Field { go: "CreationTimestamp", json: "creationTimestamp", go_type: "v1.Time", shape: Shape::Value, kind: Kind::Time, inline: false },
    Field { go: "DeletionTimestamp", json: "deletionTimestamp", go_type: "*v1.Time", shape: Shape::Ptr, kind: Kind::Time, inline: false },
    Field { go: "DeletionGracePeriodSeconds", json: "deletionGracePeriodSeconds", go_type: "*int64", shape: Shape::Ptr, kind: Kind::Int, inline: false },
    Field { go: "Labels", json: "labels", go_type: "map[string]string", shape: Shape::Map, kind: Kind::Str, inline: false },
    Field { go: "Annotations", json: "annotations", go_type: "map[string]string", shape: Shape::Map, kind: Kind::Str, inline: false },
    Field { go: "OwnerReferences", json: "ownerReferences", go_type: "[]v1.OwnerReference", shape: Shape::List, kind: Kind::Msg(&META_V1_OWNER_REFERENCE), inline: false },
    Field { go: "Finalizers", json: "finalizers", go_type: "[]string", shape: Shape::List, kind: Kind::Str, inline: false },
    Field { go: "ManagedFields", json: "managedFields", go_type: "[]v1.ManagedFieldsEntry", shape: Shape::List, kind: Kind::Msg(&META_V1_MANAGED_FIELDS_ENTRY), inline: false },
] };
/// `meta/v1.OwnerReference`.
pub(super) static META_V1_OWNER_REFERENCE: Msg = Msg { fields: &[
    Field { go: "APIVersion", json: "apiVersion", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Kind", json: "kind", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Name", json: "name", go_type: "string", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "UID", json: "uid", go_type: "types.UID", shape: Shape::Value, kind: Kind::Str, inline: false },
    Field { go: "Controller", json: "controller", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
    Field { go: "BlockOwnerDeletion", json: "blockOwnerDeletion", go_type: "*bool", shape: Shape::Ptr, kind: Kind::Bool, inline: false },
] };
