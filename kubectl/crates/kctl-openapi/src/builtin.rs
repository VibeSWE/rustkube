//! Built-in offline Kubernetes schemas, SMP markers, and Kustomize name references.

use crate::gvk::Gvk;
use crate::registry::SchemaRegistry;
use crate::schema::{FieldDescriptor, NameRefSpec, PatchStrategy, SchemaNode};

fn descriptor(name: &str, field_type: &str, description: &str, required: bool) -> FieldDescriptor {
    FieldDescriptor {
        name: name.to_owned(),
        field_type: field_type.to_owned(),
        description: description.to_owned(),
        required,
        patch_strategy: None,
        patch_merge_key: None,
        target_schema: None,
    }
}

fn leaf(name: &str, field_type: &str, description: &str) -> SchemaNode {
    SchemaNode::new(descriptor(name, field_type, description, false))
}

fn string(name: &str, description: &str) -> SchemaNode {
    leaf(name, "string", description)
}

fn integer(name: &str, description: &str) -> SchemaNode {
    leaf(name, "integer", description)
}

fn boolean(name: &str, description: &str) -> SchemaNode {
    leaf(name, "boolean", description)
}

fn int_or_string(name: &str, description: &str) -> SchemaNode {
    leaf(name, "int-or-string", description)
}

fn required(mut node: SchemaNode) -> SchemaNode {
    node.descriptor.required = true;
    node
}

fn patched(mut node: SchemaNode, strategy: PatchStrategy, merge_key: Option<&str>) -> SchemaNode {
    node.descriptor.patch_strategy = Some(strategy);
    node.descriptor.patch_merge_key = merge_key.map(str::to_owned);
    node
}

fn object(name: &str, description: &str, mut fields: Vec<SchemaNode>) -> SchemaNode {
    fields.sort_by(|left, right| left.descriptor.name.cmp(&right.descriptor.name));
    let mut node = leaf(name, "object", description);
    node.fields = fields;
    node
}

fn item_object(description: &str, fields: Vec<SchemaNode>) -> SchemaNode {
    object("", description, fields)
}

fn array_of(name: &str, description: &str, item: SchemaNode) -> SchemaNode {
    let mut node = leaf(name, "array", description);
    node.item = Some(Box::new(item));
    node
}

fn array_of_objects(name: &str, description: &str, fields: Vec<SchemaNode>) -> SchemaNode {
    array_of(name, description, item_object(description, fields))
}

fn map(name: &str, description: &str) -> SchemaNode {
    object(name, description, Vec::new())
}

fn string_array(name: &str, description: &str) -> SchemaNode {
    array_of(name, description, leaf("", "string", description))
}

fn metadata_schema() -> SchemaNode {
    object(
        "metadata",
        "Standard object metadata; may be omitted on create when generateName is used.",
        vec![
            map(
                "annotations",
                "Annotations are unstructured key/value metadata.",
            ),
            string("creationTimestamp", "RFC 3339 creation timestamp."),
            integer(
                "deletionGracePeriodSeconds",
                "Seconds allowed for graceful deletion.",
            ),
            string("deletionTimestamp", "RFC 3339 deletion timestamp."),
            string_array(
                "finalizers",
                "Finalizers that must be cleared before deletion.",
            ),
            string(
                "generateName",
                "Prefix used by the server to generate a unique name.",
            ),
            integer("generation", "Sequence number for the desired state."),
            map(
                "labels",
                "Map of string keys and values for organizing objects.",
            ),
            array_of_objects(
                "managedFields",
                "Managed field ownership entries.",
                vec![
                    string("apiVersion", "API version of the manager."),
                    string("fieldsType", "Format of the fieldsV1 payload."),
                    string("manager", "Name of the managing client."),
                    string("operation", "Operation that caused this entry."),
                    string("subresource", "Subresource of the managed fields."),
                    string("time", "RFC 3339 time of the last update."),
                ],
            ),
            string(
                "name",
                "Name uniquely identifying this object in its namespace.",
            ),
            string("namespace", "Namespace scoping this object."),
            array_of_objects(
                "ownerReferences",
                "References to controlling owners.",
                vec![
                    string("apiVersion", "API version of the owner."),
                    boolean(
                        "blockOwnerDeletion",
                        "Whether deletion of the owner is blocked.",
                    ),
                    boolean(
                        "controller",
                        "Whether this owner is the managing controller.",
                    ),
                    string("kind", "Kind of the owner."),
                    string("name", "Name of the owner."),
                    string("uid", "UID of the owner."),
                ],
            ),
            string("resourceVersion", "Opaque server resource version."),
            string("selfLink", "Legacy self URL."),
            string("uid", "Server-assigned unique identifier."),
        ],
    )
}

fn selector_named(name: &str, description: &str) -> SchemaNode {
    object(
        name,
        description,
        vec![
            array_of_objects(
                "matchExpressions",
                "Label selector requirements.",
                vec![
                    string("key", "Label key."),
                    string("operator", "Selector operator."),
                    string_array("values", "Requirement values."),
                ],
            ),
            map(
                "matchLabels",
                "Map of label key/value pairs that must match.",
            ),
        ],
    )
}

fn label_selector(description: &str) -> SchemaNode {
    selector_named("selector", description)
}

fn probe_schema(name: &str, description: &str) -> SchemaNode {
    object(
        name,
        description,
        vec![
            object(
                "exec",
                "Command executed inside the container.",
                vec![string_array("command", "Command line to execute.")],
            ),
            integer(
                "failureThreshold",
                "Failures before the probe is considered failed.",
            ),
            object(
                "httpGet",
                "HTTP GET probe configuration.",
                vec![
                    string("host", "Host name or IP address."),
                    string("path", "Path to request."),
                    required(int_or_string(
                        "port",
                        "Name or number of the port to access on the container.",
                    )),
                    string("scheme", "HTTP or HTTPS."),
                ],
            ),
            integer("initialDelaySeconds", "Delay before the probe starts."),
            integer("periodSeconds", "How often to run the probe."),
            integer("successThreshold", "Successes required after a failure."),
            object(
                "tcpSocket",
                "TCP socket probe configuration.",
                vec![
                    string("host", "Host name or IP address."),
                    required(int_or_string(
                        "port",
                        "Name or number of the port to access on the container.",
                    )),
                ],
            ),
            integer("timeoutSeconds", "Probe timeout in seconds."),
        ],
    )
}

fn env_array() -> SchemaNode {
    array_of_objects(
        "env",
        "Environment variables injected into the container.",
        vec![
            string("name", "Variable name."),
            string("value", "Literal variable value."),
            object(
                "valueFrom",
                "Source for the environment variable value.",
                vec![
                    object(
                        "configMapKeyRef",
                        "Reference to a ConfigMap key.",
                        vec![
                            string("key", "Key to select."),
                            string("name", "Name of the ConfigMap."),
                            boolean("optional", "Whether the ConfigMap must exist."),
                        ],
                    ),
                    object(
                        "fieldRef",
                        "Reference to a pod field.",
                        vec![string("fieldPath", "Path of the field to select.")],
                    ),
                    object(
                        "resourceFieldRef",
                        "Reference to a container resource field.",
                        vec![
                            string("containerName", "Container name."),
                            string("divisor", "Quantity divisor."),
                            string("resource", "Resource name."),
                        ],
                    ),
                    object(
                        "secretKeyRef",
                        "Reference to a Secret key.",
                        vec![
                            string("key", "Key to select."),
                            string("name", "Name of the Secret."),
                            boolean("optional", "Whether the Secret must exist."),
                        ],
                    ),
                ],
            ),
        ],
    )
    .pipe(|node| patched(node, PatchStrategy::Merge, Some("name")))
}

fn env_from_array() -> SchemaNode {
    array_of_objects(
        "envFrom",
        "Sources materializing environment variables from ConfigMaps or Secrets.",
        vec![
            object(
                "configMapRef",
                "ConfigMap to source environment variables from.",
                vec![
                    string("name", "Name of the ConfigMap."),
                    boolean("optional", "Whether the ConfigMap must exist."),
                ],
            ),
            string("prefix", "Prefix prepended to variable names."),
            object(
                "secretRef",
                "Secret to source environment variables from.",
                vec![
                    string("name", "Name of the Secret."),
                    boolean("optional", "Whether the Secret must exist."),
                ],
            ),
        ],
    )
}

fn container_schema() -> SchemaNode {
    object(
        "",
        "A single application container running inside the pod.",
        vec![
            string_array("args", "Arguments passed to the command."),
            string_array(
                "command",
                "Entrypoint array overriding the image entrypoint.",
            ),
            env_array(),
            env_from_array(),
            string("image", "Container image name and tag."),
            string(
                "imagePullPolicy",
                "Image pull policy: Always, Never, or IfNotPresent.",
            ),
            object(
                "lifecycle",
                "Lifecycle hooks for the container.",
                vec![
                    probe_schema("postStart", "Hook executed after the container starts."),
                    probe_schema("preStop", "Hook executed before the container stops."),
                ],
            ),
            probe_schema(
                "livenessProbe",
                "Periodic probe checking container liveness.",
            ),
            required(string("name", "Name of the container within the pod.")),
            array_of_objects(
                "ports",
                "Ports exposed by the container.",
                vec![
                    integer("containerPort", "Port number exposed on the pod IP."),
                    string("hostIP", "Host IP to bind the host port to."),
                    integer("hostPort", "Port number exposed on the host."),
                    string("name", "Optional port name."),
                    string("protocol", "Transport protocol: TCP, UDP, or SCTP."),
                ],
            )
            .pipe(|node| patched(node, PatchStrategy::Merge, Some("containerPort"))),
            probe_schema(
                "readinessProbe",
                "Periodic probe checking container readiness.",
            ),
            object(
                "resources",
                "Compute resource requirements for the container.",
                vec![
                    map("limits", "Maximum compute resources allowed."),
                    map("requests", "Minimum compute resources required."),
                ],
            ),
            object(
                "securityContext",
                "Container-level security options.",
                vec![
                    integer("runAsGroup", "GID to run the entrypoint as."),
                    boolean("runAsNonRoot", "Require the container to run as non-root."),
                    integer("runAsUser", "UID to run the entrypoint as."),
                    boolean("privileged", "Run the container in privileged mode."),
                    boolean(
                        "readOnlyRootFilesystem",
                        "Mount the root filesystem read-only.",
                    ),
                ],
            ),
            string(
                "terminationMessagePath",
                "Path for termination message files.",
            ),
            string("terminationMessagePolicy", "Termination message policy."),
            boolean("stdin", "Provide stdin to the container."),
            boolean("stdinOnce", "Close stdin after first attach."),
            boolean("tty", "Allocate a TTY for the container."),
            string("workingDir", "Working directory of the container."),
            array_of_objects(
                "volumeMounts",
                "Pod volumes mounted into the container filesystem.",
                vec![
                    string("mountPath", "Path within the container at which to mount."),
                    string("mountPropagation", "Mount propagation mode."),
                    string("name", "Name of the pod volume."),
                    boolean("readOnly", "Mount read-only."),
                    string("subPath", "Path within the volume to mount."),
                ],
            )
            .pipe(|node| patched(node, PatchStrategy::Merge, Some("mountPath"))),
        ],
    )
}

trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}

impl Pipe for SchemaNode {}

fn projected_source_schema() -> SchemaNode {
    object(
        "",
        "Projection source for a projected volume.",
        vec![
            object(
                "configMap",
                "ConfigMap projection.",
                vec![
                    array_of_objects(
                        "items",
                        "Key-to-path mappings.",
                        vec![
                            string("key", "ConfigMap key."),
                            integer("mode", "File permission mode."),
                            string("path", "Relative path in the volume."),
                        ],
                    ),
                    string("name", "Name of the ConfigMap."),
                    boolean("optional", "Whether the ConfigMap must exist."),
                ],
            ),
            object(
                "secret",
                "Secret projection.",
                vec![
                    array_of_objects(
                        "items",
                        "Key-to-path mappings.",
                        vec![
                            string("key", "Secret key."),
                            integer("mode", "File permission mode."),
                            string("path", "Relative path in the volume."),
                        ],
                    ),
                    string("name", "Name of the Secret."),
                    boolean("optional", "Whether the Secret must exist."),
                ],
            ),
            object(
                "serviceAccountToken",
                "Projected service account token.",
                vec![
                    string("audience", "Audience of the token."),
                    integer("expirationSeconds", "Requested token lifetime."),
                    string("path", "Relative path of the token file."),
                ],
            ),
        ],
    )
}

fn volume_schema() -> SchemaNode {
    object(
        "",
        "A named volume shared by containers in the pod.",
        vec![
            object(
                "configMap",
                "ConfigMap volume source.",
                vec![
                    integer("defaultMode", "Permission mode for created files."),
                    array_of_objects(
                        "items",
                        "Key-to-path mappings.",
                        vec![
                            string("key", "ConfigMap key."),
                            integer("mode", "File permission mode."),
                            string("path", "Relative path in the volume."),
                        ],
                    ),
                    string("name", "Name of the ConfigMap."),
                    boolean("optional", "Whether the ConfigMap must exist."),
                ],
            ),
            object(
                "downwardAPI",
                "Downward API volume source.",
                vec![integer("defaultMode", "Permission mode for created files.")],
            ),
            object(
                "emptyDir",
                "Empty temporary directory backed by node storage.",
                vec![
                    string("medium", "Storage medium, e.g. Memory."),
                    string("sizeLimit", "Maximum size of the volume."),
                ],
            ),
            object(
                "hostPath",
                "Pre-existing file or directory on the host node.",
                vec![
                    string("path", "Path on the host."),
                    string("type", "Host path type check."),
                ],
            ),
            required(string("name", "Name of the volume within the pod.")),
            object(
                "nfs",
                "NFS volume source.",
                vec![
                    string("path", "Path on the NFS server."),
                    boolean("readOnly", "Mount read-only."),
                    string("server", "NFS server hostname or IP."),
                ],
            ),
            object(
                "persistentVolumeClaim",
                "PersistentVolumeClaim volume source.",
                vec![
                    string("claimName", "Name of the claim in the same namespace."),
                    boolean("readOnly", "Mount read-only."),
                ],
            ),
            object(
                "projected",
                "Projected volume source combining multiple sources.",
                vec![
                    integer("defaultMode", "Permission mode for created files."),
                    array_of(
                        "sources",
                        "Sources projected into the volume.",
                        projected_source_schema(),
                    ),
                ],
            ),
            object(
                "secret",
                "Secret volume source.",
                vec![
                    integer("defaultMode", "Permission mode for created files."),
                    array_of_objects(
                        "items",
                        "Key-to-path mappings.",
                        vec![
                            string("key", "Secret key."),
                            integer("mode", "File permission mode."),
                            string("path", "Relative path in the volume."),
                        ],
                    ),
                    boolean("optional", "Whether the Secret must exist."),
                    string("secretName", "Name of the Secret."),
                ],
            ),
        ],
    )
}

fn pod_spec_fields() -> Vec<SchemaNode> {
    vec![
        integer(
            "activeDeadlineSeconds",
            "Maximum duration of the pod before termination.",
        ),
        object(
            "affinity",
            "Scheduling affinity and anti-affinity rules.",
            Vec::new(),
        ),
        array_of(
            "containers",
            "Containers belonging to the pod.",
            container_schema(),
        )
        .pipe(|node| patched(required(node), PatchStrategy::Merge, Some("name"))),
        string("dnsPolicy", "DNS policy for the pod."),
        boolean("hostIPC", "Use the host IPC namespace."),
        boolean("hostNetwork", "Use the host network namespace."),
        boolean("hostPID", "Use the host PID namespace."),
        array_of(
            "imagePullSecrets",
            "Secrets used to pull container images.",
            item_object(
                "Image pull secret reference.",
                vec![string("name", "Name of the Secret in the pod namespace.")],
            ),
        )
        .pipe(|node| patched(node, PatchStrategy::Merge, Some("name"))),
        array_of(
            "initContainers",
            "Init containers run before app containers.",
            container_schema(),
        )
        .pipe(|node| patched(node, PatchStrategy::Merge, Some("name"))),
        string("nodeName", "Scheduler-chosen node name."),
        map("nodeSelector", "Node selector labels for scheduling."),
        integer("priority", "Scheduling priority value."),
        string(
            "priorityClassName",
            "PriorityClass name used for scheduling.",
        ),
        string(
            "restartPolicy",
            "Restart policy: Always, OnFailure, or Never.",
        ),
        string("schedulerName", "Scheduler used to bind the pod to a node."),
        object(
            "securityContext",
            "Pod-level security attributes.",
            Vec::new(),
        ),
        string("serviceAccountName", "ServiceAccount used to run the pod."),
        integer(
            "terminationGracePeriodSeconds",
            "Grace period before pod termination.",
        ),
        array_of_objects(
            "tolerations",
            "Tolerations for tainted nodes.",
            vec![
                string("effect", "Taint effect to match."),
                string("key", "Taint key to match."),
                string("operator", "Toleration operator."),
                integer("tolerationSeconds", "How long to tolerate the taint."),
                string("value", "Taint value to match."),
            ],
        ),
        array_of("volumes", "Volumes available to the pod.", volume_schema())
            .pipe(|node| patched(node, PatchStrategy::MergeRetainKeys, Some("name"))),
    ]
}

fn pod_spec(description: &str) -> SchemaNode {
    object("spec", description, pod_spec_fields())
}

fn pod_template_spec(description: &str) -> SchemaNode {
    object(
        "template",
        description,
        vec![
            metadata_schema(),
            pod_spec("Specification of the desired pod."),
        ],
    )
}

fn root_schema(kind: &str, description: &str, extra_fields: Vec<SchemaNode>) -> SchemaNode {
    let mut fields = vec![
        required(string(
            "apiVersion",
            "APIVersion defines the versioned schema of this representation.",
        )),
        required(string(
            "kind",
            "Kind is a string value identifying the resource type.",
        )),
        metadata_schema(),
    ];
    fields.extend(extra_fields);
    object(kind, description, fields)
}

fn pod_schema() -> SchemaNode {
    root_schema(
        "Pod",
        "Pod is a collection of containers that can run on a host.",
        vec![
            pod_spec("Specification of the desired behavior of the pod."),
            object(
                "status",
                "Most recently observed status of the pod.",
                Vec::new(),
            ),
        ],
    )
}

fn service_schema() -> SchemaNode {
    let ports = array_of_objects(
        "ports",
        "Ports exposed by the service.",
        vec![
            string("appProtocol", "Application protocol for this port."),
            string("name", "Name of the port."),
            integer("nodePort", "Port exposed on each node."),
            required(integer("port", "Port exposed by the service.")),
            string("protocol", "Transport protocol: TCP, UDP, or SCTP."),
            int_or_string("targetPort", "Port on the pod targeted by the service."),
        ],
    )
    .pipe(|node| patched(node, PatchStrategy::Merge, Some("port")));
    root_schema(
        "Service",
        "Service is a named abstraction of software service consisting of a local port.",
        vec![
            required(object(
                "spec",
                "Desired behavior of the service.",
                vec![
                    boolean(
                        "allocateLoadBalancerNodePorts",
                        "Allocate node ports for LoadBalancer.",
                    ),
                    string("clusterIP", "IP address of the service."),
                    string_array("clusterIPs", "IP addresses assigned to the service."),
                    string("externalName", "External name for ExternalName services."),
                    string_array("externalIPs", "External IPs routed to the service."),
                    string(
                        "externalTrafficPolicy",
                        "Traffic policy for external traffic.",
                    ),
                    integer("healthCheckNodePort", "Health check port for LoadBalancer."),
                    string(
                        "internalTrafficPolicy",
                        "Traffic policy for internal traffic.",
                    ),
                    string("ipFamilyPolicy", "IP family policy."),
                    string_array("ipFamilies", "IP families used by the service."),
                    string("loadBalancerIP", "Deprecated requested LoadBalancer IP."),
                    string_array("loadBalancerSourceRanges", "Allowed source ranges."),
                    ports,
                    boolean(
                        "publishNotReadyAddresses",
                        "Publish endpoints for unready pods.",
                    ),
                    map("selector", "Label selector for pods backing this service."),
                    string("sessionAffinity", "Session affinity mode."),
                    string(
                        "type",
                        "Service type: ClusterIP, NodePort, LoadBalancer, or ExternalName.",
                    ),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the service.",
                Vec::new(),
            ),
        ],
    )
}

fn configmap_schema() -> SchemaNode {
    root_schema(
        "ConfigMap",
        "ConfigMap holds configuration data for pods to consume.",
        vec![
            map("binaryData", "Binary data stored as base64-encoded values."),
            map("data", "Key/value configuration data."),
            boolean("immutable", "Whether the ConfigMap contents are immutable."),
        ],
    )
}

fn secret_schema() -> SchemaNode {
    root_schema(
        "Secret",
        "Secret holds secret data such as passwords, tokens, or keys.",
        vec![
            map("data", "Base64-encoded secret data."),
            boolean("immutable", "Whether the Secret contents are immutable."),
            map("stringData", "Write-only plaintext secret data."),
            string("type", "Secret type, e.g. Opaque, kubernetes.io/tls."),
        ],
    )
}

fn namespace_schema() -> SchemaNode {
    root_schema(
        "Namespace",
        "Namespace provides a scope for names and resource quotas.",
        vec![
            object(
                "spec",
                "Specification of the namespace.",
                vec![string_array("finalizers", "Finalizers of the namespace.")],
            ),
            object(
                "status",
                "Most recently observed status of the namespace.",
                vec![string("phase", "Current lifecycle phase of the namespace.")],
            ),
        ],
    )
}

fn service_account_schema() -> SchemaNode {
    root_schema(
        "ServiceAccount",
        "ServiceAccount binds a pod to an identity for API access.",
        vec![
            boolean(
                "automountServiceAccountToken",
                "Whether to auto-mount API tokens.",
            ),
            array_of_objects(
                "imagePullSecrets",
                "Secrets used to pull images for pods using this account.",
                vec![string("name", "Name of the Secret.")],
            )
            .pipe(|node| patched(node, PatchStrategy::Merge, Some("name"))),
            array_of_objects(
                "secrets",
                "Secrets allowed to be used by pods using this account.",
                vec![
                    string("name", "Name of the Secret."),
                    string("namespace", "Namespace of the Secret."),
                ],
            )
            .pipe(|node| patched(node, PatchStrategy::Merge, Some("name"))),
        ],
    )
}

fn pvc_spec_fields() -> Vec<SchemaNode> {
    vec![
        string_array("accessModes", "Requested access modes."),
        label_selector("Selector matching volumes to bind."),
        object(
            "resources",
            "Storage resources requested.",
            vec![
                map("limits", "Maximum storage requested."),
                map("requests", "Minimum storage requested."),
            ],
        ),
        string("storageClassName", "Name of the storage class required."),
        string("volumeMode", "Volume mode, Filesystem or Block."),
        string("volumeName", "Name of the bound PersistentVolume."),
    ]
}

fn pvc_schema() -> SchemaNode {
    root_schema(
        "PersistentVolumeClaim",
        "PersistentVolumeClaim is a user's request for and claim to a persistent volume.",
        vec![
            required(object(
                "spec",
                "Desired behavior of the persistent volume claim.",
                pvc_spec_fields(),
            )),
            object(
                "status",
                "Most recently observed status of the claim.",
                Vec::new(),
            ),
        ],
    )
}

fn pv_schema() -> SchemaNode {
    root_schema(
        "PersistentVolume",
        "PersistentVolume is a piece of storage provisioned for cluster-wide use.",
        vec![
            required(object(
                "spec",
                "Specification of the persistent volume.",
                vec![
                    string_array("accessModes", "Supported access modes."),
                    map("capacity", "Capacity of the volume."),
                    string_array("mountOptions", "Mount options for the volume."),
                    string(
                        "persistentVolumeReclaimPolicy",
                        "Policy for reclaiming the volume.",
                    ),
                    string("storageClassName", "StorageClass name of the volume."),
                    string("volumeMode", "Volume mode, Filesystem or Block."),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the persistent volume.",
                vec![
                    string("message", "Human-readable status message."),
                    string("phase", "Current lifecycle phase of the volume."),
                    string("reason", "Short reason for the current phase."),
                ],
            ),
        ],
    )
}

fn node_schema() -> SchemaNode {
    root_schema(
        "Node",
        "Node is a worker machine in Kubernetes.",
        vec![
            object(
                "spec",
                "Specification of the node.",
                vec![
                    string("podCIDR", "Pod IP range assigned to the node."),
                    string_array("podCIDRs", "Pod IP ranges assigned to the node."),
                    string("providerID", "ID of the node in the cloud provider."),
                    boolean("unschedulable", "Whether the node is marked unschedulable."),
                    array_of_objects(
                        "taints",
                        "Taints applied to the node.",
                        vec![
                            string("effect", "Taint effect."),
                            string("key", "Taint key."),
                            string("value", "Taint value."),
                        ],
                    ),
                ],
            ),
            object(
                "status",
                "Most recently observed status of the node.",
                Vec::new(),
            ),
        ],
    )
}

fn endpoints_schema() -> SchemaNode {
    root_schema(
        "Endpoints",
        "Endpoints is a collection of endpoints backing a service.",
        vec![array_of_objects(
            "subsets",
            "Groups of addresses and ports.",
            vec![
                array_of_objects(
                    "addresses",
                    "Addresses that are ready to receive traffic.",
                    vec![
                        string("hostname", "Hostname of the endpoint."),
                        string("ip", "IP address of the endpoint."),
                        string("nodeName", "Name of the node hosting the endpoint."),
                    ],
                ),
                array_of_objects(
                    "notReadyAddresses",
                    "Addresses that are not ready to receive traffic.",
                    vec![
                        string("hostname", "Hostname of the endpoint."),
                        string("ip", "IP address of the endpoint."),
                    ],
                ),
                array_of_objects(
                    "ports",
                    "Ports exposed by the endpoints.",
                    vec![
                        string("appProtocol", "Application protocol."),
                        string("name", "Port name."),
                        integer("port", "Port number."),
                        string("protocol", "Transport protocol."),
                    ],
                ),
            ],
        )],
    )
}

fn event_schema() -> SchemaNode {
    root_schema(
        "Event",
        "Event is a report of an event somewhere in the cluster.",
        vec![
            string("action", "Action that was taken with regard to the event."),
            integer("count", "Number of times this event occurred."),
            string("eventTime", "Microtime of the event."),
            string("firstTimestamp", "Timestamp of the first occurrence."),
            object(
                "involvedObject",
                "Object that this event is about.",
                Vec::new(),
            ),
            string("lastTimestamp", "Timestamp of the last occurrence."),
            string("message", "Human-readable message about the event."),
            string("note", "Additional details about the event."),
            string("reason", "Short reason for the event."),
            object("regarding", "Object this event refers to.", Vec::new()),
            string("reportingComponent", "Component that reported the event."),
            string("reportingInstance", "Instance of the reporting controller."),
            object(
                "source",
                "Component that generated the event.",
                vec![
                    string("component", "Component name."),
                    string("host", "Node host name."),
                ],
            ),
            string("type", "Event type: Normal or Warning."),
        ],
    )
}

fn deployment_schema() -> SchemaNode {
    root_schema(
        "Deployment",
        "Deployment enables declarative updates for Pods and ReplicaSets.",
        vec![
            required(object(
                "spec",
                "Specification of the desired behavior of the Deployment.",
                vec![
                    integer("minReadySeconds", "Minimum seconds a pod must be ready."),
                    boolean("paused", "Whether the deployment is paused."),
                    integer(
                        "progressDeadlineSeconds",
                        "Deadline for progress before reporting failure.",
                    ),
                    integer("replicas", "Number of desired pods."),
                    integer(
                        "revisionHistoryLimit",
                        "Number of old ReplicaSets to retain.",
                    ),
                    required(label_selector("Label selector for pods.")),
                    object(
                        "strategy",
                        "Deployment update strategy.",
                        vec![
                            object(
                                "rollingUpdate",
                                "Rolling update parameters.",
                                vec![
                                    int_or_string("maxSurge", "Maximum extra pods above desired."),
                                    int_or_string("maxUnavailable", "Maximum pods unavailable."),
                                ],
                            ),
                            string("type", "Deployment strategy type."),
                        ],
                    )
                    .pipe(|node| patched(node, PatchStrategy::MergeRetainKeys, None)),
                    required(pod_template_spec(
                        "Template describes pods that will be created.",
                    )),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the Deployment.",
                Vec::new(),
            ),
        ],
    )
}

fn statefulset_schema() -> SchemaNode {
    root_schema(
        "StatefulSet",
        "StatefulSet represents a set of pods with consistent identities and storage.",
        vec![
            required(object(
                "spec",
                "Specification of the desired behavior of the StatefulSet.",
                vec![
                    integer("minReadySeconds", "Minimum seconds a pod must be ready."),
                    string(
                        "podManagementPolicy",
                        "Policy for creating and deleting pods.",
                    ),
                    integer("replicas", "Number of desired pods."),
                    integer(
                        "revisionHistoryLimit",
                        "Number of old controller revisions to retain.",
                    ),
                    required(label_selector("Label selector for pods.")),
                    string(
                        "serviceName",
                        "Service governing the StatefulSet network identity.",
                    ),
                    required(pod_template_spec(
                        "Template describes pods that will be created.",
                    )),
                    array_of_objects(
                        "volumeClaimTemplates",
                        "PersistentVolumeClaim templates for each pod.",
                        vec![
                            metadata_schema(),
                            required(object(
                                "spec",
                                "Desired behavior of the persistent volume claim.",
                                pvc_spec_fields(),
                            )),
                        ],
                    ),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the StatefulSet.",
                Vec::new(),
            ),
        ],
    )
}

fn daemonset_schema() -> SchemaNode {
    root_schema(
        "DaemonSet",
        "DaemonSet ensures that all or some nodes run a copy of a Pod.",
        vec![
            required(object(
                "spec",
                "Specification of the desired behavior of the DaemonSet.",
                vec![
                    integer("minReadySeconds", "Minimum seconds a pod must be ready."),
                    integer(
                        "revisionHistoryLimit",
                        "Number of old controller revisions to retain.",
                    ),
                    required(label_selector("Label selector for pods.")),
                    required(pod_template_spec(
                        "Template describes pods that will be created.",
                    )),
                    object(
                        "updateStrategy",
                        "Update strategy for the DaemonSet.",
                        Vec::new(),
                    ),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the DaemonSet.",
                Vec::new(),
            ),
        ],
    )
}

fn replicaset_schema() -> SchemaNode {
    root_schema(
        "ReplicaSet",
        "ReplicaSet ensures a specified number of pod replicas are running.",
        vec![
            required(object(
                "spec",
                "Specification of the desired behavior of the ReplicaSet.",
                vec![
                    integer("minReadySeconds", "Minimum seconds a pod must be ready."),
                    integer("replicas", "Number of desired pods."),
                    required(label_selector("Label selector for pods.")),
                    required(pod_template_spec(
                        "Template describes pods that will be created.",
                    )),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the ReplicaSet.",
                Vec::new(),
            ),
        ],
    )
}

fn job_schema() -> SchemaNode {
    root_schema(
        "Job",
        "Job represents the configuration of a single job execution.",
        vec![
            required(object(
                "spec",
                "Specification of the desired behavior of the Job.",
                vec![
                    integer("activeDeadlineSeconds", "Maximum duration of the job."),
                    integer(
                        "backoffLimit",
                        "Number of retries before marking the job failed.",
                    ),
                    string("completionMode", "Completion mode: NonIndexed or Indexed."),
                    integer(
                        "completions",
                        "Number of successful pod completions required.",
                    ),
                    integer("parallelism", "Maximum number of pods running in parallel."),
                    required(pod_template_spec(
                        "Template describes pods that will be created.",
                    )),
                    boolean("suspend", "Whether the job is suspended."),
                    integer(
                        "ttlSecondsAfterFinished",
                        "Lifetime after finish before cleanup.",
                    ),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the Job.",
                Vec::new(),
            ),
        ],
    )
}

fn cronjob_schema() -> SchemaNode {
    let job_template = object(
        "jobTemplate",
        "Template for the Job created by the CronJob.",
        vec![
            metadata_schema(),
            required(object(
                "spec",
                "Specification of the Job.",
                vec![
                    integer("activeDeadlineSeconds", "Maximum duration of the job."),
                    integer(
                        "backoffLimit",
                        "Number of retries before marking the job failed.",
                    ),
                    integer(
                        "completions",
                        "Number of successful pod completions required.",
                    ),
                    integer("parallelism", "Maximum number of pods running in parallel."),
                    required(pod_template_spec(
                        "Template describes pods that will be created.",
                    )),
                ],
            )),
        ],
    );
    root_schema(
        "CronJob",
        "CronJob represents a scheduled Job.",
        vec![
            required(object(
                "spec",
                "Specification of the desired behavior of the CronJob.",
                vec![
                    string("concurrencyPolicy", "How to treat concurrent executions."),
                    integer("failedJobsHistoryLimit", "Number of failed jobs to retain."),
                    job_template,
                    string("schedule", "Cron schedule in standard format."),
                    integer(
                        "startingDeadlineSeconds",
                        "Deadline for starting missed jobs.",
                    ),
                    integer(
                        "successfulJobsHistoryLimit",
                        "Number of successful jobs to retain.",
                    ),
                    boolean("suspend", "Whether the CronJob is suspended."),
                    string("timeZone", "IANA time zone for the schedule."),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the CronJob.",
                Vec::new(),
            ),
        ],
    )
}

fn ingress_schema() -> SchemaNode {
    let service_backend = object(
        "service",
        "Service backend for the ingress.",
        vec![
            required(string("name", "Name of the Service.")),
            object(
                "port",
                "Port of the Service.",
                vec![
                    string("name", "Port name."),
                    integer("number", "Port number."),
                ],
            ),
        ],
    );
    root_schema(
        "Ingress",
        "Ingress is a collection of rules that allow inbound connections to reach services.",
        vec![
            required(object(
                "spec",
                "Specification of the desired behavior of the Ingress.",
                vec![
                    object(
                        "defaultBackend",
                        "Default backend for requests matching no rule.",
                        vec![service_backend.clone()],
                    ),
                    string(
                        "ingressClassName",
                        "Name of the IngressClass used by this Ingress.",
                    ),
                    array_of_objects(
                        "rules",
                        "Host rules for routing HTTP traffic.",
                        vec![
                            string("host", "Hostname matched by this rule."),
                            object(
                                "http",
                                "HTTP paths served for the host.",
                                vec![array_of_objects(
                                    "paths",
                                    "Paths mapping to backend services.",
                                    vec![
                                        object(
                                            "backend",
                                            "Backend handling matching requests.",
                                            vec![service_backend],
                                        ),
                                        string("path", "Path matched by this rule."),
                                        string("pathType", "How the path is matched."),
                                    ],
                                )],
                            ),
                        ],
                    ),
                    array_of_objects(
                        "tls",
                        "TLS configuration for the Ingress.",
                        vec![
                            string_array("hosts", "Hosts included in the TLS certificate."),
                            string(
                                "secretName",
                                "Name of the Secret containing the certificate.",
                            ),
                        ],
                    ),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the Ingress.",
                Vec::new(),
            ),
        ],
    )
}

fn network_peer_schema(name: &str) -> SchemaNode {
    object(
        name,
        "Network policy peer selector.",
        vec![
            object(
                "ipBlock",
                "CIDR block matched by this peer.",
                vec![
                    string("cidr", "CIDR notation."),
                    string_array("except", "Excluded CIDRs."),
                ],
            ),
            selector_named("namespaceSelector", "Namespace selector."),
            selector_named("podSelector", "Pod selector."),
        ],
    )
}

fn network_policy_schema() -> SchemaNode {
    let ports = array_of_objects(
        "ports",
        "Ports and protocols matched by this policy rule.",
        vec![
            integer("endPort", "End of a port range."),
            int_or_string("port", "Port number or name."),
            string("protocol", "Transport protocol."),
        ],
    );
    root_schema(
        "NetworkPolicy",
        "NetworkPolicy describes which pods may communicate with each other and other endpoints.",
        vec![required(object(
            "spec",
            "Specification of the desired network policy.",
            vec![
                array_of_objects(
                    "egress",
                    "Rules for outbound traffic from selected pods.",
                    vec![
                        array_of(
                            "ports",
                            "Allowed destination ports.",
                            item_object(
                                "Network policy port.",
                                vec![
                                    integer("endPort", "End of a port range."),
                                    int_or_string("port", "Port number or name."),
                                    string("protocol", "Transport protocol."),
                                ],
                            ),
                        ),
                        array_of("to", "Allowed destination peers.", network_peer_schema("")),
                    ],
                ),
                array_of_objects(
                    "ingress",
                    "Rules for inbound traffic to selected pods.",
                    vec![
                        array_of("from", "Allowed source peers.", network_peer_schema("")),
                        ports,
                    ],
                ),
                required(selector_named(
                    "podSelector",
                    "Pods selected by this network policy.",
                )),
                string_array("policyTypes", "Policy types applied: Ingress, Egress."),
            ],
        ))],
    )
}

fn policy_rule_schema() -> SchemaNode {
    required(object(
        "",
        "PolicyRule holds information describing a set of permissions.",
        vec![
            string_array("apiGroups", "API groups containing the resources."),
            string_array("nonResourceURLs", "Non-resource URLs allowed."),
            string_array("resourceNames", "Resource names allowed."),
            string_array("resources", "Resources allowed."),
            required(string_array("verbs", "Verbs allowed on the resources.")),
        ],
    ))
}

fn role_schema() -> SchemaNode {
    root_schema(
        "Role",
        "Role is a namespaced set of permissions.",
        vec![array_of(
            "rules",
            "Permissions granted by this Role.",
            policy_rule_schema(),
        )],
    )
}

fn cluster_role_schema() -> SchemaNode {
    root_schema(
        "ClusterRole",
        "ClusterRole is a cluster-scoped set of permissions.",
        vec![
            object(
                "aggregationRule",
                "Selectors for aggregating other ClusterRoles.",
                vec![array_of(
                    "clusterRoleSelectors",
                    "Selectors matching aggregated ClusterRoles.",
                    label_selector("ClusterRole selector."),
                )],
            ),
            array_of(
                "rules",
                "Permissions granted by this ClusterRole.",
                policy_rule_schema(),
            ),
        ],
    )
}

fn binding_schema(kind: &str, description: &str) -> SchemaNode {
    root_schema(
        kind,
        description,
        vec![
            required(object(
                "roleRef",
                "Reference to the Role or ClusterRole being bound.",
                vec![
                    required(string("apiGroup", "API group of the referenced role.")),
                    required(string("kind", "Kind of the referenced role.")),
                    required(string("name", "Name of the referenced role.")),
                ],
            )),
            array_of_objects(
                "subjects",
                "Subjects that receive the permissions.",
                vec![
                    string("apiGroup", "API group of the subject."),
                    string("kind", "Kind of the subject."),
                    string("name", "Name of the subject."),
                    string("namespace", "Namespace of the subject."),
                ],
            ),
        ],
    )
}

fn pdb_schema() -> SchemaNode {
    root_schema(
        "PodDisruptionBudget",
        "PodDisruptionBudget limits the number of pods that may be disrupted at once.",
        vec![
            object(
                "spec",
                "Specification of the desired behavior of the PodDisruptionBudget.",
                vec![
                    int_or_string("maxUnavailable", "Maximum number of unavailable pods."),
                    int_or_string("minAvailable", "Minimum number of available pods."),
                    label_selector("Pods selected by this budget."),
                    string(
                        "unhealthyPodEvictionPolicy",
                        "Policy for evicting unhealthy pods.",
                    ),
                ],
            ),
            object(
                "status",
                "Most recently observed status of the PodDisruptionBudget.",
                Vec::new(),
            ),
        ],
    )
}

fn hpa_schema() -> SchemaNode {
    root_schema(
        "HorizontalPodAutoscaler",
        "HorizontalPodAutoscaler automatically scales the number of pods in a workload.",
        vec![
            required(object(
                "spec",
                "Specification of the desired behavior of the HorizontalPodAutoscaler.",
                vec![
                    integer("maxReplicas", "Upper limit for the number of replicas."),
                    array_of(
                        "metrics",
                        "Specifications used to calculate the desired replica count.",
                        item_object(
                            "Metric specification.",
                            vec![string("type", "Metric type.")],
                        ),
                    ),
                    integer("minReplicas", "Lower limit for the number of replicas."),
                    required(object(
                        "scaleTargetRef",
                        "Reference to the scaled workload.",
                        vec![
                            string("apiVersion", "API version of the target."),
                            string("kind", "Kind of the target."),
                            required(string("name", "Name of the target.")),
                        ],
                    )),
                ],
            )),
            object(
                "status",
                "Most recently observed status of the HorizontalPodAutoscaler.",
                Vec::new(),
            ),
        ],
    )
}

fn storage_class_schema() -> SchemaNode {
    root_schema(
        "StorageClass",
        "StorageClass describes a class of storage available for dynamic provisioning.",
        vec![
            boolean(
                "allowVolumeExpansion",
                "Whether volume expansion is allowed.",
            ),
            array_of_objects(
                "allowedTopologies",
                "Topology constraints for provisioned volumes.",
                vec![array_of_objects(
                    "matchLabelExpressions",
                    "Topology label expressions.",
                    vec![
                        string("key", "Topology label key."),
                        string_array("values", "Allowed label values."),
                    ],
                )],
            ),
            string_array("mountOptions", "Mount options for volumes of this class."),
            map("parameters", "Provisioner-specific parameters."),
            required(string(
                "provisioner",
                "Provisioner responsible for volume creation.",
            )),
            string("reclaimPolicy", "Reclaim policy for volumes of this class."),
            string("volumeBindingMode", "Volume binding mode."),
        ],
    )
}

fn core_gvk(kind: &str) -> Gvk {
    Gvk::new("", "v1", kind)
}

fn pod_template_roots() -> [(&'static str, &'static str, &'static str, &'static str); 6] {
    [
        ("", "v1", "Pod", "spec"),
        ("apps", "v1", "Deployment", "spec.template.spec"),
        ("apps", "v1", "StatefulSet", "spec.template.spec"),
        ("apps", "v1", "DaemonSet", "spec.template.spec"),
        ("apps", "v1", "ReplicaSet", "spec.template.spec"),
        ("batch", "v1", "Job", "spec.template.spec"),
    ]
}

fn register_workload_name_refs(registry: &mut SchemaRegistry) {
    let config_map = Gvk::new("", "v1", "ConfigMap");
    let secret = Gvk::new("", "v1", "Secret");
    let service_account = Gvk::new("", "v1", "ServiceAccount");
    let pvc = Gvk::new("", "v1", "PersistentVolumeClaim");
    let relative_refs = [
        ("volumes.configMap.name", config_map.clone()),
        ("volumes.secret.secretName", secret.clone()),
        (
            "volumes.projected.sources.configMap.name",
            config_map.clone(),
        ),
        ("volumes.projected.sources.secret.name", secret.clone()),
        ("volumes.persistentVolumeClaim.claimName", pvc),
        ("containers.envFrom.configMapRef.name", config_map.clone()),
        ("containers.envFrom.secretRef.name", secret.clone()),
        (
            "containers.env.valueFrom.configMapKeyRef.name",
            config_map.clone(),
        ),
        ("containers.env.valueFrom.secretKeyRef.name", secret.clone()),
        ("initContainers.envFrom.configMapRef.name", config_map),
        ("initContainers.envFrom.secretRef.name", secret.clone()),
        ("imagePullSecrets.name", secret),
        ("serviceAccountName", service_account),
    ];
    for (group, version, kind, prefix) in pod_template_roots() {
        let source = Gvk::new(group, version, kind);
        for (relative_path, target) in &relative_refs {
            let field_path = format!("{prefix}.{relative_path}");
            registry.insert_name_ref(
                source.clone(),
                NameRefSpec {
                    field_path,
                    target: target.clone(),
                },
            );
        }
    }
    let cronjob_source = Gvk::new("batch", "v1", "CronJob");
    for (relative_path, target) in &relative_refs {
        let field_path = format!("spec.jobTemplate.spec.template.spec.{relative_path}");
        registry.insert_name_ref(
            cronjob_source.clone(),
            NameRefSpec {
                field_path,
                target: target.clone(),
            },
        );
    }
}

fn register_extra_name_refs(registry: &mut SchemaRegistry) {
    let service = Gvk::new("", "v1", "Service");
    let ingress = Gvk::new("networking.k8s.io", "v1", "Ingress");
    for path in [
        "spec.defaultBackend.service.name",
        "spec.rules.http.paths.backend.service.name",
    ] {
        registry.insert_name_ref(
            ingress.clone(),
            NameRefSpec {
                field_path: path.to_owned(),
                target: service.clone(),
            },
        );
    }
    let rbac = "rbac.authorization.k8s.io";
    let role = Gvk::new(rbac, "v1", "Role");
    let cluster_role = Gvk::new(rbac, "v1", "ClusterRole");
    let service_account = Gvk::new("", "v1", "ServiceAccount");
    registry.insert_name_ref(
        Gvk::new(rbac, "v1", "RoleBinding"),
        NameRefSpec {
            field_path: "roleRef.name".to_owned(),
            target: role,
        },
    );
    registry.insert_name_ref(
        Gvk::new(rbac, "v1", "RoleBinding"),
        NameRefSpec {
            field_path: "subjects.name".to_owned(),
            target: service_account.clone(),
        },
    );
    registry.insert_name_ref(
        Gvk::new(rbac, "v1", "ClusterRoleBinding"),
        NameRefSpec {
            field_path: "roleRef.name".to_owned(),
            target: cluster_role,
        },
    );
    registry.insert_name_ref(
        Gvk::new(rbac, "v1", "ClusterRoleBinding"),
        NameRefSpec {
            field_path: "subjects.name".to_owned(),
            target: service_account,
        },
    );
    registry.insert_name_ref(
        Gvk::new("autoscaling", "v2", "HorizontalPodAutoscaler"),
        NameRefSpec {
            field_path: "spec.scaleTargetRef.name".to_owned(),
            target: Gvk::new("apps", "v1", "Deployment"),
        },
    );
}

/// Builds the offline Kubernetes schema registry.
pub(crate) fn build_builtin() -> SchemaRegistry {
    let mut registry = SchemaRegistry::new();
    let entries = [
        (core_gvk("Pod"), pod_schema()),
        (core_gvk("Service"), service_schema()),
        (core_gvk("ConfigMap"), configmap_schema()),
        (core_gvk("Secret"), secret_schema()),
        (core_gvk("Namespace"), namespace_schema()),
        (core_gvk("ServiceAccount"), service_account_schema()),
        (core_gvk("PersistentVolumeClaim"), pvc_schema()),
        (core_gvk("PersistentVolume"), pv_schema()),
        (core_gvk("Node"), node_schema()),
        (core_gvk("Endpoints"), endpoints_schema()),
        (core_gvk("Event"), event_schema()),
        (Gvk::new("apps", "v1", "Deployment"), deployment_schema()),
        (Gvk::new("apps", "v1", "StatefulSet"), statefulset_schema()),
        (Gvk::new("apps", "v1", "DaemonSet"), daemonset_schema()),
        (Gvk::new("apps", "v1", "ReplicaSet"), replicaset_schema()),
        (Gvk::new("batch", "v1", "Job"), job_schema()),
        (Gvk::new("batch", "v1", "CronJob"), cronjob_schema()),
        (
            Gvk::new("networking.k8s.io", "v1", "Ingress"),
            ingress_schema(),
        ),
        (
            Gvk::new("networking.k8s.io", "v1", "NetworkPolicy"),
            network_policy_schema(),
        ),
        (
            Gvk::new("rbac.authorization.k8s.io", "v1", "Role"),
            role_schema(),
        ),
        (
            Gvk::new("rbac.authorization.k8s.io", "v1", "ClusterRole"),
            cluster_role_schema(),
        ),
        (
            Gvk::new("rbac.authorization.k8s.io", "v1", "RoleBinding"),
            binding_schema(
                "RoleBinding",
                "RoleBinding grants permissions within a namespace.",
            ),
        ),
        (
            Gvk::new("rbac.authorization.k8s.io", "v1", "ClusterRoleBinding"),
            binding_schema(
                "ClusterRoleBinding",
                "ClusterRoleBinding grants cluster-wide permissions.",
            ),
        ),
        (
            Gvk::new("policy", "v1", "PodDisruptionBudget"),
            pdb_schema(),
        ),
        (
            Gvk::new("autoscaling", "v2", "HorizontalPodAutoscaler"),
            hpa_schema(),
        ),
        (
            Gvk::new("storage.k8s.io", "v1", "StorageClass"),
            storage_class_schema(),
        ),
    ];
    for (gvk, root) in entries {
        registry.insert_schema(gvk, root);
    }
    register_workload_name_refs(&mut registry);
    register_extra_name_refs(&mut registry);
    registry
}
