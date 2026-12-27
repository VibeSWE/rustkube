//! `describe pod`, line for line as upstream's `describePod` prints it.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use kctl_dyndoc::{DynDoc, NodeId, ScratchBuf};
use kctl_table::format_duration_human_signed;

use crate::localtime::{Zone, unix_seconds};
use crate::tabwriter::align;
use crate::util::{
    array_nodes, compact_value, doc_name, doc_namespace, doc_uid, field, field_bool, field_i64,
    field_str, map_pairs, path_node, path_str, quantity_number,
};

const MIRROR_POD_ANNOTATION: &str = "kubernetes.io/config.mirror";
const MAX_ANNOTATION_LEN: usize = 140;

/// The uid that events about `pod` carry. For a static pod that is the kubelet's own uid for it.
pub(crate) fn pod_events_uid(pod: &DynDoc) -> Option<&str> {
    path_str(pod, &["metadata", "annotations", MIRROR_POD_ANNOTATION]).or_else(|| doc_uid(pod))
}

/// Describes a pod. `events` is `None` when they were not asked for.
pub(crate) fn describe_pod(pod: &DynDoc, events: Option<&[DynDoc]>) -> String {
    describe_in_zone(pod, events, Zone::local())
}

fn describe_in_zone(pod: &DynDoc, events: Option<&[DynDoc]>, zone: Zone) -> String {
    let mut out = Printer {
        doc: pod,
        zone,
        text: String::with_capacity(4096),
        nesting: 0,
    };
    out.pod();
    if let Some(events) = events {
        out.events(events);
    }
    align(&out.text)
}

/// How a volume field's value is printed.
#[derive(Clone, Copy)]
enum Show {
    /// The value, or nothing when it is absent.
    Text,
    /// `<none>` when absent.
    OrNone,
    Flag,
    Number,
    /// Go's `[a b]`.
    List,
    /// Go's `map[a:b]`.
    Map,
    /// Values joined with commas.
    Joined,
    /// A reference to a Secret in the same namespace.
    Reference,
}

struct VolumeKind {
    key: &'static str,
    title: &'static str,
    /// Label, field name and format of each line.
    fields: &'static [(&'static str, &'static str, Show)],
}

/// Volume sources in the order upstream looks for them.
const VOLUME_KINDS: &[VolumeKind] = &[
    VolumeKind {
        key: "hostPath",
        title: "HostPath (bare host directory volume)",
        fields: &[
            ("Path:", "path", Show::Text),
            ("HostPathType:", "type", Show::OrNone),
        ],
    },
    VolumeKind {
        key: "emptyDir",
        title: "EmptyDir (a temporary directory that shares a pod's lifetime)",
        fields: &[("Medium:", "medium", Show::Text)],
    },
    VolumeKind {
        key: "gcePersistentDisk",
        title: "GCEPersistentDisk (a Persistent Disk resource in Google Compute Engine)",
        fields: &[
            ("PDName:", "pdName", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("Partition:", "partition", Show::Number),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "awsElasticBlockStore",
        title: "AWSElasticBlockStore (a Persistent Disk resource in AWS)",
        fields: &[
            ("VolumeID:", "volumeID", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("Partition:", "partition", Show::Number),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "gitRepo",
        title: "GitRepo (a volume that is pulled from git when the pod is created)",
        fields: &[
            ("Repository:", "repository", Show::Text),
            ("Revision:", "revision", Show::Text),
        ],
    },
    VolumeKind {
        key: "secret",
        title: "Secret (a volume populated by a Secret)",
        fields: &[
            ("SecretName:", "secretName", Show::Text),
            ("Optional:", "optional", Show::Flag),
        ],
    },
    VolumeKind {
        key: "configMap",
        title: "ConfigMap (a volume populated by a ConfigMap)",
        fields: &[
            ("Name:", "name", Show::Text),
            ("Optional:", "optional", Show::Flag),
        ],
    },
    VolumeKind {
        key: "nfs",
        title: "NFS (an NFS mount that lasts the lifetime of a pod)",
        fields: &[
            ("Server:", "server", Show::Text),
            ("Path:", "path", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "iscsi",
        title: "ISCSI (an ISCSI Disk resource that is attached to a kubelet's host machine and then exposed to the pod)",
        fields: &[
            ("TargetPortal:", "targetPortal", Show::Text),
            ("IQN:", "iqn", Show::Text),
            ("Lun:", "lun", Show::Number),
            // Upstream has no colon here.
            ("ISCSIInterface", "iscsiInterface", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
            ("Portals:", "portals", Show::List),
            ("DiscoveryCHAPAuth:", "chapAuthDiscovery", Show::Flag),
            ("SessionCHAPAuth:", "chapAuthSession", Show::Flag),
            ("SecretRef:", "secretRef", Show::Reference),
            ("InitiatorName:", "initiatorName", Show::OrNone),
        ],
    },
    VolumeKind {
        key: "glusterfs",
        title: "Glusterfs (a Glusterfs mount on the host that shares a pod's lifetime)",
        fields: &[
            ("EndpointsName:", "endpoints", Show::Text),
            ("Path:", "path", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "persistentVolumeClaim",
        title: "PersistentVolumeClaim (a reference to a PersistentVolumeClaim in the same namespace)",
        fields: &[
            ("ClaimName:", "claimName", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "ephemeral",
        title: "EphemeralVolume (an inline specification for a volume that gets created and deleted with the pod)",
        fields: &[],
    },
    VolumeKind {
        key: "rbd",
        title: "RBD (a Rados Block Device mount on the host that shares a pod's lifetime)",
        fields: &[
            ("CephMonitors:", "monitors", Show::List),
            ("RBDImage:", "image", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("RBDPool:", "pool", Show::Text),
            ("RadosUser:", "user", Show::Text),
            ("Keyring:", "keyring", Show::Text),
            ("SecretRef:", "secretRef", Show::Reference),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "quobyte",
        title: "Quobyte (a Quobyte mount on the host that shares a pod's lifetime)",
        fields: &[
            ("Registry:", "registry", Show::Text),
            ("Volume:", "volume", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "downwardAPI",
        title: "DownwardAPI (a volume populated by information about the pod)",
        fields: &[],
    },
    VolumeKind {
        key: "azureDisk",
        title: "AzureDisk (an Azure Data Disk mount on the host and bind mount to the pod)",
        fields: &[
            ("DiskName:", "diskName", Show::Text),
            ("DiskURI:", "diskURI", Show::Text),
            // The space is upstream's.
            ("Kind: ", "kind", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("CachingMode:", "cachingMode", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "vsphereVolume",
        title: "vSphereVolume (a Persistent Disk resource in vSphere)",
        fields: &[
            ("VolumePath:", "volumePath", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("StoragePolicyName:", "storagePolicyName", Show::Text),
        ],
    },
    VolumeKind {
        key: "cinder",
        title: "Cinder (a Persistent Disk resource in OpenStack)",
        fields: &[
            ("VolumeID:", "volumeID", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
            ("SecretRef:", "secretRef", Show::Reference),
        ],
    },
    VolumeKind {
        key: "photonPersistentDisk",
        title: "PhotonPersistentDisk (a Persistent Disk resource in photon platform)",
        fields: &[
            ("PdID:", "pdID", Show::Text),
            ("FSType:", "fsType", Show::Text),
        ],
    },
    VolumeKind {
        key: "portworxVolume",
        title: "PortworxVolume (a Portworx Volume resource)",
        fields: &[("VolumeID:", "volumeID", Show::Text)],
    },
    VolumeKind {
        key: "scaleIO",
        title: "ScaleIO (a persistent volume backed by a block device in ScaleIO)",
        fields: &[
            ("Gateway:", "gateway", Show::Text),
            ("System:", "system", Show::Text),
            ("Protection Domain:", "protectionDomain", Show::Text),
            ("Storage Pool:", "storagePool", Show::Text),
            ("Storage Mode:", "storageMode", Show::Text),
            ("VolumeName:", "volumeName", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "cephfs",
        title: "CephFS (a CephFS mount on the host that shares a pod's lifetime)",
        fields: &[
            ("Monitors:", "monitors", Show::List),
            ("Path:", "path", Show::Text),
            ("User:", "user", Show::Text),
            ("SecretFile:", "secretFile", Show::Text),
            ("SecretRef:", "secretRef", Show::Reference),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "storageos",
        title: "StorageOS (a StorageOS Persistent Disk resource)",
        fields: &[
            ("VolumeName:", "volumeName", Show::Text),
            ("VolumeNamespace:", "volumeNamespace", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "fc",
        title: "FC (a Fibre Channel disk)",
        fields: &[
            ("TargetWWNs:", "targetWWNs", Show::Joined),
            ("LUN:", "lun", Show::OrNone),
            ("FSType:", "fsType", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "azureFile",
        title: "AzureFile (an Azure File Service mount on the host and bind mount to the pod)",
        fields: &[
            ("SecretName:", "secretName", Show::Text),
            ("ShareName:", "shareName", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "flexVolume",
        title: "FlexVolume (a generic volume resource that is provisioned/attached using an exec based plugin)",
        fields: &[
            ("Driver:", "driver", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("SecretRef:", "secretRef", Show::Reference),
            ("ReadOnly:", "readOnly", Show::Flag),
            ("Options:", "options", Show::Map),
        ],
    },
    VolumeKind {
        key: "flocker",
        title: "Flocker (a Flocker volume mounted by the Flocker agent)",
        fields: &[
            ("DatasetName:", "datasetName", Show::Text),
            ("DatasetUUID:", "datasetUUID", Show::Text),
        ],
    },
    VolumeKind {
        key: "projected",
        title: "Projected (a volume that contains injected data from multiple sources)",
        fields: &[],
    },
    VolumeKind {
        key: "csi",
        title: "CSI (a Container Storage Interface (CSI) volume source)",
        fields: &[
            ("Driver:", "driver", Show::Text),
            ("FSType:", "fsType", Show::Text),
            ("ReadOnly:", "readOnly", Show::Flag),
        ],
    },
    VolumeKind {
        key: "image",
        title: "Image (a container image or OCI artifact)",
        fields: &[
            ("Reference:", "reference", Show::Text),
            ("PullPolicy:", "pullPolicy", Show::Text),
        ],
    },
];

/// Collects the tab-separated text that is aligned at the end.
struct Printer<'a> {
    doc: &'a DynDoc,
    zone: Zone,
    text: String,
    /// Levels added to every write, for a description inside another.
    nesting: usize,
}

impl<'a> Printer<'a> {
    /// Appends `text` as is, except for characters that could control a terminal.
    fn push(&mut self, text: &str) {
        if text.contains(['\u{1b}', '\r']) {
            self.text
                .push_str(&text.replace('\u{1b}', "^[").replace('\r', "\\r"));
        } else {
            self.text.push_str(text);
        }
    }

    /// Starts a write at an indentation level. Upstream indents each write, not each line.
    fn indent(&mut self, level: usize) {
        for _ in 0..level + self.nesting {
            self.text.push_str("  ");
        }
    }

    /// Writes `label`, a tab and `value`.
    fn line(&mut self, level: usize, label: &str, value: &str) {
        self.indent(level);
        self.push(label);
        self.text.push('\t');
        self.push(value);
        self.text.push('\n');
    }

    /// Writes a line without a tab.
    fn plain(&mut self, level: usize, text: &str) {
        self.indent(level);
        self.push(text);
        self.text.push('\n');
    }

    fn nodes(&self, parent: NodeId, key: &str) -> Vec<NodeId> {
        field(self.doc, parent, key).map_or_else(Vec::new, |node| array_nodes(self.doc, node))
    }

    fn strings(&self, parent: NodeId, key: &str) -> Vec<&'a str> {
        let doc = self.doc;
        self.nodes(parent, key)
            .into_iter()
            .filter_map(|node| doc.as_str(node))
            .collect()
    }

    fn pairs(&self, node: Option<NodeId>) -> Vec<(String, String)> {
        node.map_or_else(Vec::new, |node| map_pairs(self.doc, node))
    }

    fn str(&self, parent: NodeId, key: &str) -> &'a str {
        field_str(self.doc, parent, key).unwrap_or("")
    }

    fn number(&self, parent: NodeId, key: &str) -> i64 {
        field_i64(self.doc, parent, key).unwrap_or(0)
    }

    fn flag(&self, parent: NodeId, key: &str) -> bool {
        field_bool(self.doc, parent, key).unwrap_or(false)
    }

    fn pod(&mut self) {
        let doc = self.doc;
        let root = doc.root();
        let spec = field(doc, root, "spec").unwrap_or(root);
        let status = field(doc, root, "status").unwrap_or(root);
        self.line(0, "Name:", doc_name(doc).unwrap_or(""));
        self.line(0, "Namespace:", doc_namespace(doc).unwrap_or(""));
        if let Some(priority) = field_i64(doc, spec, "priority") {
            self.line(0, "Priority:", &priority.to_string());
        }
        for (label, key) in [
            ("Priority Class Name:", "priorityClassName"),
            ("Runtime Class Name:", "runtimeClassName"),
            ("Service Account:", "serviceAccountName"),
        ] {
            self.text_unless_empty(label, self.str(spec, key));
        }
        match self.str(spec, "nodeName") {
            "" => self.line(0, "Node:", "<none>"),
            node => {
                let node = format!("{node}/{}", self.str(status, "hostIP"));
                self.line(0, "Node:", &node);
            }
        }
        if let Some(started) = field_str(doc, status, "startTime") {
            let started = self.zone.rfc1123z(Some(started));
            self.line(0, "Start Time:", &started);
        }
        self.labels("Labels:", path_node(doc, &["metadata", "labels"]));
        self.annotations(path_node(doc, &["metadata", "annotations"]));
        self.pod_status(spec, status);
        if let Some(resources) = field(doc, spec, "resources") {
            self.plain(0, "Resources:");
            self.resources(resources, 1);
        }
        for (title, key, statuses) in [
            (
                "Init Containers:",
                "initContainers",
                "initContainerStatuses",
            ),
            ("Containers:", "containers", "containerStatuses"),
            (
                "Ephemeral Containers:",
                "ephemeralContainers",
                "ephemeralContainerStatuses",
            ),
        ] {
            let containers = self.nodes(spec, key);
            if containers.is_empty() {
                if key == "containers" {
                    self.plain(0, "Containers: <none>");
                }
                continue;
            }
            self.plain(0, title);
            let statuses = self.nodes(status, statuses);
            for container in containers {
                self.container(container, &statuses);
            }
        }
        self.conditions(spec, status);
        self.volumes(spec);
        self.line(0, "QoS Class:", self.str(status, "qosClass"));
        self.labels("Node-Selectors:", field(doc, spec, "nodeSelector"));
        self.tolerations(spec);
        self.topology_spread(spec);
        if let Some(group) = field(doc, spec, "schedulingGroup") {
            self.plain(0, "SchedulingGroup:");
            self.line(1, "PodGroupName:", self.str(group, "podGroupName"));
        }
    }

    fn text_unless_empty(&mut self, label: &str, value: &str) {
        if !value.is_empty() {
            self.line(0, label, value);
        }
    }

    /// Everything between the annotations and the containers.
    fn pod_status(&mut self, spec: NodeId, status: NodeId) {
        let doc = self.doc;
        let phase = self.str(status, "phase");
        match path_str(doc, &["metadata", "deletionTimestamp"]) {
            Some(deleted) if !matches!(phase, "Failed" | "Succeeded") => {
                let since = format!("Terminating (lasts {})", time_since(Some(deleted)));
                self.line(0, "Status:", &since);
                let grace = path_node(doc, &["metadata", "deletionGracePeriodSeconds"])
                    .and_then(|node| doc.as_i64(node))
                    .unwrap_or(0);
                self.line(0, "Termination Grace Period:", &format!("{grace}s"));
            }
            _ => self.line(0, "Status:", phase),
        }
        self.text_unless_empty("Reason:", self.str(status, "reason"));
        self.text_unless_empty("Message:", self.str(status, "message"));
        self.seccomp(spec, 0, 0);
        self.line(0, "IP:", self.str(status, "podIP"));
        let addresses = self.nodes(status, "podIPs");
        if addresses.is_empty() {
            self.line(0, "IPs:", "<none>");
        } else {
            self.plain(0, "IPs:");
            for address in addresses {
                self.line(1, "IP:", self.str(address, "ip"));
            }
        }
        let owner = path_node(doc, &["metadata", "ownerReferences"])
            .map_or_else(Vec::new, |owners| array_nodes(doc, owners))
            .into_iter()
            .find(|&owner| self.flag(owner, "controller"));
        if let Some(owner) = owner {
            let owner = format!("{}/{}", self.str(owner, "kind"), self.str(owner, "name"));
            self.line(0, "Controlled By:", &owner);
        }
        self.text_unless_empty("NominatedNodeName:", self.str(status, "nominatedNodeName"));
    }

    fn seccomp(&mut self, parent: NodeId, level: usize, profile_level: usize) {
        let Some(profile) = field(self.doc, parent, "securityContext")
            .and_then(|context| field(self.doc, context, "seccompProfile"))
        else {
            return;
        };
        let kind = self.str(profile, "type");
        self.line(level, "SeccompProfile:", kind);
        if kind == "Localhost" {
            self.line(
                profile_level,
                "LocalhostProfile:",
                self.str(profile, "localhostProfile"),
            );
        }
    }

    /// Writes `key=value` lines beside a title.
    fn labels(&mut self, title: &str, labels: Option<NodeId>) {
        self.indent(0);
        self.text.push_str(title);
        self.text.push('\t');
        let labels = self.pairs(labels);
        if labels.is_empty() {
            self.text.push_str("<none>\n");
        }
        for (index, (key, value)) in labels.iter().enumerate() {
            if index > 0 {
                self.indent(0);
                self.text.push('\t');
            }
            self.plain(0, &format!("{key}={value}"));
        }
    }

    fn annotations(&mut self, annotations: Option<NodeId>) {
        self.indent(0);
        self.text.push_str("Annotations:\t");
        let mut annotations = self.pairs(annotations);
        annotations.retain(|(key, _)| key != kctl_patch::LAST_APPLIED_ANNOTATION);
        if annotations.is_empty() {
            self.text.push_str("<none>\n");
        }
        for (index, (key, value)) in annotations.iter().enumerate() {
            if index > 0 {
                self.indent(0);
                self.text.push('\t');
            }
            let value = value.strip_suffix('\n').unwrap_or(value);
            if key.len() + value.len() + 2 <= MAX_ANNOTATION_LEN && !value.contains('\n') {
                self.plain(0, &format!("{key}: {value}"));
                continue;
            }
            self.plain(0, &format!("{key}:"));
            for line in value.split('\n') {
                let line = shorten(line, MAX_ANNOTATION_LEN - 2);
                self.plain(0, &format!("\t  {line}"));
            }
        }
    }

    fn container(&mut self, container: NodeId, statuses: &[NodeId]) {
        let doc = self.doc;
        let name = self.str(container, "name");
        // The last one wins, as in the map upstream builds.
        let status = statuses
            .iter()
            .rev()
            .copied()
            .find(|&status| self.str(status, "name") == name);
        self.plain(1, &format!("{name}:"));
        if let Some(status) = status {
            self.line(2, "Container ID:", self.str(status, "containerID"));
        }
        self.line(2, "Image:", self.str(container, "image"));
        if let Some(status) = status {
            self.line(2, "Image ID:", self.str(status, "imageID"));
        }
        for (one, many, key) in [
            ("Port:", "Ports:", "containerPort"),
            ("Host Port:", "Host Ports:", "hostPort"),
        ] {
            let ports = self.ports(container, key);
            let label = if ports.contains(',') { many } else { one };
            let ports = if ports.is_empty() { "<none>" } else { &ports };
            self.line(2, label, ports);
        }
        self.seccomp(container, 2, 3);
        for (title, key) in [("Command:", "command"), ("Args:", "args")] {
            let words = self.strings(container, key);
            if !words.is_empty() {
                self.plain(2, title);
                for line in words.iter().flat_map(|word| word.split('\n')) {
                    self.plain(3, line);
                }
            }
        }
        if let Some(status) = status {
            self.container_state("State:", field(doc, status, "state"));
            let last = field(doc, status, "lastState");
            if last.is_some_and(|last| field(doc, last, "terminated").is_some()) {
                self.container_state("Last State:", last);
            }
            let ready = if self.flag(status, "ready") {
                "True"
            } else {
                "False"
            };
            self.line(2, "Ready:", ready);
            let restarts = self.number(status, "restartCount").to_string();
            self.line(2, "Restart Count:", &restarts);
        }
        if let Some(resources) = field(doc, container, "resources") {
            self.resources(resources, 2);
        }
        for (label, key) in [
            ("Liveness:", "livenessProbe"),
            ("Readiness:", "readinessProbe"),
            ("Startup:", "startupProbe"),
        ] {
            if let Some(probe) = field(doc, container, key) {
                let probe = self.probe(probe);
                self.line(2, label, &probe);
            }
        }
        self.environment(container);
        self.mounts(container);
    }

    fn ports(&self, container: NodeId, key: &str) -> String {
        let mut text = String::new();
        for port in self.nodes(container, "ports") {
            if !text.is_empty() {
                text.push_str(", ");
            }
            text.push_str(&self.number(port, key).to_string());
            text.push('/');
            text.push_str(self.str(port, "protocol"));
            let name = self.str(port, "name");
            if !name.is_empty() {
                text.push_str(" (");
                text.push_str(name);
                text.push(')');
            }
        }
        text
    }

    fn container_state(&mut self, label: &str, state: Option<NodeId>) {
        let doc = self.doc;
        let part = |key| state.and_then(|state| field(doc, state, key));
        if let Some(running) = part("running") {
            self.line(2, label, "Running");
            let started = self.zone.rfc1123z(field_str(doc, running, "startedAt"));
            self.line(3, "Started:", &started);
        } else if let (None, Some(done)) = (part("waiting"), part("terminated")) {
            self.line(2, label, "Terminated");
            for (label, key) in [("Reason:", "reason"), ("Message:", "message")] {
                let value = self.str(done, key);
                if !value.is_empty() {
                    self.line(3, label, value);
                }
            }
            self.line(3, "Exit Code:", &self.number(done, "exitCode").to_string());
            let signal = self.number(done, "signal");
            if signal > 0 {
                self.line(3, "Signal:", &signal.to_string());
            }
            for (label, key) in [("Started:", "startedAt"), ("Finished:", "finishedAt")] {
                let time = self.zone.rfc1123z(field_str(doc, done, key));
                self.line(3, label, &time);
            }
        } else {
            self.line(2, label, "Waiting");
            let reason = part("waiting").map_or("", |waiting| self.str(waiting, "reason"));
            if !reason.is_empty() {
                self.line(3, "Reason:", reason);
            }
        }
    }

    fn resources(&mut self, resources: NodeId, level: usize) {
        for (title, key) in [("Limits:", "limits"), ("Requests:", "requests")] {
            let amounts = self.pairs(field(self.doc, resources, key));
            if !amounts.is_empty() {
                self.plain(level, title);
            }
            for (name, amount) in amounts {
                self.line(level + 1, &format!("{name}:"), &amount);
            }
        }
    }

    fn probe(&self, probe: NodeId) -> String {
        let doc = self.doc;
        let port = |node| {
            field(doc, node, "port").map_or_else(|| "0".to_owned(), |port| compact_value(doc, port))
        };
        let action = if let Some(exec) = field(doc, probe, "exec") {
            format!("exec [{}]", self.strings(exec, "command").join(" "))
        } else if let Some(get) = field(doc, probe, "httpGet") {
            let host = self.str(get, "host");
            let host = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            let path = self.str(get, "path");
            let slash = if path.is_empty() || path.starts_with('/') {
                ""
            } else {
                "/"
            };
            format!(
                "http-get {}://{host}:{}{slash}{}",
                self.str(get, "scheme").to_lowercase(),
                port(get),
                escape_url_path(path)
            )
        } else if let Some(tcp) = field(doc, probe, "tcpSocket") {
            format!("tcp-socket {}:{}", self.str(tcp, "host"), port(tcp))
        } else if let Some(grpc) = field(doc, probe, "grpc") {
            format!("grpc <pod>:{} {}", port(grpc), self.str(grpc, "service"))
        } else {
            "unknown".to_owned()
        };
        format!(
            "{action} delay={}s timeout={}s period={}s successThreshold={} failureThreshold={}",
            self.number(probe, "initialDelaySeconds"),
            self.number(probe, "timeoutSeconds"),
            self.number(probe, "periodSeconds"),
            self.number(probe, "successThreshold"),
            self.number(probe, "failureThreshold"),
        )
    }

    fn environment(&mut self, container: NodeId) {
        let doc = self.doc;
        let sources = self.nodes(container, "envFrom");
        if !sources.is_empty() {
            self.plain(2, "Environment Variables from:");
        }
        for source in sources {
            let (from, reference) = match (
                field(doc, source, "configMapRef"),
                field(doc, source, "secretRef"),
            ) {
                (Some(reference), _) => ("ConfigMap", reference),
                (None, Some(reference)) => ("Secret", reference),
                (None, None) => ("", source),
            };
            let prefix = match self.str(source, "prefix") {
                "" => String::new(),
                prefix => format!(" with prefix '{prefix}'"),
            };
            let value = format!(
                "{from}{prefix}\tOptional: {}",
                self.flag(reference, "optional")
            );
            self.line(3, self.str(reference, "name"), &value);
        }

        let variables = self.nodes(container, "env");
        if variables.is_empty() {
            self.line(2, "Environment:", "<none>");
        } else {
            self.plain(2, "Environment:");
        }
        for variable in variables {
            let label = format!("{}:", self.str(variable, "name"));
            let Some(source) = field(doc, variable, "valueFrom") else {
                for (index, line) in self.str(variable, "value").split('\n').enumerate() {
                    self.line(3, if index == 0 { &label } else { "" }, line);
                }
                continue;
            };
            if let Some(value) = self.variable_source(container, source) {
                self.line(3, &label, &value);
            }
        }
    }

    fn variable_source(&self, container: NodeId, source: NodeId) -> Option<String> {
        let doc = self.doc;
        if let Some(reference) = field(doc, source, "fieldRef") {
            let path = self.str(reference, "fieldPath");
            // Upstream's client knows no other pod fields and leaves their values out.
            let value = match path {
                "metadata.name" => doc_name(doc),
                "metadata.namespace" => doc_namespace(doc),
                _ => None,
            };
            return Some(format!(
                "{} ({}:{path})",
                value.unwrap_or(""),
                self.str(reference, "apiVersion")
            ));
        }
        if let Some(reference) = field(doc, source, "resourceFieldRef") {
            let resource = self.str(reference, "resource");
            let value = self.resource_value(container, reference, resource);
            let value = match (value.as_deref(), resource) {
                (Some("0"), "limits.cpu" | "limits.memory") => "node allocatable",
                (value, _) => value.unwrap_or(""),
            };
            return Some(format!("{value} ({resource})"));
        }
        for (key, place) in [
            ("secretKeyRef", "in secret"),
            ("configMapKeyRef", "of config map"),
        ] {
            if let Some(reference) = field(doc, source, key) {
                return Some(format!(
                    "<set to the key '{}' {place} '{}'>\tOptional: {}",
                    self.str(reference, "key"),
                    self.str(reference, "name"),
                    self.flag(reference, "optional"),
                ));
            }
        }
        None
    }

    /// The amount of a container's resource, in units of the reference's divisor, rounded up.
    fn resource_value(
        &self,
        container: NodeId,
        reference: NodeId,
        resource: &str,
    ) -> Option<String> {
        let (group, name) = resource.split_once('.')?;
        let known = matches!(name, "cpu" | "memory" | "ephemeral-storage")
            || name.starts_with("hugepages-");
        if !known || !matches!(group, "limits" | "requests") {
            return None;
        }
        // CPU is counted in thousandths and everything else in whole units, both rounded up.
        let scale = if name == "cpu" { 1000.0 } else { 1.0 };
        let units = |raw: &str| quantity_number(raw).map(|value| round_up(value * scale));
        let amount = field(self.doc, container, "resources")
            .and_then(|resources| field(self.doc, resources, group))
            .and_then(|amounts| field(self.doc, amounts, name))
            .and_then(|amount| units(&compact_value(self.doc, amount)))
            .unwrap_or(0.0);
        let divisor = field(self.doc, reference, "divisor")
            .and_then(|divisor| units(&compact_value(self.doc, divisor)))
            .filter(|divisor| *divisor > 0.0)
            .unwrap_or(scale);
        Some(format!("{:.0}", (amount / divisor).ceil()))
    }

    fn mounts(&mut self, container: NodeId) {
        let mut mounts = self.nodes(container, "volumeMounts");
        if mounts.is_empty() {
            self.line(2, "Mounts:", "<none>");
        } else {
            self.plain(2, "Mounts:");
        }
        let no_mounts = mounts.is_empty();
        mounts.sort_by_key(|&mount| self.str(mount, "mountPath"));
        for mount in mounts {
            let mode = if self.flag(mount, "readOnly") {
                "ro"
            } else {
                "rw"
            };
            let sub_path = match self.str(mount, "subPath") {
                "" => String::new(),
                path => format!(",path={path:?}"),
            };
            let line = format!(
                "{} from {} ({mode}{sub_path})",
                self.str(mount, "mountPath"),
                self.str(mount, "name")
            );
            self.plain(3, &line);
        }
        let mut devices = self.nodes(container, "volumeDevices");
        if devices.is_empty() {
            return;
        }
        // Upstream decides on `<none>` by the mounts here too.
        if no_mounts {
            self.line(2, "Devices:", "<none>");
        } else {
            self.plain(2, "Devices:");
        }
        devices.sort_by_key(|&device| self.str(device, "devicePath"));
        for device in devices {
            let line = format!(
                "{} from {}",
                self.str(device, "devicePath"),
                self.str(device, "name")
            );
            self.plain(3, &line);
        }
    }

    fn conditions(&mut self, spec: NodeId, status: NodeId) {
        let conditions = self.nodes(status, "conditions");
        let gates = self.nodes(spec, "readinessGates");
        if !gates.is_empty() {
            self.text.push_str("Readiness Gates:\n  Type\tStatus\n");
        }
        for gate in gates {
            let kind = self.str(gate, "conditionType");
            let state = conditions
                .iter()
                .find(|&&condition| self.str(condition, "type") == kind)
                .map_or("<none>", |&condition| self.str(condition, "status"));
            self.line(1, &format!("{kind} "), &format!("{state} "));
        }
        if !conditions.is_empty() {
            self.text.push_str("Conditions:\n  Type\tStatus\n");
        }
        for condition in conditions {
            let kind = format!("{} ", self.str(condition, "type"));
            let state = format!("{} ", self.str(condition, "status"));
            self.line(1, &kind, &state);
        }
    }

    fn volumes(&mut self, spec: NodeId) {
        let volumes = self.nodes(spec, "volumes");
        if volumes.is_empty() {
            self.line(0, "Volumes:", "<none>");
            return;
        }
        self.plain(0, "Volumes:");
        for volume in volumes {
            self.plain(1, &format!("{}:", self.str(volume, "name")));
            let found = VOLUME_KINDS
                .iter()
                .find_map(|kind| Some((kind, field(self.doc, volume, kind.key)?)));
            match found {
                Some((kind, source)) => self.volume(kind, source),
                None => self.plain(1, "<unknown>"),
            }
        }
    }

    fn volume(&mut self, kind: &VolumeKind, source: NodeId) {
        let doc = self.doc;
        self.line(2, "Type:", kind.title);
        for &(label, key, show) in kind.fields {
            let value = self.volume_field(source, key, show);
            self.line(2, label, &value);
        }
        match kind.key {
            "emptyDir" => {
                let limit = match self.str(source, "sizeLimit") {
                    "" | "0" => "<unset>",
                    limit => limit,
                };
                self.line(2, "SizeLimit:", limit);
            }
            "ephemeral" => {
                if let Some(template) = field(doc, source, "volumeClaimTemplate") {
                    self.nesting += 2;
                    self.claim_template(template);
                    self.nesting -= 2;
                }
            }
            "downwardAPI" => {
                self.plain(2, "Items:");
                for item in self.nodes(source, "items") {
                    for (reference, key) in
                        [("fieldRef", "fieldPath"), ("resourceFieldRef", "resource")]
                    {
                        if let Some(reference) = field(doc, item, reference) {
                            let line = format!(
                                "{} -> {}",
                                self.str(reference, key),
                                self.str(item, "path")
                            );
                            self.plain(3, &line);
                        }
                    }
                }
            }
            "projected" => {
                for part in self.nodes(source, "sources") {
                    self.projected_source(part);
                }
            }
            "csi" => {
                self.indent(2);
                self.text.push_str("VolumeAttributes:\t");
                let attributes = self.pairs(field(doc, source, "volumeAttributes"));
                if attributes.is_empty() {
                    self.text.push_str("<none>\n");
                }
                for (index, (key, value)) in attributes.iter().enumerate() {
                    if index > 0 {
                        // Two writes at level 2: the empty title and the tab.
                        self.indent(4);
                        self.text.push('\t');
                    }
                    let line = format!("{key}={value}");
                    self.plain(2, &shorten(&line, MAX_ANNOTATION_LEN));
                }
            }
            _ => {}
        }
    }

    fn volume_field(&self, source: NodeId, key: &str, show: Show) -> Cow<'a, str> {
        let doc = self.doc;
        let node = field(doc, source, key);
        match show {
            Show::Text => Cow::Borrowed(self.str(source, key)),
            Show::OrNone => node.map_or(Cow::Borrowed("<none>"), |node| {
                Cow::Owned(compact_value(doc, node))
            }),
            Show::Flag => Cow::Borrowed(if self.flag(source, key) {
                "true"
            } else {
                "false"
            }),
            Show::Number => Cow::Owned(self.number(source, key).to_string()),
            Show::List => Cow::Owned(format!("[{}]", self.strings(source, key).join(" "))),
            Show::Joined => Cow::Owned(self.strings(source, key).join(", ")),
            Show::Map => {
                let pairs: Vec<String> = self
                    .pairs(node)
                    .into_iter()
                    .map(|(key, value)| format!("{key}:{value}"))
                    .collect();
                Cow::Owned(format!("map[{}]", pairs.join(" ")))
            }
            Show::Reference => node.map_or(Cow::Borrowed("nil"), |node| {
                Cow::Owned(format!(
                    "&LocalObjectReference{{Name:{},}}",
                    self.str(node, "name")
                ))
            }),
        }
    }

    fn projected_source(&mut self, part: NodeId) {
        let doc = self.doc;
        let named = |label| {
            move |node: NodeId| {
                (
                    label,
                    field_str(doc, node, "name").unwrap_or(""),
                    field_bool(doc, node, "optional").unwrap_or(false),
                )
            }
        };
        let secret = field(doc, part, "secret").map(named("SecretName:"));
        if secret.is_none() && field(doc, part, "downwardAPI").is_some() {
            self.line(2, "DownwardAPI:", "true");
            return;
        }
        let config = || field(doc, part, "configMap").map(named("ConfigMapName:"));
        if let Some((label, name, optional)) = secret.or_else(config) {
            self.line(2, label, name);
            self.line(2, "Optional:", if optional { "true" } else { "false" });
        } else if let Some(token) = field(doc, part, "serviceAccountToken") {
            let seconds = self.number(token, "expirationSeconds").to_string();
            self.line(2, "TokenExpirationSeconds:", &seconds);
        }
    }

    /// The claim an ephemeral volume is made from. There is no live claim, hence no status.
    fn claim_template(&mut self, template: NodeId) {
        let doc = self.doc;
        let metadata = field(doc, template, "metadata").unwrap_or(template);
        let spec = field(doc, template, "spec").unwrap_or(template);
        let annotations = field(doc, metadata, "annotations");
        let class = annotations
            .and_then(|map| field_str(doc, map, "volume.beta.kubernetes.io/storage-class"))
            .unwrap_or_else(|| self.str(spec, "storageClassName"));
        let volume = self.str(spec, "volumeName");
        self.line(0, "StorageClass:", class);
        self.line(0, "Volume:", volume);
        self.labels("Labels:", field(doc, metadata, "labels"));
        self.annotations(annotations);
        self.line(0, "Capacity:", if volume.is_empty() { "" } else { "0" });
        self.line(0, "Access Modes:", "");
        if let Some(mode) = field_str(doc, spec, "volumeMode") {
            self.line(0, "VolumeMode:", mode);
        }
        if let Some(source) = field(doc, spec, "dataSource") {
            self.plain(0, "DataSource:");
            if let Some(group) = field_str(doc, source, "apiGroup") {
                self.line(1, "APIGroup:", group);
            }
            self.line(1, "Kind:", self.str(source, "kind"));
            self.line(1, "Name:", self.str(source, "name"));
        }
    }

    fn tolerations(&mut self, spec: NodeId) {
        self.text.push_str("Tolerations:\t");
        let mut tolerations = self.nodes(spec, "tolerations");
        if tolerations.is_empty() {
            self.text.push_str("<none>\n");
        }
        tolerations.sort_by_key(|&toleration| self.str(toleration, "key"));
        for (index, toleration) in tolerations.into_iter().enumerate() {
            if index > 0 {
                self.text.push('\t');
            }
            let value = self.str(toleration, "value");
            let mut line = self.str(toleration, "key").to_owned();
            for (separator, part) in [("=", value), (":", self.str(toleration, "effect"))] {
                if !part.is_empty() {
                    line.push_str(separator);
                    line.push_str(part);
                }
            }
            if self.str(toleration, "operator") == "Exists" && value.is_empty() {
                if !line.is_empty() {
                    line.push(' ');
                }
                line.push_str("op=Exists");
            }
            if let Some(seconds) = field_i64(self.doc, toleration, "tolerationSeconds") {
                line.push_str(" for ");
                line.push_str(&seconds.to_string());
                line.push('s');
            }
            self.plain(0, &line);
        }
    }

    fn topology_spread(&mut self, spec: NodeId) {
        let mut constraints = self.nodes(spec, "topologySpreadConstraints");
        constraints.sort_by_key(|&constraint| self.str(constraint, "topologyKey"));
        for (index, constraint) in constraints.into_iter().enumerate() {
            let selector = field(self.doc, constraint, "labelSelector")
                .map(|selector| format!(" for selector {}", self.selector(selector)))
                .unwrap_or_default();
            let value = format!(
                "{}:{} when max skew {} is exceeded{selector}",
                self.str(constraint, "topologyKey"),
                self.str(constraint, "whenUnsatisfiable"),
                self.number(constraint, "maxSkew"),
            );
            let title = if index == 0 {
                "Topology Spread Constraints:"
            } else {
                ""
            };
            self.line(0, title, &value);
        }
    }

    /// Formats a label selector the way it is written on the command line.
    fn selector(&self, selector: NodeId) -> String {
        let mut terms: Vec<(String, String)> = self
            .pairs(field(self.doc, selector, "matchLabels"))
            .into_iter()
            .map(|(key, value)| {
                let term = format!("{key}={value}");
                (key, term)
            })
            .collect();
        for expression in self.nodes(selector, "matchExpressions") {
            let key = self.str(expression, "key");
            let mut values = self.strings(expression, "values");
            values.sort_unstable();
            let values = values.join(",");
            let term = match self.str(expression, "operator") {
                "In" => format!("{key} in ({values})"),
                "NotIn" => format!("{key} notin ({values})"),
                "Exists" => key.to_owned(),
                "DoesNotExist" => format!("!{key}"),
                _ => return "<error>".to_owned(),
            };
            terms.push((key.to_owned(), term));
        }
        if terms.is_empty() {
            return "<none>".to_owned();
        }
        terms.sort_by(|left, right| left.0.cmp(&right.0));
        let terms: Vec<String> = terms.into_iter().map(|(_, term)| term).collect();
        terms.join(",")
    }

    fn events(&mut self, events: &[DynDoc]) {
        if events.is_empty() {
            self.line(0, "Events:", "<none>");
            return;
        }
        self.text
            .push_str("Events:\n  Type\tReason\tAge\tFrom\tMessage\n");
        self.text.push_str("  ----\t------\t----\t----\t-------\n");
        let mut events: Vec<&DynDoc> = events.iter().collect();
        events.sort_by_key(|event| {
            path_str(event, &["lastTimestamp"])
                .and_then(unix_seconds)
                .unwrap_or(i64::MIN)
        });
        for event in events {
            let text = |path: &[&str]| path_str(event, path).unwrap_or("");
            let source = match text(&["source", "component"]) {
                "" => text(&["reportingComponent"]),
                component => component,
            };
            let message = text(&["message"]).trim();
            let message = match text(&["involvedObject", "fieldPath"]) {
                "" => message.to_owned(),
                path => format!("{path}: {message}"),
            };
            let row = format!(
                "{}\t{}\t{source}\t{message}",
                text(&["reason"]),
                event_age(event)
            );
            self.line(1, text(&["type"]), &row);
        }
    }
}

/// How long ago an event happened, and how often when it did so more than once.
fn event_age(event: &DynDoc) -> String {
    let time = |path: &[&str]| time_since(path_str(event, path));
    let number = |path: &[&str]| path_node(event, path).and_then(|node| event.as_i64(node));
    let first = if path_str(event, &["eventTime"]).is_some() {
        time(&["eventTime"])
    } else {
        time(&["firstTimestamp"])
    };
    if path_node(event, &["series"]).is_some_and(|series| event.object(series).is_some()) {
        let count = number(&["series", "count"]).unwrap_or(0);
        let last = time(&["series", "lastObservedTime"]);
        return format!("{last} (x{count} over {first})");
    }
    match number(&["count"]) {
        Some(count) if count > 1 => {
            format!("{} (x{count} over {first})", time(&["lastTimestamp"]))
        }
        _ => first,
    }
}

fn time_since(timestamp: Option<&str>) -> String {
    let Some(then) = timestamp.and_then(unix_seconds) else {
        return "<unknown>".to_owned();
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| i64::try_from(now.as_secs()).ok())
        .unwrap_or(0);
    let mut buffer = ScratchBuf::new();
    format_duration_human_signed(now - then, &mut buffer);
    buffer.as_str().to_owned()
}

/// Cuts text to `max` bytes, moved back to a character boundary, and marks the cut.
fn shorten(text: &str, max: usize) -> Cow<'_, str> {
    if text.len() <= max {
        return Cow::Borrowed(text);
    }
    let end = (0..=max)
        .rev()
        .find(|&end| text.is_char_boundary(end))
        .unwrap_or(0);
    Cow::Owned(format!("{}...", text.get(..end).unwrap_or("")))
}

/// Rounds up, except where floating point put a whole number slightly off.
fn round_up(value: f64) -> f64 {
    let nearest = value.round();
    if (value - nearest).abs() < 1e-6 {
        nearest
    } else {
        value.ceil()
    }
}

/// Percent-encodes a path the way Go's `net/url` does.
fn escape_url_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &byte in path.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            // Writing to a string does not fail.
            if write!(out, "%{byte:02X}").is_err() {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use kctl_dyndoc::{DynDoc, ParseLimits, parse_json};

    use super::{Zone, describe_in_zone, pod_events_uid};

    fn parse(json: &str) -> DynDoc {
        parse_json(json.as_bytes(), ParseLimits::default()).expect("json")
    }

    fn describe(pod: &DynDoc, events: Option<&[DynDoc]>) -> String {
        describe_in_zone(pod, events, Zone::default())
    }

    /// `pod.txt` is what kubectl v1.37.3 printed for `pod.json`, which uses nearly every field.
    #[test]
    fn matches_upstream_output() {
        let pod = parse(include_str!("../../../tests/golden/describe/pod.json"));
        let expected = include_str!("../../../tests/golden/describe/pod.txt");
        for (number, (got, want)) in describe(&pod, None)
            .lines()
            .zip(expected.lines())
            .enumerate()
        {
            assert_eq!(got, want, "line {}", number + 1);
        }
        assert_eq!(describe(&pod, None), expected);
    }

    #[test]
    fn events_are_sorted_counted_and_aligned() {
        let pod = parse(r#"{"metadata":{"name":"p","namespace":"n"}}"#);
        let events = [
            parse(
                r#"{"type":"Warning","reason":"BackOff","message":" late ","count":5,"firstTimestamp":"2000-01-01T00:00:00Z","lastTimestamp":"2001-01-01T00:00:00Z","source":{"component":"kubelet"},"involvedObject":{"fieldPath":"spec.containers{a}"}}"#,
            ),
            parse(
                r#"{"type":"Normal","reason":"Pulled","message":"early","lastTimestamp":null,"firstTimestamp":null,"eventTime":null,"source":{},"reportingComponent":"other"}"#,
            ),
        ];
        let text = describe(&pod, Some(&events));
        let table: Vec<&str> = text.lines().skip_while(|line| *line != "Events:").collect();
        let [_, header, rule, early, late] = table.as_slice() else {
            panic!("unexpected events:\n{text}");
        };
        let column = header.find("From").expect("From");
        assert_eq!(rule.find("----     -------"), Some(column), "{text}");
        assert_eq!(early.find("other"), Some(column));
        assert_eq!(late.find("kubelet"), Some(column));
        assert!(early.contains("<unknown>"), "{early}");
        assert!(late.contains(" (x5 over "), "{late}");
        assert!(late.ends_with("  spec.containers{a}: late"), "{late}");

        assert!(describe(&pod, Some(&[])).ends_with("\nEvents:          <none>\n"));
        assert!(!describe(&pod, None).contains("Events:"));
    }

    #[test]
    fn terminating_and_static_pods() {
        let pod = parse(
            r#"{"metadata":{"name":"p","uid":"own","deletionTimestamp":"2000-01-01T00:00:00Z","deletionGracePeriodSeconds":30,"annotations":{"kubernetes.io/config.mirror":"static"}},"status":{"phase":"Running"}}"#,
        );
        assert_eq!(pod_events_uid(&pod), Some("static"));
        let text = describe(&pod, None);
        assert!(text.contains("Terminating (lasts "), "{text}");
        assert!(text.contains("Termination Grace Period:  30s\n"), "{text}");
    }
}
