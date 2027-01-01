//! Kubelet configuration (the subset of `KubeletConfiguration` Phase 1 honours).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

/// Decode one YAML or JSON kubelet configuration document for typed deserialization.
///
/// # Errors
/// Rejects malformed YAML and streams containing multiple documents.
pub fn configuration_json(raw: &str) -> crate::error::Result<Vec<u8>> {
    let mut docs = crate::static_pod_yaml::yaml_or_json_to_json_docs(raw)?;
    if docs.len() != 1 {
        return Err(crate::error::err(
            crate::error::ErrorKind::Config,
            "expected one kubelet configuration document",
        ));
    }
    Ok(docs.pop().unwrap_or_default())
}

/// Upstream defaults.
pub mod defaults {
    use std::time::Duration;

    /// `nodeStatusUpdateFrequency`.
    pub const NODE_STATUS_UPDATE_FREQUENCY: Duration = Duration::from_secs(10);
    /// `nodeStatusReportFrequency` (unchanged status is still re-posted this often).
    pub const NODE_STATUS_REPORT_FREQUENCY: Duration = Duration::from_secs(300);
    /// `nodeLeaseDurationSeconds`.
    pub const NODE_LEASE_DURATION_SECONDS: i32 = 40;
    /// Lease renew interval = 25% of the lease duration (`10s`).
    pub const NODE_LEASE_RENEW_DIVISOR: u32 = 4;
    /// Kubernetes namespace holding node leases.
    pub const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";
    /// Initial CrashLoopBackOff / ImagePullBackOff delay.
    pub const BACKOFF_INITIAL: Duration = Duration::from_secs(10);
    /// Max CrashLoopBackOff / ImagePullBackOff delay.
    pub const BACKOFF_MAX: Duration = Duration::from_secs(300);
    /// A container that ran this long resets its back-off (`2 * BACKOFF_MAX`).
    pub const BACKOFF_RESET: Duration = Duration::from_secs(600);
    /// Default `terminationGracePeriodSeconds`.
    pub const TERMINATION_GRACE_SECONDS: i64 = 30;
    /// Minimum grace given to each sidecar after the app containers exit.
    pub const MIN_SIDECAR_GRACE: Duration = Duration::from_secs(2);
    /// Pod worker safety resync when nothing else wakes it (starting / unready pods).
    pub const POD_RESYNC: Duration = Duration::from_secs(10);
    /// Steady-state safety resync for healthy, Ready running pods when
    /// event-driven PLEG is active.
    pub const STEADY_POD_RESYNC: Duration = Duration::from_secs(60);
    /// Period of mutable-volume rematerialisation (ConfigMap / Secret /
    /// downwardAPI / projected; upstream `syncFrequency`).
    pub const VOLUME_REFRESH: Duration = Duration::from_secs(60);
    /// First retry delay of a failed pod cleanup (doubles up to [`CLEANUP_RETRY_MAX`]).
    pub const CLEANUP_RETRY_INITIAL: Duration = Duration::from_secs(1);
    /// Max retry delay of a failed pod cleanup (upstream `backOffPeriod`): how
    /// long a pod may outlive a runtime outage.
    pub const CLEANUP_RETRY_MAX: Duration = Duration::from_secs(10);
    /// Max retry delay of the Lease heartbeat after failures.
    pub const LEASE_RETRY_MAX: Duration = Duration::from_secs(7);
    /// Kubelet HTTPS port.
    pub const KUBELET_PORT: i32 = 10250;
    /// Default kubelet loopback HTTP `/healthz` port (upstream `healthzPort`).
    pub const HEALTHZ_PORT: u16 = 10248;
    /// Default kubelet loopback HTTP read-only port (upstream `readOnlyPort`).
    pub const READ_ONLY_PORT: u16 = 10255;
    /// Default FlexVolume plugin directory (upstream `DefaultVolumePluginDir`).
    pub const VOLUME_PLUGIN_DIR: &str = "/usr/libexec/kubernetes/kubelet-plugins/volume/exec";
    /// Max pods.
    pub const MAX_PODS: u32 = 110;
}

/// A node taint applied at registration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TaintSpec {
    /// Key.
    pub key: String,
    /// Value.
    pub value: String,
    /// `NoSchedule` / `PreferNoSchedule` / `NoExecute`.
    pub effect: String,
}

/// Node capacity reported in `status.capacity` (and `allocatable` minus reservations).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeResources {
    /// CPU in millicores.
    pub cpu_millis: i64,
    /// Memory in bytes.
    pub memory_bytes: i64,
    /// Ephemeral storage in bytes.
    pub ephemeral_storage_bytes: i64,
    /// Max pods.
    pub pods: u32,
    /// Reserved CPU millicores (system + kube reserved).
    pub reserved_cpu_millis: i64,
    /// Reserved memory bytes.
    pub reserved_memory_bytes: i64,
}

impl Default for NodeResources {
    fn default() -> Self {
        Self {
            cpu_millis: 2000,
            memory_bytes: 4 << 30,
            ephemeral_storage_bytes: 20 << 30,
            pods: defaults::MAX_PODS,
            reserved_cpu_millis: 0,
            reserved_memory_bytes: 0,
        }
    }
}

/// `status.nodeInfo` facts.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NodeInfoSpec {
    /// `/etc/machine-id`.
    pub machine_id: String,
    /// SMBIOS system UUID.
    pub system_uuid: String,
    /// `/proc/sys/kernel/random/boot_id`.
    pub boot_id: String,
    /// `uname -r`.
    pub kernel_version: String,
    /// `PRETTY_NAME` from `/etc/os-release`.
    pub os_image: String,
    /// `rustkube-rt://<version>`.
    pub container_runtime_version: String,
    /// Kubelet version (e.g. `v1.38.0-rustkube`).
    pub kubelet_version: String,
    /// `amd64` / `arm64`.
    pub architecture: String,
    /// Whether the kubelet runs in a user namespace (Linux only).
    pub running_in_user_namespace: Option<bool>,
}

/// Explicit serving identity. The agent uses its normal CSR flow when absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServingFiles {
    /// PEM certificate chain, leaf first.
    pub cert: PathBuf,
    /// Matching private key.
    pub key: PathBuf,
    /// Optional inbound client CA, independent of API server trust.
    pub client_ca: Option<PathBuf>,
}

/// Kubelet configuration.
#[derive(Clone, Debug)]
pub struct KubeletConfig {
    /// Node name (`spec.nodeName` filter, `kubernetes.io/hostname`).
    pub node_name: String,
    /// Hostname label value (defaults to `node_name`).
    pub hostname: String,
    /// `InternalIP` addresses (first = `status.hostIP`).
    pub internal_ips: Vec<String>,
    /// Extra node labels.
    pub labels: BTreeMap<String, String>,
    /// Startup taints (e.g. the tainted-worker K3s interop milestone).
    pub taints: Vec<TaintSpec>,
    /// Mandatory node taints reconciled on BOTH node creation and adoption of
    /// an existing Node object (e.g. `rustkube.io/native-macos=true:NoSchedule`).
    pub required_taints: Vec<TaintSpec>,
    /// Capacity.
    pub resources: NodeResources,
    /// `status.nodeInfo`.
    pub node_info: NodeInfoSpec,
    /// Kubelet HTTPS port (`daemonEndpoints`).
    pub kubelet_port: i32,
    /// Loopback-only (`127.0.0.1`) HTTP `/healthz` port (`0` disables).
    pub healthz_port: u16,
    /// Loopback-only (`127.0.0.1`) restricted HTTP read-only port (`0` disables).
    pub read_only_port: u16,
    /// Root dir (`/var/lib/rustkube/kubelet`): pod volume dirs live under `pods/<uid>`.
    pub root_dir: PathBuf,
    /// CRI log root (`/var/log/pods`).
    pub log_root: PathBuf,
    /// Legacy container-log symlink directory (`/var/log/containers` or
    /// `<parent>/containers`). `None` disables legacy symlink creation (the
    /// default for hermetic unit tests that only set [`Self::log_root`]);
    /// production servers and agents populate both via [`Self::set_log_layout`].
    pub container_logs_dir: Option<PathBuf>,
    /// `nodeStatusUpdateFrequency`.
    pub node_status_update_frequency: Duration,
    /// `nodeStatusReportFrequency`.
    pub node_status_report_frequency: Duration,
    /// `nodeLeaseDurationSeconds`.
    pub node_lease_duration_seconds: i32,
    /// Lease renew interval.
    pub lease_renew_interval: Duration,
    /// Initial back-off.
    pub backoff_initial: Duration,
    /// Max back-off.
    pub backoff_max: Duration,
    /// Run-time after which back-off resets.
    pub backoff_reset: Duration,
    /// Pod worker safety resync.
    pub pod_resync: Duration,
    /// Delete pods from the API once terminated if `deletionTimestamp` is set.
    pub delete_terminated_pods: bool,
    /// Mutable-volume rematerialisation period ([`defaults::VOLUME_REFRESH`]).
    pub volume_refresh_interval: Duration,
    /// `spec.podCIDR` written at registration (a joined `rustkube agent`
    /// owns its pod range; `None` leaves allocation to the control plane).
    pub pod_cidr: Option<String>,
    /// Routed secondary subnet for this node.
    pub secondary_pod_cidr: Option<String>,
    /// Cluster DNS server IPs injected into `ClusterFirst` pod `/etc/resolv.conf`
    /// (empty disables automatic `/etc/resolv.conf` generation in hermetic tests).
    pub cluster_dns: Vec<String>,
    /// Cluster DNS domain suffix (default `"cluster.local"`).
    pub cluster_domain: String,
    /// Node upstream `resolv.conf` path for `dnsPolicy: Default` pods.
    pub resolv_conf_path: PathBuf,
    /// `default/kubernetes` Service ClusterIP injected as `KUBERNETES_SERVICE_HOST`
    /// (when set together with [`Self::kubernetes_service_port`]).
    pub kubernetes_service_host: Option<String>,
    /// `default/kubernetes` Service port injected as `KUBERNETES_SERVICE_PORT` (typically `443`).
    pub kubernetes_service_port: Option<u16>,
    /// Store of the kubelet checkpoints (resource allocations, user
    /// namespace ranges). `None` = a private in-memory store: nothing
    /// survives a restart (tests, `--fake-runtime`).
    pub checkpoints: Option<std::sync::Arc<crate::checkpoint::CheckpointDir>>,
    /// Device plugins (F-300): plugin-served extended resources are
    /// allocated at admission and their device nodes, mounts and envs given
    /// to the containers. The service runs while the runtime can create
    /// device nodes ([`crate::devices::PluginSwitch`]). `None` = no device
    /// plugin support.
    pub device_plugins: Option<crate::devices::DevicePluginsHandle>,
    /// DRA kubelet plugins discovered via `plugins_registry` (KEP-4381).
    /// `None` disables DRA claim preparation on this kubelet.
    pub dra_plugins: Option<crate::DraPluginRegistry>,
    /// Override CDI spec search directories (`None` uses `/etc/cdi`, `/var/run/cdi`).
    pub cdi_spec_dirs: Option<Vec<PathBuf>>,
    /// UDS path for the kubelet `PodResourcesLister` gRPC endpoint
    /// (`<root_dir>/pod-resources/kubelet.sock`). `None` disables the listener.
    pub pod_resources_socket: Option<PathBuf>,
    /// Node-pressure eviction thresholds and timing.
    pub eviction: crate::eviction::EvictionConfig,
    /// `--allowed-unsafe-sysctls`: patterns (exact names, or prefixes ending
    /// in `*`) of **namespaced** sysctls pods may set beyond
    /// [`crate::sysctl::SAFE_SYSCTLS`] (default: none).
    pub allowed_unsafe_sysctls: Vec<String>,
    /// Graceful node shutdown (KEP-2000; default off, as upstream). Armed
    /// by [`crate::Kubelet::start_node_shutdown`].
    pub node_shutdown: crate::node_shutdown::NodeShutdownConfig,
    /// Whether the host runs `AppArmor` for admission (F-286). `None` (the
    /// default) detects it once when the kubelet is built
    /// ([`crate::apparmor::host_enabled`]), as upstream does at start.
    pub apparmor_enabled: Option<bool>,
    /// Upstream `seccompDefault` (GA): when `true`, non-privileged containers
    /// without an explicit pod/container `seccompProfile` default to
    /// `RuntimeDefault` instead of `Unconfined`.
    pub seccomp_default: bool,
    /// Opt out of cgroup-wide OOM kills on Linux.
    pub single_process_oom_kill: bool,
    /// Portion of reserved memory attributed to kubeReserved.
    pub kube_reserved_memory: i64,
    /// Portion of reserved CPU (millicores) attributed to kubeReserved.
    pub kube_reserved_cpu_millis: i64,
    /// File-backed kubelet HTTPS identity.
    pub serving_files: Option<ServingFiles>,
    /// `imageMaximumGCAge`: collect an image no pod used for longer than
    /// this (zero, the default: only under disk pressure).
    pub image_maximum_gc_age: Duration,
    /// `cpuManagerPolicy: static` ([`crate::cpu_manager`]; off by default).
    pub cpu_manager_static: bool,
    /// `cpuManagerReconcilePeriod`.
    pub cpu_manager_reconcile_period: Duration,
    /// `reservedSystemCPUs`: never exclusive, and exactly the CPU reservation
    /// when set.
    pub reserved_system_cpus: crate::cpu_manager::CpuSet,
    /// CPU topology override (tests; `None` reads the host's).
    pub cpu_topology: Option<crate::cpu_manager::Topology>,
    /// `featureGates` this kubelet was configured with (`/configz`).
    pub feature_gates: BTreeMap<String, bool>,
    /// Fallback interval for scanning static pod manifests.
    pub file_check_frequency: Duration,
    /// Optional static pod manifest directory or file (`--pod-manifest-path` /
    /// `KubeletConfiguration.staticPodPath`). `None` disables static pod
    /// ingestion (and omits `staticPodPath` from `/configz`).
    pub static_pod_path: Option<PathBuf>,
    /// FlexVolume plugin directory (`--volume-plugin-dir` /
    /// `KubeletConfiguration.volumePluginDir`, defaulting to
    /// [`defaults::VOLUME_PLUGIN_DIR`]).
    pub volume_plugin_dir: PathBuf,
    /// Serve node log queries on the kubelet's `/logs/`
    /// (`KubeletConfiguration.enableSystemLogQuery`; off by default, as upstream).
    pub enable_system_log_query: bool,
    /// Advertise `"linux"` as `kubernetes.io/os` and `nodeInfo.operatingSystem`
    /// (used strictly for macOS Apple Silicon VM-backed Linux CRI workers).
    pub vm_linux_os: bool,
}

impl KubeletConfig {
    /// Defaults for `node_name`.
    #[must_use]
    pub fn new(node_name: impl Into<String>) -> Self {
        let node_name = node_name.into();
        let lease_secs = u64::try_from(defaults::NODE_LEASE_DURATION_SECONDS).unwrap_or(40);
        Self {
            hostname: node_name.clone(),
            node_name,
            internal_ips: Vec::new(),
            labels: BTreeMap::new(),
            taints: Vec::new(),
            required_taints: Vec::new(),
            resources: NodeResources::default(),
            node_info: NodeInfoSpec {
                kernel_version: detect_kernel_version(),
                os_image: detect_os_image(),
                kubelet_version: default_kubelet_version(),
                container_runtime_version: "rustkube-rt://0.0.1".to_owned(),
                architecture: host_arch().to_owned(),
                running_in_user_namespace: crate::host_probe::running_in_user_namespace(),
                ..NodeInfoSpec::default()
            },
            kubelet_port: defaults::KUBELET_PORT,
            healthz_port: 0,
            read_only_port: 0,
            root_dir: PathBuf::from("/var/lib/rustkube/kubelet"),
            log_root: PathBuf::from(crate::log_layout::DEFAULT_POD_LOGS_DIR),
            container_logs_dir: None,
            node_status_update_frequency: defaults::NODE_STATUS_UPDATE_FREQUENCY,
            node_status_report_frequency: defaults::NODE_STATUS_REPORT_FREQUENCY,
            node_lease_duration_seconds: defaults::NODE_LEASE_DURATION_SECONDS,
            lease_renew_interval: Duration::from_secs(lease_secs)
                / defaults::NODE_LEASE_RENEW_DIVISOR,
            backoff_initial: defaults::BACKOFF_INITIAL,
            backoff_max: defaults::BACKOFF_MAX,
            backoff_reset: defaults::BACKOFF_RESET,
            pod_resync: defaults::POD_RESYNC,
            delete_terminated_pods: true,
            volume_refresh_interval: defaults::VOLUME_REFRESH,
            pod_cidr: None,
            secondary_pod_cidr: None,
            cluster_dns: Vec::new(),
            cluster_domain: "cluster.local".to_owned(),
            resolv_conf_path: PathBuf::from("/etc/resolv.conf"),
            kubernetes_service_host: None,
            kubernetes_service_port: None,
            checkpoints: None,
            device_plugins: None,
            dra_plugins: None,
            cdi_spec_dirs: None,
            pod_resources_socket: None,
            eviction: crate::eviction::EvictionConfig::default(),
            node_shutdown: crate::node_shutdown::NodeShutdownConfig::default(),
            allowed_unsafe_sysctls: Vec::new(),
            apparmor_enabled: None,
            seccomp_default: false,
            single_process_oom_kill: false,
            kube_reserved_memory: 0,
            kube_reserved_cpu_millis: 0,
            serving_files: None,
            image_maximum_gc_age: Duration::ZERO,
            cpu_manager_static: false,
            cpu_manager_reconcile_period: Duration::from_secs(10),
            reserved_system_cpus: crate::cpu_manager::CpuSet::default(),
            cpu_topology: None,
            feature_gates: BTreeMap::new(),
            file_check_frequency: Duration::from_millis(250),
            static_pod_path: None,
            volume_plugin_dir: PathBuf::from(defaults::VOLUME_PLUGIN_DIR),
            enable_system_log_query: false,
            vm_linux_os: false,
        }
    }

    /// Advertised `kubernetes.io/os` / `nodeInfo.operatingSystem`.
    #[must_use]
    pub fn effective_node_os(&self) -> &'static str {
        if self.vm_linux_os {
            "linux"
        } else {
            crate::node::NODE_OS
        }
    }

    /// Reconciles [`Self::required_taints`] onto `node.spec.taints`, returning
    /// `true` if any required taint was added (so callers persist the update).
    pub(crate) fn reconcile_required_taints(&self, node: &mut rk_api_core::Node) -> bool {
        if self.required_taints.is_empty() {
            return false;
        }
        let taints = &mut node.spec.taints;
        let mut changed = false;
        for req in &self.required_taints {
            let exists = taints
                .iter()
                .any(|t| t.key == req.key && t.value == req.value && t.effect == req.effect);
            if !exists {
                taints.push(rk_api_core::Taint {
                    key: req.key.clone(),
                    value: req.value.clone(),
                    effect: req.effect.clone(),
                    time_added: None,
                });
                changed = true;
            }
        }
        changed
    }

    /// Operation label for node adoption updates, guiding operators when
    /// `NodeRestriction` prevents a node from self-adding required taints.
    #[must_use]
    pub(crate) const fn adopt_update_op(taints_changed: bool) -> &'static str {
        if taints_changed {
            "update node labels/required taints (pre-taint or recreate Node if NodeRestriction blocks taint updates)"
        } else {
            "update node labels"
        }
    }

    /// `status.hostIP` (first internal IP, or empty).
    #[must_use]
    pub fn host_ip(&self) -> &str {
        self.internal_ips.first().map_or("", String::as_str)
    }

    /// Applies a unified [`crate::log_layout::LogLayout`] to both
    /// [`Self::log_root`] (`pod_logs_dir`) and [`Self::container_logs_dir`].
    pub fn set_log_layout(&mut self, layout: &crate::log_layout::LogLayout) {
        self.log_root.clone_from(&layout.pod_logs_dir);
        self.container_logs_dir = Some(layout.container_logs_dir.clone());
    }

    /// Resolved [`crate::log_layout::LogLayout`] when [`Self::container_logs_dir`]
    /// is configured and both paths form a valid distinct layout.
    #[must_use]
    pub fn log_layout(&self) -> Option<crate::log_layout::LogLayout> {
        let ctr = self.container_logs_dir.as_ref()?;
        crate::log_layout::LogLayout::new(&self.log_root, ctr)
    }
}

/// Default kubelet version matching the served Kubernetes API version
/// (`<KUBERNETES_VERSION>-rustkube`, e.g. `v1.38.0-rustkube`).
#[must_use]
pub fn default_kubelet_version() -> String {
    format!("{}-rustkube", rk_api_meta::generated::KUBERNETES_VERSION)
}

/// Parses a kernel release string (from `/proc/sys/kernel/osrelease`).
#[must_use]
pub fn parse_kernel_release(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Detects the host kernel release (Linux `/proc/sys/kernel/osrelease`),
/// returning an empty string only if unreadable.
#[must_use]
pub fn detect_kernel_version() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            if let Some(ver) = parse_kernel_release(&raw) {
                return crate::host_probe::sanitize_node_info_field(&ver);
            }
        }
        String::new()
    }
    #[cfg(not(target_os = "linux"))]
    {
        crate::host_probe::detect_kernel_version_portable()
    }
}

/// Unquotes a single `os-release(5)` value (double- or single-quoted, with
/// standard `\"`, `\\`, `\$`, `` \` `` unescaping inside double quotes).
fn unquote_os_release_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return inner.to_owned();
    }
    trimmed.to_owned()
}

/// Parses `PRETTY_NAME` (falling back to `NAME`) from `/etc/os-release`
/// contents per `os-release(5)`.
#[must_use]
pub fn parse_os_release_pretty_name(contents: &str) -> Option<String> {
    let mut name_fallback = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key == "PRETTY_NAME" {
            let parsed = unquote_os_release_value(val);
            if !parsed.is_empty() {
                return Some(parsed);
            }
        } else if key == "NAME" && name_fallback.is_none() {
            let parsed = unquote_os_release_value(val);
            if !parsed.is_empty() {
                name_fallback = Some(parsed);
            }
        }
    }
    name_fallback
}

/// Detects the host OS image name from `/etc/os-release` (falling back to
/// `/usr/lib/os-release`), returning an empty string only if unreadable.
#[must_use]
pub fn detect_os_image() -> String {
    #[cfg(target_os = "linux")]
    {
        for path in ["/etc/os-release", "/usr/lib/os-release"] {
            if let Ok(contents) = std::fs::read_to_string(path) {
                if let Some(pretty) = parse_os_release_pretty_name(&contents) {
                    return crate::host_probe::sanitize_node_info_field(&pretty);
                }
            }
        }
        String::new()
    }
    #[cfg(not(target_os = "linux"))]
    {
        crate::host_probe::detect_os_image_portable()
    }
}

/// `kubernetes.io/arch` value of this build.
#[must_use]
pub const fn host_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "amd64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "arm") {
        "arm"
    } else if cfg!(target_arch = "riscv64") {
        "riscv64"
    } else {
        "unknown"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_kubelet_version_matches_served_kubernetes_version() {
        assert_eq!(default_kubelet_version(), "v1.38.0-rustkube");
        let cfg = KubeletConfig::new("node-test");
        assert_eq!(cfg.node_info.kubelet_version, "v1.38.0-rustkube");
        #[cfg(target_os = "linux")]
        {
            assert!(
                !cfg.node_info.kernel_version.is_empty()
                    && cfg.node_info.kernel_version != "<unknown>",
                "expected real kernel_version on Linux, got {:?}",
                cfg.node_info.kernel_version
            );
            assert!(
                !cfg.node_info.os_image.is_empty() && cfg.node_info.os_image != "<unknown>",
                "expected real os_image on Linux, got {:?}",
                cfg.node_info.os_image
            );
        }
    }

    #[test]
    fn parse_kernel_release_trims_and_rejects_empty() {
        assert_eq!(
            parse_kernel_release("7.0.0-44-generic\n"),
            Some("7.0.0-44-generic".to_owned())
        );
        assert_eq!(parse_kernel_release("   \n"), None);
    }

    #[test]
    fn parse_os_release_pretty_name_handles_quotes_escapes_and_fallback() {
        let ubuntu = "\
# comment
NAME=\"Ubuntu\"
PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"
";
        assert_eq!(
            parse_os_release_pretty_name(ubuntu),
            Some("Ubuntu 24.04.1 LTS".to_owned())
        );

        let escaped = "PRETTY_NAME=\"Arch \\\"Linux\\\" \\\\ Test\"\n";
        assert_eq!(
            parse_os_release_pretty_name(escaped),
            Some("Arch \"Linux\" \\ Test".to_owned())
        );

        let single_quoted = "PRETTY_NAME='Debian GNU/Linux 12'\n";
        assert_eq!(
            parse_os_release_pretty_name(single_quoted),
            Some("Debian GNU/Linux 12".to_owned())
        );

        let name_only = "NAME=Alpine Linux\n";
        assert_eq!(
            parse_os_release_pretty_name(name_only),
            Some("Alpine Linux".to_owned())
        );

        assert_eq!(parse_os_release_pretty_name("# empty\n\n"), None);
    }

    #[test]
    fn reconcile_required_taints_adds_missing_taint_idempotently() {
        let mut cfg = KubeletConfig::new("mac-native-1");
        cfg.required_taints.push(TaintSpec {
            key: "rustkube.io/native-macos".to_owned(),
            value: "true".to_owned(),
            effect: "NoSchedule".to_owned(),
        });
        let mut node = rk_api_core::Node::default();
        assert!(cfg.reconcile_required_taints(&mut node));
        assert_eq!(node.spec.taints.len(), 1);
        assert!(!cfg.reconcile_required_taints(&mut node));
        assert_eq!(node.spec.taints.len(), 1);
    }
}
