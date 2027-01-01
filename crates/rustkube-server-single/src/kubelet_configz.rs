//! The kubelet endpoint's `/configz` document: the configuration the node's
//! kubelet actually runs with, as upstream's `component-base/configz` body
//! `{"kubeletconfig": <kubelet.config.k8s.io/v1beta1 KubeletConfiguration>}`.
//!
//! Upstream's node e2e suite (`test/e2e_node`) reads it through
//! `/api/v1/nodes/<node>/proxy/configz` before any spec runs
//! (`kubeletconfig.GetCurrentKubeletConfig`): it decodes the v1beta1 object
//! and converts it to the internal type **without defaulting**, so a field
//! left out reads as its zero value (`false`, `0`, `""`, empty). This
//! rendering relies on that:
//!
//! * Only fields backed by a real [`KubeletConfig`] setting (or a fixed
//!   RustKube behaviour) are written, under upstream's JSON names and in
//!   upstream's syntax (Go durations, resource quantities, `<signal>` maps).
//! * Features RustKube's kubelet does not have are left out rather than
//!   given an upstream default, so their zero value says "off": no static
//!   pods (`staticPodPath`), no unauthenticated read-only port
//!   (`readOnlyPort`), no feature gates, no CPU / memory / topology manager,
//!   no node-allocatable cgroup enforcement (`enforceNodeAllocatable`).
//! * A few zero values are written explicitly because upstream's own default
//!   is non-zero and a reader must not assume it: `healthzPort: 0` when the
//!   loopback `/healthz` listener is disabled (or the actual bound loopback
//!   port + `healthzBindAddress: "127.0.0.1"` when enabled) and
//!   `cgroupsPerQOS: false` (pod cgroups sit directly under the runtime's
//!   parent, with no `kubepods/{burstable,besteffort}` tiers).

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::Duration;

use rk_kubelet::KubeletConfig;
use rk_kubelet::eviction::{Threshold, ThresholdValue};
use serde_json::{Map, Value, json};

/// `apiVersion` of the rendered `KubeletConfiguration`.
pub const KUBELET_CONFIG_API_VERSION: &str = "kubelet.config.k8s.io/v1beta1";
/// The `component-base/configz` key the kubelet registers its configuration
/// under (what upstream's `decodeConfigz` reads).
pub const CONFIGZ_KUBELET_KEY: &str = "kubeletconfig";

/// Computes the `address` field published in `/configz`.
///
/// Upstream's `KubeletConfiguration.Address` is shared between `port` and
/// `readOnlyPort`. When `--read-only-port` is opted in, RustKube keeps the
/// unauthenticated read-only listener strictly loopback-only (`127.0.0.1`), so
/// advertising `0.0.0.0` (upstream's default `--address=0.0.0.0`) lets local
/// readers such as `e2e_node` `getNodeSummary` reach
/// `http://0.0.0.0:<readOnlyPort>/stats/summary` via loopback without exposing
/// `:10255` on any network interface.
#[must_use]
pub const fn serving_address(kubelet: &KubeletConfig, node_ip: IpAddr) -> IpAddr {
    if kubelet.read_only_port != 0 {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        node_ip
    }
}

/// The container runtime behind the node's kubelet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigzRuntime<'a> {
    /// `rustkube-rt`: pod cgroups are written on cgroupfs directly
    /// (`cgroupDriver: cgroupfs`); it is not a CRI endpoint
    /// (`containerRuntimeEndpoint: ""`).
    Native,
    /// A CRI v1 runtime on this Unix socket (it owns the cgroup driver
    /// choice, so `cgroupDriver` is left out).
    Cri {
        /// The runtime's socket path.
        socket: &'a Path,
    },
    /// The in-memory fake runtime (no cgroups, no endpoint).
    Fake,
}

/// What the endpoint serving the document knows besides the
/// [`KubeletConfig`].
#[derive(Clone, Copy, Debug)]
pub struct ConfigzServing<'a> {
    /// The address the kubelet endpoint listens on (`address`).
    pub address: IpAddr,
    /// The node's container runtime.
    pub runtime: ConfigzRuntime<'a>,
    /// Whether the endpoint authenticates bearer tokens (ServiceAccount
    /// JWTs) besides client certificates (`authentication.webhook.enabled`).
    pub bearer_tokens: bool,
}

/// The `/configz` body for `kubelet` served as `serving`
/// (`{"kubeletconfig": {…}}`, compact JSON).
#[must_use]
pub fn render(kubelet: &KubeletConfig, serving: &ConfigzServing<'_>) -> Vec<u8> {
    let doc = json!({ CONFIGZ_KUBELET_KEY: kubelet_configuration(kubelet, serving) });
    // A `Value` built from strings, numbers and maps always serializes.
    serde_json::to_vec(&doc).unwrap_or_default()
}

/// The v1beta1 `KubeletConfiguration` object (see the module docs for what
/// is and is not written).
#[must_use]
pub fn kubelet_configuration(kubelet: &KubeletConfig, serving: &ConfigzServing<'_>) -> Value {
    let mut c = Map::new();
    let mut put = |k: &str, v: Value| {
        c.insert(k.to_owned(), v);
    };
    put("kind", json!("KubeletConfiguration"));
    put("apiVersion", json!(KUBELET_CONFIG_API_VERSION));
    put("enableServer", json!(true));
    put(
        "fileCheckFrequency",
        json!(go_duration(kubelet.file_check_frequency)),
    );
    put("seccompDefault", json!(kubelet.seccomp_default));
    put(
        "imageMaximumGCAge",
        json!(go_duration(kubelet.image_maximum_gc_age)),
    );
    put("registerNode", json!(true));
    put("address", json!(serving.address.to_string()));
    put("port", json!(kubelet.kubelet_port));
    put("healthzPort", json!(kubelet.healthz_port));
    if kubelet.healthz_port != 0 {
        put("healthzBindAddress", json!("127.0.0.1"));
    }
    if kubelet.read_only_port != 0 {
        put("readOnlyPort", json!(kubelet.read_only_port));
    }
    let mut x509 = Map::new();
    if let Some(files) = &kubelet.serving_files {
        put("tlsCertFile", json!(path_str(&files.cert)));
        put("tlsPrivateKeyFile", json!(path_str(&files.key)));
        if let Some(ca) = &files.client_ca {
            x509.insert("clientCAFile".to_owned(), json!(path_str(ca)));
        }
    }
    put(
        "authentication",
        json!({
            "x509": x509,
            "webhook": { "enabled": serving.bearer_tokens },
            "anonymous": { "enabled": false },
        }),
    );
    // Every request is authorized as a SubjectAccessReview of
    // `nodes/<subresource>` (in-process on the server's node).
    put("authorization", json!({ "mode": "Webhook", "webhook": {} }));
    put("clusterDomain", json!(kubelet.cluster_domain));
    put("clusterDNS", json!(kubelet.cluster_dns));
    put("resolvConf", json!(path_str(&kubelet.resolv_conf_path)));
    put("podLogsDir", json!(path_str(&kubelet.log_root)));
    if !kubelet.volume_plugin_dir.as_os_str().is_empty() {
        put(
            "volumePluginDir",
            json!(path_str(&kubelet.volume_plugin_dir)),
        );
    }
    if kubelet.enable_system_log_query {
        put("enableSystemLogHandler", json!(true));
        put("enableSystemLogQuery", json!(true));
    }
    if let Some(path) = &kubelet.static_pod_path {
        put("staticPodPath", json!(path_str(path)));
    }
    put(
        "nodeStatusUpdateFrequency",
        json!(go_duration(kubelet.node_status_update_frequency)),
    );
    put(
        "nodeStatusReportFrequency",
        json!(go_duration(kubelet.node_status_report_frequency)),
    );
    put(
        "nodeLeaseDurationSeconds",
        json!(kubelet.node_lease_duration_seconds),
    );
    put("maxPods", json!(kubelet.resources.pods));
    if let Some(cidr) = &kubelet.pod_cidr {
        put("podCIDR", json!(cidr));
    }
    put(
        "singleProcessOOMKill",
        json!(kubelet.single_process_oom_kill),
    );
    if !kubelet.feature_gates.is_empty() {
        put("featureGates", json!(kubelet.feature_gates));
    }
    put("cgroupsPerQOS", json!(false));
    match serving.runtime {
        ConfigzRuntime::Native => {
            put("cgroupDriver", json!("cgroupfs"));
            put("containerRuntimeEndpoint", json!(""));
        }
        ConfigzRuntime::Cri { socket } => {
            put(
                "containerRuntimeEndpoint",
                json!(format!("unix://{}", path_str(socket))),
            );
        }
        ConfigzRuntime::Fake => put("containerRuntimeEndpoint", json!("")),
    }
    if !kubelet.allowed_unsafe_sysctls.is_empty() {
        put(
            "allowedUnsafeSysctls",
            json!(kubelet.allowed_unsafe_sysctls),
        );
    }
    reserved_resources(&mut c, kubelet);
    cpu_manager(&mut c, kubelet);
    eviction(&mut c, &kubelet.eviction);
    node_shutdown(&mut c, &kubelet.node_shutdown);
    Value::Object(c)
}

/// `systemReserved` and `kubeReserved`. A `reservedSystemCPUs` list replaces their
/// CPU quantities ([`cpu_manager`] writes it), so neither is made up from it.
fn reserved_resources(c: &mut Map<String, Value>, kubelet: &KubeletConfig) {
    let mut put = |k: &str, v: Value| {
        c.insert(k.to_owned(), v);
    };
    let mut reserved = Map::new();
    let system_cpu = kubelet
        .resources
        .reserved_cpu_millis
        .saturating_sub(kubelet.kube_reserved_cpu_millis);
    if system_cpu > 0 && kubelet.reserved_system_cpus.is_empty() {
        reserved.insert("cpu".to_owned(), json!(cpu_quantity(system_cpu)));
    }
    let system_memory = kubelet
        .resources
        .reserved_memory_bytes
        .saturating_sub(kubelet.kube_reserved_memory);
    if system_memory > 0 {
        reserved.insert("memory".to_owned(), json!(byte_quantity(system_memory)));
    }
    if !reserved.is_empty() {
        put("systemReserved", Value::Object(reserved));
    }
    let mut kube_reserved = Map::new();
    if kubelet.kube_reserved_cpu_millis > 0 {
        let cpu = cpu_quantity(kubelet.kube_reserved_cpu_millis);
        kube_reserved.insert("cpu".to_owned(), json!(cpu));
    }
    if kubelet.kube_reserved_memory > 0 {
        let memory = byte_quantity(kubelet.kube_reserved_memory);
        kube_reserved.insert("memory".to_owned(), json!(memory));
    }
    if !kube_reserved.is_empty() {
        put("kubeReserved", Value::Object(kube_reserved));
    }
}

/// `cpuManagerPolicy` and what belongs to it.
fn cpu_manager(c: &mut Map<String, Value>, kubelet: &KubeletConfig) {
    let mut put = |k: &str, v: Value| {
        c.insert(k.to_owned(), v);
    };
    let policy = if kubelet.cpu_manager_static {
        "static"
    } else {
        "none"
    };
    put("cpuManagerPolicy", json!(policy));
    put(
        "cpuManagerReconcilePeriod",
        json!(go_duration(kubelet.cpu_manager_reconcile_period)),
    );
    if !kubelet.reserved_system_cpus.is_empty() {
        let cpus = kubelet.reserved_system_cpus.to_string();
        put("reservedSystemCPUs", json!(cpus));
    }
}

/// `eviction*` fields: hard and soft thresholds by signal name, soft grace
/// periods, minimum reclaims, the transition period and the soft-eviction
/// pod grace cap.
fn eviction(c: &mut Map<String, Value>, cfg: &rk_kubelet::eviction::EvictionConfig) {
    let (mut hard, mut soft, mut grace, mut reclaim) =
        (Map::new(), Map::new(), Map::new(), Map::new());
    for t in &cfg.thresholds {
        let Threshold {
            signal,
            value,
            min_reclaim,
            ..
        } = *t;
        let name = signal.name().to_owned();
        if t.is_hard() {
            hard.insert(name.clone(), json!(threshold_value(value)));
        } else {
            soft.insert(name.clone(), json!(threshold_value(value)));
            grace.insert(name.clone(), json!(go_duration(t.grace)));
        }
        if let Some(r) = min_reclaim {
            reclaim.insert(name, json!(threshold_value(r)));
        }
    }
    for (key, map) in [
        ("evictionHard", hard),
        ("evictionSoft", soft),
        ("evictionSoftGracePeriod", grace),
        ("evictionMinimumReclaim", reclaim),
    ] {
        if !map.is_empty() {
            c.insert(key.to_owned(), Value::Object(map));
        }
    }
    c.insert(
        "evictionPressureTransitionPeriod".to_owned(),
        json!(go_duration(cfg.pressure_transition_period)),
    );
    c.insert(
        "evictionMaxPodGracePeriod".to_owned(),
        json!(cfg.max_pod_grace_period),
    );
}

/// Graceful node shutdown (KEP-2000): the two durations, or the priority
/// groups.
fn node_shutdown(c: &mut Map<String, Value>, cfg: &rk_kubelet::node_shutdown::NodeShutdownConfig) {
    c.insert(
        "shutdownGracePeriod".to_owned(),
        json!(go_duration(cfg.grace_period)),
    );
    c.insert(
        "shutdownGracePeriodCriticalPods".to_owned(),
        json!(go_duration(cfg.grace_period_critical_pods)),
    );
    if !cfg.by_pod_priority.is_empty() {
        let groups: Vec<Value> = cfg
            .by_pod_priority
            .iter()
            .map(|g| {
                json!({
                    "priority": g.priority,
                    "shutdownGracePeriodSeconds": g.grace.as_secs(),
                })
            })
            .collect();
        c.insert(
            "shutdownGracePeriodByPodPriority".to_owned(),
            Value::Array(groups),
        );
    }
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// An eviction threshold in the kubelet's flag syntax: a byte / inode / PID
/// quantity, or `<n>%` of capacity.
fn threshold_value(v: ThresholdValue) -> String {
    match v {
        ThresholdValue::Quantity(q) => byte_quantity(q),
        ThresholdValue::Percentage(p) => {
            let mut s = trim_decimal(format!("{:.4}", f64::from(p) * 100.0));
            s.push('%');
            s
        }
    }
}

/// `1.2500` → `1.25`, `10.0000` → `10`.
fn trim_decimal(s: String) -> String {
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    } else {
        s
    }
}

/// CPU millicores as a quantity (`2`, `250m`).
fn cpu_quantity(millis: i64) -> String {
    if millis % 1000 == 0 {
        (millis / 1000).to_string()
    } else {
        format!("{millis}m")
    }
}

/// A count as a quantity, in the largest binary suffix that is exact
/// (`104857600` → `100Mi`; `1000` stays `1000`).
fn byte_quantity(n: i64) -> String {
    const SUFFIXES: [&str; 6] = ["Ei", "Pi", "Ti", "Gi", "Mi", "Ki"];
    if n != 0 {
        for (i, suffix) in SUFFIXES.iter().enumerate() {
            let unit = 1i64 << (10 * (6 - i));
            if n % unit == 0 {
                return format!("{}{suffix}", n / unit);
            }
        }
    }
    n.to_string()
}

/// Go's `time.Duration.String()` (what `metav1.Duration` marshals to):
/// `0s`, `500ms`, `10s`, `1m30s`, `1h0m0s`, `1.5s`.
#[must_use]
pub fn go_duration(d: Duration) -> String {
    let nanos = d.as_nanos();
    if nanos == 0 {
        return "0s".to_owned();
    }
    if nanos < 1_000 {
        return format!("{nanos}ns");
    }
    if nanos < 1_000_000 {
        return format!("{}µs", fraction(nanos, 1_000));
    }
    if nanos < 1_000_000_000 {
        return format!("{}ms", fraction(nanos, 1_000_000));
    }
    let secs = d.as_secs();
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    let s = fraction(
        u128::from(secs % 60) * 1_000_000_000 + u128::from(d.subsec_nanos()),
        1_000_000_000,
    );
    if h > 0 {
        format!("{h}h{m}m{s}s")
    } else if m > 0 {
        format!("{m}m{s}s")
    } else {
        format!("{s}s")
    }
}

/// `value / unit` with the remainder as trailing-zero-trimmed decimals.
fn fraction(value: u128, unit: u128) -> String {
    let (whole, rem) = (value / unit, value % unit);
    if rem == 0 {
        return whole.to_string();
    }
    let width = usize::try_from(unit.ilog10()).unwrap_or(9);
    let frac = format!("{rem:0width$}");
    format!("{whole}.{}", frac.trim_end_matches('0'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_kubelet::eviction::{EvictionConfig, Signal};
    use rk_kubelet::node_shutdown::{NodeShutdownConfig, PriorityGrace};
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    fn serving(runtime: ConfigzRuntime<'_>) -> ConfigzServing<'_> {
        ConfigzServing {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            runtime,
            bearer_tokens: true,
        }
    }

    #[test]
    fn go_durations_match_time_duration_string() {
        for (d, want) in [
            (Duration::ZERO, "0s"),
            (Duration::from_nanos(7), "7ns"),
            (Duration::from_micros(1500), "1.5ms"),
            (Duration::from_millis(500), "500ms"),
            (Duration::from_secs(10), "10s"),
            (Duration::from_millis(1500), "1.5s"),
            (Duration::from_secs(60), "1m0s"),
            (Duration::from_secs(90), "1m30s"),
            (Duration::from_secs(300), "5m0s"),
            (Duration::from_secs(3600), "1h0m0s"),
            (Duration::from_secs(3661), "1h1m1s"),
        ] {
            assert_eq!(go_duration(d), want, "{d:?}");
        }
    }

    #[test]
    fn quantities_use_upstream_syntax() {
        assert_eq!(byte_quantity(100 << 20), "100Mi");
        assert_eq!(byte_quantity(1 << 30), "1Gi");
        assert_eq!(byte_quantity(1000), "1000");
        assert_eq!(byte_quantity(0), "0");
        assert_eq!(cpu_quantity(2000), "2");
        assert_eq!(cpu_quantity(250), "250m");
        assert_eq!(threshold_value(ThresholdValue::Percentage(0.1)), "10%");
        assert_eq!(threshold_value(ThresholdValue::Percentage(0.125)), "12.5%");
        assert_eq!(threshold_value(ThresholdValue::Quantity(500)), "500");
    }

    fn sample_config() -> KubeletConfig {
        let mut k = KubeletConfig::new("node-a");
        k.kubelet_port = 41234;
        k.cluster_dns = vec!["10.43.0.10".into()];
        k.cluster_domain = "cluster.local".into();
        k.resolv_conf_path = PathBuf::from("/etc/resolv.conf");
        k.log_root = PathBuf::from("/var/lib/rustkube/logs");
        k.pod_cidr = Some("10.42.0.0/24".into());
        k.resources.pods = 110;
        k.resources.reserved_cpu_millis = 250;
        k.resources.reserved_memory_bytes = 512 << 20;
        k.allowed_unsafe_sysctls = vec!["net.core.*".into()];
        k.eviction = EvictionConfig::default();
        k.eviction.thresholds.push(Threshold {
            signal: Signal::MemoryAvailable,
            value: ThresholdValue::Quantity(300 << 20),
            grace: Duration::from_secs(90),
            min_reclaim: Some(ThresholdValue::Quantity(50 << 20)),
        });
        k.node_shutdown = NodeShutdownConfig::new(Duration::from_secs(30), Duration::from_secs(10));
        k
    }

    /// `systemReserved` is what was configured: with a CPU list, the whole-CPU
    /// reservation it stands for belongs to neither.
    #[test]
    fn a_reserved_cpu_list_is_not_reported_as_system_reserved_cpu() {
        let mut k = sample_config();
        k.resources.reserved_cpu_millis = 2000;
        k.kube_reserved_memory = 128 << 20;
        k.reserved_system_cpus = rk_kubelet::cpu_manager::CpuSet::parse("0-1").expect("cpus");
        let c = kubelet_configuration(&k, &serving(ConfigzRuntime::Fake));
        assert_eq!(c.get("systemReserved"), Some(&json!({"memory": "384Mi"})));
        assert_eq!(c.get("kubeReserved"), Some(&json!({"memory": "128Mi"})));
        assert_eq!(c.get("reservedSystemCPUs"), Some(&json!("0-1")));
    }

    /// The document is `{"kubeletconfig": {…}}` with upstream field names
    /// and RustKube's real settings; unsupported features are absent, and
    /// the two explicit zeros (`healthzPort`, `cgroupsPerQOS`) are written.
    #[test]
    fn renders_the_kubelet_configuration_upstream_decodes() {
        let k = sample_config();
        let doc: Value =
            serde_json::from_slice(&render(&k, &serving(ConfigzRuntime::Native))).unwrap();
        assert_eq!(
            doc.as_object().map(serde_json::Map::len),
            Some(1),
            "only the kubeletconfig key"
        );
        let c = &doc[CONFIGZ_KUBELET_KEY];
        let want = json!({
            "kind": "KubeletConfiguration",
            "apiVersion": KUBELET_CONFIG_API_VERSION,
            "address": "10.0.0.5",
            "port": 41234,
            "healthzPort": 0,
            "authentication": {"x509": {}, "webhook": {"enabled": true}, "anonymous": {"enabled": false}},
            "authorization": {"mode": "Webhook", "webhook": {}},
            "clusterDNS": ["10.43.0.10"],
            "clusterDomain": "cluster.local",
            "resolvConf": "/etc/resolv.conf",
            "podLogsDir": "/var/lib/rustkube/logs",
            "volumePluginDir": rk_kubelet::config::defaults::VOLUME_PLUGIN_DIR,
            "nodeStatusUpdateFrequency": go_duration(k.node_status_update_frequency),
            "nodeLeaseDurationSeconds": k.node_lease_duration_seconds,
            "fileCheckFrequency": "250ms",
            "seccompDefault": false,
            "imageMaximumGCAge": "0s",
            "singleProcessOOMKill": false,
            "cpuManagerPolicy": "none",
            "cpuManagerReconcilePeriod": "10s",
            "maxPods": 110,
            "podCIDR": "10.42.0.0/24",
            "systemReserved": {"cpu": "250m", "memory": "512Mi"},
            "cgroupsPerQOS": false,
            "cgroupDriver": "cgroupfs",
            "containerRuntimeEndpoint": "",
            "allowedUnsafeSysctls": ["net.core.*"],
            // Upstream's Linux DefaultEvictionHard, plus the soft threshold.
            "evictionHard": {
                "memory.available": "100Mi",
                "nodefs.available": "10%",
                "nodefs.inodesFree": "5%",
                "imagefs.available": "15%",
                "imagefs.inodesFree": "5%",
            },
            "evictionSoft": {"memory.available": "300Mi"},
            "evictionSoftGracePeriod": {"memory.available": "1m30s"},
            "evictionMinimumReclaim": {"memory.available": "50Mi"},
            "evictionPressureTransitionPeriod": "5m0s",
            "evictionMaxPodGracePeriod": 0,
            "shutdownGracePeriod": "30s",
            "shutdownGracePeriodCriticalPods": "10s",
        });
        for (key, value) in want.as_object().into_iter().flatten() {
            assert_eq!(&c[key.as_str()], value, "{key}");
        }
        for absent in [
            "staticPodPath",
            "readOnlyPort",
            "featureGates",
            "memoryManagerPolicy",
            "topologyManagerPolicy",
            "enforceNodeAllocatable",
            "tlsCertFile",
            "shutdownGracePeriodByPodPriority",
        ] {
            assert!(c.get(absent).is_none(), "{absent} must not be invented");
        }
    }

    #[test]
    fn runtime_and_authentication_variants() {
        let k = KubeletConfig::new("node-a");
        let sock = PathBuf::from("/run/containerd/containerd.sock");
        let cri = kubelet_configuration(&k, &serving(ConfigzRuntime::Cri { socket: &sock }));
        assert_eq!(
            cri["containerRuntimeEndpoint"],
            "unix:///run/containerd/containerd.sock"
        );
        assert!(cri.get("cgroupDriver").is_none(), "the CRI runtime owns it");
        let mut s = serving(ConfigzRuntime::Fake);
        s.bearer_tokens = false;
        let fake = kubelet_configuration(&k, &s);
        assert!(fake.get("cgroupDriver").is_none());
        assert_eq!(fake["authentication"]["webhook"]["enabled"], false);
        assert!(fake.get("podCIDR").is_none());
        assert!(fake.get("systemReserved").is_none());

        let mut k = KubeletConfig::new("node-a");
        k.node_shutdown = NodeShutdownConfig {
            grace_period: Duration::ZERO,
            grace_period_critical_pods: Duration::ZERO,
            by_pod_priority: vec![PriorityGrace {
                priority: 100_000,
                grace: Duration::from_secs(20),
            }],
        };
        let c = kubelet_configuration(&k, &serving(ConfigzRuntime::Native));
        assert_eq!(
            c["shutdownGracePeriodByPodPriority"],
            json!([{"priority": 100_000, "shutdownGracePeriodSeconds": 20}])
        );
        assert_eq!(c["shutdownGracePeriod"], "0s");
        assert_eq!(c["healthzPort"], 0);
        assert!(c.get("healthzBindAddress").is_none());

        k.healthz_port = rk_kubelet::config::defaults::HEALTHZ_PORT;
        k.read_only_port = rk_kubelet::config::defaults::READ_ONLY_PORT;
        let with_healthz = kubelet_configuration(&k, &serving(ConfigzRuntime::Native));
        assert_eq!(with_healthz["healthzPort"], 10248);
        assert_eq!(with_healthz["healthzBindAddress"], "127.0.0.1");
        assert_eq!(with_healthz["readOnlyPort"], 10255);
    }

    #[test]
    fn emits_system_log_query_only_when_enabled() {
        for on in [false, true] {
            let mut k = sample_config();
            k.enable_system_log_query = on;
            let c = kubelet_configuration(&k, &serving(ConfigzRuntime::Native));
            for key in ["enableSystemLogHandler", "enableSystemLogQuery"] {
                assert_eq!(c.get(key), on.then_some(&json!(true)), "{key}");
            }
        }
    }

    #[test]
    fn emits_static_pod_path_only_when_configured() {
        let mut k = sample_config();
        k.static_pod_path = Some(PathBuf::from("/etc/kubernetes/manifests"));
        let doc: Value =
            serde_json::from_slice(&render(&k, &serving(ConfigzRuntime::Native))).unwrap();
        assert_eq!(
            doc[CONFIGZ_KUBELET_KEY]["staticPodPath"],
            json!("/etc/kubernetes/manifests")
        );
    }
}
