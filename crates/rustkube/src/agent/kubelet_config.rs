//! `--kubelet-config`: the fields of an upstream `KubeletConfiguration` file
//! this kubelet acts on.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rk_kubelet::KubeletConfig;
use rk_kubelet::config::ServingFiles;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    tls_cert_file: Option<PathBuf>,
    tls_private_key_file: Option<PathBuf>,
    authentication: Option<Authentication>,
    api_version: String,
    kind: String,
    file_check_frequency: Option<String>,
    seccomp_default: Option<bool>,
    #[serde(rename = "singleProcessOOMKill")]
    single_process_oom_kill: Option<bool>,
    kube_reserved: Option<BTreeMap<String, String>>,
    system_reserved: Option<BTreeMap<String, String>>,
    #[serde(rename = "imageMinimumGCAge")]
    image_minimum_gc_age: Option<String>,
    #[serde(rename = "imageMaximumGCAge")]
    image_maximum_gc_age: Option<String>,
    #[serde(default)]
    feature_gates: BTreeMap<String, bool>,
    #[serde(default)]
    cpu_manager_policy: String,
    #[serde(default)]
    cpu_manager_policy_options: BTreeMap<String, String>,
    cpu_manager_reconcile_period: Option<String>,
    #[serde(default, rename = "reservedSystemCPUs")]
    reserved_system_cpus: String,
    #[serde(default)]
    topology_manager_policy: String,
}

#[derive(serde::Deserialize)]
struct Authentication {
    x509: Option<X509>,
}
#[derive(serde::Deserialize)]
struct X509 {
    #[serde(rename = "clientCAFile")]
    client_ca_file: Option<PathBuf>,
}

/// The TLS files the kubelet serves with; `None`: its own certificate.
fn serving_files(
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    authentication: Option<Authentication>,
) -> Result<Option<ServingFiles>, String> {
    let nonempty = |p: &PathBuf| !p.as_os_str().is_empty();
    let client_ca = authentication
        .and_then(|a| a.x509)
        .and_then(|x| x.client_ca_file)
        .filter(nonempty);
    let ca_ok = client_ca.as_ref().is_none_or(|p| p.is_absolute());
    match (cert.filter(nonempty), key.filter(nonempty)) {
        (Some(cert), Some(key)) if cert.is_absolute() && key.is_absolute() && ca_ok => {
            Ok(Some(ServingFiles {
                cert,
                key,
                client_ca,
            }))
        }
        (None, None) if client_ca.is_none() => Ok(None),
        _ => Err(
            "file TLS requires absolute tlsCertFile and tlsPrivateKeyFile paths and an optional \
             absolute clientCAFile"
                .into(),
        ),
    }
}

/// [`apply`]s the file at `path` (`--kubelet-config`), if any, and logs the fields it sets
/// that this kubelet does not read.
pub(super) fn load(cfg: &mut KubeletConfig, path: Option<&Path>) -> Result<(), super::AgentError> {
    use rustkube_server_single::log;
    let Some(path) = path else {
        return Ok(());
    };
    let raw = std::fs::read_to_string(path)
        .map_err(|e| super::agent_err(format!("--kubelet-config {}: {e}", path.display())))?;
    let ignored = apply(cfg, &raw).map_err(super::agent_err)?;
    if !ignored.is_empty() {
        let (path, fields) = (path.display().to_string(), ignored.join(","));
        log::warn(
            "agent",
            "kubelet_config_fields_ignored",
            format!(
                "path={} fields={}",
                log::quote_value(&path),
                log::quote_value(&fields)
            ),
        );
    }
    Ok(())
}

/// Applies the `KubeletConfiguration` document `raw` to `cfg`. Returns the fields it
/// sets that this kubelet does not read, for the caller to report.
fn apply(cfg: &mut KubeletConfig, raw: &str) -> Result<Vec<String>, String> {
    let json = rk_kubelet::config::configuration_json(raw).map_err(|e| e.to_string())?;
    let settings: Settings = serde_json::from_slice(&json).map_err(|e| e.to_string())?;
    let doc = serde_json::from_slice(&json).map_err(|e| e.to_string())?;
    let unsupported = unsupported_fields(&doc);
    if settings.api_version != "kubelet.config.k8s.io/v1beta1"
        || settings.kind != "KubeletConfiguration"
    {
        return Err("expected a v1beta1 KubeletConfiguration".into());
    }
    let duration = |name: &str, value: &str| {
        rk_api_meta::Duration::parse(value)
            .ok()
            .and_then(|d| d.to_std())
            .ok_or_else(|| format!("invalid {name}"))
    };
    if let Some(value) = &settings.file_check_frequency {
        cfg.file_check_frequency = duration("fileCheckFrequency", value)?;
        if cfg.file_check_frequency.is_zero() {
            return Err("invalid fileCheckFrequency".into());
        }
    }
    cfg.image_maximum_gc_age = match &settings.image_maximum_gc_age {
        Some(value) => duration("imageMaximumGCAge", value)?,
        None => std::time::Duration::ZERO,
    };
    if let Some(value) = &settings.image_minimum_gc_age {
        // Only checked against the maximum: images are otherwise collected
        // under disk pressure whatever their age.
        let min = duration("imageMinimumGCAge", value)?;
        if !cfg.image_maximum_gc_age.is_zero() && cfg.image_maximum_gc_age <= min {
            return Err("imageMaximumGCAge must be greater than imageMinimumGCAge".into());
        }
    }
    // A gate whose behavior this kubelet lacks may only be off.
    for gate in [
        "CPUManagerPolicyAlphaOptions",
        "CPUManagerPolicyBetaOptions",
        "CustomCPUCFSQuotaPeriod",
        "InPlacePodVerticalScalingExclusiveCPUs",
        "PodLevelResourceManagers",
    ] {
        if settings.feature_gates.get(gate) == Some(&true) {
            return Err(format!("feature gate {gate} is not supported"));
        }
    }
    cfg.feature_gates = settings.feature_gates;
    cfg.serving_files = serving_files(
        settings.tls_cert_file,
        settings.tls_private_key_file,
        settings.authentication,
    )?;
    cfg.single_process_oom_kill = settings.single_process_oom_kill.unwrap_or(false);
    reserve(
        cfg,
        settings.kube_reserved.as_ref(),
        settings.system_reserved.as_ref(),
        &settings.reserved_system_cpus,
    )?;
    cfg.cpu_manager_static = match settings.cpu_manager_policy.as_str() {
        "" | "none" => false,
        "static" => true,
        other => return Err(format!("unsupported cpuManagerPolicy {other:?}")),
    };
    if !settings.cpu_manager_policy_options.is_empty() {
        return Err("cpuManagerPolicyOptions are not supported".into());
    }
    if !matches!(settings.topology_manager_policy.as_str(), "" | "none") {
        return Err("only topologyManagerPolicy none is supported".into());
    }
    if let Some(value) = &settings.cpu_manager_reconcile_period {
        let period = duration("cpuManagerReconcilePeriod", value)?;
        // Zero is unset (upstream default).
        if !period.is_zero() {
            cfg.cpu_manager_reconcile_period = period;
        }
    }
    if let Some(enabled) = settings.seccomp_default {
        cfg.seccomp_default = enabled;
    }
    Ok(unsupported)
}

/// The quantity `name` of a reservation, in `unit`s; `None` when it is not set.
fn reserved(
    (field, list): (&str, Option<&BTreeMap<String, String>>),
    name: &str,
    unit: fn(&rk_api_meta::Quantity) -> Option<i64>,
) -> Result<Option<i64>, String> {
    let Some(value) = list.and_then(|m| m.get(name)) else {
        return Ok(None);
    };
    rk_api_meta::Quantity::parse(value)
        .ok()
        .and_then(|q| unit(&q))
        .filter(|&n| n >= 0)
        .map(Some)
        .ok_or_else(|| format!("invalid {field}.{name}"))
}

/// What `kubeReserved`, `systemReserved` and `reservedSystemCPUs` keep from pods.
/// As upstream, the first two add up, and a CPU list replaces the CPU quantity of
/// both. Whatever the file leaves out stays as `cfg` has it.
fn reserve(
    cfg: &mut KubeletConfig,
    kube: Option<&BTreeMap<String, String>>,
    system: Option<&BTreeMap<String, String>>,
    cpus: &str,
) -> Result<(), String> {
    let (kube, system) = (("kubeReserved", kube), ("systemReserved", system));
    // `resources.reserved_*` is the total, `kube_reserved_*` the kubelet's part.
    let add = |kube: i64, system: i64| {
        kube.checked_add(system)
            .ok_or_else(|| "the reservations overflow".to_owned())
    };
    let bytes = rk_api_meta::Quantity::as_bytes_i64;
    let before = cfg.resources.reserved_memory_bytes - cfg.kube_reserved_memory;
    let kube_memory = reserved(kube, "memory", bytes)?.unwrap_or(cfg.kube_reserved_memory);
    let system_memory = reserved(system, "memory", bytes)?.unwrap_or(before);
    let millis = rk_api_meta::Quantity::as_milli_i64;
    let before = cfg.resources.reserved_cpu_millis - cfg.kube_reserved_cpu_millis;
    let kube_cpu = reserved(kube, "cpu", millis)?.unwrap_or(cfg.kube_reserved_cpu_millis);
    let system_cpu = reserved(system, "cpu", millis)?.unwrap_or(before);

    cfg.resources.reserved_memory_bytes = add(kube_memory, system_memory)?;
    cfg.kube_reserved_memory = kube_memory;
    cfg.reserved_system_cpus = rk_kubelet::cpu_manager::CpuSet::parse(cpus)
        .ok_or_else(|| "invalid reservedSystemCPUs".to_owned())?;
    if cfg.reserved_system_cpus.is_empty() {
        cfg.resources.reserved_cpu_millis = add(kube_cpu, system_cpu)?;
        cfg.kube_reserved_cpu_millis = kube_cpu;
    } else {
        let listed = i64::try_from(cfg.reserved_system_cpus.len()).unwrap_or(i64::MAX);
        cfg.resources.reserved_cpu_millis = listed.saturating_mul(1000);
        cfg.kube_reserved_cpu_millis = 0;
    }
    Ok(())
}

/// Every field [`apply`] acts on or checks.
const SUPPORTED: &[&str] = &[
    "apiVersion",
    "authentication.x509.clientCAFile",
    "cpuManagerPolicy",
    "cpuManagerPolicyOptions",
    "cpuManagerReconcilePeriod",
    "featureGates",
    "fileCheckFrequency",
    "imageMaximumGCAge",
    "imageMinimumGCAge",
    "kind",
    "kubeReserved.cpu",
    "kubeReserved.memory",
    "reservedSystemCPUs",
    "seccompDefault",
    "singleProcessOOMKill",
    "systemReserved.cpu",
    "systemReserved.memory",
    "tlsCertFile",
    "tlsPrivateKeyFile",
    "topologyManagerPolicy",
];

/// The fields of `doc` outside [`SUPPORTED`] that carry a value. Zero values are
/// left out: upstream's encoder writes them for fields nobody set.
fn unsupported_fields(doc: &serde_json::Value) -> Vec<String> {
    fn unset(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Null => true,
            serde_json::Value::String(s) => s.is_empty() || s == "0s",
            serde_json::Value::Array(a) => a.is_empty(),
            serde_json::Value::Object(o) => o.values().all(unset),
            _ => false,
        }
    }
    fn walk(path: &str, v: &serde_json::Value, out: &mut Vec<String>) {
        if SUPPORTED.contains(&path) || unset(v) {
            return;
        }
        // Objects some fields of which are supported are looked into.
        let inside = |s: &&str| s.strip_prefix(path).is_some_and(|r| r.starts_with('.'));
        match v.as_object() {
            Some(fields) if SUPPORTED.iter().any(inside) => {
                for (name, v) in fields {
                    walk(&format!("{path}.{name}"), v, out);
                }
            }
            _ => out.push(path.to_owned()),
        }
    }
    let mut out = Vec::new();
    for (name, v) in doc.as_object().into_iter().flatten() {
        walk(name, v, &mut out);
    }
    out.sort_unstable();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kubelet_config_restart_and_restore() {
        let header = "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\n";
        // Every start applies the file to a fresh configuration.
        let fresh = || KubeletConfig::new("test");
        let mut cfg = fresh();
        let original = cfg.file_check_frequency;
        apply(
            &mut cfg,
            &format!("{header}singleProcessOOMKill: true\nkubeReserved:\n  memory: \"1048576\""),
        )
        .unwrap();
        assert!(cfg.single_process_oom_kill);
        assert_eq!(cfg.resources.reserved_memory_bytes, 1 << 20);
        for (frequency, seccomp, expected) in [
            ("30s", true, std::time::Duration::from_secs(30)),
            ("250ms", false, original),
        ] {
            let raw =
                format!("{header}fileCheckFrequency: {frequency}\nseccompDefault: {seccomp}\n");
            cfg = fresh();
            apply(&mut cfg, &raw).unwrap();
            assert_eq!(cfg.file_check_frequency, expected);
            assert_eq!(cfg.seccomp_default, seccomp);
            assert!(!cfg.single_process_oom_kill);
            assert_eq!(cfg.resources.reserved_memory_bytes, 0);
        }
        apply(
            &mut cfg,
            &format!(
                "{header}imageMinimumGCAge: 1s\nimageMaximumGCAge: 6m\ncpuManagerPolicy: static\n\
                 cpuManagerReconcilePeriod: 1s\nkubeReserved:\n  cpu: 200m\n\
                 featureGates:\n  PodLevelResourceManagers: false\ntopologyManagerPolicy: none\n"
            ),
        )
        .unwrap();
        assert!(cfg.cpu_manager_static);
        assert_eq!(cfg.image_maximum_gc_age.as_secs(), 360);
        assert_eq!(cfg.cpu_manager_reconcile_period.as_secs(), 1);
        assert_eq!(cfg.resources.reserved_cpu_millis, 200);
        assert_eq!(cfg.feature_gates.len(), 1);
        // An explicit CPU list replaces the quantity; leaving it out restores.
        let raw = format!("{header}reservedSystemCPUs: \"0,2-3\"\nkubeReserved:\n  cpu: 200m\n");
        cfg = fresh();
        apply(&mut cfg, &raw).unwrap();
        assert!(!cfg.cpu_manager_static);
        assert!(cfg.image_maximum_gc_age.is_zero());
        assert_eq!(cfg.resources.reserved_cpu_millis, 3000);
        cfg = fresh();
        apply(&mut cfg, header).unwrap();
        assert_eq!(cfg.resources.reserved_cpu_millis, 0);
        for bad in [
            "tlsCertFile: /tmp/cert",
            "fileCheckFrequency: 0s",
            "seccompDefault: invalid",
            "kubeReserved:\n  memory: -1Mi",
            "systemReserved:\n  memory: -1Mi",
            "systemReserved:\n  cpu: lots",
            "systemReserved:\n  memory: 7Ei\nkubeReserved:\n  memory: 7Ei",
            "---\nkind: Pod",
            "cpuManagerPolicy: dynamic",
            "cpuManagerPolicyOptions:\n  full-pcpus-only: \"true\"",
            "topologyManagerPolicy: restricted",
            "reservedSystemCPUs: 3-1",
            "imageMinimumGCAge: 2m\nimageMaximumGCAge: 1m",
            "featureGates:\n  PodLevelResourceManagers: true",
        ] {
            assert!(apply(&mut cfg, &format!("{header}{bad}")).is_err(), "{bad}");
        }
    }

    const HEADER: &str = "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\n";

    /// (total CPU, kube CPU, total memory, kube memory) after `body`, over a node
    /// that already keeps 100m and 1Mi for the system.
    fn reservations(body: &str) -> (i64, i64, i64, i64) {
        let mut cfg = KubeletConfig::new("test");
        cfg.resources.reserved_cpu_millis = 100;
        cfg.resources.reserved_memory_bytes = 1 << 20;
        apply(&mut cfg, &format!("{HEADER}{body}")).unwrap();
        (
            cfg.resources.reserved_cpu_millis,
            cfg.kube_reserved_cpu_millis,
            cfg.resources.reserved_memory_bytes,
            cfg.kube_reserved_memory,
        )
    }

    #[test]
    fn kube_and_system_reservations_add_up_and_a_cpu_list_replaces_both() {
        const MI: i64 = 1 << 20;
        assert_eq!(
            reservations(""),
            (100, 0, MI, 0),
            "nothing set: nothing lost"
        );
        assert_eq!(
            reservations("systemReserved:\n  cpu: 250m\n  memory: 512Mi\n"),
            (250, 0, 512 * MI, 0)
        );
        let both = "systemReserved:\n  cpu: 250m\n  memory: 512Mi\n\
                    kubeReserved:\n  cpu: 200m\n  memory: 64Mi\n";
        assert_eq!(reservations(both), (450, 200, 576 * MI, 64 * MI));
        assert_eq!(
            reservations("kubeReserved:\n  memory: 64Mi\n"),
            (100, 0, 65 * MI, 64 * MI),
            "the system's part is kept"
        );
        // Upstream cmd/kubelet/app/server.go: the list's size, even below the sum.
        assert_eq!(
            reservations(&format!(
                "{}reservedSystemCPUs: \"1\"\n",
                both.replace("200m", "\"4\"")
            )),
            (1000, 0, 576 * MI, 64 * MI)
        );
    }

    #[test]
    fn unread_fields_are_reported() {
        let mut cfg = KubeletConfig::new("test");
        let mut ignored = |body: &str| apply(&mut cfg, &format!("{HEADER}{body}")).unwrap();
        // What upstream's encoder adds to every document is no setting.
        let zero = "syncFrequency: 0s\nmemorySwap: {}\nauthorization:\n  mode: \"\"\n  \
                    webhook:\n    cacheAuthorizedTTL: 0s\nclusterDNS: null\n";
        assert!(ignored(zero).is_empty());
        assert!(
            ignored("seccompDefault: true\nsystemReserved:\n  cpu: 100m\n").is_empty(),
            "supported"
        );
        let body = "maxPods: 10\nsystemReserved:\n  cpu: 100m\n  ephemeral-storage: 1Gi\n\
                    authentication:\n  anonymous:\n    enabled: true\nkubeApiQPS: 5\n";
        assert_eq!(
            ignored(body),
            [
                "authentication.anonymous",
                "kubeApiQPS",
                "maxPods",
                "systemReserved.ephemeral-storage"
            ]
        );
    }
}
