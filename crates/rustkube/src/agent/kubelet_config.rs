//! `--kubelet-config`: the fields of an upstream `KubeletConfiguration` file
//! this kubelet acts on.

use std::collections::BTreeMap;
use std::path::PathBuf;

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

/// Applies the `KubeletConfiguration` document `raw` to `cfg`.
pub(super) fn apply(cfg: &mut KubeletConfig, raw: &str) -> Result<(), String> {
    let json = rk_kubelet::config::configuration_json(raw).map_err(|e| e.to_string())?;
    let settings: Settings = serde_json::from_slice(&json).map_err(|e| e.to_string())?;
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
    cfg.kube_reserved_memory = match settings
        .kube_reserved
        .as_ref()
        .and_then(|m| m.get("memory"))
    {
        None => 0,
        Some(value) => rk_api_meta::Quantity::parse(value)
            .ok()
            .and_then(|q| q.as_bytes_i64())
            .filter(|&n| n >= 0)
            .ok_or_else(|| "invalid kubeReserved.memory".to_owned())?,
    };
    cfg.resources.reserved_memory_bytes = cfg.kube_reserved_memory;
    cfg.kube_reserved_cpu_millis = match settings.kube_reserved.as_ref().and_then(|m| m.get("cpu"))
    {
        None => 0,
        Some(value) => rk_api_meta::Quantity::parse(value)
            .ok()
            .and_then(|q| q.as_milli_i64())
            .filter(|&n| n >= 0)
            .ok_or_else(|| "invalid kubeReserved.cpu".to_owned())?,
    };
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
    cfg.reserved_system_cpus =
        rk_kubelet::cpu_manager::CpuSet::parse(&settings.reserved_system_cpus)
            .ok_or_else(|| "invalid reservedSystemCPUs".to_owned())?;
    if !cfg.reserved_system_cpus.is_empty() {
        // An explicit list replaces the quantity.
        cfg.kube_reserved_cpu_millis = 0;
    }
    let listed = i64::try_from(cfg.reserved_system_cpus.len()).unwrap_or(i64::MAX);
    cfg.resources.reserved_cpu_millis = cfg
        .kube_reserved_cpu_millis
        .max(listed.saturating_mul(1000));
    if let Some(enabled) = settings.seccomp_default {
        cfg.seccomp_default = enabled;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kubelet_config_restart_and_restore() {
        let header = "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\n";
        let mut cfg = KubeletConfig::new("test");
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
        apply(&mut cfg, &raw).unwrap();
        assert!(!cfg.cpu_manager_static);
        assert!(cfg.image_maximum_gc_age.is_zero());
        assert_eq!(cfg.resources.reserved_cpu_millis, 3000);
        apply(&mut cfg, header).unwrap();
        assert_eq!(cfg.resources.reserved_cpu_millis, 0);
        for bad in [
            "tlsCertFile: /tmp/cert",
            "fileCheckFrequency: 0s",
            "seccompDefault: invalid",
            "kubeReserved:\n  memory: -1Mi",
            "---\nkind: Pod",
            "cpuManagerPolicy: dynamic",
            "cpuManagerPolicyOptions:\n  full-pcpus-only: \"true\"",
            "topologyManagerPolicy: restricted",
            "reservedSystemCPUs: 3-1",
            "imageMinimumGCAge: 2m\nimageMaximumGCAge: 1m",
            "featureGates:\n  PodLevelResourceManagers: true",
        ] {
            assert!(apply(&mut cfg, &format!("{header}{bad}")).is_err());
        }
    }
}
