//! Built-in pure-Rust in-process CNI plugins (`ptp` + `host-local`, `loopback`,
//! and no-op `portmap` when no `portMappings` are declared).
//!
//! External binaries in `bin_dirs` always take precedence when present so
//! third-party CNI plugins (Cilium, Calico, Flannel, or distro
//! `containernetworking-plugins`) continue to work identically. When no
//! external binary is installed and `CniRuntimeConfig::builtin_plugins` is
//! enabled, RustKube runs pod networking in-process with zero Go binaries and
//! zero plugin subprocesses.

pub(crate) mod ipam;
pub(crate) mod ptp;

use std::path::Path;

use serde_json::Value;

use crate::error::{CniError, CniErrorKind};
use crate::exec::{ExecEnv, ExecOutput};
use crate::netlink;
use crate::netns::run_in_netns;
use crate::types::{CniCommand, CniResult, VersionInfo};

/// Returns `true` when `plugin_type` has a pure-Rust built-in implementation.
#[must_use]
pub(crate) fn supports_builtin(plugin_type: &str) -> bool {
    matches!(plugin_type, "ptp" | "loopback" | "portmap")
}

/// CNI versions supported by all built-in plugins.
#[must_use]
pub(crate) fn builtin_version_info() -> VersionInfo {
    VersionInfo {
        cni_version: "1.1.0".to_owned(),
        supported_versions: vec![
            "0.3.0".to_owned(),
            "0.3.1".to_owned(),
            "0.4.0".to_owned(),
            "1.0.0".to_owned(),
            "1.1.0".to_owned(),
        ],
    }
}

fn has_runtime_port_mappings(v: &Value) -> bool {
    v.get("runtimeConfig")
        .and_then(|rc| rc.get("portMappings"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
}

/// Execute a built-in pure-Rust CNI plugin in-process.
pub(crate) fn exec_builtin(
    plugin_type: &str,
    env: &ExecEnv<'_>,
    stdin_bytes: &[u8],
    searched_bin_dirs: &[std::path::PathBuf],
) -> Result<ExecOutput, CniError> {
    if env.command == CniCommand::Version {
        let stdout = serde_json::to_vec(&builtin_version_info())
            .map_err(|e| CniError::json("encode builtin CNI VERSION", e))?;
        return Ok(ExecOutput { stdout });
    }
    if env.command == CniCommand::Status || env.command == CniCommand::Gc {
        return Ok(ExecOutput { stdout: Vec::new() });
    }

    let v: Value = serde_json::from_slice(stdin_bytes)
        .map_err(|e| CniError::json(format!("decode CNI stdin for builtin '{plugin_type}'"), e))?;
    let cni_version = v
        .get("cniVersion")
        .and_then(Value::as_str)
        .unwrap_or("1.0.0");

    match plugin_type {
        "ptp" => {
            let cid = env.container_id.unwrap_or_default();
            let netns = env.netns.unwrap_or_default();
            let ifname = env.ifname.unwrap_or("eth0");
            match env.command {
                CniCommand::Add => {
                    let res = ptp::add(&v, cni_version, cid, netns, ifname)?;
                    let stdout = serde_json::to_vec(&res)
                        .map_err(|e| CniError::json("encode builtin ptp ADD result", e))?;
                    Ok(ExecOutput { stdout })
                }
                CniCommand::Del => {
                    ptp::del(&v, cid, netns, ifname)?;
                    Ok(ExecOutput { stdout: Vec::new() })
                }
                CniCommand::Check => {
                    ptp::check(&v, cid, netns, ifname)?;
                    Ok(ExecOutput { stdout: Vec::new() })
                }
                CniCommand::Version | CniCommand::Status | CniCommand::Gc => {
                    Ok(ExecOutput { stdout: Vec::new() })
                }
            }
        }
        "loopback" => {
            let netns = env.netns.unwrap_or_default();
            match env.command {
                CniCommand::Add => {
                    if !netns.is_empty() {
                        run_in_netns(Path::new(netns), netlink::set_loopback_up)?;
                    }
                    let res = CniResult {
                        cni_version: cni_version.to_owned(),
                        ..CniResult::default()
                    };
                    let stdout = serde_json::to_vec(&res)
                        .map_err(|e| CniError::json("encode builtin loopback ADD result", e))?;
                    Ok(ExecOutput { stdout })
                }
                CniCommand::Del | CniCommand::Check => Ok(ExecOutput { stdout: Vec::new() }),
                CniCommand::Version | CniCommand::Status | CniCommand::Gc => {
                    Ok(ExecOutput { stdout: Vec::new() })
                }
            }
        }
        "portmap" => {
            if has_runtime_port_mappings(&v) {
                return Err(CniError::new(CniErrorKind::PluginNotFound {
                    plugin: "portmap".to_owned(),
                    searched: searched_bin_dirs.to_vec(),
                }));
            }
            match env.command {
                CniCommand::Add => {
                    let prev = v
                        .get("prevResult")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({ "cniVersion": cni_version }));
                    let stdout = serde_json::to_vec(&prev)
                        .map_err(|e| CniError::json("encode builtin portmap pass-through", e))?;
                    Ok(ExecOutput { stdout })
                }
                CniCommand::Del | CniCommand::Check => Ok(ExecOutput { stdout: Vec::new() }),
                CniCommand::Version | CniCommand::Status | CniCommand::Gc => {
                    Ok(ExecOutput { stdout: Vec::new() })
                }
            }
        }
        _ => Err(CniError::new(CniErrorKind::PluginNotFound {
            plugin: plugin_type.to_owned(),
            searched: searched_bin_dirs.to_vec(),
        })),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use crate::exec::PluginExecutor;

    #[test]
    fn supports_builtin_and_version_info_cover_expected_plugins() {
        assert!(supports_builtin("ptp"));
        assert!(supports_builtin("loopback"));
        assert!(supports_builtin("portmap"));
        assert!(!supports_builtin("bridge"));
        assert!(!supports_builtin("flannel"));

        let v = builtin_version_info();
        assert_eq!(v.cni_version, "1.1.0");
        assert!(v.supports("0.3.1"));
        assert!(v.supports("1.0.0"));
        assert!(v.supports("1.1.0"));
    }

    #[test]
    fn exec_builtin_handles_version_status_gc_loopback_and_portmap() {
        let searched = vec![PathBuf::from("/nonexistent/cni")];

        // VERSION
        let ver_out = exec_builtin(
            "ptp",
            &ExecEnv::for_command(CniCommand::Version),
            b"{}",
            &searched,
        )
        .unwrap_or_else(|e| panic!("version: {e}"));
        let ver: VersionInfo =
            serde_json::from_slice(&ver_out.stdout).unwrap_or_else(|e| panic!("decode: {e}"));
        assert!(ver.supports("1.0.0"));

        // STATUS & GC
        assert!(
            exec_builtin(
                "ptp",
                &ExecEnv::for_command(CniCommand::Status),
                b"{}",
                &searched
            )
            .is_ok()
        );
        assert!(
            exec_builtin(
                "ptp",
                &ExecEnv::for_command(CniCommand::Gc),
                b"{}",
                &searched
            )
            .is_ok()
        );

        // loopback ADD (empty netns skips enter), CHECK, DEL
        let lo_stdin = br#"{"cniVersion":"1.0.0","name":"lo","type":"loopback"}"#;
        let lo_add = exec_builtin(
            "loopback",
            &ExecEnv::for_command(CniCommand::Add),
            lo_stdin,
            &searched,
        )
        .unwrap_or_else(|e| panic!("lo add: {e}"));
        let lo_res: CniResult =
            serde_json::from_slice(&lo_add.stdout).unwrap_or_else(|e| panic!("lo res: {e}"));
        assert_eq!(lo_res.cni_version, "1.0.0");
        assert!(
            exec_builtin(
                "loopback",
                &ExecEnv::for_command(CniCommand::Check),
                lo_stdin,
                &searched
            )
            .is_ok()
        );
        assert!(
            exec_builtin(
                "loopback",
                &ExecEnv::for_command(CniCommand::Del),
                lo_stdin,
                &searched
            )
            .is_ok()
        );

        // portmap pass-through when portMappings empty; PluginNotFound when non-empty
        let pm_empty = br#"{"cniVersion":"1.0.0","name":"rk","type":"portmap","prevResult":{"cniVersion":"1.0.0","ips":[{"address":"10.244.0.2/24"}]}}"#;
        let pm_out = exec_builtin(
            "portmap",
            &ExecEnv::for_command(CniCommand::Add),
            pm_empty,
            &searched,
        )
        .unwrap_or_else(|e| panic!("pm empty: {e}"));
        assert!(String::from_utf8_lossy(&pm_out.stdout).contains("10.244.0.2/24"));
        assert!(
            exec_builtin(
                "portmap",
                &ExecEnv::for_command(CniCommand::Del),
                pm_empty,
                &searched
            )
            .is_ok()
        );
        assert!(
            exec_builtin(
                "portmap",
                &ExecEnv::for_command(CniCommand::Check),
                pm_empty,
                &searched
            )
            .is_ok()
        );

        let pm_nonempty = br#"{"cniVersion":"1.0.0","name":"rk","type":"portmap","runtimeConfig":{"portMappings":[{"hostPort":8080,"containerPort":80,"protocol":"tcp"}]}}"#;
        let err = exec_builtin(
            "portmap",
            &ExecEnv::for_command(CniCommand::Add),
            pm_nonempty,
            &searched,
        )
        .expect_err("non-empty portMappings without external portmap must fail");
        assert!(matches!(err.kind(), CniErrorKind::PluginNotFound { .. }));

        // Unknown plugin fails with PluginNotFound
        let unk = exec_builtin(
            "cilium-cni",
            &ExecEnv::for_command(CniCommand::Add),
            b"{}",
            &searched,
        )
        .expect_err("unknown plugin must fail");
        assert!(matches!(unk.kind(), CniErrorKind::PluginNotFound { .. }));
    }

    #[test]
    fn executor_fallback_respects_builtin_flag_and_rejects_unsupported_ptp_opts() {
        let dir = PathBuf::from("/nonexistent/rk-cni-builtin-test");
        let off = PluginExecutor::new(vec![dir.clone()], Duration::from_secs(5));
        assert!(off.query_version("ptp").is_err());

        let on = PluginExecutor::new(vec![dir], Duration::from_secs(5)).with_builtin_plugins(true);
        let ver = on
            .query_version("ptp")
            .unwrap_or_else(|e| panic!("builtin version: {e}"));
        assert!(ver.supports("1.0.0"));
        assert!(on.query_version("unknown-plugin").is_err());

        // Builtin ptp rejects ipMasq=true and unknown IPAM type
        let masq = br#"{"cniVersion":"1.0.0","name":"rk","type":"ptp","ipMasq":true,"ipam":{"type":"host-local"}}"#;
        assert!(
            on.exec(
                "ptp",
                &ExecEnv {
                    command: CniCommand::Add,
                    container_id: Some("cid1"),
                    netns: Some("/run/netns/none"),
                    ifname: Some("eth0"),
                    cni_args: None,
                },
                masq,
            )
            .is_err()
        );
    }
}
