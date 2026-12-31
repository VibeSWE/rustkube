//! Opt-in loopback-only kubelet HTTP listeners for `rustkube agent`:
//! * `--healthz-port` (`127.0.0.1`, `/healthz` only)
//! * `--read-only-port` (`127.0.0.1`, `/metrics`, `/metrics/cadvisor`,
//!   `/metrics/resource`, `/stats/summary`, `/healthz` only)
//!
//! Reuses `rustkube_server_single`'s `kubelet_healthz` and `kubelet_readonly`
//! listeners directly so embedded and joined agents share one security
//! boundary and one `/metrics` implementation.

use std::net::SocketAddr;

use rk_kubelet::KubeletPodLookup;
use rustkube_server_single::{
    kubelet_healthz::{self, KubeletHealthzHandle},
    kubelet_readonly::{self, KubeletReadOnlyHandle},
    node_readonly_sources,
};
use tokio::net::TcpListener;

use super::{AgentConfig, AgentError, AgentKubelet, agent_err};

/// Reserved loopback sockets for `--healthz-port` and `--read-only-port`.
pub(super) struct ReservedLoopbackPorts {
    healthz: Option<TcpListener>,
    read_only: Option<TcpListener>,
}

impl ReservedLoopbackPorts {
    /// Reserves both optional loopback listeners before the kubelet starts so
    /// their actual bound ports are published in `/configz`.
    pub(super) async fn reserve(
        healthz_port: u16,
        read_only_port: u16,
    ) -> Result<Self, AgentError> {
        let healthz = kubelet_healthz::reserve(healthz_port)
            .await
            .map_err(|e| agent_err(e.to_string()))?;
        let read_only = kubelet_readonly::reserve(read_only_port)
            .await
            .map_err(|e| agent_err(e.to_string()))?;
        Ok(Self { healthz, read_only })
    }

    pub(super) fn healthz_port(&self) -> u16 {
        kubelet_healthz::reserved_port(self.healthz.as_ref())
    }

    pub(super) fn read_only_port(&self) -> u16 {
        kubelet_readonly::reserved_port(self.read_only.as_ref())
    }

    pub(super) fn apply_ports(&self, kcfg: &mut rk_kubelet::KubeletConfig, kubelet_port: u16) {
        kcfg.kubelet_port = i32::from(kubelet_port);
        kcfg.healthz_port = self.healthz_port();
        kcfg.read_only_port = self.read_only_port();
    }

    /// Starts serving on the reserved loopback sockets.
    pub(super) fn start(
        self,
        cfg: &AgentConfig,
        pods: &KubeletPodLookup,
    ) -> Result<RunningLoopbackPorts, AgentError> {
        let healthz = self
            .healthz
            .map(kubelet_healthz::serve_on)
            .transpose()
            .map_err(|e| agent_err(e.to_string()))?;
        let cri_stats = super::cri_stats::source(cfg)?;
        let read_only = self
            .read_only
            .map(|listener| {
                let usage = AgentKubelet::usage_mode(cfg);
                let log_root = cfg.effective_log_root();
                let mut sources =
                    node_readonly_sources(&cfg.node_name, &cfg.data_dir, &usage, pods, &log_root);
                if let Some(cadvisor) = cri_stats {
                    sources.cadvisor = cadvisor;
                }
                kubelet_readonly::serve_on(listener, sources)
            })
            .transpose()
            .map_err(|e| agent_err(e.to_string()))?;
        Ok(RunningLoopbackPorts { healthz, read_only })
    }

    /// Starts the reserved loopback listeners after `kubelet.start()`, shutting
    /// `kubelet` and `bg` down on failure so `start_agent` stays linear.
    pub(super) async fn start_or_rollback(
        self,
        cfg: &AgentConfig,
        kubelet: &AgentKubelet,
        bg: &super::ShutdownController,
    ) -> Result<RunningLoopbackPorts, AgentError> {
        let pods = kubelet.pod_lookup();
        match self.start(cfg, &pods) {
            Ok(lp) => Ok(lp),
            Err(e) => {
                bg.shutdown();
                kubelet.shutdown().await;
                Err(e)
            }
        }
    }
}

/// Running loopback `/healthz` and restricted read-only HTTP servers.
#[derive(Debug)]
pub(super) struct RunningLoopbackPorts {
    healthz: Option<KubeletHealthzHandle>,
    read_only: Option<KubeletReadOnlyHandle>,
}

impl RunningLoopbackPorts {
    #[allow(dead_code)]
    pub(super) fn healthz_addr(&self) -> Option<SocketAddr> {
        self.healthz.as_ref().map(KubeletHealthzHandle::local_addr)
    }

    #[allow(dead_code)]
    pub(super) fn read_only_addr(&self) -> Option<SocketAddr> {
        self.read_only
            .as_ref()
            .map(KubeletReadOnlyHandle::local_addr)
    }

    pub(super) async fn shutdown(self) {
        if let Some(h) = self.healthz {
            h.shutdown().await;
        }
        if let Some(r) = self.read_only {
            r.shutdown().await;
        }
    }
}

/// Tears down early agent tasks if `start_proxy` fails after kubelet startup.
pub(super) async fn rollback_after_proxy_err(
    bg: &super::ShutdownController,
    rotator: Option<tokio::task::JoinHandle<()>>,
    endpoint: Option<tokio::task::JoinHandle<()>>,
    loopback_ports: RunningLoopbackPorts,
    kubelet: &AgentKubelet,
) {
    bg.shutdown();
    if let Some(rotator) = rotator {
        let _joined = rotator.await;
    }
    if let Some(endpoint) = endpoint {
        let _joined = endpoint.await;
    }
    loopback_ports.shutdown().await;
    kubelet.shutdown().await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::unreachable)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::agent::{AgentCommand, parse_args};

    fn args(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_log_root_flag_and_validates_layout() {
        let base = ["--bootstrap-kubeconfig", "k", "--node-name", "w"];
        let parse = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            parse_args(&args(&a))
        };
        let default_cfg = match parse(&["--data-dir", "/var/lib/rk-agent"]) {
            Ok(AgentCommand::Run(cfg)) => cfg,
            other => unreachable!("unexpected parse result: {other:?}"),
        };
        assert_eq!(default_cfg.log_root, None);
        assert_eq!(
            default_cfg.effective_log_root(),
            PathBuf::from("/var/lib/rk-agent/logs")
        );
        assert_eq!(
            default_cfg.log_layout().container_logs_dir,
            PathBuf::from("/var/lib/rk-agent/containers")
        );

        let custom_cfg = match parse(&["--log-root", "/var/log/pods"]) {
            Ok(AgentCommand::Run(cfg)) => cfg,
            other => unreachable!("unexpected parse result: {other:?}"),
        };
        assert_eq!(custom_cfg.log_root, Some(PathBuf::from("/var/log/pods")));
        assert_eq!(
            custom_cfg.log_layout(),
            rk_kubelet::LogLayout {
                pod_logs_dir: PathBuf::from("/var/log/pods"),
                container_logs_dir: PathBuf::from("/var/log/containers"),
            }
        );

        for bad in ["rel/pods", "/var/log/../pods", "/", "/var/log/containers"] {
            assert!(
                parse(&["--log-root", bad]).is_err(),
                "agent --log-root {bad:?} must be refused"
            );
        }
    }

    #[test]
    fn parses_healthz_and_read_only_port_flags() {
        let base = ["--bootstrap-kubeconfig", "k", "--node-name", "w"];
        let parse = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            parse_args(&args(&a))
        };
        let def = match parse(&[]) {
            Ok(AgentCommand::Run(cfg)) => cfg,
            other => unreachable!("unexpected parse result: {other:?}"),
        };
        assert_eq!(def.healthz_port, 0);
        assert_eq!(def.read_only_port, 0);

        let pinned = match parse(&["--healthz-port", "10248", "--read-only-port=10255"]) {
            Ok(AgentCommand::Run(cfg)) => cfg,
            other => unreachable!("unexpected parse result: {other:?}"),
        };
        assert_eq!(pinned.healthz_port, 10248);
        assert_eq!(pinned.read_only_port, 10255);

        assert!(parse(&["--healthz-port", "nope"]).is_err());
        assert!(parse(&["--read-only-port", "70000"]).is_err());
    }

    #[test]
    fn parses_kubelet_port_and_requires_a_specified_ip_node_ip() {
        let base = [
            "--server",
            "https://cp:6443",
            "--ca-cert",
            "ca.crt",
            "--bootstrap-token",
            "abcdef.0123456789abcdef",
            "--node-name",
            "w",
            "--fake-runtime",
        ];
        let port = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            parse_args(&args(&a)).map(|c| match c {
                AgentCommand::Run(cfg) => cfg.kubelet_port,
                other => unreachable!("unexpected parse result: {other:?}"),
            })
        };
        assert_eq!(port(&[]), Ok(None));
        assert_eq!(crate::agent::kubelet_endpoint::DEFAULT_KUBELET_PORT, 0);
        assert_eq!(port(&["--kubelet-port", "20251"]), Ok(Some(20251)));
        assert_eq!(port(&["--kubelet-port=10250"]), Ok(Some(10250)));
        assert_eq!(port(&["--kubelet-port", "0"]), Ok(Some(0)));
        assert_eq!(port(&["--kubelet-port", "65535"]), Ok(Some(65535)));
        for bad in ["-1", "65536", "x", "", "10250 "] {
            let e = port(&["--kubelet-port", bad]).expect_err(bad);
            assert!(e.contains("--kubelet-port"), "{bad:?}: {e}");
        }
        assert!(port(&["--kubelet-port"]).is_err(), "missing value");
        assert_eq!(port(&["--node-ip", "10.0.0.5"]), Ok(None));
        assert_eq!(port(&["--node-ip", "fd00::5"]), Ok(None));
        assert!(port(&["--node-ip", "worker-1.example"]).is_err());
        for unspecified in ["0.0.0.0", "::", "::ffff:0.0.0.0"] {
            let e = port(&["--node-ip", unspecified]).expect_err(unspecified);
            assert!(e.contains("unspecified"), "{unspecified}: {e}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reserved_loopback_ports_bind_and_serve_healthz_and_metrics() {
        let disabled = ReservedLoopbackPorts::reserve(0, 0).await.unwrap();
        assert_eq!(disabled.healthz_port(), 0);
        assert_eq!(disabled.read_only_port(), 0);

        // Bind ephemeral ports on 127.0.0.1 and verify configz serving_address.
        let hz = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ro = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reserved = ReservedLoopbackPorts {
            healthz: Some(hz),
            read_only: Some(ro),
        };
        assert_ne!(reserved.healthz_port(), 0);
        assert_ne!(reserved.read_only_port(), 0);

        let mut cfg = AgentConfig::new(
            crate::agent::BootstrapSource::Kubeconfig(PathBuf::from("k")),
            "worker-loopback",
        );
        cfg.data_dir = std::env::temp_dir().join("rk-agent-loopback-test");
        let running = reserved
            .start(&cfg, &rk_kubelet::KubeletPodLookup::from_pods(Vec::new()))
            .unwrap();
        assert!(running.healthz_addr().unwrap().ip().is_loopback());
        assert!(running.read_only_addr().unwrap().ip().is_loopback());
        running.shutdown().await;
    }
}
