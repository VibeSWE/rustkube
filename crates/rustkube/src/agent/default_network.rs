//! The worker's default pod network (the server's rules,
//! [`rustkube_server_single::default_cni`]).
//!
//! With a real runtime, no `--cni-conf-dir` / `--no-default-cni`, no config
//! in the default `/etc/cni/net.d`, and `ptp`, `host-local` and `portmap`
//! in `--cni-bin-dir` (or, with the default one, `/usr/libexec/cni` /
//! `/usr/lib/cni`) and a trusted pod network policy (`--cluster-cidr`, else
//! the control plane's published one; F-140), the kubelet uses
//! `<data-dir>/cni/net.d` and
//! [`rustkube_server_single::node_network`] waits for this Node's
//! `spec.podCIDR` (assigned by the control plane's node controller), writes
//! the default conflist over it and routes every other Node's podCIDR via
//! its InternalIP (host-gw: all nodes on one L2 segment; with
//! `--pod-network-backend=vxlan|auto` through a VXLAN overlay instead,
//! [`rustkube_server_single::pod_overlay`]). Until the conflist
//! exists the Node reports `NetworkReady=false`. A user-supplied config
//! always wins: then neither a config nor routes are written.

use std::path::PathBuf;

use rk_client_remote::RemoteClient;
use rk_informer::ShutdownSignal;
use rustkube_server_single::default_cni::{self, PLUGIN_PACKAGES, Plan};
use rustkube_server_single::node_network::{self, Masquerade, NodeNetworkConfig};
use tokio::task::JoinHandle;

use super::{AgentConfig, AgentRuntime};

/// The CNI dirs the agent's kubelet uses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkPlan {
    /// Network config dir.
    pub conf_dir: PathBuf,
    /// Plugin search path.
    pub bin_dirs: Vec<PathBuf>,
    /// The default pod network runs ([`spawn`]).
    pub default_network: bool,
}

/// The plan for `cfg` (`None`: in-memory runtime, no CNI). Reads only the
/// conf and plugin dirs.
#[must_use]
pub fn plan(cfg: &AgentConfig) -> Option<NetworkPlan> {
    let AgentRuntime::Rt {
        cni_conf_dir,
        cni_bin_dir,
        ..
    } = &cfg.runtime
    else {
        return None;
    };
    let keep = || NetworkPlan {
        conf_dir: cni_conf_dir.clone(),
        bin_dirs: vec![cni_bin_dir.clone()],
        default_network: false,
    };
    Some(
        match default_cni::plan_dirs(
            cfg.default_cni,
            cni_conf_dir,
            core::slice::from_ref(cni_bin_dir),
            &cfg.data_dir,
        ) {
            Plan::Write(s) => NetworkPlan {
                conf_dir: s.conf_dir,
                bin_dirs: s.bin_dirs,
                default_network: true,
            },
            Plan::Keep => keep(),
            Plan::MissingPlugins(missing) => {
                rustkube_server_single::log::warn(
                    "agent",
                    "default_cni_unavailable",
                    format!(
                        "dir={} missing_plugins={} hint={}",
                        rustkube_server_single::log::quote_value(
                            &cni_conf_dir.display().to_string()
                        ),
                        missing.join(","),
                        rustkube_server_single::log::quote_value(&format!(
                            "no CNI config: install the CNI plugins ({PLUGIN_PACKAGES}) for the \
                             default pod network, or pass --cni-conf-dir / --cni-bin-dir"
                        )),
                    ),
                );
                keep()
            }
        },
    )
}

/// Starts [`node_network::run`] for a plan with the default network.
pub(super) fn spawn(
    cfg: &AgentConfig,
    plan: Option<&NetworkPlan>,
    client: &RemoteClient,
    shutdown: ShutdownSignal,
) -> Option<JoinHandle<()>> {
    if !plan.is_some_and(|p| p.default_network) {
        return None;
    }
    // F-140: `start_agent` refuses a managed network without a policy.
    let policy = cfg.pod_network?;
    Some(tokio::spawn(Box::pin(node_network::run(
        client.clone(),
        NodeNetworkConfig {
            node_name: cfg.node_name.clone(),
            data_dir: cfg.data_dir.clone(),
            write_conflist: true,
            routes: true,
            // The trusted cluster range (F-126/F-140): a Node object cannot
            // widen or narrow what is masqueraded.
            masquerade: Masquerade::Cluster(policy.cluster),
            pod_network: Some(policy),
            component: "rustkube-agent",
            backend: cfg.pod_overlay.backend,
            vxlan: cfg.pod_overlay.vxlan.clone(),
        },
        shutdown,
    ))))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use rustkube_server_single::default_cni::REQUIRED_PLUGINS;

    use super::super::{AgentCommand, BootstrapSource, parse_args};
    use super::*;

    fn cfg(tmp: &Path, plugins: &[&str]) -> AgentConfig {
        let bin = tmp.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for p in plugins {
            std::fs::write(bin.join(p), b"").unwrap();
        }
        let mut cfg = AgentConfig::new(BootstrapSource::Kubeconfig(tmp.join("kc")), "w1");
        cfg.data_dir = tmp.join("data");
        cfg.runtime = AgentRuntime::Rt {
            socket: tmp.join("rt.sock"),
            cni_conf_dir: tmp.join("etc-net.d"),
            cni_bin_dir: bin,
            cgroup_parent: tmp.join("cg"),
        };
        cfg
    }

    struct Tmp(PathBuf);

    impl Tmp {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    #[test]
    fn default_network_unless_a_user_config_or_opt_out() {
        let root = std::env::temp_dir().join(format!("rk-agent-defnet-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&root));
        let tmp = Tmp(root);
        let c = cfg(tmp.path(), &REQUIRED_PLUGINS);
        let p = plan(&c).unwrap();
        assert!(p.default_network);
        assert_eq!(p.conf_dir, tmp.path().join("data/cni/net.d"));
        assert_eq!(p.bin_dirs, [tmp.path().join("bin")]);
        // Nothing is written until the Node has a podCIDR.
        assert!(!p.conf_dir.exists());

        let mut off = c.clone();
        off.default_cni = false;
        let p = plan(&off).unwrap();
        assert!(!p.default_network);
        assert_eq!(p.conf_dir, tmp.path().join("etc-net.d"));

        let mut fake = c.clone();
        fake.runtime = AgentRuntime::Fake;
        assert_eq!(plan(&fake), None);

        let missing = cfg(tmp.path().join("m").as_path(), &["ptp"]);
        assert!(!plan(&missing).unwrap().default_network);

        std::fs::create_dir_all(tmp.path().join("etc-net.d")).unwrap();
        std::fs::write(tmp.path().join("etc-net.d/10-flannel.conflist"), "{}").unwrap();
        let p = plan(&c).unwrap();
        assert!(!p.default_network, "a user config wins");
        assert_eq!(p.conf_dir, tmp.path().join("etc-net.d"));
    }

    #[test]
    fn cni_conf_dir_and_no_default_cni_opt_out() {
        let parse = |extra: &[&str]| {
            let mut a: Vec<String> = [
                "--kubeconfig",
                "/etc/rk/node.kubeconfig",
                "--node-name",
                "w1",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
            a.extend(extra.iter().map(|s| (*s).to_owned()));
            match parse_args(&a) {
                Ok(AgentCommand::Run(cfg)) => cfg.default_cni,
                other => panic!("unexpected parse result: {other:?}"),
            }
        };
        assert!(parse(&[]));
        assert!(!parse(&["--no-default-cni"]));
        assert!(!parse(&["--cni-conf-dir", "/etc/cni/net.d"]));
    }

    #[test]
    fn pod_network_backend_flags() {
        use rustkube_server_single::pod_overlay::PodNetworkBackend;
        let parse = |extra: &[&str]| {
            let mut a: Vec<String> = [
                "--kubeconfig",
                "/etc/rk/node.kubeconfig",
                "--node-name",
                "w1",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
            a.extend(extra.iter().map(|s| (*s).to_owned()));
            parse_args(&a).map(|c| match c {
                AgentCommand::Run(cfg) => cfg.pod_overlay,
                other => panic!("unexpected parse result: {other:?}"),
            })
        };
        assert_eq!(parse(&[]).unwrap().backend, PodNetworkBackend::HostGw);
        let n = parse(&[
            "--pod-network-backend",
            "vxlan",
            "--vxlan-port=8473",
            "--vxlan-vni",
            "9",
        ])
        .unwrap();
        assert_eq!(n.backend, PodNetworkBackend::Vxlan);
        assert_eq!(
            (n.vxlan.port, n.vxlan.vni, n.vxlan.device.as_str()),
            (8473, 9, "rk.vxlan")
        );
        assert!(parse(&["--pod-network-backend", "flannel"]).is_err());
        assert!(parse(&["--vxlan-vni", "0"]).is_err());
    }
}
