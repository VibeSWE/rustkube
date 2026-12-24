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
//! exists the Node reports `NetworkReady=false`; F-158: new pod `ADD`s
//! also wait for the first ownership pass ([`add_gate`]). A user-supplied config
//! always wins: then neither a config nor routes are written.

use std::path::PathBuf;

use rk_client_remote::RemoteClient;
use rk_informer::ShutdownSignal;
use rk_kubelet::adapters::CniAddGate;
use rustkube_server_single::default_cni::{self, PLUGIN_PACKAGES, Plan};
use rustkube_server_single::node_network;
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
    let plan = default_cni::plan_dirs(
        cfg.default_cni,
        cni_conf_dir,
        core::slice::from_ref(cni_bin_dir),
        &cfg.data_dir,
    );
    if let Some((event, detail)) =
        default_cni::conf_dir_decision(cfg.default_cni, cni_conf_dir, &plan)
    {
        rustkube_server_single::log::info("agent", event, detail);
    }
    Some(match plan {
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
                    rustkube_server_single::log::quote_value(&cni_conf_dir.display().to_string()),
                    missing.join(","),
                    rustkube_server_single::log::quote_value(&format!(
                        "no CNI config: install the CNI plugins ({PLUGIN_PACKAGES}) for the \
                             default pod network, or pass --cni-conf-dir / --cni-bin-dir"
                    )),
                ),
            );
            keep()
        }
    })
}

/// F-158: the kubelet's CNI `ADD` gate, `Some` (closed) exactly when
/// [`spawn`] runs the default network: a restarted worker's kubelet never
/// attaches a pod over the conflist a previous run left before the first
/// ownership pass confirmed this Node's range.
#[must_use]
pub fn add_gate(cfg: &AgentConfig, plan: Option<&NetworkPlan>) -> Option<CniAddGate> {
    // F-140: `start_agent` refuses a managed network without a policy.
    (plan.is_some_and(|p| p.default_network) && cfg.pod_network.is_some()).then(CniAddGate::closed)
}

/// Build the agent's [`rk_cni::CniRuntime`] with built-in pure-Rust CNI fallback enabled.
#[must_use]
pub(super) fn cni_runtime(
    data_dir: &std::path::Path,
    conf_dir: PathBuf,
    bin_dirs: Vec<PathBuf>,
) -> rk_cni::CniRuntime {
    rk_cni::CniRuntime::new(rk_cni::CniRuntimeConfig {
        conf_dir,
        bin_dirs,
        state_dir: data_dir.join("cni"),
        ..rk_cni::CniRuntimeConfig::default()
    })
    .with_builtin_plugins(true)
}

/// Starts [`node_network::run`] for a plan with the default network
/// (`add_gate` from [`add_gate`]; `None`: nothing runs).
pub(super) fn spawn(
    cfg: &AgentConfig,
    add_gate: Option<CniAddGate>,
    client: &RemoteClient,
    shutdown: ShutdownSignal,
) -> Option<JoinHandle<()>> {
    let gate = add_gate?;
    let policy = cfg.pod_network?;
    // F-158: every pass quiesces new pod allocations while this Node has
    // no valid range (deleted, podCIDR cleared, collision), and the gate
    // admits ADD only after a pass confirmed it.
    Some(tokio::spawn(Box::pin(node_network::run(
        rustkube_server_single::NodeClient::Remote(client.clone()),
        node_network::worker_config(
            &cfg.node_name,
            cfg.data_dir.clone(),
            policy,
            &cfg.pod_overlay,
        )
        .with_add_gate(gate),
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
        // F-158: a managed network gates ADD (closed) until its first
        // ownership pass; without a trusted policy nothing runs.
        let mut with_policy = c.clone();
        with_policy.pod_network = rustkube_server_single::node_ipam::NodeCidrPolicy::new(
            "10.244.0.0/16".parse().unwrap(),
            24,
        )
        .ok();
        let gate = add_gate(&with_policy, Some(&p));
        assert!(gate.as_ref().is_some_and(|g| !g.is_open()), "{gate:?}");
        let mut no_policy = c.clone();
        no_policy.pod_network = None;
        assert!(add_gate(&no_policy, Some(&p)).is_none());

        let mut off = c.clone();
        off.default_cni = false;
        let p = plan(&off).unwrap();
        assert!(!p.default_network);
        assert_eq!(p.conf_dir, tmp.path().join("etc-net.d"));
        assert!(
            add_gate(&with_policy, Some(&p)).is_none(),
            "user network: no gate"
        );

        let mut fake = c.clone();
        fake.runtime = AgentRuntime::Fake;
        assert_eq!(plan(&fake), None);

        // Built-in pure-Rust CNI (`ptp` + `host-local`) satisfies the default pod
        // network even when external Go plugin binaries are absent on disk.
        let missing = cfg(tmp.path().join("m").as_path(), &[]);
        assert!(plan(&missing).unwrap().default_network);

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
