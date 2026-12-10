//! Cluster settings a worker takes from its control plane (F-124): after
//! enrollment the agent reads `ConfigMap kube-system/rustkube-node-config`
//! ([`rustkube_server_single::node_config`]) with its node credentials and
//! fills every setting not given on its command line, so `ClusterFirst`
//! pods on a worker started without `--cluster-dns` still get the cluster
//! resolver.
//!
//! Only for a RustKube control plane on a real runtime
//! ([`super::AgentConfig::cluster_settings_from_server`]): a `--kubeconfig`
//! node (K3s / kubeadm) and `--fake-runtime` keep the flags as given.

use std::time::Duration;

use rk_api_core::ConfigMap;
use rk_client_api::{GetOptions, NamespaceScope, RkClient};
use rk_controller_manager::resource::Kube;
use rustkube_server_single::node_config::{NAME, NAMESPACE, NodeClusterConfig};

use super::{AgentConfig, AgentError, agent_err, enroll_ctx};

/// How long the agent waits for a control plane that has not published the
/// settings yet (an HA control plane writes them once a controller manager
/// is elected).
pub const WAIT: Duration = Duration::from_secs(120);
const RETRY: Duration = Duration::from_secs(2);
const LOG_EVERY: u32 = 8;

/// `true` when `cfg` still needs a published setting: a DNS flag left out,
/// or the default pod network (which needs the trusted pod network policy).
#[must_use]
pub fn needed(cfg: &AgentConfig) -> bool {
    cfg.cluster_settings_from_server
        && (cfg.cluster_dns.is_empty() || !cfg.cluster_domain_explicit || cfg.default_cni)
}

/// Reads the published settings, waiting up to `wait` for them to appear.
///
/// # Errors
/// An actionable [`AgentError`]: the server refuses the read (it predates
/// published settings), the object is invalid, or it did not appear in time.
pub async fn fetch<C: RkClient>(
    client: &C,
    wait: Duration,
) -> Result<NodeClusterConfig, AgentError> {
    let ctx = enroll_ctx();
    let scope = || NamespaceScope::Namespaced(NAMESPACE.to_owned());
    let deadline = tokio::time::Instant::now() + wait;
    let mut attempt: u32 = 0;
    loop {
        let last = match client
            .get_typed::<Kube<ConfigMap>>(&ctx, scope(), NAME, &GetOptions::default())
            .await
        {
            Ok(cm) => {
                return NodeClusterConfig::from_data(&cm.0.data.unwrap_or_default()).map_err(|e| {
                    agent_err(format!(
                        "{e}; fix it or pass --cluster-dns and --cluster-domain"
                    ))
                });
            }
            Err(e) if e.is_forbidden() => {
                return Err(agent_err(format!(
                    "the control plane refuses to share its cluster settings ({NAMESPACE}/{NAME}: \
                     {e}); it predates them: upgrade it, or pass --cluster-dns and --cluster-domain"
                )));
            }
            Err(e) if e.is_not_found() => "not published yet".to_owned(),
            Err(e) => e.to_string(),
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(agent_err(format!(
                "no cluster settings from the control plane after {}s ({NAMESPACE}/{NAME}: {last}); \
                 pass --cluster-dns and --cluster-domain",
                wait.as_secs()
            )));
        }
        if attempt.is_multiple_of(LOG_EVERY) {
            rustkube_server_single::log::info(
                "agent",
                "cluster_settings_wait",
                format!("{NAMESPACE}/{NAME}: {last}"),
            );
        }
        attempt = attempt.wrapping_add(1);
        tokio::time::sleep(RETRY).await;
    }
}

/// Fills the settings `cfg` does not set itself.
pub fn apply(cfg: &mut AgentConfig, s: &NodeClusterConfig) {
    if cfg.cluster_dns.is_empty() {
        cfg.cluster_dns = vec![s.cluster_dns.to_string()];
    }
    if !cfg.cluster_domain_explicit {
        cfg.cluster_domain.clone_from(&s.cluster_domain);
    }
    cfg.pod_network = s.pod_network();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::{AgentCommand, parse_args};

    fn parse(extra: &[&str]) -> AgentConfig {
        let mut args: Vec<String> = [
            "--server",
            "https://10.0.0.1:6443",
            "--ca-cert",
            "/ca.crt",
            "--bootstrap-token",
            "abcdef.0123456789abcdef",
            "--node-name",
            "w1",
            "--node-ip",
            "10.0.0.2",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        match parse_args(&args) {
            Ok(AgentCommand::Run(cfg)) => *cfg,
            other => panic!("{other:?}"),
        }
    }

    fn published() -> NodeClusterConfig {
        let mut data = std::collections::BTreeMap::new();
        for (k, v) in [
            ("clusterDNS", "10.43.0.10"),
            ("clusterDomain", "rk.internal"),
            ("clusterCIDR", "10.42.0.0/16"),
            ("nodeCIDRMaskSize", "24"),
        ] {
            data.insert(k.to_owned(), v.to_owned());
        }
        NodeClusterConfig::from_data(&data).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn unset_flags_take_the_published_settings() {
        let mut cfg = parse(&[]);
        assert!(needed(&cfg));
        apply(&mut cfg, &published());
        assert_eq!(cfg.cluster_dns, ["10.43.0.10"]);
        assert_eq!(cfg.cluster_domain, "rk.internal");
    }

    #[test]
    fn explicit_flags_win_over_the_published_settings() {
        let both = [
            "--cluster-dns",
            "10.96.0.53",
            "--cluster-domain",
            "example.org",
        ];
        let mut no_cni = both.to_vec();
        no_cni.push("--no-default-cni");
        assert!(!needed(&parse(&no_cni)), "nothing left to fetch");
        // The default pod network still needs the published pod network.
        let mut cfg = parse(&both);
        assert!(needed(&cfg));
        apply(&mut cfg, &published());
        let net = cfg.pod_network.unwrap_or_else(|| panic!("no pod network"));
        assert_eq!(
            (net.cluster.to_string(), net.mask),
            ("10.42.0.0/16".to_owned(), 24)
        );
        assert_eq!(cfg.cluster_dns, ["10.96.0.53"]);
        assert_eq!(cfg.cluster_domain, "example.org");

        let mut cfg = parse(&["--cluster-domain", "example.org"]);
        assert!(needed(&cfg));
        apply(&mut cfg, &published());
        assert_eq!(cfg.cluster_dns, ["10.43.0.10"]);
        assert_eq!(cfg.cluster_domain, "example.org");
    }

    #[test]
    fn fake_runtime_and_foreign_control_planes_never_fetch() {
        assert!(!needed(&parse(&["--fake-runtime"])));
        let cfg = match parse_args(
            &[
                "--kubeconfig",
                "/k",
                "--node-name",
                "w1",
                "--node-ip",
                "10.0.0.2",
            ]
            .map(str::to_owned),
        ) {
            Ok(AgentCommand::Run(cfg)) => *cfg,
            other => panic!("{other:?}"),
        };
        assert!(!needed(&cfg), "a --kubeconfig node keeps the host fallback");
    }
}
