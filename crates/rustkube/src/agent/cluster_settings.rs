//! Cluster settings a worker takes from its control plane (F-124): after
//! enrollment the agent reads `ConfigMap kube-system/rustkube-node-config`
//! ([`rustkube_server_single::node_config`]) with its node credentials and
//! fills every setting not given on its command line, so `ClusterFirst`
//! pods on a worker started without `--cluster-dns` still get the cluster
//! resolver.
//!
//! DNS settings only for a RustKube control plane on a real runtime
//! ([`super::AgentConfig::cluster_settings_from_server`]): a `--kubeconfig`
//! node (K3s / kubeadm) and `--fake-runtime` keep the DNS flags as given.
//!
//! F-189: an agent that enforces NetworkPolicies by default (no
//! `--network-policy`) follows the published mode: under the control
//! plane's `--network-policy=off` the node-wide read grant is removed, so it
//! does not enforce (loudly) instead of failing its first sync on a 403; an
//! explicit `--network-policy=native` there is refused with the fix.
//!
//! F-140/F-144: the RustKube-managed default pod network (decided first,
//! from the CNI dirs alone) needs a trusted pod network policy in every
//! credential mode: `--cluster-cidr` / `--node-cidr-mask-size`, else the
//! published object. Without either the agent refuses to start rather
//! than program routes and masquerade from Node objects alone. An external
//! CNI (`--cni-conf-dir`, an installed conflist) never needs it for routing.
//!
//! F-207: native NetworkPolicy enforcement needs the cluster pod pool too,
//! whatever the CNI: its fail-closed gate (unprogrammed pod addresses drop
//! while a policy exists) covers that pool, so without `--cluster-cidr` the
//! agent reads it from the published object and refuses to start without it.

use std::time::Duration;

use rk_api_core::ConfigMap;
use rk_client_api::{GetOptions, NamespaceScope, RkClient};
use rk_controller_manager::resource::Kube;
use rustkube_server_single::node_config::{NAME, NAMESPACE, NodeClusterConfig};

use rk_proxy::NetworkPolicyMode;

use super::{AgentConfig, AgentError, AgentNetpol, BootstrapSource, agent_err, enroll_ctx};

/// How long the agent waits for a control plane that has not published the
/// settings yet (an HA control plane writes them once a controller manager
/// is elected).
pub const WAIT: Duration = Duration::from_secs(120);
const RETRY: Duration = Duration::from_secs(2);
const LOG_EVERY: u32 = 8;

/// What `cfg` still needs from the published settings, given whether the
/// RustKube-managed default network runs (`managed`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Needs {
    /// A DNS flag was left out (RustKube control plane only).
    pub dns: bool,
    /// The managed network has no `--cluster-cidr` policy.
    pub pod_network: bool,
}

impl Needs {
    /// Anything to read.
    #[must_use]
    pub const fn any(self) -> bool {
        self.dns || self.pod_network
    }

    /// The flags that make the read unnecessary.
    #[must_use]
    pub fn flags_hint(self) -> String {
        let mut h = Vec::new();
        if self.dns {
            h.push("--cluster-dns and --cluster-domain");
        }
        if self.pod_network {
            h.push(
                "--cluster-cidr and --node-cidr-mask-size (the control plane's --pod-cidr / \
                 --node-cidr-mask-size), or your own CNI via --cni-conf-dir",
            );
        }
        h.join(", plus ")
    }
}

/// What `cfg` needs from the control plane (`managed`: the default network
/// runs, [`super::default_network::NetworkPlan::default_network`]).
#[must_use]
pub fn needed(cfg: &AgentConfig, managed: bool) -> Needs {
    Needs {
        dns: cfg.cluster_settings_from_server
            && (cfg.cluster_dns.is_empty() || !cfg.cluster_domain_explicit),
        pod_network: (managed || enforces_netpol(cfg)) && cfg.pod_network.is_none(),
    }
}

/// `cfg` enforces NetworkPolicies under a RustKube control plane (a
/// `--kubeconfig` node has no published settings), so the control plane's
/// mode matters ([`apply_netpol`]).
#[must_use]
pub fn netpol_needed(cfg: &AgentConfig) -> bool {
    !matches!(cfg.bootstrap, BootstrapSource::NodeKubeconfig(_))
        && !matches!(
            cfg.network_policy,
            AgentNetpol::Off | AgentNetpol::OffRemoveStale
        )
}

/// F-189: under the control plane's `--network-policy=off` a default
/// enforcing agent does not enforce (logged as a warning; a table left by an
/// earlier native run is removed, never on a fake backend).
///
/// # Errors
/// An explicit `--network-policy=native` there: its first sync could only
/// fail on the missing grant.
pub fn apply_netpol(cfg: &mut AgentConfig, s: &NodeClusterConfig) -> Result<(), AgentError> {
    if s.network_policy != Some(NetworkPolicyMode::Off) {
        return Ok(());
    }
    if cfg.network_policy_explicit {
        return Err(agent_err(format!(
            "--network-policy=native, but the control plane runs --network-policy=off \
             ({NAMESPACE}/{NAME}), which removes the node-wide read grant native enforcement \
             needs: drop the flag (this node then follows the control plane) or run the control \
             plane with --network-policy=native"
        )));
    }
    cfg.network_policy = if matches!(cfg.network_policy, AgentNetpol::Fake(_)) {
        AgentNetpol::Off
    } else {
        AgentNetpol::OffRemoveStale
    };
    rustkube_server_single::log::warn(
        "agent",
        "netpol_mode",
        "the control plane runs --network-policy=off: this node does NOT enforce \
         NetworkPolicies (an external CNI must); pass --network-policy=native only with a \
         control plane in native mode",
    );
    Ok(())
}

/// Native NetworkPolicy enforcement runs on this node (F-207: its
/// fail-closed gate covers the cluster pod pool). A `--kubeconfig` node
/// (K3s / kubeadm) has no published settings to read.
#[must_use]
pub fn enforces_netpol(cfg: &AgentConfig) -> bool {
    !matches!(cfg.bootstrap, BootstrapSource::NodeKubeconfig(_))
        && matches!(
            cfg.network_policy,
            AgentNetpol::Native | AgentNetpol::NativeInNetns(_) | AgentNetpol::Fake(_)
        )
}

/// Reads the published settings, waiting up to `wait` for them to appear.
///
/// # Errors
/// An actionable [`AgentError`]: the server refuses the read (it predates
/// published settings), the object is invalid, or it did not appear in time.
pub async fn fetch<C: RkClient>(
    client: &C,
    wait: Duration,
    needs: Needs,
) -> Result<NodeClusterConfig, AgentError> {
    let hint = needs.flags_hint();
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
                return NodeClusterConfig::from_data(&cm.0.data.unwrap_or_default())
                    .map_err(|e| agent_err(format!("{e}; fix it or pass {hint}")));
            }
            Err(e) if e.is_forbidden() => {
                return Err(agent_err(format!(
                    "the control plane refuses to share its cluster settings ({NAMESPACE}/{NAME}: \
                     {e}); it predates them: upgrade it, or pass {hint}"
                )));
            }
            Err(e) if e.is_not_found() => "not published yet".to_owned(),
            Err(e) => e.to_string(),
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(agent_err(format!(
                "no cluster settings from the control plane after {}s ({NAMESPACE}/{NAME}: {last}); \
                 pass {hint}",
                wait.as_secs()
            )));
        }
        if attempt % LOG_EVERY == 0 {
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

/// Fills what `needs` asked for and `cfg` does not set itself.
pub fn apply(cfg: &mut AgentConfig, s: &NodeClusterConfig, needs: Needs) {
    if needs.dns {
        if cfg.cluster_dns.is_empty() {
            cfg.cluster_dns = vec![s.cluster_dns.to_string()];
        }
        if !cfg.cluster_domain_explicit {
            cfg.cluster_domain.clone_from(&s.cluster_domain);
        }
    }
    if cfg.pod_network.is_none() {
        cfg.pod_network = s.pod_network();
    }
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
        let needs = needed(&cfg, true);
        assert_eq!(
            needs,
            Needs {
                dns: true,
                pod_network: true
            }
        );
        apply(&mut cfg, &published(), needs);
        assert_eq!(cfg.cluster_dns, ["10.43.0.10"]);
        assert_eq!(cfg.cluster_domain, "rk.internal");
        let net = cfg.pod_network.unwrap_or_else(|| panic!("no pod network"));
        assert_eq!(
            (net.cluster.to_string(), net.mask),
            ("10.42.0.0/16".to_owned(), 24)
        );
    }

    #[test]
    fn explicit_flags_win_over_the_published_settings() {
        let both = [
            "--cluster-dns",
            "10.96.0.53",
            "--cluster-domain",
            "example.org",
        ];
        // An external CNI (or none) with both DNS flags and no native
        // enforcement: nothing to read.
        let mut off = both.to_vec();
        off.extend(["--network-policy", "off"]);
        assert!(!needed(&parse(&off), false).any(), "nothing left to fetch");
        // F-207: native enforcement (the default) needs the cluster pool for
        // its fail-closed gate, whatever the CNI.
        assert_eq!(
            needed(&parse(&both), false),
            Needs {
                dns: false,
                pod_network: true
            }
        );
        // The managed default network still needs the pod network policy.
        let mut cfg = parse(&both);
        let needs = needed(&cfg, true);
        assert_eq!(
            needs,
            Needs {
                dns: false,
                pod_network: true
            }
        );
        apply(&mut cfg, &published(), needs);
        assert!(cfg.pod_network.is_some());
        assert_eq!(cfg.cluster_dns, ["10.96.0.53"]);
        assert_eq!(cfg.cluster_domain, "example.org");
        // ... unless it is configured on the command line (F-140).
        let mut with_cidr = both.to_vec();
        with_cidr.extend([
            "--cluster-cidr",
            "10.50.0.0/16",
            "--node-cidr-mask-size",
            "25",
        ]);
        let mut cfg = parse(&with_cidr);
        let needs = needed(&cfg, true);
        assert!(!needs.any());
        apply(&mut cfg, &published(), needs);
        let net = cfg.pod_network.unwrap_or_else(|| panic!("no pod network"));
        assert_eq!(
            (net.cluster.to_string(), net.mask),
            ("10.50.0.0/16".to_owned(), 25)
        );

        let mut cfg = parse(&["--cluster-domain", "example.org", "--network-policy", "off"]);
        let needs = needed(&cfg, false);
        assert!(needs.dns && !needs.pod_network);
        apply(&mut cfg, &published(), needs);
        assert_eq!(cfg.cluster_dns, ["10.43.0.10"]);
        assert_eq!(cfg.cluster_domain, "example.org");
    }

    #[test]
    fn cluster_cidr_flags_are_validated() {
        let cfg = parse(&["--cluster-cidr", "10.60.0.0/16"]);
        let net = cfg.pod_network.unwrap_or_else(|| panic!("no pod network"));
        assert_eq!(net.mask, 24, "default block size");
        for bad in [
            &["--node-cidr-mask-size", "24"][..],
            &["--cluster-cidr", "10.60.0.1/16"][..],
            &[
                "--cluster-cidr",
                "10.60.0.0/16",
                "--node-cidr-mask-size",
                "8",
            ][..],
            &["--cluster-cidr", "fd00::/48"][..],
        ] {
            let mut args: Vec<String> = [
                "--server",
                "https://10.0.0.1:6443",
                "--ca-cert",
                "/ca.crt",
                "--bootstrap-token",
                "abcdef.0123456789abcdef",
                "--node-name",
                "w1",
            ]
            .map(str::to_owned)
            .to_vec();
            args.extend(bad.iter().map(|s| (*s).to_owned()));
            assert!(parse_args(&args).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hints_name_the_flags_that_replace_the_read() {
        let dns = Needs {
            dns: true,
            pod_network: false,
        }
        .flags_hint();
        assert!(
            dns.contains("--cluster-dns") && !dns.contains("--cluster-cidr"),
            "{dns}"
        );
        let net = Needs {
            dns: false,
            pod_network: true,
        }
        .flags_hint();
        assert!(
            net.contains("--cluster-cidr") && net.contains("--cni-conf-dir"),
            "{net}"
        );
        assert!(!net.contains("--cluster-dns"), "{net}");
    }

    #[test]
    fn fake_runtime_and_foreign_control_planes_read_only_what_the_network_needs() {
        assert!(!needed(&parse(&["--fake-runtime"]), false).any());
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
        assert!(
            !needed(&cfg, false).any(),
            "a --kubeconfig node keeps the host fallback"
        );
        // F-140: the managed network needs a trusted policy in every mode.
        assert_eq!(
            needed(&cfg, true),
            Needs {
                dns: false,
                pod_network: true
            }
        );
    }

    /// F-189: a default enforcing agent follows the control plane's `off`
    /// (not enforced, stale table removed; a fake backend is never cleaned),
    /// an explicit `--network-policy=native` there is refused, and a native
    /// control plane or one that predates the key changes nothing.
    #[test]
    fn netpol_follows_the_published_mode_unless_explicit() {
        use std::sync::Arc;

        use rk_proxy::rk_proxy_nft::FakeNftBackend;

        let mode = |m: Option<NetworkPolicyMode>| {
            let mut s = published();
            s.network_policy = m;
            s
        };
        let off = mode(Some(NetworkPolicyMode::Off));
        let dbg = |c: &AgentConfig| format!("{:?}", c.network_policy);

        let mut cfg = parse(&[]);
        assert!(netpol_needed(&cfg), "default native on a real runtime");
        for keep in [None, Some(NetworkPolicyMode::Native)] {
            apply_netpol(&mut cfg, &mode(keep)).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(dbg(&cfg), "Native", "{keep:?}");
        }
        apply_netpol(&mut cfg, &off).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dbg(&cfg), "OffRemoveStale");
        assert!(!netpol_needed(&cfg), "nothing left to decide");

        let mut fake = parse(&[]);
        fake.network_policy = AgentNetpol::Fake(Arc::new(FakeNftBackend::new()));
        apply_netpol(&mut fake, &off).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dbg(&fake), "Off", "a fake backend never touches the host");

        let mut explicit = parse(&["--network-policy", "native"]);
        assert!(explicit.network_policy_explicit);
        let e = apply_netpol(&mut explicit, &off).expect_err("explicit native vs off");
        assert!(e.to_string().contains("--network-policy=off"), "{e}");
        assert_eq!(dbg(&explicit), "Native", "unchanged");

        assert!(!netpol_needed(&parse(&["--network-policy", "off"])));
        let mut kubeconfig_node = parse(&[]);
        kubeconfig_node.bootstrap = BootstrapSource::NodeKubeconfig("/k".into());
        assert!(
            !netpol_needed(&kubeconfig_node),
            "no published settings to read"
        );
    }
}
