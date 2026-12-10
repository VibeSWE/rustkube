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
//! F-140/F-144: the RustKube-managed default pod network (decided first,
//! from the CNI dirs alone) needs a trusted pod network policy in every
//! credential mode: `--cluster-cidr` / `--node-cidr-mask-size`, else the
//! published object. Without either the agent refuses to start rather
//! than program routes and masquerade from Node objects alone. An external
//! CNI (`--cni-conf-dir`, an installed conflist) never needs it.
//!
//! The managed network also takes the cluster-wide pod network backend,
//! VXLAN VNI and UDP port ([`apply_overlay`]): any of them not given on the
//! command line comes from the control plane, and a `--vxlan-vni` /
//! `--vxlan-port` that differs from the control plane's refuses to start
//! (VXLAN packets between the two would be dropped). An older control
//! plane that does not publish them, or none at all, keeps the flags.

use std::time::Duration;

use rk_api_core::ConfigMap;
use rk_client_api::{GetOptions, NamespaceScope, RkClient};
use rk_controller_manager::resource::Kube;
use rustkube_server_single::node_config::{NAME, NAMESPACE, NodeClusterConfig, PublishedOverlay};

use super::{AgentConfig, AgentError, agent_err, enroll_ctx};

/// How long the agent waits for a control plane that has not published the
/// settings yet (an HA control plane writes them once a controller manager
/// is elected).
pub const WAIT: Duration = Duration::from_secs(120);
/// How long the agent waits when it reads the settings only for the overlay
/// identity ([`overlay_check`]; every other setting was given).
pub const OVERLAY_WAIT: Duration = Duration::from_secs(10);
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
        pod_network: managed && cfg.pod_network.is_none(),
    }
}

/// Which of `--pod-network-backend` / `--vxlan-vni` / `--vxlan-port` were
/// given on the command line (kept over the published values).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OverlayGiven {
    /// `--pod-network-backend`.
    pub backend: bool,
    /// `--vxlan-vni`.
    pub vni: bool,
    /// `--vxlan-port`.
    pub port: bool,
}

/// Whether `cfg` reads the published overlay identity (the managed default
/// network on a RustKube control plane), even with every other setting
/// given.
#[must_use]
pub const fn overlay_check(cfg: &AgentConfig, managed: bool) -> bool {
    managed && cfg.cluster_settings_from_server
}

/// Takes the published backend / VNI / port for every one of them not
/// given; returns a warning when an explicit `--pod-network-backend`
/// differs (kept: `auto` beside `vxlan` is valid).
///
/// # Errors
/// An overlay node whose `--vxlan-vni` / `--vxlan-port` differs from the
/// control plane's: its VXLAN packets would be dropped by every other node.
pub fn apply_overlay(
    cfg: &mut AgentConfig,
    published: Option<PublishedOverlay>,
) -> Result<Option<String>, String> {
    let Some(p) = published else {
        return Ok(None);
    };
    let given = cfg.pod_overlay_given;
    let o = &mut cfg.pod_overlay;
    let mut warning = None;
    if !given.backend {
        o.backend = p.backend;
    } else if o.backend != p.backend {
        warning = Some(format!(
            "--pod-network-backend {} differs from the control plane's {} ({NAMESPACE}/{NAME}); \
             kept",
            o.backend, p.backend
        ));
    }
    if !given.vni {
        o.vxlan.vni = p.vni;
    }
    if !given.port {
        o.vxlan.port = p.port;
    }
    if o.backend.uses_overlay() && (o.vxlan.vni, o.vxlan.port) != (p.vni, p.port) {
        return Err(format!(
            "--vxlan-vni {} / --vxlan-port {} differ from the control plane's VXLAN VNI {} / UDP \
             port {} ({NAMESPACE}/{NAME}): VXLAN packets between this node and the others would \
             be dropped; omit --vxlan-vni / --vxlan-port to use the cluster's, or give every node \
             the same values",
            o.vxlan.vni, o.vxlan.port, p.vni, p.port
        ));
    }
    Ok(warning)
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
        // An external CNI (or none) with both DNS flags: nothing to read.
        assert!(!needed(&parse(&both), false).any(), "nothing left to fetch");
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

        let mut cfg = parse(&["--cluster-domain", "example.org"]);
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

    fn published_overlay(backend: &str, vni: &str, port: &str) -> NodeClusterConfig {
        let mut data = published().to_data();
        for (k, v) in [
            ("podNetworkBackend", backend),
            ("vxlanVNI", vni),
            ("vxlanPort", port),
        ] {
            data.insert(k.to_owned(), v.to_owned());
        }
        NodeClusterConfig::from_data(&data).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn unset_overlay_flags_take_the_cluster_wide_backend_vni_and_port() {
        use rustkube_server_single::pod_overlay::PodNetworkBackend;
        let mut cfg = parse(&[]);
        assert!(overlay_check(&cfg, true) && !overlay_check(&cfg, false));
        let p = published_overlay("vxlan", "4096", "4789");
        assert_eq!(apply_overlay(&mut cfg, p.overlay), Ok(None));
        let o = &cfg.pod_overlay;
        assert_eq!(
            (
                o.backend,
                o.vxlan.vni,
                o.vxlan.port,
                o.vxlan.device.as_str()
            ),
            (PodNetworkBackend::Vxlan, 4096, 4789, "rk.vxlan")
        );
        // An older control plane publishes none: the flags (defaults) stay.
        let mut cfg = parse(&[]);
        assert_eq!(apply_overlay(&mut cfg, published().overlay), Ok(None));
        assert_eq!(cfg.pod_overlay, Default::default());
    }

    #[test]
    fn a_differing_vni_or_port_refuses_to_start_and_a_matching_one_is_fine() {
        let p = published_overlay("vxlan", "1", "8472");
        for flags in [&["--vxlan-vni", "7"][..], &["--vxlan-port", "8473"][..]] {
            let mut cfg = parse(flags);
            let e = apply_overlay(&mut cfg, p.overlay).expect_err("mismatch");
            assert!(
                e.contains("VNI 1 / UDP port 8472") && e.contains("would be dropped"),
                "{e}"
            );
        }
        let mut cfg = parse(&["--vxlan-vni", "1", "--vxlan-port", "8472"]);
        assert_eq!(apply_overlay(&mut cfg, p.overlay), Ok(None));
        // A host-gw node runs no overlay: its VXLAN flags cannot clash.
        let gw = published_overlay("host-gw", "1", "8472");
        let mut cfg = parse(&["--vxlan-port", "8473"]);
        assert_eq!(apply_overlay(&mut cfg, gw.overlay), Ok(None));
        // ... unless it asks for the overlay itself.
        let mut cfg = parse(&["--pod-network-backend", "auto", "--vxlan-port", "8473"]);
        assert!(apply_overlay(&mut cfg, gw.overlay).is_err());
    }

    #[test]
    fn an_explicit_backend_is_kept_with_a_warning() {
        use rustkube_server_single::pod_overlay::PodNetworkBackend;
        let p = published_overlay("vxlan", "1", "8472");
        let mut cfg = parse(&["--pod-network-backend", "auto"]);
        let w = apply_overlay(&mut cfg, p.overlay)
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("no warning"));
        assert!(w.contains("auto") && w.contains("vxlan"), "{w}");
        assert_eq!(cfg.pod_overlay.backend, PodNetworkBackend::Auto);
        let mut cfg = parse(&["--pod-network-backend", "vxlan"]);
        assert_eq!(apply_overlay(&mut cfg, p.overlay), Ok(None));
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
}
