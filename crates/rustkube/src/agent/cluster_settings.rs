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
//! F-227: an object without the mode (a server that predates the key, or
//! an older HA voter whose leader term rewrote the object wholesale during
//! a rolling upgrade, F-139) is "unknown", never "off": this node keeps its
//! own mode and warns ([`netpol_mode_unknown`]). The overlay identity is
//! the same ([`overlay_unknown`]): absent, partial or invalid keys keep this
//! node's backend / VNI / port flags (or defaults) with a warning, never
//! host-gw, a mismatch or a refusal.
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
//!
//! F-207: the published pool is never read for native NetworkPolicy alone:
//! an external CNI's real pod range may differ from it. The enforcer's
//! fail-closed gate covers the managed network's pool (read here), else an
//! explicit `--cluster-cidr` / `--pod-cidr`, else this Node's
//! `spec.podCIDRs`, with new pod networks held (`Ready=False` naming the
//! flags) until they are programmed (`netpol_gate_cidrs` in the agent). A
//! control plane older than the agent fails the read with
//! [`UPGRADE_FIRST`].

use std::time::Duration;

use rk_api_core::ConfigMap;
use rk_client_api::{GetOptions, NamespaceScope, RkClient};
use rk_controller_manager::resource::Kube;
use rustkube_server_single::node_config::{
    KEY_NETWORK_POLICY, KEY_POD_NETWORK_BACKEND, KEY_VXLAN_PORT, KEY_VXLAN_VNI, NAME, NAMESPACE,
    NodeClusterConfig, PublishedOverlay,
};

use rk_proxy::NetworkPolicyMode;

use super::{AgentConfig, AgentError, AgentNetpol, BootstrapSource, agent_err, enroll_ctx};

/// The Kubernetes version-skew rule, named when the control plane is older
/// than this agent (F-207): its settings never appear, so the agent fails
/// within [`WAIT`] instead of hanging.
pub const UPGRADE_FIRST: &str = "upgrade the control plane first (control plane before nodes, the Kubernetes version-skew rule)";

/// How long the agent waits for a control plane that has not published the
/// settings yet (an HA control plane writes them once a controller manager
/// is elected).
pub const WAIT: Duration = Duration::from_secs(120);
/// How long the agent waits when it reads the settings only for the overlay
/// identity ([`overlay_check`]; every other setting was given).
pub const OVERLAY_WAIT: Duration = Duration::from_secs(10);
// D 6/7 (a): the overlay-only read stays short and never outwaits a fatal one.
const _: () = assert!(OVERLAY_WAIT.as_secs() <= 10 && OVERLAY_WAIT.as_secs() < WAIT.as_secs());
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
    if let Some(w) = netpol_mode_unknown(cfg, s) {
        rustkube_server_single::log::warn("agent", "netpol_mode_unknown", w);
        return Ok(());
    }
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

/// F-227: the warning when `s` does not carry the control plane's
/// NetworkPolicy mode (`None`: it does). Absent is unknown, never `off`:
/// `cfg` keeps the mode of its flags (or the default) and neither stops
/// enforcing nor refuses to start.
#[must_use]
pub fn netpol_mode_unknown(cfg: &AgentConfig, s: &NodeClusterConfig) -> Option<String> {
    s.network_policy.is_none().then(|| {
        format!(
            "{NAMESPACE}/{NAME} has no {KEY_NETWORK_POLICY} (a control plane older than this \
             agent, or an older server rewrote it during a rolling upgrade): the control plane's \
             NetworkPolicy mode is unknown, not treated as off; keeping this node's {:?} from its \
             flags or the default",
            cfg.network_policy
        )
    })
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
/// differs (kept: `auto` beside `vxlan` is valid), or when an explicit
/// `--vxlan-vni` / `--vxlan-port` differs from a host-gw control plane's
/// (unused there: kept).
///
/// # Errors
/// An overlay node whose `--vxlan-vni` / `--vxlan-port` differs from an
/// overlay control plane's: its VXLAN packets would be dropped by every
/// node that took the cluster's.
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
    if !o.backend.uses_overlay() || (o.vxlan.vni, o.vxlan.port) == (p.vni, p.port) {
        return Ok(warning);
    }
    // D 2/7: a host-gw control plane publishes VXLAN values it never uses;
    // its workers' explicit ones are the only identity in play.
    if !p.backend.uses_overlay() {
        return Ok(Some(format!(
            "--vxlan-vni {} / --vxlan-port {} differ from the host-gw control plane's unused VNI \
             {} / UDP port {} ({NAMESPACE}/{NAME}); kept: give every node that runs the overlay \
             the same values",
            o.vxlan.vni, o.vxlan.port, p.vni, p.port
        )));
    }
    Err(format!(
        "--vxlan-vni {} / --vxlan-port {} differ from the control plane's VXLAN VNI {} / UDP port \
         {} ({NAMESPACE}/{NAME}): VXLAN packets between this node and the others would be \
         dropped; omit --vxlan-vni / --vxlan-port to use the cluster's, or give every node, the \
         control plane included, the same values",
        o.vxlan.vni, o.vxlan.port, p.vni, p.port
    ))
}

/// F-227 overlay half (D 3/7, 4/7): the warning for a published object
/// without a usable overlay identity (an older server, an older HA voter's
/// leader term that rewrote it wholesale, F-139, or a partial / invalid
/// key set). `cfg` keeps its backend / VNI / port from its flags or the
/// defaults: unknown, never host-gw, a mismatch or a refusal.
#[must_use]
pub fn overlay_unknown(cfg: &AgentConfig, s: &NodeClusterConfig) -> Option<String> {
    if s.overlay.is_some() {
        return None;
    }
    let why = s.overlay_invalid.as_deref().map_or_else(
        || {
            format!(
                "has no {KEY_POD_NETWORK_BACKEND} / {KEY_VXLAN_VNI} / {KEY_VXLAN_PORT} (a control \
                 plane older than this agent, or an older server rewrote it during a rolling \
                 upgrade)"
            )
        },
        |e| format!("ignored: {e}"),
    );
    let o = &cfg.pod_overlay;
    Some(format!(
        "{NAMESPACE}/{NAME} {why}: the cluster's pod network backend and VXLAN identity are \
         unknown, not treated as host-gw or a mismatch; --pod-network-backend {} / --vxlan-vni {} \
         / --vxlan-port {} kept from flags/defaults",
        o.backend, o.vxlan.vni, o.vxlan.port
    ))
}

/// The published overlay identity for [`apply_overlay`] when `wanted` (the
/// managed network reads it), warning ([`overlay_unknown`]) when the object
/// carries none usable.
pub fn take_overlay(
    cfg: &AgentConfig,
    s: &NodeClusterConfig,
    wanted: bool,
) -> Option<PublishedOverlay> {
    if !wanted {
        return None;
    }
    if let Some(w) = overlay_unknown(cfg, s) {
        rustkube_server_single::log::warn("agent", "cluster_overlay_unknown", w);
    }
    s.overlay
}

/// D 6/7 (a): the overlay identity of a read made without a fatal need
/// (only for it, [`OVERLAY_WAIT`], and/or the NetworkPolicy mode). A read
/// that failed keeps this node's flags with a warning: never fatal. `None`
/// unless `wanted` ([`overlay_check`]).
pub fn overlay_from_read(
    cfg: &AgentConfig,
    read: Result<&NodeClusterConfig, &AgentError>,
    wanted: bool,
) -> Option<PublishedOverlay> {
    if !wanted {
        return None;
    }
    match read {
        Ok(s) => take_overlay(cfg, s, true),
        Err(e) => {
            rustkube_server_single::log::warn(
                "agent",
                "cluster_overlay_unknown",
                format!(
                    "keeping the pod network flags: {}",
                    rustkube_server_single::log::quote_value(&e.to_string())
                ),
            );
            None
        }
    }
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
                     {e}): it is older than this agent; {UPGRADE_FIRST}, or pass {hint}"
                )));
            }
            Err(e) if e.is_not_found() => "not published yet".to_owned(),
            Err(e) => e.to_string(),
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(agent_err(format!(
                "no cluster settings from the control plane after {}s ({NAMESPACE}/{NAME}: {last}): \
                 a control plane older than this agent does not publish them; {UPGRADE_FIRST}, \
                 or pass {hint}",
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

/// Fills what `needs` asked for and `cfg` does not set itself. F-242: the
/// published pool is taken only when [`Needs::pod_network`] asked for it
/// (the managed default network); a DNS-only read never sets
/// [`AgentConfig::pod_network`], which would make it the fail-closed gate's
/// IPv4 range in place of an external CNI's real Node range.
pub fn apply(cfg: &mut AgentConfig, s: &NodeClusterConfig, needs: Needs) {
    if needs.dns {
        if cfg.cluster_dns.is_empty() {
            cfg.cluster_dns = vec![s.cluster_dns.to_string()];
        }
        if !cfg.cluster_domain_explicit {
            cfg.cluster_domain.clone_from(&s.cluster_domain);
        }
    }
    if needs.pod_network && cfg.pod_network.is_none() {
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

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn l2_settings_retry_a_transient_read_and_reuse_published_values() {
        use rk_client_api::{
            ClientError, ContentFormat, ObjectRef, RawObject, ResourceObject as _,
        };
        use rustkube_server_single::lb::{KEY_LB_MODE, KEY_LB_POOLS};

        let client = rk_client_api::mock::MockClient::new();
        let target = ObjectRef::new(
            Kube::<ConfigMap>::gvr(),
            NamespaceScope::Namespaced(NAMESPACE.to_owned()),
            NAME,
        );
        let mut cm = ConfigMap::default();
        cm.metadata.name = NAME.to_owned();
        cm.metadata.namespace = NAMESPACE.to_owned();
        cm.data = Some(std::collections::BTreeMap::from([
            (KEY_LB_MODE.to_owned(), "l2".to_owned()),
            (
                KEY_LB_POOLS.to_owned(),
                "default=10.9.0.10-10.9.0.11".to_owned(),
            ),
        ]));
        let body = Kube::new(cm)
            .encode(ContentFormat::Protobuf)
            .expect("encode");
        client
            .seed_object(&target, RawObject::from_body(body))
            .expect("seed");
        client.inject_error(
            target.api_path().expect("path"),
            ClientError::transport("reset"),
        );
        let lb = crate::agent::lb_settings(&client, None)
            .await
            .expect("retry");
        assert_eq!(client.recorded_calls().len(), 2);
        assert_eq!(lb.mode, rk_lb::LbMode::L2);
        let cached = crate::agent::lb_settings(&client, Some(lb.clone())).await;
        assert_eq!(cached, Some(lb));
        assert_eq!(client.recorded_calls().len(), 2);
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
        // F-242: a DNS-only read never takes the published pool.
        assert_eq!(
            cfg.pod_network, None,
            "a DNS-only read must not set the pod network pool"
        );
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

    /// F-207: a control plane older than this agent publishes no settings:
    /// the read fails within its bound (never hangs) and names the
    /// version-skew rule (control plane first) and the replacing flags.
    #[tokio::test]
    async fn an_older_control_plane_fails_the_read_naming_the_skew_rule() {
        let client = rk_client_api::mock::MockClient::new();
        let needs = Needs {
            dns: false,
            pod_network: true,
        };
        let wait = Duration::from_secs(3);
        let err = tokio::time::timeout(wait + Duration::from_secs(30), fetch(&client, wait, needs))
            .await
            .expect("bounded by its wait")
            .expect_err("nothing published")
            .to_string();
        assert!(err.contains("upgrade the control plane first"), "{err}");
        assert!(err.contains("--cluster-cidr"), "{err}");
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
    }

    /// D 2/7: a host-gw control plane's VNI / port are unused defaults; an
    /// overlay worker's explicit ones are kept with a warning, never refused.
    #[test]
    fn explicit_vxlan_flags_beside_a_host_gw_control_plane_are_kept_with_a_warning() {
        use rustkube_server_single::pod_overlay::PodNetworkBackend;
        let gw = published_overlay("host-gw", "1", "8472");
        for backend in ["auto", "vxlan"] {
            let mut cfg = parse(&["--pod-network-backend", backend, "--vxlan-port", "8473"]);
            let w = apply_overlay(&mut cfg, gw.overlay)
                .unwrap_or_else(|e| panic!("{backend}: refused: {e}"))
                .unwrap_or_else(|| panic!("{backend}: no warning"));
            assert!(w.contains("unused") && w.contains("8473"), "{w}");
            assert_ne!(cfg.pod_overlay.backend, PodNetworkBackend::HostGw);
            assert_eq!(
                (cfg.pod_overlay.vxlan.vni, cfg.pod_overlay.vxlan.port),
                (1, 8473)
            );
        }
        // An overlay control plane still refuses the same flags.
        let p = published_overlay("auto", "1", "8472");
        let mut cfg = parse(&["--pod-network-backend", "auto", "--vxlan-port", "8473"]);
        let e = apply_overlay(&mut cfg, p.overlay).expect_err("mismatch");
        assert!(e.contains("the control plane included"), "{e}");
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

    /// F-227: during an HA rolling upgrade an older voter's leader term
    /// rewrites the published object wholesale (F-139) and drops
    /// `networkPolicy`. Absent is unknown, not `off`: a default or explicit
    /// native agent keeps enforcing (and starts), a flag-off agent stays
    /// off, each with a warning; the next new term's `off` applies again.
    #[test]
    fn a_netpol_mode_dropped_mid_upgrade_keeps_the_flags_with_a_warning() {
        use rustkube_server_single::config::ServerConfig;

        let mut server = ServerConfig::new("/x");
        server.network_policy = NetworkPolicyMode::Off;
        let data = NodeClusterConfig::from_server(&server)
            .unwrap_or_else(|e| panic!("{e}"))
            .to_data();
        assert!(
            data.contains_key(KEY_NETWORK_POLICY),
            "a new server publishes it"
        );
        let present = NodeClusterConfig::from_data(&data).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(netpol_mode_unknown(&parse(&[]), &present), None);
        // An older leader term rewrote the object without the key.
        let mut old = data.clone();
        old.remove(KEY_NETWORK_POLICY);
        let dropped = NodeClusterConfig::from_data(&old).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dropped.network_policy, None);
        let dbg = |c: &AgentConfig| format!("{:?}", c.network_policy);
        for (flags, kept) in [
            (&[][..], "Native"),
            (&["--network-policy", "native"][..], "Native"),
            (&["--network-policy", "off"][..], "OffRemoveStale"),
        ] {
            let mut cfg = parse(flags);
            let w = netpol_mode_unknown(&cfg, &dropped)
                .unwrap_or_else(|| panic!("{flags:?}: an absent mode must warn"));
            assert!(
                w.contains(KEY_NETWORK_POLICY)
                    && w.contains("not treated as off")
                    && w.contains(kept),
                "{flags:?}: {w}"
            );
            apply_netpol(&mut cfg, &dropped)
                .unwrap_or_else(|e| panic!("{flags:?}: an absent mode must not refuse start: {e}"));
            assert_eq!(dbg(&cfg), kept, "{flags:?}: an absent mode is not off");
        }
        // The next new leader term publishes off again: it applies.
        let mut cfg = parse(&[]);
        apply_netpol(&mut cfg, &present).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dbg(&cfg), "OffRemoveStale");
    }

    /// F-227 overlay half (D 3/7): an older voter's leader term drops the
    /// overlay keys mid-upgrade. Absent is unknown: a worker keeps its own
    /// backend / VNI / port (flags or defaults) with a warning naming the
    /// keys, never host-gw, a mismatch or a refusal; the next new term's
    /// values apply again.
    #[test]
    fn an_overlay_identity_dropped_mid_upgrade_keeps_the_flags_with_a_warning() {
        use rustkube_server_single::pod_overlay::PodNetworkBackend;
        let present = published_overlay("vxlan", "1", "8472");
        assert_eq!(overlay_unknown(&parse(&[]), &present), None);
        let mut old = present.to_data();
        for k in [KEY_POD_NETWORK_BACKEND, KEY_VXLAN_VNI, KEY_VXLAN_PORT] {
            old.remove(k);
        }
        let dropped = NodeClusterConfig::from_data(&old).unwrap_or_else(|e| panic!("{e}"));
        for (flags, kept) in [
            (&[][..], (PodNetworkBackend::HostGw, 1, 8472)),
            (
                &[
                    "--pod-network-backend",
                    "vxlan",
                    "--vxlan-vni",
                    "7",
                    "--vxlan-port",
                    "4789",
                ][..],
                (PodNetworkBackend::Vxlan, 7, 4789),
            ),
        ] {
            let mut cfg = parse(flags);
            let w = overlay_unknown(&cfg, &dropped)
                .unwrap_or_else(|| panic!("{flags:?}: an absent overlay must warn"));
            assert!(
                w.contains(KEY_POD_NETWORK_BACKEND)
                    && w.contains("not treated as host-gw")
                    && w.contains("kept from flags/defaults"),
                "{flags:?}: {w}"
            );
            let taken = take_overlay(&cfg, &dropped, true);
            assert_eq!(
                apply_overlay(&mut cfg, taken),
                Ok(None),
                "{flags:?}: an absent overlay must not refuse start"
            );
            let o = &cfg.pod_overlay;
            assert_eq!((o.backend, o.vxlan.vni, o.vxlan.port), kept, "{flags:?}");
        }
        // The next new leader term publishes them again: they apply.
        let mut cfg = parse(&[]);
        let taken = take_overlay(&cfg, &present, true);
        assert_eq!(apply_overlay(&mut cfg, taken), Ok(None));
        assert_eq!(cfg.pod_overlay.backend, PodNetworkBackend::Vxlan);
    }

    /// D 6/7 (a): a control plane that never shares its settings fails the
    /// overlay-only read within [`OVERLAY_WAIT`]'s kind of bound, and the
    /// agent keeps its flags: never fatal, never host-gw.
    #[tokio::test]
    async fn an_overlay_only_read_that_fails_keeps_the_flags() {
        use rustkube_server_single::pod_overlay::PodNetworkBackend;
        let client = rk_client_api::mock::MockClient::new();
        let wait = Duration::from_secs(3);
        let e = tokio::time::timeout(
            wait + Duration::from_secs(30),
            fetch(&client, wait, Needs::default()),
        )
        .await
        .expect("bounded by its wait")
        .expect_err("nothing published");
        let mut cfg = parse(&["--pod-network-backend", "vxlan", "--vxlan-port", "4789"]);
        assert!(overlay_check(&cfg, true));
        let published = overlay_from_read(&cfg, Err(&e), true);
        assert_eq!(published, None);
        assert_eq!(apply_overlay(&mut cfg, published), Ok(None));
        let o = &cfg.pod_overlay;
        assert_eq!((o.backend, o.vxlan.port), (PodNetworkBackend::Vxlan, 4789));
        // A read that succeeds hands its identity on.
        let p = published_overlay("vxlan", "1", "4789");
        assert_eq!(overlay_from_read(&cfg, Ok(&p), true), p.overlay);
        // ... only when the managed network reads it.
        assert_eq!(overlay_from_read(&cfg, Ok(&p), false), None);
    }

    /// D 4/7: a partial or invalid overlay key set warns with the reason and
    /// keeps the flags, while DNS / the pod network policy still apply.
    #[test]
    fn a_bad_overlay_key_set_is_named_and_ignored_alone() {
        let mut data = published_overlay("vxlan", "1", "8472").to_data();
        data.insert(KEY_VXLAN_VNI.to_owned(), "0".to_owned());
        let s = NodeClusterConfig::from_data(&data).unwrap_or_else(|e| panic!("{e}"));
        let mut cfg = parse(&["--vxlan-port", "4789"]);
        let w = overlay_unknown(&cfg, &s).unwrap_or_else(|| panic!("no warning"));
        assert!(
            w.contains("ignored: invalid vxlanVNI") && w.contains("--vxlan-port 4789"),
            "{w}"
        );
        let needs = needed(&cfg, true);
        apply(&mut cfg, &s, needs);
        assert_eq!(cfg.cluster_domain, "rk.internal");
        let taken = take_overlay(&cfg, &s, true);
        assert_eq!(apply_overlay(&mut cfg, taken), Ok(None));
        assert_eq!(cfg.pod_overlay.vxlan.port, 4789);
    }
}
