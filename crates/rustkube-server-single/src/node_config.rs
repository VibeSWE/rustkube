//! Cluster settings a joined worker needs and cannot know on its own,
//! published by the control plane as `ConfigMap kube-system/`[`NAME`]
//! (F-124): the cluster DNS Service IP (`--cluster-dns`), the cluster domain
//! (`--cluster-domain`), the pod network with its per-Node block size
//! (`--pod-cidr`, `--node-cidr-mask-size`), how that network reaches
//! other Nodes ([`PublishedOverlay`]: `--pod-network-backend`,
//! `--vxlan-vni`, `--vxlan-port`; absent from an older server's object),
//! and (F-189) the NetworkPolicy mode (`--network-policy`): a worker left at
//! its default follows it, since under `off` the node-wide read grant its
//! native enforcer needs is removed.
//!
//! `rustkube agent` reads it with its node credentials after enrollment
//! (the agent-join authorizer grants every `system:node:*` exactly `get` on
//! this one object) and uses it for any setting not given on its command
//! line, so a worker started without `--cluster-dns` still gives
//! `ClusterFirst` pods the cluster resolver.
//!
//! Written like the CoreDNS add-on ([`crate::coredns`]): create-if-absent at
//! startup on a single-node server with agent join, and by the elected
//! `kube-controller-manager` Lease holder on every term of an HA control
//! plane; it is published even with `--no-coredns` (a user-deployed DNS
//! serves the same `--cluster-dns` IP). F-139: this server's flags are
//! authoritative: a stored object that differs (an edit, a restore, an
//! older server's spelling) is overwritten with them on every start / term,
//! so the policy workers trust is the one the allocator and route planner
//! use. F-157: only this server writes it (`authz::NodeConfigGuard`: every
//! other writer except `system:masters` break-glass is denied; a collection
//! `POST` is checked on its decoded name by `authz::NodeConfigCreateGuard`),
//! and a create that loses a race re-reads and reconciles the winner.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rk_api_core::ConfigMap;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions};
use rk_controller_manager::Kube;

use crate::bootstrap::create_if_absent;
use crate::config::{Ipv4Cidr, ServerConfig};
use crate::error::{ErrorCode, ServerError, err_bootstrap};
use crate::pod_overlay::{PodNetworkBackend, parse_port, parse_vni};

/// Namespace of [`NAME`].
pub const NAMESPACE: &str = "kube-system";
/// The published ConfigMap's name.
pub const NAME: &str = "rustkube-node-config";
/// Key: the cluster DNS Service IP.
pub const KEY_CLUSTER_DNS: &str = "clusterDNS";
/// Key: the cluster DNS domain.
pub const KEY_CLUSTER_DOMAIN: &str = "clusterDomain";
/// Key: the cluster pod network (every Node's `spec.podCIDR` is a block of it).
pub const KEY_CLUSTER_CIDR: &str = "clusterCIDR";
/// Key: the prefix length of each Node's pod CIDR block.
pub const KEY_NODE_CIDR_MASK_SIZE: &str = "nodeCIDRMaskSize";
/// Key: the server's NetworkPolicy mode (`native` / `off`; F-189). Optional:
/// an object published before it is read as "not stated".
pub const KEY_NETWORK_POLICY: &str = "networkPolicy";
/// Key: the pod network backend (`--pod-network-backend`).
pub const KEY_POD_NETWORK_BACKEND: &str = "podNetworkBackend";
/// Key: the VXLAN network identifier (`--vxlan-vni`).
pub const KEY_VXLAN_VNI: &str = "vxlanVNI";
/// Key: the VXLAN UDP port (`--vxlan-port`).
pub const KEY_VXLAN_PORT: &str = "vxlanPort";
/// Key: the server's `--service-node-port-range` (`start-end`). Optional: an
/// object published by an older server is read as `None` (default 30000-32767).
pub const KEY_SERVICE_NODE_PORT_RANGE: &str = "serviceNodePortRange";
/// Label stamped on the published object.
pub const LABEL: (&str, &str) = ("rustkube.io/addon", "node-config");

/// The settings carried by [`NAME`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeClusterConfig {
    /// Cluster DNS Service IP.
    pub cluster_dns: IpAddr,
    /// Cluster DNS domain (e.g. `cluster.local`).
    pub cluster_domain: String,
    /// Cluster pod network.
    pub cluster_cidr: Ipv4Cidr,
    /// Prefix length of each Node's block of [`Self::cluster_cidr`].
    pub node_cidr_mask_size: u8,
    /// The server's `--network-policy` (`None`: an object published by a
    /// server that predates [`KEY_NETWORK_POLICY`]).
    pub network_policy: Option<rk_proxy::NetworkPolicyMode>,
    /// How the pod network reaches other Nodes (`None`: an older server
    /// that does not publish it, or keys [`Self::overlay_invalid`] names).
    pub overlay: Option<PublishedOverlay>,
    /// D 4/7: why the published overlay keys were ignored (some missing, or
    /// one invalid): [`Self::overlay`] is then `None` and a reader keeps its
    /// own flags, while every other setting still parses.
    pub overlay_invalid: Option<String>,
    /// Service load balancers ([`crate::lb`]: mode, pools, failover
    /// timeout; `off` from an older server that does not publish them).
    pub lb: crate::lb::PublishedLb,
    /// Why the published load-balancer keys were ignored (a worker then
    /// runs no speaker and says so), while every other setting still parses.
    pub lb_invalid: Option<String>,
    /// The server's `--service-node-port-range` (`None` when absent from an
    /// older server's ConfigMap).
    pub service_node_port_range: Option<rk_apiserver::alloc::NodePortRange>,
}

/// The cluster-wide pod network backend and VXLAN identity: a worker takes
/// any of them it was not given, and refuses to start with a different
/// VNI or UDP port (VXLAN packets between them would be dropped). The
/// device name stays per node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedOverlay {
    /// `--pod-network-backend`.
    pub backend: PodNetworkBackend,
    /// `--vxlan-vni`.
    pub vni: u32,
    /// `--vxlan-port`.
    pub port: u16,
}

impl NodeClusterConfig {
    /// The settings of a server started with `cfg`.
    ///
    /// # Errors
    /// The `--node-cidr-mask-size` / `--pod-cidr` mismatch message.
    pub fn from_server(cfg: &ServerConfig) -> Result<Self, String> {
        let policy = cfg.node_cidr_policy()?;
        Ok(Self {
            cluster_dns: cfg.effective_cluster_dns_ip(),
            // F-138: the normalized spelling every reader accepts.
            cluster_domain: rk_kubelet::dns::normalize_cluster_domain(&cfg.cluster_domain)
                .unwrap_or_else(|| cfg.cluster_domain.clone()),
            cluster_cidr: cfg.pod_cidr,
            node_cidr_mask_size: policy.mask,
            network_policy: Some(cfg.network_policy),
            overlay: Some(PublishedOverlay {
                backend: cfg.pod_overlay.backend,
                vni: cfg.pod_overlay.vxlan.vni,
                port: cfg.pod_overlay.vxlan.port,
            }),
            overlay_invalid: None,
            lb: crate::lb::PublishedLb {
                mode: cfg.lb.mode,
                pools: cfg.lb.pool_set().map_err(|e| e.to_string())?,
                failover_timeout: (cfg.lb.mode == rk_lb::LbMode::L2)
                    .then_some(cfg.lb.failover_timeout),
            },
            lb_invalid: None,
            service_node_port_range: Some(cfg.service_node_port_range),
        })
    }

    /// The ConfigMap `data`.
    #[must_use]
    pub fn to_data(&self) -> BTreeMap<String, String> {
        let mut data = BTreeMap::from([
            (KEY_CLUSTER_DNS.to_owned(), self.cluster_dns.to_string()),
            (KEY_CLUSTER_DOMAIN.to_owned(), self.cluster_domain.clone()),
            (KEY_CLUSTER_CIDR.to_owned(), self.cluster_cidr.to_string()),
            (
                KEY_NODE_CIDR_MASK_SIZE.to_owned(),
                self.node_cidr_mask_size.to_string(),
            ),
        ]);
        if let Some(m) = self.network_policy {
            data.insert(KEY_NETWORK_POLICY.to_owned(), m.as_str().to_owned());
        }
        if self.lb.mode != rk_lb::LbMode::Off {
            data.insert(
                crate::lb::KEY_LB_MODE.to_owned(),
                self.lb.mode.as_str().to_owned(),
            );
            if !self.lb.pools.pools().is_empty() {
                data.insert(
                    crate::lb::KEY_LB_POOLS.to_owned(),
                    self.lb.pools.to_flags().join(";"),
                );
            }
            if let Some(t) = self.lb.failover_timeout {
                data.insert(
                    crate::lb::KEY_LB_FAILOVER_TIMEOUT.to_owned(),
                    t.as_millis().to_string(),
                );
            }
            if self.lb.pools.pools().iter().any(|p| p.avoid_buggy_ips) {
                data.insert(
                    crate::lb::KEY_LB_AVOID_BUGGY_IPS.to_owned(),
                    "true".to_owned(),
                );
            }
        }
        if let Some(o) = self.overlay {
            data.extend([
                (KEY_POD_NETWORK_BACKEND.to_owned(), o.backend.to_string()),
                (KEY_VXLAN_VNI.to_owned(), o.vni.to_string()),
                (KEY_VXLAN_PORT.to_owned(), o.port.to_string()),
            ]);
        }
        if let Some(r) = self.service_node_port_range {
            data.insert(KEY_SERVICE_NODE_PORT_RANGE.to_owned(), r.to_string());
        }
        data
    }

    /// Parses the ConfigMap `data` (every key required, each validated; the
    /// overlay keys all or none, else ignored: [`Self::overlay_invalid`]).
    ///
    /// # Errors
    /// A message naming the missing or invalid key.
    pub fn from_data(data: &BTreeMap<String, String>) -> Result<Self, String> {
        let get = |k: &str| {
            data.get(k)
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{NAMESPACE}/{NAME}: missing {k}"))
        };
        let bad = |k: &str, v: &str| format!("{NAMESPACE}/{NAME}: invalid {k} {v:?}");
        let dns = get(KEY_CLUSTER_DNS)?;
        let cluster_dns: IpAddr = dns
            .parse()
            .map_err(|e| format!("{}: {e}", bad(KEY_CLUSTER_DNS, dns)))?;
        if cluster_dns.is_unspecified() || cluster_dns.is_loopback() || cluster_dns.is_multicast() {
            return Err(bad(KEY_CLUSTER_DNS, dns));
        }
        let raw_domain = get(KEY_CLUSTER_DOMAIN)?;
        let domain = rk_kubelet::dns::normalize_cluster_domain(raw_domain)
            .ok_or_else(|| bad(KEY_CLUSTER_DOMAIN, raw_domain))?;
        let cidr = get(KEY_CLUSTER_CIDR)?;
        let cluster_cidr: Ipv4Cidr = cidr
            .parse()
            .map_err(|e| format!("{}: {e}", bad(KEY_CLUSTER_CIDR, cidr)))?;
        let mask = get(KEY_NODE_CIDR_MASK_SIZE)?;
        let node_cidr_mask_size: u8 = mask
            .parse()
            .ok()
            .filter(|&m| crate::node_ipam::NodeCidrPolicy::new(cluster_cidr, m).is_ok())
            .ok_or_else(|| bad(KEY_NODE_CIDR_MASK_SIZE, mask))?;
        let network_policy = match data.get(KEY_NETWORK_POLICY).map(|v| v.trim()) {
            None => None,
            Some(v) => Some(
                rk_proxy::NetworkPolicyMode::parse(v).ok_or_else(|| bad(KEY_NETWORK_POLICY, v))?,
            ),
        };
        let (overlay, overlay_invalid) = match overlay_from_data(data) {
            Ok(o) => (o, None),
            Err(e) => (None, Some(e)),
        };
        let (lb, lb_invalid) = match crate::lb::published(data) {
            Ok(lb) => (lb, None),
            Err(e) => (crate::lb::PublishedLb::default(), Some(e)),
        };
        let service_node_port_range = match data
            .get(KEY_SERVICE_NODE_PORT_RANGE)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
        {
            None => None,
            Some(v) => Some(
                v.parse::<rk_apiserver::alloc::NodePortRange>()
                    .map_err(|e| format!("{}: {e}", bad(KEY_SERVICE_NODE_PORT_RANGE, v)))?,
            ),
        };
        Ok(Self {
            cluster_dns,
            cluster_domain: domain,
            cluster_cidr,
            node_cidr_mask_size,
            network_policy,
            overlay,
            overlay_invalid,
            lb,
            lb_invalid,
            service_node_port_range,
        })
    }

    /// The pod network policy ([`crate::node_ipam::NodeCidrPolicy`]) every
    /// Node's `spec.podCIDR` must fit.
    #[must_use]
    pub fn pod_network(&self) -> Option<crate::node_ipam::NodeCidrPolicy> {
        crate::node_ipam::NodeCidrPolicy::new(self.cluster_cidr, self.node_cidr_mask_size).ok()
    }

    /// The ConfigMap to publish.
    #[must_use]
    pub fn object(&self) -> Kube<ConfigMap> {
        let mut cm = ConfigMap::default();
        NAMESPACE.clone_into(&mut cm.metadata.namespace);
        NAME.clone_into(&mut cm.metadata.name);
        cm.metadata.labels = Some(BTreeMap::from([(LABEL.0.to_owned(), LABEL.1.to_owned())]));
        cm.data = Some(self.to_data());
        Kube::new(cm)
    }
}

/// The overlay keys of `data`: all three or none (an older server).
///
/// # Errors
/// Why they are unusable (some missing, or one invalid), without the
/// object's name.
fn overlay_from_data(data: &BTreeMap<String, String>) -> Result<Option<PublishedOverlay>, String> {
    let keys = [KEY_POD_NETWORK_BACKEND, KEY_VXLAN_VNI, KEY_VXLAN_PORT];
    let vals = keys.map(|k| data.get(k).map(|v| v.trim()).filter(|v| !v.is_empty()));
    let bad = |k: &str, e: String| format!("invalid {k}: {e}");
    match vals {
        [None, None, None] => Ok(None),
        [Some(b), Some(v), Some(p)] => Ok(Some(PublishedOverlay {
            backend: b.parse().map_err(|e| bad(KEY_POD_NETWORK_BACKEND, e))?,
            vni: parse_vni(v).map_err(|e| bad(KEY_VXLAN_VNI, e))?,
            port: parse_port(p).map_err(|e| bad(KEY_VXLAN_PORT, e))?,
        })),
        _ => Err(format!(
            "{KEY_POD_NETWORK_BACKEND}, {KEY_VXLAN_VNI} and {KEY_VXLAN_PORT} come together (some \
             are missing)"
        )),
    }
}

/// `true` when a single-node server publishes [`NAME`] at startup: workers
/// can join it (`--enable-agent-join` / bootstrap tokens).
#[must_use]
pub(crate) fn at_bootstrap(cfg: &ServerConfig) -> bool {
    cfg.agent_join.is_some() && cfg.ha.is_none()
}

/// `true` when the elected HA controller manager publishes [`NAME`] on
/// every term.
#[must_use]
pub(crate) fn per_leader_term(cfg: &ServerConfig) -> bool {
    cfg.ha.is_some() && cfg.enable_controllers
}

/// Conflicting writes retried by [`ensure`] before it gives up.
const UPDATE_ATTEMPTS: usize = 3;

/// Publishes [`NAME`] from `cfg`: created when absent, overwritten (data
/// and our label; other metadata kept) when it differs (F-139: the server's
/// flags are authoritative).
///
/// # Errors
/// [`ServerError`] (`startup.coredns-addon-failed`) when the read or the
/// write fails.
pub(crate) async fn ensure<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &ServerConfig,
) -> Result<(), ServerError> {
    let want = NodeClusterConfig::from_server(cfg).map_err(config_err)?;
    publish(client, ctx, &want, false).await
}

/// [`ensure`] of `want`. `absent`: start as if the first read found nothing
/// (the create of a lost race).
async fn publish<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    want: &NodeClusterConfig,
    mut absent: bool,
) -> Result<(), ServerError> {
    let scope = NamespaceScope::Namespaced(NAMESPACE.to_owned());
    let mut attempt = 0;
    loop {
        attempt += 1;
        let read = if absent {
            absent = false;
            None
        } else {
            match client
                .get_typed::<Kube<ConfigMap>>(ctx, scope.clone(), NAME, &GetOptions::default())
                .await
            {
                Ok(have) => Some(have),
                Err(e) if e.is_not_found() => None,
                Err(e) => return Err(config_err(format!("get {NAMESPACE}/{NAME}: {e}"))),
            }
        };
        use rk_client_api::publication::{Operation, Writer, publish as with_publication};
        let Some(have) = read else {
            if attempt > UPDATE_ATTEMPTS {
                return Err(config_err(format!(
                    "{NAMESPACE}/{NAME} disappeared after each create"
                )));
            }
            let object = want.object();
            Box::pin(with_publication(
                Writer::NodeSettings,
                Operation::Create,
                &object.0,
                create_if_absent(client, ctx, &object, &format!("ConfigMap/{NAME}")),
            ))
            .await
            .map_err(|e| e.with_code(ErrorCode::CorednsAddonFailed))?;
            // F-157: `AlreadyExists` is success above, but the winner of a
            // create race may be another writer's: re-read and reconcile it
            // like any stored object.
            continue;
        };
        let Some(update) = reconciled(have, want) else {
            return Ok(());
        };
        match Box::pin(with_publication(
            Writer::NodeSettings,
            Operation::Update,
            &update.0,
            client.update_typed(ctx, &update, &UpdateOptions::default()),
        ))
        .await
        {
            Ok(_) => {
                crate::log::warn(
                    "node-config",
                    "reconciled",
                    format!(
                        "{NAMESPACE}/{NAME} differed from this server's flags; rewritten to \
                         clusterDNS={} clusterDomain={} clusterCIDR={} nodeCIDRMaskSize={} \
                         networkPolicy={}",
                        want.cluster_dns,
                        want.cluster_domain,
                        want.cluster_cidr,
                        want.node_cidr_mask_size,
                        want.network_policy
                            .map_or("unset", rk_proxy::NetworkPolicyMode::as_str)
                    ),
                );
                return Ok(());
            }
            Err(e) if (e.is_conflict() || e.is_not_found()) && attempt < UPDATE_ATTEMPTS => {}
            Err(e) => {
                return Err(config_err(format!(
                    "update {NAMESPACE}/{NAME} to this server's flags: {e} (delete the object, \
                     e.g. an immutable one, to republish)"
                )));
            }
        }
    }
}

/// The update that makes `have` publish `want` (`None`: it already does,
/// with our label). Keeps `have`'s metadata (resourceVersion precondition,
/// other labels and annotations); replaces the data.
fn reconciled(have: Kube<ConfigMap>, want: &NodeClusterConfig) -> Option<Kube<ConfigMap>> {
    let labelled = have
        .0
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(LABEL.0))
        .is_some_and(|v| v == LABEL.1);
    let data = have.0.data.clone().unwrap_or_default();
    if labelled && data == want.to_data() {
        return None;
    }
    let mut cm = have.0;
    cm.data = Some(want.to_data());
    cm.binary_data = None;
    cm.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(LABEL.0.to_owned(), LABEL.1.to_owned());
    Some(Kube::new(cm))
}

/// F-240: version of the key set a [`fingerprint`] covers. Bump it when
/// [`NodeClusterConfig::to_data`] gains or loses a key (and extend
/// [`FINGERPRINT_IDS`]): voters only compare fingerprints of the same
/// version, so a rolling upgrade that adds a key never looks like a
/// disagreement.
pub const FINGERPRINT_VERSION: u32 = 2;

/// F-240: the short id of each fingerprinted key (a key outside the table
/// is fingerprinted under its own name).
pub const FINGERPRINT_IDS: [(&str, &str); 9] = [
    (KEY_CLUSTER_DNS, "dns"),
    (KEY_CLUSTER_DOMAIN, "domain"),
    (KEY_CLUSTER_CIDR, "cidr"),
    (KEY_NODE_CIDR_MASK_SIZE, "mask"),
    (KEY_NETWORK_POLICY, "netpol"),
    (KEY_POD_NETWORK_BACKEND, "backend"),
    (KEY_VXLAN_VNI, "vni"),
    (KEY_VXLAN_PORT, "port"),
    (KEY_SERVICE_NODE_PORT_RANGE, "nodeport"),
];

/// FNV-1a 32 of `s`, as 8 hex digits.
fn short_hash(s: &str) -> String {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    format!("{h:08x}")
}

/// F-240: the settings fingerprint a voter carries in its apiserver lease:
/// `v<FINGERPRINT_VERSION>:<id>=<8 hex>,...` over the [`Self::to_data`]
/// pairs (sorted by id). It names which settings differ between two
/// voters without carrying their values (each voter logs its own).
///
/// [`Self::to_data`]: NodeClusterConfig::to_data
#[must_use]
pub fn fingerprint(c: &NodeClusterConfig) -> String {
    let mut parts: Vec<(String, String)> = c
        .to_data()
        .iter()
        .map(|(k, v)| {
            let id = FINGERPRINT_IDS
                .iter()
                .find(|(key, _)| key == k)
                .map_or(k.as_str(), |(_, id)| id);
            (id.to_owned(), short_hash(v))
        })
        .collect();
    parts.sort();
    let body = parts
        .iter()
        .map(|(id, h)| format!("{id}={h}"))
        .collect::<Vec<_>>()
        .join(",");
    format!("v{FINGERPRINT_VERSION}:{body}")
}

/// F-240: the [`fingerprint`] a voter started with `cfg` carries in its
/// lease, after logging its settings (`node_config_settings`) so an
/// operator told they disagree can compare the voters' logs. `None` when
/// the flags do not form settings (the start fails on them elsewhere).
#[must_use]
pub fn voter_settings_fingerprint(cfg: &ServerConfig) -> Option<String> {
    let c = NodeClusterConfig::from_server(cfg).ok()?;
    let fp = fingerprint(&c);
    let settings = c
        .to_data()
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ");
    crate::log::info(
        "node-config",
        "node_config_settings",
        format!("{settings} fingerprint={fp}"),
    );
    Some(fp)
}

/// F-240: parses a [`fingerprint`] into its version and `id -> hash` map
/// (`None`: malformed).
#[must_use]
pub fn parse_fingerprint(s: &str) -> Option<(u32, BTreeMap<String, String>)> {
    let (version, body) = s.trim().strip_prefix('v')?.split_once(':')?;
    let version = version.parse::<u32>().ok()?;
    let mut out = BTreeMap::new();
    for item in body.split(',').filter(|i| !i.is_empty()) {
        let (id, hash) = item.split_once('=')?;
        if out.insert(id.to_owned(), hash.to_owned()).is_some() {
            return None;
        }
    }
    Some((version, out))
}

/// F-240: the ids whose hashes differ between two parsed fingerprints
/// (present in only one included), sorted.
#[must_use]
pub fn fingerprint_diff(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<String> {
    let mut ids: Vec<String> = a
        .keys()
        .chain(b.keys())
        .filter(|id| a.get(*id) != b.get(*id))
        .cloned()
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

#[cold]
#[inline(never)]
fn config_err(msg: impl Into<String>) -> ServerError {
    err_bootstrap(format!("node config: {}", msg.into())).with_code(ErrorCode::CorednsAddonFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-240: fingerprints name the differing settings; the version covers
    /// exactly today's key set (bump [`FINGERPRINT_VERSION`] when it
    /// changes).
    #[test]
    fn fingerprints_name_differing_settings_and_cover_every_key() {
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.pod_overlay.backend = PodNetworkBackend::Vxlan;
        let a = NodeClusterConfig::from_server(&cfg).unwrap_or_else(|e| panic!("{e}"));
        let data = a.to_data();
        let keys: Vec<&str> = data.keys().map(String::as_str).collect();
        let mut ids: Vec<&str> = FINGERPRINT_IDS.iter().map(|(k, _)| *k).collect();
        ids.sort_unstable();
        assert_eq!(keys, ids, "to_data changed: bump FINGERPRINT_VERSION");
        let fa = fingerprint(&a);
        assert!(fa.starts_with("v2:backend="), "{fa}");
        assert_eq!(fingerprint(&a), fa, "deterministic");
        cfg.pod_overlay.vxlan.vni = 4242;
        cfg.cluster_domain = "rk.test".to_owned();
        let b = NodeClusterConfig::from_server(&cfg).unwrap_or_else(|e| panic!("{e}"));
        let (va, ma) = parse_fingerprint(&fa).unwrap_or_else(|| panic!("{fa}"));
        let (vb, mb) = parse_fingerprint(&fingerprint(&b)).unwrap_or_else(|| panic!("b"));
        assert_eq!((va, vb), (FINGERPRINT_VERSION, FINGERPRINT_VERSION));
        assert_eq!(fingerprint_diff(&ma, &mb), ["domain", "vni"]);
        assert!(fingerprint_diff(&ma, &ma).is_empty());
        assert_eq!(parse_fingerprint("x1:a=1"), None);
        assert_eq!(parse_fingerprint("v1:a=1,a=2"), None);
    }

    #[test]
    fn round_trips_the_server_flags() {
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        let c = NodeClusterConfig::from_server(&cfg).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.cluster_dns.to_string(), "10.96.0.10");
        assert_eq!(c.cluster_domain, "cluster.local");
        assert_eq!(c.cluster_cidr.to_string(), "10.244.0.0/16");
        assert_eq!(c.node_cidr_mask_size, 24);
        assert_eq!(c.network_policy, Some(rk_proxy::NetworkPolicyMode::Native));
        assert_eq!(
            c.overlay,
            Some(PublishedOverlay {
                backend: PodNetworkBackend::HostGw,
                vni: 1,
                port: 8472
            }),
            "the defaults are published too"
        );
        assert_eq!(NodeClusterConfig::from_data(&c.to_data()), Ok(c.clone()));

        cfg.cluster_dns = Some("10.43.0.53".parse().unwrap_or_else(|e| panic!("{e}")));
        "rk.internal".clone_into(&mut cfg.cluster_domain);
        let c = NodeClusterConfig::from_server(&cfg).unwrap_or_else(|e| panic!("{e}"));
        let obj = c.object();
        assert_eq!(obj.0.metadata.namespace, NAMESPACE);
        assert_eq!(obj.0.metadata.name, NAME);
        let data = obj.0.data.unwrap_or_default();
        assert_eq!(
            data.get(KEY_CLUSTER_DNS).map(String::as_str),
            Some("10.43.0.53")
        );
        assert_eq!(
            data.get(KEY_CLUSTER_DOMAIN).map(String::as_str),
            Some("rk.internal")
        );
        assert_eq!(NodeClusterConfig::from_data(&data), Ok(c));
    }

    #[test]
    fn lb_settings_round_trip_in_every_mode() {
        for mode in rk_lb::LbMode::ALL {
            let mut cfg = ServerConfig::new("/var/lib/rustkube");
            cfg.lb.mode = mode;
            if mode == rk_lb::LbMode::L2 {
                cfg.lb.pools = vec![
                    "198.51.100.240-198.51.100.255".to_owned(),
                    "v6=fd00::10-fd00::12".to_owned(),
                ];
                cfg.lb.avoid_buggy_ips = true;
                cfg.lb.failover_timeout = std::time::Duration::from_secs(6);
            }
            let c = NodeClusterConfig::from_server(&cfg).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(c.lb.mode, mode);
            assert_eq!(
                NodeClusterConfig::from_data(&c.to_data()),
                Ok(c.clone()),
                "{mode}"
            );
        }
    }

    #[test]
    fn from_data_rejects_missing_or_invalid_values() {
        let good = NodeClusterConfig::from_server(&ServerConfig::new("/x"))
            .unwrap_or_else(|e| panic!("{e}"))
            .to_data();
        for key in [
            KEY_CLUSTER_DNS,
            KEY_CLUSTER_DOMAIN,
            KEY_CLUSTER_CIDR,
            KEY_NODE_CIDR_MASK_SIZE,
        ] {
            let mut d = good.clone();
            d.remove(key);
            let e = NodeClusterConfig::from_data(&d).expect_err(key);
            assert!(e.contains(key), "{e}");
        }
        for (key, v) in [
            (KEY_CLUSTER_DNS, "kube-dns"),
            (KEY_CLUSTER_DNS, "0.0.0.0"),
            (KEY_CLUSTER_DNS, "127.0.0.1"),
            (KEY_CLUSTER_DOMAIN, "-bad.example"),
            (KEY_CLUSTER_DOMAIN, "a\nnameserver 1.1.1.1"),
            (KEY_CLUSTER_DOMAIN, "a..b"),
            (KEY_CLUSTER_CIDR, "10.244.0.0"),
            (KEY_NODE_CIDR_MASK_SIZE, "8"),
            (KEY_NODE_CIDR_MASK_SIZE, "31"),
            (KEY_NETWORK_POLICY, "external"),
            (KEY_NETWORK_POLICY, ""),
        ] {
            let mut d = good.clone();
            d.insert(key.to_owned(), v.to_owned());
            assert!(NodeClusterConfig::from_data(&d).is_err(), "{key}={v:?}");
        }
    }

    /// F-189: the server's `--network-policy` is published, and an object
    /// from a server that predates the key still parses (mode not stated).
    #[test]
    fn publishes_the_network_policy_mode_and_reads_legacy_objects() {
        use rk_proxy::NetworkPolicyMode;
        let mut cfg = ServerConfig::new("/x");
        cfg.network_policy = NetworkPolicyMode::Off;
        let c = NodeClusterConfig::from_server(&cfg).unwrap_or_else(|e| panic!("{e}"));
        let mut data = c.to_data();
        assert_eq!(
            data.get(KEY_NETWORK_POLICY).map(String::as_str),
            Some("off")
        );
        assert_eq!(NodeClusterConfig::from_data(&data), Ok(c.clone()));
        data.remove(KEY_NETWORK_POLICY);
        let legacy = NodeClusterConfig::from_data(&data).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(legacy.network_policy, None);
        assert_eq!(
            reconciled(legacy.object(), &c).map(|o| o.0.data),
            Some(Some(c.to_data())),
            "a legacy object is rewritten with the mode"
        );
    }

    #[test]
    fn the_overlay_keys_round_trip_and_a_bad_set_is_ignored_alone() {
        let mut cfg = ServerConfig::new("/x");
        cfg.pod_overlay.backend = PodNetworkBackend::Vxlan;
        cfg.pod_overlay.vxlan.vni = 4096;
        cfg.pod_overlay.vxlan.port = 4789;
        "rk.vx".clone_into(&mut cfg.pod_overlay.vxlan.device);
        let c = NodeClusterConfig::from_server(&cfg).unwrap_or_else(|e| panic!("{e}"));
        let data = c.to_data();
        assert_eq!(
            data.get(KEY_POD_NETWORK_BACKEND).map(String::as_str),
            Some("vxlan")
        );
        assert_eq!(data.get(KEY_VXLAN_VNI).map(String::as_str), Some("4096"));
        assert_eq!(data.get(KEY_VXLAN_PORT).map(String::as_str), Some("4789"));
        assert!(
            !data.values().any(|v| v == "rk.vx"),
            "the device name stays per node"
        );
        assert_eq!(NodeClusterConfig::from_data(&data), Ok(c.clone()));
        // An older server's object: no overlay keys, still valid.
        let mut old = data.clone();
        for k in [KEY_POD_NETWORK_BACKEND, KEY_VXLAN_VNI, KEY_VXLAN_PORT] {
            old.remove(k);
        }
        let parsed = NodeClusterConfig::from_data(&old).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed.overlay, None);
        assert_eq!(parsed.cluster_cidr, c.cluster_cidr);
        assert_eq!(parsed.overlay_invalid, None);
        // D 4/7: some but not all, or one invalid: the overlay alone is
        // ignored (named), every other setting still parses.
        let mut partial = data.clone();
        partial.remove(KEY_VXLAN_PORT);
        let p = NodeClusterConfig::from_data(&partial).unwrap_or_else(|e| panic!("partial: {e}"));
        assert_eq!((p.overlay, p.cluster_cidr), (None, c.cluster_cidr));
        let e = p.overlay_invalid.unwrap_or_default();
        assert!(e.contains("come together"), "{e}");
        for (key, v) in [
            (KEY_POD_NETWORK_BACKEND, "flannel"),
            (KEY_VXLAN_VNI, "0"),
            (KEY_VXLAN_VNI, "16777216"),
            (KEY_VXLAN_PORT, "0"),
            (KEY_VXLAN_PORT, "70000"),
        ] {
            let mut d = data.clone();
            d.insert(key.to_owned(), v.to_owned());
            let p = NodeClusterConfig::from_data(&d).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(
                (p.overlay, p.cluster_dns),
                (None, c.cluster_dns),
                "{key}={v:?}"
            );
            let e = p.overlay_invalid.unwrap_or_default();
            assert!(e.contains(key), "{key}={v:?}: {e}");
        }
    }

    /// F-138: every domain spelling the server accepts is published in the
    /// one normalized form workers parse, and a stored older spelling
    /// (e.g. rc4's verbatim `k8s.example.`) still parses.
    #[test]
    fn every_accepted_domain_spelling_is_published_normalized() {
        for (given, want) in [
            ("k8s.example.", "k8s.example"),
            ("K8s.Example", "k8s.example"),
            ("corp_zone.local", "corp_zone.local"),
        ] {
            let mut cfg = ServerConfig::new("/var/lib/rustkube");
            given.clone_into(&mut cfg.cluster_domain);
            assert!(
                rk_kubelet::dns::normalize_cluster_domain(&cfg.cluster_domain).is_some(),
                "the server accepts {given:?}"
            );
            let c = NodeClusterConfig::from_server(&cfg).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(c.cluster_domain, want);
            let mut data = c.to_data();
            assert_eq!(NodeClusterConfig::from_data(&data), Ok(c.clone()));
            data.insert(KEY_CLUSTER_DOMAIN.to_owned(), given.to_owned());
            assert_eq!(
                NodeClusterConfig::from_data(&data),
                Ok(c),
                "stored {given:?}"
            );
        }
    }

    #[test]
    fn reconciled_rewrites_only_a_differing_or_unlabelled_object() {
        let want = NodeClusterConfig::from_server(&ServerConfig::new("/x"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(reconciled(want.object(), &want), None, "already published");
        let mut other = want.object();
        other.0.metadata.resource_version = "7".to_owned();
        other
            .0
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert("note".to_owned(), "kept".to_owned());
        other
            .0
            .data
            .get_or_insert_with(BTreeMap::new)
            .insert(KEY_CLUSTER_CIDR.to_owned(), "10.0.0.0/8".to_owned());
        let fixed = reconciled(other, &want).unwrap_or_else(|| panic!("differs"));
        assert_eq!(fixed.0.data, Some(want.to_data()));
        assert_eq!(fixed.0.metadata.resource_version, "7", "precondition kept");
        assert!(
            fixed
                .0
                .metadata
                .annotations
                .is_some_and(|a| a.get("note").is_some_and(|v| v == "kept"))
        );
        let mut unlabelled = want.object();
        unlabelled.0.metadata.labels = None;
        let fixed = reconciled(unlabelled, &want).unwrap_or_else(|| panic!("no label"));
        assert!(
            fixed
                .0
                .metadata
                .labels
                .is_some_and(|l| l.get(LABEL.0).is_some_and(|v| v == LABEL.1))
        );
    }

    #[test]
    fn published_where_workers_can_join() {
        use crate::config::{AgentJoin, HaClusterConfig};

        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        assert!(!at_bootstrap(&cfg) && !per_leader_term(&cfg), "no workers");
        cfg.agent_join = Some(AgentJoin::default());
        assert!(at_bootstrap(&cfg) && !per_leader_term(&cfg));
        cfg.coredns = false;
        assert!(at_bootstrap(&cfg), "--no-coredns still publishes");
        cfg.ha = Some(HaClusterConfig::default());
        assert!(!at_bootstrap(&cfg) && per_leader_term(&cfg));
        cfg.enable_controllers = false;
        assert!(!per_leader_term(&cfg));
    }

    /// F-157: a create that loses the race to another writer re-reads the
    /// winner and rewrites it from this server's flags (`AlreadyExists` is
    /// never taken as "published").
    #[tokio::test]
    async fn a_lost_create_race_reconciles_the_winner() {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, Identity};

        let geo = rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let store = rk_raft_store::RaftStore::open(
            rk_wal::MemStore::new(geo).unwrap(),
            rk_raft_store::MemCheckpointStore::default(),
            rk_raft_store::RaftConfig::default(),
        )
        .unwrap()
        .0;
        let client =
            rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(store)));
        let ctx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        NAMESPACE.clone_into(&mut ns.metadata.name);
        client
            .create_typed(&ctx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let want = NodeClusterConfig::from_server(&ServerConfig::new("/var/lib/rustkube")).unwrap();
        let mut racer = want.clone();
        racer.cluster_cidr = "10.99.0.0/16".parse().unwrap();
        let mut winner = racer.object();
        winner.0.metadata.labels = None;
        client
            .create_typed(&ctx, &winner, &CreateOptions::default())
            .await
            .unwrap();

        publish(&client, &ctx, &want, true).await.unwrap();
        let stored = client
            .get_typed::<Kube<ConfigMap>>(
                &ctx,
                NamespaceScope::Namespaced(NAMESPACE.to_owned()),
                NAME,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            NodeClusterConfig::from_data(&stored.0.data.clone().unwrap_or_default()),
            Ok(want)
        );
        let label = stored
            .0
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(LABEL.0));
        assert_eq!(label.map(String::as_str), Some(LABEL.1));
    }
}
