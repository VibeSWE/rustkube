//! Supported-target preflight (R16 P1-4 / P1-5): refuses to start — BEFORE
//! any target write — against a target that can never converge.
//!
//! * **Service ClusterIP range.** Services are replayed with their exact
//!   ClusterIPs; nothing is translated. A target whose allocator serves a
//!   different range rejects them forever, so the range the source uses must
//!   be accepted by the target ([`check_service_range`]).
//! * **Passive target.** A node agent (kubelet) running against the target
//!   re-creates its Node and its `kube-node-lease` Lease every time the
//!   mirror prunes them — and fights the mirror over them when the source
//!   has a same-name node. Full-set mirroring therefore needs a PASSIVE
//!   shadow target: API server and storage only, with no kubelet, scheduler
//!   or controllers ([`check_passive_target`]).
//!
//! Everything here is read-only except the Service probes, which are
//! `dryRun=All` creates: the target validates and allocates, and persists
//! nothing.

use core::net::{IpAddr, Ipv4Addr};
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use rk_client_api::{ClientError, GroupVersionResource, ObjectRef};
use serde_json::Value;
use tokio::time::Instant;

use crate::discovery::namespace_gvr;
use crate::engine::{IDENTITY_ANCHOR_NAMESPACES, MirrorConfig};
use crate::error::MirrorError;
use crate::source::ReadOnlySource;
use crate::target::TargetClient;

/// Namespace of node heartbeat Leases.
const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";
/// Poll period while watching node Leases for a renewal.
const LEASE_POLL: Duration = Duration::from_millis(250);
/// Slack added to a Lease's expected renew interval.
const LEASE_RENEW_SLACK: Duration = Duration::from_millis(2500);

fn services_gvr() -> GroupVersionResource {
    GroupVersionResource::core_v1("services")
}

fn nodes_gvr() -> GroupVersionResource {
    GroupVersionResource::core_v1("nodes")
}

fn leases_gvr() -> GroupVersionResource {
    GroupVersionResource::new("coordination.k8s.io", "v1", "leases")
}

fn service_cidrs_gvr() -> GroupVersionResource {
    GroupVersionResource::new("networking.k8s.io", "v1", "servicecidrs")
}

/// Target-side invariants for one bootstrap Service (`default/kubernetes` or
/// `kube-system/kube-dns`) enforced at startup preflight AND before every
/// subsequent replay (R19 F10).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapServiceInvariant {
    /// Target primary `spec.clusterIP` from authoritative target state (`None`
    /// when `default/kubernetes` was absent on target and no authoritative
    /// primary IP could be established — creation is held fail-closed, R20 P1-13).
    pub primary_ip: Option<String>,
    /// Target `spec.clusterIPs` (empty when unset on target).
    pub cluster_ips: Vec<String>,
    /// `true` for `default/kubernetes`: the shipped `rustkube-server-single`
    /// bootstrap requires `type == "ClusterIP"` (or empty) and singleton
    /// `clusterIPs == [primary_ip]` (or empty) on every restart
    /// (`bootstrap.rs:ensure_kubernetes_service`).
    pub require_singleton_cluster_ip: bool,
}

/// Target capabilities and bootstrap invariants established read-only before
/// any target write (R19 F10 / F13).
#[derive(Clone, Debug, Default)]
pub(crate) struct TargetCapabilities {
    /// `true` when the target proved via `dryRun=All` create in an absent
    /// Namespace that it enforces `NamespaceLifecycle` admission (rejecting
    /// writes into nonexistent Namespaces with `404`).
    pub namespace_lifecycle: bool,
    /// Target bootstrap Services observed at preflight, enforced before every
    /// replay (not only at startup).
    pub bootstrap_services: BTreeMap<(String, String), BootstrapServiceInvariant>,
}

/// Refuses to mirror onto a target that cannot converge with the source —
/// before any target write, in both [`MirrorEngine::start`] and
/// [`MirrorEngine::sync_once`] (after [`ensure_distinct_clusters`]):
///
/// 1. unless `v1/services` is excluded, every Service ClusterIP range the
///    source uses must be accepted by the target's allocator
///    ([`MirrorErrorKind::IncompatibleTarget`] otherwise, naming the server
///    flag to set);
///    and the Services the target control plane keeps at a fixed address of
///    its own range (`default/kubernetes`, cluster DNS) must already agree
///    with the shipped server's restart invariants ([`check_bootstrap_services`],
///    R18 P1-8, R19 F10);
/// 2. unless BOTH `v1/nodes` and `coordination.k8s.io/v1/leases` are
///    excluded, no node agent may be renewing a node Lease on the target
///    (`IncompatibleTarget` otherwise): full-set mirroring requires a
///    passive shadow target;
/// 3. when `v1/namespaces` is excluded, probes whether the target enforces
///    `NamespaceLifecycle` admission (R19 F13).
///
/// [`MirrorEngine::start`]: crate::MirrorEngine::start
/// [`MirrorEngine::sync_once`]: crate::MirrorEngine::sync_once
/// [`ensure_distinct_clusters`]: crate::ensure_distinct_clusters
/// [`MirrorErrorKind::IncompatibleTarget`]: crate::MirrorErrorKind::IncompatibleTarget
pub async fn ensure_supported_target(
    source: &ReadOnlySource,
    target: &TargetClient,
    config: &MirrorConfig,
) -> Result<(), MirrorError> {
    let _caps = Box::pin(run_preflight(source, target, config)).await?;
    Ok(())
}

/// Runs [`ensure_supported_target`] and returns the observed target
/// capabilities and bootstrap Service invariants for runtime enforcement.
pub(crate) async fn run_preflight(
    source: &ReadOnlySource,
    target: &TargetClient,
    config: &MirrorConfig,
) -> Result<TargetCapabilities, MirrorError> {
    Box::pin(check_service_range(source, target, config)).await?;
    let bootstrap_services = Box::pin(check_bootstrap_services(source, target, config)).await?;
    Box::pin(check_passive_target(source, target, config)).await?;
    let namespace_lifecycle = if config.filter.is_excluded(&namespace_gvr()) {
        Box::pin(target.probe_namespace_lifecycle(&config.filter)).await?
    } else {
        false
    };
    Ok(TargetCapabilities {
        namespace_lifecycle,
        bootstrap_services,
    })
}

// ---------------------------------------------------------------------------
// Service ClusterIP range (R16 P1-4)
// ---------------------------------------------------------------------------

/// A source address the target must accept, with where it comes from.
type Probe = (IpAddr, String);

/// The source's Service range is taken from its ServiceCIDR objects when it
/// serves them (first and last host of every IPv4 CIDR) and from every
/// ClusterIP its Services hold (which always includes `default/kubernetes`,
/// the first host of the range). The lowest and highest address per family
/// are then dry-run-created on the target: a range that accepts both
/// accepts everything between them.
async fn check_service_range(
    source: &ReadOnlySource,
    target: &TargetClient,
    config: &MirrorConfig,
) -> Result<(), MirrorError> {
    if config.filter.is_excluded(&services_gvr()) {
        return Ok(());
    }
    let mut v4: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    let mut v6: BTreeMap<core::net::Ipv6Addr, String> = BTreeMap::new();
    for svc in list_or_empty(source, &services_gvr(), config).await? {
        let origin = format!("Service {}", display_name(&svc));
        let primary = svc.pointer("/spec/clusterIP").and_then(Value::as_str);
        let all = svc
            .pointer("/spec/clusterIPs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        for (idx, raw) in primary.into_iter().chain(all).enumerate() {
            match raw.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => {
                    let _seen = v4.entry(ip).or_insert_with(|| origin.clone());
                }
                // Only a PRIMARY IPv6 ClusterIP is probed (the probe
                // Service is single-stack).
                Ok(IpAddr::V6(ip)) if idx == 0 => {
                    let _seen = v6.entry(ip).or_insert_with(|| origin.clone());
                }
                // `None`, `""`, secondary IPv6.
                _ => {}
            }
        }
    }
    for cidr in list_or_empty(source, &service_cidrs_gvr(), config).await? {
        let origin = format!("ServiceCIDR {}", display_name(&cidr));
        let ranges = cidr
            .pointer("/spec/cidrs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        for raw in ranges {
            if let Some((first, last)) = ipv4_host_bounds(raw) {
                let _lo = v4
                    .entry(first)
                    .or_insert_with(|| format!("{origin} ({raw})"));
                let _hi = v4
                    .entry(last)
                    .or_insert_with(|| format!("{origin} ({raw})"));
            }
        }
    }

    let mut probes: Vec<Probe> = Vec::new();
    for (ip, origin) in v4.first_key_value().into_iter().chain(v4.last_key_value()) {
        probes.push((IpAddr::V4(*ip), origin.clone()));
    }
    for (ip, origin) in v6.first_key_value().into_iter().chain(v6.last_key_value()) {
        probes.push((IpAddr::V6(*ip), origin.clone()));
    }
    probes.dedup_by(|a, b| a.0 == b.0);
    if probes.is_empty() {
        return Ok(());
    }

    let namespace = probe_namespace(target).await?;
    for (ip, origin) in probes {
        if let Some(reason) = target.probe_service_cluster_ip(&namespace, ip).await? {
            return Err(service_range_mismatch(ip, &origin, &reason));
        }
    }
    Ok(())
}

/// Services a control plane creates for itself at a FIXED address of its
/// own Service range: `default/kubernetes` (the first host — the RustKube
/// server re-validates it against `--service-cidr` at every start and
/// refuses to start on a mismatch) and the cluster DNS Service (the address
/// every kubelet hands to Pods).
const BOOTSTRAP_SERVICES: [(&str, &str); 2] =
    [("default", "kubernetes"), ("kube-system", "kube-dns")];

/// Extracts `spec.clusterIP`, `spec.clusterIPs`, and `spec.type` from a Service JSON.
fn service_address_shape(svc: &Value) -> (String, Vec<String>, String) {
    let cluster_ip = svc
        .pointer("/spec/clusterIP")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cluster_ips: Vec<String> = svc
        .pointer("/spec/clusterIPs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let svc_type = svc
        .pointer("/spec/type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    (cluster_ip, cluster_ips, svc_type)
}

/// Validates that replaying `desired` for bootstrap Service `namespace/name`
/// preserves the shipped server's restart invariants (`bootstrap.rs:264`,
/// R19 F10, R20 P1-13):
/// * for `default/kubernetes`: `spec.type` empty or `"ClusterIP"`,
///   `spec.clusterIP` non-empty and equal to authoritative `expected.primary_ip`
///   (if absent/unknown, creation is held), and `spec.clusterIPs` empty or
///   singleton `[expected.primary_ip]` (no dual-stack secondary IP);
/// * for `kube-system/kube-dns`: `spec.clusterIP == expected.primary_ip` and
///   matching `spec.clusterIPs` when populated on both.
pub(crate) fn validate_bootstrap_service_replay(
    namespace: &str,
    name: &str,
    desired: &Value,
    expected: &BootstrapServiceInvariant,
) -> Result<(), String> {
    let (want_ip, want_ips, want_type) = service_address_shape(desired);
    if expected.require_singleton_cluster_ip {
        if !want_type.is_empty() && want_type != "ClusterIP" {
            return Err(format!(
                "mirroring would change bootstrap Service {namespace}/{name} to type={want_type:?}, but the shipped RustKube server requires type=\"ClusterIP\" on restart. Keep {namespace}/{name} as type=\"ClusterIP\" on source, or exclude Services (`--exclude-gvr v1/services`)"
            ));
        }
        if want_ip.is_empty() || want_ip == "None" {
            return Err(format!(
                "mirroring would write bootstrap Service {namespace}/{name} with clusterIP={want_ip:?}, but the shipped RustKube server requires a single-stack ClusterIP on restart. Keep {namespace}/{name} single-stack ClusterIP on source, or exclude Services (`--exclude-gvr v1/services`)"
            ));
        }
        if !want_ips.is_empty() && want_ips != [want_ip.as_str()] {
            return Err(format!(
                "mirroring would write bootstrap Service {namespace}/{name} with clusterIPs={want_ips:?}, but the shipped RustKube server requires singleton clusterIPs=[{want_ip:?}] on restart (dual-stack or mismatched clusterIPs fail bootstrap). Keep {namespace}/{name} single-stack ClusterIP on source, or exclude Services (`--exclude-gvr v1/services`)"
            ));
        }
    }
    let Some(expected_ip) = expected.primary_ip.as_deref() else {
        return Err(format!(
            "mirroring cannot safely create bootstrap Service {namespace}/{name}: it was absent on the target at preflight and no authoritative target primary Service CIDR IP could be established, so creating it with clusterIP={want_ip:?} could violate the shipped RustKube server's restart invariant (default/kubernetes must be ClusterIP at the first address of --service-cidr). Restore {namespace}/{name} on the target or exclude Services (`--exclude-gvr v1/services`)"
        ));
    };
    if want_ip != expected_ip {
        return Err(format!(
            "mirroring would move the target's bootstrap Service {namespace}/{name} from ClusterIP {expected_ip:?} to the source's {want_ip:?}. A ClusterIP is immutable, so the mirror would have to delete that Service and re-create it at the source's address, and the target control plane keeps it at a fixed address of its own Service range (the RustKube server refuses to start when default/kubernetes is not the first address of --service-cidr). Start the target with the source's own Service range (`--service-cidr <CIDR>` on the RustKube server, the CIDR whose first address is the source's default/kubernetes ClusterIP), or exclude Services (`--exclude-gvr v1/services`)"
        ));
    }
    if expected.require_singleton_cluster_ip {
        if !want_ips.is_empty() && want_ips != [expected_ip] {
            return Err(format!(
                "mirroring would write bootstrap Service {namespace}/{name} with clusterIPs={want_ips:?}, but the shipped RustKube server requires singleton clusterIPs=[{expected_ip:?}] on restart (dual-stack or mismatched clusterIPs fail bootstrap). Keep {namespace}/{name} single-stack ClusterIP on source, or exclude Services (`--exclude-gvr v1/services`)"
            ));
        }
    } else if !expected.cluster_ips.is_empty()
        && !want_ips.is_empty()
        && want_ips != expected.cluster_ips
    {
        return Err(format!(
            "mirroring would change bootstrap Service {namespace}/{name} clusterIPs from {:?} to {want_ips:?}. Keep both clusters on the same Service address family/range, or exclude Services (`--exclude-gvr v1/services`)",
            expected.cluster_ips
        ));
    }
    Ok(())
}

/// Derives the target's authoritative primary Service CIDR host IP from its
/// `networking.k8s.io/v1/servicecidrs/kubernetes` object when served and
/// present (R20 P1-13).
async fn target_default_service_cidr_first_ip(
    target: &TargetClient,
) -> Result<Option<String>, MirrorError> {
    let cidr_ref = ObjectRef::cluster(service_cidrs_gvr(), "kubernetes");
    let cidr = match target.get_json_optional(&cidr_ref).await {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(None),
        Err(err) if err.client_error().is_some_and(ClientError::is_not_found) => return Ok(None),
        Err(err) => return Err(err),
    };
    let first = cidr
        .pointer("/spec/cidrs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .find_map(ipv4_host_bounds)
        .map(|(lo, _hi)| lo.to_string());
    Ok(first)
}

/// Proves via read-only `dryRun=All` probes that IPv4 address `candidate` is
/// the exact FIRST usable host (`base + 1`) of the target's Service CIDR
/// allocator: `candidate` is accepted AND `candidate - 1` (the network
/// address) is rejected by the allocator (R20 P1-13).
async fn probe_is_target_first_service_host(
    target: &TargetClient,
    candidate: &str,
) -> Result<bool, MirrorError> {
    let Ok(ip) = candidate.parse::<Ipv4Addr>() else {
        return Ok(false);
    };
    let Some(prev_u32) = u32::from(ip).checked_sub(1) else {
        return Ok(false);
    };
    let prev = Ipv4Addr::from(prev_u32);
    let Ok(ns) = probe_namespace(target).await else {
        return Ok(false);
    };
    let accepts_ip = match target.probe_service_cluster_ip(&ns, IpAddr::V4(ip)).await {
        Ok(None) => true,
        Ok(Some(_)) => false,
        Err(err) if err.client_error().is_some_and(ClientError::is_invalid) => return Ok(false),
        Err(err) => return Err(err),
    };
    if !accepts_ip {
        return Ok(false);
    }
    let rejects_prev = match target
        .probe_service_cluster_ip_range(&ns, IpAddr::V4(prev))
        .await
    {
        // R28 P1-10: the predecessor's rejection is boundary evidence ONLY
        // when `candidate` is the first usable host of every range the target
        // REPORTED: a disjoint reported range (`10.112.0.0/12` rejecting
        // `10.96.0.4`) excludes `candidate` too and certifies nothing.
        Ok(Some(rejected)) => rejected.certifies_first_host(IpAddr::V4(ip)),
        Ok(None) => false,
        // R21 P1-7: a generic unrelated `422 Invalid` (not an allocator range
        // rejection on `spec.clusterIP`/`spec.clusterIPs`) is NOT boundary
        // evidence — return `false` so preflight refuses/holds fail-closed.
        Err(err) if err.client_error().is_some_and(ClientError::is_invalid) => false,
        Err(err) => return Err(err),
    };
    Ok(rejects_prev)
}

/// R18 P1-8 / R19 F10 / R20 P1-13: validates target bootstrap Services
/// (`default/kubernetes`, `kube-system/kube-dns`) against the source before
/// any write, AND returns the observed target invariants so every subsequent
/// replay (including live updates after bootstrap) enforces them too.
///
/// `default/kubernetes` ALWAYS gets an invariant entry when `v1/services` is
/// mirrored — even if it was deleted on the target before preflight — using
/// authoritative target state (or holding creation when unavailable).
async fn check_bootstrap_services(
    source: &ReadOnlySource,
    target: &TargetClient,
    config: &MirrorConfig,
) -> Result<BTreeMap<(String, String), BootstrapServiceInvariant>, MirrorError> {
    let mut invariants = BTreeMap::new();
    if config.filter.is_excluded(&services_gvr()) {
        return Ok(invariants);
    }
    for (namespace, name) in BOOTSTRAP_SERVICES {
        let is_k8s_svc = namespace == "default" && name == "kubernetes";
        let svc_ref = ObjectRef::namespaced(services_gvr(), namespace, name);
        let on_target = target.get_json_optional(&svc_ref).await?;
        let on_source = source.get_json_optional(&svc_ref).await?;
        let inv = if let Some(on_target) = on_target {
            let (have_ip, have_ips, _have_type) = service_address_shape(&on_target);
            if have_ip.is_empty() && !is_k8s_svc {
                continue;
            }
            let primary_ip = (!have_ip.is_empty()).then_some(have_ip);
            BootstrapServiceInvariant {
                primary_ip,
                cluster_ips: have_ips,
                require_singleton_cluster_ip: is_k8s_svc,
            }
        } else if is_k8s_svc {
            // R20 P1-13 / R21 P1-7: target lacks `default/kubernetes` at
            // preflight. Always verify ANY candidate IP — whether derived from
            // `ServiceCIDR/kubernetes` (which may be narrower than
            // `--service-cidr`) or from source's Service — against the live
            // allocator boundary (`ip` accepted AND `ip - 1` specifically
            // rejected by the ClusterIP allocator); otherwise `primary_ip: None`
            // holds any future creation of `default/kubernetes`.
            let mut primary_ip = None;
            let cidr_candidate = target_default_service_cidr_first_ip(target).await?;
            if let Some(ref cand) = cidr_candidate {
                if probe_is_target_first_service_host(target, cand).await? {
                    primary_ip = Some(cand.clone());
                }
            }
            if primary_ip.is_none() {
                if let Some(src_svc) = on_source.as_ref() {
                    let (want_ip, _, _) = service_address_shape(src_svc);
                    if !want_ip.is_empty()
                        && cidr_candidate.as_deref() != Some(want_ip.as_str())
                        && probe_is_target_first_service_host(target, &want_ip).await?
                    {
                        primary_ip = Some(want_ip);
                    }
                }
            }
            BootstrapServiceInvariant {
                primary_ip,
                cluster_ips: Vec::new(),
                require_singleton_cluster_ip: true,
            }
        } else {
            continue;
        };
        if let Some(on_source) = on_source.as_ref() {
            if let Err(reason) = validate_bootstrap_service_replay(namespace, name, on_source, &inv)
            {
                return Err(MirrorError::incompatible_target(format!(
                    "{reason}. Nothing was written to the target"
                )));
            }
        }
        invariants.insert((namespace.to_owned(), name.to_owned()), inv);
    }
    Ok(invariants)
}

#[cold]
#[inline(never)]
fn service_range_mismatch(ip: IpAddr, origin: &str, reason: &str) -> MirrorError {
    MirrorError::incompatible_target(format!(
        "the target API server does not accept Service ClusterIP {ip} used by the source ({origin}): {reason}. Services are mirrored with their exact ClusterIPs (no address translation), so the target's Service ClusterIP range must contain the source's. Start the target with the source's range (`--service-cidr <CIDR>` on the RustKube server, `--service-cluster-ip-range` on kube-apiserver), or exclude Services (`--exclude-gvr v1/services`). Nothing was written to the target"
    ))
}

/// First and last host address of an IPv4 CIDR with at least two hosts.
fn ipv4_host_bounds(cidr: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (addr, prefix) = cidr.split_once('/')?;
    let addr = u32::from(addr.parse::<Ipv4Addr>().ok()?);
    let prefix = prefix.parse::<u32>().ok().filter(|p| *p <= 30)?;
    let host_mask = if prefix == 0 {
        u32::MAX
    } else {
        (1_u32 << (32 - prefix)) - 1
    };
    let base = addr & !host_mask;
    Some((
        Ipv4Addr::from(base + 1),
        Ipv4Addr::from((base | host_mask) - 1),
    ))
}

/// A Namespace that exists on the target, to dry-run the probes in.
async fn probe_namespace(target: &TargetClient) -> Result<String, MirrorError> {
    for ns in ["default", "kube-system", "kube-public"] {
        let ns_ref = ObjectRef::cluster(namespace_gvr(), ns);
        if target.get_json_optional(&ns_ref).await?.is_some() {
            return Ok(ns.to_owned());
        }
    }
    Err(MirrorError::incompatible_target(format!(
        "cannot check the target's Service ClusterIP range: none of the Namespaces {IDENTITY_ANCHOR_NAMESPACES:?} exists on the target to dry-run a probe Service in. Nothing was written to the target"
    )))
}

// ---------------------------------------------------------------------------
// Passive target (R16 P1-5)
// ---------------------------------------------------------------------------

/// What a node Lease looked like at one instant.
#[derive(Clone, Debug, Eq, PartialEq)]
struct LeaseStamp {
    uid: String,
    resource_version: String,
    renew_time: String,
}

fn lease_stamp(lease: &Value) -> LeaseStamp {
    let text = |ptr: &str| {
        lease
            .pointer(ptr)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    LeaseStamp {
        uid: text("/metadata/uid"),
        resource_version: text("/metadata/resourceVersion"),
        renew_time: text("/spec/renewTime"),
    }
}

/// Before the mirror has written anything, nobody may be renewing node
/// Leases on a passive target. The names watched are those of the target's
/// Nodes and of its `kube-node-lease` Leases — whether or not the source
/// has a same-name node (two kubelets of the same name on both clusters
/// would otherwise go unnoticed while fighting the mirror over one Lease).
/// A Lease that is renewed, re-created or first appears within the window
/// proves a live node agent.
///
/// The window is one renew interval (a quarter of the Lease duration, as
/// kubelets renew) plus slack, capped by
/// [`MirrorConfig::agent_probe_window`]; a target without Nodes and node
/// Leases is passive by construction and costs no wait.
async fn check_passive_target(
    source: &ReadOnlySource,
    target: &TargetClient,
    config: &MirrorConfig,
) -> Result<(), MirrorError> {
    let (nodes, leases) = (nodes_gvr(), leases_gvr());
    if config.filter.is_excluded(&nodes) && config.filter.is_excluded(&leases) {
        return Ok(());
    }
    let unlimited = usize::MAX;
    let mut names = BTreeSet::new();
    let mut before: BTreeMap<String, LeaseStamp> = BTreeMap::new();
    let mut window = Duration::ZERO;
    for node in target_list_or_empty(target, &nodes, config, unlimited).await? {
        if let Some(name) = node.pointer("/metadata/name").and_then(Value::as_str) {
            let _new = names.insert(name.to_owned());
        }
    }
    for lease in target_list_or_empty(target, &leases, config, unlimited).await? {
        let ns = lease.pointer("/metadata/namespace").and_then(Value::as_str);
        let name = lease.pointer("/metadata/name").and_then(Value::as_str);
        let (Some(NODE_LEASE_NAMESPACE), Some(name)) = (ns, name) else {
            continue;
        };
        let _new = names.insert(name.to_owned());
        let _old = before.insert(name.to_owned(), lease_stamp(&lease));
        let duration = lease
            .pointer("/spec/leaseDurationSeconds")
            .and_then(Value::as_u64)
            .unwrap_or(u64::MAX);
        let renew = Duration::from_secs(duration / 4).saturating_add(LEASE_RENEW_SLACK);
        window = window.max(renew);
    }
    if names.is_empty() {
        return Ok(());
    }
    // Nodes without a Lease yet: wait the full cap for one to appear.
    if before.len() < names.len() {
        window = Duration::MAX;
    }
    let window = window.min(config.agent_probe_window);

    let deadline = Instant::now() + window;
    loop {
        for name in &names {
            let lease_ref = ObjectRef::namespaced(leases.clone(), NODE_LEASE_NAMESPACE, name);
            let Some(now) = target.get_json_optional(&lease_ref).await? else {
                continue;
            };
            let now = lease_stamp(&now);
            if before.get(name) != Some(&now) {
                let mirrored_too = source.get_json_optional(&lease_ref).await?.is_some();
                return Err(active_node_agent(name, mirrored_too));
            }
        }
        if Instant::now() >= deadline {
            return Ok(());
        }
        tokio::time::sleep(LEASE_POLL.min(window)).await;
    }
}

#[cold]
#[inline(never)]
fn active_node_agent(node: &str, on_source_too: bool) -> MirrorError {
    let counterpart = if on_source_too {
        "a Lease of the same name exists on the source, so the agent and the mirror would overwrite each other"
    } else {
        "it has no source counterpart, so the agent re-creates it (and its Node) every time the mirror prunes it"
    };
    MirrorError::incompatible_target(format!(
        "the target has an ACTIVE node agent: Lease {NODE_LEASE_NAMESPACE}/{node} was renewed on the target before the mirror wrote anything; {counterpart}, and the two clusters can never converge. Full-set mirroring requires a PASSIVE shadow target (API server and storage only: no kubelet, scheduler or controllers). Run the target without its node agent, or exclude BOTH `v1/nodes` and `coordination.k8s.io/v1/leases` (`--exclude-gvr`). Nothing was written to the target"
    ))
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn display_name(obj: &Value) -> String {
    let text = |ptr: &str| obj.pointer(ptr).and_then(Value::as_str).unwrap_or_default();
    let (ns, name) = (text("/metadata/namespace"), text("/metadata/name"));
    if ns.is_empty() {
        name.to_owned()
    } else {
        format!("{ns}/{name}")
    }
}

/// `true` when the collection itself is not served.
fn not_served(err: &MirrorError) -> bool {
    err.client_error().is_some_and(ClientError::is_not_found)
}

/// Every source object of `gvr`; empty when the source does not serve it.
async fn list_or_empty(
    source: &ReadOnlySource,
    gvr: &GroupVersionResource,
    config: &MirrorConfig,
) -> Result<Vec<Value>, MirrorError> {
    match source
        .list_all_json(gvr, config.list_page_limit, config.max_objects_per_gvr)
        .await
    {
        Ok(listed) => Ok(listed.items),
        Err(err) if not_served(&err) => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

/// Every target object of `gvr`; empty when the target does not serve it.
async fn target_list_or_empty(
    target: &TargetClient,
    gvr: &GroupVersionResource,
    config: &MirrorConfig,
    max_objects: usize,
) -> Result<Vec<Value>, MirrorError> {
    match target
        .list_all_json(gvr, config.list_page_limit, max_objects)
        .await
    {
        Ok(listed) => Ok(listed.items),
        Err(err) if not_served(&err) => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_host_bounds_skip_network_and_broadcast() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().expect("ip");
        assert_eq!(
            ipv4_host_bounds("10.43.0.0/16"),
            Some((ip("10.43.0.1"), ip("10.43.255.254")))
        );
        // Host bits are masked off.
        assert_eq!(
            ipv4_host_bounds("10.96.3.7/12"),
            Some((ip("10.96.0.1"), ip("10.111.255.254")))
        );
        assert_eq!(
            ipv4_host_bounds("192.168.1.0/30"),
            Some((ip("192.168.1.1"), ip("192.168.1.2")))
        );
        for bad in [
            "fd00::/108",
            "10.43.0.0/31",
            "10.43.0.0",
            "x/16",
            "10.43.0.0/x",
        ] {
            assert_eq!(ipv4_host_bounds(bad), None, "{bad}");
        }
    }

    #[test]
    fn lease_stamp_tracks_renewal_and_recreation() {
        let lease = |uid: &str, rv: &str, renew: &str| {
            serde_json::json!({
                "metadata": {"uid": uid, "resourceVersion": rv},
                "spec": {"renewTime": renew},
            })
        };
        let base = lease_stamp(&lease("u1", "5", "t1"));
        assert_eq!(base, lease_stamp(&lease("u1", "5", "t1")));
        assert_ne!(base, lease_stamp(&lease("u1", "6", "t2")));
        assert_ne!(base, lease_stamp(&lease("u2", "5", "t1")));
    }

    /// R28 P1-10 (preflight boundary check): the target accepts candidate
    /// `10.96.0.5`; its predecessor `10.96.0.4` is rejected with a REPORTED
    /// valid range. A range disjoint from the candidate (`10.112.0.0/12`)
    /// never certifies `10.96.0.5` as the first Service host (so creating
    /// `default/kubernetes` there stays held); a range whose first usable host
    /// IS the candidate (`10.96.0.4/30`) does.
    #[tokio::test]
    async fn r28_p1_10_preflight_rejects_disjoint_reported_cidr_boundary() {
        use std::sync::{Arc, Mutex, PoisonError};

        use rk_client_remote::RemoteClientConfig;

        use crate::test_stub::{StubReply, spawn_stub};

        let reported = Arc::new(Mutex::new(String::new()));
        let cidr = Arc::clone(&reported);
        let stub = spawn_stub(move |req| {
            let ok = |code: u16, body: serde_json::Value| StubReply::Json(code, body.to_string());
            match (req.method.as_str(), req.path()) {
                ("GET", "/api/v1/namespaces/default") => ok(
                    200,
                    serde_json::json!({"apiVersion": "v1", "kind": "Namespace",
                        "metadata": {"name": "default", "uid": "ns-default"}}),
                ),
                ("POST", "/api/v1/namespaces/default/services") if req.body.contains("10.96.0.4") => {
                    let cidr = cidr.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    let diag = format!(
                        "Invalid value: \"10.96.0.4\": failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is {cidr}"
                    );
                    ok(
                        422,
                        serde_json::json!({"apiVersion": "v1", "kind": "Status", "metadata": {},
                            "status": "Failure", "reason": "Invalid", "code": 422,
                            "message": format!("Service \"probe\" is invalid: spec.clusterIPs[0]: {diag}"),
                            "details": {"name": "probe", "kind": "Service", "causes": [
                                {"reason": "FieldValueInvalid", "field": "spec.clusterIPs[0]", "message": diag}
                            ]}}),
                    )
                }
                ("POST", "/api/v1/namespaces/default/services") => ok(
                    201,
                    serde_json::json!({"apiVersion": "v1", "kind": "Service",
                        "metadata": {"name": "rk-shadow-mirror-probe-x", "namespace": "default"},
                        "spec": {"clusterIP": "10.96.0.5", "clusterIPs": ["10.96.0.5"]}}),
                ),
                _ => ok(
                    404,
                    serde_json::json!({"apiVersion": "v1", "kind": "Status", "metadata": {},
                        "status": "Failure", "reason": "NotFound", "code": 404, "message": "not found"}),
                ),
            }
        })
        .await;
        let target =
            TargetClient::from_config(RemoteClientConfig::new(&stub.url).expect("client cfg"))
                .expect("target");
        let set = |c: &str| {
            c.clone_into(&mut reported.lock().unwrap_or_else(PoisonError::into_inner));
        };

        set("10.112.0.0/12");
        assert!(
            !probe_is_target_first_service_host(&target, "10.96.0.5")
                .await
                .expect("probe"),
            "a reported range disjoint from 10.96.0.5 must not certify it"
        );
        set("10.96.0.4/30");
        assert!(
            probe_is_target_first_service_host(&target, "10.96.0.5")
                .await
                .expect("probe"),
            "10.96.0.5 is the first usable host of the reported 10.96.0.4/30"
        );
        let probes = stub
            .requests()
            .iter()
            .filter(|r| r.method == "POST")
            .count();
        assert_eq!(probes, 4, "candidate + predecessor probed per check");
    }
}
