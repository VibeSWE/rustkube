//! Service ClusterIP / NodePort allocation (upstream service REST
//! `beginCreate` / `beginUpdate`, `strategy.go:dropTypeDependentFields`,
//! `storage/alloc.go:initIPFamilyFields`, `ipallocator`, and `portallocator`).
//!
//! Dynamic ClusterIP and NodePort allocations follow upstream's KEP-3070
//! static/dynamic band split (`ipallocator/bitmap.go:352-380`,
//! `portallocator/allocator.go:263-285`): dynamic allocation starts at a
//! random offset inside the upper band and only falls back to the reserved
//! lower static band (`10.96.0.1..=10.96.1.0` for `/12`; `30000..=30085` for
//! `30000-32767`) once the upper band is exhausted. The in-use sets are
//! rebuilt from the live services and the shared-storage reservations.
//! Allocation runs after the object's identity (`uid`, final `generateName`
//! name) is assigned and **before** validation (upstream `BeginCreate`).
//!
//! # One atomic commit
//!
//! Every allocated (or explicitly requested) ClusterIP — every
//! `spec.clusterIPs` entry, IPv4 **and** IPv6 (canonical text) —, NodePort
//! and `healthCheckNodePort` is reserved in shared storage under
//! [`SERVICE_IP_RESERVATIONS`] / [`NODE_PORT_RESERVATIONS`] with the owner
//! token `<namespace>/<uid>` ([`owner_token`]). The reservation changes of a
//! Service write ([`SvcPlan`]) are committed in the **same**
//! [`KvStore::batch_txn`] as the Service itself, each op carrying its own
//! [`ExpectRev`] precondition:
//!
//! * the Service key: `Absent` on create, `Exact(mod_rev)` on update/delete;
//! * every newly held value: `put(owner)` with `Absent` — or, on update,
//!   `Exact(mod_rev)` as observed for a value not held by the stored
//!   Service but already reserved under its own owner (a legacy orphan), so
//!   a concurrent reclaim of that reservation fails the batch;
//! * every released value still owned by the Service (by uid, or the legacy
//!   R3 `<namespace>/<name>` / R5 `v2:` formats): `delete` with
//!   `Exact(mod_rev)` as observed.
//!
//! So a Service and its reservations are always committed (or not) together:
//! a cancelled request, a queued Raft write applied late, `UncertainWrite`,
//! a crash or a concurrent pipeline can never leave a Service without its
//! reservations, a reservation without its Service, or one value reserved
//! twice. A conflicting batch is diagnosed by re-reading: a changed Service
//! is the usual `409` / `AlreadyExists` (or a retry for unconditional
//! writes), a lost **explicitly requested** value is a `422` at its field
//! path, and a lost **auto-allocated** value (or a moved old reservation)
//! re-allocates.
//!
//! On update the previously allocated `clusterIP(s)` / `nodePort`s /
//! `healthCheckNodePort` are carried over when omitted
//! (`patchAllocatedValues`), so the clusterIP immutability rules of
//! `ValidateServiceUpdate` apply to explicit changes only.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::ops::RangeInclusive;
use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use ring::rand::{SecureRandom, SystemRandom};
use rk_api_core::Service;
use rk_api_meta::validation::{BadValue, ErrorList, FieldError, FieldPath};
use rk_store_api::{BatchOp, ExpectRev, KvEntry, KvStore, Revision, StoreError, WriteOp};

use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::ApiPipeline;

/// Cluster-configured Service IP families (`--service-cluster-ip-range`).
///
/// Upstream `pkg/registry/core/service/storage/alloc.go:40-44`
/// (`Allocators.serviceIPAllocatorsByFamily` / `defaultServiceIPFamily`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClusterIpFamilies {
    /// Single-stack IPv4 cluster (default, matching [`DEFAULT_SERVICE_CIDR`]).
    #[default]
    SingleV4,
    /// Dual-stack cluster with IPv4 primary and IPv6 secondary.
    DualV4V6,
}

impl ClusterIpFamilies {
    /// Primary / default IP family of this cluster (`--service-cluster-ip-range[0]`).
    #[must_use]
    pub const fn default_family(self) -> &'static str {
        match self {
            Self::SingleV4 | Self::DualV4V6 => "IPv4",
        }
    }

    /// Whether the cluster is configured for dual-stack Services.
    #[must_use]
    pub const fn is_dual_stack(self) -> bool {
        matches!(self, Self::DualV4V6)
    }

    /// Whether `family` (`"IPv4"` / `"IPv6"`) is configured on this cluster.
    #[must_use]
    pub fn contains(self, family: &str) -> bool {
        match self {
            Self::SingleV4 => family == "IPv4",
            Self::DualV4V6 => matches!(family, "IPv4" | "IPv6"),
        }
    }
}

/// Default `--service-cluster-ip-range` (`10.96.0.0/12`).
pub const DEFAULT_SERVICE_CIDR: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 96, 0, 0), 12);
/// Default `--service-node-port-range`.
pub const NODE_PORT_RANGE: RangeInclusive<i32> = 30000..=32767;
/// Shared-storage ClusterIP reservations (`<prefix><canonical ip>` → owner
/// token; IPv4 and IPv6).
pub const SERVICE_IP_RESERVATIONS: &str = "/registry/ranges/serviceips/";
/// Shared-storage NodePort reservations (`<prefix><port>` → owner token).
pub const NODE_PORT_RESERVATIONS: &str = "/registry/ranges/servicenodeports/";
/// Re-allocation rounds after losing an auto-allocated value to a
/// concurrent reservation.
pub(crate) const ALLOC_ATTEMPTS: usize = 8;

/// Upstream `pkg/registry/core/service/ipallocator/bitmap.go:352-380`
/// (`calculateRangeOffset`): static-band offset for an IPv4 Service CIDR of
/// `prefix_len` bits (`min(max(16, cidrSize / 16), 256)`, or `0` when
/// `cidrSize <= 16`). For `/12`, returns `256` (`10.96.0.1..=10.96.1.0`
/// reserved for static requests; dynamic allocations prefer `10.96.1.1+`).
#[must_use]
pub fn calculate_ip_range_offset(prefix_len: u8) -> u32 {
    const MIN: u64 = 16;
    const MAX: u64 = 256;
    const STEP: u64 = 16;
    if prefix_len >= 32 {
        return 0;
    }
    let cidr_size: u64 = 1_u64 << (32 - u32::from(prefix_len));
    if cidr_size <= MIN {
        return 0;
    }
    let offset = (cidr_size / STEP).clamp(MIN, MAX);
    u32::try_from(offset).unwrap_or(256)
}

/// Upstream `pkg/registry/core/service/portallocator/allocator.go:263-285`
/// (`calculateRangeOffset`): static-band offset for a NodePort range of
/// `range_size` ports (`min(max(16, rangeSize / 32), 128)`, or `0` when
/// `rangeSize <= 16`). For `30000-32767` (size 2768), returns `86`
/// (`30000..=30085` reserved for static requests; dynamic allocations prefer
/// `30086..=32767`).
#[must_use]
pub fn calculate_port_range_offset(range_size: u32) -> u32 {
    const MIN: u32 = 16;
    const MAX: u32 = 128;
    const STEP: u32 = 32;
    if range_size <= MIN {
        return 0;
    }
    (range_size / STEP).clamp(MIN, MAX)
}

fn cidr_bounds() -> (u32, u32) {
    let (base, bits) = DEFAULT_SERVICE_CIDR;
    let size = 1_u32 << (32 - u32::from(bits));
    let lo = u32::from(base);
    // Skip the network and broadcast addresses.
    (lo + 1, lo + size - 2)
}

fn node_port_bounds() -> (u32, u32) {
    (
        u32::try_from(*NODE_PORT_RANGE.start()).unwrap_or(30000),
        u32::try_from(*NODE_PORT_RANGE.end()).unwrap_or(32767),
    )
}

fn in_range(ip: &str) -> Option<u32> {
    let v = u32::from(ip.parse::<Ipv4Addr>().ok()?);
    let (lo, hi) = cidr_bounds();
    (lo..=hi).contains(&v).then_some(v)
}

/// Upstream `pkg/registry/core/service/strategy.go:320-325` and
/// `pkg/registry/core/service/storage/storage.go:616-621` (`needsClusterIP`):
/// any non-`ExternalName` Service uses the `clusterIP`/`clusterIPs` fields
/// (including headless `"None"`).
fn svc_uses_cluster_ip_field(s: &Service) -> bool {
    s.spec.type_ != "ExternalName"
}

/// Whether `s` needs an actual IP address allocated (non-`ExternalName` and
/// not headless `"None"`).
fn needs_cluster_ip_alloc(s: &Service) -> bool {
    s.spec.type_ != "ExternalName" && s.spec.cluster_ip != "None"
}

/// Upstream `pkg/registry/core/service/strategy.go:348-353` (`needsNodePort`
/// for `dropTypeDependentFields`): `NodePort` or `LoadBalancer` (even when
/// `allocateLoadBalancerNodePorts` is `false`, existing NodePorts are allowed).
fn svc_allows_node_ports(s: &Service) -> bool {
    matches!(s.spec.type_.as_str(), "NodePort" | "LoadBalancer")
}

/// Upstream `pkg/registry/core/service/storage/storage.go:623-632`
/// (`needsNodePort` for `patchAllocatedValues` / automatic allocation).
fn needs_node_ports(s: &Service) -> bool {
    match s.spec.type_.as_str() {
        "NodePort" => true,
        "LoadBalancer" => s.spec.allocate_load_balancer_node_ports != Some(false),
        _ => false,
    }
}

fn needs_hc_port(s: &Service) -> bool {
    s.spec.type_ == "LoadBalancer" && s.spec.external_traffic_policy == "Local"
}

/// SplitMix64 PRNG seeded from [`SystemRandom`] for randomized band scans
/// (upstream `ipallocator/ipallocator.go:257-286` and
/// `allocator/bitmap.go:238-262`).
struct AllocRng(u64);

impl AllocRng {
    fn from_system() -> Self {
        let mut b = [0_u8; 8];
        let s = if SystemRandom::new().fill(&mut b).is_ok() {
            u64::from_le_bytes(b)
        } else {
            0
        };
        Self(if s == 0 { 0x9e37_79b9_7f4a_7c15 } else { s })
    }

    #[cfg(test)]
    const fn from_seed(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_bounded(&mut self, bound: u32) -> u32 {
        if bound <= 1 {
            return 0;
        }
        u32::try_from(self.next_u64() % u64::from(bound)).unwrap_or(0)
    }
}

/// Randomized two-band search over inclusive `[lo, hi]`: scans the upper
/// dynamic band `[lo + offset, hi]` from a random starting point first,
/// wrapping around, and falls back to the lower static-reserved band
/// `[lo, lo + offset - 1]` only if the upper band is completely full.
///
/// Matches upstream `pkg/registry/core/service/ipallocator/ipallocator.go:257-286`
/// and `pkg/registry/core/service/allocator/bitmap.go:238-262`.
fn find_free_with_offset(
    lo: u32,
    hi: u32,
    offset: u32,
    rng: &mut AllocRng,
    is_used: impl Fn(u32) -> bool,
) -> Option<u32> {
    if lo > hi {
        return None;
    }
    let total = hi - lo + 1;
    let offset = if offset < total { offset } else { 0 };
    let upper_len = total - offset;
    if upper_len > 0 {
        let start = rng.next_bounded(upper_len);
        let base = lo + offset;
        for i in 0..upper_len {
            let candidate = base + ((start + i) % upper_len);
            if !is_used(candidate) {
                return Some(candidate);
            }
        }
    }
    if offset > 0 {
        let start = rng.next_bounded(offset);
        for i in 0..offset {
            let candidate = lo + ((start + i) % offset);
            if !is_used(candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Addresses and ports held by live services.
#[derive(Debug, Default)]
struct InUse {
    ips: BTreeSet<u32>,
    ips6: BTreeSet<Ipv6Addr>,
    ports: BTreeSet<i32>,
}

impl InUse {
    /// Marks `ip` used; `false` when it already was.
    fn take_ip(&mut self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.ips.insert(u32::from(a)),
            IpAddr::V6(a) => self.ips6.insert(a),
        }
    }

    fn add(&mut self, s: &Service) {
        for ip in s.spec.cluster_ips.iter().chain([&s.spec.cluster_ip]) {
            if let Ok(a) = ip.parse::<IpAddr>() {
                self.take_ip(a);
            }
        }
        for p in &s.spec.ports {
            if p.node_port > 0 {
                self.ports.insert(p.node_port);
            }
        }
        if s.spec.health_check_node_port > 0 {
            self.ports.insert(s.spec.health_check_node_port);
        }
    }

    fn next_ip(&mut self, rng: &mut AllocRng) -> Option<Ipv4Addr> {
        let (lo, hi) = cidr_bounds();
        let offset = calculate_ip_range_offset(DEFAULT_SERVICE_CIDR.1);
        let v = find_free_with_offset(lo, hi, offset, rng, |cand| self.ips.contains(&cand))?;
        self.ips.insert(v);
        Some(Ipv4Addr::from(v))
    }

    fn next_port(&mut self, rng: &mut AllocRng) -> Option<i32> {
        let (lo, hi) = node_port_bounds();
        let offset = calculate_port_range_offset(hi - lo + 1);
        let v = find_free_with_offset(lo, hi, offset, rng, |cand| {
            i32::try_from(cand).is_ok_and(|p| self.ports.contains(&p))
        })?;
        let p = i32::try_from(v).ok()?;
        self.ports.insert(p);
        Some(p)
    }
}

fn spec() -> FieldPath {
    FieldPath::new("spec")
}

/// Upstream `pkg/registry/core/service/storage/storage.go:251-326`
/// (`defaultOnReadService`): normalizes a stored Service before update so
/// `clusterIPs`, `ipFamilies`, and `ipFamilyPolicy` are always populated.
fn default_on_read_service(svc: &mut Service, families: ClusterIpFamilies) {
    normalize_cluster_ips(svc, None);
    if svc_uses_cluster_ip_field(svc) && svc.spec.ip_families.is_empty() {
        let primary = families.default_family();
        let other = if primary == "IPv4" { "IPv6" } else { "IPv4" };
        if svc.spec.cluster_ip == "None" {
            let selectorless = svc.spec.selector.as_ref().is_none_or(BTreeMap::is_empty);
            if selectorless {
                svc.spec.ip_family_policy = Some("RequireDualStack".to_owned());
                svc.spec.ip_families = vec![primary.to_owned(), other.to_owned()];
            } else {
                svc.spec.ip_family_policy = Some("SingleStack".to_owned());
                svc.spec.ip_families = vec![primary.to_owned()];
            }
        } else if !svc.spec.cluster_ips.is_empty() {
            svc.spec.ip_families = svc
                .spec
                .cluster_ips
                .iter()
                .map(|ip| {
                    if matches!(ip.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
                        "IPv6".to_owned()
                    } else {
                        "IPv4".to_owned()
                    }
                })
                .collect();
            if svc.spec.ip_families.len() == 1 {
                svc.spec.ip_family_policy = Some("SingleStack".to_owned());
            } else if svc.spec.ip_families.len() == 2 {
                svc.spec.ip_family_policy = Some("RequireDualStack".to_owned());
            }
        }
    }
    if svc.spec.type_ == "ExternalName" {
        svc.spec.internal_traffic_policy = None;
    }
}

/// Upstream `pkg/registry/core/service/storage/storage.go:493-554`
/// (`normalizeClusterIPs`): keeps singular `clusterIP` and plural
/// `clusterIPs` in sync before allocation and validation.
pub fn normalize_cluster_ips(new: &mut Service, old: Option<&Service>) {
    let Some(old) = old else {
        if !new.spec.cluster_ip.is_empty() && new.spec.cluster_ips.is_empty() {
            new.spec.cluster_ips = vec![new.spec.cluster_ip.clone()];
        }
        return;
    };
    if !old.spec.cluster_ips.is_empty()
        && new.spec.cluster_ips.is_empty()
        && old.spec.cluster_ip == new.spec.cluster_ip
    {
        new.spec.cluster_ips.clone_from(&old.spec.cluster_ips);
    }
    if old.spec.cluster_ip != new.spec.cluster_ip {
        if !old.spec.cluster_ip.is_empty() && new.spec.cluster_ip.is_empty() {
            if old.spec.cluster_ips == new.spec.cluster_ips {
                new.spec.cluster_ips.clear();
            }
        } else if old.spec.cluster_ips == new.spec.cluster_ips {
            new.spec.cluster_ips = vec![new.spec.cluster_ip.clone()];
        }
    }
}

/// Upstream `pkg/registry/core/service/storage/storage.go:560-614`
/// (`patchAllocatedValues`): carries allocated values of `old` into `new`
/// when the client omitted them (including headless `clusterIP: "None"`).
pub fn patch_allocated_values(new: &mut Service, old: &Service) {
    if svc_uses_cluster_ip_field(old) && svc_uses_cluster_ip_field(new) {
        if new.spec.cluster_ip.is_empty() {
            new.spec.cluster_ip.clone_from(&old.spec.cluster_ip);
        }
        if new.spec.cluster_ips.is_empty() && !old.spec.cluster_ips.is_empty() {
            new.spec.cluster_ips.clone_from(&old.spec.cluster_ips);
        }
    }
    if needs_node_ports(old) && needs_node_ports(new) {
        let old_nps: BTreeSet<i32> = old
            .spec
            .ports
            .iter()
            .map(|p| p.node_port)
            .filter(|&n| n != 0)
            .collect();
        let new_nps: BTreeSet<i32> = new
            .spec
            .ports
            .iter()
            .map(|p| p.node_port)
            .filter(|&n| n != 0)
            .collect();
        let used: BTreeSet<i32> = old_nps.intersection(&new_nps).copied().collect();
        let mut by_name: BTreeMap<&str, i32> = BTreeMap::new();
        for p in &old.spec.ports {
            by_name.insert(p.name.as_str(), p.node_port);
        }
        for p in &mut new.spec.ports {
            if p.node_port == 0 {
                if let Some(&old_val) = by_name.get(p.name.as_str()) {
                    if old_val != 0 && !used.contains(&old_val) {
                        p.node_port = old_val;
                    }
                }
            }
        }
    }
    if needs_hc_port(old) && needs_hc_port(new) && new.spec.health_check_node_port == 0 {
        new.spec.health_check_node_port = old.spec.health_check_node_port;
    }
}

/// Upstream `pkg/registry/core/service/strategy.go:355-373` (`sameNodePorts`):
/// `true` when `new` introduces no net-new non-zero `nodePort` relative to `old`.
fn same_node_ports(old: &Service, new: &Service) -> bool {
    let old_ports: BTreeSet<i32> = old
        .spec
        .ports
        .iter()
        .map(|p| p.node_port)
        .filter(|&n| n != 0)
        .collect();
    new.spec
        .ports
        .iter()
        .map(|p| p.node_port)
        .filter(|&n| n != 0)
        .all(|n| old_ports.contains(&n))
}

/// Upstream `pkg/registry/core/service/strategy.go:245-322`
/// (`dropTypeDependentFields`): clears type-dependent fields on update when
/// the new type no longer uses them **and** the user did not modify those
/// fields relative to `old`. Any modified field is left intact so validation
/// rejects it with `422`.
pub fn drop_type_dependent_fields(new: &mut Service, old: &Service) {
    // ClusterIP / ClusterIPs / IPFamilies / IPFamilyPolicy (strategy.go:260-272).
    if svc_uses_cluster_ip_field(old) && !svc_uses_cluster_ip_field(new) {
        if old.spec.cluster_ip == new.spec.cluster_ip
            && old.spec.cluster_ips == new.spec.cluster_ips
        {
            new.spec.cluster_ip.clear();
            new.spec.cluster_ips.clear();
        }
        if old.spec.ip_families == new.spec.ip_families {
            new.spec.ip_families.clear();
        }
        if old.spec.ip_family_policy.as_deref().unwrap_or("")
            == new.spec.ip_family_policy.as_deref().unwrap_or("")
        {
            new.spec.ip_family_policy = None;
        }
    }

    // NodePorts (strategy.go:277-281).
    if svc_allows_node_ports(old) && !svc_allows_node_ports(new) && same_node_ports(old, new) {
        for p in &mut new.spec.ports {
            p.node_port = 0;
        }
    }

    // HealthCheckNodePort (strategy.go:286-288).
    if needs_hc_port(old)
        && !needs_hc_port(new)
        && old.spec.health_check_node_port == new.spec.health_check_node_port
    {
        new.spec.health_check_node_port = 0;
    }

    // AllocateLoadBalancerNodePorts (strategy.go:292-298).
    if old.spec.type_ == "LoadBalancer" && new.spec.type_ != "LoadBalancer" {
        if let (Some(o), Some(n)) = (
            old.spec.allocate_load_balancer_node_ports,
            new.spec.allocate_load_balancer_node_ports,
        ) {
            if o == n {
                new.spec.allocate_load_balancer_node_ports = None;
            }
        }
    }

    // LoadBalancerClass (strategy.go:302-304).
    if old.spec.type_ == "LoadBalancer"
        && new.spec.type_ != "LoadBalancer"
        && old.spec.load_balancer_class == new.spec.load_balancer_class
    {
        new.spec.load_balancer_class = None;
    }

    // ExternalTrafficPolicy (strategy.go:308-310).
    if rk_api_core::defaults::service_externally_accessible(old)
        && !rk_api_core::defaults::service_externally_accessible(new)
        && old.spec.external_traffic_policy == new.spec.external_traffic_policy
    {
        new.spec.external_traffic_policy.clear();
    }

    // LoadBalancer status (strategy.go:319-321).
    if new.spec.type_ != "LoadBalancer" {
        new.status.load_balancer = Default::default();
    }
}

/// Upstream `pkg/registry/core/service/storage/alloc.go:996-1041`
/// (`isMatchingPreferDualStackClusterIPFields`).
fn is_matching_prefer_dual_stack(new: &Service, old: Option<&Service>) -> bool {
    let Some(old) = old else {
        return false;
    };
    if new.spec.ip_family_policy.is_none() || old.spec.type_ != new.spec.type_ {
        return false;
    }
    if !matches!(
        new.spec.type_.as_str(),
        "ClusterIP" | "NodePort" | "LoadBalancer"
    ) {
        return false;
    }
    if new.spec.ip_family_policy.as_deref() != Some("PreferDualStack")
        || old.spec.ip_family_policy.as_deref() != Some("PreferDualStack")
    {
        return false;
    }
    old.spec.cluster_ips == new.spec.cluster_ips && old.spec.ip_families == new.spec.ip_families
}

/// Update-only IP family prep and policy/count consistency checks
/// (upstream `storage/alloc.go:163-199`).
fn check_ip_family_policy_counts(
    svc: &mut Service,
    old: Option<&Service>,
    policy: &str,
    el: &mut ErrorList,
) {
    if let Some(old) = old {
        if policy == "SingleStack" {
            if old.spec.cluster_ips == svc.spec.cluster_ips && svc.spec.cluster_ips.len() > 1 {
                svc.spec.cluster_ips.truncate(1);
            }
            if old.spec.ip_families == svc.spec.ip_families && svc.spec.ip_families.len() > 1 {
                svc.spec.ip_families.truncate(1);
            }
        } else {
            if !svc.spec.cluster_ips.is_empty()
                && svc.spec.cluster_ips.len() < old.spec.cluster_ips.len()
            {
                el.push(FieldError::invalid(
                    &spec().child("ipFamilyPolicy"),
                    policy,
                    "must be 'SingleStack' to release the secondary cluster IP",
                ));
            }
            if !svc.spec.ip_families.is_empty()
                && svc.spec.ip_families.len() < old.spec.ip_families.len()
            {
                el.push(FieldError::invalid(
                    &spec().child("ipFamilyPolicy"),
                    policy,
                    "must be 'SingleStack' to release the secondary IP family",
                ));
            }
        }
    }
    if policy == "SingleStack" {
        if svc.spec.cluster_ips.len() == 2 {
            el.push(FieldError::invalid(
                &spec().child("ipFamilyPolicy"),
                policy,
                "must be 'RequireDualStack' or 'PreferDualStack' when multiple cluster IPs are specified",
            ));
        }
        if svc.spec.ip_families.len() == 2 {
            el.push(FieldError::invalid(
                &spec().child("ipFamilyPolicy"),
                policy,
                "must be 'RequireDualStack' or 'PreferDualStack' when multiple IP families are specified",
            ));
        }
    }
}

/// Upstream `pkg/registry/core/service/storage/alloc.go:104-303`
/// (`initIPFamilyFields`): initializes `spec.ipFamilyPolicy` and
/// `spec.ipFamilies` according to the cluster's configured IP families,
/// handles headless+selectorless special-casing, and rejects unconfigured
/// families or `RequireDualStack` on single-stack clusters with `422`.
pub fn init_ip_family_fields(
    svc: &mut Service,
    old: Option<&Service>,
    cluster_families: ClusterIpFamilies,
) -> ApiResult<()> {
    if svc.spec.type_ == "ExternalName" {
        return Ok(());
    }
    if is_matching_prefer_dual_stack(svc, old) {
        return Ok(());
    }

    // Default `ipFamilyPolicy` (alloc.go:136-150).
    rk_api_core::defaults::apply_service_ip_family_policy_default(svc, old);

    // Loose pre-validation of clusterIP / clusterIPs / ipFamilies / ipFamilyPolicy
    // (alloc.go:155-157).
    let pre_errs = rk_api_core::validation::validate_service_cluster_ips_related_fields(svc);
    if !pre_errs.is_empty() {
        return Err(ApiError::invalid(
            "",
            "Service",
            &svc.metadata.name,
            &pre_errs,
        ));
    }

    let mut el = ErrorList::new();
    let policy = svc.spec.ip_family_policy.clone().unwrap_or_default();
    check_ip_family_policy_counts(svc, old, &policy, &mut el);

    // Infer IPFamilies[] from ClusterIPs[] (alloc.go:203-225).
    for (i, ip) in svc.spec.cluster_ips.iter().enumerate() {
        if ip == "None" {
            break;
        }
        let fam = match ip.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => "IPv4",
            Ok(IpAddr::V6(_)) => "IPv6",
            Err(_) => "unknown",
        };
        if i >= svc.spec.ip_families.len() {
            if !cluster_families.contains(fam) {
                el.push(FieldError::invalid(
                    &spec().child("clusterIPs").index(i),
                    BadValue::string_list(Some(&svc.spec.cluster_ips)),
                    format!("{fam} is not configured on this cluster"),
                ));
            } else {
                svc.spec.ip_families.push(fam.to_owned());
            }
        }
    }

    if !el.is_empty() {
        return Err(ApiError::invalid("", "Service", &svc.metadata.name, &el));
    }

    // Special-case: headless + selectorless (alloc.go:235-258).
    // Allowed to have dual-stack families even on a single-stack cluster.
    let is_headless_selectorless =
        svc.spec.cluster_ip == "None" && svc.spec.selector.as_ref().is_none_or(BTreeMap::is_empty);
    if is_headless_selectorless {
        if svc.spec.ip_families.is_empty() {
            svc.spec
                .ip_families
                .push(cluster_families.default_family().to_owned());
        }
        if svc.spec.ip_families.len() < 2 && policy != "SingleStack" {
            let alt = if svc.spec.ip_families.first().map(String::as_str) == Some("IPv4") {
                "IPv6"
            } else {
                "IPv4"
            };
            svc.spec.ip_families.push(alt.to_owned());
        }
        return Ok(());
    }

    // Demanding dual-stack on a single-stack cluster (alloc.go:265-270).
    if policy == "RequireDualStack" && !cluster_families.is_dual_stack() {
        el.push(FieldError::invalid(
            &spec().child("ipFamilyPolicy"),
            policy.as_str(),
            "this cluster is not configured for dual-stack services",
        ));
    }

    // Every requested IP family must be configured on the cluster (alloc.go:273-277).
    for (i, fam) in svc.spec.ip_families.iter().enumerate() {
        if !cluster_families.contains(fam) {
            el.push(FieldError::invalid(
                &spec().child("ipFamilies").index(i),
                fam.as_str(),
                "not configured on this cluster",
            ));
        }
    }

    if !el.is_empty() {
        return Err(ApiError::invalid("", "Service", &svc.metadata.name, &el));
    }

    // Default empty ipFamilies to cluster primary family (alloc.go:285-287).
    if svc.spec.ip_families.is_empty() {
        svc.spec
            .ip_families
            .push(cluster_families.default_family().to_owned());
    }

    // Append secondary family when dual-stack is requested on a dual-stack
    // cluster (alloc.go:291-300).
    if policy != "SingleStack"
        && svc.spec.ip_families.len() == 1
        && cluster_families.is_dual_stack()
    {
        if svc.spec.ip_families.first().map(String::as_str) == Some("IPv4") {
            svc.spec.ip_families.push("IPv6".to_owned());
        } else if svc.spec.ip_families.first().map(String::as_str) == Some("IPv6") {
            svc.spec.ip_families.push("IPv4".to_owned());
        }
    }

    Ok(())
}

/// Reservation key of a ClusterIP (canonical IPv4 / IPv6 text; `None` for
/// headless / unparsable values).
fn ip_key(ip: &str) -> Option<String> {
    ip.parse::<IpAddr>()
        .ok()
        .map(|a| format!("{SERVICE_IP_RESERVATIONS}{a}"))
}

/// Reservation key of a NodePort / `healthCheckNodePort`.
fn port_key(p: i32) -> String {
    format!("{NODE_PORT_RESERVATIONS}{p}")
}

/// Every shared-storage reservation key held by `s` (every ClusterIP,
/// NodePort and `healthCheckNodePort`).
#[must_use]
pub fn reservation_keys(s: &Service) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for ip in s.spec.cluster_ips.iter().chain([&s.spec.cluster_ip]) {
        if let Some(k) = ip_key(ip) {
            out.insert(k);
        }
    }
    for p in &s.spec.ports {
        if p.node_port > 0 {
            out.insert(port_key(p.node_port));
        }
    }
    if s.spec.health_check_node_port > 0 {
        out.insert(port_key(s.spec.health_check_node_port));
    }
    out
}

/// Reservation owner token of a Service: `<namespace>/<uid>` (stable
/// across a `generateName` retry, unique per Service incarnation), or
/// `<namespace>/<name>` for an object without a `uid`.
#[must_use]
pub fn owner_token(s: &Service) -> String {
    SvcId::of(s, s).token()
}

/// Version tag of the claim-carrying reservation values written by R5.
const V2: &str = "v2:";

/// One parsed shared-storage reservation value. Three formats are
/// understood:
///
/// * `<namespace>/<uid>` (R4, and what is written now),
/// * `v2:<namespace>/<uid>|<claim id, 16 hex>|<unix seconds>` (R5) and
/// * `<namespace>/<name>` (R3).
///
/// Only the R5 format carries a claim id and a timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation<'a> {
    /// Owner token (`<namespace>/<uid>`, or `<namespace>/<name>` for R3).
    pub owner: &'a str,
    /// Claim id of the R5 request that wrote the value (v2 only).
    pub claim: Option<u64>,
    /// Unix seconds at which the claim was written (v2 only).
    pub reserved_at: Option<i64>,
}

impl<'a> Reservation<'a> {
    /// Parses a stored value; anything that is not a well-formed v2 value
    /// is a legacy owner token (non-UTF-8 values own nothing).
    #[must_use]
    pub fn parse(value: &'a [u8]) -> Self {
        let s = core::str::from_utf8(value).unwrap_or_default();
        let legacy = Self {
            owner: s,
            claim: None,
            reserved_at: None,
        };
        let Some(rest) = s.strip_prefix(V2) else {
            return legacy;
        };
        let mut it = rest.rsplitn(3, '|');
        let (Some(at), Some(claim), Some(owner)) = (it.next(), it.next(), it.next()) else {
            return legacy;
        };
        match (at.parse::<i64>(), u64::from_str_radix(claim, 16)) {
            (Ok(at), Ok(claim)) => Self {
                owner,
                claim: Some(claim),
                reserved_at: Some(at),
            },
            _ => legacy,
        }
    }
}

/// Identity of the Service incarnation that owns a reservation set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SvcId {
    ns: String,
    name: String,
    uid: String,
    /// A Service being **created**: it owns no pre-existing reservation
    /// at all (neither `<namespace>/<uid>` nor a legacy R3
    /// `<namespace>/<name>` left by an earlier Service of the same name),
    /// so every value it holds is put with an `Absent` precondition.
    fresh: bool,
}

impl SvcId {
    /// `named` gives the namespace / name, `owner` the uid.
    fn of(named: &Service, owner: &Service) -> Self {
        Self {
            ns: named.metadata.namespace.clone(),
            name: named.metadata.name.clone(),
            uid: owner.metadata.uid.clone(),
            fresh: false,
        }
    }

    fn token(&self) -> String {
        let id = if self.uid.is_empty() {
            &self.name
        } else {
            &self.uid
        };
        format!("{}/{id}", self.ns)
    }

    /// Whether `r` is owned by this incarnation: by uid (v2 / R4, any
    /// claim) or by the legacy R3 `<namespace>/<name>` token. A Service
    /// being created ([`Self::fresh`]) owns nothing.
    fn owns(&self, r: &Reservation<'_>) -> bool {
        if self.fresh {
            return false;
        }
        if r.owner == self.token() {
            return true;
        }
        r.claim.is_none()
            && r.owner
                .strip_prefix(self.ns.as_str())
                .and_then(|rest| rest.strip_prefix('/'))
                == Some(self.name.as_str())
    }
}

/// How a Service write treats its shared-storage reservations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reserve {
    /// Verify only (dry run): nothing is written.
    No,
    /// The write stores the Service: reserve every newly held value and
    /// release every dropped one.
    Hold,
    /// The write removes the Service (last finalizer gone): release
    /// everything it owns.
    Release,
}

/// The reservation ops of one Service write, committed in the **same**
/// `batch_txn` as the Service (see the module docs).
#[derive(Debug, Default)]
pub(crate) struct SvcPlan {
    id: SvcId,
    /// `put(owner)` + `Absent` / `delete` + `Exact(observed)` ops.
    pub(crate) ops: Vec<BatchOp>,
    /// Newly reserved keys the client requested explicitly, with the
    /// exact client-supplied field path that requested each (`422` there
    /// when a concurrent writer reserved one first).
    explicit: Vec<(String, FieldPath)>,
}

impl SvcPlan {
    /// `held`: the values the written Service holds (empty on removal);
    /// `old`: the values of the stored object it replaces; `seen`: the
    /// observed reservation entries.
    fn build(
        id: SvcId,
        held: &BTreeSet<String>,
        old: &BTreeSet<String>,
        explicit: &BTreeMap<String, FieldPath>,
        seen: &BTreeMap<String, KvEntry>,
    ) -> Self {
        let token = Bytes::from(id.token().into_bytes());
        let mut ops = Vec::new();
        let mut lost_paths = Vec::new();
        for key in held {
            // A create owns nothing, so EVERY value it holds is put with
            // `Absent` (a reservation seen while planning then fails the
            // batch as a whole). On update a value the stored Service
            // already held and that is still reserved is either ours (kept
            // as is) or one another owner holds that this Service merely
            // retains: neither is ever overwritten. EVERY value the update
            // newly holds carries a precondition: `Absent`, or — for a
            // same-owner (e.g. legacy orphan) reservation — `Exact` at the
            // observed revision, so a concurrent reclaim + re-claim of that
            // value fails the batch instead of committing a duplicate.
            // (`old` is empty and `owns` is false for a create.)
            let expect = match seen.get(key) {
                Some(_) if old.contains(key) => continue,
                Some(e) if id.owns(&Reservation::parse(&e.value)) => ExpectRev::Exact(e.mod_rev),
                _ => ExpectRev::Absent,
            };
            if let Some(path) = explicit.get(key) {
                lost_paths.push((key.clone(), path.clone()));
            }
            ops.push(
                BatchOp::put(Bytes::from(key.clone().into_bytes()), token.clone())
                    .with_expect(expect),
            );
        }
        for key in old.difference(held) {
            if let Some(e) = seen.get(key) {
                if id.owns(&Reservation::parse(&e.value)) {
                    ops.push(
                        BatchOp::delete(e.key.clone()).with_expect(ExpectRev::Exact(e.mod_rev)),
                    );
                }
            }
        }
        Self {
            id,
            ops,
            explicit: lost_paths,
        }
    }
}

impl InUse {
    /// Marks the value of one reservation key as used.
    fn add_key(&mut self, key: &str) {
        if let Some(ip) = key.strip_prefix(SERVICE_IP_RESERVATIONS) {
            if let Ok(a) = ip.parse::<IpAddr>() {
                self.take_ip(a);
            }
        } else if let Some(p) = key.strip_prefix(NODE_PORT_RESERVATIONS) {
            if let Ok(p) = p.parse::<i32>() {
                self.ports.insert(p);
            }
        }
    }
}

/// The field path of the primary ClusterIP as the client supplied it:
/// `spec.clusterIPs[0]` when `spec.clusterIPs` is set, else the scalar
/// `spec.clusterIP` (an old client; normalized into `clusterIPs` later).
fn cluster_ip_path(svc: &Service) -> FieldPath {
    if svc.spec.cluster_ips.is_empty() {
        spec().child("clusterIP")
    } else {
        spec().child("clusterIPs").index(0)
    }
}

/// The client-supplied (explicit) reservation keys of `svc`, each with the
/// field path that requested it: `spec.clusterIPs[i]` when the client
/// supplied `spec.clusterIPs`, else `spec.clusterIP` for a scalar-only
/// request, the first `spec.ports[i].nodePort` naming a port, then
/// `spec.healthCheckNodePort`. Computed **before** automatic allocation, so
/// an auto-filled port sharing an explicit NodePort never claims its path.
fn explicit_paths(svc: &Service) -> BTreeMap<String, FieldPath> {
    let mut out = BTreeMap::new();
    for (i, ip) in svc.spec.cluster_ips.iter().enumerate() {
        if let Some(k) = ip_key(ip) {
            out.entry(k)
                .or_insert_with(|| spec().child("clusterIPs").index(i));
        }
    }
    if let Some(k) = ip_key(&svc.spec.cluster_ip) {
        out.entry(k).or_insert_with(|| cluster_ip_path(svc));
    }
    for (i, p) in svc.spec.ports.iter().enumerate() {
        if p.node_port > 0 {
            out.entry(port_key(p.node_port))
                .or_insert_with(|| spec().child("ports").index(i).child("nodePort"));
        }
    }
    if svc.spec.health_check_node_port > 0 {
        out.entry(port_key(svc.spec.health_check_node_port))
            .or_insert_with(|| spec().child("healthCheckNodePort"));
    }
    out
}

/// `422` at the client-supplied field `path` for an explicitly requested
/// value (`key`) that a concurrent writer reserved first.
#[cold]
#[inline(never)]
fn lost_explicit(svc: &Service, key: &str, path: &FieldPath) -> ApiError {
    let mut errs = ErrorList::new();
    if let Some(ip) = key.strip_prefix(SERVICE_IP_RESERVATIONS) {
        errs.push(FieldError::invalid(
            path,
            ip,
            format!("failed to allocate IP {ip}: provided IP is already allocated"),
        ));
    } else {
        let port = key
            .strip_prefix(NODE_PORT_RESERVATIONS)
            .and_then(|p| p.parse::<i32>().ok())
            .unwrap_or_default();
        errs.push(FieldError::invalid(
            path,
            i64::from(port),
            "provided port is already allocated",
        ));
    }
    ApiError::invalid("", "Service", &svc.metadata.name, &errs)
}

#[cold]
#[inline(never)]
fn range_full(what: &str) -> ApiError {
    ApiError::internal(format!("failed to allocate a {what}: range is full"))
}

/// Picks (or verifies) every value of `svc` against `used` (no storage I/O).
fn choose(
    svc: &mut Service,
    old: Option<&Service>,
    primary_ip_path: &FieldPath,
    used: &mut InUse,
    rng: &mut AllocRng,
) -> ApiResult<()> {
    let mut errs = ErrorList::new();
    let kept_ip = old.is_some_and(|o| o.spec.cluster_ip == svc.spec.cluster_ip);
    let alloc_primary = old.is_none() || old.is_some_and(|o| o.spec.type_ == "ExternalName");
    if needs_cluster_ip_alloc(svc) {
        if svc.spec.cluster_ip.is_empty() {
            if alloc_primary {
                let ip = used.next_ip(rng).ok_or_else(|| range_full("serviceIP"))?;
                let ip_str = ip.to_string();
                svc.spec.cluster_ip = ip_str.clone();
                if svc.spec.cluster_ips.is_empty() {
                    svc.spec.cluster_ips.push(ip_str);
                } else {
                    svc.spec.cluster_ips[0] = ip_str;
                }
            }
        } else if !kept_ip && alloc_primary {
            match in_range(&svc.spec.cluster_ip) {
                None => errs.push(FieldError::invalid(
                    primary_ip_path,
                    svc.spec.cluster_ip.as_str(),
                    format!(
                        "failed to allocate IP {}: provided IP is not in the valid range. The range of valid IPs is {}/{}",
                        svc.spec.cluster_ip, DEFAULT_SERVICE_CIDR.0, DEFAULT_SERVICE_CIDR.1
                    ),
                )),
                Some(v) if used.ips.contains(&v) => {
                    errs.push(already_allocated_ip(primary_ip_path, &svc.spec.cluster_ip));
                }
                Some(v) => {
                    used.ips.insert(v);
                }
            }
        }
        choose_secondary_ips(svc, old, used, &mut errs);
    }
    choose_ports(svc, old, used, rng, &mut errs)?;
    if errs.is_empty() {
        Ok(())
    } else {
        Err(ApiError::invalid("", "Service", &svc.metadata.name, &errs))
    }
}

fn already_allocated_ip(path: &FieldPath, ip: &str) -> FieldError {
    FieldError::invalid(
        path,
        ip,
        format!("failed to allocate IP {ip}: provided IP is already allocated"),
    )
}

/// Secondary `clusterIPs` (dual-stack, e.g. an IPv6 `clusterIPs[1]`): every
/// accepted address is unique across Services like the primary one.
fn choose_secondary_ips(
    svc: &Service,
    old: Option<&Service>,
    used: &mut InUse,
    errs: &mut ErrorList,
) {
    let old_ips: BTreeSet<IpAddr> = old
        .map(|o| {
            o.spec
                .cluster_ips
                .iter()
                .chain([&o.spec.cluster_ip])
                .filter_map(|ip| ip.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    for (i, raw) in svc.spec.cluster_ips.iter().enumerate().skip(1) {
        // Unparsable values are reported by validation.
        let Ok(ip) = raw.parse::<IpAddr>() else {
            continue;
        };
        if old_ips.contains(&ip) {
            used.take_ip(ip);
            continue;
        }
        let path = spec().child("clusterIPs").index(i);
        if ip.is_ipv4() && in_range(raw).is_none() {
            errs.push(FieldError::invalid(
                &path,
                raw.as_str(),
                format!(
                    "failed to allocate IP {raw}: provided IP is not in the valid range. The range of valid IPs is {}/{}",
                    DEFAULT_SERVICE_CIDR.0, DEFAULT_SERVICE_CIDR.1
                ),
            ));
        } else if !used.take_ip(ip) {
            errs.push(already_allocated_ip(&path, raw));
        }
    }
}

/// NodePorts and `healthCheckNodePort`. Every port the Service keeps from
/// `old` and every explicitly requested port is marked used **before** any
/// automatic allocation, so an automatic traffic `nodePort` never takes the
/// requested `healthCheckNodePort` (and vice versa) and switching to
/// `externalTrafficPolicy: Local` never hands out a retained traffic port.
/// Explicit / retained traffic ports of a `LoadBalancer` with
/// `allocateLoadBalancerNodePorts: false` are allocated too; only the
/// automatic traffic ports are skipped for it.
fn choose_ports(
    svc: &mut Service,
    old: Option<&Service>,
    used: &mut InUse,
    rng: &mut AllocRng,
    errs: &mut ErrorList,
) -> ApiResult<()> {
    let old_ports: BTreeSet<i32> = old
        .map(|o| {
            o.spec
                .ports
                .iter()
                .map(|p| p.node_port)
                .filter(|p| *p > 0)
                .collect()
        })
        .unwrap_or_default();
    let old_hc = old
        .map(|o| o.spec.health_check_node_port)
        .filter(|p| *p > 0);
    let typed = matches!(svc.spec.type_.as_str(), "NodePort" | "LoadBalancer");
    let (np, hcn) = (needs_node_ports(svc), needs_hc_port(svc));
    let hc = svc.spec.health_check_node_port;
    // 1. Retained values.
    if typed {
        for p in &svc.spec.ports {
            if old_ports.contains(&p.node_port) {
                used.ports.insert(p.node_port);
            }
        }
    }
    let hc_retained = hcn && hc != 0 && old_hc == Some(hc);
    if hc_retained {
        used.ports.insert(hc);
    }
    // 2. New explicit values (range + uniqueness). Within one Service a
    // traffic `nodePort` is unique per `(protocol, nodePort)` (like
    // validation): `dns-tcp` + `dns-udp` may share one NodePort, which is
    // then checked (and reserved) once.
    if typed {
        let mut own: BTreeMap<i32, BTreeSet<&str>> = BTreeMap::new();
        for (i, p) in svc.spec.ports.iter().enumerate() {
            if p.node_port != 0 && !old_ports.contains(&p.node_port) {
                let protocols = own.entry(p.node_port).or_default();
                let shared = !protocols.is_empty() && !protocols.contains(p.protocol.as_str());
                protocols.insert(p.protocol.as_str());
                if !shared {
                    let path = spec().child("ports").index(i).child("nodePort");
                    check_explicit_port(errs, used, &path, p.node_port);
                }
            }
        }
    }
    if hcn && hc != 0 && !hc_retained {
        // An explicitly requested `healthCheckNodePort` is allocated from
        // the same NodePort pool (upstream `allocHealthCheckNodePort`).
        check_explicit_port(errs, used, &spec().child("healthCheckNodePort"), hc);
    }
    // 3. Automatic values. Ports sharing a service `port` number (e.g. TCP
    // and UDP 53) share one NodePort (upstream `svcPortToNodePort`) unless
    // `(protocol, nodePort)` is already assigned on this Service (e.g.
    // `UDP/54 -> 30053` blocks `UDP/53` from sharing `TCP/53 -> 30053`):
    // then a fresh NodePort is allocated instead of a duplicate.
    if np {
        let mut by_port: BTreeMap<i32, i32> = BTreeMap::new();
        let mut assigned: BTreeSet<(String, i32)> = BTreeSet::new();
        for p in &svc.spec.ports {
            if p.node_port > 0 {
                by_port.entry(p.port).or_insert(p.node_port);
                assigned.insert((p.protocol.clone(), p.node_port));
            }
        }
        for p in &mut svc.spec.ports {
            if p.node_port == 0 {
                let shared = by_port
                    .get(&p.port)
                    .copied()
                    .filter(|&n| !assigned.contains(&(p.protocol.clone(), n)));
                p.node_port = match shared {
                    Some(n) => n,
                    None => used.next_port(rng).ok_or_else(|| range_full("nodePort"))?,
                };
                by_port.entry(p.port).or_insert(p.node_port);
                assigned.insert((p.protocol.clone(), p.node_port));
            }
        }
    }
    if hcn && hc == 0 {
        svc.spec.health_check_node_port =
            used.next_port(rng).ok_or_else(|| range_full("nodePort"))?;
    }
    Ok(())
}

/// Range + uniqueness check of an explicitly requested NodePort.
fn check_explicit_port(errs: &mut ErrorList, used: &mut InUse, path: &FieldPath, port: i32) {
    if !NODE_PORT_RANGE.contains(&port) {
        errs.push(FieldError::invalid(
            path,
            i64::from(port),
            format!(
                "provided port is not in the valid range. The range of valid ports is {}-{}",
                NODE_PORT_RANGE.start(),
                NODE_PORT_RANGE.end()
            ),
        ));
    } else if !used.ports.insert(port) {
        errs.push(FieldError::invalid(
            path,
            i64::from(port),
            "provided port is already allocated",
        ));
    }
}

#[cold]
#[inline(never)]
pub(crate) fn alloc_exhausted() -> ApiError {
    ApiError::internal("failed to allocate a serviceIP / nodePort: too many concurrent allocations")
}

impl<S: KvStore> ApiPipeline<S> {
    /// Allocates (or verifies) the ClusterIPs, NodePorts and
    /// `healthCheckNodePort` of `svc` against every other live service and
    /// every shared-storage reservation, and plans the reservation ops to
    /// commit atomically with the Service write (see [`Reserve`]). `old` is
    /// the stored object on update (its allocations are kept and it owns
    /// the reservations).
    pub(crate) async fn allocate_service(
        &self,
        svc: &mut Service,
        old: Option<&Service>,
        reserve: Reserve,
    ) -> ApiResult<SvcPlan> {
        let old_norm = old.map(|o| {
            let mut c = o.clone();
            default_on_read_service(&mut c, self.service_ip_families);
            c
        });
        let old_ref = old_norm.as_ref();
        if let Some(o) = old_ref {
            patch_allocated_values(svc, o);
        }
        let mut id = SvcId::of(svc, old.unwrap_or(svc));
        id.fresh = old.is_none();
        // Capture client-supplied paths before `normalize_cluster_ips` copies
        // scalar `clusterIP` into `clusterIPs`.
        let explicit = explicit_paths(svc);
        let primary_ip_path = cluster_ip_path(svc);
        normalize_cluster_ips(svc, old_ref);
        init_ip_family_fields(svc, old_ref, self.service_ip_families)?;
        let (mut used, seen) = self.services_in_use(svc, &id).await?;
        let mut rng = AllocRng::from_system();
        choose(svc, old_ref, &primary_ip_path, &mut used, &mut rng)?;
        if let Some(o) = old_ref {
            drop_type_dependent_fields(svc, o);
        }
        let old_keys = old.map(reservation_keys).unwrap_or_default();
        Ok(match reserve {
            Reserve::No => SvcPlan::default(),
            Reserve::Hold => {
                SvcPlan::build(id, &reservation_keys(svc), &old_keys, &explicit, &seen)
            }
            Reserve::Release => SvcPlan::build(id, &BTreeSet::new(), &old_keys, &explicit, &seen),
        })
    }

    /// Values held by every other live service and every shared-storage
    /// reservation not owned by `id`, plus every observed reservation entry.
    async fn services_in_use(
        &self,
        svc: &Service,
        id: &SvcId,
    ) -> ApiResult<(InUse, BTreeMap<String, KvEntry>)> {
        let mut used = InUse::default();
        for s in self.list_all::<Service>("").await? {
            let same = s.metadata.namespace == svc.metadata.namespace
                && s.metadata.name == svc.metadata.name;
            if !same {
                used.add(&s);
            }
        }
        let mut seen = BTreeMap::new();
        for prefix in [SERVICE_IP_RESERVATIONS, NODE_PORT_RESERVATIONS] {
            let (entries, _) = self
                .list_entries(prefix, None)
                .await
                .map_err(|e| ApiError::store(gr("", "services"), &svc.metadata.name, &e))?;
            for e in entries {
                let key = String::from_utf8_lossy(&e.key).into_owned();
                if !id.owns(&Reservation::parse(&e.value)) {
                    used.add_key(&key);
                }
                seen.insert(key, e);
            }
        }
        Ok((used, seen))
    }

    /// The release plan of an immediate delete of the stored Service `svc`:
    /// every value it holds that it still owns is deleted at its observed
    /// revision.
    pub(crate) async fn release_plan(&self, svc: &Service) -> ApiResult<SvcPlan> {
        let keys = reservation_keys(svc);
        let mut seen = BTreeMap::new();
        for key in &keys {
            let (e, _) = self
                .store
                .get(key.as_bytes(), None)
                .await
                .map_err(|e| ApiError::store(gr("", "services"), &svc.metadata.name, &e))?;
            if let Some(e) = e {
                seen.insert(key.clone(), e);
            }
        }
        let id = SvcId::of(svc, svc);
        Ok(SvcPlan::build(
            id,
            &BTreeSet::new(),
            &keys,
            &BTreeMap::new(),
            &seen,
        ))
    }

    /// Diagnoses a conflicting batch whose Service precondition still
    /// holds **at revision `at`** (the revision the Service was re-read
    /// at, so the Service and its reservations are judged at one pinned
    /// snapshot: a delete + re-create of the Service onto an explicitly
    /// requested value after that read is never mistaken for a lost value):
    /// `422` at the field path when an explicitly requested value is
    /// reserved by another owner; `Ok(())` when an auto-allocated value (or
    /// an old reservation) raced, so the caller re-allocates.
    pub(crate) async fn check_lost_explicit(
        &self,
        svc: &Service,
        plan: &SvcPlan,
        at: Revision,
    ) -> ApiResult<()> {
        for (key, path) in &plan.explicit {
            let e = match self.store.get(key.as_bytes(), Some(at)).await {
                Ok((e, _)) => e,
                // The pinned snapshot is gone: re-allocate (and re-diagnose
                // a renewed conflict) against fresh reads.
                Err(StoreError::Compacted { .. }) => return Ok(()),
                Err(e) => {
                    return Err(ApiError::store(gr("", "services"), &svc.metadata.name, &e));
                }
            };
            if e.is_some_and(|e| !plan.id.owns(&Reservation::parse(&e.value))) {
                return Err(lost_explicit(svc, key, path));
            }
        }
        Ok(())
    }

    /// **One-time startup recovery** after upgrading from pre-atomic
    /// (R5 / legacy) storage: deletes every ClusterIP / NodePort /
    /// `healthCheckNodePort` reservation that no live Service holds (e.g.
    /// one left by a pre-R6 process that crashed after reserving and
    /// before writing its Service). Returns how many were deleted.
    ///
    /// Race-free without any grace clock, and safe to run concurrently with
    /// R6 pipelines (which commit a Service and its reservations in ONE
    /// `batch_txn`):
    ///
    /// 1. every reservation is listed at one pinned revision `r1`;
    /// 2. every live Service is then listed at `r2 >= r1`;
    /// 3. a reservation of `r1` whose value no Service of `r2` holds is
    ///    deleted with `Exact(mod_rev as of r1)`.
    ///
    /// An R6 batch committed at `R <= r1` put its Service in `r2` too (or a
    /// later batch removed the Service **and** released its reservations,
    /// so the `Exact` delete conflicts); a batch committed at `R > r1` is
    /// not in `r1` at all. A conflicting delete (a concurrent R6 write
    /// legitimately removed or re-reserved the value) is skipped.
    ///
    /// Not a periodic sweeper: R6 never creates orphans.
    pub async fn reclaim_legacy_orphan_service_reservations(&self) -> ApiResult<usize> {
        let store_err = |e: &StoreError| ApiError::store(gr("", "services"), "", e);
        let mut attempts = 0;
        let (reservations, services) = loop {
            attempts += 1;
            match self.reclaim_snapshot().await {
                Ok(snap) => break snap,
                Err(StoreError::Compacted { .. }) if attempts < ALLOC_ATTEMPTS => {}
                Err(e) => return Err(store_err(&e)),
            }
        };
        let services = services?;
        let held: BTreeSet<String> = services.iter().flat_map(reservation_keys).collect();
        let mut reclaimed = 0;
        for e in reservations {
            let key = String::from_utf8_lossy(&e.key).into_owned();
            if held.contains(&key) {
                continue;
            }
            if self
                .write::<Service>("", &key, ExpectRev::Exact(e.mod_rev), WriteOp::Delete)
                .await?
                .is_some()
            {
                reclaimed += 1;
            }
        }
        Ok(reclaimed)
    }

    /// Every reservation at one pinned revision `r1`, then every live
    /// Service at `r2 >= r1` (see
    /// [`Self::reclaim_legacy_orphan_service_reservations`]).
    async fn reclaim_snapshot(
        &self,
    ) -> Result<(Vec<KvEntry>, ApiResult<Vec<Service>>), StoreError> {
        let (mut reservations, r1) = self.list_entries(SERVICE_IP_RESERVATIONS, None).await?;
        let (ports, _) = self.list_entries(NODE_PORT_RESERVATIONS, Some(r1)).await?;
        reservations.extend(ports);
        let (services, r2) = self.list_all_at::<Service>("", None).await?;
        debug_assert!(r2 >= r1, "the Service list is never older than r1");
        Ok((reservations, services))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_bounds_and_membership() {
        let (lo, hi) = cidr_bounds();
        assert_eq!(Ipv4Addr::from(lo), Ipv4Addr::new(10, 96, 0, 1));
        assert_eq!(Ipv4Addr::from(hi), Ipv4Addr::new(10, 111, 255, 254));
        assert!(in_range("10.100.0.7").is_some());
        assert!(in_range("10.112.0.1").is_none());
        assert!(in_range("bogus").is_none());
        // Upstream KEP-3070 offsets: 256 for /12, 86 for 30000-32767.
        assert_eq!(calculate_ip_range_offset(12), 256);
        assert_eq!(calculate_ip_range_offset(24), 16);
        assert_eq!(calculate_ip_range_offset(28), 0);
        assert_eq!(calculate_port_range_offset(2768), 86);
        assert_eq!(calculate_port_range_offset(100), 16);
        assert_eq!(calculate_port_range_offset(16), 0);
        assert_eq!(calculate_port_range_offset(10000), 128);
        let mut u = InUse::default();
        let mut rng = AllocRng::from_seed(42);
        let ip1 = u.next_ip(&mut rng).unwrap();
        let ip2 = u.next_ip(&mut rng).unwrap();
        assert_ne!(ip1, ip2);
        // Dynamic IPs prefer the upper band (>= 10.96.1.1).
        assert!(u32::from(ip1) >= lo + 256);
        assert!(u32::from(ip2) >= lo + 256);
        let p1 = u.next_port(&mut rng).unwrap();
        let p2 = u.next_port(&mut rng).unwrap();
        assert_ne!(p1, p2);
        // Dynamic NodePorts prefer the upper band (>= 30086).
        assert!((30086..=32767).contains(&p1));
        assert!((30086..=32767).contains(&p2));
    }

    #[test]
    fn dynamic_band_falls_back_to_static_band_when_upper_exhausted() {
        let mut rng = AllocRng::from_seed(7);
        let mut used = BTreeSet::new();
        // Range [100, 109] (size 10), offset 3 => static [100..=102], dynamic [103..=109].
        for _ in 0..7 {
            let v = find_free_with_offset(100, 109, 3, &mut rng, |c| used.contains(&c)).unwrap();
            assert!(
                (103..=109).contains(&v),
                "must exhaust upper band first: {v}"
            );
            assert!(used.insert(v));
        }
        // Upper band is now full; next 3 allocations must come from lower static band.
        for _ in 0..3 {
            let v = find_free_with_offset(100, 109, 3, &mut rng, |c| used.contains(&c)).unwrap();
            assert!(
                (100..=102).contains(&v),
                "must fall back to lower band: {v}"
            );
            assert!(used.insert(v));
        }
        // Range completely full.
        assert_eq!(
            find_free_with_offset(100, 109, 3, &mut rng, |c| used.contains(&c)),
            None
        );
    }

    #[test]
    fn ipv6_reservation_keys_are_canonical() {
        assert_eq!(
            ip_key("FD00:0:0::10"),
            Some(format!("{SERVICE_IP_RESERVATIONS}fd00::10"))
        );
        assert_eq!(ip_key("None"), None);
        let mut s = Service::default();
        s.spec.cluster_ip = "10.96.0.5".into();
        s.spec.cluster_ips = vec!["10.96.0.5".into(), "fd00::5".into()];
        let keys = reservation_keys(&s);
        assert!(keys.contains(&format!("{SERVICE_IP_RESERVATIONS}fd00::5")));
        assert_eq!(keys.len(), 2);
        let mut u = InUse::default();
        u.add(&s);
        assert!(!u.take_ip("fd00:0::5".parse().unwrap()));
        assert!(u.take_ip("fd00::6".parse().unwrap()));
    }
}
