//! The load-balancer IP allocator.
//!
//! [`Ipam`] decides which pool addresses each `type: LoadBalancer` Service
//! holds. It keeps no state of its own that is not also in the cluster: the
//! controller rebuilds it after every restart from the addresses already in
//! Service status ([`Ipam::claim_existing`], oldest Service first), and only
//! then hands out new ones ([`Ipam::assign`]). That makes a restart safe by
//! construction: an address that some Service shows is never given to
//! another Service while the first still claims it.
//!
//! Allocation follows MetalLB:
//!
//! * a Service that names its addresses (`spec.loadBalancerIP`, or the
//!   `load-balancer-ips` annotation) gets exactly those, or nothing;
//! * otherwise it keeps the addresses it already shows when they are still
//!   valid (no churn on resync, restart or unrelated config changes),
//!   shares an address with a compatible Service of the same sharing key,
//!   or takes the LOWEST free address of the selected pool (or of every
//!   pool, in configuration order);
//! * an address may be held by several Services only when they all carry the
//!   same sharing key (`allow-shared-ip`), use pairwise disjoint
//!   `(protocol, port)` pairs, and agree on the traffic policy (all
//!   `externalTrafficPolicy: Cluster`, or all `Local` over the same
//!   selector, so one announcing node serves them all).
//!
//! Failure never leaves a partial hold: when [`Ipam::assign`] errors, the
//! Service holds nothing and the error says why, in operator terms.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::pool::{Family, PoolSet};

/// A Service's `namespace/name`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SvcKey {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
}

impl SvcKey {
    /// `namespace/name`.
    #[must_use]
    pub fn new(namespace: &str, name: &str) -> Self {
        Self {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        }
    }
}

impl fmt::Display for SvcKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

/// A Service port's protocol.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Protocol {
    /// `TCP` (the default).
    Tcp,
    /// `UDP`.
    Udp,
    /// `SCTP`.
    Sctp,
}

impl Protocol {
    /// Parses `spec.ports[].protocol` (empty means `TCP`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "" | "TCP" => Some(Self::Tcp),
            "UDP" => Some(Self::Udp),
            "SCTP" => Some(Self::Sctp),
            _ => None,
        }
    }

    /// Lowercase name, as in `tcp/80`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
        }
    }
}

/// One `(protocol, port)` a Service exposes.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PortKey {
    /// Protocol.
    pub protocol: Protocol,
    /// Service port.
    pub port: u16,
}

impl fmt::Display for PortKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.protocol.as_str(), self.port)
    }
}

/// Which address families a Service wants (upstream `ipFamilyPolicy` +
/// `ipFamilies[0]`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FamilyPolicy {
    /// `SingleStack` of this family.
    Single(Family),
    /// `PreferDualStack`: the primary is required, the other family is taken
    /// when a pool has a free address of it.
    PreferDual(Family),
    /// `RequireDualStack`: one address of each family, or none.
    RequireDual(Family),
}

impl FamilyPolicy {
    /// `(family, required)` in allocation order.
    #[must_use]
    pub fn wanted(self) -> Vec<(Family, bool)> {
        match self {
            Self::Single(f) => vec![(f, true)],
            Self::PreferDual(f) => vec![(f, true), (f.other(), false)],
            Self::RequireDual(f) => vec![(f, true), (f.other(), true)],
        }
    }

    /// `true` when `family` may be held.
    #[must_use]
    pub fn allows(self, family: Family) -> bool {
        match self {
            Self::Single(f) => f == family,
            Self::PreferDual(_) | Self::RequireDual(_) => true,
        }
    }
}

/// What a Service asks the allocator for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    /// The Service.
    pub key: SvcKey,
    /// Families.
    pub families: FamilyPolicy,
    /// Explicitly requested addresses (empty: allocate).
    pub requested: Vec<IpAddr>,
    /// Pool restriction (`address-pool` annotation).
    pub pool: Option<String>,
    /// Sharing key (`allow-shared-ip` annotation).
    pub sharing_key: Option<String>,
    /// The Service's `(protocol, port)` pairs.
    pub ports: BTreeSet<PortKey>,
    /// `Some(canonical selector)` under `externalTrafficPolicy: Local`.
    pub local_selector: Option<String>,
}

impl Request {
    /// A single-stack IPv4 request with no annotations (tests, examples).
    #[must_use]
    pub fn simple(key: SvcKey) -> Self {
        Self {
            key,
            families: FamilyPolicy::Single(Family::V4),
            requested: Vec::new(),
            pool: None,
            sharing_key: None,
            ports: BTreeSet::new(),
            local_selector: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Holder {
    key: SvcKey,
    sharing_key: Option<String>,
    ports: BTreeSet<PortKey>,
    local_selector: Option<String>,
}

impl Holder {
    fn of(req: &Request) -> Self {
        Self {
            key: req.key.clone(),
            sharing_key: req.sharing_key.clone(),
            ports: req.ports.clone(),
            local_selector: req.local_selector.clone(),
        }
    }
}

/// Why a Service could not get (all of) its addresses. The [`fmt::Display`]
/// text is written for the operator reading `kubectl describe service`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AllocError {
    /// No pool is configured at all.
    NoPools,
    /// The `address-pool` annotation names an unknown pool.
    UnknownPool {
        /// The requested pool.
        pool: String,
        /// Every configured pool.
        known: Vec<String>,
    },
    /// No (selected) pool has addresses of `family`.
    NoPoolForFamily {
        /// The family.
        family: Family,
        /// The selected pool, if any.
        pool: Option<String>,
    },
    /// Every address of `family` in the (selected) pools is taken.
    Exhausted {
        /// The family.
        family: Family,
        /// The selected pool, if any.
        pool: Option<String>,
    },
    /// A requested address is outside every pool (or the selected one).
    NotInPool {
        /// The address.
        ip: IpAddr,
        /// The selected pool, if any.
        pool: Option<String>,
    },
    /// A requested address's family is not one the Service has.
    FamilyMismatch {
        /// The address.
        ip: IpAddr,
    },
    /// Two requested addresses of one family.
    DuplicateFamily {
        /// The family.
        family: Family,
    },
    /// A requested address is held by a Service it cannot be shared with.
    InUse {
        /// The address.
        ip: IpAddr,
        /// The holder.
        by: SvcKey,
    },
    /// A shared address already serves one of the Service's ports.
    PortConflict {
        /// The address.
        ip: IpAddr,
        /// The holder.
        by: SvcKey,
        /// The clashing port.
        port: PortKey,
    },
    /// Services sharing an address disagree on `externalTrafficPolicy` (or,
    /// under `Local`, on their selector).
    TrafficPolicyMismatch {
        /// The address.
        ip: IpAddr,
        /// The holder.
        by: SvcKey,
    },
}

impl fmt::Display for AllocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let in_pool = |pool: &Option<String>| {
            pool.as_ref().map_or_else(
                || "any address pool".to_owned(),
                |p| format!("address pool {p:?}"),
            )
        };
        match self {
            Self::NoPools => f.write_str(
                "no load-balancer address pool is configured; start the server with --lb-pool <range>",
            ),
            Self::UnknownPool { pool, known } => write!(
                f,
                "address pool {pool:?} does not exist (configured: {})",
                known.join(", ")
            ),
            Self::NoPoolForFamily { family, pool } => write!(
                f,
                "{} has no {family} addresses; add an {family} range with --lb-pool",
                in_pool(pool)
            ),
            Self::Exhausted { family, pool } => write!(
                f,
                "no free {family} address left in {}; add addresses with --lb-pool or delete unused LoadBalancer Services",
                in_pool(pool)
            ),
            Self::NotInPool { ip, pool } => {
                write!(f, "requested address {ip} is not in {}", in_pool(pool))
            }
            Self::FamilyMismatch { ip } => write!(
                f,
                "requested address {ip} is {} but the Service's spec.ipFamilies does not include it",
                Family::of(*ip)
            ),
            Self::DuplicateFamily { family } => {
                write!(f, "more than one {family} address is requested")
            }
            Self::InUse { ip, by } => write!(
                f,
                "address {ip} is already used by Service {by}; to share it, give both Services the same lb.rustkube.io/allow-shared-ip value and different ports"
            ),
            Self::PortConflict { ip, by, port } => write!(
                f,
                "address {ip} is shared with Service {by}, which already uses {port}"
            ),
            Self::TrafficPolicyMismatch { ip, by } => write!(
                f,
                "address {ip} is shared with Service {by}, but Services sharing an address must have the same externalTrafficPolicy (and, for Local, the same selector)"
            ),
        }
    }
}

impl std::error::Error for AllocError {}

/// Used and total addresses of one pool and family.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolUsage {
    /// Pool name.
    pub pool: String,
    /// Family.
    pub family: Family,
    /// Usable addresses (saturating).
    pub capacity: u128,
    /// Distinct addresses held.
    pub used: u128,
}

/// The allocator's state.
#[derive(Clone, Debug, Default)]
pub struct Ipam {
    pools: PoolSet,
    by_ip: BTreeMap<IpAddr, Vec<Holder>>,
    by_svc: BTreeMap<SvcKey, Vec<IpAddr>>,
}

impl Ipam {
    /// An empty allocator over `pools`.
    #[must_use]
    pub fn new(pools: PoolSet) -> Self {
        Self {
            pools,
            by_ip: BTreeMap::new(),
            by_svc: BTreeMap::new(),
        }
    }

    /// The configured pools.
    #[must_use]
    pub fn pools(&self) -> &PoolSet {
        &self.pools
    }

    /// The addresses `key` holds (primary family first).
    #[must_use]
    pub fn held(&self, key: &SvcKey) -> &[IpAddr] {
        self.by_svc.get(key).map_or(&[], Vec::as_slice)
    }

    /// The Services holding `ip`.
    pub fn holders(&self, ip: IpAddr) -> impl Iterator<Item = &SvcKey> + '_ {
        self.by_ip.get(&ip).into_iter().flatten().map(|h| &h.key)
    }

    /// Every held address.
    pub fn held_addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.by_ip.keys().copied()
    }

    /// Every Service holding at least one address.
    pub fn services(&self) -> impl Iterator<Item = &SvcKey> + '_ {
        self.by_svc.keys()
    }

    /// Drops every hold of `key` and returns the addresses it held.
    pub fn release(&mut self, key: &SvcKey) -> Vec<IpAddr> {
        let ips = self.by_svc.remove(key).unwrap_or_default();
        for ip in &ips {
            if let Some(hs) = self.by_ip.get_mut(ip) {
                hs.retain(|h| h.key != *key);
                if hs.is_empty() {
                    self.by_ip.remove(ip);
                }
            }
        }
        ips
    }

    /// Restart recovery: `req` keeps whichever of `current` (the addresses its
    /// status shows) are still valid for it, WITHOUT allocating anything new.
    /// Callers run this for every Service (oldest first) before the first
    /// [`Self::assign`], so an invalid status of one Service can never take an
    /// address another Service still shows.
    pub fn claim_existing(&mut self, req: &Request, current: &[IpAddr]) -> Vec<IpAddr> {
        self.release(&req.key);
        let mut kept: Vec<IpAddr> = Vec::new();
        for &ip in current {
            let family = Family::of(ip);
            if !req.families.allows(family) || kept.iter().any(|k| Family::of(*k) == family) {
                continue;
            }
            if !req.requested.is_empty() && !req.requested.contains(&ip) {
                continue;
            }
            if self.allowed(req, ip).is_ok() && self.compatible(req, ip).is_ok() {
                kept.push(ip);
            }
        }
        self.commit(req, &kept);
        kept
    }

    /// The addresses `req` should hold, given the addresses its status
    /// currently shows (`current`), and records them. Idempotent: assigning
    /// the result again changes nothing.
    ///
    /// # Errors
    /// Why a required address could not be had; the Service then holds
    /// nothing.
    pub fn assign(&mut self, req: &Request, current: &[IpAddr]) -> Result<Vec<IpAddr>, AllocError> {
        let previous = self.release(&req.key);
        let result = if req.requested.is_empty() {
            self.pick(req, current, &previous)
        } else {
            self.check_requested(req).map(|()| req.requested.clone())
        };
        match result {
            Ok(ips) => {
                self.commit(req, &ips);
                Ok(ips)
            }
            Err(e) => Err(e),
        }
    }

    /// Per-pool, per-family usage.
    #[must_use]
    pub fn usage(&self) -> Vec<PoolUsage> {
        let mut out = Vec::new();
        for p in self.pools.pools() {
            for family in [Family::V4, Family::V6] {
                if !p.has_family(family) {
                    continue;
                }
                let used = self
                    .by_ip
                    .keys()
                    .filter(|ip| Family::of(**ip) == family && p.contains(**ip))
                    .count();
                out.push(PoolUsage {
                    pool: p.name.clone(),
                    family,
                    capacity: p.capacity(family),
                    used: u128::try_from(used).unwrap_or(u128::MAX),
                });
            }
        }
        out
    }

    fn commit(&mut self, req: &Request, ips: &[IpAddr]) {
        if ips.is_empty() {
            return;
        }
        for ip in ips {
            self.by_ip.entry(*ip).or_default().push(Holder::of(req));
        }
        self.by_svc.insert(req.key.clone(), ips.to_vec());
    }

    /// Pool restriction check for one address.
    fn allowed(&self, req: &Request, ip: IpAddr) -> Result<(), AllocError> {
        if let Some(name) = &req.pool {
            let Some(pool) = self.pools.pool(name) else {
                return Err(self.unknown_pool(name));
            };
            if !pool.contains(ip) {
                return Err(AllocError::NotInPool {
                    ip,
                    pool: req.pool.clone(),
                });
            }
            return Ok(());
        }
        if self.pools.contains(ip) {
            Ok(())
        } else {
            Err(AllocError::NotInPool { ip, pool: None })
        }
    }

    /// Sharing check of one address against its other holders.
    fn compatible(&self, req: &Request, ip: IpAddr) -> Result<(), AllocError> {
        for h in self.by_ip.get(&ip).into_iter().flatten() {
            if h.key == req.key {
                continue;
            }
            let shareable =
                matches!((&h.sharing_key, &req.sharing_key), (Some(a), Some(b)) if a == b);
            if !shareable {
                return Err(AllocError::InUse {
                    ip,
                    by: h.key.clone(),
                });
            }
            if let Some(port) = h.ports.intersection(&req.ports).next() {
                return Err(AllocError::PortConflict {
                    ip,
                    by: h.key.clone(),
                    port: *port,
                });
            }
            if h.local_selector != req.local_selector {
                return Err(AllocError::TrafficPolicyMismatch {
                    ip,
                    by: h.key.clone(),
                });
            }
        }
        Ok(())
    }

    fn unknown_pool(&self, name: &str) -> AllocError {
        AllocError::UnknownPool {
            pool: name.to_owned(),
            known: self.pools.pools().iter().map(|p| p.name.clone()).collect(),
        }
    }

    fn check_requested(&self, req: &Request) -> Result<(), AllocError> {
        if self.pools.is_empty() {
            return Err(AllocError::NoPools);
        }
        let mut families = BTreeSet::new();
        for &ip in &req.requested {
            let family = Family::of(ip);
            if !req.families.allows(family) {
                return Err(AllocError::FamilyMismatch { ip });
            }
            if !families.insert(family) {
                return Err(AllocError::DuplicateFamily { family });
            }
            self.allowed(req, ip)?;
            self.compatible(req, ip)?;
        }
        Ok(())
    }

    fn pick(
        &self,
        req: &Request,
        current: &[IpAddr],
        previous: &[IpAddr],
    ) -> Result<Vec<IpAddr>, AllocError> {
        if self.pools.is_empty() {
            return Err(AllocError::NoPools);
        }
        let pools: Vec<&crate::pool::Pool> = match &req.pool {
            Some(name) => vec![
                self.pools
                    .pool(name)
                    .ok_or_else(|| self.unknown_pool(name))?,
            ],
            None => self.pools.pools().iter().collect(),
        };
        let mut out = Vec::new();
        for (family, required) in req.families.wanted() {
            let usable = |ip: IpAddr| {
                Family::of(ip) == family
                    && self.allowed(req, ip).is_ok()
                    && self.compatible(req, ip).is_ok()
            };
            // 1. Keep what the Service already shows (or held a moment ago).
            let kept = current
                .iter()
                .chain(previous)
                .copied()
                .find(|ip| usable(*ip));
            // 2. Join a compatible Service of the same sharing key.
            let shared = || {
                req.sharing_key.as_ref().and_then(|k| {
                    self.by_ip
                        .iter()
                        .filter(|(_, hs)| hs.iter().any(|h| h.sharing_key.as_ref() == Some(k)))
                        .map(|(ip, _)| *ip)
                        .find(|ip| usable(*ip))
                })
            };
            // 3. The lowest free address, pools in configuration order.
            let fresh = || {
                pools
                    .iter()
                    .find_map(|p| p.addresses(family).find(|ip| !self.by_ip.contains_key(ip)))
            };
            match kept.or_else(shared).or_else(fresh) {
                Some(ip) => out.push(ip),
                None if required => {
                    let pool = req.pool.clone();
                    return Err(if pools.iter().any(|p| p.has_family(family)) {
                        AllocError::Exhausted { family, pool }
                    } else {
                        AllocError::NoPoolForFamily { family, pool }
                    });
                }
                None => {}
            }
        }
        Ok(out)
    }

    /// Checks every internal invariant (tests and debug assertions):
    /// the two indexes agree, every held address is in a pool, at most one
    /// address per family per Service, and co-holders are compatible.
    ///
    /// # Errors
    /// The first violated invariant.
    pub fn check_invariants(&self) -> Result<(), String> {
        for (key, ips) in &self.by_svc {
            if ips.is_empty() {
                return Err(format!("{key} has an empty hold"));
            }
            let fams: BTreeSet<Family> = ips.iter().map(|ip| Family::of(*ip)).collect();
            if fams.len() != ips.len() {
                return Err(format!("{key} holds two addresses of one family: {ips:?}"));
            }
            for ip in ips {
                if !self
                    .by_ip
                    .get(ip)
                    .is_some_and(|hs| hs.iter().any(|h| h.key == *key))
                {
                    return Err(format!("{key} holds {ip} but the address index disagrees"));
                }
            }
        }
        for (ip, hs) in &self.by_ip {
            if hs.is_empty() {
                return Err(format!("{ip} has an empty holder list"));
            }
            if !self.pools.contains(*ip) {
                return Err(format!("{ip} is held but is in no pool"));
            }
            for (i, a) in hs.iter().enumerate() {
                if !self.by_svc.get(&a.key).is_some_and(|v| v.contains(ip)) {
                    return Err(format!(
                        "{ip} lists {} but the Service index disagrees",
                        a.key
                    ));
                }
                for b in hs.iter().skip(i + 1) {
                    if a.key == b.key {
                        return Err(format!("{ip} lists {} twice", a.key));
                    }
                    let same_key = a.sharing_key.is_some() && a.sharing_key == b.sharing_key;
                    let disjoint = a.ports.is_disjoint(&b.ports);
                    if !same_key || !disjoint || a.local_selector != b.local_selector {
                        return Err(format!(
                            "{ip} is shared by incompatible {} and {}",
                            a.key, b.key
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn ipam(flags: &[&str]) -> Ipam {
        Ipam::new(PoolSet::parse_flags(flags, false).unwrap())
    }

    fn port(p: u16) -> PortKey {
        PortKey {
            protocol: Protocol::Tcp,
            port: p,
        }
    }

    #[test]
    fn lowest_free_address_then_stable() {
        let mut a = ipam(&["10.0.0.10-10.0.0.12"]);
        let r1 = Request::simple(SvcKey::new("ns", "a"));
        let r2 = Request::simple(SvcKey::new("ns", "b"));
        assert_eq!(a.assign(&r1, &[]).unwrap(), vec![ip("10.0.0.10")]);
        assert_eq!(a.assign(&r2, &[]).unwrap(), vec![ip("10.0.0.11")]);
        // Re-assigning keeps the address (no churn).
        assert_eq!(
            a.assign(&r1, &[ip("10.0.0.10")]).unwrap(),
            vec![ip("10.0.0.10")]
        );
        a.release(&r1.key);
        assert_eq!(
            a.assign(&r2, &[ip("10.0.0.11")]).unwrap(),
            vec![ip("10.0.0.11")]
        );
        a.check_invariants().unwrap();
    }

    #[test]
    fn exhaustion_leaves_no_partial_hold() {
        let mut a = ipam(&["10.0.0.10", "fd00::1"]);
        let mut r = Request::simple(SvcKey::new("ns", "a"));
        r.families = FamilyPolicy::RequireDual(Family::V4);
        assert_eq!(a.assign(&r, &[]).unwrap().len(), 2);
        let mut r2 = Request::simple(SvcKey::new("ns", "b"));
        r2.families = FamilyPolicy::RequireDual(Family::V6);
        let e = a.assign(&r2, &[]).unwrap_err();
        assert!(
            matches!(
                e,
                AllocError::Exhausted {
                    family: Family::V6,
                    ..
                }
            ),
            "{e}"
        );
        assert!(a.held(&r2.key).is_empty());
        a.check_invariants().unwrap();
    }

    #[test]
    fn sharing_requires_key_disjoint_ports_and_same_policy() {
        let mut a = ipam(&["10.0.0.10-10.0.0.11"]);
        let mut dns_tcp = Request::simple(SvcKey::new("ns", "dns-tcp"));
        dns_tcp.sharing_key = Some("dns".to_owned());
        dns_tcp.ports = [port(53)].into();
        let mut dns_udp = dns_tcp.clone();
        dns_udp.key = SvcKey::new("ns", "dns-udp");
        dns_udp.ports = [PortKey {
            protocol: Protocol::Udp,
            port: 53,
        }]
        .into();
        let x = a.assign(&dns_tcp, &[]).unwrap();
        assert_eq!(a.assign(&dns_udp, &[]).unwrap(), x);
        // Same key but a clashing port: a fresh address, never the shared one.
        let mut clash = dns_tcp.clone();
        clash.key = SvcKey::new("ns", "clash");
        assert_eq!(a.assign(&clash, &[]).unwrap(), vec![ip("10.0.0.11")]);
        // Requesting the shared address explicitly reports the port.
        let mut explicit = clash.clone();
        explicit.key = SvcKey::new("ns", "explicit");
        explicit.requested = x.clone();
        let e = a.assign(&explicit, &[]).unwrap_err();
        assert!(matches!(e, AllocError::PortConflict { .. }), "{e}");
        // Different traffic policy cannot share.
        let mut local = dns_tcp.clone();
        local.key = SvcKey::new("ns", "local");
        local.ports = [port(8053)].into();
        local.local_selector = Some("app=dns".to_owned());
        local.requested = x;
        let e = a.assign(&local, &[]).unwrap_err();
        assert!(matches!(e, AllocError::TrafficPolicyMismatch { .. }), "{e}");
        a.check_invariants().unwrap();
    }

    #[test]
    fn requested_addresses_are_validated() {
        let mut a = ipam(&["lan=10.0.0.10-10.0.0.20", "dmz=10.0.1.0/30"]);
        let mut r = Request::simple(SvcKey::new("ns", "a"));
        r.requested = vec![ip("10.0.0.15")];
        assert_eq!(a.assign(&r, &[]).unwrap(), vec![ip("10.0.0.15")]);
        r.pool = Some("dmz".to_owned());
        assert!(matches!(
            a.assign(&r, &[]).unwrap_err(),
            AllocError::NotInPool { .. }
        ));
        assert!(a.held(&r.key).is_empty());
        r.pool = Some("nope".to_owned());
        let e = a.assign(&r, &[]).unwrap_err();
        assert!(e.to_string().contains("lan, dmz"), "{e}");
        r.pool = None;
        r.requested = vec![ip("fd00::1")];
        assert!(matches!(
            a.assign(&r, &[]).unwrap_err(),
            AllocError::FamilyMismatch { .. }
        ));
        r.requested = vec![ip("192.0.2.1")];
        assert!(matches!(
            a.assign(&r, &[]).unwrap_err(),
            AllocError::NotInPool { .. }
        ));
    }

    #[test]
    fn claim_existing_never_allocates_and_drops_invalid_addresses() {
        let mut a = ipam(&["10.0.0.10-10.0.0.12"]);
        let r = Request::simple(SvcKey::new("ns", "a"));
        assert_eq!(
            a.claim_existing(&r, &[ip("10.0.0.12")]),
            vec![ip("10.0.0.12")]
        );
        let r2 = Request::simple(SvcKey::new("ns", "b"));
        // b claims a's address (a manual status edit): it keeps nothing.
        assert!(a.claim_existing(&r2, &[ip("10.0.0.12")]).is_empty());
        assert!(a.claim_existing(&r2, &[ip("192.0.2.1")]).is_empty());
        assert_eq!(
            a.assign(&r2, &[ip("10.0.0.12")]).unwrap(),
            vec![ip("10.0.0.10")]
        );
        a.check_invariants().unwrap();
    }
}
