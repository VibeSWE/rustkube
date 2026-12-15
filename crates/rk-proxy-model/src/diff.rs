//! Deterministic incremental diff engine (`ProxyState::diff -> ProxyDiff`).
//!
//! Computes minimal per-ServicePort, per-Endpoint, per-DispatchKey, and
//! per-Hairpin deltas so endpoint churn on 1 Service NEVER touches the rules
//! or elements of unrelated Services.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::types::{
    BackendEndpoint, DispatchKey, DispatchTarget, IpFamily, ProxyState, ServicePortId,
    ServicePortRule,
};

/// Granular update to an existing [`ServicePortRule`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceUpdate {
    /// Service port identifier.
    pub id: ServicePortId,
    /// Previous desired rule.
    pub old: ServicePortRule,
    /// New desired rule.
    pub new: ServicePortRule,
    /// Internal (`ClusterIP`) endpoints added since `old`.
    pub added_internal_endpoints: Vec<BackendEndpoint>,
    /// Internal (`ClusterIP`) endpoints removed since `old`.
    pub removed_internal_endpoints: Vec<BackendEndpoint>,
    /// External (`NodePort`/`LoadBalancer`/`ExternalIP`) endpoints added since `old`.
    pub added_external_endpoints: Vec<BackendEndpoint>,
    /// External (`NodePort`/`LoadBalancer`/`ExternalIP`) endpoints removed since `old`.
    pub removed_external_endpoints: Vec<BackendEndpoint>,
    /// `true` if `session_affinity` changed.
    pub affinity_changed: bool,
    /// `true` if `internal_traffic_policy` or `external_traffic_policy` changed.
    pub policy_changed: bool,
}

/// Incremental change to a dispatch map entry (`ClusterIP`, `ExternalIP`, `LoadBalancer`, `NodePort`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DispatchChange {
    /// Insert or update the dispatch mapping for `key`.
    Upsert {
        /// Lookup key.
        key: DispatchKey,
        /// Target service & traffic class.
        target: DispatchTarget,
    },
    /// Remove the dispatch mapping for `key`.
    Remove {
        /// Lookup key to delete.
        key: DispatchKey,
    },
}

/// Minimal incremental delta transforming an old [`ProxyState`] into a new [`ProxyState`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProxyDiff {
    /// Newly created services.
    pub added_services: Vec<ServicePortRule>,
    /// Modified services (only services whose compiled rule actually changed).
    pub updated_services: Vec<ServiceUpdate>,
    /// Deleted service IDs.
    pub deleted_services: Vec<ServicePortId>,
    /// Minimal dispatch map mutations (IPv4 + IPv6).
    pub dispatch_changes: Vec<DispatchChange>,
    /// IPv4 backend IPs newly entering the hairpin set.
    pub hairpin_v4_added: Vec<Ipv4Addr>,
    /// IPv4 backend IPs leaving the hairpin set.
    pub hairpin_v4_removed: Vec<Ipv4Addr>,
    /// IPv6 backend IPs newly entering the hairpin set.
    pub hairpin_v6_added: Vec<Ipv6Addr>,
    /// IPv6 backend IPs leaving the hairpin set.
    pub hairpin_v6_removed: Vec<Ipv6Addr>,
}

impl ProxyDiff {
    /// Returns `true` when `old` and `new` produce zero dataplane mutations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added_services.is_empty()
            && self.updated_services.is_empty()
            && self.deleted_services.is_empty()
            && self.dispatch_changes.is_empty()
            && self.hairpin_v4_added.is_empty()
            && self.hairpin_v4_removed.is_empty()
            && self.hairpin_v6_added.is_empty()
            && self.hairpin_v6_removed.is_empty()
    }

    /// Number of distinct `(Service, Port, IpFamily)` entries touched by this diff.
    #[must_use]
    pub fn touched_service_count(&self) -> usize {
        self.added_services.len() + self.updated_services.len() + self.deleted_services.len()
    }

    /// Total number of added elements across services, endpoints, dispatch keys, and hairpins.
    #[must_use]
    pub fn elements_added_estimate(&self) -> usize {
        let mut count = self.hairpin_v4_added.len() + self.hairpin_v6_added.len();
        for svc in &self.added_services {
            count += svc.internal_endpoints.len() + svc.external_endpoints.len();
        }
        for upd in &self.updated_services {
            count += upd.added_internal_endpoints.len() + upd.added_external_endpoints.len();
        }
        for ch in &self.dispatch_changes {
            if matches!(ch, DispatchChange::Upsert { .. }) {
                count += 1;
            }
        }
        count
    }

    /// Total number of removed elements across endpoints, dispatch keys, and hairpins.
    #[must_use]
    pub fn elements_removed_estimate(&self) -> usize {
        let mut count = self.hairpin_v4_removed.len() + self.hairpin_v6_removed.len();
        for upd in &self.updated_services {
            count += upd.removed_internal_endpoints.len() + upd.removed_external_endpoints.len();
        }
        for ch in &self.dispatch_changes {
            if matches!(ch, DispatchChange::Remove { .. }) {
                count += 1;
            }
        }
        count
    }

    /// Applies this incremental [`ProxyDiff`] onto an existing [`ProxyState`].
    ///
    /// Used both as a fast state-transition primitive and as the proptest oracle
    /// proving incremental diffs equal fresh full-reconcile state bit-for-bit.
    pub fn apply_to_state(&self, state: &mut ProxyState) {
        for id in &self.deleted_services {
            state.services.remove(id);
        }
        for upd in &self.updated_services {
            state.services.insert(upd.id.clone(), upd.new.clone());
        }
        for svc in &self.added_services {
            state.services.insert(svc.id.clone(), svc.clone());
        }

        for change in &self.dispatch_changes {
            match change {
                DispatchChange::Upsert { key, target } => {
                    let map = match key.family() {
                        IpFamily::V4 => &mut state.dispatch_v4,
                        IpFamily::V6 => &mut state.dispatch_v6,
                    };
                    map.insert(*key, target.clone());
                }
                DispatchChange::Remove { key } => {
                    let map = match key.family() {
                        IpFamily::V4 => &mut state.dispatch_v4,
                        IpFamily::V6 => &mut state.dispatch_v6,
                    };
                    map.remove(key);
                }
            }
        }

        for ip in &self.hairpin_v4_removed {
            state.hairpin_v4.remove(ip);
        }
        for ip in &self.hairpin_v4_added {
            state.hairpin_v4.insert(*ip);
        }
        for ip in &self.hairpin_v6_removed {
            state.hairpin_v6.remove(ip);
        }
        for ip in &self.hairpin_v6_added {
            state.hairpin_v6.insert(*ip);
        }
    }
}

/// Pure logical representation of the dataplane's nftables-equivalent state,
/// used to verify incremental diff equivalence independently of netlink I/O.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LogicalNftState {
    /// Per-service desired rules indexed by [`ServicePortId`].
    pub services: BTreeMap<ServicePortId, ServicePortRule>,
    /// IPv4 dispatch table.
    pub dispatch_v4: BTreeMap<DispatchKey, DispatchTarget>,
    /// IPv6 dispatch table.
    pub dispatch_v6: BTreeMap<DispatchKey, DispatchTarget>,
    /// IPv4 hairpin set.
    pub hairpin_v4: BTreeSet<Ipv4Addr>,
    /// IPv6 hairpin set.
    pub hairpin_v6: BTreeSet<Ipv6Addr>,
}

impl LogicalNftState {
    /// Materializes a [`LogicalNftState`] from a full [`ProxyState`] snapshot.
    #[must_use]
    pub fn from_proxy_state(state: &ProxyState) -> Self {
        Self {
            services: state.services.clone(),
            dispatch_v4: state.dispatch_v4.clone(),
            dispatch_v6: state.dispatch_v6.clone(),
            hairpin_v4: state.hairpin_v4.clone(),
            hairpin_v6: state.hairpin_v6.clone(),
        }
    }

    /// Applies an incremental [`ProxyDiff`] to this logical state.
    pub fn apply_diff(&mut self, diff: &ProxyDiff) {
        for id in &diff.deleted_services {
            self.services.remove(id);
        }
        for upd in &diff.updated_services {
            self.services.insert(upd.id.clone(), upd.new.clone());
        }
        for svc in &diff.added_services {
            self.services.insert(svc.id.clone(), svc.clone());
        }
        for ch in &diff.dispatch_changes {
            match ch {
                DispatchChange::Upsert { key, target } => match key.family() {
                    IpFamily::V4 => {
                        self.dispatch_v4.insert(*key, target.clone());
                    }
                    IpFamily::V6 => {
                        self.dispatch_v6.insert(*key, target.clone());
                    }
                },
                DispatchChange::Remove { key } => match key.family() {
                    IpFamily::V4 => {
                        self.dispatch_v4.remove(key);
                    }
                    IpFamily::V6 => {
                        self.dispatch_v6.remove(key);
                    }
                },
            }
        }
        for ip in &diff.hairpin_v4_removed {
            self.hairpin_v4.remove(ip);
        }
        for ip in &diff.hairpin_v4_added {
            self.hairpin_v4.insert(*ip);
        }
        for ip in &diff.hairpin_v6_removed {
            self.hairpin_v6.remove(ip);
        }
        for ip in &diff.hairpin_v6_added {
            self.hairpin_v6.insert(*ip);
        }
    }
}

/// Computes the minimal, deterministic [`ProxyDiff`] transforming `old` into `new`.
#[must_use]
pub fn diff(old: &ProxyState, new: &ProxyState) -> ProxyDiff {
    let mut out = ProxyDiff::default();

    // 1 + 2. Deleted, updated & added services in ONE ordered merge-join over both
    // `BTreeMap`s (no per-rule map lookups or repeated `ServicePortId` string compares):
    // deleted & updated services come out in `old` key order and added services in
    // `new` key order, exactly as separate lookup passes over each map would emit them.
    let mut old_iter = old.services.iter();
    let mut new_iter = new.services.iter();
    let mut old_next = old_iter.next();
    let mut new_next = new_iter.next();
    loop {
        match (old_next, new_next) {
            (Some((old_id, old_rule)), Some((new_id, new_rule))) => match old_id.cmp(new_id) {
                core::cmp::Ordering::Less => {
                    out.deleted_services.push(old_id.clone());
                    old_next = old_iter.next();
                }
                core::cmp::Ordering::Greater => {
                    out.added_services.push(new_rule.clone());
                    new_next = new_iter.next();
                }
                core::cmp::Ordering::Equal => {
                    if new_rule != old_rule {
                        out.updated_services
                            .push(service_update(old_id, old_rule, new_rule));
                    }
                    old_next = old_iter.next();
                    new_next = new_iter.next();
                }
            },
            (Some((old_id, _)), None) => {
                out.deleted_services.push(old_id.clone());
                old_next = old_iter.next();
            }
            (None, Some((_, new_rule))) => {
                out.added_services.push(new_rule.clone());
                new_next = new_iter.next();
            }
            (None, None) => break,
        }
    }

    // 3. Minimal dispatch map changes (IPv4 then IPv6).
    diff_dispatch_map(
        &old.dispatch_v4,
        &new.dispatch_v4,
        &mut out.dispatch_changes,
    );
    diff_dispatch_map(
        &old.dispatch_v6,
        &new.dispatch_v6,
        &mut out.dispatch_changes,
    );

    // 4. Hairpin IP set deltas.
    for &ip in new.hairpin_v4.difference(&old.hairpin_v4) {
        out.hairpin_v4_added.push(ip);
    }
    for &ip in old.hairpin_v4.difference(&new.hairpin_v4) {
        out.hairpin_v4_removed.push(ip);
    }
    for &ip in new.hairpin_v6.difference(&old.hairpin_v6) {
        out.hairpin_v6_added.push(ip);
    }
    for &ip in old.hairpin_v6.difference(&new.hairpin_v6) {
        out.hairpin_v6_removed.push(ip);
    }

    out
}

impl ProxyState {
    /// Computes the minimal incremental [`ProxyDiff`] from `self` to `target`.
    #[must_use]
    pub fn diff(&self, target: &Self) -> ProxyDiff {
        diff(self, target)
    }
}

/// Builds the [`ServiceUpdate`] for a rule present in both states whose
/// compiled form changed.
pub(crate) fn service_update(
    id: &ServicePortId,
    old_rule: &ServicePortRule,
    new_rule: &ServicePortRule,
) -> ServiceUpdate {
    let (added_internal_endpoints, removed_internal_endpoints) =
        diff_sorted_endpoints(&old_rule.internal_endpoints, &new_rule.internal_endpoints);
    let (added_external_endpoints, removed_external_endpoints) =
        diff_sorted_endpoints(&old_rule.external_endpoints, &new_rule.external_endpoints);
    ServiceUpdate {
        id: id.clone(),
        old: old_rule.clone(),
        new: new_rule.clone(),
        added_internal_endpoints,
        removed_internal_endpoints,
        added_external_endpoints,
        removed_external_endpoints,
        affinity_changed: old_rule.session_affinity != new_rule.session_affinity,
        policy_changed: old_rule.internal_traffic_policy != new_rule.internal_traffic_policy
            || old_rule.external_traffic_policy != new_rule.external_traffic_policy,
    }
}

fn diff_dispatch_map(
    old: &BTreeMap<DispatchKey, DispatchTarget>,
    new: &BTreeMap<DispatchKey, DispatchTarget>,
    changes: &mut Vec<DispatchChange>,
) {
    for key in old.keys() {
        if !new.contains_key(key) {
            changes.push(DispatchChange::Remove { key: *key });
        }
    }
    for (key, new_target) in new {
        if old.get(key) != Some(new_target) {
            changes.push(DispatchChange::Upsert {
                key: *key,
                target: new_target.clone(),
            });
        }
    }
}

/// Linear two-pointer diff over sorted, deduplicated endpoint slices (zero allocations on match).
fn diff_sorted_endpoints(
    old: &[BackendEndpoint],
    new: &[BackendEndpoint],
) -> (Vec<BackendEndpoint>, Vec<BackendEndpoint>) {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut oi = 0usize;
    let mut ni = 0usize;

    while let (Some(&o), Some(&n)) = (old.get(oi), new.get(ni)) {
        match o.cmp(&n) {
            core::cmp::Ordering::Equal => {
                oi += 1;
                ni += 1;
            }
            core::cmp::Ordering::Less => {
                removed.push(o);
                oi += 1;
            }
            core::cmp::Ordering::Greater => {
                added.push(n);
                ni += 1;
            }
        }
    }
    if let Some(tail) = old.get(oi..) {
        removed.extend_from_slice(tail);
    }
    if let Some(tail) = new.get(ni..) {
        added.extend_from_slice(tail);
    }
    (added, removed)
}
