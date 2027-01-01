//! discovery.k8s.io/v1 EndpointSlice storage strategy.

use std::collections::HashSet;

use rk_api_discovery::EndpointSlice;
use rk_api_meta::validation::name_is_dns_subdomain;

/// Preserve legacy topology on unrelated writes. When endpoints change,
/// only a valid hostname already present in the old slice can migrate to
/// an unset nodeName. Endpoint order can change between versions.
pub(super) fn drop_topology_on_update(new: &mut EndpointSlice, old: &EndpointSlice) {
    const HOSTNAME: &str = "kubernetes.io/hostname";
    if !new
        .endpoints
        .iter()
        .flatten()
        .any(|ep| ep.deprecated_topology.is_some())
        || rk_api_core::semantic_eq(&new.endpoints, &old.endpoints)
    {
        return;
    }

    // Upstream compares endpoints before dropping topology. The generic
    // pipeline compares them afterwards, when the difference may be gone.
    new.metadata.generation = old.metadata.generation + 1;
    let previous: HashSet<&str> = old
        .endpoints
        .iter()
        .flatten()
        .filter_map(|ep| ep.deprecated_topology.as_ref()?.get(HOSTNAME))
        .map(String::as_str)
        .filter(|name| !name.is_empty())
        .collect();
    for ep in new.endpoints.iter_mut().flatten() {
        let Some(mut topology) = ep.deprecated_topology.take() else {
            continue;
        };
        if ep.node_name.is_none() {
            ep.node_name = topology.remove(HOSTNAME).filter(|name| {
                previous.contains(name.as_str()) && name_is_dns_subdomain(name, false).is_empty()
            });
        }
    }
}
