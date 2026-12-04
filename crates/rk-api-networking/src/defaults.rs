//! `networking.k8s.io/v1` defaulting: ports of `SetDefaults_NetworkPolicy`,
//! `SetDefaults_NetworkPolicyPort` and `SetDefaults_IngressClass`
//! (Kubernetes v1.37.3); mirrors [`crate::networking_v1::DEFAULTS`].

use crate::networking_v1::{IngressClass, NetworkPolicy, NetworkPolicyPort};

/// `SetDefaults_NetworkPolicyPort`: `protocol: TCP`.
pub fn apply_defaults_network_policy_port(p: &mut NetworkPolicyPort) {
    p.protocol.get_or_insert_with(|| "TCP".to_owned());
}

/// `SetDefaults_NetworkPolicy`: `policyTypes` from the rules (`Ingress`,
/// plus `Egress` when egress rules exist), then every rule port.
pub fn apply_defaults_network_policy(np: &mut NetworkPolicy) {
    let spec = &mut np.spec;
    if spec.policy_types.is_empty() {
        spec.policy_types.push("Ingress".to_owned());
        if !spec.egress.is_empty() {
            spec.policy_types.push("Egress".to_owned());
        }
    }
    let ingress = spec.ingress.iter_mut().flat_map(|r| r.ports.iter_mut());
    let egress = spec.egress.iter_mut().flat_map(|r| r.ports.iter_mut());
    ingress
        .chain(egress)
        .for_each(apply_defaults_network_policy_port);
}

/// `SetDefaults_IngressClass`: `parameters.scope: Cluster` when parameters
/// are set.
pub fn apply_defaults_ingress_class(ic: &mut IngressClass) {
    if let Some(p) = ic.spec.parameters.as_deref_mut() {
        p.scope.get_or_insert_with(|| "Cluster".to_owned());
    }
}
