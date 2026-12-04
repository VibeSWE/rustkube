//! NetworkPolicy / IngressClass defaulting.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use rk_api_networking::defaults::{apply_defaults_ingress_class, apply_defaults_network_policy};
use rk_api_networking::networking_v1::{
    self, IngressClass, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule,
    NetworkPolicyPort,
};

#[test]
fn network_policy_defaults() {
    let mut np = NetworkPolicy::default();
    np.spec.ingress = vec![NetworkPolicyIngressRule {
        ports: vec![NetworkPolicyPort::default()],
        ..NetworkPolicyIngressRule::default()
    }];
    apply_defaults_network_policy(&mut np);
    assert_eq!(np.spec.policy_types, ["Ingress"]);
    np.spec.policy_types.clear();
    np.spec.egress = vec![NetworkPolicyEgressRule {
        ports: vec![NetworkPolicyPort::default()],
        ..NetworkPolicyEgressRule::default()
    }];
    apply_defaults_network_policy(&mut np);
    assert_eq!(np.spec.policy_types, ["Ingress", "Egress"]);
    let once = np.clone();
    apply_defaults_network_policy(&mut np);
    assert_eq!(np, once);
    let tables = wire::Tables {
        defaults: &networking_v1::DEFAULTS,
        name: networking_v1::name,
    };
    let audit = wire::audit_defaults(&np, tables);
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
    assert_eq!(audit.checked.len(), 2, "{audit:?}");
    let mut ic = IngressClass::default();
    ic.spec.parameters = Some(Box::default());
    apply_defaults_ingress_class(&mut ic);
    let audit = wire::audit_defaults(&ic, tables);
    assert!(
        audit.mismatches.is_empty() && audit.checked.len() == 1,
        "{audit:?}"
    );
}
