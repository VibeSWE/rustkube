//! `admissionregistration.k8s.io/v1` defaulting: ports of the upstream
//! `SetDefaults_*` functions of `k8s.io/kubernetes/pkg/apis/admissionregistration/v1`
//! (Kubernetes v1.37.3); mirrors [`crate::admissionregistration_v1::DEFAULTS`].
//!
//! * `ValidatingWebhook` / `MutatingWebhook`: `failurePolicy: Fail`,
//!   `matchPolicy: Equivalent`, empty `namespaceSelector` / `objectSelector`,
//!   `timeoutSeconds: 10` (+ `reinvocationPolicy: Never` for mutating).
//! * `Rule.scope: "*"`, `ServiceReference.port: 443`.
//! * `ValidatingAdmissionPolicySpec` / `MutatingAdmissionPolicySpec`:
//!   `failurePolicy: Fail`; every `MatchResources`: `matchPolicy:
//!   Equivalent` and empty selectors.

use rk_api_meta::LabelSelector;

use crate::admissionregistration_v1::{
    MatchResources, MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, MutatingWebhook,
    MutatingWebhookConfiguration, NamedRuleWithOperations, RuleWithOperations,
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding, ValidatingWebhook,
    ValidatingWebhookConfiguration, WebhookClientConfig,
};

/// `SetDefaults_Webhook` default `timeoutSeconds`.
pub const DEFAULT_TIMEOUT_SECONDS: i32 = 10;
/// `SetDefaults_ServiceReference` default `port`.
pub const DEFAULT_SERVICE_PORT: i32 = 443;

fn selector(s: &mut Option<Box<LabelSelector>>) {
    s.get_or_insert_with(Box::default);
}

fn fail(p: &mut Option<String>) {
    p.get_or_insert_with(|| "Fail".to_owned());
}

fn equivalent(p: &mut Option<String>) {
    p.get_or_insert_with(|| "Equivalent".to_owned());
}

/// `SetDefaults_Rule` over every rule of a webhook / match resources.
fn rules<'a>(rules: impl Iterator<Item = &'a mut RuleWithOperations>) {
    for r in rules {
        r.rule.scope.get_or_insert_with(|| "*".to_owned());
    }
}

fn named(rs: &mut [NamedRuleWithOperations]) -> impl Iterator<Item = &mut RuleWithOperations> {
    rs.iter_mut().map(|r| &mut r.rule_with_operations)
}

/// `SetDefaults_ServiceReference`.
fn client_config(c: &mut WebhookClientConfig) {
    if let Some(svc) = c.service.as_deref_mut() {
        svc.port.get_or_insert(DEFAULT_SERVICE_PORT);
    }
}

/// `SetDefaults_MatchResources` (+ its nested rules).
pub fn apply_defaults_match_resources(m: &mut MatchResources) {
    equivalent(&mut m.match_policy);
    selector(&mut m.namespace_selector);
    selector(&mut m.object_selector);
    rules(named(&mut m.resource_rules));
    rules(named(&mut m.exclude_resource_rules));
}

fn match_resources(m: &mut Option<Box<MatchResources>>) {
    if let Some(m) = m.as_deref_mut() {
        apply_defaults_match_resources(m);
    }
}

/// `SetDefaults_ValidatingWebhook`.
pub fn apply_defaults_validating_webhook(w: &mut ValidatingWebhook) {
    fail(&mut w.failure_policy);
    equivalent(&mut w.match_policy);
    selector(&mut w.namespace_selector);
    selector(&mut w.object_selector);
    w.timeout_seconds.get_or_insert(DEFAULT_TIMEOUT_SECONDS);
    rules(w.rules.iter_mut());
    client_config(&mut w.client_config);
}

/// `SetDefaults_MutatingWebhook`.
pub fn apply_defaults_mutating_webhook(w: &mut MutatingWebhook) {
    fail(&mut w.failure_policy);
    equivalent(&mut w.match_policy);
    selector(&mut w.namespace_selector);
    selector(&mut w.object_selector);
    w.timeout_seconds.get_or_insert(DEFAULT_TIMEOUT_SECONDS);
    w.reinvocation_policy
        .get_or_insert_with(|| "Never".to_owned());
    rules(w.rules.iter_mut());
    client_config(&mut w.client_config);
}

/// Every webhook of a `ValidatingWebhookConfiguration`.
pub fn apply_defaults_validating_webhook_configuration(c: &mut ValidatingWebhookConfiguration) {
    c.webhooks
        .iter_mut()
        .for_each(apply_defaults_validating_webhook);
}

/// Every webhook of a `MutatingWebhookConfiguration`.
pub fn apply_defaults_mutating_webhook_configuration(c: &mut MutatingWebhookConfiguration) {
    c.webhooks
        .iter_mut()
        .for_each(apply_defaults_mutating_webhook);
}

/// `SetDefaults_ValidatingAdmissionPolicySpec` (+ `matchConstraints`).
pub fn apply_defaults_validating_admission_policy(p: &mut ValidatingAdmissionPolicy) {
    fail(&mut p.spec.failure_policy);
    match_resources(&mut p.spec.match_constraints);
}

/// `ValidatingAdmissionPolicyBinding`: `spec.matchResources`.
pub fn apply_defaults_validating_admission_policy_binding(
    b: &mut ValidatingAdmissionPolicyBinding,
) {
    match_resources(&mut b.spec.match_resources);
}

/// `SetDefaults_MutatingAdmissionPolicySpec` (+ `matchConstraints`).
pub fn apply_defaults_mutating_admission_policy(p: &mut MutatingAdmissionPolicy) {
    fail(&mut p.spec.failure_policy);
    match_resources(&mut p.spec.match_constraints);
}

/// `MutatingAdmissionPolicyBinding`: `spec.matchResources`.
pub fn apply_defaults_mutating_admission_policy_binding(b: &mut MutatingAdmissionPolicyBinding) {
    match_resources(&mut b.spec.match_resources);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admissionregistration_v1::{Rule, ServiceReference};

    #[test]
    fn webhook_defaults_match_upstream() {
        let mut c = MutatingWebhookConfiguration::default();
        c.webhooks.push(MutatingWebhook {
            rules: vec![RuleWithOperations {
                operations: vec!["CREATE".to_owned()],
                rule: Rule::default(),
            }],
            client_config: WebhookClientConfig {
                service: Some(Box::new(ServiceReference::default())),
                ..WebhookClientConfig::default()
            },
            timeout_seconds: Some(3),
            ..MutatingWebhook::default()
        });
        apply_defaults_mutating_webhook_configuration(&mut c);
        let w = c.webhooks.first().unwrap();
        assert_eq!(w.failure_policy.as_deref(), Some("Fail"));
        assert_eq!(w.match_policy.as_deref(), Some("Equivalent"));
        assert_eq!(w.reinvocation_policy.as_deref(), Some("Never"));
        assert_eq!(w.timeout_seconds, Some(3), "explicit timeout kept");
        assert!(w.namespace_selector.is_some() && w.object_selector.is_some());
        assert_eq!(w.rules.first().unwrap().rule.scope.as_deref(), Some("*"));
        assert_eq!(
            w.client_config.service.as_deref().unwrap().port,
            Some(DEFAULT_SERVICE_PORT)
        );

        let mut v = ValidatingWebhook::default();
        apply_defaults_validating_webhook(&mut v);
        assert_eq!(v.timeout_seconds, Some(DEFAULT_TIMEOUT_SECONDS));
        assert_eq!(v.failure_policy.as_deref(), Some("Fail"));
    }

    #[test]
    fn policy_defaults_match_upstream() {
        let mut p = ValidatingAdmissionPolicy::default();
        p.spec.match_constraints = Some(Box::new(MatchResources {
            resource_rules: vec![NamedRuleWithOperations::default()],
            ..MatchResources::default()
        }));
        p.spec.failure_policy = Some("Ignore".to_owned());
        apply_defaults_validating_admission_policy(&mut p);
        assert_eq!(p.spec.failure_policy.as_deref(), Some("Ignore"));
        let m = p.spec.match_constraints.as_deref().unwrap();
        assert_eq!(m.match_policy.as_deref(), Some("Equivalent"));
        assert_eq!(
            m.resource_rules
                .first()
                .unwrap()
                .rule_with_operations
                .rule
                .scope
                .as_deref(),
            Some("*")
        );

        let mut mp = MutatingAdmissionPolicy::default();
        apply_defaults_mutating_admission_policy(&mut mp);
        assert_eq!(mp.spec.failure_policy.as_deref(), Some("Fail"));
        assert!(mp.spec.match_constraints.is_none());
    }
}
