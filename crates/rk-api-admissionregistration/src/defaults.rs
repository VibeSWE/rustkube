//! `admissionregistration.k8s.io/v1` defaulting: ports of the upstream
//! `SetDefaults_*` functions (Kubernetes v1.37.3) for every served v1 kind;
//! each rule mirrors a row of [`crate::admissionregistration_v1::DEFAULTS`].
//! Every `apply_defaults_*` function is idempotent and only fills unset
//! fields.

use rk_api_meta::LabelSelector;

use crate::admissionregistration_v1::{
    MatchResources, MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding,
    MutatingWebhookConfiguration, Rule, RuleWithOperations, ValidatingAdmissionPolicy,
    ValidatingAdmissionPolicyBinding, ValidatingWebhookConfiguration, WebhookClientConfig,
};

/// Default webhook `timeoutSeconds`.
pub const DEFAULT_WEBHOOK_TIMEOUT_SECONDS: i32 = 10;
/// Default webhook `ServiceReference.port`.
pub const DEFAULT_SERVICE_PORT: i32 = 443;

fn set_str(slot: &mut Option<String>, value: &str) {
    if slot.is_none() {
        *slot = Some(value.to_owned());
    }
}

fn empty_selector(slot: &mut Option<Box<LabelSelector>>) {
    if slot.is_none() {
        *slot = Some(Box::default());
    }
}

/// `SetDefaults_Rule`: `scope: "*"`.
fn rule(r: &mut Rule) {
    set_str(&mut r.scope, "*");
}

fn rules(rs: &mut [RuleWithOperations]) {
    for r in rs {
        rule(&mut r.rule);
    }
}

/// `SetDefaults_ServiceReference`: `port: 443`.
fn client_config(c: &mut WebhookClientConfig) {
    if let Some(svc) = c.service.as_deref_mut() {
        svc.port.get_or_insert(DEFAULT_SERVICE_PORT);
    }
}

/// `SetDefaults_MatchResources`: `matchPolicy: Equivalent`, empty
/// namespace / object selectors; plus `SetDefaults_Rule` on its rules.
fn match_resources(m: &mut MatchResources) {
    set_str(&mut m.match_policy, "Equivalent");
    empty_selector(&mut m.namespace_selector);
    empty_selector(&mut m.object_selector);
    for r in m
        .resource_rules
        .iter_mut()
        .chain(&mut m.exclude_resource_rules)
    {
        rule(&mut r.rule_with_operations.rule);
    }
}

/// `SetDefaults_MutatingWebhook` (+ rules / service reference) on every webhook.
pub fn apply_defaults_mutating_webhook_configuration(c: &mut MutatingWebhookConfiguration) {
    for w in &mut c.webhooks {
        set_str(&mut w.failure_policy, "Fail");
        set_str(&mut w.match_policy, "Equivalent");
        empty_selector(&mut w.namespace_selector);
        empty_selector(&mut w.object_selector);
        w.timeout_seconds
            .get_or_insert(DEFAULT_WEBHOOK_TIMEOUT_SECONDS);
        set_str(&mut w.reinvocation_policy, "Never");
        rules(&mut w.rules);
        client_config(&mut w.client_config);
    }
}

/// `SetDefaults_ValidatingWebhook` (+ rules / service reference) on every webhook.
pub fn apply_defaults_validating_webhook_configuration(c: &mut ValidatingWebhookConfiguration) {
    for w in &mut c.webhooks {
        set_str(&mut w.failure_policy, "Fail");
        set_str(&mut w.match_policy, "Equivalent");
        empty_selector(&mut w.namespace_selector);
        empty_selector(&mut w.object_selector);
        w.timeout_seconds
            .get_or_insert(DEFAULT_WEBHOOK_TIMEOUT_SECONDS);
        rules(&mut w.rules);
        client_config(&mut w.client_config);
    }
}

/// `SetDefaults_ValidatingAdmissionPolicySpec`: `failurePolicy: Fail`;
/// plus the `matchConstraints` defaults.
pub fn apply_defaults_validating_admission_policy(p: &mut ValidatingAdmissionPolicy) {
    set_str(&mut p.spec.failure_policy, "Fail");
    if let Some(m) = p.spec.match_constraints.as_deref_mut() {
        match_resources(m);
    }
}

/// `SetDefaults_MutatingAdmissionPolicySpec`: `failurePolicy: Fail`; plus
/// the `matchConstraints` defaults.
pub fn apply_defaults_mutating_admission_policy(p: &mut MutatingAdmissionPolicy) {
    set_str(&mut p.spec.failure_policy, "Fail");
    if let Some(m) = p.spec.match_constraints.as_deref_mut() {
        match_resources(m);
    }
}

/// The `matchResources` defaults of a `ValidatingAdmissionPolicyBinding`.
pub fn apply_defaults_validating_admission_policy_binding(
    b: &mut ValidatingAdmissionPolicyBinding,
) {
    if let Some(m) = b.spec.match_resources.as_deref_mut() {
        match_resources(m);
    }
}

/// The `matchResources` defaults of a `MutatingAdmissionPolicyBinding`.
pub fn apply_defaults_mutating_admission_policy_binding(b: &mut MutatingAdmissionPolicyBinding) {
    if let Some(m) = b.spec.match_resources.as_deref_mut() {
        match_resources(m);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admissionregistration_v1::{MutatingWebhook, ServiceReference};

    #[test]
    fn webhook_defaults_match_upstream() {
        let mut c = MutatingWebhookConfiguration {
            webhooks: vec![MutatingWebhook {
                name: "w.example.com".to_owned(),
                rules: vec![RuleWithOperations::default()],
                client_config: WebhookClientConfig {
                    service: Some(Box::new(ServiceReference::default())),
                    ..WebhookClientConfig::default()
                },
                ..MutatingWebhook::default()
            }],
            ..MutatingWebhookConfiguration::default()
        };
        apply_defaults_mutating_webhook_configuration(&mut c);
        let w = c.webhooks.first().cloned().unwrap_or_default();
        assert_eq!(w.failure_policy.as_deref(), Some("Fail"));
        assert_eq!(w.match_policy.as_deref(), Some("Equivalent"));
        assert_eq!(w.timeout_seconds, Some(10));
        assert_eq!(w.reinvocation_policy.as_deref(), Some("Never"));
        assert!(w.namespace_selector.is_some() && w.object_selector.is_some());
        assert_eq!(
            w.rules.first().and_then(|r| r.rule.scope.as_deref()),
            Some("*")
        );
        assert_eq!(w.client_config.service.and_then(|s| s.port), Some(443));
        let once = c.clone();
        apply_defaults_mutating_webhook_configuration(&mut c);
        assert_eq!(c, once, "idempotent");
    }

    #[test]
    fn policy_defaults_match_upstream() {
        let mut p = ValidatingAdmissionPolicy::default();
        p.spec.match_constraints = Some(Box::default());
        apply_defaults_validating_admission_policy(&mut p);
        assert_eq!(p.spec.failure_policy.as_deref(), Some("Fail"));
        let m = p
            .spec
            .match_constraints
            .as_deref()
            .cloned()
            .unwrap_or_default();
        assert_eq!(m.match_policy.as_deref(), Some("Equivalent"));
        assert!(m.namespace_selector.is_some() && m.object_selector.is_some());
    }
}
