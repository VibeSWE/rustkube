//! `flowcontrol.apiserver.k8s.io/v1` defaulting: port of
//! `k8s.io/kubernetes/pkg/apis/flowcontrol/v1/defaults.go` (Kubernetes v1.37.3).

use crate::flowcontrol_v1::{
    ExemptPriorityLevelConfiguration, FlowSchema, PriorityLevelConfiguration,
};

/// `FlowSchemaSpec.matchingPrecedence` default.
pub const FLOW_SCHEMA_DEFAULT_MATCHING_PRECEDENCE: i32 = 1000;
/// `LimitedPriorityLevelConfiguration.nominalConcurrencyShares` default.
pub const PRIORITY_LEVEL_DEFAULT_NOMINAL_CONCURRENCY_SHARES: i32 = 30;
/// `QueuingConfiguration.queues` default.
pub const PRIORITY_LEVEL_DEFAULT_QUEUES: i32 = 64;
/// `QueuingConfiguration.handSize` default.
pub const PRIORITY_LEVEL_DEFAULT_HAND_SIZE: i32 = 8;
/// `QueuingConfiguration.queueLengthLimit` default.
pub const PRIORITY_LEVEL_DEFAULT_QUEUE_LENGTH_LIMIT: i32 = 50;

/// `PriorityLevelEnablementExempt`.
pub const PRIORITY_LEVEL_TYPE_EXEMPT: &str = "Exempt";
/// `PriorityLevelEnablementLimited`.
pub const PRIORITY_LEVEL_TYPE_LIMITED: &str = "Limited";
/// `LimitResponseTypeQueue`.
pub const LIMIT_RESPONSE_QUEUE: &str = "Queue";
/// `LimitResponseTypeReject`.
pub const LIMIT_RESPONSE_REJECT: &str = "Reject";

/// `SetDefaults_FlowSchemaSpec`: a zero `matchingPrecedence` becomes `1000`.
/// Idempotent.
pub fn apply_defaults_flow_schema(fs: &mut FlowSchema) {
    if fs.spec.matching_precedence == 0 {
        fs.spec.matching_precedence = FLOW_SCHEMA_DEFAULT_MATCHING_PRECEDENCE;
    }
}

/// `SetDefaults_PriorityLevelConfiguration` +
/// `SetDefaults_ExemptPriorityLevelConfiguration` +
/// `SetDefaults_LimitedPriorityLevelConfiguration` +
/// `SetDefaults_QueuingConfiguration`: defaults the members that are present
/// (an absent `spec.exempt` / `spec.limited` stays absent). Idempotent.
pub fn apply_defaults_priority_level_configuration(pl: &mut PriorityLevelConfiguration) {
    if let Some(exempt) = pl.spec.exempt.as_deref_mut() {
        default_exempt(exempt);
    }
    if let Some(limited) = pl.spec.limited.as_deref_mut() {
        if limited.nominal_concurrency_shares.is_none() {
            limited.nominal_concurrency_shares =
                Some(PRIORITY_LEVEL_DEFAULT_NOMINAL_CONCURRENCY_SHARES);
        }
        if limited.lendable_percent.is_none() {
            limited.lendable_percent = Some(0);
        }
        if let Some(q) = limited.limit_response.queuing.as_deref_mut() {
            if q.queues == 0 {
                q.queues = PRIORITY_LEVEL_DEFAULT_QUEUES;
            }
            if q.hand_size == 0 {
                q.hand_size = PRIORITY_LEVEL_DEFAULT_HAND_SIZE;
            }
            if q.queue_length_limit == 0 {
                q.queue_length_limit = PRIORITY_LEVEL_DEFAULT_QUEUE_LENGTH_LIMIT;
            }
        }
    }
}

fn default_exempt(e: &mut ExemptPriorityLevelConfiguration) {
    if e.nominal_concurrency_shares.is_none() {
        e.nominal_concurrency_shares = Some(0);
    }
    if e.lendable_percent.is_none() {
        e.lendable_percent = Some(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flowcontrol_v1::{
        LimitResponse, LimitedPriorityLevelConfiguration, QueuingConfiguration,
    };

    #[test]
    fn flow_schema_matching_precedence_defaults_once() {
        let mut fs = FlowSchema::default();
        apply_defaults_flow_schema(&mut fs);
        assert_eq!(fs.spec.matching_precedence, 1000);
        fs.spec.matching_precedence = 7;
        apply_defaults_flow_schema(&mut fs);
        assert_eq!(fs.spec.matching_precedence, 7);
    }

    #[test]
    fn limited_and_exempt_defaults() {
        let mut pl = PriorityLevelConfiguration::default();
        pl.spec.type_ = PRIORITY_LEVEL_TYPE_LIMITED.to_owned();
        pl.spec.limited = Some(Box::new(LimitedPriorityLevelConfiguration {
            limit_response: LimitResponse {
                type_: LIMIT_RESPONSE_QUEUE.to_owned(),
                queuing: Some(Box::new(QueuingConfiguration::default())),
            },
            ..LimitedPriorityLevelConfiguration::default()
        }));
        apply_defaults_priority_level_configuration(&mut pl);
        let l = pl.spec.limited.as_deref().expect("limited");
        assert_eq!(l.nominal_concurrency_shares, Some(30));
        assert_eq!(l.lendable_percent, Some(0));
        assert_eq!(l.borrowing_limit_percent, None);
        let q = l.limit_response.queuing.as_deref().expect("queuing");
        assert_eq!((q.queues, q.hand_size, q.queue_length_limit), (64, 8, 50));
        assert!(pl.spec.exempt.is_none());

        let mut ex = PriorityLevelConfiguration::default();
        ex.spec.type_ = PRIORITY_LEVEL_TYPE_EXEMPT.to_owned();
        apply_defaults_priority_level_configuration(&mut ex);
        assert!(ex.spec.exempt.is_none());
        ex.spec.exempt = Some(Box::default());
        apply_defaults_priority_level_configuration(&mut ex);
        let e = ex.spec.exempt.as_deref().expect("exempt");
        assert_eq!(
            (e.nominal_concurrency_shares, e.lendable_percent),
            (Some(0), Some(0))
        );
        let again = ex.clone();
        apply_defaults_priority_level_configuration(&mut ex);
        assert_eq!(ex, again);
    }
}
