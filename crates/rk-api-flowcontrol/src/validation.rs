//! `flowcontrol.apiserver.k8s.io/v1` validation: port of
//! `k8s.io/kubernetes/pkg/apis/flowcontrol/validation` (Kubernetes v1.37.3)
//! for `FlowSchema` and `PriorityLevelConfiguration`.
//!
//! The mandatory-object guards (`spec of 'exempt' must equal the fixed
//! value`) need the bootstrap objects, which live in the Tier-1 `rk-apf`
//! crate; `rk-apiserver` layers them on top of these functions.

use crate::defaults::{
    LIMIT_RESPONSE_QUEUE, LIMIT_RESPONSE_REJECT, PRIORITY_LEVEL_TYPE_EXEMPT,
    PRIORITY_LEVEL_TYPE_LIMITED,
};
use crate::flowcontrol_v1::{
    ExemptPriorityLevelConfiguration, FlowSchema, FlowSchemaStatus, LimitResponse,
    LimitedPriorityLevelConfiguration, NonResourcePolicyRule, PolicyRulesWithSubjects,
    PriorityLevelConfiguration, PriorityLevelConfigurationSpec, PriorityLevelConfigurationStatus,
    QueuingConfiguration, ResourcePolicyRule, Subject,
};

pub use rk_api_meta::validation::*;

/// Name of the mandatory exempt `PriorityLevelConfiguration`.
pub const PRIORITY_LEVEL_EXEMPT: &str = "exempt";
/// `flowcontrol.NameAll`.
pub const NAME_ALL: &str = "*";
/// `FlowSchemaSpec.matchingPrecedence` upper bound.
pub const FLOW_SCHEMA_MAX_MATCHING_PRECEDENCE: i32 = 10_000;
/// `priorityLevelConfigurationQueuingMaxQueues`.
pub const MAX_QUEUES: i32 = 10 * 1000 * 1000;
/// `shufflesharding.MaxHashBits`.
pub const MAX_HASH_BITS: u32 = 60;

/// Supported rule verbs (`supportedVerbs`).
pub const SUPPORTED_VERBS: [&str; 9] = [
    "create",
    "delete",
    "deletecollection",
    "get",
    "list",
    "patch",
    "proxy",
    "update",
    "watch",
];
/// `nsErrIntro`.
const NS_ERR_INTRO: &str = "each member of this list must be '*' or a DNS-1123 label; ";

/// Supported `FlowDistinguisherMethod.type` values.
pub const DISTINGUISHER_METHODS: [&str; 2] = ["ByNamespace", "ByUser"];
/// Supported `Subject.kind` values.
pub const SUBJECT_KINDS: [&str; 3] = ["Group", "ServiceAccount", "User"];
/// Supported `PriorityLevelConfigurationSpec.type` values.
pub const PRIORITY_LEVEL_TYPES: [&str; 2] =
    [PRIORITY_LEVEL_TYPE_EXEMPT, PRIORITY_LEVEL_TYPE_LIMITED];
/// Supported `LimitResponse.type` values.
pub const LIMIT_RESPONSE_TYPES: [&str; 2] = [LIMIT_RESPONSE_QUEUE, LIMIT_RESPONSE_REJECT];

/// `ValidateFlowSchema` (without the mandatory-object guard).
#[must_use]
pub fn validate_flow_schema(fs: &FlowSchema) -> ErrorList {
    let mut errs = validate_object_meta(
        &fs.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_flow_schema_spec(fs, &FieldPath::new("spec")));
    errs.append(validate_flow_schema_status(
        &fs.status,
        &FieldPath::new("status"),
    ));
    errs
}

/// `ValidateFlowSchemaUpdate`.
#[must_use]
pub fn validate_flow_schema_update(fs: &FlowSchema, old: &FlowSchema) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&fs.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_flow_schema_spec(fs, &FieldPath::new("spec")));
    errs.append(validate_flow_schema_status(
        &fs.status,
        &FieldPath::new("status"),
    ));
    errs
}

/// `ValidateFlowSchemaStatusUpdate`.
#[must_use]
pub fn validate_flow_schema_status_update(fs: &FlowSchema, old: &FlowSchema) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&fs.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_flow_schema_status(
        &fs.status,
        &FieldPath::new("status"),
    ));
    errs
}

fn validate_flow_schema_spec(fs: &FlowSchema, path: &FieldPath) -> ErrorList {
    let spec = &fs.spec;
    let mut errs = ErrorList::new();
    let mp = path.child("matchingPrecedence");
    if spec.matching_precedence <= 0 {
        errs.push(FieldError::invalid(
            &mp,
            spec.matching_precedence,
            "must be a positive value",
        ));
    }
    if spec.matching_precedence > FLOW_SCHEMA_MAX_MATCHING_PRECEDENCE {
        errs.push(FieldError::invalid(
            &mp,
            spec.matching_precedence,
            format!("must not be greater than {FLOW_SCHEMA_MAX_MATCHING_PRECEDENCE}"),
        ));
    }
    if spec.matching_precedence == 1 && fs.metadata.name != "exempt" {
        errs.push(FieldError::invalid(
            &mp,
            spec.matching_precedence,
            "only the schema named 'exempt' may have matchingPrecedence 1",
        ));
    }
    if let Some(dm) = spec.distinguisher_method.as_deref() {
        if !DISTINGUISHER_METHODS.contains(&dm.type_.as_str()) {
            errs.push(FieldError::not_supported(
                &path.child("distinguisherMethod").child("type"),
                dm.type_.as_str(),
                &DISTINGUISHER_METHODS,
            ));
        }
    }
    let pl_path = path.child("priorityLevelConfiguration").child("name");
    let pl = &spec.priority_level_configuration.name;
    if pl.is_empty() {
        errs.push(FieldError::required(
            &pl_path,
            "must reference a priority level",
        ));
    } else {
        for msg in name_is_dns_subdomain(pl, false) {
            errs.push(FieldError::invalid(&pl_path, pl.as_str(), msg));
        }
    }
    let rules = path.child("rules");
    for (i, rule) in spec.rules.iter().enumerate() {
        errs.append(validate_policy_rules_with_subjects(rule, &rules.index(i)));
    }
    errs
}

fn validate_policy_rules_with_subjects(
    rule: &PolicyRulesWithSubjects,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    match rule.subjects.as_deref() {
        Some(subjects) if !subjects.is_empty() => {
            let sp = path.child("subjects");
            for (i, s) in subjects.iter().enumerate() {
                errs.append(validate_subject(s, &sp.index(i)));
            }
        }
        _ => errs.push(FieldError::required(
            &path.child("subjects"),
            "subjects must contain at least one value",
        )),
    }
    if rule.resource_rules.is_empty() && rule.non_resource_rules.is_empty() {
        errs.push(FieldError::required(
            path,
            "at least one of resourceRules and nonResourceRules has to be non-empty",
        ));
    }
    let rp = path.child("resourceRules");
    for (i, r) in rule.resource_rules.iter().enumerate() {
        errs.append(validate_resource_policy_rule(r, &rp.index(i)));
    }
    let np = path.child("nonResourceRules");
    for (i, r) in rule.non_resource_rules.iter().enumerate() {
        errs.append(validate_non_resource_policy_rule(r, &np.index(i)));
    }
    errs
}

fn validate_subject(s: &Subject, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let forbid = |errs: &mut ErrorList, present: bool, field: &str, kind: &str| {
        if present {
            errs.push(FieldError::forbidden(
                &path.child(field),
                format!("{field} is forbidden when subject kind is not '{kind}'"),
            ));
        }
    };
    match s.kind.as_str() {
        "ServiceAccount" => {
            let p = path.child("serviceAccount");
            match s.service_account.as_deref() {
                None => errs.push(FieldError::required(
                    &p,
                    "serviceAccount is required when subject kind is 'ServiceAccount'",
                )),
                Some(sa) => {
                    if sa.name.is_empty() {
                        errs.push(FieldError::required(&p.child("name"), ""));
                    } else if sa.name != NAME_ALL {
                        for msg in name_is_dns_subdomain(&sa.name, false) {
                            errs.push(FieldError::invalid(&p.child("name"), sa.name.as_str(), msg));
                        }
                    }
                    if sa.namespace.is_empty() {
                        errs.push(FieldError::required(
                            &p.child("namespace"),
                            "must specify namespace for service account",
                        ));
                    } else {
                        for msg in name_is_dns_label(&sa.namespace, false) {
                            errs.push(FieldError::invalid(
                                &p.child("namespace"),
                                sa.namespace.as_str(),
                                msg,
                            ));
                        }
                    }
                }
            }
            forbid(&mut errs, s.user.is_some(), "user", "User");
            forbid(&mut errs, s.group.is_some(), "group", "Group");
        }
        "User" => {
            let p = path.child("user");
            match s.user.as_deref() {
                None => errs.push(FieldError::required(
                    &p,
                    "user is required when subject kind is 'User'",
                )),
                Some(u) if u.name.is_empty() => {
                    errs.push(FieldError::required(&p.child("name"), ""));
                }
                Some(_) => {}
            }
            forbid(
                &mut errs,
                s.service_account.is_some(),
                "serviceAccount",
                "ServiceAccount",
            );
            forbid(&mut errs, s.group.is_some(), "group", "Group");
        }
        "Group" => {
            let p = path.child("group");
            match s.group.as_deref() {
                None => errs.push(FieldError::required(
                    &p,
                    "group is required when subject kind is 'Group'",
                )),
                Some(g) if g.name.is_empty() => {
                    errs.push(FieldError::required(&p.child("name"), ""));
                }
                Some(_) => {}
            }
            forbid(
                &mut errs,
                s.service_account.is_some(),
                "serviceAccount",
                "ServiceAccount",
            );
            forbid(&mut errs, s.user.is_some(), "user", "User");
        }
        other => errs.push(FieldError::not_supported(
            &path.child("kind"),
            other,
            &SUBJECT_KINDS,
        )),
    }
    errs
}

/// Required / wildcard-exclusive check shared by every rule list.
fn validate_list(
    errs: &mut ErrorList,
    list: Option<&[String]>,
    path: &FieldPath,
    required: &str,
    what: &str,
) -> bool {
    let list = list.unwrap_or_default();
    if list.is_empty() {
        errs.push(FieldError::required(path, required));
        return false;
    }
    if list.iter().any(|v| v == NAME_ALL) {
        if list.len() > 1 {
            errs.push(FieldError::invalid(
                path,
                BadValue::string_list(Some(list)),
                format!("if '*' is present, must not specify other {what}"),
            ));
        }
        return false;
    }
    true
}

/// Rule `verbs`: required, `*` exclusive, otherwise only [`SUPPORTED_VERBS`].
fn validate_verbs(errs: &mut ErrorList, verbs: Option<&[String]>, path: &FieldPath) {
    if validate_list(
        errs,
        verbs,
        path,
        "verbs must contain at least one value",
        "verbs",
    ) {
        let verbs = verbs.unwrap_or_default();
        if verbs.iter().any(|v| !SUPPORTED_VERBS.contains(&v.as_str())) {
            errs.push(FieldError::not_supported(
                path,
                BadValue::string_list(Some(verbs)),
                &SUPPORTED_VERBS,
            ));
        }
    }
}

fn validate_resource_policy_rule(r: &ResourcePolicyRule, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    validate_verbs(&mut errs, r.verbs.as_deref(), &path.child("verbs"));
    validate_list(
        &mut errs,
        r.api_groups.as_deref(),
        &path.child("apiGroups"),
        "resource rules must supply at least one api group",
        "api groups",
    );
    validate_list(
        &mut errs,
        r.resources.as_deref(),
        &path.child("resources"),
        "resource rules must supply at least one resource",
        "resources",
    );
    let ns = r.namespaces.as_deref().unwrap_or_default();
    let np = path.child("namespaces");
    if ns.is_empty() {
        if !r.cluster_scope {
            errs.push(FieldError::required(
                &np,
                "resource rules that are not cluster scoped must supply at least one namespace",
            ));
        }
    } else if ns.iter().any(|n| n == NAME_ALL) {
        if ns.len() > 1 {
            errs.push(FieldError::invalid(
                &np,
                BadValue::string_list(Some(ns)),
                "if '*' is present, must not specify other namespaces",
            ));
        }
    } else {
        for (i, n) in ns.iter().enumerate() {
            for msg in name_is_dns_label(n, false) {
                errs.push(FieldError::invalid(
                    &np.index(i),
                    n.as_str(),
                    format!("{NS_ERR_INTRO}{msg}"),
                ));
            }
        }
    }
    errs
}

fn validate_non_resource_policy_rule(r: &NonResourcePolicyRule, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    validate_verbs(&mut errs, r.verbs.as_deref(), &path.child("verbs"));
    let up = path.child("nonResourceURLs");
    if validate_list(
        &mut errs,
        r.non_resource_urls.as_deref(),
        &up,
        "nonResourceURLs must contain at least one value",
        "non-resource URLs",
    ) {
        for (i, u) in r.non_resource_urls.iter().flatten().enumerate() {
            if let Some(msg) = non_resource_url_path_error(u) {
                errs.push(FieldError::invalid(&up.index(i), u.as_str(), msg));
            }
        }
    }
    errs
}

/// `ValidateNonResourceURLPath`.
#[must_use]
pub fn non_resource_url_path_error(p: &str) -> Option<&'static str> {
    if p.is_empty() {
        return Some("must not be empty");
    }
    if p == "/" {
        return None;
    }
    if !p.starts_with('/') {
        return Some("must start with slash");
    }
    if p.contains(' ') {
        return Some("must not contain white-space");
    }
    if p.contains("//") {
        return Some("must not contain double slash");
    }
    let wildcards = p.matches('*').count();
    if wildcards > 1 || (wildcards == 1 && !p.ends_with("/*")) {
        return Some("wildcard can only do suffix matching");
    }
    None
}

fn validate_flow_schema_status(st: &FlowSchemaStatus, path: &FieldPath) -> ErrorList {
    validate_condition_types(st.conditions.iter().map(|c| c.type_.as_str()), path)
}

fn validate_condition_types<'a>(
    types: impl Iterator<Item = &'a str>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let cp = path.child("conditions");
    let mut seen: Vec<&str> = Vec::new();
    for (i, t) in types.enumerate() {
        let tp = cp.index(i).child("type");
        if seen.contains(&t) {
            errs.push(FieldError::duplicate(&tp, t));
        }
        seen.push(t);
        if t.is_empty() {
            errs.push(FieldError::required(&tp, ""));
        }
    }
    errs
}

/// `ValidatePriorityLevelConfiguration` (without the mandatory-object guard).
#[must_use]
pub fn validate_priority_level_configuration(pl: &PriorityLevelConfiguration) -> ErrorList {
    let mut errs = validate_object_meta(
        &pl.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_priority_level_spec(
        &pl.spec,
        &pl.metadata.name,
        &FieldPath::new("spec"),
    ));
    errs.append(validate_priority_level_status(
        &pl.status,
        &FieldPath::new("status"),
    ));
    errs
}

/// `ValidatePriorityLevelConfigurationUpdate`.
#[must_use]
pub fn validate_priority_level_configuration_update(
    pl: &PriorityLevelConfiguration,
    old: &PriorityLevelConfiguration,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&pl.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_priority_level_spec(
        &pl.spec,
        &pl.metadata.name,
        &FieldPath::new("spec"),
    ));
    errs.append(validate_priority_level_status(
        &pl.status,
        &FieldPath::new("status"),
    ));
    errs
}

/// `ValidatePriorityLevelConfigurationStatusUpdate`.
#[must_use]
pub fn validate_priority_level_configuration_status_update(
    pl: &PriorityLevelConfiguration,
    old: &PriorityLevelConfiguration,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&pl.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_priority_level_status(
        &pl.status,
        &FieldPath::new("status"),
    ));
    errs
}

fn validate_priority_level_status(
    st: &PriorityLevelConfigurationStatus,
    path: &FieldPath,
) -> ErrorList {
    validate_condition_types(st.conditions.iter().map(|c| c.type_.as_str()), path)
}

fn validate_priority_level_spec(
    spec: &PriorityLevelConfigurationSpec,
    name: &str,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let tp = path.child("type");
    if (name == PRIORITY_LEVEL_EXEMPT) != (spec.type_ == PRIORITY_LEVEL_TYPE_EXEMPT) {
        errs.push(FieldError::invalid(
            &tp,
            spec.type_.as_str(),
            "must be 'Exempt' if and only if `name` is 'exempt'",
        ));
    }
    match spec.type_.as_str() {
        PRIORITY_LEVEL_TYPE_EXEMPT => {
            if spec.limited.is_some() {
                errs.push(FieldError::forbidden(
                    &path.child("limited"),
                    "must be nil if the type is not Limited",
                ));
            }
            if let Some(e) = spec.exempt.as_deref() {
                errs.append(validate_exempt(e, &path.child("exempt")));
            }
        }
        PRIORITY_LEVEL_TYPE_LIMITED => {
            if spec.exempt.is_some() {
                errs.push(FieldError::forbidden(
                    &path.child("exempt"),
                    "must be nil if the type is Limited",
                ));
            }
            match spec.limited.as_deref() {
                None => errs.push(FieldError::required(
                    &path.child("limited"),
                    "must not be empty when type is Limited",
                )),
                Some(l) => errs.append(validate_limited(l, &path.child("limited"))),
            }
        }
        "" => errs.push(FieldError::required(&tp, "")),
        other => errs.push(FieldError::not_supported(&tp, other, &PRIORITY_LEVEL_TYPES)),
    }
    errs
}

fn validate_percent(errs: &mut ErrorList, v: Option<i32>, path: &FieldPath) {
    if let Some(v) = v {
        if !(0..=100).contains(&v) {
            errs.push(FieldError::invalid(
                path,
                v,
                "must be between 0 and 100, inclusive",
            ));
        }
    }
}

fn validate_exempt(e: &ExemptPriorityLevelConfiguration, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if let Some(n) = e.nominal_concurrency_shares {
        if n < 0 {
            errs.push(FieldError::invalid(
                &path.child("nominalConcurrencyShares"),
                n,
                "must be a non-negative integer",
            ));
        }
    }
    validate_percent(
        &mut errs,
        e.lendable_percent,
        &path.child("lendablePercent"),
    );
    errs
}

fn validate_limited(l: &LimitedPriorityLevelConfiguration, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if let Some(n) = l.nominal_concurrency_shares {
        if n < 0 {
            errs.push(FieldError::invalid(
                &path.child("nominalConcurrencyShares"),
                n,
                "must be a non-negative integer",
            ));
        }
    }
    errs.append(validate_limit_response(
        &l.limit_response,
        &path.child("limitResponse"),
    ));
    validate_percent(
        &mut errs,
        l.lendable_percent,
        &path.child("lendablePercent"),
    );
    if let Some(b) = l.borrowing_limit_percent {
        if b < 0 {
            errs.push(FieldError::invalid(
                &path.child("borrowingLimitPercent"),
                b,
                "if specified, must be a non-negative integer",
            ));
        }
    }
    errs
}

fn validate_limit_response(lr: &LimitResponse, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let qp = path.child("queuing");
    match lr.type_.as_str() {
        LIMIT_RESPONSE_REJECT => {
            if lr.queuing.is_some() {
                errs.push(FieldError::forbidden(
                    &qp,
                    "must be nil if limited.limitResponse.type is not Limited",
                ));
            }
        }
        LIMIT_RESPONSE_QUEUE => match lr.queuing.as_deref() {
            None => errs.push(FieldError::required(
                &qp,
                "must not be empty if limited.limitResponse.type is Limited",
            )),
            Some(q) => errs.append(validate_queuing(q, &qp)),
        },
        "" => errs.push(FieldError::required(&path.child("type"), "")),
        other => errs.push(FieldError::not_supported(
            &path.child("type"),
            other,
            &LIMIT_RESPONSE_TYPES,
        )),
    }
    errs
}

/// `shufflesharding.RequiredEntropyBits`: `ceil(log2(deck) * hand)`.
#[must_use]
pub fn required_entropy_bits(deck_size: i32, hand_size: i32) -> u32 {
    let bits = f64::from(deck_size.max(1)).log2() * f64::from(hand_size.max(0));
    let bits = bits.ceil();
    if bits >= f64::from(u32::MAX) {
        u32::MAX
    } else if bits <= 0.0 {
        0
    } else {
        // In range (checked above); `as` saturates in any case.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let b = bits as u32;
        b
    }
}

/// `ValidatePriorityLevelQueuingConfiguration`.
#[must_use]
pub fn validate_queuing(q: &QueuingConfiguration, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if q.queue_length_limit <= 0 {
        errs.push(FieldError::invalid(
            &path.child("queueLengthLimit"),
            q.queue_length_limit,
            "must be positive",
        ));
    }
    let qp = path.child("queues");
    if q.queues <= 0 {
        errs.push(FieldError::invalid(&qp, q.queues, "must be positive"));
    } else if q.queues > MAX_QUEUES {
        errs.push(FieldError::invalid(
            &qp,
            q.queues,
            format!("must not be greater than {MAX_QUEUES}"),
        ));
    }
    let hp = path.child("handSize");
    if q.hand_size <= 0 {
        errs.push(FieldError::invalid(&hp, q.hand_size, "must be positive"));
    } else if q.hand_size > q.queues {
        errs.push(FieldError::invalid(
            &hp,
            q.hand_size,
            format!("should not be greater than queues ({})", q.queues),
        ));
    } else if required_entropy_bits(q.queues, q.hand_size) > MAX_HASH_BITS {
        errs.push(FieldError::invalid(
            &hp,
            q.hand_size,
            format!(
                "required entropy bits of deckSize {} and handSize {} should not be greater than {MAX_HASH_BITS}",
                q.queues, q.hand_size
            ),
        ));
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flowcontrol_v1::{
        FlowDistinguisherMethod, GroupSubject, PriorityLevelConfigurationReference,
        ServiceAccountSubject,
    };

    fn fs(name: &str) -> FlowSchema {
        let mut f = FlowSchema::default();
        f.metadata.name = name.to_owned();
        f.spec.matching_precedence = 500;
        f.spec.priority_level_configuration = PriorityLevelConfigurationReference {
            name: "workload-low".to_owned(),
        };
        f.spec.distinguisher_method = Some(Box::new(FlowDistinguisherMethod {
            type_: "ByUser".to_owned(),
        }));
        f.spec.rules = vec![PolicyRulesWithSubjects {
            subjects: Some(vec![Subject {
                kind: "Group".to_owned(),
                group: Some(Box::new(GroupSubject {
                    name: "system:authenticated".to_owned(),
                })),
                ..Subject::default()
            }]),
            resource_rules: vec![ResourcePolicyRule {
                verbs: Some(vec!["*".to_owned()]),
                api_groups: Some(vec!["*".to_owned()]),
                resources: Some(vec!["*".to_owned()]),
                cluster_scope: true,
                namespaces: Some(vec!["*".to_owned()]),
            }],
            non_resource_rules: vec![NonResourcePolicyRule {
                verbs: Some(vec!["get".to_owned()]),
                non_resource_urls: Some(vec!["/healthz".to_owned(), "/apis/*".to_owned()]),
            }],
        }];
        f
    }

    fn limited(name: &str, q: QueuingConfiguration) -> PriorityLevelConfiguration {
        let mut p = PriorityLevelConfiguration::default();
        p.metadata.name = name.to_owned();
        p.spec.type_ = PRIORITY_LEVEL_TYPE_LIMITED.to_owned();
        p.spec.limited = Some(Box::new(LimitedPriorityLevelConfiguration {
            nominal_concurrency_shares: Some(5),
            limit_response: LimitResponse {
                type_: LIMIT_RESPONSE_QUEUE.to_owned(),
                queuing: Some(Box::new(q)),
            },
            lendable_percent: Some(0),
            borrowing_limit_percent: None,
        }));
        p
    }

    #[test]
    fn valid_flow_schema_and_field_errors() {
        assert!(validate_flow_schema(&fs("ok")).is_empty());
        let mut bad = fs("bad");
        bad.spec.matching_precedence = 10_001;
        bad.spec.priority_level_configuration.name.clear();
        bad.spec.distinguisher_method = Some(Box::new(FlowDistinguisherMethod {
            type_: "ByMoon".to_owned(),
        }));
        let rule = bad.spec.rules.get_mut(0).expect("rule");
        rule.subjects = Some(vec![Subject {
            kind: "ServiceAccount".to_owned(),
            service_account: Some(Box::new(ServiceAccountSubject {
                namespace: String::new(),
                name: "*".to_owned(),
            })),
            group: Some(Box::new(GroupSubject {
                name: "g".to_owned(),
            })),
            ..Subject::default()
        }]);
        let rr = rule.resource_rules.get_mut(0).expect("rr");
        rr.verbs = Some(vec!["*".to_owned(), "get".to_owned()]);
        rr.cluster_scope = false;
        rr.namespaces = None;
        let nr = rule.non_resource_rules.get_mut(0).expect("nr");
        nr.non_resource_urls = Some(vec!["healthz".to_owned(), "/a/*/b".to_owned()]);
        let errs = validate_flow_schema(&bad);
        let fields: Vec<&str> = errs.iter().map(|e| e.field.as_str()).collect();
        for want in [
            "spec.matchingPrecedence",
            "spec.distinguisherMethod.type",
            "spec.priorityLevelConfiguration.name",
            "spec.rules[0].subjects[0].serviceAccount.namespace",
            "spec.rules[0].subjects[0].group",
            "spec.rules[0].resourceRules[0].verbs",
            "spec.rules[0].resourceRules[0].namespaces",
            "spec.rules[0].nonResourceRules[0].nonResourceURLs[0]",
            "spec.rules[0].nonResourceRules[0].nonResourceURLs[1]",
        ] {
            assert!(fields.contains(&want), "missing {want} in {fields:?}");
        }
        assert_eq!(errs.len(), 9, "{fields:?}");
    }

    #[test]
    fn precedence_one_and_verbs() {
        let mut f = fs("x");
        f.spec.matching_precedence = 1;
        let r = f.spec.rules.get_mut(0).expect("rule");
        if let Some(nr) = r.non_resource_rules.get_mut(0) {
            nr.verbs = Some(vec!["fly".to_owned()]);
        }
        let errs = validate_flow_schema(&f);
        assert!(errs.contains(FieldErrorType::Invalid, "spec.matchingPrecedence"));
        assert!(errs.contains(
            FieldErrorType::NotSupported,
            "spec.rules[0].nonResourceRules[0].verbs"
        ));
        f.metadata.name = "exempt".to_owned();
        assert_eq!(validate_flow_schema(&f).len(), 1);
    }

    #[test]
    fn rules_need_subjects_and_some_rule() {
        let mut f = fs("x");
        let r = f.spec.rules.get_mut(0).expect("rule");
        r.subjects = Some(Vec::new());
        r.resource_rules.clear();
        r.non_resource_rules.clear();
        let errs = validate_flow_schema(&f);
        assert!(errs.contains(FieldErrorType::Required, "spec.rules[0].subjects"));
        assert!(errs.contains(FieldErrorType::Required, "spec.rules[0]"));
    }

    #[test]
    fn priority_level_rules() {
        let good = limited(
            "p",
            QueuingConfiguration {
                queues: 64,
                hand_size: 8,
                queue_length_limit: 50,
            },
        );
        assert!(validate_priority_level_configuration(&good).is_empty());
        let deep = limited(
            "p",
            QueuingConfiguration {
                queues: 128,
                hand_size: 9,
                queue_length_limit: 0,
            },
        );
        let errs = validate_priority_level_configuration(&deep);
        assert!(errs.contains(
            FieldErrorType::Invalid,
            "spec.limited.limitResponse.queuing.handSize"
        ));
        assert!(errs.contains(
            FieldErrorType::Invalid,
            "spec.limited.limitResponse.queuing.queueLengthLimit"
        ));
        let mut hand = good.clone();
        if let Some(q) = hand
            .spec
            .limited
            .as_deref_mut()
            .and_then(|l| l.limit_response.queuing.as_deref_mut())
        {
            q.hand_size = 65;
        }
        assert_eq!(validate_priority_level_configuration(&hand).len(), 1);
        let named_exempt = limited(
            PRIORITY_LEVEL_EXEMPT,
            QueuingConfiguration {
                queues: 1,
                hand_size: 1,
                queue_length_limit: 1,
            },
        );
        assert!(
            validate_priority_level_configuration(&named_exempt)
                .contains(FieldErrorType::Invalid, "spec.type")
        );
        let mut both = good;
        both.spec.exempt = Some(Box::default());
        if let Some(l) = both.spec.limited.as_deref_mut() {
            l.lendable_percent = Some(101);
        }
        let errs = validate_priority_level_configuration(&both);
        assert!(errs.contains(FieldErrorType::Forbidden, "spec.exempt"));
        assert!(errs.contains(FieldErrorType::Invalid, "spec.limited.lendablePercent"));
    }

    #[test]
    fn entropy_bits() {
        assert_eq!(required_entropy_bits(64, 8), 48);
        assert_eq!(required_entropy_bits(128, 9), 63);
        assert_eq!(required_entropy_bits(1, 1), 0);
    }

    #[test]
    fn duplicate_condition_types() {
        let mut f = fs("d");
        f.status.conditions = vec![
            crate::FlowSchemaCondition {
                type_: "Dangling".to_owned(),
                ..Default::default()
            },
            crate::FlowSchemaCondition {
                type_: "Dangling".to_owned(),
                ..Default::default()
            },
        ];
        assert!(
            validate_flow_schema(&f)
                .contains(FieldErrorType::Duplicate, "status.conditions[1].type")
        );
    }
}
