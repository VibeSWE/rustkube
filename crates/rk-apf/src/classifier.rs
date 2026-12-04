//! Compiled `FlowSchema` classifier, Kubernetes APF policy rule matching,
//! distinguisher computation, and `Dangling` / `FlowSchemaReference` status
//! condition evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rk_api_flowcontrol::{
    FlowSchema, FlowSchemaCondition, FlowSchemaStatus, NonResourcePolicyRule,
    PolicyRulesWithSubjects, PriorityLevelConfiguration, PriorityLevelConfigurationCondition,
    PriorityLevelConfigurationStatus, ResourcePolicyRule, Subject,
};
use rk_client_api::SERVICE_ACCOUNT_USER_PREFIX;

use crate::bootstrap::{
    CONDITION_DANGLING, CONDITION_FLOW_SCHEMA_REFERENCE, CONDITION_STATUS_FALSE,
    CONDITION_STATUS_TRUE, DISTINGUISHER_BY_NAMESPACE, DISTINGUISHER_BY_USER, FS_CATCH_ALL,
    LIMIT_RESPONSE_QUEUE, LIMIT_RESPONSE_REJECT, PL_CATCH_ALL, PRIORITY_LEVEL_TYPE_EXEMPT,
    REASON_FOUND, REASON_NOT_FOUND, REASON_REFERENCED, REASON_UNREFERENCED, flow_schema_uid,
    priority_level_uid,
};
use crate::hash::flow_hash;
use crate::request::{Classification, RequestInfo};

/// Default `matchingPrecedence` when a `FlowSchema` omits or zeros the field.
pub const DEFAULT_MATCHING_PRECEDENCE: i32 = 1000;
/// Default `nominalConcurrencyShares` when omitted on a `Limited` priority level.
pub const DEFAULT_NOMINAL_CONCURRENCY_SHARES: u32 = 30;
/// Default `queues` when queuing config omits or zeros it.
pub const DEFAULT_QUEUES: usize = 64;
/// Default `handSize` when queuing config omits or zeros it.
pub const DEFAULT_HAND_SIZE: usize = 8;
/// Default `queueLengthLimit` when queuing config omits or zeros it.
pub const DEFAULT_QUEUE_LENGTH_LIMIT: usize = 50;

/// Compiled flow distinguisher mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DistinguisherMode {
    /// No distinguisher (`""`).
    None = 0,
    /// Distinguish by authenticated username.
    ByUser = 1,
    /// Distinguish by request namespace (`""` for cluster-scoped / non-resource).
    ByNamespace = 2,
}

/// Compiled limit-response configuration for a `Limited` priority level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompiledLimitResponse {
    /// Immediately reject with `429 Too Many Requests` when at concurrency limit.
    Reject,
    /// Queue via shuffle-sharded fair queuing.
    Queue {
        /// Number of virtual queues (`>= 1`).
        queues: usize,
        /// Shuffle-sharding hand size (`1 <= hand_size <= queues`).
        hand_size: usize,
        /// Maximum entries permitted in any single virtual queue (`>= 1`).
        queue_length_limit: usize,
    },
}

/// Compiled priority-level kind (`Exempt` vs `Limited`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompiledPriorityLevelKind {
    /// Lock-free exempt level with zero queuing.
    Exempt {
        /// Optional nominal concurrency shares for accounting.
        nominal_shares: u32,
        /// Optional lendable percent (`0..=100`).
        lendable_percent: u32,
    },
    /// Concurrency-limited level participating in seat allocation & borrowing.
    Limited {
        /// Proportional concurrency shares (`>= 0`).
        nominal_shares: u32,
        /// Percentage of nominal seats lendable to other levels (`0..=100`).
        lendable_percent: u32,
        /// Optional maximum borrowing percentage above nominal (`None` = unlimited).
        borrowing_limit_percent: Option<u32>,
        /// Behavior when concurrency limit is reached.
        limit_response: CompiledLimitResponse,
    },
}

/// Compiled `PriorityLevelConfiguration` descriptor inside a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledPriorityLevel {
    /// Priority level name.
    pub name: Arc<str>,
    /// Priority level UID (from `metadata.uid`, or deterministic fallback).
    pub uid: Arc<str>,
    /// Exempt or Limited configuration.
    pub kind: CompiledPriorityLevelKind,
}

impl CompiledPriorityLevel {
    /// Returns `true` if this priority level is `Exempt`.
    #[inline]
    #[must_use]
    pub const fn is_exempt(&self) -> bool {
        matches!(self.kind, CompiledPriorityLevelKind::Exempt { .. })
    }
}

#[derive(Clone, Debug)]
enum CompiledSubject {
    User(String),
    Group(String),
    ServiceAccount { namespace: String, name: String },
}

#[derive(Clone, Debug)]
struct CompiledResourceRule {
    verbs: Vec<String>,
    any_verb: bool,
    api_groups: Vec<String>,
    any_api_group: bool,
    resources: Vec<String>,
    any_resource: bool,
    cluster_scope: bool,
    namespaces: Vec<String>,
    any_namespace: bool,
}

#[derive(Clone, Debug)]
struct CompiledNonResourceRule {
    verbs: Vec<String>,
    any_verb: bool,
    urls: Vec<String>,
    any_url: bool,
}

#[derive(Clone, Debug)]
struct CompiledPolicyRule {
    subjects: Vec<CompiledSubject>,
    resource_rules: Vec<CompiledResourceRule>,
    non_resource_rules: Vec<CompiledNonResourceRule>,
}

/// A compiled, non-dangling `FlowSchema` ordered by `(matching_precedence, name)`.
#[derive(Clone, Debug)]
pub struct CompiledFlowSchema {
    /// `FlowSchema` name.
    pub name: Arc<str>,
    /// `FlowSchema` UID.
    pub uid: Arc<str>,
    /// Effective `matchingPrecedence`.
    pub matching_precedence: i32,
    /// Flow distinguisher mode.
    pub distinguisher: DistinguisherMode,
    /// Referenced priority level index in [`CompiledClassifier::priority_levels`].
    pub priority_level_index: usize,
    rules: Vec<CompiledPolicyRule>,
}

/// Immutable compiled classifier + status conditions produced from a set of
/// `FlowSchema` and `PriorityLevelConfiguration` objects.
#[derive(Clone, Debug)]
pub struct CompiledClassifier {
    priority_levels: Vec<CompiledPriorityLevel>,
    flow_schemas: Vec<CompiledFlowSchema>,
    fallback_schema_name: Arc<str>,
    fallback_schema_uid: Arc<str>,
    fallback_pl_index: usize,
    flow_schema_statuses: BTreeMap<String, FlowSchemaStatus>,
    priority_level_statuses: BTreeMap<String, PriorityLevelConfigurationStatus>,
}

impl CompiledClassifier {
    /// Compiles `FlowSchema` and `PriorityLevelConfiguration` objects into an
    /// immutable classifier sorted by `(matchingPrecedence, name)` and computes
    /// `Dangling` and `FlowSchemaReference` status conditions.
    #[must_use]
    pub fn compile(
        flow_schemas: &[FlowSchema],
        priority_levels: &[PriorityLevelConfiguration],
    ) -> Self {
        let mut pl_map: BTreeMap<String, &PriorityLevelConfiguration> = BTreeMap::new();
        for pl in priority_levels {
            if !pl.metadata.name.is_empty() {
                pl_map.insert(pl.metadata.name.clone(), pl);
            }
        }

        let mut compiled_pls = Vec::with_capacity(pl_map.len() + 1);
        let mut pl_indices: BTreeMap<String, usize> = BTreeMap::new();
        for (name, pl) in &pl_map {
            let idx = compiled_pls.len();
            compiled_pls.push(compile_priority_level(pl));
            pl_indices.insert(name.clone(), idx);
        }

        let fallback_pl_index = ensure_fallback_priority_level(&mut compiled_pls, &mut pl_indices);

        let mut fs_map: BTreeMap<String, &FlowSchema> = BTreeMap::new();
        for fs in flow_schemas {
            if !fs.metadata.name.is_empty() {
                fs_map.insert(fs.metadata.name.clone(), fs);
            }
        }

        let (active_schemas, flow_schema_statuses, referenced_pls, fallback_schema_uid) =
            compile_flow_schemas(&fs_map, &pl_map, &pl_indices);
        let priority_level_statuses = build_priority_level_statuses(&pl_map, &referenced_pls);

        Self {
            priority_levels: compiled_pls,
            flow_schemas: active_schemas,
            fallback_schema_name: Arc::from(FS_CATCH_ALL),
            fallback_schema_uid: fallback_schema_uid
                .unwrap_or_else(|| Arc::from(flow_schema_uid(FS_CATCH_ALL))),
            fallback_pl_index,
            flow_schema_statuses,
            priority_level_statuses,
        }
    }

    /// Returns all compiled priority levels.
    #[inline]
    #[must_use]
    pub fn priority_levels(&self) -> &[CompiledPriorityLevel] {
        &self.priority_levels
    }

    /// Returns all active (non-dangling) compiled `FlowSchema`s in matching order
    /// `(matchingPrecedence, name)`.
    #[inline]
    #[must_use]
    pub fn flow_schemas(&self) -> &[CompiledFlowSchema] {
        &self.flow_schemas
    }

    /// Returns computed `FlowSchemaStatus` (`Dangling` condition) per `FlowSchema` name.
    #[inline]
    #[must_use]
    pub fn flow_schema_statuses(&self) -> &BTreeMap<String, FlowSchemaStatus> {
        &self.flow_schema_statuses
    }

    /// Returns computed `PriorityLevelConfigurationStatus` (`FlowSchemaReference`
    /// condition) per priority level name.
    #[inline]
    #[must_use]
    pub fn priority_level_statuses(&self) -> &BTreeMap<String, PriorityLevelConfigurationStatus> {
        &self.priority_level_statuses
    }

    /// Classifies `req` against active `FlowSchema`s in `(matchingPrecedence, name)`
    /// order, always falling back to `catch-all` if no schema matches.
    #[must_use]
    pub fn classify(&self, req: &RequestInfo) -> Classification {
        for schema in &self.flow_schemas {
            if schema_matches(schema, req) {
                if let Some(pl) = self.priority_levels.get(schema.priority_level_index) {
                    let distinguisher = compute_distinguisher(schema.distinguisher, req);
                    let hash = flow_hash(&schema.uid, &distinguisher);
                    return Classification {
                        flow_schema_name: Arc::clone(&schema.name),
                        flow_schema_uid: Arc::clone(&schema.uid),
                        priority_level_name: Arc::clone(&pl.name),
                        priority_level_uid: Arc::clone(&pl.uid),
                        distinguisher,
                        flow_hash: hash,
                        is_exempt: pl.is_exempt(),
                        priority_level_index: schema.priority_level_index,
                    };
                }
            }
        }

        // Guaranteed total fallback to `catch-all`.
        let (pl_name, pl_uid, is_exempt) =
            if let Some(pl) = self.priority_levels.get(self.fallback_pl_index) {
                (Arc::clone(&pl.name), Arc::clone(&pl.uid), pl.is_exempt())
            } else {
                (
                    Arc::from(PL_CATCH_ALL),
                    Arc::from(priority_level_uid(PL_CATCH_ALL)),
                    false,
                )
            };
        let hash = flow_hash(&self.fallback_schema_uid, "");
        Classification {
            flow_schema_name: Arc::clone(&self.fallback_schema_name),
            flow_schema_uid: Arc::clone(&self.fallback_schema_uid),
            priority_level_name: pl_name,
            priority_level_uid: pl_uid,
            distinguisher: String::new(),
            flow_hash: hash,
            is_exempt,
            priority_level_index: self.fallback_pl_index,
        }
    }
}

fn ensure_fallback_priority_level(
    compiled_pls: &mut Vec<CompiledPriorityLevel>,
    pl_indices: &mut BTreeMap<String, usize>,
) -> usize {
    if let Some(&idx) = pl_indices.get(PL_CATCH_ALL) {
        return idx;
    }
    // Synthesize a zero-share fallback `catch-all` so omitting `catch-all`
    // from custom configs never distorts nominal shares of explicit levels.
    let compiled = CompiledPriorityLevel {
        name: Arc::from(PL_CATCH_ALL),
        uid: Arc::from(priority_level_uid(PL_CATCH_ALL)),
        kind: CompiledPriorityLevelKind::Limited {
            nominal_shares: 0,
            lendable_percent: 0,
            borrowing_limit_percent: None,
            limit_response: CompiledLimitResponse::Reject,
        },
    };
    let idx = compiled_pls.len();
    compiled_pls.push(compiled);
    pl_indices.insert(PL_CATCH_ALL.to_owned(), idx);
    idx
}

type CompiledFlowSchemasBundle = (
    Vec<CompiledFlowSchema>,
    BTreeMap<String, FlowSchemaStatus>,
    BTreeSet<String>,
    Option<Arc<str>>,
);

fn compile_flow_schemas(
    fs_map: &BTreeMap<String, &FlowSchema>,
    pl_map: &BTreeMap<String, &PriorityLevelConfiguration>,
    pl_indices: &BTreeMap<String, usize>,
) -> CompiledFlowSchemasBundle {
    let mut referenced_pls: BTreeSet<String> = BTreeSet::new();
    let mut flow_schema_statuses: BTreeMap<String, FlowSchemaStatus> = BTreeMap::new();
    let mut active_schemas: Vec<CompiledFlowSchema> = Vec::with_capacity(fs_map.len());
    let mut fallback_schema_uid: Option<Arc<str>> = None;

    for (name, fs) in fs_map {
        let target_pl = fs.spec.priority_level_configuration.name.as_str();
        if pl_map.contains_key(target_pl) {
            referenced_pls.insert(target_pl.to_owned());
            flow_schema_statuses.insert(
                name.clone(),
                FlowSchemaStatus {
                    conditions: vec![FlowSchemaCondition {
                        type_: CONDITION_DANGLING.to_owned(),
                        status: CONDITION_STATUS_FALSE.to_owned(),
                        reason: REASON_FOUND.to_owned(),
                        message: format!(
                            "This FlowSchema references the PriorityLevelConfiguration object named \"{target_pl}\" and it exists"
                        ),
                        ..FlowSchemaCondition::default()
                    }],
                },
            );

            if let Some(&pl_index) = pl_indices.get(target_pl) {
                let compiled = compile_flow_schema(fs, pl_index);
                if name == FS_CATCH_ALL {
                    fallback_schema_uid = Some(Arc::clone(&compiled.uid));
                }
                active_schemas.push(compiled);
            }
        } else {
            flow_schema_statuses.insert(
                name.clone(),
                FlowSchemaStatus {
                    conditions: vec![FlowSchemaCondition {
                        type_: CONDITION_DANGLING.to_owned(),
                        status: CONDITION_STATUS_TRUE.to_owned(),
                        reason: REASON_NOT_FOUND.to_owned(),
                        message: format!(
                            "This FlowSchema references the PriorityLevelConfiguration object named \"{target_pl}\" but there is no such object"
                        ),
                        ..FlowSchemaCondition::default()
                    }],
                },
            );
        }
    }

    // Upstream Kubernetes sorting order: `(matchingPrecedence, name)` ascending.
    active_schemas.sort_by(|a, b| {
        a.matching_precedence
            .cmp(&b.matching_precedence)
            .then_with(|| a.name.cmp(&b.name))
    });

    (
        active_schemas,
        flow_schema_statuses,
        referenced_pls,
        fallback_schema_uid,
    )
}

fn build_priority_level_statuses(
    pl_map: &BTreeMap<String, &PriorityLevelConfiguration>,
    referenced_pls: &BTreeSet<String>,
) -> BTreeMap<String, PriorityLevelConfigurationStatus> {
    let mut statuses = BTreeMap::new();
    for name in pl_map.keys() {
        let condition = if referenced_pls.contains(name) {
            PriorityLevelConfigurationCondition {
                type_: CONDITION_FLOW_SCHEMA_REFERENCE.to_owned(),
                status: CONDITION_STATUS_TRUE.to_owned(),
                reason: REASON_REFERENCED.to_owned(),
                message: format!(
                    "PriorityLevelConfiguration \"{name}\" is referenced by at least one FlowSchema"
                ),
                ..PriorityLevelConfigurationCondition::default()
            }
        } else {
            PriorityLevelConfigurationCondition {
                type_: CONDITION_FLOW_SCHEMA_REFERENCE.to_owned(),
                status: CONDITION_STATUS_FALSE.to_owned(),
                reason: REASON_UNREFERENCED.to_owned(),
                message: format!(
                    "PriorityLevelConfiguration \"{name}\" is not referenced by any FlowSchema"
                ),
                ..PriorityLevelConfigurationCondition::default()
            }
        };
        statuses.insert(
            name.clone(),
            PriorityLevelConfigurationStatus {
                conditions: vec![condition],
            },
        );
    }
    statuses
}

fn compile_priority_level(pl: &PriorityLevelConfiguration) -> CompiledPriorityLevel {
    let name: Arc<str> = Arc::from(pl.metadata.name.as_str());
    let uid: Arc<str> = if pl.metadata.uid.is_empty() {
        Arc::from(priority_level_uid(&pl.metadata.name))
    } else {
        Arc::from(pl.metadata.uid.as_str())
    };

    let kind = if pl.spec.type_ == PRIORITY_LEVEL_TYPE_EXEMPT {
        let (shares, lendable) = if let Some(ref ex) = pl.spec.exempt {
            (
                clamp_non_negative_u32(ex.nominal_concurrency_shares.unwrap_or(0)),
                clamp_percent(ex.lendable_percent.unwrap_or(0)),
            )
        } else {
            (0, 0)
        };
        CompiledPriorityLevelKind::Exempt {
            nominal_shares: shares,
            lendable_percent: lendable,
        }
    } else {
        let (shares, lendable, borrow_limit, limit_response) = if let Some(ref lim) =
            pl.spec.limited
        {
            let shares = lim
                .nominal_concurrency_shares
                .map_or(DEFAULT_NOMINAL_CONCURRENCY_SHARES, clamp_non_negative_u32);
            let lendable = clamp_percent(lim.lendable_percent.unwrap_or(0));
            let borrow_limit = lim.borrowing_limit_percent.map(clamp_non_negative_u32);
            let lr = if lim.limit_response.type_ == LIMIT_RESPONSE_REJECT {
                CompiledLimitResponse::Reject
            } else if lim.limit_response.type_ == LIMIT_RESPONSE_QUEUE
                || lim.limit_response.queuing.is_some()
            {
                let (queues, hand_size, q_limit) = if let Some(ref q) = lim.limit_response.queuing {
                    let queues = positive_usize(q.queues, DEFAULT_QUEUES);
                    let hand_size = positive_usize(q.hand_size, DEFAULT_HAND_SIZE).min(queues);
                    let q_limit = positive_usize(q.queue_length_limit, DEFAULT_QUEUE_LENGTH_LIMIT);
                    (queues, hand_size, q_limit)
                } else {
                    (
                        DEFAULT_QUEUES,
                        DEFAULT_HAND_SIZE,
                        DEFAULT_QUEUE_LENGTH_LIMIT,
                    )
                };
                CompiledLimitResponse::Queue {
                    queues,
                    hand_size,
                    queue_length_limit: q_limit,
                }
            } else {
                CompiledLimitResponse::Reject
            };
            (shares, lendable, borrow_limit, lr)
        } else {
            (
                DEFAULT_NOMINAL_CONCURRENCY_SHARES,
                0,
                None,
                CompiledLimitResponse::Queue {
                    queues: DEFAULT_QUEUES,
                    hand_size: DEFAULT_HAND_SIZE,
                    queue_length_limit: DEFAULT_QUEUE_LENGTH_LIMIT,
                },
            )
        };
        CompiledPriorityLevelKind::Limited {
            nominal_shares: shares,
            lendable_percent: lendable,
            borrowing_limit_percent: borrow_limit,
            limit_response,
        }
    };

    CompiledPriorityLevel { name, uid, kind }
}

fn compile_flow_schema(fs: &FlowSchema, priority_level_index: usize) -> CompiledFlowSchema {
    let name: Arc<str> = Arc::from(fs.metadata.name.as_str());
    let uid: Arc<str> = if fs.metadata.uid.is_empty() {
        Arc::from(flow_schema_uid(&fs.metadata.name))
    } else {
        Arc::from(fs.metadata.uid.as_str())
    };
    let matching_precedence = if fs.spec.matching_precedence <= 0 {
        DEFAULT_MATCHING_PRECEDENCE
    } else {
        fs.spec.matching_precedence
    };
    let distinguisher = match fs
        .spec
        .distinguisher_method
        .as_deref()
        .map(|m| m.type_.as_str())
    {
        Some(DISTINGUISHER_BY_USER) => DistinguisherMode::ByUser,
        Some(DISTINGUISHER_BY_NAMESPACE) => DistinguisherMode::ByNamespace,
        _ => DistinguisherMode::None,
    };

    let rules = fs.spec.rules.iter().map(compile_policy_rule).collect();

    CompiledFlowSchema {
        name,
        uid,
        matching_precedence,
        distinguisher,
        priority_level_index,
        rules,
    }
}

fn compile_policy_rule(rule: &PolicyRulesWithSubjects) -> CompiledPolicyRule {
    let subjects = rule
        .subjects
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(compile_subject)
        .collect();
    let resource_rules = rule
        .resource_rules
        .iter()
        .map(compile_resource_rule)
        .collect();
    let non_resource_rules = rule
        .non_resource_rules
        .iter()
        .map(compile_non_resource_rule)
        .collect();
    CompiledPolicyRule {
        subjects,
        resource_rules,
        non_resource_rules,
    }
}

fn compile_subject(subj: &Subject) -> Option<CompiledSubject> {
    match subj.kind.as_str() {
        "User" => subj
            .user
            .as_deref()
            .map(|u| CompiledSubject::User(u.name.clone())),
        "Group" => subj
            .group
            .as_deref()
            .map(|g| CompiledSubject::Group(g.name.clone())),
        "ServiceAccount" => {
            subj.service_account
                .as_deref()
                .map(|sa| CompiledSubject::ServiceAccount {
                    namespace: sa.namespace.clone(),
                    name: sa.name.clone(),
                })
        }
        _ => None,
    }
}

fn compile_resource_rule(rule: &ResourcePolicyRule) -> CompiledResourceRule {
    let verbs = rule.verbs.clone().unwrap_or_default();
    let any_verb = verbs.iter().any(|v| v == "*");
    let api_groups = rule.api_groups.clone().unwrap_or_default();
    let any_api_group = api_groups.iter().any(|g| g == "*");
    let resources = rule.resources.clone().unwrap_or_default();
    let any_resource = resources.iter().any(|r| r == "*");
    let namespaces = rule.namespaces.clone().unwrap_or_default();
    let any_namespace = namespaces.iter().any(|ns| ns == "*");

    CompiledResourceRule {
        verbs,
        any_verb,
        api_groups,
        any_api_group,
        resources,
        any_resource,
        cluster_scope: rule.cluster_scope,
        namespaces,
        any_namespace,
    }
}

fn compile_non_resource_rule(rule: &NonResourcePolicyRule) -> CompiledNonResourceRule {
    let verbs = rule.verbs.clone().unwrap_or_default();
    let any_verb = verbs.iter().any(|v| v == "*");
    let urls = rule.non_resource_urls.clone().unwrap_or_default();
    let any_url = urls.iter().any(|u| u == "*");

    CompiledNonResourceRule {
        verbs,
        any_verb,
        urls,
        any_url,
    }
}

fn schema_matches(schema: &CompiledFlowSchema, req: &RequestInfo) -> bool {
    schema
        .rules
        .iter()
        .any(|rule| policy_rule_matches(rule, req))
}

fn policy_rule_matches(rule: &CompiledPolicyRule, req: &RequestInfo) -> bool {
    if !rule.subjects.iter().any(|s| subject_matches(s, req)) {
        return false;
    }
    if req.is_resource_request {
        rule.resource_rules
            .iter()
            .any(|rr| resource_rule_matches(rr, req))
    } else {
        rule.non_resource_rules
            .iter()
            .any(|nrr| non_resource_rule_matches(nrr, req))
    }
}

fn subject_matches(subject: &CompiledSubject, req: &RequestInfo) -> bool {
    match subject {
        CompiledSubject::User(name) => name == "*" || name == &req.user,
        CompiledSubject::Group(group) => group == "*" || req.groups.iter().any(|g| g == group),
        CompiledSubject::ServiceAccount { namespace, name } => {
            let Some((sa_ns, sa_name)) = parse_service_account_username(&req.user) else {
                return false;
            };
            (namespace == "*" || namespace == sa_ns) && (name == "*" || name == sa_name)
        }
    }
}

/// Parses `system:serviceaccount:<namespace>:<name>`.
fn parse_service_account_username(user: &str) -> Option<(&str, &str)> {
    let rest = user.strip_prefix(SERVICE_ACCOUNT_USER_PREFIX)?;
    let (ns, name) = rest.split_once(':')?;
    if ns.is_empty() || name.is_empty() || name.contains(':') {
        return None;
    }
    Some((ns, name))
}

fn resource_rule_matches(rule: &CompiledResourceRule, req: &RequestInfo) -> bool {
    if !rule.any_verb && !rule.verbs.iter().any(|v| v.eq_ignore_ascii_case(&req.verb)) {
        return false;
    }
    if !rule.any_api_group && !rule.api_groups.iter().any(|g| g == &req.api_group) {
        return false;
    }
    if !rule.any_resource
        && !rule
            .resources
            .iter()
            .any(|pattern| resource_pattern_matches(pattern, &req.resource, &req.subresource))
    {
        return false;
    }
    if req.namespace.is_empty() {
        rule.cluster_scope
    } else {
        rule.any_namespace || rule.namespaces.iter().any(|ns| ns == &req.namespace)
    }
}

fn resource_pattern_matches(pattern: &str, resource: &str, subresource: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if subresource.is_empty() {
        return pattern == resource;
    }
    if let Some((pat_res, pat_sub)) = pattern.split_once('/') {
        let res_ok = pat_res == "*" || pat_res == resource;
        let sub_ok = pat_sub == "*" || pat_sub == subresource;
        res_ok && sub_ok
    } else {
        false
    }
}

fn non_resource_rule_matches(rule: &CompiledNonResourceRule, req: &RequestInfo) -> bool {
    if !rule.any_verb && !rule.verbs.iter().any(|v| v.eq_ignore_ascii_case(&req.verb)) {
        return false;
    }
    if rule.any_url {
        return true;
    }
    rule.urls
        .iter()
        .any(|pattern| non_resource_url_matches(pattern, &req.path))
}

/// Upstream Kubernetes APF non-resource URL matcher:
/// * `"*"` matches every path.
/// * Exact match (`pattern == path`).
/// * Prefix wildcard ending in `"*"` (e.g. `"/apis/*"` matches `"/apis/v1"` and
///   `"/apis/"`, `"/healthz*"` matches `"/healthz"` and `"/healthz/ping"`).
fn non_resource_url_matches(pattern: &str, path: &str) -> bool {
    if pattern == "*" || pattern == path {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return path.starts_with(prefix);
    }
    false
}

fn compute_distinguisher(mode: DistinguisherMode, req: &RequestInfo) -> String {
    match mode {
        DistinguisherMode::None => String::new(),
        DistinguisherMode::ByUser => req.user.clone(),
        DistinguisherMode::ByNamespace => req.namespace.clone(),
    }
}

fn clamp_non_negative_u32(val: i32) -> u32 {
    u32::try_from(val).unwrap_or(0)
}

fn clamp_percent(val: i32) -> u32 {
    clamp_non_negative_u32(val).min(100)
}

fn positive_usize(val: i32, default: usize) -> usize {
    if val <= 0 {
        default
    } else {
        usize::try_from(val).unwrap_or(default)
    }
}
