//! Compiled `FlowSchema` classifier, Kubernetes APF policy rule matching,
//! distinguisher computation, and `Dangling` / `ConcurrencyShared` status
//! condition evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::SystemTime;

use http::header::HeaderValue;
use rk_api_flowcontrol::{
    FlowSchema, FlowSchemaCondition, FlowSchemaStatus, NonResourcePolicyRule,
    PolicyRulesWithSubjects, PriorityLevelConfiguration, PriorityLevelConfigurationCondition,
    PriorityLevelConfigurationStatus, ResourcePolicyRule, Subject,
};
use rk_api_meta::Time;
use rk_client_api::SERVICE_ACCOUNT_USER_PREFIX;

use crate::bootstrap::{
    CONDITION_CONCURRENCY_SHARED, CONDITION_DANGLING, CONDITION_STATUS_FALSE,
    CONDITION_STATUS_TRUE, DISTINGUISHER_BY_NAMESPACE, DISTINGUISHER_BY_USER, FS_CATCH_ALL,
    FS_EXEMPT, LIMIT_RESPONSE_QUEUE, LIMIT_RESPONSE_REJECT, PL_CATCH_ALL, PL_EXEMPT,
    PRIORITY_LEVEL_TYPE_EXEMPT, REASON_FOUND, REASON_NOT_FOUND, REASON_REFERENCED,
    REASON_UNREFERENCED, flow_schema_uid, mandatory_catch_all_flow_schema,
    mandatory_catch_all_priority_level, mandatory_exempt_flow_schema,
    mandatory_exempt_priority_level, priority_level_uid,
};
use crate::hash::flow_hash;
use crate::request::{
    Classification, PrecomputedUidHeaders, RequestInfo, RequestInfoRef, precompute_header_value,
};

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
    uid_headers: Arc<PrecomputedUidHeaders>,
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
    fallback_uid_headers: Arc<PrecomputedUidHeaders>,
    fallback_distinguisher: DistinguisherMode,
    fallback_pl_index: usize,
    flow_schema_statuses: BTreeMap<String, FlowSchemaStatus>,
    priority_level_statuses: BTreeMap<String, PriorityLevelConfigurationStatus>,
    /// `metadata.uid` of the object each [`Self::flow_schema_statuses`] entry
    /// was computed for, so a deleted-and-recreated `FlowSchema` never
    /// inherits the old object's `lastTransitionTime`.
    flow_schema_status_uids: BTreeMap<String, String>,
    /// `metadata.uid` of the object each [`Self::priority_level_statuses`]
    /// entry was computed for (same purpose as `flow_schema_status_uids`).
    priority_level_status_uids: BTreeMap<String, String>,
}

/// Previous-snapshot condition statuses keyed by `(name, uid)`.
#[derive(Clone, Copy)]
struct PrevStatuses<'a> {
    fs: &'a BTreeMap<String, FlowSchemaStatus>,
    fs_uids: &'a BTreeMap<String, String>,
    pl: &'a BTreeMap<String, PriorityLevelConfigurationStatus>,
    pl_uids: &'a BTreeMap<String, String>,
}

impl<'a> PrevStatuses<'a> {
    /// Previous `FlowSchemaStatus` for `name`, only when it was computed for
    /// the SAME object `uid` (never across delete + recreate).
    fn flow_schema(self, name: &str, uid: &str) -> Option<&'a FlowSchemaStatus> {
        if self.fs_uids.get(name).map(String::as_str) == Some(uid) {
            self.fs.get(name)
        } else {
            None
        }
    }

    /// Previous `PriorityLevelConfigurationStatus` for `name`, only when it
    /// was computed for the SAME object `uid` (never across delete + recreate).
    fn priority_level(self, name: &str, uid: &str) -> Option<&'a PriorityLevelConfigurationStatus> {
        if self.pl_uids.get(name).map(String::as_str) == Some(uid) {
            self.pl.get(name)
        } else {
            None
        }
    }
}

impl CompiledClassifier {
    /// Compiles `FlowSchema` and `PriorityLevelConfiguration` objects into an
    /// immutable classifier sorted by `(matchingPrecedence, name)`, always
    /// synthesizing missing mandatory `exempt` and `catch-all` levels and
    /// schemas (matching upstream Kubernetes `apf_controller.go`), and computes
    /// `Dangling` and `ConcurrencyShared` status conditions.
    #[must_use]
    pub fn compile(
        flow_schemas: &[FlowSchema],
        priority_levels: &[PriorityLevelConfiguration],
    ) -> Self {
        Self::compile_at(flow_schemas, priority_levels, None, current_meta_time())
    }

    /// Compiles a new snapshot carrying forward previous `lastTransitionTime`
    /// when a condition's `status` is unchanged across reloads of the SAME
    /// object (matched by `(name, metadata.uid)`, so a deleted-and-recreated
    /// object with a new UID always gets a fresh `lastTransitionTime`).
    #[must_use]
    pub(crate) fn compile_with_prev(
        flow_schemas: &[FlowSchema],
        priority_levels: &[PriorityLevelConfiguration],
        prev: &Self,
    ) -> Self {
        Self::compile_at(
            flow_schemas,
            priority_levels,
            Some(PrevStatuses {
                fs: &prev.flow_schema_statuses,
                fs_uids: &prev.flow_schema_status_uids,
                pl: &prev.priority_level_statuses,
                pl_uids: &prev.priority_level_status_uids,
            }),
            current_meta_time(),
        )
    }

    fn compile_at(
        flow_schemas: &[FlowSchema],
        priority_levels: &[PriorityLevelConfiguration],
        prev: Option<PrevStatuses<'_>>,
        now: Time,
    ) -> Self {
        let mut pl_map: BTreeMap<String, &PriorityLevelConfiguration> = BTreeMap::new();
        for pl in priority_levels {
            if !pl.metadata.name.is_empty() {
                pl_map.insert(pl.metadata.name.clone(), pl);
            }
        }

        let mut compiled_pls = Vec::with_capacity(pl_map.len() + 2);
        let mut pl_indices: BTreeMap<String, usize> = BTreeMap::new();
        for (name, pl) in &pl_map {
            let idx = compiled_pls.len();
            compiled_pls.push(compile_priority_level(pl));
            pl_indices.insert(name.clone(), idx);
        }

        // Upstream `apf_controller.go:691-697`: always supply missing mandatory
        // `exempt` and `catch-all` PriorityLevelConfigurations.
        let exempt_pl_index = ensure_mandatory_priority_level(
            &mut compiled_pls,
            &mut pl_indices,
            PL_EXEMPT,
            mandatory_exempt_priority_level,
        );
        let fallback_pl_index = ensure_mandatory_priority_level(
            &mut compiled_pls,
            &mut pl_indices,
            PL_CATCH_ALL,
            mandatory_catch_all_priority_level,
        );

        let pl_uid_headers: Vec<Option<HeaderValue>> = compiled_pls
            .iter()
            .map(|pl| precompute_header_value(&pl.uid))
            .collect();

        let mut fs_map: BTreeMap<String, &FlowSchema> = BTreeMap::new();
        for fs in flow_schemas {
            if !fs.metadata.name.is_empty() {
                fs_map.insert(fs.metadata.name.clone(), fs);
            }
        }

        let bundle = compile_flow_schemas(
            &fs_map,
            &pl_map,
            &pl_indices,
            &pl_uid_headers,
            exempt_pl_index,
            fallback_pl_index,
            prev,
            now,
        );
        let priority_level_statuses =
            build_priority_level_statuses(&pl_map, &bundle.referenced_pls, prev, now);
        let flow_schema_status_uids = fs_map
            .iter()
            .map(|(name, fs)| (name.clone(), fs.metadata.uid.clone()))
            .collect();
        let priority_level_status_uids = pl_map
            .iter()
            .map(|(name, pl)| (name.clone(), pl.metadata.uid.clone()))
            .collect();

        Self {
            priority_levels: compiled_pls,
            flow_schemas: bundle.active_schemas,
            fallback_schema_name: Arc::from(FS_CATCH_ALL),
            // Total fallback always uses the catch-all priority level, even when
            // a configured catch-all schema targets a different level.
            fallback_uid_headers: Arc::new(PrecomputedUidHeaders::new(
                &bundle.fallback_schema_uid,
                fallback_pl_index,
                &pl_uid_headers,
            )),
            fallback_schema_uid: bundle.fallback_schema_uid,
            fallback_distinguisher: bundle.fallback_distinguisher,
            fallback_pl_index,
            flow_schema_statuses: bundle.flow_schema_statuses,
            priority_level_statuses,
            flow_schema_status_uids,
            priority_level_status_uids,
        }
    }

    /// Returns all compiled priority levels (including synthesized mandatory levels).
    #[inline]
    #[must_use]
    pub fn priority_levels(&self) -> &[CompiledPriorityLevel] {
        &self.priority_levels
    }

    /// Returns all active (non-dangling) compiled `FlowSchema`s in matching order
    /// `(matchingPrecedence, name)` (including synthesized mandatory schemas).
    #[inline]
    #[must_use]
    pub fn flow_schemas(&self) -> &[CompiledFlowSchema] {
        &self.flow_schemas
    }

    /// Returns computed `FlowSchemaStatus` (`Dangling` condition) per configured
    /// `FlowSchema` name.
    #[inline]
    #[must_use]
    pub fn flow_schema_statuses(&self) -> &BTreeMap<String, FlowSchemaStatus> {
        &self.flow_schema_statuses
    }

    /// Returns computed `PriorityLevelConfigurationStatus` (`ConcurrencyShared`
    /// condition) per configured priority level name.
    #[inline]
    #[must_use]
    pub fn priority_level_statuses(&self) -> &BTreeMap<String, PriorityLevelConfigurationStatus> {
        &self.priority_level_statuses
    }

    /// Returns the `metadata.uid` of the `FlowSchema` each
    /// [`Self::flow_schema_statuses`] entry was computed for.
    #[inline]
    #[must_use]
    pub fn flow_schema_status_uids(&self) -> &BTreeMap<String, String> {
        &self.flow_schema_status_uids
    }

    /// Returns the `metadata.uid` of the `PriorityLevelConfiguration` each
    /// [`Self::priority_level_statuses`] entry was computed for.
    #[inline]
    #[must_use]
    pub fn priority_level_status_uids(&self) -> &BTreeMap<String, String> {
        &self.priority_level_status_uids
    }

    /// Classifies `req` against active `FlowSchema`s in `(matchingPrecedence, name)`
    /// order, always falling back to `catch-all` if no schema matches.
    #[must_use]
    pub fn classify(&self, req: &RequestInfo) -> Classification {
        self.classify_ref(req.as_ref())
    }

    /// Zero-allocation borrowed counterpart of [`Self::classify`].
    #[must_use]
    pub fn classify_ref(&self, req: RequestInfoRef<'_>) -> Classification {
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
                        uid_headers: Arc::clone(&schema.uid_headers),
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
        let distinguisher = compute_distinguisher(self.fallback_distinguisher, req);
        let hash = flow_hash(&self.fallback_schema_uid, &distinguisher);
        Classification {
            flow_schema_name: Arc::clone(&self.fallback_schema_name),
            flow_schema_uid: Arc::clone(&self.fallback_schema_uid),
            priority_level_name: pl_name,
            priority_level_uid: pl_uid,
            distinguisher,
            flow_hash: hash,
            is_exempt,
            uid_headers: Arc::clone(&self.fallback_uid_headers),
        }
    }
}

fn current_meta_time() -> Time {
    Time::from_system_time(SystemTime::now()).truncate_to_seconds()
}

fn ensure_mandatory_priority_level(
    compiled_pls: &mut Vec<CompiledPriorityLevel>,
    pl_indices: &mut BTreeMap<String, usize>,
    name: &str,
    build: fn() -> PriorityLevelConfiguration,
) -> usize {
    if let Some(&idx) = pl_indices.get(name) {
        return idx;
    }
    let proto = build();
    let compiled = compile_priority_level(&proto);
    let idx = compiled_pls.len();
    compiled_pls.push(compiled);
    pl_indices.insert(name.to_owned(), idx);
    idx
}

struct CompiledFlowSchemasBundle {
    active_schemas: Vec<CompiledFlowSchema>,
    flow_schema_statuses: BTreeMap<String, FlowSchemaStatus>,
    referenced_pls: BTreeSet<String>,
    fallback_schema_uid: Arc<str>,
    fallback_distinguisher: DistinguisherMode,
}

#[allow(clippy::too_many_arguments)]
fn compile_flow_schemas(
    fs_map: &BTreeMap<String, &FlowSchema>,
    pl_map: &BTreeMap<String, &PriorityLevelConfiguration>,
    pl_indices: &BTreeMap<String, usize>,
    pl_uid_headers: &[Option<HeaderValue>],
    exempt_pl_index: usize,
    catch_all_pl_index: usize,
    prev: Option<PrevStatuses<'_>>,
    now: Time,
) -> CompiledFlowSchemasBundle {
    let mut referenced_pls: BTreeSet<String> = BTreeSet::new();
    let mut flow_schema_statuses: BTreeMap<String, FlowSchemaStatus> = BTreeMap::new();
    let mut active_schemas: Vec<CompiledFlowSchema> = Vec::with_capacity(fs_map.len() + 2);
    let mut have_exempt_fs = false;
    let mut have_catch_all_fs = false;
    let mut fallback_schema_uid: Option<Arc<str>> = None;
    let mut fallback_distinguisher = DistinguisherMode::ByUser;

    for (name, fs) in fs_map {
        let target_pl = fs.spec.priority_level_configuration.name.as_str();
        let exists = pl_map.contains_key(target_pl);

        let (desired_status, desired_reason, desired_message) = if exists {
            referenced_pls.insert(target_pl.to_owned());
            (
                CONDITION_STATUS_FALSE,
                REASON_FOUND,
                format!(
                    "This FlowSchema references the PriorityLevelConfiguration object named \"{target_pl}\" and it exists"
                ),
            )
        } else {
            (
                CONDITION_STATUS_TRUE,
                REASON_NOT_FOUND,
                format!(
                    "This FlowSchema references the PriorityLevelConfiguration object named \"{target_pl}\" but there is no such object"
                ),
            )
        };

        let status = merge_flow_schema_condition(
            &fs.status,
            prev.and_then(|p| p.flow_schema(name, &fs.metadata.uid)),
            desired_status,
            desired_reason,
            desired_message,
            now,
        );
        flow_schema_statuses.insert(name.clone(), status);

        if exists {
            if let Some(&pl_index) = pl_indices.get(target_pl) {
                let compiled = compile_flow_schema(fs, pl_index, pl_uid_headers);
                if name == FS_EXEMPT {
                    have_exempt_fs = true;
                }
                if name == FS_CATCH_ALL {
                    have_catch_all_fs = true;
                    fallback_schema_uid = Some(Arc::clone(&compiled.uid));
                    fallback_distinguisher = compiled.distinguisher;
                }
                active_schemas.push(compiled);
            }
        }
    }

    // Upstream `apf_controller.go:786-792`: always synthesize missing mandatory
    // `exempt` and `catch-all` FlowSchemas.
    if !have_exempt_fs {
        let proto = mandatory_exempt_flow_schema();
        active_schemas.push(compile_flow_schema(&proto, exempt_pl_index, pl_uid_headers));
    }

    // Upstream Kubernetes sorting order: `(matchingPrecedence, name)` ascending.
    active_schemas.sort_by(|a, b| {
        a.matching_precedence
            .cmp(&b.matching_precedence)
            .then_with(|| a.name.cmp(&b.name))
    });

    // Append synthesized mandatory `catch-all` AFTER sorting configured schemas
    // so it never shadows a configured schema with `matchingPrecedence >= 10000`.
    if !have_catch_all_fs {
        let proto = mandatory_catch_all_flow_schema();
        let compiled = compile_flow_schema(&proto, catch_all_pl_index, pl_uid_headers);
        fallback_schema_uid = Some(Arc::clone(&compiled.uid));
        fallback_distinguisher = compiled.distinguisher;
        active_schemas.push(compiled);
    }

    let fallback_schema_uid =
        fallback_schema_uid.unwrap_or_else(|| Arc::from(flow_schema_uid(FS_CATCH_ALL)));

    CompiledFlowSchemasBundle {
        active_schemas,
        flow_schema_statuses,
        referenced_pls,
        fallback_schema_uid,
        fallback_distinguisher,
    }
}

fn merge_flow_schema_condition(
    input_status: &FlowSchemaStatus,
    prev_status: Option<&FlowSchemaStatus>,
    desired_status: &str,
    desired_reason: &str,
    desired_message: String,
    now: Time,
) -> FlowSchemaStatus {
    let mut conditions = input_status.conditions.clone();
    let existing_pos = conditions
        .iter()
        .position(|c| c.type_ == CONDITION_DANGLING);

    let prev_cond =
        prev_status.and_then(|s| s.conditions.iter().find(|c| c.type_ == CONDITION_DANGLING));
    let prev_matching_time = prev_cond.and_then(|prev| {
        (prev.status == desired_status && !prev.last_transition_time.is_zero())
            .then_some(prev.last_transition_time)
    });

    if let Some(pos) = existing_pos {
        if let Some(cond) = conditions.get_mut(pos) {
            if cond.status == desired_status && !cond.last_transition_time.is_zero() {
                // Persisted status already matches `desired_status` with a real
                // transition timestamp: keep it so a fresh in-memory bootstrap
                // snapshot never rewrites stored statuses across a restart.
            } else if let Some(prev_time) = prev_matching_time {
                desired_status.clone_into(&mut cond.status);
                cond.last_transition_time = prev_time;
            } else {
                desired_status.clone_into(&mut cond.status);
                cond.last_transition_time = now;
            }
            desired_reason.clone_into(&mut cond.reason);
            cond.message = desired_message;
        }
    } else {
        conditions.push(FlowSchemaCondition {
            type_: CONDITION_DANGLING.to_owned(),
            status: desired_status.to_owned(),
            last_transition_time: prev_matching_time.unwrap_or(now),
            reason: desired_reason.to_owned(),
            message: desired_message,
        });
    }

    FlowSchemaStatus { conditions }
}

fn build_priority_level_statuses(
    pl_map: &BTreeMap<String, &PriorityLevelConfiguration>,
    referenced_pls: &BTreeSet<String>,
    prev: Option<PrevStatuses<'_>>,
    now: Time,
) -> BTreeMap<String, PriorityLevelConfigurationStatus> {
    let mut statuses = BTreeMap::new();
    for (name, pl) in pl_map {
        let (desired_status, desired_reason, desired_message) = if referenced_pls.contains(name) {
            (
                CONDITION_STATUS_TRUE,
                REASON_REFERENCED,
                format!(
                    "PriorityLevelConfiguration \"{name}\" is referenced by at least one FlowSchema"
                ),
            )
        } else {
            (
                CONDITION_STATUS_FALSE,
                REASON_UNREFERENCED,
                format!(
                    "PriorityLevelConfiguration \"{name}\" is not referenced by any FlowSchema"
                ),
            )
        };

        let status = merge_priority_level_condition(
            &pl.status,
            prev.and_then(|p| p.priority_level(name, &pl.metadata.uid)),
            desired_status,
            desired_reason,
            desired_message,
            now,
        );
        statuses.insert(name.clone(), status);
    }
    statuses
}

fn merge_priority_level_condition(
    input_status: &PriorityLevelConfigurationStatus,
    prev_status: Option<&PriorityLevelConfigurationStatus>,
    desired_status: &str,
    desired_reason: &str,
    desired_message: String,
    now: Time,
) -> PriorityLevelConfigurationStatus {
    let mut conditions = input_status.conditions.clone();
    let existing_pos = conditions
        .iter()
        .position(|c| c.type_ == CONDITION_CONCURRENCY_SHARED);

    let prev_cond = prev_status.and_then(|s| {
        s.conditions
            .iter()
            .find(|c| c.type_ == CONDITION_CONCURRENCY_SHARED)
    });
    let prev_matching_time = prev_cond.and_then(|prev| {
        (prev.status == desired_status && !prev.last_transition_time.is_zero())
            .then_some(prev.last_transition_time)
    });

    if let Some(pos) = existing_pos {
        if let Some(cond) = conditions.get_mut(pos) {
            if cond.status == desired_status && !cond.last_transition_time.is_zero() {
                // Persisted status already matches `desired_status` with a real
                // transition timestamp: keep it so a fresh in-memory bootstrap
                // snapshot never rewrites stored statuses across a restart.
            } else if let Some(prev_time) = prev_matching_time {
                desired_status.clone_into(&mut cond.status);
                cond.last_transition_time = prev_time;
            } else {
                desired_status.clone_into(&mut cond.status);
                cond.last_transition_time = now;
            }
            desired_reason.clone_into(&mut cond.reason);
            cond.message = desired_message;
        }
    } else {
        conditions.push(PriorityLevelConfigurationCondition {
            type_: CONDITION_CONCURRENCY_SHARED.to_owned(),
            status: desired_status.to_owned(),
            last_transition_time: prev_matching_time.unwrap_or(now),
            reason: desired_reason.to_owned(),
            message: desired_message,
        });
    }

    PriorityLevelConfigurationStatus { conditions }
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

fn compile_flow_schema(
    fs: &FlowSchema,
    priority_level_index: usize,
    pl_uid_headers: &[Option<HeaderValue>],
) -> CompiledFlowSchema {
    let name: Arc<str> = Arc::from(fs.metadata.name.as_str());
    let uid: Arc<str> = if fs.metadata.uid.is_empty() {
        Arc::from(flow_schema_uid(&fs.metadata.name))
    } else {
        Arc::from(fs.metadata.uid.as_str())
    };
    let uid_headers = Arc::new(PrecomputedUidHeaders::new(
        &uid,
        priority_level_index,
        pl_uid_headers,
    ));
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
        uid_headers,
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
    let any_verb = is_singleton_wildcard(&verbs);
    let api_groups = rule.api_groups.clone().unwrap_or_default();
    let any_api_group = is_singleton_wildcard(&api_groups);
    let resources = rule.resources.clone().unwrap_or_default();
    let any_resource = is_singleton_wildcard(&resources);
    let namespaces = rule.namespaces.clone().unwrap_or_default();
    let any_namespace = is_singleton_wildcard(&namespaces);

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
    let any_verb = is_singleton_wildcard(&verbs);
    let urls = rule.non_resource_urls.clone().unwrap_or_default();
    let any_url = urls.iter().any(|u| u == "*");

    CompiledNonResourceRule {
        verbs,
        any_verb,
        urls,
        any_url,
    }
}

/// Upstream `rule.go:containsString`: wildcard `"*"` applies when it is the
/// sole element (enforced by API validation).
#[inline]
fn is_singleton_wildcard(list: &[String]) -> bool {
    list.len() == 1 && list.first().is_some_and(|v| v == "*")
}

fn schema_matches(schema: &CompiledFlowSchema, req: RequestInfoRef<'_>) -> bool {
    schema
        .rules
        .iter()
        .any(|rule| policy_rule_matches(rule, req))
}

fn policy_rule_matches(rule: &CompiledPolicyRule, req: RequestInfoRef<'_>) -> bool {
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

/// Upstream `rule.go:matchesSubject`.
fn subject_matches(subject: &CompiledSubject, req: RequestInfoRef<'_>) -> bool {
    match subject {
        CompiledSubject::User(name) => name == "*" || name == req.user,
        CompiledSubject::Group(group) => group == "*" || req.groups.iter().any(|g| g == group),
        CompiledSubject::ServiceAccount { namespace, name } => {
            if name == "*" {
                service_account_matches_namespace(namespace, req.user)
            } else {
                service_account_matches_username(namespace, name, req.user)
            }
        }
    }
}

/// Upstream `rule.go:serviceAccountMatchesNamespace`: checks exact
/// `system:serviceaccount:<namespace>:` prefix (no `namespace == "*"` wildcard).
fn service_account_matches_namespace(namespace: &str, username: &str) -> bool {
    let Some(rest) = username.strip_prefix(SERVICE_ACCOUNT_USER_PREFIX) else {
        return false;
    };
    let Some(after_ns) = rest.strip_prefix(namespace) else {
        return false;
    };
    after_ns.starts_with(':')
}

/// Upstream `serviceaccount.MatchesUsername`: exact match against
/// `system:serviceaccount:<namespace>:<name>`.
fn service_account_matches_username(namespace: &str, name: &str, username: &str) -> bool {
    let Some(rest) = username.strip_prefix(SERVICE_ACCOUNT_USER_PREFIX) else {
        return false;
    };
    let Some(after_ns) = rest.strip_prefix(namespace) else {
        return false;
    };
    let Some(after_sep) = after_ns.strip_prefix(':') else {
        return false;
    };
    after_sep == name
}

/// Upstream `rule.go:matchesResourcePolicyRule`.
fn resource_rule_matches(rule: &CompiledResourceRule, req: RequestInfoRef<'_>) -> bool {
    if !rule.any_verb && !rule.verbs.iter().any(|v| v == req.verb) {
        return false;
    }
    if !rule.any_api_group && !rule.api_groups.iter().any(|g| g == req.api_group) {
        return false;
    }
    if !rule.any_resource
        && !rule
            .resources
            .iter()
            .any(|pattern| resource_pattern_matches(pattern, req.resource, req.subresource))
    {
        return false;
    }
    if req.namespace.is_empty() {
        rule.cluster_scope
    } else {
        rule.any_namespace || rule.namespaces.iter().any(|ns| ns == req.namespace)
    }
}

/// Upstream `rule.go:matchPolicyRuleResource` (`rsJoin` + `containsString`):
/// exact match on `resource` (when `subresource` is empty) or
/// `"{resource}/{subresource}"` (when non-empty). Wildcard `"*"` is handled at
/// the rule-list level (`any_resource`).
fn resource_pattern_matches(pattern: &str, resource: &str, subresource: &str) -> bool {
    if subresource.is_empty() {
        return pattern == resource;
    }
    let Some(after_res) = pattern.strip_prefix(resource) else {
        return false;
    };
    let Some(after_slash) = after_res.strip_prefix('/') else {
        return false;
    };
    after_slash == subresource
}

fn non_resource_rule_matches(rule: &CompiledNonResourceRule, req: RequestInfoRef<'_>) -> bool {
    if !rule.any_verb && !rule.verbs.iter().any(|v| v == req.verb) {
        return false;
    }
    if rule.any_url {
        return true;
    }
    rule.urls
        .iter()
        .any(|pattern| non_resource_url_matches(pattern, req.path))
}

/// Upstream `rule.go:matchPolicyRuleNonResourceURL`:
/// * `"*"` matches every path.
/// * Exact match (`pattern == path`).
/// * Otherwise strip trailing `"*"`, ensure a trailing `"/"` path-component
///   boundary, and check prefix match (`"/readyz"` matches `"/readyz"` and
///   `"/readyz/ping"`, NOT `"/readyzfoo"`; `"/apis/*"` matches `"/apis/v1"`
///   and `"/apis/"`, NOT `"/apis2"`).
fn non_resource_url_matches(pattern: &str, path: &str) -> bool {
    if pattern == "*" || pattern == path {
        return true;
    }
    if pattern.is_empty() {
        return false;
    }
    let prefix = pattern.strip_suffix('*').unwrap_or(pattern);
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path.strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
    }
}

fn compute_distinguisher(mode: DistinguisherMode, req: RequestInfoRef<'_>) -> String {
    match mode {
        DistinguisherMode::None => String::new(),
        DistinguisherMode::ByUser => req.user.to_owned(),
        DistinguisherMode::ByNamespace => req.namespace.to_owned(),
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
