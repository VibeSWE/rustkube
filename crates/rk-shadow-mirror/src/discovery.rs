//! Dynamic Kubernetes API discovery (`/api`, `/api/<v>`, `/apis`,
//! `/apis/<group>/<version>`), preferred-version deduplication, and GVR
//! filtering.

use std::collections::{BTreeMap, BTreeSet};

use rk_client_api::{ClientError, GroupVersionResource};
use serde_json::Value;

use crate::error::MirrorError;
use crate::source::ReadOnlySource;
use crate::target::TargetClient;

/// Canonical GVR for `apiextensions.k8s.io/v1` `customresourcedefinitions`.
#[must_use]
pub fn crd_gvr() -> GroupVersionResource {
    GroupVersionResource::new(rk_crd::GROUP, "v1", "customresourcedefinitions")
}

/// Canonical GVR for core `v1` `namespaces`.
#[must_use]
pub fn namespace_gvr() -> GroupVersionResource {
    GroupVersionResource::core_v1("namespaces")
}

/// Default excluded GVRs (strictly exact `(group, resource)` pairs — never
/// whole API groups, R20 P0-8).
///
/// * `metrics.k8s.io/v1beta1/nodes`, `metrics.k8s.io/v1beta1/pods`: ephemeral
///   non-stored metrics endpoints (custom stored plurals in `metrics.k8s.io`
///   are NOT excluded).
/// * `events.k8s.io/v1/events`: aliases core `v1/events` storage in
///   Kubernetes/RustKube, so excluding it prevents duplicate event replay
///   thrash while `v1/events` remains mirrored (or can itself be excluded via
///   `--exclude-gvr`). Custom stored plurals in `events.k8s.io` are NOT
///   excluded.
/// * `v1/componentstatuses`: deprecated virtual non-watchable endpoint.
/// * `v1/bindings`: virtual create-only subresource alias.
pub const DEFAULT_EXCLUDED_PATTERNS: &[&str] = &[
    "metrics.k8s.io/v1beta1/nodes",
    "metrics.k8s.io/v1beta1/pods",
    "events.k8s.io/v1/events",
    "v1/componentstatuses",
    "v1/bindings",
];

/// Metadata for one discovered mirrorable Kubernetes resource collection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredResource {
    /// Group, version, and plural resource name.
    pub gvr: GroupVersionResource,
    /// Kind name (e.g. `"ConfigMap"`, `"Certificate"`).
    pub kind: String,
    /// Whether objects live in a namespace (`true`) or cluster scope (`false`).
    pub namespaced: bool,
    /// Whether `<resource>/status` is served with `update` support.
    pub has_status: bool,
    /// Whether `<resource>/finalize` is served (e.g. `namespaces/finalize`).
    pub has_finalize: bool,
}

impl DiscoveredResource {
    /// `true` when this resource is `apiextensions.k8s.io/v1/customresourcedefinitions`.
    #[must_use]
    pub fn is_crd(&self) -> bool {
        self.gvr.group == rk_crd::GROUP
            && self.gvr.version == "v1"
            && self.gvr.resource == "customresourcedefinitions"
    }

    /// `true` when this resource is `batch/<version>/jobs` (kind `Job`):
    /// mirrored Jobs are replayed with `spec.manualSelector: true` (see
    /// [`crate::prepare_for_create`]).
    #[must_use]
    pub fn is_batch_job(&self) -> bool {
        self.gvr.group == "batch"
            && self.gvr.resource == "jobs"
            && (self.kind.is_empty() || self.kind == "Job")
    }

    /// `true` when this resource is core `v1/namespaces`.
    #[must_use]
    pub fn is_namespace(&self) -> bool {
        self.gvr.group.is_empty() && self.gvr.version == "v1" && self.gvr.resource == "namespaces"
    }
}

/// One `/apis/<group>/<version>` discovery document that could not be
/// fetched for a non-excluded group/version (P1-2): never silently dropped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveryFailure {
    /// `<group>/<version>` that failed.
    pub group_version: String,
    /// Diagnostic error message.
    pub reason: String,
}

/// `(group, resource)` identity of a mirrored collection — the single key
/// used for watchers so at most ONE writer exists per collection regardless
/// of version (P1-4).
pub type GroupResource = (String, String);

/// Result of running full cluster discovery on a Kubernetes API server.
#[derive(Clone, Debug, Default)]
pub struct DiscoverySnapshot {
    /// `apiextensions.k8s.io/v1/customresourcedefinitions` when served.
    pub crds: Option<DiscoveredResource>,
    /// `v1/namespaces` when served.
    pub namespaces: Option<DiscoveredResource>,
    /// All remaining mirrorable resources (cluster-scoped and namespaced,
    /// built-ins and custom resources), deduplicated by `(group, resource)`
    /// preferring each group's `preferredVersion` (custom resources are then
    /// re-pinned to their CRD's storage version by
    /// [`DiscoverySnapshot::apply_crd_version_policy`]).
    pub resources: Vec<DiscoveredResource>,
    /// Non-excluded group/versions whose discovery document failed.
    pub failures: Vec<DiscoveryFailure>,
}

impl DiscoverySnapshot {
    /// All discovered resources in phased order: CRDs, Namespaces, then the rest.
    #[must_use]
    pub fn all_phased(&self) -> Vec<DiscoveredResource> {
        let mut out = Vec::with_capacity(
            self.resources.len()
                + usize::from(self.crds.is_some())
                + usize::from(self.namespaces.is_some()),
        );
        if let Some(crd) = self.crds.as_ref() {
            out.push(crd.clone());
        }
        if let Some(ns) = self.namespaces.as_ref() {
            out.push(ns.clone());
        }
        out.extend(self.resources.iter().cloned());
        out
    }

    /// Re-pins every custom resource collection to the version selected by
    /// [`resource_from_crd_json`] (storage version when served), the ONE
    /// version policy used by bootstrap, live CRD events, 410 recovery, and
    /// the verifier (P1-4).
    pub fn apply_crd_version_policy(&mut self, crds: &[Value], filter: &DiscoveryFilter) {
        let mut by_gr: BTreeMap<GroupResource, (DiscoveredResource, bool)> = BTreeMap::new();
        for crd in crds {
            if let Some(res) = resource_from_crd_json(crd) {
                let excluded =
                    filter.is_excluded(&res.gvr) || filter.crd_excluded_gvr(crd).is_some();
                by_gr.insert(group_resource(&res), (res, excluded));
            }
        }
        let mut out = Vec::with_capacity(self.resources.len());
        for res in self.resources.drain(..) {
            match by_gr.get(&group_resource(&res)) {
                Some((_pinned, true)) => {}
                Some((pinned, false)) => out.push(pinned.clone()),
                None => out.push(res),
            }
        }
        out.sort_by(|a, b| {
            a.namespaced
                .cmp(&b.namespaced)
                .then_with(|| a.gvr.cmp(&b.gvr))
        });
        self.resources = out;
    }

    /// `(group, kind)` -> resource index used to resolve `ownerReferences`.
    #[must_use]
    pub fn kind_index(&self) -> BTreeMap<(String, String), DiscoveredResource> {
        self.all_phased()
            .into_iter()
            .filter(|r| !r.kind.is_empty())
            .map(|r| ((r.gvr.group.clone(), r.kind.clone()), r))
            .collect()
    }

    /// Set of served `(group, version, resource)` keys across all phases.
    #[must_use]
    pub fn gvr_set(&self) -> BTreeSet<GroupVersionResource> {
        self.all_phased().into_iter().map(|r| r.gvr).collect()
    }
}

/// One parsed `--exclude-gvr` / `--include-gvr` pattern (R18 P0-3, R19 F4/F6).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Rule {
    /// Every resource of a named API group (`apps`, `apps/v1`).
    Group(String),
    /// One resource of one group (`""` is the core group): `v1/secrets`,
    /// `apps/v1/deployments`.
    Resource(String, String),
    /// Two-part named-group pattern `<group>/<second>` where `<second>` is not
    /// a standard `vN...` version (e.g. `example.io/stable` or
    /// `apps/deployments`). Resolved against live discovery before any write;
    /// until resolved, matches EITHER version `second` OR resource `second` in
    /// `group`, and is treated conservatively as storing and possibly namespaced.
    TwoPart(String, String),
    /// A single segment: the named group `x`, or the core resource `x`.
    Bare(String),
}

impl Rule {
    /// Parses a normalized pattern; `None` for an empty one.
    fn parse(pattern: &str) -> Option<Self> {
        let parts: Vec<&str> = pattern.split('/').filter(|p| !p.is_empty()).collect();
        match parts.as_slice() {
            [one] => Some(Self::Bare((*one).to_owned())),
            // `v1/secrets`: a core resource.
            [version, resource] if is_api_version(version) => {
                Some(Self::Resource(String::new(), (*resource).to_owned()))
            }
            // `apps/v1`: the whole group (a version is never a boundary).
            [group, version] if is_api_version(version) => Some(Self::Group((*group).to_owned())),
            // `<group>/<second>`: could be a non-`vN` CRD version (`example.io/stable`)
            // or a resource plural (`apps/deployments`). Resolved against discovery.
            [group, second] => Some(Self::TwoPart((*group).to_owned(), (*second).to_owned())),
            [group, _version, resource] => {
                Some(Self::Resource((*group).to_owned(), (*resource).to_owned()))
            }
            _ => None,
        }
    }

    fn matches(&self, gvr: &GroupVersionResource) -> bool {
        match self {
            Self::Group(group) => !gvr.group.is_empty() && gvr.group == *group,
            Self::Resource(group, resource) => gvr.group == *group && gvr.resource == *resource,
            Self::TwoPart(group, second) => {
                !gvr.group.is_empty()
                    && gvr.group == *group
                    && (gvr.version == *second || gvr.resource == *second)
            }
            Self::Bare(name) => {
                if gvr.group.is_empty() {
                    gvr.resource == *name
                } else {
                    gvr.group == *name
                }
            }
        }
    }

    /// `true` when the rule can reach into named group `group`.
    fn touches_group(&self, group: &str) -> bool {
        match self {
            Self::Group(g) | Self::Resource(g, _) | Self::TwoPart(g, _) | Self::Bare(g) => {
                g == group
            }
        }
    }

    /// The API groups (`""`: core) whose collections this rule can select.
    fn groups(&self) -> Vec<&str> {
        match self {
            Self::Group(g) | Self::Resource(g, _) | Self::TwoPart(g, _) => vec![g.as_str()],
            Self::Bare(name) => vec!["", name.as_str()],
        }
    }

    /// `true` when every GVR matched by `other` is also matched by `self`
    /// (used to drop exclusions completely superseded by a later broader
    /// inclusion under last-rule-wins, R21 P1-6).
    fn subsumes(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bare(a), Self::Bare(b))
            | (Self::Group(a), Self::Group(b) | Self::TwoPart(b, _)) => a == b,
            (Self::Bare(a), Self::Group(g) | Self::TwoPart(g, _))
            | (Self::Group(a), Self::Resource(g, _)) => !g.is_empty() && a == g,
            (Self::Bare(a), Self::Resource(g, r)) => {
                if g.is_empty() {
                    a == r
                } else {
                    a == g
                }
            }
            (Self::TwoPart(ag, as_), Self::TwoPart(bg, bs) | Self::Resource(bg, bs))
            | (Self::Resource(ag, as_), Self::Resource(bg, bs)) => ag == bg && as_ == bs,
            _ => false,
        }
    }

    /// `true` ONLY for explicit `(group, resource)` rules naming known
    /// non-storing virtual endpoints ([`NON_STORING_RESOURCES`], R19 F6).
    /// Expandable group/two-part/bare rules (e.g. `metrics.k8s.io`,
    /// `events.k8s.io`) are NEVER exempted as non-storing when specified
    /// explicitly by the operator, because stored custom plurals can exist in
    /// any group and `events.k8s.io/v1/events` shares core Event storage.
    fn is_non_storing(&self) -> bool {
        match self {
            Self::Resource(g, r) => NON_STORING_RESOURCES
                .iter()
                .any(|(group, resource)| group == g && resource == r),
            Self::Group(_) | Self::TwoPart(..) | Self::Bare(_) => false,
        }
    }

    /// `true` ONLY when this rule names an explicit built-in cluster-scoped
    /// `(group, resource)` pair ([`CLUSTER_SCOPED_RESOURCES`], R19 F6).
    /// Expandable group, two-part, bare, and unknown resource rules — as well
    /// as namespaced resources in mixed groups like
    /// `certificates.k8s.io/v1/podcertificaterequests` and
    /// `scheduling.k8s.io/v1beta1/podgroups` — return `false` so their
    /// Namespace is protected from deletion.
    fn is_cluster_scoped_only(&self) -> bool {
        match self {
            Self::Resource(g, r) => CLUSTER_SCOPED_RESOURCES
                .iter()
                .any(|(group, resource)| group == g && resource == r),
            Self::Group(_) | Self::TwoPart(..) | Self::Bare(_) => false,
        }
    }
}

impl core::fmt::Display for Rule {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Group(g) | Self::Bare(g) => f.write_str(g),
            Self::Resource(g, r) if g.is_empty() => write!(f, "v1/{r}"),
            Self::Resource(g, r) | Self::TwoPart(g, r) => write!(f, "{g}/{r}"),
        }
    }
}

/// Known virtual / non-storing `(group, resource)` endpoints (R19 F6).
/// Never whole groups: custom stored plurals in `metrics.k8s.io` or
/// `events.k8s.io` are NOT exempted.
const NON_STORING_RESOURCES: &[(&str, &str)] = &[
    ("metrics.k8s.io", "nodes"),
    ("metrics.k8s.io", "pods"),
    ("", "componentstatuses"),
    ("", "bindings"),
];

/// `true` when `gvr` is one of the known virtual non-storing `(group, resource)`
/// endpoints (never whole-group).
#[must_use]
pub(crate) fn is_non_storing_gvr(gvr: &GroupVersionResource) -> bool {
    NON_STORING_RESOURCES
        .iter()
        .any(|(group, resource)| *group == gvr.group && *resource == gvr.resource)
}

/// Explicit built-in cluster-scoped `(group, resource)` pairs (R19 F6).
///
/// Whole-group exemptions are deliberately forbidden: groups such as
/// `certificates.k8s.io` (`podcertificaterequests`) and `scheduling.k8s.io`
/// (`podgroups`, `workloads`, `compositepodgroups`) serve namespaced
/// resources, and custom namespaced CRDs may be registered in any group.
const CLUSTER_SCOPED_RESOURCES: &[(&str, &str)] = &[
    ("", "nodes"),
    ("", "namespaces"),
    ("", "persistentvolumes"),
    ("apiextensions.k8s.io", "customresourcedefinitions"),
    ("apiregistration.k8s.io", "apiservices"),
    (
        "admissionregistration.k8s.io",
        "mutatingwebhookconfigurations",
    ),
    (
        "admissionregistration.k8s.io",
        "validatingwebhookconfigurations",
    ),
    (
        "admissionregistration.k8s.io",
        "validatingadmissionpolicies",
    ),
    (
        "admissionregistration.k8s.io",
        "validatingadmissionpolicybindings",
    ),
    ("certificates.k8s.io", "certificatesigningrequests"),
    ("certificates.k8s.io", "clustertrustbundles"),
    ("flowcontrol.apiserver.k8s.io", "flowschemas"),
    (
        "flowcontrol.apiserver.k8s.io",
        "prioritylevelconfigurations",
    ),
    ("node.k8s.io", "runtimeclasses"),
    ("scheduling.k8s.io", "priorityclasses"),
    ("rbac.authorization.k8s.io", "clusterroles"),
    ("rbac.authorization.k8s.io", "clusterrolebindings"),
    ("storage.k8s.io", "storageclasses"),
    ("storage.k8s.io", "volumeattachments"),
    ("storage.k8s.io", "csidrivers"),
    ("storage.k8s.io", "csinodes"),
    ("storage.k8s.io", "volumeattributesclasses"),
    ("networking.k8s.io", "ingressclasses"),
    ("networking.k8s.io", "servicecidrs"),
    ("networking.k8s.io", "ipaddresses"),
    ("resource.k8s.io", "deviceclasses"),
    ("resource.k8s.io", "resourceslices"),
];

fn core_events_gvr() -> GroupVersionResource {
    GroupVersionResource::core_v1("events")
}

fn named_events_gvr() -> GroupVersionResource {
    GroupVersionResource::new("events.k8s.io", "v1", "events")
}

/// `true` when `gvr` addresses the shared core Event storage (`v1/events` or
/// `events.k8s.io/*/events`).
pub(crate) fn is_event_alias_gvr(gvr: &GroupVersionResource) -> bool {
    (gvr.group.is_empty() && gvr.resource == "events")
        || (gvr.group == "events.k8s.io" && gvr.resource == "events")
}

/// Per-group discovered `(served_versions, served_resources)` catalog used to
/// resolve two-part `<group>/<second>` filter rules (R19 F4).
pub type GroupCatalog = BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>;

/// `v1`, `v2beta1`, `v1alpha3`, ...
fn is_api_version(text: &str) -> bool {
    let Some(rest) = text.strip_prefix('v') else {
        return false;
    };
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    if digits == 0 {
        return false;
    }
    let tail = rest.get(digits..).unwrap_or_default();
    if tail.is_empty() {
        return true;
    }
    let stage = tail
        .strip_prefix("alpha")
        .or_else(|| tail.strip_prefix("beta"));
    stage.is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum RuleAction {
    Exclude,
    Include,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OrderedRule {
    action: RuleAction,
    rule: Rule,
}

/// Configurable GVR exclusion/inclusion filter — the ONE definition of
/// "excluded" used by discovery, the write gate and the cascade guard.
///
/// # A rule never ends at a version (R18 P0-3)
///
/// Every served version of a resource reads and writes the SAME stored
/// objects (a CRD serving `v1beta1` and storing `v1`; `autoscaling/v1` and
/// `autoscaling/v2` HorizontalPodAutoscalers). Excluding one version while
/// mirroring another would therefore let the mirror overwrite or prune the
/// "excluded" objects through the other version. So patterns are matched on
/// `(group, resource)` only:
///
/// * `<group>/<version>/<resource>`, `<group>/<resource>` and, for the core
///   group, `<version>/<resource>` or `<resource>` select that resource in
///   EVERY version;
/// * `<group>` and `<group>/<version>` select EVERY resource of the group in
///   every version.
///
/// Explicit `--exclude-gvr` and `--include-gvr` rules preserve command-line
/// order across two-part canonicalization (R20 P0-6): the last matching
/// explicit rule wins, and explicit rules override default exclusions.
#[derive(Clone, Debug)]
pub struct DiscoveryFilter {
    /// Built-in discovery deduplication / virtual defaults
    /// ([`DEFAULT_EXCLUDED_PATTERNS`]). Strictly exact `(group, resource)`
    /// pairs (never whole groups, R20 P0-8) so default Event deduplication
    /// (`events.k8s.io/v1/events`) never counts as explicit storage protection
    /// and never exempts stored custom plurals from cascade protection.
    default_excludes: BTreeSet<Rule>,
    /// Immutable raw operator `--exclude-gvr` and `--include-gvr` rules in
    /// command-line order, preserved across catalog resolutions so late CRDs
    /// re-evaluate previously resolved two-part rules and detect newly
    /// introduced ambiguity (R21 P0-4).
    raw_rules: Vec<OrderedRule>,
    /// Active resolved `--exclude-gvr` and `--include-gvr` rules in
    /// command-line order derived from [`Self::raw_rules`] (R20 P0-6).
    rules: Vec<OrderedRule>,
    /// Last successfully resolved per-group catalog so invalidating a single
    /// group (R22 P0-3) leaves unrelated resolved groups intact.
    last_catalog: GroupCatalog,
}

impl Default for DiscoveryFilter {
    fn default() -> Self {
        let default_excludes = DEFAULT_EXCLUDED_PATTERNS
            .iter()
            .filter_map(|s| Rule::parse(s))
            .collect();
        Self {
            default_excludes,
            raw_rules: Vec::new(),
            rules: Vec::new(),
            last_catalog: GroupCatalog::new(),
        }
    }
}

impl DiscoveryFilter {
    /// Creates an empty filter with no default excludes.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            default_excludes: BTreeSet::new(),
            raw_rules: Vec::new(),
            rules: Vec::new(),
            last_catalog: GroupCatalog::new(),
        }
    }

    /// Collapses exact duplicate `Rule` entries in [`Self::rules`], keeping
    /// only the LAST occurrence of each identical canonical rule while
    /// preserving the relative command-line order of distinct rules (R20 P0-6).
    fn collapse_duplicate_rules(&mut self) {
        let mut seen: BTreeSet<Rule> = BTreeSet::new();
        let mut deduped: Vec<OrderedRule> = Vec::with_capacity(self.rules.len());
        for entry in self.rules.iter().rev() {
            if seen.insert(entry.rule.clone()) {
                deduped.push(entry.clone());
            }
        }
        deduped.reverse();
        self.rules = deduped;
    }

    /// Effective explicit exclusion rules after applying exact last-rule-wins
    /// ordering: any earlier `Exclude` completely subsumed by a later `Include`
    /// is omitted, and a `Bare(name)` rule whose core or group half is
    /// superseded yields only its remaining active half (R21 P1-6).
    fn effective_excludes(&self) -> Vec<Rule> {
        let mut out = Vec::new();
        for (idx, entry) in self.rules.iter().enumerate() {
            if entry.action != RuleAction::Exclude {
                continue;
            }
            let tail = self.rules.get(idx + 1..).unwrap_or_default();
            let covered = |candidate: &Rule| {
                tail.iter().any(|later| {
                    later.action == RuleAction::Include && later.rule.subsumes(candidate)
                })
            };
            if covered(&entry.rule) {
                continue;
            }
            if let Rule::Bare(name) = &entry.rule {
                let core_half = Rule::Resource(String::new(), name.clone());
                let group_half = Rule::Group(name.clone());
                match (covered(&core_half), covered(&group_half)) {
                    (true, true) => {}
                    (false, true) => out.push(core_half),
                    (true, false) => out.push(group_half),
                    (false, false) => out.push(entry.rule.clone()),
                }
            } else {
                out.push(entry.rule.clone());
            }
        }
        out
    }

    fn last_explicit_action(&self, gvr: &GroupVersionResource) -> Option<RuleAction> {
        self.rules
            .iter()
            .rev()
            .find(|entry| entry.rule.matches(gvr))
            .map(|entry| entry.action)
    }

    /// Adds an explicit exclusion pattern (`<group>`, `<group>/<version>`,
    /// `<group>/<version>/<resource>`, `<group>/<resource>`, or
    /// `<version>/<resource>` / `<resource>` for core); see the type docs
    /// for why the version part never narrows it.
    pub fn exclude(&mut self, pattern: impl Into<String>) {
        if let Some(rule) = Rule::parse(&normalize_pattern(&pattern.into())) {
            let ordered = OrderedRule {
                action: RuleAction::Exclude,
                rule,
            };
            self.raw_rules.push(ordered.clone());
            self.rules.push(ordered);
            self.collapse_duplicate_rules();
        }
    }

    /// Explicitly includes a pattern (overriding any default or earlier exclude).
    pub fn include(&mut self, pattern: impl Into<String>) {
        if let Some(rule) = Rule::parse(&normalize_pattern(&pattern.into())) {
            self.default_excludes.remove(&rule);
            let ordered = OrderedRule {
                action: RuleAction::Include,
                rule,
            };
            self.raw_rules.push(ordered.clone());
            self.rules.push(ordered);
            self.collapse_duplicate_rules();
        }
    }

    /// Reverts active resolved rules back to [`Self::raw_rules`] so any group
    /// with a raw two-part rule fails closed as unresolved (R21 P0-4).
    pub(crate) fn unresolve_two_part_rules(&mut self) {
        self.last_catalog.clear();
        self.rules.clone_from(&self.raw_rules);
        self.collapse_duplicate_rules();
    }

    /// Reverts ONLY the named API group `group` back to its raw unresolved
    /// two-part rules while preserving already-resolved unrelated groups
    /// (R22 P0-3).
    pub(crate) fn unresolve_two_part_rules_for_group(&mut self, group: &str) {
        if group.is_empty() {
            return;
        }
        let _ = self.last_catalog.remove(group);
        let mut rebuilt = Vec::with_capacity(self.raw_rules.len());
        for entry in &self.raw_rules {
            let rule = match &entry.rule {
                Rule::TwoPart(g, _) if g == group => entry.rule.clone(),
                other => {
                    resolve_one_rule(other, &self.last_catalog).unwrap_or_else(|_| other.clone())
                }
            };
            rebuilt.push(OrderedRule {
                action: entry.action,
                rule,
            });
        }
        self.rules = rebuilt;
        self.collapse_duplicate_rules();
    }

    /// `true` when any raw explicit rule is a two-part rule targeting `group`
    /// (R22 P0-3 / P1-11).
    #[must_use]
    pub fn has_two_part_rule_for_group(&self, group: &str) -> bool {
        !group.is_empty()
            && self
                .raw_rules
                .iter()
                .any(|entry| matches!(&entry.rule, Rule::TwoPart(g, _) if g == group))
    }

    fn explicitly_excludes_core_events(&self) -> bool {
        self.last_explicit_action(&core_events_gvr()) == Some(RuleAction::Exclude)
    }

    fn explicitly_excludes_named_events(&self) -> bool {
        self.last_explicit_action(&named_events_gvr()) == Some(RuleAction::Exclude)
    }

    fn explicitly_includes_core_events(&self) -> bool {
        self.last_explicit_action(&core_events_gvr()) == Some(RuleAction::Include)
    }

    fn explicitly_includes_named_events(&self) -> bool {
        self.last_explicit_action(&named_events_gvr()) == Some(RuleAction::Include)
    }

    /// Validates that no explicit include/exclude combination contradicts
    /// shared storage aliasing (R19 F5: `v1/events` and `events.k8s.io/v1/events`
    /// back the SAME core Event store).
    pub fn validate(&self) -> Result<(), MirrorError> {
        let excl_core = self.explicitly_excludes_core_events();
        let excl_named = self.explicitly_excludes_named_events();
        let incl_core = self.explicitly_includes_core_events();
        let incl_named = self.explicitly_includes_named_events();
        if (excl_core && incl_named) || (excl_named && incl_core) {
            return Err(MirrorError::config(
                "conflicting Event alias filter rules: v1/events and events.k8s.io/v1/events share the same Event storage, so one cannot be explicitly excluded while the other is explicitly included. Exclude both (or only v1/events without --include-gvr events.k8s.io) to protect Events, or include without excluding the alias",
            ));
        }
        Ok(())
    }

    /// `true` when any raw explicit exclude/include rule is a two-part
    /// `<group>/<second>` rule that must be re-evaluated on topology changes
    /// (R19 F4, R21 P0-4).
    #[must_use]
    pub fn has_two_part_rules(&self) -> bool {
        self.raw_rules
            .iter()
            .any(|entry| matches!(entry.rule, Rule::TwoPart(..)))
    }

    /// `true` when named API group `group` currently has an unresolved two-part
    /// `<group>/<second>` rule, making collections in `group` unclassified
    /// until the rule resolves unambiguously (R20 P0-5, R21 P0-4).
    #[must_use]
    pub fn has_unresolved_rule_for_group(&self, group: &str) -> bool {
        !group.is_empty()
            && self
                .rules
                .iter()
                .any(|entry| matches!(&entry.rule, Rule::TwoPart(g, _) if g == group))
    }

    /// `true` when `gvr` cannot be classified safely due to an unresolved
    /// two-part rule — including core `v1/events` when `events.k8s.io` has an
    /// unresolved two-part rule (R23 P0-5).
    #[must_use]
    pub fn has_unresolved_rule_for_gvr(&self, gvr: &GroupVersionResource) -> bool {
        self.has_unresolved_rule_for_group(&gvr.group)
            || (is_event_alias_gvr(gvr) && self.has_unresolved_rule_for_group("events.k8s.io"))
    }

    /// Named groups referenced by raw two-part rules (re-evaluated on every
    /// topology/late-CRD refresh, R21 P0-4).
    #[must_use]
    pub fn two_part_groups(&self) -> BTreeSet<String> {
        self.raw_rules
            .iter()
            .filter_map(|entry| match &entry.rule {
                Rule::TwoPart(g, _) => Some(g.clone()),
                _ => None,
            })
            .collect()
    }

    /// Resolves raw two-part `<group>/<second>` rules fresh against discovered
    /// `(versions, resources)` per group while preserving command-line rule
    /// order across canonicalization (R19 F4, R20 P0-6, R21 P0-4):
    /// * if `second` is BOTH a served version AND a served resource of `group`,
    ///   reverts active rules to unresolved raw rules and returns
    ///   [`MirrorErrorKind::Config`](crate::MirrorErrorKind::Config)
    ///   (ambiguous, refused fail-closed before writing);
    /// * if `second` is a served version of `group` (e.g. `example.io/stable`),
    ///   upgrades the rule to `Rule::Group(group)` covering every version of
    ///   every resource in that group;
    /// * if `second` is a served resource of `group` (e.g. `apps/deployments`),
    ///   resolves it to `Rule::Resource(group, second)`.
    pub fn resolve_with_catalog(&mut self, catalog: &GroupCatalog) -> Result<(), MirrorError> {
        let mut resolved = Vec::with_capacity(self.raw_rules.len());
        for entry in &self.raw_rules {
            match resolve_one_rule(&entry.rule, catalog) {
                Ok(rule) => resolved.push(OrderedRule {
                    action: entry.action,
                    rule,
                }),
                Err(err) => {
                    self.unresolve_two_part_rules();
                    return Err(err);
                }
            }
        }
        self.rules = resolved;
        self.collapse_duplicate_rules();
        if let Err(err) = self.validate() {
            self.unresolve_two_part_rules();
            return Err(err);
        }
        self.last_catalog = catalog.clone();
        Ok(())
    }

    /// `true` when explicit rules (including conservative unresolved two-part
    /// exclusions, never built-in `default_excludes`) protect `gvr` for cascade.
    fn is_explicitly_protected_for_cascade(&self, gvr: &GroupVersionResource) -> bool {
        for entry in self.rules.iter().rev() {
            match (&entry.action, &entry.rule) {
                (RuleAction::Exclude, Rule::TwoPart(g, _))
                    if !gvr.group.is_empty() && g == &gvr.group =>
                {
                    return true;
                }
                (RuleAction::Exclude, rule) if rule.matches(gvr) => return true,
                (RuleAction::Include, Rule::TwoPart(_, _)) => {}
                (RuleAction::Include, rule) if rule.matches(gvr) => return false,
                _ => {}
            }
        }
        false
    }

    /// Conservative exclusion predicate for cascade owner/CRD protection
    /// (R22 P0-4, R23 P0-5): any unresolved two-part `Exclude(<group>/<second>)`
    /// could resolve to whole-group `Exclude(<group>)` once catalog refresh
    /// succeeds, so it conservatively protects EVERY resource in `<group>` and
    /// treats `events.k8s.io/*/events` and core `v1/events` as storage-equivalent
    /// aliases (and an unresolved `Include(<group>/<second>)` never drops cascade
    /// protection).
    #[must_use]
    pub fn is_protected_for_cascade(&self, gvr: &GroupVersionResource) -> bool {
        if self.is_excluded(gvr) {
            return true;
        }
        if self.is_explicitly_protected_for_cascade(gvr) {
            return true;
        }
        if is_event_alias_gvr(gvr) {
            return self.is_explicitly_protected_for_cascade(&core_events_gvr())
                || self.is_explicitly_protected_for_cascade(&named_events_gvr());
        }
        false
    }

    /// Returns the first cascade-protected GVR declared by `crd` (checking
    /// every `spec.versions[*].name` under [`Self::is_protected_for_cascade`],
    /// R22 P0-4).
    #[must_use]
    pub fn crd_protected_gvr(&self, crd: &Value) -> Option<GroupVersionResource> {
        let group = crd.pointer("/spec/group").and_then(Value::as_str)?;
        let plural = crd.pointer("/spec/names/plural").and_then(Value::as_str)?;
        if group.is_empty() || plural.is_empty() {
            return None;
        }
        let versions: Vec<&str> = crd
            .pointer("/spec/versions")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.get("name").and_then(Value::as_str))
                    .filter(|v| !v.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if versions.is_empty() {
            let gvr = GroupVersionResource::new(group, "v1", plural);
            return self.is_protected_for_cascade(&gvr).then_some(gvr);
        }
        for ver in versions {
            let gvr = GroupVersionResource::new(group, ver, plural);
            if self.is_protected_for_cascade(&gvr) {
                return Some(gvr);
            }
        }
        None
    }

    /// Returns `true` when `gvr` is excluded from mirroring: never listed,
    /// watched, written, overwritten or pruned — in any version (R18 P0-3,
    /// R19 F5, R20 P0-6).
    #[must_use]
    pub fn is_excluded(&self, gvr: &GroupVersionResource) -> bool {
        if is_event_alias_gvr(gvr) {
            // R19 F5: explicit exclusion of EITHER Event alias protects the
            // shared core Event store across BOTH endpoints (fail closed even
            // if a conflicting include was also passed).
            if self.explicitly_excludes_core_events() || self.explicitly_excludes_named_events() {
                return true;
            }
        }
        if let Some(action) = self.last_explicit_action(gvr) {
            return action == RuleAction::Exclude;
        }
        self.default_excludes.iter().any(|rule| rule.matches(gvr))
    }

    /// Returns the first excluded GVR declared by CRD `crd`, checking EVERY
    /// version listed in `spec.versions[*].name` (so a non-`vN` version like
    /// `example.io/stable` cannot be bypassed through another storage version,
    /// R19 F4 / R20 P0-5).
    #[must_use]
    pub fn crd_excluded_gvr(&self, crd: &Value) -> Option<GroupVersionResource> {
        let group = crd.pointer("/spec/group").and_then(Value::as_str)?;
        let plural = crd.pointer("/spec/names/plural").and_then(Value::as_str)?;
        if group.is_empty() || plural.is_empty() {
            return None;
        }
        let versions: Vec<&str> = crd
            .pointer("/spec/versions")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.get("name").and_then(Value::as_str))
                    .filter(|v| !v.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if versions.is_empty() {
            let gvr = GroupVersionResource::new(group, "v1", plural);
            return self.is_excluded(&gvr).then_some(gvr);
        }
        for ver in versions {
            let gvr = GroupVersionResource::new(group, ver, plural);
            if self.is_excluded(&gvr) {
                return Some(gvr);
            }
        }
        None
    }

    /// `true` when EVERY resource of `<group>/<version>` is excluded by an
    /// explicit whole-group/version rule (and no later include reaches into
    /// `group`), so a discovery failure there is deliberately optional.
    #[must_use]
    pub fn excludes_group_version(&self, group: &str, version: &str) -> bool {
        if group.is_empty() {
            return false;
        }
        for entry in self.rules.iter().rev() {
            match entry.action {
                RuleAction::Include if entry.rule.touches_group(group) => return false,
                RuleAction::Exclude => match &entry.rule {
                    Rule::Group(g) | Rule::Bare(g) if g == group => return true,
                    Rule::TwoPart(g, second) if g == group && second == version => return true,
                    _ => {}
                },
                RuleAction::Include => {}
            }
        }
        false
    }

    /// `true` when some EXPLICIT exclusion can select objects STORED on the
    /// target (anything beyond the built-in discovery defaults and explicit
    /// known non-storing virtual `(group, resource)` pairs). Only then can a
    /// mirror delete reach a protected object by cascade.
    #[must_use]
    pub fn protects_stored_objects(&self) -> bool {
        self.effective_excludes()
            .iter()
            .any(|rule| !rule.is_non_storing())
    }

    /// The first effective explicit exclusion (as the operator would write it)
    /// that may select objects living INSIDE a Namespace: any storing rule that
    /// is not provably limited to an explicit built-in cluster-scoped
    /// `(group, resource)`. Decided from the effective rules alone — never from
    /// what the target holds right now.
    #[must_use]
    pub fn namespaced_protection(&self) -> Option<String> {
        self.effective_excludes()
            .into_iter()
            .find(|rule| !rule.is_non_storing() && !rule.is_cluster_scoped_only())
            .map(|rule| rule.to_string())
    }

    /// The API groups (`""`: core) whose collections an effective explicit
    /// storing exclusion can select — the only discovery documents the cascade
    /// guard has to read.
    ///
    /// R20 P0-7: ANY explicit Event exclusion (`v1/events` OR `events.k8s.io`)
    /// includes BOTH `""` and `"events.k8s.io"` so targets serving Events only
    /// through one group are always scanned (and deduplicated once discovered).
    #[must_use]
    pub fn protected_groups(&self) -> BTreeSet<String> {
        let effective = self.effective_excludes();
        let mut groups: BTreeSet<String> = effective
            .iter()
            .filter(|rule| !rule.is_non_storing())
            .flat_map(Rule::groups)
            .map(str::to_owned)
            .collect();
        if self.explicitly_excludes_core_events()
            || self.explicitly_excludes_named_events()
            || self.is_explicitly_protected_for_cascade(&core_events_gvr())
            || self.is_explicitly_protected_for_cascade(&named_events_gvr())
        {
            groups.insert(String::new());
            groups.insert("events.k8s.io".to_owned());
        }
        groups
    }
}

fn resolve_one_rule(rule: &Rule, catalog: &GroupCatalog) -> Result<Rule, MirrorError> {
    match rule {
        Rule::TwoPart(group, second) => {
            let (is_ver, is_res) = catalog.get(group).map_or((false, false), |(vs, rs)| {
                (vs.contains(second), rs.contains(second))
            });
            if is_ver && is_res {
                return Err(MirrorError::config(format!(
                    "ambiguous GVR filter rule {group}/{second}: {second:?} is both a served version and a served resource of group {group:?}; use {group:?} for the whole group or {group}/<version>/{second} for the resource"
                )));
            }
            if is_ver {
                Ok(Rule::Group(group.clone()))
            } else if is_res {
                Ok(Rule::Resource(group.clone(), second.clone()))
            } else {
                Ok(rule.clone())
            }
        }
        other => Ok(other.clone()),
    }
}

/// Validates `filter` (rejecting Event alias conflicts) and resolves any
/// two-part `<group>/<second>` rules against live discovery + CRDs on BOTH
/// source and target before any target write (R19 F4/F5, R20 P0-5).
///
/// Fails closed if any discovery/CRD catalog read errors so an incomplete
/// catalog can never misclassify a rule.
pub async fn resolve_filter_against_clusters(
    filter: &mut DiscoveryFilter,
    source: &ReadOnlySource,
    target: &TargetClient,
) -> Result<(), MirrorError> {
    resolve_filter_against_clusters_with_crds(filter, source, target, &[]).await
}

/// Same as [`resolve_filter_against_clusters`], additionally ingesting
/// `extra_crds` (e.g., a newly arrived CRD during live watch `upsert_crd`) so
/// every `spec.versions[*]` of a late CRD participates in resolution before
/// any writer activates (R20 P0-5).
pub(crate) async fn resolve_filter_against_clusters_with_crds(
    filter: &mut DiscoveryFilter,
    source: &ReadOnlySource,
    target: &TargetClient,
    extra_crds: &[Value],
) -> Result<(), MirrorError> {
    filter.validate()?;
    let groups = filter.two_part_groups();
    if groups.is_empty() {
        return Ok(());
    }
    let mut catalog = GroupCatalog::new();
    collect_catalog_from_source(source, &groups, &mut catalog).await?;
    collect_catalog_from_target(target, &groups, &mut catalog).await?;
    for crd in extra_crds {
        ingest_catalog_crd(crd, &groups, &mut catalog);
    }
    filter.resolve_with_catalog(&catalog)
}

async fn collect_catalog_from_source(
    source: &ReadOnlySource,
    groups: &BTreeSet<String>,
    catalog: &mut GroupCatalog,
) -> Result<(), MirrorError> {
    let apis = source.get_discovery_json("/apis").await?;
    let mut serves_apiextensions = false;
    if let Some(arr) = apis.get("groups").and_then(Value::as_array) {
        for g in arr {
            let Some(name) = g.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name == rk_crd::GROUP {
                serves_apiextensions = true;
            }
            if !groups.contains(name) {
                continue;
            }
            let versions = ordered_group_versions(g);
            for ver in versions {
                catalog
                    .entry(name.to_owned())
                    .or_default()
                    .0
                    .insert(ver.clone());
                let doc = source
                    .get_discovery_json(&format!("/apis/{name}/{ver}"))
                    .await?;
                ingest_catalog_resources(name, &doc, catalog);
            }
        }
    }
    match source.list_all_json(&crd_gvr(), 500, 10_000).await {
        Ok(listed) => {
            for crd in &listed.items {
                ingest_catalog_crd(crd, groups, catalog);
            }
            Ok(())
        }
        Err(err)
            if !serves_apiextensions
                && err.client_error().is_some_and(ClientError::is_not_found) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

async fn collect_catalog_from_target(
    target: &TargetClient,
    groups: &BTreeSet<String>,
    catalog: &mut GroupCatalog,
) -> Result<(), MirrorError> {
    let apis = target.get_discovery_json("/apis").await?;
    let mut serves_apiextensions = false;
    if let Some(arr) = apis.get("groups").and_then(Value::as_array) {
        for g in arr {
            let Some(name) = g.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name == rk_crd::GROUP {
                serves_apiextensions = true;
            }
            if !groups.contains(name) {
                continue;
            }
            let versions = ordered_group_versions(g);
            for ver in versions {
                catalog
                    .entry(name.to_owned())
                    .or_default()
                    .0
                    .insert(ver.clone());
                let doc = target
                    .get_discovery_json(&format!("/apis/{name}/{ver}"))
                    .await?;
                ingest_catalog_resources(name, &doc, catalog);
            }
        }
    }
    match target.list_all_json(&crd_gvr(), 500, 10_000).await {
        Ok(listed) => {
            for crd in &listed.items {
                ingest_catalog_crd(crd, groups, catalog);
            }
            Ok(())
        }
        Err(err)
            if !serves_apiextensions
                && err.client_error().is_some_and(ClientError::is_not_found) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn ingest_catalog_resources(group: &str, doc: &Value, catalog: &mut GroupCatalog) {
    let Some(resources) = doc.get("resources").and_then(Value::as_array) else {
        return;
    };
    let entry = catalog.entry(group.to_owned()).or_default();
    for r in resources {
        if let Some(name) = r.get("name").and_then(Value::as_str) {
            if !name.is_empty() && !name.contains('/') {
                entry.1.insert(name.to_owned());
            }
        }
    }
}

fn ingest_catalog_crd(crd: &Value, groups: &BTreeSet<String>, catalog: &mut GroupCatalog) {
    let Some(group) = crd.pointer("/spec/group").and_then(Value::as_str) else {
        return;
    };
    if !groups.contains(group) {
        return;
    }
    let entry = catalog.entry(group.to_owned()).or_default();
    if let Some(plural) = crd.pointer("/spec/names/plural").and_then(Value::as_str) {
        if !plural.is_empty() {
            entry.1.insert(plural.to_owned());
        }
    }
    if let Some(versions) = crd.pointer("/spec/versions").and_then(Value::as_array) {
        for v in versions {
            if v.get("served").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            if let Some(name) = v.get("name").and_then(Value::as_str) {
                if !name.is_empty() {
                    entry.0.insert(name.to_owned());
                }
            }
        }
    }
}

fn normalize_pattern(raw: &str) -> String {
    raw.trim().trim_matches('/').to_owned()
}

/// Discovers all mirrorable GVRs from a [`ReadOnlySource`] by walking `/api`,
/// `/api/<v>`, `/apis`, and `/apis/<group>/<version>`.
pub async fn discover_source(
    source: &ReadOnlySource,
    filter: &DiscoveryFilter,
) -> Result<DiscoverySnapshot, MirrorError> {
    let mut snapshot = DiscoverySnapshot::default();
    let mut seen_gr: BTreeSet<(String, String)> = BTreeSet::new();

    // 1. Core group (`/api` -> `/api/<version>`).
    let api_root = source.get_discovery_json("/api").await?;
    let core_versions = extract_string_array(&api_root, "versions");
    for version in core_versions {
        let path = format!("/api/{version}");
        let doc = source.get_discovery_json(&path).await?;
        ingest_resource_list("", &version, &doc, filter, &mut seen_gr, &mut snapshot);
    }

    // 2. Named groups (`/apis` -> `/apis/<group>/<version>`), visiting
    // `preferredVersion` first for every group so multi-version groups and CRDs
    // are mirrored once at their preferred version while resources present only
    // in a non-preferred version are still discovered.
    let apis_root = source.get_discovery_json("/apis").await?;
    if let Some(groups) = apis_root.get("groups").and_then(Value::as_array) {
        for group_val in groups {
            let Some(group_name) = group_val.get("name").and_then(Value::as_str) else {
                continue;
            };
            if group_name.is_empty() {
                continue;
            }
            let ordered_versions = ordered_group_versions(group_val);
            for version in ordered_versions {
                let path = format!("/apis/{group_name}/{version}");
                let doc = match source.get_discovery_json(&path).await {
                    Ok(doc) => doc,
                    Err(err) => {
                        // An unavailable group must not abort cluster discovery,
                        // but it is RECORDED (never silently dropped) unless the
                        // group/version is deliberately excluded.
                        if !filter.excludes_group_version(group_name, &version) {
                            snapshot.failures.push(DiscoveryFailure {
                                group_version: format!("{group_name}/{version}"),
                                reason: err.to_string(),
                            });
                        }
                        continue;
                    }
                };
                ingest_resource_list(
                    group_name,
                    &version,
                    &doc,
                    filter,
                    &mut seen_gr,
                    &mut snapshot,
                );
            }
        }
    }

    snapshot.resources.sort_by(|a, b| {
        a.namespaced
            .cmp(&b.namespaced)
            .then_with(|| a.gvr.cmp(&b.gvr))
    });
    Ok(snapshot)
}

/// Extracts ordered version names from an `APIGroup` JSON object with
/// `preferredVersion.version` first.
fn ordered_group_versions(group_val: &Value) -> Vec<String> {
    let mut versions = Vec::new();
    if let Some(pref) = group_val
        .get("preferredVersion")
        .and_then(|v| v.get("version"))
        .and_then(Value::as_str)
    {
        if !pref.is_empty() {
            versions.push(pref.to_owned());
        }
    }
    if let Some(arr) = group_val.get("versions").and_then(Value::as_array) {
        for entry in arr {
            if let Some(ver) = entry.get("version").and_then(Value::as_str) {
                if !ver.is_empty() && !versions.iter().any(|existing| existing == ver) {
                    versions.push(ver.to_owned());
                }
            }
        }
    }
    versions
}

fn extract_string_array(val: &Value, key: &str) -> Vec<String> {
    val.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn ingest_resource_list(
    group: &str,
    version: &str,
    doc: &Value,
    filter: &DiscoveryFilter,
    seen_gr: &mut BTreeSet<(String, String)>,
    snapshot: &mut DiscoverySnapshot,
) {
    let Some(resources) = doc.get("resources").and_then(Value::as_array) else {
        return;
    };

    // First pass: collect `/status` (updateable) and `/finalize` subresource flags.
    let mut status_parents: BTreeSet<String> = BTreeSet::new();
    let mut finalize_parents: BTreeSet<String> = BTreeSet::new();
    for entry in resources {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some((parent, sub)) = name.split_once('/') else {
            continue;
        };
        let verbs = extract_string_array(entry, "verbs");
        if sub == "status" && verbs.iter().any(|v| v == "update") {
            status_parents.insert(parent.to_owned());
        } else if sub == "finalize" && verbs.iter().any(|v| v == "update") {
            finalize_parents.insert(parent.to_owned());
        }
    }

    // Second pass: collect top-level listable & watchable resources.
    for entry in resources {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name.is_empty() || name.contains('/') {
            continue;
        }
        let verbs = extract_string_array(entry, "verbs");
        let can_list = verbs.iter().any(|v| v == "list");
        let can_watch = verbs.iter().any(|v| v == "watch");
        let can_write = verbs.iter().any(|v| v == "create" || v == "update");
        if !can_list || !can_watch || !can_write {
            continue;
        }

        let gvr = GroupVersionResource::new(group, version, name);
        let gr_key = (group.to_owned(), name.to_owned());

        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let namespaced = entry
            .get("namespaced")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let discovered = DiscoveredResource {
            gvr: gvr.clone(),
            kind,
            namespaced,
            has_status: status_parents.contains(name),
            has_finalize: finalize_parents.contains(name),
        };

        if discovered.is_crd() {
            if !filter.is_excluded(&gvr) && seen_gr.insert(gr_key) {
                snapshot.crds = Some(discovered);
            }
            continue;
        }
        if discovered.is_namespace() {
            if !filter.is_excluded(&gvr) && seen_gr.insert(gr_key) {
                snapshot.namespaces = Some(discovered);
            }
            continue;
        }
        if filter.is_excluded(&gvr) {
            continue;
        }
        if seen_gr.insert(gr_key) {
            snapshot.resources.push(discovered);
        }
    }
}

/// `(group, resource)` watcher key of `res`.
#[must_use]
pub fn group_resource(res: &DiscoveredResource) -> GroupResource {
    (res.gvr.group.clone(), res.gvr.resource.clone())
}

/// Derives the preferred mirrorable [`DiscoveredResource`] directly from a
/// `CustomResourceDefinition` JSON object (used when a CRD is added dynamically
/// during live watch).
#[must_use]
pub fn resource_from_crd_json(crd: &Value) -> Option<DiscoveredResource> {
    let spec = crd.get("spec")?;
    let group = spec.get("group").and_then(Value::as_str)?;
    let names = spec.get("names")?;
    let plural = names.get("plural").and_then(Value::as_str)?;
    let kind = names.get("kind").and_then(Value::as_str)?;
    let scope = spec.get("scope").and_then(Value::as_str)?;
    let namespaced = scope == "Namespaced";
    let versions = spec.get("versions").and_then(Value::as_array)?;

    // Prefer the storage+served version; otherwise first served version.
    let chosen = versions
        .iter()
        .find(|v| {
            v.get("served").and_then(Value::as_bool) == Some(true)
                && v.get("storage").and_then(Value::as_bool) == Some(true)
        })
        .or_else(|| {
            versions
                .iter()
                .find(|v| v.get("served").and_then(Value::as_bool) == Some(true))
        })?;

    let version = chosen.get("name").and_then(Value::as_str)?;
    if group.is_empty() || version.is_empty() || plural.is_empty() || kind.is_empty() {
        return None;
    }
    let has_status = chosen
        .get("subresources")
        .and_then(|s| s.get("status"))
        .is_some_and(|v| !v.is_null());

    Some(DiscoveredResource {
        gvr: GroupVersionResource::new(group, version, plural),
        kind: kind.to_owned(),
        namespaced,
        has_status,
        has_finalize: false,
    })
}

/// All served [`DiscoveredResource`] versions declared by `crd`, with the
/// storage+served version first (R20 P0-10).
#[must_use]
pub(crate) fn crd_served_resources(crd: &Value) -> Vec<DiscoveredResource> {
    let Some(spec) = crd.get("spec") else {
        return Vec::new();
    };
    let Some(group) = spec
        .get("group")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Vec::new();
    };
    let Some(names) = spec.get("names") else {
        return Vec::new();
    };
    let Some(plural) = names
        .get("plural")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Vec::new();
    };
    let Some(kind) = names
        .get("kind")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Vec::new();
    };
    let Some(scope) = spec.get("scope").and_then(Value::as_str) else {
        return Vec::new();
    };
    let namespaced = scope == "Namespaced";
    let Some(versions) = spec.get("versions").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut storage_first = Vec::new();
    let mut others = Vec::new();
    for v in versions {
        if v.get("served").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let Some(ver) = v
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let has_status = v
            .get("subresources")
            .and_then(|s| s.get("status"))
            .is_some_and(|sv| !sv.is_null());
        let res = DiscoveredResource {
            gvr: GroupVersionResource::new(group, ver, plural),
            kind: kind.to_owned(),
            namespaced,
            has_status,
            has_finalize: false,
        };
        if v.get("storage").and_then(Value::as_bool) == Some(true) {
            storage_first.push(res);
        } else {
            others.push(res);
        }
    }
    storage_first.extend(others);
    storage_first
}

#[cfg(test)]
mod tests {
    use rk_client_api::GroupVersionResource;
    use serde_json::json;

    use crate::discovery::{
        DiscoveryFilter, DiscoverySnapshot, ingest_resource_list, resource_from_crd_json,
    };
    use std::collections::BTreeSet;

    #[test]
    fn filter_defaults_and_overrides() {
        let mut filter = DiscoveryFilter::default();
        let metrics = GroupVersionResource::new("metrics.k8s.io", "v1beta1", "pods");
        let events_v1 = GroupVersionResource::new("events.k8s.io", "v1", "events");
        let core_cm = GroupVersionResource::core_v1("configmaps");
        assert!(filter.is_excluded(&metrics));
        assert!(filter.is_excluded(&events_v1));
        assert!(!filter.is_excluded(&core_cm));

        filter.include("events.k8s.io");
        assert!(!filter.is_excluded(&events_v1));

        filter.exclude("v1/configmaps");
        assert!(filter.is_excluded(&core_cm));
    }

    /// R18 P0-3: an exclusion never ends at a version.
    #[test]
    fn r18_p0_3_exclusion_covers_every_version_of_the_resource() {
        let gvr = GroupVersionResource::new;
        let mut filter = DiscoveryFilter::default();
        filter.exclude("example.io/v1beta1/widgets");
        filter.exclude("autoscaling/v1/horizontalpodautoscalers");
        filter.exclude("v1/secrets");
        for version in ["v1beta1", "v1", "v2"] {
            assert!(filter.is_excluded(&gvr("example.io", version, "widgets")));
        }
        assert!(!filter.is_excluded(&gvr("example.io", "v1", "gadgets")));
        for version in ["v1", "v2", "v2beta2"] {
            assert!(filter.is_excluded(&gvr("autoscaling", version, "horizontalpodautoscalers")));
        }
        assert!(filter.is_excluded(&GroupVersionResource::core_v1("secrets")));
        assert!(!filter.is_excluded(&GroupVersionResource::core_v1("configmaps")));
        // `<group>/<version>` selects the whole group in every version.
        filter.exclude("batch/v1");
        assert!(filter.is_excluded(&gvr("batch", "v1beta1", "cronjobs")));
        assert!(filter.is_excluded(&gvr("batch", "v1", "jobs")));
        // `<group>/<resource>`.
        filter.exclude("apps/deployments");
        assert!(filter.is_excluded(&gvr("apps", "v1", "deployments")));
        assert!(!filter.is_excluded(&gvr("apps", "v1", "statefulsets")));
        // An include wins, also across versions.
        filter.include("example.io/v1/widgets");
        assert!(!filter.is_excluded(&gvr("example.io", "v1beta1", "widgets")));
    }

    /// R18 P0-4 / P0-5: what an exclusion can protect is decided from the
    /// rules alone.
    #[test]
    fn r18_protection_scope_is_static() {
        let defaults = DiscoveryFilter::default();
        assert!(!defaults.protects_stored_objects());
        assert_eq!(defaults.namespaced_protection(), None);
        assert!(defaults.protected_groups().is_empty());

        let mut cluster_only = DiscoveryFilter::default();
        cluster_only.exclude("v1/nodes");
        cluster_only.exclude("apiextensions.k8s.io/v1/customresourcedefinitions");
        cluster_only.exclude("rbac.authorization.k8s.io/v1/clusterroles");
        cluster_only.exclude("certificates.k8s.io/v1/certificatesigningrequests");
        cluster_only.exclude("scheduling.k8s.io/v1/priorityclasses");
        assert!(cluster_only.protects_stored_objects());
        assert_eq!(cluster_only.namespaced_protection(), None);

        for pattern in [
            "v1/secrets",
            "secrets",
            "coordination.k8s.io/v1/leases",
            "example.io",
            "example.io/v1/widgets",
            "example.io/stable",
            "apps/v1",
            "v1/events",
            "events.k8s.io/v1/events",
            "events.k8s.io/v1/widgets",
            "metrics.k8s.io/v1/widgets",
            "apiextensions.k8s.io",
            "certificates.k8s.io",
            "certificates.k8s.io/v1/podcertificaterequests",
            "scheduling.k8s.io",
            "scheduling.k8s.io/v1beta1/podgroups",
        ] {
            let mut filter = DiscoveryFilter::default();
            filter.exclude(pattern);
            assert!(filter.protects_stored_objects(), "{pattern}");
            assert!(filter.namespaced_protection().is_some(), "{pattern}");
        }
        // Event alias conflict is rejected and fails closed in `is_excluded`.
        let mut conflict = DiscoveryFilter::default();
        conflict.exclude("v1/events");
        conflict.include("events.k8s.io");
        assert!(conflict.validate().is_err());
        assert!(conflict.is_excluded(&GroupVersionResource::core_v1("events")));
        assert!(conflict.is_excluded(&GroupVersionResource::new("events.k8s.io", "v1", "events")));

        // Two-part `<group>/<second>` resolution against catalog: version vs resource vs ambiguous.
        let mut catalog = crate::discovery::GroupCatalog::new();
        catalog.insert(
            "example.io".to_owned(),
            (
                BTreeSet::from(["stable".to_owned(), "v1".to_owned()]),
                BTreeSet::from(["widgets".to_owned()]),
            ),
        );
        let mut stable_filter = DiscoveryFilter::default();
        stable_filter.exclude("example.io/stable");
        stable_filter
            .resolve_with_catalog(&catalog)
            .expect("resolve version");
        assert!(stable_filter.is_excluded(&GroupVersionResource::new(
            "example.io",
            "v1",
            "widgets"
        )));
        assert!(stable_filter.is_excluded(&GroupVersionResource::new(
            "example.io",
            "stable",
            "widgets"
        )));

        let mut ambig_catalog = crate::discovery::GroupCatalog::new();
        ambig_catalog.insert(
            "ambig.io".to_owned(),
            (
                BTreeSet::from(["stable".to_owned()]),
                BTreeSet::from(["stable".to_owned()]),
            ),
        );
        let mut ambig = DiscoveryFilter::default();
        ambig.exclude("ambig.io/stable");
        assert!(ambig.resolve_with_catalog(&ambig_catalog).is_err());
        let mut secrets = DiscoveryFilter::default();
        secrets.exclude("v1/secrets");
        assert_eq!(
            secrets.protected_groups().into_iter().collect::<Vec<_>>(),
            vec![String::new()]
        );
    }

    #[test]
    fn preferred_version_wins_without_duplicate_resource() {
        let filter = DiscoveryFilter::default();
        let mut seen = BTreeSet::new();
        let mut snap = DiscoverySnapshot::default();
        let v1_doc = json!({
            "resources": [
                {"name": "certificates", "kind": "Certificate", "namespaced": true, "verbs": ["get", "list", "watch", "create", "update", "delete"]},
                {"name": "certificates/status", "kind": "Certificate", "namespaced": true, "verbs": ["get", "update"]}
            ]
        });
        let v1beta1_doc = json!({
            "resources": [
                {"name": "certificates", "kind": "Certificate", "namespaced": true, "verbs": ["get", "list", "watch", "create", "update", "delete"]},
                {"name": "legacycerts", "kind": "LegacyCert", "namespaced": true, "verbs": ["get", "list", "watch", "create", "update", "delete"]}
            ]
        });
        ingest_resource_list(
            "cert-manager.io",
            "v1",
            &v1_doc,
            &filter,
            &mut seen,
            &mut snap,
        );
        ingest_resource_list(
            "cert-manager.io",
            "v1beta1",
            &v1beta1_doc,
            &filter,
            &mut seen,
            &mut snap,
        );
        assert_eq!(snap.resources.len(), 2);
        let first = snap.resources.first().expect("first resource");
        let second = snap.resources.get(1).expect("second resource");
        assert_eq!(first.gvr.version, "v1");
        assert!(first.has_status);
        assert_eq!(second.gvr.resource, "legacycerts");
        assert_eq!(second.gvr.version, "v1beta1");
    }

    #[test]
    fn excluded_group_versions_are_optional() {
        let mut filter = DiscoveryFilter::default();
        // R20 P0-8: defaults are exact `(group, resource)` pairs, never whole groups.
        assert!(!filter.excludes_group_version("metrics.k8s.io", "v1beta1"));
        assert!(!filter.excludes_group_version("cert-manager.io", "v1"));
        filter.exclude("metrics.k8s.io");
        assert!(filter.excludes_group_version("metrics.k8s.io", "v1beta1"));
        filter.include("metrics.k8s.io/v1beta1/pods");
        assert!(!filter.excludes_group_version("metrics.k8s.io", "v1beta1"));
    }

    #[test]
    fn crd_version_policy_pins_storage_version() {
        let filter = DiscoveryFilter::default();
        let mut snap = DiscoverySnapshot::default();
        snap.resources.push(crate::discovery::DiscoveredResource {
            gvr: GroupVersionResource::new("example.io", "v1", "widgets"),
            kind: "Widget".to_owned(),
            namespaced: true,
            has_status: false,
            has_finalize: false,
        });
        let crd = json!({"spec": {"group": "example.io", "scope": "Namespaced",
        "names": {"plural": "widgets", "kind": "Widget"},
        "versions": [
            {"name": "v1", "served": true, "storage": false},
            {"name": "v1beta1", "served": true, "storage": true, "subresources": {"status": {}}}
        ]}});
        snap.apply_crd_version_policy(&[crd], &filter);
        assert_eq!(snap.resources.len(), 1);
        let only = snap.resources.first().expect("one resource");
        assert_eq!(only.gvr.version, "v1beta1");
        assert!(only.has_status);
    }

    #[test]
    fn resource_from_crd_prefers_storage_version() {
        let crd = json!({
            "spec": {
                "group": "example.io",
                "scope": "Namespaced",
                "names": {"plural": "widgets", "kind": "Widget"},
                "versions": [
                    {"name": "v1alpha1", "served": true, "storage": false},
                    {"name": "v1", "served": true, "storage": true, "subresources": {"status": {}}}
                ]
            }
        });
        let res = resource_from_crd_json(&crd).expect("crd resource");
        assert_eq!(
            res.gvr,
            GroupVersionResource::new("example.io", "v1", "widgets")
        );
        assert_eq!(res.kind, "Widget");
        assert!(res.namespaced);
        assert!(res.has_status);
    }

    /// R20 P0-6: equivalent rule spellings (`apps/deployments` vs
    /// `apps/v1/deployments`) must preserve command-line order across
    /// canonicalization so a later exclusion overrides an earlier include.
    #[test]
    fn r20_p0_06_equivalent_rule_spellings_preserve_cli_order() {
        let mut catalog = crate::discovery::GroupCatalog::new();
        catalog.insert(
            "apps".to_owned(),
            (
                BTreeSet::from(["v1".to_owned()]),
                BTreeSet::from(["deployments".to_owned(), "statefulsets".to_owned()]),
            ),
        );
        let mut filter = DiscoveryFilter::default();
        filter.include("apps/deployments");
        filter.exclude("apps/v1/deployments");
        filter.resolve_with_catalog(&catalog).expect("resolve ok");
        assert!(
            filter.is_excluded(&GroupVersionResource::new("apps", "v1", "deployments")),
            "later --exclude-gvr apps/v1/deployments must override earlier --include-gvr apps/deployments"
        );
        assert!(!filter.is_excluded(&GroupVersionResource::new("apps", "v1", "statefulsets")));
        assert!(filter.protects_stored_objects());

        let mut reverse = DiscoveryFilter::default();
        reverse.exclude("apps/v1/deployments");
        reverse.include("apps/deployments");
        reverse.resolve_with_catalog(&catalog).expect("resolve ok");
        assert!(
            !reverse.is_excluded(&GroupVersionResource::new("apps", "v1", "deployments")),
            "later --include-gvr apps/deployments must override earlier --exclude-gvr apps/v1/deployments"
        );
    }

    /// R20 P0-7: excluding `v1/events` must scan BOTH core `""` and
    /// `events.k8s.io` discovery groups in `protected_groups`.
    #[test]
    fn r20_p0_07_core_events_exclusion_includes_both_event_groups() {
        let mut core_excl = DiscoveryFilter::default();
        core_excl.exclude("v1/events");
        let groups = core_excl.protected_groups();
        assert!(groups.contains(""), "{groups:?}");
        assert!(
            groups.contains("events.k8s.io"),
            "excluding v1/events must include events.k8s.io in protected_groups: {groups:?}"
        );

        let mut named_excl = DiscoveryFilter::default();
        named_excl.exclude("events.k8s.io/v1/events");
        let groups2 = named_excl.protected_groups();
        assert!(groups2.contains(""), "{groups2:?}");
        assert!(groups2.contains("events.k8s.io"), "{groups2:?}");
    }

    /// R20 P0-8: default exclusions must only exclude exact virtual/alias
    /// `(group, resource)` pairs — NEVER a stored custom plural in
    /// `metrics.k8s.io` or `events.k8s.io`.
    #[test]
    fn r20_p0_08_default_exclusions_do_not_exclude_stored_custom_plurals() {
        let defaults = DiscoveryFilter::default();
        assert!(defaults.is_excluded(&GroupVersionResource::new(
            "metrics.k8s.io",
            "v1beta1",
            "pods"
        )));
        assert!(defaults.is_excluded(&GroupVersionResource::new(
            "metrics.k8s.io",
            "v1beta1",
            "nodes"
        )));
        assert!(defaults.is_excluded(&GroupVersionResource::new("events.k8s.io", "v1", "events")));
        assert!(defaults.is_excluded(&GroupVersionResource::core_v1("componentstatuses")));
        assert!(defaults.is_excluded(&GroupVersionResource::core_v1("bindings")));
        assert!(
            !defaults.is_excluded(&GroupVersionResource::new(
                "metrics.k8s.io",
                "v1",
                "widgets"
            )),
            "stored custom plural widgets.metrics.k8s.io must NOT be excluded by default"
        );
        assert!(
            !defaults.is_excluded(&GroupVersionResource::new("events.k8s.io", "v1", "widgets")),
            "stored custom plural widgets.events.k8s.io must NOT be excluded by default"
        );
    }

    /// R21 P0-4: resolving a two-part rule against an initial catalog must NOT
    /// overwrite the raw operator rule — when a late CRD introduces the same
    /// token as a served version, re-resolving MUST detect ambiguity and leave
    /// the group unresolved (fail-closed).
    #[test]
    fn r21_p0_04_resolved_two_part_rule_becomes_ambiguous_later() {
        let mut initial = crate::discovery::GroupCatalog::new();
        initial.insert(
            "example.io".to_owned(),
            (
                BTreeSet::from(["v1".to_owned()]),
                BTreeSet::from(["stable".to_owned(), "widgets".to_owned()]),
            ),
        );
        let mut filter = DiscoveryFilter::default();
        filter.exclude("example.io/stable");
        filter
            .resolve_with_catalog(&initial)
            .expect("initial resolution as unique plural must succeed");
        assert!(filter.is_excluded(&GroupVersionResource::new("example.io", "v1", "stable")));
        assert!(!filter.is_excluded(&GroupVersionResource::new("example.io", "v1", "widgets")));
        assert!(
            filter.has_two_part_rules(),
            "raw two-part rule must remain retained for future topology refreshes"
        );

        let mut expanded = initial;
        expanded
            .get_mut("example.io")
            .expect("group")
            .0
            .insert("stable".to_owned());
        expanded
            .get_mut("example.io")
            .expect("group")
            .1
            .insert("gadgets".to_owned());
        let err = filter.resolve_with_catalog(&expanded).expect_err(
            "introducing `stable` as a served version must make example.io/stable ambiguous",
        );
        assert_eq!(err.kind(), crate::MirrorErrorKind::Config, "{err}");
        assert!(
            filter.has_unresolved_rule_for_group("example.io"),
            "ambiguous group must fail closed as unresolved"
        );
    }

    /// R21 P1-6: an exclusion superseded by a later broader inclusion
    /// (`--exclude-gvr apps/v1/deployments --include-gvr apps`) must NOT feed
    /// `protects_stored_objects`, `namespaced_protection`, or `protected_groups`.
    #[test]
    fn r21_p1_06_superseded_exclusion_does_not_protect_namespaces() {
        let mut filter = DiscoveryFilter::default();
        filter.exclude("apps/v1/deployments");
        filter.include("apps");
        assert!(!filter.is_excluded(&GroupVersionResource::new("apps", "v1", "deployments")));
        assert!(
            !filter.protects_stored_objects(),
            "superseded exclusion must not report protects_stored_objects"
        );
        assert_eq!(
            filter.namespaced_protection(),
            None,
            "superseded exclusion must not block Namespace pruning"
        );
        assert!(
            filter.protected_groups().is_empty(),
            "superseded exclusion must not scan apps: {:?}",
            filter.protected_groups()
        );
    }
}
