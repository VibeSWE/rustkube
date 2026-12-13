//! Immutable pre-indexed [`RbacSnapshot`] and its [`SnapshotBuilder`].
//!
//! Layout (all lookups allocation-free):
//! * `strings`: one interner for every subject, namespace, group, resource,
//!   verb, resource name and URL;
//! * `grants`: `[subject kind, subject sym, namespace sym | CLUSTER]` →
//!   span of deduplicated rule-set ids in `grant_sets`;
//! * `rule_index`: `[rule set, apiGroup sym, resource[/sub] sym]` → `u16`
//!   [`VerbMask`] for fully concrete rules;
//! * `residual` / `url_rules`: per rule set, the wildcard / `resourceNames` /
//!   custom-verb resource rules, concrete rules whose `apiGroups × resources`
//!   product exceeds [`MAX_INDEXED_PAIRS_PER_RULE`], and the non-resource URL
//!   rules.
//!
//! Compilation memory is strictly `O(input size)`: only bound roles are
//! indexed at all, each rule contributes at most
//! [`MAX_INDEXED_PAIRS_PER_RULE`] index entries, and residual / URL rules store
//! their lists side by side (never their cartesian product).
//!
//! Bindings are validated before any grant is published
//! ([`BindingSpec::validate`]): a `RoleBinding` without a namespace is never
//! promoted to cluster scope, `roleRef` `apiGroup` / `kind` / `name` must be
//! valid for the binding kind, and `Role`s without a namespace are dropped.
//!
//! The original rules and bindings are retained for the cold paths
//! ([`RbacSnapshot::rules_for`], [`RbacSnapshot::explain`]).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use crate::SERVICE_ACCOUNT_USERNAME_PREFIX;
use crate::intern::{KeyMap, StrTable, Sym, fits_u32, ix, span_u32};
use crate::request::{AuthzRequest, Decision, Target, UserInfo};
use crate::rule::{
    BindingKind, BindingSpec, RoleKind, RoleRefSpec, Rule, SubjectKey, SubjectSpec, go_quote_into,
};
use crate::verb::VerbMask;

const KIND_USER: u32 = 0;
const KIND_GROUP: u32 = 1;
const NS_CLUSTER: u32 = u32::MAX;
const GROUP_ALL: u8 = 1;
const URL_ALL: u8 = 1;

/// Largest `apiGroups × resources` product of one fully concrete rule that is
/// materialised into the `VerbMask` index; larger rules are evaluated from
/// the residual list (side-by-side group / resource lists), keeping snapshot
/// memory linear in the input.
pub const MAX_INDEXED_PAIRS_PER_RULE: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Span {
    start: u32,
    len: u32,
}

impl Span {
    fn between(start: usize, end: usize) -> Self {
        Self {
            start: span_u32(start),
            len: span_u32(end.saturating_sub(start)),
        }
    }

    #[inline]
    fn of<T>(self, items: &[T]) -> &[T] {
        let start = ix(self.start);
        items.get(start..start + ix(self.len)).unwrap_or(&[])
    }

    fn pack(self) -> u64 {
        (u64::from(self.start) << 32) | u64::from(self.len)
    }

    fn unpack(v: u64) -> Self {
        Self {
            start: u32::try_from(v >> 32).unwrap_or(0),
            len: u32::try_from(v & 0xffff_ffff).unwrap_or(0),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ResEntry {
    All,
    Exact(Sym),
    StarSub { full: Sym, sub: Sym },
}

#[derive(Clone, Copy, Debug)]
struct ResidualRule {
    verbs: VerbMask,
    flags: u8,
    extra_verbs: Span,
    groups: Span,
    resources: Span,
    names: Span,
}

#[derive(Clone, Copy, Debug)]
struct UrlRule {
    verbs: VerbMask,
    flags: u8,
    extra_verbs: Span,
    exact: Span,
    prefixes: Span,
}

#[derive(Clone, Copy, Debug)]
struct RuleSet {
    rules: Span,
    residual: Span,
    urls: Span,
}

/// A binding as published: its spec (cold-path reason text) and the rule set
/// it resolved to, or the upstream resolution / validation message.
///
/// The message is a `Box<str>` (16 B, exact length, no spare capacity)
/// rather than a `String`: it is never mutated after the build, and the
/// `Ok(set)` variant fits beside the box's non-null pointer niche, so the
/// field shrinks from 24 to 16 bytes per binding.
#[derive(Clone, Debug)]
struct BindingRecord {
    spec: BindingSpec,
    target: Result<u32, Box<str>>,
}

const _: () = assert!(core::mem::size_of::<Result<u32, Box<str>>>() <= 16);

/// Role-table key (`Role`/`ClusterRole`, namespace, name): spans into
/// [`RoleTable::text`] instead of two owned `String`s per role.
#[derive(Clone, Copy, Debug)]
struct RoleKey {
    kind: RoleKind,
    namespace: Span,
    name: Span,
}

const _: () = assert!(core::mem::size_of::<(RoleKey, u32)>() <= 24);

/// Cold role table backing `role_rules` / `role_ref_rules` and binding
/// resolution.
///
/// Every role namespace and name is copied once into one `text` arena (a run
/// of roles in the same namespace shares a single copy), so the snapshot no
/// longer retains two heap `String`s per role next to the builder-sorted
/// keys. Lookups compare the resolved `&str` components with exactly the old
/// `(kind, namespace, name)` field order, over keys kept in the builder's
/// `BTreeMap` order, so every hit / miss is unchanged. The arena is separate
/// from the hot interner on purpose: the authorize-path string table (and
/// [`SnapshotStats`]) stay byte-for-byte what they were.
#[derive(Clone, Debug, Default)]
struct RoleTable {
    text: String,
    /// Sorted by `(kind, namespace, name)`, unique.
    keys: Vec<(RoleKey, u32)>,
}

impl RoleTable {
    fn with_capacity(roles: usize, text_bytes: usize) -> Self {
        Self {
            text: String::with_capacity(text_bytes),
            keys: Vec::with_capacity(roles),
        }
    }

    /// Arena bytes [`RoleTable::push`] stores for keys arriving in this
    /// order (the namespace once per run of equal namespaces).
    fn text_bytes<'k>(keys: impl Iterator<Item = (&'k str, &'k str)>) -> usize {
        let mut prev: Option<&str> = None;
        let mut bytes = 0usize;
        for (namespace, name) in keys {
            if prev != Some(namespace) {
                bytes = bytes.saturating_add(namespace.len());
                prev = Some(namespace);
            }
            bytes = bytes.saturating_add(name.len());
        }
        bytes
    }

    fn str_of(&self, span: Span) -> &str {
        let start = ix(span.start);
        self.text.get(start..start + ix(span.len)).unwrap_or("")
    }

    fn intern_str(&mut self, s: &str) -> Span {
        let start = self.text.len();
        self.text.push_str(s);
        Span::between(start, self.text.len())
    }

    /// Appends a key; callers push in strictly increasing key order.
    fn push(&mut self, kind: RoleKind, namespace: &str, name: &str, set: u32) {
        let prev = self.keys.last().map(|&(key, _)| key.namespace);
        let namespace = match prev {
            Some(span) if self.str_of(span) == namespace => span,
            _ => self.intern_str(namespace),
        };
        let name = self.intern_str(name);
        self.keys.push((
            RoleKey {
                kind,
                namespace,
                name,
            },
            set,
        ));
    }

    fn cmp_key(&self, key: &RoleKey, kind: RoleKind, namespace: &str, name: &str) -> Ordering {
        key.kind
            .cmp(&kind)
            .then_with(|| self.str_of(key.namespace).cmp(namespace))
            .then_with(|| self.str_of(key.name).cmp(name))
    }

    fn is_sorted(&self) -> bool {
        self.keys.windows(2).all(|w| match w {
            [(a, _), (b, _)] => self
                .cmp_key(a, b.kind, self.str_of(b.namespace), self.str_of(b.name))
                .is_lt(),
            _ => true,
        })
    }

    /// Rule set of a role key, comparing borrowed components (no allocation).
    fn set(&self, kind: RoleKind, namespace: &str, name: &str) -> Option<u32> {
        self.keys
            .binary_search_by(|(key, _)| self.cmp_key(key, kind, namespace, name))
            .ok()
            .and_then(|i| self.keys.get(i).map(|&(_, set)| set))
    }

    fn shrink_to_fit(&mut self) {
        self.text.shrink_to_fit();
        self.keys.shrink_to_fit();
    }
}

/// Request attributes resolved to symbols once per decision.
#[derive(Clone, Copy)]
struct ResQuery {
    group: Option<Sym>,
    combined: Option<Sym>,
    sub: Option<Sym>,
    name: Option<Sym>,
}

#[derive(Clone, Copy)]
enum Query<'r> {
    Resource(ResQuery),
    NonResource { path: &'r str, sym: Option<Sym> },
}

#[cfg(test)]
thread_local! {
    /// Test-only count of [`RbacSnapshot::prepare`] calls on this thread: the
    /// instructions proxy for per-decision request-symbol resolution work
    /// (verb, group, `resource[/sub]`, subresource, name or URL lookups).
    static PREPARE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy)]
struct Prepared<'r> {
    want: u16,
    custom_verb: Option<Sym>,
    query: Query<'r>,
}

/// Immutable, pre-indexed RBAC policy snapshot (one per policy generation).
#[derive(Clone, Debug, Default)]
pub struct RbacSnapshot {
    strings: StrTable,
    grants: KeyMap,
    grant_sets: Vec<u32>,
    rule_index: KeyMap,
    sets: Vec<RuleSet>,
    residual: Vec<ResidualRule>,
    url_rules: Vec<UrlRule>,
    syms: Vec<Sym>,
    res_entries: Vec<ResEntry>,
    rules: Vec<Rule>,
    indexed_pairs: usize,
    grant_keys: usize,
    rejected_bindings: usize,
    unbound_sets: usize,
    roles: RoleTable,
    bindings: Vec<BindingRecord>,
}

const _: () = assert!(core::mem::size_of::<RbacSnapshot>() <= 512);
const _: () = assert!(core::mem::size_of::<ResidualRule>() <= 40);
const _: () = assert!(core::mem::size_of::<UrlRule>() <= 32);
const _: () = assert!(core::mem::size_of::<ResEntry>() <= 12);

/// Size counters of a compiled [`RbacSnapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapshotStats {
    /// Interned strings.
    pub strings: usize,
    /// Interned arena bytes.
    pub arena_bytes: usize,
    /// Compiled rule sets (roles + cluster roles).
    pub rule_sets: usize,
    /// Original policy rules.
    pub rules: usize,
    /// `(set, apiGroup, resource)` pairs in the concrete `VerbMask` index.
    pub indexed_pairs: usize,
    /// Residual (wildcard / `resourceNames` / custom-verb) resource rules.
    pub residual_rules: usize,
    /// Non-resource URL rules.
    pub url_rules: usize,
    /// `(subject, scope)` grant keys.
    pub grant_keys: usize,
    /// Bindings (`RoleBinding` + `ClusterRoleBinding`).
    pub bindings: usize,
    /// Bindings rejected by validation (no grants published).
    pub rejected_bindings: usize,
    /// Rule sets of roles no valid binding references (kept for lookups,
    /// never indexed).
    pub unbound_rule_sets: usize,
}

const _: () = assert!(core::mem::size_of::<SnapshotStats>() <= 96);

/// Why a [`SnapshotBuilder`] could not produce a publishable snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    /// Interned strings, pools or tables exceed what `u32` offsets address.
    TooLarge,
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("RBAC snapshot exceeds u32 offset limits"),
        }
    }
}

impl std::error::Error for SnapshotError {}

/// Rules applying to a user in a namespace (upstream `RulesFor` +
/// resolution errors), borrowed from the snapshot.
#[derive(Clone, Debug, Default)]
pub struct RulesFor<'s> {
    /// Rules in upstream visit order (`ClusterRoleBinding`s, then
    /// `RoleBinding`s of the namespace).
    pub rules: Vec<&'s Rule>,
    /// Role-reference resolution errors of applicable bindings.
    pub errors: Vec<String>,
}

const _: () = assert!(core::mem::size_of::<RulesFor<'static>>() <= 48);

/// Upstream `authorizer.DefaultResourceRuleInfo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceRuleInfo {
    /// Verbs.
    pub verbs: Vec<String>,
    /// API groups.
    pub api_groups: Vec<String>,
    /// Resources.
    pub resources: Vec<String>,
    /// Resource names.
    pub resource_names: Vec<String>,
}

const _: () = assert!(core::mem::size_of::<ResourceRuleInfo>() <= 96);

/// Upstream `authorizer.DefaultNonResourceRuleInfo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NonResourceRuleInfo {
    /// Verbs.
    pub verbs: Vec<String>,
    /// Non-resource URLs.
    pub non_resource_urls: Vec<String>,
}

const _: () = assert!(core::mem::size_of::<NonResourceRuleInfo>() <= 48);

/// `SelfSubjectRulesReview` listing (upstream RBAC `RulesFor`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleListing {
    /// Resource rules.
    pub resource_rules: Vec<ResourceRuleInfo>,
    /// Non-resource rules.
    pub non_resource_rules: Vec<NonResourceRuleInfo>,
    /// `true` if the listing may be incomplete (RBAC itself never sets it;
    /// see upstream `rbac.go` `RulesFor`).
    pub incomplete: bool,
    /// Aggregated resolution errors (`""` when none).
    pub evaluation_error: String,
}

const _: () = assert!(core::mem::size_of::<RuleListing>() <= 80);

/// Decision plus upstream reason text (cold path for `SubjectAccessReview`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explanation {
    /// Decision (identical to [`RbacSnapshot::authorize`]).
    pub decision: Decision,
    /// Upstream reason (`RBAC: allowed by ClusterRoleBinding "x" of ...`).
    pub reason: String,
    /// Role-reference resolution errors met while evaluating.
    pub errors: Vec<String>,
}

const _: () = assert!(core::mem::size_of::<Explanation>() <= 64);

/// Builds an [`RbacSnapshot`] from roles and bindings.
#[derive(Clone, Debug, Default)]
pub struct SnapshotBuilder {
    roles: BTreeMap<(RoleKind, String, String), Vec<Rule>>,
    bindings: Vec<BindingSpec>,
    /// Test-only arena byte limit (`0` = default).
    #[cfg(test)]
    arena_limit: usize,
}

const _: () = assert!(core::mem::size_of::<SnapshotBuilder>() <= 64);

impl SnapshotBuilder {
    /// Empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds (or replaces) a role. `namespace` is ignored for `ClusterRole`.
    pub fn add_role(
        &mut self,
        kind: RoleKind,
        namespace: &str,
        name: &str,
        rules: Vec<Rule>,
    ) -> &mut Self {
        let namespace = match kind {
            RoleKind::Role => String::from(namespace),
            RoleKind::ClusterRole => String::new(),
        };
        self.roles
            .insert((kind, namespace, String::from(name)), rules);
        self
    }

    /// Adds (or replaces) a `ClusterRole`.
    pub fn add_cluster_role(&mut self, name: &str, rules: Vec<Rule>) -> &mut Self {
        self.add_role(RoleKind::ClusterRole, "", name, rules)
    }

    /// Adds (or replaces) a namespaced `Role`.
    pub fn add_namespaced_role(
        &mut self,
        namespace: &str,
        name: &str,
        rules: Vec<Rule>,
    ) -> &mut Self {
        self.add_role(RoleKind::Role, namespace, name, rules)
    }

    /// Adds a binding (its [`BindingKind`] decides the scope; an invalid
    /// binding is retained for diagnostics but never publishes grants).
    pub fn add_binding(&mut self, binding: BindingSpec) -> &mut Self {
        self.bindings.push(binding);
        self
    }

    /// Compiles the immutable snapshot, failing closed: a snapshot whose
    /// offsets do not fit `u32` is replaced by [`RbacSnapshot::empty`]
    /// (which allows nothing). Use [`SnapshotBuilder::try_build`] to observe
    /// the error.
    #[must_use]
    pub fn build(self) -> RbacSnapshot {
        self.try_build().unwrap_or_default()
    }

    /// Compiles the immutable snapshot.
    ///
    /// # Errors
    /// [`SnapshotError::TooLarge`] when any interned string offset, pool or
    /// table extent is not representable with `u32` (rejected before
    /// publication instead of silently aliasing).
    pub fn try_build(self) -> Result<RbacSnapshot, SnapshotError> {
        let Self {
            roles: mut role_rules,
            bindings: specs,
            #[cfg(test)]
            arena_limit,
        } = self;
        let mut c = Compiler::default();
        #[cfg(test)]
        if arena_limit != 0 {
            c.strings.set_byte_limit(arena_limit);
        }
        // Namespaced `Role`s need a namespace (never promoted to cluster scope).
        role_rules.retain(|(kind, ns, _), _| *kind == RoleKind::ClusterRole || !ns.is_empty());
        // Only roles referenced by a valid binding are indexed. Borrowed
        // components keep this clone-free (the old code allocated two strings
        // per binding and a second tree for the bound set).
        let mut bound: Vec<(RoleKind, &str, &str)> = specs
            .iter()
            .filter_map(|spec| {
                let kind = spec.validate().ok()?;
                let namespace = if kind == RoleKind::Role {
                    spec.scope_namespace()
                } else {
                    ""
                };
                Some((kind, namespace, spec.role_ref.name.as_str()))
            })
            .collect();
        bound.sort_unstable();
        bound.dedup();
        let total_rules: usize = role_rules.values().map(Vec::len).sum();
        c.sets.reserve_exact(role_rules.len());
        c.rules.reserve_exact(total_rules);
        let text_bytes = RoleTable::text_bytes(
            role_rules
                .keys()
                .map(|(_, namespace, name)| (namespace.as_str(), name.as_str())),
        );
        let mut roles = RoleTable::with_capacity(role_rules.len(), text_bytes);
        for ((kind, namespace, name), rules) in role_rules {
            let is_bound = bound
                .binary_search(&(kind, namespace.as_str(), name.as_str()))
                .is_ok();
            let set = c.compile_set(rules, is_bound);
            roles.push(kind, &namespace, &name, set);
        }
        debug_assert!(roles.is_sorted());
        let mut pairs: Vec<([u32; 3], u32)> = Vec::with_capacity(specs.len() * 2);
        let mut bindings = Vec::with_capacity(specs.len());
        let mut sa_buf = String::with_capacity(64);
        let mut rejected = 0usize;
        for spec in specs {
            let target = match spec.validate() {
                Ok(_) => resolve_role_ref(&roles, &spec.role_ref, spec.scope_namespace())
                    .map_err(String::into_boxed_str),
                Err(e) => {
                    rejected += 1;
                    Err(invalid_binding(&spec, &e).into_boxed_str())
                }
            };
            if let Ok(set) = target {
                collect_grants(&mut c.strings, &spec, set, &mut sa_buf, &mut pairs);
            }
            bindings.push(BindingRecord { spec, target });
        }
        c.finish(roles, bindings, pairs, rejected)
    }
}

#[cold]
#[inline(never)]
fn invalid_binding(spec: &BindingSpec, detail: &str) -> String {
    let mut msg = String::with_capacity(48 + spec.name.len() + detail.len());
    msg.push_str(spec.kind.resource());
    msg.push_str(".rbac.authorization.k8s.io ");
    go_quote_into(&mut msg, &spec.name);
    msg.push_str(" is invalid: ");
    msg.push_str(detail);
    msg
}

#[derive(Default)]
struct Pools {
    syms: Vec<Sym>,
    res_entries: Vec<ResEntry>,
    residual: Vec<ResidualRule>,
    url_rules: Vec<UrlRule>,
}

#[derive(Default)]
struct Compiler {
    strings: StrTable,
    pools: Pools,
    rules: Vec<Rule>,
    sets: Vec<RuleSet>,
    index: BTreeMap<[u32; 3], u16>,
    unbound_sets: usize,
}

fn intern_all(strings: &mut StrTable, syms: &mut Vec<Sym>, items: &[String]) -> Span {
    let start = syms.len();
    syms.extend(items.iter().map(|s| strings.intern(s)));
    Span::between(start, syms.len())
}

fn res_entry(strings: &mut StrTable, r: &str) -> ResEntry {
    if r == "*" {
        return ResEntry::All;
    }
    let full = strings.intern(r);
    match r.strip_prefix("*/") {
        Some(sub) => ResEntry::StarSub {
            full,
            sub: strings.intern(sub),
        },
        None => ResEntry::Exact(full),
    }
}

fn is_concrete_resource_rule(rule: &Rule, extra_verbs: Span) -> bool {
    extra_verbs.len == 0
        && rule.resource_names.is_empty()
        && rule.api_groups.iter().all(|g| g != "*")
        && rule
            .resources
            .iter()
            .all(|r| r != "*" && !r.starts_with("*/"))
}

impl Compiler {
    fn compile_set(&mut self, rules: Vec<Rule>, bound: bool) -> u32 {
        let set = span_u32(self.sets.len());
        let rule_start = self.rules.len();
        let residual_start = self.pools.residual.len();
        let url_start = self.pools.url_rules.len();
        if bound {
            for rule in &rules {
                self.compile_rule(set, rule);
            }
        } else {
            self.unbound_sets += 1;
        }
        self.rules.extend(rules);
        self.sets.push(RuleSet {
            rules: Span::between(rule_start, self.rules.len()),
            residual: Span::between(residual_start, self.pools.residual.len()),
            urls: Span::between(url_start, self.pools.url_rules.len()),
        });
        set
    }

    fn compile_rule(&mut self, set: u32, rule: &Rule) {
        let Self {
            strings,
            pools,
            index,
            ..
        } = self;
        let mut verbs = VerbMask::EMPTY;
        let extra_start = pools.syms.len();
        for v in &rule.verbs {
            match VerbMask::from_verb(v) {
                Some(bit) => verbs = verbs.union(bit),
                None => pools.syms.push(strings.intern(v)),
            }
        }
        let extra_verbs = Span::between(extra_start, pools.syms.len());
        if verbs.is_empty() && extra_verbs.len == 0 {
            return;
        }
        if !rule.resources.is_empty() && !rule.api_groups.is_empty() {
            let pairs = rule.api_groups.len().saturating_mul(rule.resources.len());
            if pairs <= MAX_INDEXED_PAIRS_PER_RULE && is_concrete_resource_rule(rule, extra_verbs) {
                index_concrete(strings, index, set, rule, verbs);
            } else {
                push_residual(strings, pools, rule, verbs, extra_verbs);
            }
        }
        if !rule.non_resource_urls.is_empty() {
            push_url_rule(strings, pools, rule, verbs, extra_verbs);
        }
    }

    fn finish(
        mut self,
        mut roles: RoleTable,
        mut bindings: Vec<BindingRecord>,
        mut pairs: Vec<([u32; 3], u32)>,
        rejected_bindings: usize,
    ) -> Result<RbacSnapshot, SnapshotError> {
        // Every span / symbol / set id recorded so far is exact iff the final
        // extents fit `u32` (pools only grow); otherwise reject the snapshot.
        let extents = [
            self.pools.syms.len(),
            self.pools.res_entries.len(),
            self.pools.residual.len(),
            self.pools.url_rules.len(),
            self.rules.len(),
            self.sets.len(),
            pairs.len(),
            roles.text.len(),
        ];
        if self.strings.overflowed() || !extents.iter().all(|&n| fits_u32(n)) {
            return Err(SnapshotError::TooLarge);
        }
        pairs.sort_unstable();
        pairs.dedup();
        // Both maps are filled straight from iterators (no transient
        // `(key, value)` vectors); the grant-key count is one extra pass over
        // the sorted pairs, the index count is the `BTreeMap` length.
        let grant_keys = pairs.chunk_by(|a, b| a.0 == b.0).count();
        let mut grant_sets = Vec::with_capacity(pairs.len());
        let grants = KeyMap::build(
            grant_keys,
            pairs.chunk_by(|a, b| a.0 == b.0).filter_map(|chunk| {
                let &(key, _) = chunk.first()?;
                let start = grant_sets.len();
                grant_sets.extend(chunk.iter().map(|p| p.1));
                Some((key, Span::between(start, grant_sets.len()).pack()))
            }),
        );
        let indexed_pairs = self.index.len();
        let rule_index = KeyMap::build(
            indexed_pairs,
            self.index.iter().map(|(k, m)| (*k, u64::from(*m))),
        );
        // Freeze immutable snapshot buffers so geometric doubling slack is not
        // retained for the lifetime of the published policy snapshot.
        self.strings.shrink_to_fit();
        grant_sets.shrink_to_fit();
        self.sets.shrink_to_fit();
        self.pools.residual.shrink_to_fit();
        self.pools.url_rules.shrink_to_fit();
        self.pools.syms.shrink_to_fit();
        self.pools.res_entries.shrink_to_fit();
        self.rules.shrink_to_fit();
        roles.shrink_to_fit();
        bindings.shrink_to_fit();
        Ok(RbacSnapshot {
            strings: self.strings,
            grants,
            grant_keys,
            rejected_bindings,
            unbound_sets: self.unbound_sets,
            grant_sets,
            rule_index,
            indexed_pairs,
            sets: self.sets,
            residual: self.pools.residual,
            url_rules: self.pools.url_rules,
            syms: self.pools.syms,
            res_entries: self.pools.res_entries,
            rules: self.rules,
            roles,
            bindings,
        })
    }
}

fn index_concrete(
    strings: &mut StrTable,
    index: &mut BTreeMap<[u32; 3], u16>,
    set: u32,
    rule: &Rule,
    verbs: VerbMask,
) {
    for g in &rule.api_groups {
        let g = strings.intern(g);
        for r in &rule.resources {
            let r = strings.intern(r);
            *index.entry([set, g, r]).or_insert(0) |= verbs.bits();
        }
    }
}

fn push_residual(
    strings: &mut StrTable,
    pools: &mut Pools,
    rule: &Rule,
    verbs: VerbMask,
    extra_verbs: Span,
) {
    let mut flags = 0u8;
    let g_start = pools.syms.len();
    for g in &rule.api_groups {
        if g == "*" {
            flags |= GROUP_ALL;
        } else {
            pools.syms.push(strings.intern(g));
        }
    }
    let groups = Span::between(g_start, pools.syms.len());
    let r_start = pools.res_entries.len();
    for r in &rule.resources {
        pools.res_entries.push(res_entry(strings, r));
    }
    let resources = Span::between(r_start, pools.res_entries.len());
    let names = intern_all(strings, &mut pools.syms, &rule.resource_names);
    pools.residual.push(ResidualRule {
        verbs,
        flags,
        extra_verbs,
        groups,
        resources,
        names,
    });
}

fn push_url_rule(
    strings: &mut StrTable,
    pools: &mut Pools,
    rule: &Rule,
    verbs: VerbMask,
    extra_verbs: Span,
) {
    let mut flags = 0u8;
    let exact_start = pools.syms.len();
    for u in &rule.non_resource_urls {
        // Upstream `NonResourceURLMatches`: `*`, exact equality, or a
        // trailing-`*` prefix. Only a URL that *ends with* `*` is a wildcard
        // (`*`, `**`, … match everything); `""` is an exact match for `""`.
        if u.ends_with('*') {
            if u.trim_end_matches('*').is_empty() {
                flags |= URL_ALL;
            }
        } else {
            pools.syms.push(strings.intern(u));
        }
    }
    let exact = Span::between(exact_start, pools.syms.len());
    let prefix_start = pools.syms.len();
    for u in &rule.non_resource_urls {
        let prefix = u.trim_end_matches('*');
        if u.ends_with('*') && !prefix.is_empty() {
            pools.syms.push(strings.intern(prefix));
        }
    }
    let prefixes = Span::between(prefix_start, pools.syms.len());
    pools.url_rules.push(UrlRule {
        verbs,
        flags,
        extra_verbs,
        exact,
        prefixes,
    });
}

fn collect_grants(
    strings: &mut StrTable,
    spec: &BindingSpec,
    set: u32,
    sa_buf: &mut String,
    pairs: &mut Vec<([u32; 3], u32)>,
) {
    let scope = match spec.kind {
        BindingKind::ClusterRoleBinding => NS_CLUSTER,
        // `validate` guarantees a non-empty namespace for a `RoleBinding`.
        BindingKind::RoleBinding => strings.intern(&spec.namespace),
    };
    let binding_namespace = spec.scope_namespace();
    for subject in &spec.subjects {
        let Some(key) = SubjectKey::resolve(subject, binding_namespace) else {
            continue;
        };
        let (kind, sym) = match key {
            SubjectKey::User(name) => (KIND_USER, strings.intern(name)),
            SubjectKey::Group(group) => (KIND_GROUP, strings.intern(group)),
            SubjectKey::ServiceAccount { namespace, name } => {
                sa_buf.clear();
                sa_buf.push_str(SERVICE_ACCOUNT_USERNAME_PREFIX);
                sa_buf.push_str(namespace);
                sa_buf.push(':');
                sa_buf.push_str(name);
                (KIND_USER, strings.intern(sa_buf))
            }
        };
        pairs.push(([kind, sym, scope], set));
    }
}

#[cold]
#[inline(never)]
fn not_found(resource: &str, name: &str) -> String {
    let mut msg = String::with_capacity(48 + name.len());
    msg.push_str(resource);
    msg.push_str(".rbac.authorization.k8s.io ");
    go_quote_into(&mut msg, name);
    msg.push_str(" not found");
    msg
}

#[cold]
#[inline(never)]
fn unsupported_kind(kind: &str) -> String {
    let mut msg = String::from("unsupported role reference kind: ");
    go_quote_into(&mut msg, kind);
    msg
}

/// Upstream `GetRoleReferenceRules` resolution against the role table
/// (`roleRef` already validated, or reported as unsupported kind).
fn resolve_role_ref(
    roles: &RoleTable,
    role_ref: &RoleRefSpec,
    binding_namespace: &str,
) -> Result<u32, String> {
    match RoleKind::from_kind(&role_ref.kind) {
        Some(RoleKind::Role) => roles
            .set(RoleKind::Role, binding_namespace, &role_ref.name)
            .ok_or_else(|| not_found("role", &role_ref.name)),
        Some(RoleKind::ClusterRole) => roles
            .set(RoleKind::ClusterRole, "", &role_ref.name)
            .ok_or_else(|| not_found("clusterrole", &role_ref.name)),
        None => Err(unsupported_kind(&role_ref.kind)),
    }
}

/// Upstream `utilerrors.NewAggregate(errs).Error()` (deduplicated messages).
#[must_use]
pub fn aggregate_errors(errors: &[String]) -> String {
    match errors {
        [] => String::new(),
        [one] => one.clone(),
        many => {
            let mut seen: Vec<&str> = Vec::with_capacity(many.len());
            for e in many {
                if !seen.contains(&e.as_str()) {
                    seen.push(e);
                }
            }
            if let [one] = seen.as_slice() {
                return String::from(*one);
            }
            let mut out = String::from("[");
            out.push_str(&seen.join(", "));
            out.push(']');
            out
        }
    }
}

#[cold]
#[inline(never)]
fn describe_binding(b: &BindingSpec, subject: &SubjectSpec) -> String {
    let mut out = String::with_capacity(128);
    if b.is_cluster() {
        out.push_str("RBAC: allowed by ClusterRoleBinding ");
        go_quote_into(&mut out, &b.name);
    } else {
        out.push_str("RBAC: allowed by RoleBinding ");
        let qualified = [b.name.as_str(), "/", b.namespace.as_str()].concat();
        go_quote_into(&mut out, &qualified);
    }
    out.push_str(" of ");
    out.push_str(&b.role_ref.kind);
    out.push(' ');
    go_quote_into(&mut out, &b.role_ref.name);
    out.push_str(" to ");
    out.push_str(&subject.kind);
    out.push(' ');
    if subject.kind == crate::SERVICE_ACCOUNT_KIND {
        let ns = if subject.namespace.is_empty() {
            b.scope_namespace()
        } else {
            subject.namespace.as_str()
        };
        let qualified = [subject.name.as_str(), "/", ns].concat();
        go_quote_into(&mut out, &qualified);
    } else {
        go_quote_into(&mut out, &subject.name);
    }
    out
}

impl RbacSnapshot {
    /// Empty snapshot (allows nothing).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Size counters.
    #[must_use]
    pub fn stats(&self) -> SnapshotStats {
        SnapshotStats {
            strings: self.strings.len(),
            arena_bytes: self.strings.arena_bytes(),
            rule_sets: self.sets.len(),
            rules: self.rules.len(),
            indexed_pairs: self.indexed_pairs,
            residual_rules: self.residual.len(),
            url_rules: self.url_rules.len(),
            grant_keys: self.grant_keys,
            bindings: self.bindings.len(),
            rejected_bindings: self.rejected_bindings,
            unbound_rule_sets: self.unbound_sets,
        }
    }

    /// Zero-allocation RBAC decision: `Allow` or `NoOpinion` (RBAC never
    /// denies).
    ///
    /// Exactly upstream `RBACAuthorizer`: `system:masters` gets no special
    /// treatment here. The privileged-group bypass is a separate, first-in-chain
    /// authorizer (upstream `reload.go` `kubernetes.io/system-privileged-group`),
    /// so a chain decides its position relative to every other authorizer.
    ///
    /// Subjects are resolved *before* the request symbols: `prepare`
    /// (verb, group, `resource[/sub]`, subresource, name or URL lookups) runs
    /// lazily, at most once, and only when some subject holds a grant key in
    /// scope, so miss-heavy traffic from callers without any grant (anonymous,
    /// unbound users and groups) never pays for it. The reorder cannot change
    /// the decision: `prepare` and every lookup here are pure functions of the
    /// immutable snapshot (`&self`, no interior mutability) and `req`; the
    /// result is still the OR of the same per-subject, per-scope terms in the
    /// same order (user, then groups; cluster scope, then namespace); and the
    /// single cached `Prepared` value is exactly what an eager `prepare`
    /// would have produced, so every set evaluation sees identical inputs.
    #[must_use]
    pub fn authorize(&self, req: &AuthzRequest<'_>) -> Decision {
        self.authorize_lazy(req, false)
    }

    /// Zero-allocation RBAC decision for a resource request whose subresource
    /// is supplied as raw bytes (upstream `impersonation.go:204-210`: valid
    /// percent escapes in `Impersonate-Extra-*` keys can produce non-UTF-8
    /// bytes that must never be lossily substituted with U+FFFD before RBAC
    /// comparison).
    #[must_use]
    pub fn authorize_raw_subresource(
        &self,
        req: &AuthzRequest<'_>,
        subresource_bytes: &[u8],
    ) -> Decision {
        if let Ok(sub) = core::str::from_utf8(subresource_bytes) {
            if let Target::Resource(mut attrs) = req.target {
                attrs.subresource = sub;
                let utf8_req = AuthzRequest {
                    target: Target::Resource(attrs),
                    ..*req
                };
                return self.authorize(&utf8_req);
            }
            return self.authorize(req);
        }
        self.authorize_lazy(req, true)
    }

    /// Subject-first decision: request symbols are prepared lazily (at most
    /// once), only when a subject grant key exists.
    fn authorize_lazy(&self, req: &AuthzRequest<'_>, non_utf8_subresource: bool) -> Decision {
        let ns = if req.namespace.is_empty() {
            None
        } else {
            self.strings.get(req.namespace)
        };
        let mut prepared = None;
        if self.subject_allows(
            KIND_USER,
            req.user.name,
            ns,
            req,
            non_utf8_subresource,
            &mut prepared,
        ) {
            return Decision::Allow;
        }
        for group in req.user.groups {
            if self.subject_allows(
                KIND_GROUP,
                group,
                ns,
                req,
                non_utf8_subresource,
                &mut prepared,
            ) {
                return Decision::Allow;
            }
        }
        Decision::NoOpinion
    }

    /// `true` if [`RbacSnapshot::authorize`] allows `req`.
    #[must_use]
    pub fn allows(&self, req: &AuthzRequest<'_>) -> bool {
        self.authorize(req).is_allowed()
    }

    fn prepare<'r>(&self, req: &AuthzRequest<'r>, non_utf8_subresource: bool) -> Prepared<'r> {
        #[cfg(test)]
        PREPARE_CALLS.with(|c| c.set(c.get() + 1));
        let known = VerbMask::from_verb(req.verb);
        let want = known.map_or(VerbMask::ALL, |bit| bit.union(VerbMask::ALL));
        let custom_verb = if known.is_none() {
            self.strings.get(req.verb)
        } else {
            None
        };
        let query = match req.target {
            Target::Resource(a) => {
                let (combined, sub) = if non_utf8_subresource {
                    // Every interned rule resource in `self.strings` is valid
                    // UTF-8, so exact `resource/sub` and `*/sub` lookups can
                    // never match raw non-UTF-8 bytes; only `ResEntry::All`
                    // (`resources: ["*"]`) can match.
                    (None, None)
                } else if a.subresource.is_empty() {
                    (self.strings.get(a.resource), None)
                } else {
                    (
                        self.strings.lookup3(a.resource, "/", a.subresource),
                        self.strings.get(a.subresource),
                    )
                };
                Query::Resource(ResQuery {
                    group: self.strings.get(a.group),
                    combined,
                    sub,
                    name: self.strings.get(a.name),
                })
            }
            Target::NonResource { path } => Query::NonResource {
                path,
                sym: self.strings.get(path),
            },
        };
        Prepared {
            want: want.bits(),
            custom_verb,
            query,
        }
    }

    /// `true` if subject `(kind, name)` is granted `req` cluster-wide or in
    /// `ns`; `prepared` is the per-decision lazily computed request symbols.
    #[inline]
    fn subject_allows<'r>(
        &self,
        kind: u32,
        name: &str,
        ns: Option<Sym>,
        req: &AuthzRequest<'r>,
        non_utf8_subresource: bool,
        prepared: &mut Option<Prepared<'r>>,
    ) -> bool {
        let Some(subject) = self.strings.get(name) else {
            return false;
        };
        self.grant_allows(
            [kind, subject, NS_CLUSTER],
            req,
            non_utf8_subresource,
            prepared,
        ) || ns.is_some_and(|ns| {
            self.grant_allows([kind, subject, ns], req, non_utf8_subresource, prepared)
        })
    }

    /// Grant-key lookup first; request symbols are prepared (once per
    /// decision) only when the key exists.
    #[inline]
    fn grant_allows<'r>(
        &self,
        key: [u32; 3],
        req: &AuthzRequest<'r>,
        non_utf8_subresource: bool,
        prepared: &mut Option<Prepared<'r>>,
    ) -> bool {
        let Some(packed) = self.grants.get(key) else {
            return false;
        };
        let p = *prepared.get_or_insert_with(|| self.prepare(req, non_utf8_subresource));
        Span::unpack(packed)
            .of(&self.grant_sets)
            .iter()
            .any(|&set| self.set_allows(set, &p))
    }

    fn set_allows(&self, set: u32, p: &Prepared<'_>) -> bool {
        let Some(rs) = self.sets.get(ix(set)) else {
            return false;
        };
        match p.query {
            Query::Resource(q) => {
                if let (Some(g), Some(c)) = (q.group, q.combined) {
                    if self
                        .rule_index
                        .get([set, g, c])
                        .is_some_and(|m| m & u64::from(p.want) != 0)
                    {
                        return true;
                    }
                }
                rs.residual
                    .of(&self.residual)
                    .iter()
                    .any(|r| self.residual_allows(r, p, q))
            }
            Query::NonResource { path, sym } => rs
                .urls
                .of(&self.url_rules)
                .iter()
                .any(|u| self.url_allows(u, p, path, sym)),
        }
    }

    #[inline]
    fn verb_allows(&self, verbs: VerbMask, extra: Span, p: &Prepared<'_>) -> bool {
        verbs.bits() & p.want != 0
            || p.custom_verb
                .is_some_and(|v| extra.of(&self.syms).contains(&v))
    }

    fn residual_allows(&self, r: &ResidualRule, p: &Prepared<'_>, q: ResQuery) -> bool {
        if !self.verb_allows(r.verbs, r.extra_verbs, p) {
            return false;
        }
        let group_ok = r.flags & GROUP_ALL != 0
            || q.group
                .is_some_and(|g| r.groups.of(&self.syms).contains(&g));
        if !group_ok {
            return false;
        }
        let resource_ok = r.resources.of(&self.res_entries).iter().any(|e| match *e {
            ResEntry::All => true,
            ResEntry::Exact(s) => q.combined == Some(s),
            ResEntry::StarSub { full, sub } => q.combined == Some(full) || q.sub == Some(sub),
        });
        resource_ok
            && (r.names.len == 0 || q.name.is_some_and(|n| r.names.of(&self.syms).contains(&n)))
    }

    fn url_allows(&self, u: &UrlRule, p: &Prepared<'_>, path: &str, sym: Option<Sym>) -> bool {
        self.verb_allows(u.verbs, u.extra_verbs, p)
            && (u.flags & URL_ALL != 0
                || sym.is_some_and(|s| u.exact.of(&self.syms).contains(&s))
                || u.prefixes
                    .of(&self.syms)
                    .iter()
                    .any(|&pre| path.starts_with(self.strings.resolve(pre))))
    }

    fn visit_bindings<'s>(&'s self, namespace: &'s str) -> impl Iterator<Item = &'s BindingRecord> {
        let cluster = self.bindings.iter().filter(|b| b.spec.is_cluster());
        let namespaced = self.bindings.iter().filter(move |b| {
            b.spec.kind == BindingKind::RoleBinding
                && !namespace.is_empty()
                && b.spec.namespace == namespace
        });
        cluster.chain(namespaced)
    }

    /// Allocation-free visit of every rule granted to `user` in `namespace`
    /// (the same rule *set* as [`RbacSnapshot::rules_for`], unordered and
    /// possibly repeated), via the compiled grant index. Returns `true` as soon
    /// as `pred` does.
    pub fn any_granted_rule(
        &self,
        user: UserInfo<'_>,
        namespace: &str,
        mut pred: impl FnMut(&Rule) -> bool,
    ) -> bool {
        let ns = if namespace.is_empty() {
            None
        } else {
            self.strings.get(namespace)
        };
        self.subject_any_rule(KIND_USER, user.name, ns, &mut pred)
            || user
                .groups
                .iter()
                .any(|g| self.subject_any_rule(KIND_GROUP, g, ns, &mut pred))
    }

    fn subject_any_rule(
        &self,
        kind: u32,
        name: &str,
        ns: Option<Sym>,
        pred: &mut impl FnMut(&Rule) -> bool,
    ) -> bool {
        let Some(subject) = self.strings.get(name) else {
            return false;
        };
        [Some(NS_CLUSTER), ns].into_iter().flatten().any(|scope| {
            self.grants
                .get([kind, subject, scope])
                .is_some_and(|packed| {
                    Span::unpack(packed)
                        .of(&self.grant_sets)
                        .iter()
                        .any(|&set| self.set_rules(set).iter().any(&mut *pred))
                })
        })
    }

    fn set_rules(&self, set: u32) -> &[Rule] {
        self.sets
            .get(ix(set))
            .map_or(&[][..], |rs| rs.rules.of(&self.rules))
    }

    /// Upstream `DefaultRuleResolver.RulesFor`: every rule granted to `user`
    /// in `namespace` (cluster-wide bindings first), plus resolution errors.
    #[must_use]
    pub fn rules_for<'s>(&'s self, user: UserInfo<'_>, namespace: &'s str) -> RulesFor<'s> {
        let mut out = RulesFor::default();
        for b in self.visit_bindings(namespace) {
            if b.spec.applicable_subject(user).is_none() {
                continue;
            }
            match &b.target {
                Ok(set) => out.rules.extend(self.set_rules(*set)),
                Err(e) => out.errors.push(String::from(&**e)),
            }
        }
        out
    }

    /// `SelfSubjectRulesReview` listing: upstream RBAC `RulesFor` (no
    /// synthetic `system:masters` rules; `incomplete` is always `false` and
    /// role-resolution failures land in `evaluation_error`, upstream
    /// `rbac.go` `RulesFor`).
    #[must_use]
    pub fn list_rules_for(&self, user: UserInfo<'_>, namespace: &str) -> RuleListing {
        let mut out = RuleListing::default();
        let found = self.rules_for(user, namespace);
        for rule in &found.rules {
            if !rule.resources.is_empty() {
                out.resource_rules.push(ResourceRuleInfo {
                    verbs: rule.verbs.clone(),
                    api_groups: rule.api_groups.clone(),
                    resources: rule.resources.clone(),
                    resource_names: rule.resource_names.clone(),
                });
            }
            if !rule.non_resource_urls.is_empty() {
                out.non_resource_rules.push(NonResourceRuleInfo {
                    verbs: rule.verbs.clone(),
                    non_resource_urls: rule.non_resource_urls.clone(),
                });
            }
        }
        out.evaluation_error = aggregate_errors(&found.errors);
        out
    }

    /// Cold path: the same decision as [`RbacSnapshot::authorize`] computed by
    /// upstream's linear `VisitRulesFor`, with upstream reason text.
    #[must_use]
    pub fn explain(&self, req: &AuthzRequest<'_>) -> Explanation {
        self.explain_inner(req, false)
    }

    /// Cold path counterpart of [`RbacSnapshot::authorize_raw_subresource`].
    #[must_use]
    pub fn explain_raw_subresource(
        &self,
        req: &AuthzRequest<'_>,
        subresource_bytes: &[u8],
    ) -> Explanation {
        if let Ok(sub) = core::str::from_utf8(subresource_bytes) {
            if let Target::Resource(mut attrs) = req.target {
                attrs.subresource = sub;
                let utf8_req = AuthzRequest {
                    target: Target::Resource(attrs),
                    ..*req
                };
                return self.explain(&utf8_req);
            }
            return self.explain(req);
        }
        self.explain_inner(req, true)
    }

    fn explain_inner(&self, req: &AuthzRequest<'_>, non_utf8_subresource: bool) -> Explanation {
        let mut errors = Vec::new();
        for b in self.visit_bindings(req.namespace) {
            let Some(subject) = b.spec.applicable_subject(req.user) else {
                continue;
            };
            match &b.target {
                Ok(set) => {
                    let allowed = if non_utf8_subresource {
                        self.set_rules(*set)
                            .iter()
                            .any(|r| r.allows_non_utf8_subresource(req))
                    } else {
                        self.set_rules(*set).iter().any(|r| r.allows(req))
                    };
                    if allowed {
                        return Explanation {
                            decision: Decision::Allow,
                            reason: describe_binding(&b.spec, subject),
                            errors,
                        };
                    }
                }
                Err(e) => errors.push(String::from(&**e)),
            }
        }
        let reason = if errors.is_empty() {
            String::new()
        } else {
            ["RBAC: ", aggregate_errors(&errors).as_str()].concat()
        };
        Explanation {
            decision: Decision::NoOpinion,
            reason,
            errors,
        }
    }

    /// Rules of a role (`ClusterRole` ignores `namespace`).
    #[must_use]
    pub fn role_rules(&self, kind: RoleKind, namespace: &str, name: &str) -> Option<&[Rule]> {
        let namespace = match kind {
            RoleKind::Role => namespace,
            RoleKind::ClusterRole => "",
        };
        self.roles
            .set(kind, namespace, name)
            .map(|set| self.set_rules(set))
    }

    /// Upstream `GetRoleReferenceRules(roleRef, bindingNamespace)`.
    ///
    /// # Errors
    /// Upstream `NotFound` / unsupported-kind message when the reference does
    /// not resolve.
    pub fn role_ref_rules(
        &self,
        role_ref: &RoleRefSpec,
        binding_namespace: &str,
    ) -> Result<&[Rule], String> {
        resolve_role_ref(&self.roles, role_ref, binding_namespace).map(|set| self.set_rules(set))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::ResourceAttrs;

    fn snapshot() -> RbacSnapshot {
        let mut b = SnapshotBuilder::new();
        b.add_cluster_role(
            "reader",
            vec![
                Rule::new(["get", "list"])
                    .groups([""])
                    .resources(["pods", "pods/log"]),
                Rule::new(["get"]).urls(["/healthz", "/apis/*"]),
            ],
        );
        b.add_namespaced_role(
            "dev",
            "secret-a",
            vec![
                Rule::new(["get"])
                    .groups([""])
                    .resources(["secrets"])
                    .names(["a"]),
            ],
        );
        b.add_binding(BindingSpec::cluster(
            "r",
            RoleRefSpec::cluster_role("reader"),
            vec![SubjectSpec::group("readers")],
        ));
        b.add_binding(BindingSpec::namespaced(
            "dev",
            "sa",
            RoleRefSpec::role("secret-a"),
            vec![SubjectSpec::service_account("", "bot")],
        ));
        b.add_binding(BindingSpec::namespaced(
            "dev",
            "broken",
            RoleRefSpec::role("nope"),
            vec![SubjectSpec::user("eve")],
        ));
        b.build()
    }

    #[test]
    fn index_and_residual_paths() {
        let s = snapshot();
        let readers = vec![String::from("readers")];
        let none: Vec<String> = Vec::new();
        let u = UserInfo::new("alice", &readers);
        let pods = AuthzRequest::resource(u, "list", "dev", ResourceAttrs::new("", "pods"));
        assert_eq!(s.authorize(&pods), Decision::Allow);
        let log = AuthzRequest::resource(
            u,
            "get",
            "x",
            ResourceAttrs::new("", "pods").subresource("log").name("p"),
        );
        assert_eq!(s.authorize(&log), Decision::Allow);
        let exec = AuthzRequest::resource(
            u,
            "get",
            "x",
            ResourceAttrs::new("", "pods").subresource("exec"),
        );
        assert_eq!(s.authorize(&exec), Decision::NoOpinion);
        let health = AuthzRequest::non_resource(u, "get", "/apis/apps");
        assert_eq!(s.authorize(&health), Decision::Allow);
        let bot = UserInfo::new("system:serviceaccount:dev:bot", &none);
        let get_a = AuthzRequest::resource(
            bot,
            "get",
            "dev",
            ResourceAttrs::new("", "secrets").name("a"),
        );
        assert_eq!(s.authorize(&get_a), Decision::Allow);
        let list = AuthzRequest::resource(bot, "list", "dev", ResourceAttrs::new("", "secrets"));
        assert_eq!(s.authorize(&list), Decision::NoOpinion);
        let other_ns = AuthzRequest::resource(
            bot,
            "get",
            "prod",
            ResourceAttrs::new("", "secrets").name("a"),
        );
        assert_eq!(s.authorize(&other_ns), Decision::NoOpinion);
        let e = s.explain(&get_a);
        assert_eq!(
            e.reason,
            "RBAC: allowed by RoleBinding \"sa/dev\" of Role \"secret-a\" to ServiceAccount \"bot/dev\""
        );
        let eve = UserInfo::new("eve", &none);
        let denied = s.explain(&AuthzRequest::resource(
            eve,
            "get",
            "dev",
            ResourceAttrs::new("", "pods"),
        ));
        assert_eq!(denied.decision, Decision::NoOpinion);
        assert_eq!(
            denied.reason,
            "RBAC: role.rbac.authorization.k8s.io \"nope\" not found"
        );
        assert!(s.stats().indexed_pairs >= 2);
    }

    /// Measurement probe: request-symbol preparations for a miss-heavy mix
    /// (6 of 9 requests come from subjects holding no grant in scope, 1 from a
    /// granted subject whose rules miss, 2 allow).
    #[test]
    #[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
    fn miss_heavy_authorize_prepare_probe() {
        const ROUNDS: usize = 100;
        let s = snapshot();
        let anon_groups = vec![String::from("system:unauthenticated")];
        let authed = vec![
            String::from("system:authenticated"),
            String::from("tenants"),
        ];
        let readers = vec![String::from("readers")];
        let none: Vec<String> = Vec::new();
        let anon = UserInfo::new("system:anonymous", &anon_groups);
        let stranger = UserInfo::new("stranger", &authed);
        let eve = UserInfo::new("eve", &none);
        let bot = UserInfo::new("system:serviceaccount:dev:bot", &none);
        let alice = UserInfo::new("alice", &readers);
        let reqs = [
            AuthzRequest::resource(anon, "get", "default", ResourceAttrs::new("", "pods")),
            AuthzRequest::non_resource(anon, "get", "/healthz"),
            AuthzRequest::resource(
                stranger,
                "list",
                "kube-system",
                ResourceAttrs::new("", "secrets"),
            ),
            AuthzRequest::non_resource(stranger, "get", "/metrics"),
            AuthzRequest::resource(eve, "get", "dev", ResourceAttrs::new("", "pods")),
            AuthzRequest::resource(
                bot,
                "get",
                "prod",
                ResourceAttrs::new("", "secrets").name("a"),
            ),
            AuthzRequest::resource(alice, "list", "dev", ResourceAttrs::new("", "pods")),
            AuthzRequest::resource(
                alice,
                "create",
                "dev",
                ResourceAttrs::new("", "pods").subresource("exec"),
            ),
            AuthzRequest::non_resource(alice, "get", "/healthz"),
        ];
        let before = PREPARE_CALLS.with(std::cell::Cell::get);
        let mut allowed = 0usize;
        for _ in 0..ROUNDS {
            for req in &reqs {
                allowed += usize::from(s.authorize(req).is_allowed());
            }
        }
        let n = PREPARE_CALLS.with(std::cell::Cell::get) - before;
        assert_eq!(allowed, 2 * ROUNDS);
        const PREPARE_CALLS_BUDGET: usize = usize::MAX; // owner pins after measuring
        assert!(n <= PREPARE_CALLS_BUDGET, "PREPARE_CALLS measured {n}");
        // Subject-first: only alice's 3 requests (group `readers` holds a
        // cluster grant) prepare request symbols; the 6 grant-less ones never do.
        assert_eq!(n, 3 * ROUNDS, "PREPARE_CALLS measured {n}");
    }

    #[test]
    fn empty_non_resource_url_is_exact_not_wildcard() {
        let mut b = SnapshotBuilder::new();
        b.add_cluster_role("empty-url", vec![Rule::new(["get"]).urls([""])]);
        b.add_cluster_role("stars", vec![Rule::new(["get"]).urls(["**"])]);
        b.add_binding(BindingSpec::cluster(
            "e",
            RoleRefSpec::cluster_role("empty-url"),
            vec![SubjectSpec::user("u")],
        ));
        b.add_binding(BindingSpec::cluster(
            "s",
            RoleRefSpec::cluster_role("stars"),
            vec![SubjectSpec::user("star")],
        ));
        let s = b.build();
        let none: Vec<String> = Vec::new();
        let u = UserInfo::new("u", &none);
        for (path, want) in [("", true), ("/healthz", false), ("/", false), ("*", false)] {
            let req = AuthzRequest::non_resource(u, "get", path);
            let got = s.authorize(&req);
            assert_eq!(got.is_allowed(), want, "path {path:?}");
            assert_eq!(
                s.explain(&req).decision,
                got,
                "authorize/explain agree on {path:?}"
            );
        }
        let star = UserInfo::new("star", &none);
        for path in ["", "/healthz", "/x/y"] {
            let req = AuthzRequest::non_resource(star, "get", path);
            assert!(s.authorize(&req).is_allowed());
            assert!(s.explain(&req).decision.is_allowed());
        }
    }

    #[test]
    fn system_masters_is_not_special_in_rbac() {
        let s = snapshot();
        let masters = vec![String::from(crate::SYSTEM_MASTERS)];
        let m = UserInfo::new("root", &masters);
        let req = AuthzRequest::resource(m, "delete", "dev", ResourceAttrs::new("", "nodes"));
        assert_eq!(s.authorize(&req), Decision::NoOpinion);
        assert_eq!(s.explain(&req).decision, Decision::NoOpinion);
        let listing = s.list_rules_for(m, "dev");
        assert!(listing.resource_rules.is_empty() && listing.non_resource_rules.is_empty());
    }

    #[test]
    fn huge_concrete_rules_stay_linear_and_unbound_roles_are_not_indexed() {
        let n = 100usize;
        let groups: Vec<String> = (0..n).map(|i| format!("g{i}.example.com")).collect();
        let resources: Vec<String> = (0..n).map(|i| format!("r{i}")).collect();
        let big = Rule::new(["get", "list"])
            .groups(groups)
            .resources(resources);
        let mut b = SnapshotBuilder::new();
        b.add_cluster_role("big-bound", vec![big.clone()]);
        b.add_cluster_role("big-unbound", vec![big]);
        b.add_binding(BindingSpec::cluster(
            "b",
            RoleRefSpec::cluster_role("big-bound"),
            vec![SubjectSpec::user("u")],
        ));
        let s = b.build();
        let stats = s.stats();
        assert_eq!(
            stats.indexed_pairs, 0,
            "100x100 product is never materialised"
        );
        assert_eq!(
            stats.residual_rules, 1,
            "bound rule evaluated from residual list"
        );
        assert_eq!(stats.unbound_rule_sets, 1);
        assert!(stats.arena_bytes < 4 * 1024, "{stats:?}");
        let none: Vec<String> = Vec::new();
        let u = UserInfo::new("u", &none);
        let hit =
            AuthzRequest::resource(u, "list", "x", ResourceAttrs::new("g42.example.com", "r7"));
        assert!(s.authorize(&hit).is_allowed());
        let miss = AuthzRequest::resource(
            u,
            "delete",
            "x",
            ResourceAttrs::new("g42.example.com", "r7"),
        );
        assert!(!s.authorize(&miss).is_allowed());
        assert_eq!(
            s.role_rules(RoleKind::ClusterRole, "", "big-unbound")
                .map(<[Rule]>::len),
            Some(1),
            "unbound roles stay resolvable for escalation checks"
        );
        // A small concrete rule is still indexed.
        let mut b = SnapshotBuilder::new();
        b.add_cluster_role(
            "small",
            vec![Rule::new(["get"]).groups([""]).resources(["pods"])],
        );
        b.add_binding(BindingSpec::cluster(
            "s",
            RoleRefSpec::cluster_role("small"),
            vec![SubjectSpec::user("u")],
        ));
        assert_eq!(b.build().stats().indexed_pairs, 1);
    }

    #[test]
    fn invalid_bindings_never_publish_grants() {
        let none: Vec<String> = Vec::new();
        let u = UserInfo::new("u", &none);
        let mut b = SnapshotBuilder::new();
        b.add_cluster_role("all", vec![Rule::new(["*"]).groups(["*"]).resources(["*"])]);
        // Empty-namespace Role is dropped; a CRB referencing kind Role is invalid.
        b.add_namespaced_role(
            "",
            "ghost",
            vec![Rule::new(["*"]).groups(["*"]).resources(["*"])],
        );
        // RoleBinding with an empty namespace must not become cluster-wide.
        b.add_binding(BindingSpec::namespaced(
            "",
            "no-ns",
            RoleRefSpec::cluster_role("all"),
            vec![SubjectSpec::user("u")],
        ));
        b.add_binding(BindingSpec::cluster(
            "role-kind",
            RoleRefSpec::role("ghost"),
            vec![SubjectSpec::user("u")],
        ));
        let mut foreign = RoleRefSpec::cluster_role("all");
        foreign.api_group = "evil.example.com".into();
        b.add_binding(BindingSpec::namespaced(
            "ns",
            "foreign",
            foreign,
            vec![SubjectSpec::user("u")],
        ));
        let mut nameless = RoleRefSpec::cluster_role("");
        nameless.name.clear();
        b.add_binding(BindingSpec::cluster(
            "nameless",
            nameless,
            vec![SubjectSpec::user("u")],
        ));
        let s = b.build();
        assert_eq!(s.stats().rejected_bindings, 4);
        assert_eq!(s.stats().grant_keys, 0);
        for ns in ["", "ns", "other"] {
            let req = AuthzRequest::resource(u, "get", ns, ResourceAttrs::new("", "secrets"));
            assert_eq!(s.authorize(&req), Decision::NoOpinion, "ns {ns:?}");
            assert_eq!(s.explain(&req).decision, Decision::NoOpinion);
        }
        let cluster = s.rules_for(u, "ns");
        assert!(cluster.rules.is_empty());
        assert!(
            cluster
                .errors
                .iter()
                .any(|e| e.contains("is invalid: roleRef.kind")),
            "{:?}",
            cluster.errors
        );
        assert_eq!(s.role_rules(RoleKind::Role, "", "ghost"), None);
    }

    #[test]
    fn oversized_snapshots_are_rejected_before_publication() {
        let mut b = SnapshotBuilder::new();
        b.arena_limit = 16;
        b.add_cluster_role(
            "r",
            vec![
                Rule::new(["get"])
                    .groups([""])
                    .resources(["a-very-long-resource-name"]),
            ],
        );
        b.add_binding(BindingSpec::cluster(
            "b",
            RoleRefSpec::cluster_role("r"),
            vec![SubjectSpec::user("u")],
        ));
        let fallback = b.clone().build();
        assert_eq!(b.try_build().unwrap_err(), SnapshotError::TooLarge);
        assert_eq!(
            fallback.stats().bindings,
            0,
            "build() fails closed to empty"
        );
    }

    #[test]
    fn granted_rule_visitor_matches_rules_for() {
        let s = snapshot();
        let readers = vec![String::from("readers")];
        let u = UserInfo::new("alice", &readers);
        let mut seen = 0usize;
        assert!(!s.any_granted_rule(u, "dev", |_| {
            seen += 1;
            false
        }));
        assert_eq!(seen, s.rules_for(u, "dev").rules.len());
        let none: Vec<String> = Vec::new();
        let bot = UserInfo::new("system:serviceaccount:dev:bot", &none);
        assert!(s.any_granted_rule(bot, "dev", |r| r.resources == ["secrets"]));
        assert!(!s.any_granted_rule(bot, "prod", |_| true));
    }

    #[test]
    fn aggregate_error_formatting() {
        assert_eq!(aggregate_errors(&[]), "");
        assert_eq!(aggregate_errors(&["a".into()]), "a");
        assert_eq!(aggregate_errors(&["a".into(), "a".into()]), "a");
        assert_eq!(
            aggregate_errors(&["a".into(), "b".into(), "a".into()]),
            "[a, b]"
        );
    }

    #[test]
    fn snapshot_buffers_are_shrunk_to_fit() {
        let mut b = SnapshotBuilder::new();
        for i in 0..37 {
            let ns = format!("ns-{i}");
            b.add_namespaced_role(
                &ns,
                "editor",
                vec![
                    Rule::new(["get", "list", "custom"])
                        .groups(["", "apps"])
                        .resources(["pods", "*/status"])
                        .names(["a", "b"]),
                    Rule::new(["get"]).urls(["/healthz", "/apis/*"]),
                ],
            );
            b.add_binding(BindingSpec::namespaced(
                ns.as_str(),
                "editor",
                RoleRefSpec::role("editor"),
                vec![SubjectSpec::user(format!("user-{i}"))],
            ));
        }
        let s = b.build();
        assert_eq!(s.strings.spare_capacity_bytes(), 0);
        assert_eq!(s.grant_sets.capacity(), s.grant_sets.len());
        assert_eq!(s.sets.capacity(), s.sets.len());
        assert_eq!(s.residual.capacity(), s.residual.len());
        assert_eq!(s.url_rules.capacity(), s.url_rules.len());
        assert_eq!(s.syms.capacity(), s.syms.len());
        assert_eq!(s.res_entries.capacity(), s.res_entries.len());
        assert_eq!(s.rules.capacity(), s.rules.len());
        assert_eq!(s.roles.text.capacity(), s.roles.text.len());
        assert_eq!(s.roles.keys.capacity(), s.roles.keys.len());
        assert_eq!(s.bindings.capacity(), s.bindings.len());
    }
}
