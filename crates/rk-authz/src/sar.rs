//! Authorizer chain and the `authorization.k8s.io/v1` review APIs.
//!
//! * [`Attributes`]: the full upstream `authorizer.Attributes` handed to every
//!   authorizer (user `uid` / `extra`, `apiVersion`, field / label selectors
//!   and their parse status) wrapping the borrowed, zero-allocation RBAC view
//!   ([`AuthzRequest`]) that the hot path evaluates.
//! * [`Authorizer`]: zero-allocation [`Authorizer::decide`] for the request hot
//!   path, a cold [`Authorizer::explain`] carrying upstream reason text, and
//!   [`Authorizer::rules_for`] (upstream `RuleResolver`) for
//!   `SelfSubjectRulesReview`.
//! * [`PrivilegedGroups`]: upstream `authorizerfactory.NewPrivilegedGroups`
//!   (`system:masters`), placed **first** in the chain by
//!   [`AuthorizerChain::with_privileged_group`] exactly like upstream
//!   `reload.go` (`kubernetes.io/system-privileged-group`); RBAC itself never
//!   special-cases it.
//! * [`AuthorizerChain`]: upstream `union` — the first `Allow` or `Deny` wins;
//!   if every authorizer returns `NoOpinion` the chain returns `NoOpinion`
//!   (callers treat it as **deny**, [`AuthorizerChain::is_allowed`]) with the
//!   reasons of every authorizer prefixed by its configured name. Its
//!   [`Authorizer::rules_for`] is upstream `union.NewRuleResolvers`.
//! * Review evaluators mirror upstream
//!   `pkg/registry/authorization/{subjectaccessreview,selfsubjectaccessreview,
//!   localsubjectaccessreview,selfsubjectrulesreview}` including validation
//!   (`pkg/apis/authorization/validation`, HTTP 422 with field paths) and
//!   `BuildEvaluationError`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use rk_api_authorization::{
    FieldSelectorAttributes, LabelSelectorAttributes, LocalSubjectAccessReview,
    NonResourceAttributes, NonResourceRule, ResourceAttributes, ResourceRule,
    SelfSubjectAccessReview, SelfSubjectRulesReview, SubjectAccessReview,
    SubjectAccessReviewStatus, SubjectRulesReviewStatus,
};
use rk_api_meta::ObjectMeta;
use rk_authz_eval::snapshot::aggregate_errors;
use rk_authz_eval::{
    AuthzRequest, Decision, NonResourceRuleInfo, RbacSnapshot, ResourceAttrs, ResourceRuleInfo,
    UserInfo,
};
use rk_client_api::Identity;

use crate::compile::SnapshotStore;
use crate::selectors::{
    SelectorStatus, field_selector_status, label_selector_status, selector_evaluation_errors,
    validate_field_selector, validate_label_selector,
};
use crate::user_info;

/// Name of the first-in-chain privileged-group authorizer (upstream
/// `reload.go`).
pub const SYSTEM_PRIVILEGED_GROUP_AUTHORIZER: &str = "kubernetes.io/system-privileged-group";

/// `user.Info.Extra`, borrowed from whichever source carried it.
#[derive(Clone, Copy, Debug, Default)]
pub enum Extra<'a> {
    /// No extra attributes.
    #[default]
    None,
    /// From an authenticated [`Identity`].
    Identity(&'a BTreeMap<String, Vec<String>>),
    /// From a `SubjectAccessReviewSpec.extra`.
    Review(&'a BTreeMap<String, Option<Vec<String>>>),
}

impl<'a> Extra<'a> {
    /// Values of `key` (`None` when absent).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a [String]> {
        match *self {
            Self::None => None,
            Self::Identity(m) => m.get(key).map(Vec::as_slice),
            Self::Review(m) => m.get(key).map(|v| v.as_deref().unwrap_or_default()),
        }
    }

    /// `true` if there are no extra attributes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        match *self {
            Self::None => true,
            Self::Identity(m) => m.is_empty(),
            Self::Review(m) => m.is_empty(),
        }
    }
}

/// Full user attributes (upstream `user.Info`).
#[derive(Clone, Copy, Debug)]
pub struct Subject<'a> {
    /// Name and groups (the RBAC view).
    pub info: UserInfo<'a>,
    /// Stable UID.
    pub uid: &'a str,
    /// Extra attributes.
    pub extra: Extra<'a>,
}

impl<'a> Subject<'a> {
    /// The authenticated identity.
    #[must_use]
    pub fn from_identity(identity: &'a Identity) -> Self {
        Self {
            info: user_info(identity),
            uid: &identity.uid,
            extra: Extra::Identity(&identity.extra),
        }
    }

    /// A subject with only name and groups.
    #[must_use]
    pub const fn bare(info: UserInfo<'a>) -> Self {
        Self {
            info,
            uid: "",
            extra: Extra::None,
        }
    }
}

/// Full authorizer attributes (upstream `authorizer.Attributes`).
///
/// [`Attributes::request`] is the borrowed RBAC projection evaluated by the
/// zero-allocation hot path; the remaining fields carry every other
/// policy-relevant attribute to webhook / custom authorizers.
#[derive(Clone, Copy, Debug)]
pub struct Attributes<'a> {
    /// RBAC view (user name / groups, verb, namespace, target).
    pub request: AuthzRequest<'a>,
    /// User UID.
    pub uid: &'a str,
    /// User extra attributes.
    pub extra: Extra<'a>,
    /// API version (`*` when an access review leaves it unspecified).
    pub api_version: &'a str,
    /// Field selector as submitted.
    pub field_selector: Option<&'a FieldSelectorAttributes>,
    /// Field selector parse outcome.
    pub field_selector_status: SelectorStatus,
    /// Label selector as submitted.
    pub label_selector: Option<&'a LabelSelectorAttributes>,
    /// Label selector parse outcome.
    pub label_selector_status: SelectorStatus,
    /// Optional raw subresource bytes (e.g. legacy `Impersonate-Extra-*` key
    /// whose percent-decoded bytes are not valid UTF-8, upstream
    /// `impersonation.go:204-210`). When `Some`, RBAC compares against these
    /// raw bytes instead of `request.target.subresource`.
    pub raw_subresource: Option<&'a [u8]>,
}

const _: () = assert!(core::mem::size_of::<Attributes<'static>>() <= 256);

impl<'a> Attributes<'a> {
    /// Attributes carrying only the RBAC view.
    #[must_use]
    pub const fn new(request: AuthzRequest<'a>) -> Self {
        Self {
            request,
            uid: "",
            extra: Extra::None,
            api_version: "",
            field_selector: None,
            field_selector_status: SelectorStatus::Absent,
            label_selector: None,
            label_selector_status: SelectorStatus::Absent,
            raw_subresource: None,
        }
    }

    /// The requesting subject.
    #[must_use]
    pub fn subject(&self) -> Subject<'a> {
        Subject {
            info: self.request.user,
            uid: self.uid,
            extra: self.extra,
        }
    }

    /// Upstream `BuildEvaluationError` selector suffixes.
    #[must_use]
    pub fn selector_errors(&self) -> Vec<String> {
        selector_evaluation_errors(self.field_selector_status, self.label_selector_status)
    }
}

impl<'a> From<AuthzRequest<'a>> for Attributes<'a> {
    fn from(request: AuthzRequest<'a>) -> Self {
        Self::new(request)
    }
}

/// Decision with upstream reason and evaluation error text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizerResult {
    /// Decision.
    pub decision: Decision,
    /// Human-readable reason (`""` when none).
    pub reason: String,
    /// Evaluation error (`""` when none).
    pub error: String,
}

impl AuthorizerResult {
    /// A result without reason or error.
    #[must_use]
    pub fn bare(decision: Decision) -> Self {
        Self {
            decision,
            reason: String::new(),
            error: String::new(),
        }
    }
}

/// Upstream `RuleResolver.RulesFor` result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleResolution {
    /// Resource rules.
    pub resource_rules: Vec<ResourceRuleInfo>,
    /// Non-resource rules.
    pub non_resource_rules: Vec<NonResourceRuleInfo>,
    /// `true` if the listing may be incomplete.
    pub incomplete: bool,
    /// Evaluation error (`""` when none).
    pub error: String,
}

fn wildcard_rules() -> RuleResolution {
    let all = vec![String::from("*")];
    RuleResolution {
        resource_rules: vec![ResourceRuleInfo {
            verbs: all.clone(),
            api_groups: all.clone(),
            resources: all.clone(),
            resource_names: Vec::new(),
        }],
        non_resource_rules: vec![NonResourceRuleInfo {
            verbs: all.clone(),
            non_resource_urls: all,
        }],
        incomplete: false,
        error: String::new(),
    }
}

/// An authorization mode (RBAC, Node, webhook, …) and its rule resolver.
pub trait Authorizer: Send + Sync {
    /// Hot-path decision (implementations should not allocate).
    fn decide(&self, attrs: &Attributes<'_>) -> Decision;

    /// Cold-path decision with upstream reason text (for access reviews and
    /// audit); must agree with [`Authorizer::decide`].
    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        AuthorizerResult::bare(self.decide(attrs))
    }

    /// Upstream `RuleResolver.RulesFor`. The default (an authorizer that
    /// cannot enumerate its policy, like upstream's webhook) reports an
    /// incomplete, empty listing with an error.
    fn rules_for(&self, _user: &Subject<'_>, _namespace: &str) -> RuleResolution {
        RuleResolution {
            incomplete: true,
            error: String::from("authorizer does not support user rule resolution"),
            ..RuleResolution::default()
        }
    }
}

/// Upstream `authorizerfactory.NewAlwaysAllowAuthorizer`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AlwaysAllow;

impl Authorizer for AlwaysAllow {
    fn decide(&self, _attrs: &Attributes<'_>) -> Decision {
        Decision::Allow
    }

    fn rules_for(&self, _user: &Subject<'_>, _namespace: &str) -> RuleResolution {
        wildcard_rules()
    }
}

/// Upstream `authorizerfactory.NewAlwaysDenyAuthorizer`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AlwaysDeny;

impl Authorizer for AlwaysDeny {
    fn decide(&self, _attrs: &Attributes<'_>) -> Decision {
        Decision::NoOpinion
    }

    fn explain(&self, _attrs: &Attributes<'_>) -> AuthorizerResult {
        AuthorizerResult {
            decision: Decision::NoOpinion,
            reason: String::from("Everything is forbidden."),
            error: String::new(),
        }
    }

    fn rules_for(&self, _user: &Subject<'_>, _namespace: &str) -> RuleResolution {
        RuleResolution::default()
    }
}

/// Upstream `authorizerfactory.NewPrivilegedGroups`: `Allow` for members of
/// any configured group, `NoOpinion` otherwise (no reason).
///
/// Upstream does not register it as a rule resolver, so by default
/// [`Authorizer::rules_for`] contributes nothing; opt in with
/// [`PrivilegedGroups::resolving_rules`] to list wildcard rules for members.
#[derive(Clone, Debug)]
pub struct PrivilegedGroups {
    groups: Vec<String>,
    resolve_rules: bool,
}

impl PrivilegedGroups {
    /// Privileged `groups`.
    #[must_use]
    pub fn new(groups: Vec<String>) -> Self {
        Self {
            groups,
            resolve_rules: false,
        }
    }

    /// `system:masters` (upstream `user.SystemPrivilegedGroup`).
    #[must_use]
    pub fn system_masters() -> Self {
        Self::new(vec![String::from(rk_authz_eval::SYSTEM_MASTERS)])
    }

    /// Also act as a rule resolver (wildcard rules for members).
    #[must_use]
    pub fn resolving_rules(mut self, resolve: bool) -> Self {
        self.resolve_rules = resolve;
        self
    }

    fn is_member(&self, user: UserInfo<'_>) -> bool {
        user.groups.iter().any(|g| self.groups.contains(g))
    }
}

impl Authorizer for PrivilegedGroups {
    fn decide(&self, attrs: &Attributes<'_>) -> Decision {
        if self.is_member(attrs.request.user) {
            Decision::Allow
        } else {
            Decision::NoOpinion
        }
    }

    fn rules_for(&self, user: &Subject<'_>, _namespace: &str) -> RuleResolution {
        if self.resolve_rules && self.is_member(user.info) {
            wildcard_rules()
        } else {
            RuleResolution::default()
        }
    }
}

/// RBAC authorizer over the currently published snapshot.
#[derive(Clone, Debug, Default)]
pub struct RbacAuthorizer {
    store: Arc<SnapshotStore>,
}

impl RbacAuthorizer {
    /// RBAC authorizer reading from `store`.
    #[must_use]
    pub fn new(store: Arc<SnapshotStore>) -> Self {
        Self { store }
    }

    /// Backing snapshot store.
    #[must_use]
    pub fn store(&self) -> &Arc<SnapshotStore> {
        &self.store
    }
}

fn rbac_decide(snapshot: &RbacSnapshot, attrs: &Attributes<'_>) -> Decision {
    match attrs.raw_subresource {
        Some(raw) => snapshot.authorize_raw_subresource(&attrs.request, raw),
        None => snapshot.authorize(&attrs.request),
    }
}

fn rbac_explain(snapshot: &RbacSnapshot, attrs: &Attributes<'_>) -> AuthorizerResult {
    let e = match attrs.raw_subresource {
        Some(raw) => snapshot.explain_raw_subresource(&attrs.request, raw),
        None => snapshot.explain(&attrs.request),
    };
    AuthorizerResult {
        decision: e.decision,
        reason: e.reason,
        error: String::new(),
    }
}

fn rbac_rules_for(snapshot: &RbacSnapshot, user: &Subject<'_>, namespace: &str) -> RuleResolution {
    let listing = snapshot.list_rules_for(user.info, namespace);
    RuleResolution {
        resource_rules: listing.resource_rules,
        non_resource_rules: listing.non_resource_rules,
        incomplete: false,
        error: listing.evaluation_error,
    }
}

impl Authorizer for RbacAuthorizer {
    fn decide(&self, attrs: &Attributes<'_>) -> Decision {
        self.store.with_current(|s| rbac_decide(s, attrs))
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        self.store.with_current(|s| rbac_explain(s, attrs))
    }

    fn rules_for(&self, user: &Subject<'_>, namespace: &str) -> RuleResolution {
        self.store
            .with_current(|s| rbac_rules_for(s, user, namespace))
    }
}

impl Authorizer for RbacSnapshot {
    fn decide(&self, attrs: &Attributes<'_>) -> Decision {
        rbac_decide(self, attrs)
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        rbac_explain(self, attrs)
    }

    fn rules_for(&self, user: &Subject<'_>, namespace: &str) -> RuleResolution {
        rbac_rules_for(self, user, namespace)
    }
}

/// Invalid [`AuthorizerChain`] configuration (upstream apiserver
/// `AuthorizationConfiguration` validation of `authorizers[i].name`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// A named authorizer has an empty name (`authorizers[index].name`).
    EmptyName {
        /// Position in the chain.
        index: usize,
    },
    /// Two authorizers share a name.
    DuplicateName {
        /// Position of the second occurrence.
        index: usize,
        /// The repeated name.
        name: Box<str>,
    },
}

const _: () = assert!(core::mem::size_of::<ChainError>() <= 32);

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName { index } => write!(f, "authorizers[{index}].name: Required value"),
            Self::DuplicateName { index, name } => {
                write!(f, "authorizers[{index}].name: Duplicate value: {name:?}")
            }
        }
    }
}

impl std::error::Error for ChainError {}

/// Upstream union authorizer: first `Allow` / `Deny` wins, default deny.
///
/// Named authorizers ([`AuthorizerChain::named`],
/// [`AuthorizerChain::with_privileged_group`],
/// [`AuthorizerChain::push_named`]) must have non-empty, unique names;
/// anonymous ones ([`AuthorizerChain::new`], [`AuthorizerChain::push`]) are
/// exempt.
#[derive(Clone, Default)]
pub struct AuthorizerChain {
    authorizers: Vec<(String, Arc<dyn Authorizer>)>,
}

impl fmt::Debug for AuthorizerChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizerChain")
            .field(
                "authorizers",
                &self.authorizers.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl AuthorizerChain {
    /// Chain evaluating unnamed `authorizers` in order.
    #[must_use]
    pub fn new(authorizers: Vec<Arc<dyn Authorizer>>) -> Self {
        Self {
            authorizers: authorizers
                .into_iter()
                .map(|a| (String::new(), a))
                .collect(),
        }
    }

    /// Chain evaluating named `authorizers` in order.
    ///
    /// # Errors
    /// [`ChainError`] on an empty or duplicate name.
    pub fn named(authorizers: Vec<(String, Arc<dyn Authorizer>)>) -> Result<Self, ChainError> {
        let mut chain = Self {
            authorizers: Vec::with_capacity(authorizers.len()),
        };
        for (name, a) in authorizers {
            chain.push_named(name, a)?;
        }
        Ok(chain)
    }

    /// Upstream `reload.go` layout: the `system:masters` privileged-group
    /// authorizer ([`SYSTEM_PRIVILEGED_GROUP_AUTHORIZER`]) first, then the
    /// configured named authorizers.
    ///
    /// # Errors
    /// [`ChainError`] on an empty or duplicate name (including a configured
    /// authorizer named [`SYSTEM_PRIVILEGED_GROUP_AUTHORIZER`]).
    pub fn with_privileged_group(
        authorizers: Vec<(String, Arc<dyn Authorizer>)>,
    ) -> Result<Self, ChainError> {
        let mut chain = Self {
            authorizers: Vec::with_capacity(authorizers.len() + 1),
        };
        chain.push_named(
            SYSTEM_PRIVILEGED_GROUP_AUTHORIZER,
            Arc::new(PrivilegedGroups::system_masters()),
        )?;
        for (name, a) in authorizers {
            chain.push_named(name, a)?;
        }
        Ok(chain)
    }

    /// Appends an unnamed (anonymous) authorizer.
    pub fn push(&mut self, authorizer: Arc<dyn Authorizer>) {
        self.authorizers.push((String::new(), authorizer));
    }

    /// Appends a named authorizer.
    ///
    /// # Errors
    /// [`ChainError`] if `name` is empty or already used in this chain (the
    /// chain is left unchanged).
    pub fn push_named(
        &mut self,
        name: impl Into<String>,
        authorizer: Arc<dyn Authorizer>,
    ) -> Result<(), ChainError> {
        let name = name.into();
        let index = self.authorizers.len();
        if name.is_empty() {
            return Err(ChainError::EmptyName { index });
        }
        if self.authorizers.iter().any(|(n, _)| *n == name) {
            return Err(ChainError::DuplicateName {
                index,
                name: name.into_boxed_str(),
            });
        }
        self.authorizers.push((name, authorizer));
        Ok(())
    }

    /// Number of authorizers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.authorizers.len()
    }

    /// `true` if the chain is empty (and therefore denies everything).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.authorizers.is_empty()
    }

    /// Hot-path decision for a bare RBAC view (zero allocation).
    #[must_use]
    pub fn decide_request(&self, req: &AuthzRequest<'_>) -> Decision {
        self.decide(&Attributes::new(*req))
    }

    /// Default-deny verdict: `true` only if some authorizer allows before any
    /// authorizer denies.
    #[must_use]
    pub fn is_allowed(&self, req: &AuthzRequest<'_>) -> bool {
        self.decide_request(req) == Decision::Allow
    }
}

impl Authorizer for AuthorizerChain {
    fn decide(&self, attrs: &Attributes<'_>) -> Decision {
        for (_, a) in &self.authorizers {
            match a.decide(attrs) {
                Decision::NoOpinion => {}
                decided => return decided,
            }
        }
        Decision::NoOpinion
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        let mut reasons: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for (name, a) in &self.authorizers {
            let r = a.explain(attrs);
            if r.decision != Decision::NoOpinion {
                return r;
            }
            if !r.error.is_empty() {
                errors.push(r.error);
            }
            if !r.reason.is_empty() {
                reasons.push(if name.is_empty() {
                    r.reason
                } else {
                    [name.as_str(), ": ", r.reason.as_str()].concat()
                });
            }
        }
        AuthorizerResult {
            decision: Decision::NoOpinion,
            reason: reasons.join("\n"),
            error: aggregate_errors(&errors),
        }
    }

    /// Upstream `union.NewRuleResolvers`: concatenated rules, `incomplete`
    /// if any resolver is, aggregated errors.
    fn rules_for(&self, user: &Subject<'_>, namespace: &str) -> RuleResolution {
        let mut out = RuleResolution::default();
        let mut errors: Vec<String> = Vec::new();
        for (_, a) in &self.authorizers {
            let r = a.rules_for(user, namespace);
            out.incomplete |= r.incomplete;
            if !r.error.is_empty() {
                errors.push(r.error);
            }
            out.resource_rules.extend(r.resource_rules);
            out.non_resource_rules.extend(r.non_resource_rules);
        }
        out.error = aggregate_errors(&errors);
        out
    }
}

/// `rk_authz_eval::Authorize` adapter so kernel escalation checks consult the
/// full configured chain. It sees only the RBAC projection (no `uid` /
/// `extra`); the [`crate::escalation`] helpers instead use an adapter that
/// carries the complete authenticated identity.
impl rk_authz_eval::Authorize for AuthorizerChain {
    fn authorize_request(&self, req: &AuthzRequest<'_>) -> Decision {
        self.decide_request(req)
    }
}

/// Upstream `field.Error` type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldErrorKind {
    /// `field.Invalid`.
    Invalid,
    /// `field.Required`.
    Required,
    /// `field.Forbidden`.
    Forbidden,
}

impl FieldErrorKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Invalid => "Invalid value",
            Self::Required => "Required value",
            Self::Forbidden => "Forbidden",
        }
    }
}

/// One field validation failure (upstream `field.Error`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldError {
    /// Error type.
    pub kind: FieldErrorKind,
    /// Field path (`spec.user`).
    pub field: String,
    /// Detail message.
    pub detail: String,
}

/// Review request rejection (upstream `BadRequest` / `Invalid` status errors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReviewError {
    /// HTTP 400 `BadRequest`.
    BadRequest(String),
    /// HTTP 422 `Invalid` with field errors.
    Invalid(Vec<FieldError>),
}

impl ReviewError {
    /// HTTP status code (`400` / `422`).
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::Invalid(_) => 422,
        }
    }
}

impl fmt::Display for ReviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(msg) => f.write_str(msg),
            Self::Invalid(errs) => {
                for (i, e) in errs.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{}: {}: {}", e.field, e.kind.label(), e.detail)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ReviewError {}

fn field_error(errs: &mut Vec<FieldError>, field: &str, detail: &str) {
    errs.push(FieldError {
        kind: FieldErrorKind::Invalid,
        field: field.to_owned(),
        detail: detail.to_owned(),
    });
}

/// The declarative union of `SubjectAccessReviewSpec` /
/// `SelfSubjectAccessReviewSpec` (`+k8s:beta(since: "1.38")=+k8s:unionMember`):
/// exactly one of the two attribute kinds is set (`spec`).
fn validate_attributes(has_resource: bool, has_non_resource: bool, errs: &mut Vec<FieldError>) {
    let detail = match (has_resource, has_non_resource) {
        (true, false) | (false, true) => return,
        (false, false) => "must specify one of: `resourceAttributes`, `nonResourceAttributes`",
        (true, true) => {
            "must specify exactly one of: `resourceAttributes`, `nonResourceAttributes`"
        }
    };
    field_error(errs, "spec", detail);
}

/// Upstream `validateResourceAttributes` (selector validation).
fn validate_resource_attributes(attrs: Option<&ResourceAttributes>, errs: &mut Vec<FieldError>) {
    let Some(attrs) = attrs else {
        return;
    };
    if let Some(sel) = attrs.field_selector.as_deref() {
        validate_field_selector(sel, "spec.resourceAttributes.fieldSelector", errs);
    }
    if let Some(sel) = attrs.label_selector.as_deref() {
        validate_label_selector(sel, "spec.resourceAttributes.labelSelector", errs);
    }
}

/// Upstream `apiequality.Semantic.DeepEqual(metav1.ObjectMeta{}, meta)`:
/// empty and absent maps / slices compare equal (`deep_equal.go`), so
/// `labels: {}`, `annotations: {}`, `finalizers: []`, `ownerReferences: []`
/// and `managedFields: []` are all "empty". `managedFields` is ignored
/// entirely (populated by the field manager before validation).
fn metadata_is_empty(meta: &ObjectMeta, ignore_namespace: bool) -> bool {
    let mut copy = meta.clone();
    if ignore_namespace {
        copy.namespace.clear();
    }
    copy.managed_fields.clear();
    if copy.labels.as_ref().is_some_and(BTreeMap::is_empty) {
        copy.labels = None;
    }
    if copy.annotations.as_ref().is_some_and(BTreeMap::is_empty) {
        copy.annotations = None;
    }
    copy == ObjectMeta::default()
}

fn match_all_version_if_empty(version: &str) -> &str {
    if version.is_empty() { "*" } else { version }
}

/// Upstream `ResourceAttributesFrom`: the full attributes of a resource check
/// (`apiVersion` defaulted to `*`, selectors parsed).
#[must_use]
pub fn resource_attributes<'a>(user: Subject<'a>, attrs: &'a ResourceAttributes) -> Attributes<'a> {
    let field_selector = attrs.field_selector.as_deref();
    let label_selector = attrs.label_selector.as_deref();
    Attributes {
        request: resource_request(user.info, attrs),
        uid: user.uid,
        extra: user.extra,
        api_version: match_all_version_if_empty(&attrs.version),
        field_selector,
        field_selector_status: field_selector_status(field_selector),
        label_selector,
        label_selector_status: label_selector_status(label_selector),
        raw_subresource: None,
    }
}

/// Upstream `NonResourceAttributesFrom`.
#[must_use]
pub fn non_resource_attributes<'a>(
    user: Subject<'a>,
    attrs: &'a NonResourceAttributes,
) -> Attributes<'a> {
    Attributes {
        uid: user.uid,
        extra: user.extra,
        ..Attributes::new(non_resource_request(user.info, attrs))
    }
}

/// The borrowed RBAC view of a resource check.
#[must_use]
pub fn resource_request<'a>(user: UserInfo<'a>, attrs: &'a ResourceAttributes) -> AuthzRequest<'a> {
    AuthzRequest::resource(
        user,
        &attrs.verb,
        &attrs.namespace,
        ResourceAttrs {
            group: &attrs.group,
            resource: &attrs.resource,
            subresource: &attrs.subresource,
            name: &attrs.name,
        },
    )
}

/// The borrowed RBAC view of a non-resource check.
#[must_use]
pub fn non_resource_request<'a>(
    user: UserInfo<'a>,
    attrs: &'a NonResourceAttributes,
) -> AuthzRequest<'a> {
    AuthzRequest::non_resource(user, &attrs.verb, &attrs.path)
}

fn review_status(
    authz: &dyn Authorizer,
    user: Subject<'_>,
    resource: Option<&ResourceAttributes>,
    non_resource: Option<&NonResourceAttributes>,
) -> SubjectAccessReviewStatus {
    let attrs = match (resource, non_resource) {
        (Some(ra), _) => resource_attributes(user, ra),
        (None, Some(nra)) => non_resource_attributes(user, nra),
        (None, None) => {
            return SubjectAccessReviewStatus::default();
        }
    };
    let result = authz.explain(&attrs);
    // Upstream `BuildEvaluationError`: the authorizer error (when non-empty)
    // then every selector error, joined with "; ". Appended in place onto the
    // authorizer's error `String` instead of collecting a per-review `Vec`
    // (which allocated on EVERY review) and `join`ing it.
    let mut evaluation_error = result.error;
    let mut has_part = !evaluation_error.is_empty();
    for selector_error in attrs.selector_errors() {
        if has_part {
            evaluation_error.push_str("; ");
        }
        evaluation_error.push_str(&selector_error);
        has_part = true;
    }
    SubjectAccessReviewStatus {
        allowed: result.decision == Decision::Allow,
        denied: result.decision == Decision::Deny,
        reason: result.reason,
        evaluation_error,
        ..SubjectAccessReviewStatus::default()
    }
}

fn review_subject(spec: &rk_api_authorization::SubjectAccessReviewSpec) -> Subject<'_> {
    Subject {
        info: UserInfo::new(&spec.user, &spec.groups),
        uid: &spec.uid,
        extra: spec.extra.as_ref().map_or(Extra::None, Extra::Review),
    }
}

/// Upstream `ValidateSubjectAccessReviewSpec`.
fn validate_sar_spec(
    spec: &rk_api_authorization::SubjectAccessReviewSpec,
    errs: &mut Vec<FieldError>,
) {
    validate_attributes(
        spec.resource_attributes.is_some(),
        spec.non_resource_attributes.is_some(),
        errs,
    );
    if spec.user.is_empty() && spec.groups.is_empty() {
        field_error(
            errs,
            "spec.user",
            "at least one of user or group must be specified",
        );
    }
    validate_resource_attributes(spec.resource_attributes.as_deref(), errs);
}

/// Evaluates a `SubjectAccessReview` (any user / groups named in the spec).
///
/// # Errors
/// [`ReviewError::Invalid`] on upstream validation failures.
pub fn subject_access_review(
    authz: &dyn Authorizer,
    mut review: SubjectAccessReview,
) -> Result<SubjectAccessReview, ReviewError> {
    // `ConditionalAuthorization` is off: the opt-in is cleared, so the
    // review falls back to an unconditional decision.
    review.spec.authorization_options = None;
    let mut errs = Vec::new();
    validate_sar_spec(&review.spec, &mut errs);
    if !metadata_is_empty(&review.metadata, false) {
        field_error(&mut errs, "metadata", "must be empty");
    }
    if !errs.is_empty() {
        return Err(ReviewError::Invalid(errs));
    }
    let spec = &review.spec;
    let status = review_status(
        authz,
        review_subject(spec),
        spec.resource_attributes.as_deref(),
        spec.non_resource_attributes.as_deref(),
    );
    review.status = status;
    Ok(review)
}

/// Evaluates a `SelfSubjectAccessReview` for the authenticated `identity`.
///
/// # Errors
/// [`ReviewError::Invalid`] on upstream validation failures (including
/// non-empty `metadata` and invalid selectors).
pub fn self_subject_access_review(
    authz: &dyn Authorizer,
    identity: &Identity,
    mut review: SelfSubjectAccessReview,
) -> Result<SelfSubjectAccessReview, ReviewError> {
    review.spec.authorization_options = None;
    let mut errs = Vec::new();
    validate_attributes(
        review.spec.resource_attributes.is_some(),
        review.spec.non_resource_attributes.is_some(),
        &mut errs,
    );
    validate_resource_attributes(review.spec.resource_attributes.as_deref(), &mut errs);
    if !metadata_is_empty(&review.metadata, false) {
        field_error(&mut errs, "metadata", "must be empty");
    }
    if !errs.is_empty() {
        return Err(ReviewError::Invalid(errs));
    }
    let status = review_status(
        authz,
        Subject::from_identity(identity),
        review.spec.resource_attributes.as_deref(),
        review.spec.non_resource_attributes.as_deref(),
    );
    review.status = status;
    Ok(review)
}

/// Evaluates a `LocalSubjectAccessReview` posted to `request_namespace`.
///
/// Order mirrors upstream: the generic handler rejects an object namespace
/// that differs from the request (400) and fills an empty one from it, then
/// `ValidateLocalSubjectAccessReview` (422 with field paths, including
/// `spec.resourceAttributes.namespace` ≠ `metadata.namespace`), then the
/// REST-level namespace checks (400).
///
/// # Errors
/// [`ReviewError::BadRequest`] / [`ReviewError::Invalid`] exactly where
/// upstream rejects the review.
pub fn local_subject_access_review(
    authz: &dyn Authorizer,
    request_namespace: &str,
    mut review: LocalSubjectAccessReview,
) -> Result<LocalSubjectAccessReview, ReviewError> {
    review.spec.authorization_options = None;
    if !review.metadata.namespace.is_empty() && review.metadata.namespace != request_namespace {
        return Err(ReviewError::BadRequest(String::from(
            "the namespace of the provided object does not match the namespace sent on the request",
        )));
    }
    if review.metadata.namespace.is_empty() {
        request_namespace.clone_into(&mut review.metadata.namespace);
    }
    let spec = &review.spec;
    let mut errs = Vec::new();
    validate_sar_spec(spec, &mut errs);
    if !metadata_is_empty(&review.metadata, true) {
        field_error(&mut errs, "metadata", "must be empty except for namespace");
    }
    if let Some(attrs) = spec.resource_attributes.as_deref() {
        if attrs.namespace != review.metadata.namespace {
            field_error(
                &mut errs,
                "spec.resourceAttributes.namespace",
                "must match metadata.namespace",
            );
        }
    }
    if spec.non_resource_attributes.is_some() {
        field_error(
            &mut errs,
            "spec.nonResourceAttributes",
            "disallowed on this kind of request",
        );
    }
    if !errs.is_empty() {
        return Err(ReviewError::Invalid(errs));
    }
    if request_namespace.is_empty() {
        return Err(ReviewError::BadRequest(String::from(
            "namespace is required on this type: ",
        )));
    }
    let Some(attrs) = spec.resource_attributes.as_deref() else {
        return Err(ReviewError::BadRequest(String::from(
            "spec.resourceAttributes is required",
        )));
    };
    let status = review_status(authz, review_subject(spec), Some(attrs), None);
    review.status = status;
    Ok(review)
}

/// Evaluates a `SelfSubjectRulesReview` over the configured rule-resolver
/// chain (upstream `union.NewRuleResolvers`: `AlwaysAllow` lists wildcard
/// rules, resolvers that cannot enumerate set `incomplete`, RBAC lists its
/// bindings with role-resolution failures in `evaluationError`).
///
/// # Errors
/// [`ReviewError::BadRequest`] when `spec.namespace` is empty.
pub fn self_subject_rules_review(
    resolver: &dyn Authorizer,
    identity: &Identity,
    mut review: SelfSubjectRulesReview,
) -> Result<SelfSubjectRulesReview, ReviewError> {
    if review.spec.namespace.is_empty() {
        return Err(ReviewError::BadRequest(String::from(
            "no namespace on request",
        )));
    }
    let listing = resolver.rules_for(&Subject::from_identity(identity), &review.spec.namespace);
    review.status = SubjectRulesReviewStatus {
        resource_rules: Some(
            listing
                .resource_rules
                .into_iter()
                .map(|r| ResourceRule {
                    verbs: Some(r.verbs),
                    api_groups: r.api_groups,
                    resources: r.resources,
                    resource_names: r.resource_names,
                })
                .collect(),
        ),
        non_resource_rules: Some(
            listing
                .non_resource_rules
                .into_iter()
                .map(|r| NonResourceRule {
                    verbs: Some(r.verbs),
                    non_resource_urls: r.non_resource_urls,
                })
                .collect(),
        ),
        incomplete: listing.incomplete,
        evaluation_error: listing.error,
    };
    Ok(review)
}

#[cfg(test)]
mod tests {
    use rk_api_meta::{FieldSelectorRequirement, LabelSelectorRequirement};

    use super::*;

    /// Pre-change reference for [`review_status`] (per-review `Vec` + `join`).
    fn review_status_reference(
        authz: &dyn Authorizer,
        user: Subject<'_>,
        resource: Option<&ResourceAttributes>,
        non_resource: Option<&NonResourceAttributes>,
    ) -> SubjectAccessReviewStatus {
        let attrs = match (resource, non_resource) {
            (Some(ra), _) => resource_attributes(user, ra),
            (None, Some(nra)) => non_resource_attributes(user, nra),
            (None, None) => {
                return SubjectAccessReviewStatus::default();
            }
        };
        let result = authz.explain(&attrs);
        let mut evaluation_errors = Vec::with_capacity(3);
        if !result.error.is_empty() {
            evaluation_errors.push(result.error);
        }
        evaluation_errors.extend(attrs.selector_errors());
        SubjectAccessReviewStatus {
            allowed: result.decision == Decision::Allow,
            denied: result.decision == Decision::Deny,
            reason: result.reason,
            evaluation_error: evaluation_errors.join("; "),
            ..SubjectAccessReviewStatus::default()
        }
    }

    /// Authorizer with a fixed explained outcome.
    struct Fixed(Decision, &'static str, &'static str);

    impl Authorizer for Fixed {
        fn decide(&self, _attrs: &Attributes<'_>) -> Decision {
            self.0
        }

        fn explain(&self, _attrs: &Attributes<'_>) -> AuthorizerResult {
            AuthorizerResult {
                decision: self.0,
                reason: self.1.to_owned(),
                error: self.2.to_owned(),
            }
        }
    }

    fn field_req(op: &str, values: &[&str]) -> FieldSelectorRequirement {
        FieldSelectorRequirement {
            key: "spec.nodeName".to_owned(),
            operator: op.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }
    }

    fn label_req(op: &str, values: &[&str]) -> LabelSelectorRequirement {
        LabelSelectorRequirement {
            key: "app".to_owned(),
            operator: op.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }
    }

    /// Field selectors: absent, parsed (raw + requirements), ignored (raw
    /// parse error, bad operator), partially ignored.
    fn field_selectors() -> Vec<Option<Box<FieldSelectorAttributes>>> {
        let raw = |r: &str| {
            Some(Box::new(FieldSelectorAttributes {
                raw_selector: r.to_owned(),
                requirements: Vec::new(),
            }))
        };
        let reqs = |rs: Vec<FieldSelectorRequirement>| {
            Some(Box::new(FieldSelectorAttributes {
                raw_selector: String::new(),
                requirements: rs,
            }))
        };
        vec![
            None,
            raw("spec.nodeName=n1"),
            raw("spec.nodeName"),
            reqs(vec![field_req("In", &["n1"])]),
            reqs(vec![field_req("Exists", &[])]),
            reqs(vec![field_req("In", &["n1"]), field_req("Exists", &[])]),
        ]
    }

    /// Label selectors: absent, parsed, ignored, partially ignored.
    fn label_selectors() -> Vec<Option<Box<LabelSelectorAttributes>>> {
        let reqs = |rs: Vec<LabelSelectorRequirement>| {
            Some(Box::new(LabelSelectorAttributes {
                raw_selector: String::new(),
                requirements: rs,
            }))
        };
        vec![
            None,
            reqs(vec![label_req("In", &["web"])]),
            reqs(vec![label_req("Bogus", &["web"])]),
            reqs(vec![label_req("Exists", &[]), label_req("In", &[])]),
        ]
    }

    /// Every decision x reason x authorizer error.
    fn authorizers() -> Vec<Fixed> {
        let mut out = Vec::new();
        for decision in [Decision::Allow, Decision::Deny, Decision::NoOpinion] {
            for reason in ["", "why"] {
                for error in ["", "boom"] {
                    out.push(Fixed(decision, reason, error));
                }
            }
        }
        out
    }

    /// Every field selector status x label selector status.
    fn resource_cases() -> Vec<ResourceAttributes> {
        let mut out = Vec::new();
        for field in field_selectors() {
            for label in label_selectors() {
                out.push(ResourceAttributes {
                    namespace: "ns".to_owned(),
                    verb: "list".to_owned(),
                    resource: "pods".to_owned(),
                    field_selector: field.clone(),
                    label_selector: label,
                    ..ResourceAttributes::default()
                });
            }
        }
        out
    }

    /// The in-place `BuildEvaluationError` join is byte-identical to the
    /// reference `Vec` + `join("; ")` (and `allowed` / `denied` / `reason`
    /// are untouched) for every decision x reason x authorizer error x field
    /// selector status x label selector status, plus non-resource and
    /// attribute-less reviews.
    #[test]
    fn review_status_matches_reference() {
        let groups = vec!["system:authenticated".to_owned()];
        let subject = Subject::bare(UserInfo::new("alice", &groups));
        let non_resource = NonResourceAttributes {
            path: "/healthz".to_owned(),
            verb: "get".to_owned(),
        };
        let cases = resource_cases();
        let mut multi_part = 0usize;
        for authz in &authorizers() {
            for ra in &cases {
                let got = review_status(authz, subject, Some(ra), None);
                let want = review_status_reference(authz, subject, Some(ra), None);
                assert_eq!(got, want, "{ra:?} {:?} {:?}", authz.0, authz.2);
                if got.evaluation_error.matches("; ").count() >= 2 {
                    multi_part += 1;
                }
            }
            for nra in [Some(&non_resource), None] {
                assert_eq!(
                    review_status(authz, subject, None, nra),
                    review_status_reference(authz, subject, None, nra)
                );
            }
        }
        assert!(multi_part > 0, "no review joined three error parts");
    }
}
