//! Request matching shared by admission webhooks and admission policies:
//! upstream `rules.Matcher` (`operations`, `apiGroups`, `apiVersions`,
//! `resources` with `*` / `<res>/*` / `*/<sub>` subresource forms, `scope`),
//! `matchPolicy: Equivalent` (served versions only), `namespaceSelector` (namespace labels, the
//! object itself for `namespaces`, always matching other cluster-scoped
//! resources), `objectSelector` (new **or** old object labels) and policy
//! `matchResources` (`resourceRules` + `resourceNames`,
//! `excludeResourceRules`).

use std::collections::{BTreeMap, BTreeSet};

use rk_api_admissionregistration::{MatchResources, NamedRuleWithOperations, RuleWithOperations};
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, validate_label_selector,
};
use rk_api_meta::{DeleteOptions, LabelSelector};
use rk_client_api::Identity;
use serde_json::Value;

use super::MatchPolicy;
use crate::object::AdmissionOperation;

/// The request coordinates a dynamic admission hook is matched and
/// evaluated against (the `AdmissionRequest` of `AdmissionReview`).
#[derive(Clone, Debug, PartialEq)]
pub struct RequestAttrs {
    /// Unique request id (`request.uid`).
    pub uid: String,
    /// Resource group (`""` = core).
    pub group: String,
    /// Resource version.
    pub version: String,
    /// Plural resource.
    pub resource: String,
    /// Subresource (`""` when none).
    pub subresource: String,
    /// Object kind (e.g. `Pod`).
    pub kind: String,
    /// Object name (may be empty on `CREATE` with `generateName`).
    pub name: String,
    /// Object namespace (`""` for cluster-scoped requests).
    pub namespace: String,
    /// Operation.
    pub operation: AdmissionOperation,
    /// Authenticated caller.
    pub identity: Identity,
    /// `dryRun=All`.
    pub dry_run: bool,
    /// Group / version of `kind` when they differ from the resource's (a
    /// subresource object such as `autoscaling/v1 Scale` on
    /// `apps/v1 deployments/scale`); `None`: `group` / `version`.
    pub kind_gv: Option<(String, String)>,
    /// Every **served** version of `group` / `resource` (the request
    /// version included): the only versions `matchPolicy: Equivalent` may
    /// match a rule at. Empty: the request version only.
    pub served_versions: Vec<String>,
    /// The coordinates the request was actually sent with when it is
    /// presented to a hook at an equivalent version (`requestKind` /
    /// `requestResource` / `requestSubResource`); `None`: this request.
    pub original: Option<Box<RequestCoords>>,
    /// The decoded options of the operation (`request.options`, upstream
    /// `admission.Attributes.GetOperationOptions`).
    pub options: OperationOptions,
}

/// The options a client sent with the admitted operation, as decoded by
/// the endpoint handler: what upstream
/// `pkg/admission/plugin/webhook/request/admissionreview.go` serializes
/// into `request.options` and the CEL `request.options` variable.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum OperationOptions {
    /// The path decodes no client options (internal writes): `request.options`
    /// carries only its type metadata and `dryRun`.
    #[default]
    Implied,
    /// `CreateOptions` / `UpdateOptions`. A PATCH's `PatchOptions` are
    /// converted exactly like upstream `patchToCreateOptions` /
    /// `patchToUpdateOptions` (`endpoints/handlers/patch.go`): `force`
    /// is dropped, the explicit `fieldManager` and `fieldValidation` stay.
    Write {
        /// `fieldManager` as given (`""`: not given; never the User-Agent
        /// fallback the server tracks managed fields under).
        field_manager: String,
        /// `fieldValidation` as given (`""`: not given; never the server
        /// default `Warn`).
        field_validation: &'static str,
        /// How many `dryRun=All` values the client sent: the decoded
        /// `dryRun` list keeps every repeated value (`0` with
        /// [`RequestAttrs::dry_run`] set: one).
        dry_run: u16,
    },
    /// `DeleteOptions` as decoded from the body or the query.
    Delete(Box<DeleteOptions>),
}

const _: () = assert!(core::mem::size_of::<OperationOptions>() <= 48);

/// Group / version / kind and group / version / resource of a request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestCoords {
    /// Kind group.
    pub kind_group: String,
    /// Kind version.
    pub kind_version: String,
    /// Kind.
    pub kind: String,
    /// Resource group.
    pub group: String,
    /// Resource version.
    pub version: String,
    /// Resource.
    pub resource: String,
    /// Subresource.
    pub subresource: String,
}

impl RequestAttrs {
    /// `true` for requests on the `namespaces` resource itself.
    #[must_use]
    pub fn is_namespace_resource(&self) -> bool {
        self.group.is_empty() && self.resource == "namespaces" && self.subresource.is_empty()
    }

    /// `(group, version)` of [`Self::kind`].
    #[must_use]
    pub fn kind_group_version(&self) -> (&str, &str) {
        match &self.kind_gv {
            Some((g, v)) => (g, v),
            None => (&self.group, &self.version),
        }
    }

    /// This request's own coordinates.
    #[must_use]
    pub fn coords(&self) -> RequestCoords {
        let (kg, kv) = self.kind_group_version();
        RequestCoords {
            kind_group: kg.to_owned(),
            kind_version: kv.to_owned(),
            kind: self.kind.clone(),
            group: self.group.clone(),
            version: self.version.clone(),
            resource: self.resource.clone(),
            subresource: self.subresource.clone(),
        }
    }

    /// The coordinates the request was sent with (`requestKind` /
    /// `requestResource`).
    #[must_use]
    pub fn request_coords(&self) -> RequestCoords {
        self.original
            .as_deref()
            .cloned()
            .unwrap_or_else(|| self.coords())
    }

    /// Whether `version` is served for this request's resource.
    #[must_use]
    pub fn serves(&self, version: &str) -> bool {
        version == self.version || self.served_versions.iter().any(|v| v == version)
    }

    /// This request as presented at the equivalent served `version`
    /// (`kind` / `resource` at `version`, `requestKind` / `requestResource`
    /// keeping the original coordinates).
    #[must_use]
    pub fn at_version(&self, version: &str) -> Self {
        let mut out = self.clone();
        if version == self.version {
            return out;
        }
        out.original = Some(Box::new(self.request_coords()));
        version.clone_into(&mut out.version);
        out
    }
}

/// Inputs of one match decision.
#[derive(Clone, Copy, Debug)]
pub struct MatchInputs<'a> {
    /// The request.
    pub req: &'a RequestAttrs,
    /// The (new) object, if any (`None` on `DELETE`).
    pub object: Option<&'a Value>,
    /// The old object, if any (`UPDATE` / `DELETE`).
    pub old_object: Option<&'a Value>,
    /// Labels of the request namespace (`None` when cluster-scoped or the
    /// namespace does not exist).
    pub namespace_labels: Option<&'a BTreeMap<String, String>>,
}

/// `metadata.labels` of a JSON object (empty when absent).
#[must_use]
pub fn labels_of(obj: &Value) -> BTreeMap<String, String> {
    obj.get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

fn any_or(list: &[String], want: &str) -> bool {
    list.iter().any(|v| v == "*" || v == want)
}

fn resource_matches(rules: &[String], resource: &str, sub: &str) -> bool {
    rules.iter().any(|r| {
        let (res, rsub) = r.split_once('/').unwrap_or((r.as_str(), ""));
        (res == "*" || res == resource) && (rsub == "*" || rsub == sub)
    })
}

fn scope_matches(scope: Option<&str>, req: &RequestAttrs) -> bool {
    match scope.unwrap_or("*") {
        "Cluster" => req.namespace.is_empty(),
        "Namespaced" => !req.namespace.is_empty(),
        _ => true,
    }
}

/// Upstream `rules.Matcher.Matches` at the request version.
#[must_use]
pub fn rule_matches(rule: &RuleWithOperations, req: &RequestAttrs) -> bool {
    rule_matches_at(rule, req, &req.version)
}

fn rule_matches_at(rule: &RuleWithOperations, req: &RequestAttrs, version: &str) -> bool {
    let r = &rule.rule;
    any_or(&rule.operations, req.operation.as_str())
        && any_or(&r.api_groups, &req.group)
        && any_or(&r.api_versions, version)
        && resource_matches(&r.resources, &req.resource, &req.subresource)
        && scope_matches(r.scope.as_deref(), req)
}

/// The equivalent **served** version (other than the request's) at which
/// `rule` matches `req`: the first of the rule's `apiVersions` that the
/// resource actually serves. An unserved version named by a rule never
/// matches (so it can neither widen an inclusion nor suppress enforcement
/// through an exclusion).
fn equivalent_version<'r>(rule: &'r RuleWithOperations, req: &RequestAttrs) -> Option<&'r str> {
    rule.rule
        .api_versions
        .iter()
        .map(String::as_str)
        .filter(|v| *v != "*" && *v != req.version && req.serves(v))
        .find(|v| rule_matches_at(rule, req, v))
}

/// The version at which `rules` match `req` under `policy`: the request
/// version for an exact match (preferred), else (`Equivalent`) the first
/// served equivalent version a rule names; `None` when nothing matches.
#[must_use]
pub fn rules_match_version(
    rules: &[RuleWithOperations],
    policy: MatchPolicy,
    req: &RequestAttrs,
) -> Option<String> {
    if rules.iter().any(|r| rule_matches(r, req)) {
        return Some(req.version.clone());
    }
    if policy != MatchPolicy::Equivalent {
        return None;
    }
    rules
        .iter()
        .find_map(|r| equivalent_version(r, req))
        .map(str::to_owned)
}

/// Whether any of `rules` matches `req` under `policy`.
#[must_use]
pub fn rules_match(rules: &[RuleWithOperations], policy: MatchPolicy, req: &RequestAttrs) -> bool {
    rules_match_version(rules, policy, req).is_some()
}

fn selector(sel: &LabelSelector, labels: &BTreeMap<String, String>) -> Result<bool, String> {
    sel.matches(labels)
        .map_err(|e| format!("invalid label selector: {e}"))
}

/// `namespaceSelector`: `None` / empty matches everything; a `namespaces`
/// request matches against the namespace object's own labels; any other
/// cluster-scoped request always matches.
///
/// # Errors
/// An invalid selector.
pub fn namespace_selector_matches(
    sel: Option<&LabelSelector>,
    inp: &MatchInputs<'_>,
) -> Result<bool, String> {
    let Some(sel) = sel.filter(|s| !s.is_empty()) else {
        return Ok(true);
    };
    if inp.req.is_namespace_resource() {
        let obj = inp.object.or(inp.old_object);
        return selector(sel, &obj.map(labels_of).unwrap_or_default());
    }
    if inp.req.namespace.is_empty() {
        return Ok(true);
    }
    let empty = BTreeMap::new();
    selector(sel, inp.namespace_labels.unwrap_or(&empty))
}

/// `objectSelector`: matches when the new **or** the old object's labels
/// match (`None` / empty matches everything).
///
/// # Errors
/// An invalid selector.
pub fn object_selector_matches(
    sel: Option<&LabelSelector>,
    inp: &MatchInputs<'_>,
) -> Result<bool, String> {
    let Some(sel) = sel.filter(|s| !s.is_empty()) else {
        return Ok(true);
    };
    let mut any = false;
    for obj in [inp.object, inp.old_object].into_iter().flatten() {
        any = true;
        if selector(sel, &labels_of(obj))? {
            return Ok(true);
        }
    }
    if any {
        Ok(false)
    } else {
        selector(sel, &BTreeMap::new())
    }
}

fn named_rule_version(
    r: &NamedRuleWithOperations,
    policy: MatchPolicy,
    req: &RequestAttrs,
) -> Option<String> {
    let names_ok = r.resource_names.is_empty() || r.resource_names.contains(&req.name);
    if !names_ok {
        return None;
    }
    rules_match_version(core::slice::from_ref(&r.rule_with_operations), policy, req)
}

/// Policy / binding `matchResources`. `empty_rules_match_all` is `true` for
/// a binding (unset `resourceRules` do not constrain) and `false` for a
/// policy's `matchConstraints` (which must name its resources).
///
/// # Errors
/// An invalid `matchPolicy` or selector.
pub fn match_resources(
    mr: &MatchResources,
    inp: &MatchInputs<'_>,
    empty_rules_match_all: bool,
) -> Result<bool, String> {
    Ok(match_resources_version(mr, inp, empty_rules_match_all)?.is_some())
}

/// [`match_resources`] returning the version the request matched at (the
/// request version, or an equivalent served version under `matchPolicy:
/// Equivalent`); exclusions match at served versions only.
///
/// # Errors
/// An invalid `matchPolicy` or selector.
pub fn match_resources_version(
    mr: &MatchResources,
    inp: &MatchInputs<'_>,
    empty_rules_match_all: bool,
) -> Result<Option<String>, String> {
    let policy = MatchPolicy::parse(mr.match_policy.as_deref())?;
    if !namespace_selector_matches(mr.namespace_selector.as_deref(), inp)?
        || !object_selector_matches(mr.object_selector.as_deref(), inp)?
    {
        return Ok(None);
    }
    let included = if mr.resource_rules.is_empty() {
        empty_rules_match_all.then(|| inp.req.version.clone())
    } else {
        let exact = mr
            .resource_rules
            .iter()
            .find_map(|r| named_rule_version(r, MatchPolicy::Exact, inp.req));
        exact.or_else(|| {
            mr.resource_rules
                .iter()
                .find_map(|r| named_rule_version(r, policy, inp.req))
        })
    };
    let excluded = mr
        .exclude_resource_rules
        .iter()
        .any(|r| named_rule_version(r, policy, inp.req).is_some());
    Ok(included.filter(|_| !excluded))
}

/// Upstream `supportedOperations` (`validation.go`).
const SUPPORTED_OPERATIONS: &[&str] = &["CREATE", "UPDATE", "DELETE", "CONNECT", "*"];
/// Upstream `supportedScopes` (`validation.go`).
const SUPPORTED_SCOPES: &[&str] = &["Cluster", "Namespaced", "*"];
/// Upstream `supportedMatchPolicies` (`validation.go`).
const SUPPORTED_MATCH_POLICIES: &[&str] = &["Exact", "Equivalent"];

/// Validates a single `RuleWithOperations` matching upstream
/// `pkg/apis/admissionregistration/validation/validation.go:validateRuleWithOperations`.
pub fn validate_rule_with_operations(
    rwo: &RuleWithOperations,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    let ops_path = path.child("operations");
    if rwo.operations.is_empty() {
        errs.push(FieldError::required(&ops_path, ""));
    } else {
        if rwo.operations.len() > 1 && rwo.operations.iter().any(|o| o == "*") {
            errs.push(FieldError::invalid(
                &ops_path,
                BadValue::string_list(Some(&rwo.operations)),
                "if '*' is present, must not specify other operations",
            ));
        }
        for (i, op) in rwo.operations.iter().enumerate() {
            if !SUPPORTED_OPERATIONS.contains(&op.as_str()) {
                errs.push(FieldError::not_supported(
                    &ops_path.index(i),
                    op.as_str(),
                    SUPPORTED_OPERATIONS,
                ));
            }
        }
    }

    let r = &rwo.rule;
    let groups_path = path.child("apiGroups");
    if r.api_groups.is_empty() {
        errs.push(FieldError::required(&groups_path, ""));
    } else if r.api_groups.len() > 1 && r.api_groups.iter().any(|g| g == "*") {
        errs.push(FieldError::invalid(
            &groups_path,
            BadValue::string_list(Some(&r.api_groups)),
            "if '*' is present, must not specify other API groups",
        ));
    }

    let versions_path = path.child("apiVersions");
    if r.api_versions.is_empty() {
        errs.push(FieldError::required(&versions_path, ""));
    } else {
        if r.api_versions.len() > 1 && r.api_versions.iter().any(|v| v == "*") {
            errs.push(FieldError::invalid(
                &versions_path,
                BadValue::string_list(Some(&r.api_versions)),
                "if '*' is present, must not specify other API versions",
            ));
        }
        for (i, v) in r.api_versions.iter().enumerate() {
            if v.is_empty() {
                errs.push(FieldError::required(&versions_path.index(i), ""));
            }
        }
    }

    validate_rule_resources(&r.resources, &path.child("resources"), errs);

    if let Some(scope) = r.scope.as_deref() {
        if !SUPPORTED_SCOPES.contains(&scope) {
            errs.push(FieldError::not_supported(
                &path.child("scope"),
                scope,
                SUPPORTED_SCOPES,
            ));
        }
    }
}

/// Validates `Rule.resources` matching upstream `validateResources` (wildcard
/// and subresource syntax + wildcard combination exclusivity).
fn validate_rule_resources(resources: &[String], path: &FieldPath, errs: &mut ErrorList) {
    if resources.is_empty() {
        errs.push(FieldError::required(path, ""));
        return;
    }
    let mut resources_with_wildcard_sub: BTreeSet<&str> = BTreeSet::new();
    let mut subresources_with_wildcard_res: BTreeSet<&str> = BTreeSet::new();
    let mut has_star_star = false;
    let mut star_count = 0usize;
    let mut has_non_sub_other = false;

    for (i, raw) in resources.iter().enumerate() {
        let Some((res, sub)) = parse_and_validate_resource(raw, &path.index(i), errs) else {
            continue;
        };
        match (res, sub) {
            ("*", Some("*")) => has_star_star = true,
            ("*", None) => star_count += 1,
            ("*", Some(s)) => {
                subresources_with_wildcard_res.insert(s);
            }
            (r, Some("*")) => {
                resources_with_wildcard_sub.insert(r);
            }
            (_, None) => has_non_sub_other = true,
            (_, Some(_)) => {}
        }
    }

    if has_star_star && resources.len() > 1 {
        errs.push(FieldError::invalid(
            path,
            BadValue::string_list(Some(resources)),
            "if '*/*' is present, must not specify other resources",
        ));
    }
    if star_count > 0 && (has_non_sub_other || star_count > 1) {
        errs.push(FieldError::invalid(
            path,
            BadValue::string_list(Some(resources)),
            "if '*' is present, must not specify other resources without subresources",
        ));
    }
    check_resource_wildcard_overlaps(
        resources,
        path,
        &resources_with_wildcard_sub,
        &subresources_with_wildcard_res,
        errs,
    );
}

fn parse_and_validate_resource<'a>(
    raw: &'a str,
    item_path: &FieldPath,
    errs: &mut ErrorList,
) -> Option<(&'a str, Option<&'a str>)> {
    if raw.is_empty() {
        errs.push(FieldError::required(item_path, ""));
        return None;
    }
    let (res, sub) = match raw.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (raw, None),
    };
    if res.is_empty() || sub.is_some_and(|s| s.is_empty() || s.contains('/')) {
        errs.push(FieldError::invalid(
            item_path,
            raw,
            "must specify resource or resource/subresource",
        ));
        return None;
    }
    if (res.contains('*') && res != "*") || sub.is_some_and(|s| s.contains('*') && s != "*") {
        errs.push(FieldError::invalid(
            item_path,
            raw,
            "wildcard '*' cannot be combined with other characters",
        ));
        return None;
    }
    Some((res, sub))
}

fn check_resource_wildcard_overlaps(
    resources: &[String],
    path: &FieldPath,
    resources_with_wildcard_sub: &BTreeSet<&str>,
    subresources_with_wildcard_res: &BTreeSet<&str>,
    errs: &mut ErrorList,
) {
    for (i, raw) in resources.iter().enumerate() {
        let (res, sub) = match raw.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (raw.as_str(), None),
        };
        if res != "*" && sub != Some("*") && resources_with_wildcard_sub.contains(res) {
            errs.push(FieldError::invalid(
                &path.index(i),
                raw.as_str(),
                format!("if '{res}/*' is present, must not specify '{raw}'"),
            ));
        }
        if res != "*" {
            if let Some(s) = sub.filter(|&s| s != "*" && subresources_with_wildcard_res.contains(s))
            {
                errs.push(FieldError::invalid(
                    &path.index(i),
                    raw.as_str(),
                    format!("if '*/{s}' is present, must not specify '{raw}'"),
                ));
            }
        }
    }
}

/// Validates a `NamedRuleWithOperations`.
pub fn validate_named_rule_with_operations(
    nr: &NamedRuleWithOperations,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    validate_rule_with_operations(&nr.rule_with_operations, path, errs);
    let names_path = path.child("resourceNames");
    for (i, name) in nr.resource_names.iter().enumerate() {
        if name.is_empty() {
            errs.push(FieldError::required(&names_path.index(i), ""));
        }
    }
}

/// Validates a policy `matchConstraints` or binding `matchResources`.
pub fn validate_match_resources(
    mr: &MatchResources,
    path: &FieldPath,
    require_resource_rules: bool,
    errs: &mut ErrorList,
) {
    errs.append(validate_label_selector(
        mr.namespace_selector.as_deref(),
        &path.child("namespaceSelector"),
    ));
    errs.append(validate_label_selector(
        mr.object_selector.as_deref(),
        &path.child("objectSelector"),
    ));
    if let Some(mp) = mr.match_policy.as_deref() {
        if !SUPPORTED_MATCH_POLICIES.contains(&mp) {
            errs.push(FieldError::not_supported(
                &path.child("matchPolicy"),
                mp,
                SUPPORTED_MATCH_POLICIES,
            ));
        }
    }
    let rr_path = path.child("resourceRules");
    if require_resource_rules && mr.resource_rules.is_empty() {
        errs.push(FieldError::required(&rr_path, ""));
    }
    for (i, r) in mr.resource_rules.iter().enumerate() {
        validate_named_rule_with_operations(r, &rr_path.index(i), errs);
    }
    let ex_path = path.child("excludeResourceRules");
    for (i, r) in mr.exclude_resource_rules.iter().enumerate() {
        validate_named_rule_with_operations(r, &ex_path.index(i), errs);
    }
}

#[cfg(test)]
mod tests {
    use rk_api_admissionregistration::Rule;
    use rk_api_meta::LabelSelectorRequirement;
    use serde_json::json;

    use super::*;

    fn req(group: &str, version: &str, resource: &str, sub: &str, ns: &str) -> RequestAttrs {
        RequestAttrs {
            uid: "u".to_owned(),
            group: group.to_owned(),
            version: version.to_owned(),
            resource: resource.to_owned(),
            subresource: sub.to_owned(),
            kind: "Pod".to_owned(),
            name: "p".to_owned(),
            namespace: ns.to_owned(),
            operation: AdmissionOperation::Create,
            identity: Identity::new("u"),
            dry_run: false,
            kind_gv: None,
            served_versions: Vec::new(),
            original: None,
            options: OperationOptions::Implied,
        }
    }

    fn rule(ops: &[&str], groups: &[&str], versions: &[&str], res: &[&str]) -> RuleWithOperations {
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect();
        RuleWithOperations {
            operations: v(ops),
            rule: Rule {
                api_groups: v(groups),
                api_versions: v(versions),
                resources: v(res),
                scope: None,
            },
        }
    }

    #[test]
    fn resource_and_subresource_forms() {
        let pods = req("", "v1", "pods", "", "default");
        let status = req("", "v1", "pods", "status", "default");
        let r = |res: &[&str]| rule(&["*"], &[""], &["v1"], res);
        assert!(rule_matches(&r(&["pods"]), &pods));
        assert!(!rule_matches(&r(&["pods"]), &status));
        assert!(rule_matches(&r(&["pods/*"]), &status));
        assert!(rule_matches(&r(&["pods/*"]), &pods));
        assert!(rule_matches(&r(&["*/status"]), &status));
        assert!(!rule_matches(&r(&["*/status"]), &pods));
        assert!(rule_matches(&r(&["*"]), &pods));
        assert!(!rule_matches(&r(&["*"]), &status));
        assert!(rule_matches(&r(&["*/*"]), &status));
        let upd = rule(&["UPDATE"], &[""], &["v1"], &["pods"]);
        assert!(!rule_matches(&upd, &pods));
    }

    #[test]
    fn scope_and_equivalent_versions() {
        let mut r = rule(&["CREATE"], &["apps"], &["v1beta1"], &["deployments"]);
        let mut d = req("apps", "v1", "deployments", "", "ns");
        let one = |r: &RuleWithOperations, p, d: &RequestAttrs| {
            rules_match_version(core::slice::from_ref(r), p, d)
        };
        assert_eq!(one(&r, MatchPolicy::Exact, &d), None);
        // v1beta1 is not served: Equivalent never matches an unserved version.
        assert_eq!(one(&r, MatchPolicy::Equivalent, &d), None);
        d.served_versions = vec!["v1".to_owned(), "v1beta1".to_owned()];
        assert_eq!(
            one(&r, MatchPolicy::Equivalent, &d).as_deref(),
            Some("v1beta1")
        );
        assert_eq!(one(&r, MatchPolicy::Exact, &d), None);
        r.rule.scope = Some("Cluster".to_owned());
        assert_eq!(one(&r, MatchPolicy::Equivalent, &d), None);
        r.rule.scope = Some("Namespaced".to_owned());
        assert!(one(&r, MatchPolicy::Equivalent, &d).is_some());
        // An exact match is preferred.
        let exact = rule(&["CREATE"], &["apps"], &["v1"], &["deployments"]);
        assert_eq!(
            rules_match_version(&[r, exact], MatchPolicy::Equivalent, &d).as_deref(),
            Some("v1")
        );
        let at = d.at_version("v1beta1");
        assert_eq!(at.version, "v1beta1");
        assert_eq!(at.request_coords().version, "v1");
        assert_eq!(
            at.original.as_deref().map(|c| c.resource.as_str()),
            Some("deployments")
        );
    }

    #[test]
    fn unserved_exclusions_never_suppress_enforcement() {
        let r = req("apps", "v1", "deployments", "", "ns");
        let inp = MatchInputs {
            req: &r,
            object: None,
            old_object: None,
            namespace_labels: None,
        };
        let named = |v: &str| NamedRuleWithOperations {
            resource_names: Vec::new(),
            rule_with_operations: rule(&["*"], &["apps"], &[v], &["deployments"]),
        };
        let mr = MatchResources {
            resource_rules: vec![named("v1")],
            exclude_resource_rules: vec![named("v9")],
            ..MatchResources::default()
        };
        assert_eq!(
            match_resources_version(&mr, &inp, false)
                .unwrap()
                .as_deref(),
            Some("v1"),
            "an exclusion naming an unserved version must not suppress enforcement"
        );
    }

    #[test]
    fn selectors() {
        let r = req("", "v1", "pods", "", "team-a");
        let obj = json!({"metadata": {"labels": {"app": "web"}}});
        let old = json!({"metadata": {"labels": {"app": "db"}}});
        let ns_labels: BTreeMap<String, String> = [("env".to_owned(), "prod".to_owned())]
            .into_iter()
            .collect();
        let inp = MatchInputs {
            req: &r,
            object: Some(&obj),
            old_object: Some(&old),
            namespace_labels: Some(&ns_labels),
        };
        let sel = |k: &str, v: &str| LabelSelector {
            match_labels: Some([(k.to_owned(), v.to_owned())].into_iter().collect()),
            ..LabelSelector::default()
        };
        assert!(namespace_selector_matches(Some(&sel("env", "prod")), &inp).unwrap());
        assert!(!namespace_selector_matches(Some(&sel("env", "dev")), &inp).unwrap());
        assert!(object_selector_matches(Some(&sel("app", "db")), &inp).unwrap());
        assert!(!object_selector_matches(Some(&sel("app", "x")), &inp).unwrap());
        let bad = LabelSelector {
            match_expressions: vec![LabelSelectorRequirement {
                key: "a".to_owned(),
                operator: "Bogus".to_owned(),
                values: Vec::new(),
            }],
            ..LabelSelector::default()
        };
        assert!(object_selector_matches(Some(&bad), &inp).is_err());

        // A namespaces request matches its own labels; other cluster-scoped
        // resources always match.
        let mut nsr = req("", "v1", "namespaces", "", "");
        nsr.kind = "Namespace".to_owned();
        let ns_obj = json!({"metadata": {"labels": {"env": "dev"}}});
        let inp2 = MatchInputs {
            req: &nsr,
            object: Some(&ns_obj),
            old_object: None,
            namespace_labels: None,
        };
        assert!(namespace_selector_matches(Some(&sel("env", "dev")), &inp2).unwrap());
        let node = req("", "v1", "nodes", "", "");
        let inp3 = MatchInputs {
            req: &node,
            object: None,
            old_object: None,
            namespace_labels: None,
        };
        assert!(namespace_selector_matches(Some(&sel("env", "dev")), &inp3).unwrap());
    }

    #[test]
    fn match_resources_rules_names_and_excludes() {
        let r = req("apps", "v1", "deployments", "", "ns");
        let inp = MatchInputs {
            req: &r,
            object: None,
            old_object: None,
            namespace_labels: None,
        };
        let named = |names: &[&str]| NamedRuleWithOperations {
            resource_names: names.iter().map(|s| (*s).to_owned()).collect(),
            rule_with_operations: rule(&["*"], &["apps"], &["v1"], &["deployments"]),
        };
        let mut mr = MatchResources {
            resource_rules: vec![named(&[])],
            ..MatchResources::default()
        };
        assert!(match_resources(&mr, &inp, false).unwrap());
        mr.resource_rules = vec![named(&["other"])];
        assert!(!match_resources(&mr, &inp, false).unwrap());
        mr.resource_rules = vec![named(&["p"])];
        assert!(match_resources(&mr, &inp, false).unwrap());
        mr.exclude_resource_rules = vec![named(&[])];
        assert!(!match_resources(&mr, &inp, false).unwrap());
        let empty = MatchResources::default();
        assert!(match_resources(&empty, &inp, true).unwrap());
        assert!(!match_resources(&empty, &inp, false).unwrap());
    }
}
