//! `ValidatingAdmissionPolicy` type checking (upstream
//! `staging/src/k8s.io/apiserver/pkg/admission/plugin/policy/validating/typechecking.go`,
//! v1.37.3), the result the status controller ([`crate::vapstatus`])
//! publishes as `status.typeChecking`.
//!
//! [`check_policy`] resolves the kinds the policy's `matchConstraints`
//! name ([`types_to_check`]), types `object` / `oldObject` with each kind's
//! served schema and `params` with the `paramKind` schema (through a
//! [`PolicySchemaResolver`]), compiles `spec.variables` in order, and type
//! checks every `spec.validations[i].expression` and `messageExpression`
//! with [`rk_cel::check_diagnostics`] (cel-go's checker rules and wording).
//! An expression with issues gets one [`ExpressionWarning`]: for each kind
//! with issues, `<group>/<version>, Kind=<Kind>: <cel-go issues>\n`, joined
//! by `\n`. A kind without a schema is skipped silently, as upstream skips
//! `ErrSchemaNotFound`.
//!
//! Upstream names a schema's root type `<Kind><nanoseconds>`; here it is
//! `<Kind>`, so object type names in warnings lack the (random) digits.
//! Type identity still follows upstream: `object` and `oldObject` share one
//! declaration, while `params` is an independent declaration even when
//! `paramKind` is the matched kind, so `object == params` is an overload
//! error as upstream reports it ([`rk_cel::CelType::assign_type_identity`]).
//!
//! # Work bound
//!
//! One policy's check spends at most [`TYPE_CHECK_BUDGET`] work units:
//! the resolver charges schema documents by size and declarations per node
//! it builds, naming the declaration charges its type names' length, and
//! every expression (and variable) checked against a kind charges its
//! source length. Declarations are shared, not copied: a
//! declaration's object tree is built once per kind and every environment
//! and checked node holds the same `Arc`. Once the budget runs out the
//! check stops and the policy's result is the warnings found so far plus
//! one warning at the expression it stopped at ([`budget_warning`]): a
//! deterministic, visible result that never claims an unchecked expression
//! clean (`typeChecking: {}` would), and the controller moves on to the
//! next policy.

use std::fmt;
use std::sync::Arc;

use rk_api_admissionregistration::{ExpressionWarning, ValidatingAdmissionPolicy};
use rk_cel::{CompileConfig, CompileEnv, ObjectSchema, check_diagnostics};

/// The CEL declaration type a [`PolicySchemaResolver`] returns.
pub use rk_cel::CelType;

/// Upstream `maxTypesToCheck`: kinds resolved per resource rule.
pub const MAX_TYPES_TO_CHECK: usize = 10;

/// Work units one policy's type check may spend (module docs). A unit is
/// one declaration node, 256 schema document bytes, 16 bytes of a
/// declaration type name ([`rk_cel::TYPE_NAME_BYTES_PER_UNIT`]), or one
/// expression source byte checked against one kind; a built-in Deployment
/// costs a few thousand.
pub const TYPE_CHECK_BUDGET: u64 = 500_000;

/// The type check's work budget ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetExceeded;

/// Takes `units` from `budget`, or empties it and fails.
fn charge(budget: &mut u64, units: u64) -> Result<(), BudgetExceeded> {
    match budget.checked_sub(units) {
        Some(rest) => {
            *budget = rest;
            Ok(())
        }
        None => {
            *budget = 0;
            Err(BudgetExceeded)
        }
    }
}

/// A group, version and kind; ordered like upstream `sortGVKList`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gvk {
    /// API group (`""` = core).
    pub group: String,
    /// API version.
    pub version: String,
    /// Kind.
    pub kind: String,
}

impl Gvk {
    /// Builds a [`Gvk`].
    #[must_use]
    pub fn new(group: &str, version: &str, kind: &str) -> Self {
        Self {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
        }
    }

    /// Upstream `GroupVersionKind.Empty()`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.group.is_empty() && self.version.is_empty() && self.kind.is_empty()
    }
}

/// Upstream `GroupVersionKind.String()`: `group/version, Kind=Kind`.
impl fmt::Display for Gvk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}, Kind={}", self.group, self.version, self.kind)
    }
}

/// The served-API view type checking needs (upstream `RESTMapper` and
/// `SchemaResolver`). Implementations must answer from an immutable snapshot
/// and hold no lock the caller could carry across an `.await`.
pub trait PolicySchemaResolver: Send + Sync {
    /// `RESTMapper.KindsFor(group, version, resource)`.
    fn kinds_for(&self, group: &str, version: &str, resource: &str) -> Vec<Gvk>;

    /// The kind's CEL declaration type (`common.SchemaDeclType` of its served
    /// OpenAPI schema, unnamed), or `None` when it has none. Charges
    /// `budget` for its work (document bytes read, nodes built) and stops
    /// with [`BudgetExceeded`] when it runs out.
    ///
    /// # Errors
    /// [`BudgetExceeded`] when `budget` runs out.
    fn decl_type(&self, gvk: &Gvk, budget: &mut u64) -> Result<Option<CelType>, BudgetExceeded>;
}

/// A shared [`PolicySchemaResolver`] (the manager configuration's handle).
#[derive(Clone)]
pub struct PolicySchemaSource(pub Arc<dyn PolicySchemaResolver>);

impl fmt::Debug for PolicySchemaSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PolicySchemaSource")
    }
}

/// Upstream `typesToCheck`: per resource rule (skipped when a group or
/// version is a wildcard; wildcard and subresource names dropped), every
/// sorted group x version x resource is resolved, at most
/// [`MAX_TYPES_TO_CHECK`] kinds per rule (reaching the cap ends the scan);
/// the result is sorted by group, version, kind.
#[must_use]
pub fn types_to_check(
    resolver: &dyn PolicySchemaResolver,
    policy: &ValidatingAdmissionPolicy,
) -> Vec<Gvk> {
    let mut gvks: Vec<Gvk> = Vec::new();
    let Some(mc) = policy.spec.match_constraints.as_deref() else {
        return gvks;
    };
    for named in &mc.resource_rules {
        let rule = &named.rule_with_operations.rule;
        if rule.api_groups.iter().any(|g| g.contains('*'))
            || rule.api_versions.iter().any(|v| v.contains('*'))
        {
            continue;
        }
        let mut groups = rule.api_groups.clone();
        let mut versions = rule.api_versions.clone();
        let mut resources: Vec<String> = rule
            .resources
            .iter()
            .filter(|r| !r.contains(['*', '/']))
            .cloned()
            .collect();
        if groups.is_empty() || versions.is_empty() || resources.is_empty() {
            continue;
        }
        groups.sort();
        versions.sort();
        resources.sort();
        let mut count = 0;
        for group in &groups {
            for version in &versions {
                for resource in &resources {
                    for gvk in resolver.kinds_for(group, version, resource) {
                        if gvk.is_empty() {
                            continue;
                        }
                        if !gvks.contains(&gvk) {
                            gvks.push(gvk);
                        }
                        count += 1;
                        if count == MAX_TYPES_TO_CHECK {
                            gvks.sort();
                            return gvks;
                        }
                    }
                }
            }
        }
    }
    gvks.sort();
    gvks
}

/// Upstream `paramsGVK`: the `paramKind` group-version-kind, empty without
/// one or when its `apiVersion` does not parse.
fn params_gvk(policy: &ValidatingAdmissionPolicy) -> Gvk {
    let Some(pk) = policy.spec.param_kind.as_deref() else {
        return Gvk::new("", "", "");
    };
    let gv = pk.api_version.as_str();
    let (group, version) = match gv.matches('/').count() {
        _ if gv.is_empty() || gv == "/" => ("", ""),
        0 => ("", gv),
        1 => gv.split_once('/').unwrap_or(("", gv)),
        _ => return Gvk::new("", "", ""),
    };
    Gvk::new(group, version, &pk.kind)
}

/// Declaration identity of the matched kinds' `object` / `oldObject`.
const OBJECT_IDENTITY: u32 = 1;
/// Declaration identity of `params` (independent of `object`'s).
const PARAMS_IDENTITY: u32 = 2;

/// Upstream `declType`: the named declaration type of `gvk`, one
/// independent declaration per `identity`.
fn decl_type(
    resolver: &dyn PolicySchemaResolver,
    gvk: &Gvk,
    identity: u32,
    budget: &mut u64,
) -> Result<Option<CelType>, BudgetExceeded> {
    if gvk.is_empty() {
        return Ok(None);
    }
    let Some(ty) = resolver.decl_type(gvk, budget)? else {
        return Ok(None);
    };
    match ty.assign_type_identity(&gvk.kind, identity, budget) {
        Some(ty) => Ok(Some(ty)),
        None => Err(BudgetExceeded),
    }
}

fn named(name: &str, fields: Vec<(&str, CelType)>) -> CelType {
    let mut o = ObjectSchema::new().with_type_name(name);
    for (field, ty) in fields {
        o = o.with_field(field, ty);
    }
    CelType::object(o)
}

fn strings() -> CelType {
    CelType::list(CelType::string())
}

fn string_map() -> CelType {
    CelType::map(CelType::string(), CelType::string())
}

/// Upstream `plugincel.BuildRequestType`.
#[must_use]
pub fn request_type() -> CelType {
    let gvk = || {
        named(
            "kubernetes.GroupVersionKind",
            vec![
                ("group", CelType::string()),
                ("version", CelType::string()),
                ("kind", CelType::string()),
            ],
        )
    };
    let gvr = || {
        named(
            "kubernetes.GroupVersionResource",
            vec![
                ("group", CelType::string()),
                ("version", CelType::string()),
                ("resource", CelType::string()),
            ],
        )
    };
    let user = named(
        "kubernetes.UserInfo",
        vec![
            ("username", CelType::string()),
            ("uid", CelType::string()),
            ("groups", strings()),
            ("extra", CelType::map(CelType::string(), strings())),
        ],
    );
    named(
        "kubernetes.AdmissionRequest",
        vec![
            ("kind", gvk()),
            ("resource", gvr()),
            ("subResource", CelType::string()),
            ("requestKind", gvk()),
            ("requestResource", gvr()),
            ("requestSubResource", CelType::string()),
            ("name", CelType::string()),
            ("namespace", CelType::string()),
            ("operation", CelType::string()),
            ("userInfo", user),
            ("dryRun", CelType::Bool),
            ("options", CelType::Dyn),
        ],
    )
}

/// Upstream `plugincel.BuildNamespaceType`.
#[must_use]
pub fn namespace_type() -> CelType {
    let condition = named(
        "kubernetes.NamespaceCondition",
        vec![
            ("status", CelType::string()),
            ("type", CelType::string()),
            ("lastTransitionTime", CelType::Timestamp),
            ("message", CelType::string()),
            ("reason", CelType::string()),
        ],
    );
    let metadata = named(
        "kubernetes.NamespaceMetadata",
        vec![
            ("name", CelType::string()),
            ("generateName", CelType::string()),
            ("namespace", CelType::string()),
            ("labels", string_map()),
            ("annotations", string_map()),
            ("UID", CelType::string()),
            ("creationTimestamp", CelType::Timestamp),
            ("deletionGracePeriodSeconds", CelType::Int),
            ("deletionTimestamp", CelType::Timestamp),
            ("generation", CelType::Int),
            ("resourceVersion", CelType::string()),
            ("finalizers", strings()),
        ],
    );
    named(
        "kubernetes.Namespace",
        vec![
            ("metadata", metadata),
            (
                "spec",
                named("kubernetes.NamespaceSpec", vec![("finalizers", strings())]),
            ),
            (
                "status",
                named(
                    "kubernetes.NamespaceStatus",
                    vec![
                        ("conditions", CelType::list(condition)),
                        ("phase", CelType::string()),
                    ],
                ),
            ),
        ],
    )
}

/// Upstream `convertCelTypeToDeclType`: a compiled variable's output type as
/// the `variables` field type (primitives, lists and maps kept, anything
/// else `dyn`).
fn variable_field_type(t: &CelType) -> CelType {
    match t {
        CelType::Bool
        | CelType::Bytes { .. }
        | CelType::Double
        | CelType::Duration
        | CelType::Int
        | CelType::Null
        | CelType::String { .. }
        | CelType::Timestamp
        | CelType::Uint => t.clone(),
        CelType::List(ls) => CelType::list(variable_field_type(&ls.elem)),
        CelType::Map(ms) => {
            CelType::map(variable_field_type(&ms.key), variable_field_type(&ms.value))
        }
        _ => CelType::Dyn,
    }
}

/// The type-check environment of one kind (upstream `buildEnvSet` plus the
/// composited `variables`).
fn kind_env(
    object: &CelType,
    params: Option<&CelType>,
    policy: &ValidatingAdmissionPolicy,
    config: &CompileConfig,
    budget: &mut u64,
) -> Result<CompileEnv, BudgetExceeded> {
    let base = |variables: CelType| {
        let mut env = CompileEnv::new(CelType::Dyn)
            .without_self()
            .with_var("namespaceObject", namespace_type())
            .with_var("request", request_type())
            .with_var("object", object.clone())
            .with_var("oldObject", object.clone())
            .with_var("authorizer", CelType::Dyn)
            .with_var("variables", variables);
        if let Some(p) = params {
            env = env.with_var("params", p.clone());
        }
        env
    };
    // Upstream `CompileAndStoreVariables`: each variable is compiled against
    // the ones before it; one that does not compile is typed `dyn`.
    let mut fields: Vec<(String, CelType)> = Vec::new();
    for v in &policy.spec.variables {
        charge(budget, source_units(&v.expression))?;
        let env = base(variables_type(&fields));
        let ty = check_diagnostics(&v.expression, &env, config)
            .ok()
            .and_then(|d| d.output_type().map(variable_field_type))
            .unwrap_or(CelType::Dyn);
        fields.retain(|(name, _)| name != &v.name);
        fields.push((v.name.clone(), ty));
    }
    Ok(base(variables_type(&fields)))
}

/// Work units of checking `expr` against one kind.
fn source_units(expr: &str) -> u64 {
    u64::try_from(expr.len())
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}

fn variables_type(fields: &[(String, CelType)]) -> CelType {
    let mut o = ObjectSchema::new().with_type_name("kubernetes.variables");
    for (name, ty) in fields {
        o = o.with_field(name.clone(), ty.clone());
    }
    CelType::object(o)
}

/// Upstream `TypeChecker.Check`: the policy's expression warnings (empty when
/// every expression type checks cleanly against every resolved kind, or no
/// kind resolves), within [`TYPE_CHECK_BUDGET`] (module docs).
#[must_use]
pub fn check_policy(
    resolver: &dyn PolicySchemaResolver,
    policy: &ValidatingAdmissionPolicy,
) -> Vec<ExpressionWarning> {
    check_policy_within(resolver, policy, TYPE_CHECK_BUDGET)
}

/// [`check_policy`] with a budget of `budget` work units.
#[must_use]
pub fn check_policy_within(
    resolver: &dyn PolicySchemaResolver,
    policy: &ValidatingAdmissionPolicy,
    budget: u64,
) -> Vec<ExpressionWarning> {
    let mut budget = budget;
    let mut warnings = Vec::new();
    // The expression being checked when the budget ran out (during
    // resolution: the first one).
    let mut at = 0;
    let checked = check_into(resolver, policy, &mut budget, &mut warnings, &mut at);
    if checked.is_err() {
        if let Some(field_ref) = expression_fields(policy).nth(at).map(|(f, _)| f) {
            warnings.push(ExpressionWarning {
                field_ref,
                warning: budget_warning(),
            });
        }
    }
    warnings
}

/// The warning that ends a check whose budget ran out.
#[must_use]
pub fn budget_warning() -> String {
    format!(
        "type checking incomplete: the policy exceeds the type-checking work limit \
         ({TYPE_CHECK_BUDGET} units: schemas and expressions too large); this and later \
         expressions were not checked\n"
    )
}

/// The checked expressions in order: `(fieldRef, source)` of every
/// `spec.validations[i].expression` and non-empty `messageExpression`.
fn expression_fields(policy: &ValidatingAdmissionPolicy) -> impl Iterator<Item = (String, &str)> {
    policy
        .spec
        .validations
        .iter()
        .enumerate()
        .flat_map(|(i, v)| {
            let message = (!v.message_expression.is_empty()).then(|| {
                (
                    format!("spec.validations[{i}].messageExpression"),
                    v.message_expression.as_str(),
                )
            });
            core::iter::once((
                format!("spec.validations[{i}].expression"),
                v.expression.as_str(),
            ))
            .chain(message)
        })
}

fn check_into(
    resolver: &dyn PolicySchemaResolver,
    policy: &ValidatingAdmissionPolicy,
    budget: &mut u64,
    warnings: &mut Vec<ExpressionWarning>,
    at: &mut usize,
) -> Result<(), BudgetExceeded> {
    let config = CompileConfig::default();
    let pgvk = params_gvk(policy);
    let params = if pgvk.is_empty() {
        None
    } else {
        Some(decl_type(resolver, &pgvk, PARAMS_IDENTITY, budget)?.unwrap_or(CelType::Dyn))
    };
    let mut envs: Vec<(Gvk, CompileEnv)> = Vec::new();
    for gvk in types_to_check(resolver, policy) {
        let Some(object) = decl_type(resolver, &gvk, OBJECT_IDENTITY, budget)? else {
            continue;
        };
        let env = kind_env(&object, params.as_ref(), policy, &config, budget)?;
        envs.push((gvk, env));
    }
    for (i, (field_ref, expr)) in expression_fields(policy).enumerate() {
        *at = i;
        let warning = check_expression(&envs, expr, &config, budget)?;
        if !warning.is_empty() {
            warnings.push(ExpressionWarning { field_ref, warning });
        }
    }
    Ok(())
}

/// Upstream `CheckExpression` + `TypeCheckingResults.String()`.
fn check_expression(
    envs: &[(Gvk, CompileEnv)],
    expr: &str,
    config: &CompileConfig,
    budget: &mut u64,
) -> Result<String, BudgetExceeded> {
    let mut results: Vec<String> = Vec::new();
    for (gvk, env) in envs {
        charge(budget, source_units(expr))?;
        match check_diagnostics(expr, env, config) {
            Ok(d) if d.is_empty() => {}
            Ok(d) => results.push(format!("{gvk}: {}\n", d.to_celgo_string())),
            // A policy whose expression does not parse fails API validation;
            // should one be stored anyway, report the parse error.
            Err(e) => results.push(format!("{gvk}: ERROR: <input>:1:1: {}\n", e.message())),
        }
    }
    Ok(results.join("\n"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rk_api_admissionregistration::{
        MatchResources, NamedRuleWithOperations, ParamKind, Rule, RuleWithOperations, Validation,
        Variable,
    };

    use super::*;

    /// Kinds and schemas of a tiny served API: `apps/v1` `deployments` and
    /// core `v1` `configmaps`.
    struct Fake;

    impl PolicySchemaResolver for Fake {
        fn kinds_for(&self, group: &str, version: &str, resource: &str) -> Vec<Gvk> {
            match (group, version, resource) {
                ("apps", "v1", "deployments") => vec![Gvk::new("apps", "v1", "Deployment")],
                ("", "v1", "configmaps") => vec![Gvk::new("", "v1", "ConfigMap")],
                ("example.com", "v1", r) => (0..12)
                    .map(|i| Gvk::new("example.com", "v1", &format!("{r}{i:02}")))
                    .collect(),
                _ => Vec::new(),
            }
        }

        fn decl_type(
            &self,
            gvk: &Gvk,
            budget: &mut u64,
        ) -> Result<Option<CelType>, BudgetExceeded> {
            charge(budget, 10)?;
            let spec = ObjectSchema::new().with_field("replicas", CelType::Int);
            let meta = ObjectSchema::new().with_field("name", CelType::string());
            let data = ObjectSchema::new()
                .with_field("data", string_map())
                .with_field("metadata", CelType::object(meta));
            Ok(match gvk.kind.as_str() {
                "Deployment" => Some(CelType::object(
                    ObjectSchema::new().with_field("spec", CelType::object(spec)),
                )),
                "ConfigMap" => Some(CelType::object(data)),
                _ => None,
            })
        }
    }

    /// A served kind whose declaration costs `cost` units to build.
    struct Costly(u64);

    impl PolicySchemaResolver for Costly {
        fn kinds_for(&self, group: &str, version: &str, resource: &str) -> Vec<Gvk> {
            Fake.kinds_for(group, version, resource)
        }

        fn decl_type(
            &self,
            gvk: &Gvk,
            budget: &mut u64,
        ) -> Result<Option<CelType>, BudgetExceeded> {
            charge(budget, self.0)?;
            let mut unbounded = u64::MAX;
            Fake.decl_type(gvk, &mut unbounded)
        }
    }

    fn policy(
        resources: &[(&str, &str, &str)],
        exprs: &[(&str, &str)],
    ) -> ValidatingAdmissionPolicy {
        let mut p = ValidatingAdmissionPolicy::default();
        p.spec.match_constraints = Some(Box::new(MatchResources {
            resource_rules: resources
                .iter()
                .map(|(g, v, r)| NamedRuleWithOperations {
                    rule_with_operations: RuleWithOperations {
                        operations: vec!["CREATE".to_owned()],
                        rule: Rule {
                            api_groups: vec![(*g).to_owned()],
                            api_versions: vec![(*v).to_owned()],
                            resources: vec![(*r).to_owned()],
                            ..Rule::default()
                        },
                    },
                    ..NamedRuleWithOperations::default()
                })
                .collect(),
            ..MatchResources::default()
        }));
        p.spec.validations = exprs
            .iter()
            .map(|(e, m)| Validation {
                expression: (*e).to_owned(),
                message_expression: (*m).to_owned(),
                ..Validation::default()
            })
            .collect();
        p
    }

    const DEPLOYMENTS: (&str, &str, &str) = ("apps", "v1", "deployments");

    #[test]
    fn upstream_controller_cases() {
        let valid = policy(&[DEPLOYMENTS], &[("object.spec.replicas > 1", "")]);
        assert!(check_policy(&Fake, &valid).is_empty());

        let confused = policy(
            &[DEPLOYMENTS],
            &[
                ("object.spec.replicas < 100", ""),
                ("object.spec.replicas > '1'", ""),
            ],
        );
        let w = check_policy(&Fake, &confused);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].field_ref, "spec.validations[1].expression");
        assert_eq!(
            w[0].warning,
            "apps/v1, Kind=Deployment: ERROR: <input>:1:22: found no matching overload for \
             '_>_' applied to '(int, string)'\n | object.spec.replicas > '1'\n | \
             .....................^\n"
        );

        let e2e = policy(
            &[DEPLOYMENTS],
            &[(
                "object.spec.replicas > 1",
                "'wants replicas > 1, got ' + object.spec.replicas",
            )],
        );
        let w = check_policy(&Fake, &e2e);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].field_ref, "spec.validations[0].messageExpression");
        assert!(
            w[0].warning.contains("'_+_' applied to '(string, int)'"),
            "{}",
            w[0].warning
        );
    }

    #[test]
    fn every_resolved_kind_is_checked_and_core_kinds_render_like_go() {
        let p = policy(
            &[DEPLOYMENTS, ("", "v1", "configmaps")],
            &[("object.nope == 1", "")],
        );
        let w = check_policy(&Fake, &p);
        assert_eq!(w.len(), 1);
        let parts: Vec<&str> = w[0].warning.split("\n\n").collect();
        assert_eq!(parts.len(), 2, "{}", w[0].warning);
        assert!(
            parts[0].starts_with("/v1, Kind=ConfigMap: ERROR: <input>:1:7: undefined field 'nope'")
        );
        assert!(
            parts[1].starts_with(
                "apps/v1, Kind=Deployment: ERROR: <input>:1:7: undefined field 'nope'"
            )
        );
    }

    #[test]
    fn unresolvable_kinds_and_wildcards_are_skipped() {
        let p = policy(
            &[("example.org", "v1", "widgets")],
            &[("object.spec.x > '1'", "")],
        );
        assert!(check_policy(&Fake, &p).is_empty());
        let p = policy(
            &[("*", "v1", "deployments")],
            &[("object.spec.replicas > '1'", "")],
        );
        assert!(types_to_check(&Fake, &p).is_empty());
        let p = policy(&[("apps", "v1", "deployments/status")], &[]);
        assert!(types_to_check(&Fake, &p).is_empty());
    }

    #[test]
    fn at_most_ten_kinds_per_rule() {
        let p = policy(&[("example.com", "v1", "w")], &[]);
        let kinds = types_to_check(&Fake, &p);
        assert_eq!(kinds.len(), MAX_TYPES_TO_CHECK);
        assert!(kinds.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn params_and_variables_are_typed() {
        let mut p = policy(
            &[DEPLOYMENTS],
            &[
                ("params.data['k'] == 1", ""),
                ("variables.r > 'x'", ""),
                ("variables.later == 1", ""),
            ],
        );
        p.spec.param_kind = Some(Box::new(ParamKind {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
        }));
        p.spec.variables = vec![Variable {
            name: "r".to_owned(),
            expression: "object.spec.replicas".to_owned(),
        }];
        let w = check_policy(&Fake, &p);
        let refs: Vec<&str> = w.iter().map(|w| w.field_ref.as_str()).collect();
        assert_eq!(
            refs,
            [
                "spec.validations[0].expression",
                "spec.validations[1].expression",
                "spec.validations[2].expression"
            ]
        );
        assert!(
            w[0].warning.contains("'_==_' applied to '(string, int)'"),
            "{}",
            w[0].warning
        );
        assert!(
            w[1].warning.contains("'_>_' applied to '(int, string)'"),
            "{}",
            w[1].warning
        );
        assert!(
            w[2].warning.contains("undefined field 'later'"),
            "{}",
            w[2].warning
        );

        // Without paramKind, `params` is undeclared.
        p.spec.param_kind = None;
        let w = check_policy(&Fake, &p);
        assert!(
            w[0].warning.contains("undeclared reference to 'params'"),
            "{}",
            w[0].warning
        );
    }

    /// RC16FB-03-C: `params` is a declaration independent of `object` even
    /// for the same kind (upstream names them `ConfigMap<n1>` and
    /// `ConfigMap<n2>`), while `object` and `oldObject` share one: upstream
    /// v1.37.3 `TypeChecker` output with the digits stripped.
    #[test]
    fn rc17_fb03c_params_of_the_matched_kind_are_a_distinct_type() {
        let mut p = policy(
            &[("", "v1", "configmaps")],
            &[
                ("object == params", ""),
                ("object == oldObject", ""),
                ("object.metadata == params.metadata", ""),
                ("object.data == params.data", ""),
                ("[object, params].size() > 0", ""),
                ("object.metadata == oldObject.metadata", ""),
            ],
        );
        p.spec.param_kind = Some(Box::new(ParamKind {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
        }));
        let w = check_policy(&Fake, &p);
        let got: Vec<(&str, &str)> = w
            .iter()
            .map(|w| (w.field_ref.as_str(), w.warning.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "spec.validations[0].expression",
                    "/v1, Kind=ConfigMap: ERROR: <input>:1:8: found no matching overload for \
                     '_==_' applied to '(ConfigMap, ConfigMap)'\n | object == params\n | \
                     .......^\n"
                ),
                (
                    "spec.validations[2].expression",
                    "/v1, Kind=ConfigMap: ERROR: <input>:1:17: found no matching overload for \
                     '_==_' applied to '(ConfigMap.metadata, ConfigMap.metadata)'\n | \
                     object.metadata == params.metadata\n | ................^\n"
                ),
                (
                    "spec.validations[4].expression",
                    "/v1, Kind=ConfigMap: ERROR: <input>:1:10: expected type 'ConfigMap' but \
                     found 'ConfigMap'\n | [object, params].size() > 0\n | .........^\n"
                ),
            ]
        );
    }

    /// RC16FB-03-E: a check whose work budget runs out stops: the warnings
    /// found so far are kept and one limit warning marks the expression it
    /// stopped at; the result is the same every time, and a policy that
    /// fits is unaffected.
    #[test]
    fn rc17_fb03e_budget_exhaustion_is_deterministic() {
        let p = policy(
            &[DEPLOYMENTS],
            &[
                ("object.spec.replicas > '1'", ""),
                ("object.spec.replicas > 1", "'n: ' + object.spec.replicas"),
            ],
        );
        // Resolution alone exceeds the budget: the first expression.
        for _ in 0..2 {
            let w = check_policy_within(&Costly(1_000), &p, 999);
            assert_eq!(w.len(), 1);
            assert_eq!(w[0].field_ref, "spec.validations[0].expression");
            assert_eq!(w[0].warning, budget_warning());
        }
        // Resolution fits; the budget runs out at the second expression
        // (27 and 25 units): the first one's warning is kept.
        let w = check_policy_within(&Costly(1_000), &p, 1_000 + 27 + 10);
        let got: Vec<&str> = w.iter().map(|w| w.field_ref.as_str()).collect();
        assert_eq!(
            got,
            [
                "spec.validations[0].expression",
                "spec.validations[1].expression"
            ]
        );
        assert!(w[0].warning.contains("'_>_' applied to '(int, string)'"));
        assert_eq!(w[1].warning, budget_warning());
        // With the default budget the same policy is checked in full.
        let w = check_policy(&Costly(1_000), &p);
        let got: Vec<&str> = w.iter().map(|w| w.field_ref.as_str()).collect();
        assert_eq!(
            got,
            [
                "spec.validations[0].expression",
                "spec.validations[1].messageExpression"
            ]
        );
    }

    /// A served Deployment nested `depth` objects deep under property names
    /// of `len` bytes: each object's type name is `O(depth * len)` long.
    struct Deep(usize, usize);

    impl PolicySchemaResolver for Deep {
        fn kinds_for(&self, group: &str, version: &str, resource: &str) -> Vec<Gvk> {
            Fake.kinds_for(group, version, resource)
        }

        fn decl_type(
            &self,
            _gvk: &Gvk,
            budget: &mut u64,
        ) -> Result<Option<CelType>, BudgetExceeded> {
            charge(budget, u64::try_from(self.0).unwrap_or(u64::MAX))?;
            let field = "n".repeat(self.1);
            let mut ty = CelType::object(ObjectSchema::new().with_field("replicas", CelType::Int));
            for _ in 0..self.0 {
                ty = CelType::object(ObjectSchema::new().with_field(&field, ty));
            }
            Ok(Some(ty))
        }
    }

    /// RC16FB-03-E: upstream's per-object type names are charged by length
    /// before they are built, so a deep schema with long property names
    /// stops at the budget (deterministically) instead of building names
    /// quadratic in its depth.
    #[test]
    fn rc17_fb03e_type_names_are_charged() {
        let p = policy(&[DEPLOYMENTS], &[("object.metadata == null", "")]);
        // 64 levels of 64-byte names: the names alone total over 8000 units.
        for _ in 0..2 {
            let w = check_policy_within(&Deep(64, 64), &p, 5_000);
            assert_eq!(w.len(), 1);
            assert_eq!(w[0].field_ref, "spec.validations[0].expression");
            assert_eq!(w[0].warning, budget_warning());
        }
        // Within the default budget it is checked in full: `metadata` is
        // not a field of this declaration.
        let w = check_policy(&Deep(64, 64), &p);
        assert_eq!(w.len(), 1);
        assert!(w[0].warning.contains("undefined field 'metadata'"), "{w:?}");
    }
}
