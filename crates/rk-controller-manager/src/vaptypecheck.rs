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

use std::fmt;
use std::sync::Arc;

use rk_api_admissionregistration::{ExpressionWarning, ValidatingAdmissionPolicy};
use rk_cel::{CompileConfig, CompileEnv, ObjectSchema, check_diagnostics};

/// The CEL declaration type a [`PolicySchemaResolver`] returns.
pub use rk_cel::CelType;

/// Upstream `maxTypesToCheck`: kinds resolved per resource rule.
pub const MAX_TYPES_TO_CHECK: usize = 10;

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
    /// OpenAPI schema, unnamed), or `None` when it has none.
    fn decl_type(&self, gvk: &Gvk) -> Option<CelType>;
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

/// Upstream `declType`: the named declaration type of `gvk`.
fn decl_type(resolver: &dyn PolicySchemaResolver, gvk: &Gvk) -> Option<CelType> {
    if gvk.is_empty() {
        return None;
    }
    resolver
        .decl_type(gvk)
        .map(|t| t.assign_type_names(&gvk.kind))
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
) -> CompileEnv {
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
        let env = base(variables_type(&fields));
        let ty = check_diagnostics(&v.expression, &env, config)
            .ok()
            .and_then(|d| d.output_type().map(variable_field_type))
            .unwrap_or(CelType::Dyn);
        fields.retain(|(name, _)| name != &v.name);
        fields.push((v.name.clone(), ty));
    }
    base(variables_type(&fields))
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
/// kind resolves).
#[must_use]
pub fn check_policy(
    resolver: &dyn PolicySchemaResolver,
    policy: &ValidatingAdmissionPolicy,
) -> Vec<ExpressionWarning> {
    let config = CompileConfig::default();
    let pgvk = params_gvk(policy);
    let params = (!pgvk.is_empty()).then(|| decl_type(resolver, &pgvk).unwrap_or(CelType::Dyn));
    let envs: Vec<(Gvk, CompileEnv)> = types_to_check(resolver, policy)
        .into_iter()
        .filter_map(|gvk| {
            let object = decl_type(resolver, &gvk)?;
            let env = kind_env(&object, params.as_ref(), policy, &config);
            Some((gvk, env))
        })
        .collect();
    let mut warnings = Vec::new();
    for (i, v) in policy.spec.validations.iter().enumerate() {
        let exprs = [
            ("expression", v.expression.as_str()),
            ("messageExpression", v.message_expression.as_str()),
        ];
        for (field, expr) in exprs {
            if field == "messageExpression" && expr.is_empty() {
                continue;
            }
            let warning = check_expression(&envs, expr, &config);
            if !warning.is_empty() {
                warnings.push(ExpressionWarning {
                    field_ref: format!("spec.validations[{i}].{field}"),
                    warning,
                });
            }
        }
    }
    warnings
}

/// Upstream `CheckExpression` + `TypeCheckingResults.String()`.
fn check_expression(envs: &[(Gvk, CompileEnv)], expr: &str, config: &CompileConfig) -> String {
    let mut results: Vec<String> = Vec::new();
    for (gvk, env) in envs {
        match check_diagnostics(expr, env, config) {
            Ok(d) if d.is_empty() => {}
            Ok(d) => results.push(format!("{gvk}: {}\n", d.to_celgo_string())),
            // A policy whose expression does not parse fails API validation;
            // should one be stored anyway, report the parse error.
            Err(e) => results.push(format!("{gvk}: ERROR: <input>:1:1: {}\n", e.message())),
        }
    }
    results.join("\n")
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

        fn decl_type(&self, gvk: &Gvk) -> Option<CelType> {
            let spec = ObjectSchema::new().with_field("replicas", CelType::Int);
            let data = ObjectSchema::new().with_field("data", string_map());
            match gvk.kind.as_str() {
                "Deployment" => Some(CelType::object(
                    ObjectSchema::new().with_field("spec", CelType::object(spec)),
                )),
                "ConfigMap" => Some(CelType::object(data)),
                _ => None,
            }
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
}
