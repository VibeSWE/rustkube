//! `x-kubernetes-validations` of a structural schema compiled into a
//! [`CelTree`]: one [`CompiledRuleSet`] per schema node that declares rules,
//! keeping only the subtrees that lead to a rule.
//!
//! Evaluation walks the custom resource and its previous state together
//! (`oldSelf` correlation as in `apiextensions-apiserver`
//! `pkg/apiserver/schema/cel`): object properties and map values correlate
//! by key, `x-kubernetes-list-type: map` elements by their map keys;
//! elements of atomic / set lists have no `oldSelf`, and a transition rule
//! (one referencing `oldSelf`) placed anywhere below such a list is
//! rejected when the CRD is admitted.
//!
//! KEP-4008 ratcheting: on an unchanged (correlated, deep-equal) value the
//! errors of plain rules are dropped, but transition rules are **always**
//! evaluated and reported (`self > oldSelf` fails on a metadata-only
//! update), exactly like upstream `shouldRatchetError`.
//!
//! Cost: the static estimate of every rule is multiplied by the maximum
//! cardinality of its placement and checked per rule
//! ([`PER_RULE_CARDINALITY_COST_LIMIT`]) and per CRD ([`PER_CRD_COST_LIMIT`]);
//! at runtime one shared budget ([`RUNTIME_COST_BUDGET`]) is threaded
//! through the whole object. The cardinality is upstream's
//! (`apiextensions-apiserver` `getExpressionCost`): the product of the
//! `maxItems` / `maxProperties` of every enclosing list / map when all of
//! them are bounded, otherwise the number of values of the rule's own
//! schema that fit in one request (`max_cardinality`) — every nesting
//! level shares that one 3 MiB body, so two unbounded levels are never
//! multiplied together.

use rk_api_meta::StatusCause;
use rk_api_meta::validation::{BadValue, FieldError, FieldErrorType, FieldPath};
use rk_cel::{
    CelType, CompileConfig, CompiledRuleSet, DEFAULT_PER_CRD_COST_BUDGET, EvalScratch,
    MAX_K8S_OBJECT_BYTES, ProgramCache, RuleFailure, ValidationRuleSpec,
};
use rk_dyndoc::{ValueKind, ValueRef};
use serde_json::{Map, Value};

/// Schema nesting bound of the compiler walk.
const MAX_DEPTH: usize = 128;

/// Upstream `StaticEstimatedCostLimit`: one rule's static cost times the
/// maximum cardinality of its placement.
pub const PER_RULE_CARDINALITY_COST_LIMIT: u64 = DEFAULT_PER_CRD_COST_BUDGET;

/// Upstream `StaticEstimatedCRDCostLimit`: the sum over every rule of the
/// CRD version.
pub const PER_CRD_COST_LIMIT: u64 = 10 * DEFAULT_PER_CRD_COST_BUDGET;

/// Upstream `RuntimeCELCostBudget`: the runtime cost budget shared by every
/// rule evaluation of one object.
pub const RUNTIME_COST_BUDGET: u64 = DEFAULT_PER_CRD_COST_BUDGET;

/// Message of a runtime budget exhaustion.
pub const RUNTIME_BUDGET_EXHAUSTED: &str =
    "validation failed due to running out of cost budget, no further validation rules will be run";

/// A rule compilation failure at schema path `path` (rendered like
/// `spec.versions[0].schema.openAPIV3Schema.properties[spec].x-kubernetes-validations[0].rule`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CelCompileError {
    /// Field path of the offending rule (or of the rule list).
    pub path: String,
    /// The rule source (`""` for a budget error).
    pub rule: String,
    /// Diagnostic.
    pub message: String,
}

#[derive(Clone, Debug)]
struct CelNode {
    /// Schema `type` (the bad value of a failed rule).
    type_name: String,
    rules: Option<CompiledRuleSet>,
    props: Vec<(String, CelNode)>,
    additional: Option<Box<CelNode>>,
    items: Option<Box<CelNode>>,
    /// `x-kubernetes-list-map-keys` of a `map` list (element correlation).
    map_keys: Vec<String>,
    /// Some rule in this subtree references `oldSelf` (unchanged subtrees
    /// without one are skipped: their errors would all be ratcheted).
    transition: bool,
}

/// The compiled `x-kubernetes-validations` of one CRD version.
#[derive(Clone, Debug, Default)]
pub struct CelTree {
    root: Option<CelNode>,
    rule_count: usize,
    total_cost: u64,
}

fn rule_specs(s: &Value) -> Vec<ValidationRuleSpec> {
    let Some(rules) = s.get("x-kubernetes-validations").and_then(Value::as_array) else {
        return Vec::new();
    };
    let str_of = |r: &Value, k: &str| r.get(k).and_then(Value::as_str).map(str::to_owned);
    rules
        .iter()
        .map(|r| ValidationRuleSpec {
            rule: str_of(r, "rule").unwrap_or_default(),
            message: str_of(r, "message").filter(|m| !m.is_empty()),
            message_expression: str_of(r, "messageExpression").filter(|m| !m.is_empty()),
            reason: str_of(r, "reason").filter(|m| !m.is_empty()),
            field_path: str_of(r, "fieldPath").filter(|m| !m.is_empty()),
            optional_old_self: r.get("optionalOldSelf").and_then(Value::as_bool) == Some(true),
        })
        .collect()
}

/// The CEL view of the root schema: `apiVersion`, `kind` and the
/// `metadata.name` / `metadata.generateName` upstream exposes to root rules.
fn root_cel_schema(s: &Value) -> Value {
    let mut s = s.clone();
    if let Value::Object(m) = &mut s {
        let props = m
            .entry("properties")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(p) = props {
            p.entry("apiVersion")
                .or_insert_with(|| serde_json::json!({"type": "string"}));
            p.entry("kind")
                .or_insert_with(|| serde_json::json!({"type": "string"}));
            p.insert(
                "metadata".to_owned(),
                serde_json::json!({"type": "object", "properties": {
                    "name": {"type": "string"},
                    "generateName": {"type": "string"}
                }}),
            );
        }
        m.entry("type")
            .or_insert_with(|| Value::String("object".to_owned()));
    }
    s
}

struct Compiler<'a> {
    cache: ProgramCache,
    config: CompileConfig,
    errs: &'a mut Vec<CelCompileError>,
    rules: usize,
    cost: u64,
}

/// Where a schema node sits: how many values it can have per object and
/// whether its values correlate with a previous version (`oldSelf`).
#[derive(Clone)]
struct Placement {
    /// Product of the `maxItems` / `maxProperties` of the enclosing lists /
    /// maps; `None` once any of them is unbounded (upstream
    /// `CELSchemaContext.MaxCardinality == nil`).
    cardinality: Option<u64>,
    /// Path of the closest enclosing atomic / set list (`None` =
    /// correlatable).
    uncorrelatable: Option<String>,
}

/// Minimum serialized JSON size of a value of schema `s` (upstream
/// `SchemaDeclType` `MinSerializedSize`): `{}` plus `"name":<min>,` for
/// every required property without a default, `[]` / `{}` for lists and
/// maps, `""` (or the shortest RFC 3339 form of a `date` / `date-time` /
/// `duration`) for strings, `true` for booleans, `0` for numbers.
fn min_size(s: &Value, depth: usize) -> u64 {
    if depth > MAX_DEPTH
        || s.get("x-kubernetes-int-or-string").and_then(Value::as_bool) == Some(true)
    {
        return 1;
    }
    match s.get("type").and_then(Value::as_str) {
        Some("object") if s.get("additionalProperties").is_some_and(Value::is_object) => 2,
        Some("object") => {
            let (Some(Value::Object(props)), Some(Value::Array(req))) =
                (s.get("properties"), s.get("required"))
            else {
                return 2;
            };
            req.iter()
                .filter_map(Value::as_str)
                .filter_map(|n| props.get(n).map(|p| (n, p)))
                .filter(|(_, p)| p.get("default").is_none())
                .fold(2u64, |acc, (n, p)| {
                    acc.saturating_add(n.len() as u64)
                        .saturating_add(min_size(p, depth + 1))
                        .saturating_add(4)
                })
        }
        Some("string") => match s.get("format").and_then(Value::as_str) {
            Some("duration") => 3,
            Some("date") => 12,
            Some("date-time") => 21,
            _ => 2,
        },
        Some("array") => 2,
        Some("boolean") => 4,
        _ => 1,
    }
}

/// Upstream `maxCardinality`: how many values of minimum serialized size
/// `min_size` (each followed by at least a `,`) fit in one request body.
const fn max_cardinality(min_size: u64) -> u64 {
    MAX_K8S_OBJECT_BYTES / min_size.saturating_add(1)
}

/// `parent` times the explicit bound `key` of `s`; `None` (unbounded) when
/// either is.
fn child_cardinality(parent: Option<u64>, s: &Value, key: &str) -> Option<u64> {
    let own = s.get(key).and_then(Value::as_u64)?;
    parent.map(|p| p.saturating_mul(own))
}

impl Compiler<'_> {
    fn node(
        &mut self,
        s: &Value,
        path: &FieldPath,
        depth: usize,
        root: bool,
        at: &Placement,
    ) -> Option<CelNode> {
        if depth > MAX_DEPTH {
            return None;
        }
        let specs = rule_specs(s);
        let rules = if specs.is_empty() {
            None
        } else {
            self.compile_rules(s, &specs, path, root, at)
        };
        let mut props = Vec::new();
        if let Some(Value::Object(p)) = s.get("properties") {
            for (name, ps) in p {
                let cp = path.child("properties").key(name);
                if let Some(n) = self.node(ps, &cp, depth + 1, false, at) {
                    props.push((name.clone(), n));
                }
            }
        }
        let additional = match s.get("additionalProperties") {
            Some(ap @ Value::Object(_)) => {
                let child = Placement {
                    cardinality: child_cardinality(at.cardinality, s, "maxProperties"),
                    uncorrelatable: at.uncorrelatable.clone(),
                };
                self.node(
                    ap,
                    &path.child("additionalProperties"),
                    depth + 1,
                    false,
                    &child,
                )
                .map(Box::new)
            }
            _ => None,
        };
        let list_type = s.get("x-kubernetes-list-type").and_then(Value::as_str);
        let items = match s.get("items") {
            Some(it @ Value::Object(_)) => {
                let child = Placement {
                    cardinality: child_cardinality(at.cardinality, s, "maxItems"),
                    uncorrelatable: match (&at.uncorrelatable, list_type) {
                        (Some(u), _) => Some(u.clone()),
                        (None, Some("map")) => None,
                        (None, _) => Some(path.as_str().to_owned()),
                    },
                };
                self.node(it, &path.child("items"), depth + 1, false, &child)
                    .map(Box::new)
            }
            _ => None,
        };
        if rules.is_none() && props.is_empty() && additional.is_none() && items.is_none() {
            return None;
        }
        let map_keys = if s.get("x-kubernetes-list-type").and_then(Value::as_str) == Some("map") {
            s.get("x-kubernetes-list-map-keys")
                .and_then(Value::as_array)
                .map(|ks| {
                    ks.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let type_name = match s.get("type").and_then(Value::as_str) {
            Some(t) if !t.is_empty() => t.to_owned(),
            _ if s.get("x-kubernetes-int-or-string").and_then(Value::as_bool) == Some(true) => {
                "integer".to_owned()
            }
            _ => "object".to_owned(),
        };
        let transition = rules
            .as_ref()
            .is_some_and(|r| r.rules().iter().any(|x| x.program.uses_old_self()))
            || props.iter().any(|(_, n)| n.transition)
            || additional.as_ref().is_some_and(|n| n.transition)
            || items.as_ref().is_some_and(|n| n.transition);
        Some(CelNode {
            type_name,
            rules,
            props,
            additional,
            items,
            map_keys,
            transition,
        })
    }

    fn compile_rules(
        &mut self,
        s: &Value,
        specs: &[ValidationRuleSpec],
        path: &FieldPath,
        root: bool,
        at: &Placement,
    ) -> Option<CompiledRuleSet> {
        let rules_path = path.child("x-kubernetes-validations");
        // Only the root's CEL view differs from the schema node itself: any
        // other node is serialized in place (no deep clone of its subtree).
        let self_json = if root {
            root_cel_schema(s).to_string()
        } else {
            s.to_string()
        };
        let ty = match CelType::from_openapi_json(&self_json) {
            Ok(t) => t,
            Err(e) => {
                self.errs.push(CelCompileError {
                    path: rules_path.as_str().to_owned(),
                    rule: String::new(),
                    message: format!("failed to build the CEL type of the schema: {e}"),
                });
                return None;
            }
        };
        // Compile each rule once (preserving per-rule error attribution) and
        // assemble the `CompiledRuleSet` directly.
        let mut ok = true;
        let mut compiled_rules = Vec::with_capacity(specs.len());
        let mut total_estimated_cost = 0u64;
        for (i, spec) in specs.iter().enumerate() {
            match CompiledRuleSet::compile_rule(
                spec,
                &ty,
                &self.config,
                DEFAULT_PER_CRD_COST_BUDGET,
                &mut self.cache,
            ) {
                Ok((rule, rule_cost)) => {
                    total_estimated_cost = total_estimated_cost.saturating_add(rule_cost);
                    compiled_rules.push(rule);
                }
                Err(e) => {
                    ok = false;
                    let field = if spec.rule.trim().is_empty() {
                        "rule"
                    } else if e.message().contains("messageExpression") {
                        "messageExpression"
                    } else {
                        "rule"
                    };
                    self.errs.push(CelCompileError {
                        path: rules_path.index(i).child(field).as_str().to_owned(),
                        rule: spec.rule.clone(),
                        message: if spec.rule.trim().is_empty() {
                            "rule is not specified".to_owned()
                        } else {
                            format!("compilation failed: {e}")
                        },
                    });
                }
            }
        }
        if !ok {
            return None;
        }
        match CompiledRuleSet::from_compiled_rules(
            compiled_rules,
            total_estimated_cost,
            DEFAULT_PER_CRD_COST_BUDGET,
            self.config.runtime_cost_budget,
        ) {
            Ok(set) => {
                let mut ok = true;
                // Upstream `getExpressionCost`: the bounded product of the
                // enclosing lists / maps, else how many values of this
                // schema fit in one request.
                let request_bound = || max_cardinality(min_size(s, 0));
                let cardinality = at.cardinality.unwrap_or_else(request_bound);
                for (i, r) in set.rules().iter().enumerate() {
                    let rule = specs.get(i).map(|x| x.rule.clone()).unwrap_or_default();
                    let rp = rules_path.index(i).child("rule").as_str().to_owned();
                    if r.program.uses_old_self() {
                        if let Some(u) = &at.uncorrelatable {
                            ok = false;
                            self.errs.push(CelCompileError {
                                path: rp.clone(),
                                rule: rule.clone(),
                                message: format!(
                                    "oldSelf cannot be used on the uncorrelatable portion of the schema within {u}"
                                ),
                            });
                        }
                    }
                    // One evaluation of a failing rule also evaluates its
                    // `messageExpression`: both are charged per element.
                    let cost = r.static_cost.saturating_mul(cardinality);
                    if cost > PER_RULE_CARDINALITY_COST_LIMIT {
                        ok = false;
                        self.errs.push(CelCompileError {
                            path: rp,
                            rule,
                            message: format!(
                                "estimated rule cost exceeds budget by factor of {:.1}x (try adding maxLength, maxItems, or maxProperties where arrays, maps, and strings are declared)",
                                cost_factor(cost, PER_RULE_CARDINALITY_COST_LIMIT)
                            ),
                        });
                    }
                    self.cost = self.cost.saturating_add(cost);
                }
                self.rules += specs.len();
                ok.then_some(set)
            }
            Err(e) => {
                self.errs.push(CelCompileError {
                    path: rules_path.as_str().to_owned(),
                    rule: String::new(),
                    message: format!("compilation failed: {e}"),
                });
                None
            }
        }
    }
}

impl CelTree {
    /// Compiles every `x-kubernetes-validations` list of `schema` (an
    /// `openAPIV3Schema`), rendering error paths under `path`.
    ///
    /// # Errors
    ///
    /// Every rule that fails to parse / type-check / fit the per-rule cost
    /// budget, and the per-CRD aggregate cost budget.
    pub fn compile(schema: &Value, path: &FieldPath) -> Result<Self, Vec<CelCompileError>> {
        let mut errs = Vec::new();
        let mut c = Compiler {
            cache: ProgramCache::new(),
            config: CompileConfig::default(),
            errs: &mut errs,
            rules: 0,
            cost: 0,
        };
        let at = Placement {
            cardinality: Some(1),
            uncorrelatable: None,
        };
        let root = c.node(schema, path, 0, true, &at);
        let (rule_count, total_cost) = (c.rules, c.cost);
        if total_cost > PER_CRD_COST_LIMIT {
            errs.push(CelCompileError {
                path: path.as_str().to_owned(),
                rule: String::new(),
                message: format!(
                    "x-kubernetes-validations estimated rule cost total for entire OpenAPIv3 schema exceeds budget by factor of {:.1}x (try simplifying the rule(s), or adding maxItems, maxProperties, and maxLength where arrays, maps, and strings are declared)",
                    cost_factor(total_cost, PER_CRD_COST_LIMIT)
                ),
            });
        }
        if !errs.is_empty() {
            return Err(errs);
        }
        Ok(Self {
            root,
            rule_count,
            total_cost,
        })
    }

    /// Number of compiled rules.
    #[must_use]
    pub const fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Aggregate static cost estimate (every rule's estimate times the
    /// maximum cardinality of its placement).
    #[must_use]
    pub const fn total_cost(&self) -> u64 {
        self.total_cost
    }

    /// Whether there is no rule at all.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// Evaluates every rule over `new` (with `old`, the stored object, on
    /// update), appending one `StatusCause` per failed rule, under the
    /// shared [`RUNTIME_COST_BUDGET`].
    pub fn validate(
        &self,
        new: ValueRef<'_>,
        old: Option<ValueRef<'_>>,
        out: &mut Vec<StatusCause>,
    ) {
        let _ = self.validate_with_budget(new, old, out, RUNTIME_COST_BUDGET);
    }

    /// [`Self::validate`] under an explicit runtime `budget` shared by every
    /// rule evaluation of the object; returns the remaining budget. Once it
    /// is exhausted one [`RUNTIME_BUDGET_EXHAUSTED`] cause is added and no
    /// further rule runs.
    pub fn validate_with_budget(
        &self,
        new: ValueRef<'_>,
        old: Option<ValueRef<'_>>,
        out: &mut Vec<StatusCause>,
        budget: u64,
    ) -> u64 {
        let Some(root) = &self.root else {
            return budget;
        };
        let mut st = Walk {
            scratch: EvalScratch::new(),
            path: String::new(),
            remaining: budget,
            exhausted: false,
            ratchet: true,
        };
        root.validate(new, old, false, &mut Out::Causes(out), &mut st, 0);
        st.remaining
    }

    /// Upstream `cel.NewValidator(s, ..).Validate(path, s, value, old,
    /// budget)` for the schema node `site` leads to, as `ValidateDefaults`
    /// runs it on a default (`defaulting/validation.go:94-120,138-164`):
    /// errors are never ratcheted (no correlation is passed), field paths
    /// start at `path`, and a transition rule runs only with an `old` value.
    /// `None` when no rule applies at or below the node; else the errors and
    /// the remaining budget (`None` once exhausted).
    #[must_use]
    pub fn validate_at_site(
        &self,
        site: &[rk_schema::SchemaStep<'_>],
        path: &str,
        new: ValueRef<'_>,
        old: Option<ValueRef<'_>>,
        budget: u64,
    ) -> Option<(Vec<FieldError>, Option<u64>)> {
        let mut node = self.root.as_ref()?;
        for step in site {
            node = match step {
                rk_schema::SchemaStep::Property(k) => node
                    .props
                    .iter()
                    .find(|(n, _)| n.as_str() == *k)
                    .map(|(_, c)| c)?,
                rk_schema::SchemaStep::Items => node.items.as_deref()?,
            };
        }
        let mut st = Walk {
            scratch: EvalScratch::new(),
            path: path.to_owned(),
            remaining: budget,
            exhausted: false,
            ratchet: false,
        };
        let mut errs = Vec::new();
        node.validate(new, old, false, &mut Out::Errors(&mut errs), &mut st, 0);
        Some((errs, (!st.exhausted).then_some(st.remaining)))
    }
}

/// Where a walk reports its failed rules: status causes of a custom
/// resource write, or the field errors of a CRD default.
enum Out<'a> {
    Causes(&'a mut Vec<StatusCause>),
    Errors(&'a mut Vec<FieldError>),
}

impl Out<'_> {
    fn failure(&mut self, path: &str, type_name: &str, f: &RuleFailure) {
        match self {
            Self::Causes(out) => out.push(cause(path, type_name, f)),
            Self::Errors(out) => out.push(failure_error(path, type_name, f)),
        }
    }

    fn budget(&mut self, path: &str) {
        match self {
            Self::Causes(out) => out.push(budget_cause(path)),
            Self::Errors(out) => out.push(FieldError {
                type_: FieldErrorType::Invalid,
                field: path.to_owned(),
                bad_value: BadValue::Str("object".to_owned()),
                detail: RUNTIME_BUDGET_EXHAUSTED.to_owned(),
            }),
        }
    }
}

/// Shared state of one validation walk.
struct Walk {
    scratch: EvalScratch,
    /// Field path of the node being validated (`spec.ports[3]`), grown on
    /// the way down and truncated on the way back up: one buffer for the
    /// whole walk instead of one `String` per visited node.
    path: String,
    remaining: u64,
    exhausted: bool,
    /// KEP-4008: drop the errors of plain rules on unchanged values (a
    /// custom resource update); off for a default.
    ratchet: bool,
}

/// Appends `.name` (or `name` at the root) to `path`, exactly like
/// [`child_path`].
fn push_field(path: &mut String, name: &str) {
    if !path.is_empty() {
        path.push('.');
    }
    path.push_str(name);
}

/// Appends `[key]` to `path` (an `additionalProperties` entry).
fn push_key(path: &mut String, key: &str) {
    path.push('[');
    path.push_str(key);
    path.push(']');
}

/// Appends `[i]` to `path` (a list element).
fn push_index(path: &mut String, i: usize) {
    use core::fmt::Write as _;
    // Writing to a `String` cannot fail.
    let _ok = write!(path, "[{i}]");
}

#[allow(clippy::cast_precision_loss)]
fn cost_factor(total: u64, limit: u64) -> f64 {
    total as f64 / limit as f64
}

/// Deep equality (`DynDoc::subtree_eq`, exact numeric kinds).
fn same(a: ValueRef<'_>, b: ValueRef<'_>) -> bool {
    // Allocation-free fast path for string leaves and list-map keys:
    // `subtree_eq` compares two strings by content and never equates a
    // string with any other kind, but always allocates its work stack.
    match (a.as_str(), b.as_str()) {
        (Some(x), Some(y)) => x == y,
        (Some(_), None) | (None, Some(_)) => false,
        (None, None) => a.doc().subtree_eq(a.node_id(), b.doc(), b.node_id()),
    }
}

fn child_path(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}.{name}")
    }
}

/// The old element of a `map` list matching `item` on every key.
fn correlate<'o>(old: ValueRef<'o>, item: ValueRef<'_>, keys: &[String]) -> Option<ValueRef<'o>> {
    old.array_iter().find(|o| {
        keys.iter().all(|k| match (o.field(k), item.field(k)) {
            (Some(a), Some(b)) => same(a, b),
            (None, None) => true,
            _ => false,
        })
    })
}

fn quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

fn failure_field(path: &str, f: &RuleFailure) -> String {
    match f.field_path.as_deref() {
        Some(fp) if fp.starts_with('.') || fp.starts_with('[') => format!("{path}{fp}"),
        Some(fp) => child_path(path, fp),
        None => path.to_owned(),
    }
}

/// [`cause`] as the `field.Error` upstream builds (`cel/validation.go`
/// `fieldErrorForReason`).
fn failure_error(path: &str, type_name: &str, f: &RuleFailure) -> FieldError {
    let (type_, bad_value, detail) = match f.reason.as_deref() {
        Some("FieldValueForbidden") => (
            FieldErrorType::Forbidden,
            BadValue::Omitted,
            f.message.clone(),
        ),
        Some("FieldValueRequired") => (
            FieldErrorType::Required,
            BadValue::Omitted,
            f.message.clone(),
        ),
        Some("FieldValueDuplicate") => (
            FieldErrorType::Duplicate,
            BadValue::Str(type_name.to_owned()),
            String::new(),
        ),
        _ => (
            FieldErrorType::Invalid,
            BadValue::Str(type_name.to_owned()),
            f.message.clone(),
        ),
    };
    FieldError {
        type_,
        field: failure_field(path, f),
        bad_value,
        detail,
    }
}

fn cause(path: &str, type_name: &str, f: &RuleFailure) -> StatusCause {
    let field = failure_field(path, f);
    let (reason, message) = match f.reason.as_deref() {
        Some("FieldValueForbidden") => ("FieldValueForbidden", format!("Forbidden: {}", f.message)),
        Some("FieldValueRequired") => (
            "FieldValueRequired",
            format!("Required value: {}", f.message),
        ),
        Some("FieldValueDuplicate") => (
            "FieldValueDuplicate",
            format!("Duplicate value: {}", quote(type_name)),
        ),
        _ => (
            "FieldValueInvalid",
            format!("Invalid value: {}: {}", quote(type_name), f.message),
        ),
    };
    StatusCause {
        reason: reason.to_owned(),
        message,
        field,
    }
}

impl CelNode {
    /// Validates `new` (at field path `st.path`) and its subtree.
    ///
    /// `old_same`: the caller already proved `old` deep-equal to `new` (a
    /// property or map value of an unchanged object correlates by key with
    /// an equal value), so the subtree is not compared again at every level
    /// below an unchanged object.
    fn validate(
        &self,
        new: ValueRef<'_>,
        old: Option<ValueRef<'_>>,
        old_same: bool,
        out: &mut Out<'_>,
        st: &mut Walk,
        depth: usize,
    ) {
        if depth > MAX_DEPTH || st.exhausted {
            return;
        }
        // KEP-4008: errors of plain rules on an unchanged value are
        // ratcheted; transition rules still run.
        let unchanged = st.ratchet && old.is_some_and(|o| old_same || same(new, o));
        if unchanged && !self.transition {
            return;
        }
        if let Some(rules) = &self.rules {
            if st.remaining == 0 {
                st.exhausted = true;
                out.budget(&st.path);
                return;
            }
            let (failures, remaining) =
                rules.validate_with_budget(new, old, st.remaining, &mut st.scratch);
            st.remaining = remaining;
            for f in failures {
                let transition = rules
                    .rules()
                    .get(f.rule_index)
                    .is_some_and(|r| r.program.uses_old_self());
                if unchanged && !transition && remaining > 0 {
                    continue;
                }
                if remaining == 0 && is_budget_failure(&f) {
                    // Reported once, as the shared-budget exhaustion below.
                    continue;
                }
                out.failure(&st.path, &self.type_name, &f);
            }
            if st.remaining == 0 {
                st.exhausted = true;
                out.budget(&st.path);
                return;
            }
        }
        let len = st.path.len();
        match new.kind() {
            ValueKind::Object => {
                for (name, child) in &self.props {
                    if let Some(nv) = new.field(name) {
                        let ov = old.and_then(|o| o.field(name));
                        push_field(&mut st.path, name);
                        child.validate(nv, ov, unchanged, out, st, depth + 1);
                        st.path.truncate(len);
                    }
                }
                if let Some(ap) = &self.additional {
                    for (k, nv) in new.object_entries() {
                        let ov = old.and_then(|o| o.field(k));
                        push_key(&mut st.path, k);
                        ap.validate(nv, ov, unchanged, out, st, depth + 1);
                        st.path.truncate(len);
                    }
                }
            }
            ValueKind::Array => {
                if let Some(it) = &self.items {
                    let old_list = old.filter(|o| o.kind() == ValueKind::Array);
                    for (i, nv) in new.array_iter().enumerate() {
                        let ov = match old_list {
                            Some(ol) if !self.map_keys.is_empty() => {
                                correlate(ol, nv, &self.map_keys)
                            }
                            _ => None,
                        };
                        push_index(&mut st.path, i);
                        it.validate(nv, ov, false, out, st, depth + 1);
                        st.path.truncate(len);
                    }
                }
            }
            _ => {}
        }
    }
}

/// `rk-cel`'s runtime cost-budget failure (`call cost exceeds limit: cost
/// <used> exceeds budget <budget>`).
fn is_budget_failure(f: &RuleFailure) -> bool {
    f.message.starts_with("call cost exceeds limit")
        || (f.message.starts_with("cost ") && f.message.contains(" exceeds budget "))
}

#[cold]
#[inline(never)]
fn budget_cause(path: &str) -> StatusCause {
    StatusCause {
        reason: "FieldValueInvalid".to_owned(),
        message: format!("Invalid value: \"object\": {RUNTIME_BUDGET_EXHAUSTED}"),
        field: path.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_dyndoc::DynDoc;

    fn schema() -> Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "x-kubernetes-validations": [
                        {"rule": "self.min <= self.max", "message": "min must not exceed max"},
                        {"rule": "self.mode == oldSelf.mode", "message": "mode is immutable"}
                    ],
                    "properties": {
                        "min": {"type": "integer"},
                        "max": {"type": "integer"},
                        "mode": {"type": "string"},
                        "ports": {
                            "type": "array",
                            "x-kubernetes-list-type": "map",
                            "x-kubernetes-list-map-keys": ["name"],
                            "items": {
                                "type": "object",
                                "properties": {"name": {"type": "string"}, "port": {"type": "integer"}},
                                "x-kubernetes-validations": [
                                    {"rule": "self.port > 0", "reason": "FieldValueForbidden", "message": "port must be positive"},
                                    {"rule": "self.port == oldSelf.port", "message": "port is immutable"}
                                ]
                            }
                        }
                    }
                }
            }
        })
    }

    #[test]
    fn compiles_and_correlates_old_self() {
        let t = CelTree::compile(&schema(), &FieldPath::new("schema")).unwrap();
        assert_eq!(t.rule_count(), 4);
        let new = DynDoc::parse_str(
            r#"{"spec":{"min":5,"max":1,"mode":"a","ports":[{"name":"x","port":0}]}}"#,
        )
        .unwrap();
        let mut out = Vec::new();
        t.validate(new.root_ref(), None, &mut out);
        // Create: no transition rules.
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].field, "spec");
        assert_eq!(
            out[0].message,
            "Invalid value: \"object\": min must not exceed max"
        );
        assert_eq!(out[1].field, "spec.ports[0]");
        assert_eq!(out[1].reason, "FieldValueForbidden");
        // Update: transition rules see oldSelf, correlated by list map key.
        let old = DynDoc::parse_str(
            r#"{"spec":{"min":1,"max":2,"mode":"b","ports":[{"name":"y","port":7},{"name":"x","port":9}]}}"#,
        )
        .unwrap();
        let new = DynDoc::parse_str(
            r#"{"spec":{"min":1,"max":2,"mode":"c","ports":[{"name":"x","port":8}]}}"#,
        )
        .unwrap();
        out.clear();
        t.validate(new.root_ref(), Some(old.root_ref()), &mut out);
        let msgs: Vec<&str> = out.iter().map(|c| c.message.as_str()).collect();
        assert_eq!(msgs.len(), 2, "{msgs:?}");
        assert!(msgs[0].contains("mode is immutable"));
        assert!(msgs[1].contains("port is immutable"));
        // Ratcheting: an unchanged invalid subtree is not re-validated.
        out.clear();
        let bad = DynDoc::parse_str(r#"{"spec":{"min":9,"max":1,"mode":"a"}}"#).unwrap();
        t.validate(bad.root_ref(), Some(bad.root_ref()), &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn same_matches_subtree_eq() {
        let a = DynDoc::parse_str(
            r#"["x", "", "y", 1, 1.0, null, true, {"a": "x"}, ["x"], "1", 18446744073709551615]"#,
        )
        .unwrap();
        let b =
            DynDoc::parse_str(r#"["x", "x", "", 1, 1, "null", "true", {"a": "x"}, ["x"], 1, -1]"#)
                .unwrap();
        for x in a.root_ref().array_iter() {
            for y in b.root_ref().array_iter().chain(a.root_ref().array_iter()) {
                assert_eq!(
                    same(x, y),
                    x.doc().subtree_eq(x.node_id(), y.doc(), y.node_id())
                );
                assert_eq!(
                    same(y, x),
                    y.doc().subtree_eq(y.node_id(), x.doc(), x.node_id())
                );
            }
        }
    }

    #[test]
    fn path_buffer_matches_formatted_paths() {
        let mut p = String::new();
        push_field(&mut p, "spec");
        assert_eq!(p, child_path("", "spec"));
        let base = p.clone();
        push_field(&mut p, "ports");
        assert_eq!(p, child_path(&base, "ports"));
        let base = p.clone();
        push_index(&mut p, 12);
        assert_eq!(p, format!("{base}[12]"));
        let base = p.clone();
        push_key(&mut p, "a b");
        assert_eq!(p, format!("{base}[a b]"));
        p.truncate(base.len());
        assert_eq!(p, base);
        let mut root = String::new();
        push_key(&mut root, "k");
        push_index(&mut root, 0);
        assert_eq!(root, "[k][0]");
    }

    #[test]
    fn reports_compile_errors_with_paths() {
        let s = serde_json::json!({
            "type": "object",
            "properties": {"spec": {"type": "object",
                "properties": {"a": {"type": "integer"}},
                "x-kubernetes-validations": [{"rule": "self.nope > 1"}, {"rule": "self.a >"}]}}
        });
        let errs = CelTree::compile(&s, &FieldPath::new("openAPIV3Schema")).unwrap_err();
        assert_eq!(errs.len(), 2);
        assert_eq!(
            errs[0].path,
            "openAPIV3Schema.properties[spec].x-kubernetes-validations[0].rule"
        );
        assert!(errs[1].message.starts_with("compilation failed"));
    }

    #[test]
    fn root_rules_see_metadata_name() {
        let s = serde_json::json!({
            "type": "object",
            "x-kubernetes-validations": [{"rule": "self.metadata.name.startsWith('w')"}],
            "properties": {"spec": {"type": "object"}}
        });
        let t = CelTree::compile(&s, &FieldPath::new("s")).unwrap();
        let ok = DynDoc::parse_str(r#"{"metadata":{"name":"w1"},"spec":{}}"#).unwrap();
        let mut out = Vec::new();
        t.validate(ok.root_ref(), None, &mut out);
        assert!(out.is_empty(), "{out:?}");
        let bad = DynDoc::parse_str(r#"{"metadata":{"name":"x1"},"spec":{}}"#).unwrap();
        t.validate(bad.root_ref(), None, &mut out);
        assert_eq!(out.len(), 1);
        assert!(out[0].message.contains("failed rule"), "{out:?}");
    }

    #[test]
    fn transition_rules_run_on_unchanged_values() {
        let s = serde_json::json!({
            "type": "object",
            "properties": {"spec": {"type": "object", "properties": {
                "count": {"type": "integer",
                    "x-kubernetes-validations": [{"rule": "self > oldSelf", "message": "count must grow"}]},
                "name": {"type": "string",
                    "x-kubernetes-validations": [{"rule": "self != 'bad'"}]}
            }}}
        });
        let t = CelTree::compile(&s, &FieldPath::new("s")).unwrap();
        let doc = DynDoc::parse_str(r#"{"metadata":{"name":"a"},"spec":{"count":5,"name":"bad"}}"#)
            .unwrap();
        let mut out = Vec::new();
        // A metadata-only update: spec is unchanged, the transition rule
        // still runs (and fails); the plain rule's error is ratcheted.
        t.validate(doc.root_ref(), Some(doc.root_ref()), &mut out);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].field, "spec.count");
        assert!(out[0].message.contains("count must grow"));
        // Create: no transition rule, the plain rule fails.
        out.clear();
        t.validate(doc.root_ref(), None, &mut out);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].field, "spec.name");
    }

    #[test]
    fn old_self_is_rejected_under_uncorrelatable_lists() {
        let mk = |list_type: &str| {
            serde_json::json!({
                "type": "object",
                "properties": {"spec": {"type": "object", "properties": {
                    "items": {
                        "type": "array",
                        "maxItems": 4,
                        "x-kubernetes-list-type": list_type,
                        "x-kubernetes-list-map-keys": ["name"],
                        "items": {"type": "object", "properties": {
                            "name": {"type": "string"},
                            "v": {"type": "integer",
                                "x-kubernetes-validations": [{"rule": "self >= oldSelf"}]}
                        }}
                    }
                }}}
            })
        };
        let mut atomic = mk("atomic");
        atomic["properties"]["spec"]["properties"]["items"]
            .as_object_mut()
            .unwrap()
            .remove("x-kubernetes-list-map-keys");
        let errs = CelTree::compile(&atomic, &FieldPath::new("s")).unwrap_err();
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(
            errs[0]
                .message
                .contains("oldSelf cannot be used on the uncorrelatable portion of the schema within s.properties[spec].properties[items]"),
            "{errs:?}"
        );
        assert!(errs[0].path.ends_with("x-kubernetes-validations[0].rule"));
        let mut set = mk("set");
        set["properties"]["spec"]["properties"]["items"]
            .as_object_mut()
            .unwrap()
            .remove("x-kubernetes-list-map-keys");
        assert!(CelTree::compile(&set, &FieldPath::new("s")).is_err());
        // Map lists correlate by key: allowed.
        assert!(CelTree::compile(&mk("map"), &FieldPath::new("s")).is_ok());
        // A plain rule is fine anywhere.
        let mut plain = mk("atomic");
        plain["properties"]["spec"]["properties"]["items"]["items"]["properties"]["v"]["x-kubernetes-validations"] =
            serde_json::json!([{"rule": "self >= 0"}]);
        assert!(CelTree::compile(&plain, &FieldPath::new("s")).is_ok());
    }

    #[test]
    fn static_cost_multiplies_by_cardinality() {
        let mk = |max_items: Option<u64>, max_props: Option<u64>| {
            let mut list = serde_json::json!({
                "type": "array",
                "items": {"type": "string", "maxLength": 8,
                    "x-kubernetes-validations": [{"rule": "self.size() > 1"}]}
            });
            if let Some(m) = max_items {
                list["maxItems"] = m.into();
            }
            let mut map = serde_json::json!({
                "type": "object",
                "additionalProperties": list
            });
            if let Some(m) = max_props {
                map["maxProperties"] = m.into();
            }
            serde_json::json!({"type": "object", "properties": {"spec": map}})
        };
        let one = CelTree::compile(&mk(Some(1), Some(1)), &FieldPath::new("s")).unwrap();
        let per_rule = one.total_cost();
        assert!(per_rule > 0);
        let t = CelTree::compile(&mk(Some(10), Some(3)), &FieldPath::new("s")).unwrap();
        assert_eq!(t.total_cost(), per_rule * 30);
        // Any unbounded level: how many `"",` fit in one 3 MiB request, never
        // the product of two request-size bounds.
        for (items, props) in [(None, None), (Some(10), None), (None, Some(3))] {
            let t = CelTree::compile(&mk(items, props), &FieldPath::new("s")).unwrap();
            assert_eq!(t.total_cost(), per_rule * 1_048_576, "{items:?} {props:?}");
        }
    }

    /// Static cost of the rules of `node` placed once (as `spec`).
    fn cel_cost_at_root(node: &Value) -> u64 {
        let s = serde_json::json!({"type": "object", "properties": {"spec": node}});
        CelTree::compile(&s, &FieldPath::new("s"))
            .unwrap()
            .total_cost()
    }

    /// `pushsecrets.external-secrets.io` (external-secrets v2.15.0):
    /// `spec.dataTo[].rewrite[]`, two nested unbounded lists of objects.
    fn push_secret_schema() -> (Value, Value) {
        let rewrite = serde_json::json!({
            "type": "object",
            "properties": {
                "regexp": {"type": "object", "required": ["source", "target"],
                    "properties": {"source": {"type": "string"}, "target": {"type": "string"}}},
                "transform": {"type": "object", "required": ["template"],
                    "properties": {"template": {"type": "string"}}}
            },
            "x-kubernetes-validations": [{
                "rule": "(has(self.regexp) && !has(self.transform)) || (!has(self.regexp) && has(self.transform))",
                "message": "exactly one of regexp or transform must be set"
            }]
        });
        let s = serde_json::json!({
            "type": "object",
            "properties": {"spec": {"type": "object", "properties": {
                "dataTo": {"type": "array", "items": {"type": "object", "properties": {
                    "remoteKey": {"type": "string"},
                    "storeRef": {"type": "object", "properties": {"name": {"type": "string"}}},
                    "rewrite": {"type": "array", "items": rewrite}
                }}}
            }}}
        });
        (s, rewrite)
    }

    #[test]
    fn nested_unbounded_lists_share_one_request_size_bound() {
        let (s, rewrite) = push_secret_schema();
        let t = CelTree::compile(&s, &FieldPath::new("s")).unwrap();
        assert_eq!(t.rule_count(), 1);
        // `rewrite[]` elements are at least `{},` (3 B): at most 1 048 576
        // of them in one 3 MiB request across every `dataTo[]`, not
        // 1 048 575 * 1 048 575.
        let per_eval = cel_cost_at_root(&rewrite);
        assert_eq!(t.total_cost(), per_eval * 1_048_576);
        assert!(t.total_cost() <= PER_RULE_CARDINALITY_COST_LIMIT);
        let doc = DynDoc::parse_str(
            r#"{"spec":{"dataTo":[{"rewrite":[
                {"regexp":{"source":"a","target":"b"}},
                {"regexp":{"source":"a","target":"b"},"transform":{"template":"x"}}
            ]}]}}"#,
        )
        .unwrap();
        let mut out = Vec::new();
        t.validate(doc.root_ref(), None, &mut out);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].field, "spec.dataTo[0].rewrite[1]");
        assert!(
            out[0]
                .message
                .contains("exactly one of regexp or transform")
        );
    }

    #[test]
    fn three_level_nesting_uses_the_rule_schemas_request_bound() {
        let leaf = serde_json::json!({
            "type": "object",
            "required": ["name", "port"],
            "properties": {
                "name": {"type": "string"},
                "port": {"type": "integer", "default": 80},
                "v": {"type": "integer"}
            },
            "x-kubernetes-validations": [{"rule": "has(self.v) || self.name != ''"}]
        });
        let mk = |outer: Option<u64>, props: Option<u64>, inner: Option<u64>| {
            let mut list = serde_json::json!({"type": "array", "items": leaf});
            if let Some(m) = inner {
                list["maxItems"] = m.into();
            }
            let mut map = serde_json::json!({"type": "object", "additionalProperties": list});
            if let Some(m) = props {
                map["maxProperties"] = m.into();
            }
            let mut top = serde_json::json!({"type": "array", "items": {
                "type": "object", "properties": {"byKey": map}}});
            if let Some(m) = outer {
                top["maxItems"] = m.into();
            }
            serde_json::json!({"type": "object", "properties": {"spec": {
                "type": "object", "properties": {"outer": top}}}})
        };
        let per_eval = cel_cost_at_root(&leaf);
        // `{"name":""}` = `{}` + len("name") + `""` + 4 (`"":,`) = 12 B, plus
        // a `,`; `port` has a default so it is not counted.
        let bound = MAX_K8S_OBJECT_BYTES / 13;
        assert_eq!(bound, 241_979);
        let unbounded = [
            (None, None, None),
            (Some(10), None, None),
            (None, Some(3), Some(2)),
            (Some(10), Some(3), None),
        ];
        for (o, p, i) in unbounded {
            let t = CelTree::compile(&mk(o, p, i), &FieldPath::new("s")).unwrap();
            assert_eq!(t.total_cost(), per_eval * bound, "{o:?} {p:?} {i:?}");
        }
        // Every level bounded: the explicit product.
        let t = CelTree::compile(&mk(Some(10), Some(3), Some(2)), &FieldPath::new("s")).unwrap();
        assert_eq!(t.total_cost(), per_eval * 60);
    }

    #[test]
    fn quadratic_rule_on_unbounded_list_is_still_rejected() {
        let quadratic = serde_json::json!({"type": "array", "items": {"type": "integer"},
            "x-kubernetes-validations": [{"rule": "self.all(x, self.all(y, x == y))"}]});
        let at_root = serde_json::json!({"type": "object", "properties": {"spec": {
            "type": "object", "properties": {"xs": quadratic}}}});
        let nested = serde_json::json!({"type": "object", "properties": {"spec": {
            "type": "array", "items": {"type": "object", "properties": {
                "inner": {"type": "array", "items": {
                    "type": "object", "properties": {"xs": quadratic}}}}}}}});
        for s in [at_root, nested] {
            let errs = CelTree::compile(&s, &FieldPath::new("s")).unwrap_err();
            assert!(
                errs.iter().any(|e| e.message.contains("exceeds budget")),
                "{errs:?}"
            );
        }
        // The same rule on a small bounded list fits.
        let bounded = serde_json::json!({"type": "array", "maxItems": 16,
            "items": {"type": "integer"},
            "x-kubernetes-validations": [{"rule": "self.all(x, self.all(y, x == y))"}]});
        assert!(cel_cost_at_root(&bounded) > 0);
    }

    /// `volumegroupsnapshotclasses.groupsnapshot.storage.k8s.io` marks an unbounded map
    /// immutable, and many CRDs do so with their whole `spec`. Upstream accepts both.
    #[test]
    fn immutable_unbounded_values_are_accepted() {
        let map = serde_json::json!({
            "type": "object", "additionalProperties": {"type": "string"}
        });
        let spec = serde_json::json!({
            "type": "object",
            "properties": {
                "parameters": map,
                "items": {"type": "array", "items": {
                    "type": "object", "properties": {"labels": map}}}
            }
        });
        for (mut node, unchanged, changed) in [
            (map, r#"{"v":{"k":"a"}}"#, r#"{"v":{"k":"b"}}"#),
            (
                spec,
                r#"{"v":{"parameters":{"k":"a"},"items":[]}}"#,
                r#"{"v":{"parameters":{"k":"b"},"items":[]}}"#,
            ),
        ] {
            node["x-kubernetes-validations"] = serde_json::json!([{"rule": "self == oldSelf"}]);
            let s = serde_json::json!({"type": "object", "properties": {"v": node}});
            let t = CelTree::compile(&s, &FieldPath::new("s")).unwrap();
            assert!(t.total_cost() <= PER_RULE_CARDINALITY_COST_LIMIT);

            let [old, same, changed] =
                [unchanged, unchanged, changed].map(|doc| DynDoc::parse_str(doc).unwrap());
            let mut out = Vec::new();
            t.validate(same.root_ref(), Some(old.root_ref()), &mut out);
            assert!(out.is_empty(), "{out:?}");
            t.validate(changed.root_ref(), Some(old.root_ref()), &mut out);
            assert_eq!(out.len(), 1, "{out:?}");
        }
    }

    #[test]
    fn message_expression_cost_counts_per_element() {
        let mk = |max_items: u64, message: bool| {
            let mut rule = serde_json::json!({"rule": "self.size() > 1"});
            if message {
                rule["messageExpression"] =
                    serde_json::json!("'bad: ' + self + self + self + self + self + self");
            }
            serde_json::json!({"type": "object", "properties": {"spec": {
                "type": "array", "maxItems": max_items,
                "items": {"type": "string", "maxLength": 4096,
                    "x-kubernetes-validations": [rule]}
            }}})
        };
        let cost = |max_items, message| {
            CelTree::compile(&mk(max_items, message), &FieldPath::new("s"))
                .unwrap()
                .total_cost()
        };
        let rule = cost(1, false);
        let msg = cost(1, true) - rule;
        assert!(rule > 0 && msg >= rule, "rule {rule} message {msg}");
        assert_eq!(cost(10, true), (rule + msg) * 10);
        // The smallest cardinality at which the cheap rule plus its
        // messageExpression is over the per-rule budget; the rule alone
        // still fits there.
        let n = PER_RULE_CARDINALITY_COST_LIMIT / (rule + msg) + 1;
        assert_eq!(cost(n, false), rule * n);
        assert!(rule * n <= PER_RULE_CARDINALITY_COST_LIMIT);
        let errs = CelTree::compile(&mk(n, true), &FieldPath::new("s")).unwrap_err();
        assert!(
            errs.iter().any(|e| e.message.contains("exceeds budget")),
            "{errs:?}"
        );
    }

    #[test]
    fn runtime_budget_is_shared_across_the_object() {
        let s = serde_json::json!({
            "type": "object",
            "properties": {"spec": {"type": "object", "properties": {
                "xs": {"type": "array", "maxItems": 1000,
                    "items": {"type": "integer",
                        "x-kubernetes-validations": [{"rule": "self >= 0"}]}}
            }}}
        });
        let t = CelTree::compile(&s, &FieldPath::new("s")).unwrap();
        let xs: Vec<i64> = (0..200).collect();
        let doc = DynDoc::parse_str(&serde_json::json!({"spec": {"xs": xs}}).to_string()).unwrap();
        let mut out = Vec::new();
        let left = t.validate_with_budget(doc.root_ref(), None, &mut out, RUNTIME_COST_BUDGET);
        assert!(out.is_empty(), "{out:?}");
        let used = RUNTIME_COST_BUDGET - left;
        assert!(used >= 200, "every element is charged: {used}");
        // A budget for about half the elements runs out midway: one
        // exhaustion cause, no further rule runs.
        let left = t.validate_with_budget(doc.root_ref(), None, &mut out, used / 2);
        assert_eq!(left, 0);
        let exhausted = out
            .iter()
            .filter(|c| c.message.contains(RUNTIME_BUDGET_EXHAUSTED))
            .count();
        assert_eq!(exhausted, 1, "{out:?}");
    }
}
