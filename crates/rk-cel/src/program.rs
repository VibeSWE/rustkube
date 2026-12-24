//! Compiled `Send + Sync` CEL programs ([`CompiledProgram`]), deduplication cache
//! ([`ProgramCache`]), and Kubernetes `x-kubernetes-validations` rule sets
//! ([`CompiledRuleSet`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use rk_dyndoc::ValueRef;

use crate::ast::{ExprArena, ExprId};
use crate::celgo_cost::SizeModel;
use crate::cost::{
    CostEstimate, CostTracker, DEFAULT_PER_CRD_COST_BUDGET, DEFAULT_PER_RULE_COST_BUDGET,
    DEFAULT_RUNTIME_COST_BUDGET, estimate_static_cost,
};
use crate::error::{CelError, CelErrorKind, err_cold, err_cost_budget};
use crate::eval::{EvalContext, EvalOutcome, EvalScratch, check_eval_inputs, evaluate_with_cost};
use crate::parser::parse_expr;
use crate::regex_nfa::NfaRegex;
use crate::schema::{CelType, FnvHasher};
use crate::typecheck::{CompileEnv, typecheck};
use crate::value::EvalValue;

/// Default maximum CEL expression byte length (`16 KiB`).
pub const DEFAULT_MAX_EXPR_BYTES: usize = 16 * 1024;
/// Default maximum CEL AST nesting depth (`64`).
pub const DEFAULT_MAX_AST_DEPTH: usize = 64;
/// Default maximum CEL AST arena node count (`4096`).
pub const DEFAULT_MAX_AST_NODES: usize = 4096;

/// Limits and budgets controlling CEL compilation and execution.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CompileConfig {
    /// Maximum CEL source length in bytes.
    pub max_expr_bytes: usize,
    /// Maximum AST nesting depth.
    pub max_ast_depth: usize,
    /// Maximum total AST arena nodes.
    pub max_ast_nodes: usize,
    /// KEP-2876 per-rule static worst-case cost budget.
    pub static_cost_budget: u64,
    /// Default runtime step cost budget per evaluation.
    pub runtime_cost_budget: u64,
}

const _: () = assert!(core::mem::size_of::<CompileConfig>() <= 48);

impl Default for CompileConfig {
    fn default() -> Self {
        Self {
            max_expr_bytes: DEFAULT_MAX_EXPR_BYTES,
            max_ast_depth: DEFAULT_MAX_AST_DEPTH,
            max_ast_nodes: DEFAULT_MAX_AST_NODES,
            static_cost_budget: DEFAULT_PER_RULE_COST_BUDGET,
            runtime_cost_budget: DEFAULT_RUNTIME_COST_BUDGET,
        }
    }
}

/// Deduplication key `(rule_hash, env_fingerprint)` for shared `Arc<CompiledProgram>` instances.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ProgramKey {
    /// Deterministic 64-bit FNV-1a hash of the CEL source text.
    pub rule_hash: u64,
    /// Deterministic 64-bit FNV-1a fingerprint of the [`CompileEnv`].
    pub env_fingerprint: u64,
}

const _: () = assert!(core::mem::size_of::<ProgramKey>() == 16);

impl ProgramKey {
    /// Computes the deduplication key for `(source, env)`.
    #[must_use]
    pub fn compute(source: &str, env: &CompileEnv) -> Self {
        let mut h = FnvHasher::new();
        h.str(source);
        Self {
            rule_hash: h.finish(),
            env_fingerprint: env.fingerprint(),
        }
    }
}

/// Bitflag constants for [`CompiledProgram::flags`].
const PROG_USES_OLD_SELF: u8 = 1 << 0;
const PROG_OPTIONAL_OLD_SELF: u8 = 1 << 1;
const PROG_USES_INPUT_BYTE_CONSERVATION: u8 = 1 << 2;

/// Immutable, `Send + Sync` compiled CEL program ready for direct zero-JSON evaluation
/// over [`rk_dyndoc::ValueRef`].
#[derive(Clone, Debug)]
pub struct CompiledProgram {
    source: String,
    arena: Box<ExprArena>,
    node_types: Vec<CelType>,
    compiled_regexes: Vec<(ExprId, NfaRegex)>,
    result_type: CelType,
    estimated_cost: CostEstimate,
    config: CompileConfig,
    key: ProgramKey,
    flags: u8,
}

const _: () = assert!(core::mem::size_of::<CompiledProgram>() <= 256);

// Compile-time thread-safety guard (`Arc<CompiledProgram>` is shared across workers).
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CompiledProgram>();
};

impl CompiledProgram {
    /// Compiles and statically validates a CEL expression with [`CompileConfig::default`].
    pub fn compile(source: &str, env: &CompileEnv) -> Result<Self, CelError> {
        Self::compile_with_config(source, env, &CompileConfig::default())
    }

    /// Compiles and statically validates a CEL expression with explicit [`CompileConfig`].
    pub fn compile_with_config(
        source: &str,
        env: &CompileEnv,
        config: &CompileConfig,
    ) -> Result<Self, CelError> {
        let arena = parse_expr(
            source,
            config.max_expr_bytes,
            config.max_ast_depth,
            config.max_ast_nodes,
            env.allows_cel_bind(),
        )?;
        let tc = typecheck(&arena, env, config.max_ast_depth)?;
        let static_cost = estimate_static_cost(
            &arena,
            env,
            &tc.node_types,
            &tc.compiled_regexes,
            config.static_cost_budget,
            config.max_ast_depth,
        )?;
        let mut flags = 0u8;
        if tc.uses_old_self {
            flags |= PROG_USES_OLD_SELF;
        }
        if env.is_optional_old_self() {
            flags |= PROG_OPTIONAL_OLD_SELF;
        }
        if static_cost.uses_input_byte_conservation {
            flags |= PROG_USES_INPUT_BYTE_CONSERVATION;
        }
        Ok(Self {
            source: source.to_owned(),
            arena: Box::new(arena),
            node_types: tc.node_types,
            compiled_regexes: tc.compiled_regexes,
            result_type: tc.root_type,
            estimated_cost: static_cost.estimate,
            config: *config,
            key: ProgramKey::compute(source, env),
            flags,
        })
    }

    /// Worst-case cost of this expression in cel-go's cost units: what
    /// upstream's `cel.Env.EstimateCost` returns as `Max` with the Kubernetes
    /// library cost estimator and a size estimator that reads the bounds of
    /// the variables declared in `env` (the DRA `CompilationResult.MaxCost`).
    ///
    /// This is NOT [`Self::estimated_cost`], the engine's own model.
    /// `env` must be the environment the program was compiled in;
    /// `any_max_size` bounds the size of a value declared as
    /// [`CelType::Dyn`] (upstream's `any` attribute value).
    ///
    /// # Errors
    ///
    /// A comprehension whose range is such a declared value: cel-go's type
    /// checker rejects it, the engine's (which has no `any` type) does not.
    pub fn celgo_max_cost(&self, env: &CompileEnv, any_max_size: u64) -> Result<u64, CelError> {
        let sizes = SizeModel::Declared {
            any_max: any_max_size,
        };
        crate::celgo_cost::max_cost(&self.arena, &self.node_types, env, sizes)
    }

    /// Worst-case cost of this `x-kubernetes-validations` expression in cel-go's cost
    /// units (upstream `CompilationResult.MaxCost`). `env` must be the environment the
    /// program was compiled in.
    ///
    /// # Errors
    ///
    /// As [`Self::celgo_max_cost`].
    pub fn celgo_crd_cost(&self, env: &CompileEnv) -> Result<u64, CelError> {
        crate::celgo_cost::max_cost(&self.arena, &self.node_types, env, SizeModel::Request)
    }

    /// The cost that decides whether a CRD may use this expression: the lower of the
    /// engine's own worst case and upstream's. Upstream charges next to nothing for
    /// comparing whole objects (`self == oldSelf`), where the engine's bound covers every
    /// entry they can hold. The runtime budget limits what an evaluation really costs.
    fn crd_admission_cost(&self, env: &CompileEnv) -> u64 {
        let own = self.estimated_cost.max;
        self.celgo_crd_cost(env)
            .map_or(own, |upstream| upstream.min(own))
    }

    /// Original CEL source string.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Statically inferred result [`CelType`].
    #[must_use]
    pub fn result_type(&self) -> &CelType {
        &self.result_type
    }

    /// Returns `true` if this expression references `oldSelf` (a Kubernetes transition rule).
    #[must_use]
    pub const fn uses_old_self(&self) -> bool {
        (self.flags & PROG_USES_OLD_SELF) != 0
    }

    /// Returns `true` if `oldSelf` was compiled with `optionalOldSelf: true`.
    #[must_use]
    pub const fn is_optional_old_self(&self) -> bool {
        (self.flags & PROG_OPTIONAL_OLD_SELF) != 0
    }

    /// Returns `true` if static cost analysis relied on Kubernetes' 3 MiB input-byte
    /// conservation bound (which is enforced unconditionally at evaluation entry).
    #[must_use]
    pub const fn uses_input_byte_conservation(&self) -> bool {
        (self.flags & PROG_USES_INPUT_BYTE_CONSERVATION) != 0
    }

    /// Returns `true` if this rule should be skipped on `CREATE` (when `oldSelf` is absent),
    /// matching Kubernetes `x-kubernetes-validations` transition rule semantics.
    #[must_use]
    pub const fn should_skip_without_old_self(&self) -> bool {
        self.uses_old_self() && !self.is_optional_old_self()
    }

    /// KEP-2876 static `[min, max]` cost estimate.
    #[must_use]
    pub const fn estimated_cost(&self) -> CostEstimate {
        self.estimated_cost
    }

    /// Default per-evaluation runtime cost budget configured at compile time.
    #[must_use]
    pub const fn runtime_cost_budget(&self) -> u64 {
        self.config.runtime_cost_budget
    }

    /// Exact [`CompileConfig`] limits under which this program was compiled.
    #[must_use]
    pub const fn compile_config(&self) -> CompileConfig {
        self.config
    }

    /// Deduplication key `(rule_hash, env_fingerprint)`.
    #[must_use]
    pub const fn program_key(&self) -> ProgramKey {
        self.key
    }

    /// Evaluates this program against `self_val` and optional `old_self`.
    pub fn eval(
        &self,
        self_val: ValueRef<'_>,
        old_self: Option<ValueRef<'_>>,
    ) -> Result<EvalValue, CelError> {
        let mut scratch = EvalScratch::new();
        let ctx = EvalContext::new(self_val, old_self);
        let mut cost = CostTracker::new(self.config.runtime_cost_budget);
        let val = evaluate_with_cost(
            &self.arena,
            &self.node_types,
            &self.compiled_regexes,
            self.is_optional_old_self(),
            self.uses_input_byte_conservation(),
            &ctx,
            &mut cost,
            &mut scratch,
        )?;
        Ok(val.into_owned_with_scratch(&scratch.bytes_buf))
    }

    /// Evaluates this program expecting a `bool` result (standard CRD validation rule path).
    pub fn eval_bool(
        &self,
        self_val: ValueRef<'_>,
        old_self: Option<ValueRef<'_>>,
    ) -> Result<bool, CelError> {
        let mut scratch = EvalScratch::new();
        self.eval_bool_with_scratch(self_val, old_self, &mut scratch)
    }

    /// Zero-allocation steady-state boolean evaluation reusing caller-owned [`EvalScratch`].
    pub fn eval_bool_with_scratch(
        &self,
        self_val: ValueRef<'_>,
        old_self: Option<ValueRef<'_>>,
        scratch: &mut EvalScratch,
    ) -> Result<bool, CelError> {
        let mut cost = CostTracker::new(self.config.runtime_cost_budget);
        self.eval_bool_with_tracker(
            self_val,
            old_self,
            &mut cost,
            scratch,
            self.uses_input_byte_conservation(),
        )
    }

    /// Zero-allocation boolean evaluation threading `&mut CostTracker` so consumed cost is
    /// preserved on BOTH `Ok` and `Err`. `enforce_input_byte_limit` is `false` only when the
    /// caller has already checked these exact inputs (or the program does not rely on them).
    fn eval_bool_with_tracker(
        &self,
        self_val: ValueRef<'_>,
        old_self: Option<ValueRef<'_>>,
        cost: &mut CostTracker,
        scratch: &mut EvalScratch,
        enforce_input_byte_limit: bool,
    ) -> Result<bool, CelError> {
        let ctx = EvalContext::new(self_val, old_self);
        let val = evaluate_with_cost(
            &self.arena,
            &self.node_types,
            &self.compiled_regexes,
            self.is_optional_old_self(),
            enforce_input_byte_limit,
            &ctx,
            cost,
            scratch,
        )?;
        val.as_bool().ok_or_else(|| {
            err_cold(
                CelErrorKind::TypeError,
                "CEL validation rule did not return bool",
            )
        })
    }

    /// Evaluates with an explicit `&mut CostTracker` so consumed cost is preserved on `Err`.
    fn eval_with_tracker(
        &self,
        ctx: &EvalContext<'_>,
        cost: &mut CostTracker,
        scratch: &mut EvalScratch,
    ) -> Result<EvalValue, CelError> {
        let val = evaluate_with_cost(
            &self.arena,
            &self.node_types,
            &self.compiled_regexes,
            self.is_optional_old_self(),
            self.uses_input_byte_conservation(),
            ctx,
            cost,
            scratch,
        )?;
        Ok(val.into_owned_with_scratch(&scratch.bytes_buf))
    }

    /// Effective runtime budget: the context override, else the compile-time default.
    const fn effective_budget(&self, ctx: &EvalContext<'_>) -> u64 {
        if ctx.runtime_cost_budget > 0 {
            ctx.runtime_cost_budget
        } else {
            self.config.runtime_cost_budget
        }
    }

    /// Evaluates with full [`EvalContext`] and reusable [`EvalScratch`], returning [`EvalOutcome`].
    pub fn eval_with_context(
        &self,
        ctx: &EvalContext<'_>,
        scratch: &mut EvalScratch,
    ) -> Result<EvalOutcome, CelError> {
        let (res, cost_used) = self.eval_with_context_charged(ctx, scratch);
        res.map(|value| EvalOutcome { value, cost_used })
    }

    /// Like `eval_with_context`, but always reports the runtime cost consumed, also when
    /// evaluation fails.
    ///
    /// The reported cost is the runtime cost counter at the point of success or failure; for a
    /// [`CelErrorKind::CostBudgetExceeded`] error it is at least the effective budget (also
    /// when the 3 MiB input-size guard rejects the inputs before any step is charged).
    pub fn eval_with_context_charged(
        &self,
        ctx: &EvalContext<'_>,
        scratch: &mut EvalScratch,
    ) -> (Result<EvalValue, CelError>, u64) {
        let budget = self.effective_budget(ctx);
        let mut cost = CostTracker::new(budget);
        let res = self.eval_with_tracker(ctx, &mut cost, scratch);
        let used = match &res {
            Err(e) if e.kind() == CelErrorKind::CostBudgetExceeded => cost.used().max(budget),
            _ => cost.used(),
        };
        (res, used)
    }

    /// Distinct field names `f` selected directly on the top-level identifier `ident`
    /// anywhere in the program (`ident.f`, `has(ident.f)`, `ident.?f`, and `ident['f']` with a
    /// string literal index), in first-occurrence order.
    ///
    /// Purely syntactic over the parsed AST: whitespace (`ident . f`) is handled, string
    /// literals are never mistaken for references, and references inside a comprehension
    /// whose iteration variable shadows `ident` are skipped.
    #[must_use]
    pub fn selected_fields(&self, ident: &str) -> Vec<String> {
        self.arena.selected_fields(ident)
    }
}

/// Deduplication cache of immutable `Arc<CompiledProgram>` instances keyed by
/// `(ProgramKey, CompileConfig)` so stricter limits never hit an entry compiled under lax limits.
#[derive(Clone, Debug, Default)]
pub struct ProgramCache {
    entries: BTreeMap<(ProgramKey, CompileConfig), Arc<CompiledProgram>>,
}

const _: () = assert!(core::mem::size_of::<ProgramCache>() <= 32);

impl ProgramCache {
    /// Creates an empty program cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cached `Arc<CompiledProgram>` matching `(source, env, config)` or compiles and caches it on miss.
    pub fn get_or_compile(
        &mut self,
        source: &str,
        env: &CompileEnv,
        config: &CompileConfig,
    ) -> Result<Arc<CompiledProgram>, CelError> {
        let key = (ProgramKey::compute(source, env), *config);
        if let Some(existing) = self.entries.get(&key) {
            if existing.source() == source && existing.config == *config {
                return Ok(Arc::clone(existing));
            }
        }
        let prog = Arc::new(CompiledProgram::compile_with_config(source, env, config)?);
        self.entries.insert(key, Arc::clone(&prog));
        Ok(prog)
    }

    /// Number of unique compiled programs cached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Specification of a single Kubernetes `x-kubernetes-validations` rule.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidationRuleSpec {
    /// Required boolean CEL rule expression.
    pub rule: String,
    /// Optional static failure message.
    pub message: Option<String>,
    /// Optional dynamic CEL expression returning a string failure message.
    pub message_expression: Option<String>,
    /// Optional Kubernetes `StatusCause` reason.
    pub reason: Option<String>,
    /// Optional custom field path reported on failure.
    pub field_path: Option<String>,
    /// Kubernetes `optionalOldSelf` flag.
    pub optional_old_self: bool,
}

const _: () = assert!(core::mem::size_of::<ValidationRuleSpec>() <= 136);

/// Single compiled `x-kubernetes-validations` entry inside a [`CompiledRuleSet`].
#[derive(Clone, Debug)]
pub struct CompiledValidationRule {
    /// Compiled boolean validation program.
    pub program: Arc<CompiledProgram>,
    /// Optional compiled `messageExpression` program.
    pub message_program: Option<Arc<CompiledProgram>>,
    /// Static message fallback.
    pub message: Option<String>,
    /// Machine-readable reason.
    pub reason: Option<String>,
    /// Custom field path.
    pub field_path: Option<String>,
    /// Static cost of one evaluation of the rule and its `messageExpression`.
    pub static_cost: u64,
}

const _: () = assert!(core::mem::size_of::<CompiledValidationRule>() <= 96);

/// Failure produced when a rule in a [`CompiledRuleSet`] evaluates to `false` or errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleFailure {
    /// 0-based index of the failing rule in the rule set.
    pub rule_index: usize,
    /// Human-readable error message (from `messageExpression`, `message`, or default).
    pub message: String,
    /// Optional Kubernetes reason string.
    pub reason: Option<String>,
    /// Optional custom field path.
    pub field_path: Option<String>,
}

const _: () = assert!(core::mem::size_of::<RuleFailure>() <= 88);

/// Compiled set of `x-kubernetes-validations` rules for a schema node with aggregate
/// KEP-2876 per-CRD static cost and shared per-resource runtime cost enforcement.
#[derive(Clone, Debug)]
pub struct CompiledRuleSet {
    rules: Vec<CompiledValidationRule>,
    total_estimated_cost: u64,
    runtime_cost_budget: u64,
}

const _: () = assert!(core::mem::size_of::<CompiledRuleSet>() <= 48);

impl CompiledRuleSet {
    /// Compiles a single `x-kubernetes-validations` rule against `self_type`, enforcing
    /// `optionalOldSelf`, return-type rules, and `budget` on the rule + optional
    /// `messageExpression` static cost. Returns `(compiled_rule, rule_estimated_cost)`.
    pub fn compile_rule(
        spec: &ValidationRuleSpec,
        self_type: &CelType,
        config: &CompileConfig,
        budget: u64,
        cache: &mut ProgramCache,
    ) -> Result<(CompiledValidationRule, u64), CelError> {
        let env = CompileEnv::new(self_type.clone()).with_optional_old_self(spec.optional_old_self);
        // The budget applies to the admission cost, not to the engine's own estimate.
        let unlimited = CompileConfig {
            static_cost_budget: u64::MAX,
            ..*config
        };
        let compile = |cache: &mut ProgramCache, source: &str| {
            let prog = cache.get_or_compile(source, &env, &unlimited)?;
            let cost = prog.crd_admission_cost(&env);
            if cost > config.static_cost_budget {
                return Err(err_cost_budget(cost, config.static_cost_budget));
            }
            Ok((prog, cost))
        };
        let (prog, mut rule_cost) = compile(cache, &spec.rule)?;
        if !matches!(prog.result_type(), CelType::Bool | CelType::Dyn) {
            return Err(err_cold(
                CelErrorKind::TypeError,
                "x-kubernetes-validations rule must evaluate to bool",
            ));
        }
        if spec.optional_old_self && !prog.uses_old_self() {
            return Err(err_cold(
                CelErrorKind::InvalidArgument,
                "optionalOldSelf may not be set if oldSelf is not used in rule",
            ));
        }

        let msg_prog = if let Some(ref expr) = spec.message_expression {
            let (mp, cost) = compile(cache, expr)?;
            if !matches!(mp.result_type(), CelType::String { .. } | CelType::Dyn) {
                return Err(err_cold(
                    CelErrorKind::TypeError,
                    "messageExpression must evaluate to string",
                ));
            }
            rule_cost = rule_cost.saturating_add(cost);
            Some(mp)
        } else {
            None
        };

        if rule_cost > budget {
            return Err(err_cost_budget(rule_cost, budget));
        }

        Ok((
            CompiledValidationRule {
                program: prog,
                message_program: msg_prog,
                message: spec.message.clone(),
                reason: spec.reason.clone(),
                field_path: spec.field_path.clone(),
                static_cost: rule_cost,
            },
            rule_cost,
        ))
    }

    /// Assembles a [`CompiledRuleSet`] directly from pre-compiled rules (enforcing
    /// `per_crd_budget` on `total_estimated_cost`).
    pub fn from_compiled_rules(
        rules: Vec<CompiledValidationRule>,
        total_estimated_cost: u64,
        per_crd_budget: u64,
        runtime_cost_budget: u64,
    ) -> Result<Self, CelError> {
        if total_estimated_cost > per_crd_budget {
            return Err(err_cost_budget(total_estimated_cost, per_crd_budget));
        }
        Ok(Self {
            rules,
            total_estimated_cost,
            runtime_cost_budget,
        })
    }

    /// Compiles all rules against `self_type`, enforcing both per-rule and per-CRD
    /// (`DEFAULT_PER_CRD_COST_BUDGET`) static cost budgets and `optionalOldSelf` validity.
    pub fn compile(
        specs: &[ValidationRuleSpec],
        self_type: &CelType,
        config: &CompileConfig,
        per_crd_budget: u64,
        cache: &mut ProgramCache,
    ) -> Result<Self, CelError> {
        let mut compiled = Vec::with_capacity(specs.len());
        let mut total_cost = 0u64;

        for spec in specs {
            let (rule, rule_cost) =
                Self::compile_rule(spec, self_type, config, per_crd_budget, cache)?;
            total_cost = total_cost.saturating_add(rule_cost);
            if total_cost > per_crd_budget {
                return Err(err_cost_budget(total_cost, per_crd_budget));
            }
            compiled.push(rule);
        }

        Self::from_compiled_rules(
            compiled,
            total_cost,
            per_crd_budget,
            config.runtime_cost_budget,
        )
    }

    /// Compiles with default per-rule (`10_000_000`) and per-CRD (`100_000_000`) budgets.
    pub fn compile_default(
        specs: &[ValidationRuleSpec],
        self_type: &CelType,
    ) -> Result<Self, CelError> {
        let mut cache = ProgramCache::new();
        Self::compile(
            specs,
            self_type,
            &CompileConfig::default(),
            DEFAULT_PER_CRD_COST_BUDGET,
            &mut cache,
        )
    }

    /// Overrides the shared per-resource runtime cost budget enforced across all rules.
    #[must_use]
    pub const fn with_runtime_cost_budget(mut self, budget: u64) -> Self {
        self.runtime_cost_budget = budget;
        self
    }

    /// Shared per-resource runtime cost budget across all rules in this set.
    #[must_use]
    pub const fn runtime_cost_budget(&self) -> u64 {
        self.runtime_cost_budget
    }

    /// Compiled validation rules.
    #[must_use]
    pub fn rules(&self) -> &[CompiledValidationRule] {
        &self.rules
    }

    /// Aggregate worst-case static cost across all rules in this set.
    #[must_use]
    pub const fn total_estimated_cost(&self) -> u64 {
        self.total_estimated_cost
    }

    /// Evaluates all applicable rules against `self_val` and optional `old_self` under this
    /// rule set's shared per-resource runtime cost budget, automatically skipping non-optional
    /// transition rules on `CREATE` (`old_self.is_none()`).
    pub fn validate(
        &self,
        self_val: ValueRef<'_>,
        old_self: Option<ValueRef<'_>>,
        scratch: &mut EvalScratch,
    ) -> Vec<RuleFailure> {
        self.validate_with_budget(self_val, old_self, self.runtime_cost_budget, scratch)
            .0
    }

    /// Evaluates all applicable rules under an explicit shared `budget`, returning
    /// `(failures, remaining_budget)`. If the shared budget is exhausted, subsequent rules are
    /// skipped (matching upstream Kubernetes `apiextensions` CEL validation).
    pub fn validate_with_budget(
        &self,
        self_val: ValueRef<'_>,
        old_self: Option<ValueRef<'_>>,
        budget: u64,
        scratch: &mut EvalScratch,
    ) -> (Vec<RuleFailure>, u64) {
        self.validate_impl(self_val, old_self, budget, scratch, true)
    }

    /// Body of [`Self::validate_with_budget`].
    ///
    /// Every rule here sees the same (`self_val`, `old_self`), and the 3 MiB input bound is a
    /// pure function of them: with `share_input_check`, once it has passed for one rule it is
    /// not re-walked for later rules. A failed check is never remembered, so every later rule
    /// re-checks and fails exactly as before. `share_input_check = false` is the per-rule
    /// re-walk, kept as the differential-test reference.
    fn validate_impl(
        &self,
        self_val: ValueRef<'_>,
        old_self: Option<ValueRef<'_>>,
        budget: u64,
        scratch: &mut EvalScratch,
        share_input_check: bool,
    ) -> (Vec<RuleFailure>, u64) {
        let mut failures = Vec::new();
        let mut remaining = budget;
        let mut inputs_checked = false;

        for (idx, rule) in self.rules.iter().enumerate() {
            if old_self.is_none() && rule.program.should_skip_without_old_self() {
                continue;
            }
            if remaining == 0 {
                let err = err_cost_budget(budget, budget);
                failures.push(failure_from_err(idx, rule, &err));
                break;
            }
            let eff_budget = rule.program.runtime_cost_budget().min(remaining);
            let mut tracker = CostTracker::new(eff_budget);
            let res = eval_rule_bool(
                &rule.program,
                self_val,
                old_self,
                &mut tracker,
                scratch,
                share_input_check.then_some(&mut inputs_checked),
            );
            remaining = remaining.saturating_sub(tracker.used());
            match res {
                Ok(true) => {}
                Ok(false) => {
                    match resolve_failure_message(rule, self_val, old_self, remaining, scratch) {
                        Ok((msg, msg_used)) => {
                            remaining = remaining.saturating_sub(msg_used);
                            failures.push(RuleFailure {
                                rule_index: idx,
                                message: msg,
                                reason: rule.reason.clone(),
                                field_path: rule.field_path.clone(),
                            });
                        }
                        Err((err, msg_used)) => {
                            remaining = remaining.saturating_sub(msg_used);
                            failures.push(failure_from_err(idx, rule, &err));
                            if err.kind() == CelErrorKind::CostBudgetExceeded {
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    let exhausted = err.kind() == CelErrorKind::CostBudgetExceeded;
                    failures.push(failure_from_err(idx, rule, &err));
                    if exhausted {
                        break;
                    }
                }
            }
        }
        (failures, remaining)
    }
}

/// Evaluates one rule of a [`CompiledRuleSet`] pass. With `inputs_checked` (the pass shares
/// the input-size check), the 3 MiB input walk runs only while no earlier rule of the pass
/// has passed it; `None` re-walks per rule exactly as `eval_bool_with_scratch` does.
fn eval_rule_bool(
    program: &CompiledProgram,
    self_val: ValueRef<'_>,
    old_self: Option<ValueRef<'_>>,
    tracker: &mut CostTracker,
    scratch: &mut EvalScratch,
    inputs_checked: Option<&mut bool>,
) -> Result<bool, CelError> {
    let relies = program.uses_input_byte_conservation();
    let Some(checked) = inputs_checked else {
        return program.eval_bool_with_tracker(self_val, old_self, tracker, scratch, relies);
    };
    if relies && !*checked {
        check_eval_inputs(&EvalContext::new(self_val, old_self))?;
        *checked = true;
    }
    program.eval_bool_with_tracker(self_val, old_self, tracker, scratch, false)
}

#[cold]
#[inline(never)]
fn failure_from_err(
    rule_index: usize,
    rule: &CompiledValidationRule,
    err: &CelError,
) -> RuleFailure {
    RuleFailure {
        rule_index,
        message: err.message().to_owned(),
        reason: rule.reason.clone(),
        field_path: rule.field_path.clone(),
    }
}

fn resolve_failure_message(
    rule: &CompiledValidationRule,
    self_val: ValueRef<'_>,
    old_self: Option<ValueRef<'_>>,
    remaining_budget: u64,
    scratch: &mut EvalScratch,
) -> Result<(String, u64), (CelError, u64)> {
    let mut msg_used = 0u64;
    if let Some(ref mp) = rule.message_program {
        let eff = mp.runtime_cost_budget().min(remaining_budget);
        let ctx = EvalContext::new(self_val, old_self);
        let mut tracker = CostTracker::new(eff);
        match mp.eval_with_tracker(&ctx, &mut tracker, scratch) {
            Ok(val) => {
                msg_used = tracker.used();
                if let Some(s) = val.as_str() {
                    if !s.is_empty() {
                        return Ok((s.to_owned(), msg_used));
                    }
                }
            }
            Err(err) => {
                msg_used = tracker.used();
                if err.kind() == CelErrorKind::CostBudgetExceeded {
                    return Err((err, msg_used));
                }
            }
        }
    }
    if let Some(ref static_msg) = rule.message {
        return Ok((static_msg.clone(), msg_used));
    }
    Ok((format!("failed rule: {}", rule.program.source()), msg_used))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::ObjectSchema;
    use rk_dyndoc::DynDoc;

    /// Sharing the input-size check across rules yields exactly the per-rule re-walk's
    /// failures (index, message, reason, field path) and remaining budget.
    #[test]
    fn shared_input_check_matches_per_rule_check() {
        let self_ty = CelType::object(
            ObjectSchema::new()
                .with_field("name", CelType::string())
                .with_field("n", CelType::Int)
                .with_field("items", CelType::list(CelType::string())),
        );
        let spec = |rule: &str, message_expression: Option<&str>, message: Option<&str>| {
            ValidationRuleSpec {
                rule: rule.to_owned(),
                message_expression: message_expression.map(str::to_owned),
                message: message.map(str::to_owned),
                reason: Some("FieldValueInvalid".to_owned()),
                field_path: Some(".spec".to_owned()),
                ..ValidationRuleSpec::default()
            }
        };
        let specs = [
            spec("1 == 1", None, None),
            spec(
                "self.name.startsWith('a')",
                Some("'bad name: ' + self.name"),
                None,
            ),
            spec("self.n < 10", None, Some("n too large")),
            spec("self.n == oldSelf.n", None, Some("n is immutable")),
            spec("size(self.items) < 3", None, None),
            spec("2 == 3", None, None),
        ];
        let set = CompiledRuleSet::compile_default(&specs, &self_ty).expect("compile rule set");
        let ok = DynDoc::parse_str(r#"{"name":"a","n":1,"items":[]}"#).expect("parse ok");
        let bad =
            DynDoc::parse_str(r#"{"name":"b","n":20,"items":["x","y","z"]}"#).expect("parse bad");
        let big = DynDoc::parse_str(&format!(
            r#"{{"name":"a","n":1,"items":["{}"]}}"#,
            "x".repeat(3 * 1024 * 1024)
        ))
        .expect("parse big");
        let (o, b, g) = (ok.root_ref(), bad.root_ref(), big.root_ref());
        let inputs = [
            (o, None),
            (b, None),
            (b, Some(o)),
            (o, Some(b)),
            (g, None),
            (o, Some(g)),
            (g, Some(g)),
            (b, Some(b)),
        ];
        let mut scratch = EvalScratch::new();
        let mut saw_size_failure = false;
        for budget in [set.runtime_cost_budget(), 1, 5, 20, 60] {
            for (self_val, old_self) in inputs {
                let shared = set.validate_impl(self_val, old_self, budget, &mut scratch, true);
                let per_rule = set.validate_impl(self_val, old_self, budget, &mut scratch, false);
                saw_size_failure |= shared
                    .0
                    .iter()
                    .any(|f| f.message.ends_with("exceeds budget 3145728"));
                assert_eq!(shared, per_rule, "budget {budget}");
            }
        }
        assert!(saw_size_failure, "the oversized input must be rejected");
    }
}
