//! cel-go compatible static cost ([`CompiledProgram::celgo_max_cost`]), the
//! `cel.bind` macro and the `self`-less environment, as the DRA device
//! selector environment uses them.
//!
//! The expected costs are the `expectCost` values (`CompilationResult.MaxCost`)
//! of upstream v1.37.3
//! `staging/src/k8s.io/dynamic-resource-allocation/cel/compile_test.go`.

use rk_cel::{
    CelErrorKind, CelType, CompileConfig, CompileEnv, CompiledProgram, EvalContext, EvalScratch,
    EvalValue, ExtraVar, ObjectSchema,
};
use rk_dyndoc::DynDoc;

/// `resource.DeviceAttributeMaxValueLength`: the size bound of an attribute.
const ANY_MAX: u64 = 64;

fn device_type() -> CelType {
    let by_domain = |value: CelType| {
        CelType::map_bounded(
            CelType::string_bounded(63),
            CelType::map_bounded(CelType::string_bounded(32), value, 32),
            32,
        )
    };
    CelType::object(
        ObjectSchema::new()
            .with_field("driver", CelType::string_bounded(63))
            .with_field("allowMultipleAllocations", CelType::Bool)
            .with_field("attributes", by_domain(CelType::Dyn))
            .with_field("capacity", by_domain(CelType::Quantity)),
    )
}

/// The DRA device selector environment.
fn dra_env() -> CompileEnv {
    CompileEnv::new(CelType::Dyn)
        .without_self()
        .with_cel_bind()
        .with_var("device", device_type())
}

fn compile(expression: &str, env: &CompileEnv) -> Result<CompiledProgram, rk_cel::CelError> {
    let config = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    CompiledProgram::compile_with_config(expression, env, &config)
}

fn max_cost(expression: &str) -> u64 {
    let env = dra_env();
    compile(expression, &env)
        .unwrap_or_else(|e| panic!("{expression}: {e}"))
        .celgo_max_cost(&env, ANY_MAX)
        .unwrap_or_else(|e| panic!("{expression}: {e}"))
}

const NESTED_ALL_7: &str = "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(x, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(y, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(z, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(z2, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(z3, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(z4, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(z5, int('1'.find('[0-9]*')) < 100)))))))";

#[test]
fn celgo_cost_matches_the_upstream_dra_expectations() {
    // (compile_test.go scenario, expression, expectCost)
    let cases: &[(&str, &str, u64)] = &[
        (
            "runtime-error-lookup-identifier",
            r#"device.attributes["no-such-domain"].noSuchAttr.isGreaterThan(quantity("0"))"#,
            6,
        ),
        (
            "runtime-error-lookup-map",
            r#"device.attributes["no-such-domain"]["noSuchAttr"].isGreaterThan(quantity("0"))"#,
            6,
        ),
        (
            "domain-check-negative",
            r#""no-such-domain" in device.attributes"#,
            3,
        ),
        (
            "domain-check-positive",
            r#""dra.example.com" in device.attributes"#,
            3,
        ),
        ("empty-driver-name", r#"device.driver == """#, 2),
        (
            "real-driver-name",
            r#"device.driver == "dra.example.com""#,
            4,
        ),
        (
            "driver-name-qualifier",
            r#"device.attributes["dra.example.com"].name"#,
            4,
        ),
        (
            "driver-name-qualifier-map-lookup",
            r#"device.attributes["dra.example.com"]["name"]"#,
            4,
        ),
        (
            "bind",
            r#"cel.bind(dra, device.attributes["dra.example.com"], dra.name)"#,
            15,
        ),
        (
            "qualified-attribute-name",
            r#"device.attributes["other.example.com"].name"#,
            4,
        ),
        ("int", r#"device.attributes["dra.example.com"].name > 0"#, 5),
        (
            "string",
            r#"device.attributes["dra.example.com"].name == "fish""#,
            5,
        ),
        (
            "list-of-bool",
            r#"device.attributes["dra.example.com"].names.size() == 2"#,
            6,
        ),
        (
            "version",
            r#"device.attributes["dra.example.com"].name.isGreaterThan(semver("0.0.1"))"#,
            6,
        ),
        (
            "version_v",
            r#"device.attributes["dra.example.com"].name.isGreaterThan(semver("v0.0.1", true)) && isSemver("v1.0.0", true)"#,
            7,
        ),
        (
            "quantity",
            r#"device.capacity["dra.example.com"].name.isGreaterThan(quantity("1Ki"))"#,
            6,
        ),
        (
            "check-positive",
            r#""name" in device.capacity["dra.example.com"] && device.capacity["dra.example.com"].name.isGreaterThan(quantity("1Ki"))"#,
            10,
        ),
        (
            "check-negative",
            r#"!("name" in device.capacity["dra.example.com"]) || device.capacity["dra.example.com"].name.isGreaterThan(quantity("1Ki"))"#,
            11,
        ),
        (
            "all",
            r#"
device.capacity["dra.example.com"].quantity.isGreaterThan(quantity("1Ki")) &&
device.attributes["dra.example.com"].bool &&
device.attributes["dra.example.com"].int > 0 &&
device.attributes["dra.example.com"].string == "fish" &&
device.attributes["dra.example.com"].version.isGreaterThan(semver("0.0.1")) &&
device.capacity["dra.example.com"]["quantity"].isGreaterThan(quantity("1Ki")) &&
device.attributes["dra.example.com"]["bool"] &&
device.attributes["dra.example.com"]["int"] > 0 &&
device.attributes["dra.example.com"]["string"] == "fish" &&
device.attributes["dra.example.com"]["version"].isGreaterThan(semver("0.0.1"))
"#,
            52,
        ),
        (
            "many",
            r#"device.attributes["dra.example.com"].a && device.attributes["dra.example.com"].b && device.attributes["dra.example.com"].c"#,
            12,
        ),
        (
            "check_attribute_domains",
            r#"device.attributes.exists_one(x, x == "dra.example.com")"#,
            164,
        ),
        (
            "check_attribute_ids",
            r#"device.attributes["dra.example.com"].exists_one(x, x == "services")"#,
            133,
        ),
        (
            "split_attribute",
            r#"device.attributes["dra.example.com"].services.split("example").size() >= 2"#,
            19,
        ),
        (
            "regexp_attribute",
            r#"device.attributes["dra.example.com"].services.matches("[^a]?sym")"#,
            18,
        ),
        (
            "check_capacity_domains",
            r#"device.capacity.exists_one(x, x == "dra.example.com")"#,
            164,
        ),
        (
            "check_capacity_ids",
            r#"device.capacity["dra.example.com"].exists_one(x, x == "memory")"#,
            133,
        ),
        ("expensive", NESTED_ALL_7, 85_555_551),
        (
            "allow_multiple_allocations",
            "device.allowMultipleAllocations == true",
            3,
        ),
        (
            "allow_multiple_allocations_default",
            "device.allowMultipleAllocations == false",
            3,
        ),
        // `in` on an attribute costs the attribute size bound.
        (
            "in-operator-equivalent-to-includes",
            r#""fish" in device.attributes["dra.example.com"].name"#,
            4 + 64,
        ),
    ];
    let mut failures = Vec::new();
    for (scenario, expression, want) in cases {
        let got = max_cost(expression);
        if got != *want {
            failures.push(format!("{scenario}: want {want}, got {got}: {expression}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The pieces of cel-go's estimator the upstream table does not reach, each
/// derived by hand from `checker/cost.go` and `library/cost.go`.
#[test]
fn celgo_cost_of_macros_literals_and_library_calls() {
    let cases: &[(&str, u64)] = &[
        ("true", 0),
        ("-1 < 2", 1),
        // `all` over a literal list: 10 (list) + 10 * (2 + 1 + body) + 1,
        // body = `int('1'.find('[0-9]*')) < 100` = 2 (find) + 1 + 1.
        (
            "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(x, int('1'.find('[0-9]*')) < 100)",
            81,
        ),
        // `exists`: 10 + 3 * (3 + 1 + (1 + 1)) + 1.
        ("[1, 2, 3].exists(x, x > 0)", 29),
        // `map`: 10 + 10 (accumulator) + 3 * (12 + (1 + 1)) + 1, then
        // `size()` and `==`.
        ("[1, 2, 3].map(x, x * 2).size() == 3", 65),
        // `filter`: 10 + 10 + 3 * (13 + 2) + 1, `size()`, `>`.
        ("[1, 2, 3].filter(x, x > 1).size() > 0", 68),
        // Filtered `map`: 10 + 10 + 3 * (2 + 2 + 12) + 1, `size()`, `>`.
        ("[1, 2, 3].map(x, x > 1, x * 2).size() > 0", 71),
        // `has()` is free in the Kubernetes environment.
        (r#"has(device.attributes["dra.example.com"].model)"#, 3),
        // Two attributes: min(64, 64) * 0.1 rounded up.
        (
            r#"device.attributes["a.example.com"].x == device.attributes["a.example.com"].y"#,
            4 + 4 + 7,
        ),
        // startsWith costs its argument, contains both operands.
        (r#"device.driver.startsWith("gpu.")"#, 2 + 1),
        (r#"device.driver.contains("gpu")"#, 2 + 7),
        (
            r#"device.attributes["a.example.com"].model.lowerAscii() == "a100""#,
            4 + 7 + 1,
        ),
        // A map literal costs 30, a conditional the dearer branch.
        (r#"{"a": 1}.size() == 1"#, 30 + 1 + 1),
        (
            "device.allowMultipleAllocations ? device.driver == 'a' : true",
            2 + 2 + 1,
        ),
        // A bind variable keeps the declaration it was bound to: `x` is a
        // key of the inner map (at most 32 characters).
        (
            r#"cel.bind(dra, device.attributes["dra.example.com"], dra.exists_one(x, x == "services"))"#,
            10 + 3 + (1 + 32 * (2 + 2) + 2),
        ),
        // `sets.contains` multiplies both list sizes.
        ("sets.contains([1, 2, 3], [1, 2])", 10 + 10 + 6 + 1),
        ("lists.range(5).size() == 5", 5 + 1 + 10 + 1 + 1),
        // A type is a scalar since cel-go v0.33 (v1.37: no bound at all).
        ("type(device.driver) == type('a')", (2 + 1) + 1 + 1),
    ];
    let mut failures = Vec::new();
    for (expression, want) in cases {
        let got = max_cost(expression);
        if got != *want {
            failures.push(format!("want {want}, got {got}: {expression}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn celgo_cost_scales_with_nesting_like_upstream() {
    let nested = |levels: usize| {
        (0..levels)
            .rev()
            .fold("int('1'.find('[0-9]*')) < 100".to_owned(), |body, i| {
                format!("[1, 2, 3, 4, 5, 6, 7, 8, 9, 10].all(x{i}, {body})")
            })
    };
    // cost(n) = 41 + 10 * cost(n - 1), cost(0) = 4.
    assert_eq!(
        (1..=7).map(|n| max_cost(&nested(n))).collect::<Vec<_>>(),
        [81, 851, 8_551, 85_551, 855_551, 8_555_551, 85_555_551]
    );
}

#[test]
fn celgo_cost_rejects_a_comprehension_over_an_any_value() {
    // Upstream `macro-compilation-error-new-expressions`: without list-type
    // attributes an attribute is `any`, which is not iterable.
    let env = dra_env();
    for expression in [
        r#"device.attributes["dra.example.com"].ids.exists(id, id == 1)"#,
        r#"cel.bind(ids, device.attributes["dra.example.com"].ids, ids.all(id, id > 0))"#,
    ] {
        let program = compile(expression, &env).expect("the engine types the value dyn");
        let err = program.celgo_max_cost(&env, ANY_MAX).unwrap_err();
        assert_eq!(err.kind(), CelErrorKind::TypeError, "{expression}");
        assert!(
            err.to_string()
                .contains("expression of type 'any' cannot be range of a comprehension"),
            "{expression}: {err}"
        );
    }
    // The maps themselves are iterable.
    // `all`: (2 + 2) per key, as upstream's comment on its `all` case spells out.
    assert_eq!(
        max_cost(r#"device.attributes["a.example.com"].all(k, k != "")"#),
        3 + 32 * 4 + 1
    );
}

#[test]
fn cel_bind_is_a_macro_only_where_the_environment_enables_it() {
    let bind = r#"cel.bind(dra, device.attributes["dra.example.com"], dra.model == "a100" && dra.index < 4)"#;
    // The Kubernetes base environment (CRD rules, admission policies) has
    // no `cel.bind`.
    let plain = CompileEnv::new(CelType::Dyn)
        .without_old_self()
        .with_var("device", device_type());
    let err = compile(bind, &plain).unwrap_err();
    assert_eq!(err.kind(), CelErrorKind::UnknownIdentifier, "{err}");

    let env = dra_env();
    let program = compile(bind, &env).expect("cel.bind compiles");
    assert_eq!(program.result_type(), &CelType::Bool);

    // It evaluates to its body with the variable bound.
    let eval = |json: &str| {
        let device = DynDoc::parse_str(json).expect("valid JSON");
        let empty = DynDoc::empty_object();
        let schema = device_type();
        let vars = [ExtraVar {
            name: "device",
            value: device.root_ref(),
            schema: Some(&schema),
        }];
        let ctx = EvalContext::new(empty.root_ref(), None).with_extra_vars(&vars);
        let mut scratch = EvalScratch::new();
        match program
            .eval_with_context(&ctx, &mut scratch)
            .expect("eval")
            .value
        {
            EvalValue::Bool(b) => b,
            other => panic!("not a bool: {other:?}"),
        }
    };
    assert!(eval(
        r#"{"driver":"dra.example.com","attributes":{"dra.example.com":{"model":"a100","index":2}},"capacity":{}}"#
    ));
    assert!(!eval(
        r#"{"driver":"dra.example.com","attributes":{"dra.example.com":{"model":"a100","index":7}},"capacity":{}}"#
    ));

    // Nested binds, and a bind variable shadowing an outer one.
    let nested = r#"cel.bind(a, device.attributes["dra.example.com"], cel.bind(m, a.model, m == "a100" && cel.bind(m, a.index, m == 2)))"#;
    let program = compile(nested, &env).expect("nested cel.bind compiles");
    assert_eq!(program.result_type(), &CelType::Bool);

    // Malformed uses are syntax errors, as cel-go's macro expander reports.
    for bad in [
        "cel.bind(x, 1)",
        "cel.bind(x, 1, 2, 3)",
        "cel.bind(device.driver, 1, true)",
    ] {
        let err = compile(bad, &env).unwrap_err();
        assert_eq!(err.kind(), CelErrorKind::SyntaxError, "{bad}: {err}");
    }
    // `cel` is not a variable.
    let err = compile("cel == 1", &env).unwrap_err();
    assert_eq!(err.kind(), CelErrorKind::UnknownIdentifier, "{err}");
}

/// v1.38 `library.CostEstimator.EstimateCallCost`: what a URL accessor returns
/// is no longer than the URL (three times that when percent-encoded), so a
/// string function applied to it has a bounded cost.
#[test]
fn url_components_are_bounded_by_the_url() {
    let attribute = r#"device.attributes["dra.example.com"].address"#;
    let plain = max_cost(&format!("{attribute}.matches('ab')"));
    // Parsing traverses the attribute (64 * 0.1), the accessor costs 1.
    let url = plain + 7 + 1;
    for accessor in ["getScheme", "getHost", "getHostname", "getPort"] {
        assert_eq!(
            max_cost(&format!("url({attribute}).{accessor}().matches('ab')")),
            url,
            "{accessor}"
        );
    }
    // 193 characters instead of 65 to match.
    assert_eq!(
        max_cost(&format!("url({attribute}).getEscapedPath().matches('ab')")),
        url + 13
    );
}

#[test]
fn an_environment_without_self_does_not_resolve_self_or_old_self() {
    let env = dra_env();
    for expression in ["self == 1", "oldSelf == 1", "has(self.x)"] {
        let err = compile(expression, &env).unwrap_err();
        assert_eq!(
            err.kind(),
            CelErrorKind::UnknownIdentifier,
            "{expression}: {err}"
        );
    }
    assert!(env.allows_cel_bind() && !env.has_self() && !env.allows_old_self());
    // The default environment is unchanged.
    let default = CompileEnv::default();
    assert!(default.has_self() && default.allows_old_self() && !default.allows_cel_bind());
    assert!(compile("self == 1", &default).is_ok());
    // A variable may still be called `self` explicitly.
    let named = CompileEnv::new(CelType::Dyn)
        .without_self()
        .with_var("self", CelType::Int);
    assert_eq!(
        compile("self + 1", &named).expect("compiles").result_type(),
        &CelType::Int
    );
    // The two environments never share a compiled program.
    assert_ne!(env.fingerprint(), dra_env_with_self().fingerprint());
}

fn dra_env_with_self() -> CompileEnv {
    CompileEnv::new(CelType::Dyn)
        .without_old_self()
        .with_cel_bind()
        .with_var("device", device_type())
}

/// Every case of upstream v1.38.0 `TestCostEstimation`
/// (`apiextensions-apiserver/pkg/apiserver/schema/cel/compilation_test.go`), once without
/// and once with explicit bounds, plus immutability rules. `maxCost` is
/// `CompilationResult.MaxCost` as upstream's own `Compile` computed it.
#[test]
fn crd_rule_costs_match_upstream() {
    // `CelType` does not hold what these depend on, so the cost is higher than upstream's.
    const HIGHER: [&str; 4] = [
        // `date` and `date-time` are one type, with the smaller minimum size.
        "date-time array with all",
        "map of date-times with all",
        // An `enum` bounds the string in characters, not in bytes.
        "enums with maxLength equals to the longest possible value",
        // `maxLength` of an int-or-string.
        "IntOrString type with quantity rule (bounded)",
    ];
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/crd-rule-costs-v1.38.0.json")).unwrap();
    let mut wrong = Vec::new();
    for case in cases.as_array().unwrap() {
        let schema = &case["schema"];
        let rule = schema["x-kubernetes-validations"][0]["rule"]
            .as_str()
            .unwrap();
        let env = CompileEnv::new(CelType::from_openapi_json(&schema.to_string()).unwrap());
        let got = compile(rule, &env).and_then(|p| p.celgo_crd_cost(&env));
        let want = case["maxCost"].as_u64().unwrap();
        let higher = HIGHER.contains(&case["name"].as_str().unwrap());
        if !got
            .as_ref()
            .is_ok_and(|&got| if higher { got > want } else { got == want })
        {
            wrong.push(format!(
                "{}: `{rule}` got {got:?}, want {want}",
                case["name"]
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
