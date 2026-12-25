//! Consolidated integration, Kubernetes CEL validation corpus, `rk-schema` bridge,
//! KEP-2876 cost budget, and `proptest` fuzzing test suite for `rk-cel`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]

#[path = "suite/celgo_cost.rs"]
mod celgo_cost;
#[path = "suite/celgo_diag.rs"]
mod celgo_diag;
#[path = "suite/includes.rs"]
mod includes;
#[path = "suite/k3s_crd_corpus.rs"]
mod k3s_crd_corpus;
#[path = "suite/nan_order.rs"]
mod nan_order;
#[path = "suite/url_cost.rs"]
mod url_cost;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use proptest::prelude::*;
use rk_cel::{
    CelErrorKind, CelListType, CelSchemaView, CelType, CompileConfig, CompileEnv, CompiledProgram,
    CompiledRuleSet, DEFAULT_PER_RULE_COST_BUDGET, EvalContext, EvalScratch, EvalValue, ExtraVar,
    NfaRegex, ObjectSchema, ParsedCidr, ProgramCache, UNBOUNDED, ValidationRuleSpec,
};
use rk_dyndoc::DynDoc;
use rk_schema::{CompiledSchema, JsonSchemaProps, ListType, SchemaNodeId, SchemaType};

fn eval_dyn(expr: &str, json: &str) -> EvalValue {
    let doc = DynDoc::parse_str(json).expect("valid JSON");
    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let prog =
        CompiledProgram::compile_with_config(expr, &CompileEnv::default(), &cfg).expect("compile");
    prog.eval(doc.root_ref(), None).expect("eval")
}

fn eval_bool_dyn(expr: &str, json: &str) -> bool {
    let doc = DynDoc::parse_str(json).expect("valid JSON");
    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let prog =
        CompiledProgram::compile_with_config(expr, &CompileEnv::default(), &cfg).expect("compile");
    prog.eval_bool(doc.root_ref(), None).expect("eval_bool")
}

#[test]
fn literals_precedence_and_operators() {
    assert_eq!(eval_dyn("1 + 2 * 3", "{}"), EvalValue::Int(7));
    assert_eq!(eval_dyn("(1 + 2) * 3", "{}"), EvalValue::Int(9));
    assert_eq!(eval_dyn("0x10 + 4", "{}"), EvalValue::Int(20));
    assert_eq!(eval_dyn("10u + 5u", "{}"), EvalValue::Uint(15));
    assert_eq!(eval_dyn("0xffu", "{}"), EvalValue::Uint(255));
    assert_eq!(
        eval_dyn("-9223372036854775808", "{}"),
        EvalValue::Int(i64::MIN)
    );
    assert_eq!(eval_dyn("1.5 + 2.25", "{}"), EvalValue::Double(3.75));
    assert_eq!(eval_dyn("1e2 == 100", "{}"), EvalValue::Bool(true));
    assert_eq!(eval_dyn("1 < 1.5 && 2u == 2", "{}"), EvalValue::Bool(true));
    assert_eq!(eval_dyn("17 / 5", "{}"), EvalValue::Int(3));
    assert_eq!(eval_dyn("17 % 5", "{}"), EvalValue::Int(2));
    assert_eq!(
        eval_dyn("true ? 'yes' : 'no'", "{}"),
        EvalValue::String("yes".to_owned())
    );
    assert_eq!(
        eval_dyn("false ? 1 : true ? 2 : 3", "{}"),
        EvalValue::Int(2)
    );
    // Raw, triple-quoted, escaped strings & bytes
    assert_eq!(
        eval_dyn(r#"r'a\nb'"#, "{}"),
        EvalValue::String(r"a\nb".to_owned())
    );
    assert_eq!(
        eval_dyn(
            r#""""hello
world""""#,
            "{}"
        ),
        EvalValue::String("hello\nworld".to_owned())
    );
    assert_eq!(
        eval_dyn(r#"'\u0041\x42\103'"#, "{}"),
        EvalValue::String("ABC".to_owned())
    );
    assert_eq!(
        eval_dyn(r#"size(b"\x01\x02\xff")"#, "{}"),
        EvalValue::Int(3)
    );
    // Line comments
    assert_eq!(eval_dyn("1 + // comment\n 2", "{}"), EvalValue::Int(3));
    // Lists, maps, `in`
    assert!(eval_bool_dyn("2 in [1, 2, 3]", "{}"));
    assert!(!eval_bool_dyn("4 in [1, 2, 3]", "{}"));
    assert!(eval_bool_dyn("'a' in {'a': 1, 'b': 2}", "{}"));
    assert_eq!(eval_dyn("{'a': 1, 'b': 2}['b']", "{}"), EvalValue::Int(2));
    assert_eq!(
        eval_dyn("[1, 2] + [3, 4]", "{}"),
        EvalValue::List(vec![
            EvalValue::Int(1),
            EvalValue::Int(2),
            EvalValue::Int(3),
            EvalValue::Int(4),
        ])
    );
}

#[test]
fn error_absorbing_short_circuit_and_fatal_budget_preservation() {
    // Error absorption for `||` and `&&` (both sides)
    assert!(eval_bool_dyn("true || (1 / 0 == 0)", "{}"));
    assert!(eval_bool_dyn("(1 / 0 == 0) || true", "{}"));
    assert!(!eval_bool_dyn("false && (1 / 0 == 0)", "{}"));
    assert!(!eval_bool_dyn("(1 / 0 == 0) && false", "{}"));

    // Non-absorbing cases still return the error
    let doc = DynDoc::empty_object();
    let p_or = CompiledProgram::compile("(1 / 0 == 0) || false", &CompileEnv::default()).unwrap();
    assert_eq!(
        p_or.eval_bool(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::DivisionByZero
    );
    let p_and = CompiledProgram::compile("(1 / 0 == 0) && true", &CompileEnv::default()).unwrap();
    assert_eq!(
        p_and.eval_bool(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::DivisionByZero
    );

    // Comprehension error absorption: `all` absorbs error on `false`, `exists` absorbs on `true`
    assert!(!eval_bool_dyn(
        "[0, 1].all(x, (10 / x > 1) && (x > 2))",
        "{}"
    ));
    assert!(eval_bool_dyn("[0, 2].exists(x, 10 / x == 5)", "{}"));

    // `exists_one` does NOT absorb errors
    let p_ex1 =
        CompiledProgram::compile("[0, 2].exists_one(x, 10 / x == 5)", &CompileEnv::default())
            .unwrap();
    assert_eq!(
        p_ex1.eval_bool(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::DivisionByZero
    );

    // Fatal CostBudgetExceeded must NEVER be absorbed by `|| true`
    let cfg = CompileConfig {
        runtime_cost_budget: 25,
        ..CompileConfig::default()
    };
    let prog = CompiledProgram::compile_with_config(
        "(lists.range(50).all(x, x >= 0)) || true",
        &CompileEnv::default(),
        &cfg,
    )
    .unwrap();
    assert_eq!(
        prog.eval_bool(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::CostBudgetExceeded
    );
}

#[test]
fn comprehensions_macros_and_optional_chaining() {
    let doc = r#"{
        "items": [
            {"name": "a", "count": 2},
            {"name": "b", "count": 5},
            {"name": "c", "count": 8}
        ],
        "labels": {"env": "prod", "tier": "web"},
        "nested": {"present": "ok"}
    }"#;

    assert!(eval_bool_dyn("has(self.nested.present)", doc));
    assert!(!eval_bool_dyn("has(self.nested.missing)", doc));
    assert!(eval_bool_dyn("self.items.all(x, x.count > 0)", doc));
    assert!(eval_bool_dyn("self.items.exists(x, x.name == 'b')", doc));
    assert!(eval_bool_dyn("self.items.exists_one(x, x.count > 6)", doc));
    assert!(!eval_bool_dyn("self.items.exists_one(x, x.count > 1)", doc));
    assert_eq!(
        eval_dyn("self.items.filter(x, x.count >= 5).map(x, x.name)", doc),
        EvalValue::List(vec![
            EvalValue::String("b".to_owned()),
            EvalValue::String("c".to_owned()),
        ])
    );
    assert_eq!(
        eval_dyn("self.items.map(x, x.count >= 5, x.count * 2)", doc),
        EvalValue::List(vec![EvalValue::Int(10), EvalValue::Int(16)])
    );
    // Map comprehension iterates keys
    assert!(eval_bool_dyn(
        "self.labels.all(k, self.labels[k] != '')",
        doc
    ));

    // Optional chaining & optional.* library
    assert_eq!(
        eval_dyn("self.?nested.?present.orValue('fallback')", doc),
        EvalValue::String("ok".to_owned())
    );
    assert_eq!(
        eval_dyn("self.?nested.?missing.orValue('fallback')", doc),
        EvalValue::String("fallback".to_owned())
    );
    assert!(!eval_bool_dyn("self.?nope.?deep.hasValue()", doc));
    assert!(eval_bool_dyn(
        "optional.of(42).hasValue() && optional.of(42).value() == 42",
        doc
    ));
    assert!(!eval_bool_dyn(
        "optional.ofNonZeroValue('').hasValue()",
        doc
    ));
    assert!(eval_bool_dyn(
        "optional.ofNonZeroValue('x').hasValue()",
        doc
    ));
    assert_eq!(
        eval_dyn("optional.none().or(optional.of(9)).value()", doc),
        EvalValue::Int(9)
    );
}

#[test]
fn stdlib_strings_regex_duration_timestamp_and_redos_resistance() {
    assert!(eval_bool_dyn("'hello world'.startsWith('hello')", "{}"));
    assert!(eval_bool_dyn("'hello world'.endsWith('world')", "{}"));
    assert!(eval_bool_dyn("'hello world'.contains('lo wo')", "{}"));
    assert_eq!(
        eval_dyn("'AbC'.lowerAscii() + '-' + 'aBc'.upperAscii()", "{}"),
        EvalValue::String("abc-ABC".to_owned())
    );
    assert_eq!(
        eval_dyn("'  hi  '.trim()", "{}"),
        EvalValue::String("hi".to_owned())
    );
    assert_eq!(
        eval_dyn("'a,b,c'.split(',').join('|')", "{}"),
        EvalValue::String("a|b|c".to_owned())
    );
    assert_eq!(
        eval_dyn("'a,b,c'.split(',', 2)", "{}"),
        EvalValue::List(vec![
            EvalValue::String("a".to_owned()),
            EvalValue::String("b,c".to_owned()),
        ])
    );
    assert_eq!(
        eval_dyn("'foo bar foo'.replace('foo', 'baz', 1)", "{}"),
        EvalValue::String("baz bar foo".to_owned())
    );
    assert_eq!(eval_dyn("'banana'.indexOf('an')", "{}"), EvalValue::Int(1));
    assert_eq!(
        eval_dyn("'banana'.lastIndexOf('an')", "{}"),
        EvalValue::Int(3)
    );
    assert_eq!(
        eval_dyn("'abcdef'.substring(1, 4)", "{}"),
        EvalValue::String("bcd".to_owned())
    );
    assert_eq!(
        eval_dyn("'abcdef'.charAt(2)", "{}"),
        EvalValue::String("c".to_owned())
    );
    assert_eq!(
        eval_dyn("'%s=%d (%.2f%%)'.format(['cpu', 4, 12.5])", "{}"),
        EvalValue::String("cpu=4 (12.50%)".to_owned())
    );

    // Regex matches, extract, extractAll, replace
    assert!(eval_bool_dyn("'pod-123'.matches('^[a-z]+-[0-9]+$')", "{}"));
    assert!(eval_bool_dyn(
        "matches('v1beta1', '^v[0-9]+(alpha|beta)[0-9]+$')",
        "{}"
    ));
    assert_eq!(
        eval_dyn(
            "regex.extract('item-42-end', 'item-([0-9]+)').value()",
            "{}"
        ),
        EvalValue::String("42".to_owned())
    );
    assert_eq!(
        eval_dyn("regex.extractAll('a1 b22 c333', '([0-9]+)')", "{}"),
        EvalValue::List(vec![
            EvalValue::String("1".to_owned()),
            EvalValue::String("22".to_owned()),
            EvalValue::String("333".to_owned()),
        ])
    );
    assert_eq!(
        eval_dyn(
            "regex.replace('k=1, m=2', '([a-z])=([0-9])', '\\\\1:\\\\2')",
            "{}"
        ),
        EvalValue::String("k:1, m:2".to_owned())
    );

    // Thompson NFA ReDoS resistance: classic catastrophic backtracking pattern finishes linearly
    let re = NfaRegex::compile("^(a+)+b$").expect("compile");
    let evil = "a".repeat(80);
    assert!(!re.is_match(&evil));
    let mut evil_match = evil;
    evil_match.push('b');
    assert!(re.is_match(&evil_match));

    // Duration & Timestamp (backed by rk_api_meta::Duration and rk_api_meta::Time)
    assert!(eval_bool_dyn(
        "duration('1h30m') == duration('90m') && duration('1h30m').getMinutes() == 90",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "timestamp('2026-06-15T12:30:00Z') + duration('30m') == timestamp('2026-06-15T13:00:00Z')",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "timestamp('2026-06-15T13:00:00Z') - timestamp('2026-06-15T12:00:00Z') == duration('1h')",
        "{}"
    ));
    assert_eq!(
        eval_dyn("timestamp('2026-06-15T12:30:45Z').getFullYear()", "{}"),
        EvalValue::Int(2026)
    );
    assert_eq!(
        eval_dyn("timestamp('2026-06-15T12:30:45Z').getMonth()", "{}"),
        EvalValue::Int(5) // 0-indexed June
    );
    assert_eq!(
        eval_dyn("timestamp('2026-06-15T12:30:45Z').getDate()", "{}"),
        EvalValue::Int(15)
    );
}

#[test]
fn k8s_extensions_quantity_url_ip_cidr_lists_sets_format() {
    // Quantity (backed by rk_api_meta::Quantity)
    assert!(eval_bool_dyn(
        "isQuantity('500m') && isQuantity('2Gi') && !isQuantity('nope')",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "quantity('1Gi').isGreaterThan(quantity('512Mi'))",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "quantity('500m').isLessThan(quantity('1'))",
        "{}"
    ));
    assert_eq!(
        eval_dyn("quantity('1000m').compareTo(quantity('1'))", "{}"),
        EvalValue::Int(0)
    );
    assert!(eval_bool_dyn(
        "quantity('500m').add(quantity('500m')) == quantity('1')",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "quantity('2Gi').sub(quantity('1Gi')) == quantity('1024Mi')",
        "{}"
    ));
    assert_eq!(
        eval_dyn("quantity('4Ki').asInteger()", "{}"),
        EvalValue::Int(4096)
    );
    assert_eq!(
        eval_dyn("quantity('500m').asApproximateFloat()", "{}"),
        EvalValue::Double(0.5)
    );
    assert_eq!(
        eval_dyn("quantity('-10m').sign()", "{}"),
        EvalValue::Int(-1)
    );
    assert!(eval_bool_dyn(
        "quantity('10').isInteger() && !quantity('10m').isInteger()",
        "{}"
    ));

    // URL
    assert!(eval_bool_dyn(
        "isURL('https://api.example.com:8443/v1/items?a=1&a=2&b=hi')",
        "{}"
    ));
    assert!(!eval_bool_dyn("isURL('not a url')", "{}"));
    assert_eq!(
        eval_dyn(
            "url('https://api.example.com:8443/v1/items?a=1&a=2').getScheme()",
            "{}"
        ),
        EvalValue::String("https".to_owned())
    );
    assert_eq!(
        eval_dyn(
            "url('https://api.example.com:8443/v1/items').getHost()",
            "{}"
        ),
        EvalValue::String("api.example.com:8443".to_owned())
    );
    assert_eq!(
        eval_dyn(
            "url('https://api.example.com:8443/v1/items').getHostname()",
            "{}"
        ),
        EvalValue::String("api.example.com".to_owned())
    );
    assert_eq!(
        eval_dyn(
            "url('https://api.example.com:8443/v1/items').getPort()",
            "{}"
        ),
        EvalValue::String("8443".to_owned())
    );
    assert_eq!(
        eval_dyn(
            "url('https://api.example.com:8443/v1/items').getEscapedPath()",
            "{}"
        ),
        EvalValue::String("/v1/items".to_owned())
    );
    assert_eq!(
        eval_dyn("url('https://ex.io/p?a=1&a=2').getQuery()['a']", "{}"),
        EvalValue::List(vec![
            EvalValue::String("1".to_owned()),
            EvalValue::String("2".to_owned()),
        ])
    );

    // IP & CIDR
    assert!(eval_bool_dyn(
        "isIP('10.0.0.1') && isIP('2001:db8::1') && !isIP('999.0.0.1')",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "ip('127.0.0.1').isLoopback() && ip('127.0.0.1').family() == 4",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "ip('::1').isLoopback() && ip('::1').family() == 6",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "ip.isCanonical('2001:db8::1') && !ip.isCanonical('2001:0db8::1')",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "isCIDR('10.244.0.0/16') && !isCIDR('10.244.0.0/33')",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "cidr('10.244.0.0/16').containsIP('10.244.1.5') && !cidr('10.244.0.0/16').containsIP('10.245.0.1')",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "cidr('10.0.0.0/8').containsCIDR('10.244.0.0/16') && !cidr('10.244.0.0/16').containsCIDR('10.0.0.0/8')",
        "{}"
    ));
    assert_eq!(
        eval_dyn("cidr('10.244.0.0/16').prefixLength()", "{}"),
        EvalValue::Int(16)
    );
    assert!(eval_bool_dyn(
        "cidr('10.244.0.0/16').isCanonical() && !cidr('10.244.0.5/16').isCanonical()",
        "{}"
    ));

    // Lists & Sets
    assert_eq!(
        eval_dyn("lists.range(4)", "{}"),
        EvalValue::List(vec![
            EvalValue::Int(0),
            EvalValue::Int(1),
            EvalValue::Int(2),
            EvalValue::Int(3),
        ])
    );
    assert!(eval_bool_dyn("sets.contains([1, 2, 3], [3, 1])", "{}"));
    assert!(eval_bool_dyn("sets.equivalent([1, 2, 2], [2, 1])", "{}"));
    assert!(eval_bool_dyn(
        "sets.intersects([1, 2], [2, 3]) && !sets.intersects([1], [2])",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "[1, 2, 2, 5].isSorted() && ![3, 1].isSorted()",
        "{}"
    ));
    assert_eq!(eval_dyn("[5, 1, 9, 2].min()", "{}"), EvalValue::Int(1));
    assert_eq!(eval_dyn("[5, 1, 9, 2].max()", "{}"), EvalValue::Int(9));
    assert_eq!(eval_dyn("[1, 2, 3, 4].sum()", "{}"), EvalValue::Int(10));
    assert_eq!(
        eval_dyn("[1, 2, 1, 3, 2].distinct()", "{}"),
        EvalValue::List(vec![
            EvalValue::Int(1),
            EvalValue::Int(2),
            EvalValue::Int(3),
        ])
    );
    assert_eq!(
        eval_dyn("[[1, 2], [3, [4]]].flatten(1)", "{}"),
        EvalValue::List(vec![
            EvalValue::Int(1),
            EvalValue::Int(2),
            EvalValue::Int(3),
            EvalValue::List(vec![EvalValue::Int(4)]),
        ])
    );
    assert_eq!(
        eval_dyn("[1, 2, 3].reverse()", "{}"),
        EvalValue::List(vec![
            EvalValue::Int(3),
            EvalValue::Int(2),
            EvalValue::Int(1),
        ])
    );
    assert_eq!(
        eval_dyn("[10, 20, 30, 20].indexOf(20)", "{}"),
        EvalValue::Int(1)
    );
    assert_eq!(
        eval_dyn("[10, 20, 30, 20].lastIndexOf(20)", "{}"),
        EvalValue::Int(3)
    );

    // Format validators (upstream `.validate(s)` -> Optional<List<String>> AND 1-arg bool)
    assert!(eval_bool_dyn(
        "!format.dns1123Label().validate('my-app-1').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "format.dns1123Label().validate('Bad_Name').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "!format.dns1123Subdomain().validate('api.example.com').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "!format.qualifiedName().validate('example.io/my-key').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "!format.uuid().validate('a1b2c3d4-e5f6-4789-9abc-def012345678').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "format.uuid().validate('not-a-uuid').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "!format.uri().validate('https://k8s.io/docs').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "format.dns1123Label('valid-label') && !format.dns1123Label('INVALID')",
        "{}"
    ));
}

#[test]
fn schema_typechecking_closed_fields_and_kep2876_cost_rejection() {
    // Closed object schema rejects unknown fields at compile time!
    let spec_ty = CelType::object(
        ObjectSchema::new()
            .with_field("minReplicas", CelType::Int)
            .with_field("maxReplicas", CelType::Int)
            .with_field("name", CelType::string_bounded(63))
            .with_field("port", CelType::IntOrString)
            .with_field(
                "boundedList",
                CelType::list_bounded(CelType::string_bounded(32), 16),
            )
            .with_field("unboundedList", CelType::list(CelType::string())),
    );
    let env = CompileEnv::new(spec_ty);

    // Valid typed rule passes & detects `uses_old_self`
    let p_ok = CompiledProgram::compile("self.minReplicas <= self.maxReplicas", &env).unwrap();
    assert!(!p_ok.uses_old_self());
    assert!(p_ok.estimated_cost().max < 100);

    let p_trans = CompiledProgram::compile("self.name == oldSelf.name", &env).unwrap();
    assert!(p_trans.uses_old_self());
    assert!(p_trans.should_skip_without_old_self());

    // Undeclared field on closed schema rejected at CRD compile time
    let err_field = CompiledProgram::compile("self.nonExistent == 1", &env).unwrap_err();
    assert_eq!(err_field.kind(), CelErrorKind::UnknownField);

    // Type mismatch rejected at compile time
    let err_ty = CompiledProgram::compile("self.minReplicas + self.name == 'x'", &env).unwrap_err();
    assert_eq!(err_ty.kind(), CelErrorKind::TypeError);

    // Invalid constant regex rejected at compile time
    let err_re = CompiledProgram::compile("self.name.matches('[unclosed')", &env).unwrap_err();
    assert_eq!(err_re.kind(), CelErrorKind::InvalidArgument);

    // Bounded nested comprehension passes KEP-2876 static cost budget (16 * 16)
    let p_bounded = CompiledProgram::compile(
        "self.boundedList.all(a, self.boundedList.exists(b, a == b))",
        &env,
    )
    .expect("bounded nested comprehension must fit budget");
    assert!(p_bounded.estimated_cost().max < DEFAULT_PER_RULE_COST_BUDGET);

    // Unbounded nested comprehension REJECTED at compile time by KEP-2876 static cost!
    let err_cost = CompiledProgram::compile(
        "self.unboundedList.all(a, self.unboundedList.exists(b, a == b))",
        &env,
    )
    .expect_err("unbounded nested comprehension must be rejected statically");
    assert_eq!(err_cost.kind(), CelErrorKind::CostBudgetExceeded);

    // Deeply nested hostile expression rejected by AST depth guard
    let hostile = format!("{}1{}", "(".repeat(90), ")".repeat(90));
    let err_depth = CompiledProgram::compile(&hostile, &env).unwrap_err();
    assert_eq!(err_depth.kind(), CelErrorKind::DepthLimitExceeded);

    // Oversized expression rejected by byte length guard
    let huge = "1 + ".repeat(5000);
    let err_len = CompiledProgram::compile(&huge, &env).unwrap_err();
    assert_eq!(err_len.kind(), CelErrorKind::LengthLimitExceeded);
}

#[test]
fn real_world_k8s_crd_corpus_gateway_keda_cert_manager() {
    // 1. Gateway API HTTPRoute rule corpus
    let http_route_schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "properties": {
                "hostnames": { "type": "array", "maxItems": 16, "items": { "type": "string", "maxLength": 253 } },
                "rules": {
                    "type": "array",
                    "maxItems": 16,
                    "items": {
                        "type": "object",
                        "properties": {
                            "matches": {
                                "type": "array",
                                "maxItems": 8,
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "path": {
                                            "type": "object",
                                            "properties": {
                                                "type": { "type": "string", "maxLength": 32 },
                                                "value": { "type": "string", "maxLength": 1024 }
                                            }
                                        }
                                    }
                                }
                            },
                            "filters": {
                                "type": "array",
                                "maxItems": 16,
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "type": { "type": "string", "maxLength": 64 }
                                    }
                                }
                            },
                            "backendRefs": {
                                "type": "array",
                                "maxItems": 16,
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "name": { "type": "string", "maxLength": 253 },
                                        "port": { "type": "integer" },
                                        "weight": { "type": "integer" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
    )
    .expect("schema");

    let gw_rules = vec![
        ValidationRuleSpec {
            rule: "self.rules.all(r, !(r.filters.exists(f, f.type == 'RequestRedirect') && size(r.backendRefs) > 0))".to_owned(),
            message: Some("RequestRedirect filter cannot be combined with backendRefs".to_owned()),
            ..ValidationRuleSpec::default()
        },
        ValidationRuleSpec {
            rule: "self.rules.all(r, r.matches.all(m, m.path.type != 'PathPrefix' || m.path.value.startsWith('/')))".to_owned(),
            message: Some("PathPrefix value must start with '/'".to_owned()),
            ..ValidationRuleSpec::default()
        },
        ValidationRuleSpec {
            rule: "self.rules.all(r, r.backendRefs.all(b, b.port >= 1 && b.port <= 65535 && b.weight >= 0))".to_owned(),
            message: Some("backendRef port must be 1..65535 and weight >= 0".to_owned()),
            ..ValidationRuleSpec::default()
        },
    ];
    let gw_set = CompiledRuleSet::compile_default(&gw_rules, &http_route_schema).expect("compile");
    let mut scratch = EvalScratch::new();

    let good_route = DynDoc::parse_str(
        r#"{
            "hostnames": ["app.example.com"],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                "filters": [{"type": "RequestHeaderModifier"}],
                "backendRefs": [{"name": "svc-a", "port": 8080, "weight": 100}]
            }]
        }"#,
    )
    .unwrap();
    assert!(
        gw_set
            .validate(good_route.root_ref(), None, &mut scratch)
            .is_empty()
    );

    let bad_route = DynDoc::parse_str(
        r#"{
            "hostnames": ["app.example.com"],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "no-slash"}}],
                "filters": [{"type": "RequestRedirect"}],
                "backendRefs": [{"name": "svc-a", "port": 8080, "weight": 1}]
            }]
        }"#,
    )
    .unwrap();
    let gw_errs = gw_set.validate(bad_route.root_ref(), None, &mut scratch);
    assert_eq!(gw_errs.len(), 2);

    // 2. KEDA ScaledObject with `oldSelf` transition immutability + `messageExpression`
    let keda_schema = CelType::object(
        ObjectSchema::new()
            .with_field("minReplicaCount", CelType::Int)
            .with_field("maxReplicaCount", CelType::Int)
            .with_field(
                "scaleTargetRef",
                CelType::object(
                    ObjectSchema::new().with_field("name", CelType::string_bounded(253)),
                ),
            )
            .with_field(
                "triggers",
                CelType::list_bounded(
                    CelType::object(
                        ObjectSchema::new().with_field("type", CelType::string_bounded(64)),
                    ),
                    64,
                ),
            ),
    );
    let keda_rules = vec![
        ValidationRuleSpec {
            rule: "self.minReplicaCount <= self.maxReplicaCount".to_owned(),
            message_expression: Some(
                "'minReplicaCount (%d) must be <= maxReplicaCount (%d)'.format([self.minReplicaCount, self.maxReplicaCount])"
                    .to_owned(),
            ),
            ..ValidationRuleSpec::default()
        },
        ValidationRuleSpec {
            rule: "self.scaleTargetRef.name == oldSelf.scaleTargetRef.name".to_owned(),
            message: Some("scaleTargetRef.name is immutable".to_owned()),
            ..ValidationRuleSpec::default()
        },
        ValidationRuleSpec {
            rule: "size(self.triggers) > 0 && self.triggers.all(t, size(t.type) > 0)".to_owned(),
            message: Some("at least one trigger with non-empty type is required".to_owned()),
            ..ValidationRuleSpec::default()
        },
    ];
    let keda_set = CompiledRuleSet::compile_default(&keda_rules, &keda_schema).expect("compile");

    let keda_v1 = DynDoc::parse_str(
        r#"{"minReplicaCount":2,"maxReplicaCount":10,"scaleTargetRef":{"name":"worker"},"triggers":[{"type":"kafka"}]}"#,
    )
    .unwrap();
    // CREATE (`old_self = None`): transition rule is skipped automatically!
    assert!(
        keda_set
            .validate(keda_v1.root_ref(), None, &mut scratch)
            .is_empty()
    );

    // UPDATE mutating immutable `scaleTargetRef.name` and violating min <= max
    let keda_v2 = DynDoc::parse_str(
        r#"{"minReplicaCount":20,"maxReplicaCount":10,"scaleTargetRef":{"name":"other"},"triggers":[{"type":"kafka"}]}"#,
    )
    .unwrap();
    let keda_errs = keda_set.validate(keda_v2.root_ref(), Some(keda_v1.root_ref()), &mut scratch);
    assert_eq!(keda_errs.len(), 2);
    assert_eq!(
        keda_errs[0].message,
        "minReplicaCount (20) must be <= maxReplicaCount (10)"
    );
    assert_eq!(keda_errs[1].message, "scaleTargetRef.name is immutable");

    // 3. cert-manager Certificate rules (duration, SANs IP/URI, resource quantity)
    let cert_schema = CelType::object(
        ObjectSchema::new()
            .with_field("duration", CelType::string_bounded(32))
            .with_field("renewBefore", CelType::string_bounded(32))
            .with_field(
                "ipAddresses",
                CelType::list_bounded(CelType::string_bounded(64), 32),
            )
            .with_field(
                "uris",
                CelType::list_bounded(CelType::string_bounded(256), 32),
            )
            .with_field("memoryLimit", CelType::string_bounded(32)),
    );
    let cert_rules = vec![
        ValidationRuleSpec {
            rule: "duration(self.duration) > duration(self.renewBefore)".to_owned(),
            message: Some("duration must exceed renewBefore".to_owned()),
            ..ValidationRuleSpec::default()
        },
        ValidationRuleSpec {
            rule: "self.ipAddresses.all(a, isIP(a)) && self.uris.all(u, isURL(u))".to_owned(),
            message: Some("invalid SAN IP or URI".to_owned()),
            ..ValidationRuleSpec::default()
        },
        ValidationRuleSpec {
            rule: "isQuantity(self.memoryLimit) && quantity(self.memoryLimit).isGreaterThan(quantity('64Mi'))".to_owned(),
            message: Some("memoryLimit must be > 64Mi".to_owned()),
            ..ValidationRuleSpec::default()
        },
    ];
    let cert_set = CompiledRuleSet::compile_default(&cert_rules, &cert_schema).expect("compile");
    let cert_ok = DynDoc::parse_str(
        r#"{"duration":"2160h","renewBefore":"360h","ipAddresses":["10.0.0.1","2001:db8::1"],"uris":["spiffe://cluster.local/ns/default/sa/web"],"memoryLimit":"256Mi"}"#,
    )
    .unwrap();
    assert!(
        cert_set
            .validate(cert_ok.root_ref(), None, &mut scratch)
            .is_empty()
    );

    // 4. ProgramCache deduplicates identical `(rule, env)` into the same `Arc`
    let mut cache = ProgramCache::new();
    let env = CompileEnv::new(cert_schema);
    let cfg = CompileConfig::default();
    let a = cache
        .get_or_compile("isQuantity(self.memoryLimit)", &env, &cfg)
        .unwrap();
    let b = cache
        .get_or_compile("isQuantity(self.memoryLimit)", &env, &cfg)
        .unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(cache.len(), 1);
}

#[test]
fn extra_vars_and_optional_old_self_work() {
    let ty = CelType::object(ObjectSchema::new().with_field("replicas", CelType::Int));
    let env = CompileEnv::new(ty)
        .with_optional_old_self(true)
        .with_var("maxAllowed", CelType::Int);
    let prog = CompiledProgram::compile(
        "self.replicas <= maxAllowed && (!oldSelf.hasValue() || self.replicas >= oldSelf.value().replicas)",
        &env,
    )
    .expect("compile");
    assert!(prog.uses_old_self());
    assert!(!prog.should_skip_without_old_self());

    let cur = DynDoc::parse_str(r#"{"replicas": 5}"#).unwrap();
    let old = DynDoc::parse_str(r#"{"replicas": 3}"#).unwrap();
    let cap_doc = DynDoc::parse_str("10").unwrap();
    let extra = [ExtraVar {
        name: "maxAllowed",
        value: cap_doc.root_ref(),
        schema: None,
    }];
    let mut scratch = EvalScratch::new();

    // CREATE (`oldSelf` is optional.none())
    let ctx_create = EvalContext::new(cur.root_ref(), None).with_extra_vars(&extra);
    assert_eq!(
        prog.eval_with_context(&ctx_create, &mut scratch)
            .unwrap()
            .value,
        EvalValue::Bool(true)
    );
    // UPDATE scaling up 3 -> 5 passes
    let ctx_up = EvalContext::new(cur.root_ref(), Some(old.root_ref())).with_extra_vars(&extra);
    assert_eq!(
        prog.eval_with_context(&ctx_up, &mut scratch).unwrap().value,
        EvalValue::Bool(true)
    );
    // UPDATE scaling down 5 -> 3 fails
    let ctx_down = EvalContext::new(old.root_ref(), Some(cur.root_ref())).with_extra_vars(&extra);
    assert_eq!(
        prog.eval_with_context(&ctx_down, &mut scratch)
            .unwrap()
            .value,
        EvalValue::Bool(false)
    );
}

/// Bridges `rk_schema::CompiledSchema` into `rk_cel::CelType` via [`CelSchemaView`]
/// (proving clean dev-dep integration while keeping `rk-cel` runtime deps 100% `regex`-free).
struct CompiledSchemaNodeView<'a> {
    schema: &'a CompiledSchema,
    node_id: SchemaNodeId,
    props: &'a JsonSchemaProps,
}

impl CelSchemaView for CompiledSchemaNodeView<'_> {
    fn to_cel_type(&self) -> CelType {
        props_to_cel_type(self.schema, self.node_id, self.props)
    }
}

fn props_to_cel_type(
    schema: &CompiledSchema,
    node_id: SchemaNodeId,
    props: &JsonSchemaProps,
) -> CelType {
    let Some(node) = schema.node(node_id) else {
        return CelType::Dyn;
    };
    if node.is_int_or_string() {
        return CelType::IntOrString;
    }
    match node.schema_type() {
        Some(SchemaType::Boolean) => CelType::Bool,
        Some(SchemaType::Integer) => CelType::Int,
        Some(SchemaType::Number) => CelType::Double,
        Some(SchemaType::String) => CelType::String {
            max_length: props.max_length.unwrap_or(UNBOUNDED),
        },
        Some(SchemaType::Array) => {
            let lt = match node.list_type() {
                Some(ListType::Set) => CelListType::Set,
                Some(ListType::Map) => CelListType::Map,
                _ => CelListType::Atomic,
            };
            let elem = props.items.as_deref().map_or(CelType::Dyn, |item_props| {
                // Convert nested item schema recursively.
                CelType::from_openapi_json(&serde_like_item_hint(item_props))
                    .unwrap_or(CelType::Dyn)
            });
            CelType::list_with_type(elem, lt, props.max_items.unwrap_or(UNBOUNDED))
        }
        Some(SchemaType::Object) => {
            let mut obj = ObjectSchema::new()
                .with_preserve_unknown_fields(node.preserve_unknown_fields())
                .with_embedded_resource(node.is_embedded_resource())
                .with_nullable(node.is_nullable())
                .with_max_properties(props.max_properties.unwrap_or(UNBOUNDED));
            for (name, child_props) in &props.properties {
                if let Some(child_id) = schema.property(node_id, name) {
                    obj.insert_field(
                        name.clone(),
                        props_to_cel_type(schema, child_id, child_props),
                    );
                }
            }
            CelType::object(obj)
        }
        None => CelType::Dyn,
    }
}

fn serde_like_item_hint(props: &JsonSchemaProps) -> String {
    match props.schema_type.as_deref() {
        Some("string") => r#"{"type":"string"}"#.to_owned(),
        Some("integer") => r#"{"type":"integer"}"#.to_owned(),
        _ => r#"{}"#.to_owned(),
    }
}

#[test]
fn rk_schema_compiled_schema_integration_bridge() {
    let raw_schema = r#"{
        "type": "object",
        "required": ["spec"],
        "properties": {
            "spec": {
                "type": "object",
                "required": ["min", "max"],
                "properties": {
                    "min": { "type": "integer", "minimum": 0 },
                    "max": { "type": "integer", "minimum": 1 },
                    "tags": { "type": "array", "maxItems": 8, "x-kubernetes-list-type": "set", "items": { "type": "string" } }
                },
                "x-kubernetes-validations": [
                    {
                        "rule": "self.min <= self.max",
                        "message": "spec.min must not exceed spec.max"
                    },
                    {
                        "rule": "self.tags.all(t, format.dns1123Label(t))",
                        "message": "all tags must be valid DNS-1123 labels"
                    }
                ]
            }
        }
    }"#;

    let props = JsonSchemaProps::from_json_str(raw_schema).expect("parse props");
    let compiled_schema = CompiledSchema::compile(&props).expect("compile rk-schema");
    let spec_node = compiled_schema
        .property(compiled_schema.root(), "spec")
        .expect("spec node");
    let spec_props = props.properties.get("spec").expect("spec props");

    // Project rk-schema node into CelType via CelSchemaView
    let view = CompiledSchemaNodeView {
        schema: &compiled_schema,
        node_id: spec_node,
        props: spec_props,
    };
    let spec_cel_type = view.to_cel_type();

    // Compile the x-kubernetes-validations stored in rk-schema::CompiledSchema
    let specs: Vec<ValidationRuleSpec> = compiled_schema
        .validation_rules(spec_node)
        .iter()
        .map(|r| ValidationRuleSpec {
            rule: r.rule.clone(),
            message: r.message.clone(),
            message_expression: r.message_expression.clone(),
            reason: r.reason.clone(),
            field_path: r.field_path.clone(),
            optional_old_self: r.optional_old_self.unwrap_or(false),
        })
        .collect();
    assert_eq!(specs.len(), 2);

    let rule_set = CompiledRuleSet::compile_default(&specs, &spec_cel_type).expect("compile CEL");
    let mut scratch = EvalScratch::new();

    // Good CR passes both structural rk-schema validation and rk-cel validation
    let good =
        DynDoc::parse_str(r#"{"spec":{"min":1,"max":5,"tags":["alpha","beta-2"]}}"#).unwrap();
    assert!(compiled_schema.validate(&good).is_empty());
    let spec_val = good.get_path("spec").unwrap();
    assert!(rule_set.validate(spec_val, None, &mut scratch).is_empty());

    // Violating CEL rules while structurally valid
    let bad = DynDoc::parse_str(r#"{"spec":{"min":10,"max":5,"tags":["BAD_TAG"]}}"#).unwrap();
    assert!(compiled_schema.validate(&bad).is_empty());
    let bad_spec = bad.get_path("spec").unwrap();
    let errs = rule_set.validate(bad_spec, None, &mut scratch);
    assert_eq!(errs.len(), 2);
    assert_eq!(errs[0].message, "spec.min must not exceed spec.max");
    assert_eq!(errs[1].message, "all tags must be valid DNS-1123 labels");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn fuzz_arbitrary_cel_source_never_panics(expr in "\\PC{0,256}") {
        let env = CompileEnv::default();
        let cfg = CompileConfig {
            max_expr_bytes: 512,
            max_ast_depth: 32,
            max_ast_nodes: 512,
            static_cost_budget: 100_000,
            runtime_cost_budget: 10_000,
        };
        if let Ok(prog) = CompiledProgram::compile_with_config(&expr, &env, &cfg) {
            let doc = DynDoc::parse_str(r#"{"a":1,"b":"hi","c":[1,2]}"#).unwrap();
            let _res = prog.eval(doc.root_ref(), Some(doc.root_ref()));
        }
    }

    #[test]
    fn fuzz_arbitrary_regex_never_panics(pat in "\\PC{0,64}", text in "\\PC{0,128}") {
        if let Ok(re) = NfaRegex::compile(&pat) {
            let _m = re.is_match(&text);
            let _c = re.find_captures(&text);
        }
    }

    #[test]
    fn fuzz_dyndoc_numeric_and_string_rules(a in -1000i64..1000, b in -1000i64..1000, s in "[a-z0-9-]{0,32}") {
        let json = format!(r#"{{"a":{a},"b":{b},"s":"{s}"}}"#);
        let doc = DynDoc::parse_str(&json).unwrap();
        let schema = CelType::object(
            ObjectSchema::new()
                .with_field("a", CelType::Int)
                .with_field("b", CelType::Int)
                .with_field("s", CelType::string_bounded(64)),
        );
        let prog = CompiledProgram::compile(
            "(self.a + self.b == self.b + self.a) && (size(self.s) <= 64)",
            &CompileEnv::new(schema),
        )
        .unwrap();
        prop_assert!(prog.eval_bool(doc.root_ref(), None).unwrap());
    }
}

// ============================================================================
// P1 & P2 Audit Regression Tests (Astra 6.2 Review)
// ============================================================================

#[test]
fn p1_1_regex_compile_work_bound() {
    // Nested empty-group repetitions emit 0 states and must complete in O(1) work.
    let re_empty = NfaRegex::compile("((?:){100}){100}").expect("empty repeat compiles safely");
    assert!(re_empty.is_match("abc"));

    let re_deep_empty = NfaRegex::compile("(?:(?:(?:){50}){50}){50}")
        .expect("deep non-capturing empty repeat compiles safely");
    assert!(re_deep_empty.is_match(""));

    // Capturing nested empty repetitions emit Save states and must fail fast on state/work limits.
    let err_cap = NfaRegex::compile("((((?:){50}){50}){50})")
        .expect_err("capturing nested repeat exceeds state limit");
    assert_eq!(err_cap.kind(), CelErrorKind::InvalidArgument);

    let re_zero_repeat =
        NfaRegex::compile("(?:(?:a{0}){100}){100}").expect("zero-count repeat compiles safely");
    assert!(re_zero_repeat.is_match("xyz"));

    // Non-empty nested repetitions exceeding state/work limits must fail fast.
    let err = NfaRegex::compile("((a?){60}){60}").expect_err("complex nested repeat rejected");
    assert_eq!(err.kind(), CelErrorKind::InvalidArgument);
}

#[test]
fn p1_2_regex_pikevm_linear_capture_and_metering() {
    // Pathological unanchored search on 20k chars completes linearly in a single pass.
    let re = NfaRegex::compile("(a+)+b").expect("compile");
    let long_a = "a".repeat(20_000);
    assert!(re.find_captures(&long_a).is_none());

    // Leftmost-first RE2 capture semantics.
    let re_alt1 = NfaRegex::compile("ab|b").unwrap();
    assert_eq!(re_alt1.find_captures("ab").unwrap()[0], Some((0, 2)));
    let re_alt2 = NfaRegex::compile("a|ab").unwrap();
    assert_eq!(re_alt2.find_captures("ab").unwrap()[0], Some((0, 1)));
    let re_lazy = NfaRegex::compile("a+?").unwrap();
    assert_eq!(re_lazy.find_captures("aaa").unwrap()[0], Some((0, 1)));
    let re_greedy = NfaRegex::compile("a+").unwrap();
    assert_eq!(re_greedy.find_captures("aaa").unwrap()[0], Some((0, 3)));
    let re_caps = NfaRegex::compile("([a-z]+)-([0-9]+)").unwrap();
    let caps = re_caps.find_captures("xx foo-123 bar-456").unwrap();
    assert_eq!(caps[0], Some((3, 10)));
    assert_eq!(caps[1], Some((3, 6)));
    assert_eq!(caps[2], Some((7, 10)));

    // Runtime cost metering trips CostBudgetExceeded on find / findAll under tight budget.
    let bounded_env = CompileEnv::new(CelType::object(
        ObjectSchema::new().with_field("s", CelType::string_bounded(4096)),
    ));
    let doc = DynDoc::parse_str(&format!(r#"{{"s":"{}"}}"#, "a".repeat(2_000))).unwrap();
    let cfg = CompileConfig {
        runtime_cost_budget: 50,
        ..CompileConfig::default()
    };
    let prog =
        CompiledProgram::compile_with_config("self.s.find('(a+)+b') == ''", &bounded_env, &cfg)
            .unwrap();
    assert_eq!(
        prog.eval_bool(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::CostBudgetExceeded
    );

    let prog_all = CompiledProgram::compile_with_config(
        "size(self.s.findAll('a.*c|a')) > 0",
        &bounded_env,
        &cfg,
    )
    .unwrap();
    assert_eq!(
        prog_all.eval_bool(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::CostBudgetExceeded
    );
}

#[test]
fn p1_3_ast_depth_enforced_on_flat_chains() {
    let env = CompileEnv::default();
    // Flat left-deep binary operator chain > DEFAULT_MAX_AST_DEPTH (64).
    let flat_add = vec!["1"; 80].join(" + ");
    assert_eq!(
        CompiledProgram::compile(&flat_add, &env)
            .unwrap_err()
            .kind(),
        CelErrorKind::DepthLimitExceeded
    );

    // Flat postfix field selection chain > DEFAULT_MAX_AST_DEPTH (64).
    let flat_sel = format!("self{}", ".a".repeat(80));
    assert_eq!(
        CompiledProgram::compile(&flat_sel, &env)
            .unwrap_err()
            .kind(),
        CelErrorKind::DepthLimitExceeded
    );

    // Flat index chain > DEFAULT_MAX_AST_DEPTH (64).
    let flat_idx = format!("self{}", "[0]".repeat(80));
    assert_eq!(
        CompiledProgram::compile(&flat_idx, &env)
            .unwrap_err()
            .kind(),
        CelErrorKind::DepthLimitExceeded
    );

    // Tighter custom max_ast_depth rejects shallow chain while accepting valid depth.
    let tight = CompileConfig {
        max_ast_depth: 5,
        ..CompileConfig::default()
    };
    assert_eq!(
        CompiledProgram::compile_with_config("1 + 2 + 3 + 4 + 5 + 6", &env, &tight)
            .unwrap_err()
            .kind(),
        CelErrorKind::DepthLimitExceeded
    );
    assert!(CompiledProgram::compile_with_config("1 + 2 + 3", &env, &tight).is_ok());
}

#[test]
fn p1_4_static_cost_optional_props_range_and_sets() {
    // 1. Optional properties must NOT inflate object minimum serialized size.
    let optional_only_schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "a": {"type": "string"},
                            "b": {"type": "string"},
                            "c": {"type": "string"},
                            "d": {"type": "string"},
                            "e": {"type": "string"},
                            "f": {"type": "string"},
                            "g": {"type": "string"},
                            "h": {"type": "string"}
                        }
                    }
                }
            }
        }"#,
    )
    .unwrap();
    let required_schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["a", "b", "c", "d", "e", "f", "g", "h"],
                        "properties": {
                            "a": {"type": "string"},
                            "b": {"type": "string"},
                            "c": {"type": "string"},
                            "d": {"type": "string"},
                            "e": {"type": "string"},
                            "f": {"type": "string"},
                            "g": {"type": "string"},
                            "h": {"type": "string"}
                        }
                    }
                }
            }
        }"#,
    )
    .unwrap();
    let cfg_big = CompileConfig {
        static_cost_budget: 100_000_000,
        ..CompileConfig::default()
    };
    let p_opt = CompiledProgram::compile_with_config(
        "self.items.all(x, has(x.a))",
        &CompileEnv::new(optional_only_schema),
        &cfg_big,
    )
    .unwrap();
    let p_req = CompiledProgram::compile_with_config(
        "self.items.all(x, has(x.a))",
        &CompileEnv::new(required_schema),
        &cfg_big,
    )
    .unwrap();
    // Optional-only elements can serialize as `{}` (2 B), yielding a strictly larger worst-case cost.
    assert!(p_opt.estimated_cost().max > p_req.estimated_cost().max * 5);

    // 2. lists.range static cost aligns with runtime cap (10_000).
    let range_env = CompileEnv::new(CelType::object(
        ObjectSchema::new().with_field("n", CelType::Int),
    ));
    let nested_range_err = CompiledProgram::compile(
        "lists.range(self.n).all(i, lists.range(self.n).exists(j, i == j))",
        &range_env,
    )
    .expect_err("nested non-constant lists.range must exceed static budget");
    assert_eq!(nested_range_err.kind(), CelErrorKind::CostBudgetExceeded);

    let single_range = CompiledProgram::compile("size(lists.range(self.n)) >= 0", &range_env)
        .expect("single lists.range fits budget");
    assert!(single_range.estimated_cost().max >= 10_000);
    let doc_too_big = DynDoc::parse_str(r#"{"n": 10001}"#).unwrap();
    assert_eq!(
        single_range
            .eval_bool(doc_too_big.root_ref(), None)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );

    // 3. sets.contains / intersects / equivalent are priced as O(M * N).
    let sets_big_env = CompileEnv::new(CelType::object(
        ObjectSchema::new()
            .with_field("a", CelType::list_bounded(CelType::Int, 4_000))
            .with_field("b", CelType::list_bounded(CelType::Int, 4_000)),
    ));
    assert_eq!(
        CompiledProgram::compile("sets.contains(self.a, self.b)", &sets_big_env)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );
    assert_eq!(
        CompiledProgram::compile("sets.intersects(self.a, self.b)", &sets_big_env)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );
    assert_eq!(
        CompiledProgram::compile("sets.equivalent(self.a, self.b)", &sets_big_env)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );

    let sets_small_env = CompileEnv::new(CelType::object(
        ObjectSchema::new()
            .with_field("a", CelType::list_bounded(CelType::Int, 100))
            .with_field("b", CelType::list_bounded(CelType::Int, 100)),
    ));
    let p_sets =
        CompiledProgram::compile("sets.contains(self.a, self.b)", &sets_small_env).unwrap();
    assert!(p_sets.estimated_cost().max >= 10_000);
}

#[test]
fn p1_5_runtime_cost_replace_and_distinct() {
    // 1. replace() meters actual output size before allocating.
    let doc = DynDoc::parse_str(&format!(
        r#"{{"s":"{}","big":"{}"}}"#,
        "a".repeat(500),
        "x".repeat(2_000)
    ))
    .unwrap();
    let tight_cfg = CompileConfig {
        runtime_cost_budget: 5_000,
        ..CompileConfig::default()
    };
    let prog_repl = CompiledProgram::compile_with_config(
        "size(self.s.replace('a', self.big)) > 0",
        &CompileEnv::default(),
        &tight_cfg,
    )
    .unwrap();
    assert_eq!(
        prog_repl
            .eval_bool(doc.root_ref(), None)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );

    // Output exceeding MAX_K8S_OBJECT_BYTES (3 MiB) is rejected before allocation.
    let huge_doc = DynDoc::parse_str(&format!(
        r#"{{"s":"{}","big":"{}"}}"#,
        "a".repeat(4_000),
        "x".repeat(1_000)
    ))
    .unwrap();
    let lax_cfg = CompileConfig {
        runtime_cost_budget: 10_000_000,
        ..CompileConfig::default()
    };
    let prog_huge_repl = CompiledProgram::compile_with_config(
        "size(self.s.replace('a', self.big)) > 0",
        &CompileEnv::default(),
        &lax_cfg,
    )
    .unwrap();
    assert_eq!(
        prog_huge_repl
            .eval_bool(huge_doc.root_ref(), None)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );

    // 2. distinct() handles cross-type numeric dedup in O(N) AND meters unhashable O(N²) fallback.
    assert_eq!(
        eval_dyn("size([1, 1u, 1.0, 2, 2.0].distinct())", "{}"),
        EvalValue::Int(2)
    );
    assert_eq!(
        eval_dyn("size(lists.range(500).distinct())", "{}"),
        EvalValue::Int(500)
    );

    let unhash_cfg = CompileConfig {
        runtime_cost_budget: 2_000,
        ..CompileConfig::default()
    };
    let prog_unhash = CompiledProgram::compile_with_config(
        "size(lists.range(100).map(i, {'k': i}).distinct()) == 100",
        &CompileEnv::default(),
        &unhash_cfg,
    )
    .unwrap();
    let empty_doc = DynDoc::empty_object();
    assert_eq!(
        prog_unhash
            .eval_bool(empty_doc.root_ref(), None)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );
}

#[test]
fn p1_6_cache_limit_isolation_and_shared_ruleset_budget() {
    let mut cache = ProgramCache::new();
    let env = CompileEnv::default();
    let lax = CompileConfig {
        max_ast_depth: 64,
        static_cost_budget: 1_000_000,
        runtime_cost_budget: 1_000_000,
        ..CompileConfig::default()
    };
    let strict_depth = CompileConfig {
        max_ast_depth: 2,
        ..lax
    };
    let strict_runtime = CompileConfig {
        runtime_cost_budget: 10,
        ..lax
    };

    let expr = "lists.range(20).all(x, x >= 0)";
    let p_lax = cache.get_or_compile(expr, &env, &lax).unwrap();
    // Stricter depth limit must NOT hit lax cache entry!
    assert_eq!(
        cache
            .get_or_compile(expr, &env, &strict_depth)
            .unwrap_err()
            .kind(),
        CelErrorKind::DepthLimitExceeded
    );
    // Stricter runtime budget must compile a separate entry with the strict runtime budget!
    let p_strict = cache.get_or_compile(expr, &env, &strict_runtime).unwrap();
    assert!(!Arc::ptr_eq(&p_lax, &p_strict));
    let doc = DynDoc::empty_object();
    assert!(p_lax.eval_bool(doc.root_ref(), None).unwrap());
    assert_eq!(
        p_strict.eval_bool(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::CostBudgetExceeded
    );

    // Shared per-resource rule-set runtime budget across multiple rules.
    let specs: Vec<ValidationRuleSpec> = (0..5)
        .map(|_| ValidationRuleSpec {
            rule: "lists.range(20).all(x, x >= 0)".to_owned(),
            ..ValidationRuleSpec::default()
        })
        .collect();
    let ruleset = CompiledRuleSet::compile_default(&specs, &CelType::Dyn).unwrap();
    let mut scratch = EvalScratch::new();
    let (ok_errs, rem_ok) = ruleset.validate_with_budget(doc.root_ref(), None, 5_000, &mut scratch);
    assert!(ok_errs.is_empty());
    assert!(rem_ok < 5_000);

    // Tight shared budget lets early rules pass but exhausts mid-way and skips remaining rules.
    let (budget_errs, rem_zero) =
        ruleset.validate_with_budget(doc.root_ref(), None, 90, &mut scratch);
    assert_eq!(rem_zero, 0);
    assert_eq!(budget_errs.len(), 1);
    assert!(budget_errs[0].message.contains("exceeds budget"));
}

#[test]
fn p1_7_object_visibility_and_nullable_has() {
    // 1. x-kubernetes-preserve-unknown-fields must NOT expose unknown fields as Dyn.
    let preserve_schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "x-kubernetes-preserve-unknown-fields": true,
            "properties": { "known": { "type": "integer" } }
        }"#,
    )
    .unwrap();
    let p_env = CompileEnv::new(preserve_schema);
    assert!(CompiledProgram::compile("self.known > 0", &p_env).is_ok());
    assert_eq!(
        CompiledProgram::compile("self.unknownField == 1", &p_env)
            .unwrap_err()
            .kind(),
        CelErrorKind::UnknownField
    );

    // 2. x-kubernetes-embedded-resource exposes only apiVersion, kind, metadata.{name,generateName} + declared properties.
    let emb_schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "x-kubernetes-embedded-resource": true,
            "properties": { "replicas": { "type": "integer" } }
        }"#,
    )
    .unwrap();
    let emb_env = CompileEnv::new(emb_schema);
    let emb_prog = CompiledProgram::compile(
        "self.apiVersion == 'v1' && self.kind == 'Pod' && self.metadata.name == 'p1' && self.replicas == 2",
        &emb_env,
    )
    .unwrap();
    let emb_doc = DynDoc::parse_str(
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1"},"replicas":2,"extra":"hidden"}"#,
    )
    .unwrap();
    assert!(emb_prog.eval_bool(emb_doc.root_ref(), None).unwrap());
    assert_eq!(
        CompiledProgram::compile("self.extra == 'hidden'", &emb_env)
            .unwrap_err()
            .kind(),
        CelErrorKind::UnknownField
    );
    assert_eq!(
        CompiledProgram::compile("self.metadata.uid == 'x'", &emb_env)
            .unwrap_err()
            .kind(),
        CelErrorKind::UnknownField
    );

    // 3. Closed objects reject computed index keys.
    let closed_env = CompileEnv::new(CelType::object(
        ObjectSchema::new()
            .with_field("a", CelType::Int)
            .with_field("key", CelType::string()),
    ));
    assert_eq!(
        CompiledProgram::compile("self[self.key] == 1", &closed_env)
            .unwrap_err()
            .kind(),
        CelErrorKind::TypeError
    );

    // 4. Declared nullable properties treat explicit JSON `null` as absent for `has()`.
    let nullable_schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "properties": {
                "opt": { "type": "string", "nullable": true }
            }
        }"#,
    )
    .unwrap();
    let n_env = CompileEnv::new(nullable_schema);
    let p_has = CompiledProgram::compile("has(self.opt)", &n_env).unwrap();
    let p_opt = CompiledProgram::compile("self.?opt.hasValue()", &n_env).unwrap();
    let doc_null = DynDoc::parse_str(r#"{"opt": null}"#).unwrap();
    let doc_val = DynDoc::parse_str(r#"{"opt": "hello"}"#).unwrap();
    assert!(!p_has.eval_bool(doc_null.root_ref(), None).unwrap());
    assert!(!p_opt.eval_bool(doc_null.root_ref(), None).unwrap());
    assert!(p_has.eval_bool(doc_val.root_ref(), None).unwrap());
    assert!(p_opt.eval_bool(doc_val.root_ref(), None).unwrap());
}

#[test]
fn p1_8_preserve_openapi_schema_types_at_runtime() {
    let schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "properties": {
                "createdAt": { "type": "string", "format": "date-time" },
                "birthDate": { "type": "string", "format": "date" },
                "timeout":   { "type": "string", "format": "duration" },
                "payload":   { "type": "string", "format": "byte" },
                "ratio":     { "type": "number" }
            }
        }"#,
    )
    .unwrap();
    let env = CompileEnv::new(schema);
    let doc = DynDoc::parse_str(
        r#"{
            "createdAt": "2026-06-15T12:30:00Z",
            "birthDate": "2026-06-15",
            "timeout": "1m30s",
            "payload": "aGVsbG8=",
            "ratio": 1
        }"#,
    )
    .unwrap();

    let prog = CompiledProgram::compile(
        "self.createdAt.getFullYear() == 2026 && \
         self.birthDate.getFullYear() == 2026 && self.birthDate.getMonth() == 5 && self.birthDate.getDate() == 15 && \
         self.timeout.getSeconds() == 90 && self.timeout > duration('1m') && \
         self.payload == b'hello' && size(self.payload) == 5 && \
         type(self.ratio) == double && (self.ratio + 0.5) == 1.5",
        &env,
    )
    .unwrap();
    assert!(prog.eval_bool(doc.root_ref(), None).unwrap());
}

#[test]
fn p1_9_list_type_set_and_map_semantics() {
    let schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "properties": {
                "tags": {
                    "type": "array",
                    "maxItems": 32,
                    "x-kubernetes-list-type": "set",
                    "items": { "type": "string" }
                },
                "containers": {
                    "type": "array",
                    "maxItems": 32,
                    "x-kubernetes-list-type": "map",
                    "x-kubernetes-list-map-keys": ["name"],
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "image": { "type": "string" }
                        }
                    }
                }
            }
        }"#,
    )
    .unwrap();
    let env = CompileEnv::new(schema);

    let d1 = DynDoc::parse_str(
        r#"{
            "tags": ["a", "b", "c"],
            "containers": [
                {"name": "app", "image": "v1"},
                {"name": "proxy", "image": "p1"}
            ]
        }"#,
    )
    .unwrap();
    let d2_reordered = DynDoc::parse_str(
        r#"{
            "tags": ["c", "a", "b"],
            "containers": [
                {"name": "proxy", "image": "p1"},
                {"name": "app", "image": "v1"}
            ]
        }"#,
    )
    .unwrap();
    let d3_diff = DynDoc::parse_str(
        r#"{
            "tags": ["a", "b", "c"],
            "containers": [
                {"name": "proxy", "image": "p1"},
                {"name": "app", "image": "v2"}
            ]
        }"#,
    )
    .unwrap();

    // Order-independent equality for set & map lists (both direct and via parent object).
    let p_eq = CompiledProgram::compile(
        "self.tags == oldSelf.tags && self.containers == oldSelf.containers && self == oldSelf",
        &env,
    )
    .unwrap();
    assert!(
        p_eq.eval_bool(d1.root_ref(), Some(d2_reordered.root_ref()))
            .unwrap()
    );
    assert!(
        !p_eq
            .eval_bool(d1.root_ref(), Some(d3_diff.root_ref()))
            .unwrap()
    );

    // Set union via `+` deduplicates.
    let p_set_add = CompiledProgram::compile("size(self.tags + ['b', 'd']) == 4", &env).unwrap();
    assert!(p_set_add.eval_bool(d1.root_ref(), None).unwrap());

    // Map list keyed merge via `+` overwrites matching key in place and appends new keys.
    let p_map_add = CompiledProgram::compile(
        "size(self.containers + [{'name': 'app', 'image': 'v2'}, {'name': 'sidecar', 'image': 's1'}]) == 3 && \
         (self.containers + [{'name': 'app', 'image': 'v2'}])[0].image == 'v2'",
        &env,
    )
    .unwrap();
    assert!(p_map_add.eval_bool(d1.root_ref(), None).unwrap());
}

#[test]
fn p1_10_regex_word_boundaries_escapes_and_findall_anchors() {
    // \b and \B word boundaries.
    assert!(eval_bool_dyn(r"'foo bar'.matches('\\bbar\\b')", "{}"));
    assert!(!eval_bool_dyn(r"'foobar'.matches('\\bbar\\b')", "{}"));
    assert!(eval_bool_dyn(r"'foobar'.matches('\\Bbar')", "{}"));
    assert!(!eval_bool_dyn(r"'foo bar'.matches('\\Bbar')", "{}"));

    // Unsupported escapes must error instead of matching literal letters.
    assert_eq!(
        NfaRegex::compile(r"\p").unwrap_err().kind(),
        CelErrorKind::InvalidArgument
    );
    assert_eq!(
        NfaRegex::compile(r"\1").unwrap_err().kind(),
        CelErrorKind::InvalidArgument
    );
    assert_eq!(
        NfaRegex::compile(r"\q").unwrap_err().kind(),
        CelErrorKind::InvalidArgument
    );

    // findAll preserves original start-of-text anchors (`^` and `\A`).
    assert_eq!(
        eval_dyn("'aba'.findAll('^a')", "{}"),
        EvalValue::List(vec![EvalValue::String("a".to_owned())])
    );
    assert_eq!(
        eval_dyn(r"'aaa'.findAll('\\Aa')", "{}"),
        EvalValue::List(vec![EvalValue::String("a".to_owned())])
    );
}

#[test]
fn p1_11_ip_cidr_mapped_v6_and_quantity_exact_integer() {
    assert!(!eval_bool_dyn("isIP('::ffff:192.0.2.1')", "{}"));
    assert!(!eval_bool_dyn("isIP('::ffff:c000:0201')", "{}"));
    assert!(!eval_bool_dyn("isCIDR('::ffff:192.0.2.1/128')", "{}"));
    assert!(!eval_bool_dyn("isCIDR('::ffff:192.0.0.0/112')", "{}"));

    let doc = DynDoc::empty_object();
    let p_ip = CompiledProgram::compile("ip('::ffff:192.0.2.1')", &CompileEnv::default()).unwrap();
    assert_eq!(
        p_ip.eval(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::InvalidArgument
    );

    // quantity('500m').asInteger() must fail instead of rounding to 1.
    assert!(!eval_bool_dyn("quantity('500m').isInteger()", "{}"));
    let p_frac =
        CompiledProgram::compile("quantity('500m').asInteger()", &CompileEnv::default()).unwrap();
    assert_eq!(
        p_frac.eval(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::InvalidArgument
    );
    assert!(eval_bool_dyn(
        "quantity('1000m').isInteger() && quantity('1000m').asInteger() == 1",
        "{}"
    ));
}

#[test]
fn p2_1_optional_chaining_and_optional_old_self_validation() {
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "nested",
                CelType::object(ObjectSchema::new().with_field("value", CelType::string())),
            )
            .with_field("items", CelType::list_bounded(CelType::Int, 8)),
    );
    let env = CompileEnv::new(schema.clone());
    // Optional chaining propagates through regular `.value` and `[0]`.
    let p_sel = CompiledProgram::compile("self.?nested.value.orValue('fallback')", &env).unwrap();
    let p_idx = CompiledProgram::compile("self.?items[0].orValue(-1)", &env).unwrap();

    let present = DynDoc::parse_str(r#"{"nested":{"value":"ok"},"items":[42]}"#).unwrap();
    let absent = DynDoc::parse_str(r#"{}"#).unwrap();
    assert_eq!(
        p_sel.eval(present.root_ref(), None).unwrap(),
        EvalValue::String("ok".to_owned())
    );
    assert_eq!(
        p_sel.eval(absent.root_ref(), None).unwrap(),
        EvalValue::String("fallback".to_owned())
    );
    assert_eq!(
        p_idx.eval(present.root_ref(), None).unwrap(),
        EvalValue::Int(42)
    );
    assert_eq!(
        p_idx.eval(absent.root_ref(), None).unwrap(),
        EvalValue::Int(-1)
    );

    // Reject optionalOldSelf: true when rule does not reference oldSelf.
    let bad_specs = vec![ValidationRuleSpec {
        rule: "has(self.nested)".to_owned(),
        optional_old_self: true,
        ..ValidationRuleSpec::default()
    }];
    assert_eq!(
        CompiledRuleSet::compile_default(&bad_specs, &schema)
            .unwrap_err()
            .kind(),
        CelErrorKind::InvalidArgument
    );
}

#[test]
fn p2_2_escaped_field_names_and_int_or_string_arithmetic() {
    let schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "properties": {
                "x-prop": { "type": "integer" },
                "a.b": { "type": "string" },
                "k/v": { "type": "boolean" },
                "foo__bar": { "type": "integer" },
                "namespace": { "type": "string" },
                "port": { "x-kubernetes-int-or-string": true }
            }
        }"#,
    )
    .unwrap();
    let env = CompileEnv::new(schema);
    let doc = DynDoc::parse_str(
        r#"{"x-prop":42,"a.b":"ok","k/v":true,"foo__bar":7,"namespace":"default","port":80}"#,
    )
    .unwrap();
    let prog = CompiledProgram::compile(
        "has(self.x__dash__prop) && self.x__dash__prop == 42 && \
         self.a__dot__b == 'ok' && self.k__slash__v && \
         self.foo__underscores__bar == 7 && self.__namespace__ == 'default' && \
         type(self.port) == int && (self.port - 1) == 79 && (self.port * 2) == 160 && \
         (self.port / 2) == 40 && (self.port % 3) == 2 && (-self.port) == -80",
        &env,
    )
    .unwrap();
    assert!(prog.eval_bool(doc.root_ref(), None).unwrap());
}

#[test]
fn p2_3_dynamic_boolean_short_circuit_absorption() {
    let doc = DynDoc::parse_str(r#"{"num": 42}"#).unwrap();
    assert!(eval_bool_dyn("self.num || true", r#"{"num": 42}"#));
    assert!(!eval_bool_dyn("self.num && false", r#"{"num": 42}"#));

    let p_or_err = CompiledProgram::compile("self.num || false", &CompileEnv::default()).unwrap();
    assert_eq!(
        p_or_err.eval_bool(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::TypeError
    );
    let p_and_err = CompiledProgram::compile("self.num && true", &CompileEnv::default()).unwrap();
    assert_eq!(
        p_and_err
            .eval_bool(doc.root_ref(), None)
            .unwrap_err()
            .kind(),
        CelErrorKind::TypeError
    );

    // Fatal CostBudgetExceeded on RHS must still propagate.
    let tight = CompileConfig {
        runtime_cost_budget: 25,
        ..CompileConfig::default()
    };
    let p_fatal = CompiledProgram::compile_with_config(
        "self.num || lists.range(50).all(x, x >= 0)",
        &CompileEnv::default(),
        &tight,
    )
    .unwrap();
    assert_eq!(
        p_fatal.eval_bool(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::CostBudgetExceeded
    );
}

#[test]
fn p2_4_timestamp_timezone_and_duration_total_milliseconds() {
    assert_eq!(
        eval_dyn("timestamp('2026-01-01T00:00:00Z').getHours('+05:30')", "{}"),
        EvalValue::Int(5)
    );
    assert_eq!(
        eval_dyn(
            "timestamp('2026-01-01T00:00:00Z').getMinutes('+05:30')",
            "{}"
        ),
        EvalValue::Int(30)
    );
    assert_eq!(
        eval_dyn(
            "timestamp('2026-01-01T01:00:00Z').getFullYear('-04:00')",
            "{}"
        ),
        EvalValue::Int(2025)
    );
    assert_eq!(
        eval_dyn("timestamp('2026-01-01T01:00:00Z').getDate('-04:00')", "{}"),
        EvalValue::Int(31)
    );
    assert_eq!(
        eval_dyn("timestamp('2026-01-01T00:00:00Z').getHours('UTC')", "{}"),
        EvalValue::Int(0)
    );

    // Unknown timezone must return an error instead of silently returning UTC.
    let doc = DynDoc::empty_object();
    let p_bad_tz = CompiledProgram::compile(
        "timestamp('2026-01-01T00:00:00Z').getHours('Bogus/Zone')",
        &CompileEnv::default(),
    )
    .unwrap();
    assert_eq!(
        p_bad_tz.eval(doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::InvalidArgument
    );

    // Duration.getMilliseconds() returns total milliseconds; Timestamp.getMilliseconds() returns 0..999.
    assert_eq!(
        eval_dyn("duration('1.5s').getMilliseconds()", "{}"),
        EvalValue::Int(1500)
    );
    assert_eq!(
        eval_dyn("duration('1m2s300ms').getMilliseconds()", "{}"),
        EvalValue::Int(62_300)
    );
    assert_eq!(
        eval_dyn(
            "timestamp('2026-01-01T00:00:01.500Z').getMilliseconds()",
            "{}"
        ),
        EvalValue::Int(500)
    );
}

#[test]
fn p2_5_url_paths_format_label_value_and_bool_binary_format() {
    // Absolute paths accepted by isURL / url; relative paths & malformed hosts rejected.
    assert!(eval_bool_dyn("isURL('/path')", "{}"));
    assert!(eval_bool_dyn("isURL('/a/b?x=1#frag')", "{}"));
    assert_eq!(
        eval_dyn("url('/path?k=v').getEscapedPath()", "{}"),
        EvalValue::String("/path".to_owned())
    );
    assert_eq!(
        eval_dyn("url('/path').getScheme()", "{}"),
        EvalValue::String(String::new())
    );
    assert!(!eval_bool_dyn("isURL('../relative-path')", "{}"));
    assert!(!eval_bool_dyn("isURL('https://a:b:c/')", "{}"));

    // format.labelValue() & format.named('labelValue').
    assert!(eval_bool_dyn(
        "!format.labelValue().validate('valid-label_1.0').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "!format.labelValue().validate('').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "format.labelValue().validate('-invalid-').hasValue()",
        "{}"
    ));
    assert!(eval_bool_dyn(
        "!format.named('labelValue').value().validate('ok').hasValue()",
        "{}"
    ));

    // %b formats bool as "1" / "0".
    assert_eq!(
        eval_dyn("'%b %b'.format([true, false])", "{}"),
        EvalValue::String("1 0".to_owned())
    );
}

#[test]
fn p2_6_parsed_cidr_prefix_length_invariant() {
    assert_eq!(
        ParsedCidr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 33)
            .unwrap_err()
            .kind(),
        CelErrorKind::InvalidArgument
    );
    assert_eq!(
        ParsedCidr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 129)
            .unwrap_err()
            .kind(),
        CelErrorKind::InvalidArgument
    );
    assert_eq!(
        ParsedCidr::new(
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
            128,
        )
        .unwrap_err()
        .kind(),
        CelErrorKind::InvalidArgument
    );
    let ok = ParsedCidr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 24).unwrap();
    assert_eq!(ok.addr(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
    assert_eq!(ok.prefix_len(), 24);
    assert_eq!(ok.masked().addr(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)));
}

#[test]
fn r3_p1_1_failed_rule_and_message_expression_cost_accounting() {
    let doc = DynDoc::empty_object();
    let mut scratch = EvalScratch::new();

    // 1. A rule that consumes cost and then errors (1 / 0) MUST deduct its consumed cost from `remaining`.
    let err_rule_specs = vec![ValidationRuleSpec {
        rule: "lists.range(40).all(x, x >= 0) && (1 / 0 == 0)".to_owned(),
        ..ValidationRuleSpec::default()
    }];
    let err_rs = CompiledRuleSet::compile_default(&err_rule_specs, &CelType::Dyn).unwrap();
    let (errs, rem_after_err) =
        err_rs.validate_with_budget(doc.root_ref(), None, 500, &mut scratch);
    assert_eq!(errs.len(), 1);
    assert!(
        rem_after_err < 420,
        "expected failing rule to deduct consumed cost, remaining={rem_after_err}"
    );

    // 2. A `messageExpression` that fails with an ordinary error MUST deduct its consumed cost and fall back.
    let err_msg_specs = vec![ValidationRuleSpec {
        rule: "false".to_owned(),
        message: Some("static fallback".to_owned()),
        message_expression: Some(
            "lists.range(40).all(x, x >= 0) ? string(1 / 0) : 'never'".to_owned(),
        ),
        ..ValidationRuleSpec::default()
    }];
    let err_msg_rs = CompiledRuleSet::compile_default(&err_msg_specs, &CelType::Dyn).unwrap();
    let (msg_errs, rem_after_msg_err) =
        err_msg_rs.validate_with_budget(doc.root_ref(), None, 500, &mut scratch);
    assert_eq!(msg_errs.len(), 1);
    assert_eq!(msg_errs[0].message, "static fallback");
    assert!(
        rem_after_msg_err < 420,
        "expected failing messageExpression to deduct consumed cost, remaining={rem_after_msg_err}"
    );

    // 3. A `messageExpression` that exceeds the shared budget MUST propagate CostBudgetExceeded,
    //    drain remaining to 0, and HALT subsequent rules (never silently return fallback with 0 cost).
    let budget_msg_specs = vec![
        ValidationRuleSpec {
            rule: "false".to_owned(),
            message: Some("should not silently fall back".to_owned()),
            message_expression: Some("lists.range(200).all(x, x >= 0) ? 'msg' : 'x'".to_owned()),
            ..ValidationRuleSpec::default()
        },
        ValidationRuleSpec {
            rule: "false".to_owned(),
            message: Some("second rule must be skipped".to_owned()),
            ..ValidationRuleSpec::default()
        },
    ];
    let budget_msg_rs = CompiledRuleSet::compile_default(&budget_msg_specs, &CelType::Dyn).unwrap();
    let (b_errs, rem_zero) =
        budget_msg_rs.validate_with_budget(doc.root_ref(), None, 80, &mut scratch);
    assert_eq!(rem_zero, 0);
    assert_eq!(
        b_errs.len(),
        1,
        "subsequent rule must be skipped after messageExpression exhausts budget"
    );
    assert!(
        b_errs[0].message.contains("exceeds budget"),
        "expected CostBudgetExceeded propagation, got: {}",
        b_errs[0].message
    );
}

#[test]
fn r3_p1_2_set_and_map_list_eq_and_add_cost_metering() {
    let schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "properties": {
                "atomicTags": {
                    "type": "array",
                    "maxItems": 64,
                    "items": { "type": "string" }
                },
                "setTags": {
                    "type": "array",
                    "maxItems": 64,
                    "x-kubernetes-list-type": "set",
                    "items": { "type": "string" }
                },
                "mapItems": {
                    "type": "array",
                    "maxItems": 64,
                    "x-kubernetes-list-type": "map",
                    "x-kubernetes-list-map-keys": ["name"],
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "val": { "type": "integer" }
                        }
                    }
                }
            }
        }"#,
    )
    .unwrap();
    let env = CompileEnv::new(schema);

    // Static cost must reflect O(M * N) complexity for set/map list == and + (vs O(M + N) for atomic).
    let p_atomic_eq =
        CompiledProgram::compile("self.atomicTags == oldSelf.atomicTags", &env).unwrap();
    let p_set_eq = CompiledProgram::compile("self.setTags == oldSelf.setTags", &env).unwrap();
    let p_map_eq = CompiledProgram::compile("self.mapItems == oldSelf.mapItems", &env).unwrap();
    assert!(
        p_set_eq.estimated_cost().max >= 64 * 64 * 2,
        "set list == static cost too low: {:?}",
        p_set_eq.estimated_cost()
    );
    assert!(
        p_map_eq.estimated_cost().max >= 64 * 64 * 2,
        "map list == static cost too low: {:?}",
        p_map_eq.estimated_cost()
    );
    assert!(p_set_eq.estimated_cost().max > p_atomic_eq.estimated_cost().max * 10);

    let p_atomic_add =
        CompiledProgram::compile("size(self.atomicTags + oldSelf.atomicTags) > 0", &env).unwrap();
    let p_set_add =
        CompiledProgram::compile("size(self.setTags + oldSelf.setTags) > 0", &env).unwrap();
    let p_map_add =
        CompiledProgram::compile("size(self.mapItems + oldSelf.mapItems) > 0", &env).unwrap();
    assert!(
        p_set_add.estimated_cost().max >= 128 * 128,
        "set list + static cost too low: {:?}",
        p_set_add.estimated_cost()
    );
    assert!(
        p_map_add.estimated_cost().max >= 128 * 64,
        "map list + static cost too low: {:?}",
        p_map_add.estimated_cost()
    );
    assert!(p_set_add.estimated_cost().max > p_atomic_add.estimated_cost().max * 10);

    // Build 50-element set & map lists in opposite orders to exercise full O(N^2) runtime scans.
    let tags_a: Vec<String> = (0..50).map(|i| format!("\"t{i}\"")).collect();
    let tags_b: Vec<String> = (0..50).rev().map(|i| format!("\"t{i}\"")).collect();
    let items_a: Vec<String> = (0..50)
        .map(|i| format!(r#"{{"name":"k{i}","val":{i}}}"#))
        .collect();
    let items_b: Vec<String> = (0..50)
        .rev()
        .map(|i| format!(r#"{{"name":"k{i}","val":{i}}}"#))
        .collect();
    let doc_a = DynDoc::parse_str(&format!(
        r#"{{"atomicTags":[{}],"setTags":[{}],"mapItems":[{}]}}"#,
        tags_a.join(","),
        tags_a.join(","),
        items_a.join(",")
    ))
    .unwrap();
    let doc_b = DynDoc::parse_str(&format!(
        r#"{{"atomicTags":[{}],"setTags":[{}],"mapItems":[{}]}}"#,
        tags_b.join(","),
        tags_b.join(","),
        items_b.join(",")
    ))
    .unwrap();

    // With normal budget, reordered set & map lists compare equal and merge cleanly.
    assert!(
        p_set_eq
            .eval_bool(doc_a.root_ref(), Some(doc_b.root_ref()))
            .unwrap()
    );
    assert!(
        p_map_eq
            .eval_bool(doc_a.root_ref(), Some(doc_b.root_ref()))
            .unwrap()
    );
    assert!(
        p_set_add
            .eval_bool(doc_a.root_ref(), Some(doc_b.root_ref()))
            .unwrap()
    );
    assert!(
        p_map_add
            .eval_bool(doc_a.root_ref(), Some(doc_b.root_ref()))
            .unwrap()
    );

    // Under a tight runtime budget (500 units), all 4 set/map `==` and `+` MUST trip CostBudgetExceeded!
    let mut scratch = EvalScratch::new();
    let tight_ctx =
        EvalContext::new(doc_a.root_ref(), Some(doc_b.root_ref())).with_cost_budget(500);
    for (label, prog) in [
        ("set ==", &p_set_eq),
        ("map ==", &p_map_eq),
        ("set +", &p_set_add),
        ("map +", &p_map_add),
    ] {
        let err = prog
            .eval_with_context(&tight_ctx, &mut scratch)
            .expect_err(&format!("{label} must trip tight runtime cost budget"));
        assert_eq!(err.kind(), CelErrorKind::CostBudgetExceeded, "{label}");
    }
}

#[test]
fn r3_p1_3_regex_find_all_linear_end_to_end() {
    let schema =
        CelType::object(ObjectSchema::new().with_field("s", CelType::string_bounded(4096)));
    let env = CompileEnv::new(schema);
    let p_find_all =
        CompiledProgram::compile("size(self.s.findAll('(a.*b|a)')) == 2000", &env).unwrap();
    let doc = DynDoc::parse_str(&format!(r#"{{"s":"{}"}}"#, "a".repeat(2000))).unwrap();

    // Linear budget (100_000) succeeds; quadratic rescans would require > 2,000,000 units and fail!
    let mut scratch = EvalScratch::new();
    let ctx = EvalContext::new(doc.root_ref(), None).with_cost_budget(100_000);
    let outcome = p_find_all.eval_with_context(&ctx, &mut scratch).unwrap();
    assert_eq!(outcome.value, EvalValue::Bool(true));
    assert!(
        outcome.cost_used < 60_000,
        "cost_used={}",
        outcome.cost_used
    );

    // Public `NfaRegex::find_all_captures` also completes in linear work.
    let re = NfaRegex::compile("(a.*b|a)").unwrap();
    assert_eq!(
        re.find_all_captures(&"a".repeat(2000), usize::MAX).len(),
        2000
    );
}

#[test]
fn r3_p1_5_replace_zero_limit_and_empty_capture_metering() {
    let big_str = "a".repeat(3 * 1024 * 1024 + 32);
    let big_doc = DynDoc::parse_str(&format!(r#"{{"s":"{big_str}"}}"#)).unwrap();
    let env = CompileEnv::default();

    // 1. `s.replace(old, new, 0)` enforces MAX_STRING_OUTPUT_BYTES before cloning.
    let p_str_zero = CompiledProgram::compile("self.s.replace('a', 'b', 0)", &env).unwrap();
    assert_eq!(
        p_str_zero
            .eval(big_doc.root_ref(), None)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );

    // 2. `regex.replace(s, pat, repl, 0)` enforces MAX_STRING_OUTPUT_BYTES before cloning.
    let p_re_zero = CompiledProgram::compile("regex.replace(self.s, 'a', 'b', 0)", &env).unwrap();
    assert_eq!(
        p_re_zero.eval(big_doc.root_ref(), None).unwrap_err().kind(),
        CelErrorKind::CostBudgetExceeded
    );

    // 3. `regex.replace` with no match on > 3 MiB input rejects before allocating output buffer.
    let dyn_cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let p_re_nomatch =
        CompiledProgram::compile_with_config("regex.replace(self.s, 'z', 'b', -1)", &env, &dyn_cfg)
            .unwrap();
    assert_eq!(
        p_re_nomatch
            .eval(big_doc.root_ref(), None)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );

    // 4. Empty/missing capture references in `regex.replace` template MUST be metered per piece.
    let empty_cap_repl = r"\1\9".repeat(200);
    let small_doc = DynDoc::parse_str(&format!(
        r#"{{"s":"{}","repl":"{}"}}"#,
        "a".repeat(20),
        empty_cap_repl.replace('\\', r"\\")
    ))
    .unwrap();
    let p_empty_cap = CompiledProgram::compile_with_config(
        "regex.replace(self.s, '()', self.repl, -1)",
        &env,
        &dyn_cfg,
    )
    .unwrap();
    let mut scratch = EvalScratch::new();
    let tight_ctx = EvalContext::new(small_doc.root_ref(), None).with_cost_budget(500);
    assert_eq!(
        p_empty_cap
            .eval_with_context(&tight_ctx, &mut scratch)
            .unwrap_err()
            .kind(),
        CelErrorKind::CostBudgetExceeded
    );
}

#[test]
fn r3_p1_6_preserve_unknown_no_type_and_object_comprehensions() {
    // 1. `x-kubernetes-preserve-unknown-fields: true` WITHOUT `type` MUST NOT fall through to Dyn.
    let opaque_schema = CelType::from_openapi_json(
        r#"{
            "x-kubernetes-preserve-unknown-fields": true
        }"#,
    )
    .unwrap();
    assert!(matches!(opaque_schema, CelType::Object(_)));
    let opaque_env = CompileEnv::new(opaque_schema);
    assert_eq!(
        CompiledProgram::compile("self.unknownKey == 1", &opaque_env)
            .unwrap_err()
            .kind(),
        CelErrorKind::UnknownField
    );

    // 2. `x-kubernetes-preserve-unknown-fields: true` + `x-kubernetes-embedded-resource: true` WITHOUT `type`
    //    exposes ONLY standard embedded-resource fields, NOT unknown fields.
    let emb_opaque = CelType::from_openapi_json(
        r#"{
            "x-kubernetes-preserve-unknown-fields": true,
            "x-kubernetes-embedded-resource": true
        }"#,
    )
    .unwrap();
    let emb_env = CompileEnv::new(emb_opaque);
    let p_emb_ok = CompiledProgram::compile(
        "self.apiVersion == 'v1' && self.kind == 'ConfigMap' && self.metadata.name == 'cm1'",
        &emb_env,
    )
    .unwrap();
    let emb_doc = DynDoc::parse_str(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm1"},"data":{"secret":"hidden"}}"#,
    )
    .unwrap();
    assert!(p_emb_ok.eval_bool(emb_doc.root_ref(), None).unwrap());
    assert_eq!(
        CompiledProgram::compile("self.data.secret == 'hidden'", &emb_env)
            .unwrap_err()
            .kind(),
        CelErrorKind::UnknownField
    );

    // 3. Object comprehensions MUST enumerate ONLY declared non-null properties (excluding
    //    undeclared preserved keys AND explicit `null` on nullable properties).
    let obj_schema = CelType::from_openapi_json(
        r#"{
            "type": "object",
            "x-kubernetes-preserve-unknown-fields": true,
            "properties": {
                "known": { "type": "integer" },
                "optNull": { "type": "string", "nullable": true }
            }
        }"#,
    )
    .unwrap();
    let obj_env = CompileEnv::new(obj_schema);
    let obj_doc = DynDoc::parse_str(
        r#"{"known": 42, "optNull": null, "undeclaredA": 1, "undeclaredB": "x"}"#,
    )
    .unwrap();

    for expr in [
        "self.all(k, k == 'known')",
        "!self.exists(k, k == 'undeclaredA' || k == 'undeclaredB' || k == 'optNull')",
        "self.exists_one(k, true)",
        "self.filter(k, true) == ['known']",
        "self.map(k, k) == ['known']",
        "size(self) == 1",
    ] {
        let p = CompiledProgram::compile(expr, &obj_env).unwrap();
        assert!(
            p.eval_bool(obj_doc.root_ref(), None).unwrap(),
            "object comprehension failed: {expr}"
        );
    }
}

#[test]
fn r4_p1_1_map_list_add_static_soundness_and_materialized_key_metering() {
    let elem = CelType::object(
        ObjectSchema::new()
            .with_field("name", CelType::string_bounded(32))
            .with_field("port", CelType::Int)
            .with_field("val", CelType::Int),
    );
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "m1a",
                CelType::list_map(elem.clone(), vec!["name".to_owned()], 64),
            )
            .with_field(
                "m1b",
                CelType::list_map(elem.clone(), vec!["name".to_owned()], 64),
            )
            .with_field(
                "m2a",
                CelType::list_map(elem.clone(), vec!["name".to_owned(), "port".to_owned()], 64),
            )
            .with_field(
                "m2b",
                CelType::list_map(elem, vec!["name".to_owned(), "port".to_owned()], 64),
            )
            .with_field(
                "sa",
                CelType::list_with_type(CelType::string_bounded(16), CelListType::Set, 64),
            )
            .with_field(
                "sb",
                CelType::list_with_type(CelType::string_bounded(16), CelListType::Set, 64),
            ),
    );
    let env = CompileEnv::new(schema);

    // Build worst-case disjoint 64-item lists (for 2-key map-lists, first key matches and
    // second key differs so every key in `map_keys` is inspected on every pair!).
    let m1a: Vec<String> = (0..64)
        .map(|i| format!(r#"{{"name":"a{i}","port":80,"val":{i}}}"#))
        .collect();
    let m1b: Vec<String> = (0..64)
        .map(|i| format!(r#"{{"name":"b{i}","port":80,"val":{i}}}"#))
        .collect();
    let m2a: Vec<String> = (0..64)
        .map(|i| format!(r#"{{"name":"same","port":{i},"val":{i}}}"#))
        .collect();
    let m2b: Vec<String> = (0..64)
        .map(|i| format!(r#"{{"name":"same","port":{},"val":{i}}}"#, 100 + i))
        .collect();
    let sa: Vec<String> = (0..64).map(|i| format!(r#""sa{i}""#)).collect();
    let sb: Vec<String> = (0..64).map(|i| format!(r#""sb{i}""#)).collect();
    let doc = DynDoc::parse_str(&format!(
        r#"{{"m1a":[{}],"m1b":[{}],"m2a":[{}],"m2b":[{}],"sa":[{}],"sb":[{}]}}"#,
        m1a.join(","),
        m1b.join(","),
        m2a.join(","),
        m2b.join(","),
        sa.join(","),
        sb.join(","),
    ))
    .unwrap();

    let mut scratch = EvalScratch::new();
    for expr in [
        "size(self.m1a + self.m1b) == 128",
        "size(self.m2a + self.m2b) == 128",
        "size(self.sa + self.sb) == 128",
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "runtime cost {} exceeded static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // Materialized map-list `+`: per-entry key lookup in `CelValue::Map` is metered and bounded
    // by static max cost, and grows with map entry count.
    let small_map = "{'name':'z1'}";
    let large_fields: Vec<String> = (0..30).map(|i| format!("'f{i}':{i}")).collect();
    let large_map = format!("{{{},'name':'z1'}}", large_fields.join(","));
    let p_small =
        CompiledProgram::compile(&format!("size(self.m1a + [{small_map}]) == 65"), &env).unwrap();
    let p_large =
        CompiledProgram::compile(&format!("size(self.m1a + [{large_map}]) == 65"), &env).unwrap();

    let out_small = p_small
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    let out_large = p_large
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(out_small.value, EvalValue::Bool(true));
    assert_eq!(out_large.value, EvalValue::Bool(true));
    assert!(
        out_large.cost_used > out_small.cost_used + 1500,
        "materialized map-key lookup not metered: small={}, large={}",
        out_small.cost_used,
        out_large.cost_used
    );
    assert!(
        out_large.cost_used <= p_large.estimated_cost().max,
        "materialized map-list runtime {} > static max {}",
        out_large.cost_used,
        p_large.estimated_cost().max
    );
}

#[test]
fn r4_p1_2_symmetric_object_eq_and_embedded_metadata_schema() {
    // 1. Two object schemas hiding different keys MUST produce strictly symmetric `==`.
    let schema_a = CelType::object(
        ObjectSchema::new()
            .with_field("x", CelType::Int)
            .with_preserve_unknown_fields(true),
    );
    let schema_b = CelType::object(
        ObjectSchema::new()
            .with_field("x", CelType::Int)
            .with_field("y", CelType::Int)
            .with_preserve_unknown_fields(true),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("a", schema_a)
            .with_field("b", schema_b)
            .with_field("dynObj", CelType::Dyn),
    );
    let env = CompileEnv::new(root_schema);

    let generous_cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let p_ab =
        CompiledProgram::compile_with_config("self.a == self.b", &env, &generous_cfg).unwrap();
    let p_ba =
        CompiledProgram::compile_with_config("self.b == self.a", &env, &generous_cfg).unwrap();
    let p_ad =
        CompiledProgram::compile_with_config("self.a == self.dynObj", &env, &generous_cfg).unwrap();
    let p_da =
        CompiledProgram::compile_with_config("self.dynObj == self.a", &env, &generous_cfg).unwrap();

    // `a` hides `y` -> visible `{x: 1}`; `b` exposes `y` -> visible `{x: 1, y: 99}`.
    // Both `a == b` and `b == a` MUST be `false`!
    let doc_diff =
        DynDoc::parse_str(r#"{"a":{"x":1,"y":2},"b":{"x":1,"y":99},"dynObj":{"x":1}}"#).unwrap();
    assert!(!p_ab.eval_bool(doc_diff.root_ref(), None).unwrap());
    assert!(!p_ba.eval_bool(doc_diff.root_ref(), None).unwrap());
    // `a` visible `{x: 1}`, `dynObj` visible `{x: 1}` -> BOTH directions MUST be `true`!
    assert!(p_ad.eval_bool(doc_diff.root_ref(), None).unwrap());
    assert!(p_da.eval_bool(doc_diff.root_ref(), None).unwrap());

    // `a` hides `secretA`, `b` hides `secretB` (and `y` is absent on `b`) -> both visible `{x: 1}`.
    let doc_same = DynDoc::parse_str(
        r#"{"a":{"x":1,"secretA":10},"b":{"x":1,"secretB":20},"dynObj":{"x":1,"extra":3}}"#,
    )
    .unwrap();
    assert!(p_ab.eval_bool(doc_same.root_ref(), None).unwrap());
    assert!(p_ba.eval_bool(doc_same.root_ref(), None).unwrap());
    // `dynObj` exposes `extra` while `a` hides `secretA` -> BOTH directions MUST be `false`!
    assert!(!p_ad.eval_bool(doc_same.root_ref(), None).unwrap());
    assert!(!p_da.eval_bool(doc_same.root_ref(), None).unwrap());

    // 2. Embedded-resource objects differing ONLY in undeclared `metadata.labels` (and
    //    undeclared top-level fields) MUST compare equal in both directions.
    let emb_schema = CelType::object(
        ObjectSchema::new()
            .with_preserve_unknown_fields(true)
            .with_embedded_resource(true),
    );
    let emb_root = CelType::object(
        ObjectSchema::new()
            .with_field("e1", emb_schema.clone())
            .with_field("e2", emb_schema),
    );
    let emb_env = CompileEnv::new(emb_root);
    let p_emb_12 =
        CompiledProgram::compile_with_config("self.e1 == self.e2", &emb_env, &generous_cfg)
            .unwrap();
    let p_emb_21 =
        CompiledProgram::compile_with_config("self.e2 == self.e1", &emb_env, &generous_cfg)
            .unwrap();

    let emb_eq_doc = DynDoc::parse_str(
        r#"{
            "e1": {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "cfg", "labels": { "env": "prod" } },
                "data": { "k": "v1" }
            },
            "e2": {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "cfg", "labels": { "env": "staging", "team": "core" } },
                "data": { "k": "v2" }
            }
        }"#,
    )
    .unwrap();
    assert!(p_emb_12.eval_bool(emb_eq_doc.root_ref(), None).unwrap());
    assert!(p_emb_21.eval_bool(emb_eq_doc.root_ref(), None).unwrap());

    // Differing declared embedded `metadata.name` MUST compare unequal.
    let emb_neq_doc = DynDoc::parse_str(
        r#"{
            "e1": {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "cfg-a", "labels": { "env": "prod" } }
            },
            "e2": {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "cfg-b", "labels": { "env": "prod" } }
            }
        }"#,
    )
    .unwrap();
    assert!(!p_emb_12.eval_bool(emb_neq_doc.root_ref(), None).unwrap());
    assert!(!p_emb_21.eval_bool(emb_neq_doc.root_ref(), None).unwrap());
}

#[test]
fn r4_p1_3_meter_all_raw_object_entries_including_hidden() {
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field("known", CelType::Int)
            .with_preserve_unknown_fields(true),
    );
    let env = CompileEnv::new(schema);

    let small_doc = DynDoc::parse_str(r#"{"known": 42}"#).unwrap();
    let hidden_fields: Vec<String> = (0..1000).map(|i| format!(r#""u{i}":{i}"#)).collect();
    let bloated_doc =
        DynDoc::parse_str(&format!(r#"{{"known":42,{}}}"#, hidden_fields.join(","))).unwrap();

    let generous_cfg = CompileConfig {
        static_cost_budget: 20_000_000,
        ..CompileConfig::default()
    };
    let mut scratch = EvalScratch::new();
    for expr in [
        "size(self) == 1",
        "self.all(k, k == 'known')",
        "self == oldSelf",
        "self == {'known': 42}",
    ] {
        let prog = CompiledProgram::compile_with_config(expr, &env, &generous_cfg).unwrap();

        let small_out = prog
            .eval_with_context(
                &EvalContext::new(small_doc.root_ref(), Some(small_doc.root_ref()))
                    .with_cost_budget(500),
                &mut scratch,
            )
            .unwrap();
        assert_eq!(small_out.value, EvalValue::Bool(true), "small expr={expr}");

        // Under generous budget, 1,000 hidden entries must add >= 1,000 cost units.
        let bloated_out = prog
            .eval_with_context(
                &EvalContext::new(bloated_doc.root_ref(), Some(bloated_doc.root_ref()))
                    .with_cost_budget(100_000),
                &mut scratch,
            )
            .unwrap();
        assert_eq!(
            bloated_out.value,
            EvalValue::Bool(true),
            "bloated expr={expr}"
        );
        assert!(
            bloated_out.cost_used >= small_out.cost_used + 1000,
            "hidden entries not metered for {expr}: small={}, bloated={}",
            small_out.cost_used,
            bloated_out.cost_used
        );

        // Under tight budget (500), 1,000 hidden entries MUST trip CostBudgetExceeded.
        let err = prog
            .eval_with_context(
                &EvalContext::new(bloated_doc.root_ref(), Some(bloated_doc.root_ref()))
                    .with_cost_budget(500),
                &mut scratch,
            )
            .unwrap_err();
        assert_eq!(
            err.kind(),
            CelErrorKind::CostBudgetExceeded,
            "expected CostBudgetExceeded for {expr}"
        );
    }
}

#[test]
fn r4_p1_4_regex_dead_zero_repeat_and_capture_clone_budget() {
    let schema = CelType::object(ObjectSchema::new().with_field("s", CelType::string_bounded(256)));
    let env = CompileEnv::new(schema);
    let doc = DynDoc::parse_str(&format!(r#"{{"s":"{}"}}"#, "a".repeat(60))).unwrap();
    let mut scratch = EvalScratch::new();

    // 1. Dead `{0}` with 100 capture groups inside compiles & runs cheaply.
    let dead_pat = format!("({}){{0}}(a)", "(x)".repeat(100));
    let p_dead = CompiledProgram::compile(
        &format!("regex.extract(self.s, '{dead_pat}').value() == 'a'"),
        &env,
    )
    .unwrap();
    let out_dead = p_dead
        .eval_with_context(
            &EvalContext::new(doc.root_ref(), None).with_cost_budget(100),
            &mut scratch,
        )
        .unwrap();
    assert_eq!(out_dead.value, EvalValue::Bool(true));

    // 2. Active splits with 32 capture groups stay strictly bounded by the runtime cost cap.
    //    With UTF-8 4x byte expansion (`maxLength: 256` -> 1024 B worst case), static worst-case
    //    cost exceeds the 1M default, so compile with an explicit static ceiling to test runtime cap.
    let active_pat = format!("{}z", "(a|b)".repeat(32));
    let active_cfg = CompileConfig {
        static_cost_budget: 5_000_000,
        ..CompileConfig::default()
    };
    let p_active = CompiledProgram::compile_with_config(
        &format!("self.s.find('{active_pat}') == ''"),
        &env,
        &active_cfg,
    )
    .unwrap();
    let err = p_active
        .eval_with_context(
            &EvalContext::new(doc.root_ref(), None).with_cost_budget(1_000),
            &mut scratch,
        )
        .unwrap_err();
    assert_eq!(err.kind(), CelErrorKind::CostBudgetExceeded);
}

#[test]
fn r4_p1_5_reclaim_bytes_buf_in_filter_comprehension() {
    let item_schema =
        CelType::object(ObjectSchema::new().with_field("payload", CelType::bytes_bounded(2048)));
    let root_schema = CelType::object(
        ObjectSchema::new().with_field("items", CelType::list_bounded(item_schema, 512)),
    );
    let env = CompileEnv::new(root_schema);

    // 1024 raw bytes -> 1368 base64 chars (`AAAA...` = 1024 zero bytes = 341*3 + 1 -> 1364 'A' + "AA==").
    let b64_1kib = format!("{}AA==", "A".repeat(1364));
    assert_eq!(b64_1kib.len(), 1368);
    let items: Vec<String> = (0..500)
        .map(|_| format!(r#"{{"payload":"{b64_1kib}"}}"#))
        .collect();
    let doc = DynDoc::parse_str(&format!(r#"{{"items":[{}]}}"#, items.join(","))).unwrap();

    for expr in [
        "size(self.items.filter(x, size(x.payload) > 999999)) == 0",
        "size(self.items.filter(x, size(x.payload) == 1024)) == 500",
        "self.items.all(x, size(x.payload) == 1024)",
        "!self.items.exists(x, size(x.payload) > 999999)",
        "!self.items.exists_one(x, size(x.payload) > 999999)",
        "size(self.items.map(x, size(x.payload))) == 500",
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        let mut scratch = EvalScratch::new();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        // Peak `bytes_buf` capacity MUST stay O(1 item) (~1 KiB), NOT O(500 items) (~512 KiB)!
        assert!(
            scratch.bytes_buf_capacity() <= 4 * 1024,
            "scratch.bytes_buf grew to {} B for {expr}",
            scratch.bytes_buf_capacity()
        );
    }
}

// =========================================================================
// Astra 6.2 R4 -> R5 Surgical Cost & Semantics Regression Tests
// =========================================================================

#[test]
fn r5_p1_1_dyn_map_list_add_lookup_cost_soundness() {
    let item_schema = CelType::object(
        ObjectSchema::new()
            .with_field("name", CelType::string_bounded(32))
            .with_field("val", CelType::Int),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("useMap", CelType::Bool)
            .with_field(
                "m1a",
                CelType::list_map(item_schema, vec!["name".to_owned()], 64),
            )
            .with_field("dynList", CelType::list_bounded(CelType::Dyn, 2)),
    );
    let env = CompileEnv::new(root_schema);

    let items: Vec<String> = (0..64)
        .map(|i| format!(r#"{{"name":"a{i}","val":{i}}}"#))
        .collect();
    let doc = DynDoc::parse_str(&format!(
        r#"{{"useMap":true,"m1a":[{}],"dynList":[{{"name":"d1","val":1}}]}}"#,
        items.join(",")
    ))
    .unwrap();

    let large_fields: Vec<String> = (0..30).map(|i| format!("'f{i}':{i}")).collect();
    let large_map = format!("{{{},'name':'z1'}}", large_fields.join(","));

    let mut scratch = EvalScratch::new();
    // 1. Ternary inside list literal (element type unified to `Dyn`!) choosing a 31-entry map literal.
    // 2. Ternary choosing between a map-literal list and a typed object list (list type `Dyn`!).
    for expr in [
        format!("size(self.m1a + [self.useMap ? {large_map} : self.m1a[0]]) == 65"),
        format!("size(self.m1a + (self.useMap ? [{large_map}] : [self.m1a[0]])) == 65"),
    ] {
        let prog = CompiledProgram::compile(&expr, &env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "dyn ternary map-list `+` runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // 3. Opaque `List<Dyn>` operand MUST NOT get 0 lookup overhead (conservative bound exceeds 1M).
    let dyn_err = CompiledProgram::compile("size(self.m1a + self.dynList) > 0", &env).unwrap_err();
    assert_eq!(dyn_err.kind(), CelErrorKind::CostBudgetExceeded);
}

#[test]
fn r5_p1_2_recursive_nested_eq_cost_in_set_list_add_and_eq() {
    let item_schema = CelType::object(
        ObjectSchema::new()
            .with_field("id", CelType::string_bounded(16))
            .with_field(
                "tags",
                CelType::list_bounded(CelType::string_bounded(16), 64),
            ),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "setA",
                CelType::list_with_type(item_schema.clone(), CelListType::Set, 4),
            )
            .with_field(
                "setB",
                CelType::list_with_type(item_schema.clone(), CelListType::Set, 4),
            )
            .with_field(
                "setARev",
                CelType::list_with_type(item_schema, CelListType::Set, 4),
            ),
    );
    let env = CompileEnv::new(root_schema);

    let make_item = |id: &str, last_tag: &str| {
        let mut tags: Vec<String> = (0..63).map(|i| format!(r#""t{i}""#)).collect();
        tags.push(format!(r#""{last_tag}""#));
        format!(r#"{{"id":"{id}","tags":[{}]}}"#, tags.join(","))
    };
    let set_a: Vec<String> = (0..4)
        .map(|i| make_item("same", &format!("a{i}")))
        .collect();
    let set_b: Vec<String> = (0..4)
        .map(|i| make_item("same", &format!("b{i}")))
        .collect();
    let mut set_a_rev = set_a.clone();
    set_a_rev.reverse();

    let doc = DynDoc::parse_str(&format!(
        r#"{{"setA":[{}],"setB":[{}],"setARev":[{}]}}"#,
        set_a.join(","),
        set_b.join(","),
        set_a_rev.join(",")
    ))
    .unwrap();

    let mut scratch = EvalScratch::new();
    for expr in [
        "size(self.setA + self.setB) == 8",
        "self.setA == self.setARev",
        "self.setA != self.setB",
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "nested set-list runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r5_p1_3_separate_elem_schema_hints_in_set_list_eq() {
    let elem_schema = CelType::object(
        ObjectSchema::new()
            .with_field("x", CelType::Int)
            .with_preserve_unknown_fields(true),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "typedSet",
                CelType::list_with_type(elem_schema, CelListType::Set, 8),
            )
            .with_field("dynList", CelType::Dyn)
            .with_field("dynMatching", CelType::Dyn),
    );
    let env = CompileEnv::new(root_schema);

    let doc = DynDoc::parse_str(
        r#"{
            "typedSet": [{"x": 1, "hidden": 99}],
            "dynList": [{"x": 1, "y": 2}],
            "dynMatching": [{"x": 1}]
        }"#,
    )
    .unwrap();

    let generous_cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    // Dynamic map literal or dynamic `DynDoc` array with extra key `y` MUST NOT equal `typedSet`.
    for expr in [
        "[{'x': 1, 'y': 2}] == self.typedSet",
        "self.typedSet == [{'x': 1, 'y': 2}]",
        "self.dynList == self.typedSet",
        "self.typedSet == self.dynList",
    ] {
        let prog = CompiledProgram::compile_with_config(expr, &env, &generous_cfg).unwrap();
        assert!(
            !prog.eval_bool(doc.root_ref(), None).unwrap(),
            "expected false for {expr}"
        );
    }

    // Matching visible keys `{x: 1}` MUST compare equal in both directions.
    for expr in [
        "[{'x': 1}] == self.typedSet",
        "self.typedSet == [{'x': 1}]",
        "self.dynMatching == self.typedSet",
        "self.typedSet == self.dynMatching",
    ] {
        let prog = CompiledProgram::compile_with_config(expr, &env, &generous_cfg).unwrap();
        assert!(
            prog.eval_bool(doc.root_ref(), None).unwrap(),
            "expected true for {expr}"
        );
    }
}

#[test]
fn r5_p1_4_static_cost_aligns_with_raw_size_and_regex_capture_slots() {
    // 1. `size(self)` and `self.size()` on preserve-unknown-fields object with 1,000 hidden fields.
    let obj_schema = CelType::object(
        ObjectSchema::new()
            .with_field("known", CelType::Int)
            .with_preserve_unknown_fields(true),
    );
    let obj_env = CompileEnv::new(obj_schema);
    let hidden: Vec<String> = (0..1000).map(|i| format!(r#""u{i}":{i}"#)).collect();
    let bloated_doc = DynDoc::parse_str(&format!(r#"{{"known":1,{}}}"#, hidden.join(","))).unwrap();

    let mut scratch = EvalScratch::new();
    for expr in ["size(self) == 1", "self.size() == 1"] {
        let prog = CompiledProgram::compile(expr, &obj_env).unwrap();
        let outcome = prog
            .eval_with_context(
                &EvalContext::new(bloated_doc.root_ref(), None),
                &mut scratch,
            )
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "size() runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // 2. Regex `find` and `findAll` with multiple capture groups MUST stay <= static max cost.
    let re_schema =
        CelType::object(ObjectSchema::new().with_field("s", CelType::string_bounded(64)));
    let re_env = CompileEnv::new(re_schema);
    let re_doc = DynDoc::parse_str(&format!(r#"{{"s":"{}"}}"#, "a".repeat(60))).unwrap();

    let pat_find = format!("{}z", "(a|b)".repeat(32));
    let pat_find_all = format!("{}z|(a)(b)?", "(a|b)".repeat(8));

    for expr in [
        format!("self.s.find('{pat_find}') == ''"),
        format!("size(self.s.findAll('{pat_find_all}')) == 60"),
        format!("!regex.extract(self.s, '{pat_find}').hasValue()"),
        format!("size(regex.extractAll(self.s, '({pat_find_all})')) == 60"),
    ] {
        let prog = CompiledProgram::compile(&expr, &re_env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(re_doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "regex capture runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r5_p1_5_comp_map_compacts_scratch_bytes_to_bytes_mark() {
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "payloads",
                CelType::list_bounded(CelType::bytes_bounded(2048), 512),
            )
            .with_field("tiny", CelType::bytes_bounded(16))
            .with_field("tiny2", CelType::bytes_bounded(16))
            .with_field("empty", CelType::bytes_bounded(16)),
    );
    let env = CompileEnv::new(root_schema);

    // 500 x 1 KiB base64 payloads + 1-byte `tiny` (`[0x01]`), 1-byte `tiny2` (`[0x02]`), empty `""`.
    let b64_1kib = format!("{}AA==", "A".repeat(1364));
    let payloads: Vec<String> = (0..500).map(|_| format!(r#""{b64_1kib}""#)).collect();
    let doc = DynDoc::parse_str(&format!(
        r#"{{"payloads":[{}],"tiny":"AQ==","tiny2":"Ag==","empty":""}}"#,
        payloads.join(",")
    ))
    .unwrap();

    // 1. Direct `ScratchBytes` return: `self.payloads.map(p, self.tiny)`.
    let p_direct = CompiledProgram::compile("self.payloads.map(p, self.tiny)", &env).unwrap();
    let mut scratch = EvalScratch::new();
    let out_direct = p_direct
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    let EvalValue::List(items) = out_direct.value else {
        panic!("expected List, got {:?}", out_direct.value);
    };
    assert_eq!(items.len(), 500);
    for (idx, item) in items.iter().enumerate() {
        assert_eq!(*item, EvalValue::Bytes(vec![1]), "item {idx} mismatch");
    }
    assert!(
        scratch.bytes_buf_capacity() <= 8 * 1024,
        "comp_map scratch.bytes_buf grew to {} B (expected <= 8 KiB)",
        scratch.bytes_buf_capacity()
    );

    // 2. Compound list return with multiple `ScratchBytes` (including reversed/aliased order).
    let p_pair =
        CompiledProgram::compile("self.payloads.map(p, [self.tiny, self.tiny2])", &env).unwrap();
    let mut scratch2 = EvalScratch::new();
    let out_pair = p_pair
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch2)
        .unwrap();
    let EvalValue::List(pairs) = out_pair.value else {
        panic!("expected List of pairs");
    };
    assert_eq!(pairs.len(), 500);
    assert_eq!(
        pairs[499],
        EvalValue::List(vec![EvalValue::Bytes(vec![1]), EvalValue::Bytes(vec![2])])
    );
    assert!(
        scratch2.bytes_buf_capacity() <= 8 * 1024,
        "compound comp_map scratch.bytes_buf grew to {} B",
        scratch2.bytes_buf_capacity()
    );

    // 3. Empty byte string return: `self.payloads.map(p, self.empty)`.
    let p_empty = CompiledProgram::compile("self.payloads.map(p, self.empty)", &env).unwrap();
    let mut scratch3 = EvalScratch::new();
    let out_empty = p_empty
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch3)
        .unwrap();
    let EvalValue::List(empties) = out_empty.value else {
        panic!("expected List of empties");
    };
    assert_eq!(empties.len(), 500);
    assert_eq!(empties[0], EvalValue::Bytes(vec![]));
    assert!(
        scratch3.bytes_buf_capacity() <= 8 * 1024,
        "empty comp_map scratch.bytes_buf grew to {} B",
        scratch3.bytes_buf_capacity()
    );
}

#[test]
fn r6_fix1_ternary_erased_list_schema_propagates_to_add_and_eq_cost() {
    let item_schema = CelType::object(
        ObjectSchema::new()
            .with_field("id", CelType::Int)
            .with_field("val", CelType::string_bounded(16)),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("flag", CelType::Bool)
            .with_field(
                "mapList",
                CelType::list_map(item_schema.clone(), vec!["id".to_owned()], 64),
            )
            .with_field(
                "setList",
                CelType::list_with_type(item_schema, CelListType::Set, 16),
            ),
    );
    let env = CompileEnv::new(root_schema);

    let map_items: Vec<String> = (1..=64)
        .map(|i| format!(r#"{{"id":{i},"val":"v{i}"}}"#))
        .collect();
    let set_items: Vec<String> = (1..=16)
        .map(|i| format!(r#"{{"id":{i},"val":"s{i}"}}"#))
        .collect();
    let doc_true = DynDoc::parse_str(&format!(
        r#"{{"flag":true,"mapList":[{}],"setList":[{}]}}"#,
        map_items.join(","),
        set_items.join(",")
    ))
    .unwrap();
    let doc_false = DynDoc::parse_str(&format!(
        r#"{{"flag":false,"mapList":[{}],"setList":[{}]}}"#,
        map_items.join(","),
        set_items.join(",")
    ))
    .unwrap();

    let mut scratch = EvalScratch::new();
    for (expr, expect_true, expect_false) in [
        (
            "size((self.flag ? self.mapList : []) + [{'id': 0}]) == 65",
            true,
            false,
        ),
        (
            "size((self.flag ? self.setList : []) + [{'id': 0}]) == 17",
            true,
            false,
        ),
        (
            "((self.flag ? self.mapList : []) == [{'id': 0}]) == false",
            true,
            true,
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        for (doc, expected) in [(&doc_true, expect_true), (&doc_false, expect_false)] {
            let outcome = prog
                .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
                .unwrap();
            assert_eq!(outcome.value, EvalValue::Bool(expected), "expr={expr}");
            assert!(
                outcome.cost_used <= prog.estimated_cost().max,
                "ternary list cost runtime {} > static max {} for {expr}",
                outcome.cost_used,
                prog.estimated_cost().max
            );
        }
    }
}

#[test]
fn r6_fix2_elem_eq_cost_depth_cutoff_and_hidden_preserved_fields() {
    // 1. Singleton set of objects with 1 declared field + 100 hidden preserved fields.
    let bounded_item = CelType::object(
        ObjectSchema::new()
            .with_field("k", CelType::Int)
            .with_preserve_unknown_fields(true)
            .with_max_properties(256),
    );
    let unbounded_item = CelType::object(
        ObjectSchema::new()
            .with_field("k", CelType::Int)
            .with_preserve_unknown_fields(true),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "setA",
                CelType::list_with_type(bounded_item.clone(), CelListType::Set, 1),
            )
            .with_field(
                "setB",
                CelType::list_with_type(bounded_item, CelListType::Set, 1),
            )
            .with_field(
                "unboundedA",
                CelType::list_with_type(unbounded_item.clone(), CelListType::Set, 1),
            )
            .with_field(
                "unboundedB",
                CelType::list_with_type(unbounded_item, CelListType::Set, 1),
            ),
    );
    let env = CompileEnv::new(root_schema);

    let hidden_a: Vec<String> = (0..100).map(|i| format!(r#""ha{i}":{i}"#)).collect();
    let hidden_b: Vec<String> = (0..100).map(|i| format!(r#""hb{i}":{i}"#)).collect();
    let obj_a = format!(r#"{{"k":1,{}}}"#, hidden_a.join(","));
    let obj_b = format!(r#"{{"k":2,{}}}"#, hidden_b.join(","));
    let doc = DynDoc::parse_str(&format!(
        r#"{{"setA":[{obj_a}],"setB":[{obj_b}],"unboundedA":[{obj_a}],"unboundedB":[{obj_b}]}}"#
    ))
    .unwrap();

    let mut scratch = EvalScratch::new();
    for expr in ["self.setA != self.setB", "size(self.setA + self.setB) == 2"] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "hidden-fields set runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // Unbounded preserve-unknown-fields singleton set exceeds a 1M budget (3 MiB / 6 * 3 > 1M),
    // and under a generous static budget its static_max_cost >= actual_runtime_cost.
    let one_m_cfg = CompileConfig {
        static_cost_budget: 1_000_000,
        ..CompileConfig::default()
    };
    let err = CompiledProgram::compile_with_config(
        "self.unboundedA != self.unboundedB",
        &env,
        &one_m_cfg,
    )
    .unwrap_err();
    assert_eq!(err.kind(), CelErrorKind::CostBudgetExceeded);
    let generous_cfg = CompileConfig {
        static_cost_budget: 20_000_000,
        ..CompileConfig::default()
    };
    let prog_unb = CompiledProgram::compile_with_config(
        "self.unboundedA != self.unboundedB",
        &env,
        &generous_cfg,
    )
    .unwrap();
    let out_unb = prog_unb
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(out_unb.value, EvalValue::Bool(true));
    assert!(
        out_unb.cost_used <= prog_unb.estimated_cost().max,
        "unbounded hidden-fields set runtime {} > static max {}",
        out_unb.cost_used,
        prog_unb.estimated_cost().max
    );

    // 2. Recursion depth > 16 in `elem_eq_cost` returns sound conservative `u64::MAX` (dominating
    //    O(n^2) nested set equality for 2,000-integer sets exceeding 3 MiB runtime cost!).
    let mut deep_ty = CelType::list_with_type(CelType::Int, CelListType::Set, 2_000);
    for _ in 0..17 {
        deep_ty = CelType::object(ObjectSchema::new().with_field("n", deep_ty));
    }
    let deep_env = CompileEnv::new(CelType::object(
        ObjectSchema::new()
            .with_field("a", deep_ty.clone())
            .with_field("b", deep_ty),
    ));
    let deep_err = CompiledProgram::compile("self.a == self.b", &deep_env).unwrap_err();
    assert_eq!(
        deep_err.kind(),
        CelErrorKind::CostBudgetExceeded,
        "depth > 16 cutoff must conservatively reject under default 1M budget"
    );
    let deep_cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        runtime_cost_budget: 20_000_000,
        ..CompileConfig::default()
    };
    let deep_prog =
        CompiledProgram::compile_with_config("self.a == self.b", &deep_env, &deep_cfg).unwrap();
    assert_eq!(deep_prog.estimated_cost().max, u64::MAX);

    let set_2k: Vec<String> = (0..2_000).map(|i| i.to_string()).collect();
    let mut nested_json = format!("[{}]", set_2k.join(","));
    for _ in 0..17 {
        nested_json = format!(r#"{{"n":{nested_json}}}"#);
    }
    let deep_doc =
        DynDoc::parse_str(&format!(r#"{{"a":{nested_json},"b":{nested_json}}}"#)).unwrap();
    let deep_out = deep_prog
        .eval_with_context(&EvalContext::new(deep_doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(deep_out.value, EvalValue::Bool(true));
    assert!(
        deep_out.cost_used > 3 * 1024 * 1024,
        "expected depth-17 2000-int set equality runtime cost {} > 3 MiB",
        deep_out.cost_used
    );
    assert!(
        deep_out.cost_used <= deep_prog.estimated_cost().max,
        "depth-17 runtime {} > static max {}",
        deep_out.cost_used,
        deep_prog.estimated_cost().max
    );
}

#[test]
fn r6_fix3_embedded_metadata_size_anchored_findall_and_dynamic_64_group_regex() {
    let mut scratch = EvalScratch::new();

    // (a) Embedded-resource `size(self.metadata)` with namespace, labels, annotations, etc.
    let emb_schema = CelType::object(
        ObjectSchema::new()
            .with_embedded_resource(true)
            .with_preserve_unknown_fields(true),
    );
    let emb_env = CompileEnv::new(emb_schema);
    let emb_doc = DynDoc::parse_str(
        r#"{
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "app-cfg",
                "namespace": "prod",
                "uid": "1234-5678",
                "resourceVersion": "42",
                "labels": { "app": "demo", "tier": "backend" },
                "annotations": { "owner": "platform" }
            }
        }"#,
    )
    .unwrap();
    for expr in ["size(self.metadata) == 1", "self.metadata.size() == 1"] {
        let prog = CompiledProgram::compile(expr, &emb_env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(emb_doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "embedded metadata size runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // (b) Anchored `findAll` offset-1 rejection entry charge (`'a'.findAll('^a')`).
    let str_env = CompileEnv::new(CelType::object(
        ObjectSchema::new()
            .with_field("s", CelType::string_bounded(4))
            .with_field("pat", CelType::string_bounded(512)),
    ));
    let pat_64 = "(a?)".repeat(64);
    let str_doc = DynDoc::parse_str(&format!(r#"{{"s":"a","pat":"{pat_64}"}}"#)).unwrap();
    for expr in [
        "size('a'.findAll('^a')) == 1",
        "size(self.s.findAll('^a')) == 1",
        "size('a'.findAll('^')) == 1",
        "size(regex.extractAll('a', '^(a)')) == 1",
    ] {
        let prog = CompiledProgram::compile(expr, &str_env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(str_doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "anchored findAll runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // (c) Dynamic 64-group `(a?)(a?)...` capture search: static bound accounts for up to
    // `MAX_REGEX_STATES` splits & states so runtime never exceeds static max cost.
    let dyn_re_cfg = CompileConfig {
        static_cost_budget: 50_000_000,
        ..CompileConfig::default()
    };
    for expr in [
        "self.s.find(self.pat) == 'a'",
        "size(self.s.findAll(self.pat)) == 2",
        "regex.extract(self.s, self.pat).value() == 'a'",
    ] {
        let prog = CompiledProgram::compile_with_config(expr, &str_env, &dyn_re_cfg).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(str_doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "dynamic 64-group regex runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r6_fix4_reversed_scratch_bytes_normalizes_empty_and_packs_without_holes() {
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "blobs",
                CelType::list_bounded(CelType::bytes_bounded(2048), 16),
            )
            .with_field("outer", CelType::list_bounded(CelType::Int, 256)),
    );
    let env = CompileEnv::new(root_schema);

    let b64_1kib = format!("{}AA==", "A".repeat(1364));
    let outer_items: Vec<String> = (0..200).map(|i| i.to_string()).collect();

    // 1. Exact Astra counterexample across multiple blob layouts (including empty past max_end
    //    and non-monotonic reversed order separated by a 1 KiB dead hole).
    let p_exists = CompiledProgram::compile(
        "self.blobs.reverse().filter(b, size(b) <= 1).exists(b, b == b'')",
        &env,
    )
    .unwrap();
    let p_filtered =
        CompiledProgram::compile("self.blobs.reverse().filter(b, size(b) <= 1)", &env).unwrap();

    for (label, blobs_json, expected_filtered) in [
        (
            "nonmonotonic_hole",
            format!(r#"["AQ==","{b64_1kib}","Ag==",""]"#),
            vec![
                EvalValue::Bytes(vec![]),
                EvalValue::Bytes(vec![2]),
                EvalValue::Bytes(vec![1]),
            ],
        ),
        (
            "empty_past_max_end",
            format!(r#"["AQ==","Ag==","{b64_1kib}",""]"#),
            vec![
                EvalValue::Bytes(vec![]),
                EvalValue::Bytes(vec![2]),
                EvalValue::Bytes(vec![1]),
            ],
        ),
        (
            "only_empty_survives",
            format!(r#"["{b64_1kib}",""]"#),
            vec![EvalValue::Bytes(vec![])],
        ),
    ] {
        let doc = DynDoc::parse_str(&format!(
            r#"{{"blobs":{blobs_json},"outer":[{}]}}"#,
            outer_items.join(",")
        ))
        .unwrap();
        let mut scratch = EvalScratch::new();
        assert!(
            p_exists
                .eval_bool_with_scratch(doc.root_ref(), None, &mut scratch)
                .unwrap(),
            "expected exists(b, b == b'') == true for {label}"
        );
        let out = p_filtered
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(out.value, EvalValue::List(expected_filtered), "{label}");
    }

    // 2. Repeated non-monotonic reversed filter inside a 200-item `map` MUST pack without
    //    retaining the 1 KiB interior hole per iteration (200 * 2 B = 400 B, NOT 200 KiB!).
    let doc_hole = DynDoc::parse_str(&format!(
        r#"{{"blobs":["AQ==","{b64_1kib}","Ag==",""],"outer":[{}]}}"#,
        outer_items.join(",")
    ))
    .unwrap();
    let p_nested = CompiledProgram::compile(
        "self.outer.map(x, self.blobs.reverse().filter(b, size(b) <= 1))",
        &env,
    )
    .unwrap();
    let mut scratch = EvalScratch::new();
    let out = p_nested
        .eval_with_context(&EvalContext::new(doc_hole.root_ref(), None), &mut scratch)
        .unwrap();
    let EvalValue::List(rows) = out.value else {
        panic!("expected List");
    };
    assert_eq!(rows.len(), 200);
    assert_eq!(
        rows[199],
        EvalValue::List(vec![
            EvalValue::Bytes(vec![]),
            EvalValue::Bytes(vec![2]),
            EvalValue::Bytes(vec![1]),
        ])
    );
    assert!(
        scratch.bytes_buf_capacity() <= 8 * 1024,
        "non-monotonic reversed filter leaked interior holes: bytes_buf_capacity = {} B",
        scratch.bytes_buf_capacity()
    );
}

#[test]
fn r7_fix1_all_reachable_branch_types_in_eq_and_add() {
    // R5.1a: `(self.flag ? self.set : self.obj) == self.obj` must NOT let the singleton `set`
    // branch hide or override the `obj` branch's nested list comparison cost!
    let obj_schema = CelType::object(
        ObjectSchema::new().with_field("items", CelType::list_bounded(CelType::Int, 128)),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("flag", CelType::Bool)
            .with_field(
                "set",
                CelType::list_with_type(CelType::Int, CelListType::Set, 1),
            )
            .with_field("obj", obj_schema),
    );
    let env = CompileEnv::new(root_schema);

    let items: Vec<String> = (0..128).map(|i| i.to_string()).collect();
    let obj_json = format!(r#"{{"items":[{}]}}"#, items.join(","));
    let doc_true =
        DynDoc::parse_str(&format!(r#"{{"flag":true,"set":[1],"obj":{obj_json}}}"#)).unwrap();
    let doc_false =
        DynDoc::parse_str(&format!(r#"{{"flag":false,"set":[1],"obj":{obj_json}}}"#)).unwrap();

    let mut scratch = EvalScratch::new();
    for (expr, expect_true, expect_false) in [
        ("(self.flag ? self.set : self.obj) == self.obj", false, true),
        ("(self.flag ? self.set : self.obj) != self.obj", true, false),
        ("self.obj == (self.flag ? self.set : self.obj)", false, true),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        for (label, doc, expected) in [
            ("flag=true", &doc_true, expect_true),
            ("flag=false", &doc_false, expect_false),
        ] {
            let outcome = prog
                .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
                .unwrap();
            assert_eq!(
                outcome.value,
                EvalValue::Bool(expected),
                "expr={expr} ({label})"
            );
            assert!(
                outcome.cost_used <= prog.estimated_cost().max,
                "R5.1a runtime {} > static max {} for {expr} ({label})",
                outcome.cost_used,
                prog.estimated_cost().max
            );
        }
    }
}

#[test]
fn r7_fix2_optional_wrapper_propagation_and_opaque_dyn_soundness() {
    // R5.1b: `optional.of`, `optional.ofNonZeroValue`, `.value()`, `.or()`, `.orValue()` must
    // propagate inner schemas/types, and truly opaque `Dyn` must fail closed (never cost 1).
    let item_schema = CelType::object(
        ObjectSchema::new()
            .with_field("id", CelType::Int)
            .with_field("name", CelType::string_bounded(16)),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("flag", CelType::Bool)
            .with_field(
                "set",
                CelType::list_with_type(CelType::Int, CelListType::Set, 32),
            )
            .with_field(
                "mapList",
                CelType::list_map(item_schema, vec!["id".to_owned()], 32),
            ),
    );
    let env = CompileEnv::new(root_schema);

    let set_elems: Vec<String> = (0..32).map(|i| i.to_string()).collect();
    let map_elems: Vec<String> = (0..32)
        .map(|i| format!(r#"{{"id":{i},"name":"n{i}"}}"#))
        .collect();
    let doc_true = DynDoc::parse_str(&format!(
        r#"{{"flag":true,"set":[{}],"mapList":[{}]}}"#,
        set_elems.join(","),
        map_elems.join(",")
    ))
    .unwrap();
    let doc_false = DynDoc::parse_str(&format!(
        r#"{{"flag":false,"set":[{}],"mapList":[{}]}}"#,
        set_elems.join(","),
        map_elems.join(",")
    ))
    .unwrap();

    let mut scratch = EvalScratch::new();
    for expr in [
        "optional.of(self.flag ? self.set : []).value() == optional.of(self.flag ? self.set : []).value()",
        "optional.ofNonZeroValue(self.flag ? self.set : []).orValue([]) == optional.of(self.flag ? self.set : []).value()",
        "optional.none().or(optional.of(self.flag ? self.set : [])).value() == optional.of(self.flag ? self.set : []).value()",
        "optional.of(self.flag ? self.set : []) == optional.of(self.flag ? self.set : [])",
        "size(optional.of(self.flag ? self.mapList : []).value() + [{'id': 99, 'name': 'x'}]) >= 1",
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        for (label, doc) in [("flag=true", &doc_true), ("flag=false", &doc_false)] {
            let outcome = prog
                .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
                .unwrap();
            assert_eq!(
                outcome.value,
                EvalValue::Bool(true),
                "expr={expr} ({label})"
            );
            assert!(
                outcome.cost_used <= prog.estimated_cost().max,
                "R5.1b runtime {} > static max {} for {expr} ({label})",
                outcome.cost_used,
                prog.estimated_cost().max
            );
        }
    }

    // Truly opaque `Dyn` wrapper (`[self.set, 1][0]` / `[self.mapList, 1][0]`) MUST fail closed
    // under the default 1M budget and conservatively dominate runtime cost under `u64::MAX`.
    let unbounded_cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    for expr in [
        "[self.set, 1][0] == [self.set, 1][0]",
        "size([self.mapList, 1][0] + [{'id': 99, 'name': 'x'}]) == 33",
    ] {
        let err = CompiledProgram::compile(expr, &env).unwrap_err();
        assert_eq!(
            err.kind(),
            CelErrorKind::CostBudgetExceeded,
            "opaque Dyn must not silently get cost 1 for {expr}"
        );
        let prog = CompiledProgram::compile_with_config(expr, &env, &unbounded_cfg).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc_true.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "opaque Dyn runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r7_fix4_optional_declared_fields_do_not_reduce_additional_properties_budget() {
    // R5.2b: `maxProperties = 1` with 1 optional declared integer field and list-valued
    // `additionalProperties`: an instance can omit the optional integer and fill the single
    // property slot with a list-valued additional property!
    let obj_schema = CelType::object(
        ObjectSchema::new()
            .with_field("optInt", CelType::Int)
            .with_additional_properties(CelType::list_bounded(CelType::Int, 128))
            .with_max_properties(1),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("a", obj_schema.clone())
            .with_field("b", obj_schema),
    );
    let env = CompileEnv::new(root_schema);

    let nums: Vec<String> = (0..128).map(|i| i.to_string()).collect();
    let entry = format!(r#"{{"extra":[{}]}}"#, nums.join(","));
    let doc = DynDoc::parse_str(&format!(r#"{{"a":{entry},"b":{entry}}}"#)).unwrap();

    let mut scratch = EvalScratch::new();
    for (expr, expected) in [("self.a == self.b", true), ("self.a != self.b", false)] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(expected), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R5.2b runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

// =========================================================================
// Astra 6.2 R7 -> R8 Final 6 Surgical Static-Cost Soundness Regression Tests
// =========================================================================

#[test]
fn r8_fix1_optional_depth_mismatch_equality_soundness_and_short_circuit() {
    let root_schema = CelType::object(ObjectSchema::new().with_field(
        "set",
        CelType::list_with_type(CelType::Int, CelListType::Set, 64),
    ));
    let env = CompileEnv::new(root_schema);

    let nums: Vec<String> = (0..64).map(|i| i.to_string()).collect();
    let doc = DynDoc::parse_str(&format!(r#"{{"set":[{}]}}"#, nums.join(","))).unwrap();

    let mut scratch = EvalScratch::new();
    for (expr, expected) in [
        ("self.set == optional.of(self.set)", false),
        ("optional.of(self.set) == self.set", false),
        ("self.set != optional.of(self.set)", true),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        // Static bound itself charges the non-optional special-list materialization (`>= 65`).
        assert!(
            prog.estimated_cost().max >= 65,
            "expected static max >= 65 for {expr}, got {}",
            prog.estimated_cost().max
        );
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(expected), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R8 fix1 runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
        // Runtime short-circuit avoids materializing `DocRef` on Optional vs non-Optional mismatch.
        assert!(
            outcome.cost_used <= 16,
            "expected O(1) short-circuit runtime cost for {expr}, got {}",
            outcome.cost_used
        );
    }
}

#[test]
fn r8_fix2_map_map_equality_charges_both_doc_map_scans() {
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "m1",
                CelType::map_bounded(CelType::string(), CelType::Int, 1),
            )
            .with_field(
                "m128",
                CelType::map_bounded(CelType::string(), CelType::Int, 128),
            ),
    );
    let env = CompileEnv::new(root_schema);

    let big_entries: Vec<String> = (0..128).map(|i| format!(r#""k{i}":{i}"#)).collect();
    let doc = DynDoc::parse_str(&format!(
        r#"{{"m1":{{"k0":0}},"m128":{{{}}}}}"#,
        big_entries.join(",")
    ))
    .unwrap();

    let mut scratch = EvalScratch::new();
    for (expr, expected) in [
        ("self.m1 == self.m128", false),
        ("self.m128 == self.m1", false),
        ("self.m1 != self.m128", true),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(expected), "expr={expr}");
        assert!(
            outcome.cost_used >= 129,
            "expected both doc maps to be scanned (>= 129) for {expr}, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R8 fix2 runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r8_fix3_string_and_bytes_add_includes_binary_dispatch_plus_traversal() {
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("flag", CelType::Bool)
            .with_field("s1", CelType::string_bounded(5))
            .with_field("s2", CelType::string_bounded(5))
            .with_field("b1", CelType::bytes_bounded(5))
            .with_field("b2", CelType::bytes_bounded(5)),
    );
    let env = CompileEnv::new(root_schema);

    // "hello" = "aGVsbG8=", "world" = "d29ybGQ=" (5 raw bytes each).
    let doc = DynDoc::parse_str(
        r#"{"flag":true,"s1":"hello","s2":"world","b1":"aGVsbG8=","b2":"d29ybGQ="}"#,
    )
    .unwrap();

    let mut scratch = EvalScratch::new();
    for (expr, expected) in [
        (
            "'hello' + 'world'",
            EvalValue::String("helloworld".to_owned()),
        ),
        (
            "b'hello' + b'world'",
            EvalValue::Bytes(b"helloworld".to_vec()),
        ),
        (
            "self.s1 + self.s2",
            EvalValue::String("helloworld".to_owned()),
        ),
        (
            "self.b1 + self.b2",
            EvalValue::Bytes(b"helloworld".to_vec()),
        ),
        (
            "(self.flag ? 'hello' : 1) + (self.flag ? 'world' : 2)",
            EvalValue::String("helloworld".to_owned()),
        ),
        (
            "(self.flag ? b'hello' : 1) + (self.flag ? b'world' : 2)",
            EvalValue::Bytes(b"helloworld".to_vec()),
        ),
        (
            "optional.of(self.flag ? 'hello' : 1).value() + optional.of(self.flag ? 'world' : 2).value()",
            EvalValue::String("helloworld".to_owned()),
        ),
        (
            "optional.of(self.flag ? b'hello' : 1).value() + optional.of(self.flag ? b'world' : 2).value()",
            EvalValue::Bytes(b"helloworld".to_vec()),
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, expected, "expr={expr}");
        assert!(
            outcome.cost_used >= 2,
            "expected dispatch + traversal >= 2 for {expr}, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R8 fix3 runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r8_fix4_no_unsound_finite_dyn_magic_constants() {
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field(
                "bigSet",
                CelType::list_with_type(CelType::Int, CelListType::Set, 1_000),
            )
            .with_field(
                "emptySet",
                CelType::list_with_type(CelType::Int, CelListType::Set, 0),
            )
            .with_field("dynArr", CelType::Dyn),
    );
    let env = CompileEnv::new(root_schema);

    let set_1k: Vec<String> = (0..1_000).map(|i| i.to_string()).collect();
    let big_dyn_arr = vec!["0"; 120_000].join(",");
    let doc = DynDoc::parse_str(&format!(
        r#"{{"bigSet":[{}],"emptySet":[],"dynArr":[{big_dyn_arr}]}}"#,
        set_1k.join(",")
    ))
    .unwrap();

    let unbounded_cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        runtime_cost_budget: 5_000_000,
        ..CompileConfig::default()
    };
    let mut scratch = EvalScratch::new();

    // (a) Atomic list containing a `Dyn` element holding a 1,000-element set (>1M comparisons).
    let expr_a = "[self.bigSet, 1] == [self.bigSet, 1]";
    let err_a = CompiledProgram::compile(expr_a, &env).unwrap_err();
    assert_eq!(
        err_a.kind(),
        CelErrorKind::CostBudgetExceeded,
        "Dyn element in atomic list must not be capped at 300k"
    );
    let prog_a = CompiledProgram::compile_with_config(expr_a, &env, &unbounded_cfg).unwrap();
    assert_eq!(prog_a.estimated_cost().max, u64::MAX);
    let out_a = prog_a
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(out_a.value, EvalValue::Bool(true));
    assert!(
        out_a.cost_used > 1_000_000,
        "expected >1M runtime cost for 1000-elem set inside Dyn atomic list, got {}",
        out_a.cost_used
    );
    assert!(
        out_a.cost_used <= prog_a.estimated_cost().max,
        "R8 fix4a runtime {} > static max {}",
        out_a.cost_used,
        prog_a.estimated_cost().max
    );

    // (b) Typed empty set compared to a 120k-element opaque `Dyn` array (>100k materialization).
    for expr_b in [
        "self.emptySet == self.dynArr",
        "self.dynArr == self.emptySet",
    ] {
        let err_b = CompiledProgram::compile(expr_b, &env).unwrap_err();
        assert_eq!(
            err_b.kind(),
            CelErrorKind::CostBudgetExceeded,
            "typed empty set vs opaque Dyn must not be capped at 100k for {expr_b}"
        );
        let prog_b = CompiledProgram::compile_with_config(expr_b, &env, &unbounded_cfg).unwrap();
        assert_eq!(prog_b.estimated_cost().max, u64::MAX);
        let out_b = prog_b
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(out_b.value, EvalValue::Bool(false), "expr={expr_b}");
        assert!(
            out_b.cost_used > 100_000,
            "expected >100k runtime cost for 120k-elem Dyn array, got {}",
            out_b.cost_used
        );
        assert!(
            out_b.cost_used <= prog_b.estimated_cost().max,
            "R8 fix4b runtime {} > static max {} for {expr_b}",
            out_b.cost_used,
            prog_b.estimated_cost().max
        );
    }
}

#[test]
fn r8_fix5_shadowed_optional_variable_uses_receiver_method_costing() {
    let mut scratch = EvalScratch::new();
    let long_str = format!("{}x", "a".repeat(1_000));
    let doc = DynDoc::parse_str(&format!(r#"{{"s":"{long_str}"}}"#)).unwrap();

    // 1. Comprehension iteration variable shadowing `optional`.
    let expr_comp = format!("['{long_str}'].exists(optional, optional.contains('x'))");
    let prog_comp = CompiledProgram::compile(&expr_comp, &CompileEnv::default()).unwrap();
    let out_comp = prog_comp
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(out_comp.value, EvalValue::Bool(true));
    assert!(
        out_comp.cost_used >= 100,
        "expected string traversal cost >= 100, got {}",
        out_comp.cost_used
    );
    assert!(
        out_comp.cost_used <= prog_comp.estimated_cost().max,
        "R8 fix5 comprehension shadow runtime {} > static max {}",
        out_comp.cost_used,
        prog_comp.estimated_cost().max
    );

    // 2. Environment variable shadowing `optional` (including `CelType::String` bound).
    let env_shadow = CompileEnv::new(CelType::object(ObjectSchema::new()))
        .with_var("optional", CelType::string_bounded(2_048));
    let prog_env = CompiledProgram::compile("optional.contains('x')", &env_shadow).unwrap();
    let opt_doc = DynDoc::parse_str(&format!(r#""{long_str}""#)).unwrap();
    let extra = [ExtraVar {
        name: "optional",
        value: opt_doc.root_ref(),
        schema: None,
    }];
    let out_env = prog_env
        .eval_with_context(
            &EvalContext::new(doc.root_ref(), None).with_extra_vars(&extra),
            &mut scratch,
        )
        .unwrap();
    assert_eq!(out_env.value, EvalValue::Bool(true));
    assert!(
        out_env.cost_used <= prog_env.estimated_cost().max,
        "R8 fix5 env shadow runtime {} > static max {}",
        out_env.cost_used,
        prog_env.estimated_cost().max
    );
}

#[test]
fn r8_fix6_additional_properties_sound_full_byte_bound_without_convex_dilution() {
    let open_obj = CelType::object(ObjectSchema::new().with_additional_properties(
        CelType::list_with_type(CelType::Int, CelListType::Set, UNBOUNDED),
    ));
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("a", open_obj.clone())
            .with_field("b", open_obj),
    );
    let env = CompileEnv::new(root_schema);

    // Unbounded set `additionalProperties` must fail closed under default 1M budget.
    let err = CompiledProgram::compile("self.a == self.b", &env).unwrap_err();
    assert_eq!(err.kind(), CelErrorKind::CostBudgetExceeded);

    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        runtime_cost_budget: 50_000_000,
        ..CompileConfig::default()
    };
    let prog = CompiledProgram::compile_with_config("self.a == self.b", &env, &cfg).unwrap();

    // Single property consuming a 5,000-element integer set (>25M comparisons!).
    let nums: Vec<String> = (0..5_000).map(|i| i.to_string()).collect();
    let obj_json = format!(r#"{{"s":[{}]}}"#, nums.join(","));
    let doc = DynDoc::parse_str(&format!(r#"{{"a":{obj_json},"b":{obj_json}}}"#)).unwrap();

    let mut scratch = EvalScratch::new();
    let outcome = prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(outcome.value, EvalValue::Bool(true));
    assert!(
        outcome.cost_used > 25_000_000,
        "expected >25M runtime cost for 5,000-element set additionalProperty, got {}",
        outcome.cost_used
    );
    assert!(
        outcome.cost_used <= prog.estimated_cost().max,
        "R8 fix6 runtime {} > static max {}",
        outcome.cost_used,
        prog.estimated_cost().max
    );
}

// =========================================================================
// Astra 6.2 R8 -> R9 Final 3 Static-Cost Soundness Regression Tests
// =========================================================================

#[test]
fn r9_fix1_scalar_map_key_enforcement_and_map_key_eq_cost() {
    let mut scratch = EvalScratch::new();

    // 1. Runtime map construction rejects non-scalar keys (`List`, `Object`, `Double`, `Null`,
    //    `Bytes`, `Optional`) with `CelErrorKind::TypeError`.
    let dyn_env = CompileEnv::default();
    let prog_self_key = CompiledProgram::compile("{self: 0} == {self: 0}", &dyn_env).unwrap();

    for (label, json) in [
        ("list_key", "[1, 2, 3, 4]"),
        ("object_key", r#"{"a": 1}"#),
        ("double_key", "1.5"),
        ("null_key", "null"),
    ] {
        let doc = DynDoc::parse_str(json).unwrap();
        let err = prog_self_key
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_err();
        assert_eq!(
            err.kind(),
            CelErrorKind::TypeError,
            "expected TypeError for non-scalar map key ({label}), got {err:?}"
        );
    }

    // Bytes and Optional passed via Dyn also fail at map construction with TypeError.
    let bytes_obj = CelType::object(
        ObjectSchema::new()
            .with_field("flag", CelType::Bool)
            .with_field("raw", CelType::bytes_bounded(16)),
    );
    let bytes_env = CompileEnv::new(bytes_obj);
    let bytes_doc = DynDoc::parse_str(r#"{"flag":true,"raw":"aGVsbG8="}"#).unwrap();
    for expr in [
        "{(self.flag ? self.raw : 'k'): 0} == {(self.flag ? self.raw : 'k'): 0}",
        "{(self.flag ? optional.of('k') : 'k'): 0} == {(self.flag ? optional.of('k') : 'k'): 0}",
    ] {
        let prog = CompiledProgram::compile(expr, &bytes_env).unwrap();
        let err = prog
            .eval_with_context(&EvalContext::new(bytes_doc.root_ref(), None), &mut scratch)
            .unwrap_err();
        assert_eq!(
            err.kind(),
            CelErrorKind::TypeError,
            "expected TypeError for non-scalar key in {expr}, got {err:?}"
        );
    }

    // Valid scalar keys (`Int`, `Bool`, `String`) via `self: Dyn` succeed and satisfy estimate >= actual.
    for json in ["42", "true", r#""valid-key""#] {
        let doc = DynDoc::parse_str(json).unwrap();
        let out = prog_self_key
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(out.value, EvalValue::Bool(true), "json={json}");
        assert!(
            out.cost_used <= prog_self_key.estimated_cost().max,
            "scalar Dyn map key runtime {} > static max {} for {json}",
            out.cost_used,
            prog_self_key.estimated_cost().max
        );
    }

    // 2. Materialized map equality with long `String` and `Dyn`-holding-`String` keys charges
    //    `key_eq_cost` so static estimate always dominates runtime cost.
    let map_env = CompileEnv::new(CelType::object(
        ObjectSchema::new()
            .with_field("longStrKey", CelType::string_bounded(2_000))
            .with_field("dynStrKey", CelType::Dyn),
    ));
    let long_key = "k".repeat(2_000);
    let dyn_key = "d".repeat(5_000);
    let map_doc = DynDoc::parse_str(&format!(
        r#"{{"longStrKey":"{long_key}","dynStrKey":"{dyn_key}"}}"#
    ))
    .unwrap();

    for (expr, min_expected_static) in [
        ("{self.longStrKey: 0} == {self.longStrKey: 0}", 800u64),
        ("{self.dynStrKey: 0} == {self.dynStrKey: 0}", 300_000u64),
    ] {
        let prog = CompiledProgram::compile(expr, &map_env).unwrap();
        assert!(
            prog.estimated_cost().max >= min_expected_static,
            "expected static max >= {min_expected_static} for {expr}, got {}",
            prog.estimated_cost().max
        );
        let outcome = prog
            .eval_with_context(&EvalContext::new(map_doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "expr={expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R9 fix1 runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r9_fix2_multibyte_utf8_string_literal_and_schema_bounded_cost_alignment() {
    let mut scratch = EvalScratch::new();

    // 1. Multi-byte UTF-8 string literals: `'ééééé'` is 5 scalars = 10 UTF-8 bytes,
    //    so `'ééééé' + 'ééééé'` is 20 UTF-8 bytes (runtime charges 1 + 2 = 3).
    let lit_env = CompileEnv::default();
    let empty_doc = DynDoc::empty_object();
    let p_lit = CompiledProgram::compile("'ééééé' + 'ééééé'", &lit_env).unwrap();
    let out_lit = p_lit
        .eval_with_context(&EvalContext::new(empty_doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(out_lit.value, EvalValue::String("éééééééééé".to_owned()));
    assert!(
        out_lit.cost_used >= 3,
        "expected runtime cost >= 3 for 20-byte concat, got {}",
        out_lit.cost_used
    );
    assert!(
        out_lit.cost_used <= p_lit.estimated_cost().max,
        "R9 fix2 literal concat runtime {} > static max {}",
        out_lit.cost_used,
        p_lit.estimated_cost().max
    );

    // 2. Schema-bounded `maxLength: 5` (Unicode scalars) with 2-byte and 4-byte UTF-8 chars:
    //    5 scalars can occupy up to 20 UTF-8 bytes (`self.s + self.s` = 40 UTF-8 bytes!).
    let schema_env = CompileEnv::new(CelType::object(
        ObjectSchema::new().with_field("s", CelType::string_bounded(5)),
    ));
    let doc_2b = DynDoc::parse_str(r#"{"s":"ééééé"}"#).unwrap();
    let doc_4b = DynDoc::parse_str(r#"{"s":"😀😀😀😀😀"}"#).unwrap();

    for (expr, check_2b, check_4b) in [
        (
            "self.s + self.s",
            Some("éééééééééé"),
            Some("😀😀😀😀😀😀😀😀😀😀"),
        ),
        ("self.s.contains('é')", None, None),
        ("self.s.startsWith('😀😀😀😀😀')", None, None),
        ("self.s.endsWith('ééééé')", None, None),
        ("self.s.matches('.*')", None, None),
        ("self.s.find('é')", None, None),
        ("self.s.findAll('😀')", None, None),
        ("self.s.split('é')", None, None),
        ("self.s.replace('é', '😀')", None, None),
        ("self.s.substring(0, 5)", Some("ééééé"), Some("😀😀😀😀😀")),
    ] {
        let prog = CompiledProgram::compile(expr, &schema_env).unwrap();
        for (label, doc, expected_str) in
            [("2-byte", &doc_2b, check_2b), ("4-byte", &doc_4b, check_4b)]
        {
            let outcome = prog
                .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
                .unwrap();
            if let Some(exp) = expected_str {
                assert_eq!(
                    outcome.value,
                    EvalValue::String(exp.to_owned()),
                    "{expr} ({label})"
                );
            }
            assert!(
                outcome.cost_used <= prog.estimated_cost().max,
                "R9 fix2 schema maxLength=5 runtime {} > static max {} for {expr} ({label})",
                outcome.cost_used,
                prog.estimated_cost().max
            );
        }
    }
}

#[test]
fn r9_fix3_int_or_string_and_dyn_worst_case_size_use_max_bytes() {
    let mut scratch = EvalScratch::new();

    // 1. `self: IntOrString` holding a 100-byte ASCII string in `self + ''`.
    let ios_env = CompileEnv::new(CelType::IntOrString);
    let prog_ios = CompiledProgram::compile("self + ''", &ios_env).unwrap();
    let s100 = "a".repeat(100);
    let doc_ios = DynDoc::parse_str(&format!(r#""{s100}""#)).unwrap();
    let out_ios = prog_ios
        .eval_with_context(&EvalContext::new(doc_ios.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(out_ios.value, EvalValue::String(s100));
    assert!(
        out_ios.cost_used >= 12,
        "expected IntOrString 100B concat runtime cost >= 12, got {}",
        out_ios.cost_used
    );
    assert!(
        out_ios.cost_used <= prog_ios.estimated_cost().max,
        "R9 fix3 IntOrString runtime {} > static max {}",
        out_ios.cost_used,
        prog_ios.estimated_cost().max
    );

    // 2. `self: Dyn` holding a 120,000-byte ASCII string in `self + ''` (> old 100_000 cap!).
    let dyn_env = CompileEnv::new(CelType::Dyn);
    let prog_dyn = CompiledProgram::compile("self + ''", &dyn_env).unwrap();
    let s120k = "b".repeat(120_000);
    let doc_dyn = DynDoc::parse_str(&format!(r#""{s120k}""#)).unwrap();
    let out_dyn = prog_dyn
        .eval_with_context(&EvalContext::new(doc_dyn.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(out_dyn.value, EvalValue::String(s120k));
    assert!(
        out_dyn.cost_used >= 12_000,
        "expected Dyn 120kB concat runtime cost >= 12_000, got {}",
        out_dyn.cost_used
    );
    assert!(
        out_dyn.cost_used <= prog_dyn.estimated_cost().max,
        "R9 fix3 Dyn 120kB runtime {} > static max {}",
        out_dyn.cost_used,
        prog_dyn.estimated_cost().max
    );
}

// =========================================================================
// Astra 6.2 R9 -> R10 Computed Size Propagation Regression Tests
// =========================================================================

#[test]
fn r10_computed_string_size_preserved_through_containers_optionals_and_comprehensions() {
    let mut scratch = EvalScratch::new();
    // Schema-valid string of 450,000 four-byte UTF-8 scalars = 1,800,000 bytes (fits in 3 MiB),
    // so `self + self` produces a 3,600,000-byte computed string (> MAX_K8S_OBJECT_BYTES = 3,145,728).
    let env = CompileEnv::new(CelType::string_bounded(450_000));
    let payload = "😀".repeat(450_000);
    assert_eq!(payload.len(), 1_800_000);
    let doc = DynDoc::parse_str(&format!(r#""{payload}""#)).unwrap();

    // Every expression below must compile under the default 1M budget, charge >= 360,000
    // on the 3.6M-byte string in `startsWith`, and strictly satisfy `cost_used <= estimated_cost().max`.
    let default_budget_cases = [
        ("list_index", "''.startsWith([self + self][0])", false),
        ("map_index", "''.startsWith({0: self + self}[0])", false),
        ("map_select", "''.startsWith({'a': self + self}.a)", false),
        (
            "optional_value",
            "''.startsWith(optional.of(self + self).value())",
            false,
        ),
        (
            "optional_list_index",
            "''.startsWith(optional.of([self + self]).value()[0])",
            false,
        ),
        (
            "optional_chain_index",
            "''.startsWith(optional.of([self + self])[0].value())",
            false,
        ),
        (
            "list_add_empty",
            "''.startsWith(([self + self] + [])[0])",
            false,
        ),
        (
            "list_add_nonempty",
            "''.startsWith((['x'] + [self + self])[1])",
            false,
        ),
        (
            "ternary_list_index",
            "''.startsWith((true ? [self + self] : [])[0])",
            false,
        ),
        (
            "nested_list_index",
            "''.startsWith([[self + self]][0][0])",
            false,
        ),
        (
            "nested_list_flatten",
            "''.startsWith([[self + self]].flatten()[0])",
            false,
        ),
        (
            "list_reverse_index",
            "''.startsWith([self + self].reverse()[0])",
            false,
        ),
        ("list_min", "''.startsWith([self + self].min())", false),
        (
            "string_bytes_roundtrip",
            "''.startsWith(string(bytes(self + self)))",
            false,
        ),
        ("list_join", "''.startsWith([self, self].join(''))", false),
        (
            "string_format",
            "''.startsWith('%s%s'.format([self, self]))",
            false,
        ),
        (
            "list_exists_iter_var",
            "[self + self].exists(x, ''.startsWith(x))",
            false,
        ),
        (
            "map_exists_key_var",
            "{self + self: 0}.exists(k, ''.startsWith(k))",
            false,
        ),
        (
            "list_map_index",
            "''.startsWith([self + self].map(x, x)[0])",
            false,
        ),
        (
            "list_filter_index",
            "''.startsWith([self + self].filter(x, true)[0])",
            false,
        ),
        (
            "ternary_dyn_filter_index",
            "''.startsWith((true ? [self + self] : []).filter(x, true)[0])",
            false,
        ),
        (
            "ternary_dyn_nested_filter_index",
            "''.startsWith((true ? [[self + self]] : []).filter(x, true)[0][0])",
            false,
        ),
        (
            "ternary_dyn_map_index",
            "''.startsWith((true ? [self + self] : []).map(x, x)[0])",
            false,
        ),
        (
            "ternary_dyn_nested_map_index",
            "''.startsWith((true ? [[self + self]] : []).map(x, x)[0][0])",
            false,
        ),
        (
            "ternary_dyn_map_filter_index",
            "''.startsWith((true ? [self + self] : []).map(x, true, x)[0])",
            false,
        ),
    ];

    for (label, expr, expected) in default_budget_cases {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(expected), "{label}: {expr}");
        assert!(
            outcome.cost_used >= 360_000,
            "{label}: expected runtime cost >= 360,000 for 3.6M-byte startsWith, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R10 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // String transforms (`lowerAscii`, `upperAscii`, `trim`) on a 3.6M-byte computed string
    // incur 3 * 360k = 1.08M cost units (> 1M budget), so a 1M static budget rejects them
    // and an expanded budget satisfies `cost_used <= estimated_cost().max`.
    let one_m_cfg = CompileConfig {
        static_cost_budget: 1_000_000,
        ..CompileConfig::default()
    };
    let big_cfg = CompileConfig {
        static_cost_budget: 2_000_000,
        runtime_cost_budget: 2_000_000,
        ..CompileConfig::default()
    };
    for expr in [
        "''.startsWith((self + self).lowerAscii())",
        "''.startsWith((self + self).upperAscii())",
        "''.startsWith((self + self).trim())",
    ] {
        let err = CompiledProgram::compile_with_config(expr, &env, &one_m_cfg).unwrap_err();
        assert_eq!(
            err.kind(),
            CelErrorKind::CostBudgetExceeded,
            "expected 1M budget rejection for {expr}, got {err:?}"
        );
        let prog = CompiledProgram::compile_with_config(expr, &env, &big_cfg).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(false), "{expr}");
        assert!(
            outcome.cost_used >= 1_080_000,
            "expected runtime cost >= 1,080,000 for {expr}, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R10 transform runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

// =========================================================================
// Astra 6.2 R11 -> R12 Static Cost Soundness & Precision Regression Tests
// =========================================================================

#[test]
fn r12_fix1_filter_flatten_non_literal_depth_sound() {
    let mut scratch = EvalScratch::new();
    let xs_ty = CelType::list_bounded(
        CelType::list_bounded(CelType::list_bounded(CelType::Int, 64), 1),
        1,
    );
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field("xs", xs_ty)
            .with_field("d", CelType::Int),
    );
    let env = CompileEnv::new(schema);
    let nums: String = (0..64).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let doc = DynDoc::parse_str(&format!(r#"{{"xs":[[[{nums}]]],"d":2}}"#)).unwrap();

    for (label, expr) in [
        (
            "filter_flatten_dyn_depth",
            "self.xs.filter(x, true).flatten(self.d).size() == 64",
        ),
        (
            "direct_flatten_dyn_depth",
            "self.xs.flatten(self.d).size() == 64",
        ),
        (
            "map_flatten_dyn_depth",
            "self.xs.map(x, x).flatten(self.d).size() == 64",
        ),
        (
            "filter_flatten_omitted_depth",
            "self.xs.filter(x, true).flatten().size() == 1",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R12 fix1 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
        if label != "filter_flatten_omitted_depth" {
            assert!(
                outcome.cost_used >= 66,
                "R12 fix1 {label} expected runtime >= 66, got {}",
                outcome.cost_used
            );
        }
    }
}

#[test]
fn r12_fix2_mixed_raw_schema_and_literal_list_preserves_nested_string_bound() {
    let mut scratch = EvalScratch::new();
    let s1000 = "a".repeat(1_000);
    let doc = DynDoc::parse_str(&format!(r#"[["{s1000}"]]"#)).unwrap();

    for (schema_label, inner_str_ty) in [
        ("bounded_1000", CelType::string_bounded(1_000)),
        ("unbounded", CelType::string()),
    ] {
        let self_ty = CelType::list_bounded(CelType::list_bounded(inner_str_ty, 1), 1);
        let env = CompileEnv::new(self_ty);
        for (label, expr) in [
            (
                "filtered_opt_index",
                "''.startsWith([self, [[0]]].filter(x, true)[?0].value()[0][0])",
            ),
            ("direct_index", "''.startsWith([self, [[0]]][0][0][0])"),
            (
                "mixed_map_index",
                "''.startsWith({0: self, 1: [[0]]}[0][0][0])",
            ),
            (
                "mixed_ternary",
                "''.startsWith((true ? self : [[0]])[0][0])",
            ),
        ] {
            let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
                panic!("compile failed for {schema_label}/{label} ({expr}): {e}")
            });
            let outcome = prog
                .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
                .unwrap_or_else(|e| panic!("eval failed for {schema_label}/{label} ({expr}): {e}"));
            assert_eq!(
                outcome.value,
                EvalValue::Bool(false),
                "{schema_label}/{label}: {expr}"
            );
            assert!(
                outcome.cost_used >= 100,
                "{schema_label}/{label}: expected runtime >= 100 for 1000-byte startsWith, got {}",
                outcome.cost_used
            );
            assert!(
                outcome.cost_used <= prog.estimated_cost().max,
                "R12 fix2 {schema_label}/{label} runtime {} > static max {} for {expr}",
                outcome.cost_used,
                prog.estimated_cost().max
            );
        }
    }
}

#[test]
fn r12_fix3_dyn_index_of_and_last_index_of_uses_max_of_string_and_list() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("0").unwrap();

    for (label, expr, min_cost) in [
        (
            "dyn_list_index_of",
            "(true ? [lists.range(100)] : {0: 0}).filter(x, true)[0].indexOf(99) == 99",
            101,
        ),
        (
            "dyn_list_last_index_of",
            "(true ? [lists.range(100)] : {0: 0}).filter(x, true)[0].lastIndexOf(0) == 0",
            101,
        ),
        (
            "dyn_str_index_of",
            "(true ? 'hello world' : [1, 2]).indexOf('world') == 6",
            1,
        ),
        (
            "dyn_str_last_index_of",
            "(true ? 'hello hello' : [1, 2]).lastIndexOf('hello') == 6",
            1,
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used >= min_cost,
            "R12 fix3 {label} expected runtime >= {min_cost}, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R12 fix3 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r12_fix4_object_comprehension_charges_hidden_preserve_unknown_fields() {
    let mut scratch = EvalScratch::new();
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field("known", CelType::Int)
            .with_preserve_unknown_fields(true),
    );
    let env = CompileEnv::new(schema);
    let doc = DynDoc::parse_str(r#"{"known":1,"a":0,"b":0,"c":0}"#).unwrap();

    for (label, expr) in [
        ("all_hidden", "self.all(k, true)"),
        (
            "fused_filter_size_hidden",
            "self.filter(k, true).size() >= 0",
        ),
        ("exists_hidden", "self.exists(k, k == 'known')"),
        ("map_hidden", "self.map(k, k).size() == 1"),
        (
            "ternary_dyn_obj_all_hidden",
            "(true ? self : {'k': 1}).all(k, true)",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used >= 5,
            "R12 fix4 {label} expected runtime >= 5 (1 self + 1 visible + 3 hidden), got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R12 fix4 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // Zero declared properties with `preserve_unknown_fields: true`.
    let empty_obj_env = CompileEnv::new(CelType::object(
        ObjectSchema::new().with_preserve_unknown_fields(true),
    ));
    let empty_doc = DynDoc::parse_str(r#"{"a":0,"b":0,"c":0}"#).unwrap();
    for expr in ["self.all(k, true)", "self.filter(k, true).size() == 0"] {
        let prog = CompiledProgram::compile(expr, &empty_obj_env).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(empty_doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "{expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R12 fix4 empty-schema runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r12_fix5_ternary_map_value_does_not_inflate_filtered_key_bound() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::string());
    let doc = DynDoc::parse_str(r#""payload""#).unwrap();

    // Map value `self` (unbounded 3 MiB) must NOT inflate the 1-byte map key `'k'` when
    // iterating `(true ? {'k': self} : [])`.
    for (label, expr) in [
        (
            "filter_key_split_reverse",
            "(true ? {'k': self} : []).filter(k, true)[0].split('').reverse().size() == 1",
        ),
        (
            "map_key_split_reverse",
            "(true ? {'k': self} : []).map(k, k)[0].split('').reverse().size() == 1",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("expected default-budget compile for {label}: {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label}: {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R12 fix5 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // Joining `{'k': self}` with a non-empty list `[self]` MUST preserve `self`'s 3 MiB bound
    // and reject under a 1M budget, and indexing `['k']` MUST still preserve value `self`.
    let one_m_cfg = CompileConfig {
        static_cost_budget: 1_000_000,
        ..CompileConfig::default()
    };
    for expr in [
        "(true ? {'k': self} : [self]).filter(k, true)[0].split('').reverse().size() == 1",
        "(true ? {'k': self} : [])['k'].split('').reverse().size() == 1",
    ] {
        let err = CompiledProgram::compile_with_config(expr, &env, &one_m_cfg).unwrap_err();
        assert_eq!(
            err.kind(),
            CelErrorKind::CostBudgetExceeded,
            "R12 fix5 expected CostBudgetExceeded for {expr}, got {err:?}"
        );
    }
}

// =========================================================================
// Astra 6.2 R12 -> R13 Static Cost Soundness & Precision Regression Tests
// =========================================================================

#[test]
fn r13_p1_1_dyn_or_value_flatten_sound() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::list_bounded(CelType::Int, 100));
    let nums: String = (0..100)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let doc = DynDoc::parse_str(&format!("[{nums}]")).unwrap();

    for (label, expr) in [
        (
            "dyn_or_value_flatten",
            "[(true ? optional.of(self) : 0).orValue(0)].flatten().size() == 100",
        ),
        (
            "or_mismatched_opt_flatten",
            "[optional.ofNonZeroValue(0).or(optional.of(self)).orValue(0)].flatten().size() == 100",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used >= 115,
            "R13 P1-1 {label} expected runtime >= 115, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R13 P1-1 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r13_p1_2_dyn_or_value_index_of_and_last_index_of_sound() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::list_bounded(CelType::Int, 100));
    let nums: String = (0..100)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let doc = DynDoc::parse_str(&format!("[{nums}]")).unwrap();

    for (label, expr) in [
        (
            "dyn_or_value_index_of",
            "[self].indexOf((true ? optional.of(self) : 0).orValue(0)) == 0",
        ),
        (
            "dyn_or_value_last_index_of",
            "[self].lastIndexOf((true ? optional.of(self) : 0).orValue(0)) == 0",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used >= 300,
            "R13 P1-2 {label} expected runtime >= 300, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R13 P1-2 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r13_p1_3_dyn_or_value_indexed_preserve_unknown_fields_comprehension_sound() {
    let mut scratch = EvalScratch::new();
    let schema = CelType::object(ObjectSchema::new().with_preserve_unknown_fields(true));
    let env = CompileEnv::new(schema);
    let props: String = (0..64)
        .map(|i| format!(r#""p{i}":{i}"#))
        .collect::<Vec<_>>()
        .join(",");
    let doc = DynDoc::parse_str(&format!("{{{props}}}")).unwrap();

    for (label, expr) in [
        (
            "indexed_dyn_or_value_all",
            "[(true ? optional.of(self) : 0).orValue({})][0].all(k, true)",
        ),
        (
            "filtered_indexed_dyn_or_value_all",
            "[(true ? optional.of(self) : 0).orValue({})].filter(x, true)[0].all(k, true)",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used >= 64,
            "R13 P1-3 {label} expected runtime >= 64, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R13 P1-3 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r13_p2_4_flatten_does_not_expand_non_list_string_bytes_at_unreachable_depth() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("32").unwrap();

    let expr = "[1, ['abc']].flatten(self).size() == 2";
    let prog = CompiledProgram::compile(expr, &env)
        .unwrap_or_else(|e| panic!("expected default-budget compile for {expr}: {e}"));
    let outcome = prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(outcome.value, EvalValue::Bool(true));
    assert!(
        prog.estimated_cost().max <= 1_000,
        "R13 P2-4 static max {} unexpectedly high (expected <= 1_000)",
        prog.estimated_cost().max
    );
    assert!(
        outcome.cost_used <= prog.estimated_cost().max,
        "R13 P2-4 runtime {} > static max {}",
        outcome.cost_used,
        prog.estimated_cost().max
    );
}

#[test]
fn r13_p2_5_dyn_ternary_bounded_index_of_stays_tight() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("0").unwrap();

    for expr in [
        "(true ? [[1]] : {}).indexOf([1]) == 0",
        "(true ? [[1]] : {}).lastIndexOf([1]) == 0",
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("expected default-budget compile for {expr}: {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "{expr}");
        assert!(
            prog.estimated_cost().max <= 1_000,
            "R13 P2-5 static max {} unexpectedly high (expected <= 1_000) for {expr}",
            prog.estimated_cost().max
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R13 P2-5 runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r13_p2_6_dyn_comprehension_without_preserve_unknown_fields_stays_tight() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("0").unwrap();

    for expr in [
        "[[], {}].all(x, x.all(k, true))",
        "[[], {}].all(x, x.size() == 0)",
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("expected default-budget compile for {expr}: {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "{expr}");
        assert!(
            prog.estimated_cost().max <= 1_000,
            "R13 P2-6 static max {} unexpectedly high (expected <= 1_000) for {expr}",
            prog.estimated_cost().max
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R13 P2-6 runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

// =========================================================================
// Astra 6.2 R13 -> R14 Static Cost Soundness & Precision Regression Tests
// =========================================================================

#[test]
fn r14_p1_1_flatten_preserves_list_depth_inside_optional() {
    let mut scratch = EvalScratch::new();
    let matrix_ty = CelType::list_bounded(CelType::list_bounded(CelType::Int, 10), 10);
    let env = CompileEnv::new(matrix_ty);
    let row = "[0,1,2,3,4,5,6,7,8,9]";
    let rows = [row; 10].join(",");
    let doc = DynDoc::parse_str(&format!("[{rows}]")).unwrap();

    for (label, expr) in [
        (
            "opt_matrix_flatten2_then_flatten",
            "[optional.of(self)].flatten(2)[0].value().flatten().size() == 100",
        ),
        (
            "nested_opt_matrix_flatten2_then_flatten",
            "[[optional.of(self)]].flatten(2)[0].value().flatten().size() == 100",
        ),
        (
            "mixed_opt_matrix_and_list_flatten2_then_flatten",
            "[optional.of(self), [1]].flatten(2)[0].value().flatten().size() == 100",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used >= 121,
            "R14 P1-1 {label} expected runtime >= 121, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R14 P1-1 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r14_p1_2_pairwise_index_of_combines_both_schemas_set_semantics() {
    let mut scratch = EvalScratch::new();
    let a_ty = CelType::list_with_type(CelType::list_bounded(CelType::Int, 1), CelListType::Set, 1);
    let b_ty = CelType::list_bounded(
        CelType::list_with_type(CelType::Int, CelListType::Set, 1),
        1,
    );
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field("a", a_ty)
            .with_field("b", b_ty),
    );
    let env = CompileEnv::new(schema);
    let doc = DynDoc::parse_str(r#"{"a":[[1]],"b":[[1]]}"#).unwrap();

    for (label, expr, min_cost) in [
        (
            "index_of_alternating_sets",
            "[self.a].indexOf(self.b) == 0",
            29,
        ),
        (
            "last_index_of_alternating_sets",
            "[self.a].lastIndexOf(self.b) == 0",
            29,
        ),
        (
            "distinct_alternating_sets",
            "[self.a, self.b].distinct().size() == 1",
            25,
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used >= min_cost,
            "R14 P1-2 {label} expected runtime >= {min_cost}, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R14 P1-2 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r14_p1_3_computed_object_index_includes_declared_properties() {
    let mut scratch = EvalScratch::new();
    let p_schema = CelType::object(ObjectSchema::new().with_preserve_unknown_fields(true));
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("p", p_schema)
            .with_additional_properties(CelType::Int),
    );
    let env = CompileEnv::new(root_schema);
    let props: String = (0..64)
        .map(|i| format!(r#""k{i}":{i}"#))
        .collect::<Vec<_>>()
        .join(",");
    let doc = DynDoc::parse_str(&format!(r#"{{"p":{{{props}}}}}"#)).unwrap();

    for (label, expr) in [
        (
            "list_wrapped_computed_object_index_all",
            "[self[true ? 'p' : 'q'], false][0].all(k, true)",
        ),
        (
            "direct_computed_object_index_all",
            "self[true ? 'p' : 'q'].all(k, true)",
        ),
        (
            "direct_computed_object_index_size",
            "self[true ? 'p' : 'q'].size() == 0",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used >= 64,
            "R14 P1-3 {label} expected runtime >= 64, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R14 P1-3 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r14_p1_4_dyn_distinct_charges_recursive_element_eq_cost() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::list_bounded(CelType::Int, 100));
    let nums: String = (0..100)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let doc = DynDoc::parse_str(&format!("[{nums}]")).unwrap();

    let expr =
        "(true ? optional.of([self, self]) : 0).orValue([self, self]).distinct().size() == 1";
    let prog = CompiledProgram::compile(expr, &env)
        .unwrap_or_else(|e| panic!("compile failed for {expr}: {e}"));
    let outcome = prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap_or_else(|e| panic!("eval failed for {expr}: {e}"));
    assert_eq!(outcome.value, EvalValue::Bool(true));
    assert!(
        outcome.cost_used >= 300,
        "R14 P1-4 expected runtime >= 300, got {}",
        outcome.cost_used
    );
    assert!(
        outcome.cost_used <= prog.estimated_cost().max,
        "R14 P1-4 runtime {} > static max {} for {expr}",
        outcome.cost_used,
        prog.estimated_cost().max
    );
}

#[test]
fn r14_p2_1_index_of_uses_computed_needle_node_size_for_split() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("0").unwrap();

    for expr in [
        "[['a']].indexOf('a'.split(',')) == 0",
        "[['a']].lastIndexOf('a'.split(',')) == 0",
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("expected default-budget compile for {expr}: {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "{expr}");
        assert!(
            prog.estimated_cost().max <= 10_000,
            "R14 P2-1 static max {} unexpectedly high (expected <= 10_000) for {expr}",
            prog.estimated_cost().max
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R14 P2-1 runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r14_p2_2_or_value_inside_list_literal_index_of_stays_tight() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("0").unwrap();

    for expr in [
        "[(true ? optional.of([1]) : 0).orValue([1])].indexOf([1]) == 0",
        "[(true ? optional.of([1]) : 0).orValue([1])].lastIndexOf([1]) == 0",
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("expected default-budget compile for {expr}: {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "{expr}");
        assert!(
            prog.estimated_cost().max <= 10_000,
            "R14 P2-2 static max {} unexpectedly high (expected <= 10_000) for {expr}",
            prog.estimated_cost().max
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R14 P2-2 runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r14_p2_3_bounded_max_properties_object_does_not_get_global_hidden_scan() {
    let mut scratch = EvalScratch::new();
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field("a", CelType::Int)
            .with_field("b", CelType::Int)
            .with_max_properties(1)
            .with_preserve_unknown_fields(true),
    );
    let env = CompileEnv::new(schema);
    let expr = "self.all(k, true) && self.all(k, true)";
    let prog = CompiledProgram::compile(expr, &env)
        .unwrap_or_else(|e| panic!("expected default-budget compile for {expr}: {e}"));
    assert!(
        prog.estimated_cost().max <= 10_000,
        "R14 P2-3 static max {} unexpectedly high (expected <= 10_000)",
        prog.estimated_cost().max
    );

    for (label, json) in [("declared", r#"{"a":1}"#), ("unknown", r#"{"u":1}"#)] {
        let doc = DynDoc::parse_str(json).unwrap();
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R14 P2-3 ({label}) runtime {} > static max {}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r14_p2_4_or_value_string_size_does_not_charge_object_scans() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::string_bounded(131_072));
    let doc = DynDoc::parse_str(r#""hello""#).unwrap();

    let expr = "[1, 2].all(x, (true ? optional.of(self) : 0).orValue(self).size() >= 0)";
    let prog = CompiledProgram::compile(expr, &env)
        .unwrap_or_else(|e| panic!("expected default-budget compile for {expr}: {e}"));
    let outcome = prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(outcome.value, EvalValue::Bool(true));
    assert!(
        prog.estimated_cost().max <= 10_000,
        "R14 P2-4 static max {} unexpectedly high (expected <= 10_000)",
        prog.estimated_cost().max
    );
    assert!(
        outcome.cost_used <= prog.estimated_cost().max,
        "R14 P2-4 runtime {} > static max {}",
        outcome.cost_used,
        prog.estimated_cost().max
    );
}

#[test]
fn r14_p2_5_flatten_tracks_list_fanout_separately_from_string_bytes() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::string_bounded(150_000));
    let doc = DynDoc::parse_str(r#""abc""#).unwrap();

    for (label, expr) in [
        ("direct_flatten", "[self, [1]].flatten().size() == 2"),
        ("nested_flatten2", "[[self, [1]]].flatten(2).size() == 2"),
        (
            "filtered_flatten",
            "[self, [1]].filter(x, true).flatten().size() == 2",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
            panic!("expected default-budget compile for {label} ({expr}): {e}")
        });
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            prog.estimated_cost().max <= 1_000,
            "R14 P2-5 {label} static max {} unexpectedly high (expected <= 1_000) for {expr}",
            prog.estimated_cost().max
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R14 P2-5 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r15_p1_1_distinct_treats_double_nan_as_unhashable() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("0").unwrap();

    for (label, expr) in [
        (
            "dyn_ternary_nan_distinct",
            "(true ? lists.range(10).map(x, double('NaN')) : 0).distinct().size()",
        ),
        (
            "typed_double_nan_distinct",
            "lists.range(10).map(x, double('NaN')).distinct().size()",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Int(10), "{label}: {expr}");
        assert!(
            outcome.cost_used < 85,
            "R16 P2-2 {label} expected O(N) NaN distinct runtime < 85, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R15 P1-1 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r15_p2_2_object_field_select_uses_declared_schema_bound() {
    let mut scratch = EvalScratch::new();
    let schema = CelType::object(
        ObjectSchema::new().with_field("xs", CelType::list_bounded(CelType::Int, 1)),
    );
    let env = CompileEnv::new(schema);
    let doc = DynDoc::parse_str(r#"{"xs":[0]}"#).unwrap();

    for (label, expr) in [
        ("list_wrapped_field_select", "[self][0].xs.all(x, true)"),
        ("list_wrapped_literal_index", "[self][0]['xs'].all(x, true)"),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
            panic!("expected default-budget compile for {label} ({expr}): {e}")
        });
        assert!(
            prog.estimated_cost().max <= 100,
            "R15 P2-2 {label} static max {} unexpectedly high (expected <= 100) for {expr}",
            prog.estimated_cost().max
        );
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R15 P2-2 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r15_p2_3_recursive_eq_clamps_schema_bounded_map_cardinality() {
    let mut scratch = EvalScratch::new();
    let schema = CelType::map_bounded(CelType::string_bounded(100), CelType::Int, 1);
    let env = CompileEnv::new(schema);
    let doc = DynDoc::parse_str(r#"{"k":1}"#).unwrap();

    let expr = "[[self]] == [[self]]";
    let prog = CompiledProgram::compile(expr, &env)
        .unwrap_or_else(|e| panic!("expected default-budget compile for {expr}: {e}"));
    assert!(
        prog.estimated_cost().max <= 500,
        "R15 P2-3 static max {} unexpectedly high (expected <= 500)",
        prog.estimated_cost().max
    );
    let outcome = prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(outcome.value, EvalValue::Bool(true));
    assert!(
        outcome.cost_used <= prog.estimated_cost().max,
        "R15 P2-3 runtime {} > static max {}",
        outcome.cost_used,
        prog.estimated_cost().max
    );
}

#[test]
fn r15_p2_4_computed_object_index_literal_branches_union_only_reachable_keys() {
    let mut scratch = EvalScratch::new();
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field("pick", CelType::Bool)
            .with_field("x", CelType::Int)
            .with_field("y", CelType::Int)
            .with_field("big", CelType::list_bounded(CelType::Int, 400_000))
            .with_additional_properties(CelType::Int),
    );
    let env = CompileEnv::new(schema);
    let doc = DynDoc::parse_str(r#"{"pick":true,"x":1,"y":1,"big":[]}"#).unwrap();

    for (label, expr) in [
        (
            "ternary_declared_keys_eq",
            "self[self.pick ? 'x' : 'y'] == self[self.pick ? 'y' : 'x']",
        ),
        (
            "nested_ternary_with_additional_props",
            "self[self.pick ? 'x' : (self.pick ? 'y' : 'z')] == 1",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
            panic!("expected default-budget compile for {label} ({expr}): {e}")
        });
        assert!(
            prog.estimated_cost().max <= 100,
            "R15 P2-4 {label} static max {} unexpectedly high (expected <= 100) for {expr}",
            prog.estimated_cost().max
        );
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R15 P2-4 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r15_p2_5_unbounded_map_eq_empty_literal_stays_under_budget() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::map(CelType::string(), CelType::Int));
    let hundred_keys: String = (0..100)
        .map(|i| format!(r#""k{i}":{i}"#))
        .collect::<Vec<_>>()
        .join(",");
    let hundred_json = format!("{{{hundred_keys}}}");

    for expr in ["self == {}", "{} == self"] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("expected default-budget compile for {expr}: {e}"));
        assert!(
            prog.estimated_cost().max <= 100,
            "R15 P2-5 static max {} unexpectedly high (expected <= 100) for {expr}",
            prog.estimated_cost().max
        );
        for (label, json, expected) in [
            ("empty", "{}", true),
            ("one_key", r#"{"k":1}"#, false),
            ("hundred_keys", hundred_json.as_str(), false),
        ] {
            let doc = DynDoc::parse_str(json).unwrap();
            let outcome = prog
                .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
                .unwrap();
            assert_eq!(
                outcome.value,
                EvalValue::Bool(expected),
                "{expr} on {label}"
            );
            assert!(
                outcome.cost_used <= prog.estimated_cost().max,
                "R15 P2-5 ({expr}, {label}) runtime {} > static max {}",
                outcome.cost_used,
                prog.estimated_cost().max
            );
        }
    }

    // DocRef(unbounded map) == DocRef(maxProperties: 0 map) must also check lengths in O(1).
    let pair_schema = CelType::object(
        ObjectSchema::new()
            .with_field("a", CelType::map(CelType::string(), CelType::Int))
            .with_field(
                "b",
                CelType::map_bounded(CelType::string(), CelType::Int, 0),
            ),
    );
    let pair_env = CompileEnv::new(pair_schema);
    let pair_prog = CompiledProgram::compile("self.a == self.b", &pair_env)
        .unwrap_or_else(|e| panic!("expected default-budget compile for self.a == self.b: {e}"));
    let pair_doc = DynDoc::parse_str(&format!(r#"{{"a":{hundred_json},"b":{{}}}}"#)).unwrap();
    let pair_outcome = pair_prog
        .eval_with_context(&EvalContext::new(pair_doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(pair_outcome.value, EvalValue::Bool(false));
    assert!(
        pair_outcome.cost_used <= pair_prog.estimated_cost().max,
        "R15 P2-5 (doc_ref map == empty map) runtime {} > static max {}",
        pair_outcome.cost_used,
        pair_prog.estimated_cost().max
    );
}

#[test]
fn r16_p1_1_dyn_concat_eq_does_not_clamp_to_single_operand_max_items() {
    let mut scratch = EvalScratch::new();
    let list_env = CompileEnv::new(CelType::list_bounded(CelType::Int, 5));
    let list_doc = DynDoc::parse_str("[1, 2, 3, 4, 5]").unwrap();

    for (label, expr, expected) in [
        (
            "dyn_list_concat_eq",
            "([self] + (true ? [self] : 0)) == [self, self]",
            EvalValue::Bool(true),
        ),
        (
            "dyn_list_concat_rhs_eq",
            "[self, self] == ([self] + (true ? [self] : 0))",
            EvalValue::Bool(true),
        ),
        (
            "dyn_list_concat_index_of",
            "[[self, self]].indexOf([self] + (true ? [self] : 0))",
            EvalValue::Int(0),
        ),
        (
            "dyn_list_concat_distinct",
            "[[self] + (true ? [self] : 0), [self, self]].distinct().size()",
            EvalValue::Int(1),
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &list_env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(list_doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, expected, "{label}: {expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R16 P1-1 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // String concatenation with a dynamically-typed RHS must likewise not clamp to one operand's maxLength.
    let str_env = CompileEnv::new(CelType::string_bounded(10));
    let str_doc = DynDoc::parse_str(r#""aaaaaaaaaa""#).unwrap();
    let str_expr = "(self + (true ? self : 0)) == 'aaaaaaaaaaaaaaaaaaaa'";
    let str_prog = CompiledProgram::compile(str_expr, &str_env)
        .unwrap_or_else(|e| panic!("compile failed for {str_expr}: {e}"));
    let str_outcome = str_prog
        .eval_with_context(&EvalContext::new(str_doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(str_outcome.value, EvalValue::Bool(true));
    assert!(
        str_outcome.cost_used <= str_prog.estimated_cost().max,
        "R16 P1-1 dyn string concat runtime {} > static max {}",
        str_outcome.cost_used,
        str_prog.estimated_cost().max
    );
}

#[test]
fn r16_p2_2_distinct_double_and_nan_are_linear() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("0").unwrap();

    // 2,000 finite doubles must compile well under the default 1,000,000 budget in O(N).
    let finite_expr = "lists.range(2000).map(i, double(i)).distinct().size()";
    let finite_prog = CompiledProgram::compile(finite_expr, &env)
        .unwrap_or_else(|e| panic!("expected default-budget compile for {finite_expr}: {e}"));
    assert!(
        finite_prog.estimated_cost().max <= 50_000,
        "R16 P2-2 finite double distinct static max {} unexpectedly high (expected <= 50_000)",
        finite_prog.estimated_cost().max
    );
    let finite_outcome = finite_prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(finite_outcome.value, EvalValue::Int(2000));
    assert!(
        finite_outcome.cost_used <= finite_prog.estimated_cost().max,
        "R16 P2-2 finite double distinct runtime {} > static max {}",
        finite_outcome.cost_used,
        finite_prog.estimated_cost().max
    );

    // NaNs are always distinct in O(1) without quadratic scans of `unhashable`.
    for (label, expr, expected_len, max_static) in [
        (
            "dyn_ternary_nan_10",
            "(true ? lists.range(10).map(x, double('NaN')) : 0).distinct().size()",
            10i64,
            200u64,
        ),
        (
            "typed_double_nan_500",
            "lists.range(500).map(x, double('NaN')).distinct().size()",
            500i64,
            10_000u64,
        ),
        (
            "mixed_nan_and_dups",
            "[double('NaN'), 1.0, 1, double('NaN'), -0.0, 0.0, double('NaN')].distinct().size()",
            5i64,
            200u64,
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
            panic!("expected default-budget compile for {label} ({expr}): {e}")
        });
        assert!(
            prog.estimated_cost().max <= max_static,
            "R16 P2-2 {label} static max {} > expected cap {max_static} for {expr}",
            prog.estimated_cost().max
        );
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap();
        assert_eq!(
            outcome.value,
            EvalValue::Int(expected_len),
            "{label}: {expr}"
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R16 P2-2 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r16_p2_3_computed_object_index_preserves_nested_list_bounds_in_comprehension() {
    let mut scratch = EvalScratch::new();
    let inner_list = CelType::list_bounded(CelType::Int, 1);

    for (schema_label, obj_schema) in [
        (
            "open_additional_properties_dyn",
            ObjectSchema::new()
                .with_field("pick", CelType::Bool)
                .with_field("x", CelType::list_bounded(inner_list.clone(), 1))
                .with_field("y", CelType::list_bounded(inner_list.clone(), 2))
                .with_additional_properties(CelType::Dyn),
        ),
        (
            "open_additional_properties_int_and_preserve_unknown",
            ObjectSchema::new()
                .with_field("pick", CelType::Bool)
                .with_field("x", CelType::list_bounded(inner_list.clone(), 1))
                .with_field("y", CelType::list_bounded(inner_list, 2))
                .with_additional_properties(CelType::Int)
                .with_preserve_unknown_fields(true),
        ),
    ] {
        let env = CompileEnv::new(CelType::object(obj_schema));
        let doc = DynDoc::parse_str(r#"{"pick":false,"x":[[1]],"y":[[1],[2]]}"#).unwrap();

        for (expr_label, expr) in [
            (
                "computed_object_index",
                "self[self.pick ? 'x' : 'y'].all(xs, xs.all(i, true))",
            ),
            (
                "ternary_unified_lists",
                "(self.pick ? self.x : self.y).all(xs, xs.all(i, true))",
            ),
        ] {
            let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
                panic!(
                    "expected default-budget compile for {schema_label}/{expr_label} ({expr}): {e}"
                )
            });
            assert!(
                prog.estimated_cost().max <= 500,
                "R16 P2-3 {schema_label}/{expr_label} static max {} unexpectedly high (expected <= 500)",
                prog.estimated_cost().max
            );
            let outcome = prog
                .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
                .unwrap();
            assert_eq!(
                outcome.value,
                EvalValue::Bool(true),
                "{schema_label}/{expr_label}: {expr}"
            );
            assert!(
                outcome.cost_used <= prog.estimated_cost().max,
                "R16 P2-3 {schema_label}/{expr_label} runtime {} > static max {}",
                outcome.cost_used,
                prog.estimated_cost().max
            );
        }
    }
}

// =========================================================================
// Astra 6.2 R16 -> R17 Static Cost Soundness & Precision Regression Tests
// =========================================================================

#[test]
fn r17_p2_1_distinct_singleton_and_pair_nan_with_unhashable_branch_sound() {
    let mut scratch = EvalScratch::new();
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("0").unwrap();

    for (label, expr, expected_len, max_static) in [
        (
            "singleton_nan_quantity_branch",
            "[true ? double('NaN') : quantity('1')].distinct().size()",
            1i64,
            30u64,
        ),
        (
            "pair_nan_quantity_branch",
            "[true ? double('NaN') : quantity('1'), true ? double('NaN') : quantity('1')].distinct().size()",
            2i64,
            40u64,
        ),
        (
            "triple_nan_quantity_branch",
            "[true ? double('NaN') : quantity('1'), true ? double('NaN') : quantity('1'), true ? double('NaN') : quantity('1')].distinct().size()",
            3i64,
            50u64,
        ),
        (
            "mixed_nan_and_quantities",
            "[true ? double('NaN') : quantity('1'), quantity('1'), quantity('2')].distinct().size()",
            3i64,
            50u64,
        ),
        (
            "singleton_nan_list_branch",
            "[true ? double('NaN') : [1]].distinct().size()",
            1i64,
            40u64,
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
            panic!("expected default-budget compile for {label} ({expr}): {e}")
        });
        assert!(
            prog.estimated_cost().max <= max_static,
            "R17 P2-1 {label} static max {} > expected cap {max_static} for {expr}",
            prog.estimated_cost().max
        );
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(
            outcome.value,
            EvalValue::Int(expected_len),
            "{label}: {expr}"
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R17 P2-1 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r17_p2_2_sibling_string_branch_does_not_inflate_list_concat_eq() {
    let mut scratch = EvalScratch::new();
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field("pick", CelType::Bool)
            .with_field("s", CelType::string_bounded(100_000)),
    );
    let env = CompileEnv::new(schema);
    let big_s = "a".repeat(10_000);
    let doc_list = DynDoc::parse_str(&format!(r#"{{"pick":true,"s":"{big_s}"}}"#)).unwrap();
    let doc_str = DynDoc::parse_str(&format!(r#"{{"pick":false,"s":"{big_s}"}}"#)).unwrap();

    for (label, expr, expected_list, expected_str, max_static) in [
        (
            "ternary_list_concat_vs_sibling_string",
            "(self.pick ? [1] + [2] : self.s) == (self.pick ? [2] + [1] : self.s)",
            false,
            true,
            100_000u64,
        ),
        (
            "ternary_dyn_list_concat_vs_sibling_string",
            "(self.pick ? ([1] + (self.pick ? [2] : 0)) : self.s) == (self.pick ? [1, 2] : self.s)",
            true,
            true,
            100_000u64,
        ),
        (
            "concat_of_list_or_string_ternaries",
            "((self.pick ? [1] : self.s) + (self.pick ? [2] : self.s)) == ((self.pick ? [2] : self.s) + (self.pick ? [1] : self.s))",
            false,
            true,
            300_000u64,
        ),
        (
            "optional_or_value_list_concat_vs_string",
            "(self.pick ? optional.none() : optional.of(self.s)).orValue([1] + [2]) == (self.pick ? optional.none() : optional.of(self.s)).orValue([2] + [1])",
            false,
            true,
            100_000u64,
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
            panic!("expected default-budget compile for {label} ({expr}): {e}")
        });
        assert!(
            prog.estimated_cost().max <= max_static,
            "R17 P2-2 {label} static max {} > expected cap {max_static} for {expr}",
            prog.estimated_cost().max
        );
        for (case_label, doc, expected) in [
            ("pick_true", &doc_list, expected_list),
            ("pick_false", &doc_str, expected_str),
        ] {
            let outcome = prog
                .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
                .unwrap_or_else(|e| panic!("eval failed for {label}/{case_label}: {e}"));
            assert_eq!(
                outcome.value,
                EvalValue::Bool(expected),
                "{label}/{case_label}: {expr}"
            );
            assert!(
                outcome.cost_used <= prog.estimated_cost().max,
                "R17 P2-2 {label}/{case_label} runtime {} > static max {} for {expr}",
                outcome.cost_used,
                prog.estimated_cost().max
            );
        }
    }
}

#[test]
fn r17_p2_3_concat_and_map_erasure_to_nested_dyn_preserve_inner_bounds() {
    let mut scratch = EvalScratch::new();
    let schema = CelType::object(
        ObjectSchema::new()
            .with_field("pick", CelType::Bool)
            .with_field(
                "x",
                CelType::list_bounded(CelType::list_bounded(CelType::Int, 1), 1),
            )
            .with_field(
                "y",
                CelType::list_bounded(CelType::list_bounded(CelType::Int, 2), 1),
            )
            .with_field(
                "a",
                CelType::list_bounded(
                    CelType::list_bounded(CelType::list_bounded(CelType::Int, 1), 1),
                    1,
                ),
            )
            .with_field(
                "b",
                CelType::list_bounded(
                    CelType::list_bounded(CelType::list_bounded(CelType::Int, 3), 2),
                    1,
                ),
            )
            .with_field(
                "m1",
                CelType::map_bounded(
                    CelType::string_bounded(5),
                    CelType::list_bounded(CelType::Int, 1),
                    1,
                ),
            )
            .with_field(
                "m2",
                CelType::map_bounded(
                    CelType::string_bounded(5),
                    CelType::list_bounded(CelType::Int, 2),
                    1,
                ),
            ),
    );
    let env = CompileEnv::new(schema);
    let doc = DynDoc::parse_str(
        r#"{"pick":false,"x":[[1]],"y":[[1,2]],"a":[[[1]]],"b":[[[1,2,3],[4,5]]],"m1":{"k":[1]},"m2":{"k":[1,2]}}"#,
    )
    .unwrap();

    for (label, expr, max_static) in [
        (
            "concat_list_dyn_nested_all",
            "(self.x + self.y).all(xs, xs.all(i, true))",
            100u64,
        ),
        (
            "concat_list_dyn_flatten",
            "(self.x + self.y).flatten().size() == 3",
            100u64,
        ),
        (
            "concat_3d_list_dyn_nested_all",
            "(self.a + self.b).all(m, m.all(xs, xs.all(i, true)))",
            200u64,
        ),
        (
            "ternary_list_dyn_nested_all",
            "(self.pick ? self.x : self.y).all(xs, xs.all(i, true))",
            100u64,
        ),
        (
            "ternary_map_dyn_val_nested_all",
            "(self.pick ? self.m1 : self.m2)['k'].all(i, true)",
            100u64,
        ),
        (
            "optional_or_map_dyn_val_nested_all",
            "optional.of(self.m1).or(optional.of(self.m2)).value()['k'].all(i, true)",
            100u64,
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
            panic!("expected default-budget compile for {label} ({expr}): {e}")
        });
        assert!(
            prog.estimated_cost().max <= max_static,
            "R17 P2-3 {label} static max {} > expected cap {max_static} for {expr}",
            prog.estimated_cost().max
        );
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R17 P2-3 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

// =========================================================================
// Astra 6.2 R17 -> R18 Static Cost Soundness Regression Tests
// =========================================================================

#[test]
fn r18_p2_concat_list_merged_with_schema_list_preserves_size_bound() {
    let mut scratch = EvalScratch::new();
    let self_ty = CelType::list_bounded(
        CelType::list_bounded(CelType::list_bounded(CelType::Int, 100), 1),
        1,
    );
    let env = CompileEnv::new(self_ty);
    let nums: String = (0..100)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let doc = DynDoc::parse_str(&format!("[[[{nums}]]]")).unwrap();

    for (label, expr, expected, min_runtime) in [
        (
            "exact_repro_index_of",
            "(true ? [self[0] + (true ? self[0] : 0)] : self).indexOf(self[0] + (true ? self[0] : 0))",
            EvalValue::Int(0),
            600u64,
        ),
        (
            "reverse_branch_index_of",
            "(false ? self : [self[0] + (true ? self[0] : 0)]).indexOf(self[0] + (true ? self[0] : 0))",
            EvalValue::Int(0),
            600u64,
        ),
        (
            "forward_last_index_of",
            "(true ? [self[0] + (true ? self[0] : 0)] : self).lastIndexOf(self[0] + (true ? self[0] : 0))",
            EvalValue::Int(0),
            600u64,
        ),
        (
            "reverse_last_index_of",
            "(false ? self : [self[0] + (true ? self[0] : 0)]).lastIndexOf(self[0] + (true ? self[0] : 0))",
            EvalValue::Int(0),
            600u64,
        ),
        (
            "forward_in",
            "(self[0] + (true ? self[0] : 0)) in (true ? [self[0] + (true ? self[0] : 0)] : self)",
            EvalValue::Bool(true),
            600u64,
        ),
        (
            "reverse_in",
            "(self[0] + (true ? self[0] : 0)) in (false ? self : [self[0] + (true ? self[0] : 0)])",
            EvalValue::Bool(true),
            600u64,
        ),
        (
            "forward_concat_distinct",
            "([self[0] + (true ? self[0] : 0), self[0] + (true ? self[0] : 0)] + self).distinct().size()",
            EvalValue::Int(2),
            600u64,
        ),
        (
            "reverse_concat_distinct",
            "(self + [self[0] + (true ? self[0] : 0), self[0] + (true ? self[0] : 0)]).distinct().size()",
            EvalValue::Int(2),
            600u64,
        ),
        (
            "forward_eq",
            "(true ? (self[0] + (true ? self[0] : 0)) : self[0]) == (self[0] + (true ? self[0] : 0))",
            EvalValue::Bool(true),
            600u64,
        ),
        (
            "reverse_ne",
            "(false ? self[0] : (self[0] + (true ? self[0] : 0))) != (self[0] + (true ? self[0] : 0))",
            EvalValue::Bool(false),
            600u64,
        ),
        (
            "or_value_index_of",
            "optional.of([self[0] + (true ? self[0] : 0)]).orValue(self).indexOf(self[0] + (true ? self[0] : 0))",
            EvalValue::Int(0),
            600u64,
        ),
        (
            "reverse_or_index_of",
            "(false ? optional.of(self) : optional.none()).or(optional.of([self[0] + (true ? self[0] : 0)])).value().indexOf(self[0] + (true ? self[0] : 0))",
            EvalValue::Int(0),
            600u64,
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| {
            panic!("expected default-budget compile for {label} ({expr}): {e}")
        });
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, expected, "{label}: {expr}");
        assert!(
            outcome.cost_used >= min_runtime,
            "R18 P2 {label} expected runtime >= {min_runtime}, got {} for {expr}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R18 P2 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r18_p2_unbounded_schema_branch_merged_with_bounded_concat_stays_unbounded() {
    let mut scratch = EvalScratch::new();
    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };

    // Case 1: bounded split list (`size_bound = Some(4)`) merged with unbounded schema list
    // (`size_bound = None`) of the exact same type `List<String>` must stay unbounded (`None`),
    // never clamping the unbounded branch down to 4.
    let str_list_env = CompileEnv::new(CelType::list_bounded(CelType::list(CelType::string()), 1));
    let strs: String = (0..100)
        .map(|i| format!(r#""item{i}""#))
        .collect::<Vec<_>>()
        .join(",");
    let str_doc = DynDoc::parse_str(&format!("[[{strs}]]")).unwrap();

    for (label, expr) in [
        (
            "bounded_then_unbounded",
            "(false ? ['a,b'.split(',')] : self).indexOf(self[0])",
        ),
        (
            "unbounded_then_bounded",
            "(true ? self : ['a,b'.split(',')]).indexOf(self[0])",
        ),
        (
            "bounded_concat_then_unbounded",
            "(false ? ['a'.split(',') + (true ? 'b'.split(',') : 0)] : self).indexOf(self[0])",
        ),
        (
            "unbounded_then_bounded_concat",
            "(true ? self : ['a'.split(',') + (true ? 'b'.split(',') : 0)]).indexOf(self[0])",
        ),
    ] {
        let prog = CompiledProgram::compile_with_config(expr, &str_list_env, &cfg)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        assert!(
            prog.estimated_cost().max > 10_000,
            "R18 P2 {label} static max {} was erroneously clamped to bounded sibling for {expr}",
            prog.estimated_cost().max
        );
        let outcome = prog
            .eval_with_context(&EvalContext::new(str_doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Int(0), "{label}: {expr}");
        assert!(
            outcome.cost_used >= 200,
            "R18 P2 {label} expected runtime >= 200 for 100-item list equality, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R18 P2 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }

    // Case 2: concatenated unbounded list (`size_bound = Some(2*W)`) merged with unbounded schema
    // list (`size_bound = None`) must still dominate the 2x concatenated runtime cost.
    let nested_unb_env = CompileEnv::new(CelType::list_bounded(
        CelType::list(CelType::list_bounded(CelType::Int, 100)),
        1,
    ));
    let nums: String = (0..100)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let nested_doc = DynDoc::parse_str(&format!("[[[{nums}],[{nums}],[{nums}]]]")).unwrap();

    for (label, expr) in [
        (
            "unbounded_concat_forward",
            "(true ? [self[0] + (true ? self[0] : 0)] : self).indexOf(self[0] + (true ? self[0] : 0))",
        ),
        (
            "unbounded_concat_reverse",
            "(false ? self : [self[0] + (true ? self[0] : 0)]).indexOf(self[0] + (true ? self[0] : 0))",
        ),
    ] {
        let prog = CompiledProgram::compile_with_config(expr, &nested_unb_env, &cfg)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(nested_doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(outcome.value, EvalValue::Int(0), "{label}: {expr}");
        assert!(
            outcome.cost_used >= 1800,
            "R18 P2 {label} expected runtime >= 1800 for 6x100 list equality, got {}",
            outcome.cost_used
        );
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "R18 P2 {label} runtime {} > static max {} for {expr}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r19_in_op_equality_uses_needle_first_operand_order() {
    // Astra 6.2 R18 finding: `eval_in` calls `cel_eq_metered(needle, elem)` (needle FIRST),
    // whereas `estimate_in_op` previously passed `(elem, needle)`. Because `objects_doc_eq_metered`
    // scans its first operand twice when visible field counts match, operand order changes cost:
    // `needle` (preserve_unknown_fields=true, maxProperties=2, 0 visible fields) vs `elem`
    // (closed empty object, maxProperties=0, 0 visible fields) charges 4 for equality (2 + 0 + 2),
    // giving total runtime cost 10 on `self.needle in self.items` (previously estimated as 8).
    let needle_schema = CelType::object(
        ObjectSchema::new()
            .with_preserve_unknown_fields(true)
            .with_max_properties(2),
    );
    let closed_empty_schema = CelType::object(ObjectSchema::new().with_max_properties(0));
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("needle", needle_schema)
            .with_field("items", CelType::list_bounded(closed_empty_schema, 1)),
    );
    let env = CompileEnv::new(root_schema);
    let doc = DynDoc::parse_str(r#"{"needle":{"a":1,"b":2},"items":[{}]}"#).unwrap();
    let mut scratch = EvalScratch::new();

    // 1. Exact typed-list repro: `self.needle in self.items`.
    let typed_prog = CompiledProgram::compile("self.needle in self.items", &env).unwrap();
    let typed_out = typed_prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(typed_out.value, EvalValue::Bool(true));
    assert_eq!(
        typed_out.cost_used, 10,
        "exact R18 repro runtime cost should be 10"
    );
    assert!(
        typed_prog.estimated_cost().max >= 10,
        "R19 typed-list static max {} must be >= 10",
        typed_prog.estimated_cost().max
    );
    assert!(
        typed_out.cost_used <= typed_prog.estimated_cost().max,
        "R19 typed-list runtime {} > static max {}",
        typed_out.cost_used,
        typed_prog.estimated_cost().max
    );

    // 2. Dyn-list paths inside `estimate_in_op` (both branch orders and list+map union).
    for (label, expr) in [
        (
            "dyn_list_then_int",
            "self.needle in (true ? self.items : 0)",
        ),
        (
            "dyn_int_then_list",
            "self.needle in (false ? 0 : self.items)",
        ),
        (
            "dyn_list_then_map",
            "self.needle in (true ? self.items : {'a': 1})",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let out = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(out.value, EvalValue::Bool(true), "{label}: {expr}");
        assert!(
            out.cost_used >= 10,
            "R19 {label} expected runtime >= 10, got {} for {expr}",
            out.cost_used
        );
        assert!(
            prog.estimated_cost().max >= 10,
            "R19 {label} static max {} must be >= 10 for {expr}",
            prog.estimated_cost().max
        );
        assert!(
            out.cost_used <= prog.estimated_cost().max,
            "R19 {label} runtime {} > static max {} for {expr}",
            out.cost_used,
            prog.estimated_cost().max
        );
    }

    // 3. `indexOf` / `lastIndexOf` keep element-first order matching `eval_list_index_of`.
    for (label, expr) in [
        ("index_of_items_needle", "self.items.indexOf(self.needle)"),
        (
            "index_of_needle_list_item",
            "[self.needle].indexOf(self.items[0])",
        ),
        (
            "dyn_last_index_of_needle_list_item",
            "(true ? [self.needle] : 0).lastIndexOf(self.items[0])",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let out = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(out.value, EvalValue::Int(0), "{label}: {expr}");
        assert!(
            out.cost_used <= prog.estimated_cost().max,
            "R19 {label} runtime {} > static max {} for {expr}",
            out.cost_used,
            prog.estimated_cost().max
        );
    }
}

#[test]
fn r20_recursive_eq_is_symmetric_under_materialized_docref_swap() {
    // Astra 6.2 R19 finding: `cel_eq_metered` normalizes `(DocRef, List)` / `(DocRef, Map)`
    // by passing the materialized container first, which swaps nested `(lhs, rhs)` operands.
    // Because `objects_doc_eq_metered` scans its first operand twice when visible counts match,
    // `object_eq_cost_pair` (and `Map` vs `Map`) must be symmetric across both operand orders.
    let needle_schema = CelType::object(
        ObjectSchema::new()
            .with_preserve_unknown_fields(true)
            .with_max_properties(2),
    );
    let closed_empty_schema = CelType::object(ObjectSchema::new().with_max_properties(0));
    let wrap_schema = CelType::object(
        ObjectSchema::new()
            .with_field("k", closed_empty_schema.clone())
            .with_max_properties(1),
    );
    let root_schema = CelType::object(
        ObjectSchema::new()
            .with_field("needle", needle_schema)
            .with_field("items", CelType::list_bounded(closed_empty_schema, 1))
            .with_field("wrap", wrap_schema),
    );
    let env = CompileEnv::new(root_schema);
    let doc =
        DynDoc::parse_str(r#"{"needle":{"a":1,"b":2},"items":[{}],"wrap":{"k":{}}}"#).unwrap();
    let mut scratch = EvalScratch::new();

    // 1. Exact Astra 6.2 R19 repro: `self.items in [[self.needle]]`.
    let repro_prog = CompiledProgram::compile("self.items in [[self.needle]]", &env).unwrap();
    let repro_out = repro_prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(repro_out.value, EvalValue::Bool(true));
    assert_eq!(
        repro_out.cost_used, 32,
        "exact R19 repro runtime cost should be 32"
    );
    assert!(
        repro_prog.estimated_cost().max >= 32,
        "R20 repro static max {} must be >= 32",
        repro_prog.estimated_cost().max
    );
    assert!(
        repro_out.cost_used <= repro_prog.estimated_cost().max,
        "R20 repro runtime {} > static max {}",
        repro_out.cost_used,
        repro_prog.estimated_cost().max
    );

    // 2. Direct and nested list/object/map equality in both operand orders.
    for (label, expr) in [
        ("direct_list_doc_lhs", "self.items == [self.needle]"),
        ("direct_list_doc_rhs", "[self.needle] == self.items"),
        ("nested_list_lhs", "[self.items] == [[self.needle]]"),
        ("nested_list_rhs", "[[self.needle]] == [self.items]"),
        ("nested_ne_lhs", "[self.items] != [[self.needle]]"),
        ("map_object_doc_lhs", "self.wrap == {'k': self.needle}"),
        ("map_object_doc_rhs", "{'k': self.needle} == self.wrap"),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let out = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        let expected = label != "nested_ne_lhs";
        assert_eq!(out.value, EvalValue::Bool(expected), "{label}: {expr}");
        assert!(
            out.cost_used <= prog.estimated_cost().max,
            "R20 {label} runtime {} > static max {} for {expr}",
            out.cost_used,
            prog.estimated_cost().max
        );
    }

    // 3. `indexOf` / `lastIndexOf` in both operand orders.
    for (label, expr) in [
        (
            "index_of_nested_needle",
            "[[self.needle]].indexOf(self.items)",
        ),
        (
            "index_of_nested_items",
            "[self.items].indexOf([self.needle])",
        ),
        (
            "last_index_of_nested_needle",
            "[[self.needle]].lastIndexOf(self.items)",
        ),
        (
            "last_index_of_nested_items",
            "[self.items].lastIndexOf([self.needle])",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let out = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(out.value, EvalValue::Int(0), "{label}: {expr}");
        assert!(
            out.cost_used <= prog.estimated_cost().max,
            "R20 {label} runtime {} > static max {} for {expr}",
            out.cost_used,
            prog.estimated_cost().max
        );
    }

    // 4. `distinct()` over nested lists in both orders.
    for (label, expr) in [
        (
            "distinct_items_first",
            "[self.items, [self.needle]].distinct().size()",
        ),
        (
            "distinct_needle_first",
            "[[self.needle], self.items].distinct().size()",
        ),
    ] {
        let prog = CompiledProgram::compile(expr, &env)
            .unwrap_or_else(|e| panic!("compile failed for {label} ({expr}): {e}"));
        let out = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("eval failed for {label} ({expr}): {e}"));
        assert_eq!(out.value, EvalValue::Int(1), "{label}: {expr}");
        assert!(
            out.cost_used <= prog.estimated_cost().max,
            "R20 {label} runtime {} > static max {} for {expr}",
            out.cost_used,
            prog.estimated_cost().max
        );
    }
}

/// Kubernetes `MutatingAdmissionPolicy` message construction
/// (`Object{…}`, `Object.spec{…}`, `JSONPatch{…}`) desugars to string-keyed
/// maps over `dyn` variables.
#[test]
fn message_construction_desugars_to_string_keyed_maps() {
    let env = CompileEnv::new(CelType::Dyn)
        .without_old_self()
        .with_var("object", CelType::Dyn);
    let prog = CompiledProgram::compile(
        "Object{metadata: Object.metadata{labels: {'a': 'b'}}, spec: Object.spec{replicas: object.spec.replicas + 1,}}",
        &env,
    )
    .expect("compile");
    let obj = DynDoc::parse_str(r#"{"spec": {"replicas": 2}}"#).unwrap();
    let null = DynDoc::parse_str("null").unwrap();
    let extra = [ExtraVar {
        name: "object",
        value: obj.root_ref(),
        schema: None,
    }];
    let mut scratch = EvalScratch::new();
    let ctx = EvalContext::new(null.root_ref(), None).with_extra_vars(&extra);
    let out = prog.eval_with_context(&ctx, &mut scratch).unwrap().value;
    let EvalValue::Map(entries) = out else {
        panic!("expected map, got {out:?}");
    };
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].0, EvalValue::String("metadata".to_owned()));
    let EvalValue::Map(spec) = &entries[1].1 else {
        panic!("expected spec map");
    };
    assert_eq!(
        spec[0],
        (EvalValue::String("replicas".to_owned()), EvalValue::Int(3))
    );

    let patch = CompiledProgram::compile(
        "[JSONPatch{op: 'add', path: '/metadata/labels/x', value: 'y'}]",
        &env,
    )
    .expect("compile JSONPatch");
    let out = patch.eval_with_context(&ctx, &mut scratch).unwrap().value;
    let EvalValue::List(ops) = out else {
        panic!("expected list");
    };
    assert_eq!(ops.len(), 1);

    for bad in [
        "Object{1: 2}",
        "Object{a 1}",
        "Object.{a: 1}",
        "Object{a: 1",
    ] {
        assert!(CompiledProgram::compile(bad, &env).is_err(), "{bad}");
    }
}

/// Only `Object`, `Object.<path>` and `JSONPatch` message types can be constructed; any other
/// `Name{…}` / `Name.x{…}` is a compile-time syntax error naming the type.
#[test]
fn message_construction_rejects_unknown_message_types() {
    let env = CompileEnv::new(CelType::Dyn)
        .without_old_self()
        .with_var("object", CelType::Dyn);
    for (bad, name) in [
        ("Objekt{a: 1}", "Objekt"),
        ("JSONPatch.x{}", "JSONPatch.x"),
        ("foo{}", "foo"),
        ("Objekt.spec{a: 1}", "Objekt.spec"),
        ("[1, object{a: 1}]", "object"),
    ] {
        let err = CompiledProgram::compile(bad, &env).expect_err(bad);
        assert_eq!(err.kind(), CelErrorKind::SyntaxError, "{bad}: {err}");
        assert!(
            err.message().contains("unknown message type"),
            "{bad}: {err}"
        );
        assert!(err.message().ends_with(name), "{bad}: {err}");
    }
    for good in [
        "Object{}",
        "Object.spec.template{a: 1}",
        "JSONPatch{op: 'add', path: '/a', value: 1}",
        "Object{spec: Object.spec{replicas: object.spec.replicas}}",
    ] {
        CompiledProgram::compile(good, &env).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
}

fn charged_env() -> CompileEnv {
    CompileEnv::new(CelType::Dyn)
        .without_old_self()
        .with_var("object", CelType::Dyn)
}

/// `eval_with_context_charged` reports the runtime cost consumed on success AND failure.
#[test]
fn eval_with_context_charged_reports_cost_on_failure() {
    let env = charged_env();
    let obj = DynDoc::parse_str(r#"{"spec": {"replicas": 2}}"#).unwrap();
    let null = DynDoc::parse_str("null").unwrap();
    let extra = [ExtraVar {
        name: "object",
        value: obj.root_ref(),
        schema: None,
    }];
    let mut scratch = EvalScratch::new();
    let ctx = EvalContext::new(null.root_ref(), None).with_extra_vars(&extra);

    for failing in [
        "[1, 2, 3].map(x, x * 2).size() > 0 && 1 / 0 == 1",
        "[1, 2, 3].map(x, x * 2).size() > 0 && object.missing == 1",
    ] {
        let prog = CompiledProgram::compile(failing, &env).expect(failing);
        let (res, cost) = prog.eval_with_context_charged(&ctx, &mut scratch);
        assert!(res.is_err(), "{failing}: {res:?}");
        assert!(cost > 0, "{failing}: cost {cost}");
        // The plain entry point still fails identically.
        assert!(prog.eval_with_context(&ctx, &mut scratch).is_err());
    }

    // Success: identical value and cost as `eval_with_context`.
    let ok = CompiledProgram::compile("[1, 2, 3].map(x, x * object.spec.replicas)", &env).unwrap();
    let (res, cost) = ok.eval_with_context_charged(&ctx, &mut scratch);
    let outcome = ok.eval_with_context(&ctx, &mut scratch).unwrap();
    assert_eq!(res.unwrap(), outcome.value);
    assert_eq!(cost, outcome.cost_used);
    assert!(cost > 0);

    // Budget exhaustion: charged cost is at least the budget.
    let ctx_small = ctx.with_cost_budget(5);
    let heavy =
        CompiledProgram::compile("[1, 2, 3, 4, 5, 6].map(x, x * 2).size() > 0", &env).unwrap();
    let (res, cost) = heavy.eval_with_context_charged(&ctx_small, &mut scratch);
    assert_eq!(res.unwrap_err().kind(), CelErrorKind::CostBudgetExceeded);
    assert!(cost >= 5, "cost {cost}");
}

/// `selected_fields` discovers `ident.f` / `has(ident.f)` / `ident.?f` / `ident['f']`
/// syntactically, ignoring string literals and shadowing comprehension variables.
#[test]
fn selected_fields_discovers_ast_field_references() {
    let env = CompileEnv::new(CelType::Dyn)
        .without_old_self()
        .with_var("variables", CelType::Dyn)
        .with_var("object", CelType::Dyn);
    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let fields = |src: &str| {
        CompiledProgram::compile_with_config(src, &env, &cfg)
            .unwrap_or_else(|e| panic!("{src}: {e}"))
            .selected_fields("variables")
    };
    assert_eq!(fields("variables . limit > 1"), ["limit"]);
    assert_eq!(fields("'variables.x' == variables.y"), ["y"]);
    assert_eq!(
        fields("has(variables.a) && variables['b'] == 1"),
        ["a", "b"]
    );
    assert_eq!(
        fields("variables.?c.orValue(0) == variables.a && variables.c == 1 && variables.d.e == 1"),
        ["c", "a", "d"]
    );
    // Dynamic index and non-literal keys are not references; the index expression is scanned.
    assert_eq!(
        fields("variables[object.k] == variables[variables.z]"),
        ["z"]
    );
    // Shadowing comprehension variable: the body is skipped, the range is not.
    assert_eq!(
        fields("variables.items.all(variables, variables.ok) && object.spec.x == 1"),
        ["items"]
    );
    assert_eq!(fields("object.list.exists(v, v == variables.w)"), ["w"]);
    assert!(fields("object.variables.x == 1").is_empty());
    assert!(fields("[1].map(x, x)").is_empty());
}

/// Recording test authorizer: allows `get`/`list`, denies others with a reason, errors for
/// resource `broken`.
#[derive(Default)]
struct RecordingAuthz {
    seen: std::sync::Mutex<Vec<rk_cel::AuthzCheck>>,
}

impl rk_cel::CelAuthorizer for RecordingAuthz {
    fn authorize(&self, check: &rk_cel::AuthzCheck) -> rk_cel::AuthzDecision {
        self.seen.lock().unwrap().push(check.clone());
        if check.resource == "broken" {
            return rk_cel::AuthzDecision {
                allowed: false,
                reason: String::new(),
                error: "boom".to_owned(),
            };
        }
        let allowed = matches!(check.verb.as_str(), "get" | "list");
        rk_cel::AuthzDecision {
            allowed,
            reason: if allowed { "ok" } else { "nope" }.to_owned(),
            error: String::new(),
        }
    }
}

fn authz_env() -> CompileEnv {
    CompileEnv::new(CelType::Dyn)
        .without_old_self()
        .with_var("authorizer", CelType::Dyn)
}

fn authz_eval(src: &str, authz: Option<&RecordingAuthz>) -> Result<EvalValue, rk_cel::CelError> {
    let prog = CompiledProgram::compile(src, &authz_env()).unwrap_or_else(|e| panic!("{src}: {e}"));
    let null = DynDoc::parse_str("null").unwrap();
    let mut scratch = EvalScratch::new();
    let mut ctx = EvalContext::new(null.root_ref(), None);
    if let Some(a) = authz {
        ctx = ctx.with_authorizer(a);
    }
    prog.eval_with_context(&ctx, &mut scratch).map(|o| o.value)
}

/// Kubernetes CEL `authorizer` library: builders, decisions, host hook, error paths.
#[test]
fn authorizer_library_consults_host_hook() {
    let env = authz_env();
    let typed = |src: &str| {
        CompiledProgram::compile(src, &env)
            .unwrap_or_else(|e| panic!("{src}: {e}"))
            .result_type()
            .clone()
    };
    assert_eq!(
        typed("authorizer.group('').resource('pods').check('get').allowed()"),
        CelType::Bool
    );
    assert_eq!(
        typed("authorizer.path('/x').check('get').errored()"),
        CelType::Bool
    );
    assert!(matches!(
        typed("authorizer.group('').resource('pods').check('get').reason()"),
        CelType::String { .. }
    ));
    assert!(matches!(
        typed("authorizer.path('/x').check('get').error()"),
        CelType::String { .. }
    ));
    assert!(CompiledProgram::compile("authorizer.group(1)", &env).is_err());
    assert!(CompiledProgram::compile("authorizer.serviceAccount('ns')", &env).is_err());
    assert!(
        CompiledProgram::compile("authorizer.path('/x').check('get').allowed(1)", &env).is_err()
    );

    let authz = RecordingAuthz::default();

    // Full resource check.
    let v = authz_eval(
        "authorizer.group('apps').resource('deployments').subresource('scale')\
         .namespace('ns1').name('web').check('update').allowed()",
        Some(&authz),
    )
    .unwrap();
    assert_eq!(v, EvalValue::Bool(false));
    let last = authz.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        last,
        rk_cel::AuthzCheck {
            service_account: None,
            path: None,
            group: "apps".to_owned(),
            resource: "deployments".to_owned(),
            subresource: "scale".to_owned(),
            namespace: "ns1".to_owned(),
            name: "web".to_owned(),
            verb: "update".to_owned(),
        }
    );

    // Denied decision accessors.
    let v = authz_eval(
        "authorizer.group('').resource('pods').check('delete').reason()",
        Some(&authz),
    )
    .unwrap();
    assert_eq!(v, EvalValue::String("nope".to_owned()));
    let v = authz_eval(
        "authorizer.group('').resource('pods').check('delete').errored()",
        Some(&authz),
    )
    .unwrap();
    assert_eq!(v, EvalValue::Bool(false));

    // Non-resource path check.
    let v = authz_eval(
        "authorizer.path('/healthz').check('get').allowed()",
        Some(&authz),
    )
    .unwrap();
    assert_eq!(v, EvalValue::Bool(true));
    let last = authz.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last.path.as_deref(), Some("/healthz"));
    assert_eq!(last.verb, "get");
    assert!(last.group.is_empty() && last.resource.is_empty());

    // Service-account impersonation.
    let v = authz_eval(
        "authorizer.serviceAccount('kube-system', 'ctrl').group('').resource('pods')\
         .namespace('default').check('list').allowed() && \
         authorizer.serviceAccount('kube-system', 'ctrl').group('').resource('pods')\
         .check('list').reason() == 'ok'",
        Some(&authz),
    )
    .unwrap();
    assert_eq!(v, EvalValue::Bool(true));
    let last = authz.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        last.service_account,
        Some(("kube-system".to_owned(), "ctrl".to_owned()))
    );
    assert_eq!(last.resource, "pods");

    // Errored decision.
    let v = authz_eval(
        "authorizer.group('').resource('broken').check('get').errored()",
        Some(&authz),
    )
    .unwrap();
    assert_eq!(v, EvalValue::Bool(true));
    let v = authz_eval(
        "authorizer.group('').resource('broken').check('get').error()",
        Some(&authz),
    )
    .unwrap();
    assert_eq!(v, EvalValue::String("boom".to_owned()));
    let v = authz_eval(
        "authorizer.group('').resource('broken').check('get').allowed()",
        Some(&authz),
    )
    .unwrap();
    assert_eq!(v, EvalValue::Bool(false));

    // Wrong builder stage: evaluation errors, never panics; only the two valid inner
    // `.check('get')` calls below reach the hook.
    let before = authz.seen.lock().unwrap().len();
    for bad in [
        "authorizer.check('get')",
        "authorizer.group('').check('get')",
        "authorizer.resource('pods')",
        "authorizer.path('/x').resource('pods')",
        "authorizer.group('').resource('pods').allowed()",
        "authorizer.group('').resource('pods').check('get').check('get')",
        "authorizer.group('').resource('pods').check('get').name('x')",
        "authorizer.allowed()",
    ] {
        assert!(authz_eval(bad, Some(&authz)).is_err(), "{bad}");
    }
    assert_eq!(authz.seen.lock().unwrap().len(), before + 2);

    // No host hook bound.
    let err = authz_eval(
        "authorizer.group('').resource('pods').check('get').allowed()",
        None,
    )
    .unwrap_err();
    assert!(
        err.message()
            .contains("authorizer is not available in this context"),
        "{err}"
    );
}

/// R2 P1 #13: Kubernetes CEL `semver` library (`semver`, `isSemver`,
/// `major/minor/patch`, `isGreaterThan/isLessThan/compareTo`, precedence
/// equality ignoring build metadata), plus a per-evaluation `ExtraVar`
/// runtime schema that surfaces a `Dyn`-declared string as a typed
/// `kubernetes.Semver` (DRA `DeviceAttribute.version`).
#[test]
fn semver_library_and_runtime_typed_extra_var() {
    for (expr, want) in [
        (
            "semver('1.2.3').major() == 1 && semver('1.2.3').patch() == 3",
            true,
        ),
        ("semver('1.2.3').isGreaterThan(semver('1.2.3-rc.1'))", true),
        (
            "semver('1.0.0-alpha').isLessThan(semver('1.0.0-alpha.1'))",
            true,
        ),
        ("semver('1.10.0').compareTo(semver('1.9.0')) == 1", true),
        ("semver('1.0.0+a') == semver('1.0.0+b')", true),
        ("isSemver('1.2') == false && isSemver('v1.2', true)", true),
        ("semver('v01.2', true) == semver('1.2.0')", true),
    ] {
        assert_eq!(eval_bool_dyn(expr, "{}"), want, "{expr}");
    }
    // Strict parse failure is a runtime error (never silently false).
    let env = CompileEnv::new(CelType::Dyn).without_old_self();
    let bad = CompiledProgram::compile("semver('01.2.3').major() == 1", &env).unwrap();
    let doc = DynDoc::parse_str("{}").unwrap();
    let mut scratch = EvalScratch::new();
    assert!(
        bad.eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .is_err()
    );
    // Type errors are compile-time errors.
    assert!(
        CompiledProgram::compile("semver('1.0.0').isGreaterThan(quantity('1'))", &env).is_err()
    );

    // Runtime-typed extra var: `device.attributes.d.ver` declared `Dyn`.
    let attr_map = CelType::map(
        CelType::string(),
        CelType::map(CelType::string(), CelType::Dyn),
    );
    let env = CompileEnv::new(CelType::Dyn).without_old_self().with_var(
        "device",
        CelType::object(rk_cel::ObjectSchema::new().with_field("attributes", attr_map)),
    );
    let prog = CompiledProgram::compile(
        "device.attributes['d'].ver.isGreaterThan(semver('1.2.0')) && device.attributes['d'].ver == semver('1.3.0')",
        &env,
    )
    .unwrap();
    let dev = DynDoc::parse_str(r#"{"attributes":{"d":{"ver":"1.3.0"}}}"#).unwrap();
    let runtime = CelType::object(rk_cel::ObjectSchema::new().with_field(
        "attributes",
        CelType::object(rk_cel::ObjectSchema::new().with_field(
            "d",
            CelType::object(rk_cel::ObjectSchema::new().with_field("ver", CelType::Semver)),
        )),
    ));
    let null = DynDoc::parse_str("null").unwrap();
    let typed = [ExtraVar {
        name: "device",
        value: dev.root_ref(),
        schema: Some(&runtime),
    }];
    let ctx = EvalContext::new(null.root_ref(), None).with_extra_vars(&typed);
    assert_eq!(
        prog.eval_with_context(&ctx, &mut scratch).unwrap().value,
        EvalValue::Bool(true)
    );
    // Without the runtime schema the attribute is a plain string: comparing
    // it as a semver is an error, never a silent `false`.
    let untyped = [ExtraVar {
        name: "device",
        value: dev.root_ref(),
        schema: None,
    }];
    let ctx = EvalContext::new(null.root_ref(), None).with_extra_vars(&untyped);
    let cmp_only = CompiledProgram::compile(
        "device.attributes['d'].ver.isGreaterThan(semver('1.2.0'))",
        &env,
    )
    .unwrap();
    assert!(cmp_only.eval_with_context(&ctx, &mut scratch).is_err());
}

/// R4 P1-9: an object schema flagged `with_default_empty_map` models the
/// Kubernetes DRA `device.attributes` / `device.capacity` mapper, whose
/// `Find` returns an empty map with `found = true` for an absent domain.
/// CEL's presence qualifier (`has(m.key)`) uses that `Find` result, so the
/// presence test is `true`; the `in` operator uses `Contains` on the wrapped
/// map and keeps reporting real membership.
#[test]
fn r4_p1_9_default_empty_map_presence_test_follows_find_not_membership() {
    let domain_map = |value: CelType| CelType::map(CelType::string(), value);
    let env = CompileEnv::new(CelType::Dyn).without_old_self().with_var(
        "device",
        CelType::object(
            ObjectSchema::new()
                .with_field(
                    "attributes",
                    domain_map(CelType::map(CelType::string(), CelType::Dyn)),
                )
                .with_field(
                    "capacity",
                    domain_map(CelType::map(CelType::string(), CelType::Quantity)),
                )
                .with_field(
                    "plain",
                    domain_map(CelType::map(CelType::string(), CelType::Dyn)),
                ),
        ),
    );
    let dev = DynDoc::parse_str(
        r#"{"attributes":{"published":{"model":"H100"}},
            "capacity":{"published":{"memory":"80Gi"}},
            "plain":{"published":{"model":"H100"}}}"#,
    )
    .unwrap();
    let runtime = CelType::object(
        ObjectSchema::new()
            .with_field(
                "attributes",
                CelType::object(
                    ObjectSchema::new()
                        .with_field(
                            "published",
                            CelType::object(
                                ObjectSchema::new().with_field("model", CelType::string()),
                            ),
                        )
                        .with_default_empty_map(true),
                ),
            )
            .with_field(
                "capacity",
                CelType::object(
                    ObjectSchema::new()
                        .with_additional_properties(CelType::map(
                            CelType::string(),
                            CelType::Quantity,
                        ))
                        .with_default_empty_map(true),
                ),
            )
            // Same shape WITHOUT the flag: ordinary CEL map semantics.
            .with_field(
                "plain",
                CelType::object(
                    ObjectSchema::new()
                        .with_additional_properties(CelType::map(CelType::string(), CelType::Dyn)),
                ),
            ),
    );
    let null = DynDoc::parse_str("null").unwrap();
    let vars = [ExtraVar {
        name: "device",
        value: dev.root_ref(),
        schema: Some(&runtime),
    }];
    let ctx = EvalContext::new(null.root_ref(), None).with_extra_vars(&vars);
    let mut scratch = EvalScratch::new();
    let mut run = |expr: &str| -> Result<EvalValue, rk_cel::CelError> {
        let prog = CompiledProgram::compile(expr, &env).expect(expr);
        scratch.reset();
        prog.eval_with_context(&ctx, &mut scratch).map(|o| o.value)
    };
    for (expr, want) in [
        // Presence follows the mapper's `Find` (default applied) ...
        ("has(device.attributes.unpublished)", true),
        ("has(device.capacity.unpublished)", true),
        ("has(device.attributes.published)", true),
        ("has(device.capacity.published)", true),
        // ... while `in` keeps testing actual membership, in the same expression too.
        (r#""unpublished" in device.attributes"#, false),
        (r#""unpublished" in device.capacity"#, false),
        (r#""published" in device.attributes"#, true),
        (r#""published" in device.capacity"#, true),
        (
            r#"has(device.attributes.unpublished) && !("unpublished" in device.attributes)"#,
            true,
        ),
        (
            r#"has(device.capacity.unpublished) && !("unpublished" in device.capacity)"#,
            true,
        ),
        // The defaulted domain is an EMPTY map: nothing is present inside it.
        ("has(device.attributes.unpublished.model)", false),
        ("has(device.capacity.unpublished.memory)", false),
        ("has(device.attributes.published.model)", true),
        ("size(device.attributes.unpublished) == 0", true),
        // Optional selection agrees with the presence test.
        ("device.attributes.?unpublished.hasValue()", true),
        // A map without the default keeps ordinary presence semantics.
        ("has(device.plain.unpublished)", false),
        ("has(device.plain.published)", true),
        (r#""unpublished" in device.plain"#, false),
    ] {
        assert_eq!(run(expr).expect(expr), EvalValue::Bool(want), "{expr}");
    }
    // A missing key INSIDE a defaulted domain is still a runtime error.
    assert!(run(r#"device.attributes.unpublished.model == "x""#).is_err());
    assert!(run(r#"device.plain.unpublished.model == "x""#).is_err());
}

/// `rk-scheduler-preemption-dra` R4 (non-blocking): a numeric pre-release
/// identifier above `u64::MAX` is not a semantic version, as `blang/semver`
/// (`NewPRVersion` → `strconv.ParseUint(s, 10, 64)`), which backs upstream's
/// CEL `isSemver` / `semver`. Alphanumeric and build identifiers are never
/// read as numbers.
#[test]
fn r4_semver_numeric_prerelease_identifier_must_fit_u64() {
    for (expr, want) in [
        ("isSemver('1.0.0-18446744073709551615')", true),
        ("isSemver('1.0.0-18446744073709551616')", false),
        ("isSemver('1.0.0-rc.99999999999999999999')", false),
        ("isSemver('v1-99999999999999999999', true)", false),
        ("isSemver('1.0.0-99999999999999999999a')", true),
        ("isSemver('1.0.0+99999999999999999999')", true),
    ] {
        assert_eq!(eval_bool_dyn(expr, "{}"), want, "{expr}");
    }
    let env = CompileEnv::new(CelType::Dyn).without_old_self();
    let bad = CompiledProgram::compile("semver('1.0.0-18446744073709551616').major() == 1", &env)
        .unwrap();
    let doc = DynDoc::parse_str("{}").unwrap();
    let mut scratch = EvalScratch::new();
    assert!(
        bad.eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .is_err()
    );
}

#[test]
fn r6_p1_12_cel_bind_lazy_init_and_scoping() {
    let env = CompileEnv::new(CelType::Dyn).with_cel_bind();
    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let doc = DynDoc::parse_str(r#"{"driver": "gpu.example.com", "present": 42}"#).unwrap();
    let mut scratch = EvalScratch::new();
    let ctx = EvalContext::new(doc.root_ref(), None);

    let mut run = |expr: &str| {
        let prog = CompiledProgram::compile_with_config(expr, &env, &cfg)
            .unwrap_or_else(|e| panic!("{expr}: {e}"));
        scratch.reset();
        prog.eval_with_context(&ctx, &mut scratch).map(|o| o.value)
    };

    // Unused failing initializer MUST NOT fail an otherwise true expression.
    assert_eq!(
        run("cel.bind(x, self.missing_field, true)").unwrap(),
        EvalValue::Bool(true)
    );
    assert_eq!(
        run("cel.bind(x, 1 / 0, self.driver == 'gpu.example.com')").unwrap(),
        EvalValue::Bool(true)
    );
    // Short-circuited reference MUST NOT evaluate failing initializer.
    assert_eq!(
        run("cel.bind(x, self.missing_field, has(self.missing_field) && x == 1)").unwrap(),
        EvalValue::Bool(false)
    );
    assert_eq!(
        run("cel.bind(x, self.missing_field, !has(self.missing_field) || x == 1)").unwrap(),
        EvalValue::Bool(true)
    );
    // Used failing initializer MUST still fail.
    assert!(run("cel.bind(x, self.missing_field, x == 1)").is_err());
    // Used valid initializer works and is memoized across multiple uses.
    assert_eq!(
        run("cel.bind(v, self.present + 1, v + v == 86)").unwrap(),
        EvalValue::Bool(true)
    );
    // Lexical scoping: inner shadowing does NOT capture outer lazy init.
    assert_eq!(
        run("cel.bind(x, 1, cel.bind(y, x + 1, cel.bind(x, 100, y == 2)))").unwrap(),
        EvalValue::Bool(true)
    );
    // Self-shadowing initializer sees outer binding, not itself.
    assert_eq!(
        run("cel.bind(x, 10, cel.bind(x, x + 5, x == 15))").unwrap(),
        EvalValue::Bool(true)
    );
}

#[test]
fn r6_p1_13_two_var_comprehensions_and_sort_by() {
    let env = CompileEnv::new(CelType::Dyn).without_old_self();
    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let doc = DynDoc::parse_str(
        r#"{"attributes": {"gpu.example.com": {"model": "h100", "count": 4}, "empty": {}}, "nums": [3, 1, 2]}"#,
    )
    .unwrap();
    let mut scratch = EvalScratch::new();
    let ctx = EvalContext::new(doc.root_ref(), None);

    let mut run = |expr: &str| {
        let prog = CompiledProgram::compile_with_config(expr, &env, &cfg)
            .unwrap_or_else(|e| panic!("{expr}: {e}"));
        scratch.reset();
        prog.eval_with_context(&ctx, &mut scratch).map(|o| o.value)
    };

    for (expr, want) in [
        ("self.attributes.all(domain, attrs, size(attrs) >= 0)", true),
        ("self.attributes.all(domain, attrs, size(attrs) > 0)", false),
        (
            "self.attributes.exists(domain, attrs, domain == 'gpu.example.com' && attrs.model == 'h100')",
            true,
        ),
        (
            "self.attributes.exists_one(domain, attrs, size(attrs) == 0)",
            true,
        ),
        (
            "self.attributes.existsOne(domain, attrs, size(attrs) > 0)",
            true,
        ),
        ("[10, 20, 30].all(i, v, v == (i + 1) * 10)", true),
        ("[10, 20, 30].exists(i, v, i == 1 && v == 20)", true),
        ("[10, 20, 30].exists_one(i, v, i == 2 && v == 30)", true),
        ("[1, 2, 3].transformList(i, v, i + v) == [1, 3, 5]", true),
        (
            "[1, 2, 3].transformList(i, v, i % 2 == 0, v * 10) == [10, 30]",
            true,
        ),
        (
            "{'a': 1, 'b': 2}.transformList(k, v, k + ':' + string(v)).sort() == ['a:1', 'b:2']",
            true,
        ),
        (
            "{'a': 1, 'b': 2}.transformMap(k, v, v * 10) == {'a': 10, 'b': 20}",
            true,
        ),
        (
            "{'a': 1, 'b': 2}.transformMap(k, v, v > 1, v * 10) == {'b': 20}",
            true,
        ),
        ("[10, 20].transformMap(i, v, v + i) == {0: 10, 1: 21}", true),
        (
            "{'a': 'x', 'b': 'y'}.transformMapEntry(k, v, {v: k}) == {'x': 'a', 'y': 'b'}",
            true,
        ),
        (
            "{'a': 'x', 'b': 'y'}.transformMapEntry(k, v, k == 'a', {v: k}) == {'x': 'a'}",
            true,
        ),
        ("[2, 1].sortBy(x, x)[0] == 1", true),
        ("[2, 1, 3].sortBy(x, -x) == [3, 2, 1]", true),
        ("self.nums.sort() == [1, 2, 3]", true),
        (
            "['bb', 'a', 'ccc'].sortBy(s, size(s)) == ['a', 'bb', 'ccc']",
            true,
        ),
        ("[].sortBy(x, x) == []", true),
    ] {
        assert_eq!(
            run(expr).unwrap_or_else(|e| panic!("{expr}: {e}")),
            EvalValue::Bool(want),
            "{expr}"
        );
    }

    // Duplicate key in transformMapEntry fails at runtime.
    assert!(
        run("{'a': 'dup', 'b': 'dup'}.transformMapEntry(k, v, {v: k})").is_err(),
        "duplicate key in transformMapEntry must fail"
    );

    // Duplicate iter var names fail at compile time.
    assert!(
        CompiledProgram::compile("{'a': 1}.all(x, x, true)", &env).is_err(),
        "duplicate two-var iter var must fail"
    );

    // celgo_max_cost parity in the shared DRA device selector environment.
    let dra_env = CompileEnv::dra_device_selector();
    let cfg = CompileConfig {
        static_cost_budget: u64::MAX,
        ..CompileConfig::default()
    };
    let p_all = CompiledProgram::compile_with_config(
        "device.attributes.all(domain, attrs, size(attrs) >= 0)",
        &dra_env,
        &cfg,
    )
    .unwrap();
    let cost_all = p_all.celgo_max_cost(&dra_env, 64).unwrap();
    assert!(cost_all > 0 && cost_all < 1_000_000, "cost_all={cost_all}");

    let p_sort =
        CompiledProgram::compile_with_config("[2, 1].sortBy(x, x)[0] == 1", &dra_env, &cfg)
            .unwrap();
    let cost_sort = p_sort.celgo_max_cost(&dra_env, 64).unwrap();
    assert!(
        cost_sort > 0 && cost_sort < 1_000_000,
        "cost_sort={cost_sort}"
    );

    // Unbounded/huge sortBy exceeds DRA cost budget (1_000_000).
    let p_big_sort = CompiledProgram::compile_with_config(
        "lists.range(2000).sortBy(x, x)[0] == 0",
        &dra_env,
        &cfg,
    )
    .unwrap();
    let cost_big_sort = p_big_sort.celgo_max_cost(&dra_env, 64).unwrap();
    assert!(
        cost_big_sort > 1_000_000,
        "expected lists.range(2000).sortBy(...) > 1_000_000, got {cost_big_sort}"
    );
}

/// [Astra R6 P1-13] `transformMap` and `transformMapEntry` must run in linear
/// runtime cost under Kubernetes's `1,000,000` runtime cost budget (not quadratic
/// key scanning), while `transformMapEntry` still rejects duplicate keys in O(1).
#[test]
fn r7_p1_13_transform_map_and_entry_linear_runtime_cost() {
    let env = CompileEnv::new(CelType::object(ObjectSchema::new()));
    let doc = DynDoc::parse(br#"{}"#).unwrap();
    let cfg = CompileConfig {
        runtime_cost_budget: 1_000_000,
        ..CompileConfig::default()
    };

    // 1. `size(lists.range(1500).transformMap(i, v, v)) == 1500` succeeds well
    //    under Kubernetes's 1,000,000 runtime cost budget (and static cost < 1M).
    let prog_map = CompiledProgram::compile_with_config(
        "size(lists.range(1500).transformMap(i, v, v)) == 1500",
        &env,
        &cfg,
    )
    .expect("compile transformMap(1500)");
    let static_map = prog_map.celgo_max_cost(&env, 64).unwrap();
    assert!(
        static_map < 1_000_000,
        "expected transformMap(1500) celgo static cost < 1_000_000, got {static_map}"
    );
    let mut scratch = EvalScratch::new();
    let out_map = prog_map
        .eval_with_context(
            &EvalContext::new(doc.root_ref(), None).with_cost_budget(1_000_000),
            &mut scratch,
        )
        .expect("transformMap(1500) must succeed within 1,000,000 runtime cost budget");
    assert_eq!(out_map.value, EvalValue::Bool(true));
    assert!(
        out_map.cost_used < 100_000,
        "expected linear runtime cost for transformMap(1500), got {}",
        out_map.cost_used
    );

    // Filtered transformMap over 1,500 items.
    let prog_map_filter = CompiledProgram::compile_with_config(
        "size(lists.range(1500).transformMap(i, v, i % 2 == 0, v * 2)) == 750",
        &env,
        &cfg,
    )
    .expect("compile transformMap filter(1500)");
    let out_filter = prog_map_filter
        .eval_with_context(
            &EvalContext::new(doc.root_ref(), None).with_cost_budget(1_000_000),
            &mut scratch,
        )
        .expect("filtered transformMap(1500) must succeed within budget");
    assert_eq!(out_filter.value, EvalValue::Bool(true));

    // 2. Large `transformMapEntry` with 1,500 integer entries AND 1,500 string
    //    entries both stay linear and well within 1,000,000 runtime cost budget.
    for expr in [
        "size(lists.range(1500).transformMapEntry(i, v, {i: v})) == 1500",
        "size(lists.range(1500).transformMapEntry(i, v, {'k' + string(i): v})) == 1500",
    ] {
        let prog = CompiledProgram::compile_with_config(expr, &env, &cfg)
            .unwrap_or_else(|e| panic!("compile {expr}: {e}"));
        let out = prog
            .eval_with_context(
                &EvalContext::new(doc.root_ref(), None).with_cost_budget(1_000_000),
                &mut scratch,
            )
            .unwrap_or_else(|e| panic!("eval {expr} must succeed within 1M budget: {e}"));
        assert_eq!(out.value, EvalValue::Bool(true), "{expr}");
        assert!(
            out.cost_used < 200_000,
            "expected linear runtime cost for {expr}, got {}",
            out.cost_used
        );
    }

    // 3. Duplicate key rejection in `transformMapEntry` (same type + cross-type int/uint).
    for dup_expr in [
        "lists.range(10).transformMapEntry(i, v, {i % 5: v})",
        "[0, 1].transformMapEntry(i, v, i == 0 ? {1: 'a'} : {1u: 'b'})",
    ] {
        let prog = CompiledProgram::compile_with_config(dup_expr, &env, &cfg)
            .unwrap_or_else(|e| panic!("compile {dup_expr}: {e}"));
        let err = prog
            .eval_with_context(
                &EvalContext::new(doc.root_ref(), None).with_cost_budget(1_000_000),
                &mut scratch,
            )
            .expect_err("duplicate key in transformMapEntry must fail");
        assert!(
            err.to_string().contains("key already exists"),
            "expected duplicate-key error for {dup_expr}, got: {err}"
        );
    }
}

/// [Astra R7 P1-7] `transformMapEntry` merges every entry of each per-item body map, and the
/// evaluator charges once per merged entry, so the static bound must scale with
/// `outer_size * body_map_size` (32 maps x 32 keys = 1,024 insertions, not 32).
#[test]
fn r8_p1_7_transform_map_entry_static_cost_bounds_actual_nested_map_insertions() {
    let inner = CelType::map_bounded(CelType::string_bounded(16), CelType::Int, 32);
    let env = CompileEnv::new(CelType::list_with_type(inner, CelListType::Atomic, 32));
    let maps: Vec<String> = (0..32)
        .map(|i| {
            let entries: Vec<String> = (0..32).map(|j| format!(r#""m{i}k{j}":{j}"#)).collect();
            format!("{{{}}}", entries.join(","))
        })
        .collect();
    let doc = DynDoc::parse_str(&format!("[{}]", maps.join(","))).unwrap();
    let prog = CompiledProgram::compile("self.transformMapEntry(i, v, v)", &env)
        .expect("compile transformMapEntry over bounded nested maps");
    let static_max_cost = prog.estimated_cost().max;
    let mut scratch = EvalScratch::new();
    let out = prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .expect("transformMapEntry over 32 x 32 distinct keys must evaluate");
    let actual_cost = out.cost_used;
    assert!(
        actual_cost >= 1_024,
        "evaluator must charge once per merged entry (1,024), got {actual_cost}"
    );
    assert!(
        actual_cost <= static_max_cost,
        "transformMapEntry runtime cost {actual_cost} > static max {static_max_cost}"
    );
    let size_prog = CompiledProgram::compile("size(self.transformMapEntry(i, v, v)) == 1024", &env)
        .expect("compile size(transformMapEntry)");
    let size_out = size_prog
        .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
        .unwrap();
    assert_eq!(size_out.value, EvalValue::Bool(true));
}
