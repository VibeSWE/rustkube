//! `includes` (`kubernetes.lists` version 1), natively available since v1.37
//! and used by DRA selectors for list-valued attributes.

use super::{
    CelType, CompileEnv, CompiledProgram, DynDoc, EvalContext, EvalScratch, EvalValue,
    eval_bool_dyn,
};

const DOC: &str =
    r#"{"list": ["a", "b"], "one": "a", "n": 3, "nested": [[1], [2]], "m": {"k": 1}}"#;

/// Upstream `library/lists.go` examples and `TestIncludesCost` receivers.
#[test]
fn includes_finds_elements_and_equal_values() {
    for (expr, want) in [
        ("[1, 2, 3].includes(2)", true),
        ("[1, 2, 3].includes(4)", false),
        ("'model-a'.includes('model-a')", true),
        ("'model-a'.includes('model-b')", false),
        ("'model-a'.includes('model')", false),
        ("[].includes(1)", false),
        ("self.list.includes('b')", true),
        ("self.list.includes('c')", false),
        ("self.one.includes('a')", true),
        ("self.n.includes(3)", true),
        ("self.n.includes('3')", false),
        ("self.nested.includes([2])", true),
        ("self.nested.includes(2)", false),
        ("self.m.includes(self.m)", true),
        ("[semver('1.0.0+a')].includes(semver('1.0.0+b'))", true),
        ("semver('1.0.0').includes(semver('1.0.1'))", false),
        ("quantity('1k').includes(quantity('1000'))", true),
    ] {
        assert_eq!(eval_bool_dyn(expr, DOC), want, "{expr}");
    }
}

#[test]
fn includes_requires_one_argument() {
    let env = CompileEnv::default();
    for expr in ["[1].includes()", "[1].includes(1, 2)"] {
        assert!(CompiledProgram::compile(expr, &env).is_err(), "{expr}");
    }
}

#[test]
fn includes_runtime_cost_stays_within_the_estimate() {
    let env = CompileEnv::new(CelType::Int);
    let doc = DynDoc::parse_str("0").unwrap();
    let mut scratch = EvalScratch::new();
    for expr in [
        "lists.range(100).includes(99)",
        "(true ? [lists.range(100)] : {0: 0}).filter(x, true)[0].includes(99)",
        "[lists.range(50)].includes(lists.range(50))",
        "(true ? 'hello world' : [1, 2]).includes('hello world')",
        "self.includes(0)",
    ] {
        let prog = CompiledProgram::compile(expr, &env).unwrap_or_else(|e| panic!("{expr}: {e}"));
        let outcome = prog
            .eval_with_context(&EvalContext::new(doc.root_ref(), None), &mut scratch)
            .unwrap_or_else(|e| panic!("{expr}: {e}"));
        assert_eq!(outcome.value, EvalValue::Bool(true), "{expr}");
        assert!(
            outcome.cost_used <= prog.estimated_cost().max,
            "{expr}: runtime {} > static {}",
            outcome.cost_used,
            prog.estimated_cost().max
        );
    }
}
