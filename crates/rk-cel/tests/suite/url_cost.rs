//! Bounds of the URL accessors in rules (v1.38
//! `staging/src/k8s.io/apiserver/pkg/cel/library/cost.go`, `cost_test.go`
//! "getHostname result size" and neighbours).

use rk_cel::{CelErrorKind, CelType, CompileEnv, CompiledProgram, ObjectSchema};

fn env() -> CompileEnv {
    CompileEnv::new(CelType::object(
        ObjectSchema::new()
            .with_field("url", CelType::string_bounded(256))
            .with_field("any", CelType::string()),
    ))
}

fn cost(expression: &str) -> u64 {
    CompiledProgram::compile(expression, &env())
        .unwrap_or_else(|e| panic!("{expression}: {e}"))
        .estimated_cost()
        .max
}

/// An accessor used to return a string of unknown size, so that looking at
/// it cost as much as a string of 3 MiB and matching it was refused.
#[test]
fn accessors_are_no_longer_than_their_url() {
    for accessor in ["getScheme", "getHost", "getHostname", "getPort"] {
        let got = cost(&format!("url(self.url).{accessor}().contains('a')"));
        let own = cost("self.url.contains('a')");
        assert!(got <= own + 5, "{accessor}: {got}, the URL itself: {own}");
    }
    let path = cost("url(self.url).getEscapedPath().contains('a')");
    assert!(path > cost("url(self.url).getHost().contains('a')"));
    assert!(path <= 3 * cost("self.url.contains('a')") + 5, "{path}");

    let pattern = "a".repeat(400);
    cost(&format!("url(self.url).getHostname().matches('{pattern}')"));
}

/// A URL of any length still has accessors of any length.
#[test]
fn an_unbounded_url_bounds_nothing() {
    let any = cost("url(self.any).getHost().contains('a')");
    assert!(any >= cost("self.any.contains('a')"), "{any}");

    let pattern = "a".repeat(400);
    let rule = format!("url(self.any).getHostname().matches('{pattern}')");
    let refused = CompiledProgram::compile(&rule, &env()).unwrap_err();
    assert_eq!(refused.kind(), CelErrorKind::CostBudgetExceeded);
}

/// A URL out of a list has the size of its opaque type, which is no bound.
#[test]
fn a_url_out_of_a_list_bounds_nothing() {
    let listed = cost("[url(self.url)][0].getHost().contains('a')");
    assert!(listed > 1_000, "{listed}");
}
