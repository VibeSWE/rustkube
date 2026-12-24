//! Relational operators on NaN (cel-go v0.33 `common/stdlib/standard.go`,
//! vendored by Kubernetes v1.38).

use super::eval_bool_dyn;

/// NaN orders before, after and equal to nothing, whatever the type of the
/// other operand; earlier releases failed with "NaN values cannot be ordered".
#[test]
fn nan_compares_false() {
    for op in ["<", "<=", ">", ">="] {
        for other in ["1.0", "1", "1u", "double('NaN')", "double('Infinity')"] {
            for expression in [
                format!("double('NaN') {op} {other}"),
                format!("{other} {op} double('NaN')"),
            ] {
                assert!(!eval_bool_dyn(&expression, "{}"), "{expression}");
                assert!(
                    eval_bool_dyn(&format!("!({expression})"), "{}"),
                    "{expression}"
                );
            }
        }
    }
}

#[test]
fn numbers_still_compare_across_types() {
    for expression in [
        "1.5 > 1",
        "1 < 1.5",
        "2u >= 2.0",
        "2.0 <= 2u",
        "!(1.5 < 1)",
        "!(1 > 1.5)",
        "1.0 <= 1.0",
        "1.0 >= 1.0",
        "!(1.0 < 1.0)",
        "!(1.0 > 1.0)",
    ] {
        assert!(eval_bool_dyn(expression, "{}"), "{expression}");
    }
}
