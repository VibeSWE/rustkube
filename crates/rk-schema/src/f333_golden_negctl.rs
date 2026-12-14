//! F-333: `format` validation against upstream v1.37.3.
//!
//! `f333_formats_golden_{a,b}.tsv` is the differential corpus (`a`: chosen
//! edge cases and the int-or-string arm, `b`: seeded mutations of them).
//! Every line is
//! `<ok>\t<int-or-string>\t<format JSON>\t<value JSON>`, where `ok` is what
//! upstream's own `validation.NewSchemaValidator` + `ValidateCustomResource`
//! (apiextensions-apiserver v0.37.3 built with Go 1.26, the toolchain of
//! v1.37.3) returned for `{"type":"string","format":F}` (or
//! `{"x-kubernetes-int-or-string":true,"format":F}`) and that value.

use std::collections::HashMap;

use rk_dyndoc::DynDoc;

use crate::compile::CompiledSchema;

const GOLDEN: [&str; 2] = [
    include_str!("../tests/fixtures/f333_formats_golden_a.tsv"),
    include_str!("../tests/fixtures/f333_formats_golden_b.tsv"),
];

fn schema(union: bool, fmt_json: &str) -> CompiledSchema {
    let node = if union {
        format!(r#"{{"x-kubernetes-int-or-string":true,"format":{fmt_json}}}"#)
    } else {
        format!(r#"{{"type":"string","format":{fmt_json}}}"#)
    };
    CompiledSchema::from_json_str(&format!(
        r#"{{"type":"object","properties":{{"v":{node}}}}}"#
    ))
    .expect("schema compiles")
}

#[test]
fn f333_formats_match_upstream_golden_corpus() {
    let mut schemas: HashMap<(bool, String), CompiledSchema> = HashMap::new();
    let mut mismatches = Vec::new();
    let mut cases = 0usize;
    for line in GOLDEN
        .iter()
        .flat_map(|g| g.lines())
        .filter(|l| !l.is_empty())
    {
        let mut cols = line.splitn(4, '\t');
        let (Some(ok), Some(union), Some(fmt), Some(value)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            mismatches.push(format!("malformed golden line {line:?}"));
            continue;
        };
        let union = union == "1";
        let schema = schemas
            .entry((union, fmt.to_owned()))
            .or_insert_with(|| schema(union, fmt));
        let doc = DynDoc::parse_str(&format!(r#"{{"v":{value}}}"#)).expect("golden value parses");
        let errs = schema.validate(&doc);
        cases += 1;
        if errs.is_empty() != (ok == "1") {
            mismatches.push(format!(
                "format {fmt} union={union} value {value}: upstream ok={ok}, rk errors {errs:?}"
            ));
        }
    }
    assert!(cases > 1500, "golden corpus too small: {cases}");
    assert!(
        mismatches.is_empty(),
        "{} of {cases} cases differ from upstream:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}
