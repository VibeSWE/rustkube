//! CustomResourceDefinition strategy warnings (F-333).
//!
//! Upstream accepts a CRD whose schema names a format it does not validate,
//! keeps the format, and ignores it when validating custom resources (see
//! [`rk_schema::formats`]). The write only warns:
//!
//! * create: `unrecognized format "<f>"` for every such format
//!   (`registry/customresourcedefinition/strategy.go:126-142`);
//! * update: only for a format the old object did not already have
//!   unrecognized (`strategy.go:168-197`), so an untouched CRD stays quiet.
//!
//! Formats are collected the way `getUnrecognizedFormatsInCRD`
//! (`strategy.go:210-230`) sees the internal object: when every version has a
//! semantically equal schema, the v1 → internal conversion keeps one shared
//! copy (`apis/apiextensions/v1/conversion.go:127-190`), so it is visited
//! once; otherwise each version's schema is visited. Equality is
//! [`crate::semantic::schemas_semantically_equal`], Go's `Semantic.DeepEqual`
//! on the decoded schemas (F-333 audit2 A2-08), so defaults spelled with
//! other key orders or number forms still count as one schema. The walk is
//! `validation.SchemaHas` (`apis/apiextensions/validation/validation.go:1661-1729`)
//! and the test per node is `GetUnrecognizedFormats`
//! (`pkg/apiserver/validation/formats.go:126-155`). Upstream walks
//! `properties` in Go map order (random); here they come in name order.

use std::collections::BTreeSet;

use rk_api_apiextensions::{
    CustomResourceDefinition, CustomResourceDefinitionSpec, JSONSchemaProps,
};
use rk_schema::formats::is_unrecognized_format;

use crate::semantic::schemas_semantically_equal;

/// Strategy `WarningsOnCreate`.
#[must_use]
pub fn warnings_on_create(crd: &CustomResourceDefinition) -> Vec<String> {
    unrecognized_formats(&crd.spec)
        .into_iter()
        .map(|f| warning(&f))
        .collect()
}

/// Strategy `WarningsOnUpdate`: only newly introduced unrecognized formats.
#[must_use]
pub fn warnings_on_update(
    crd: &CustomResourceDefinition,
    old: &CustomResourceDefinition,
) -> Vec<String> {
    let before: BTreeSet<String> = unrecognized_formats(&old.spec).into_iter().collect();
    unrecognized_formats(&crd.spec)
        .into_iter()
        .filter(|f| !before.contains(f))
        .map(|f| warning(&f))
        .collect()
}

/// `fmt.Sprintf("unrecognized format %q", f)` (`strategy.go:139,194`).
fn warning(format: &str) -> String {
    format!("unrecognized format {}", rk_api_meta::strconv_quote(format))
}

fn unrecognized_formats(spec: &CustomResourceDefinitionSpec) -> Vec<String> {
    let mut out = Vec::new();
    let versions = spec.versions.as_deref().unwrap_or_default();
    let identical = versions
        .windows(2)
        .all(|w| matches!(w, [a, b] if schemas_semantically_equal(a.schema.as_deref(), b.schema.as_deref())));
    let roots = versions
        .iter()
        .take(if identical { 1 } else { usize::MAX })
        .filter_map(|v| v.schema.as_deref()?.open_api_v3_schema.as_deref());
    for root in roots {
        collect(root, &mut out);
    }
    out
}

/// `SchemaHas` order (pre-order: the node, `items`, `allOf`, `anyOf`,
/// `oneOf`, `not`, `properties`, `additionalProperties`, `patternProperties`,
/// `additionalItems`, `definitions`, `dependencies`), with an explicit stack.
fn collect(root: &JSONSchemaProps, out: &mut Vec<String>) {
    let mut stack = vec![root];
    while let Some(s) = stack.pop() {
        if is_unrecognized_format(&s.type_, &s.format) {
            out.push(s.format.clone());
        }
        let mut children: Vec<&JSONSchemaProps> = Vec::new();
        if let Some(items) = s.items.as_deref() {
            children.extend(items.schema.as_deref());
            children.extend(&items.json_schemas);
        }
        children.extend(&s.all_of);
        children.extend(&s.any_of);
        children.extend(&s.one_of);
        children.extend(s.not.as_deref());
        children.extend(s.properties.iter().flat_map(|m| m.values()));
        children.extend(
            s.additional_properties
                .as_deref()
                .and_then(|a| a.schema.as_deref()),
        );
        children.extend(s.pattern_properties.iter().flat_map(|m| m.values()));
        children.extend(
            s.additional_items
                .as_deref()
                .and_then(|a| a.schema.as_deref()),
        );
        children.extend(s.definitions.iter().flat_map(|m| m.values()));
        children.extend(
            s.dependencies
                .iter()
                .flat_map(|m| m.values())
                .filter_map(|d| d.schema.as_deref()),
        );
        stack.extend(children.into_iter().rev());
    }
}

#[cfg(test)]
mod tests {
    use rk_api_apiextensions::CustomResourceDefinition;

    use super::{warnings_on_create, warnings_on_update};

    fn crd(versions: &[&str]) -> CustomResourceDefinition {
        let versions = versions
            .iter()
            .enumerate()
            .map(|(i, schema)| {
                format!(
                    r#"{{"name":"v{i}","served":true,"storage":{},"schema":{{"openAPIV3Schema":{schema}}}}}"#,
                    i == 0
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let json = format!(
            r#"{{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{{"name":"ws.example.com"}},"spec":{{"group":"example.com","scope":"Namespaced","names":{{"plural":"ws","kind":"W"}},"versions":[{versions}]}}}}"#
        );
        let mut w = Vec::new();
        rk_wire::decode_json(json.as_bytes(), &rk_wire::DecodeOptions::default(), &mut w)
            .expect("crd decodes")
    }

    const SCHEMA: &str = r#"{"type":"object","properties":{"spec":{"type":"object","properties":{"a":{"type":"string","format":"custom-x"},"b":{"type":"string","format":"date-time"},"c":{"x-kubernetes-int-or-string":true,"format":"int32"},"d":{"type":"integer","format":"date"},"e":{"type":"array","items":{"type":"string","format":"Date"}}}}}}"#;

    #[test]
    fn f333_unrecognized_formats_warn_like_upstream() {
        let one = crd(&[SCHEMA]);
        let want = [
            r#"unrecognized format "custom-x""#,
            r#"unrecognized format "int32""#,
            r#"unrecognized format "date""#,
            r#"unrecognized format "Date""#,
        ];
        assert_eq!(warnings_on_create(&one), want);
        // Identical version schemas are visited once (v1 → internal hoisting).
        assert_eq!(warnings_on_create(&crd(&[SCHEMA, SCHEMA])), want);
        // Differing schemas are visited per version.
        let other = r#"{"type":"object","properties":{"x":{"type":"string","format":"custom-x"}}}"#;
        assert_eq!(warnings_on_create(&crd(&[SCHEMA, other])).len(), 5);
        // Update warns only for newly introduced formats.
        assert!(warnings_on_update(&one, &one).is_empty());
        let added = SCHEMA.replace(r#""format":"date-time""#, r#""format":"date-thyme""#);
        assert_eq!(
            warnings_on_update(&crd(&[&added]), &one),
            [r#"unrecognized format "date-thyme""#]
        );
        assert!(
            warnings_on_create(&crd(&[
                r#"{"type":"object","properties":{"h":{"type":"string","format":"hostname"}}}"#
            ]))
            .is_empty()
        );
    }

    /// F-333 audit2 A2-07/A2-08: Go `%q` quoting, and equal schemas whose
    /// defaults are spelled differently (key order, number form) are one.
    #[test]
    fn f333_r2_warning_quotes_like_go_and_equal_defaults_warn_once() {
        let bell = r#"{"type":"object","properties":{"a":{"type":"string","format":"x\u0007y"}}}"#;
        assert_eq!(
            warnings_on_create(&crd(&[bell])),
            [r#"unrecognized format "x\ay""#]
        );
        let a = r#"{"type":"object","properties":{"a":{"type":"string","format":"custom-x"},"o":{"type":"object","x-kubernetes-preserve-unknown-fields":true,"default":{"p":1,"q":1.0}}}}"#;
        let b = r#"{"type":"object","properties":{"a":{"type":"string","format":"custom-x"},"o":{"type":"object","x-kubernetes-preserve-unknown-fields":true,"default":{"q":1e0,"p":1}}}}"#;
        assert_eq!(
            warnings_on_create(&crd(&[a, b])),
            [r#"unrecognized format "custom-x""#]
        );
        let c = b.replace(r#""p":1}"#, r#""p":2}"#);
        assert_eq!(warnings_on_create(&crd(&[a, &c])).len(), 2);
    }
}
