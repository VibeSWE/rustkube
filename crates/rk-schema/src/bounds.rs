//! Messages of the length and count bounds (`minLength`, `maxItems`, …), worded
//! as `field.TooShort`, `field.TooLong`, `field.TooFew` and `field.TooMany` of
//! apimachinery v1.38 (`pkg/util/validation/field/errors.go`).

/// `field.TooShort(_, _, min)`: the value itself is never shown.
#[cold]
#[inline(never)]
pub(crate) fn too_short(min: u64) -> String {
    let unit = if min == 1 { "character" } else { "characters" };
    format!("Too short: must be at least {min} {unit}")
}

/// `field.TooLong(_, "", max)`. Upstream says "bytes" here although
/// `maxLength` counts characters.
#[cold]
#[inline(never)]
pub(crate) fn too_long(max: u64) -> String {
    let unit = if max == 1 { "byte" } else { "bytes" };
    format!("Too long: may not be more than {max} {unit}")
}

/// `field.TooFew(_, actual, min)`, for items and for properties.
#[cold]
#[inline(never)]
pub(crate) fn too_few(actual: u64, min: u64) -> String {
    let unit = if min == 1 { "item" } else { "items" };
    format!("Too few: {actual}: must have at least {min} {unit}")
}

/// `field.TooMany(_, actual, max)`, for items and for properties.
#[cold]
#[inline(never)]
pub(crate) fn too_many(actual: u64, max: u64) -> String {
    let unit = if max == 1 { "item" } else { "items" };
    format!("Too many: {actual}: must have at most {max} {unit}")
}

#[cfg(test)]
mod tests {
    use rk_api_meta::validation::FieldPath;
    use rk_dyndoc::DynDoc;

    use crate::{CompiledSchema, SchemaOnly};

    /// `TestValidateCustomResource` of apiextensions-apiserver v1.38.0
    /// (`minProperties`, `minItems`, `minLength`), plus the upper bounds and
    /// the singular units.
    #[test]
    fn bounds_are_reported_like_upstream() {
        for (field, value, reason, message) in [
            (
                r#"{"type":"object","minProperties":1}"#,
                "{}",
                "FieldValueTooFew",
                "Too few: 0: must have at least 1 item",
            ),
            (
                r#"{"type":"array","items":{"type":"string"},"minItems":2}"#,
                r#"["a"]"#,
                "FieldValueTooFew",
                "Too few: 1: must have at least 2 items",
            ),
            (
                r#"{"type":"string","minLength":3}"#,
                r#""ab""#,
                "FieldValueTooShort",
                "Too short: must be at least 3 characters",
            ),
            (
                r#"{"type":"string","minLength":1}"#,
                r#""""#,
                "FieldValueTooShort",
                "Too short: must be at least 1 character",
            ),
            (
                r#"{"type":"string","maxLength":2}"#,
                r#""abc""#,
                "FieldValueTooLong",
                "Too long: may not be more than 2 bytes",
            ),
            (
                r#"{"type":"string","maxLength":1}"#,
                r#""abc""#,
                "FieldValueTooLong",
                "Too long: may not be more than 1 byte",
            ),
            (
                r#"{"type":"array","items":{"type":"string"},"maxItems":1}"#,
                r#"["a","b"]"#,
                "FieldValueTooMany",
                "Too many: 2: must have at most 1 item",
            ),
            (
                r#"{"type":"object","additionalProperties":{"type":"string"},"maxProperties":2}"#,
                r#"{"a":"","b":"","c":""}"#,
                "FieldValueTooMany",
                "Too many: 3: must have at most 2 items",
            ),
        ] {
            let schema = CompiledSchema::from_json_str(&format!(
                r#"{{"type":"object","properties":{{"fieldX":{field}}}}}"#
            ))
            .expect("schema compiles");
            let doc = DynDoc::parse_str(&format!(r#"{{"fieldX":{value}}}"#)).expect("parses");
            let causes: Vec<_> = schema
                .validate(&doc)
                .iter()
                .map(crate::ValidationError::to_status_cause)
                .collect();
            assert_eq!(causes.len(), 1, "{field}: {causes:?}");
            assert_eq!(causes[0].field, "fieldX", "{field}");
            assert_eq!(causes[0].reason, reason, "{field}");
            assert_eq!(causes[0].message, message, "{field}");
        }
    }

    /// The same errors keep their type and count when a schema `default`
    /// breaks the bound (`ValidateDefaults`).
    #[test]
    fn bounds_of_a_default_are_reported_like_upstream() {
        for (field, reason, body) in [
            (
                r#"{"type":"array","items":{"type":"string"},"minItems":2,"default":["a"]}"#,
                "FieldValueTooFew",
                "Too few: 1: must have at least 2 items",
            ),
            (
                r#"{"type":"string","minLength":3,"default":"ab"}"#,
                "FieldValueTooShort",
                "Too short: must be at least 3 characters",
            ),
        ] {
            let errs = CompiledSchema::from_json_str(&format!(
                r#"{{"type":"object","properties":{{"fieldX":{field}}}}}"#
            ))
            .expect("defaults are not validated by compile")
            .validate_defaults(&FieldPath::new("s"), true, &mut SchemaOnly, 1_000_000);
            let got: Vec<_> = errs.iter().map(|e| (e.type_.reason(), e.body())).collect();
            assert_eq!(got, [(reason, body.to_owned())], "{field}");
        }
    }
}
