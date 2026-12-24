//! Server-side `meta.k8s.io` `Table`s of custom resources
//! (`apiextensions-apiserver/pkg/registry/customresource/tableconvertor`).

use rk_api_meta::Time;
use rk_dyndoc::{DynDoc, KeepAllGuide, ParseLimits, ParseScratch};
use rk_wire::table::{CREATION_TIMESTAMP_DESCRIPTION, NAME_DESCRIPTION, human_duration};
use rk_wire::url::IncludeObject;
use serde_json::{Map, Value, json};

use crate::compile::{CompiledVersion, PrinterColumn};

/// Table list metadata.
#[derive(Clone, Debug, Default)]
pub struct TableListMeta {
    /// `metadata.resourceVersion`.
    pub resource_version: String,
    /// `metadata.continue`.
    pub continue_: String,
    /// `metadata.remainingItemCount`.
    pub remaining_item_count: Option<i64>,
    /// `metadata.shardInfo`; upstream's tables leave it out, its object and
    /// metadata lists carry it.
    pub shard_info: Option<Box<rk_api_meta::ShardInfo>>,
}

/// Table rendering options.
#[derive(Clone, Copy, Debug)]
pub struct TableOpts<'a> {
    /// `meta.k8s.io/v1` or `meta.k8s.io/v1beta1`.
    pub meta_api_version: &'a str,
    /// `includeObject`.
    pub include_object: IncludeObject,
    /// `TableOptions.noHeaders`.
    pub no_headers: bool,
    /// Now, in Unix seconds.
    pub now_unix: i64,
}

fn default_age() -> [(&'static str, &'static str, &'static str, &'static str); 1] {
    [(
        "Age",
        "date",
        ".metadata.creationTimestamp",
        CREATION_TIMESTAMP_DESCRIPTION,
    )]
}

fn column_defs(v: &CompiledVersion) -> Vec<Value> {
    let mut cols = vec![json!({
        "name": "Name",
        "type": "string",
        "format": "name",
        "description": NAME_DESCRIPTION,
        "priority": 0,
    })];
    if v.columns.is_empty() {
        for (name, t, _, desc) in default_age() {
            cols.push(json!({
                "name": name, "type": t, "format": "", "description": desc, "priority": 0,
            }));
        }
    }
    for c in &v.columns {
        cols.push(json!({
            "name": c.name,
            "type": c.type_,
            "format": c.format,
            "description": c.description,
            "priority": c.priority,
        }));
    }
    cols
}

fn go_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "<nil>".to_owned(),
        other => other.to_string(),
    }
}

fn date_cell(v: &Value, now_unix: i64) -> Value {
    let Some(s) = v.as_str() else {
        return Value::Null;
    };
    match Time::parse(s) {
        Ok(t) if t.is_zero() => Value::from("<unknown>"),
        Ok(t) => Value::from(human_duration(now_unix.saturating_sub(t.unix_seconds()))),
        Err(_) => Value::from("<invalid>"),
    }
}

/// Buffers shared by every row (and cell) of one `Table`: the object
/// re-encoded for JSONPath evaluation, its parser scratch, and one cell
/// value's canonical encoding. Scoped to a single [`table`] call, so a large
/// object's capacity is never retained past it.
#[derive(Default)]
struct RowScratch {
    obj: Vec<u8>,
    parse: ParseScratch,
    cell: Vec<u8>,
}

impl RowScratch {
    /// `obj` as a [`DynDoc`] (what `DynDoc::parse(&serde_json::to_vec(obj)?)`
    /// returns, through the reused buffers).
    fn doc_of(&mut self, obj: &Value) -> Option<DynDoc> {
        self.obj.clear();
        serde_json::to_writer(&mut self.obj, obj).ok()?;
        DynDoc::parse_with_scratch(
            &self.obj,
            ParseLimits::default(),
            &mut self.parse,
            &mut KeepAllGuide,
        )
        .ok()
    }
}

/// `cellForJSONValue` (and the string-column JSONPath printer); `buf` is
/// scratch for the value's canonical encoding.
fn cell(c: &PrinterColumn, doc: Option<&DynDoc>, now_unix: i64, buf: &mut Vec<u8>) -> Value {
    let Some(doc) = doc else {
        return Value::Null;
    };
    let Some(v) = c.path.eval_first(doc) else {
        return Value::Null;
    };
    buf.clear();
    doc.encode_node_canonical(v.node_id(), buf);
    let v: Value = serde_json::from_slice(buf).unwrap_or(Value::Null);
    cell_for(&c.type_, &v, now_unix)
}

fn cell_for(type_: &str, v: &Value, now_unix: i64) -> Value {
    if v.is_null() {
        return Value::Null;
    }
    match type_ {
        "string" => Value::from(go_text(v)),
        "integer" => match v {
            Value::Number(n) => n
                .as_i64()
                .or_else(|| {
                    #[allow(clippy::cast_possible_truncation)]
                    n.as_f64().map(|f| f as i64)
                })
                .map_or(Value::Null, Value::from),
            _ => Value::Null,
        },
        "number" => v.as_f64().map_or(Value::Null, Value::from),
        "boolean" => v.as_bool().map_or(Value::Null, Value::from),
        "date" => date_cell(v, now_unix),
        _ => Value::Null,
    }
}

fn row_object(obj: &Value, opts: &TableOpts<'_>) -> Option<Value> {
    match opts.include_object {
        IncludeObject::None => None,
        IncludeObject::Object => Some(obj.clone()),
        IncludeObject::Metadata => {
            let mut m = Map::new();
            m.insert("kind".into(), Value::from("PartialObjectMetadata"));
            m.insert("apiVersion".into(), Value::from(opts.meta_api_version));
            m.insert(
                "metadata".into(),
                obj.get("metadata").cloned().unwrap_or_else(|| json!({})),
            );
            Some(Value::Object(m))
        }
    }
}

/// One table row of `obj`.
#[must_use]
pub fn row(v: &CompiledVersion, obj: &Value, opts: &TableOpts<'_>) -> Value {
    row_with(v, obj, opts, &mut RowScratch::default())
}

/// [`row`] through the buffers of the enclosing [`table`].
fn row_with(v: &CompiledVersion, obj: &Value, opts: &TableOpts<'_>, sc: &mut RowScratch) -> Value {
    let name = obj
        .get("metadata")
        .and_then(|m| m.get("name"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut cells = vec![name];
    // Name + (Age or the printer columns), sized once.
    cells.reserve(v.columns.len().max(1));
    if v.columns.is_empty() {
        let ts = obj
            .get("metadata")
            .and_then(|m| m.get("creationTimestamp"))
            .map_or(Value::Null, |t| cell_for("date", t, opts.now_unix));
        cells.push(ts);
    }
    let doc = if v.columns.is_empty() {
        None
    } else {
        sc.doc_of(obj)
    };
    for c in &v.columns {
        cells.push(cell(c, doc.as_ref(), opts.now_unix, &mut sc.cell));
    }
    let mut r = Map::new();
    r.insert("cells".into(), Value::Array(cells));
    // Go `metav1.TableRow.Object` is a value `runtime.RawExtension`, which
    // always serialises `"object": null` when empty (`includeObject=None`).
    r.insert(
        "object".into(),
        row_object(obj, opts).unwrap_or(Value::Null),
    );
    Value::Object(r)
}

/// A `Table` over `items` (a single get passes one item and a default
/// [`TableListMeta`]).
#[must_use]
pub fn table<'a>(
    v: &CompiledVersion,
    items: impl IntoIterator<Item = &'a Value>,
    meta: &TableListMeta,
    opts: &TableOpts<'_>,
) -> Value {
    let mut sc = RowScratch::default();
    let rows: Vec<Value> = items
        .into_iter()
        .map(|o| row_with(v, o, opts, &mut sc))
        .collect();
    let mut lm = Map::new();
    if !meta.resource_version.is_empty() {
        lm.insert(
            "resourceVersion".into(),
            Value::from(meta.resource_version.clone()),
        );
    }
    if !meta.continue_.is_empty() {
        lm.insert("continue".into(), Value::from(meta.continue_.clone()));
    }
    if let Some(n) = meta.remaining_item_count {
        lm.insert("remainingItemCount".into(), Value::from(n));
    }
    let mut t = Map::new();
    t.insert("kind".into(), Value::from("Table"));
    t.insert("apiVersion".into(), Value::from(opts.meta_api_version));
    t.insert("metadata".into(), Value::Object(lm));
    // Go `metav1.Table.ColumnDefinitions` has no `omitempty` tag, so later
    // watch frames (`noHeaders=true`) serialise `"columnDefinitions": null`.
    t.insert(
        "columnDefinitions".into(),
        if opts.no_headers {
            Value::Null
        } else {
            Value::Array(column_defs(v))
        },
    );
    t.insert("rows".into(), Value::Array(rows));
    Value::Object(t)
}

#[cfg(test)]
mod tests {
    use super::cell_for;
    use serde_json::{Value, json};

    #[test]
    fn cells_follow_upstream_typing() {
        assert_eq!(cell_for("integer", &json!(3.0), 0), json!(3));
        assert_eq!(cell_for("number", &json!(3), 0), json!(3.0));
        assert_eq!(cell_for("boolean", &json!("x"), 0), Value::Null);
        assert_eq!(cell_for("string", &json!({"a": 1}), 0), json!("{\"a\":1}"));
        assert_eq!(cell_for("string", &json!(7), 0), json!("7"));
        let now = 1_700_000_000;
        assert_eq!(
            cell_for("date", &json!("2023-11-14T22:13:17Z"), now),
            json!("3s")
        );
        assert_eq!(cell_for("date", &json!("bogus"), now), json!("<invalid>"));
    }

    #[test]
    fn no_headers_and_include_object_none_serialise_explicit_nulls() {
        use super::{TableListMeta, TableOpts, table};
        use crate::compile::compile_version;
        use rk_api_meta::validation::{ErrorList, FieldPath};
        use rk_wire::url::IncludeObject;

        let raw = serde_json::to_vec(&json!({
            "name": "v1",
            "served": true,
            "storage": true,
            "schema": {"openAPIV3Schema": {"type": "object"}}
        }))
        .unwrap();
        let mut warnings = Vec::new();
        let ver_spec =
            rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut warnings).unwrap();
        let mut errs = ErrorList::new();
        let ver = compile_version(
            &ver_spec,
            &FieldPath::new("spec").child("versions").index(0),
            &mut errs,
        )
        .unwrap();
        assert!(errs.is_empty(), "{errs:?}");
        let obj = json!({
            "apiVersion": "example.com/v1",
            "kind": "Widget",
            "metadata": {
                "name": "w1",
                "resourceVersion": "42",
                "creationTimestamp": "2023-11-14T22:13:17Z"
            }
        });
        let meta = TableListMeta {
            resource_version: "42".to_owned(),
            ..TableListMeta::default()
        };
        let opts = TableOpts {
            meta_api_version: "meta.k8s.io/v1",
            include_object: IncludeObject::None,
            no_headers: true,
            now_unix: 1_700_000_000,
        };
        let out = table(&ver, core::iter::once(&obj), &meta, &opts);
        let map = out.as_object().unwrap();
        assert_eq!(map.get("columnDefinitions"), Some(&Value::Null), "{out}");
        assert_eq!(out["metadata"]["resourceVersion"], json!("42"), "{out}");
        let row = out["rows"][0].as_object().unwrap();
        assert_eq!(row.get("object"), Some(&Value::Null), "{out}");
    }
}
