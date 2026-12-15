//! `CustomResourceDefinition` storage-version conversion
//! (`apiextensions.k8s.io/v1beta1` <-> `apiextensions.k8s.io/v1`, F-329).
//!
//! **Upstream storage form.** kube-apiserver v1.37.3 (and so K3s, on etcd or
//! kine) stores every CRD as `apiextensions.k8s.io/v1beta1` **JSON**, whatever
//! `--storage-media-type` says:
//! `k8s.io/kubernetes@v1.37.3/pkg/controlplane/apiserver/apiextensions.go:54-56`
//! sets the CRD storage codec to
//! `Codecs.LegacyCodec(v1beta1.SchemeGroupVersion, v1.SchemeGroupVersion)`
//! (the JSON `legacySerializer`, `apimachinery/pkg/runtime/serializer/codec_factory.go:247-248`)
//! and the encode version to `v1beta1`; `SimpleStorageFactory`
//! (`apiserver/pkg/server/options/etcd.go:573-575`) uses that codec as is.
//! RustKube stores CRDs as the `v1` storage protobuf.
//!
//! **Import** ([`v1beta1_to_v1`]) mirrors the storage decode exactly: the
//! v1beta1 defaults (`apiextensions/v1beta1/defaults.go:30-82`, applied by the
//! defaulting codec on decode), then `v1beta1 -> internal -> v1`
//! (`apiextensions/v1/conversion.go:73-125,215-232`, generated
//! `zz_generated.conversion.go`):
//! * the deprecated `spec.version` becomes `spec.versions` when that is empty,
//!   and is then dropped;
//! * top-level `subresources`, `validation` (-> `schema`),
//!   `additionalPrinterColumns` and `selectableFields` are copied into every
//!   version (overwriting, like upstream);
//! * printer columns' `JSONPath` becomes `jsonPath`;
//! * `conversion.webhookClientConfig` / `conversionReviewVersions` become
//!   `conversion.webhook.{clientConfig,conversionReviewVersions}`;
//! * `preserveUnknownFields` (`*bool`, defaulted to `true`) becomes a `bool`.
//!
//! `metadata` (uid, labels, annotations, managedFields, timestamps) and
//! `status` (conditions, acceptedNames, storedVersions) are copied unchanged.
//! The result is re-serialized like Go's `encoding/json` (sorted object keys,
//! HTML-safe escapes, Go number formatting), which is what upstream's
//! `apiextensions.JSON` (`interface{}`) round trip does to `default`,
//! `example` and `enum` values. Every field must then decode strictly as `v1`:
//! nothing is dropped silently.
//!
//! **Export** ([`v1_to_v1beta1_storage`]) writes the form K3s itself writes
//! (`v1 -> internal -> v1beta1`, `apiextensions/v1/conversion.go:127-213`:
//! identical per-version fields move back to the top level, `version` =
//! `versions[0].name`, `preserveUnknownFields` always explicit) as JSON. K3s
//! decodes it with the same storage codec (its universal decoder reads JSON,
//! `codec_factory.go:247-248`). The export self-checks that importing its own
//! output gives back the same CRD.

use rk_apiserver::kind::types::CustomResourceDefinition;
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::{Map, Number, Value};

use super::plan::decode_typed;

/// Upstream's CRD storage version.
pub const API_VERSION_V1BETA1: &str = "apiextensions.k8s.io/v1beta1";
/// RustKube's CRD storage (and served) version.
pub const API_VERSION_V1: &str = "apiextensions.k8s.io/v1";
const KIND: &str = "CustomResourceDefinition";

/// A stored `v1beta1` CRD converted to `v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Converted {
    /// The `apiextensions.k8s.io/v1` JSON object.
    pub json: Vec<u8>,
    /// `spec.preserveUnknownFields` after upstream defaulting (`true` for a
    /// legacy non-pruning CRD, which RustKube does not serve).
    pub preserve_unknown_fields: bool,
}

/// Why a CRD with `spec.preserveUnknownFields: true` is refused (a mandatory
/// import reject: dropping it would drop the CRD and all of its objects).
pub const PRESERVE_UNKNOWN_FIELDS_REASON: &str = "spec.preserveUnknownFields is true \
    (a pre-v1 non-pruning CustomResourceDefinition); RustKube serves only pruning CRDs. \
    On the source cluster, make every served version's schema structural (add \
    x-kubernetes-preserve-unknown-fields: true where unknown fields must be kept), then \
    set spec.preserveUnknownFields to false and take a new snapshot";

fn strict_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Strict,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// Converts a stored `apiextensions.k8s.io/v1beta1` CRD (JSON, as upstream
/// writes it) to the `apiextensions.k8s.io/v1` JSON object upstream serves
/// for it. `Ok(None)` when `raw` is not a `v1beta1` CRD (decode it as `v1`).
pub fn v1beta1_to_v1(raw: &[u8]) -> Result<Option<Converted>, String> {
    if raw.starts_with(b"k8s\0") {
        let u = rk_wire::parse_unknown(raw).map_err(|e| format!("protobuf envelope: {e}"))?;
        if u.api_version == API_VERSION_V1BETA1 {
            return Err(format!(
                "{API_VERSION_V1BETA1} {KIND} in a protobuf envelope: upstream stores CRDs only \
                 as JSON, so this value was not written by a Kubernetes API server"
            ));
        }
        return Ok(None);
    }
    if raw.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Ok(None);
    }
    // A CRD value that is not valid JSON (or nests deeper than the parser
    // allows) cannot be identified, so it cannot be imported faithfully.
    // F-329-A2-R6-4: parsed duplicate-aware ([`super::bundle::Strict`]), whatever
    // its version: a repeated member anywhere could hide a type error upstream's
    // decoder reports (or change a value), and no API server writes one.
    let super::bundle::Strict(mut obj) = serde_json::from_slice(raw)
        .map_err(|e| format!("{KIND} value is not decodable JSON: {e}"))?;
    if obj.get("apiVersion").and_then(Value::as_str) != Some(API_VERSION_V1BETA1) {
        return Ok(None);
    }
    let kind = obj.get("kind").and_then(Value::as_str).unwrap_or_default();
    if kind != KIND {
        return Err(format!(
            "{API_VERSION_V1BETA1} object has kind {kind:?}; expected {KIND:?}"
        ));
    }
    let root = obj
        .as_object_mut()
        .ok_or_else(|| "not a JSON object".to_owned())?;
    // F-329-A2-R7-4: the typed decode reads integers from their token spelling, as
    // Go's ParseInt does (`-0` is the integer 0, which the float parse above loses).
    match int_spelled_negative_zero(raw) {
        None => typed_decode(root)?,
        Some(probe) => {
            let super::bundle::Strict(probe) = serde_json::from_slice(&probe)
                .map_err(|e| format!("{KIND} value is not decodable JSON: {e}"))?;
            typed_decode(
                probe
                    .as_object()
                    .ok_or_else(|| "not a JSON object".to_owned())?,
            )?;
        }
    }
    apply_v1beta1_defaults(root)?;
    let spec = object_at(root, "spec")?;
    spec_to_v1(spec)?;
    let preserve_unknown_fields = spec
        .get("preserveUnknownFields")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    root.insert("apiVersion".to_owned(), Value::from(API_VERSION_V1));
    let json = go_json(&obj);
    let mut warnings = Vec::new();
    rk_wire::decode_json::<CustomResourceDefinition>(&json, &strict_opts(), &mut warnings)
        .map_err(|e| {
            format!(
                "{API_VERSION_V1BETA1} {KIND} has fields {API_VERSION_V1} cannot represent: {e}"
            )
        })?;
    Ok(Some(Converted {
        json,
        preserve_unknown_fields,
    }))
}

/// Converts a RustKube-stored `apiextensions.k8s.io/v1` CRD to the
/// `apiextensions.k8s.io/v1beta1` JSON K3s v1.37.3 stores, self-checked by
/// converting it back.
pub fn v1_to_v1beta1_storage(raw: &[u8]) -> Result<Vec<u8>, String> {
    no_repeated_members(raw)?;
    let (crd, _) = decode_typed::<CustomResourceDefinition>(raw)?;
    let mut json = Vec::with_capacity(raw.len() * 2);
    rk_wire::encode_json(&crd, &mut json).map_err(|e| format!("{KIND} JSON encode: {e}"))?;
    let mut obj = reparse(&json)?;
    let root = obj
        .as_object_mut()
        .ok_or_else(|| "not a JSON object".to_owned())?;
    root.insert("apiVersion".to_owned(), Value::from(API_VERSION_V1BETA1));
    root.insert("kind".to_owned(), Value::from(KIND));
    if let Some(meta) = root.get_mut("metadata").and_then(Value::as_object_mut) {
        // etcd values carry no resourceVersion (the store's revision is it).
        meta.remove("resourceVersion");
    }
    // F-329-A2-R5-3: upstream defaults the v1 object when it decodes it, before it
    // encodes the v1beta1 storage form (`port: 443` included).
    apply_v1_defaults(root)?;
    spec_to_v1beta1(object_at(root, "spec")?)?;
    let out = go_json(&obj);
    let back = v1beta1_to_v1(&out)?
        .ok_or_else(|| format!("exported {KIND} is not {API_VERSION_V1BETA1}"))?;
    let (back, _) = decode_typed::<CustomResourceDefinition>(&back.json)?;
    if v1_view(&crd)? != v1_view(&back)? {
        return Err(format!(
            "{KIND} `{}` does not survive {API_VERSION_V1} -> {API_VERSION_V1BETA1} -> \
             {API_VERSION_V1} unchanged",
            crd.metadata.name
        ));
    }
    Ok(out)
}

/// F-329-A2-R7-3: refuses a repeated member anywhere in a stored JSON CRD value
/// (no API server writes one), read before the typed decode, which keeps the last
/// of them. Other values (protobuf, encrypted) are left to that decode.
pub(crate) fn no_repeated_members(raw: &[u8]) -> Result<(), String> {
    if raw.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Ok(());
    }
    serde_json::from_slice::<super::bundle::Strict>(raw)
        .map(|_| ())
        .map_err(|e| format!("{KIND} value cannot be exported faithfully: {e}"))
}

/// F-329-A2-R8-2: the import side of [`reparse`]: the decoded CRD's encoded `v1`
/// JSON, from any stored form (protobuf included), has no repeated member in the
/// raw JSON it carries verbatim (`managedFields[].fieldsV1`, schema JSON), so no
/// definition is installed that export would refuse. Only checks: the stored bytes
/// are kept as they are.
pub(crate) fn encoded_v1_has_no_repeated_members(
    crd: &CustomResourceDefinition,
) -> Result<(), String> {
    let mut json = Vec::new();
    rk_wire::encode_json(crd, &mut json).map_err(|e| format!("{KIND} JSON encode: {e}"))?;
    serde_json::from_slice::<super::bundle::Strict>(&json)
        .map(|_| ())
        .map_err(|e| format!("its encoded v1 JSON repeats a member: {e}"))
}

/// F-329-A2-R7-3: the encoded `v1` JSON of a decoded CRD, parsed duplicate-aware:
/// raw JSON it carries verbatim (`managedFields[].fieldsV1`, schema `default`,
/// `example` and `enum` members, also out of a protobuf value) can repeat a member,
/// which a last-wins parse would drop before the conversion or its self-check.
fn reparse(json: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<super::bundle::Strict>(json)
        .map(|super::bundle::Strict(v)| v)
        .map_err(|e| format!("{KIND} cannot be exported faithfully: {e}"))
}

/// `raw` with every integer-spelled `-0` token (outside strings, with no fraction
/// or exponent) respelled ` 0`, when it has one: Go's `ParseInt("-0")` is 0, while
/// the float parse of the duplicate-aware reader makes it `-0.0`, which an integer
/// field refuses. The beta typed probe and the bundle reader use it.
pub(super) fn int_spelled_negative_zero(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let (mut in_str, mut esc) = (false, false);
    let mut prev_digit = false;
    for (i, &b) in raw.iter().enumerate() {
        if in_str {
            match (esc, b) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
            continue;
        }
        if b == b'"' {
            in_str = true;
        }
        let next = |k: usize| raw.get(i + k).copied();
        if b == b'-'
            && !prev_digit
            && next(1) == Some(b'0')
            && !matches!(next(2), Some(b'0'..=b'9' | b'.' | b'e' | b'E'))
        {
            if let Some(c) = out.get_or_insert_with(|| raw.to_vec()).get_mut(i) {
                *c = b' ';
            }
        }
        prev_digit = matches!(b, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-');
    }
    out
}

/// A CRD as upstream sees it after decoding, for comparison: its `v1` JSON
/// with upstream's decode defaults applied (`apiextensions/v1/defaults.go:30-61`,
/// plus those a K3s read of the v1beta1 form adds, `v1beta1/defaults.go:30-82`),
/// `metadata.resourceVersion` dropped, then Go-encoded (numbers compared by
/// value, so `1.0 == 1`; object keys sorted) with `null` members and empty
/// arrays of typed fields removed (`apiequality.Semantic`: a nil slice equals
/// an empty one). Raw JSON (`default`, `example`, `enum` members,
/// `managedFields[].fieldsV1`) is kept as is: there `[]` and `null` are values.
pub(crate) fn v1_view(crd: &CustomResourceDefinition) -> Result<Vec<u8>, String> {
    let mut json = Vec::new();
    rk_wire::encode_json(crd, &mut json).map_err(|e| format!("{KIND} JSON encode: {e}"))?;
    let mut obj = reparse(&json)?;
    let root = obj
        .as_object_mut()
        .ok_or_else(|| "not a JSON object".to_owned())?;
    root.remove("apiVersion");
    root.remove("kind");
    if let Some(meta) = root.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("resourceVersion");
    }
    apply_v1_defaults(root)?;
    Ok(go_json(&semantic_prune(&obj)))
}

/// Typed (Go struct) JSON: `null` members and empty arrays dropped.
fn semantic_prune(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                // `fieldsV1` is raw JSON: `[]` and `null` are its values.
                .filter(|(k, v)| *k == "fieldsV1" || !is_empty_typed(v))
                .map(|(k, v)| {
                    let v = match k.as_str() {
                        "openAPIV3Schema" => prune_schema(v),
                        "fieldsV1" => v.clone(),
                        _ => semantic_prune(v),
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(semantic_prune).collect()),
        v => v.clone(),
    }
}

fn is_empty_typed(v: &Value) -> bool {
    v.is_null() || matches!(v, Value::Array(a) if a.is_empty())
}

/// A `JSONSchemaProps` object: typed fields pruned, raw JSON (`default`,
/// `example`, each `enum` member) kept verbatim, nested schemas recursed.
fn prune_schema(v: &Value) -> Value {
    let Value::Object(m) = v else {
        return v.clone(); // a bool (`additionalProperties: false`) or `null`
    };
    let schemas = |v: &Value| match v {
        Value::Array(a) => Value::Array(a.iter().map(prune_schema).collect()),
        v => prune_schema(v),
    };
    let map_of = |v: &Value, f: &dyn Fn(&Value) -> Value| match v {
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), f(v))).collect()),
        v => v.clone(),
    };
    Value::Object(
        m.iter()
            .filter(|(k, v)| matches!(k.as_str(), "default" | "example") || !is_empty_typed(v))
            .map(|(k, v)| {
                let v = match k.as_str() {
                    "default" | "example" | "enum" => v.clone(),
                    "properties" | "patternProperties" | "definitions" => map_of(v, &prune_schema),
                    // A string array or a schema per name.
                    "dependencies" => map_of(v, &schemas),
                    "items"
                    | "allOf"
                    | "oneOf"
                    | "anyOf"
                    | "not"
                    | "additionalProperties"
                    | "additionalItems" => schemas(v),
                    _ => semantic_prune(v),
                };
                (k.clone(), v)
            })
            .collect(),
    )
}

/// `SetObjectDefaults_CustomResourceDefinition` (v1), plus `scope`.
fn apply_v1_defaults(root: &mut Map<String, Value>) -> Result<(), String> {
    let spec = object_at(root, "spec")?;
    default_spec_common(spec)?;
    if let Some(svc) = opt_object(spec, "conversion")?
        .map(|c| opt_object(c, "webhook"))
        .transpose()?
        .flatten()
        .map(|w| opt_object(w, "clientConfig"))
        .transpose()?
        .flatten()
        .map(|cc| opt_object(cc, "service"))
        .transpose()?
        .flatten()
    {
        default_port(svc);
    }
    default_stored_versions(root)
}

/// The defaults both versions share: `scope` (v1beta1), `names.singular`,
/// `names.listKind`, `conversion.strategy: None`.
fn default_spec_common(spec: &mut Map<String, Value>) -> Result<(), String> {
    if unset_str(spec.get("scope")) {
        spec.insert("scope".to_owned(), Value::from("Namespaced"));
    }
    let names = object_at(spec, "names")?;
    let kind = str_of(names, "kind").to_owned();
    if unset_str(names.get("singular")) {
        names.insert("singular".to_owned(), Value::from(kind.to_lowercase()));
    }
    if unset_str(names.get("listKind")) && !kind.is_empty() {
        names.insert("listKind".to_owned(), Value::from(format!("{kind}List")));
    }
    if opt_object(spec, "conversion")?.is_none() {
        spec.insert(
            "conversion".to_owned(),
            Value::Object(Map::from_iter([(
                "strategy".to_owned(),
                Value::from("None"),
            )])),
        );
    }
    Ok(())
}

/// `SetDefaults_ServiceReference` (v1 `defaults.go:56-61`, v1beta1 `:77-82`).
fn default_port(svc: &mut Map<String, Value>) {
    if svc.get("port").is_none_or(Value::is_null) {
        svc.insert("port".to_owned(), Value::from(443));
    }
}

/// `status.storedVersions` defaults to the storage version.
fn default_stored_versions(root: &mut Map<String, Value>) -> Result<(), String> {
    let spec = object_at(root, "spec")?;
    let storage = objects(spec, "versions")?
        .into_iter()
        .find(|v| v.get("storage").and_then(Value::as_bool) == Some(true))
        .map(|v| str_of(v, "name").to_owned());
    let status = object_at(root, "status")?;
    if unset_slice(status.get("storedVersions")) {
        if let Some(name) = storage {
            status.insert("storedVersions".to_owned(), Value::from(vec![name]));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- v1beta1 -> v1

/// A string field Go decodes as `""`: missing, `null` or empty (its type is checked
/// first, [`typed_decode`]).
fn unset_str(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(_) => false,
    }
}

/// A slice field Go decodes as empty: missing, `null` or `[]`.
fn unset_slice(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::Array(a)) => a.is_empty(),
        Some(_) => false,
    }
}

/// F-329-A2-R6-2/R6-3: upstream decodes the stored bytes into its typed v1beta1
/// object (`apiextensions/v1beta1/types.go`, `sigs.k8s.io/json`: an integer field
/// takes an integer token in range, a string field a string, `null` the zero
/// value) before it defaults or converts anything, and fails on the first type
/// error. The v1beta1 and v1 types differ only in where they hold a few fields, so
/// the original object is re-shaped WITHOUT defaulting or distributing — the
/// top-level per-version fields (`validation` as `schema`, `subresources`,
/// `additionalPrinterColumns`, `selectableFields`, and `version` as `name`) in one
/// extra version entry of their own, every printer column's `JSONPath` as
/// `jsonPath`, the conversion webhook fields under `webhook` — and decoded
/// strictly as `v1`, every `versions[i]` member and nested field included. Its
/// number tokens are the original ones: the duplicate-aware parse keeps an integer
/// token an integer and makes any token with a fraction or an exponent a float,
/// which the typed decoder refuses for an integer field (`9443.0`, `9443e0`).
/// Free-form JSON (`default`, `example`, `enum`, preserved payloads) is
/// normalized only afterwards, by the Go encoding of the converted object.
///
/// F-329-A2-R7-4: when a value has two type errors, which one is reported first
/// (and the path named for a top-level field, here `versions[last]`) can differ
/// from Go's; either way the value is refused.
fn typed_decode(root: &Map<String, Value>) -> Result<(), String> {
    let mut probe = root.clone();
    probe.insert("apiVersion".to_owned(), Value::from(API_VERSION_V1));
    if let Some(Value::Object(spec)) = probe.get_mut("spec") {
        let mut top = Map::new();
        for (from, to) in [
            ("version", "name"),
            ("validation", "schema"),
            ("subresources", "subresources"),
            ("additionalPrinterColumns", "additionalPrinterColumns"),
            ("selectableFields", "selectableFields"),
        ] {
            if let Some(v) = spec.remove(from) {
                top.insert(to.to_owned(), v);
            }
        }
        match spec.get_mut("versions") {
            None | Some(Value::Null) => {
                spec.insert("versions".to_owned(), Value::from(vec![Value::Object(top)]));
            }
            Some(Value::Array(versions)) => versions.push(Value::Object(top)),
            // Not an array: the typed decode reports it.
            Some(_) => {}
        }
        if let Some(Value::Array(versions)) = spec.get_mut("versions") {
            for v in versions.iter_mut().filter_map(Value::as_object_mut) {
                if let Some(cols) = v.get_mut("additionalPrinterColumns") {
                    columns_to_v1(cols)?;
                }
            }
        }
        if let Some(Value::Object(conv)) = spec.get_mut("conversion") {
            webhook_to_v1(conv)?;
        }
    }
    let json = serde_json::to_vec(&Value::Object(probe))
        .map_err(|e| format!("{KIND} JSON encode: {e}"))?;
    rk_wire::decode_json::<CustomResourceDefinition>(&json, &strict_opts(), &mut Vec::new())
        .map(|_| ())
        .map_err(|e| {
            format!("{API_VERSION_V1BETA1} {KIND} does not decode as upstream's typed object: {e}")
        })
}

fn str_of<'a>(m: &'a Map<String, Value>, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap_or_default()
}

/// The object at `m[k]`, created when absent or `null` (a Go struct field).
fn object_at<'a>(
    m: &'a mut Map<String, Value>,
    k: &str,
) -> Result<&'a mut Map<String, Value>, String> {
    let v = m.entry(k.to_owned()).or_insert(Value::Null);
    if v.is_null() {
        *v = Value::Object(Map::new());
    }
    v.as_object_mut()
        .ok_or_else(|| format!("`{k}` is not a JSON object"))
}

/// `m[k]` as an object when present and not `null` (a Go pointer field).
fn opt_object<'a>(
    m: &'a mut Map<String, Value>,
    k: &str,
) -> Result<Option<&'a mut Map<String, Value>>, String> {
    match m.get_mut(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(o)) => Ok(Some(o)),
        Some(_) => Err(format!("`{k}` is not a JSON object")),
    }
}

/// `m[k]` as an array of objects when present and not `null`.
fn objects<'a>(
    m: &'a mut Map<String, Value>,
    k: &str,
) -> Result<Vec<&'a mut Map<String, Value>>, String> {
    match m.get_mut(k) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter_mut()
            .map(|v| {
                // F-329-A2-R7-4: a `null` element is a zero-valued struct, as in Go.
                if v.is_null() {
                    *v = Value::Object(Map::new());
                }
                v.as_object_mut()
                    .ok_or_else(|| format!("`{k}` item is not a JSON object"))
            })
            .collect(),
        Some(_) => Err(format!("`{k}` is not a JSON array")),
    }
}

/// `SetObjectDefaults_CustomResourceDefinition` (v1beta1, `defaults.go:30-82`).
fn apply_v1beta1_defaults(root: &mut Map<String, Value>) -> Result<(), String> {
    let spec = object_at(root, "spec")?;
    let version = str_of(spec, "version").to_owned();
    if unset_slice(spec.get("versions")) && !version.is_empty() {
        spec.insert("versions".to_owned(), versions_from(&version));
    }
    // (`version` = `versions[0].name` when empty: dropped by the v1 conversion.)
    default_spec_common(spec)?;
    if let Some(conv) = opt_object(spec, "conversion")? {
        if str_of(conv, "strategy") == "Webhook"
            && unset_slice(conv.get("conversionReviewVersions"))
        {
            conv.insert(
                "conversionReviewVersions".to_owned(),
                Value::from(vec!["v1beta1"]),
            );
        }
        if let Some(svc) = opt_object(conv, "webhookClientConfig")?
            .map(|w| opt_object(w, "service"))
            .transpose()?
            .flatten()
        {
            default_port(svc);
        }
    }
    if spec.get("preserveUnknownFields").is_none_or(Value::is_null) {
        spec.insert("preserveUnknownFields".to_owned(), Value::Bool(true));
    }
    default_stored_versions(root)
}

fn versions_from(name: &str) -> Value {
    Value::from(vec![Value::Object(Map::from_iter([
        ("name".to_owned(), Value::from(name)),
        ("served".to_owned(), Value::Bool(true)),
        ("storage".to_owned(), Value::Bool(true)),
    ]))])
}

/// Printer columns: v1beta1 `JSONPath` -> v1 `jsonPath` (case-sensitive, like
/// apimachinery's storage decoder).
fn columns_to_v1(cols: &mut Value) -> Result<(), String> {
    let Value::Array(items) = cols else {
        return if cols.is_null() {
            Ok(())
        } else {
            Err("`additionalPrinterColumns` is not a JSON array".to_owned())
        };
    };
    for c in items {
        // F-329-A2-R7-4: a `null` column is a zero-valued struct, as in Go.
        if c.is_null() {
            *c = Value::Object(Map::new());
        }
        let c = c
            .as_object_mut()
            .ok_or_else(|| "printer column is not a JSON object".to_owned())?;
        if c.contains_key("jsonPath") {
            return Err(format!(
                "printer column has `jsonPath`, a field {API_VERSION_V1BETA1} does not have"
            ));
        }
        if let Some(p) = c.remove("JSONPath") {
            c.insert("jsonPath".to_owned(), p);
        }
    }
    Ok(())
}

/// `Convert_v1beta1_..._To_apiextensions_...` then
/// `Convert_apiextensions_CustomResourceDefinitionSpec_To_v1_...`.
fn spec_to_v1(spec: &mut Map<String, Value>) -> Result<(), String> {
    let version = spec.remove("version");
    let version = version.as_ref().and_then(Value::as_str).unwrap_or_default();
    if unset_slice(spec.get("versions")) && !version.is_empty() {
        spec.insert("versions".to_owned(), versions_from(version));
    }
    for v in objects(spec, "versions")? {
        if let Some(cols) = v.get_mut("additionalPrinterColumns") {
            columns_to_v1(cols)?;
        }
    }
    for (top, per_version) in [
        ("subresources", "subresources"),
        ("validation", "schema"),
        ("additionalPrinterColumns", "additionalPrinterColumns"),
        ("selectableFields", "selectableFields"),
    ] {
        let Some(mut value) = spec.remove(top).filter(|v| !v.is_null()) else {
            continue;
        };
        if top == "additionalPrinterColumns" {
            columns_to_v1(&mut value)?;
        }
        for v in objects(spec, "versions")? {
            v.insert(per_version.to_owned(), value.clone());
        }
    }
    if let Some(conv) = opt_object(spec, "conversion")? {
        webhook_to_v1(conv)?;
    }
    match spec.get("preserveUnknownFields") {
        None | Some(Value::Bool(_)) => Ok(()),
        Some(v) => Err(format!("`preserveUnknownFields` is not a boolean: {v}")),
    }
}

/// v1beta1 `conversion.{webhookClientConfig,conversionReviewVersions}` ->
/// v1 `conversion.webhook.{clientConfig,conversionReviewVersions}`.
fn webhook_to_v1(conv: &mut Map<String, Value>) -> Result<(), String> {
    if conv.contains_key("webhook") {
        return Err(format!(
            "`conversion.webhook` is not a field of {API_VERSION_V1BETA1}"
        ));
    }
    let client = conv.remove("webhookClientConfig").filter(|v| !v.is_null());
    let review = conv
        .remove("conversionReviewVersions")
        .filter(|v| !v.is_null());
    if client.is_some() || review.is_some() {
        let mut webhook = Map::new();
        if let Some(r) = review {
            webhook.insert("conversionReviewVersions".to_owned(), r);
        }
        if let Some(c) = client {
            webhook.insert("clientConfig".to_owned(), c);
        }
        conv.insert("webhook".to_owned(), Value::Object(webhook));
    }
    Ok(())
}

// ---------------------------------------------------------------- v1 -> v1beta1

/// `apiequality.Semantic.DeepEqual` on the JSON form: `null`, absent and
/// (for slices) empty compare equal.
fn semantic(v: Option<&Value>) -> Option<&Value> {
    match v {
        None | Some(Value::Null) => None,
        Some(Value::Array(a)) if a.is_empty() => None,
        Some(v) => Some(v),
    }
}

/// `Convert_v1_CustomResourceDefinitionSpec_To_apiextensions_...` then
/// `Convert_apiextensions_..._To_v1beta1_...`.
fn spec_to_v1beta1(spec: &mut Map<String, Value>) -> Result<(), String> {
    let mut versions = objects(spec, "versions")?;
    let first_name = versions.first().map(|v| str_of(v, "name").to_owned());
    let mut hoisted = Vec::new();
    for (per_version, top) in [
        ("subresources", "subresources"),
        ("schema", "validation"),
        ("additionalPrinterColumns", "additionalPrinterColumns"),
        ("selectableFields", "selectableFields"),
    ] {
        let Some(first) = versions.first() else {
            break;
        };
        let want = semantic(first.get(per_version)).cloned();
        if versions
            .iter()
            .all(|v| semantic(v.get(per_version)) == want.as_ref())
        {
            for v in &mut versions {
                v.remove(per_version);
            }
            if let Some(value) = want {
                hoisted.push((top, value));
            }
        }
    }
    for v in &mut versions {
        if let Some(cols) = v.get_mut("additionalPrinterColumns") {
            columns_to_v1beta1(cols)?;
        }
    }
    drop(versions);
    for (top, mut value) in hoisted {
        if top == "additionalPrinterColumns" {
            columns_to_v1beta1(&mut value)?;
        }
        spec.insert(top.to_owned(), value);
    }
    if let Some(name) = first_name {
        spec.insert("version".to_owned(), Value::from(name));
    }
    if let Some(conv) = opt_object(spec, "conversion")? {
        if let Some(Value::Object(mut webhook)) = conv.remove("webhook") {
            if let Some(r) = webhook
                .remove("conversionReviewVersions")
                .filter(|v| !v.is_null())
            {
                conv.insert("conversionReviewVersions".to_owned(), r);
            }
            if let Some(c) = webhook.remove("clientConfig").filter(|v| !v.is_null()) {
                conv.insert("webhookClientConfig".to_owned(), c);
            }
        }
    }
    // `Convert_bool_To_Pointer_bool`: always explicit in v1beta1.
    let puf = spec
        .get("preserveUnknownFields")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    spec.insert("preserveUnknownFields".to_owned(), Value::Bool(puf));
    Ok(())
}

fn columns_to_v1beta1(cols: &mut Value) -> Result<(), String> {
    let Value::Array(items) = cols else {
        return Ok(());
    };
    for c in items {
        let c = c
            .as_object_mut()
            .ok_or_else(|| "printer column is not a JSON object".to_owned())?;
        if let Some(p) = c.remove("jsonPath") {
            c.insert("JSONPath".to_owned(), p);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- Go encoding/json

/// `json.Marshal` of a decoded `interface{}`: sorted keys, HTML-safe string
/// escapes, Go number formatting (`util/json` decodes integers as `int64`,
/// everything else as `float64`).
pub(crate) fn go_json(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_go(v, &mut out);
    out
}

fn write_go(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => write_go_number(n, out),
        Value::String(s) => write_go_string(s, out),
        Value::Array(a) => {
            out.push(b'[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_go(item, out);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_unstable();
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_go_string(k, out);
                out.push(b':');
                if let Some(item) = m.get(k) {
                    write_go(item, out);
                }
            }
            out.push(b'}');
        }
    }
}

/// `util/json` numbers re-encoded by `encoding/json`: an `int64` exactly,
/// anything else as a `float64` (Go's shortest digits, ties to even, `e`
/// spelling), via the repository's differential-tested Go float writer.
fn write_go_number(n: &Number, out: &mut Vec<u8>) {
    if let Some(i) = n.as_i64() {
        out.extend_from_slice(i.to_string().as_bytes());
    } else if let Some(f) = n.as_f64() {
        rk_api_meta::wellknown::write_json_float(f, out);
    }
}

/// `encoding/json` `appendString` with `escapeHTML` (Go >= 1.22 short escapes).
fn write_go_string(s: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c if c < ' ' || matches!(c, '<' | '>' | '&') => {
                let b = u8::try_from(u32::from(c)).unwrap_or(0);
                out.extend_from_slice(b"\\u00");
                out.push(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'));
                out.push(HEX.get(usize::from(b & 0xf)).copied().unwrap_or(b'0'));
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
#[path = "crd_v1beta1_tests.rs"]
mod tests;
