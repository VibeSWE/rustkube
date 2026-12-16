//! CRD compilation: one immutable [`CompiledVersion`] per declared version,
//! built once at admit time and shared (`Arc`) by every request.

use std::sync::Arc;

use rk_api_apiextensions::{
    CustomResourceDefinition, CustomResourceDefinitionNames, CustomResourceDefinitionSpec,
    CustomResourceDefinitionVersion,
};
use rk_api_meta::validation::{BadValue, ErrorList, FieldError, FieldErrorType, FieldPath};
pub use rk_schema::SchemaAdmission;
use rk_schema::{
    CompileOptions, CompiledJsonPath, CompiledPrinterColumn, CompiledScalePaths, CompiledSchema,
    JsonSchemaProps,
};
use serde_json::Value;

use crate::cel::CelTree;
use crate::condition;

const _: () = assert!(core::mem::size_of::<ScalePaths>() <= 96);

/// `subresources.scale` of a version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScalePaths {
    /// `specReplicasPath` (`.spec.replicas`).
    pub spec_replicas_path: String,
    /// `statusReplicasPath` (`.status.replicas`).
    pub status_replicas_path: String,
    /// `labelSelectorPath` (`.status.selector`).
    pub label_selector_path: Option<String>,
}

/// One `additionalPrinterColumns` entry, its JSONPath pre-compiled.
#[derive(Clone, Debug)]
pub struct PrinterColumn {
    /// Column name.
    pub name: String,
    /// `integer` / `number` / `string` / `boolean` / `date`.
    pub type_: String,
    /// OpenAPI format.
    pub format: String,
    /// Column description (defaults to the JSONPath note).
    pub description: String,
    /// `0` = default view, `> 0` = wide only.
    pub priority: i32,
    /// Source JSONPath.
    pub json_path: String,
    /// Compiled JSONPath.
    pub path: CompiledJsonPath,
}

/// The compiled IR of one CRD version.
#[derive(Debug)]
pub struct CompiledVersion {
    /// Version name (`v1`).
    pub name: String,
    /// `served`.
    pub served: bool,
    /// `storage`.
    pub storage: bool,
    /// `deprecated`.
    pub deprecated: bool,
    /// `deprecationWarning` (the `Warning` header of requests to a
    /// deprecated version; upstream's default text when unset).
    pub deprecation_warning: Option<String>,
    /// Compact UTF-8 JSON bytes of `openAPIV3Schema` (published in
    /// discovery-backed OpenAPI via [`Self::openapi_bytes`] /
    /// [`Self::openapi_json`], without pinning a resident `Value` DOM tree).
    openapi_raw: Arc<[u8]>,
    /// Structural schema IR (prune / default / validate / ratchet).
    pub schema: CompiledSchema,
    /// `x-kubernetes-validations` rule tree.
    pub cel: CelTree,
    /// Structured-merge-diff registry (server-side apply).
    pub ssa: rk_ssa::Registry,
    /// `subresources.status` is enabled.
    pub status: bool,
    /// `subresources.scale`.
    pub scale: Option<ScalePaths>,
    /// `additionalPrinterColumns`.
    pub columns: Vec<PrinterColumn>,
    /// `selectableFields` as field-selector labels (`spec.color`).
    pub selectable_fields: Vec<String>,
}

impl CompiledVersion {
    /// Returns the raw compact JSON bytes of `openAPIV3Schema`.
    #[must_use]
    pub fn openapi_bytes(&self) -> &[u8] {
        &self.openapi_raw
    }

    /// Parses and returns `openAPIV3Schema` as a [`serde_json::Value`].
    #[must_use]
    pub fn openapi_json(&self) -> Value {
        serde_json::from_slice(&self.openapi_raw).unwrap_or(Value::Null)
    }
}

/// A compiled CustomResourceDefinition (cheap to clone: the compiled
/// versions are shared).
#[derive(Debug, Clone)]
pub struct CompiledCrd {
    /// `metadata.name` (`<plural>.<group>`).
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
    /// The CRD's own storage key ([`crate::crd_key`]).
    pub key: String,
    /// The `mod_revision` of [`Self::key`] this snapshot was compiled from
    /// (`metadata.resourceVersion`; `0` when unknown). Every custom resource
    /// write is fenced in its store transaction on `key` still being at
    /// exactly this revision, so a write that raced any CRD change (deletion
    /// marking, storage-version switch, delete + recreate) never commits.
    pub mod_rev: u64,
    /// `metadata.generation`.
    pub generation: i64,
    /// `spec.group`.
    pub group: String,
    /// Served names (`status.acceptedNames`, falling back to `spec.names`).
    pub names: CustomResourceDefinitionNames,
    /// `spec.names.plural`: immutable (`metadata.name` is
    /// `<spec.names.plural>.<spec.group>`), so — unlike the served
    /// [`Self::names`], which a stale or revoked `status.acceptedNames` may
    /// still carry differently — the storage [`Self::prefix`] derived from it
    /// never moves for the lifetime of the CRD.
    pub spec_plural: String,
    /// `scope: Namespaced`.
    pub namespaced: bool,
    /// Every declared version, in spec order.
    pub versions: Vec<Arc<CompiledVersion>>,
    /// The `storage: true` version.
    pub storage_version: String,
    /// `Established` is `True`.
    pub established: bool,
    /// Being deleted (`deletionTimestamp` or `Terminating=True`).
    pub terminating: bool,
    /// The `strategy: Webhook` converter (`None` for `strategy: None`, whose
    /// conversion path stays a zero-overhead `apiVersion` rewrite).
    pub conversion: Option<Arc<crate::conversion::WebhookConverter>>,
    /// [`spec_digest`] of the `spec` this was compiled from (`None` when it
    /// could not be encoded). A compiled snapshot is reused for a newer
    /// revision only when this matches too (F-320 audit2 R4-1(b)), so no
    /// server keeps serving a compilation of other spec bytes than the
    /// stored ones, even where uid, generation and names did not move.
    pub input_digest: Option<u128>,
}

/// A 128-bit digest of a CRD's stored `spec` bytes, the compilation input
/// beside the uid, generation, served names and conditions that
/// `refresh_compiled` checks itself. Two keyed SipHash-1-3 runs of the
/// [`DefaultHasher`](std::hash::DefaultHasher) (fixed keys within one
/// binary); it is compared in this process only, never stored.
#[must_use]
pub fn spec_digest(spec: &CustomResourceDefinitionSpec) -> Option<u128> {
    use std::hash::{DefaultHasher, Hasher};
    let mut raw = Vec::with_capacity(1024);
    rk_wire::encode_json(spec, &mut raw).ok()?;
    let half = |seed: u8| {
        let mut h = DefaultHasher::new();
        h.write_u8(seed);
        h.write(&raw);
        h.finish()
    };
    Some((u128::from(half(1)) << 64) | u128::from(half(2)))
}

impl CompiledCrd {
    /// The declared version `name`.
    #[must_use]
    pub fn version(&self, name: &str) -> Option<&Arc<CompiledVersion>> {
        self.versions.iter().find(|v| v.name == name)
    }

    /// The served version `name`.
    #[must_use]
    pub fn served_version(&self, name: &str) -> Option<&Arc<CompiledVersion>> {
        self.version(name).filter(|v| v.served)
    }

    /// The storage version.
    #[must_use]
    pub fn storage(&self) -> Option<&Arc<CompiledVersion>> {
        self.version(&self.storage_version)
    }

    /// `apiVersion` of version `v` (`group/v`).
    #[must_use]
    pub fn api_version(&self, v: &str) -> String {
        format!("{}/{v}", self.group)
    }

    /// Storage prefix of the custom resources:
    /// `/registry/crds/<spec.group>/<spec.names.plural>/`, derived from the
    /// immutable spec names only (never from `status.acceptedNames`), so
    /// writes, watches and the finalization cleanup always agree on it.
    #[must_use]
    pub fn prefix(&self) -> String {
        crate::storage_prefix(&self.group, &self.spec_plural)
    }

    /// Served versions in kube-aware priority order (preferred first).
    #[must_use]
    pub fn served_versions(&self) -> Vec<&Arc<CompiledVersion>> {
        let mut v: Vec<_> = self.versions.iter().filter(|v| v.served).collect();
        v.sort_by(|a, b| kube_version_order(&a.name, &b.name));
        v
    }
}

/// Kube-aware version ordering (`version.CompareKubeAwareVersionStrings`):
/// GA before beta before alpha, higher numbers first; non-Kubernetes
/// versions last, lexically. `Less` sorts first.
#[must_use]
pub fn kube_version_order(a: &str, b: &str) -> core::cmp::Ordering {
    fn parse(v: &str) -> Option<(u8, u64, u64)> {
        let rest = v.strip_prefix('v')?;
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let major: u64 = rest.get(..digits)?.parse().ok()?;
        let tail = rest.get(digits..)?;
        if tail.is_empty() {
            return Some((3, major, 0));
        }
        let (rank, num) = if let Some(n) = tail.strip_prefix("beta") {
            (2, n)
        } else {
            (1, tail.strip_prefix("alpha")?)
        };
        Some((rank, major, num.parse().ok()?))
    }
    match (parse(a), parse(b)) {
        (Some(x), Some(y)) => y.cmp(&x),
        (Some(_), None) => core::cmp::Ordering::Less,
        (None, Some(_)) => core::cmp::Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

fn invalid(path: &FieldPath, value: impl Into<BadValue>, detail: impl Into<String>) -> FieldError {
    FieldError::invalid(path, value, detail)
}

fn schema_field_error(base: &FieldPath, err: &rk_schema::SchemaError) -> FieldError {
    let rel = err.path().trim_start_matches('.');
    let path = if rel.is_empty() {
        base.clone()
    } else {
        FieldPath::new(&format!("{}.{rel}", base.as_str()))
    };
    FieldError::new(
        FieldErrorType::Invalid,
        &path,
        BadValue::Omitted,
        format!("{}: {}", err.kind(), err.message()),
    )
}

/// `additionalPrinterColumns`: validated and JSONPath-compiled once.
fn compile_columns(
    v: &CustomResourceDefinitionVersion,
    path: &FieldPath,
    errs: &mut ErrorList,
) -> (Vec<PrinterColumn>, Vec<CompiledPrinterColumn>) {
    let mut columns = Vec::with_capacity(v.additional_printer_columns.len());
    let mut compiled_columns = Vec::with_capacity(v.additional_printer_columns.len());
    for (i, c) in v.additional_printer_columns.iter().enumerate() {
        let cp = path.child("additionalPrinterColumns").index(i);
        if c.name.is_empty() {
            errs.push(FieldError::required(&cp.child("name"), ""));
        }
        if !matches!(
            c.type_.as_str(),
            "integer" | "number" | "string" | "boolean" | "date"
        ) {
            errs.push(FieldError::not_supported(
                &cp.child("type"),
                c.type_.as_str(),
                &["integer", "number", "string", "boolean", "date"],
            ));
        }
        if !c.format.is_empty()
            && !matches!(
                c.format.as_str(),
                "int32" | "int64" | "float" | "double" | "byte" | "date" | "date-time" | "password"
            )
        {
            errs.push(FieldError::not_supported(
                &cp.child("format"),
                c.format.as_str(),
                &[
                    "int32",
                    "int64",
                    "float",
                    "double",
                    "byte",
                    "date",
                    "date-time",
                    "password",
                ],
            ));
        }
        if c.json_path.is_empty() {
            errs.push(FieldError::required(&cp.child("jsonPath"), ""));
            continue;
        }
        match CompiledJsonPath::compile(&c.json_path) {
            Ok(p) => {
                compiled_columns.push(CompiledPrinterColumn {
                    name: c.name.clone(),
                    column_type: c.type_.clone(),
                    json_path: p.clone(),
                    priority: c.priority,
                });
                columns.push(PrinterColumn {
                    name: c.name.clone(),
                    type_: c.type_.clone(),
                    format: c.format.clone(),
                    description: if c.description.is_empty() {
                        format!(
                            "Custom resource definition column (in JSONPath format): {}",
                            c.json_path
                        )
                    } else {
                        c.description.clone()
                    },
                    priority: c.priority,
                    json_path: c.json_path.clone(),
                    path: p,
                });
            }
            Err(e) => errs.push(invalid(
                &cp.child("jsonPath"),
                c.json_path.as_str(),
                format!("must be a simple json path: {}", e.message()),
            )),
        }
    }
    (columns, compiled_columns)
}

/// Maximum number of `selectableFields` per version.
pub const MAX_SELECTABLE_FIELDS: usize = 8;

/// The schema node at simple path `segs` below `schema` (`properties` only:
/// lists and maps cannot be traversed by a selectable field).
fn schema_at<'v>(schema: &'v Value, segs: &[&str]) -> Option<&'v Value> {
    segs.iter()
        .try_fold(schema, |s, seg| s.get("properties")?.get(*seg))
}

/// `selectableFields`: every JSONPath must be a simple `.a.b` path that
/// resolves through `properties` of the structural schema to a scalar
/// `string`, `integer` or `boolean` field outside `metadata`; no
/// duplicates and at most [`MAX_SELECTABLE_FIELDS`] entries
/// (`ValidateCustomResourceDefinitionVersion`).
fn compile_selectable_fields(
    v: &CustomResourceDefinitionVersion,
    openapi: &Value,
    path: &FieldPath,
    errs: &mut ErrorList,
) -> Vec<String> {
    let sp = path.child("selectableFields");
    if v.selectable_fields.len() > MAX_SELECTABLE_FIELDS {
        errs.push(FieldError::too_many(
            &sp,
            i64::try_from(v.selectable_fields.len()).unwrap_or(i64::MAX),
            8,
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for (i, f) in v.selectable_fields.iter().enumerate() {
        let fp = sp.index(i).child("jsonPath");
        let raw = f.json_path.as_str();
        if raw.is_empty() {
            errs.push(FieldError::required(&fp, ""));
            continue;
        }
        let rest = match raw.strip_prefix('.') {
            Some(r)
                if !r.is_empty()
                    && CompiledJsonPath::compile(raw).is_ok()
                    && r.split('.').all(|seg| {
                        !seg.is_empty()
                            && seg
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    }) =>
            {
                r
            }
            _ => {
                errs.push(invalid(
                    &fp,
                    raw,
                    "must be a simple json path starting with .",
                ));
                continue;
            }
        };
        let segs: Vec<&str> = rest.split('.').collect();
        if segs.first() == Some(&"metadata") {
            errs.push(FieldError::forbidden(
                &fp,
                "must not point to fields in metadata",
            ));
            continue;
        }
        let Some(node) = schema_at(openapi, &segs) else {
            errs.push(invalid(
                &fp,
                raw,
                "is an invalid path: field does not exist in the schema",
            ));
            continue;
        };
        let ty = node.get("type").and_then(Value::as_str).unwrap_or("");
        if !matches!(ty, "string" | "integer" | "boolean") {
            errs.push(invalid(
                &fp,
                raw,
                "selectable field type must be one of: integer, string, boolean",
            ));
            continue;
        }
        if out.iter().any(|o| o == rest) {
            errs.push(FieldError::duplicate(&fp, raw));
            continue;
        }
        out.push(rest.to_owned());
    }
    out
}

/// Validates and compiles one version being admitted (errors under `path` =
/// `spec.versions[i]`); `None` when it has errors.
/// [`compile_version_as`] with [`SchemaAdmission::Strict`].
pub fn compile_version(
    v: &CustomResourceDefinitionVersion,
    path: &FieldPath,
    errs: &mut ErrorList,
) -> Option<CompiledVersion> {
    compile_version_as(v, path, errs, SchemaAdmission::Strict)
}

/// Validates and compiles one version under `admission`: Strict for a create
/// or a changed schema, Unchanged for an update leaving it as it was, Stored
/// for a persisted one (F-320 ratcheting; the upgrade/rollback boundary is
/// on [`SchemaAdmission`]).
pub fn compile_version_as(
    v: &CustomResourceDefinitionVersion,
    path: &FieldPath,
    errs: &mut ErrorList,
    admission: SchemaAdmission,
) -> Option<CompiledVersion> {
    compile_version_with(v, path, errs, admission, true)
}

/// [`compile_version_as`] with upstream's `requirePrunedDefaults` given
/// (an update lifts it when the old object already has an unpruned
/// default, [`old_has_unpruned_defaults`]).
#[allow(clippy::too_many_lines)]
pub fn compile_version_with(
    v: &CustomResourceDefinitionVersion,
    path: &FieldPath,
    errs: &mut ErrorList,
    admission: SchemaAdmission,
    require_pruned_defaults: bool,
) -> Option<CompiledVersion> {
    let before = errs.len();
    let schema_path = path.child("schema").child("openAPIV3Schema");
    let Some(props) = v
        .schema
        .as_ref()
        .and_then(|s| s.open_api_v3_schema.as_deref())
    else {
        errs.push(FieldError::required(&schema_path, "schemas are required"));
        return None;
    };
    // Compile the values upstream decodes, not their spelling (F-320 audit2
    // R4-1): two schemas the update path finds unchanged compile alike.
    let mut decoded = props.clone();
    crate::semantic::decode_values_like_go(&mut decoded);
    let mut raw = Vec::with_capacity(1024);
    if let Err(e) = rk_wire::encode_json(&decoded, &mut raw) {
        errs.push(FieldError::internal(&schema_path, e.to_string()));
        return None;
    }
    let openapi: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => {
            errs.push(FieldError::internal(&schema_path, e.to_string()));
            return None;
        }
    };
    if openapi.get("type").and_then(Value::as_str) != Some("object") {
        let t = openapi.get("type").and_then(Value::as_str).unwrap_or("");
        errs.push(FieldError::invalid(
            &schema_path.child("type"),
            t,
            "must be object at the root",
        ));
    }
    if let Some(meta) = openapi.get("properties").and_then(|p| p.get("metadata")) {
        let allowed = meta.as_object().is_some_and(|m| {
            m.keys()
                .all(|k| matches!(k.as_str(), "type" | "properties"))
        }) && meta
            .get("properties")
            .and_then(Value::as_object)
            .is_none_or(|p| {
                p.keys()
                    .all(|k| matches!(k.as_str(), "name" | "generateName"))
            });
        if !allowed {
            errs.push(FieldError::forbidden(
                &schema_path.child("properties").key("metadata"),
                "must not specify anything other than name and generateName, but metadata is implicitly specified",
            ));
        }
    }
    // Scale subresource paths (compiled once and reused by `CompiledSchema`).
    let subs = v.subresources.as_deref();
    let status = subs.is_some_and(|s| s.status.is_some());
    let mut scale = None;
    let mut compiled_scale: Option<CompiledScalePaths> = None;
    if let Some(sc) = subs.and_then(|s| s.scale.as_deref()) {
        let sp = path.child("subresources").child("scale");
        let check = |p: &str,
                     field: &str,
                     prefixes: &[&str],
                     errs: &mut ErrorList|
         -> Option<CompiledJsonPath> {
            let fp = sp.child(field);
            if p.is_empty() {
                errs.push(FieldError::required(&fp, ""));
                return None;
            }
            let Ok(compiled) = CompiledJsonPath::compile(p) else {
                errs.push(invalid(&fp, p, "must be a simple json path"));
                return None;
            };
            if !prefixes.iter().any(|pre| p.starts_with(pre)) {
                let under = prefixes
                    .iter()
                    .map(|p| p.trim_end_matches('.'))
                    .collect::<Vec<_>>()
                    .join(" or ");
                errs.push(invalid(
                    &fp,
                    p,
                    format!("should be a json path under {under}"),
                ));
                return None;
            }
            Some(compiled)
        };
        let spec_jp = check(
            &sc.spec_replicas_path,
            "specReplicasPath",
            &[".spec."],
            errs,
        );
        let status_jp = check(
            &sc.status_replicas_path,
            "statusReplicasPath",
            &[".status."],
            errs,
        );
        let label_jp = match sc.label_selector_path.as_deref().filter(|s| !s.is_empty()) {
            Some(ls) => check(ls, "labelSelectorPath", &[".spec.", ".status."], errs),
            None => None,
        };
        if let (Some(spec_replicas), Some(status_replicas)) = (spec_jp, status_jp) {
            match CompiledScalePaths::from_compiled(spec_replicas, status_replicas, label_jp) {
                Ok(cs) => compiled_scale = Some(cs),
                Err(e) => errs.push(schema_field_error(&schema_path, &e)),
            }
        }
        scale = Some(ScalePaths {
            spec_replicas_path: sc.spec_replicas_path.clone(),
            status_replicas_path: sc.status_replicas_path.clone(),
            label_selector_path: sc.label_selector_path.clone().filter(|s| !s.is_empty()),
        });
    }
    let (columns, compiled_columns) = compile_columns(v, path, errs);
    let selectable_fields = compile_selectable_fields(v, &openapi, path, errs);
    // Structural schema (reuses the already-compiled scale paths and printer columns).
    let schema = match JsonSchemaProps::from_json(&raw) {
        Ok(p) => match CompiledSchema::compile_with_precompiled_for(
            &p,
            true,
            compiled_scale,
            compiled_columns,
            admission,
        ) {
            Ok(s) => Some(s),
            Err(e) => {
                errs.push(schema_field_error(&schema_path, &e));
                None
            }
        },
        Err(e) => {
            errs.push(schema_field_error(&schema_path, &e));
            None
        }
    };
    let cel = match CelTree::compile(&openapi, &schema_path) {
        Ok(t) => Some(t),
        Err(es) => {
            for e in es {
                errs.push(FieldError::new(
                    FieldErrorType::Invalid,
                    &FieldPath::new(&e.path),
                    if e.rule.is_empty() {
                        BadValue::Omitted
                    } else {
                        BadValue::Str(e.rule)
                    },
                    e.message,
                ));
            }
            None
        }
    };
    // Upstream `ValidateDefaults` on the defaults as written
    // (`validation.go:965-970`, F-320 audit2 R6-2..R6-5): on a create and on
    // every version of an API update, never on a stored definition.
    if admission.validates_defaults() {
        if let Some(s) = &schema {
            let mut checks = crate::meta_coerce::CrdDefaultChecks { cel: cel.as_ref() };
            let budget = i64::try_from(crate::cel::RUNTIME_COST_BUDGET).unwrap_or(i64::MAX);
            errs.append(s.validate_defaults(
                &schema_path,
                require_pruned_defaults,
                &mut checks,
                budget,
            ));
        }
    }
    // Upstream serves a pruned deep copy of every default
    // (`customresource_handler.go:667-684`, `PruneDefaults`, F-320 audit2
    // R5-2); the CRD's own bytes are never rewritten.
    let schema = schema.and_then(|mut s| {
        match s.prune_defaults(&mut crate::meta_coerce::coerce_object_meta) {
            Ok(_changed) => Some(s),
            Err(e) => {
                errs.push(schema_field_error(&schema_path, &e));
                None
            }
        }
    });
    let dynschema = match rk_ssa::smd::DynSchema::for_custom_resource(&raw) {
        Ok(d) => Some(d),
        Err(e) => {
            errs.push(FieldError::internal(&schema_path, e));
            None
        }
    };
    if errs.len() != before {
        return None;
    }
    let (schema, cel, dynschema) = (schema?, cel?, dynschema?);
    Some(CompiledVersion {
        name: v.name.clone(),
        served: v.served,
        storage: v.storage,
        deprecated: v.deprecated,
        deprecation_warning: v.deprecation_warning.clone(),
        openapi_raw: Arc::from(raw.into_boxed_slice()),
        schema,
        cel,
        ssa: rk_ssa::Registry::with_dynamic(&rk_ssa::BUILTIN_GROUPS, dynschema),
        status,
        scale,
        columns,
        selectable_fields,
    })
}

fn condition_true(crd: &CustomResourceDefinition, t: &str) -> bool {
    crd.status
        .conditions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|c| c.type_ == t && c.status == "True")
}

/// Upstream `requirePrunedDefaults(old)` inverted: whether any version of
/// the stored `old` object has a default [`CompiledSchema::prune_defaults`]
/// would change (`schemaHasUnprunedDefaults`,
/// `apis/apiextensions/validation/validation.go:1781-1813`). Only a version
/// that passes upstream's `ValidateStructural` counts (F-320 audit2 R6-6):
/// it is compiled with [`SchemaAdmission::Strict`] (structural rules only;
/// compilation never validates defaults), independently of the Stored-mode
/// compatibility that keeps a legacy rc16 schema serving. Any other version,
/// a legacy nonstructural one included, counts as none, as upstream ignores
/// its error.
#[must_use]
pub fn old_has_unpruned_defaults(old: &CustomResourceDefinition) -> bool {
    old.spec
        .versions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|v| {
            let Some(props) = v
                .schema
                .as_ref()
                .and_then(|s| s.open_api_v3_schema.as_deref())
            else {
                return false;
            };
            let mut decoded = props.clone();
            crate::semantic::decode_values_like_go(&mut decoded);
            let mut raw = Vec::with_capacity(1024);
            if rk_wire::encode_json(&decoded, &mut raw).is_err() {
                return false;
            }
            let Ok(p) = JsonSchemaProps::from_json(&raw) else {
                return false;
            };
            let opts = CompileOptions {
                admission: SchemaAdmission::Strict,
                ..CompileOptions::default()
            };
            embedded_invariants_hold(&p, true)
                && CompiledSchema::compile_with_options(&p, &opts).is_ok_and(|s| {
                    s.has_unpruned_defaults(&mut crate::meta_coerce::coerce_object_meta)
                })
        })
}

/// The invariants of upstream `validateStructuralInvariants`
/// (`pkg/apiserver/schema/validation.go:107-195`) that strict compilation
/// does not check (F-320 audit2 R7-2), over every node outside value
/// validation: at the root and on an embedded resource (`checkMetadata`,
/// `:174`), a declared `kind` / `apiVersion` is a string and a declared
/// `metadata` an object (`:177-188,198-200`); an embedded resource without
/// preserve-unknown-fields declares properties (`:190-192`).
fn embedded_invariants_hold(p: &JsonSchemaProps, root: bool) -> bool {
    let embedded = p.x_kubernetes_embedded_resource;
    if root || embedded {
        let typed = |key: &str, want: &str| {
            p.properties
                .get(key)
                .is_none_or(|s| s.schema_type.as_deref() == Some(want))
        };
        if !(typed("kind", "string")
            && typed("apiVersion", "string")
            && typed("metadata", "object"))
        {
            return false;
        }
    }
    if embedded && p.x_kubernetes_preserve_unknown_fields != Some(true) && p.properties.is_empty() {
        return false;
    }
    let extra = match p.additional_properties.as_ref() {
        Some(rk_schema::AdditionalProperties::Schema(s)) => Some(s.as_ref()),
        _ => None,
    };
    p.properties
        .values()
        .chain(p.items.as_deref())
        .chain(extra)
        .all(|c| embedded_invariants_hold(c, false))
}

/// Compiles a (previously validated or persisted) CRD with
/// [`SchemaAdmission::Stored`], so a CRD an older release admitted keeps
/// serving after an upgrade (load, refresh, watch, migration).
///
/// # Errors
///
/// The version-level errors of [`compile_version_as`] (a CRD stored by an
/// older server that no longer compiles).
pub fn compile_crd(crd: &CustomResourceDefinition) -> Result<CompiledCrd, ErrorList> {
    let mut errs = ErrorList::new();
    let mut versions = Vec::new();
    let vp = FieldPath::new("spec").child("versions");
    for (i, v) in crd
        .spec
        .versions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        if let Some(cv) = compile_version_as(v, &vp.index(i), &mut errs, SchemaAdmission::Stored) {
            versions.push(Arc::new(cv));
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    let storage_version = versions
        .iter()
        .find(|v| v.storage)
        .map(|v| v.name.clone())
        .unwrap_or_default();
    let accepted = &crd.status.accepted_names;
    let names = if accepted.plural.is_empty() {
        crd.spec.names.clone()
    } else {
        accepted.clone()
    };
    // A built-in name is never served, whatever the stored conditions say.
    let established = condition_true(crd, condition::ESTABLISHED)
        && !crate::reserved::names_reserved(&crd.spec.group, &names, &[]);
    Ok(CompiledCrd {
        name: crd.metadata.name.clone(),
        uid: crd.metadata.uid.clone(),
        key: crate::crd_key(&crd.metadata.name),
        mod_rev: crd.metadata.resource_version.parse().unwrap_or(0),
        generation: crd.metadata.generation,
        group: crd.spec.group.clone(),
        names,
        spec_plural: crd.spec.names.plural.clone(),
        namespaced: crd.spec.scope == "Namespaced",
        versions,
        storage_version,
        established,
        terminating: crd.metadata.deletion_timestamp.is_some()
            || condition_true(crd, condition::TERMINATING),
        conversion: crd.spec.conversion.as_deref().and_then(|c| {
            crate::conversion::converter_of(&crd.metadata.name, &c.strategy, c.webhook.as_deref())
                .map(Arc::new)
        }),
        input_digest: spec_digest(&crd.spec),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(extra: Value) -> CustomResourceDefinitionVersion {
        let mut v = serde_json::json!({
            "name": "v1", "served": true, "storage": true,
            "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                "spec": {"type": "object", "properties": {
                    "color": {"type": "string"},
                    "size": {"type": "integer"},
                    "on": {"type": "boolean"},
                    "ratio": {"type": "number"},
                    "nested": {"type": "object", "properties": {"x": {"type": "string"}}},
                    "list": {"type": "array", "items": {"type": "string"}},
                    "a": {"type": "string"}, "b": {"type": "string"}, "c": {"type": "string"},
                    "d": {"type": "string"}, "e": {"type": "string"}, "f": {"type": "string"},
                    "g": {"type": "string"}, "h": {"type": "string"}, "i": {"type": "string"}
                }},
                "status": {"type": "object", "properties": {
                    "replicas": {"type": "integer"}, "selector": {"type": "string"}
                }}
            }}}
        });
        if let (Some(m), Value::Object(e)) = (v.as_object_mut(), extra) {
            m.extend(e);
        }
        let raw = serde_json::to_vec(&v).unwrap();
        let mut w = Vec::new();
        rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut w).unwrap()
    }

    fn compile(extra: Value) -> (Option<CompiledVersion>, ErrorList) {
        let mut errs = ErrorList::new();
        let v = compile_version(
            &version(extra),
            &FieldPath::new("spec").child("versions").index(0),
            &mut errs,
        );
        (v, errs)
    }

    fn fields(paths: &[&str]) -> Value {
        let list: Vec<Value> = paths
            .iter()
            .map(|p| serde_json::json!({"jsonPath": p}))
            .collect();
        serde_json::json!({"selectableFields": list})
    }

    #[test]
    fn selectable_fields_resolve_to_scalar_schema_fields() {
        let (v, errs) = compile(fields(&[
            ".spec.color",
            ".spec.size",
            ".spec.on",
            ".spec.nested.x",
        ]));
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(
            v.unwrap().selectable_fields,
            ["spec.color", "spec.size", "spec.on", "spec.nested.x"]
        );
        for (path, detail) in [
            (".spec.missing", "does not exist"),
            (".spec.nested", "must be one of"),
            (".spec.list", "must be one of"),
            (".spec.ratio", "must be one of"),
            (".metadata.name", "must not point to fields in metadata"),
            ("spec.color", "simple json path"),
            (".spec.list[0]", "simple json path"),
        ] {
            let (v, errs) = compile(fields(&[path]));
            assert!(v.is_none(), "{path}");
            assert!(
                errs.iter().any(|e| e.detail.contains(detail)),
                "{path}: {errs:?}"
            );
        }
        let (_, errs) = compile(fields(&[".spec.color", ".spec.color"]));
        assert!(
            errs.iter().any(|e| e.type_ == FieldErrorType::Duplicate),
            "{errs:?}"
        );
        let nine = [
            ".spec.a", ".spec.b", ".spec.c", ".spec.d", ".spec.e", ".spec.f", ".spec.g", ".spec.h",
            ".spec.i",
        ];
        let (_, errs) = compile(fields(&nine));
        assert!(
            errs.iter()
                .any(|e| e.type_ == FieldErrorType::TooMany && e.detail.contains("at most 8")),
            "{errs:?}"
        );
        let (_, errs) = compile(fields(&nine[..8]));
        assert!(errs.is_empty(), "{errs:?}");
    }

    #[test]
    fn scale_label_selector_may_live_under_spec() {
        let (v, errs) = compile(serde_json::json!({"subresources": {"scale": {
            "specReplicasPath": ".spec.size",
            "statusReplicasPath": ".status.replicas",
            "labelSelectorPath": ".spec.color"
        }}}));
        assert!(errs.is_empty(), "{errs:?}");
        let v = v.expect("compiled version");
        assert_eq!(
            v.scale
                .as_ref()
                .and_then(|s| s.label_selector_path.as_deref()),
            Some(".spec.color")
        );
        assert!(v.schema.scale_paths().is_some());
        assert_eq!(v.openapi_json()["type"], "object");
        assert!(!v.openapi_bytes().is_empty());
    }

    /// F-320 audit2 R5-1: a `number` default above `2^63` reaches the
    /// compiled defaults and the published OpenAPI as the binary64 Go
    /// decodes (`strconv.ParseFloat`, round half to even), bit for bit, in
    /// both admission modes. The oracle is `str::parse::<f64>`, which is
    /// correctly rounded, never `serde_json`.
    #[test]
    fn f320_r6_number_defaults_keep_their_exact_binary64() {
        for (raw, bits) in [
            ("9223372036854806528", 0x43e0_0000_0000_000f_u64),
            ("9223372036854804480", 0x43e0_0000_0000_000e),
            ("9223372036854808576", 0x43e0_0000_0000_0010),
            ("9223372036854807552", 0x43e0_0000_0000_0010),
            ("9223372036854805504", 0x43e0_0000_0000_000e),
            ("9.223372036854807e18", 0x43e0_0000_0000_000f),
        ] {
            assert_eq!(raw.parse::<f64>().unwrap().to_bits(), bits, "oracle {raw}");
            let json = format!(
                r#"{{"name":"v1","served":true,"storage":true,"schema":{{"openAPIV3Schema":{{"type":"object","properties":{{"spec":{{"type":"object","properties":{{"p":{{"type":"number","default":{raw}}}}}}}}}}}}}}}"#
            );
            let mut w = Vec::new();
            let v: CustomResourceDefinitionVersion =
                rk_wire::decode_json(json.as_bytes(), &rk_wire::DecodeOptions::default(), &mut w)
                    .unwrap();
            for admission in [SchemaAdmission::Strict, SchemaAdmission::Stored] {
                let mut errs = ErrorList::new();
                let cv = compile_version_as(&v, &FieldPath::new("v"), &mut errs, admission)
                    .unwrap_or_else(|| panic!("{raw}: {errs:?}"));
                let published = cv
                    .openapi_json()
                    .pointer("/properties/spec/properties/p/default")
                    .and_then(Value::as_f64)
                    .unwrap();
                assert_eq!(published.to_bits(), bits, "openapi {raw} {admission:?}");
                let mut doc = rk_dyndoc::DynDoc::parse_str(r#"{"spec":{}}"#).unwrap();
                cv.schema.apply_defaults(&mut doc).unwrap();
                let defaulted = doc
                    .get_path("spec.p")
                    .and_then(rk_dyndoc::ValueRef::as_f64)
                    .unwrap();
                assert_eq!(defaulted.to_bits(), bits, "default {raw} {admission:?}");
            }
        }
    }

    /// F-320 audit2 R5-2: stored defaults are served pruned in their own
    /// surrounding object (upstream `PruneDefaults`), embedded-resource
    /// metadata coerced, without touching the version's own JSON.
    #[test]
    fn f320_r6_stored_defaults_are_pruned_like_upstream() {
        let props = r#"{
            "p": {"type": "object", "properties": {"kept": {"type": "string"}},
                  "default": {"kept": "yes", "extra": "unexpected"}},
            "l": {"type": "array", "items": {"type": "object", "properties": {"a": {"type": "string"}}},
                  "default": [{"a": "1", "b": "2"}]},
            "m": {"type": "object", "additionalProperties": {"type": "object",
                  "properties": {"x": {"type": "integer", "default": 7}}},
                  "default": {"k": {"y": 1}}},
            "e": {"type": "object", "x-kubernetes-embedded-resource": true,
                  "properties": {"s": {"type": "string"}},
                  "default": {"apiVersion": "v1", "kind": "K", "s": "v", "z": 1,
                              "metadata": {"name": "n", "bogus": 1, "labels": {"a": 1}}}}
        }"#;
        let json = format!(
            r#"{{"name":"v1","served":true,"storage":true,"schema":{{"openAPIV3Schema":{{"type":"object","properties":{{"spec":{{"type":"object","properties":{props}}}}}}}}}}}"#
        );
        let mut w = Vec::new();
        let v: CustomResourceDefinitionVersion =
            rk_wire::decode_json(json.as_bytes(), &rk_wire::DecodeOptions::default(), &mut w)
                .unwrap();
        let mut errs = ErrorList::new();
        let cv = compile_version_as(&v, &FieldPath::new("v"), &mut errs, SchemaAdmission::Stored)
            .unwrap_or_else(|| panic!("{errs:?}"));
        let mut doc = rk_dyndoc::DynDoc::parse_str(r#"{"spec":{}}"#).unwrap();
        cv.schema.apply_defaults(&mut doc).unwrap();
        assert_eq!(
            doc.get_path("spec").map(|s| {
                let mut d = rk_dyndoc::DynDoc::null();
                let id = d.clone_subtree_from(&doc, s.node_id()).unwrap();
                d.set_at_path("", id).unwrap();
                d.to_canonical_json()
            }),
            Some(
                r#"{"e":{"apiVersion":"v1","kind":"K","metadata":{"name":"n"},"s":"v"},"l":[{"a":"1"}],"m":{"k":{"x":7}},"p":{"kept":"yes"}}"#
                    .to_owned()
            )
        );
        // The published schema keeps the stored default as written.
        assert_eq!(
            cv.openapi_json()
                .pointer("/properties/spec/properties/p/default/extra")
                .and_then(Value::as_str),
            Some("unexpected")
        );
        // Admission still refuses an unpruned default.
        let mut errs = ErrorList::new();
        assert!(
            compile_version_as(&v, &FieldPath::new("v"), &mut errs, SchemaAdmission::Strict)
                .is_none()
        );
    }

    fn spec_version(props: &str) -> CustomResourceDefinitionVersion {
        let json = format!(
            r#"{{"name":"v1","served":true,"storage":true,"schema":{{"openAPIV3Schema":{{"type":"object","properties":{{"spec":{{"type":"object","properties":{props}}}}}}}}}}}"#
        );
        let mut w = Vec::new();
        rk_wire::decode_json(json.as_bytes(), &rk_wire::DecodeOptions::default(), &mut w).unwrap()
    }

    fn defaulted_spec(cv: &CompiledVersion) -> String {
        let mut doc = rk_dyndoc::DynDoc::parse_str(r#"{"spec":{}}"#).unwrap();
        cv.schema.apply_defaults(&mut doc).unwrap();
        let s = doc.get_path("spec").unwrap();
        let mut d = rk_dyndoc::DynDoc::null();
        let id = d.clone_subtree_from(&doc, s.node_id()).unwrap();
        d.set_at_path("", id).unwrap();
        d.to_canonical_json()
    }

    /// F-320 audit2 R6-1: stored defaults are pruned by upstream's
    /// algorithm (`pruning/algorithm.go`): the items of a preserving array
    /// are visited in skip mode (undeclared keys stay), and a boolean
    /// `additionalProperties` keeps its keys while their nested objects are
    /// pruned against a nil schema. A create keeps the preserved array's
    /// default, which pruning does not change.
    #[test]
    fn f320_r7_stored_defaults_prune_preserved_items_and_boolean_maps() {
        let l = r#""l": {"type": "array", "x-kubernetes-preserve-unknown-fields": true,
                  "items": {"type": "object", "properties": {"a": {"type": "string"}}},
                  "default": [{"a": "1", "b": "2"}]}"#;
        let m = r#""m": {"type": "object", "additionalProperties": true,
                  "default": {"k": {"extra": 1}}}"#;
        let v = spec_version(&format!("{{{l}, {m}}}"));
        let mut errs = ErrorList::new();
        let cv = compile_version_as(&v, &FieldPath::new("v"), &mut errs, SchemaAdmission::Stored)
            .unwrap_or_else(|| panic!("{errs:?}"));
        assert_eq!(
            defaulted_spec(&cv),
            r#"{"l":[{"a":"1","b":"2"}],"m":{"k":{}}}"#
        );
        let alone = spec_version(&format!("{{{l}}}"));
        let mut errs = ErrorList::new();
        let cv = compile_version_as(
            &alone,
            &FieldPath::new("v"),
            &mut errs,
            SchemaAdmission::Strict,
        );
        assert!(errs.is_empty(), "a create admits it: {errs:?}");
        assert_eq!(
            cv.map(|cv| defaulted_spec(&cv)).as_deref(),
            Some(r#"{"l":[{"a":"1","b":"2"}]}"#)
        );
        // m's default has a field pruning removes: a create refuses it.
        let mut errs = ErrorList::new();
        let refused = spec_version(&format!("{{{m}}}"));
        assert!(
            compile_version_as(
                &refused,
                &FieldPath::new("v"),
                &mut errs,
                SchemaAdmission::Strict
            )
            .is_none()
        );
    }
}
