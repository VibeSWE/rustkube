//! Offline Kubernetes K3s corpus round-trip verification harness.
//!
//! Reads a captured K3s corpus directory (never hard-coded; supplied by caller
//! or `RK_K3S_CORPUS`), parses `gvr-index.json`, and verifies:
//!
//! 1. **100% of built-in Kubernetes apiserver GVRs** decode and re-encode in
//!    BOTH JSON (`FieldValidation::Strict`, zero warnings, zero silently
//!    dropped fields, deep recursive JSON semantic equality) and Protobuf
//!    (`k8s\0` + `runtime.Unknown` envelope + inner typed `*List` and per-item
//!    wire bytes **byte-for-byte identical** to upstream K3s).
//! 2. **JSON vs Protobuf semantic equivalence** for every item with matching
//!    `(namespace, name, uid, resourceVersion)` across the JSON and Protobuf
//!    list captures.
//! 3. **Aggregated APIService GVRs** (`metrics.k8s.io/v1beta1`) and **CRD
//!    GVRs** (`protobuf == "HTTP 406"`) are cleanly classified and structurally
//!    verified (valid JSON list + valid `k8s\0` `Unknown` protobuf envelope
//!    round-trip where protobuf is served).
//!
//! **Privacy invariant:** diagnostics only emit GVR names, counts, item
//! indices, JSON field paths, and protobuf tag paths — never Secret/ConfigMap
//! payloads, string values, or cluster-private names.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::needless_pass_by_value,
    clippy::format_push_string,
    dead_code
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use rk_api_meta::ObjectMeta;
use rk_api_meta::schema::{
    FieldVisitorMut, INLINE, MSG_JSON_SCHEMA_OR_ARRAY, MSG_JSON_SCHEMA_OR_BOOL,
    MSG_JSON_SCHEMA_OR_STRING_ARRAY, MSG_JSON_UNION_MASK, Message, Schema, Value, ValueVisitorMut,
    WellKnown,
};
use rk_wire::protobuf::{
    WireVal, decode_protobuf, decode_protobuf_body, encode_protobuf, encode_protobuf_body,
    next_field, parse_unknown, put_bytes,
};
use rk_wire::url::FieldValidation;
use rk_wire::{DecodeOptions, WireError, decode_json, encode_json};
use serde_json::Value as JsonValue;

/// One entry in `<corpus>/gvr-index.json`.
#[derive(Clone, Debug)]
pub(crate) struct GvrIndexEntry {
    pub(crate) gvr: String,
    pub(crate) kind: String,
    pub(crate) namespaced: bool,
    pub(crate) json_status: String,
    pub(crate) items: usize,
    pub(crate) protobuf_status: String,
}

/// Classification of a GVR from `gvr-index.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GvrCategory {
    /// Built-in Kubernetes apiserver GVR with generated Rust types in `rk-api-*`.
    Builtin,
    /// External aggregated APIService GVR (e.g. `metrics.k8s.io/v1beta1` from `metrics-server`).
    AggregatedApiService,
    /// CustomResourceDefinition GVR backed by positive CRD evidence in
    /// `apiextensions.k8s.io/v1/customresourcedefinitions`.
    Crd,
    /// Unrecognized GVR (not built-in, not aggregated, and no CRD evidence).
    Unknown,
}

/// Sanitized failure record (never contains secret/configmap values or private names).
#[derive(Clone, Debug)]
pub(crate) struct CorpusFailure {
    pub(crate) gvr: String,
    pub(crate) page: String,
    pub(crate) stage: &'static str,
    pub(crate) detail: String,
}

/// Aggregate verification summary across an entire corpus directory.
#[derive(Clone, Debug, Default)]
pub(crate) struct CorpusReport {
    pub(crate) total_gvrs: usize,
    pub(crate) builtin_gvrs: usize,
    pub(crate) aggregated_gvrs: usize,
    pub(crate) crd_gvrs: usize,
    pub(crate) redacted_corpus: bool,
    pub(crate) redacted_pb_omitted: usize,

    pub(crate) builtin_json_pages: usize,
    pub(crate) builtin_json_items: usize,
    pub(crate) builtin_json_dropped_fields: usize,

    pub(crate) builtin_pb_pages: usize,
    pub(crate) builtin_pb_pages_byte_identical: usize,
    pub(crate) builtin_pb_items: usize,
    pub(crate) builtin_pb_items_byte_identical: usize,

    pub(crate) json_pb_items_compared: usize,
    pub(crate) json_pb_items_equal: usize,

    pub(crate) aggregated_json_pages: usize,
    pub(crate) aggregated_json_items: usize,
    pub(crate) aggregated_pb_pages: usize,
    pub(crate) aggregated_pb_envelopes_identical: usize,

    pub(crate) crd_json_pages: usize,
    pub(crate) crd_json_items: usize,
    pub(crate) crd_pb_pages: usize,
    pub(crate) crd_pb_envelopes_identical: usize,

    pub(crate) failures: Vec<CorpusFailure>,
}

impl CorpusReport {
    pub(crate) fn is_ok(&self) -> bool {
        self.failures.is_empty()
            && self.builtin_json_dropped_fields == 0
            && self.total_gvrs > 0
            && self.builtin_gvrs > 0
            && self.builtin_json_pages > 0
    }

    pub(crate) fn format_summary(&self) -> String {
        let mut s = String::new();
        writeln!(
            s,
            "GVRs: total={} (builtin={}, aggregated={}, crd={}) redacted={}",
            self.total_gvrs,
            self.builtin_gvrs,
            self.aggregated_gvrs,
            self.crd_gvrs,
            self.redacted_corpus
        )
        .ok();
        writeln!(
            s,
            "Builtin JSON:     pages={} items={} dropped_fields={}",
            self.builtin_json_pages, self.builtin_json_items, self.builtin_json_dropped_fields
        )
        .ok();
        writeln!(
            s,
            "Builtin Protobuf: pages={}/{} byte-identical, items={}/{} byte-identical (redacted_omitted={})",
            self.builtin_pb_pages_byte_identical,
            self.builtin_pb_pages,
            self.builtin_pb_items_byte_identical,
            self.builtin_pb_items,
            self.redacted_pb_omitted
        )
        .ok();
        writeln!(
            s,
            "JSON vs Protobuf: items_compared={} items_equal={}",
            self.json_pb_items_compared, self.json_pb_items_equal
        )
        .ok();
        writeln!(
            s,
            "Aggregated API:   json_pages={} json_items={} pb_envelopes_identical={}/{}",
            self.aggregated_json_pages,
            self.aggregated_json_items,
            self.aggregated_pb_envelopes_identical,
            self.aggregated_pb_pages
        )
        .ok();
        if self.crd_pb_pages > 0 {
            writeln!(
                s,
                "CRDs:             json_pages={} json_items={} pb_envelopes_identical={}/{}",
                self.crd_json_pages,
                self.crd_json_items,
                self.crd_pb_envelopes_identical,
                self.crd_pb_pages
            )
            .ok();
        } else {
            writeln!(
                s,
                "CRDs (JSON-only): json_pages={} json_items={}",
                self.crd_json_pages, self.crd_json_items
            )
            .ok();
        }
        writeln!(s, "Failures:         {}", self.failures.len()).ok();
        for (i, f) in self.failures.iter().take(120).enumerate() {
            writeln!(
                s,
                "  [{i}] {} ({}) [{}]: {}",
                f.gvr, f.page, f.stage, f.detail
            )
            .ok();
        }
        if self.failures.len() > 120 {
            writeln!(
                s,
                "  ... ({} more failures omitted)",
                self.failures.len() - 120
            )
            .ok();
        }
        s
    }
}

/// Parses `<corpus_dir>/gvr-index.json`.
pub(crate) fn load_gvr_index(corpus_dir: &Path) -> Result<Vec<GvrIndexEntry>, String> {
    let idx_path = corpus_dir.join("gvr-index.json");
    let raw =
        fs::read(&idx_path).map_err(|e| format!("failed to read {}: {e}", idx_path.display()))?;
    let val: JsonValue = serde_json::from_slice(&raw).map_err(|e| {
        format!(
            "failed to parse {}: {}",
            idx_path.display(),
            sanitize_serde_error(&e)
        )
    })?;
    let arr = val
        .as_array()
        .ok_or_else(|| "gvr-index.json root is not a JSON array".to_owned())?;
    if arr.is_empty() {
        return Err("gvr-index.json is empty".to_owned());
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen_gvrs = BTreeSet::new();
    for (i, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("gvr-index.json[{i}] is not an object"))?;
        let get_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("gvr-index.json[{i}].{k} missing or not string"))
        };
        let namespaced = obj
            .get("namespaced")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| format!("gvr-index.json[{i}].namespaced missing or not bool"))?;
        let items = obj
            .get("items")
            .and_then(JsonValue::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| format!("gvr-index.json[{i}].items missing or not u64"))?;
        let gvr = get_str("gvr")?;
        if !seen_gvrs.insert(gvr.clone()) {
            return Err(format!(
                "gvr-index.json contains duplicate GVR entry at index {i}"
            ));
        }
        out.push(GvrIndexEntry {
            gvr,
            kind: get_str("kind")?,
            namespaced,
            json_status: get_str("json")?,
            items,
            protobuf_status: get_str("protobuf")?,
        });
    }
    Ok(out)
}

/// Returns `true` if `group` is a known built-in Kubernetes apiserver API group
/// (resolved strictly before inspecting capture statuses like `HTTP 406`).
fn is_builtin_api_group(group: &str) -> bool {
    matches!(
        group,
        "core"
            | "admissionregistration.k8s.io"
            | "apiextensions.k8s.io"
            | "apiregistration.k8s.io"
            | "apps"
            | "authentication.k8s.io"
            | "authorization.k8s.io"
            | "autoscaling"
            | "batch"
            | "certificates.k8s.io"
            | "coordination.k8s.io"
            | "discovery.k8s.io"
            | "events.k8s.io"
            | "flowcontrol.apiserver.k8s.io"
            | "internal.apiserver.k8s.io"
            | "networking.k8s.io"
            | "node.k8s.io"
            | "policy"
            | "rbac.authorization.k8s.io"
            | "resource.k8s.io"
            | "scheduling.k8s.io"
            | "storage.k8s.io"
            | "storagemigration.k8s.io"
    )
}

/// Positive CRD evidence extracted from
/// `apiextensions.k8s.io/v1/customresourcedefinitions` for a served GVR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CrdEvidence {
    pub(crate) kind: String,
    pub(crate) list_kind: String,
}

/// Exact allowlist of supported aggregated APIService GVRs and their expected
/// `(item_kind, list_kind)` pairs.
fn aggregated_gvr_kinds(gvr: &str) -> Option<(&'static str, &'static str)> {
    match gvr {
        "metrics.k8s.io/v1beta1/nodes" => Some(("NodeMetrics", "NodeMetricsList")),
        "metrics.k8s.io/v1beta1/pods" => Some(("PodMetrics", "PodMetricsList")),
        _ => None,
    }
}

/// Loads positive CRD evidence (`<group>/<version>/<plural>` -> `CrdEvidence`
/// for every served version) from the corpus's
/// `apiextensions.k8s.io/v1/customresourcedefinitions` JSON pages using
/// [`ExactJson`] (supporting deep opaque schema examples past `serde_json`'s
/// 128-level limit). Any I/O or JSON parse failure on an advertised CRD page
/// is recorded as a sanitized `crd-evidence-parse-error` failure rather than
/// silently skipped.
fn load_crd_evidence(
    corpus_dir: &Path,
    entries: &[GvrIndexEntry],
    report: &mut CorpusReport,
) -> BTreeMap<String, CrdEvidence> {
    const CRD_GVR: &str = "apiextensions.k8s.io/v1/customresourcedefinitions";
    let mut crd_gvrs = BTreeMap::new();
    let expected_pages = entries
        .iter()
        .find(|e| e.gvr == CRD_GVR)
        .and_then(|e| parse_ok_page_count(&e.json_status));
    let (pages, stray_count) = discover_pages_raw(corpus_dir, "json", CRD_GVR, "json");
    let Some(expected) = expected_pages else {
        // Without a valid advertised page count in gvr-index.json, never use
        // unadvertised files as CRD evidence and never disclose their suffixes.
        let unadvertised = pages.len().saturating_add(stray_count);
        if unadvertised > 0 {
            report.failures.push(CorpusFailure {
                gvr: CRD_GVR.to_owned(),
                page: "json".to_owned(),
                stage: "stray-page",
                detail: format!("{unadvertised} stray/unadvertised json file(s)"),
            });
        }
        return crd_gvrs;
    };
    for (page_idx, path) in pages {
        if page_idx >= expected {
            continue;
        }
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                report.failures.push(CorpusFailure {
                    gvr: CRD_GVR.to_owned(),
                    page: format!("json:page{page_idx}"),
                    stage: "crd-evidence-parse-error",
                    detail: format!("io error ({:?})", e.kind()),
                });
                continue;
            }
        };
        let val = match ExactJson::parse(&raw) {
            Ok(v) => v,
            Err(e) => {
                report.failures.push(CorpusFailure {
                    gvr: CRD_GVR.to_owned(),
                    page: format!("json:page{page_idx}"),
                    stage: "crd-evidence-parse-error",
                    detail: e,
                });
                continue;
            }
        };
        let ExactJson::Object(obj) = &val else {
            report.failures.push(CorpusFailure {
                gvr: CRD_GVR.to_owned(),
                page: format!("json:page{page_idx}"),
                stage: "crd-evidence-parse-error",
                detail: format!("JSON root has type {}, expected object", json_kind(&val)),
            });
            continue;
        };
        if !matches!(
            obj.get("apiVersion"),
            Some(ExactJson::String(s)) if s == "apiextensions.k8s.io/v1"
        ) || !matches!(
            obj.get("kind"),
            Some(ExactJson::String(s)) if s == "CustomResourceDefinitionList"
        ) {
            continue;
        }
        let Some(ExactJson::Array(items)) = obj.get("items") else {
            continue;
        };
        for item in items {
            let ExactJson::Object(item_obj) = item else {
                continue;
            };
            let Some(ExactJson::Object(spec)) = item_obj.get("spec") else {
                continue;
            };
            let Some(ExactJson::String(group)) = spec.get("group") else {
                continue;
            };
            let Some(ExactJson::Object(names)) = spec.get("names") else {
                continue;
            };
            let Some(ExactJson::String(plural)) = names.get("plural") else {
                continue;
            };
            let Some(ExactJson::String(kind)) = names.get("kind") else {
                continue;
            };
            if group.is_empty() || plural.is_empty() || kind.is_empty() {
                continue;
            }
            let list_kind = match names.get("listKind") {
                Some(ExactJson::String(s)) if !s.is_empty() => s.clone(),
                _ => format!("{kind}List"),
            };
            let Some(ExactJson::Array(versions)) = spec.get("versions") else {
                continue;
            };
            for ver in versions {
                let ExactJson::Object(ver_obj) = ver else {
                    continue;
                };
                if !matches!(ver_obj.get("served"), Some(ExactJson::Bool(true))) {
                    continue;
                }
                if let Some(ExactJson::String(vname)) = ver_obj.get("name") {
                    if !vname.is_empty() {
                        crd_gvrs.insert(
                            format!("{group}/{vname}/{plural}"),
                            CrdEvidence {
                                kind: kind.clone(),
                                list_kind: list_kind.clone(),
                            },
                        );
                    }
                }
            }
        }
    }
    crd_gvrs
}

/// Classifies a GVR entry strictly by ownership FIRST (before inspecting capture
/// status): built-in API groups -> `Builtin`; exact allowlisted `metrics.k8s.io`
/// GVRs & kinds -> `AggregatedApiService`; GVRs with positive CRD evidence ->
/// `Crd`; anything else -> `Unknown` (fails loudly).
pub(crate) fn classify_gvr(
    entry: &GvrIndexEntry,
    crd_gvrs: &BTreeMap<String, CrdEvidence>,
) -> GvrCategory {
    let parts: Vec<&str> = entry.gvr.split('/').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return GvrCategory::Unknown;
    }
    let group = parts[0];
    if is_builtin_api_group(group) {
        return GvrCategory::Builtin;
    }
    if group == "metrics.k8s.io" {
        return match aggregated_gvr_kinds(&entry.gvr) {
            Some((expected_kind, _)) if entry.kind == expected_kind => {
                GvrCategory::AggregatedApiService
            }
            _ => GvrCategory::Unknown,
        };
    }
    if crd_gvrs.contains_key(&entry.gvr) {
        return GvrCategory::Crd;
    }
    GvrCategory::Unknown
}

/// Parses an advertised capture status of the form `"ok (1 page)"` or
/// `"ok (N pages)"` (`N >= 1`, canonical decimal). Returns `None` for any
/// non-`ok` status (`HTTP 503`, `HTTP 406`, `ok (0 pages)`, etc.).
fn parse_ok_page_count(status: &str) -> Option<usize> {
    let inner = status.strip_prefix("ok (")?.strip_suffix(')')?;
    let num_str = inner
        .strip_suffix(" page")
        .or_else(|| inner.strip_suffix(" pages"))?;
    let n: usize = num_str.parse().ok()?;
    if n == 0 || n.to_string() != num_str {
        return None;
    }
    Some(n)
}

/// Computes expected `(apiVersion, listKind)` for a GVR index entry, honoring
/// an explicit `list_kind_override` (e.g. CRD `spec.names.listKind` or exact
/// allowlisted aggregated list kind) when provided.
fn expected_list_type_meta_with(
    entry: &GvrIndexEntry,
    list_kind_override: Option<&str>,
) -> Option<(String, String)> {
    let parts: Vec<&str> = entry.gvr.split('/').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) || entry.kind.is_empty() {
        return None;
    }
    let api_version = if parts[0] == "core" {
        parts[1].to_owned()
    } else {
        format!("{}/{}", parts[0], parts[1])
    };
    let kind = match list_kind_override {
        Some(lk) if !lk.is_empty() => lk.to_owned(),
        _ => format!("{}List", entry.kind),
    };
    Some((api_version, kind))
}

/// Computes expected `(apiVersion, <Kind>List)` for a GVR index entry.
fn expected_list_type_meta(entry: &GvrIndexEntry) -> Option<(String, String)> {
    expected_list_type_meta_with(entry, None)
}

/// Validates that a JSON List page is a top-level Object with exact expected
/// `apiVersion`, exact expected `listKind`, and an `items` array whose EVERY
/// element is a JSON Object (or `null` for an empty Kubernetes List object).
/// Never accepts top-level `null`, mismatched List kinds, or non-Object items.
fn validate_json_list_page<'a>(
    expected_av: &str,
    expected_kind: &str,
    val: &'a ExactJson,
) -> Result<Option<&'a [ExactJson]>, String> {
    let ExactJson::Object(obj) = val else {
        return Err(format!(
            "JSON root has type {}, expected object",
            json_kind(val)
        ));
    };
    match obj.get("apiVersion") {
        Some(ExactJson::String(s)) if s == expected_av => {}
        Some(other) => {
            return Err(format!(
                "list.apiVersion mismatch (got type {})",
                json_kind(other)
            ));
        }
        None => {
            return Err("missing required list.apiVersion".to_owned());
        }
    }
    match obj.get("kind") {
        Some(ExactJson::String(s)) if s == expected_kind => {}
        Some(other) => {
            return Err(format!(
                "list.kind mismatch (got type {})",
                json_kind(other)
            ));
        }
        None => {
            return Err("missing required list.kind".to_owned());
        }
    }
    match obj.get("items") {
        Some(ExactJson::Array(arr)) => {
            for (idx, elem) in arr.iter().enumerate() {
                if !matches!(elem, ExactJson::Object(_)) {
                    return Err(format!(
                        "items[{idx}] has type {}, expected object",
                        json_kind(elem)
                    ));
                }
            }
            Ok(Some(arr.as_slice()))
        }
        Some(ExactJson::Null) => Ok(None),
        Some(other) => Err(format!(
            "items has type {}, expected array or null",
            json_kind(other)
        )),
        None => Err("missing required items field".to_owned()),
    }
}

/// Discovers page files (`<resource>.page<N>.<ext>`) and counts any
/// stray/malformed `<resource>.page*.<ext>` files for a GVR (never returning
/// arbitrary raw filenames so private filenames can never leak into diagnostics).
fn discover_pages_raw(
    corpus_dir: &Path,
    format_dir: &str,
    gvr: &str,
    ext: &str,
) -> (Vec<(usize, PathBuf)>, usize) {
    let parts: Vec<&str> = gvr.split('/').collect();
    if parts.len() != 3 {
        return (Vec::new(), 0);
    }
    let dir = corpus_dir
        .join("objects")
        .join(format_dir)
        .join(parts[0])
        .join(parts[1]);
    let prefix = format!("{}.page", parts[2]);
    let suffix = format!(".{ext}");
    let Ok(rd) = fs::read_dir(&dir) else {
        return (Vec::new(), 0);
    };
    let mut found: Vec<(usize, PathBuf)> = Vec::new();
    let mut stray_count: usize = 0;
    for entry in rd.flatten() {
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if let Some(rest) = name
            .strip_prefix(&prefix)
            .and_then(|s| s.strip_suffix(&suffix))
        {
            match rest.parse::<usize>() {
                Ok(page_num) if page_num.to_string() == rest => found.push((page_num, path)),
                _ => stray_count += 1,
            }
        }
    }
    found.sort_by_key(|(n, _)| *n);
    (found, stray_count)
}

/// Validates that pages `0..expected_pages` exist exactly once with zero
/// missing pages and zero stray/out-of-range pages in `O(discovered)` memory
/// and time (never allocating or iterating proportional to `expected_pages`).
fn discover_expected_pages(
    corpus_dir: &Path,
    format_dir: &str,
    gvr: &str,
    ext: &str,
    expected_pages: usize,
    report: &mut CorpusReport,
) -> Vec<(usize, PathBuf)> {
    const MAX_MISSING_RANGE_FAILURES: usize = 16;

    let (found, mut stray_count) = discover_pages_raw(corpus_dir, format_dir, gvr, ext);
    let mut by_idx: BTreeMap<usize, PathBuf> = BTreeMap::new();
    for (num, path) in found {
        if num >= expected_pages {
            stray_count += 1;
            continue;
        }
        if by_idx.insert(num, path).is_some() {
            report.failures.push(CorpusFailure {
                gvr: gvr.to_owned(),
                page: format!("{format_dir}:page{num}"),
                stage: "duplicate-page",
                detail: format!("duplicate page index {num}"),
            });
        }
    }
    if stray_count > 0 {
        report.failures.push(CorpusFailure {
            gvr: gvr.to_owned(),
            page: format_dir.to_owned(),
            stage: "stray-page",
            detail: format!("found {stray_count} malformed/out-of-range {format_dir} page file(s)"),
        });
    }

    // Compute missing ranges in O(discovered) memory & time.
    let mut missing_ranges: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for &idx in by_idx.keys() {
        if idx > cursor {
            missing_ranges.push((cursor, idx));
        }
        cursor = idx + 1;
    }
    if cursor < expected_pages {
        missing_ranges.push((cursor, expected_pages));
    }
    let total_missing_pages: usize = missing_ranges.iter().map(|(s, e)| e - s).sum();
    for (start, end) in missing_ranges.iter().take(MAX_MISSING_RANGE_FAILURES) {
        let count = end - start;
        let (page_label, detail) = if count == 1 {
            (
                format!("{format_dir}:page{start}"),
                format!("missing advertised page {start} of {expected_pages} ({format_dir})"),
            )
        } else {
            let last = end - 1;
            (
                format!("{format_dir}:pages{start}..={last}"),
                format!(
                    "missing {count} advertised pages [{start}..{end}) of {expected_pages} ({format_dir})"
                ),
            )
        };
        report.failures.push(CorpusFailure {
            gvr: gvr.to_owned(),
            page: page_label,
            stage: "missing-page",
            detail,
        });
    }
    if missing_ranges.len() > MAX_MISSING_RANGE_FAILURES {
        report.failures.push(CorpusFailure {
            gvr: gvr.to_owned(),
            page: format_dir.to_owned(),
            stage: "missing-page",
            detail: format!(
                "... ({} additional missing page range(s), {total_missing_pages} total missing page(s) of {expected_pages} in {format_dir})",
                missing_ranges.len() - MAX_MISSING_RANGE_FAILURES
            ),
        });
    }

    by_idx.into_iter().collect()
}

/// Sanitizes a `WireError` for corpus diagnostics (kind + HTTP status only;
/// never prints `e.detail()` which may contain dynamic map keys or user data).
fn sanitize_wire_error(e: &WireError) -> String {
    format!("{:?} (http {})", e.kind(), e.http_status())
}

/// Sanitizes a `serde_json::Error` (error category + line/col only; never
/// prints payload text).
fn sanitize_serde_error(e: &serde_json::Error) -> String {
    format!("{:?} at line {} col {}", e.classify(), e.line(), e.column())
}

fn wire_val_type_name(v: WireVal<'_>) -> &'static str {
    match v {
        WireVal::Varint(_) => "varint",
        WireVal::Fixed64(_) => "fixed64",
        WireVal::Bytes(_) => "bytes",
        WireVal::Fixed32(_) => "fixed32",
    }
}

fn strict_opts_for(len: usize) -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Strict,
        max_len: len.max(rk_wire::json::DEFAULT_MAX_BODY),
        max_elements: u32::MAX / 2,
        max_decoded_bytes: u32::MAX / 2,
        ..DecodeOptions::default()
    }
}

/// Exact-token JSON AST preserving raw JSON number lexemes verbatim without
/// `f64` rounding (so e.g. `1.0000000000000001` and `1.0` stay distinct).
#[derive(Clone, Debug)]
pub(crate) enum ExactJson {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<ExactJson>),
    Object(BTreeMap<String, ExactJson>),
}

impl ExactJson {
    /// Parses RFC 8259 JSON bytes into an `ExactJson` tree with sanitized
    /// error messages (never leaking payload text) and bounded nesting depth.
    pub(crate) fn parse(input: &[u8]) -> Result<Self, String> {
        if std::str::from_utf8(input).is_err() {
            return Err("invalid UTF-8 in JSON".to_owned());
        }
        let mut p = ExactJsonParser {
            bytes: input,
            pos: 0,
            depth: 0,
        };
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing JSON bytes at byte {}", p.pos));
        }
        Ok(val)
    }
}

struct ExactJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl ExactJsonParser<'_> {
    const MAX_DEPTH: usize = 1024;

    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<ExactJson, String> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b'n') if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") => {
                self.pos += 4;
                Ok(ExactJson::Null)
            }
            Some(b't') if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") => {
                self.pos += 4;
                Ok(ExactJson::Bool(true))
            }
            Some(b'f') if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") => {
                self.pos += 5;
                Ok(ExactJson::Bool(false))
            }
            Some(b'"') => self.parse_string().map(ExactJson::String),
            Some(b'-' | b'0'..=b'9') => self.parse_number().map(ExactJson::Number),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            _ => Err(format!("invalid JSON token at byte {}", self.pos)),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        let mut out = String::new();
        match rk_api_meta::decode_json_string(self.bytes, self.pos, &mut out) {
            Ok(end) => {
                self.pos = end;
                Ok(out)
            }
            Err(_) => Err(format!("invalid JSON string at byte {}", self.pos)),
        }
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos).copied() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    return Err(format!("leading zero in JSON number at byte {start}"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at byte {start}")),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(format!("invalid fractional JSON number at byte {start}"));
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(format!("invalid exponent in JSON number at byte {start}"));
            }
        }
        let Ok(raw) = std::str::from_utf8(&self.bytes[start..self.pos]) else {
            return Err(format!("invalid UTF-8 in JSON number at byte {start}"));
        };
        Ok(raw.to_owned())
    }

    fn parse_array(&mut self) -> Result<ExactJson, String> {
        if self.depth >= Self::MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.depth += 1;
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ExactJson::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ExactJson::Array(items));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in JSON array at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<ExactJson, String> {
        if self.depth >= Self::MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.depth += 1;
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ExactJson::Object(map));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(format!("expected JSON object key at byte {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(format!(
                    "expected ':' after JSON object key at byte {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos).copied() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ExactJson::Object(map));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in JSON object at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

/// Exact decimal canonicalization of a JSON number token into
/// `(is_neg, significant_digits, base10_exponent)`.
///
/// Examples:
/// - `0`, `-0`, `0.0`, `-0e10` -> `(false, "", 0)`
/// - `1e3`, `1000`, `1000.0` -> `(false, "1", 3)`
/// - `9007199254740993` -> `(false, "9007199254740993", 0)`
/// - `9007199254740992` -> `(false, "9007199254740992", 0)` (distinct!)
/// - `1.0000000000000001` -> `(false, "10000000000000001", -16)` (distinct from `1.0`!)
fn canonicalize_json_number(raw: &str) -> Option<(bool, String, i128)> {
    let (is_neg, rest) = match raw.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, raw),
    };
    let (mantissa, exp_part) = match rest.find(['e', 'E']) {
        Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
        None => (rest, None),
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(pos) => (&mantissa[..pos], &mantissa[pos + 1..]),
        None => (mantissa, ""),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if let Some(e) = exp_part {
        let e_digits = e.strip_prefix(['+', '-']).unwrap_or(e);
        if e_digits.is_empty() || !e_digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    let trimmed_start = digits.trim_start_matches('0');
    if trimmed_start.is_empty() {
        return Some((false, String::new(), 0));
    }
    let mut exp: i128 = match exp_part {
        Some(e) => e.parse::<i128>().ok()?,
        None => 0,
    };
    exp = exp.checked_sub(i128::try_from(frac_part.len()).ok()?)?;
    let trimmed = trimmed_start.trim_end_matches('0');
    let trailing_zeros = trimmed_start.len() - trimmed.len();
    exp = exp.checked_add(i128::try_from(trailing_zeros).ok()?)?;
    Some((is_neg, trimmed.to_owned(), exp))
}

/// Exact mathematical equality of two raw JSON number tokens without `f64` rounding.
pub(crate) fn json_numbers_equal(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (canonicalize_json_number(a), canonicalize_json_number(b)) {
        (Some(ca), Some(cb)) => ca == cb,
        _ => false,
    }
}

/// Fast recursive semantic equality of two exact JSON values (object key-order
/// independent, exact decimal number equality).
fn json_values_semantically_equal(a: &ExactJson, b: &ExactJson) -> bool {
    match (a, b) {
        (ExactJson::Null, ExactJson::Null) => true,
        (ExactJson::Bool(x), ExactJson::Bool(y)) => x == y,
        (ExactJson::Number(x), ExactJson::Number(y)) => json_numbers_equal(x, y),
        (ExactJson::String(x), ExactJson::String(y)) => x == y,
        (ExactJson::Array(x), ExactJson::Array(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|(vx, vy)| json_values_semantically_equal(vx, vy))
        }
        (ExactJson::Object(x), ExactJson::Object(y)) => {
            x.len() == y.len()
                && x.iter().all(|(k, vx)| {
                    y.get(k)
                        .is_some_and(|vy| json_values_semantically_equal(vx, vy))
                })
        }
        _ => false,
    }
}

/// Classification of a recursive JSON diff finding (sanitized: schema paths
/// only, `<map-key>` / `<opaque-key>` / `<unknown-key>` for non-schema keys,
/// never prints dynamic map keys or scalar values).
#[derive(Clone, Debug)]
struct JsonDiff {
    path: String,
    dropped_field: bool,
    detail: String,
}

fn json_kind(v: &ExactJson) -> &'static str {
    match v {
        ExactJson::Null => "null",
        ExactJson::Bool(_) => "bool",
        ExactJson::Number(_) => "number",
        ExactJson::String(_) => "string",
        ExactJson::Array(_) => "array",
        ExactJson::Object(_) => "object",
    }
}

fn join_path(base: &str, seg: &str) -> String {
    if base.is_empty() {
        seg.to_owned()
    } else {
        format!("{base}.{seg}")
    }
}

/// Sanitized diff for opaque / well-known / unknown JSON subtrees: never emits
/// any object keys (redacted to `<opaque-key>`) or scalar values.
fn diff_json_opaque(path: &str, orig: &ExactJson, round: &ExactJson, out: &mut Vec<JsonDiff>) {
    if out.len() >= 16 {
        return;
    }
    match (orig, round) {
        (ExactJson::Null, ExactJson::Null) => {}
        (ExactJson::Bool(a), ExactJson::Bool(b)) => {
            if a != b {
                out.push(JsonDiff {
                    path: path.to_owned(),
                    dropped_field: false,
                    detail: "bool value mismatch".to_owned(),
                });
            }
        }
        (ExactJson::Number(a), ExactJson::Number(b)) => {
            if !json_numbers_equal(a, b) {
                out.push(JsonDiff {
                    path: path.to_owned(),
                    dropped_field: false,
                    detail: "number value mismatch".to_owned(),
                });
            }
        }
        (ExactJson::String(a), ExactJson::String(b)) => {
            if a != b {
                out.push(JsonDiff {
                    path: path.to_owned(),
                    dropped_field: false,
                    detail: format!(
                        "string value mismatch (orig_len={}, round_len={})",
                        a.len(),
                        b.len()
                    ),
                });
            }
        }
        (ExactJson::Array(a), ExactJson::Array(b)) => {
            if a.len() != b.len() {
                out.push(JsonDiff {
                    path: path.to_owned(),
                    dropped_field: b.len() < a.len(),
                    detail: format!("array len mismatch (orig={}, round={})", a.len(), b.len()),
                });
                return;
            }
            for (i, (va, vb)) in a.iter().zip(b.iter()).enumerate() {
                if !json_values_semantically_equal(va, vb) {
                    let child = format!("{path}[{i}]");
                    diff_json_opaque(&child, va, vb, out);
                    if out.len() >= 16 {
                        return;
                    }
                }
            }
        }
        (ExactJson::Object(a), ExactJson::Object(b)) => {
            for (k, va) in a {
                let child = join_path(path, "<opaque-key>");
                match b.get(k) {
                    Some(vb) => {
                        if !json_values_semantically_equal(va, vb) {
                            diff_json_opaque(&child, va, vb, out);
                        }
                    }
                    None => {
                        out.push(JsonDiff {
                            path: child,
                            dropped_field: true,
                            detail: format!("dropped key (orig_kind={})", json_kind(va)),
                        });
                    }
                }
                if out.len() >= 16 {
                    return;
                }
            }
            for (k, vb) in b {
                if !a.contains_key(k) {
                    out.push(JsonDiff {
                        path: join_path(path, "<opaque-key>"),
                        dropped_field: false,
                        detail: format!("added key (round_kind={})", json_kind(vb)),
                    });
                    if out.len() >= 16 {
                        return;
                    }
                }
            }
        }
        (a, b) => {
            out.push(JsonDiff {
                path: path.to_owned(),
                dropped_field: matches!(b, ExactJson::Null),
                detail: format!(
                    "type mismatch (orig={}, round={})",
                    json_kind(a),
                    json_kind(b)
                ),
            });
        }
    }
}

/// Finds a direct (non-inline) schema field index by JSON name.
fn find_schema_field(schema: &Schema, key: &str) -> Option<u8> {
    for (i, f) in schema.fields.iter().enumerate() {
        if (f.flags & INLINE) == 0 && schema.json_name(i) == Some(key) {
            return u8::try_from(i).ok();
        }
    }
    None
}

/// Probes inline structs of a `Message` for a schema field named `key` and runs
/// `SchemaJsonDiff` on that field's exact Rust type if found.
struct InlineDiffProbe<'a> {
    key: &'a str,
    path: &'a str,
    orig: &'a ExactJson,
    round: &'a ExactJson,
    out: &'a mut Vec<JsonDiff>,
    depth: u8,
    found: bool,
}

impl FieldVisitorMut for InlineDiffProbe<'_> {
    fn field<T: Value + Default>(&mut self, _idx: u8, value: &mut T) {
        value.accept_mut(self);
    }
}

impl ValueVisitorMut for InlineDiffProbe<'_> {
    fn bool(&mut self, _: &mut bool) {}
    fn i32(&mut self, _: &mut i32) {}
    fn i64(&mut self, _: &mut i64) {}
    fn u32(&mut self, _: &mut u32) {}
    fn u64(&mut self, _: &mut u64) {}
    fn f64(&mut self, _: &mut f64) {}
    fn string(&mut self, _: &mut String) {}
    fn bytes(&mut self, _: &mut Vec<u8>) {}
    fn well_known<W: WellKnown>(&mut self, _: &mut W) {}
    fn message<M: Message>(&mut self, v: &mut M) {
        let Some(schema) = M::schema() else {
            return;
        };
        if let Some(idx) = find_schema_field(&schema, self.key) {
            self.found = true;
            let child_path = join_path(self.path, self.key);
            let mut sub = SchemaJsonDiff {
                path: &child_path,
                orig: self.orig,
                round: self.round,
                out: self.out,
            };
            v.visit_field_mut(idx, &mut sub);
            return;
        }
        if self.depth >= 8 {
            return;
        }
        self.depth += 1;
        for (i, f) in schema.fields.iter().enumerate() {
            if (f.flags & INLINE) != 0 {
                if let Ok(idx) = u8::try_from(i) {
                    v.visit_field_mut(idx, self);
                    if self.found {
                        break;
                    }
                }
            }
        }
        self.depth -= 1;
    }
    fn option<T: Value + Default>(&mut self, _: &mut Option<T>) {
        let mut tmp = T::default();
        tmp.accept_mut(self);
    }
    fn list<T: Value + Default>(&mut self, _: &mut Vec<T>) {}
    fn map<T: Value + Default>(&mut self, _: &mut BTreeMap<String, T>) {}
}

/// Checks whether `key` belongs to any inline struct of `M` (for safe schema
/// field path reporting on dropped/added message keys).
struct InlineKeyCheck<'a> {
    key: &'a str,
    depth: u8,
    found: bool,
}

impl FieldVisitorMut for InlineKeyCheck<'_> {
    fn field<T: Value + Default>(&mut self, _idx: u8, value: &mut T) {
        value.accept_mut(self);
    }
}

impl ValueVisitorMut for InlineKeyCheck<'_> {
    fn bool(&mut self, _: &mut bool) {}
    fn i32(&mut self, _: &mut i32) {}
    fn i64(&mut self, _: &mut i64) {}
    fn u32(&mut self, _: &mut u32) {}
    fn u64(&mut self, _: &mut u64) {}
    fn f64(&mut self, _: &mut f64) {}
    fn string(&mut self, _: &mut String) {}
    fn bytes(&mut self, _: &mut Vec<u8>) {}
    fn well_known<W: WellKnown>(&mut self, _: &mut W) {}
    fn message<M: Message>(&mut self, v: &mut M) {
        let Some(schema) = M::schema() else {
            return;
        };
        if find_schema_field(&schema, self.key).is_some() {
            self.found = true;
            return;
        }
        if self.depth >= 8 {
            return;
        }
        self.depth += 1;
        for (i, f) in schema.fields.iter().enumerate() {
            if (f.flags & INLINE) != 0 {
                if let Ok(idx) = u8::try_from(i) {
                    v.visit_field_mut(idx, self);
                    if self.found {
                        break;
                    }
                }
            }
        }
        self.depth -= 1;
    }
    fn option<T: Value + Default>(&mut self, _: &mut Option<T>) {
        let mut tmp = T::default();
        tmp.accept_mut(self);
    }
    fn list<T: Value + Default>(&mut self, _: &mut Vec<T>) {}
    fn map<T: Value + Default>(&mut self, _: &mut BTreeMap<String, T>) {}
}

/// Schema-guided JSON diff visitor: prints ONLY compile-time schema field names
/// and array indices; redacts dynamic map keys (`<map-key>`), opaque/well-known
/// keys (`<opaque-key>`), unknown keys (`<unknown-key>`), and all scalar values.
struct SchemaJsonDiff<'a> {
    path: &'a str,
    orig: &'a ExactJson,
    round: &'a ExactJson,
    out: &'a mut Vec<JsonDiff>,
}

impl FieldVisitorMut for SchemaJsonDiff<'_> {
    fn field<T: Value + Default>(&mut self, _idx: u8, value: &mut T) {
        value.accept_mut(self);
    }
}

impl ValueVisitorMut for SchemaJsonDiff<'_> {
    fn bool(&mut self, _: &mut bool) {
        diff_json_opaque(self.path, self.orig, self.round, self.out);
    }
    fn i32(&mut self, _: &mut i32) {
        diff_json_opaque(self.path, self.orig, self.round, self.out);
    }
    fn i64(&mut self, _: &mut i64) {
        diff_json_opaque(self.path, self.orig, self.round, self.out);
    }
    fn u32(&mut self, _: &mut u32) {
        diff_json_opaque(self.path, self.orig, self.round, self.out);
    }
    fn u64(&mut self, _: &mut u64) {
        diff_json_opaque(self.path, self.orig, self.round, self.out);
    }
    fn f64(&mut self, _: &mut f64) {
        diff_json_opaque(self.path, self.orig, self.round, self.out);
    }
    fn string(&mut self, _: &mut String) {
        diff_json_opaque(self.path, self.orig, self.round, self.out);
    }
    fn bytes(&mut self, _: &mut Vec<u8>) {
        diff_json_opaque(self.path, self.orig, self.round, self.out);
    }
    fn well_known<W: WellKnown>(&mut self, _: &mut W) {
        diff_json_opaque(self.path, self.orig, self.round, self.out);
    }
    fn message<M: Message>(&mut self, v: &mut M) {
        if self.out.len() >= 16 {
            return;
        }
        let Some(schema) = M::schema() else {
            diff_json_opaque(self.path, self.orig, self.round, self.out);
            return;
        };
        let union = schema.flags & MSG_JSON_UNION_MASK;
        if union != 0 {
            match (union, self.orig, self.round) {
                (MSG_JSON_SCHEMA_OR_BOOL, ExactJson::Object(_), ExactJson::Object(_))
                | (
                    MSG_JSON_SCHEMA_OR_ARRAY | MSG_JSON_SCHEMA_OR_STRING_ARRAY,
                    ExactJson::Array(_),
                    ExactJson::Array(_),
                ) => {
                    v.visit_field_mut(1, self);
                }
                (
                    MSG_JSON_SCHEMA_OR_ARRAY | MSG_JSON_SCHEMA_OR_STRING_ARRAY,
                    ExactJson::Object(_),
                    ExactJson::Object(_),
                ) => {
                    v.visit_field_mut(0, self);
                }
                _ => diff_json_opaque(self.path, self.orig, self.round, self.out),
            }
            return;
        }
        let (ExactJson::Object(a), ExactJson::Object(b)) = (self.orig, self.round) else {
            diff_json_opaque(self.path, self.orig, self.round, self.out);
            return;
        };
        let is_known_key = |v: &mut M, key: &str| -> bool {
            if find_schema_field(&schema, key).is_some() {
                return true;
            }
            for (i, f) in schema.fields.iter().enumerate() {
                if (f.flags & INLINE) != 0 {
                    if let Ok(idx) = u8::try_from(i) {
                        let mut chk = InlineKeyCheck {
                            key,
                            depth: 0,
                            found: false,
                        };
                        v.visit_field_mut(idx, &mut chk);
                        if chk.found {
                            return true;
                        }
                    }
                }
            }
            false
        };
        for (k, va) in a {
            match b.get(k) {
                Some(vb) => {
                    if json_values_semantically_equal(va, vb) {
                        continue;
                    }
                    if let Some(idx) = find_schema_field(&schema, k) {
                        let child_path = join_path(self.path, k);
                        let mut sub = SchemaJsonDiff {
                            path: &child_path,
                            orig: va,
                            round: vb,
                            out: self.out,
                        };
                        v.visit_field_mut(idx, &mut sub);
                    } else {
                        let mut matched = false;
                        for (i, f) in schema.fields.iter().enumerate() {
                            if (f.flags & INLINE) != 0 {
                                if let Ok(idx) = u8::try_from(i) {
                                    let mut probe = InlineDiffProbe {
                                        key: k,
                                        path: self.path,
                                        orig: va,
                                        round: vb,
                                        out: self.out,
                                        depth: 0,
                                        found: false,
                                    };
                                    v.visit_field_mut(idx, &mut probe);
                                    if probe.found {
                                        matched = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if !matched {
                            let child_path = join_path(self.path, "<unknown-key>");
                            diff_json_opaque(&child_path, va, vb, self.out);
                        }
                    }
                }
                None => {
                    let safe_key = if is_known_key(v, k) {
                        k.as_str()
                    } else {
                        "<unknown-key>"
                    };
                    self.out.push(JsonDiff {
                        path: join_path(self.path, safe_key),
                        dropped_field: true,
                        detail: format!("dropped key (orig_kind={})", json_kind(va)),
                    });
                }
            }
            if self.out.len() >= 16 {
                return;
            }
        }
        for (k, vb) in b {
            if !a.contains_key(k) {
                let safe_key = if is_known_key(v, k) {
                    k.as_str()
                } else {
                    "<unknown-key>"
                };
                self.out.push(JsonDiff {
                    path: join_path(self.path, safe_key),
                    dropped_field: false,
                    detail: format!("added key (round_kind={})", json_kind(vb)),
                });
                if self.out.len() >= 16 {
                    return;
                }
            }
        }
    }
    fn option<T: Value + Default>(&mut self, _: &mut Option<T>) {
        if matches!(self.orig, ExactJson::Null) || matches!(self.round, ExactJson::Null) {
            diff_json_opaque(self.path, self.orig, self.round, self.out);
            return;
        }
        let mut tmp = T::default();
        tmp.accept_mut(self);
    }
    fn list<T: Value + Default>(&mut self, _: &mut Vec<T>) {
        let (ExactJson::Array(a), ExactJson::Array(b)) = (self.orig, self.round) else {
            diff_json_opaque(self.path, self.orig, self.round, self.out);
            return;
        };
        if a.len() != b.len() {
            self.out.push(JsonDiff {
                path: self.path.to_owned(),
                dropped_field: b.len() < a.len(),
                detail: format!("array len mismatch (orig={}, round={})", a.len(), b.len()),
            });
            return;
        }
        for (i, (va, vb)) in a.iter().zip(b.iter()).enumerate() {
            if !json_values_semantically_equal(va, vb) {
                let child_path = format!("{}[{i}]", self.path);
                let mut sub = SchemaJsonDiff {
                    path: &child_path,
                    orig: va,
                    round: vb,
                    out: self.out,
                };
                let mut tmp = T::default();
                tmp.accept_mut(&mut sub);
                if self.out.len() >= 16 {
                    return;
                }
            }
        }
    }
    fn map<T: Value + Default>(&mut self, _: &mut BTreeMap<String, T>) {
        let (ExactJson::Object(a), ExactJson::Object(b)) = (self.orig, self.round) else {
            diff_json_opaque(self.path, self.orig, self.round, self.out);
            return;
        };
        for (k, va) in a {
            let child_path = join_path(self.path, "<map-key>");
            match b.get(k) {
                Some(vb) => {
                    if !json_values_semantically_equal(va, vb) {
                        let mut sub = SchemaJsonDiff {
                            path: &child_path,
                            orig: va,
                            round: vb,
                            out: self.out,
                        };
                        let mut tmp = T::default();
                        tmp.accept_mut(&mut sub);
                    }
                }
                None => {
                    self.out.push(JsonDiff {
                        path: child_path,
                        dropped_field: true,
                        detail: format!("dropped map entry (orig_kind={})", json_kind(va)),
                    });
                }
            }
            if self.out.len() >= 16 {
                return;
            }
        }
        for (k, vb) in b {
            if !a.contains_key(k) {
                self.out.push(JsonDiff {
                    path: join_path(self.path, "<map-key>"),
                    dropped_field: false,
                    detail: format!("added map entry (round_kind={})", json_kind(vb)),
                });
                if self.out.len() >= 16 {
                    return;
                }
            }
        }
    }
}

/// Compares `orig` and `round` semantically for a typed Kubernetes `Message`
/// `M`, collecting sanitized schema-only diffs ONLY when they differ.
fn diff_json_values_typed<M: Message>(
    orig: &ExactJson,
    round: &ExactJson,
    out: &mut Vec<JsonDiff>,
) {
    if json_values_semantically_equal(orig, round) {
        return;
    }
    let mut proto = M::default();
    let mut visitor = SchemaJsonDiff {
        path: "",
        orig,
        round,
        out,
    };
    visitor.message(&mut proto);
}

/// Extracts all occurrences of repeated tag 2 (`items`) from a typed `*List`
/// protobuf body without interpreting item payloads.
fn extract_pb_list_item_slices(body: &[u8]) -> Result<Vec<&[u8]>, String> {
    let mut i = 0;
    let mut items = Vec::new();
    while i < body.len() {
        let (tag, val) = next_field(body, &mut i).map_err(str::to_owned)?;
        if tag == 2 {
            match val {
                WireVal::Bytes(b) => items.push(b),
                other => {
                    return Err(format!(
                        "list tag 2 had non-bytes wire type ({})",
                        wire_val_type_name(other)
                    ));
                }
            }
        }
    }
    Ok(items)
}

fn parse_pb_fields(buf: &[u8]) -> Result<Vec<(u32, WireVal<'_>)>, String> {
    let mut i = 0;
    let mut out = Vec::new();
    while i < buf.len() {
        out.push(next_field(buf, &mut i).map_err(str::to_owned)?);
    }
    Ok(out)
}

/// Produces a sanitized structural diff between two protobuf message bodies
/// (field tags, wire types, lengths only — never prints raw payload bytes or
/// scalar values).
pub(crate) fn describe_pb_body_diff(orig: &[u8], round: &[u8], depth: usize) -> String {
    if depth > 6 {
        return format!(
            "max depth reached (orig_len={}, round_len={})",
            orig.len(),
            round.len()
        );
    }
    let (Ok(fa), Ok(fb)) = (parse_pb_fields(orig), parse_pb_fields(round)) else {
        return format!(
            "raw bytes differ (orig_len={}, round_len={})",
            orig.len(),
            round.len()
        );
    };
    let min_len = fa.len().min(fb.len());
    for idx in 0..min_len {
        let (ta, va) = fa[idx];
        let (tb, vb) = fb[idx];
        if ta != tb {
            return format!(
                "field[{idx}] tag mismatch: orig tag={ta} (total_fields={}) vs round tag={tb} (total_fields={})",
                fa.len(),
                fb.len()
            );
        }
        if va != vb {
            return match (va, vb) {
                (WireVal::Bytes(ba), WireVal::Bytes(bb)) => {
                    // Try descending if both parse cleanly as sub-messages with >=1 field.
                    let sub_a = parse_pb_fields(ba);
                    let sub_b = parse_pb_fields(bb);
                    if let (Ok(sa), Ok(sb)) = (sub_a, sub_b) {
                        if !sa.is_empty() || !sb.is_empty() {
                            return format!(
                                "tag={ta} (occ_idx={idx}, orig_len={}, round_len={}) -> {}",
                                ba.len(),
                                bb.len(),
                                describe_pb_body_diff(ba, bb, depth + 1)
                            );
                        }
                    }
                    format!(
                        "tag={ta} (occ_idx={idx}) bytes differ (orig_len={}, round_len={})",
                        ba.len(),
                        bb.len()
                    )
                }
                (WireVal::Varint(_), WireVal::Varint(_)) => {
                    format!("tag={ta} (occ_idx={idx}) varint differs")
                }
                (WireVal::Fixed64(_), WireVal::Fixed64(_)) => {
                    format!("tag={ta} (occ_idx={idx}) fixed64 differs")
                }
                (WireVal::Fixed32(_), WireVal::Fixed32(_)) => {
                    format!("tag={ta} (occ_idx={idx}) fixed32 differs")
                }
                (a, b) => format!(
                    "tag={ta} (occ_idx={idx}) wire type mismatch (orig={}, round={})",
                    wire_val_type_name(a),
                    wire_val_type_name(b)
                ),
            };
        }
    }
    if fa.len() != fb.len() {
        let extra = if fa.len() > fb.len() {
            format!(
                "orig has extra field tag={} (total {} vs {})",
                fa[min_len].0,
                fa.len(),
                fb.len()
            )
        } else {
            format!(
                "round has extra field tag={} (total {} vs {})",
                fb[min_len].0,
                fa.len(),
                fb.len()
            )
        };
        return extra;
    }
    format!(
        "same parsed fields ({}) but wire bytes differ (orig_len={}, round_len={})",
        fa.len(),
        orig.len(),
        round.len()
    )
}

/// Typed object identity extracted directly from `ObjectMeta` (or list/item
/// index fallback when both `name` and `uid` are empty) so JSON encoding errors
/// on unrelated fields can never hide an item from `json-vs-pb` comparison.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ItemIdentity {
    Meta {
        namespace: String,
        name: String,
        uid: String,
        resource_version: String,
    },
    Index {
        page_idx: usize,
        item_idx: usize,
    },
}

fn typed_item_identity(meta: &ObjectMeta, page_idx: usize, item_idx: usize) -> ItemIdentity {
    if meta.name.is_empty() && meta.uid.is_empty() {
        ItemIdentity::Index { page_idx, item_idx }
    } else {
        ItemIdentity::Meta {
            namespace: meta.namespace.clone(),
            name: meta.name.clone(),
            uid: meta.uid.clone(),
            resource_version: meta.resource_version.clone(),
        }
    }
}

/// Clears JSON-only `meta/v1.TypeMeta` (`protobuf:"-"`) fields recursively
/// when comparing a JSON-decoded item against a Protobuf-decoded item (for
/// example `StatefulSet.spec.volumeClaimTemplates[*].type_meta`, which
/// upstream Kubernetes omits from protobuf because `PersistentVolumeClaim`'s
/// `TypeMeta` has no protobuf tag).
struct ClearTypeMeta;

impl FieldVisitorMut for ClearTypeMeta {
    fn field<T: Value + Default>(&mut self, _idx: u8, value: &mut T) {
        value.accept_mut(self);
    }
}

impl ValueVisitorMut for ClearTypeMeta {
    fn bool(&mut self, _: &mut bool) {}
    fn i32(&mut self, _: &mut i32) {}
    fn i64(&mut self, _: &mut i64) {}
    fn u32(&mut self, _: &mut u32) {}
    fn u64(&mut self, _: &mut u64) {}
    fn f64(&mut self, _: &mut f64) {}
    fn string(&mut self, _: &mut String) {}
    fn bytes(&mut self, _: &mut Vec<u8>) {}
    fn well_known<W: WellKnown>(&mut self, _: &mut W) {}
    fn message<M: Message>(&mut self, v: &mut M) {
        if M::MSG == rk_api_meta::TypeMeta::MSG {
            *v = M::default();
            return;
        }
        for idx in 0..M::FIELD_COUNT {
            v.visit_field_mut(idx, self);
        }
    }
    fn option<T: Value + Default>(&mut self, v: &mut Option<T>) {
        if let Some(inner) = v.as_mut() {
            inner.accept_mut(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &mut Vec<T>) {
        for item in v.iter_mut() {
            item.accept_mut(self);
        }
    }
    fn map<T: Value + Default>(&mut self, v: &mut BTreeMap<String, T>) {
        for item in v.values_mut() {
            item.accept_mut(self);
        }
    }
}

/// Compares a JSON-decoded item against a Protobuf-decoded item semantically
/// after normalizing JSON-only `TypeMeta`: encodes both to JSON (propagating
/// any encoding/transcoding errors such as invalid `FieldsV1` bytes, never
/// swallowing them) and compares via canonical JSON semantic equality (handling
/// JSON vs CBOR or reordered-key `FieldsV1` / `RawExtension` / `JSON`).
fn compare_json_vs_pb_item<M: Message + Clone>(
    json_item: &M,
    pb_item: &M,
) -> Result<(), (&'static str, String)> {
    let mut a_norm = json_item.clone();
    let mut b_norm = pb_item.clone();
    ClearTypeMeta.message(&mut a_norm);
    ClearTypeMeta.message(&mut b_norm);

    let mut j_a = Vec::new();
    encode_json(&a_norm, &mut j_a).map_err(|e| {
        (
            "json-vs-pb-encode",
            format!("json-side encode failed: {}", sanitize_wire_error(&e)),
        )
    })?;
    let mut j_b = Vec::new();
    encode_json(&b_norm, &mut j_b).map_err(|e| {
        (
            "json-vs-pb-encode",
            format!("pb-side encode failed: {}", sanitize_wire_error(&e)),
        )
    })?;

    let va = ExactJson::parse(&j_a)
        .map_err(|e| ("json-vs-pb-parse", format!("json-side parse failed: {e}")))?;
    let vb = ExactJson::parse(&j_b)
        .map_err(|e| ("json-vs-pb-parse", format!("pb-side parse failed: {e}")))?;

    if json_values_semantically_equal(&va, &vb) {
        return Ok(());
    }
    let mut diffs = Vec::new();
    diff_json_values_typed::<M>(&va, &vb, &mut diffs);
    let hint = if let Some(d) = diffs.first() {
        format!("{}: {}", d.path, d.detail)
    } else {
        "canonical JSON differs".to_owned()
    };
    Err(("json-vs-pb", format!("JSON != Protobuf: {hint}")))
}

/// Runs full JSON + Protobuf round-trip verification for one typed built-in GVR.
fn verify_typed_gvr<TList, TItem, FItems, FMeta>(
    corpus_dir: &Path,
    entry: &GvrIndexEntry,
    items_of: FItems,
    meta_of: FMeta,
    report: &mut CorpusReport,
) where
    TList: Message + Clone + PartialEq + std::fmt::Debug,
    TItem: Message + Clone + PartialEq + std::fmt::Debug,
    FItems: Fn(&TList) -> &[TItem],
    FMeta: Fn(&TItem) -> &ObjectMeta,
{
    let Some((expected_av, expected_kind)) = expected_list_type_meta(entry) else {
        report.failures.push(CorpusFailure {
            gvr: entry.gvr.clone(),
            page: "index".to_owned(),
            stage: "index-metadata",
            detail: "malformed GVR or empty kind in gvr-index.json".to_owned(),
        });
        return;
    };
    if let Some(gvk) = TList::GVK {
        if !gvk.matches_api_version(&expected_av) || gvk.kind != expected_kind {
            report.failures.push(CorpusFailure {
                gvr: entry.gvr.clone(),
                page: "index".to_owned(),
                stage: "index-metadata",
                detail: "index.kind mismatch against built-in schema".to_owned(),
            });
            return;
        }
    }

    // Track JSON-decoded items by typed ObjectMeta identity (plus first `(page, item)`
    // location) for duplicate-identity rejection and JSON-vs-Protobuf comparison.
    let mut json_items_by_id: BTreeMap<ItemIdentity, (usize, usize, TItem)> = BTreeMap::new();
    let mut total_json_items_seen = 0usize;

    match parse_ok_page_count(&entry.json_status) {
        Some(expected_json_pages) => {
            let json_pages = discover_expected_pages(
                corpus_dir,
                "json",
                &entry.gvr,
                "json",
                expected_json_pages,
                report,
            );
            for (page_idx, path) in &json_pages {
                let page_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown")
                    .to_owned();
                let raw = match fs::read(path) {
                    Ok(b) => b,
                    Err(e) => {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name,
                            stage: "json-read",
                            detail: format!("io error ({:?})", e.kind()),
                        });
                        continue;
                    }
                };
                let orig_val = match ExactJson::parse(&raw) {
                    Ok(v) => v,
                    Err(e) => {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name,
                            stage: "json-parse-orig",
                            detail: e,
                        });
                        continue;
                    }
                };
                let orig_items =
                    match validate_json_list_page(&expected_av, &expected_kind, &orig_val) {
                        Ok(items_opt) => items_opt,
                        Err(detail) => {
                            report.failures.push(CorpusFailure {
                                gvr: entry.gvr.clone(),
                                page: page_name,
                                stage: "json-list-identity",
                                detail,
                            });
                            continue;
                        }
                    };

                let opts = strict_opts_for(raw.len());
                let mut warnings = Vec::new();
                let decoded: TList = match decode_json(&raw, &opts, &mut warnings) {
                    Ok(v) => v,
                    Err(e) => {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name,
                            stage: "json-decode",
                            detail: sanitize_wire_error(&e),
                        });
                        continue;
                    }
                };
                if !warnings.is_empty() {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: page_name.clone(),
                        stage: "json-warnings",
                        detail: format!("{} strict-mode warning(s)", warnings.len()),
                    });
                }

                let mut reencoded = Vec::with_capacity(raw.len());
                if let Err(e) = encode_json(&decoded, &mut reencoded) {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: page_name,
                        stage: "json-encode",
                        detail: sanitize_wire_error(&e),
                    });
                    continue;
                }
                let round_val = match ExactJson::parse(&reencoded) {
                    Ok(v) => v,
                    Err(e) => {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name,
                            stage: "json-parse-round",
                            detail: format!("re-encoded JSON invalid: {e}"),
                        });
                        continue;
                    }
                };

                let mut diffs = Vec::new();
                diff_json_values_typed::<TList>(&orig_val, &round_val, &mut diffs);
                if !diffs.is_empty() {
                    let dropped = diffs.iter().filter(|d| d.dropped_field).count();
                    report.builtin_json_dropped_fields += dropped;
                    for d in diffs.iter().take(5) {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name.clone(),
                            stage: "json-diff",
                            detail: format!("{}: {}", d.path, d.detail),
                        });
                    }
                }

                // Verify JSON round-trip idempotence: re-decoding our canonical
                // encoded JSON and re-encoding it must be byte-for-byte identical.
                let mut re_warnings = Vec::new();
                match decode_json::<TList>(
                    &reencoded,
                    &strict_opts_for(reencoded.len()),
                    &mut re_warnings,
                ) {
                    Ok(decoded2) => {
                        if !re_warnings.is_empty() {
                            report.failures.push(CorpusFailure {
                                gvr: entry.gvr.clone(),
                                page: page_name.clone(),
                                stage: "json-redecode-warnings",
                                detail: format!("{} warning(s) on re-decode", re_warnings.len()),
                            });
                        }
                        let mut reencoded2 = Vec::with_capacity(reencoded.len());
                        if let Err(e) = encode_json(&decoded2, &mut reencoded2) {
                            report.failures.push(CorpusFailure {
                                gvr: entry.gvr.clone(),
                                page: page_name.clone(),
                                stage: "json-reencode",
                                detail: sanitize_wire_error(&e),
                            });
                        } else if reencoded2 != reencoded {
                            report.failures.push(CorpusFailure {
                                gvr: entry.gvr.clone(),
                                page: page_name.clone(),
                                stage: "json-idempotence",
                                detail: format!(
                                    "second JSON encode differs (len {} vs {})",
                                    reencoded.len(),
                                    reencoded2.len()
                                ),
                            });
                        }
                        if !report.redacted_corpus && decoded2 != decoded {
                            report.failures.push(CorpusFailure {
                                gvr: entry.gvr.clone(),
                                page: page_name.clone(),
                                stage: "json-struct-idempotence",
                                detail:
                                    "re-decoded struct != first decoded struct on compact K3s JSON"
                                        .to_owned(),
                            });
                        }
                    }
                    Err(e) => {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name.clone(),
                            stage: "json-redecode",
                            detail: sanitize_wire_error(&e),
                        });
                    }
                }

                // Per-item JSON round-trip and typed identity indexing.
                let items = items_of(&decoded);
                let orig_item_count = orig_items.map_or(0, <[ExactJson]>::len);
                if orig_item_count != items.len() {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: page_name.clone(),
                        stage: "json-item-count",
                        detail: format!(
                            "raw JSON items ({orig_item_count}) != decoded items ({})",
                            items.len()
                        ),
                    });
                }
                total_json_items_seen += items.len();
                report.builtin_json_pages += 1;
                report.builtin_json_items += items.len();

                let mut item_json_buf = Vec::new();
                let mut item_json_buf2 = Vec::new();
                for (idx, list_item) in items.iter().enumerate() {
                    let id = typed_item_identity(meta_of(list_item), *page_idx, idx);
                    if let Some((first_page, first_idx, _)) = json_items_by_id.get(&id) {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name.clone(),
                            stage: "json-duplicate-identity",
                            detail: format!(
                                "duplicate JSON object identity: page {first_page} item {first_idx} conflicts with page {page_idx} item {idx}"
                            ),
                        });
                    } else {
                        json_items_by_id.insert(id, (*page_idx, idx, list_item.clone()));
                    }

                    item_json_buf.clear();
                    if let Err(e) = encode_json(list_item, &mut item_json_buf) {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name.clone(),
                            stage: "json-item-encode",
                            detail: format!("items[{idx}]: {}", sanitize_wire_error(&e)),
                        });
                        continue;
                    }
                    let mut item_warnings = Vec::new();
                    match decode_json::<TItem>(
                        &item_json_buf,
                        &strict_opts_for(item_json_buf.len()),
                        &mut item_warnings,
                    ) {
                        Ok(item_decoded) => {
                            if !item_warnings.is_empty() {
                                report.failures.push(CorpusFailure {
                                    gvr: entry.gvr.clone(),
                                    page: page_name.clone(),
                                    stage: "json-item-warnings",
                                    detail: format!(
                                        "items[{idx}]: {} strict-mode warning(s)",
                                        item_warnings.len()
                                    ),
                                });
                            }
                            item_json_buf2.clear();
                            if let Err(e) = encode_json(&item_decoded, &mut item_json_buf2) {
                                report.failures.push(CorpusFailure {
                                    gvr: entry.gvr.clone(),
                                    page: page_name.clone(),
                                    stage: "json-item-reencode",
                                    detail: format!("items[{idx}]: {}", sanitize_wire_error(&e)),
                                });
                            } else if item_json_buf2 != item_json_buf {
                                report.failures.push(CorpusFailure {
                                    gvr: entry.gvr.clone(),
                                    page: page_name.clone(),
                                    stage: "json-item-idempotence",
                                    detail: format!(
                                        "items[{idx}] standalone JSON re-encode differs (len {} vs {})",
                                        item_json_buf.len(),
                                        item_json_buf2.len()
                                    ),
                                });
                            }
                            if !report.redacted_corpus && item_decoded != *list_item {
                                report.failures.push(CorpusFailure {
                                    gvr: entry.gvr.clone(),
                                    page: page_name.clone(),
                                    stage: "json-item-vs-list",
                                    detail: format!(
                                        "items[{idx}] standalone round-trip != list item"
                                    ),
                                });
                            }
                        }
                        Err(e) => {
                            report.failures.push(CorpusFailure {
                                gvr: entry.gvr.clone(),
                                page: page_name.clone(),
                                stage: "json-item-decode",
                                detail: format!("items[{idx}]: {}", sanitize_wire_error(&e)),
                            });
                        }
                    }
                }
            }

            if total_json_items_seen != entry.items {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: "json".to_owned(),
                    stage: "json-item-count",
                    detail: format!(
                        "expected {} items from gvr-index.json, decoded {}",
                        entry.items, total_json_items_seen
                    ),
                });
            }
        }
        None => {
            report.failures.push(CorpusFailure {
                gvr: entry.gvr.clone(),
                page: "json".to_owned(),
                stage: "json-status",
                detail: "built-in JSON capture status is not ok (N page(s))".to_owned(),
            });
        }
    }

    // Protobuf verification (required for every built-in GVR, with the sole
    // explicit exemption of `core/v1/secrets` files omitted under `REDACTED.md`).
    let Some(expected_pb_pages) = parse_ok_page_count(&entry.protobuf_status) else {
        report.failures.push(CorpusFailure {
            gvr: entry.gvr.clone(),
            page: "protobuf".to_owned(),
            stage: "pb-status",
            detail: "built-in protobuf capture status is not ok (N page(s))".to_owned(),
        });
        return;
    };

    if report.redacted_corpus && entry.gvr == "core/v1/secrets" {
        let (raw_pb, raw_stray_count) =
            discover_pages_raw(corpus_dir, "protobuf", &entry.gvr, "pb");
        if raw_pb.is_empty() && raw_stray_count == 0 {
            report.redacted_pb_omitted += 1;
            return;
        }
    }

    let pb_pages = discover_expected_pages(
        corpus_dir,
        "protobuf",
        &entry.gvr,
        "pb",
        expected_pb_pages,
        report,
    );

    let mut pb_seen_ids: BTreeMap<ItemIdentity, (usize, usize)> = BTreeMap::new();

    for (page_idx, path) in &pb_pages {
        let page_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_owned();
        let raw = match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: page_name,
                    stage: "pb-read",
                    detail: format!("io error ({:?})", e.kind()),
                });
                continue;
            }
        };

        let unknown = match parse_unknown(&raw) {
            Ok(u) => u,
            Err(e) => {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: page_name,
                    stage: "pb-envelope",
                    detail: sanitize_wire_error(&e),
                });
                continue;
            }
        };
        let mismatch_field = match (
            unknown.api_version != expected_av,
            unknown.kind != expected_kind,
        ) {
            (true, true) => Some("pb.list.apiVersion, pb.list.kind"),
            (true, false) => Some("pb.list.apiVersion"),
            (false, true) => Some("pb.list.kind"),
            (false, false) => None,
        };
        if let Some(field) = mismatch_field {
            report.failures.push(CorpusFailure {
                gvr: entry.gvr.clone(),
                page: page_name.clone(),
                stage: "pb-envelope-identity",
                detail: format!("envelope TypeMeta mismatch on {field}"),
            });
            continue;
        }

        let opts = strict_opts_for(raw.len());
        let decoded: TList = match decode_protobuf(&raw, &opts) {
            Ok(v) => v,
            Err(e) => {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: page_name,
                    stage: "pb-decode",
                    detail: sanitize_wire_error(&e),
                });
                continue;
            }
        };

        let mut reencoded = Vec::with_capacity(raw.len());
        if let Err(e) = encode_protobuf(&decoded, &mut reencoded) {
            report.failures.push(CorpusFailure {
                gvr: entry.gvr.clone(),
                page: page_name,
                stage: "pb-encode",
                detail: sanitize_wire_error(&e),
            });
            continue;
        }

        report.builtin_pb_pages += 1;
        if reencoded == raw {
            report.builtin_pb_pages_byte_identical += 1;
        } else {
            let detail = match parse_unknown(&reencoded) {
                Ok(re_unk) => {
                    if re_unk.api_version != unknown.api_version || re_unk.kind != unknown.kind {
                        format!(
                            "envelope TypeMeta mismatch (orig_lens=({},{}), round_lens=({},{}))",
                            unknown.api_version.len(),
                            unknown.kind.len(),
                            re_unk.api_version.len(),
                            re_unk.kind.len()
                        )
                    } else if re_unk.raw != unknown.raw {
                        format!(
                            "list body differs (orig_len={}, round_len={}): {}",
                            unknown.raw.len(),
                            re_unk.raw.len(),
                            describe_pb_body_diff(unknown.raw, re_unk.raw, 0)
                        )
                    } else {
                        format!(
                            "envelope wrapper bytes differ (orig_len={}, round_len={})",
                            raw.len(),
                            reencoded.len()
                        )
                    }
                }
                Err(e) => format!("reencoded envelope invalid: {}", sanitize_wire_error(&e)),
            };
            report.failures.push(CorpusFailure {
                gvr: entry.gvr.clone(),
                page: page_name.clone(),
                stage: "pb-byte-diff",
                detail,
            });
        }

        // Per-item raw protobuf byte-for-byte check + standalone decode/encode round-trip.
        let items = items_of(&decoded);
        let raw_item_slices = match extract_pb_list_item_slices(unknown.raw) {
            Ok(s) => s,
            Err(e) => {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: page_name.clone(),
                    stage: "pb-extract-items",
                    detail: e,
                });
                continue;
            }
        };
        if raw_item_slices.len() != items.len() {
            report.failures.push(CorpusFailure {
                gvr: entry.gvr.clone(),
                page: page_name.clone(),
                stage: "pb-item-count",
                detail: format!(
                    "raw tag-2 item slices ({}) != decoded items ({})",
                    raw_item_slices.len(),
                    items.len()
                ),
            });
        }

        let mut item_buf = Vec::new();
        let mut item_env = Vec::new();
        let mut unmatched_json_buf = Vec::new();
        for (idx, (raw_item, item)) in raw_item_slices.iter().zip(items.iter()).enumerate() {
            report.builtin_pb_items += 1;
            item_buf.clear();
            if let Err(e) = encode_protobuf_body(item, &mut item_buf) {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: page_name.clone(),
                    stage: "pb-item-encode",
                    detail: format!("items[{idx}]: {}", sanitize_wire_error(&e)),
                });
                continue;
            }
            if item_buf.as_slice() == *raw_item {
                report.builtin_pb_items_byte_identical += 1;
            } else {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: page_name.clone(),
                    stage: "pb-item-byte-diff",
                    detail: format!(
                        "items[{idx}]: {}",
                        describe_pb_body_diff(raw_item, &item_buf, 0)
                    ),
                });
            }

            // Standalone protobuf body decode & enveloped round-trip.
            match decode_protobuf_body::<TItem>(raw_item, &strict_opts_for(raw_item.len())) {
                Ok(standalone) => {
                    if standalone != *item {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name.clone(),
                            stage: "pb-item-standalone",
                            detail: format!("items[{idx}] standalone body decode != list item"),
                        });
                    }
                    item_env.clear();
                    if let Err(e) = encode_protobuf(&standalone, &mut item_env) {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name.clone(),
                            stage: "pb-item-env-encode",
                            detail: format!("items[{idx}]: {}", sanitize_wire_error(&e)),
                        });
                    } else if let Err(e) =
                        decode_protobuf::<TItem>(&item_env, &strict_opts_for(item_env.len()))
                    {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name.clone(),
                            stage: "pb-item-env-decode",
                            detail: format!("items[{idx}]: {}", sanitize_wire_error(&e)),
                        });
                    }
                }
                Err(e) => {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: page_name.clone(),
                        stage: "pb-item-decode",
                        detail: format!("items[{idx}]: {}", sanitize_wire_error(&e)),
                    });
                }
            }

            // JSON vs Protobuf semantic equivalence check using typed ObjectMeta identity
            // (rejects duplicate identities within the PB capture, never swallows JSON
            // encode/parse errors, and compares raw well-known values semantically via
            // exact-token canonical JSON equality).
            let id = typed_item_identity(meta_of(item), *page_idx, idx);
            if let Some((first_page, first_idx)) = pb_seen_ids.get(&id) {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: page_name.clone(),
                    stage: "pb-duplicate-identity",
                    detail: format!(
                        "duplicate Protobuf object identity: page {first_page} item {first_idx} conflicts with page {page_idx} item {idx}"
                    ),
                });
            } else {
                pb_seen_ids.insert(id.clone(), (*page_idx, idx));
            }
            if let Some((_, _, json_item)) = json_items_by_id.get(&id) {
                report.json_pb_items_compared += 1;
                match compare_json_vs_pb_item(json_item, item) {
                    Ok(()) => {
                        report.json_pb_items_equal += 1;
                    }
                    Err((stage, detail)) => {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name.clone(),
                            stage,
                            detail: format!("items[{idx}]: {detail}"),
                        });
                    }
                }
            } else {
                // Even if an object's resourceVersion changed between JSON and
                // Protobuf scrapes, ensure the Protobuf item still encodes to
                // valid JSON (catches corrupt FieldsV1/RawExtension bytes).
                unmatched_json_buf.clear();
                if let Err(e) = encode_json(item, &mut unmatched_json_buf) {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: page_name.clone(),
                        stage: "pb-item-json-encode",
                        detail: format!("items[{idx}]: {}", sanitize_wire_error(&e)),
                    });
                } else if let Err(e) = ExactJson::parse(&unmatched_json_buf) {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: page_name.clone(),
                        stage: "pb-item-json-parse",
                        detail: format!("items[{idx}]: {e}"),
                    });
                }
            }
        }
    }
}

/// Re-encodes a parsed `k8s\0` + `runtime.Unknown` envelope identically to upstream.
fn reencode_unknown_envelope(u: &rk_wire::Unknown<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + u.raw.len() + 64);
    out.extend_from_slice(&rk_wire::protobuf::MAGIC);
    // Tag 1: TypeMeta {1: apiVersion, 2: kind}
    let mut tm = Vec::new();
    put_bytes(&mut tm, 1, u.api_version.as_bytes());
    put_bytes(&mut tm, 2, u.kind.as_bytes());
    put_bytes(&mut out, 1, &tm);
    // Tag 2: raw
    put_bytes(&mut out, 2, u.raw);
    // Tag 3: contentEncoding
    put_bytes(&mut out, 3, u.content_encoding.as_bytes());
    // Tag 4: contentType
    put_bytes(&mut out, 4, u.content_type.as_bytes());
    out
}

/// Verifies every advertised `.pb` page for an untyped GVR (aggregated
/// APIService or CRD advertising `ok (N page(s))`): `k8s\0` + `runtime.Unknown`
/// envelope parsing, `(apiVersion, listKind)` identity check, and byte-identical
/// re-encode comparison.
fn verify_unknown_pb_pages(
    corpus_dir: &Path,
    entry: &GvrIndexEntry,
    category: GvrCategory,
    expected_av: &str,
    expected_kind: &str,
    expected_pb_pages: usize,
    report: &mut CorpusReport,
) {
    let pb_pages = discover_expected_pages(
        corpus_dir,
        "protobuf",
        &entry.gvr,
        "pb",
        expected_pb_pages,
        report,
    );
    let (stage_read, stage_env, stage_diff) = match category {
        GvrCategory::AggregatedApiService => {
            ("agg-pb-read", "agg-pb-envelope", "agg-pb-envelope-diff")
        }
        _ => ("crd-pb-read", "crd-pb-envelope", "crd-pb-envelope-diff"),
    };
    for (_, path) in &pb_pages {
        let page_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_owned();
        let raw = match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: page_name,
                    stage: stage_read,
                    detail: format!("io error ({:?})", e.kind()),
                });
                continue;
            }
        };
        match category {
            GvrCategory::AggregatedApiService => report.aggregated_pb_pages += 1,
            GvrCategory::Crd => report.crd_pb_pages += 1,
            GvrCategory::Builtin | GvrCategory::Unknown => {}
        }
        match parse_unknown(&raw) {
            Ok(unk) => {
                let mismatch_field =
                    match (unk.api_version != expected_av, unk.kind != expected_kind) {
                        (true, true) => Some("pb.list.apiVersion, pb.list.kind"),
                        (true, false) => Some("pb.list.apiVersion"),
                        (false, true) => Some("pb.list.kind"),
                        (false, false) => None,
                    };
                if let Some(field) = mismatch_field {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: page_name,
                        stage: "pb-envelope-identity",
                        detail: format!("envelope TypeMeta mismatch on {field}"),
                    });
                    continue;
                }
                let re = reencode_unknown_envelope(&unk);
                if re == raw {
                    match category {
                        GvrCategory::AggregatedApiService => {
                            report.aggregated_pb_envelopes_identical += 1;
                        }
                        GvrCategory::Crd => {
                            report.crd_pb_envelopes_identical += 1;
                        }
                        GvrCategory::Builtin | GvrCategory::Unknown => {}
                    }
                } else {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: page_name,
                        stage: stage_diff,
                        detail: format!(
                            "envelope bytes differ (orig_len={}, round_len={})",
                            raw.len(),
                            re.len()
                        ),
                    });
                }
            }
            Err(e) => {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: page_name,
                    stage: stage_env,
                    detail: sanitize_wire_error(&e),
                });
            }
        }
    }
}

/// Verifies an aggregated APIService GVR (e.g. `metrics.k8s.io/v1beta1`) or CRD GVR.
fn verify_untyped_gvr(
    corpus_dir: &Path,
    entry: &GvrIndexEntry,
    category: GvrCategory,
    crd_evidence: Option<&CrdEvidence>,
    report: &mut CorpusReport,
) {
    let list_kind_override = match category {
        GvrCategory::AggregatedApiService => {
            let Some((expected_item_kind, expected_list_kind)) = aggregated_gvr_kinds(&entry.gvr)
            else {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: "classify".to_owned(),
                    stage: "unknown-gvr",
                    detail: "unsupported aggregated APIService GVR".to_owned(),
                });
                return;
            };
            if entry.kind != expected_item_kind {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: "index".to_owned(),
                    stage: "index-metadata",
                    detail: "index.kind mismatch against allowlisted aggregated GVR".to_owned(),
                });
                return;
            }
            Some(expected_list_kind)
        }
        GvrCategory::Crd => {
            if let Some(ev) = crd_evidence {
                if entry.kind != ev.kind {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: "index".to_owned(),
                        stage: "index-metadata",
                        detail: "index.kind mismatch against CRD spec.names.kind".to_owned(),
                    });
                    return;
                }
                Some(ev.list_kind.as_str())
            } else {
                None
            }
        }
        GvrCategory::Builtin | GvrCategory::Unknown => None,
    };

    let Some((expected_av, expected_kind)) =
        expected_list_type_meta_with(entry, list_kind_override)
    else {
        report.failures.push(CorpusFailure {
            gvr: entry.gvr.clone(),
            page: "index".to_owned(),
            stage: "index-metadata",
            detail: "malformed GVR or empty kind in gvr-index.json".to_owned(),
        });
        return;
    };

    match parse_ok_page_count(&entry.json_status) {
        Some(expected_json_pages) => {
            let json_pages = discover_expected_pages(
                corpus_dir,
                "json",
                &entry.gvr,
                "json",
                expected_json_pages,
                report,
            );
            let mut items_seen = 0usize;
            for (_, path) in &json_pages {
                let page_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown")
                    .to_owned();
                let raw = match fs::read(path) {
                    Ok(b) => b,
                    Err(e) => {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name,
                            stage: "untyped-json-read",
                            detail: format!("io error ({:?})", e.kind()),
                        });
                        continue;
                    }
                };
                match ExactJson::parse(&raw) {
                    Ok(val) => {
                        let items_opt =
                            match validate_json_list_page(&expected_av, &expected_kind, &val) {
                                Ok(v) => v,
                                Err(detail) => {
                                    report.failures.push(CorpusFailure {
                                        gvr: entry.gvr.clone(),
                                        page: page_name,
                                        stage: "json-list-identity",
                                        detail,
                                    });
                                    continue;
                                }
                            };
                        let n = items_opt.map_or(0, <[ExactJson]>::len);
                        items_seen += n;
                        match category {
                            GvrCategory::AggregatedApiService => {
                                report.aggregated_json_pages += 1;
                                report.aggregated_json_items += n;
                            }
                            GvrCategory::Crd => {
                                report.crd_json_pages += 1;
                                report.crd_json_items += n;
                            }
                            GvrCategory::Builtin | GvrCategory::Unknown => {}
                        }
                    }
                    Err(e) => {
                        report.failures.push(CorpusFailure {
                            gvr: entry.gvr.clone(),
                            page: page_name,
                            stage: "untyped-json-parse",
                            detail: e,
                        });
                    }
                }
            }
            if items_seen != entry.items {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: "json".to_owned(),
                    stage: "untyped-item-count",
                    detail: format!("expected {}, saw {}", entry.items, items_seen),
                });
            }
        }
        None => {
            report.failures.push(CorpusFailure {
                gvr: entry.gvr.clone(),
                page: "json".to_owned(),
                stage: "json-status",
                detail: "untyped JSON capture status is not ok (N page(s))".to_owned(),
            });
        }
    }

    match category {
        GvrCategory::AggregatedApiService => {
            let Some(expected_pb_pages) = parse_ok_page_count(&entry.protobuf_status) else {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: "protobuf".to_owned(),
                    stage: "pb-status",
                    detail: "aggregated APIService protobuf capture status is not ok (N page(s))"
                        .to_owned(),
                });
                return;
            };
            verify_unknown_pb_pages(
                corpus_dir,
                entry,
                category,
                &expected_av,
                &expected_kind,
                expected_pb_pages,
                report,
            );
        }
        GvrCategory::Crd => {
            // CRDs are JSON-only (`HTTP 406` for protobuf) unless protobuf is explicitly served,
            // in which case every advertised `.pb` page is verified identically to aggregated APIs.
            if entry.protobuf_status == "HTTP 406" {
                // Standard Kubernetes CRD JSON-only exemption.
            } else if let Some(expected_pb_pages) = parse_ok_page_count(&entry.protobuf_status) {
                verify_unknown_pb_pages(
                    corpus_dir,
                    entry,
                    category,
                    &expected_av,
                    &expected_kind,
                    expected_pb_pages,
                    report,
                );
            } else {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: "protobuf".to_owned(),
                    stage: "pb-status",
                    detail: "CRD protobuf capture status must be HTTP 406 or ok (N page(s))"
                        .to_owned(),
                });
            }
        }
        GvrCategory::Builtin | GvrCategory::Unknown => {}
    }
}

/// Dispatches a built-in Kubernetes apiserver GVR to its exact generated
/// `(List, Item)` types in `rk-api-*`. Returns `false` if the GVR is not in the
/// built-in table.
fn dispatch_builtin_gvr(
    corpus_dir: &Path,
    entry: &GvrIndexEntry,
    report: &mut CorpusReport,
) -> bool {
    macro_rules! verify {
        ($list:ty, $item:ty) => {{
            verify_typed_gvr::<$list, $item, _, _>(
                corpus_dir,
                entry,
                |l: &$list| l.items.as_deref().unwrap_or(&[]),
                |item: &$item| &item.metadata,
                report,
            );
            true
        }};
    }

    match entry.gvr.as_str() {
        // core/v1 (16 GVRs)
        "core/v1/componentstatuses" => {
            verify!(
                rk_api_core::ComponentStatusList,
                rk_api_core::ComponentStatus
            )
        }
        "core/v1/configmaps" => verify!(rk_api_core::ConfigMapList, rk_api_core::ConfigMap),
        "core/v1/endpoints" => verify!(rk_api_core::EndpointsList, rk_api_core::Endpoints),
        "core/v1/events" => verify!(rk_api_core::EventList, rk_api_core::Event),
        "core/v1/limitranges" => verify!(rk_api_core::LimitRangeList, rk_api_core::LimitRange),
        "core/v1/namespaces" => verify!(rk_api_core::NamespaceList, rk_api_core::Namespace),
        "core/v1/nodes" => verify!(rk_api_core::NodeList, rk_api_core::Node),
        "core/v1/persistentvolumeclaims" => verify!(
            rk_api_core::PersistentVolumeClaimList,
            rk_api_core::PersistentVolumeClaim
        ),
        "core/v1/persistentvolumes" => verify!(
            rk_api_core::PersistentVolumeList,
            rk_api_core::PersistentVolume
        ),
        "core/v1/pods" => verify!(rk_api_core::PodList, rk_api_core::Pod),
        "core/v1/podtemplates" => verify!(rk_api_core::PodTemplateList, rk_api_core::PodTemplate),
        "core/v1/replicationcontrollers" => verify!(
            rk_api_core::ReplicationControllerList,
            rk_api_core::ReplicationController
        ),
        "core/v1/resourcequotas" => {
            verify!(rk_api_core::ResourceQuotaList, rk_api_core::ResourceQuota)
        }
        "core/v1/secrets" => verify!(rk_api_core::SecretList, rk_api_core::Secret),
        "core/v1/serviceaccounts" => {
            verify!(rk_api_core::ServiceAccountList, rk_api_core::ServiceAccount)
        }
        "core/v1/services" => verify!(rk_api_core::ServiceList, rk_api_core::Service),

        // apiregistration.k8s.io/v1 (1 GVR)
        "apiregistration.k8s.io/v1/apiservices" => verify!(
            rk_api_apiregistration::APIServiceList,
            rk_api_apiregistration::APIService
        ),

        // apps/v1 (5 GVRs)
        "apps/v1/controllerrevisions" => verify!(
            rk_api_apps::ControllerRevisionList,
            rk_api_apps::ControllerRevision
        ),
        "apps/v1/daemonsets" => verify!(rk_api_apps::DaemonSetList, rk_api_apps::DaemonSet),
        "apps/v1/deployments" => verify!(rk_api_apps::DeploymentList, rk_api_apps::Deployment),
        "apps/v1/replicasets" => verify!(rk_api_apps::ReplicaSetList, rk_api_apps::ReplicaSet),
        "apps/v1/statefulsets" => verify!(rk_api_apps::StatefulSetList, rk_api_apps::StatefulSet),

        // events.k8s.io/v1 (1 GVR)
        "events.k8s.io/v1/events" => verify!(rk_api_events::EventList, rk_api_events::Event),

        // autoscaling/v1 & autoscaling/v2 (2 GVRs)
        "autoscaling/v1/horizontalpodautoscalers" => verify!(
            rk_api_autoscaling::autoscaling_v1::HorizontalPodAutoscalerList,
            rk_api_autoscaling::autoscaling_v1::HorizontalPodAutoscaler
        ),
        "autoscaling/v2/horizontalpodautoscalers" => verify!(
            rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscalerList,
            rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler
        ),

        // batch/v1 (2 GVRs)
        "batch/v1/cronjobs" => verify!(rk_api_batch::CronJobList, rk_api_batch::CronJob),
        "batch/v1/jobs" => verify!(rk_api_batch::JobList, rk_api_batch::Job),

        // certificates.k8s.io/v1 (3 GVRs)
        "certificates.k8s.io/v1/certificatesigningrequests" => verify!(
            rk_api_certificates::CertificateSigningRequestList,
            rk_api_certificates::CertificateSigningRequest
        ),
        "certificates.k8s.io/v1/clustertrustbundles" => verify!(
            rk_api_certificates::ClusterTrustBundleList,
            rk_api_certificates::ClusterTrustBundle
        ),
        "certificates.k8s.io/v1/podcertificaterequests" => verify!(
            rk_api_certificates::PodCertificateRequestList,
            rk_api_certificates::PodCertificateRequest
        ),

        // networking.k8s.io/v1 (5 GVRs)
        "networking.k8s.io/v1/ingressclasses" => verify!(
            rk_api_networking::IngressClassList,
            rk_api_networking::IngressClass
        ),
        "networking.k8s.io/v1/ingresses" => {
            verify!(rk_api_networking::IngressList, rk_api_networking::Ingress)
        }
        "networking.k8s.io/v1/ipaddresses" => verify!(
            rk_api_networking::IPAddressList,
            rk_api_networking::IPAddress
        ),
        "networking.k8s.io/v1/networkpolicies" => verify!(
            rk_api_networking::NetworkPolicyList,
            rk_api_networking::NetworkPolicy
        ),
        "networking.k8s.io/v1/servicecidrs" => verify!(
            rk_api_networking::ServiceCIDRList,
            rk_api_networking::ServiceCIDR
        ),

        // policy/v1 (1 GVR)
        "policy/v1/poddisruptionbudgets" => verify!(
            rk_api_policy::PodDisruptionBudgetList,
            rk_api_policy::PodDisruptionBudget
        ),

        // rbac.authorization.k8s.io/v1 (4 GVRs)
        "rbac.authorization.k8s.io/v1/clusterrolebindings" => verify!(
            rk_api_rbac::ClusterRoleBindingList,
            rk_api_rbac::ClusterRoleBinding
        ),
        "rbac.authorization.k8s.io/v1/clusterroles" => {
            verify!(rk_api_rbac::ClusterRoleList, rk_api_rbac::ClusterRole)
        }
        "rbac.authorization.k8s.io/v1/rolebindings" => {
            verify!(rk_api_rbac::RoleBindingList, rk_api_rbac::RoleBinding)
        }
        "rbac.authorization.k8s.io/v1/roles" => verify!(rk_api_rbac::RoleList, rk_api_rbac::Role),

        // storage.k8s.io/v1 (6 GVRs)
        "storage.k8s.io/v1/csidrivers" => {
            verify!(rk_api_storage::CSIDriverList, rk_api_storage::CSIDriver)
        }
        "storage.k8s.io/v1/csinodes" => {
            verify!(rk_api_storage::CSINodeList, rk_api_storage::CSINode)
        }
        "storage.k8s.io/v1/csistoragecapacities" => verify!(
            rk_api_storage::CSIStorageCapacityList,
            rk_api_storage::CSIStorageCapacity
        ),
        "storage.k8s.io/v1/storageclasses" => verify!(
            rk_api_storage::StorageClassList,
            rk_api_storage::StorageClass
        ),
        "storage.k8s.io/v1/volumeattachments" => verify!(
            rk_api_storage::VolumeAttachmentList,
            rk_api_storage::VolumeAttachment
        ),
        "storage.k8s.io/v1/volumeattributesclasses" => verify!(
            rk_api_storage::VolumeAttributesClassList,
            rk_api_storage::VolumeAttributesClass
        ),

        // admissionregistration.k8s.io/v1 (6 GVRs)
        "admissionregistration.k8s.io/v1/mutatingadmissionpolicies" => verify!(
            rk_api_admissionregistration::MutatingAdmissionPolicyList,
            rk_api_admissionregistration::MutatingAdmissionPolicy
        ),
        "admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings" => verify!(
            rk_api_admissionregistration::MutatingAdmissionPolicyBindingList,
            rk_api_admissionregistration::MutatingAdmissionPolicyBinding
        ),
        "admissionregistration.k8s.io/v1/mutatingwebhookconfigurations" => verify!(
            rk_api_admissionregistration::MutatingWebhookConfigurationList,
            rk_api_admissionregistration::MutatingWebhookConfiguration
        ),
        "admissionregistration.k8s.io/v1/validatingadmissionpolicies" => verify!(
            rk_api_admissionregistration::ValidatingAdmissionPolicyList,
            rk_api_admissionregistration::ValidatingAdmissionPolicy
        ),
        "admissionregistration.k8s.io/v1/validatingadmissionpolicybindings" => verify!(
            rk_api_admissionregistration::ValidatingAdmissionPolicyBindingList,
            rk_api_admissionregistration::ValidatingAdmissionPolicyBinding
        ),
        "admissionregistration.k8s.io/v1/validatingwebhookconfigurations" => verify!(
            rk_api_admissionregistration::ValidatingWebhookConfigurationList,
            rk_api_admissionregistration::ValidatingWebhookConfiguration
        ),

        // apiextensions.k8s.io/v1 (1 GVR)
        "apiextensions.k8s.io/v1/customresourcedefinitions" => verify!(
            rk_api_apiextensions::CustomResourceDefinitionList,
            rk_api_apiextensions::CustomResourceDefinition
        ),

        // scheduling.k8s.io/v1 (1 GVR)
        "scheduling.k8s.io/v1/priorityclasses" => verify!(
            rk_api_scheduling::PriorityClassList,
            rk_api_scheduling::PriorityClass
        ),

        // coordination.k8s.io/v1 (1 GVR)
        "coordination.k8s.io/v1/leases" => {
            verify!(rk_api_coordination::LeaseList, rk_api_coordination::Lease)
        }

        // node.k8s.io/v1 (1 GVR)
        "node.k8s.io/v1/runtimeclasses" => {
            verify!(rk_api_node::RuntimeClassList, rk_api_node::RuntimeClass)
        }

        // discovery.k8s.io/v1 (1 GVR)
        "discovery.k8s.io/v1/endpointslices" => verify!(
            rk_api_discovery::EndpointSliceList,
            rk_api_discovery::EndpointSlice
        ),

        // resource.k8s.io/v1 (5 GVRs)
        "resource.k8s.io/v1/deviceclasses" => {
            verify!(
                rk_api_resource::DeviceClassList,
                rk_api_resource::DeviceClass
            )
        }
        "resource.k8s.io/v1/devicetaintrules" => verify!(
            rk_api_resource::DeviceTaintRuleList,
            rk_api_resource::DeviceTaintRule
        ),
        "resource.k8s.io/v1/resourceclaims" => verify!(
            rk_api_resource::ResourceClaimList,
            rk_api_resource::ResourceClaim
        ),
        "resource.k8s.io/v1/resourceclaimtemplates" => verify!(
            rk_api_resource::ResourceClaimTemplateList,
            rk_api_resource::ResourceClaimTemplate
        ),
        "resource.k8s.io/v1/resourceslices" => verify!(
            rk_api_resource::ResourceSliceList,
            rk_api_resource::ResourceSlice
        ),

        // flowcontrol.apiserver.k8s.io/v1 (2 GVRs)
        "flowcontrol.apiserver.k8s.io/v1/flowschemas" => verify!(
            rk_api_flowcontrol::FlowSchemaList,
            rk_api_flowcontrol::FlowSchema
        ),
        "flowcontrol.apiserver.k8s.io/v1/prioritylevelconfigurations" => verify!(
            rk_api_flowcontrol::PriorityLevelConfigurationList,
            rk_api_flowcontrol::PriorityLevelConfiguration
        ),

        // storagemigration.k8s.io/v1 (1 GVR)
        "storagemigration.k8s.io/v1/storageversionmigrations" => verify!(
            rk_api_storagemigration::StorageVersionMigrationList,
            rk_api_storagemigration::StorageVersionMigration
        ),

        _ => false,
    }
}

/// Runs full corpus verification on `corpus_dir`.
pub(crate) fn run_corpus(corpus_dir: &Path) -> Result<CorpusReport, String> {
    let entries = load_gvr_index(corpus_dir)?;
    let mut report = CorpusReport {
        total_gvrs: entries.len(),
        redacted_corpus: corpus_dir.join("REDACTED.md").is_file(),
        ..CorpusReport::default()
    };
    let crd_gvrs = load_crd_evidence(corpus_dir, &entries, &mut report);

    for entry in &entries {
        match classify_gvr(entry, &crd_gvrs) {
            GvrCategory::Builtin => {
                report.builtin_gvrs += 1;
                if !dispatch_builtin_gvr(corpus_dir, entry, &mut report) {
                    report.failures.push(CorpusFailure {
                        gvr: entry.gvr.clone(),
                        page: "dispatch".to_owned(),
                        stage: "unmapped-builtin",
                        detail: format!("built-in GVR {} has no typed handler", entry.gvr),
                    });
                }
            }
            GvrCategory::AggregatedApiService => {
                report.aggregated_gvrs += 1;
                verify_untyped_gvr(
                    corpus_dir,
                    entry,
                    GvrCategory::AggregatedApiService,
                    None,
                    &mut report,
                );
            }
            GvrCategory::Crd => {
                report.crd_gvrs += 1;
                verify_untyped_gvr(
                    corpus_dir,
                    entry,
                    GvrCategory::Crd,
                    crd_gvrs.get(&entry.gvr),
                    &mut report,
                );
            }
            GvrCategory::Unknown => {
                report.failures.push(CorpusFailure {
                    gvr: entry.gvr.clone(),
                    page: "classify".to_owned(),
                    stage: "unknown-gvr",
                    detail: format!(
                        "GVR {} is neither built-in, aggregated, nor backed by a served CRD",
                        entry.gvr
                    ),
                });
            }
        }
    }

    if report.builtin_gvrs == 0 {
        report.failures.push(CorpusFailure {
            gvr: "<corpus>".to_owned(),
            page: "index".to_owned(),
            stage: "no-builtins",
            detail: "corpus contains 0 built-in GVRs".to_owned(),
        });
    }

    Ok(report)
}
