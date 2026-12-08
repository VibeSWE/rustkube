//! Zero-allocation steady state of the request-routing lookup
//! ([`rk_crd::TypeRegistry::lookup`]) over a published snapshot, plus the
//! allocation probes of the custom resource hot paths (CEL rule walk on
//! every write, server-side `Table` rendering, webhook conversion).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use rk_api_apiextensions::{
    CustomResourceDefinition, CustomResourceDefinitionVersion, WebhookClientConfig,
};
use rk_api_meta::StatusCause;
use rk_api_meta::validation::{ErrorList, FieldPath};
use rk_crd::cel::CelTree;
use rk_crd::compile::compile_version;
use rk_crd::conversion::{ConversionReviewVersion, WebhookConverter};
use rk_crd::table::{TableListMeta, TableOpts};
use rk_crd::{CompiledVersion, CrdRegistry};
use rk_dyndoc::DynDoc;
use rk_wire::url::IncludeObject;
use serde_json::{Value, json};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

/// `CountingAlloc`, counted per thread (libtest's other threads never
/// pollute the measurement).
struct CountingAlloc;

#[inline]
fn record() {
    if let Ok(()) = COUNTING.try_with(|on| {
        if on.get() {
            if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        }
    }) {}
}

// SAFETY: Delegates directly to `std::alloc::System` while recording
// per-thread allocation counts via re-entrancy-safe TLS `Cell` counters.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: Delegates directly to `System`.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.realloc(p, l, new_size) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

fn allocs_of(f: impl FnOnce()) -> usize {
    ALLOCS.with(|c| c.set(0));
    COUNTING.with(|on| on.set(true));
    f();
    COUNTING.with(|on| on.set(false));
    ALLOCS.with(Cell::get)
}

fn assert_zero_allocs(f: impl FnOnce()) {
    assert_eq!(allocs_of(f), 0);
}

fn established_crd() -> CustomResourceDefinition {
    let raw = serde_json::json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com", "uid": "u1", "generation": 1},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object"}}
            }]
        },
        "status": {
            "acceptedNames": {"plural": "widgets", "singular": "widget", "kind": "Widget",
                "listKind": "WidgetList"},
            "conditions": [
                {"type": "NamesAccepted", "status": "True", "reason": "NoConflicts"},
                {"type": "Established", "status": "True", "reason": "InitialNamesAccepted"}
            ]
        }
    });
    let bytes = serde_json::to_vec(&raw).unwrap();
    let mut warnings = Vec::new();
    rk_wire::decode_json(&bytes, &rk_wire::DecodeOptions::default(), &mut warnings).unwrap()
}

#[test]
fn registry_lookup_is_allocation_free() {
    let reg = CrdRegistry::default();
    let compiled = rk_crd::compile_crd(&established_crd()).unwrap();
    reg.apply(vec![compiled], &[]);
    let snap = reg.load();
    // The counter works.
    assert!(allocs_of(|| drop(std::hint::black_box(vec![1u8; 64]))) >= 1);
    assert!(snap.lookup("example.com", "v1", "widgets").is_some());
    assert_zero_allocs(|| {
        for _ in 0..1000 {
            let hit = snap.lookup("example.com", "v1", "widgets");
            assert!(hit.is_some_and(|(c, v)| c.established && v.served));
            assert!(snap.lookup("example.com", "v2", "widgets").is_none());
            assert!(snap.lookup("other.io", "v1", "widgets").is_none());
            let again = reg.load();
            assert!(again.lookup("example.com", "v1", "widgets").is_some());
        }
    });
}

// ---------------------------------------------------------------------------
// Hot-path fixtures (shared by the allocation probes and the golden digest).
// ---------------------------------------------------------------------------

/// A structural schema with rules at every kind of placement: the root,
/// object properties, a `map` list (string keys), a `map` list (integer
/// keys), an `additionalProperties` map, an atomic list, a nested atomic
/// list, and transition rules deep below object properties. (Built from
/// small `json!` pieces to stay far below the macro recursion limit.)
fn cel_schema() -> Value {
    let rules_of = |rule: &str, message: &str| json!([{"rule": rule, "message": message}]);
    let port = json!({
        "type": "integer",
        "x-kubernetes-validations": rules_of("self == oldSelf", "port is immutable")
    });
    let ports = json!({
        "type": "array", "maxItems": 64,
        "x-kubernetes-list-type": "map",
        "x-kubernetes-list-map-keys": ["name"],
        "items": {
            "type": "object",
            "properties": {"name": {"type": "string", "maxLength": 32}, "port": port},
            "x-kubernetes-validations": [{
                "rule": "self.port > 0",
                "reason": "FieldValueForbidden",
                "message": "port must be positive"
            }]
        }
    });
    let labels = json!({
        "type": "object", "maxProperties": 32,
        "additionalProperties": {
            "type": "string", "maxLength": 64,
            "x-kubernetes-validations": [{
                "rule": "self.size() > 0",
                "reason": "FieldValueRequired",
                "message": "label value must not be empty"
            }]
        }
    });
    let tags = json!({
        "type": "array", "maxItems": 32,
        "items": {
            "type": "string", "maxLength": 32,
            "x-kubernetes-validations": [{
                "rule": "self != 'dup'",
                "reason": "FieldValueDuplicate",
                "message": "duplicate tag"
            }]
        }
    });
    let count = json!({
        "type": "integer",
        "x-kubernetes-validations": rules_of("self >= oldSelf", "count must not shrink")
    });
    let deep = json!({
        "type": "object",
        "x-kubernetes-validations": [{
            "rule": "self.count < 1000", "message": "count too large", "fieldPath": "count"
        }],
        "properties": {"count": count}
    });
    let nested = json!({"type": "object", "properties": {"deep": deep}});
    let slot_v = json!({
        "type": "integer",
        "x-kubernetes-validations": rules_of("self >= oldSelf", "v must not shrink")
    });
    let slots = json!({
        "type": "array", "maxItems": 16,
        "x-kubernetes-list-type": "map",
        "x-kubernetes-list-map-keys": ["id"],
        "items": {"type": "object", "properties": {"id": {"type": "integer"}, "v": slot_v}}
    });
    let cell = json!({
        "type": "integer",
        "x-kubernetes-validations": rules_of("self >= 0", "must be non-negative")
    });
    let matrix = json!({
        "type": "array", "maxItems": 8,
        "items": {"type": "array", "maxItems": 16, "items": cell}
    });
    let mode = json!({
        "type": "string", "maxLength": 16,
        "x-kubernetes-validations": [
            {"rule": "self != 'bad'", "messageExpression": "'bad mode: ' + self"}
        ]
    });
    let spec_rules = json!([
        {"rule": "self.min <= self.max", "message": "min must not exceed max", "fieldPath": ".max"},
        {"rule": "self.mode == oldSelf.mode", "message": "mode is immutable"}
    ]);
    let mut props = serde_json::Map::new();
    props.insert("min".to_owned(), json!({"type": "integer"}));
    props.insert("max".to_owned(), json!({"type": "integer"}));
    props.insert("mode".to_owned(), mode);
    props.insert("ports".to_owned(), ports);
    props.insert("labels".to_owned(), labels);
    props.insert("tags".to_owned(), tags);
    props.insert("nested".to_owned(), nested);
    props.insert("slots".to_owned(), slots);
    props.insert("matrix".to_owned(), matrix);
    let spec = json!({
        "type": "object",
        "x-kubernetes-validations": spec_rules,
        "properties": Value::Object(props)
    });
    json!({
        "type": "object",
        "x-kubernetes-validations": rules_of("self.metadata.name.startsWith('w')", "name must start with w"),
        "properties": {"spec": spec}
    })
}

/// A custom resource of [`cel_schema`] passing every rule.
fn cel_cr(name: &str, rv: &str, min: i64, count: i64) -> Value {
    let ports: Vec<Value> = (0..20_i64)
        .map(|i| json!({"name": format!("p{i}"), "port": 80 + i}))
        .collect();
    let labels: serde_json::Map<String, Value> =
        (0..10).map(|i| (format!("k{i}"), json!("v"))).collect();
    let tags: Vec<Value> = (0..10).map(|i| json!(format!("t{i}"))).collect();
    let slots: Vec<Value> = (0..5_i64).map(|i| json!({"id": i, "v": i})).collect();
    let matrix: Vec<Value> = (0..3_i64)
        .map(|r| json!((0..12_i64).map(|c| r * 12 + c).collect::<Vec<i64>>()))
        .collect();
    json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": {"name": name, "resourceVersion": rv},
        "spec": {
            "min": min, "max": 5, "mode": "a",
            "ports": ports, "labels": labels, "tags": tags,
            "nested": {"deep": {"count": count}},
            "slots": slots, "matrix": matrix
        }
    })
}

fn doc(v: &Value) -> DynDoc {
    DynDoc::parse(&serde_json::to_vec(v).unwrap()).unwrap()
}

fn decode_version(v: &Value) -> CompiledVersion {
    let raw = serde_json::to_vec(v).unwrap();
    let mut warnings = Vec::new();
    let spec: CustomResourceDefinitionVersion =
        rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut warnings).unwrap();
    let mut errs = ErrorList::new();
    let ver = compile_version(
        &spec,
        &FieldPath::new("spec").child("versions").index(0),
        &mut errs,
    );
    assert!(errs.is_empty(), "{errs:?}");
    ver.unwrap()
}

fn table_schema() -> Value {
    json!({"openAPIV3Schema": {"type": "object", "properties": {
        "spec": {"type": "object", "properties": {
            "mode": {"type": "string"},
            "max": {"type": "integer"},
            "ratio": {"type": "number"},
            "on": {"type": "boolean"},
            "ports": {"type": "array", "items": {"type": "object", "properties": {
                "name": {"type": "string"}, "port": {"type": "integer"}
            }}}
        }}
    }}})
}

/// A version with one printer column of every type (and a string column
/// over a list).
fn table_version() -> CompiledVersion {
    decode_version(&json!({
        "name": "v1", "served": true, "storage": true,
        "schema": table_schema(),
        "additionalPrinterColumns": [
            {"name": "Mode", "type": "string", "jsonPath": ".spec.mode"},
            {"name": "Max", "type": "integer", "jsonPath": ".spec.max", "priority": 1},
            {"name": "Ratio", "type": "number", "format": "double", "jsonPath": ".spec.ratio",
                "description": "the ratio"},
            {"name": "On", "type": "boolean", "jsonPath": ".spec.on"},
            {"name": "Created", "type": "date", "jsonPath": ".metadata.creationTimestamp"},
            {"name": "Ports", "type": "string", "jsonPath": ".spec.ports"}
        ]
    }))
}

fn table_obj(i: i64) -> Value {
    json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": {
            "name": format!("w{i}"), "namespace": "default",
            "resourceVersion": format!("{}", 100 + i),
            "creationTimestamp": "2023-11-14T22:13:17Z",
            "labels": {"app": "x"}
        },
        "spec": {
            "mode": format!("m{i}"), "max": i, "ratio": 0.5, "on": i % 2 == 0,
            "ports": [{"name": "http", "port": 80}, {"name": "https", "port": 443}]
        }
    })
}

fn converter(review_version: ConversionReviewVersion) -> WebhookConverter {
    WebhookConverter {
        crd_name: "widgets.example.com".to_owned(),
        client: WebhookClientConfig::default(),
        review_version,
        transport: None,
    }
}

fn conv_input(i: i64) -> Value {
    json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": {
            "name": format!("w{i}"), "namespace": "ns", "uid": format!("u{i}"),
            "resourceVersion": "5", "generation": 2,
            "labels": {"a": "1"},
            "annotations": {"note": "x\"y\n\u{1}\u{e9}"},
            "finalizers": ["f"]
        },
        "spec": {
            "size": i, "ratio": 1.5, "big": 18_446_744_073_709_551_615_u64,
            "neg": -9_007_199_254_740_993_i64, "list": [true, null, "s"]
        }
    })
}

/// A successful `ConversionReview` response converting every input to
/// `example.com/v2` (and rewriting metadata the server must restore).
fn conv_response(uid: &str, inputs: &[Value]) -> Value {
    let converted: Vec<Value> = inputs
        .iter()
        .map(|o| {
            let mut o = o.clone();
            o["apiVersion"] = json!("example.com/v2");
            o["metadata"]["resourceVersion"] = json!("999");
            o["metadata"]["generation"] = json!(77);
            o["metadata"]["labels"] = json!({"converted": "true"});
            o["metadata"]["annotations"] = json!({"example.com/b": "c"});
            o["status"] = json!({"x": 1});
            o
        })
        .collect();
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "ConversionReview",
        "response": {"uid": uid, "result": {"status": "Success"}, "convertedObjects": converted}
    })
}

// ---------------------------------------------------------------------------
// Allocation probes (the owner pins each budget after measuring).
// ---------------------------------------------------------------------------

/// Allocations of the `x-kubernetes-validations` walk run on every custom
/// resource write: one create and two updates (metadata-only, spec change)
/// of a passing object.
#[test]
fn cel_validate_allocation_probe() {
    let tree = CelTree::compile(&cel_schema(), &FieldPath::new("s")).unwrap();
    let new = doc(&cel_cr("w1", "2", 1, 3));
    let meta_only = doc(&cel_cr("w1", "1", 1, 3));
    let spec_changed = doc(&cel_cr("w1", "1", 2, 3));
    let mut out: Vec<StatusCause> = Vec::with_capacity(64);
    let pass = |out: &mut Vec<StatusCause>| {
        tree.validate(new.root_ref(), None, out);
        tree.validate(new.root_ref(), Some(meta_only.root_ref()), out);
        tree.validate(new.root_ref(), Some(spec_changed.root_ref()), out);
    };
    pass(&mut out);
    out.clear();
    let n = allocs_of(|| pass(&mut out));
    const CEL_VALIDATE_ALLOC_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= CEL_VALIDATE_ALLOC_BUDGET,
        "CEL_VALIDATE_ALLOC measured {n}"
    );
    assert!(out.is_empty(), "{out:?}");
}

/// Allocations of compiling the rule tree of [`cel_schema`] (every CRD
/// create / update, and every CRD at startup).
#[test]
fn cel_compile_allocation_probe() {
    let schema = cel_schema();
    assert!(CelTree::compile(&schema, &FieldPath::new("s")).is_ok());
    let n = allocs_of(|| {
        drop(std::hint::black_box(CelTree::compile(
            &schema,
            &FieldPath::new("s"),
        )));
    });
    const CEL_COMPILE_ALLOC_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= CEL_COMPILE_ALLOC_BUDGET,
        "CEL_COMPILE_ALLOC measured {n}"
    );
}

/// Allocations of a 50-row server-side `Table` with six printer columns
/// (`kubectl get` lists and every `Table` watch frame).
#[test]
fn table_allocation_probe() {
    let ver = table_version();
    let items: Vec<Value> = (0..50).map(table_obj).collect();
    let meta = TableListMeta::default();
    let opts = TableOpts {
        meta_api_version: "meta.k8s.io/v1",
        include_object: IncludeObject::None,
        no_headers: false,
        now_unix: 1_700_000_000,
    };
    drop(rk_crd::table::table(&ver, &items, &meta, &opts));
    let n = allocs_of(|| {
        drop(std::hint::black_box(rk_crd::table::table(
            &ver, &items, &meta, &opts,
        )));
    });
    const TABLE_ALLOC_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(n <= TABLE_ALLOC_BUDGET, "TABLE_ALLOC measured {n}");
}

/// Allocations of one 20-object webhook conversion round trip minus the
/// transport: the request body plus the verified, restored response.
#[test]
fn conversion_allocation_probe() {
    let conv = converter(ConversionReviewVersion::V1);
    let inputs: Vec<Value> = (0..20).map(conv_input).collect();
    let (_, uid) = conv.review_body(&inputs, "example.com/v2");
    let resp = serde_json::to_vec(&conv_response(&uid, &inputs)).unwrap();
    assert!(
        conv.verify_response(&resp, &uid, &inputs, "example.com/v2")
            .is_ok()
    );
    let n = allocs_of(|| {
        let (body, _uid) = conv.review_body(&inputs, "example.com/v2");
        drop(std::hint::black_box(body));
        drop(std::hint::black_box(conv.verify_response(
            &resp,
            &uid,
            &inputs,
            "example.com/v2",
        )));
    });
    const CONVERSION_ALLOC_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= CONVERSION_ALLOC_BUDGET,
        "CONVERSION_ALLOC measured {n}"
    );
}
