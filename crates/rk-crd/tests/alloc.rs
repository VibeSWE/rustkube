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

/// One in-place mutation of a conversion response (malformed-response cases).
type ValueEdit = dyn Fn(&mut Value);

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
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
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
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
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
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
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
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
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

// ---------------------------------------------------------------------------
// Golden digest: every externally visible output of the hot paths above,
// captured from the code before the performance changes.
// ---------------------------------------------------------------------------

/// FNV-1a 64.
struct Fnv(u64);

impl Fnv {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn bytes(&mut self, b: &[u8]) {
        for &x in b {
            self.0 ^= u64::from(x);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
        // Length-delimit every field.
        for &x in &(b.len() as u64).to_le_bytes() {
            self.0 ^= u64::from(x);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }

    fn json(&mut self, v: &Value) {
        self.bytes(&serde_json::to_vec(v).unwrap());
    }
}

fn hash_causes(h: &mut Fnv, out: &[StatusCause]) {
    h.u64(out.len() as u64);
    for c in out {
        h.str(&c.reason);
        h.str(&c.field);
        h.str(&c.message);
    }
}

/// A version without printer columns (default `Name` / `Age`).
fn plain_version() -> CompiledVersion {
    decode_version(&json!({
        "name": "v1", "served": true, "storage": true,
        "schema": table_schema()
    }))
}

/// Rule failures (every reason, relative and absolute `fieldPath`s,
/// `messageExpression`, map keys, multi-digit and nested list indices),
/// ratcheting, `oldSelf` correlation (string and integer map keys,
/// reordered, duplicated, missing and mistyped keys) and runtime budget
/// exhaustion.
fn golden_cel(h: &mut Fnv) {
    let tree = match CelTree::compile(
        &cel_schema(),
        &FieldPath::new("spec.versions[0].schema.openAPIV3Schema"),
    ) {
        Ok(t) => t,
        Err(errs) => {
            h.str("compile-error");
            for e in &errs {
                h.str(&e.path);
                h.str(&e.rule);
                h.str(&e.message);
            }
            return;
        }
    };
    h.u64(tree.rule_count() as u64);
    h.u64(tree.total_cost());
    let good = cel_cr("w1", "1", 1, 3);
    let mut grown = good.clone();
    grown["metadata"]["resourceVersion"] = json!("2");
    let mut bad = good.clone();
    bad["metadata"]["name"] = json!("x1");
    bad["spec"]["min"] = json!(9);
    bad["spec"]["max"] = json!(1);
    bad["spec"]["mode"] = json!("bad");
    bad["spec"]["ports"][12]["port"] = json!(0);
    bad["spec"]["labels"]["a b"] = json!("");
    bad["spec"]["labels"]["k3"] = json!("");
    bad["spec"]["tags"][7] = json!("dup");
    bad["spec"]["nested"]["deep"]["count"] = json!(5000);
    bad["spec"]["matrix"][0][1] = json!(-1);
    bad["spec"]["matrix"][2][11] = json!(-3);
    let mut bad_rv = bad.clone();
    bad_rv["metadata"]["resourceVersion"] = json!("7");
    let mut shrunk = grown.clone();
    shrunk["spec"]["nested"]["deep"]["count"] = json!(1);
    shrunk["spec"]["ports"][3]["port"] = json!(99);
    shrunk["spec"]["mode"] = json!("b");
    shrunk["spec"]["slots"][2]["v"] = json!(-5);
    let mut reordered = grown.clone();
    if let Some(ps) = reordered["spec"]["ports"].as_array_mut() {
        ps.reverse();
    }
    reordered["spec"]["ports"][0]["port"] = json!(1);
    reordered["spec"]["ports"][11]["port"] = json!(2);
    let mut dup = grown.clone();
    dup["spec"]["ports"][5]["name"] = json!("p4");
    if let Some(m) = dup["spec"]["ports"][6].as_object_mut() {
        drop(m.remove("name"));
    }
    dup["spec"]["slots"][1]["id"] = json!("2");
    dup["spec"]["slots"][3]["v"] = json!(0);
    let mut wrong_kind = good.clone();
    wrong_kind["spec"]["ports"] = json!({"p0": {"name": "p0", "port": 1}});
    wrong_kind["spec"]["slots"] = json!("none");
    let docs: Vec<DynDoc> = [
        &good,
        &grown,
        &bad,
        &bad_rv,
        &shrunk,
        &reordered,
        &dup,
        &wrong_kind,
    ]
    .into_iter()
    .map(doc)
    .collect();
    let [good, grown, bad, bad_rv, shrunk, reordered, dup, wrong_kind] = &docs[..] else {
        panic!("eight fixtures");
    };
    let cases: [(&DynDoc, Option<&DynDoc>); 13] = [
        (good, None),
        (bad, None),
        (bad, Some(bad)),
        (bad_rv, Some(bad)),
        (bad, Some(good)),
        (good, Some(bad)),
        (shrunk, Some(grown)),
        (grown, Some(shrunk)),
        (reordered, Some(grown)),
        (dup, Some(grown)),
        (grown, Some(dup)),
        (grown, Some(wrong_kind)),
        (wrong_kind, Some(grown)),
    ];
    let mut out = Vec::new();
    for (new, old) in cases {
        out.clear();
        tree.validate(new.root_ref(), old.map(DynDoc::root_ref), &mut out);
        hash_causes(h, &out);
    }
    for budget in [0, 1, 3, 7, 20, 64, 300, 2000] {
        for (new, old) in [(bad, None), (shrunk, Some(grown)), (dup, Some(grown))] {
            out.clear();
            let left = tree.validate_with_budget(
                new.root_ref(),
                old.map(DynDoc::root_ref),
                &mut out,
                budget,
            );
            h.u64(left);
            hash_causes(h, &out);
        }
    }
}

/// Rule tree compilation: successes (rule count, static cost) and every
/// kind of compile error (paths, rule sources, messages).
fn golden_cel_compile(h: &mut Fnv) {
    let unbounded = |max_items: Option<u64>, max_props: Option<u64>| {
        let mut list = json!({
            "type": "array",
            "items": {"type": "string", "maxLength": 8,
                "x-kubernetes-validations": [{"rule": "self.size() > 1"}]}
        });
        if let Some(m) = max_items {
            list["maxItems"] = m.into();
        }
        let mut map = json!({"type": "object", "additionalProperties": list});
        if let Some(m) = max_props {
            map["maxProperties"] = m.into();
        }
        json!({"type": "object", "properties": {"spec": map}})
    };
    let old_self_list = |list_type: &str| {
        let v = json!({"type": "integer",
            "x-kubernetes-validations": [{"rule": "self >= oldSelf"}]});
        let items = json!({"type": "object", "properties": {"name": {"type": "string"}, "v": v}});
        json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "items": {"type": "array", "maxItems": 4, "x-kubernetes-list-type": list_type,
                "items": items}
        }}}})
    };
    let schemas = [
        cel_schema(),
        json!({"type": "object", "properties": {"spec": {"type": "object",
            "properties": {"a": {"type": "integer"}},
            "x-kubernetes-validations": [{"rule": "self.nope > 1"}, {"rule": "self.a >"},
                {"rule": "  "}, {"rule": "self.a > 1", "messageExpression": "1 +"}]}}}),
        json!({"type": "object",
            "x-kubernetes-validations": [{"rule": ""}, {"rule": "self.spec.x == 1"}],
            "properties": {"spec": {"type": "object", "properties": {"x": {"type": "integer"}}}}}),
        old_self_list("atomic"),
        old_self_list("set"),
        old_self_list("map"),
        unbounded(Some(1), Some(1)),
        unbounded(Some(10), Some(3)),
        unbounded(None, None),
        json!({"type": "object", "properties": {"spec": {"type": "object",
            "x-kubernetes-int-or-string": true}}}),
        json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "q": {"x-kubernetes-int-or-string": true,
                "x-kubernetes-validations": [{"rule": "self == oldSelf"}]}
        }}}}),
    ];
    for s in &schemas {
        match CelTree::compile(
            s,
            &FieldPath::new("spec.versions[0].schema.openAPIV3Schema"),
        ) {
            Ok(t) => {
                h.str("ok");
                h.u64(t.rule_count() as u64);
                h.u64(t.total_cost());
                h.u64(u64::from(t.is_empty()));
            }
            Err(errs) => {
                h.str("err");
                h.u64(errs.len() as u64);
                for e in &errs {
                    h.str(&e.path);
                    h.str(&e.rule);
                    h.str(&e.message);
                }
            }
        }
    }
}

/// `Table` bytes for every column type, odd cell values, every
/// `includeObject`, with and without headers, both meta versions.
fn golden_table(h: &mut Fnv) {
    let ver = table_version();
    let plain = plain_version();
    let mut items: Vec<Value> = (0..3).map(table_obj).collect();
    items.push(json!({"metadata": {"name": "bare"}}));
    items.push(json!({
        "apiVersion": "example.com/v1", "kind": "Widget",
        "metadata": {"name": "odd", "creationTimestamp": "bogus"},
        "spec": {"mode": {"a": [1, 2.5, null], "b": "q\"\u{e9}"}, "max": 3.7, "ratio": 2,
            "on": "yes", "ports": []}
    }));
    items.push(json!({
        "metadata": {"name": 7, "creationTimestamp": "0001-01-01T00:00:00Z"},
        "spec": {"mode": null, "max": "12", "ratio": "x", "on": false,
            "ports": [{"name": "a\"b\u{e9}", "port": 1}]}
    }));
    items.push(json!({
        "metadata": {"name": "big", "creationTimestamp": "2020-01-01T00:00:00Z"},
        "spec": {"mode": 12.5, "max": 18_446_744_073_709_551_615_u64, "ratio": -0.0,
            "on": true, "ports": {"x": 1}}
    }));
    let meta = TableListMeta {
        resource_version: "42".to_owned(),
        continue_: "c1".to_owned(),
        remaining_item_count: Some(9),
    };
    for v in [&ver, &plain] {
        for include_object in [
            IncludeObject::None,
            IncludeObject::Object,
            IncludeObject::Metadata,
        ] {
            for no_headers in [false, true] {
                for meta_api_version in ["meta.k8s.io/v1", "meta.k8s.io/v1beta1"] {
                    let opts = TableOpts {
                        meta_api_version,
                        include_object,
                        no_headers,
                        now_unix: 1_700_000_000,
                    };
                    h.json(&rk_crd::table::table(v, &items, &meta, &opts));
                    for o in &items {
                        h.json(&rk_crd::table::row(v, o, &opts));
                    }
                }
            }
        }
    }
    let opts = TableOpts {
        meta_api_version: "meta.k8s.io/v1",
        include_object: IncludeObject::Metadata,
        no_headers: false,
        now_unix: 0,
    };
    h.json(&rk_crd::table::table(
        &ver,
        core::iter::empty::<&Value>(),
        &TableListMeta::default(),
        &opts,
    ));
}

/// `ConversionReview` request bodies (the per-call `uid` normalised) and
/// every response verification outcome.
fn golden_conversion(h: &mut Fnv) {
    let mut inputs: Vec<Value> = (0..3).map(conv_input).collect();
    inputs.push(
        json!({"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {},
        "spec": {}}),
    );
    let empty: &[Value] = &[];
    let desired = "example.com/v2";
    for review_version in [
        ConversionReviewVersion::V1,
        ConversionReviewVersion::V1beta1,
    ] {
        let conv = converter(review_version);
        for objs in [&inputs[..], &inputs[..1], empty] {
            let (body, uid) = conv.review_body(objs, desired);
            h.str(&String::from_utf8(body).unwrap().replace(&uid, "<uid>"));
            h.str(uid.trim_end_matches(|c: char| c.is_ascii_digit()));
        }
        let uid = "u-1";
        let ok = conv_response(uid, &inputs);
        let mut variants: Vec<Vec<u8>> =
            vec![serde_json::to_vec(&ok).unwrap(), b"not json".to_vec()];
        let edits: Vec<Box<ValueEdit>> = vec![
            Box::new(|v: &mut Value| v["kind"] = json!("Other")),
            Box::new(|v: &mut Value| v["apiVersion"] = json!("apiextensions.k8s.io/v1beta1")),
            Box::new(|v: &mut Value| drop(v.as_object_mut().unwrap().remove("response"))),
            Box::new(|v: &mut Value| v["response"]["uid"] = json!("other")),
            Box::new(|v: &mut Value| {
                v["response"]["result"] = json!({"status": "Failure", "message": "boom"});
            }),
            Box::new(|v: &mut Value| v["response"]["result"] = json!({})),
            Box::new(|v: &mut Value| {
                drop(
                    v["response"]
                        .as_object_mut()
                        .unwrap()
                        .remove("convertedObjects"),
                );
            }),
            Box::new(|v: &mut Value| v["response"]["convertedObjects"] = json!({"a": 1})),
            Box::new(|v: &mut Value| {
                drop(
                    v["response"]["convertedObjects"]
                        .as_array_mut()
                        .unwrap()
                        .pop(),
                );
            }),
            Box::new(|v: &mut Value| v["response"]["convertedObjects"][1] = json!(5)),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][0]["apiVersion"] = json!("example.com/v1");
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][1]["kind"] = json!("Gadget");
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][0]["metadata"]["name"] = json!("zz");
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][2]["metadata"]["namespace"] = json!("x");
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][1]["metadata"]["uid"] = json!("u9");
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][0]["metadata"]["labels"] =
                    json!({"bad key!": "x"});
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][0]["metadata"]["labels"] = json!({"a": 1});
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][0]["metadata"]["labels"] = json!(["a"]);
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][0]["metadata"]["annotations"] = json!("a");
            }),
            Box::new(|v: &mut Value| {
                let m = &mut v["response"]["convertedObjects"][1]["metadata"];
                m["annotations"] = Value::Null;
                drop(m.as_object_mut().unwrap().remove("labels"));
            }),
            Box::new(|v: &mut Value| {
                drop(
                    v["response"]["convertedObjects"][3]
                        .as_object_mut()
                        .unwrap()
                        .remove("metadata"),
                );
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][3]["metadata"] = json!("flat");
            }),
            Box::new(|v: &mut Value| {
                v["response"]["convertedObjects"][2]["metadata"]["annotations"] =
                    json!({"x": "y".repeat(256 * 1024)});
            }),
        ];
        for edit in &edits {
            let mut v = ok.clone();
            edit(&mut v);
            variants.push(serde_json::to_vec(&v).unwrap());
        }
        for body in &variants {
            match conv.verify_response(body, uid, &inputs, desired) {
                Ok(vs) => {
                    h.str("ok");
                    h.u64(vs.len() as u64);
                    for v in &vs {
                        h.json(v);
                    }
                }
                Err(e) => {
                    h.str("err");
                    h.str(&e);
                }
            }
        }
    }
}

/// Byte identity of validation causes, compile errors, `Table`s and
/// conversion bodies / verified objects. The digest is captured by running
/// this test unchanged against the pre-change sources (87613e85).
#[test]
#[ignore = "golden pending pin"]
fn golden_hot_path_outputs() {
    let mut h = Fnv::new();
    golden_cel(&mut h);
    golden_cel_compile(&mut h);
    golden_table(&mut h);
    golden_conversion(&mut h);
    const GOLDEN: u64 = 0; // owner pins from 87613e85
    assert_eq!(h.0, GOLDEN, "golden digest {:#018x}", h.0);
}
