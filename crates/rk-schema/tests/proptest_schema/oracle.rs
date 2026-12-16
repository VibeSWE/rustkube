//! Random structural schemas × random documents against a reference model
//! of the upstream custom-resource write pipeline (apiextensions-apiserver
//! v1.37.3, `unstructuredSchemaCoercer.apply` then the defaulting codec):
//!
//! 1. `structuralpruning.PruneWithOptions(obj, s, isResourceRoot=true)` —
//!    unknown keys are dropped except under `x-kubernetes-preserve-unknown-fields`
//!    (where known properties / `additionalProperties` are still pruned and
//!    array items are walked with the same preserving rule), a schema without
//!    properties / `additionalProperties` drops every key of an object value,
//!    scalars are never touched;
//! 2. `structuraldefaulting.PruneNonNullableNullsWithoutDefaults` — a map
//!    entry (property or `additionalProperties` value) that is `null`, not
//!    `nullable` and has no `default` is removed whatever its type (also
//!    typeless `x-kubernetes-preserve-unknown-fields` schemas) and whether
//!    or not it is `required` (validation then reports it missing); array
//!    elements never;
//! 3. `structuraldefaulting.Default` — missing or non-nullable `null`
//!    properties with a `default` get a copy of it, then every known
//!    property, `additionalProperties` value and array item is defaulted
//!    recursively (inserted defaults included).
//!
//! `CompiledSchema::prune_doc` must equal step 1, and
//! `decode_and_prune` + `apply_defaults` must equal steps 1–3 (upstream
//! `apiextensions/{pruning,defaulting}` integration tests and
//! `TestPruningCreate`/`TestCustomResourceDefaulting`).

#![allow(clippy::expect_used)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rk_dyndoc::DynDoc;
use rk_schema::{CompiledSchema, FieldValidation};

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
enum J {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<J>),
    Obj(BTreeMap<String, J>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Scalar {
    String,
    Integer,
    Boolean,
    IntOrString,
}

#[derive(Clone, Debug)]
enum Kind {
    /// `type: object` with `properties` (optionally preserving unknowns).
    Obj {
        props: BTreeMap<String, Node>,
        /// `required` (a subset of `props`; no `default` on such a node).
        required: Vec<String>,
        preserve: bool,
    },
    /// `type: object` with `additionalProperties`.
    Map(Box<Node>),
    /// `type: array` with `items`.
    Arr(Box<Node>),
    /// `x-kubernetes-preserve-unknown-fields` without properties; `typed`
    /// adds `type: object`.
    Free {
        typed: bool,
    },
    Scalar(Scalar),
}

#[derive(Clone, Debug)]
struct Node {
    kind: Kind,
    nullable: bool,
    default: Option<J>,
}

impl Node {
    fn props(&self) -> Option<&BTreeMap<String, Node>> {
        match &self.kind {
            Kind::Obj { props, .. } => Some(props),
            _ => None,
        }
    }

    fn additional(&self) -> Option<&Node> {
        match &self.kind {
            Kind::Map(ap) => Some(ap),
            _ => None,
        }
    }

    fn items(&self) -> Option<&Node> {
        match &self.kind {
            Kind::Arr(items) => Some(items),
            _ => None,
        }
    }

    fn preserve(&self) -> bool {
        matches!(
            self.kind,
            Kind::Obj { preserve: true, .. } | Kind::Free { .. }
        )
    }
}

// ---------------------------------------------------------------------------
// rendering
// ---------------------------------------------------------------------------

fn render(j: &J, out: &mut String) {
    match j {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Int(i) => write!(out, "{i}").expect("fmt"),
        J::Str(s) => write!(out, "\"{s}\"").expect("fmt"),
        J::Arr(a) => {
            out.push('[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                render(v, out);
            }
            out.push(']');
        }
        J::Obj(m) => {
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write!(out, "\"{k}\":").expect("fmt");
                render(v, out);
            }
            out.push('}');
        }
    }
}

fn json(j: &J) -> String {
    let mut s = String::new();
    render(j, &mut s);
    s
}

fn schema_json(n: &Node, out: &mut String) {
    out.push('{');
    let mut first = true;
    let mut field = |out: &mut String, k: &str| {
        if !first {
            out.push(',');
        }
        first = false;
        write!(out, "\"{k}\":").expect("fmt");
    };
    match &n.kind {
        Kind::Obj {
            props,
            required,
            preserve,
        } => {
            if !required.is_empty() {
                field(out, "required");
                out.push('[');
                for (i, r) in required.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write!(out, "\"{r}\"").expect("fmt");
                }
                out.push(']');
            }
            field(out, "type");
            out.push_str("\"object\"");
            field(out, "properties");
            out.push('{');
            for (i, (k, p)) in props.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write!(out, "\"{k}\":").expect("fmt");
                schema_json(p, out);
            }
            out.push('}');
            if *preserve {
                field(out, "x-kubernetes-preserve-unknown-fields");
                out.push_str("true");
            }
        }
        Kind::Map(ap) => {
            field(out, "type");
            out.push_str("\"object\"");
            field(out, "additionalProperties");
            schema_json(ap, out);
        }
        Kind::Arr(items) => {
            field(out, "type");
            out.push_str("\"array\"");
            field(out, "items");
            schema_json(items, out);
        }
        Kind::Free { typed } => {
            if *typed {
                field(out, "type");
                out.push_str("\"object\"");
            }
            field(out, "x-kubernetes-preserve-unknown-fields");
            out.push_str("true");
        }
        Kind::Scalar(s) => match s {
            Scalar::String => {
                field(out, "type");
                out.push_str("\"string\"");
            }
            Scalar::Integer => {
                field(out, "type");
                out.push_str("\"integer\"");
            }
            Scalar::Boolean => {
                field(out, "type");
                out.push_str("\"boolean\"");
            }
            Scalar::IntOrString => {
                field(out, "x-kubernetes-int-or-string");
                out.push_str("true");
            }
        },
    }
    if n.nullable {
        field(out, "nullable");
        out.push_str("true");
    }
    if let Some(d) = &n.default {
        field(out, "default");
        render(d, out);
    }
    out.push('}');
}

// ---------------------------------------------------------------------------
// generators
// ---------------------------------------------------------------------------

const PROP_NAMES: &[&str] = &["a", "b", "c", "d"];

fn scalar_value(s: Scalar, pick: u8) -> J {
    match s {
        Scalar::String => J::Str(["x", "y", ""][usize::from(pick % 3)].to_owned()),
        Scalar::Integer => J::Int(i64::from(pick % 4)),
        Scalar::Boolean => J::Bool(pick.is_multiple_of(2)),
        Scalar::IntOrString => {
            if pick.is_multiple_of(2) {
                J::Int(i64::from(pick % 5))
            } else {
                J::Str("p".to_owned())
            }
        }
    }
}

/// A leaf node; `may_default` = a `default` is allowed here.
fn leaf(may_default: bool) -> impl Strategy<Value = Node> {
    let scalar = prop::sample::select(vec![
        Scalar::String,
        Scalar::Integer,
        Scalar::Boolean,
        Scalar::IntOrString,
    ]);
    prop_oneof![
        4 => (scalar, any::<u8>(), any::<bool>(), prop::bool::weighted(0.25)).prop_map(
            move |(s, pick, with_default, nullable)| Node {
                kind: Kind::Scalar(s),
                nullable,
                default: (may_default && with_default).then(|| scalar_value(s, pick)),
            }
        ),
        1 => (any::<bool>(), prop::bool::weighted(0.25)).prop_map(|(typed, nullable)| Node {
            kind: Kind::Free { typed },
            nullable,
            default: None,
        }),
    ]
}

fn node(may_default: bool) -> BoxedStrategy<Node> {
    leaf(may_default)
        .prop_recursive(3, 24, 4, move |inner| {
            prop_oneof![
                3 => (
                    prop::collection::btree_map(
                        prop::sample::select(PROP_NAMES).prop_map(str::to_owned),
                        inner.clone(),
                        0..4,
                    ),
                    prop::bool::weighted(0.2),
                    prop::bool::weighted(0.2),
                    prop::bool::weighted(0.3),
                    any::<u8>(),
                )
                    .prop_map(move |(props, preserve, nullable, empty_default, req_mask)| {
                        // `required` props make `{}` an invalid default, which
                        // CRD validation rejects: never both.
                        let required: Vec<String> = props
                            .keys()
                            .enumerate()
                            .filter(|(i, _)| !empty_default && req_mask & (1 << (i % 8)) != 0)
                            .map(|(_, k)| k.clone())
                            .collect();
                        Node {
                            kind: Kind::Obj {
                                props,
                                required,
                                preserve,
                            },
                            nullable,
                            default: (may_default && empty_default)
                                .then(|| J::Obj(BTreeMap::new())),
                        }
                    }),
                1 => (inner.clone(), prop::bool::weighted(0.2)).prop_map(|(ap, nullable)| Node {
                    kind: Kind::Map(Box::new(strip_default(ap))),
                    nullable,
                    default: None,
                }),
                1 => (inner, prop::bool::weighted(0.2)).prop_map(|(items, nullable)| Node {
                    kind: Kind::Arr(Box::new(strip_default(items))),
                    nullable,
                    default: None,
                }),
            ]
        })
        .boxed()
}

/// `additionalProperties` / `items` roots carry no `default` here (their
/// defaults only matter for `null` entries; kept out to stay inside what
/// CRD validation accepts on every path).
fn strip_default(mut n: Node) -> Node {
    n.default = None;
    n
}

fn root_schema() -> impl Strategy<Value = Node> {
    prop::collection::btree_map(
        prop::sample::select(&["spec", "status", "x"][..]).prop_map(str::to_owned),
        node(true),
        1..4,
    )
    .prop_map(|props| Node {
        kind: Kind::Obj {
            props,
            required: Vec::new(),
            preserve: false,
        },
        nullable: false,
        default: None,
    })
}

/// SplitMix64 for the schema-guided document generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

fn random_json(r: &mut Rng, depth: u32) -> J {
    match r.below(if depth == 0 { 4 } else { 6 }) {
        0 => J::Null,
        1 => J::Bool(r.chance(50)),
        2 => J::Int(i64::try_from(r.below(7)).unwrap_or(0)),
        3 => J::Str(["s", "", "t"][usize::try_from(r.below(3)).unwrap_or(0)].to_owned()),
        4 => J::Arr((0..r.below(3)).map(|_| random_json(r, depth - 1)).collect()),
        _ => J::Obj(
            (0..r.below(3))
                .map(|i| (format!("u{i}"), random_json(r, depth - 1)))
                .collect(),
        ),
    }
}

/// A document mostly shaped like `n`, with unknown keys, `null`s and
/// mistyped values sprinkled in.
fn doc_for(n: &Node, r: &mut Rng, depth: u32) -> J {
    if r.chance(10) {
        return J::Null;
    }
    if r.chance(8) || depth == 0 {
        return random_json(r, depth.min(2));
    }
    match &n.kind {
        Kind::Obj { props, .. } => {
            let mut m = BTreeMap::new();
            for (k, p) in props {
                if r.chance(60) {
                    m.insert(k.clone(), doc_for(p, r, depth - 1));
                }
            }
            for i in 0..r.below(3) {
                m.insert(format!("zz{i}"), random_json(r, 2));
            }
            J::Obj(m)
        }
        Kind::Map(ap) => J::Obj(
            (0..r.below(4))
                .map(|i| (format!("m{i}"), doc_for(ap, r, depth - 1)))
                .collect(),
        ),
        Kind::Arr(items) => J::Arr(
            (0..r.below(4))
                .map(|_| doc_for(items, r, depth - 1))
                .collect(),
        ),
        Kind::Free { .. } => random_json(r, 3),
        Kind::Scalar(s) => scalar_value(*s, u8::try_from(r.below(200)).unwrap_or(0)),
    }
}

// ---------------------------------------------------------------------------
// the upstream algorithms, transcribed
// ---------------------------------------------------------------------------

const META_FIELDS: &[&str] = &["apiVersion", "kind", "metadata"];

/// `pruning.prune` (`embedded` = the resource root).
fn prune(x: &mut J, s: Option<&Node>, embedded: bool) {
    if let Some(n) = s {
        if n.preserve() {
            skip_prune(x, s, embedded);
            return;
        }
    }
    match x {
        J::Obj(m) => {
            let Some(n) = s else {
                m.clear();
                return;
            };
            m.retain(|k, v| {
                if embedded && META_FIELDS.contains(&k.as_str()) {
                    return true;
                }
                if let Some(p) = n.props().and_then(|p| p.get(k)) {
                    prune(v, Some(p), false);
                    true
                } else if let Some(ap) = n.additional() {
                    prune(v, Some(ap), false);
                    true
                } else {
                    false
                }
            });
        }
        J::Arr(a) => {
            let items = s.and_then(Node::items);
            for v in a {
                prune(v, items, false);
            }
        }
        _ => {}
    }
}

/// `pruning.skipPrune`.
fn skip_prune(x: &mut J, s: Option<&Node>, embedded: bool) {
    let Some(n) = s else { return };
    match x {
        J::Obj(m) => {
            for (k, v) in &mut *m {
                if embedded && META_FIELDS.contains(&k.as_str()) {
                    continue;
                }
                if let Some(p) = n.props().and_then(|p| p.get(k)) {
                    prune(v, Some(p), false);
                } else if let Some(ap) = n.additional() {
                    prune(v, Some(ap), false);
                }
            }
        }
        J::Arr(a) => {
            for v in a {
                skip_prune(v, n.items(), false);
            }
        }
        _ => {}
    }
}

/// `defaulting.PruneNonNullableNullsWithoutDefaults`.
fn prune_nulls(x: &mut J, s: Option<&Node>) {
    match x {
        J::Obj(m) => {
            m.retain(|k, v| {
                let field =
                    s.and_then(|n| n.props().and_then(|p| p.get(k)).or_else(|| n.additional()));
                if *v == J::Null && field.is_some_and(|f| !f.nullable && f.default.is_none()) {
                    return false;
                }
                prune_nulls(v, field);
                true
            });
        }
        J::Arr(a) => {
            let items = s.and_then(Node::items);
            for v in a {
                prune_nulls(v, items);
            }
        }
        _ => {}
    }
}

/// `defaulting.Default`.
fn default(x: &mut J, s: Option<&Node>) {
    let Some(n) = s else { return };
    match x {
        J::Obj(m) => {
            if let Some(props) = n.props() {
                for (k, p) in props {
                    let Some(d) = &p.default else { continue };
                    let missing_or_null = match m.get(k) {
                        None => true,
                        Some(v) => *v == J::Null && !p.nullable,
                    };
                    if missing_or_null {
                        m.insert(k.clone(), d.clone());
                    }
                }
            }
            for (k, v) in &mut *m {
                if let Some(p) = n.props().and_then(|p| p.get(k)) {
                    default(v, Some(p));
                } else if let Some(ap) = n.additional() {
                    if *v == J::Null && !ap.nullable {
                        if let Some(d) = &ap.default {
                            *v = d.clone();
                        }
                    }
                    default(v, Some(ap));
                }
            }
        }
        J::Arr(a) => {
            let Some(items) = n.items() else { return };
            for v in a {
                if *v == J::Null && !items.nullable {
                    if let Some(d) = &items.default {
                        *v = d.clone();
                    }
                }
                default(v, Some(items));
            }
        }
        _ => {}
    }
}

fn canonical(j: &J) -> Result<String, TestCaseError> {
    DynDoc::parse_str(&json(j))
        .map(|d| d.to_canonical_json())
        .map_err(|e| TestCaseError::fail(format!("oracle JSON did not parse: {e}")))
}

fn with_type_meta(mut body: J) -> J {
    if let J::Obj(m) = &mut body {
        m.insert("apiVersion".to_owned(), J::Str("x.io/v1".to_owned()));
        m.insert("kind".to_owned(), J::Str("T".to_owned()));
        let mut meta = BTreeMap::new();
        meta.insert("name".to_owned(), J::Str("t".to_owned()));
        m.insert("metadata".to_owned(), J::Obj(meta));
    }
    body
}

fn check(schema: &Node, seed: u64) -> Result<(), TestCaseError> {
    let mut sj = String::new();
    schema_json(schema, &mut sj);
    let compiled = CompiledSchema::from_json_str(&sj)
        .map_err(|e| TestCaseError::fail(format!("schema {sj} did not compile: {e:?}")))?;
    let mut r = Rng(seed);
    let mut doc = doc_for(schema, &mut r, 5);
    if !matches!(doc, J::Obj(_)) {
        doc = J::Obj(BTreeMap::new());
    }
    let doc = with_type_meta(doc);
    let raw = json(&doc);

    let mut pruned = doc;
    prune(&mut pruned, Some(schema), true);
    let got = compiled
        .prune_doc(&DynDoc::parse_str(&raw).map_err(|e| TestCaseError::fail(e.to_string()))?)
        .map_err(|e| TestCaseError::fail(format!("prune_doc: {e:?}")))?;
    prop_assert_eq!(
        got.to_canonical_json(),
        canonical(&pruned)?,
        "prune_doc\nschema {}\ndoc    {}",
        sj,
        raw
    );

    let mut want = pruned;
    prune_nulls(&mut want, Some(schema));
    default(&mut want, Some(schema));
    let mut got = compiled
        .decode_and_prune(raw.as_bytes(), FieldValidation::Ignore)
        .map_err(|e| TestCaseError::fail(format!("decode_and_prune: {e:?}")))?
        .doc;
    compiled
        .apply_defaults(&mut got)
        .map_err(|e| TestCaseError::fail(format!("apply_defaults: {e:?}")))?;
    prop_assert_eq!(
        got.to_canonical_json(),
        canonical(&want)?,
        "decode_and_prune + apply_defaults\nschema {}\ndoc    {}",
        sj,
        raw
    );
    Ok(())
}

fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[test]
fn prune_and_default_match_the_upstream_algorithms() {
    let mut runner = TestRunner::new(Config {
        cases: cases(1024),
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&(root_schema(), any::<u64>()), |(schema, seed)| {
        check(&schema, seed)
    });
    assert!(result.is_ok(), "{result:?}");
}
