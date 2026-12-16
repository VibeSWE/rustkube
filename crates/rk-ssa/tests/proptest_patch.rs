//! Property suites: arbitrary JSON Patch programs, RFC 7386 merge patches and
//! strategic merge patches against real `Pod` / `Deployment` / `Service`
//! descriptors never panic, classify every failure into an upstream status,
//! stay bounded under copy bombs, and satisfy algebraic laws (idempotence,
//! add/remove inverse, SMP == RFC 7386 on string maps).

// Generators and renderers unwrap infallible `fmt::Write` / fixture parses.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "proptest_patch/ssa_model.rs"]
mod ssa_model;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use proptest::prelude::*;
use rk_api_apps::apps_v1::Deployment;
use rk_api_core::core_v1::{Pod, Service};
use rk_api_meta::schema::Message;
use rk_dyndoc::{DynDoc, ValueRef};
use rk_ssa::{
    FieldValidation, MessageDescriptor, PatchErrorKind, PatchKind, PatchLimits, PatchOptions,
    apply_patch, apply_patch_with_limits, apply_patch_with_options,
};

#[derive(Clone, Debug)]
enum J {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(BTreeMap<String, J>),
}

fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn render(j: &J, out: &mut String) {
    match j {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Int(i) => write!(out, "{i}").unwrap(),
        J::Float(f) => write!(out, "{f:?}").unwrap(),
        J::Str(s) => quote(s, out),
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
                quote(k, out);
                out.push(':');
                render(v, out);
            }
            out.push('}');
        }
    }
}

fn text(j: &J) -> String {
    let mut s = String::new();
    render(j, &mut s);
    s
}

fn leaf() -> impl Strategy<Value = J> {
    prop_oneof![
        Just(J::Null),
        any::<bool>().prop_map(J::Bool),
        (-3i64..3).prop_map(J::Int),
        (-2.0f64..2.0).prop_map(J::Float),
        "[a-c~/]{0,3}".prop_map(J::Str),
    ]
}

fn json(depth: u32) -> impl Strategy<Value = J> {
    leaf().prop_recursive(depth, 48, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(J::Arr),
            prop::collection::btree_map("[a-c~/]{0,2}", inner, 0..4).prop_map(J::Obj),
        ]
    })
}

/// Arrays-free JSON (merge-patch idempotence holds without evanphx's
/// verbatim-array quirk).
fn json_no_arrays() -> impl Strategy<Value = J> {
    prop_oneof![
        Just(J::Null),
        any::<bool>().prop_map(J::Bool),
        "[a-c]{0,2}".prop_map(J::Str)
    ]
    .prop_recursive(3, 24, 3, |inner| {
        prop::collection::btree_map("[a-c]{1,2}", inner, 0..3).prop_map(J::Obj)
    })
}

fn pointer() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(vec![
            "a", "b", "c", "~0", "~1", "a~1b", "0", "1", "2", "-", "01", "",
        ]),
        0..4,
    )
    .prop_map(|toks| {
        toks.iter().fold(String::new(), |mut s, t| {
            s.push('/');
            s.push_str(t);
            s
        })
    })
}

fn op() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![
            "add", "remove", "replace", "move", "copy", "test", "bogus",
        ]),
        pointer(),
        pointer(),
        json(2),
        any::<bool>(),
    )
        .prop_map(|(op, path, from, value, with_value)| {
            let mut s = format!(r#"{{"op":"{op}","path":"{path}","from":"{from}""#);
            if with_value {
                s.push_str(r#","value":"#);
                render(&value, &mut s);
            }
            s.push('}');
            s
        })
}

fn doc(s: &str) -> DynDoc {
    DynDoc::parse_str(s).unwrap()
}

fn desc<M: Message>() -> Option<MessageDescriptor> {
    MessageDescriptor::builtin::<M>()
}

const POD: &str = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"a":"1","b":"2"},"annotations":{"x":"y"},"finalizers":["f1","f2"]},
 "spec":{"containers":[{"name":"c1","image":"i1","env":[{"name":"E1","value":"v"}],"ports":[{"containerPort":80}]},{"name":"c2","image":"i2"}],
 "volumes":[{"name":"v1","emptyDir":{}}],"nodeSelector":{"k":"v"}},"status":{"conditions":[{"type":"Ready","status":"True"}]}}"#;

const DEPLOY: &str = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","labels":{"a":"1"}},
 "spec":{"replicas":1,"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1}},"template":{"metadata":{"labels":{"a":"1"}},"spec":{"containers":[{"name":"c1","image":"i1"}]}}}}"#;

const SERVICE: &str = r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{"selector":{"a":"1"},"ports":[{"port":80},{"port":443}]}}"#;

/// Strategic merge patch fragments built from the vocabulary kubectl emits.
fn smp_patch() -> impl Strategy<Value = String> {
    let names = || prop::sample::select(vec!["c1", "c2", "c3"]);
    let label_val = prop_oneof![
        Just("null".to_owned()),
        "[a-z]{0,3}".prop_map(|s| format!("\"{s}\""))
    ];
    let container =
        (names(), "[a-z0-9]{0,3}", any::<u8>()).prop_map(|(n, img, mode)| match mode % 6 {
            0 => format!(r#"{{"name":"{n}","$patch":"delete"}}"#),
            1 => format!(
                r#"{{"name":"{n}","env":[{{"name":"E{}","value":"{img}"}}]}}"#,
                mode % 3
            ),
            2 => format!(
                r#"{{"name":"{n}","ports":[{{"containerPort":{}}}]}}"#,
                80 + u16::from(mode % 3)
            ),
            3 => r#"{"$patch":"replace"}"#.to_owned(),
            4 => format!(r#"{{"image":"{img}"}}"#),
            _ => format!(r#"{{"name":"{n}","image":"{img}"}}"#),
        });
    (
        prop::collection::btree_map("[a-c]", label_val, 0..3),
        prop::collection::vec(container, 0..3),
        prop::option::of(prop::collection::vec(names(), 0..3)),
        prop::option::of(prop::collection::vec("f[0-9]", 0..3)),
        prop::option::of(prop::sample::select(vec![
            r#""$retainKeys":["name","labels"]"#,
            r#""$retainKeys":"bad""#,
            r#""$patch":"replace""#,
            r#""$patch":"nope""#,
            r#""$deleteFromPrimitiveList/finalizers":["f1"]"#,
            r#""$setElementOrder/finalizers":["f2","f1"]"#,
        ])),
    )
        .prop_map(|(labels, containers, order, fins, extra)| {
            let mut meta: Vec<String> = Vec::new();
            let l: Vec<String> = labels
                .iter()
                .map(|(k, v)| format!(r#""{k}":{v}"#))
                .collect();
            meta.push(format!(r#""labels":{{{}}}"#, l.join(",")));
            if let Some(f) = fins {
                let f: Vec<String> = f.iter().map(|x| format!("\"{x}\"")).collect();
                meta.push(format!(r#""finalizers":[{}]"#, f.join(",")));
            }
            if let Some(x) = extra {
                meta.push(x.to_owned());
            }
            let mut spec = vec![format!(r#""containers":[{}]"#, containers.join(","))];
            if let Some(o) = order {
                let o: Vec<String> = o.iter().map(|n| format!(r#"{{"name":"{n}"}}"#)).collect();
                spec.push(format!(
                    r#""$setElementOrder/containers":[{}]"#,
                    o.join(",")
                ));
            }
            format!(
                r#"{{"metadata":{{{}}},"spec":{{{}}}}}"#,
                meta.join(","),
                spec.join(",")
            )
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn json_patch_never_panics_and_classifies(d in json(3), ops in prop::collection::vec(op(), 0..8)) {
        let original = doc(&text(&d));
        let before = original.to_canonical_json();
        let patch = format!("[{}]", ops.join(","));
        match apply_patch(PatchKind::JsonPatch, &original, patch.as_bytes(), None) {
            Ok(out) => { DynDoc::parse_str(&out.to_canonical_json()).unwrap(); }
            Err(e) => prop_assert!(matches!(e.kind(), PatchErrorKind::Invalid | PatchErrorKind::BadRequest), "{e}"),
        }
        prop_assert_eq!(original.to_canonical_json(), before);
    }

    #[test]
    fn json_patch_arbitrary_bodies_never_panic(body in json(3)) {
        let r = apply_patch(PatchKind::JsonPatch, &doc("{}"), text(&body).as_bytes(), None);
        if let Err(e) = r {
            prop_assert!(matches!(e.kind(), PatchErrorKind::Invalid | PatchErrorKind::BadRequest), "{e}");
        }
    }

    #[test]
    fn json_patch_add_then_test_and_remove_roundtrip(d in json(3), key in "[a-z]{1,3}", v in json(2)) {
        let mut m = match d { J::Obj(m) => m, other => BTreeMap::from([("seed".to_owned(), other)]) };
        m.remove(&key);
        let original = doc(&text(&J::Obj(m)));
        let vt = text(&v);
        let add_test = format!(r#"[{{"op":"add","path":"/{key}","value":{vt}}},{{"op":"test","path":"/{key}","value":{vt}}}]"#);
        let added = apply_patch(PatchKind::JsonPatch, &original, add_test.as_bytes(), None).unwrap();
        let rm = format!(r#"[{{"op":"remove","path":"/{key}"}}]"#);
        let back = apply_patch(PatchKind::JsonPatch, &added, rm.as_bytes(), None).unwrap();
        prop_assert_eq!(back.to_canonical_json(), original.to_canonical_json());
    }

    #[test]
    fn json_patch_copy_bombs_stay_bounded(n in 1usize..40, blob in 1usize..2048) {
        let original = doc(&format!(r#"{{"a":"{}","l":[]}}"#, "z".repeat(blob)));
        let mut ops = vec![r#"{"op":"copy","from":"/a","path":"/l/-"}"#];
        ops.extend(std::iter::repeat_n(
            r#"{"op":"copy","from":"/l","path":"/l/-"}"#,
            n,
        ));
        let patch = format!("[{}]", ops.join(","));
        let limits = PatchLimits { max_copy_bytes: 256 * 1024, ..PatchLimits::default() };
        match apply_patch_with_limits(PatchKind::JsonPatch, &original, patch.as_bytes(), None, &limits) {
            Ok(out) => prop_assert!(out.to_canonical_json().len() <= 2 * 256 * 1024 + 4 * blob + 64),
            Err(e) => prop_assert_eq!(e.kind(), PatchErrorKind::Invalid),
        }
    }

    #[test]
    fn merge_patch_never_panics(d in json(3), p in json(3)) {
        // `Ignore`: RFC 7386 as `jsonpatch.MergePatch` runs it (arrays replace).
        let ignore = PatchOptions { field_validation: FieldValidation::Ignore, ..PatchOptions::default() };
        let r = apply_patch_with_options(PatchKind::MergePatch, &doc(&text(&d)), text(&p).as_bytes(), None, &ignore);
        if matches!(p, J::Obj(_) | J::Arr(_)) && !matches!(d, J::Null) {
            prop_assert!(r.unwrap().warnings.is_empty());
        } else {
            let kind = r.err().map(|e| e.kind());
            prop_assert!(matches!(kind, Some(PatchErrorKind::BadRequest | PatchErrorKind::Unknown)), "{kind:?}");
        }
        // Default `Warn`: the strict pre-decode only admits objects (and null).
        let r = apply_patch(PatchKind::MergePatch, &doc(&text(&d)), text(&p).as_bytes(), None);
        if matches!(p, J::Obj(_)) && !matches!(d, J::Null) {
            r.unwrap();
        } else {
            let kind = r.err().map(|e| e.kind());
            prop_assert!(matches!(kind, Some(PatchErrorKind::BadRequest | PatchErrorKind::Unknown)), "{kind:?}");
        }
    }

    #[test]
    fn merge_patch_is_idempotent_and_deletes_nulls(d in json_no_arrays(), p in json_no_arrays()) {
        prop_assume!(matches!(p, J::Obj(_)) && matches!(d, J::Obj(_)));
        let pt = text(&p);
        let once = apply_patch(PatchKind::MergePatch, &doc(&text(&d)), pt.as_bytes(), None).unwrap();
        let twice = apply_patch(PatchKind::MergePatch, &once, pt.as_bytes(), None).unwrap();
        prop_assert_eq!(once.to_canonical_json(), twice.to_canonical_json());
        if let J::Obj(m) = &p {
            for (k, v) in m {
                if matches!(v, J::Null) {
                    prop_assert!(once.root_ref().field(k).is_none());
                }
            }
        }
    }

    #[test]
    fn smp_pod_never_panics_and_classifies(patch in smp_patch()) {
        let original = doc(POD);
        match apply_patch(PatchKind::StrategicMergePatch, &original, patch.as_bytes(), desc::<Pod>()) {
            Ok(out) => {
                // Every surviving merge-list item still carries its merge key.
                if let Some(c) = out.get_path("spec.containers") {
                    for item in c.array_iter() {
                        prop_assert!(item.field("name").and_then(ValueRef::as_str).is_some(), "{}", out.to_canonical_json());
                    }
                }
            }
            Err(e) => prop_assert!(matches!(e.kind(), PatchErrorKind::BadRequest | PatchErrorKind::Unknown | PatchErrorKind::Invalid), "{e}"),
        }
    }

    #[test]
    fn smp_arbitrary_patches_never_panic(p in json(4)) {
        for (orig, d) in [(POD, desc::<Pod>()), (DEPLOY, desc::<Deployment>()), (SERVICE, desc::<Service>())] {
            let r = apply_patch(PatchKind::StrategicMergePatch, &doc(orig), text(&p).as_bytes(), d);
            if let Err(e) = r {
                prop_assert!(matches!(e.kind(), PatchErrorKind::BadRequest | PatchErrorKind::Unknown | PatchErrorKind::Invalid), "{e}");
            }
        }
    }

    #[test]
    fn smp_on_string_maps_equals_rfc7386(labels in prop::collection::btree_map("[a-d]", prop::option::of("[a-z]{0,2}"), 0..4)) {
        let body: Vec<String> = labels.iter().map(|(k, v)| match v {
            Some(v) => format!(r#""{k}":"{v}""#),
            None => format!(r#""{k}":null"#),
        }).collect();
        let patch = format!(r#"{{"metadata":{{"labels":{{{}}},"annotations":{{{}}}}}}}"#, body.join(","), body.join(","));
        for (orig, d) in [(POD, desc::<Pod>()), (DEPLOY, desc::<Deployment>()), (SERVICE, desc::<Service>())] {
            let o = doc(orig);
            let s = apply_patch(PatchKind::StrategicMergePatch, &o, patch.as_bytes(), d).unwrap();
            let m = apply_patch(PatchKind::MergePatch, &o, patch.as_bytes(), None).unwrap();
            prop_assert_eq!(s.to_canonical_json(), m.to_canonical_json());
            let again = apply_patch(PatchKind::StrategicMergePatch, &s, patch.as_bytes(), d).unwrap();
            prop_assert_eq!(again.to_canonical_json(), s.to_canonical_json());
        }
    }

    #[test]
    fn smp_container_image_updates_preserve_siblings(name in prop::sample::select(vec!["c1", "c2", "c9"]), img in "[a-z]{1,4}") {
        let patch = format!(r#"{{"spec":{{"containers":[{{"name":"{name}","image":"{img}"}}]}}}}"#);
        let out = apply_patch(PatchKind::StrategicMergePatch, &doc(POD), patch.as_bytes(), desc::<Pod>()).unwrap();
        let containers = out.get_path("spec.containers").unwrap();
        let expected = if name == "c9" { 3 } else { 2 };
        prop_assert_eq!(containers.len(), expected);
        let hit = containers.array_iter().find(|c| c.field("name").and_then(ValueRef::as_str) == Some(name)).unwrap();
        prop_assert_eq!(hit.field("image").and_then(ValueRef::as_str), Some(img.as_str()));
        if name == "c1" {
            prop_assert_eq!(hit.field("env").map(ValueRef::len), Some(1));
        }
        let again = apply_patch(PatchKind::StrategicMergePatch, &out, patch.as_bytes(), desc::<Pod>()).unwrap();
        prop_assert_eq!(again.to_canonical_json(), out.to_canonical_json());
    }
}
