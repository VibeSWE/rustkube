//! `kubectl patch --type={json,merge,strategic}` / Helm 3 workflow suite for
//! the three `rk-ssa` engines against real generated descriptors (`Pod`,
//! `Deployment`, `Service`, `ConfigMap`), including exact 400 / 413 / 415 /
//! 422 / 500 `Status` classification.

// Fixture helpers outside `#[test]` fns unwrap / panic on malformed fixtures.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fmt::Write as _;

use rk_api_apps::apps_v1::Deployment;
use rk_api_core::core_v1::{ConfigMap, Pod, Service};
use rk_api_meta::schema::Message;
use rk_dyndoc::DynDoc;
use rk_ssa::{
    FieldValidation, GENERIC_422_MESSAGE, MessageDescriptor, PatchError, PatchErrorKind, PatchKind,
    PatchLimits, PatchOptions, Patched, apply_patch, apply_patch_with_limits,
    apply_patch_with_options,
};

fn doc(s: &str) -> DynDoc {
    DynDoc::parse_str(s).unwrap_or_else(|e| panic!("bad fixture {s}: {e}"))
}

fn canon(s: &str) -> String {
    doc(s).to_canonical_json()
}

fn desc<M: Message>() -> Option<MessageDescriptor> {
    Some(MessageDescriptor::builtin::<M>().expect("builtin descriptor"))
}

fn run(
    kind: PatchKind,
    d: Option<MessageDescriptor>,
    orig: &str,
    patch: &str,
) -> Result<String, PatchError> {
    let original = doc(orig);
    let before = original.to_canonical_json();
    let out = apply_patch(kind, &original, patch.as_bytes(), d);
    // Atomicity: the input is never mutated, whatever the outcome.
    assert_eq!(original.to_canonical_json(), before);
    out.map(|d| d.to_canonical_json())
}

fn jp(orig: &str, patch: &str) -> Result<String, PatchError> {
    run(PatchKind::JsonPatch, None, orig, patch)
}

fn mp(orig: &str, patch: &str) -> Result<String, PatchError> {
    run(PatchKind::MergePatch, None, orig, patch)
}

fn smp<M: Message>(orig: &str, patch: &str) -> Result<String, PatchError> {
    run(PatchKind::StrategicMergePatch, desc::<M>(), orig, patch)
}

/// `apply_patch_with_options` under field validation `fv` (atomicity checked).
fn with_fv(
    kind: PatchKind,
    d: Option<MessageDescriptor>,
    fv: FieldValidation,
    orig: &str,
    patch: &str,
) -> Result<Patched, PatchError> {
    let original = doc(orig);
    let before = original.to_canonical_json();
    let opts = PatchOptions {
        field_validation: fv,
        ..PatchOptions::default()
    };
    let out = apply_patch_with_options(kind, &original, patch.as_bytes(), d, &opts);
    assert_eq!(original.to_canonical_json(), before);
    out
}

fn limited(
    kind: PatchKind,
    d: Option<MessageDescriptor>,
    limits: &PatchLimits,
    orig: &str,
    patch: &str,
) -> Result<String, PatchError> {
    apply_patch_with_limits(kind, &doc(orig), patch.as_bytes(), d, limits)
        .map(|d| d.to_canonical_json())
}

#[track_caller]
fn ok(r: Result<String, PatchError>, want: &str) {
    match r {
        Ok(got) => assert_eq!(got, canon(want)),
        Err(e) => panic!("unexpected error {e}"),
    }
}

#[track_caller]
fn err(r: Result<String, PatchError>, kind: PatchErrorKind) -> PatchError {
    match r {
        Ok(got) => panic!("expected {kind:?}, got Ok({got})"),
        Err(e) => {
            assert_eq!(e.kind(), kind, "{e}");
            e
        }
    }
}

// ---------------------------------------------------------------------------
// JSON Patch (RFC 6902 as `gopkg.in/evanphx/json-patch.v4` v4.13.0 applies it)
// ---------------------------------------------------------------------------

const DEPLOY: &str = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","labels":{"app":"web"}},"spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"app","image":"nginx:1.0"},{"name":"sidecar","image":"envoy:1"}]}}}}"#;

#[test]
fn json_patch_kubectl_ops() {
    ok(
        jp(
            DEPLOY,
            r#"[{"op":"replace","path":"/spec/replicas","value":3}]"#,
        ),
        &DEPLOY.replace(r#""replicas":1"#, r#""replicas":3"#),
    );
    let out = jp(
        DEPLOY,
        r#"[{"op":"add","path":"/metadata/labels/app.kubernetes.io~1name","value":"web"},
            {"op":"add","path":"/spec/template/spec/containers/-","value":{"name":"log","image":"busybox"}},
            {"op":"remove","path":"/spec/template/spec/containers/1"},
            {"op":"test","path":"/spec/template/spec/containers/1/name","value":"log"},
            {"op":"copy","from":"/metadata/labels/app","path":"/metadata/annotations"},
            {"op":"move","from":"/metadata/annotations","path":"/metadata/labels/moved"}]"#,
    )
    .unwrap();
    assert_eq!(
        out,
        canon(
            r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","labels":{"app":"web","app.kubernetes.io/name":"web","moved":"web"}},"spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"app","image":"nginx:1.0"},{"name":"log","image":"busybox"}]}}}}"#
        )
    );
}

#[test]
fn json_patch_v4_escapes_and_indexes() {
    let d = r#"{"a/b":1,"m~n":2,"~1":3,"arr":[0,1,2]}"#;
    ok(jp(d, r#"[{"op":"test","path":"/a~1b","value":1}]"#), d);
    ok(jp(d, r#"[{"op":"test","path":"/~01","value":3}]"#), d);
    ok(
        jp(d, r#"[{"op":"replace","path":"/m~0n","value":9}]"#),
        r#"{"a/b":1,"m~n":9,"~1":3,"arr":[0,1,2]}"#,
    );
    ok(
        jp(
            d,
            r#"[{"op":"add","path":"/arr/3","value":3},{"op":"add","path":"/arr/0","value":-1}]"#,
        ),
        r#"{"a/b":1,"m~n":2,"~1":3,"arr":[-1,0,1,2,3]}"#,
    );
    // `strconv.Atoi` indexes (signs, leading zeros) and negative indexes
    // counted from the end; `replace` of an absent member adds it.
    for (good, want) in [
        (
            r#"[{"op":"replace","path":"/arr/01","value":9}]"#,
            r#"{"a/b":1,"m~n":2,"~1":3,"arr":[0,9,2]}"#,
        ),
        (
            r#"[{"op":"replace","path":"/arr/-1","value":9}]"#,
            r#"{"a/b":1,"m~n":2,"~1":3,"arr":[0,1,9]}"#,
        ),
        (
            r#"[{"op":"add","path":"/arr/-1","value":9}]"#,
            r#"{"a/b":1,"m~n":2,"~1":3,"arr":[0,1,2,9]}"#,
        ),
        (
            r#"[{"op":"add","path":"/arr/-4","value":9}]"#,
            r#"{"a/b":1,"m~n":2,"~1":3,"arr":[9,0,1,2]}"#,
        ),
        (
            r#"[{"op":"remove","path":"/arr/+0"}]"#,
            r#"{"a/b":1,"m~n":2,"~1":3,"arr":[1,2]}"#,
        ),
        (
            r#"[{"op":"remove","path":"/arr/-0"}]"#,
            r#"{"a/b":1,"m~n":2,"~1":3,"arr":[1,2]}"#,
        ),
        (
            r#"[{"op":"replace","path":"/nope","value":0}]"#,
            r#"{"a/b":1,"m~n":2,"~1":3,"arr":[0,1,2],"nope":0}"#,
        ),
        // `findObject` drops the first segment whatever it holds.
        (
            r#"[{"op":"replace","path":"x/m~0n","value":9}]"#,
            r#"{"a/b":1,"m~n":9,"~1":3,"arr":[0,1,2]}"#,
        ),
    ] {
        ok(jp(d, good), want);
    }
    for bad in [
        r#"[{"op":"add","path":"/arr/4","value":0}]"#,
        r#"[{"op":"add","path":"/arr/-5","value":0}]"#,
        r#"[{"op":"remove","path":"/arr/-"}]"#,
        r#"[{"op":"replace","path":"/arr/-4","value":0}]"#,
        r#"[{"op":"replace","path":"/arr/-","value":0}]"#,
        r#"[{"op":"remove","path":"/arr/3"}]"#,
        r#"[{"op":"remove","path":"/arr/1.0"}]"#,
        r#"[{"op":"remove","path":"/arr/+"}]"#,
        r#"[{"op":"remove","path":"/arr/ 1"}]"#,
        r#"[{"op":"remove","path":"/arr/99999999999999999999"}]"#,
        r#"[{"op":"add","path":"/missing/x","value":0}]"#,
        r#"[{"op":"add","path":"a","value":0}]"#,
    ] {
        err(jp(d, bad), PatchErrorKind::Invalid);
    }
}

#[test]
fn json_patch_whole_document_and_move_rules() {
    // Matching `evanphx/json-patch.v4`: `replace` with `path: ""` accepts
    // object/array values and rejects scalars; `add`, `remove`, `move`, and
    // `copy` reject empty root pointers `""` with 422 Invalid.
    ok(
        jp(
            r#"{"a":1}"#,
            r#"[{"op":"replace","path":"","value":[1,2]}]"#,
        ),
        "[1,2]",
    );
    err(
        jp(r#"{"a":1}"#, r#"[{"op":"replace","path":"","value":1}]"#),
        PatchErrorKind::Invalid,
    );
    err(
        jp(r#"{"a":1}"#, r#"[{"op":"add","path":"","value":{"b":2}}]"#),
        PatchErrorKind::Invalid,
    );
    err(
        jp(r#"{"a":1}"#, r#"[{"op":"move","from":"","path":"/b"}]"#),
        PatchErrorKind::Invalid,
    );
    err(
        jp(r#"{"a":1}"#, r#"[{"op":"move","from":"/a","path":""}]"#),
        PatchErrorKind::Invalid,
    );
    err(
        jp(r#"{"a":1}"#, r#"[{"op":"move","from":"","path":""}]"#),
        PatchErrorKind::Invalid,
    );
    err(
        jp(r#"{"a":1}"#, r#"[{"op":"copy","from":"","path":"/b"}]"#),
        PatchErrorKind::Invalid,
    );
    err(
        jp(r#"{"a":1}"#, r#"[{"op":"copy","from":"/a","path":""}]"#),
        PatchErrorKind::Invalid,
    );
    ok(
        jp(
            r#"{"a":{"b":1}}"#,
            r#"[{"op":"move","from":"/a","path":"/a"}]"#,
        ),
        r#"{"a":{"b":1}}"#,
    );
    ok(
        jp(
            r#"{"a":{"b":1},"c":[]}"#,
            r#"[{"op":"move","from":"/a/b","path":"/c/0"}]"#,
        ),
        r#"{"a":{},"c":[1]}"#,
    );
    // v4 removes "from" first, so a move into its own child has no
    // destination left.
    err(
        jp(
            r#"{"a":{"b":1}}"#,
            r#"[{"op":"move","from":"/a","path":"/a/b/c"}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    err(
        jp(r#"{"a":1}"#, r#"[{"op":"remove","path":""}]"#),
        PatchErrorKind::Invalid,
    );
}

#[test]
fn json_patch_test_failure_is_generic_422_and_atomic() {
    let d = r#"{"spec":{"replicas":1}}"#;
    let e = err(
        jp(
            d,
            r#"[{"op":"replace","path":"/spec/replicas","value":5},{"op":"test","path":"/spec/replicas","value":1}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    let s = e.to_status();
    assert_eq!(
        (s.code, s.reason.as_str(), s.message.as_str()),
        (422, "Invalid", GENERIC_422_MESSAGE)
    );
    assert_eq!(s.status, "Failure");
    assert!(s.details.is_some());
    // v4 compares the stored `1` with the literal `1.0` byte-wise: unequal.
    err(
        jp(d, r#"[{"op":"test","path":"/spec/replicas","value":1.0}]"#),
        PatchErrorKind::Invalid,
    );
    err(
        jp(d, r#"[{"op":"test","path":"/spec/replicas","value":1.5}]"#),
        PatchErrorKind::Invalid,
    );
    // v4 quirk: an absent member tests equal to null.
    ok(
        jp(d, r#"[{"op":"test","path":"/spec/absent","value":null}]"#),
        d,
    );
    ok(
        jp(
            d,
            r#"[{"op":"test","path":"","value":{"spec":{"replicas":1}}}]"#,
        ),
        d,
    );
}

#[test]
fn json_patch_decode_errors_are_400_and_apply_errors_422() {
    let d = r#"{"a":1}"#;
    for (bad, kind) in [
        ("[{\"op\":", PatchErrorKind::BadRequest),
        (
            r#"{"op":"add","path":"/b","value":1}"#,
            PatchErrorKind::BadRequest,
        ),
        (r#"[1]"#, PatchErrorKind::BadRequest),
        (r#"["add"]"#, PatchErrorKind::BadRequest),
        (r#"[{"path":"/a"}]"#, PatchErrorKind::Invalid),
        (
            r#"[{"op":"frobnicate","path":"/a"}]"#,
            PatchErrorKind::Invalid,
        ),
        (r#"[{"op":"add","value":1}]"#, PatchErrorKind::Invalid),
        (r#"[{"op":"copy","path":"/b"}]"#, PatchErrorKind::Invalid),
        (r#"[null]"#, PatchErrorKind::Invalid),
    ] {
        let e = err(jp(d, bad), kind);
        assert_eq!(e.to_status().code, i32::from(kind.code()));
    }
    let e = err(jp(d, "[{\"op\":"), PatchErrorKind::BadRequest);
    assert_eq!(e.to_status().reason, "BadRequest");
    ok(jp(d, "null"), d);
    ok(jp(d, "[]"), d);
    // v4: a missing `value` is a nil node that encodes as `null`.
    ok(
        jp(d, r#"[{"op":"add","path":"/b"}]"#),
        r#"{"a":1,"b":null}"#,
    );
    ok(jp(d, r#"[{"op":"replace","path":"/a"}]"#), r#"{"a":null}"#);
}

#[test]
fn json_patch_copy_bomb_is_bounded() {
    let blob = "x".repeat(1024);
    let d = format!(r#"{{"a":"{blob}","l":[]}}"#);
    // Each copy doubles `/l` (2^32 KiB if unbounded), using valid non-empty
    // pointers matching `evanphx/json-patch.v4`.
    let mut ops = vec![r#"{"op":"copy","from":"/a","path":"/l/-"}"#];
    ops.extend(std::iter::repeat_n(
        r#"{"op":"copy","from":"/l","path":"/l/-"}"#,
        32,
    ));
    let patch = format!("[{}]", ops.join(","));
    let start = std::time::Instant::now();
    let e = err(jp(&d, &patch), PatchErrorKind::Invalid);
    assert!(
        e.detail().contains("accumulated size increase of copy"),
        "{e}"
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    // A handful of copies under the limit succeed.
    let few = r#"[{"op":"copy","from":"/a","path":"/b"},{"op":"copy","from":"/b","path":"/c"}]"#;
    let out = jp(&d, few).unwrap();
    assert_eq!(out.matches(&blob).count(), 3);
}

#[test]
fn json_patch_max_ops_and_depth_limits() {
    let ops: Vec<&str> = (0..10_001)
        .map(|_| r#"{"op":"test","path":"","value":{}}"#)
        .collect();
    let patch = format!("[{}]", ops.join(","));
    let e = err(jp("{}", &patch), PatchErrorKind::RequestEntityTooLarge);
    let s = e.to_status();
    assert_eq!((s.code, s.reason.as_str()), (413, "RequestEntityTooLarge"));
    assert_eq!(
        s.message,
        "Request entity too large: The allowed maximum operations in a JSON patch is 10000, got 10001"
    );

    // Nesting by repeated moves is bounded by `max_depth`.
    let limits = PatchLimits {
        max_depth: 8,
        ..PatchLimits::default()
    };
    let deep: Vec<String> = (0..16)
        .map(|_| r#"{"op":"add","path":"/w","value":{}},{"op":"move","from":"/v","path":"/w/v"},{"op":"move","from":"/w","path":"/v"}"#.to_owned())
        .collect();
    let patch = format!("[{}]", deep.join(","));
    let r = apply_patch_with_limits(
        PatchKind::JsonPatch,
        &doc(r#"{"v":{}}"#),
        patch.as_bytes(),
        None,
        &limits,
    );
    assert_eq!(r.map(|_| ()).unwrap_err().kind(), PatchErrorKind::Invalid);
}

// ---------------------------------------------------------------------------
// JSON Merge Patch (RFC 7386)
// ---------------------------------------------------------------------------

#[test]
fn merge_patch_rfc7386_appendix_a() {
    for (orig, patch, want) in [
        (r#"{"a":"b"}"#, r#"{"a":"c"}"#, r#"{"a":"c"}"#),
        (r#"{"a":"b"}"#, r#"{"b":"c"}"#, r#"{"a":"b","b":"c"}"#),
        (r#"{"a":"b"}"#, r#"{"a":null}"#, r#"{}"#),
        (r#"{"a":"b","b":"c"}"#, r#"{"a":null}"#, r#"{"b":"c"}"#),
        (r#"{"a":["b"]}"#, r#"{"a":"c"}"#, r#"{"a":"c"}"#),
        (r#"{"a":"c"}"#, r#"{"a":["b"]}"#, r#"{"a":["b"]}"#),
        (
            r#"{"a":{"b":"c"}}"#,
            r#"{"a":{"b":"d","c":null}}"#,
            r#"{"a":{"b":"d"}}"#,
        ),
        (r#"{"a":[{"b":"c"}]}"#, r#"{"a":[1]}"#, r#"{"a":[1]}"#),
        (r#"["a","b"]"#, r#"["c","d"]"#, r#"["c","d"]"#),
        (r#"{"a":"b"}"#, r#"["c"]"#, r#"["c"]"#),
        (r#"{"e":null}"#, r#"{"a":1}"#, r#"{"e":null,"a":1}"#),
        (r#"[1,2]"#, r#"{"a":"b","c":null}"#, r#"{"a":"b"}"#),
        (
            r#"{}"#,
            r#"{"a":{"bb":{"ccc":null}}}"#,
            r#"{"a":{"bb":{}}}"#,
        ),
    ] {
        // `fieldValidation=Ignore` runs plain `jsonpatch.MergePatch`.
        let got = with_fv(
            PatchKind::MergePatch,
            None,
            FieldValidation::Ignore,
            orig,
            patch,
        )
        .map(|p| p.doc.to_canonical_json());
        ok(got, want);
        // The apiserver default (`Warn`) pre-decodes into a map: top-level
        // array patches are 400, everything else is unchanged.
        if patch.starts_with('[') {
            let e = err(mp(orig, patch), PatchErrorKind::BadRequest);
            assert_eq!(
                e.detail(),
                "error decoding patch: json: cannot unmarshal array into Go value of type map[string]interface {}"
            );
        } else {
            ok(mp(orig, patch), want);
        }
    }
    // evanphx v4 (what kube-apiserver runs) rejects null and scalar patches.
    for bad in ["null", r#""bar""#, "1", "{", "tru"] {
        let r = with_fv(
            PatchKind::MergePatch,
            None,
            FieldValidation::Ignore,
            r#"{"a":"foo"}"#,
            bad,
        )
        .map(|p| p.doc.to_canonical_json());
        let e = err(r, PatchErrorKind::BadRequest);
        assert_eq!(e.to_status().message, "Invalid JSON Patch");
        let e = err(mp(r#"{"a":"foo"}"#, bad), PatchErrorKind::BadRequest);
        if bad == "null" {
            assert_eq!(e.to_status().message, "Invalid JSON Patch");
        } else {
            assert!(e.detail().starts_with("error decoding patch: "), "{e}");
        }
    }
}

#[test]
fn merge_patch_kubectl_labels_and_lists() {
    ok(
        mp(
            DEPLOY,
            r#"{"metadata":{"labels":{"app":null,"tier":"fe"},"annotations":{"a":"1"}},"spec":{"replicas":4}}"#,
        ),
        &DEPLOY
            .replace(
                r#""labels":{"app":"web"}"#,
                r#""labels":{"tier":"fe"},"annotations":{"a":"1"}"#,
            )
            .replace(r#""replicas":1"#, r#""replicas":4"#),
    );
    // Lists are replaced wholesale (no merge keys in RFC 7386); replacing a
    // non-object prunes nulls inside the new value (evanphx `merge`).
    let out = mp(
        DEPLOY,
        r#"{"spec":{"template":{"spec":{"containers":[{"name":"only","image":"x","x":null}]}}}}"#,
    )
    .unwrap();
    assert!(
        out.contains(r#""containers":[{"image":"x","name":"only"}]"#),
        "{out}"
    );
    // ... but an object replaced by an array keeps the array verbatim.
    ok(
        mp(r#"{"a":{"b":1}}"#, r#"{"a":[{"x":null}]}"#),
        r#"{"a":[{"x":null}]}"#,
    );
}

// ---------------------------------------------------------------------------
// Strategic merge patch
// ---------------------------------------------------------------------------

const POD: &str = r#"{"apiVersion":"v1","kind":"Pod",
 "metadata":{"name":"web","labels":{"app":"web","tier":"fe"},"finalizers":["a","b","c"]},
 "spec":{"containers":[
   {"name":"app","image":"nginx:1.0","args":["-v"],
    "env":[{"name":"A","value":"1"},{"name":"B","value":"2"}],
    "ports":[{"containerPort":80,"protocol":"TCP"}],
    "volumeMounts":[{"name":"data","mountPath":"/data"}]},
   {"name":"sidecar","image":"envoy:1"}],
  "volumes":[{"name":"data","emptyDir":{}},{"name":"cfg","configMap":{"name":"cm"}}],
  "nodeSelector":{"disk":"ssd"}},
 "status":{"conditions":[{"type":"Ready","status":"False"},{"type":"PodScheduled","status":"True"}]}}"#;

fn pod_with(spec_containers: &str) -> String {
    let d = doc(POD);
    let base = d.to_canonical_json();
    let containers = d.get_path("spec.containers").unwrap();
    let mut old = Vec::new();
    d.encode_node_canonical(containers.node_id(), &mut old);
    base.replace(std::str::from_utf8(&old).unwrap(), &canon(spec_containers))
}

#[test]
fn smp_updates_container_image_by_name() {
    let out = smp::<Pod>(
        POD,
        r#"{"spec":{"containers":[{"name":"app","image":"nginx:2.0"}]}}"#,
    );
    ok(
        out,
        &pod_with(
            r#"[{"name":"app","image":"nginx:2.0","args":["-v"],"env":[{"name":"A","value":"1"},{"name":"B","value":"2"}],"ports":[{"containerPort":80,"protocol":"TCP"}],"volumeMounts":[{"name":"data","mountPath":"/data"}]},{"name":"sidecar","image":"envoy:1"}]"#,
        ),
    );
}

#[test]
fn smp_deletes_and_replaces_containers() {
    ok(
        smp::<Pod>(
            POD,
            r#"{"spec":{"containers":[{"name":"sidecar","$patch":"delete"}]}}"#,
        ),
        &pod_with(
            r#"[{"name":"app","image":"nginx:1.0","args":["-v"],"env":[{"name":"A","value":"1"},{"name":"B","value":"2"}],"ports":[{"containerPort":80,"protocol":"TCP"}],"volumeMounts":[{"name":"data","mountPath":"/data"}]}]"#,
        ),
    );
    ok(
        smp::<Pod>(
            POD,
            r#"{"spec":{"containers":[{"$patch":"replace"},{"name":"only","image":"busybox"}]}}"#,
        ),
        &pod_with(r#"[{"name":"only","image":"busybox"}]"#),
    );
    // `null` deletes the whole list.
    let out = smp::<Pod>(POD, r#"{"spec":{"containers":null}}"#).unwrap();
    assert!(!out.contains("containers"), "{out}");
}

#[test]
fn smp_merges_env_ports_volumes_and_conditions() {
    let out = smp::<Pod>(
        POD,
        r#"{"spec":{"containers":[{"name":"app",
            "env":[{"name":"B","value":"20"},{"name":"C","value":"3"}],
            "ports":[{"containerPort":443}],
            "volumeMounts":[{"mountPath":"/data","readOnly":true}]}]}}"#,
    )
    .unwrap();
    let d = doc(&out);
    let app = d.get_path("spec.containers[0]").unwrap();
    let env = app.field("env").unwrap();
    let names: Vec<_> = env
        .array_iter()
        .map(|e| e.field("name").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(names, ["A", "B", "C"]);
    assert_eq!(
        env.index(1).unwrap().field("value").unwrap().as_str(),
        Some("20")
    );
    // New merge-list items are placed before live-only items (upstream mergeSortedSlice).
    let ports: Vec<_> = app
        .field("ports")
        .unwrap()
        .array_iter()
        .map(|p| p.field("containerPort").unwrap().as_i64().unwrap())
        .collect();
    assert_eq!(ports, [443, 80]);
    assert_eq!(
        d.get_path("spec.containers[0].volumeMounts[0].readOnly")
            .unwrap()
            .as_bool(),
        Some(true)
    );
    assert_eq!(
        d.get_path("spec.containers[0].volumeMounts[0].name")
            .unwrap()
            .as_str(),
        Some("data")
    );
    assert_eq!(
        d.get_path("spec.containers[1].name").unwrap().as_str(),
        Some("sidecar")
    );

    let out = smp::<Pod>(
        POD,
        r#"{"spec":{"volumes":[{"name":"cfg","configMap":{"name":"cm2"}},{"name":"data","$retainKeys":["name","hostPath"],"hostPath":{"path":"/srv"}}]},
            "status":{"conditions":[{"type":"Ready","status":"True"}]}}"#,
    )
    .unwrap();
    let d = doc(&out);
    assert_eq!(
        d.get_path("spec.volumes").map(|v| {
            let mut b = Vec::new();
            d.encode_node_canonical(v.node_id(), &mut b);
            String::from_utf8(b).unwrap()
        }),
        Some(canon(
            r#"[{"name":"cfg","configMap":{"name":"cm2"}},{"name":"data","hostPath":{"path":"/srv"}}]"#
        )),
    );
    assert_eq!(
        d.get_path("status.conditions[0].status").unwrap().as_str(),
        Some("True")
    );
    assert_eq!(
        d.get_path("status.conditions[1].type").unwrap().as_str(),
        Some("PodScheduled")
    );
}

#[test]
fn smp_primitive_list_directives_and_set_element_order() {
    let fin = |out: &str| -> Vec<String> {
        doc(out)
            .get_path("metadata.finalizers")
            .map_or_else(Vec::new, |f| {
                f.array_iter()
                    .map(|s| s.as_str().unwrap().to_owned())
                    .collect()
            })
    };
    let out = smp::<Pod>(
        POD,
        r#"{"metadata":{"$deleteFromPrimitiveList/finalizers":["b","zz"]}}"#,
    )
    .unwrap();
    assert_eq!(fin(&out), ["a", "c"]);
    let out = smp::<Pod>(POD, r#"{"metadata":{"finalizers":["d","a"]}}"#).unwrap();
    assert_eq!(fin(&out), ["d", "a", "b", "c"]);
    let out = smp::<Pod>(
        POD,
        r#"{"metadata":{"$setElementOrder/finalizers":["c","b","a"],"finalizers":["b"]}}"#,
    )
    .unwrap();
    assert_eq!(fin(&out), ["c", "b", "a"]);

    let out = smp::<Pod>(
        POD,
        r#"{"spec":{"$setElementOrder/containers":[{"name":"sidecar"},{"name":"app"}],"containers":[{"name":"app","image":"nginx:3"}]}}"#,
    )
    .unwrap();
    let d = doc(&out);
    assert_eq!(
        d.get_path("spec.containers[0].name").unwrap().as_str(),
        Some("sidecar")
    );
    assert_eq!(
        d.get_path("spec.containers[1].image").unwrap().as_str(),
        Some("nginx:3")
    );
    assert_eq!(
        d.get_path("spec.containers[1].args[0]").unwrap().as_str(),
        Some("-v")
    );
    assert!(!out.contains("$setElementOrder"));
}

#[test]
fn smp_map_fields_and_directives() {
    let labels = |out: &str| {
        let d = doc(out);
        let l = d.get_path("metadata.labels").unwrap();
        let mut b = Vec::new();
        d.encode_node_canonical(l.node_id(), &mut b);
        String::from_utf8(b).unwrap()
    };
    let out = smp::<Pod>(POD, r#"{"metadata":{"labels":{"tier":null,"new":"x"}}}"#).unwrap();
    assert_eq!(labels(&out), canon(r#"{"app":"web","new":"x"}"#));
    let out = smp::<Pod>(
        POD,
        r#"{"metadata":{"labels":{"$patch":"replace","only":"1"}}}"#,
    )
    .unwrap();
    assert_eq!(labels(&out), canon(r#"{"only":"1"}"#));
    let out = smp::<Pod>(POD, r#"{"metadata":{"labels":{"$patch":"delete"}}}"#).unwrap();
    assert_eq!(labels(&out), "{}");
    let out = smp::<Pod>(
        POD,
        r#"{"metadata":{"$retainKeys":["name","labels"],"labels":{"x":"y"}}}"#,
    )
    .unwrap();
    assert!(!out.contains("finalizers"), "{out}");
    assert_eq!(labels(&out), canon(r#"{"app":"web","tier":"fe","x":"y"}"#));
    // nodeSelector has no patchStrategy: SMP merges it.
    let out = smp::<Pod>(POD, r#"{"spec":{"nodeSelector":{"zone":"a"}}}"#).unwrap();
    assert!(
        out.contains(r#""nodeSelector":{"disk":"ssd","zone":"a"}"#),
        "{out}"
    );
    // Atomic lists are replaced verbatim; new fields drop explicit nulls.
    let out = smp::<Pod>(
        POD,
        r#"{"spec":{"containers":[{"name":"app","args":["-q"]}],"hostname":"h","subdomain":null}}"#,
    )
    .unwrap();
    let d = doc(&out);
    assert_eq!(d.get_path("spec.containers[0].args").unwrap().len(), 1);
    assert_eq!(d.get_path("spec.hostname").unwrap().as_str(), Some("h"));
}

#[test]
fn smp_deployment_service_configmap() {
    let dep = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},
        "spec":{"replicas":1,"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1}},
        "template":{"spec":{"containers":[{"name":"app","image":"nginx:1"},{"name":"side","image":"s:1"}]}}},
        "status":{"conditions":[{"type":"Available","status":"True"}]}}"#;
    let out = smp::<Deployment>(
        dep,
        r#"{"spec":{"replicas":3,"strategy":{"$retainKeys":["type"],"type":"Recreate"},
            "template":{"spec":{"containers":[{"name":"app","image":"nginx:2"}]}}},
            "status":{"conditions":[{"type":"Progressing","status":"True"}]}}"#,
    )
    .unwrap();
    let d = doc(&out);
    assert_eq!(d.get_path("spec.replicas").unwrap().as_i64(), Some(3));
    assert!(d.get_path("spec.strategy.rollingUpdate").is_none());
    assert_eq!(
        d.get_path("spec.strategy.type").unwrap().as_str(),
        Some("Recreate")
    );
    assert_eq!(
        d.get_path("spec.template.spec.containers[0].image")
            .unwrap()
            .as_str(),
        Some("nginx:2")
    );
    assert_eq!(
        d.get_path("spec.template.spec.containers[1].name")
            .unwrap()
            .as_str(),
        Some("side")
    );
    assert_eq!(d.get_path("status.conditions").unwrap().len(), 2);

    let svc = r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{"selector":{"app":"web"},"ports":[{"port":80,"targetPort":8080}]}}"#;
    let out = smp::<Service>(svc, r#"{"spec":{"ports":[{"port":80,"targetPort":9090},{"port":443,"targetPort":8443}],"selector":{"tier":"fe"}}}"#).unwrap();
    let d = doc(&out);
    assert_eq!(d.get_path("spec.ports").unwrap().len(), 2);
    assert_eq!(
        d.get_path("spec.ports[0].targetPort").unwrap().as_i64(),
        Some(9090)
    );
    assert_eq!(
        d.get_path("spec.selector.app").unwrap().as_str(),
        Some("web")
    );

    let cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"a":"1","b":"2"}}"#;
    ok(
        smp::<ConfigMap>(cm, r#"{"data":{"a":null,"c":"3"}}"#),
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"b":"2","c":"3"}}"#,
    );
}

#[test]
fn smp_error_classification() {
    let e = err(
        smp::<Pod>(POD, r#"{"spec":{"containers":[{"image":"x"}]}}"#),
        PatchErrorKind::Unknown,
    );
    assert_eq!(
        e.detail(),
        "map: map[image:x] does not contain declared merge key: name"
    );
    let s = e.to_status();
    assert_eq!(
        (s.code, s.reason.as_str(), s.message.as_str()),
        (500, "", e.detail())
    );

    let e = err(
        smp::<Pod>(POD, r#"{"metadata":{"labels":{"$patch":"bogus"}}}"#),
        PatchErrorKind::Unknown,
    );
    assert_eq!(
        e.detail(),
        "unknown patch type: bogus in map: map[$patch:bogus]"
    );
    err(
        smp::<Pod>(POD, r#"{"spec":{"containers":[{"$patch":"merge"}]}}"#),
        PatchErrorKind::Unknown,
    );
    err(
        smp::<Pod>(POD, r#"{"spec":{"containers":[{"$patch":"delete"}]}}"#),
        PatchErrorKind::Unknown,
    );

    for bad in [
        r#"{"metadata":{"$retainKeys":"name"}}"#,
        r#"{"metadata":{"$retainKeys":["name"],"labels":{"a":"b"}}}"#,
        r#"{"metadata":{"$deleteFromPrimitiveList":["a"]}}"#,
        r#"{"metadata":{"$deleteFromPrimitiveListX/finalizers":["a"]}}"#,
        r#"{"spec":{"$setElementOrderX/containers":[]}}"#,
        r#"[{"op":"add"}]"#,
        r#"{"spec":"#,
    ] {
        let e = err(smp::<Pod>(POD, bad), PatchErrorKind::BadRequest);
        assert_eq!(e.to_status().code, 400);
    }

    let with_empty = POD.replace(r#""finalizers":["a","b","c"]"#, r#""finalizers":[]"#);
    let e = err(
        smp::<Pod>(&with_empty, r#"{"metadata":{"finalizers":[["x"]]}}"#),
        PatchErrorKind::Invalid,
    );
    assert_eq!(e.detail(), "lists of lists are not supported");
    err(
        smp::<Pod>(POD, r#"{"metadata":{"finalizers":[1]}}"#),
        PatchErrorKind::Unknown,
    );
    ok(smp::<Pod>(POD, "null"), POD);
}

#[test]
fn smp_without_descriptor_is_415() {
    let e = apply_patch(
        PatchKind::StrategicMergePatch,
        &doc(r#"{"spec":{}}"#),
        b"{}",
        None,
    )
    .unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::UnsupportedMediaType);
    let s = e.to_status();
    assert_eq!((s.code, s.reason.as_str()), (415, "UnsupportedMediaType"));
    assert_eq!(
        s.message,
        "the body of the request was in an unknown format - accepted media types include: application/json-patch+json, application/merge-patch+json, application/apply-patch+yaml"
    );
    assert!(MessageDescriptor::for_kind("example.com/v1", "Widget").is_none());
    let d = MessageDescriptor::for_kind("apps/v1", "Deployment").unwrap();
    assert_eq!((d.name(), d.msg()), ("Deployment", Deployment::MSG));
    assert_eq!(
        MessageDescriptor::for_kind("v1", "Pod").unwrap().msg(),
        Pod::MSG
    );
}

#[test]
fn smp_is_idempotent_for_kubectl_style_patches() {
    for patch in [
        r#"{"metadata":{"labels":{"tier":null,"new":"x"}}}"#,
        r#"{"spec":{"containers":[{"name":"app","image":"nginx:2.0","env":[{"name":"C","value":"3"}]}]}}"#,
        r#"{"spec":{"$setElementOrder/containers":[{"name":"sidecar"},{"name":"app"}],"containers":[{"name":"app","image":"x"}]}}"#,
        r#"{"metadata":{"$deleteFromPrimitiveList/finalizers":["b"]}}"#,
    ] {
        let once = smp::<Pod>(POD, patch).unwrap();
        let twice = smp::<Pod>(&once, patch).unwrap();
        assert_eq!(once, twice, "{patch}");
    }
}

#[test]
fn patch_kind_and_error_contracts() {
    assert_eq!(
        PatchKind::from_content_type("application/merge-patch+json; charset=utf-8"),
        Some(PatchKind::MergePatch)
    );
    assert_eq!(
        PatchKind::from_content_type("Application/JSON-Patch+JSON"),
        Some(PatchKind::JsonPatch)
    );
    assert_eq!(
        PatchKind::from_content_type("application/strategic-merge-patch+json"),
        Some(PatchKind::StrategicMergePatch)
    );
    assert_eq!(
        PatchKind::from_content_type("application/apply-patch+yaml"),
        None
    );
    assert!(std::mem::size_of::<PatchError>() <= 24);
    for (k, code) in [
        (PatchErrorKind::BadRequest, 400),
        (PatchErrorKind::Conflict, 409),
        (PatchErrorKind::RequestEntityTooLarge, 413),
        (PatchErrorKind::UnsupportedMediaType, 415),
        (PatchErrorKind::Invalid, 422),
        (PatchErrorKind::Unknown, 500),
    ] {
        assert_eq!(k.code(), code);
    }
}

// ---------------------------------------------------------------------------
// Conformance / security regressions (rk-ssa review round 2)
// ---------------------------------------------------------------------------

#[test]
fn json_patch_test_null_only_passes_for_missing_object_members() {
    let d = r#"{"obj":{"n":null},"arr":[null,1]}"#;
    // Missing object member and present `null` member / element: pass, with
    // `value: null` and without `value` alike (both are nil in v4).
    for good in ["/obj/absent", "/obj/n", "/arr/0", "/arr/-2", "/absent"] {
        let p = format!(r#"[{{"op":"test","path":"{good}","value":null}}]"#);
        ok(jp(d, &p), d);
        let p = format!(r#"[{{"op":"test","path":"{good}"}}]"#);
        ok(jp(d, &p), d);
    }
    // A present non-null target fails against `null` or a missing `value`.
    for bad in [
        r#"[{"op":"test","path":"/arr/1","value":null}]"#,
        r#"[{"op":"test","path":"/arr/-1"}]"#,
        r#"[{"op":"test","path":"/obj"}]"#,
        r#"[{"op":"test","path":"/obj/absent","value":0}]"#,
    ] {
        err(jp(d, bad), PatchErrorKind::Invalid);
    }
    // Invalid array indices propagate `partialArray.get` errors first.
    for bad in ["/arr/99", "/arr/2", "/arr/-", "/arr/-3", "/arr/x", "/arr/"] {
        let p = format!(r#"[{{"op":"test","path":"{bad}","value":null}}]"#);
        err(jp(d, &p), PatchErrorKind::Invalid);
    }
    // ... also inside an already-expanded (edited) array.
    err(
        jp(
            d,
            r#"[{"op":"add","path":"/arr/-","value":2},{"op":"test","path":"/arr/3","value":null}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    // A missing intermediate container is still `missing path`.
    err(
        jp(d, r#"[{"op":"test","path":"/nope/x","value":null}]"#),
        PatchErrorKind::Invalid,
    );
}

#[test]
fn json_patch_tilde_escapes_follow_v4_replacer() {
    // `decodePatchKey` is `strings.NewReplacer("~1", "/", "~0", "~")`: one
    // left-to-right pass, any other `~` stays literal (no error).
    let d = r#"{"a~b":1,"~1":2,"a~2b":3,"a~":4,"~":5,"x~/":6}"#;
    for (path, value) in [
        ("/a~2b", "3"),
        ("/a~", "4"),
        ("/~", "5"),
        ("/x~~1", "6"),
        ("/~01", "2"),
        ("/a~0b", "1"),
        ("/~a", "null"),
    ] {
        let p = format!(r#"[{{"op":"test","path":"{path}","value":{value}}}]"#);
        ok(jp(d, &p), d);
    }
    ok(
        jp(d, r#"[{"op":"copy","from":"/a~2b","path":"/c~"}]"#),
        r#"{"a~b":1,"~1":2,"a~2b":3,"a~":4,"~":5,"x~/":6,"c~":3}"#,
    );
}

#[test]
fn json_patch_test_compares_like_v4_compact_bytes() {
    // The original object is Go-encoded: integral floats are bare integers.
    let d = r#"{"o":{"i":1,"f":2.5,"g":2.0,"l":[1,2.0,{"z":0}]},"big":18446744073709551615}"#;
    for (path, value) in [
        ("/o/i", "1"),
        ("/o/f", "2.5"),
        ("/o/g", "2"),
        ("/o/l", r#"[1,2,{"z":0}]"#),
        ("/o", r#"{"l":[1,2,{"z":0}],"g":2,"f":2.5,"i":1}"#),
        ("/big", "18446744073709551615"),
        (
            "",
            r#"{"o":{"i":1,"f":2.5,"g":2,"l":[1,2,{"z":0}]},"big":18446744073709551615}"#,
        ),
    ] {
        let p = format!(r#"[{{"op":"test","path":"{path}","value":{value}}}]"#);
        ok(jp(d, &p), d);
    }
    // A literal with a fraction or exponent never matches a Go integer.
    for (path, value) in [
        ("/o/i", "1.0"),
        ("/o/i", "1e0"),
        ("/o/g", "2.0"),
        ("/o/l", r#"[1.0,2,{"z":0}]"#),
        ("/o/l", "[1,2]"),
        ("/o", r#"{"i":1}"#),
        ("/o/i", r#""1""#),
        ("/o/i", "1.5"),
    ] {
        let p = format!(r#"[{{"op":"test","path":"{path}","value":{value}}}]"#);
        err(jp(d, &p), PatchErrorKind::Invalid);
    }
    // A value written by an earlier operation keeps the client's literal.
    ok(
        jp(
            d,
            r#"[{"op":"add","path":"/o/new","value":3.0},{"op":"test","path":"/o/new","value":3.0}]"#,
        ),
        r#"{"o":{"i":1,"f":2.5,"g":2.0,"l":[1,2.0,{"z":0}],"new":3.0},"big":18446744073709551615}"#,
    );
    err(
        jp(
            d,
            r#"[{"op":"add","path":"/o/new","value":3.0},{"op":"test","path":"/o/new","value":3}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    // Through expanded overlay nodes: member order is irrelevant.
    ok(
        jp(
            d,
            r#"[{"op":"add","path":"/o/new","value":3},{"op":"test","path":"/o","value":{"new":3,"i":1,"g":2,"f":2.5,"l":[1,2,{"z":0}]}}]"#,
        ),
        r#"{"o":{"i":1,"f":2.5,"g":2.0,"l":[1,2.0,{"z":0}],"new":3},"big":18446744073709551615}"#,
    );
}

#[test]
fn json_patch_copy_budget_counts_exact_escaped_bytes() {
    // Keys / strings with quotes, backslashes and control characters, plus
    // ints, floats and literals: the meter must charge exactly the canonical
    // encoding (`"` -> `\"`, U+0001 -> `\u0001`, ...).
    let src =
        r#"{"k\"q\\b\u0001":["v\n\t\"",-12,3.5,1e300,true,null,{"\u001f":false}],"plain":"x"}"#;
    let d = format!(r#"{{"src":{src}}}"#);
    let original = doc(&d);
    let mut exact = Vec::new();
    let node = original.get_path("src").unwrap();
    original.encode_node_canonical(node.node_id(), &mut exact);
    let size = exact.len();
    let copy = r#"[{"op":"copy","from":"/src","path":"/dst"}]"#;
    let at = |max: usize| {
        let limits = PatchLimits {
            max_copy_bytes: max,
            ..PatchLimits::default()
        };
        limited(PatchKind::JsonPatch, None, &limits, &d, copy)
    };
    at(size).unwrap();
    let e = err(at(size - 1), PatchErrorKind::Invalid);
    assert!(e.detail().contains("accumulated size increase"), "{e}");

    // Expanded overlay sources (edited before the copy) are metered exactly too.
    let edit_then_copy = r#"[{"op":"add","path":"/src/n\"\u0002","value":"\\"},{"op":"copy","from":"/src","path":"/dst"}]"#;
    let edited = jp(&d, r#"[{"op":"add","path":"/src/n\"\u0002","value":"\\"}]"#).unwrap();
    let edited = doc(&edited);
    let mut exact = Vec::new();
    edited.encode_node_canonical(edited.get_path("src").unwrap().node_id(), &mut exact);
    let size = exact.len();
    for (max, fine) in [(size, true), (size - 1, false)] {
        let limits = PatchLimits {
            max_copy_bytes: max,
            ..PatchLimits::default()
        };
        let r = limited(PatchKind::JsonPatch, None, &limits, &d, edit_then_copy);
        assert_eq!(r.is_ok(), fine, "{max}: {r:?}");
    }
}

#[test]
fn json_patch_copy_budget_short_circuits_on_huge_sources() {
    // A 2 MiB source against a 1 KiB budget is rejected after O(budget) work.
    let blob = "y".repeat(2 * 1024 * 1024);
    let d = format!(r#"{{"a":["{blob}","{blob}"]}}"#);
    let limits = PatchLimits {
        max_copy_bytes: 1024,
        ..PatchLimits::default()
    };
    let e = err(
        limited(
            PatchKind::JsonPatch,
            None,
            &limits,
            &d,
            r#"[{"op":"copy","from":"/a","path":"/b"}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    assert!(e.detail().contains("exceeding the limit 1024"), "{e}");
}

#[test]
fn field_validation_json_patch_contract() {
    let d = r#"{"a":1}"#;
    let jpv = |fv, p: &str| with_fv(PatchKind::JsonPatch, None, fv, d, p);
    // Non-string op / path / from: 400 under Warn / Strict, 422 under Ignore.
    for (bad, field) in [
        (r#"[{"op":"add","path":1,"value":0}]"#, "path"),
        (r#"[{"op":true,"path":"/b","value":0}]"#, "op"),
        (r#"[{"op":"copy","from":{},"path":"/b"}]"#, "from"),
    ] {
        for fv in [FieldValidation::Warn, FieldValidation::Strict] {
            let e = jpv(fv, bad).unwrap_err();
            assert_eq!(e.kind(), PatchErrorKind::BadRequest, "{e}");
            assert!(
                e.detail()
                    .starts_with("error decoding patch: json: cannot unmarshal")
                    && e.detail()
                        .contains(&format!("jsonPatchOp.{field} of type string")),
                "{e}"
            );
        }
        let e = jpv(FieldValidation::Ignore, bad).unwrap_err();
        assert_eq!(e.kind(), PatchErrorKind::Invalid, "{e}");
    }
    // The default entry point is `Warn`.
    err(
        jp(d, r#"[{"op":"add","path":1,"value":0}]"#),
        PatchErrorKind::BadRequest,
    );
    let e = jpv(FieldValidation::Warn, r#"{"op":"add"}"#).unwrap_err();
    assert_eq!(
        e.detail(),
        "error decoding patch: json: cannot unmarshal object into Go value of type []handlers.jsonPatchOp"
    );

    // Unknown / duplicate operation members are strict errors.
    let p = r#"[{"op":"add","path":"/b","value":1,"extra":true,"path":"/c"}]"#;
    let w = jpv(FieldValidation::Warn, p).unwrap();
    assert_eq!(w.doc.to_canonical_json(), canon(r#"{"a":1,"c":1}"#));
    // Document encounter order: `extra` precedes the repeated `path`.
    assert_eq!(
        w.warnings,
        [
            r#"json patch unknown field "[0].extra""#,
            r#"json patch duplicate field "[0].path""#
        ]
    );
    assert!(jpv(FieldValidation::Ignore, p).unwrap().warnings.is_empty());
    let e = jpv(FieldValidation::Strict, p).unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::Invalid);
    assert_eq!(
        e.detail(),
        r#"strict decoding error: json patch unknown field "[0].extra", json patch duplicate field "[0].path""#
    );
    // Apply failures win over strict errors.
    let e = jpv(
        FieldValidation::Strict,
        r#"[{"op":"remove","path":"/zz","x":1}]"#,
    )
    .unwrap_err();
    assert!(e.detail().contains("missing path"), "{e}");
    // A clean patch has no warnings in any mode.
    for fv in [
        FieldValidation::Ignore,
        FieldValidation::Warn,
        FieldValidation::Strict,
    ] {
        assert!(
            jpv(fv, r#"[{"op":"replace","path":"/a","value":2}]"#)
                .unwrap()
                .warnings
                .is_empty()
        );
    }
}

#[test]
fn field_validation_merge_and_strategic_contract() {
    let e = with_fv(
        PatchKind::MergePatch,
        None,
        FieldValidation::Strict,
        r#"{"a":1}"#,
        r#"[1]"#,
    )
    .unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::BadRequest);
    let w = with_fv(
        PatchKind::MergePatch,
        None,
        FieldValidation::Warn,
        r#"{"a":1}"#,
        r#"{"m":{"x":1,"x":2},"b":1,"b":2}"#,
    )
    .unwrap();
    assert_eq!(
        w.doc.to_canonical_json(),
        canon(r#"{"a":1,"m":{"x":2},"b":2}"#)
    );
    let mut warnings = w.warnings.clone();
    warnings.sort();
    assert_eq!(
        warnings,
        [r#"duplicate field "b""#, r#"duplicate field "m.x""#]
    );
    err(
        with_fv(
            PatchKind::MergePatch,
            None,
            FieldValidation::Strict,
            r#"{"a":1}"#,
            r#"{"b":1,"b":2}"#,
        )
        .map(|p| p.doc.to_canonical_json()),
        PatchErrorKind::Invalid,
    );

    let cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"a":"1"}}"#;
    let dup = r#"{"data":{"b":"2","b":"3"}}"#;
    let w = with_fv(
        PatchKind::StrategicMergePatch,
        desc::<ConfigMap>(),
        FieldValidation::Warn,
        cm,
        dup,
    )
    .unwrap();
    assert_eq!(w.warnings, [r#"duplicate field "data.b""#]);
    assert!(
        with_fv(
            PatchKind::StrategicMergePatch,
            desc::<ConfigMap>(),
            FieldValidation::Ignore,
            cm,
            dup,
        )
        .unwrap()
        .warnings
        .is_empty()
    );
    let e = with_fv(
        PatchKind::StrategicMergePatch,
        desc::<ConfigMap>(),
        FieldValidation::Strict,
        cm,
        dup,
    )
    .unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::Invalid);

    assert_eq!(FieldValidation::default(), FieldValidation::Warn);
    assert_eq!(FieldValidation::from_query(""), Some(FieldValidation::Warn));
    assert_eq!(
        FieldValidation::from_query("Strict"),
        Some(FieldValidation::Strict)
    );
    assert_eq!(
        FieldValidation::from_query("Ignore"),
        Some(FieldValidation::Ignore)
    );
    assert_eq!(FieldValidation::from_query("strict"), None);
}

#[test]
fn merge_patch_enforces_max_depth_on_every_entry_point() {
    let limits = PatchLimits {
        max_depth: 4,
        ..PatchLimits::default()
    };
    let deep = r#"{"a":{"b":{"c":{"d":{}}}}}"#;
    let shallow = r#"{"a":{"b":{"c":{}}}}"#;
    for (orig, patch, fine) in [
        ("{}", shallow, true),
        ("{}", deep, false),
        (
            r#"{"a":{"b":{"c":1}}}"#,
            r#"{"a":{"b":{"c":{"d":[]}}}}"#,
            false,
        ),
        (r#"{"x":1}"#, r#"{"a":{"b":{"c":[[]]}}}"#, false),
    ] {
        let r = limited(PatchKind::MergePatch, None, &limits, orig, patch);
        if fine {
            r.unwrap();
        } else {
            err(r, PatchErrorKind::Invalid);
        }
        // Pre-parsed entry point.
        let r = rk_ssa::merge_patch::apply_doc(&doc(orig), &doc(patch), &limits);
        assert_eq!(r.is_ok(), fine, "{patch}");
    }
}

#[test]
fn smp_enforces_max_depth_on_inserted_and_replaced_subtrees() {
    let limits = PatchLimits {
        max_depth: 5,
        ..PatchLimits::default()
    };
    let pod = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"a":"b"}},"spec":{"containers":[{"name":"c","image":"i"}]}}"#;
    let pd = desc::<Pod>();
    // Newly inserted deep subtree (spec.affinity absent from the original).
    let affinity = r#"{"spec":{"affinity":{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"a","operator":"In","values":["x"]}]}]}}}}}"#;
    err(
        limited(PatchKind::StrategicMergePatch, pd, &limits, pod, affinity),
        PatchErrorKind::Unknown,
    );
    smp::<Pod>(pod, affinity).unwrap();
    // Whole-map replacement (`$patch: replace`) and type-changed values.
    for patch in [
        r#"{"metadata":{"labels":{"$patch":"replace","x":{"y":{"z":{"w":1}}}}}}"#,
        r#"{"metadata":{"labels":{"a":{"y":{"z":{"w":1}}}}}}"#,
        r#"{"spec":{"containers":[{"name":"c","args":[[[[["deep"]]]]]}]}}"#,
    ] {
        err(
            limited(PatchKind::StrategicMergePatch, pd, &limits, pod, patch),
            PatchErrorKind::Unknown,
        );
    }
    limited(
        PatchKind::StrategicMergePatch,
        pd,
        &limits,
        pod,
        r#"{"metadata":{"labels":{"$patch":"replace","x":"y"}}}"#,
    )
    .unwrap();
}

#[test]
fn smp_strips_directives_from_new_and_type_changed_values() {
    let env_of = |out: &str, i: usize| {
        let d = doc(out);
        let p = format!("spec.containers[{i}].env");
        d.get_path(&p).map(|e| {
            let mut b = Vec::new();
            d.encode_node_canonical(e.node_id(), &mut b);
            String::from_utf8(b).unwrap()
        })
    };
    // `sidecar` has no env: deleting from a previously absent list is `[]`.
    let out = smp::<Pod>(
        POD,
        r#"{"spec":{"containers":[{"name":"sidecar","env":[{"name":"FOO","$patch":"delete"}]}]}}"#,
    )
    .unwrap();
    assert_eq!(env_of(&out, 1).as_deref(), Some("[]"));
    assert!(!out.contains("$patch"), "{out}");
    // Mixed: kept items survive, nested directive maps vanish.
    let out = smp::<Pod>(
        POD,
        r#"{"spec":{"containers":[{"name":"sidecar","env":[{"name":"A","value":"1","x":null},{"name":"B","$patch":"delete"},{"name":"C","valueFrom":{"$patch":"replace"}}]}]}}"#,
    )
    .unwrap();
    assert_eq!(
        env_of(&out, 1).as_deref(),
        Some(canon(r#"[{"name":"A","value":"1"},{"name":"C"}]"#).as_str())
    );
    // Type-changed value: same stripping.
    let odd = POD.replace(
        r#""nodeSelector":{"disk":"ssd"}"#,
        r#""nodeSelector":"oops""#,
    );
    let out = smp::<Pod>(
        &odd,
        r#"{"spec":{"nodeSelector":{"a":"1","b":{"$patch":"delete"},"c":null}}}"#,
    )
    .unwrap();
    assert!(out.contains(r#""nodeSelector":{"a":"1"}"#), "{out}");
    let odd = POD.replace(
        r#"{"name":"sidecar","image":"envoy:1"}"#,
        r#"{"name":"sidecar","image":"envoy:1","env":"x"}"#,
    );
    let out = smp::<Pod>(
        &odd,
        r#"{"spec":{"containers":[{"name":"sidecar","env":[{"name":"F","$patch":"delete"}]}]}}"#,
    )
    .unwrap();
    assert_eq!(env_of(&out, 1).as_deref(), Some("[]"));
    // A value that is itself a directive map deletes the key (new or typed).
    let bare = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"}}"#;
    for patch in [
        r#"{"metadata":{"labels":{"$patch":"delete"}}}"#,
        r#"{"metadata":{"labels":{"$patch":"replace","a":"b"}}}"#,
    ] {
        ok(smp::<Pod>(bare, patch), bare);
    }
    let typed = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":"str"}}"#;
    ok(
        smp::<Pod>(typed, r#"{"metadata":{"labels":{"$patch":"delete"}}}"#),
        bare,
    );
    // Directive-free new subtrees are kept verbatim (minus nulls).
    let out = smp::<Pod>(bare, r#"{"metadata":{"labels":{"a":"b","n":null}}}"#).unwrap();
    assert!(out.contains(r#""labels":{"a":"b"}"#), "{out}");
}

#[test]
fn smp_rejects_container_elements_in_retain_keys_and_primitive_order() {
    let dep = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},
        "spec":{"replicas":1,"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1}}}}"#;
    for bad in [
        r#"{"spec":{"strategy":{"$retainKeys":[{"type":1}],"type":"Recreate"}}}"#,
        r#"{"spec":{"strategy":{"$retainKeys":[["type"]],"type":"Recreate"}}}"#,
        r#"{"spec":{"strategy":{"$retainKeys":["type",{}]}}}"#,
    ] {
        let e = err(smp::<Deployment>(dep, bad), PatchErrorKind::BadRequest);
        assert_eq!(e.detail(), "invalid patch format of retainKeys");
    }
    // Non-string scalars are legal (they just never match a key).
    let out = smp::<Deployment>(
        dep,
        r#"{"spec":{"strategy":{"$retainKeys":["type",1,null],"type":"Recreate"}}}"#,
    )
    .unwrap();
    assert!(out.contains(r#""strategy":{"type":"Recreate"}"#), "{out}");
    for bad in [
        r#"{"metadata":{"$setElementOrder/finalizers":[{"a":1}],"finalizers":["b"]}}"#,
        r#"{"metadata":{"$setElementOrder/finalizers":["a",["b"]]}}"#,
    ] {
        let e = err(smp::<Pod>(POD, bad), PatchErrorKind::BadRequest);
        assert_eq!(e.detail(), "invalid patch format of setElementOrder list");
    }
}

#[test]
fn smp_descriptor_lookup_matches_go_reflection() {
    // `encoding/json` falls back to an ASCII case-insensitive field match.
    let orig = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"Containers":[{"name":"a","image":"1"},{"name":"b","image":"1"}]}}"#;
    let out = smp::<Pod>(
        orig,
        r#"{"spec":{"Containers":[{"name":"b","image":"2"}]}}"#,
    )
    .unwrap();
    let d = doc(&out);
    assert_eq!(d.get_path("spec.Containers").unwrap().len(), 2);
    assert_eq!(
        d.get_path("spec.Containers[1].image").unwrap().as_str(),
        Some("2")
    );
    // Only structs are descended into: a nested object under a map value
    // (`labels`) is upstream's "data type is not struct" error.
    let orig =
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"a":{"x":"1"}}}}"#;
    let e = err(
        smp::<Pod>(orig, r#"{"metadata":{"labels":{"a":{"y":"2"}}}}"#),
        PatchErrorKind::Unknown,
    );
    assert_eq!(
        e.detail(),
        "merging an object in json but data type is not struct, instead is: map"
    );
    // Unknown fields still report the struct name.
    let orig =
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"bogus":{"a":1}}}"#;
    let e = err(
        smp::<Pod>(orig, r#"{"spec":{"bogus":{"b":1}}}"#),
        PatchErrorKind::Unknown,
    );
    assert_eq!(
        e.detail(),
        r#"unable to find api field in struct PodSpec for the json field "bogus""#
    );
}

#[test]
fn smp_wide_configmap_merge_is_linear() {
    const N: usize = 40_000;
    let mut orig = String::from(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"wide"},"data":{"#,
    );
    let mut patch = String::from(r#"{"data":{"#);
    for i in 0..N {
        if i > 0 {
            orig.push(',');
            patch.push(',');
        }
        write!(orig, r#""k{i:05}":"v{i}""#).unwrap();
        // Thirds: update, delete, add.
        match i % 3 {
            0 => write!(patch, r#""k{i:05}":"u{i}""#),
            1 => write!(patch, r#""k{i:05}":null"#),
            _ => write!(patch, r#""n{i:05}":"a{i}""#),
        }
        .unwrap();
    }
    orig.push_str("}}");
    patch.push_str("}}");
    let start = std::time::Instant::now();
    let out = apply_patch(
        PatchKind::StrategicMergePatch,
        &doc(&orig),
        patch.as_bytes(),
        desc::<ConfigMap>(),
    )
    .unwrap();
    let elapsed = start.elapsed();
    let data = out.get_path("data").unwrap();
    let removed = (0..N).filter(|i| i % 3 == 1).count();
    let added = (0..N).filter(|i| i % 3 == 2).count();
    assert_eq!(data.len(), N - removed + added);
    assert_eq!(data.field("k00000").unwrap().as_str(), Some("u0"));
    assert!(data.field("k00001").is_none());
    assert_eq!(data.field("k00002").unwrap().as_str(), Some("v2"));
    assert_eq!(data.field("n00002").unwrap().as_str(), Some("a2"));
    // O(N x M) here is ~1.6e9 key comparisons (~10 s unoptimized); the
    // indexed O(N + M) merge takes a few hundred milliseconds even in debug.
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "wide map merge took {elapsed:?}"
    );
}

// ---------------------------------------------------------------------------
// R3 review regressions
// ---------------------------------------------------------------------------

#[test]
fn smp_wide_patch_onto_empty_map_is_linear() {
    // `live x patch == 0` for `"data": {}`, yet every patch key is appended:
    // without indexing on patch width this is ~8e8 key comparisons.
    const N: usize = 40_000;
    let orig = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"wide"},"data":{}}"#;
    let mut patch = String::from(r#"{"data":{"#);
    for i in 0..N {
        if i > 0 {
            patch.push(',');
        }
        write!(patch, r#""k{i:05}":"v{i}""#).unwrap();
    }
    patch.push_str("}}");
    let start = std::time::Instant::now();
    let out = apply_patch(
        PatchKind::StrategicMergePatch,
        &doc(orig),
        patch.as_bytes(),
        desc::<ConfigMap>(),
    )
    .unwrap();
    let elapsed = start.elapsed();
    let data = out.get_path("data").unwrap();
    assert_eq!(data.len(), N);
    assert_eq!(data.field("k00000").unwrap().as_str(), Some("v0"));
    assert_eq!(data.field("k39999").unwrap().as_str(), Some("v39999"));
    // A patch repeating a key it just added still sees the new member.
    ok(
        smp::<ConfigMap>(
            r#"{"data":{}}"#,
            r#"{"data":{"a":"1","b":"2","c":"3","d":"4","e":"5","f":"6","g":"7","h":"8","i":"9","j":"10","k":"11","l":"12","m":"13","n":"14","o":"15","p":"16","q":"17","q":null}}"#,
        ),
        r#"{"data":{"a":"1","b":"2","c":"3","d":"4","e":"5","f":"6","g":"7","h":"8","i":"9","j":"10","k":"11","l":"12","m":"13","n":"14","o":"15","p":"16"}}"#,
    );
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "wide merge onto an empty map took {elapsed:?}"
    );
}

#[test]
fn json_patch_copy_rejects_escaped_string_over_budget() {
    // 4 KiB of quotes: raw quoted length (4098) fits the 6 KiB budget, the
    // escaped form (8194) does not; the meter fails mid-scan.
    let s = "\\\"".repeat(4096);
    let d = format!(r#"{{"s":"{s}"}}"#);
    let limits = PatchLimits {
        max_copy_bytes: 6 * 1024,
        ..PatchLimits::default()
    };
    let copy = r#"[{"op":"copy","from":"/s","path":"/t"}]"#;
    let e = err(
        limited(PatchKind::JsonPatch, None, &limits, &d, copy),
        PatchErrorKind::Invalid,
    );
    assert!(e.detail().contains("exceeding the limit 6144"), "{e}");
    // Raw length alone over the budget is rejected the same way.
    let limits = PatchLimits {
        max_copy_bytes: 1024,
        ..PatchLimits::default()
    };
    err(
        limited(PatchKind::JsonPatch, None, &limits, &d, copy),
        PatchErrorKind::Invalid,
    );
    // The exact escaped size passes.
    let limits = PatchLimits {
        max_copy_bytes: 2 * 4096 + 2,
        ..PatchLimits::default()
    };
    limited(PatchKind::JsonPatch, None, &limits, &d, copy).unwrap();
}

#[test]
fn strict_diagnostics_are_deduplicated_and_capped() {
    // 500 repeats of one duplicate member: a single diagnostic.
    let mut p = String::from(r#"{"a":0"#);
    for i in 0..500 {
        write!(p, r#","a":{i}"#).unwrap();
    }
    p.push('}');
    let w = with_fv(PatchKind::MergePatch, None, FieldValidation::Warn, "{}", &p).unwrap();
    assert_eq!(w.warnings, [r#"duplicate field "a""#]);

    // 500 distinct duplicates: capped at 100.
    let mut p = String::from("{");
    for i in 0..500 {
        if i > 0 {
            p.push(',');
        }
        write!(p, r#""k{i}":1,"k{i}":2"#).unwrap();
    }
    p.push('}');
    let w = with_fv(PatchKind::MergePatch, None, FieldValidation::Warn, "{}", &p).unwrap();
    assert_eq!(w.warnings.len(), rk_ssa::validation::MAX_STRICT_ERRORS);
    assert_eq!(rk_ssa::validation::MAX_STRICT_ERRORS, 100);
    assert_eq!(w.warnings.first().unwrap(), r#"duplicate field "k0""#);
    // The first 100 in document order (not key order: `k100` sorts before `k2`).
    assert_eq!(w.warnings.last().unwrap(), r#"duplicate field "k99""#);

    // JSON patch: 500 ops each repeating `path` and carrying an unknown
    // member (1000 raw diagnostics): at most 100 retained, all distinct.
    let op = r#"{"op":"add","path":"/z","path":"/a","value":1,"y":3}"#;
    let ops = |n: usize| format!("[{}]", vec![op; n].join(","));
    let p = ops(500);
    let w = with_fv(PatchKind::JsonPatch, None, FieldValidation::Warn, "{}", &p).unwrap();
    assert_eq!(w.warnings.len(), 100);
    assert_eq!(
        w.warnings.first().unwrap(),
        r#"json patch duplicate field "[0].path""#
    );
    let mut uniq = w.warnings.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), w.warnings.len());
    let e = with_fv(
        PatchKind::JsonPatch,
        None,
        FieldValidation::Strict,
        "{}",
        &p,
    )
    .unwrap_err();
    assert_eq!(e.detail().matches("json patch ").count(), 100);
    // The cap spans both kinds in document encounter order (upstream
    // `saveStrictError`): 60 ops x (1 duplicate + 1 unknown) keep the first
    // 50 ops' pairs -> 50 + 50, interleaved per operation.
    let w = with_fv(
        PatchKind::JsonPatch,
        None,
        FieldValidation::Warn,
        "{}",
        &ops(60),
    )
    .unwrap();
    let want: Vec<String> = (0..50)
        .flat_map(|i| {
            [
                format!(r#"json patch duplicate field "[{i}].path""#),
                format!(r#"json patch unknown field "[{i}].y""#),
            ]
        })
        .collect();
    assert_eq!(w.warnings, want);
}

#[test]
fn strict_diagnostics_follow_document_encounter_order() {
    // Nested `value` duplicate, then an unknown member, then a repeated
    // `path`: reported exactly as `sigs.k8s.io/json` meets them, although the
    // parser reports duplicates at object close and unknowns are found later.
    let p = r#"[{"op":"add","value":{"q":1,"q":2},"zz":1,"path":"/a","path":"/a"},{"aa":0,"op":"add","path":"/b","value":{"r":1,"r":1}}]"#;
    let w = with_fv(PatchKind::JsonPatch, None, FieldValidation::Warn, "{}", p).unwrap();
    assert_eq!(
        w.warnings,
        [
            r#"json patch duplicate field "[0].value.q""#,
            r#"json patch unknown field "[0].zz""#,
            r#"json patch duplicate field "[0].path""#,
            r#"json patch unknown field "[1].aa""#,
            r#"json patch duplicate field "[1].value.r""#,
        ]
    );
    // Merge patch: an outer duplicate encountered before an inner object's
    // is reported first, even though the inner object closes first.
    let w = with_fv(
        PatchKind::MergePatch,
        None,
        FieldValidation::Warn,
        "{}",
        r#"{"b":1,"b":2,"m":{"y":1,"x":1,"y":2,"x":2}}"#,
    )
    .unwrap();
    assert_eq!(
        w.warnings,
        [
            r#"duplicate field "b""#,
            r#"duplicate field "m.y""#,
            r#"duplicate field "m.x""#
        ]
    );
}

#[test]
fn repeated_duplicate_key_under_long_path_is_linear() {
    // 100 levels of 10 000-byte keys (a ~1 MB parent path) whose innermost
    // object repeats one member 10 000 times. Formatting the parent path for
    // every repetition would copy ~10 GB; only the first is ever formatted.
    let key = "k".repeat(10_000);
    let mut p = String::new();
    for _ in 0..100 {
        write!(p, r#"{{"{key}":"#).unwrap();
    }
    p.push('{');
    for i in 0..10_000 {
        if i > 0 {
            p.push(',');
        }
        p.push_str(r#""x":1"#);
    }
    p.push('}');
    p.push_str(&"}".repeat(100));
    let t = std::time::Instant::now();
    let w = with_fv(PatchKind::MergePatch, None, FieldValidation::Warn, "{}", &p).unwrap();
    let elapsed = t.elapsed();
    assert_eq!(w.warnings.len(), 1);
    let msg = w.warnings.first().unwrap();
    assert!(msg.starts_with(r#"duplicate field "kkk"#));
    assert!(msg.ends_with(r#"k.x""#));
    let frame = "duplicate field \"".len() + ".x\"".len();
    assert_eq!(msg.len(), frame + 100 * 10_000 + 99);
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "quadratic duplicate reporting: {elapsed:?}"
    );
}

#[test]
fn duplicate_path_shared_by_sibling_objects_is_linear() {
    // `{"<long>":{"a":{"x":1,"x":1},"a":{"x":1,"x":1},...}}` under 100 levels
    // of 10 000-byte keys: 5 000 *separate* objects share the ~1 MB parent
    // path, so formatting it once per object would copy ~5 GB.
    let key = "k".repeat(10_000);
    let mut p = String::new();
    for _ in 0..100 {
        write!(p, r#"{{"{key}":"#).unwrap();
    }
    p.push('{');
    for i in 0..5_000 {
        if i > 0 {
            p.push(',');
        }
        p.push_str(r#""a":{"x":1,"x":1}"#);
    }
    p.push('}');
    p.push_str(&"}".repeat(100));
    let t = std::time::Instant::now();
    let w = with_fv(PatchKind::MergePatch, None, FieldValidation::Warn, "{}", &p).unwrap();
    let elapsed = t.elapsed();
    let frame = "duplicate field \"".len() + "\"".len();
    let parent = 100 * 10_000 + 99;
    let [ax, a] = w.warnings.as_slice() else {
        panic!("{} warnings", w.warnings.len());
    };
    assert!(ax.starts_with(r#"duplicate field "kkk"#) && ax.ends_with(r#"k.a.x""#));
    assert_eq!(ax.len(), frame + parent + ".a.x".len());
    assert!(a.starts_with(r#"duplicate field "kkk"#) && a.ends_with(r#"k.a""#));
    assert_eq!(a.len(), frame + parent + ".a".len());
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "quadratic duplicate reporting: {elapsed:?}"
    );
}

#[test]
fn repeated_unknown_member_is_reported_at_its_first_occurrence() {
    // Extra members `x, y, x`: upstream meets unknown `x` first, then `y`,
    // then the duplicate `x` (the document only retains the last `x`).
    let op = r#"{"op":"add","path":"/a","value":1,"x":1,"y":2,"x":3}"#;
    let w = with_fv(
        PatchKind::JsonPatch,
        None,
        FieldValidation::Warn,
        "{}",
        &format!("[{op}]"),
    )
    .unwrap();
    assert_eq!(
        w.warnings,
        [
            r#"json patch unknown field "[0].x""#,
            r#"json patch unknown field "[0].y""#,
            r#"json patch duplicate field "[0].x""#,
        ]
    );
    // At the 100-diagnostic cap: `n` earlier ops with one unknown member
    // each, then the `x, y, x` op. With 99 earlier the 100th slot is `x`
    // (not `y`); with 98, `x` and `y` fill it and the duplicate is dropped.
    for (n, tail) in [
        (99, vec![r#"json patch unknown field "[99].x""#]),
        (
            98,
            vec![
                r#"json patch unknown field "[98].x""#,
                r#"json patch unknown field "[98].y""#,
            ],
        ),
        (
            97,
            vec![
                r#"json patch unknown field "[97].x""#,
                r#"json patch unknown field "[97].y""#,
                r#"json patch duplicate field "[97].x""#,
            ],
        ),
    ] {
        let mut ops: Vec<String> = (0..n)
            .map(|i| format!(r#"{{"op":"add","path":"/a","value":{i},"u":0}}"#))
            .collect();
        ops.push(op.to_owned());
        let p = format!("[{}]", ops.join(","));
        let w = with_fv(PatchKind::JsonPatch, None, FieldValidation::Warn, "{}", &p).unwrap();
        assert_eq!(w.warnings.len(), 100, "{n}");
        let head: Vec<String> = (0..n)
            .map(|i| format!(r#"json patch unknown field "[{i}].u""#))
            .collect();
        assert_eq!(w.warnings.get(..n).unwrap(), head.as_slice(), "{n}");
        assert_eq!(w.warnings.get(n..).unwrap(), tail.as_slice(), "{n}");
        let e = with_fv(
            PatchKind::JsonPatch,
            None,
            FieldValidation::Strict,
            "{}",
            &p,
        )
        .unwrap_err();
        assert!(
            e.detail().ends_with(&format!(", {}", tail.join(", "))),
            "{n}: {e}"
        );
    }
}

#[test]
fn smp_null_patch_enforces_max_depth() {
    let limits = PatchLimits {
        max_depth: 3,
        ..PatchLimits::default()
    };
    let deep = r#"{"metadata":{"a":{"b":{"c":1}}}}"#;
    let cm = desc::<ConfigMap>();
    for patch in ["{}", "null"] {
        let e = err(
            limited(PatchKind::StrategicMergePatch, cm, &limits, deep, patch),
            PatchErrorKind::Unknown,
        );
        assert!(e.detail().contains("maximum depth 3"), "{patch}: {e}");
        limited(
            PatchKind::StrategicMergePatch,
            cm,
            &limits,
            r#"{"metadata":{"a":{"b":1}}}"#,
            patch,
        )
        .unwrap();
    }
}

/// `{"a":{"a":...{"a":1}...}}` nested `n` objects deep.
fn nested(n: usize) -> String {
    let mut s = String::with_capacity(n * 6 + 1);
    for _ in 0..n {
        s.push_str(r#"{"a":"#);
    }
    s.push('1');
    for _ in 0..n {
        s.push('}');
    }
    s
}

/// Parses far beyond the default nesting limit (the arena parser is iterative).
fn deep_doc(n: usize) -> DynDoc {
    let limits = rk_ssa::ParseLimits {
        max_depth: n + 8,
        ..rk_ssa::ParseLimits::default()
    };
    DynDoc::parse_with_limits(nested(n).as_bytes(), limits).unwrap()
}

#[test]
fn pre_parsed_over_depth_documents_fail_without_stack_overflow() {
    // Deep enough to overflow a 2 MiB test-thread stack if recursed blindly.
    const N: usize = 200_000;
    let limits = PatchLimits::default();
    let deep = deep_doc(N);

    // Merge patch: both sides nested `N` deep, so `mergeDocs` would recurse.
    let e = rk_ssa::merge_patch::apply_doc(&deep, &deep, &limits).unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::Invalid, "{e}");
    assert!(e.detail().contains("maximum nesting depth"), "{e}");

    // Strategic merge patch: a new (absent) member whose value is `N` deep
    // goes through directive stripping (`strip_val`).
    let mut b = String::from(r#"{"data":{"x":"#);
    b.push_str(&nested(N));
    b.push_str("}}");
    let patch = DynDoc::parse_with_limits(
        b.as_bytes(),
        rk_ssa::ParseLimits {
            max_depth: N + 8,
            ..rk_ssa::ParseLimits::default()
        },
    )
    .unwrap();
    let cm = MessageDescriptor::builtin::<ConfigMap>().unwrap();
    let e = rk_ssa::strategic_merge::apply_doc(&doc(r#"{"data":{}}"#), &patch, cm, &limits)
        .unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::Unknown, "{e}");
    assert!(e.detail().contains("maximum depth"), "{e}");
    // `null` strategic patch on the over-depth original.
    let e = rk_ssa::strategic_merge::apply_doc(&deep, &doc("null"), cm, &limits).unwrap_err();
    assert!(e.detail().contains("maximum depth"), "{e}");

    // JSON patch `copy` of an `N - 1` deep subtree: the copy-size meter
    // carries the depth budget instead of recursing the whole subtree.
    let e = rk_ssa::json_patch::apply_doc(
        &deep,
        &doc(r#"[{"op":"copy","from":"/a","path":"/b"}]"#),
        &limits,
    )
    .unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::Invalid, "{e}");
    assert!(e.detail().contains("maximum nesting depth"), "{e}");
    // Also when the copy lands deep (budget already mostly spent).
    let e = rk_ssa::json_patch::apply_doc(
        &deep,
        &doc(r#"[{"op":"copy","from":"/a","path":"/a/a/a/b"}]"#),
        &limits,
    )
    .unwrap_err();
    assert!(e.detail().contains("maximum nesting depth"), "{e}");
    // Empty / `null` JSON patch: the untouched over-depth original itself is
    // rejected before `finish`.
    for p in ["[]", "null"] {
        let e = rk_ssa::json_patch::apply_doc(&deep, &doc(p), &limits).unwrap_err();
        assert_eq!(e.kind(), PatchErrorKind::Invalid, "{p}: {e}");
        assert!(e.detail().contains("maximum nesting depth"), "{p}: {e}");
    }
}

#[test]
fn json_patch_enforces_max_depth_on_the_final_document() {
    let limits = PatchLimits {
        max_depth: 3,
        ..PatchLimits::default()
    };
    let at = |orig: &str, patch: &str| {
        rk_ssa::json_patch::apply_doc(&doc(orig), &doc(patch), &limits)
            .map(|d| d.to_canonical_json())
    };
    // `[]` applied to a document one level too deep.
    let e = at(r#"{"a":{"b":{"c":{}}}}"#, "[]").unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::Invalid);
    assert_eq!(
        e.detail(),
        "patched document would exceed the maximum nesting depth 3"
    );
    // Exactly at the limit passes, with or without operations.
    let ok = r#"{"a":{"b":{"c":1}}}"#;
    assert_eq!(at(ok, "[]").unwrap(), canon(ok));
    assert_eq!(
        at(ok, r#"[{"op":"copy","from":"/a/b","path":"/a/d"}]"#).unwrap(),
        canon(r#"{"a":{"b":{"c":1},"d":{"c":1}}}"#)
    );
    // A copy that would land one level too deep.
    let e = at(ok, r#"[{"op":"copy","from":"/a","path":"/a/b/d"}]"#).unwrap_err();
    assert!(e.detail().contains("maximum nesting depth 3"), "{e}");
    // Removing the over-depth part rescues the document.
    assert_eq!(
        at(
            r#"{"a":{"b":{"c":{}}}}"#,
            r#"[{"op":"remove","path":"/a/b/c"}]"#
        )
        .unwrap(),
        canon(r#"{"a":{"b":{}}}"#)
    );
}

#[test]
fn json_patch_shadowed_op_member_type_error_is_400() {
    let p = r#"[{"op":"add","path":123,"path":"/a","value":1}]"#;
    for fv in [FieldValidation::Warn, FieldValidation::Strict] {
        let e = with_fv(PatchKind::JsonPatch, None, fv, "{}", p).unwrap_err();
        assert_eq!(e.kind(), PatchErrorKind::BadRequest, "{fv:?}: {e}");
        assert_eq!(e.code(), 400);
        assert_eq!(
            e.detail(),
            "error decoding patch: json: cannot unmarshal number into Go struct field jsonPatchOp.path of type string"
        );
    }
    // The shadowing order does not matter, nor does `op` / `from`.
    for p in [
        r#"[{"op":"add","path":"/a","path":[],"value":1}]"#,
        r#"[{"op":1,"op":"add","path":"/a","value":1}]"#,
        r#"[{"op":"copy","from":{},"from":"/a","path":"/b"}]"#,
    ] {
        let e = with_fv(
            PatchKind::JsonPatch,
            None,
            FieldValidation::Warn,
            r#"{"a":1}"#,
            p,
        )
        .unwrap_err();
        assert_eq!(e.kind(), PatchErrorKind::BadRequest, "{p}: {e}");
    }
    // `Ignore` skips the strict decode: the surviving `"/a"` applies.
    let w = with_fv(PatchKind::JsonPatch, None, FieldValidation::Ignore, "{}", p).unwrap();
    assert_eq!(w.doc.to_canonical_json(), canon(r#"{"a":1}"#));
    // A valid repeated member stays a strict (duplicate) diagnostic.
    let w = with_fv(
        PatchKind::JsonPatch,
        None,
        FieldValidation::Warn,
        "{}",
        r#"[{"op":"add","path":"/z","path":"/a","value":1}]"#,
    )
    .unwrap();
    assert_eq!(w.warnings, [r#"json patch duplicate field "[0].path""#]);
}

#[test]
fn diagnostics_carry_array_indices_and_strict_detail() {
    let p =
        r#"[{"op":"add","path":"/b","value":1},{"op":"add","path":"/c","value":2,"extra":true}]"#;
    let w = with_fv(PatchKind::JsonPatch, None, FieldValidation::Warn, "{}", p).unwrap();
    assert_eq!(w.warnings, [r#"json patch unknown field "[1].extra""#]);

    // Duplicate members inside nested arrays carry their positions.
    let w = with_fv(
        PatchKind::MergePatch,
        None,
        FieldValidation::Warn,
        "{}",
        r#"{"l":[{"x":1},{"x":1,"x":2}],"m":{"n":[[{"y":1,"y":2}]]}}"#,
    )
    .unwrap();
    assert_eq!(
        w.warnings,
        [
            r#"duplicate field "l[1].x""#,
            r#"duplicate field "m.n[0][0].y""#
        ]
    );

    // Strict: the 422 Status echoes the strict decoding detail ...
    let e = with_fv(PatchKind::JsonPatch, None, FieldValidation::Strict, "{}", p).unwrap_err();
    let s = e.to_status();
    assert_eq!((s.code, s.reason.as_str()), (422, "Invalid"));
    assert_eq!(
        s.message,
        r#"strict decoding error: json patch unknown field "[1].extra""#
    );
    assert_eq!(s.message, e.detail());
    for kind in [PatchKind::MergePatch, PatchKind::StrategicMergePatch] {
        let d = if kind == PatchKind::StrategicMergePatch {
            desc::<ConfigMap>()
        } else {
            None
        };
        let e = with_fv(
            kind,
            d,
            FieldValidation::Strict,
            r#"{"data":{}}"#,
            r#"{"data":{"b":"2","b":"3"}}"#,
        )
        .unwrap_err();
        assert_eq!(
            e.to_status().message,
            r#"strict decoding error: duplicate field "data.b""#
        );
    }
    // ... while semantic JSON-patch failures keep the generic 422 message.
    let e = with_fv(
        PatchKind::JsonPatch,
        None,
        FieldValidation::Strict,
        r#"{"a":1}"#,
        r#"[{"op":"test","path":"/a","value":2}]"#,
    )
    .unwrap_err();
    assert_eq!(e.to_status().message, GENERIC_422_MESSAGE);
}

// ---------------------------------------------------------------------------
// PA-2: differential corpus pinned against upstream kube-apiserver v1.37.3
// (`gopkg.in/evanphx/json-patch.v4` v4.13.0)
// ---------------------------------------------------------------------------

const PA2_CM: &str = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c","annotations":{"an":"1"},"labels":{"l":"v"},"finalizers":["e.io/a","e.io/b","e.io/c"]},"data":{"a":"1","b":"2","d":"a&b"}}"#;
const PA2_DP: &str = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","labels":{"l":"v"}},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"d"}},"template":{"metadata":{"labels":{"app":"d"}},"spec":{"containers":[{"name":"c","image":"busybox","args":["x","y","z"]},{"name":"d","image":"busybox"}]}}}}"#;

/// PA-2 corpus row: `(case id, original object, JSON patch, upstream outcome)`.
///
/// Every row was run as a `PATCH` with `application/json-patch+json` on a
/// fresh ConfigMap / Deployment against upstream v1.37.3 (audit round 2,
/// finding PA-2); `None` is upstream's generic 422, `Some((path, json))`
/// the patched value upstream stored. Upstream's typed decode then turns a
/// `null` map value into `""` and rejects a `null` finalizer / image in
/// validation; this table pins the JSON-patch layer before that decode.
type Pa2Row = (
    &'static str,
    &'static str,
    &'static str,
    Option<(&'static str, &'static str)>,
);

const PA2_CORPUS: &[Pa2Row] = &[
    (
        "c01-replace-missing-key",
        PA2_CM,
        r#"[{"op":"replace","path":"/data/zzz","value":"1"}]"#,
        Some(("data", r#"{"a":"1","b":"2","d":"a&b","zzz":"1"}"#)),
    ),
    (
        "c02-add-no-value",
        PA2_CM,
        r#"[{"op":"add","path":"/data/x"}]"#,
        Some(("data.x", r#"null"#)),
    ),
    (
        "c03-replace-no-value",
        PA2_CM,
        r#"[{"op":"replace","path":"/data/a"}]"#,
        Some(("data.a", r#"null"#)),
    ),
    (
        "c04-remove-neg1",
        PA2_CM,
        r#"[{"op":"remove","path":"/metadata/finalizers/-1"}]"#,
        Some(("metadata.finalizers", r#"["e.io/a", "e.io/b"]"#)),
    ),
    (
        "c05-replace-leading-zero",
        PA2_CM,
        r#"[{"op":"replace","path":"/metadata/finalizers/01","value":"e.io/q"}]"#,
        Some(("metadata.finalizers", r#"["e.io/a", "e.io/q", "e.io/c"]"#)),
    ),
    (
        "c06-add-neg2",
        PA2_CM,
        r#"[{"op":"add","path":"/metadata/finalizers/-2","value":"e.io/n"}]"#,
        Some((
            "metadata.finalizers",
            r#"["e.io/a", "e.io/b", "e.io/n", "e.io/c"]"#,
        )),
    ),
    (
        "c07-test-neg1",
        PA2_CM,
        r#"[{"op":"test","path":"/metadata/finalizers/-1","value":"e.io/c"},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c08-add-plus1",
        PA2_CM,
        r#"[{"op":"add","path":"/metadata/finalizers/+1","value":"e.io/p"}]"#,
        Some((
            "metadata.finalizers",
            r#"["e.io/a", "e.io/p", "e.io/b", "e.io/c"]"#,
        )),
    ),
    (
        "c09-add-neg-len1",
        PA2_CM,
        r#"[{"op":"add","path":"/metadata/finalizers/-4","value":"e.io/p"}]"#,
        Some((
            "metadata.finalizers",
            r#"["e.io/p", "e.io/a", "e.io/b", "e.io/c"]"#,
        )),
    ),
    (
        "c10-add-neg-oob",
        PA2_CM,
        r#"[{"op":"add","path":"/metadata/finalizers/-5","value":"e.io/p"}]"#,
        None,
    ),
    (
        "c11a-add-oob",
        PA2_CM,
        r#"[{"op":"add","path":"/metadata/finalizers/4","value":"e.io/p"}]"#,
        None,
    ),
    (
        "c11b-add-end",
        PA2_CM,
        r#"[{"op":"add","path":"/metadata/finalizers/3","value":"e.io/p"}]"#,
        Some((
            "metadata.finalizers",
            r#"["e.io/a", "e.io/b", "e.io/c", "e.io/p"]"#,
        )),
    ),
    (
        "c12-add-dash",
        PA2_CM,
        r#"[{"op":"add","path":"/metadata/finalizers/-","value":"e.io/z"}]"#,
        Some((
            "metadata.finalizers",
            r#"["e.io/a", "e.io/b", "e.io/c", "e.io/z"]"#,
        )),
    ),
    (
        "c13-remove-dash",
        PA2_CM,
        r#"[{"op":"remove","path":"/metadata/finalizers/-"}]"#,
        None,
    ),
    (
        "c14-remove-oob",
        PA2_CM,
        r#"[{"op":"remove","path":"/metadata/finalizers/3"}]"#,
        None,
    ),
    (
        "c15-replace-neg3",
        PA2_CM,
        r#"[{"op":"replace","path":"/metadata/finalizers/-3","value":"e.io/q"}]"#,
        Some(("metadata.finalizers", r#"["e.io/q", "e.io/b", "e.io/c"]"#)),
    ),
    (
        "c16-replace-neg-oob",
        PA2_CM,
        r#"[{"op":"replace","path":"/metadata/finalizers/-4","value":"e.io/q"}]"#,
        None,
    ),
    (
        "c17-test-missing-null",
        PA2_CM,
        r#"[{"op":"test","path":"/data/zzz","value":null},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c18-test-missing-novalue",
        PA2_CM,
        r#"[{"op":"test","path":"/data/zzz"},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c19-test-present-novalue",
        PA2_CM,
        r#"[{"op":"test","path":"/data/a"}]"#,
        None,
    ),
    (
        "c20-test-missing-value",
        PA2_CM,
        r#"[{"op":"test","path":"/data/zzz","value":"x"}]"#,
        None,
    ),
    (
        "c21-test-present-null",
        PA2_CM,
        r#"[{"op":"test","path":"/data/a","value":null}]"#,
        None,
    ),
    (
        "c22-test-root-mismatch",
        PA2_CM,
        r#"[{"op":"test","path":"","value":{}}]"#,
        None,
    ),
    (
        "c25-noslash-first-seg-ignored",
        PA2_CM,
        r#"[{"op":"replace","path":"x/data","value":{"q":"1"}}]"#,
        Some(("data", r#"{"q":"1"}"#)),
    ),
    (
        "c26-noslash-single",
        PA2_CM,
        r#"[{"op":"add","path":"data","value":{"q":"1"}}]"#,
        None,
    ),
    (
        "c27-bad-escape-tilde2",
        PA2_CM,
        r#"[{"op":"test","path":"/data/a~2b","value":null},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c28-trailing-tilde",
        PA2_CM,
        r#"[{"op":"test","path":"/data/a~","value":null},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c29-move-missing-from",
        PA2_CM,
        r#"[{"op":"move","from":"/data/zzz","path":"/data/c"}]"#,
        None,
    ),
    (
        "c30-copy-missing-from",
        PA2_CM,
        r#"[{"op":"copy","from":"/data/zzz","path":"/data/c"}]"#,
        Some(("data.c", r#"null"#)),
    ),
    (
        "c31-move-into-child",
        PA2_CM,
        r#"[{"op":"move","from":"/data","path":"/data/x"}]"#,
        None,
    ),
    (
        "c32-move-same",
        PA2_CM,
        r#"[{"op":"move","from":"/data/a","path":"/data/a"}]"#,
        Some(("data", r#"{"a":"1","b":"2","d":"a&b"}"#)),
    ),
    (
        "c33-move-arr-to-end",
        PA2_CM,
        r#"[{"op":"move","from":"/metadata/finalizers/0","path":"/metadata/finalizers/-"}]"#,
        Some(("metadata.finalizers", r#"["e.io/b", "e.io/c", "e.io/a"]"#)),
    ),
    (
        "c34-move-neg1-to-0",
        PA2_CM,
        r#"[{"op":"move","from":"/metadata/finalizers/-1","path":"/metadata/finalizers/0"}]"#,
        Some(("metadata.finalizers", r#"["e.io/c", "e.io/a", "e.io/b"]"#)),
    ),
    (
        "c35-copy-neg1-neg1",
        PA2_CM,
        r#"[{"op":"copy","from":"/metadata/finalizers/-1","path":"/metadata/finalizers/-1"}]"#,
        Some((
            "metadata.finalizers",
            r#"["e.io/a", "e.io/b", "e.io/c", "e.io/c"]"#,
        )),
    ),
    (
        "c36-replace-dash",
        PA2_CM,
        r#"[{"op":"replace","path":"/metadata/finalizers/-","value":"e.io/q"}]"#,
        None,
    ),
    (
        "c37-test-dash-null",
        PA2_CM,
        r#"[{"op":"test","path":"/metadata/finalizers/-","value":null}]"#,
        None,
    ),
    (
        "c38-test-oob-null",
        PA2_CM,
        r#"[{"op":"test","path":"/metadata/finalizers/5","value":null}]"#,
        None,
    ),
    (
        "c39-remove-missing-key",
        PA2_CM,
        r#"[{"op":"remove","path":"/data/zzz"}]"#,
        None,
    ),
    (
        "c40-add-missing-parent",
        PA2_CM,
        r#"[{"op":"add","path":"/data/zzz/q","value":"1"}]"#,
        None,
    ),
    (
        "c46-test-html-escaped",
        PA2_CM,
        r#"[{"op":"test","path":"/data/d","value":"a\u0026b"},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c47-add-null",
        PA2_CM,
        r#"[{"op":"add","path":"/data/x","value":null}]"#,
        Some(("data.x", r#"null"#)),
    ),
    (
        "c48-test-equal",
        PA2_CM,
        r#"[{"op":"test","path":"/data/a","value":"1"},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c55-unknown-op",
        PA2_CM,
        r#"[{"op":"foo","path":"/data/a"}]"#,
        None,
    ),
    ("c56-missing-op", PA2_CM, r#"[{"path":"/data/a"}]"#, None),
    (
        "c59-remove-neg0",
        PA2_CM,
        r#"[{"op":"remove","path":"/metadata/finalizers/-0"}]"#,
        Some(("metadata.finalizers", r#"["e.io/b", "e.io/c"]"#)),
    ),
    (
        "c59b-remove-float-idx",
        PA2_CM,
        r#"[{"op":"remove","path":"/metadata/finalizers/1.0"}]"#,
        None,
    ),
    (
        "c60-remove-overflow-idx",
        PA2_CM,
        r#"[{"op":"remove","path":"/metadata/finalizers/99999999999999999999"}]"#,
        None,
    ),
    (
        "c61a-annot-missing-key",
        PA2_CM,
        r#"[{"op":"replace","path":"/metadata/annotations/foo","value":"bar"}]"#,
        Some(("metadata.annotations", r#"{"an":"1","foo":"bar"}"#)),
    ),
    (
        "c61b-label-missing-key",
        PA2_CM,
        r#"[{"op":"replace","path":"/metadata/labels/foo","value":"bar"}]"#,
        Some(("metadata.labels", r#"{"foo":"bar","l":"v"}"#)),
    ),
    (
        "c62-test-obj-eq",
        PA2_CM,
        r#"[{"op":"test","path":"/metadata/labels","value":{"l":"v"}},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c63-test-arr-eq",
        PA2_CM,
        r#"[{"op":"test","path":"/metadata/finalizers","value":["e.io/a","e.io/b","e.io/c"]},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c64-test-obj-extra-null",
        PA2_CM,
        r#"[{"op":"test","path":"/metadata/labels","value":{"l":"v","z":null}},{"op":"add","path":"/data/t","value":"ok"}]"#,
        None,
    ),
    (
        "c65-add-then-traverse-null",
        PA2_CM,
        r#"[{"op":"add","path":"/data/x","value":null},{"op":"add","path":"/data/x/y","value":"1"}]"#,
        None,
    ),
    (
        "c66-copy-missing-to-arr",
        PA2_CM,
        r#"[{"op":"copy","from":"/data/zzz","path":"/metadata/finalizers/-"}]"#,
        Some((
            "metadata.finalizers",
            r#"["e.io/a","e.io/b","e.io/c",null]"#,
        )),
    ),
    (
        "c67-move-missing-into-arr",
        PA2_CM,
        r#"[{"op":"move","from":"/metadata/finalizers/9","path":"/data/c"}]"#,
        None,
    ),
    (
        "c68-test-scalar-vs-obj",
        PA2_CM,
        r#"[{"op":"test","path":"/data/a","value":{"x":"1"}}]"#,
        None,
    ),
    (
        "c69-test-root-dash-path",
        PA2_CM,
        r#"[{"op":"test","path":"/","value":null},{"op":"add","path":"/data/t","value":"ok"}]"#,
        Some(("data.t", r#""ok""#)),
    ),
    (
        "c70-remove-root",
        PA2_CM,
        r#"[{"op":"remove","path":""}]"#,
        None,
    ),
    (
        "c74-replace-intermediate-scalar",
        PA2_CM,
        r#"[{"op":"replace","path":"/data/a/x","value":"1"}]"#,
        None,
    ),
    (
        "c75-missing-path",
        PA2_CM,
        r#"[{"op":"add","value":"1"}]"#,
        None,
    ),
    (
        "c76-move-missing-from-field",
        PA2_CM,
        r#"[{"op":"move","path":"/data/q"}]"#,
        None,
    ),
    (
        "c77-path-number-ignore",
        PA2_CM,
        r#"[{"op":"replace","path":"/data/a","value":"9"},{"op":"test","path":"/data/a","value":"9"}]"#,
        Some(("data.a", r#""9""#)),
    ),
    (
        "d42-test-int-vs-float",
        PA2_DP,
        r#"[{"op":"test","path":"/spec/replicas","value":1.0},{"op":"replace","path":"/spec/replicas","value":3}]"#,
        None,
    ),
    (
        "d43-test-int",
        PA2_DP,
        r#"[{"op":"test","path":"/spec/replicas","value":1},{"op":"replace","path":"/spec/replicas","value":3}]"#,
        Some(("spec.replicas", r#"3"#)),
    ),
    (
        "d49-add-args-neg1",
        PA2_DP,
        r#"[{"op":"add","path":"/spec/template/spec/containers/0/args/-1","value":"new"}]"#,
        Some((
            "spec.template.spec.containers[0].args",
            r#"["x","y","z","new"]"#,
        )),
    ),
    (
        "d50-replace-neg-intermediate",
        PA2_DP,
        r#"[{"op":"replace","path":"/spec/template/spec/containers/-1/image","value":"busybox:2"}]"#,
        Some(("spec.template.spec.containers[1].image", r#""busybox:2""#)),
    ),
    (
        "d51-remove-args-neg3",
        PA2_DP,
        r#"[{"op":"remove","path":"/spec/template/spec/containers/0/args/-3"}]"#,
        Some(("spec.template.spec.containers[0].args", r#"["y","z"]"#)),
    ),
    (
        "d52-replace-missing-minready",
        PA2_DP,
        r#"[{"op":"replace","path":"/spec/minReadySeconds","value":5}]"#,
        Some(("spec.minReadySeconds", r#"5"#)),
    ),
    (
        "d53-test-missing-paused-null",
        PA2_DP,
        r#"[{"op":"test","path":"/spec/paused","value":null},{"op":"replace","path":"/spec/replicas","value":2}]"#,
        Some(("spec.replicas", r#"2"#)),
    ),
    (
        "d54-leading-zero-intermediate",
        PA2_DP,
        r#"[{"op":"replace","path":"/spec/template/spec/containers/00/image","value":"busybox:3"}]"#,
        Some(("spec.template.spec.containers[0].image", r#""busybox:3""#)),
    ),
    (
        "d55-move-container-neg",
        PA2_DP,
        r#"[{"op":"move","from":"/spec/template/spec/containers/-1","path":"/spec/template/spec/containers/0"}]"#,
        Some(("spec.template.spec.containers[0].name", r#""d""#)),
    ),
    (
        "d56-copy-args-plus",
        PA2_DP,
        r#"[{"op":"copy","from":"/spec/template/spec/containers/0/args/+2","path":"/spec/template/spec/containers/0/args/+0"}]"#,
        Some((
            "spec.template.spec.containers[0].args",
            r#"["z","x","y","z"]"#,
        )),
    ),
    (
        "d57-replace-image-no-value",
        PA2_DP,
        r#"[{"op":"replace","path":"/spec/template/spec/containers/0/image"}]"#,
        Some(("spec.template.spec.containers[0].image", r#"null"#)),
    ),
    (
        "d58-test-float-eq",
        PA2_DP,
        r#"[{"op":"test","path":"/spec/replicas","value":1.0},{"op":"replace","path":"/spec/replicas","value":4}]"#,
        None,
    ),
];

#[test]
fn json_patch_v4_upstream_differential_corpus() {
    for &(id, orig, patch, want) in PA2_CORPUS {
        let got = jp(orig, patch);
        match (want, got) {
            (None, Err(e)) => assert_eq!(e.kind(), PatchErrorKind::Invalid, "{id}: {e}"),
            (None, Ok(out)) => panic!("{id}: upstream 422, got Ok({out})"),
            (Some((path, value)), Ok(out)) => {
                let d = doc(&out);
                let v = d
                    .get_path(path)
                    .unwrap_or_else(|| panic!("{id}: {path} missing in {out}"));
                let mut buf = Vec::new();
                d.encode_node_canonical(v.node_id(), &mut buf);
                assert_eq!(String::from_utf8(buf).unwrap(), canon(value), "{id}");
            }
            (Some(_), Err(e)) => panic!("{id}: upstream 200, got {e}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Audit round 2 / W2-2 R3 regressions (P1-1, P2-a, P2-b, P2-c, P2-e)
// ---------------------------------------------------------------------------

#[test]
fn r3_p1_1_test_html_escape_numeric_spelling_and_earlier_ops() {
    // c45: original data.d = "a&b" is Go-encoded as "a\u0026b", so an
    // unescaped "a&b" test fails 422 (v4 patch.go:189) and never writes.
    err(
        jp(
            PA2_CM,
            r#"[{"op":"test","path":"/data/d","value":"a&b"},{"op":"add","path":"/data/t","value":"ok"}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    // Same for `<` and `>`.
    let html_doc = r#"{"data":{"lt":"x<y","gt":"x>y","amp":"a&b"}}"#;
    for (k, raw, esc) in [
        ("lt", r#""x<y""#, r#""x\u003cy""#),
        ("gt", r#""x>y""#, r#""x\u003ey""#),
        ("amp", r#""a&b""#, r#""a\u0026b""#),
    ] {
        err(
            jp(
                html_doc,
                &format!(r#"[{{"op":"test","path":"/data/{k}","value":{raw}}}]"#),
            ),
            PatchErrorKind::Invalid,
        );
        ok(
            jp(
                html_doc,
                &format!(r#"[{{"op":"test","path":"/data/{k}","value":{esc}}}]"#),
            ),
            html_doc,
        );
    }

    // Object key-order case: key order is ignored, leaf strings still match
    // Go HTML-escaped bytes.
    ok(
        jp(
            html_doc,
            r#"[{"op":"test","path":"/data","value":{"gt":"x\u003ey","amp":"a\u0026b","lt":"x\u003cy"}}]"#,
        ),
        html_doc,
    );
    err(
        jp(
            html_doc,
            r#"[{"op":"test","path":"/data","value":{"gt":"x>y","amp":"a&b","lt":"x<y"}}]"#,
        ),
        PatchErrorKind::Invalid,
    );

    // Numeric spelling: -0 vs 0, 1.0 vs 1, exponents.
    let zero_dp = r#"{"spec":{"replicas":0}}"#;
    err(
        jp(
            zero_dp,
            r#"[{"op":"test","path":"/spec/replicas","value":-0},{"op":"replace","path":"/spec/replicas","value":2}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    ok(
        jp(
            zero_dp,
            r#"[{"op":"test","path":"/spec/replicas","value":0},{"op":"replace","path":"/spec/replicas","value":2}]"#,
        ),
        r#"{"spec":{"replicas":2}}"#,
    );
    err(
        jp(
            PA2_DP,
            r#"[{"op":"test","path":"/spec/replicas","value":1.0},{"op":"replace","path":"/spec/replicas","value":3}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    err(
        jp(
            PA2_DP,
            r#"[{"op":"test","path":"/spec/replicas","value":1e0},{"op":"replace","path":"/spec/replicas","value":3}]"#,
        ),
        PatchErrorKind::Invalid,
    );

    // Values added earlier in the same patch keep their client literal bytes.
    ok(
        jp(
            "{}",
            r#"[{"op":"add","path":"/s","value":"a&b"},{"op":"test","path":"/s","value":"a&b"}]"#,
        ),
        r#"{"s":"a&b"}"#,
    );
    err(
        jp(
            "{}",
            r#"[{"op":"add","path":"/s","value":"a&b"},{"op":"test","path":"/s","value":"a\u0026b"}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    ok(
        jp(
            "{}",
            r#"[{"op":"add","path":"/n","value":-0},{"op":"test","path":"/n","value":-0}]"#,
        ),
        r#"{"n":0}"#,
    );
    err(
        jp(
            "{}",
            r#"[{"op":"add","path":"/n","value":-0},{"op":"test","path":"/n","value":0}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    ok(
        jp(
            "{}",
            r#"[{"op":"add","path":"/n","value":1e0},{"op":"test","path":"/n","value":1e0}]"#,
        ),
        r#"{"n":1.0}"#,
    );
    err(
        jp(
            "{}",
            r#"[{"op":"add","path":"/n","value":1e0},{"op":"test","path":"/n","value":1.0}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    err(
        jp(
            "{}",
            r#"[{"op":"add","path":"/n","value":1.00},{"op":"test","path":"/n","value":1.0}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    // deepCopy runs json.Marshal (HTML-escaping `&` -> `\u0026`).
    ok(
        jp(
            "{}",
            r#"[{"op":"add","path":"/s","value":"a&b"},{"op":"copy","from":"/s","path":"/c"},{"op":"test","path":"/c","value":"a\u0026b"}]"#,
        ),
        r#"{"c":"a&b","s":"a&b"}"#,
    );
    err(
        jp(
            "{}",
            r#"[{"op":"add","path":"/s","value":"a&b"},{"op":"copy","from":"/s","path":"/c"},{"op":"test","path":"/c","value":"a&b"}]"#,
        ),
        PatchErrorKind::Invalid,
    );
}

#[test]
fn r3_p2_a_explicit_null_vs_omitted_value() {
    // Explicit `"value": null` creates a non-nil lazyNode with `raw == nil`;
    // a subsequent `test` with omitted `value` (`nil`) fails 422 (v4 patch.go:299, :689).
    err(
        jp(
            PA2_CM,
            r#"[{"op":"add","path":"/data/x","value":null},{"op":"test","path":"/data/x"}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    err(
        jp(
            PA2_CM,
            r#"[{"op":"replace","path":"/data/a","value":null},{"op":"test","path":"/data/a"}]"#,
        ),
        PatchErrorKind::Invalid,
    );
    // Explicit `value: null` matches explicit `value: null`.
    let out = jp(
        PA2_CM,
        r#"[{"op":"add","path":"/data/x","value":null},{"op":"test","path":"/data/x","value":null}]"#,
    )
    .unwrap();
    assert_eq!(doc(&out).get_path("data.x").unwrap().is_null(), true);
    // Omitted `value` stores nil lazyNode, matching both omitted `value` and explicit `null`.
    let out = jp(
        PA2_CM,
        r#"[{"op":"add","path":"/data/x"},{"op":"test","path":"/data/x"}]"#,
    )
    .unwrap();
    assert_eq!(doc(&out).get_path("data.x").unwrap().is_null(), true);
    let out = jp(
        PA2_CM,
        r#"[{"op":"add","path":"/data/x"},{"op":"test","path":"/data/x","value":null}]"#,
    )
    .unwrap();
    assert_eq!(doc(&out).get_path("data.x").unwrap().is_null(), true);
}

#[test]
fn r3_p2_b_copy_limit_charges_go_html_escaped_bytes() {
    // 200_000 '&' encode as 1_200_002 bytes in Go (each '&' -> `\u0026`, 6 bytes).
    // Two copies charge 2_400_004 <= 3_145_728 (pass); three charge 3_600_006 > 3_145_728 (422).
    let amps = "&".repeat(200_000);
    let d = format!(r#"{{"data":{{"s":"{amps}"}}}}"#);
    let two = r#"[{"op":"copy","from":"/data/s","path":"/data/t"},{"op":"copy","from":"/data/s","path":"/data/t"}]"#;
    let three = r#"[{"op":"copy","from":"/data/s","path":"/data/t"},{"op":"copy","from":"/data/s","path":"/data/t"},{"op":"copy","from":"/data/s","path":"/data/t"}]"#;
    jp(&d, two).unwrap();
    let e = err(jp(&d, three), PatchErrorKind::Invalid);
    assert!(
        e.detail().contains("accumulated size increase"),
        "expected copy-limit error, got: {e}"
    );
}

#[test]
fn r3_p2_c_decode_array_before_operation_count_check() {
    // Under Ignore: 10_000 `{}` followed by `1` fails DecodePatch with 400,
    // NOT 413 (apiserver endpoints/handlers/patch.go:414).
    let mut bad = String::from("[");
    for _ in 0..10_000 {
        bad.push_str("{},");
    }
    bad.push_str("1]");
    let e = with_fv(
        PatchKind::JsonPatch,
        None,
        FieldValidation::Ignore,
        "{}",
        &bad,
    )
    .unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::BadRequest, "{e}");
    assert_eq!(e.code(), 400);
    assert!(
        e.detail()
            .contains("cannot unmarshal number into Go value of type jsonpatch.Operation"),
        "{e}"
    );

    // 10_001 well-formed `{}` ops still give 413.
    let mut many = String::from("[");
    for i in 0..10_001 {
        if i > 0 {
            many.push(',');
        }
        many.push_str("{}");
    }
    many.push(']');
    let e = with_fv(
        PatchKind::JsonPatch,
        None,
        FieldValidation::Ignore,
        "{}",
        &many,
    )
    .unwrap_err();
    assert_eq!(e.kind(), PatchErrorKind::RequestEntityTooLarge, "{e}");
    assert_eq!(e.code(), 413);
}

#[test]
fn r3_p2_e_strict_op_diagnostics_include_patch_cause() {
    let p = r#"[{"op":"test","path":"/kind","value":"ConfigMap","extra":1}]"#;
    let e = with_fv(
        PatchKind::JsonPatch,
        None,
        FieldValidation::Strict,
        PA2_CM,
        p,
    )
    .unwrap_err();
    let s = e.to_status();
    assert_eq!((s.code, s.reason.as_str()), (422, "Invalid"));
    let details = s.details.as_deref().expect("details present");
    assert_eq!(details.causes.len(), 1, "causes: {:?}", details.causes);
    let cause = &details.causes[0];
    assert_eq!(cause.field, "patch");
    assert_eq!(cause.reason, "FieldValueInvalid");
    assert!(
        cause.message.starts_with("Invalid value: ")
            && cause
                .message
                .contains(r#"strict decoding error: json patch unknown field "[0].extra""#),
        "cause.message: {}",
        cause.message
    );
    assert!(
        s.message.starts_with(r#" "" is invalid: patch: Invalid value: "#)
            && s.message
                .contains(r#"strict decoding error: json patch unknown field "[0].extra""#),
        "status.message: {}",
        s.message
    );
}
