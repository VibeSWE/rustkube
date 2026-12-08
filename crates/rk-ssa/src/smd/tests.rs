//! Differential tests of the structured-merge-diff engine against
//! hand-checked upstream (`kube-apiserver` v1.37) `managedFields` output.

use rk_api_apps::Deployment;
use rk_api_core::{ConfigMap, Service};
use rk_api_meta::schema::Message;
use rk_api_meta::{FieldsV1, ManagedFieldsEntry, Time};
use rk_dyndoc::ParseLimits;

use super::*;
use crate::registry::{BUILTIN, MessageDescriptor};

fn desc<M: Message>() -> MessageDescriptor {
    MessageDescriptor::new(&BUILTIN, M::MSG).unwrap()
}

fn v(j: &str) -> Value {
    Value::from_json(j.as_bytes(), ParseLimits::default()).unwrap()
}

const NOW: Time = Time::from_unix_seconds(1_700_000_000);

fn cm_target(manager: &str) -> Target<'_> {
    Target {
        descriptor: desc::<ConfigMap>(),
        api_version: "v1",
        kind: "ConfigMap",
        manager,
        subresource: "",
        scope: FieldScope::All,
        now: NOW,
        empty: None,
        registry: None,
    }
}

fn deploy_target<'a>(manager: &'a str, sub: &'a str) -> Target<'a> {
    Target {
        descriptor: desc::<Deployment>(),
        api_version: "apps/v1",
        kind: "Deployment",
        manager,
        subresource: sub,
        scope: if sub == "status" {
            FieldScope::Only(&["status"])
        } else {
            FieldScope::Exclude(&["status"])
        },
        now: NOW,
        empty: None,
        registry: None,
    }
}

/// The `FieldsV1` of `manager`'s entry with `operation`.
fn fields(mf: &[ManagedFieldsEntry], manager: &str, operation: &str) -> String {
    let e = mf
        .iter()
        .find(|e| e.manager == manager && e.operation == operation)
        .unwrap_or_else(|| panic!("no {manager}/{operation} entry in {mf:?}"));
    String::from_utf8(e.fields_v1.as_ref().unwrap().raw().to_vec()).unwrap()
}

fn cm(data: &str) -> Value {
    v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns"}},"data":{data}}}"#
    ))
}

#[test]
fn apply_creates_and_owns_exactly_the_applied_fields() {
    let config = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","labels":{"a":"1"}},"data":{"x":"1","y":"2"}}"#,
    );
    let out = apply(&cm_target("m1"), &v("{}"), &[], &config, false).unwrap();
    assert!(out.changed);
    assert_eq!(out.managed_fields.len(), 1);
    let e = &out.managed_fields[0];
    assert_eq!(
        (
            e.manager.as_str(),
            e.operation.as_str(),
            e.api_version.as_str()
        ),
        ("m1", "Apply", "v1")
    );
    assert_eq!(e.fields_type, "FieldsV1");
    assert_eq!(e.time, Some(NOW));
    assert_eq!(
        fields(&out.managed_fields, "m1", "Apply"),
        r#"{"f:data":{"f:x":{},"f:y":{}},"f:metadata":{"f:labels":{"f:a":{}}}}"#
    );
    assert_eq!(
        out.object.get("data").unwrap().to_json(),
        br#"{"x":"1","y":"2"}"#
    );
}

#[test]
fn conflicts_force_co_ownership_and_pruning() {
    let live0 = v(r#"{"metadata":{"name":"cm","namespace":"ns","uid":"u"}}"#);
    let a1 = apply(
        &cm_target("m1"),
        &live0,
        &[],
        &cm(r#"{"x":"1","y":"2"}"#),
        false,
    )
    .unwrap();
    // m2 changes x: one conflict, upstream message and cause.
    let err = apply(
        &cm_target("m2"),
        &a1.object,
        &a1.managed_fields,
        &cm(r#"{"x":"9","y":"2"}"#),
        false,
    )
    .unwrap_err();
    assert_eq!(err.code(), 409);
    let st = err.status();
    assert_eq!(st.reason, "Conflict");
    assert_eq!(
        st.message,
        "Apply failed with 1 conflict: conflict with \"m1\": .data.x"
    );
    let causes = &st.details.as_ref().unwrap().causes;
    assert_eq!(causes.len(), 1);
    assert_eq!(causes[0].reason, "FieldManagerConflict");
    assert_eq!(causes[0].message, "conflict with \"m1\"");
    assert_eq!(causes[0].field, ".data.x");
    assert_eq!(
        conflicts_of(&err),
        vec![Conflict {
            manager: "\"m1\"".to_owned(),
            path: ".data.x".to_owned()
        }]
    );
    // Same value for y: shared ownership, no conflict.
    let a2 = apply(
        &cm_target("m2"),
        &a1.object,
        &a1.managed_fields,
        &cm(r#"{"y":"2"}"#),
        false,
    )
    .unwrap();
    assert!(!a2.changed);
    assert_eq!(
        fields(&a2.managed_fields, "m2", "Apply"),
        r#"{"f:data":{"f:y":{}}}"#
    );
    assert_eq!(
        fields(&a2.managed_fields, "m1", "Apply"),
        r#"{"f:data":{"f:x":{},"f:y":{}}}"#
    );
    // Force: m2 takes x from m1.
    let a3 = apply(
        &cm_target("m2"),
        &a2.object,
        &a2.managed_fields,
        &cm(r#"{"x":"9","y":"2"}"#),
        true,
    )
    .unwrap();
    assert_eq!(
        fields(&a3.managed_fields, "m1", "Apply"),
        r#"{"f:data":{"f:y":{}}}"#
    );
    assert_eq!(
        fields(&a3.managed_fields, "m2", "Apply"),
        r#"{"f:data":{"f:x":{},"f:y":{}}}"#
    );
    assert_eq!(
        a3.object.get("data").unwrap().to_json(),
        br#"{"x":"9","y":"2"}"#
    );
    // m1 drops y: still owned by m2, so it stays; m1's entry is gone.
    let bare =
        v(r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"}}"#);
    let a4 = apply(
        &cm_target("m1"),
        &a3.object,
        &a3.managed_fields,
        &bare,
        false,
    )
    .unwrap();
    assert!(a4.managed_fields.iter().all(|e| e.manager != "m1"));
    assert_eq!(
        a4.object.get("data").unwrap().to_json(),
        br#"{"x":"9","y":"2"}"#
    );
    // m2 drops y: nobody else owns it, so it is pruned.
    let a5 = apply(
        &cm_target("m2"),
        &a4.object,
        &a4.managed_fields,
        &cm(r#"{"x":"9"}"#),
        false,
    )
    .unwrap();
    assert_eq!(a5.object.get("data").unwrap().to_json(), br#"{"x":"9"}"#);
    assert_eq!(
        fields(&a5.managed_fields, "m2", "Apply"),
        r#"{"f:data":{"f:x":{}}}"#
    );
}

#[test]
fn multiple_conflicts_render_like_upstream() {
    let a1 = apply(
        &cm_target("m1"),
        &v("{}"),
        &[],
        &cm(r#"{"x":"1","y":"2"}"#),
        false,
    )
    .unwrap();
    let err = apply(
        &cm_target("m2"),
        &a1.object,
        &a1.managed_fields,
        &cm(r#"{"x":"8","y":"9"}"#),
        false,
    )
    .unwrap_err();
    assert_eq!(
        err.status().message,
        "Apply failed with 2 conflicts: conflicts with \"m1\":\n- .data.x\n- .data.y"
    );
    assert_eq!(err.status().details.as_ref().unwrap().causes.len(), 2);
}

#[test]
fn associative_lists_with_key_defaults() {
    let config = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},
        "spec":{"replicas":2,"selector":{"matchLabels":{"app":"a"}},
          "template":{"metadata":{"labels":{"app":"a"}},
            "spec":{"containers":[{"name":"app","image":"nginx","ports":[{"containerPort":80}]}]}}}}"#,
    );
    let out = apply(&deploy_target("kubectl", ""), &v("{}"), &[], &config, false).unwrap();
    assert_eq!(
        fields(&out.managed_fields, "kubectl", "Apply"),
        concat!(
            r#"{"f:spec":{"f:replicas":{},"f:selector":{},"f:template":{"f:metadata":{"f:labels":{"f:app":{}}},"#,
            r#""f:spec":{"f:containers":{"k:{\"name\":\"app\"}":{".":{},"f:image":{},"f:name":{},"#,
            r#""f:ports":{"k:{\"containerPort\":80,\"protocol\":\"TCP\"}":{".":{},"f:containerPort":{}}}}}}}}}"#
        )
    );
    // A second applier adds a sidecar without touching `app`.
    let side = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},
        "spec":{"template":{"spec":{"containers":[{"name":"side","image":"busybox"}]}}}}"#,
    );
    let out2 = apply(
        &deploy_target("other", ""),
        &out.object,
        &out.managed_fields,
        &side,
        false,
    )
    .unwrap();
    let cs = out2
        .object
        .get("spec")
        .and_then(|s| s.get("template"))
        .and_then(|s| s.get("spec"))
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_list)
        .unwrap();
    assert_eq!(cs.len(), 2);
    assert_eq!(cs[0].get("name").unwrap().as_str(), Some("app"));
    assert_eq!(cs[1].get("name").unwrap().as_str(), Some("side"));
    // Duplicate keys and key-less elements fail typed conversion (500).
    let dup = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},
        "spec":{"template":{"spec":{"containers":[{"name":"a"},{"name":"a"}]}}}}"#,
    );
    let err = apply(&deploy_target("x", ""), &v("{}"), &[], &dup, false).unwrap_err();
    assert_eq!(err.code(), 500, "{err}");
    assert!(
        err.status()
            .message
            .starts_with("failed to create typed patch object (/d; apps/v1, Kind=Deployment): "),
        "{err}"
    );
}

#[test]
fn sets_and_granular_maps() {
    let config = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","finalizers":["b","a"],"annotations":{}}}"#,
    );
    let out = apply(&cm_target("m"), &v("{}"), &[], &config, false).unwrap();
    assert_eq!(
        fields(&out.managed_fields, "m", "Apply"),
        r#"{"f:metadata":{"f:annotations":{},"f:finalizers":{"v:\"a\"":{},"v:\"b\"":{}}}}"#
    );
}

#[test]
fn invalid_configurations() {
    let wrong = v(r#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"cm"}}"#);
    let err = apply(&cm_target("m"), &v("{}"), &[], &wrong, false).unwrap_err();
    assert_eq!(err.code(), 400);
    assert_eq!(
        err.status().message,
        "invalid object type: /v1, Kind=Secret"
    );
    let unknown = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"},"bogus":1}"#,
    );
    let err = apply(&cm_target("m"), &v("{}"), &[], &unknown, false).unwrap_err();
    assert_eq!(err.code(), 500);
    assert_eq!(
        err.status().message,
        "failed to create typed patch object (ns/cm; /v1, Kind=ConfigMap): .bogus: field not declared in schema"
    );
    let mf =
        v(r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","managedFields":[]}}"#);
    let err = apply(&cm_target("m"), &v("{}"), &[], &mf, false).unwrap_err();
    assert_eq!(err.code(), 400);
    assert_eq!(err.status().message, "metadata.managedFields must be nil");
}

fn update<'a>(
    t: &Target<'_>,
    live: &'a Value,
    live_managed: &'a [ManagedFieldsEntry],
    uid: &'a str,
    new: &'a Value,
) -> Vec<ManagedFieldsEntry> {
    let input = UpdateInput {
        live,
        live_managed,
        live_uid: uid,
        new,
        new_managed: &[],
    };
    match track_update(t, &input) {
        Tracked::Managed(m) => m,
        Tracked::Untouched => panic!("untouched"),
    }
}

#[test]
fn update_tracking_and_stealing_from_appliers() {
    // Create (live uid empty) is always tracked.
    let created = cm(r#"{"x":"1"}"#);
    let mf = update(&cm_target("kubectl-create"), &v("{}"), &[], "", &created);
    assert_eq!(mf.len(), 1);
    assert_eq!(mf[0].operation, "Update");
    assert_eq!(mf[0].api_version, "v1");
    assert_eq!(
        fields(&mf, "kubectl-create", "Update"),
        r#"{"f:data":{".":{},"f:x":{}}}"#
    );
    // An update of an untracked live object stays untracked.
    assert!(update(&cm_target("u"), &created, &[], "uid", &cm(r#"{"x":"2"}"#)).is_empty());
    // Apply x, then an Update changes it: ownership moves to the updater,
    // and the next non-forced apply of x conflicts with it.
    let a1 = apply(&cm_target("m1"), &v("{}"), &[], &cm(r#"{"x":"1"}"#), false).unwrap();
    let edited = cm(r#"{"x":"2"}"#);
    let mf = update(
        &cm_target("kubectl-edit"),
        &a1.object,
        &a1.managed_fields,
        "uid",
        &edited,
    );
    assert!(mf.iter().all(|e| e.manager != "m1"), "{mf:?}");
    assert_eq!(
        fields(&mf, "kubectl-edit", "Update"),
        r#"{"f:data":{"f:x":{}}}"#
    );
    let err = apply(&cm_target("m1"), &edited, &mf, &cm(r#"{"x":"1"}"#), false).unwrap_err();
    assert_eq!(
        err.status().message,
        "Apply failed with 1 conflict: conflict with \"kubectl-edit\" using v1: .data.x"
    );
    // A no-op update changes nothing (and does not touch the time).
    let same = update(&cm_target("kubectl-edit"), &edited, &mf, "uid", &edited);
    assert_eq!(same, mf);
}

#[test]
fn reset_marker_and_status_isolation() {
    let a1 = apply(&cm_target("m1"), &v("{}"), &[], &cm(r#"{"x":"1"}"#), false).unwrap();
    let input = UpdateInput {
        live: &a1.object,
        live_managed: &a1.managed_fields,
        live_uid: "uid",
        new: &a1.object,
        new_managed: &[ManagedFieldsEntry::default()],
    };
    assert!(is_reset(input.new_managed));
    assert_eq!(
        track_update(&cm_target("u"), &input),
        Tracked::Managed(Vec::new())
    );
    // A status write owns only status, under subresource `status`.
    let live =
        v(r#"{"metadata":{"name":"d","uid":"u"},"spec":{"replicas":1},"status":{"replicas":1}}"#);
    let base = apply(
        &deploy_target("ctl", ""),
        &live,
        &[],
        &v(r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"replicas":1}}"#),
        false,
    )
    .unwrap();
    let new =
        v(r#"{"metadata":{"name":"d","uid":"u"},"spec":{"replicas":5},"status":{"replicas":3}}"#);
    let mf = update(
        &deploy_target("kcm", "status"),
        &base.object,
        &base.managed_fields,
        "u",
        &new,
    );
    let e = mf.iter().find(|e| e.manager == "kcm").unwrap();
    assert_eq!(e.subresource, "status");
    assert_eq!(
        fields(&mf, "kcm", "Update"),
        r#"{"f:status":{"f:replicas":{}}}"#
    );
    // The spec change was not this write's: ctl keeps spec.replicas.
    assert_eq!(
        fields(&mf, "ctl", "Apply"),
        r#"{"f:spec":{"f:replicas":{}}}"#
    );
}

#[test]
fn update_managers_are_capped() {
    let mut live = cm("{}");
    let mut mf = apply(&cm_target("a"), &v("{}"), &[], &live, false)
        .unwrap()
        .managed_fields;
    for i in 0..12 {
        let mut t = cm_target("");
        let name = format!("u{i:02}");
        t.manager = &name;
        t.now = Time::from_unix_seconds(1_700_000_000 + i64::from(i));
        let new = cm(&format!(r#"{{"k{i}":"v"}}"#));
        let new = {
            let mut merged = live.clone();
            let data = merged
                .as_map_mut()
                .unwrap()
                .entry("data".to_owned())
                .or_insert(Value::Map(Default::default()));
            data.as_map_mut()
                .unwrap()
                .extend(new.get("data").unwrap().as_map().unwrap().clone());
            merged
        };
        mf = update(&t, &live, &mf, "uid", &new);
        live = new;
    }
    let updaters = mf.iter().filter(|e| e.operation == "Update").count();
    assert_eq!(updaters, MAX_UPDATE_MANAGERS);
    assert!(mf.iter().any(|e| e.manager == ANCIENT_CHANGES), "{mf:?}");
}

#[test]
fn fields_v1_round_trip() {
    let raw = br#"{"f:metadata":{"f:labels":{".":{},"f:a":{}}},"f:spec":{"f:containers":{"k:{\"name\":\"app\"}":{".":{},"f:image":{}}},"f:finalizers":{"v:\"x\"":{}},"f:list":{"i:0":{}}}}"#;
    let set = FieldSet::from_fields_v1(raw).unwrap();
    assert_eq!(set.to_fields_v1(), raw.to_vec());
    let paths: Vec<String> = set.paths().iter().map(ToString::to_string).collect();
    assert!(
        paths.contains(&".spec.containers[name=\"app\"].image".to_owned()),
        "{paths:?}"
    );
    let fv = FieldsV1::new(set.to_fields_v1());
    assert!(!fv.is_zero());
}

/// PA-4: entries versioned in another API group cannot be converted by
/// upstream's per-group field manager (`IsMissingVersionError`), so every
/// write drops them instead of conflicting; same-group entries still
/// conflict.
#[test]
fn other_group_managers_are_dropped_not_conflicting() {
    let entry =
        |manager: &str, operation: &str, api_version: &str, fields_v1: &str| ManagedFieldsEntry {
            manager: manager.into(),
            operation: operation.into(),
            api_version: api_version.into(),
            time: Some(Time::from_unix_seconds(1)),
            fields_type: "FieldsV1".into(),
            fields_v1: Some(FieldsV1::new(fields_v1.as_bytes().to_vec())),
            subresource: String::new(),
        };
    let live = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns","uid":"u1"},"data":{"x":"1","y":"1"}}"#,
    );
    let live_managed = [
        entry(
            "other",
            "Update",
            "events.k8s.io/v1",
            r#"{"f:data":{"f:x":{}}}"#,
        ),
        entry("same", "Update", "v1", r#"{"f:data":{"f:y":{}}}"#),
    ];
    let names = |mf: &[ManagedFieldsEntry]| -> Vec<String> {
        mf.iter()
            .map(|e| format!("{}@{}", e.manager, e.api_version))
            .collect()
    };

    // Apply changing `x` (owned only by the other group): no conflict.
    let out = apply(
        &cm_target("m"),
        &live,
        &live_managed,
        &cm(r#"{"x":"2"}"#),
        false,
    )
    .unwrap();
    assert_eq!(names(&out.managed_fields), ["m@v1", "same@v1"]);

    // Apply changing `y` (owned in the same group) still conflicts.
    let err = apply(
        &cm_target("m"),
        &live,
        &live_managed,
        &cm(r#"{"y":"2"}"#),
        false,
    )
    .unwrap_err();
    assert_eq!(
        err.into_status().message,
        "Apply failed with 1 conflict: conflict with \"same\" using v1: .data.y"
    );

    // A non-apply update drops the other group's entry as well.
    let mf = update(
        &cm_target("u"),
        &live,
        &live_managed,
        "u1",
        &cm(r#"{"x":"3","y":"1"}"#),
    );
    assert_eq!(names(&mf), ["same@v1", "u@v1"]);
}

// ---------------------------------------------------------------------------
// Astra 6.2 R1 regressions
// ---------------------------------------------------------------------------

fn svc_target(manager: &str) -> Target<'_> {
    Target {
        descriptor: desc::<Service>(),
        api_version: "v1",
        kind: "Service",
        manager,
        subresource: "",
        scope: FieldScope::Exclude(&["status"]),
        now: NOW,
        empty: None,
        registry: None,
    }
}

/// [P1-3] The first apply onto an existing object without managed fields
/// (legacy, or reset with `[]` / `[{}]`) conflicts with `before-first-apply`.
#[test]
fn first_apply_on_unmanaged_object_records_before_first_apply() {
    let live = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns","uid":"u1","labels":{"l":"1"}},"data":{"x":"1","y":"2"}}"#,
    );
    let err = apply(&cm_target("m2"), &live, &[], &cm(r#"{"x":"9"}"#), false).unwrap_err();
    assert_eq!(err.code(), 409, "{err}");
    assert_eq!(
        err.status().message,
        "Apply failed with 1 conflict: conflict with \"before-first-apply\" using v1: .data.x"
    );
    // An apply that agrees with the live values only shares them.
    let out = apply(&cm_target("m2"), &live, &[], &cm(r#"{"x":"1"}"#), false).unwrap();
    assert!(!out.changed);
    assert_eq!(
        fields(&out.managed_fields, BEFORE_FIRST_APPLY, "Update"),
        r#"{"f:data":{".":{},"f:x":{},"f:y":{}},"f:metadata":{"f:labels":{".":{},"f:l":{}}}}"#
    );
    let e = out
        .managed_fields
        .iter()
        .find(|e| e.manager == BEFORE_FIRST_APPLY)
        .unwrap();
    // `managedFieldsUpdater.Update` stamps the synthesized entry.
    assert_eq!((e.api_version.as_str(), e.time), ("v1", Some(NOW)));
    assert_eq!(
        fields(&out.managed_fields, "m2", "Apply"),
        r#"{"f:data":{"f:x":{}}}"#
    );
    // Forcing transfers the field from `before-first-apply`.
    let out = apply(&cm_target("m2"), &live, &[], &cm(r#"{"x":"9"}"#), true).unwrap();
    assert_eq!(
        fields(&out.managed_fields, BEFORE_FIRST_APPLY, "Update"),
        r#"{"f:data":{".":{},"f:y":{}},"f:metadata":{"f:labels":{".":{},"f:l":{}}}}"#
    );
    // A create (no uid) records nothing for `before-first-apply`.
    let out = apply(&cm_target("m"), &v("{}"), &[], &cm(r#"{"x":"1"}"#), false).unwrap();
    assert!(
        out.managed_fields
            .iter()
            .all(|e| e.manager != BEFORE_FIRST_APPLY)
    );
}

/// The typed empty object is the `before-first-apply` base: fields equal to
/// their zero value are not claimed.
#[test]
fn before_first_apply_uses_the_empty_object() {
    let empty = v(r#"{"metadata":{},"data":{"z":""}}"#);
    let mut t = cm_target("m");
    t.empty = Some(&empty);
    let live = v(r#"{"metadata":{"name":"cm","uid":"u"},"data":{"x":"1","z":""}}"#);
    let out = apply(&t, &live, &[], &cm(r#"{"x":"1"}"#), false).unwrap();
    assert_eq!(
        fields(&out.managed_fields, BEFORE_FIRST_APPLY, "Update"),
        r#"{"f:data":{"f:x":{}}}"#
    );
}

fn env_deployment(n: usize, changed: Option<usize>) -> Value {
    let env: Vec<String> = (0..n)
        .map(|i| {
            let val = if changed == Some(i) { "x" } else { "v" };
            format!(r#"{{"name":"E{i:05}","value":"{val}"}}"#)
        })
        .collect();
    v(&format!(
        r#"{{"apiVersion":"apps/v1","kind":"Deployment","metadata":{{"name":"d"}},"spec":{{"template":{{"spec":{{"containers":[{{"name":"app","env":[{}]}}]}}}}}}}}"#,
        env.join(",")
    ))
}

/// Path-element comparisons of validating, field-setting, merging and
/// comparing `n` distinct env vars.
fn list_walk_comparisons(n: usize) -> u64 {
    let d = desc::<Deployment>();
    let (reg, ty) = (d.registry(), super::schema::root(d.registry(), d.msg()));
    let live = env_deployment(n, None);
    let new = env_deployment(n, Some(n / 2));
    super::fieldset::PE_COMPARISONS.with(|c| c.set(0));
    let mut w = super::walk::ToSet::new(reg);
    w.walk(ty, &new, &mut Vec::new());
    assert!(w.errs.is_empty(), "{:?}", w.errs);
    let merged = super::walk::merge(reg, ty, Some(&live), Some(&new)).unwrap();
    let cmp = super::walk::compare(reg, ty, &live, &merged);
    assert!(!cmp.modified.is_empty());
    let _ = super::walk::to_field_set(reg, ty, &merged);
    super::fieldset::PE_COMPARISONS.with(core::cell::Cell::get)
}

/// [P1-5] Associative-list duplicate detection, merge and compare use keyed
/// lookups: doubling the distinct entries roughly doubles the comparisons
/// (`n log n`, ~2.25x) instead of quadrupling them (`n²`).
#[test]
fn associative_list_walks_scale_linearithmically() {
    let small = list_walk_comparisons(256);
    let large = list_walk_comparisons(512);
    assert!(small > 0);
    assert!(
        large * 10 < small * 30,
        "256 -> {small}, 512 -> {large} comparisons (ratio {:.2})",
        large as f64 / small as f64
    );
}

fn env_of(o: &Value) -> Vec<Value> {
    o.get("spec")
        .and_then(|s| s.get("template"))
        .and_then(|s| s.get("spec"))
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_list)
        .and_then(|c| c.first())
        .and_then(|c| c.get("env"))
        .and_then(Value::as_list)
        .map(<[Value]>::to_vec)
        .unwrap_or_default()
}

fn dep_env(env: &str) -> Value {
    v(&format!(
        r#"{{"apiVersion":"apps/v1","kind":"Deployment","metadata":{{"name":"d","uid":"u"}},"spec":{{"template":{{"spec":{{"containers":[{{"name":"app","env":{env}}}]}}}}}}}}"#
    ))
}

/// [P2-6] A duplicate group is compared as an ordered unit and an apply
/// replaces it as a whole.
#[test]
fn duplicate_associative_keys_compare_and_merge_as_a_group() {
    let d = desc::<Deployment>();
    let (reg, ty) = (d.registry(), super::schema::root(d.registry(), d.msg()));
    let dups =
        dep_env(r#"[{"name":"A","value":"1"},{"name":"A","value":"2"},{"name":"B","value":"b"}]"#);
    // Unchanged duplicates are no change at all.
    let c = super::walk::compare(reg, ty, &dups, &dups);
    assert!(c.changed().is_empty() && c.removed.is_empty(), "{c:?}");
    // A reordered group is modified as a unit (no per-field diff).
    let swapped =
        dep_env(r#"[{"name":"A","value":"2"},{"name":"A","value":"1"},{"name":"B","value":"b"}]"#);
    let c = super::walk::compare(reg, ty, &dups, &swapped);
    let paths: Vec<String> = c.modified.paths().iter().map(ToString::to_string).collect();
    assert_eq!(
        paths,
        [r#".spec.template.spec.containers[name="app"].env[name="A"]"#]
    );
    assert!(c.added.is_empty());
    // The live object owns the duplicated element itself, not its fields.
    let set = super::walk::to_field_set(reg, ty, &dups);
    let env_set: Vec<String> = set
        .paths()
        .iter()
        .map(ToString::to_string)
        .filter(|p| p.contains(".env["))
        .collect();
    assert_eq!(
        env_set,
        [
            r#".spec.template.spec.containers[name="app"].env[name="A"]"#,
            r#".spec.template.spec.containers[name="app"].env[name="B"]"#,
            r#".spec.template.spec.containers[name="app"].env[name="B"].name"#,
            r#".spec.template.spec.containers[name="app"].env[name="B"].value"#,
        ]
    );
    // An unchanged PUT steals nothing from the applier.
    let owner = vec![ManagedFieldsEntry {
        manager: "m1".into(),
        operation: "Apply".into(),
        api_version: "apps/v1".into(),
        time: Some(NOW),
        fields_type: "FieldsV1".into(),
        fields_v1: Some(FieldsV1::new(
            br#"{"f:spec":{"f:template":{"f:spec":{"f:containers":{"k:{\"name\":\"app\"}":{"f:env":{"k:{\"name\":\"A\"}":{}}}}}}}}"#.to_vec(),
        )),
        subresource: String::new(),
    }];
    let mf = update(&deploy_target("kubectl", ""), &dups, &owner, "u", &dups);
    assert_eq!(mf, owner);
    // Applying the key replaces the whole group with the configured item.
    let live = dep_env(
        r#"[{"name":"A","value":"1","valueFrom":{"fieldRef":{"fieldPath":"metadata.name"}}},{"name":"A","value":"2"},{"name":"B","value":"b"}]"#,
    );
    let config = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"template":{"spec":{"containers":[{"name":"app","env":[{"name":"A","value":"3"}]}]}}}}"#,
    );
    let merged = super::walk::merge(reg, ty, Some(&live), Some(&config)).unwrap();
    assert_eq!(
        env_of(&merged),
        [
            v(r#"{"name":"A","value":"3"}"#),
            v(r#"{"name":"B","value":"b"}"#)
        ]
    );
    // Duplicates the configuration does not mention are kept as they are.
    let other = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"template":{"spec":{"containers":[{"name":"app","env":[{"name":"C","value":"c"}]}]}}}}"#,
    );
    let merged = super::walk::merge(reg, ty, Some(&live), Some(&other)).unwrap();
    let names: Vec<String> = env_of(&merged)
        .iter()
        .map(|e| e.get("name").and_then(Value::as_str).unwrap().to_owned())
        .collect();
    assert_eq!(names, ["A", "A", "B", "C"]);
}

/// [P2-7] Children of atomic structs, maps and lists are validated even
/// though ownership stops at the atomic field.
#[test]
fn atomic_values_are_validated_recursively() {
    let bad_selector = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"selector":{"matchLabelz":{"app":"a"}}}}"#,
    );
    let err = apply(&deploy_target("m", ""), &v("{}"), &[], &bad_selector, false).unwrap_err();
    assert_eq!(err.code(), 500, "{err}");
    assert_eq!(
        err.status().message,
        "failed to create typed patch object (/d; apps/v1, Kind=Deployment): .spec.selector.matchLabelz: field not declared in schema"
    );
    let bad_type = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"selector":{"matchLabels":{"app":1}}}}"#,
    );
    let err = apply(&deploy_target("m", ""), &v("{}"), &[], &bad_type, false).unwrap_err();
    assert!(
        err.status()
            .message
            .ends_with(".spec.selector.matchLabels.app: expected string, got int64"),
        "{err}"
    );
    let bad_toleration = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"template":{"spec":{"tolerations":[{"key":"k"},{"bogus":true}]}}}}"#,
    );
    let err = apply(
        &deploy_target("m", ""),
        &v("{}"),
        &[],
        &bad_toleration,
        false,
    )
    .unwrap_err();
    assert!(
        err.status()
            .message
            .ends_with(".spec.template.spec.tolerations[1].bogus: field not declared in schema"),
        "{err}"
    );
    // A valid atomic value is still owned only at the atomic field.
    let ok = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"selector":{"matchLabels":{"app":"a"}}}}"#,
    );
    let out = apply(&deploy_target("m", ""), &v("{}"), &[], &ok, false).unwrap();
    assert_eq!(
        fields(&out.managed_fields, "m", "Apply"),
        r#"{"f:spec":{"f:selector":{}}}"#
    );
}

/// [P2-8] Required list-map keys default to their published zero value.
#[test]
fn list_keys_default_to_required_zero_values() {
    let config = v(
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{"ports":[{"protocol":"TCP","targetPort":80}]}}"#,
    );
    let out = apply(&svc_target("m"), &v("{}"), &[], &config, false).unwrap();
    assert_eq!(
        fields(&out.managed_fields, "m", "Apply"),
        r#"{"f:spec":{"f:ports":{"k:{\"port\":0,\"protocol\":\"TCP\"}":{".":{},"f:protocol":{},"f:targetPort":{}}}}}"#
    );
    // `protocol` falls back to its `+default` marker, `port` to `0`.
    let config = v(
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{"ports":[{"name":"web"}]}}"#,
    );
    let out = apply(&svc_target("m"), &v("{}"), &[], &config, false).unwrap();
    assert!(
        fields(&out.managed_fields, "m", "Apply")
            .contains(r#"k:{\"port\":0,\"protocol\":\"TCP\"}"#),
        "{:?}",
        out.managed_fields
    );
    let config = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"template":{"spec":{"containers":[{"name":"app","ports":[{"protocol":"UDP"}]}]}}}}"#,
    );
    let out = apply(&deploy_target("m", ""), &v("{}"), &[], &config, false).unwrap();
    assert!(
        fields(&out.managed_fields, "m", "Apply")
            .contains(r#"k:{\"containerPort\":0,\"protocol\":\"UDP\"}"#),
        "{:?}",
        out.managed_fields
    );
}

fn update_entry(manager: &str, secs: i64, fields_v1: &str) -> ManagedFieldsEntry {
    ManagedFieldsEntry {
        manager: manager.into(),
        operation: "Update".into(),
        api_version: "v1".into(),
        time: Some(Time::from_unix_seconds(secs)),
        fields_type: "FieldsV1".into(),
        fields_v1: Some(FieldsV1::new(fields_v1.as_bytes().to_vec())),
        subresource: String::new(),
    }
}

/// [P2-13] On a fixed-second clock an existing `ancient-changes` bucket
/// sorted among the oldest updaters is never deleted by compaction.
#[test]
fn ancient_changes_bucket_survives_compaction_on_a_fixed_clock() {
    let secs = NOW.unix_seconds();
    // `a` sorts before `ancient-changes`, which sorts before `b`..`j`.
    let mut mf = vec![
        update_entry("a", secs, r#"{"f:data":{"f:a":{}}}"#),
        update_entry(ANCIENT_CHANGES, secs, r#"{"f:data":{"f:old":{}}}"#),
    ];
    let mut data = String::from(r#""a":"1","old":"1""#);
    for c in 'b'..='j' {
        mf.push(update_entry(
            &c.to_string(),
            secs,
            &format!(r#"{{"f:data":{{"f:{c}":{{}}}}}}"#),
        ));
        data.extend([',', '"', c, '"', ':', '"', '1', '"']);
    }
    let live = cm(&format!("{{{data}}}"));
    let new = cm(&format!(r#"{{{data},"k":"1"}}"#));
    let out = update(&cm_target("k"), &live, &mf, "uid", &new);
    let updaters: Vec<&str> = out
        .iter()
        .filter(|e| e.operation == "Update")
        .map(|e| e.manager.as_str())
        .collect();
    assert_eq!(updaters.len(), MAX_UPDATE_MANAGERS, "{updaters:?}");
    let bucket = fields(&out, ANCIENT_CHANGES, "Update");
    assert!(bucket.contains(r#""f:old""#), "{bucket}");
    // The two oldest regular updaters after `a` were folded in.
    assert!(
        bucket.contains(r#""f:b""#) && bucket.contains(r#""f:c""#),
        "{bucket}"
    );
    assert!(
        updaters.contains(&"a") && updaters.contains(&"k"),
        "{updaters:?}"
    );
}

/// [P2-14] A request `managedFields` with a malformed `FieldsV1` key is
/// rejected as a whole: the update falls back to the live ownership.
#[test]
fn malformed_fields_v1_falls_back_to_live_ownership() {
    let a1 = apply(&cm_target("m1"), &v("{}"), &[], &cm(r#"{"x":"1"}"#), false).unwrap();
    let mut bad = a1.managed_fields.clone();
    bad[0].fields_v1 = Some(FieldsV1::new(br#"{"f-data":{"f:x":{}}}"#.to_vec()));
    let input = UpdateInput {
        live: &a1.object,
        live_managed: &a1.managed_fields,
        live_uid: "uid",
        new: &a1.object,
        new_managed: &bad,
    };
    assert_eq!(
        track_update(&cm_target("u"), &input),
        Tracked::Managed(a1.managed_fields.clone())
    );
}

#[test]
fn explicit_empty_managed_fields_detection() {
    assert!(explicit_empty_managed_fields(
        br#"{"metadata":{"name":"a","managedFields":[]}}"#
    ));
    assert!(explicit_empty_managed_fields(
        br#"{"metadata":{"managedFields" : [ ] }, "data":{}}"#
    ));
    assert!(!explicit_empty_managed_fields(
        br#"{"metadata":{"name":"a"}}"#
    ));
    assert!(!explicit_empty_managed_fields(
        br#"{"metadata":{"managedFields":null}}"#
    ));
    assert!(!explicit_empty_managed_fields(
        br#"{"metadata":{"managedFields":[{}]}}"#
    ));
    assert!(!explicit_empty_managed_fields(
        br#"{"data":{"managedFields":[]}}"#
    ));
}

/// [P2-10] `Scale` ownership mapping (`ScaleHandler`).
#[test]
fn scale_ownership_round_trip() {
    let parent = vec![
        ManagedFieldsEntry {
            manager: "apply_test".into(),
            operation: "Apply".into(),
            api_version: "apps/v1".into(),
            time: Some(NOW),
            fields_type: "FieldsV1".into(),
            fields_v1: Some(FieldsV1::new(
                br#"{"f:spec":{"f:replicas":{},"f:template":{}}}"#.to_vec(),
            )),
            subresource: String::new(),
        },
        ManagedFieldsEntry {
            manager: "other".into(),
            operation: "Update".into(),
            api_version: "apps/v1".into(),
            time: Some(NOW),
            fields_type: "FieldsV1".into(),
            fields_v1: Some(FieldsV1::new(br#"{"f:metadata":{"f:labels":{}}}"#.to_vec())),
            subresource: String::new(),
        },
    ];
    let scale = scale_to_subresource(&parent, "apps/v1", &["spec", "replicas"]).unwrap();
    assert_eq!(scale.len(), 1);
    assert_eq!(scale[0].manager, "apply_test");
    assert_eq!(scale[0].api_version, SCALE_API_VERSION);
    assert_eq!(
        scale[0].fields_v1.as_ref().unwrap().raw(),
        br#"{"f:spec":{"f:replicas":{}}}"#
    );
    // A forced `Scale` apply by `apply_scale` took the replicas.
    let after = vec![ManagedFieldsEntry {
        manager: "apply_scale".into(),
        operation: "Apply".into(),
        api_version: SCALE_API_VERSION.into(),
        time: Some(NOW),
        fields_type: "FieldsV1".into(),
        fields_v1: Some(FieldsV1::new(br#"{"f:spec":{"f:replicas":{}}}"#.to_vec())),
        subresource: "scale".into(),
    }];
    let back = scale_from_subresource(&parent, &after, "apps/v1", &["spec", "replicas"]).unwrap();
    assert_eq!(
        fields(&back, "apply_test", "Apply"),
        r#"{"f:spec":{"f:template":{}}}"#
    );
    assert_eq!(
        fields(&back, "apply_scale", "Apply"),
        r#"{"f:spec":{"f:replicas":{}}}"#
    );
    let e = back.iter().find(|e| e.manager == "apply_scale").unwrap();
    assert_eq!(
        (e.api_version.as_str(), e.subresource.as_str()),
        ("apps/v1", "scale")
    );
    assert_eq!(
        fields(&back, "other", "Update"),
        r#"{"f:metadata":{"f:labels":{}}}"#
    );
}

// ---------------------------------------------------------------------------
// Astra 6.2 R2 regressions
// ---------------------------------------------------------------------------

fn names_of(env: &[Value]) -> Vec<String> {
    env.iter()
        .map(|e| e.get("name").and_then(Value::as_str).unwrap().to_owned())
        .collect()
}

fn dep_entry(manager: &str, operation: &str, fields_v1: &str) -> ManagedFieldsEntry {
    ManagedFieldsEntry {
        manager: manager.into(),
        operation: operation.into(),
        api_version: "apps/v1".into(),
        time: Some(NOW),
        fields_type: "FieldsV1".into(),
        fields_v1: Some(FieldsV1::new(fields_v1.as_bytes().to_vec())),
        subresource: String::new(),
    }
}

fn env_config(env: &str) -> Value {
    v(&format!(
        r#"{{"apiVersion":"apps/v1","kind":"Deployment","metadata":{{"name":"d"}},"spec":{{"template":{{"spec":{{"containers":[{{"name":"app","env":{env}}}]}}}}}}}}"#
    ))
}

/// [R2 P2-6] Writing `[B]` over live `[A, A, B]` removes the duplicate
/// group `A` (`compare.go`): the updater takes no ownership of the absent
/// `A`, so another manager can reintroduce it without a conflict.
#[test]
fn deleting_a_duplicate_group_marks_it_removed() {
    let d = desc::<Deployment>();
    let (reg, ty) = (d.registry(), super::schema::root(d.registry(), d.msg()));
    let live =
        dep_env(r#"[{"name":"A","value":"1"},{"name":"A","value":"2"},{"name":"B","value":"b"}]"#);
    let new = dep_env(r#"[{"name":"B","value":"b"}]"#);
    let a = r#".spec.template.spec.containers[name="app"].env[name="A"]"#;
    let c = super::walk::compare(reg, ty, &live, &new);
    let removed: Vec<String> = c.removed.paths().iter().map(ToString::to_string).collect();
    assert_eq!(removed, [a], "{c:?}");
    assert!(c.modified.is_empty() && c.added.is_empty(), "{c:?}");
    // A duplicate group collapsing to one item: removed group, added item.
    let one = dep_env(r#"[{"name":"A","value":"1"},{"name":"B","value":"b"}]"#);
    let c = super::walk::compare(reg, ty, &live, &one);
    assert!(
        c.removed.paths().iter().any(|p| p.to_string() == a),
        "{c:?}"
    );
    assert!(c.modified.is_empty(), "{c:?}");
    let owner = vec![dep_entry(
        "m1",
        "Apply",
        r#"{"f:spec":{"f:template":{"f:spec":{"f:containers":{"k:{\"name\":\"app\"}":{"f:env":{"k:{\"name\":\"A\"}":{},"k:{\"name\":\"B\"}":{".":{},"f:name":{},"f:value":{}}}}}}}}}"#,
    )];
    let mf = update(&deploy_target("u", ""), &live, &owner, "u", &new);
    assert!(mf.iter().all(|e| e.manager != "u"), "{mf:?}");
    assert!(!fields(&mf, "m1", "Apply").contains(r#"\"A\""#), "{mf:?}");
    // Another manager reintroduces `A` without a conflict.
    let out = apply(
        &deploy_target("m2", ""),
        &new,
        &mf,
        &env_config(r#"[{"name":"A","value":"3"}]"#),
        false,
    )
    .unwrap();
    assert_eq!(names_of(&env_of(&out.object)), ["B", "A"]);
    assert!(fields(&out.managed_fields, "m2", "Apply").contains(r#"\"A\""#));
}

/// [R2 P2-7] Replacing a duplicate group keeps upstream's merge order
/// (`merge.go`): live `[A, A, B]` force-applied with `[A, C, D]` while
/// another manager keeps `B` is `[A, C, B, D]`.
#[test]
fn replacing_a_duplicate_group_keeps_upstream_merge_order() {
    let d = desc::<Deployment>();
    let (reg, ty) = (d.registry(), super::schema::root(d.registry(), d.msg()));
    let live =
        dep_env(r#"[{"name":"A","value":"1"},{"name":"A","value":"2"},{"name":"B","value":"b"}]"#);
    let config = env_config(
        r#"[{"name":"A","value":"3"},{"name":"C","value":"c"},{"name":"D","value":"d"}]"#,
    );
    let merged = super::walk::merge(reg, ty, Some(&live), Some(&config)).unwrap();
    assert_eq!(names_of(&env_of(&merged)), ["A", "C", "B", "D"]);
    let owners = vec![
        dep_entry(
            "m1",
            "Apply",
            r#"{"f:spec":{"f:template":{"f:spec":{"f:containers":{"k:{\"name\":\"app\"}":{".":{},"f:name":{},"f:env":{"k:{\"name\":\"A\"}":{}}}}}}}}"#,
        ),
        dep_entry(
            "m2",
            "Apply",
            r#"{"f:spec":{"f:template":{"f:spec":{"f:containers":{"k:{\"name\":\"app\"}":{"f:env":{"k:{\"name\":\"B\"}":{".":{},"f:name":{},"f:value":{}}}}}}}}}"#,
        ),
    ];
    let out = apply(&deploy_target("m1", ""), &live, &owners, &config, true).unwrap();
    assert_eq!(names_of(&env_of(&out.object)), ["A", "C", "B", "D"]);
    assert_eq!(
        env_of(&out.object).first(),
        Some(&v(r#"{"name":"A","value":"3"}"#))
    );
}

/// [R2 P2-8] Any JSON spelling of `"managedFields": []` is a reset.
#[test]
fn unicode_escaped_empty_managed_fields_is_a_reset() {
    assert!(explicit_empty_managed_fields(
        br#"{"metadata":{"managed\u0046ields":[]}}"#
    ));
    assert!(explicit_empty_managed_fields(
        br#"{"meta\u0064ata":{"managed\u0046ields":[]}}"#
    ));
    assert!(!explicit_empty_managed_fields(
        br#"{"metadata":{"managed\u0046ields":null,"name":"a"}}"#
    ));
    assert!(!explicit_empty_managed_fields(
        br#"{"metadata":{"name":"a"}}"#
    ));
}

/// [R2 P2-9] `before-first-apply` is stamped with the current time.
#[test]
fn before_first_apply_is_time_stamped() {
    let live = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns","uid":"u1"},"data":{"x":"1","y":"2"}}"#,
    );
    let mut t = cm_target("m");
    t.now = Time::from_unix_seconds(1_700_000_123);
    let out = apply(&t, &live, &[], &cm(r#"{"x":"9"}"#), true).unwrap();
    let e = out
        .managed_fields
        .iter()
        .find(|e| e.manager == BEFORE_FIRST_APPLY)
        .unwrap();
    assert_eq!(e.time, Some(t.now));
}

fn scale_entry(manager: &str, secs: i64, fields_v1: &str) -> ManagedFieldsEntry {
    ManagedFieldsEntry {
        manager: manager.into(),
        operation: "Apply".into(),
        api_version: SCALE_API_VERSION.into(),
        time: Some(Time::from_unix_seconds(secs)),
        fields_type: "FieldsV1".into(),
        fields_v1: Some(FieldsV1::new(fields_v1.as_bytes().to_vec())),
        subresource: "scale".into(),
    }
}

const REPLICAS: &[&str] = &["spec", "replicas"];

/// [R2 P2-3 / R3 P2-2] Upstream `scalehandler.go:127` `ToParent` semantics:
/// * a new `Scale` entry that does not own `.spec.replicas` (e.g. a
///   metadata-only `/scale` apply) claims nothing on the parent;
/// * an existing parent replicas owner that is still present in `scale`
///   (even with metadata only) retains its parent entry as-is;
/// * an existing parent replicas owner absent from `scale` loses
///   `.spec.replicas` on the parent (and is dropped once empty).
#[test]
fn scale_entry_without_replicas_claims_nothing_on_the_parent() {
    let parent = vec![dep_entry(
        "a",
        "Apply",
        r#"{"f:spec":{"f:replicas":{},"f:template":{}}}"#,
    )];
    let mut scale = scale_to_subresource(&parent, "apps/v1", REPLICAS).unwrap();
    scale.push(scale_entry(
        "b",
        2,
        r#"{"f:metadata":{"f:annotations":{"f:x":{}}}}"#,
    ));
    let back = scale_from_subresource(&parent, &scale, "apps/v1", REPLICAS).unwrap();
    assert!(back.iter().all(|e| e.manager != "b"), "{back:?}");
    assert_eq!(
        fields(&back, "a", "Apply"),
        r#"{"f:spec":{"f:replicas":{},"f:template":{}}}"#
    );
    // An existing `Scale` owner reapplying metadata-only is still present in
    // `scaleFields`, so `scalehandler.go:127` retains its parent entry as-is.
    let mut owner = dep_entry("s", "Apply", r#"{"f:spec":{"f:replicas":{}}}"#);
    owner.subresource = "scale".into();
    let metadata_only = vec![scale_entry(
        "s",
        3,
        r#"{"f:metadata":{"f:annotations":{"f:x":{}}}}"#,
    )];
    let back = scale_from_subresource(
        core::slice::from_ref(&owner),
        &metadata_only,
        "apps/v1",
        REPLICAS,
    )
    .unwrap();
    assert_eq!(back.len(), 1, "{back:?}");
    assert_eq!(
        fields(&back, "s", "Apply"),
        r#"{"f:spec":{"f:replicas":{}}}"#
    );
    assert_eq!(back[0].time, Some(NOW));
    // Once absent from `scaleFields` (e.g. removed or forced out), the parent
    // entry loses `.spec.replicas` and is dropped when empty.
    let back = scale_from_subresource(&[owner], &[], "apps/v1", REPLICAS).unwrap();
    assert!(back.is_empty(), "{back:?}");
}

/// [R2 P2-9] A `Scale` write projected onto the parent keeps the prior
/// parent entry's time and gives a new manager none (`scalehandler.go`:
/// `decodedParentEntries.Times()[manager]`).
#[test]
fn scale_projection_keeps_parent_timestamps() {
    let mut owner = dep_entry("a", "Apply", r#"{"f:spec":{"f:replicas":{}}}"#);
    owner.subresource = "scale".into();
    let parent = vec![owner];
    // `a` re-applied (newer Scale time) and `n` newly co-owns replicas.
    let scale = vec![
        scale_entry("a", 1_800_000_000, r#"{"f:spec":{"f:replicas":{}}}"#),
        scale_entry("n", 1_800_000_000, r#"{"f:spec":{"f:replicas":{}}}"#),
    ];
    let back = scale_from_subresource(&parent, &scale, "apps/v1", REPLICAS).unwrap();
    let time = |m: &str| back.iter().find(|e| e.manager == m).unwrap().time;
    assert_eq!(time("a"), Some(NOW));
    assert_eq!(time("n"), None);
    assert_eq!(
        fields(&back, "n", "Apply"),
        r#"{"f:spec":{"f:replicas":{}}}"#
    );
}

fn scale_mapping_comparisons(n: usize) -> u64 {
    let parent: Vec<ManagedFieldsEntry> = (0..n)
        .map(|i| {
            dep_entry(
                &format!("m{i:05}"),
                "Apply",
                r#"{"f:spec":{"f:replicas":{}}}"#,
            )
        })
        .collect();
    let scale = scale_to_subresource(&parent, "apps/v1", REPLICAS).unwrap();
    assert_eq!(scale.len(), n);
    super::managed::SCALE_KEY_COMPARISONS.with(|c| c.set(0));
    let back = scale_from_subresource(&parent, &scale, "apps/v1", REPLICAS).unwrap();
    assert_eq!(back.len(), n);
    super::managed::SCALE_KEY_COMPARISONS.with(core::cell::Cell::get)
}

/// [R2 P2-10] The reverse `Scale` mapping indexes identities once:
/// doubling the managers that share one replicas value roughly doubles the
/// identity comparisons (`n log n`) instead of quadrupling them (`n²`).
#[test]
fn scale_ownership_mapping_scales_linearithmically() {
    let small = scale_mapping_comparisons(256);
    let large = scale_mapping_comparisons(512);
    assert!(small > 0);
    assert!(
        large * 10 < small * 30,
        "256 -> {small}, 512 -> {large} comparisons (ratio {:.2})",
        large as f64 / small as f64
    );
}

#[test]
fn last_applied_manager_allows_kubectl_csa_to_ssa_migration_without_force() {
    let last_applied = r#"{"apiVersion":"v1","data":{"a":"1","b":"2"},"kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"}}"#;
    let mut live = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","uid":"u1","annotations":{{{LAST_APPLIED_CONFIG_ANNOTATION:?}:{last_applied:?}}}}},"data":{{"a":"1","b":"2"}}}}"#
    ));
    let Tracked::Managed(csa_mf) = track_update(
        &cm_target("kubectl-client-side-apply"),
        &UpdateInput {
            live: &v("{}"),
            live_managed: &[],
            live_uid: "",
            new: &live,
            new_managed: &[],
        },
    ) else {
        panic!("expected tracked CSA create");
    };
    let ssa_cfg = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"},"data":{"a":"2","c":"3"}}"#,
    );
    let out = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &live,
        &csa_mf,
        &ssa_cfg,
        false,
    )
    .unwrap();
    assert!(out.changed);
    assert_eq!(
        out.object.get("data").unwrap().get("a").unwrap().as_str(),
        Some("2")
    );
    assert_eq!(
        out.object.get("data").unwrap().get("b").unwrap().as_str(),
        Some("2")
    );
    assert_eq!(
        out.object.get("data").unwrap().get("c").unwrap().as_str(),
        Some("3")
    );
    // LastAppliedUpdater synced the annotation to the newly applied configuration.
    let updated_la = out
        .object
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(LAST_APPLIED_CONFIG_ANNOTATION))
        .and_then(Value::as_str)
        .unwrap();
    assert_eq!(
        updated_la,
        format!("{}\n", String::from_utf8(ssa_cfg.to_json()).unwrap())
    );
    // Re-applying identical config after annotation sync is a no-op (`changed == false`).
    live = out.object.clone();
    let idem = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &live,
        &out.managed_fields,
        &ssa_cfg,
        false,
    )
    .unwrap();
    assert!(!idem.changed);
}

#[test]
fn last_applied_manager_protects_out_of_band_edits_and_filters_conflicts() {
    let last_applied = r#"{"apiVersion":"v1","data":{"a":"1","b":"2"},"kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"}}"#;
    let csa_live = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","uid":"u1","annotations":{{{LAST_APPLIED_CONFIG_ANNOTATION:?}:{last_applied:?}}}}},"data":{{"a":"1","b":"2"}}}}"#
    ));
    let Tracked::Managed(csa_mf) = track_update(
        &cm_target("kubectl-client-side-apply"),
        &UpdateInput {
            live: &v("{}"),
            live_managed: &[],
            live_uid: "",
            new: &csa_live,
            new_managed: &[],
        },
    ) else {
        panic!("expected tracked CSA create");
    };
    // Out-of-band writer modifies `.data.a` while `.data.b` still matches last-applied.
    let oob_live = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","uid":"u1","annotations":{{{LAST_APPLIED_CONFIG_ANNOTATION:?}:{last_applied:?}}}}},"data":{{"a":"oob","b":"2"}}}}"#
    ));
    let Tracked::Managed(oob_mf) = track_update(
        &cm_target("oob-writer"),
        &UpdateInput {
            live: &csa_live,
            live_managed: &csa_mf,
            live_uid: "u1",
            new: &oob_live,
            new_managed: &[],
        },
    ) else {
        panic!("expected tracked OOB update");
    };
    let ssa_cfg = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"},"data":{"a":"ssa","b":"ssa-b"}}"#,
    );
    let err = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &oob_live,
        &oob_mf,
        &ssa_cfg,
        false,
    )
    .unwrap_err();
    assert_eq!(err.code(), 409);
    let cs = conflicts_of(&err);
    assert_eq!(
        cs.len(),
        1,
        "expected only out-of-band conflict, got {cs:?}"
    );
    assert_eq!(cs[0].path, ".data.a");
    assert!(cs[0].manager.contains("oob-writer"), "{cs:?}");
}

#[test]
fn last_applied_manager_and_updater_opt_out_for_non_kubectl_manager() {
    let last_applied = r#"{"apiVersion":"v1","data":{"a":"1"},"kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"}}"#;
    let live = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","uid":"u1","annotations":{{{LAST_APPLIED_CONFIG_ANNOTATION:?}:{last_applied:?}}}}},"data":{{"a":"1"}}}}"#
    ));
    let Tracked::Managed(csa_mf) = track_update(
        &cm_target("custom-mgr"),
        &UpdateInput {
            live: &v("{}"),
            live_managed: &[],
            live_uid: "",
            new: &live,
            new_managed: &[],
        },
    ) else {
        panic!("expected tracked CSA create");
    };
    let ssa_cfg = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"},"data":{"a":"2"}}"#,
    );
    let err = apply(&cm_target("custom-mgr"), &live, &csa_mf, &ssa_cfg, false).unwrap_err();
    assert_eq!(err.code(), 409);
    // Forced apply succeeds, but does NOT rewrite `last-applied-configuration` for non-kubectl.
    let out = apply(&cm_target("custom-mgr"), &live, &csa_mf, &ssa_cfg, true).unwrap();
    let kept_la = out
        .object
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(LAST_APPLIED_CONFIG_ANNOTATION))
        .and_then(Value::as_str)
        .unwrap();
    assert_eq!(kept_la, last_applied);
}

#[test]
fn last_applied_updater_drops_oversized_annotation_and_manager_fails_closed_on_bad_json() {
    // Malformed last-applied fails closed (original 409 preserved).
    let live_bad = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","uid":"u1","annotations":{{{LAST_APPLIED_CONFIG_ANNOTATION:?}:"not-json"}}}},"data":{{"a":"1"}}}}"#
    ));
    let Tracked::Managed(mf_bad) = track_update(
        &cm_target("kubectl-client-side-apply"),
        &UpdateInput {
            live: &v("{}"),
            live_managed: &[],
            live_uid: "",
            new: &live_bad,
            new_managed: &[],
        },
    ) else {
        panic!("expected tracked update");
    };
    let cfg = cm(r#"{"a":"2"}"#);
    let err = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &live_bad,
        &mf_bad,
        &cfg,
        false,
    )
    .unwrap_err();
    assert_eq!(err.code(), 409);

    // Oversized config causes `SetLastApplied` to drop `last-applied-configuration`.
    let live_ok = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","uid":"u1","annotations":{{{LAST_APPLIED_CONFIG_ANNOTATION:?}:"{{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{{\"name\":\"cm\",\"namespace\":\"ns\"}},\"data\":{{\"a\":\"1\"}}}}"}}}},"data":{{"a":"1"}}}}"#
    ));
    let huge = "x".repeat(rk_api_meta::validation::TOTAL_ANNOTATION_SIZE_LIMIT + 16);
    let huge_cfg = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns"}},"data":{{"a":{huge:?}}}}}"#
    ));
    let out = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &live_ok,
        &[],
        &huge_cfg,
        true,
    )
    .unwrap();
    let anns = out
        .object
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(Value::as_map)
        .unwrap();
    assert!(!anns.contains_key(LAST_APPLIED_CONFIG_ANNOTATION));
}

#[test]
fn last_applied_manager_rejects_missing_or_mismatched_kind() {
    let cases = [
        (
            "missing kind",
            r#"{"apiVersion":"v1","data":{"a":"1"},"metadata":{"name":"cm","namespace":"ns"}}"#,
        ),
        (
            "mismatched kind",
            r#"{"apiVersion":"v1","kind":"Secret","data":{"a":"1"},"metadata":{"name":"cm","namespace":"ns"}}"#,
        ),
    ];
    for (label, last_applied) in cases {
        let live = v(&format!(
            r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","uid":"u1","annotations":{{{LAST_APPLIED_CONFIG_ANNOTATION:?}:{last_applied:?}}}}},"data":{{"a":"1"}}}}"#
        ));
        let Tracked::Managed(csa_mf) = track_update(
            &cm_target("kubectl-client-side-apply"),
            &UpdateInput {
                live: &v("{}"),
                live_managed: &[],
                live_uid: "",
                new: &live,
                new_managed: &[],
            },
        ) else {
            panic!("expected tracked CSA create for {label}");
        };
        let err = apply(
            &cm_target(KUBECTL_FIELD_MANAGER),
            &live,
            &csa_mf,
            &cm(r#"{"a":"2"}"#),
            false,
        )
        .unwrap_err();
        assert_eq!(err.code(), 409, "{label}: expected 409 Conflict");
        let cs = conflicts_of(&err);
        assert_eq!(cs.len(), 1, "{label}: {cs:?}");
        assert_eq!(cs[0].path, ".data.a", "{label}: {cs:?}");
    }
}

#[test]
fn last_applied_manager_fails_closed_on_invalid_live_duplicate_env() {
    let last_applied = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","namespace":"ns"},"spec":{"replicas":2,"template":{"spec":{"containers":[{"name":"app","image":"nginx:1"}]}}}}"#;
    let live_dup = v(&format!(
        r#"{{"apiVersion":"apps/v1","kind":"Deployment","metadata":{{"name":"d","namespace":"ns","uid":"u1","annotations":{{{LAST_APPLIED_CONFIG_ANNOTATION:?}:{last_applied:?}}}}},"spec":{{"replicas":2,"template":{{"spec":{{"containers":[{{"name":"app","image":"nginx:1","env":[{{"name":"DUP","value":"1"}},{{"name":"DUP","value":"2"}}]}}]}}}}}}}}"#
    ));
    let csa_mf = vec![dep_entry(
        "kubectl-client-side-apply",
        "Update",
        r#"{"f:spec":{"f:replicas":{}}}"#,
    )];
    let ssa_cfg = v(
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","namespace":"ns"},"spec":{"replicas":3}}"#,
    );
    // Live object has duplicate env var names (`DUP`): strict conversion of
    // `live` fails, so `LastAppliedManager` must fail closed and preserve 409.
    let err = apply(
        &deploy_target(KUBECTL_FIELD_MANAGER, ""),
        &live_dup,
        &csa_mf,
        &ssa_cfg,
        false,
    )
    .unwrap_err();
    assert_eq!(err.code(), 409);
    let cs = conflicts_of(&err);
    assert_eq!(cs.len(), 1, "{cs:?}");
    assert_eq!(cs[0].path, ".spec.replicas");

    // Positive control: with distinct env var names, the exact same migration succeeds.
    let live_valid = v(&format!(
        r#"{{"apiVersion":"apps/v1","kind":"Deployment","metadata":{{"name":"d","namespace":"ns","uid":"u1","annotations":{{{LAST_APPLIED_CONFIG_ANNOTATION:?}:{last_applied:?}}}}},"spec":{{"replicas":2,"template":{{"spec":{{"containers":[{{"name":"app","image":"nginx:1","env":[{{"name":"DUP1","value":"1"}},{{"name":"DUP2","value":"2"}}]}}]}}}}}}}}"#
    ));
    let ok = apply(
        &deploy_target(KUBECTL_FIELD_MANAGER, ""),
        &live_valid,
        &csa_mf,
        &ssa_cfg,
        false,
    )
    .unwrap();
    assert_eq!(
        ok.object.get("spec").and_then(|s| s.get("replicas")),
        Some(&Value::Int(3))
    );
}

#[test]
fn last_applied_updater_matches_upstream_newline_and_null_annotations() {
    let init_la = r#"{"apiVersion":"v1","data":{"a":"1"},"kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"}}"#;
    let live = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","uid":"u1","annotations":{{"empty-ann":null,{LAST_APPLIED_CONFIG_ANNOTATION:?}:{init_la:?}}}}},"data":{{"a":"1"}}}}"#
    ));
    let ssa_cfg = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","annotations":{{"empty-ann":null,{LAST_APPLIED_CONFIG_ANNOTATION:?}:"stale"}}}},"data":{{"a":"2"}}}}"#
    ));
    let out = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &live,
        &[],
        &ssa_cfg,
        true,
    )
    .unwrap();
    let anns = out
        .object
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(Value::as_map)
        .unwrap();
    // Upstream `unstructured/helpers.go`: null annotation values normalize to `""`.
    assert_eq!(anns.get("empty-ann"), Some(&Value::Str(String::new())));
    let la = anns
        .get(LAST_APPLIED_CONFIG_ANNOTATION)
        .and_then(Value::as_str)
        .unwrap();
    assert!(
        la.ends_with('\n'),
        "last-applied-configuration must end with trailing newline: {la:?}"
    );
    assert_eq!(
        la,
        "{\"apiVersion\":\"v1\",\"data\":{\"a\":\"2\"},\"kind\":\"ConfigMap\",\"metadata\":{\"annotations\":{\"empty-ann\":\"\"},\"name\":\"cm\",\"namespace\":\"ns\"}}\n"
    );
    // Re-applying the same config is a no-op (`changed == false`).
    let idem = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &out.object,
        &out.managed_fields,
        &ssa_cfg,
        false,
    )
    .unwrap();
    assert!(!idem.changed);
}

#[test]
fn last_applied_updater_enforces_exact_256kib_boundary_and_bounded_budget() {
    use rk_api_meta::validation::TOTAL_ANNOTATION_SIZE_LIMIT;

    let init_la = r#"{"apiVersion":"v1","data":{"a":"1"},"kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns"}}"#;
    let live = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns","uid":"u1","annotations":{{"other":"abcd","null-ann":null,{LAST_APPLIED_CONFIG_ANNOTATION:?}:{init_la:?}}}}},"data":{{"a":"1"}}}}"#
    ));
    // Other annotations bytes: ("other" = 5 + "abcd" = 4) + ("null-ann" = 8 + "" = 0) = 17.
    let other_bytes = "other".len() + "abcd".len() + "null-ann".len();

    let empty_cfg = cm(r#"{"a":""}"#);
    let base_json_len = empty_cfg.to_json().len();
    let exact_payload_len = TOTAL_ANNOTATION_SIZE_LIMIT
        - other_bytes
        - LAST_APPLIED_CONFIG_ANNOTATION.len()
        - 1 // trailing '\n'
        - base_json_len;

    // 1. Exactly at 256 KiB (including trailing `\n`): KEPT.
    let exact_val = "x".repeat(exact_payload_len);
    let exact_cfg = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns"}},"data":{{"a":{exact_val:?}}}}}"#
    ));
    let out_exact = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &live,
        &[],
        &exact_cfg,
        true,
    )
    .unwrap();
    let anns_exact = out_exact
        .object
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(Value::as_map)
        .unwrap();
    let la_exact = anns_exact
        .get(LAST_APPLIED_CONFIG_ANNOTATION)
        .and_then(Value::as_str)
        .expect("annotation at exact 256 KiB boundary must be kept");
    assert!(la_exact.ends_with('\n'));
    let total_exact: usize = anns_exact
        .iter()
        .map(|(k, v)| k.len() + v.as_str().map_or(0, str::len))
        .sum();
    assert_eq!(total_exact, TOTAL_ANNOTATION_SIZE_LIMIT);

    // 2. One byte over 256 KiB (the trailing `\n` tips total to 256 KiB + 1): DROPPED.
    let over_val = "x".repeat(exact_payload_len + 1);
    let over_cfg = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns"}},"data":{{"a":{over_val:?}}}}}"#
    ));
    let out_over = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &live,
        &[],
        &over_cfg,
        true,
    )
    .unwrap();
    let anns_over = out_over
        .object
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(Value::as_map)
        .unwrap();
    assert!(
        !anns_over.contains_key(LAST_APPLIED_CONFIG_ANNOTATION),
        "annotation 1 byte over 256 KiB (including trailing newline) must be dropped"
    );

    // 3. Escape-heavy string (`<` -> `\u003c`, 6x expansion) aborts under budget and drops.
    let esc_val = "<".repeat(TOTAL_ANNOTATION_SIZE_LIMIT / 2);
    let esc_cfg = v(&format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"cm","namespace":"ns"}},"data":{{"a":{esc_val:?}}}}}"#
    ));
    let out_esc = apply(
        &cm_target(KUBECTL_FIELD_MANAGER),
        &live,
        &[],
        &esc_cfg,
        true,
    )
    .unwrap();
    let anns_esc = out_esc
        .object
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(Value::as_map)
        .unwrap();
    assert!(!anns_esc.contains_key(LAST_APPLIED_CONFIG_ANNOTATION));

    // 4. Direct bounded encoder fail-fast checks.
    assert!(super::managed::encode_last_applied_bounded(&over_cfg, 64).is_none());
    let small_json_len = empty_cfg.to_json().len();
    assert!(super::managed::encode_last_applied_bounded(&empty_cfg, small_json_len - 1).is_none());
    let encoded_exact =
        super::managed::encode_last_applied_bounded(&empty_cfg, small_json_len).unwrap();
    assert_eq!(encoded_exact.len(), small_json_len + 1);
    assert!(encoded_exact.ends_with('\n'));
}

#[test]
fn empty_manager_defaults_to_unknown_like_upstream_build_manager_info() {
    // Upstream `buildmanagerinfo.go:70-72`: an empty manager on Update or Apply
    // defaults to `"unknown"` and formats SSA conflicts against `"unknown"`.
    let created = cm(r#"{"a":"1"}"#);
    let input = UpdateInput {
        live: &v("{}"),
        live_managed: &[],
        live_uid: "",
        new: &created,
        new_managed: &[],
    };
    let Tracked::Managed(mf) = track_update(&cm_target(""), &input) else {
        panic!("expected tracked managedFields");
    };
    assert_eq!(mf.len(), 1);
    assert_eq!(mf[0].manager, "unknown");
    assert_eq!(mf[0].operation, "Update");
    assert_eq!(mf[0].api_version, "v1");
    assert_eq!(mf[0].time, Some(NOW));

    let live_with_uid = v(
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"ns","uid":"u1"},"data":{"a":"1"}}"#,
    );
    let patch = cm(r#"{"a":"2"}"#);
    let err = apply(&cm_target("other"), &live_with_uid, &mf, &patch, false).unwrap_err();
    assert_eq!(err.code(), 409);
    assert!(
        err.status()
            .message
            .contains(r#"conflict with "unknown" using v1: .data.a"#),
        "unexpected conflict message: {}",
        err.status().message
    );

    // Direct `apply` with empty manager also defaults to `"unknown"`.
    let applied = apply(&cm_target(""), &v("{}"), &[], &created, false).unwrap();
    assert_eq!(applied.managed_fields.len(), 1);
    assert_eq!(applied.managed_fields[0].manager, "unknown");
    assert_eq!(applied.managed_fields[0].operation, "Apply");
}

/// R4/R5 P1 (`customresource_handler.go:708`, `scalehandler.go:62-162`,
/// `managedfields.go:146-150`):
/// multi-version `/scale` maps the replicas path of every declared CRD version
/// so:
/// 1. an `Apply` owner recorded under `v1beta1` is projected into `Scale`,
///    loses its version's replicas path when displaced by a `v1` `/scale`
///    write, and is retained without duplication on a no-op write;
/// 2. an `Update` manager (`hpa:Update:example.io/v1beta1:scale`) carries
///    `apiVersion` in its identity, so a subsequent `v1` `/scale` update
///    remaps it to `hpa:Update:example.io/v1:scale` with `v1`'s replicas path;
/// 3. entries whose `apiVersion` is no longer declared (retired) are dropped,
///    while entries for a declared version with `/scale` disabled (`None`) are
///    kept untouched.
#[test]
fn scale_versions_transfers_ownership_across_parent_api_versions() {
    let parent_paths: &[(&str, Option<&[&str]>)] = &[
        ("example.io/v1alpha1", None),
        ("example.io/v1beta1", Some(&["spec", "replicas"])),
        ("example.io/v1", Some(&["spec", "replicas"])),
    ];
    let mut v1beta1_applier = dep_entry(
        "applier",
        "Apply",
        r#"{"f:spec":{"f:color":{},"f:replicas":{}}}"#,
    );
    v1beta1_applier.api_version = "example.io/v1beta1".into();
    let parent = vec![v1beta1_applier.clone()];

    // 1. Projection includes the v1beta1 replicas owner.
    let scale = scale_to_subresource_versions(&parent, parent_paths).unwrap();
    assert_eq!(scale.len(), 1, "{scale:?}");
    assert_eq!(scale[0].manager, "applier");
    assert_eq!(scale[0].api_version, SCALE_API_VERSION);

    // 2. Displaced by `hpa` Update on `/v1/.../scale`: `applier` loses
    //    `spec.replicas` (keeps `spec.color` at v1beta1) and `hpa` is recorded
    //    at `example.io/v1` with `time: None`.
    let hpa_scale = vec![ManagedFieldsEntry {
        manager: "hpa".into(),
        operation: "Update".into(),
        api_version: SCALE_API_VERSION.into(),
        time: Some(NOW),
        fields_type: "FieldsV1".into(),
        fields_v1: Some(FieldsV1::new(br#"{"f:spec":{"f:replicas":{}}}"#.to_vec())),
        subresource: "scale".into(),
    }];
    let back = scale_from_subresource_versions(
        &parent,
        &hpa_scale,
        "example.io/v1",
        REPLICAS,
        parent_paths,
    )
    .unwrap();
    let applier = back.iter().find(|e| e.manager == "applier").unwrap();
    assert_eq!(applier.api_version, "example.io/v1beta1");
    assert_eq!(
        fields(&back, "applier", "Apply"),
        r#"{"f:spec":{"f:color":{}}}"#
    );
    let hpa = back.iter().find(|e| e.manager == "hpa").unwrap();
    assert_eq!(hpa.api_version, "example.io/v1");
    assert_eq!(hpa.subresource, "scale");
    assert_eq!(hpa.time, None);
    assert_eq!(
        fields(&back, "hpa", "Update"),
        r#"{"f:spec":{"f:replicas":{}}}"#
    );

    // 3. No-op `/scale` write (Apply `applier` stays in `scale`): keeps the
    //    single `v1beta1` entry without duplicating it under `v1`.
    let noop =
        scale_from_subresource_versions(&parent, &scale, "example.io/v1", REPLICAS, parent_paths)
            .unwrap();
    assert_eq!(noop.len(), 1, "{noop:?}");
    assert_eq!(noop[0].api_version, "example.io/v1beta1");
    assert_eq!(
        fields(&noop, "applier", "Apply"),
        r#"{"f:spec":{"f:color":{},"f:replicas":{}}}"#
    );

    // 4. Different `specReplicasPath` per version (`v1beta1` `.spec.count`,
    //    `v1` `.spec.replicas`) + `Update` identity includes `apiVersion`:
    //    `hpa` Update at `v1beta1` remaps to `hpa:Update:example.io/v1:scale`
    //    owning `.spec.replicas` (old `v1beta1` entry dropped).
    let diff_paths: &[(&str, Option<&[&str]>)] = &[
        ("example.io/v1alpha1", None),
        ("example.io/v1beta1", Some(&["spec", "count"])),
        ("example.io/v1", Some(&["spec", "replicas"])),
    ];
    let mut hpa_v1beta1 = dep_entry("hpa", "Update", r#"{"f:spec":{"f:count":{}}}"#);
    hpa_v1beta1.api_version = "example.io/v1beta1".into();
    hpa_v1beta1.subresource = "scale".into();
    hpa_v1beta1.time = None;
    let projected = scale_to_subresource_versions(&[hpa_v1beta1.clone()], diff_paths).unwrap();
    assert_eq!(projected.len(), 1, "{projected:?}");
    let remapped = scale_from_subresource_versions(
        &[hpa_v1beta1],
        &hpa_scale,
        "example.io/v1",
        REPLICAS,
        diff_paths,
    )
    .unwrap();
    assert_eq!(remapped.len(), 1, "{remapped:?}");
    assert_eq!(remapped[0].manager, "hpa");
    assert_eq!(remapped[0].operation, "Update");
    assert_eq!(remapped[0].api_version, "example.io/v1");
    assert_eq!(remapped[0].subresource, "scale");
    assert_eq!(
        fields(&remapped, "hpa", "Update"),
        r#"{"f:spec":{"f:replicas":{}}}"#
    );

    // 5. Retired (undeclared) version entry is dropped (`scalehandler.go:112`),
    //    while declared non-scale version (`v1alpha1: None`) is kept untouched.
    let mut declared_noscale = dep_entry("alpha", "Update", r#"{"f:spec":{"f:color":{}}}"#);
    declared_noscale.api_version = "example.io/v1alpha1".into();
    let mut retired = dep_entry("retired", "Update", r#"{"f:spec":{"f:color":{}}}"#);
    retired.api_version = "example.io/v1alpha0".into();
    let mixed = vec![declared_noscale, retired, v1beta1_applier];
    let out = scale_from_subresource_versions(
        &mixed,
        &hpa_scale,
        "example.io/v1",
        REPLICAS,
        parent_paths,
    )
    .unwrap();
    assert!(
        out.iter()
            .any(|e| e.manager == "alpha" && e.api_version == "example.io/v1alpha1"),
        "declared version without /scale must be kept: {out:?}"
    );
    assert!(
        out.iter().all(|e| e.manager != "retired"),
        "retired/undeclared version must be dropped on /scale write: {out:?}"
    );
}

/// `(fieldsV1, rendered paths)` of each set of a comparison.
fn cmp_view(c: &super::walk::Comparison) -> [(Vec<u8>, Vec<String>); 3] {
    [&c.added, &c.modified, &c.removed].map(|s| {
        (
            s.to_fields_v1(),
            s.paths().iter().map(ToString::to_string).collect(),
        )
    })
}

/// Comparing tracked objects in place and dropping
/// `.metadata.managedFields` is exactly comparing their stripped clones,
/// whatever `metadata` holds on either side.
#[test]
fn compare_without_managed_fields_matches_stripped_clones() {
    let mf = r#"[{"manager":"m","operation":"Update","fieldsV1":{"f:data":{"f:x":{}}}}]"#;
    let mf2 = r#"[{"manager":"n","operation":"Apply"}]"#;
    let metas = [
        None,
        Some("{}".to_owned()),
        Some(format!(r#"{{"managedFields":{mf}}}"#)),
        Some(format!(r#"{{"managedFields":{mf2}}}"#)),
        Some(r#"{"managedFields":null}"#.to_owned()),
        Some(r#"{"managedFields":{"a":1}}"#.to_owned()),
        Some(r#"{"name":"cm","labels":{"a":"1"}}"#.to_owned()),
        Some(format!(r#"{{"name":"cm","managedFields":{mf}}}"#)),
        Some(format!(
            r#"{{"name":"cm2","labels":{{"a":"2"}},"managedFields":{mf2}}}"#
        )),
        Some(r#""str""#.to_owned()),
        Some("null".to_owned()),
        Some("[]".to_owned()),
    ];
    let mut objs = vec![v("{}"), v("[]"), v("1"), v("null")];
    for meta in &metas {
        for data in ["", r#","data":{"x":"1"}"#, r#","data":{"x":"2","y":"3"}"#] {
            let meta = meta
                .as_ref()
                .map(|m| format!(r#","metadata":{m}"#))
                .unwrap_or_default();
            objs.push(v(&format!(
                r#"{{"apiVersion":"v1","kind":"ConfigMap"{meta}{data}}}"#
            )));
        }
    }
    let t = cm_target("m");
    let d = desc::<ConfigMap>();
    let (reg, ty) = (d.registry(), super::schema::root(d.registry(), d.msg()));
    for a in &objs {
        for b in &objs {
            let (mut sa, mut sb) = (a.clone(), b.clone());
            strip_managed_fields(&mut sa);
            strip_managed_fields(&mut sb);
            let want = super::walk::compare(reg, ty, &sa, &sb);
            let got = super::managed::compare_without_managed_fields(&t, a, b);
            assert_eq!(
                cmp_view(&got),
                cmp_view(&want),
                "{} -> {}",
                String::from_utf8_lossy(&a.to_json()),
                String::from_utf8_lossy(&b.to_json())
            );
        }
    }
}

/// The lemma behind `prune`'s early return: removing an empty set copies
/// the value unchanged (so `ToFieldSet` of the copy is `ToFieldSet` of the
/// value), whatever its shape.
#[test]
fn remove_items_of_the_empty_set_is_the_identity() {
    let d = desc::<Deployment>();
    let (reg, ty) = (d.registry(), super::schema::root(d.registry(), d.msg()));
    let values = [
        v("{}"),
        v("null"),
        v("[1,2]"),
        v(r#"{"metadata":null,"spec":{"replicas":1.5,"selector":null}}"#),
        dep_env(
            r#"[{"name":"A","value":"1"},{"name":"A","value":"2"},{"name":"B"},{"value":"no-key"},7]"#,
        ),
        env_deployment(8, Some(3)),
        v(
            r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","finalizers":["a","a",{"x":1}],"labels":{"k":"v"}},"spec":{"template":{"spec":{"containers":[{"name":"c","ports":[{"containerPort":80},{"containerPort":80,"protocol":"UDP"}],"args":["x",1,null]}]}},"bogus":{"deep":[{"a":1}]}}}"#,
        ),
    ];
    let empty = FieldSet::new();
    for val in &values {
        let out = super::walk::remove_items(reg, ty, val, &empty);
        assert_eq!(out.to_json(), val.to_json());
        assert!(super::value::equals(&out, val));
        assert_eq!(
            super::walk::ensure_named(reg, ty, &super::walk::to_field_set(reg, ty, &out)),
            super::walk::ensure_named(reg, ty, &super::walk::to_field_set(reg, ty, val))
        );
    }
}
