//! Server-side apply ownership algebra against an independent model oracle
//! (the invariants of upstream `test/integration/apiserver/apply`:
//! `TestApplyUpdateApplyConflictForced`, `TestApplyUnsetExclusivelyOwnedFields`,
//! `TestApplyUnsetSharedFields`, `TestApplyCanTransferFieldOwnershipToController`,
//! `TestNoOpUpdateSameResourceVersion`, `TestNoSemanticUpdateApplySameResourceVersion`).
//!
//! The model tracks a `ConfigMap`'s `data` map and, per field-manager
//! identity `(manager, operation)`, the set of `data` keys it owns:
//!
//! * **apply** of `config` by `m`: a key whose value would change and that is
//!   owned by any *other* identity (other appliers, every updater — `m`'s own
//!   `Update` identity included) is a conflict; conflicts fail the whole
//!   request with `409` and change nothing unless `force`, which strips the
//!   conflicting keys from their owners. Keys `m` applied last time and drops
//!   now are removed unless another identity still owns them. `m` then owns
//!   exactly the configured keys.
//! * **update** (any non-apply write) by `u`: added or changed keys move to
//!   `(u, Update)` (stripped from everyone else), removed keys leave every
//!   identity. An update of an existing object that has no managed fields at
//!   all stays untracked (`skipNonAppliedManager`).
//! * the first apply onto an existing object without managed fields first
//!   records every live key under `(before-first-apply, Update)`.
//! * the `data` map itself ([`MAP`], `f:data` `.`) is owned by whoever
//!   *added* it: an update (or before-first-apply) that turns an absent
//!   `data` into a non-empty one, never an applier (an applier owns only
//!   the leaves it configures). Adding `data` again later conflicts with its
//!   owners at `.data` (force strips it, an update takes it); only an update
//!   that drops `data` removes it. An apply that prunes `data` to `{}` keeps
//!   it: the map is still present when ownership is updated, and only
//!   storage drops the empty map (F-296: upstream v1.37 kind answers
//!   `Update u0 {a:2}`, force `Apply m1 {a:1}`, `Apply m1 {}`,
//!   `Apply m0 {a:1}` with `conflict with "u0" using v1: .data`).
//!
//! Every step also checks the no-op law: `Applied::changed` is `true` exactly
//! when `data` changed.

#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rk_api_core::ConfigMap;
use rk_api_meta::{ManagedFieldsEntry, Time};
use rk_ssa::smd::{
    FieldScope, FieldSet, PathElement, Target, Tracked, UpdateInput, Value, apply, conflicts_of,
    track_update,
};
use rk_ssa::{BUILTIN, MessageDescriptor, ParseLimits};

const KEYS: &[&str] = &["a", "b", "c", "d"];
const VALUES: &[&str] = &["1", "2"];
const APPLIERS: &[&str] = &["m0", "m1", "m2"];
const UPDATERS: &[&str] = &["u0", "m0"];
const BEFORE_FIRST_APPLY: &str = "before-first-apply";
const NOW: Time = Time::from_unix_seconds(1_700_000_000);

type Data = BTreeMap<String, String>;
/// `(manager, operation)` → owned `data` keys.
type Owners = BTreeMap<(String, &'static str), BTreeSet<String>>;
/// Pseudo-key in [`Owners`] for the `data` map itself (`f:data` `.`); no
/// generated key is `.`.
const MAP: &str = ".";

#[derive(Clone, Debug)]
enum Step {
    Apply {
        manager: &'static str,
        config: Data,
        force: bool,
    },
    Update {
        manager: &'static str,
        data: Data,
    },
}

fn data() -> impl Strategy<Value = Data> {
    prop::collection::btree_map(
        prop::sample::select(KEYS).prop_map(str::to_owned),
        prop::sample::select(VALUES).prop_map(str::to_owned),
        0..=KEYS.len(),
    )
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (prop::sample::select(APPLIERS), data(), prop::bool::weighted(0.3))
            .prop_map(|(manager, config, force)| Step::Apply { manager, config, force }),
        1 => (prop::sample::select(UPDATERS), data())
            .prop_map(|(manager, data)| Step::Update { manager, data }),
    ]
}

fn target(manager: &str) -> Target<'_> {
    Target {
        descriptor: MessageDescriptor::new(&BUILTIN, ConfigMap::MSG).expect("ConfigMap"),
        api_version: "v1",
        kind: "ConfigMap",
        manager,
        subresource: "",
        scope: FieldScope::Exclude(&["status"]),
        now: NOW,
        empty: None,
        registry: None,
    }
}

/// `ConfigMap` JSON (also the apply configuration, with an empty `uid`).
fn object(uid: &str, data: &Data) -> Value {
    let mut s = String::from("{");
    s.push_str(r#""apiVersion":"v1","kind":"ConfigMap","#);
    s.push_str(r#""metadata":{"name":"cm","namespace":"ns""#);
    if !uid.is_empty() {
        s.push_str(r#","uid":""#);
        s.push_str(uid);
        s.push('"');
    }
    s.push('}');
    if !data.is_empty() {
        s.push_str(r#","data":{"#);
        for (i, (k, v)) in data.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            write!(s, "\"{k}\":\"{v}\"").unwrap();
        }
        s.push('}');
    }
    s.push('}');
    Value::from_json(s.as_bytes(), ParseLimits::default()).expect("fixture JSON")
}

fn data_of(v: &Value) -> Data {
    let Some(Value::Map(m)) = v.get("data") else {
        return Data::new();
    };
    m.iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("<non-string>").to_owned()))
        .collect()
}

/// The `data` keys each identity owns according to `managedFields`, plus
/// [`MAP`] when it owns the `data` map itself.
fn owners_of(mf: &[ManagedFieldsEntry]) -> Result<Owners, TestCaseError> {
    let mut out = Owners::new();
    for e in mf {
        let op = match e.operation.as_str() {
            "Apply" => "Apply",
            "Update" => "Update",
            other => return Err(TestCaseError::fail(format!("operation {other:?}"))),
        };
        prop_assert_eq!(e.api_version.as_str(), "v1");
        prop_assert_eq!(e.subresource.as_str(), "");
        let raw = e
            .fields_v1
            .as_ref()
            .map(|f| f.raw().to_vec())
            .unwrap_or_default();
        let set = FieldSet::from_fields_v1(&raw).map_err(TestCaseError::fail)?;
        let mut keys: BTreeSet<String> = set
            .child(&PathElement::field("data"))
            .map(|d| {
                d.members()
                    .filter_map(|pe| match pe {
                        PathElement::Field(k) => Some(k.clone()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        if set.has_member(&PathElement::field("data")) {
            keys.insert(MAP.to_owned());
        }
        prop_assert!(
            out.insert((e.manager.clone(), op), keys).is_none(),
            "duplicate entry for {}/{}",
            e.manager,
            op
        );
    }
    out.retain(|_, keys| !keys.is_empty());
    Ok(out)
}

#[derive(Clone, Debug, Default)]
struct Model {
    exists: bool,
    data: Data,
    owners: Owners,
    /// `metadata.managedFields` is non-empty (any field, not just `data`).
    tracked: bool,
}

/// How a conflict names its manager.
fn who(id: &(String, &'static str)) -> String {
    if id.1 == "Update" {
        format!("\"{}\" using v1", id.0)
    } else {
        format!("\"{}\"", id.0)
    }
}

/// Expected outcome of one step.
enum Expect {
    Ok,
    /// `(manager rendering, path)` conflicts.
    Conflict(BTreeSet<(String, String)>),
}

impl Model {
    fn strip(&mut self, key: &str, except: Option<&(String, &'static str)>) {
        for (id, keys) in &mut self.owners {
            if Some(id) != except {
                keys.remove(key);
            }
        }
    }

    fn gc(&mut self) {
        self.owners.retain(|_, k| !k.is_empty());
    }

    fn apply(&mut self, manager: &str, config: &Data, force: bool) -> Expect {
        let first_apply = self.exists && !self.tracked;
        if first_apply {
            let mut all: BTreeSet<String> = self.data.keys().cloned().collect();
            if !all.is_empty() {
                all.insert(MAP.to_owned());
            }
            self.owners
                .insert((BEFORE_FIRST_APPLY.to_owned(), "Update"), all);
        }
        let me = (manager.to_owned(), "Apply");
        let mut conflicts = BTreeSet::new();
        // `data` is absent from the live object and the apply adds it.
        let adds_map = self.data.is_empty() && !config.is_empty();
        if adds_map {
            for (id, keys) in &self.owners {
                if *id != me && keys.contains(MAP) {
                    conflicts.insert((who(id), ".data".to_owned()));
                }
            }
        }
        for (k, v) in config {
            if self.data.get(k) == Some(v) {
                continue;
            }
            for (id, keys) in &self.owners {
                if *id != me && keys.contains(k) {
                    conflicts.insert((who(id), format!(".data.{k}")));
                }
            }
        }
        if !conflicts.is_empty() && !force {
            // A failed request changes nothing (not even the
            // before-first-apply bookkeeping this request started).
            if first_apply {
                self.owners
                    .remove(&(BEFORE_FIRST_APPLY.to_owned(), "Update"));
                self.gc();
            }
            return Expect::Conflict(conflicts);
        }
        if adds_map {
            self.strip(MAP, Some(&me));
        }
        for (k, v) in config {
            if self.data.get(k) != Some(v) {
                self.strip(k, Some(&me));
            }
        }
        let previous = self.owners.remove(&me).unwrap_or_default();
        for k in previous.difference(&config.keys().cloned().collect()) {
            if !self.owners.values().any(|o| o.contains(k)) {
                self.data.remove(k);
            }
        }
        for (k, v) in config {
            self.data.insert(k.clone(), v.clone());
        }
        self.owners.insert(me, config.keys().cloned().collect());
        self.gc();
        self.exists = true;
        Expect::Ok
    }

    fn update(&mut self, manager: &str, data: &Data) {
        let tracking = !self.exists || self.tracked;
        if tracking {
            let me = (manager.to_owned(), "Update");
            let mut taken: BTreeSet<String> = BTreeSet::new();
            if self.data.is_empty() && !data.is_empty() {
                self.strip(MAP, Some(&me));
                taken.insert(MAP.to_owned());
            } else if !self.data.is_empty() && data.is_empty() {
                self.strip(MAP, None);
            }
            for (k, v) in data {
                if self.data.get(k) != Some(v) {
                    self.strip(k, Some(&me));
                    taken.insert(k.clone());
                }
            }
            for k in self.data.keys() {
                if !data.contains_key(k) {
                    for keys in self.owners.values_mut() {
                        keys.remove(k);
                    }
                }
            }
            self.owners.entry(me).or_default().extend(taken);
            self.gc();
        }
        self.data.clone_from(data);
        self.exists = true;
    }
}

fn run(steps: &[Step]) -> Result<(), TestCaseError> {
    let mut model = Model::default();
    let mut live = Value::Map(BTreeMap::new());
    let mut managed: Vec<ManagedFieldsEntry> = Vec::new();
    for (i, s) in steps.iter().enumerate() {
        let uid = if model.exists { "uid-1" } else { "" };
        let (before, existed) = (model.data.clone(), model.exists);
        match s {
            Step::Apply {
                manager,
                config,
                force,
            } => {
                let got = apply(
                    &target(manager),
                    &live,
                    &managed,
                    &object("", config),
                    *force,
                );
                match (model.apply(manager, config, *force), got) {
                    (Expect::Ok, Ok(out)) => {
                        if existed {
                            prop_assert_eq!(
                                out.changed,
                                model.data != before,
                                "step {}: changed flag",
                                i
                            );
                        }
                        live = object("uid-1", &data_of(&out.object));
                        managed = out.managed_fields;
                    }
                    (Expect::Conflict(want), Err(err)) => {
                        prop_assert_eq!(err.code(), 409, "step {}: {:?}", i, err.status());
                        let got: BTreeSet<(String, String)> = conflicts_of(&err)
                            .into_iter()
                            .map(|c| (c.manager, c.path))
                            .collect();
                        prop_assert_eq!(got, want, "step {}: conflict set", i);
                    }
                    (Expect::Ok, Err(err)) => {
                        return Err(TestCaseError::fail(format!(
                            "step {i}: model accepts, engine rejects: {:?}",
                            err.status()
                        )));
                    }
                    (Expect::Conflict(want), Ok(out)) => {
                        return Err(TestCaseError::fail(format!(
                            "step {i}: model conflicts on {want:?}, engine accepted: {:?}",
                            out.managed_fields
                        )));
                    }
                }
            }
            Step::Update { manager, data } => {
                model.update(manager, data);
                let new = object("uid-1", data);
                let input = UpdateInput {
                    live: &live,
                    live_managed: &managed,
                    live_uid: uid,
                    new: &new,
                    new_managed: &[],
                };
                match track_update(&target(manager), &input) {
                    Tracked::Managed(m) => managed = m,
                    Tracked::Untouched => {
                        return Err(TestCaseError::fail(format!(
                            "step {i}: decodable managed fields left untouched"
                        )));
                    }
                }
                live = new;
            }
        }
        // Whether the object has any managed fields at all (not only the
        // `data` keys the model tracks, e.g. an updater's `f:data` `.`
        // marker): this only steers `skipNonAppliedManager` /
        // before-first-apply, which is part of the oracle below.
        model.tracked = !managed.is_empty();
        prop_assert_eq!(data_of(&live), model.data.clone(), "step {}: data", i);
        prop_assert_eq!(
            owners_of(&managed)?,
            model.owners.clone(),
            "step {}: ownership after {:?}",
            i,
            s
        );
    }
    Ok(())
}

fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[test]
fn ssa_ownership_matches_model_oracle() {
    let mut runner = TestRunner::new(Config {
        cases: cases(512),
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&prop::collection::vec(step(), 1..14), |steps| run(&steps))
        .map_err(|e| e.to_string())
        .unwrap();
}

/// Shrunk regressions of [`ssa_ownership_matches_model_oracle`], replayed
/// on every run.
#[test]
fn ssa_model_regressions() {
    let d = |pairs: &[(&str, &str)]| -> Data {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    let cases: Vec<Vec<Step>> = vec![
        // An untracked object (created by an empty apply, then updated
        // untracked) records before-first-apply on the next apply; a later
        // conflicting apply must keep that entry.
        vec![
            Step::Apply {
                manager: "m0",
                config: d(&[]),
                force: false,
            },
            Step::Update {
                manager: "u0",
                data: d(&[("a", "1")]),
            },
            Step::Apply {
                manager: "m0",
                config: d(&[]),
                force: false,
            },
            Step::Apply {
                manager: "m0",
                config: d(&[("a", "2")]),
                force: false,
            },
        ],
        // F-296: the updater that added `data` keeps `f:data` `.` after a
        // force apply takes `.data.a` and that applier prunes `data` to
        // `{}` (dropped by storage); applying `data` again conflicts with it
        // at `.data`, exactly as upstream v1.37 does.
        vec![
            Step::Update {
                manager: "u0",
                data: d(&[("a", "2")]),
            },
            Step::Apply {
                manager: "m1",
                config: d(&[("a", "1")]),
                force: true,
            },
            Step::Apply {
                manager: "m1",
                config: d(&[]),
                force: false,
            },
            Step::Apply {
                manager: "m0",
                config: d(&[("a", "1")]),
                force: false,
            },
            Step::Apply {
                manager: "m0",
                config: d(&[("a", "1")]),
                force: true,
            },
        ],
        // An update that adds `data` back takes `f:data` `.` from its
        // previous owner (updates force), so a later apply does not
        // conflict with either at `.data`.
        vec![
            Step::Update {
                manager: "u0",
                data: d(&[("a", "2")]),
            },
            Step::Apply {
                manager: "m1",
                config: d(&[("a", "1")]),
                force: true,
            },
            Step::Apply {
                manager: "m1",
                config: d(&[]),
                force: false,
            },
            Step::Update {
                manager: "m0",
                data: d(&[("b", "1")]),
            },
            Step::Apply {
                manager: "m2",
                config: d(&[("c", "1")]),
                force: false,
            },
        ],
        // An update that drops `data` drops `f:data` `.` from everyone; the
        // next apply adds it without a conflict.
        vec![
            Step::Update {
                manager: "u0",
                data: d(&[("a", "2")]),
            },
            Step::Update {
                manager: "u0",
                data: d(&[]),
            },
            Step::Apply {
                manager: "m0",
                config: d(&[("a", "1")]),
                force: false,
            },
        ],
        // Re-applying an empty configuration is a no-op.
        vec![
            Step::Apply {
                manager: "m0",
                config: d(&[]),
                force: false,
            },
            Step::Apply {
                manager: "m0",
                config: d(&[]),
                force: false,
            },
        ],
    ];
    for steps in &cases {
        run(steps).map_err(|e| e.to_string()).unwrap();
    }
}

/// Re-applying the configuration that is already applied is a no-op for
/// the object and for ownership (upstream `TestNoOpUpdateSameResourceVersion`).
#[test]
fn reapply_is_a_noop() {
    let mut runner = TestRunner::new(Config {
        cases: cases(256),
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(
            &(
                prop::collection::vec(step(), 0..8),
                prop::sample::select(APPLIERS),
                data(),
            ),
            |(prefix, manager, config)| {
                let mut live = Value::Map(BTreeMap::new());
                let mut managed: Vec<ManagedFieldsEntry> = Vec::new();
                let mut exists = false;
                for s in prefix.iter().chain(std::iter::once(&Step::Apply {
                    manager,
                    config: config.clone(),
                    force: true,
                })) {
                    let uid = if exists { "uid-1" } else { "" };
                    match s {
                        Step::Apply {
                            manager,
                            config,
                            force,
                        } => {
                            if let Ok(out) = apply(
                                &target(manager),
                                &live,
                                &managed,
                                &object("", config),
                                *force,
                            ) {
                                live = object("uid-1", &data_of(&out.object));
                                managed = out.managed_fields;
                                exists = true;
                            }
                        }
                        Step::Update { manager, data } => {
                            let new = object("uid-1", data);
                            let input = UpdateInput {
                                live: &live,
                                live_managed: &managed,
                                live_uid: uid,
                                new: &new,
                                new_managed: &[],
                            };
                            if let Tracked::Managed(m) = track_update(&target(manager), &input) {
                                managed = m;
                            }
                            live = new;
                            exists = true;
                        }
                    }
                }
                let again = apply(
                    &target(manager),
                    &live,
                    &managed,
                    &object("", &config),
                    false,
                )
                .map_err(|e| {
                    TestCaseError::fail(format!("re-apply conflicted: {:?}", e.status()))
                })?;
                prop_assert!(!again.changed, "re-apply changed the object");
                prop_assert_eq!(
                    again.managed_fields,
                    managed,
                    "re-apply changed managedFields"
                );
                Ok(())
            },
        )
        .map_err(|e| e.to_string())
        .unwrap();
}

fn field_set() -> impl Strategy<Value = FieldSet> {
    let path = prop::collection::vec(
        prop_oneof![
            4 => prop::sample::select(&["a", "b", "data", "spec", "x.y", "k\"q"][..])
                .prop_map(PathElement::field),
            1 => (0i64..3).prop_map(PathElement::Index),
        ],
        1..4,
    );
    prop::collection::vec(path, 0..8).prop_map(|paths| {
        let mut s = FieldSet::new();
        for p in &paths {
            s.insert(p);
        }
        s
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(256), failure_persistence: None, ..ProptestConfig::default() })]

    /// `FieldsV1` encoding round-trips every field set and the set algebra
    /// obeys the lattice laws the ownership bookkeeping relies on.
    #[test]
    fn field_set_algebra_and_fields_v1_round_trip(a in field_set(), b in field_set()) {
        let enc = a.to_fields_v1();
        let back = FieldSet::from_fields_v1(&enc).map_err(TestCaseError::fail)?;
        prop_assert_eq!(&back, &a, "round trip of {}", String::from_utf8_lossy(&enc));
        prop_assert_eq!(back.to_fields_v1(), enc);

        let union = a.union(&b);
        prop_assert_eq!(&union, &b.union(&a));
        prop_assert_eq!(a.intersection(&b), b.intersection(&a));
        for p in a.paths().iter().chain(b.paths().iter()) {
            let (in_a, in_b) = (a.has(&p.0), b.has(&p.0));
            prop_assert!(union.has(&p.0));
            prop_assert_eq!(a.intersection(&b).has(&p.0), in_a && in_b);
            prop_assert_eq!(a.difference(&b).has(&p.0), in_a && !in_b);
        }
        for p in union.paths() {
            prop_assert!(a.has(&p.0) || b.has(&p.0), "union invented {}", p);
        }
        prop_assert!(a.difference(&a).is_empty());
        prop_assert_eq!(a.union(&FieldSet::new()), a.clone());
    }
}
