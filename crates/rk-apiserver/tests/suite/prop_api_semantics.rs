//! Seeded DST sweeps of REST write / read semantics over
//! `ApiPipeline<MvccCacher>` against a reference model (the invariants of
//! upstream `test/integration/{dryrun,apiserver}`: `TestDryRun`,
//! `TestPatchConflicts`, `TestNoOpUpdateSameResourceVersion`,
//! `TestAPIListChunking`, `TestAPIListChunkingWithLabelSelector`).
//!
//! * [`writes_match_model_and_dry_run_never_persists`] — random `POST` /
//!   `PUT` (current, stale and absent `resourceVersion`) / JSON merge /
//!   strategic merge / JSON patch / `DELETE` on a few `ConfigMap`s: every
//!   status code, `data` and `labels` follow the model; a changing write
//!   gets a `resourceVersion` above every earlier one, a no-op write keeps
//!   it; each write is sometimes preceded by its `dryRun=All` twin, which
//!   must return the same status and (modulo server-assigned metadata) the
//!   same object, and must leave the object and the collection revision
//!   untouched.
//! * [`paginated_selector_lists_are_one_snapshot`] — `limit` / `continue`
//!   pages under label selectors with writes between pages: pages hold at
//!   most `limit` items, carry the first page's `resourceVersion`, and
//!   concatenate to exactly the selected objects of the first page's
//!   snapshot, in key order.
//! * [`concurrent_patches_never_lose_an_update`] — parallel merge and
//!   strategic merge patches of one object all succeed and all land.
//!
//! Replay a failing seed with `DST_SEED=<seed> DST_ITERS=1 cargo test -p
//! rk-apiserver --test suite prop_api_semantics`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::RestRequest;
use rk_client_api::Identity;
use rk_dst::{DstCtx, DstRng, Sweep, dst_always, dst_sometimes};
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Map, Value, json};

use crate::common::{call_raw, esc, json_of};

type Api = ApiPipeline<MvccCacher>;
type Strs = BTreeMap<String, String>;

const CMS: &str = "/api/v1/namespaces/dst/configmaps";
const NAMES: &[&str] = &["c0", "c1", "c2"];
const KEYS: &[&str] = &["a", "b", "c"];
const VALS: &[&str] = &["1", "2"];

fn send(api: &Api, method: Method, target: &str, body: &Value, ct: &str) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    json_of(call_raw(api, method, target, &raw, ct, "application/json"))
}

fn get(api: &Api, name: &str) -> (u16, Value) {
    send(api, Method::Get, &format!("{CMS}/{name}"), &Value::Null, "")
}

fn collection_rv(api: &Api) -> String {
    let (c, l) = send(api, Method::Get, CMS, &Value::Null, "");
    assert_eq!(c, 200, "{l}");
    l["metadata"]["resourceVersion"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn rv_of(o: &Value) -> u64 {
    o["metadata"]["resourceVersion"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no numeric resourceVersion in {o}"))
}

fn strs(v: &Value) -> Strs {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("<non-string>").to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn rand_strs(rng: &mut DstRng) -> Strs {
    let mut m = Strs::new();
    for k in KEYS {
        if rng.chance(1, 2) {
            m.insert((*k).to_owned(), (*rng.choose(VALS).unwrap()).to_owned());
        }
    }
    m
}

/// A patch: `Some` sets, `None` removes.
fn rand_patch(rng: &mut DstRng) -> BTreeMap<String, Option<String>> {
    let mut m = BTreeMap::new();
    for k in KEYS {
        if rng.chance(1, 2) {
            let v = if rng.chance(1, 3) {
                None
            } else {
                Some((*rng.choose(VALS).unwrap()).to_owned())
            };
            m.insert((*k).to_owned(), v);
        }
    }
    m
}

fn apply_patch(m: &mut Strs, p: &BTreeMap<String, Option<String>>) {
    for (k, v) in p {
        match v {
            Some(v) => {
                m.insert(k.clone(), v.clone());
            }
            None => {
                m.remove(k);
            }
        }
    }
}

fn patch_json(p: &BTreeMap<String, Option<String>>) -> Value {
    Value::Object(
        p.iter()
            .map(|(k, v)| (k.clone(), v.as_ref().map_or(Value::Null, |s| json!(s))))
            .collect::<Map<_, _>>(),
    )
}

fn object(name: &str, data: &Strs, labels: &Strs, rv: Option<&str>) -> Value {
    let mut meta = json!({"name": name, "labels": labels});
    if let Some(rv) = rv {
        meta["resourceVersion"] = json!(rv);
    }
    json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta, "data": data})
}

#[derive(Clone, Debug, PartialEq)]
struct Live {
    data: Strs,
    labels: Strs,
    rv: u64,
}

/// A write with the request to send and the model's verdict.
struct Planned {
    what: String,
    method: Method,
    target: String,
    body: Value,
    content_type: &'static str,
    code: u16,
    /// `(data, labels)` after the write (`None` = absent).
    after: Option<(Strs, Strs)>,
}

fn plan(rng: &mut DstRng, model: &BTreeMap<String, Live>) -> Planned {
    let name = *rng.choose(NAMES).unwrap();
    let cur = model.get(name);
    let item = format!("{CMS}/{name}");
    let (data, labels) = cur.map_or_else(
        || (Strs::new(), Strs::new()),
        |l| (l.data.clone(), l.labels.clone()),
    );
    match rng.gen_range(0..6) {
        0 => {
            let (d, l) = (rand_strs(rng), rand_strs(rng));
            Planned {
                what: format!("create {name} data={d:?} labels={l:?}"),
                method: Method::Post,
                target: CMS.to_owned(),
                body: object(name, &d, &l, None),
                content_type: "application/json",
                code: if cur.is_some() { 409 } else { 201 },
                after: Some(cur.map_or((d, l), |_| (data.clone(), labels.clone()))),
            }
        }
        1 => {
            let (d, l) = (rand_strs(rng), rand_strs(rng));
            let mode = rng.gen_range(0..3);
            let rv = match (mode, cur) {
                (0, Some(c)) => Some(format!("{:013}", c.rv)),
                (1, _) => Some("9999999999999".to_owned()),
                _ => None,
            };
            let code = match (cur, mode) {
                (None, _) => 404,
                (Some(_), 1) => 409,
                (Some(_), _) => 200,
            };
            Planned {
                what: format!("put {name} rv={rv:?} data={d:?} labels={l:?}"),
                method: Method::Put,
                target: item,
                body: object(name, &d, &l, rv.as_deref()),
                content_type: "application/json",
                code,
                after: cur.map(|_| if code == 200 { (d, l) } else { (data, labels) }),
            }
        }
        2 | 3 => {
            let (pd, pl) = (rand_patch(rng), rand_patch(rng));
            let smp = rng.gen_bool();
            let mut body = json!({});
            if !pd.is_empty() {
                body["data"] = patch_json(&pd);
            }
            if !pl.is_empty() {
                body["metadata"] = json!({"labels": patch_json(&pl)});
            }
            let (mut d, mut l) = (data, labels);
            apply_patch(&mut d, &pd);
            apply_patch(&mut l, &pl);
            Planned {
                what: format!("{} {name} {body}", if smp { "smp" } else { "merge" }),
                method: Method::Patch,
                target: item,
                body,
                content_type: if smp {
                    "application/strategic-merge-patch+json"
                } else {
                    "application/merge-patch+json"
                },
                code: if cur.is_some() { 200 } else { 404 },
                after: cur.map(|_| (d, l)),
            }
        }
        4 => {
            // Only operations valid against the model's object.
            let mut d = data;
            let mut ops = vec![json!({"op": "test", "path": "/metadata/name", "value": name})];
            if d.is_empty() {
                ops.push(json!({"op": "add", "path": "/data", "value": {}}));
            }
            for (k, v) in rand_patch(rng) {
                match (v, d.contains_key(&k)) {
                    (Some(v), present) => {
                        let op = if present { "replace" } else { "add" };
                        ops.push(json!({"op": op, "path": format!("/data/{k}"), "value": v}));
                        d.insert(k, v);
                    }
                    (None, true) => {
                        ops.push(json!({"op": "remove", "path": format!("/data/{k}")}));
                        d.remove(&k);
                    }
                    (None, false) => {}
                }
            }
            let body = Value::Array(ops);
            Planned {
                what: format!("json-patch {name} {body}"),
                method: Method::Patch,
                target: item,
                body,
                content_type: "application/json-patch+json",
                code: if cur.is_some() { 200 } else { 404 },
                after: cur.map(|_| (d, labels)),
            }
        }
        _ => Planned {
            what: format!("delete {name}"),
            method: Method::Delete,
            target: item,
            body: Value::Null,
            content_type: "application/json",
            code: if cur.is_some() { 200 } else { 404 },
            after: None,
        },
    }
}

/// The object minus what the server assigns per write.
fn normalized(o: &Value) -> Value {
    let mut o = o.clone();
    if let Some(m) = o.get_mut("metadata").and_then(Value::as_object_mut) {
        for k in [
            "uid",
            "resourceVersion",
            "creationTimestamp",
            "managedFields",
            "deletionTimestamp",
        ] {
            m.remove(k);
        }
    }
    o
}

fn with_dry_run(target: &str) -> String {
    let sep = if target.contains('?') { '&' } else { '?' };
    format!("{target}{sep}dryRun=All")
}

fn writes_scenario(ctx: &mut DstCtx) -> Result<(), String> {
    let api = ApiPipeline::new(MvccCacher::new());
    let mut model: BTreeMap<String, Live> = BTreeMap::new();
    let mut max_rv = 0u64;
    let mut log = String::new();
    let steps = 30 + ctx.rng.gen_index(30);
    for step in 0..steps {
        let p = plan(&mut ctx.rng, &model);
        let name = p.target.rsplit('/').next().unwrap_or_default().to_owned();
        let name = if p.method == Method::Post {
            p.body["metadata"]["name"].as_str().unwrap().to_owned()
        } else {
            name
        };
        writeln!(log, "#{step} {}", p.what).unwrap();
        let fail = |msg: String| Err(format!("{msg}\nops:\n{log}"));

        let dry = ctx.rng.chance(1, 3).then(|| {
            let before = (get(&api, &name), collection_rv(&api));
            let resp = send(
                &api,
                p.method,
                &with_dry_run(&p.target),
                &p.body,
                p.content_type,
            );
            (before, resp, (get(&api, &name), collection_rv(&api)))
        });
        if let Some((before, resp, after)) = &dry {
            dst_sometimes!(resp.0 == 200 || resp.0 == 201, "dry-run write accepted");
            if resp.0 != p.code {
                return fail(format!(
                    "dry-run: code {} != model {}: {}",
                    resp.0, p.code, resp.1
                ));
            }
            dst_always!(before == after, "dry-run never persists");
            if before != after {
                return fail(format!("dry-run changed state: {before:?} -> {after:?}"));
            }
        }

        let (code, body) = send(&api, p.method, &p.target, &p.body, p.content_type);
        if code != p.code {
            return fail(format!("code {code} != model {}: {body}", p.code));
        }
        if let Some((_, (dc, dbody), _)) = &dry {
            if *dc < 300 && p.method != Method::Delete && normalized(dbody) != normalized(&body) {
                return fail(format!("dry-run reply {dbody}\n!= real reply {body}"));
            }
        }

        let old = model.get(&name).cloned();
        match (&p.after, code) {
            (Some((d, l)), 200 | 201) => {
                let rv = rv_of(&body);
                let changed = old.as_ref().is_none_or(|o| o.data != *d || o.labels != *l);
                dst_sometimes!(!changed && code == 200, "no-op write exercised");
                if changed && rv <= max_rv {
                    return fail(format!(
                        "changing write got rv {rv} <= earlier max {max_rv}"
                    ));
                }
                if let Some(o) = old.as_ref().filter(|_| !changed) {
                    if rv != o.rv {
                        return fail(format!("no-op write moved rv {} -> {rv}", o.rv));
                    }
                }
                max_rv = max_rv.max(rv);
                model.insert(
                    name.clone(),
                    Live {
                        data: d.clone(),
                        labels: l.clone(),
                        rv,
                    },
                );
            }
            (None, 200) => {
                model.remove(&name);
            }
            _ => {}
        }

        // Every object reads back exactly as modelled.
        for n in NAMES {
            let (c, o) = get(&api, n);
            match model.get(*n) {
                None if c == 404 => {}
                Some(want) if c == 200 => {
                    let got = Live {
                        data: strs(&o["data"]),
                        labels: strs(&o["metadata"]["labels"]),
                        rv: rv_of(&o),
                    };
                    if got != *want {
                        return fail(format!("{n}: read {got:?}, model {want:?}"));
                    }
                }
                want => return fail(format!("{n}: GET {c} {o}, model {want:?}")),
            }
        }
    }
    Ok(())
}

#[test]
fn writes_match_model_and_dry_run_never_persists() {
    Sweep::new("prop_api_semantics_writes")
        .expect_sometimes(&["dry-run write accepted", "no-op write exercised"])
        .run(writes_scenario);
}

/// Label selectors of the pagination sweep with their reference matchers.
type Matcher = fn(&Strs) -> bool;
const SELECTORS: &[(&str, Matcher)] = &[
    ("", |_| true),
    ("app=a", |l| l.get("app").is_some_and(|v| v == "a")),
    ("app!=a", |l| l.get("app").is_none_or(|v| v != "a")),
    ("app in (a,b)", |l| {
        l.get("app").is_some_and(|v| v == "a" || v == "b")
    }),
    ("app notin (a)", |l| l.get("app").is_none_or(|v| v != "a")),
    ("tier", |l| l.contains_key("tier")),
    ("!tier", |l| !l.contains_key("tier")),
    ("app=b,tier=x", |l| {
        l.get("app").is_some_and(|v| v == "b") && l.get("tier").is_some_and(|v| v == "x")
    }),
];

fn rand_labels(rng: &mut DstRng) -> Strs {
    let mut l = Strs::new();
    if let Some(v) = rng.choose(&["a", "b", "c", ""]).filter(|v| !v.is_empty()) {
        l.insert("app".to_owned(), (*v).to_owned());
    }
    if let Some(v) = rng.choose(&["x", "y", ""]).filter(|v| !v.is_empty()) {
        l.insert("tier".to_owned(), (*v).to_owned());
    }
    l
}

fn create(api: &Api, name: &str, labels: &Strs) -> Result<(), String> {
    let (c, o) = send(
        api,
        Method::Post,
        CMS,
        &object(name, &Strs::new(), labels, None),
        "application/json",
    );
    if c == 201 {
        Ok(())
    } else {
        Err(format!("create {name}: {c} {o}"))
    }
}

fn pagination_scenario(ctx: &mut DstCtx) -> Result<(), String> {
    let api = ApiPipeline::new(MvccCacher::new());
    let rng = &mut ctx.rng;
    let mut live: BTreeMap<String, Strs> = BTreeMap::new();
    let mut next = 0usize;
    for _ in 0..(3 + rng.gen_index(10)) {
        let (name, l) = (format!("o{next:03}"), rand_labels(rng));
        next += 1;
        create(&api, &name, &l)?;
        live.insert(name, l);
    }
    let (sel, matches) = *rng.choose(SELECTORS).unwrap();
    let limit = 1 + rng.gen_index(4);
    let want: Vec<String> = live
        .iter()
        .filter(|(_, l)| matches(l))
        .map(|(n, _)| n.clone())
        .collect();
    let mut got: Vec<String> = Vec::new();
    let mut cont = String::new();
    let mut snapshot_rv: Option<String> = None;
    let mut log = format!("selector={sel:?} limit={limit} want={want:?}\n");
    for page in 0.. {
        let mut target = format!("{CMS}?limit={limit}");
        if !sel.is_empty() {
            write!(target, "&labelSelector={}", esc(sel)).unwrap();
        }
        if !cont.is_empty() {
            write!(target, "&continue={}", esc(&cont)).unwrap();
        }
        let (c, l) = send(&api, Method::Get, &target, &Value::Null, "");
        if c != 200 {
            return Err(format!("page {page}: {c} {l}\n{log}"));
        }
        let items: Vec<String> = l["items"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|o| {
                        o["metadata"]["name"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned()
                    })
                    .collect()
            })
            .unwrap_or_default();
        writeln!(log, "page {page}: {items:?} meta={}", l["metadata"]).unwrap();
        if items.len() > limit {
            return Err(format!("page over limit\n{log}"));
        }
        let rv = l["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        match &snapshot_rv {
            None => snapshot_rv = Some(rv),
            Some(first) if *first != rv => {
                return Err(format!("page rv {rv} != first page rv {first}\n{log}"));
            }
            Some(_) => {}
        }
        got.extend(items);
        if let Some(rem) = l["metadata"]["remainingItemCount"].as_u64() {
            let left = want.len().saturating_sub(got.len());
            if usize::try_from(rem).ok() != Some(left) {
                return Err(format!("remainingItemCount {rem} != {left}\n{log}"));
            }
        }
        l["metadata"]["continue"]
            .as_str()
            .unwrap_or_default()
            .clone_into(&mut cont);
        if cont.is_empty() {
            break;
        }
        dst_sometimes!(true, "continued page");
        // Writes between pages must not leak into the snapshot.
        match rng.gen_range(0..3) {
            0 => {
                let (name, l) = (format!("o{next:03}"), rand_labels(rng));
                next += 1;
                create(&api, &name, &l)?;
                writeln!(log, "  create {name} {l:?}").unwrap();
            }
            1 => {
                let names: Vec<&String> = live.keys().collect();
                if let Some(n) = rng.choose(&names).map(|n| (*n).clone()) {
                    let (c, o) = send(
                        &api,
                        Method::Delete,
                        &format!("{CMS}/{n}"),
                        &Value::Null,
                        "",
                    );
                    if c == 200 {
                        live.remove(&n);
                        writeln!(log, "  delete {n}").unwrap();
                    } else if c != 404 {
                        return Err(format!("delete {n}: {c} {o}\n{log}"));
                    }
                }
            }
            _ => {
                let names: Vec<&String> = live.keys().collect();
                if let Some(n) = rng.choose(&names).map(|n| (*n).clone()) {
                    let l = rand_labels(rng);
                    let body = json!({"metadata": {"labels": {"app": l.get("app"), "tier": l.get("tier")}}});
                    let (c, o) = send(
                        &api,
                        Method::Patch,
                        &format!("{CMS}/{n}"),
                        &body,
                        "application/merge-patch+json",
                    );
                    if c != 200 {
                        return Err(format!("relabel {n}: {c} {o}\n{log}"));
                    }
                    live.insert(n.clone(), l.clone());
                    writeln!(log, "  relabel {n} {l:?}").unwrap();
                }
            }
        }
    }
    dst_always!(
        got == want,
        "paginated list equals the first page's snapshot"
    );
    if got != want {
        return Err(format!("pages {got:?} != snapshot {want:?}\n{log}"));
    }
    Ok(())
}

#[test]
fn paginated_selector_lists_are_one_snapshot() {
    Sweep::new("prop_api_semantics_pagination")
        .expect_sometimes(&["continued page"])
        .run(pagination_scenario);
}

#[test]
fn concurrent_patches_never_lose_an_update() {
    const WRITERS: usize = 8;
    const EACH: usize = 6;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let api = Arc::new(ApiPipeline::new(MvccCacher::new()));
    create(&api, "hot", &Strs::new()).unwrap();
    let codes: Vec<(String, u16, String)> = rt.block_on(async {
        let mut tasks = Vec::new();
        for w in 0..WRITERS {
            let api = Arc::clone(&api);
            tasks.push(tokio::spawn(async move {
                let id = Identity::new("system:admin").with_group("system:masters");
                let target = format!("{CMS}/hot");
                let mut out = Vec::new();
                for i in 0..EACH {
                    let key = format!("w{w}-{i}");
                    let body = serde_json::to_vec(&json!({
                        "metadata": {"labels": {key.clone(): "v"}},
                        "data": {key.clone(): "v"},
                    }))
                    .unwrap();
                    let ct = if (w + i) % 2 == 0 {
                        "application/merge-patch+json"
                    } else {
                        "application/strategic-merge-patch+json"
                    };
                    let r = api
                        .handle(&RestRequest {
                            method: Method::Patch,
                            target: &target,
                            accept: "application/json",
                            content_type: ct,
                            body: &body,
                            identity: &id,
                            user_agent: "",
                            raw_items: false,
                            if_none_match: "",
                            accept_encoding: "",
                        })
                        .await;
                    let (c, v) = json_of(r);
                    out.push((key, c, v["message"].as_str().unwrap_or_default().to_owned()));
                    tokio::task::yield_now().await;
                }
                out
            }));
        }
        let mut all = Vec::new();
        for t in tasks {
            all.extend(t.await.unwrap());
        }
        all
    });
    let failed: Vec<_> = codes.iter().filter(|(_, c, _)| *c != 200).collect();
    assert!(
        failed.is_empty(),
        "patches must retry conflicts internally: {failed:?}"
    );
    let (c, o) = get(&api, "hot");
    assert_eq!(c, 200, "{o}");
    let (labels, data) = (strs(&o["metadata"]["labels"]), strs(&o["data"]));
    for (key, _, _) in &codes {
        assert_eq!(
            labels.get(key).map(String::as_str),
            Some("v"),
            "lost label {key}: {o}"
        );
        assert_eq!(
            data.get(key).map(String::as_str),
            Some("v"),
            "lost data {key}: {o}"
        );
    }
    assert_eq!(labels.len(), WRITERS * EACH);
}
