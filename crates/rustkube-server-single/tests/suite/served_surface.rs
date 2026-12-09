//! Served-surface check (definition of done, rule 1: "shipped is done").
//!
//! Starts the single-node server through [`SingleNodeServer::start`] — the
//! construction path of the release binary's `main` — reads legacy discovery
//! over HTTPS with the admin kubeconfig and compares it with the committed
//! fixture `tools/served-surface/surface.json`:
//!
//! * `upstream`: what a stock `kube-apiserver` v1.37.3 serves by default
//!   (recorded once by `tools/served-surface/record_upstream.py`);
//! * `owners`: the build-graph node owning each resource (the only place
//!   ownership is recorded; a node's status is read from
//!   `docs/build-graph/graph.yaml` at test time);
//! * `missing`: the upstream resources the shipped server does not serve
//!   yet. Everything else in `upstream` is the served baseline.
//!
//! Rules (the same as `tools/served-surface/surface.py`, which the release
//! binary gate `tools/served-surface/run.sh` applies):
//!
//! * a resource of the served baseline is served with exactly the upstream
//!   scope, kind, singular name, verbs, short names, categories and
//!   subresource response kind, whatever the status of its owner;
//! * a resource listed in `missing` passes only while it is not served AND
//!   its owner is not `done`;
//! * a resource that is served but still listed in `missing` fails: the
//!   change that starts serving it deletes its line in the same commit;
//! * nothing outside the upstream surface is served, except an `addons`
//!   group-version (the built-in `metrics.k8s.io/v1beta1`, on by default:
//!   upstream and K3s serve it via an aggregated metrics-server): absent, or
//!   served exactly with its recorded resources and its `/apis` group.
//!
//! There is no ledger of exceptions for upstream resources.
//!
//! `missing` is never merged by hand: with `RK_SERVED_SURFACE_OUT=<file>` the
//! test writes the served snapshot it fetched (before comparing), and
//! `cargo xtask regen-surface --served <file>` (or `--boot`, which runs this
//! test) drops every served key from `missing` — prune-only, so the ratchet
//! still fails on a resource that stopped being served. See
//! `crates/xtask/src/served_surface.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{Map, Value, json};

use super::*;

/// Fields compared between upstream and the served surface.
const COMPARED: [&str; 8] = [
    "kind",
    "namespaced",
    "singularName",
    "verbs",
    "shortNames",
    "categories",
    "group",
    "version",
];

fn repo_file(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// `{node id: status}` of the build graph (top-level `- id:` / `  status:`).
fn graph_statuses(graph: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut current: Option<&str> = None;
    for line in graph.lines() {
        if let Some(id) = line.strip_prefix("- id: ") {
            current = Some(id.trim());
        } else if let (Some(status), Some(id)) = (line.strip_prefix("  status: "), current) {
            let dup = out.insert(id.to_owned(), status.trim().to_owned());
            assert!(dup.is_none(), "node {id} has two status lines");
        }
    }
    out
}

/// The most specific owner rule: the exact name, `<resource>/*`, the
/// resource of a subresource, then `*`.
fn owner_rule<'a>(rules: Option<&'a Map<String, Value>>, name: &str) -> Option<&'a str> {
    let rules = rules?;
    let get = |k: &str| rules.get(k).and_then(Value::as_str);
    if let Some(n) = get(name) {
        return Some(n);
    }
    if let Some((parent, _)) = name.split_once('/') {
        if let Some(n) = get(&format!("{parent}/*")).or_else(|| get(parent)) {
            return Some(n);
        }
    }
    get("*")
}

fn sorted_strings(v: Option<&Value>) -> Vec<String> {
    let mut out: Vec<String> = v
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// One discovery `APIResource`, normalized like the fixture.
fn normalize_resource(r: &Value) -> Value {
    let mut out = Map::new();
    out.insert("kind".into(), r["kind"].clone());
    out.insert("namespaced".into(), json!(r["namespaced"] == true));
    out.insert(
        "singularName".into(),
        json!(r["singularName"].as_str().unwrap_or("")),
    );
    out.insert("verbs".into(), json!(sorted_strings(r.get("verbs"))));
    for list in ["shortNames", "categories"] {
        let v = sorted_strings(r.get(list));
        if !v.is_empty() {
            out.insert(list.into(), json!(v));
        }
    }
    let field = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("");
    if !field("group").is_empty() || !field("version").is_empty() {
        out.insert("group".into(), json!(field("group")));
        out.insert("version".into(), json!(field("version")));
    }
    Value::Object(out)
}

/// Admin mTLS access to the server under test.
#[derive(Clone, Copy)]
struct Admin<'a> {
    addr: SocketAddr,
    ca: &'a str,
    cert: &'a str,
    key: &'a str,
}

impl Admin<'_> {
    async fn send(
        self,
        method: &str,
        path: &str,
        accept: &str,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let mut headers = vec![("accept", accept)];
        if body.is_some() {
            headers.push(("content-type", "application/json"));
        }
        let (code, out) = raw_https_request_body(
            self.addr,
            method,
            path,
            self.ca,
            Some((self.cert, self.key)),
            &headers,
            body.map(|b| Bytes::from(b.to_string())).unwrap_or_default(),
        )
        .await
        .unwrap();
        let doc = serde_json::from_str(&out).unwrap_or(Value::String(out));
        (code, doc)
    }

    async fn get(self, path: &str) -> (u16, Value) {
        self.send("GET", path, "application/json", None).await
    }

    async fn get_with_headers(self, path: &str) -> (u16, Vec<(String, String)>, Value) {
        let (code, headers, body) = raw_https_exchange(
            self.addr,
            "GET",
            path,
            self.ca,
            Some((self.cert, self.key)),
            &[("accept", "application/json")],
        )
        .await
        .unwrap();
        let out = String::from_utf8_lossy(&body).into_owned();
        let doc = serde_json::from_str(&out).unwrap_or(Value::String(out));
        let hdrs = headers
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
            .collect();
        (code, hdrs, doc)
    }

    async fn post(self, path: &str, body: &Value) -> (u16, Value) {
        self.send("POST", path, "application/json", Some(body))
            .await
    }

    async fn put(self, path: &str, body: &Value) -> (u16, Value) {
        self.send("PUT", path, "application/json", Some(body)).await
    }

    async fn delete(self, path: &str, body: Option<&Value>) -> (u16, Value) {
        self.send("DELETE", path, "application/json", body).await
    }
}

/// The served surface in the fixture's shape (`coreVersions`, `groups`,
/// `resources`).
async fn fetch_served(admin: Admin<'_>) -> Value {
    let get = |path: String| async move {
        let (code, doc) = admin.get(&path).await;
        assert_eq!(code, 200, "GET {path}: {doc}");
        doc
    };
    let api = get("/api".to_owned()).await;
    let core = sorted_strings(api.get("versions"));
    let mut gvs: Vec<String> = core.clone();
    let mut groups = Vec::new();
    let apis = get("/apis".to_owned()).await;
    for g in apis["groups"].as_array().cloned().unwrap_or_default() {
        let name = g["name"].as_str().unwrap().to_owned();
        let versions: Vec<String> = g["versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["version"].as_str().unwrap().to_owned())
            .collect();
        gvs.extend(versions.iter().map(|v| format!("{name}/{v}")));
        groups.push(json!({
            "name": name,
            "versions": versions,
            "preferredVersion": g["preferredVersion"]["version"],
        }));
    }
    let mut resources = Map::new();
    for gv in gvs {
        let path = if gv.contains('/') {
            format!("/apis/{gv}")
        } else {
            format!("/api/{gv}")
        };
        let doc = get(path).await;
        assert_eq!(doc["groupVersion"], json!(gv));
        let mut rs = Map::new();
        for r in doc["resources"].as_array().cloned().unwrap_or_default() {
            rs.insert(
                r["name"].as_str().unwrap().to_owned(),
                normalize_resource(&r),
            );
        }
        resources.insert(gv, Value::Object(rs));
    }
    json!({ "coreVersions": core, "groups": groups, "resources": resources })
}

/// Shape errors of the fixture's `addons` allowlist: a non-empty `reason`
/// and no overlap with an upstream group or group-version.
fn addon_problems(upstream: &Value, addons: Option<&Map<String, Value>>) -> Vec<String> {
    let mut failures = Vec::new();
    for (gv, addon) in addons.into_iter().flatten() {
        let group = gv.split_once('/').map(|(g, _)| g);
        let upstream_group = upstream["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| Some(g["name"].as_str().unwrap()) == group);
        if group.is_none() || upstream["resources"].get(gv).is_some() || upstream_group {
            failures.push(format!("addon {gv}: overlaps the upstream surface"));
        }
        if addon["reason"].as_str().is_none_or(|r| r.trim().is_empty()) {
            failures.push(format!("addon {gv}: needs a non-empty `reason`"));
        }
    }
    failures
}

/// Failures of the served add-on group-version `gv` (`rs`) against its
/// recorded resources: none more, none less, the same compared fields.
fn compare_addon(gv: &str, addon: &Value, rs: &Value) -> Vec<String> {
    let mut failures = Vec::new();
    let want = addon["resources"].as_object().unwrap();
    let got = rs.as_object().unwrap();
    let names: BTreeSet<&String> = want.keys().chain(got.keys()).collect();
    for name in names {
        let (Some(w), Some(g)) = (want.get(name), got.get(name)) else {
            failures.push(if want.contains_key(name) {
                format!("{gv}/{name}: the {gv} add-on is served without it")
            } else {
                format!("{gv}/{name}: served but not a resource of the {gv} add-on")
            });
            continue;
        };
        for f in COMPARED {
            if w.get(f) != g.get(f) {
                failures.push(format!(
                    "{gv}/{name}: {f} differs from the {gv} add-on: served {}, recorded {}",
                    g.get(f).unwrap_or(&Value::Null),
                    w.get(f).unwrap_or(&Value::Null),
                ));
            }
        }
    }
    failures
}

/// Adds the `/apis` group entry each served add-on group-version implies.
fn add_addon_groups(want_groups: &mut BTreeMap<String, Value>, served_addons: &[(&str, &Value)]) {
    for &(gv, addon) in served_addons {
        let Some((group, version)) = gv.split_once('/') else {
            continue;
        };
        let entry = want_groups.entry(group.to_owned()).or_insert_with(|| {
            json!({ "name": group, "versions": [], "preferredVersion": addon["preferredVersion"] })
        });
        entry["versions"]
            .as_array_mut()
            .unwrap()
            .push(json!(version));
    }
}

/// Failures of `served` against the fixture (empty: the gate passes).
#[allow(clippy::too_many_lines)]
fn compare(fixture: &Value, served: &Value, statuses: &BTreeMap<String, String>) -> Vec<String> {
    let upstream = &fixture["upstream"];
    let up_res = upstream["resources"].as_object().unwrap();
    let served_res = served["resources"].as_object().unwrap();
    let mut failures = Vec::new();
    let mut expect_gvs = BTreeSet::new();

    // The `missing` list is a plain sorted list of upstream resource keys.
    if fixture.get("reopen").is_some() {
        failures.push(
            "fixture: the `reopen` ledger is gone; list unserved resources in `missing`".to_owned(),
        );
    }
    let listed: Vec<&str> = fixture["missing"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let missing: BTreeSet<&str> = listed.iter().copied().collect();
    if listed != missing.iter().copied().collect::<Vec<_>>() {
        failures.push("fixture: `missing` must be sorted and free of duplicates".to_owned());
    }
    for key in &listed {
        let known = up_res.iter().any(|(gv, rs)| {
            key.strip_prefix(gv.as_str())
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|name| rs.get(name).is_some())
        });
        if !known {
            failures.push(format!(
                "{key}: listed in `missing` but not an upstream resource"
            ));
        }
    }

    for (gv, rs) in up_res {
        let rules = fixture["owners"].get(gv).and_then(Value::as_object);
        for (name, want) in rs.as_object().unwrap() {
            let key = format!("{gv}/{name}");
            let got = served_res.get(gv).and_then(|m| m.get(name));
            let is_missing = missing.contains(key.as_str());
            if !is_missing {
                expect_gvs.insert(gv.clone());
            }
            let Some(node) = owner_rule(rules, name) else {
                failures.push(format!("{key}: no owner rule in the fixture"));
                continue;
            };
            let Some(status) = statuses.get(node) else {
                failures.push(format!(
                    "{key}: owner {node:?} is not a node of the build graph"
                ));
                continue;
            };
            if is_missing {
                if got.is_some() {
                    failures.push(format!(
                        "{key}: served but listed in `missing` (owner {node}): delete its line from `missing` in tools/served-surface/surface.json in the same change"
                    ));
                } else if status == "done" {
                    failures.push(format!("{key}: owned by done node {node} but NOT served"));
                }
                continue;
            }
            let Some(got) = got else {
                failures.push(format!(
                    "{key}: in the served baseline (owner {node}, {status}) but NOT served"
                ));
                continue;
            };
            for f in COMPARED {
                if want.get(f) != got.get(f) {
                    failures.push(format!(
                        "{key}: {f} differs from upstream (owner {node}): served {}, upstream {}",
                        got.get(f).unwrap_or(&Value::Null),
                        want.get(f).unwrap_or(&Value::Null),
                    ));
                }
            }
        }
    }
    let addons = fixture.get("addons").and_then(Value::as_object);
    failures.extend(addon_problems(upstream, addons));
    let mut served_addons = Vec::new();
    for (gv, rs) in served_res {
        if let Some(addon) = addons
            .and_then(|a| a.get(gv))
            .filter(|_| !up_res.contains_key(gv))
        {
            // An expected RustKube add-on: served exactly as recorded.
            failures.extend(compare_addon(gv, addon, rs));
            served_addons.push((gv.as_str(), addon));
            continue;
        }
        for name in rs.as_object().unwrap().keys() {
            if up_res.get(gv).and_then(|m| m.get(name)).is_none() {
                failures.push(format!(
                    "{gv}/{name}: served but not part of the upstream {} surface",
                    upstream["kubernetesVersion"]
                ));
            }
        }
    }

    // A group-version is served exactly when one of its resources is in the
    // served baseline.
    let want_core: Vec<&Value> = upstream["coreVersions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| expect_gvs.contains(v.as_str().unwrap()))
        .collect();
    if served["coreVersions"] != json!(want_core) {
        failures.push(format!(
            "/api versions: served {}, expected {}",
            served["coreVersions"],
            json!(want_core)
        ));
    }
    let mut want_groups = BTreeMap::new();
    for g in upstream["groups"].as_array().unwrap() {
        let name = g["name"].as_str().unwrap();
        let versions: Vec<&str> = g["versions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .filter(|v| expect_gvs.contains(&format!("{name}/{v}")))
            .collect();
        let Some(first) = versions.first() else {
            continue;
        };
        let preferred = g["preferredVersion"].as_str().unwrap();
        let preferred = if versions.contains(&preferred) {
            preferred
        } else {
            first
        };
        want_groups.insert(
            name.to_owned(),
            json!({ "name": name, "versions": versions, "preferredVersion": preferred }),
        );
    }
    add_addon_groups(&mut want_groups, &served_addons);
    let got_groups: BTreeMap<String, Value> = served["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| (g["name"].as_str().unwrap().to_owned(), g.clone()))
        .collect();
    if got_groups != want_groups {
        failures.push(format!(
            "/apis groups: served {}, expected {}",
            json!(got_groups.values().collect::<Vec<_>>()),
            json!(want_groups.values().collect::<Vec<_>>())
        ));
    }
    failures
}

/// The gate itself, negative controls on the committed fixture (derived
/// from it, so they keep working as the `missing` list shrinks) and a smoke
/// of what the newly served kinds need from the shipped server: the system
/// PriorityClasses, the Job strategy + controller, StorageClass update
/// validation, CRDs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn served_surface_matches_upstream_for_done_nodes() {
    let fixture: Value =
        serde_json::from_str(&repo_file("tools/served-surface/surface.json")).unwrap();
    let statuses = graph_statuses(&repo_file("docs/build-graph/graph.yaml"));
    assert!(statuses.len() > 100, "build graph not parsed");

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    // The release default: the in-process controller manager runs.
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let addr = h.local_addr();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Admin {
        addr,
        ca: &kc.ca_cert_pem,
        cert: &kc.client_cert_pem,
        key: &kc.client_key_pem,
    };

    let served = fetch_served(admin).await;
    if let Some(out) = std::env::var_os("RK_SERVED_SURFACE_OUT") {
        std::fs::write(&out, format!("{served:#}\n")).unwrap();
    }
    let failures = compare(&fixture, &served, &statuses);
    assert!(
        failures.is_empty(),
        "served surface differs from tools/served-surface/surface.json:\n  {}",
        failures.join("\n  ")
    );

    // --- negative controls on the comparison -----------------------------
    let without = |gv: &str, name: &str| {
        let mut s = served.clone();
        let removed = s["resources"][gv].as_object_mut().unwrap().remove(name);
        assert!(removed.is_some(), "{gv}/{name} is served");
        s
    };
    // (a) A baseline resource must stay served whatever its owner's status:
    // with the owner reopened, in progress or done alike.
    for status in ["todo", "in-progress", "done"] {
        let mut st = statuses.clone();
        st.insert("rk-controllers-workloads".to_owned(), status.to_owned());
        assert_eq!(
            compare(&fixture, &without("batch/v1", "jobs"), &st),
            [format!(
                "batch/v1/jobs: in the served baseline (owner rk-controllers-workloads, {status}) but NOT served"
            )]
        );
    }
    for (gv, name) in [
        ("storage.k8s.io/v1", "volumeattachments/status"),
        ("v1", "bindings"),
        ("v1", "componentstatuses"),
    ] {
        let f = compare(&fixture, &without(gv, name), &statuses);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(
            f.first()
                .unwrap()
                .starts_with(&format!("{gv}/{name}: in the served baseline (owner ")),
            "{f:?}"
        );
    }
    let mut wrong = served.clone();
    wrong["resources"]["node.k8s.io/v1"]["runtimeclasses"]["verbs"] = json!(["get", "list"]);
    let f = compare(&fixture, &wrong, &statuses);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(
        f.first().unwrap().starts_with(
            "node.k8s.io/v1/runtimeclasses: verbs differs from upstream (owner rk-api-groups-rest)"
        ),
        "{f:?}"
    );
    let mut unknown = served.clone();
    unknown["resources"]["v1"]["widgets"] = json!({});
    assert_eq!(
        compare(&fixture, &unknown, &statuses),
        ["v1/widgets: served but not part of the upstream \"v1.37.3\" surface"]
    );
    // The built-in metrics API is the expected add-on (on by default):
    // served exactly as recorded; absent (`--no-metrics-api`) also passes;
    // a different shape or an extra resource fails.
    assert!(
        served["resources"].get("metrics.k8s.io/v1beta1").is_some(),
        "the built-in metrics.k8s.io/v1beta1 is served by default"
    );
    let mut off = served.clone();
    off["resources"]
        .as_object_mut()
        .unwrap()
        .remove("metrics.k8s.io/v1beta1");
    off["groups"]
        .as_array_mut()
        .unwrap()
        .retain(|g| g["name"] != "metrics.k8s.io");
    assert_eq!(compare(&fixture, &off, &statuses), [] as [&str; 0]);
    let mut reshaped = served.clone();
    reshaped["resources"]["metrics.k8s.io/v1beta1"]["pods"]["verbs"] = json!(["get"]);
    reshaped["resources"]["metrics.k8s.io/v1beta1"]["widgets"] = json!({});
    let f = compare(&fixture, &reshaped, &statuses);
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(
        f.iter()
            .any(|m| m.starts_with("metrics.k8s.io/v1beta1/pods: verbs differs from the")),
        "{f:?}"
    );
    assert!(
        f.contains(&"metrics.k8s.io/v1beta1/widgets: served but not a resource of the metrics.k8s.io/v1beta1 add-on".to_owned()),
        "{f:?}"
    );
    // (b) + (c) on every resource still listed as missing: serving it
    // without deleting its line fails, and so does marking its owner done.
    for key in fixture["missing"].as_array().unwrap() {
        let key = key.as_str().unwrap();
        let (gv, name) = fixture["upstream"]["resources"]
            .as_object()
            .unwrap()
            .keys()
            .filter_map(|gv| {
                Some((
                    gv.as_str(),
                    key.strip_prefix(gv.as_str())?.strip_prefix('/')?,
                ))
            })
            .max_by_key(|(gv, _)| gv.len())
            .unwrap();
        let node = owner_rule(fixture["owners"].get(gv).and_then(Value::as_object), name).unwrap();
        let mut extra = served.clone();
        if extra["resources"].get(gv).is_none() {
            extra["resources"][gv] = json!({});
        }
        extra["resources"][gv][name] = fixture["upstream"]["resources"][gv][name].clone();
        let f = compare(&fixture, &extra, &statuses);
        assert!(
            f.iter().any(|m| m.starts_with(&format!(
                "{key}: served but listed in `missing` (owner {node}): delete its line"
            ))),
            "{f:?}"
        );
        let mut done = statuses.clone();
        done.insert(node.to_owned(), "done".to_owned());
        let f = compare(&fixture, &served, &done);
        assert!(
            f.contains(&format!("{key}: owned by done node {node} but NOT served")),
            "{f:?}"
        );
    }

    // --- what the newly served kinds need from the shipped server --------
    // Bootstrap: the two system PriorityClasses, as upstream creates them.
    let (code, pcs) = admin
        .get("/apis/scheduling.k8s.io/v1/priorityclasses")
        .await;
    assert_eq!(code, 200);
    let mut classes: Vec<(String, i64, String)> = pcs["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["metadata"]["name"].as_str().unwrap().to_owned(),
                p["value"].as_i64().unwrap(),
                p["preemptionPolicy"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    classes.sort();
    assert_eq!(
        classes,
        [
            (
                "system-cluster-critical".to_owned(),
                2_000_000_000,
                "PreemptLowerPriority".to_owned()
            ),
            (
                "system-node-critical".to_owned(),
                2_000_001_000,
                "PreemptLowerPriority".to_owned()
            ),
        ]
    );

    // Job: defaulting, generated selector and labels, then the in-process
    // Job controller creates its pod and reports it in `status`.
    let job = json!({
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": { "name": "surface" },
        "spec": { "template": { "spec": {
            "restartPolicy": "Never",
            "containers": [{ "name": "c", "image": "registry.invalid/busybox:1" }],
        } } },
    });
    let (code, created) = admin
        .post("/apis/batch/v1/namespaces/default/jobs", &job)
        .await;
    assert_eq!(code, 201, "{created}");
    let uid = created["metadata"]["uid"].as_str().unwrap();
    assert_eq!(created["metadata"]["generation"], 1);
    assert_eq!(created["spec"]["backoffLimit"], 6);
    assert_eq!(created["spec"]["completions"], 1);
    assert_eq!(
        created["spec"]["selector"]["matchLabels"],
        json!({ "batch.kubernetes.io/controller-uid": uid })
    );
    assert_eq!(
        created["spec"]["template"]["metadata"]["labels"],
        json!({
            "batch.kubernetes.io/controller-uid": uid,
            "batch.kubernetes.io/job-name": "surface",
            "controller-uid": uid,
            "job-name": "surface",
        })
    );
    let mut invalid = job.clone();
    invalid["metadata"]["name"] = json!("invalid");
    invalid["spec"]["template"]["spec"]["restartPolicy"] = json!("Always");
    let (code, status) = admin
        .post("/apis/batch/v1/namespaces/default/jobs", &invalid)
        .await;
    assert_eq!(code, 422, "{status}");
    assert!(
        status["message"]
            .as_str()
            .unwrap()
            .contains("spec.template.spec.restartPolicy: Required value: valid values: \"OnFailure\", \"Never\""),
        "{status}"
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (code, j) = admin
            .get("/apis/batch/v1/namespaces/default/jobs/surface")
            .await;
        assert_eq!(code, 200);
        if j["status"]["active"] == 1 && j["status"]["startTime"].is_string() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the Job controller never reconciled the Job: {j}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (code, pods) = admin
        .get("/api/v1/namespaces/default/pods?labelSelector=batch.kubernetes.io%2Fjob-name%3Dsurface")
        .await;
    assert_eq!(code, 200);
    let items = pods["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{pods}");
    let owner = &items.first().unwrap()["metadata"]["ownerReferences"][0];
    assert_eq!(
        (&owner["kind"], &owner["uid"]),
        (&json!("Job"), &json!(uid))
    );
    let (code, table) = admin
        .send(
            "GET",
            "/apis/batch/v1/namespaces/default/jobs",
            "application/json;as=Table;v=v1;g=meta.k8s.io",
            None,
        )
        .await;
    assert_eq!(code, 200);
    let columns: Vec<&str> = table["columnDefinitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        columns,
        [
            "Name",
            "Status",
            "Completions",
            "Duration",
            "Age",
            "Containers",
            "Images",
            "Selector"
        ]
    );
    let cells = &table["rows"][0]["cells"];
    assert_eq!(
        (&cells[0], &cells[1], &cells[2]),
        (&json!("surface"), &json!("Running"), &json!("0/1"))
    );

    // StorageClass: the update strategy is the upstream one (immutable
    // provisioner), not metadata-only validation.
    let sc = json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
        "metadata": { "name": "surface" }, "provisioner": "example.com/one",
    });
    let (code, created) = admin
        .post("/apis/storage.k8s.io/v1/storageclasses", &sc)
        .await;
    assert_eq!(code, 201, "{created}");
    assert_eq!(created["reclaimPolicy"], "Delete");
    assert_eq!(created["volumeBindingMode"], "Immediate");
    let mut changed = created.clone();
    changed["provisioner"] = json!("example.com/two");
    let (code, status) = admin
        .send(
            "PUT",
            "/apis/storage.k8s.io/v1/storageclasses/surface",
            "application/json",
            Some(&changed),
        )
        .await;
    assert_eq!(code, 422, "{status}");
    assert!(
        status["message"]
            .as_str()
            .unwrap()
            .contains(r#"provisioner: Invalid value: "example.com/two": field is immutable"#),
        "{status}"
    );

    // CustomResourceDefinitions establish and their custom resources are
    // served (and listed in discovery) by the shipped server.
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": { "name": "widgets.surface.example.com" },
        "spec": {
            "group": "surface.example.com", "scope": "Namespaced",
            "names": { "plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList" },
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": { "openAPIV3Schema": { "type": "object", "properties": {
                    "spec": { "type": "object", "properties": { "size": { "type": "integer" } } },
                } } },
            }],
        },
    });
    let (code, created) = admin
        .post(
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            &crd,
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, crd) = admin
        .get("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.surface.example.com")
        .await;
    assert_eq!(code, 200);
    let established = crd["status"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["type"] == "Established" && c["status"] == "True");
    assert!(established, "{crd}");
    let widget = json!({
        "apiVersion": "surface.example.com/v1", "kind": "Widget",
        "metadata": { "name": "w1" }, "spec": { "size": 3 },
    });
    let (code, created) = admin
        .post(
            "/apis/surface.example.com/v1/namespaces/default/widgets",
            &widget,
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let (code, got) = admin
        .get("/apis/surface.example.com/v1/namespaces/default/widgets/w1")
        .await;
    assert_eq!(code, 200);
    assert_eq!(got["spec"]["size"], 3);
    let (code, bad) = admin
        .post(
            "/apis/surface.example.com/v1/namespaces/default/widgets",
            &json!({
                "apiVersion": "surface.example.com/v1", "kind": "Widget",
                "metadata": { "name": "w2" }, "spec": { "size": "big" },
            }),
        )
        .await;
    assert_eq!(code, 422, "{bad}");
    let (code, doc) = admin.get("/apis/surface.example.com/v1").await;
    assert_eq!(code, 200);
    assert_eq!(doc["resources"][0]["name"], "widgets");

    h.shutdown().await.unwrap();
}

/// The four rules on a SYNTHETIC fixture and graph, independent of the
/// committed ones (the same scenario as `CompareTest` in
/// `tools/served-surface/test_unit.py`): `core` is done, `workloads` was
/// reopened but `batch/v1/jobs` is in the served baseline, `logs` and `rest`
/// are unfinished and own the `missing` resources.
#[test]
fn comparison_rules_on_a_synthetic_fixture() {
    let res = |kind: &str| json!({ "kind": kind, "namespaced": true, "singularName": "", "verbs": ["get", "list"] });
    let fixture = json!({
        "upstream": {
            "kubernetesVersion": "v9.9.9",
            "coreVersions": ["v1"],
            "groups": [
                { "name": "apps", "versions": ["v1"], "preferredVersion": "v1" },
                { "name": "batch", "versions": ["v1"], "preferredVersion": "v1" },
                { "name": "rest.example", "versions": ["v1"], "preferredVersion": "v1" },
            ],
            "resources": {
                "v1": { "pods": res("Pod"), "pods/log": res("Pod"), "pods/status": res("Pod") },
                "apps/v1": { "deployments": res("Deployment") },
                "batch/v1": { "cronjobs": res("CronJob"), "jobs": res("Job") },
                "rest.example/v1": { "things": res("Thing") },
            },
        },
        "owners": {
            "v1": { "*": "core", "pods/log": "logs" },
            "apps/v1": { "*": "core" },
            "batch/v1": { "jobs": "workloads", "cronjobs": "rest" },
            "rest.example/v1": { "*": "rest" },
        },
        "missing": ["batch/v1/cronjobs", "rest.example/v1/things", "v1/pods/log"],
    });
    let served = json!({
        "coreVersions": ["v1"],
        "groups": [
            { "name": "apps", "versions": ["v1"], "preferredVersion": "v1" },
            { "name": "batch", "versions": ["v1"], "preferredVersion": "v1" },
        ],
        "resources": {
            "v1": { "pods": res("Pod"), "pods/status": res("Pod") },
            "apps/v1": { "deployments": res("Deployment") },
            "batch/v1": { "jobs": res("Job") },
        },
    });
    let statuses: BTreeMap<String, String> = [
        ("core", "done"),
        ("workloads", "todo"),
        ("logs", "in-progress"),
        ("rest", "todo"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    let with = |node: &str, status: &str| {
        let mut st = statuses.clone();
        st.insert(node.to_owned(), status.to_owned());
        st
    };
    assert_eq!(compare(&fixture, &served, &statuses), [] as [&str; 0]);

    // (a) a baseline resource stays served whatever its owner's status.
    let mut s = served.clone();
    s["resources"]["batch/v1"]
        .as_object_mut()
        .unwrap()
        .remove("jobs");
    assert_eq!(
        compare(&fixture, &s, &statuses),
        ["batch/v1/jobs: in the served baseline (owner workloads, todo) but NOT served"]
    );
    let mut s = served.clone();
    s["resources"]["v1"]
        .as_object_mut()
        .unwrap()
        .remove("pods/status");
    assert_eq!(
        compare(&fixture, &s, &statuses),
        ["v1/pods/status: in the served baseline (owner core, done) but NOT served"]
    );
    // (b) an unserved resource passes only while its owner is not done.
    assert_eq!(
        compare(&fixture, &served, &with("logs", "done")),
        ["v1/pods/log: owned by done node logs but NOT served"]
    );
    assert_eq!(
        compare(&fixture, &served, &with("logs", "blocked")),
        [] as [&str; 0]
    );
    // (c) served but listed as missing: the fixture changes in the same
    // commit, by exactly one deleted line.
    let mut s = served.clone();
    s["resources"]["batch/v1"]["cronjobs"] = res("CronJob");
    let f = compare(&fixture, &s, &statuses);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(
        f.first().unwrap().starts_with(
            "batch/v1/cronjobs: served but listed in `missing` (owner rest): delete its line"
        ),
        "{f:?}"
    );
    let mut fixed = fixture.clone();
    fixed["missing"] = json!(["rest.example/v1/things", "v1/pods/log"]);
    assert_eq!(compare(&fixed, &s, &statuses), [] as [&str; 0]);
    // (d) the list is not a ledger: sorted upstream keys, nothing else.
    let mut bad = fixture.clone();
    bad["missing"] = json!(["v1/pods/log", "batch/v1/cronjobs", "rest.example/v1/things"]);
    assert_eq!(
        compare(&bad, &served, &statuses),
        ["fixture: `missing` must be sorted and free of duplicates"]
    );
    bad["missing"] = json!([
        "batch/v1/cronjobs",
        "batch/v1/nope",
        "rest.example/v1/things",
        "v1/pods/log"
    ]);
    assert_eq!(
        compare(&bad, &served, &statuses),
        ["batch/v1/nope: listed in `missing` but not an upstream resource"]
    );
    let mut bad = fixture.clone();
    bad["reopen"] = json!({});
    assert_eq!(
        compare(&bad, &served, &statuses),
        ["fixture: the `reopen` ledger is gone; list unserved resources in `missing`"]
    );
    // A group whose every resource is missing is not served at all.
    let mut s = served.clone();
    s["groups"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "name": "rest.example", "versions": ["v1"], "preferredVersion": "v1" }));
    let f = compare(&fixture, &s, &statuses);
    assert!(f.iter().any(|m| m.starts_with("/apis groups:")), "{f:?}");
}

#[test]
fn owner_rules_pick_the_most_specific_rule() {
    let rules = json!({
        "*": "core", "pods/log": "logs", "pods/*": "streams", "jobs": "workloads",
    });
    let rules = rules.as_object();
    assert_eq!(owner_rule(rules, "pods"), Some("core"));
    assert_eq!(owner_rule(rules, "pods/log"), Some("logs"));
    assert_eq!(owner_rule(rules, "pods/exec"), Some("streams"));
    assert_eq!(owner_rule(rules, "jobs/status"), Some("workloads"));
    assert_eq!(owner_rule(rules, "services/status"), Some("core"));
    assert_eq!(owner_rule(None, "pods"), None);
    let statuses = graph_statuses("- id: a\n  title: x\n  status: done\n- id: b\n  status: todo\n");
    assert_eq!(statuses.get("a").map(String::as_str), Some("done"));
    assert_eq!(statuses.get("b").map(String::as_str), Some("todo"));
}

async fn poll_until(what: &str, timeout: Duration, mut pred: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if pred().await {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Finding 4 (P0) + legacy core `v1` endpoints through `SingleNodeServer::start`:
///
/// 1. Namespace deletion empties custom resources and `CSIStorageCapacity` so
///    recreating the namespace never exposes old objects.
/// 2. When listing a resource fails (e.g. RBAC revoked), the Namespace
///    controller sets `NamespaceDeletionContentFailure=True` and holds the
///    `kubernetes` finalizer until listing succeeds again.
/// 3. Garbage collection handles Background, Foreground (holding the owner
///    while a CR dependent carries a custom finalizer) and Orphan deletion of
///    a ConfigMap owning a CustomResource dependent.
/// 4. `v1/componentstatuses` (deprecated `Warning` header) and legacy
///    `POST /api/v1/namespaces/{ns}/bindings` work end-to-end over HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_4_namespace_reuse_incomplete_listing_gc_and_legacy_core() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let addr = h.local_addr();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Admin {
        addr,
        ca: &kc.ca_cert_pem,
        cert: &kc.client_cert_pem,
        key: &kc.client_key_pem,
    };

    // --- legacy core v1: componentstatuses + bindings ---------------------
    let (code, headers, cs_list) = admin.get_with_headers("/api/v1/componentstatuses").await;
    assert_eq!(code, 200, "{cs_list}");
    assert!(
        headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("warning")
                && v.contains("v1 ComponentStatus is deprecated in v1.19+")),
        "missing deprecation Warning header: {headers:?}"
    );
    let cs_items = cs_list["items"].as_array().unwrap();
    let cs_names: Vec<&str> = cs_items
        .iter()
        .map(|c| c["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(cs_names, ["controller-manager", "etcd-0", "scheduler"]);
    for item in cs_items {
        assert_eq!(item["conditions"][0]["status"], "True", "{item}");
    }

    // Legacy `POST /api/v1/namespaces/default/bindings` binds a pod using a
    // non-default schedulerName so the in-process scheduler never races us.
    let (code, created_pod) = admin
        .post(
            "/api/v1/namespaces/default/pods",
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "legacy-bind-pod" },
                "spec": {
                    "schedulerName": "manual-test-scheduler",
                    "containers": [{ "name": "c", "image": "registry.invalid/pause:1" }],
                },
            }),
        )
        .await;
    assert_eq!(code, 201, "{created_pod}");
    assert!(
        created_pod["spec"]["nodeName"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );
    let (code, bind_resp) = admin
        .post(
            "/api/v1/namespaces/default/bindings",
            &json!({
                "apiVersion": "v1",
                "kind": "Binding",
                "metadata": { "name": "legacy-bind-pod", "namespace": "default" },
                "target": { "apiVersion": "v1", "kind": "Node", "name": h.node_name() },
            }),
        )
        .await;
    assert_eq!(code, 201, "{bind_resp}");
    assert_eq!(bind_resp["status"], "Success");
    let (code, bound_pod) = admin
        .get("/api/v1/namespaces/default/pods/legacy-bind-pod")
        .await;
    assert_eq!(code, 200);
    assert_eq!(bound_pod["spec"]["nodeName"], h.node_name());

    // --- establish a custom resource definition ---------------------------
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "widgets.f4.example.com" },
        "spec": {
            "group": "f4.example.com",
            "scope": "Namespaced",
            "names": { "plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList" },
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": { "openAPIV3Schema": { "type": "object", "properties": {
                    "spec": { "type": "object", "properties": { "tag": { "type": "string" } } },
                } } },
            }],
        },
    });
    let (code, resp) = admin
        .post(
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            &crd,
        )
        .await;
    assert_eq!(code, 201, "{resp}");
    poll_until("CRD Established", Duration::from_secs(10), || async {
        let (c, doc) = admin
            .get("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.f4.example.com")
            .await;
        c == 200
            && doc["status"]["conditions"].as_array().is_some_and(|cs| {
                cs.iter()
                    .any(|x| x["type"] == "Established" && x["status"] == "True")
            })
    })
    .await;

    // --- (1) Namespace reuse with CR + CSIStorageCapacity -----------------
    let (code, resp) = admin
        .post(
            "/api/v1/namespaces",
            &json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "f4-reuse" } }),
        )
        .await;
    assert_eq!(code, 201, "{resp}");
    let (code, resp) = admin
        .post(
            "/apis/f4.example.com/v1/namespaces/f4-reuse/widgets",
            &json!({
                "apiVersion": "f4.example.com/v1",
                "kind": "Widget",
                "metadata": { "name": "stale-widget" },
                "spec": { "tag": "before-delete" },
            }),
        )
        .await;
    assert_eq!(code, 201, "{resp}");
    let (code, resp) = admin
        .post(
            "/apis/storage.k8s.io/v1/namespaces/f4-reuse/csistoragecapacities",
            &json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "CSIStorageCapacity",
                "metadata": { "name": "stale-cap" },
                "storageClassName": "fast",
                "capacity": "1Gi",
            }),
        )
        .await;
    assert_eq!(code, 201, "{resp}");
    let (code, resp) = admin.delete("/api/v1/namespaces/f4-reuse", None).await;
    assert_eq!(code, 200, "{resp}");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (c, ns) = admin.get("/api/v1/namespaces/f4-reuse").await;
        if c == 404 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for namespace f4-reuse finalized; last status ({c}): {ns}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Recreate the namespace and verify neither old object is exposed.
    let (code, resp) = admin
        .post(
            "/api/v1/namespaces",
            &json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "f4-reuse" } }),
        )
        .await;
    assert_eq!(code, 201, "{resp}");
    let (code, widgets) = admin
        .get("/apis/f4.example.com/v1/namespaces/f4-reuse/widgets")
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        widgets["items"].as_array().unwrap().len(),
        0,
        "stale CR exposed after namespace reuse: {widgets}"
    );
    let (code, caps) = admin
        .get("/apis/storage.k8s.io/v1/namespaces/f4-reuse/csistoragecapacities")
        .await;
    assert_eq!(code, 200);
    assert_eq!(
        caps["items"].as_array().unwrap().len(),
        0,
        "stale CSIStorageCapacity exposed after namespace reuse: {caps}"
    );

    // --- (2) Incomplete listing holds namespace finalization --------------
    let ns_role_path =
        "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:controller:namespace-controller";
    let (code, saved_ns_role) = admin.get(ns_role_path).await;
    assert_eq!(code, 200, "{saved_ns_role}");
    // Strip the wildcard rule so listing `f4.example.com/v1/widgets` gets 403.
    let mut narrowed = saved_ns_role.clone();
    narrowed["rules"] = json!([
        { "apiGroups": [""], "resources": ["namespaces"], "verbs": ["delete", "get", "list", "watch"] },
        { "apiGroups": [""], "resources": ["namespaces/finalize", "namespaces/status"], "verbs": ["update"] },
    ]);
    let (code, updated) = admin.put(ns_role_path, &narrowed).await;
    assert_eq!(code, 200, "{updated}");

    let (code, resp) = admin
        .post(
            "/api/v1/namespaces",
            &json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "f4-hold" } }),
        )
        .await;
    assert_eq!(code, 201, "{resp}");
    let (code, resp) = admin
        .post(
            "/apis/f4.example.com/v1/namespaces/f4-hold/widgets",
            &json!({
                "apiVersion": "f4.example.com/v1",
                "kind": "Widget",
                "metadata": { "name": "must-hold" },
                "spec": { "tag": "hold" },
            }),
        )
        .await;
    assert_eq!(code, 201, "{resp}");
    let (code, resp) = admin.delete("/api/v1/namespaces/f4-hold", None).await;
    assert_eq!(code, 200, "{resp}");
    poll_until(
        "NamespaceDeletionContentFailure=True on f4-hold",
        Duration::from_secs(15),
        || async {
            let (c, ns) = admin.get("/api/v1/namespaces/f4-hold").await;
            c == 200
                && ns["status"]["conditions"].as_array().is_some_and(|cs| {
                    cs.iter().any(|x| {
                        x["type"] == "NamespaceDeletionContentFailure" && x["status"] == "True"
                    })
                })
        },
    )
    .await;
    // Namespace stays Terminating with `kubernetes` finalizer and CR intact.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (code, held_ns) = admin.get("/api/v1/namespaces/f4-hold").await;
    assert_eq!(code, 200, "namespace finalized despite listing failure!");
    assert_eq!(held_ns["status"]["phase"], "Terminating");
    assert_eq!(held_ns["spec"]["finalizers"], json!(["kubernetes"]));
    assert_eq!(
        admin
            .get("/apis/f4.example.com/v1/namespaces/f4-hold/widgets/must-hold")
            .await
            .0,
        200
    );

    // Restore the namespace-controller role -> namespace empties & finalizes.
    let (code, latest_ns_role) = admin.get(ns_role_path).await;
    assert_eq!(code, 200);
    let mut restored = latest_ns_role;
    restored["rules"] = saved_ns_role["rules"].clone();
    let (code, resp) = admin.put(ns_role_path, &restored).await;
    assert_eq!(code, 200, "{resp}");
    poll_until(
        "f4-hold finalized after restoring role",
        Duration::from_secs(20),
        || async { admin.get("/api/v1/namespaces/f4-hold").await.0 == 404 },
    )
    .await;

    // --- (3) GC Background, Foreground, and Orphan with CR dependents -----
    let make_owner_and_cr = |owner_name: &'static str,
                             cr_name: &'static str,
                             block: bool,
                             finalizers: Vec<&'static str>| async move {
        let (code, cm) = admin
            .post(
                "/api/v1/namespaces/default/configmaps",
                &json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": { "name": owner_name },
                }),
            )
            .await;
        assert_eq!(code, 201, "{cm}");
        let owner_uid = cm["metadata"]["uid"].as_str().unwrap().to_owned();
        let (code, cr) = admin
            .post(
                "/apis/f4.example.com/v1/namespaces/default/widgets",
                &json!({
                    "apiVersion": "f4.example.com/v1",
                    "kind": "Widget",
                    "metadata": {
                        "name": cr_name,
                        "finalizers": finalizers,
                        "ownerReferences": [{
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "name": owner_name,
                            "uid": owner_uid,
                            "controller": true,
                            "blockOwnerDeletion": block,
                        }],
                    },
                    "spec": { "tag": cr_name },
                }),
            )
            .await;
        assert_eq!(code, 201, "{cr}");
    };

    // 3a. Background deletion: owner removed, GC deletes CR dependent.
    make_owner_and_cr("f4-owner-bg", "f4-dep-bg", true, vec![]).await;
    let (code, resp) = admin
        .delete(
            "/api/v1/namespaces/default/configmaps/f4-owner-bg",
            Some(&json!({ "apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background" })),
        )
        .await;
    assert_eq!(code, 200, "{resp}");
    poll_until(
        "GC background deletes CR dependent",
        Duration::from_secs(20),
        || async {
            admin
                .get("/apis/f4.example.com/v1/namespaces/default/widgets/f4-dep-bg")
                .await
                .0
                == 404
        },
    )
    .await;

    // 3b. Foreground deletion: owner held by `foregroundDeletion` while CR
    // dependent carries a custom finalizer, then both finish once released.
    make_owner_and_cr(
        "f4-owner-fg",
        "f4-dep-fg",
        true,
        vec!["example.com/block-gc"],
    )
    .await;
    let (code, resp) = admin
        .delete(
            "/api/v1/namespaces/default/configmaps/f4-owner-fg",
            Some(&json!({ "apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Foreground" })),
        )
        .await;
    assert_eq!(code, 200, "{resp}");
    poll_until(
        "GC foreground marks CR dependent for deletion",
        Duration::from_secs(20),
        || async {
            let (c, w) = admin
                .get("/apis/f4.example.com/v1/namespaces/default/widgets/f4-dep-fg")
                .await;
            c == 200 && w["metadata"]["deletionTimestamp"].is_string()
        },
    )
    .await;
    // Owner MUST still exist with `foregroundDeletion` finalizer while dep-fg lives.
    let (code, owner_fg) = admin
        .get("/api/v1/namespaces/default/configmaps/f4-owner-fg")
        .await;
    assert_eq!(code, 200, "foreground owner vanished before CR dependent!");
    assert!(
        owner_fg["metadata"]["finalizers"]
            .as_array()
            .is_some_and(|fs| fs.iter().any(|f| f == "foregroundDeletion")),
        "{owner_fg}"
    );
    // Release the CR dependent's custom finalizer -> both dependent and owner disappear.
    // The garbage collector is updating this dependent concurrently.
    let dep_fg_path = "/apis/f4.example.com/v1/namespaces/default/widgets/f4-dep-fg";
    let (code, resp) = retry_on_conflict(
        "release f4-dep-fg finalizer",
        async || {
            let (code, dep_fg) = admin.get(dep_fg_path).await;
            assert_eq!(code, 200, "{dep_fg}");
            dep_fg
        },
        |dep_fg| dep_fg["metadata"]["finalizers"] = json!([]),
        async |dep_fg| admin.put(dep_fg_path, dep_fg).await,
    )
    .await;
    assert_eq!(code, 200, "{resp}");
    poll_until(
        "foreground owner and CR dependent both deleted",
        Duration::from_secs(20),
        || async {
            admin
                .get("/apis/f4.example.com/v1/namespaces/default/widgets/f4-dep-fg")
                .await
                .0
                == 404
                && admin
                    .get("/api/v1/namespaces/default/configmaps/f4-owner-fg")
                    .await
                    .0
                    == 404
        },
    )
    .await;

    // 3c. Orphan deletion: owner deleted, CR dependent survives with ownerRef stripped.
    make_owner_and_cr("f4-owner-orphan", "f4-dep-orphan", true, vec![]).await;
    let (code, resp) = admin
        .delete(
            "/api/v1/namespaces/default/configmaps/f4-owner-orphan",
            Some(&json!({ "apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Orphan" })),
        )
        .await;
    assert_eq!(code, 200, "{resp}");
    poll_until(
        "GC orphan removes owner and strips CR ownerReferences",
        Duration::from_secs(20),
        || async {
            let owner_gone = admin
                .get("/api/v1/namespaces/default/configmaps/f4-owner-orphan")
                .await
                .0
                == 404;
            let (c, w) = admin
                .get("/apis/f4.example.com/v1/namespaces/default/widgets/f4-dep-orphan")
                .await;
            let no_refs = w["metadata"]["ownerReferences"]
                .as_array()
                .is_none_or(Vec::is_empty);
            owner_gone && c == 200 && no_refs
        },
    )
    .await;

    h.shutdown().await.unwrap();
}

/// Finding 17 (P1): Tier-1 smoke through the real `rustkube-server-single` CLI
/// entry point with production defaults (controllers ON by default, NOT
/// `ServerConfig::for_tests`). Turning controllers off in `ServerConfig::new`
/// or breaking CLI default parsing fails this test immediately.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_17_cli_production_defaults_smoke() {
    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                drop(c.kill());
                drop(c.wait());
            }
        }
    }

    let fixture: Value =
        serde_json::from_str(&repo_file("tools/served-surface/surface.json")).unwrap();
    let statuses = graph_statuses(&repo_file("docs/build-graph/graph.yaml"));

    // Pick a free loopback port.
    let port = {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();

    let bin = env!("CARGO_BIN_EXE_rustkube-server-single");
    let child = std::process::Command::new(bin)
        .args([
            "server",
            "--single-node",
            "--fake-runtime",
            "--ephemeral",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--bind-addr",
            &format!("127.0.0.1:{port}"),
            "--no-metrics",
            "--no-proxy",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {bin}: {e}"));
    let mut guard = ChildGuard(Some(child));
    let kc_path = data_dir.join("admin.kubeconfig");

    let deadline = Instant::now() + Duration::from_secs(30);
    while !kc_path.exists() {
        if let Some(status) = guard.0.as_mut().unwrap().try_wait().unwrap() {
            panic!("CLI server exited early with {status}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for kubeconfig"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let kc_yaml = std::fs::read_to_string(&kc_path).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let admin = Admin {
        addr,
        ca: &kc.ca_cert_pem,
        cert: &kc.client_cert_pem,
        key: &kc.client_key_pem,
    };

    poll_until(
        "CLI server /readyz 200",
        Duration::from_secs(30),
        || async {
            raw_https_request(
                addr,
                "GET",
                "/readyz",
                admin.ca,
                Some((admin.cert, admin.key)),
                &[],
            )
            .await
            .is_ok_and(|(c, _)| c == 200)
        },
    )
    .await;

    // 1. Discovery matches the committed upstream fixture.
    let served = fetch_served(admin).await;
    let failures = compare(&fixture, &served, &statuses);
    assert!(
        failures.is_empty(),
        "CLI server discovery differs from fixture:\n  {}",
        failures.join("\n  ")
    );

    // 2. Production controller defaults are active: `componentstatuses` reports
    //    `controller-manager` Healthy and the Job controller creates a Pod.
    let (code, cm_status) = admin
        .get("/api/v1/componentstatuses/controller-manager")
        .await;
    assert_eq!(code, 200, "{cm_status}");
    assert_eq!(
        cm_status["conditions"][0]["status"], "True",
        "controller-manager not Healthy under production CLI defaults: {cm_status}"
    );
    let (code, created_job) = admin
        .post(
            "/apis/batch/v1/namespaces/default/jobs",
            &json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": { "name": "cli-smoke" },
                "spec": { "template": { "spec": {
                    "restartPolicy": "Never",
                    "containers": [{ "name": "c", "image": "registry.invalid/busybox:1" }],
                } } },
            }),
        )
        .await;
    assert_eq!(code, 201, "{created_job}");
    poll_until(
        "production-default Job controller creates Pod",
        Duration::from_secs(20),
        || async {
            let (c, j) = admin
                .get("/apis/batch/v1/namespaces/default/jobs/cli-smoke")
                .await;
            c == 200 && j["status"]["active"] == 1
        },
    )
    .await;

    // Graceful SIGTERM shutdown.
    let mut child = guard.0.take().unwrap();
    let pid = child.id().to_string();
    let _sig = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM to CLI server");
    let stop_deadline = Instant::now() + Duration::from_secs(20);
    let exit = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= stop_deadline {
            drop(child.kill());
            drop(child.wait());
            panic!("CLI server did not exit within 20s of SIGTERM");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        exit.success(),
        "CLI server exited non-zero on SIGTERM: {exit}"
    );
}

/// `strategy: Webhook` CRD conversion is wired into the shipped server
/// (`test-controller-runtime-operator`): a cross-version read of a `Webhook`
/// CRD's object reaches the real conversion transport, which applies the
/// webhook destination policy, instead of failing with
/// "conversion webhook transport is not configured". The webhook URL points
/// at loopback, which the shipped policy refuses, so the outcome is a
/// deterministic transport-level refusal without any network I/O.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_webhook_conversion_uses_the_shipped_transport() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
        .await
        .unwrap();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Admin {
        addr: h.local_addr(),
        ca: &kc.ca_cert_pem,
        cert: &kc.client_cert_pem,
        key: &kc.client_key_pem,
    };
    let schema = json!({ "openAPIV3Schema": { "type": "object", "properties": {
        "spec": { "type": "object", "properties": { "tag": { "type": "string" } } },
    } } });
    let ca_bundle = base64_encode(kc.ca_cert_pem.as_bytes());
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "gadgets.conv.example.com" },
        "spec": {
            "group": "conv.example.com",
            "scope": "Namespaced",
            "names": { "plural": "gadgets", "singular": "gadget", "kind": "Gadget", "listKind": "GadgetList" },
            "conversion": {
                "strategy": "Webhook",
                "webhook": {
                    "conversionReviewVersions": ["v1"],
                    "clientConfig": { "url": "https://127.0.0.1:1/convert", "caBundle": ca_bundle },
                },
            },
            "versions": [
                { "name": "v1", "served": true, "storage": true, "schema": schema },
                { "name": "v2", "served": true, "storage": false, "schema": schema },
            ],
        },
    });
    let (code, resp) = admin
        .post(
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            &crd,
        )
        .await;
    assert_eq!(code, 201, "{resp}");
    poll_until("CRD Established", Duration::from_secs(10), || async {
        let (c, doc) = admin
            .get("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/gadgets.conv.example.com")
            .await;
        c == 200
            && doc["status"]["conditions"].as_array().is_some_and(|cs| {
                cs.iter()
                    .any(|x| x["type"] == "Established" && x["status"] == "True")
            })
    })
    .await;

    // Storage-version create needs no conversion.
    let (code, resp) = admin
        .post(
            "/apis/conv.example.com/v1/namespaces/default/gadgets",
            &json!({
                "apiVersion": "conv.example.com/v1",
                "kind": "Gadget",
                "metadata": { "name": "g1" },
                "spec": { "tag": "a" },
            }),
        )
        .await;
    assert_eq!(code, 201, "{resp}");

    // Reading through v2 must call the conversion webhook through the
    // shipped transport (which refuses the loopback destination).
    let (code, resp) = admin
        .get("/apis/conv.example.com/v2/namespaces/default/gadgets/g1")
        .await;
    let msg = resp.to_string();
    assert_ne!(code, 200, "{resp}");
    assert!(
        !msg.contains("transport is not configured"),
        "conversion webhooks are not enabled in the shipped server: {resp}"
    );
    assert!(
        msg.contains("not allowed (loopback address)"),
        "expected the webhook destination policy to run: {resp}"
    );
    h.shutdown().await.unwrap();
}

fn base64_encode(raw: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(raw.len().div_ceil(3) * 4);
    for chunk in raw.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                let idx = usize::try_from((n >> shift) & 63).unwrap_or(0);
                out.push(char::from(ALPHABET.get(idx).copied().unwrap_or(b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}
