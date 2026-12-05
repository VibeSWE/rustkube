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
//! * nothing outside the upstream surface is served.
//!
//! There is no ledger of exceptions.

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

    async fn post(self, path: &str, body: &Value) -> (u16, Value) {
        self.send("POST", path, "application/json", Some(body))
            .await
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
    for (gv, rs) in served_res {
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
    // (b) + (c) on every resource still listed as missing: serving it
    // without deleting its line fails, and so does marking its owner done.
    for key in fixture["missing"].as_array().unwrap() {
        let key = key.as_str().unwrap();
        let (gv, name) = fixture["upstream"]["resources"]
            .as_object()
            .unwrap()
            .keys()
            .filter_map(|gv| Some((gv.as_str(), key.strip_prefix(gv.as_str())?.strip_prefix('/')?)))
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
    s["resources"]["batch/v1"].as_object_mut().unwrap().remove("jobs");
    assert_eq!(
        compare(&fixture, &s, &statuses),
        ["batch/v1/jobs: in the served baseline (owner workloads, todo) but NOT served"]
    );
    let mut s = served.clone();
    s["resources"]["v1"].as_object_mut().unwrap().remove("pods/status");
    assert_eq!(
        compare(&fixture, &s, &statuses),
        ["v1/pods/status: in the served baseline (owner core, done) but NOT served"]
    );
    // (b) an unserved resource passes only while its owner is not done.
    assert_eq!(
        compare(&fixture, &served, &with("logs", "done")),
        ["v1/pods/log: owned by done node logs but NOT served"]
    );
    assert_eq!(compare(&fixture, &served, &with("logs", "blocked")), [] as [&str; 0]);
    // (c) served but listed as missing: the fixture changes in the same
    // commit, by exactly one deleted line.
    let mut s = served.clone();
    s["resources"]["batch/v1"]["cronjobs"] = res("CronJob");
    let f = compare(&fixture, &s, &statuses);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(
        f.first()
            .unwrap()
            .starts_with("batch/v1/cronjobs: served but listed in `missing` (owner rest): delete its line"),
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
    bad["missing"] = json!(["batch/v1/cronjobs", "batch/v1/nope", "rest.example/v1/things", "v1/pods/log"]);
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
