//! MIGRATE-METRICS-APISERVICE through import, the shipped server and the
//! rollback export:
//!
//! * a K3s source's `kube-system/extension-apiserver-authentication` loses
//!   K3s's own trust keys on import: every RustKube voter publishes the union
//!   of the stored and its own trust, so a K3s request-header or client CA
//!   left there would stay trusted by every aggregated API server after
//!   cutover. First boot (and a restart) publishes only RustKube's CAs and
//!   allowed names; the ConfigMap's other keys stay; the rollback export
//!   gives K3s back its original bytes (the import baseline);
//! * an imported `insecureSkipTLSVerify: true` APIService without a
//!   `caBundle` (upstream's metrics-server registration) gets its import
//!   record in the import checkpoint: the shipped server dials it on first
//!   boot and after a restart, and logs it with the remedy, while an
//!   insecure APIService created after the import stays refused.

use std::path::Path;
use std::time::{Duration, Instant};

use rk_apiserver::ApiKind;
use rk_apiserver::aggregation::imported_trust::{
    IMPORTED_INSECURE_PREFIX, ImportedInsecureApiService, REMEDY,
};
use rk_apiserver::kind::types::{APIService, ConfigMap};
use rk_client_api::{
    GetOptions, GroupVersionResource, Identity, NamespaceScope, ObjectRef, RequestContext, RkClient,
};
use rk_client_remote::RemoteClient;
use rustkube_server_single::log;
use serde_json::{Value, json};

use super::super::import_snapshot::{etcd_snapshot, put};
use super::super::{cli, s, test_dir};
use super::{
    AUTH_CM, create_json, exported_value, norm, open_served_store, pb, rbac_export, storage_opts,
    with_server,
};

const METRICS: &str = "v1beta1.metrics.k8s.io";
const METRICS_UID: &str = "74000000-0000-4000-8000-000000000010";
const CONTROL: &str = "v1beta1.control.example.com";
const FOREIGN: (&str, &str) = ("k3s-note", "kept");

fn ca_pem(cn: &str) -> String {
    rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig {
            common_name: cn.to_owned(),
            organization: None,
            ..rk_authn::CaBootstrapConfig::default()
        },
        &rk_authn::SystemClock,
    )
    .unwrap()
    .cert_pem()
    .to_owned()
}

/// The base64 body of every certificate in a PEM bundle, whitespace removed.
fn certs(pem: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in pem.lines().map(str::trim) {
        if line.starts_with("-----BEGIN CERTIFICATE") {
            cur = Some(String::new());
        } else if line.starts_with("-----END CERTIFICATE") {
            out.extend(cur.take());
        } else if let Some(c) = cur.as_mut() {
            c.push_str(line);
        }
    }
    out
}

fn api_service(name: &str, group: &str, uid: Option<&str>) -> Value {
    let mut meta = json!({"name": name});
    if let Some(uid) = uid {
        meta["uid"] = json!(uid);
        meta["creationTimestamp"] = json!("2026-01-02T03:04:05Z");
    }
    json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService", "metadata": meta,
        "spec": {"group": group, "version": "v1beta1", "groupPriorityMinimum": 100,
            "versionPriority": 100, "insecureSkipTLSVerify": true,
            "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443}}})
}

fn ctx() -> RequestContext {
    RequestContext::new(Identity::default())
}

async fn get<K: ApiKind>(
    admin: &RemoteClient,
    gvr: GroupVersionResource,
    ns: Option<&str>,
    name: &str,
) -> Option<K> {
    let scope = ns.map_or(NamespaceScope::Cluster, |n| {
        NamespaceScope::Namespaced(n.to_owned())
    });
    let raw = admin
        .get(
            &ctx(),
            &ObjectRef::new(gvr, scope, name),
            &GetOptions::default(),
        )
        .await
        .ok()?;
    let b = &raw.body.bytes;
    Some(if b.starts_with(b"k8s\0") {
        rk_wire::decode_protobuf(b, &storage_opts()).unwrap()
    } else {
        let mut w = Vec::new();
        rk_wire::decode_json(b, &storage_opts(), &mut w).unwrap()
    })
}

/// `(reason, message)` of `name`'s `Available` condition, if set.
async fn available(admin: &RemoteClient, name: &str) -> Option<(String, String)> {
    let gvr = GroupVersionResource::new("apiregistration.k8s.io", "v1", "apiservices");
    let a: APIService = get(admin, gvr, None, name).await?;
    a.status
        .conditions
        .into_iter()
        .find(|c| c.type_ == "Available")
        .map(|c| (c.reason, c.message))
}

/// Waits until `name`'s `Available` condition satisfies `ok`.
async fn wait_condition(admin: &RemoteClient, name: &str, ok: impl Fn(&str, &str) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut last = None;
    while Instant::now() < deadline {
        last = available(admin, name).await;
        if let Some((r, m)) = &last {
            if ok(r, m) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("{name}: Available condition never matched: {last:?}");
}

/// The published trust ConfigMap's data, once this server has published.
async fn published(admin: &RemoteClient) -> std::collections::BTreeMap<String, String> {
    let gvr = GroupVersionResource::new("", "v1", "configmaps");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let cm: Option<ConfigMap> = get(
            admin,
            gvr.clone(),
            Some("kube-system"),
            "extension-apiserver-authentication",
        )
        .await;
        let data = cm.and_then(|c| c.data).unwrap_or_default();
        if data.contains_key("requestheader-client-ca-file") || Instant::now() > deadline {
            return data;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Every published trust key is RustKube's own: exactly its front-proxy CA,
/// its cluster CA and its allowed names; K3s's CAs are gone, its other key
/// stays.
fn assert_rustkube_trust(
    data: &std::collections::BTreeMap<String, String>,
    data_dir: &Path,
    k3s: (&str, &str),
    when: &str,
) {
    let read = |f: &str| std::fs::read_to_string(data_dir.join("pki").join(f)).unwrap();
    let field = |k: &str| data.get(k).map_or("", String::as_str);
    let rh = certs(field("requestheader-client-ca-file"));
    let client = certs(field("client-ca-file"));
    assert!(
        !rh.contains(&certs(k3s.1)[0]),
        "{when}: K3s's request-header CA survives the import: every aggregated API server \
         would keep trusting it ({data:?})"
    );
    assert!(
        !client.contains(&certs(k3s.0)[0]),
        "{when}: K3s's client CA survives the import ({data:?})"
    );
    assert_eq!(rh, certs(&read("front-proxy/ca.crt")), "{when}: {data:?}");
    assert_eq!(client, certs(&read("ca.crt")), "{when}: {data:?}");
    assert_eq!(
        field("requestheader-allowed-names"),
        r#"["front-proxy-client"]"#,
        "{when}: K3s's allowed names are not RustKube's ({data:?})"
    );
    assert!(!field("requestheader-uid-headers").contains("X-K3s-Uid"));
    assert_eq!(field(FOREIGN.0), FOREIGN.1, "{when}: other keys stay");
}

/// The log line for the imported registration once the server has seen it.
fn logged_grant(since: u64) -> Option<String> {
    log::entries_since(since)
        .iter()
        .find(|e| e.event == "imported_insecure_apiservice_allowed")
        .map(log::LogEntry::format_line)
}

async fn wait_grant(since: u64, when: &str) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline {
        if let Some(line) = logged_grant(since) {
            assert!(line.contains(METRICS), "{when}: {line}");
            assert!(line.contains(METRICS_UID), "{when}: {line}");
            assert!(line.contains(REMEDY), "{when}: {line}");
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("{when}: no imported_insecure_apiservice_allowed log line");
}

#[test]
fn k3s_trust_is_not_imported_and_an_insecure_apiservice_keeps_its_record() {
    super::super::in_own_process(
        "export_live::source_trust::\
         k3s_trust_is_not_imported_and_an_insecure_apiservice_keeps_its_record_alone",
    );
}

#[test]
#[ignore = "run in its own process by k3s_trust_is_not_imported_and_an_insecure_apiservice_keeps_its_record"]
#[allow(clippy::too_many_lines)]
fn k3s_trust_is_not_imported_and_an_insecure_apiservice_keeps_its_record_alone() {
    let root = test_dir("export-live-source-trust");
    let (k3s_client, k3s_rh) = (ca_pem("k3s-client-ca"), ca_pem("k3s-request-header-ca"));
    let mut auth = ConfigMap::default();
    auth.metadata.name = "extension-apiserver-authentication".to_owned();
    auth.metadata.namespace = "kube-system".to_owned();
    auth.metadata.uid = "74000000-0000-4000-8000-000000000011".to_owned();
    auth.data = Some(
        [
            ("client-ca-file", k3s_client.as_str()),
            ("requestheader-client-ca-file", k3s_rh.as_str()),
            ("requestheader-allowed-names", r#"["system:auth-proxy"]"#),
            ("requestheader-username-headers", r#"["X-Remote-User"]"#),
            ("requestheader-group-headers", r#"["X-Remote-Group"]"#),
            (
                "requestheader-extra-headers-prefix",
                r#"["X-Remote-Extra-"]"#,
            ),
            ("requestheader-uid-headers", r#"["X-K3s-Uid"]"#),
            FOREIGN,
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
    );
    let original = pb(auth);
    let metrics = api_service(METRICS, "metrics.k8s.io", Some(METRICS_UID));
    let snap = root.join("k3s.db");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        &snap,
        etcd_snapshot(&[
            put(5, AUTH_CM, original.clone()),
            put(
                6,
                &format!("/registry/apiregistration.k8s.io/apiservices/{METRICS}"),
                serde_json::to_vec(&metrics).unwrap(),
            ),
        ]),
    )
    .unwrap();
    let o = cli(&[
        "migrate",
        "import-snapshot",
        s(&snap),
        "--data-dir",
        s(&root.join("server")),
        "--unsafe-allow-volatile",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["imported_insecure_api_services"], json!([METRICS]), "{v}");
    assert_eq!(v["imported_insecure_api_service_remedy"], REMEDY, "{v}");
    let k3s = (k3s_client.as_str(), k3s_rh.as_str());
    let data_dir = root.join("server");

    // First boot: only RustKube's trust is published; the imported
    // registration is dialed under its record, a new insecure one is not.
    let mark = log::cursor();
    let (_, first) = with_server(&root, async |admin: &RemoteClient| {
        let data = published(admin).await;
        let svc = json!({"apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "metrics-server", "namespace": "kube-system"},
            "spec": {"ports": [{"name": "https", "port": 443, "targetPort": 443}]}});
        let eps = json!({"apiVersion": "v1", "kind": "Endpoints",
            "metadata": {"name": "metrics-server", "namespace": "kube-system"},
            "subsets": [{"addresses": [{"ip": "192.0.2.10"}],
                "ports": [{"name": "https", "port": 443}]}]});
        create_json(admin, GroupVersionResource::new("", "v1", "services"), &svc).await;
        create_json(
            admin,
            GroupVersionResource::new("", "v1", "endpoints"),
            &eps,
        )
        .await;
        let gvr = GroupVersionResource::new("apiregistration.k8s.io", "v1", "apiservices");
        create_json(
            admin,
            gvr,
            &api_service(CONTROL, "control.example.com", None),
        )
        .await;
        wait_condition(admin, CONTROL, |_, m| m.contains("insecureSkipTLSVerify")).await;
        wait_condition(admin, METRICS, |r, m| {
            r == "FailedDiscoveryCheck" && !m.contains("insecureSkipTLSVerify")
        })
        .await;
        wait_grant(mark, "first boot").await;
        data
    });
    assert_rustkube_trust(&first, &data_dir, k3s, "first boot");

    // The import reports what it left out.
    assert_eq!(
        v["dropped_source_trust_keys"],
        json!([
            "client-ca-file",
            "requestheader-allowed-names",
            "requestheader-client-ca-file",
            "requestheader-extra-headers-prefix",
            "requestheader-group-headers",
            "requestheader-uid-headers",
            "requestheader-username-headers"
        ]),
        "{v}"
    );

    // The import checkpoint holds exactly the imported registration's record.
    {
        let st = open_served_store(&data_dir);
        let recs: Vec<ImportedInsecureApiService> = st
            .mvcc()
            .snapshot()
            .iter_prefix(IMPORTED_INSECURE_PREFIX.as_bytes())
            .map(|e| ImportedInsecureApiService::parse(&e.key, &e.value).unwrap())
            .collect();
        assert_eq!(
            recs,
            [ImportedInsecureApiService {
                name: METRICS.to_owned(),
                uid: METRICS_UID.to_owned(),
            }]
        );
    }

    // A restart reloads the record and keeps K3s's trust out.
    let mark = log::cursor();
    let (_, second) = with_server(&root, async |admin: &RemoteClient| {
        wait_grant(mark, "restart").await;
        wait_condition(admin, CONTROL, |_, m| m.contains("insecureSkipTLSVerify")).await;
        published(admin).await
    });
    assert_rustkube_trust(&second, &data_dir, k3s, "restart");

    // Rollback: K3s gets its own ConfigMap back, byte for byte as imported.
    let (ok, out) = rbac_export(&root, &data_dir, "rollback");
    assert_eq!(ok.code, 0, "{ok:?}");
    let back = exported_value(&out, AUTH_CM).expect("the trust ConfigMap is exported");
    assert_eq!(norm::<ConfigMap>(&back), norm::<ConfigMap>(&original));
}
