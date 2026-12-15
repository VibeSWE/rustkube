//! MIGRATE-METRICS-APISERVICE through the shipped server: an
//! `insecureSkipTLSVerify: true` `APIService` (upstream's metrics-server
//! registration) is dialed with upstream semantics only while the migration
//! import record names it with its current uid
//! (`rk_apiserver::aggregation::imported_trust`); the server logs it with the
//! remedy. A new insecure `APIService`, a re-created one (new uid) and an
//! extension that does not trust the front-proxy CA stay refused, and the
//! record is not reachable through any REST path.
//!
//! The record is seeded straight into the store, exactly as
//! `rustkube migrate import-snapshot` writes it.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rk_apiserver::aggregation::imported_trust::{
    IMPORTED_INSECURE_PREFIX, ImportedInsecureApiService, REMEDY,
};
use rk_store_api::{KvStore as _, TxnRequest};
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode, log};
use serde_json::Value;
use tempfile::TempDir;

use super::{
    APISERVICE, Extension, GROUP, NS, SVC, VERSION, available_message, get_json, routable_local_ip,
    start_extension, wait_available,
};
use crate::{raw_https_exchange, raw_https_post_json};

const FLUNDERS: &str = "/apis/wardle.example.com/v1alpha1/namespaces/default/flunders";

fn insecure_api_service(name: &str, group: &str, svc: &str) -> String {
    format!(
        r#"{{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{{"name":"{name}"}},"spec":{{"group":"{group}","version":"{VERSION}","service":{{"namespace":"{NS}","name":"{svc}","port":443}},"insecureSkipTLSVerify":true,"groupPriorityMinimum":1000,"versionPriority":15}}}}"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn imported_insecure_apiservice_is_dialed_only_under_its_import_record() {
    let Some(ip) = routable_local_ip() else {
        // The aggregator never dials loopback; nothing to prove here.
        return;
    };
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = "imported-insecure-node".to_owned();
    assert!(
        !cfg.allow_insecure_apiservice_tls,
        "the hardened default stays"
    );
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let addr = handle.local_addr();
    let kc = handle.pki().admin_kubeconfig(handle.server_url());
    let ca = kc.ca_cert_pem.clone();
    let admin = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let fp_ca = handle.pki().front_proxy_ca_pem().to_owned();
    let post = |path: &str, body: String| {
        let (ca, path) = (ca.clone(), path.to_owned());
        async move {
            let (code, out) = raw_https_post_json(addr, &path, &ca, Some(admin), &body).await;
            assert_eq!(code, 201, "POST {path}: {out}");
            serde_json::from_str::<Value>(&out).unwrap()
        }
    };
    let delete = |path: String| {
        let ca = ca.clone();
        async move {
            let (code, _, body) = raw_https_exchange(addr, "DELETE", &path, &ca, Some(admin), &[])
                .await
                .unwrap();
            assert!(code == 200 || code == 202, "DELETE {path}: {code} {body:?}");
        }
    };
    let store = handle.store();
    let seed = |name: String, uid: String| async move {
        let rec = ImportedInsecureApiService { name, uid };
        store
            .txn(TxnRequest::put(rec.key(), rec.to_json()))
            .await
            .unwrap();
    };

    // The extension trusts the server's front-proxy CA (the published
    // requestheader-client-ca-file); a second one trusts another CA.
    let Extension {
        addr: ext,
        seen,
        accepted,
        ..
    } = start_extension(ip, &fp_ca).await;
    let other_ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig {
            common_name: "not-the-front-proxy-ca".to_owned(),
            organization: None,
            ..rk_authn::CaBootstrapConfig::default()
        },
        &rk_authn::SystemClock,
    )
    .unwrap();
    let Extension {
        addr: wrong,
        seen: wrong_seen,
        ..
    } = start_extension(ip, other_ca.cert_pem()).await;
    post(
        "/api/v1/namespaces",
        format!(r#"{{"apiVersion":"v1","kind":"Namespace","metadata":{{"name":"{NS}"}}}}"#),
    )
    .await;
    for (svc, at) in [(SVC, ext), ("wrong-trust", wrong)] {
        post(
            &format!("/api/v1/namespaces/{NS}/services"),
            format!(
                r#"{{"apiVersion":"v1","kind":"Service","metadata":{{"name":"{svc}","namespace":"{NS}"}},"spec":{{"ports":[{{"name":"https","port":443,"targetPort":{}}}]}}}}"#,
                at.port()
            ),
        )
        .await;
        post(
            &format!("/api/v1/namespaces/{NS}/endpoints"),
            format!(
                r#"{{"apiVersion":"v1","kind":"Endpoints","metadata":{{"name":"{svc}","namespace":"{NS}"}},"subsets":[{{"addresses":[{{"ip":"{}"}}],"ports":[{{"name":"https","port":{}}}]}}]}}"#,
                at.ip(),
                at.port()
            ),
        )
        .await;
    }

    // 1. Before any record: refused like every insecure APIService.
    let created = post(
        "/apis/apiregistration.k8s.io/v1/apiservices",
        insecure_api_service(APISERVICE, GROUP, SVC),
    )
    .await;
    let uid = created["metadata"]["uid"].as_str().unwrap().to_owned();
    wait_available(addr, &ca, admin, APISERVICE, "False").await;
    let msg = available_message(addr, &ca, admin, APISERVICE).await;
    assert!(msg.contains("insecureSkipTLSVerify"), "{msg}");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);

    // 2. The import record (name + uid): dialed, front-proxy client
    // certificate presented, requests proxied; the server logs it.
    let mark = log::cursor();
    seed(APISERVICE.to_owned(), uid.clone()).await;
    let (status, reason) = wait_available(addr, &ca, admin, APISERVICE, "True").await;
    assert_eq!((status.as_str(), reason.as_str()), ("True", "Passed"));
    let (code, body) = get_json(addr, &ca, admin, FLUNDERS).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["items"][0]["metadata"]["name"], "from-extension");
    {
        let seen = seen.lock().unwrap();
        let hit = seen
            .iter()
            .find(|s| s.path.ends_with("/flunders"))
            .expect("proxied request");
        assert_eq!(hit.client_cn, "front-proxy-client");
        assert_eq!(hit.user, "kubernetes-admin");
    }
    let logged = log::entries_since(mark);
    let line = logged
        .iter()
        .find(|e| e.event == "imported_insecure_apiservice_allowed")
        .unwrap_or_else(|| panic!("no allow log line: {logged:?}"))
        .format_line();
    assert!(line.contains(APISERVICE), "{line}");
    assert!(line.contains(&uid), "{line}");
    assert!(line.contains(REMEDY), "{line}");

    // 3. A new insecure APIService without a record stays refused.
    let other = "v1alpha1.insecure.example.com";
    post(
        "/apis/apiregistration.k8s.io/v1/apiservices",
        insecure_api_service(other, "insecure.example.com", SVC),
    )
    .await;
    wait_available(addr, &ca, admin, other, "False").await;
    let msg = available_message(addr, &ca, admin, other).await;
    assert!(msg.contains("insecureSkipTLSVerify"), "{msg}");
    let (code, _) = get_json(
        addr,
        &ca,
        admin,
        "/apis/insecure.example.com/v1alpha1/namespaces/default/flunders",
    )
    .await;
    assert_eq!(code, 503);

    // 4. Deleted and re-created (a new uid): the record no longer names it.
    let path = format!("/apis/apiregistration.k8s.io/v1/apiservices/{APISERVICE}");
    delete(path.clone()).await;
    let recreated = post(
        "/apis/apiregistration.k8s.io/v1/apiservices",
        insecure_api_service(APISERVICE, GROUP, SVC),
    )
    .await;
    let new_uid = recreated["metadata"]["uid"].as_str().unwrap().to_owned();
    assert_ne!(new_uid, uid);
    wait_available(addr, &ca, admin, APISERVICE, "False").await;
    let msg = available_message(addr, &ca, admin, APISERVICE).await;
    assert!(msg.contains("insecureSkipTLSVerify"), "{msg}");
    let (code, _) = get_json(addr, &ca, admin, FLUNDERS).await;
    assert_eq!(code, 503, "a re-created insecure APIService was proxied");

    // 5. Recorded, but the extension does not trust the front-proxy CA:
    // the handshake fails, nothing is served.
    delete(path).await;
    let wrong_api = post(
        "/apis/apiregistration.k8s.io/v1/apiservices",
        insecure_api_service(APISERVICE, GROUP, "wrong-trust"),
    )
    .await;
    seed(
        APISERVICE.to_owned(),
        wrong_api["metadata"]["uid"].as_str().unwrap().to_owned(),
    )
    .await;
    // Wait out a pass that has read the new record (its message changes
    // from the policy refusal to a TLS failure).
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let msg = available_message(addr, &ca, admin, APISERVICE).await;
        if !msg.is_empty() && !msg.contains("insecureSkipTLSVerify") {
            break;
        }
        assert!(Instant::now() < deadline, "never dialed: {msg}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let (status, _) = wait_available(addr, &ca, admin, APISERVICE, "False").await;
    assert_eq!(status, "False");
    let (code, _) = get_json(addr, &ca, admin, FLUNDERS).await;
    assert_eq!(code, 503);
    assert!(
        wrong_seen.lock().unwrap().is_empty(),
        "an extension that does not trust the front-proxy CA served a request"
    );

    // 6. No REST path reads, lists or writes the record. The record group
    // is not served, and a custom resource whose group and plural spell
    // the record's path is stored elsewhere.
    for p in [
        "/apis/rustkube.internal",
        "/apis/rustkube.internal/v1/imported-insecure-apiservices",
        "/api/v1/imported-insecure-apiservices",
    ] {
        let (code, _) = get_json(addr, &ca, admin, p).await;
        assert_eq!(code, 404, "GET {p}");
    }
    post(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        r#"{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"imported-insecure-apiservices.rustkube.internal"},"spec":{"group":"rustkube.internal","scope":"Cluster","names":{"plural":"imported-insecure-apiservices","singular":"imported-insecure-apiservice","kind":"ImportedInsecureApiService","listKind":"ImportedInsecureApiServiceList"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}}]}}"#.to_owned(),
    )
    .await;
    let rec_key = format!("{IMPORTED_INSECURE_PREFIX}{APISERVICE}");
    let (before, _) = store.get(rec_key.as_bytes(), None).await.unwrap();
    let before = before.expect("seeded record").value;
    let cr = format!(
        r#"{{"apiVersion":"rustkube.internal/v1","kind":"ImportedInsecureApiService","metadata":{{"name":"{APISERVICE}"}},"format":"rustkube.io/imported-insecure-apiservice/v1","name":"{APISERVICE}","uid":"{new_uid}"}}"#
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (code, out) = raw_https_post_json(
            addr,
            "/apis/rustkube.internal/v1/imported-insecure-apiservices",
            &ca,
            Some(admin),
            &cr,
        )
        .await;
        if code == 201 {
            break;
        }
        assert!(Instant::now() < deadline, "CR never created: {code} {out}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let (after, _) = store.get(rec_key.as_bytes(), None).await.unwrap();
    assert_eq!(after.expect("record kept").value, before);
    let (code, list) = get_json(
        addr,
        &ca,
        admin,
        "/apis/rustkube.internal/v1/imported-insecure-apiservices",
    )
    .await;
    assert_eq!(code, 200);
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{list}");
    assert_eq!(items[0]["kind"], "ImportedInsecureApiService");
    // `rk_crd::CR_STORAGE_ROOT`.
    let cr_key =
        format!("/registry/crds/rustkube.internal/imported-insecure-apiservices/{APISERVICE}");
    let (stored, _) = store.get(cr_key.as_bytes(), None).await.unwrap();
    assert!(
        stored.is_some(),
        "the custom resource is stored under its own root"
    );

    handle.shutdown().await.unwrap();
}
