//! Real import checkpoint → HA seed → three shipped voter processes.
//! Run the ignored test with RUSTKUBE_IMPORT_BIN pointing at this tree's
//! rustkube binary. The server crate cannot depend on its downstream CLI.

use super::*;

const TOKEN: &str = "imported-aggregates";
const METRICS: &str = "v1beta1.metrics.k8s.io";

fn import_and_seed(cluster: &HaCluster, serving_ca: &str) {
    let bin = std::env::var_os("RUSTKUBE_IMPORT_BIN")
        .expect("build rustkube and set RUSTKUBE_IMPORT_BIN");
    let root = cluster.root.path();
    let source = root.join("registrations.json");
    let data = root.join("imported");
    let archive = root.join("imported.rksnap");
    let docs = json!([
        {"apiVersion":"apiregistration.k8s.io/v1", "kind":"APIService",
         "metadata":{"name":METRICS, "uid":"74000000-0000-4000-8000-000000000010",
                     "resourceVersion":"10","creationTimestamp":"2026-01-02T03:04:05Z"},
         "spec":{"group":"metrics.k8s.io","version":"v1beta1","groupPriorityMinimum":100,
                 "versionPriority":100,"insecureSkipTLSVerify":true,
                 "service":{"namespace":"kube-system","name":"metrics-server","port":443}}},
        {"apiVersion":"apiregistration.k8s.io/v1", "kind":"APIService",
         "metadata":{"name":APISERVICE, "uid":"74000000-0000-4000-8000-000000000011",
                     "resourceVersion":"11","creationTimestamp":"2026-01-02T03:04:05Z"},
         "spec":{"group":GROUP,"version":VERSION,"groupPriorityMinimum":1000,
                 "versionPriority":15,"caBundle":base64(serving_ca.as_bytes()),
                 "service":{"namespace":NS,"name":SVC,"port":443}}}
    ]);
    std::fs::write(&source, docs.to_string()).unwrap();
    let out = Command::new(&bin)
        .args(["migrate", "import-snapshot"])
        .arg(source)
        .args(["--format", "bundle", "--data-dir"])
        .arg(&data)
        .arg("--kms-key-file")
        .arg(&cluster.kms_key)
        .args(["--unsafe-allow-volatile", "-o", "json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "import failed: {out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["imported_insecure_api_services"],
        json!([METRICS]),
        "{report}"
    );
    let saved = Command::new(bin)
        .args(["ctl", "snapshot", "save"])
        .arg(&archive)
        .args(["--from-checkpoint", "--data-dir"])
        .arg(data)
        .output()
        .unwrap();
    assert!(saved.status.success(), "save failed: {saved:?}");
    super::super::ha_seed::seed(cluster, &archive, TOKEN, &[1, 2, 3]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the downstream rustkube CLI in RUSTKUBE_IMPORT_BIN"]
async fn imported_metrics_and_ca_bundle_proxy_on_every_voter() {
    let mut cluster = HaCluster::prepare(|_, key| {
        vec![
            "--kms-key-file".into(),
            key.into(),
            "--cluster-id".into(),
            TOKEN.into(),
        ]
    });
    let ca = std::fs::read_to_string(cluster.pki_dir.join("front-proxy/ca.crt")).unwrap();
    let ip = routable_local_ip().expect("a local non-loopback address for the test extension");
    let ext = start_extension(ip, &ca).await;
    import_and_seed(&cluster, &ext.ca_pem);
    spawn_on_hosts(&mut cluster, "imported-trust");
    let (kc, leader) = ready_cluster(&cluster).await;
    let addr = cluster.api_addrs[&leader];
    create_extension_service(addr, &kc).await;
    post(
        addr,
        &kc,
        "/api/v1/namespaces/kube-system/services",
        &json!({"apiVersion":"v1","kind":"Service",
                "metadata":{"name":"metrics-server","namespace":"kube-system"},
                "spec":{"ports":[{"name":"https","port":443,"targetPort":443}]}})
        .to_string(),
    )
    .await;
    for (ns, name) in [(NS, SVC), ("kube-system", "metrics-server")] {
        post(
            addr,
            &kc,
            &format!("/api/v1/namespaces/{ns}/endpoints"),
            &json!({"apiVersion":"v1","kind":"Endpoints","metadata":{"namespace":ns,"name":name},
                    "subsets":[{"addresses":[{"ip":ip.to_string()}],
                                "ports":[{"name":"https","port":ext.addr.port()}]}]})
            .to_string(),
        )
        .await;
    }
    every_voter_proxies(&cluster, &kc, "imported caBundle").await;
    let path = "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods";
    for id in [1u64, 2, 3] {
        let voter = cluster.api_addrs[&id];
        let (_, cm) = get(voter, &kc, AUTH_CM).await;
        assert_eq!(cm["data"]["requestheader-client-ca-file"], ca);
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            let (code, body) = get(voter, &kc, path).await;
            if code == 200 && body["items"][0]["metadata"]["name"] == "p1" {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "voter {id} did not proxy imported metrics: {code} {body}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    let seen = ext.seen.lock().unwrap();
    for suffix in ["/flunders", path] {
        assert!(
            seen.iter()
                .filter(|hit| hit.path.ends_with(suffix) && hit.client_cn == "front-proxy-client")
                .count()
                >= 3
        );
    }
}
