//! MIGRATE-METRICS-APISERVICE on the shipped binary: three HA voters on
//! "separate hosts" (each its own `--pki-dir`, holding a copy of exactly the
//! `ha-pki` files a voter requires, `HA_REQUIRED_PKI_FILES`, plus its Raft
//! peer identity) publish ONE `requestheader-client-ca-file`, the `ha-pki`
//! front-proxy CA. Every voter's own `front-proxy-client` certificate is
//! accepted by an extension server that trusts the published CA, and a real
//! extension registered through `Service` + `Endpoints` + `APIService`
//! (`caBundle`) is proxied by every voter.

use std::collections::BTreeSet;

use rustkube_server_single::pki::HA_REQUIRED_PKI_FILES;

use super::*;
use crate::aggregation::{
    APISERVICE, Extension, GROUP, NS, SVC, VERSION, base64, routable_local_ip, start_extension,
};

const AUTH_CM: &str =
    "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication";

/// Voter `id`'s host: a copy of the required cluster PKI and its own Raft
/// peer identity, modes kept.
fn voter_pki_copy(minted: &Path, host: &Path, id: u64) -> PathBuf {
    let dir = host.join("pki");
    let raft = [
        "ca.der".to_owned(),
        format!("node-{id}.cert.der"),
        format!("node-{id}.key.der"),
    ];
    for name in HA_REQUIRED_PKI_FILES
        .iter()
        .map(|n| (*n).to_owned())
        .chain(raft)
    {
        let to = dir.join(&name);
        let parent = to.parent().unwrap();
        std::fs::create_dir_all(parent).unwrap();
        std::fs::set_permissions(parent, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        std::fs::copy(minted.join(&name), &to).unwrap();
    }
    dir
}

/// `cluster.voter_command(id, …)` with `--pki-dir` replaced by `pki`.
fn voter_command_on(cluster: &HaCluster, id: u64, pki: &Path) -> Command {
    let base = cluster.voter_command(id, &cluster.kms_args);
    let mut cmd = Command::new(base.get_program());
    let mut replace_next = false;
    for a in base.get_args() {
        if replace_next {
            cmd.arg(pki);
        } else {
            cmd.arg(a);
        }
        replace_next = a == "--pki-dir";
    }
    cmd
}

async fn get(addr: SocketAddr, kc: &AdminKubeconfig, path: &str) -> (u16, Value) {
    let auth = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    match https_call(addr, "GET", path, &kc.ca_cert_pem, Some(auth), None, None).await {
        Ok((code, _, body)) => (code, serde_json::from_str(&body).unwrap_or(Value::Null)),
        Err(e) => (0, Value::String(e)),
    }
}

async fn post(addr: SocketAddr, kc: &AdminKubeconfig, path: &str, body: &str) {
    let auth = (kc.client_cert_pem.as_str(), kc.client_key_pem.as_str());
    let (code, _, out) = https_call(
        addr,
        "POST",
        path,
        &kc.ca_cert_pem,
        Some(auth),
        None,
        Some(body.as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(code, 201, "POST {path}: {out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn ha_voters_on_separate_hosts_publish_one_front_proxy_ca_and_all_proxy() {
    let mut cluster = HaCluster::prepare(|_root, key| vec!["--kms-key-file".into(), key.into()]);
    let minted = cluster.pki_dir.clone();
    let shared_ca = std::fs::read_to_string(minted.join("front-proxy/ca.crt")).unwrap();
    let mut pki_dirs = BTreeMap::new();
    for id in [1u64, 2, 3] {
        let host = cluster.root.path().join(format!("host-{id}"));
        let pki = voter_pki_copy(&minted, &host, id);
        let err =
            std::fs::File::create(cluster.root.path().join(format!("fp-voter-{id}.err"))).unwrap();
        let child = voter_command_on(&cluster, id, &pki)
            .stdout(Stdio::null())
            .stderr(Stdio::from(err))
            .spawn()
            .unwrap();
        cluster.procs.insert(id, child);
        pki_dirs.insert(id, pki);
    }
    let (kc, _leader) = ready_cluster(&cluster).await;

    // 1. Every voter serves the same requestheader-client-ca-file: the one
    // shared front-proxy CA `ha-pki` minted (stable over a full resync).
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut published = BTreeMap::new();
    loop {
        published.clear();
        for id in [1u64, 2, 3] {
            let (code, cm) = get(cluster.api_addrs[&id], &kc, AUTH_CM).await;
            if code == 200 {
                let v = cm["data"]["requestheader-client-ca-file"].as_str();
                published.insert(id, v.unwrap_or_default().to_owned());
            }
        }
        if published.len() == 3 && published.values().all(|v| *v == shared_ca) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "requestheader-client-ca-file is not the shared ha-pki front-proxy CA on every voter \
             ({} distinct values published; voter -> matches shared): {:?}",
            published.values().collect::<BTreeSet<_>>().len(),
            published
                .iter()
                .map(|(id, v)| (*id, *v == shared_ca))
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // Survives every voter's next publication (resync 10 s).
    tokio::time::sleep(Duration::from_secs(12)).await;
    for id in [1u64, 2, 3] {
        let (_, cm) = get(cluster.api_addrs[&id], &kc, AUTH_CM).await;
        assert_eq!(
            cm["data"]["requestheader-client-ca-file"].as_str(),
            Some(shared_ca.as_str()),
            "voter {id} replaced the shared requestheader-client-ca-file"
        );
    }

    // 2. Every voter's own client certificate verifies against it.
    let authn = rk_authn::X509Authenticator::new(rk_authn::CaBundle::from_pem(&shared_ca).unwrap());
    for (id, pki) in &pki_dirs {
        let pem = std::fs::read_to_string(pki.join("front-proxy-client.crt")).unwrap();
        let chain = rk_authn::decode_pem_all(&pem, "CERTIFICATE").unwrap();
        let (leaf, rest) = chain.split_first().unwrap();
        let rest: Vec<&[u8]> = rest.iter().map(Vec::as_slice).collect();
        let who = authn
            .authenticate_der(leaf, &rest, &rk_authn::SystemClock)
            .unwrap_or_else(|e| {
                panic!(
                    "voter {id}'s front-proxy client certificate is refused by an extension \
                     trusting the published requestheader CA: {e}"
                )
            });
        assert_eq!(who.username, "front-proxy-client");
    }

    // 3. A real extension trusting the published CA, proxied by every voter.
    let Some(ip) = routable_local_ip() else {
        return;
    };
    let Extension {
        addr: ext,
        ca_pem: ext_ca,
        seen,
        ..
    } = start_extension(ip, &shared_ca).await;
    let a1 = cluster.api_addrs[&1];
    post(
        a1,
        &kc,
        "/api/v1/namespaces",
        &format!(r#"{{"apiVersion":"v1","kind":"Namespace","metadata":{{"name":"{NS}"}}}}"#),
    )
    .await;
    post(
        a1,
        &kc,
        &format!("/api/v1/namespaces/{NS}/services"),
        &format!(
            r#"{{"apiVersion":"v1","kind":"Service","metadata":{{"name":"{SVC}","namespace":"{NS}"}},"spec":{{"ports":[{{"name":"https","port":443,"targetPort":{}}}]}}}}"#,
            ext.port()
        ),
    )
    .await;
    post(
        a1,
        &kc,
        &format!("/api/v1/namespaces/{NS}/endpoints"),
        &format!(
            r#"{{"apiVersion":"v1","kind":"Endpoints","metadata":{{"name":"{SVC}","namespace":"{NS}"}},"subsets":[{{"addresses":[{{"ip":"{}"}}],"ports":[{{"name":"https","port":{}}}]}}]}}"#,
            ext.ip(),
            ext.port()
        ),
    )
    .await;
    post(
        a1,
        &kc,
        "/apis/apiregistration.k8s.io/v1/apiservices",
        &format!(
            r#"{{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{{"name":"{APISERVICE}"}},"spec":{{"group":"{GROUP}","version":"{VERSION}","service":{{"namespace":"{NS}","name":"{SVC}","port":443}},"caBundle":"{}","groupPriorityMinimum":1000,"versionPriority":15}}}}"#,
            base64(ext_ca.as_bytes())
        ),
    )
    .await;
    let flunders = format!("/apis/{GROUP}/{VERSION}/namespaces/default/flunders");
    for id in [1u64, 2, 3] {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            let (code, body) = get(cluster.api_addrs[&id], &kc, &flunders).await;
            if code == 200 {
                assert_eq!(body["items"][0]["metadata"]["name"], "from-extension");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "voter {id} never proxied to an extension trusting the published requestheader \
                 CA: {code} {body}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    let proxied = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.path.ends_with("/flunders"))
        .map(|s| s.client_cn.clone())
        .collect::<Vec<_>>();
    assert!(proxied.len() >= 3, "{proxied:?}");
    assert!(
        proxied.iter().all(|cn| cn == "front-proxy-client"),
        "{proxied:?}"
    );
}
