//! F-326 defensive tests: the node binding of a bootstrap token
//! (`extra["authentication.rustkube.io/bootstrap-token-node-name"]`, which
//! lets a bound token adopt an EXISTING Node) reaches a user's `extra` and a
//! CSR's `spec.extra` ONLY from bootstrap-token authentication of a token
//! configured as `<id>.<secret> node=<name>`. Over real HTTPS against a
//! server in agent-join mode, none of these routes can set or change it:
//! (1) `Impersonate-Extra-<key>` (refused, 403, even for `system:masters`;
//! the HTTP client normalizes header names to lowercase, so this covers the
//! normalized name: both wire spellings of the key's `%2F` are tested at the
//! header-parser boundary in `rk-apiserver`'s `auth.rs` unit tests);
//! (2) a CSR body carrying `spec.extra` (overwritten from the authenticated
//! user: dropped for an unbound token, a client certificate or a
//! ServiceAccount token, kept at the token's OWN name for a bound one);
//! (3) front-proxy `X-Remote-User` / `X-Remote-Group` / `X-Remote-Extra-*`
//! headers (never an authentication source here: ignored); (4) a
//! ServiceAccount token or an X.509 client certificate. A forged binding for
//! an existing Node is then denied by the CSR approver.

use super::*;

const KEY: &str = "authentication.rustkube.io/bootstrap-token-node-name";
const KEY_HEADER_SUFFIX: &str = "authentication.rustkube.io%2Fbootstrap-token-node-name";
const UNBOUND: &str = "abcdef.0123456789abcdef";
const BOUND: &str = "ghijkl.0123456789abcdef";
const CSRS: &str = "/apis/certificates.k8s.io/v1/certificatesigningrequests";

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A kubelet client CSR `name` for `node` whose body forges the binding
/// `forged` (and a username / groups the server must overwrite too).
fn csr_body(name: &str, node: &str, forged: &str) -> String {
    let g = rk_authn::generate_node_client_csr(node).unwrap();
    serde_json::json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "CertificateSigningRequest",
        "metadata": {"name": name},
        "spec": {
            "request": b64(g.csr_pem.as_bytes()),
            "signerName": "kubernetes.io/kube-apiserver-client-kubelet",
            "usages": ["digital signature", "client auth"],
            "username": "system:bootstrap:ghijkl",
            "groups": ["system:bootstrappers", "system:authenticated"],
            "extra": {KEY: [forged]},
        },
    })
    .to_string()
}

struct Api<'a> {
    addr: SocketAddr,
    ca: &'a str,
}

impl Api<'_> {
    async fn post_csr(
        &self,
        cert: Option<(&str, &str)>,
        headers: &[(&str, &str)],
        body: String,
    ) -> (u16, serde_json::Value) {
        let mut all = vec![("Content-Type", "application/json")];
        all.extend_from_slice(headers);
        let (code, text) = raw_https_request_body(
            self.addr,
            "POST",
            CSRS,
            self.ca,
            cert,
            &all,
            Bytes::from(body),
        )
        .await
        .unwrap();
        (
            code,
            serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text)),
        )
    }
}

fn binding(csr: &serde_json::Value) -> Option<Vec<String>> {
    csr["spec"]["extra"].get(KEY).map(|v| {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn bootstrap_node_binding_cannot_be_forged_by_any_other_route() {
    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "cp");
    cfg.agent_join = Some(rustkube_server_single::AgentJoin {
        bootstrap_tokens: vec![UNBOUND.to_owned(), format!("{BOUND} node=node-a")],
        ..rustkube_server_single::AgentJoin::default()
    });
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let api = Api {
        addr: h.local_addr(),
        ca: kc.ca_cert_pem.as_str(),
    };
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let unbound = format!("Bearer {UNBOUND}");
    let bound = format!("Bearer {BOUND}");
    let extra_header = format!("Impersonate-Extra-{KEY_HEADER_SUFFIX}");
    let remote_extra = format!("X-Remote-Extra-{KEY_HEADER_SUFFIX}");
    // The Node the forgeries target already exists (an imported Node).
    let (code, body) = raw_https_post_json(
        api.addr,
        "/api/v1/nodes",
        api.ca,
        admin,
        r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-a"},"spec":{"providerID":"k3s://node-a"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");

    // (1) Impersonate-Extra-<key>: refused even for system:masters, as a
    //     bootstrapper of the unbound token. The client sends the NORMALIZED
    //     (lowercase) header name for both inputs; the distinct wire
    //     spellings (`%2F` / `%2f`) are covered at the parser boundary
    //     (rk-apiserver auth.rs unit tests).
    for header in [extra_header.clone(), extra_header.to_lowercase()] {
        let (code, body) = api
            .post_csr(
                admin,
                &[
                    ("Impersonate-User", "system:bootstrap:abcdef"),
                    ("Impersonate-Group", "system:bootstrappers"),
                    (header.as_str(), "node-a"),
                ],
                csr_body("imp-forged", "node-a", "node-a"),
            )
            .await;
        assert_eq!(code, 403, "{header}: {body}");
        assert!(
            body.to_string()
                .contains("userextras.authentication.k8s.io"),
            "{header}: {body}"
        );
    }

    // (2) + (3) An unbound token's CSR body and front-proxy headers forging
    //     the binding: stamped from authentication, so no binding at all.
    let (code, unbound_csr) = api
        .post_csr(
            None,
            &[
                ("Authorization", &unbound),
                ("X-Remote-User", "system:bootstrap:ghijkl"),
                ("X-Remote-Group", "system:bootstrappers"),
                (remote_extra.as_str(), "node-a"),
            ],
            csr_body("unbound-forged", "node-a", "node-a"),
        )
        .await;
    assert_eq!(code, 201, "{unbound_csr}");
    assert_eq!(unbound_csr["spec"]["username"], "system:bootstrap:abcdef");
    assert_eq!(binding(&unbound_csr), None, "{unbound_csr}");

    // (2) A bound token's body forging ANOTHER name keeps its own binding.
    let (code, bound_csr) = api
        .post_csr(
            None,
            &[("Authorization", &bound), (remote_extra.as_str(), "node-b")],
            csr_body("bound-forged", "node-b", "node-b"),
        )
        .await;
    assert_eq!(code, 201, "{bound_csr}");
    assert_eq!(bound_csr["spec"]["username"], "system:bootstrap:ghijkl");
    assert_eq!(binding(&bound_csr), Some(vec!["node-a".to_owned()]));

    // (4) An X.509 client certificate (system:masters) and a ServiceAccount
    //     token allowed to create CSRs: no binding either.
    let (code, cert_csr) = api
        .post_csr(
            admin,
            &[(remote_extra.as_str(), "node-a")],
            csr_body("cert-forged", "node-a", "node-a"),
        )
        .await;
    assert_eq!(code, 201, "{cert_csr}");
    assert_eq!(binding(&cert_csr), None, "{cert_csr}");
    for (path, body) in [
        (
            "/api/v1/namespaces/default/serviceaccounts",
            r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"csr-maker"}}"#,
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"csr-maker"},"rules":[{"apiGroups":["certificates.k8s.io"],"resources":["certificatesigningrequests"],"verbs":["create","get"]}]}"#,
        ),
        (
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"csr-maker"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"csr-maker"},"subjects":[{"kind":"ServiceAccount","name":"csr-maker","namespace":"default"}]}"#,
        ),
    ] {
        let (code, resp) = raw_https_post_json(api.addr, path, api.ca, admin, body).await;
        assert_eq!(code, 201, "{path}: {resp}");
    }
    let (code, tr) = raw_https_post_json(
        api.addr,
        "/api/v1/namespaces/default/serviceaccounts/csr-maker/token",
        api.ca,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
    )
    .await;
    assert_eq!(code, 201, "{tr}");
    let tr: serde_json::Value = serde_json::from_str(&tr).unwrap();
    let sa = format!("Bearer {}", tr["status"]["token"].as_str().unwrap());
    let sa_csr = eventually_csr_create(&api, &sa, &remote_extra).await;
    assert_eq!(
        sa_csr["spec"]["username"],
        "system:serviceaccount:default:csr-maker"
    );
    assert_eq!(binding(&sa_csr), None, "{sa_csr}");

    // An anonymous caller with the front-proxy headers gets nothing created.
    let (code, anon) = api
        .post_csr(
            None,
            &[
                ("X-Remote-User", "system:bootstrap:ghijkl"),
                ("X-Remote-Group", "system:bootstrappers"),
                (remote_extra.as_str(), "node-a"),
            ],
            csr_body("anon-forged", "node-a", "node-a"),
        )
        .await;
    assert!(code == 401 || code == 403, "{code}: {anon}");

    // The approver denies the unbound forgery for the existing Node.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (code, body) = raw_https_request(
            api.addr,
            "GET",
            &format!("{CSRS}/unbound-forged"),
            api.ca,
            admin,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let denied = v["status"]["conditions"].as_array().is_some_and(|cs| {
            cs.iter()
                .any(|c| c["type"] == "Denied" && c["reason"] == "NodeIdentityAlreadyClaimed")
        });
        if denied {
            assert!(v["status"].get("certificate").is_none(), "{v}");
            break;
        }
        assert!(Instant::now() < deadline, "unbound forgery not denied: {v}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    h.shutdown().await.unwrap();
}

/// The ServiceAccount's CSR create (its RBAC grant may take a moment to
/// reach the authorizer's snapshot).
async fn eventually_csr_create(
    api: &Api<'_>,
    bearer: &str,
    remote_extra: &str,
) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (code, csr) = api
            .post_csr(
                None,
                &[("Authorization", bearer), (remote_extra, "node-a")],
                csr_body("sa-forged", "node-a", "node-a"),
            )
            .await;
        if code == 201 {
            return csr;
        }
        assert!(
            code == 403 && Instant::now() < deadline,
            "ServiceAccount CSR create: {code}: {csr}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
