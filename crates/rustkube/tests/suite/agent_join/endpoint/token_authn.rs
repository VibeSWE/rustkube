//! KUBELET-TOKEN-AUTHN: the agent kubelet endpoint authenticates bearer
//! tokens through the API server (`TokenReview`) and authorizes them like
//! client certificates (`SubjectAccessReview` of `nodes/<subresource>`), as
//! upstream kubelet `--authentication-token-webhook` +
//! `--authorization-mode=Webhook`: what a metrics-server ServiceAccount
//! scraping `/metrics/resource` and `/stats/summary` relies on.

use super::*;

const SA_NS: &str = "kube-system";
/// What a metrics-server ServiceAccount is granted on nodes (upstream
/// `system:metrics-server` grants `nodes/metrics`; `/stats/summary` needs
/// `nodes/stats`).
const NODE_METRICS_ROLE: &str = "kta-node-metrics";

/// The body of an HTTP/1.1 response (de-chunked when chunked).
fn http_body(resp: &str) -> String {
    let Some((head, body)) = resp.split_once("\r\n\r\n") else {
        return String::new();
    };
    if !head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return body.to_owned();
    }
    let (mut out, mut rest) = (String::new(), body);
    while let Some((len, tail)) = rest.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(len.trim(), 16) else {
            break;
        };
        if n == 0 || tail.len() < n {
            break;
        }
        out.push_str(&tail[..n]);
        rest = tail[n..].trim_start_matches("\r\n");
    }
    out
}

/// One JSON request to the API server as the admin; `(status, body)`.
async fn api_json(
    api: SocketAddr,
    ca_pem: &str,
    admin: (&str, &str),
    method: &str,
    path: &str,
    body: &str,
) -> (u16, String) {
    let name = ServerName::try_from("localhost").unwrap();
    let mut s = tls_connect(api, name, tls_config(ca_pem, Some(admin)))
        .await
        .unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {api}\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = vec![0_u8; 4096];
    loop {
        match s.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) if !buf.is_empty() => break,
            Err(e) => panic!("{method} {path}: {e}"),
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let code = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("{method} {path}: no HTTP status in {text:?}"));
    (code, http_body(&text))
}

struct Api<'a> {
    addr: SocketAddr,
    ca_pem: &'a str,
    admin: (&'a str, &'a str),
}

impl Api<'_> {
    async fn post(&self, path: &str, body: &serde_json::Value) -> serde_json::Value {
        let (code, text) = api_json(
            self.addr,
            self.ca_pem,
            self.admin,
            "POST",
            path,
            &body.to_string(),
        )
        .await;
        assert!((200..300).contains(&code), "POST {path}: {code} {text}");
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("POST {path}: {e}: {text}"))
    }

    /// A ServiceAccount `name` in `kube-system`, bound to `role` (a
    /// ClusterRole) when given; a fresh token of it.
    async fn sa_token(&self, name: &str, role: Option<&str>) -> String {
        self.post(
            &format!("/api/v1/namespaces/{SA_NS}/serviceaccounts"),
            &serde_json::json!({
                "apiVersion": "v1", "kind": "ServiceAccount",
                "metadata": {"name": name},
            }),
        )
        .await;
        if let Some(role) = role {
            self.post(
                "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
                &serde_json::json!({
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "ClusterRoleBinding",
                    "metadata": {"name": format!("kta-{name}")},
                    "roleRef": {
                        "apiGroup": "rbac.authorization.k8s.io",
                        "kind": "ClusterRole", "name": role,
                    },
                    "subjects": [{"kind": "ServiceAccount", "name": name, "namespace": SA_NS}],
                }),
            )
            .await;
        }
        let tr = self
            .post(
                &format!("/api/v1/namespaces/{SA_NS}/serviceaccounts/{name}/token"),
                &serde_json::json!({
                    "apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
                    "spec": {"expirationSeconds": 3600},
                }),
            )
            .await;
        tr["status"]["token"]
            .as_str()
            .unwrap_or_else(|| panic!("no token: {tr}"))
            .to_owned()
    }

    /// Waits until the API server itself decides `verb nodes/<sub>` of
    /// `NODE` for ServiceAccount `name` as `want` (RBAC caches settle
    /// BEFORE the kubelet asks, so no decision is cached early).
    async fn settle(&self, name: &str, sub: &str, want: bool) {
        let user = format!("system:serviceaccount:{SA_NS}:{name}");
        let review = serde_json::json!({
            "apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview",
            "spec": {
                "user": user,
                "groups": ["system:serviceaccounts", format!("system:serviceaccounts:{SA_NS}"),
                           "system:authenticated"],
                "resourceAttributes": {
                    "verb": "get", "version": "v1", "resource": "nodes",
                    "subresource": sub, "name": NODE,
                },
            },
        });
        eventually(&format!("{user} {sub} allowed={want}"), WAIT, || async {
            let out = self
                .post(
                    "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                    &review,
                )
                .await;
            (out["status"]["allowed"].as_bool().unwrap_or(false) == want).then_some(())
        })
        .await;
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_kubelet_endpoint_authenticates_bearer_tokens_through_token_review() {
    let dir = test_dir("kubelet-token-authn");
    let server = Box::pin(SingleNodeServer::start(join_config(
        &dir,
        vec![TOKEN.to_owned()],
    )))
    .await
    .unwrap();
    let ca = dir.join("ca.crt");
    let ca_pem = server.pki().ca_cert_pem().to_owned();
    std::fs::write(&ca, &ca_pem).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(
        &std::fs::read_to_string(server.kubeconfig_path()).unwrap(),
    )
    .unwrap();
    let admin_creds = (kc.client_cert_pem.clone(), kc.client_key_pem.to_string());
    let api = Api {
        addr: server.local_addr(),
        ca_pem: &ca_pem,
        admin: (admin_creds.0.as_str(), admin_creds.1.as_str()),
    };
    let url = server.server_url().to_owned();
    let node_ip: IpAddr = NODE_IP.parse().unwrap();
    let mut cfg = agent_config(&url, &ca, NODE, &dir, "10.244.9.0/24", 0.5);
    cfg.node_ip = NODE_IP.to_owned();
    cfg.kubelet_port = Some(0);
    let agent = Box::pin(start_agent(cfg.clone())).await.unwrap();
    eventually("node-s Ready", WAIT, || node_ready(&admin, NODE)).await;
    eventually("node-s serving CSR", WAIT, || async {
        serving_csrs_of(&admin, NODE).await.into_iter().next()
    })
    .await;
    approve_pending_serving(&admin, NODE, node_ip).await;
    let addr = serving(&agent).await;
    let name = ServerName::IpAddress(node_ip.into());
    let as_bearer = |token: &str, path: &str| {
        format!("{}\r\nAuthorization: Bearer {token}", get_head(addr, path))
    };
    let ask = async |token: &str, path: &str| {
        request(
            addr,
            name.clone(),
            tls_config(&ca_pem, None),
            &as_bearer(token, path),
        )
        .await
        .unwrap()
    };

    api.post(
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &serde_json::json!({
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
            "metadata": {"name": NODE_METRICS_ROLE},
            "rules": [{"apiGroups": [""], "resources": ["nodes/metrics", "nodes/stats"],
                       "verbs": ["get"]}],
        }),
    )
    .await;
    let metrics = api.sa_token("kta-metrics", Some(NODE_METRICS_ROLE)).await;
    let norbac = api.sa_token("kta-norbac", None).await;
    let api_admin = api
        .sa_token("kta-api-admin", Some("system:kubelet-api-admin"))
        .await;
    let delegator = api
        .sa_token("kta-delegator", Some("system:auth-delegator"))
        .await;
    // Minted now, presented only during the outage (never cached).
    let unseen = api.sa_token("kta-unseen", Some(NODE_METRICS_ROLE)).await;
    for sub in ["metrics", "stats"] {
        api.settle("kta-metrics", sub, true).await;
        api.settle("kta-api-admin", sub, true).await;
        api.settle("kta-unseen", sub, true).await;
    }
    api.settle("kta-api-admin", "healthz", true).await;
    api.settle("kta-api-admin", "proxy", true).await;

    // A token granted nodes/metrics + nodes/stats scrapes both.
    for path in ["/metrics/resource", "/stats/summary"] {
        let (code, body) = ask(&metrics, path).await;
        assert_eq!(code, 200, "metrics-server token {path}: {body}");
    }
    // ... and nothing else (healthz falls back to nodes/proxy: denied too).
    for path in ["/healthz", "/configz", "/containerLogs/default/none/c"] {
        let (code, body) = ask(&metrics, path).await;
        assert_eq!(code, 403, "metrics-server token {path}: {body}");
    }

    // Authenticated without RBAC on nodes: 403.
    for path in ["/metrics/resource", "/stats/summary"] {
        let (code, body) = ask(&norbac, path).await;
        assert_eq!(code, 403, "token without RBAC {path}: {body}");
    }

    // An invalid token, an empty or non-bearer credential: 401.
    let (code, body) = ask("not-a-token", "/metrics/resource").await;
    assert_eq!(code, 401, "invalid token: {body}");
    // One payload character changed (every bit of it is data): the
    // signature no longer matches.
    let forged = {
        let mut b = metrics.clone().into_bytes();
        let at = metrics.find('.').unwrap() + 10;
        b[at] = if b[at] == b'A' { b'B' } else { b'A' };
        String::from_utf8(b).unwrap()
    };
    let (code, body) = ask(&forged, "/metrics/resource").await;
    assert_eq!(code, 401, "tampered token: {body}");
    let basic = format!(
        "{}\r\nAuthorization: Basic dTpw",
        get_head(addr, "/metrics/resource")
    );
    let (code, body) = request(addr, name.clone(), tls_config(&ca_pem, None), &basic)
        .await
        .unwrap();
    assert_eq!(code, 401, "basic credentials: {body}");

    // system:kubelet-api-admin (the API server's own kubelet-client role):
    // every subresource, including healthz and proxy routes (a missing Pod
    // is answered by the handler, past authorization).
    for path in [
        "/metrics/resource",
        "/stats/summary",
        "/healthz",
        "/configz",
    ] {
        let (code, body) = ask(&api_admin, path).await;
        assert_eq!(code, 200, "kubelet-api-admin token {path}: {body}");
    }
    let (code, body) = ask(&api_admin, "/containerLogs/default/none/c").await;
    assert!(
        code != 401 && code != 403,
        "kubelet-api-admin reaches the logs handler: {body}"
    );

    // system:auth-delegator grants reviewing tokens and access, not nodes/*:
    // the kubelet refuses it (as upstream).
    for path in ["/metrics/resource", "/stats/summary", "/healthz"] {
        let (code, body) = ask(&delegator, path).await;
        assert_eq!(code, 403, "auth-delegator token {path}: {body}");
    }

    // Client certificates still authenticate (and are authorized) as before.
    let nobody = server
        .pki()
        .issue_client_cert("kta-nobody", Vec::new())
        .unwrap();
    let as_nobody = || tls_config(&ca_pem, Some((&nobody.cert_pem, &nobody.key_pem)));

    // API server outage: a token the kubelet never reviewed is refused (the
    // review fails: closed), and so is a client certificate whose access was
    // never reviewed. Results cached before the outage keep serving for
    // their TTL (upstream cache semantics: token 2m, allowed SAR 5m).
    server.shutdown().await.unwrap();
    let (code, body) = ask(&unseen, "/metrics/resource").await;
    assert_eq!(code, 401, "unreviewed token during an outage: {body}");
    let (code, body) = request(
        addr,
        name.clone(),
        as_nobody(),
        &get_head(addr, "/metrics/resource"),
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "unreviewed client certificate during an outage: {body}"
    );
    let (code, body) = ask(&metrics, "/metrics/resource").await;
    assert_eq!(code, 200, "cached review during an outage: {body}");
    drop(agent);
}
