//! F-029 (policy 21): impersonation denials at the trust boundary, through the
//! shipped server over real HTTPS with ServiceAccount bearer tokens.
//!
//! * `imp/noimp` has no impersonation grant: impersonating any user is `403`.
//! * `imp/imper` may only `impersonate` the user `erin` (core `users`,
//!   `resourceNames: [erin]`): adding a group, a UID or an extra it was not
//!   granted is `403`, and while impersonating `erin` it has exactly `erin`'s
//!   RBAC (`view` in `imp`), never its own or a union with the caller's.

use super::*;

const NS: &str = "imp";

async fn admin_post(
    addr: SocketAddr,
    ca: &str,
    admin: Option<(&str, &str)>,
    path: &str,
    body: &str,
) {
    let (code, resp) = raw_https_post_json(addr, path, ca, admin, body).await;
    assert_eq!(code, 201, "POST {path}: {resp}");
}

async fn sa_bearer(addr: SocketAddr, ca: &str, admin: Option<(&str, &str)>, sa: &str) -> String {
    admin_post(
        addr,
        ca,
        admin,
        &format!("/api/v1/namespaces/{NS}/serviceaccounts"),
        &format!(r#"{{"apiVersion":"v1","kind":"ServiceAccount","metadata":{{"name":"{sa}"}}}}"#),
    )
    .await;
    let (code, body) = raw_https_post_json(
        addr,
        &format!("/api/v1/namespaces/{NS}/serviceaccounts/{sa}/token"),
        ca,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    format!("Bearer {}", tr["status"]["token"].as_str().unwrap())
}

async fn get_as(addr: SocketAddr, ca: &str, path: &str, headers: &[(&str, &str)]) -> (u16, String) {
    raw_https_request(addr, "GET", path, ca, None, headers)
        .await
        .unwrap()
}

/// An impersonation denial names the CALLER (never the requested identity) and
/// an `impersonate` verb. With KEP-5284 constrained impersonation (beta,
/// default-on in v1.37) the reported verb is the first mode's
/// `impersonate-on:<mode>:<verb>`, so only the stable parts are asserted.
const NOIMP_DENIED: &str = "User \"system:serviceaccount:imp:noimp\" cannot impersonate";
const IMPER_DENIED: &str = "User \"system:serviceaccount:imp:imper\" cannot impersonate";

fn assert_forbidden(code: u16, body: &str, what: &str, needle: &str) {
    assert_eq!(code, 403, "{what}: {body}");
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["reason"], "Forbidden", "{what}: {v}");
    let msg = v["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains(needle),
        "{what}: expected {needle:?} in {msg:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn impersonation_without_grants_is_forbidden_and_never_escalates() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable_cfg(dir.path(), "imp-neg-node"))
        .await
        .unwrap();
    let addr = h.local_addr();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let ca = kc.ca_cert_pem.as_str();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    admin_post(
        addr,
        ca,
        admin,
        "/api/v1/namespaces",
        &format!(r#"{{"apiVersion":"v1","kind":"Namespace","metadata":{{"name":"{NS}"}}}}"#),
    )
    .await;
    // imper may impersonate the user erin and nothing else.
    admin_post(
        addr,
        ca,
        admin,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"imp-erin-only"},"rules":[{"apiGroups":[""],"resources":["users"],"verbs":["impersonate"],"resourceNames":["erin"]}]}"#,
    )
    .await;
    admin_post(
        addr,
        ca,
        admin,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &format!(
            r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{{"name":"imp-erin-only"}},"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"imp-erin-only"}},"subjects":[{{"kind":"ServiceAccount","name":"imper","namespace":"{NS}"}}]}}"#
        ),
    )
    .await;
    // erin can view the namespace (no Secrets in `view`); nothing cluster-wide.
    admin_post(
        addr,
        ca,
        admin,
        &format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{NS}/rolebindings"),
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"erin-view"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"},"subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"erin"}]}"#,
    )
    .await;
    let noimp = sa_bearer(addr, ca, admin, "noimp").await;
    let imper = sa_bearer(addr, ca, admin, "imper").await;
    let pods = format!("/api/v1/namespaces/{NS}/pods");
    let secrets = format!("/api/v1/namespaces/{NS}/secrets");

    // 1. No grant: impersonating any user (an admin, or erin) is forbidden.
    for user in ["system:admin", "erin"] {
        let (code, body) = get_as(
            addr,
            ca,
            &pods,
            &[("Authorization", &noimp), ("Impersonate-User", user)],
        )
        .await;
        assert_forbidden(code, &body, &format!("noimp as {user}"), NOIMP_DENIED);
    }

    // Positive control: imper may act as erin within erin's RBAC.
    let as_erin = [
        ("Authorization", imper.as_str()),
        ("Impersonate-User", "erin"),
    ];
    let (code, body) = get_as(addr, ca, &pods, &as_erin).await;
    assert_eq!(code, 200, "imper as erin lists pods: {body}");

    // 2. A user grant does not cover other users, groups, UIDs or extras.
    let (code, body) = get_as(
        addr,
        ca,
        &pods,
        &[("Authorization", &imper), ("Impersonate-User", "frank")],
    )
    .await;
    assert_forbidden(code, &body, "imper as frank", IMPER_DENIED);
    for group in ["system:masters", "admins"] {
        let (code, body) = get_as(
            addr,
            ca,
            &pods,
            &[
                ("Authorization", &imper),
                ("Impersonate-User", "erin"),
                ("Impersonate-Group", group),
            ],
        )
        .await;
        assert_forbidden(
            code,
            &body,
            &format!("imper as erin + group {group}"),
            IMPER_DENIED,
        );
    }
    // Hundreds of groups, one header each, reach the authorizer too (v1.38
    // accepts 16384 header values; hyper's default answers 431 above 100).
    let groups: Vec<String> = (0..600).map(|i| format!("group-{i}")).collect();
    let mut many = vec![
        ("Authorization", imper.as_str()),
        ("Impersonate-User", "erin"),
    ];
    many.extend(groups.iter().map(|g| ("Impersonate-Group", g.as_str())));
    let (code, body) = get_as(addr, ca, &pods, &many).await;
    assert_forbidden(code, &body, "imper as erin + 600 groups", IMPER_DENIED);
    let (code, body) = get_as(
        addr,
        ca,
        &pods,
        &[
            ("Authorization", &imper),
            ("Impersonate-User", "erin"),
            ("Impersonate-Uid", "0b9f5bd2-erin"),
        ],
    )
    .await;
    assert_forbidden(code, &body, "imper as erin + uid", IMPER_DENIED);
    let (code, body) = get_as(
        addr,
        ca,
        &pods,
        &[
            ("Authorization", &imper),
            ("Impersonate-User", "erin"),
            ("Impersonate-Extra-scopes", "cluster-admin"),
        ],
    )
    .await;
    assert_forbidden(code, &body, "imper as erin + extra", IMPER_DENIED);
    // The same caller without the grant: noimp adding a group / uid / extra.
    let (code, body) = get_as(
        addr,
        ca,
        &pods,
        &[
            ("Authorization", &noimp),
            ("Impersonate-User", "erin"),
            ("Impersonate-Group", "system:masters"),
            ("Impersonate-Uid", "u"),
            ("Impersonate-Extra-scopes", "x"),
        ],
    )
    .await;
    assert_forbidden(code, &body, "noimp as erin + everything", NOIMP_DENIED);

    // 3. Impersonating erin never escalates beyond erin's RBAC.
    for (what, path) in [
        ("secrets in imp", secrets.as_str()),
        ("pods in kube-system", "/api/v1/namespaces/kube-system/pods"),
        ("nodes", "/api/v1/nodes"),
        (
            "clusterroles",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        ),
    ] {
        let (code, body) = get_as(addr, ca, path, &as_erin).await;
        assert_forbidden(
            code,
            &body,
            &format!("erin: {what}"),
            "User \"erin\" cannot",
        );
    }
    let (code, body) = raw_https_request_body(
        addr,
        "POST",
        &format!("/api/v1/namespaces/{NS}/configmaps"),
        ca,
        None,
        &[
            ("Authorization", imper.as_str()),
            ("Impersonate-User", "erin"),
            ("Content-Type", "application/json"),
        ],
        Bytes::from_static(br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}"#),
    )
    .await
    .unwrap();
    assert_forbidden(
        code,
        &body,
        "erin: create configmap",
        "User \"erin\" cannot create",
    );
    // The impersonation grant is not a grant of its own: imper as itself has none.
    let (code, body) = get_as(addr, ca, &pods, &[("Authorization", &imper)]).await;
    assert_forbidden(code, &body, "imper as itself", "cannot list");

    h.shutdown().await.unwrap();
}
