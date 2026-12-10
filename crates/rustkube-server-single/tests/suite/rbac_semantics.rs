//! RBAC semantics (rb3/rb4) and HEAD body suppression following the authz
//! verb classifier through the shipped server.

use super::*;

/// Env var marking the child process [`isolated_parent`] spawns.
const ISOLATED_CHILD_ENV: &str = "RK_RBAC_SEM_ISOLATED_CHILD";

/// F-195: re-runs test `name` in a fresh process of this test binary and
/// returns `true` in the parent once it passed (the caller then returns);
/// returns `false` in that child, which runs the body. The `/metrics` reset
/// checks need the process-global `rk_metrics::global()` registry to
/// themselves: under a one-process `cargo test` of the whole suite the other
/// in-process servers fill `apiserver_request_total` to its 512-series cap and
/// the probe's new series is dropped (`series=512`, `dropped=630` in GHA
/// 48468842244), so its count reads 0.
fn isolated_parent(name: &str) -> bool {
    if std::env::var_os(ISOLATED_CHILD_ENV).is_some() {
        return false;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(ISOLATED_CHILD_ENV, "1")
        .output()
        .unwrap();
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "isolated run of {name} failed ({:?}):\n{stdout}\n{stderr}",
        out.status
    );
    true
}

/// RB3 + RB4 shipped-server regression: verifies invalid `roleRef` returns 422
/// Invalid, non-admin binding a missing Role returns 404 NotFound, and KEP-5284
/// ConstrainedImpersonation (`impersonate:user-info` + `impersonate-on:user-info:list`)
/// works over real HTTPS with ServiceAccount bearer tokens and records the
/// audit `impersonationConstraint`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn rb3_and_rb4_shipped_server_rbac_semantics() {
    // VERIFY-ONLY (never lands): fill this process's request_total table to its
    // cap, and optionally skip the isolation, to prove the isolation matters.
    if std::env::var_os("RK_F195_PREFILL").is_some()
        && std::env::var_os(ISOLATED_CHILD_ENV).is_none()
    {
        let t = &rk_metrics::global().apiserver().request_total;
        for i in 0..600 {
            let r = format!("f195-fill-{i}");
            let _ = t.get_or_register(
                ["GET", "", "", "v1", &r, "", "resource", "apiserver", "200"],
                rk_metrics::Counter::new,
            );
        }
    }
    if std::env::var_os("RK_F195_NO_ISOLATE").is_none()
        && isolated_parent("rbac_semantics::rb3_and_rb4_shipped_server_rbac_semantics")
    {
        return;
    }
    let dir = TempDir::new().unwrap();
    let audit_log_path = dir.path().join("audit.jsonl");
    let mut cfg = durable_cfg(dir.path(), "rbac-sem-node");
    cfg.audit_log_path = Some(audit_log_path.clone());
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let addr = h.local_addr();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Discovery check on shipped server.
    let (code, body) = raw_https_get(
        addr,
        "/apis/rbac.authorization.k8s.io/v1",
        &kc.ca_cert_pem,
        admin,
    )
    .await;
    assert_eq!(code, 200, "{body}");

    // RB3: invalid roleRef for system:masters returns 422 Invalid with causes.
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"bad-kind"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Foo","name":"view"},"subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"u"}]}"#,
    )
    .await;
    assert_eq!(code, 422, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["reason"], "Invalid", "{v}");
    assert_eq!(v["details"]["causes"][0]["field"], "roleRef.kind", "{v}");

    // RB4: set up namespace cimp, SA proxy with constrained grants, carol with view.
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"cimp"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"proxy"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"cimp-user-info"},"rules":[{"apiGroups":["authentication.k8s.io"],"resources":["users"],"verbs":["impersonate:user-info"],"resourceNames":["carol"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"cimp-user-info"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cimp-user-info"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/roles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"cimp-on-list-pods"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["impersonate-on:user-info:list"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/rolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"cimp-on-list-pods"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"cimp-on-list-pods"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/rolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"carol-view"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"},"subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"carol"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");

    // Mint a pod-bound bearer token for SA cimp/proxy (verifies P2-2 caller UID
    // and bound-object extras in HTTPS audit records).
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"proxy-pod"},"spec":{"serviceAccountName":"proxy","containers":[{"name":"c","image":"busybox"}]}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let bound_pod: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bound_pod_uid = bound_pod["metadata"]["uid"].as_str().unwrap().to_owned();
    let (code, body) = raw_https_get(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/proxy",
        &kc.ca_cert_pem,
        admin,
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let sa_obj: serde_json::Value = serde_json::from_str(&body).unwrap();
    let sa_uid = sa_obj["metadata"]["uid"].as_str().unwrap().to_owned();

    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/proxy/token",
        &kc.ca_cert_pem,
        admin,
        &format!(
            r#"{{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{{"expirationSeconds":600,"boundObjectRef":{{"apiVersion":"v1","kind":"Pod","name":"proxy-pod","uid":"{bound_pod_uid}"}}}}}}"#
        ),
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let tr: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = format!("Bearer {}", tr["status"]["token"].as_str().unwrap());

    // CI1: SA proxy lists pods in cimp as carol -> 200 PodList + P2-1/P2-2 upstream
    // audit attribution (`user` = authenticated caller SA proxy WITH UID & bound
    // pod extras, `impersonatedUser` = carol, `authenticationMetadata.impersonationConstraint`).
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{body}");
    let snap = h.audit().snapshot();
    assert!(
        snap.iter().any(|r| {
            let line = r.to_json_line();
            let ev: serde_json::Value = serde_json::from_str(&line).unwrap();
            r.username == "system:serviceaccount:cimp:proxy"
                && r.uid == sa_uid
                && r.extra
                    .get("authentication.kubernetes.io/pod-name")
                    .map(Vec::as_slice)
                    == Some(&["proxy-pod".to_owned()][..])
                && r.extra
                    .get("authentication.kubernetes.io/pod-uid")
                    .map(Vec::as_slice)
                    == Some(&[bound_pod_uid.clone()][..])
                && r.impersonated_user.as_ref().map(|u| u.username.as_str()) == Some("carol")
                && r.verb == "list"
                && r.resource == "pods"
                && r.namespace == "cimp"
                && r.impersonation_constraint == "impersonate:user-info"
                && ev["user"]["username"] == "system:serviceaccount:cimp:proxy"
                && ev["user"]["uid"] == sa_uid
                && ev["user"]["extra"]["authentication.kubernetes.io/pod-name"]
                    == serde_json::json!(["proxy-pod"])
                && ev["user"]["extra"]["authentication.kubernetes.io/pod-uid"]
                    == serde_json::json!([bound_pod_uid])
                && ev["impersonatedUser"]["username"] == "carol"
                && ev["authenticationMetadata"]["impersonationConstraint"]
                    == "impersonate:user-info"
        }),
        "expected HTTPS audit record with caller UID, bound-object extras, impersonatedUser=carol, impersonationConstraint=impersonate:user-info"
    );

    // P2-1/P2-2 loopback audit: ordinary audited loopback read with impersonation
    // records caller UID + extras in `user`, effective identity in `impersonatedUser`,
    // and `impersonationConstraint = "impersonate:user-info"`.
    let mut lb_caller = Identity::new("system:serviceaccount:cimp:proxy")
        .with_uid(sa_uid.clone())
        .with_group("system:serviceaccounts")
        .with_group("system:serviceaccounts:cimp")
        .with_group("system:authenticated");
    lb_caller.extra.insert(
        "authentication.kubernetes.io/pod-name".to_owned(),
        vec!["proxy-pod".to_owned()],
    );
    lb_caller.extra.insert(
        "authentication.kubernetes.io/pod-uid".to_owned(),
        vec![bound_pod_uid.clone()],
    );
    let lb_ctx = RequestContext::new(lb_caller).with_impersonate(Identity::new("carol"));
    // The in-process kubelet and controllers are audited concurrently, so the
    // newest record is not necessarily ours: select this request by its shape
    // (verb/resource/namespace, recorded after `seq_before`) and assert the
    // identity fields on it.
    let seq_before = h.audit().snapshot().last().map_or(0, |r| r.seq);
    let _pods = h
        .loopback()
        .list(
            &lb_ctx,
            &rk_client_api::CollectionRef {
                gvr: rk_client_api::GroupVersionResource::new("", "v1", "pods"),
                namespace: rk_client_api::NamespaceScope::Namespaced("cimp".into()),
            },
            &rk_client_api::ListOptions::default(),
        )
        .await
        .unwrap();
    let lb_snap = h.audit().snapshot();
    let ours: Vec<_> = lb_snap
        .iter()
        .filter(|r| {
            r.seq > seq_before && r.verb == "list" && r.resource == "pods" && r.namespace == "cimp"
        })
        .collect();
    assert_eq!(
        ours.len(),
        1,
        "one audited loopback list of cimp/pods: {ours:#?}"
    );
    let lb_last = *ours.first().expect("loopback audit event");
    let lb_ev: serde_json::Value = serde_json::from_str(&lb_last.to_json_line()).unwrap();
    assert_eq!(lb_last.username, "system:serviceaccount:cimp:proxy");
    assert_eq!(lb_last.uid, sa_uid);
    assert_eq!(
        lb_last
            .extra
            .get("authentication.kubernetes.io/pod-name")
            .map(Vec::as_slice),
        Some(&["proxy-pod".to_owned()][..])
    );
    assert_eq!(lb_ev["user"]["uid"], sa_uid);
    assert_eq!(
        lb_ev["user"]["extra"]["authentication.kubernetes.io/pod-name"],
        serde_json::json!(["proxy-pod"])
    );
    assert_eq!(
        lb_last
            .impersonated_user
            .as_ref()
            .map(|u| u.username.as_str()),
        Some("carol")
    );
    assert_eq!(lb_last.impersonation_constraint, "impersonate:user-info");

    // P1-4: repeated Impersonate-User headers over real HTTPS use the first value.
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        None,
        &[
            ("Authorization", &bearer),
            ("Impersonate-User", "carol"),
            ("Impersonate-User", "carol"),
        ],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "repeated Impersonate-User must succeed: {body}");

    // P0-1 + P1-1: grant proxy `impersonate-on:user-info:get` on pods & namespaces
    // in `cimp` (NO `watch`!), verify named GET with `?watch=true` returns 200 Pod
    // and `GET /api/v1/namespaces/cimp` succeeds via namespace-scoped grant.
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/roles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"cimp-on-get"},"rules":[{"apiGroups":[""],"resources":["pods","namespaces"],"verbs":["impersonate-on:user-info:get"]},{"apiGroups":[""],"resources":["namespaces"],"verbs":["get"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/namespaces/cimp/rolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"cimp-on-get"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"cimp-on-get"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"},{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"carol"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p1"},"spec":{"containers":[{"name":"c","image":"busybox"}]}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    // P0-1: named GET with `?watch=true` stays `get` -> 200 Pod (not 403 watch!).
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods/p1?watch=true",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "named GET ?watch=true must stay get: {body}");
    let pv: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pv["kind"], "Pod", "{body}");
    // P1-1: namespace-scoped grant in `cimp` authorizes `GET /api/v1/namespaces/cimp`.
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "namespace-scoped grant must read Namespace: {body}"
    );
    let nv: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(nv["kind"], "Namespace", "{body}");

    // P1-5: reserved client-certificate provenance extra is rejected with 403
    // Forbidden (`userextras.authentication.k8s.io`), even for system:masters.
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods",
        &kc.ca_cert_pem,
        admin,
        &[
            ("Impersonate-User", "carol"),
            (
                "Impersonate-Extra-authentication.rustkube.io%2Fclient-cert-sha256",
                "deadbeef",
            ),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "reserved cert-provenance extra must be 403: {body}"
    );
    assert!(
        body.contains("userextras.authentication.k8s.io"),
        "must use upstream userextras Forbidden Status shape: {body}"
    );

    // CI2: configmaps denied with impersonate-on:user-info:list.
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/configmaps",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("cannot impersonate-on:user-info:list resource \\\"configmaps\\\""),
        "{body}"
    );

    // CI3: dave denied with impersonate:user-info on authentication.k8s.io/users.
    // R6 P1 rule 3 (`audit/request.go:49`, `auth_test.go:1324`): the audit file
    // must record the REQUESTED target (`verb=list`, core `v1` `pods`,
    // `namespace=cimp`, both selectors) and place the impersonation failure in
    // `responseStatus.message` (never `verb=impersonate:user-info` / `users/dave`).
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/pods?labelSelector=app%3Dweb&fieldSelector=status.phase%3DRunning",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "dave")],
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("users.authentication.k8s.io \\\"dave\\\" is forbidden")
            && body.contains("cannot impersonate:user-info resource \\\"users\\\""),
        "{body}"
    );
    let audit_text = std::fs::read_to_string(&audit_log_path).unwrap();
    let audit_events: Vec<serde_json::Value> = audit_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        audit_events.iter().any(|ev| {
            let msg = ev["responseStatus"]["message"].as_str().unwrap_or("");
            ev["user"]["username"] == "system:serviceaccount:cimp:proxy"
                && ev.get("impersonatedUser").is_none()
                && ev["verb"] == "list"
                && ev["resourceRequest"] == true
                && ev["apiGroup"] == ""
                && ev["apiVersion"] == "v1"
                && ev["resource"] == "pods"
                && ev["namespace"] == "cimp"
                && ev["name"] == ""
                && ev["labelSelector"] == "app=web"
                && ev["fieldSelector"] == "status.phase=Running"
                && ev["decision"] == "deny"
                && ev["statusCode"] == 403
                && ev["responseStatus"]["code"] == 403
                && msg.contains("users.authentication.k8s.io \"dave\" is forbidden")
                && msg.contains("cannot impersonate:user-info resource \"users\"")
        }),
        "expected denied-impersonation audit event in {} with requested list/pods/cimp/selectors and impersonation failure in responseStatus.message; events={audit_events:?}",
        audit_log_path.display()
    );
    assert!(
        !audit_events
            .iter()
            .any(|ev| ev["verb"] == "impersonate:user-info" && ev["name"] == "dave"),
        "denied-impersonation audit event must NOT record internal impersonate:user-info/users/dave check as the event target"
    );

    // R4 P0-1 over shipped HTTPS: OPTIONS /api/v1/pods uses empty resource verb
    // and PROPFIND /version uses `propfind`.
    let (code, body) = raw_https_request(
        addr,
        "OPTIONS",
        "/api/v1/pods",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("cannot impersonate-on:user-info: resource \\\"pods\\\""),
        "OPTIONS /api/v1/pods must report empty resource verb: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "PROPFIND",
        "/version",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(code, 403, "{body}");
    assert!(
        body.contains("cannot impersonate-on:user-info:propfind path \\\"/version\\\""),
        "PROPFIND /version must report propfind verb: {body}"
    );

    // R4 P0-2 over shipped HTTPS: grant resource-only `get` on configmaps
    // (impersonate-on:user-info:get for proxy, get for carol) and verify dot
    // name reaches 400 Name parameter invalid and dot namespace reaches 500 invalid key.
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r4-cm-dot"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["impersonate-on:user-info:get","get"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r4-cm-dot"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r4-cm-dot"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"},{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"carol"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let (code, body) = loop {
        let res = raw_https_request(
            addr,
            "GET",
            "/api/v1/namespaces/cimp/configmaps/%2e%2e",
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &bearer), ("Impersonate-User", "carol")],
        )
        .await
        .unwrap();
        if res.0 != 403 || Instant::now() >= deadline {
            break res;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(
        code, 400,
        "dot name must reach 400 Name parameter invalid: {body}"
    );
    assert!(body.contains("Name parameter invalid"), "{body}");
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/%2e%2e/configmaps/c",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &bearer), ("Impersonate-User", "carol")],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 500,
        "dot namespace must reach 500 invalid key: {body}"
    );
    let dot_ns_status: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(dot_ns_status["code"], 500, "{dot_ns_status}");
    assert_eq!(dot_ns_status["status"], "Failure", "{dot_ns_status}");
    assert_eq!(
        dot_ns_status["message"], "invalid key: \"/configmaps/../c\"",
        "P1 rule 5: dot namespace 500 message must match upstream without /registry prefix: {dot_ns_status}"
    );
    assert!(
        dot_ns_status.get("reason").is_none() || dot_ns_status["reason"] == "",
        "{dot_ns_status}"
    );
    assert!(dot_ns_status.get("details").is_none(), "{dot_ns_status}");

    // R4 P0-3 over shipped HTTPS: grant legacy impersonate on users/carol +
    // userextras/foo\u{FFFD}; `foo%ff` must be denied (403) while valid UTF-8
    // `foo%ef%bf%bd` succeeds (200).
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        "{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"ClusterRole\",\"metadata\":{\"name\":\"r4-imp-fffd\"},\"rules\":[{\"apiGroups\":[\"\"],\"resources\":[\"users\"],\"verbs\":[\"impersonate\"],\"resourceNames\":[\"carol\"]},{\"apiGroups\":[\"authentication.k8s.io\"],\"resources\":[\"userextras/foo\u{FFFD}\"],\"verbs\":[\"impersonate\"]},{\"nonResourceURLs\":[\"/version\"],\"verbs\":[\"get\"]}]}",
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r4-imp-fffd"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r4-imp-fffd"},"subjects":[{"kind":"ServiceAccount","name":"proxy","namespace":"cimp"},{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"carol"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let (code, body) = loop {
        let res = raw_https_request(
            addr,
            "GET",
            "/version",
            &kc.ca_cert_pem,
            None,
            &[
                ("Authorization", &bearer),
                ("Impersonate-User", "carol"),
                ("Impersonate-Extra-foo%ef%bf%bd", "bar"),
            ],
        )
        .await
        .unwrap();
        if res.0 == 200 || Instant::now() >= deadline {
            break res;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(
        code, 200,
        "UTF-8 U+FFFD extra key foo%ef%bf%bd must match grant: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/version",
        &kc.ca_cert_pem,
        None,
        &[
            ("Authorization", &bearer),
            ("Impersonate-User", "carol"),
            ("Impersonate-Extra-foo%ff", "bar"),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "non-UTF-8 extra key foo%ff must not match U+FFFD grant: {body}"
    );

    // P2-MISC inherited P0 (ready + degraded startup/readyz non-resource verb):
    // `HEAD /readyz/ping` must authorize verb `head` (not `get`), both in the
    // main pipeline and in `https.rs`'s `handle_readyz_not_ready` early-return
    // path; the inverse (`get`-only grant) must deny `HEAD /readyz/ping` with
    // `cannot head path "/readyz/ping"`.
    for (sa, verb) in [("readyz-head", "head"), ("readyz-get", "get")] {
        let (code, body) = raw_https_post_json(
            addr,
            "/api/v1/namespaces/cimp/serviceaccounts",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"v1","kind":"ServiceAccount","metadata":{{"name":"{sa}"}}}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let (code, body) = raw_https_post_json(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{{"name":"r4-{sa}"}},"rules":[{{"nonResourceURLs":["/readyz/ping"],"verbs":["{verb}"]}}]}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let (code, body) = raw_https_post_json(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{{"name":"r4-{sa}"}},"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r4-{sa}"}},"subjects":[{{"kind":"ServiceAccount","name":"{sa}","namespace":"cimp"}}]}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
    }
    let mut readyz_bearers = Vec::new();
    for sa in ["readyz-head", "readyz-get"] {
        let (code, body) = raw_https_post_json(
            addr,
            &format!("/api/v1/namespaces/cimp/serviceaccounts/{sa}/token"),
            &kc.ca_cert_pem,
            admin,
            r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        readyz_bearers.push(format!("Bearer {}", v["status"]["token"].as_str().unwrap()));
    }
    let head_bearer = readyz_bearers.remove(0);
    let get_bearer = readyz_bearers.remove(0);

    // Main pipeline (ready): head-only allows HEAD (200), denies GET (403);
    // get-only allows GET (200), denies HEAD (403).
    let (code, body) = raw_https_request(
        addr,
        "HEAD",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "ready HEAD /readyz/ping with head grant: {body}");
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "ready GET /readyz/ping with head-only grant: {body}"
    );
    assert!(body.contains("cannot get path"), "{body}");
    let (code, body) = raw_https_request(
        addr,
        "HEAD",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "ready HEAD /readyz/ping with get-only grant: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "ready GET /readyz/ping with get grant: {body}");

    // Degraded readiness (`handle_readyz_not_ready` early-return path in https.rs):
    // head-only authorizes HEAD (reaches 503 not-ready, NOT 403!) and denies GET (403);
    // get-only authorizes GET (503) and denies HEAD (403) and PROPFIND (403 propfind).
    h.rbac_syncer_healthy()
        .store(false, std::sync::atomic::Ordering::Release);
    let (code, body) = raw_https_request(
        addr,
        "HEAD",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 503,
        "degraded HEAD /readyz/ping with head-only grant must pass authz (503, not 403): {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "degraded GET /readyz/ping with head-only grant must be 403: {body}"
    );
    assert!(
        body.contains("cannot get path \\\"/readyz/ping\\\""),
        "{body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "HEAD",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "degraded HEAD /readyz/ping with get-only grant must be 403: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 503,
        "degraded GET /readyz/ping with get-only grant must pass authz (503): {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "PROPFIND",
        "/readyz/ping",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "degraded PROPFIND /readyz/ping with get-only grant must be 403: {body}"
    );
    assert!(
        body.contains("cannot propfind path \\\"/readyz/ping\\\""),
        "{body}"
    );
    h.rbac_syncer_healthy()
        .store(true, std::sync::atomic::Ordering::Release);

    // R5 P1 rule 4 (`https.rs` `/metrics` authz-before-method, upstream
    // `filters/authorization.go:70` + `component-base/metrics/http.go:85`):
    // `PROPFIND /metrics` authorizes verb `propfind` FIRST (403 for denied
    // callers, 200 Prometheus scrape for callers granted `propfind` on `/metrics`).
    let (code, body) = raw_https_request(
        addr,
        "PROPFIND",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &head_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "unauthorized PROPFIND /metrics must return 403 before method dispatch: {body}"
    );
    assert!(
        body.contains("cannot propfind path \\\"/metrics\\\""),
        "{body}"
    );
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"metrics-propfind"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r5-metrics-propfind"},"rules":[{"nonResourceURLs":["/metrics"],"verbs":["propfind"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r5-metrics-propfind"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r5-metrics-propfind"},"subjects":[{"kind":"ServiceAccount","name":"metrics-propfind","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/metrics-propfind/token",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let mp_tok: serde_json::Value = serde_json::from_str(&body).unwrap();
    let mp_bearer = format!("Bearer {}", mp_tok["status"]["token"].as_str().unwrap());
    let (code, body) = raw_https_request(
        addr,
        "PROPFIND",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &mp_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "authorized PROPFIND /metrics must return 200 Prometheus scrape: {body}"
    );
    assert!(
        body.contains("# HELP"),
        "expected Prometheus scrape: {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &mp_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "GET /metrics with propfind-only grant must return 403: {body}"
    );
    assert!(body.contains("cannot get path \\\"/metrics\\\""), "{body}");

    // R6 P1 rules 2/3 (`https.rs` `DELETE /metrics`, upstream `server/config.go:1138`
    // + `component-base/metrics/http.go:79`): a principal with ONLY `delete` on
    // `/metrics` must get `200` with exact body `"metrics reset\n"` (NEVER the
    // Prometheus scrape), `GET /metrics` must be `403`, and callers without
    // `delete` must get `403` (`cannot delete path "/metrics"`).
    let (code, body) = raw_https_request(
        addr,
        "DELETE",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &mp_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "DELETE /metrics without delete grant must return 403: {body}"
    );
    assert!(
        body.contains("cannot delete path \\\"/metrics\\\""),
        "{body}"
    );
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"metrics-delete"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r6-metrics-delete"},"rules":[{"nonResourceURLs":["/metrics"],"verbs":["delete"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r6-metrics-delete"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r6-metrics-delete"},"subjects":[{"kind":"ServiceAccount","name":"metrics-delete","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/metrics-delete/token",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let md_tok: serde_json::Value = serde_json::from_str(&body).unwrap();
    let md_bearer = format!("Bearer {}", md_tok["status"]["token"].as_str().unwrap());
    let (code, body) = raw_https_request(
        addr,
        "DELETE",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &md_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "authorized DELETE /metrics must return 200: {body}"
    );
    assert_eq!(
        body, "metrics reset\n",
        "DELETE /metrics with delete-only grant must return upstream reset body without scrape samples"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &md_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "GET /metrics with delete-only grant must return 403: {body}"
    );
    assert!(body.contains("cannot get path \\\"/metrics\\\""), "{body}");

    // R7 P1 rule 3 (`rk-metrics` `MetricsRegistry::reset` on `DELETE /metrics`,
    // upstream `component-base/metrics/http.go:81` + `auth_test.go:1456`):
    // GET -> DELETE -> GET must show counters actually reset to post-reset values,
    // and R7 P1 rule 2: case variants (`delete`, `Delete`) must dispatch on the
    // normalized `delete` verb and NEVER return the scrape to a `delete`-only SA.
    let counter_val = |scrape: &str, needle: &str| -> u64 {
        scrape
            .lines()
            .find(|l| l.starts_with("apiserver_request_total{") && l.contains(needle))
            .and_then(|l| l.rsplit_once(' '))
            .and_then(|(_, v)| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let pt_needle = "verb=\"GET\",dry_run=\"\",group=\"\",version=\"v1\",resource=\"podtemplates\",subresource=\"\",scope=\"resource\",component=\"apiserver\",code=\"404\"";
    for _ in 0..2 {
        let (code, _) = raw_https_request(
            addr,
            "GET",
            "/api/v1/namespaces/cimp/podtemplates/r7-reset-probe-missing",
            &kc.ca_cert_pem,
            admin,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(code, 404);
    }
    let (code, before_scrape) =
        raw_https_request(addr, "GET", "/metrics", &kc.ca_cert_pem, admin, &[])
            .await
            .unwrap();
    assert_eq!(code, 200);
    let before_count = counter_val(&before_scrape, pt_needle);
    // `podtemplates`: no in-process component reads one (the kubelet GETs each
    // pod's `kube-root-ca.crt` ConfigMap, a 404 until the publisher creates it,
    // which shares a `configmaps` needle's labels), so the counts are exact and
    // also prove each request is counted once.
    assert_eq!(
        before_count, 2,
        "expected exactly 2 podtemplates 404 counts before DELETE /metrics"
    );
    let (code, body) = raw_https_request(
        addr,
        "DELETE",
        "/metrics",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &md_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "{body}");
    assert_eq!(body, "metrics reset\n");
    let (code, after_scrape) =
        raw_https_request(addr, "GET", "/metrics", &kc.ca_cert_pem, admin, &[])
            .await
            .unwrap();
    assert_eq!(code, 200);
    let after_count = counter_val(&after_scrape, pt_needle);
    assert_eq!(
        after_count, 0,
        "DELETE /metrics must reset apiserver_request_total counter to 0 (was {before_count}, now {after_count})"
    );
    // One fresh request after reset increments the counter to 1 (not before_count + 1).
    let (code, _) = raw_https_request(
        addr,
        "GET",
        "/api/v1/namespaces/cimp/podtemplates/r7-reset-probe-missing",
        &kc.ca_cert_pem,
        admin,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(code, 404);
    let (code, post_scrape) =
        raw_https_request(addr, "GET", "/metrics", &kc.ca_cert_pem, admin, &[])
            .await
            .unwrap();
    assert_eq!(code, 200);
    assert_eq!(
        counter_val(&post_scrape, pt_needle),
        1,
        "post-reset request must yield fresh count 1"
    );
    for method_variant in ["delete", "Delete"] {
        let (code, body) = raw_https_request(
            addr,
            method_variant,
            "/metrics",
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &md_bearer)],
        )
        .await
        .unwrap();
        assert_eq!(
            code, 200,
            "{method_variant} /metrics for delete-only SA must return 200: {body}"
        );
        assert_eq!(
            body, "metrics reset\n",
            "{method_variant} /metrics must dispatch on normalized delete verb and NEVER return scrape"
        );
    }

    // R6 P1 rules 4/5 (`legacy_core.rs` named `ComponentStatus` `GET ?watch=true`,
    // upstream `requestinfo.go:222`, `componentstatus/rest.go:135`): authorizes `get`
    // once and returns `200 ComponentStatus` for both a `get`-only SA and admin,
    // while collection `?watch=true` returns `403` for `get`-only and `405` for admin.
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"cs-get-only"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"r6-cs-get-only"},"rules":[{"apiGroups":[""],"resources":["componentstatuses"],"verbs":["get"]}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"r6-cs-get-only"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r6-cs-get-only"},"subjects":[{"kind":"ServiceAccount","name":"cs-get-only","namespace":"cimp"}]}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/cimp/serviceaccounts/cs-get-only/token",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let cs_tok: serde_json::Value = serde_json::from_str(&body).unwrap();
    let cs_bearer = format!("Bearer {}", cs_tok["status"]["token"].as_str().unwrap());
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/componentstatuses/etcd-0?watch=true",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &cs_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "named ComponentStatus GET ?watch=true for get-only SA must return 200: {body}"
    );
    let cs_obj: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cs_obj["kind"], "ComponentStatus", "{cs_obj}");
    assert_eq!(cs_obj["metadata"]["name"], "etcd-0", "{cs_obj}");
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/componentstatuses/etcd-0?watch=true",
        &kc.ca_cert_pem,
        admin,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 200,
        "named ComponentStatus GET ?watch=true for admin must return 200 (not 405): {body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/componentstatuses?watch=true",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &cs_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 403,
        "collection ComponentStatus ?watch=true for get-only SA must return 403: {body}"
    );
    assert!(
        body.contains("cannot watch resource \\\"componentstatuses\\\""),
        "{body}"
    );
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/api/v1/componentstatuses?watch=true",
        &kc.ca_cert_pem,
        admin,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        code, 405,
        "collection ComponentStatus ?watch=true for admin must return 405: {body}"
    );

    h.shutdown().await.unwrap();
}

/// Sends a raw HTTP/1.1 request over TLS with `Connection: close` and returns
/// `(status_code, wire_body_bytes)` where `wire_body_bytes` are the exact bytes
/// transmitted on the wire after `\r\n\r\n` until EOF.
async fn raw_tls_wire_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    ca_pem: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<u8>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let ca_ders = rk_authn::decode_pem_all(ca_pem, "CERTIFICATE").unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for der in ca_ders {
        roots.add(CertificateDer::from(der)).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n",
        addr.port()
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut raw = Vec::new();
    let _ignored = tls.read_to_end(&mut raw).await;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP/1.1 response header terminator");
    let head_bytes = raw.get(..sep).unwrap();
    let head = std::str::from_utf8(head_bytes).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let wire_body = raw.get(sep + 4..).unwrap_or_default().to_vec();
    (status, wire_body)
}

/// Astra R9 #3 regression: body suppression must follow the exact same method
/// classification (`rk_wire::non_resource_verb`) used for RBAC authorization.
///
/// For a `head`-only identity, every method spelling classified as `head` must
/// produce ZERO response-body bytes on the wire (across both the main API
/// listener and dedicated `--metrics-bind-addr`, plus `/metrics/slis` and
/// `/readyz/ping`), `GET` must be denied (`403`), and an authorized `GET`
/// reader must still receive real metric samples.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_head_body_suppression_follows_authz_verb_classifier() {
    const ALL_HEAD_SPELLINGS: [&str; 16] = [
        "HEAD", "HEAd", "HEaD", "HEad", "HeAD", "HeAd", "HeaD", "Head", "hEAD", "hEAd", "hEaD",
        "hEad", "heAD", "heAd", "heaD", "head",
    ];
    for spelling in ALL_HEAD_SPELLINGS {
        assert_eq!(
            rk_wire::non_resource_verb(spelling),
            "head",
            "expected classifier to map {spelling:?} to verb \"head\""
        );
    }

    let dir = TempDir::new().unwrap();
    let cfg = durable_cfg(dir.path(), "metrics-head-node");
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let addr = h.local_addr();
    let metrics_addr = h
        .metrics_addr()
        .expect("dedicated metrics listener enabled");
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));

    // Shipped-server discovery + readiness probe (also seeds apiserver and SLI metrics).
    let (code, body) = raw_https_get(addr, "/api", &kc.ca_cert_pem, admin).await;
    assert_eq!(code, 200, "GET /api discovery: {body}");
    assert!(body.contains("APIVersions"), "{body}");
    let (code, body) = raw_https_get(addr, "/apis", &kc.ca_cert_pem, admin).await;
    assert_eq!(code, 200, "GET /apis discovery: {body}");
    assert!(body.contains("APIGroupList"), "{body}");
    let (code, body) = raw_https_get(addr, "/readyz", &kc.ca_cert_pem, admin).await;
    assert_eq!(code, 200, "GET /readyz: {body}");

    // Create namespace + two ServiceAccounts: one `head`-only, one `get`-only.
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces",
        &kc.ca_cert_pem,
        admin,
        r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"mhead"}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");

    for (sa, verb) in [("metrics-head-only", "head"), ("metrics-get-only", "get")] {
        let (code, body) = raw_https_post_json(
            addr,
            "/api/v1/namespaces/mhead/serviceaccounts",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"v1","kind":"ServiceAccount","metadata":{{"name":"{sa}"}}}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let (code, body) = raw_https_post_json(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{{"name":"r10-{sa}"}},"rules":[{{"nonResourceURLs":["/metrics","/metrics/slis","/readyz/ping"],"verbs":["{verb}"]}}]}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let (code, body) = raw_https_post_json(
            addr,
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            &kc.ca_cert_pem,
            admin,
            &format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{{"name":"r10-{sa}"}},"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"r10-{sa}"}},"subjects":[{{"kind":"ServiceAccount","name":"{sa}","namespace":"mhead"}}]}}"#
            ),
        )
        .await;
        assert_eq!(code, 201, "{body}");
    }

    let mut bearers = Vec::new();
    for sa in ["metrics-head-only", "metrics-get-only"] {
        let (code, body) = raw_https_post_json(
            addr,
            &format!("/api/v1/namespaces/mhead/serviceaccounts/{sa}/token"),
            &kc.ca_cert_pem,
            admin,
            r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
        )
        .await;
        assert_eq!(code, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        bearers.push(format!("Bearer {}", v["status"]["token"].as_str().unwrap()));
    }
    let head_bearer = bearers.remove(0);
    let get_bearer = bearers.remove(0);

    // 1. Head-only identity: every spelling mapped to `head` returns 200 with
    //    ZERO response-body bytes on the wire on BOTH API and metrics listeners.
    for listener in [addr, metrics_addr] {
        for spelling in ALL_HEAD_SPELLINGS {
            let (status, wire_body) = raw_tls_wire_request(
                listener,
                spelling,
                "/metrics",
                &kc.ca_cert_pem,
                &[("Authorization", &head_bearer)],
            )
            .await;
            assert_eq!(
                status, 200,
                "{spelling} /metrics on {listener} must succeed for head-only SA"
            );
            assert!(
                wire_body.is_empty(),
                "{spelling} /metrics on {listener} leaked {} response-body bytes to head-only SA: {:?}",
                wire_body.len(),
                String::from_utf8_lossy(
                    wire_body
                        .get(..wire_body.len().min(120))
                        .unwrap_or_default()
                )
            );
            // Also verify clean HTTP/1.1 framing through hyper client.
            let (code, _headers, body) = raw_https_exchange(
                listener,
                spelling,
                "/metrics",
                &kc.ca_cert_pem,
                None,
                &[("Authorization", &head_bearer)],
            )
            .await
            .unwrap();
            assert_eq!(code, 200, "hyper {spelling} /metrics on {listener}");
            assert!(
                body.is_empty(),
                "hyper {spelling} /metrics on {listener} leaked {} bytes",
                body.len()
            );
        }

        // GET /metrics is denied for the head-only identity.
        let (code, body) = raw_https_request(
            listener,
            "GET",
            "/metrics",
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &head_bearer)],
        )
        .await
        .unwrap();
        assert_eq!(
            code, 403,
            "GET /metrics on {listener} must be denied for head-only SA: {body}"
        );
        assert!(body.contains("cannot get path \\\"/metrics\\\""), "{body}");
    }

    // Also verify other body-producing non-resource handlers (/metrics/slis,
    // /readyz/ping) suppress wire body bytes for non-canonical `head` spellings.
    for path in ["/metrics/slis", "/readyz/ping"] {
        for spelling in ["HEAD", "head", "Head", "hEaD"] {
            let (status, wire_body) = raw_tls_wire_request(
                addr,
                spelling,
                path,
                &kc.ca_cert_pem,
                &[("Authorization", &head_bearer)],
            )
            .await;
            assert_eq!(
                status, 200,
                "{spelling} {path} must succeed for head-only SA"
            );
            assert!(
                wire_body.is_empty(),
                "{spelling} {path} leaked {} bytes to head-only SA",
                wire_body.len()
            );
        }
        let (code, body) = raw_https_request(
            addr,
            "GET",
            path,
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &head_bearer)],
        )
        .await
        .unwrap();
        assert_eq!(
            code, 403,
            "GET {path} must be denied for head-only SA: {body}"
        );
    }

    // 2. Authorized GET reader still receives real samples on both listeners
    //    and on /metrics/slis, while HEAD/head are denied with 0 wire bytes.
    for listener in [addr, metrics_addr] {
        let (code, body) = raw_https_request(
            listener,
            "GET",
            "/metrics",
            &kc.ca_cert_pem,
            None,
            &[("Authorization", &get_bearer)],
        )
        .await
        .unwrap();
        assert_eq!(
            code, 200,
            "GET /metrics on {listener} for get-only SA must return 200: {body}"
        );
        assert!(
            body.contains("# HELP") && body.contains("apiserver_request_total"),
            "expected Prometheus samples on {listener}, got: {body}"
        );
        for spelling in ["HEAD", "head"] {
            let (status, wire_body) = raw_tls_wire_request(
                listener,
                spelling,
                "/metrics",
                &kc.ca_cert_pem,
                &[("Authorization", &get_bearer)],
            )
            .await;
            assert_eq!(
                status, 403,
                "{spelling} /metrics on {listener} must be 403 for get-only SA"
            );
            assert!(
                wire_body.is_empty(),
                "403 to {spelling} /metrics on {listener} must still carry 0 wire body bytes"
            );
        }
    }
    let (code, body) = raw_https_request(
        addr,
        "GET",
        "/metrics/slis",
        &kc.ca_cert_pem,
        None,
        &[("Authorization", &get_bearer)],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "GET /metrics/slis for get-only SA: {body}");
    assert!(
        body.contains("kubernetes_healthcheck"),
        "expected SLI samples, got: {body}"
    );

    h.shutdown().await.unwrap();
}

/// F-089: the shipped single-node server is read-your-writes for RBAC, like the
/// HA barrier (F-042): the request right after a committed grant is allowed and
/// — the security-relevant half — the request right after a committed revocation
/// is denied, with no wait for the watch-fed RBAC syncer. Repeated so a lagging
/// syncer (the pre-fix behaviour) cannot pass by luck.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rbac_grant_and_revoke_are_visible_to_the_next_request() {
    let dir = TempDir::new().unwrap();
    let h = SingleNodeServer::start(durable_cfg(dir.path(), "rbac-ryw-node"))
        .await
        .unwrap();
    let addr = h.local_addr();
    let kc_yaml = std::fs::read_to_string(h.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let admin = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let ca = kc.ca_cert_pem.as_str();
    let post = async |path: &str, body: &str| {
        let (code, body) = raw_https_post_json(addr, path, ca, admin, body).await;
        assert_eq!(code, 201, "POST {path}: {body}");
    };
    post(
        "/api/v1/namespaces/default/serviceaccounts",
        r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"ryw"}}"#,
    )
    .await;
    post(
        "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
        r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"ryw-cm"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["list"]}]}"#,
    )
    .await;
    let (code, body) = raw_https_post_json(
        addr,
        "/api/v1/namespaces/default/serviceaccounts/ryw/token",
        ca,
        admin,
        r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}"#,
    )
    .await;
    assert_eq!(code, 201, "{body}");
    let tok: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = format!("Bearer {}", tok["status"]["token"].as_str().unwrap());
    let list = async || {
        raw_https_request(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps",
            ca,
            None,
            &[("Authorization", &bearer)],
        )
        .await
        .unwrap()
    };
    assert_eq!(list().await.0, 403, "no grant yet");

    for i in 0..10 {
        post(
            "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
            &format!(
                r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{{"name":"ryw-{i}"}},"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"ryw-cm"}},"subjects":[{{"kind":"ServiceAccount","name":"ryw","namespace":"default"}}]}}"#
            ),
        )
        .await;
        let (code, body) = list().await;
        assert_eq!(
            code, 200,
            "round {i}: request right after the grant: {body}"
        );

        let (code, body) = raw_https_request(
            addr,
            "DELETE",
            &format!("/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings/ryw-{i}"),
            ca,
            admin,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(code, 200, "round {i}: revoke: {body}");
        let (code, body) = list().await;
        assert_eq!(
            code, 403,
            "round {i}: request right after the revocation: {body}"
        );
    }

    h.shutdown().await.unwrap();
}
