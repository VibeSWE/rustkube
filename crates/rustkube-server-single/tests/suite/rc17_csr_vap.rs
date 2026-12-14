//! rc16 full-strictness review, shipped server path (single node; the HA
//! leader term is covered by `ha_server::ha_csr_vap`):
//!
//! * RC16FB-01: an operator-approved `kubernetes.io/kube-apiserver-client`
//!   request is signed by the cluster signing CA, and the issued
//!   certificate authenticates as the requested user and groups; an
//!   approved request with usages upstream's signer refuses gets `Failed`
//!   (`SignerValidationFailure`) and no certificate. With agent join on
//!   (a short kubelet TTL), an approved request without a `CN` but with
//!   other subject attributes and DNS / e-mail / IP / URI SANs gets the
//!   requested 48 h, its subject and every SAN, while an operator-denied
//!   request stays unsigned.
//! * RC16FB-03: the `validatingadmissionpolicy-status` controller advances
//!   `status.observedGeneration` on the policy's first and every later
//!   generation, as its own upstream identity, and writes nothing once the
//!   generation is observed. It performs no type checking, so it never
//!   claims completed type checking (`typeChecking` stays absent, also for
//!   upstream's ill-typed deployment example), and it clears such a claim
//!   left by an earlier build while keeping `conditions` (RC16FB-03-A).

use serde_json::{Value, json};

use super::*;

/// `kubernetes.io/kube-apiserver-client`.
pub(super) const CLIENT_SIGNER: &str = "kubernetes.io/kube-apiserver-client";
/// Upstream identity of the policy status controller.
pub(super) const VAP_STATUS_USER: &str =
    "system:serviceaccount:kube-system:validatingadmissionpolicy-status-controller";
const VAPS: &str = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies";
const CLIENT_USAGES: &[&str] = &["digital signature", "key encipherment", "client auth"];

/// Raw JSON access to one API server as the admin of `kubeconfig`.
pub(super) struct Api {
    addr: SocketAddr,
    kc: rk_authn::AdminKubeconfig,
}

impl Api {
    pub(super) fn new(addr: SocketAddr, kubeconfig: &std::path::Path) -> Self {
        let kc =
            rk_authn::AdminKubeconfig::parse_yaml(&std::fs::read_to_string(kubeconfig).unwrap())
                .unwrap();
        Self { addr, kc }
    }

    fn admin(&self) -> Option<(&str, &str)> {
        Some((
            self.kc.client_cert_pem.as_str(),
            self.kc.client_key_pem.as_str(),
        ))
    }

    async fn write(&self, method: &str, path: &str, ct: &str, body: &str) -> (u16, Value) {
        let (code, text) = raw_https_http1_write(
            self.addr,
            method,
            path,
            ct,
            &self.kc.ca_cert_pem,
            self.admin(),
            body,
        )
        .await;
        (code, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    pub(super) async fn get(&self, path: &str) -> (u16, Value) {
        let (code, text) = raw_https_get(self.addr, path, &self.kc.ca_cert_pem, self.admin()).await;
        (code, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// Typed client of the same server and identity.
    pub(super) fn remote(&self) -> RemoteClient {
        RemoteClient::from_kubeconfig_yaml(&self.kc.to_yaml().unwrap()).unwrap()
    }

    /// `userInfo` of a `SelfSubjectReview` made with `cert_pem` / `key_pem`.
    pub(super) async fn whoami(&self, cert_pem: &str, key_pem: &str) -> Value {
        let (code, body) = raw_https_post_json(
            self.addr,
            "/apis/authentication.k8s.io/v1/selfsubjectreviews",
            &self.kc.ca_cert_pem,
            Some((cert_pem, key_pem)),
            r#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#,
        )
        .await;
        assert_eq!(code, 201, "SelfSubjectReview with the issued cert: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        v["status"]["userInfo"].clone()
    }
}

/// Approves `csr` through `/approval`, as `kubectl certificate approve` does.
pub(super) async fn approve(remote: &RemoteClient, csr: CsrObj) {
    Box::pin(decide(remote, csr, "Approved", "KubectlApprove")).await;
}

/// Adds a `decision` (`Approved` / `Denied`) condition through
/// `/approval`, as `kubectl certificate approve|deny` does.
async fn decide(remote: &RemoteClient, mut csr: CsrObj, decision: &str, reason: &str) {
    csr.0
        .status
        .conditions
        .push(rk_api_certificates::CertificateSigningRequestCondition {
            type_: decision.to_owned(),
            status: "True".to_owned(),
            reason: reason.to_owned(),
            message: format!("This CSR was {decision} by kubectl certificate approve|deny."),
            ..rk_api_certificates::CertificateSigningRequestCondition::default()
        });
    let target = ObjectRef::cluster(CsrObj::gvr(), csr.0.metadata.name.clone());
    remote
        .update_subresource_typed(
            &RequestContext::new(Identity::default()),
            &target,
            &Subresource::Custom("approval".to_owned()),
            &csr,
            &UpdateOptions::default(),
        )
        .await
        .unwrap();
}

async fn get_csr(remote: &RemoteClient, name: &str) -> CsrObj {
    remote
        .get_typed::<CsrObj>(
            &RequestContext::new(Identity::default()),
            NamespaceScope::Cluster,
            name,
            &GetOptions::default(),
        )
        .await
        .unwrap()
}

/// Creates a `kube-apiserver-client` request `name` for `user` / `groups`
/// (`expirationSeconds: 3600`), checks nothing auto-approves it, approves
/// it and waits for the certificate. Returns `(cert_pem, key_pem)`.
pub(super) async fn issue_client_cert(
    remote: &RemoteClient,
    name: &str,
    user: &str,
    groups: &[&str],
) -> (String, String) {
    let groups: Vec<String> = groups.iter().map(|g| (*g).to_owned()).collect();
    let g = rk_authn::generate_csr(user, &groups).unwrap();
    let mut obj = csr_object(
        name,
        CLIENT_SIGNER,
        CLIENT_USAGES,
        g.csr_pem.clone().into_bytes(),
    );
    obj.0.spec.expiration_seconds = Some(3600);
    let created = remote
        .create_typed(
            &RequestContext::new(Identity::default()),
            &obj,
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let pending = get_csr(remote, name).await;
    assert!(
        pending.0.status.conditions.is_empty() && pending.0.status.certificate.is_none(),
        "kube-apiserver-client requests are never auto-approved: {:?}",
        pending.0.status
    );
    Box::pin(approve(remote, created)).await;
    let pem = eventually(
        "kube-apiserver-client certificate issued",
        Duration::from_secs(20),
        || async { get_csr(remote, name).await.0.status.certificate },
    )
    .await;
    let done = get_csr(remote, name).await;
    assert!(
        !done.0.status.conditions.iter().any(|c| c.type_ == "Failed"),
        "{:?}",
        done.0.status
    );
    (
        String::from_utf8(pem).unwrap(),
        g.key_pem.as_str().to_owned(),
    )
}

/// Upstream-shaped certificate checks of an issued client certificate.
pub(super) fn check_client_cert(pem: &str, ca_pem: &str, user: &str, groups: &[&str]) {
    let der = rk_authn::decode_pem_all(pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    let cert = rk_authn::parse_certificate(&der).unwrap();
    let ca = rk_authn::parse_certificate(
        &rk_authn::decode_pem_all(ca_pem, "CERTIFICATE")
            .unwrap()
            .remove(0),
    )
    .unwrap();
    assert_eq!(cert.subject_cn.as_deref(), Some(user));
    assert_eq!(
        cert.subject_orgs,
        groups.iter().map(|g| (*g).to_owned()).collect::<Vec<_>>()
    );
    assert_eq!(cert.issuer_cn, ca.subject_cn, "signed by the cluster CA");
    assert!(!cert.is_ca(), "never a CA");
    assert!(cert.has_client_auth_eku() && !cert.has_server_auth_eku());
    // expirationSeconds 3600 (< 8 h: no notAfter backdate) + 5 min notBefore backdate.
    assert_eq!(cert.not_after_unix - cert.not_before_unix, 3600 + 300);
}

/// The issued certificate authenticates as `user` with `groups`.
pub(super) async fn check_authenticates(
    api: &Api,
    cert_pem: &str,
    key_pem: &str,
    user: &str,
    groups: &[&str],
) {
    let info = api.whoami(cert_pem, key_pem).await;
    assert_eq!(info["username"], user, "{info}");
    let got: Vec<&str> = info["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for g in groups.iter().chain(&["system:authenticated"]) {
        assert!(got.contains(g), "{g} missing from {info}");
    }
}

/// Creates policy `name` validating ConfigMap creates with `expression`.
pub(super) async fn create_policy(api: &Api, name: &str, expression: &str) {
    create_policy_for(api, name, ("", "v1", "configmaps"), expression).await;
}

/// Creates policy `name` validating creates of `(group, version, resource)`
/// with `expression`.
async fn create_policy_for(
    api: &Api,
    name: &str,
    (group, version, resource): (&str, &str, &str),
    expression: &str,
) {
    let body = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": name},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": [{
                "apiGroups": [group],
                "apiVersions": [version],
                "operations": ["CREATE"],
                "resources": [resource],
            }]},
            "validations": [{"expression": expression}],
        },
    });
    let (code, v) = api
        .write("POST", VAPS, "application/json", &body.to_string())
        .await;
    assert_eq!(code, 201, "create policy: {v}");
}

/// Replaces policy `name`'s validation expression (a new generation).
pub(super) async fn set_expression(api: &Api, name: &str, expression: &str) -> i64 {
    let body = json!({"spec": {"validations": [{"expression": expression}]}});
    let (code, v) = api
        .write(
            "PATCH",
            &format!("{VAPS}/{name}"),
            "application/merge-patch+json",
            &body.to_string(),
        )
        .await;
    assert_eq!(code, 200, "patch policy: {v}");
    v["metadata"]["generation"].as_i64().unwrap()
}

/// Waits until policy `name` reports `status.observedGeneration == generation`
/// (`generation` itself is read from the policy) and returns the policy.
pub(super) async fn observed(api: &Api, name: &str, generation: i64) -> Value {
    eventually(
        "status.observedGeneration reaches metadata.generation",
        Duration::from_secs(20),
        || async {
            let (code, v) = api.get(&format!("{VAPS}/{name}")).await;
            assert_eq!(code, 200, "{v}");
            assert_eq!(v["metadata"]["generation"], generation, "{v}");
            (v["status"]["observedGeneration"] == generation).then_some(v)
        },
    )
    .await
}

/// Successful policy `/status` writes of the upstream controller identity.
pub(super) fn status_writes(audit: &AuditSink, name: &str) -> usize {
    audit
        .snapshot()
        .iter()
        .filter(|r| {
            r.resource == "validatingadmissionpolicies"
                && r.subresource == "status"
                && r.name == name
                && matches!(r.verb.as_str(), "update" | "patch")
                && r.status_code == 200
                && r.username == VAP_STATUS_USER
        })
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fb_01_approved_kube_apiserver_client_csr_is_signed_and_authenticates() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    let remote = api.remote();

    // 1. A valid operator-approved client request: signed, and the
    //    certificate authenticates as its subject.
    let (cert, key) = Box::pin(issue_client_cert(
        &remote,
        "rc17-client",
        "rc17-alice",
        &["rc17-team"],
    ))
    .await;
    check_client_cert(&cert, h.pki().ca_cert_pem(), "rc17-alice", &["rc17-team"]);
    check_authenticates(&api, &cert, &key, "rc17-alice", &["rc17-team"]).await;

    // 2. Approved, but `server auth` is not a client usage: Failed with
    //    upstream's reason and message, never signed.
    let g = rk_authn::generate_csr("rc17-bob", &[]).unwrap();
    let created = remote
        .create_typed(
            &RequestContext::new(Identity::default()),
            &csr_object(
                "rc17-bad-usage",
                CLIENT_SIGNER,
                &["digital signature", "server auth"],
                g.csr_pem.into_bytes(),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    Box::pin(approve(&remote, created)).await;
    let failed = eventually(
        "invalid client request fails",
        Duration::from_secs(20),
        || async {
            let c = get_csr(&remote, "rc17-bad-usage").await;
            let f =
                c.0.status
                    .conditions
                    .iter()
                    .find(|c| c.type_ == "Failed")
                    .cloned()?;
            Some((f, c))
        },
    )
    .await;
    assert_eq!(failed.0.reason, "SignerValidationFailure");
    assert_eq!(
        failed.0.message,
        "invalid usage for client certificate: server auth"
    );
    assert!(failed.1.0.status.certificate.is_none());
    h.shutdown().await.unwrap();
}

/// RC16FB-01-A/B/C/E on the shipped server: agent join with a 2 h kubelet
/// TTL does not cap an ordinary client certificate; an approved request
/// without a `CN` is signed with its full subject and every SAN; an
/// operator-denied request is never signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc17_fb01_client_signer_keeps_subject_sans_lifetime_and_skips_denied() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    cfg.agent_join = Some(rustkube_server_single::AgentJoin {
        kubelet_cert_ttl: Duration::from_secs(7200),
        ..rustkube_server_single::AgentJoin::default()
    });
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    let remote = api.remote();
    let ctx = RequestContext::new(Identity::default());

    // An operator-denied request.
    let g = rk_authn::generate_csr("rc17-mallory", &[]).unwrap();
    let created = remote
        .create_typed(
            &ctx,
            &csr_object(
                "rc17-denied",
                CLIENT_SIGNER,
                CLIENT_USAGES,
                g.csr_pem.into_bytes(),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    Box::pin(decide(&remote, created, "Denied", "KubectlDeny")).await;

    // No CN; O, OU, C, serialNumber; every SAN kind; 48 h requested.
    let attrs = rk_authn::SubjectAttributes {
        country: vec!["US".to_owned()],
        organizational_unit: vec!["rc17-ops".to_owned()],
        serial_number: Some("7".to_owned()),
        ..rk_authn::SubjectAttributes::default()
    };
    let subject = rk_authn::encode_subject_name("", &["rc17-team".to_owned()], &attrs);
    let dns = vec!["rc17.example.com".to_owned()];
    let emails = vec!["rc17@example.com".to_owned()];
    let ips: Vec<std::net::IpAddr> = vec!["10.17.0.1".parse().unwrap()];
    let uris = vec!["spiffe://cluster.local/ns/default/sa/rc17".to_owned()];
    let g = rk_authn::generate_csr_with_subject_der(
        &subject,
        &[rk_authn::subject_alt_name_extension_all(
            &dns, &emails, &ips, &uris,
        )],
    )
    .unwrap();
    let mut obj = csr_object(
        "rc17-mixed",
        CLIENT_SIGNER,
        CLIENT_USAGES,
        g.csr_pem.into_bytes(),
    );
    obj.0.spec.expiration_seconds = Some(172_800);
    let created = remote
        .create_typed(&ctx, &obj, &CreateOptions::default())
        .await
        .unwrap();
    Box::pin(approve(&remote, created)).await;
    let pem = eventually(
        "CN-less kube-apiserver-client certificate issued",
        Duration::from_secs(20),
        || async { get_csr(&remote, "rc17-mixed").await.0.status.certificate },
    )
    .await;
    let der = rk_authn::decode_pem_all(&String::from_utf8(pem).unwrap(), "CERTIFICATE")
        .unwrap()
        .remove(0);
    let cert = rk_authn::parse_certificate(&der).unwrap();
    assert_eq!(cert.subject_cn, None);
    assert_eq!(cert.subject_orgs, vec!["rc17-team".to_owned()]);
    assert_eq!(
        rk_authn::parse_name_attributes(&cert.subject_der).unwrap(),
        attrs
    );
    assert_eq!(cert.dns_names, dns);
    assert_eq!(cert.email_addresses, emails);
    assert_eq!(cert.ip_addresses, ips);
    assert_eq!(cert.uris, uris);
    assert_eq!(
        cert.not_after_unix - cert.not_before_unix,
        172_800,
        "48 h (notAfter backdated 5 min), not the 2 h kubelet TTL"
    );

    // The signer has reconciled since the denial; still never signed.
    let denied = get_csr(&remote, "rc17-denied").await;
    assert!(
        denied.0.status.certificate.is_none(),
        "{:?}",
        denied.0.status
    );
    assert_eq!(
        denied
            .0
            .status
            .conditions
            .iter()
            .map(|c| c.type_.as_str())
            .collect::<Vec<_>>(),
        vec!["Denied"]
    );
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc16fb_03_vap_status_observes_every_generation() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());

    // Upstream's `controller_test` deployment example: `int > string` is a
    // type error upstream reports as an expression warning. No type check
    // runs here, so generation 1 is observed WITHOUT a `typeChecking`
    // (absent = not completed), never with an empty ("no warnings") one.
    create_policy_for(
        &api,
        "rc17-policy",
        ("apps", "v1", "deployments"),
        "object.spec.replicas > '1'",
    )
    .await;
    let v = observed(&api, "rc17-policy", 1).await;
    assert!(v["status"].get("typeChecking").is_none(), "{v}");

    // Each edit (to valid expressions) is a new generation, observed in turn.
    for (i, expr) in [
        "object.spec.replicas > 1",
        "object.metadata.name.size() < 64",
    ]
    .into_iter()
    .enumerate()
    {
        let generation = set_expression(&api, "rc17-policy", expr).await;
        assert_eq!(generation, i64::try_from(i).unwrap() + 2);
        let v = observed(&api, "rc17-policy", generation).await;
        assert!(v["status"].get("typeChecking").is_none(), "{v}");
    }

    // Written by the upstream controller identity, once per generation, and
    // never again while the generation stays observed.
    let writes = status_writes(h.audit(), "rc17-policy");
    assert_eq!(writes, 3, "one status write per generation");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(status_writes(h.audit(), "rc17-policy"), writes);

    // A completion claim nothing computed (`typeChecking: {}`, as an earlier
    // build stamped) is cleared; `conditions` and the observed generation
    // are kept.
    let (code, mut v) = api.get(&format!("{VAPS}/rc17-policy")).await;
    assert_eq!(code, 200, "{v}");
    v["status"]["typeChecking"] = json!({});
    v["status"]["conditions"] = json!([{
        "type": "Ready",
        "status": "True",
        "reason": "KeptByTheController",
        "message": "conditions are not the controller's",
        "lastTransitionTime": "2026-12-14T00:00:00Z",
    }]);
    let (code, put) = api
        .write(
            "PUT",
            &format!("{VAPS}/rc17-policy/status"),
            "application/json",
            &v.to_string(),
        )
        .await;
    assert_eq!(code, 200, "{put}");
    let cleared = eventually(
        "stale typeChecking claim cleared",
        Duration::from_secs(20),
        || async {
            let (_, v) = api.get(&format!("{VAPS}/rc17-policy")).await;
            v["status"].get("typeChecking").is_none().then_some(v)
        },
    )
    .await;
    assert_eq!(cleared["status"]["observedGeneration"], 3, "{cleared}");
    assert_eq!(
        cleared["status"]["conditions"][0]["reason"], "KeptByTheController",
        "{cleared}"
    );
    assert_eq!(status_writes(h.audit(), "rc17-policy"), writes + 1);
    h.shutdown().await.unwrap();
}
