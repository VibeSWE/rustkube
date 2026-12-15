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
//!   generation, as its own upstream identity, once per generation, and
//!   publishes upstream's `status.typeChecking` with it (RC16FB-03-A):
//!   upstream's `controller_test` and e2e policies on `apps/v1`
//!   `deployments` get the exact cel-go warnings upstream stores, a policy
//!   on a custom resource is checked against the CRD's served schema, an
//!   unresolvable kind is skipped (`{}`), and a corrective edit clears the
//!   warnings. A result missing or empty at an observed generation (as an
//!   earlier build left it) is recomputed and published, keeping
//!   `conditions`.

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

/// Creates policy `name` validating creates of `(group, version, resource)`
/// with `expression`.
pub(super) async fn create_policy_for(
    api: &Api,
    name: &str,
    resource: (&str, &str, &str),
    expression: &str,
) {
    create_policy_with(api, name, resource, json!([{"expression": expression}])).await;
}

/// Creates policy `name` validating creates of `(group, version, resource)`
/// with `validations`.
pub(super) async fn create_policy_with(
    api: &Api,
    name: &str,
    resource: (&str, &str, &str),
    validations: Value,
) {
    let (code, v) = try_create_policy(api, name, resource, validations).await;
    assert_eq!(code, 201, "create policy: {v}");
}

/// Creates policy `name` validating creates of `(group, version, resource)`
/// with `validations`; returns the response status and body.
async fn try_create_policy(
    api: &Api,
    name: &str,
    (group, version, resource): (&str, &str, &str),
    validations: Value,
) -> (u16, Value) {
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
            "validations": validations,
        },
    });
    api.write("POST", VAPS, "application/json", &body.to_string())
        .await
}

/// Replaces policy `name`'s validations (a new generation).
pub(super) async fn set_validations(api: &Api, name: &str, validations: Value) -> i64 {
    let body = json!({"spec": {"validations": validations}});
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
                && matches!(r.verb.as_ref(), "update" | "patch")
                && r.status_code == 200
                && r.username == VAP_STATUS_USER
        })
        .count()
}

/// [`status_writes`] for a write the caller has just observed: waits
/// (10 s deadline) until at least `want` are audited and returns the count,
/// which the caller asserts equals `want`. A write's audit record is
/// appended when the writer's request completes (`AuditingLoopback::
/// run_audited` records after the write future resolves), which is after
/// the commit a reader's GET can already observe; upstream's audit backends
/// likewise record at `ResponseComplete`, behind the commit, and its
/// webhook backend batches. So the audit trail is eventually consistent
/// with the API, and a snapshot taken right after observing the status
/// can miss the record; only polling with a deadline is a sound oracle.
pub(super) async fn audited_status_writes(audit: &AuditSink, name: &str, want: usize) -> usize {
    eventually(
        "the observed status write is audited",
        Duration::from_secs(10),
        || async {
            let n = status_writes(audit, name);
            (n >= want).then_some(n)
        },
    )
    .await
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

/// Attribute type OID contents Go refuses: a non-minimal component
/// (`06 04 55 80 04 0a`) and a truncated one (`06 02 55 84`).
const NON_MINIMAL_OID: &[u8] = &[0x55, 0x80, 0x04, 0x0a];
const TRUNCATED_OID: &[u8] = &[0x55, 0x84];

/// `CN=alice` as Go issues it (`PrintableString`).
const CN_ALICE_NAME_DER: &[u8] = &[
    0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x05, b'a', b'l', b'i',
    b'c', b'e',
];

/// Raw DER `tag length body` (short lengths only).
fn raw_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, u8::try_from(body.len()).unwrap()];
    out.extend_from_slice(body);
    out
}

/// A request subject of single-valued RDNs `(oid, tag, value)`, raw DER
/// (short lengths only).
fn raw_subject(atvs: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
    let elements: Vec<(&[u8], Vec<u8>)> = atvs
        .iter()
        .map(|(oid, tag, value)| (*oid, raw_tlv(*tag, value)))
        .collect();
    raw_subject_elements(&elements)
}

/// A request subject of single-valued RDNs `(attribute type OID contents,
/// whole value element)`, raw DER: the element may use any identifier
/// form (a high-tag-number one included).
fn raw_subject_elements(atvs: &[(&[u8], Vec<u8>)]) -> Vec<u8> {
    let mut rdns = Vec::new();
    for (oid, element) in atvs {
        let mut atv = raw_tlv(0x06, oid);
        atv.extend_from_slice(element);
        rdns.extend_from_slice(&raw_tlv(0x31, &raw_tlv(0x30, &atv)));
    }
    raw_tlv(0x30, &rdns)
}

/// Creates a `kube-apiserver-client` request whose subject is `CN=alice`
/// plus a high-tag-number `O` (`1f 81 00 "abc"`): accepted and stored byte
/// for byte; once approved, issued for exactly `CN=alice`, no group.
async fn check_high_tag_org_signs_as_cn_only(remote: &RemoteClient) {
    const CN: &[u8] = &[0x55, 0x04, 0x03];
    const O: &[u8] = &[0x55, 0x04, 0x0a];
    let ctx = RequestContext::new(Identity::default());
    let high_tag = raw_subject_elements(&[
        (CN, raw_tlv(0x0c, b"alice")),
        (O, vec![0x1f, 0x81, 0x00, 0x03, b'a', b'b', b'c']),
    ]);
    let g = rk_authn::generate_csr_with_subject_der(&high_tag, &[]).unwrap();
    let request = g.csr_pem.into_bytes();
    let obj = csr_object(
        "rc17-high-tag",
        CLIENT_SIGNER,
        CLIENT_USAGES,
        request.clone(),
    );
    let created = remote
        .create_typed(&ctx, &obj, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(created.0.spec.request.as_deref(), Some(&request[..]));
    let stored = get_csr(remote, "rc17-high-tag").await;
    assert_eq!(stored.0.spec.request.as_deref(), Some(&request[..]));
    Box::pin(approve(remote, created)).await;
    let pem = eventually(
        "high-tag O request certificate issued",
        Duration::from_secs(20),
        || async { get_csr(remote, "rc17-high-tag").await.0.status.certificate },
    )
    .await;
    let der = rk_authn::decode_pem_all(&String::from_utf8(pem).unwrap(), "CERTIFICATE")
        .unwrap()
        .remove(0);
    let cert = rk_authn::parse_certificate(&der).unwrap();
    assert_eq!(cert.subject_der, CN_ALICE_NAME_DER);
    assert!(cert.subject_orgs.is_empty());
}

/// RC16FB-01-I on the shipped server: create validation refuses a request
/// whose subject carries a value Go's `x509.ParseCertificateRequest`
/// refuses (`CN` and the other attributes alike, and a non-minimal or
/// truncated attribute type OID beside an ordinary `CN`, with Go's parse
/// error on `spec.request`: upstream `validation.go:96-102`), and stores
/// nothing for it; it accepts and signs valid `NumericString` `CN` / `O`
/// values, and accepts a high-tag-number `O` beside `CN=alice` (stored
/// byte for byte), signing it as upstream does: subject exactly
/// `CN=alice`, the `O` dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc17_fb01i_create_refuses_request_subjects_go_refuses() {
    const CN: &[u8] = &[0x55, 0x04, 0x03];
    const O: &[u8] = &[0x55, 0x04, 0x0a];
    const OU: &[u8] = &[0x55, 0x04, 0x0b];
    const POSTAL_CODE: &[u8] = &[0x55, 0x04, 0x11];
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    let remote = api.remote();
    let ctx = RequestContext::new(Identity::default());

    let refused = [
        (
            "rc17-bad-postal",
            raw_subject(&[(CN, 0x0c, b"alice"), (POSTAL_CODE, 0x12, b"78a01")]),
        ),
        (
            "rc17-bad-ou",
            raw_subject(&[(CN, 0x0c, b"alice"), (OU, 0x13, b"a@b")]),
        ),
        ("rc17-bad-cn", raw_subject(&[(CN, 0x13, b"a@b")])),
        (
            "rc17-bad-type",
            raw_subject_elements(&[
                (CN, raw_tlv(0x0c, b"alice")),
                (NON_MINIMAL_OID, raw_tlv(0x0c, b"a")),
            ]),
        ),
        (
            "rc17-trunc-type",
            raw_subject_elements(&[
                (CN, raw_tlv(0x0c, b"alice")),
                (TRUNCATED_OID, raw_tlv(0x0c, b"a")),
            ]),
        ),
    ];
    for (name, subject) in refused {
        let g = rk_authn::generate_csr_with_subject_der(&subject, &[]).unwrap();
        let obj = csr_object(name, CLIENT_SIGNER, CLIENT_USAGES, g.csr_pem.into_bytes());
        let err = remote
            .create_typed(&ctx, &obj, &CreateOptions::default())
            .await
            .expect_err(name);
        assert_eq!(err.status_code(), Some(422), "{name}: {err}");
        let text = err.to_string();
        assert!(text.contains("spec.request"), "{name}: {text}");
        let go = match name {
            "rc17-bad-type" => Some("asn1: syntax error: integer is not minimally encoded"),
            "rc17-trunc-type" => Some("asn1: syntax error: truncated base 128 integer"),
            _ => None,
        };
        if let Some(go) = go {
            assert!(text.contains(go), "{name}: {text}");
        }
        let (code, v) = api
            .get(&format!(
                "/apis/certificates.k8s.io/v1/certificatesigningrequests/{name}"
            ))
            .await;
        assert_eq!(code, 404, "{name}: nothing stored: {v}");
    }

    Box::pin(check_high_tag_org_signs_as_cn_only(&remote)).await;

    let numeric = raw_subject(&[(CN, 0x12, b"123"), (O, 0x12, b"42")]);
    let g = rk_authn::generate_csr_with_subject_der(&numeric, &[]).unwrap();
    let obj = csr_object(
        "rc17-numeric",
        CLIENT_SIGNER,
        CLIENT_USAGES,
        g.csr_pem.into_bytes(),
    );
    let created = remote
        .create_typed(&ctx, &obj, &CreateOptions::default())
        .await
        .unwrap();
    Box::pin(approve(&remote, created)).await;
    let pem = eventually(
        "NumericString subject certificate issued",
        Duration::from_secs(20),
        || async { get_csr(&remote, "rc17-numeric").await.0.status.certificate },
    )
    .await;
    let der = rk_authn::decode_pem_all(&String::from_utf8(pem).unwrap(), "CERTIFICATE")
        .unwrap()
        .remove(0);
    let cert = rk_authn::parse_certificate(&der).unwrap();
    assert_eq!(cert.subject_cn.as_deref(), Some("123"));
    assert_eq!(cert.subject_orgs, ["42"]);
    h.shutdown().await.unwrap();
}

/// A policy case: name, matched resource, validations, expected
/// `typeChecking`.
type PolicyCase<'a> = (&'a str, (&'a str, &'a str, &'a str), Value, Value);

/// `apps/v1` `deployments`.
const DEPLOYMENTS: (&str, &str, &str) = ("apps", "v1", "deployments");

/// Upstream's warning for `object.spec.replicas > '1'` on Deployments.
pub(super) const CONFUSED_WARNING: &str = "apps/v1, Kind=Deployment: ERROR: <input>:1:22: found \
    no matching overload for '_>_' applied to '(int, string)'\n | object.spec.replicas > '1'\n | \
    .....................^\n";

/// A `typeChecking` value with `(fieldRef, warning)` expression warnings.
pub(super) fn type_checking(warnings: &[(&str, &str)]) -> Value {
    if warnings.is_empty() {
        return json!({});
    }
    let ws: Vec<Value> = warnings
        .iter()
        .map(|(f, w)| json!({"fieldRef": f, "warning": w}))
        .collect();
    json!({"expressionWarnings": ws})
}

/// Creates the `widgets.rc17.example.com` CRD (an integer `spec.size`) and
/// waits until its schema is served.
pub(super) async fn create_widget_crd(api: &Api) {
    let body = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.rc17.example.com"},
        "spec": {
            "group": "rc17.example.com",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "scope": "Namespaced",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {"openAPIV3Schema": {
                    "type": "object",
                    "properties": {"spec": {
                        "type": "object",
                        "properties": {"size": {"type": "integer"}},
                    }},
                }},
            }],
        },
    });
    let (code, v) = api
        .write(
            "POST",
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            "application/json",
            &body.to_string(),
        )
        .await;
    assert_eq!(code, 201, "create CRD: {v}");
    eventually(
        "the CRD's schema is served",
        Duration::from_secs(20),
        || async {
            let (code, v) = api.get("/openapi/v3/apis/rc17.example.com/v1").await;
            let served = v["components"]["schemas"]
                .as_object()
                .is_some_and(|m| m.keys().any(|k| k.ends_with(".Widget")));
            (code == 200 && served).then_some(())
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc17_fb03a_vap_status_publishes_type_checking_per_generation() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    create_widget_crd(&api).await;

    // Upstream `controller_test` / e2e policies and their stored warnings
    // (upstream v1.37.3 `TypeChecker.Check` output), a custom resource
    // checked against its CRD schema, and an unresolvable kind (skipped).
    let undefined_first = "apps/v1, Kind=Deployment: ERROR: <input>:1:12: undefined field \
        'nonExistingFirst'\n | object.spec.nonExistingFirst > 1\n | ...........^\n";
    let onetwo = "apps/v1, Kind=Deployment: ERROR: <input>:1:22: found no matching overload \
        for '_>_' applied to '(int, string)'\n | object.spec.replicas > '1' && \
        object.spec.nonExisting == 1\n | .....................^\nERROR: <input>:1:42: undefined \
        field 'nonExisting'\n | object.spec.replicas > '1' && object.spec.nonExisting == 1\n | \
        .........................................^\n";
    let message = "apps/v1, Kind=Deployment: ERROR: <input>:1:28: found no matching overload \
        for '_+_' applied to '(string, int)'\n | 'wants replicas > 1, got ' + \
        object.spec.replicas\n | ...........................^\n";
    let widget = "rc17.example.com/v1, Kind=Widget: ERROR: <input>:1:18: found no matching \
        overload for '_>_' applied to '(int, string)'\n | object.spec.size > 'x'\n | \
        .................^\n";
    let cases: Vec<PolicyCase<'_>> = vec![
        (
            "rc17-valid",
            DEPLOYMENTS,
            json!([{"expression": "object.spec.replicas > 1"}]),
            type_checking(&[]),
        ),
        (
            "rc17-confused",
            DEPLOYMENTS,
            json!([
                {"expression": "object.spec.replicas < 100"},
                {"expression": "object.spec.replicas > '1'"},
            ]),
            type_checking(&[("spec.validations[1].expression", CONFUSED_WARNING)]),
        ),
        (
            "rc17-two",
            DEPLOYMENTS,
            json!([
                {"expression": "object.spec.nonExistingFirst > 1"},
                {"expression": "object.spec.replicas > '1'"},
            ]),
            type_checking(&[
                ("spec.validations[0].expression", undefined_first),
                ("spec.validations[1].expression", CONFUSED_WARNING),
            ]),
        ),
        (
            "rc17-onetwo",
            DEPLOYMENTS,
            json!([
                {"expression": "object.spec.replicas < 100"},
                {"expression": "object.spec.replicas > '1' && object.spec.nonExisting == 1"},
            ]),
            type_checking(&[("spec.validations[1].expression", onetwo)]),
        ),
        (
            "rc17-e2e",
            DEPLOYMENTS,
            json!([{
                "expression": "object.spec.replicas > '1'",
                "messageExpression": "'wants replicas > 1, got ' + object.spec.replicas",
            }]),
            type_checking(&[
                ("spec.validations[0].expression", CONFUSED_WARNING),
                ("spec.validations[0].messageExpression", message),
            ]),
        ),
        (
            "rc17-crd",
            ("rc17.example.com", "v1", "widgets"),
            json!([
                {"expression": "object.spec.size > 'x'"},
                {"expression": "object.spec.size > 1"},
            ]),
            type_checking(&[("spec.validations[0].expression", widget)]),
        ),
        (
            "rc17-unresolved",
            ("apps", "v1", "nopes"),
            json!([{"expression": "object.spec.replicas > '1'"}]),
            type_checking(&[]),
        ),
    ];
    for (name, resource, validations, _) in &cases {
        create_policy_with(&api, name, *resource, validations.clone()).await;
    }
    for (name, _, _, want) in &cases {
        let v = observed(&api, name, 1).await;
        assert_eq!(&v["status"]["typeChecking"], want, "{name}: {v}");
        assert_eq!(
            audited_status_writes(h.audit(), name, 1).await,
            1,
            "{name}: one write"
        );
    }

    // A corrective edit is a new generation whose result has no warnings;
    // a further edit back brings the warning back.
    let generation = set_expression(&api, "rc17-confused", "object.spec.replicas > 1").await;
    assert_eq!(generation, 2);
    let v = observed(&api, "rc17-confused", 2).await;
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
    let generation = set_expression(&api, "rc17-confused", "object.spec.replicas > '1'").await;
    let v = observed(&api, "rc17-confused", generation).await;
    assert_eq!(
        v["status"]["typeChecking"],
        type_checking(&[("spec.validations[0].expression", CONFUSED_WARNING)]),
        "{v}"
    );

    // Once per generation, never again while the generation stays observed.
    assert_eq!(
        audited_status_writes(h.audit(), "rc17-confused", 3).await,
        3
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for (name, _, _, _) in &cases {
        let want = if *name == "rc17-confused" { 3 } else { 1 };
        assert_eq!(status_writes(h.audit(), name), want, "{name}");
    }

    // At an observed generation, a missing result (an earlier build wrote
    // none) is recomputed and published; `conditions` and the observed
    // generation are kept. Any stored result, `{}` included, is complete
    // (RC16FB-03-D, upstream `controller.go:147-154`): a `{}` that a check
    // now would contradict is left alone, also when another writer's
    // status change makes the controller revisit the policy.
    let two_want = cases
        .iter()
        .find(|c| c.0 == "rc17-two")
        .map(|c| c.3.clone())
        .unwrap();
    for stored in [None, Some(json!({}))] {
        let (code, mut v) = api.get(&format!("{VAPS}/rc17-two")).await;
        assert_eq!(code, 200, "{v}");
        match &stored {
            None => drop(v["status"].as_object_mut().unwrap().remove("typeChecking")),
            Some(t) => v["status"]["typeChecking"] = t.clone(),
        }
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
                &format!("{VAPS}/rc17-two/status"),
                "application/json",
                &v.to_string(),
            )
            .await;
        assert_eq!(code, 200, "{put}");
        let Some(stored) = stored else {
            let fixed = eventually(
                "the missing type check result is republished",
                Duration::from_secs(20),
                || async {
                    let (_, v) = api.get(&format!("{VAPS}/rc17-two")).await;
                    (v["status"]["typeChecking"] == two_want).then_some(v)
                },
            )
            .await;
            assert_eq!(fixed["status"]["observedGeneration"], 1, "{fixed}");
            assert_eq!(
                fixed["status"]["conditions"][0]["reason"], "KeptByTheController",
                "{fixed}"
            );
            assert_eq!(audited_status_writes(h.audit(), "rc17-two", 2).await, 2);
            continue;
        };
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(status_writes(h.audit(), "rc17-two"), 2, "{{}} is complete");
        let (_, v) = api.get(&format!("{VAPS}/rc17-two")).await;
        assert_eq!(v["status"]["typeChecking"], stored, "{v}");
        assert_eq!(v["status"]["observedGeneration"], 1, "{v}");
    }
    h.shutdown().await.unwrap();
}

/// RC16FB-03-E on the shipped server: a large valid CRD is type checked in
/// full; a policy whose expressions exceed the per-policy work limit gets
/// one deterministic limit warning (and no claim that the rest is clean);
/// so does one whose rule names a 200 x 200 x 200 product of groups,
/// versions and resources that resolve nothing (every lookup is charged,
/// misses included); a policy created after them is still observed and
/// checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc17_fb03e_vap_status_bounds_type_checking_work() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());

    // A CRD of 150 objects of 150 integers each.
    let leaf: serde_json::Map<String, Value> = (0..150)
        .map(|i| (format!("field{i}"), json!({"type": "integer"})))
        .collect();
    let groups: serde_json::Map<String, Value> = (0..150)
        .map(|i| {
            let o = json!({"type": "object", "properties": leaf.clone()});
            (format!("group{i}"), o)
        })
        .collect();
    let body = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "bigs.rc17.example.com"},
        "spec": {
            "group": "rc17.example.com",
            "names": {"plural": "bigs", "singular": "big", "kind": "Big"},
            "scope": "Namespaced",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {"openAPIV3Schema": {
                    "type": "object",
                    "properties": {"spec": {"type": "object", "properties": groups}},
                }},
            }],
        },
    });
    let (code, v) = api
        .write(
            "POST",
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            "application/json",
            &body.to_string(),
        )
        .await;
    assert_eq!(code, 201, "create CRD: {v}");
    eventually(
        "the large CRD's schema is served",
        Duration::from_secs(30),
        || async {
            let (code, v) = api.get("/openapi/v3/apis/rc17.example.com/v1").await;
            let served = v["components"]["schemas"]
                .as_object()
                .is_some_and(|m| m.keys().any(|k| k.ends_with(".Big")));
            (code == 200 && served).then_some(())
        },
    )
    .await;
    create_policy_for(
        &api,
        "rc17-big",
        ("rc17.example.com", "v1", "bigs"),
        "object.spec.group149.field149 > 'x'",
    )
    .await;
    let v = observed(&api, "rc17-big", 1).await;
    let warnings = &v["status"]["typeChecking"]["expressionWarnings"];
    assert_eq!(warnings.as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(
        warnings[0]["fieldRef"], "spec.validations[0].expression",
        "{v}"
    );
    let warning = warnings[0]["warning"].as_str().unwrap();
    assert!(
        warning.starts_with("rc17.example.com/v1, Kind=Big: ERROR: <input>:1:")
            && warning.contains("found no matching overload for '_>_' applied to '(int, string)'"),
        "{v}"
    );

    // 100 valid expressions of ~5000 bytes each against Deployments: over
    // the 500000-unit limit.
    let long = "a".repeat(5_000);
    let validations: Vec<Value> = (0..100)
        .map(|_| json!({"expression": format!("'{long}' != ''")}))
        .collect();
    create_policy_with(&api, "rc17-over-limit", DEPLOYMENTS, json!(validations)).await;
    let names =
        |prefix: &str| -> Vec<String> { (0..200).map(|i| format!("{prefix}{i:03}")).collect() };
    let body = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "rc17-product"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": [{
                "apiGroups": names("g"),
                "apiVersions": names("v"),
                "operations": ["CREATE"],
                "resources": names("r"),
            }]},
            "validations": [{"expression": "object.spec.replicas > '1'"}],
        },
    });
    let (code, v) = api
        .write("POST", VAPS, "application/json", &body.to_string())
        .await;
    assert_eq!(code, 201, "create policy: {v}");
    create_policy_for(
        &api,
        "rc17-after",
        DEPLOYMENTS,
        "object.spec.replicas > '1'",
    )
    .await;
    let v = observed(&api, "rc17-over-limit", 1).await;
    let warnings = v["status"]["typeChecking"]["expressionWarnings"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(warnings.len(), 1, "one limit warning, nothing else: {v}");
    let at = warnings[0]["fieldRef"].as_str().unwrap();
    let index: usize = at
        .strip_prefix("spec.validations[")
        .and_then(|r| r.strip_suffix("].expression"))
        .and_then(|i| i.parse().ok())
        .unwrap_or_else(|| panic!("{at}"));
    assert!((80..100).contains(&index), "{at}");
    assert_eq!(warnings[0]["warning"], LIMIT_WARNING, "{v}");
    let v = observed(&api, "rc17-product", 1).await;
    assert_eq!(
        v["status"]["typeChecking"],
        type_checking(&[("spec.validations[0].expression", LIMIT_WARNING)]),
        "{v}"
    );
    let v = observed(&api, "rc17-after", 1).await;
    assert_eq!(
        v["status"]["typeChecking"],
        type_checking(&[("spec.validations[0].expression", CONFUSED_WARNING)]),
        "{v}"
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for name in ["rc17-big", "rc17-over-limit", "rc17-product", "rc17-after"] {
        assert_eq!(status_writes(h.audit(), name), 1, "{name}");
    }
    h.shutdown().await.unwrap();
}

/// The warning that ends a check whose work limit ran out.
const LIMIT_WARNING: &str = "type checking incomplete: the policy exceeds the type-checking work \
                             limit (500000 units: schemas and expressions too large); this and \
                             later expressions were not checked\n";

/// The warning that ends a result whose warnings would not fit the stored
/// policy.
pub(super) const OUTPUT_WARNING: &str = "type checking incomplete: the warnings exceed the size \
                                         the policy's status can store; this and later \
                                         expressions are not reported\n";

/// 50 validations of ~5 KB against Deployments, each comparing
/// `spec.replicas` with a string eight times: every expression's warning
/// quotes its 5 KB source line eight times, megabytes in all, while the
/// policy itself stores in ~260 KB.
pub(super) fn heavy_validations() -> Value {
    let literal = "x".repeat(600);
    let expr = (0..8)
        .map(|_| format!("object.spec.replicas > '{literal}'"))
        .collect::<Vec<_>>()
        .join(" || ");
    json!(vec![json!({"expression": expr}); 50])
}

/// Checks that observed policy `v`, made with [`heavy_validations`],
/// carries a visibly incomplete result: whole warnings for the leading
/// expressions, then [`OUTPUT_WARNING`] at the next one.
pub(super) fn check_incomplete(v: &Value) {
    let warnings = v["status"]["typeChecking"]["expressionWarnings"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let n = warnings.len();
    assert!((5..50).contains(&n), "{n} warnings");
    for (i, w) in warnings.iter().enumerate() {
        assert_eq!(
            w["fieldRef"],
            format!("spec.validations[{i}].expression"),
            "warning {i}"
        );
        let text = w["warning"].as_str().unwrap();
        if i + 1 < n {
            assert!(
                text.starts_with("apps/v1, Kind=Deployment: ERROR: <input>:1:"),
                "warning {i}"
            );
        } else {
            assert_eq!(text, OUTPUT_WARNING);
        }
    }
}

/// RC16FB-03-F on the shipped server: a storable policy whose warnings
/// would render to megabytes still has its generation observed, with a
/// visibly incomplete result that the server stored (one status write, no
/// retried oversized write); a later edit is observed and reconciles.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc17_fb03f_vap_status_stays_storable() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());

    create_policy_with(&api, "rc17-heavy", DEPLOYMENTS, heavy_validations()).await;
    let v = observed(&api, "rc17-heavy", 1).await;
    check_incomplete(&v);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(status_writes(h.audit(), "rc17-heavy"), 1);
    let generation = set_expression(&api, "rc17-heavy", "object.spec.replicas > 1").await;
    assert_eq!(generation, 2);
    let v = observed(&api, "rc17-heavy", 2).await;
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
    assert_eq!(audited_status_writes(h.audit(), "rc17-heavy", 2).await, 2);
    h.shutdown().await.unwrap();
}

/// One validation `expression` with a `message_bytes`-byte message.
pub(super) fn large_message(expression: &str, message_bytes: usize) -> Value {
    json!([{"expression": expression, "message": "m".repeat(message_bytes)}])
}

/// Above the status controller's 1,556,480-byte rendering limit, yet a
/// storable policy with room for its status.
pub(super) const LARGE_MESSAGE_BYTES: usize = 1_560_000;

/// Creates policy `name` on Deployments (`expression: true`) with the
/// longest message the server stores, to within 16 bytes: no status write
/// fits on top of it. Returns the message length.
pub(super) async fn create_largest_policy(api: &Api, name: &str) -> usize {
    create_largest_policy_with(api, name, "true").await
}

/// [`create_largest_policy`] validating `expression`.
pub(super) async fn create_largest_policy_with(api: &Api, name: &str, expression: &str) -> usize {
    let mut bytes = rk_controller_manager::vapstatus::MAX_OBJECT_BYTES;
    loop {
        let (code, v) =
            try_create_policy(api, name, DEPLOYMENTS, large_message(expression, bytes)).await;
        match code {
            201 => return bytes,
            413 => bytes -= 16,
            _ => panic!("create policy: {code} {v}"),
        }
    }
}

/// `StatusTooLarge` Events recorded for policy `name`.
pub(super) async fn too_large_events(api: &Api, name: &str) -> usize {
    let (code, v) = api.get("/api/v1/namespaces/default/events").await;
    assert_eq!(code, 200, "{v}");
    v["items"].as_array().map_or(0, |items| {
        items
            .iter()
            .filter(|e| e["reason"] == "StatusTooLarge" && e["involvedObject"]["name"] == name)
            .count()
    })
}

/// Policy `name`'s `/status` writes the server refused as too large.
pub(super) fn refused_status_writes(audit: &AuditSink, name: &str) -> usize {
    audit
        .snapshot()
        .iter()
        .filter(|r| {
            r.resource == "validatingadmissionpolicies"
                && r.subresource == "status"
                && r.name == name
                && r.status_code == 413
                && r.username == VAP_STATUS_USER
        })
        .count()
}

/// RC16FB-03-F, exact write decision on the shipped server: a valid policy
/// whose message alone passes the controller's rendering limit still has
/// every generation observed with a result (`{}` while clean, the
/// incomplete warning when a warning has no room to render), with one
/// status write each and nothing rewritten afterwards. A policy stored at
/// the object limit, with no room for any status, is never written: the
/// refused attempts are bounded, one `StatusTooLarge` Event is recorded,
/// and an edit that shrinks it reconciles.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc17_fb03f_vap_status_write_decision_is_exact() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());

    create_policy_with(
        &api,
        "rc17-large",
        DEPLOYMENTS,
        large_message("true", LARGE_MESSAGE_BYTES),
    )
    .await;
    let v = observed(&api, "rc17-large", 1).await;
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
    let generation = set_validations(
        &api,
        "rc17-large",
        large_message("object.spec.replicas > '1'", LARGE_MESSAGE_BYTES),
    )
    .await;
    assert_eq!(generation, 2);
    let v = observed(&api, "rc17-large", 2).await;
    assert_eq!(
        v["status"]["typeChecking"],
        type_checking(&[("spec.validations[0].expression", OUTPUT_WARNING)]),
        "{v}"
    );
    let rv = v["metadata"]["resourceVersion"].clone();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(status_writes(h.audit(), "rc17-large"), 2);
    let (_, v) = api.get(&format!("{VAPS}/rc17-large")).await;
    assert_eq!(v["metadata"]["resourceVersion"], rv, "{v}");

    create_largest_policy(&api, "rc17-full").await;
    eventually(
        "the unstorable status is reported",
        Duration::from_secs(20),
        || async { (too_large_events(&api, "rc17-full").await == 1).then_some(()) },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(too_large_events(&api, "rc17-full").await, 1);
    assert_eq!(status_writes(h.audit(), "rc17-full"), 0);
    let refused = refused_status_writes(h.audit(), "rc17-full");
    assert!((1..=4).contains(&refused), "{refused} refused writes");
    let (_, v) = api.get(&format!("{VAPS}/rc17-full")).await;
    assert_eq!(v["metadata"]["generation"], 1, "{v}");
    assert!(v["status"]["observedGeneration"].is_null(), "{v}");
    let generation = set_validations(&api, "rc17-full", large_message("true", 10)).await;
    let v = observed(&api, "rc17-full", generation).await;
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
    h.shutdown().await.unwrap();
}

/// Policy `name`'s `(uid, generation)`.
pub(super) async fn policy_identity(api: &Api, name: &str) -> (String, i64) {
    let (code, v) = api.get(&format!("{VAPS}/{name}")).await;
    assert_eq!(code, 200, "{v}");
    (
        v["metadata"]["uid"].as_str().unwrap().to_owned(),
        v["metadata"]["generation"].as_i64().unwrap(),
    )
}

/// `StatusTooLarge` Events about generation `generation` of the policy
/// `name` with UID `uid` (matched by involved object and message, not by
/// the Event's name).
pub(super) async fn too_large_event_count(
    api: &Api,
    name: &str,
    uid: &str,
    generation: i64,
) -> usize {
    let (code, v) = api.get("/api/v1/namespaces/default/events").await;
    assert_eq!(code, 200, "{v}");
    let needle = format!("status of generation {generation} cannot be stored");
    v["items"].as_array().map_or(0, |items| {
        items
            .iter()
            .filter(|e| {
                e["reason"] == "StatusTooLarge"
                    && e["involvedObject"]["name"] == name
                    && e["involvedObject"]["uid"] == uid
                    && e["message"]
                        .as_str()
                        .is_some_and(|m| m.starts_with(&needle))
            })
            .count()
    })
}

/// Whether a `StatusTooLarge` Event about that generation exists.
pub(super) async fn too_large_event_exists(
    api: &Api,
    name: &str,
    uid: &str,
    generation: i64,
) -> bool {
    too_large_event_count(api, name, uid, generation).await > 0
}

/// Waits for the `StatusTooLarge` Event of policy `name`'s current
/// generation.
pub(super) async fn wait_too_large_event(api: &Api, name: &str) {
    let (uid, generation) = policy_identity(api, name).await;
    eventually(
        "the StatusTooLarge Event is recorded",
        Duration::from_secs(20),
        || async {
            too_large_event_exists(api, name, &uid, generation)
                .await
                .then_some(())
        },
    )
    .await;
}

/// Shrinks policy `name` (made by [`create_largest_policy_with`] with an
/// ill-typed expression; each generation either observed or reported) by 32
/// message bytes per edit until a generation is observed, and checks that
/// it was observed by `observedGeneration` alone: the incomplete warning
/// (over 150 bytes) did not fit. Returns that generation and the policy.
pub(super) async fn shrink_to_generation_only(
    api: &Api,
    name: &str,
    expression: &str,
    mut bytes: usize,
) -> (i64, Value) {
    loop {
        let (uid, generation) = policy_identity(api, name).await;
        let observed_now = eventually(
            "the generation is observed or reported",
            Duration::from_secs(20),
            || async {
                let (_, v) = api.get(&format!("{VAPS}/{name}")).await;
                if v["status"]["observedGeneration"] == generation {
                    return Some(Some(v));
                }
                too_large_event_exists(api, name, &uid, generation)
                    .await
                    .then_some(None)
            },
        )
        .await;
        if let Some(v) = observed_now {
            assert!(
                v["status"]["typeChecking"].is_null(),
                "observedGeneration alone: {v}"
            );
            return (generation, v);
        }
        bytes -= 32;
        set_validations(api, name, large_message(expression, bytes)).await;
    }
}

/// RC16FB-03-H/I on the shipped server, durable storage:
///
/// * a policy stored at the object limit gets one `StatusTooLarge` Event
///   for its generation, still one after a server restart (the restarted
///   controller retries and finds it delivered); a new generation and a
///   recreation under the same name (new UID) each get their own;
/// * a policy whose generation fits only as `observedGeneration` alone is
///   observed with `typeChecking` absent, and the revisit its own write
///   triggers (whose result is refused again) records no Event and writes
///   nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc17_fb03i_too_large_events_are_one_per_policy_instance_and_generation() {
    let dir = TempDir::new().unwrap();
    let start = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg.enable_controllers = true;
        SingleNodeServer::start(cfg)
    };
    let h = start().await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    let bytes = create_largest_policy(&api, "rc17-ev").await;
    wait_too_large_event(&api, "rc17-ev").await;
    let (uid, _) = policy_identity(&api, "rc17-ev").await;
    assert_eq!(too_large_events(&api, "rc17-ev").await, 1);

    // FB-03-H: observedGeneration alone fits; its own update's revisit is silent.
    let gen_only_bytes =
        create_largest_policy_with(&api, "rc17-gen-only", "object.spec.replicas > '1'").await;
    let (generation, v) = shrink_to_generation_only(
        &api,
        "rc17-gen-only",
        "object.spec.replicas > '1'",
        gen_only_bytes,
    )
    .await;
    let (gen_uid, _) = policy_identity(&api, "rc17-gen-only").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (_, after) = api.get(&format!("{VAPS}/rc17-gen-only")).await;
    assert_eq!(
        after["metadata"]["resourceVersion"], v["metadata"]["resourceVersion"],
        "{after}"
    );
    assert!(after["status"]["typeChecking"].is_null(), "{after}");
    assert!(!too_large_event_exists(&api, "rc17-gen-only", &gen_uid, generation).await);
    assert_eq!(status_writes(h.audit(), "rc17-gen-only"), 1);
    h.shutdown().await.unwrap();

    // Restart: the controller retries both policies; no second Event.
    let h = start().await.unwrap();
    let api = Api::new(h.local_addr(), h.kubeconfig_path());
    eventually(
        "the restarted controller retries",
        Duration::from_secs(30),
        || async {
            (refused_status_writes(h.audit(), "rc17-ev") >= 1
                && refused_status_writes(h.audit(), "rc17-gen-only") >= 1)
                .then_some(())
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(too_large_events(&api, "rc17-ev").await, 1);
    assert!(!too_large_event_exists(&api, "rc17-gen-only", &gen_uid, generation).await);
    let (_, after) = api.get(&format!("{VAPS}/rc17-gen-only")).await;
    assert_eq!(
        after["metadata"]["resourceVersion"], v["metadata"]["resourceVersion"],
        "{after}"
    );

    // A new generation (same size) gets its own Event.
    let body = json!([{"expression": "true", "message": "n".repeat(bytes)}]);
    assert_eq!(set_validations(&api, "rc17-ev", body).await, 2);
    wait_too_large_event(&api, "rc17-ev").await;
    assert!(too_large_event_exists(&api, "rc17-ev", &uid, 1).await);
    assert_eq!(too_large_events(&api, "rc17-ev").await, 2);

    // Same name, new UID: a fresh Event.
    let (code, v) = api
        .write("DELETE", &format!("{VAPS}/rc17-ev"), "application/json", "")
        .await;
    assert_eq!(code, 200, "{v}");
    create_largest_policy(&api, "rc17-ev").await;
    let (new_uid, new_generation) = policy_identity(&api, "rc17-ev").await;
    assert_ne!(new_uid, uid);
    wait_too_large_event(&api, "rc17-ev").await;
    assert!(too_large_event_exists(&api, "rc17-ev", &new_uid, new_generation).await);
    assert_eq!(too_large_events(&api, "rc17-ev").await, 3);
    h.shutdown().await.unwrap();
}

/// RC16FB-03-H/I in the HA control plane, across two controller takeovers:
/// the full policy's one Event (recorded before the first transfer) stays
/// the only one for its UID and generation although every new term
/// retries the policy; the generation-only policy keeps its
/// `resourceVersion`, `observedGeneration` and absent `typeChecking`, and
/// no term reports it.
pub(super) async fn ha_too_large_events_across_takeovers(
    apis: &[Api],
    audits: &[&AuditSink],
    mut hand_over: impl AsyncFnMut(usize),
    first: usize,
) {
    let api = &apis[first];
    create_largest_policy(api, "rc17-ha-ev").await;
    wait_too_large_event(api, "rc17-ha-ev").await;
    let expr = "object.spec.replicas > '1'";
    let bytes = create_largest_policy_with(api, "rc17-ha-gen-only", expr).await;
    let (generation, v) = shrink_to_generation_only(api, "rc17-ha-gen-only", expr, bytes).await;
    let (uid, _) = policy_identity(api, "rc17-ha-gen-only").await;
    let rv = v["metadata"]["resourceVersion"].clone();
    for step in 1..=2 {
        let holder = (first + step) % apis.len();
        hand_over(holder).await;
        eventually(
            "the new term retries both policies",
            Duration::from_secs(30),
            || async {
                (refused_status_writes(audits[holder], "rc17-ha-ev") >= 1
                    && refused_status_writes(audits[holder], "rc17-ha-gen-only") >= 1)
                    .then_some(())
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let api = &apis[holder];
        assert_eq!(
            too_large_events(api, "rc17-ha-ev").await,
            1,
            "after takeover {step}"
        );
        let (_, after) = api.get(&format!("{VAPS}/rc17-ha-gen-only")).await;
        assert_eq!(after["metadata"]["resourceVersion"], rv, "{after}");
        assert_eq!(after["status"]["observedGeneration"], generation, "{after}");
        assert!(after["status"]["typeChecking"].is_null(), "{after}");
        assert!(!too_large_event_exists(api, "rc17-ha-gen-only", &uid, generation).await);
        assert_eq!(status_writes(audits[holder], "rc17-ha-gen-only"), 0);
    }
}
