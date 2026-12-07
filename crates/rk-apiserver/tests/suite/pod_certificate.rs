//! `PodCertificateRequest` / `ClusterTrustBundle` API hardening and the
//! conformance ledger's `Projected PodCertificate` validations:
//!
//! * Pod creation rejects a `podCertificate` projection whose
//!   `maxExpirationSeconds` is below 1h or above 91d (24h for
//!   `kubernetes.io/` signers), and malformed `userAnnotations`.
//! * `PodCertificateRequest` creation requires a self-signed stub PKCS#10
//!   request (proof of possession); `userAnnotations` copied into
//!   `spec.unverifiedUserAnnotations` round-trip.
//! * Every `/status` write needs `sign` on `signers/<signerName>`; an issued
//!   chain must certify the stub key with matching `notBefore` / `notAfter`,
//!   a lifetime within `[1h, maxExpirationSeconds]` and `beginRefreshAt`
//!   inside it, and a decided request is immutable.
//! * Publishing a `ClusterTrustBundle` for a signer needs `attest` on it
//!   (upstream `ClusterTrustBundleAttest`); spec-preserving updates do not.

use base64::Engine as _;
use rk_apiserver::{ApiPipeline, Authorizer, AuthzAttributes, Decision};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, LeafKeyUsage, SystemClock};
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_as, json_of};

const SIGNER: &str = "example.com/mtls";
const PODS: &str = "/api/v1/namespaces/ns/pods";
const PCRS: &str = "/apis/certificates.k8s.io/v1/namespaces/ns/podcertificaterequests";
const CTBS: &str = "/apis/certificates.k8s.io/v1/clustertrustbundles";

/// Everything is allowed except `signers` verbs, which are per user.
struct SignerGrants;

impl Authorizer for SignerGrants {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.api_group != "certificates.k8s.io" || a.resource != "signers" {
            return Decision::Allow;
        }
        let allowed = match a.identity.username.as_str() {
            "system:admin" => true,
            "signer" => a.verb == "sign" && a.name == SIGNER,
            "attester" => a.verb == "attest" && a.name == SIGNER,
            "domain-attester" => a.verb == "attest" && a.name == "example.com/*",
            _ => false,
        };
        if allowed {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

type Api = ApiPipeline<MvccCacher>;

fn api() -> Api {
    ApiPipeline::new(MvccCacher::new()).with_authorizer(SignerGrants)
}

fn req(a: &Api, m: Method, p: &str, body: &Value) -> (u16, Value) {
    json_of(call(a, m, p, body))
}

fn req_as(a: &Api, user: &str, m: Method, p: &str, body: &Value) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    json_of(call_as(
        a,
        &Identity::new(user),
        m,
        p,
        &raw,
        "application/json",
    ))
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn rfc3339(secs: i64) -> String {
    let mut out = Vec::new();
    rk_api_meta::Time::from_unix_seconds(secs).write_rfc3339(&mut out);
    String::from_utf8(out).unwrap()
}

fn cert_pod(name: &str, projection: &Value) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name},
        "spec": {
            "containers": [{"name": "c", "image": "busybox",
                            "volumeMounts": [{"name": "creds", "mountPath": "/var/run/creds"}]}],
            "volumes": [{"name": "creds", "projected": {"sources": [{"podCertificate": projection}]}}]
        }
    })
}

fn projection(max_expiration: Option<i64>) -> Value {
    let mut p = json!({
        "signerName": SIGNER,
        "keyType": "ED25519",
        "credentialBundlePath": "creds.pem",
        "userAnnotations": {"spiffe.example.com/path": "/ns/ns/sa/default"}
    });
    if let Some(m) = max_expiration {
        p["maxExpirationSeconds"] = json!(m);
    }
    p
}

#[test]
fn pod_creation_enforces_pod_certificate_max_expiration_seconds_bounds() {
    let a = api();
    // Conformance: unset (24h default on the request), exactly 1h and exactly 91d are fine.
    for (i, max) in [None, Some(3600), Some(86_400), Some(7_862_400)]
        .into_iter()
        .enumerate()
    {
        let (c, body) = req(
            &a,
            Method::Post,
            PODS,
            &cert_pod(&format!("ok-{i}"), &projection(max)),
        );
        assert_eq!(c, 201, "{max:?}: {body}");
    }
    // Conformance: `< 1h` and `> 91d` are rejected at Pod creation.
    for (i, max) in [3599, 7_862_401, 0, -5].into_iter().enumerate() {
        let (c, body) = req(
            &a,
            Method::Post,
            PODS,
            &cert_pod(&format!("bad-{i}"), &projection(Some(max))),
        );
        assert_eq!(c, 422, "{max}: {body}");
        let causes = body["details"]["causes"].to_string();
        assert!(
            causes.contains("podCertificate.maxExpirationSeconds"),
            "{max}: {body}"
        );
    }
    // `kubernetes.io/` signers are capped at 24h.
    let mut k8s = projection(Some(86_401));
    k8s["signerName"] = json!("kubernetes.io/kube-apiserver-client-pod");
    let (c, body) = req(&a, Method::Post, PODS, &cert_pod("bad-k8s", &k8s));
    assert_eq!(c, 422, "{body}");
    // Malformed `userAnnotations` keys are rejected too.
    let mut bad_ann = projection(None);
    bad_ann["userAnnotations"] = json!({"not a key!": "v"});
    let (c, body) = req(&a, Method::Post, PODS, &cert_pod("bad-ann", &bad_ann));
    assert_eq!(c, 422, "{body}");
    assert!(
        body["details"]["causes"]
            .to_string()
            .contains("podCertificate.userAnnotations"),
        "{body}"
    );
}

/// Every key type Pod validation accepts is generated by the kubelet's
/// `rk_authn::generate_stub_pkcs10_request`, identified back from the stub
/// and accepted on a `PodCertificateRequest`; every other upstream key type
/// is refused by Pod validation AND by the generator (zero mismatch).
#[test]
fn pod_certificate_key_types_match_the_generator_exactly() {
    let a = api();
    let upstream = [
        "RSA3072",
        "RSA4096",
        "ECDSAP256",
        "ECDSAP384",
        "ECDSAP521",
        "ED25519",
        "BOGUS",
    ];
    for (i, key_type) in upstream.into_iter().enumerate() {
        let mut p = projection(None);
        p["keyType"] = json!(key_type);
        let (c, body) = req(&a, Method::Post, PODS, &cert_pod(&format!("kt-{i}"), &p));
        let generated = rk_authn::generate_stub_pkcs10_request(key_type);
        let supported = rk_authn::POD_CERTIFICATE_KEY_TYPES.contains(&key_type);
        assert_eq!(generated.is_ok(), supported, "{key_type}");
        if !supported {
            assert_eq!(c, 422, "{key_type}: {body}");
            assert!(body.to_string().contains("keyType"), "{body}");
            continue;
        }
        assert_eq!(c, 201, "{key_type}: {body}");
        let stub = generated.unwrap();
        assert_eq!(
            rk_authn::pkcs10_pod_certificate_key_type(&stub.csr_der).unwrap(),
            key_type
        );
        let (c, body) = req(
            &a,
            Method::Post,
            PCRS,
            &pcr_body(&format!("kt-{i}"), &stub.csr_der, None),
        );
        assert_eq!(c, 201, "{key_type}: {body}");
    }
}

fn pcr_body(name: &str, stub_der: &[u8], max: Option<i64>) -> Value {
    let mut b = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "PodCertificateRequest",
        "metadata": {"name": name},
        "spec": {
            "signerName": SIGNER,
            "podName": "app-1",
            "podUID": "pod-uid-1",
            "serviceAccountName": "default",
            "serviceAccountUID": "sa-uid-1",
            "nodeName": "node-1",
            "nodeUID": "node-uid-1",
            "stubPKCS10Request": b64(stub_der),
            "unverifiedUserAnnotations": {"spiffe.example.com/path": "/ns/ns/sa/default"}
        }
    });
    if let Some(m) = max {
        b["spec"]["maxExpirationSeconds"] = json!(m);
    }
    b
}

/// A created request plus the key its stub proves.
fn new_pcr(a: &Api, name: &str, max: Option<i64>) -> (Value, Vec<u8>) {
    let stub = rk_authn::generate_stub_pkcs10_request("ECDSAP256").unwrap();
    let public_key = rk_authn::verify_pkcs10_der(&stub.csr_der).unwrap();
    let (c, created) = req(a, Method::Post, PCRS, &pcr_body(name, &stub.csr_der, max));
    assert_eq!(c, 201, "{created}");
    (created, public_key)
}

/// `pcr` with an issued status for `public_key`, `validity` seconds long.
fn issued(ca: &ClusterCa, pcr: &Value, public_key: &[u8], validity: u64) -> Value {
    let mut spec = LeafCertSpec::server(
        "/ns/ns/sa/default",
        vec!["app-1.ns.pod".to_owned()],
        Vec::new(),
    );
    spec.usages = LeafKeyUsage::ClientAndServerAuth;
    spec.not_before_skew_secs = 0;
    spec.validity_secs = validity;
    let leaf = ca.sign_public_key(&spec, public_key, &SystemClock).unwrap();
    let mut out = pcr.clone();
    out["status"] = json!({
        "certificateChain": leaf.cert_pem,
        "notBefore": rfc3339(leaf.not_before_unix),
        "beginRefreshAt": rfc3339(leaf.not_before_unix + 1800),
        "notAfter": rfc3339(leaf.not_after_unix),
        "conditions": [{
            "type": "Issued", "status": "True", "reason": "Issued", "message": "issued",
            "lastTransitionTime": rfc3339(leaf.not_before_unix)
        }]
    });
    out
}

fn status_path(name: &str) -> String {
    format!("{PCRS}/{name}/status")
}

#[test]
fn pod_certificate_request_create_requires_proof_of_possession() {
    let a = api();
    // Garbage, a truncated stub and a stub with a broken signature all fail.
    let stub = rk_authn::generate_stub_pkcs10_request("ED25519").unwrap();
    let mut forged = stub.csr_der.clone();
    if let Some(last) = forged.last_mut() {
        *last ^= 0x01;
    }
    let truncated = stub.csr_der.get(..stub.csr_der.len() / 2).unwrap().to_vec();
    for (i, der) in [vec![1_u8, 2, 3], truncated, forged]
        .into_iter()
        .enumerate()
    {
        let (c, body) = req(
            &a,
            Method::Post,
            PCRS,
            &pcr_body(&format!("bad-{i}"), &der, None),
        );
        assert_eq!(c, 422, "{body}");
        assert!(
            body["details"]["causes"]
                .to_string()
                .contains("spec.stubPKCS10Request"),
            "{body}"
        );
    }
    // A genuine stub is accepted; the defaulted lifetime and the user
    // annotations (SPIFFE path) round-trip.
    let (c, created) = req(
        &a,
        Method::Post,
        PCRS,
        &pcr_body("good", &stub.csr_der, None),
    );
    assert_eq!(c, 201, "{created}");
    assert_eq!(created["spec"]["maxExpirationSeconds"], 86_400);
    assert_eq!(
        created["spec"]["unverifiedUserAnnotations"]["spiffe.example.com/path"],
        "/ns/ns/sa/default"
    );
    let mut bad_ann = pcr_body("bad-ann", &stub.csr_der, None);
    bad_ann["spec"]["unverifiedUserAnnotations"] = json!({"not a key!": "v"});
    assert_eq!(req(&a, Method::Post, PCRS, &bad_ann).0, 422);
}

#[test]
fn pod_certificate_request_status_needs_sign_and_a_matching_leaf() {
    let a = api();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();

    // `update` on `/status` alone is not enough: issuing needs `sign`.
    let (pcr, key) = new_pcr(&a, "authz", Some(7200));
    let body = issued(&ca, &pcr, &key, 7200);
    for user in ["plain-updater", "attester"] {
        let (c, err) = req_as(&a, user, Method::Put, &status_path("authz"), &body);
        assert_eq!(c, 403, "{user}: {err}");
        assert!(
            err["message"].as_str().unwrap_or("").contains(SIGNER),
            "{err}"
        );
    }
    // Denying is a decision too.
    let mut denied = pcr.clone();
    denied["status"] = json!({"conditions": [{"type": "Denied", "status": "True",
        "reason": "Nope", "message": "no", "lastTransitionTime": rfc3339(1_800_000_000)}]});
    assert_eq!(
        req_as(
            &a,
            "plain-updater",
            Method::Put,
            &status_path("authz"),
            &denied
        )
        .0,
        403
    );
    let (c, ok) = req_as(&a, "signer", Method::Put, &status_path("authz"), &body);
    assert_eq!(c, 200, "{ok}");
    // Decided: the status can no longer change, even for the signer.
    let again = issued(&ca, &ok, &key, 7200);
    let (c, err) = req_as(&a, "signer", Method::Put, &status_path("authz"), &again);
    assert_eq!(c, 422, "{err}");

    // The leaf must certify the stub's key (the CA's own certificate does not).
    let (pcr, _key) = new_pcr(&a, "wrong-key", Some(7200));
    let other_key = rk_authn::verify_pkcs10_der(
        &rk_authn::generate_stub_pkcs10_request("ECDSAP256")
            .unwrap()
            .csr_der,
    )
    .unwrap();
    let wrong = issued(&ca, &pcr, &other_key, 7200);
    let (c, err) = req(&a, Method::Put, &status_path("wrong-key"), &wrong);
    assert_eq!(c, 422, "{err}");
    assert!(err.to_string().contains("stubPKCS10Request"), "{err}");
    let mut ca_as_leaf = pcr.clone();
    ca_as_leaf["status"]["certificateChain"] = json!(ca.cert_pem());
    assert_eq!(
        req(&a, Method::Put, &status_path("wrong-key"), &ca_as_leaf).0,
        422
    );

    // Lifetime: above maxExpirationSeconds or below 1h is refused.
    let (pcr, key) = new_pcr(&a, "too-long", Some(3600));
    let (c, err) = req(
        &a,
        Method::Put,
        &status_path("too-long"),
        &issued(&ca, &pcr, &key, 7200),
    );
    assert_eq!(c, 422, "{err}");
    let (pcr, key) = new_pcr(&a, "too-short", Some(7200));
    let mut short = issued(&ca, &pcr, &key, 1800);
    // Keep beginRefreshAt inside the (short) window: only the lifetime is wrong.
    short["status"]["beginRefreshAt"] = short["status"]["notBefore"].clone();
    assert_eq!(
        req(&a, Method::Put, &status_path("too-short"), &short).0,
        422
    );

    // Times must be present and match the leaf.
    let (pcr, key) = new_pcr(&a, "times", Some(7200));
    let good = issued(&ca, &pcr, &key, 7200);
    let mut missing = good.clone();
    missing["status"]
        .as_object_mut()
        .unwrap()
        .remove("notAfter");
    assert_eq!(req(&a, Method::Put, &status_path("times"), &missing).0, 422);
    let mut skewed = good.clone();
    skewed["status"]["notBefore"] = json!(rfc3339(1_000_000_000));
    assert_eq!(req(&a, Method::Put, &status_path("times"), &skewed).0, 422);
    let mut refresh_after_expiry = good.clone();
    refresh_after_expiry["status"]["beginRefreshAt"] = json!(rfc3339(4_000_000_000));
    assert_eq!(
        req(
            &a,
            Method::Put,
            &status_path("times"),
            &refresh_after_expiry
        )
        .0,
        422
    );
    // Issued and Denied at once is contradictory.
    let mut both = good.clone();
    both["status"]["conditions"].as_array_mut().unwrap().push(
        json!({"type": "Denied", "status": "True", "reason": "X", "message": "x",
                     "lastTransitionTime": rfc3339(1_800_000_000)}),
    );
    assert_eq!(req(&a, Method::Put, &status_path("times"), &both).0, 422);
    // `Issued=True` iff a certificateChain is present.
    let mut issued_without_chain = good.clone();
    issued_without_chain["status"] = json!({"conditions": good["status"]["conditions"].clone()});
    let (c, err) = req(
        &a,
        Method::Put,
        &status_path("times"),
        &issued_without_chain,
    );
    assert_eq!(c, 422, "{err}");
    assert!(err.to_string().contains("status.certificateChain"), "{err}");
    let mut chain_without_issued = good.clone();
    chain_without_issued["status"]["conditions"] = json!([]);
    let (c, err) = req(
        &a,
        Method::Put,
        &status_path("times"),
        &chain_without_issued,
    );
    assert_eq!(c, 422, "{err}");
    assert!(err.to_string().contains("status.conditions"), "{err}");
    let (c, ok) = req(&a, Method::Put, &status_path("times"), &good);
    assert_eq!(c, 200, "{ok}");

    // A denied request can never be issued afterwards.
    let (pcr, key) = new_pcr(&a, "denied", Some(7200));
    let mut deny = pcr.clone();
    deny["status"] = json!({"conditions": [{"type": "Denied", "status": "True",
        "reason": "Nope", "message": "no", "lastTransitionTime": rfc3339(1_800_000_000)}]});
    let (c, denied) = req(&a, Method::Put, &status_path("denied"), &deny);
    assert_eq!(c, 200, "{denied}");
    let late = issued(&ca, &denied, &key, 7200);
    assert_eq!(req(&a, Method::Put, &status_path("denied"), &late).0, 422);
}

#[test]
fn pod_certificate_request_kubernetes_signer_lifetime_is_capped_at_24h() {
    let a = api();
    let stub = rk_authn::generate_stub_pkcs10_request("ECDSAP256").unwrap();
    let kube = |name: &str, max: i64| {
        let mut b = pcr_body(name, &stub.csr_der, Some(max));
        b["spec"]["signerName"] = json!("kubernetes.io/pod-mtls");
        b
    };
    let (c, err) = req(&a, Method::Post, PCRS, &kube("kube-too-long", 86_401));
    assert_eq!(c, 422, "{err}");
    assert!(
        err.to_string().contains("spec.maxExpirationSeconds"),
        "{err}"
    );
    let (c, ok) = req(&a, Method::Post, PCRS, &kube("kube-24h", 86_400));
    assert_eq!(c, 201, "{ok}");
    // Non-kubernetes.io signers keep the 91-day ceiling.
    let (c, ok) = req(
        &a,
        Method::Post,
        PCRS,
        &pcr_body("custom-48h", &stub.csr_der, Some(172_800)),
    );
    assert_eq!(c, 201, "{ok}");
}

fn ctb_body(name: &str, signer: Option<&str>, pem: &str) -> Value {
    let mut b = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "ClusterTrustBundle",
        "metadata": {"name": name},
        "spec": {"trustBundle": pem}
    });
    if let Some(s) = signer {
        b["spec"]["signerName"] = json!(s);
    }
    b
}

#[test]
fn cluster_trust_bundle_publication_requires_attest_on_the_signer() {
    let a = api();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let other = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let pem = ca.cert_pem();

    // Without `attest`, nobody may publish trust anchors for the signer.
    for user in ["plain-creator", "signer"] {
        let (c, err) = req_as(
            &a,
            user,
            Method::Post,
            CTBS,
            &ctb_body(&format!("example.com:mtls:{user}"), Some(SIGNER), pem),
        );
        assert_eq!(c, 403, "{user}: {err}");
        assert!(
            err["message"].as_str().unwrap_or("").contains("attest"),
            "{err}"
        );
    }
    // Exact and domain-wildcard `attest` grants both work.
    for user in ["attester", "domain-attester"] {
        let (c, body) = req_as(
            &a,
            user,
            Method::Post,
            CTBS,
            &ctb_body(&format!("example.com:mtls:{user}"), Some(SIGNER), pem),
        );
        assert_eq!(c, 201, "{user}: {body}");
    }
    // Signer-less bundles need no signer permission.
    let (c, body) = req_as(
        &a,
        "plain-creator",
        Method::Post,
        CTBS,
        &ctb_body("plain", None, pem),
    );
    assert_eq!(c, 201, "{body}");

    // Updates: changing the trust anchors needs `attest`, and so does a
    // label-only change (projections select bundles by label, so labels
    // decide which anchors reach Pods); a spec- and label-preserving update
    // (finalizers, annotations) does not.
    let target = format!("{CTBS}/example.com:mtls:attester");
    let (_, live) = req(&a, Method::Get, &target, &Value::Null);
    let mut relabel = live.clone();
    relabel["metadata"]["labels"] = json!({"app": "mtls"});
    let (c, err) = req_as(&a, "plain-updater", Method::Put, &target, &relabel);
    assert_eq!(c, 403, "{err}");
    assert!(
        err["message"].as_str().unwrap_or("").contains("attest"),
        "{err}"
    );
    let (c, relabelled) = req_as(&a, "attester", Method::Put, &target, &relabel);
    assert_eq!(c, 200, "{relabelled}");
    let mut annotate = relabelled.clone();
    annotate["metadata"]["annotations"] = json!({"note": "x"});
    let (c, relabelled) = req_as(&a, "plain-updater", Method::Put, &target, &annotate);
    assert_eq!(c, 200, "{relabelled}");
    let mut swap = relabelled.clone();
    swap["spec"]["trustBundle"] = json!(other.cert_pem());
    let (c, err) = req_as(&a, "plain-updater", Method::Put, &target, &swap);
    assert_eq!(c, 403, "{err}");
    let (c, ok) = req_as(&a, "attester", Method::Put, &target, &swap);
    assert_eq!(c, 200, "{ok}");
}

#[test]
fn cluster_trust_bundle_rejects_end_entity_certificates() {
    let a = api();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let key = rk_authn::verify_pkcs10_der(
        &rk_authn::generate_stub_pkcs10_request("ECDSAP256")
            .unwrap()
            .csr_der,
    )
    .unwrap();
    let mut spec = LeafCertSpec::server("leaf", vec!["leaf.example".to_owned()], Vec::new());
    spec.not_before_skew_secs = 0;
    spec.validity_secs = 7200;
    let leaf = ca.sign_public_key(&spec, &key, &SystemClock).unwrap();
    assert!(
        !rk_authn::parse_certificate(
            &rk_authn::decode_pem_all(&leaf.cert_pem, "CERTIFICATE").unwrap()[0]
        )
        .unwrap()
        .is_ca()
    );
    // A valid X.509 end-entity certificate is not a trust anchor: 422, alone
    // or mixed into an otherwise valid bundle.
    for (name, pem) in [
        ("leaf-only", leaf.cert_pem.clone()),
        ("mixed", format!("{}\n{}", ca.cert_pem(), leaf.cert_pem)),
    ] {
        let (c, err) = req(&a, Method::Post, CTBS, &ctb_body(name, None, &pem));
        assert_eq!(c, 422, "{name}: {err}");
        assert!(err.to_string().contains("not a CA certificate"), "{err}");
    }
    // The CA certificate itself is accepted, but swapping a leaf in later is not.
    let (c, created) = req(
        &a,
        Method::Post,
        CTBS,
        &ctb_body("ca-only", None, ca.cert_pem()),
    );
    assert_eq!(c, 201, "{created}");
    let mut swap = created.clone();
    swap["spec"]["trustBundle"] = json!(leaf.cert_pem);
    let (c, err) = req(&a, Method::Put, &format!("{CTBS}/ca-only"), &swap);
    assert_eq!(c, 422, "{err}");
}
