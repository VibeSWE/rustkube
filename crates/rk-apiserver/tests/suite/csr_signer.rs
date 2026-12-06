//! `certificates.k8s.io` signer authorization (upstream `certificateapproval`
//! / `certificatesigning` admission): an `/approval` write needs `approve`
//! and a `/status` write changing the certificate or the conditions needs
//! `sign` on
//! `certificates.k8s.io` `signers/<signerName>` (or `signers/<domain>/*`),
//! on top of `update` on the subresource itself. CSR creation also verifies
//! the PKCS#10 structure and proof-of-possession signature. Also: the
//! admission snapshot serves the owner `Node` of a mirror Pod so
//! `NodeRestriction`'s owner-UID check can pass for the real Node.

use base64::Engine as _;
use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_apiserver::{ApiPipeline, Authorizer, AuthzAttributes, Decision, PipelineConfig};
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_as, json_of};

const CSRS: &str = "/apis/certificates.k8s.io/v1/certificatesigningrequests";
const SIGNER: &str = "example.com/widget-signer";

/// Everyone may do everything with CSRs (including `update` on
/// `/approval` and `/status`); `signers` grants are per user.
struct SignerGrants;

impl Authorizer for SignerGrants {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.api_group != "certificates.k8s.io" || a.resource != "signers" {
            return Decision::Allow;
        }
        let allowed = match a.identity.username.as_str() {
            "system:admin" => true,
            "approver-exact" => a.verb == "approve" && a.name == SIGNER,
            "approver-wildcard" => a.verb == "approve" && a.name == "example.com/*",
            "approver-other-domain" => a.verb == "approve" && a.name == "other.example/*",
            "signer-exact" => a.verb == "sign" && a.name == SIGNER,
            // `approve` does not imply `sign` and vice versa.
            "approver-only" => a.verb == "approve",
            _ => false,
        };
        if allowed {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new()).with_authorizer(SignerGrants)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn new_csr(api: &ApiPipeline<MvccCacher>, name: &str) -> (Value, Vec<u8>) {
    let g = rk_authn::generate_node_client_csr("n1").unwrap();
    let body = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "CertificateSigningRequest",
        "metadata": {"name": name},
        "spec": {
            "request": b64(g.csr_pem.as_bytes()),
            "signerName": SIGNER,
            "usages": ["digital signature", "client auth"],
        },
    });
    let (code, created) = json_of(call(api, Method::Post, CSRS, &body));
    assert_eq!(code, 201, "{created}");
    (created, g.public_key)
}

fn put_as(api: &ApiPipeline<MvccCacher>, user: &str, target: &str, body: &Value) -> (u16, Value) {
    let id = Identity::new(user);
    let raw = serde_json::to_vec(body).unwrap();
    json_of(call_as(
        api,
        &id,
        Method::Put,
        target,
        &raw,
        "application/json",
    ))
}

fn approved(mut csr: Value) -> Value {
    csr["status"]["conditions"] = json!([{
        "type": "Approved",
        "status": "True",
        "reason": "Test",
        "message": "approved by test",
    }]);
    csr
}

fn assert_signer_forbidden(what: &str, (code, body): (u16, Value), verb: &str) {
    assert_eq!(code, 403, "{what}: {body}");
    let msg = body["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains(verb) && msg.contains(SIGNER),
        "{what}: message must name the `{verb}` permission on {SIGNER}: {msg}"
    );
}

#[test]
fn approval_requires_approve_on_the_signer_name_or_its_domain_wildcard() {
    let api = api();
    for (user, ok) in [
        ("plain-updater", false),
        ("approver-other-domain", false),
        ("signer-exact", false),
        ("approver-exact", true),
        ("approver-wildcard", true),
    ] {
        let name = format!("csr-{user}");
        let (csr, _) = new_csr(&api, &name);
        let target = format!("{CSRS}/{name}/approval");
        let res = put_as(&api, user, &target, &approved(csr));
        if ok {
            assert_eq!(res.0, 200, "{user}: {}", res.1);
            assert_eq!(res.1["status"]["conditions"][0]["type"], "Approved");
        } else {
            assert_signer_forbidden(user, res, "approve");
            let (_, now) = json_of(call(
                &api,
                Method::Get,
                &format!("{CSRS}/{name}"),
                &Value::Null,
            ));
            assert!(
                now["status"]["conditions"]
                    .as_array()
                    .is_none_or(Vec::is_empty),
                "{user}: a refused approval must not persist: {now}"
            );
        }
    }
}

#[test]
fn issuing_a_certificate_requires_sign_on_the_signer() {
    let api = api();
    let (csr, public_key) = new_csr(&api, "to-sign");
    let (code, csr) = put_as(
        &api,
        "approver-exact",
        &format!("{CSRS}/to-sign/approval"),
        &approved(csr),
    );
    assert_eq!(code, 200, "{csr}");

    let ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig::default(),
        &rk_authn::SystemClock,
    )
    .unwrap();
    let cert = ca
        .sign_public_key(
            &rk_authn::LeafCertSpec::client("system:node:n1", vec!["system:nodes".to_owned()]),
            &public_key,
            &rk_authn::SystemClock,
        )
        .unwrap();
    let mut issued = csr.clone();
    issued["status"]["certificate"] = json!(b64(cert.cert_pem.as_bytes()));
    let status = format!("{CSRS}/to-sign/status");

    // `update` on /status alone, or `approve` without `sign`: refused.
    for user in ["plain-updater", "approver-only"] {
        assert_signer_forbidden(user, put_as(&api, user, &status, &issued), "sign");
    }
    // A condition-only /status write is a signer action too (upstream
    // `signing/admission.go`): refused without `sign`, accepted with it.
    let mut queued = csr.clone();
    queued["status"]["conditions"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type": "Pending", "status": "True", "reason": "Queued"}));
    for user in ["plain-updater", "approver-only"] {
        assert_signer_forbidden(user, put_as(&api, user, &status, &queued), "sign");
    }
    let (code, body) = put_as(&api, "signer-exact", &status, &queued);
    assert_eq!(code, 200, "{body}");
    issued["metadata"]["resourceVersion"] = body["metadata"]["resourceVersion"].clone();
    issued["status"]["conditions"] = body["status"]["conditions"].clone();
    // A /status write that changes nothing the signer owns needs no `sign`.
    let mut relabelled = body.clone();
    relabelled["metadata"]["labels"] = json!({"x": "y"});
    let (code, noop) = put_as(&api, "plain-updater", &status, &relabelled);
    assert_eq!(code, 200, "{noop}");
    issued["metadata"]["resourceVersion"] = noop["metadata"]["resourceVersion"].clone();
    // `sign` on the exact signer: issued.
    let (code, body) = put_as(&api, "signer-exact", &status, &issued);
    assert_eq!(code, 200, "{body}");
    assert!(
        body["status"]["certificate"]
            .as_str()
            .is_some_and(|c| !c.is_empty())
    );
}

/// Setting `Failed=True` (no certificate change) is a signer decision:
/// `update` on `/status` alone is refused, `sign` on the signer allows it.
#[test]
fn failing_a_request_requires_sign_on_the_signer() {
    let api = api();
    let (csr, _) = new_csr(&api, "to-fail");
    let (code, csr) = put_as(
        &api,
        "approver-exact",
        &format!("{CSRS}/to-fail/approval"),
        &approved(csr),
    );
    assert_eq!(code, 200, "{csr}");
    let mut failed = csr.clone();
    failed["status"]["conditions"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type": "Failed", "status": "True", "reason": "SignerValidationFailure"}));
    let status = format!("{CSRS}/to-fail/status");
    for user in ["plain-updater", "approver-only", "approver-exact"] {
        assert_signer_forbidden(user, put_as(&api, user, &status, &failed), "sign");
    }
    let (_, now) = json_of(call(
        &api,
        Method::Get,
        &format!("{CSRS}/to-fail"),
        &Value::Null,
    ));
    assert!(
        !now["status"]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["type"] == "Failed"),
        "a refused Failed condition must not persist: {now}"
    );
    let (code, body) = put_as(&api, "signer-exact", &status, &failed);
    assert_eq!(code, 200, "{body}");
    assert!(
        body["status"]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["type"] == "Failed" && c["status"] == "True"),
        "{body}"
    );
}

#[test]
fn create_verifies_the_pkcs10_signature() {
    let api = api();
    let g = rk_authn::generate_node_client_csr("n1").unwrap();
    // Flip one byte inside the base64 body of the PEM: still PEM, but the
    // DER (and so the self-signature) no longer verifies.
    let mut pem = g.csr_pem.into_bytes();
    let mid = pem.len() / 2;
    pem[mid] = if pem[mid] == b'A' { b'B' } else { b'A' };
    for (what, request) in [
        ("tampered", b64(&pem)),
        (
            "garbage",
            b64(b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"),
        ),
    ] {
        let body = json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "CertificateSigningRequest",
            "metadata": {"name": format!("bad-{what}")},
            "spec": {
                "request": request,
                "signerName": SIGNER,
                "usages": ["digital signature", "client auth"],
            },
        });
        let (code, b) = json_of(call(&api, Method::Post, CSRS, &body));
        assert_eq!(code, 422, "{what}: {b}");
    }
}

fn mirror_pod(name: &str, node: &str, node_uid: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": "default",
            "annotations": {"kubernetes.io/config.mirror": "mirror-hash"},
            "ownerReferences": [{
                "apiVersion": "v1",
                "kind": "Node",
                "name": node,
                "uid": node_uid,
                "controller": true,
            }],
        },
        "spec": {
            "nodeName": node,
            "containers": [{"name": "c", "image": "busybox:1.36"}],
        },
    })
}

#[test]
fn node_restriction_sees_the_owner_node_of_a_mirror_pod() {
    let api = ApiPipeline::new(MvccCacher::new()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::with_config(
            AdmissionConfig::none().with_plugin(BuiltinPlugin::NodeRestriction, true),
        )),
    });
    let (code, node) = json_of(call(
        &api,
        Method::Post,
        "/api/v1/nodes",
        &json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}}),
    ));
    assert_eq!(code, 201, "{node}");
    let uid = node["metadata"]["uid"].as_str().unwrap().to_owned();
    assert!(!uid.is_empty());
    let kubelet = Identity::new("system:node:n1").with_group("system:nodes");
    let pods = "/api/v1/namespaces/default/pods";
    let create = |body: &Value| {
        json_of(call_as(
            &api,
            &kubelet,
            Method::Post,
            pods,
            &serde_json::to_vec(body).unwrap(),
            "application/json",
        ))
    };
    // The real owner UID: admitted (the snapshot served Node n1).
    let (code, b) = create(&mirror_pod("static-ok", "n1", &uid));
    assert_eq!(code, 201, "{b}");
    // A stale / forged owner UID: refused.
    let (code, b) = create(&mirror_pod("static-bad", "n1", "00000000-dead-beef"));
    assert_eq!(code, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap_or_default()
            .contains("UID mismatch"),
        "{b}"
    );
}

/// R3a P1-5 (apiserver side): CSR `/approval` and `/status` writes that omit
/// `lastUpdateTime` (or `lastTransitionTime`) must stamp a current non-zero
/// UTC timestamp instead of persisting Go's year-one zero time, while
/// preserving explicit caller-provided timestamps.
#[test]
fn r3a_p1_5_approval_and_status_stamp_missing_last_update_time() {
    let api = api();
    let (csr, _) = new_csr(&api, "stamp-times");

    let before_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 2;

    // 1. PUT /approval with omitted lastUpdateTime & lastTransitionTime.
    let (code, approved_resp) = put_as(
        &api,
        "approver-exact",
        &format!("{CSRS}/stamp-times/approval"),
        &approved(csr),
    );
    assert_eq!(code, 200, "{approved_resp}");

    let after_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 2;

    // Verify both the PUT response and a fresh GET carry stamped non-zero times.
    let (_, fetched) = json_of(call(
        &api,
        Method::Get,
        &format!("{CSRS}/stamp-times"),
        &Value::Null,
    ));
    for (label, doc) in [
        ("approval PUT response", &approved_resp),
        ("GET after approval", &fetched),
    ] {
        let cond = &doc["status"]["conditions"][0];
        assert_eq!(cond["type"], "Approved", "{label}: {doc}");
        let lut_str = cond["lastUpdateTime"]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: lastUpdateTime must be stamped: {doc}"));
        let ltt_str = cond["lastTransitionTime"]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: lastTransitionTime must be stamped: {doc}"));
        let lut = rk_api_meta::Time::parse(lut_str).expect("valid RFC3339 lastUpdateTime");
        let ltt = rk_api_meta::Time::parse(ltt_str).expect("valid RFC3339 lastTransitionTime");
        assert!(!lut.is_zero(), "{label}: lastUpdateTime must not be zero");
        assert!(
            !ltt.is_zero(),
            "{label}: lastTransitionTime must not be zero"
        );
        assert!(
            (before_unix..=after_unix).contains(&lut.unix_seconds()),
            "{label}: lastUpdateTime {lut_str} outside [{before_unix}, {after_unix}]"
        );
        assert!(
            (before_unix..=after_unix).contains(&ltt.unix_seconds()),
            "{label}: lastTransitionTime {ltt_str} outside [{before_unix}, {after_unix}]"
        );
    }

    // 2. PUT /status adding Failed=True with omitted lastUpdateTime & lastTransitionTime.
    let mut with_failed = fetched.clone();
    with_failed["status"]["conditions"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type": "Failed",
            "status": "True",
            "reason": "SignerFailure",
            "message": "failed without timestamps",
        }));
    let (code, status_resp) = put_as(
        &api,
        "signer-exact",
        &format!("{CSRS}/stamp-times/status"),
        &with_failed,
    );
    assert_eq!(code, 200, "{status_resp}");
    let (_, fetched2) = json_of(call(
        &api,
        Method::Get,
        &format!("{CSRS}/stamp-times"),
        &Value::Null,
    ));
    let failed_cond = fetched2["status"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "Failed")
        .expect("Failed condition persisted");
    let failed_lut = rk_api_meta::Time::parse(
        failed_cond["lastUpdateTime"]
            .as_str()
            .expect("Failed lastUpdateTime must be stamped"),
    )
    .expect("valid RFC3339");
    let failed_ltt = rk_api_meta::Time::parse(
        failed_cond["lastTransitionTime"]
            .as_str()
            .expect("Failed lastTransitionTime must be stamped"),
    )
    .expect("valid RFC3339");
    assert!(!failed_lut.is_zero());
    assert!(!failed_ltt.is_zero());
    assert!(failed_lut.unix_seconds() >= before_unix);

    // 3. Explicit non-zero timestamps are preserved verbatim.
    let (csr_explicit, _) = new_csr(&api, "explicit-times");
    let explicit = "2025-02-03T04:05:06Z";
    let mut body = csr_explicit;
    body["status"]["conditions"] = json!([{
        "type": "Approved",
        "status": "True",
        "reason": "Manual",
        "lastUpdateTime": explicit,
        "lastTransitionTime": explicit,
    }]);
    let (code, resp) = put_as(
        &api,
        "approver-exact",
        &format!("{CSRS}/explicit-times/approval"),
        &body,
    );
    assert_eq!(code, 200, "{resp}");
    assert_eq!(resp["status"]["conditions"][0]["lastUpdateTime"], explicit);
    assert_eq!(
        resp["status"]["conditions"][0]["lastTransitionTime"],
        explicit
    );
}
