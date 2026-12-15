//! RC16FB-01 / RC16FB-03 in a 3-voter HA control plane, where the CSR
//! signer and the ValidatingAdmissionPolicy status controller run only in
//! the elected controller term:
//!
//! 1. an operator-approved `kubernetes.io/kube-apiserver-client` request,
//!    created and approved through a follower voter, is signed by the
//!    leader term with the cluster signing CA and authenticates as its
//!    subject on every voter;
//! 2. a policy's first generation is observed and type checked (`{}`) by
//!    the first term; after the controller Lease moves to another voter,
//!    the new term rewrites nothing for it, and an ill-typed edit's new
//!    generation is observed and type checked by the NEW term (its one
//!    status write is in the new holder's audit ring, made by the upstream
//!    controller identity, with upstream's warning; RC16FB-03-A);
//! 3. a policy on a custom resource whose CRD is not yet served is complete
//!    at `{}`; once the CRD's schema is served, the takeover's re-list does
//!    not rewrite it at the same generation (RC16FB-03-D, upstream
//!    `controller.go:147-154`): its `resourceVersion` and the new holder's
//!    status writes for it, captured before the handover, are unchanged;
//! 4. a storable policy whose warnings would render to megabytes is
//!    observed by the new term with a visibly incomplete result (one fenced
//!    status write, no retried oversized write), and a later edit
//!    reconciles (RC16FB-03-F);
//! 5. a policy whose message passes the controller's rendering limit is
//!    observed with `{}` by the first term and not rewritten by the new
//!    one, which observes its edit with the incomplete warning; a policy
//!    stored at the object limit is written by neither term (bounded
//!    refused attempts) until an edit shrinks it (RC16FB-03-F).

use super::ha_coredns::{boot, hand_over, leading};
use super::*;
use crate::AuditSink;
use crate::rc17_csr_vap::{
    Api, CONFUSED_WARNING, LARGE_MESSAGE_BYTES, OUTPUT_WARNING, audited_status_writes,
    check_authenticates, check_client_cert, check_incomplete, create_largest_policy,
    create_policy_for, create_policy_with, create_widget_crd, ha_too_large_events_across_takeovers,
    heavy_validations, issue_client_cert, large_message, observed, refused_status_writes,
    set_expression, set_validations, status_writes, type_checking,
};

const VAPS: &str = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies";

/// RC16FB-03-F before the handover: a policy whose message passes the
/// rendering limit is observed with `{}` by the first term; one stored at
/// the object limit is never written. Returns the first policy's
/// `resourceVersion`.
async fn large_policies_before_takeover(api: &Api, first: &Api) -> Value {
    create_policy_with(
        api,
        "rc17-ha-large",
        ("apps", "v1", "deployments"),
        large_message("true", LARGE_MESSAGE_BYTES),
    )
    .await;
    let v = observed(first, "rc17-ha-large", 1).await;
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
    create_largest_policy(api, "rc17-ha-full").await;
    v["metadata"]["resourceVersion"].clone()
}

/// RC16FB-03-F after the handover, the new holder's `api` and `audit`: the
/// large policy is not rewritten; its edit is observed by the new term with
/// the incomplete warning; the full policy is never written (bounded
/// refused attempts) until an edit shrinks it.
async fn large_policies_after_takeover(api: &Api, audit: &AuditSink, large_rv: &Value) {
    let (_, v) = api.get(&format!("{VAPS}/rc17-ha-large")).await;
    assert_eq!(&v["metadata"]["resourceVersion"], large_rv, "{v}");
    assert_eq!(status_writes(audit, "rc17-ha-large"), 0);
    let (_, v) = api.get(&format!("{VAPS}/rc17-ha-full")).await;
    assert!(v["status"]["observedGeneration"].is_null(), "{v}");
    assert_eq!(status_writes(audit, "rc17-ha-full"), 0);
    let refused = refused_status_writes(audit, "rc17-ha-full");
    assert!((1..=4).contains(&refused), "{refused} refused writes");

    let generation = set_validations(
        api,
        "rc17-ha-large",
        large_message("object.spec.replicas > '1'", LARGE_MESSAGE_BYTES),
    )
    .await;
    let v = observed(api, "rc17-ha-large", generation).await;
    assert_eq!(
        v["status"]["typeChecking"],
        type_checking(&[("spec.validations[0].expression", OUTPUT_WARNING)]),
        "{v}"
    );
    assert_eq!(audited_status_writes(audit, "rc17-ha-large", 1).await, 1);
    let generation = set_validations(api, "rc17-ha-full", large_message("true", 10)).await;
    let v = observed(api, "rc17-ha-full", generation).await;
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_leader_term_signs_client_csrs_and_observes_vap_generations_across_takeover() {
    let root = TempDir::new().unwrap();
    let hs = Box::pin(boot(root.path(), false)).await;
    let first = leading(&hs).unwrap();
    let follower = (first + 1) % 3;
    let api = |i: usize| Api::new(hs[i].local_addr(), hs[i].kubeconfig_path());

    // 1. Client CSR through a follower; signed by the leader term.
    let via = api(follower);
    let (cert, key) = Box::pin(issue_client_cert(
        &via.remote(),
        "rc17-ha-client",
        "rc17-carol",
        &["rc17-ha"],
    ))
    .await;
    check_client_cert(&cert, hs[0].pki().ca_cert_pem(), "rc17-carol", &["rc17-ha"]);
    for i in 0..3 {
        check_authenticates(&api(i), &cert, &key, "rc17-carol", &["rc17-ha"]).await;
    }

    // 2. Generation 1 observed by the first term.
    create_policy_for(
        &api(follower),
        "rc17-ha-policy",
        ("apps", "v1", "deployments"),
        "object.metadata.name != 'x'",
    )
    .await;
    let v = observed(&api(first), "rc17-ha-policy", 1).await;
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
    assert_eq!(
        audited_status_writes(hs[first].audit(), "rc17-ha-policy", 1).await,
        1
    );

    // 3. A policy on a kind that is not served yet: complete at `{}`.
    create_policy_for(
        &api(follower),
        "rc17-ha-widgets",
        ("rc17.example.com", "v1", "widgets"),
        "object.spec.size > 'x'",
    )
    .await;
    let v = observed(&api(first), "rc17-ha-widgets", 1).await;
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
    let widgets_rv = v["metadata"]["resourceVersion"].clone();
    // The schema becomes served (on the voter that will lead next) after
    // the result was written; a check now would warn.
    create_widget_crd(&api(follower)).await;
    let widgets_before = status_writes(hs[follower].audit(), "rc17-ha-widgets");
    let before = status_writes(hs[follower].audit(), "rc17-ha-policy");
    // 5 (first half). Policies at and past the size limits.
    let large_rv = large_policies_before_takeover(&api(follower), &api(first)).await;

    // Controller Lease moves; the new term observes the next generation.
    hand_over(&hs, follower).await;
    assert!(hs[follower].controllers_leading());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        status_writes(hs[follower].audit(), "rc17-ha-policy"),
        before,
        "the new term's re-list rewrites nothing for an observed, checked generation"
    );
    assert_eq!(
        status_writes(hs[follower].audit(), "rc17-ha-widgets"),
        widgets_before,
        "a stored `{{}}` is complete although its kind's schema is now served"
    );
    let (code, v) = api(follower)
        .get("/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/rc17-ha-widgets")
        .await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["metadata"]["resourceVersion"], widgets_rv, "{v}");
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
    let generation =
        set_expression(&api(first), "rc17-ha-policy", "object.spec.replicas > '1'").await;
    assert_eq!(generation, 2);
    let v = observed(&api(first), "rc17-ha-policy", 2).await;
    assert_eq!(
        v["status"]["typeChecking"],
        type_checking(&[("spec.validations[0].expression", CONFUSED_WARNING)]),
        "{v}"
    );
    assert_eq!(
        audited_status_writes(hs[follower].audit(), "rc17-ha-policy", before + 1).await,
        before + 1,
        "generation 2 is observed by the new controller term"
    );

    // 4. Warnings past the object size limit: stored incomplete, then an
    // edit reconciles.
    create_policy_with(
        &api(first),
        "rc17-ha-heavy",
        ("apps", "v1", "deployments"),
        heavy_validations(),
    )
    .await;
    let v = observed(&api(first), "rc17-ha-heavy", 1).await;
    check_incomplete(&v);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(status_writes(hs[follower].audit(), "rc17-ha-heavy"), 1);
    let generation = set_expression(&api(first), "rc17-ha-heavy", "object.spec.replicas > 1").await;
    assert_eq!(generation, 2);
    let v = observed(&api(follower), "rc17-ha-heavy", 2).await;
    assert_eq!(v["status"]["typeChecking"], type_checking(&[]), "{v}");
    assert_eq!(
        audited_status_writes(hs[follower].audit(), "rc17-ha-heavy", 2).await,
        2
    );

    // 5 (second half). The new term rewrites neither large policy, then
    // observes their edits.
    large_policies_after_takeover(&api(follower), hs[follower].audit(), &large_rv).await;

    for h in hs {
        h.shutdown().await.unwrap();
    }
}

/// RC16FB-03-H/I across two controller takeovers
/// ([`ha_too_large_events_across_takeovers`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_vap_status_too_large_events_across_takeovers() {
    let root = TempDir::new().unwrap();
    let hs = Box::pin(boot(root.path(), false)).await;
    let first = leading(&hs).unwrap();
    {
        let apis: Vec<Api> = hs
            .iter()
            .map(|h| Api::new(h.local_addr(), h.kubeconfig_path()))
            .collect();
        let audits: Vec<&AuditSink> = hs.iter().map(|h| &**h.audit()).collect();
        Box::pin(ha_too_large_events_across_takeovers(
            &apis,
            &audits,
            async |to| hand_over(&hs, to).await,
            first,
        ))
        .await;
    }
    for h in hs {
        h.shutdown().await.unwrap();
    }
}
