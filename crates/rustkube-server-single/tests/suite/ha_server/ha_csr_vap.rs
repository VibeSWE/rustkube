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
//!    reconciles (RC16FB-03-F).

use super::ha_coredns::{boot, hand_over, leading};
use super::*;
use crate::rc17_csr_vap::{
    Api, CONFUSED_WARNING, check_authenticates, check_client_cert, check_incomplete,
    create_policy_for, create_policy_with, create_widget_crd, heavy_validations, issue_client_cert,
    observed, set_expression, status_writes, type_checking,
};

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
    assert_eq!(status_writes(hs[first].audit(), "rc17-ha-policy"), 1);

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
        status_writes(hs[follower].audit(), "rc17-ha-policy"),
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
    assert_eq!(status_writes(hs[follower].audit(), "rc17-ha-heavy"), 2);

    for h in hs {
        h.shutdown().await.unwrap();
    }
}
