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
//!    controller identity, with upstream's warning; RC16FB-03-A).

use super::ha_coredns::{boot, hand_over, leading};
use super::*;
use crate::rc17_csr_vap::{
    Api, CONFUSED_WARNING, check_authenticates, check_client_cert, create_policy_for,
    issue_client_cert, observed, set_expression, status_writes, type_checking,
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

    // Controller Lease moves; the new term observes the next generation.
    hand_over(&hs, follower).await;
    assert!(hs[follower].controllers_leading());
    let before = status_writes(hs[follower].audit(), "rc17-ha-policy");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        status_writes(hs[follower].audit(), "rc17-ha-policy"),
        before,
        "the new term's re-list rewrites nothing for an observed, checked generation"
    );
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

    for h in hs {
        h.shutdown().await.unwrap();
    }
}
