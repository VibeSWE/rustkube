//! RC16FB-01 in a 3-voter HA control plane, where the CSR signer runs only
//! in the elected controller term: an operator-approved
//! `kubernetes.io/kube-apiserver-client` request, created and approved
//! through a follower voter, is signed by the leader term with the cluster
//! signing CA and authenticates as its subject on every voter.

use super::ha_coredns::{boot, leading};
use super::*;
use crate::rc17_csr_vap::{Api, check_authenticates, check_client_cert, issue_client_cert};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_leader_term_signs_client_csrs() {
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

    for h in hs {
        h.shutdown().await.unwrap();
    }
}
