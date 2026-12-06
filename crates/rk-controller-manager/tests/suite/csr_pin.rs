//! Astra R8 P1-1 regression: [`pin_installed_certificate`] binds its
//! `ownerGeneration` and `resourceVersion` checks to ONE fetched snapshot.

use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock};
use rk_client_api::{CreateOptions, GetOptions, RequestContext};
use rk_controller_manager::csr::{
    CLAIM_NAMESPACE, NodeClaim, PinError, PinRequest, claim_name, pin_installed_certificate,
};

use super::*;

fn unix_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// The pin's GET reads the claim at generation 3 (`rv_read`) and is held;
/// meanwhile a takeover advances the claim to generation 4 at `rv_next`,
/// which is exactly the `resourceVersion` the caller supplied. The
/// generation check passes against the stale snapshot and the caller's
/// revision matches the store, so pinning must still refuse (`Conflict`):
/// the fetched revision differs from the caller's. Generation 4 is never
/// overwritten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_rejects_a_snapshot_whose_revision_differs_from_the_callers() {
    let server = FakeServer::new();
    make_ns(&server, CLAIM_NAMESPACE).await;
    let ctx = RequestContext::default();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let key = rk_authn::generate_node_client_csr("node-p").unwrap();
    let spec = LeafCertSpec::client("system:node:node-p", vec!["system:nodes".to_owned()])
        .with_validity_secs(3600);
    let cert = ca
        .sign_public_key(&spec, &key.public_key, &SystemClock)
        .unwrap()
        .cert_pem;
    let now = unix_now();
    let name = claim_name("node-p").unwrap();
    let gen3 = NodeClaim {
        node: "node-p".to_owned(),
        csr_uid: "uid-3".to_owned(),
        expires_at: now + 3600,
        claimed_at: now - 60,
        owner_generation: 3,
        owner_public_key: String::new(),
        cert_fingerprints: Vec::new(),
        fingerprints_tracked: false,
        legacy_owner_migration_pending: true,
        issued_recoveries: BTreeMap::new(),
    };
    let created = server
        .create_typed(
            &ctx,
            &Kube(gen3.to_config_map(&name)),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let rv_read = created.0.metadata.resource_version.clone();
    let rv_next = (rv_read.parse::<u64>().unwrap() + 1).to_string();
    let gen4 = NodeClaim {
        csr_uid: "uid-4".to_owned(),
        owner_generation: 4,
        ..gen3.clone()
    };
    let (read, deliver) = server.pause_get_response("", "configmaps", &name);
    let req = PinRequest {
        node: "node-p",
        certificate: cert.as_bytes(),
        cluster_ca_pem: Some(ca.cert_pem()),
        expected_owner_generation: 3,
        expected_resource_version: &rv_next,
    };
    let takeover = async {
        read.notified().await;
        let mut cm = Kube(gen4.to_config_map(&name));
        cm.0.metadata = created.0.metadata.clone();
        let taken = server
            .update_typed(&ctx, &cm, &UpdateOptions::default())
            .await
            .unwrap();
        assert_eq!(taken.0.metadata.resource_version, rv_next);
        deliver.notify_one();
    };
    let (r, ()) = tokio::join!(
        Box::pin(pin_installed_certificate(&server, &ctx, &req, now)),
        takeover
    );
    assert_eq!(
        r,
        Err(PinError::Conflict {
            expected: rv_next.clone()
        })
    );
    let stored: Kube<ConfigMap> = server
        .get_typed(
            &ctx,
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &name,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(stored.0.metadata.resource_version, rv_next, "no write");
    assert_eq!(NodeClaim::from_config_map(&stored.0), Some(gen4));
}
