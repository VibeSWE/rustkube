//! Astra R8 P1-1 regression: [`pin_installed_certificate`] binds its
//! `ownerGeneration` and `resourceVersion` checks to ONE fetched snapshot.

use std::future::Future;

use rk_api_certificates::{
    CertificateSigningRequest, CertificateSigningRequestCondition, CertificateSigningRequestSpec,
};
use rk_api_meta::Time;
use rk_authn::csr::usages;
use rk_authn::{
    CaBootstrapConfig, ClusterCa, EXTRA_CLIENT_CERT_PUBKEY_SHA256, EXTRA_CLIENT_CERT_SHA256,
    FixedClock, KeyUsageBits, LeafCertSpec, SIGNER_KUBE_APISERVER_CLIENT,
    SIGNER_KUBE_APISERVER_CLIENT_KUBELET, SystemClock, decode_pem_all, generate_node_client_csr,
    parse_certificate, public_key_sha256_hex, sha256_hex,
};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions, ListOptions,
    ListResult, PatchBody, PatchOptions, RawObject, RequestContext, WatchOptions,
};
use rk_controller_manager::csr::{
    ApprovedServingSans, CLAIM_KEY_APPROVED_SERVING_SANS, CLAIM_NAMESPACE, CertFingerprint,
    ClaimIssuer, CsrControllerConfig, CsrObj, ExtendOutcome, IssuedRecord, MAX_CLAIM_FINGERPRINTS,
    NodeClaim, PinError, PinRequest, REASON_NODE_IDENTITY_CLAIMED, REASON_SERVING_RENEWAL,
    ReconcileOutcome, SignOutcome, claim_name, extend_claim, is_approved,
    pin_installed_certificate, reconcile_csr_at, reconcile_csr_outcome_at, request_sha256,
    sign_request,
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

/// Astra R9 P1-1: backfill on a full claim (`MAX_CLAIM_FINGERPRINTS` live
/// entries) extends `expiresAt` and updates an already-present fingerprint in
/// place, prunes expired entries before deciding whether a free slot exists,
/// and NEVER evicts any live fingerprint (such as a shorter-lived pinned cert).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backfill_at_capacity_never_evicts_live_fingerprints() {
    let server = FakeServer::new();
    make_ns(&server, CLAIM_NAMESPACE).await;
    let ctx = RequestContext::default();
    let now = 10_000_i64;
    let name = claim_name("node-bf-unit").unwrap();
    let pinned_fp = format!("{:064x}", 0xaa_u64);
    let evicted_fp = format!("{:064x}", 0xbb_u64);
    let mut full = NodeClaim {
        node: "node-bf-unit".to_owned(),
        csr_uid: "uid-1".to_owned(),
        expires_at: now + 5_000,
        claimed_at: now - 500,
        owner_generation: 1,
        owner_public_key: String::new(),
        cert_fingerprints: std::iter::once(CertFingerprint {
            sha256: pinned_fp.clone(),
            not_after: now + 100, // expires earliest!
        })
        .chain((1..MAX_CLAIM_FINGERPRINTS).map(|i| CertFingerprint {
            sha256: format!("{i:064x}"),
            not_after: now + 1_000 + i64::try_from(i).unwrap(),
        }))
        .collect(),
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    server
        .create_typed(
            &ctx,
            &Kube(full.to_config_map(&name)),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    // 1. Backfill for a missing evicted CSR with a later expiry: extends
    // `expires_at` but MUST NOT evict the shorter-lived pinned fingerprint.
    let issuer = ClaimIssuer::Backfill {
        csr_uid: "evicted-csr",
        key_hex: "",
        created: now - 100,
    };
    let evicted_rec = IssuedRecord {
        fingerprint: CertFingerprint {
            sha256: evicted_fp.clone(),
            not_after: now + 9_000,
        },
        issued: None,
    };
    let out = Box::pin(extend_claim(
        &server,
        &ctx,
        "node-bf-unit",
        issuer,
        Some(&evicted_rec),
        now + 9_000,
        now,
    ))
    .await;
    assert_eq!(out, ExtendOutcome::Covered);
    let stored: Kube<ConfigMap> = server
        .get_typed(
            &ctx,
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &name,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let after = NodeClaim::from_config_map(&stored.0).unwrap();
    assert_eq!(after.expires_at, now + 9_000);
    assert_eq!(after.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    assert!(
        after.has_fingerprint(&pinned_fp),
        "backfill must never evict an existing live fingerprint"
    );
    assert!(!after.has_fingerprint(&evicted_fp));

    // 2. Backfill for an already-present fingerprint updates its expiry in
    // place without evicting any live fingerprint.
    let existing_fp = format!("{:064x}", 1_usize);
    let update_rec = IssuedRecord {
        fingerprint: CertFingerprint {
            sha256: existing_fp.clone(),
            not_after: now + 9_500,
        },
        issued: None,
    };
    assert_eq!(
        Box::pin(extend_claim(
            &server,
            &ctx,
            "node-bf-unit",
            issuer,
            Some(&update_rec),
            now + 9_500,
            now,
        ))
        .await,
        ExtendOutcome::Covered
    );
    let stored2: Kube<ConfigMap> = server
        .get_typed(
            &ctx,
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &name,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let after2 = NodeClaim::from_config_map(&stored2.0).unwrap();
    assert!(after2.has_fingerprint(&pinned_fp));
    assert_eq!(after2.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    assert_eq!(
        after2
            .cert_fingerprints
            .iter()
            .find(|f| f.sha256 == existing_fp)
            .map(|f| f.not_after),
        Some(now + 9_500)
    );

    // 3. Once one existing fingerprint is expired at `now`, backfill prunes it
    // and inserts the missing fingerprint into the freed slot.
    full = after2;
    if let Some(last) = full.cert_fingerprints.last_mut() {
        last.not_after = now - 1;
    }
    let mut cm = Kube(full.to_config_map(&name));
    cm.0.metadata = stored2.0.metadata.clone();
    server
        .update_typed(&ctx, &cm, &UpdateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        Box::pin(extend_claim(
            &server,
            &ctx,
            "node-bf-unit",
            issuer,
            Some(&evicted_rec),
            now + 9_000,
            now,
        ))
        .await,
        ExtendOutcome::Covered
    );
    let stored3: Kube<ConfigMap> = server
        .get_typed(
            &ctx,
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &name,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let after3 = NodeClaim::from_config_map(&stored3.0).unwrap();
    assert_eq!(after3.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    assert!(after3.has_fingerprint(&pinned_fp));
    assert!(after3.has_fingerprint(&evicted_fp));
}

/// Astra R9 P1-2: self-renewal issuance on a full claim where `presented`
/// expires earliest protects BOTH `presented` and the replacement fingerprint
/// from eviction (evicting the earliest-expiring OTHER entry instead).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_renewal_extend_claim_at_capacity_keeps_both_presented_and_replacement() {
    let server = FakeServer::new();
    make_ns(&server, CLAIM_NAMESPACE).await;
    let ctx = RequestContext::default();
    let now = 10_000_i64;
    let name = claim_name("node-sr-unit").unwrap();
    let presented_fp = format!("{:064x}", 0xcc_u64);
    let replacement_fp = format!("{:064x}", 0xdd_u64);
    let full = NodeClaim {
        node: "node-sr-unit".to_owned(),
        csr_uid: "uid-1".to_owned(),
        expires_at: now + 5_000,
        claimed_at: now - 500,
        owner_generation: 1,
        owner_public_key: String::new(),
        cert_fingerprints: std::iter::once(CertFingerprint {
            sha256: presented_fp.clone(),
            not_after: now + 100, // expires earliest!
        })
        .chain((1..MAX_CLAIM_FINGERPRINTS).map(|i| CertFingerprint {
            sha256: format!("{i:064x}"),
            not_after: now + 1_000 + i64::try_from(i).unwrap(),
        }))
        .collect(),
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    server
        .create_typed(
            &ctx,
            &Kube(full.to_config_map(&name)),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    let issuer = ClaimIssuer::SelfRenewal {
        csr_uid: "renew-1",
        key_hex: "",
        created: now - 10,
        presented: &presented_fp,
        presented_key: "",
    };
    let rec = IssuedRecord {
        fingerprint: CertFingerprint {
            sha256: replacement_fp.clone(),
            not_after: now + 3_600,
        },
        issued: Some(("pem".to_owned(), format!("{:064x}", 0xee_u64))),
    };
    assert_eq!(
        Box::pin(extend_claim(
            &server,
            &ctx,
            "node-sr-unit",
            issuer,
            Some(&rec),
            now + 3_600,
            now,
        ))
        .await,
        ExtendOutcome::Covered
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
    let after = NodeClaim::from_config_map(&stored.0).unwrap();
    assert_eq!(after.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    assert!(
        after.has_fingerprint(&presented_fp),
        "presented cert must stay in claim alongside replacement"
    );
    assert!(
        after.has_fingerprint(&replacement_fp),
        "replacement cert must stay in claim"
    );
    assert!(
        !after.has_fingerprint(&format!("{:064x}", 1_usize)),
        "earliest-expiring OTHER entry must be evicted"
    );
}

/// Thin [`RkClient`] wrapper that fails CSR `/status` updates (simulating a
/// crash after writing the replacement certificate into the claim and before
/// publishing `status.certificate`).
struct FailCsrStatus<C> {
    inner: C,
}

impl<C: RkClient> RkClient for FailCsrStatus<C> {
    type Watch = C::Watch;
    type TypedWatch<T: rk_client_api::ResourceObject> = C::TypedWatch<T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.inner.list(ctx, collection, opts)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.update(ctx, target, body, opts)
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        self.inner.delete(ctx, target, opts)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.inner.delete_collection(ctx, collection, opts)
    }

    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        self.inner.watch(ctx, collection, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let fail = *subresource == Subresource::Status
            && target.gvr.resource == "certificatesigningrequests";
        async move {
            if fail {
                return Err(ClientError::transport(
                    "simulated crash before CSR status publication",
                ));
            }
            self.inner
                .update_subresource(ctx, target, subresource, body, opts)
                .await
        }
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }

    fn watch_typed<T: rk_client_api::ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        self.inner.watch_typed(ctx, namespace, opts)
    }
}

fn cert_sha256(pem: &str) -> String {
    let der = rk_authn::decode_pem_all(pem, "CERTIFICATE")
        .unwrap()
        .remove(0);
    sha256_hex(&der)
}

fn self_renewal_csr(
    name: &str,
    node: &str,
    csr_pem: String,
    presented_fp: &str,
    presented_key_fp: &str,
    created: i64,
    pre_approved: bool,
) -> CertificateSigningRequest {
    let mut extra = BTreeMap::new();
    extra.insert(
        EXTRA_CLIENT_CERT_SHA256.to_owned(),
        Some(vec![presented_fp.to_owned()]),
    );
    extra.insert(
        EXTRA_CLIENT_CERT_PUBKEY_SHA256.to_owned(),
        Some(vec![presented_key_fp.to_owned()]),
    );
    let mut csr = CertificateSigningRequest {
        metadata: ObjectMeta {
            name: name.to_owned(),
            creation_timestamp: Time::from_unix_seconds(created),
            ..ObjectMeta::default()
        },
        spec: CertificateSigningRequestSpec {
            request: Some(csr_pem.into_bytes()),
            signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
            usages: vec![
                usages::DIGITAL_SIGNATURE.to_owned(),
                usages::CLIENT_AUTH.to_owned(),
            ],
            username: format!("system:node:{node}"),
            groups: vec!["system:nodes".to_owned()],
            extra: Some(extra),
            expiration_seconds: Some(7200),
            ..CertificateSigningRequestSpec::default()
        },
        ..CertificateSigningRequest::default()
    };
    if pre_approved {
        csr.status
            .conditions
            .push(CertificateSigningRequestCondition {
                type_: "Approved".to_owned(),
                status: "True".to_owned(),
                reason: "AutoApproved".to_owned(),
                message: "pre-approved for restart test".to_owned(),
                ..CertificateSigningRequestCondition::default()
            });
    }
    csr
}

/// Astra R10 P1: when an approved self-renewal is processed AFTER the old
/// authenticating certificate expired, Pass 1 records the replacement cert &
/// recovery entry and `record_with` prunes the expired `presented` fingerprint.
/// If CSR status publication fails/restarts, Pass 2 must recover and publish
/// the EXACT PEM already recorded for that request (never marking the CSR
/// `Failed`), while a mismatched request, an unapproved replay, or a takeover
/// (new `ownerGeneration`) must NEVER recover another request/generation's PEM.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_self_renewal_after_presented_expiry_recovers_exact_pem_and_rejects_mismatch_or_takeover()
 {
    let server = FakeServer::new();
    make_ns(&server, CLAIM_NAMESPACE).await;
    let ctx = RequestContext::default();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(7200),
        ..CsrControllerConfig::default()
    };
    let now = unix_now();

    // Old client certificate valid at submission time (`now`), expiring at
    // `old_not_after = now + 600`.
    let old_key = generate_node_client_csr("node-sr-exp").unwrap();
    let old_issued = ca
        .sign_public_key(
            &LeafCertSpec::client("system:node:node-sr-exp", vec!["system:nodes".to_owned()])
                .with_validity_secs(600),
            &old_key.public_key,
            &SystemClock,
        )
        .unwrap();
    let presented_fp = cert_sha256(&old_issued.cert_pem);
    let presented_key_fp = public_key_sha256_hex(&old_key.public_key);
    let after_old_expiry = old_issued.not_after_unix + 60;

    let cname = claim_name("node-sr-exp").unwrap();
    let initial_claim = NodeClaim {
        node: "node-sr-exp".to_owned(),
        csr_uid: "uid-boot-1".to_owned(),
        expires_at: old_issued.not_after_unix,
        claimed_at: now - 100,
        owner_generation: 1,
        owner_public_key: String::new(),
        cert_fingerprints: vec![CertFingerprint {
            sha256: presented_fp.clone(),
            not_after: old_issued.not_after_unix,
        }],
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    server
        .create_typed(
            &ctx,
            &Kube(initial_claim.to_config_map(&cname)),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    // Node submits self-renewal CSR `c-renew` while `old_issued` is valid.
    let renew_req = generate_node_client_csr("node-sr-exp").unwrap();
    let csr = self_renewal_csr(
        "c-renew",
        "node-sr-exp",
        renew_req.csr_pem.clone(),
        &presented_fp,
        &presented_key_fp,
        now,
        false,
    );
    server
        .create_typed(&ctx, &Kube(csr), &CreateOptions::default())
        .await
        .unwrap();

    // Pass 1: controller processes `c-renew` AFTER `old_issued` expired, writes
    // the replacement cert & recovery entry into the claim (which prunes the
    // expired `presented_fp`), and crashes right before CSR status publication.
    let crashing = FailCsrStatus {
        inner: server.clone(),
    };
    assert!(
        !Box::pin(reconcile_csr_at(
            &crashing,
            &ctx,
            &ca,
            &cfg,
            "c-renew",
            after_old_expiry,
        ))
        .await
    );
    let mid_csr: CsrObj = server
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            "c-renew",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(is_approved(&mid_csr.0) && mid_csr.0.status.certificate.is_none());
    assert!(
        !mid_csr
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Failed"),
        "{:?}",
        mid_csr.0.status.conditions
    );
    let mid_cm: Kube<ConfigMap> = server
        .get_typed(
            &ctx,
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &cname,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let mid_claim = NodeClaim::from_config_map(&mid_cm.0).unwrap();
    assert!(
        !mid_claim.has_fingerprint(&presented_fp),
        "expired presented fingerprint must have been pruned during Pass 1"
    );
    let req_digest = request_sha256(&mid_csr.0).unwrap();
    let expected_pem = mid_claim
        .issued_recoveries
        .get(&req_digest)
        .expect("replacement PEM persisted in claim before status crash")
        .cert_pem
        .clone();
    assert!(mid_claim.has_fingerprint(&cert_sha256(&expected_pem)));

    // Pass 2 (restart): recovers and publishes the EXACT PEM written in Pass 1.
    assert!(
        Box::pin(reconcile_csr_at(
            &server,
            &ctx,
            &ca,
            &cfg,
            "c-renew",
            after_old_expiry + 10,
        ))
        .await
    );
    let done: CsrObj = server
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            "c-renew",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        !done
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Failed" || c.type_ == "Denied"),
        "{:?}",
        done.0.status.conditions
    );
    assert_eq!(
        done.0.status.certificate.as_deref(),
        Some(expected_pem.as_bytes()),
        "retry must publish the EXACT PEM written into the claim during Pass 1"
    );

    // Negative 1: an already-approved self-renewal with a DIFFERENT PKCS#10
    // request (whose `presented` was pruned) MUST NOT recover `c-renew`'s PEM.
    let other_req = generate_node_client_csr("node-sr-exp").unwrap();
    let other_csr = self_renewal_csr(
        "c-other",
        "node-sr-exp",
        other_req.csr_pem,
        &presented_fp,
        &presented_key_fp,
        now,
        true,
    );
    server
        .create_typed(&ctx, &Kube(other_csr), &CreateOptions::default())
        .await
        .unwrap();
    assert!(
        Box::pin(reconcile_csr_at(
            &server,
            &ctx,
            &ca,
            &cfg,
            "c-other",
            after_old_expiry + 15,
        ))
        .await
    );
    let other_done: CsrObj = server
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            "c-other",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(other_done.0.status.certificate.is_none());
    assert!(
        other_done
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Failed" && c.reason == REASON_NODE_IDENTITY_CLAIMED),
        "mismatched request must fail instead of recovering another CSR's PEM: {:?}",
        other_done.0.status.conditions
    );

    // Negative 2: an UNAPPROVED self-renewal (even with the SAME request bytes
    // and a stale `presented`) must be Denied, never auto-approved via recovery.
    let stale_fp = format!("{:064x}", 0xdead_u64);
    let replay_csr = self_renewal_csr(
        "c-unapproved-replay",
        "node-sr-exp",
        renew_req.csr_pem,
        &stale_fp,
        &presented_key_fp,
        now,
        false,
    );
    server
        .create_typed(&ctx, &Kube(replay_csr), &CreateOptions::default())
        .await
        .unwrap();
    assert!(
        Box::pin(reconcile_csr_at(
            &server,
            &ctx,
            &ca,
            &cfg,
            "c-unapproved-replay",
            after_old_expiry + 20,
        ))
        .await
    );
    let replay_done: CsrObj = server
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            "c-unapproved-replay",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(replay_done.0.status.certificate.is_none());
    assert!(
        replay_done
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Denied" && c.reason == REASON_NODE_IDENTITY_CLAIMED),
        "unapproved self-renewal replay must be Denied: {:?}",
        replay_done.0.status.conditions
    );

    // Negative 3: takeover (new `ownerGeneration`) clears recovery entries and
    // fingerprints, so an interrupted gen-1 approved self-renewal CANNOT recover
    // gen-1's PEM after takeover even before gen-1's replacement cert expires.
    let t_node = "node-sr-takeover";
    let t_cname = claim_name(t_node).unwrap();
    let t_old_key = generate_node_client_csr(t_node).unwrap();
    let t_old = ca
        .sign_public_key(
            &LeafCertSpec::client(
                format!("system:node:{t_node}"),
                vec!["system:nodes".to_owned()],
            )
            .with_validity_secs(600),
            &t_old_key.public_key,
            &SystemClock,
        )
        .unwrap();
    let t_fp = cert_sha256(&t_old.cert_pem);
    let t_key_fp = public_key_sha256_hex(&t_old_key.public_key);
    let t_after_expiry = t_old.not_after_unix + 60;
    let gen1 = NodeClaim {
        node: t_node.to_owned(),
        csr_uid: "uid-boot-gen1".to_owned(),
        expires_at: t_old.not_after_unix,
        claimed_at: now - 100,
        owner_generation: 1,
        owner_public_key: String::new(),
        cert_fingerprints: vec![CertFingerprint {
            sha256: t_fp.clone(),
            not_after: t_old.not_after_unix,
        }],
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    server
        .create_typed(
            &ctx,
            &Kube(gen1.to_config_map(&t_cname)),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let t_req = generate_node_client_csr(t_node).unwrap();
    let t_csr = self_renewal_csr(
        "c-takeover-renew",
        t_node,
        t_req.csr_pem,
        &t_fp,
        &t_key_fp,
        now,
        false,
    );
    server
        .create_typed(&ctx, &Kube(t_csr), &CreateOptions::default())
        .await
        .unwrap();
    assert!(
        !Box::pin(reconcile_csr_at(
            &crashing,
            &ctx,
            &ca,
            &cfg,
            "c-takeover-renew",
            t_after_expiry,
        ))
        .await
    );
    let t_mid_cm: Kube<ConfigMap> = server
        .get_typed(
            &ctx,
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &t_cname,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let t_mid_claim = NodeClaim::from_config_map(&t_mid_cm.0).unwrap();
    assert!(!t_mid_claim.issued_recoveries.is_empty());

    // Advance claim to generation 2 (takeover clears recoveries + fingerprints).
    let gen2 = NodeClaim {
        node: t_node.to_owned(),
        csr_uid: "uid-boot-gen2".to_owned(),
        expires_at: now + 20_000,
        claimed_at: t_after_expiry + 5,
        owner_generation: 2,
        owner_public_key: String::new(),
        cert_fingerprints: Vec::new(),
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    let mut gen2_cm = Kube(gen2.to_config_map(&t_cname));
    gen2_cm.0.metadata = t_mid_cm.0.metadata.clone();
    server
        .update_typed(&ctx, &gen2_cm, &UpdateOptions::default())
        .await
        .unwrap();

    // Retry gen-1's approved CSR after takeover: MUST fail, NOT recover gen-1 PEM.
    assert!(
        Box::pin(reconcile_csr_at(
            &server,
            &ctx,
            &ca,
            &cfg,
            "c-takeover-renew",
            t_after_expiry + 10,
        ))
        .await
    );
    let t_done: CsrObj = server
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            "c-takeover-renew",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(t_done.0.status.certificate.is_none());
    assert!(
        t_done
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Failed" && c.reason == REASON_NODE_IDENTITY_CLAIMED),
        "takeover generation must block old generation recovery: {:?}",
        t_done.0.status.conditions
    );
}

/// Thin [`RkClient`] wrapper that grants `SubjectAccessReview` for custom
/// non-default groups (`custom:provisioners` -> `nodeclient`,
/// `custom:nodes` -> `selfnodeclient`) to simulate RBAC-granted SAR auto-approval
/// outside `system:nodes` and `system:bootstrappers`.
struct CustomSarClient<C> {
    inner: C,
}

impl<C: RkClient> RkClient for CustomSarClient<C> {
    type Watch = C::Watch;
    type TypedWatch<T: rk_client_api::ResourceObject> = C::TypedWatch<T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.inner.list(ctx, collection, opts)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let is_sar = collection.gvr.group == "authorization.k8s.io"
            && collection.gvr.resource == "subjectaccessreviews";
        async move {
            if is_sar {
                use rk_client_api::ResourceObject as _;
                let mut sar = Kube::<rk_api_authorization::SubjectAccessReview>::decode(&body)?;
                if let Some(ra) = sar.0.spec.resource_attributes.as_deref() {
                    let allowed = match (
                        ra.group.as_str(),
                        ra.resource.as_str(),
                        ra.subresource.as_str(),
                        ra.verb.as_str(),
                    ) {
                        (
                            "certificates.k8s.io",
                            "certificatesigningrequests",
                            "nodeclient",
                            "create",
                        ) => sar.0.spec.groups.iter().any(|g| g == "custom:provisioners"),
                        (
                            "certificates.k8s.io",
                            "certificatesigningrequests",
                            "selfnodeclient",
                            "create",
                        ) => sar.0.spec.groups.iter().any(|g| g == "custom:nodes"),
                        _ => false,
                    };
                    sar.0.status.allowed = allowed;
                }
                let encoded = sar.encode(ContentFormat::Json)?;
                return Ok(RawObject {
                    body: encoded,
                    resource_version: String::new(),
                });
            }
            self.inner.create(ctx, collection, body, opts).await
        }
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.update(ctx, target, body, opts)
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        self.inner.delete(ctx, target, opts)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.inner.delete_collection(ctx, collection, opts)
    }

    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        self.inner.watch(ctx, collection, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }

    fn watch_typed<T: rk_client_api::ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        self.inner.watch_typed(ctx, namespace, opts)
    }
}

/// R3b P1-4: a requester outside `system:nodes` and `system:bootstrappers`
/// auto-approved via SubjectAccessReview (`nodeclient` or `selfnodeclient`)
/// whose signing retries after `/approval` succeeds MUST preserve its exact
/// auto-approval path and re-validate claims — NEVER falling back to
/// `ClaimIssuer::Operator` when the claim changes incompatibly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3b_p1_4_sar_auto_approved_retry_never_falls_back_to_operator() {
    let server = FakeServer::new();
    make_ns(&server, CLAIM_NAMESPACE).await;
    let ctx = RequestContext::default();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let cfg = CsrControllerConfig {
        max_duration: Duration::from_secs(7200),
        ..CsrControllerConfig::default()
    };
    let now = unix_now();
    let sar_client = CustomSarClient {
        inner: server.clone(),
    };
    let crashing = FailCsrStatus {
        inner: CustomSarClient {
            inner: server.clone(),
        },
    };

    // --- Case 1: `nodeclient` SAR requester outside `system:bootstrappers` ---
    let boot_node = "node-sar-boot";
    let boot_req = generate_node_client_csr(boot_node).unwrap();
    let boot_csr = CertificateSigningRequest {
        metadata: ObjectMeta {
            name: "c-sar-boot".to_owned(),
            creation_timestamp: Time::from_unix_seconds(now),
            ..ObjectMeta::default()
        },
        spec: CertificateSigningRequestSpec {
            request: Some(boot_req.csr_pem.into_bytes()),
            signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
            usages: vec![
                usages::DIGITAL_SIGNATURE.to_owned(),
                usages::CLIENT_AUTH.to_owned(),
            ],
            username: "provisioner-bot".to_owned(),
            groups: vec!["custom:provisioners".to_owned()],
            expiration_seconds: Some(7200),
            ..CertificateSigningRequestSpec::default()
        },
        ..CertificateSigningRequest::default()
    };
    server
        .create_typed(&ctx, &Kube(boot_csr), &CreateOptions::default())
        .await
        .unwrap();

    // Pass 1: SAR auto-approves (`nodeclient`) and acquires claim, then crashes before `/status`.
    assert!(
        !Box::pin(reconcile_csr_at(
            &crashing,
            &ctx,
            &ca,
            &cfg,
            "c-sar-boot",
            now,
        ))
        .await
    );
    let mid_boot: CsrObj = server
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            "c-sar-boot",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        is_approved(&mid_boot.0) && mid_boot.0.status.certificate.is_none(),
        "Pass 1 must have persisted /approval before crashing on /status"
    );

    // Replace the claim with a different live owner before Pass 2 retries signing.
    let boot_cname = claim_name(boot_node).unwrap();
    let mid_boot_cm: Kube<ConfigMap> = server
        .get_typed(
            &ctx,
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &boot_cname,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let other_claim = NodeClaim {
        node: boot_node.to_owned(),
        csr_uid: "uid-different-owner".to_owned(),
        expires_at: now + 20_000,
        claimed_at: now + 1,
        owner_generation: 2,
        owner_public_key: "deadbeef".to_owned(),
        cert_fingerprints: Vec::new(),
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    let mut other_cm = Kube(other_claim.to_config_map(&boot_cname));
    other_cm.0.metadata = mid_boot_cm.0.metadata.clone();
    server
        .update_typed(&ctx, &other_cm, &UpdateOptions::default())
        .await
        .unwrap();

    // Pass 2: retry signing MUST NOT fall back to ClaimIssuer::Operator; it must fail!
    assert!(
        Box::pin(reconcile_csr_at(
            &sar_client,
            &ctx,
            &ca,
            &cfg,
            "c-sar-boot",
            now + 10,
        ))
        .await
    );
    let done_boot: CsrObj = server
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            "c-sar-boot",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        done_boot.0.status.certificate.is_none(),
        "SAR bootstrap retry must not issue certificate when claim owner changed"
    );
    assert!(
        done_boot
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Failed" && c.reason == REASON_NODE_IDENTITY_CLAIMED),
        "expected Failed({REASON_NODE_IDENTITY_CLAIMED}), got {:?}",
        done_boot.0.status.conditions
    );
    let final_boot_cm: Kube<ConfigMap> = server
        .get_typed(
            &ctx,
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &boot_cname,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let final_boot_claim = NodeClaim::from_config_map(&final_boot_cm.0).unwrap();
    assert_eq!(final_boot_claim.csr_uid, "uid-different-owner");
    assert!(
        final_boot_claim.cert_fingerprints.is_empty(),
        "incompatible claim must not record a certificate fingerprint"
    );

    // --- Case 2: `selfnodeclient` SAR requester outside `system:nodes` ---
    let self_node = "node-sar-self";
    let old_key = generate_node_client_csr(self_node).unwrap();
    let old_cert = ca
        .sign_public_key(
            &LeafCertSpec::client(
                format!("system:node:{self_node}"),
                vec!["system:nodes".to_owned()],
            )
            .with_validity_secs(3600),
            &old_key.public_key,
            &SystemClock,
        )
        .unwrap();
    let presented_fp = cert_sha256(&old_cert.cert_pem);
    let presented_key_fp = public_key_sha256_hex(&old_key.public_key);
    let self_cname = claim_name(self_node).unwrap();
    let gen1_claim = NodeClaim {
        node: self_node.to_owned(),
        csr_uid: "uid-self-gen1".to_owned(),
        expires_at: old_cert.not_after_unix,
        claimed_at: now - 100,
        owner_generation: 1,
        owner_public_key: String::new(),
        cert_fingerprints: vec![CertFingerprint {
            sha256: presented_fp.clone(),
            not_after: old_cert.not_after_unix,
        }],
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    server
        .create_typed(
            &ctx,
            &Kube(gen1_claim.to_config_map(&self_cname)),
            &CreateOptions::default(),
        )
        .await
        .unwrap();

    let renew_req = generate_node_client_csr(self_node).unwrap();
    let mut self_csr = self_renewal_csr(
        "c-sar-self",
        self_node,
        renew_req.csr_pem,
        &presented_fp,
        &presented_key_fp,
        now,
        false,
    );
    // Requester outside `system:nodes` (uses `custom:nodes` authorized via SAR).
    self_csr.spec.groups = vec!["custom:nodes".to_owned()];
    server
        .create_typed(&ctx, &Kube(self_csr), &CreateOptions::default())
        .await
        .unwrap();

    // Pass 1: SAR auto-approves (`selfnodeclient`), crashes before `/status`.
    assert!(
        !Box::pin(reconcile_csr_at(
            &crashing,
            &ctx,
            &ca,
            &cfg,
            "c-sar-self",
            now,
        ))
        .await
    );
    let mid_self: CsrObj = server
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            "c-sar-self",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(is_approved(&mid_self.0) && mid_self.0.status.certificate.is_none());

    // Advance claim to generation 2 (new owner, clears old fingerprints & recoveries).
    let mid_self_cm: Kube<ConfigMap> = server
        .get_typed(
            &ctx,
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &self_cname,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let gen2_claim = NodeClaim {
        node: self_node.to_owned(),
        csr_uid: "uid-self-gen2".to_owned(),
        expires_at: now + 20_000,
        claimed_at: now + 5,
        owner_generation: 2,
        owner_public_key: String::new(),
        cert_fingerprints: Vec::new(),
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    let mut gen2_cm = Kube(gen2_claim.to_config_map(&self_cname));
    gen2_cm.0.metadata = mid_self_cm.0.metadata.clone();
    server
        .update_typed(&ctx, &gen2_cm, &UpdateOptions::default())
        .await
        .unwrap();

    // Pass 2: retry MUST reject as stale self-renewal, NOT fall back to Operator!
    assert!(
        Box::pin(reconcile_csr_at(
            &sar_client,
            &ctx,
            &ca,
            &cfg,
            "c-sar-self",
            now + 10,
        ))
        .await
    );
    let done_self: CsrObj = server
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            "c-sar-self",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        done_self.0.status.certificate.is_none(),
        "SAR self-renewal retry must not issue certificate after claim generation changed"
    );
    assert!(
        done_self
            .0
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Failed" && c.reason == REASON_NODE_IDENTITY_CLAIMED),
        "expected Failed({REASON_NODE_IDENTITY_CLAIMED}), got {:?}",
        done_self.0.status.conditions
    );
}

/// Astra R2 P2-2: signing an approved RSA kubelet client CSR that requests
/// `["digital signature", "key encipherment", "client auth"]` preserves BOTH
/// `DIGITAL_SIGNATURE` and `KEY_ENCIPHERMENT` in the issued X.509 `KeyUsage`
/// extension (while a CSR without `"key encipherment"` emits `DIGITAL_SIGNATURE`
/// only).
#[test]
fn r3_p2_2_sign_request_rsa_client_csr_preserves_key_encipherment_usage() {
    const RSA_CLIENT_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIICfTCCAWUCAQAwODEVMBMGA1UECgwMc3lzdGVtOm5vZGVzMR8wHQYDVQQDDBZz
eXN0ZW06bm9kZTpyc2EtY2xpZW50MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIB
CgKCAQEApRxRD2U/TaF5a0NKFsZ/OE1Fhfz0xnQ4WiMqDb+xm+br12B+/N+2bmtQ
Tslm4dfM2wDyjJDs08PmN9VkgDYfc/x7AHXLmjMsqOg/t7dfKDTfKlC64A6fl2/8
qbT+aLr0gSKWVBI3f6E/DRo2nZ9jQ9PaLtAZpfv7lk+RXEDs0k+WLUotE09Ci/7S
XfoYOjL13IW5mLbluPueusC29ORXM0GHiFkvR11g16iO+UpaIHgwBuI6esDDeima
uWzJoF0nDxcBV2RzWRX/G01DRFylnSaWOW8C7BTbBYjOsSmIkxXVb27yGJvwNYHa
Azb6pll2KwoJeB29nkUyx5OXHbuYMQIDAQABoAAwDQYJKoZIhvcNAQELBQADggEB
AIYryohgBQS4IYM4bcE6Q+gfFgvzT5DUCEk3T9LjpCx77uGx6y7as1u7MQqAI7j+
+bD9ecCnLTvNtifiFRgJxx3U/leq96xiOA5KwQaqEQTRjQmROg31EFhu5pv70v7P
jaUxokKsau9QED1WcNAKJhxSZfDaU5fbvaIFWre0vr+MRcVCoAgmdNpxfHxTuaKT
iVZhC/bYjH176BBX+I2ePkUdCKx+Y3GwTaBrG7SQ7yFE87ttxLqYCgsarPa5ZRec
P5ann1Z+iq2r96AARg7/DODIUVUGbd+elUNa8BV+ct8gObJOm9fr7R3zvIvHpKBV
RPPQmKgK1hVAWDdJEwFW0OE=
-----END CERTIFICATE REQUEST-----
";

    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let cfg = CsrControllerConfig::default();

    let rsa_csr = CertificateSigningRequest {
        spec: CertificateSigningRequestSpec {
            request: Some(RSA_CLIENT_CSR.as_bytes().to_vec()),
            signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
            usages: vec![
                usages::DIGITAL_SIGNATURE.to_owned(),
                usages::KEY_ENCIPHERMENT.to_owned(),
                usages::CLIENT_AUTH.to_owned(),
            ],
            ..CertificateSigningRequestSpec::default()
        },
        ..CertificateSigningRequest::default()
    };

    let cert_pem = match sign_request(&ca, &rsa_csr, &cfg) {
        SignOutcome::Issued { pem, .. } => pem,
        other => panic!("expected SignOutcome::Issued for RSA client CSR, got {other:?}"),
    };
    let cert_der = decode_pem_all(&cert_pem, "CERTIFICATE")
        .unwrap()
        .into_iter()
        .next()
        .expect("issued PEM must contain a certificate");
    let parsed = parse_certificate(&cert_der).expect("parse issued RSA client cert");
    assert_eq!(parsed.subject_cn.as_deref(), Some("system:node:rsa-client"));
    assert!(parsed.has_key_usage_extension());
    assert!(
        parsed.key_usage().contains(KeyUsageBits::DIGITAL_SIGNATURE),
        "expected DIGITAL_SIGNATURE in {:?}",
        parsed.key_usage()
    );
    assert!(
        parsed.key_usage().contains(KeyUsageBits::KEY_ENCIPHERMENT),
        "expected KEY_ENCIPHERMENT in {:?}",
        parsed.key_usage()
    );
    assert_eq!(
        parsed.key_usage(),
        KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_ENCIPHERMENT
    );

    // Without "key encipherment" requested, only DIGITAL_SIGNATURE is emitted.
    let mut ds_only_csr = rsa_csr;
    ds_only_csr.spec.usages = vec![
        usages::DIGITAL_SIGNATURE.to_owned(),
        usages::CLIENT_AUTH.to_owned(),
    ];
    let ds_only_pem = match sign_request(&ca, &ds_only_csr, &cfg) {
        SignOutcome::Issued { pem, .. } => pem,
        other => panic!("expected SignOutcome::Issued, got {other:?}"),
    };
    let ds_only_der = decode_pem_all(&ds_only_pem, "CERTIFICATE")
        .unwrap()
        .into_iter()
        .next()
        .expect("issued PEM must contain a certificate");
    let ds_only_parsed = parse_certificate(&ds_only_der).expect("parse ds-only cert");
    assert_eq!(ds_only_parsed.key_usage(), KeyUsageBits::DIGITAL_SIGNATURE);
}

/// Creates `name`: `node`'s own kubelet serving request for its name and
/// `ip`, with the request `usages`.
async fn submit_serving_request(
    server: &FakeServer,
    name: &str,
    node: &str,
    ip: &str,
    usages: &[&str],
) {
    let g = rk_authn::generate_node_serving_csr(node, &[node.to_owned()], &[ip.parse().unwrap()])
        .unwrap();
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name = name.to_owned();
    csr.spec = CertificateSigningRequestSpec {
        request: Some(g.csr_pem.into_bytes()),
        signer_name: rk_authn::SIGNER_KUBELET_SERVING.to_owned(),
        usages: usages.iter().map(|u| (*u).to_owned()).collect(),
        username: format!("system:node:{node}"),
        groups: vec!["system:nodes".to_owned()],
        ..CertificateSigningRequestSpec::default()
    };
    server
        .create_typed(
            &RequestContext::default(),
            &Kube(csr),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
}

async fn fetch_csr(server: &FakeServer, name: &str) -> CertificateSigningRequest {
    let c: CsrObj = server
        .get_typed(
            &RequestContext::default(),
            NamespaceScope::Cluster,
            name,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    c.0
}

/// `kubectl certificate approve <name>`: an `Approved` condition through
/// the `approval` subresource.
async fn operator_approve(server: &FakeServer, name: &str, now: i64) {
    operator_decide(server, name, "Approved", now).await;
}

/// `kubectl certificate approve|deny <name>`: a `decision` (`Approved` or
/// `Denied`) condition through the `approval` subresource.
async fn operator_decide(server: &FakeServer, name: &str, decision: &str, now: i64) {
    let mut csr = Kube(fetch_csr(server, name).await);
    csr.0
        .status
        .conditions
        .push(CertificateSigningRequestCondition {
            type_: decision.to_owned(),
            status: "True".to_owned(),
            reason: if decision == "Approved" {
                "KubectlApprove".to_owned()
            } else {
                "KubectlDeny".to_owned()
            },
            message: format!("This CSR was {decision} by kubectl certificate approve|deny."),
            last_update_time: Time::from_unix_seconds(now),
            last_transition_time: Time::from_unix_seconds(now),
        });
    let target = ObjectRef::new(
        <CsrObj as ResourceObject>::gvr(),
        NamespaceScope::Cluster,
        name,
    );
    server
        .update_subresource_typed(
            &RequestContext::default(),
            &target,
            &Subresource::Custom("approval".to_owned()),
            &csr,
            &UpdateOptions::default(),
        )
        .await
        .unwrap();
}

/// Upstream `kube-controller-manager`: a node's own (valid)
/// `kubernetes.io/kubelet-serving` request is NEVER auto-approved — it stays
/// pending (no `Approved` / `Denied` / `Failed`, no certificate) however
/// often it is reconciled, even with every auto-approval switch on, and
/// even when its `Node` is registered. Once an operator approves it
/// (`kubectl certificate approve`), it is re-validated
/// (`validate_kubelet_serving_csr`) and signed; an operator-approved
/// request that fails that validation (client usage) is `Failed`, never
/// signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serving_requests_stay_pending_until_an_operator_approves_them() {
    let server = FakeServer::new();
    let ctx = RequestContext::default();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let cfg = CsrControllerConfig::default();
    let now = unix_now();
    let mut node = rk_api_core::Node::default();
    node.metadata.name = "sv-a".to_owned();
    server.create_obj(node).await;
    let serving = [usages::DIGITAL_SIGNATURE, usages::SERVER_AUTH];

    submit_serving_request(&server, "s-a", "sv-a", "10.9.0.1", &serving).await;
    for _ in 0..3 {
        assert!(Box::pin(reconcile_csr_at(&server, &ctx, &ca, &cfg, "s-a", now)).await);
        let pending = fetch_csr(&server, "s-a").await;
        assert!(pending.status.conditions.is_empty(), "{:?}", pending.status);
        assert!(pending.status.certificate.is_none());
    }

    operator_approve(&server, "s-a", now).await;
    assert!(Box::pin(reconcile_csr_at(&server, &ctx, &ca, &cfg, "s-a", now)).await);
    let signed = fetch_csr(&server, "s-a").await;
    assert!(
        signed.status.conditions.iter().all(|c| c.type_ != "Failed"),
        "{:?}",
        signed.status
    );
    let pem = String::from_utf8(
        signed
            .status
            .certificate
            .expect("operator-approved: signed"),
    )
    .unwrap();
    let der = decode_pem_all(&pem, "CERTIFICATE").unwrap().remove(0);
    let leaf = parse_certificate(&der).unwrap();
    assert_eq!(leaf.subject_cn.as_deref(), Some("system:node:sv-a"));
    assert_eq!(leaf.dns_names, vec!["sv-a".to_owned()]);

    let bad = [
        usages::DIGITAL_SIGNATURE,
        usages::SERVER_AUTH,
        usages::CLIENT_AUTH,
    ];
    submit_serving_request(&server, "s-bad", "sv-a", "10.9.0.1", &bad).await;
    assert!(Box::pin(reconcile_csr_at(&server, &ctx, &ca, &cfg, "s-bad", now)).await);
    assert!(
        fetch_csr(&server, "s-bad")
            .await
            .status
            .conditions
            .is_empty()
    );
    operator_approve(&server, "s-bad", now).await;
    assert!(Box::pin(reconcile_csr_at(&server, &ctx, &ca, &cfg, "s-bad", now)).await);
    let failed = fetch_csr(&server, "s-bad").await;
    assert!(
        failed.status.conditions.iter().any(|c| c.type_ == "Failed"),
        "{:?}",
        failed.status
    );
    assert!(failed.status.certificate.is_none(), "never signed");
}

/// Creates `name`: an ordinary `kubernetes.io/kube-apiserver-client`
/// request for `CN=user`, submitted by an administrator.
async fn submit_client_request(server: &FakeServer, name: &str, user: &str) {
    let g = rk_authn::generate_csr(user, &[]).unwrap();
    submit_request_pem(server, name, g.csr_pem.into_bytes()).await;
}

/// Stores an unapproved `kube-apiserver-client` request with PEM `request`.
async fn submit_request_pem(server: &FakeServer, name: &str, request: Vec<u8>) {
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name = name.to_owned();
    csr.spec = CertificateSigningRequestSpec {
        request: Some(request),
        signer_name: SIGNER_KUBE_APISERVER_CLIENT.to_owned(),
        usages: vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ],
        username: "admin".to_owned(),
        groups: vec!["system:authenticated".to_owned()],
        expiration_seconds: Some(3600),
        ..CertificateSigningRequestSpec::default()
    };
    server
        .create_typed(
            &RequestContext::default(),
            &Kube(csr),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
}

/// RC16FB-01-D: a signing error that is not the request's fault (the CA is
/// not yet valid at the controller's clock) leaves an approved
/// `kube-apiserver-client` request untouched and NOT done (the controller's
/// pending queue retries it, upstream requeues), and the next attempt with
/// a working CA issues it. RC16FB-01-E: an operator-denied request is never
/// signed, also through later successful reconciliations.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rc17_client_signer_retries_transient_errors_and_never_signs_denied() {
    let server = FakeServer::new();
    let ctx = RequestContext::default();
    let cfg = CsrControllerConfig::default();
    let now = unix_now();
    let not_yet_valid =
        ClusterCa::generate(&CaBootstrapConfig::default(), &FixedClock::new(now + 7200)).unwrap();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    submit_client_request(&server, "c-ok", "rc17-alice").await;
    submit_client_request(&server, "c-denied", "rc17-mallory").await;
    operator_decide(&server, "c-denied", "Denied", now).await;

    // Never auto-approved.
    assert!(Box::pin(reconcile_csr_at(&server, &ctx, &ca, &cfg, "c-ok", now)).await);
    let pending = fetch_csr(&server, "c-ok").await;
    assert!(pending.status.conditions.is_empty(), "{:?}", pending.status);
    assert!(pending.status.certificate.is_none());

    operator_approve(&server, "c-ok", now).await;
    assert_eq!(
        Box::pin(reconcile_csr_outcome_at(
            &server,
            &ctx,
            &not_yet_valid,
            &cfg,
            "c-ok",
            now
        ))
        .await,
        ReconcileOutcome::SigningRetry,
        "a transient signing error must leave the request queued for a backed-off retry"
    );
    let retried = fetch_csr(&server, "c-ok").await;
    assert!(
        retried
            .status
            .conditions
            .iter()
            .all(|c| c.type_ != "Failed"),
        "a transient signing error must not store a terminal Failed: {:?}",
        retried.status
    );
    assert!(retried.status.certificate.is_none());

    assert!(Box::pin(reconcile_csr_at(&server, &ctx, &ca, &cfg, "c-ok", now)).await);
    let issued = fetch_csr(&server, "c-ok").await;
    assert!(
        issued.status.conditions.iter().all(|c| c.type_ != "Failed"),
        "{:?}",
        issued.status
    );
    let pem = String::from_utf8(issued.status.certificate.expect("issued on retry")).unwrap();
    let leaf = parse_certificate(&decode_pem_all(&pem, "CERTIFICATE").unwrap().remove(0)).unwrap();
    assert_eq!(leaf.subject_cn.as_deref(), Some("rc17-alice"));

    for signer_ca in [&not_yet_valid, &ca, &ca] {
        assert!(
            Box::pin(reconcile_csr_at(
                &server, &ctx, signer_ca, &cfg, "c-denied", now
            ))
            .await
        );
        let denied = fetch_csr(&server, "c-denied").await;
        assert!(
            denied.status.certificate.is_none(),
            "a denied request is never signed"
        );
        assert_eq!(
            denied
                .status
                .conditions
                .iter()
                .map(|c| c.type_.as_str())
                .collect::<Vec<_>>(),
            vec!["Denied"]
        );
    }
}

fn unhex(s: &str) -> Vec<u8> {
    let nibbles: Vec<u8> = s
        .chars()
        .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
        .collect();
    nibbles
        .chunks_exact(2)
        .map(|p| (p[0] << 4) | p[1])
        .collect()
}

/// Attribute type OID contents Go refuses: a non-minimal component
/// (`06 04 55 80 04 0a`) and a truncated one (`06 02 55 84`).
const NON_MINIMAL_OID: &[u8] = &[0x55, 0x80, 0x04, 0x0a];
const TRUNCATED_OID: &[u8] = &[0x55, 0x84];

/// An `O` value Go 1.26 accepts and drops: a valid high-tag-number
/// identifier (`1f 81 00`, tag 128) around `abc`.
const HIGH_TAG_ORG: &[u8] = &[0x1f, 0x81, 0x00, 0x03, b'a', b'b', b'c'];

/// `CN=alice` as Go issues it (`PrintableString`).
const CN_ALICE_NAME_DER: &str = "3010310e300c06035504031305616c696365";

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

const CN: &[u8] = &[0x55, 0x04, 0x03];
const O: &[u8] = &[0x55, 0x04, 0x0a];
const OU: &[u8] = &[0x55, 0x04, 0x0b];
const POSTAL_CODE: &[u8] = &[0x55, 0x04, 0x11];

/// RC16FB-01-I, approved replay: stored, approved requests an earlier
/// release accepted whose subject carries a value Go refuses (a
/// `NumericString` postal code `78a01`, a `PrintableString` OU `a@b`, a
/// non-minimal or truncated attribute type OID; each beside an ordinary
/// `CN`, as recorded from Go 1.26.11) are never signed: each attempt is a
/// retryable parse error (upstream `signer.go:168-171` requeues it) that
/// writes nothing, so the request stays readable, approved, without a
/// certificate or a `Failed` condition. A request whose `CN`, `O` and
/// postal code are valid `NumericString`s signs with them, and one with a
/// high-tag-number `O` beside `CN=alice` signs as Go does: the `O` dropped,
/// the subject exactly `CN=alice`, no group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rc17_client_signer_never_signs_stored_requests_go_refuses() {
    let server = FakeServer::new();
    let ctx = RequestContext::default();
    let cfg = CsrControllerConfig::default();
    let now = unix_now();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let malformed = [
        (
            "c-bad-postal",
            raw_subject(&[(CN, 0x0c, b"alice"), (POSTAL_CODE, 0x12, b"78a01")]),
        ),
        (
            "c-bad-ou",
            raw_subject(&[(CN, 0x0c, b"alice"), (OU, 0x13, b"a@b")]),
        ),
        // Go refuses an invalid attribute type OID.
        (
            "c-bad-type",
            raw_subject_elements(&[
                (CN, raw_tlv(0x0c, b"alice")),
                (NON_MINIMAL_OID, raw_tlv(0x0c, b"a")),
            ]),
        ),
        (
            "c-trunc-type",
            raw_subject_elements(&[
                (CN, raw_tlv(0x0c, b"alice")),
                (TRUNCATED_OID, raw_tlv(0x0c, b"a")),
            ]),
        ),
    ];
    for (name, subject) in &malformed {
        let g = rk_authn::generate_csr_with_subject_der(subject, &[]).unwrap();
        assert!(rk_authn::verify_pkcs10_pem(g.csr_pem.as_bytes()).is_err());
        submit_request_pem(&server, name, g.csr_pem.into_bytes()).await;
        operator_approve(&server, name, now).await;
        let stored = fetch_csr(&server, name).await;
        for attempt in 0..2 {
            assert_eq!(
                Box::pin(reconcile_csr_outcome_at(
                    &server, &ctx, &ca, &cfg, name, now
                ))
                .await,
                ReconcileOutcome::SigningRetry,
                "{name} attempt {attempt}"
            );
            let after = fetch_csr(&server, name).await;
            assert!(
                after.status.certificate.is_none(),
                "{name}: {:?}",
                after.status
            );
            assert_eq!(
                after.metadata.resource_version,
                stored.metadata.resource_version
            );
            assert!(is_approved(&after), "{name}");
            assert!(
                after.status.conditions.iter().all(|c| c.type_ != "Failed"),
                "{name}: {:?}",
                after.status
            );
        }
    }

    let numeric = raw_subject(&[
        (CN, 0x12, b"123"),
        (O, 0x12, b"42"),
        (POSTAL_CODE, 0x12, b"78701"),
    ]);
    let g = rk_authn::generate_csr_with_subject_der(&numeric, &[]).unwrap();
    rk_authn::verify_pkcs10_pem(g.csr_pem.as_bytes()).unwrap();
    submit_request_pem(&server, "c-numeric", g.csr_pem.into_bytes()).await;
    operator_approve(&server, "c-numeric", now).await;
    assert_eq!(
        Box::pin(reconcile_csr_outcome_at(
            &server,
            &ctx,
            &ca,
            &cfg,
            "c-numeric",
            now
        ))
        .await,
        ReconcileOutcome::Done
    );
    let issued = fetch_csr(&server, "c-numeric").await;
    let pem = String::from_utf8(issued.status.certificate.expect("issued")).unwrap();
    let leaf = parse_certificate(&decode_pem_all(&pem, "CERTIFICATE").unwrap().remove(0)).unwrap();
    assert_eq!(leaf.subject_cn.as_deref(), Some("123"));
    assert_eq!(leaf.subject_orgs, ["42"]);

    let high_tag =
        raw_subject_elements(&[(CN, raw_tlv(0x0c, b"alice")), (O, HIGH_TAG_ORG.to_vec())]);
    let g = rk_authn::generate_csr_with_subject_der(&high_tag, &[]).unwrap();
    rk_authn::verify_pkcs10_pem(g.csr_pem.as_bytes()).unwrap();
    submit_request_pem(&server, "c-high-tag", g.csr_pem.into_bytes()).await;
    operator_approve(&server, "c-high-tag", now).await;
    assert_eq!(
        Box::pin(reconcile_csr_outcome_at(
            &server,
            &ctx,
            &ca,
            &cfg,
            "c-high-tag",
            now
        ))
        .await,
        ReconcileOutcome::Done
    );
    let issued = fetch_csr(&server, "c-high-tag").await;
    let pem = String::from_utf8(issued.status.certificate.expect("issued")).unwrap();
    let leaf = parse_certificate(&decode_pem_all(&pem, "CERTIFICATE").unwrap().remove(0)).unwrap();
    assert_eq!(leaf.subject_der, unhex(CN_ALICE_NAME_DER));
    assert!(leaf.subject_orgs.is_empty());
}

/// RC16FB-01-I: an approved request an earlier release accepted and stored
/// (subject `CN=alice`, `postalCode` as `NumericString`, `serialNumber` as
/// `INTEGER`, raw bytes) still signs after the upgrade, with the subject Go
/// re-encodes. RC16FB-01-J: while the CA's `notAfter` is the controller's
/// second (or past), the attempt is a retryable signing error that writes
/// nothing; the retry with a valid CA issues the certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rc17_client_signer_retries_ca_expiry_and_signs_earlier_release_subjects() {
    let server = FakeServer::new();
    let ctx = RequestContext::default();
    let cfg = CsrControllerConfig::default();
    let now = unix_now();
    let expiring = ClusterCa::generate(
        &CaBootstrapConfig {
            validity_secs: 3600,
            ..CaBootstrapConfig::default()
        },
        &FixedClock::new(now - 3600),
    )
    .unwrap();
    assert_eq!(expiring.not_after_unix(), now);
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let raw = unhex(
        "303a310e300c06035504031305616c696365310e300c060355041112053738373031310a3008060355\
         0405020107310c300a060355040b0403726177",
    );
    let g = rk_authn::generate_csr_with_subject_der(&raw, &[]).unwrap();
    submit_request_pem(&server, "c-earlier", g.csr_pem.into_bytes()).await;
    operator_approve(&server, "c-earlier", now).await;

    assert_eq!(
        Box::pin(reconcile_csr_outcome_at(
            &server,
            &ctx,
            &expiring,
            &cfg,
            "c-earlier",
            now
        ))
        .await,
        ReconcileOutcome::SigningRetry
    );
    let pending = fetch_csr(&server, "c-earlier").await;
    assert!(pending.status.certificate.is_none(), "{:?}", pending.status);
    assert!(
        pending
            .status
            .conditions
            .iter()
            .all(|c| c.type_ != "Failed"),
        "{:?}",
        pending.status
    );

    assert_eq!(
        Box::pin(reconcile_csr_outcome_at(
            &server,
            &ctx,
            &ca,
            &cfg,
            "c-earlier",
            now
        ))
        .await,
        ReconcileOutcome::Done
    );
    let issued = fetch_csr(&server, "c-earlier").await;
    let pem = String::from_utf8(issued.status.certificate.expect("issued on retry")).unwrap();
    let leaf = parse_certificate(&decode_pem_all(&pem, "CERTIFICATE").unwrap().remove(0)).unwrap();
    // Go: `postalCode` re-encoded as a `PrintableString`, the non-string
    // `serialNumber` and `OU` dropped.
    assert_eq!(
        leaf.subject_der,
        unhex("3020310e300c060355041113053738373031310e300c06035504031305616c696365")
    );
}

/// A serving request as [`submit_serving_renewal`] stores it, of the node
/// `sr-a` unless a case changes a field.
struct ServingRenewal<'a> {
    node: &'a str,
    user: &'a str,
    groups: &'a [&'a str],
    dns: &'a [&'a str],
    ips: &'a [&'a str],
    usages: &'a [&'a str],
    /// Server-stamped fingerprint of the authenticating client certificate.
    presented: Option<String>,
}

const SERVING_USAGES: [&str; 2] = [usages::DIGITAL_SIGNATURE, usages::SERVER_AUTH];

impl ServingRenewal<'_> {
    /// `sr-a`'s own request for its name and `10.9.0.1`, authenticated by
    /// the client certificate of [`serving_claim`].
    fn own() -> Self {
        Self {
            node: "sr-a",
            user: "system:node:sr-a",
            groups: &["system:nodes"],
            dns: &["sr-a"],
            ips: &["10.9.0.1"],
            usages: &SERVING_USAGES,
            presented: Some(serving_fp()),
        }
    }
}

fn serving_fp() -> String {
    sha256_hex(b"client certificate of the current owner")
}

async fn submit_serving_renewal(server: &FakeServer, name: &str, r: &ServingRenewal<'_>, now: i64) {
    let dns: Vec<String> = r.dns.iter().map(|d| (*d).to_owned()).collect();
    let ips: Vec<std::net::IpAddr> = r.ips.iter().map(|i| i.parse().unwrap()).collect();
    let g = rk_authn::generate_node_serving_csr(r.node, &dns, &ips).unwrap();
    let mut csr = CertificateSigningRequest::default();
    csr.metadata.name = name.to_owned();
    csr.metadata.creation_timestamp = Time::from_unix_seconds(now);
    csr.spec = CertificateSigningRequestSpec {
        request: Some(g.csr_pem.into_bytes()),
        signer_name: rk_authn::SIGNER_KUBELET_SERVING.to_owned(),
        usages: r.usages.iter().map(|u| (*u).to_owned()).collect(),
        username: r.user.to_owned(),
        groups: r.groups.iter().map(|g| (*g).to_owned()).collect(),
        extra: r
            .presented
            .clone()
            .map(|fp| BTreeMap::from([(EXTRA_CLIENT_CERT_SHA256.to_owned(), Some(vec![fp]))])),
        ..CertificateSigningRequestSpec::default()
    };
    server
        .create_typed(
            &RequestContext::default(),
            &Kube(csr),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
}

/// The claim of `sr-a`, held by the owner of [`serving_fp`].
fn serving_claim(now: i64) -> NodeClaim {
    NodeClaim {
        node: "sr-a".to_owned(),
        csr_uid: "uid-sr-a".to_owned(),
        expires_at: now + 3600,
        claimed_at: now - 60,
        owner_generation: 1,
        owner_public_key: String::new(),
        cert_fingerprints: vec![CertFingerprint {
            sha256: serving_fp(),
            not_after: now + 3600,
        }],
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    }
}

async fn serving_claim_cm(server: &FakeServer) -> Kube<ConfigMap> {
    server
        .get_typed(
            &RequestContext::default(),
            NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned()),
            &claim_name("sr-a").unwrap(),
            &GetOptions::default(),
        )
        .await
        .unwrap()
}

/// A server with `sr-a`'s claim, a CA and the renewal policy switched on.
async fn serving_renewal_setup(now: i64) -> (FakeServer, ClusterCa, CsrControllerConfig) {
    let server = FakeServer::new();
    make_ns(&server, CLAIM_NAMESPACE).await;
    server
        .create_typed(
            &RequestContext::default(),
            &Kube(serving_claim(now).to_config_map(&claim_name("sr-a").unwrap())),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
    let cfg = CsrControllerConfig {
        approve_serving_renewals: true,
        ..CsrControllerConfig::default()
    };
    (server, ca, cfg)
}

async fn reconciled(
    server: &FakeServer,
    ca: &ClusterCa,
    cfg: &CsrControllerConfig,
    name: &str,
    now: i64,
) -> CertificateSigningRequest {
    let ctx = RequestContext::default();
    assert!(Box::pin(reconcile_csr_at(server, &ctx, ca, cfg, name, now)).await);
    fetch_csr(server, name).await
}

fn approved_reason(csr: &CertificateSigningRequest) -> Option<&str> {
    csr.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Approved")
        .map(|c| c.reason.as_str())
}

/// `approve_serving_renewals`: a node's first serving request waits for an
/// operator, whose approval pins its SANs; the next request for the same
/// SANs is approved and signed alone. Every request that differs in any
/// checked property stays pending: no condition, no certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serving_renewals_are_approved_only_for_the_sans_an_operator_approved() {
    let now = unix_now();
    let (server, ca, cfg) = serving_renewal_setup(now).await;

    submit_serving_renewal(&server, "first", &ServingRenewal::own(), now).await;
    let first = reconciled(&server, &ca, &cfg, "first", now).await;
    assert!(first.status.conditions.is_empty(), "{:?}", first.status);
    assert_eq!(
        ApprovedServingSans::from_config_map(&serving_claim_cm(&server).await.0),
        None,
        "a pending request pins nothing"
    );
    operator_approve(&server, "first", now).await;
    let first = reconciled(&server, &ca, &cfg, "first", now).await;
    assert!(first.status.certificate.is_some(), "{:?}", first.status);
    assert_eq!(
        ApprovedServingSans::from_config_map(&serving_claim_cm(&server).await.0),
        Some(ApprovedServingSans {
            owner_generation: 1,
            dns_names: vec!["sr-a".to_owned()],
            ip_addresses: vec!["10.9.0.1".parse().unwrap()],
        })
    );

    submit_serving_renewal(&server, "renewal", &ServingRenewal::own(), now).await;
    let renewal = reconciled(&server, &ca, &cfg, "renewal", now).await;
    assert_eq!(approved_reason(&renewal), Some(REASON_SERVING_RENEWAL));
    let pem = String::from_utf8(renewal.status.certificate.expect("signed")).unwrap();
    let der = decode_pem_all(&pem, "CERTIFICATE").unwrap().remove(0);
    let leaf = parse_certificate(&der).unwrap();
    assert_eq!(leaf.subject_cn.as_deref(), Some("system:node:sr-a"));
    assert_eq!(leaf.dns_names, vec!["sr-a".to_owned()]);
    assert_eq!(
        leaf.ip_addresses,
        vec!["10.9.0.1".parse::<std::net::IpAddr>().unwrap()]
    );

    let own = ServingRenewal::own;
    let with_client_auth = [
        usages::DIGITAL_SIGNATURE,
        usages::SERVER_AUTH,
        usages::CLIENT_AUTH,
    ];
    let refused = [
        (
            "another-ip",
            ServingRenewal {
                ips: &["10.9.0.2"],
                ..own()
            },
        ),
        (
            "added-ip",
            ServingRenewal {
                ips: &["10.9.0.1", "10.9.0.2"],
                ..own()
            },
        ),
        ("no-ip", ServingRenewal { ips: &[], ..own() }),
        ("no-dns", ServingRenewal { dns: &[], ..own() }),
        (
            "added-dns",
            ServingRenewal {
                dns: &["sr-a", "kubernetes.default.svc"],
                ..own()
            },
        ),
        (
            "wildcard",
            ServingRenewal {
                dns: &["*"],
                ..own()
            },
        ),
        (
            "client-usage",
            ServingRenewal {
                usages: &with_client_auth,
                ..own()
            },
        ),
        (
            "another-node",
            ServingRenewal {
                user: "system:node:sr-b",
                ..own()
            },
        ),
        (
            "not-a-node",
            ServingRenewal {
                user: "alice",
                ..own()
            },
        ),
        (
            "not-in-nodes",
            ServingRenewal {
                groups: &["system:authenticated"],
                ..own()
            },
        ),
        (
            "unknown-client-cert",
            ServingRenewal {
                presented: Some(sha256_hex(b"an earlier owner's certificate")),
                ..own()
            },
        ),
        (
            "no-client-cert",
            ServingRenewal {
                presented: None,
                ..own()
            },
        ),
        (
            "unclaimed-node",
            ServingRenewal {
                node: "sr-c",
                user: "system:node:sr-c",
                dns: &["sr-c"],
                ..own()
            },
        ),
    ];
    for (name, request) in &refused {
        submit_serving_renewal(&server, name, request, now).await;
        let c = reconciled(&server, &ca, &cfg, name, now).await;
        assert!(c.status.conditions.is_empty(), "{name}: {:?}", c.status);
        assert!(c.status.certificate.is_none(), "{name}");
    }

    // Switched off: the very request approved above waits for an operator.
    submit_serving_renewal(&server, "off", &own(), now).await;
    let off = reconciled(&server, &ca, &CsrControllerConfig::default(), "off", now).await;
    assert!(off.status.conditions.is_empty(), "{:?}", off.status);
}

/// The pin belongs to one ownership generation. Claim writes of that
/// generation keep it; once another owner takes the name over, neither the
/// old owner's nor the new owner's request is approved until an operator
/// approves again, and the operator's new approval replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serving_pin_survives_renewals_and_ends_with_the_ownership_generation() {
    let now = unix_now();
    let ctx = RequestContext::default();
    let (server, ca, cfg) = serving_renewal_setup(now).await;
    submit_serving_renewal(&server, "first", &ServingRenewal::own(), now).await;
    operator_approve(&server, "first", now).await;
    let _first = reconciled(&server, &ca, &cfg, "first", now).await;
    let pin = ApprovedServingSans::from_config_map(&serving_claim_cm(&server).await.0);
    assert!(pin.is_some());

    // The node renews its CLIENT certificate: the claim is rewritten.
    let key = generate_node_client_csr("sr-a").unwrap();
    let client = self_renewal_csr(
        "client-renewal",
        "sr-a",
        key.csr_pem,
        &serving_fp(),
        &sha256_hex(b"key"),
        now,
        false,
    );
    server
        .create_typed(&ctx, &Kube(client), &CreateOptions::default())
        .await
        .unwrap();
    let client = reconciled(&server, &ca, &cfg, "client-renewal", now).await;
    let client_pem = String::from_utf8(client.status.certificate.expect("renewed")).unwrap();
    let cm = serving_claim_cm(&server).await;
    let claim = NodeClaim::from_config_map(&cm.0).unwrap();
    assert!(
        claim.has_fingerprint(&cert_sha256(&client_pem)),
        "rewritten"
    );
    assert_eq!(ApprovedServingSans::from_config_map(&cm.0), pin, "kept");

    // … and the serving renewal authenticated by the NEW one is approved.
    let renewed = ServingRenewal {
        presented: Some(cert_sha256(&client_pem)),
        ..ServingRenewal::own()
    };
    submit_serving_renewal(&server, "renewal", &renewed, now).await;
    let renewal = reconciled(&server, &ca, &cfg, "renewal", now).await;
    assert_eq!(approved_reason(&renewal), Some(REASON_SERVING_RENEWAL));

    // Another owner takes the name over; the stale pin is still stored.
    let new_owner = sha256_hex(b"client certificate of the next owner");
    let next = NodeClaim {
        csr_uid: "uid-next".to_owned(),
        owner_generation: 2,
        cert_fingerprints: vec![CertFingerprint {
            sha256: new_owner.clone(),
            not_after: now + 3600,
        }],
        ..serving_claim(now)
    };
    let mut taken = Kube(next.to_config_map(&cm.0.metadata.name));
    taken.0.metadata = serving_claim_cm(&server).await.0.metadata;
    taken.0.data.as_mut().unwrap().insert(
        CLAIM_KEY_APPROVED_SERVING_SANS.to_owned(),
        cm.0.data.as_ref().unwrap()[CLAIM_KEY_APPROVED_SERVING_SANS].clone(),
    );
    server
        .update_typed(&ctx, &taken, &UpdateOptions::default())
        .await
        .unwrap();
    let next_request = ServingRenewal {
        presented: Some(new_owner),
        ..ServingRenewal::own()
    };
    submit_serving_renewal(&server, "old-owner", &renewed, now).await;
    submit_serving_renewal(&server, "new-owner", &next_request, now).await;
    for name in ["old-owner", "new-owner"] {
        let c = reconciled(&server, &ca, &cfg, name, now).await;
        assert!(c.status.conditions.is_empty(), "{name}: {:?}", c.status);
    }

    operator_approve(&server, "new-owner", now).await;
    let _issued = reconciled(&server, &ca, &cfg, "new-owner", now).await;
    let repinned = ApprovedServingSans::from_config_map(&serving_claim_cm(&server).await.0);
    assert_eq!(repinned.map(|p| p.owner_generation), Some(2));
    submit_serving_renewal(&server, "new-owner-2", &next_request, now).await;
    let c = reconciled(&server, &ca, &cfg, "new-owner-2", now).await;
    assert_eq!(approved_reason(&c), Some(REASON_SERVING_RENEWAL));
}

/// Interrupted between approval and signing: an auto-approved renewal is
/// re-checked, so it is signed while the pin still matches and `Failed`
/// (never signed) once an operator removed the pin. An operator's own
/// approval is signed whatever the pin or the claim says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_serving_renewal_is_rechecked_before_it_is_signed() {
    let now = unix_now();
    let ctx = RequestContext::default();
    let (server, ca, cfg) = serving_renewal_setup(now).await;
    submit_serving_renewal(&server, "first", &ServingRenewal::own(), now).await;
    operator_approve(&server, "first", now).await;
    let _first = reconciled(&server, &ca, &cfg, "first", now).await;

    // Approved by the policy, then the controller stopped before signing.
    for name in ["still-valid", "revoked"] {
        submit_serving_renewal(&server, name, &ServingRenewal::own(), now).await;
        let mut csr = Kube(fetch_csr(&server, name).await);
        csr.0
            .status
            .conditions
            .push(CertificateSigningRequestCondition {
                type_: "Approved".to_owned(),
                status: "True".to_owned(),
                reason: REASON_SERVING_RENEWAL.to_owned(),
                ..CertificateSigningRequestCondition::default()
            });
        let target = ObjectRef::new(
            <CsrObj as ResourceObject>::gvr(),
            NamespaceScope::Cluster,
            name,
        );
        server
            .update_subresource_typed(
                &ctx,
                &target,
                &Subresource::Custom("approval".to_owned()),
                &csr,
                &UpdateOptions::default(),
            )
            .await
            .unwrap();
    }
    let c = reconciled(&server, &ca, &cfg, "still-valid", now).await;
    assert!(c.status.certificate.is_some(), "{:?}", c.status);

    let mut cm = serving_claim_cm(&server).await;
    let removed =
        cm.0.data
            .as_mut()
            .unwrap()
            .remove(CLAIM_KEY_APPROVED_SERVING_SANS);
    assert!(removed.is_some());
    server
        .update_typed(&ctx, &cm, &UpdateOptions::default())
        .await
        .unwrap();
    let c = reconciled(&server, &ca, &cfg, "revoked", now).await;
    assert!(c.status.certificate.is_none(), "never signed");
    assert!(
        c.status.conditions.iter().any(|c| c.type_ == "Failed"),
        "{:?}",
        c.status
    );

    // An operator may approve a request the policy never would; it is
    // signed, but pins nothing.
    let unknown = ServingRenewal {
        presented: None,
        ips: &["10.9.0.9"],
        ..ServingRenewal::own()
    };
    submit_serving_renewal(&server, "manual", &unknown, now).await;
    operator_approve(&server, "manual", now).await;
    let c = reconciled(&server, &ca, &cfg, "manual", now).await;
    assert!(c.status.certificate.is_some(), "{:?}", c.status);
    assert_eq!(
        ApprovedServingSans::from_config_map(&serving_claim_cm(&server).await.0),
        None
    );
}
