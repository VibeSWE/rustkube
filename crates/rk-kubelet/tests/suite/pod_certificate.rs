//! `podCertificate` + `clusterTrustBundle` projected volumes end to end
//! (conformance `[sig-auth] Projected PodCertificate ... should allow server
//! and client pods to establish an mTLS connection` / `should honor
//! UserAnnotations for SPIFFE URI path`): the kubelet requests
//! `PodCertificateRequest`s for two pods, an in-process signer certifies the
//! proven stub keys under a CA published as a `ClusterTrustBundle`, the
//! kubelet materialises trust anchors + key + chain through the real
//! `HostVolumeManager`, and the two pods' files complete a real `rustls`
//! mutual-TLS handshake. Also: rotation keeps serving the old credentials
//! until the replacement is issued, a restarted kubelet never adopts a
//! request whose key it does not hold, and a denied request is re-requested.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rk_api_certificates::{ClusterTrustBundle, ClusterTrustBundleSpec, PodCertificateRequest};
use rk_api_core::core_v1 as v1;
use rk_api_meta::{Condition, LabelSelector, ObjectMeta, Time};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, LeafKeyUsage};
use rk_client_api::{Identity, RequestContext, RkClient, UpdateOptions};
use rk_kubelet::SystemClock;
use rk_kubelet::api::Typed;
use rk_kubelet::downward::PodRuntimeFacts;
use rk_kubelet::fake::FakeApiServer;
use rk_kubelet::volumes::{
    HostVolumeManager, PCR_ROTATION_POLL, VolumeManager, VolumeSources, fetch_volume_sources,
    plan_volumes,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NS: &str = "default";
const NODE: &str = "node-1";
const SIGNER: &str = "example.com/mtls";
const SPIFFE_KEY: &str = "spiffe.example.com/path";

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "rk-kubelet-podcert-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

fn ctx() -> RequestContext {
    RequestContext::new(Identity::node(NODE).expect("node identity"))
}

fn new_ca() -> ClusterCa {
    ClusterCa::generate(&CaBootstrapConfig::default(), &rk_authn::SystemClock).expect("ca")
}

fn ctb(name: &str, signer: &str, labels: &[(&str, &str)], pem: &str) -> ClusterTrustBundle {
    ClusterTrustBundle {
        metadata: ObjectMeta {
            name: name.to_owned(),
            labels: Some(
                labels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            ),
            ..ObjectMeta::default()
        },
        spec: ClusterTrustBundleSpec {
            signer_name: signer.to_owned(),
            trust_bundle: pem.to_owned(),
        },
        ..ClusterTrustBundle::default()
    }
}

/// API objects of the scenario: the pods' ServiceAccount and Node, the
/// signer's CA as a labelled `ClusterTrustBundle`, and two decoys that a
/// correct `signerName` + `labelSelector` projection must leave out.
fn seed(api: &FakeApiServer, ca: &ClusterCa) -> ClusterCa {
    let mut sa = v1::ServiceAccount::default();
    "default".clone_into(&mut sa.metadata.name);
    NS.clone_into(&mut sa.metadata.namespace);
    api.create(&sa).expect("sa");
    let mut node = v1::Node::default();
    NODE.clone_into(&mut node.metadata.name);
    api.create(&node).expect("node");
    api.create(&ctb(
        "example.com:mtls:ca",
        SIGNER,
        &[("app", "mtls")],
        ca.cert_pem(),
    ))
    .expect("ctb");
    let decoy = new_ca();
    api.create(&ctb(
        "example.com:mtls:unlabelled",
        SIGNER,
        &[("app", "other")],
        decoy.cert_pem(),
    ))
    .expect("decoy ctb (label)");
    api.create(&ctb(
        "example.com:other:ca",
        "example.com/other",
        &[("app", "mtls")],
        decoy.cert_pem(),
    ))
    .expect("decoy ctb (signer)");
    decoy
}

/// A pod mounting the signer's trust anchors and its own key + chain (as
/// separate files and as a combined credential bundle).
fn mtls_pod(name: &str, uid: &str, spiffe_path: &str) -> v1::Pod {
    let mut p = v1::Pod::default();
    name.clone_into(&mut p.metadata.name);
    NS.clone_into(&mut p.metadata.namespace);
    uid.clone_into(&mut p.metadata.uid);
    NODE.clone_into(&mut p.spec.node_name);
    "default".clone_into(&mut p.spec.service_account_name);
    p.spec.volumes = vec![v1::Volume {
        name: "mtls".to_owned(),
        volume_source: v1::VolumeSource {
            projected: Some(Box::new(v1::ProjectedVolumeSource {
                sources: Some(vec![
                    v1::VolumeProjection {
                        cluster_trust_bundle: Some(Box::new(v1::ClusterTrustBundleProjection {
                            signer_name: Some(SIGNER.to_owned()),
                            label_selector: Some(Box::new(LabelSelector {
                                match_labels: Some(BTreeMap::from([(
                                    "app".to_owned(),
                                    "mtls".to_owned(),
                                )])),
                                ..LabelSelector::default()
                            })),
                            path: "ca.pem".to_owned(),
                            ..v1::ClusterTrustBundleProjection::default()
                        })),
                        ..v1::VolumeProjection::default()
                    },
                    v1::VolumeProjection {
                        pod_certificate: Some(Box::new(v1::PodCertificateProjection {
                            signer_name: SIGNER.to_owned(),
                            key_type: "ECDSAP256".to_owned(),
                            max_expiration_seconds: Some(7200),
                            key_path: "tls.key".to_owned(),
                            certificate_chain_path: "tls.crt".to_owned(),
                            credential_bundle_path: "bundle.pem".to_owned(),
                            user_annotations: Some(BTreeMap::from([(
                                SPIFFE_KEY.to_owned(),
                                spiffe_path.to_owned(),
                            )])),
                            ..v1::PodCertificateProjection::default()
                        })),
                        ..v1::VolumeProjection::default()
                    },
                ]),
                default_mode: Some(0o600),
                ..v1::ProjectedVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    }];
    p
}

/// The in-process signer: verifies proof of possession, then certifies the
/// stub key for `<pod>.<ns>.pod` (client + server auth) with the SPIFFE path
/// from `unverifiedUserAnnotations` as the subject CN, exactly
/// `maxExpirationSeconds` long, and issues through `/status`.
async fn sign_pending(api: &FakeApiServer, ca: &ClusterCa) -> usize {
    let mut issued_count = 0;
    for pcr in api.list::<PodCertificateRequest>() {
        let decided = !pcr.status.certificate_chain.is_empty()
            || pcr.status.conditions.iter().any(|c| c.status == "True");
        if decided {
            continue;
        }
        assert_eq!(pcr.spec.signer_name, SIGNER);
        let stub = pcr.spec.stub_pkc_s10_request.as_deref().expect("stub");
        let public_key = rk_authn::verify_pkcs10_der(stub).expect("proof of possession");
        let spiffe = pcr
            .spec
            .unverified_user_annotations
            .as_ref()
            .and_then(|a| a.get(SPIFFE_KEY))
            .expect("userAnnotations reach the request")
            .clone();
        let lifetime = pcr.spec.max_expiration_seconds.expect("defaulted");
        let mut spec = LeafCertSpec::server(
            spiffe,
            vec![format!("{}.{NS}.pod", pcr.spec.pod_name)],
            Vec::new(),
        );
        spec.usages = LeafKeyUsage::ClientAndServerAuth;
        spec.not_before_skew_secs = 0;
        spec.validity_secs = u64::try_from(lifetime).expect("positive");
        let issued = ca
            .sign_public_key(&spec, &public_key, &rk_authn::SystemClock)
            .expect("sign");
        let mut upd = pcr;
        upd.status.certificate_chain = issued.cert_pem;
        upd.status.not_before = Some(Time::from_unix_seconds(issued.not_before_unix));
        upd.status.not_after = Some(Time::from_unix_seconds(issued.not_after_unix));
        upd.status.begin_refresh_at = Some(Time::from_unix_seconds(
            issued.not_before_unix + i64::from(lifetime) / 2,
        ));
        upd.status.conditions = vec![Condition {
            type_: "Issued".to_owned(),
            status: "True".to_owned(),
            reason: "Issued".to_owned(),
            ..Condition::default()
        }];
        api.update_status(&ctx(), &Typed(upd), &UpdateOptions::default())
            .await
            .expect("issue");
        issued_count += 1;
    }
    issued_count
}

async fn deny(api: &FakeApiServer, name: &str) {
    let mut pcr = api.get::<PodCertificateRequest>(NS, name).expect("pcr");
    pcr.status.conditions = vec![Condition {
        type_: "Denied".to_owned(),
        status: "True".to_owned(),
        reason: "Test".to_owned(),
        ..Condition::default()
    }];
    api.update_status(&ctx(), &Typed(pcr), &UpdateOptions::default())
        .await
        .expect("deny");
}

fn pcrs_of(api: &FakeApiServer, pod: &str) -> Vec<PodCertificateRequest> {
    api.list::<PodCertificateRequest>()
        .into_iter()
        .filter(|p| p.spec.pod_name == pod)
        .collect()
}

/// Files of one pod's `mtls` volume, as the container would read them.
struct Creds {
    ca: Vec<u8>,
    key: Vec<u8>,
    chain: Vec<u8>,
    bundle: Vec<u8>,
}

fn materialise(root: &Path, pod: &v1::Pod, sources: &VolumeSources) -> Creds {
    let plans = plan_volumes(pod, sources, &PodRuntimeFacts::default()).expect("plans");
    let mgr = HostVolumeManager::new(root, false);
    let vols = mgr.setup(&pod.metadata.uid, &plans).expect("setup");
    let dir = vols.paths.get("mtls").expect("mtls volume").clone();
    let read = |f: &str| std::fs::read(dir.join(f)).expect(f);
    for f in ["tls.key", "bundle.pem"] {
        let mode = std::fs::metadata(dir.join(f))
            .expect(f)
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{f}: private key material is owner-only");
    }
    Creds {
        ca: read("ca.pem"),
        key: read("tls.key"),
        chain: read("tls.crt"),
        bundle: read("bundle.pem"),
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    // The ring provider is the workspace TLS backend (no aws-lc / PQ KEMs).
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

fn certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .expect("PEM certificates")
}

fn private_key(pem: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(pem).expect("PEM private key")
}

fn roots(pem: &[u8]) -> Arc<rustls::RootCertStore> {
    let mut r = rustls::RootCertStore::empty();
    for c in certs(pem) {
        r.add(c).expect("trust anchor");
    }
    Arc::new(r)
}

/// One mutual-TLS exchange over an in-memory pipe: the server presents
/// `tls.key` + `tls.crt` and requires a client certificate chaining to its
/// `ca.pem`; the client trusts its own `ca.pem` and authenticates with its
/// combined `bundle.pem`. Returns the client certificate's subject CN as
/// seen by the server.
async fn mtls_exchange(
    server: &Creds,
    client: &Creds,
    server_name: &str,
) -> Result<String, String> {
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(roots(&server.ca), provider())
            .build()
            .map_err(|e| format!("{e}"))?;
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("{e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs(&server.chain), private_key(&server.key))
        .map_err(|e| format!("{e}"))?;
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("{e}"))?
        .with_root_certificates(roots(&client.ca))
        .with_client_auth_cert(certs(&client.bundle), private_key(&client.bundle))
        .map_err(|e| format!("{e}"))?;
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let server_task = tokio::spawn(async move {
        let mut tls = acceptor
            .accept(server_io)
            .await
            .map_err(|e| format!("server handshake: {e}"))?;
        let peer = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec())
            .ok_or_else(|| "no client certificate".to_owned())?;
        let mut buf = [0_u8; 4];
        tls.read_exact(&mut buf)
            .await
            .map_err(|e| format!("server read: {e}"))?;
        if &buf != b"ping" {
            return Err(format!("server got {buf:?}"));
        }
        tls.write_all(b"pong")
            .await
            .map_err(|e| format!("server write: {e}"))?;
        tls.flush()
            .await
            .map_err(|e| format!("server flush: {e}"))?;
        let parsed = rk_authn::parse_certificate(&peer).map_err(|e| format!("{e}"))?;
        Ok::<_, String>(parsed.subject_cn.unwrap_or_default())
    });
    let name = ServerName::try_from(server_name.to_owned()).map_err(|e| format!("{e}"))?;
    let client = async {
        let mut tls = connector
            .connect(name, client_io)
            .await
            .map_err(|e| format!("client handshake: {e}"))?;
        tls.write_all(b"ping")
            .await
            .map_err(|e| format!("client write: {e}"))?;
        tls.flush()
            .await
            .map_err(|e| format!("client flush: {e}"))?;
        let mut buf = [0_u8; 4];
        tls.read_exact(&mut buf)
            .await
            .map_err(|e| format!("client read: {e}"))?;
        if &buf == b"pong" {
            Ok(())
        } else {
            Err(format!("client got {buf:?}"))
        }
    };
    let client_res = tokio::time::timeout(Duration::from_secs(20), client)
        .await
        .map_err(|_elapsed| "client timed out".to_owned())?;
    let server_res = tokio::time::timeout(Duration::from_secs(20), server_task)
        .await
        .map_err(|_elapsed| "server timed out".to_owned())?
        .map_err(|e| format!("{e}"))?;
    let cn = server_res?;
    client_res?;
    Ok(cn)
}

/// Kubelet fetch → (pending) → signer → kubelet fetch → issued sources.
async fn issue_for(api: &FakeApiServer, ca: &ClusterCa, pod: &v1::Pod) -> VolumeSources {
    let now = SystemTime::now();
    let first = fetch_volume_sources(api, &ctx(), pod, None, now)
        .await
        .expect("request");
    let e = plan_volumes(pod, &first, &PodRuntimeFacts::default())
        .expect_err("no credentials before issuance");
    assert!(
        e.to_string().contains("waiting for PodCertificateRequest"),
        "{e}"
    );
    assert!(sign_pending(api, ca).await >= 1);
    let issued = fetch_volume_sources(api, &ctx(), pod, Some(&first), now)
        .await
        .expect("poll");
    let st = issued.pod_certificates.values().next().expect("state");
    assert!(st.certificate_chain.is_some(), "{st:?}");
    assert!(
        !format!("{issued:?}").contains("PRIVATE KEY"),
        "private keys never reach Debug output"
    );
    issued
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_and_client_pods_establish_mtls_with_projected_pod_certificates() {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ca = new_ca();
    let decoy_ca = seed(&api, &ca);
    let server_pod = mtls_pod("server", "uid-server", "/ns/default/sa/server");
    let client_pod = mtls_pod("client", "uid-client", "/ns/default/sa/client");

    let server_src = issue_for(&api, &ca, &server_pod).await;
    let client_src = issue_for(&api, &ca, &client_pod).await;

    // The kubelet's requests bind the real pod / ServiceAccount / Node
    // identities, carry the userAnnotations verbatim, are owned by the pod
    // (garbage-collected with it) and use a server-generated name.
    let sa_uid = api
        .get::<v1::ServiceAccount>(NS, "default")
        .expect("sa")
        .metadata
        .uid;
    let node_uid = api.get::<v1::Node>("", NODE).expect("node").metadata.uid;
    for (pod, path) in [
        (&server_pod, "/ns/default/sa/server"),
        (&client_pod, "/ns/default/sa/client"),
    ] {
        let reqs = pcrs_of(&api, &pod.metadata.name);
        assert_eq!(reqs.len(), 1, "one request per source");
        let pcr = reqs.first().expect("pcr");
        assert!(
            pcr.metadata
                .name
                .starts_with(&format!("req-{}-", pod.metadata.name)),
            "{}",
            pcr.metadata.name
        );
        let owner = pcr.metadata.owner_references.first().expect("owner");
        assert_eq!(
            (owner.kind.as_str(), owner.name.as_str(), owner.uid.as_str()),
            ("Pod", pod.metadata.name.as_str(), pod.metadata.uid.as_str())
        );
        assert_eq!(pcr.spec.pod_uid, pod.metadata.uid);
        assert_eq!(pcr.spec.service_account_name, "default");
        assert_eq!(pcr.spec.service_account_uid, sa_uid);
        assert!(!sa_uid.is_empty());
        assert_eq!(pcr.spec.node_name, NODE);
        assert_eq!(pcr.spec.node_uid, node_uid);
        assert_eq!(pcr.spec.max_expiration_seconds, Some(7200));
        assert_eq!(
            pcr.spec.unverified_user_annotations,
            Some(BTreeMap::from([(SPIFFE_KEY.to_owned(), path.to_owned())]))
        );
    }

    let root = scratch("mtls");
    let server = materialise(&root, &server_pod, &server_src);
    let client = materialise(&root, &client_pod, &client_src);

    // Trust anchors: exactly the signer's labelled bundle (decoys excluded).
    assert_eq!(certs(&server.ca).len(), 1);
    assert_eq!(certs(&server.ca), certs(ca.cert_pem().as_bytes()));
    assert_eq!(server.ca, client.ca);
    // The combined bundle is key followed by chain.
    let bundle = String::from_utf8(server.bundle.clone()).expect("utf8");
    assert!(
        bundle.starts_with("-----BEGIN PRIVATE KEY-----"),
        "{bundle}"
    );
    assert_eq!(certs(&server.bundle), certs(&server.chain));
    assert_eq!(
        private_key(&server.bundle).secret_der(),
        private_key(&server.key).secret_der()
    );
    assert_ne!(server.key, client.key, "every pod gets its own key");

    // Real mutual TLS between the two pods' projected files; the server
    // sees the client's SPIFFE identity derived from its userAnnotations.
    let cn = mtls_exchange(&server, &client, "server.default.pod")
        .await
        .expect("mTLS between server and client pods");
    assert_eq!(cn, "/ns/default/sa/client");
    // And the other way round.
    let cn = mtls_exchange(&client, &server, "client.default.pod")
        .await
        .expect("mTLS between client and server pods");
    assert_eq!(cn, "/ns/default/sa/server");

    // A client with a certificate from an untrusted CA is refused...
    let rogue_leaf = decoy_ca
        .sign_leaf(
            &LeafCertSpec::client("/ns/default/sa/rogue", Vec::new()),
            &rk_authn::SystemClock,
        )
        .expect("rogue leaf");
    let rogue = Creds {
        ca: client.ca.clone(),
        key: rogue_leaf.key_pem.as_bytes().to_vec(),
        chain: rogue_leaf.cert_pem.as_bytes().to_vec(),
        bundle: [
            rogue_leaf.key_pem.as_bytes(),
            rogue_leaf.cert_pem.as_bytes(),
        ]
        .concat(),
    };
    assert!(
        mtls_exchange(&server, &rogue, "server.default.pod")
            .await
            .is_err(),
        "untrusted client certificate must be rejected"
    );
    // ...and so is a server name the signer did not certify.
    assert!(
        mtls_exchange(&server, &client, "other.default.pod")
            .await
            .is_err(),
        "server certificate must not be accepted for another name"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_keeps_serving_until_reissued_and_never_adopts_foreign_requests() {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ca = new_ca();
    seed(&api, &ca);
    let server_pod = mtls_pod("server", "uid-server", "/ns/default/sa/server");
    let client_pod = mtls_pod("client", "uid-client", "/ns/default/sa/client");
    let client_src = issue_for(&api, &ca, &client_pod).await;
    let issued = issue_for(&api, &ca, &server_pod).await;
    let key_of = |s: &VolumeSources| {
        s.pod_certificates
            .get(&("mtls".to_owned(), 1))
            .expect("podCertificate source 1 of volume mtls")
            .clone()
    };
    let old = key_of(&issued);
    assert!(old.refresh_at.is_some(), "beginRefreshAt is honoured");

    // The refresh deadline passes: a replacement is requested, but the
    // issued key + chain keep being served while it is pending.
    let now = SystemTime::now();
    let mut due = issued.clone();
    for st in due.pod_certificates.values_mut() {
        st.refresh_at = Some(now - Duration::from_secs(1));
    }
    let rotating = fetch_volume_sources(&api, &ctx(), &server_pod, Some(&due), now)
        .await
        .expect("rotate");
    let st = key_of(&rotating);
    let pending = st.pending.clone().expect("replacement requested");
    assert_eq!(st.key_pem, old.key_pem);
    assert_eq!(st.certificate_chain, old.certificate_chain);
    assert_ne!(pending.key_pem, old.key_pem, "fresh key per request");
    assert_eq!(
        st.refresh_at,
        Some(now + PCR_ROTATION_POLL),
        "a pending rotation is re-polled on a bounded interval, never spun on"
    );
    assert_eq!(pcrs_of(&api, "server").len(), 2);
    let root = scratch("rotate");
    let served = materialise(&root, &server_pod, &rotating);
    assert_eq!(served.key, old.key_pem.as_bytes(), "old key still served");

    // Polling while the signer is slow creates nothing new.
    let still = fetch_volume_sources(&api, &ctx(), &server_pod, Some(&rotating), now)
        .await
        .expect("poll");
    assert_eq!(key_of(&still).pending, Some(pending.clone()));
    assert_eq!(pcrs_of(&api, "server").len(), 2);

    // Issued: key and chain are swapped together, and mTLS works with them.
    assert_eq!(sign_pending(&api, &ca).await, 1);
    let rotated = fetch_volume_sources(&api, &ctx(), &server_pod, Some(&still), now)
        .await
        .expect("swap");
    let st = key_of(&rotated);
    assert!(st.pending.is_none());
    assert_eq!(st.pcr_name, pending.pcr_name);
    assert_eq!(st.key_pem, pending.key_pem);
    assert_ne!(st.certificate_chain, old.certificate_chain);
    let server = materialise(&root, &server_pod, &rotated);
    let client = materialise(&root, &client_pod, &client_src);
    assert_eq!(
        mtls_exchange(&server, &client, "server.default.pod").await,
        Ok("/ns/default/sa/client".to_owned())
    );

    // A restarted kubelet (no in-memory state) requests afresh: it never
    // adopts an existing request, whose private key it does not hold.
    let before = pcrs_of(&api, "server");
    let restarted = fetch_volume_sources(&api, &ctx(), &server_pod, None, now)
        .await
        .expect("restart");
    let st = key_of(&restarted);
    assert!(st.certificate_chain.is_none());
    assert!(
        before.iter().all(|p| p.metadata.name != st.pcr_name),
        "{} reused",
        st.pcr_name
    );

    // A denied request is replaced by a fresh one (fresh key, new name).
    deny(&api, &st.pcr_name).await;
    let retried = fetch_volume_sources(&api, &ctx(), &server_pod, Some(&restarted), now)
        .await
        .expect("retry");
    let st2 = key_of(&retried);
    assert_ne!(st2.pcr_name, st.pcr_name);
    assert_ne!(st2.key_pem, st.key_pem);
    assert!(st2.certificate_chain.is_none());

    // A missing ServiceAccount fails the volume instead of minting a
    // request with an invented identity.
    let mut orphan = mtls_pod("orphan", "uid-orphan", "/x");
    orphan.spec.service_account_name = "missing".to_owned();
    assert!(
        fetch_volume_sources(&api, &ctx(), &orphan, None, now)
            .await
            .is_err()
    );
    assert!(pcrs_of(&api, "orphan").is_empty());
    std::fs::remove_dir_all(&root).ok();
}

/// The kubelet projects a chain only once the request carries BOTH an
/// `Issued=True` condition and a non-empty `certificateChain`: a chain
/// without the condition stays pending (never written to the volume).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_chain_without_issued_condition_is_never_projected() {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ca = new_ca();
    seed(&api, &ca);
    let pod = mtls_pod("server", "uid-server", "/ns/default/sa/server");
    let now = SystemTime::now();
    let first = fetch_volume_sources(&api, &ctx(), &pod, None, now)
        .await
        .expect("request");
    assert_eq!(sign_pending(&api, &ca).await, 1);
    let name = pcrs_of(&api, "server")
        .first()
        .expect("pcr")
        .metadata
        .name
        .clone();

    // Strip `Issued=True`, keeping the chain.
    let mut pcr = api.get::<PodCertificateRequest>(NS, &name).expect("pcr");
    assert!(!pcr.status.certificate_chain.is_empty());
    let issued_conditions = std::mem::take(&mut pcr.status.conditions);
    api.update_status(&ctx(), &Typed(pcr), &UpdateOptions::default())
        .await
        .expect("strip Issued");
    let polled = fetch_volume_sources(&api, &ctx(), &pod, Some(&first), now)
        .await
        .expect("poll");
    let st = polled.pod_certificates.values().next().expect("state");
    assert!(st.certificate_chain.is_none(), "{st:?}");
    let e = plan_volumes(&pod, &polled, &PodRuntimeFacts::default())
        .expect_err("a chain without Issued=True is not projected");
    assert!(
        e.to_string().contains("waiting for PodCertificateRequest"),
        "{e}"
    );

    // `Issued=False` with a chain is still not issued.
    let mut pcr = api.get::<PodCertificateRequest>(NS, &name).expect("pcr");
    pcr.status.conditions = issued_conditions.clone();
    for c in &mut pcr.status.conditions {
        "False".clone_into(&mut c.status);
    }
    api.update_status(&ctx(), &Typed(pcr), &UpdateOptions::default())
        .await
        .expect("Issued=False");
    let polled = fetch_volume_sources(&api, &ctx(), &pod, Some(&polled), now)
        .await
        .expect("poll");
    let st = polled.pod_certificates.values().next().expect("state");
    assert!(st.certificate_chain.is_none(), "{st:?}");

    // Restoring `Issued=True` projects it.
    let mut pcr = api.get::<PodCertificateRequest>(NS, &name).expect("pcr");
    pcr.status.conditions = issued_conditions;
    api.update_status(&ctx(), &Typed(pcr), &UpdateOptions::default())
        .await
        .expect("Issued=True");
    let issued = fetch_volume_sources(&api, &ctx(), &pod, Some(&polled), now)
        .await
        .expect("poll");
    let st = issued.pod_certificates.values().next().expect("state");
    assert!(st.certificate_chain.is_some(), "{st:?}");
    plan_volumes(&pod, &issued, &PodRuntimeFacts::default()).expect("issued credentials plan");
}
