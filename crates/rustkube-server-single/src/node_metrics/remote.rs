//! F-173: keeps the built-in `metrics.k8s.io` engine's sources covering
//! every Node ([`super::cluster`] plans them).
//!
//! One background task per server re-reads the Nodes every [`NODE_RESYNC`]
//! from the local store (`resourceVersion=0`: no quorum read, no write) and
//! installs a new source list only when a scrape target changed. Requests
//! never look up nodes or build TLS: they only read the engine.
//!
//! Remote kubelets are scraped exactly as the node proxy dials them: the
//! cluster CA must sign the kubelet's serving certificate for the dialed IP,
//! and the API server presents its unprivileged
//! [`USER_APISERVER_KUBELET_CLIENT`] certificate (RBAC
//! `system:kubelet-api-admin`, which holds `nodes/metrics`). A kubelet whose
//! serving CSR is not approved yet fails the handshake and is omitted until
//! it is, with one log line when it starts failing and one when it recovers.

use std::sync::{Arc, Weak};
use std::time::Duration;

use rk_api_core::Node;
use rk_apiserver::{ApiPipeline, ListParams};
use rk_informer::ShutdownSignal;
use rk_metrics_api::{KubeletHttpsSource, MetricsApi, MetricsSource};
use rk_store_api::KvStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::task::JoinHandle;

use super::cluster::{
    HealthChange, KubeletTarget, ScrapeHealth, SourceSet, plan_targets_with_loopback,
};
use crate::authz::USER_APISERVER_KUBELET_CLIENT;
use crate::error::{ServerError, err_server};
use crate::log;
use crate::node_proxy::KUBELET_ADDRESS_TYPES;
use crate::pki::ClusterPki;

/// How often the Node list is re-read.
pub const NODE_RESYNC: Duration = Duration::from_secs(10);

const COMPONENT: &str = "metrics-api";

/// Per-node kubelet scrape TLS factory: shares the pre-validated cluster CA
/// verifier and unprivileged client-certificate resolver while binding each
/// remote node's `ServerCertVerifier` to that node's Kubernetes identity, so a
/// serving certificate issued to another node on the same cluster CA is
/// rejected during the TLS handshake.
pub struct KubeletScrapeTls {
    provider: Arc<rustls::crypto::CryptoProvider>,
    verifier: Arc<rustls::client::WebPkiServerVerifier>,
    client_auth: Arc<dyn rustls::client::ResolvesClientCert>,
}

impl core::fmt::Debug for KubeletScrapeTls {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletScrapeTls").finish_non_exhaustive()
    }
}

impl KubeletScrapeTls {
    /// Builds a `rustls::ClientConfig` whose server-certificate verifier
    /// requires the peer leaf to chain to the cluster CA, match the dialed IP
    /// SAN, AND identify `node` (`CN=system:node:<node>` or exact DNS SAN).
    ///
    /// # Errors
    /// TLS client configuration error.
    pub fn config_for_node(&self, node: &str) -> Result<Arc<rustls::ClientConfig>, ServerError> {
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| err_server(format!("metrics kubelet client TLS versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(KubeletNodeCertVerifier {
                inner: Arc::clone(&self.verifier),
                node: node.to_owned(),
            }))
            .with_client_cert_resolver(Arc::clone(&self.client_auth));
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        // Disable session resumption so `verify_server_cert` always enforces
        // the per-node identity check on every handshake.
        tls.resumption = rustls::client::Resumption::disabled();
        Ok(Arc::new(tls))
    }
}

struct NodeIdentityError {
    node: String,
    why: String,
}

impl core::fmt::Debug for NodeIdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

impl core::fmt::Display for NodeIdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "kubelet serving certificate does not identify node {:?}: {}",
            self.node, self.why
        )
    }
}

impl std::error::Error for NodeIdentityError {}

#[derive(Debug)]
struct KubeletNodeCertVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    node: String,
}

fn kubelet_leaf_identifies(der: &[u8], node: &str) -> Result<(), String> {
    let leaf = rk_authn::parse_certificate(der).map_err(|e| e.to_string())?;
    if leaf.subject_cn_count > 1 {
        return Err(format!(
            "its subject carries {} common names",
            leaf.subject_cn_count
        ));
    }
    if let Some(cn) = leaf.subject_cn.as_deref() {
        if let Some(named) = cn.strip_prefix(rk_authn::csr::NODE_CN_PREFIX) {
            return if named == node {
                Ok(())
            } else {
                Err(format!("it is the certificate of node {named:?}"))
            };
        }
    }
    if leaf
        .dns_names
        .iter()
        .any(|d| rk_authn::is_exact_dns_name(d) && d.eq_ignore_ascii_case(node))
    {
        Ok(())
    } else {
        Err("no system:node subject or exact DNS SAN names it".to_owned())
    }
}

impl rustls::client::danger::ServerCertVerifier for KubeletNodeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        kubelet_leaf_identifies(end_entity.as_ref(), &self.node).map_err(|why| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
                Arc::new(NodeIdentityError {
                    node: self.node.clone(),
                    why,
                }),
            )))
        })?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The kubelet scrape client factory: trusts exactly the cluster CA, verifies
/// per-node identity on every peer leaf certificate, and presents a
/// [`USER_APISERVER_KUBELET_CLIENT`] certificate (issued in memory).
///
/// # Errors
/// Certificate issuance or TLS client construction.
pub fn kubelet_scrape_tls(pki: &ClusterPki) -> Result<Arc<KubeletScrapeTls>, ServerError> {
    let leaf = pki.issue_client_cert(USER_APISERVER_KUBELET_CLIENT, Vec::new())?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(pki.ca_cert_der().to_vec()))
        .map_err(|e| err_server(format!("metrics kubelet client CA: {e}")))?;
    let root_store = Arc::new(roots);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::clone(&root_store),
        Arc::clone(&provider),
    )
    .build()
    .map_err(|e| err_server(format!("metrics kubelet verifier: {e}")))?;
    let base = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| err_server(format!("metrics kubelet client TLS versions: {e}")))?
        .with_root_certificates(root_store)
        .with_client_auth_cert(
            vec![CertificateDer::from(leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
        )
        .map_err(|e| err_server(format!("metrics kubelet client cert: {e}")))?;
    Ok(Arc::new(KubeletScrapeTls {
        provider,
        verifier,
        client_auth: base.client_auth_cert_resolver,
    }))
}

/// The scrape source of one remote kubelet (serving certificate verified
/// against the cluster CA, the dialed IP SAN, and `t.node`'s identity).
///
/// # Errors
/// Per-node TLS configuration failure.
pub fn kubelet_source(
    t: &KubeletTarget,
    tls: &KubeletScrapeTls,
) -> Result<Arc<dyn MetricsSource>, ServerError> {
    let cfg = tls.config_for_node(&t.node)?;
    Ok(Arc::new(KubeletHttpsSource::new(
        t.node.clone(),
        t.addr,
        ServerName::from(t.addr.ip()),
        cfg,
    )))
}

/// Installs `local` (the server's own node, `None` on an HA voter) at once,
/// then keeps one kubelet source per other Node until `signal`.
pub fn spawn_node_sources<S: KvStore + 'static>(
    api: Arc<MetricsApi>,
    pipeline: Weak<ApiPipeline<S>>,
    local: Option<Arc<dyn MetricsSource>>,
    tls: Arc<KubeletScrapeTls>,
    allow_loopback: bool,
    mut signal: ShutdownSignal,
) -> JoinHandle<()> {
    let local_name = local.as_ref().map(|s| s.node_name().to_owned());
    let mut set = SourceSet::new(local);
    api.set_sources(set.sources());
    tokio::spawn(async move {
        let mut health = ScrapeHealth::default();
        let mut list_failing = false;
        let params = ListParams {
            resource_version: "0".to_owned(),
            ..ListParams::default()
        };
        loop {
            let Some(p) = pipeline.upgrade() else { return };
            let listed = Box::pin(p.list::<Node>("", &params)).await;
            drop(p);
            match listed {
                Ok((_, nodes)) => {
                    list_failing = false;
                    let plan = plan_targets_with_loopback(
                        &nodes,
                        local_name.as_deref(),
                        &KUBELET_ADDRESS_TYPES,
                        allow_loopback,
                    );
                    let mut built: Vec<(KubeletTarget, Arc<dyn MetricsSource>)> =
                        Vec::with_capacity(plan.len());
                    for t in plan {
                        match kubelet_source(&t, &tls) {
                            Ok(src) => built.push((t, src)),
                            Err(e) => log::warn(
                                COMPONENT,
                                "node tls config failed",
                                format!("skipping node {}: {e}", t.node),
                            ),
                        }
                    }
                    let targets: Vec<KubeletTarget> =
                        built.iter().map(|(t, _)| t.clone()).collect();
                    let mut by_node: std::collections::HashMap<String, Arc<dyn MetricsSource>> =
                        built.into_iter().map(|(t, s)| (t.node, s)).collect();
                    if let Some(sources) = set.update(targets, |t| {
                        by_node.remove(&t.node).unwrap_or_else(|| {
                            // Unreachable because `targets` and `by_node` are built from the same
                            // deduplicated `built` list; fall back to an unreachable dummy config.
                            Arc::new(rk_metrics_api::TextSource::new(t.node.clone(), String::new))
                        })
                    }) {
                        log::info(COMPONENT, "node sources", format!("{set:?}"));
                        api.set_sources(sources);
                    }
                }
                Err(e) if !list_failing => {
                    list_failing = true;
                    log::warn(COMPONENT, "node list failed", e.to_string());
                }
                Err(_) => {}
            }
            for change in health.observe(&api.scrape_errors(), |n| set.covers(n)) {
                log_change(change);
            }
            tokio::select! {
                () = signal.cancelled() => return,
                () = tokio::time::sleep(NODE_RESYNC) => {}
            }
        }
    })
}

fn log_change(change: HealthChange) {
    match change {
        HealthChange::Failing { node, error } => log::warn(
            COMPONENT,
            "node scrape failing",
            format!(
                "node {node} is omitted from metrics.k8s.io until its kubelet answers \
                 (a kubelet-serving CSR awaiting `kubectl certificate approve`, or an \
                 unreachable node): {error}"
            ),
        ),
        HealthChange::Recovered { node } => {
            log::info(COMPONENT, "node scrape recovered", format!("node {node}"));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier as _;
    use std::net::IpAddr;

    #[test]
    fn exploit_kubelet_scrape_tls_rejects_wrong_node_certificate() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cfg = crate::config::ServerConfig::for_tests(tmp.path());
        let pki = ClusterPki::load_or_bootstrap(&cfg).unwrap();
        let scrape_tls = kubelet_scrape_tls(&pki).unwrap();
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        let cert_a = pki.issue_kubelet_serving_cert("worker-a", ip).unwrap();
        let cert_b = pki.issue_kubelet_serving_cert("worker-b", ip).unwrap();

        let verifier_a = KubeletNodeCertVerifier {
            inner: Arc::clone(&scrape_tls.verifier),
            node: "worker-a".to_owned(),
        };
        let now = rustls_pki_types::UnixTime::now();
        let server_name = ServerName::from(ip);

        // Matching node cert succeeds.
        assert!(
            verifier_a
                .verify_server_cert(
                    &CertificateDer::from(cert_a.cert_der),
                    &[],
                    &server_name,
                    &[],
                    now,
                )
                .is_ok(),
            "worker-a cert must verify for worker-a"
        );
        // Impostor cert for worker-b signed by the SAME cluster CA with the SAME IP must be rejected!
        let err = verifier_a
            .verify_server_cert(
                &CertificateDer::from(cert_b.cert_der),
                &[],
                &server_name,
                &[],
                now,
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("worker-a") || err.to_string().contains("worker-b"),
            "impostor node cert must fail node-identity check, got: {err}"
        );
    }
}
