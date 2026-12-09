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

use super::cluster::{HealthChange, KubeletTarget, ScrapeHealth, SourceSet, plan_targets};
use crate::authz::USER_APISERVER_KUBELET_CLIENT;
use crate::error::{ServerError, err_server};
use crate::log;
use crate::node_proxy::KUBELET_ADDRESS_TYPES;
use crate::pki::ClusterPki;

/// How often the Node list is re-read.
pub const NODE_RESYNC: Duration = Duration::from_secs(10);

const COMPONENT: &str = "metrics-api";

/// The kubelet scrape client: trusts exactly the cluster CA and presents a
/// [`USER_APISERVER_KUBELET_CLIENT`] certificate (issued in memory).
///
/// # Errors
/// Certificate issuance or TLS client construction.
pub fn kubelet_scrape_tls(pki: &ClusterPki) -> Result<Arc<rustls::ClientConfig>, ServerError> {
    let leaf = pki.issue_client_cert(USER_APISERVER_KUBELET_CLIENT, Vec::new())?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(pki.ca_cert_der().to_vec()))
        .map_err(|e| err_server(format!("metrics kubelet client CA: {e}")))?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| err_server(format!("metrics kubelet client TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(leaf.cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
        )
        .map_err(|e| err_server(format!("metrics kubelet client cert: {e}")))?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(tls))
}

/// The scrape source of one remote kubelet (serving certificate verified
/// for the dialed IP).
#[must_use]
pub fn kubelet_source(
    t: &KubeletTarget,
    tls: &Arc<rustls::ClientConfig>,
) -> Arc<dyn MetricsSource> {
    Arc::new(KubeletHttpsSource::new(
        t.node.clone(),
        t.addr,
        ServerName::from(t.addr.ip()),
        Arc::clone(tls),
    ))
}

/// Installs `local` (the server's own node, `None` on an HA voter) at once,
/// then keeps one kubelet source per other Node until `signal`.
pub fn spawn_node_sources<S: KvStore + 'static>(
    api: Arc<MetricsApi>,
    pipeline: Weak<ApiPipeline<S>>,
    local: Option<Arc<dyn MetricsSource>>,
    tls: Arc<rustls::ClientConfig>,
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
                    let plan = plan_targets(&nodes, local_name.as_deref(), &KUBELET_ADDRESS_TYPES);
                    if let Some(sources) = set.update(plan, |t| kubelet_source(t, &tls)) {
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
