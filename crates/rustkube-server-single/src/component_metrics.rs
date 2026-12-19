//! Loopback-only HTTPS `/metrics` listeners for the in-process controller
//! manager and scheduler, plus their startup and shutdown helpers.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rk_apiserver::ApiPipeline;
use rk_client_api::RkClient;
use rk_raft_store::ha::HaRaftStore;

use crate::audit::AuditSink;
use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::ha_server::{RbacFreshness, StartupStatus};
use crate::https::{
    HttpsHandle, ListenerKind, MetricsSnapshotProvider, bind_tcp_listener, serve_https,
};
use crate::log;
use crate::pki::ClusterPki;
use crate::server::shutdown_store;
use crate::store::ControlPlaneStore;
use crate::volume_controllers::StorageSnapshotSlot;

/// A bound component metrics listener `(listener, address)`.
pub(crate) type ComponentListener = (tokio::net::TcpListener, SocketAddr);

/// Reserves the controller-manager and scheduler loopback listeners (`0` = disabled).
///
/// # Errors
/// Returns the OS bind failure.
pub(crate) async fn reserve_listeners(
    config: &ServerConfig,
) -> Result<(Option<ComponentListener>, Option<ComponentListener>), ServerError> {
    let reserve = |port: u16| async move {
        if port == 0 {
            return Ok(None);
        }
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        Ok(Some(bind_tcp_listener(addr).await?))
    };
    Ok((
        reserve(config.controller_manager_port).await?,
        reserve(config.scheduler_port).await?,
    ))
}

/// Scrape-time storage controller gauge provider for the controller-manager listener.
pub(crate) fn snapshot_provider(slot: &StorageSnapshotSlot) -> Option<MetricsSnapshotProvider> {
    let slot = slot.clone();
    Some(Arc::new(move || slot.snapshot()) as MetricsSnapshotProvider)
}

pub(crate) async fn shutdown_component_listeners(
    controller_manager: &mut Option<HttpsHandle>,
    scheduler: &mut Option<HttpsHandle>,
) {
    if let Some(cm) = controller_manager.take() {
        cm.shutdown().await;
    }
    if let Some(sched) = scheduler.take() {
        sched.shutdown().await;
    }
}

/// Creates the synthetic control-plane pods when either component listener is enabled.
pub(crate) async fn ensure_control_plane<C: RkClient>(client: &C, config: &ServerConfig) {
    if config.controller_manager_port == 0 && config.scheduler_port == 0 {
        return;
    }
    if let Err(e) = Box::pin(crate::control_plane_pods::ensure_control_plane_pods(
        client,
        &config.node_name,
        config.controller_manager_port,
        config.scheduler_port,
    ))
    .await
    {
        log::warn(
            "control-plane-pods",
            "ensure_failed",
            format!("error={}", log::quote_value(&e)),
        );
    }
}

pub(crate) async fn cleanup_listeners<S>(
    api_https: HttpsHandle,
    metrics_https: Option<HttpsHandle>,
    store: S,
) where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    api_https.shutdown().await;
    if let Some(m) = metrics_https {
        m.shutdown().await;
    }
    shutdown_store(store).await;
}

pub(crate) async fn cleanup_bg_and_listeners<S>(
    bg_shutdown: rk_informer::ShutdownController,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
    api_https: HttpsHandle,
    metrics_https: Option<HttpsHandle>,
    store: S,
) where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    bg_shutdown.shutdown();
    for t in bg_tasks {
        let _joined = t.await;
    }
    cleanup_listeners(api_https, metrics_https, store).await;
}

#[allow(clippy::too_many_arguments)]
fn serve_component_metrics_listener<S>(
    listener: ComponentListener,
    tls: rk_apiserver::TlsConfig,
    pipeline: Arc<ApiPipeline<S>>,
    authn: Arc<dyn rk_apiserver::Authenticator>,
    authz: Arc<dyn rk_apiserver::Authorizer>,
    audit: Arc<AuditSink>,
    rbac_authoritative: Arc<AtomicBool>,
    rbac_syncer_healthy: Arc<AtomicBool>,
    admission_syncer_healthy: Arc<AtomicBool>,
    ha_store: Option<Arc<HaRaftStore>>,
    rbac_fresh: Option<Arc<RbacFreshness>>,
    startup_status: Option<Arc<StartupStatus>>,
    metrics_snapshot: Option<MetricsSnapshotProvider>,
    anonymous_conditions: Option<Arc<[String]>>,
) -> Result<HttpsHandle, ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let (listener, local_addr) = listener;
    serve_https(
        listener,
        local_addr,
        tls,
        pipeline,
        authn,
        authz,
        audit,
        rbac_authoritative,
        rbac_syncer_healthy,
        ha_store,
        rbac_fresh,
        startup_status,
        admission_syncer_healthy,
        ListenerKind::Metrics,
        None,
        None,
        crate::https::ScrapeConfig {
            storage_controller: metrics_snapshot,
            ..crate::https::ScrapeConfig::default()
        },
        anonymous_conditions,
    )
}

pub(crate) struct ComponentMetricsContext<'a, S: ControlPlaneStore> {
    pub(crate) pki: &'a ClusterPki,
    pub(crate) extra_client_cas: &'a [Vec<u8>],
    pub(crate) pipeline: &'a Arc<ApiPipeline<S>>,
    pub(crate) authn: &'a Arc<dyn rk_apiserver::Authenticator>,
    pub(crate) authz: &'a Arc<dyn rk_apiserver::Authorizer>,
    pub(crate) audit: &'a Arc<AuditSink>,
    pub(crate) rbac_authoritative: &'a Arc<AtomicBool>,
    pub(crate) rbac_syncer_healthy: &'a Arc<AtomicBool>,
    pub(crate) admission_syncer_healthy: &'a Arc<AtomicBool>,
    pub(crate) storage_snapshot: &'a StorageSnapshotSlot,
    pub(crate) anonymous_conditions: Option<Arc<[String]>>,
}

pub(crate) async fn serve_component_listeners<S>(
    ctx: &ComponentMetricsContext<'_, S>,
    controller_manager_listener: Option<ComponentListener>,
    scheduler_listener: Option<ComponentListener>,
    ha_store: Option<Arc<HaRaftStore>>,
    rbac_fresh: Option<Arc<RbacFreshness>>,
    startup_status: Option<Arc<StartupStatus>>,
) -> Result<(Option<HttpsHandle>, Option<HttpsHandle>), ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let tls = || {
        ctx.pki
            .tls_config_with_extra_client_cas(ctx.extra_client_cas)
    };
    let controller_manager_https = match controller_manager_listener {
        Some(listener) => Some(serve_component_metrics_listener(
            listener,
            tls(),
            Arc::clone(ctx.pipeline),
            Arc::clone(ctx.authn),
            Arc::clone(ctx.authz),
            Arc::clone(ctx.audit),
            Arc::clone(ctx.rbac_authoritative),
            Arc::clone(ctx.rbac_syncer_healthy),
            Arc::clone(ctx.admission_syncer_healthy),
            ha_store.clone(),
            rbac_fresh.clone(),
            startup_status.clone(),
            snapshot_provider(ctx.storage_snapshot),
            ctx.anonymous_conditions.clone(),
        )?),
        None => None,
    };
    let scheduler_https = match scheduler_listener {
        Some(listener) => match serve_component_metrics_listener(
            listener,
            tls(),
            Arc::clone(ctx.pipeline),
            Arc::clone(ctx.authn),
            Arc::clone(ctx.authz),
            Arc::clone(ctx.audit),
            Arc::clone(ctx.rbac_authoritative),
            Arc::clone(ctx.rbac_syncer_healthy),
            Arc::clone(ctx.admission_syncer_healthy),
            ha_store,
            rbac_fresh,
            startup_status,
            None,
            ctx.anonymous_conditions.clone(),
        ) {
            Ok(handle) => Some(handle),
            Err(e) => {
                if let Some(cm) = controller_manager_https {
                    cm.shutdown().await;
                }
                return Err(e);
            }
        },
        None => None,
    };
    Ok((controller_manager_https, scheduler_https))
}
