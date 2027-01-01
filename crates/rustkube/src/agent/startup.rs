//! Steps of [`start_agent`](super::start_agent).

use super::*;

/// The published kubelet endpoint socket, and that of `--kubelet-local-endpoint`.
type EndpointListeners = (tokio::net::TcpListener, Option<tokio::net::TcpListener>);

/// Reserves the sockets of the kubelet endpoint; `None` without one.
pub(super) async fn reserve_endpoint(
    cfg: &AgentConfig,
    node_ip: IpAddr,
    plan: &Result<(PathBuf, u16), &'static str>,
) -> Result<Option<EndpointListeners>, AgentError> {
    let listener = match plan {
        Ok((_, port)) => kubelet_endpoint::reserve(node_ip, *port).await?,
        Err(_) => None,
    };
    let local =
        kubelet_endpoint::reserve_local(cfg.kubelet_local_endpoint, listener.as_ref()).await?;
    Ok(listener.map(|l| (l, local)))
}

/// Starts the [`server_lb`] balancer (F-153) for a bootstrap-token or
/// bootstrap-kubeconfig agent whose credential pins the cluster CA; `None`
/// (direct connection) for a static `--kubeconfig` node credential (K3s /
/// kubeadm) or a credential without a pinned CA.
pub(super) async fn start_api_route(
    cfg: &AgentConfig,
) -> Result<Option<server_lb::ApiRoute>, AgentError> {
    let servers = match &cfg.bootstrap {
        BootstrapSource::NodeKubeconfig(_) => return Ok(None),
        BootstrapSource::Token { server, .. } | BootstrapSource::TokenFile { server, .. } => {
            core::iter::once(server.clone())
                .chain(cfg.fallback_servers.iter().cloned())
                .collect::<Vec<_>>()
        }
        BootstrapSource::Kubeconfig(path) => {
            let path = path.clone();
            let url = blocking(move || {
                RemoteClientConfig::from_kubeconfig_file(&path)
                    .map(|c| c.server_url)
                    .map_err(|e| agent_err(format!("--bootstrap-kubeconfig: {e}")))
            })
            .await?;
            if !url.starts_with("https://") {
                return Ok(None);
            }
            vec![url]
        }
    };
    // F-160: the CA is loaded ONCE, and a load failure fails enrollment:
    // never a silent fallback to a direct, unprobed seed.
    let src = cfg.bootstrap.clone();
    let cas = blocking(move || kubelet_endpoint::pinned_ca_ders(&src))
        .await
        .map_err(|e| {
            agent_err(format!(
                "API server failover needs the pinned cluster CA: {e}"
            ))
        })?;
    let Some(cas) = cas else {
        if servers.len() > 1 {
            return Err(agent_err(
                "several --server URLs need a pinned cluster CA (--ca-cert)",
            ));
        }
        rustkube_server_single::log::warn(
            "api-lb",
            "disabled",
            format!(
                "the credential pins no cluster CA: connecting to {} directly, without failover",
                servers.join(",")
            ),
        );
        return Ok(None);
    };
    Box::pin(server_lb::ApiRoute::start(&servers, &cas))
        .await
        .map(Some)
}

/// Starts the kubelet endpoint task on the reserved `listener` (see
/// [`kubelet_endpoint`]), trusting the `plan`'s client CA for client
/// certificates and the credential's pinned cluster CA for its own serving
/// certificate. Without a plan ([`kubelet_endpoint::endpoint_plan`]) or a
/// listener (the node IP is not an address of this host) the endpoint is
/// disabled; with an unreadable CA it failed. The state says why.
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_endpoint(
    cfg: &AgentConfig,
    node_ip: IpAddr,
    plan: Result<(PathBuf, u16), &'static str>,
    listener: Option<EndpointListeners>,
    client: &RemoteClient,
    kubelet: &AgentKubelet,
    runtime: NodeRuntime,
    bg: &ShutdownController,
) -> (Option<JoinHandle<()>>, watch::Receiver<EndpointState>) {
    let disabled = |why: &str| {
        (
            None,
            watch::channel(EndpointState::Disabled(why.to_owned())).1,
        )
    };
    let client_ca = match plan {
        Ok((client_ca, _)) => client_ca,
        Err(why) => return disabled(why),
    };
    let Some((listener, local)) = listener else {
        return disabled("--node-ip is not an address of this host");
    };
    let src = cfg.bootstrap.clone();
    let cas = blocking(move || {
        Ok((
            kubelet_endpoint::ca_file_ders(&client_ca)?,
            kubelet_endpoint::serving_ca_ders(&src)?,
        ))
    });
    let (client_ca, serving_ca) = match cas.await {
        Ok(cas) => cas,
        Err(e) => {
            let why = format!("kubelet endpoint disabled: {e}");
            return (None, watch::channel(EndpointState::Failed(why)).1);
        }
    };
    let cadvisor = match cri_stats::source(cfg) {
        Ok(source) => source,
        Err(e) => return disabled(&e.to_string()),
    };
    let params = kubelet_endpoint::EndpointParams {
        node: cfg.node_name.clone(),
        ip: node_ip,
        data_dir: cfg.data_dir.clone(),
        fraction: cfg.rotation_fraction,
        expiration: cfg.cert_expiration,
        client: client.clone(),
        client_ca,
        serving_ca,
        runtime,
        usage: AgentKubelet::usage_mode(cfg),
        pods: kubelet.pod_lookup(),
        log_root: cfg.effective_log_root(),
        cadvisor,
        configz: kubelet.configz(cfg, node_ip),
        files: kubelet.kubelet.config().serving_files.clone(),
        node_log_query: cfg.enable_system_log_query,
        memory_profile: cfg.memory_profile,
    };
    let (task, state) = kubelet_endpoint::spawn(params, listener, local, bg.signal());
    (Some(task), state)
}
