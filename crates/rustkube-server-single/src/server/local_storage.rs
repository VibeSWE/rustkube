//! Wire the volume manager and local provisioner to the server runtime.
use super::{
    AuditingLoopback, ControlPlaneStore, HostVolumeManager, JoinHandle, KvStore, LocalCsi,
    ServerConfig, ServerError, ShutdownSignal, build_kubelet_config, err_config,
};

/// [`build_rt_volume_manager_with`] with synced `CSINode`, DRA and device plugin registries.
pub(super) fn build_rt_volume_manager_synced<S>(
    config: &ServerConfig,
    local: &LocalCsi,
    loopback: AuditingLoopback<S>,
) -> Result<(HostVolumeManager, Option<crate::csi::NodePlugins>), ServerError>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let kcfg = build_kubelet_config(config, None, 0);
    let volumes = HostVolumeManager::new(&kcfg.root_dir, true)
        .with_volume_plugin_dir(&kcfg.volume_plugin_dir);
    let (host, dra) = crate::csi::node_kubelet_csi_host_synced_with_plugins(
        local,
        &kcfg.root_dir,
        &config.data_dir,
        &config.node_name,
        loopback,
    )
    .map_err(err_config)?;
    Ok((volumes.with_csi(host), dra))
}

/// Spawns the in-process `local.csi.rustkube.io` / `rancher.io/local-path`
/// provisioner ([`crate::csi_provisioner`]) when the built-in driver is open.
pub(super) fn spawn_local_csi_provisioner<S>(
    config: &ServerConfig,
    loopback: &AuditingLoopback<S>,
    local: &LocalCsi,
    bg_signal: &ShutdownSignal,
) -> Option<JoinHandle<()>>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let driver = local.driver()?.clone();
    Some(tokio::spawn(
        crate::csi_provisioner::run_local_csi_provisioner(
            S::wrap_runtime_client(loopback.clone()),
            driver,
            config.node_name.clone(),
            bg_signal.clone(),
        ),
    ))
}
