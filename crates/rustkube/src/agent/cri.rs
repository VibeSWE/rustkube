//! Opt-in CRI v1 runtime selection, validation, and kubelet wiring for
//! `rustkube agent` (`--features cri`, `--cri-endpoint`).
//!
//! Runtime-mode mutual exclusion and fail-closed defaults match the Lean 4
//! specification `RustKube.N0::selectAgentRuntime` (external `rustkube-kctl-lean`).

use std::path::PathBuf;

use super::{AgentConfig, AgentError, AgentRuntime, CommonFlags};

/// Formal runtime-mode mutual-exclusion & fail-closed selection.
pub(super) fn select_agent_runtime(f: &CommonFlags) -> Result<AgentRuntime, String> {
    if f.cri_staging_root.is_some() && f.cri_endpoint.is_none() {
        return Err("--cri-staging-root requires --cri-endpoint".to_owned());
    }
    #[cfg(not(feature = "cri"))]
    if f.cri_endpoint.is_some() {
        return Err("--cri-endpoint requires a build with --features cri".to_owned());
    }
    if f.cri_endpoint.is_some()
        && (f.fake
            || f.socket.is_some()
            || f.cgroup_parent.is_some()
            || f.cni_conf.is_some()
            || f.cni_bin.is_some())
    {
        return Err(
            "--cri-endpoint excludes --fake-runtime, --runtime-socket, --cgroup-parent, \
             --cni-conf-dir, and --cni-bin-dir"
                .to_owned(),
        );
    }
    if f.fake && (f.socket.is_some() || f.cgroup_parent.is_some()) {
        return Err("--fake-runtime excludes --runtime-socket and --cgroup-parent".to_owned());
    }
    #[cfg(feature = "cri")]
    if let Some(cri_socket) = &f.cri_endpoint {
        return Ok(AgentRuntime::Cri {
            socket: cri_socket.clone(),
            staging_root: f
                .cri_staging_root
                .clone()
                .unwrap_or_else(|| PathBuf::from(rustkube_server_single::DEFAULT_CRI_STAGING_ROOT)),
        });
    }
    if f.fake {
        Ok(AgentRuntime::Fake)
    } else {
        Ok(AgentRuntime::Rt {
            socket: f
                .socket
                .clone()
                .unwrap_or_else(|| PathBuf::from("/run/rustkube/rt.sock")),
            cni_conf_dir: f
                .cni_conf
                .clone()
                .unwrap_or_else(|| PathBuf::from("/etc/cni/net.d")),
            cni_bin_dir: f
                .cni_bin
                .clone()
                .unwrap_or_else(|| PathBuf::from("/opt/cni/bin")),
            cgroup_parent: f
                .cgroup_parent
                .clone()
                .unwrap_or_else(|| PathBuf::from(rustkube_server_single::DEFAULT_RT_CGROUP_PARENT)),
        })
    }
}

/// Builds the kubelet wired to the in-memory fake runtime (`--fake-runtime`).
pub(super) fn build_fake_kubelet(
    cfg: &AgentConfig,
    client: rk_client_remote::RemoteClient,
    kcfg: &rk_kubelet::KubeletConfig,
    clock: std::sync::Arc<rk_kubelet::clock::SystemClock>,
) -> Result<
    (
        super::AgentKubelet,
        rustkube_server_single::NodeRuntime,
        Option<rk_kubelet::adapters::CniAddGate>,
        Option<rk_csi_local::LocalDriver>,
    ),
    AgentError,
> {
    use std::sync::Arc;

    use rk_kubelet::fake::{FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
    use rk_kubelet::{Deps, Kubelet};
    use rustkube_server_single::{
        NodeClient, NodeImageService, NodePodNetwork, NodePodRuntime, NodeRuntime,
        NodeVolumeManager, UnifiedKubeletEnv,
    };

    let runtime = Arc::new(FakeRuntime::new(clock.clone()));
    let rt = Arc::new(NodePodRuntime::Fake(Arc::clone(&runtime)));
    let imgs = Arc::new(NodeImageService::Fake(Arc::new(FakeImages::default())));
    let cri_srv = super::cri_server::CriSocketGuard::maybe_start(
        cfg,
        Arc::clone(&rt),
        Arc::clone(&imgs),
        None,
    )?;
    let deps = Deps::<UnifiedKubeletEnv> {
        client: Arc::new(NodeClient::Remote(client)),
        runtime: rt,
        images: imgs,
        volumes: Arc::new(NodeVolumeManager::Fake(Arc::new(FakeVolumes::default()))),
        network: Arc::new(NodePodNetwork::Fake(Arc::new(
            match cfg.pod_cidr.as_deref() {
                Some(cidr) => FakeNetwork::default().with_pod_cidr(cidr),
                None => FakeNetwork::default(),
            },
        ))),
        clock,
    };
    let kubelet = Kubelet::new(deps, kcfg.clone())
        .map_err(|e| super::agent_err(format!("init kubelet: {e}")))?;
    super::install_agent_eviction_provider(cfg, kcfg, kubelet.eviction(), true);
    Ok((
        super::AgentKubelet {
            kubelet,
            is_fake: true,
            cri_server: cri_srv,
        },
        NodeRuntime::Fake(runtime),
        None,
        None,
    ))
}

/// Validates [`AgentRuntime::Cri`] socket & staging root lexically.
#[cfg(feature = "cri")]
pub(super) fn validate_cri_runtime(
    socket: &std::path::Path,
    staging_root: &std::path::Path,
) -> Result<(), AgentError> {
    let raw = socket.to_str().ok_or_else(|| {
        super::agent_err(format!(
            "--cri-endpoint {} is not valid UTF-8",
            socket.display()
        ))
    })?;
    rustkube_cri_client::CriEndpoint::parse(&format!("cri:{raw}"))
        .map_err(|e| super::agent_err(format!("--cri-endpoint: {e}")))?;
    if !staging_root.is_absolute() {
        return Err(super::agent_err(
            "--cri-staging-root must be an absolute path",
        ));
    }
    Ok(())
}

/// Builds the kubelet wired to an opt-in CRI v1 runtime (`--features cri`).
#[cfg(feature = "cri")]
pub(super) fn build_cri_kubelet(
    cfg: &AgentConfig,
    client: rk_client_remote::RemoteClient,
    mut kcfg: rk_kubelet::KubeletConfig,
    clock: std::sync::Arc<rk_kubelet::clock::SystemClock>,
    socket: &std::path::Path,
    staging_root: &std::path::Path,
) -> Result<
    (
        super::AgentKubelet,
        rustkube_server_single::NodeRuntime,
        Option<rk_kubelet::adapters::CniAddGate>,
        Option<rk_csi_local::LocalDriver>,
    ),
    AgentError,
> {
    use std::sync::Arc;

    use rk_kubelet::adapters::OciImageService;
    use rk_kubelet::{Deps, Kubelet};
    use rustkube_server_single::{
        NodeClient, NodeImageService, NodePodNetwork, NodePodRuntime, NodeRuntime,
        NodeVolumeManager, UnifiedKubeletEnv,
    };

    super::ensure_kubelet_dirs(&kcfg.root_dir)?;
    rk_kubelet::log_layout::ensure_log_dirs(&cfg.log_layout())
        .map_err(|e| super::agent_err(format!("create kubelet log directories: {e}")))?;
    let checkpoints =
        rk_kubelet::checkpoint::CheckpointDir::open(&kcfg.root_dir.join("checkpoints"))
            .map_err(|e| super::agent_err(format!("open kubelet checkpoint directory: {e}")))?;
    kcfg.checkpoints = Some(Arc::new(checkpoints));
    kcfg.device_plugins = cfg.device_plugin_dir.clone().map(|dir| {
        rk_kubelet::devices::DevicePluginsHandle::serve_dir_with_cleanup(
            dir,
            cfg.clear_device_plugin_sockets,
        )
    });
    let runtime = Arc::new(
        rustkube_server_single::cri::connect_runtime(socket, staging_root, &kcfg)
            .map_err(|e| super::agent_err(e.to_string()))?,
    );
    let images = Arc::new(
        OciImageService::new(cfg.data_dir.join("images"), cfg.registry_config()?)
            .map(|s| {
                s.with_unpack_options(cfg.oci_unpack_options())
                    .with_max_concurrent_layers(cfg.memory_profile.oci_max_concurrent_layers())
            })
            .and_then(|s| s.with_kubelet_root(&kcfg.root_dir))
            .map_err(|e| super::agent_err(format!("init OCI image service: {e}")))?,
    );
    let (volumes, csi_driver, plugins) =
        super::agent_volume_manager_with_driver(cfg, &kcfg.root_dir, &client)?;
    if let Some(plugins) = plugins {
        plugins.install(&mut kcfg);
    }
    kcfg.pod_resources_socket = Some(kcfg.root_dir.join("pod-resources").join("kubelet.sock"));
    let volumes = Arc::new(volumes);
    let network = Arc::new(rustkube_server_single::cri::CriRuntimeNetwork::new(
        Arc::clone(&runtime),
    ));
    let rt = Arc::new(NodePodRuntime::Cri(Arc::clone(&runtime)));
    let imgs = Arc::new(NodeImageService::Oci(images));
    let cri_srv = super::cri_server::CriSocketGuard::maybe_start(
        cfg,
        Arc::clone(&rt),
        Arc::clone(&imgs),
        None,
    )?;
    let deps = Deps::<UnifiedKubeletEnv> {
        client: Arc::new(NodeClient::Remote(client)),
        runtime: rt,
        images: imgs,
        volumes: Arc::new(NodeVolumeManager::Host(volumes)),
        network: Arc::new(NodePodNetwork::Cri(network)),
        clock,
    };
    let kubelet = Kubelet::new(deps, kcfg.clone())
        .map_err(|e| super::agent_err(format!("init cri kubelet: {e}")))?;
    super::install_agent_eviction_provider(cfg, &kcfg, kubelet.eviction(), false);
    Ok((
        super::AgentKubelet {
            kubelet,
            is_fake: false,
            cri_server: cri_srv,
        },
        NodeRuntime::Cri(runtime),
        None,
        csi_driver,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::parse_args;
    #[cfg(feature = "cri")]
    use super::super::{AgentCommand, AgentRuntime, default_network};
    #[cfg(feature = "cri")]
    use std::path::PathBuf;

    fn args(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_owned()).collect()
    }

    /// N0 (`RustKube.N0` Lean 4 spec): `--cri-endpoint` fails closed when built
    /// without `--features cri`, and with `--features cri` enforces strict mutual
    /// exclusion against `--fake-runtime`, `--runtime-socket`, `--cgroup-parent`,
    /// `--cni-conf-dir`, and `--cni-bin-dir` while disabling kubelet-side CNI.
    #[test]
    fn cri_endpoint_flag_is_fail_closed_and_mutually_exclusive() {
        let base = [
            "--server",
            "https://127.0.0.1:6443",
            "--ca-cert",
            "/ca",
            "--bootstrap-token",
            "a.b",
            "--node-name",
            "w",
        ];
        let run_parse = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            parse_args(&args(&a))
        };

        let err = run_parse(&["--cri-staging-root", "/run/stage"]).unwrap_err();
        assert!(
            err.contains("--cri-staging-root requires --cri-endpoint"),
            "{err}"
        );

        #[cfg(not(feature = "cri"))]
        {
            let err =
                run_parse(&["--cri-endpoint", "/run/containerd/containerd.sock"]).unwrap_err();
            assert!(err.contains("--features cri"), "{err}");
        }

        #[cfg(feature = "cri")]
        {
            let AgentCommand::Run(cfg) = run_parse(&[
                "--cri-endpoint",
                "/run/containerd/containerd.sock",
                "--cri-staging-root",
                "/run/rk-cri-stage",
            ])
            .expect("valid --cri-endpoint") else {
                panic!("expected AgentCommand::Run");
            };
            assert_eq!(
                cfg.runtime,
                AgentRuntime::Cri {
                    socket: PathBuf::from("/run/containerd/containerd.sock"),
                    staging_root: PathBuf::from("/run/rk-cri-stage"),
                }
            );
            assert!(
                !cfg.default_cni,
                "CRI runtime owns pod networking; kubelet default CNI must be disabled"
            );
            assert!(
                default_network::plan(&cfg).is_none(),
                "default_network::plan must return None for AgentRuntime::Cri"
            );

            for conflict in [
                &["--fake-runtime"][..],
                &["--runtime-socket", "/run/rustkube/rt.sock"][..],
                &["--cgroup-parent", "/rustkube.slice"][..],
                &["--cni-conf-dir", "/etc/cni/net.d"][..],
                &["--cni-bin-dir", "/opt/cni/bin"][..],
            ] {
                let mut extra = vec!["--cri-endpoint", "/run/containerd/containerd.sock"];
                extra.extend_from_slice(conflict);
                let err = run_parse(&extra).unwrap_err();
                assert!(
                    err.contains("--cri-endpoint excludes"),
                    "{conflict:?}: {err}"
                );
            }

            assert!(run_parse(&["--cri-endpoint", "relative.sock"]).is_err());
            assert!(
                run_parse(&[
                    "--cri-endpoint",
                    "/run/containerd/containerd.sock",
                    "--cri-staging-root",
                    "relative-stage",
                ])
                .is_err()
            );
        }
    }
}
