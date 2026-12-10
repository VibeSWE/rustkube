//! Ports of `k8s.io/kubernetes/pkg/api/pod/util.go`
//! (`DropDisabledTemplateFields` / `dropDisabledFields`) for Kubernetes
//! v1.37.3's default feature-gate set.
//!
//! Only fields whose v1.37.3 feature gate defaults to `false` are dropped,
//! plus the unconditional `DropInitContainerAnnotations` cleanup:
//! * `EmptyDirVolumeMode` (`pkg/api/pod/util.go:802-808`)
//! * `VolumeBindMountOptions` (`pkg/api/pod/util.go:810-826`)
//! * `ContainerStopSignals` (`pkg/api/pod/util.go:882-906`)
//! * `H2CContainerProbe` (`pkg/api/pod/util.go:926-952`)
//! * `GRPCContainerProbeTLS` (`pkg/api/pod/util.go:1008-1024`)
//! * `AtomicWriteVolumeUserFields` (`pkg/api/pod/util.go:1657-1702`)
//! * `GenericWorkload` (`pkg/api/pod/util.go:2129-2141`)
//! * `EvictionRequestAPI` (`pkg/api/pod/util.go:2456-2468`)
//! * `DropInitContainerAnnotations` (`pkg/api/pod/util.go:2448-2452`)
//!
//! On update (`old.is_some()`), a disabled field already in use on `old` is
//! preserved (upstream ratcheting).

use crate::core_v1::{
    Container, DownwardAPIVolumeFile, EphemeralContainerCommon, KeyToPath, Lifecycle,
    LifecycleHandler, PodSpec, PodTemplateSpec, Probe, Volume, VolumeMount,
};

const INIT_CONTAINER_ANNOTATIONS: [&str; 4] = [
    "pod.beta.kubernetes.io/init-containers",
    "pod.alpha.kubernetes.io/init-containers",
    "pod.beta.kubernetes.io/init-container-statuses",
    "pod.alpha.kubernetes.io/init-container-statuses",
];

/// `pod.DropDisabledTemplateFields` (`pkg/api/pod/util.go:685-701`).
///
/// Called from `PrepareForCreate` (`old = None`) and `PrepareForUpdate`
/// (`old = Some(&old.template)`) before validation and before generation
/// comparison (`pkg/registry/core/podtemplate/strategy.go:52,82`).
pub fn drop_disabled_pod_template_fields(
    template: &mut PodTemplateSpec,
    old_template: Option<&PodTemplateSpec>,
) {
    let old_spec = old_template.map(|t| &t.spec);
    drop_disabled_pod_spec_fields(&mut template.spec, old_spec);
    // `DropInitContainerAnnotations` (`pkg/api/pod/util.go:2448-2452`).
    if let Some(anns) = template.metadata.annotations.as_mut() {
        for key in INIT_CONTAINER_ANNOTATIONS {
            anns.remove(key);
        }
    }
}

/// `dropDisabledFields` (`pkg/api/pod/util.go:729-839`) for a [`PodSpec`].
pub fn drop_disabled_pod_spec_fields(spec: &mut PodSpec, old_spec: Option<&PodSpec>) {
    // `AtomicWriteVolumeUserFields` (Alpha, off at v1.37.3; `util.go:1657-1702`).
    if !old_spec.is_some_and(atomic_write_volume_user_fields_in_use) {
        for vol in &mut spec.volumes {
            drop_volume_user_fields(vol);
        }
    }

    // `GenericWorkload` (Beta, off at v1.37.3; `util.go:2129-2141`).
    if !old_spec.is_some_and(|o| o.scheduling_group.is_some()) {
        spec.scheduling_group = None;
    }

    // `GRPCContainerProbeTLS` (Alpha, off at v1.37.3; `util.go:1008-1024`).
    if !old_spec.is_some_and(grpc_probe_mode_in_use) {
        visit_all_containers_mut(spec, |c| {
            drop_probe_grpc_mode(c.liveness_probe.as_deref_mut());
            drop_probe_grpc_mode(c.readiness_probe.as_deref_mut());
            drop_probe_grpc_mode(c.startup_probe.as_deref_mut());
        });
    }

    // `EvictionRequestAPI` (Alpha, off at v1.37.3; `util.go:2456-2468`).
    if !old_spec.is_some_and(|o| !o.eviction_responders.is_empty()) {
        spec.eviction_responders.clear();
    }

    // `EmptyDirVolumeMode` (Alpha, off at v1.37.3; `util.go:802-808`).
    if !old_spec.is_some_and(empty_dir_volume_mode_in_use) {
        for vol in &mut spec.volumes {
            if let Some(ed) = vol.volume_source.empty_dir.as_deref_mut() {
                ed.mode = None;
            }
        }
    }

    // `VolumeBindMountOptions` (Alpha, off at v1.37.3; `util.go:810-826`).
    if !old_spec.is_some_and(bind_mount_options_in_use) {
        visit_all_containers_mut(spec, |c| {
            for m in c.volume_mounts {
                m.bind_mount_options.clear();
            }
        });
    }

    // `ContainerStopSignals` (Alpha, off at v1.37.3; `util.go:882-906`).
    if !old_spec.is_some_and(container_stop_signals_in_use) {
        visit_all_containers_mut(spec, |c| {
            if let Some(lc) = c.lifecycle.as_deref_mut() {
                if lc.stop_signal.is_some() {
                    lc.stop_signal = None;
                    if *lc == Lifecycle::default() {
                        *c.lifecycle = None;
                    }
                }
            }
        });
    }

    // `H2CContainerProbe` (Alpha, off at v1.37.3; `util.go:926-952`).
    if !old_spec.is_some_and(http_probe_protocol_in_use) {
        visit_all_containers_mut(spec, |c| {
            drop_probe_http_protocol(c.liveness_probe.as_deref_mut());
            drop_probe_http_protocol(c.readiness_probe.as_deref_mut());
            drop_probe_http_protocol(c.startup_probe.as_deref_mut());
            if let Some(lc) = c.lifecycle.as_deref_mut() {
                drop_handler_http_protocol(lc.post_start.as_deref_mut());
                drop_handler_http_protocol(lc.pre_stop.as_deref_mut());
            }
        });
    }
}

struct ContainerView<'a> {
    volume_mounts: &'a [VolumeMount],
    liveness_probe: Option<&'a Probe>,
    readiness_probe: Option<&'a Probe>,
    startup_probe: Option<&'a Probe>,
    lifecycle: Option<&'a Lifecycle>,
}

struct ContainerViewMut<'a> {
    volume_mounts: &'a mut [VolumeMount],
    liveness_probe: &'a mut Option<Box<Probe>>,
    readiness_probe: &'a mut Option<Box<Probe>>,
    startup_probe: &'a mut Option<Box<Probe>>,
    lifecycle: &'a mut Option<Box<Lifecycle>>,
}

fn container_view(c: &Container) -> ContainerView<'_> {
    ContainerView {
        volume_mounts: &c.volume_mounts,
        liveness_probe: c.liveness_probe.as_deref(),
        readiness_probe: c.readiness_probe.as_deref(),
        startup_probe: c.startup_probe.as_deref(),
        lifecycle: c.lifecycle.as_deref(),
    }
}

fn ephemeral_view(c: &EphemeralContainerCommon) -> ContainerView<'_> {
    ContainerView {
        volume_mounts: &c.volume_mounts,
        liveness_probe: c.liveness_probe.as_deref(),
        readiness_probe: c.readiness_probe.as_deref(),
        startup_probe: c.startup_probe.as_deref(),
        lifecycle: c.lifecycle.as_deref(),
    }
}

fn container_view_mut(c: &mut Container) -> ContainerViewMut<'_> {
    ContainerViewMut {
        volume_mounts: &mut c.volume_mounts,
        liveness_probe: &mut c.liveness_probe,
        readiness_probe: &mut c.readiness_probe,
        startup_probe: &mut c.startup_probe,
        lifecycle: &mut c.lifecycle,
    }
}

fn ephemeral_view_mut(c: &mut EphemeralContainerCommon) -> ContainerViewMut<'_> {
    ContainerViewMut {
        volume_mounts: &mut c.volume_mounts,
        liveness_probe: &mut c.liveness_probe,
        readiness_probe: &mut c.readiness_probe,
        startup_probe: &mut c.startup_probe,
        lifecycle: &mut c.lifecycle,
    }
}

fn any_container(spec: &PodSpec, mut pred: impl FnMut(ContainerView<'_>) -> bool) -> bool {
    for c in spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
    {
        if pred(container_view(c)) {
            return true;
        }
    }
    for c in &spec.ephemeral_containers {
        if pred(ephemeral_view(&c.ephemeral_container_common)) {
            return true;
        }
    }
    false
}

fn visit_all_containers_mut(spec: &mut PodSpec, mut f: impl FnMut(ContainerViewMut<'_>)) {
    for c in spec
        .init_containers
        .iter_mut()
        .chain(spec.containers.iter_mut().flatten())
    {
        f(container_view_mut(c));
    }
    for c in &mut spec.ephemeral_containers {
        f(ephemeral_view_mut(&mut c.ephemeral_container_common));
    }
}

fn empty_dir_volume_mode_in_use(spec: &PodSpec) -> bool {
    spec.volumes.iter().any(|v| {
        v.volume_source
            .empty_dir
            .as_deref()
            .is_some_and(|e| e.mode.is_some())
    })
}

fn bind_mount_options_in_use(spec: &PodSpec) -> bool {
    any_container(spec, |c| {
        c.volume_mounts
            .iter()
            .any(|m| !m.bind_mount_options.is_empty())
    })
}

fn container_stop_signals_in_use(spec: &PodSpec) -> bool {
    any_container(spec, |c| {
        c.lifecycle.is_some_and(|lc| lc.stop_signal.is_some())
    })
}

fn probe_has_http_protocol(p: Option<&Probe>) -> bool {
    p.and_then(|p| p.probe_handler.http_get.as_deref())
        .is_some_and(|h| h.protocol.is_some())
}

fn handler_has_http_protocol(h: Option<&LifecycleHandler>) -> bool {
    h.and_then(|h| h.http_get.as_deref())
        .is_some_and(|g| g.protocol.is_some())
}

fn http_probe_protocol_in_use(spec: &PodSpec) -> bool {
    any_container(spec, |c| {
        probe_has_http_protocol(c.liveness_probe)
            || probe_has_http_protocol(c.readiness_probe)
            || probe_has_http_protocol(c.startup_probe)
            || c.lifecycle.is_some_and(|lc| {
                handler_has_http_protocol(lc.post_start.as_deref())
                    || handler_has_http_protocol(lc.pre_stop.as_deref())
            })
    })
}

fn probe_has_grpc_mode(p: Option<&Probe>) -> bool {
    p.and_then(|p| p.probe_handler.grpc.as_deref())
        .is_some_and(|g| g.mode.is_some())
}

fn grpc_probe_mode_in_use(spec: &PodSpec) -> bool {
    any_container(spec, |c| {
        probe_has_grpc_mode(c.liveness_probe)
            || probe_has_grpc_mode(c.readiness_probe)
            || probe_has_grpc_mode(c.startup_probe)
    })
}

fn drop_probe_http_protocol(p: Option<&mut Probe>) {
    if let Some(h) = p.and_then(|p| p.probe_handler.http_get.as_deref_mut()) {
        h.protocol = None;
    }
}

fn drop_handler_http_protocol(h: Option<&mut LifecycleHandler>) {
    if let Some(g) = h.and_then(|h| h.http_get.as_deref_mut()) {
        g.protocol = None;
    }
}

fn drop_probe_grpc_mode(p: Option<&mut Probe>) {
    if let Some(g) = p.and_then(|p| p.probe_handler.grpc.as_deref_mut()) {
        g.mode = None;
    }
}

fn key_to_paths_have_user(items: &[KeyToPath]) -> bool {
    items.iter().any(|i| i.user.is_some())
}

fn downward_files_have_user(items: &[DownwardAPIVolumeFile]) -> bool {
    items.iter().any(|i| i.user.is_some())
}

fn atomic_write_volume_user_fields_in_use(spec: &PodSpec) -> bool {
    for v in &spec.volumes {
        let s = &v.volume_source;
        if let Some(sec) = s.secret.as_deref() {
            if sec.default_user.is_some() || key_to_paths_have_user(&sec.items) {
                return true;
            }
        }
        if let Some(cm) = s.config_map.as_deref() {
            if cm.default_user.is_some() || key_to_paths_have_user(&cm.items) {
                return true;
            }
        }
        if let Some(da) = s.downward_api.as_deref() {
            if da.default_user.is_some() || downward_files_have_user(&da.items) {
                return true;
            }
        }
        if let Some(proj) = s.projected.as_deref() {
            if proj.default_user.is_some() {
                return true;
            }
            for src in proj.sources.iter().flatten() {
                if src
                    .secret
                    .as_deref()
                    .is_some_and(|x| key_to_paths_have_user(&x.items))
                    || src
                        .config_map
                        .as_deref()
                        .is_some_and(|x| key_to_paths_have_user(&x.items))
                    || src
                        .downward_api
                        .as_deref()
                        .is_some_and(|x| downward_files_have_user(&x.items))
                    || src
                        .service_account_token
                        .as_deref()
                        .is_some_and(|x| x.user.is_some())
                    || src
                        .cluster_trust_bundle
                        .as_deref()
                        .is_some_and(|x| x.user.is_some())
                    || src
                        .pod_certificate
                        .as_deref()
                        .is_some_and(|x| x.user.is_some())
                {
                    return true;
                }
            }
        }
    }
    false
}

fn drop_volume_user_fields(vol: &mut Volume) {
    let s = &mut vol.volume_source;
    if let Some(sec) = s.secret.as_deref_mut() {
        sec.default_user = None;
        for item in &mut sec.items {
            item.user = None;
        }
    } else if let Some(cm) = s.config_map.as_deref_mut() {
        cm.default_user = None;
        for item in &mut cm.items {
            item.user = None;
        }
    } else if let Some(da) = s.downward_api.as_deref_mut() {
        da.default_user = None;
        for item in &mut da.items {
            item.user = None;
        }
    } else if let Some(proj) = s.projected.as_deref_mut() {
        proj.default_user = None;
        for src in proj.sources.iter_mut().flatten() {
            if let Some(sec) = src.secret.as_deref_mut() {
                for item in &mut sec.items {
                    item.user = None;
                }
            } else if let Some(da) = src.downward_api.as_deref_mut() {
                for item in &mut da.items {
                    item.user = None;
                }
            } else if let Some(cm) = src.config_map.as_deref_mut() {
                for item in &mut cm.items {
                    item.user = None;
                }
            } else if let Some(sat) = src.service_account_token.as_deref_mut() {
                sat.user = None;
            } else if let Some(ctb) = src.cluster_trust_bundle.as_deref_mut() {
                ctb.user = None;
            } else if let Some(pc) = src.pod_certificate.as_deref_mut() {
                pc.user = None;
            }
        }
    }
}
