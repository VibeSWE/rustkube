//! `pod.DropDisabledTemplateFields` (`k8s.io/kubernetes/pkg/api/pod/util.go`,
//! Kubernetes v1.37.3): the field-dropping pass every workload strategy runs
//! on its Pod template in `PrepareForCreate` / `PrepareForUpdate`.
//!
//! A field guarded by a feature gate that is **off** by default is cleared
//! from an incoming template unless the stored template already uses it, so
//! a client can neither persist it nor have it reach the Pods a controller
//! stamps out. The gates off in v1.37.3 that guard Pod template fields:
//!
//! | gate | fields |
//! |---|---|
//! | `EmptyDirVolumeMode` | `volumes[*].emptyDir.mode` |
//! | `VolumeBindMountOptions` | `*containers[*].volumeMounts[*].bindMountOptions` |
//! | `AtomicWriteVolumeUserFields` | `defaultUser` / `user` of secret, configMap, downwardAPI and projected volumes |
//! | `GenericWorkload` | `schedulingGroup` |
//! | `EvictionRequestAPI` | `evictionResponders` |
//! | `GRPCContainerProbeTLS` | `*Probe.grpc.mode` |
//! | `ContainerStopSignals` | `lifecycle.stopSignal` |
//! | `H2CContainerProbe` | `httpGet.protocol` of probes and lifecycle handlers |
//!
//! plus the unconditional `DropInitContainerAnnotations`. Every other gate
//! consulted by upstream's `dropDisabledFields` is on by default, so its
//! fields are kept.

use crate::core_v1::{
    DownwardAPIVolumeFile, KeyToPath, Lifecycle, LifecycleHandler, PodSpec, PodTemplateSpec, Probe,
    Volume, VolumeMount,
};

/// `initContainerAnnotations`.
const INIT_CONTAINER_ANNOTATIONS: [&str; 4] = [
    "pod.beta.kubernetes.io/init-containers",
    "pod.alpha.kubernetes.io/init-containers",
    "pod.beta.kubernetes.io/init-container-statuses",
    "pod.alpha.kubernetes.io/init-container-statuses",
];

/// Runs `$body` with `$c` bound to every container of `$spec` (init,
/// regular, ephemeral — `VisitContainers(spec, AllContainers, ..)`).
macro_rules! each_container {
    ($spec:expr, |$c:ident| $body:block) => {{
        for $c in $spec.init_containers.iter() $body
        for $c in $spec.containers.iter().flatten() $body
        for $c in $spec.ephemeral_containers.iter().map(|e| &e.ephemeral_container_common) $body
    }};
}

/// [`each_container!`] with mutable access.
macro_rules! each_container_mut {
    ($spec:expr, |$c:ident| $body:block) => {{
        for $c in $spec.init_containers.iter_mut() $body
        for $c in $spec.containers.iter_mut().flatten() $body
        for $c in $spec.ephemeral_containers.iter_mut().map(|e| &mut e.ephemeral_container_common) $body
    }};
}

fn probes<'a>(
    l: &'a Option<Box<Probe>>,
    r: &'a Option<Box<Probe>>,
    s: &'a Option<Box<Probe>>,
) -> impl Iterator<Item = &'a Probe> {
    [l, r, s].into_iter().filter_map(|p| p.as_deref())
}

fn handlers(l: Option<&Lifecycle>) -> impl Iterator<Item = &LifecycleHandler> {
    l.into_iter()
        .flat_map(|l| [l.post_start.as_deref(), l.pre_stop.as_deref()])
        .flatten()
}

fn key_users(items: &[KeyToPath]) -> bool {
    items.iter().any(|i| i.user.is_some())
}

fn file_users(items: &[DownwardAPIVolumeFile]) -> bool {
    items.iter().any(|i| i.user.is_some())
}

/// `atomicWriteVolumeUserFieldsInUse` for one volume.
fn volume_user_fields_in_use(v: &Volume) -> bool {
    let s = &v.volume_source;
    if let Some(x) = s.secret.as_deref() {
        x.default_user.is_some() || key_users(&x.items)
    } else if let Some(x) = s.config_map.as_deref() {
        x.default_user.is_some() || key_users(&x.items)
    } else if let Some(x) = s.downward_api.as_deref() {
        x.default_user.is_some() || file_users(&x.items)
    } else if let Some(x) = s.projected.as_deref() {
        x.default_user.is_some()
            || x.sources.iter().flatten().any(|p| {
                if let Some(y) = p.secret.as_deref() {
                    key_users(&y.items)
                } else if let Some(y) = p.downward_api.as_deref() {
                    file_users(&y.items)
                } else if let Some(y) = p.config_map.as_deref() {
                    key_users(&y.items)
                } else if let Some(y) = p.service_account_token.as_deref() {
                    y.user.is_some()
                } else if let Some(y) = p.cluster_trust_bundle.as_deref() {
                    y.user.is_some()
                } else if let Some(y) = p.pod_certificate.as_deref() {
                    y.user.is_some()
                } else {
                    false
                }
            })
    } else {
        false
    }
}

fn drop_key_users(items: &mut [KeyToPath]) {
    for i in items {
        i.user = None;
    }
}

fn drop_file_users(items: &mut [DownwardAPIVolumeFile]) {
    for i in items {
        i.user = None;
    }
}

/// `dropDisabledAtomicWriteVolumeUserFields` for one volume.
fn drop_volume_user_fields(v: &mut Volume) {
    let s = &mut v.volume_source;
    if let Some(x) = s.secret.as_deref_mut() {
        x.default_user = None;
        drop_key_users(&mut x.items);
    } else if let Some(x) = s.config_map.as_deref_mut() {
        x.default_user = None;
        drop_key_users(&mut x.items);
    } else if let Some(x) = s.downward_api.as_deref_mut() {
        x.default_user = None;
        drop_file_users(&mut x.items);
    } else if let Some(x) = s.projected.as_deref_mut() {
        x.default_user = None;
        for p in x.sources.iter_mut().flatten() {
            if let Some(y) = p.secret.as_deref_mut() {
                drop_key_users(&mut y.items);
            } else if let Some(y) = p.downward_api.as_deref_mut() {
                drop_file_users(&mut y.items);
            } else if let Some(y) = p.config_map.as_deref_mut() {
                drop_key_users(&mut y.items);
            } else if let Some(y) = p.service_account_token.as_deref_mut() {
                y.user = None;
            } else if let Some(y) = p.cluster_trust_bundle.as_deref_mut() {
                y.user = None;
            } else if let Some(y) = p.pod_certificate.as_deref_mut() {
                y.user = None;
            }
        }
    }
}

/// Which gated-off fields a (stored) Pod spec already uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct InUse {
    empty_dir_mode: bool,
    bind_mount_options: bool,
    volume_user_fields: bool,
    scheduling_group: bool,
    eviction_responders: bool,
    grpc_probe_mode: bool,
    stop_signals: bool,
    http_probe_protocol: bool,
}

impl InUse {
    fn of(spec: Option<&PodSpec>) -> Self {
        let Some(spec) = spec else {
            return Self::default();
        };
        let mut u = Self {
            empty_dir_mode: spec.volumes.iter().any(|v| {
                v.volume_source
                    .empty_dir
                    .as_deref()
                    .is_some_and(|e| e.mode.is_some())
            }),
            volume_user_fields: spec.volumes.iter().any(volume_user_fields_in_use),
            scheduling_group: spec.scheduling_group.is_some(),
            eviction_responders: !spec.eviction_responders.is_empty(),
            ..Self::default()
        };
        each_container!(spec, |c| {
            let mounts: &[VolumeMount] = &c.volume_mounts;
            u.bind_mount_options |= mounts.iter().any(|m| !m.bind_mount_options.is_empty());
            for p in probes(&c.liveness_probe, &c.readiness_probe, &c.startup_probe) {
                let h = &p.probe_handler;
                u.grpc_probe_mode |= h.grpc.as_deref().is_some_and(|g| g.mode.is_some());
                u.http_probe_protocol |=
                    h.http_get.as_deref().is_some_and(|g| g.protocol.is_some());
            }
            u.stop_signals |= c
                .lifecycle
                .as_deref()
                .is_some_and(|l| l.stop_signal.is_some());
            u.http_probe_protocol |= handlers(c.lifecycle.as_deref())
                .any(|h| h.http_get.as_deref().is_some_and(|g| g.protocol.is_some()));
        });
        u
    }
}

/// `dropDisabledFields(podSpec, podAnnotations, oldPodSpec, _)`.
#[allow(clippy::cognitive_complexity)]
fn drop_disabled_fields(spec: &mut PodSpec, old: Option<&PodSpec>) {
    let used = InUse::of(old);
    if !used.volume_user_fields {
        for v in &mut spec.volumes {
            drop_volume_user_fields(v);
        }
    }
    if !used.scheduling_group {
        spec.scheduling_group = None;
    }
    if !used.eviction_responders {
        spec.eviction_responders.clear();
    }
    if !used.empty_dir_mode {
        for v in &mut spec.volumes {
            if let Some(e) = v.volume_source.empty_dir.as_deref_mut() {
                e.mode = None;
            }
        }
    }
    each_container_mut!(spec, |c| {
        if !used.grpc_probe_mode {
            for p in [
                &mut c.liveness_probe,
                &mut c.readiness_probe,
                &mut c.startup_probe,
            ] {
                if let Some(g) = p
                    .as_deref_mut()
                    .and_then(|p| p.probe_handler.grpc.as_deref_mut())
                {
                    g.mode = None;
                }
            }
        }
        if !used.bind_mount_options {
            for m in &mut c.volume_mounts {
                m.bind_mount_options.clear();
            }
        }
        if !used.stop_signals {
            // `wipeLifecycle`: a lifecycle left empty by the drop is removed.
            let emptied = c
                .lifecycle
                .as_deref_mut()
                .is_some_and(|l| l.stop_signal.take().is_some() && *l == Lifecycle::default());
            if emptied {
                c.lifecycle = None;
            }
        }
        if !used.http_probe_protocol {
            for p in [
                &mut c.liveness_probe,
                &mut c.readiness_probe,
                &mut c.startup_probe,
            ] {
                if let Some(g) = p
                    .as_deref_mut()
                    .and_then(|p| p.probe_handler.http_get.as_deref_mut())
                {
                    g.protocol = None;
                }
            }
            if let Some(l) = c.lifecycle.as_deref_mut() {
                for h in [&mut l.post_start, &mut l.pre_stop] {
                    if let Some(g) = h.as_deref_mut().and_then(|h| h.http_get.as_deref_mut()) {
                        g.protocol = None;
                    }
                }
            }
        }
    });
}

/// `pod.DropDisabledTemplateFields(template, oldTemplate)`: clears the
/// gated-off fields (see the module docs) the stored template does not
/// already use, and the legacy init-container annotations.
pub fn drop_disabled_template_fields(
    template: &mut PodTemplateSpec,
    old: Option<&PodTemplateSpec>,
) {
    drop_disabled_fields(&mut template.spec, old.map(|o| &o.spec));
    if let Some(a) = template.metadata.annotations.as_mut() {
        for key in INIT_CONTAINER_ANNOTATIONS {
            a.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_v1::{
        Container, EmptyDirVolumeSource, GRPCAction, HTTPGetAction, SecretVolumeSource,
    };

    fn template() -> PodTemplateSpec {
        let mut t = PodTemplateSpec::default();
        t.metadata.annotations = Some(
            [
                (
                    "pod.beta.kubernetes.io/init-containers".to_owned(),
                    "[]".to_owned(),
                ),
                ("keep".to_owned(), "me".to_owned()),
            ]
            .into_iter()
            .collect(),
        );
        let mut scratch = Volume {
            name: "scratch".to_owned(),
            ..Default::default()
        };
        scratch.volume_source.empty_dir = Some(Box::new(EmptyDirVolumeSource {
            mode: Some(0o700),
            ..Default::default()
        }));
        let mut secret = Volume {
            name: "secret".to_owned(),
            ..Default::default()
        };
        secret.volume_source.secret = Some(Box::new(SecretVolumeSource {
            secret_name: "s".to_owned(),
            default_user: Some(1000),
            items: vec![KeyToPath {
                key: "k".to_owned(),
                path: "p".to_owned(),
                user: Some(7),
                ..Default::default()
            }],
            ..Default::default()
        }));
        t.spec.volumes = vec![scratch, secret];
        let mut live = Probe::default();
        live.probe_handler.grpc = Some(Box::new(GRPCAction {
            port: 1,
            mode: Some("TLS".to_owned()),
            ..Default::default()
        }));
        let mut ready = Probe::default();
        ready.probe_handler.http_get = Some(Box::new(HTTPGetAction {
            protocol: Some("h2c".to_owned()),
            ..Default::default()
        }));
        let c = Container {
            name: "main".to_owned(),
            volume_mounts: vec![VolumeMount {
                name: "scratch".to_owned(),
                mount_path: "/s".to_owned(),
                bind_mount_options: vec!["noexec".to_owned()],
                ..Default::default()
            }],
            liveness_probe: Some(Box::new(live)),
            readiness_probe: Some(Box::new(ready)),
            lifecycle: Some(Box::new(Lifecycle {
                stop_signal: Some("SIGUSR1".to_owned()),
                ..Default::default()
            })),
            ..Default::default()
        };
        t.spec.containers = Some(vec![c]);
        t
    }

    #[test]
    fn gated_off_fields_are_dropped_on_create() {
        let mut t = template();
        drop_disabled_template_fields(&mut t, None);
        assert_eq!(InUse::of(Some(&t.spec)), InUse::default());
        let empty_dir = t.spec.volumes[0]
            .volume_source
            .empty_dir
            .as_deref()
            .unwrap();
        assert_eq!(empty_dir.mode, None);
        let c = &t.spec.containers.as_ref().unwrap()[0];
        assert!(c.lifecycle.is_none(), "an emptied lifecycle is removed");
        assert!(c.liveness_probe.is_some() && c.readiness_probe.is_some());
        let ann = t.metadata.annotations.as_ref().unwrap();
        assert_eq!(ann.len(), 1);
        assert_eq!(ann.get("keep").map(String::as_str), Some("me"));
    }

    #[test]
    fn fields_already_in_use_are_kept_on_update() {
        let old = template();
        let mut new = template();
        drop_disabled_template_fields(&mut new, Some(&old));
        let mut want = template();
        want.metadata
            .annotations
            .as_mut()
            .unwrap()
            .remove("pod.beta.kubernetes.io/init-containers");
        assert_eq!(new, want);
        // In use is per field family: only `emptyDir.mode` stored keeps only it.
        let mut old_one = PodTemplateSpec::default();
        old_one.spec.volumes = vec![template().spec.volumes[0].clone()];
        let mut new = template();
        drop_disabled_template_fields(&mut new, Some(&old_one));
        let used = InUse::of(Some(&new.spec));
        assert_eq!(
            used,
            InUse {
                empty_dir_mode: true,
                ..InUse::default()
            }
        );
    }
}
