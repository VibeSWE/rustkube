//! `pod.DropDisabledTemplateFields` / `dropDisabledFields`
//! (`pkg/api/pod/util.go`, Kubernetes v1.38.0): the field-dropping pass every
//! Pod and workload strategy runs in `PrepareForCreate` / `PrepareForUpdate`.
//!
//! A field guarded by a feature gate that is **off** by default is cleared
//! from an incoming spec unless the stored spec already uses it, so a client
//! can neither persist it nor have it reach the Pods a controller stamps out.
//! This is the only copy of that rule; every strategy calls it. The gates off
//! in v1.38.0 that guard Pod spec fields:
//!
//! | gate | fields |
//! |---|---|
//! | `CgroupNamespacesSupport` | `*containers[*].hostCgroupNamespace` |
//! | `CgroupOptions` | `*containers[*].securityContext.cgroupOptions` |
//! | `VolumeBindMountOptions` | `*containers[*].volumeMounts[*].bindMountOptions` |
//! | `GenericWorkload` | `schedulingGroup` |
//! | `EvictionRequestAPI` | `evictionResponders` |
//! | `NetworkIsolatedPods` | `podNetwork: Default` (`Isolated` is rejected by validation) |
//!
//! plus the unconditional `DropInitContainerAnnotations`. Every other gate
//! consulted by upstream's `dropDisabledFields` is on by default, so its
//! fields are kept.

use crate::core_v1::{PodSpec, PodTemplateSpec};

/// `PodNetworkDefault`: the same as an unset `podNetwork`.
const POD_NETWORK_DEFAULT: &str = "Default";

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

/// Which gated-off fields a (stored) Pod spec already uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct InUse {
    host_cgroup_namespace: bool,
    cgroup_options: bool,
    bind_mount_options: bool,
    scheduling_group: bool,
    eviction_responders: bool,
    pod_network: bool,
}

impl InUse {
    fn of(spec: Option<&PodSpec>) -> Self {
        let Some(spec) = spec else {
            return Self::default();
        };
        let mut u = Self {
            scheduling_group: spec.scheduling_group.is_some(),
            eviction_responders: !spec.eviction_responders.is_empty(),
            pod_network: spec.pod_network.is_some(),
            ..Self::default()
        };
        each_container!(spec, |c| {
            u.host_cgroup_namespace |= c.host_cgroup_namespace.is_some();
            u.cgroup_options |= c
                .security_context
                .as_deref()
                .is_some_and(|s| s.cgroup_options.is_some());
            u.bind_mount_options |= c
                .volume_mounts
                .iter()
                .any(|m| !m.bind_mount_options.is_empty());
        });
        u
    }
}

/// `dropDisabledFields(podSpec, _, oldPodSpec, _)`: clears the gated-off
/// fields (see the module docs) that the stored spec does not already use.
pub fn drop_disabled_pod_spec_fields(spec: &mut PodSpec, old: Option<&PodSpec>) {
    let used = InUse::of(old);
    if !used.scheduling_group {
        spec.scheduling_group = None;
    }
    if !used.eviction_responders {
        spec.eviction_responders.clear();
    }
    if !used.pod_network && spec.pod_network.as_deref() == Some(POD_NETWORK_DEFAULT) {
        spec.pod_network = None;
    }
    if used.host_cgroup_namespace && used.cgroup_options && used.bind_mount_options {
        return;
    }
    each_container_mut!(spec, |c| {
        if !used.host_cgroup_namespace {
            c.host_cgroup_namespace = None;
        }
        if !used.cgroup_options {
            if let Some(s) = c.security_context.as_deref_mut() {
                s.cgroup_options = None;
            }
        }
        if !used.bind_mount_options {
            for m in &mut c.volume_mounts {
                m.bind_mount_options.clear();
            }
        }
    });
}

/// `pod.DropDisabledTemplateFields(template, oldTemplate)`:
/// [`drop_disabled_pod_spec_fields`] and the legacy init-container
/// annotations.
pub fn drop_disabled_template_fields(
    template: &mut PodTemplateSpec,
    old: Option<&PodTemplateSpec>,
) {
    drop_disabled_pod_spec_fields(&mut template.spec, old.map(|o| &o.spec));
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
        CgroupOptions, Container, EmptyDirVolumeSource, GRPCAction, HTTPGetAction, KeyToPath,
        Lifecycle, PodSchedulingGroup, Probe, SecretVolumeSource, SecurityContext, Volume,
        VolumeMount,
    };

    /// Every gated-off field, next to the fields whose gates v1.38 turned on.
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
        t.spec.pod_network = Some(POD_NETWORK_DEFAULT.to_owned());
        t.spec.scheduling_group = Some(Box::new(PodSchedulingGroup::default()));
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
            host_cgroup_namespace: Some(true),
            security_context: Some(Box::new(SecurityContext {
                run_as_user: Some(1),
                cgroup_options: Some(Box::new(CgroupOptions::default())),
                ..Default::default()
            })),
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
    fn gated_off_fields_are_dropped_on_create_and_the_rest_kept() {
        let mut t = template();
        drop_disabled_template_fields(&mut t, None);

        let mut want = template();
        want.metadata
            .annotations
            .as_mut()
            .unwrap()
            .remove("pod.beta.kubernetes.io/init-containers");
        want.spec.pod_network = None;
        want.spec.scheduling_group = None;
        let c = &mut want.spec.containers.as_mut().unwrap()[0];
        c.host_cgroup_namespace = None;
        c.security_context.as_deref_mut().unwrap().cgroup_options = None;
        c.volume_mounts[0].bind_mount_options.clear();
        assert_eq!(t, want);
    }

    /// Dropping `Isolated` would attach a Pod that asked for isolation to
    /// the Pod network, so it is left for validation to reject.
    #[test]
    fn isolated_pod_network_is_never_dropped() {
        let mut spec = PodSpec {
            pod_network: Some("Isolated".to_owned()),
            ..Default::default()
        };
        drop_disabled_pod_spec_fields(&mut spec, None);
        assert_eq!(spec.pod_network.as_deref(), Some("Isolated"));
    }

    #[test]
    fn fields_already_in_use_are_kept_on_update() {
        let old = template();
        let mut new = template();
        drop_disabled_template_fields(&mut new, Some(&old));
        assert_eq!(new.spec, old.spec);
        // In use is per field family: only `podNetwork` stored keeps only it.
        let mut old_one = PodTemplateSpec::default();
        old_one.spec.pod_network = Some(POD_NETWORK_DEFAULT.to_owned());
        let mut new = template();
        drop_disabled_template_fields(&mut new, Some(&old_one));
        assert_eq!(
            InUse::of(Some(&new.spec)),
            InUse {
                pod_network: true,
                ..InUse::default()
            }
        );
    }
}
