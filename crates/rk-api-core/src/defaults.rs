//! `core/v1` defaulting: ports of `k8s.io/kubernetes/pkg/apis/core/v1`
//! `SetDefaults_*` and the generated `SetObjectDefaults_*` walkers
//! (Kubernetes v1.37.3).
//!
//! Every rule mirrors one row of the generated [`crate::core_v1::DEFAULTS`]
//! table (the test suite cross-checks the literal ones); the comments name
//! the upstream function and, for computed rules, the table's rule name.
//! Feature-gated rows follow the v1.37 default gate set:
//! `ImageVolume` on, `H2CContainerProbe` / `PodLevelResources` defaulting off.
//!
//! All functions are idempotent: `f(f(x)) == f(x)`.

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

use std::collections::BTreeMap;

use rk_api_meta::Quantity;

use crate::core_v1::{
    ClientIPConfig, ConfigMap, Container, ContainerPort, EmptyDirVolumeSource, Endpoints, EnvVar,
    EphemeralContainerCommon, HTTPGetAction, Lifecycle, LifecycleHandler, LimitRange,
    LimitRangeItem, Namespace, Node, PersistentVolume, PersistentVolumeClaim, PersistentVolumeSpec,
    Pod, PodIP, PodSecurityContext, PodSpec, PodStatus, PodTemplate, PodTemplateSpec, Probe,
    ReplicationController, ResourceRequirements, Secret, Service, SessionAffinityConfig, Volume,
    VolumeSource,
};

/// `v1.DefaultSchedulerName`.
pub const DEFAULT_SCHEDULER_NAME: &str = "default-scheduler";
/// `v1.TerminationMessagePathDefault`.
pub const TERMINATION_MESSAGE_PATH_DEFAULT: &str = "/dev/termination-log";
/// `v1.DefaultTerminationGracePeriodSeconds`.
pub const DEFAULT_TERMINATION_GRACE_PERIOD_SECONDS: i64 = 30;
/// `v1.DefaultClientIPServiceAffinitySeconds` (3 hours).
pub const DEFAULT_CLIENT_IP_SERVICE_AFFINITY_SECONDS: i32 = 10_800;
/// `SecretVolumeSourceDefaultMode` & co. (`0644`).
pub const DEFAULT_VOLUME_MODE: i32 = 0o644;
/// Default `ServiceAccountTokenProjection.expirationSeconds` (1 hour).
pub const DEFAULT_TOKEN_EXPIRATION_SECONDS: i64 = 3600;
/// `v1.FinalizerKubernetes`: added to every namespace on create.
pub const FINALIZER_KUBERNETES: &str = "kubernetes";
/// `v1.LabelMetadataName`.
pub const LABEL_METADATA_NAME: &str = "kubernetes.io/metadata.name";

fn set_if_empty(s: &mut String, v: &str) {
    if s.is_empty() {
        v.clone_into(s);
    }
}

/// `parsers.ParseImageName(image)` tag extraction for
/// `imagePullPolicyFromTag`: `Always` when the effective tag is `latest`
/// (explicit `:latest`, or neither tag nor digest), else `IfNotPresent`
/// (including references Docker's grammar rejects, where upstream's parse
/// error yields an empty tag).
#[must_use]
pub fn image_pull_policy_for(image: &str) -> &'static str {
    match image_tag(image) {
        Some(ImageTag::Latest) => "Always",
        _ => "IfNotPresent",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImageTag {
    Latest,
    Other,
}

/// Effective tag of a docker reference (`None` = unparseable).
fn image_tag(image: &str) -> Option<ImageTag> {
    let (name_tag, digest) = match image.split_once('@') {
        Some((n, d)) => (n, Some(d)),
        None => (image, None),
    };
    if let Some(d) = digest {
        // `digest.Parse` + `Digest.Validate`: only the registered algorithms,
        // each with its exact lowercase-hex length (a 32-hex `sha256:` is
        // an unparseable reference, i.e. an empty tag upstream).
        let (alg, hex) = d.split_once(':')?;
        let want = match alg {
            "sha256" => 64,
            "sha384" => 96,
            "sha512" => 128,
            _ => return None,
        };
        let hex_ok = hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if hex.len() != want || !hex_ok {
            return None;
        }
    }
    // The tag is after the last ':' that follows the last '/'.
    let slash = name_tag.rfind('/').map_or(0, |i| i + 1);
    let (name, tag) = match name_tag.get(slash..).and_then(|last| last.rfind(':')) {
        Some(i) => (name_tag.get(..slash + i)?, name_tag.get(slash + i + 1..)),
        None => (name_tag, None),
    };
    if !valid_repository(name) {
        return None;
    }
    match tag {
        Some(t) if !valid_tag(t) => None,
        Some("latest") => Some(ImageTag::Latest),
        Some(_) => Some(ImageTag::Other),
        None if digest.is_some() => Some(ImageTag::Other),
        None => Some(ImageTag::Latest),
    }
}

/// `[\w][\w.-]{0,127}`.
fn valid_tag(t: &str) -> bool {
    let b = t.as_bytes();
    matches!(b.first(), Some(&c) if c.is_ascii_alphanumeric() || c == b'_')
        && b.len() <= 128
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// `[domain[:port]/]component(/component)*`, lowercase path components.
fn valid_repository(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let mut parts = name.split('/').peekable();
    let mut first = true;
    while let Some(p) = parts.next() {
        let is_domain = first
            && parts.peek().is_some()
            && (p.contains('.')
                || p.contains(':')
                || p == "localhost"
                || p.bytes().any(|b| b.is_ascii_uppercase()));
        first = false;
        let ok = if is_domain {
            valid_domain(p)
        } else {
            valid_path_component(p)
        };
        if !ok {
            return false;
        }
    }
    // A bare 64-hex-digit reference is an image ID, not a name.
    !(name.len() == 64
        && name
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

fn valid_domain(d: &str) -> bool {
    let (host, port) = match d.rsplit_once(':') {
        Some((h, p)) if !p.contains(']') => (h, Some(p)),
        _ => (d, None),
    };
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':'));
    host_ok && port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// `[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*`.
fn valid_path_component(c: &str) -> bool {
    let b = c.as_bytes();
    let alnum = |x: u8| x.is_ascii_lowercase() || x.is_ascii_digit();
    let (Some(&f), Some(&l)) = (b.first(), b.last()) else {
        return false;
    };
    if !alnum(f) || !alnum(l) {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let start = i;
        while i < b.len() && b.get(i).is_some_and(|&x| !alnum(x)) {
            i += 1;
        }
        let sep = b.get(start..i).unwrap_or_default();
        let sep_ok = sep.is_empty()
            || sep == b"."
            || sep == b"_"
            || sep == b"__"
            || sep.iter().all(|&x| x == b'-');
        if !sep_ok {
            return false;
        }
        while i < b.len() && b.get(i).is_some_and(|&x| alnum(x)) {
            i += 1;
        }
    }
    true
}

/// `SetDefaults_ResourceList` (`resourceList.roundUpMilli`): rounds every
/// quantity with sub-milli precision up (away from zero) to milli scale.
pub fn apply_defaults_resource_list(list: Option<&mut BTreeMap<String, Quantity>>) {
    for q in list.into_iter().flat_map(BTreeMap::values_mut) {
        let Some(nanos) = q.as_nanos_i128() else {
            continue;
        };
        if nanos % 1_000_000 == 0 {
            continue;
        }
        if let Some(milli) = q.as_milli_i64() {
            *q = Quantity::new_milli(milli, q.format());
        }
    }
}

/// The defaults the generated `SetObjectDefaults_VolumeAttachment` applies
/// to `spec.source.inlineVolumeSpec` (`pkg/apis/storage/v1/zz_generated.defaults.go`):
/// `SetDefaults_ResourceList` on `capacity`, `hostPath.type = ""` and the
/// `+default` markers of the RBD, iSCSI, AzureDisk and ScaleIO sources.
/// `SetDefaults_PersistentVolumeSpec` is NOT part of it: the reclaim policy
/// and volume mode stay as sent.
pub fn apply_defaults_inline_persistent_volume_spec(spec: &mut PersistentVolumeSpec) {
    apply_defaults_resource_list(spec.capacity.as_mut());
    let s = &mut spec.persistent_volume_source;
    if let Some(h) = s.host_path.as_deref_mut() {
        h.type_.get_or_insert_with(String::new);
    }
    if let Some(r) = s.rbd.as_deref_mut() {
        set_if_empty(&mut r.pool, "rbd");
        set_if_empty(&mut r.user, "admin");
        set_if_empty(&mut r.keyring, "/etc/ceph/keyring");
    }
    if let Some(i) = s.iscsi.as_deref_mut() {
        set_if_empty(&mut i.iscsi_interface, "default");
    }
    if let Some(a) = s.azure_disk.as_deref_mut() {
        a.caching_mode.get_or_insert_with(|| "ReadWrite".to_owned());
        a.fs_type.get_or_insert_with(|| "ext4".to_owned());
        a.read_only.get_or_insert(false);
        a.kind.get_or_insert_with(|| "Shared".to_owned());
    }
    if let Some(x) = s.scale_io.as_deref_mut() {
        set_if_empty(&mut x.storage_mode, "ThinProvisioned");
        set_if_empty(&mut x.fs_type, "xfs");
    }
}

/// `SetDefaults_Probe`.
pub fn apply_defaults_probe(p: &mut Probe) {
    if p.timeout_seconds == 0 {
        p.timeout_seconds = 1;
    }
    if p.period_seconds == 0 {
        p.period_seconds = 10;
    }
    if p.success_threshold == 0 {
        p.success_threshold = 1;
    }
    if p.failure_threshold == 0 {
        p.failure_threshold = 3;
    }
    if let Some(h) = p.probe_handler.http_get.as_deref_mut() {
        apply_defaults_http_get_action(h);
    }
    if let Some(g) = p.probe_handler.grpc.as_deref_mut() {
        // `GRPCAction.service = ""` (+default).
        g.service.get_or_insert_with(String::new);
    }
}

/// `SetDefaults_HTTPGetAction` (`protocol` is gated on `H2CContainerProbe`,
/// off by default, and left alone).
pub fn apply_defaults_http_get_action(h: &mut HTTPGetAction) {
    set_if_empty(&mut h.path, "/");
    set_if_empty(&mut h.scheme, "HTTP");
}

fn apply_defaults_lifecycle_handler(h: Option<&mut LifecycleHandler>) {
    if let Some(g) = h.and_then(|h| h.http_get.as_deref_mut()) {
        apply_defaults_http_get_action(g);
    }
}

fn apply_defaults_lifecycle(l: Option<&mut Lifecycle>) {
    if let Some(l) = l {
        apply_defaults_lifecycle_handler(l.post_start.as_deref_mut());
        apply_defaults_lifecycle_handler(l.pre_stop.as_deref_mut());
    }
}

fn apply_defaults_ports(ports: &mut [ContainerPort]) {
    for p in ports {
        // `ContainerPort.protocol = "TCP"` (+default).
        set_if_empty(&mut p.protocol, "TCP");
    }
}

fn apply_defaults_env(env: &mut [EnvVar]) {
    for e in env {
        let Some(src) = e.value_from.as_deref_mut() else {
            continue;
        };
        if let Some(f) = src.field_ref.as_deref_mut() {
            // `SetDefaults_ObjectFieldSelector`.
            set_if_empty(&mut f.api_version, "v1");
        }
        if let Some(f) = src.file_key_ref.as_deref_mut() {
            // `FileKeySelector.optional = false` (+default).
            f.optional.get_or_insert(false);
        }
    }
}

fn apply_defaults_resources(r: &mut ResourceRequirements) {
    apply_defaults_resource_list(r.limits.as_mut());
    apply_defaults_resource_list(r.requests.as_mut());
}

/// `SetDefaults_Container` plus the generated walk over its ports, env,
/// resources, probes and lifecycle hooks.
pub fn apply_defaults_container(c: &mut Container) {
    if c.image_pull_policy.is_empty() {
        image_pull_policy_for(&c.image).clone_into(&mut c.image_pull_policy);
    }
    set_if_empty(
        &mut c.termination_message_path,
        TERMINATION_MESSAGE_PATH_DEFAULT,
    );
    set_if_empty(&mut c.termination_message_policy, "File");
    apply_defaults_ports(&mut c.ports);
    apply_defaults_env(&mut c.env);
    apply_defaults_resources(&mut c.resources);
    for p in [
        &mut c.liveness_probe,
        &mut c.readiness_probe,
        &mut c.startup_probe,
    ] {
        if let Some(p) = p.as_deref_mut() {
            apply_defaults_probe(p);
        }
    }
    apply_defaults_lifecycle(c.lifecycle.as_deref_mut());
}

/// `SetDefaults_EphemeralContainer` plus the generated walk.
pub fn apply_defaults_ephemeral_container(c: &mut EphemeralContainerCommon) {
    if c.image_pull_policy.is_empty() {
        image_pull_policy_for(&c.image).clone_into(&mut c.image_pull_policy);
    }
    set_if_empty(
        &mut c.termination_message_path,
        TERMINATION_MESSAGE_PATH_DEFAULT,
    );
    set_if_empty(&mut c.termination_message_policy, "File");
    if let Some(ports) = c.ports.as_deref_mut() {
        apply_defaults_ports(ports);
    }
    apply_defaults_env(&mut c.env);
    apply_defaults_resources(&mut c.resources);
    for p in [
        &mut c.liveness_probe,
        &mut c.readiness_probe,
        &mut c.startup_probe,
    ] {
        if let Some(p) = p.as_deref_mut() {
            apply_defaults_probe(p);
        }
    }
    apply_defaults_lifecycle(c.lifecycle.as_deref_mut());
}

/// `AllPtrFieldsNil(&VolumeSource)`.
fn has_volume_source(s: &VolumeSource) -> bool {
    *s != VolumeSource::default()
}

fn default_mode(m: &mut Option<i32>) {
    m.get_or_insert(DEFAULT_VOLUME_MODE);
}

/// `SetDefaults_Volume` (`volume.emptyDirWhenNoSource`) plus the per-source
/// defaulters (`defaultMode = 0644`, `hostPath.type = ""`, projected
/// token expiry, downward-API field selectors, image-volume pull policy).
pub fn apply_defaults_volume(v: &mut Volume) {
    let s = &mut v.volume_source;
    if !has_volume_source(s) {
        s.empty_dir = Some(Box::new(EmptyDirVolumeSource::default()));
    }
    if let Some(h) = s.host_path.as_deref_mut() {
        h.type_.get_or_insert_with(String::new);
    }
    if let Some(x) = s.secret.as_deref_mut() {
        default_mode(&mut x.default_mode);
    }
    if let Some(x) = s.config_map.as_deref_mut() {
        default_mode(&mut x.default_mode);
    }
    if let Some(x) = s.downward_api.as_deref_mut() {
        default_mode(&mut x.default_mode);
        for f in &mut x.items {
            if let Some(r) = f.field_ref.as_deref_mut() {
                set_if_empty(&mut r.api_version, "v1");
            }
        }
    }
    if let Some(x) = s.projected.as_deref_mut() {
        default_mode(&mut x.default_mode);
        for p in x.sources.iter_mut().flatten() {
            if let Some(t) = p.service_account_token.as_deref_mut() {
                t.expiration_seconds
                    .get_or_insert(DEFAULT_TOKEN_EXPIRATION_SECONDS);
            }
            for f in p.downward_api.iter_mut().flat_map(|d| d.items.iter_mut()) {
                if let Some(r) = f.field_ref.as_deref_mut() {
                    set_if_empty(&mut r.api_version, "v1");
                }
            }
        }
    }
    if let Some(i) = s.image.as_deref_mut() {
        if i.pull_policy.is_empty() {
            image_pull_policy_for(&i.reference).clone_into(&mut i.pull_policy);
        }
    }
    apply_marker_volume_defaults(s);
}

/// The `+default` markers the generated `SetObjectDefaults_*` apply to
/// in-line volume sources (RBD, AzureDisk, iSCSI, ScaleIO) and
/// `SetDefaults_PersistentVolumeClaimSpec` on ephemeral claim templates.
fn apply_marker_volume_defaults(s: &mut VolumeSource) {
    if let Some(r) = s.rbd.as_deref_mut() {
        set_if_empty(&mut r.pool, "rbd");
        set_if_empty(&mut r.user, "admin");
        set_if_empty(&mut r.keyring, "/etc/ceph/keyring");
    }
    if let Some(a) = s.azure_disk.as_deref_mut() {
        a.caching_mode.get_or_insert_with(|| "ReadWrite".to_owned());
        a.fs_type.get_or_insert_with(|| "ext4".to_owned());
        a.read_only.get_or_insert(false);
        a.kind.get_or_insert_with(|| "Shared".to_owned());
    }
    if let Some(i) = s.iscsi.as_deref_mut() {
        set_if_empty(&mut i.iscsi_interface, "default");
    }
    if let Some(x) = s.scale_io.as_deref_mut() {
        set_if_empty(&mut x.storage_mode, "ThinProvisioned");
        set_if_empty(&mut x.fs_type, "xfs");
    }
    // `SetObjectDefaults_PodTemplate` / `SetObjectDefaults_Pod`
    // (`pkg/apis/core/v1/zz_generated.defaults.go:649-655`): default
    // `volumeMode` and normalise sub-milli quantities on embedded PVC
    // templates.
    if let Some(t) = s
        .ephemeral
        .as_deref_mut()
        .and_then(|e| e.volume_claim_template.as_deref_mut())
    {
        t.spec
            .volume_mode
            .get_or_insert_with(|| "Filesystem".to_owned());
        apply_defaults_resource_list(t.spec.resources.limits.as_mut());
        apply_defaults_resource_list(t.spec.resources.requests.as_mut());
    }
}

/// `SetDefaults_PodSpec` plus the generated walk over volumes and every
/// container list (what `SetObjectDefaults_PodTemplate` runs on a template).
pub fn apply_defaults_pod_spec(s: &mut PodSpec) {
    set_if_empty(&mut s.dns_policy, "ClusterFirst");
    set_if_empty(&mut s.restart_policy, "Always");
    // `podSpec.serviceAccountNameSync`: the deprecated alias feeds an empty
    // `serviceAccountName`, then mirrors it.
    if s.service_account_name.is_empty() {
        s.service_account_name.clone_from(&s.service_account);
    }
    s.service_account.clone_from(&s.service_account_name);
    if s.security_context.is_none() {
        s.security_context = Some(Box::new(PodSecurityContext::default()));
    }
    s.termination_grace_period_seconds
        .get_or_insert(DEFAULT_TERMINATION_GRACE_PERIOD_SECONDS);
    set_if_empty(&mut s.scheduler_name, DEFAULT_SCHEDULER_NAME);
    for v in &mut s.volumes {
        apply_defaults_volume(v);
    }
    for c in s
        .init_containers
        .iter_mut()
        .chain(s.containers.iter_mut().flatten())
    {
        apply_defaults_container(c);
    }
    for c in &mut s.ephemeral_containers {
        apply_defaults_ephemeral_container(&mut c.ephemeral_container_common);
    }
    apply_defaults_resource_list(s.overhead.as_mut());
    if let Some(r) = s.resources.as_deref_mut() {
        apply_defaults_resources(r);
    }
}

/// `SetObjectDefaults_PodTemplate` on an embedded template (no
/// `SetDefaults_Pod`: requests-from-limits and `enableServiceLinks` are
/// Pod-only).
pub fn apply_defaults_pod_template_spec(t: &mut PodTemplateSpec) {
    apply_defaults_pod_spec(&mut t.spec);
}

fn any_container_volume_mounts(
    spec: &PodSpec,
) -> impl Iterator<Item = &crate::core_v1::VolumeMount> {
    spec.containers
        .iter()
        .flatten()
        .chain(&spec.init_containers)
        .flat_map(|c| &c.volume_mounts)
        .chain(
            spec.ephemeral_containers
                .iter()
                .flat_map(|c| &c.ephemeral_container_common.volume_mounts),
        )
}

fn bind_mount_options_in_use(spec: &PodSpec) -> bool {
    any_container_volume_mounts(spec).any(|vm| !vm.bind_mount_options.is_empty())
}

fn container_stop_signals_in_use(spec: &PodSpec) -> bool {
    let has = |lc: Option<&Lifecycle>| lc.is_some_and(|l| l.stop_signal.is_some());
    spec.containers
        .iter()
        .flatten()
        .chain(&spec.init_containers)
        .any(|c| has(c.lifecycle.as_deref()))
        || spec
            .ephemeral_containers
            .iter()
            .any(|c| has(c.ephemeral_container_common.lifecycle.as_deref()))
}

fn grpc_probe_mode_in_use(spec: &PodSpec) -> bool {
    let probe_uses = |p: Option<&Probe>| {
        p.and_then(|p| p.probe_handler.grpc.as_deref())
            .is_some_and(|g| g.mode.is_some())
    };
    let has = |l: Option<&Probe>, r: Option<&Probe>, s: Option<&Probe>| {
        probe_uses(l) || probe_uses(r) || probe_uses(s)
    };
    spec.containers
        .iter()
        .flatten()
        .chain(&spec.init_containers)
        .any(|c| {
            has(
                c.liveness_probe.as_deref(),
                c.readiness_probe.as_deref(),
                c.startup_probe.as_deref(),
            )
        })
        || spec.ephemeral_containers.iter().any(|c| {
            let ec = &c.ephemeral_container_common;
            has(
                ec.liveness_probe.as_deref(),
                ec.readiness_probe.as_deref(),
                ec.startup_probe.as_deref(),
            )
        })
}

fn http_probe_protocol_in_use(spec: &PodSpec) -> bool {
    let probe_uses = |p: Option<&Probe>| {
        p.and_then(|p| p.probe_handler.http_get.as_deref())
            .is_some_and(|h| h.protocol.is_some())
    };
    let handler_uses = |h: Option<&LifecycleHandler>| {
        h.and_then(|h| h.http_get.as_deref())
            .is_some_and(|g| g.protocol.is_some())
    };
    let lc_uses = |lc: Option<&Lifecycle>| {
        lc.is_some_and(|l| {
            handler_uses(l.post_start.as_deref()) || handler_uses(l.pre_stop.as_deref())
        })
    };
    spec.containers
        .iter()
        .flatten()
        .chain(&spec.init_containers)
        .any(|c| {
            probe_uses(c.liveness_probe.as_deref())
                || probe_uses(c.readiness_probe.as_deref())
                || probe_uses(c.startup_probe.as_deref())
                || lc_uses(c.lifecycle.as_deref())
        })
        || spec.ephemeral_containers.iter().any(|c| {
            let ec = &c.ephemeral_container_common;
            probe_uses(ec.liveness_probe.as_deref())
                || probe_uses(ec.readiness_probe.as_deref())
                || probe_uses(ec.startup_probe.as_deref())
                || lc_uses(ec.lifecycle.as_deref())
        })
}

fn empty_dir_volume_mode_in_use(spec: &PodSpec) -> bool {
    spec.volumes.iter().any(|v| {
        v.volume_source
            .empty_dir
            .as_deref()
            .is_some_and(|e| e.mode.is_some())
    })
}

fn atomic_write_volume_user_fields_in_use(spec: &PodSpec) -> bool {
    spec.volumes.iter().any(|v| {
        let s = &v.volume_source;
        s.secret
            .as_deref()
            .is_some_and(|x| x.default_user.is_some() || x.items.iter().any(|i| i.user.is_some()))
            || s.config_map.as_deref().is_some_and(|x| {
                x.default_user.is_some() || x.items.iter().any(|i| i.user.is_some())
            })
            || s.downward_api.as_deref().is_some_and(|x| {
                x.default_user.is_some() || x.items.iter().any(|i| i.user.is_some())
            })
            || s.projected.as_deref().is_some_and(|x| {
                x.default_user.is_some()
                    || x.sources.iter().flatten().any(|p| {
                        p.secret
                            .as_deref()
                            .is_some_and(|y| y.items.iter().any(|i| i.user.is_some()))
                            || p.config_map
                                .as_deref()
                                .is_some_and(|y| y.items.iter().any(|i| i.user.is_some()))
                            || p.downward_api
                                .as_deref()
                                .is_some_and(|y| y.items.iter().any(|i| i.user.is_some()))
                            || p.service_account_token
                                .as_deref()
                                .is_some_and(|y| y.user.is_some())
                            || p.cluster_trust_bundle
                                .as_deref()
                                .is_some_and(|y| y.user.is_some())
                            || p.pod_certificate
                                .as_deref()
                                .is_some_and(|y| y.user.is_some())
                    })
            })
    })
}

fn wipe_lifecycle_stop_signal(lc: &mut Option<Box<Lifecycle>>) {
    if let Some(l) = lc.as_deref_mut() {
        if l.stop_signal.is_some() {
            l.stop_signal = None;
            if *l == Lifecycle::default() {
                *lc = None;
            }
        }
    }
}

fn drop_probe_grpc_tls(p: Option<&mut Probe>) {
    if let Some(g) = p.and_then(|p| p.probe_handler.grpc.as_deref_mut()) {
        g.mode = None;
    }
}

fn drop_probe_http_protocol(p: Option<&mut Probe>) {
    if let Some(h) = p.and_then(|p| p.probe_handler.http_get.as_deref_mut()) {
        h.protocol = None;
    }
}

fn drop_lifecycle_http_protocol(lc: Option<&mut Lifecycle>) {
    if let Some(l) = lc {
        if let Some(h) = l
            .post_start
            .as_deref_mut()
            .and_then(|h| h.http_get.as_deref_mut())
        {
            h.protocol = None;
        }
        if let Some(h) = l
            .pre_stop
            .as_deref_mut()
            .and_then(|h| h.http_get.as_deref_mut())
        {
            h.protocol = None;
        }
    }
}

fn drop_disabled_container_fields(spec: &mut PodSpec, old: Option<&PodSpec>) {
    if !old.is_some_and(bind_mount_options_in_use) {
        for c in spec
            .containers
            .iter_mut()
            .flatten()
            .chain(&mut spec.init_containers)
        {
            for vm in &mut c.volume_mounts {
                vm.bind_mount_options.clear();
            }
        }
        for c in &mut spec.ephemeral_containers {
            for vm in &mut c.ephemeral_container_common.volume_mounts {
                vm.bind_mount_options.clear();
            }
        }
    }
    if !old.is_some_and(container_stop_signals_in_use) {
        for c in spec
            .containers
            .iter_mut()
            .flatten()
            .chain(&mut spec.init_containers)
        {
            wipe_lifecycle_stop_signal(&mut c.lifecycle);
        }
        for c in &mut spec.ephemeral_containers {
            wipe_lifecycle_stop_signal(&mut c.ephemeral_container_common.lifecycle);
        }
    }
    if !old.is_some_and(grpc_probe_mode_in_use) {
        for c in spec
            .containers
            .iter_mut()
            .flatten()
            .chain(&mut spec.init_containers)
        {
            drop_probe_grpc_tls(c.liveness_probe.as_deref_mut());
            drop_probe_grpc_tls(c.readiness_probe.as_deref_mut());
            drop_probe_grpc_tls(c.startup_probe.as_deref_mut());
        }
        for c in &mut spec.ephemeral_containers {
            let ec = &mut c.ephemeral_container_common;
            drop_probe_grpc_tls(ec.liveness_probe.as_deref_mut());
            drop_probe_grpc_tls(ec.readiness_probe.as_deref_mut());
            drop_probe_grpc_tls(ec.startup_probe.as_deref_mut());
        }
    }
    if !old.is_some_and(http_probe_protocol_in_use) {
        for c in spec
            .containers
            .iter_mut()
            .flatten()
            .chain(&mut spec.init_containers)
        {
            drop_probe_http_protocol(c.liveness_probe.as_deref_mut());
            drop_probe_http_protocol(c.readiness_probe.as_deref_mut());
            drop_probe_http_protocol(c.startup_probe.as_deref_mut());
            drop_lifecycle_http_protocol(c.lifecycle.as_deref_mut());
        }
        for c in &mut spec.ephemeral_containers {
            let ec = &mut c.ephemeral_container_common;
            drop_probe_http_protocol(ec.liveness_probe.as_deref_mut());
            drop_probe_http_protocol(ec.readiness_probe.as_deref_mut());
            drop_probe_http_protocol(ec.startup_probe.as_deref_mut());
            drop_lifecycle_http_protocol(ec.lifecycle.as_deref_mut());
        }
    }
}

fn drop_atomic_write_volume_users(v: &mut Volume) {
    let s = &mut v.volume_source;
    if let Some(x) = s.secret.as_deref_mut() {
        x.default_user = None;
        for i in &mut x.items {
            i.user = None;
        }
    }
    if let Some(x) = s.config_map.as_deref_mut() {
        x.default_user = None;
        for i in &mut x.items {
            i.user = None;
        }
    }
    if let Some(x) = s.downward_api.as_deref_mut() {
        x.default_user = None;
        for i in &mut x.items {
            i.user = None;
        }
    }
    if let Some(x) = s.projected.as_deref_mut() {
        x.default_user = None;
        for p in x.sources.iter_mut().flatten() {
            if let Some(y) = p.secret.as_deref_mut() {
                for i in &mut y.items {
                    i.user = None;
                }
            }
            if let Some(y) = p.config_map.as_deref_mut() {
                for i in &mut y.items {
                    i.user = None;
                }
            }
            if let Some(y) = p.downward_api.as_deref_mut() {
                for i in &mut y.items {
                    i.user = None;
                }
            }
            if let Some(y) = p.service_account_token.as_deref_mut() {
                y.user = None;
            }
            if let Some(y) = p.cluster_trust_bundle.as_deref_mut() {
                y.user = None;
            }
            if let Some(y) = p.pod_certificate.as_deref_mut() {
                y.user = None;
            }
        }
    }
}

/// `dropDisabledFields` (`pkg/api/pod/util.go:729-839`) for Kubernetes v1.37.3
/// default-disabled feature gates: drops fields guarded by off-by-default alpha
/// / beta gates (`VolumeBindMountOptions`, `ContainerStopSignals`,
/// `GRPCContainerProbeTLS`, `H2CContainerProbe`, `EmptyDirVolumeMode`,
/// `AtomicWriteVolumeUserFields`, `GenericWorkload`, `EvictionRequestAPI`)
/// unless already in use in `old`.
pub fn drop_disabled_pod_spec_fields(spec: &mut PodSpec, old: Option<&PodSpec>) {
    drop_disabled_container_fields(spec, old);
    if !old.is_some_and(empty_dir_volume_mode_in_use) {
        for v in &mut spec.volumes {
            if let Some(e) = v.volume_source.empty_dir.as_deref_mut() {
                e.mode = None;
            }
        }
    }
    if !old.is_some_and(atomic_write_volume_user_fields_in_use) {
        for v in &mut spec.volumes {
            drop_atomic_write_volume_users(v);
        }
    }
    if old.is_none_or(|o| o.scheduling_group.is_none()) {
        spec.scheduling_group = None;
    }
    if old.is_none_or(|o| o.eviction_responders.is_empty()) {
        spec.eviction_responders.clear();
    }
}

/// `SetObjectDefaults_PodTemplate` (`pkg/apis/core/v1/zz_generated.defaults.go:567`).
pub fn apply_defaults_pod_template(pt: &mut PodTemplate) {
    apply_defaults_pod_template_spec(&mut pt.template);
}

/// `pod.containerRequestsFromLimits`: a missing request defaults to its limit.
fn requests_from_limits(c: &mut Container) {
    let Some(limits) = c.resources.limits.as_ref() else {
        return;
    };
    let requests = c.resources.requests.get_or_insert_with(BTreeMap::new);
    for (k, v) in limits {
        // Look up before inserting: `entry(k.clone())` would copy the key
        // even when the request is already set (the common case).
        if requests.get(k).is_none() {
            requests.insert(k.clone(), v.clone());
        }
    }
}

/// `pod.hostNetworkHostPort`.
fn host_network_ports(c: &mut Container) {
    for p in &mut c.ports {
        if p.host_port == 0 {
            p.host_port = p.container_port;
        }
    }
}

/// `SetDefaults_PodStatus` (`podStatus.syncPodIPs`) and status resource
/// lists. `podIP` is authoritative: `podIPs` is filled from it when empty
/// and **replaced** by `[podIP]` when its first entry disagrees (older
/// kubelets only set the singular field); `podIP` is filled from
/// `podIPs[0]` only when empty.
pub fn apply_defaults_pod_status(s: &mut PodStatus) {
    match (s.pod_ip.is_empty(), s.pod_ips.first()) {
        (false, None) => {
            s.pod_ips = vec![PodIP {
                ip: s.pod_ip.clone(),
            }];
        }
        (true, Some(first)) => s.pod_ip.clone_from(&first.ip),
        (false, Some(first)) if first.ip != s.pod_ip => {
            s.pod_ips = vec![PodIP {
                ip: s.pod_ip.clone(),
            }];
        }
        _ => {}
    }
    apply_defaults_resource_list(s.allocated_resources.as_mut());
    for c in s
        .init_container_statuses
        .iter_mut()
        .chain(&mut s.container_statuses)
        .chain(&mut s.ephemeral_container_statuses)
    {
        apply_defaults_resource_list(c.allocated_resources.as_mut());
    }
}

/// `SetObjectDefaults_Pod`: `SetDefaults_Pod` (requests from limits,
/// `enableServiceLinks`, host-network host ports, negative grace period
/// clamp) then [`apply_defaults_pod_spec`] and the status defaulters.
pub fn apply_defaults_pod(pod: &mut Pod) {
    let s = &mut pod.spec;
    for c in s
        .containers
        .iter_mut()
        .flatten()
        .chain(&mut s.init_containers)
    {
        requests_from_limits(c);
        if s.host_network {
            host_network_ports(c);
        }
    }
    s.enable_service_links.get_or_insert(true);
    // `pod.clampNegativeGracePeriod`.
    if let Some(g) = s.termination_grace_period_seconds.as_mut() {
        if *g < 0 {
            *g = 1;
        }
    }
    apply_defaults_pod_spec(&mut pod.spec);
    apply_defaults_pod_status(&mut pod.status);
}

/// `resourcehelper.IsSupportedPodLevelResource`: `cpu`, `memory` and
/// `hugepages-<size>`.
fn is_supported_pod_level_resource(name: &str) -> bool {
    matches!(name, "cpu" | "memory") || name.starts_with("hugepages-")
}

/// `helper.IsOvercommitAllowed`: native (default-namespace) and not a
/// hugepage resource.
fn is_overcommit_allowed(name: &str) -> bool {
    (!name.contains('/') || name.contains("kubernetes.io/")) && !name.starts_with("hugepages-")
}

fn add_resource_list(into: &mut BTreeMap<String, Quantity>, add: &BTreeMap<String, Quantity>) {
    for (k, v) in add {
        match into.get_mut(k) {
            Some(cur) => {
                if let Some(sum) = cur.checked_add(v) {
                    *cur = sum;
                }
            }
            None => {
                into.insert(k.clone(), v.clone());
            }
        }
    }
}

fn max_resource_list(into: &mut BTreeMap<String, Quantity>, other: &BTreeMap<String, Quantity>) {
    for (k, v) in other {
        match into.get_mut(k) {
            Some(cur) if *v > *cur => *cur = v.clone(),
            Some(_) => {}
            None => {
                into.insert(k.clone(), v.clone());
            }
        }
    }
}

/// `resourcehelper.AggregateContainerRequests` / `AggregateContainerLimits`:
/// regular containers plus restartable (sidecar) init containers, maxed
/// against every non-sidecar init container's own value plus sidecars started
/// before it.
fn aggregate_container_resources(
    spec: &PodSpec,
    pick: fn(&ResourceRequirements) -> Option<&BTreeMap<String, Quantity>>,
) -> BTreeMap<String, Quantity> {
    let empty = BTreeMap::new();
    let mut total = BTreeMap::new();
    for c in spec.containers.iter().flatten() {
        add_resource_list(&mut total, pick(&c.resources).unwrap_or(&empty));
    }
    let mut sidecars = BTreeMap::new();
    let mut inits = BTreeMap::new();
    for c in &spec.init_containers {
        let own = pick(&c.resources).unwrap_or(&empty);
        if c.restart_policy.as_deref() == Some("Always") {
            add_resource_list(&mut total, own);
            add_resource_list(&mut sidecars, own);
            max_resource_list(&mut inits, &sidecars);
        } else {
            let mut tmp = own.clone();
            add_resource_list(&mut tmp, &sidecars);
            max_resource_list(&mut inits, &tmp);
        }
    }
    max_resource_list(&mut total, &inits);
    total
}

/// Upstream `podutil.DefaultPodLevelResources`
/// (`PodLevelResources` + `PodLevelResourcesFixDefaulting`, both beta/on in
/// v1.37) run from `podStrategy.PrepareForCreate` after admission hooks have
/// injected every container:
/// 1. default pod-level hugepage limits from aggregated container limits;
/// 2. default missing pod-level requests from aggregated container requests
///    (overcommittable resources) and from pod-level limits;
/// 3. default missing pod-level limits to
///    `max(pod request, aggregated container limit)` when every container has
///    a limit for that resource.
pub fn default_pod_level_resources(pod: &mut Pod) {
    let Some(res) = pod.spec.resources.as_deref() else {
        return;
    };
    if res.requests.as_ref().is_none_or(BTreeMap::is_empty)
        && res.limits.as_ref().is_none_or(BTreeMap::is_empty)
    {
        return;
    }
    let aggr_reqs = aggregate_container_resources(&pod.spec, |r| r.requests.as_ref());
    let aggr_lims = aggregate_container_resources(&pod.spec, |r| r.limits.as_ref());

    let Some(res) = pod.spec.resources.as_deref_mut() else {
        return;
    };
    let mut requests = res.requests.clone();
    let mut limits = res.limits.clone();

    // 1. Hugepage pod-level limits from aggregated container limits, when no
    //    pod-level request exists for that hugepage resource.
    for (key, val) in &aggr_lims {
        if !is_supported_pod_level_resource(key) || !key.starts_with("hugepages-") {
            continue;
        }
        if requests.as_ref().is_some_and(|r| r.contains_key(key)) {
            continue;
        }
        let lims = limits.get_or_insert_with(BTreeMap::new);
        if !lims.contains_key(key) {
            lims.insert(key.clone(), val.clone());
        }
    }

    // 2a. Pod-level requests from aggregated container requests for
    //     overcommittable resources.
    for (key, val) in &aggr_reqs {
        if is_supported_pod_level_resource(key)
            && is_overcommit_allowed(key)
            && !requests.as_ref().is_some_and(|r| r.contains_key(key))
        {
            requests
                .get_or_insert_with(BTreeMap::new)
                .insert(key.clone(), val.clone());
        }
    }
    // 2b. Missing pod-level requests mirror existing pod-level limits.
    if let Some(lims) = limits.as_ref() {
        for (key, val) in lims {
            if is_supported_pod_level_resource(key)
                && !requests.as_ref().is_some_and(|r| r.contains_key(key))
            {
                requests
                    .get_or_insert_with(BTreeMap::new)
                    .insert(key.clone(), val.clone());
            }
        }
    }

    // 3. Missing pod-level limits = max(pod request, aggregated container
    //    limits) when all regular/init containers specify a limit.
    if let Some(reqs) = requests.as_ref() {
        let mut candidates: std::collections::BTreeSet<String> = reqs
            .keys()
            .filter(|key| {
                is_supported_pod_level_resource(key)
                    && !limits.as_ref().is_some_and(|l| l.contains_key(*key))
            })
            .cloned()
            .collect();
        if !candidates.is_empty() {
            for c in pod
                .spec
                .containers
                .iter()
                .flatten()
                .chain(&pod.spec.init_containers)
            {
                candidates.retain(|key| {
                    c.resources
                        .limits
                        .as_ref()
                        .is_some_and(|l| l.contains_key(key))
                });
                if candidates.is_empty() {
                    break;
                }
            }
            for key in candidates {
                let Some(aggr) = aggr_lims.get(&key) else {
                    continue;
                };
                let mut val = aggr.clone();
                if let Some(req) = reqs.get(&key) {
                    if *req > val {
                        val = req.clone();
                    }
                }
                limits.get_or_insert_with(BTreeMap::new).insert(key, val);
            }
        }
    }

    res.requests = requests;
    res.limits = limits;
}

/// `service.ExternallyAccessible`.
#[must_use]
pub fn service_externally_accessible(svc: &Service) -> bool {
    matches!(svc.spec.type_.as_str(), "LoadBalancer" | "NodePort")
        || (svc.spec.type_ == "ClusterIP" && !svc.spec.external_ips.is_empty())
}

/// `SetDefaults_Service`.
///
/// `ipFamilyPolicy` is deliberately **not** defaulted here: upstream has no
/// static default (the registry's IP allocator infers it on create /
/// update), see [`apply_service_ip_family_policy_default`].
pub fn apply_defaults_service(svc: &mut Service) {
    let spec = &mut svc.spec;
    set_if_empty(&mut spec.session_affinity, "None");
    if spec.session_affinity == "None" {
        spec.session_affinity_config = None;
    }
    if spec.session_affinity == "ClientIP" {
        let has_timeout = spec
            .session_affinity_config
            .as_ref()
            .and_then(|c| c.client_ip.as_ref())
            .is_some_and(|c| c.timeout_seconds.is_some());
        if !has_timeout {
            spec.session_affinity_config = Some(Box::new(SessionAffinityConfig {
                client_ip: Some(Box::new(ClientIPConfig {
                    timeout_seconds: Some(DEFAULT_CLIENT_IP_SERVICE_AFFINITY_SECONDS),
                })),
            }));
        }
    }
    set_if_empty(&mut spec.type_, "ClusterIP");
    for p in &mut spec.ports {
        set_if_empty(&mut p.protocol, "TCP");
        // `servicePort.targetPortFromPort`: 0 or "" → `port`.
        if p.target_port == 0.into() || p.target_port == "".into() {
            p.target_port = p.port.into();
        }
    }
    if service_externally_accessible(svc) && svc.spec.external_traffic_policy.is_empty() {
        "Cluster".clone_into(&mut svc.spec.external_traffic_policy);
    }
    let spec = &mut svc.spec;
    let ty = spec.type_.as_str();
    if spec.internal_traffic_policy.is_none()
        && matches!(ty, "NodePort" | "LoadBalancer" | "ClusterIP")
    {
        spec.internal_traffic_policy = Some("Cluster".to_owned());
    }
    if ty == "LoadBalancer" {
        spec.allocate_load_balancer_node_ports.get_or_insert(true);
        for ing in &mut svc.status.load_balancer.ingress {
            if !ing.ip.is_empty() && ing.ip_mode.is_none() {
                ing.ip_mode = Some("VIP".to_owned());
            }
        }
    }
}

/// The `ipFamilyPolicy` inference of the service registry's allocator
/// (`Allocators.initIPFamilyFields`, run on create and update *before*
/// IP allocation): an unset policy on a non-`ExternalName` service
/// becomes the old object's policy on update, `RequireDualStack` for a
/// headless (`clusterIP: None`) selectorless service, else `SingleStack`.
///
/// Callers that persist services run this after [`apply_defaults_service`]
/// and before validation; plain defaulting leaves the field unset.
pub fn apply_service_ip_family_policy_default(svc: &mut Service, old: Option<&Service>) {
    let spec = &mut svc.spec;
    if spec.type_ == "ExternalName" || spec.ip_family_policy.is_some() {
        return;
    }
    let inherited = old.and_then(|o| o.spec.ip_family_policy.clone());
    let headless_selectorless =
        spec.cluster_ip == "None" && spec.selector.as_ref().is_none_or(BTreeMap::is_empty);
    spec.ip_family_policy = Some(match inherited {
        Some(p) => p,
        None if headless_selectorless => "RequireDualStack".to_owned(),
        None => "SingleStack".to_owned(),
    });
}

/// `SetDefaults_Namespace` (`namespace.metadataNameLabel`) and
/// `SetDefaults_NamespaceStatus`.
pub fn apply_defaults_namespace(ns: &mut Namespace) {
    if !ns.metadata.name.is_empty() {
        ns.metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert(LABEL_METADATA_NAME.to_owned(), ns.metadata.name.clone());
    }
    set_if_empty(&mut ns.status.phase, "Active");
}

/// The namespace registry strategy's `PrepareForCreate`: phase `Active` and
/// the `kubernetes` finalizer (create only; finalization removes it later,
/// so this is deliberately not part of [`apply_defaults_namespace`]).
pub fn prepare_namespace_for_create(ns: &mut Namespace) {
    "Active".clone_into(&mut ns.status.phase);
    if !ns.spec.finalizers.iter().any(|f| f == FINALIZER_KUBERNETES) {
        ns.spec.finalizers.push(FINALIZER_KUBERNETES.to_owned());
    }
}

/// `SetDefaults_ConfigMap` (`ConfigMap.data = {}`).
pub fn apply_defaults_config_map(cm: &mut ConfigMap) {
    cm.data.get_or_insert_with(BTreeMap::new);
}

/// `SetDefaults_Secret` (`type = "Opaque"`).
pub fn apply_defaults_secret(s: &mut Secret) {
    set_if_empty(&mut s.type_, "Opaque");
}

/// `SetDefaults_NodeStatus` (`nodeStatus.allocatableFromCapacity`) and the
/// capacity / allocatable resource lists.
pub fn apply_defaults_node(n: &mut Node) {
    let st = &mut n.status;
    if st.allocatable.as_ref().is_none_or(BTreeMap::is_empty)
        && st.capacity.as_ref().is_some_and(|c| !c.is_empty())
    {
        st.allocatable.clone_from(&st.capacity);
    }
    apply_defaults_resource_list(st.capacity.as_mut());
    apply_defaults_resource_list(st.allocatable.as_mut());
}

/// `SetDefaults_Endpoints` (`EndpointPort.protocol = "TCP"`).
pub fn apply_defaults_endpoints(ep: &mut Endpoints) {
    for p in ep.subsets.iter_mut().flat_map(|s| s.ports.iter_mut()) {
        set_if_empty(&mut p.protocol, "TCP");
    }
}

/// `SetDefaults_LimitRangeItem` plus the generated `SetDefaults_ResourceList`
/// milli round-up on every resource map of the item.
///
/// For `type: Container`, mirrors upstream `pkg/apis/core/v1/defaults.go:402-432`:
/// 1. missing `default[k]` inherits `max[k]`;
/// 2. missing `defaultRequest[k]` inherits `default[k]`;
/// 3. missing `defaultRequest[k]` inherits `min[k]`.
pub fn apply_defaults_limit_range_item(item: &mut LimitRangeItem) {
    if item.type_ == "Container" {
        if let Some(max) = item.max.as_ref() {
            if !max.is_empty() {
                let default = item.default.get_or_insert_with(BTreeMap::new);
                for (k, v) in max {
                    default.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        if let Some(default) = item.default.as_ref() {
            if !default.is_empty() {
                let default_req = item.default_request.get_or_insert_with(BTreeMap::new);
                for (k, v) in default {
                    default_req.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        if let Some(min) = item.min.as_ref() {
            if !min.is_empty() {
                let default_req = item.default_request.get_or_insert_with(BTreeMap::new);
                for (k, v) in min {
                    default_req.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
    }
    apply_defaults_resource_list(item.max.as_mut());
    apply_defaults_resource_list(item.min.as_mut());
    apply_defaults_resource_list(item.default.as_mut());
    apply_defaults_resource_list(item.default_request.as_mut());
    apply_defaults_resource_list(item.max_limit_request_ratio.as_mut());
}

/// `SetObjectDefaults_LimitRange`: runs [`apply_defaults_limit_range_item`] on
/// every item in `spec.limits`.
pub fn apply_defaults_limit_range(lr: &mut LimitRange) {
    for item in lr.spec.limits.iter_mut().flatten() {
        apply_defaults_limit_range_item(item);
    }
}

/// `SetObjectDefaults_PersistentVolume` (`pkg/apis/core/v1/defaults.go:324-335`,
/// `pkg/apis/core/v1/zz_generated.defaults.go:133-181`): `status.phase = "Pending"`,
/// `spec.persistentVolumeReclaimPolicy = "Retain"`, `spec.volumeMode = "Filesystem"`,
/// milli round-up of `spec.capacity`, and per-source defaults on `hostPath`,
/// `rbd`, `iscsi`, `azureDisk` and `scaleIO`.
pub fn apply_defaults_persistent_volume(pv: &mut PersistentVolume) {
    set_if_empty(&mut pv.status.phase, "Pending");
    set_if_empty(&mut pv.spec.persistent_volume_reclaim_policy, "Retain");
    if pv.spec.volume_mode.is_none() {
        pv.spec.volume_mode = Some("Filesystem".to_owned());
    }
    apply_defaults_resource_list(pv.spec.capacity.as_mut());
    let src = &mut pv.spec.persistent_volume_source;
    if let Some(h) = src.host_path.as_deref_mut() {
        h.type_.get_or_insert_with(String::new);
    }
    if let Some(r) = src.rbd.as_deref_mut() {
        set_if_empty(&mut r.pool, "rbd");
        set_if_empty(&mut r.user, "admin");
        set_if_empty(&mut r.keyring, "/etc/ceph/keyring");
    }
    if let Some(i) = src.iscsi.as_deref_mut() {
        set_if_empty(&mut i.iscsi_interface, "default");
    }
    if let Some(a) = src.azure_disk.as_deref_mut() {
        a.caching_mode.get_or_insert_with(|| "ReadWrite".to_owned());
        a.fs_type.get_or_insert_with(|| "ext4".to_owned());
        a.read_only.get_or_insert(false);
        a.kind.get_or_insert_with(|| "Shared".to_owned());
    }
    if let Some(x) = src.scale_io.as_deref_mut() {
        set_if_empty(&mut x.storage_mode, "ThinProvisioned");
        set_if_empty(&mut x.fs_type, "xfs");
    }
}

/// `SetDefaults_ReplicationController`: defaults `spec.replicas = 1`, copies
/// `spec.template.metadata.labels` into `spec.selector` and `metadata.labels`
/// when empty, and runs [`apply_defaults_pod_template_spec`] on the template.
pub fn apply_defaults_replication_controller(rc: &mut ReplicationController) {
    if rc.spec.replicas.is_none() {
        rc.spec.replicas = Some(1);
    }
    if let Some(tmpl) = rc.spec.template.as_deref_mut() {
        apply_defaults_pod_template_spec(tmpl);
        if let Some(labels) = tmpl.metadata.labels.clone() {
            if !labels.is_empty() {
                if rc.spec.selector.as_ref().is_none_or(BTreeMap::is_empty) {
                    rc.spec.selector = Some(labels.clone());
                }
                if rc.metadata.labels.as_ref().is_none_or(BTreeMap::is_empty) {
                    rc.metadata.labels = Some(labels);
                }
            }
        }
    }
}

/// `SetObjectDefaults_PersistentVolumeClaim`: `status.phase = "Pending"`,
/// `spec.volumeMode = "Filesystem"`, and the milli round-up of the spec's
/// resource lists and the status capacity / allocated resources. Also the
/// per-template walk of `apps/v1` `StatefulSet.spec.volumeClaimTemplates`.
pub fn apply_defaults_persistent_volume_claim(pvc: &mut PersistentVolumeClaim) {
    set_if_empty(&mut pvc.status.phase, "Pending");
    if pvc.spec.volume_mode.is_none() {
        pvc.spec.volume_mode = Some("Filesystem".to_owned());
    }
    apply_defaults_resource_list(pvc.spec.resources.limits.as_mut());
    apply_defaults_resource_list(pvc.spec.resources.requests.as_mut());
    apply_defaults_resource_list(pvc.status.capacity.as_mut());
    apply_defaults_resource_list(pvc.status.allocated_resources.as_mut());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_pull_policy_matches_parse_image_name() {
        for (img, want) in [
            ("nginx", "Always"),
            ("nginx:latest", "Always"),
            ("docker.io/library/nginx:latest", "Always"),
            ("nginx:1.27", "IfNotPresent"),
            ("localhost:5000/app", "Always"),
            ("localhost:5000/app:v1", "IfNotPresent"),
            (
                "nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "IfNotPresent",
            ),
            (
                "nginx:latest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "Always",
            ),
            ("NGINX", "IfNotPresent"),
            // A 32-hex `sha256:` digest is malformed: the whole reference is
            // unparseable, so the tag is empty (not `latest`).
            (
                "nginx:latest@sha256:0123456789abcdef0123456789abcdef",
                "IfNotPresent",
            ),
            (
                "nginx@sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
                "IfNotPresent",
            ),
            (
                "nginx:latest@md5:0123456789abcdef0123456789abcdef",
                "IfNotPresent",
            ),
            ("", "IfNotPresent"),
            ("a//b", "IfNotPresent"),
        ] {
            assert_eq!(image_pull_policy_for(img), want, "{img}");
        }
    }

    #[test]
    fn round_up_milli() {
        let mut m: BTreeMap<String, Quantity> = [
            ("cpu".to_owned(), Quantity::parse("100m").expect("q")),
            ("x".to_owned(), Quantity::parse("1500u").expect("q")),
            ("y".to_owned(), Quantity::parse("1n").expect("q")),
        ]
        .into_iter()
        .collect();
        apply_defaults_resource_list(Some(&mut m));
        assert_eq!(m.get("cpu").map(Quantity::as_str), Some("100m"));
        assert_eq!(m.get("x").map(Quantity::as_str), Some("2m"));
        assert_eq!(m.get("y").map(Quantity::as_str), Some("1m"));
    }
}
