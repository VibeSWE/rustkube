//! `apps/v1` registry-strategy bookkeeping that upstream keeps in internal
//! fields and only surfaces through the `apps/v1` conversion: the DaemonSet
//! `spec.templateGeneration`, rendered as the
//! `deprecated.daemonset.template.generation` annotation.
//!
//! RustKube stores `apps/v1` objects directly, so the annotation **is** the
//! stored `TemplateGeneration`:
//!
//! * `Convert_v1_DaemonSet_To_apps_DaemonSet`
//!   (`pkg/apis/apps/v1/conversion.go:102-116`) parses it with
//!   `strconv.ParseInt(value, 10, 64)` (a parse failure rejects the request
//!   body) and `Convert_apps_DaemonSet_To_v1_DaemonSet` (`:83-92`) always
//!   writes it back;
//! * `daemonSetStrategy.PrepareForCreate`
//!   (`pkg/registry/apps/daemonset/strategy.go:69-79`) raises it to at least
//!   `1`;
//! * `daemonSetStrategy.PrepareForUpdate` (`:82-110`) ignores the request's
//!   value: it keeps the stored one, `+ 1` when `spec.template` changed;
//! * `daemonSetStatusStrategy.PrepareForUpdate` (`:183-187`) resets the whole
//!   internal spec, so a `/status` write keeps the stored value too.

use std::borrow::Cow;
use std::num::IntErrorKind;

use rk_api_core::core_v1::{Lifecycle, PodSpec, PodTemplateSpec, Probe};
use rk_api_meta::ObjectMeta;

use crate::apps_v1::DaemonSet;

/// `appsv1.DeprecatedTemplateGeneration`.
pub const DEPRECATED_TEMPLATE_GENERATION: &str = "deprecated.daemonset.template.generation";

/// Legacy alpha/beta init-container annotations dropped unconditionally by
/// `pod.DropInitContainerAnnotations` (`pkg/api/pod/util.go:2438-2452`).
const INIT_CONTAINER_ANNOTATIONS: [&str; 4] = [
    "pod.beta.kubernetes.io/init-containers",
    "pod.alpha.kubernetes.io/init-containers",
    "pod.beta.kubernetes.io/init-container-statuses",
    "pod.alpha.kubernetes.io/init-container-statuses",
];

/// Returns `meta` without [`DEPRECATED_TEMPLATE_GENERATION`] for annotation
/// validation, mirroring upstream `Convert_v1_DaemonSet_To_apps_DaemonSet`
/// (`pkg/apis/apps/v1/conversion.go:110-112`) deleting the annotation before
/// internal `ValidateAnnotationsSize` (`apimachinery/pkg/api/validation/objectmeta.go:61`).
#[must_use]
pub fn meta_without_template_generation(meta: &ObjectMeta) -> Cow<'_, ObjectMeta> {
    if !meta
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(DEPRECATED_TEMPLATE_GENERATION))
    {
        return Cow::Borrowed(meta);
    }
    let mut cloned = meta.clone();
    if let Some(a) = cloned.annotations.as_mut() {
        a.remove(DEPRECATED_TEMPLATE_GENERATION);
    }
    Cow::Owned(cloned)
}

/// The `TemplateGeneration` an incoming `apps/v1` DaemonSet converts to: `0`
/// without the annotation, else its `strconv.ParseInt(v, 10, 64)` value.
///
/// # Errors
///
/// The `strconv.ParseInt` error text (`strconv.ParseInt: parsing "abc":
/// invalid syntax` / `value out of range`) for a malformed annotation, quoted
/// with Go's `strconv.Quote` (`strconv/atoi.go:33`, no HTML escaping).
pub fn template_generation(ds: &DaemonSet) -> Result<i64, String> {
    let Some(v) = ds
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(DEPRECATED_TEMPLATE_GENERATION))
    else {
        return Ok(0);
    };
    // Go accepts an optional sign and decimal digits only (no `_` in base 10).
    let digits = v.strip_prefix(['+', '-']).unwrap_or(v);
    let parsed = if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        Err("invalid syntax")
    } else {
        v.parse::<i64>().map_err(|e| match e.kind() {
            IntErrorKind::PosOverflow | IntErrorKind::NegOverflow => "value out of range",
            _ => "invalid syntax",
        })
    };
    parsed.map_err(|why| {
        format!(
            "strconv.ParseInt: parsing {}: {why}",
            rk_api_meta::strconv_quote(v)
        )
    })
}

/// Stored `TemplateGeneration` of an object already accepted by the server
/// (a malformed value, never written by this server, reads as `0`).
fn stored_template_generation(ds: &DaemonSet) -> i64 {
    template_generation(ds).unwrap_or(0)
}

fn set_template_generation(ds: &mut DaemonSet, generation: i64) {
    ds.metadata
        .annotations
        .get_or_insert_with(Default::default)
        .insert(
            DEPRECATED_TEMPLATE_GENERATION.to_owned(),
            generation.to_string(),
        );
}

fn empty_dir_volume_mode_in_use(spec: Option<&PodSpec>) -> bool {
    spec.is_some_and(|s| {
        s.volumes.iter().any(|v| {
            v.volume_source
                .empty_dir
                .as_deref()
                .is_some_and(|e| e.mode.is_some())
        })
    })
}

fn bind_mount_options_in_use(spec: Option<&PodSpec>) -> bool {
    let Some(s) = spec else { return false };
    let container_has = |vms: &[rk_api_core::core_v1::VolumeMount]| {
        vms.iter().any(|vm| !vm.bind_mount_options.is_empty())
    };
    s.containers
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .any(|c| container_has(&c.volume_mounts))
        || s.init_containers
            .iter()
            .any(|c| container_has(&c.volume_mounts))
        || s.ephemeral_containers
            .iter()
            .any(|c| container_has(&c.ephemeral_container_common.volume_mounts))
}

fn atomic_write_volume_user_fields_in_use(spec: Option<&PodSpec>) -> bool {
    let Some(s) = spec else { return false };
    for v in &s.volumes {
        let vs = &v.volume_source;
        if let Some(sec) = vs.secret.as_deref() {
            if sec.default_user.is_some() || sec.items.iter().any(|i| i.user.is_some()) {
                return true;
            }
        } else if let Some(cm) = vs.config_map.as_deref() {
            if cm.default_user.is_some() || cm.items.iter().any(|i| i.user.is_some()) {
                return true;
            }
        } else if let Some(da) = vs.downward_api.as_deref() {
            if da.default_user.is_some() || da.items.iter().any(|i| i.user.is_some()) {
                return true;
            }
        } else if let Some(pr) = vs.projected.as_deref() {
            if pr.default_user.is_some() {
                return true;
            }
            for src in pr.sources.as_deref().unwrap_or(&[]) {
                if src
                    .secret
                    .as_deref()
                    .is_some_and(|x| x.items.iter().any(|i| i.user.is_some()))
                    || src
                        .downward_api
                        .as_deref()
                        .is_some_and(|x| x.items.iter().any(|i| i.user.is_some()))
                    || src
                        .config_map
                        .as_deref()
                        .is_some_and(|x| x.items.iter().any(|i| i.user.is_some()))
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

fn probe_has_grpc_mode(p: Option<&Probe>) -> bool {
    p.and_then(|p| p.probe_handler.grpc.as_deref())
        .is_some_and(|g| g.mode.is_some())
}

fn grpc_probe_mode_in_use(spec: Option<&PodSpec>) -> bool {
    let Some(s) = spec else { return false };
    let has = |l: Option<&Probe>, r: Option<&Probe>, st: Option<&Probe>| {
        probe_has_grpc_mode(l) || probe_has_grpc_mode(r) || probe_has_grpc_mode(st)
    };
    s.containers.as_deref().unwrap_or(&[]).iter().any(|c| {
        has(
            c.liveness_probe.as_deref(),
            c.readiness_probe.as_deref(),
            c.startup_probe.as_deref(),
        )
    }) || s.init_containers.iter().any(|c| {
        has(
            c.liveness_probe.as_deref(),
            c.readiness_probe.as_deref(),
            c.startup_probe.as_deref(),
        )
    }) || s.ephemeral_containers.iter().any(|c| {
        let e = &c.ephemeral_container_common;
        has(
            e.liveness_probe.as_deref(),
            e.readiness_probe.as_deref(),
            e.startup_probe.as_deref(),
        )
    })
}

fn container_stop_signals_in_use(spec: Option<&PodSpec>) -> bool {
    let Some(s) = spec else { return false };
    let has = |lc: Option<&Lifecycle>| lc.is_some_and(|l| l.stop_signal.is_some());
    s.containers
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .any(|c| has(c.lifecycle.as_deref()))
        || s.init_containers
            .iter()
            .any(|c| has(c.lifecycle.as_deref()))
        || s.ephemeral_containers
            .iter()
            .any(|c| has(c.ephemeral_container_common.lifecycle.as_deref()))
}

fn probe_has_http_protocol(p: Option<&Probe>) -> bool {
    p.and_then(|p| p.probe_handler.http_get.as_deref())
        .is_some_and(|h| h.protocol.is_some())
}

fn lifecycle_has_http_protocol(lc: Option<&Lifecycle>) -> bool {
    let Some(lc) = lc else { return false };
    lc.post_start
        .as_deref()
        .and_then(|h| h.http_get.as_deref())
        .is_some_and(|h| h.protocol.is_some())
        || lc
            .pre_stop
            .as_deref()
            .and_then(|h| h.http_get.as_deref())
            .is_some_and(|h| h.protocol.is_some())
}

fn http_probe_protocol_in_use(spec: Option<&PodSpec>) -> bool {
    let Some(s) = spec else { return false };
    let has = |l: Option<&Probe>, r: Option<&Probe>, st: Option<&Probe>, lc: Option<&Lifecycle>| {
        probe_has_http_protocol(l)
            || probe_has_http_protocol(r)
            || probe_has_http_protocol(st)
            || lifecycle_has_http_protocol(lc)
    };
    s.containers.as_deref().unwrap_or(&[]).iter().any(|c| {
        has(
            c.liveness_probe.as_deref(),
            c.readiness_probe.as_deref(),
            c.startup_probe.as_deref(),
            c.lifecycle.as_deref(),
        )
    }) || s.init_containers.iter().any(|c| {
        has(
            c.liveness_probe.as_deref(),
            c.readiness_probe.as_deref(),
            c.startup_probe.as_deref(),
            c.lifecycle.as_deref(),
        )
    }) || s.ephemeral_containers.iter().any(|c| {
        let e = &c.ephemeral_container_common;
        has(
            e.liveness_probe.as_deref(),
            e.readiness_probe.as_deref(),
            e.startup_probe.as_deref(),
            e.lifecycle.as_deref(),
        )
    })
}

fn drop_probe_grpc_mode(p: Option<&mut Probe>) {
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
    if let Some(lc) = lc {
        if let Some(h) = lc
            .post_start
            .as_deref_mut()
            .and_then(|h| h.http_get.as_deref_mut())
        {
            h.protocol = None;
        }
        if let Some(h) = lc
            .pre_stop
            .as_deref_mut()
            .and_then(|h| h.http_get.as_deref_mut())
        {
            h.protocol = None;
        }
    }
}

fn drop_lifecycle_stop_signal(lc: &mut Option<Box<Lifecycle>>) {
    if let Some(l) = lc.as_deref_mut() {
        if l.stop_signal.is_some() {
            l.stop_signal = None;
            if *l == Lifecycle::default() {
                *lc = None;
            }
        }
    }
}

fn drop_atomic_write_volume_user_fields(spec: &mut PodSpec) {
    for v in &mut spec.volumes {
        let vs = &mut v.volume_source;
        if let Some(sec) = vs.secret.as_deref_mut() {
            sec.default_user = None;
            for item in &mut sec.items {
                item.user = None;
            }
        } else if let Some(cm) = vs.config_map.as_deref_mut() {
            cm.default_user = None;
            for item in &mut cm.items {
                item.user = None;
            }
        } else if let Some(da) = vs.downward_api.as_deref_mut() {
            da.default_user = None;
            for item in &mut da.items {
                item.user = None;
            }
        } else if let Some(pr) = vs.projected.as_deref_mut() {
            drop_projected_user_fields(pr);
        }
    }
}

fn drop_projected_user_fields(pr: &mut rk_api_core::core_v1::ProjectedVolumeSource) {
    pr.default_user = None;
    for src in pr.sources.as_deref_mut().unwrap_or(&mut []) {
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

fn drop_grpc_probe_modes(spec: &mut PodSpec) {
    for c in spec.containers.as_deref_mut().unwrap_or(&mut []) {
        drop_probe_grpc_mode(c.liveness_probe.as_deref_mut());
        drop_probe_grpc_mode(c.readiness_probe.as_deref_mut());
        drop_probe_grpc_mode(c.startup_probe.as_deref_mut());
    }
    for c in &mut spec.init_containers {
        drop_probe_grpc_mode(c.liveness_probe.as_deref_mut());
        drop_probe_grpc_mode(c.readiness_probe.as_deref_mut());
        drop_probe_grpc_mode(c.startup_probe.as_deref_mut());
    }
    for c in &mut spec.ephemeral_containers {
        let e = &mut c.ephemeral_container_common;
        drop_probe_grpc_mode(e.liveness_probe.as_deref_mut());
        drop_probe_grpc_mode(e.readiness_probe.as_deref_mut());
        drop_probe_grpc_mode(e.startup_probe.as_deref_mut());
    }
}

fn drop_bind_mount_options(spec: &mut PodSpec) {
    for c in spec.containers.as_deref_mut().unwrap_or(&mut []) {
        for vm in &mut c.volume_mounts {
            vm.bind_mount_options.clear();
        }
    }
    for c in &mut spec.init_containers {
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

fn drop_container_stop_signals(spec: &mut PodSpec) {
    for c in spec.containers.as_deref_mut().unwrap_or(&mut []) {
        drop_lifecycle_stop_signal(&mut c.lifecycle);
    }
    for c in &mut spec.init_containers {
        drop_lifecycle_stop_signal(&mut c.lifecycle);
    }
    for c in &mut spec.ephemeral_containers {
        drop_lifecycle_stop_signal(&mut c.ephemeral_container_common.lifecycle);
    }
}

fn drop_http_probe_protocols(spec: &mut PodSpec) {
    for c in spec.containers.as_deref_mut().unwrap_or(&mut []) {
        drop_probe_http_protocol(c.liveness_probe.as_deref_mut());
        drop_probe_http_protocol(c.readiness_probe.as_deref_mut());
        drop_probe_http_protocol(c.startup_probe.as_deref_mut());
        drop_lifecycle_http_protocol(c.lifecycle.as_deref_mut());
    }
    for c in &mut spec.init_containers {
        drop_probe_http_protocol(c.liveness_probe.as_deref_mut());
        drop_probe_http_protocol(c.readiness_probe.as_deref_mut());
        drop_probe_http_protocol(c.startup_probe.as_deref_mut());
        drop_lifecycle_http_protocol(c.lifecycle.as_deref_mut());
    }
    for c in &mut spec.ephemeral_containers {
        let e = &mut c.ephemeral_container_common;
        drop_probe_http_protocol(e.liveness_probe.as_deref_mut());
        drop_probe_http_protocol(e.readiness_probe.as_deref_mut());
        drop_probe_http_protocol(e.startup_probe.as_deref_mut());
        drop_lifecycle_http_protocol(e.lifecycle.as_deref_mut());
    }
}

/// `pod.DropDisabledTemplateFields` (`pkg/api/pod/util.go:685-839`) for the
/// Kubernetes v1.37.3 default feature-gate set: strips fields whose alpha
/// feature gates are off by default unless already in use on `old`
/// (`EmptyDirVolumeMode`, `VolumeBindMountOptions`,
/// `AtomicWriteVolumeUserFields`, `GenericWorkload`, `GRPCContainerProbeTLS`,
/// `EvictionRequestAPI`, `ContainerStopSignals`, `H2CContainerProbe`), plus
/// the legacy alpha/beta init-container annotations (`DropInitContainerAnnotations`).
pub fn drop_disabled_template_fields(
    template: &mut PodTemplateSpec,
    old: Option<&PodTemplateSpec>,
) {
    let spec = &mut template.spec;
    let old_spec = old.map(|o| &o.spec);

    if !atomic_write_volume_user_fields_in_use(old_spec) {
        drop_atomic_write_volume_user_fields(spec);
    }
    if old_spec.is_none_or(|s| s.scheduling_group.is_none()) {
        spec.scheduling_group = None;
    }
    if !grpc_probe_mode_in_use(old_spec) {
        drop_grpc_probe_modes(spec);
    }
    if old_spec.is_none_or(|s| s.eviction_responders.is_empty()) {
        spec.eviction_responders.clear();
    }
    if !empty_dir_volume_mode_in_use(old_spec) {
        for v in &mut spec.volumes {
            if let Some(ed) = v.volume_source.empty_dir.as_deref_mut() {
                ed.mode = None;
            }
        }
    }
    if !bind_mount_options_in_use(old_spec) {
        drop_bind_mount_options(spec);
    }
    if !container_stop_signals_in_use(old_spec) {
        drop_container_stop_signals(spec);
    }
    if !http_probe_protocol_in_use(old_spec) {
        drop_http_probe_protocols(spec);
    }
    if let Some(anns) = template.metadata.annotations.as_mut() {
        for k in INIT_CONTAINER_ANNOTATIONS {
            anns.remove(k);
        }
    }
}

/// `daemonSetStrategy.PrepareForCreate`
/// (`pkg/registry/apps/daemonset/strategy.go:70-80`):
/// `TemplateGeneration = max(v, 1)` and `pod.DropDisabledTemplateFields`.
pub fn prepare_daemon_set_create(ds: &mut DaemonSet) {
    let generation = stored_template_generation(ds).max(1);
    set_template_generation(ds, generation);
    drop_disabled_template_fields(&mut ds.spec.template, None);
}

/// `daemonSetStrategy.PrepareForUpdate`
/// (`pkg/registry/apps/daemonset/strategy.go:83-114`): strips disabled
/// template fields first (`pod.DropDisabledTemplateFields`, `:87`), starts from
/// the stored `TemplateGeneration` (`0` for a legacy object stored without the
/// annotation, per `Convert_v1_DaemonSet_To_apps_DaemonSet` in
/// `pkg/apis/apps/v1/conversion.go:106-114`), and increments with signed Go
/// two's-complement wrapping (`old + 1`, `:107`) iff
/// `!apiequality.Semantic.DeepEqual(old.Spec.Template, new.Spec.Template)`.
pub fn prepare_daemon_set_update(new: &mut DaemonSet, old: &DaemonSet) {
    drop_disabled_template_fields(&mut new.spec.template, Some(&old.spec.template));
    let mut generation = stored_template_generation(old);
    if !rk_api_meta::semantic_eq(&old.spec.template, &new.spec.template) {
        generation = generation.wrapping_add(1);
    }
    set_template_generation(new, generation);
}

/// `apiequality.Semantic.DeepEqual(old.Spec, new.Spec)` for DaemonSet
/// `metadata.generation` bumps (`pkg/registry/apps/daemonset/strategy.go:106-113`).
#[must_use]
pub fn daemon_set_spec_semantic_eq(a: &DaemonSet, b: &DaemonSet) -> bool {
    rk_api_meta::semantic_eq(&a.spec, &b.spec)
}

/// Normalizes a DaemonSet decoded from storage to match upstream's
/// `Convert_v1_DaemonSet_To_apps_DaemonSet` ->
/// `Convert_apps_DaemonSet_To_v1_DaemonSet` round-trip
/// (`pkg/apis/apps/v1/conversion.go:83-91, 102-116`): a legacy object stored
/// without `deprecated.daemonset.template.generation` has internal
/// `TemplateGeneration = 0` and always surfaces `"0"` on the wire.
pub fn normalize_stored_daemon_set(ds: &mut DaemonSet) {
    let generation = stored_template_generation(ds);
    let canonical = generation.to_string();
    let matches = ds
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(DEPRECATED_TEMPLATE_GENERATION))
        .is_some_and(|v| v == &canonical);
    if !matches {
        set_template_generation(ds, generation);
    }
}

/// `daemonSetStatusStrategy.PrepareForUpdate`
/// (`pkg/registry/apps/daemonset/strategy.go:183-187`): a `/status` write keeps
/// the stored `TemplateGeneration` (`0` for a legacy object without it).
pub fn prepare_daemon_set_status_update(new: &mut DaemonSet, old: &DaemonSet) {
    set_template_generation(new, stored_template_generation(old));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ds(ann: Option<&str>) -> DaemonSet {
        let mut d = DaemonSet::default();
        if let Some(v) = ann {
            d.metadata.annotations =
                Some([(DEPRECATED_TEMPLATE_GENERATION.to_owned(), v.to_owned())].into());
        }
        d
    }

    fn tg(d: &DaemonSet) -> Option<&str> {
        d.metadata
            .annotations
            .as_ref()?
            .get(DEPRECATED_TEMPLATE_GENERATION)
            .map(String::as_str)
    }

    #[test]
    fn parse_matches_strconv_parse_int() {
        assert_eq!(template_generation(&ds(None)), Ok(0));
        assert_eq!(template_generation(&ds(Some("007"))), Ok(7));
        assert_eq!(template_generation(&ds(Some("+3"))), Ok(3));
        assert_eq!(template_generation(&ds(Some("-3"))), Ok(-3));
        assert_eq!(
            template_generation(&ds(Some("abc"))),
            Err(r#"strconv.ParseInt: parsing "abc": invalid syntax"#.to_owned())
        );
        assert_eq!(
            template_generation(&ds(Some(""))),
            Err(r#"strconv.ParseInt: parsing "": invalid syntax"#.to_owned())
        );
        assert_eq!(
            template_generation(&ds(Some("1_0"))),
            Err(r#"strconv.ParseInt: parsing "1_0": invalid syntax"#.to_owned())
        );
        assert_eq!(
            template_generation(&ds(Some("99999999999999999999"))),
            Err(
                r#"strconv.ParseInt: parsing "99999999999999999999": value out of range"#
                    .to_owned()
            )
        );
        assert_eq!(
            template_generation(&ds(Some("<>&"))),
            Err(r#"strconv.ParseInt: parsing "<>&": invalid syntax"#.to_owned())
        );
    }

    #[test]
    fn create_sets_at_least_one() {
        for (input, want) in [
            (None, "1"),
            (Some("0"), "1"),
            (Some("-3"), "1"),
            (Some("5"), "5"),
            (Some("007"), "7"),
        ] {
            let mut d = ds(input);
            prepare_daemon_set_create(&mut d);
            assert_eq!(tg(&d), Some(want), "{input:?}");
        }
    }

    #[test]
    fn update_keeps_stored_value_and_bumps_on_template_change() {
        let old = ds(Some("5"));
        let mut same = ds(Some("99"));
        prepare_daemon_set_update(&mut same, &old);
        assert_eq!(tg(&same), Some("5"));
        let mut changed = ds(Some("1"));
        changed.spec.template.spec.hostname = "x".to_owned();
        prepare_daemon_set_update(&mut changed, &old);
        assert_eq!(tg(&changed), Some("6"));
        let mut status = ds(Some("77"));
        prepare_daemon_set_status_update(&mut status, &old);
        assert_eq!(tg(&status), Some("5"));
    }

    #[test]
    fn update_uses_semantic_equality_for_template_changes() {
        use std::collections::BTreeMap;

        use rk_api_core::core_v1::{Container, PodSecurityContext, ResourceRequirements};
        use rk_api_meta::Quantity;

        let mut old = ds(Some("5"));
        old.spec.template.spec.containers = Some(vec![Container {
            name: "c".to_owned(),
            image: "nginx".to_owned(),
            resources: ResourceRequirements {
                requests: Some([("cpu".to_owned(), Quantity::parse("1000m").unwrap())].into()),
                limits: Some([("memory".to_owned(), Quantity::parse("1Gi").unwrap())].into()),
                ..ResourceRequirements::default()
            },
            ..Container::default()
        }]);

        // Semantically identical: "1000m" == "1", "1Gi" == "1024Mi",
        // nil annotations/nodeSelector == empty maps.
        let mut equiv = old.clone();
        equiv.spec.template.metadata.annotations = Some(BTreeMap::new());
        equiv.spec.template.spec.node_selector = Some(BTreeMap::new());
        let c = equiv
            .spec
            .template
            .spec
            .containers
            .as_mut()
            .unwrap()
            .first_mut()
            .unwrap();
        c.resources.requests = Some([("cpu".to_owned(), Quantity::parse("1").unwrap())].into());
        c.resources.limits =
            Some([("memory".to_owned(), Quantity::parse("1024Mi").unwrap())].into());
        assert_ne!(old.spec.template, equiv.spec.template);
        assert!(daemon_set_spec_semantic_eq(&old, &equiv));
        prepare_daemon_set_update(&mut equiv, &old);
        assert_eq!(tg(&equiv), Some("5"));

        // Distinct quantity bumps templateGeneration and spec equality fails.
        let mut diff_qty = old.clone();
        diff_qty
            .spec
            .template
            .spec
            .containers
            .as_mut()
            .unwrap()
            .first_mut()
            .unwrap()
            .resources
            .requests = Some([("cpu".to_owned(), Quantity::parse("500m").unwrap())].into());
        assert!(!daemon_set_spec_semantic_eq(&old, &diff_qty));
        prepare_daemon_set_update(&mut diff_qty, &old);
        assert_eq!(tg(&diff_qty), Some("6"));

        // Nil vs non-nil struct pointer differs (Go DeepEqual pointer semantics).
        let mut ptr_diff = old.clone();
        ptr_diff.spec.template.spec.security_context =
            Some(Box::new(PodSecurityContext::default()));
        assert!(!daemon_set_spec_semantic_eq(&old, &ptr_diff));
        prepare_daemon_set_update(&mut ptr_diff, &old);
        assert_eq!(tg(&ptr_diff), Some("6"));
    }

    #[test]
    fn legacy_daemon_set_without_annotation_starts_at_zero() {
        let mut legacy = ds(None);
        // Stored without annotation: PrepareForUpdate keeps 0 when template is
        // unchanged (unlike PrepareForCreate which floors at 1), bumps 0 -> 1
        // on template change, and /status keeps 0.
        let mut unchanged = ds(Some("99"));
        prepare_daemon_set_update(&mut unchanged, &legacy);
        assert_eq!(tg(&unchanged), Some("0"));

        let mut changed = ds(None);
        changed.spec.template.spec.hostname = "x".to_owned();
        prepare_daemon_set_update(&mut changed, &legacy);
        assert_eq!(tg(&changed), Some("1"));

        let mut status = ds(Some("77"));
        prepare_daemon_set_status_update(&mut status, &legacy);
        assert_eq!(tg(&status), Some("0"));

        normalize_stored_daemon_set(&mut legacy);
        assert_eq!(tg(&legacy), Some("0"));
    }
}
