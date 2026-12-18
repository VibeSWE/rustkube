//! Stage attachability propagation and multi-PV alias helpers for `manager`.

use crate::state::{ActualVolume, DesiredVolume, GlobalMountState};

/// `sync_desired_attachable` over `dsw`/`asw` without cloning `DesiredVolume`.
pub(crate) fn sync_desired_attachable_key(
    dsw: &crate::state::DesiredStateOfWorld,
    asw: &mut crate::state::ActualStateOfWorld,
    key: &crate::types::UniqueVolumeName,
) {
    if let Some(actual) = asw.volume_mut(key) {
        sync_desired_attachable(dsw.volume(key), actual);
    }
}

/// Resolves `(promote, record_pv_name, record_pv_uid)` for `check_stage_record`.
pub(crate) fn stage_record_target(
    v: Option<&ActualVolume>,
    spec_pv: &str,
    spec_uid: &str,
    promote: bool,
    live: bool,
    holds_empty: bool,
) -> Result<(bool, String, String), &'static str> {
    let Some(v) = v else {
        return Ok((
            promote && holds_empty,
            spec_pv.to_owned(),
            spec_uid.to_owned(),
        ));
    };
    let alias = check_publish_stage_compat(v, spec_pv, spec_uid, live, holds_empty)?;
    let (pv, uid) = if alias {
        (v.stage_pv.clone(), v.stage_pv_uid.clone())
    } else {
        (spec_pv.to_owned(), spec_uid.to_owned())
    };
    let promote = promote
        && !alias
        && !v.stage_uid_conflict
        && holds_empty
        && !v.stage_pv.is_empty()
        && v.stage_pv == spec_pv;
    Ok((promote, pv, uid))
}

/// Applies a failed non-verify `Op::Stage` outcome to `v`, rolling back to
/// `NotStaged` (or `StageLayout::Retry`) when the failure occurred before any
/// uncertain driver dispatch (or after a final CSI error whose pending journal
/// was discarded).
pub(crate) fn apply_stage_error(v: &mut ActualVolume, e: &crate::error::Error) {
    if (e.is_pre_dispatch() || e.is_layout_retry()) && !v.stage_dispatched {
        if e.is_layout_retry() {
            v.stage_layout = crate::state::StageLayout::Retry;
        } else if v.stage_layout != crate::state::StageLayout::Retry {
            v.global = GlobalMountState::NotStaged;
            v.stage_layout = crate::state::StageLayout::Sweep;
        }
        if v.reconstructed {
            v.stage_pv.clear();
            v.stage_pv_uid.clear();
            v.stage_pv_uid_durable = false;
        }
    } else {
        v.stage_dispatched = true;
        v.stage_layout = crate::state::StageLayout::Clean;
    }
}

/// Propagates `CSIDriver.spec.attachRequired` from desired CSI mounts to the
/// volume's actual state so `csi_volumes_in_use` stops reporting a volume once
/// every desired consumer agrees it is non-attachable (upstream kubelet
/// `MarkVolumeAttachability(volumeName, false)`).
pub(crate) fn sync_desired_attachable(desired: Option<&DesiredVolume>, actual: &mut ActualVolume) {
    let Some(d) = desired else {
        return;
    };
    let mut saw_csi = false;
    let mut any_attachable = false;
    let mut any_unknown = false;
    for dm in d.pods.values() {
        let Some(c) = dm.spec.as_csi().filter(|c| !c.ephemeral) else {
            continue;
        };
        saw_csi = true;
        match c.attachable {
            Some(true) => any_attachable = true,
            Some(false) => {}
            None => any_unknown = true,
        }
    }
    if saw_csi && !any_unknown {
        actual.attachable = Some(any_attachable);
    }
}

/// Whether `spec_pv` / `spec_uid` may publish through a live, verified stage
/// owned by a distinct alias PV name (`v.stage_pv`) pointing to the same
/// `(driver, volumeHandle)`.
///
/// Only distinct PV names are treated as aliases; a recreated PV sharing the
/// same name with a different UID, any reconstructed stage, any conflicting
/// stage UID, or any active recovery hold stays strictly rejected.
pub(crate) fn is_live_stage_alias(
    v: &ActualVolume,
    spec_pv: &str,
    spec_uid: &str,
    holds_empty: bool,
) -> bool {
    holds_empty
        && !v.reconstructed
        && !v.stage_uid_conflict
        && v.global == GlobalMountState::Staged
        && !spec_pv.is_empty()
        && !v.stage_pv.is_empty()
        && v.stage_pv != spec_pv
        && (v.stage_pv_uid.is_empty() || spec_uid.is_empty() || v.stage_pv_uid != spec_uid)
}

/// Checks in-memory stage compatibility for a `Publish` attempt, returning
/// `Ok(true)` when publishing through a distinct live alias PV (`v.stage_pv`)
/// so the caller verifies the global journal against `v.stage_pv` without
/// promoting the alias PV's UID onto the stage record.
pub(crate) fn check_publish_stage_compat(
    v: &ActualVolume,
    spec_pv: &str,
    spec_uid: &str,
    live: bool,
    holds_empty: bool,
) -> Result<bool, &'static str> {
    if v.stage_uid_conflict && !(live && v.stage_pv.is_empty()) {
        return Err("conflicting stage PV UID evidence");
    }
    if is_live_stage_alias(v, spec_pv, spec_uid, holds_empty) {
        return Ok(true);
    }
    if !spec_pv.is_empty() && !v.stage_pv.is_empty() && v.stage_pv != spec_pv {
        return Err("stage PV name mismatch");
    }
    if !spec_uid.is_empty() && !v.stage_pv_uid.is_empty() && v.stage_pv_uid != spec_uid {
        return Err("stage PV UID mismatch");
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::DesiredMount;
    use crate::types::{CsiVolumeSpec, PodUid, VolumePlugin, VolumeSpec};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn csi_mount(attachable: Option<bool>) -> DesiredMount {
        DesiredMount {
            spec_name: "data".to_owned(),
            dir_name: "pv-1".to_owned(),
            spec: Arc::new(VolumeSpec::Csi(Box::new(CsiVolumeSpec {
                driver: "d.csi".to_owned(),
                volume_handle: "h".to_owned(),
                attachable,
                ..CsiVolumeSpec::default()
            }))),
            payload_digest: None,
            fs_group: None,
            fs_group_change_policy: crate::types::FsGroupChangePolicy::Always,
            pod_name: "p".to_owned(),
            pod_namespace: "default".to_owned(),
            runtime_use: crate::types::RuntimeUse::InUse,
        }
    }

    #[test]
    fn sync_desired_attachable_updates_when_all_consumers_known() {
        let mut actual = ActualVolume::new(VolumePlugin::Csi, None);
        actual.attachable = Some(true);
        let p1 = PodUid::new("p1").unwrap();
        let p2 = PodUid::new("p2").unwrap();
        let mut d = DesiredVolume {
            spec: Arc::clone(&csi_mount(Some(false)).spec),
            pods: BTreeMap::new(),
        };
        d.pods.insert(p1, csi_mount(Some(false)));
        d.pods.insert(p2.clone(), csi_mount(Some(true)));
        sync_desired_attachable(Some(&d), &mut actual);
        assert_eq!(actual.attachable, Some(true));

        d.pods.insert(p2, csi_mount(Some(false)));
        sync_desired_attachable(Some(&d), &mut actual);
        assert_eq!(actual.attachable, Some(false));
    }

    #[test]
    fn sync_desired_attachable_preserves_actual_when_any_consumer_unknown() {
        let mut actual = ActualVolume::new(VolumePlugin::Csi, None);
        actual.attachable = Some(true);
        let p1 = PodUid::new("p1").unwrap();
        let mut d = DesiredVolume {
            spec: Arc::clone(&csi_mount(None).spec),
            pods: BTreeMap::new(),
        };
        d.pods.insert(p1, csi_mount(None));
        sync_desired_attachable(Some(&d), &mut actual);
        assert_eq!(actual.attachable, Some(true));
    }

    #[test]
    fn live_stage_alias_requires_distinct_pv_name_and_live_staged_volume() {
        let mut actual = ActualVolume::new(VolumePlugin::Csi, None);
        actual.global = GlobalMountState::Staged;
        actual.stage_pv = "pv-1".to_owned();
        actual.stage_pv_uid = "uid-1".to_owned();

        assert_eq!(
            check_publish_stage_compat(&actual, "pv-2", "uid-2", false, true),
            Ok(true)
        );
        assert_eq!(
            check_publish_stage_compat(&actual, "pv-1", "uid-1", false, true),
            Ok(false)
        );
        assert!(check_publish_stage_compat(&actual, "pv-1", "uid-2", false, true).is_err());
        assert!(check_publish_stage_compat(&actual, "pv-2", "uid-2", false, false).is_err());

        actual.reconstructed = true;
        assert!(check_publish_stage_compat(&actual, "pv-2", "uid-2", false, true).is_err());
        actual.reconstructed = false;

        actual.stage_uid_conflict = true;
        assert!(check_publish_stage_compat(&actual, "pv-2", "uid-2", false, true).is_err());
        actual.stage_uid_conflict = false;

        actual.global = GlobalMountState::Staging;
        assert!(check_publish_stage_compat(&actual, "pv-2", "uid-2", false, true).is_err());
    }
}
