//! Local VolumeAttributesClass reconciliation. Commit backend, PV, then PVC
//! status in that order. Each step is idempotent after a conflict or restart.
use super::{
    DRIVER_NAME, GetOptions, Kube, NamespaceScope, NodeOwnership, PersistentVolume,
    PersistentVolumeClaim, Provisioner, RkClient, UpdateOptions, client_msg, now,
    pv_node_ownership,
};
use rk_api_core::{ModifyVolumeStatus, PersistentVolumeClaimCondition};
use rk_api_storage::VolumeAttributesClass;

fn mode(class: &VolumeAttributesClass) -> Result<u32, &'static str> {
    if class.driver_name != DRIVER_NAME {
        return Err("VolumeAttributesClass driver mismatch");
    }
    match class
        .parameters
        .as_ref()
        .filter(|p| p.len() == 1)
        .and_then(|p| p.get("directoryMode"))
        .map(String::as_str)
    {
        Some("0700") => Ok(0o700),
        Some("0750") => Ok(0o750),
        Some("0770") => Ok(0o770),
        _ => Err("expected only directoryMode (0700, 0750 or 0770)"),
    }
}

pub(super) fn needs_change(c: &PersistentVolumeClaim, v: &PersistentVolume, node: &str) -> bool {
    let Some(target) = c
        .spec
        .volume_attributes_class_name
        .as_deref()
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let status = &c.status;
    if status.current_volume_attributes_class_name.as_deref() == Some(target)
        && v.spec.volume_attributes_class_name.as_deref() == Some(target)
        && status.modify_volume_status.is_none()
    {
        return false;
    }
    status.phase == "Bound"
        && c.metadata.deletion_timestamp.is_none()
        && v.metadata.deletion_timestamp.is_none()
        && v.metadata.name == c.spec.volume_name
        && v.spec.claim_ref.as_ref().is_some_and(|r| {
            r.uid == c.metadata.uid
                && r.name == c.metadata.name
                && r.namespace == c.metadata.namespace
        })
        && v.spec
            .persistent_volume_source
            .csi
            .as_ref()
            .is_some_and(|s| s.driver == DRIVER_NAME && s.volume_handle == v.metadata.name)
        && pv_node_ownership(v, node) == NodeOwnership::ExclusiveLocal
}

fn finish(c: &mut PersistentVolumeClaim, target: String, error: Option<&str>) {
    let status = &mut c.status;
    status
        .conditions
        .retain(|x| !matches!(x.type_.as_str(), "ModifyVolumeError" | "ModifyingVolume"));
    if let Some(message) = error {
        status.modify_volume_status = Some(Box::new(ModifyVolumeStatus {
            target_volume_attributes_class_name: target,
            status: "Infeasible".into(),
        }));
        status.conditions.push(PersistentVolumeClaimCondition {
            type_: "ModifyVolumeError".into(),
            status: "True".into(),
            reason: "InvalidVolumeAttributesClass".into(),
            message: message.into(),
            last_transition_time: now(),
            ..Default::default()
        });
    } else {
        status.current_volume_attributes_class_name = Some(target);
        status.modify_volume_status = None;
    }
}

impl<C: RkClient + Clone + Send + Sync + 'static> Provisioner<C> {
    pub(super) async fn directory_mode(
        &self,
        name: &str,
    ) -> Result<Result<u32, &'static str>, String> {
        let class = self
            .client
            .get_typed::<Kube<VolumeAttributesClass>>(
                &self.ctx,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| client_msg("get VolumeAttributesClass", &e))?;
        Ok(mode(&class.0))
    }

    pub(super) async fn modify_attributes(
        &self,
        cached: &PersistentVolumeClaim,
        volume: &PersistentVolume,
    ) -> Result<(), String> {
        let mut c = self
            .get_claim(&cached.metadata.namespace, &cached.metadata.name)
            .await
            .map_err(|e| client_msg("get PVC", &e))?;
        let mut v = self
            .client
            .get_typed::<Kube<PersistentVolume>>(
                &self.ctx,
                NamespaceScope::Cluster,
                &volume.metadata.name,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| client_msg("get PV", &e))?
            .0;
        if c.metadata.uid != cached.metadata.uid
            || v.metadata.uid != volume.metadata.uid
            || !needs_change(&c, &v, &self.node)
        {
            return Ok(());
        }
        let Some(target) = c.spec.volume_attributes_class_name.clone() else {
            return Ok(());
        };
        match self.directory_mode(&target).await? {
            Err(why) => {
                if c.status.modify_volume_status.as_ref().is_some_and(|s| {
                    s.target_volume_attributes_class_name == target && s.status == "Infeasible"
                }) {
                    return Ok(());
                }
                finish(&mut c, target, Some(why));
            }
            Ok(mode) => {
                if v.spec.volume_attributes_class_name.as_ref() != Some(&target) {
                    let driver = self.driver.clone();
                    let id = v.metadata.name.clone();
                    let pv_uid = v.metadata.uid.clone();
                    let uid = c.metadata.uid.clone();
                    tokio::task::spawn_blocking(move || {
                        driver.set_directory_mode(&id, &uid, Some(&pv_uid), mode)
                    })
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|s| s.message().to_owned())?;
                    v.spec.volume_attributes_class_name = Some(target.clone());
                    self.client
                        .update_typed(&self.ctx, &Kube::new(v), &UpdateOptions::default())
                        .await
                        .map_err(|e| client_msg("update PV attributes", &e))?;
                }
                finish(&mut c, target, None);
            }
        }
        self.client
            .update_status(&self.ctx, &Kube::new(c), &UpdateOptions::default())
            .await
            .map(drop)
            .map_err(|e| client_msg("update PVC attributes", &e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_attributes_preserve_current_class_until_recovery() {
        let mut c = PersistentVolumeClaim::default();
        c.status.current_volume_attributes_class_name = Some("old".into());
        c.status.conditions.push(PersistentVolumeClaimCondition {
            type_: "Resizing".into(),
            ..Default::default()
        });
        finish(&mut c, "bad".into(), Some("invalid"));
        assert_eq!(
            c.status.current_volume_attributes_class_name.as_deref(),
            Some("old")
        );
        assert_eq!(
            c.status.modify_volume_status.as_ref().unwrap().status,
            "Infeasible"
        );
        finish(&mut c, "new".into(), None);
        assert_eq!(
            c.status.current_volume_attributes_class_name.as_deref(),
            Some("new")
        );
        assert!(c.status.modify_volume_status.is_none());
        assert_eq!(c.status.conditions.len(), 1);
        assert_eq!(c.status.conditions[0].type_, "Resizing");
    }
}
