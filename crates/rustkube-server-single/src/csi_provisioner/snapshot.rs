//! Restore a same-namespace snapshot from its live, bidirectional binding.
//! Only the privileged VolumeSnapshotContent may supply the CSI handle.
use super::{
    DRIVER_NAME, GetOptions, NamespaceScope, PersistentVolumeClaim, Provisioner, RkClient,
    VolumeContentSource, client_msg,
};
use rk_client_api::{GroupVersionResource, ObjectRef};
use serde_json::Value;

pub(super) const GROUP: &str = "snapshot.storage.k8s.io";

fn required<'a>(o: &'a Value, path: &str) -> Result<&'a str, String> {
    o.pointer(path)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing snapshot field {path}"))
}

fn ready(o: &Value) -> Result<(), String> {
    if o.pointer("/metadata/deletionTimestamp")
        .is_some_and(|t| !t.is_null())
        || o.pointer("/status/readyToUse").and_then(Value::as_bool) != Some(true)
    {
        return Err("snapshot is deleting or not yet ready".into());
    }
    Ok(())
}

fn bound_handle<'a>(
    snapshot: &Value,
    content: &'a Value,
    ns: &str,
    name: &str,
    mode: &str,
) -> Result<&'a str, String> {
    ready(snapshot)?;
    ready(content)?;
    if required(snapshot, "/metadata/name")? != name
        || required(snapshot, "/metadata/namespace")? != ns
        || required(content, "/spec/driver")? != DRIVER_NAME
        || required(snapshot, "/status/boundVolumeSnapshotContentName")?
            != required(content, "/metadata/name")?
        || required(content, "/spec/volumeSnapshotRef/name")? != name
        || required(content, "/spec/volumeSnapshotRef/namespace")? != ns
        || required(content, "/spec/volumeSnapshotRef/uid")? != required(snapshot, "/metadata/uid")?
        || content
            .pointer("/spec/sourceVolumeMode")
            .and_then(Value::as_str)
            .is_some_and(|m| m != mode)
    {
        return Err("snapshot binding, driver or mode mismatch".into());
    }
    required(content, "/status/snapshotHandle")
}

impl<C: RkClient + Clone + Send + Sync + 'static> Provisioner<C> {
    async fn snapshot_object(
        &self,
        resource: &str,
        scope: NamespaceScope,
        name: &str,
    ) -> Result<Value, String> {
        let object = ObjectRef::new(
            GroupVersionResource::new(GROUP, "v1", resource),
            scope,
            name,
        );
        let raw = self
            .client
            .get(&self.ctx, &object, &GetOptions::default())
            .await
            .map_err(|e| client_msg(resource, &e))?;
        serde_json::from_slice(raw.as_bytes()).map_err(|e| format!("decode {resource}: {e}"))
    }

    pub(super) async fn restore_snapshot(
        &self,
        pvc: &PersistentVolumeClaim,
        name: &str,
        bytes: i64,
    ) -> Result<Option<VolumeContentSource>, String> {
        let ns = &pvc.metadata.namespace;
        let snapshot = self
            .snapshot_object("volumesnapshots", NamespaceScope::namespaced(ns), name)
            .await?;
        ready(&snapshot)?;
        let content_name = required(&snapshot, "/status/boundVolumeSnapshotContentName")?;
        let content = self
            .snapshot_object(
                "volumesnapshotcontents",
                NamespaceScope::Cluster,
                content_name,
            )
            .await?;
        let handle = bound_handle(
            &snapshot,
            &content,
            ns,
            name,
            pvc.spec.volume_mode.as_deref().unwrap_or("Filesystem"),
        )?;
        let record = self
            .driver
            .snapshot(handle)
            .ok_or("snapshot is unavailable on the selected node")?;
        if content
            .pointer("/spec/source/volumeHandle")
            .and_then(Value::as_str)
            .is_some_and(|s| s != record.source_volume_id)
        {
            return Err("snapshot source volume mismatch".into());
        }
        if u64::try_from(bytes).unwrap_or_default() < record.size_bytes {
            return Err("requested capacity is smaller than the snapshot".into());
        }
        Ok(Some(VolumeContentSource::snapshot(handle)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn restore_requires_live_bidirectional_binding() {
        let snapshot = json!({"metadata":{"namespace":"ns","name":"s","uid":"uid"},"status":{"readyToUse":true,"boundVolumeSnapshotContentName":"content"}});
        let mut content = json!({"metadata":{"name":"content"},"spec":{"driver":DRIVER_NAME,"volumeSnapshotRef":{"name":"s","namespace":"ns","uid":"uid"}},"status":{"snapshotHandle":"snap-123","readyToUse":true}});
        assert_eq!(
            bound_handle(&snapshot, &content, "ns", "s", "Filesystem").unwrap(),
            "snap-123"
        );
        assert!(bound_handle(&snapshot, &content, "other", "s", "Filesystem").is_err());
        for (path, value) in [
            ("/spec/driver", json!("other")),
            ("/spec/volumeSnapshotRef/uid", json!("old")),
            ("/status/readyToUse", json!(false)),
            ("/metadata/name", json!("other")),
            ("/status/snapshotHandle", json!("")),
        ] {
            let old = content.pointer(path).unwrap().clone();
            *content.pointer_mut(path).unwrap() = value;
            assert!(bound_handle(&snapshot, &content, "ns", "s", "Filesystem").is_err());
            *content.pointer_mut(path).unwrap() = old;
        }
    }
}
