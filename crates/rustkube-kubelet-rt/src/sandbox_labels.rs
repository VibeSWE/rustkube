//! The labels a sandbox was created with, kept for CRI clients.

use super::*;

/// JSON object of the pod labels the sandbox was created with.
const SANDBOX_LABELS_FILE: &str = "labels.json";

impl Inner {
    /// Records the pod's labels, **before** the sandbox is requested, so a
    /// CRI client can select it while no kubelet runs. A retry keeps the
    /// labels of the sandbox that already exists.
    pub(super) fn write_sandbox_labels(
        &self,
        uid: &PodUid,
        labels: &std::collections::BTreeMap<String, String>,
    ) -> Result<()> {
        let dir = self.sandbox_meta_dir(uid);
        let path = dir.join(SANDBOX_LABELS_FILE);
        if path.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(&dir).map_err(|e| rt_err("create sandbox metadata dir", &e))?;
        let bytes = serde_json::to_vec(labels)
            .map_err(|e| rt_err("encode sandbox labels", &io::Error::other(e)))?;
        // Renamed into place: a reader never sees half a file.
        let tmp = dir.join(".labels.tmp");
        std::fs::write(&tmp, bytes)
            .and_then(|()| std::fs::rename(&tmp, &path))
            .map_err(|e| rt_err("write sandbox labels", &e))
    }

    /// The labels [`Self::write_sandbox_labels`] recorded, if any.
    pub(super) fn read_sandbox_labels(
        &self,
        uid: &PodUid,
    ) -> Option<std::collections::BTreeMap<String, String>> {
        let bytes = std::fs::read(self.sandbox_meta_dir(uid).join(SANDBOX_LABELS_FILE)).ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sandbox keeps the labels it was created with, for a CRI client while
    /// no kubelet runs; a legacy one has none on record.
    #[test]
    fn sandbox_labels_are_recorded_once() {
        let dir = std::env::temp_dir().join(format!("rk-rt-labels-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let open = || {
            RtPodRuntime::new(RtRuntimeConfig {
                socket: dir.join("absent.sock"),
                state_dir: dir.clone(),
                ..RtRuntimeConfig::default()
            })
        };
        let uid = PodUid::new("pod-labelled").expect("uid");
        let labels = |v: &str| std::collections::BTreeMap::from([("k".to_owned(), v.to_owned())]);
        let rt = open();
        assert_eq!(rt.inner.read_sandbox_labels(&uid), None);
        rt.inner
            .write_sandbox_labels(&uid, &labels("first"))
            .expect("write");
        rt.inner
            .write_sandbox_labels(&uid, &labels("retry"))
            .expect("write");
        assert_eq!(
            open().inner.read_sandbox_labels(&uid),
            Some(labels("first"))
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
