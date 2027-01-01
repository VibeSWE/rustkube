//! What a sandbox was created with and the runtime does not know, kept for CRI
//! clients: its labels and the images of its containers.

use super::*;

/// JSON object of the pod labels the sandbox was created with.
const SANDBOX_LABELS_FILE: &str = "labels.json";
/// Directory with one file per container name: the image of its newest attempt.
const IMAGES_DIR: &str = "images";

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

    fn container_image_path(&self, uid: &PodUid, name: &str) -> Option<PathBuf> {
        rustkube_rt::ids::child_path(&self.sandbox_meta_dir(uid).join(IMAGES_DIR), name).ok()
    }

    /// Records the image container `name` is created from. Only the `image` label
    /// of its metrics depends on it, so a failure never fails the container.
    pub(super) fn write_container_image(&self, uid: &PodUid, name: &str, image: &str) {
        let Some(path) = self.container_image_path(uid, name) else {
            return;
        };
        let write = || {
            let dir = path.parent().unwrap_or(&path);
            std::fs::create_dir_all(dir)?;
            let tmp = dir.join(".tmp");
            std::fs::write(&tmp, image)?;
            std::fs::rename(&tmp, &path)
        };
        if write().is_err() {
            // Nothing rather than the image of an earlier attempt.
            drop(std::fs::remove_file(&path));
        }
    }

    /// The image [`Self::write_container_image`] recorded, if any.
    pub(super) fn read_container_image(&self, uid: &PodUid, name: &str) -> Option<String> {
        std::fs::read_to_string(self.container_image_path(uid, name)?).ok()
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
        // Images: the newest attempt's, by container, gone with the sandbox.
        let image = |rt: &RtPodRuntime, name| rt.inner.read_container_image(&uid, name);
        assert_eq!(image(&rt, "app"), None);
        for v in ["busybox:1", "busybox:2"] {
            rt.inner.write_container_image(&uid, "app", v);
        }
        rt.inner.write_container_image(&uid, "../app", "escaped");
        assert_eq!(image(&open(), "app").as_deref(), Some("busybox:2"));
        assert_eq!(image(&rt, "side"), None);
        assert_eq!(image(&rt, "../app"), None);
        rt.inner.remove_sandbox_handler(&uid);
        assert_eq!(image(&rt, "app"), None);
        std::fs::remove_dir_all(&dir).ok();
    }
}
