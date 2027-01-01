//! Image state in the kubelet root: node registry credentials and pull
//! records, and an image store shared with another process.

use super::*;

/// Node registry credentials, in the kubelet root (upstream `config.json`).
pub(super) const NODE_REGISTRY_CONFIG_FILE: &str = "config.json";
/// Largest [`NODE_REGISTRY_CONFIG_FILE`] read.
const MAX_NODE_REGISTRY_CONFIG_BYTES: u64 = 1024 * 1024;
/// Directory of the pull records, in the kubelet root (upstream `image_manager`).
const IMAGE_MANAGER_DIR: &str = "image_manager";

impl OciImageService {
    /// Keeps the kubelet's image state where upstream does: node registry
    /// credentials are read from `<root>/config.json` at every pull, and the
    /// pull records live in `<root>/image_manager`. Records an earlier
    /// version kept in the image store move there once; when an operator
    /// deleted the directory, the records start empty (every cached image
    /// must be verified by a new pull).
    ///
    /// # Errors
    /// The directory cannot be created or the earlier records not moved.
    pub fn with_kubelet_root(mut self, root: &std::path::Path) -> Result<Self> {
        let dir = root.join(IMAGE_MANAGER_DIR);
        let io = |what: &str, e: &std::io::Error| {
            err(ErrorKind::Image, format!("{what} {}: {e}", dir.display()))
        };
        let legacy = self.store_root.join(PULL_RECORDS_FILE);
        std::fs::create_dir_all(&dir).map_err(|e| io("create", &e))?;
        let current = dir.join(PULL_RECORDS_FILE);
        if legacy.is_file() {
            if current.exists() {
                std::fs::remove_file(&legacy).map_err(|e| io("drop old records of", &e))?;
            } else {
                // The kubelet root may be another filesystem: copy, then unlink.
                std::fs::read(&legacy)
                    .and_then(|bytes| {
                        write_durably(
                            &dir.join(format!("{PULL_RECORDS_FILE}.tmp.move")),
                            &current,
                            &dir,
                            &bytes,
                        )
                    })
                    .and_then(|()| std::fs::remove_file(&legacy))
                    .map_err(|e| io("move pull records to", &e))?;
            }
        }
        self.journal = Arc::new(PullJournal::load(dir));
        self.node_auth_file = Some(root.join(NODE_REGISTRY_CONFIG_FILE));
        Ok(self)
    }

    /// For a process that serves the image store of a kubelet running
    /// elsewhere: nothing is cached (that kubelet may collect an image at any
    /// time) and no pull record is written, so an image pulled here is
    /// [`ImageAccess::Unknown`] to the kubelet and never unlocks a pod.
    #[must_use]
    pub fn sharing_store(mut self) -> Self {
        self.shared_store = true;
        self
    }

    /// The node-wide credentials of a pull made now. An unreadable or invalid
    /// [`NODE_REGISTRY_CONFIG_FILE`] supplies none, like upstream.
    pub(super) fn node_auth(&self) -> std::borrow::Cow<'_, AuthStore> {
        use std::borrow::Cow;
        use std::io::Read as _;
        let configured = &self.puller.client().config().auth;
        let Some(file) = &self.node_auth_file else {
            return Cow::Borrowed(configured);
        };
        let mut raw = Vec::new();
        let read = std::fs::File::open(file).and_then(|f| {
            f.take(MAX_NODE_REGISTRY_CONFIG_BYTES + 1)
                .read_to_end(&mut raw)
        });
        if read.is_err() || raw.len() as u64 > MAX_NODE_REGISTRY_CONFIG_BYTES {
            return Cow::Borrowed(configured);
        }
        match AuthStore::from_image_pull_secret_json(&raw) {
            Ok(from_file) if !from_file.is_empty() => {
                let mut auth = from_file;
                auth.merge(configured.clone());
                Cow::Owned(auth)
            }
            _ => Cow::Borrowed(configured),
        }
    }

    /// Serves `image` from memory (never for a [`Self::sharing_store`]).
    pub(super) fn cached(&self, image: &str) -> Option<ImageRef> {
        if self.shared_store {
            return None;
        }
        let mut r = self
            .pulled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(image)
            .cloned()?;
        r.access = self.journal.access_of(&r.image_id);
        Some(r)
    }

    pub(super) fn remember(&self, image: &str, r: &ImageRef) {
        if !self.shared_store {
            self.pulled
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(image.to_owned(), r.clone());
        }
    }

    pub(super) async fn reclaim(
        &self,
        in_use: &std::collections::HashSet<String>,
        only: Option<&std::collections::HashSet<String>>,
    ) -> Result<usize> {
        let root = self.store_root.clone();
        let in_use_owned = in_use.clone();
        let only_owned = only.cloned();
        let (removed, removed_refs) = tokio::task::spawn_blocking(move || {
            reclaim_oci_store_unused(&root, &in_use_owned, only_owned.as_ref())
        })
        .await
        .map_err(|e| err(ErrorKind::Image, format!("reclaim unused images task: {e}")))??;
        let mut pulled = self.pulled.lock().unwrap_or_else(PoisonError::into_inner);
        pulled.retain(|k, v| {
            in_use.contains(k)
                || in_use.contains(&v.image)
                || in_use.contains(&v.image_id)
                || !removed_refs.iter().any(|r| r == &v.image)
        });
        Ok(removed)
    }
}
