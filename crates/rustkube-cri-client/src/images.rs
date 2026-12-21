//! `rk-kubelet` [`ImageService`] implementation backed by a CRI v1
//! [`CriClient`] (`runtime.v1.ImageService`).

use core::future::Future;

use rk_kubelet::error::{Error, ErrorKind, Result};
use rk_kubelet::runtime::{ImageAccess, ImageRef, ImageService};

use crate::client::CriClient;

/// [`ImageService`] delegating `ImageStatus` and `PullImage` to a remote CRI
/// v1 runtime (e.g. `containerd` over Unix socket on Linux/macOS or local
/// named pipe on Windows).
#[derive(Clone, Debug)]
pub struct CriImageService {
    client: CriClient,
}

impl CriImageService {
    /// Wraps an already-verified [`CriClient`].
    #[must_use]
    pub fn new(client: CriClient) -> Self {
        Self { client }
    }
}

impl ImageService for CriImageService {
    fn image_status(&self, image: &str) -> impl Future<Output = Result<Option<ImageRef>>> + Send {
        let client = self.client.clone();
        let image = image.to_owned();
        async move {
            let found = client
                .image_status(&image)
                .await
                .map_err(|e| Error::new(ErrorKind::Image, format!("CRI ImageStatus {image:?}: {e}")))?;
            Ok(found.map(|img| {
                let image_id = img
                    .repo_digests
                    .first()
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(img.id);
                ImageRef {
                    image,
                    image_id,
                    user: img.username,
                    access: ImageAccess::Unknown,
                    ..ImageRef::default()
                }
            }))
        }
    }

    fn pull_image(
        &self,
        image: &str,
        pull_secrets: &[Vec<u8>],
    ) -> impl Future<Output = Result<ImageRef>> + Send {
        let client = self.client.clone();
        let image = image.to_owned();
        let has_secrets = !pull_secrets.is_empty();
        async move {
            if has_secrets {
                return Err(Error::new(
                    ErrorKind::Image,
                    format!(
                        "CRI PullImage {image:?}: imagePullSecrets are not yet supported on standalone CriImageService (fail-closed)"
                    ),
                ));
            }
            let image_id = client
                .pull_image(&image, None, None)
                .await
                .map_err(|e| Error::new(ErrorKind::Image, format!("CRI PullImage {image:?}: {e}")))?;
            Ok(ImageRef {
                image,
                image_id,
                access: ImageAccess::Public,
                ..ImageRef::default()
            })
        }
    }

    fn credential_ids(&self, _image: &str, _pull_secrets: &[Vec<u8>]) -> Vec<String> {
        Vec::new()
    }
}
