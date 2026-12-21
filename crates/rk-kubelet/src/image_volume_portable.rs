//! Portable subset of [`crate::image_volume`] on non-Linux targets.
//!
//! OCI overlayfs image volumes (KEP-4639) require Linux overlayfs and pinned
//! mount descriptors. Non-Linux hosts keep the [`ImageVolume`] data model and
//! validation while failing closed if an image volume is mounted.

use std::path::{Path, PathBuf};

use crate::error::{ErrorKind, Result, err};

/// One resolved `image` volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageVolume {
    /// `ImageVolumeSource.reference` as written in the pod spec.
    pub reference: String,
    /// The resolved `imageID` (`repo@sha256:...`).
    pub image_id: String,
    /// Unpacked layer directories, topmost first.
    pub layers: Vec<PathBuf>,
}

/// Upper bound on the layers of one image volume.
pub const MAX_IMAGE_VOLUME_LAYERS: usize = 128;

/// Validates the layer list of an image volume.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn validate_image_layers(name: &str, layers: &[PathBuf]) -> Result<()> {
    if layers.is_empty() {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: the image has no layers"),
        ));
    }
    if layers.len() > MAX_IMAGE_VOLUME_LAYERS {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: {} layers exceed the supported {MAX_IMAGE_VOLUME_LAYERS}",
                layers.len()
            ),
        ));
    }
    if let Some(bad) = layers.iter().find(|l| !l.is_absolute()) {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: layer path {} is not absolute",
                bad.display()
            ),
        ));
    }
    Ok(())
}

/// Rejects OCI layer GC-root queries on non-Linux hosts (no local overlay store).
///
/// # Errors
/// [`ErrorKind::Unsupported`].
pub fn gc_roots(_v: &ImageVolume, _store_root: Option<&Path>) -> Result<Vec<String>> {
    Err(err(
        ErrorKind::Unsupported,
        "image volumes are not supported on non-Linux hosts",
    ))
}
