//! # `rk-ssa` — Tier-1 schema-driven patch engines (Track 02 §2.4)
//!
//! The three classic Kubernetes patch media types, applied over the
//! [`rk_dyndoc::DynDoc`] arena DOM with upstream-exact semantics and HTTP
//! status mapping ([`PatchError::to_status`]):
//!
//! * [`json_patch`] — RFC 6902 as `evanphx/json-patch.v4` applies it
//!   (`application/json-patch+json`),
//! * [`merge_patch`] — RFC 7386 (`application/merge-patch+json`),
//! * [`strategic_merge`] — Kubernetes strategic merge patch
//!   (`application/strategic-merge-patch+json`), driven by the generated
//!   `patchStrategy` / `patchMergeKey` descriptor rows through a
//!   [`MessageDescriptor`] ([`registry`]).
//!
//! [`apply_patch`] is the single static-enum entry point
//! ([`apply_patch_with_options`] adds the apiserver `fieldValidation` mode,
//! [`FieldValidation`], and returns strict-decoding warnings). Every engine
//! reads its inputs through a copy-on-write overlay and materializes the
//! result in a single pass straight into the returned arena, so a failed
//! patch never touches the original (atomicity) and no subtree is ever
//! deep-copied twice (peak extra memory = overlay + one result arena).
//!
//! Server-side apply (`application/apply-patch+yaml`) lives in [`smd`]: a
//! clean-room structured merge diff (field sets with the exact `FieldsV1`
//! encoding, schema-directed merge / compare / prune) plus the
//! `managedFields` field manager ([`smd::apply`], [`smd::track_update`]).
//! [`yaml`] is the bounded, fail-closed YAML decoder for apply bodies. The
//! typed `FromUnstructured` decode that follows a strategic merge upstream
//! (which turns field type errors into `422 Invalid` on field `patch`)
//! belongs to the request pipeline.
//!
//! Zero async, zero I/O, zero `unsafe`; dependencies are the Tier-0 arena DOM
//! and generated API-group tables only.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod error;
mod gofmt;
pub mod json_patch;
pub mod merge_patch;
mod ov;
pub mod registry;
pub mod smd;
pub mod strategic_merge;
pub mod validation;
pub mod yaml;

pub use error::{GENERIC_422_MESSAGE, PatchError, PatchErrorKind};
pub use registry::{BUILTIN, BUILTIN_GROUPS, GroupTables, MessageDescriptor, Registry};
pub use rk_dyndoc::{DynDoc, ParseLimits};
pub use validation::{FieldValidation, Patched};

use error::err_cold;

/// Media types `kube-apiserver` accepts for a PATCH of a custom resource
/// (the `415` message lists them).
pub const CUSTOM_RESOURCE_PATCH_TYPES: &str =
    "application/json-patch+json, application/merge-patch+json, application/apply-patch+yaml";

/// Patch media type (static dispatch for [`apply_patch`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PatchKind {
    /// `application/json-patch+json` (RFC 6902).
    JsonPatch,
    /// `application/merge-patch+json` (RFC 7386).
    MergePatch,
    /// `application/strategic-merge-patch+json`.
    StrategicMergePatch,
}

impl PatchKind {
    /// The `Content-Type` of this patch kind.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::JsonPatch => "application/json-patch+json",
            Self::MergePatch => "application/merge-patch+json",
            Self::StrategicMergePatch => "application/strategic-merge-patch+json",
        }
    }

    /// Parses a `Content-Type` header (parameters such as `charset` ignored).
    #[must_use]
    pub fn from_content_type(content_type: &str) -> Option<Self> {
        let essence = content_type.split(';').next().unwrap_or("").trim();
        [Self::JsonPatch, Self::MergePatch, Self::StrategicMergePatch]
            .into_iter()
            .find(|k| k.content_type().eq_ignore_ascii_case(essence))
    }
}

/// Resource bounds for patch application (defaults mirror `kube-apiserver`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchLimits {
    /// Maximum JSON-patch operations (`maxJSONPatchOperations` = 10 000; 413).
    pub max_ops: usize,
    /// Maximum accumulated bytes duplicated by JSON-patch `copy`
    /// (`JSONPatchMaxCopyBytes` = 3 MiB; 422), the copy-bomb guard.
    pub max_copy_bytes: usize,
    /// Maximum nesting depth of a patched document / strategic merge recursion.
    pub max_depth: usize,
    /// Limits for decoding the patch body.
    pub parse: ParseLimits,
}

impl Default for PatchLimits {
    fn default() -> Self {
        let parse = ParseLimits {
            max_bytes: 3 * 1024 * 1024,
            ..ParseLimits::default()
        };
        Self {
            max_ops: 10_000,
            max_copy_bytes: 3 * 1024 * 1024,
            max_depth: parse.max_depth,
            parse,
        }
    }
}

/// Applies `patch` (raw request body) of media type `kind` to `original`
/// with [`PatchLimits::default`].
///
/// `descriptor` names the Go type for a strategic merge patch; `None` (a
/// custom resource) makes [`PatchKind::StrategicMergePatch`] fail with the
/// upstream `415 UnsupportedMediaType` before the body is read. JSON and merge
/// patches ignore it.
pub fn apply_patch(
    kind: PatchKind,
    original: &DynDoc,
    patch: &[u8],
    descriptor: Option<MessageDescriptor>,
) -> Result<DynDoc, PatchError> {
    apply_patch_with_limits(kind, original, patch, descriptor, &PatchLimits::default())
}

/// [`apply_patch`] with explicit [`PatchLimits`] (under the apiserver default
/// [`FieldValidation::Warn`]; warnings are dropped).
pub fn apply_patch_with_limits(
    kind: PatchKind,
    original: &DynDoc,
    patch: &[u8],
    descriptor: Option<MessageDescriptor>,
    limits: &PatchLimits,
) -> Result<DynDoc, PatchError> {
    let opts = PatchOptions {
        limits: *limits,
        field_validation: FieldValidation::default(),
    };
    apply_patch_with_options(kind, original, patch, descriptor, &opts).map(|p| p.doc)
}

/// Request-level options of a PATCH.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PatchOptions {
    /// Resource bounds.
    pub limits: PatchLimits,
    /// The `fieldValidation` query parameter (default `Warn`, as upstream).
    ///
    /// Contract, per `k8s.io/apiserver/pkg/endpoints/handlers/patch.go`:
    ///
    /// * `Warn` / `Strict`: the body is strictly pre-decoded. JSON patch:
    ///   non-array body, non-object element, or non-string `op` / `path` /
    ///   `from` -> **400** `error decoding patch: ...`. Merge patch: any body
    ///   other than an object or `null` (e.g. a top-level array) -> **400**.
    ///   Duplicate members (and unknown JSON-patch operation members) are
    ///   strict errors: [`Patched::warnings`] under `Warn`, **422** `Invalid`
    ///   (`strict decoding error: ...`) under `Strict` once the patch applied.
    /// * `Ignore`: no pre-decode; JSON-patch shape errors surface at apply time
    ///   (**422**) and a top-level array merge patch replaces the document.
    ///
    /// Strategic merge patch decodes identically in every mode; only the
    /// duplicate-member strict errors differ.
    pub field_validation: FieldValidation,
}

/// [`apply_patch`] with explicit [`PatchOptions`], returning the patched
/// document together with the strict-decoding warnings.
pub fn apply_patch_with_options(
    kind: PatchKind,
    original: &DynDoc,
    patch: &[u8],
    descriptor: Option<MessageDescriptor>,
    opts: &PatchOptions,
) -> Result<Patched, PatchError> {
    let (fv, limits) = (opts.field_validation, &opts.limits);
    match kind {
        PatchKind::JsonPatch => json_patch::apply_with_validation(original, patch, fv, limits),
        PatchKind::MergePatch => merge_patch::apply_with_validation(original, patch, fv, limits),
        PatchKind::StrategicMergePatch => match descriptor {
            Some(d) => strategic_merge::apply_with_validation(original, patch, d, fv, limits),
            None => Err(err_cold(
                PatchErrorKind::UnsupportedMediaType,
                format!(
                    "the body of the request was in an unknown format - accepted media types include: {CUSTOM_RESOURCE_PATCH_TYPES}"
                ),
            )),
        },
    }
}
