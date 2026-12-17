//! Clean-room structured merge diff and server-side apply
//! (`sigs.k8s.io/structured-merge-diff/v6` + the apimachinery
//! `managedfields` field manager) over the generated descriptor tables.
//!
//! * [`value`] — owned unstructured value model ([`Value`]);
//! * [`fieldset`] — field paths / sets and the exact `FieldsV1` encoding;
//! * [`managed`] — `metadata.managedFields`, [`apply`] (conflicts, force,
//!   pruning) and [`track_update`] (ownership of non-apply writes).

pub mod dynschema;
pub mod fieldset;
pub mod managed;
pub(crate) mod schema;
#[cfg(test)]
mod tests;
pub mod value;
pub(crate) mod walk;

pub use dynschema::DynSchema;
pub use fieldset::{FieldSet, Path, PathElement, PathMatcherStep};
pub use managed::{
    ANCIENT_CHANGES, Applied, BEFORE_FIRST_APPLY, CAUSE_FIELD_MANAGER_CONFLICT, Conflict,
    FIELD_MANAGER_MAX_LENGTH, FieldScope, KUBECTL_FIELD_MANAGER, LAST_APPLIED_CONFIG_ANNOTATION,
    MAX_UPDATE_MANAGERS, OPERATION_APPLY, OPERATION_UPDATE, PreparedManaged, SCALE_API_VERSION,
    SsaError, Target, TrackBase, Tracked, UpdateInput, apply, conflicts_of,
    explicit_empty_managed_fields, field_set, is_reset, prepare_track_update, reset_marker,
    scale_from_subresource, scale_from_subresource_versions, scale_to_subresource,
    scale_to_subresource_versions, strip_managed_fields, track_update, track_update_with_base,
};
pub use value::Value;
