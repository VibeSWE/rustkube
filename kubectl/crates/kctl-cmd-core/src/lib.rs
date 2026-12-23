//! Tier-2 core `kctl` command handlers: get, apply, kustomize, delete, patch, create/replace,
//! diff, wait, label/annotate, config, api-resources, api-versions, and version.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod apply;
pub mod config_cmd;
pub mod context;
pub mod delete;
pub mod diff;
pub mod error;
pub mod get;
pub mod info;
pub mod kustomize;
pub mod manifest;
pub mod meta_ops;
pub mod mutate;
pub mod output;
pub mod patch;
mod resource_args;
mod value;
pub mod wait;

pub use apply::{ApplyArgs, ApplySubcommand, run_apply};
pub use config_cmd::{ConfigAction, ConfigArgs, run_config};
pub use context::{CommandContext, GlobalFlags};
pub use delete::{DeleteArgs, run_delete, run_delete_with_reader};
pub use diff::{DiffArgs, run_diff};
pub use error::{CmdError, CmdErrorKind};
pub use get::{GetArgs, run_get};
pub use info::{
    ApiResourcesArgs, ApiResourcesFormat, VersionArgs, run_api_resources, run_api_resources_async,
    run_api_versions, run_version,
};
pub use kustomize::{KustomizeArgs, run_kustomize};
pub use manifest::{DryRunMode, parse_load_restrictor};
pub use meta_ops::{AnnotateArgs, LabelArgs, MetaArgs, run_annotate, run_label};
pub use mutate::{CreateArgs, CreateSubcommand, ReplaceArgs, run_create, run_replace};
pub use output::{OutputFormat, OutputOptions, render_output, render_output_list};
pub use patch::{PatchArgs, PatchKind, run_patch};
pub use wait::{WaitArgs, WaitCondition, parse_duration, run_wait};
