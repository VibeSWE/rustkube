//! # `rk-api-apps` — Tier 0 `apps/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `apps/v1`
//!   (30 messages, API group `apps`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_*` ports for Deployment, ReplicaSet, DaemonSet and StatefulSet
//!   (idempotent; each rule mirrors a row of the generated `DEFAULTS` table).
//! * [`validation`]: upstream `Validate*` / `Validate*Update` ports for Deployment, ReplicaSet, DaemonSet
//!   and StatefulSet,
//!   returning `rk_api_meta::validation::ErrorList`, plus ControllerRevision.
//! * [`strategy`]: the DaemonSet `templateGeneration` bookkeeping
//!   (`deprecated.daemonset.template.generation`).
//!
//! Zero async, zero I/O, zero `unsafe`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod defaults;
pub mod strategy;
pub mod validation;
#[rustfmt::skip]
pub mod generated;

pub use generated::apps_v1;
pub use generated::apps_v1::{
    ControllerRevision, ControllerRevisionList, DaemonSet, DaemonSetCondition, DaemonSetList,
    DaemonSetSpec, DaemonSetStatus, DaemonSetUpdateStrategy, Deployment, DeploymentCondition,
    DeploymentList, DeploymentSpec, DeploymentStatus, DeploymentStrategy, ReplicaSet,
    ReplicaSetCondition, ReplicaSetList, ReplicaSetSpec, ReplicaSetStatus, RollingUpdateDaemonSet,
    RollingUpdateDeployment, RollingUpdateStatefulSetStrategy, StatefulSet, StatefulSetCondition,
    StatefulSetList, StatefulSetOrdinals, StatefulSetPersistentVolumeClaimRetentionPolicy,
    StatefulSetSpec, StatefulSetStatus, StatefulSetUpdateStrategy,
};
pub use generated::apps_v1::{GROUP, VERSION};

/// `apiVersion` of every kind in this crate (`apps/v1`).
pub const API_VERSION: &str = "apps/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: apps_v1;
    ControllerRevision => "controllerrevisions", namespaced, list ControllerRevisionList;
    DaemonSet => "daemonsets", namespaced, list DaemonSetList;
    Deployment => "deployments", namespaced, list DeploymentList;
    ReplicaSet => "replicasets", namespaced, list ReplicaSetList;
    StatefulSet => "statefulsets", namespaced, list StatefulSetList;
}
