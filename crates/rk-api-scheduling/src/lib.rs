//! # `rk-api-scheduling` — Tier 0 `scheduling.k8s.io/v1, scheduling.k8s.io/v1alpha3` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `scheduling.k8s.io/v1, scheduling.k8s.io/v1alpha3`
//!   (42 messages, API group `scheduling.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every primary-version generated type is re-exported at the crate root; each
//!   served kind carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and
//!   `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_PriorityClass`.
//! * [`validation`]: upstream `ValidatePriorityClass` /
//!   `ValidatePriorityClassUpdate`, returning `rk_api_meta::validation::ErrorList`.
//!
//! Zero async, zero I/O, zero `unsafe`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

pub mod defaults;
pub mod validation;
#[rustfmt::skip]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub mod generated;

pub use generated::scheduling_v1;
pub use generated::scheduling_v1::{GROUP, VERSION};
pub use generated::scheduling_v1::{
    PriorityClass, PriorityClassList, WorkloadPodGroupAllDisruptionMode,
    WorkloadPodGroupBasicSchedulingPolicy, WorkloadPodGroupDisruptionMode,
    WorkloadPodGroupGangSchedulingPolicy, WorkloadPodGroupResourceClaim,
    WorkloadPodGroupSchedulingConstraints, WorkloadPodGroupSchedulingPolicy,
    WorkloadPodGroupSingleDisruptionMode, WorkloadTopologyConstraint,
};
pub use generated::scheduling_v1alpha3;
pub use generated::scheduling_v1beta1;

/// `apiVersion` of every primary kind in this crate (`scheduling.k8s.io/v1`).
pub const API_VERSION: &str = "scheduling.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: scheduling_v1;
    PriorityClass => "priorityclasses", cluster, list PriorityClassList;
}

mod kinds_v1beta1 {
    #[cfg(test)]
    use crate::scheduling_v1beta1;
    use crate::scheduling_v1beta1::{
        CompositePodGroup, CompositePodGroupList, PodGroup, PodGroupList, Workload, WorkloadList,
    };

    rk_api_meta::impl_kinds! {
        api_version: "scheduling.k8s.io/v1beta1";
        table: scheduling_v1beta1;
        CompositePodGroup => "compositepodgroups", namespaced, list CompositePodGroupList;
        PodGroup => "podgroups", namespaced, list PodGroupList;
        Workload => "workloads", namespaced, list WorkloadList;
    }
}

mod kinds_v1alpha3 {
    #[cfg(test)]
    use crate::scheduling_v1alpha3;
    use crate::scheduling_v1alpha3::{
        CompositePodGroup, CompositePodGroupList, PodGroup, PodGroupList, Workload, WorkloadList,
    };

    rk_api_meta::impl_kinds! {
        api_version: "scheduling.k8s.io/v1alpha3";
        table: scheduling_v1alpha3;
    CompositePodGroup => "compositepodgroups", namespaced, list CompositePodGroupList;
    PodGroup => "podgroups", namespaced, list PodGroupList;
    Workload => "workloads", namespaced, list WorkloadList;
    }
}
