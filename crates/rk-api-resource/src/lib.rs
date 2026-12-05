//! # `rk-api-resource` — Tier 0 `resource.k8s.io/v1, resource.k8s.io/v1beta2, resource.k8s.io/v1beta1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `resource.k8s.io/v1, resource.k8s.io/v1beta2, resource.k8s.io/v1beta1`
//!   (151 messages, API group `resource.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every primary-version generated type is re-exported at the crate root; each
//!   served kind carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and
//!   `type_meta()`.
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

#[rustfmt::skip]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub mod generated;

pub use generated::resource_v1;
pub use generated::resource_v1::{
    AllocatedDeviceStatus, AllocationResult, CELDeviceSelector, CapacityRequestPolicy,
    CapacityRequestPolicyRange, CapacityRequirements, Counter, CounterSet, Device,
    DeviceAllocationConfiguration, DeviceAllocationResult, DeviceAttribute, DeviceCapacity,
    DeviceClaim, DeviceClaimConfiguration, DeviceClass, DeviceClassConfiguration, DeviceClassList,
    DeviceClassSpec, DeviceConfiguration, DeviceConstraint, DeviceCounterConsumption,
    DeviceDerivedAttribute, DeviceRequest, DeviceRequestAllocationResult, DeviceSelector,
    DeviceSubRequest, DeviceTaint, DeviceTaintRule, DeviceTaintRuleList, DeviceTaintRuleSpec,
    DeviceTaintRuleStatus, DeviceTaintSelector, DeviceToleration, ExactDeviceRequest,
    NetworkDeviceData, NodeAllocatableMapping, NodeAllocatableOverhead, NodeAllocatableResource,
    OpaqueDeviceConfiguration, ResourceClaim, ResourceClaimConsumerReference, ResourceClaimList,
    ResourceClaimSpec, ResourceClaimStatus, ResourceClaimTemplate, ResourceClaimTemplateList,
    ResourceClaimTemplateSpec, ResourcePool, ResourceSlice, ResourceSliceList, ResourceSliceSpec,
};
pub use generated::resource_v1::{GROUP, VERSION};
pub use generated::resource_v1alpha3;
pub use generated::resource_v1beta1;
pub use generated::resource_v1beta2;

/// `apiVersion` of every primary kind in this crate (`resource.k8s.io/v1`).
pub const API_VERSION: &str = "resource.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: resource_v1;
    DeviceClass => "deviceclasses", cluster, list DeviceClassList;
    DeviceTaintRule => "devicetaintrules", cluster, list DeviceTaintRuleList;
    ResourceClaim => "resourceclaims", namespaced, list ResourceClaimList;
    ResourceClaimTemplate => "resourceclaimtemplates", namespaced, list ResourceClaimTemplateList;
    ResourceSlice => "resourceslices", cluster, list ResourceSliceList;
}

mod kinds_v1beta2 {
    #[cfg(test)]
    use crate::resource_v1beta2;
    use crate::resource_v1beta2::{
        DeviceClass, DeviceClassList, DeviceTaintRule, DeviceTaintRuleList, ResourceClaim,
        ResourceClaimList, ResourceClaimTemplate, ResourceClaimTemplateList, ResourceSlice,
        ResourceSliceList,
    };

    rk_api_meta::impl_kinds! {
        api_version: "resource.k8s.io/v1beta2";
        table: resource_v1beta2;
        DeviceClass => "deviceclasses", cluster, list DeviceClassList;
        DeviceTaintRule => "devicetaintrules", cluster, list DeviceTaintRuleList;
        ResourceClaim => "resourceclaims", namespaced, list ResourceClaimList;
        ResourceClaimTemplate => "resourceclaimtemplates", namespaced, list ResourceClaimTemplateList;
        ResourceSlice => "resourceslices", cluster, list ResourceSliceList;
    }
}

mod kinds_v1beta1 {
    #[cfg(test)]
    use crate::resource_v1beta1;
    use crate::resource_v1beta1::{
        DeviceClass, DeviceClassList, ResourceClaim, ResourceClaimList, ResourceClaimTemplate,
        ResourceClaimTemplateList, ResourceSlice, ResourceSliceList,
    };

    rk_api_meta::impl_kinds! {
        api_version: "resource.k8s.io/v1beta1";
        table: resource_v1beta1;
    DeviceClass => "deviceclasses", cluster, list DeviceClassList;
    ResourceClaim => "resourceclaims", namespaced, list ResourceClaimList;
    ResourceClaimTemplate => "resourceclaimtemplates", namespaced, list ResourceClaimTemplateList;
    ResourceSlice => "resourceslices", cluster, list ResourceSliceList;
    }
}
mod kinds_v1alpha3 {
    #[cfg(test)]
    use crate::resource_v1alpha3;
    use crate::resource_v1alpha3::{
        DeviceTaintRule, DeviceTaintRuleList, ResourcePoolStatusRequest,
        ResourcePoolStatusRequestList,
    };

    rk_api_meta::impl_kinds! {
        api_version: "resource.k8s.io/v1alpha3";
        table: resource_v1alpha3;
        DeviceTaintRule => "devicetaintrules", cluster, list DeviceTaintRuleList;
        ResourcePoolStatusRequest => "resourcepoolstatusrequests", cluster, list ResourcePoolStatusRequestList;
    }
}
