//! # `rk-api-coordination` — Tier 0 `coordination.k8s.io/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `coordination/v1`
//!   (3 messages, API group `coordination.k8s.io`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every generated type is re-exported at the crate root; each served kind
//!   carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and `type_meta()`.
//! * [`defaults`]: upstream `SetDefaults_*` ports for Lease
//!   (idempotent; each rule mirrors a row of the generated `DEFAULTS` table).
//! * [`heartbeat`]: the node-Lease heartbeat-progress rule (F-326 D37).
//! * [`validation`]: upstream `Validate*` / `Validate*Update` ports for Lease,
//!   returning `rk_api_meta::validation::ErrorList`.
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
pub mod heartbeat;
pub mod validation;
#[rustfmt::skip]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub mod generated;

pub use generated::coordination_v1;
pub use generated::coordination_v1::{GROUP, VERSION};
pub use generated::coordination_v1::{Lease, LeaseList, LeaseSpec};
pub use generated::coordination_v1alpha2;
pub use generated::coordination_v1beta1;

/// `apiVersion` of every kind in this crate (`coordination.k8s.io/v1`).
pub const API_VERSION: &str = "coordination.k8s.io/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: coordination_v1;
    Lease => "leases", namespaced, list LeaseList;
}

mod kinds_v1beta1 {
    #[cfg(test)]
    use crate::coordination_v1beta1;
    use crate::coordination_v1beta1::{LeaseCandidate, LeaseCandidateList};

    rk_api_meta::impl_kinds! {
        api_version: "coordination.k8s.io/v1beta1";
        table: coordination_v1beta1;
        LeaseCandidate => "leasecandidates", namespaced, list LeaseCandidateList;
    }
}

mod kinds_v1alpha2 {
    #[cfg(test)]
    use crate::coordination_v1alpha2;
    use crate::coordination_v1alpha2::{LeaseCandidate, LeaseCandidateList};

    rk_api_meta::impl_kinds! {
        api_version: "coordination.k8s.io/v1alpha2";
        table: coordination_v1alpha2;
        LeaseCandidate => "leasecandidates", namespaced, list LeaseCandidateList;
    }
}

const L2_SPEAKER_READY: &str = "lb.rustkube.io/speaker-ready";

impl Lease {
    /// Record speaker readiness for this renewal only. A subsequent writer
    /// that preserves unknown annotations cannot renew a stale signal.
    pub fn set_l2_speaker_ready(&mut self, ready: bool) {
        if let Some(time) = self.spec.renew_time.filter(|_| ready) {
            self.metadata
                .annotations
                .get_or_insert_with(Default::default)
                .insert(L2_SPEAKER_READY.to_owned(), time.to_string());
        } else if let Some(annotations) = &mut self.metadata.annotations {
            annotations.remove(L2_SPEAKER_READY);
        }
    }

    /// Returns the current renewal marker if the L2 speaker was ready.
    #[must_use]
    pub fn l2_speaker_renewal(&self) -> Option<&str> {
        let marker = self.metadata.annotations.as_ref()?.get(L2_SPEAKER_READY)?;
        (self.spec.renew_time?.to_string() == *marker).then_some(marker.as_str())
    }
}
