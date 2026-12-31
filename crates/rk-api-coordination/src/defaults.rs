//! `coordination.k8s.io/v1` defaulting. Upstream declares no
//! `SetDefaults_*` or `+default` rules for this group (the generated
//! [`crate::coordination_v1::DEFAULTS`] table is empty, asserted below), so
//! [`apply_defaults_lease`] is the identity; it exists so registries can
//! wire every kind uniformly. The `LeaseCandidate` versions (`v1beta1`,
//! `v1alpha2`) have no rules either.

use crate::coordination_v1::Lease;

const _: () = assert!(crate::coordination_v1::DEFAULTS.is_empty());
const _: () = assert!(crate::coordination_v1beta1::DEFAULTS.is_empty());
const _: () = assert!(crate::coordination_v1alpha2::DEFAULTS.is_empty());

/// No-op: `coordination/v1` has no defaulting rules.
pub const fn apply_defaults_lease(_lease: &mut Lease) {}
