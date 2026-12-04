//! `events.k8s.io/v1` defaulting. Upstream declares no `SetDefaults_*` or
//! `+default` rules for this group (the generated
//! [`crate::events_v1::DEFAULTS`] table is empty, asserted below), so
//! [`apply_defaults_event`] is the identity; it exists so registries can
//! wire every kind uniformly.

use crate::events_v1::Event;

const _: () = assert!(crate::events_v1::DEFAULTS.is_empty());

/// No-op: `events/v1` has no defaulting rules.
pub const fn apply_defaults_event(_event: &mut Event) {}
