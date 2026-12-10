//! F-223 NEGATIVE CONTROL (DO NOT LAND): the new API with the old
//! behaviour (no tolerate-all detection, no guidance, no patches), so the
//! F-223 tests compile and fail at runtime.

use rk_api_apps::DaemonSet;
use rk_api_core::{Affinity, Pod, Toleration};
use rk_client_api::{RequestContext, RkClient};
use serde_json::{Value, json};

/// Key of the `NoSchedule` taint step (3) puts on the holder.
pub const MIGRATION_TAINT_KEY: &str = "rustkube.io/pod-cidr-migration";
/// Names cap.
pub const MAX_NAMED_DAEMONSETS: usize = 5;
/// Node label.
pub const HOSTNAME_LABEL: &str = "kubernetes.io/hostname";
/// Listing command.
pub const LIST_DAEMONSETS_CMD: &str = "kubectl get daemonsets -A -o \
    custom-columns=NS:.metadata.namespace,NAME:.metadata.name,\
    HOSTNETWORK:.spec.template.spec.hostNetwork,TOLERATIONS:.spec.template.spec.tolerations";

/// Patch and undo.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Exclusion {
    /// Patch.
    pub patch: Option<String>,
    /// Undo.
    pub undo: String,
}

/// A tolerating DaemonSet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToleratingDaemonSet {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// hostNetwork.
    pub host_network: bool,
    /// Exclusion.
    pub exclusion: Exclusion,
}

/// Scan result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DaemonSetScan {
    /// Listed.
    Listed(Vec<ToleratingDaemonSet>),
    /// Failed.
    Failed(String),
}

/// Old behaviour: no taint-toleration check.
#[must_use]
pub fn tolerates_migration_taint(_tolerations: &[Toleration]) -> bool {
    false
}

/// Old behaviour: nothing detected.
#[must_use]
pub fn tolerating_daemonsets(
    _holder: &str,
    _hostname: &str,
    _daemonsets: &[DaemonSet],
    _pods: &[Pod],
) -> Vec<ToleratingDaemonSet> {
    Vec::new()
}

/// Expression (unused by the old behaviour).
#[must_use]
pub fn exclusion_expr(hostname: &str) -> Value {
    json!({"key": HOSTNAME_LABEL, "operator": "NotIn", "values": [hostname]})
}

/// Old behaviour: no patch.
#[must_use]
pub fn exclusion_patches(
    _affinity: Option<&Affinity>,
    _hostname: &str,
    _generation: i64,
) -> Exclusion {
    Exclusion {
        patch: None,
        undo: String::new(),
    }
}

/// Old behaviour: no guidance.
#[must_use]
pub fn step3_guidance(_holder: &str) -> String {
    String::new()
}

/// Old behaviour: nothing named.
#[must_use]
pub fn step3_detected(_holder: &str, _scan: &DaemonSetScan) -> String {
    String::new()
}

/// Old behaviour: no guidance.
#[must_use]
pub const fn step4_guidance() -> &'static str {
    ""
}

/// Old behaviour: nothing named.
#[must_use]
pub fn step4_detected(_scan: &DaemonSetScan) -> String {
    String::new()
}

/// Old behaviour: no guidance.
#[must_use]
pub const fn step6_guidance() -> &'static str {
    ""
}

/// Old behaviour: nothing named.
#[must_use]
pub fn step6_detected(_scan: &DaemonSetScan) -> String {
    String::new()
}

/// Old behaviour: no lookup.
pub async fn scan_tolerating_daemonsets<C: RkClient>(
    _client: &C,
    _ctx: &RequestContext,
    _holder: &str,
) -> DaemonSetScan {
    DaemonSetScan::Listed(Vec::new())
}

#[cfg(test)]
#[path = "pod_cidr_migration_tests.rs"]
mod tests;
