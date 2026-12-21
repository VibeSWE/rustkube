//! CRI-delegated [`PodNetwork`] adapter (`CriPodNetwork`, N7).
//!
//! Enforces the invariants formally proved in
//! `RustKube.N7CriNetworkAndHostProbes`:
//! - When `rustkube-agent` drives an external CRI runtime (`containerd` + CNI
//!   on Linux/macOS VM, or `containerd` + Windows HNS/CNI on Windows), the CRI
//!   runtime owns pod networking via `RunPodSandbox` and reports pod IPs via
//!   [`crate::CriPodRuntime`]'s `sandbox_ips`.
//! - [`CriPodNetwork::ready`] probes CRI `RuntimeService.Status` with a strict
//!   10-second timeout and returns `true` **only** when at least one
//!   `NetworkReady` condition is present and **every** matching condition has
//!   `status == true` (fail-closed on RPC error, timeout, missing condition,
//!   or contradictory duplicates).
//! - [`CriPodNetwork::setup`] fails closed so direct kubelet-side CNI calls
//!   can never silently fabricate fake pod IPs.

use core::future::Future;
use std::time::Duration;

use rk_kubelet::error::{Error, ErrorKind, Result};
use rk_kubelet::runtime::{NetworkAttachment, PodIps, PodNetwork};

use crate::client::CriClient;
use crate::proto::StatusResponse;

/// CRI `RuntimeCondition.type` indicating runtime readiness.
pub const CONDITION_RUNTIME_READY: &str = "RuntimeReady";

/// CRI `RuntimeCondition.type` indicating CNI / Windows HNS network readiness.
pub const CONDITION_NETWORK_READY: &str = "NetworkReady";

/// Bounded deadline for CRI `Status` health probes.
pub const CRI_HEALTH_TIMEOUT: Duration = Duration::from_secs(10);

/// Evaluates whether `resp` reports at least one `cond_type` condition and
/// every matching condition has `status == true` (fail-closed on duplicates).
#[must_use]
pub fn cri_status_condition_ready(resp: &StatusResponse, cond_type: &str) -> bool {
    let Some(st) = resp.status.as_ref() else {
        return false;
    };
    let mut found = false;
    for c in &st.conditions {
        if c.r#type == cond_type {
            if !c.status {
                return false;
            }
            found = true;
        }
    }
    found
}

/// Evaluates whether a CRI `StatusResponse` explicitly reports `NetworkReady = true`.
#[must_use]
pub fn cri_status_network_ready(resp: &StatusResponse) -> bool {
    cri_status_condition_ready(resp, CONDITION_NETWORK_READY)
}

/// Evaluates whether a CRI `StatusResponse` explicitly reports `RuntimeReady = true`.
#[must_use]
pub fn cri_status_runtime_ready(resp: &StatusResponse) -> bool {
    cri_status_condition_ready(resp, CONDITION_RUNTIME_READY)
}

/// [`PodNetwork`] adapter delegating network readiness to a CRI v1 runtime.
#[derive(Clone, Debug)]
pub struct CriPodNetwork {
    client: CriClient,
}

impl CriPodNetwork {
    /// Creates a CRI-delegated network health/lifecycle adapter.
    #[must_use]
    pub fn new(client: CriClient) -> Self {
        Self { client }
    }
}

impl PodNetwork for CriPodNetwork {
    fn setup(&self, att: &NetworkAttachment) -> impl Future<Output = Result<PodIps>> + Send {
        let pod_uid = att.pod_uid.clone();
        core::future::ready(Err(Error::new(
            ErrorKind::Network,
            format!(
                "pod {pod_uid}: CRI runtime owns pod networking via RunPodSandbox; direct PodNetwork::setup is unsupported"
            ),
        )))
    }

    fn teardown(&self, _att: &NetworkAttachment) -> impl Future<Output = Result<()>> + Send {
        // CRI StopPodSandbox / RemovePodSandbox tears down CNI / Windows HNS.
        core::future::ready(Ok(()))
    }

    fn status(&self, _pod_uid: &str) -> impl Future<Output = Result<Option<PodIps>>> + Send {
        // PodRuntime::sandbox_ips reports pod IPs directly from CRI PodSandboxStatus.
        core::future::ready(Ok(None))
    }

    fn ready(&self) -> impl Future<Output = bool> + Send {
        let client = self.client.clone();
        async move {
            tokio::time::timeout(CRI_HEALTH_TIMEOUT, client.status(false))
                .await
                .ok()
                .and_then(core::result::Result::ok)
                .is_some_and(|resp| cri_status_network_ready(&resp))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{RuntimeCondition, RuntimeStatus};

    #[test]
    fn network_ready_fails_closed_including_contradictory_duplicates() {
        assert!(!cri_status_network_ready(&StatusResponse::default()));

        let only_rt = StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![RuntimeCondition {
                    r#type: CONDITION_RUNTIME_READY.to_owned(),
                    status: true,
                    reason: String::new(),
                    message: String::new(),
                }],
            }),
            ..StatusResponse::default()
        };
        assert!(cri_status_runtime_ready(&only_rt));
        assert!(!cri_status_network_ready(&only_rt));

        let duplicate_conflict = StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![
                    RuntimeCondition {
                        r#type: CONDITION_NETWORK_READY.to_owned(),
                        status: false,
                        reason: "NotReady".to_owned(),
                        message: String::new(),
                    },
                    RuntimeCondition {
                        r#type: CONDITION_NETWORK_READY.to_owned(),
                        status: true,
                        reason: String::new(),
                        message: String::new(),
                    },
                ],
            }),
            ..StatusResponse::default()
        };
        assert!(!cri_status_network_ready(&duplicate_conflict));

        let net_true = StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![RuntimeCondition {
                    r#type: CONDITION_NETWORK_READY.to_owned(),
                    status: true,
                    reason: String::new(),
                    message: String::new(),
                }],
            }),
            ..StatusResponse::default()
        };
        assert!(cri_status_network_ready(&net_true));
    }
}
