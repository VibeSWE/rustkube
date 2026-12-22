//! Settings of agent-join mode ([`AgentJoin`]) and the flags that refine them.

use std::time::Duration;

use crate::config::{DEFAULT_KUBELET_CERT_TTL, DEFAULT_NODE_LEASE_GRACE};
use crate::error::{ServerError, err_config};

/// Remote `rustkube agent` join settings: kubelet TLS bootstrap tokens
/// (`<id>.<secret>`, group `system:bootstrappers`), the in-process
/// `certificates.k8s.io/v1` approver + signer, the multi-node Node
/// authorizer, Lease-age readiness of joined workers, and an unpinned
/// scheduler.
///
/// `bootstrap_tokens` may be EMPTY (`--enable-agent-join`): enrollment is
/// then closed, yet every already joined node keeps renewing its client
/// certificate as itself (`selfnodeclient`) and stays confined by the Node
/// authorizer.
#[derive(Clone, Eq, PartialEq)]
pub struct AgentJoin {
    /// Accepted bootstrap tokens (secret: never printed by `Debug`).
    pub bootstrap_tokens: Vec<String>,
    /// Upper bound of issued kubelet certificate lifetimes (a CSR's
    /// `expirationSeconds` may only shorten it, never below 10 minutes).
    pub kubelet_cert_ttl: Duration,
    /// `--auto-approve-serving-renewals`: approve a worker's
    /// `kubelet-serving` request when it asks for exactly the SANs a cluster
    /// admin approved for that node before (its first request always waits
    /// for an admin).
    pub approve_serving_renewals: bool,
    /// A joined worker whose Lease is older than this is tainted
    /// `unreachable:NoSchedule` (no new Pods) until it renews again.
    pub node_lease_grace: Duration,
}

impl Default for AgentJoin {
    fn default() -> Self {
        Self {
            bootstrap_tokens: Vec::new(),
            kubelet_cert_ttl: DEFAULT_KUBELET_CERT_TTL,
            approve_serving_renewals: false,
            node_lease_grace: DEFAULT_NODE_LEASE_GRACE,
        }
    }
}

impl core::fmt::Debug for AgentJoin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AgentJoin")
            .field("bootstrap_tokens", &self.bootstrap_tokens.len())
            .field("kubelet_cert_ttl", &self.kubelet_cert_ttl)
            .field("approve_serving_renewals", &self.approve_serving_renewals)
            .field("node_lease_grace", &self.node_lease_grace)
            .finish()
    }
}

/// Flags that refine [`AgentJoin`] and mean nothing without it. Collected
/// while parsing, applied at the end, so flag order does not matter.
#[derive(Debug, Default)]
pub(crate) struct JoinFlags {
    /// `--kubelet-cert-ttl-secs`.
    pub(crate) kubelet_cert_ttl: Option<Duration>,
    /// `--auto-approve-serving-renewals`.
    pub(crate) approve_serving_renewals: bool,
}

impl JoinFlags {
    /// Applies the given flags to `join`.
    ///
    /// # Errors
    /// A flag was given but agent join is off.
    pub(crate) fn apply(&self, join: Option<&mut AgentJoin>) -> Result<(), ServerError> {
        let flag = if self.kubelet_cert_ttl.is_some() {
            "--kubelet-cert-ttl-secs"
        } else if self.approve_serving_renewals {
            "--auto-approve-serving-renewals"
        } else {
            return Ok(());
        };
        let Some(join) = join else {
            return Err(err_config(format!(
                "{flag} requires --bootstrap-token[-file] or --enable-agent-join"
            )));
        };
        if let Some(ttl) = self.kubelet_cert_ttl {
            join.kubelet_cert_ttl = ttl;
        }
        join.approve_serving_renewals = self.approve_serving_renewals;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use crate::cli::{Command, parse_args};

    /// Off unless asked for, needs agent join, and reaches the controller.
    #[test]
    fn serving_renewal_approval_is_opt_in() {
        let base = ["server", "--single-node", "--fake-runtime", "--ephemeral"];
        let approves = |extra: &[&'static str]| {
            let args = base.into_iter().chain(extra.iter().copied());
            let Command::RunSingleNode(cfg) = parse_args(args).unwrap() else {
                panic!("expected RunSingleNode");
            };
            cfg.csr_controller_config()
                .unwrap()
                .approve_serving_renewals
        };
        assert!(!approves(&[]));
        assert!(!approves(&["--enable-agent-join"]));
        assert!(approves(&[
            "--auto-approve-serving-renewals",
            "--enable-agent-join"
        ]));
        let alone = base.into_iter().chain(["--auto-approve-serving-renewals"]);
        assert!(parse_args(alone).is_err(), "requires agent join");
    }
}
