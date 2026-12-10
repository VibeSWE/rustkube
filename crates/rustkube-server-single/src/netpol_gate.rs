//! The native NetworkPolicy fail-closed gate's IP families (F-218,
//! F-245): the gate starts from the configured ranges (a worker's
//! `--pod-cidr` / `--cluster-cidr`, the server's `--pod-cidr`) and adds this
//! Node's `spec.podCIDRs` of every family they lack, with new pod networks
//! held ([`gate_hold`]) until a sync applied every family the Node
//! allocates. Shared by the joined agent and the server's embedded
//! enforcer ([`crate::netpol_addon`], F-245 slice 2).

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1::Node;
use rk_informer::ShutdownSignal;
use rk_kubelet::node::{NETPOL_GATE_HELD_MESSAGE, NodeHealth, PodNetworkHold};
use rk_proxy::NetpolHandle;
use rk_proxy::rk_netpol::Cidr;

/// Longest wait between two [`learn_netpol_gate`] reads of this Node.
pub const NETPOL_GATE_RETRY: Duration = Duration::from_secs(2);
/// First wait after a [`learn_netpol_gate`] read (doubling up to
/// [`NETPOL_GATE_RETRY`]): a fresh worker's Node is usually registered a
/// moment after the first sync, so the startup hold stays short.
pub const NETPOL_GATE_FIRST_RETRY: Duration = Duration::from_millis(100);

/// This Node's pod ranges (`spec.podCIDRs`, else `spec.podCIDR`).
#[must_use]
pub fn node_pod_cidrs(node: &Node) -> Vec<Cidr> {
    let spec = &node.spec;
    let raw: Vec<&str> = if spec.pod_cidrs.is_empty() {
        Some(spec.pod_cidr.as_str())
            .filter(|c| !c.is_empty())
            .into_iter()
            .collect()
    } else {
        spec.pod_cidrs.iter().map(String::as_str).collect()
    };
    raw.into_iter().filter_map(Cidr::parse).collect()
}

/// F-218: `configured` plus every `node` range of an IP family
/// `configured` has no range for. An IPv4 `--pod-cidr` / `--cluster-cidr`
/// on a dual-stack Node must not leave its IPv6 pod range ungated (nor the
/// reverse); a family already configured is kept as given (the explicit
/// range wins, as for IPv4 alone).
#[must_use]
pub fn gate_with_node_families(configured: &[Cidr], node: &[Cidr]) -> Vec<Cidr> {
    let has = |v6: bool| configured.iter().any(|c| c.addr().is_ipv6() == v6);
    let mut out = configured.to_vec();
    for c in node {
        if !has(c.addr().is_ipv6()) && !out.contains(c) {
            out.push(*c);
        }
    }
    out
}

/// Takes the [`gate_hold`] hold now (before the caller
/// acknowledges the first sync and the kubelet admits pods) and returns
/// [`learn_netpol_gate`], which releases it.
pub fn netpol_gate_learner<R, F, G>(
    read: R,
    target: G,
    health: Arc<NodeHealth>,
    node: String,
    configured: Vec<Cidr>,
    stop: ShutdownSignal,
) -> impl Future<Output = ()> + Send
where
    R: FnMut() -> F + Send,
    F: Future<Output = Option<Vec<Cidr>>> + Send,
    G: GateTarget,
{
    health.hold_pod_network(gate_hold(&configured));
    if configured.is_empty() {
        crate::log::warn("agent", "netpol_gate_pending", NETPOL_GATE_HELD_MESSAGE);
    }
    learn_netpol_gate(read, target, health, node, configured, stop)
}

/// The startup hold of [`netpol_gate_learner`]: with nothing configured the
/// operator's fix is a range flag ([`PodNetworkHold::NetpolGate`], F-207);
/// with ranges configured only the Node's families are pending.
#[must_use]
pub fn gate_hold(configured: &[Cidr]) -> PodNetworkHold {
    if configured.is_empty() {
        PodNetworkHold::NetpolGate
    } else {
        PodNetworkHold::NetpolGateFamilies
    }
}

/// The controller side of [`learn_netpol_gate`]: [`NetpolHandle`] in
/// production.
pub trait GateTarget: Send + Sync + 'static {
    /// Requests `gate` as the controller's gate ranges.
    fn set_gate(&self, gate: Vec<Cidr>);
    /// Resolves `true` once a sync programmed exactly `gate` (`false`: the
    /// controller ended first).
    fn gate_applied(&self, gate: &[Cidr]) -> impl Future<Output = bool> + Send;
}

impl GateTarget for NetpolHandle {
    fn set_gate(&self, gate: Vec<Cidr>) {
        self.set_gate_cidrs(gate);
    }

    fn gate_applied(&self, gate: &[Cidr]) -> impl Future<Output = bool> + Send {
        self.wait_gate_applied(gate)
    }
}

/// Reads this Node (`read`: its podCIDRs, `None` when the read failed) and
/// releases the [`gate_hold`] taken by [`netpol_gate_learner`],
/// only once every IP family the Node allocates is gated:
///
/// * podCIDRs set: [`gate_with_node_families`] is programmed when it adds a
///   range and the hold is released only after a sync applied it (F-218,
///   F-245: the first sync covered the configured ranges only);
/// * no podCIDRs yet: released when a range is configured (all that is
///   known; F-207: held otherwise), then the Node is read again until they
///   are set (immutable once set), taking the hold again while a new family
///   is programmed;
/// * a failed read keeps the current state and retries.
///
/// Ends with the agent (`stop`) or the controller (the hold then stays:
/// fail closed).
pub async fn learn_netpol_gate<R, F, G>(
    mut read: R,
    target: G,
    health: Arc<NodeHealth>,
    node: String,
    configured: Vec<Cidr>,
    mut stop: ShutdownSignal,
) where
    R: FnMut() -> F + Send,
    F: Future<Output = Option<Vec<Cidr>>> + Send,
    G: GateTarget,
{
    let mut wait = NETPOL_GATE_FIRST_RETRY;
    let mut held = true;
    let mut read_failed = false;
    loop {
        let cidrs = tokio::select! {
            () = stop.cancelled() => return,
            c = read() => c,
        };
        match cidrs {
            Some(cidrs) if !cidrs.is_empty() => {
                let gate = gate_with_node_families(&configured, &cidrs);
                if gate != configured {
                    if !held {
                        health.hold_pod_network(PodNetworkHold::NetpolGateFamilies);
                    }
                    crate::log::info(
                        "agent",
                        "netpol_gate_pending",
                        format!("node={node} waiting for a sync to apply gate={gate:?}"),
                    );
                    target.set_gate(gate.clone());
                    let applied = tokio::select! {
                        () = stop.cancelled() => return,
                        ok = target.gate_applied(&gate) => ok,
                    };
                    if !applied {
                        return;
                    }
                    crate::log::info(
                        "agent",
                        "netpol_gate_armed",
                        format!("node={node} gate={gate:?}"),
                    );
                }
                health.release_pod_network(gate_hold(&configured));
                return;
            }
            Some(_) if held && !configured.is_empty() => {
                health.release_pod_network(gate_hold(&configured));
                held = false;
            }
            None if held && !read_failed => {
                read_failed = true;
                crate::log::info(
                    "agent",
                    "netpol_gate_pending",
                    format!("node={node} cannot read this Node yet; new pod networks stay held"),
                );
            }
            // A Node without podCIDRs after the release, or a failed read
            // already logged: read again.
            Some(_) | None => {}
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
        wait = wait.saturating_mul(2).min(NETPOL_GATE_RETRY);
    }
}
