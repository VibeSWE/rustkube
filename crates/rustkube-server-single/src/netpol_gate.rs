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
use rk_client_api::{
    ClientError, ClientWatchEvent, ListOptions, NamespaceScope, RequestContext, RkClient,
    WatchOptions, WatchStream,
};
use rk_informer::ShutdownSignal;
use rk_kubelet::api::NodeObj;
use rk_kubelet::node::{NETPOL_GATE_HELD_MESSAGE, NodeHealth, PodNetworkHold};
use rk_proxy::NetpolHandle;
use rk_proxy::rk_netpol::Cidr;
use tokio::sync::Mutex;

/// Longest wait after a failed [`learn_netpol_gate`] read of this Node.
pub const NETPOL_GATE_RETRY: Duration = Duration::from_secs(2);
/// First wait after a failed [`learn_netpol_gate`] read (doubling up to
/// [`NETPOL_GATE_RETRY`]; a successful read resets it).
pub const NETPOL_GATE_FIRST_RETRY: Duration = Duration::from_millis(100);

/// F-255: this Node's podCIDRs from ONE field-selector watch
/// (`metadata.name=<node>`) instead of a GET every [`NETPOL_GATE_RETRY`]:
/// the `read` of [`learn_netpol_gate`].
///
/// [`Self::read`] returns the current podCIDRs on its first call (a list,
/// whose `resourceVersion` the watch resumes from, so an assignment made
/// after the list is never missed), then only once they changed. A Node
/// not registered (yet, or deleted) reads as `None`, like a failed read
/// (held), and its registration is a change even without podCIDRs. A
/// watch that ends is re-opened from the last `resourceVersion` seen;
/// `410 Gone` relists (returning the listed state if it changed
/// meanwhile); any other failure returns `None` (the learner backs off,
/// bounded by [`NETPOL_GATE_RETRY`], and reads again). One watch per
/// learner: a new learner needs a new `NodeCidrsWatch`.
pub struct NodeCidrsWatch<C: RkClient> {
    client: C,
    ctx: RequestContext,
    node: String,
    state: Mutex<WatchState<C::TypedWatch<NodeObj>>>,
}

struct WatchState<W> {
    /// What the last successful read saw (`None`: none succeeded yet;
    /// `Some(None)`: the Node is not registered).
    last: Option<Option<Vec<Cidr>>>,
    /// Where the watch resumes.
    rv: String,
    stream: Option<W>,
}

impl<C: RkClient> NodeCidrsWatch<C> {
    /// Watches `node` over `client` as `ctx`; nothing is sent before the
    /// first [`Self::read`].
    pub fn new(client: C, ctx: RequestContext, node: String) -> Self {
        Self {
            client,
            ctx,
            node,
            state: Mutex::new(WatchState {
                last: None,
                rv: String::new(),
                stream: None,
            }),
        }
    }

    /// The current podCIDRs on the first call (and until one succeeds),
    /// then the next different ones; `None` when the read failed or the
    /// Node is not registered.
    pub async fn read(&self) -> Option<Vec<Cidr>> {
        // DO-NOT-LAND control: the pre-F-255 poll (a GET per read).
        if self.node.len() < usize::MAX {
            return self
                .client
                .get_typed::<NodeObj>(
                    &self.ctx,
                    NamespaceScope::Cluster,
                    &self.node,
                    &rk_client_api::GetOptions::default(),
                )
                .await
                .ok()
                .map(|n| node_pod_cidrs(&n.0));
        }
        let mut guard = self.state.lock().await;
        let st = &mut *guard;
        let Some(last) = st.last.clone() else {
            return self.relist(st).await.flatten();
        };
        loop {
            let event = match self.next_event(st).await {
                Ok(Some(event)) => event,
                Err(e) if e.is_gone() => match self.relist(st).await {
                    Some(now) if now != last => return now,
                    Some(_) => continue,
                    None => return None,
                },
                // Ended (e.g. the server's watch timeout) or failed:
                // re-opened from `rv` by the next read, after the
                // learner's bounded backoff.
                Ok(None) | Err(_) => return None,
            };
            let Some(now) = self.node_of(st, event).filter(|now| *now != last) else {
                continue;
            };
            st.last = Some(now.clone());
            return now;
        }
    }

    /// The next watch event, opening the watch from `st.rv` first
    /// (`Ok(None)`: it ended); an error closes it.
    async fn next_event(
        &self,
        st: &mut WatchState<C::TypedWatch<NodeObj>>,
    ) -> Result<Option<ClientWatchEvent<NodeObj>>, ClientError> {
        if st.stream.is_none() {
            let opts = self.watch_options(&st.rv);
            // Boxed: a transport's request future can be large.
            let open = Box::pin(self.client.watch_typed::<NodeObj>(
                &self.ctx,
                NamespaceScope::Cluster,
                &opts,
            ));
            st.stream = Some(open.await?);
        }
        let Some(stream) = st.stream.as_mut() else {
            return Ok(None);
        };
        let next = stream.next_event().await;
        let event = match next {
            Some(Ok(ClientWatchEvent::Error(status))) => Err(ClientError::from_status(*status)),
            Some(other) => other.map(Some),
            None => Ok(None),
        };
        if !matches!(event, Ok(Some(_))) {
            st.stream = None;
        }
        event
    }

    /// This Node in `event`: `Some(Some(podCIDRs))` registered,
    /// `Some(None)` deleted, `None` not about it; advances where the watch
    /// resumes.
    fn node_of(
        &self,
        st: &mut WatchState<C::TypedWatch<NodeObj>>,
        event: ClientWatchEvent<NodeObj>,
    ) -> Option<Option<Vec<Cidr>>> {
        match event {
            ClientWatchEvent::Added(n) | ClientWatchEvent::Modified(n)
                if n.0.metadata.name == self.node =>
            {
                st.rv.clone_from(&n.0.metadata.resource_version);
                Some(Some(node_pod_cidrs(&n.0)))
            }
            ClientWatchEvent::Deleted(n) if n.0.metadata.name == self.node => {
                st.rv.clone_from(&n.0.metadata.resource_version);
                Some(None)
            }
            ClientWatchEvent::Bookmark {
                resource_version, ..
            } => {
                st.rv = resource_version;
                None
            }
            _ => None,
        }
    }

    /// Lists this Node: `Some(its podCIDRs)` (`Some(None)`: not
    /// registered; `None`: the list failed), and the `resourceVersion` the
    /// watch resumes from.
    async fn relist(
        &self,
        st: &mut WatchState<C::TypedWatch<NodeObj>>,
    ) -> Option<Option<Vec<Cidr>>> {
        let opts = ListOptions {
            field_selector: self.selector(),
            ..ListOptions::default()
        };
        let list = Box::pin(self.client.list_typed::<NodeObj>(
            &self.ctx,
            NamespaceScope::Cluster,
            &opts,
        ))
        .await
        .ok()?;
        st.stream = None;
        st.rv = list.metadata.resource_version;
        let now = list
            .items
            .iter()
            .find(|n| n.0.metadata.name == self.node)
            .map(|n| node_pod_cidrs(&n.0));
        st.last = Some(now.clone());
        Some(now)
    }

    /// Where the watch resumes (tests).
    #[cfg(test)]
    async fn resume_rv(&self) -> String {
        self.state.lock().await.rv.clone()
    }

    fn selector(&self) -> String {
        format!("metadata.name={}", self.node)
    }

    fn watch_options(&self, rv: &str) -> WatchOptions {
        WatchOptions {
            field_selector: self.selector(),
            resource_version: rv.to_owned(),
            allow_watch_bookmarks: true,
            ..WatchOptions::default()
        }
    }
}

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

/// Reads this Node (`read`: its podCIDRs, `None` when the read failed;
/// F-255: the current ones on the first call, then only once they changed,
/// as [`NodeCidrsWatch::read`]) and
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
/// * a failed read keeps the current state and retries after a bounded
///   backoff ([`NETPOL_GATE_FIRST_RETRY`] doubling to [`NETPOL_GATE_RETRY`]).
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
        let failed = cidrs.is_none();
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
        // F-255: `read` returns only once the podCIDRs changed, so only a
        // failed read waits (bounded) before the next.
        if !failed {
            wait = NETPOL_GATE_FIRST_RETRY;
            continue;
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
        wait = wait.saturating_mul(2).min(NETPOL_GATE_RETRY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::{ObjectMeta, Status};
    use rk_client_api::mock::{MockClient, MockVerb, MockWatchHandle, MockWatchStream};
    use rk_client_api::{
        ContentFormat, CreateOptions, Identity, RawObject, ResourceObject, UpdateOptions,
    };
    use rk_kubelet::api::Typed;

    fn node(name: &str, cidrs: &[&str]) -> NodeObj {
        let mut n = Node {
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            ..Node::default()
        };
        n.spec.pod_cidrs = cidrs.iter().map(|c| (*c).to_owned()).collect();
        Typed(n)
    }

    fn raw(n: &NodeObj, rv: &str) -> RawObject {
        let mut n = n.clone();
        n.0.metadata.resource_version = rv.to_owned();
        RawObject::from_body(n.encode(ContentFormat::Json).expect("encode"))
            .with_resource_version(rv)
    }

    fn admin() -> RequestContext {
        RequestContext::new(Identity::new("test-admin"))
    }

    fn cidrs(v: &[&str]) -> Vec<Cidr> {
        v.iter().map(|c| Cidr::parse(c).expect("cidr")).collect()
    }

    async fn seeded(n: &NodeObj) -> MockClient {
        let mock = MockClient::with_format(ContentFormat::Json);
        mock.create_typed(&admin(), n, &CreateOptions::default())
            .await
            .expect("create node");
        mock
    }

    fn watch_on(mock: &MockClient) -> MockWatchHandle {
        let (tx, rx) = MockWatchStream::pair();
        mock.enqueue_watch(rx);
        tx
    }

    async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    /// F-255: the first read returns the Node as listed and the watch
    /// resumes from the list's resourceVersion, so the podCIDR assignment
    /// that follows (here after a bookmark and another Node's event) is
    /// delivered by the watch: never missed, and no GET poll.
    #[tokio::test]
    async fn the_first_pod_cidr_assignment_is_never_missed() {
        let mock = seeded(&node("n", &[])).await;
        let tx = watch_on(&mock);
        let w = Arc::new(NodeCidrsWatch::new(mock.clone(), admin(), "n".to_owned()));
        assert_eq!(w.read().await, Some(Vec::new()), "the current state first");
        let listed = mock.current_revision().to_string();
        let next = {
            let w = Arc::clone(&w);
            tokio::spawn(async move { w.read().await })
        };
        assert!(tx.push_event(ClientWatchEvent::bookmark(listed.clone())));
        let other = node("other", &["10.9.0.0/24"]);
        assert!(tx.push_event(ClientWatchEvent::Modified(raw(&other, "90"))));
        let assigned = node("n", &["10.42.3.0/24", "fd00:42:7::/64"]);
        assert!(tx.push_event(ClientWatchEvent::Modified(raw(&assigned, "91"))));
        let got = within("the assignment", next).await.expect("join");
        assert_eq!(
            got,
            Some(cidrs(&["10.42.3.0/24", "fd00:42:7::/64"])),
            "the first podCIDR assignment must be delivered by the watch"
        );
        assert_eq!(w.resume_rv().await, "91");
        let calls = mock.recorded_calls();
        let verbs: Vec<MockVerb> = calls.iter().map(|c| c.verb).collect();
        assert!(!verbs.contains(&MockVerb::Get), "no GET poll: {verbs:?}");
        assert_eq!(
            verbs.iter().filter(|v| **v == MockVerb::Watch).count(),
            1,
            "one watch: {verbs:?}"
        );
        drop((tx, listed));
    }

    /// F-255 (audit2 r2): a Node not registered yet reads as absent
    /// (`None`: held, as the GET's 404 was), not as registered without
    /// podCIDRs; its registration is a change even without podCIDRs, seen
    /// on the watch (no poll).
    #[tokio::test]
    async fn an_unregistered_node_reads_as_absent_until_it_registers() {
        let mock = MockClient::with_format(ContentFormat::Json);
        let tx = watch_on(&mock);
        let w = Arc::new(NodeCidrsWatch::new(mock.clone(), admin(), "n".to_owned()));
        assert_eq!(
            w.read().await,
            None,
            "a Node not registered yet must read as absent, not as registered without podCIDRs"
        );
        let next = {
            let w = Arc::clone(&w);
            tokio::spawn(async move { w.read().await })
        };
        assert!(tx.push_event(ClientWatchEvent::Added(raw(&node("n", &[]), "50"))));
        assert_eq!(
            within("the registration", next).await.expect("join"),
            Some(Vec::new()),
            "its registration is a change, even without podCIDRs"
        );
        let verbs: Vec<MockVerb> = mock.recorded_calls().iter().map(|c| c.verb).collect();
        assert!(!verbs.contains(&MockVerb::Get), "no GET poll: {verbs:?}");
    }

    /// F-255: a watch that ends is a failed read (the learner backs off)
    /// and the next read re-opens it from the last resourceVersion; `410
    /// Gone` relists and returns podCIDRs assigned during the outage; the
    /// watch then resumes from the relist.
    #[tokio::test]
    async fn the_watch_survives_a_stream_end_and_410_gone() {
        let mock = seeded(&node("n", &[])).await;
        let tx1 = watch_on(&mock);
        let w = NodeCidrsWatch::new(mock.clone(), admin(), "n".to_owned());
        assert_eq!(w.read().await, Some(Vec::new()));
        let listed = w.resume_rv().await;
        tx1.close();
        assert_eq!(
            within("the ended watch", w.read()).await,
            None,
            "a watch that ended must be reported as a failed read"
        );
        assert_eq!(w.resume_rv().await, listed, "re-opened from where it was");

        let tx2 = watch_on(&mock);
        let assigned = node("n", &["10.42.3.0/24"]);
        mock.update_typed(&admin(), &assigned, &UpdateOptions::default())
            .await
            .expect("assign podCIDRs during the outage");
        assert!(tx2.push_event(ClientWatchEvent::error(Status::expired("compacted"))));
        assert_eq!(
            within("the relist", w.read()).await,
            Some(cidrs(&["10.42.3.0/24"])),
            "a 410 Gone must relist and return the podCIDRs assigned meanwhile"
        );
        assert_eq!(
            w.resume_rv().await,
            mock.current_revision().to_string(),
            "the watch resumes from the relist"
        );

        let tx3 = watch_on(&mock);
        assert!(tx3.push_event(ClientWatchEvent::Modified(raw(&assigned, "95"))));
        assert!(tx3.push_event(ClientWatchEvent::Deleted(raw(&assigned, "96"))));
        let next = within("the third watch", w.read()).await;
        assert_eq!(
            next, None,
            "unchanged is skipped; a deleted Node reads as absent"
        );
        assert_eq!(w.resume_rv().await, "96");
        drop((tx2, tx3));
    }
}
