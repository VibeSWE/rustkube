//! The bounded in-memory two-sample store behind every rate.
//!
//! Each series (one node, or one `(namespace, pod, container)` on a node)
//! keeps only its previous and current cumulative CPU reading plus the
//! latest working set. The CPU rate is
//! `Δcpu_ns × 10⁹ / Δt_ns` nanocores in `u128` (no overflow, no float),
//! reported with `window = Δt` and `timestamp = t_curr` — metrics-server's
//! model. A counter that went backwards or a changed
//! `container_start_time_seconds` (a restart) drops the previous reading, so
//! a reset never produces a wrapped-around rate: the series reports nothing
//! until its next sample. A repeated or older sample timestamp (a kubelet
//! answering from its stats cache) is never recorded: an identical repeat
//! of the stored reading (counter, working set and start time) still counts
//! as read in that scrape, an older or a conflicting one does not (and
//! makes its pod incomplete for the scrape).
//!
//! **Scrape validation** (metrics-server's `decode.go` /
//! `checkContainerMetrics`):
//!
//! * A scrape whose parser dropped container series
//!   ([`ResourceSample::truncated`]) is rejected whole: which pods it omitted
//!   cannot be known, so nothing of it is ingested.
//! * Completeness is per pod and per scrape: when any container of a pod
//!   lacks CPU or memory, carries a sample timestamp too far in the future,
//!   or cannot be tracked (container cap), *none* of that pod's containers
//!   are recorded from that scrape and the pod is not reported until a
//!   complete scrape. A container listed only by its
//!   `container_start_time_seconds` (the kubelet could read neither its CPU
//!   nor its memory) makes its pod incomplete the same way. A container
//!   whose reading the series rejects (older than, or conflicting with, the
//!   stored one) also makes its pod incomplete for that scrape. Every
//!   container of a reported pod was accepted from the same (the node's
//!   latest) scrape — a stale reading of a sidecar is never summed with a
//!   fresh reading of its sibling.
//! * Sample timestamps more than [`MAX_FORWARD_SKEW`] after the scrape's
//!   wall time are rejected, a stored reading that is that far ahead of
//!   the current scrape (the clock was corrected backwards) is discarded,
//!   so a forward clock jump never freezes a series, and a stored reading
//!   that far ahead of the read time is never served as a rate.
//!
//! Nothing here is persisted: the store is plain process memory, rebuilt by
//! scraping after a restart (zero storage / WAL writes by construction).

use std::collections::BTreeMap;
use std::ops::Bound;
use std::time::Duration;

use crate::prom::{ContainerKey, ResourceSample};

/// How far a sample timestamp may be ahead of the scrape's wall time.
pub const MAX_FORWARD_SKEW: Duration = Duration::from_secs(60);
const MAX_FORWARD_SKEW_NS: u64 = 60_000_000_000;
const _: () = assert!(MAX_FORWARD_SKEW.as_secs() * 1_000_000_000 == MAX_FORWARD_SKEW_NS);

/// One computed usage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    /// CPU rate (nanocores).
    pub cpu_nanocores: u64,
    /// Working set (bytes).
    pub memory_bytes: u64,
    /// Timestamp of the newer sample (Unix nanoseconds).
    pub timestamp_ns: u64,
    /// Distance between the two samples (nanoseconds, > 0).
    pub window_ns: u64,
}

/// A node's usage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeUsage {
    /// Node name.
    pub name: String,
    /// Usage.
    pub usage: Usage,
}

/// A container's usage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerUsage {
    /// Container name.
    pub name: String,
    /// Usage.
    pub usage: Usage,
}

/// A pod's usage: every one of its containers was read in the same
/// complete scrape and has a rate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodUsage {
    /// Namespace.
    pub namespace: String,
    /// Pod name.
    pub name: String,
    /// Earliest container timestamp (Unix nanoseconds), as metrics-server's
    /// `pkg/storage/pod.go`.
    pub timestamp_ns: u64,
    /// The window of the container with the earliest timestamp
    /// (nanoseconds).
    pub window_ns: u64,
    /// Containers, sorted by name.
    pub containers: Vec<ContainerUsage>,
}

impl PodUsage {
    /// Summed CPU (nanocores) and memory (bytes) of the containers.
    #[must_use]
    pub fn totals(&self) -> (u64, u64) {
        self.containers.iter().fold((0, 0), |(c, m), x| {
            (
                c.saturating_add(x.usage.cpu_nanocores),
                m.saturating_add(x.usage.memory_bytes),
            )
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Point {
    cpu_ns: u64,
    ts_ns: u64,
}

/// Two readings of one cumulative counter + the latest gauge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Series {
    prev: Option<Point>,
    curr: Option<Point>,
    memory_bytes: u64,
    start_ns: Option<u64>,
    /// The node scrape (`NodeState::seq`) that last recorded this series.
    seen: u64,
}

impl Series {
    /// Records a reading taken at `ts_ns` during a scrape at wall time
    /// `wall_ns` (the caller rejected `ts_ns` beyond the forward skew).
    ///
    /// Returns `true` when the reading is now the series' current one: it
    /// was accepted as newer, or it repeats the stored reading exactly (a
    /// kubelet stats cache: same counter, working set and start time).
    /// Returns `false` when it was rejected — older than the stored reading,
    /// or at the same timestamp with a different counter / working set /
    /// start time — so the caller must not treat the series as read in this
    /// scrape (the stored working set is never published as this scrape's).
    #[must_use]
    pub(crate) fn observe(
        &mut self,
        cpu_ns: u64,
        ts_ns: u64,
        memory_bytes: u64,
        start_ns: Option<u64>,
        wall_ns: u64,
    ) -> bool {
        // A stored reading dated well after this scrape's wall time was
        // taken before a backwards clock correction: it would make every
        // later (correct) reading look old forever, so start over.
        if self
            .curr
            .is_some_and(|c| c.ts_ns > wall_ns.saturating_add(MAX_FORWARD_SKEW_NS))
        {
            self.prev = None;
            self.curr = None;
        }
        if let Some(c) = self.curr {
            if ts_ns < c.ts_ns {
                return false;
            }
            if ts_ns == c.ts_ns {
                let same_start = start_ns.is_none() || start_ns == self.start_ns;
                return c.cpu_ns == cpu_ns && self.memory_bytes == memory_bytes && same_start;
            }
        }
        let restarted = matches!((self.start_ns, start_ns), (Some(a), Some(b)) if a != b);
        let went_back = self.curr.is_some_and(|c| cpu_ns < c.cpu_ns);
        self.prev = if restarted || went_back {
            None
        } else {
            self.curr
        };
        self.curr = Some(Point { cpu_ns, ts_ns });
        self.memory_bytes = memory_bytes;
        if start_ns.is_some() {
            self.start_ns = start_ns;
        }
        true
    }

    /// The rate between the two readings, unless the window is empty,
    /// longer than `max_window_ns`, the newer reading is older than
    /// `max_window_ns` at `now_ns`, or it is dated more than
    /// [`MAX_FORWARD_SKEW`] after `now_ns` (taken before the wall clock was
    /// corrected backwards: never served as a current sample).
    pub(crate) fn rate(&self, now_ns: u64, max_window_ns: u64) -> Option<Usage> {
        let (p, c) = (self.prev?, self.curr?);
        let window_ns = c.ts_ns.checked_sub(p.ts_ns)?;
        if window_ns == 0 || window_ns > max_window_ns {
            return None;
        }
        if c.ts_ns > now_ns.saturating_add(MAX_FORWARD_SKEW_NS) {
            return None;
        }
        if now_ns.saturating_sub(c.ts_ns) > max_window_ns {
            return None;
        }
        let delta = c.cpu_ns.checked_sub(p.cpu_ns)?;
        let nanocores = u128::from(delta) * 1_000_000_000 / u128::from(window_ns);
        Some(Usage {
            cpu_nanocores: u64::try_from(nanocores).unwrap_or(u64::MAX),
            memory_bytes: self.memory_bytes,
            timestamp_ns: c.ts_ns,
            window_ns,
        })
    }
}

/// One node's series.
#[derive(Debug, Default)]
pub(crate) struct NodeState {
    node: Series,
    containers: BTreeMap<ContainerKey, Series>,
    /// Whether the last scrape succeeded (a node scraped successfully at
    /// least once has `scraped`).
    scraped: bool,
    /// Successful scrapes ingested so far (the `seen` of the latest).
    seq: u64,
    /// The refresh round that last finished scraping this node.
    settled_round: u64,
    /// Wall times of the two latest successful scrapes (`(prev, last)`).
    ok_ns: (Option<u64>, Option<u64>),
    last_error: Option<String>,
}

/// Every tracked node.
#[derive(Debug, Default)]
pub(crate) struct Store {
    nodes: BTreeMap<String, NodeState>,
}

/// A reading's timestamp, unless it is beyond the forward skew of `wall_ns`.
fn checked_ts(ts: Option<u64>, wall_ns: u64) -> Option<u64> {
    let ts = ts.unwrap_or(wall_ns);
    (ts <= wall_ns.saturating_add(MAX_FORWARD_SKEW_NS)).then_some(ts)
}

/// Pre-validated container reading extracted outside the global store write lock.
pub(crate) struct PreparedContainer {
    key: ContainerKey,
    reading: Option<(u64, u64, u64)>,
    start_ns: Option<u64>,
}

/// Contiguous range `[start, end)` in [`PreparedScrape::containers`] belonging
/// to a single `(namespace, pod)`, with per-pod completeness pre-checked.
struct PodSpan {
    start: usize,
    end: usize,
    usable: bool,
}

/// Pre-validated scrape computed outside the global [`Store`] write lock so
/// ingestion under the lock avoids redundant per-pod set allocations and
/// `ContainerKey` `String` clones.
pub(crate) struct PreparedScrape {
    truncated: bool,
    scrape_error: bool,
    node_reading: Option<(u64, u64, u64)>,
    containers: Vec<PreparedContainer>,
    pods: Vec<PodSpan>,
}

impl PreparedScrape {
    /// Validates pod completeness and timestamp skew outside the store lock,
    /// taking ownership of `sample` so `ContainerKey` strings can be moved on
    /// first sight without cloning.
    pub(crate) fn from_sample(sample: ResourceSample, scrape_ts_ns: u64) -> Self {
        if sample.truncated {
            return Self {
                truncated: true,
                scrape_error: sample.scrape_error,
                node_reading: None,
                containers: Vec::new(),
                pods: Vec::new(),
            };
        }

        let node_reading = match (
            sample.node.cpu_ns,
            sample.node.memory_bytes,
            checked_ts(sample.node.cpu_ts_ns, scrape_ts_ns),
        ) {
            (Some(cpu), Some(mem), Some(ts)) => Some((cpu, ts, mem)),
            _ => None,
        };

        let mut containers = Vec::with_capacity(sample.containers.len());
        let mut pods: Vec<PodSpan> = Vec::new();
        for (key, p) in sample.containers {
            let reading = match (
                p.usage.cpu_ns,
                p.usage.memory_bytes,
                checked_ts(p.usage.cpu_ts_ns, scrape_ts_ns),
            ) {
                (Some(cpu), Some(mem), Some(ts)) => Some((cpu, ts, mem)),
                _ => None,
            };
            let idx = containers.len();
            let same_pod = containers
                .last()
                .is_some_and(|prev: &PreparedContainer| {
                    prev.key.namespace == key.namespace && prev.key.pod == key.pod
                });
            if same_pod {
                if let Some(span) = pods.last_mut() {
                    span.end = idx.saturating_add(1);
                    if reading.is_none() {
                        span.usable = false;
                    }
                }
            } else {
                pods.push(PodSpan {
                    start: idx,
                    end: idx.saturating_add(1),
                    usable: reading.is_some(),
                });
            }
            containers.push(PreparedContainer {
                key,
                reading,
                start_ns: p.start_ns,
            });
        }

        Self {
            truncated: false,
            scrape_error: sample.scrape_error,
            node_reading,
            containers,
            pods,
        }
    }
}

impl Store {
    /// Drops nodes no source scrapes anymore.
    pub(crate) fn retain_nodes(&mut self, live: impl Fn(&str) -> bool) {
        self.nodes.retain(|n, _| live(n));
    }

    /// Records a failed scrape of `node` (its readings are kept; they age
    /// out through the `max_window` staleness bound).
    pub(crate) fn scrape_failed(&mut self, node: &str, err: String) {
        // A tracked node's name is never copied again (once per node, not
        // per scrape).
        if let Some(st) = self.nodes.get_mut(node) {
            st.last_error = Some(err);
            return;
        }
        self.nodes.entry(node.to_owned()).or_default().last_error = Some(err);
    }

    /// Marks `node` as done for refresh `round` (success or failure).
    pub(crate) fn settle(&mut self, node: &str, round: u64) {
        if let Some(st) = self.nodes.get_mut(node) {
            st.settled_round = st.settled_round.max(round);
            return;
        }
        let st = self.nodes.entry(node.to_owned()).or_default();
        st.settled_round = st.settled_round.max(round);
    }

    /// Whether `node` finished refresh `round` (or a later one).
    pub(crate) fn settled(&self, node: &str, round: u64) -> bool {
        self.nodes
            .get(node)
            .is_some_and(|s| s.settled_round >= round)
    }

    /// Ingests one successful scrape of `node`, taken at wall time
    /// `scrape_ts_ns` (series without their own timestamp use it), per the
    /// module's validation rules. Containers absent from the scrape are
    /// pruned; at most `max_containers` are tracked. Returns `false` when
    /// the scrape was rejected whole (truncated).
    #[cfg(test)]
    pub(crate) fn ingest(
        &mut self,
        node: &str,
        scrape_ts_ns: u64,
        sample: &ResourceSample,
        max_containers: usize,
    ) -> bool {
        let prepared = PreparedScrape::from_sample(sample.clone(), scrape_ts_ns);
        self.ingest_prepared(node, scrape_ts_ns, prepared, max_containers)
    }

    /// Ingests a pre-validated [`PreparedScrape`] under the store write lock.
    ///
    /// Pod completeness and timestamp skew were validated outside the lock;
    /// steady-state scrapes perform zero `String` or `BTreeSet` allocations
    /// while holding the lock, and newly observed containers move their
    /// [`ContainerKey`] directly without cloning.
    pub(crate) fn ingest_prepared(
        &mut self,
        node: &str,
        scrape_ts_ns: u64,
        prepared: PreparedScrape,
        max_containers: usize,
    ) -> bool {
        if prepared.truncated {
            self.scrape_failed(
                node,
                "scrape rejected: the exposition has more container series than the parse limit"
                    .to_owned(),
            );
            return false;
        }
        // The node name and existing container keys are never copied again:
        // a steady-state scrape (every node, every interval, under the
        // store write lock) allocates no keys.
        let st = match self.nodes.get_mut(node) {
            Some(st) => st,
            None => self.nodes.entry(node.to_owned()).or_default(),
        };
        st.scraped = true;
        st.seq += 1;
        st.ok_ns = (st.ok_ns.1, Some(scrape_ts_ns));
        let seq = st.seq;
        st.last_error = prepared
            .scrape_error
            .then(|| "kubelet reported scrape_error 1".to_owned());
        if let Some((cpu, ts, mem)) = prepared.node_reading {
            if st.node.observe(cpu, ts, mem, None, scrape_ts_ns) {
                st.node.seen = seq;
            }
        }

        // Both `st.containers` and `prepared.containers` are sorted in
        // ascending `ContainerKey` order, so pruning runs in O(N + M).
        let mut cursor = 0usize;
        st.containers.retain(|k, _| {
            while prepared.containers.get(cursor).is_some_and(|c| &c.key < k) {
                cursor = cursor.saturating_add(1);
            }
            prepared.containers.get(cursor).is_some_and(|c| &c.key == k)
        });

        let mut tracked = st.containers.len();
        let mut containers_iter = prepared.containers.into_iter();
        let mut consumed = 0usize;

        for span in prepared.pods {
            let count = span.end.saturating_sub(span.start);
            // Collect this pod's owned container entries (small: typically 1-4).
            let mut pod_items: Vec<PreparedContainer> = Vec::with_capacity(count);
            for _ in 0..count {
                if let Some(item) = containers_iter.next() {
                    pod_items.push(item);
                }
            }
            consumed = consumed.saturating_add(count);

            let mut all_have_room = true;
            for c in &pod_items {
                let room = st.containers.contains_key(&c.key) || {
                    let fits = tracked < max_containers;
                    tracked += usize::from(fits);
                    fits
                };
                if !room {
                    all_have_room = false;
                }
            }
            if !span.usable || !all_have_room {
                continue;
            }

            if pod_items.len() == 1 {
                if let Some(c) = pod_items.into_iter().next() {
                    if let Some((cpu, ts, mem)) = c.reading {
                        if let Some(s) = st.containers.get_mut(&c.key) {
                            if s.observe(cpu, ts, mem, c.start_ns, scrape_ts_ns) {
                                s.seen = seq;
                            }
                        } else {
                            let mut s = Series::default();
                            if s.observe(cpu, ts, mem, c.start_ns, scrape_ts_ns) {
                                s.seen = seq;
                            }
                            st.containers.insert(c.key, s);
                        }
                    }
                }
                continue;
            }

            let mut all_accepted = true;
            // Track keys of containers in this pod so we can mark `seen = seq`
            // iff every container in the pod was accepted.
            let mut mark_keys: Vec<Option<ContainerKey>> = Vec::with_capacity(pod_items.len());
            for c in pod_items {
                let Some((cpu, ts, mem)) = c.reading else {
                    all_accepted = false;
                    continue;
                };
                let accepted = if let Some(s) = st.containers.get_mut(&c.key) {
                    let ok = s.observe(cpu, ts, mem, c.start_ns, scrape_ts_ns);
                    mark_keys.push(Some(c.key));
                    ok
                } else {
                    let mut s = Series::default();
                    let ok = s.observe(cpu, ts, mem, c.start_ns, scrape_ts_ns);
                    // Only clone the key if we'll actually need a second lookup,
                    // or store it via index; cloning on first sight of multi-container
                    // pods only happens once per container lifetime.
                    if ok && all_accepted {
                        mark_keys.push(Some(c.key.clone()));
                    } else {
                        mark_keys.push(None);
                    }
                    st.containers.insert(c.key, s);
                    ok
                };
                if !accepted {
                    all_accepted = false;
                }
            }
            if all_accepted {
                for key in mark_keys.into_iter().flatten() {
                    if let Some(s) = st.containers.get_mut(&key) {
                        s.seen = seq;
                    }
                }
            }
        }
        let _ = consumed;
        true
    }

    /// Whether a successfully scraped node still lacks a node-level rate.
    pub(crate) fn node_without_rate(&self, node: &str, now_ns: u64, max_window_ns: u64) -> bool {
        self.nodes
            .get(node)
            .is_some_and(|n| n.scraped && n.node.rate(now_ns, max_window_ns).is_none())
    }

    /// Whether any node has a current node-level rate.
    pub(crate) fn any_node_rate(&self, now_ns: u64, max_window_ns: u64) -> bool {
        self.nodes
            .values()
            .any(|n| n.node.rate(now_ns, max_window_ns).is_some())
    }

    /// Whether any node's two latest successful scrapes are current: both
    /// within `max_window_ns` of each other, the latest within
    /// `max_window_ns` of `now_ns` (and not far after it). Every complete
    /// pod on such a node has a rate, so a pod list missing a pod is the
    /// truth, not a cold store — independent of node-level rates.
    pub(crate) fn any_warm_scrape(&self, now_ns: u64, max_window_ns: u64) -> bool {
        self.nodes.values().any(|n| match n.ok_ns {
            (Some(prev), Some(last)) => {
                last.saturating_sub(prev) <= max_window_ns
                    && now_ns.saturating_sub(last) <= max_window_ns
                    && last <= now_ns.saturating_add(MAX_FORWARD_SKEW_NS)
            }
            _ => false,
        })
    }

    /// `(nodes, container series)` tracked.
    pub(crate) fn tracked(&self) -> (usize, usize) {
        (
            self.nodes.len(),
            self.nodes.values().map(|n| n.containers.len()).sum(),
        )
    }

    /// The last scrape error per node.
    pub(crate) fn errors(&self) -> BTreeMap<String, String> {
        self.nodes
            .iter()
            .filter_map(|(n, s)| s.last_error.clone().map(|e| (n.clone(), e)))
            .collect()
    }

    pub(crate) fn node(&self, name: &str, now_ns: u64, max_window_ns: u64) -> Option<NodeUsage> {
        let st = self.nodes.get(name)?;
        Some(NodeUsage {
            name: name.to_owned(),
            usage: st.node.rate(now_ns, max_window_ns)?,
        })
    }

    pub(crate) fn nodes(&self, now_ns: u64, max_window_ns: u64) -> Vec<NodeUsage> {
        self.nodes
            .iter()
            .filter_map(|(name, st)| {
                Some(NodeUsage {
                    name: name.clone(),
                    usage: st.node.rate(now_ns, max_window_ns)?,
                })
            })
            .collect()
    }

    /// Pods of `namespace` (`None`: all), optionally only `name`, sorted by
    /// `(namespace, name)`. A pod is reported only when every one of its
    /// containers was recorded by the node's latest scrape and has a rate;
    /// a pod seen on several nodes (a stale node entry) reports its newest
    /// reading.
    pub(crate) fn pods(
        &self,
        namespace: Option<&str>,
        name: Option<&str>,
        now_ns: u64,
        max_window_ns: u64,
    ) -> Vec<PodUsage> {
        let start = namespace.map(|ns| ContainerKey {
            namespace: ns.to_owned(),
            pod: name.unwrap_or("").to_owned(),
            container: String::new(),
        });
        let mut out: BTreeMap<(String, String), PodUsage> = BTreeMap::new();
        for st in self.nodes.values() {
            st.collect_pods(
                namespace,
                name,
                start.as_ref(),
                now_ns,
                max_window_ns,
                &mut out,
            );
        }
        out.into_iter().map(with_key).collect()
    }

    /// Pod `namespace/name` exactly as `node`'s latest scrape reports it
    /// (the completeness rules of [`Self::pods`]): a reading of the same
    /// `(namespace, name)` cached on another node — e.g. a deleted pod
    /// whose replacement was scheduled elsewhere — is never returned.
    pub(crate) fn pod_on_node(
        &self,
        node: &str,
        namespace: &str,
        name: &str,
        now_ns: u64,
        max_window_ns: u64,
    ) -> Option<PodUsage> {
        let start = ContainerKey {
            namespace: namespace.to_owned(),
            pod: name.to_owned(),
            container: String::new(),
        };
        let mut out: BTreeMap<(String, String), PodUsage> = BTreeMap::new();
        self.nodes.get(node)?.collect_pods(
            Some(namespace),
            Some(name),
            Some(&start),
            now_ns,
            max_window_ns,
            &mut out,
        );
        out.into_iter().next().map(with_key)
    }
}

/// A pod collected by [`NodeState::collect_pods`] with the namespace and
/// name it was keyed by moved back in.
fn with_key(((namespace, name), pod): ((String, String), PodUsage)) -> PodUsage {
    PodUsage {
        namespace,
        name,
        ..pod
    }
}

impl NodeState {
    /// Adds this node's complete pods matching the filters to `out`,
    /// keeping the newer reading of a pod already there. The namespace and
    /// name move into the key (left empty in the value, never copied):
    /// readers restore them with [`with_key`].
    fn collect_pods(
        &self,
        namespace: Option<&str>,
        name: Option<&str>,
        start: Option<&ContainerKey>,
        now_ns: u64,
        max_window_ns: u64,
        out: &mut BTreeMap<(String, String), PodUsage>,
    ) {
        let mut cur: Option<(PodUsage, bool)> = None;
        let mut flush = |cur: &mut Option<(PodUsage, bool)>| {
            if let Some((mut pod, complete)) = cur.take() {
                if !complete || pod.containers.is_empty() {
                    return;
                }
                let key = (
                    core::mem::take(&mut pod.namespace),
                    core::mem::take(&mut pod.name),
                );
                match out.get(&key) {
                    Some(old) if old.timestamp_ns >= pod.timestamp_ns => {}
                    _ => {
                        out.insert(key, pod);
                    }
                }
            }
        };
        let mut visit = |k: &ContainerKey, s: &Series| {
            let same = cur
                .as_ref()
                .is_some_and(|(p, _)| p.namespace == k.namespace && p.name == k.pod);
            if !same {
                flush(&mut cur);
                cur = Some((
                    PodUsage {
                        namespace: k.namespace.clone(),
                        name: k.pod.clone(),
                        timestamp_ns: 0,
                        window_ns: 0,
                        containers: Vec::new(),
                    },
                    true,
                ));
            }
            let Some((pod, complete)) = cur.as_mut() else {
                return;
            };
            if !*complete {
                return;
            }
            match s.rate(now_ns, max_window_ns).filter(|_| s.seen == self.seq) {
                Some(u) => {
                    if pod.containers.is_empty() || u.timestamp_ns < pod.timestamp_ns {
                        pod.timestamp_ns = u.timestamp_ns;
                        pod.window_ns = u.window_ns;
                    }
                    pod.containers.push(ContainerUsage {
                        name: k.container.clone(),
                        usage: u,
                    });
                }
                None => *complete = false,
            }
        };

        if let Some(start_key) = start {
            for (k, s) in self
                .containers
                .range((Bound::Included(start_key), Bound::Unbounded))
            {
                if namespace.is_some_and(|ns| k.namespace != ns)
                    || name.is_some_and(|n| k.pod != n)
                {
                    break;
                }
                visit(k, s);
            }
        } else {
            for (k, s) in &self.containers {
                if name.is_some_and(|n| n != k.pod) {
                    continue;
                }
                visit(k, s);
            }
        }
        flush(&mut cur);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prom::{ContainerPoint, UsagePoint};

    const S: u64 = 1_000_000_000;
    const W: u64 = 90 * S;
    const CAP: usize = 100;

    fn key(pod: &str, c: &str) -> ContainerKey {
        ContainerKey {
            namespace: "ns".into(),
            pod: pod.into(),
            container: c.into(),
        }
    }

    /// `(pod, container, cpu seconds, memory, own timestamp)`.
    type Row<'a> = (&'a str, &'a str, Option<u64>, Option<u64>, Option<u64>);

    fn sample(rows: &[Row<'_>]) -> ResourceSample {
        let mut out = ResourceSample {
            node: UsagePoint {
                cpu_ns: Some(1),
                cpu_ts_ns: None,
                memory_bytes: Some(1),
            },
            ..ResourceSample::default()
        };
        for &(pod, c, cpu, mem, ts) in rows {
            out.containers.insert(
                key(pod, c),
                ContainerPoint {
                    usage: UsagePoint {
                        cpu_ns: cpu.map(|v| v * S),
                        cpu_ts_ns: ts,
                        memory_bytes: mem,
                    },
                    start_ns: Some(1),
                },
            );
        }
        out
    }

    fn names(p: &PodUsage) -> Vec<&str> {
        p.containers.iter().map(|c| c.name.as_str()).collect()
    }

    #[test]
    fn rates_resets_restarts_and_staleness() {
        let mut s = Series::default();
        assert!(s.rate(0, W).is_none());
        assert!(s.observe(1_000 * S, 100 * S, 10, Some(1), 100 * S));
        assert!(s.rate(100 * S, W).is_none(), "one sample has no rate");
        // 1.5 CPU-seconds over 10 s = 150m.
        assert!(s.observe(1_000 * S + 1_500_000_000, 110 * S, 20, Some(1), 110 * S));
        let u = s.rate(110 * S, W).unwrap();
        assert_eq!(u.cpu_nanocores, 150_000_000);
        assert_eq!(
            (u.memory_bytes, u.timestamp_ns, u.window_ns),
            (20, 110 * S, 10 * S)
        );
        // A conflicting reading at the stored timestamp is rejected and
        // changes nothing; an identical repeat (stats cache) is accepted.
        assert!(!s.observe(9_999 * S, 110 * S, 99, Some(1), 110 * S));
        assert_eq!(s.rate(110 * S, W), Some(u));
        assert!(s.observe(1_000 * S + 1_500_000_000, 110 * S, 20, Some(1), 110 * S));
        assert_eq!(s.rate(110 * S, W), Some(u));
        // An older reading is rejected.
        assert!(!s.observe(1_001 * S, 105 * S, 20, Some(1), 110 * S));
        assert_eq!(s.rate(110 * S, W), Some(u));
        // A counter reset reports nothing (never a wrapped rate) ...
        assert!(s.observe(5 * S, 120 * S, 30, Some(1), 120 * S));
        assert!(s.rate(120 * S, W).is_none());
        // ... until the next sample.
        assert!(s.observe(6 * S, 130 * S, 30, Some(1), 130 * S));
        assert_eq!(s.rate(130 * S, W).unwrap().cpu_nanocores, 100_000_000);
        // A restart (new start time) with a *higher* counter still resets.
        assert!(s.observe(600 * S, 140 * S, 30, Some(2), 140 * S));
        assert!(s.rate(140 * S, W).is_none());
        assert!(s.observe(601 * S, 150 * S, 30, Some(2), 150 * S));
        assert_eq!(s.rate(150 * S, W).unwrap().cpu_nanocores, 100_000_000);
        // Stale: the newest sample is older than the bound.
        assert!(s.rate(150 * S + W + 1, W).is_none());
        // A window wider than the bound is not a current rate.
        assert!(s.observe(700 * S, 150 * S + W + 1, 30, Some(2), 150 * S + W + 1));
        assert!(s.rate(150 * S + W + 1, W).is_none());
    }

    #[test]
    fn huge_counters_never_overflow() {
        let mut s = Series::default();
        assert!(s.observe(0, 1, 0, None, 1));
        assert!(s.observe(u64::MAX, 2, 0, None, 2));
        assert_eq!(s.rate(2, W).unwrap().cpu_nanocores, u64::MAX);
    }

    #[test]
    fn new_sidecar_without_memory_omits_the_whole_pod() {
        let mut st = Store::default();
        let ok = |cpu| [("web", "app", Some(cpu), Some(100), None)];
        assert!(st.ingest("n", 10 * S, &sample(&ok(1)), CAP));
        assert!(st.ingest("n", 20 * S, &sample(&ok(2)), CAP));
        assert_eq!(names(&st.pods(None, None, 20 * S, W)[0]), ["app"]);
        // A new sidecar reports CPU but no memory: the pod is incomplete,
        // never understated as `app` alone.
        let partial = [
            ("web", "app", Some(3), Some(100), None),
            ("web", "proxy", Some(1), None, None),
        ];
        assert!(st.ingest("n", 30 * S, &sample(&partial), CAP));
        assert!(st.pods(None, None, 30 * S, W).is_empty());
        // Complete again: `proxy` needs a second reading before the pod is
        // reported, and then both come from the same scrape.
        let both = |a, b| {
            [
                ("web", "app", Some(a), Some(100), None),
                ("web", "proxy", Some(b), Some(50), None),
            ]
        };
        assert!(st.ingest("n", 40 * S, &sample(&both(4, 1)), CAP));
        assert!(st.pods(None, None, 40 * S, W).is_empty());
        assert!(st.ingest("n", 50 * S, &sample(&both(5, 2)), CAP));
        let pods = st.pods(None, None, 50 * S, W);
        assert_eq!(names(&pods[0]), ["app", "proxy"]);
        assert_eq!(pods[0].totals(), (200_000_000, 150));
    }

    #[test]
    fn a_container_dropping_memory_never_mixes_stale_and_fresh_readings() {
        let mut st = Store::default();
        let both = |a, b, mem_b| {
            [
                ("web", "app", Some(a), Some(100), None),
                ("web", "sidecar", Some(b), mem_b, None),
                ("db", "pg", Some(a), Some(7), None),
            ]
        };
        assert!(st.ingest("n", 10 * S, &sample(&both(1, 1, Some(10))), CAP));
        assert!(st.ingest("n", 20 * S, &sample(&both(2, 2, Some(10))), CAP));
        assert_eq!(st.pods(None, None, 20 * S, W).len(), 2);
        // Scrape 3: the sidecar lost its memory reading. Its previous
        // reading is still within the staleness bound, but it must not be
        // summed with the fresh `app` reading: the pod is omitted, the
        // unrelated `db` pod is still reported.
        assert!(st.ingest("n", 30 * S, &sample(&both(4, 3, None)), CAP));
        let pods = st.pods(None, None, 30 * S, W);
        assert_eq!(pods.len(), 1);
        assert_eq!(pods[0].name, "db");
        assert!(st.pods(Some("ns"), Some("web"), 30 * S, W).is_empty());
        // Scrape 4 is complete: both containers of `web` are from it.
        assert!(st.ingest("n", 40 * S, &sample(&both(6, 4, Some(10))), CAP));
        let web = st.pods(Some("ns"), Some("web"), 40 * S, W);
        assert_eq!(names(&web[0]), ["app", "sidecar"]);
        // `app` 2 -> 6 CPU-s and `sidecar` 2 -> 4 CPU-s over 20 s, both
        // between scrapes 2 and 4.
        assert_eq!(
            web[0]
                .containers
                .iter()
                .map(|c| (
                    c.usage.cpu_nanocores,
                    c.usage.timestamp_ns,
                    c.usage.window_ns
                ))
                .collect::<Vec<_>>(),
            [(200_000_000, 40 * S, 20 * S), (100_000_000, 40 * S, 20 * S)]
        );
    }

    #[test]
    fn container_cap_overflow_makes_the_pod_incomplete() {
        let mut st = Store::default();
        let rows = |cpu| {
            [
                ("a", "c1", Some(cpu), Some(1), None),
                ("b", "c1", Some(cpu), Some(1), None),
                ("b", "c2", Some(cpu), Some(1), None),
            ]
        };
        assert!(st.ingest("n", 10 * S, &sample(&rows(1)), 2));
        assert!(st.ingest("n", 20 * S, &sample(&rows(2)), 2));
        let pods = st.pods(None, None, 20 * S, W);
        assert_eq!(pods.len(), 1, "pod b does not fit whole: omitted");
        assert_eq!(pods[0].name, "a");
        // `b/c1` alone is never tracked (it would be reported without c2).
        assert_eq!(st.tracked(), (1, 1));
    }

    #[test]
    fn truncated_scrapes_are_rejected_whole() {
        let mut st = Store::default();
        let rows = |cpu| [("web", "app", Some(cpu), Some(100), None)];
        assert!(st.ingest("n", 10 * S, &sample(&rows(1)), CAP));
        assert!(st.ingest("n", 20 * S, &sample(&rows(2)), CAP));
        let before = st.pods(None, None, 20 * S, W);
        let mut t = sample(&rows(9));
        t.truncated = true;
        assert!(!st.ingest("n", 30 * S, &t, CAP));
        assert!(st.errors()["n"].contains("rejected"));
        // Nothing of the truncated scrape was recorded.
        assert_eq!(st.pods(None, None, 30 * S, W), before);
        assert_eq!(st.node("n", 30 * S, W).unwrap().usage.timestamp_ns, 20 * S);
    }

    #[test]
    fn pod_timestamp_and_window_come_from_the_earliest_container() {
        let mut st = Store::default();
        let rows = |cpu, t_app, t_side| {
            [
                ("web", "app", Some(cpu), Some(1), Some(t_app)),
                ("web", "side", Some(cpu), Some(1), Some(t_side)),
            ]
        };
        assert!(st.ingest("n", 100 * S, &sample(&rows(1, 90 * S, 80 * S)), CAP));
        // app: window 15 s ending at 105 s; side: window 22 s ending at 102 s.
        assert!(st.ingest("n", 110 * S, &sample(&rows(2, 105 * S, 102 * S)), CAP));
        let p = &st.pods(None, None, 110 * S, W)[0];
        assert_eq!((p.timestamp_ns, p.window_ns), (102 * S, 22 * S));
    }

    #[test]
    fn future_timestamps_are_rejected_and_never_freeze_a_series() {
        let mut st = Store::default();
        let rows = |cpu, ts| [("web", "app", Some(cpu), Some(1), Some(ts))];
        assert!(st.ingest("n", 100 * S, &sample(&rows(1, 100 * S)), CAP));
        // The kubelet clock jumped an hour ahead: rejected (pod incomplete).
        assert!(st.ingest("n", 110 * S, &sample(&rows(2, 3_700 * S)), CAP));
        assert!(st.pods(None, None, 110 * S, W).is_empty());
        // Within the allowed skew is accepted.
        assert!(st.ingest("n", 120 * S, &sample(&rows(3, 120 * S + 59 * S)), CAP));
        assert_eq!(
            st.pods(None, None, 120 * S, W)[0].containers[0]
                .usage
                .window_ns,
            79 * S
        );
        // Our own clock jumped ahead (readings without timestamps use the
        // scrape time) and was corrected: the far-future reading is dropped
        // instead of hiding every later one.
        let mut node = Series::default();
        assert!(node.observe(1, 5_000 * S, 0, None, 5_000 * S));
        assert!(node.observe(2, 200 * S, 0, None, 200 * S));
        assert!(node.observe(3, 210 * S, 0, None, 210 * S));
        let u = node.rate(210 * S, W).unwrap();
        assert_eq!((u.timestamp_ns, u.window_ns), (210 * S, 10 * S));
    }

    #[test]
    fn out_of_order_sidecar_reading_never_mixes_scrapes() {
        let mut st = Store::default();
        let rows = |app, t_app, side, t_side| {
            [
                ("web", "app", Some(app), Some(1), Some(t_app)),
                ("web", "sidecar", Some(side), Some(1), Some(t_side)),
            ]
        };
        assert!(st.ingest("n", 10 * S, &sample(&rows(1, 10 * S, 1, 10 * S)), CAP));
        assert!(st.ingest("n", 20 * S, &sample(&rows(2, 20 * S, 2, 20 * S)), CAP));
        assert_eq!(st.pods(None, None, 20 * S, W)[0].timestamp_ns, 20 * S);
        // The app reads at 30 s, the sidecar answers with a reading from
        // 15 s (older than its stored 20 s one): rejected, so the pod is
        // incomplete for this scrape — never app@30 summed with the cached
        // sidecar@20.
        assert!(st.ingest("n", 30 * S, &sample(&rows(3, 30 * S, 1, 15 * S)), CAP));
        assert!(
            st.pods(None, None, 30 * S, W).is_empty(),
            "{:?}",
            st.pods(None, None, 30 * S, W)
        );
        // An identical repeat of the stored sidecar reading (a kubelet stats
        // cache) is accepted: the pod is reported, dated by its earliest
        // container (metrics-server's pod timestamp).
        assert!(st.ingest("n", 40 * S, &sample(&rows(4, 40 * S, 2, 20 * S)), CAP));
        let p = &st.pods(None, None, 40 * S, W)[0];
        assert_eq!(p.containers.len(), 2);
        assert_eq!(p.timestamp_ns, 20 * S);
    }

    #[test]
    fn start_time_only_container_makes_the_pod_incomplete() {
        let mut st = Store::default();
        let rows = |cpu, side: Option<u64>| {
            [
                ("web", "app", Some(cpu), Some(100), None),
                ("web", "sidecar", side, side, None),
            ]
        };
        assert!(st.ingest("n", 10 * S, &sample(&rows(1, Some(1))), CAP));
        assert!(st.ingest("n", 20 * S, &sample(&rows(2, Some(2))), CAP));
        assert_eq!(st.pods(None, None, 20 * S, W)[0].containers.len(), 2);
        // Both sidecar reads failed: only its start time is listed.
        assert!(st.ingest("n", 30 * S, &sample(&rows(3, None)), CAP));
        assert!(st.pods(None, None, 30 * S, W).is_empty());
    }

    /// Astra R3 P1-2: a sidecar re-reported at the cached timestamp and CPU
    /// counter but with a different working set (128 B cached, 512 B now)
    /// is a conflict, not a stats-cache repeat: rejected, and its pod is
    /// omitted instead of publishing the stale 128 B.
    #[test]
    fn equal_timestamp_with_conflicting_memory_is_rejected() {
        let mut s = Series::default();
        assert!(s.observe(5 * S, 20 * S, 128, Some(1), 20 * S));
        assert!(!s.observe(5 * S, 20 * S, 512, Some(1), 30 * S));
        assert!(
            s.observe(5 * S, 20 * S, 128, Some(1), 30 * S),
            "exact repeat"
        );

        let mut st = Store::default();
        let rows = |app, t_app, side_mem| {
            [
                ("web", "app", Some(app), Some(100), Some(t_app)),
                ("web", "sidecar", Some(2), Some(side_mem), Some(20 * S)),
            ]
        };
        let first = [
            ("web", "app", Some(1), Some(100), Some(10 * S)),
            ("web", "sidecar", Some(1), Some(128), Some(10 * S)),
        ];
        assert!(st.ingest("n", 10 * S, &sample(&first), CAP));
        assert!(st.ingest("n", 20 * S, &sample(&rows(2, 20 * S, 128)), CAP));
        assert_eq!(st.pods(None, None, 20 * S, W)[0].totals().1, 228);
        // Same sidecar timestamp and CPU counter, conflicting working set.
        assert!(st.ingest("n", 30 * S, &sample(&rows(3, 30 * S, 512)), CAP));
        assert!(
            st.pods(None, None, 30 * S, W).is_empty(),
            "stale 128 B published: {:?}",
            st.pods(None, None, 30 * S, W)
        );
        assert!(st.pod_on_node("n", "ns", "web", 30 * S, W).is_none());
        // An exact repeat (stats cache) is still accepted.
        assert!(st.ingest("n", 40 * S, &sample(&rows(4, 40 * S, 128)), CAP));
        assert_eq!(st.pods(None, None, 40 * S, W)[0].totals().1, 228);
    }

    /// Astra R3 P1-3: a node-scoped pod lookup never answers with the same
    /// `(namespace, name)` cached on another node.
    #[test]
    fn pod_on_node_never_returns_another_nodes_reading() {
        let mut st = Store::default();
        let a = |cpu| [("web", "old", Some(cpu), Some(1), None)];
        let b = |cpu| [("web", "new", Some(cpu), Some(2), None)];
        assert!(st.ingest("a", 10 * S, &sample(&a(1)), CAP));
        assert!(st.ingest("a", 20 * S, &sample(&a(2)), CAP));
        assert!(st.pod_on_node("b", "ns", "web", 20 * S, W).is_none());
        assert_eq!(names(&st.pods(None, None, 20 * S, W)[0]), ["old"]);
        assert!(st.ingest("b", 21 * S, &sample(&b(1)), CAP));
        assert!(st.pod_on_node("b", "ns", "web", 21 * S, W).is_none());
        assert!(st.ingest("b", 22 * S, &sample(&b(2)), CAP));
        let on_b = st.pod_on_node("b", "ns", "web", 22 * S, W).unwrap();
        assert_eq!(names(&on_b), ["new"]);
        let on_a = st.pod_on_node("a", "ns", "web", 22 * S, W).unwrap();
        assert_eq!(names(&on_a), ["old"]);
    }

    #[test]
    fn backward_wall_clock_never_serves_a_future_reading() {
        let mut s = Series::default();
        assert!(s.observe(1, 3_590 * S, 0, None, 3_590 * S));
        assert!(s.observe(2, 3_600 * S, 0, None, 3_600 * S));
        assert!(s.rate(3_600 * S, W).is_some());
        // The wall clock is corrected from 3600 s back to 100 s: the stored
        // 3600 s reading is refused, not served as a current sample.
        assert!(s.rate(100 * S, W).is_none());
        // Within the forward skew it is still served.
        assert!(s.rate(3_600 * S - MAX_FORWARD_SKEW_NS, W).is_some());
    }

    #[test]
    fn range_scoped_pod_queries_isolate_namespaces_and_prefixes() {
        let mut st = Store::default();
        let make = |cpu| {
            let mut out = ResourceSample {
                node: UsagePoint {
                    cpu_ns: Some(cpu * S),
                    cpu_ts_ns: None,
                    memory_bytes: Some(1),
                },
                ..ResourceSample::default()
            };
            for (ns, pod, c) in [
                ("alpha", "p1", "c1"),
                ("alpha", "p2", "c1"),
                ("alpha", "p2", "c2"),
                ("alpha-2", "p1", "c1"),
                ("beta", "p1", "c1"),
            ] {
                out.containers.insert(
                    ContainerKey {
                        namespace: ns.to_owned(),
                        pod: pod.to_owned(),
                        container: c.to_owned(),
                    },
                    ContainerPoint {
                        usage: UsagePoint {
                            cpu_ns: Some(cpu * S),
                            cpu_ts_ns: None,
                            memory_bytes: Some(64),
                        },
                        start_ns: Some(1),
                    },
                );
            }
            out
        };
        assert!(st.ingest("n1", 10 * S, &make(1), CAP));
        assert!(st.ingest("n1", 20 * S, &make(2), CAP));

        let alpha = st.pods(Some("alpha"), None, 20 * S, W);
        assert_eq!(
            alpha
                .iter()
                .map(|p| (p.namespace.as_str(), p.name.as_str(), p.containers.len()))
                .collect::<Vec<_>>(),
            vec![("alpha", "p1", 1), ("alpha", "p2", 2)]
        );
        let alpha_p2 = st.pods(Some("alpha"), Some("p2"), 20 * S, W);
        assert_eq!(alpha_p2.len(), 1);
        assert_eq!(names(&alpha_p2[0]), ["c1", "c2"]);

        let alpha2 = st.pods(Some("alpha-2"), None, 20 * S, W);
        assert_eq!(alpha2.len(), 1);
        assert_eq!(alpha2[0].namespace, "alpha-2");

        let all_p1 = st.pods(None, Some("p1"), 20 * S, W);
        assert_eq!(all_p1.len(), 3);

        assert!(st.pods(Some("alpha"), Some("missing"), 20 * S, W).is_empty());
        assert!(st.pods(Some("missing"), None, 20 * S, W).is_empty());
        assert_eq!(
            st.pod_on_node("n1", "alpha", "p2", 20 * S, W)
                .unwrap()
                .containers
                .len(),
            2
        );
    }
}
