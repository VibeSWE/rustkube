//! Owned, dependency-free mirrors of the `core/v1` scheduling fields.
//!
//! `rk-scheduler` translates `rk_api_core::{Pod, Node}` into these inputs
//! (resolving `resource.Quantity` into **milli-units**), and the kernel
//! compiles them into interned [`crate::PodInfo`] / [`crate::NodeInfo`].
//!
//! # Resource amounts
//!
//! Every resource amount is an **`i128`** in *milli-units* (exact
//! `Quantity` value rounded up to `1m`): `cpu: 250m` is `250`, `memory: 1Gi`
//! is `1_073_741_824_000`. `i128` keeps `9Pi` and `10Pi` (whose milli values
//! exceed `i64::MAX`) distinct. The kernel aggregates exactly in milli-units
//! per pod and converts non-CPU resources to whole units (`Quantity.Value()`,
//! rounded up); CPU stays in exact `i128` milli-units (never narrowed into
//! `i64`, so a `10Pi` CPU request never fits a `9Pi` CPU node). Every
//! per-pod / per-node amount must lie in `0..=`[`crate::MAX_AMOUNT`]; node
//! aggregates are `i128` so add/remove of any number of pods is exact.
//!
//! Negative and out-of-range (`> MAX_AMOUNT`) amounts are rejected at the
//! kernel boundary
//! ([`crate::ClusterSnapshot::compile_pod`] / [`crate::ClusterSnapshot::upsert_node`]
//! return [`crate::ErrorKind::InvalidInput`]).

/// `(name, milli-units)` resource list (`v1.ResourceList`).
pub type ResourceList = Vec<(String, i128)>;

/// Converts a whole-unit amount (bytes, devices, pods) into milli-units.
#[inline]
#[must_use]
#[allow(clippy::cast_lossless)] // `i128::from` is not `const`; widening is lossless.
pub const fn units(v: i64) -> i128 {
    (v as i128) * 1000
}

/// One container's scheduling-relevant fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContainerInput {
    /// `resources.requests` (milli-units).
    pub requests: ResourceList,
    /// `status.containerStatuses[].allocatedResources` (in-place resize,
    /// KEP-1287): the kernel accounts `max(spec, allocated, status)` per
    /// resource so lowering a running pod's spec request before the kubelet
    /// actuates the resize never over-commits its node.
    pub allocated: ResourceList,
    /// `status.containerStatuses[].resources.requests` (actuated requests).
    pub status_requests: ResourceList,
    /// `ports[]` with `hostPort > 0` (others are ignored by the kernel).
    pub host_ports: Vec<HostPortInput>,
    /// `restartPolicy: Always` on an init container (KEP-753 sidecar).
    pub sidecar: bool,
}

/// One `containerPort` with a host port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostPortInput {
    /// `hostIP` (`""` means `0.0.0.0`).
    pub host_ip: String,
    /// `protocol` (`""` means `TCP`).
    pub protocol: String,
    /// `hostPort` (`<= 0` is ignored).
    pub host_port: i32,
}

/// `v1.Taint`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaintInput {
    /// Taint key.
    pub key: String,
    /// Taint value.
    pub value: String,
    /// `NoSchedule` / `PreferNoSchedule` / `NoExecute`.
    pub effect: String,
}

/// `v1.Toleration`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TolerationInput {
    /// Key (`""` with `Exists` tolerates every key).
    pub key: String,
    /// `Equal` (default when `""`) or `Exists`.
    pub operator: String,
    /// Value (ignored for `Exists`).
    pub value: String,
    /// Effect (`""` tolerates every effect).
    pub effect: String,
}

/// `{key, operator, values}` requirement (label selector or node selector).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequirementInput {
    /// Label key (or field key for `matchFields`).
    pub key: String,
    /// `In`, `NotIn`, `Exists`, `DoesNotExist`, `Gt`, `Lt`.
    pub operator: String,
    /// Values.
    pub values: Vec<String>,
}

impl RequirementInput {
    /// Builds a requirement.
    #[must_use]
    pub fn new(key: &str, operator: &str, values: &[&str]) -> Self {
        Self {
            key: key.to_owned(),
            operator: operator.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }
    }
}

/// `metav1.LabelSelector` (a `None` selector selects nothing).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LabelSelectorInput {
    /// `matchLabels`.
    pub match_labels: Vec<(String, String)>,
    /// `matchExpressions` (`In`, `NotIn`, `Exists`, `DoesNotExist`).
    pub match_expressions: Vec<RequirementInput>,
}

impl LabelSelectorInput {
    /// Selector with `matchLabels` only.
    #[must_use]
    pub fn labels(pairs: &[(&str, &str)]) -> Self {
        Self {
            match_labels: owned_pairs(pairs),
            match_expressions: Vec::new(),
        }
    }

    /// Adds a `matchExpressions` requirement.
    #[must_use]
    pub fn with_expr(mut self, key: &str, operator: &str, values: &[&str]) -> Self {
        self.match_expressions
            .push(RequirementInput::new(key, operator, values));
        self
    }
}

/// `v1.NodeSelectorTerm`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeSelectorTermInput {
    /// `matchExpressions` over node labels.
    pub match_expressions: Vec<RequirementInput>,
    /// `matchFields` (only `metadata.name` is supported upstream).
    pub match_fields: Vec<RequirementInput>,
}

impl NodeSelectorTermInput {
    /// Term with a single `matchExpressions` requirement.
    #[must_use]
    pub fn expr(key: &str, operator: &str, values: &[&str]) -> Self {
        Self {
            match_expressions: vec![RequirementInput::new(key, operator, values)],
            match_fields: Vec::new(),
        }
    }
}

/// `v1.PodAffinityTerm`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodAffinityTermInput {
    /// `labelSelector` (`None` selects nothing).
    pub label_selector: Option<LabelSelectorInput>,
    /// `namespaces`.
    pub namespaces: Vec<String>,
    /// `namespaceSelector` (`None` with empty `namespaces` means "this pod's namespace").
    pub namespace_selector: Option<LabelSelectorInput>,
    /// `topologyKey`.
    pub topology_key: String,
    /// `matchLabelKeys`. Merged into `label_selector` **once at admission**
    /// ([`PodInput::admit_match_label_keys`]); ignored by the kernel.
    pub match_label_keys: Vec<String>,
    /// `mismatchLabelKeys`. Merged into `label_selector` once at admission;
    /// ignored by the kernel.
    pub mismatch_label_keys: Vec<String>,
}

impl PodAffinityTermInput {
    /// Term selecting `labels` within the pod's own namespace.
    #[must_use]
    pub fn new(topology_key: &str, selector: LabelSelectorInput) -> Self {
        Self {
            label_selector: Some(selector),
            topology_key: topology_key.to_owned(),
            ..Self::default()
        }
    }
}

/// Required + preferred `podAffinity` or `podAntiAffinity`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodAffinityInput {
    /// `requiredDuringSchedulingIgnoredDuringExecution`.
    pub required: Vec<PodAffinityTermInput>,
    /// `preferredDuringSchedulingIgnoredDuringExecution` as `(weight, term)`.
    pub preferred: Vec<(i32, PodAffinityTermInput)>,
}

impl PodAffinityInput {
    /// `true` when no term is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.required.is_empty() && self.preferred.is_empty()
    }
}

/// `v1.TopologySpreadConstraint`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TopologySpreadInput {
    /// `maxSkew`.
    pub max_skew: i32,
    /// `topologyKey`.
    pub topology_key: String,
    /// `DoNotSchedule` or `ScheduleAnyway`.
    pub when_unsatisfiable: String,
    /// `labelSelector` (`None` selects nothing).
    pub label_selector: Option<LabelSelectorInput>,
    /// `minDomains` (`None` means 1).
    pub min_domains: Option<i32>,
    /// `nodeAffinityPolicy` (`Honor` default / `Ignore`).
    pub node_affinity_policy: Option<String>,
    /// `nodeTaintsPolicy` (`Ignore` default / `Honor`).
    pub node_taints_policy: Option<String>,
    /// `matchLabelKeys`.
    pub match_label_keys: Vec<String>,
}

/// Owned mirror of the scheduling-relevant `v1.Node` fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeInput {
    /// `metadata.name`.
    pub name: String,
    /// `metadata.labels`.
    pub labels: Vec<(String, String)>,
    /// `spec.taints`.
    pub taints: Vec<TaintInput>,
    /// `spec.unschedulable`.
    pub unschedulable: bool,
    /// `status.allocatable` (milli-units).
    pub allocatable: ResourceList,
    /// F-326: why the scheduler holds this Node, if it does
    /// ([`NodeHold`]). Not a Node field.
    pub hold: NodeHold,
}

/// F-326: a scheduler-side hold on a Node. A held Node is no candidate for
/// any Pod (an unconditional Filter rejection no toleration, nomination or
/// `spec.nodeName` bypasses, unresolvable by preemption); the Node, its
/// labels and its Pods still count for every cluster-wide plugin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NodeHold {
    /// Not held.
    #[default]
    None,
    /// The scheduler awaits this Node's Lease renewal
    /// ([`crate::FailReason::NodeLeaseNotRenewed`]).
    LeaseNotRenewed,
    /// The scheduler's own Node, held until the in-process kubelet
    /// registers ([`crate::FailReason::NodeLocalKubeletPending`]).
    LocalKubeletPending,
}

impl NodeHold {
    /// The Filter rejection of this hold; `None` when not held.
    #[must_use]
    pub const fn reason(self) -> Option<crate::FailReason> {
        match self {
            Self::None => None,
            Self::LeaseNotRenewed => Some(crate::FailReason::NodeLeaseNotRenewed),
            Self::LocalKubeletPending => Some(crate::FailReason::NodeLocalKubeletPending),
        }
    }
}

impl NodeInput {
    /// Node with `cpu_milli` / `memory_bytes` / `pods` allocatable and a
    /// `kubernetes.io/hostname` label.
    #[must_use]
    pub fn new(name: &str, cpu_milli: i64, memory_bytes: i64, pods: i64) -> Self {
        Self {
            name: name.to_owned(),
            labels: vec![("kubernetes.io/hostname".to_owned(), name.to_owned())],
            taints: Vec::new(),
            unschedulable: false,
            hold: NodeHold::None,
            allocatable: vec![
                ("cpu".to_owned(), i128::from(cpu_milli)),
                ("memory".to_owned(), units(memory_bytes)),
                ("pods".to_owned(), units(pods)),
            ],
        }
    }

    /// Adds (or replaces) a label.
    #[must_use]
    pub fn label(mut self, key: &str, value: &str) -> Self {
        self.labels.retain(|(k, _)| k != key);
        self.labels.push((key.to_owned(), value.to_owned()));
        self
    }

    /// Adds a taint.
    #[must_use]
    pub fn taint(mut self, key: &str, value: &str, effect: &str) -> Self {
        self.taints.push(TaintInput {
            key: key.to_owned(),
            value: value.to_owned(),
            effect: effect.to_owned(),
        });
        self
    }

    /// Sets an allocatable amount (milli-units).
    #[must_use]
    pub fn allocatable(mut self, name: &str, milli: i128) -> Self {
        self.allocatable.retain(|(k, _)| k != name);
        self.allocatable.push((name.to_owned(), milli));
        self
    }

    /// Sets [`Self::hold`].
    #[must_use]
    pub fn hold(mut self, v: NodeHold) -> Self {
        self.hold = v;
        self
    }

    /// Sets `spec.unschedulable`.
    #[must_use]
    pub fn unschedulable(mut self, v: bool) -> Self {
        self.unschedulable = v;
        self
    }
}

/// `v1.PreemptionPolicy` (`PreemptLowerPriority` default, or `Never`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PreemptionPolicy {
    /// Preempt lower-priority pods when unschedulable (Kubernetes default).
    #[default]
    PreemptLowerPriority = 0,
    /// Never preempt other pods.
    Never = 1,
}

const _: () = assert!(core::mem::size_of::<PreemptionPolicy>() == 1);

impl PreemptionPolicy {
    /// Parses `v1.PreemptionPolicy` (`"Never"` -> [`Self::Never`], anything
    /// else / unset -> [`Self::PreemptLowerPriority`]).
    #[must_use]
    pub fn parse(s: Option<&str>) -> Self {
        match s {
            Some("Never") => Self::Never,
            _ => Self::PreemptLowerPriority,
        }
    }
}

/// Owned mirror of the scheduling-relevant `policy/v1` `PodDisruptionBudget`
/// fields used by `DefaultPreemption`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PdbInput {
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.name`.
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
    /// `spec.selector` (`None` selects nothing).
    pub selector: Option<LabelSelectorInput>,
    /// `status.disruptionsAllowed`.
    pub disruptions_allowed: i32,
    /// `status.disruptedPods` keys (pod names already processed by the
    /// eviction API; never counted again as violations).
    pub disrupted_pods: Vec<String>,
}

impl PdbInput {
    /// Builds a PDB selecting `selector` in `namespace/name` with
    /// `disruptions_allowed`.
    #[must_use]
    pub fn new(
        namespace: &str,
        name: &str,
        selector: LabelSelectorInput,
        disruptions_allowed: i32,
    ) -> Self {
        Self {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
            uid: format!("pdb-{namespace}-{name}"),
            selector: Some(selector),
            disruptions_allowed,
            disrupted_pods: Vec::new(),
        }
    }

    /// `namespace/name` cache key.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}/{}", self.namespace, self.name)
    }
}

/// Owned mirror of the scheduling-relevant `v1.Pod` fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodInput {
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.name`.
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
    /// `metadata.labels`.
    pub labels: Vec<(String, String)>,
    /// `metadata.deletionTimestamp != nil`.
    pub terminating: bool,
    /// `status.conditions` has `DisruptionTarget=True` with reason
    /// `PreemptionByScheduler` (upstream `podTerminatingByPreemption` when
    /// also `terminating`).
    pub preempted_by_scheduler: bool,
    /// Mirror (static) pod (`kubernetes.io/config.mirror` annotation): never
    /// a preemption victim (deleting it is futile; the kubelet recreates it).
    pub mirror: bool,
    /// `spec.nodeName` (binding target for bound pods; `NodeName` filter input
    /// for pods being scheduled).
    pub node_name: String,
    /// `spec.priority` (`0` when unset).
    pub priority: i32,
    /// `spec.preemptionPolicy` (`PreemptLowerPriority` when unset).
    pub preemption_policy: PreemptionPolicy,
    /// `status.startTime` as Unix epoch seconds (`None` when unset / not yet
    /// started — treated as the latest start time during preemption tie-breaks).
    pub start_time_secs: Option<i64>,
    /// `status.nominatedNodeName` (preemption nomination; `""` when unset).
    pub nominated_node_name: String,
    /// `spec.containers`.
    pub containers: Vec<ContainerInput>,
    /// `spec.initContainers` (sidecars flagged).
    pub init_containers: Vec<ContainerInput>,
    /// `spec.resources.requests` (pod-level resources, KEP-2837).
    pub pod_requests: ResourceList,
    /// Pod-level `max(status.allocatedResources, status.resources.requests)`
    /// (pod-level in-place resize); max'd into `pod_requests`.
    pub status_pod_requests: ResourceList,
    /// `spec.overhead`.
    pub overhead: ResourceList,
    /// `spec.nodeSelector`.
    pub node_selector: Vec<(String, String)>,
    /// `spec.affinity.nodeAffinity.required...nodeSelectorTerms` (`Some(vec![])`
    /// selects no node).
    pub required_node_affinity: Option<Vec<NodeSelectorTermInput>>,
    /// `spec.affinity.nodeAffinity.preferred...` as `(weight, preference)`.
    pub preferred_node_affinity: Vec<(i32, NodeSelectorTermInput)>,
    /// `spec.tolerations`.
    pub tolerations: Vec<TolerationInput>,
    /// `spec.affinity.podAffinity`.
    pub pod_affinity: PodAffinityInput,
    /// `spec.affinity.podAntiAffinity`.
    pub pod_anti_affinity: PodAffinityInput,
    /// `spec.topologySpreadConstraints`.
    pub topology_spread: Vec<TopologySpreadInput>,
    /// Upstream `helper.DefaultSelector(pod, services, rcs, rss, sss)`: the
    /// merged selector of the Services selecting this pod and its controller
    /// (RC / ReplicaSet / StatefulSet). When the pod has no explicit
    /// `topologySpreadConstraints` and this selector is non-empty, the kernel
    /// applies the upstream system-default `ScheduleAnyway` constraints
    /// (`kubernetes.io/hostname` maxSkew 3, `topology.kubernetes.io/zone`
    /// maxSkew 5; `podtopologyspread/common.go`).
    pub default_spread_selector: Option<LabelSelectorInput>,
}

impl PodInput {
    /// Pod `namespace/name` with one empty app container.
    #[must_use]
    pub fn new(namespace: &str, name: &str) -> Self {
        Self {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
            uid: format!("uid-{namespace}-{name}"),
            containers: vec![ContainerInput::default()],
            ..Self::default()
        }
    }

    /// Adds (or replaces) a label.
    #[must_use]
    pub fn label(mut self, key: &str, value: &str) -> Self {
        self.labels.retain(|(k, _)| k != key);
        self.labels.push((key.to_owned(), value.to_owned()));
        self
    }

    /// Sets `spec.nodeName`.
    #[must_use]
    pub fn on_node(mut self, node: &str) -> Self {
        node.clone_into(&mut self.node_name);
        self
    }

    /// Sets `spec.priority`.
    #[must_use]
    pub fn priority(mut self, p: i32) -> Self {
        self.priority = p;
        self
    }

    /// Sets `spec.preemptionPolicy`.
    #[must_use]
    pub fn preemption_policy(mut self, policy: PreemptionPolicy) -> Self {
        self.preemption_policy = policy;
        self
    }

    /// Sets `status.startTime` (Unix epoch seconds).
    #[must_use]
    pub fn start_time(mut self, secs: i64) -> Self {
        self.start_time_secs = Some(secs);
        self
    }

    /// Marks the pod terminating because the scheduler preempted it
    /// (`deletionTimestamp` + `DisruptionTarget=True/PreemptionByScheduler`).
    #[must_use]
    pub fn terminating_by_preemption(mut self) -> Self {
        self.terminating = true;
        self.preempted_by_scheduler = true;
        self
    }

    /// Marks the pod as a mirror (static) pod.
    #[must_use]
    pub fn mirror(mut self) -> Self {
        self.mirror = true;
        self
    }

    /// Sets `status.nominatedNodeName`.
    #[must_use]
    pub fn nominated_on(mut self, node: &str) -> Self {
        node.clone_into(&mut self.nominated_node_name);
        self
    }

    /// Adds a CPU (milli) + memory (bytes) request to the first app container.
    #[must_use]
    pub fn request(self, cpu_milli: i64, memory_bytes: i64) -> Self {
        self.request_res("cpu", i128::from(cpu_milli))
            .request_res("memory", units(memory_bytes))
    }

    /// Adds a request (milli-units) to the first app container.
    #[must_use]
    pub fn request_res(mut self, name: &str, milli: i128) -> Self {
        if self.containers.is_empty() {
            self.containers.push(ContainerInput::default());
        }
        if let Some(c) = self.containers.first_mut() {
            c.requests.retain(|(k, _)| k != name);
            c.requests.push((name.to_owned(), milli));
        }
        self
    }

    /// Adds a host port to the first app container.
    #[must_use]
    pub fn host_port(mut self, host_ip: &str, protocol: &str, port: i32) -> Self {
        if self.containers.is_empty() {
            self.containers.push(ContainerInput::default());
        }
        if let Some(c) = self.containers.first_mut() {
            c.host_ports.push(HostPortInput {
                host_ip: host_ip.to_owned(),
                protocol: protocol.to_owned(),
                host_port: port,
            });
        }
        self
    }

    /// Adds a toleration.
    #[must_use]
    pub fn toleration(mut self, key: &str, operator: &str, value: &str, effect: &str) -> Self {
        self.tolerations.push(TolerationInput {
            key: key.to_owned(),
            operator: operator.to_owned(),
            value: value.to_owned(),
            effect: effect.to_owned(),
        });
        self
    }

    /// Adds a `spec.nodeSelector` entry.
    #[must_use]
    pub fn node_selector(mut self, key: &str, value: &str) -> Self {
        self.node_selector.push((key.to_owned(), value.to_owned()));
        self
    }

    /// Adds a topology spread constraint.
    #[must_use]
    pub fn spread(
        mut self,
        max_skew: i32,
        topology_key: &str,
        when_unsatisfiable: &str,
        selector: LabelSelectorInput,
    ) -> Self {
        self.topology_spread.push(TopologySpreadInput {
            max_skew,
            topology_key: topology_key.to_owned(),
            when_unsatisfiable: when_unsatisfiable.to_owned(),
            label_selector: Some(selector),
            ..TopologySpreadInput::default()
        });
        self
    }

    /// `namespace/name` cache key.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}/{}", self.namespace, self.name)
    }

    /// Emulates the kube-apiserver's **create-time** merge of pod (anti-)
    /// affinity `matchLabelKeys` / `mismatchLabelKeys` into each term's
    /// `labelSelector` (`key In (value)` / `key NotIn (value)` for every key
    /// present in `self.labels`; `pkg/registry/core/pod/strategy.go`).
    ///
    /// Neither the kernel nor `rk-scheduler` ever calls this on a stored
    /// pod: both consume the admitted `labelSelector` verbatim (the apiserver
    /// merged the keys once at creation), so a later label update on a
    /// running pod — or a scheduler restart — can neither weaken nor
    /// contradict its admitted (anti-)affinity. It exists for admission-side
    /// callers and tests that build pods as the apiserver would store them.
    /// Idempotent requirement duplicates are harmless.
    pub fn admit_match_label_keys(&mut self) {
        let labels = &self.labels;
        // Cold admission path; operator strings hoisted out of the loops.
        let (op_in, op_not_in) = (String::from("In"), String::from("NotIn"));
        let merge = |t: &mut PodAffinityTermInput| {
            let Some(sel) = t.label_selector.as_mut() else {
                return;
            };
            for (keys, op) in [
                (&t.match_label_keys, &op_in),
                (&t.mismatch_label_keys, &op_not_in),
            ] {
                for key in keys {
                    if let Some((_, v)) = labels.iter().rev().find(|(k, _)| k == key) {
                        let req = RequirementInput {
                            key: key.clone(),
                            operator: op.clone(),
                            values: vec![v.clone()],
                        };
                        if !sel.match_expressions.contains(&req) {
                            sel.match_expressions.push(req);
                        }
                    }
                }
            }
        };
        for aff in [&mut self.pod_affinity, &mut self.pod_anti_affinity] {
            aff.required.iter_mut().for_each(&merge);
            aff.preferred.iter_mut().for_each(|(_, t)| merge(t));
        }
    }

    /// `true` when any pod (anti-)affinity term carries `matchLabelKeys` or
    /// `mismatchLabelKeys` (needs [`Self::admit_match_label_keys`]).
    #[must_use]
    pub fn has_affinity_label_keys(&self) -> bool {
        [&self.pod_affinity, &self.pod_anti_affinity]
            .iter()
            .any(|a| {
                a.required
                    .iter()
                    .chain(a.preferred.iter().map(|(_, t)| t))
                    .any(|t| !t.match_label_keys.is_empty() || !t.mismatch_label_keys.is_empty())
            })
    }
}

fn owned_pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}
