//! `networking.k8s.io/v1` NetworkPolicy compiler (upstream v1.37.3 semantics).
//!
//! * A pod is *isolated* for a direction when at least one policy in its
//!   namespace selects it (`spec.podSelector`) and lists that direction in
//!   `policyTypes`. An isolated pod accepts only traffic that some selecting
//!   policy's rule allows (rules are additive, never deny).
//! * `policyTypes` absent: `Ingress`, plus `Egress` when egress rules exist
//!   (`SetDefaults_NetworkPolicy`).
//! * A rule with no `from`/`to` matches every peer; a rule with no `ports`
//!   matches every protocol and port. A direction listed with no rules is a
//!   default deny.
//! * Peers: `podSelector` alone selects pods in the policy's namespace;
//!   `namespaceSelector` alone selects every pod of matching namespaces; both
//!   select matching pods in matching namespaces; `ipBlock` matches the CIDR
//!   minus its `except` prefixes.
//! * Ports: numeric ports (with optional `endPort` range), a protocol without
//!   a port (all ports of that protocol), and named ports. An ingress named
//!   port resolves on the selected (destination) pod; an egress named port
//!   resolves on each destination pod, so it only ever matches pod IPs.
//! * Host-network pods are never selected and never matched as pod peers.
//!
//! Connection-tracking return traffic (established/related) and node-local
//! traffic are allowed by the renderer, not here.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rk_api_meta::generated::meta_v1::LabelSelector;
use rk_api_networking::networking_v1::{NetworkPolicy, NetworkPolicyPeer, NetworkPolicyPort};

use crate::cidr::Cidr;
use crate::input::{NamespaceInfo, PodInfo, Protocol};

/// What a rule entry matches on the far side of the connection.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerMatch {
    /// Any address.
    Any,
    /// One pod IP.
    Addr(IpAddr),
    /// An `ipBlock`: inside `cidr` and outside every `except` prefix.
    Block {
        /// Allowed prefix.
        cidr: Cidr,
        /// Carved-out prefixes.
        except: Vec<Cidr>,
    },
}

impl PeerMatch {
    /// True when `ip` matches.
    #[must_use]
    pub fn matches(&self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Addr(a) => *a == ip,
            Self::Block { cidr, except } => {
                cidr.contains(ip) && !except.iter().any(|e| e.contains(ip))
            }
        }
    }
}

/// An inclusive L4 port range for one protocol (`0..=65535` = all ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    /// Protocol.
    pub protocol: Protocol,
    /// First port.
    pub first: u16,
    /// Last port (inclusive).
    pub last: u16,
}

impl PortRange {
    /// True when `protocol`/`port` is inside the range.
    #[must_use]
    pub fn matches(&self, protocol: Protocol, port: u16) -> bool {
        self.protocol == protocol && (self.first..=self.last).contains(&port)
    }
}

/// One allowed (peer, port) combination.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Allow {
    /// Far-side address match.
    pub peer: PeerMatch,
    /// `None`: every protocol and port (including ICMP).
    pub ports: Option<PortRange>,
}

impl Allow {
    /// True when traffic with far-side `ip` and `protocol`/`port` matches.
    #[must_use]
    pub fn matches(&self, ip: IpAddr, protocol: Protocol, port: u16) -> bool {
        self.peer.matches(ip) && self.ports.is_none_or(|r| r.matches(protocol, port))
    }
}

/// Per-direction outcome for one pod.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Isolation {
    /// No policy isolates the pod: all traffic allowed.
    #[default]
    Open,
    /// Isolated: only the listed (sorted, deduplicated) entries are allowed.
    Isolated(Vec<Allow>),
}

impl Isolation {
    /// Whether traffic with far-side `ip` and `protocol`/`port` is allowed.
    #[must_use]
    pub fn allows(&self, ip: IpAddr, protocol: Protocol, port: u16) -> bool {
        match self {
            Self::Open => true,
            Self::Isolated(list) => list.iter().any(|a| a.matches(ip, protocol, port)),
        }
    }
}

/// Compiled rules for one selected-or-not pod in scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodRules {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Pod IPs the rules apply to.
    pub ips: Vec<IpAddr>,
    /// Ingress (far side = source).
    pub ingress: Isolation,
    /// Egress (far side = destination).
    pub egress: Isolation,
}

/// A policy the compiler could not fully apply (API validation normally
/// prevents these; they are surfaced as metrics/events by the agent).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    /// `namespace/name` of the policy.
    pub policy: String,
    /// What was wrong.
    pub detail: String,
}

/// Which pods to compile rules for.
#[derive(Clone, Copy, Debug)]
pub enum Scope<'a> {
    /// Every pod (oracle/tests).
    All,
    /// Pods whose `spec.nodeName` equals this node.
    Node(&'a str),
}

/// Compiler output: rules for every non-host-network pod in scope, sorted by
/// `(namespace, name)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Compiled {
    /// Per-pod rules.
    pub pods: Vec<PodRules>,
    /// Problems found while compiling.
    pub issues: Vec<Issue>,
    /// NetworkPolicy objects given to [`compile`] (valid or not), cluster-wide
    /// whatever the [`Scope`]; zero means no pod can be selected anywhere.
    pub policies: usize,
}

impl Compiled {
    /// Reference verdict for `src -> dst` (both pod IPs or any address):
    /// egress of the source pod (if in scope) and ingress of the destination
    /// pod (if in scope) must both allow it.
    #[must_use]
    pub fn allows(&self, src: IpAddr, dst: IpAddr, protocol: Protocol, port: u16) -> bool {
        let by_ip = |ip: IpAddr| self.pods.iter().find(|p| p.ips.contains(&ip));
        let egress_ok = by_ip(src).is_none_or(|p| p.egress.allows(dst, protocol, port));
        let ingress_ok = by_ip(dst).is_none_or(|p| p.ingress.allows(src, protocol, port));
        egress_ok && ingress_ok
    }
}

/// A resolved peer, before port expansion.
enum Peer {
    Any,
    Pods(Vec<usize>),
    Block(Cidr, Vec<Cidr>),
}

/// A port entry, before named-port resolution.
enum PortSpec {
    All,
    Range(PortRange),
    Named(String, Protocol),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Ingress,
    Egress,
}

struct RuleIr {
    peers: Vec<Peer>,
    ports: Vec<PortSpec>,
}

struct PolicyIr<'p> {
    namespace: &'p str,
    selector: &'p LabelSelector,
    ingress: Option<Vec<RuleIr>>,
    egress: Option<Vec<RuleIr>>,
}

struct Ctx<'a> {
    pods: &'a [PodInfo],
    namespaces: BTreeMap<&'a str, &'a NamespaceInfo>,
    issues: Vec<Issue>,
}

impl Ctx<'_> {
    fn issue(&mut self, np: &NetworkPolicy, detail: String) {
        let m = &np.metadata;
        self.issues.push(Issue {
            policy: format!("{}/{}", m.namespace, m.name),
            detail,
        });
    }

    fn resolve_peer(&mut self, np: &NetworkPolicy, peer: &NetworkPolicyPeer) -> Option<Peer> {
        if let Some(b) = &peer.ip_block {
            let Some(cidr) = Cidr::parse(&b.cidr) else {
                self.issue(np, format!("invalid ipBlock cidr {:?}", b.cidr));
                return None;
            };
            let mut except = Vec::with_capacity(b.except.len());
            for e in &b.except {
                let Some(c) = Cidr::parse(e) else {
                    // Dropping an `except` would widen the allow: drop the peer.
                    self.issue(np, format!("invalid ipBlock except {e:?}"));
                    return None;
                };
                except.push(c);
            }
            return Some(Peer::Block(cidr, except));
        }
        if peer.pod_selector.is_none() && peer.namespace_selector.is_none() {
            self.issue(np, "peer selects nothing".to_owned());
            return None;
        }
        for sel in [&peer.pod_selector, &peer.namespace_selector]
            .into_iter()
            .flatten()
        {
            if let Err(e) = sel.validate() {
                self.issue(np, format!("invalid selector: {e}"));
                return None;
            }
        }
        let mut hits = Vec::new();
        for (i, pod) in self.pods.iter().enumerate() {
            if pod.host_network {
                continue;
            }
            let ns_ok = match peer.namespace_selector.as_deref() {
                None => pod.namespace == np.metadata.namespace,
                Some(nsel) => match self.namespaces.get(pod.namespace.as_str()) {
                    Some(ns) => nsel.matches(&ns.labels).unwrap_or(false),
                    None => nsel
                        .matches(&NamespaceInfo::synthesized(&pod.namespace).labels)
                        .unwrap_or(false),
                },
            };
            let pod_ok = ns_ok
                && peer
                    .pod_selector
                    .as_deref()
                    .is_none_or(|ps| ps.matches(&pod.labels).unwrap_or(false));
            if pod_ok {
                hits.push(i);
            }
        }
        Some(Peer::Pods(hits))
    }

    fn resolve_port(&mut self, np: &NetworkPolicy, p: &NetworkPolicyPort) -> Option<PortSpec> {
        let Some(protocol) = Protocol::from_api(p.protocol.as_deref()) else {
            self.issue(np, format!("unsupported protocol {:?}", p.protocol));
            return None;
        };
        let Some(port) = &p.port else {
            return Some(PortSpec::Range(PortRange {
                protocol,
                first: 0,
                last: u16::MAX,
            }));
        };
        if let Some(n) = port.as_int() {
            let first = u16::try_from(n).ok().filter(|v| *v != 0);
            let last = match p.end_port {
                None => first,
                Some(e) => u16::try_from(e)
                    .ok()
                    .filter(|e| first.is_some_and(|f| *e >= f)),
            };
            return match (first, last) {
                (Some(first), Some(last)) => Some(PortSpec::Range(PortRange {
                    protocol,
                    first,
                    last,
                })),
                _ => {
                    self.issue(np, format!("invalid port {n} endPort {:?}", p.end_port));
                    None
                }
            };
        }
        let name = port
            .as_str()
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_default();
        Some(PortSpec::Named(name, protocol))
    }

    fn rule(
        &mut self,
        np: &NetworkPolicy,
        peers: &[NetworkPolicyPeer],
        ports: &[NetworkPolicyPort],
    ) -> RuleIr {
        let peers = if peers.is_empty() {
            vec![Peer::Any]
        } else {
            peers
                .iter()
                .filter_map(|p| self.resolve_peer(np, p))
                .collect()
        };
        let ports = if ports.is_empty() {
            vec![PortSpec::All]
        } else {
            ports
                .iter()
                .filter_map(|p| self.resolve_port(np, p))
                .collect()
        };
        RuleIr { peers, ports }
    }

    fn policy<'p>(&mut self, np: &'p NetworkPolicy) -> Option<PolicyIr<'p>> {
        let spec = &np.spec;
        if let Err(e) = spec.pod_selector.validate() {
            self.issue(np, format!("invalid podSelector: {e}"));
            return None;
        }
        let (ing, eg) = if spec.policy_types.is_empty() {
            (true, !spec.egress.is_empty())
        } else {
            let has = |t: &str| spec.policy_types.iter().any(|x| x == t);
            (has("Ingress"), has("Egress"))
        };
        let ingress = ing.then(|| {
            spec.ingress
                .iter()
                .map(|r| self.rule(np, &r.from, &r.ports))
                .collect()
        });
        let egress = eg.then(|| {
            spec.egress
                .iter()
                .map(|r| self.rule(np, &r.to, &r.ports))
                .collect()
        });
        Some(PolicyIr {
            namespace: &np.metadata.namespace,
            selector: &spec.pod_selector,
            ingress,
            egress,
        })
    }
}

fn expand(pods: &[PodInfo], target: &PodInfo, dir: Dir, rule: &RuleIr, out: &mut Vec<Allow>) {
    for peer in &rule.peers {
        for spec in &rule.ports {
            let ports = match spec {
                PortSpec::All => None,
                PortSpec::Range(r) => Some(*r),
                PortSpec::Named(name, proto) if dir == Dir::Ingress => {
                    let Some(p) = target.resolve_named(name, *proto) else {
                        continue;
                    };
                    Some(PortRange {
                        protocol: *proto,
                        first: p,
                        last: p,
                    })
                }
                PortSpec::Named(name, proto) => {
                    expand_named_egress(pods, peer, name, *proto, out);
                    continue;
                }
            };
            match peer {
                Peer::Any => out.push(Allow {
                    peer: PeerMatch::Any,
                    ports,
                }),
                Peer::Pods(ix) => {
                    for pod in ix.iter().filter_map(|i| pods.get(*i)) {
                        out.extend(pod.ips.iter().map(|ip| Allow {
                            peer: PeerMatch::Addr(*ip),
                            ports,
                        }));
                    }
                }
                Peer::Block(cidr, except) => out.push(Allow {
                    peer: PeerMatch::Block {
                        cidr: *cidr,
                        except: except.clone(),
                    },
                    ports,
                }),
            }
        }
    }
}

/// Egress named port: one `Addr` entry per destination pod IP that the peer
/// matches and that exposes `name`/`proto`.
fn expand_named_egress(
    pods: &[PodInfo],
    peer: &Peer,
    name: &str,
    proto: Protocol,
    out: &mut Vec<Allow>,
) {
    let mut push = |pod: &PodInfo, ip_ok: &dyn Fn(IpAddr) -> bool| {
        if pod.host_network {
            return;
        }
        let Some(port) = pod.resolve_named(name, proto) else {
            return;
        };
        for ip in pod.ips.iter().copied().filter(|ip| ip_ok(*ip)) {
            out.push(Allow {
                peer: PeerMatch::Addr(ip),
                ports: Some(PortRange {
                    protocol: proto,
                    first: port,
                    last: port,
                }),
            });
        }
    };
    match peer {
        Peer::Any => pods.iter().for_each(|p| push(p, &|_| true)),
        Peer::Pods(ix) => ix
            .iter()
            .filter_map(|i| pods.get(*i))
            .for_each(|p| push(p, &|_| true)),
        Peer::Block(cidr, except) => {
            // Upstream parity (F-190, closed): kube-network-policies' evaluateEgress checks
            // evaluatePorts(rule.Ports, dstPod, ...) against the pod at the destination IP
            // whatever the peer type, so an ipBlock peer + named port allows such a pod.
            let m = PeerMatch::Block {
                cidr: *cidr,
                except: except.clone(),
            };
            pods.iter().for_each(|p| push(p, &|ip| m.matches(ip)));
        }
    }
}

/// Compiles `policies` against the current pods and namespaces.
///
/// Cost is `O(selected pods × rules × peers)`; callers recompile on any
/// relevant change and diff the output.
#[must_use]
pub fn compile(
    policies: &[NetworkPolicy],
    pods: &[PodInfo],
    namespaces: &[NamespaceInfo],
    scope: Scope<'_>,
) -> Compiled {
    let mut ctx = Ctx {
        pods,
        namespaces: namespaces.iter().map(|n| (n.name.as_str(), n)).collect(),
        issues: Vec::new(),
    };
    let irs: Vec<PolicyIr<'_>> = policies.iter().filter_map(|np| ctx.policy(np)).collect();
    let mut out = Vec::new();
    for pod in pods {
        if pod.host_network {
            continue;
        }
        if let Scope::Node(n) = scope
            && pod.node_name != n
        {
            continue;
        }
        let (mut ingress, mut egress): (Option<Vec<Allow>>, Option<Vec<Allow>>) = (None, None);
        for ir in irs.iter().filter(|ir| ir.namespace == pod.namespace) {
            if !ir.selector.matches(&pod.labels).unwrap_or(false) {
                continue;
            }
            if let Some(list) = &ir.ingress {
                let dst = ingress.get_or_insert_with(Vec::new);
                list.iter()
                    .for_each(|r| expand(pods, pod, Dir::Ingress, r, dst));
            }
            if let Some(list) = &ir.egress {
                let dst = egress.get_or_insert_with(Vec::new);
                list.iter()
                    .for_each(|r| expand(pods, pod, Dir::Egress, r, dst));
            }
        }
        let finish = |v: Option<Vec<Allow>>| match v {
            None => Isolation::Open,
            Some(mut list) => {
                list.sort();
                list.dedup();
                Isolation::Isolated(list)
            }
        };
        out.push(PodRules {
            namespace: pod.namespace.clone(),
            name: pod.name.clone(),
            ips: pod.ips.clone(),
            ingress: finish(ingress),
            egress: finish(egress),
        });
    }
    out.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    Compiled {
        pods: out,
        issues: ctx.issues,
        policies: policies.len(),
    }
}
