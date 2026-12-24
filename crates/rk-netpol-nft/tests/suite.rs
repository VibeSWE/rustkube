//! Renderer + applier checks against the in-memory `nf_tables` fake: a small
//! interpreter walks the programmed forward chain for each packet and must
//! agree with [`Ruleset::verdict`] (itself checked against the compiler
//! oracle in `rk-netpol`) for random policies, across generation swaps.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use proptest::prelude::*;
use rk_api_meta::generated::meta_v1::LabelSelector;
use rk_api_meta::wellknown::IntOrString;
use rk_api_networking::networking_v1::{
    IPBlock, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer,
    NetworkPolicyPort,
};
use rk_netpol::{
    Cidr, NamedPort, NamespaceInfo, PodInfo, Protocol, Ruleset, Scope, Verdict, compile,
};
use rk_netpol_nft::render::{CT_STATE_ESTABLISHED_RELATED, NFT_CT_STATE, NFT_LOOKUP_F_INV};
use rk_netpol_nft::{CHAIN_FORWARD, NETPOL_OWNER_PREFIX, NETPOL_TABLE, NetpolApplier};
use rk_proxy_nft::wire::{
    NFT_CMP_EQ, NFT_CMP_GTE, NFT_CMP_LTE, NFT_CMP_NEQ, NFT_JUMP, NFT_META_L4PROTO,
    NFT_META_NFPROTO, NFT_PAYLOAD_NETWORK_HEADER, NFT_RETURN,
};
use rk_proxy_nft::{
    FakeNftBackend, FakeTableState, NF_ACCEPT, NF_DROP, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6,
    NftBackend, NftError, NftErrorKind, NftExpr, SetElemData,
};

// ---------------------------------------------------------------- interpreter

#[derive(Clone, Copy)]
struct Pkt {
    src: IpAddr,
    dst: IpAddr,
    l4: u8,
    dport: u16,
    ct_state: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum Out {
    Accept,
    Drop,
    Return,
}

fn addr_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn eval_chain(t: &FakeTableState, chain: &str, p: Pkt, depth: u32) -> Out {
    assert!(depth < 4, "jump loop");
    let c = t
        .chains
        .get(chain)
        .unwrap_or_else(|| panic!("missing chain {chain}"));
    'rules: for rule in &c.rules {
        let mut reg: Vec<u8> = Vec::new();
        for e in rule {
            match e {
                NftExpr::MetaLoad { key, .. } if *key == NFT_META_NFPROTO => {
                    reg = vec![if p.src.is_ipv6() {
                        NFPROTO_IPV6
                    } else {
                        NFPROTO_IPV4
                    }];
                }
                NftExpr::MetaLoad { key, .. } if *key == NFT_META_L4PROTO => reg = vec![p.l4],
                NftExpr::PayloadLoad {
                    base, offset, len, ..
                } => {
                    reg = if *base == NFT_PAYLOAD_NETWORK_HEADER {
                        let dst = matches!(offset, 16 | 24);
                        let b = addr_bytes(if dst { p.dst } else { p.src });
                        assert_eq!(b.len(), *len as usize);
                        b
                    } else {
                        assert_eq!((*offset, *len), (2, 2));
                        p.dport.to_be_bytes().to_vec()
                    };
                }
                NftExpr::CtLoad { key, .. } => {
                    assert_eq!(*key, NFT_CT_STATE);
                    reg = p.ct_state.to_ne_bytes().to_vec();
                }
                NftExpr::BitwiseMaskXor { mask, xor, .. } => {
                    for ((r, m), x) in reg.iter_mut().zip(mask).zip(xor) {
                        *r = (*r & m) ^ x;
                    }
                }
                NftExpr::Cmp { op, data, .. } => {
                    let ord = reg[..data.len()].cmp(data.as_slice());
                    let ok = match *op {
                        NFT_CMP_EQ => ord.is_eq(),
                        NFT_CMP_NEQ => ord.is_ne(),
                        NFT_CMP_GTE => ord.is_ge(),
                        NFT_CMP_LTE => ord.is_le(),
                        other => panic!("cmp op {other}"),
                    };
                    if !ok {
                        continue 'rules;
                    }
                }
                NftExpr::Lookup {
                    set, dreg, flags, ..
                } => {
                    let s = t
                        .sets
                        .get(set)
                        .unwrap_or_else(|| panic!("missing set {set}"));
                    let hit = s.elements.get(&reg[..s.spec.key_len as usize]);
                    let inv = *flags == Some(NFT_LOOKUP_F_INV);
                    match (hit, dreg) {
                        (Some(SetElemData::Verdict { code, chain }), Some(_)) => {
                            assert_eq!(*code, NFT_JUMP);
                            match eval_chain(t, chain.as_deref().unwrap(), p, depth + 1) {
                                Out::Return => continue 'rules,
                                v => return v,
                            }
                        }
                        (None, Some(_)) => continue 'rules,
                        (h, None) if h.is_some() == inv => continue 'rules,
                        _ => {}
                    }
                }
                NftExpr::Counter => {}
                NftExpr::ImmediateVerdict { code, .. } => {
                    return match *code {
                        NF_ACCEPT => Out::Accept,
                        NF_DROP => Out::Drop,
                        NFT_RETURN => Out::Return,
                        other => panic!("verdict {other:#x}"),
                    };
                }
                other => panic!("unexpected expr {other:?}"),
            }
        }
    }
    if c.hook.is_some() {
        Out::Accept
    } else {
        Out::Return
    }
}

fn kernel_verdict(fake: &FakeNftBackend, p: Pkt) -> Out {
    let st = fake.state_snapshot();
    let t = &st.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
    eval_chain(t, CHAIN_FORWARD, p, 0)
}

// ---------------------------------------------------------------- world

const NS: [&str; 2] = ["x", "y"];
const PODS: [&str; 3] = ["a", "b", "c"];
const NEW: u32 = 0x8;

fn labels(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
    kv.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Pod `ns/pod` lives on node `pod % 2` with IP `10.0.<node>.<ns*10+pod+1>`.
fn ip(n: usize, p: usize) -> IpAddr {
    format!("10.0.{}.{}", p % 2, n * 10 + p + 1)
        .parse()
        .unwrap()
}

fn world() -> (Vec<PodInfo>, Vec<NamespaceInfo>) {
    let mut pods = Vec::new();
    for (n, ns) in NS.iter().enumerate() {
        for (p, pod) in PODS.iter().enumerate() {
            pods.push(PodInfo {
                namespace: (*ns).to_owned(),
                name: (*pod).to_owned(),
                node_name: format!("node-{}", p % 2),
                labels: labels(&[("pod", pod)]),
                ips: vec![ip(n, p)],
                host_network: false,
                named_ports: vec![NamedPort {
                    name: "serve-80-tcp".into(),
                    protocol: Protocol::Tcp,
                    port: 80,
                }],
            });
        }
    }
    let nss = NS
        .iter()
        .map(|ns| NamespaceInfo {
            name: (*ns).to_owned(),
            labels: labels(&[("ns", ns)]),
        })
        .collect();
    (pods, nss)
}

/// One pod range shared by both nodes.
fn gate_cidr() -> Cidr {
    Cidr::parse("10.0.0.0/16").unwrap()
}

fn sel(kv: &[(&str, &str)]) -> Option<Box<LabelSelector>> {
    Some(Box::new(LabelSelector {
        match_labels: Some(labels(kv)),
        match_expressions: vec![],
    }))
}

fn peer(i: u8) -> NetworkPolicyPeer {
    let mut p = NetworkPolicyPeer::default();
    match i % 6 {
        0 => p.pod_selector = sel(&[("pod", "b")]),
        1 => p.namespace_selector = sel(&[("ns", "y")]),
        2 => {
            p.namespace_selector = sel(&[("ns", "x")]);
            p.pod_selector = sel(&[("pod", "c")]);
        }
        3 => {
            p.ip_block = Some(Box::new(IPBlock {
                cidr: "10.0.0.0/16".into(),
                except: vec!["10.0.1.0/28".into()],
            }));
        }
        4 => p.pod_selector = Some(Box::default()),
        _ => {
            p.ip_block = Some(Box::new(IPBlock {
                cidr: "10.0.0.12/32".into(),
                except: vec![],
            }));
        }
    }
    p
}

fn port(i: u8) -> NetworkPolicyPort {
    let (proto, port, end): (&str, Option<IntOrString>, Option<i32>) = match i % 5 {
        0 => ("TCP", Some(IntOrString::from_int(80)), None),
        1 => ("UDP", Some(IntOrString::from_int(81)), None),
        2 => ("TCP", Some(IntOrString::from_str("serve-80-tcp")), None),
        3 => ("TCP", Some(IntOrString::from_int(80)), Some(81)),
        _ => ("SCTP", None, None),
    };
    NetworkPolicyPort {
        protocol: Some(proto.into()),
        port,
        end_port: end,
    }
}

#[derive(Clone, Debug)]
struct PolicySpec {
    ns: u8,
    target: u8,
    types: u8,
    ingress: Vec<(Vec<u8>, Vec<u8>)>,
    egress: Vec<(Vec<u8>, Vec<u8>)>,
}

fn build(specs: &[PolicySpec]) -> Vec<NetworkPolicy> {
    specs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mut np = NetworkPolicy::default();
            np.metadata.namespace = NS[usize::from(s.ns % 2)].into();
            np.metadata.name = format!("p{i}");
            np.spec.pod_selector = match s.target % 3 {
                0 => LabelSelector::default(),
                1 => *sel(&[("pod", "a")]).unwrap(),
                _ => *sel(&[("pod", "b")]).unwrap(),
            };
            np.spec.policy_types = match s.types % 3 {
                0 => vec!["Ingress".into()],
                1 => vec!["Egress".into()],
                _ => vec!["Ingress".into(), "Egress".into()],
            };
            let rule = |(peers, ports): &(Vec<u8>, Vec<u8>)| {
                (
                    peers.iter().map(|p| peer(*p)).collect(),
                    ports.iter().map(|p| port(*p)).collect(),
                )
            };
            np.spec.ingress = s
                .ingress
                .iter()
                .map(|r| {
                    let (from, ports) = rule(r);
                    NetworkPolicyIngressRule { from, ports }
                })
                .collect();
            np.spec.egress = s
                .egress
                .iter()
                .map(|r| {
                    let (to, ports) = rule(r);
                    NetworkPolicyEgressRule { to, ports }
                })
                .collect();
            np
        })
        .collect()
}

fn marker() -> Vec<u8> {
    format!("{NETPOL_OWNER_PREFIX}test").into_bytes()
}

fn plan_for(node: usize, policies: &[NetworkPolicy]) -> Ruleset {
    let (pods, nss) = world();
    let name = format!("node-{node}");
    let c = compile(policies, &pods, &nss, Scope::Node(&name));
    Ruleset::plan(&c, &pods, &[gate_cidr()])
}

/// Every probe the interpreter must agree with the plan on, for `node`.
fn assert_kernel_matches_plan(fake: &FakeNftBackend, plan: &Ruleset) {
    let mut addrs: Vec<IpAddr> = (0..2).flat_map(|n| (0..3).map(move |p| ip(n, p))).collect();
    addrs
        .extend(["10.0.0.200", "10.0.1.200", "198.51.100.7"].map(|s| s.parse::<IpAddr>().unwrap()));
    let probes = [
        (Protocol::Tcp, 80),
        (Protocol::Tcp, 81),
        (Protocol::Udp, 81),
        (Protocol::Sctp, 80),
    ];
    for &src in &addrs {
        for &dst in &addrs {
            for (proto, dport) in probes {
                let pkt = Pkt {
                    src,
                    dst,
                    l4: proto.number(),
                    dport,
                    ct_state: NEW,
                };
                let want = plan.verdict(src, dst, proto, dport) == Verdict::Accept;
                let got = kernel_verdict(fake, pkt);
                assert_eq!(
                    got == Out::Accept,
                    want,
                    "{src}->{dst} {proto:?}/{dport}: kernel {got:?}, plan {:?}",
                    plan.verdict(src, dst, proto, dport)
                );
                // Return traffic of an established flow is always accepted.
                let est = Pkt {
                    ct_state: 0x2,
                    ..pkt
                };
                assert_eq!(kernel_verdict(fake, est), Out::Accept);
            }
        }
    }
}

fn rule_strategy() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    (
        prop::collection::vec(any::<u8>(), 0..3),
        prop::collection::vec(any::<u8>(), 0..3),
    )
}

fn spec_strategy() -> impl Strategy<Value = PolicySpec> {
    (
        any::<u8>(),
        any::<u8>(),
        any::<u8>(),
        prop::collection::vec(rule_strategy(), 0..3),
        prop::collection::vec(rule_strategy(), 0..3),
    )
        .prop_map(|(ns, target, types, ingress, egress)| PolicySpec {
            ns,
            target,
            types,
            ingress,
            egress,
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn programmed_ruleset_matches_plan_across_generations(
        first in prop::collection::vec(spec_strategy(), 0..4),
        second in prop::collection::vec(spec_strategy(), 0..4),
    ) {
        for node in 0..2 {
            let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
            let p1 = plan_for(node, &build(&first));
            let r1 = ap.sync(&p1).unwrap();
            assert_kernel_matches_plan(ap.backend(), &p1);
            let p2 = plan_for(node, &build(&second));
            let r2 = ap.sync(&p2).unwrap();
            assert_kernel_matches_plan(ap.backend(), &p2);
            prop_assert!(!r2.cleanup_failed);
            if p1 != p2 {
                prop_assert_eq!(r2.generation, r1.generation + 1);
            }
            // Only the live generation's objects remain.
            let st = ap.backend().state_snapshot();
            let t = &st.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
            for name in t.chains.keys().chain(t.sets.keys()) {
                if let Some(g) = rk_netpol_nft::render::generation_of(name) {
                    prop_assert_eq!(g, r2.generation, "stale object {}", name);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- applier

fn default_deny_x() -> Vec<NetworkPolicy> {
    build(&[PolicySpec {
        ns: 0,
        target: 0,
        types: 2,
        ingress: vec![],
        egress: vec![],
    }])
}

/// F-191: a cutover over one netlink datagram (here: a cluster-wide known set
/// of 20,000 pod IPs) fails as a retryable `EMSGSIZE`, names the dominant
/// term, and leaves the previous generation enforcing; a later ruleset that
/// fits is programmed normally.
#[test]
fn oversized_cutover_is_retryable_and_keeps_the_previous_generation() {
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    let small = plan_for(0, &default_deny_x());
    let first = ap.sync(&small).unwrap().generation;
    let before = ap.backend().state_snapshot();

    let mut big = small.clone();
    big.known_ips
        .extend((0..20_000u32).map(|i| IpAddr::from(std::net::Ipv4Addr::from(0x0a80_0000 + i))));
    big.known_ips.sort();
    big.known_ips.dedup();
    let e = ap.sync(&big).unwrap_err();
    assert!(rk_netpol_nft::is_cutover_too_large(&e), "{e}");
    assert!(!e.is_permanent(), "retried, not fatal: {e}");
    let msg = e.to_string();
    assert!(msg.contains("netlink datagram limit"), "{msg}");
    assert!(
        msg.contains(&format!("fail-closed set: {}", big.known_ips.len())),
        "{msg}"
    );
    assert!(msg.contains("previous generation stays enforced"), "{msg}");
    let cut = |s: &rk_proxy_nft::FakeNftState| {
        s.tables
            .get(&(NFPROTO_INET, NETPOL_TABLE.to_owned()))
            .map(|t| {
                (
                    t.chains.get(CHAIN_FORWARD).cloned(),
                    t.sets.get("known4").map(|k| k.elements.len()),
                )
            })
    };
    assert_eq!(
        cut(&ap.backend().state_snapshot()),
        cut(&before),
        "forward chain and known set unchanged: generation {first} still enforces"
    );
    assert_kernel_matches_plan(ap.backend(), &small);

    // The applier still records the enforced plan: once the cluster shrinks
    // back, syncing it is a no-op, and a resync programs a new generation.
    assert_eq!(ap.applied(), Some(&small));
    assert!(ap.sync(&small).unwrap().unchanged);
    let r = ap.resync(&small).unwrap();
    assert!(r.generation > first);
    assert_kernel_matches_plan(ap.backend(), &small);
}

/// The generation-tagged chains and sets in the netpol table.
fn generation_objects(fake: &FakeNftBackend) -> std::collections::BTreeSet<String> {
    let st = fake.state_snapshot();
    let t = &st.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
    t.chains
        .keys()
        .chain(t.sets.keys())
        .filter(|n| rk_netpol_nft::render::generation_of(n).is_some())
        .cloned()
        .collect()
}

/// `plan` with 20,000 more cluster pod IPs in its fail-closed known set: a
/// cutover over one netlink datagram.
fn oversized(plan: &Ruleset) -> Ruleset {
    let mut big = plan.clone();
    big.known_ips
        .extend((0..20_000u32).map(|i| IpAddr::from(std::net::Ipv4Addr::from(0x0a80_0000 + i))));
    big.known_ips.sort();
    big.known_ips.dedup();
    big
}

/// The forward chain and the known set: what decides every verdict.
fn enforced(fake: &FakeNftBackend) -> String {
    let st = fake.state_snapshot();
    let t = &st.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
    format!(
        "{:?} {:?}",
        t.chains.get(CHAIN_FORWARD),
        t.sets.get("known4")
    )
}

/// F-228: an oversized cutover is sized before anything is prepared, so its
/// retries (backoff up to 10 s, forever while the cluster stays large) never
/// pile up unreferenced generations in kernel memory.
#[test]
fn repeated_oversized_cutovers_leave_no_generation_behind() {
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    let small = plan_for(0, &default_deny_x());
    ap.sync(&small).unwrap();
    let live = generation_objects(ap.backend());
    let enforcing = enforced(ap.backend());
    assert!(!live.is_empty(), "the small plan has per-pod objects");
    let big = oversized(&small);
    for attempt in 1..=2 {
        let e = ap.sync(&big).unwrap_err();
        assert!(rk_netpol_nft::is_cutover_too_large(&e), "{e}");
        assert_eq!(
            generation_objects(ap.backend()),
            live,
            "oversized attempt {attempt} leaked generation-tagged objects"
        );
    }
    assert_eq!(
        enforced(ap.backend()),
        enforcing,
        "the previous generation still enforces"
    );
    assert_kernel_matches_plan(ap.backend(), &small);
}

/// `plan` with `n` more cluster pod IPs in its fail-closed known set.
fn with_extra_ips(plan: &Ruleset, n: u32) -> Ruleset {
    let mut big = plan.clone();
    big.known_ips
        .extend((0..n).map(|i| IpAddr::from(std::net::Ipv4Addr::from(0x0a80_0000 + i))));
    big.known_ips.sort();
    big.known_ips.dedup();
    big
}

/// The cutover of `plan` as generation `generation`: (pinned, unpinned)
/// wire lengths.
fn cutover_lens(plan: &Ruleset, generation: u64) -> (usize, usize) {
    let mut cut = rk_proxy_nft::NftTransaction::new();
    for op in rk_netpol_nft::render::render(plan, generation).cutover {
        cut.push(op);
    }
    (
        cut.encode(Some(7)).unwrap().wire.len(),
        cut.encode(None).unwrap().wire.len(),
    )
}

/// F-246 (rc7 Astra RC7-05): the cutover is sized exactly as it is sent,
/// pinned to a generation (an 8-byte `NFNL_BATCH_GENID` more than an
/// unpinned encoding). At the boundary, one byte over the datagram limit
/// pinned but within it unpinned, the sync fails as the retryable
/// `EMSGSIZE` before preparing anything, never as the backend's permanent
/// `InvalidInput`; a smaller ruleset then programs normally.
#[test]
fn cutover_one_byte_over_the_limit_pinned_is_retryable() {
    let deny = plan_for(0, &default_deny_x());
    let big = with_extra_ips(&deny, 200);
    // `deny` is generation 1 on a fresh table, so `big` is generation 2.
    let (pinned, unpinned) = cutover_lens(&big, 2);
    assert_eq!(pinned, unpinned + 8, "the pin is one 8-byte attribute");
    let mut ap = NetpolApplier::new(
        FakeNftBackend::new().with_max_datagram_bytes(pinned - 1),
        marker(),
    )
    .unwrap();
    assert_eq!(ap.sync(&deny).unwrap().generation, 1);
    let live = generation_objects(ap.backend());
    let enforcing = enforced(ap.backend());
    let e = ap.sync(&big).unwrap_err();
    assert!(
        rk_netpol_nft::is_cutover_too_large(&e) && !e.is_permanent(),
        "a cutover over the limit as sent (pinned) must be the retryable EMSGSIZE: {e}"
    );
    assert_eq!(generation_objects(ap.backend()), live, "nothing prepared");
    assert_eq!(enforced(ap.backend()), enforcing);
    let open = plan_for(0, &[]);
    assert!(!ap.sync(&open).unwrap().unchanged);
    assert_kernel_matches_plan(ap.backend(), &open);
}

/// A backend whose datagram limit shrinks to `shrink_to` at its next
/// pinned send (as a reopened socket re-derives it), after the applier sized
/// its batches against the old limit; `inner` enforces the small one.
struct ShrinkingLimit {
    inner: FakeNftBackend,
    reported: std::sync::atomic::AtomicUsize,
    shrink_to: std::sync::atomic::AtomicUsize,
}

impl NftBackend for ShrinkingLimit {
    fn apply_transaction(
        &self,
        txn: &rk_proxy_nft::NftTransaction,
    ) -> Result<rk_proxy_nft::CommitStats, NftError> {
        self.inner.apply_transaction(txn)
    }
    fn get_genid(&self) -> Result<u32, NftError> {
        self.inner.get_genid()
    }
    fn list_table_objects(&self, table: &str) -> Result<rk_proxy_nft::TableInventory, NftError> {
        self.inner.list_table_objects(table)
    }
    fn probe_table_owner(&self, table: &str) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
        self.inner.probe_table_owner(table)
    }
    fn apply_transaction_at_genid(
        &self,
        txn: &rk_proxy_nft::NftTransaction,
        genid: u32,
    ) -> Result<rk_proxy_nft::CommitStats, NftError> {
        use std::sync::atomic::Ordering;
        let to = self.shrink_to.swap(0, Ordering::SeqCst);
        if to != 0 {
            self.reported.store(to, Ordering::SeqCst);
        }
        self.inner.apply_transaction_at_genid(txn, genid)
    }
    fn max_datagram_bytes(&self) -> usize {
        self.reported.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// F-246: a batch the backend refuses as over its datagram limit
/// (`InvalidInput`, permanent at the backend) because the limit shrank after
/// the applier sized it is the retryable `EMSGSIZE`, so the controller
/// retries instead of exiting, and a smaller ruleset then programs.
#[test]
fn batch_over_a_limit_that_shrank_after_sizing_is_retryable() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let deny = plan_for(0, &default_deny_x());
    let big = with_extra_ips(&deny, 400);
    let small = 8192;
    let (pinned, _) = cutover_lens(&big, 2);
    assert!(
        pinned > small,
        "the big cutover needs more than {small} bytes"
    );
    let backend = ShrinkingLimit {
        inner: FakeNftBackend::new().with_max_datagram_bytes(small),
        reported: AtomicUsize::new(small),
        shrink_to: AtomicUsize::new(0),
    };
    let mut ap = NetpolApplier::new(backend, marker()).unwrap();
    ap.sync(&deny).unwrap();
    let live = generation_objects(&ap.backend().inner);
    // Sized against a large limit; the socket is reopened (small limit)
    // before the first send.
    ap.backend().reported.store(1 << 18, Ordering::SeqCst);
    ap.backend().shrink_to.store(small, Ordering::SeqCst);
    let e = ap.sync(&big).unwrap_err();
    assert!(
        rk_netpol_nft::is_cutover_too_large(&e) && !e.is_permanent(),
        "a batch refused as over a shrunk limit must be the retryable EMSGSIZE: {e}"
    );
    assert_eq!(
        generation_objects(&ap.backend().inner),
        live,
        "the failed generation is discarded"
    );
    assert_kernel_matches_plan(&ap.backend().inner, &deny);
    let open = plan_for(0, &[]);
    ap.sync(&open).unwrap();
    assert_kernel_matches_plan(&ap.backend().inner, &open);
}

/// Prepare batches of a resync of `plan` on `fake` (`None` when it does not
/// program there).
fn prepare_batches(plan: &Ruleset, fake: FakeNftBackend) -> Option<usize> {
    let mut twin = NetpolApplier::new(fake, marker()).unwrap();
    // A first sync's batches: the table, prepare, the cutover (and no
    // cleanup: nothing to reclaim). Later generations' names are as long.
    let first = twin.sync(plan).ok()?;
    twin.resync(plan).ok()?;
    Some(first.batches - 2)
}

/// F-228: a failed cutover commit (after the prepare batches committed)
/// deletes exactly the just-prepared generation; the previous one keeps
/// enforcing.
#[test]
fn failed_cutover_commit_leaves_no_generation_behind() {
    let deny = plan_for(0, &default_deny_x());
    let k = prepare_batches(&deny, FakeNftBackend::new()).unwrap();
    assert!(k >= 1, "the resync prepares per-pod objects");
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    ap.sync(&deny).unwrap();
    let live = generation_objects(ap.backend());
    let enforcing = enforced(ap.backend());
    ap.backend()
        .inject_error_after(k, NftError::kernel(12, "test", "ENOMEM"));
    let e = ap.resync(&deny).unwrap_err();
    assert!(e.to_string().contains("ENOMEM"), "the cutover failed: {e}");
    assert_eq!(
        generation_objects(ap.backend()),
        live,
        "the failed cutover leaked its prepared generation"
    );
    assert_eq!(
        enforced(ap.backend()),
        enforcing,
        "the previous generation still enforces"
    );
    assert_kernel_matches_plan(ap.backend(), &deny);
    // The next good sync programs normally.
    ap.resync(&deny).unwrap();
    assert_kernel_matches_plan(ap.backend(), &deny);
}

/// Eight policies with peer and port rules: many per-pod chains whose rules
/// reference per-generation sets.
fn rich_plan() -> Ruleset {
    let rich: Vec<PolicySpec> = (0..8u8)
        .map(|i| PolicySpec {
            ns: i,
            target: i,
            types: 2,
            ingress: (0..3u8)
                .map(|r| (vec![i + r, i + r + 1, i + r + 3], vec![r, r + 1, r + 3]))
                .collect(),
            egress: (0..3u8)
                .map(|r| (vec![i + r + 2, i + r + 4], vec![r + 2, r + 4]))
                .collect(),
        })
        .collect();
    plan_for(0, &build(&rich))
}

/// F-228: a prepare batch failing after an earlier one committed deletes
/// what that earlier batch created.
#[test]
fn failed_later_prepare_batch_leaves_no_generation_behind() {
    let plan = rich_plan();
    // The smallest datagram cap at which the plan still programs splits its
    // prepare into the most batches.
    let (limit, k) = (2..=256usize)
        .map(|i| i * 256)
        .find_map(|limit| {
            let fake = FakeNftBackend::new().with_max_datagram_bytes(limit);
            Some((limit, prepare_batches(&plan, fake)?))
        })
        .expect("the plan programs at some datagram cap");
    assert!(
        k >= 2,
        "prepare spans several batches at {limit} bytes: {k}"
    );
    let fake = FakeNftBackend::new().with_max_datagram_bytes(limit);
    let mut ap = NetpolApplier::new(fake, marker()).unwrap();
    ap.sync(&plan).unwrap();
    let live = generation_objects(ap.backend());
    let enforcing = enforced(ap.backend());
    ap.backend()
        .inject_error_after(1, NftError::kernel(12, "test", "ENOMEM"));
    let e = ap.resync(&plan).unwrap_err();
    assert!(
        e.to_string().contains("ENOMEM"),
        "the second prepare batch failed: {e}"
    );
    assert_eq!(
        generation_objects(ap.backend()),
        live,
        "the first prepare batch's objects leaked"
    );
    assert_eq!(
        enforced(ap.backend()),
        enforcing,
        "the previous generation still enforces"
    );
    assert_kernel_matches_plan(ap.backend(), &plan);
}

#[test]
fn established_bypass_and_fail_closed_gate_are_programmed() {
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    let plan = plan_for(0, &default_deny_x());
    ap.sync(&plan).unwrap();
    let pkt = |src: &str, dst: &str, ct_state| Pkt {
        src: src.parse().unwrap(),
        dst: dst.parse().unwrap(),
        l4: 6,
        dport: 80,
        ct_state,
    };
    // x/a (10.0.0.1) is default-deny both ways; y/a (10.0.0.11) is open.
    assert_eq!(
        kernel_verdict(ap.backend(), pkt("10.0.0.11", "10.0.0.1", NEW)),
        Out::Drop
    );
    assert_eq!(
        kernel_verdict(ap.backend(), pkt("10.0.0.1", "10.0.0.11", NEW)),
        Out::Drop
    );
    assert_eq!(
        kernel_verdict(
            ap.backend(),
            pkt("10.0.0.11", "10.0.0.1", CT_STATE_ESTABLISHED_RELATED)
        ),
        Out::Accept
    );
    // A pod IP not seen yet inside the pod range is dropped; a known pod on
    // the other node (y/b, 10.0.1.12) is not.
    assert_eq!(
        kernel_verdict(ap.backend(), pkt("10.0.0.11", "10.0.0.99", NEW)),
        Out::Drop
    );
    assert_eq!(
        kernel_verdict(ap.backend(), pkt("198.51.100.1", "10.0.0.11", NEW)),
        Out::Accept
    );
}

#[test]
fn gate_is_programmed_only_while_a_policy_exists() {
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    let pkt = Pkt {
        src: "10.0.0.11".parse().unwrap(),
        dst: "10.0.0.99".parse().unwrap(),
        l4: 6,
        dport: 80,
        ct_state: NEW,
    };
    ap.sync(&plan_for(0, &[])).unwrap();
    assert_eq!(kernel_verdict(ap.backend(), pkt), Out::Accept);
    ap.sync(&plan_for(0, &default_deny_x())).unwrap();
    assert_eq!(kernel_verdict(ap.backend(), pkt), Out::Drop);
    // Deleting the last policy disarms it again.
    ap.sync(&plan_for(0, &[])).unwrap();
    assert_eq!(kernel_verdict(ap.backend(), pkt), Out::Accept);
}

#[test]
fn unchanged_ruleset_sends_nothing() {
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    let plan = plan_for(0, &default_deny_x());
    ap.sync(&plan).unwrap();
    let genid = ap.backend().state_snapshot().genid;
    let r = ap.sync(&plan).unwrap();
    assert!(r.unchanged);
    assert_eq!(ap.backend().state_snapshot().genid, genid);
}

/// A cutover that loses a ruleset-generation race (`EBUSY`) is retried up to
/// `DEFAULT_MAX_GENID_RETRIES` times and then reported as that conflict; the
/// previous generation keeps enforcing meanwhile.
#[test]
fn genid_conflicts_are_retried_a_bounded_number_of_times() {
    let ebusy = || NftError::kernel(16, "test", "EBUSY");
    assert!(ebusy().is_genid_conflict());
    let max = rk_proxy_nft::DEFAULT_MAX_GENID_RETRIES;

    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    let deny = plan_for(0, &default_deny_x());
    ap.sync(&deny).unwrap();
    // The allow-all generation's only batch is the cutover.
    for _ in 0..max {
        ap.backend().inject_error(ebusy());
    }
    let open = plan_for(0, &[]);
    ap.sync(&open).expect("conflicts within the retry budget");
    assert_kernel_matches_plan(ap.backend(), &open);

    ap.sync(&deny).unwrap();
    for _ in 0..=max {
        ap.backend().inject_error(ebusy());
    }
    let e = ap.sync(&open).expect_err("one conflict over the budget");
    assert!(e.is_genid_conflict(), "{e}");
    assert_kernel_matches_plan(ap.backend(), &deny);
}

/// A backend refusal of a batch that fits the datagram limit stays the
/// permanent error it is; only an over-limit batch becomes a retryable
/// `EMSGSIZE`.
#[test]
fn invalid_input_within_the_datagram_limit_is_not_reported_as_oversized() {
    assert!(!rk_netpol_nft::is_cutover_too_large(&NftError::kernel(
        12, "t", "ENOMEM"
    )));
    assert!(rk_netpol_nft::is_cutover_too_large(&NftError::kernel(
        rk_netpol_nft::ERRNO_EMSGSIZE,
        "t",
        "EMSGSIZE"
    )));
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    ap.sync(&plan_for(0, &default_deny_x())).unwrap();
    ap.backend().inject_error(NftError::new(
        NftErrorKind::InvalidInput,
        "test",
        "bad attribute",
    ));
    let e = ap.sync(&plan_for(0, &[])).unwrap_err();
    assert!(matches!(e.kind(), NftErrorKind::InvalidInput), "{e}");
    assert!(!rk_netpol_nft::is_cutover_too_large(&e), "{e}");
}

#[test]
fn failed_cutover_keeps_previous_generation_enforcing() {
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    let deny = plan_for(0, &default_deny_x());
    ap.sync(&deny).unwrap();
    let before = ap.backend().state_snapshot();
    // The allow-all generation has no per-pod objects, so its first batch IS
    // the atomic cutover: fail it.
    ap.backend()
        .inject_error(NftError::kernel(12, "test", "ENOMEM"));
    assert!(ap.sync(&plan_for(0, &[])).is_err());
    let after = ap.backend().state_snapshot();
    let t0 = &before.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
    let t1 = &after.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
    assert_eq!(t0.chains[CHAIN_FORWARD], t1.chains[CHAIN_FORWARD]);
    assert_kernel_matches_plan(ap.backend(), &deny);
    // The next good sync recovers and reclaims anything left behind.
    let open = plan_for(0, &[]);
    ap.sync(&open).unwrap();
    assert_kernel_matches_plan(ap.backend(), &open);
}

/// F-243 (rc7 Astra RC7-02): a cutover whose acknowledgement is lost
/// (committed, reported `AmbiguousCommit`) must not leave the previous
/// ruleset as the applied snapshot. Desired state returning to that ruleset
/// then reprograms it instead of reporting "unchanged" while the kernel
/// enforces the more permissive intervening policy.
#[test]
fn ambiguous_cutover_never_reports_a_stale_unchanged() {
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    let deny = plan_for(0, &default_deny_x());
    ap.sync(&deny).unwrap();
    let open = plan_for(0, &[]);
    // The allow-all generation has no per-pod objects: its only batch is
    // the cutover. It commits, then the ACK is lost.
    ap.backend().ambiguous_after_next_commits(1);
    let e = ap.sync(&open).unwrap_err();
    assert!(e.is_ambiguous_commit(), "{e}");
    assert_kernel_matches_plan(ap.backend(), &open);
    // Desired state is the deny plan again.
    let r = ap.sync(&deny).unwrap();
    assert!(
        !r.unchanged,
        "after an ambiguous cutover the previous ruleset must be reprogrammed, \
         not reported unchanged"
    );
    assert_kernel_matches_plan(ap.backend(), &deny);
    assert_eq!(ap.applied(), Some(&deny));
    assert!(ap.sync(&deny).unwrap().unchanged, "confirmed now");
}

/// F-243: a DEFINITE cutover failure (the atomic batch was rejected) keeps
/// the snapshot: the previous generation provably still enforces, so a
/// return to it is "unchanged" and sends nothing.
#[test]
fn definite_cutover_failure_keeps_the_unchanged_shortcut() {
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    let deny = plan_for(0, &default_deny_x());
    ap.sync(&deny).unwrap();
    ap.backend()
        .inject_error(NftError::kernel(12, "test", "ENOMEM"));
    assert!(ap.sync(&plan_for(0, &[])).is_err());
    let genid = ap.backend().state_snapshot().genid;
    assert!(ap.sync(&deny).unwrap().unchanged);
    assert_eq!(ap.backend().state_snapshot().genid, genid);
    assert_kernel_matches_plan(ap.backend(), &deny);
}

/// F-247 (rc7 Astra RC7-06): an AMBIGUOUS prepare commit (its ACK lost)
/// never sent the cutover, so the generation it began is unreferenced: it is
/// discarded like after any prepare failure, not left behind.
#[test]
fn ambiguous_prepare_failure_discards_its_generation() {
    let deny = plan_for(0, &default_deny_x());
    let k = prepare_batches(&deny, FakeNftBackend::new()).unwrap();
    assert!(k >= 1, "the resync prepares per-pod objects");
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    ap.sync(&deny).unwrap();
    let live = generation_objects(ap.backend());
    let enforcing = enforced(ap.backend());
    // The first prepare batch commits, then its ACK is lost.
    ap.backend().ambiguous_after_next_commits(1);
    let e = ap.resync(&deny).unwrap_err();
    assert!(e.is_ambiguous_commit(), "{e}");
    assert_eq!(
        generation_objects(ap.backend()),
        live,
        "an ambiguous PREPARE never sent the cutover: its generation must be discarded"
    );
    assert_eq!(ap.residue(), 0);
    assert_eq!(enforced(ap.backend()), enforcing);
    assert_kernel_matches_plan(ap.backend(), &deny);
}

/// The netpol table's generation-tagged objects in `fake`, as the deletes a
/// single unbounded cleanup batch would send.
fn one_cleanup_batch(fake: &FakeNftBackend) -> rk_proxy_nft::NftTransaction {
    let st = fake.state_snapshot();
    let t = &st.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
    let mut txn = rk_proxy_nft::NftTransaction::new();
    for name in t
        .chains
        .keys()
        .filter(|n| rk_netpol_nft::render::generation_of(n).is_some())
    {
        txn.push(rk_proxy_nft::NftOp::DeleteChain {
            family: NFPROTO_INET,
            table: std::sync::Arc::from(NETPOL_TABLE),
            name: name.clone(),
        });
    }
    for name in t
        .sets
        .keys()
        .filter(|n| rk_netpol_nft::render::generation_of(n).is_some())
    {
        txn.push(rk_proxy_nft::NftOp::DeleteSet {
            family: NFPROTO_INET,
            table: std::sync::Arc::from(NETPOL_TABLE),
            name: name.clone(),
        });
    }
    txn
}

/// F-247: a backlog of unreachable generations (here 40, each with chains
/// whose rules reference its sets) larger than one netlink datagram is
/// reclaimed in bounded, dependency-ordered batches by the next successful
/// sync; it never keeps failing as one oversized cleanup batch.
#[test]
fn a_stale_generation_backlog_over_one_datagram_is_reclaimed_in_bounded_batches() {
    use rk_proxy_nft::NftBackend;
    const LIMIT: usize = 8192;
    let deny = plan_for(0, &default_deny_x());
    let fake = FakeNftBackend::new().with_max_datagram_bytes(LIMIT);
    let mut ap = NetpolApplier::new(fake, marker()).unwrap();
    ap.sync(&deny).unwrap();
    // Leftovers of 40 failed generations, as prepare left them.
    let rich = rich_plan();
    for g in 1000..1040u64 {
        let ops = rk_netpol_nft::render::render(&rich, g).prepare;
        for txn in rk_proxy_nft::pack_ops_into_batches(ops, LIMIT).unwrap() {
            ap.backend().apply_transaction(&txn).unwrap();
        }
    }
    let one = one_cleanup_batch(ap.backend())
        .encode(Some(1))
        .unwrap()
        .wire
        .len();
    assert!(
        one > LIMIT,
        "the backlog ({one} bytes of deletes) is over one datagram"
    );
    let st = ap.backend().state_snapshot();
    let t = &st.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
    assert!(
        t.sets
            .keys()
            .any(|n| rk_netpol_nft::render::generation_of(n) == Some(1000)),
        "the backlog has sets its chains' rules reference (delete order matters)"
    );
    let open = plan_for(0, &[]);
    let r = ap.sync(&open).unwrap();
    assert!(
        !r.cleanup_failed && r.residue == 0,
        "a backlog over one datagram must be reclaimed in bounded batches: {r:?}"
    );
    assert!(
        generation_objects(ap.backend()).is_empty(),
        "allow-all has none"
    );
    assert_kernel_matches_plan(ap.backend(), &open);
}

/// F-247: what a failed cleanup left is counted as residue and reclaimed by
/// the next sync even when the ruleset is unchanged (no new generation).
#[test]
fn cleanup_residue_is_reclaimed_by_an_unchanged_sync() {
    let deny = plan_for(0, &default_deny_x());
    let k = prepare_batches(&deny, FakeNftBackend::new()).unwrap();
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    ap.sync(&deny).unwrap();
    let old = generation_objects(ap.backend());
    assert!(!old.is_empty(), "the deny plan has per-pod objects");
    // The resync's prepare and cutover commit; its cleanup batch fails.
    ap.backend()
        .inject_error_after(k + 1, NftError::kernel(12, "test", "ENOMEM"));
    let r = ap.resync(&deny).unwrap();
    assert!(r.cleanup_failed, "{r:?}");
    assert_eq!(
        r.residue,
        old.len(),
        "every old object is outstanding: {r:?}"
    );
    assert_eq!(ap.residue(), old.len());
    let live: std::collections::BTreeSet<String> = generation_objects(ap.backend())
        .into_iter()
        .filter(|n| rk_netpol_nft::render::generation_of(n) == Some(r.generation))
        .collect();
    let u = ap.sync(&deny).unwrap();
    assert!(u.unchanged, "{u:?}");
    assert_eq!(
        generation_objects(ap.backend()),
        live,
        "an unchanged sync must retry the residue a failed cleanup left"
    );
    assert!(!u.cleanup_failed && u.residue == 0, "{u:?}");
    assert_eq!(ap.residue(), 0);
    assert_kernel_matches_plan(ap.backend(), &deny);
}

#[test]
fn foreign_table_is_refused_and_never_removed() {
    let fake = Arc::new(FakeNftBackend::new());
    fake.seed_foreign_table(NFPROTO_INET, NETPOL_TABLE, Some(b"someone-else".to_vec()));
    let mut ap = NetpolApplier::new(Arc::clone(&fake), marker()).unwrap();
    let e = ap.sync(&plan_for(0, &default_deny_x())).unwrap_err();
    assert_eq!(e.kind(), NftErrorKind::ForeignTable);
    let e = NetpolApplier::remove_table(&fake).unwrap_err();
    assert_eq!(e.kind(), NftErrorKind::ForeignTable);
    assert_eq!(fake.state_snapshot().tables.len(), 1);
    assert!(NetpolApplier::<FakeNftBackend>::new(FakeNftBackend::new(), b"bad".to_vec()).is_err());
}

/// F-274: the refusal of a table another node's agent left names that node
/// and this one, and says how to tell it is stale and clear it; a table not
/// RustKube's is never called stale. The table itself is left alone.
#[test]
fn foreign_table_refusal_names_the_owner_and_the_safe_fix() {
    let fake = Arc::new(FakeNftBackend::new());
    let mut old = NetpolApplier::new(
        Arc::clone(&fake),
        format!("{NETPOL_OWNER_PREFIX}rk2n-old-cp").into_bytes(),
    )
    .unwrap();
    old.sync(&plan_for(0, &default_deny_x())).unwrap();
    drop(old);
    let before = fake.state_snapshot();
    let mut fresh = NetpolApplier::new(
        Arc::clone(&fake),
        format!("{NETPOL_OWNER_PREFIX}rk2n-new-cp").into_bytes(),
    )
    .unwrap();
    let e = fresh.sync(&plan_for(0, &[])).unwrap_err();
    assert_eq!(e.kind(), NftErrorKind::ForeignTable);
    let msg = e.to_string();
    for want in [
        "node \"rk2n-old-cp\" created it",
        "(node \"rk2n-new-cp\")",
        "refusing to program it",
        "is stale",
        "`nft delete table inet rustkube_netpol`",
        "stops that agent's NetworkPolicy enforcement",
    ] {
        assert!(msg.contains(want), "missing {want:?} in: {msg}");
    }
    assert_eq!(
        fake.state_snapshot().tables,
        before.tables,
        "fail closed: left as found"
    );

    let other = Arc::new(FakeNftBackend::new());
    other.seed_foreign_table(NFPROTO_INET, NETPOL_TABLE, Some(b"someone-else".to_vec()));
    let mut ap = NetpolApplier::new(Arc::clone(&other), marker()).unwrap();
    let msg = ap.sync(&plan_for(0, &[])).unwrap_err().to_string();
    assert!(msg.contains("not a RustKube node agent's"), "{msg}");
    assert!(!msg.contains("is stale"), "{msg}");
    let none = Arc::new(FakeNftBackend::new());
    none.seed_foreign_table(NFPROTO_INET, NETPOL_TABLE, None);
    let mut ap = NetpolApplier::new(Arc::clone(&none), marker()).unwrap();
    let msg = ap.sync(&plan_for(0, &[])).unwrap_err().to_string();
    assert!(msg.contains("no owner marker"), "{msg}");
}

#[test]
fn restarted_agent_with_persisted_marker_adopts_its_table() {
    let fake = Arc::new(FakeNftBackend::new());
    let mut first = NetpolApplier::new(Arc::clone(&fake), marker()).unwrap();
    let r1 = first.sync(&plan_for(0, &default_deny_x())).unwrap();
    drop(first);
    // A new process: same persisted marker, no in-memory state.
    let mut second = NetpolApplier::new(Arc::clone(&fake), marker()).unwrap();
    let open = plan_for(0, &[]);
    let r2 = second.sync(&open).unwrap();
    assert!(r2.generation > r1.generation);
    assert_kernel_matches_plan(&fake, &open);
    // A different instance marker is refused rather than taking it over.
    let mut stranger = NetpolApplier::new(
        Arc::clone(&fake),
        format!("{NETPOL_OWNER_PREFIX}x").into_bytes(),
    )
    .unwrap();
    assert_eq!(
        stranger.sync(&open).unwrap_err().kind(),
        NftErrorKind::ForeignTable
    );
}

#[test]
fn remove_table_deletes_only_netpol_owned_tables() {
    let fake = Arc::new(FakeNftBackend::new());
    let mut ap = NetpolApplier::new(Arc::clone(&fake), marker()).unwrap();
    ap.sync(&plan_for(0, &default_deny_x())).unwrap();
    assert!(NetpolApplier::remove_table(&fake).unwrap());
    assert!(fake.state_snapshot().tables.is_empty());
    assert!(!NetpolApplier::remove_table(&fake).unwrap());
}

// ---------------------------------------------------------------- real kernel

fn nft_list() -> Option<String> {
    let out = std::process::Command::new("nft")
        .args(["list", "table", "inet", NETPOL_TABLE])
        .output()
        .unwrap_or_else(|e| panic!("run nft: {e}"));
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap())
}

/// Live-generation chains only: every `i<gen>-` / `e<gen>-` chain shares one gen.
fn chain_generations(listing: &str) -> std::collections::BTreeSet<String> {
    listing
        .lines()
        .filter_map(|l| l.trim().strip_prefix("chain "))
        .filter(|c| c.starts_with('i') || c.starts_with('e'))
        .filter_map(|c| c.get(1..)?.split_once('-').map(|(g, _)| g.to_owned()))
        .collect()
}

/// Real-kernel acceptance of everything the renderer emits (sets, vmaps,
/// payload/ct/meta matches, port ranges, generation swaps, cleanup, adoption,
/// removal). Needs `CAP_NET_ADMIN` and the `nft` CLI; run in a throwaway
/// network namespace: `sudo unshare -n <suite exe> --ignored --exact
/// real_kernel_accepts_every_generation`.
#[test]
#[ignore = "needs CAP_NET_ADMIN in a private network namespace (sudo unshare -n)"]
fn real_kernel_accepts_every_generation() {
    use rk_proxy_nft::NetlinkNftBackend;
    let open = || NetlinkNftBackend::open().unwrap_or_else(|e| panic!("netlink: {e}"));
    assert!(nft_list().is_none(), "run in a fresh network namespace");
    let rich = build(&[
        PolicySpec {
            ns: 0,
            target: 1,
            types: 2,
            ingress: vec![((0..6).collect(), (0..5).collect())],
            egress: vec![((0..6).collect(), vec![0, 3]), (vec![], vec![1])],
        },
        PolicySpec {
            ns: 1,
            target: 0,
            types: 0,
            ingress: vec![(vec![], vec![])],
            egress: vec![],
        },
    ]);
    let plans = [
        plan_for(0, &default_deny_x()),
        plan_for(0, &rich),
        plan_for(1, &rich),
        plan_for(0, &[]),
    ];
    let mut ap = NetpolApplier::new(open(), marker()).unwrap();
    let mut last_gen = 0;
    for (i, plan) in plans.iter().enumerate() {
        let r = ap
            .sync(plan)
            .unwrap_or_else(|e| panic!("plan {i}: kernel rejected: {e}"));
        assert!(!r.unchanged && !r.cleanup_failed, "plan {i}: {r:?}");
        assert!(r.generation > last_gen);
        last_gen = r.generation;
        let l = nft_list().unwrap();
        assert!(l.contains("ct state established,related accept"), "{l}");
        assert!(l.contains("vmap @ing4") && l.contains("vmap @eg4"), "{l}");
        // The gate is armed only while a policy exists.
        assert_eq!(l.contains("!= @known4"), i < 3, "plan {i}: {l}");
        assert!(
            chain_generations(&l).len() <= 1,
            "plan {i}: stale chains: {l}"
        );
        if i == 1 {
            assert!(l.contains("drop"), "{l}");
        }
    }
    assert!(ap.sync(&plans[3]).unwrap().unchanged);
    let live = ap.sync(&plans[1]).unwrap().generation;
    drop(ap);
    // A restarted agent with the same marker adopts the table and continues
    // past the live generation's chains.
    let mut ap = NetpolApplier::new(open(), marker()).unwrap();
    let r = ap.sync(&plans[2]).unwrap();
    assert!(r.generation > live && !r.cleanup_failed, "{r:?}");
    assert_eq!(
        chain_generations(&nft_list().unwrap()),
        std::collections::BTreeSet::from([r.generation.to_string()])
    );
    assert!(NetpolApplier::remove_table(&open()).unwrap());
    assert!(nft_list().is_none());
}

/// `plan` with `v4` more IPv4 and `v6` more IPv6 cluster pod IPs.
fn with_extra_ips_v4_v6(plan: &Ruleset, v4: u32, v6: u32) -> Ruleset {
    let mut big = with_extra_ips(plan, v4);
    big.known_ips.extend((0..v6).map(|i| {
        IpAddr::from(std::net::Ipv6Addr::from(
            0xfd00_0000_0000_0000_0000_0000_0000_0000_u128 + u128::from(i),
        ))
    }));
    big.known_ips.sort();
    big.known_ips.dedup();
    big
}

/// F-246 on the real backend: a ruleset whose cutover, as generation
/// `generation`, is 1..=8 bytes over `max` pinned (so within it unpinned).
fn boundary_ruleset(plan: &Ruleset, generation: u64, max: usize) -> Ruleset {
    (0..16u32)
        .find_map(|v6| {
            let over =
                |v4: u32| cutover_lens(&with_extra_ips_v4_v6(plan, v4, v6), generation).0 > max;
            let (mut lo, mut hi) = (0u32, 1u32 << 16);
            if !over(hi) {
                return None;
            }
            while lo + 1 < hi {
                let mid = (lo + hi) / 2;
                if over(mid) { hi = mid } else { lo = mid }
            }
            let rs = with_extra_ips_v4_v6(plan, hi, v6);
            let (pinned, unpinned) = cutover_lens(&rs, generation);
            (pinned > max && unpinned <= max).then_some(rs)
        })
        .expect("a ruleset at the pinned-size boundary")
}

/// F-246 (rc7 Astra RC7-05) against the real netlink backend and kernel: at
/// the boundary (over the socket's datagram limit only once pinned) the sync
/// fails as the retryable `EMSGSIZE`, not the backend's permanent
/// `InvalidInput`, and a smaller ruleset then programs. Run like
/// [`real_kernel_accepts_every_generation`]: `sudo unshare -n <suite exe>
/// --ignored --exact real_kernel_cutover_at_the_pinned_size_boundary_is_retryable`.
#[test]
#[ignore = "needs CAP_NET_ADMIN in a private network namespace (sudo unshare -n)"]
fn real_kernel_cutover_at_the_pinned_size_boundary_is_retryable() {
    use rk_proxy_nft::NetlinkNftBackend;
    let backend = NetlinkNftBackend::open().unwrap_or_else(|e| panic!("netlink: {e}"));
    let max = backend.max_datagram_bytes();
    let mut ap = NetpolApplier::new(backend, marker()).unwrap();
    let deny = plan_for(0, &default_deny_x());
    let generation = ap.sync(&deny).unwrap().generation;
    let big = boundary_ruleset(&deny, generation + 1, max);
    let e = ap.sync(&big).unwrap_err();
    assert!(
        rk_netpol_nft::is_cutover_too_large(&e) && !e.is_permanent(),
        "the real backend: a cutover over the limit as sent (pinned) must be the retryable \
         EMSGSIZE: {e}"
    );
    let open = plan_for(0, &[]);
    assert!(!ap.sync(&open).unwrap().unchanged);
    assert!(NetpolApplier::remove_table(ap.backend()).unwrap());
}

// ---------------------------------------------------------------- mutation survivors

/// Dual-stack ipBlock peers and an open-ended (`..=65535`) port range: the
/// random world above is IPv4-only with ports 80/81, so cargo-mutants found
/// the IPv6 prefix mask, the per-family object index and the "full port
/// range" shortcut in `port_exprs` unchecked.
#[test]
fn dual_stack_ip_blocks_and_open_ended_port_ranges_match_the_plan() {
    // Pods live in the gated pod ranges; the ipBlock peers are outside them
    // (an unknown address INSIDE a gated pod range is dropped as spoofed).
    let pod6 = |host: u16| IpAddr::from([0xfd00, 0, 0, 0, 0, 0, 0, host]);
    let v6 = |net: u16, host: u16| IpAddr::from([0x2001, 0xdb8, 0, net, 0, 0, 0, host]);
    let pod = |name: &str, last: u8, host: u16| PodInfo {
        namespace: "x".into(),
        name: name.into(),
        node_name: "node-0".into(),
        labels: labels(&[("pod", name)]),
        ips: vec![IpAddr::from([10, 0, 0, last]), pod6(host)],
        host_network: false,
        named_ports: vec![],
    };
    let pods = vec![pod("a", 1, 1), pod("b", 2, 2)];
    let nss = vec![NamespaceInfo {
        name: "x".into(),
        labels: labels(&[("ns", "x")]),
    }];
    let block = |cidr: &str, except: &[&str]| NetworkPolicyPeer {
        ip_block: Some(Box::new(IPBlock {
            cidr: cidr.into(),
            except: except.iter().map(|e| (*e).into()).collect(),
        })),
        ..NetworkPolicyPeer::default()
    };
    let mut np = NetworkPolicy::default();
    np.metadata.namespace = "x".into();
    np.metadata.name = "dual".into();
    np.spec.pod_selector = *sel(&[("pod", "a")]).unwrap();
    np.spec.policy_types = vec!["Ingress".into()];
    np.spec.ingress = vec![NetworkPolicyIngressRule {
        from: vec![
            block("2001:db8::/64", &["2001:db8::2/127"]),
            block("192.0.2.0/24", &["192.0.2.2/31"]),
        ],
        ports: vec![NetworkPolicyPort {
            protocol: Some("TCP".into()),
            port: Some(IntOrString::from_int(1000)),
            end_port: Some(65535),
        }],
    }];
    let c = compile(&[np], &pods, &nss, Scope::Node("node-0"));
    assert!(c.issues.is_empty(), "{:?}", c.issues);
    let gates = [gate_cidr(), Cidr::parse("fd00::/48").unwrap()];
    let plan = Ruleset::plan(&c, &pods, &gates);
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    ap.sync(&plan).unwrap();

    let v4 = |last: u8| IpAddr::from([192, 0, 2, last]);
    let cases: [(IpAddr, [IpAddr; 5]); 2] = [
        (
            pod6(1),
            [v6(0, 2), v6(0, 3), v6(0, 4), v6(1, 4), v6(0, 0xffff)],
        ),
        (
            IpAddr::from([10, 0, 0, 1]),
            [v4(2), v4(3), v4(4), v4(200), "192.0.3.4".parse().unwrap()],
        ),
    ];
    for (dst, srcs) in cases {
        for src in srcs {
            for dport in [80u16, 999, 1000, 4242, 65535] {
                let want = plan.verdict(src, dst, Protocol::Tcp, dport) == Verdict::Accept;
                let pkt = Pkt {
                    src,
                    dst,
                    l4: Protocol::Tcp.number(),
                    dport,
                    ct_state: NEW,
                };
                let got = kernel_verdict(ap.backend(), pkt);
                assert_eq!(
                    got == Out::Accept,
                    want,
                    "{src}->{dst} tcp/{dport}: kernel {got:?}"
                );
            }
        }
    }
    // The oracle itself: inside the block, outside its except, ports 1000..=65535.
    let (a4, a6) = (IpAddr::from([10, 0, 0, 1]), pod6(1));
    for (src, dst) in [(v6(0, 4), a6), (v4(4), a4)] {
        assert_eq!(
            plan.verdict(src, dst, Protocol::Tcp, 65535),
            Verdict::Accept
        );
        assert_eq!(plan.verdict(src, dst, Protocol::Tcp, 1000), Verdict::Accept);
        assert_ne!(plan.verdict(src, dst, Protocol::Tcp, 999), Verdict::Accept);
    }
    assert_ne!(
        plan.verdict(v6(0, 3), a6, Protocol::Tcp, 1000),
        Verdict::Accept
    );
    assert_ne!(
        plan.verdict(v6(1, 4), a6, Protocol::Tcp, 1000),
        Verdict::Accept
    );
    assert_ne!(
        plan.verdict(v4(3), a4, Protocol::Tcp, 1000),
        Verdict::Accept
    );
}

#[test]
fn input_chain_enforces_pod_egress_policy_on_pod_to_own_node_traffic() {
    let mut ap = NetpolApplier::new(FakeNftBackend::new(), marker()).unwrap();
    // `types: 2` in `default_deny_x` is Egress-only default-deny for pod x/a (`ip(0, 0)`).
    let plan = plan_for(0, &default_deny_x());
    ap.sync(&plan).unwrap();

    let st = ap.backend().state_snapshot();
    let table = &st.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
    assert!(
        table.chains.contains_key(rk_netpol_nft::CHAIN_INPUT),
        "input base chain must be installed"
    );

    let pod_ip = ip(0, 0);
    let host_ip = IpAddr::from([192, 168, 1, 10]);
    let ext_ip = IpAddr::from([198, 51, 100, 5]);

    // Isolated pod sending new packet to host node IP is dropped by input chain.
    let pod_to_host = Pkt {
        src: pod_ip,
        dst: host_ip,
        l4: Protocol::Tcp.number(),
        dport: 10250,
        ct_state: NEW,
    };
    assert_eq!(
        eval_chain(table, rk_netpol_nft::CHAIN_INPUT, pod_to_host, 0),
        Out::Drop
    );

    // Non-pod external traffic to host node IP is accepted.
    let ext_to_host = Pkt {
        src: ext_ip,
        dst: host_ip,
        l4: Protocol::Tcp.number(),
        dport: 6443,
        ct_state: NEW,
    };
    assert_eq!(
        eval_chain(table, rk_netpol_nft::CHAIN_INPUT, ext_to_host, 0),
        Out::Accept
    );

    // Established return traffic to host is accepted (`CT_STATE_ESTABLISHED_RELATED = 0x2 | 0x4`).
    let est = Pkt {
        ct_state: 0x2,
        ..pod_to_host
    };
    assert_eq!(
        eval_chain(table, rk_netpol_nft::CHAIN_INPUT, est, 0),
        Out::Accept
    );
}

#[test]
fn ipv4_only_kernel_enforces_ip_table_and_skips_ipv6_rules_without_widening() {
    use rk_proxy_nft::{NFPROTO_IPV4, NftCapabilities};

    let backend = Arc::new(FakeNftBackend::new().with_capabilities(NftCapabilities::ipv4_only()));
    let mut ap = NetpolApplier::new(Arc::clone(&backend), marker()).unwrap();

    // Dual-stack plan with both IPv4 and IPv6 pods, CIDRs, and ingress rules:
    // IPv4 pod `10.244.0.1` allows only IPv4 `10.244.0.2/32` on TCP 80;
    // an IPv6-only peer rule (`fd00::2/128`) must be skipped, NEVER widened to Any!
    let a4 = IpAddr::from([10, 244, 0, 1]);
    let peer4 = IpAddr::from([10, 244, 0, 2]);
    let other4 = IpAddr::from([10, 244, 0, 3]);
    let a6: IpAddr = "fd00::1".parse().unwrap();
    let peer6: IpAddr = "fd00::2".parse().unwrap();

    let rs = Ruleset {
        pods: vec![rk_netpol::PodPlan {
            namespace: "default".to_owned(),
            name: "a".to_owned(),
            ips: vec![a4, a6],
            ingress: Some(rk_netpol::ChainPlan {
                rules: vec![
                    rk_netpol::RulePlan {
                        addr: rk_netpol::AddrMatch::Prefixes {
                            v6: true,
                            len: 128,
                            nets: vec![peer6],
                        },
                        ports: None,
                    },
                    rk_netpol::RulePlan {
                        addr: rk_netpol::AddrMatch::Prefixes {
                            v6: false,
                            len: 32,
                            nets: vec![peer4],
                        },
                        ports: Some(rk_netpol::PortRange {
                            protocol: Protocol::Tcp,
                            first: 80,
                            last: 80,
                        }),
                    },
                ],
            }),
            egress: None,
        }],
        known_ips: vec![a4, peer4, other4, a6, peer6],
        gate_cidrs: vec![
            rk_netpol::Cidr::parse("10.244.0.0/24").unwrap(),
            rk_netpol::Cidr::parse("fd00::/64").unwrap(),
        ],
    };

    ap.sync(&rs).expect("ipv4_only netpol sync");

    let st = backend.state_snapshot();
    assert!(
        !st.tables
            .contains_key(&(NFPROTO_INET, NETPOL_TABLE.to_owned()))
    );
    let table = st
        .tables
        .get(&(NFPROTO_IPV4, NETPOL_TABLE.to_owned()))
        .expect("ip rustkube_netpol table");

    // Only IPv4 stable sets exist; no IPv6 sets and no NFT_META_NFPROTO expressions.
    assert!(table.sets.contains_key("known4"));
    assert!(table.sets.contains_key("ing4"));
    assert!(table.sets.contains_key("eg4"));
    assert!(!table.sets.contains_key("known6"));
    assert!(!table.sets.contains_key("ing6"));
    assert!(!table.sets.contains_key("eg6"));
    for ch in table.chains.values() {
        for r in &ch.rules {
            assert!(!r.iter().any(|e| matches!(
                e,
                NftExpr::MetaLoad {
                    key: rk_proxy_nft::wire::NFT_META_NFPROTO,
                    ..
                }
            )));
        }
    }

    // Allowed IPv4 peer on TCP 80 -> Accept; disallowed IPv4 peer (even though IPv6-only rule
    // existed) and unprogrammed pod IP in gate CIDR -> Drop.
    let fwd = |src, dst| {
        eval_chain(
            table,
            rk_netpol_nft::CHAIN_FORWARD,
            Pkt {
                src,
                dst,
                l4: Protocol::Tcp.number(),
                dport: 80,
                ct_state: NEW,
            },
            0,
        )
    };
    assert_eq!(fwd(peer4, a4), Out::Accept);
    assert_eq!(fwd(other4, a4), Out::Drop);
    assert_eq!(fwd(IpAddr::from([10, 244, 0, 99]), peer4), Out::Drop);

    // IPv6-only churn on an IPv4-only kernel hits the unchanged fast path (0 batches).
    let mut rs_v6_only_change = rs.clone();
    rs_v6_only_change
        .known_ips
        .push("fd00::99".parse().unwrap());
    let rep_v6 = ap.sync(&rs_v6_only_change).expect("ipv6-only noop sync");
    assert!(rep_v6.unchanged);
    assert_eq!(rep_v6.batches, 0);

    // Second generation cleanup + remove_table work cleanly on `ip rustkube_netpol`.
    let rs2 = Ruleset::default();
    ap.sync(&rs2).expect("second gen sync");
    assert_eq!(ap.residue(), 0);
    assert!(NetpolApplier::remove_table(&backend).expect("remove_table"));
    assert!(
        !backend
            .state_snapshot()
            .tables
            .contains_key(&(NFPROTO_IPV4, NETPOL_TABLE.to_owned()))
    );
}

#[test]
fn ipv4_and_inet_input_rules_and_v6_only_pod_coverage() {
    use rk_proxy_nft::{NFPROTO_IPV4, NftCapabilities};

    // `stable_objects()` stays an exact alias for `stable_objects_for(NFPROTO_INET)`.
    assert!(!rk_netpol_nft::render::stable_objects().is_empty());
    assert_eq!(
        rk_netpol_nft::render::stable_objects(),
        rk_netpol_nft::stable_objects_for(NFPROTO_INET)
    );

    let pod4 = IpAddr::from([10, 244, 0, 10]);
    let node4 = IpAddr::from([192, 168, 1, 1]);
    let pod6: IpAddr = "fd00::10".parse().unwrap();
    let node6: IpAddr = "fd00:1::1".parse().unwrap();
    let deny_all = rk_netpol::ChainPlan { rules: vec![] };
    let rs = Ruleset {
        pods: vec![
            rk_netpol::PodPlan {
                namespace: "default".to_owned(),
                name: "v4-pod".to_owned(),
                ips: vec![pod4],
                ingress: None,
                egress: Some(deny_all.clone()),
            },
            // IPv6-only pod: MUST be programmed on `inet`, MUST be skipped on `ip`.
            rk_netpol::PodPlan {
                namespace: "default".to_owned(),
                name: "v6-only-pod".to_owned(),
                ips: vec![pod6],
                ingress: None,
                egress: Some(deny_all),
            },
        ],
        known_ips: vec![pod4, pod6],
        gate_cidrs: vec![
            rk_netpol::Cidr::parse("10.244.0.0/24").unwrap(),
            rk_netpol::Cidr::parse("fd00::/64").unwrap(),
        ],
    };

    let inp = |table: &rk_proxy_nft::FakeTableState, src, dst| {
        eval_chain(
            table,
            rk_netpol_nft::CHAIN_INPUT,
            Pkt {
                src,
                dst,
                l4: Protocol::Tcp.number(),
                dport: 6443,
                ct_state: NEW,
            },
            0,
        )
    };

    // Dual-stack `inet`: CHAIN_INPUT enforces v4+v6 fail-closed gates AND v6-only pod egress.
    let b_inet = Arc::new(FakeNftBackend::new());
    let mut ap_inet = NetpolApplier::new(Arc::clone(&b_inet), marker()).unwrap();
    ap_inet.sync(&rs).expect("inet sync");
    let st_inet = b_inet.state_snapshot();
    let t_inet = &st_inet.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
    assert_eq!(
        inp(t_inet, IpAddr::from([10, 244, 0, 99]), node4),
        Out::Drop
    );
    assert_eq!(inp(t_inet, "fd00::99".parse().unwrap(), node6), Out::Drop);
    assert_eq!(inp(t_inet, pod4, node4), Out::Drop);
    assert_eq!(inp(t_inet, pod6, node6), Out::Drop);

    // IPv4-only `ip`: CHAIN_INPUT enforces v4 gate + v4 egress, skips v6-only pod,
    // and detects single-field IPv4 changes (`ips`, `ingress`, `egress`).
    let b_v4 = Arc::new(FakeNftBackend::new().with_capabilities(NftCapabilities::ipv4_only()));
    let mut ap_v4 = NetpolApplier::new(Arc::clone(&b_v4), marker()).unwrap();
    ap_v4.sync(&rs).expect("ip sync");
    let st_v4 = b_v4.state_snapshot();
    let t_v4 = &st_v4.tables[&(NFPROTO_IPV4, NETPOL_TABLE.to_owned())];
    assert_eq!(inp(t_v4, IpAddr::from([10, 244, 0, 99]), node4), Out::Drop);
    assert_eq!(inp(t_v4, pod4, node4), Out::Drop);
    assert_eq!(t_v4.sets["eg4"].elements.len(), 1);

    let mut rs_ip_change = rs.clone();
    rs_ip_change.pods[0].ips = vec![IpAddr::from([10, 244, 0, 11])];
    assert!(!ap_v4.sync(&rs_ip_change).expect("ip change").unchanged);

    let mut rs_ing_change = rs_ip_change.clone();
    rs_ing_change.pods[0].ingress = Some(rk_netpol::ChainPlan { rules: vec![] });
    assert!(
        !ap_v4
            .sync(&rs_ing_change)
            .expect("ingress change")
            .unchanged
    );

    let mut rs_eg_change = rs_ing_change.clone();
    rs_eg_change.pods[0].egress = None;
    assert!(!ap_v4.sync(&rs_eg_change).expect("egress change").unchanged);
}

#[test]
fn existing_table_backfills_missing_stable_base_chain_or_set() {
    use rk_proxy_nft::{NFPROTO_IPV4, NftCapabilities, NftOp, NftTransaction};

    for drop_kind in ["input", "eg4"] {
        let backend =
            Arc::new(FakeNftBackend::new().with_capabilities(NftCapabilities::ipv4_only()));
        let mut seed = NftTransaction::new();
        seed.push(NftOp::CreateTableExclusive {
            family: NFPROTO_IPV4,
            name: NETPOL_TABLE.to_owned(),
            owner: marker(),
        });
        for op in rk_netpol_nft::stable_objects_for(NFPROTO_IPV4) {
            let skip = match &op {
                NftOp::AddBaseChain { name, .. } => name == drop_kind,
                NftOp::AddSet { spec, .. } => spec.name == drop_kind,
                _ => false,
            };
            if !skip {
                seed.push(op);
            }
        }
        backend
            .apply_transaction(&seed)
            .expect("seed partial table");

        let mut ap = NetpolApplier::new(Arc::clone(&backend), marker()).unwrap();
        ap.sync(&Ruleset::default()).expect("backfill sync");
        let st = backend.state_snapshot();
        let tbl = &st.tables[&(NFPROTO_IPV4, NETPOL_TABLE.to_owned())];
        assert!(tbl.chains.contains_key(rk_netpol_nft::CHAIN_FORWARD));
        assert!(tbl.chains.contains_key(rk_netpol_nft::CHAIN_INPUT));
        assert!(tbl.sets.contains_key("known4"));
        assert!(tbl.sets.contains_key("ing4"));
        assert!(tbl.sets.contains_key("eg4"));
    }
}
