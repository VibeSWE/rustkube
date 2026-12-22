//! Loopback TCP NodePorts belong to the userspace proxy: with
//! `localhost_node_ports` the NAT dispatch returns before the NodePort rules.

#![allow(clippy::expect_used)]

use rk_proxy_nft::{NFT_CMP_EQ, NFT_RETURN, NftExpr};

use super::*;

/// The NAT dispatch chain reached from `output`, as programmed.
fn nat_dispatch(applier: &ProxyNftApplier<FakeNftBackend>) -> Vec<Vec<NftExpr>> {
    let snap = applier.backend().state_snapshot();
    let tbl = &snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let jump = tbl.chains["output"].rules[0]
        .iter()
        .find_map(|e| match e {
            NftExpr::ImmediateVerdict { chain: Some(c), .. } => Some(c.clone()),
            _ => None,
        })
        .expect("output jumps to the dispatch chain");
    tbl.chains[&jump].rules.clone()
}

fn is_return(rule: &[NftExpr]) -> bool {
    matches!(rule.last(), Some(NftExpr::ImmediateVerdict { code, chain: None }) if *code == NFT_RETURN)
}

fn compares(rule: &[NftExpr], want: &[u8]) -> bool {
    rule.iter()
        .any(|e| matches!(e, NftExpr::Cmp { op, data, .. } if *op == NFT_CMP_EQ && data == want))
}

fn looks_up(rule: &[NftExpr], prefix: &str) -> bool {
    rule.iter()
        .any(|e| matches!(e, NftExpr::Lookup { set, .. } if set.starts_with(prefix)))
}

fn programmed(cfg: &ProxyConfig) -> Vec<Vec<NftExpr>> {
    let mut applier =
        ProxyNftApplier::with_proxy_config(FakeNftBackend::new(), RUSTKUBE_TABLE, cfg)
            .expect("applier");
    applier.bootstrap().expect("bootstrap");
    nat_dispatch(&applier)
}

#[test]
fn loopback_tcp_returns_between_vip_and_node_port_rules() {
    let mut cfg = ProxyConfig::for_node("n1");
    let base = programmed(&cfg);
    assert!(!base.iter().any(|r| is_return(r)), "off by default");

    cfg.localhost_node_ports = true;
    let rules = programmed(&cfg);
    let returns: Vec<usize> = (0..rules.len()).filter(|&i| is_return(&rules[i])).collect();
    assert_eq!(returns.len(), 2, "one per family");
    for (i, addr) in returns
        .iter()
        .zip([vec![127], Ipv6Addr::LOCALHOST.octets().to_vec()])
    {
        assert!(compares(&rules[*i], &addr), "matches {addr:?}");
        // UDP and SCTP have no listener and keep their rules.
        assert!(compares(&rules[*i], &[6]), "TCP only");
    }
    let node_port = |r: &Vec<NftExpr>| looks_up(r, "nodeport_");
    let first_np = rules.iter().position(node_port).expect("NodePort rules");
    let last_vip = rules
        .iter()
        .rposition(|r| looks_up(r, "svc_"))
        .expect("VIP rules");
    assert!(returns.iter().all(|&i| last_vip < i && i < first_np));

    // Nothing else changed.
    let rest: Vec<_> = rules.into_iter().filter(|r| !is_return(r)).collect();
    assert_eq!(rest, base);
}

#[test]
fn node_port_addresses_decide_which_loopback_is_exempt() {
    let mut cfg = ProxyConfig::for_node("n1");
    cfg.localhost_node_ports = true;
    cfg.node_port_addresses = vec!["192.0.2.10".parse().expect("ip")];
    assert!(!programmed(&cfg).iter().any(|r| is_return(r)));
    cfg.node_port_addresses
        .push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let rules = programmed(&cfg);
    assert_eq!(rules.iter().filter(|r| is_return(r)).count(), 1);
}

/// Turning the setting on reprograms an otherwise unchanged ruleset.
#[test]
fn setting_change_reprograms_the_dispatch() {
    let mut applier = ProxyNftApplier::new(FakeNftBackend::new()).expect("applier");
    let mut cfg = ProxyConfig::for_node("n1");
    applier
        .sync_full(&ProxyState::empty(cfg.clone()))
        .expect("first sync");
    assert!(!nat_dispatch(&applier).iter().any(|r| is_return(r)));
    let old = ProxyState::empty(cfg.clone());
    cfg.localhost_node_ports = true;
    let new = ProxyState::empty(cfg);
    applier
        .apply_diff(&diff(&old, &new), &new)
        .expect("second sync");
    assert!(nat_dispatch(&applier).iter().any(|r| is_return(r)));
}
