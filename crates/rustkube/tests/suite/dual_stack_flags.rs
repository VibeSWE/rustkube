//! Both CLIs must agree on the primary family and the routed IPv6 block.
use rustkube::agent::{self, AgentCommand};
use rustkube_server_single::{cli, config::Ipv6NodeNetwork};

fn server(flags: &[&str]) -> Result<(String, Option<Ipv6NodeNetwork>), String> {
    let base = [
        "server",
        "--single-node",
        "--fake-runtime",
        "--ephemeral",
        "--service-cidr",
        "10.96.0.0/16,fd77:3::/108",
    ];
    let cli::Command::RunSingleNode(cfg) =
        cli::parse_args(base.into_iter().chain(flags.iter().copied()))
            .map_err(|e| e.to_string())?
    else {
        panic!("expected server")
    };
    Ok((cfg.node_ip.to_string(), cfg.ipv6_node_network))
}

fn agent(flags: &[&str]) -> Result<(String, Option<Ipv6NodeNetwork>), String> {
    let base = [
        "--kubeconfig",
        "/tmp/node.conf",
        "--node-name",
        "worker-1",
        "--fake-runtime",
    ];
    let args: Vec<_> = base.iter().chain(flags).map(|s| (*s).to_owned()).collect();
    let AgentCommand::Run(cfg) = agent::parse_args(&args)? else {
        panic!("expected agent")
    };
    Ok((cfg.node_ip, cfg.ipv6_node_network))
}

const IP: &str = "--node-ip=192.0.2.10,fd77:1::1";
const PODS: &str = "--pod-cidr=10.244.1.0/24,fd77:2::/64";

#[test]
fn paired_flags_match_the_routed_network_in_either_order() {
    let expected = (
        "192.0.2.10".to_owned(),
        Some("fd77:1::1,fd77:2::/64".parse().unwrap()),
    );
    for parse in [server, agent] {
        assert_eq!(parse(&[IP, PODS]).unwrap(), expected);
        assert_eq!(parse(&[PODS, IP]).unwrap(), expected);
        assert_eq!(
            parse(&[
                "--node-ip",
                "192.0.2.10",
                "--pod-cidr",
                "10.244.1.0/24",
                "--ipv6-node-network",
                "fd77:1::1,fd77:2::/64"
            ])
            .unwrap(),
            expected
        );
        assert_eq!(
            parse(&[IP, PODS, "--node-ip=192.0.2.11", "--pod-cidr=10.244.2.0/24"]).unwrap(),
            ("192.0.2.11".into(), None)
        );
    }
}

#[test]
fn reject_incomplete_ambiguous_or_invalid_pairs() {
    for flags in [
        &[IP][..],
        &[PODS],
        &[IP, PODS, "--ipv6-node-network=fd77:1::1,fd77:2::/64"],
        &["--node-ip=fd77:1::1,192.0.2.10", PODS],
        &["--node-ip=0.0.0.0,fd77:1::1", PODS],
        &["--node-ip=192.0.2.10,192.0.2.11", PODS],
        &["--node-ip=192.0.2.10,fe80::1", PODS],
        &[IP, "--pod-cidr=10.244.1.0/24,fd77:2::1/64"],
        &[IP, "--pod-cidr=10.244.1.0/24,fd77:1::/64"],
        &[IP, "--pod-cidr=10.244.1.0/24,fd77:2::/64,fd77:3::/64"],
    ] {
        assert!(server(flags).is_err(), "server accepted {flags:?}");
        assert!(agent(flags).is_err(), "agent accepted {flags:?}");
    }
}
