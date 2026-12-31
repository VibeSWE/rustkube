//! `rustkube agent --eviction-*`.

use super::*;

#[test]
#[allow(clippy::unreachable)]
fn parses_eviction_flags_in_kubelet_syntax() {
    use rk_kubelet::eviction::{EvictionConfig, EvictionFlags};
    for base in [
        ["--bootstrap-kubeconfig", "k", "--node-name", "w"],
        ["--kubeconfig", "k", "--node-name", "w"],
    ] {
        let parse = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            parse_args(&args(&a)).map(|c| match c {
                AgentCommand::Run(cfg) => cfg.eviction,
                other => unreachable!("unexpected parse result: {other:?}"),
            })
        };
        assert_eq!(parse(&[]), Ok(EvictionConfig::default()));
        let hard = "memory.available<100Mi,nodefs.available<5%,imagefs.available<5%";
        let want = EvictionFlags {
            hard: Some(hard.to_owned()),
            minimum_reclaim: "imagefs.available=1Gi".to_owned(),
            pressure_transition_period: Some("20s".to_owned()),
            max_pod_grace_period: Some(5),
            ..EvictionFlags::default()
        };
        let inline = format!("--eviction-hard={hard}");
        for hard_args in [vec![inline.as_str()], vec!["--eviction-hard", hard]] {
            let mut flags = hard_args;
            flags.extend([
                "--eviction-minimum-reclaim=imagefs.available=1Gi",
                "--eviction-pressure-transition-period=20s",
                "--eviction-max-pod-grace-period=5",
            ]);
            assert_eq!(parse(&flags), Ok(want.build().unwrap()));
        }
        for bad in [
            "--eviction-hard=disk.bogus<5%",
            "--eviction-soft=memory.available<1Gi",
            "--eviction-max-pod-grace-period=-1",
            "--eviction-pressure-transition-period=soon",
            "--eviction-bogus=1",
        ] {
            assert!(parse(&[bad]).is_err(), "{bad} was accepted");
        }
    }
    assert!(USAGE.contains("--eviction-hard <EXPR>"));
}
