//! Real 3-node loopback-TCP + real-`fdatasync`-WAL benchmark suite and durability regression tests
//! for `openraft` vs `raft-rs`.
//!
//! Long multi-node real-disk benchmarks are gated behind `RK_RAFT_SPIKE_BENCH=1` so Tier-1/Tier-2
//! test suites stay fast, while unit/smoke checks and the live WAL `EIO` durability regression
//! test always run.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::let_underscore_must_use,
    clippy::map_err_ignore
)]

use std::path::PathBuf;
use std::time::Duration;

use rk_raft_spike::net::{LatencyStats, NetDelayProfile};
use rk_raft_spike::wal::{AsyncDiskWal, WalControl};

fn bench_enabled() -> bool {
    std::env::var("RK_RAFT_SPIKE_BENCH").ok().as_deref() == Some("1")
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "rk-raft-spike-{tag}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn wal_fdatasync_and_latency_stats_smoke() {
    let stats = LatencyStats::from_samples_us(&[100, 200, 300, 400, 500, 600, 700, 800, 900, 1000]);
    assert_eq!(stats.count, 10);
    assert_eq!(stats.min_us, 100);
    assert_eq!(stats.p50_us, 500);
    assert_eq!(stats.p95_us, 1000);
    assert_eq!(stats.p99_us, 1000);
    assert_eq!(stats.max_us, 1000);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build rt");
    rt.block_on(async {
        let dir = unique_tmp_dir("wal-smoke");
        let wal_path = dir.join("smoke.wal");
        let ctl = WalControl::new();
        let wal = AsyncDiskWal::open(&wal_path, ctl.clone()).expect("open wal");
        let seq = wal.append_and_sync(b"hello-wal").await.expect("wal sync");
        assert_eq!(seq, 1);
        assert_eq!(ctl.sync_count(), 1);
        assert!(ctl.bytes_written() >= 17);
        wal.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Live P0 durability regression test: injecting `EIO` into all 3 `raft-rs` WALs for a proposal
/// MUST immediately halt the node event loop, fail `propose()` with `Err` (NEVER `Ok`), and
/// NEVER commit or apply the unpersisted entry.
#[cfg(feature = "raft-rs-engine")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_rs_wal_eio_halts_node_and_rejects_proposal() {
    use rk_raft_spike::raft_rs_node::RaftRsCluster;

    let dir = unique_tmp_dir("raft-rs-eio");
    let cluster = RaftRsCluster::start(&dir, NetDelayProfile::loopback(), 0xE10)
        .await
        .expect("start raft-rs cluster");
    let (leader_id, _term) = cluster
        .wait_leader(Duration::from_secs(5))
        .await
        .expect("elect leader");

    // Baseline durable write succeeds and populates the KV state machine.
    let base = cluster
        .client_write(leader_id, 1, b"durable-before-eio".to_vec())
        .await
        .expect("baseline write must succeed");
    assert_eq!(
        cluster
            .kv_get(leader_id, "k-1")
            .await
            .expect("kv_get baseline"),
        Some(b"durable-before-eio".to_vec())
    );
    let baseline_idx = base.log_index;

    // Wait briefly for all 3 nodes to finish applying the baseline write so no stale baseline WAL
    // flush is in flight before we flip EIO injection on.
    let settle_deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let mut all_settled = true;
        for id in 1..=3_u64 {
            let applied = cluster.status(id).await.map_or(0, |st| st.applied_index);
            if applied < baseline_idx {
                all_settled = false;
                break;
            }
        }
        if all_settled || std::time::Instant::now() >= settle_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Inject EIO into ALL 3 nodes' WALs so no quorum can persist the next entry.
    for id in 1..=3_u64 {
        cluster
            .wal_control(id)
            .expect("wal control")
            .set_inject_eio(true);
    }

    // Propose MUST return Err containing "PersistFailed" (NEVER Ok) and halt the leader rather
    // than skipping the failed Ready.
    let res = cluster
        .client_write(leader_id, 999, b"must-not-commit-under-eio".to_vec())
        .await;
    assert!(
        res.is_err(),
        "propose under all-node WAL EIO MUST fail with Err, got {res:?}"
    );
    let err_msg = res.unwrap_err();
    assert!(
        err_msg.contains("PersistFailed"),
        "expected PersistFailed error, got: {err_msg}"
    );

    // Wait briefly for followers to receive the parallel MsgAppend and observe their own WAL EIO.
    let fault_deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        let all_faulted =
            (1..=3_u64).all(|id| cluster.wal_control(id).expect("wal control").eio_injected() >= 1);
        if all_faulted || std::time::Instant::now() >= fault_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for id in 1..=3_u64 {
        let eio_count = cluster.wal_control(id).expect("wal control").eio_injected();
        assert!(
            eio_count >= 1,
            "node {id} WAL must have recorded at least 1 injected EIO fault (got {eio_count})"
        );
    }

    assert!(
        cluster.status(leader_id).await.is_err(),
        "leader event loop must have halted after WAL persistence error"
    );
    for id in 1..=3_u64 {
        if let Ok(st) = cluster.status(id).await {
            assert!(
                st.applied_index <= baseline_idx,
                "node {id} applied beyond baseline ({} > {baseline_idx}) under EIO",
                st.applied_index
            );
            assert_eq!(
                cluster.kv_get(id, "k-999").await.ok().flatten(),
                None,
                "node {id} must NOT have applied unpersisted k-999"
            );
        }
    }

    cluster.shutdown().await;
}

#[cfg(feature = "openraft-engine")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_3node_openraft_normal_and_stalled_disk() {
    if !bench_enabled() {
        return;
    }

    use rk_raft_spike::openraft_node::OpenRaftCluster;

    let profile = NetDelayProfile::lan_plus_tailscale_jitter();
    let dir = unique_tmp_dir("openraft-bench");
    let cluster = OpenRaftCluster::start(&dir, profile, 0x1234)
        .await
        .expect("start openraft cluster");
    let (leader_id, initial_term) = cluster
        .wait_leader(Duration::from_secs(5))
        .await
        .expect("openraft elect leader");

    // Warmup 5 writes.
    for i in 0..5_u64 {
        let _ = cluster
            .client_write(leader_id, i, vec![b'w'; 512])
            .await
            .expect("warmup write");
    }

    // Scenario 1: Normal healthy 3-node cluster (1 ms LAN RTT + 0..5 ms Tailscale jitter).
    let wal_bytes_before = cluster.wal_control(leader_id).unwrap().bytes_written();
    let term_before_normal = cluster.max_term();
    let mut normal_samples = Vec::with_capacity(80);
    for seq in 10..90_u64 {
        let (us, _idx) = cluster
            .client_write(leader_id, seq, vec![b'a'; 512])
            .await
            .expect("openraft normal write");
        normal_samples.push(us);
    }
    let normal_wal_bytes =
        cluster.wal_control(leader_id).unwrap().bytes_written() - wal_bytes_before;
    let normal_elections = cluster.max_term().saturating_sub(term_before_normal);
    let normal_stats = LatencyStats::from_samples_us(&normal_samples);

    // Scenario 2: Stalled Follower 200 ms disk stall (simulating NVMe stall on one follower).
    let follower_id = [1_u64, 2, 3]
        .into_iter()
        .find(|&id| id != leader_id)
        .expect("follower id");
    let follower_ctl = cluster.wal_control(follower_id).expect("follower wal");
    follower_ctl.set_stall_ms(200);
    let term_before_fstall = cluster.max_term();
    let mut fstall_samples = Vec::with_capacity(60);
    for seq in 100..160_u64 {
        let (us, _idx) = cluster
            .client_write(leader_id, seq, vec![b'b'; 512])
            .await
            .expect("openraft follower-stall write");
        fstall_samples.push(us);
    }
    let fstall_elections = cluster.max_term().saturating_sub(term_before_fstall);
    let fstall_stalls_fired = follower_ctl.stalls_injected();
    follower_ctl.set_stall_ms(0);
    let fstall_stats = LatencyStats::from_samples_us(&fstall_samples);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Scenario 3: Leader 200 ms disk stall (exposes serialized leader WAL vs network).
    let leader_ctl = cluster.wal_control(leader_id).expect("leader wal");
    leader_ctl.set_stall_ms(200);
    let term_before_lstall = cluster.max_term();
    let mut lstall_samples = Vec::with_capacity(10);
    for seq in 200..210_u64 {
        let (us, _idx) = cluster
            .client_write(leader_id, seq, vec![b'c'; 512])
            .await
            .expect("openraft leader-stall write");
        lstall_samples.push(us);
    }
    let lstall_elections = cluster.max_term().saturating_sub(term_before_lstall);
    let lstall_stalls_fired = leader_ctl.stalls_injected();
    leader_ctl.set_stall_ms(0);
    let lstall_stats = LatencyStats::from_samples_us(&lstall_samples);

    println!(
        "BENCH engine=openraft scenario=normal n={} apply_p50_us={} apply_p95_us={} max_us={} mean_us={} leader_wal_bytes={} elections={} initial_term={}",
        normal_stats.count,
        normal_stats.p50_us,
        normal_stats.p95_us,
        normal_stats.max_us,
        normal_stats.mean_us,
        normal_wal_bytes,
        normal_elections,
        initial_term
    );
    println!(
        "BENCH engine=openraft scenario=stalled_follower_200ms n={} apply_p50_us={} apply_p95_us={} max_us={} mean_us={} elections={} stalls_fired={}",
        fstall_stats.count,
        fstall_stats.p50_us,
        fstall_stats.p95_us,
        fstall_stats.max_us,
        fstall_stats.mean_us,
        fstall_elections,
        fstall_stalls_fired
    );
    println!(
        "BENCH engine=openraft scenario=leader_stall_200ms n={} apply_p50_us={} apply_p95_us={} max_us={} mean_us={} elections={} stalls_fired={}",
        lstall_stats.count,
        lstall_stats.p50_us,
        lstall_stats.p95_us,
        lstall_stats.max_us,
        lstall_stats.mean_us,
        lstall_elections,
        lstall_stalls_fired
    );

    assert!(fstall_stalls_fired > 0, "follower stall must actually fire");
    assert_eq!(
        fstall_elections, 0,
        "no spurious elections on follower stall"
    );
    assert!(
        fstall_stats.p95_us < 50_000,
        "follower stall p95 should stay well under 50 ms (got {} us)",
        fstall_stats.p95_us
    );

    cluster.shutdown().await;
}

#[cfg(feature = "raft-rs-engine")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn bench_3node_raft_rs_normal_and_stalled_disk() {
    if !bench_enabled() {
        return;
    }

    use rk_raft_spike::raft_rs_node::RaftRsCluster;

    let profile = NetDelayProfile::lan_plus_tailscale_jitter();
    let dir = unique_tmp_dir("raft-rs-bench");
    let cluster = RaftRsCluster::start(&dir, profile, 0x1234)
        .await
        .expect("start raft-rs cluster");
    let (leader_id, initial_term) = cluster
        .wait_leader(Duration::from_secs(5))
        .await
        .expect("raft-rs elect leader");

    // Warmup 5 keyed KV writes (exact same KV workload as openraft).
    for i in 0..5_u64 {
        let _ = cluster
            .client_write(leader_id, i, vec![b'w'; 512])
            .await
            .expect("warmup propose");
    }

    // Scenario 1: Normal healthy 3-node cluster.
    let wal_bytes_before = cluster.wal_control(leader_id).unwrap().bytes_written();
    let term_before_normal = cluster.max_term().await;
    let mut normal_commit = Vec::with_capacity(80);
    let mut normal_apply = Vec::with_capacity(80);
    for seq in 10..90_u64 {
        let t = cluster
            .client_write(leader_id, seq, vec![b'a'; 512])
            .await
            .expect("raft-rs normal write");
        normal_commit.push(t.quorum_commit_us);
        normal_apply.push(t.local_apply_us);
    }
    let normal_wal_bytes =
        cluster.wal_control(leader_id).unwrap().bytes_written() - wal_bytes_before;
    let normal_elections = cluster.max_term().await.saturating_sub(term_before_normal);
    let normal_c_stats = LatencyStats::from_samples_us(&normal_commit);
    let normal_a_stats = LatencyStats::from_samples_us(&normal_apply);

    // Scenario 2: Stalled Follower 200 ms disk stall.
    let follower_id = [1_u64, 2, 3]
        .into_iter()
        .find(|&id| id != leader_id)
        .expect("follower id");
    let follower_ctl = cluster.wal_control(follower_id).expect("follower wal");
    follower_ctl.set_stall_ms(200);
    let term_before_fstall = cluster.max_term().await;
    let mut fstall_commit = Vec::with_capacity(60);
    let mut fstall_apply = Vec::with_capacity(60);
    for seq in 100..160_u64 {
        let t = cluster
            .client_write(leader_id, seq, vec![b'b'; 512])
            .await
            .expect("raft-rs follower-stall write");
        fstall_commit.push(t.quorum_commit_us);
        fstall_apply.push(t.local_apply_us);
    }
    let fstall_elections = cluster.max_term().await.saturating_sub(term_before_fstall);
    let fstall_stalls_fired = follower_ctl.stalls_injected();
    follower_ctl.set_stall_ms(0);
    let fstall_c_stats = LatencyStats::from_samples_us(&fstall_commit);
    let fstall_a_stats = LatencyStats::from_samples_us(&fstall_apply);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Scenario 3: Leader 200 ms disk stall (demonstrates parallel MsgAppend -> both followers
    // forming quorum BEFORE leader WAL completes, while heartbeats never stall).
    let leader_ctl = cluster.wal_control(leader_id).expect("leader wal");
    leader_ctl.set_stall_ms(200);
    let term_before_lstall = cluster.max_term().await;
    let mut lstall_commit = Vec::with_capacity(10);
    let mut lstall_apply = Vec::with_capacity(10);
    for seq in 200..210_u64 {
        let t = cluster
            .client_write(leader_id, seq, vec![b'c'; 512])
            .await
            .expect("raft-rs leader-stall write");
        lstall_commit.push(t.quorum_commit_us);
        lstall_apply.push(t.local_apply_us);
    }
    let lstall_elections = cluster.max_term().await.saturating_sub(term_before_lstall);
    let lstall_stalls_fired = leader_ctl.stalls_injected();
    leader_ctl.set_stall_ms(0);
    let lstall_c_stats = LatencyStats::from_samples_us(&lstall_commit);
    let lstall_a_stats = LatencyStats::from_samples_us(&lstall_apply);

    // Confirm KV state machine actually applied all 5 + 80 + 60 + 10 = 155 unique keys on leader.
    let leader_st = cluster.status(leader_id).await.expect("leader status");
    assert_eq!(
        leader_st.kv_len, 155,
        "raft-rs leader KV map must contain all 155 written keys"
    );

    println!(
        "BENCH engine=raft-rs scenario=normal n={} commit_p50_us={} commit_p95_us={} apply_p50_us={} apply_p95_us={} max_us={} leader_wal_bytes={} elections={} initial_term={}",
        normal_a_stats.count,
        normal_c_stats.p50_us,
        normal_c_stats.p95_us,
        normal_a_stats.p50_us,
        normal_a_stats.p95_us,
        normal_a_stats.max_us,
        normal_wal_bytes,
        normal_elections,
        initial_term
    );
    println!(
        "BENCH engine=raft-rs scenario=stalled_follower_200ms n={} commit_p50_us={} commit_p95_us={} apply_p50_us={} apply_p95_us={} max_us={} elections={} stalls_fired={}",
        fstall_a_stats.count,
        fstall_c_stats.p50_us,
        fstall_c_stats.p95_us,
        fstall_a_stats.p50_us,
        fstall_a_stats.p95_us,
        fstall_a_stats.max_us,
        fstall_elections,
        fstall_stalls_fired
    );
    println!(
        "BENCH engine=raft-rs scenario=leader_stall_200ms n={} commit_p50_us={} commit_p95_us={} apply_p50_us={} apply_p95_us={} max_us={} elections={} stalls_fired={}",
        lstall_a_stats.count,
        lstall_c_stats.p50_us,
        lstall_c_stats.p95_us,
        lstall_a_stats.p50_us,
        lstall_a_stats.p95_us,
        lstall_a_stats.max_us,
        lstall_elections,
        lstall_stalls_fired
    );

    assert!(fstall_stalls_fired > 0, "follower stall must actually fire");
    assert_eq!(
        fstall_elections, 0,
        "no spurious elections on follower stall"
    );
    assert_eq!(lstall_elections, 0, "no spurious elections on leader stall");
    assert!(
        fstall_a_stats.p95_us < 50_000,
        "follower stall p95 should stay well under 50 ms (got {} us)",
        fstall_a_stats.p95_us
    );
    assert!(
        lstall_c_stats.p50_us < 50_000,
        "leader stall quorum commit (followers) should complete without waiting for 200ms leader disk (got {} us)",
        lstall_c_stats.p50_us
    );

    cluster.shutdown().await;
}
