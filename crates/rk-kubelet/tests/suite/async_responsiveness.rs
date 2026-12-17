//! Tokio 2-worker timer-wakeup responsiveness test under concurrent disk-backed
//! kubelet checkpoint persists and static-pod directory scans.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant as StdInstant};

use rk_kubelet::SystemClock;
use rk_kubelet::checkpoint::CheckpointDir;

use super::harness::{Harness, NS, config, container, pod};

struct DiskScratchDir(PathBuf);

impl DiskScratchDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = if std::path::Path::new("/var/tmp").is_dir() {
            PathBuf::from("/var/tmp")
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!(
            "rk-kubelet-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create disk scratch dir");
        Self(dir)
    }
}

impl Drop for DiskScratchDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

fn static_pod_yaml(name: &str, rev: usize) -> String {
    format!(
        "apiVersion: v1\n\
         kind: Pod\n\
         metadata:\n  name: {name}\n  namespace: {NS}\n\
         spec:\n  restartPolicy: Always\n  containers:\n  - name: app\n    image: registry.local/static:v{rev}\n"
    )
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted.get(idx).copied().unwrap_or(0.0)
}

#[test]
fn tokio_two_worker_responsiveness_under_checkpoint_and_static_pod_churn() {
    let scratch = DiskScratchDir::new("tokio-resp");
    let ckpt_path = scratch.0.join("checkpoints");
    let manifest_dir = scratch.0.join("manifests");
    std::fs::create_dir_all(&manifest_dir).expect("create manifest dir");

    // Pre-populate static pod manifests so startup + waves exercise DirScanner::scan
    // and concurrent checkpoint persistence on a persistent filesystem.
    for i in 0..12 {
        std::fs::write(
            manifest_dir.join(format!("static-{i:02}.yaml")),
            static_pod_yaml(&format!("sp-{i:02}"), 1),
        )
        .expect("write initial static manifest");
    }

    let ckpt = Arc::new(CheckpointDir::open(&ckpt_path).expect("open disk checkpoint dir"));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build 2-worker tokio runtime");

    let stalls_ms: Vec<f64> = rt.block_on(async move {
        let mut cfg = config();
        cfg.checkpoints = Some(ckpt);
        cfg.static_pod_path = Some(manifest_dir.clone());
        cfg.resources.pods = 110;
        let h = Harness::build_with_clock(cfg, Arc::new(SystemClock));
        h.kubelet.start().await.expect("start kubelet");

        let done = Arc::new(AtomicBool::new(false));
        let probe_done = Arc::clone(&done);
        let probe = tokio::spawn(async move {
            let mut stalls = Vec::with_capacity(256);
            let tick = Duration::from_millis(5);
            while !probe_done.load(Ordering::Relaxed) {
                let t0 = StdInstant::now();
                // PERF-ALLOW(fast-polling-timer): timer-wakeup latency probe in test
                tokio::time::sleep(tick).await;
                let elapsed = t0.elapsed();
                let overshoot_ms = elapsed.saturating_sub(tick).as_secs_f64() * 1000.0;
                stalls.push(overshoot_ms);
            }
            stalls
        });

        // Wave 1: create 24 API pods (half with hostUsers: false to trigger userns checkpoint)
        for i in 0..24 {
            let mut p = pod(&format!("churn-{i:02}"), vec![container("app")]);
            if i % 2 == 0 {
                p.spec.host_users = Some(false);
            }
            p.spec.termination_grace_period_seconds = Some(0);
            h.create_pod(&p);
        }

        // Concurrently rewrite static pod manifests across 3 waves from a background OS thread
        // (so manifest writes themselves do not block Tokio; only the kubelet's own scanner &
        // checkpoint writes affect Tokio workers).
        let mdir = manifest_dir.clone();
        let writer = std::thread::Builder::new()
            .name("static-pod-churn".to_owned())
            .stack_size(512 * 1024)
            .spawn(move || {
                for wave in 2..=4 {
                    for i in 0..12 {
                        let path = mdir.join(format!("static-{i:02}.yaml"));
                        drop(std::fs::write(
                            &path,
                            static_pod_yaml(&format!("sp-{i:02}"), wave),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(40));
                }
            })
            .expect("spawn manifest writer");

        // Wait until at least 20 API pods have reached Running (or timeout after 10s).
        let wait_start = StdInstant::now();
        while wait_start.elapsed() < Duration::from_secs(10) {
            let running = (0..24)
                .filter(|i| {
                    h.pod(&format!("churn-{i:02}"))
                        .is_some_and(|p| p.status.phase == "Running")
                })
                .count();
            if running >= 24 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Wave 2: delete 16 API pods to trigger remove_pod / userns.release / prior_ckpt.release.
        for i in 0..16 {
            drop(
                h.api
                    .delete::<rk_api_core::core_v1::Pod>(NS, &format!("churn-{i:02}"), Some(0)),
            );
        }
        drop(writer.join());

        let del_wait = StdInstant::now();
        while del_wait.elapsed() < Duration::from_secs(5) {
            let remaining = (0..16)
                .filter(|i| h.pod(&format!("churn-{i:02}")).is_some())
                .count();
            if remaining == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        done.store(true, Ordering::Relaxed);
        let stalls = probe.await.expect("probe join");
        h.kubelet.shutdown().await;
        stalls
    });

    let mut sorted = stalls_ms;
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    let p50 = percentile(&sorted, 0.50);
    let p95 = percentile(&sorted, 0.95);
    let p99 = percentile(&sorted, 0.99);
    let max = sorted.last().copied().unwrap_or(0.0);
    let gt20 = sorted.iter().filter(|&&v| v > 20.0).count();
    let gt50 = sorted.iter().filter(|&&v| v > 50.0).count();
    println!(
        "TOKIO_RESPONSIVENESS_BENCH samples={n} p50_ms={p50:.3} p95_ms={p95:.3} p99_ms={p99:.3} max_ms={max:.3} stalls_gt_20ms={gt20} stalls_gt_50ms={gt50}"
    );
    assert!(n >= 20, "expected >= 20 timer probe samples, got {n}");
}
