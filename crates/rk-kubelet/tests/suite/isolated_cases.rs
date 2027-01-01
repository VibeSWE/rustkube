//! Kubelet side of the upstream `NodeConformance` cases that need their own
//! node: the static CPU manager and `imageMaximumGCAge`.

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::cpu_manager::{CpuSet, Topology};

use super::harness::{Harness, config, container, pod, wait_until};

/// Four CPUs, two cores of two threads.
fn topology(dir: &std::path::Path) -> Topology {
    std::fs::write(dir.join("online"), "0-3\n").expect("online");
    for cpu in 0..4 {
        let t = dir.join(format!("cpu{cpu}/topology"));
        std::fs::create_dir_all(&t).expect("mkdir");
        std::fs::write(t.join("physical_package_id"), "0\n").expect("package");
        std::fs::write(t.join("core_id"), format!("{}\n", cpu % 2)).expect("core");
    }
    Topology::from_sysfs(dir).expect("topology")
}

fn with_cpu(name: &str, cpu: &str) -> v1::Container {
    let mut c = container(name);
    let q = |s: &str| rk_api_meta::Quantity::parse(s).expect("quantity");
    let r = Some(BTreeMap::from([
        ("cpu".to_owned(), q(cpu)),
        ("memory".to_owned(), q("64Mi")),
    ]));
    c.resources.requests.clone_from(&r);
    c.resources.limits = r;
    c
}

/// Upstream `cpu_manager_test.go`: a guaranteed container asking for whole
/// CPUs is created on its own, everything else is moved off them, and they
/// come back when the pod is gone.
#[tokio::test(start_paused = true)]
async fn exclusive_cpus_leave_and_rejoin_the_shared_pool() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.cpu_manager_static = true;
    cfg.reserved_system_cpus = CpuSet::parse("0").expect("cpus");
    cfg.cpu_topology = Some(topology(dir.path()));
    let h = Harness::start_with(cfg).await;
    let running = |name: &str| h.pod(name).is_some_and(|p| p.status.phase == "Running");
    let cpus = |uid: &str, name: &str| {
        let listed = h.containers_named(uid, name);
        let newest = listed.last().expect("container");
        let config = h.rt.container_config(&newest.id).expect("config");
        config.cpuset_cpus
    };

    let shared = h
        .create_pod(&pod("shared", vec![container("app")]))
        .metadata
        .uid;
    wait_until("shared pod", Duration::from_secs(30), || running("shared")).await;
    assert_eq!(cpus(&shared, "app"), "0-3");

    let pinned = h
        .create_pod(&pod("pinned", vec![with_cpu("app", "1")]))
        .metadata
        .uid;
    wait_until("pinned pod", Duration::from_secs(30), || running("pinned")).await;
    let own = cpus(&pinned, "app");
    let own_set = CpuSet::parse(&own).expect("cpu list");
    assert_eq!(own_set.len(), 1, "{own}");
    assert_ne!(own, "0", "the reserved CPU is never exclusive");
    wait_until("shared pool shrank", Duration::from_secs(30), || {
        let list = CpuSet::parse(&cpus(&shared, "app")).expect("cpu list");
        list.len() == 3 && !list.iter().any(|c| own_set.iter().any(|o| o == c))
    })
    .await;

    h.api
        .delete::<v1::Pod>(super::harness::NS, "pinned", Some(0))
        .expect("delete");
    wait_until("shared pool grew", Duration::from_secs(60), || {
        cpus(&shared, "app") == "0-3"
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Upstream `image_gc_test.go` "when ImageMaximumGCAge is set": an image no
/// pod uses is collected at the first collection after its maximum age, one a
/// pod uses stays.
#[tokio::test(start_paused = true)]
async fn images_unused_for_the_maximum_age_are_collected() {
    const IDLE: &str = "registry.local/idle:1";
    for (max_age, collected) in [(Duration::from_secs(60), true), (Duration::ZERO, false)] {
        let mut cfg = config();
        cfg.image_maximum_gc_age = max_age;
        let h = Harness::start_with(cfg).await;
        h.images.preload(IDLE);
        let used = pod("web", vec![container("app")]);
        h.create_pod(&used);
        wait_until("Running", Duration::from_secs(30), || {
            h.pod("web").is_some_and(|p| p.status.phase == "Running")
        })
        .await;
        tokio::time::sleep(Duration::from_secs(4 * 60)).await;
        assert_eq!(h.images.reclaimed(), Vec::<String>::new());
        tokio::time::sleep(Duration::from_secs(7 * 60)).await;
        let want: &[&str] = if collected { &[IDLE] } else { &[] };
        assert_eq!(h.images.reclaimed(), want, "imageMaximumGCAge {max_age:?}");
        h.kubelet.shutdown().await;
    }
}

/// A runtime that cannot pin CPUs or spare the other processes on an OOM stops a
/// kubelet configured for it. One that does not say (it is down) does not: that
/// kubelet has pods to recover, and each launch asks again.
#[tokio::test(start_paused = true)]
async fn a_runtime_without_a_configured_policy_stops_the_kubelet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut pinned = config();
    pinned.cpu_manager_static = true;
    pinned.reserved_system_cpus = CpuSet::parse("0").expect("cpus");
    pinned.cpu_topology = Some(topology(dir.path()));
    let mut oom = config();
    oom.single_process_oom_kill = true;
    for (cfg, names) in [
        (pinned, Some("cpuset")),
        (oom, Some("singleProcessOOMKill")),
        (config(), None),
    ] {
        for answer in [Some(false), None, Some(true)] {
            let h = Harness::build(cfg.clone());
            h.rt.set_launch_policies(answer);
            let started = h.kubelet.start().await;
            match names.filter(|_| answer == Some(false)) {
                Some(name) => {
                    let e = started.expect_err(name).to_string();
                    assert!(e.contains(name), "{e}");
                }
                None => started.expect("start"),
            }
            h.kubelet.shutdown().await;
        }
    }
}
