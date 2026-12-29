//! What upstream v1.38's node e2e spec "Summary API when querying
//! /stats/summary should report resource usage through the stats api"
//! requires beyond CPU, memory and logs: system containers, `containerFs`,
//! writable-layer usage, the pod's available memory, the volume rule and the
//! node's default network interface.

use super::tests::{Fixture, NET_DEV, ONLY, cgroup, ctx, ctx_with, fixture, write};
use super::*;

const NOW: i64 = 1_800_000_000;
const STAT: &str = "anon 100\ninactive_file 200\npgfault 9\npgmajfault 1\n";

fn collect(fx: &Fixture, c: &SummaryCollector) -> Summary {
    c.collect_at("n1", &fx.pods, &ctx(), NOW, Instant::now())
        .unwrap()
}

fn names(s: &Summary) -> Vec<&str> {
    s.node
        .system_containers
        .iter()
        .map(|c| c.name.as_str())
        .collect()
}

/// `fixture()` with a kubelet (pid 77) in `/sys.slice/rk.service` and pods
/// below `/rk`.
fn system_fixture() -> Fixture {
    let mut fx = fixture();
    let root = fx.paths.cgroup_root.clone();
    let dir = root.join("sys.slice/rk.service");
    cgroup(&dir, 4_000_000, 5_000, STAT, "max\n");
    cgroup(&root.join("rk"), 6_000_000, 2_000, STAT, "max\n");
    let pid = fx.paths.proc_root.join("77");
    write(&pid, "cgroup", "0::/sys.slice/rk.service\n");
    fx.paths.kubelet_pid = Some(77);
    fx.paths.pods_cgroup = Some(PathBuf::from("rk"));
    fx
}

#[test]
fn system_containers_report_the_kubelet_and_pods_cgroups() {
    let fx = system_fixture();
    let c = SummaryCollector::new(fx.paths.clone());
    let t0 = Instant::now();
    let s = c.collect_at("n1", &fx.pods, &ctx(), NOW, t0).unwrap();
    assert_eq!(names(&s), ["kubelet", "pods"], "no runtime configured");
    let kubelet = s.node.system_containers.first().unwrap();
    let pods = s.node.system_containers.get(1).unwrap();
    let mem = kubelet.memory.unwrap();
    assert_eq!(
        (mem.usage_bytes, mem.working_set_bytes, mem.rss_bytes),
        (Some(5_000), Some(4_800), Some(100))
    );
    assert_eq!(mem.available_bytes, None, "no limit: nothing to count from");
    let cpu = kubelet.cpu.unwrap();
    assert_eq!(cpu.usage_core_nano_seconds, Some(4_000_000_000));
    assert!(kubelet.start_time.is_some() && pods.start_time.is_some());
    assert_eq!(
        pods.memory.unwrap().available_bytes,
        Some(16 * 1024 - 1_800),
        "pods are limited by the node's capacity"
    );
    for c in [kubelet, pods] {
        assert!(c.rootfs.is_none() && c.logs.is_none(), "{c:?}");
    }

    // Two seconds and 0.2 core-seconds later: 100 millicores; also with
    // `only_cpu_and_memory`, like upstream.
    let dir = fx.paths.cgroup_root.join("sys.slice/rk.service");
    write(&dir, "cpu.stat", "usage_usec 4200000\n");
    let t1 = t0 + Duration::from_secs(2);
    let s = c
        .collect_at("n1", &fx.pods, &ctx_with(ONLY), NOW + 2, t1)
        .unwrap();
    assert_eq!(names(&s), ["kubelet", "pods"]);
    let kubelet = s.node.system_containers.first().unwrap();
    assert_eq!(kubelet.cpu.unwrap().usage_nano_cores, Some(100_000_000));
    let mut out = String::new();
    encode_summary(&s, ONLY, &mut out).unwrap();
    assert!(
        out.starts_with(
            "{\"node\":{\"nodeName\":\"n1\",\"systemContainers\":[{\"name\":\"kubelet\",\"startTime\":\""
        ),
        "{out}"
    );
}

/// A cgroup's own limit wins over the node's capacity, a cgroup that is gone
/// leaves its entry out, and a path that leaves the cgroup root is refused.
#[test]
fn system_containers_never_guess() {
    let fx = system_fixture();
    let c = SummaryCollector::new(fx.paths.clone());
    let root = &fx.paths.cgroup_root;
    write(&root.join("rk"), "memory.max", "3000\n");
    let s = collect(&fx, &c);
    let pods = s.node.system_containers.get(1).unwrap();
    assert_eq!(pods.memory.unwrap().available_bytes, Some(1_200));

    let pid = fx.paths.proc_root.join("77");
    write(&fx.td.path().join("outside"), "cpu.stat", "usage_usec 1\n");
    for bad in ["0::/gone.service\n", "0::/../outside\n", "1:cpu:/x\n", ""] {
        write(&pid, "cgroup", bad);
        assert_eq!(names(&collect(&fx, &c)), ["pods"], "{bad:?}");
    }
    // The root cgroup is the node: its figures, limited by its capacity.
    write(&pid, "cgroup", "0::/\n");
    let s = collect(&fx, &c);
    let kubelet = s.node.system_containers.first().unwrap();
    assert_eq!(kubelet.memory, s.node.memory);
}

/// The runtime is the process listening on the runtime socket, of either
/// socket type; one that shares the kubelet's cgroup reports that cgroup.
#[cfg(target_os = "linux")]
#[test]
fn runtime_system_container_is_the_socket_listeners_cgroup() {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType};
    for kind in [SocketType::SEQPACKET, SocketType::STREAM] {
        let mut fx = system_fixture();
        let path = fx.td.path().join("rt.sock");
        fx.paths.runtime_socket = Some(path.clone());
        let c = SummaryCollector::new(fx.paths.clone());
        assert_eq!(names(&collect(&fx, &c)), ["kubelet", "pods"], "no socket");

        let listener = rustix::net::socket(AddressFamily::UNIX, kind, None).unwrap();
        rustix::net::bind(&listener, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        rustix::net::listen(&listener, 4).unwrap();
        // This process listens; the fixture's procfs says where it runs.
        let me = fx.paths.proc_root.join(std::process::id().to_string());
        write(&me, "cgroup", "0::/sys.slice/rt.service\n");
        let rt = fx.paths.cgroup_root.join("sys.slice/rt.service");
        cgroup(&rt, 1_000_000, 700, STAT, "max\n");
        let s = collect(&fx, &c);
        assert_eq!(names(&s), ["kubelet", "runtime", "pods"]);
        let runtime = s.node.system_containers.get(1).unwrap();
        let mem = runtime.memory.unwrap();
        assert_eq!((mem.usage_bytes, mem.available_bytes), (Some(700), None));

        write(&me, "cgroup", "0::/sys.slice/rk.service\n");
        let s = collect(&fx, &c);
        assert_eq!(names(&s), ["kubelet", "runtime", "pods"]);
        let kubelet = s.node.system_containers.first().unwrap();
        let runtime = s.node.system_containers.get(1).unwrap();
        assert_eq!(runtime.memory, kubelet.memory, "one shared cgroup");

        // The process is gone and nothing listens any more.
        drop(listener);
        std::fs::remove_file(me.join("cgroup")).unwrap();
        assert_eq!(names(&collect(&fx, &c)), ["kubelet", "pods"]);
    }
}

#[test]
fn container_fs_is_the_writable_layers_filesystem() {
    let mut fx = fixture();
    let s = collect(&fx, &SummaryCollector::new(fx.paths.clone()));
    let rt = s.node.runtime.unwrap();
    assert!(rt.container_fs.is_some());
    assert_eq!(rt.container_fs, rt.image_fs, "one filesystem for both");

    // Known even when the image filesystem is not.
    let layers = fx.td.path().join("rt/containers");
    std::fs::create_dir_all(&layers).unwrap();
    fx.paths.writable_layers = Some(layers);
    fx.paths.image_fs = None;
    let s = collect(&fx, &SummaryCollector::new(fx.paths.clone()));
    let fs = s.node.runtime.as_ref().unwrap().container_fs.unwrap();
    assert!(fs.capacity_bytes.unwrap() > 0 && fs.used_bytes.is_some());
    let mut out = String::new();
    encode_summary(&s, SummaryOptions::default(), &mut out).unwrap();
    assert!(
        out.contains("\"runtime\":{\"containerFs\":{\"time\":"),
        "{out}"
    );
}

/// `fixture()` whose container `a` has a writable layer with a 64 KiB file.
fn layer_fixture() -> Fixture {
    let mut fx = fixture();
    let layers = fx.td.path().join("rt/containers");
    let upper = layers.join("id-a/upper/tmp");
    write(&upper, "data", &"w".repeat(64 * 1024));
    fx.paths.writable_layers = Some(layers);
    let pod = fx.pods.first_mut().unwrap();
    pod.containers.first_mut().unwrap().runtime_id = Some("id-a".into());
    fx
}

#[test]
fn rootfs_usage_is_the_writable_layer() {
    let fx = layer_fixture();
    let without = {
        let mut paths = fx.paths.clone();
        paths.writable_layers = None;
        collect(&fx, &SummaryCollector::new(paths))
    };
    let s = collect(&fx, &SummaryCollector::new(fx.paths.clone()));
    let pod = s.pods.first().unwrap();
    let rootfs = pod.containers.first().unwrap().rootfs.unwrap();
    let used = rootfs.used_bytes.unwrap();
    assert!((64 * 1024..1 << 20).contains(&used), "{rootfs:?}");
    assert_eq!(rootfs.inodes_used, Some(3), "upper + tmp + data");
    assert!(rootfs.capacity_bytes.unwrap() > used);
    let eph = |s: &Summary| {
        let e = s.pods.first().unwrap().ephemeral_storage.unwrap();
        (e.used_bytes.unwrap(), e.inodes_used.unwrap())
    };
    let (before, after) = (eph(&without), eph(&s));
    assert_eq!(after, (before.0 + used, before.1 + 3), "ephemeral-storage");
    let b = pod.containers.get(1).unwrap().rootfs.unwrap();
    assert_eq!(b.used_bytes, None, "no layer known for b");
}

/// A layer that is missing, or whose path is a symlink or leaves the layers
/// root, is omitted together with the pod total it belongs to.
#[test]
fn unmeasurable_layers_are_omitted_not_guessed() {
    let mut fx = layer_fixture();
    let layers = fx.paths.writable_layers.clone().unwrap();
    let outside = fx.td.path().join("rt/outside/upper");
    write(&outside, "secret", "s");
    std::fs::create_dir_all(layers.join("id-link")).unwrap();
    std::os::unix::fs::symlink(&outside, layers.join("id-link/upper")).unwrap();
    let c = SummaryCollector::new(fx.paths.clone());
    for id in ["id-gone", "id-link", "../outside", ".."] {
        let pod = fx.pods.first_mut().unwrap();
        pod.containers.first_mut().unwrap().runtime_id = Some(id.into());
        let s = collect(&fx, &c);
        let pod = s.pods.first().unwrap();
        let rootfs = pod.containers.first().unwrap().rootfs.unwrap();
        assert_eq!((rootfs.used_bytes, rootfs.inodes_used), (None, None));
        assert!(rootfs.capacity_bytes.is_some(), "{id}");
        assert_eq!(pod.ephemeral_storage.unwrap().used_bytes, None, "{id}");
    }
}

/// Layers are walked last from the shared request budget: running out there
/// costs only the layer's value, never logs, volumes or the request.
#[test]
fn layer_walks_share_the_budget_and_come_last() {
    let fx = layer_fixture();
    let c = SummaryCollector::new(fx.paths.clone());
    let run = |budget: usize| {
        let far = Instant::now() + Duration::from_secs(600);
        let ctx = CollectCtx::with_budget(SummaryOptions::default(), far, budget);
        let s = c.collect_at("n1", &fx.pods, &ctx, NOW, Instant::now());
        (s.unwrap(), ctx.fs_entries_used())
    };
    let (_, all) = run(1_000);
    // The layer holds the last two entries (`tmp`, `data`).
    let (s, used) = run(all - 1);
    assert_eq!(used, all - 1);
    let pod = s.pods.first().unwrap();
    let a = pod.containers.first().unwrap();
    assert!(a.logs.unwrap().used_bytes.is_some(), "logs measured first");
    let vol = pod.volume.first().unwrap();
    assert!(vol.fs.used_bytes.is_some(), "volumes measured first");
    assert_eq!(a.rootfs.unwrap().used_bytes, None, "the layer did not fit");

    let only = ctx_with(ONLY);
    c.collect_at("n1", &fx.pods, &only, NOW, Instant::now())
        .unwrap();
    assert_eq!(only.fs_entries_used(), 0, "no walk for cpu and memory");
}

/// The time limit of the layer walks gives up the reading, not the request,
/// and is never more than half of the time left.
#[test]
fn layer_walk_time_is_bounded_below_the_deadline() {
    let td = tempfile::tempdir().unwrap();
    for i in 0..(DEADLINE_CHECK_EVERY * 2) {
        write(td.path(), &format!("f{i}"), "x");
    }
    let fd = open_trusted_root(td.path()).unwrap();
    let past = Some(Instant::now());
    assert_eq!(du_fd_until(fd.as_fd(), 1_000, past, &ctx()), Ok(None));
    let soon = Some(Instant::now() + Duration::from_secs(600));
    let du = du_fd_until(fd.as_fd(), 1_000, soon, &ctx()).unwrap();
    assert!(du.is_some());

    let left = |secs| {
        let now = Instant::now();
        let ctx = CollectCtx::new(SummaryOptions::default(), now + Duration::from_secs(secs));
        ctx.soft_deadline(MAX_LAYER_WALK_TIME) - now
    };
    assert!(
        left(1) <= Duration::from_millis(501),
        "half of what is left"
    );
    let long = left(600);
    assert!((2_000..2_500).contains(&long.as_millis()), "{long:?}");
}

#[test]
fn pod_available_memory_counts_from_the_pod_limit() {
    let mut fx = fixture();
    fx.pods.first_mut().unwrap().memory_limit = Some(1_000);
    let c = SummaryCollector::new(fx.paths.clone());
    let available = |s: &Summary| s.pods.first().unwrap().memory.unwrap().available_bytes;
    assert_eq!(available(&collect(&fx, &c)), Some(650), "1000 - 350");
    // The limit the kernel enforces on the pod wins.
    let dir = fx.paths.cgroup_root.join("rk/pod-u1");
    write(&dir, "memory.max", "500\n");
    assert_eq!(available(&collect(&fx, &c)), Some(150));
}

/// The rule is the volume's kind, not its name or that a directory exists: a
/// projected token volume is metered, a directory that belongs to no metered
/// volume is not reported.
#[test]
fn only_metered_volumes_are_reported() {
    let mut fx = fixture();
    let vols = fx.td.path().join("kubelet/pods/u1/volumes");
    write(&vols.join("host"), "f", "x");
    write(&vols.join("kube-api-access-x2x4z"), "token", "t");
    let pod = fx.pods.first_mut().unwrap();
    pod.metered_volumes = vec!["cache".into(), "kube-api-access-x2x4z".into()];
    let s = collect(&fx, &SummaryCollector::new(fx.paths.clone()));
    let volumes = &s.pods.first().unwrap().volume;
    let got: Vec<&str> = volumes.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(got, ["cache", "kube-api-access-x2x4z"]);
}

/// Upstream fills the node's inline interface only for `eth0`. The Summary
/// API e2e test accepts an empty name or `eth0`, never the real uplink.
#[test]
fn node_without_eth0_has_an_empty_default_interface() {
    let fx = fixture();
    let dev = format!(
        "{}  wlan0: 11 1 2 0 0 0 0 0 13 1 3 0 0 0 0 0\n",
        NET_DEV.replace("eth0", "enp39s0")
    );
    write(&fx.paths.proc_root.join("net"), "dev", &dev);
    write(&fx.paths.proc_root.join("4242/net"), "dev", &dev);
    let s = SummaryCollector::new(fx.paths.clone())
        .collect_at("n1", &fx.pods, &ctx(), 1_800_000_002, Instant::now())
        .unwrap();

    let net = s.node.network.as_ref().unwrap();
    assert_eq!(net.default, InterfaceStats::default());
    let iface = |name: &str, rx, rx_err, tx, tx_err| InterfaceStats {
        name: name.into(),
        rx_bytes: Some(rx),
        rx_errors: Some(rx_err),
        tx_bytes: Some(tx),
        tx_errors: Some(tx_err),
    };
    assert_eq!(
        net.interfaces,
        [
            iface("enp39s0", 5000, 1, 7000, 2),
            iface("wlan0", 11, 2, 13, 3)
        ],
        "every interface keeps its counters"
    );

    let mut out = String::new();
    encode_summary(&s, SummaryOptions::default(), &mut out).unwrap();
    let (node, _pods) = out.split_once("\"pods\":").unwrap();
    let want = "\"network\":{\"time\":\"2027-01-15T08:00:02Z\",\"name\":\"\",\"interfaces\":[{\"name\":\"enp39s0\",\"rxBytes\":5000,";
    assert!(node.contains(want), "missing {want} in {node}");

    // Pods keep the busiest-interface fallback.
    let pod = s.pods.first().unwrap().network.as_ref().unwrap();
    assert_eq!(pod.default.name, "enp39s0");
}

#[test]
fn node_with_eth0_reports_it_even_when_another_interface_is_busier() {
    let mut ifaces = parse_net_dev(NET_DEV);
    ifaces.retain(|i| i.name == "eth0");
    let eth0 = ifaces.first().unwrap().clone();
    ifaces.push(InterfaceStats {
        name: "enp39s0".into(),
        rx_bytes: Some(1_000_000),
        ..InterfaceStats::default()
    });
    let net = node_network_stats(ifaces, 5).unwrap();
    assert_eq!(net.default, eth0);
    assert_eq!(net.interfaces.len(), 2);
    assert!(node_network_stats(Vec::new(), 5).is_none());
}
