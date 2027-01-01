//! Unit tests for cAdvisor `/metrics/cadvisor` collection and Prometheus encoding.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use super::*;

/// Minimal Prometheus text exposition parser for validating every sample,
/// label set, and numeric value against upstream `container_metrics_test.go`.
#[derive(Debug)]
struct ParsedSample {
    labels: BTreeMap<String, String>,
    value: f64,
}

fn parse_prometheus(text: &str) -> BTreeMap<String, Vec<ParsedSample>> {
    let mut out: BTreeMap<String, Vec<ParsedSample>> = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (metric_part, val_str) = if let Some(brace_end) = line.rfind('}') {
            let (m, rest) = line.split_at(brace_end + 1);
            (m, rest.trim())
        } else {
            let mut sp = line.split_whitespace();
            (sp.next().unwrap(), sp.next().unwrap())
        };
        let value = val_str
            .parse::<f64>()
            .unwrap_or_else(|e| panic!("invalid float {val_str:?} on line {line:?}: {e}"));
        assert!(!value.is_nan(), "NaN sample on line {line:?}");
        let (name, labels) = if let Some((n, raw_labels)) = metric_part.split_once('{') {
            let raw_labels = raw_labels.trim_end_matches('}');
            let mut map = BTreeMap::new();
            for pair in raw_labels.split(',') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap();
                let unquoted = v.trim_matches('"').to_owned();
                map.insert(k.to_owned(), unquoted);
            }
            (n.to_owned(), map)
        } else {
            (metric_part.to_owned(), BTreeMap::new())
        };
        out.entry(name)
            .or_default()
            .push(ParsedSample { labels, value });
    }
    out
}

#[test]
fn cpu_weight_and_page_rounding_invariants() {
    assert_eq!(cpu_weight_to_shares(0), 2);
    assert_eq!(cpu_weight_to_shares(1), 2);
    assert_eq!(cpu_weight_to_shares(100), 1024);
    assert_eq!(cpu_weight_to_shares(10_000), 262_144);
    assert_eq!(cpu_weight_to_shares(99_999), 262_144);
    assert_eq!(milli_cpu_to_shares(0), 2);
    assert_eq!(milli_cpu_to_shares(1), 2);
    assert_eq!(milli_cpu_to_shares(1000), 1024);

    // 80M rounded down to 4K page boundary matches upstream container_metrics_test.go:84
    assert_eq!(round_down_to_page_size(80_000_000, 4096), 79_998_976);
    assert_eq!(round_down_to_page_size(80_000_000, 65536), 79_953_920);
    assert_eq!(round_down_to_page_size(0, 4096), 0);
}

#[test]
fn collects_real_proc_self_fd_socket_threads_and_ulimits() {
    // Create an open UDP socket so /proc/self/fd has at least one `socket:[...]` target.
    let _sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let pid = std::process::id();
    let agg = collect_proc_pids(Path::new("/proc"), &[pid]);
    assert_eq!(agg.processes, 1);
    assert!(
        agg.file_descriptors >= 4,
        "expected >=4 fds for self, got {}",
        agg.file_descriptors
    );
    assert!(
        agg.sockets >= 1,
        "expected >=1 open socket for self, got {}",
        agg.sockets
    );
    assert!(
        agg.threads.unwrap_or(0) >= 1,
        "expected >=1 thread for self, got {:?}",
        agg.threads
    );
    let soft = agg
        .ulimit_max_open_files_soft
        .expect("Max open files soft limit");
    assert!(
        soft <= 1_073_741_816,
        "ulimit soft {soft} out of Linux bounds"
    );
}

struct FixtureSpec<'a> {
    ns: &'a str,
    pod: &'a str,
    pid: u32,
    now: f64,
    cpu_us: u64,
    rbytes: u64,
    wbytes: u64,
}

fn write_container_fixture(
    cg_root: &Path,
    proc_root: &Path,
    spec: &FixtureSpec<'_>,
) -> CadvisorContainerTarget {
    let &FixtureSpec {
        ns,
        pod,
        pid,
        now,
        cpu_us,
        rbytes,
        wbytes,
    } = spec;
    let rel = PathBuf::from(format!("rustkube/pod-{pod}/ctr-busybox-{pid}"));
    let cdir = cg_root.join(&rel);
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(
        cdir.join("cpu.stat"),
        format!(
            "usage_usec {cpu_us}\nuser_usec {}\nsystem_usec {}\nnr_periods 10\nnr_throttled 0\nthrottled_usec 0\n",
            cpu_us * 3 / 4,
            cpu_us / 4,
        ),
    )
    .unwrap();
    std::fs::write(cdir.join("cpu.max"), "max 100000\n").unwrap();
    std::fs::write(cdir.join("cpu.weight"), "1\n").unwrap();
    std::fs::write(cdir.join("memory.current"), "2097152\n").unwrap();
    std::fs::write(
        cdir.join("memory.stat"),
        "anon 1048576\nfile 524288\nfile_mapped 65536\ninactive_file 131072\npgfault 420\npgmajfault 2\n",
    )
    .unwrap();
    std::fs::write(cdir.join("memory.peak"), "3145728\n").unwrap();
    std::fs::write(
        cdir.join("memory.events"),
        "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
    )
    .unwrap();
    std::fs::write(cdir.join("memory.max"), "80000000\n").unwrap();
    std::fs::write(cdir.join("memory.low"), "0\n").unwrap();
    std::fs::write(cdir.join("memory.swap.current"), "0\n").unwrap();
    std::fs::write(cdir.join("memory.swap.max"), "0\n").unwrap();
    std::fs::write(
        cdir.join("io.stat"),
        format!("8:0 rbytes={rbytes} wbytes={wbytes} rios=2 wios=3 dbytes=0 dios=0\n"),
    )
    .unwrap();
    std::fs::write(cdir.join("pids.current"), "2\n").unwrap();
    std::fs::write(cdir.join("pids.max"), "max\n").unwrap();
    std::fs::write(cdir.join("cgroup.procs"), format!("{pid}\n")).unwrap();

    let pdir = proc_root.join(pid.to_string());
    std::fs::create_dir_all(pdir.join("fd")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("/dev/null", pdir.join("fd/0")).unwrap();
        symlink("pipe:[111]", pdir.join("fd/1")).unwrap();
        symlink("socket:[222]", pdir.join("fd/3")).unwrap();
    }
    std::fs::write(pdir.join("status"), "Name:\tsh\nThreads:\t2\n").unwrap();
    std::fs::write(
        pdir.join("limits"),
        "Limit                     Soft Limit           Hard Limit           Units     \n\
         Max open files            1048576              1048576              files     \n",
    )
    .unwrap();
    std::fs::create_dir_all(pdir.join("net")).unwrap();
    std::fs::write(
        pdir.join("net/dev"),
        "Inter-|   Receive                                                |  Transmit\n\
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
            lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n\
          eth0:     512       4    0    0    0     0          0         0      384       3    0    0    0     0       0          0\n",
    )
    .unwrap();

    CadvisorContainerTarget {
        namespace: ns.to_owned(),
        pod: pod.to_owned(),
        container: "busybox-container".to_owned(),
        runtime_id: format!("busybox-{pid}"),
        image: "registry.k8s.io/e2e-test-images/busybox:1.36.1-1".to_owned(),
        cgroup_rel_path: rel,
        start_time_seconds: Some(now - 5.0),
        spec_cpu_request_milli: 0,
        spec_memory_limit_bytes: 80_000_000,
        fs_usage_bytes: 16_384,
    }
}

fn assert_upstream_bounds(parsed: &BTreeMap<String, Vec<ParsedSample>>, ns: &str, now: f64) {
    assert_upstream_container_bounds(parsed, ns, now);
    assert_upstream_node_fs_keys(parsed);
    assert_upstream_network_bounds(parsed, ns);
}

fn assert_upstream_container_bounds(
    parsed: &BTreeMap<String, Vec<ParsedSample>>,
    ns: &str,
    now: f64,
) {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let required_bounds: &[(&str, f64, f64)] = &[
        ("container_blkio_device_usage_total", 0.0, 10_000_000.0),
        ("container_cpu_system_seconds_total", 0.0, 100.0),
        ("container_cpu_usage_seconds_total", 0.0, 100.0),
        ("container_cpu_user_seconds_total", 0.0, 100.0),
        ("container_file_descriptors", 0.0, 100.0),
        ("container_fs_reads_bytes_total", 0.0, 10_000_000.0),
        ("container_fs_reads_total", 0.0, 100.0),
        ("container_fs_usage_bytes", 0.0, 1_000_000.0),
        ("container_fs_writes_bytes_total", 0.0, 1_000_000.0),
        ("container_fs_writes_total", 0.0, 200.0),
        ("container_last_seen", now - 60.0, now + 120.0),
        ("container_memory_cache", 0.0, 10.0 * MB),
        ("container_memory_events_high_total", 0.0, 100.0),
        ("container_memory_events_max_total", 0.0, 100.0),
        ("container_memory_failcnt", 0.0, 0.0),
        ("container_memory_failures_total", 0.0, 1_000_000.0),
        ("container_memory_mapped_file", 0.0, 10_000_000.0),
        ("container_memory_max_usage_bytes", 0.0, 80.0 * MB),
        ("container_memory_rss", 10.0 * KB, 80.0 * MB),
        ("container_memory_swap", 0.0, 0.0),
        ("container_memory_usage_bytes", 10.0 * KB, 80.0 * MB),
        ("container_memory_working_set_bytes", 10.0 * KB, 80.0 * MB),
        ("container_oom_events_total", 0.0, 0.0),
        ("container_processes", 0.0, 10.0),
        ("container_sockets", 0.0, 10.0),
        ("container_spec_cpu_period", 100_000.0, 100_000.0),
        ("container_spec_cpu_shares", 2.0, 2.0),
        (
            "container_spec_memory_limit_bytes",
            79_953_920.0,
            79_998_976.0,
        ),
        ("container_spec_memory_reservation_limit_bytes", 0.0, 0.0),
        ("container_spec_memory_swap_limit_bytes", 0.0, 80.0 * MB),
        ("container_start_time_seconds", now - 60.0, now + 120.0),
        ("container_threads", 0.0, 10.0),
        ("container_threads_max", 0.0, 100_000.0),
        ("container_ulimits_soft", 0.0, 1_073_741_816.0),
    ];

    for &(metric, lo, hi) in required_bounds {
        let samples = parsed
            .get(metric)
            .unwrap_or_else(|| panic!("missing required cAdvisor metric {metric}"));
        for pod in ["stats-busybox-0", "stats-busybox-1"] {
            let matching: Vec<&ParsedSample> = samples
                .iter()
                .filter(|s| {
                    s.labels.get("namespace").map(String::as_str) == Some(ns)
                        && s.labels.get("pod").map(String::as_str) == Some(pod)
                        && s.labels.get("container").map(String::as_str)
                            == Some("busybox-container")
                })
                .collect();
            assert!(
                !matching.is_empty(),
                "metric {metric} missing sample for {ns}::{pod}::busybox-container"
            );
            for s in matching {
                assert!(
                    s.value >= lo && s.value <= hi,
                    "metric {metric} for {pod} = {} outside [{lo}, {hi}]",
                    s.value
                );
                for req_label in ["id", "image", "name", "namespace", "pod", "container"] {
                    assert!(
                        s.labels.contains_key(req_label),
                        "metric {metric} missing label {req_label}"
                    );
                }
            }
        }
    }
}

fn assert_upstream_node_fs_keys(parsed: &BTreeMap<String, Vec<ParsedSample>>) {
    // Upstream container_metrics_test.go:94-111 — 12 node-level fs/diskstats keys
    // must be present (emitted on id="/", absent on busybox-container to match containerd).
    let node_fs_keys = [
        "container_fs_io_current",
        "container_fs_io_time_seconds_total",
        "container_fs_io_time_weighted_seconds_total",
        "container_fs_inodes_free",
        "container_fs_inodes_total",
        "container_fs_limit_bytes",
        "container_fs_read_seconds_total",
        "container_fs_reads_merged_total",
        "container_fs_sector_reads_total",
        "container_fs_sector_writes_total",
        "container_fs_write_seconds_total",
        "container_fs_writes_merged_total",
    ];
    for metric in node_fs_keys {
        let samples = parsed
            .get(metric)
            .unwrap_or_else(|| panic!("missing expected node fs cAdvisor metric {metric}"));
        assert!(
            samples.iter().any(|s| {
                s.labels.get("id").map(String::as_str) == Some("/")
                    && s.labels.contains_key("device")
            }),
            "metric {metric} missing root id=/ sample with device label"
        );
        assert!(
            samples.iter().all(|s| {
                s.labels.get("container").map(String::as_str) != Some("busybox-container")
            }),
            "metric {metric} should not emit host-wide fs stats on busybox-container"
        );
    }
}

fn assert_upstream_network_bounds(parsed: &BTreeMap<String, Vec<ParsedSample>>, ns: &str) {
    const MB: f64 = 1024.0 * 1024.0;
    // Upstream container_metrics_test.go:113-124 — 8 pod network keys on container="POD".
    let pod_net_bounds: &[(&str, f64, f64)] = &[
        ("container_network_receive_bytes_total", 10.0, 10.0 * MB),
        ("container_network_receive_errors_total", 0.0, 1000.0),
        (
            "container_network_receive_packets_dropped_total",
            0.0,
            1000.0,
        ),
        ("container_network_receive_packets_total", 0.0, 1000.0),
        ("container_network_transmit_bytes_total", 10.0, 10.0 * MB),
        ("container_network_transmit_errors_total", 0.0, 1000.0),
        (
            "container_network_transmit_packets_dropped_total",
            0.0,
            1000.0,
        ),
        ("container_network_transmit_packets_total", 0.0, 1000.0),
    ];
    for &(metric, lo, hi) in pod_net_bounds {
        let samples = parsed
            .get(metric)
            .unwrap_or_else(|| panic!("missing expected network cAdvisor metric {metric}"));
        assert!(
            samples.iter().any(|s| {
                s.labels.get("id").map(String::as_str) == Some("/")
                    && s.labels.contains_key("interface")
            }),
            "metric {metric} missing node root id=/ sample"
        );
        for pod in ["stats-busybox-0", "stats-busybox-1"] {
            let matching: Vec<&ParsedSample> = samples
                .iter()
                .filter(|s| {
                    s.labels.get("namespace").map(String::as_str) == Some(ns)
                        && s.labels.get("pod").map(String::as_str) == Some(pod)
                        && s.labels.get("container").map(String::as_str) == Some("POD")
                })
                .collect();
            assert!(
                !matching.is_empty(),
                "metric {metric} missing POD sample for {ns}::{pod}::POD"
            );
            for s in matching {
                assert_ne!(
                    s.labels.get("interface").map(String::as_str),
                    Some("lo"),
                    "loopback interface must not be emitted for pod {pod}"
                );
                assert!(
                    s.value >= lo && s.value <= hi,
                    "metric {metric} for {pod}::POD = {} outside [{lo}, {hi}]",
                    s.value
                );
            }
        }
    }
}

fn scrape_cadvisor_fixture(
    cg_root: &Path,
    proc_root: &Path,
    fs_path: &Path,
    targets: &[CadvisorContainerTarget],
    ts: f64,
) -> BTreeMap<String, Vec<ParsedSample>> {
    let (node_cpu, node_mem) = read_node_root_stats(cg_root, Path::new("/proc/meminfo"));
    let node_fs = read_node_fs_stats(proc_root, fs_path).into_iter().collect();
    let node_network = read_proc_net_dev(&proc_root.join("net/dev"), true);
    let pod_network = targets
        .iter()
        .filter_map(|t| {
            let pid = read_cgroup_first_pid(&cg_root.join(&t.cgroup_rel_path))?;
            let interfaces = read_proc_pid_net_dev(proc_root, pid);
            if interfaces.is_empty() {
                return None;
            }
            Some(CadvisorPodNetworkStats {
                id: format!("/rustkube/pod-{}", t.pod),
                name: format!("pod-{}", t.pod),
                image: String::new(),
                namespace: t.namespace.clone(),
                pod: t.pod.clone(),
                container: "POD".to_owned(),
                interfaces,
            })
        })
        .collect();
    let snap = CadvisorSnapshot {
        node_cpu_usage_seconds: node_cpu,
        node_memory_working_set_bytes: node_mem,
        node_fs,
        node_network,
        pod_network,
        containers: targets
            .iter()
            .map(|t| collect_container_cgroup(cg_root, proc_root, t, ts))
            .collect(),
    };
    let mut text = String::new();
    encode(&snap, &mut text);
    let mut seen_types = std::collections::BTreeSet::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let metric_name = rest.split_whitespace().next().unwrap();
            assert!(
                seen_types.insert(metric_name.to_owned()),
                "duplicate # TYPE header for {metric_name}"
            );
        }
    }
    parse_prometheus(&text)
}

/// Validates EVERY single metric name, label set, and numeric bound from
/// upstream `test/e2e_node/container_metrics_test.go:53-137`, including
/// repeated monotonic scrapes.
#[test]
fn encodes_all_upstream_container_metrics_within_exact_bounds_and_monotonic() {
    let dir = tempfile::tempdir().unwrap();
    let cg_root = dir.path().join("cgroup");
    let proc_root = dir.path().join("proc");
    std::fs::create_dir_all(&cg_root).unwrap();
    std::fs::write(cg_root.join("cpu.stat"), "usage_usec 5000000\n").unwrap();
    std::fs::write(cg_root.join("memory.current"), "104857600\n").unwrap();
    std::fs::write(cg_root.join("memory.stat"), "inactive_file 4194304\n").unwrap();

    std::fs::create_dir_all(proc_root.join("net")).unwrap();
    std::fs::write(
        proc_root.join("net/dev"),
        "Inter-|   Receive                                                |  Transmit\n\
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
            lo:   10000     100    0    0    0     0          0         0    10000     100    0    0    0     0       0          0\n\
          ens5: 1048576    1200    0    0    0     0          0         0   524288     900    0    0    0     0       0          0\n",
    )
    .unwrap();
    std::fs::write(
        proc_root.join("diskstats"),
        "   8       1 sda1 100 5 800 250 200 10 1600 500 0 600 750 0 0 0 0\n",
    )
    .unwrap();
    std::fs::write(proc_root.join("mounts"), "/dev/sda1 / ext4 rw 0 0\n").unwrap();

    let ns = "container-metrics-1234";
    let now = unix_now_seconds();
    let t0 = write_container_fixture(
        &cg_root,
        &proc_root,
        &FixtureSpec {
            ns,
            pod: "stats-busybox-0",
            pid: 1001,
            now,
            cpu_us: 250_000,
            rbytes: 8192,
            wbytes: 8192,
        },
    );
    let t1 = write_container_fixture(
        &cg_root,
        &proc_root,
        &FixtureSpec {
            ns,
            pod: "stats-busybox-1",
            pid: 1002,
            now,
            cpu_us: 300_000,
            rbytes: 4096,
            wbytes: 8192,
        },
    );

    let first = scrape_cadvisor_fixture(
        &cg_root,
        &proc_root,
        dir.path(),
        &[t0.clone(), t1.clone()],
        now,
    );
    assert_upstream_bounds(&first, ns, now);

    let c0 = cg_root.join(&t0.cgroup_rel_path);
    std::fs::write(
        c0.join("cpu.stat"),
        "usage_usec 400000\nuser_usec 300000\nsystem_usec 100000\nnr_periods 12\nnr_throttled 1\nthrottled_usec 5000\n",
    )
    .unwrap();
    std::fs::write(
        c0.join("io.stat"),
        "8:0 rbytes=16384 wbytes=16384 rios=4 wios=5 dbytes=0 dios=0\n",
    )
    .unwrap();
    let second = scrape_cadvisor_fixture(&cg_root, &proc_root, dir.path(), &[t0, t1], now + 15.0);
    assert_upstream_bounds(&second, ns, now);

    let val_of = |m: &BTreeMap<String, Vec<ParsedSample>>, metric: &str, pod: &str| -> f64 {
        m[metric]
            .iter()
            .find(|s| s.labels.get("pod").map(String::as_str) == Some(pod))
            .unwrap()
            .value
    };
    for counter in [
        "container_cpu_usage_seconds_total",
        "container_cpu_user_seconds_total",
        "container_cpu_system_seconds_total",
        "container_fs_reads_bytes_total",
        "container_fs_writes_bytes_total",
        "container_fs_reads_total",
        "container_fs_writes_total",
    ] {
        let v1 = val_of(&first, counter, "stats-busybox-0");
        let v2 = val_of(&second, counter, "stats-busybox-0");
        assert!(
            v2 >= v1,
            "counter {counter} regressed across scrapes: {v1} -> {v2}"
        );
    }
    assert!(
        val_of(&second, "container_last_seen", "stats-busybox-0")
            > val_of(&first, "container_last_seen", "stats-busybox-0")
    );
}

#[test]
fn reads_live_host_proc_net_dev_and_node_fs_stats() {
    let ifaces = read_proc_net_dev(Path::new("/proc/net/dev"), true);
    assert!(
        !ifaces.is_empty(),
        "expected at least one interface from /proc/net/dev"
    );
    let fs = read_node_fs_stats(Path::new("/proc"), Path::new("/"))
        .expect("statvfs('/') should succeed on Linux");
    assert!(fs.limit_bytes > 0, "expected positive root fs limit_bytes");
    assert!(fs.device.starts_with("/dev/"), "got device {:?}", fs.device);
}

/// The catalog describes every sample of any pod, in order, and is the same whether
/// or not one runs.
#[test]
fn the_catalog_covers_every_sample_of_every_pod() {
    let catalog = pod_catalog();
    let bare = CadvisorContainerStats::default();
    let quota = CadvisorContainerStats {
        cpu_cfs_periods_total: Some(1),
        cpu_cfs_throttled_periods_total: Some(1),
        cpu_cfs_throttled_seconds_total: Some(0.5),
        spec_cpu_quota: Some(50_000),
        ..CadvisorContainerStats::default()
    };
    let disk = CadvisorContainerStats {
        blkio: vec![CadvisorBlkioDevice::default(); 2],
        ..CadvisorContainerStats::default()
    };
    let net = CadvisorPodNetworkStats {
        interfaces: vec![CadvisorNetInterfaceStats::default(); 2],
        ..CadvisorPodNetworkStats::default()
    };
    let mut seen = std::collections::BTreeSet::new();
    for (containers, pod_network) in [
        (vec![], vec![]),
        (vec![bare.clone()], vec![]),
        (vec![], vec![net.clone()]),
        (vec![bare, quota, disk], vec![net]),
    ] {
        let snapshot = CadvisorSnapshot {
            containers,
            pod_network,
            ..CadvisorSnapshot::default()
        };
        for f in families(&snapshot) {
            if f.name == "cadvisor_version_info" {
                continue;
            }
            let d = catalog.iter().find(|d| d.name == f.name);
            let d = d.unwrap_or_else(|| panic!("{} is not in the catalog", f.name));
            assert_eq!(d.help, f.help);
            for s in &f.samples {
                let keys: Vec<&str> = s.labels.iter().map(|(k, _)| k.as_str()).collect();
                assert_eq!(d.label_keys, keys, "{}", f.name);
            }
            seen.insert(f.name);
        }
    }
    assert_eq!(seen.len(), catalog.len(), "nothing described in vain");
}
