//! Prometheus text exposition 0.0.4 encoder for `/metrics/cadvisor`.

use rk_metrics::{MetricType, MetricsEncoder};

use super::{
    CadvisorBlkioDevice, CadvisorContainerStats, CadvisorFsDeviceStats, CadvisorNetInterfaceStats,
    CadvisorSnapshot,
};

/// Encode a full [`CadvisorSnapshot`] into Prometheus text exposition format
/// 0.0.4 (`/metrics/cadvisor`).
pub fn encode(snapshot: &CadvisorSnapshot, out: &mut String) {
    out.clear();
    let mut encoder = MetricsEncoder::new();
    let _encoded = encoder.encode_custom_to_fmt(out, |mw| {
        mw.write_header(
            "cadvisor_version_info",
            "A metric with a constant '1' value labeled by kernel version, OS version, docker version, cadvisor version & cadvisor revision.",
            MetricType::Gauge,
        )?;
        mw.write_gauge_sample(
            "cadvisor_version_info",
            &[("cadvisorVersion", "rustkube-native")],
            1,
        )?;

        encode_blkio_and_fs(mw, snapshot)?;
        encode_cpu(mw, snapshot)?;
        encode_lifecycle_and_procs(mw, &snapshot.containers)?;
        encode_memory(mw, snapshot)?;
        encode_network(mw, snapshot)?;
        encode_spec(mw, &snapshot.containers)?;
        Ok(())
    });
}

fn base_labels(c: &CadvisorContainerStats) -> [(&'static str, &str); 6] {
    [
        ("container", c.container.as_str()),
        ("id", c.id.as_str()),
        ("image", c.image.as_str()),
        ("name", c.name.as_str()),
        ("namespace", c.namespace.as_str()),
        ("pod", c.pod.as_str()),
    ]
}

fn as_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn root_device_labels(device: &str) -> [(&'static str, &str); 7] {
    [
        ("container", ""),
        ("device", device),
        ("id", "/"),
        ("image", ""),
        ("name", ""),
        ("namespace", ""),
        ("pod", ""),
    ]
}

fn encode_node_fs_capacity<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    node_fs: &[CadvisorFsDeviceStats],
) -> Result<(), S::Error> {
    mw.write_header(
        "container_fs_inodes_free",
        "Number of available Inodes",
        MetricType::Gauge,
    )?;
    for fs in node_fs {
        mw.write_gauge_sample(
            "container_fs_inodes_free",
            &root_device_labels(&fs.device),
            as_i64(fs.inodes_free),
        )?;
    }

    mw.write_header(
        "container_fs_inodes_total",
        "Number of Inodes",
        MetricType::Gauge,
    )?;
    for fs in node_fs {
        mw.write_gauge_sample(
            "container_fs_inodes_total",
            &root_device_labels(&fs.device),
            as_i64(fs.inodes_total),
        )?;
    }

    mw.write_header(
        "container_fs_limit_bytes",
        "Number of bytes that can be consumed by the container on this filesystem.",
        MetricType::Gauge,
    )?;
    for fs in node_fs {
        mw.write_gauge_sample(
            "container_fs_limit_bytes",
            &root_device_labels(&fs.device),
            as_i64(fs.limit_bytes),
        )?;
    }
    Ok(())
}

fn encode_node_fs_io<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    node_fs: &[CadvisorFsDeviceStats],
) -> Result<(), S::Error> {
    mw.write_header(
        "container_fs_io_current",
        "Number of I/Os currently in progress",
        MetricType::Gauge,
    )?;
    for fs in node_fs {
        mw.write_gauge_sample(
            "container_fs_io_current",
            &root_device_labels(&fs.device),
            as_i64(fs.io_current),
        )?;
    }

    mw.write_header(
        "container_fs_io_time_seconds_total",
        "Cumulative count of seconds spent doing I/Os",
        MetricType::Counter,
    )?;
    for fs in node_fs {
        mw.write_float_gauge_sample(
            "container_fs_io_time_seconds_total",
            &root_device_labels(&fs.device),
            fs.io_time_seconds_total,
        )?;
    }

    mw.write_header(
        "container_fs_io_time_weighted_seconds_total",
        "Cumulative weighted I/O time in seconds",
        MetricType::Counter,
    )?;
    for fs in node_fs {
        mw.write_float_gauge_sample(
            "container_fs_io_time_weighted_seconds_total",
            &root_device_labels(&fs.device),
            fs.io_time_weighted_seconds_total,
        )?;
    }

    mw.write_header(
        "container_fs_read_seconds_total",
        "Cumulative count of seconds spent reading",
        MetricType::Counter,
    )?;
    for fs in node_fs {
        mw.write_float_gauge_sample(
            "container_fs_read_seconds_total",
            &root_device_labels(&fs.device),
            fs.read_seconds_total,
        )?;
    }

    mw.write_header(
        "container_fs_reads_merged_total",
        "Cumulative count of reads merged",
        MetricType::Counter,
    )?;
    for fs in node_fs {
        mw.write_counter_sample(
            "container_fs_reads_merged_total",
            &root_device_labels(&fs.device),
            fs.reads_merged_total,
        )?;
    }

    mw.write_header(
        "container_fs_sector_reads_total",
        "Cumulative count of sector reads completed",
        MetricType::Counter,
    )?;
    for fs in node_fs {
        mw.write_counter_sample(
            "container_fs_sector_reads_total",
            &root_device_labels(&fs.device),
            fs.sector_reads_total,
        )?;
    }

    mw.write_header(
        "container_fs_sector_writes_total",
        "Cumulative count of sector writes completed",
        MetricType::Counter,
    )?;
    for fs in node_fs {
        mw.write_counter_sample(
            "container_fs_sector_writes_total",
            &root_device_labels(&fs.device),
            fs.sector_writes_total,
        )?;
    }

    mw.write_header(
        "container_fs_write_seconds_total",
        "Cumulative count of seconds spent writing",
        MetricType::Counter,
    )?;
    for fs in node_fs {
        mw.write_float_gauge_sample(
            "container_fs_write_seconds_total",
            &root_device_labels(&fs.device),
            fs.write_seconds_total,
        )?;
    }

    mw.write_header(
        "container_fs_writes_merged_total",
        "Cumulative count of writes merged",
        MetricType::Counter,
    )?;
    for fs in node_fs {
        mw.write_counter_sample(
            "container_fs_writes_merged_total",
            &root_device_labels(&fs.device),
            fs.writes_merged_total,
        )?;
    }
    Ok(())
}

fn encode_node_fs_only<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    node_fs: &[CadvisorFsDeviceStats],
) -> Result<(), S::Error> {
    if node_fs.is_empty() {
        return Ok(());
    }
    encode_node_fs_capacity(mw, node_fs)?;
    encode_node_fs_io(mw, node_fs)
}

fn encode_blkio_usage<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    if containers.is_empty() {
        return Ok(());
    }
    mw.write_header(
        "container_blkio_device_usage_total",
        "Blkio Device bytes usage",
        MetricType::Counter,
    )?;
    for c in containers {
        if c.blkio.is_empty() {
            mw.write_counter_sample(
                "container_blkio_device_usage_total",
                &[
                    ("container", &c.container),
                    ("device", ""),
                    ("id", &c.id),
                    ("image", &c.image),
                    ("major", "0"),
                    ("minor", "0"),
                    ("name", &c.name),
                    ("namespace", &c.namespace),
                    ("operation", "Total"),
                    ("pod", &c.pod),
                ],
                0,
            )?;
        } else {
            for dev in &c.blkio {
                let maj = dev.major.to_string();
                let min = dev.minor.to_string();
                let total = dev.read_bytes.saturating_add(dev.write_bytes);
                for (op, val) in [
                    ("Read", dev.read_bytes),
                    ("Total", total),
                    ("Write", dev.write_bytes),
                ] {
                    mw.write_counter_sample(
                        "container_blkio_device_usage_total",
                        &[
                            ("container", &c.container),
                            ("device", &dev.device),
                            ("id", &c.id),
                            ("image", &c.image),
                            ("major", &maj),
                            ("minor", &min),
                            ("name", &c.name),
                            ("namespace", &c.namespace),
                            ("operation", op),
                            ("pod", &c.pod),
                        ],
                        val,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn encode_blkio_and_fs<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    snapshot: &CadvisorSnapshot,
) -> Result<(), S::Error> {
    let containers = &snapshot.containers;
    let node_fs = &snapshot.node_fs;
    if containers.is_empty() && node_fs.is_empty() {
        return Ok(());
    }

    encode_blkio_usage(mw, containers)?;
    encode_node_fs_only(mw, node_fs)?;

    if !containers.is_empty() {
        encode_fs_counter(
            mw,
            &[],
            containers,
            "container_fs_reads_bytes_total",
            "Cumulative count of bytes read",
            |_| 0,
            |d| d.read_bytes,
        )?;
    }

    encode_fs_counter(
        mw,
        node_fs,
        containers,
        "container_fs_reads_total",
        "Cumulative count of reads completed",
        |fs| fs.reads_total,
        |d| d.read_ops,
    )?;

    mw.write_header(
        "container_fs_usage_bytes",
        "Number of bytes that are consumed by the container on this filesystem.",
        MetricType::Gauge,
    )?;
    for fs in node_fs {
        mw.write_gauge_sample(
            "container_fs_usage_bytes",
            &root_device_labels(&fs.device),
            as_i64(fs.usage_bytes),
        )?;
    }
    for c in containers {
        let dev = c.blkio.first().map_or("", |d| d.device.as_str());
        mw.write_gauge_sample(
            "container_fs_usage_bytes",
            &[
                ("container", &c.container),
                ("device", dev),
                ("id", &c.id),
                ("image", &c.image),
                ("name", &c.name),
                ("namespace", &c.namespace),
                ("pod", &c.pod),
            ],
            as_i64(c.fs_usage_bytes),
        )?;
    }

    if !containers.is_empty() {
        encode_fs_counter(
            mw,
            &[],
            containers,
            "container_fs_writes_bytes_total",
            "Cumulative count of bytes written",
            |_| 0,
            |d| d.write_bytes,
        )?;
    }

    encode_fs_counter(
        mw,
        node_fs,
        containers,
        "container_fs_writes_total",
        "Cumulative count of writes completed",
        |fs| fs.writes_total,
        |d| d.write_ops,
    )?;
    Ok(())
}

fn encode_fs_counter<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    node_fs: &[CadvisorFsDeviceStats],
    containers: &[CadvisorContainerStats],
    name: &str,
    help: &str,
    node_field: impl Fn(&CadvisorFsDeviceStats) -> u64,
    ctr_field: impl Fn(&CadvisorBlkioDevice) -> u64,
) -> Result<(), S::Error> {
    if node_fs.is_empty() && containers.is_empty() {
        return Ok(());
    }
    mw.write_header(name, help, MetricType::Counter)?;
    for fs in node_fs {
        mw.write_counter_sample(name, &root_device_labels(&fs.device), node_field(fs))?;
    }
    for c in containers {
        if c.blkio.is_empty() {
            mw.write_counter_sample(
                name,
                &[
                    ("container", &c.container),
                    ("device", ""),
                    ("id", &c.id),
                    ("image", &c.image),
                    ("name", &c.name),
                    ("namespace", &c.namespace),
                    ("pod", &c.pod),
                ],
                0,
            )?;
        } else {
            for dev in &c.blkio {
                mw.write_counter_sample(
                    name,
                    &[
                        ("container", &c.container),
                        ("device", &dev.device),
                        ("id", &c.id),
                        ("image", &c.image),
                        ("name", &c.name),
                        ("namespace", &c.namespace),
                        ("pod", &c.pod),
                    ],
                    ctr_field(dev),
                )?;
            }
        }
    }
    Ok(())
}

struct NetMetricSpec {
    name: &'static str,
    help: &'static str,
    extract: fn(&CadvisorNetInterfaceStats) -> u64,
}

const NET_METRIC_SPECS: &[NetMetricSpec] = &[
    NetMetricSpec {
        name: "container_network_receive_bytes_total",
        help: "Cumulative count of bytes received",
        extract: |i| i.receive_bytes_total,
    },
    NetMetricSpec {
        name: "container_network_receive_errors_total",
        help: "Cumulative count of errors encountered while receiving",
        extract: |i| i.receive_errors_total,
    },
    NetMetricSpec {
        name: "container_network_receive_packets_dropped_total",
        help: "Cumulative count of packets dropped while receiving",
        extract: |i| i.receive_packets_dropped_total,
    },
    NetMetricSpec {
        name: "container_network_receive_packets_total",
        help: "Cumulative count of packets received",
        extract: |i| i.receive_packets_total,
    },
    NetMetricSpec {
        name: "container_network_transmit_bytes_total",
        help: "Cumulative count of bytes transmitted",
        extract: |i| i.transmit_bytes_total,
    },
    NetMetricSpec {
        name: "container_network_transmit_errors_total",
        help: "Cumulative count of errors encountered while transmitting",
        extract: |i| i.transmit_errors_total,
    },
    NetMetricSpec {
        name: "container_network_transmit_packets_dropped_total",
        help: "Cumulative count of packets dropped while transmitting",
        extract: |i| i.transmit_packets_dropped_total,
    },
    NetMetricSpec {
        name: "container_network_transmit_packets_total",
        help: "Cumulative count of packets transmitted",
        extract: |i| i.transmit_packets_total,
    },
];

fn encode_network<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    snapshot: &CadvisorSnapshot,
) -> Result<(), S::Error> {
    let has_pod_net = snapshot
        .pod_network
        .iter()
        .any(|p| !p.interfaces.is_empty());
    if snapshot.node_network.is_empty() && !has_pod_net {
        return Ok(());
    }

    for spec in NET_METRIC_SPECS {
        mw.write_header(spec.name, spec.help, MetricType::Counter)?;
        for iface in &snapshot.node_network {
            mw.write_counter_sample(
                spec.name,
                &[
                    ("container", ""),
                    ("id", "/"),
                    ("image", ""),
                    ("interface", &iface.interface),
                    ("name", ""),
                    ("namespace", ""),
                    ("pod", ""),
                ],
                (spec.extract)(iface),
            )?;
        }
        for p in &snapshot.pod_network {
            for iface in &p.interfaces {
                mw.write_counter_sample(
                    spec.name,
                    &[
                        ("container", &p.container),
                        ("id", &p.id),
                        ("image", &p.image),
                        ("interface", &iface.interface),
                        ("name", &p.name),
                        ("namespace", &p.namespace),
                        ("pod", &p.pod),
                    ],
                    (spec.extract)(iface),
                )?;
            }
        }
    }
    Ok(())
}

fn encode_cpu<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    snapshot: &CadvisorSnapshot,
) -> Result<(), S::Error> {
    let containers = &snapshot.containers;

    if containers.iter().any(|c| c.cpu_cfs_periods_total.is_some()) {
        mw.write_header(
            "container_cpu_cfs_periods_total",
            "Number of elapsed enforcement period intervals.",
            MetricType::Counter,
        )?;
        for c in containers {
            if let Some(v) = c.cpu_cfs_periods_total {
                mw.write_counter_sample("container_cpu_cfs_periods_total", &base_labels(c), v)?;
            }
        }
    }
    if containers
        .iter()
        .any(|c| c.cpu_cfs_throttled_periods_total.is_some())
    {
        mw.write_header(
            "container_cpu_cfs_throttled_periods_total",
            "Number of throttled period intervals.",
            MetricType::Counter,
        )?;
        for c in containers {
            if let Some(v) = c.cpu_cfs_throttled_periods_total {
                mw.write_counter_sample(
                    "container_cpu_cfs_throttled_periods_total",
                    &base_labels(c),
                    v,
                )?;
            }
        }
    }
    if containers
        .iter()
        .any(|c| c.cpu_cfs_throttled_seconds_total.is_some())
    {
        mw.write_header(
            "container_cpu_cfs_throttled_seconds_total",
            "Total time duration the container has been throttled.",
            MetricType::Counter,
        )?;
        for c in containers {
            if let Some(v) = c.cpu_cfs_throttled_seconds_total {
                mw.write_float_gauge_sample(
                    "container_cpu_cfs_throttled_seconds_total",
                    &base_labels(c),
                    v,
                )?;
            }
        }
    }

    if !containers.is_empty() {
        mw.write_header(
            "container_cpu_system_seconds_total",
            "Cumulative system cpu time consumed in seconds.",
            MetricType::Counter,
        )?;
        for c in containers {
            mw.write_float_gauge_sample(
                "container_cpu_system_seconds_total",
                &base_labels(c),
                c.cpu_system_seconds_total,
            )?;
        }
    }

    if snapshot.node_cpu_usage_seconds.is_some() || !containers.is_empty() {
        mw.write_header(
            "container_cpu_usage_seconds_total",
            "Cumulative cpu time consumed in seconds.",
            MetricType::Counter,
        )?;
        if let Some(cpu) = snapshot.node_cpu_usage_seconds {
            mw.write_float_gauge_sample(
                "container_cpu_usage_seconds_total",
                &[
                    ("container", ""),
                    ("id", "/"),
                    ("image", ""),
                    ("name", ""),
                    ("namespace", ""),
                    ("pod", ""),
                ],
                cpu,
            )?;
        }
        for c in containers {
            mw.write_float_gauge_sample(
                "container_cpu_usage_seconds_total",
                &base_labels(c),
                c.cpu_usage_seconds_total,
            )?;
        }
    }

    if !containers.is_empty() {
        mw.write_header(
            "container_cpu_user_seconds_total",
            "Cumulative user cpu time consumed in seconds.",
            MetricType::Counter,
        )?;
        for c in containers {
            mw.write_float_gauge_sample(
                "container_cpu_user_seconds_total",
                &base_labels(c),
                c.cpu_user_seconds_total,
            )?;
        }
    }
    Ok(())
}

fn encode_lifecycle_and_procs<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    if containers.is_empty() {
        return Ok(());
    }

    mw.write_header(
        "container_file_descriptors",
        "Number of open file descriptors for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_file_descriptors",
            &base_labels(c),
            as_i64(c.file_descriptors),
        )?;
    }

    mw.write_header(
        "container_last_seen",
        "Last time a container was seen by the exporter",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_float_gauge_sample("container_last_seen", &base_labels(c), c.last_seen_seconds)?;
    }

    mw.write_header(
        "container_processes",
        "Number of processes running inside the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample("container_processes", &base_labels(c), as_i64(c.processes))?;
    }

    mw.write_header(
        "container_sockets",
        "Number of open sockets for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample("container_sockets", &base_labels(c), as_i64(c.sockets))?;
    }

    mw.write_header(
        "container_start_time_seconds",
        "Start time of the container since unix epoch in seconds.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_float_gauge_sample(
            "container_start_time_seconds",
            &base_labels(c),
            c.start_time_seconds,
        )?;
    }

    mw.write_header(
        "container_threads",
        "Number of threads running inside the container",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample("container_threads", &base_labels(c), as_i64(c.threads))?;
    }

    mw.write_header(
        "container_threads_max",
        "Maximum number of threads allowed inside the container, infinity if value is zero",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_threads_max",
            &base_labels(c),
            as_i64(c.threads_max),
        )?;
    }

    mw.write_header(
        "container_ulimits_soft",
        "Soft ulimit values for the container root process. Unlimited if -1, except priority and nice",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_ulimits_soft",
            &[
                ("container", &c.container),
                ("id", &c.id),
                ("image", &c.image),
                ("name", &c.name),
                ("namespace", &c.namespace),
                ("pod", &c.pod),
                ("ulimit", "max_open_files"),
            ],
            as_i64(c.ulimit_max_open_files_soft),
        )?;
    }
    Ok(())
}

fn encode_memory<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    snapshot: &CadvisorSnapshot,
) -> Result<(), S::Error> {
    if !snapshot.containers.is_empty() {
        encode_memory_events_and_failures(mw, &snapshot.containers)?;
        encode_memory_sizes(mw, &snapshot.containers)?;
    }
    encode_memory_working_set_and_oom(mw, snapshot)
}

fn encode_memory_events_and_failures<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    mw.write_header(
        "container_memory_cache",
        "Number of bytes of page cache memory.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_cache",
            &base_labels(c),
            as_i64(c.memory_cache_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_events_high_total",
        "Number of times the container memory usage exceeded the high threshold",
        MetricType::Counter,
    )?;
    for c in containers {
        mw.write_counter_sample(
            "container_memory_events_high_total",
            &base_labels(c),
            c.memory_events_high_total,
        )?;
    }

    mw.write_header(
        "container_memory_events_max_total",
        "Number of times the container memory usage exceeded the max threshold",
        MetricType::Counter,
    )?;
    for c in containers {
        mw.write_counter_sample(
            "container_memory_events_max_total",
            &base_labels(c),
            c.memory_events_max_total,
        )?;
    }

    mw.write_header(
        "container_memory_failcnt",
        "Number of memory usage hits limits",
        MetricType::Counter,
    )?;
    for c in containers {
        mw.write_counter_sample(
            "container_memory_failcnt",
            &base_labels(c),
            c.memory_failcnt,
        )?;
    }

    mw.write_header(
        "container_memory_failures_total",
        "Cumulative count of memory allocation failures.",
        MetricType::Counter,
    )?;
    for c in containers {
        for (failure_type, val) in [("pgfault", c.pgfault), ("pgmajfault", c.pgmajfault)] {
            for scope in ["container", "hierarchy"] {
                mw.write_counter_sample(
                    "container_memory_failures_total",
                    &[
                        ("container", &c.container),
                        ("failure_type", failure_type),
                        ("id", &c.id),
                        ("image", &c.image),
                        ("name", &c.name),
                        ("namespace", &c.namespace),
                        ("pod", &c.pod),
                        ("scope", scope),
                    ],
                    val,
                )?;
            }
        }
    }
    Ok(())
}

fn encode_memory_sizes<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    mw.write_header(
        "container_memory_mapped_file",
        "Size of memory mapped files in bytes.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_mapped_file",
            &base_labels(c),
            as_i64(c.memory_mapped_file_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_max_usage_bytes",
        "Maximum memory usage recorded in bytes",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_max_usage_bytes",
            &base_labels(c),
            as_i64(c.memory_max_usage_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_rss",
        "Size of RSS in bytes.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_rss",
            &base_labels(c),
            as_i64(c.memory_rss_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_swap",
        "Container swap usage in bytes.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_swap",
            &base_labels(c),
            as_i64(c.memory_swap_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_usage_bytes",
        "Current memory usage in bytes, including all memory regardless of when it was accessed",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_usage_bytes",
            &base_labels(c),
            as_i64(c.memory_usage_bytes),
        )?;
    }
    Ok(())
}

fn encode_memory_working_set_and_oom<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    snapshot: &CadvisorSnapshot,
) -> Result<(), S::Error> {
    let containers = &snapshot.containers;
    if snapshot.node_memory_working_set_bytes.is_some() || !containers.is_empty() {
        mw.write_header(
            "container_memory_working_set_bytes",
            "Current working set in bytes.",
            MetricType::Gauge,
        )?;
        if let Some(mem) = snapshot.node_memory_working_set_bytes {
            mw.write_gauge_sample(
                "container_memory_working_set_bytes",
                &[
                    ("container", ""),
                    ("id", "/"),
                    ("image", ""),
                    ("name", ""),
                    ("namespace", ""),
                    ("pod", ""),
                ],
                as_i64(mem),
            )?;
        }
        for c in containers {
            mw.write_gauge_sample(
                "container_memory_working_set_bytes",
                &base_labels(c),
                as_i64(c.memory_working_set_bytes),
            )?;
        }
    }

    if !containers.is_empty() {
        mw.write_header(
            "container_oom_events_total",
            "Count of out of memory events observed for the container",
            MetricType::Counter,
        )?;
        for c in containers {
            mw.write_counter_sample(
                "container_oom_events_total",
                &base_labels(c),
                c.oom_events_total,
            )?;
        }
    }
    Ok(())
}

fn encode_spec<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    if containers.is_empty() {
        return Ok(());
    }

    mw.write_header(
        "container_spec_cpu_period",
        "CPU period of the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_cpu_period",
            &base_labels(c),
            as_i64(c.spec_cpu_period),
        )?;
    }

    if containers.iter().any(|c| c.spec_cpu_quota.is_some()) {
        mw.write_header(
            "container_spec_cpu_quota",
            "CPU quota of the container.",
            MetricType::Gauge,
        )?;
        for c in containers {
            if let Some(q) = c.spec_cpu_quota {
                mw.write_gauge_sample("container_spec_cpu_quota", &base_labels(c), as_i64(q))?;
            }
        }
    }

    mw.write_header(
        "container_spec_cpu_shares",
        "CPU share of the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_cpu_shares",
            &base_labels(c),
            as_i64(c.spec_cpu_shares),
        )?;
    }

    mw.write_header(
        "container_spec_memory_limit_bytes",
        "Memory limit for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_memory_limit_bytes",
            &base_labels(c),
            as_i64(c.spec_memory_limit_bytes),
        )?;
    }

    mw.write_header(
        "container_spec_memory_reservation_limit_bytes",
        "Memory reservation limit for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_memory_reservation_limit_bytes",
            &base_labels(c),
            as_i64(c.spec_memory_reservation_limit_bytes),
        )?;
    }

    mw.write_header(
        "container_spec_memory_swap_limit_bytes",
        "Memory swap limit for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_memory_swap_limit_bytes",
            &base_labels(c),
            as_i64(c.spec_memory_swap_limit_bytes),
        )?;
    }
    Ok(())
}
