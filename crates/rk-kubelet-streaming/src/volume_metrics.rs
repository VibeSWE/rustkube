//! Kubelet volume metrics: `volume_manager_total_volumes` and the six
//! `kubelet_volume_stats_*` gauges.
//!
//! Encoding is zero-allocation: a scrape-time [`VolumeMetricsSnapshot`] is
//! produced by the embedder and rendered directly into the Prometheus encoder.

use std::io;
use std::path::Path;

use rk_metrics::{FlushSink, MetricType, MetricWriter};

/// `volume_manager_total_volumes` metric name.
pub const VOLUME_MANAGER_TOTAL_VOLUMES: &str = "volume_manager_total_volumes";
/// `kubelet_volume_stats_available_bytes` metric name.
pub const KUBELET_VOLUME_STATS_AVAILABLE_BYTES: &str = "kubelet_volume_stats_available_bytes";
/// `kubelet_volume_stats_capacity_bytes` metric name.
pub const KUBELET_VOLUME_STATS_CAPACITY_BYTES: &str = "kubelet_volume_stats_capacity_bytes";
/// `kubelet_volume_stats_inodes` metric name.
pub const KUBELET_VOLUME_STATS_INODES: &str = "kubelet_volume_stats_inodes";
/// `kubelet_volume_stats_inodes_free` metric name.
pub const KUBELET_VOLUME_STATS_INODES_FREE: &str = "kubelet_volume_stats_inodes_free";
/// `kubelet_volume_stats_inodes_used` metric name.
pub const KUBELET_VOLUME_STATS_INODES_USED: &str = "kubelet_volume_stats_inodes_used";
/// `kubelet_volume_stats_used_bytes` metric name.
pub const KUBELET_VOLUME_STATS_USED_BYTES: &str = "kubelet_volume_stats_used_bytes";

/// One `volume_manager_total_volumes{plugin_name,state}` sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeManagerVolumeCount {
    /// Full qualified plugin name (`kubernetes.io/csi:<driver>` or built-in plugin).
    pub plugin_name: String,
    /// `desired_state_of_world` or `actual_state_of_world`.
    pub state: String,
    /// Number of volumes.
    pub count: u64,
}

/// One deduplicated `kubelet_volume_stats_*` sample for a PVC.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeStatsSample {
    /// Claim namespace.
    pub namespace: String,
    /// Claim name (generic ephemeral: `<pod>-<volume>`).
    pub persistent_volume_claim: String,
    /// Available bytes.
    pub available_bytes: u64,
    /// Capacity bytes.
    pub capacity_bytes: u64,
    /// Used bytes.
    pub used_bytes: u64,
    /// Total inodes.
    pub inodes: u64,
    /// Free inodes.
    pub inodes_free: u64,
    /// Used inodes.
    pub inodes_used: u64,
}

/// Scrape-time kubelet volume metrics snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeMetricsSnapshot {
    /// `volume_manager_total_volumes` rows.
    pub plugin_counts: Vec<VolumeManagerVolumeCount>,
    /// `kubelet_volume_stats_*` samples (deduplicated at encode time by
    /// `(namespace, persistentvolumeclaim)`).
    pub stats: Vec<VolumeStatsSample>,
}

/// Source of the kubelet volume metrics snapshot.
pub trait VolumeMetricsSource: Send + Sync + 'static {
    /// Collects the current snapshot.
    fn snapshot(&self) -> VolumeMetricsSnapshot;
}

/// Raw filesystem/block observation for a volume path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VolumePathStats {
    /// Available bytes.
    pub available_bytes: u64,
    /// Capacity bytes.
    pub capacity_bytes: u64,
    /// Used bytes.
    pub used_bytes: u64,
    /// Total inodes.
    pub inodes: u64,
    /// Free inodes.
    pub inodes_free: u64,
    /// Used inodes.
    pub inodes_used: u64,
}

/// Reads capacity/usage for a volume path. Directories use `statvfs`; regular
/// files use their length; block devices read `/sys/dev/block/<major>:<minor>/size`
/// (sectors of 512 bytes). Returns `None` if the path is missing or unreadable.
#[must_use]
pub fn stat_volume_path(path: &Path) -> Option<VolumePathStats> {
    let md = std::fs::metadata(path).ok()?;
    if md.is_dir() {
        let fd = std::fs::File::open(path).ok()?;
        use std::os::fd::AsFd as _;
        let s = rustix::fs::fstatvfs(fd.as_fd()).ok()?;
        let unit = if s.f_frsize == 0 {
            s.f_bsize
        } else {
            s.f_frsize
        };
        let bytes = |blocks: u64| blocks.checked_mul(unit);
        let capacity = bytes(s.f_blocks).unwrap_or(0);
        let free = s.f_bfree;
        let used = bytes(s.f_blocks.saturating_sub(free)).unwrap_or(0);
        let available = bytes(s.f_bavail).unwrap_or(0);
        return Some(VolumePathStats {
            available_bytes: available,
            capacity_bytes: capacity,
            used_bytes: used,
            inodes: s.f_files,
            inodes_free: s.f_ffree,
            inodes_used: s.f_files.saturating_sub(s.f_ffree),
        });
    }
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let ft = md.file_type();
    let capacity = if ft.is_block_device() {
        let rdev = md.rdev();
        let major = (rdev >> 8) & 0xfff;
        let minor = (rdev & 0xff) | ((rdev >> 12) & 0xfff00);
        std::fs::read_to_string(format!("/sys/dev/block/{major}:{minor}/size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map_or(0, |sectors| sectors.saturating_mul(512))
    } else if ft.is_file() {
        md.len()
    } else {
        0
    };
    if capacity == 0 {
        return None;
    }
    Some(VolumePathStats {
        available_bytes: capacity,
        capacity_bytes: capacity,
        used_bytes: 0,
        inodes: 0,
        inodes_free: 0,
        inodes_used: 0,
    })
}

fn gauge_u64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Encodes the kubelet volume metrics snapshot into `w` (zero allocations).
///
/// # Errors
/// Propagates the writer's error.
#[allow(clippy::too_many_lines)]
pub fn encode_volume_metrics<S: FlushSink>(
    w: &mut MetricWriter<'_, S>,
    snapshot: &VolumeMetricsSnapshot,
) -> Result<(), S::Error> {
    if !snapshot.plugin_counts.is_empty() {
        w.write_header(
            VOLUME_MANAGER_TOTAL_VOLUMES,
            "Number of volumes in Volume Manager",
            MetricType::Gauge,
        )?;
        for row in &snapshot.plugin_counts {
            w.write_gauge_sample(
                VOLUME_MANAGER_TOTAL_VOLUMES,
                &[("plugin_name", &row.plugin_name), ("state", &row.state)],
                gauge_u64(row.count),
            )?;
        }
    }
    if snapshot.stats.is_empty() {
        return Ok(());
    }
    w.write_header(
        KUBELET_VOLUME_STATS_AVAILABLE_BYTES,
        "Number of available bytes in the volume",
        MetricType::Gauge,
    )?;
    for (i, sample) in snapshot.stats.iter().enumerate() {
        if is_duplicate_claim(snapshot, i, sample) {
            continue;
        }
        w.write_gauge_sample(
            KUBELET_VOLUME_STATS_AVAILABLE_BYTES,
            &[
                ("namespace", &sample.namespace),
                ("persistentvolumeclaim", &sample.persistent_volume_claim),
            ],
            gauge_u64(sample.available_bytes),
        )?;
    }
    w.write_header(
        KUBELET_VOLUME_STATS_CAPACITY_BYTES,
        "Capacity in bytes of the volume",
        MetricType::Gauge,
    )?;
    for (i, sample) in snapshot.stats.iter().enumerate() {
        if is_duplicate_claim(snapshot, i, sample) {
            continue;
        }
        w.write_gauge_sample(
            KUBELET_VOLUME_STATS_CAPACITY_BYTES,
            &[
                ("namespace", &sample.namespace),
                ("persistentvolumeclaim", &sample.persistent_volume_claim),
            ],
            gauge_u64(sample.capacity_bytes),
        )?;
    }
    w.write_header(
        KUBELET_VOLUME_STATS_INODES,
        "Maximum number of inodes in the volume",
        MetricType::Gauge,
    )?;
    for (i, sample) in snapshot.stats.iter().enumerate() {
        if is_duplicate_claim(snapshot, i, sample) {
            continue;
        }
        w.write_gauge_sample(
            KUBELET_VOLUME_STATS_INODES,
            &[
                ("namespace", &sample.namespace),
                ("persistentvolumeclaim", &sample.persistent_volume_claim),
            ],
            gauge_u64(sample.inodes),
        )?;
    }
    w.write_header(
        KUBELET_VOLUME_STATS_INODES_FREE,
        "Number of free inodes in the volume",
        MetricType::Gauge,
    )?;
    for (i, sample) in snapshot.stats.iter().enumerate() {
        if is_duplicate_claim(snapshot, i, sample) {
            continue;
        }
        w.write_gauge_sample(
            KUBELET_VOLUME_STATS_INODES_FREE,
            &[
                ("namespace", &sample.namespace),
                ("persistentvolumeclaim", &sample.persistent_volume_claim),
            ],
            gauge_u64(sample.inodes_free),
        )?;
    }
    w.write_header(
        KUBELET_VOLUME_STATS_INODES_USED,
        "Number of used inodes in the volume",
        MetricType::Gauge,
    )?;
    for (i, sample) in snapshot.stats.iter().enumerate() {
        if is_duplicate_claim(snapshot, i, sample) {
            continue;
        }
        w.write_gauge_sample(
            KUBELET_VOLUME_STATS_INODES_USED,
            &[
                ("namespace", &sample.namespace),
                ("persistentvolumeclaim", &sample.persistent_volume_claim),
            ],
            gauge_u64(sample.inodes_used),
        )?;
    }
    w.write_header(
        KUBELET_VOLUME_STATS_USED_BYTES,
        "Number of used bytes in the volume",
        MetricType::Gauge,
    )?;
    for (i, sample) in snapshot.stats.iter().enumerate() {
        if is_duplicate_claim(snapshot, i, sample) {
            continue;
        }
        w.write_gauge_sample(
            KUBELET_VOLUME_STATS_USED_BYTES,
            &[
                ("namespace", &sample.namespace),
                ("persistentvolumeclaim", &sample.persistent_volume_claim),
            ],
            gauge_u64(sample.used_bytes),
        )?;
    }
    Ok(())
}

/// Encodes the current snapshot from a source into an `io::Write` sink.
///
/// # Errors
/// Propagates the writer's error.
pub fn encode_source_to_io<W: io::Write>(
    source: &dyn VolumeMetricsSource,
    writer: &mut W,
) -> io::Result<usize> {
    let snapshot = source.snapshot();
    let mut encoder = rk_metrics::MetricsEncoder::new();
    encoder.encode_custom_to_io(writer, |w| encode_volume_metrics(w, &snapshot))
}

fn is_duplicate_claim(
    snapshot: &VolumeMetricsSnapshot,
    index: usize,
    sample: &VolumeStatsSample,
) -> bool {
    snapshot.stats.iter().take(index).any(|prev| {
        prev.namespace == sample.namespace
            && prev.persistent_volume_claim == sample.persistent_volume_claim
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_metrics::{Format, MetricsEncoder};

    #[test]
    fn encodes_volume_manager_and_deduplicated_volume_stats() {
        let snapshot = VolumeMetricsSnapshot {
            plugin_counts: vec![
                VolumeManagerVolumeCount {
                    plugin_name: "kubernetes.io/csi:local.csi.rustkube.io".to_owned(),
                    state: "desired_state_of_world".to_owned(),
                    count: 1,
                },
                VolumeManagerVolumeCount {
                    plugin_name: "kubernetes.io/csi:local.csi.rustkube.io".to_owned(),
                    state: "actual_state_of_world".to_owned(),
                    count: 1,
                },
            ],
            stats: vec![
                VolumeStatsSample {
                    namespace: "default".to_owned(),
                    persistent_volume_claim: "data".to_owned(),
                    available_bytes: 100,
                    capacity_bytes: 200,
                    used_bytes: 100,
                    inodes: 20,
                    inodes_free: 10,
                    inodes_used: 10,
                },
                VolumeStatsSample {
                    namespace: "default".to_owned(),
                    persistent_volume_claim: "data".to_owned(),
                    available_bytes: 999,
                    capacity_bytes: 999,
                    used_bytes: 0,
                    inodes: 0,
                    inodes_free: 0,
                    inodes_used: 0,
                },
            ],
        };
        let mut out = String::new();
        MetricsEncoder::new()
            .with_format(Format::PrometheusText004)
            .encode_custom_to_fmt(&mut out, |w| encode_volume_metrics(w, &snapshot))
            .unwrap();
        for needle in [
            r#"volume_manager_total_volumes{plugin_name="kubernetes.io/csi:local.csi.rustkube.io",state="desired_state_of_world"} 1"#,
            r#"volume_manager_total_volumes{plugin_name="kubernetes.io/csi:local.csi.rustkube.io",state="actual_state_of_world"} 1"#,
            r#"kubelet_volume_stats_available_bytes{namespace="default",persistentvolumeclaim="data"} 100"#,
            r#"kubelet_volume_stats_capacity_bytes{namespace="default",persistentvolumeclaim="data"} 200"#,
            r#"kubelet_volume_stats_used_bytes{namespace="default",persistentvolumeclaim="data"} 100"#,
            r#"kubelet_volume_stats_inodes{namespace="default",persistentvolumeclaim="data"} 20"#,
            r#"kubelet_volume_stats_inodes_free{namespace="default",persistentvolumeclaim="data"} 10"#,
            r#"kubelet_volume_stats_inodes_used{namespace="default",persistentvolumeclaim="data"} 10"#,
        ] {
            assert!(out.contains(needle), "missing {needle}\n{out}");
        }
        assert_eq!(
            out.matches("kubelet_volume_stats_capacity_bytes{").count(),
            1,
            "duplicate PVC stats must be deduplicated: {out}"
        );
    }

    #[test]
    fn stat_volume_path_reads_directory_and_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = stat_volume_path(tmp.path()).expect("directory stats");
        assert!(dir.capacity_bytes > 0);
        assert!(dir.available_bytes <= dir.capacity_bytes);
        let file = tmp.path().join("block.img");
        std::fs::write(&file, vec![0u8; 4096]).unwrap();
        let fs = stat_volume_path(&file).expect("file stats");
        assert_eq!(fs.capacity_bytes, 4096);
        assert_eq!(fs.available_bytes, 4096);
        assert!(stat_volume_path(&tmp.path().join("missing")).is_none());
    }
}
