//! Canonical storage controller Prometheus metrics:
//!
//! * `storage_operation_duration_seconds{volume_plugin,operation_name,status,migrated}`
//! * `volume_operation_total_seconds{plugin_name,operation_name}`
//! * `attachdetach_controller_total_volumes{plugin_name,state}`
//! * `pv_collector_total_pv_count{plugin_name,volume_mode}`
//! * `pv_collector_bound_pv_count{storage_class}`
//! * `pv_collector_unbound_pv_count{storage_class}`
//! * `pv_collector_bound_pvc_count{namespace,storage_class,volume_attributes_class}`
//! * `pv_collector_unbound_pvc_count{namespace,storage_class,volume_attributes_class}`

use core::time::Duration;

use crate::encode::{FlushSink, MetricType, MetricWriter};
use crate::labels::{LabeledTable, SeriesId};
use crate::primitives::{BucketSpec, Histogram64};

mod names {
    pub(super) const STORAGE_OPERATION_DURATION_SECONDS: &str =
        "storage_operation_duration_seconds";
    pub(super) const VOLUME_OPERATION_TOTAL_SECONDS: &str = "volume_operation_total_seconds";
    pub(super) const ATTACHDETACH_CONTROLLER_TOTAL_VOLUMES: &str =
        "attachdetach_controller_total_volumes";
    pub(super) const PV_COLLECTOR_TOTAL_PV_COUNT: &str = "pv_collector_total_pv_count";
    pub(super) const PV_COLLECTOR_BOUND_PV_COUNT: &str = "pv_collector_bound_pv_count";
    pub(super) const PV_COLLECTOR_UNBOUND_PV_COUNT: &str = "pv_collector_unbound_pv_count";
    pub(super) const PV_COLLECTOR_BOUND_PVC_COUNT: &str = "pv_collector_bound_pvc_count";
    pub(super) const PV_COLLECTOR_UNBOUND_PVC_COUNT: &str = "pv_collector_unbound_pvc_count";
}

const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;

/// Upstream 13-bucket storage operation duration ladder (0.1 s .. 600 s).
pub const STORAGE_OPERATION_DURATION_BUCKETS: BucketSpec<13> = BucketSpec::new_nanos(
    [
        100 * MS,
        250 * MS,
        500 * MS,
        SEC,
        2_500 * MS,
        5 * SEC,
        10 * SEC,
        15 * SEC,
        25 * SEC,
        50 * SEC,
        120 * SEC,
        300 * SEC,
        600 * SEC,
    ],
    [
        "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "15", "25", "50", "120", "300", "600",
    ],
);

/// Alias for the end-to-end `volume_operation_total_seconds` ladder (same 13 buckets).
pub const VOLUME_OPERATION_TOTAL_SECONDS_BUCKETS: BucketSpec<13> =
    STORAGE_OPERATION_DURATION_BUCKETS;

const DEFAULT_STORAGE_OPERATION_SERIES: usize = 128;
const DEFAULT_VOLUME_OPERATION_SERIES: usize = 64;

/// `storage_operation_duration_seconds` label values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageOperationLabels<'a> {
    /// Full qualified volume plugin name (`kubernetes.io/csi:<driver>` for CSI).
    pub volume_plugin: &'a str,
    /// Operation (`volume_attach`, `volume_detach`, ...).
    pub operation_name: &'a str,
    /// `success` or `fail-unknown`.
    pub status: &'a str,
    /// `"true"` or `"false"`.
    pub migrated: &'a str,
}

impl<'a> StorageOperationLabels<'a> {
    #[inline]
    fn values(self) -> [&'a str; 4] {
        [
            self.volume_plugin,
            self.operation_name,
            self.status,
            self.migrated,
        ]
    }
}

/// `volume_operation_total_seconds` label values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeOperationLabels<'a> {
    /// Provisioner / plugin name.
    pub plugin_name: &'a str,
    /// Operation (`provision`, `delete`, ...).
    pub operation_name: &'a str,
}

impl<'a> VolumeOperationLabels<'a> {
    #[inline]
    fn values(self) -> [&'a str; 2] {
        [self.plugin_name, self.operation_name]
    }
}

/// `attachdetach_controller_total_volumes` scrape-time gauge row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachDetachVolumeCount {
    /// Full qualified plugin name.
    pub plugin_name: String,
    /// `desired_state_of_world` or `actual_state_of_world`.
    pub state: &'static str,
    /// Number of volumes in that state.
    pub count: u64,
}

/// `pv_collector_total_pv_count` scrape-time gauge row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TotalPvCount {
    /// Full qualified plugin name.
    pub plugin_name: String,
    /// `Filesystem` or `Block`.
    pub volume_mode: String,
    /// Number of PVs.
    pub count: u64,
}

/// `pv_collector_{bound,unbound}_pv_count` scrape-time gauge row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageClassPvCount {
    /// `persistentvolume.spec.storageClassName`.
    pub storage_class: String,
    /// Number of PVs.
    pub count: u64,
}

/// `pv_collector_{bound,unbound}_pvc_count` scrape-time gauge row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PvcCount {
    /// Claim namespace.
    pub namespace: String,
    /// Claim storage class.
    pub storage_class: String,
    /// Claim `volumeAttributesClassName` (empty when unset).
    pub volume_attributes_class: String,
    /// Number of claims.
    pub count: u64,
}

/// Complete scrape-time storage controller gauge snapshot.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StorageSnapshot {
    /// `attachdetach_controller_total_volumes{plugin_name,state}` rows.
    pub attachdetach_total_volumes: Vec<AttachDetachVolumeCount>,
    /// `pv_collector_total_pv_count{plugin_name,volume_mode}` rows.
    pub total_pv_count: Vec<TotalPvCount>,
    /// `pv_collector_bound_pv_count{storage_class}` rows.
    pub bound_pv_count: Vec<StorageClassPvCount>,
    /// `pv_collector_unbound_pv_count{storage_class}` rows.
    pub unbound_pv_count: Vec<StorageClassPvCount>,
    /// `pv_collector_bound_pvc_count{namespace,storage_class,volume_attributes_class}` rows.
    pub bound_pvc_count: Vec<PvcCount>,
    /// `pv_collector_unbound_pvc_count{namespace,storage_class,volume_attributes_class}` rows.
    pub unbound_pvc_count: Vec<PvcCount>,
}

/// Storage controller metrics group (histograms; scrape-time gauges are encoded
/// from a [`StorageSnapshot`]).
#[derive(Debug)]
pub struct StorageMetrics {
    /// `storage_operation_duration_seconds{volume_plugin,operation_name,status,migrated}`.
    pub storage_operation_duration_seconds: LabeledTable<Histogram64<13>, 4>,
    /// `volume_operation_total_seconds{plugin_name,operation_name}`.
    pub volume_operation_total_seconds: LabeledTable<Histogram64<13>, 2>,
}

impl Default for StorageMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageMetrics {
    /// Creates a new storage metrics group (allocates 0 heap bytes upfront).
    #[must_use]
    pub(super) const fn new() -> Self {
        Self {
            storage_operation_duration_seconds: LabeledTable::new(
                ["volume_plugin", "operation_name", "status", "migrated"],
                DEFAULT_STORAGE_OPERATION_SERIES,
            ),
            volume_operation_total_seconds: LabeledTable::new(
                ["plugin_name", "operation_name"],
                DEFAULT_VOLUME_OPERATION_SERIES,
            ),
        }
    }

    /// Pre-registers a `storage_operation_duration_seconds` series.
    #[must_use]
    pub fn register_storage_operation(
        &self,
        labels: StorageOperationLabels<'_>,
    ) -> Option<SeriesId> {
        self.storage_operation_duration_seconds
            .register(labels.values(), Histogram64::new)
    }

    /// Observes a pre-registered `storage_operation_duration_seconds` series (O(1), zero-alloc).
    #[inline]
    pub fn observe_storage_operation_by_id(&self, id: SeriesId, duration: Duration) {
        if let Some(h) = self.storage_operation_duration_seconds.get_by_id(id) {
            h.observe_duration(&STORAGE_OPERATION_DURATION_BUCKETS, duration);
        }
    }

    /// Records `storage_operation_duration_seconds` (zero-alloc steady state).
    #[inline]
    pub fn observe_storage_operation(
        &self,
        labels: StorageOperationLabels<'_>,
        duration: Duration,
    ) {
        if let Some(h) = self
            .storage_operation_duration_seconds
            .get_or_register(labels.values(), Histogram64::new)
        {
            h.observe_duration(&STORAGE_OPERATION_DURATION_BUCKETS, duration);
        }
    }

    /// Pre-registers a `volume_operation_total_seconds` series.
    #[must_use]
    pub fn register_volume_operation(&self, labels: VolumeOperationLabels<'_>) -> Option<SeriesId> {
        self.volume_operation_total_seconds
            .register(labels.values(), Histogram64::new)
    }

    /// Observes a pre-registered `volume_operation_total_seconds` series (O(1), zero-alloc).
    #[inline]
    pub fn observe_volume_operation_by_id(&self, id: SeriesId, duration: Duration) {
        if let Some(h) = self.volume_operation_total_seconds.get_by_id(id) {
            h.observe_duration(&VOLUME_OPERATION_TOTAL_SECONDS_BUCKETS, duration);
        }
    }

    /// Records `volume_operation_total_seconds` (zero-alloc steady state).
    #[inline]
    pub fn observe_volume_operation(&self, labels: VolumeOperationLabels<'_>, duration: Duration) {
        if let Some(h) = self
            .volume_operation_total_seconds
            .get_or_register(labels.values(), Histogram64::new)
        {
            h.observe_duration(&VOLUME_OPERATION_TOTAL_SECONDS_BUCKETS, duration);
        }
    }

    /// Resets all reset-resettable storage histograms.
    pub fn reset(&self) {
        self.storage_operation_duration_seconds
            .reset_with(Histogram64::reset);
        self.volume_operation_total_seconds
            .reset_with(Histogram64::reset);
    }

    fn dropped_count(&self) -> u64 {
        self.storage_operation_duration_seconds.dropped_count()
            + self.volume_operation_total_seconds.dropped_count()
    }

    /// Encodes populated storage histograms into `w`.
    pub fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        encode_histograms(
            w,
            &self.storage_operation_duration_seconds,
            names::STORAGE_OPERATION_DURATION_SECONDS,
            "Storage operation duration",
            &STORAGE_OPERATION_DURATION_BUCKETS,
        )?;
        encode_histograms(
            w,
            &self.volume_operation_total_seconds,
            names::VOLUME_OPERATION_TOTAL_SECONDS,
            "Storage operation end to end duration in seconds",
            &VOLUME_OPERATION_TOTAL_SECONDS_BUCKETS,
        )
    }

    /// Encodes populated histograms followed by the scrape-time gauge snapshot.
    pub fn encode_with_snapshot<S: FlushSink>(
        &self,
        w: &mut MetricWriter<'_, S>,
        snapshot: &StorageSnapshot,
    ) -> Result<(), S::Error> {
        self.encode(w)?;
        encode_storage_snapshot(w, snapshot)
    }
}

impl crate::k8s::MetricsRegistry {
    /// Encodes the storage controller metrics group, optionally with a scrape-time
    /// gauge snapshot.
    ///
    /// # Errors
    /// Propagates the writer's error.
    pub fn encode_storage<S: FlushSink>(
        &self,
        w: &mut MetricWriter<'_, S>,
        snapshot: Option<&StorageSnapshot>,
    ) -> Result<(), S::Error> {
        if let Some(s) = self.storage.get() {
            match snapshot {
                Some(snapshot) => s.encode_with_snapshot(w, snapshot)?,
                None => s.encode(w)?,
            }
        } else if let Some(snapshot) = snapshot {
            encode_storage_snapshot(w, snapshot)?;
        }
        Ok(())
    }
}

fn encode_histograms<S: FlushSink, const B: usize, const K: usize>(
    w: &mut MetricWriter<'_, S>,
    table: &LabeledTable<Histogram64<B>, K>,
    name: &str,
    help: &str,
    buckets: &BucketSpec<B>,
) -> Result<(), S::Error> {
    let mut header = false;
    for (values, hist) in table.iter().filter(|(_, h)| !h.is_empty()) {
        if !header {
            w.write_header(name, help, MetricType::Histogram)?;
            header = true;
        }
        let mut labels = [("", ""); K];
        for ((label, key), value) in labels.iter_mut().zip(table.label_names()).zip(values) {
            *label = (*key, value.as_ref());
        }
        w.write_histogram_sample(name, &labels, buckets, &hist.snapshot())?;
    }
    Ok(())
}

fn gauge_i64(count: u64) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

// PERF-ALLOW(large-generic-fn): linear gauge writer specialized per FlushSink (one monomorphization per sink)
/// Encodes the scrape-time storage controller gauge snapshot into `w`.
/// Families with no series are omitted.
pub fn encode_storage_snapshot<S: FlushSink>(
    w: &mut MetricWriter<'_, S>,
    snapshot: &StorageSnapshot,
) -> Result<(), S::Error> {
    if !snapshot.attachdetach_total_volumes.is_empty() {
        w.write_header(
            names::ATTACHDETACH_CONTROLLER_TOTAL_VOLUMES,
            "Number of volumes in A/D Controller",
            MetricType::Gauge,
        )?;
        for row in &snapshot.attachdetach_total_volumes {
            w.write_gauge_sample(
                names::ATTACHDETACH_CONTROLLER_TOTAL_VOLUMES,
                &[("plugin_name", &row.plugin_name), ("state", row.state)],
                gauge_i64(row.count),
            )?;
        }
    }
    if !snapshot.total_pv_count.is_empty() {
        w.write_header(
            names::PV_COLLECTOR_TOTAL_PV_COUNT,
            "Gauge measuring total number of persistent volumes",
            MetricType::Gauge,
        )?;
        for row in &snapshot.total_pv_count {
            w.write_gauge_sample(
                names::PV_COLLECTOR_TOTAL_PV_COUNT,
                &[
                    ("plugin_name", &row.plugin_name),
                    ("volume_mode", &row.volume_mode),
                ],
                gauge_i64(row.count),
            )?;
        }
    }
    if !snapshot.bound_pv_count.is_empty() {
        w.write_header(
            names::PV_COLLECTOR_BOUND_PV_COUNT,
            "Gauge measuring number of persistent volume currently bound",
            MetricType::Gauge,
        )?;
        for row in &snapshot.bound_pv_count {
            w.write_gauge_sample(
                names::PV_COLLECTOR_BOUND_PV_COUNT,
                &[("storage_class", &row.storage_class)],
                gauge_i64(row.count),
            )?;
        }
    }
    if !snapshot.unbound_pv_count.is_empty() {
        w.write_header(
            names::PV_COLLECTOR_UNBOUND_PV_COUNT,
            "Gauge measuring number of persistent volume currently unbound",
            MetricType::Gauge,
        )?;
        for row in &snapshot.unbound_pv_count {
            w.write_gauge_sample(
                names::PV_COLLECTOR_UNBOUND_PV_COUNT,
                &[("storage_class", &row.storage_class)],
                gauge_i64(row.count),
            )?;
        }
    }
    if !snapshot.bound_pvc_count.is_empty() {
        w.write_header(
            names::PV_COLLECTOR_BOUND_PVC_COUNT,
            "Gauge measuring number of persistent volume claim currently bound",
            MetricType::Gauge,
        )?;
        for row in &snapshot.bound_pvc_count {
            w.write_gauge_sample(
                names::PV_COLLECTOR_BOUND_PVC_COUNT,
                &[
                    ("namespace", &row.namespace),
                    ("storage_class", &row.storage_class),
                    ("volume_attributes_class", &row.volume_attributes_class),
                ],
                gauge_i64(row.count),
            )?;
        }
    }
    if !snapshot.unbound_pvc_count.is_empty() {
        w.write_header(
            names::PV_COLLECTOR_UNBOUND_PVC_COUNT,
            "Gauge measuring number of persistent volume claim currently unbound",
            MetricType::Gauge,
        )?;
        for row in &snapshot.unbound_pvc_count {
            w.write_gauge_sample(
                names::PV_COLLECTOR_UNBOUND_PVC_COUNT,
                &[
                    ("namespace", &row.namespace),
                    ("storage_class", &row.storage_class),
                    ("volume_attributes_class", &row.volume_attributes_class),
                ],
                gauge_i64(row.count),
            )?;
        }
    }
    Ok(())
}

/// Returns the storage metrics group's dropped-series count (used by the registry).
#[must_use]
pub fn dropped_count(metrics: &StorageMetrics) -> u64 {
    metrics.dropped_count()
}

const _: () = assert!(core::mem::size_of::<StorageOperationLabels<'static>>() <= 64);
const _: () = assert!(core::mem::size_of::<VolumeOperationLabels<'static>>() <= 32);
const _: () = assert!(core::mem::size_of::<AttachDetachVolumeCount>() <= 48);
const _: () = assert!(core::mem::size_of::<TotalPvCount>() <= 56);
const _: () = assert!(core::mem::size_of::<StorageClassPvCount>() <= 32);
const _: () = assert!(core::mem::size_of::<PvcCount>() <= 80);
const _: () = assert!(core::mem::size_of::<StorageSnapshot>() <= 144);
#[cfg(target_os = "linux")]
const _: () = assert!(core::mem::size_of::<StorageMetrics>() <= 256);
// On macOS, `std::sync::Mutex` wraps a 64-byte `pthread_mutex_t` (vs Linux's
// 4-byte futex), expanding each `LabeledTable` inside `StorageMetrics` (which
// is lazily heap-boxed inside `MetricsRegistry::storage`).
#[cfg(not(target_os = "linux"))]
const _: () = assert!(core::mem::size_of::<StorageMetrics>() <= 384);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{Format, MetricsEncoder};

    #[test]
    fn storage_histograms_and_snapshot_encode_canonical_names() {
        let metrics = StorageMetrics::new();
        metrics.observe_storage_operation(
            StorageOperationLabels {
                volume_plugin: "kubernetes.io/csi:csi.example.com",
                operation_name: "volume_attach",
                status: "success",
                migrated: "false",
            },
            Duration::from_millis(150),
        );
        metrics.observe_volume_operation(
            VolumeOperationLabels {
                plugin_name: "csi.example.com",
                operation_name: "provision",
            },
            Duration::from_millis(250),
        );
        let snapshot = StorageSnapshot {
            attachdetach_total_volumes: vec![AttachDetachVolumeCount {
                plugin_name: "kubernetes.io/csi:csi.example.com".to_owned(),
                state: "desired_state_of_world",
                count: 2,
            }],
            total_pv_count: vec![TotalPvCount {
                plugin_name: "kubernetes.io/csi:csi.example.com".to_owned(),
                volume_mode: "Filesystem".to_owned(),
                count: 1,
            }],
            bound_pv_count: vec![StorageClassPvCount {
                storage_class: "fast".to_owned(),
                count: 1,
            }],
            unbound_pv_count: vec![StorageClassPvCount {
                storage_class: "fast".to_owned(),
                count: 3,
            }],
            bound_pvc_count: vec![PvcCount {
                namespace: "default".to_owned(),
                storage_class: "fast".to_owned(),
                volume_attributes_class: String::new(),
                count: 1,
            }],
            unbound_pvc_count: vec![PvcCount {
                namespace: "default".to_owned(),
                storage_class: "fast".to_owned(),
                volume_attributes_class: "gold".to_owned(),
                count: 4,
            }],
        };
        let mut out = String::new();
        MetricsEncoder::new()
            .with_format(Format::PrometheusText004)
            .encode_custom_to_fmt(&mut out, |w| metrics.encode_with_snapshot(w, &snapshot))
            .unwrap();
        for needle in [
            r#"storage_operation_duration_seconds_count{volume_plugin="kubernetes.io/csi:csi.example.com",operation_name="volume_attach",status="success",migrated="false"} 1"#,
            r#"storage_operation_duration_seconds_bucket{volume_plugin="kubernetes.io/csi:csi.example.com",operation_name="volume_attach",status="success",migrated="false",le="0.1"} 0"#,
            r#"storage_operation_duration_seconds_bucket{volume_plugin="kubernetes.io/csi:csi.example.com",operation_name="volume_attach",status="success",migrated="false",le="0.25"} 1"#,
            r#"storage_operation_duration_seconds_bucket{volume_plugin="kubernetes.io/csi:csi.example.com",operation_name="volume_attach",status="success",migrated="false",le="600"} 1"#,
            r#"volume_operation_total_seconds_count{plugin_name="csi.example.com",operation_name="provision"} 1"#,
            r#"attachdetach_controller_total_volumes{plugin_name="kubernetes.io/csi:csi.example.com",state="desired_state_of_world"} 2"#,
            r#"pv_collector_total_pv_count{plugin_name="kubernetes.io/csi:csi.example.com",volume_mode="Filesystem"} 1"#,
            r#"pv_collector_bound_pv_count{storage_class="fast"} 1"#,
            r#"pv_collector_unbound_pv_count{storage_class="fast"} 3"#,
            r#"pv_collector_bound_pvc_count{namespace="default",storage_class="fast",volume_attributes_class=""} 1"#,
            r#"pv_collector_unbound_pvc_count{namespace="default",storage_class="fast",volume_attributes_class="gold"} 4"#,
        ] {
            assert!(out.contains(needle), "missing {needle}\n{out}");
        }
        assert_eq!(
            STORAGE_OPERATION_DURATION_BUCKETS.le_labels,
            [
                "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "15", "25", "50", "120", "300", "600"
            ]
        );
    }

    #[test]
    fn empty_snapshot_emits_no_gauge_families() {
        let mut out = String::new();
        MetricsEncoder::new()
            .encode_custom_to_fmt(&mut out, |w| {
                encode_storage_snapshot(w, &StorageSnapshot::default())
            })
            .unwrap();
        assert!(out.is_empty(), "{out}");
    }
}
