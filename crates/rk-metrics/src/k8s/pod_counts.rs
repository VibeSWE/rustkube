//! `kubelet_{desired,active,mirror,working}_pods`.

use super::*;

const _: () = assert!(core::mem::size_of::<PodCounts>() <= 104);
const _: () = assert!(core::mem::size_of::<PodCountGauges>() <= 104);

/// Lifecycle of a pod worker (`lifecycle` of `kubelet_working_pods`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PodLifecycle {
    /// Starting or running.
    Sync,
    /// Stopping its containers.
    Terminating,
    /// Containers stopped, content not removed yet.
    Terminated,
}

/// One pass over the kubelet's pod workers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PodCounts {
    /// By static, desired/orphan, then lifecycle.
    working: [[[i64; 3]; 2]; 2],
    /// Static pods with a mirror pod in the API.
    pub mirror: i64,
}

impl PodCounts {
    /// Counts one worker. `orphan`: its configuration is gone (manifest
    /// removed, or deleted from the API).
    pub fn add(&mut self, is_static: bool, orphan: bool, lifecycle: PodLifecycle) {
        let slot = self
            .working
            .get_mut(usize::from(is_static))
            .and_then(|by| by.get_mut(usize::from(orphan)))
            .and_then(|by| by.get_mut(lifecycle as usize));
        if let Some(n) = slot {
            *n += 1;
        }
    }

    /// Workers counted by [`Self::add`] with these arguments.
    #[must_use]
    pub fn working(&self, is_static: bool, orphan: bool, lifecycle: PodLifecycle) -> i64 {
        self.working
            .get(usize::from(is_static))
            .and_then(|by| by.get(usize::from(orphan)))
            .and_then(|by| by.get(lifecycle as usize))
            .copied()
            .unwrap_or_default()
    }
}

/// `static` label values, in [`PodCounts`] order.
pub(super) const STATIC_VALUES: [&str; 2] = ["", "true"];

#[derive(Debug)]
pub(super) struct PodCountGauges {
    working: [[[Gauge; 3]; 2]; 2],
    mirror: Gauge,
}

impl PodCountGauges {
    pub(super) const fn new() -> Self {
        Self {
            working: [const { [const { [const { Gauge::new() }; 3] }; 2] }; 2],
            mirror: Gauge::new(),
        }
    }

    pub(super) fn set(&self, counts: &PodCounts) {
        let gauges = self.working.as_flattened().as_flattened();
        let values = counts.working.as_flattened().as_flattened();
        for (gauge, value) in gauges.iter().zip(values) {
            gauge.set(*value);
        }
        self.mirror.set(counts.mirror);
    }

    pub(super) fn encode<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        let total = |by: &[Gauge]| by.iter().map(Gauge::get).sum::<i64>();
        w.write_header(
            names::KUBELET_DESIRED_PODS,
            "The number of pods the kubelet is being instructed to run. static is true if the pod is not from the apiserver.",
            MetricType::Gauge,
        )?;
        for (label, [desired, _]) in STATIC_VALUES.iter().zip(&self.working) {
            w.write_gauge_sample(
                names::KUBELET_DESIRED_PODS,
                &[("static", label)],
                total(desired),
            )?;
        }
        w.write_header(
            names::KUBELET_ACTIVE_PODS,
            "The number of pods the kubelet considers active and which are being considered when admitting new pods. static is true if the pod is not from the apiserver.",
            MetricType::Gauge,
        )?;
        for (label, [[sync, terminating, _], _]) in STATIC_VALUES.iter().zip(&self.working) {
            w.write_gauge_sample(
                names::KUBELET_ACTIVE_PODS,
                &[("static", label)],
                sync.get() + terminating.get(),
            )?;
        }
        w.write_header(
            names::KUBELET_MIRROR_PODS,
            "The number of mirror pods the kubelet will try to create (one per admitted static pod)",
            MetricType::Gauge,
        )?;
        w.write_gauge_sample(names::KUBELET_MIRROR_PODS, &[], self.mirror.get())?;
        self.encode_working(w)
    }

    fn encode_working<S: FlushSink>(&self, w: &mut MetricWriter<'_, S>) -> Result<(), S::Error> {
        w.write_header(
            names::KUBELET_WORKING_PODS,
            "Number of pods the kubelet is actually running, broken down by lifecycle phase, whether the pod is desired, orphaned, or runtime only (also orphaned), and whether the pod is static.",
            MetricType::Gauge,
        )?;
        let mut sample = |config: &str, lifecycle: &str, is_static: &str, value: i64| {
            w.write_gauge_sample(
                names::KUBELET_WORKING_PODS,
                &[
                    ("config", config),
                    ("lifecycle", lifecycle),
                    ("static", is_static),
                ],
                value,
            )
        };
        let lifecycles = ["sync", "terminating", "terminated"];
        for (is_static, by_config) in STATIC_VALUES.iter().zip(&self.working) {
            for (config, by_lifecycle) in ["desired", "orphan"].iter().zip(by_config) {
                for (lifecycle, gauge) in lifecycles.iter().zip(by_lifecycle) {
                    sample(config, lifecycle, is_static, gauge.get())?;
                }
            }
        }
        // Every pod here has a worker: a sandbox without one is removed by the
        // orphan sweep, not run.
        for lifecycle in lifecycles {
            sample("runtime_only", lifecycle, "unknown", 0)?;
        }
        Ok(())
    }
}
