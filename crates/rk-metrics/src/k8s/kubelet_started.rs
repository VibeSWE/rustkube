//! The `kubelet_started_*` counters: pods and containers whose start was
//! attempted, and the attempts that failed.

use super::{KubeletMetrics, names};
use crate::encode::{FlushSink, MetricType, MetricWriter};
use crate::primitives::Counter;

impl KubeletMetrics {
    /// Increments `kubelet_started_containers_total{container_type}`.
    pub fn inc_started_container(&self, container_type: &str) {
        let started = &self.started_containers_total;
        if let Some(c) = started.get_or_register([container_type], Counter::new) {
            c.inc();
        }
    }

    /// Increments `kubelet_started_containers_errors_total{container_type, code}`.
    pub fn inc_started_container_error(&self, container_type: &str, code: &str) {
        let errors = &self.started_containers_errors_total;
        if let Some(c) = errors.get_or_register([container_type, code], Counter::new) {
            c.inc();
        }
    }

    fn started_pod_rows(&self) -> [(&'static str, &'static str, &Counter); 4] {
        [
            (
                names::KUBELET_STARTED_PODS_TOTAL,
                "Cumulative number of pods started",
                &self.started_pods_total,
            ),
            (
                names::KUBELET_STARTED_PODS_ERRORS_TOTAL,
                "Cumulative number of errors when starting pods",
                &self.started_pods_errors_total,
            ),
            (
                names::KUBELET_STARTED_USER_NAMESPACED_PODS_TOTAL,
                "Cumulative number of pods with user namespaces started. This metric will only be collected on Linux.",
                &self.started_user_namespaced_pods_total,
            ),
            (
                names::KUBELET_STARTED_USER_NAMESPACED_PODS_ERRORS_TOTAL,
                "Cumulative number of errors when starting pods with user namespaces. This metric will only be collected on Linux.",
                &self.started_user_namespaced_pods_errors_total,
            ),
        ]
    }

    /// The `kubelet_started_*` counters. Like upstream's, the ones without
    /// labels are there before the first start.
    pub(super) fn encode_started<S: FlushSink>(
        &self,
        w: &mut MetricWriter<'_, S>,
    ) -> Result<(), S::Error> {
        for (name, help, counter) in self.started_pod_rows() {
            w.write_header(name, help, MetricType::Counter)?;
            w.write_counter_sample(name, &[], counter.get())?;
        }
        if !self.started_containers_total.is_empty() {
            let name = names::KUBELET_STARTED_CONTAINERS_TOTAL;
            let help = "Cumulative number of containers started";
            w.write_header(name, help, MetricType::Counter)?;
            for (vals, c) in self.started_containers_total.iter() {
                w.write_counter_sample(name, &[("container_type", vals[0].as_ref())], c.get())?;
            }
        }
        if !self.started_containers_errors_total.is_empty() {
            let name = names::KUBELET_STARTED_CONTAINERS_ERRORS_TOTAL;
            let help = "Cumulative number of errors when starting containers";
            w.write_header(name, help, MetricType::Counter)?;
            for (vals, c) in self.started_containers_errors_total.iter() {
                let labels = [
                    ("container_type", vals[0].as_ref()),
                    ("code", vals[1].as_ref()),
                ];
                w.write_counter_sample(name, &labels, c.get())?;
            }
        }
        Ok(())
    }
}
