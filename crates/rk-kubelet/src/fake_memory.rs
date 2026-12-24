//! The memory [`FakeRuntime`] reports in use.

use super::{FakeRuntime, lock};
use crate::runtime::PodMemoryUsage;

impl FakeRuntime {
    /// What `pod_memory_usage` reports for the pod and its containers (by
    /// name); `None` for a runtime that cannot tell.
    pub fn set_memory_usage(&self, usage: Option<(u64, &[(&str, u64)])>) {
        let usage = usage.map(|(pod, containers)| {
            let named = containers.iter().map(|(name, n)| ((*name).to_owned(), *n));
            (pod, named.collect())
        });
        lock(&self.inner.state).memory_usage = usage;
    }

    pub(super) fn memory_usage_of(&self, ids: &[String]) -> Option<PodMemoryUsage> {
        let st = lock(&self.inner.state);
        let (pod, named) = st.memory_usage.as_ref()?;
        let of = |id: &String| {
            let name = &st.containers.get(id)?.info.name;
            Some((id.clone(), *named.get(name)?))
        };
        Some(PodMemoryUsage {
            pod: *pod,
            containers: ids.iter().filter_map(of).collect(),
        })
    }
}
