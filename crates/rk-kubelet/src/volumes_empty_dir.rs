//! `emptyDir` planning: the size cap of a memory-backed volume (upstream
//! `calculateEmptyDirMemorySize` / `EffectiveEphemeralVolumeLimit`) and
//! `emptyDir.mode`.

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;

use crate::allocation::memory_empty_dir;
use crate::pod_resources::pod_limits_list;
use crate::volumes::VolumeKind;

fn positive_bytes(q: Option<&Quantity>) -> Option<u64> {
    let bytes = q.and_then(Quantity::as_bytes_i64)?;
    u64::try_from(bytes).ok().filter(|b| *b > 0)
}

/// Size cap in bytes of the memory-backed `emptyDir` `src` of `pod`: the
/// smallest of the node's allocatable memory, the pod's memory limit and
/// `sizeLimit` (each only when set). `None` keeps the kernel's default.
pub(crate) fn memory_limit(
    pod: &v1::Pod,
    src: &v1::EmptyDirVolumeSource,
    node_memory_bytes: i64,
) -> Option<u64> {
    let pod_limits = pod_limits_list(pod);
    [
        u64::try_from(node_memory_bytes).ok().filter(|b| *b > 0),
        positive_bytes(pod_limits.get("memory")),
        positive_bytes(src.size_limit.as_ref()),
    ]
    .into_iter()
    .flatten()
    .min()
}

/// Name and size cap of every memory-backed `emptyDir` of `pod`.
pub(crate) fn memory_limits(pod: &v1::Pod, node_memory_bytes: i64) -> Vec<(String, u64)> {
    pod.spec
        .volumes
        .iter()
        .filter_map(|v| {
            let bytes = memory_limit(pod, memory_empty_dir(v)?, node_memory_bytes)?;
            Some((v.name.clone(), bytes))
        })
        .collect()
}

/// The planned volume of `src`.
pub(crate) fn plan(
    pod: &v1::Pod,
    src: &v1::EmptyDirVolumeSource,
    node_memory_bytes: i64,
    fs_group: Option<u32>,
) -> VolumeKind {
    let memory = src.medium == "Memory";
    VolumeKind::EmptyDir {
        memory,
        size_limit: if memory {
            memory_limit(pod, src, node_memory_bytes)
        } else {
            positive_bytes(src.size_limit.as_ref())
        },
        mode: src.mode.and_then(|m| u32::try_from(m).ok()),
        fs_group,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn q(s: &str) -> Quantity {
        Quantity::parse(s).expect("quantity")
    }

    fn container(memory_limit: Option<&str>) -> v1::Container {
        v1::Container {
            resources: v1::ResourceRequirements {
                limits: memory_limit.map(|m| BTreeMap::from([("memory".to_owned(), q(m))])),
                ..v1::ResourceRequirements::default()
            },
            ..v1::Container::default()
        }
    }

    fn memory(size_limit: Option<&str>) -> v1::EmptyDirVolumeSource {
        v1::EmptyDirVolumeSource {
            medium: "Memory".to_owned(),
            size_limit: size_limit.map(q),
            mode: Some(0o700),
        }
    }

    /// The memory limit of each container, `sizeLimit`, and the volume's cap.
    type LimitCase = (&'static [Option<&'static str>], Option<&'static str>, u64);

    /// Upstream `TestCalculateEmptyDirMemorySize`: the smallest limit wins;
    /// a pod with an unlimited container has no memory limit.
    #[test]
    fn memory_limit_is_the_smallest_of_node_pod_and_size_limit() {
        const MI: u64 = 1 << 20;
        let node = 1024 << 20;
        let cases: [LimitCase; 7] = [
            (&[None], None, 1024 * MI),
            (&[None], Some("10Mi"), 10 * MI),
            (&[None], Some("0"), 1024 * MI),
            (&[Some("100Mi"), Some("28Mi")], None, 128 * MI),
            (&[Some("100Mi")], Some("10Mi"), 10 * MI),
            (&[Some("100Mi")], Some("10Gi"), 100 * MI),
            (&[Some("100Mi"), None], None, 1024 * MI),
        ];
        for (limits, size_limit, want) in cases {
            let mut pod = v1::Pod::default();
            pod.spec.containers = Some(limits.iter().map(|l| container(*l)).collect());
            let got = memory_limit(&pod, &memory(size_limit), node);
            assert_eq!(got, Some(want), "{limits:?} {size_limit:?}");
        }
    }

    #[test]
    fn plan_carries_the_mode_and_a_disk_size_limit_as_is() {
        let pod = v1::Pod::default();
        assert_eq!(
            plan(&pod, &memory(None), 64, Some(7)),
            VolumeKind::EmptyDir {
                memory: true,
                size_limit: Some(64),
                mode: Some(0o700),
                fs_group: Some(7),
            }
        );
        let disk = v1::EmptyDirVolumeSource {
            size_limit: Some(q("1Gi")),
            ..v1::EmptyDirVolumeSource::default()
        };
        assert_eq!(
            plan(&pod, &disk, 64, None),
            VolumeKind::EmptyDir {
                memory: false,
                size_limit: Some(1 << 30),
                mode: None,
                fs_group: None,
            }
        );
    }
}
