//! Node resources read from the host and its cgroup v2 hierarchy.

use std::path::Path;

use crate::config::NodeResources;

/// Parses `MemTotal: <N> kB` from `/proc/meminfo` into bytes.
fn parse_memtotal_bytes(meminfo: &str) -> Option<i64> {
    for line in meminfo.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kib = rest.split_ascii_whitespace().next()?.parse::<i64>().ok()?;
        if kib > 0 {
            return kib.checked_mul(1024);
        }
    }
    None
}

/// Counts CPUs in a Linux cpulist (`"0-3,6,8-9"` → `7`).
fn parse_cpuset_count(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut total = 0i64;
    for part in s.split(',') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            let a: i64 = a.parse().ok()?;
            let b: i64 = b.parse().ok()?;
            if b < a {
                return None;
            }
            total = total.checked_add(b - a + 1)?;
        } else {
            let _: i64 = part.parse().ok()?;
            total = total.checked_add(1)?;
        }
    }
    (total > 0).then_some(total)
}

/// Parses cgroup v2 `cpu.max` (`"<quota> <period>"`) into effective millicores
/// (`None` when `"max"` or unreadable).
fn parse_cgroup_cpu_max_millis(s: &str) -> Option<i64> {
    let mut it = s.split_ascii_whitespace();
    let quota_str = it.next()?;
    if quota_str == "max" {
        return None;
    }
    let quota: i64 = quota_str.parse().ok()?;
    let period: i64 = it.next()?.parse().ok()?;
    if quota <= 0 || period <= 0 {
        return None;
    }
    let millis = i128::from(quota).checked_mul(1000)? / i128::from(period);
    i64::try_from(millis.max(1)).ok()
}

/// Walks every directory from `start` up to (and including) `mount` and collects
/// the tightest cgroup v2 `(cpu_millis, memory_bytes)` cap along the hierarchy.
fn cgroup_hierarchy_caps(mount: &Path, start: &Path) -> (Option<i64>, Option<i64>) {
    let mut cpu_cap: Option<i64> = None;
    let mut mem_cap: Option<i64> = None;
    let mut cur = start.to_path_buf();
    loop {
        if let Ok(s) = std::fs::read_to_string(cur.join("cpu.max")) {
            if let Some(m) = parse_cgroup_cpu_max_millis(&s) {
                cpu_cap = Some(cpu_cap.map_or(m, |c| c.min(m)));
            }
        }
        if let Ok(s) = std::fs::read_to_string(cur.join("cpuset.cpus.effective")) {
            if let Some(n) = parse_cpuset_count(&s).and_then(|c| c.checked_mul(1000)) {
                cpu_cap = Some(cpu_cap.map_or(n, |c| c.min(n)));
            }
        }
        if let Ok(s) = std::fs::read_to_string(cur.join("memory.max")) {
            let trimmed = s.trim();
            if trimmed != "max" {
                if let Ok(b) = trimmed.parse::<i64>() {
                    if b > 0 {
                        mem_cap = Some(mem_cap.map_or(b, |c| c.min(b)));
                    }
                }
            }
        }
        if cur == mount || !cur.pop() || !cur.starts_with(mount) {
            break;
        }
    }
    (cpu_cap, mem_cap)
}

/// Reads total filesystem bytes of `path` (or its nearest existing ancestor)
/// via `statvfs`.
#[cfg(target_os = "linux")]
fn fs_capacity_bytes(path: &Path) -> Option<i64> {
    let mut cur: Option<&Path> = Some(path);
    while let Some(p) = cur {
        if let Ok(st) = rk_mount::rustix::fs::statvfs(p) {
            let total = u128::from(st.f_blocks).checked_mul(u128::from(st.f_frsize))?;
            if total > 0 {
                return i64::try_from(total.min(i64::MAX as u128)).ok();
            }
        }
        cur = p.parent();
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn fs_capacity_bytes(_path: &Path) -> Option<i64> {
    None
}

/// Derives effective [`NodeResources`] from injectable host + cgroup inputs
/// (unit-testable without host privileges or real cgroupfs).
#[must_use]
pub fn detect_host_resources_from(
    meminfo: Option<&str>,
    self_cgroup: Option<&str>,
    cgroup_mount: &Path,
    cgroup_parent: Option<&Path>,
    host_cpus: Option<usize>,
    fs_bytes: Option<i64>,
) -> NodeResources {
    let def = NodeResources::default();
    let mut cpu_millis = host_cpus
        .and_then(|n| i64::try_from(n).ok())
        .filter(|&n| n > 0)
        .and_then(|n| n.checked_mul(1000))
        .unwrap_or(def.cpu_millis);
    let mut memory_bytes = meminfo
        .and_then(parse_memtotal_bytes)
        .unwrap_or(def.memory_bytes);

    let mut apply_cg = |dir: &Path| {
        let (cg_cpu, cg_mem) = cgroup_hierarchy_caps(cgroup_mount, dir);
        if let Some(c) = cg_cpu {
            cpu_millis = cpu_millis.min(c);
        }
        if let Some(m) = cg_mem {
            memory_bytes = memory_bytes.min(m);
        }
    };
    if let Some(rel) = self_cgroup {
        let trimmed = rel.trim().trim_start_matches('/');
        let start = if trimmed.is_empty() {
            cgroup_mount.to_path_buf()
        } else {
            cgroup_mount.join(trimmed)
        };
        apply_cg(&start);
    }
    if let Some(parent) = cgroup_parent {
        if parent.starts_with(cgroup_mount) {
            apply_cg(parent);
        }
    }

    let ephemeral_storage_bytes = fs_bytes
        .filter(|&b| b > 0)
        .unwrap_or(def.ephemeral_storage_bytes);
    NodeResources {
        cpu_millis: cpu_millis.max(1),
        memory_bytes: memory_bytes.max(1),
        ephemeral_storage_bytes,
        pods: def.pods,
        reserved_cpu_millis: 0,
        reserved_memory_bytes: 0,
    }
}

/// Derives effective [`NodeResources`] from the real Linux host (`/proc/meminfo`,
/// `available_parallelism`, `statvfs` on `data_dir`) capped by the active
/// cgroup v2 hierarchy (`/proc/self/cgroup` and optional `cgroup_parent` under
/// `/sys/fs/cgroup`), falling back per-resource to [`NodeResources::default`]
/// only when unreadable.
#[must_use]
pub fn detect_host_resources(data_dir: &Path, cgroup_parent: Option<&Path>) -> NodeResources {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok();
    let self_cg = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
        });
    let cpus = std::thread::available_parallelism()
        .ok()
        .map(core::num::NonZeroUsize::get);
    let fs_bytes = fs_capacity_bytes(data_dir);
    detect_host_resources_from(
        meminfo.as_deref(),
        self_cg.as_deref(),
        Path::new("/sys/fs/cgroup"),
        cgroup_parent,
        cpus,
        fs_bytes,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    const GI: i64 = 1 << 30;

    #[test]
    fn detect_host_resources_applies_cgroup_v2_caps() {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("rk-alloc-cg-{}-{n}", std::process::id()));
        let sub = root.join("kubepods").join("slice");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(root.join("memory.max"), "max\n").unwrap();
        std::fs::write(
            root.join("kubepods").join("memory.max"),
            format!("{}\n", 6 * GI),
        )
        .unwrap();
        std::fs::write(sub.join("cpu.max"), "300000 100000\n").unwrap();
        let meminfo = "MemTotal:       16777216 kB\nMemFree:         8388608 kB\n";

        let r = detect_host_resources_from(
            Some(meminfo),
            Some("/kubepods/slice"),
            &root,
            None,
            Some(8),
            Some(50 * GI),
        );
        assert_eq!(r.cpu_millis, 3000, "capped by cgroup cpu.max");
        assert_eq!(r.memory_bytes, 6 * GI, "capped by ancestor memory.max");
        assert_eq!(r.ephemeral_storage_bytes, 50 * GI);

        // Without cgroup caps, full host capacity is derived (not fixed 2 CPU / 4 GiB).
        let uncapped =
            detect_host_resources_from(Some(meminfo), None, &root, None, Some(8), Some(50 * GI));
        assert_eq!(uncapped.cpu_millis, 8000);
        assert_eq!(uncapped.memory_bytes, 16 * GI);
        drop(std::fs::remove_dir_all(&root));
    }
}
