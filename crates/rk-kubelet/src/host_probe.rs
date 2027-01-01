//! Cross-platform host `NodeInfo` and capacity probes (Linux, macOS, Windows, N7).
//!
//! Enforces the invariants formally proved in
//! `RustKube.N7CriNetworkAndHostProbes`:
//! - CPU capacity is clamped to `[1_000, 4_096_000]` millicores (`1..=4096` CPUs).
//! - Memory capacity is clamped to `[128 MiB, 16 TiB]`.
//! - `kernelVersion` and `osImage` strings strip all ASCII control characters
//!   and are bounded to `<= 128` characters.
//! - Windows executes **zero** subprocesses (preventing `SystemRoot`, `cmd`
//!   AutoRun, and `PSModulePath` hijacking as well as WMI startup hangs).
//! - macOS uses fixed `/usr/bin/*` binaries with a strict 3-second timeout,
//!   4 KiB output cap, kill-and-reap on expiry, and `OnceLock` caching; host
//!   capacity defaults remain conservative for VM-backed CRI unless explicitly
//!   overridden via `--node-cpu` / `--node-memory`.

#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::num::NonZeroUsize;

use crate::config::NodeResources;

/// Minimum reported host CPU capacity (1 vCPU = 1000m).
pub const MIN_CPU_MILLIS: i64 = 1_000;
/// Maximum reported host CPU capacity (4096 vCPUs).
pub const MAX_CPU_MILLIS: i64 = 4_096_000;
/// Minimum reported host memory capacity (128 MiB).
pub const MIN_MEMORY_BYTES: i64 = 128 << 20;
/// Maximum reported host memory capacity (16 TiB).
pub const MAX_MEMORY_BYTES: i64 = 16 << 40;
/// Maximum length of sanitized `NodeInfo` strings (`kernelVersion`, `osImage`).
pub const MAX_NODE_INFO_LEN: usize = 128;

/// Strips ASCII control characters (`<= 0x1f` and `0x7f`), trims surrounding
/// whitespace, and truncates to [`MAX_NODE_INFO_LEN`] characters.
#[must_use]
pub fn sanitize_node_info_field(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|&c| {
            let v = u32::from(c);
            v > 0x1f && v != 0x7f
        })
        .take(MAX_NODE_INFO_LEN)
        .collect()
}

/// Clamps detected logical CPU count into `[1_000, 4_096_000]` millicores.
#[must_use]
pub fn clamp_host_cpu_millis(cpus: usize) -> i64 {
    let clamped = cpus.clamp(1, 4_096);
    i64::try_from(clamped)
        .unwrap_or(1)
        .saturating_mul(1_000)
        .clamp(MIN_CPU_MILLIS, MAX_CPU_MILLIS)
}

/// Clamps detected physical memory bytes into `[128 MiB, 16 TiB]`.
#[must_use]
pub fn clamp_host_memory_bytes(bytes: u64) -> i64 {
    i64::try_from(bytes)
        .unwrap_or(MAX_MEMORY_BYTES)
        .clamp(MIN_MEMORY_BYTES, MAX_MEMORY_BYTES)
}

/// Parses `MemTotal: <N> kB` from Linux `/proc/meminfo` into bytes.
#[must_use]
pub fn parse_proc_meminfo_bytes(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
        return kib.checked_mul(1024);
    }
    None
}

/// Parses a single positive decimal integer byte count.
#[must_use]
pub fn parse_positive_u64(raw: &str) -> Option<u64> {
    let val = raw.trim().parse::<u64>().ok()?;
    (val > 0).then_some(val)
}

/// Formats macOS `sw_vers` product name and version (`"macOS 15.3"`).
#[must_use]
pub fn format_darwin_os_image(product_name: &str, product_version: &str) -> Option<String> {
    let name = sanitize_node_info_field(product_name);
    let ver = sanitize_node_info_field(product_version);
    match (name.is_empty(), ver.is_empty()) {
        (true, true) => None,
        (false, true) => Some(name),
        (true, false) => Some(ver),
        (false, false) => Some(sanitize_node_info_field(&format!("{name} {ver}"))),
    }
}

#[cfg(target_os = "macos")]
fn run_bounded_macos_command(program: &std::path::Path, args: &[&str]) -> Option<String> {
    use std::io::Read as _;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const TIMEOUT: Duration = Duration::from_secs(3);
    const MAX_STDOUT_BYTES: u64 = 4096;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait().ok()? {
            Some(status) => {
                if !status.success() {
                    return None;
                }
                let mut buf = Vec::new();
                child
                    .stdout
                    .take()?
                    .take(MAX_STDOUT_BYTES)
                    .read_to_end(&mut buf)
                    .ok()?;
                return Some(String::from_utf8_lossy(&buf).into_owned());
            }
            None => {
                if Instant::now() >= deadline {
                    let _killed = child.kill().is_ok();
                    let _reaped = child.wait().is_ok();
                    return None;
                }
                // PERF-ALLOW(fast-polling-timer): one-shot OnceLock-cached macOS uname/sw_vers probe bounded by 3s kill deadline.
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

/// Detects the host kernel release on macOS or Windows (cached on macOS, zero
/// subprocesses on Windows).
#[must_use]
pub fn detect_kernel_version_portable() -> String {
    #[cfg(target_os = "macos")]
    {
        static CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        CACHE
            .get_or_init(|| {
                run_bounded_macos_command(std::path::Path::new("/usr/bin/uname"), &["-r"])
                    .map(|raw| sanitize_node_info_field(&raw))
                    .unwrap_or_default()
            })
            .clone()
    }
    #[cfg(target_os = "windows")]
    {
        "Windows".to_owned()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        String::new()
    }
}

/// Detects the host OS image name on macOS or Windows (cached on macOS, zero
/// subprocesses on Windows).
#[must_use]
pub fn detect_os_image_portable() -> String {
    #[cfg(target_os = "macos")]
    {
        static CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        CACHE
            .get_or_init(|| {
                let sw_vers = std::path::Path::new("/usr/bin/sw_vers");
                let name =
                    run_bounded_macos_command(sw_vers, &["-productName"]).unwrap_or_default();
                let ver =
                    run_bounded_macos_command(sw_vers, &["-productVersion"]).unwrap_or_default();
                format_darwin_os_image(&name, &ver).unwrap_or_else(|| "macOS".to_owned())
            })
            .clone()
    }
    #[cfg(target_os = "windows")]
    {
        "Windows".to_owned()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        String::new()
    }
}

/// Inode of the initial user namespace (Linux `PROC_USER_INIT_INO`).
#[cfg(any(target_os = "linux", test))]
const INIT_USER_NS_INO: u64 = 0xEFFF_FFFD;

/// Whether a `/proc/<pid>/uid_map` is not the identity map of the initial
/// user namespace. A missing or unreadable line counts as the initial one.
#[cfg(any(target_os = "linux", test))]
fn uid_map_in_user_namespace(uid_map: &str) -> bool {
    let mut fields = uid_map
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .map(str::parse::<i64>);
    match (fields.next(), fields.next(), fields.next()) {
        (Some(Ok(inside)), Some(Ok(outside)), Some(Ok(count))) => {
            (inside, outside, count) != (0, 0, 4_294_967_295)
        }
        _ => false,
    }
}

/// `moby/sys/userns.RunningInUserNS`, which the upstream kubelet reports: the
/// inode of `/proc/self/ns/user` decides. `uid_map` is the fallback for
/// kernels without that file and for OpenVZ, which renumbers namespaces.
#[cfg(any(target_os = "linux", test))]
fn in_user_namespace(
    ns_inode: Result<u64, std::io::ErrorKind>,
    openvz: bool,
    uid_map: impl FnOnce() -> String,
) -> bool {
    match ns_inode {
        Ok(INIT_USER_NS_INO) => false,
        Ok(_) if !openvz => true,
        Ok(_) | Err(std::io::ErrorKind::NotFound) => uid_map_in_user_namespace(&uid_map()),
        Err(_) => false,
    }
}

/// `status.nodeInfo.runningInUserNamespace` of this process (upstream
/// `KubeletInUserNamespace`, on by default since v1.37). `None`, so absent
/// from the Node, on every other OS, as upstream.
#[must_use]
pub fn running_in_user_namespace() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        let inode = std::fs::metadata("/proc/self/ns/user")
            .map(|m| m.ino())
            .map_err(|e| e.kind());
        // A container has `/proc/vz` but not `/proc/bc`; an OpenVZ host has both.
        let openvz = std::fs::metadata("/proc/vz").is_ok()
            && std::fs::metadata("/proc/bc")
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
        Some(in_user_namespace(inode, openvz, || {
            std::fs::read_to_string("/proc/self/uid_map").unwrap_or_default()
        }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Detects host CPU and memory capacity for `Node.status.capacity`.
///
/// - On Linux: detects logical CPUs and `/proc/meminfo` `MemTotal`.
/// - On Windows: detects logical CPUs without spawning subprocesses (memory
///   uses the safe default unless overridden via `--node-memory`).
/// - On macOS: keeps conservative VM-safe defaults (`NodeResources::default()`)
///   so a large macOS host running a smaller Linux CRI VM does not overcommit
///   scheduling unless `--node-cpu` / `--node-memory` is explicitly set.
#[must_use]
pub fn detect_host_resources() -> NodeResources {
    #[allow(unused_mut)]
    let mut res = NodeResources::default();
    #[cfg(target_os = "linux")]
    {
        if let Ok(cpus) = std::thread::available_parallelism() {
            res.cpu_millis = clamp_host_cpu_millis(NonZeroUsize::get(cpus));
        }
        if let Ok(raw) = std::fs::read_to_string("/proc/meminfo") {
            if let Some(mem) = parse_proc_meminfo_bytes(&raw) {
                res.memory_bytes = clamp_host_memory_bytes(mem);
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(cpus) = std::thread::available_parallelism() {
            res.cpu_millis = clamp_host_cpu_millis(NonZeroUsize::get(cpus));
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_resource_clamping_enforces_lean_bounds() {
        assert_eq!(clamp_host_cpu_millis(0), MIN_CPU_MILLIS);
        assert_eq!(clamp_host_cpu_millis(8), 8_000);
        assert_eq!(clamp_host_cpu_millis(99_999), MAX_CPU_MILLIS);

        assert_eq!(clamp_host_memory_bytes(0), MIN_MEMORY_BYTES);
        assert_eq!(clamp_host_memory_bytes(16 << 30), 16 << 30);
        assert_eq!(clamp_host_memory_bytes(u64::MAX), MAX_MEMORY_BYTES);
    }

    #[test]
    fn user_namespace_follows_the_inode_then_the_uid_map() {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        const INIT_MAP: &str = "         0          0 4294967295\n";
        const ROOTLESS: &str =
            "         0       1000          1\n         1     100000      65536\n";
        for (inode, openvz, map, want) in [
            (Ok(INIT_USER_NS_INO), false, ROOTLESS, false),
            (Ok(4_026_532_900), false, INIT_MAP, true),
            // OpenVZ renumbers namespaces: only the map tells.
            (Ok(4_026_532_900), true, INIT_MAP, false),
            (Ok(4_026_532_900), true, ROOTLESS, true),
            // No namespace file (old kernel): the map again.
            (Err(NotFound), false, INIT_MAP, false),
            (Err(NotFound), false, ROOTLESS, true),
            (Err(NotFound), false, "", false),
            (Err(NotFound), false, "not a map", false),
            // Any other error never claims a user namespace.
            (Err(PermissionDenied), false, ROOTLESS, false),
        ] {
            let got = in_user_namespace(inode, openvz, || map.to_owned());
            assert_eq!(got, want, "{inode:?} openvz={openvz} {map:?}");
        }
    }

    /// The check upstream's e2e spec makes from outside the kubelet.
    #[cfg(target_os = "linux")]
    #[test]
    fn user_namespace_matches_this_process() {
        let link = std::fs::read_link("/proc/self/ns/user").expect("user namespace link");
        assert_eq!(
            running_in_user_namespace(),
            Some(link.to_str() != Some("user:[4026531837]"))
        );
    }

    #[test]
    fn parsers_and_sanitizer_handle_linux_and_darwin_outputs() {
        let meminfo = "MemTotal:       16384000 kB\nMemFree:         4000000 kB\n";
        assert_eq!(parse_proc_meminfo_bytes(meminfo), Some(16_384_000 * 1024));
        assert_eq!(
            parse_positive_u64(" 34359738368 \r\n"),
            Some(34_359_738_368)
        );
        assert_eq!(parse_positive_u64("0"), None);

        assert_eq!(
            format_darwin_os_image("macOS\n", "15.3\r\n"),
            Some("macOS 15.3".to_owned())
        );

        let dirty = format!("  Win\x00\x1b[31m{}\n", "a".repeat(200));
        let clean = sanitize_node_info_field(&dirty);
        assert_eq!(clean.len(), MAX_NODE_INFO_LEN);
        assert!(clean.bytes().all(|b| b > 0x1f && b != 0x7f));
    }
}
