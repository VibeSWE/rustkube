//! Opt-in, strictly read-only local-host visibility check for leftover K3s
//! `containerd-shim-runc-v2` processes and `/run/k3s` mount records.
//!
//! After K3s is stopped and disabled (unit inactive, `MainPID=0`, old
//! `kubepods` empty), childless `containerd-shim-runc-v2` processes can remain
//! in `/system.slice/k3s.service` (or `k3s-agent.service`) bound to
//! `/run/k3s/containerd/containerd.sock` in the `k8s.io` namespace, alongside
//! leftover `/run/k3s` `overlay` and `tmpfs` (e.g. sandbox `shm`) mount
//! records. Separate, unrelated `containerd.service` shims often run on the
//! same host and must not be flagged.
//!
//! **Guarantees and limits:**
//! - Strictly read-only: never spawns subprocesses, never sends signals, never
//!   modifies mounts, cgroups, or files, and only runs when `--check-local-host`
//!   is explicitly enabled.
//! - Zero host-data leakage: reports contain only safe aggregate counts and
//!   fixed status booleans — never PIDs, PPIDs, command lines, process names,
//!   cgroup paths, mount paths, container/pod IDs, IPs, or raw OS error text.
//! - No intrusive advice: never emits kill, unmount, reboot, or blanket cleanup
//!   commands or suggestions.
//! - Never claims fencing: `fencing_verified` is always `false`. Process and
//!   mount visibility cannot rule out hidden PIDs (`hidepid`), other PID or
//!   mount namespaces, transient processes, open file descriptors, or other
//!   nodes.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;

use serde_json::json;

use crate::uninstall::{OWNED_CGROUP_PREFIX, scan::unescape_octal};

use super::{Check, Status};

/// Stable preflight check identifier.
pub(super) const CHECK_ID: &str = "target.k3s_runtime";

const K3S_SHIM_BASENAME: &[u8] = b"containerd-shim-runc-v2";
const K3S_CONTAINERD_SOCK: &[u8] = b"/run/k3s/containerd/containerd.sock";
const K3S_NAMESPACE: &[u8] = b"k8s.io";
const K3S_SERVICE_CGROUPS: [&str; 2] = [
    "/system.slice/k3s.service",
    "/system.slice/k3s-agent.service",
];
const K3S_RUN_PREFIX: &str = "/run/k3s";

const MAX_PROC_FILE_BYTES: u64 = 1024 * 1024;
const MAX_MOUNTINFO_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(target_os = "linux")]
const LIVE_PROC_ROOT: &str = "/proc";
#[cfg(target_os = "linux")]
const LIVE_MOUNTINFO_PATH: &str = "/proc/self/mountinfo";

/// Aggregate, identifier-free visibility counts from one local-host scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Observation {
    proc_readable: bool,
    mountinfo_readable: bool,
    stale_k3s_shims: u64,
    k3s_shims_with_children: u64,
    k3s_shim_child_processes: u64,
    k3s_service_other_processes: u64,
    kubepods_processes: u64,
    k3s_overlay_mounts: u64,
    k3s_tmpfs_mounts: u64,
    k3s_other_mounts: u64,
    unreadable_processes: u64,
}

impl Observation {
    const fn k3s_mounts_total(self) -> u64 {
        self.k3s_overlay_mounts + self.k3s_tmpfs_mounts + self.k3s_other_mounts
    }

    const fn has_active_writer_evidence(self) -> bool {
        self.k3s_shims_with_children > 0
            || self.k3s_service_other_processes > 0
            || self.kubepods_processes > 0
    }

    const fn has_stale_leftovers(self) -> bool {
        self.stale_k3s_shims > 0 || self.k3s_mounts_total() > 0
    }

    const fn has_visibility_gap(self) -> bool {
        !self.proc_readable || !self.mountinfo_readable || self.unreadable_processes > 0
    }
}

/// Evaluates `target.k3s_runtime`. When `check_local_host` is `false`, performs
/// zero filesystem reads and returns [`Status::Unverified`].
pub(super) fn evaluate(check_local_host: bool) -> Check {
    if !check_local_host {
        return Check::unverified(
            CHECK_ID,
            "target",
            "local host K3s runtime and mount visibility check skipped (offline mode)",
            "run on the target node with --check-local-host to inspect local K3s shim processes \
             and /run/k3s mount records (read-only; visibility does not prove live writer fencing)",
            json!({
                "checked": false,
                "fencing_verified": false,
                "visibility_only": true,
            }),
        );
    }

    #[cfg(target_os = "linux")]
    {
        evaluate_from(
            Path::new(LIVE_PROC_ROOT),
            Path::new(LIVE_MOUNTINFO_PATH),
            Some(std::process::id()),
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        Check::unverified(
            CHECK_ID,
            "target",
            "local host K3s runtime and mount visibility check is only supported on Linux procfs; \
             fencing is not verified",
            "run this check on the Linux target host and verify live writer fencing independently",
            json!({
                "checked": true,
                "supported_platform": false,
                "fencing_verified": false,
                "visibility_only": true,
            }),
        )
    }
}

/// Scans a `proc`-shaped directory and `mountinfo` file (read-only) and
/// classifies the resulting aggregate counts into a [`Check`].
fn evaluate_from(proc_root: &Path, mountinfo_path: &Path, skip_pid: Option<u32>) -> Check {
    let obs = scan_host(proc_root, mountinfo_path, skip_pid);
    classify(obs)
}

fn scan_host(proc_root: &Path, mountinfo_path: &Path, skip_pid: Option<u32>) -> Observation {
    let mut obs = Observation::default();
    scan_proc(proc_root, skip_pid, &mut obs);
    if let Ok(bytes) = read_bounded(mountinfo_path, MAX_MOUNTINFO_BYTES) {
        obs.mountinfo_readable = true;
        let text = String::from_utf8_lossy(&bytes);
        scan_mountinfo(&text, &mut obs);
    }
    obs
}

struct ProcEntry {
    pid: u32,
    ppid: u32,
    in_k3s_service: bool,
    is_k3s_shim: bool,
}

fn scan_proc(proc_root: &Path, skip_pid: Option<u32>, obs: &mut Observation) {
    let Ok(rd) = std::fs::read_dir(proc_root) else {
        return;
    };
    obs.proc_readable = true;

    let mut entries = Vec::new();
    for item in rd {
        let Ok(dir_entry) = item else {
            obs.unreadable_processes += 1;
            continue;
        };
        let Some(pid) = dir_entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if skip_pid == Some(pid) {
            continue;
        }
        let pid_dir = dir_entry.path();
        if !pid_dir.is_dir() {
            continue;
        }
        if let Some(entry) = read_proc_entry(&pid_dir, pid, obs) {
            entries.push(entry);
        }
    }

    let mut children_by_ppid: BTreeMap<u32, u64> = BTreeMap::new();
    for entry in &entries {
        if entry.ppid != 0 {
            *children_by_ppid.entry(entry.ppid).or_insert(0) += 1;
        }
    }

    for entry in &entries {
        if entry.in_k3s_service && !entry.is_k3s_shim {
            obs.k3s_service_other_processes += 1;
            continue;
        }
        if entry.is_k3s_shim {
            let kids = children_by_ppid.get(&entry.pid).copied().unwrap_or(0);
            if kids > 0 {
                obs.k3s_shims_with_children += 1;
                obs.k3s_shim_child_processes += kids;
            } else {
                obs.stale_k3s_shims += 1;
            }
        }
    }
}

fn read_proc_entry(pid_dir: &Path, pid: u32, obs: &mut Observation) -> Option<ProcEntry> {
    let cgroup_bytes = read_proc_file(&pid_dir.join("cgroup"), obs)?;
    let cgroup_text = String::from_utf8_lossy(&cgroup_bytes);
    let cgroup_path = primary_cgroup_path(&cgroup_text);

    let in_k3s_service = cgroup_path.is_some_and(is_k3s_service_cgroup);
    let in_old_kubepods = cgroup_path.is_some_and(is_old_kubepods_cgroup);
    if in_old_kubepods {
        // Count immediately so an unreadable sibling file cannot hide an
        // observed kubepods process.
        obs.kubepods_processes += 1;
    }

    let status_bytes = read_proc_file(&pid_dir.join("status"), obs)?;
    let status_text = String::from_utf8_lossy(&status_bytes);
    let Some(ppid) = parse_ppid(&status_text) else {
        obs.unreadable_processes += 1;
        return None;
    };

    let cmdline_bytes = read_proc_file(&pid_dir.join("cmdline"), obs)?;
    let is_k3s_shim = is_k3s_shim_cmdline(&cmdline_bytes);

    Some(ProcEntry {
        pid,
        ppid,
        in_k3s_service,
        is_k3s_shim,
    })
}

fn read_proc_file(path: &Path, obs: &mut Observation) -> Option<Vec<u8>> {
    match read_bounded(path, MAX_PROC_FILE_BYTES) {
        Ok(bytes) => Some(bytes),
        Err(err) if is_gone(&err) => None,
        Err(_) => {
            obs.unreadable_processes += 1;
            None
        }
    }
}

fn read_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;
    Ok(buf)
}

fn is_gone(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(3)
}

fn primary_cgroup_path(text: &str) -> Option<&str> {
    if let Some(path) = text.lines().find_map(|line| line.strip_prefix("0::")) {
        return Some(path);
    }
    text.lines().find_map(|line| {
        let (_, rest) = line.split_once(':')?;
        let (controllers, path) = rest.split_once(':')?;
        (controllers == "name=systemd").then_some(path)
    })
}

fn is_k3s_service_cgroup(path: &str) -> bool {
    K3S_SERVICE_CGROUPS
        .iter()
        .any(|prefix| path_at_or_below(path, prefix))
}

fn is_old_kubepods_cgroup(path: &str) -> bool {
    let in_kubepods =
        path_at_or_below(path, "/kubepods") || path_at_or_below(path, "/kubepods.slice");
    in_kubepods
        && !path
            .split('/')
            .any(|segment| segment.starts_with(OWNED_CGROUP_PREFIX))
}

fn is_k3s_run_path(path: &str) -> bool {
    path_at_or_below(path, K3S_RUN_PREFIX)
}

fn path_at_or_below(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn parse_ppid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .and_then(|val| val.trim().parse::<u32>().ok())
}

fn is_k3s_shim_cmdline(raw: &[u8]) -> bool {
    let mut it = raw.split(|&b| b == 0);
    let Some(argv0) = it.next().filter(|arg| !arg.is_empty()) else {
        return false;
    };
    let basename = argv0.rsplit(|&b| b == b'/').next().unwrap_or(argv0);
    if basename != K3S_SHIM_BASENAME {
        return false;
    }

    let mut has_k3s_addr = false;
    let mut has_k8s_ns = false;
    while let Some(arg) = it.next() {
        if arg == b"--" {
            break;
        }
        if let Some(val) = flag_value(arg, &mut it, b"-address", b"--address") {
            has_k3s_addr = val == K3S_CONTAINERD_SOCK;
        } else if let Some(val) = flag_value(arg, &mut it, b"-namespace", b"--namespace") {
            has_k8s_ns = val == K3S_NAMESPACE;
        }
    }
    has_k3s_addr && has_k8s_ns
}

fn flag_value<'a>(
    arg: &'a [u8],
    rest: &mut impl Iterator<Item = &'a [u8]>,
    short: &[u8],
    long: &[u8],
) -> Option<&'a [u8]> {
    if arg == short || arg == long {
        rest.next()
    } else if let Some(val) = arg.strip_prefix(short).and_then(|s| s.strip_prefix(b"=")) {
        Some(val)
    } else {
        arg.strip_prefix(long).and_then(|s| s.strip_prefix(b"="))
    }
}

fn scan_mountinfo(text: &str, obs: &mut Observation) {
    for line in text.lines() {
        let mut fields = line.split(' ');
        let Some(raw_mount_point) = fields.nth(4) else {
            continue;
        };
        if fields.next().is_none() || !fields.any(|field| field == "-") {
            continue;
        }
        let Some(fs_type) = fields.next() else {
            continue;
        };
        let mount_point = unescape_octal(raw_mount_point);
        if !is_k3s_run_path(&mount_point) {
            continue;
        }
        match fs_type {
            "overlay" => obs.k3s_overlay_mounts += 1,
            "tmpfs" => obs.k3s_tmpfs_mounts += 1,
            _ => obs.k3s_other_mounts += 1,
        }
    }
}

fn classify(obs: Observation) -> Check {
    let mounts_total = obs.k3s_mounts_total();
    let details = json!({
        "checked": true,
        "supported_platform": true,
        "fencing_verified": false,
        "visibility_only": true,
        "proc_readable": obs.proc_readable,
        "mountinfo_readable": obs.mountinfo_readable,
        "stale_k3s_shims": obs.stale_k3s_shims,
        "k3s_shims_with_children": obs.k3s_shims_with_children,
        "k3s_shim_child_processes": obs.k3s_shim_child_processes,
        "k3s_service_other_processes": obs.k3s_service_other_processes,
        "kubepods_processes": obs.kubepods_processes,
        "k3s_overlay_mounts": obs.k3s_overlay_mounts,
        "k3s_tmpfs_mounts": obs.k3s_tmpfs_mounts,
        "k3s_other_mounts": obs.k3s_other_mounts,
        "k3s_mounts_total": mounts_total,
        "unreadable_processes": obs.unreadable_processes,
    });

    if obs.has_active_writer_evidence() {
        let gap_note = if obs.has_visibility_gap() {
            format!(
                "; visibility was also incomplete (proc_readable={}, mountinfo_readable={}, \
                 unreadable_processes={})",
                obs.proc_readable, obs.mountinfo_readable, obs.unreadable_processes
            )
        } else {
            String::new()
        };
        return Check::block(
            CHECK_ID,
            "target",
            format!(
                "observed evidence of active K3s runtime or workload processes \
                 (k3s_shims_with_children={}, k3s_shim_child_processes={}, \
                 k3s_service_other_processes={}, kubepods_processes={}; stale_k3s_shims={}, \
                 k3s_mounts_total={mounts_total}){gap_note}; process/mount visibility does not \
                 prove fencing",
                obs.k3s_shims_with_children,
                obs.k3s_shim_child_processes,
                obs.k3s_service_other_processes,
                obs.kubepods_processes,
                obs.stale_k3s_shims,
            ),
            "confirm K3s/k3s-agent and all old workload processes are stopped and drained before \
             cutover; do not proceed with volume handoff while active old writers may remain, and \
             verify live writer fencing independently across all nodes, namespaces, and open file \
             descriptors",
            details,
        );
    }

    if obs.has_visibility_gap() {
        return Check::unverified(
            CHECK_ID,
            "target",
            format!(
                "local host K3s runtime visibility was incomplete (proc_readable={}, \
                 mountinfo_readable={}, unreadable_processes={}; observed stale_k3s_shims={}, \
                 k3s_mounts_total={mounts_total}); cannot confirm shims are childless or that no \
                 active old workload processes are hidden; visibility does not prove fencing",
                obs.proc_readable,
                obs.mountinfo_readable,
                obs.unreadable_processes,
                obs.stale_k3s_shims,
            ),
            "re-run with read access to local procfs process entries and mountinfo to complete \
             visibility inspection, and verify live writer fencing independently across all \
             nodes, namespaces, hidden processes, and open file descriptors",
            details,
        );
    }

    if obs.has_stale_leftovers() {
        return Check::new(
            Status::Warn,
            CHECK_ID,
            "target",
            format!(
                "observed stale K3s leftover visibility records with no observed active child or \
                 kubepods workload processes (stale_k3s_shims={}, k3s_mounts_total={mounts_total}: \
                 overlay={}, tmpfs={}, other={}); visibility does not prove fencing",
                obs.stale_k3s_shims,
                obs.k3s_overlay_mounts,
                obs.k3s_tmpfs_mounts,
                obs.k3s_other_mounts,
            ),
            "treat childless K3s shims and /run/k3s mount records as distinct from active writers \
             and unrelated containerd.service workloads; verify live writer fencing independently \
             across all nodes, namespaces, hidden processes, and open file descriptors before \
             volume handoff",
            details,
        );
    }

    Check::new(
        Status::Pass,
        CHECK_ID,
        "target",
        "no K3s runtime processes, childless K3s shims, or /run/k3s mount records observed on \
         this host (visibility-only; does not prove live writer fencing)",
        "",
        details,
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    struct Fixture {
        root: PathBuf,
        proc_root: PathBuf,
        mountinfo: PathBuf,
    }

    impl Fixture {
        fn new(label: &str) -> Self {
            let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let root =
                std::env::temp_dir().join(format!("rk-k3s-rt-{label}-{}-{n}", std::process::id()));
            let proc_root = root.join("proc");
            let mountinfo = root.join("mountinfo");
            fs::create_dir_all(&proc_root).unwrap();
            fs::write(&mountinfo, "").unwrap();
            Self {
                root,
                proc_root,
                mountinfo,
            }
        }

        fn add_proc(&self, pid: u32, ppid: u32, name: &str, cgroup: &str, cmdline: &[&str]) {
            let dir = self.proc_root.join(pid.to_string());
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
            fs::write(
                dir.join("status"),
                format!("Name:\t{name}\nState:\tS (sleeping)\nPid:\t{pid}\nPPid:\t{ppid}\n"),
            )
            .unwrap();
            let mut raw = Vec::new();
            for arg in cmdline {
                raw.extend_from_slice(arg.as_bytes());
                raw.push(0);
            }
            fs::write(dir.join("cmdline"), raw).unwrap();
        }

        fn set_mountinfo(&self, content: &str) {
            fs::write(&self.mountinfo, content).unwrap();
        }

        fn run(&self) -> Check {
            evaluate_from(&self.proc_root, &self.mountinfo, None)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.root));
        }
    }

    fn mount_line(target: &str, fs_type: &str, extra: &str) -> String {
        format!("100 1 0:50 / {target} rw,relatime shared:1 - {fs_type} {fs_type} {extra}\n")
    }

    fn assert_no_intrusive_advice(check: &Check) {
        for text in [&check.message, &check.remediation] {
            let lower = text.to_ascii_lowercase();
            for forbidden in [
                "kill",
                "pkill",
                "umount",
                "unmount",
                "reboot",
                "rm -",
                "cleanup",
                "clean up",
                "systemctl",
                "is fenced",
                "fencing is verified",
            ] {
                assert!(
                    !lower.contains(forbidden),
                    "forbidden phrase `{forbidden}` found in `{text}`"
                );
            }
        }
        assert_eq!(check.details["fencing_verified"], false);
        assert_eq!(check.details["visibility_only"], true);
    }

    #[test]
    fn offline_mode_skips_without_claiming_fencing() {
        let check = evaluate(false);
        assert_eq!(check.id, CHECK_ID);
        assert_eq!(check.status, Status::Unverified);
        assert_eq!(check.details["checked"], false);
        assert_no_intrusive_advice(&check);
    }

    #[test]
    fn clean_host_ignores_unrelated_containerd_rustkube_and_similar_prefixes() {
        let fx = Fixture::new("clean");
        fx.add_proc(1, 0, "systemd", "/init.scope", &["/sbin/init"]);
        // Kernel thread (empty cmdline).
        fx.add_proc(2, 0, "kthreadd", "/", &[]);
        // Unrelated containerd.service shims (both moby and k8s.io namespaces on its own socket) with live children.
        fx.add_proc(
            100,
            1,
            "containerd-shim",
            "/system.slice/containerd.service",
            &[
                "/usr/bin/containerd-shim-runc-v2",
                "-namespace",
                "moby",
                "-id",
                "docker-ctr-1",
                "-address",
                "/run/containerd/containerd.sock",
            ],
        );
        fx.add_proc(
            101,
            100,
            "nginx",
            "/system.slice/docker-1.scope",
            &["nginx"],
        );
        fx.add_proc(
            110,
            1,
            "containerd-shim",
            "/system.slice/containerd.service",
            &[
                "/usr/bin/containerd-shim-runc-v2",
                "--namespace=k8s.io",
                "--address=/run/containerd/containerd.sock",
            ],
        );
        fx.add_proc(111, 110, "app", "/default/app", &["app"]);
        // RustKube's own managed pods (both default root and under kubepods.slice).
        fx.add_proc(
            200,
            1,
            "rk-app",
            "/rustkube/rk-managed-abc/pod",
            &["/bin/rk-app"],
        );
        fx.add_proc(
            201,
            1,
            "rk-app2",
            "/kubepods.slice/rk-managed-def/pod",
            &["/bin/rk-app2"],
        );
        // Similar-prefix decoy cgroups, binaries, sockets, namespaces, and mount points.
        fx.add_proc(
            300,
            1,
            "decoy",
            "/system.slice/k3s.service-backup",
            &["/bin/decoy"],
        );
        fx.add_proc(
            301,
            1,
            "decoy2",
            "/kubepods-custom/pod1",
            &[
                "/usr/bin/containerd-shim-runc-v2-custom",
                "-namespace",
                "k8s.io",
                "-address",
                "/run/k3s/containerd/containerd.sock",
            ],
        );
        fx.add_proc(
            302,
            1,
            "decoy3",
            "/init.scope",
            &[
                "/usr/bin/containerd-shim-runc-v2",
                "-namespace",
                "k8s.io-extra",
                "-address",
                "/run/k3s/containerd/containerd.sock",
            ],
        );
        fx.add_proc(
            303,
            1,
            "decoy4",
            "/init.scope",
            &[
                "/usr/bin/containerd-shim-runc-v2",
                "-namespace",
                "k8s.io",
                "-address",
                "/run/k3s/containerd/containerd.sock.bak",
            ],
        );

        let mut mi = String::new();
        mi.push_str(&mount_line(
            "/run/containerd/io.containerd.runtime.v2.task/moby/abc/rootfs",
            "overlay",
            "rw",
        ));
        mi.push_str(&mount_line("/run/k3s-backup/rootfs", "overlay", "rw"));
        mi.push_str(&mount_line("/run/k3s2/shm", "tmpfs", "rw"));
        fx.set_mountinfo(&mi);

        let check = fx.run();
        assert_eq!(check.status, Status::Pass, "{:?}", check);
        assert_eq!(check.details["stale_k3s_shims"], 0);
        assert_eq!(check.details["k3s_mounts_total"], 0);
        assert_eq!(check.details["unreadable_processes"], 0);
        assert!(check.message.contains("does not prove live writer fencing"));
        assert_no_intrusive_advice(&check);
    }

    #[test]
    fn stale_childless_k3s_shims_and_mounts_warn_without_blocking() {
        let fx = Fixture::new("stale");
        fx.add_proc(1, 0, "systemd", "/init.scope", &["/sbin/init"]);
        // Childless K3s shims in both k3s.service and k3s-agent.service with both flag syntaxes.
        fx.add_proc(
            400,
            1,
            "containerd-shim",
            "/system.slice/k3s.service",
            &[
                "/var/lib/rancher/k3s/data/deadbeef/bin/containerd-shim-runc-v2",
                "-namespace",
                "k8s.io",
                "-id",
                "aaaa1111",
                "-address",
                "/run/k3s/containerd/containerd.sock",
            ],
        );
        fx.add_proc(
            401,
            1,
            "containerd-shim",
            "/system.slice/k3s-agent.service",
            &[
                "containerd-shim-runc-v2",
                "--namespace=k8s.io",
                "--address=/run/k3s/containerd/containerd.sock",
            ],
        );
        // Unrelated containerd.service shim with child must not be counted.
        fx.add_proc(
            500,
            1,
            "containerd-shim",
            "/system.slice/containerd.service",
            &[
                "/usr/bin/containerd-shim-runc-v2",
                "-namespace",
                "k8s.io",
                "-address",
                "/run/containerd/containerd.sock",
            ],
        );
        fx.add_proc(501, 500, "worker", "/system.slice/docker-2.scope", &["w"]);

        let mut mi = String::new();
        mi.push_str(&mount_line(
            "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/aaaa/rootfs",
            "overlay",
            "lowerdir=/a,upperdir=/b",
        ));
        mi.push_str(&mount_line(
            "/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/bbbb/shm",
            "tmpfs",
            "rw,nosuid",
        ));
        mi.push_str(&mount_line(
            "/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/c\\040d/shm",
            "tmpfs",
            "rw",
        ));
        mi.push_str(&mount_line("/run/k3s/netns/ns1", "nsfs", "rw"));
        mi.push_str(&mount_line("/run/containerd/other", "overlay", "rw"));
        fx.set_mountinfo(&mi);

        let c1 = fx.run();
        let c2 = fx.run();
        assert_eq!(c1, c2, "output must be deterministic");
        assert_eq!(c1.status, Status::Warn, "{:?}", c1);
        assert_eq!(c1.details["stale_k3s_shims"], 2);
        assert_eq!(c1.details["k3s_shims_with_children"], 0);
        assert_eq!(c1.details["k3s_service_other_processes"], 0);
        assert_eq!(c1.details["kubepods_processes"], 0);
        assert_eq!(c1.details["k3s_overlay_mounts"], 1);
        assert_eq!(c1.details["k3s_tmpfs_mounts"], 2);
        assert_eq!(c1.details["k3s_other_mounts"], 1);
        assert_eq!(c1.details["k3s_mounts_total"], 4);
        assert_no_intrusive_advice(&c1);
    }

    #[test]
    fn active_shim_children_and_k3s_daemons_and_kubepods_block() {
        // 1. Shim with child in kubepods.slice.
        let fx = Fixture::new("shim-child");
        fx.add_proc(
            600,
            1,
            "containerd-shim",
            "/system.slice/k3s.service",
            &[
                "containerd-shim-runc-v2",
                "-namespace",
                "k8s.io",
                "-address",
                "/run/k3s/containerd/containerd.sock",
            ],
        );
        fx.add_proc(
            601,
            600,
            "postgres",
            "/kubepods.slice/kubepods-burstable.slice/pod123/ctr456",
            &["postgres"],
        );
        let c = fx.run();
        assert_eq!(c.status, Status::Block);
        assert_eq!(c.details["k3s_shims_with_children"], 1);
        assert_eq!(c.details["k3s_shim_child_processes"], 1);
        assert_eq!(c.details["kubepods_processes"], 1);
        assert_eq!(c.details["stale_k3s_shims"], 0);
        assert_no_intrusive_advice(&c);

        // 2. Non-shim k3s daemon still in k3s.service.
        let fx2 = Fixture::new("k3s-daemon");
        fx2.add_proc(
            700,
            1,
            "k3s-server",
            "/system.slice/k3s.service",
            &["k3s", "server"],
        );
        let c2 = fx2.run();
        assert_eq!(c2.status, Status::Block);
        assert_eq!(c2.details["k3s_service_other_processes"], 1);
        assert_no_intrusive_advice(&c2);

        // 3. Shim in k3s.service with unexpected namespace fails closed (blocker).
        let fx3 = Fixture::new("shim-other-ns");
        fx3.add_proc(
            701,
            1,
            "containerd-shim",
            "/system.slice/k3s.service",
            &[
                "containerd-shim-runc-v2",
                "-namespace",
                "custom",
                "-address",
                "/run/k3s/containerd/containerd.sock",
            ],
        );
        let c3 = fx3.run();
        assert_eq!(c3.status, Status::Block);
        assert_eq!(c3.details["k3s_service_other_processes"], 1);
        assert_no_intrusive_advice(&c3);

        // 4. Orphaned process in /kubepods (cgroupfs layout).
        let fx4 = Fixture::new("kubepods-orphan");
        fx4.add_proc(
            702,
            1,
            "redis",
            "/kubepods/besteffort/pod999",
            &["redis-server"],
        );
        let c4 = fx4.run();
        assert_eq!(c4.status, Status::Block);
        assert_eq!(c4.details["kubepods_processes"], 1);
        assert_no_intrusive_advice(&c4);
    }

    #[test]
    fn visibility_gaps_report_unverified_unless_blocker_is_already_observed() {
        let fx = Fixture::new("missing-mountinfo");
        fx.add_proc(
            800,
            1,
            "containerd-shim",
            "/system.slice/k3s.service",
            &[
                "containerd-shim-runc-v2",
                "-namespace",
                "k8s.io",
                "-address",
                "/run/k3s/containerd/containerd.sock",
            ],
        );
        fs::remove_file(&fx.mountinfo).unwrap();
        let c = fx.run();
        assert_eq!(c.status, Status::Unverified);
        assert_eq!(c.details["proc_readable"], true);
        assert_eq!(c.details["mountinfo_readable"], false);
        assert_eq!(c.details["stale_k3s_shims"], 1);
        assert_no_intrusive_advice(&c);

        // Missing proc_root directory.
        let missing_proc = fx.root.join("no-such-proc");
        let c2 = evaluate_from(&missing_proc, &fx.mountinfo, None);
        assert_eq!(c2.status, Status::Unverified);
        assert_eq!(c2.details["proc_readable"], false);
        assert_no_intrusive_advice(&c2);

        // Malformed status (missing PPid) increments unreadable_processes.
        let fx3 = Fixture::new("bad-status");
        fx3.add_proc(
            801,
            1,
            "containerd-shim",
            "/system.slice/k3s.service",
            &[
                "containerd-shim-runc-v2",
                "-namespace",
                "k8s.io",
                "-address",
                "/run/k3s/containerd/containerd.sock",
            ],
        );
        let dir = fx3.proc_root.join("802");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup"), "0::/\n").unwrap();
        fs::write(dir.join("status"), "Name:\todd\n").unwrap();
        fs::write(dir.join("cmdline"), b"odd\0").unwrap();
        let c3 = fx3.run();
        assert_eq!(c3.status, Status::Unverified);
        assert_eq!(c3.details["unreadable_processes"], 1);
        assert_eq!(c3.details["stale_k3s_shims"], 1);
        assert_no_intrusive_advice(&c3);

        // Blocker still wins when visibility is incomplete.
        fx3.add_proc(803, 1, "k3s-server", "/system.slice/k3s.service", &["k3s"]);
        let c4 = fx3.run();
        assert_eq!(c4.status, Status::Block);
        assert_eq!(c4.details["k3s_service_other_processes"], 1);
        assert_eq!(c4.details["unreadable_processes"], 1);
        assert_no_intrusive_advice(&c4);
    }

    #[test]
    fn report_never_leaks_pids_cmdlines_names_paths_or_ips() {
        let fx = Fixture::new("canary");
        fx.add_proc(
            987_654,
            1,
            "SECRET_PROC_NAME_1",
            "/system.slice/k3s.service/SECRET_CGROUP_1",
            &[
                "/var/lib/rancher/k3s/data/SECRET_HASH_1/bin/containerd-shim-runc-v2",
                "-namespace",
                "k8s.io",
                "-id",
                "SECRET_CONTAINER_ID_1",
                "-address",
                "/run/k3s/containerd/containerd.sock",
            ],
        );
        fx.set_mountinfo(&mount_line(
            "/run/k3s/containerd/SECRET_MOUNT_PATH_1/10.99.88.77/rootfs",
            "overlay",
            "upperdir=/SECRET_UPPER_1",
        ));

        let warn_check = fx.run();
        assert_eq!(warn_check.status, Status::Warn);

        // Add a blocker process with its own canaries and a malformed entry.
        fx.add_proc(
            987_655,
            987_654,
            "SECRET_CHILD_NAME",
            "/kubepods.slice/pod-SECRET_POD_UID_2",
            &["/bin/app", "--token=SECRET_TOKEN_2", "192.0.2.42"],
        );
        let bad = fx.proc_root.join("987656");
        fs::create_dir_all(&bad).unwrap();
        fs::write(bad.join("cgroup"), "0::/\n").unwrap();
        fs::write(bad.join("status"), "Name:\tSECRET_BAD\n").unwrap();
        fs::write(bad.join("cmdline"), b"SECRET_BAD_CMD\0").unwrap();
        let block_check = fx.run();
        assert_eq!(block_check.status, Status::Block);

        let canaries = [
            "987654",
            "987655",
            "987656",
            "SECRET_PROC_NAME_1",
            "SECRET_CGROUP_1",
            "SECRET_HASH_1",
            "SECRET_CONTAINER_ID_1",
            "SECRET_MOUNT_PATH_1",
            "10.99.88.77",
            "SECRET_UPPER_1",
            "SECRET_CHILD_NAME",
            "SECRET_POD_UID_2",
            "SECRET_TOKEN_2",
            "192.0.2.42",
            "SECRET_BAD",
            "SECRET_BAD_CMD",
        ];
        for check in [&warn_check, &block_check] {
            let serialized = format!(
                "{}\n{}\n{}",
                check.message, check.remediation, check.details
            );
            for canary in canaries {
                assert!(
                    !serialized.contains(canary),
                    "canary `{canary}` leaked into check output: {serialized}"
                );
            }
            assert_no_intrusive_advice(check);
        }
    }
}
