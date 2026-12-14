//! Executes an uninstall plan, best effort: every step runs (a failure is
//! recorded and the next step still runs), and the caller rescans after.

use std::io::Write;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{Pid, Signal};

use rk_cni::overlay::RuleOp;
use rustkube_server_single::pod_overlay::{REPLY_TABLE, is_owned_device};

use super::{CNI_NETWORK, CniAttachment, HostportRules, Layout, OWNED_ROUTE_PROTOCOL, Step, scan};

/// `SIGTERM` → `SIGKILL` grace for stray `rustkube` processes (a server
/// drains its pods first).
const PROCESS_GRACE: Duration = Duration::from_secs(90);
/// How long a killed cgroup may take to become empty.
const CGROUP_DRAIN: Duration = Duration::from_secs(15);

/// Runs `steps` in order; one result per step. Progress goes to `err`
/// unless `quiet`.
///
/// Once a CNI `DEL` failed (F-322 R3-1), what a later `rustkube uninstall`
/// needs to retry it is kept (each such step fails, saying why):
///
/// * a tree holding that attachment's journal: the only record the `DEL`
///   can be replayed from (the IPAM lease, hostport rules and veth it
///   frees), next to the node's persisted CNI settings;
/// * every discovery input ([`is_discovery_input`]): the unit files (they
///   name the data root and the configured plugin dirs), `/etc/rustkube`
///   (their env files, the server's config) and the binary with its
///   aliases (the rerun runs it).
pub fn execute(
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
) -> Vec<Result<(), String>> {
    execute_with(layout, steps, err, quiet, &run_step)
}

/// [`execute`], each step run by `run` (tests stand in for the systemd
/// and process steps).
pub fn execute_with(
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
    run: &dyn Fn(&Layout, &Step) -> Result<(), String>,
) -> Vec<Result<(), String>> {
    let mut failed_journals: Vec<PathBuf> = Vec::new();
    steps
        .iter()
        .map(|st| {
            if !quiet {
                drop(writeln!(err, "{} {}", st.action(), st.target()));
            }
            if let Step::RemoveTree(t) = st {
                let held = failed_journals.iter().filter(|j| j.starts_with(t)).count();
                if held > 0 {
                    return Err(format!(
                        "kept: holds the CNI journal of {held} attachment(s) whose DEL failed \
                         (a later `rustkube uninstall` retries it)"
                    ));
                }
            }
            if !failed_journals.is_empty() && is_discovery_input(layout, st) {
                return Err(format!(
                    "kept: a CNI DEL failed, and a later `rustkube uninstall` needs this to \
                     retry it ({} attachment(s))",
                    failed_journals.len()
                ));
            }
            let res = run(layout, st);
            if let (Step::CniDel(a), Err(_)) = (st, &res) {
                failed_journals.push(a.state_dir.clone());
            }
            res
        })
        .collect()
}

/// `true` for a step that removes what a later `rustkube uninstall` reads
/// to find a node's data root and plugin dirs, or runs: a unit file, the
/// binary or an alias (every [`Step::RemoveFile`]), or `/etc/rustkube`
/// (or an entry of it: the env files, the server's config).
#[must_use]
pub fn is_discovery_input(layout: &Layout, st: &Step) -> bool {
    // NEGATIVE CONTROL M1: nothing held.
    if !layout.bin.as_os_str().is_empty() || layout.bin.as_os_str().is_empty() {
        return false;
    }
    match st {
        Step::RemoveFile(_) => true,
        Step::RemoveTree(t) => {
            let etc = &layout.etc_dir;
            !etc.as_os_str().is_empty() && (t.starts_with(etc) || etc.starts_with(t))
        }
        _ => false,
    }
}

/// Runs one step on this host.
///
/// # Errors
/// What the step could not do.
pub fn run_step(layout: &Layout, st: &Step) -> Result<(), String> {
    match st {
        Step::StopUnit(u) => systemctl(&["stop", u]),
        Step::DisableUnit(u) => systemctl(&["disable", "--quiet", u]),
        Step::DaemonReload => systemctl(&["daemon-reload"]),
        Step::StopProcesses { exe, .. } => stop_processes(exe, &layout.spared_cgroups()),
        Step::KillCgroup(cg) => kill_cgroup(cg),
        Step::CniDel(a) => cni_del(a, &layout.cni_search_path(&a.state_dir)),
        Step::DeleteHostportRules(h) => delete_hostport(h),
        Step::DeleteForwardAccept(tool) => {
            rustkube_server_single::forward_accept::remove(tool).map(|_| ())
        }
        Step::Unmount(m) => unmount(m),
        Step::RemoveCgroup(c) => remove_cgroup(c),
        Step::DeleteLink(l) => delete_link(l),
        Step::DeleteRoute { dst, prefix } => {
            rk_cni::host_routes::delete_ipv4_owned_route(*dst, *prefix, OWNED_ROUTE_PROTOCOL)
                .map_err(|e| format!("delete route {dst}/{prefix}: {e}"))
        }
        Step::DeleteOverlayRule(r) => {
            rk_cni::overlay::apply_src_rule(RuleOp::Delete, r, OWNED_ROUTE_PROTOCOL)
                .map_err(|e| format!("delete rule from {}/{}: {e}", r.src, r.src_len))
        }
        Step::DeleteReplyRoute { dst, prefix } => {
            rk_cni::overlay::delete_ipv4_route(REPLY_TABLE, *dst, *prefix, OWNED_ROUTE_PROTOCOL)
                .map_err(|e| format!("delete table {REPLY_TABLE} route {dst}/{prefix}: {e}"))
        }
        Step::DeleteOverlayDevice { name, .. } => delete_overlay_device(name),
        Step::DeleteNftTable { family, name } => delete_nft_table(family, name),
        Step::RemoveTree(t) => remove_tree(t),
        Step::RemoveFile(f) => remove_file(f),
        Step::RemoveLogindDropin(f) => remove_logind_dropin(f, &rk_kubelet::logind::system_bus()),
    }
}

/// F-342: removes `f` only while it is still exactly RustKube's drop-in
/// (a file replaced since the scan is left alone), then makes logind
/// reload its configuration over the system bus `bus`, as the kubelet does
/// after writing it. Already gone is success; no bus means no logind to
/// reload.
///
/// # Errors
/// The file is not RustKube's any more, cannot be removed, or logind
/// cannot be told to reload (the old `InhibitDelayMaxSec` then stays in
/// force until logind restarts).
pub fn remove_logind_dropin(f: &Path, bus: &Path) -> Result<(), String> {
    match std::fs::read_to_string(f) {
        Ok(c) if rk_kubelet::logind::is_own_dropin(&c) => {}
        Ok(_) => {
            return Err(format!(
                "{} is no longer RustKube's logind drop-in: left alone",
                f.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read {}: {e}: left alone", f.display())),
    }
    remove_file(f)?;
    if !bus.exists() {
        return Ok(());
    }
    rk_kubelet::logind::reload_logind_conf(bus).map_err(|e| {
        format!(
            "removed {} but logind did not reload ({e}): its InhibitDelayMaxSec stays until \
             logind restarts (`systemctl restart systemd-logind`)",
            f.display()
        )
    })
}

/// Deletes `name` only while it still passes [`is_owned_device`] (a device
/// swapped in since the scan is refused); already gone is success.
fn delete_overlay_device(name: &str) -> Result<(), String> {
    let links = rk_cni::overlay::list_links().map_err(|e| format!("list links: {e}"))?;
    let Some(link) = links.iter().find(|l| l.name == name) else {
        return Ok(());
    };
    if !is_owned_device(link, name) {
        return Err(format!(
            "{name} is no longer RustKube's vxlan device: left alone"
        ));
    }
    rk_cni::overlay::delete_link(link.index).map_err(|e| format!("delete {name}: {e}"))
}

fn run_tool(prog: &str, args: &[&str]) -> Result<(), String> {
    let o = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    if o.status.success() {
        return Ok(());
    }
    let msg = String::from_utf8_lossy(&o.stderr);
    Err(format!("{prog} {}: {}", args.join(" "), msg.trim()))
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    if !scan::systemd_booted() {
        return Err("systemd is not running".to_owned());
    }
    run_tool("systemctl", args)
}

fn alive(pid: u32) -> bool {
    let Some(p) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
        return false;
    };
    // A zombie still "exists"; it is gone for our purposes once /proc says so.
    rustix::process::test_kill_process(p).is_ok()
        && std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
            !s.rsplit(')')
                .next()
                .is_some_and(|r| r.trim_start().starts_with('Z'))
        })
}

fn signal_all(pids: &[u32], sig: Signal) {
    for &pid in pids {
        if let Some(p) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
            // Best effort: the process may already be gone.
            let _gone = rustix::process::kill_process(p, sig);
        }
    }
}

fn wait_gone(pids: &[u32], within: Duration) -> Vec<u32> {
    let deadline = Instant::now() + within;
    loop {
        let left: Vec<u32> = pids.iter().copied().filter(|&p| alive(p)).collect();
        if left.is_empty() || Instant::now() >= deadline {
            return left;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn stop_processes(exe: &Path, runtime_cgroups: &[PathBuf]) -> Result<(), String> {
    let pids = scan::stray_pids(exe, runtime_cgroups);
    signal_all(&pids, Signal::TERM);
    let left = wait_gone(&pids, PROCESS_GRACE);
    signal_all(&left, Signal::KILL);
    let left = wait_gone(&left, Duration::from_secs(5));
    if left.is_empty() {
        Ok(())
    } else {
        Err(format!("still running after SIGKILL: {left:?}"))
    }
}

fn populated(cg: &Path) -> Option<bool> {
    let ev = std::fs::read_to_string(cg.join("cgroup.events")).ok()?;
    ev.lines()
        .find_map(|l| l.strip_prefix("populated "))
        .map(|v| v.trim() == "1")
}

/// Every PID in `cg`'s subtree (fallback without `cgroup.kill`).
fn subtree_pids(cg: &Path, out: &mut Vec<u32>) {
    if let Ok(procs) = std::fs::read_to_string(cg.join("cgroup.procs")) {
        out.extend(procs.lines().filter_map(|l| l.trim().parse::<u32>().ok()));
    }
    if let Ok(rd) = std::fs::read_dir(cg) {
        for e in rd.filter_map(Result::ok) {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                subtree_pids(&e.path(), out);
            }
        }
    }
}

fn kill_cgroup(cg: &Path) -> Result<(), String> {
    if !cg.is_dir() {
        return Ok(());
    }
    let kill_file = cg.join("cgroup.kill");
    let deadline = Instant::now() + CGROUP_DRAIN;
    loop {
        if populated(cg) == Some(false) {
            return Ok(());
        }
        if kill_file.exists() {
            std::fs::write(&kill_file, b"1")
                .map_err(|e| format!("write {}: {e}", kill_file.display()))?;
        } else {
            // Kernels before 5.14: SIGKILL every member, repeatedly (forks).
            let mut pids = Vec::new();
            subtree_pids(cg, &mut pids);
            signal_all(&pids, Signal::KILL);
        }
        if Instant::now() >= deadline {
            return Err(format!("{} still has processes", cg.display()));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// CNI `DEL` of `a` from its journal record (the exact config list,
/// `prevResult`, netns, `CNI_ARGS` and runtime config of the `ADD`), with
/// the plugins found in `bin_dirs`, the node's own search path.
pub fn cni_del(a: &CniAttachment, bin_dirs: &[PathBuf]) -> Result<(), String> {
    let journal = rk_cni::ResultJournal::new(&a.state_dir);
    let key = (
        a.network.as_str(),
        a.container_id.as_str(),
        a.ifname.as_str(),
    );
    // Absent only when every record is confirmed absent; a record that
    // cannot be read fails the step, so its root is kept (R3-5).
    let mut entry = None;
    for r in [
        journal.load_deleting(key.0, key.1, key.2),
        journal.load_committed(key.0, key.1, key.2),
        journal.load_pending(key.0, key.1, key.2),
    ] {
        match r {
            Ok(Some(e)) => {
                entry.get_or_insert(e);
            }
            Ok(None) => {}
            // NEGATIVE CONTROL M2: a read error is "absent".
            Err(_e) => {}
        }
    }
    let Some(entry) = entry else {
        // Already torn down (e.g. by the server's own shutdown).
        return Ok(());
    };
    // `<data>/cni` (server / agent journals) or `<data>/cni/results`.
    let cni_dir = super::cni_data_dir(&a.state_dir).join("cni");
    let rt = rk_cni::CniRuntime::new(rk_cni::CniRuntimeConfig {
        conf_dir: cni_dir.join("net.d"),
        bin_dirs: bin_dirs.to_vec(),
        state_dir: a.state_dir.clone(),
        netns_dir: cni_dir.join("netns"),
        ..rk_cni::CniRuntimeConfig::default()
    });
    let att = rk_cni::Attachment {
        container_id: entry.container_id.clone(),
        netns: entry.netns.clone(),
        ifname: entry.ifname.clone(),
        pod_args: entry.pod_args.clone(),
        runtime_config: entry.runtime_config.clone(),
    };
    rt.del(&entry.config_list, &att)
        .map_err(|e| format!("CNI DEL: {e}"))
}

fn unmount(m: &Path) -> Result<(), String> {
    use rustix::mount::{UnmountFlags, unmount as umount2};
    match umount2(m, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW) {
        // EINVAL: no longer a mount point; ENOENT: gone with its parent.
        Ok(()) | Err(Errno::INVAL | Errno::NOENT) => Ok(()),
        Err(e) => Err(format!("umount {}: {e}", m.display())),
    }
}

fn remove_cgroup(c: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match std::fs::remove_dir(c) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if Instant::now() >= deadline => {
                return Err(format!("rmdir {}: {e}", c.display()));
            }
            // EBUSY while the last members are exiting.
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

fn delete_link(l: &str) -> Result<(), String> {
    if !Path::new("/sys/class/net").join(l).exists() {
        return Ok(());
    }
    run_tool("ip", &["link", "delete", "dev", l])
}

/// Deletes the hostport rules of [`CNI_NETWORK`] still present in `h`'s
/// backend: re-read first (a CNI `DEL` may already have removed them), in
/// one `<tool>-restore --noflush` transaction (rules, then chains).
fn delete_hostport(h: &HostportRules) -> Result<(), String> {
    let Some(dump) = scan::iptables_save(&h.tool) else {
        return Err(format!("{}-save failed", h.tool));
    };
    let fresh = super::parse_hostport(&h.tool, &dump, CNI_NETWORK);
    if fresh.is_empty() {
        return Ok(());
    }
    let prog = format!("{}-restore", h.tool);
    let mut child = Command::new(&prog)
        .args(["--noflush", "-w"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(fresh.restore_script().as_bytes())
            .map_err(|e| format!("{prog} stdin: {e}"))?;
    }
    let o = child
        .wait_with_output()
        .map_err(|e| format!("{prog}: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{prog} --noflush: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ))
    }
}

fn delete_nft_table(family: &str, name: &str) -> Result<(), String> {
    use rk_proxy::rk_proxy_nft::{
        NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NetlinkNftBackend, NftBackend as _, NftOp,
        NftTransaction,
    };
    let cli = run_tool("nft", &["delete", "table", family, name]);
    let nfproto = match family {
        "inet" => NFPROTO_INET,
        "ip" => NFPROTO_IPV4,
        "ip6" => NFPROTO_IPV6,
        _ => return cli,
    };
    if cli.is_ok() {
        return cli;
    }
    // No (working) `nft` CLI: RustKube's own netlink client. Add + delete
    // in one batch, so an absent table is not an error (idempotent).
    let backend = NetlinkNftBackend::open().map_err(|e| format!("nf_tables netlink: {e}"))?;
    let txn = NftTransaction {
        ops: vec![
            NftOp::AddTable {
                family: nfproto,
                name: name.to_owned(),
            },
            NftOp::DeleteTable {
                family: nfproto,
                name: name.to_owned(),
            },
        ],
    };
    backend
        .apply_transaction(&txn)
        .map(|_stats| ())
        .map_err(|e| format!("delete table {family} {name}: {e}"))
}

/// Removes `root`'s tree without crossing into another filesystem and
/// only when nothing is mounted strictly below it; a mount point `root`
/// itself (a user's filesystem) is emptied, not removed.
fn remove_tree(root: &Path) -> Result<(), String> {
    let Ok(meta) = root.symlink_metadata() else {
        return Ok(());
    };
    if !meta.is_dir() {
        return std::fs::remove_file(root).map_err(|e| format!("rm {}: {e}", root.display()));
    }
    let mounts = std::fs::read_to_string("/proc/self/mountinfo")
        .map(|t| scan::parse_mountinfo(&t))
        .map_err(|e| format!("read mountinfo: {e}"))?;
    if let Some(m) = mounts
        .iter()
        .find(|m| m.starts_with(root) && m.as_path() != root)
    {
        return Err(format!(
            "refusing to remove {}: {} is still mounted",
            root.display(),
            m.display()
        ));
    }
    let mut skipped = Vec::new();
    remove_contents(root, meta.dev(), &mut skipped)?;
    if !skipped.is_empty() {
        let names: Vec<String> = skipped.iter().map(|p| p.display().to_string()).collect();
        return Err(format!("kept (other filesystem): {}", names.join(", ")));
    }
    if mounts.iter().any(|m| m.as_path() == root) {
        return Ok(());
    }
    std::fs::remove_dir(root).map_err(|e| format!("rmdir {}: {e}", root.display()))
}

fn remove_contents(dir: &Path, dev: u64, skipped: &mut Vec<PathBuf>) -> Result<(), String> {
    let rd = std::fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for e in rd {
        let e = e.map_err(|e| format!("read {}: {e}", dir.display()))?;
        let p = e.path();
        let m = match p.symlink_metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("stat {}: {e}", p.display())),
        };
        if m.is_dir() {
            if m.dev() != dev {
                skipped.push(p);
                continue;
            }
            let before = skipped.len();
            remove_contents(&p, dev, skipped)?;
            if skipped.len() == before {
                std::fs::remove_dir(&p).map_err(|e| format!("rmdir {}: {e}", p.display()))?;
            }
        } else {
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("rm {}: {e}", p.display())),
            }
        }
    }
    Ok(())
}

/// Removes one file or symlink (the running binary can be unlinked: its
/// inode lives until this process exits).
fn remove_file(f: &Path) -> Result<(), String> {
    match std::fs::remove_file(f) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("rm {}: {e}", f.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_tree_removes_files_dirs_and_dangling_symlinks_without_following() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"x").unwrap();
        let root = tmp.path().join("data");
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        std::fs::write(root.join("a/b/c/f"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("a/link")).unwrap();
        std::os::unix::fs::symlink("/nonexistent", root.join("dangling")).unwrap();
        remove_tree(&root).unwrap();
        assert!(!root.exists());
        // The symlinked directory's contents were never touched.
        assert!(outside.join("keep").exists());
        // Missing tree: nothing to do.
        remove_tree(&root).unwrap();
    }

    #[test]
    fn removing_missing_things_is_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        remove_file(&tmp.path().join("nope")).unwrap();
        remove_cgroup(&tmp.path().join("nope")).unwrap();
        kill_cgroup(&tmp.path().join("nope")).unwrap();
        delete_link("rk-no-such-link0").unwrap();
        // An attachment whose journal is already gone was torn down already.
        cni_del(
            &CniAttachment {
                state_dir: tmp.path().join("cni/results"),
                network: "rustkube".to_owned(),
                container_id: "ab".repeat(32),
                ifname: "eth0".to_owned(),
                host_ifaces: vec![],
            },
            &[],
        )
        .unwrap();
        assert_eq!(populated(tmp.path()), None);
    }
}
