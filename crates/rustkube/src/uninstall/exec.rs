//! Executes an uninstall plan, best effort: every step runs (a failure is
//! recorded and the next step still runs), and the caller rescans after.
//! F-324 U5: every path is acted on through [`Handles`] (removals, cgroup
//! control files and walks, unmounts, CNI journals), never by name.

use std::io::Write;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};

use rk_cni::overlay::RuleOp;
use rustkube_server_single::pod_overlay::{REPLY_TABLE, is_owned_device};

use super::handles::{self, Handles};
use super::{
    CNI_NETWORK, CniAttachment, HostportRules, Layout, LogindDropin, OWNED_ROUTE_PROTOCOL, Step,
    scan,
};

/// `SIGTERM` → `SIGKILL` grace for stray `rustkube` processes (a server
/// drains its pods first).
const PROCESS_GRACE: Duration = Duration::from_secs(90);
/// How long a killed cgroup may take to become empty.
const CGROUP_DRAIN: Duration = Duration::from_secs(15);

/// U5: runs the stop steps (units, processes; no path is touched), before
/// the roots are opened and the rest is planned. One result per step.
pub fn stop(
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
) -> Vec<Result<(), String>> {
    steps
        .iter()
        .map(|st| {
            if !quiet {
                drop(writeln!(err, "{} {}", st.action(), st.target()));
            }
            match st {
                Step::StopUnit(u) => systemctl(&["stop", u]),
                Step::DisableUnit(u) => systemctl(&["disable", "--quiet", u]),
                Step::StopProcesses { exe, .. } => stop_processes(exe, &layout.spared_cgroups()),
                other => Err(format!("{} is not a stop step", other.target())),
            }
        })
        .collect()
}

/// Runs `steps` in order through `handles`; one result per step. Progress
/// goes to `err` unless `quiet`. [`crate::testhook`] point `u5-plan-act`
/// comes first: the plan is complete, nothing has acted yet. A CNI `DEL`
/// whose journal changed provenance since the scan is dropped
/// ([`handles::PROVENANCE`]), and so is the deletion of every link only
/// such a journal names.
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
    handles: &Handles,
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
) -> Vec<Result<(), String>> {
    execute_with(handles, layout, steps, err, quiet, &run_step)
}

/// [`execute`], each step run by `run` (tests stand in for the systemd,
/// process and CNI `DEL` steps).
pub fn execute_with(
    handles: &Handles,
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
    run: &dyn Fn(&Handles, &Layout, &Step) -> Result<(), String>,
) -> Vec<Result<(), String>> {
    crate::testhook::point("u5-plan-act");
    let (mut dropped, mut named): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut failed_journals: Vec<PathBuf> = Vec::new();
    let mut results = Vec::with_capacity(steps.len());
    for st in steps {
        if !quiet {
            drop(writeln!(err, "{} {}", st.action(), st.target()));
        }
        let r = match st {
            Step::CniDel(a) => {
                let r = run(handles, layout, st);
                if r.is_err() {
                    failed_journals.push(a.state_dir.clone());
                }
                if r.as_ref()
                    .is_err_and(|e| e.starts_with(handles::PROVENANCE))
                {
                    dropped.extend(a.host_ifaces.iter().cloned());
                } else {
                    named.extend(a.host_ifaces.iter().cloned());
                }
                r
            }
            Step::DeleteLink(l) if dropped.contains(l) && !named.contains(l) => Err(format!(
                "skipped: {l} is named only by a CNI journal that changed since the scan"
            )),
            Step::RemoveTree(t) if failed_journals.iter().any(|j| j.starts_with(t)) => {
                let held = failed_journals.iter().filter(|j| j.starts_with(t)).count();
                Err(format!(
                    "kept: holds the CNI journal of {held} attachment(s) whose DEL failed \
                     (a later `rustkube uninstall` retries it)"
                ))
            }
            _ if !failed_journals.is_empty() && is_discovery_input(layout, st) => Err(format!(
                "kept: a CNI DEL failed, and a later `rustkube uninstall` needs this to retry \
                 it ({} attachment(s))",
                failed_journals.len()
            )),
            _ => run(handles, layout, st),
        };
        results.push(r);
    }
    results
}

/// `true` for a step that removes what a later `rustkube uninstall` reads
/// to find a node's data root and plugin dirs, or runs: a unit file, the
/// binary or an alias (every [`Step::RemoveFile`]), or `/etc/rustkube`
/// (or an entry of it: the env files, the server's config).
#[must_use]
pub fn is_discovery_input(layout: &Layout, st: &Step) -> bool {
    match st {
        Step::RemoveFile(_) => true,
        Step::RemoveTree(t) => {
            let etc = &layout.etc_dir;
            !etc.as_os_str().is_empty() && (t.starts_with(etc) || etc.starts_with(t))
        }
        _ => false,
    }
}

/// Runs one step on this host, through `handles`.
///
/// # Errors
/// What the step could not do.
pub fn run_step(handles: &Handles, layout: &Layout, st: &Step) -> Result<(), String> {
    match st {
        Step::StopUnit(u) => systemctl(&["stop", u]),
        Step::DisableUnit(u) => systemctl(&["disable", "--quiet", u]),
        Step::DaemonReload => systemctl(&["daemon-reload"]),
        Step::StopProcesses { exe, .. } => stop_processes(exe, &layout.spared_cgroups()),
        Step::KillCgroup(cg) => kill_cgroup(handles, cg),
        Step::CniDel(a) => handles.journal_now(&a.state_dir).and_then(|d| {
            let dirs = layout.cni_search_path(&a.state_dir);
            let pinned = pin_plugin_dirs(handles, &dirs)?;
            let through: Vec<PathBuf> = pinned
                .iter()
                .map(|(_, fd)| handles::fd_path(fd.as_fd()))
                .collect();
            cni_del(&d, a, &through).map_err(|e| format!("{e} ({})", searched(&dirs, &pinned)))
        }),
        Step::DeleteHostportRules(h) => delete_hostport(h),
        Step::DeleteForwardAccept(tool) => {
            rustkube_server_single::forward_accept::remove(tool).map(|_| ())
        }
        Step::Unmount(m) => handles.unmount(m),
        Step::RemoveCgroup(c) => handles.rmdir(c, Duration::from_secs(5)),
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
        Step::RemoveTree(t) => handles.remove_tree(t),
        Step::RemoveFile(f) => handles.remove_file(f),
        Step::RemoveLogindDropin(f) => {
            remove_logind_dropin(handles, f, &rk_kubelet::logind::system_bus())
        }
    }
}

/// F-322 (U5/U6): opens each of `dirs` (absent ones left out) through
/// [`Handles::plugin_dir`] for one CNI `DEL`, which then runs plugins only
/// through those handles (`/proc/self/fd/<n>` paths). They are inheritable
/// (no `FD_CLOEXEC`): `CNI_PATH` names the same paths, so a plugin's
/// delegated plugins (IPAM) resolve through the same directories in the
/// plugin's process. They are closed when the `DEL` returns.
///
/// # Errors
/// A dir is not safe: no plugin runs (the step fails, its journal stays).
fn pin_plugin_dirs(handles: &Handles, dirs: &[PathBuf]) -> Result<Vec<(PathBuf, OwnedFd)>, String> {
    let mut out = Vec::new();
    for d in dirs {
        let refused = |why: String| {
            format!(
                "CNI DEL: plugin dir {}: {why}: no plugin was run",
                d.display()
            )
        };
        let Some(fd) = handles.plugin_dir(d).map_err(refused)? else {
            continue;
        };
        // NEGATIVE CONTROL M11: the handles stay FD_CLOEXEC.
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)
            .map_err(|e| refused(format!("clear FD_CLOEXEC: {e}")))?;
        out.push((d.clone(), fd));
    }
    Ok(out)
}

/// The search path of a failed `DEL`, as run: each dir with the handle path
/// the plugins saw, or absent.
fn searched(dirs: &[PathBuf], pinned: &[(PathBuf, OwnedFd)]) -> String {
    let each: Vec<String> = dirs
        .iter()
        .map(|d| match pinned.iter().find(|(p, _)| p == d) {
            Some((_, fd)) => format!(
                "{} as {}",
                d.display(),
                handles::fd_path(fd.as_fd()).display()
            ),
            None => format!("{} absent", d.display()),
        })
        .collect();
    format!("plugin dirs: {}", each.join(", "))
}

/// F-342: removes `f` through `handles` (its directory is a fixed root,
/// [`handles::roots`]) only while it is still exactly RustKube's drop-in
/// (a file replaced since the scan is left alone; it is read and unlinked
/// through the same directory handle), then makes logind reload its
/// configuration over the system bus `bus`, as the kubelet does after
/// writing it. Already gone is success; no bus means no logind to reload.
///
/// # Errors
/// The file is not RustKube's any more, cannot be read or removed, its
/// directory is unsafe ([`Handles::dir`]), or logind cannot be told to
/// reload (the old `InhibitDelayMaxSec` then stays in force until logind
/// restarts).
pub fn remove_logind_dropin(handles: &Handles, f: &Path, bus: &Path) -> Result<(), String> {
    let Some((dir, name)) = scan::dropin_dir(handles, f)? else {
        return Ok(());
    };
    match scan::dropin_in(dir.as_fd(), name) {
        LogindDropin::Ours => {}
        LogindDropin::Absent => return Ok(()),
        LogindDropin::Foreign => {
            return Err(format!(
                "{} is no longer RustKube's logind drop-in: left alone",
                f.display()
            ));
        }
        LogindDropin::Unreadable(e) => {
            return Err(format!("read {}: {e}: left alone", f.display()));
        }
    }
    match rustix::fs::unlinkat(&dir, name, rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(format!("remove {}: {e}", f.display())),
    }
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

fn populated(cg: BorrowedFd<'_>) -> Option<bool> {
    handles::read_in(cg, "cgroup.events")?
        .lines()
        .find_map(|l| l.strip_prefix("populated "))
        .map(|v| v.trim() == "1")
}

/// Every PID in `cg`'s subtree (fallback without `cgroup.kill`), through
/// the handles: a mount below it is never traversed (R7-6).
fn subtree_pids(cg: BorrowedFd<'_>, at: &Path, out: &mut Vec<u32>) {
    if let Some(procs) = handles::read_in(cg, "cgroup.procs") {
        out.extend(procs.lines().filter_map(|l| l.trim().parse::<u32>().ok()));
    }
    for (p, fd) in handles::subdirs(cg, at) {
        subtree_pids(fd.as_fd(), &p, out);
    }
}

fn kill_cgroup(handles: &Handles, cg: &Path) -> Result<(), String> {
    let Some(fd) = handles.dir(cg)? else {
        return Ok(());
    };
    let deadline = Instant::now() + CGROUP_DRAIN;
    loop {
        if populated(fd.as_fd()) == Some(false) {
            return Ok(());
        }
        if !handles::write_in(fd.as_fd(), "cgroup.kill", b"1", cg)? {
            // Kernels before 5.14: SIGKILL every member, repeatedly (forks).
            let mut pids = Vec::new();
            subtree_pids(fd.as_fd(), cg, &mut pids);
            signal_all(&pids, Signal::KILL);
        }
        if Instant::now() >= deadline {
            return Err(format!("{} still has processes", cg.display()));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The `DEL` of `a` from its journal record (the exact config list,
/// `prevResult`, netns, `CNI_ARGS` and runtime config of the `ADD`), read
/// through `dir` (the journal dir the scan read, [`Handles::journal_now`];
/// `/proc/self/fd/<n>`, held until the `DEL` is done), with the plugins
/// found in `bin_dirs`, the node's own search path. An entry that names
/// other host interfaces than the scan saw is a [`handles::PROVENANCE`]
/// change.
fn cni_del(
    dir: &std::os::fd::OwnedFd,
    a: &CniAttachment,
    bin_dirs: &[PathBuf],
) -> Result<(), String> {
    let through = handles::fd_path(dir.as_fd());
    let journal = rk_cni::ResultJournal::new(&through);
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
            Err(e) => {
                return Err(format!(
                    "CNI DEL: journal record not readable ({e}): kept, verify it and rerun"
                ));
            }
        }
    }
    let Some(entry) = entry else {
        // Already torn down (e.g. by the server's own shutdown).
        return Ok(());
    };
    if entry.result.is_some() && scan::host_ifaces(&entry) != a.host_ifaces {
        return Err(format!(
            "{} CNI journal entry {} in {} names other host interfaces than the scan saw",
            handles::PROVENANCE,
            a.container_id,
            a.state_dir.display()
        ));
    }
    // `<data>/cni` (server / agent journals) or `<data>/cni/results`.
    let cni_dir = super::cni_data_dir(&a.state_dir).join("cni");
    let rt = rk_cni::CniRuntime::new(rk_cni::CniRuntimeConfig {
        conf_dir: cni_dir.join("net.d"),
        bin_dirs: bin_dirs.to_vec(),
        state_dir: through.clone(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_missing_things_is_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let h = Handles::open(&[tmp.path().to_path_buf()], &mountinfo).unwrap();
        h.remove_file(&tmp.path().join("nope")).unwrap();
        h.rmdir(&tmp.path().join("nope"), Duration::ZERO).unwrap();
        kill_cgroup(&h, &tmp.path().join("nope")).unwrap();
        delete_link("rk-no-such-link0").unwrap();
        // An attachment whose journal entry is already gone was torn down
        // already.
        let a = CniAttachment {
            state_dir: tmp.path().to_path_buf(),
            network: "rustkube".to_owned(),
            container_id: "ab".repeat(32),
            ifname: "eth0".to_owned(),
            host_ifaces: vec![],
        };
        let dir = h.journal_for_scan(tmp.path()).unwrap().unwrap();
        cni_del(&dir, &a, &[]).unwrap();
        let fd = h.dir(tmp.path()).unwrap().unwrap();
        assert_eq!(populated(fd.as_fd()), None);
    }
}
