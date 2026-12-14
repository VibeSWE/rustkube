//! Executes an uninstall plan, best effort: every step runs (a failure is
//! recorded and the next step still runs), and the caller rescans after.
//! F-324 U5: every path is acted on through [`Handles`] (removals, cgroup
//! control files and walks, unmounts, CNI journals), never by name; R8
//! (r9): every destructive step through [`Handles::act_pinned`] on the
//! target the plan pinned ([`Handles::pin_plan`]).

use std::io::Write;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};

use rk_cni::overlay::RuleOp;
use rustkube_server_single::pod_overlay::{REPLY_TABLE, is_owned_device};

use rk_proxy::rk_proxy_nft::UdpStaleFilter;

use super::handles::{self, Handles, Op, Pinned, Pins};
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
/// comes first: the plan is complete and pinned (`pins`, from
/// [`Handles::pin_plan`]), nothing has acted yet. A step whose target
/// could not be pinned is skipped; every destructive step acts through
/// [`Handles::act_pinned`]. R8-4: a link deletion (justified only by the
/// CNI records that name it) runs only after one of those records' `DEL`
/// succeeded; any `DEL` error drops it.
///
/// Once a CNI `DEL` failed or was skipped (F-322 R3-1), what a later
/// `rustkube uninstall` needs to retry it is kept (each such step fails,
/// saying why):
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
    pins: &Pins,
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
) -> Vec<Result<(), String>> {
    let mut nft = HostNftCleanup;
    execute_by(pins, layout, steps, err, quiet, &mut |st, pin| {
        run_pinned(handles, layout, st, pin, &mut nft)
    })
}

/// [`execute`] with the nf_tables / conntrack side of the
/// [`Step::DeleteNftTable`] steps done by `nft` (R5-5: injectable), and no
/// handles: every path step is skipped, never acted on by name.
pub fn execute_with(
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
    nft: &mut dyn NftCleanup,
) -> Vec<Result<(), String>> {
    let handles = Handles::default();
    execute_by(
        &Pins::default(),
        layout,
        steps,
        err,
        quiet,
        &mut |st, pin| run_pinned(&handles, layout, st, pin, nft),
    )
}

/// [`execute`]'s order and holds (pins, R8-4 links, R3-1 keeps), each step
/// that passes them run by `run` with its pin ([`run_pinned`] on this
/// host; tests stand in for the systemd, process and CNI `DEL` steps).
pub fn execute_by(
    pins: &Pins,
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
    run: &mut dyn FnMut(&Step, Option<&Pinned>) -> Result<(), String>,
) -> Vec<Result<(), String>> {
    crate::testhook::point("u5-plan-act");
    let mut deleted: Vec<String> = Vec::new();
    let mut failed_journals: Vec<PathBuf> = Vec::new();
    let mut results = Vec::with_capacity(steps.len());
    for (i, st) in steps.iter().enumerate() {
        if !quiet {
            drop(writeln!(err, "{} {}", st.action(), st.target()));
        }
        let r = match (st, pins.get(i)) {
            (_, Some(Err(why))) if why.starts_with("skipped:") => Err(why.clone()),
            (_, Some(Err(why))) => Err(format!("skipped: {why}")),
            (Step::DeleteLink(l), _) if !deleted.contains(l) => Err(format!(
                "skipped: {l} is named only by CNI records whose DEL did not succeed"
            )),
            (Step::RemoveTree(t), _) if failed_journals.iter().any(|j| j.starts_with(t)) => {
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
            (st, pin) => run(st, pin.and_then(|p| p.as_ref().ok())),
        };
        match (st, &r) {
            (Step::CniDel(a), Ok(())) => deleted.extend(a.host_ifaces.iter().cloned()),
            (Step::CniDel(a), Err(_)) => failed_journals.push(a.state_dir.clone()),
            _ => {}
        }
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

/// Runs one step on this host: a pinned one through
/// [`Handles::act_pinned`], one that acts on no path directly.
///
/// # Errors
/// What the step could not do.
pub fn run_pinned(
    handles: &Handles,
    layout: &Layout,
    st: &Step,
    pin: Option<&Pinned>,
    nft: &mut dyn NftCleanup,
) -> Result<(), String> {
    match pin {
        Some(pin) => act(handles, layout, st, pin, nft),
        None => run_step(layout, st, nft),
    }
}

/// What the [`Step::DeleteNftTable`] steps do to nf_tables and conntrack.
pub trait NftCleanup {
    /// Deletes the table `family name`; an absent one is success.
    fn delete_table(&mut self, family: &str, name: &str) -> Result<(), String>;
    /// The UDP frontends the Service proxy table `inet name` translates
    /// ([`kept_table_udp_frontends`](rk_proxy::rk_proxy_nft::kept_table_udp_frontends)
    /// with the host's local prefixes); an absent table has none.
    fn read_proxy_frontends(&mut self, name: &str) -> Result<UdpStaleFilter, String>;
    /// Deletes every UDP conntrack entry `frontends` finds stale.
    fn flush_udp(&mut self, frontends: &UdpStaleFilter) -> Result<(), String>;
}

/// How many incomplete UDP conntrack flush passes `uninstall` makes before
/// it reports the flush as failed.
const UDP_FLUSH_ATTEMPTS: u32 = 3;

/// [`NftCleanup`] on this host's nf_tables and conntrack.
pub struct HostNftCleanup;

impl NftCleanup for HostNftCleanup {
    fn delete_table(&mut self, family: &str, name: &str) -> Result<(), String> {
        delete_nft_table(family, name)
    }

    fn read_proxy_frontends(&mut self, name: &str) -> Result<UdpStaleFilter, String> {
        use rk_proxy::rk_proxy_nft::{
            NetlinkNftBackend, discover_local_route_prefixes, kept_table_udp_frontends,
        };
        let local =
            discover_local_route_prefixes().map_err(|e| format!("read the local routes: {e}"))?;
        let backend = NetlinkNftBackend::open().map_err(|e| format!("nf_tables netlink: {e}"))?;
        kept_table_udp_frontends(&backend, name, &local)
            .map_err(|e| format!("read the UDP frontends of inet {name}: {e}"))
    }

    fn flush_udp(&mut self, frontends: &UdpStaleFilter) -> Result<(), String> {
        use rk_proxy::rk_proxy_nft::{ConntrackCleaner, NetlinkNftBackend, NftBackend as _};
        let backend = NetlinkNftBackend::open().map_err(|e| format!("nf_tables netlink: {e}"))?;
        let mut cleaner = backend
            .default_conntrack_cleaner()
            .map_err(|e| format!("conntrack netlink: {e}"))?
            .ok_or_else(|| "conntrack netlink: unavailable".to_owned())?;
        // RC16FC-07-R10 (R9-4): an incomplete pass (an interrupted dump, the
        // pass deadline) is retried; it never counts as a clean flush.
        let mut attempt = 1;
        loop {
            match ConntrackCleaner::reconcile_udp(&mut *cleaner, frontends) {
                Ok(_) => return Ok(()),
                Err(e) if e.is_incomplete() && attempt < UDP_FLUSH_ATTEMPTS => attempt += 1,
                Err(e) => return Err(format!("flush the UDP conntrack entries: {e}")),
            }
        }
    }
}

/// A pinned step, through [`Handles::act_pinned`].
fn act(
    handles: &Handles,
    layout: &Layout,
    st: &Step,
    pin: &Pinned,
    nft: &mut dyn NftCleanup,
) -> Result<(), String> {
    match st {
        Step::RemoveTree(_) => handles.act_pinned(pin, Op::RemoveTree),
        Step::RemoveFile(_) => handles.act_pinned(pin, Op::Unlink),
        Step::RemoveCgroup(_) => handles.act_pinned(pin, Op::Rmdir(Duration::from_secs(5))),
        Step::KillCgroup(cg) => handles.act_pinned(pin, Op::InDir(&|fd| kill_cgroup(fd, cg))),
        Step::Unmount(_) => handles.act_pinned(pin, Op::Detach),
        // F-322 (U5/U6): the plugin dirs are opened through their handles
        // inside the act, once the journal is verified, and held for the
        // `DEL` alone.
        Step::CniDel(a) => {
            let dirs = layout.cni_search_path(&a.state_dir);
            handles.act_pinned(
                pin,
                Op::CniDel(&|dir| {
                    let pinned = pin_plugin_dirs(handles, &dirs)?;
                    let through: Vec<PathBuf> = pinned
                        .iter()
                        .map(|(_, fd)| handles::fd_path(fd.as_fd()))
                        .collect();
                    cni_del(dir, a, &through)
                        .map_err(|e| format!("{e} ({})", searched(&dirs, &pinned)))
                }),
            )
        }
        Step::DeleteLink(_) => handles.act_pinned(pin, Op::DeleteLink),
        Step::RemoveLogindDropin(f) => {
            remove_logind_dropin(handles, pin, f, &rk_kubelet::logind::system_bus())
        }
        other => run_step(layout, other, nft),
    }
}

/// A step that acts on no path (units, processes, rules, routes, tables).
fn run_step(layout: &Layout, st: &Step, nft: &mut dyn NftCleanup) -> Result<(), String> {
    match st {
        Step::StopUnit(u) => systemctl(&["stop", u]),
        Step::DisableUnit(u) => systemctl(&["disable", "--quiet", u]),
        Step::DaemonReload => systemctl(&["daemon-reload"]),
        Step::StopProcesses { exe, .. } => stop_processes(exe, &layout.spared_cgroups()),
        Step::DeleteHostportRules(h) => delete_hostport(h),
        Step::DeleteForwardAccept(tool) => {
            rustkube_server_single::forward_accept::remove(tool).map(|_| ())
        }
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
        Step::DeleteNftTable { family, name } => {
            if family == "inet" && name == rk_proxy::rk_proxy_nft::RUSTKUBE_TABLE {
                retire_proxy_table(nft, name)
            } else {
                nft.delete_table(family, name)
            }
        }
        Step::KillCgroup(p)
        | Step::Unmount(p)
        | Step::RemoveCgroup(p)
        | Step::RemoveTree(p)
        | Step::RemoveFile(p)
        | Step::RemoveLogindDropin(p) => Err(format!("skipped: {} was not pinned", p.display())),
        Step::CniDel(a) => Err(format!("skipped: {} was not pinned", a.state_dir.display())),
        Step::DeleteLink(l) => Err(format!("skipped: {l} was not pinned")),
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
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::empty())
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

/// F-342: removes the drop-in `f` (pinned at plan as `pin`, its directory
/// a fixed root, [`handles::roots`]) through [`Handles::act_pinned`], only
/// while it is still the pinned file and still exactly RustKube's drop-in
/// (read through its verified directory right before the unlink; a file
/// replaced or rewritten since the scan is left alone), then makes logind
/// reload its configuration over the system bus `bus`, as the kubelet does
/// after writing it. Already gone is success; no bus means no logind to
/// reload.
///
/// # Errors
/// The file is not RustKube's any more, not the pinned one, cannot be read
/// or removed, or logind cannot be told to reload (the old
/// `InhibitDelayMaxSec` then stays in force until logind restarts).
pub fn remove_logind_dropin(
    handles: &Handles,
    pin: &Pinned,
    f: &Path,
    bus: &Path,
) -> Result<(), String> {
    handles.act_pinned(pin, Op::UnlinkIf(&|dir, name| still_ours(dir, name, f)))?;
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

/// F-342: the drop-in `name` of `dir` (`f`) is still exactly RustKube's.
fn still_ours(dir: BorrowedFd<'_>, name: &Path, f: &Path) -> Result<(), String> {
    let Some(name) = name.to_str() else {
        return Err(format!("{}: not a UTF-8 name: left alone", f.display()));
    };
    match scan::dropin_in(dir, name) {
        LogindDropin::Ours => Ok(()),
        LogindDropin::Absent => Err(format!("{} is gone since the plan", f.display())),
        LogindDropin::Foreign => Err(format!(
            "{} is no longer RustKube's logind drop-in: left alone",
            f.display()
        )),
        LogindDropin::Unreadable(e) => Err(format!("read {}: {e}: left alone", f.display())),
    }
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

/// Kills cgroup `cg` (the pinned, verified directory `fd`) and waits until
/// it is empty.
fn kill_cgroup(fd: BorrowedFd<'_>, cg: &Path) -> Result<(), String> {
    let deadline = Instant::now() + CGROUP_DRAIN;
    loop {
        if populated(fd) == Some(false) {
            return Ok(());
        }
        if !handles::write_in(fd, "cgroup.kill", b"1", cg)? {
            // Kernels before 5.14: SIGKILL every member, repeatedly (forks).
            let mut pids = Vec::new();
            subtree_pids(fd, cg, &mut pids);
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
/// through `dir` (the journal dir the scan read, verified with its pinned
/// records by [`Handles::act_pinned`]; `/proc/self/fd/<n>`, held until the
/// `DEL` is done; rk-cni opens every record as one component without
/// symlinks or mount crossings, R8-4), with the plugins found in
/// `bin_dirs`, the node's own search path. Fail-closed: a record that
/// cannot be loaded, or none at all, is an error (no `DEL`), and so is an
/// entry that names other host interfaces than the scan saw
/// ([`handles::PROVENANCE`]).
fn cni_del(dir: BorrowedFd<'_>, a: &CniAttachment, bin_dirs: &[PathBuf]) -> Result<(), String> {
    let through = handles::fd_path(dir);
    let journal = rk_cni::ResultJournal::new(&through);
    let (n, c, i) = (
        a.network.as_str(),
        a.container_id.as_str(),
        a.ifname.as_str(),
    );
    let loads: [&dyn Fn() -> Result<Option<rk_cni::JournalEntry>, rk_cni::CniError>; 3] = [
        &|| journal.load_deleting(n, c, i),
        &|| journal.load_committed(n, c, i),
        &|| journal.load_pending(n, c, i),
    ];
    let mut entry = None;
    for load in loads {
        match load() {
            Ok(Some(e)) => {
                entry = Some(e);
                break;
            }
            Ok(None) => {}
            // NEGATIVE CONTROL M2: a record that cannot be read is taken
            // for already torn down (no DEL, success).
            Err(_e) => return Ok(()),
        }
    }
    let Some(entry) = entry else {
        return Err(format!(
            "skipped: the CNI record of {c} in {} is gone since the plan: no CNI DEL",
            a.state_dir.display()
        ));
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

/// RC16FC-07-R4-5: deletes the Service proxy table `inet <name>` **and** the
/// UDP conntrack entries it translated. A default stop keeps the table (and
/// its live translations); after `rustkube uninstall` nothing reconciles them,
/// and an older release started next does not reconcile flows it never
/// programmed, so a sustained UDP flow would keep reaching a retired backend.
/// The table's UDP frontends are read first
/// ([`kept_table_udp_frontends`](rk_proxy::rk_proxy_nft::kept_table_udp_frontends)),
/// the table is deleted (no new translation), then every UDP entry to those
/// frontends is deleted. The table is deleted even when the read fails; the
/// step then fails (and the report requires a reboot, R5-4).
pub fn retire_proxy_table(nft: &mut dyn NftCleanup, name: &str) -> Result<(), String> {
    let read = nft.read_proxy_frontends(name);
    let deleted = nft.delete_table("inet", name);
    let flushed = read.and_then(|frontends| {
        if frontends.is_empty() {
            return Ok(());
        }
        nft.flush_udp(&frontends)
            .map_err(|e| format!("inet {name}: {e}"))
    });
    match (deleted, flushed) {
        (Ok(()), flushed) => flushed,
        (Err(e), Ok(())) => Err(e),
        (Err(a), Err(b)) => Err(format!("{a}; {b}")),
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
        let nope = tmp.path().join("nope");
        let steps = [
            Step::RemoveFile(nope.clone()),
            Step::RemoveCgroup(nope.clone()),
            Step::KillCgroup(nope),
        ];
        let pins = h.pin_plan(&Layout::default(), &steps, &mountinfo);
        let r = execute(
            &h,
            &pins,
            &Layout::default(),
            &steps,
            &mut Vec::<u8>::new(),
            true,
        );
        assert_eq!(r, [Ok(()), Ok(()), Ok(())]);
        // A link absent at plan has nothing to delete.
        let link = [Step::DeleteLink("rk-no-such-link0".to_owned())];
        let pins = h.pin_plan(&Layout::default(), &link, &mountinfo);
        let Some(Ok(pin)) = pins.get(0) else {
            panic!("the absent link was not pinned");
        };
        assert_eq!(h.act_pinned(pin, Op::DeleteLink), Ok(()));
        // R8-4: an attachment without a record is fail-closed: no DEL.
        let a = CniAttachment {
            state_dir: tmp.path().to_path_buf(),
            network: "rustkube".to_owned(),
            container_id: "ab".repeat(32),
            ifname: "eth0".to_owned(),
            host_ifaces: vec![],
        };
        let dir = h.journal_for_scan(tmp.path()).unwrap().unwrap();
        let e = cni_del(dir.as_fd(), &a, &[]).unwrap_err();
        assert!(e.contains("is gone"), "{e}");
        let fd = h.dir(tmp.path()).unwrap().unwrap();
        assert_eq!(populated(fd.as_fd()), None);
    }
}
