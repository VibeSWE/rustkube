//! Executes an uninstall plan, best effort: every step runs (a failure is
//! recorded and the next step still runs), and the caller rescans after.
//! F-324 U5: every path is acted on through [`Handles`] (removals, cgroup
//! control files and walks, unmounts, CNI journals), never by name.

use std::io::Write;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};

use rk_cni::overlay::RuleOp;
use rustkube_server_single::pod_overlay::{REPLY_TABLE, is_owned_device};

use rk_proxy::rk_proxy_nft::UdpStaleFilter;

use super::handles::{self, Handles};
use super::{CNI_NETWORK, CniAttachment, HostportRules, Layout, OWNED_ROUTE_PROTOCOL, Step, scan};

/// `SIGTERM` → `SIGKILL` grace for stray `rustkube` processes (a server
/// drains its pods first).
const PROCESS_GRACE: Duration = Duration::from_secs(90);
/// How long a killed cgroup may take to become empty.
const CGROUP_DRAIN: Duration = Duration::from_secs(15);
/// CNI plugin dirs searched for the `DEL` (the server's defaults).
const CNI_BIN_DIRS: [&str; 3] = ["/opt/cni/bin", "/usr/libexec/cni", "/usr/lib/cni"];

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
pub fn execute(
    handles: &Handles,
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
) -> Vec<Result<(), String>> {
    execute_on(handles, layout, steps, err, quiet, &mut HostNftCleanup)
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
    execute_on(&Handles::default(), layout, steps, err, quiet, nft)
}

fn execute_on(
    handles: &Handles,
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
    nft: &mut dyn NftCleanup,
) -> Vec<Result<(), String>> {
    crate::testhook::point("u5-plan-act");
    let (mut dropped, mut named): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut results = Vec::with_capacity(steps.len());
    for st in steps {
        if !quiet {
            drop(writeln!(err, "{} {}", st.action(), st.target()));
        }
        let r = match st {
            Step::CniDel(a) => {
                let r = handles
                    .journal_now(&a.state_dir)
                    .and_then(|dir| cni_del(&dir, a));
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
            _ => run_step(handles, layout, st, nft),
        };
        results.push(r);
    }
    results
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

fn run_step(
    handles: &Handles,
    layout: &Layout,
    st: &Step,
    nft: &mut dyn NftCleanup,
) -> Result<(), String> {
    match st {
        Step::StopUnit(u) => systemctl(&["stop", u]),
        Step::DisableUnit(u) => systemctl(&["disable", "--quiet", u]),
        Step::DaemonReload => systemctl(&["daemon-reload"]),
        Step::StopProcesses { exe, .. } => stop_processes(exe, &layout.spared_cgroups()),
        Step::KillCgroup(cg) => kill_cgroup(handles, cg),
        Step::CniDel(a) => handles
            .journal_now(&a.state_dir)
            .and_then(|d| cni_del(&d, a)),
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
        Step::DeleteNftTable { family, name } => {
            if family == "inet" && name == rk_proxy::rk_proxy_nft::RUSTKUBE_TABLE {
                retire_proxy_table(nft, name)
            } else {
                nft.delete_table(family, name)
            }
        }
        Step::RemoveTree(t) => handles.remove_tree(t),
        Step::RemoveFile(f) => handles.remove_file(f),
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

/// The `DEL` of `a` from its journal, read through `dir` (the journal dir
/// the scan read, [`Handles::journal_now`]; `/proc/self/fd/<n>`, held
/// until the `DEL` is done). An entry that names other host interfaces
/// than the scan saw is a [`handles::PROVENANCE`] change.
fn cni_del(dir: &std::os::fd::OwnedFd, a: &CniAttachment) -> Result<(), String> {
    let through = handles::fd_path(dir.as_fd());
    let journal = rk_cni::ResultJournal::new(&through);
    let key = (
        a.network.as_str(),
        a.container_id.as_str(),
        a.ifname.as_str(),
    );
    let entry = [
        journal.load_deleting(key.0, key.1, key.2),
        journal.load_committed(key.0, key.1, key.2),
        journal.load_pending(key.0, key.1, key.2),
    ]
    .into_iter()
    .find_map(|r| r.ok().flatten());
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
    let cni_dir = if a.state_dir.ends_with("results") {
        a.state_dir.parent().unwrap_or(&a.state_dir).to_path_buf()
    } else {
        a.state_dir.clone()
    };
    let rt = rk_cni::CniRuntime::new(rk_cni::CniRuntimeConfig {
        conf_dir: cni_dir.join("net.d"),
        bin_dirs: CNI_BIN_DIRS
            .iter()
            .map(PathBuf::from)
            .filter(|d| d.is_dir())
            .collect(),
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
        cni_del(&dir, &a).unwrap();
        let fd = h.dir(tmp.path()).unwrap().unwrap();
        assert_eq!(populated(fd.as_fd()), None);
    }
}
