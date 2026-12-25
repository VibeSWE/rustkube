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

use rk_proxy::rk_proxy_nft::UdpStaleFilter;

use super::{CNI_NETWORK, CniAttachment, HostportRules, Layout, OWNED_ROUTE_PROTOCOL, Step, scan};

/// `SIGTERM` → `SIGKILL` grace for stray `rustkube` processes (a server
/// drains its pods first).
const PROCESS_GRACE: Duration = Duration::from_secs(90);
/// How long a killed cgroup may take to become empty.
const CGROUP_DRAIN: Duration = Duration::from_secs(15);
/// CNI plugin dirs searched for the `DEL` (the server's defaults).
const CNI_BIN_DIRS: [&str; 3] = ["/opt/cni/bin", "/usr/libexec/cni", "/usr/lib/cni"];

/// Runs `steps` in order; one result per step. Progress goes to `err`
/// unless `quiet`.
pub fn execute(
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
) -> Vec<Result<(), String>> {
    execute_with(layout, steps, err, quiet, &mut HostNftCleanup::default())
}

/// [`execute`] with the nf_tables / conntrack side of the
/// [`Step::DeleteNftTable`] steps done by `nft` (R5-5: injectable).
pub fn execute_with(
    layout: &Layout,
    steps: &[Step],
    err: &mut dyn Write,
    quiet: bool,
    nft: &mut dyn NftCleanup,
) -> Vec<Result<(), String>> {
    steps
        .iter()
        .map(|st| {
            if !quiet {
                drop(writeln!(err, "{} {}", st.action(), st.target()));
            }
            run_step(layout, st, nft)
        })
        .collect()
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

/// [`NftCleanup`] on this host's nf_tables and conntrack, reusing one lazy
/// netlink backend across frontend inspection and UDP conntrack flushing.
#[derive(Default)]
pub struct HostNftCleanup {
    backend: Option<rk_proxy::rk_proxy_nft::NetlinkNftBackend>,
}

impl HostNftCleanup {
    fn backend(&mut self) -> Result<&rk_proxy::rk_proxy_nft::NetlinkNftBackend, String> {
        if self.backend.is_none() {
            let b = rk_proxy::rk_proxy_nft::NetlinkNftBackend::open()
                .map_err(|e| format!("nf_tables netlink: {e}"))?;
            self.backend = Some(b);
        }
        self.backend
            .as_ref()
            .ok_or_else(|| "nf_tables netlink: unavailable".to_owned())
    }
}

impl NftCleanup for HostNftCleanup {
    fn delete_table(&mut self, family: &str, name: &str) -> Result<(), String> {
        delete_nft_table(family, name)
    }

    fn read_proxy_frontends(&mut self, name: &str) -> Result<UdpStaleFilter, String> {
        use rk_proxy::rk_proxy_nft::{
            NftBackend as _, discover_local_route_prefixes, kept_table_udp_frontends,
        };
        let local =
            discover_local_route_prefixes().map_err(|e| format!("read the local routes: {e}"))?;
        let backend = self.backend()?;
        let family_name = backend.capabilities().table_family_name();
        kept_table_udp_frontends(backend, name, &local)
            .map_err(|e| format!("read the UDP frontends of {family_name} {name}: {e}"))
    }

    fn flush_udp(&mut self, frontends: &UdpStaleFilter) -> Result<(), String> {
        use rk_proxy::rk_proxy_nft::{ConntrackCleaner, NftBackend as _};
        let backend = self.backend()?;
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

fn run_step(layout: &Layout, st: &Step, nft: &mut dyn NftCleanup) -> Result<(), String> {
    match st {
        Step::StopUnit(u) => systemctl(&["stop", u]),
        Step::DisableUnit(u) => systemctl(&["disable", "--quiet", u]),
        Step::DaemonReload => systemctl(&["daemon-reload"]),
        Step::StopProcesses { exe, .. } => stop_processes(exe, &layout.cgroup_parents),
        Step::KillCgroup(cg) => kill_cgroup(cg),
        Step::CniDel(a) => cni_del(a),
        Step::DeleteHostportRules(h) => delete_hostport(h),
        Step::DeleteForwardAccept(tool) => {
            rustkube_server_single::forward_accept::remove(tool).map(|_| ())
        }
        Step::DeleteIptablesHint(tool) => rustkube_server_single::iptables_hint::remove(tool),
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
        Step::DeleteNftTable { family, name } => {
            if matches!(family.as_str(), "inet" | "ip")
                && name == rk_proxy::rk_proxy_nft::RUSTKUBE_TABLE
            {
                retire_proxy_table_in(nft, family, name)
            } else {
                nft.delete_table(family, name)
            }
        }
        Step::RemoveTree(t) => remove_tree(t),
        Step::RemoveFile(f) => remove_file(f),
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

const UNINSTALL_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

fn run_tool(prog: &str, args: &[&str]) -> Result<(), String> {
    let mut cmd = Command::new(prog);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    let o = crate::service::command_output_with_timeout(&mut cmd, None, UNINSTALL_CMD_TIMEOUT)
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

fn cni_del(a: &CniAttachment) -> Result<(), String> {
    let journal = rk_cni::ResultJournal::new(&a.state_dir);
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
        state_dir: a.state_dir.clone(),
        netns_dir: cni_dir.join("netns"),
        ..rk_cni::CniRuntimeConfig::default()
    })
    .with_builtin_plugins(true);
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
    let mut cmd = Command::new(&prog);
    cmd.args(["--noflush", "-w"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let o = crate::service::command_output_with_timeout(
        &mut cmd,
        Some(fresh.restore_script().as_bytes().to_vec()),
        UNINSTALL_CMD_TIMEOUT,
    )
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
    retire_proxy_table_in(nft, "inet", name)
}

fn retire_proxy_table_in(nft: &mut dyn NftCleanup, family: &str, name: &str) -> Result<(), String> {
    let read = nft.read_proxy_frontends(name);
    let deleted = nft.delete_table(family, name);
    let flushed = read.and_then(|frontends| {
        if frontends.is_empty() {
            return Ok(());
        }
        nft.flush_udp(&frontends)
            .map_err(|e| format!("{family} {name}: {e}"))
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
        cni_del(&CniAttachment {
            state_dir: tmp.path().join("cni/results"),
            network: "rustkube".to_owned(),
            container_id: "ab".repeat(32),
            ifname: "eth0".to_owned(),
            host_ifaces: vec![],
        })
        .unwrap();
        assert_eq!(populated(tmp.path()), None);
    }
}
