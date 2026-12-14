//! Read-only host scan for [`super::plan`]: never changes anything.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use std::net::{IpAddr, Ipv4Addr};

use rk_cni::overlay::AF_BRIDGE;
use rustkube_server_single::node_network::HostRoute;
use rustkube_server_single::pod_overlay::REPLY_TABLE;

use super::handles::Handles;
use super::overlay::is_overlay_rule;
use super::{
    BIN_ALIASES, CNI_NETWORK, CniAttachment, HostportRules, KNOWN_NFT_TABLES, Layout, LogindDropin,
    OWNED_ROUTE_PROTOCOL, Scan, UNINSTALL_SCRIPT, UNINSTALL_SCRIPT_MARKER, has_forward_accept,
    parse_hostport,
};
use crate::service;

/// F-342: what `f` (empty: not looked at) is, read through `handles` (its
/// directory is a fixed root, [`super::handles::roots`]); a directory that
/// is unsafe ([`Handles::dir`]) leaves it unreadable (kept).
#[must_use]
pub fn logind_dropin(handles: &Handles, f: &Path) -> LogindDropin {
    match dropin_dir(handles, f) {
        Ok(Some((dir, name))) => dropin_in(dir.as_fd(), name),
        Ok(None) => LogindDropin::Absent,
        Err(e) => LogindDropin::Unreadable(e),
    }
}

/// `f`'s directory opened through `handles`, and `f`'s name; `None`: `f`
/// is empty or its directory is absent.
///
/// # Errors
/// As [`Handles::dir`].
pub(super) fn dropin_dir<'a>(
    handles: &Handles,
    f: &'a Path,
) -> Result<Option<(OwnedFd, &'a str)>, String> {
    let (Some(dir), Some(name)) = (f.parent(), f.file_name().and_then(|n| n.to_str())) else {
        return Ok(None);
    };
    Ok(handles.dir(dir)?.map(|fd| (fd, name)))
}

/// What the drop-in `name` of the directory handle `dir` is (never
/// following a symlink: one is unreadable, so kept).
pub(super) fn dropin_in(dir: BorrowedFd<'_>, name: &str) -> LogindDropin {
    match super::handles::read_in(dir, name) {
        Some(c) if rk_kubelet::logind::is_own_dropin(&c) => LogindDropin::Ours,
        Some(_) => LogindDropin::Foreign,
        None => match rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => LogindDropin::Absent,
            Ok(_) => LogindDropin::Unreadable("not a regular UTF-8 file".to_owned()),
            Err(e) => LogindDropin::Unreadable(e.to_string()),
        },
    }
}

/// Scans the host for `layout`; the second value lists what could not be
/// read (the plan is then possibly incomplete). F-324 U5: cgroup walks,
/// CNI journals, `/etc` entries and the data dirs' state markers are read
/// through `handles` (a mount or symlink below a root is not entered).
#[must_use]
pub fn scan(layout: &Layout, handles: &Handles) -> (Scan, Vec<String>) {
    let mut warnings = Vec::new();
    let mut s = Scan::default();
    for unit in service::ALL_UNITS
        .iter()
        .copied()
        .filter(|u| layout.units.iter().any(|l| l == u))
    {
        if layout.unit_file(unit).symlink_metadata().is_ok() {
            s.unit_files.push(unit.to_owned());
        }
        if systemd_booted() && unit_active(unit) {
            s.active_units.push(unit.to_owned());
        }
    }
    s.stray_pids = stray_pids(&layout.bin, &layout.spared_cgroups());
    match std::fs::read_to_string("/proc/self/mountinfo") {
        Ok(text) => s.mounts = parse_mountinfo(&text),
        Err(e) => warnings.push(format!("read /proc/self/mountinfo: {e}")),
    }
    let table = match crate::colocation::Mount::host() {
        Ok(t) => Some(t),
        Err(e) => {
            warnings.push(e);
            None
        }
    };
    let probe = crate::colocation::Host;
    for parent in &layout.cgroup_parents {
        let root = Path::new(super::CGROUP_ROOT);
        match source_problem(&layout.unsafe_paths, root, parent, &probe, table.as_deref()) {
            Some(why) => warnings.push(format!("{}: not scanned, unsafe: {why}", parent.display())),
            None => {
                let mut skipped = Vec::new();
                handles.walk(parent, &mut s.cgroups, &mut skipped);
                warnings.extend(
                    skipped
                        .into_iter()
                        .map(|(p, why)| format!("{}: not scanned: {why}", p.display())),
                );
            }
        }
    }
    cni_sources(
        &layout.data_dirs,
        &layout.unsafe_paths,
        &probe,
        table.as_deref(),
        handles,
        &mut s.cni,
        &mut s.unverified_journals,
        &mut warnings,
    );
    s.logind_dropin = logind_dropin(handles, &layout.logind_dropin);
    s.hostport = hostport_rules();
    s.forward_accept = forward_accept_tools();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        s.links = rd
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        s.links.sort();
    }
    s.nft_tables = nft_tables(&mut s.nft_unprobed, &mut warnings);
    match rk_cni::host_routes::list_host_routes() {
        Ok(routes) => {
            s.owned_routes = routes
                .iter()
                .filter_map(|r| owned_route(r.family, r.table, r.protocol, r.dst, r.dst_len))
                .collect();
            s.reply_table_routes = routes
                .iter()
                .filter_map(HostRoute::from_kernel)
                .filter(|r| r.table == u32::from(REPLY_TABLE))
                .collect();
        }
        Err(e) => warnings.push(format!("routes not readable: {e}")),
    }
    scan_overlay(&mut s, &mut warnings);
    let candidates = [&layout.bin, &layout.etc_dir]
        .into_iter()
        .chain(&layout.data_dirs)
        .chain(&layout.run_dirs)
        .chain(&layout.bpf_pin_roots);
    for p in candidates {
        if p.symlink_metadata().is_ok() && !s.existing.contains(p) {
            s.existing.push(p.clone());
        }
    }
    s.aliases = our_aliases(handles, &layout.bin);
    if layout.etc_keep.is_some() {
        s.etc_children = handles.entries(&layout.etc_dir);
    }
    // R7-7: no state probe below a tree found unsafe or not opened.
    let flagged = |d: &Path| {
        layout
            .unsafe_paths
            .iter()
            .any(|(p, _)| p.starts_with(d) || d.starts_with(p))
    };
    s.data_dirs_with_state = layout
        .data_dirs
        .iter()
        .filter(|d| !flagged(d))
        .filter(|d| {
            ["pki", "store"]
                .iter()
                .any(|m| matches!(handles.dir(&d.join(m)), Ok(Some(_))))
        })
        .cloned()
        .collect();
    (s, warnings)
}

pub use crate::service::systemd_booted;

fn unit_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", unit])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| {
            matches!(
                String::from_utf8_lossy(&o.stdout).trim(),
                "active" | "activating" | "deactivating" | "reloading" | "refreshing"
            )
        })
}

/// PIDs (other than this process) whose executable is `bin` and that do not
/// run below one of `runtime_cgroups` (container processes: the cgroup kill
/// takes those). Processes inside RustKube's own units count too: with
/// `KillMode=process` a stop leaves the detached anchor / rt running there.
#[must_use]
pub fn stray_pids(bin: &Path, runtime_cgroups: &[PathBuf]) -> Vec<u32> {
    let me = std::process::id();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut out: Vec<u32> = rd
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|&pid| pid != me)
        .filter(|&pid| {
            std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| is_exe(&exe, bin))
        })
        .filter(|&pid| {
            let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
            !in_cgroups(&cg, runtime_cgroups)
        })
        .collect();
    out.sort_unstable();
    out
}

/// `true` when `/proc/<pid>/exe` (`exe`) is `bin`, also after `bin` was
/// replaced or removed (`<bin> (deleted)`).
fn is_exe(exe: &Path, bin: &Path) -> bool {
    exe == bin
        || exe
            .to_str()
            .and_then(|s| s.strip_suffix(" (deleted)"))
            .is_some_and(|s| Path::new(s) == bin)
}

/// `true` when a `/proc/<pid>/cgroup` text places it at or below one of
/// `roots` (absolute `/sys/fs/cgroup/…` paths).
fn in_cgroups(cgroup: &str, roots: &[PathBuf]) -> bool {
    cgroup
        .lines()
        .filter_map(|l| l.strip_prefix("0::"))
        .any(|p| {
            let abs = Path::new(super::CGROUP_ROOT).join(p.trim().trim_start_matches('/'));
            roots.iter().any(|r| abs.starts_with(r))
        })
}

/// Mount points of a `/proc/<pid>/mountinfo` text, in order, with the
/// kernel's octal escapes (`\040` …) decoded.
#[must_use]
pub fn parse_mountinfo(text: &str) -> Vec<PathBuf> {
    text.lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(|m| PathBuf::from(unescape_octal(m)))
        .collect()
}

pub(super) fn unescape_octal(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let oct = b
            .get(i + 1..i + 4)
            .filter(|d| c == b'\\' && d.iter().all(|x| (b'0'..=b'7').contains(x)));
        match oct.and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok()) {
            Some(v) => {
                out.push(v);
                i += 4;
            }
            None => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The host-side interfaces a journal entry's result names.
#[must_use]
pub fn host_ifaces(e: &rk_cni::JournalEntry) -> Vec<String> {
    e.result
        .iter()
        .flat_map(|r| &r.interfaces)
        .filter(|i| i.sandbox.is_empty() && !i.name.is_empty())
        .map(|i| i.name.clone())
        .collect()
}

/// The attachments journaled in `state_dir`, read through `through` (its
/// handle's `/proc/self/fd` path). The scans are strict: a record kind
/// that cannot be listed, or a record that cannot be read or decoded, is
/// pushed to `unverified` as `(path below state_dir, why)`, never skipped
/// as absent (F-322 R3-5).
fn scan_cni(
    state_dir: &Path,
    through: &Path,
    out: &mut Vec<CniAttachment>,
    unverified: &mut Vec<(PathBuf, String)>,
) {
    let journal = rk_cni::ResultJournal::new(through);
    // R8-4: the strict scans, so a record that is not used (a symlink, a
    // record on another mount, undecodable) is unverified, never silent
    // (F-322 R3-5: its data dir is kept and the run fails).
    let scans = [
        journal.scan_committed(),
        journal.scan_pending(),
        journal.scan_deleting(),
    ];
    let named = |p: PathBuf| match p.strip_prefix(through) {
        Ok(rel) => state_dir.join(rel),
        Err(_) => p,
    };
    for scan in scans {
        let scan = match scan {
            Ok(s) => s,
            Err(e) => {
                unverified.push((state_dir.to_path_buf(), e.to_string()));
                continue;
            }
        };
        unverified.extend(scan.malformed.into_iter().map(|(p, why)| (named(p), why)));
        for e in scan.entries {
            let dup = out.iter().any(|a| {
                a.state_dir == state_dir
                    && a.network == e.network_name
                    && a.container_id == e.container_id
                    && a.ifname == e.ifname
            });
            if dup {
                continue;
            }
            let host_ifaces = host_ifaces(&e);
            out.push(CniAttachment {
                state_dir: state_dir.to_path_buf(),
                network: e.network_name,
                container_id: e.container_id,
                ifname: e.ifname,
                host_ifaces,
            });
        }
    }
}

/// R6-3 / R6-4: why the directory `path` under `root` (a data dir, or the
/// cgroup root) must not be read or acted on, if so: it is, holds or lies
/// in a path of `unsafe_paths`; the mount table is unknown (`mounts`
/// `None`); or it or a directory between it and `root` is a symlink (or
/// has one above it), not a directory, or a mount point
/// ([`crate::colocation::dir_problem`]).
#[must_use]
pub fn source_problem(
    unsafe_paths: &[(PathBuf, String)],
    root: &Path,
    path: &Path,
    probe: &dyn crate::colocation::Probe,
    mounts: Option<&[crate::colocation::Mount]>,
) -> Option<String> {
    if let Some((_, why)) = unsafe_paths
        .iter()
        .find(|(p, _)| p.starts_with(path) || path.starts_with(p))
    {
        return Some(why.clone());
    }
    let Some(mounts) = mounts else {
        return Some("the mount table cannot be read".to_owned());
    };
    path.ancestors()
        .take_while(|a| *a != root && a.starts_with(root))
        .find_map(|a| crate::colocation::dir_problem(a, probe, mounts))
}

/// The CNI attachments journaled under `data_dirs` (the server / agent
/// `CniRuntime` journals straight into `<data>/cni`; `<data>/cni/results`
/// is the kubelet adapter layout), into `out`. R6-3: a journal dir with a
/// [`source_problem`] is not read, so it contributes no CNI `DEL` and no
/// link deletion (reported in `warnings`), with or without --keep-data.
/// U5: it is read through `handles` only (a mount or symlink at or above
/// it below its data dir: not read), and the directory read is recorded
/// for the act's provenance check ([`Handles::journal_now`]).
/// The scans are strict: a journal dir or record that cannot be read or
/// decoded is pushed to `unverified` as `(path, why)` (its data dir is then
/// kept and the uninstall reports failure, F-322 R3-5), never skipped as
/// absent.
#[allow(clippy::too_many_arguments)]
pub fn cni_sources(
    data_dirs: &[PathBuf],
    unsafe_paths: &[(PathBuf, String)],
    probe: &dyn crate::colocation::Probe,
    mounts: Option<&[crate::colocation::Mount]>,
    handles: &Handles,
    out: &mut Vec<CniAttachment>,
    unverified: &mut Vec<(PathBuf, String)>,
    warnings: &mut Vec<String>,
) {
    for d in data_dirs {
        for dir in cni_journal_dirs(d) {
            let why = match source_problem(unsafe_paths, d, &dir, probe, mounts) {
                Some(why) => why,
                None => match handles.journal_for_scan(&dir) {
                    Ok(Some(fd)) => {
                        scan_cni(&dir, &super::handles::fd_path(fd.as_fd()), out, unverified);
                        continue;
                    }
                    Ok(None) => continue,
                    Err(e) => e,
                },
            };
            warnings.push(format!(
                "CNI journal {}: not read, unsafe: {why}",
                dir.display()
            ));
        }
    }
}

/// The CNI result-journal dirs of data dir `data_dir`.
#[must_use]
pub fn cni_journal_dirs(data_dir: &Path) -> [PathBuf; 2] {
    let cni = data_dir.join("cni");
    let results = cni.join("results");
    [cni, results]
}

/// iptables backends to sweep: the explicit `-legacy` / `-nft` variants
/// when installed (both backends can hold rules), else the plain tool.
const IPTABLES_FAMILIES: [(&str, [&str; 2]); 2] = [
    ("iptables", ["iptables-legacy", "iptables-nft"]),
    ("ip6tables", ["ip6tables-legacy", "ip6tables-nft"]),
];

/// `<tool>-save` output (every loaded table; never `-t`, which would load
/// a legacy table module), or `None` when the tool is missing or fails.
#[must_use]
pub fn iptables_save(tool: &str) -> Option<String> {
    let o = Command::new(format!("{tool}-save"))
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// IPv4 iptables backends whose `filter` table holds the server's FORWARD
/// accept chain or a jump to it.
fn forward_accept_tools() -> Vec<String> {
    let Some((plain, variants)) = IPTABLES_FAMILIES.first() else {
        return Vec::new();
    };
    let mut dumps: Vec<(&str, String)> = variants
        .iter()
        .filter_map(|t| iptables_save(t).map(|s| (*t, s)))
        .collect();
    if dumps.is_empty() {
        dumps.extend(iptables_save(plain).map(|s| (*plain, s)));
    }
    dumps
        .into_iter()
        .filter(|(_, dump)| has_forward_accept(dump))
        .map(|(tool, _)| tool.to_owned())
        .collect()
}

/// Leftover hostport rules of [`CNI_NETWORK`] in every iptables backend.
fn hostport_rules() -> Vec<HostportRules> {
    let mut out = Vec::new();
    for (plain, variants) in IPTABLES_FAMILIES {
        let mut dumps: Vec<(&str, String)> = variants
            .iter()
            .filter_map(|t| iptables_save(t).map(|s| (*t, s)))
            .collect();
        if dumps.is_empty() {
            dumps.extend(iptables_save(plain).map(|s| (plain, s)));
        }
        for (tool, dump) in dumps {
            let h = parse_hostport(tool, &dump, CNI_NETWORK);
            if !h.is_empty() {
                out.push(h);
            }
        }
    }
    out
}

/// The overlay's kernel state ([`super::overlay`]): `vxlan` links, their
/// FDB entries and the reply-path policy rules.
fn scan_overlay(s: &mut Scan, warnings: &mut Vec<String>) {
    match rk_cni::overlay::list_links() {
        Ok(links) => {
            s.vxlan_links = links
                .into_iter()
                .filter(|l| l.kind.as_deref() == Some("vxlan"))
                .collect();
        }
        Err(e) => warnings.push(format!("links not readable: {e}")),
    }
    if !s.vxlan_links.is_empty() {
        match rk_cni::overlay::list_neighs(AF_BRIDGE) {
            Ok(fdb) => {
                s.vxlan_fdb = fdb
                    .into_iter()
                    .filter(|n| s.vxlan_links.iter().any(|l| l.index == n.ifindex))
                    .collect();
            }
            Err(e) => warnings.push(format!("fdb not readable: {e}")),
        }
    }
    match rk_cni::overlay::list_ipv4_rules() {
        Ok(rules) => s.overlay_rules = rules.into_iter().filter(is_overlay_rule).collect(),
        Err(e) => warnings.push(format!("policy rules not readable: {e}")),
    }
}

/// `(dst, prefix)` when a kernel route is a main-table IPv4 route tagged
/// [`OWNED_ROUTE_PROTOCOL`] (the host-gw pod network); every other route,
/// whoever owns it, is `None`.
#[must_use]
pub fn owned_route(
    family: u8,
    table: u32,
    protocol: u8,
    dst: Option<IpAddr>,
    dst_len: u8,
) -> Option<(Ipv4Addr, u8)> {
    const AF_INET: u8 = 2;
    const RT_TABLE_MAIN: u32 = 254;
    match dst {
        Some(IpAddr::V4(d))
            if family == AF_INET && table == RT_TABLE_MAIN && protocol == OWNED_ROUTE_PROTOCOL =>
        {
            Some((d, dst_len))
        }
        _ => None,
    }
}

/// nf_tables tables: from `nft list tables` when the CLI works, else
/// [`nft_tables_via_netlink`].
fn nft_tables(
    unprobed: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) -> Vec<(String, String)> {
    let cli = Command::new("nft")
        .args(["list", "tables"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    if let Ok(o) = &cli {
        if o.status.success() {
            return parse_nft_tables(&String::from_utf8_lossy(&o.stdout));
        }
    }
    nft_tables_via_netlink(
        || rk_proxy::rk_proxy_nft::NetlinkNftBackend::open().map_err(|e| e.to_string()),
        unprobed,
        warnings,
    )
}

/// Without a working `nft` CLI: the `inet` [`KNOWN_NFT_TABLES`] probed over
/// netlink (`open`); the other known tables go to `unprobed`. RC16FC-07-R5-5:
/// an inconclusive probe is never "absent": when netlink cannot be opened
/// every known table, and when one `inet` probe fails that table, goes to
/// `unprobed` too, so its idempotent deletion (for the Service proxy table,
/// its retirement with the UDP conntrack flush) is still planned, and a
/// cleanup that cannot run fails its step.
pub fn nft_tables_via_netlink<B: rk_proxy::rk_proxy_nft::NftBackend>(
    open: impl FnOnce() -> Result<B, String>,
    unprobed: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) -> Vec<(String, String)> {
    use rk_proxy::rk_proxy_nft::TableOwnerProbe;
    let backend = match open() {
        Ok(b) => b,
        Err(e) => {
            warnings.push(format!(
                "nf_tables not readable (no `nft`, netlink: {e}): \
                 deleting every RustKube table unconditionally"
            ));
            unprobed.extend(
                KNOWN_NFT_TABLES
                    .iter()
                    .map(|&(f, n)| (f.to_owned(), n.to_owned())),
            );
            return Vec::new();
        }
    };
    let mut found = Vec::new();
    for (family, name) in KNOWN_NFT_TABLES {
        let t = (family.to_owned(), name.to_owned());
        if family != "inet" {
            warnings.push(format!(
                "no `nft` CLI: table {family} {name} cannot be listed, deleting it unconditionally"
            ));
            unprobed.push(t);
            continue;
        }
        match backend.probe_table_owner(name) {
            Ok(TableOwnerProbe::Present { .. }) => found.push(t),
            Ok(TableOwnerProbe::Absent) => {}
            Err(e) => {
                warnings.push(format!(
                    "table {family} {name} cannot be probed ({e}): deleting it unconditionally"
                ));
                unprobed.push(t);
            }
        }
    }
    found
}

/// `(family, name)` of each `table FAMILY NAME` line of `nft list tables`.
#[must_use]
pub fn parse_nft_tables(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            match (w.next(), w.next(), w.next()) {
                (Some("table"), Some(f), Some(n)) => Some((f.to_owned(), n.to_owned())),
                _ => None,
            }
        })
        .collect()
}

/// [`BIN_ALIASES`] next to `bin` that are links to it (symlink to a file
/// named `rustkube` / resolving to `bin`, or a hard link), plus our marked
/// [`UNINSTALL_SCRIPT`]. F-324 R8-6: the evidence is read relative to the
/// bin dir's handle (a root of this uninstall), never by name; the plan
/// pins it and [`Handles::act_pinned`] checks it again before the unlink.
#[must_use]
pub fn our_aliases(handles: &Handles, bin: &Path) -> Vec<PathBuf> {
    use rustix::fs::{AtFlags, FileType};
    let (Some(dir), Some(bin_name)) = (bin.parent(), bin.file_name()) else {
        return Vec::new();
    };
    let Ok(Some(fd)) = handles.dir(dir) else {
        return Vec::new();
    };
    let id = |name: &std::ffi::OsStr, flags: AtFlags| {
        rustix::fs::statat(&fd, name, flags)
            .ok()
            .map(|st| (st.st_dev, st.st_ino, FileType::from_raw_mode(st.st_mode)))
    };
    let bin_id = id(bin_name, AtFlags::SYMLINK_NOFOLLOW)
        .filter(|(.., t)| *t == FileType::RegularFile)
        .map(|(d, i, _)| (d, i));
    let mut out = Vec::new();
    for name in BIN_ALIASES {
        let n = std::ffi::OsStr::new(name);
        let Some((dev, ino, kind)) = id(n, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        let ours = if kind == FileType::Symlink {
            let target_named = rustix::fs::readlinkat(&fd, n, Vec::new()).is_ok_and(|t| {
                Path::new(std::ffi::OsStr::from_bytes(t.as_bytes()))
                    .file_name()
                    .is_some_and(|f| f == "rustkube")
            });
            let same =
                id(n, AtFlags::empty()).map(|(d, i, _)| (d, i)) == bin_id && bin_id.is_some();
            target_named || same
        } else {
            kind == FileType::RegularFile && Some((dev, ino)) == bin_id
        };
        if ours {
            out.push(dir.join(name));
        }
    }
    let marked = super::handles::read_in(fd.as_fd(), UNINSTALL_SCRIPT)
        .is_some_and(|t| t.lines().take(5).any(|l| l == UNINSTALL_SCRIPT_MARKER));
    if marked {
        out.push(dir.join(UNINSTALL_SCRIPT));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_main_table_ipv4_routes_with_our_protocol_are_owned() {
        let route = |family: u8, table: u32, protocol: u8, dst: Option<&str>, len: u8| {
            owned_route(
                family,
                table,
                protocol,
                dst.map(|d| d.parse().unwrap()),
                len,
            )
        };
        let routes = [
            route(2, 254, OWNED_ROUTE_PROTOCOL, Some("10.42.1.0"), 24),
            route(2, 254, 4, Some("10.43.0.0"), 16), // static (K3s, user)
            route(2, 254, 2, Some("192.0.2.0"), 24), // kernel
            route(2, 100, OWNED_ROUTE_PROTOCOL, Some("10.42.5.0"), 24),
            route(10, 254, OWNED_ROUTE_PROTOCOL, Some("fd00::"), 64),
            route(2, 254, OWNED_ROUTE_PROTOCOL, None, 0),
        ];
        let owned: Vec<(Ipv4Addr, u8)> = routes.into_iter().flatten().collect();
        assert_eq!(owned, [("10.42.1.0".parse::<Ipv4Addr>().unwrap(), 24)]);
    }

    #[test]
    fn mountinfo_mount_points_are_decoded_in_order() {
        let text = "\
22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/x rw
40 22 0:44 / /var/lib/rustkube/cni/netns/cni-1 rw shared:2 - nsfs nsfs rw
41 22 0:45 / /var/lib/rustkube/kubelet/pods/u/volumes/a\\040b rw - tmpfs tmpfs rw
";
        assert_eq!(
            parse_mountinfo(text),
            [
                PathBuf::from("/"),
                PathBuf::from("/var/lib/rustkube/cni/netns/cni-1"),
                PathBuf::from("/var/lib/rustkube/kubelet/pods/u/volumes/a b"),
            ]
        );
        assert_eq!(unescape_octal("a\\134b\\0"), "a\\b\\0");
    }

    #[test]
    fn nft_list_tables_parsing() {
        let t = "table inet rustkube_proxy\ntable ip nat\n\ntable inet rustkube_netpol\n";
        assert_eq!(
            parse_nft_tables(t),
            [
                ("inet".to_owned(), "rustkube_proxy".to_owned()),
                ("ip".to_owned(), "nat".to_owned()),
                ("inet".to_owned(), "rustkube_netpol".to_owned()),
            ]
        );
    }

    #[test]
    fn exe_and_unit_matching() {
        let bin = Path::new("/usr/local/bin/rustkube");
        assert!(is_exe(Path::new("/usr/local/bin/rustkube"), bin));
        assert!(is_exe(Path::new("/usr/local/bin/rustkube (deleted)"), bin));
        assert!(!is_exe(Path::new("/usr/local/bin/k3s"), bin));
        let rt = [PathBuf::from("/sys/fs/cgroup/rustkube")];
        assert!(in_cgroups("0::/rustkube/rk-managed-1-a/pod/c\n", &rt));
        assert!(!in_cgroups("0::/rustkube-other/x\n", &rt));
        assert!(!in_cgroups("0::/user.slice\n", &rt));
        // F-324: removing the agent spares the voter's unit (and the
        // reverse): its processes are never signalled.
        let voter = super::super::Staying {
            cgroups: vec![
                PathBuf::from("/sys/fs/cgroup/rustkube"),
                PathBuf::from("/sys/fs/cgroup/system.slice/rustkube.service"),
            ],
            ..super::super::Staying::default()
        };
        let mut agent_only = Layout::defaults();
        agent_only.scope(super::super::Role::Agent, Some(&voter));
        let spared = agent_only.spared_cgroups();
        assert!(in_cgroups("0::/system.slice/rustkube.service\n", &spared));
        assert!(in_cgroups("0::/rustkube/rk-managed-1-a/pod/c\n", &spared));
        let agent = super::super::Staying {
            cgroups: vec![
                PathBuf::from("/sys/fs/cgroup/rustkube-agent"),
                PathBuf::from("/sys/fs/cgroup/system.slice/rustkube-agent.service"),
                PathBuf::from("/sys/fs/cgroup/system.slice/rustkube-agent-rt.service"),
            ],
            ..super::super::Staying::default()
        };
        let mut server_only = Layout::defaults();
        server_only.scope(super::super::Role::Server, Some(&agent));
        let spared = server_only.spared_cgroups();
        assert!(in_cgroups(
            "0::/system.slice/rustkube-agent.service\n",
            &spared
        ));
        assert!(in_cgroups("0::/rustkube-agent/pod-u1/c\n", &spared));
        assert!(!in_cgroups("0::/system.slice/rustkube.service\n", &spared));
    }

    #[test]
    fn aliases_are_only_links_to_the_binary_and_the_marked_script() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let bin = d.join("rustkube");
        std::fs::write(&bin, b"\x7fELF").unwrap();
        std::os::unix::fs::symlink("rustkube", d.join("rustkube-ctl")).unwrap();
        std::fs::hard_link(&bin, d.join("rustkube-rt")).unwrap();
        // Same name, but somebody else's file / link: kept.
        std::fs::write(d.join("rustkube-anchor"), b"other").unwrap();
        std::os::unix::fs::symlink("/usr/bin/true", d.join("rustkube-launch")).unwrap();
        std::fs::write(
            d.join(UNINSTALL_SCRIPT),
            format!("#!/bin/sh\n{UNINSTALL_SCRIPT_MARKER}\nexec rustkube uninstall \"$@\"\n"),
        )
        .unwrap();
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let h = Handles::open(&[d.to_path_buf()], &mountinfo).unwrap();
        let mut got = our_aliases(&h, &bin);
        got.sort();
        assert_eq!(
            got,
            [
                d.join("rustkube-ctl"),
                d.join("rustkube-rt"),
                d.join(UNINSTALL_SCRIPT),
            ]
        );
        std::fs::write(d.join(UNINSTALL_SCRIPT), "#!/bin/sh\necho mine\n").unwrap();
        assert!(!our_aliases(&h, &bin).contains(&d.join(UNINSTALL_SCRIPT)));
    }

    #[test]
    fn walk_lists_parents_first_without_following_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rustkube");
        std::fs::create_dir_all(root.join("rk-managed-1-a/pod/c")).unwrap();
        std::os::unix::fs::symlink("/etc", root.join("link")).unwrap();
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let roots = [root.clone(), tmp.path().join("missing")];
        let h = Handles::open(&roots, &mountinfo).unwrap();
        let (mut out, mut skipped) = (Vec::new(), Vec::new());
        h.walk(&root, &mut out, &mut skipped);
        assert_eq!(
            out,
            [
                root.clone(),
                root.join("rk-managed-1-a"),
                root.join("rk-managed-1-a/pod"),
                root.join("rk-managed-1-a/pod/c"),
            ]
        );
        assert!(skipped.is_empty(), "{skipped:?}");
        let mut none = Vec::new();
        h.walk(&tmp.path().join("missing"), &mut none, &mut skipped);
        assert!(none.is_empty() && skipped.is_empty());
    }
}
