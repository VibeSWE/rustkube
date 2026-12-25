//! iSCSI sessions and their disks for [`crate::volumes_iscsi`] (upstream
//! `pkg/volume/iscsi/iscsi_util.go`).
//!
//! `iscsiadm` (open-iscsi, on the node) logs in and out; everything else is
//! read from sysfs: which sessions exist, and which disk a session gives a
//! LUN. Udev's `/dev/disk/by-path` links are not needed.
//!
//! * A session is logged in with `node.session.scan=manual` and only the
//!   wanted LUN is scanned, so the node never holds a disk no pod asked for.
//! * Only sessions this kubelet logged in are ever ended. Each has a record
//!   (`Sessions::records`) written before the login. A session the
//!   administrator made (the node may boot from it) is used, and left alone.
//! * Callers hold the target's lock (`crate::volumes_iscsi_mount`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::csi_claim::CsiSecrets;
use crate::error::{Error, ErrorKind, Result, err};
use crate::volumes_iscsi::{IscsiVolume, with_port};
use crate::volumes_local::command_output_with_timeout;

/// Bound on one `iscsiadm` run: a dead portal must not hold a pod's setup.
const ISCSIADM_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a scanned disk may take to appear (upstream
/// `deviceDiscoveryTimeout`).
const DISK_TIMEOUT: Duration = Duration::from_secs(30);
/// How long multipathd may take to claim several paths (upstream
/// `multipathDeviceTimeout`).
const MULTIPATH_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a disk may stay in use after its last mount went away.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(100);

/// `iscsiadm` exit codes that mean "already gone": `ISCSI_ERR_SESS_NOT_FOUND`
/// and `ISCSI_ERR_NO_OBJS_FOUND`.
const GONE: [i32; 2] = [2, 21];
/// `ISCSI_ERR_SESS_EXISTS`.
const SESSION_EXISTS: i32 = 15;

const DISCOVERY_CHAP: [&str; 4] = [
    "discovery.sendtargets.auth.username",
    "discovery.sendtargets.auth.password",
    "discovery.sendtargets.auth.username_in",
    "discovery.sendtargets.auth.password_in",
];
const SESSION_CHAP: [&str; 4] = [
    "node.session.auth.username",
    "node.session.auth.password",
    "node.session.auth.username_in",
    "node.session.auth.password_in",
];

fn session_err(what: impl Into<String>) -> Error {
    err(ErrorKind::Volume, what.into())
}

/// A LUN and the way to it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) portals: Vec<String>,
    pub(crate) iqn: String,
    pub(crate) lun: i32,
    /// The configured interface.
    pub(crate) iface: String,
    /// `initiatorName` (empty: the node's own).
    pub(crate) initiator: String,
}

impl Target {
    pub(crate) fn of(iv: &IscsiVolume) -> Self {
        Self {
            portals: iv.portals.clone(),
            iqn: iv.iqn.clone(),
            lun: iv.lun,
            iface: iv.iface.clone(),
            initiator: iv.initiator.clone(),
        }
    }

    pub(crate) fn same_disk(&self, other: &Self) -> bool {
        self.iqn == other.iqn && self.lun == other.lun
    }

    /// The interface sessions are made through: a copy of `iface` with its
    /// own initiator name when the volume sets one.
    fn session_iface(&self) -> String {
        if self.initiator.is_empty() {
            return self.iface.clone();
        }
        let id = crate::runtime::fnv1a64(&[self.iface.as_bytes(), self.initiator.as_bytes()]);
        format!("rustkube-{id:016x}")
    }
}

/// The credentials to log in with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Chap<'a> {
    pub(crate) discovery: bool,
    pub(crate) session: bool,
    pub(crate) secrets: &'a CsiSecrets,
    pub(crate) missing: &'a str,
}

/// Result of one `iscsiadm` run.
#[derive(Clone, Debug, Default)]
pub(crate) struct Ran {
    pub(crate) code: i32,
    pub(crate) text: String,
}

/// The node as this module sees it, replaced by a fake in unit tests.
pub(crate) trait Node {
    /// sysfs mount point.
    fn sys(&self) -> &Path;
    /// Directory of the device nodes.
    fn dev(&self) -> &Path;
    /// Runs `iscsiadm`.
    fn iscsiadm(&self, args: &[&str]) -> io::Result<Ran>;
    /// Whether `path` is a disk that can be opened.
    fn is_disk(&self, path: &Path) -> bool;
    /// Writes a sysfs attribute.
    fn write(&self, path: &Path, value: &str) -> io::Result<()>;
    /// Waits for the last user of a disk to go, and flushes it.
    fn settle(&self, disk: &Path);
    /// Removes an unused multipath map.
    fn flush_multipath(&self, map: &Path);
    /// Waits one poll interval.
    fn pause(&self) {
        std::thread::sleep(POLL);
    }
}

/// The real node.
pub(crate) struct KernelNode;

impl Node for KernelNode {
    fn sys(&self) -> &Path {
        Path::new("/sys")
    }

    fn dev(&self) -> &Path {
        Path::new("/dev")
    }

    fn iscsiadm(&self, args: &[&str]) -> io::Result<Ran> {
        let out =
            command_output_with_timeout(Command::new("iscsiadm").args(args), ISCSIADM_TIMEOUT)?;
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok(Ran {
            code: out.status.code().unwrap_or(-1),
            text,
        })
    }

    fn is_disk(&self, path: &Path) -> bool {
        use std::os::unix::fs::FileTypeExt as _;
        // The node of a new disk appears before the kernel lets it be opened.
        fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
            && fs::File::open(path).is_ok()
    }

    fn write(&self, path: &Path, value: &str) -> io::Result<()> {
        use std::io::Write as _;
        fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .write_all(value.as_bytes())
    }

    fn settle(&self, disk: &Path) {
        use rk_mount::rustix::fs::{Mode, OFlags, fsync, open};
        let deadline = Instant::now() + BUSY_TIMEOUT;
        // The kernel refuses an exclusive open while the disk is mounted.
        while open(
            disk,
            OFlags::RDONLY | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .is_err()
            && self.is_disk(disk)
            && Instant::now() < deadline
        {
            self.pause();
        }
        let flushed = open(disk, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).and_then(fsync);
        if let Err(e) = flushed {
            warn_not_flushed(disk, &e.into());
        }
    }

    fn flush_multipath(&self, map: &Path) {
        drop(command_output_with_timeout(
            Command::new("multipath").arg("-f").arg(map),
            BUSY_TIMEOUT,
        ));
    }
}

#[cold]
#[allow(clippy::print_stderr)]
pub(crate) fn warn_not_flushed(disk: &Path, e: &io::Error) {
    eprintln!(
        "iscsi_disk_not_flushed disk={} error={e:?} note=\"the disk is removed anyway\"",
        disk.display()
    );
}

/// A logged-in session, from `/sys/class/iscsi_session`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Session {
    portal: String,
    iqn: String,
    iface: String,
    /// The session's directory in the device tree.
    dir: PathBuf,
    /// Its SCSI host (`host3`).
    host: String,
}

fn attr(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

/// Directory entry names; none for a directory that is not there.
fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect();
    out.sort_unstable();
    out
}

fn read_session(sys: &Path, name: &str) -> Option<Session> {
    let class = sys.join("class/iscsi_session").join(name);
    let id = name.strip_prefix("session")?;
    let conn = sys
        .join("class/iscsi_connection")
        .join(format!("connection{id}:0"));
    let address = attr(&conn.join("persistent_address"))?;
    let port = attr(&conn.join("persistent_port"))?;
    let portal = if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    };
    // PERF-ALLOW(unpinned-fs-confinement): follows sysfs's own link, no path check.
    let dir = fs::canonicalize(class.join("device")).ok()?;
    let host = dir.parent()?.file_name()?.to_str()?.to_owned();
    Some(Session {
        portal,
        iqn: attr(&class.join("targetname"))?,
        iface: attr(&class.join("ifacename")).unwrap_or_else(|| "default".to_owned()),
        dir,
        host,
    })
}

/// `portal` with an IPv6 address in its canonical form.
fn canonical(portal: &str) -> String {
    let portal = with_port(portal);
    portal
        .parse::<std::net::SocketAddr>()
        .map_or(portal, |a| a.to_string())
}

/// The disk (`sdb`) session `s` gives `lun`, once scanned.
fn disk_of(s: &Session, lun: i32) -> Option<String> {
    let lun = lun.to_string();
    for target in names(&s.dir) {
        if !target.starts_with("target") {
            continue;
        }
        let dir = s.dir.join(&target);
        for unit in names(&dir) {
            if unit.split(':').count() == 4 && unit.rsplit(':').next() == Some(lun.as_str()) {
                if let Some(disk) = names(&dir.join(&unit).join("block")).into_iter().next() {
                    return Some(disk);
                }
            }
        }
    }
    None
}

/// The multipath map (`dm-0`) holding `disk`.
fn multipath_of(sys: &Path, disk: &str) -> Option<String> {
    let block = sys.join("block");
    names(&block.join(disk).join("holders"))
        .into_iter()
        .find(|dm| {
            attr(&block.join(dm).join("dm/uuid")).is_some_and(|uuid| uuid.starts_with("mpath-"))
        })
}

/// The sessions of this node and the records of those the kubelet made.
pub(crate) struct Sessions<'a, N> {
    pub(crate) node: &'a N,
    /// Kubelet-owned directory with one file per session it logged in.
    pub(crate) records: PathBuf,
}

impl<N: Node> Sessions<'_, N> {
    fn all(&self) -> Vec<Session> {
        names(&self.node.sys().join("class/iscsi_session"))
            .iter()
            .filter_map(|n| read_session(self.node.sys(), n))
            .collect()
    }

    fn find(&self, t: &Target, portal: &str) -> Option<Session> {
        let (portal, iface) = (canonical(portal), t.session_iface());
        self.all()
            .into_iter()
            .find(|s| s.iqn == t.iqn && s.iface == iface && canonical(&s.portal) == portal)
    }

    /// Whether the target has a session now, through any portal.
    pub(crate) fn logged_in(&self, t: &Target) -> bool {
        t.portals.iter().any(|p| self.find(t, p).is_some())
    }

    fn record(&self, t: &Target, portal: &str) -> PathBuf {
        let id = crate::runtime::fnv1a64(&[
            canonical(portal).as_bytes(),
            t.iqn.as_bytes(),
            t.session_iface().as_bytes(),
        ]);
        self.records.join(format!("{id:016x}"))
    }

    /// Runs `iscsiadm` and accepts the exit codes in `also`.
    fn run(&self, what: &str, args: &[&str], also: &[i32]) -> Result<Ran> {
        let ran = self.node.iscsiadm(args).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                session_err(
                    "iSCSI volumes need open-iscsi on the node: iscsiadm was not found \
                     (install open-iscsi, or iscsi-initiator-utils on Fedora and RHEL)",
                )
            } else {
                session_err(format!("{what}: run iscsiadm: {e}"))
            }
        })?;
        if ran.code == 0 || also.contains(&ran.code) {
            return Ok(ran);
        }
        let text: String = ran.text.trim().chars().take(512).collect();
        Err(session_err(format!(
            "{what}: iscsiadm exited with {}: {text}",
            ran.code
        )))
    }

    /// Sets credentials. A failure names the key and never quotes output,
    /// which could repeat the value.
    fn set_chap(
        &self,
        base: &[&str],
        method: &str,
        keys: &[&str],
        secrets: &CsiSecrets,
    ) -> Result<()> {
        let mut args = base.to_vec();
        args.extend(["-o", "update", "-n", method, "-v", "CHAP"]);
        self.run("enable CHAP", &args, &[])?;
        for key in keys {
            let Some(value) = secrets.0.get(*key).filter(|v| !v.is_empty()) else {
                continue;
            };
            let mut args = base.to_vec();
            args.extend(["-o", "update", "-n", key, "-v", value]);
            let code = self.node.iscsiadm(&args).map_or(-1, |r| r.code);
            if code != 0 {
                return Err(session_err(format!(
                    "set {key}: iscsiadm exited with {code}"
                )));
            }
        }
        Ok(())
    }

    /// Creates the interface of a volume with its own initiator name.
    fn ensure_iface(&self, t: &Target) -> Result<()> {
        if t.initiator.is_empty() {
            return Ok(());
        }
        let name = t.session_iface();
        let shown = self.run(
            &format!("read iface {}", t.iface),
            &["-m", "iface", "-I", &t.iface, "-o", "show"],
            &[],
        )?;
        self.run(
            &format!("create iface {name}"),
            &["-m", "iface", "-I", &name, "-o", "new"],
            &[SESSION_EXISTS],
        )?;
        let set = |key: &str, value: &str| {
            self.run(
                &format!("set {key} of iface {name}"),
                &[
                    "-m", "iface", "-I", &name, "-o", "update", "-n", key, "-v", value,
                ],
                &[SESSION_EXISTS],
            )
        };
        for (key, value) in iface_settings(&shown.text) {
            set(key, value)?;
        }
        set("iface.initiatorname", &t.initiator).map(drop)
    }

    fn login(&self, t: &Target, portal: &str, chap: Chap<'_>) -> Result<()> {
        if (chap.discovery || chap.session) && !chap.missing.is_empty() {
            return Err(session_err(format!(
                "iSCSI target {}: CHAP credentials: {}",
                t.iqn, chap.missing
            )));
        }
        let iface = t.session_iface();
        let db = [
            "-m",
            "discoverydb",
            "-t",
            "sendtargets",
            "-p",
            portal,
            "-I",
            &iface,
        ];
        let with = |base: &[&str], more: &[&str]| -> Vec<String> {
            base.iter().chain(more).map(|s| (*s).to_owned()).collect()
        };
        let run = |what: &str, args: Vec<String>, also: &[i32]| {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            self.run(what, &args, also)
        };
        run(
            &format!("add portal {portal}"),
            with(&db, &["-o", "new"]),
            &[SESSION_EXISTS],
        )?;
        let discovered = if chap.discovery {
            self.set_chap(
                &db,
                "discovery.sendtargets.auth.authmethod",
                &DISCOVERY_CHAP,
                chap.secrets,
            )
        } else {
            Ok(())
        }
        .and_then(|()| {
            run(
                &format!("discover targets of {portal}"),
                with(&db, &["--discover"]),
                &[],
            )
        });
        if let Err(e) = discovered {
            drop(run("forget portal", with(&db, &["-o", "delete"]), &[]));
            return Err(e);
        }
        let node = ["-m", "node", "-p", portal, "-T", &t.iqn, "-I", &iface];
        let set = |key: &str, value: &str| {
            run(
                &format!("set {key} of {}", t.iqn),
                with(&node, &["-o", "update", "-n", key, "-v", value]),
                &[],
            )
        };
        // Without these the login still works; upstream only warns too.
        drop(set("node.session.scan", "manual"));
        drop(set("node.startup", "manual"));
        let logged_in = if chap.session {
            self.set_chap(
                &node,
                "node.session.auth.authmethod",
                &SESSION_CHAP,
                chap.secrets,
            )
        } else {
            Ok(())
        }
        .and_then(|()| {
            run(
                &format!("log in to {} at {portal}", t.iqn),
                with(&node, &["--login"]),
                &[SESSION_EXISTS],
            )
        });
        if let Err(e) = logged_in {
            drop(run("forget node", with(&node, &["-o", "delete"]), &[]));
            return Err(e);
        }
        Ok(())
    }

    /// The session for `portal`, logged in if there is none.
    fn ensure_session(&self, t: &Target, portal: &str, chap: Chap<'_>) -> Result<Session> {
        if let Some(s) = self.find(t, portal) {
            return Ok(s);
        }
        let record = self.record(t, portal);
        crate::volumes::create_kubelet_dirs(&self.records)
            .and_then(|()| fs::write(&record, t.iqn.as_bytes()))
            .map_err(|e| session_err(format!("record the session with {}: {e}", t.iqn)))?;
        self.ensure_iface(t)?;
        self.login(t, portal, chap)?;
        self.find(t, portal).ok_or_else(|| {
            session_err(format!(
                "logged in to {} at {portal}, but the kernel shows no such session",
                t.iqn
            ))
        })
    }

    /// Scans one LUN (iSCSI has one channel and one target per host).
    fn scan(&self, s: &Session, lun: i32) -> Result<()> {
        let path = self
            .node
            .sys()
            .join("class/scsi_host")
            .join(&s.host)
            .join("scan");
        self.node
            .write(&path, &format!("0 0 {lun}"))
            .map_err(|e| session_err(format!("scan {}: {e}", path.display())))
    }

    /// The disks of `sessions`, waited for until every session has one (or
    /// the time is up).
    fn wait_disks(&self, sessions: &[Session], lun: i32) -> Vec<String> {
        let deadline = Instant::now() + DISK_TIMEOUT;
        loop {
            let disks: Vec<String> = sessions
                .iter()
                .filter_map(|s| disk_of(s, lun))
                .filter(|d| self.node.is_disk(&self.node.dev().join(d)))
                .collect();
            if disks.len() == sessions.len() || Instant::now() >= deadline {
                return disks;
            }
            self.node.pause();
        }
    }

    /// Logs in where needed and returns the device node of the LUN: its
    /// multipath map if it has one, else its first disk.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] when no portal gives the LUN.
    pub(crate) fn attach(&self, t: &Target, chap: Chap<'_>) -> Result<PathBuf> {
        let mut sessions = Vec::with_capacity(t.portals.len());
        let mut last = None;
        for portal in &t.portals {
            let ready = self.ensure_session(t, portal, chap).and_then(|s| {
                if disk_of(&s, t.lun).is_none() {
                    self.scan(&s, t.lun)?;
                }
                Ok(s)
            });
            match ready {
                Ok(s) => sessions.push(s),
                Err(e) => last = Some(e),
            }
        }
        if sessions.is_empty() {
            return Err(last.unwrap_or_else(|| session_err("iSCSI volume has no portal")));
        }
        let disks = self.wait_disks(&sessions, t.lun);
        let Some(first) = disks.first() else {
            return Err(session_err(format!(
                "iSCSI target {} did not provide LUN {} within {} s",
                t.iqn,
                t.lun,
                DISK_TIMEOUT.as_secs()
            )));
        };
        let deadline = Instant::now() + MULTIPATH_TIMEOUT;
        loop {
            let map = disks
                .iter()
                .find_map(|d| multipath_of(self.node.sys(), d))
                .map(|dm| self.node.dev().join(dm));
            if let Some(map) = map {
                return Ok(map);
            }
            if disks.len() < 2 || Instant::now() >= deadline {
                return Ok(self.node.dev().join(first));
            }
            self.node.pause();
        }
    }

    /// Gives up `t`: removes its disk and ends its sessions, except what one
    /// of `others` (the targets still in use on this node) needs. The disk
    /// must no longer be mounted.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`]; the caller keeps its marker and tries again.
    pub(crate) fn detach(&self, t: &Target, others: &[Target]) -> Result<()> {
        let iface = t.session_iface();
        let disk_used = others.iter().any(|o| o.same_disk(t));
        let mine: Vec<&String> = t
            .portals
            .iter()
            .filter(|p| self.record(t, p).exists())
            .collect();
        if !disk_used {
            let disks: Vec<String> = mine
                .iter()
                .filter_map(|p| disk_of(&self.find(t, p)?, t.lun))
                .collect();
            self.remove_disks(&disks)?;
        }
        for portal in mine {
            let used = others.iter().any(|o| {
                o.iqn == t.iqn
                    && o.session_iface() == iface
                    && o.portals.iter().any(|p| canonical(p) == canonical(portal))
            });
            if !used {
                self.logout(t, portal, &iface)?;
            }
        }
        if !t.initiator.is_empty() && !others.iter().any(|o| o.session_iface() == iface) {
            drop(self.run(
                "delete iface",
                &["-m", "iface", "-I", &iface, "-o", "delete"],
                &GONE,
            ));
        }
        Ok(())
    }

    fn remove_disks(&self, disks: &[String]) -> Result<()> {
        let (sys, dev) = (self.node.sys(), self.node.dev());
        if let Some(map) = disks.iter().find_map(|d| multipath_of(sys, d)) {
            let map = dev.join(map);
            self.node.settle(&map);
            self.node.flush_multipath(&map);
        }
        for disk in disks {
            // A disk still in use after the wait can only be held by a mount
            // copied into another mount namespace. It goes away regardless:
            // another node may use the LUN next, and must be the only writer.
            self.node.settle(&dev.join(disk));
            let delete = sys.join("block").join(disk).join("device/delete");
            match self.node.write(&delete, "1") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(session_err(format!("remove iSCSI disk {disk}: {e}")));
                }
            }
        }
        Ok(())
    }

    fn logout(&self, t: &Target, portal: &str, iface: &str) -> Result<()> {
        let node = ["-m", "node", "-p", portal, "-T", &t.iqn, "-I", iface];
        let mut logout = node.to_vec();
        logout.push("--logout");
        let mut forget = node.to_vec();
        forget.extend(["-o", "delete"]);
        let ended = self
            .run(&format!("log out of {} at {portal}", t.iqn), &logout, &GONE)
            .and_then(|_| self.run(&format!("forget {} at {portal}", t.iqn), &forget, &GONE));
        // Nothing to end: the login failed, or open-iscsi is not installed.
        if self.find(t, portal).is_some() {
            ended?;
        }
        match fs::remove_file(self.record(t, portal)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(session_err(format!(
                "forget the session with {}: {e}",
                t.iqn
            ))),
            _ => Ok(()),
        }
    }
}

/// The settings `iscsiadm -m iface -o show` prints that a copy must have: all
/// that are set, except the name and the initiator name.
fn iface_settings(shown: &str) -> Vec<(&str, &str)> {
    shown
        .lines()
        .filter_map(|l| l.split_once(" = "))
        .map(|(k, v)| (k.trim(), v.trim()))
        .filter(|(k, v)| {
            k.starts_with("iface.")
                && !matches!(*k, "iface.iscsi_ifacename" | "iface.initiatorname")
                && !v.is_empty()
                && *v != "<empty>"
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    use super::*;

    /// An open-iscsi node on a directory tree: `--login` makes a session, a
    /// scan gives it a disk, `delete` and `--logout` undo them.
    pub(crate) struct FakeNode {
        root: tempfile::TempDir,
        sys: PathBuf,
        dev: PathBuf,
        next: Cell<u32>,
        /// Every `iscsiadm` command line.
        pub(crate) ran: RefCell<Vec<String>>,
        /// Fail commands containing this.
        pub(crate) fail: RefCell<Option<&'static str>>,
        /// Do not give scanned LUNs a disk.
        no_disk: Cell<bool>,
    }

    impl FakeNode {
        pub(crate) fn new() -> Self {
            let root = tempfile::tempdir().expect("tempdir");
            let (sys, dev) = (root.path().join("sys"), root.path().join("dev"));
            fs::create_dir_all(&dev).expect("dev");
            fs::create_dir_all(sys.join("block")).expect("sys");
            Self {
                root,
                sys,
                dev,
                next: Cell::new(1),
                ran: RefCell::default(),
                fail: RefCell::default(),
                no_disk: Cell::new(false),
            }
        }

        pub(crate) fn sessions(&self) -> Sessions<'_, Self> {
            Sessions {
                node: self,
                records: self.root.path().join("records"),
            }
        }

        /// Session directories and disks the node has now.
        pub(crate) fn state(&self) -> (usize, Vec<String>) {
            (
                names(&self.sys.join("class/iscsi_session")).len(),
                names(&self.dev),
            )
        }

        /// Every session and disk is gone.
        pub(crate) fn reboot(&self) {
            fs::remove_dir_all(&self.sys).expect("sys");
            fs::create_dir_all(self.sys.join("block")).expect("sys");
            fs::remove_dir_all(&self.dev).expect("dev");
            fs::create_dir_all(&self.dev).expect("dev");
        }

        pub(crate) fn count(&self, what: &str) -> usize {
            self.ran
                .borrow()
                .iter()
                .filter(|c| c.contains(what))
                .count()
        }

        pub(crate) fn log_in(&self, portal: &str, iqn: &str, iface: &str) {
            let id = self.next.replace(self.next.get() + 1);
            let dir = self
                .sys
                .join(format!("devices/platform/host{id}/session{id}"));
            let class = self.sys.join(format!("class/iscsi_session/session{id}"));
            let conn = self
                .sys
                .join(format!("class/iscsi_connection/connection{id}:0"));
            let host = self.sys.join(format!("class/scsi_host/host{id}"));
            for d in [&dir, &class, &conn, &host] {
                fs::create_dir_all(d).expect("mkdir");
            }
            std::os::unix::fs::symlink(&dir, class.join("device")).expect("link");
            let (address, port) = portal.rsplit_once(':').expect("port");
            for (path, value) in [
                (class.join("targetname"), iqn),
                (class.join("ifacename"), iface),
                (
                    conn.join("persistent_address"),
                    address.trim_matches(['[', ']']),
                ),
                (conn.join("persistent_port"), port),
                (host.join("scan"), ""),
            ] {
                fs::write(path, format!("{value}\n")).expect("attr");
            }
        }

        fn log_out(&self, portal: &str, iqn: &str) {
            for name in names(&self.sys.join("class/iscsi_session")) {
                let Some(s) = read_session(&self.sys, &name) else {
                    continue;
                };
                if s.portal == portal && s.iqn == iqn {
                    fs::remove_dir_all(self.sys.join("class/iscsi_session").join(&name))
                        .expect("logout");
                }
            }
        }

        fn value<'a>(args: &[&'a str], flag: &str) -> &'a str {
            args.iter()
                .position(|a| *a == flag)
                .and_then(|i| args.get(i + 1).copied())
                .unwrap_or_default()
        }
    }

    impl Node for FakeNode {
        fn sys(&self) -> &Path {
            &self.sys
        }
        fn dev(&self) -> &Path {
            &self.dev
        }
        fn iscsiadm(&self, args: &[&str]) -> io::Result<Ran> {
            let line = args.join(" ");
            let failed = self.fail.borrow().is_some_and(|f| line.contains(f));
            self.ran.borrow_mut().push(line);
            if failed {
                return Ok(Ran {
                    code: 8,
                    text: "injected".to_owned(),
                });
            }
            let (portal, iqn) = (Self::value(args, "-p"), Self::value(args, "-T"));
            if args.contains(&"--login") {
                self.log_in(portal, iqn, Self::value(args, "-I"));
            } else if args.contains(&"--logout") {
                self.log_out(portal, iqn);
            }
            let shown = args.contains(&"show");
            Ok(Ran {
                code: 0,
                text: if shown {
                    "# BEGIN RECORD 2.1.9\niface.iscsi_ifacename = default\n\
                     iface.net_ifacename = <empty>\niface.transport_name = tcp\n\
                     iface.initiatorname = <empty>\n# END RECORD\n"
                        .to_owned()
                } else {
                    String::new()
                },
            })
        }
        fn is_disk(&self, path: &Path) -> bool {
            path.exists()
        }
        fn write(&self, path: &Path, value: &str) -> io::Result<()> {
            if path.ends_with("scan") {
                if self.no_disk.get() {
                    return Ok(());
                }
                let host = path.parent().and_then(Path::file_name).expect("host");
                let id = host
                    .to_str()
                    .and_then(|h| h.strip_prefix("host"))
                    .expect("host id");
                let lun = value.rsplit(' ').next().expect("lun");
                let disk = format!("sd{id}l{lun}");
                let unit = self.sys.join(format!(
                    "devices/platform/host{id}/session{id}/target{id}:0:0/{id}:0:0:{lun}"
                ));
                fs::create_dir_all(unit.join("block").join(&disk))?;
                fs::create_dir_all(self.sys.join("block").join(&disk))?;
                std::os::unix::fs::symlink(
                    &unit,
                    self.sys.join("block").join(&disk).join("device"),
                )?;
                fs::write(unit.join("delete"), "")?;
                return fs::write(self.dev.join(&disk), "");
            }
            if path.ends_with("device/delete") {
                let block = path.parent().and_then(Path::parent).expect("block");
                let unit = fs::canonicalize(block.join("device"))?;
                fs::remove_file(self.dev.join(block.file_name().expect("disk")))?;
                fs::remove_dir_all(block)?;
                return fs::remove_dir_all(unit);
            }
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn settle(&self, _disk: &Path) {}
        fn flush_multipath(&self, _map: &Path) {}
        fn pause(&self) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub(crate) fn target(lun: i32) -> Target {
        Target {
            portals: vec!["10.0.0.1:3260".to_owned()],
            iqn: "iqn.2003-01.io.k8s:e2e.volume-1".to_owned(),
            lun,
            iface: "default".to_owned(),
            initiator: String::new(),
        }
    }

    pub(crate) fn no_chap(secrets: &CsiSecrets) -> Chap<'_> {
        Chap {
            discovery: false,
            session: false,
            secrets,
            missing: "",
        }
    }

    #[test]
    fn two_luns_share_a_session_that_ends_with_the_last() {
        let node = FakeNode::new();
        let s = node.sessions();
        let none = CsiSecrets::default();
        let (one, two) = (target(0), target(1));
        let a = s.attach(&one, no_chap(&none)).expect("first");
        let b = s.attach(&two, no_chap(&none)).expect("second");
        assert_ne!(a, b);
        assert_eq!(s.attach(&one, no_chap(&none)).expect("again"), a);
        assert_eq!(node.count("--login"), 1);

        s.detach(&one, std::slice::from_ref(&two)).expect("detach");
        assert_eq!(node.state(), (1, vec!["sd1l1".to_owned()]));
        assert_eq!(node.count("--logout"), 0);
        s.detach(&two, &[]).expect("detach last");
        assert_eq!(node.state(), (0, Vec::new()));
        assert_eq!(node.count("--logout"), 1);
        // Done twice (a kubelet that stopped in between) changes nothing.
        s.detach(&two, &[]).expect("idempotent");
        assert_eq!(node.count("--logout"), 1);
    }

    #[test]
    fn a_failed_login_never_blocks_the_teardown() {
        let node = FakeNode::new();
        let s = node.sessions();
        let none = CsiSecrets::default();
        let t = target(0);
        *node.fail.borrow_mut() = Some("-m");
        assert!(s.attach(&t, no_chap(&none)).is_err());
        s.detach(&t, &[]).expect("nothing to end");
        *node.fail.borrow_mut() = None;
        s.attach(&t, no_chap(&none)).expect("attach");
        *node.fail.borrow_mut() = Some("--logout");
        assert!(s.detach(&t, &[]).is_err(), "a live session is retried");
        *node.fail.borrow_mut() = None;
        s.detach(&t, &[]).expect("retry");
        assert_eq!(node.state(), (0, Vec::new()));
    }

    #[test]
    fn a_lun_used_by_another_pod_keeps_its_disk() {
        let node = FakeNode::new();
        let s = node.sessions();
        let none = CsiSecrets::default();
        let t = target(0);
        s.attach(&t, no_chap(&none)).expect("attach");
        s.detach(&t, std::slice::from_ref(&t)).expect("detach");
        assert_eq!(node.state(), (1, vec!["sd1l0".to_owned()]));
    }

    #[test]
    fn a_session_the_kubelet_did_not_make_is_used_and_left_alone() {
        let node = FakeNode::new();
        let s = node.sessions();
        let none = CsiSecrets::default();
        let t = target(0);
        node.log_in("10.0.0.1:3260", &t.iqn, "default");
        s.attach(&t, no_chap(&none)).expect("attach");
        assert_eq!(node.count("--login"), 0);
        s.detach(&t, &[]).expect("detach");
        assert_eq!(node.state(), (1, vec!["sd1l0".to_owned()]));
        assert_eq!(node.count("--logout"), 0);
    }

    #[test]
    fn one_dead_portal_of_two_still_attaches() {
        let node = FakeNode::new();
        let s = node.sessions();
        let none = CsiSecrets::default();
        let mut t = target(0);
        t.portals.insert(0, "10.0.0.9:3260".to_owned());
        *node.fail.borrow_mut() = Some("10.0.0.9:3260 -I default --discover");
        let disk = s.attach(&t, no_chap(&none)).expect("one portal is enough");
        assert!(disk.ends_with("sd1l0"));
        *node.fail.borrow_mut() = None;
        s.detach(&t, &[]).expect("detach");
        assert_eq!(node.state(), (0, Vec::new()));

        *node.fail.borrow_mut() = Some("--discover");
        let e = s.attach(&t, no_chap(&none)).expect_err("no portal answers");
        assert!(e.detail().contains("injected"), "{e}");
    }

    #[test]
    fn credentials_are_set_before_the_login_and_never_reported() {
        let node = FakeNode::new();
        let s = node.sessions();
        let secrets = CsiSecrets(BTreeMap::from([
            ("node.session.auth.username".to_owned(), "user".to_owned()),
            (
                "node.session.auth.password".to_owned(),
                "hunter2".to_owned(),
            ),
        ]));
        let chap = Chap {
            discovery: false,
            session: true,
            secrets: &secrets,
            missing: "",
        };
        let t = target(0);
        *node.fail.borrow_mut() = Some("auth.password ");
        let e = s.attach(&t, chap).expect_err("injected");
        assert!(
            e.detail().contains("node.session.auth.password") && !e.detail().contains("hunter2"),
            "{e}"
        );
        *node.fail.borrow_mut() = None;
        node.ran.borrow_mut().clear();
        s.attach(&t, chap).expect("attach");
        let at = |what: &str| {
            node.ran
                .borrow()
                .iter()
                .position(|c| c.contains(what))
                .unwrap_or_else(|| panic!("{what} was not run"))
        };
        assert!(at("auth.password -v hunter2") < at("--login"));
        assert!(at("node.session.scan -v manual") < at("--login"));

        let missing = Chap {
            missing: "secret not found",
            ..chap
        };
        s.attach(&t, missing).expect("a session in use needs none");
        s.detach(&t, &[]).expect("detach");
        assert!(s.attach(&t, missing).is_err(), "a new login does");
    }

    #[test]
    fn an_initiator_name_gets_its_own_interface() {
        let node = FakeNode::new();
        let s = node.sessions();
        let none = CsiSecrets::default();
        let mut t = target(0);
        t.initiator = "iqn.2026-01.io.example:pod".to_owned();
        let iface = t.session_iface();
        assert_ne!(iface, "default");
        s.attach(&t, no_chap(&none)).expect("attach");
        assert_eq!(node.count(&format!("-I {iface} --login")), 1);
        assert_eq!(node.count("iface.transport_name -v tcp"), 1);
        assert_eq!(node.count("<empty>"), 0);
        s.detach(&t, &[]).expect("detach");
        assert_eq!(node.count(&format!("-m iface -I {iface} -o delete")), 1);
    }

    #[test]
    fn a_multipath_map_wins_over_its_disks() {
        let node = FakeNode::new();
        let s = node.sessions();
        let none = CsiSecrets::default();
        let t = target(0);
        s.attach(&t, no_chap(&none)).expect("attach");
        let block = node.sys.join("block");
        fs::create_dir_all(block.join("sd1l0/holders/dm-3")).expect("holder");
        fs::create_dir_all(block.join("dm-3/dm")).expect("dm");
        fs::write(block.join("dm-3/dm/uuid"), "LVM-1\n").expect("uuid");
        let disk = s.attach(&t, no_chap(&none)).expect("LVM is no multipath");
        assert!(disk.ends_with("sd1l0"));
        fs::write(block.join("dm-3/dm/uuid"), "mpath-36001\n").expect("uuid");
        let map = s.attach(&t, no_chap(&none)).expect("map");
        assert!(map.ends_with("dm-3"));
    }

    #[test]
    fn ipv6_portals_match_however_they_are_written() {
        let node = FakeNode::new();
        let s = node.sessions();
        node.log_in("[fd00:0:0::1]:3260", &target(0).iqn, "default");
        let mut t = target(0);
        t.portals = vec!["[fd00::1]:3260".to_owned()];
        assert!(s.find(&t, &t.portals[0]).is_some());
        assert!(s.find(&t, "[fd00::2]:3260").is_none());
    }
}
