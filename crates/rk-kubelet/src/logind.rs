//! systemd-logind as a [`ShutdownSource`] (upstream `nodeshutdown/systemd`).
//!
//! A deliberately minimal, blocking D-Bus client (no `zbus` / `dbus-rs`: the
//! kubelet needs five method calls and one signal, and the wire format of
//! that subset is ~300 lines) on dedicated threads:
//!
//! - on arm: read `InhibitDelayMaxUSec`; when it is below the requested
//!   delay, write `/etc/systemd/logind.conf.d/99-rustkube.conf` and make
//!   logind reload it (`KillUnit(systemd-logind.service, main, SIGHUP)`, as
//!   upstream); subscribe to `PrepareForShutdown` (`AddMatch`) BEFORE taking
//!   the `delay` lock (`Inhibit("shutdown", …, "delay")`, an fd passed over
//!   `SCM_RIGHTS`) so no announcement can be missed; with
//!   [`LogindOptions::sleep`] also `PrepareForSleep`, under one
//!   `shutdown:sleep` lock;
//! - a watcher thread turns each `PrepareForShutdown(b)` into a channel
//!   message — only when the signal's sender runs as root
//!   (`GetConnectionUnixUser`): an unprivileged bus client cannot fake a
//!   shutdown and drain the node (root may: `busctl emit` simulates one).
//!
//! No system bus (containers, nspawn venues), no logind, or a refused lock:
//! [`ShutdownSource::inhibit`] fails and the feature is off.

use std::collections::HashMap;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::node_shutdown::{BoxFuture, HostEvent, InhibitLock, ShutdownSource};

mod dbus;

use dbus::{Arg, Conn, Message, SIGNAL, is_timeout};

const DEFAULT_SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
const LOGIN1: &str = "org.freedesktop.login1";
const LOGIN1_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const MATCH_RULE: &str = "type='signal',interface='org.freedesktop.login1.Manager',\
                          member='PrepareForShutdown',path='/org/freedesktop/login1'";
const SLEEP_MATCH_RULE: &str = "type='signal',interface='org.freedesktop.login1.Manager',\
                                member='PrepareForSleep',path='/org/freedesktop/login1'";

const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Watcher read timeout (how soon it notices its consumer is gone).
const WATCH_POLL: Duration = Duration::from_secs(2);

/// Where the `InhibitDelayMaxSec` drop-in is written.
pub const DROPIN_DIR: &str = "/etc/systemd/logind.conf.d";
/// The drop-in's file name.
pub const DROPIN_NAME: &str = "99-rustkube.conf";
/// Systemd runtime and vendor drop-in directories searched alongside
/// [`DROPIN_DIR`] (systemd precedence order: `/etc`, `/run`, `/usr/lib`,
/// `/lib` for same-named files; lexically later filenames win across all
/// directories).
const EXTRA_DROPIN_DIRS: &[&str] = &[
    "/run/systemd/logind.conf.d",
    "/usr/lib/systemd/logind.conf.d",
    "/lib/systemd/logind.conf.d",
];
/// Part of [`STOP_RESERVE`]: the drain's own overhead past the groups'
/// graces, and the lock release.
pub const DRAIN_SLACK: Duration = Duration::from_secs(5);
/// Part of [`STOP_RESERVE`]: a server that owns its runtime tears every pod
/// down after the drain (CNI `DEL`, netns unpin, overlay unmount — pod after
/// pod, each runtime probe bounded by
/// [`crate::manager::SHUTDOWN_RUNTIME_PROBE_TIMEOUT`]) before it stops that
/// runtime.
pub const POD_TEARDOWN_ALLOWANCE: Duration = Duration::from_secs(30);
/// Part of [`STOP_RESERVE`]: an HA leader's step-down plus the bounded stop
/// of an embedder-owned runtime (`SIGTERM` grace, then `SIGKILL`
/// confirmation). `rustkube-server-single` asserts at compile time that its
/// own bounds fit.
pub const RUNTIME_STOP_ALLOWANCE: Duration = Duration::from_secs(20);
/// Added to the pods' budget in the requested logind delay (F-181, Savant
/// S-23): the embedder's orderly stop after the drain (a server tears its
/// pods down and stops its managed runtime) before the lock is released, so
/// logind's `InhibitDelayMaxSec` never expires mid-teardown. Only a cap: an
/// embedder that releases right after the drain (the agent) or stops fast
/// releases the lock early and the host goes on at once.
pub const STOP_RESERVE: Duration = DRAIN_SLACK
    .saturating_add(POD_TEARDOWN_ALLOWANCE)
    .saturating_add(RUNTIME_STOP_ALLOWANCE);

// ---------------------------------------------------------------------------
// logind
// ---------------------------------------------------------------------------

/// The `unix:path=` of a D-Bus address list.
fn parse_bus_address(a: &str) -> Option<PathBuf> {
    a.split(';').find_map(|t| {
        t.strip_prefix("unix:")?
            .split(',')
            .find_map(|kv| kv.strip_prefix("path="))
            .map(PathBuf::from)
    })
}

/// The system bus socket (`DBUS_SYSTEM_BUS_ADDRESS`, else the default).
#[must_use]
pub fn system_bus() -> PathBuf {
    std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
        .ok()
        .and_then(|a| parse_bus_address(&a))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SYSTEM_BUS))
}

/// The drop-in raising logind's `InhibitDelayMaxSec` to `delay`.
#[must_use]
pub fn dropin_contents(delay: Duration) -> String {
    format!(
        "# Written by rustkube for graceful node shutdown (--shutdown-grace-period):\n\
         # logind lets a shutdown wait this long for the node's pods to stop.\n\
         [Login]\n\
         InhibitDelayMaxSec={}\n",
        delay.as_secs()
    )
}

/// Writes the drop-in durably (temp file + `fsync` + atomic rename + dir
/// `fsync`); `false` when it was already current.
fn write_dropin(dir: &Path, delay: Duration) -> io::Result<bool> {
    let path = dir.join(DROPIN_NAME);
    let want = dropin_contents(delay);
    if std::fs::read_to_string(&path).ok().as_deref() == Some(want.as_str()) {
        return Ok(false);
    }
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{DROPIN_NAME}.tmp"));
    let write_res = (|| -> io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, want.as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        drop(std::fs::remove_file(&tmp));
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, &path) {
        drop(std::fs::remove_file(&tmp));
        return Err(e);
    }
    std::fs::File::open(dir)?.sync_all()?;
    Ok(true)
}

fn inhibit_delay_max(c: &mut Conn) -> Result<Duration, String> {
    let m = c.call(
        LOGIN1,
        LOGIN1_PATH,
        PROPERTIES,
        "Get",
        &[Arg::Str(MANAGER), Arg::Str("InhibitDelayMaxUSec")],
    )?;
    Ok(Duration::from_micros(m.variant_u64()?))
}

/// Upstream `ReloadLogindConf`: SIGHUP to logind's main process.
fn reload_logind(c: &mut Conn) -> Result<(), String> {
    c.call(
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "KillUnit",
        &[
            Arg::Str("systemd-logind.service"),
            Arg::Str("main"),
            Arg::I32(1),
        ],
    )
    .map(drop)
}

/// One drop-in file that sets `InhibitDelayMaxSec` under `[Login]` and sorts
/// lexically after [`DROPIN_NAME`], overriding it under systemd's drop-in
/// merge order.
#[derive(Clone, Debug, Eq, PartialEq)]
struct OverridingDropin {
    /// Full path of the winning drop-in file.
    path: PathBuf,
    /// File name (used in lexical merge order).
    name: String,
    /// Raw value assigned to `InhibitDelayMaxSec=`.
    value: String,
    /// `true` when the file lives in the administrator `/etc` drop-in
    /// directory (`opts.dropin_dir`), `false` for vendor/runtime directories
    /// (`/run`, `/usr/lib`, `/lib`).
    is_admin: bool,
}

/// Extracts the last `InhibitDelayMaxSec=` value set in a `[Login]` section
/// of a systemd INI config file (`None` when absent or reset to empty).
fn parse_inhibit_delay_max_sec(contents: &str) -> Option<String> {
    let mut in_login = false;
    let mut last: Option<String> = None;
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_login = line == "[Login]";
            continue;
        }
        if !in_login {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "InhibitDelayMaxSec" {
                let v = v.trim();
                last = if v.is_empty() {
                    None
                } else {
                    Some(v.to_owned())
                };
            }
        }
    }
    last
}

/// Scans `dirs` (in systemd precedence order: index 0 is the administrator
/// `/etc` directory, later entries are `/run`, `/usr/lib`, `/lib`) for `.conf`
/// drop-ins that sort lexically after `dropin_name` and set
/// `InhibitDelayMaxSec` in `[Login]`.
///
/// Mirrors systemd's drop-in merge rules:
/// * Same filename in an earlier directory shadows later directories (so an
///   empty or overriding `/etc/.../foo.conf` shadows `/usr/lib/.../foo.conf`).
/// * Across distinct filenames, systemd merges in strict ASCII lexical order
///   of the filename, so any filename `> dropin_name` overrides `dropin_name`
///   even if it comes from `/usr/lib` (e.g. Ubuntu 24.04's
///   `/usr/lib/systemd/logind.conf.d/unattended-upgrades-logind-maxdelay.conf`).
fn find_overriding_dropins(dirs: &[&Path], dropin_name: &str) -> Vec<OverridingDropin> {
    use std::collections::BTreeMap;

    // `filename -> (winning_path, is_admin)` keeping the highest-precedence dir.
    let mut winners: BTreeMap<String, (PathBuf, bool)> = BTreeMap::new();
    for (idx, dir) in dirs.iter().enumerate() {
        let is_admin = idx == 0;
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if !name.ends_with(".conf") || name.as_str() <= dropin_name {
                continue;
            }
            winners
                .entry(name)
                .or_insert_with(|| (entry.path(), is_admin));
        }
    }
    let mut overrides = Vec::new();
    for (name, (path, is_admin)) in winners {
        let Ok(contents) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Some(value) = parse_inhibit_delay_max_sec(&contents) {
            overrides.push(OverridingDropin {
                path,
                name,
                value,
                is_admin,
            });
        }
    }
    overrides
}

/// Formats the warning when logind did not apply `want` from `dropin`,
/// surfacing any lexically-later drop-in that overrides `InhibitDelayMaxSec`
/// while distinguishing explicit administrator settings from vendor drop-ins.
fn format_not_applied_warning(
    want: Duration,
    cur: Duration,
    dropin: &Path,
    dropin_dir: &Path,
    extra_dirs: &[&Path],
) -> String {
    let mut dirs = Vec::with_capacity(1 + extra_dirs.len());
    dirs.push(dropin_dir);
    dirs.extend_from_slice(extra_dirs);
    let overrides = find_overriding_dropins(&dirs, DROPIN_NAME);
    let Some(winner) = overrides.last() else {
        return format!(
            "WARNING: logind did not apply InhibitDelayMaxSec={}s from {}: shutdowns wait at most {}s",
            want.as_secs(),
            dropin.display(),
            cur.as_secs()
        );
    };
    if winner.is_admin {
        format!(
            "WARNING: logind did not apply InhibitDelayMaxSec={}s from {} because administrator \
             drop-in {} sets InhibitDelayMaxSec={} (respected): shutdowns wait at most {}s; raise \
             or remove InhibitDelayMaxSec in {} if you want RustKube's full shutdown grace",
            want.as_secs(),
            dropin.display(),
            winner.path.display(),
            winner.value,
            cur.as_secs(),
            winner.path.display(),
        )
    } else {
        let shadow = dropin_dir.join(&winner.name);
        format!(
            "WARNING: logind did not apply InhibitDelayMaxSec={}s from {} because vendor drop-in \
             {} sets InhibitDelayMaxSec={} and sorts lexically after {}: shutdowns wait at most \
             {}s; override it by adding a lexically later drop-in (e.g. {}/zz-rustkube.conf) or \
             shadowing {} with [Login]\\nInhibitDelayMaxSec={} and reloading systemd-logind",
            want.as_secs(),
            dropin.display(),
            winner.path.display(),
            winner.value,
            DROPIN_NAME,
            cur.as_secs(),
            dropin_dir.display(),
            shadow.display(),
            want.as_secs(),
        )
    }
}

/// Makes logind's `InhibitDelayMaxSec` at least `opts.delay` when it can;
/// returns a detail for logs (a shortfall is reported, not fatal: logind
/// then cuts the delay short, as with upstream's misconfiguration).
fn ensure_delay(c: &mut Conn, opts: &LogindOptions) -> String {
    let want = opts.delay;
    let cur = match inhibit_delay_max(c) {
        Ok(d) => d,
        Err(e) => return format!("InhibitDelayMaxSec unknown: {e}"),
    };
    if cur >= want {
        return format!("InhibitDelayMaxSec={}s", cur.as_secs());
    }
    let dropin = opts.dropin_dir.join(DROPIN_NAME);
    if let Err(e) = write_dropin(&opts.dropin_dir, want) {
        return format!(
            "WARNING: InhibitDelayMaxSec={}s is below the requested {}s and {} could not be written ({e}): shutdowns wait at most {}s",
            cur.as_secs(),
            want.as_secs(),
            dropin.display(),
            cur.as_secs()
        );
    }
    if let Err(e) = reload_logind(c) {
        return format!(
            "WARNING: wrote {} but could not reload logind ({e}): shutdowns wait at most {}s until it restarts",
            dropin.display(),
            cur.as_secs()
        );
    }
    let mut latest = cur;
    for _ in 0..20 {
        // PERF-ALLOW(fast-polling-timer): one-off wait (≤ 5 s, off any hot path) for logind to apply its reloaded config.
        std::thread::sleep(Duration::from_millis(250));
        if let Ok(d) = inhibit_delay_max(c) {
            latest = d;
            if d >= want {
                return format!(
                    "InhibitDelayMaxSec={}s via {}",
                    want.as_secs(),
                    dropin.display()
                );
            }
        }
    }
    let extra: Vec<&Path> = EXTRA_DROPIN_DIRS.iter().map(Path::new).collect();
    format_not_applied_warning(want, latest, &dropin, &opts.dropin_dir, &extra)
}

fn take_lock(c: &mut Conn, what: &str, who: &str, why: &str) -> Result<OwnedFd, String> {
    let mut m = c.call(
        LOGIN1,
        LOGIN1_PATH,
        MANAGER,
        "Inhibit",
        &[
            Arg::Str(what),
            Arg::Str(who),
            Arg::Str(why),
            Arg::Str("delay"),
        ],
    )?;
    let idx = usize::try_from(m.first_u32()?).map_err(|e| e.to_string())?;
    if idx >= m.fds.len() {
        return Err("logind Inhibit returned no lock file descriptor".to_owned());
    }
    Ok(m.fds.swap_remove(idx))
}

/// `PrepareForShutdown(b)` from logind's interface and path.
fn prepare_for_shutdown(m: &Message) -> Option<bool> {
    if m.kind != SIGNAL
        || m.member != "PrepareForShutdown"
        || m.interface != MANAGER
        || m.path != LOGIN1_PATH
        || m.signature != "b"
    {
        return None;
    }
    m.first_u32().ok().map(|v| v != 0)
}

/// `PrepareForSleep(b)` from logind's interface and path.
fn prepare_for_sleep(m: &Message) -> Option<bool> {
    if m.kind != SIGNAL
        || m.member != "PrepareForSleep"
        || m.interface != MANAGER
        || m.path != LOGIN1_PATH
        || m.signature != "b"
    {
        return None;
    }
    m.first_u32().ok().map(|v| v != 0)
}

/// The announcement `m` carries, if any.
fn host_event(m: &Message) -> Option<HostEvent> {
    prepare_for_shutdown(m)
        .map(HostEvent::Shutdown)
        .or_else(|| prepare_for_sleep(m).map(HostEvent::Sleep))
}

fn sender_uid(c: &mut Conn, sender: &str) -> Result<u32, String> {
    c.call(
        BUS,
        BUS_PATH,
        BUS,
        "GetConnectionUnixUser",
        &[Arg::Str(sender)],
    )?
    .first_u32()
}

/// Forwards root-sent announcements until the consumer or the bus goes
/// away.
fn watch(mut c: Conn, tx: &mpsc::Sender<HostEvent>) {
    let mut root: HashMap<String, bool> = HashMap::new();
    loop {
        if tx.is_closed() {
            return;
        }
        let m = match c.next_message() {
            Ok(m) => m,
            Err(e) if is_timeout(&e) => continue,
            Err(_) => return,
        };
        let Some(v) = host_event(&m) else {
            continue;
        };
        let trusted = if let Some(t) = root.get(&m.sender) {
            *t
        } else {
            // A failed lookup is not cached: the next signal asks again.
            let Ok(uid) = sender_uid(&mut c, &m.sender) else {
                continue;
            };
            if root.len() >= 256 {
                root.clear();
            }
            root.insert(m.sender.clone(), uid == 0);
            uid == 0
        };
        if trusted && tx.blocking_send(v).is_err() {
            return;
        }
    }
}

/// Subscribes on a dedicated connection and starts the watcher thread;
/// returns once the match rule is installed.
fn spawn_watcher(bus: PathBuf, tx: mpsc::Sender<HostEvent>, sleep: bool) -> Result<(), String> {
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    std::thread::Builder::new()
        .name("rk-logind-watch".to_owned())
        .spawn(move || {
            let conn = Conn::open(&bus).and_then(|mut c| {
                c.call(BUS, BUS_PATH, BUS, "AddMatch", &[Arg::Str(MATCH_RULE)])?;
                if sleep {
                    c.call(
                        BUS,
                        BUS_PATH,
                        BUS,
                        "AddMatch",
                        &[Arg::Str(SLEEP_MATCH_RULE)],
                    )?;
                }
                c.sock
                    .set_read_timeout(Some(WATCH_POLL))
                    .map_err(|e| e.to_string())?;
                Ok(c)
            });
            match conn {
                Ok(c) => {
                    if ready_tx.send(Ok(())).is_ok() {
                        watch(c, &tx);
                    }
                }
                Err(e) => {
                    let _unheard = ready_tx.send(Err(e));
                }
            }
        })
        .map_err(|e| format!("start the logind watcher: {e}"))?;
    ready_rx
        .recv_timeout(CALL_TIMEOUT * 2)
        .map_err(|e| format!("logind watcher: {e}"))?
}

/// How to talk to logind.
#[derive(Clone, Debug)]
pub struct LogindOptions {
    /// Requested `InhibitDelayMaxSec`.
    pub delay: Duration,
    /// Inhibitor `who`.
    pub who: String,
    /// Inhibitor `why`.
    pub why: String,
    /// Drop-in directory.
    pub dropin_dir: PathBuf,
    /// System bus socket.
    pub bus: PathBuf,
    /// Also drain on `PrepareForSleep` (lid close, suspend): the lock then
    /// delays sleep too ([`HostEvent::Sleep`]).
    pub sleep: bool,
}

impl LogindOptions {
    /// Options for a pods' budget of `total` (+ [`STOP_RESERVE`]).
    #[must_use]
    pub fn for_budget(total: Duration) -> Self {
        Self {
            delay: total + STOP_RESERVE,
            who: "rustkube".to_owned(),
            why: "Terminating pods before the node shuts down".to_owned(),
            dropin_dir: PathBuf::from(DROPIN_DIR),
            bus: system_bus(),
            sleep: false,
        }
    }
}

/// systemd-logind as a [`ShutdownSource`].
#[derive(Debug)]
pub struct LogindShutdownSource {
    opts: LogindOptions,
    rx: Option<mpsc::Receiver<HostEvent>>,
}

impl LogindShutdownSource {
    /// A source (nothing happens before [`ShutdownSource::inhibit`]).
    #[must_use]
    pub fn new(opts: LogindOptions) -> Self {
        Self { opts, rx: None }
    }
}

type Armed = (Option<mpsc::Receiver<HostEvent>>, OwnedFd, String);

fn arm(opts: &LogindOptions, subscribe: bool) -> Result<Armed, String> {
    if !opts.bus.exists() {
        return Err(format!(
            "no system D-Bus socket at {} (no systemd-logind on this host)",
            opts.bus.display()
        ));
    }
    let mut c = Conn::open(&opts.bus)?;
    let detail = ensure_delay(&mut c, opts);
    let rx = if subscribe {
        let (tx, rx) = mpsc::channel(8);
        spawn_watcher(opts.bus.clone(), tx, opts.sleep)?;
        Some(rx)
    } else {
        None
    };
    let what = if opts.sleep {
        "shutdown:sleep"
    } else {
        "shutdown"
    };
    let fd = take_lock(&mut c, what, &opts.who, &opts.why)?;
    Ok((rx, fd, detail))
}

impl ShutdownSource for LogindShutdownSource {
    fn inhibit<'a>(&'a mut self, lock: &'a InhibitLock) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let opts = self.opts.clone();
            let subscribe = self.rx.is_none();
            let (rx, fd, detail) = tokio::task::spawn_blocking(move || arm(&opts, subscribe))
                .await
                .map_err(|e| format!("logind: {e}"))??;
            if rx.is_some() {
                self.rx = rx;
            }
            lock.hold(Box::new(fd));
            Ok(format!("logind delay lock held; {detail}"))
        })
    }

    fn next(&mut self) -> BoxFuture<'_, Option<bool>> {
        Box::pin(async move {
            let rx = self.rx.as_mut()?;
            loop {
                if let HostEvent::Shutdown(v) = rx.recv().await? {
                    return Some(v);
                }
            }
        })
    }

    fn next_event(&mut self) -> BoxFuture<'_, Option<HostEvent>> {
        Box::pin(async move { self.rx.as_mut()?.recv().await })
    }
}

#[cfg(test)]
mod tests;
