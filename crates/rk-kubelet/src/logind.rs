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

/// `true` when `contents` is exactly a drop-in [`dropin_contents`] wrote
/// (for any delay): `rustkube uninstall` removes only its own file of
/// [`DROPIN_NAME`], never a foreign one (F-342).
#[must_use]
pub fn is_own_dropin(contents: &str) -> bool {
    contents
        .split_once("InhibitDelayMaxSec=")
        .and_then(|(_, n)| n.strip_suffix('\n'))
        .and_then(|n| n.parse::<u64>().ok())
        .is_some_and(|secs| contents == dropin_contents(Duration::from_secs(secs)))
}

/// Makes logind re-read its configuration (upstream `ReloadLogindConf`, as
/// on arm) over the system bus at `bus`: `rustkube uninstall` after it
/// removed the drop-in (F-342).
///
/// # Errors
/// The bus cannot be reached or systemd refuses the `KillUnit` call.
pub fn reload_logind_conf(bus: &Path) -> Result<(), String> {
    reload_logind(&mut Conn::open(bus)?)
}

/// Writes the drop-in (atomically); `false` when it was already current.
fn write_dropin(dir: &Path, delay: Duration) -> io::Result<bool> {
    let path = dir.join(DROPIN_NAME);
    let want = dropin_contents(delay);
    if std::fs::read_to_string(&path).ok().as_deref() == Some(want.as_str()) {
        return Ok(false);
    }
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{DROPIN_NAME}.tmp"));
    std::fs::write(&tmp, want.as_bytes())?;
    std::fs::rename(&tmp, &path)?;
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
    for _ in 0..20 {
        // PERF-ALLOW(fast-polling-timer): one-off wait (≤ 5 s, off any hot path) for logind to apply its reloaded config.
        std::thread::sleep(Duration::from_millis(250));
        if inhibit_delay_max(c).is_ok_and(|d| d >= want) {
            return format!(
                "InhibitDelayMaxSec={}s via {}",
                want.as_secs(),
                dropin.display()
            );
        }
    }
    format!(
        "WARNING: logind did not apply InhibitDelayMaxSec={}s from {}: shutdowns wait at most {}s",
        want.as_secs(),
        dropin.display(),
        cur.as_secs()
    )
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
