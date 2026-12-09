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
//!   `SCM_RIGHTS`) so no announcement can be missed;
//! - a watcher thread turns each `PrepareForShutdown(b)` into a channel
//!   message — only when the signal's sender runs as root
//!   (`GetConnectionUnixUser`): an unprivileged bus client cannot fake a
//!   shutdown and drain the node (root may: `busctl emit` simulates one).
//!
//! No system bus (containers, nspawn venues), no logind, or a refused lock:
//! [`ShutdownSource::inhibit`] fails and the feature is off.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut, Read as _, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use crate::node_shutdown::{BoxFuture, InhibitLock, ShutdownSource};

const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;
const SIGNAL: u8 = 4;

const F_PATH: u8 = 1;
const F_INTERFACE: u8 = 2;
const F_MEMBER: u8 = 3;
const F_ERROR_NAME: u8 = 4;
const F_REPLY_SERIAL: u8 = 5;
const F_DESTINATION: u8 = 6;
const F_SENDER: u8 = 7;
const F_SIGNATURE: u8 = 8;
const F_UNIX_FDS: u8 = 9;

/// Largest message accepted (the D-Bus maximum is 128 MiB; logind's are tiny).
const MAX_MESSAGE: usize = 1 << 20;
/// Signals queued while a method call waits for its reply.
const MAX_PENDING: usize = 64;

const DEFAULT_SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
const LOGIN1: &str = "org.freedesktop.login1";
const LOGIN1_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const MATCH_RULE: &str = "type='signal',interface='org.freedesktop.login1.Manager',\
                          member='PrepareForShutdown',path='/org/freedesktop/login1'";

const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Watcher read timeout (how soon it notices its consumer is gone).
const WATCH_POLL: Duration = Duration::from_secs(2);

/// Where the `InhibitDelayMaxSec` drop-in is written.
pub const DROPIN_DIR: &str = "/etc/systemd/logind.conf.d";
/// The drop-in's file name.
pub const DROPIN_NAME: &str = "99-rustkube.conf";
/// Added to the pods' budget in the requested logind delay: time for the
/// embedder's own orderly stop (a server stops its managed runtime) after
/// the drain, before the lock is released.
pub const STOP_RESERVE: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// wire format (little-endian out; both byte orders in)
// ---------------------------------------------------------------------------

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[derive(Default)]
struct Enc(Vec<u8>);

impl Enc {
    fn pad(&mut self, n: usize) {
        while self.0.len() % n != 0 {
            self.0.push(0);
        }
    }
    fn byte(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.pad(4);
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn string(&mut self, v: &str) {
        self.u32(len32(v.len()));
        self.0.extend_from_slice(v.as_bytes());
        self.0.push(0);
    }
    fn signature(&mut self, v: &str) {
        self.byte(u8::try_from(v.len()).unwrap_or(u8::MAX));
        self.0.extend_from_slice(v.as_bytes());
        self.0.push(0);
    }
    fn field(&mut self, code: u8, ty: &str) {
        self.pad(8);
        self.byte(code);
        self.signature(ty);
    }
}

/// A body argument.
#[derive(Clone, Copy, Debug)]
enum Arg<'a> {
    Str(&'a str),
    I32(i32),
    /// Replies and signals: only the tests' fake bus sends them.
    #[cfg_attr(not(test), allow(dead_code))]
    U32(u32),
    #[cfg_attr(not(test), allow(dead_code))]
    Bool(bool),
}

/// A header field.
#[derive(Clone, Copy, Debug)]
enum Field<'a> {
    Path(&'a str),
    Interface(&'a str),
    Member(&'a str),
    Destination(&'a str),
    /// Replies and signals: only the tests' fake bus sends them.
    #[cfg_attr(not(test), allow(dead_code))]
    Sender(&'a str),
    #[cfg_attr(not(test), allow(dead_code))]
    ReplySerial(u32),
    #[cfg_attr(not(test), allow(dead_code))]
    UnixFds(u32),
}

fn encode(kind: u8, serial: u32, fields: &[Field<'_>], args: &[Arg<'_>]) -> Vec<u8> {
    let mut body = Enc::default();
    let mut sig = String::new();
    for a in args {
        match *a {
            Arg::Str(v) => {
                sig.push('s');
                body.string(v);
            }
            Arg::I32(v) => {
                sig.push('i');
                body.pad(4);
                body.0.extend_from_slice(&v.to_le_bytes());
            }
            Arg::U32(v) => {
                sig.push('u');
                body.u32(v);
            }
            Arg::Bool(v) => {
                sig.push('b');
                body.u32(u32::from(v));
            }
        }
    }
    let mut f = Enc::default();
    for x in fields {
        match *x {
            Field::Path(v) => {
                f.field(F_PATH, "o");
                f.string(v);
            }
            Field::Interface(v) => {
                f.field(F_INTERFACE, "s");
                f.string(v);
            }
            Field::Member(v) => {
                f.field(F_MEMBER, "s");
                f.string(v);
            }
            Field::Destination(v) => {
                f.field(F_DESTINATION, "s");
                f.string(v);
            }
            Field::Sender(v) => {
                f.field(F_SENDER, "s");
                f.string(v);
            }
            Field::ReplySerial(v) => {
                f.field(F_REPLY_SERIAL, "u");
                f.u32(v);
            }
            Field::UnixFds(v) => {
                f.field(F_UNIX_FDS, "u");
                f.u32(v);
            }
        }
    }
    if !sig.is_empty() {
        f.field(F_SIGNATURE, "g");
        f.signature(&sig);
    }
    let mut h = Enc::default();
    h.0.extend_from_slice(&[b'l', kind, 0, 1]);
    h.u32(len32(body.0.len()));
    h.u32(serial);
    h.u32(len32(f.0.len()));
    h.0.extend_from_slice(&f.0);
    h.pad(8);
    h.0.extend_from_slice(&body.0);
    h.0
}

fn short() -> String {
    "truncated D-Bus message".to_owned()
}

struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
    le: bool,
}

impl<'a> Rd<'a> {
    fn align(&mut self, n: usize) -> Result<(), String> {
        let p = self.pos.next_multiple_of(n);
        if p > self.b.len() {
            return Err(short());
        }
        self.pos = p;
        Ok(())
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or_else(short)?;
        let s = self.b.get(self.pos..end).ok_or_else(short)?;
        self.pos = end;
        Ok(s)
    }
    fn byte(&mut self) -> Result<u8, String> {
        self.take(1)?.first().copied().ok_or_else(short)
    }
    fn u32(&mut self) -> Result<u32, String> {
        self.align(4)?;
        let a = <[u8; 4]>::try_from(self.take(4)?).map_err(|e| e.to_string())?;
        Ok(if self.le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    }
    fn u64(&mut self) -> Result<u64, String> {
        self.align(8)?;
        let a = <[u8; 8]>::try_from(self.take(8)?).map_err(|e| e.to_string())?;
        Ok(if self.le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        })
    }
    fn usize32(&mut self) -> Result<usize, String> {
        usize::try_from(self.u32()?).map_err(|e| e.to_string())
    }
    fn utf8(&mut self, n: usize) -> Result<String, String> {
        let s = self.take(n)?;
        self.take(1)?;
        String::from_utf8(s.to_vec()).map_err(|e| e.to_string())
    }
    fn string(&mut self) -> Result<String, String> {
        let n = self.usize32()?;
        self.utf8(n)
    }
    fn signature(&mut self) -> Result<String, String> {
        let n = usize::from(self.byte()?);
        self.utf8(n)
    }
}

/// A decoded message (only what this client needs).
#[derive(Debug, Default)]
struct Message {
    kind: u8,
    reply_serial: Option<u32>,
    path: String,
    interface: String,
    member: String,
    error_name: String,
    sender: String,
    signature: String,
    unix_fds: u32,
    body: Vec<u8>,
    le: bool,
    fds: Vec<OwnedFd>,
}

/// The fixed 16-byte prefix: (little-endian, body length, fields length).
fn prefix(buf: &[u8]) -> Result<Option<(bool, usize, usize)>, String> {
    let Some(head) = buf.get(..16) else {
        return Ok(None);
    };
    let le = match head.first() {
        Some(b'l') => true,
        Some(b'B') => false,
        other => return Err(format!("bad D-Bus endianness marker {other:?}")),
    };
    let mut r = Rd {
        b: head,
        pos: 4,
        le,
    };
    let body = r.usize32()?;
    r.pos = 12;
    let fields = r.usize32()?;
    Ok(Some((le, body, fields)))
}

/// Length of the first complete message in `buf` (`None`: need more bytes).
fn frame_len(buf: &[u8]) -> Result<Option<usize>, String> {
    let Some((_, body, fields)) = prefix(buf)? else {
        return Ok(None);
    };
    let total = fields
        .checked_add(16)
        .map(|h| h.next_multiple_of(8))
        .and_then(|h| h.checked_add(body))
        .filter(|t| *t <= MAX_MESSAGE)
        .ok_or_else(|| format!("D-Bus message too large ({body} + {fields} bytes)"))?;
    Ok((buf.len() >= total).then_some(total))
}

fn decode(frame: &[u8]) -> Result<Message, String> {
    let (le, body_len, fields_len) = prefix(frame)?.ok_or_else(short)?;
    let mut r = Rd {
        b: frame,
        pos: 1,
        le,
    };
    let mut m = Message {
        kind: r.byte()?,
        le,
        ..Message::default()
    };
    let end = 16 + fields_len;
    r.pos = 16;
    while r.pos < end {
        r.align(8)?;
        let code = r.byte()?;
        let ty = r.signature()?;
        match ty.as_str() {
            "s" | "o" => {
                let v = r.string()?;
                match code {
                    F_PATH => m.path = v,
                    F_INTERFACE => m.interface = v,
                    F_MEMBER => m.member = v,
                    F_ERROR_NAME => m.error_name = v,
                    F_SENDER => m.sender = v,
                    _ => {}
                }
            }
            "u" => {
                let v = r.u32()?;
                if code == F_REPLY_SERIAL {
                    m.reply_serial = Some(v);
                } else if code == F_UNIX_FDS {
                    m.unix_fds = v;
                }
            }
            "g" => {
                let v = r.signature()?;
                if code == F_SIGNATURE {
                    m.signature = v;
                }
            }
            other => return Err(format!("unsupported D-Bus header field type `{other}`")),
        }
    }
    let start = end.next_multiple_of(8);
    let stop = start.checked_add(body_len).ok_or_else(short)?;
    m.body = frame.get(start..stop).ok_or_else(short)?.to_vec();
    Ok(m)
}

impl Message {
    fn body(&self) -> Rd<'_> {
        Rd {
            b: &self.body,
            pos: 0,
            le: self.le,
        }
    }
    /// The first argument as `u32` (`u`, `b` and `h` are all 32-bit).
    fn first_u32(&self) -> Result<u32, String> {
        self.body().u32()
    }
    fn first_string(&self) -> Result<String, String> {
        self.body().string()
    }
    /// A `v` holding a `t` (e.g. `InhibitDelayMaxUSec`).
    fn variant_u64(&self) -> Result<u64, String> {
        let mut r = self.body();
        let sig = r.signature()?;
        if sig != "t" {
            return Err(format!("expected a uint64 variant, got `{sig}`"));
        }
        r.u64()
    }
    fn error_text(&self) -> String {
        format!(
            "{}: {}",
            self.error_name,
            self.first_string().unwrap_or_default()
        )
    }
}

// ---------------------------------------------------------------------------
// connection
// ---------------------------------------------------------------------------

fn uid_hex(uid: u32) -> String {
    let mut hex = String::new();
    for b in uid.to_string().bytes() {
        hex.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        hex.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
    }
    hex
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

struct Conn {
    sock: UnixStream,
    buf: Vec<u8>,
    fds: VecDeque<OwnedFd>,
    serial: u32,
    pending: VecDeque<Message>,
}

impl Conn {
    fn open(path: &Path) -> Result<Self, String> {
        let sock = UnixStream::connect(path)
            .map_err(|e| format!("connect to the system bus {}: {e}", path.display()))?;
        Self::handshake(sock)
    }

    /// SASL `EXTERNAL` + fd passing, then `Hello`.
    fn handshake(sock: UnixStream) -> Result<Self, String> {
        let io = |e: io::Error| format!("D-Bus authentication: {e}");
        sock.set_read_timeout(Some(CALL_TIMEOUT)).map_err(io)?;
        sock.set_write_timeout(Some(CALL_TIMEOUT)).map_err(io)?;
        let mut c = Self {
            sock,
            buf: Vec::new(),
            fds: VecDeque::new(),
            serial: 0,
            pending: VecDeque::new(),
        };
        let uid = rustix::process::geteuid().as_raw();
        c.send_line(&format!("\0AUTH EXTERNAL {}", uid_hex(uid)))?;
        let ok = c.line()?;
        if !ok.starts_with("OK ") {
            return Err(format!("D-Bus authentication refused: {ok}"));
        }
        c.send_line("NEGOTIATE_UNIX_FD")?;
        let agree = c.line()?;
        if agree != "AGREE_UNIX_FD" {
            return Err(format!("the bus refused fd passing: {agree}"));
        }
        c.send_line("BEGIN")?;
        c.call(BUS, BUS_PATH, BUS, "Hello", &[])?;
        Ok(c)
    }

    fn send_line(&mut self, l: &str) -> Result<(), String> {
        let mut out = l.as_bytes().to_vec();
        out.extend_from_slice(b"\r\n");
        (&self.sock)
            .write_all(&out)
            .map_err(|e| format!("D-Bus authentication: {e}"))
    }

    fn line(&mut self) -> Result<String, String> {
        let mut out = Vec::new();
        let mut b = [0_u8; 1];
        while !out.ends_with(b"\r\n") {
            if out.len() > 512 {
                return Err("D-Bus authentication: overlong line".to_owned());
            }
            match (&self.sock).read(&mut b) {
                Ok(0) => return Err("D-Bus authentication: the bus hung up".to_owned()),
                Ok(_) => out.extend_from_slice(&b),
                Err(e) => return Err(format!("D-Bus authentication: {e}")),
            }
        }
        out.truncate(out.len().saturating_sub(2));
        String::from_utf8(out).map_err(|e| e.to_string())
    }

    fn fill(&mut self) -> io::Result<()> {
        let mut tmp = [0_u8; 4096];
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut anc = rustix::net::RecvAncillaryBuffer::new(&mut space);
        let got = rustix::net::recvmsg(
            &self.sock,
            &mut [IoSliceMut::new(&mut tmp)],
            &mut anc,
            rustix::net::RecvFlags::CMSG_CLOEXEC,
        )?;
        for msg in anc.drain() {
            if let rustix::net::RecvAncillaryMessage::ScmRights(fds) = msg {
                self.fds.extend(fds);
            }
        }
        if got.bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the system bus hung up",
            ));
        }
        self.buf
            .extend_from_slice(tmp.get(..got.bytes).unwrap_or_default());
        Ok(())
    }

    /// The next message off the socket (never the queue).
    fn read_frame(&mut self) -> io::Result<Message> {
        let bad = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
        loop {
            if let Some(n) = frame_len(&self.buf).map_err(bad)? {
                let frame: Vec<u8> = self.buf.drain(..n).collect();
                let mut m = decode(&frame).map_err(bad)?;
                for _ in 0..m.unix_fds {
                    if let Some(fd) = self.fds.pop_front() {
                        m.fds.push(fd);
                    }
                }
                return Ok(m);
            }
            self.fill()?;
        }
    }

    /// Queued signals first, then the socket.
    fn next_message(&mut self) -> io::Result<Message> {
        if let Some(m) = self.pending.pop_front() {
            return Ok(m);
        }
        self.read_frame()
    }

    /// A method call; signals read meanwhile are queued for
    /// [`Self::next_message`].
    fn call(
        &mut self,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        args: &[Arg<'_>],
    ) -> Result<Message, String> {
        self.serial = self.serial.wrapping_add(1).max(1);
        let serial = self.serial;
        let fields = [
            Field::Path(path),
            Field::Interface(iface),
            Field::Member(member),
            Field::Destination(dest),
        ];
        (&self.sock)
            .write_all(&encode(METHOD_CALL, serial, &fields, args))
            .map_err(|e| format!("{member}: {e}"))?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        loop {
            let m = match self.read_frame() {
                Ok(m) => m,
                Err(e) if is_timeout(&e) && Instant::now() < deadline => continue,
                Err(e) => return Err(format!("{member}: {e}")),
            };
            if matches!(m.kind, METHOD_RETURN | ERROR) && m.reply_serial == Some(serial) {
                if m.kind == ERROR {
                    return Err(format!("{member}: {}", m.error_text()));
                }
                return Ok(m);
            }
            if m.kind == SIGNAL {
                if self.pending.len() >= MAX_PENDING {
                    self.pending.pop_front();
                }
                self.pending.push_back(m);
            }
        }
    }
}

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

fn take_lock(c: &mut Conn, who: &str, why: &str) -> Result<OwnedFd, String> {
    let mut m = c.call(
        LOGIN1,
        LOGIN1_PATH,
        MANAGER,
        "Inhibit",
        &[
            Arg::Str("shutdown"),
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

/// Forwards root-sent `PrepareForShutdown` values until the consumer or
/// the bus goes away.
fn watch(mut c: Conn, tx: &mpsc::Sender<bool>) {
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
        let Some(v) = prepare_for_shutdown(&m) else {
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
fn spawn_watcher(bus: PathBuf, tx: mpsc::Sender<bool>) -> Result<(), String> {
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    std::thread::Builder::new()
        .name("rk-logind-watch".to_owned())
        .spawn(move || {
            let conn = Conn::open(&bus).and_then(|mut c| {
                c.call(BUS, BUS_PATH, BUS, "AddMatch", &[Arg::Str(MATCH_RULE)])?;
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
        }
    }
}

/// systemd-logind as a [`ShutdownSource`].
#[derive(Debug)]
pub struct LogindShutdownSource {
    opts: LogindOptions,
    rx: Option<mpsc::Receiver<bool>>,
}

impl LogindShutdownSource {
    /// A source (nothing happens before [`ShutdownSource::inhibit`]).
    #[must_use]
    pub fn new(opts: LogindOptions) -> Self {
        Self { opts, rx: None }
    }
}

type Armed = (Option<mpsc::Receiver<bool>>, OwnedFd, String);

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
        spawn_watcher(opts.bus.clone(), tx)?;
        Some(rx)
    } else {
        None
    };
    let fd = take_lock(&mut c, &opts.who, &opts.why)?;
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
            match self.rx.as_mut() {
                Some(rx) => rx.recv().await,
                None => None,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::IoSlice;
    use std::os::fd::AsFd as _;

    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    // Captured from a real system bus (dbus-broker + systemd-logind 25x):
    // `Properties.Get(Manager, InhibitDelayMaxUSec)` (15 s), `AddMatch`
    // (empty `SIGNATURE` field), `GetConnectionUnixUser(logind)` (0) and a
    // `NameHasNoOwner` error.
    const GET: &str = "6c02010110000000e6b5010035000000050175000200000006017300090000003a312e31363237353000000000000000080167000176000007017300040000003a312e38000000000174000000000000c0e1e40000000000";
    const ADD_MATCH: &str = "6c02010100000000ffffffff46000000050175000400000007017300140000006f72672e667265656465736b746f702e444275730000000006017300090000003a312e313632373530000000000000000801670000000000";
    const UID: &str = "6c02010104000000ffffffff47000000050175000500000007017300140000006f72672e667265656465736b746f702e444275730000000006017300090000003a312e31363237353000000000000000080167000175000000000000";
    const ERR: &str = "6c03010122000000ffffffff7a000000050175000600000007017300140000006f72672e667265656465736b746f702e444275730000000004017300290000006f72672e667265656465736b746f702e444275732e4572726f722e4e616d654861734e6f4f776e657200000000000000080167000173000006017300090000003a312e313632373530000000000000001d00000054686520636f6e6e656374696f6e20646f6573206e6f7420657869737400";
    // What a reference encoder (validated against that bus) produces.
    const HELLO_CALL: &str = "6c01000100000000010000006d00000001016f00150000002f6f72672f667265656465736b746f702f4442757300000002017300140000006f72672e667265656465736b746f702e4442757300000000030173000500000048656c6c6f00000006017300140000006f72672e667265656465736b746f702e4442757300000000";
    const INHIBIT_CALL: &str = "6c01000132000000070000008200000001016f00170000002f6f72672f667265656465736b746f702f6c6f67696e3100020173001e0000006f72672e667265656465736b746f702e6c6f67696e312e4d616e6167657200000301730007000000496e68696269740006017300160000006f72672e667265656465736b746f702e6c6f67696e310000080167000473737373000000000000000800000073687574646f776e0000000008000000727573746b7562650000000003000000776879000500000064656c617900";

    fn call_fields<'a>(
        dest: &'a str,
        path: &'a str,
        iface: &'a str,
        member: &'a str,
    ) -> [Field<'a>; 4] {
        [
            Field::Path(path),
            Field::Interface(iface),
            Field::Member(member),
            Field::Destination(dest),
        ]
    }

    #[test]
    fn method_calls_encode_byte_identically_to_the_reference() {
        let hello = encode(
            METHOD_CALL,
            1,
            &call_fields(BUS, BUS_PATH, BUS, "Hello"),
            &[],
        );
        assert_eq!(hello, unhex(HELLO_CALL));
        let args = [
            Arg::Str("shutdown"),
            Arg::Str("rustkube"),
            Arg::Str("why"),
            Arg::Str("delay"),
        ];
        let inhibit = encode(
            METHOD_CALL,
            7,
            &call_fields(LOGIN1, LOGIN1_PATH, MANAGER, "Inhibit"),
            &args,
        );
        assert_eq!(inhibit, unhex(INHIBIT_CALL));
    }

    #[test]
    fn real_bus_replies_decode() {
        let get = unhex(GET);
        assert_eq!(frame_len(&get).expect("len"), Some(get.len()));
        assert_eq!(frame_len(&get[..get.len() - 1]).expect("len"), None);
        assert_eq!(frame_len(&get[..10]).expect("len"), None);
        let m = decode(&get).expect("get");
        assert_eq!((m.kind, m.reply_serial), (METHOD_RETURN, Some(2)));
        assert_eq!(m.sender, ":1.8");
        assert_eq!(m.signature, "v");
        assert_eq!(m.variant_u64().expect("t"), 15_000_000);

        let m = decode(&unhex(ADD_MATCH)).expect("addmatch");
        assert_eq!((m.kind, m.reply_serial), (METHOD_RETURN, Some(4)));
        assert_eq!(m.signature, "");
        assert!(m.body.is_empty());

        let m = decode(&unhex(UID)).expect("uid");
        assert_eq!(m.reply_serial, Some(5));
        assert_eq!(m.first_u32().expect("u"), 0);

        let m = decode(&unhex(ERR)).expect("err");
        assert_eq!((m.kind, m.reply_serial), (ERROR, Some(6)));
        assert_eq!(
            m.error_text(),
            "org.freedesktop.DBus.Error.NameHasNoOwner: The connection does not exist"
        );
    }

    fn signal(sender: &str, v: bool) -> Vec<u8> {
        encode(
            SIGNAL,
            9,
            &[
                Field::Path(LOGIN1_PATH),
                Field::Interface(MANAGER),
                Field::Member("PrepareForShutdown"),
                Field::Sender(sender),
            ],
            &[Arg::Bool(v)],
        )
    }

    #[test]
    fn only_logind_prepare_for_shutdown_counts() {
        let m = decode(&signal(":1.8", true)).expect("signal");
        assert_eq!(prepare_for_shutdown(&m), Some(true));
        let m = decode(&signal(":1.8", false)).expect("signal");
        assert_eq!(prepare_for_shutdown(&m), Some(false));
        let other = encode(
            SIGNAL,
            3,
            &[
                Field::Path(LOGIN1_PATH),
                Field::Interface(MANAGER),
                Field::Member("PrepareForSleep"),
            ],
            &[Arg::Bool(true)],
        );
        assert_eq!(prepare_for_shutdown(&decode(&other).expect("d")), None);
    }

    #[test]
    fn bus_address_and_dropin() {
        assert_eq!(
            parse_bus_address("unix:path=/run/x/bus,guid=1;tcp:host=h"),
            Some(PathBuf::from("/run/x/bus"))
        );
        assert_eq!(parse_bus_address("tcp:host=h"), None);
        let dir = std::env::temp_dir().join(format!("rk-logind-dropin-{}", std::process::id()));
        let _gone = std::fs::remove_dir_all(&dir);
        assert!(write_dropin(&dir, Duration::from_secs(35)).expect("write"));
        assert!(!write_dropin(&dir, Duration::from_secs(35)).expect("again"));
        let text = std::fs::read_to_string(dir.join(DROPIN_NAME)).expect("read");
        assert!(text.contains("[Login]\nInhibitDelayMaxSec=35\n"), "{text}");
        assert!(write_dropin(&dir, Duration::from_secs(40)).expect("changed"));
        std::fs::remove_dir_all(&dir).expect("cleanup");
        assert_eq!(
            LogindOptions::for_budget(Duration::from_secs(30)).delay,
            Duration::from_secs(35)
        );
    }

    /// The bus side of a socketpair: answers the client's handshake and
    /// calls through `reply`.
    struct FakeBus {
        conn: Conn,
    }

    impl FakeBus {
        fn accept(sock: UnixStream) -> Self {
            sock.set_read_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            let mut conn = Conn {
                sock,
                buf: Vec::new(),
                fds: VecDeque::new(),
                serial: 0,
                pending: VecDeque::new(),
            };
            let auth = conn.line().expect("auth");
            assert_eq!(
                auth,
                format!(
                    "\0AUTH EXTERNAL {}",
                    uid_hex(rustix::process::geteuid().as_raw())
                )
            );
            conn.send_line("OK 0123456789abcdef").expect("ok");
            assert_eq!(conn.line().expect("fd"), "NEGOTIATE_UNIX_FD");
            conn.send_line("AGREE_UNIX_FD").expect("agree");
            assert_eq!(conn.line().expect("begin"), "BEGIN");
            Self { conn }
        }

        /// The client's next call (it numbers its calls 1, 2, 3, …).
        fn expect_call(&mut self, member: &str) -> Message {
            let m = self.conn.read_frame().expect("call");
            assert_eq!((m.kind, m.member.as_str()), (METHOD_CALL, member));
            m
        }

        fn send(&mut self, bytes: &[u8], fd: Option<&UnixStream>) {
            match fd {
                None => (&self.conn.sock).write_all(bytes).expect("send"),
                Some(f) => {
                    let fds = [f.as_fd()];
                    let mut space =
                        [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
                    let mut anc = rustix::net::SendAncillaryBuffer::new(&mut space);
                    assert!(anc.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)));
                    let n = rustix::net::sendmsg(
                        &self.conn.sock,
                        &[IoSlice::new(bytes)],
                        &mut anc,
                        rustix::net::SendFlags::empty(),
                    )
                    .expect("sendmsg");
                    assert_eq!(n, bytes.len());
                }
            }
        }

        fn reply(&mut self, serial: u32, args: &[Arg<'_>], fds: u32) -> Vec<u8> {
            let mut fields = vec![Field::ReplySerial(serial), Field::Sender(BUS)];
            if fds > 0 {
                fields.push(Field::UnixFds(fds));
            }
            encode(METHOD_RETURN, 1000 + serial, &fields, args)
        }
    }

    #[test]
    fn handshake_inhibit_and_root_only_signals_over_a_fake_bus() {
        let (client, server) = UnixStream::pair().expect("pair");
        let (lock_keep, lock_peer) = UnixStream::pair().expect("lock pair");
        let bus = std::thread::spawn(move || {
            let mut bus = FakeBus::accept(server);
            // Hello (serial 1): a NameAcquired signal arrives first.
            bus.expect_call("Hello");
            let name_acquired = encode(
                SIGNAL,
                1,
                &[
                    Field::Path(BUS_PATH),
                    Field::Interface(BUS),
                    Field::Member("NameAcquired"),
                ],
                &[Arg::Str(":1.42")],
            );
            bus.send(&name_acquired, None);
            let hello = bus.reply(1, &[Arg::Str(":1.42")], 0);
            bus.send(&hello, None);
            // Inhibit (serial 2): the lock fd travels as SCM_RIGHTS.
            let m = bus.expect_call("Inhibit");
            assert_eq!(m.signature, "ssss");
            let r = bus.reply(2, &[Arg::U32(0)], 1);
            bus.send(&r, Some(&lock_peer));
            // A non-root sender's signal is ignored, logind's (root) is not.
            bus.send(&signal(":1.66", true), None);
            let m = bus.expect_call("GetConnectionUnixUser");
            assert_eq!(m.signature, "s");
            let r = bus.reply(3, &[Arg::U32(1000)], 0);
            bus.send(&r, None);
            bus.send(&signal(":1.8", true), None);
            bus.expect_call("GetConnectionUnixUser");
            let r = bus.reply(4, &[Arg::U32(0)], 0);
            bus.send(&r, None);
            // Cached: no second lookup for logind.
            bus.send(&signal(":1.8", false), None);
            bus
        });
        let mut c = Conn::handshake(client).expect("handshake");
        let fd = take_lock(&mut c, "rustkube", "why").expect("inhibit");
        // The received fd is the peer of `lock_keep`.
        let mut via = UnixStream::from(fd);
        via.write_all(b"x").expect("write lock fd");
        let mut got = [0_u8; 1];
        (&lock_keep).read_exact(&mut got).expect("read");
        assert_eq!(&got, b"x");
        let (tx, mut rx) = mpsc::channel(4);
        let watcher = std::thread::spawn(move || watch(c, &tx));
        assert_eq!(rx.blocking_recv(), Some(true));
        assert_eq!(rx.blocking_recv(), Some(false));
        drop(rx);
        let bus = bus.join().expect("bus");
        drop(bus);
        watcher.join().expect("watcher");
    }
}
