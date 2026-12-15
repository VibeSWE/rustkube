//! The D-Bus wire format (little-endian out; both byte orders in) and a
//! blocking connection: the subset the logind client needs.

use std::collections::VecDeque;
use std::io::{self, IoSliceMut, Read as _, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Instant;

use super::{BUS, BUS_PATH, CALL_TIMEOUT};

pub(super) const METHOD_CALL: u8 = 1;
pub(super) const METHOD_RETURN: u8 = 2;
pub(super) const ERROR: u8 = 3;
pub(super) const SIGNAL: u8 = 4;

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
        while !self.0.len().is_multiple_of(n) {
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
pub(super) enum Arg<'a> {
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
pub(super) enum Field<'a> {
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

pub(super) fn encode(kind: u8, serial: u32, fields: &[Field<'_>], args: &[Arg<'_>]) -> Vec<u8> {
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
pub(super) struct Message {
    pub(super) kind: u8,
    pub(super) reply_serial: Option<u32>,
    pub(super) path: String,
    pub(super) interface: String,
    pub(super) member: String,
    error_name: String,
    pub(super) sender: String,
    pub(super) signature: String,
    unix_fds: u32,
    pub(super) body: Vec<u8>,
    le: bool,
    pub(super) fds: Vec<OwnedFd>,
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
pub(super) fn frame_len(buf: &[u8]) -> Result<Option<usize>, String> {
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

pub(super) fn decode(frame: &[u8]) -> Result<Message, String> {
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
    pub(super) fn first_u32(&self) -> Result<u32, String> {
        self.body().u32()
    }
    fn first_string(&self) -> Result<String, String> {
        self.body().string()
    }
    /// A `v` holding a `t` (e.g. `InhibitDelayMaxUSec`).
    pub(super) fn variant_u64(&self) -> Result<u64, String> {
        let mut r = self.body();
        let sig = r.signature()?;
        if sig != "t" {
            return Err(format!("expected a uint64 variant, got `{sig}`"));
        }
        r.u64()
    }
    pub(super) fn error_text(&self) -> String {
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

pub(super) fn uid_hex(uid: u32) -> String {
    let mut hex = String::new();
    for b in uid.to_string().bytes() {
        hex.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        hex.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
    }
    hex
}

pub(super) fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

pub(super) struct Conn {
    pub(super) sock: UnixStream,
    pub(super) buf: Vec<u8>,
    pub(super) fds: VecDeque<OwnedFd>,
    pub(super) serial: u32,
    pub(super) pending: VecDeque<Message>,
}

impl Conn {
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        let sock = UnixStream::connect(path)
            .map_err(|e| format!("connect to the system bus {}: {e}", path.display()))?;
        Self::handshake(sock)
    }

    /// SASL `EXTERNAL` + fd passing, then `Hello`.
    pub(super) fn handshake(sock: UnixStream) -> Result<Self, String> {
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

    pub(super) fn send_line(&mut self, l: &str) -> Result<(), String> {
        let mut out = l.as_bytes().to_vec();
        out.extend_from_slice(b"\r\n");
        (&self.sock)
            .write_all(&out)
            .map_err(|e| format!("D-Bus authentication: {e}"))
    }

    pub(super) fn line(&mut self) -> Result<String, String> {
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
    pub(super) fn read_frame(&mut self) -> io::Result<Message> {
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
    pub(super) fn next_message(&mut self) -> io::Result<Message> {
        if let Some(m) = self.pending.pop_front() {
            return Ok(m);
        }
        self.read_frame()
    }

    /// A method call; signals read meanwhile are queued for
    /// [`Self::next_message`].
    pub(super) fn call(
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
