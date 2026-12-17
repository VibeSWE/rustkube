//! Zero-dependency OCI `Localhost` seccomp profile loader and classic-BPF
//! compiler (no `serde`, no `libseccomp`).
//!
//! Profiles are loaded and compiled in the parent process **before** `fork()`,
//! producing a flat `Vec<SockFilter>` that the forked child installs via
//! [`crate::sys::install_seccomp_bpf`] with zero heap allocation.

use std::io;
use std::path::{Path, PathBuf};

use crate::sys::SockFilter;

/// Default kubelet seccomp root directory (`/var/lib/kubelet/seccomp`).
pub const DEFAULT_SECCOMP_ROOT: &str = "/var/lib/kubelet/seccomp";

/// Maximum OCI seccomp profile JSON file size (1 MiB).
const MAX_PROFILE_BYTES: u64 = 1024 * 1024;
/// Linux `BPF_MAXINSNS` cap.
const BPF_MAXINSNS: usize = 4096;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
const SECCOMP_RET_ERRNO_BASE: u32 = 0x0005_0000;
const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = SECCOMP_RET_ERRNO_BASE | 1;

#[cfg(target_arch = "x86_64")]
const CURRENT_AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const CURRENT_AUDIT_ARCH: u32 = 0xC000_00B7;

/// Effective seccomp profile root (`RUSTKUBE_SECCOMP_ROOT` or
/// [`DEFAULT_SECCOMP_ROOT`]).
#[must_use]
pub fn seccomp_root() -> PathBuf {
    std::env::var_os("RUSTKUBE_SECCOMP_ROOT")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(DEFAULT_SECCOMP_ROOT), PathBuf::from)
}

/// Validates a relative `localhostProfile` path (no leading `/`, NUL, `.`, `..`).
///
/// # Errors
/// `io::ErrorKind::InvalidInput` if invalid.
pub fn validate_localhost_path(rel: &str) -> io::Result<()> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\0')
        || rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid seccomp localhostProfile {rel:?}"),
        ));
    }
    Ok(())
}

/// Loads, confines under `root`, and compiles an OCI seccomp JSON profile.
///
/// # Errors
/// Validation, confinement, I/O, JSON parse, or unsupported-architecture errors.
pub fn load_localhost_profile(root: &Path, rel: &str) -> io::Result<Vec<SockFilter>> {
    validate_localhost_path(rel)?;
    let canon_root = std::fs::canonicalize(root)
        .map_err(|e| io::Error::new(e.kind(), format!("seccomp root {:?}: {e}", root.display())))?;
    let joined = canon_root.join(rel);
    let canon_file = std::fs::canonicalize(&joined)
        .map_err(|e| io::Error::new(e.kind(), format!("seccomp profile {rel:?}: {e}")))?;
    if !canon_file.starts_with(&canon_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("seccomp profile {rel:?} escapes seccomp root"),
        ));
    }
    let meta = std::fs::metadata(&canon_file)?;
    if !meta.is_file() || meta.len() > MAX_PROFILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("seccomp profile {rel:?} is not a bounded regular file"),
        ));
    }
    let text = std::fs::read_to_string(&canon_file)?;
    compile_oci_profile(&text)
}

/// Compiles an OCI runtime seccomp JSON profile into a classic-BPF filter.
///
/// # Errors
/// Invalid JSON, missing/unknown action, or BPF instruction limit exceeded.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn compile_oci_profile(json: &str) -> io::Result<Vec<SockFilter>> {
    let val = parse_json(json)?;
    let obj = val
        .as_obj()
        .ok_or_else(|| bad_data("seccomp profile must be a JSON object"))?;
    let default_action_str = obj_str(obj, "defaultAction")
        .ok_or_else(|| bad_data("seccomp profile missing defaultAction"))?;
    let default_errno = obj_u16(obj, "defaultErrnoRet").unwrap_or(1);
    let default_ret = oci_action_to_ret(default_action_str, default_errno)?;

    let mut rules: Vec<(u32, u32)> = Vec::new();
    if let Some(syscalls) = obj_arr(obj, "syscalls") {
        for entry in syscalls {
            let eobj = entry
                .as_obj()
                .ok_or_else(|| bad_data("syscalls entry must be a JSON object"))?;
            let action_str =
                obj_str(eobj, "action").ok_or_else(|| bad_data("syscalls entry missing action"))?;
            let errno_ret = obj_u16(eobj, "errnoRet").unwrap_or(default_errno);
            let ret = oci_action_to_ret(action_str, errno_ret)?;
            if let Some(names) = obj_arr(eobj, "names") {
                for n in names {
                    let name = n
                        .as_str()
                        .ok_or_else(|| bad_data("syscall name must be a string"))?;
                    if let Some(nr) = syscall_nr(name) {
                        if let Some(existing) = rules.iter_mut().find(|(k, _)| *k == nr) {
                            existing.1 = ret;
                        } else {
                            rules.push((nr, ret));
                        }
                    }
                }
            }
        }
    }

    let mut prog = Vec::with_capacity(8 + rules.len() * 2);
    // [0] load arch
    prog.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    // [1] arch == CURRENT_AUDIT_ARCH ? skip [2] : reject
    prog.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: CURRENT_AUDIT_ARCH,
    });
    // [2] foreign arch -> EPERM
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    });
    // [3] load syscall nr
    prog.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    // [4..6] x86_64 x32 ABI guard: nr >= X32_SYSCALL_BIT -> EPERM
    #[cfg(target_arch = "x86_64")]
    {
        prog.push(SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 1,
            k: crate::sys::X32_SYSCALL_BIT,
        });
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        });
    }
    for (nr, ret) in rules {
        prog.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: ret,
        });
    }
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: default_ret,
    });
    if prog.len() > BPF_MAXINSNS {
        return Err(bad_data(
            "compiled seccomp BPF program exceeds BPF_MAXINSNS",
        ));
    }
    Ok(prog)
}

/// Unsupported architectures fail closed.
///
/// # Errors
/// Always returns `Unsupported`.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn compile_oci_profile(_json: &str) -> io::Result<Vec<SockFilter>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "seccomp profile compilation is unsupported on this architecture",
    ))
}

fn bad_data(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn oci_action_to_ret(action: &str, errno_ret: u16) -> io::Result<u32> {
    match action {
        "SCMP_ACT_ALLOW" => Ok(SECCOMP_RET_ALLOW),
        "SCMP_ACT_ERRNO" => Ok(SECCOMP_RET_ERRNO_BASE | u32::from(errno_ret)),
        "SCMP_ACT_KILL" | "SCMP_ACT_KILL_THREAD" => Ok(SECCOMP_RET_KILL_THREAD),
        "SCMP_ACT_KILL_PROCESS" => Ok(SECCOMP_RET_KILL_PROCESS),
        "SCMP_ACT_LOG" => Ok(SECCOMP_RET_LOG),
        "SCMP_ACT_TRAP" => Ok(SECCOMP_RET_TRAP),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported OCI seccomp action {other:?}"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dep JSON parser for OCI seccomp profiles
// ---------------------------------------------------------------------------

enum JsonVal {
    Null,
    Bool,
    Num(i64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(v) => Some(v),
            _ => None,
        }
    }
}

fn obj_get<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn obj_str<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Option<&'a str> {
    obj_get(obj, key).and_then(JsonVal::as_str)
}

fn obj_arr<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Option<&'a [JsonVal]> {
    obj_get(obj, key).and_then(JsonVal::as_arr)
}

fn obj_u16(obj: &[(String, JsonVal)], key: &str) -> Option<u16> {
    match obj_get(obj, key) {
        Some(JsonVal::Num(n)) => u16::try_from(*n).ok(),
        _ => None,
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_val(&mut self) -> io::Result<JsonVal> {
        if self.depth > 32 {
            return Err(bad_data("JSON nesting too deep"));
        }
        self.skip_ws();
        let b = self.peek().ok_or_else(|| bad_data("unexpected EOF"))?;
        match b {
            b'"' => self.parse_str().map(JsonVal::Str),
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b't' => {
                self.expect_lit(b"true")?;
                Ok(JsonVal::Bool)
            }
            b'f' => {
                self.expect_lit(b"false")?;
                Ok(JsonVal::Bool)
            }
            b'n' => {
                self.expect_lit(b"null")?;
                Ok(JsonVal::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_num().map(JsonVal::Num),
            _ => Err(bad_data("unexpected JSON token")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> io::Result<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(bad_data("invalid JSON literal"))
        }
    }

    fn parse_str(&mut self) -> io::Result<String> {
        if self.peek() != Some(b'"') {
            return Err(bad_data("expected string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or_else(|| bad_data("unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' | b'\\' | b'/' => out.push(char::from(esc)),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        _ => return Err(bad_data("unsupported string escape")),
                    }
                }
                c => out.push(char::from(c)),
            }
        }
        Err(bad_data("unterminated string"))
    }

    fn parse_num(&mut self) -> io::Result<i64> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(self.bytes.get(start..self.pos).unwrap_or_default())
            .map_err(|_err| bad_data("invalid number"))?;
        s.parse::<i64>().map_err(|_err| bad_data("invalid integer"))
    }

    fn parse_arr(&mut self) -> io::Result<JsonVal> {
        self.pos += 1;
        self.depth += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(bad_data("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_obj(&mut self) -> io::Result<JsonVal> {
        self.pos += 1;
        self.depth += 1;
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Obj(pairs));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(bad_data("expected ':' in object"));
            }
            self.pos += 1;
            let v = self.parse_val()?;
            pairs.push((k, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(pairs));
                }
                _ => return Err(bad_data("expected ',' or '}' in object")),
            }
        }
    }
}

fn parse_json(s: &str) -> io::Result<JsonVal> {
    let mut p = JsonParser {
        bytes: s.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = p.parse_val()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(bad_data("trailing bytes in JSON"));
    }
    Ok(val)
}

// ---------------------------------------------------------------------------
// Native syscall name -> number lookup tables (x86_64 & aarch64)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[allow(clippy::too_many_lines)]
fn syscall_nr(name: &str) -> Option<u32> {
    match name {
        "read" => Some(0),
        "write" => Some(1),
        "open" => Some(2),
        "close" => Some(3),
        "stat" => Some(4),
        "fstat" => Some(5),
        "lstat" => Some(6),
        "poll" => Some(7),
        "lseek" => Some(8),
        "mmap" => Some(9),
        "mprotect" => Some(10),
        "munmap" => Some(11),
        "brk" => Some(12),
        "rt_sigaction" => Some(13),
        "rt_sigprocmask" => Some(14),
        "rt_sigreturn" => Some(15),
        "ioctl" => Some(16),
        "pread64" => Some(17),
        "pwrite64" => Some(18),
        "readv" => Some(19),
        "writev" => Some(20),
        "access" => Some(21),
        "pipe" => Some(22),
        "select" => Some(23),
        "sched_yield" => Some(24),
        "mremap" => Some(25),
        "msync" => Some(26),
        "mincore" => Some(27),
        "madvise" => Some(28),
        "dup" => Some(32),
        "dup2" => Some(33),
        "pause" => Some(34),
        "nanosleep" => Some(35),
        "getpid" => Some(39),
        "sendfile" => Some(40),
        "socket" => Some(41),
        "connect" => Some(42),
        "accept" => Some(43),
        "sendto" => Some(44),
        "recvfrom" => Some(45),
        "sendmsg" => Some(46),
        "recvmsg" => Some(47),
        "shutdown" => Some(48),
        "bind" => Some(49),
        "listen" => Some(50),
        "getsockname" => Some(51),
        "getpeername" => Some(52),
        "socketpair" => Some(53),
        "setsockopt" => Some(54),
        "getsockopt" => Some(55),
        "clone" => Some(56),
        "fork" => Some(57),
        "vfork" => Some(58),
        "execve" => Some(59),
        "exit" => Some(60),
        "wait4" => Some(61),
        "kill" => Some(62),
        "uname" => Some(63),
        "fcntl" => Some(72),
        "flock" => Some(73),
        "fsync" => Some(74),
        "fdatasync" => Some(75),
        "truncate" => Some(76),
        "ftruncate" => Some(77),
        "getdents" => Some(78),
        "getcwd" => Some(79),
        "chdir" => Some(80),
        "fchdir" => Some(81),
        "rename" => Some(82),
        "mkdir" => Some(83),
        "rmdir" => Some(84),
        "creat" => Some(85),
        "link" => Some(86),
        "unlink" => Some(87),
        "symlink" => Some(88),
        "readlink" => Some(89),
        "chmod" => Some(90),
        "fchmod" => Some(91),
        "chown" => Some(92),
        "fchown" => Some(93),
        "lchown" => Some(94),
        "umask" => Some(95),
        "gettimeofday" => Some(96),
        "getrlimit" => Some(97),
        "getrusage" => Some(98),
        "sysinfo" => Some(99),
        "ptrace" => Some(101),
        "getuid" => Some(102),
        "syslog" => Some(103),
        "getgid" => Some(104),
        "setuid" => Some(105),
        "setgid" => Some(106),
        "geteuid" => Some(107),
        "getegid" => Some(108),
        "setpgid" => Some(109),
        "getppid" => Some(110),
        "getpgrp" => Some(111),
        "setsid" => Some(112),
        "getgroups" => Some(115),
        "setgroups" => Some(116),
        "setresuid" => Some(117),
        "getresuid" => Some(118),
        "setresgid" => Some(119),
        "getresgid" => Some(120),
        "sigaltstack" => Some(131),
        "mknod" => Some(133),
        "personality" => Some(135),
        "statfs" => Some(137),
        "fstatfs" => Some(138),
        "pivot_root" => Some(155),
        "prctl" => Some(157),
        "arch_prctl" => Some(158),
        "adjtimex" => Some(159),
        "setrlimit" => Some(160),
        "chroot" => Some(161),
        "sync" => Some(162),
        "acct" => Some(163),
        "settimeofday" => Some(164),
        "mount" => Some(165),
        "umount2" => Some(166),
        "swapon" => Some(167),
        "swapoff" => Some(168),
        "reboot" => Some(169),
        "sethostname" => Some(170),
        "setdomainname" => Some(171),
        "init_module" => Some(175),
        "delete_module" => Some(176),
        "quotactl" => Some(179),
        "gettid" => Some(186),
        "futex" => Some(202),
        "sched_setaffinity" => Some(203),
        "sched_getaffinity" => Some(204),
        "epoll_create" => Some(213),
        "getdents64" => Some(217),
        "set_tid_address" => Some(218),
        "fadvise64" => Some(221),
        "clock_settime" => Some(227),
        "clock_gettime" => Some(228),
        "clock_getres" => Some(229),
        "clock_nanosleep" => Some(230),
        "exit_group" => Some(231),
        "epoll_wait" => Some(232),
        "epoll_ctl" => Some(233),
        "tgkill" => Some(234),
        "kexec_load" => Some(246),
        "waitid" => Some(247),
        "add_key" => Some(248),
        "request_key" => Some(249),
        "keyctl" => Some(250),
        "openat" => Some(257),
        "mkdirat" => Some(258),
        "mknodat" => Some(259),
        "fchownat" => Some(260),
        "newfstatat" => Some(262),
        "unlinkat" => Some(263),
        "renameat" => Some(264),
        "linkat" => Some(265),
        "symlinkat" => Some(266),
        "readlinkat" => Some(267),
        "fchmodat" => Some(268),
        "faccessat" => Some(269),
        "pselect6" => Some(270),
        "ppoll" => Some(271),
        "unshare" => Some(272),
        "set_robust_list" => Some(273),
        "get_robust_list" => Some(274),
        "splice" => Some(275),
        "utimensat" => Some(280),
        "epoll_pwait" => Some(281),
        "eventfd" => Some(284),
        "fallocate" => Some(285),
        "accept4" => Some(288),
        "eventfd2" => Some(290),
        "epoll_create1" => Some(291),
        "dup3" => Some(292),
        "pipe2" => Some(293),
        "inotify_init1" => Some(294),
        "preadv" => Some(295),
        "pwritev" => Some(296),
        "perf_event_open" => Some(298),
        "recvmmsg" => Some(299),
        "prlimit64" => Some(302),
        "open_by_handle_at" => Some(304),
        "clock_adjtime" => Some(305),
        "sendmmsg" => Some(307),
        "setns" => Some(308),
        "getcpu" => Some(309),
        "process_vm_readv" => Some(310),
        "process_vm_writev" => Some(311),
        "kcmp" => Some(312),
        "finit_module" => Some(313),
        "renameat2" => Some(316),
        "seccomp" => Some(317),
        "getrandom" => Some(318),
        "memfd_create" => Some(319),
        "kexec_file_load" => Some(320),
        "bpf" => Some(321),
        "execveat" => Some(322),
        "userfaultfd" => Some(323),
        "membarrier" => Some(324),
        "copy_file_range" => Some(326),
        "statx" => Some(332),
        "rseq" => Some(334),
        "pidfd_send_signal" => Some(424),
        "io_uring_setup" => Some(425),
        "io_uring_enter" => Some(426),
        "io_uring_register" => Some(427),
        "open_tree" => Some(428),
        "move_mount" => Some(429),
        "fsopen" => Some(430),
        "fsconfig" => Some(431),
        "fsmount" => Some(432),
        "fspick" => Some(433),
        "pidfd_open" => Some(434),
        "clone3" => Some(435),
        "close_range" => Some(436),
        "openat2" => Some(437),
        "faccessat2" => Some(439),
        "epoll_pwait2" => Some(441),
        "mount_setattr" => Some(442),
        _ => None,
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(clippy::too_many_lines)]
fn syscall_nr(name: &str) -> Option<u32> {
    match name {
        "getcwd" => Some(17),
        "eventfd2" => Some(19),
        "epoll_create1" => Some(20),
        "epoll_ctl" => Some(21),
        "epoll_pwait" => Some(22),
        "dup" => Some(23),
        "dup3" => Some(24),
        "fcntl" => Some(25),
        "inotify_init1" => Some(26),
        "ioctl" => Some(29),
        "flock" => Some(32),
        "mknodat" => Some(33),
        "mkdirat" => Some(34),
        "unlinkat" => Some(35),
        "symlinkat" => Some(36),
        "linkat" => Some(37),
        "umount2" => Some(39),
        "mount" => Some(40),
        "pivot_root" => Some(41),
        "statfs" => Some(43),
        "fstatfs" => Some(44),
        "truncate" => Some(45),
        "ftruncate" => Some(46),
        "fallocate" => Some(47),
        "faccessat" => Some(48),
        "chdir" => Some(49),
        "fchdir" => Some(50),
        "chroot" => Some(51),
        "fchmod" => Some(52),
        "fchmodat" => Some(53),
        "fchownat" => Some(54),
        "fchown" => Some(55),
        "openat" => Some(56),
        "close" => Some(57),
        "pipe2" => Some(59),
        "quotactl" => Some(60),
        "getdents64" => Some(61),
        "lseek" => Some(62),
        "read" => Some(63),
        "write" => Some(64),
        "readv" => Some(65),
        "writev" => Some(66),
        "pread64" => Some(67),
        "pwrite64" => Some(68),
        "preadv" => Some(69),
        "pwritev" => Some(70),
        "sendfile" => Some(71),
        "pselect6" => Some(72),
        "ppoll" => Some(73),
        "splice" => Some(76),
        "readlinkat" => Some(78),
        "newfstatat" => Some(79),
        "fstat" => Some(80),
        "sync" => Some(81),
        "fsync" => Some(82),
        "fdatasync" => Some(83),
        "utimensat" => Some(88),
        "acct" => Some(89),
        "exit" => Some(93),
        "exit_group" => Some(94),
        "waitid" => Some(95),
        "set_tid_address" => Some(96),
        "unshare" => Some(97),
        "futex" => Some(98),
        "set_robust_list" => Some(99),
        "get_robust_list" => Some(100),
        "nanosleep" => Some(101),
        "kexec_load" => Some(104),
        "init_module" => Some(105),
        "delete_module" => Some(106),
        "clock_settime" => Some(112),
        "clock_gettime" => Some(113),
        "clock_getres" => Some(114),
        "clock_nanosleep" => Some(115),
        "syslog" => Some(116),
        "ptrace" => Some(117),
        "sched_setaffinity" => Some(122),
        "sched_getaffinity" => Some(123),
        "sched_yield" => Some(124),
        "kill" => Some(129),
        "tgkill" => Some(131),
        "sigaltstack" => Some(132),
        "rt_sigaction" => Some(134),
        "rt_sigprocmask" => Some(135),
        "rt_sigreturn" => Some(139),
        "reboot" => Some(142),
        "setgid" => Some(144),
        "setuid" => Some(146),
        "setresuid" => Some(147),
        "getresuid" => Some(148),
        "setresgid" => Some(149),
        "getresgid" => Some(150),
        "setpgid" => Some(154),
        "getpgid" => Some(155),
        "setsid" => Some(157),
        "getgroups" => Some(158),
        "setgroups" => Some(159),
        "uname" => Some(160),
        "sethostname" => Some(161),
        "setdomainname" => Some(162),
        "umask" => Some(166),
        "prctl" => Some(167),
        "getcpu" => Some(168),
        "gettimeofday" => Some(169),
        "settimeofday" => Some(170),
        "adjtimex" => Some(171),
        "getpid" => Some(172),
        "getppid" => Some(173),
        "getuid" => Some(174),
        "geteuid" => Some(175),
        "getgid" => Some(176),
        "getegid" => Some(177),
        "gettid" => Some(178),
        "sysinfo" => Some(179),
        "socket" => Some(198),
        "socketpair" => Some(199),
        "bind" => Some(200),
        "listen" => Some(201),
        "accept" => Some(202),
        "connect" => Some(203),
        "getsockname" => Some(204),
        "getpeername" => Some(205),
        "sendto" => Some(206),
        "recvfrom" => Some(207),
        "setsockopt" => Some(208),
        "getsockopt" => Some(209),
        "shutdown" => Some(210),
        "sendmsg" => Some(211),
        "recvmsg" => Some(212),
        "brk" => Some(214),
        "munmap" => Some(215),
        "mremap" => Some(216),
        "add_key" => Some(217),
        "request_key" => Some(218),
        "keyctl" => Some(219),
        "clone" => Some(220),
        "execve" => Some(221),
        "mmap" => Some(222),
        "fadvise64" => Some(223),
        "swapon" => Some(224),
        "swapoff" => Some(225),
        "mprotect" => Some(226),
        "msync" => Some(227),
        "mincore" => Some(232),
        "madvise" => Some(233),
        "perf_event_open" => Some(241),
        "accept4" => Some(242),
        "recvmmsg" => Some(243),
        "wait4" => Some(260),
        "prlimit64" => Some(261),
        "open_by_handle_at" => Some(265),
        "clock_adjtime" => Some(266),
        "setns" => Some(268),
        "sendmmsg" => Some(269),
        "process_vm_readv" => Some(270),
        "process_vm_writev" => Some(271),
        "kcmp" => Some(272),
        "finit_module" => Some(273),
        "renameat2" => Some(276),
        "seccomp" => Some(277),
        "getrandom" => Some(278),
        "memfd_create" => Some(279),
        "bpf" => Some(280),
        "execveat" => Some(281),
        "userfaultfd" => Some(282),
        "membarrier" => Some(283),
        "copy_file_range" => Some(285),
        "statx" => Some(291),
        "rseq" => Some(293),
        "kexec_file_load" => Some(294),
        "pidfd_send_signal" => Some(424),
        "io_uring_setup" => Some(425),
        "io_uring_enter" => Some(426),
        "io_uring_register" => Some(427),
        "open_tree" => Some(428),
        "move_mount" => Some(429),
        "fsopen" => Some(430),
        "fsconfig" => Some(431),
        "fsmount" => Some(432),
        "fspick" => Some(433),
        "pidfd_open" => Some(434),
        "clone3" => Some(435),
        "close_range" => Some(436),
        "openat2" => Some(437),
        "faccessat2" => Some(439),
        "epoll_pwait2" => Some(441),
        "mount_setattr" => Some(442),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn compile_and_evaluate_oci_localhost_profile() {
        let profile = r#"{
            "defaultAction": "SCMP_ACT_ERRNO",
            "defaultErrnoRet": 1,
            "syscalls": [
                { "names": ["read", "write", "exit_group"], "action": "SCMP_ACT_ALLOW" },
                { "names": ["mkdir"], "action": "SCMP_ACT_LOG" }
            ]
        }"#;
        let prog = compile_oci_profile(profile).unwrap();
        let read_nr = syscall_nr("read").unwrap();
        let mount_nr = syscall_nr("mount").unwrap();
        assert_eq!(
            crate::sys::eval_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, read_nr),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            crate::sys::eval_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, mount_nr),
            SECCOMP_RET_ERRNO_EPERM
        );
        // Path traversal is rejected.
        assert!(validate_localhost_path("../etc/passwd").is_err());
        assert!(validate_localhost_path("/abs.json").is_err());
        assert!(validate_localhost_path("profiles/audit.json").is_ok());
    }
}
