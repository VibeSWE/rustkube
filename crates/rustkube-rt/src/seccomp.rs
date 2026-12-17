//! Zero-dependency OCI `Localhost` seccomp profile loader and classic-BPF
//! compiler (no `serde`, no `libseccomp`).
//!
//! Profiles are loaded and compiled in the parent process **before** `fork()`,
//! producing a flat `Vec<SockFilter>` that the forked child installs via
//! [`crate::sys::install_seccomp_bpf`] with zero heap allocation.

use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, ResolveFlags, open, openat2};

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
/// Opens `root` as a pinned directory fd and resolves `rel` beneath it with
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` so symlinks escaping
/// `root`, magiclinks, and symlink-swap TOCTOU races fail closed in the kernel.
///
/// # Errors
/// Validation, confinement, I/O, JSON parse, or unsupported-architecture errors.
pub fn load_localhost_profile(root: &Path, rel: &str) -> io::Result<Vec<SockFilter>> {
    validate_localhost_path(rel)?;
    let root_fd = open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        let io_err = io::Error::from(e);
        io::Error::new(
            io_err.kind(),
            format!("seccomp root {:?}: {io_err}", root.display()),
        )
    })?;
    let file_fd = openat2(
        &root_fd,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|e| {
        if e == rustix::io::Errno::XDEV || e == rustix::io::Errno::LOOP {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("seccomp profile {rel:?} escapes seccomp root: {e}"),
            )
        } else {
            let io_err = io::Error::from(e);
            io::Error::new(io_err.kind(), format!("seccomp profile {rel:?}: {io_err}"))
        }
    })?;
    let file = std::fs::File::from(file_fd);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_PROFILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("seccomp profile {rel:?} is not a bounded regular file"),
        ));
    }
    let mut raw = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_PROFILE_BYTES + 1).read_to_end(&mut raw)?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_PROFILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("seccomp profile {rel:?} exceeds {MAX_PROFILE_BYTES} bytes"),
        ));
    }
    let text = String::from_utf8(raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("seccomp profile {rel:?} is not valid UTF-8: {e}"),
        )
    })?;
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
            match obj_get(eobj, "args") {
                None | Some(JsonVal::Null) => {}
                Some(JsonVal::Arr(args)) if args.is_empty() => {}
                Some(_) => {
                    return Err(bad_data(
                        "OCI seccomp syscalls[].args argument filtering is not supported (failing closed)",
                    ));
                }
            }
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
                    } else if ret != SECCOMP_RET_ALLOW {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "unknown syscall {name:?} in non-SCMP_ACT_ALLOW seccomp rule (failing closed)"
                            ),
                        ));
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

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn syscall_nr(name: &str) -> Option<u32> {
    SYSCALL_TABLE
        .binary_search_by_key(&name, |&(n, _)| n)
        .ok()
        .and_then(|idx| SYSCALL_TABLE.get(idx).map(|&(_, nr)| nr))
}

#[cfg(target_arch = "x86_64")]
#[rustfmt::skip]
const SYSCALL_TABLE: &[(&str, u32)] = &[
    ("_sysctl", 156), ("accept", 43), ("accept4", 288), ("access", 21), ("acct", 163),
    ("add_key", 248), ("adjtimex", 159), ("afs_syscall", 183), ("alarm", 37),
    ("arch_prctl", 158), ("bind", 49), ("bpf", 321), ("brk", 12), ("cachestat", 451),
    ("capget", 125), ("capset", 126), ("chdir", 80), ("chmod", 90), ("chown", 92),
    ("chroot", 161), ("clock_adjtime", 305), ("clock_getres", 229), ("clock_gettime", 228),
    ("clock_nanosleep", 230), ("clock_settime", 227), ("clone", 56), ("clone3", 435),
    ("close", 3), ("close_range", 436), ("connect", 42), ("copy_file_range", 326), ("creat", 85),
    ("create_module", 174), ("delete_module", 176), ("dup", 32), ("dup2", 33), ("dup3", 292),
    ("epoll_create", 213), ("epoll_create1", 291), ("epoll_ctl", 233), ("epoll_ctl_old", 214),
    ("epoll_pwait", 281), ("epoll_pwait2", 441), ("epoll_wait", 232), ("epoll_wait_old", 215),
    ("eventfd", 284), ("eventfd2", 290), ("execve", 59), ("execveat", 322), ("exit", 60),
    ("exit_group", 231), ("faccessat", 269), ("faccessat2", 439), ("fadvise64", 221),
    ("fallocate", 285), ("fanotify_init", 300), ("fanotify_mark", 301), ("fchdir", 81),
    ("fchmod", 91), ("fchmodat", 268), ("fchmodat2", 452), ("fchown", 93), ("fchownat", 260),
    ("fchroot", 472), ("fcntl", 72), ("fdatasync", 75), ("fgetxattr", 193),
    ("file_getattr", 468), ("file_setattr", 469), ("finit_module", 313), ("flistxattr", 196),
    ("flock", 73), ("fork", 57), ("fremovexattr", 199), ("fsconfig", 431), ("fsetxattr", 190),
    ("fsmount", 432), ("fsopen", 430), ("fspick", 433), ("fstat", 5), ("fstatfs", 138),
    ("fsync", 74), ("ftruncate", 77), ("futex", 202), ("futex_requeue", 456),
    ("futex_wait", 455), ("futex_waitv", 449), ("futex_wake", 454), ("futimesat", 261),
    ("get_kernel_syms", 177), ("get_mempolicy", 239), ("get_robust_list", 274),
    ("get_thread_area", 211), ("getcpu", 309), ("getcwd", 79), ("getdents", 78),
    ("getdents64", 217), ("getegid", 108), ("geteuid", 107), ("getgid", 104), ("getgroups", 115),
    ("getitimer", 36), ("getpeername", 52), ("getpgid", 121), ("getpgrp", 111), ("getpid", 39),
    ("getpmsg", 181), ("getppid", 110), ("getpriority", 140), ("getrandom", 318),
    ("getresgid", 120), ("getresuid", 118), ("getrlimit", 97), ("getrusage", 98),
    ("getsid", 124), ("getsockname", 51), ("getsockopt", 55), ("gettid", 186),
    ("gettimeofday", 96), ("getuid", 102), ("getxattr", 191), ("getxattrat", 464),
    ("init_module", 175), ("inotify_add_watch", 254), ("inotify_init", 253),
    ("inotify_init1", 294), ("inotify_rm_watch", 255), ("io_cancel", 210), ("io_destroy", 207),
    ("io_getevents", 208), ("io_pgetevents", 333), ("io_setup", 206), ("io_submit", 209),
    ("io_uring_enter", 426), ("io_uring_register", 427), ("io_uring_setup", 425), ("ioctl", 16),
    ("ioperm", 173), ("iopl", 172), ("ioprio_get", 252), ("ioprio_set", 251), ("kcmp", 312),
    ("kexec_file_load", 320), ("kexec_load", 246), ("keyctl", 250), ("kill", 62),
    ("landlock_add_rule", 445), ("landlock_create_ruleset", 444),
    ("landlock_restrict_self", 446), ("lchown", 94), ("lgetxattr", 192), ("link", 86),
    ("linkat", 265), ("listen", 50), ("listmount", 458), ("listns", 470), ("listxattr", 194),
    ("listxattrat", 465), ("llistxattr", 195), ("lookup_dcookie", 212), ("lremovexattr", 198),
    ("lseek", 8), ("lsetxattr", 189), ("lsm_get_self_attr", 459), ("lsm_list_modules", 461),
    ("lsm_set_self_attr", 460), ("lstat", 6), ("madvise", 28), ("map_shadow_stack", 453),
    ("mbind", 237), ("membarrier", 324), ("memfd_create", 319), ("memfd_secret", 447),
    ("migrate_pages", 256), ("mincore", 27), ("mkdir", 83), ("mkdirat", 258), ("mknod", 133),
    ("mknodat", 259), ("mlock", 149), ("mlock2", 325), ("mlockall", 151), ("mmap", 9),
    ("modify_ldt", 154), ("mount", 165), ("mount_setattr", 442), ("move_mount", 429),
    ("move_pages", 279), ("mprotect", 10), ("mq_getsetattr", 245), ("mq_notify", 244),
    ("mq_open", 240), ("mq_timedreceive", 243), ("mq_timedsend", 242), ("mq_unlink", 241),
    ("mremap", 25), ("mseal", 462), ("msgctl", 71), ("msgget", 68), ("msgrcv", 70),
    ("msgsnd", 69), ("msync", 26), ("munlock", 150), ("munlockall", 152), ("munmap", 11),
    ("name_to_handle_at", 303), ("nanosleep", 35), ("newfstatat", 262), ("nfsservctl", 180),
    ("open", 2), ("open_by_handle_at", 304), ("open_tree", 428), ("open_tree_attr", 467),
    ("openat", 257), ("openat2", 437), ("pause", 34), ("perf_event_open", 298),
    ("personality", 135), ("pidfd_getfd", 438), ("pidfd_open", 434), ("pidfd_send_signal", 424),
    ("pipe", 22), ("pipe2", 293), ("pivot_root", 155), ("pkey_alloc", 330), ("pkey_free", 331),
    ("pkey_mprotect", 329), ("poll", 7), ("ppoll", 271), ("prctl", 157), ("pread64", 17),
    ("preadv", 295), ("preadv2", 327), ("prlimit64", 302), ("process_madvise", 440),
    ("process_mrelease", 448), ("process_vm_readv", 310), ("process_vm_writev", 311),
    ("pselect6", 270), ("ptrace", 101), ("putpmsg", 182), ("pwrite64", 18), ("pwritev", 296),
    ("pwritev2", 328), ("query_module", 178), ("quotactl", 179), ("quotactl_fd", 443),
    ("read", 0), ("readahead", 187), ("readlink", 89), ("readlinkat", 267), ("readv", 19),
    ("reboot", 169), ("recvfrom", 45), ("recvmmsg", 299), ("recvmsg", 47),
    ("remap_file_pages", 216), ("removexattr", 197), ("removexattrat", 466), ("rename", 82),
    ("renameat", 264), ("renameat2", 316), ("request_key", 249), ("restart_syscall", 219),
    ("rmdir", 84), ("rseq", 334), ("rseq_slice_yield", 471), ("rt_sigaction", 13),
    ("rt_sigpending", 127), ("rt_sigprocmask", 14), ("rt_sigqueueinfo", 129),
    ("rt_sigreturn", 15), ("rt_sigsuspend", 130), ("rt_sigtimedwait", 128),
    ("rt_tgsigqueueinfo", 297), ("sched_get_priority_max", 146), ("sched_get_priority_min", 147),
    ("sched_getaffinity", 204), ("sched_getattr", 315), ("sched_getparam", 143),
    ("sched_getscheduler", 145), ("sched_rr_get_interval", 148), ("sched_setaffinity", 203),
    ("sched_setattr", 314), ("sched_setparam", 142), ("sched_setscheduler", 144),
    ("sched_yield", 24), ("seccomp", 317), ("security", 185), ("select", 23), ("semctl", 66),
    ("semget", 64), ("semop", 65), ("semtimedop", 220), ("sendfile", 40), ("sendmmsg", 307),
    ("sendmsg", 46), ("sendto", 44), ("set_mempolicy", 238), ("set_mempolicy_home_node", 450),
    ("set_robust_list", 273), ("set_thread_area", 205), ("set_tid_address", 218),
    ("setdomainname", 171), ("setfsgid", 123), ("setfsuid", 122), ("setgid", 106),
    ("setgroups", 116), ("sethostname", 170), ("setitimer", 38), ("setns", 308),
    ("setpgid", 109), ("setpriority", 141), ("setregid", 114), ("setresgid", 119),
    ("setresuid", 117), ("setreuid", 113), ("setrlimit", 160), ("setsid", 112),
    ("setsockopt", 54), ("settimeofday", 164), ("setuid", 105), ("setxattr", 188),
    ("setxattrat", 463), ("shmat", 30), ("shmctl", 31), ("shmdt", 67), ("shmget", 29),
    ("shutdown", 48), ("sigaltstack", 131), ("signalfd", 282), ("signalfd4", 289),
    ("socket", 41), ("socketpair", 53), ("splice", 275), ("stat", 4), ("statfs", 137),
    ("statmount", 457), ("statx", 332), ("swapoff", 168), ("swapon", 167), ("symlink", 88),
    ("symlinkat", 266), ("sync", 162), ("sync_file_range", 277), ("syncfs", 306), ("sysfs", 139),
    ("sysinfo", 99), ("syslog", 103), ("tee", 276), ("tgkill", 234), ("time", 201),
    ("timer_create", 222), ("timer_delete", 226), ("timer_getoverrun", 225),
    ("timer_gettime", 224), ("timer_settime", 223), ("timerfd_create", 283),
    ("timerfd_gettime", 287), ("timerfd_settime", 286), ("times", 100), ("tkill", 200),
    ("truncate", 76), ("tuxcall", 184), ("umask", 95), ("umount2", 166), ("uname", 63),
    ("unlink", 87), ("unlinkat", 263), ("unshare", 272), ("uprobe", 336), ("uretprobe", 335),
    ("uselib", 134), ("userfaultfd", 323), ("ustat", 136), ("utime", 132), ("utimensat", 280),
    ("utimes", 235), ("vfork", 58), ("vhangup", 153), ("vmsplice", 278), ("vserver", 236),
    ("wait4", 61), ("waitid", 247), ("write", 1), ("writev", 20),
];

#[cfg(target_arch = "aarch64")]
#[rustfmt::skip]
const SYSCALL_TABLE: &[(&str, u32)] = &[
    ("accept", 202), ("accept4", 242), ("acct", 89), ("add_key", 217), ("adjtimex", 171),
    ("bind", 200), ("bpf", 280), ("brk", 214), ("cachestat", 451), ("capget", 90),
    ("capset", 91), ("chdir", 49), ("chroot", 51), ("clock_adjtime", 266),
    ("clock_adjtime64", 405), ("clock_getres", 114), ("clock_getres_time64", 406),
    ("clock_gettime", 113), ("clock_gettime64", 403), ("clock_nanosleep", 115),
    ("clock_nanosleep_time64", 407), ("clock_settime", 112), ("clock_settime64", 404),
    ("clone", 220), ("clone3", 435), ("close", 57), ("close_range", 436), ("connect", 203),
    ("copy_file_range", 285), ("delete_module", 106), ("dup", 23), ("dup3", 24),
    ("epoll_create1", 20), ("epoll_ctl", 21), ("epoll_pwait", 22), ("epoll_pwait2", 441),
    ("eventfd2", 19), ("execve", 221), ("execveat", 281), ("exit", 93), ("exit_group", 94),
    ("faccessat", 48), ("faccessat2", 439), ("fadvise64", 223), ("fallocate", 47),
    ("fanotify_init", 262), ("fanotify_mark", 263), ("fchdir", 50), ("fchmod", 52),
    ("fchmodat", 53), ("fchmodat2", 452), ("fchown", 55), ("fchownat", 54), ("fchroot", 472),
    ("fcntl", 25), ("fdatasync", 83), ("fgetxattr", 10), ("file_getattr", 468),
    ("file_setattr", 469), ("finit_module", 273), ("flistxattr", 13), ("flock", 32),
    ("fremovexattr", 16), ("fsconfig", 431), ("fsetxattr", 7), ("fsmount", 432), ("fsopen", 430),
    ("fspick", 433), ("fstat", 80), ("fstat64", 80), ("fstatat", 79), ("fstatat64", 79),
    ("fstatfs", 44), ("fsync", 82), ("ftruncate", 46), ("futex", 98), ("futex_requeue", 456),
    ("futex_time64", 422), ("futex_wait", 455), ("futex_waitv", 449), ("futex_wake", 454),
    ("get_mempolicy", 236), ("get_robust_list", 100), ("getcpu", 168), ("getcwd", 17),
    ("getdents64", 61), ("getegid", 177), ("geteuid", 175), ("getgid", 176), ("getgroups", 158),
    ("getitimer", 102), ("getpeername", 205), ("getpgid", 155), ("getpid", 172),
    ("getppid", 173), ("getpriority", 141), ("getrandom", 278), ("getresgid", 150),
    ("getresuid", 148), ("getrlimit", 163), ("getrusage", 165), ("getsid", 156),
    ("getsockname", 204), ("getsockopt", 209), ("gettid", 178), ("gettimeofday", 169),
    ("getuid", 174), ("getxattr", 8), ("getxattrat", 464), ("init_module", 105),
    ("inotify_add_watch", 27), ("inotify_init1", 26), ("inotify_rm_watch", 28), ("io_cancel", 3),
    ("io_destroy", 1), ("io_getevents", 4), ("io_pgetevents", 292),
    ("io_pgetevents_time64", 416), ("io_setup", 0), ("io_submit", 2), ("io_uring_enter", 426),
    ("io_uring_register", 427), ("io_uring_setup", 425), ("ioctl", 29), ("ioprio_get", 31),
    ("ioprio_set", 30), ("kcmp", 272), ("kexec_file_load", 294), ("kexec_load", 104),
    ("keyctl", 219), ("kill", 129), ("landlock_add_rule", 445), ("landlock_create_ruleset", 444),
    ("landlock_restrict_self", 446), ("lgetxattr", 9), ("linkat", 37), ("listen", 201),
    ("listmount", 458), ("listns", 470), ("listxattr", 11), ("listxattrat", 465),
    ("llistxattr", 12), ("lookup_dcookie", 18), ("lremovexattr", 15), ("lseek", 62),
    ("lsetxattr", 6), ("lsm_get_self_attr", 459), ("lsm_list_modules", 461),
    ("lsm_set_self_attr", 460), ("madvise", 233), ("map_shadow_stack", 453), ("mbind", 235),
    ("membarrier", 283), ("memfd_create", 279), ("memfd_secret", 447), ("migrate_pages", 238),
    ("mincore", 232), ("mkdirat", 34), ("mknodat", 33), ("mlock", 228), ("mlock2", 284),
    ("mlockall", 230), ("mmap", 222), ("mount", 40), ("mount_setattr", 442), ("move_mount", 429),
    ("move_pages", 239), ("mprotect", 226), ("mq_getsetattr", 185), ("mq_notify", 184),
    ("mq_open", 180), ("mq_timedreceive", 183), ("mq_timedreceive_time64", 419),
    ("mq_timedsend", 182), ("mq_timedsend_time64", 418), ("mq_unlink", 181), ("mremap", 216),
    ("mseal", 462), ("msgctl", 187), ("msgget", 186), ("msgrcv", 188), ("msgsnd", 189),
    ("msync", 227), ("munlock", 229), ("munlockall", 231), ("munmap", 215),
    ("name_to_handle_at", 264), ("nanosleep", 101), ("newfstatat", 79), ("nfsservctl", 42),
    ("open_by_handle_at", 265), ("open_tree", 428), ("open_tree_attr", 467), ("openat", 56),
    ("openat2", 437), ("perf_event_open", 241), ("personality", 92), ("pidfd_getfd", 438),
    ("pidfd_open", 434), ("pidfd_send_signal", 424), ("pipe2", 59), ("pivot_root", 41),
    ("pkey_alloc", 289), ("pkey_free", 290), ("pkey_mprotect", 288), ("ppoll", 73),
    ("ppoll_time64", 414), ("prctl", 167), ("pread64", 67), ("preadv", 69), ("preadv2", 286),
    ("prlimit64", 261), ("process_madvise", 440), ("process_mrelease", 448),
    ("process_vm_readv", 270), ("process_vm_writev", 271), ("pselect6", 72),
    ("pselect6_time64", 413), ("ptrace", 117), ("pwrite64", 68), ("pwritev", 70),
    ("pwritev2", 287), ("quotactl", 60), ("quotactl_fd", 443), ("read", 63), ("readahead", 213),
    ("readlinkat", 78), ("readv", 65), ("reboot", 142), ("recvfrom", 207), ("recvmmsg", 243),
    ("recvmmsg_time64", 417), ("recvmsg", 212), ("remap_file_pages", 234), ("removexattr", 14),
    ("removexattrat", 466), ("renameat", 38), ("renameat2", 276), ("request_key", 218),
    ("restart_syscall", 128), ("rseq", 293), ("rseq_slice_yield", 471), ("rt_sigaction", 134),
    ("rt_sigpending", 136), ("rt_sigprocmask", 135), ("rt_sigqueueinfo", 138),
    ("rt_sigreturn", 139), ("rt_sigsuspend", 133), ("rt_sigtimedwait", 137),
    ("rt_sigtimedwait_time64", 421), ("rt_tgsigqueueinfo", 240), ("sched_get_priority_max", 125),
    ("sched_get_priority_min", 126), ("sched_getaffinity", 123), ("sched_getattr", 275),
    ("sched_getparam", 121), ("sched_getscheduler", 120), ("sched_rr_get_interval", 127),
    ("sched_rr_get_interval_time64", 423), ("sched_setaffinity", 122), ("sched_setattr", 274),
    ("sched_setparam", 118), ("sched_setscheduler", 119), ("sched_yield", 124), ("seccomp", 277),
    ("semctl", 191), ("semget", 190), ("semop", 193), ("semtimedop", 192),
    ("semtimedop_time64", 420), ("sendfile", 71), ("sendmmsg", 269), ("sendmsg", 211),
    ("sendto", 206), ("set_mempolicy", 237), ("set_mempolicy_home_node", 450),
    ("set_robust_list", 99), ("set_tid_address", 96), ("setdomainname", 162), ("setfsgid", 152),
    ("setfsuid", 151), ("setgid", 144), ("setgroups", 159), ("sethostname", 161),
    ("setitimer", 103), ("setns", 268), ("setpgid", 154), ("setpriority", 140),
    ("setregid", 143), ("setresgid", 149), ("setresuid", 147), ("setreuid", 145),
    ("setrlimit", 164), ("setsid", 157), ("setsockopt", 208), ("settimeofday", 170),
    ("setuid", 146), ("setxattr", 5), ("setxattrat", 463), ("shmat", 196), ("shmctl", 195),
    ("shmdt", 197), ("shmget", 194), ("shutdown", 210), ("sigaltstack", 132), ("signalfd4", 74),
    ("socket", 198), ("socketpair", 199), ("splice", 76), ("statfs", 43), ("statmount", 457),
    ("statx", 291), ("swapoff", 225), ("swapon", 224), ("symlinkat", 36), ("sync", 81),
    ("sync_file_range", 84), ("sync_file_range2", 84), ("syncfs", 267), ("sysinfo", 179),
    ("syslog", 116), ("tee", 77), ("tgkill", 131), ("timer_create", 107), ("timer_delete", 111),
    ("timer_getoverrun", 109), ("timer_gettime", 108), ("timer_gettime64", 408),
    ("timer_settime", 110), ("timer_settime64", 409), ("timerfd_create", 85),
    ("timerfd_gettime", 87), ("timerfd_gettime64", 410), ("timerfd_settime", 86),
    ("timerfd_settime64", 411), ("times", 153), ("tkill", 130), ("truncate", 45), ("umask", 166),
    ("umount2", 39), ("uname", 160), ("unlinkat", 35), ("unshare", 97), ("userfaultfd", 282),
    ("utimensat", 88), ("utimensat_time64", 412), ("vhangup", 58), ("vmsplice", 75),
    ("wait4", 260), ("waitid", 95), ("write", 64), ("writev", 66),
];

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

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn exploit_seccomp_args_and_unknown_deny_syscall_fail_closed() {
        let with_args = r#"{
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{
                "names": ["clone"],
                "action": "SCMP_ACT_ALLOW",
                "args": [{"index": 0, "value": 0, "op": "SCMP_CMP_EQ"}]
            }]
        }"#;
        assert!(
            compile_oci_profile(with_args).is_err(),
            "syscalls[].args must fail closed rather than allowing syscall unconditionally"
        );

        let unknown_deny = r#"{
            "defaultAction": "SCMP_ACT_ALLOW",
            "syscalls": [{
                "names": ["definitely_not_a_real_syscall_xyz"],
                "action": "SCMP_ACT_ERRNO"
            }]
        }"#;
        assert!(
            compile_oci_profile(unknown_deny).is_err(),
            "unknown syscall in non-ALLOW rule must fail closed"
        );

        // Table must be strictly sorted for binary_search_by_key and cover all RuntimeDefault denied syscalls.
        for pair in SYSCALL_TABLE.windows(2) {
            if let [a, b] = pair {
                assert!(
                    a.0 < b.0,
                    "SYSCALL_TABLE out of order: {:?} >= {:?}",
                    a.0,
                    b.0
                );
            }
        }
        for &nr in &crate::sys::RUNTIME_DEFAULT_DENIED_SYSCALLS {
            assert!(
                SYSCALL_TABLE.iter().any(|&(_, n)| n == nr),
                "SYSCALL_TABLE missing RUNTIME_DEFAULT_DENIED_SYSCALLS entry {nr}"
            );
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn exploit_seccomp_localhost_symlink_escape_rejected_by_openat2() {
        let base = std::env::temp_dir().join(format!("rk-seccomp-escape-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("seccomp");
        let outside = base.join("outside.json");
        std::fs::create_dir_all(&root).unwrap();
        let valid_json = r#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW"}]}"#;
        std::fs::write(&outside, valid_json).unwrap();
        std::fs::write(root.join("ok.json"), valid_json).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape.json")).unwrap();

        let ok_res = load_localhost_profile(&root, "ok.json");
        let esc_res = load_localhost_profile(&root, "escape.json");
        let _ = std::fs::remove_dir_all(&base);

        assert!(ok_res.is_ok(), "valid profile failed: {ok_res:?}");
        let err = esc_res.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "got: {err}");
    }
}
