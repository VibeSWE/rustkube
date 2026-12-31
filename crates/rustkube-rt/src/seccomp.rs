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
#[cfg(any(test, target_arch = "x86_64"))]
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_JMP_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
const SECCOMP_RET_ERRNO_BASE: u32 = 0x0005_0000;
const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = SECCOMP_RET_ERRNO_BASE | 1;
const SECCOMP_RET_ERRNO_ENOSYS: u32 = SECCOMP_RET_ERRNO_BASE | 38;

#[allow(clippy::cast_sign_loss)]
const _: () = assert!(SECCOMP_RET_ERRNO_EPERM == (SECCOMP_RET_ERRNO_BASE | (libc::EPERM as u32)));
#[allow(clippy::cast_sign_loss)]
const _: () = assert!(SECCOMP_RET_ERRNO_ENOSYS == (SECCOMP_RET_ERRNO_BASE | (libc::ENOSYS as u32)));

/// Byte offset of `seccomp_data.nr` (`include/uapi/linux/seccomp.h`).
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
/// Byte offset of `seccomp_data.arch`.
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
/// Byte offset of the low 32-bit word of `seccomp_data.args[0]` on
/// little-endian architectures (`x86_64` and `aarch64`, where `clone(2)` takes
/// `flags` in `args[0]`).
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
const SECCOMP_DATA_ARG0_LO_OFFSET: u32 = 16;

/// CNCF / containerd / Docker / CRI-O namespace creation mask for `clone(2)`
/// (`containerd/containerd` `contrib/seccomp/seccomp_default.go`, `moby/moby#42681`):
/// `CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`.
pub const CLONE_NS_FLAG_MASK: u32 = 0x7E02_0000;

const _: () = assert!(
    CLONE_NS_FLAG_MASK
        == (0x0002_0000 // CLONE_NEWNS
            | 0x0200_0000 // CLONE_NEWCGROUP
            | 0x0400_0000 // CLONE_NEWUTS
            | 0x0800_0000 // CLONE_NEWIPC
            | 0x1000_0000 // CLONE_NEWUSER
            | 0x2000_0000 // CLONE_NEWPID
            | 0x4000_0000) // CLONE_NEWNET
);

#[cfg(target_arch = "x86_64")]
const CURRENT_AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const CURRENT_AUDIT_ARCH: u32 = 0xC000_00B7;

#[cfg(target_arch = "x86_64")]
pub(crate) const SYS_CLONE_NR: u32 = 56;
#[cfg(target_arch = "aarch64")]
pub(crate) const SYS_CLONE_NR: u32 = 220;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) const SYS_CLONE3_NR: u32 = 435;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
const _: () = assert!(SYS_CLONE_NR == libc::SYS_clone as u32);
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
const _: () = assert!(SYS_CLONE3_NR == libc::SYS_clone3 as u32);

/// `__X32_SYSCALL_BIT` (`arch/x86/include/uapi/asm/unistd.h`): x32-ABI
/// syscalls arrive with `AUDIT_ARCH_X86_64` and `nr | 0x4000_0000`, so a filter
/// that only compares native numbers would let `__X32_SYSCALL_BIT | SYS_mount`
/// bypass every denial. `RuntimeDefault` rejects the whole x32 range up front.
#[cfg(target_arch = "x86_64")]
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Dangerous host/kernel syscalls denied (`EPERM`) by the built-in Kubernetes
/// `RuntimeDefault` seccomp profile (verified against Linux `unistd_64.h` /
/// `asm-generic/unistd.h`). `clone` and `clone3` are handled separately
/// according to containerd's `RuntimeDefault` specification (`CAP_SYS_ADMIN`
/// gating, `clone` `0x7E02_0000` flag mask, `clone3 -> ENOSYS`).
#[cfg(target_arch = "x86_64")]
pub(crate) const RUNTIME_DEFAULT_DENIED_SYSCALLS: [u32; 62] = [
    103, // syslog
    134, // uselib
    135, // personality
    139, // sysfs
    153, // vhangup
    154, // modify_ldt
    155, // pivot_root
    156, // _sysctl
    159, // adjtimex
    163, // acct
    164, // settimeofday
    165, // mount
    166, // umount2
    167, // swapon
    168, // swapoff
    169, // reboot
    170, // sethostname
    171, // setdomainname
    172, // iopl
    173, // ioperm
    174, // create_module
    175, // init_module
    176, // delete_module
    177, // get_kernel_syms
    178, // query_module
    179, // quotactl
    180, // nfsservctl
    212, // lookup_dcookie
    227, // clock_settime
    237, // mbind
    238, // set_mempolicy
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    256, // migrate_pages
    272, // unshare
    279, // move_pages
    298, // perf_event_open
    304, // open_by_handle_at
    305, // clock_adjtime
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    312, // kcmp
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
    443, // quotactl_fd
    450, // set_mempolicy_home_node
    467, // open_tree_attr
];

#[cfg(target_arch = "aarch64")]
pub(crate) const RUNTIME_DEFAULT_DENIED_SYSCALLS: [u32; 52] = [
    18,  // lookup_dcookie
    39,  // umount2
    40,  // mount
    41,  // pivot_root
    58,  // vhangup
    60,  // quotactl
    89,  // acct
    92,  // personality
    97,  // unshare
    104, // kexec_load
    105, // init_module
    106, // delete_module
    112, // clock_settime
    116, // syslog
    142, // reboot
    161, // sethostname
    162, // setdomainname
    170, // settimeofday
    171, // adjtimex
    217, // add_key
    218, // request_key
    219, // keyctl
    224, // swapon
    225, // swapoff
    235, // mbind
    237, // set_mempolicy
    238, // migrate_pages
    239, // move_pages
    241, // perf_event_open
    265, // open_by_handle_at
    266, // clock_adjtime
    268, // setns
    270, // process_vm_readv
    271, // process_vm_writev
    272, // kcmp
    273, // finit_module
    280, // bpf
    282, // userfaultfd
    294, // kexec_file_load
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
    443, // quotactl_fd
    450, // set_mempolicy_home_node
    467, // open_tree_attr
];

#[cfg(target_arch = "x86_64")]
const X32_GUARD_LEN: usize = 1;
#[cfg(target_arch = "aarch64")]
const X32_GUARD_LEN: usize = 0;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SECCOMP_HDR_LEN: usize = 4 + X32_GUARD_LEN;

/// Total instruction count of the hardened (`!CAP_SYS_ADMIN`) `RuntimeDefault`
/// classic-BPF program (`clone3 -> ENOSYS`, `clone` masked by `0x7E02_0000`).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub const RUNTIME_DEFAULT_SECCOMP_PROG_LEN: usize =
    SECCOMP_HDR_LEN + RUNTIME_DEFAULT_DENIED_SYSCALLS.len() + 7;

/// Total instruction count of the `CAP_SYS_ADMIN` `RuntimeDefault` classic-BPF
/// program (`clone` and `clone3` allowed unrestricted).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub const RUNTIME_DEFAULT_SECCOMP_CAP_SYS_ADMIN_PROG_LEN: usize =
    SECCOMP_HDR_LEN + RUNTIME_DEFAULT_DENIED_SYSCALLS.len() + 2;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const _: () = {
    assert!(RUNTIME_DEFAULT_DENIED_SYSCALLS.len() + 5 <= u8::MAX as usize);
    assert!(SYS_CLONE_NR != SYS_CLONE3_NR);
    #[cfg(target_arch = "x86_64")]
    {
        assert!(SYS_CLONE_NR < X32_SYSCALL_BIT);
        assert!(SYS_CLONE3_NR < X32_SYSCALL_BIT);
    }
    let mut i = 0;
    while i < RUNTIME_DEFAULT_DENIED_SYSCALLS.len() {
        // BCE: `const` compile-time table invariant; `i < len`, so OOB is a compile error.
        #[allow(clippy::indexing_slicing)]
        let nr = RUNTIME_DEFAULT_DENIED_SYSCALLS[i];
        assert!(nr != SYS_CLONE_NR);
        assert!(nr != SYS_CLONE3_NR);
        #[cfg(target_arch = "x86_64")]
        assert!(nr < X32_SYSCALL_BIT);
        if i > 0 {
            // BCE: `const` compile-time table invariant; `0 < i < len`, so `i - 1 < len`.
            #[allow(clippy::indexing_slicing)]
            let prev = RUNTIME_DEFAULT_DENIED_SYSCALLS[i - 1];
            assert!(prev < nr);
        }
        i += 1;
    }
};

/// Builds the static classic-BPF program for Kubernetes `RuntimeDefault` when
/// `CAP_SYS_ADMIN` is **not** in the container's bounding capability set.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[must_use]
pub const fn build_runtime_default_seccomp_bpf() -> [SockFilter; RUNTIME_DEFAULT_SECCOMP_PROG_LEN] {
    const N: usize = RUNTIME_DEFAULT_DENIED_SYSCALLS.len();
    const H: usize = SECCOMP_HDR_LEN;
    let mut prog = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; RUNTIME_DEFAULT_SECCOMP_PROG_LEN];
    prog[0] = SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_ARCH_OFFSET,
    };
    prog[1] = SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: CURRENT_AUDIT_ARCH,
    };
    prog[2] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    };
    prog[3] = SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_NR_OFFSET,
    };
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(clippy::cast_possible_truncation)]
        let jt = (N + 5) as u8;
        prog[4] = SockFilter {
            code: BPF_JMP_JGE_K,
            jt,
            jf: 0,
            k: X32_SYSCALL_BIT,
        };
    }
    let mut i = 0;
    while i < N {
        #[allow(clippy::cast_possible_truncation)]
        let jt = (N + 4 - i) as u8;
        // BCE: `const` seccomp builder; `i < N` and `prog.len() == H + N + 7`, so OOB is a compile error.
        #[allow(clippy::indexing_slicing)]
        {
            prog[H + i] = SockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: RUNTIME_DEFAULT_DENIED_SYSCALLS[i],
            };
        }
        i += 1;
    }
    prog[H + N] = SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 5,
        jf: 0,
        k: SYS_CLONE3_NR,
    };
    prog[H + N + 1] = SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: 2,
        k: SYS_CLONE_NR,
    };
    prog[H + N + 2] = SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_ARG0_LO_OFFSET,
    };
    prog[H + N + 3] = SockFilter {
        code: BPF_JMP_JSET_K,
        jt: 1,
        jf: 0,
        k: CLONE_NS_FLAG_MASK,
    };
    prog[H + N + 4] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    prog[H + N + 5] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    };
    prog[H + N + 6] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_ENOSYS,
    };
    prog
}

/// Builds the static classic-BPF program for Kubernetes `RuntimeDefault` when
/// `CAP_SYS_ADMIN` **is** in the container's bounding capability set: `clone` and
/// `clone3` are allowed unrestricted while the native denylist, foreign-arch
/// guard, and `x86_64` x32 guard remain enforced.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[must_use]
pub const fn build_runtime_default_seccomp_bpf_cap_sys_admin()
-> [SockFilter; RUNTIME_DEFAULT_SECCOMP_CAP_SYS_ADMIN_PROG_LEN] {
    const N: usize = RUNTIME_DEFAULT_DENIED_SYSCALLS.len();
    const H: usize = SECCOMP_HDR_LEN;
    let mut prog = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; RUNTIME_DEFAULT_SECCOMP_CAP_SYS_ADMIN_PROG_LEN];
    prog[0] = SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_ARCH_OFFSET,
    };
    prog[1] = SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: CURRENT_AUDIT_ARCH,
    };
    prog[2] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    };
    prog[3] = SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_NR_OFFSET,
    };
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(clippy::cast_possible_truncation)]
        let jt = (N + 1) as u8;
        prog[4] = SockFilter {
            code: BPF_JMP_JGE_K,
            jt,
            jf: 0,
            k: X32_SYSCALL_BIT,
        };
    }
    let mut i = 0;
    while i < N {
        #[allow(clippy::cast_possible_truncation)]
        let jt = (N - i) as u8;
        // BCE: `const` seccomp builder; `i < N` and `prog.len() == H + N + 2`, so OOB is a compile error.
        #[allow(clippy::indexing_slicing)]
        {
            prog[H + i] = SockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: RUNTIME_DEFAULT_DENIED_SYSCALLS[i],
            };
        }
        i += 1;
    }
    prog[H + N] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    prog[H + N + 1] = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    };
    prog
}

/// Evaluates a classic-BPF seccomp filter against `(arch, nr)` with zeroed
/// syscall arguments (for testing).
#[cfg(test)]
pub(crate) fn eval_seccomp_bpf(prog: &[SockFilter], arch: u32, nr: u32) -> u32 {
    eval_seccomp_bpf_with_args(prog, arch, nr, [0; 6])
}

/// Evaluates a classic-BPF seccomp filter against `(arch, nr, args)` using the
/// exact Linux `struct seccomp_data` byte layout (for testing).
#[cfg(test)]
pub(crate) fn eval_seccomp_bpf_with_args(
    prog: &[SockFilter],
    arch: u32,
    nr: u32,
    args: [u64; 6],
) -> u32 {
    let mut a = 0u32;
    let mut pc = 0usize;
    while pc < prog.len() {
        let ins = prog[pc];
        match ins.code {
            BPF_LD_W_ABS => {
                a = match ins.k {
                    0 => nr,
                    4 => arch,
                    8 | 12 => 0,
                    k if (16..64).contains(&k) && k % 4 == 0 => {
                        let idx = ((k - 16) / 8) as usize;
                        let is_hi = ((k - 16) % 8) == 4;
                        let word = args[idx];
                        #[cfg(target_endian = "little")]
                        #[allow(clippy::cast_possible_truncation)]
                        let v = if is_hi {
                            (word >> 32) as u32
                        } else {
                            word as u32
                        };
                        #[cfg(target_endian = "big")]
                        #[allow(clippy::cast_possible_truncation)]
                        let v = if is_hi {
                            word as u32
                        } else {
                            (word >> 32) as u32
                        };
                        v
                    }
                    k => panic!("unexpected seccomp_data offset {k}"),
                };
                pc += 1;
            }
            BPF_JMP_JEQ_K => {
                pc += 1 + usize::from(if a == ins.k { ins.jt } else { ins.jf });
            }
            BPF_JMP_JGE_K => {
                pc += 1 + usize::from(if a >= ins.k { ins.jt } else { ins.jf });
            }
            BPF_JMP_JSET_K => {
                pc += 1 + usize::from(if (a & ins.k) != 0 { ins.jt } else { ins.jf });
            }
            BPF_RET_K => return ins.k,
            op => panic!("unexpected BPF opcode {op:#x} at pc {pc}"),
        }
    }
    panic!("seccomp BPF program ran off the end without RET");
}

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
                { "names": ["mkdirat"], "action": "SCMP_ACT_LOG" }
            ]
        }"#;
        let prog = compile_oci_profile(profile).unwrap();
        let read_nr = syscall_nr("read").unwrap();
        let mount_nr = syscall_nr("mount").unwrap();
        // Both supported architectures have mkdirat. Only x86_64 has mkdir.
        let mkdirat_nr = syscall_nr("mkdirat").unwrap();
        assert_eq!(
            crate::sys::eval_seccomp_bpf(&prog, CURRENT_AUDIT_ARCH, mkdirat_nr),
            SECCOMP_RET_LOG
        );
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
        drop(std::fs::remove_dir_all(&base));
        let root = base.join("seccomp");
        let outside = base.join("outside.json");
        std::fs::create_dir_all(&root).unwrap();
        let valid_json = r#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW"}]}"#;
        std::fs::write(&outside, valid_json).unwrap();
        std::fs::write(root.join("ok.json"), valid_json).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape.json")).unwrap();

        let ok_res = load_localhost_profile(&root, "ok.json");
        let esc_res = load_localhost_profile(&root, "escape.json");
        drop(std::fs::remove_dir_all(&base));

        assert!(ok_res.is_ok(), "valid profile failed: {ok_res:?}");
        let err = esc_res.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "got: {err}");
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn assert_seccomp_header_and_denylist(prog: &[SockFilter], eperm_idx: usize) {
        let h = SECCOMP_HDR_LEN;
        assert_eq!(
            (prog[0].k, prog[1].jt, prog[2].k, prog[3].k),
            (
                SECCOMP_DATA_ARCH_OFFSET,
                1,
                SECCOMP_RET_ERRNO_EPERM,
                SECCOMP_DATA_NR_OFFSET
            )
        );
        for (i, &nr) in RUNTIME_DEFAULT_DENIED_SYSCALLS.iter().enumerate() {
            let idx = h + i;
            assert_eq!(
                (
                    prog[idx].k,
                    idx + 1 + usize::from(prog[idx].jt),
                    prog[idx].jf
                ),
                (nr, eperm_idx, 0)
            );
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn runtime_default_seccomp_bpf_jump_targets_are_exact() {
        let prog = build_runtime_default_seccomp_bpf();
        let (h, n) = (SECCOMP_HDR_LEN, RUNTIME_DEFAULT_DENIED_SYSCALLS.len());
        assert_eq!(prog.len(), h + n + 7);
        assert_seccomp_header_and_denylist(&prog, h + n + 5);
        assert_eq!(
            (
                prog[h + n].code,
                prog[h + n].k,
                h + n + 1 + usize::from(prog[h + n].jt),
                prog[h + n].jf
            ),
            (BPF_JMP_JEQ_K, SYS_CLONE3_NR, h + n + 6, 0)
        );
        assert_eq!(
            (
                prog[h + n + 1].code,
                prog[h + n + 1].k,
                prog[h + n + 1].jt,
                h + n + 2 + usize::from(prog[h + n + 1].jf)
            ),
            (BPF_JMP_JEQ_K, SYS_CLONE_NR, 0, h + n + 4)
        );
        assert_eq!(
            (prog[h + n + 2].code, prog[h + n + 2].k),
            (BPF_LD_W_ABS, SECCOMP_DATA_ARG0_LO_OFFSET)
        );
        assert_eq!(
            (
                prog[h + n + 3].code,
                prog[h + n + 3].k,
                h + n + 4 + usize::from(prog[h + n + 3].jt),
                prog[h + n + 3].jf
            ),
            (BPF_JMP_JSET_K, CLONE_NS_FLAG_MASK, h + n + 5, 0)
        );
        assert_eq!(
            (prog[h + n + 4].k, prog[h + n + 5].k, prog[h + n + 6].k),
            (
                SECCOMP_RET_ALLOW,
                SECCOMP_RET_ERRNO_EPERM,
                SECCOMP_RET_ERRNO_ENOSYS
            )
        );
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn runtime_default_seccomp_cap_sys_admin_jump_targets_are_exact() {
        let priv_prog = build_runtime_default_seccomp_bpf_cap_sys_admin();
        let (h, n) = (SECCOMP_HDR_LEN, RUNTIME_DEFAULT_DENIED_SYSCALLS.len());
        assert_eq!(priv_prog.len(), h + n + 2);
        assert_seccomp_header_and_denylist(&priv_prog, h + n + 1);
        assert_eq!(
            (priv_prog[h + n].k, priv_prog[h + n + 1].k),
            (SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO_EPERM)
        );
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn runtime_default_seccomp_bpf_semantics_deny_list_and_foreign_arch() {
        let hardened = build_runtime_default_seccomp_bpf();
        let with_cap_sys_admin = build_runtime_default_seccomp_bpf_cap_sys_admin();
        for prog in [&hardened[..], &with_cap_sys_admin[..]] {
            for &nr in &RUNTIME_DEFAULT_DENIED_SYSCALLS {
                assert_eq!(
                    eval_seccomp_bpf(prog, CURRENT_AUDIT_ARCH, nr),
                    SECCOMP_RET_ERRNO_EPERM,
                    "native denied syscall {nr} must be EPERM"
                );
            }
            for nr in [0u32, 1, 39, 59, 63, 172, 221] {
                if RUNTIME_DEFAULT_DENIED_SYSCALLS.contains(&nr) {
                    continue;
                }
                assert_eq!(
                    eval_seccomp_bpf(prog, CURRENT_AUDIT_ARCH, nr),
                    SECCOMP_RET_ALLOW
                );
            }
            for arch in [
                0x4000_0003u32,
                0x4000_0028,
                0xC000_003E ^ 0xC000_00B7 ^ CURRENT_AUDIT_ARCH,
                0,
            ] {
                if arch == CURRENT_AUDIT_ARCH {
                    continue;
                }
                for nr in [0u32, 1, 165, 40, SYS_CLONE_NR, SYS_CLONE3_NR] {
                    assert_eq!(eval_seccomp_bpf(prog, arch, nr), SECCOMP_RET_ERRNO_EPERM);
                }
            }
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn runtime_default_seccomp_bpf_clone_and_clone3_conformance() {
        const NS_FLAGS: [u64; 7] = [
            0x0002_0000, // CLONE_NEWNS
            0x0200_0000, // CLONE_NEWCGROUP
            0x0400_0000, // CLONE_NEWUTS
            0x0800_0000, // CLONE_NEWIPC
            0x1000_0000, // CLONE_NEWUSER
            0x2000_0000, // CLONE_NEWPID
            0x4000_0000, // CLONE_NEWNET
        ];
        const THREAD_FLAGS: u64 = 0x003D_0F00;
        const FORK_FLAGS: u64 = 17;
        const SIGN_EXTENDED_CLONE_IO: u64 = 0xFFFF_FFFF_8000_0000;
        let all_non_ns_bits: u64 = !u64::from(CLONE_NS_FLAG_MASK);

        let hardened = build_runtime_default_seccomp_bpf();
        let with_cap_sys_admin = build_runtime_default_seccomp_bpf_cap_sys_admin();

        for flag in NS_FLAGS {
            for extra in [
                0u64,
                FORK_FLAGS,
                THREAD_FLAGS,
                1u64 << 32,
                0xFFFF_FFFF_0000_0000,
                all_non_ns_bits,
            ] {
                let combined = flag | extra;
                assert_ne!(combined & u64::from(CLONE_NS_FLAG_MASK), 0);
                assert_eq!(
                    eval_seccomp_bpf_with_args(
                        &hardened,
                        CURRENT_AUDIT_ARCH,
                        SYS_CLONE_NR,
                        [combined, 0, 0, 0, 0, 0],
                    ),
                    SECCOMP_RET_ERRNO_EPERM,
                    "hardened RuntimeDefault must deny clone({combined:#x}) with EPERM"
                );
            }
        }
        for allowed_flags in [
            0u64,
            FORK_FLAGS,
            THREAD_FLAGS,
            0x8000_0000,
            SIGN_EXTENDED_CLONE_IO,
            1u64 << 32,
            0xDEAD_BEEF_0000_0011,
            all_non_ns_bits,
        ] {
            assert_eq!(allowed_flags & u64::from(CLONE_NS_FLAG_MASK), 0);
            assert_eq!(
                eval_seccomp_bpf_with_args(
                    &hardened,
                    CURRENT_AUDIT_ARCH,
                    SYS_CLONE_NR,
                    [allowed_flags, 0, 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW,
                "hardened RuntimeDefault must allow clone({allowed_flags:#x})"
            );
        }
        for arg0 in [0u64, 0x1000, u64::MAX] {
            let ret = eval_seccomp_bpf_with_args(
                &hardened,
                CURRENT_AUDIT_ARCH,
                SYS_CLONE3_NR,
                [arg0, 88, 0, 0, 0, 0],
            );
            assert_eq!(ret, SECCOMP_RET_ERRNO_ENOSYS);
            assert_ne!(ret, SECCOMP_RET_ALLOW);
            assert_ne!(ret, SECCOMP_RET_ERRNO_EPERM);
        }
        for flags in [
            0u64,
            FORK_FLAGS,
            THREAD_FLAGS,
            u64::from(CLONE_NS_FLAG_MASK),
            0x1000_0000 | 0x0002_0000 | FORK_FLAGS,
            u64::MAX,
        ] {
            assert_eq!(
                eval_seccomp_bpf_with_args(
                    &with_cap_sys_admin,
                    CURRENT_AUDIT_ARCH,
                    SYS_CLONE_NR,
                    [flags, 0, 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW
            );
        }
        assert_eq!(
            eval_seccomp_bpf_with_args(
                &with_cap_sys_admin,
                CURRENT_AUDIT_ARCH,
                SYS_CLONE3_NR,
                [0, 88, 0, 0, 0, 0],
            ),
            SECCOMP_RET_ALLOW
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn runtime_default_seccomp_bpf_rejects_x32_abi_syscalls() {
        const SYS_MOUNT: u32 = 165;
        let hardened = build_runtime_default_seccomp_bpf();
        let with_cap_sys_admin = build_runtime_default_seccomp_bpf_cap_sys_admin();
        assert_eq!(
            (
                hardened[4].code,
                hardened[4].k,
                5 + usize::from(hardened[4].jt)
            ),
            (BPF_JMP_JGE_K, X32_SYSCALL_BIT, hardened.len() - 2)
        );
        assert_eq!(
            (
                with_cap_sys_admin[4].code,
                with_cap_sys_admin[4].k,
                5 + usize::from(with_cap_sys_admin[4].jt)
            ),
            (BPF_JMP_JGE_K, X32_SYSCALL_BIT, with_cap_sys_admin.len() - 1)
        );
        for prog in [&hardened[..], &with_cap_sys_admin[..]] {
            assert_eq!(
                eval_seccomp_bpf(prog, CURRENT_AUDIT_ARCH, X32_SYSCALL_BIT | SYS_MOUNT),
                SECCOMP_RET_ERRNO_EPERM
            );
            for nr in [
                0u32,
                1,
                56,
                59,
                165,
                250,
                321,
                435,
                512,
                520,
                545,
                0x3FFF_FFFF,
            ] {
                assert_eq!(
                    eval_seccomp_bpf(prog, CURRENT_AUDIT_ARCH, X32_SYSCALL_BIT | nr),
                    SECCOMP_RET_ERRNO_EPERM,
                    "x32 nr {nr:#x} must be denied"
                );
            }
            assert_eq!(
                eval_seccomp_bpf(prog, CURRENT_AUDIT_ARCH, u32::MAX),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(
                eval_seccomp_bpf(prog, CURRENT_AUDIT_ARCH, 0),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_seccomp_bpf(prog, CURRENT_AUDIT_ARCH, 1),
                SECCOMP_RET_ALLOW
            );
        }
    }

    #[test]
    fn identity_plan_runtime_default_cap_sys_admin_detection() {
        use crate::launch::{IdentityPlan, Isolation, LaunchSpec, PRIVILEGED_CAPS};
        const CAP_SYS_ADMIN_BIT: u64 = 1u64 << 21;
        let plan_for = |caps: Option<u64>| {
            let mut spec = LaunchSpec {
                isolation: Some(Isolation::None),
                seccomp_runtime_default: true,
                caps,
                ..LaunchSpec::default()
            };
            spec.groups = rustix::process::getgroups()
                .unwrap()
                .into_iter()
                .map(rustix::process::Gid::as_raw)
                .collect();
            IdentityPlan::new(&spec).unwrap()
        };
        assert!(!plan_for(None).runtime_default_has_cap_sys_admin());
        assert!(!plan_for(Some(0)).runtime_default_has_cap_sys_admin());
        assert!(
            !plan_for(Some(PRIVILEGED_CAPS & !CAP_SYS_ADMIN_BIT))
                .runtime_default_has_cap_sys_admin()
        );
        assert!(plan_for(Some(CAP_SYS_ADMIN_BIT)).runtime_default_has_cap_sys_admin());
        assert!(plan_for(Some(PRIVILEGED_CAPS)).runtime_default_has_cap_sys_admin());
    }
}
