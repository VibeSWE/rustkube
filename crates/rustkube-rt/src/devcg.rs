//! Per-container device cgroup (F-301): a cgroup v2 `BPF_PROG_TYPE_CGROUP_DEVICE`
//! program attached to every non-privileged container leaf.
//!
//! The policy matches what containerd's CRI plugin + runc give a Kubernetes
//! container, rule for rule:
//!
//! * a **non-privileged** container: containerd's default spec denies every
//!   device (`{allow: false, access: rwm}`), and runc then appends its
//!   `AllowedDevices` ([`RUNC_DEFAULT_ALLOW`]): `mknod` of any char or block
//!   device, and read/write/mknod of `null`, `random`, `full`, `tty`, `zero`,
//!   `urandom`, the `pts` slaves, `ptmx` and `net/tun`. Everything else is
//!   denied with `EPERM` at `open` (and at `mknod` for a type the list does not
//!   cover), whatever the mount flags of the node's filesystem.
//! * a **privileged** container: `WithAllDevicesAllowed`, i.e. no restriction —
//!   no program is attached.
//!
//! Further allow entries for devices the runtime itself hands to a container
//! (a CRI `Device`, a device-plugin allocation) are appended with
//! [`attach_default_deny`]'s `extra` rules.
//!
//! Lifetime: the attachment belongs to the cgroup, not to a descriptor or a
//! process. It stays in force after the launcher exits, across an rt respawn and
//! a server detach/adopt, until the leaf is removed; descendants inherit it, and
//! with `BPF_F_ALLOW_MULTI` a program attached below it can only narrow access.
//! Nothing is journaled: the policy is derived from the container's existing
//! `privileged` bit at launch.
//!
//! Scope and floor: only `--isolation full` creates container leaves, so
//! `--isolation none` has no leaf and no program (and never sets
//! [`crate::api::CAP_DEVICE_CGROUP`]). Loading needs `CONFIG_CGROUP_BPF`,
//! `CAP_BPF` (or `CAP_SYS_ADMIN`) and `bpf(2)` not filtered by seccomp; before
//! Linux 5.11 the program's memory is charged to `RLIMIT_MEMLOCK` instead of
//! the memory cgroup, so a low memlock limit refuses it there.

use std::io;

/// `BPF_DEVCG_ACC_MKNOD`.
pub const ACC_MKNOD: u8 = 1;
/// `BPF_DEVCG_ACC_READ`.
pub const ACC_READ: u8 = 2;
/// `BPF_DEVCG_ACC_WRITE`.
pub const ACC_WRITE: u8 = 4;
/// `rwm`.
pub const ACC_RWM: u8 = ACC_MKNOD | ACC_READ | ACC_WRITE;

/// Device type of a rule (`BPF_DEVCG_DEV_*`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DevType {
    /// `a`: char and block.
    Any,
    /// `c` (`BPF_DEVCG_DEV_CHAR` = 2).
    Char,
    /// `b` (`BPF_DEVCG_DEV_BLOCK` = 1).
    Block,
}

impl DevType {
    /// The kernel's `BPF_DEVCG_DEV_*` value (`Any` has none).
    #[must_use]
    pub const fn kernel(self) -> Option<u32> {
        match self {
            Self::Any => None,
            Self::Char => Some(2),
            Self::Block => Some(1),
        }
    }
}

/// One allow rule: `type major:minor access`; `None` is the `*` wildcard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceRule {
    /// Device type.
    pub ty: DevType,
    /// Major number, or any.
    pub major: Option<u32>,
    /// Minor number, or any.
    pub minor: Option<u32>,
    /// Allowed `ACC_*` bits.
    pub access: u8,
}

const fn c(major: u32, minor: Option<u32>, access: u8) -> DeviceRule {
    DeviceRule {
        ty: DevType::Char,
        major: Some(major),
        minor,
        access,
    }
}

/// runc's `libcontainer/specconv.AllowedDevices`, in its order: the allow list
/// every non-privileged container gets after containerd's deny-all.
pub const RUNC_DEFAULT_ALLOW: [DeviceRule; 11] = [
    // `c *:* m`, `b *:* m`: mknod of any device (opening it stays denied).
    DeviceRule {
        ty: DevType::Char,
        major: None,
        minor: None,
        access: ACC_MKNOD,
    },
    DeviceRule {
        ty: DevType::Block,
        major: None,
        minor: None,
        access: ACC_MKNOD,
    },
    c(1, Some(3), ACC_RWM),    // /dev/null
    c(1, Some(8), ACC_RWM),    // /dev/random
    c(1, Some(7), ACC_RWM),    // /dev/full
    c(5, Some(0), ACC_RWM),    // /dev/tty
    c(1, Some(5), ACC_RWM),    // /dev/zero
    c(1, Some(9), ACC_RWM),    // /dev/urandom
    c(136, None, ACC_RWM),     // /dev/pts/*
    c(5, Some(2), ACC_RWM),    // /dev/ptmx
    c(10, Some(200), ACC_RWM), // /dev/net/tun
];

/// The reference decision: does any rule allow `access` (every requested bit)
/// on `ty major:minor`? `ty` is the kernel's `BPF_DEVCG_DEV_*` value.
#[must_use]
pub fn allows(rules: &[DeviceRule], ty: u32, major: u32, minor: u32, access: u32) -> bool {
    rules.iter().any(|r| {
        r.ty.kernel().is_none_or(|t| t == ty)
            && r.major.is_none_or(|m| m == major)
            && r.minor.is_none_or(|m| m == minor)
            && access & !u32::from(r.access) == 0
    })
}

// `struct bpf_insn` opcodes used by the generator.
const LDX_MEM_W: u8 = 0x61;
const MOV64_REG: u8 = 0xbf;
const MOV64_IMM: u8 = 0xb7;
const AND64_IMM: u8 = 0x57;
const RSH64_IMM: u8 = 0x77;
const JNE_IMM: u8 = 0x55;
const EXIT: u8 = 0x95;

/// One `struct bpf_insn` as its native 8-byte word (little-endian targets:
/// `dst_reg` is the low nibble of byte 1, `src_reg` the high one).
const fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    let o = off.to_ne_bytes();
    let i = imm.to_ne_bytes();
    u64::from_ne_bytes([
        code,
        (dst & 0xf) | (src << 4),
        o[0],
        o[1],
        i[0],
        i[1],
        i[2],
        i[3],
    ])
}

/// A number as a 32-bit immediate. Valid majors (12 bits) and minors (20 bits)
/// always fit; anything else becomes `-1`, which the 64-bit compare against a
/// zero-extended `u32` never equals, so such a rule matches nothing.
fn imm(v: u32) -> i32 {
    i32::try_from(v).unwrap_or(-1)
}

/// Generates the program: `R1` = `struct bpf_cgroup_dev_ctx { u32 access_type;
/// u32 major; u32 minor; }`; returns 1 (allow) when a rule matches, else 0.
///
/// Registers: `R2` = access bits, `R3` = type, `R4` = major, `R5` = minor,
/// `R6` = scratch. Rule blocks only jump forward to the next block.
#[must_use]
pub fn program(rules: &[DeviceRule]) -> Vec<u64> {
    let mut p = vec![
        insn(LDX_MEM_W, 2, 1, 0, 0),
        insn(MOV64_REG, 3, 2, 0, 0),
        insn(AND64_IMM, 3, 0, 0, 0xffff),
        insn(RSH64_IMM, 2, 0, 0, 16),
        insn(LDX_MEM_W, 4, 1, 4, 0),
        insn(LDX_MEM_W, 5, 1, 8, 0),
    ];
    for r in rules {
        // Each skip is a jump to the end of this block (patched below).
        let mut block: Vec<(u64, bool)> = Vec::with_capacity(7);
        if let Some(t) = r.ty.kernel() {
            block.push((insn(JNE_IMM, 3, 0, 0, imm(t)), true));
        }
        if r.access & ACC_RWM != ACC_RWM {
            block.push((insn(MOV64_REG, 6, 2, 0, 0), false));
            block.push((insn(AND64_IMM, 6, 0, 0, !i32::from(r.access)), false));
            block.push((insn(JNE_IMM, 6, 0, 0, 0), true));
        }
        if let Some(m) = r.major {
            block.push((insn(JNE_IMM, 4, 0, 0, imm(m)), true));
        }
        if let Some(m) = r.minor {
            block.push((insn(JNE_IMM, 5, 0, 0, imm(m)), true));
        }
        block.push((insn(MOV64_IMM, 0, 0, 0, 1), false));
        block.push((insn(EXIT, 0, 0, 0, 0), false));
        let n = block.len();
        for (i, (w, skip)) in block.into_iter().enumerate() {
            p.push(if skip { with_off(w, n - i - 1) } else { w });
        }
    }
    p.push(insn(MOV64_IMM, 0, 0, 0, 0));
    p.push(insn(EXIT, 0, 0, 0, 0));
    p
}

/// `w` with its `off` field set to `off` (a block is at most 7 instructions).
fn with_off(w: u64, off: usize) -> u64 {
    let mut b = w.to_ne_bytes();
    let o = i16::try_from(off).unwrap_or(i16::MAX).to_ne_bytes();
    b[2] = o[0];
    b[3] = o[1];
    u64::from_ne_bytes(b)
}

/// Program name shown by `bpftool prog` (≤ 15 bytes).
pub const PROG_NAME: &str = "rk_devices";

/// Attaches the default-deny program — [`RUNC_DEFAULT_ALLOW`] followed by
/// `extra` — to the cgroup directory `dir`. Must run before any container
/// process joins the cgroup.
///
/// # Errors
/// Loading or attaching failed (no `CONFIG_CGROUP_BPF`, no `CAP_BPF` /
/// `CAP_SYS_ADMIN`, `bpf(2)` blocked by seccomp, a verifier rejection). The
/// launcher then runs the container without the program, with `nodev` on every
/// mount as the barrier (the pre-F-301 state), and logs a WARN.
pub fn attach_default_deny(dir: &std::fs::File, extra: &[DeviceRule]) -> io::Result<()> {
    let mut rules = RUNC_DEFAULT_ALLOW.to_vec();
    rules.extend_from_slice(extra);
    let insns = program(&rules);
    let prog = match crate::sys::bpf_load_cgroup_device(&insns, PROG_NAME, None) {
        Ok(p) => p,
        Err(e) => return Err(load_failed(&insns, &e)),
    };
    crate::sys::bpf_attach_cgroup_device(dir, &prog)
        .map_err(|e| io::Error::new(e.kind(), format!("attach device cgroup program: {e}")))
}

/// F-298(a): the human text of a launch refused because a non-privileged
/// container asked for device nodes on a `hostPath` bind (no `nodev`,
/// [`crate::api::MountSpec::devices`]) while its device program is not
/// attached ([`crate::cgroup::applied::DEVICES`] unset: the host refused
/// `bpf(2)`, or the container has no cgroup leaf). Such a bind is never
/// attached without `nodev` and without the program.
///
/// Typed on the Rust side, string-stable on the wire: the launcher's error
/// (`mount <path>: DEVCG_REFUSED; refusing`) reaches the kubelet as the
/// start error text with the existing error code, never as a new
/// `ErrorCode` (an older peer would fail to decode the whole response).
/// Match it with [`is_devcg_refusal`].
pub const DEVCG_REFUSED: &str = "device access needs the device cgroup, which is not attached";

/// Whether device programs attach on this host, as the rt last saw it
/// ([`crate::api::CAP_DEVICE_CGROUP`] is set only for
/// [`AttachState::Attaches`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachState {
    /// Not probed: `--isolation none` (no leaf, no program), or before the
    /// start-up probe.
    Unknown,
    /// The start-up probe or the last non-privileged launch attached one.
    Attaches,
    /// The host refused the last attach (probe or launch).
    Refused,
}

/// The scratch cgroup [`probe_attach`] creates under the rt's cgroup parent.
/// `@` is outside the pod-uid and container-id alphabets, so it never aliases
/// a `pod-<uid>` cgroup (and the orphan sweep ignores it).
pub const PROBE_LEAF: &str = "@devcg-probe";

/// F-301: attaches the default-deny program to an empty scratch cgroup
/// ([`PROBE_LEAF`]) under `cgroup_parent` and removes it again (the
/// attachment goes with the cgroup), so the rt knows before any pod whether
/// this host lets it attach device programs.
///
/// # Errors
/// The scratch cgroup could not be created, or [`attach_default_deny`]'s
/// error.
pub fn probe_attach(cgroup_parent: &std::path::Path) -> io::Result<()> {
    let leaf = cgroup_parent.join(PROBE_LEAF);
    match std::fs::create_dir(&leaf) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let r = crate::cgroup::open_cgroup_dir(&leaf).and_then(|d| attach_default_deny(&d, &[]));
    drop(std::fs::remove_dir(&leaf));
    r
}

/// `true` when an [`attach_default_deny`] error is the kernel rejecting the
/// program or the attachment itself (`EINVAL`: a verifier or ABI mismatch,
/// i.e. a RustKube bug or an unsupported kernel; `E2BIG`: the cgroup already
/// holds 64 programs), not the host's policy (`EPERM`, `ENOSYS`, a seccomp
/// `EACCES`): those get a louder log line. Decided by the error kind, which
/// [`attach_default_deny`] keeps from the errno.
#[must_use]
pub fn is_kernel_rejection(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::ArgumentListTooLong
    )
}

/// `true` when `msg` (a start error) is a [`DEVCG_REFUSED`] refusal.
#[must_use]
pub fn is_devcg_refusal(msg: &str) -> bool {
    msg.contains(DEVCG_REFUSED)
}

/// Retries the load with the verifier log, for the error text.
#[cold]
#[inline(never)]
fn load_failed(insns: &[u64], e: &io::Error) -> io::Error {
    let mut log = vec![0u8; 16 * 1024];
    let detail = match crate::sys::bpf_load_cgroup_device(insns, PROG_NAME, Some(&mut log)) {
        Ok(_) => String::new(),
        // Refused before the verifier ran (`EPERM`, seccomp): it logged nothing.
        Err(_) if log.first().is_none_or(|&b| b == 0) => String::new(),
        Err(_) => {
            let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
            let text = String::from_utf8_lossy(log.get(..end).unwrap_or_default());
            let lines: Vec<&str> = text.lines().collect();
            let from = lines.len().saturating_sub(3);
            lines.get(from..).unwrap_or_default().join(" | ")
        }
    };
    let msg = if detail.is_empty() {
        format!("load device cgroup program: {e}")
    } else {
        format!("load device cgroup program: {e}; verifier: {detail}")
    };
    // The kind is kept, so callers tell a policy refusal from a rejection
    // ([`is_kernel_rejection`]).
    io::Error::new(e.kind(), msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-298(a): the refusal text is part of the wire contract (the kubelet
    /// side maps it to a `DeviceCgroupUnavailable` Warning event); changing
    /// it breaks an older or newer peer's match.
    #[test]
    fn devcg_refusal_text_is_pinned() {
        assert_eq!(
            DEVCG_REFUSED,
            "device access needs the device cgroup, which is not attached"
        );
        assert!(is_devcg_refusal(&format!(
            "start: mount /dev/dri: {DEVCG_REFUSED}; refusing"
        )));
        assert!(!is_devcg_refusal(
            "mount /dev: device access (a volume without nodev) is not allowed in a pod \
             with hostUsers: false"
        ));
    }

    /// F-301 s1b: a host policy refusal is not a kernel rejection; the
    /// kind survives [`load_failed`]'s rewrap.
    #[test]
    fn kernel_rejection_is_told_from_policy() {
        let raw = |n| io::Error::from_raw_os_error(n);
        assert!(is_kernel_rejection(&raw(libc::EINVAL)));
        assert!(is_kernel_rejection(&raw(libc::E2BIG)));
        for n in [libc::EPERM, libc::ENOSYS, libc::EACCES] {
            assert!(!is_kernel_rejection(&raw(n)), "errno {n}");
        }
        let wrapped = io::Error::new(raw(libc::EINVAL).kind(), "attach device cgroup program");
        assert!(is_kernel_rejection(&wrapped));
    }

    /// F-301 s1b: the probe cgroup can never alias a pod cgroup.
    #[test]
    fn probe_leaf_is_no_pod_cgroup() {
        assert!(!PROBE_LEAF.starts_with("pod-"));
        assert!(crate::ids::PodUid::new(PROBE_LEAF).is_none());
    }

    /// A minimal interpreter for exactly the generator's instruction set; any
    /// other opcode, a backward jump or running off the end panics.
    fn run(p: &[u64], access_type: u32, major: u32, minor: u32) -> u64 {
        let ctx = [access_type, major, minor];
        let mut r = [0u64; 11];
        let mut pc = 0usize;
        loop {
            let b = p[pc].to_ne_bytes();
            let (code, dst, src) = (b[0], usize::from(b[1] & 0xf), usize::from(b[1] >> 4));
            let off = i16::from_ne_bytes([b[2], b[3]]);
            let imm = i32::from_ne_bytes([b[4], b[5], b[6], b[7]]);
            let imm64 = i64::from(imm).cast_unsigned();
            pc += 1;
            match code {
                LDX_MEM_W => {
                    assert_eq!(src, 1, "loads only from the ctx");
                    r[dst] = u64::from(ctx[usize::try_from(off).unwrap() / 4]);
                }
                MOV64_REG => r[dst] = r[src],
                MOV64_IMM => r[dst] = imm64,
                AND64_IMM => r[dst] &= imm64,
                RSH64_IMM => r[dst] >>= imm,
                JNE_IMM => {
                    assert!(off >= 0, "forward jumps only");
                    if r[dst] != imm64 {
                        pc += usize::try_from(off).unwrap();
                    }
                }
                EXIT => return r[0],
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    const CHAR: u32 = 2;
    const BLOCK: u32 = 1;

    fn ctx(ty: u32, access: u32) -> u32 {
        (access << 16) | ty
    }

    /// The generated program decides exactly like the reference matcher on a
    /// grid around every rule, for every access combination and both types.
    #[test]
    fn program_matches_reference() {
        let extra = [
            DeviceRule {
                ty: DevType::Block,
                major: Some(7),
                minor: Some(0),
                access: ACC_READ,
            },
            DeviceRule {
                ty: DevType::Any,
                major: Some(226),
                minor: None,
                access: ACC_READ | ACC_WRITE,
            },
        ];
        let mut rules = RUNC_DEFAULT_ALLOW.to_vec();
        rules.extend_from_slice(&extra);
        for set in [&RUNC_DEFAULT_ALLOW[..], &rules[..], &[]] {
            let p = program(set);
            let mut n = 0;
            for ty in [BLOCK, CHAR, 0, 3] {
                for major in [0, 1, 4, 5, 7, 8, 10, 136, 137, 226, 4095, u32::MAX] {
                    for minor in [0, 1, 2, 3, 5, 7, 8, 9, 11, 128, 200, 201, u32::MAX] {
                        for access in 0..8 {
                            let want = allows(set, ty, major, minor, access);
                            let got = run(&p, ctx(ty, access), major, minor);
                            assert_eq!(got, u64::from(want), "{ty} {major}:{minor} acc {access}");
                            n += usize::from(want);
                        }
                    }
                }
            }
            assert_eq!(n == 0, set.is_empty(), "an empty list allows nothing");
        }
    }

    /// The runc default, spot-checked against its documented meaning.
    #[test]
    fn runc_default_semantics() {
        let p = program(&RUNC_DEFAULT_ALLOW);
        let rw = u32::from(ACC_READ | ACC_WRITE);
        let m = u32::from(ACC_MKNOD);
        let ok = |ty, maj, min, acc| run(&p, ctx(ty, acc), maj, min) == 1;
        for (maj, min) in [
            (1, 3),
            (1, 5),
            (1, 7),
            (1, 8),
            (1, 9),
            (5, 0),
            (5, 2),
            (136, 4),
            (10, 200),
        ] {
            assert!(ok(CHAR, maj, min, rw), "c {maj}:{min} rw");
            assert!(ok(CHAR, maj, min, rw | m), "c {maj}:{min} rwm");
        }
        // Not on the list: /dev/kmsg, /dev/mem, /dev/console, /dev/fuse,
        // /dev/loop-control, a GPU node, a disk, a loop device.
        for (ty, maj, min) in [
            (CHAR, 1, 11),
            (CHAR, 1, 1),
            (CHAR, 5, 1),
            (CHAR, 10, 229),
            (CHAR, 10, 237),
            (CHAR, 226, 0),
            (BLOCK, 8, 0),
            (BLOCK, 7, 0),
        ] {
            assert!(
                !ok(ty, maj, min, u32::from(ACC_READ)),
                "{ty} {maj}:{min} read"
            );
            assert!(
                !ok(ty, maj, min, u32::from(ACC_WRITE)),
                "{ty} {maj}:{min} write"
            );
            // ... but `mknod` of any char/block node is allowed, as in runc.
            assert!(ok(ty, maj, min, m), "{ty} {maj}:{min} mknod");
            assert!(!ok(ty, maj, min, m | u32::from(ACC_READ)));
        }
        // An unknown device type is denied. (The kernel defines only the three
        // access bits; an `rwm` rule, as in runc's program, checks no access.)
        assert!(!ok(0, 1, 3, rw));
    }

    #[test]
    fn instruction_encoding() {
        // `r2 = *(u32 *)(r1 + 4)`: 61 12 04 00 00 00 00 00 on little-endian.
        assert_eq!(
            insn(LDX_MEM_W, 2, 1, 4, 0).to_ne_bytes(),
            [0x61, 0x12, 4, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            insn(JNE_IMM, 5, 0, 3, 200).to_ne_bytes(),
            [0x55, 0x05, 3, 0, 200, 0, 0, 0]
        );
        assert_eq!(imm(u32::MAX), -1);
        let p = program(&RUNC_DEFAULT_ALLOW);
        assert!(p.len() < 100, "{}", p.len());
        assert_eq!(p.last().copied(), Some(insn(EXIT, 0, 0, 0, 0)));
    }
}
