//! Hand-assembled `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` TCP socket-LB programs.
//!
//! The programs are emitted as raw eBPF instructions by a tiny label-resolving
//! assembler, so the workspace needs no clang, no `bpf-linker`, no nightly
//! `bpfel-unknown-none` target and no ELF relocation step: map fds are
//! patched straight into `BPF_LD_IMM64` (`BPF_PSEUDO_MAP_FD`) instructions.
//!
//! ## Hybrid TCP-only architecture (P1-6..P1-10)
//!
//! Only **TCP** sockets take the socket-level BPF fast path (`connect{4,6}` +
//! `getpeername{4,6}`):
//!
//! * **UDP stays on nftables conntrack** so unconnected UDP flows are never
//!   re-randomized per datagram, connected UDP is evicted on endpoint swap,
//!   dual VIPs sharing a backend never alias reverse-NAT state, and no global
//!   LRU revnat map can evict live replies under load.
//! * **`getpeername{4,6}` + `BPF_MAP_TYPE_SK_STORAGE`** (ADR-023 / P1-10):
//!   `connect{4,6}` stores the original `(VIP, vport)` and rewritten
//!   `(backend, bport)` in per-socket local storage (`rk_sk_revnat`) **before**
//!   rewriting `ctx`. If `bpf_sk_storage_get` fails (returns `NULL`), the
//!   program aborts the rewrite and falls through to nftables. `getpeername{4,6}`
//!   reads `rk_sk_revnat` and restores `(VIP, vport)` so TCP peers never see
//!   the rewritten backend address/port.
//! * **Netns scoping (`rk_netns`, P1-5):** `connect{4,6}` checks
//!   `bpf_get_netns_cookie(ctx)` against `rk_netns` (or the explicit wildcard
//!   key `0` for dedicated per-node workload cgroups) and fails closed on
//!   foreign namespaces. An exact entry with `allowed == 0` is an explicit
//!   deny (host netns, R2 P1-5), and an empty `rk_netns` is the forward kill
//!   switch used while nftables state is uncertain (R2 P1-1).
//! * **Forward vs reverse lifetime (R2 P1-4):** `getpeername{4,6}` never
//!   consults `rk_netns` or the Service maps, only `rk_sk_revnat`, so
//!   disabling forward rewrites (suspend / fallback) never changes the
//!   `peer_addr()` of an already rewritten socket.
//! * **Service-port ClientIP affinity + membership check (P1-11, P1-12):**
//!   `rk_affinity` is keyed by `(netns_cookie, service_id)` across all
//!   frontends of a Service port, and every sticky hit is validated against
//!   `rk_backend[(service_id, backend_id)]` before reuse or timeout refresh.
//!
//! Every program:
//! * zero-initialises its whole stack frame first (the verifier never sees an
//!   uninitialised indirect stack read on any path);
//! * only touches `bpf_sock_addr` with naturally aligned 4-byte loads/stores
//!   for IP/port/protocol and an 8-byte load for `ctx->sk`;
//! * uses forward jumps only (no loops);
//! * returns `1` (allow) on **every** path so misses, non-TCP sockets,
//!   zero-endpoint frontends, foreign netns, and failed `sk_storage`
//!   allocations fall through cleanly to nftables.

#![forbid(unsafe_code)]

use crate::abi::{FAMILY_V4, FAMILY_V6, SVC_FLAG_AFFINITY};
use crate::error::{EbpfError, EbpfErrorKind};

/// `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`.
pub const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

/// `bpf_attach_type` values used by the socket-LB programs.
pub mod attach {
    /// `BPF_CGROUP_INET4_CONNECT`.
    pub const INET4_CONNECT: u32 = 10;
    /// `BPF_CGROUP_INET6_CONNECT`.
    pub const INET6_CONNECT: u32 = 11;
    /// `BPF_CGROUP_INET4_GETPEERNAME`.
    pub const INET4_GETPEERNAME: u32 = 29;
    /// `BPF_CGROUP_INET6_GETPEERNAME`.
    pub const INET6_GETPEERNAME: u32 = 30;
}

/// `struct bpf_sock_addr` field offsets (`include/uapi/linux/bpf.h`).
pub mod ctx {
    /// `__u32 user_family`.
    pub const USER_FAMILY: i16 = 0;
    /// `__u32 user_ip4` (network order).
    pub const USER_IP4: i16 = 4;
    /// `__u32 user_ip6[4]` (network order).
    pub const USER_IP6: i16 = 8;
    /// `__u32 user_port` (network order in the low 16 bits).
    pub const USER_PORT: i16 = 24;
    /// `__u32 family`.
    pub const FAMILY: i16 = 28;
    /// `__u32 type`.
    pub const TYPE: i16 = 32;
    /// `__u32 protocol`.
    pub const PROTOCOL: i16 = 36;
    /// `struct bpf_sock *sk` (64-bit kernel pointer).
    pub const SK: i16 = 64;
}

/// BPF helper ids (`enum bpf_func_id`).
pub mod helper {
    /// `bpf_map_lookup_elem`.
    pub const MAP_LOOKUP_ELEM: i32 = 1;
    /// `bpf_map_update_elem`.
    pub const MAP_UPDATE_ELEM: i32 = 2;
    /// `bpf_ktime_get_ns`.
    pub const KTIME_GET_NS: i32 = 5;
    /// `bpf_get_prandom_u32`.
    pub const GET_PRANDOM_U32: i32 = 7;
    /// `bpf_sk_storage_get` (Linux >= 5.2).
    pub const SK_STORAGE_GET: i32 = 107;
    /// `bpf_get_netns_cookie` (sock_addr variant, Linux >= 5.7).
    pub const GET_NETNS_COOKIE: i32 = 122;
}

/// `BPF_SK_STORAGE_GET_F_CREATE`.
pub const BPF_SK_STORAGE_GET_F_CREATE: i32 = 1;

/// `IPPROTO_TCP`.
pub const IPPROTO_TCP: i32 = 6;
/// `IPPROTO_UDP`.
pub const IPPROTO_UDP: i32 = 17;

/// Instruction classes.
pub mod class {
    /// `BPF_LD`.
    pub const LD: u8 = 0x00;
    /// `BPF_LDX`.
    pub const LDX: u8 = 0x01;
    /// `BPF_ST`.
    pub const ST: u8 = 0x02;
    /// `BPF_STX`.
    pub const STX: u8 = 0x03;
    /// `BPF_ALU` (32-bit).
    pub const ALU: u8 = 0x04;
    /// `BPF_JMP`.
    pub const JMP: u8 = 0x05;
    /// `BPF_ALU64`.
    pub const ALU64: u8 = 0x07;
}

/// Memory access sizes.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Size {
    /// `BPF_W` (4 bytes).
    W = 0x00,
    /// `BPF_H` (2 bytes).
    H = 0x08,
    /// `BPF_B` (1 byte).
    B = 0x10,
    /// `BPF_DW` (8 bytes).
    DW = 0x18,
}

impl Size {
    /// Access width in bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::W => 4,
            Self::H => 2,
            Self::B => 1,
            Self::DW => 8,
        }
    }

    /// Decodes the size bits of an opcode.
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code & 0x18 {
            0x08 => Self::H,
            0x10 => Self::B,
            0x18 => Self::DW,
            _ => Self::W,
        }
    }
}

/// `BPF_MEM` mode.
pub const MODE_MEM: u8 = 0x60;
/// `BPF_IMM` mode (with `BPF_LD | BPF_DW`: 64-bit immediate load).
pub const MODE_IMM: u8 = 0x00;
/// `BPF_X` source (register operand).
pub const SRC_X: u8 = 0x08;
/// `BPF_PSEUDO_MAP_FD`.
pub const PSEUDO_MAP_FD: u8 = 1;

/// ALU operations.
pub mod alu {
    /// `BPF_ADD`.
    pub const ADD: u8 = 0x00;
    /// `BPF_MUL`.
    pub const MUL: u8 = 0x20;
    /// `BPF_AND`.
    pub const AND: u8 = 0x50;
    /// `BPF_MOD`.
    pub const MOD: u8 = 0x90;
    /// `BPF_MOV`.
    pub const MOV: u8 = 0xb0;
}

/// Jump operations.
pub mod jmp {
    /// `BPF_JA`.
    pub const JA: u8 = 0x00;
    /// `BPF_JEQ`.
    pub const JEQ: u8 = 0x10;
    /// `BPF_JGT` (unsigned).
    pub const JGT: u8 = 0x20;
    /// `BPF_JNE`.
    pub const JNE: u8 = 0x50;
    /// `BPF_CALL`.
    pub const CALL: u8 = 0x80;
    /// `BPF_EXIT`.
    pub const EXIT: u8 = 0x90;
}

/// One raw `struct bpf_insn`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Insn {
    /// Opcode.
    pub code: u8,
    /// Destination register (`0..=10`).
    pub dst: u8,
    /// Source register (`0..=10`) or pseudo tag.
    pub src: u8,
    /// Signed offset.
    pub off: i16,
    /// Signed immediate.
    pub imm: i32,
}

const _: () = assert!(core::mem::size_of::<Insn>() <= 12);

impl Insn {
    /// Encodes the kernel's 8-byte `struct bpf_insn` (host endian).
    #[must_use]
    pub fn encode(&self) -> [u8; 8] {
        let off = self.off.to_ne_bytes();
        let imm = self.imm.to_ne_bytes();
        let regs = if cfg!(target_endian = "little") {
            (self.src << 4) | (self.dst & 0x0f)
        } else {
            (self.dst << 4) | (self.src & 0x0f)
        };
        let [o0, o1] = off;
        let [i0, i1, i2, i3] = imm;
        [self.code, regs, o0, o1, i0, i1, i2, i3]
    }
}

/// Encodes a whole program into the kernel's flat instruction buffer.
#[must_use]
pub fn encode_program(insns: &[Insn]) -> Vec<u8> {
    let mut out = Vec::with_capacity(insns.len() * 8);
    for insn in insns {
        out.extend_from_slice(&insn.encode());
    }
    out
}

/// Register numbers.
pub mod reg {
    /// Return value / helper result.
    pub const R0: u8 = 0;
    /// Argument 1 (ctx on entry).
    pub const R1: u8 = 1;
    /// Argument 2.
    pub const R2: u8 = 2;
    /// Argument 3.
    pub const R3: u8 = 3;
    /// Argument 4.
    pub const R4: u8 = 4;
    /// Callee-saved: ctx.
    pub const R6: u8 = 6;
    /// Callee-saved: L4 protocol.
    pub const R7: u8 = 7;
    /// Callee-saved: netns cookie.
    pub const R8: u8 = 8;
    /// Read-only frame pointer.
    pub const R10: u8 = 10;
}

/// Opaque forward/backward jump target.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Label(usize);

/// Minimal label-resolving eBPF assembler.
#[derive(Debug, Default)]
pub struct Asm {
    insns: Vec<Insn>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, Label)>,
}

impl Asm {
    /// Creates an empty program.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocates an unbound label.
    pub fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }

    /// Binds `label` to the next instruction.
    pub fn bind(&mut self, label: Label) {
        if let Some(slot) = self.labels.get_mut(label.0) {
            *slot = Some(self.insns.len());
        }
    }

    fn push(&mut self, insn: Insn) {
        self.insns.push(insn);
    }

    fn push_jump(&mut self, mut insn: Insn, target: Label) {
        insn.off = 0;
        self.fixups.push((self.insns.len(), target));
        self.insns.push(insn);
    }

    /// `dst = src` (64-bit).
    pub fn mov64_reg(&mut self, dst: u8, src: u8) {
        self.push(Insn {
            code: class::ALU64 | alu::MOV | SRC_X,
            dst,
            src,
            off: 0,
            imm: 0,
        });
    }

    /// `dst = imm` (64-bit, sign-extended).
    pub fn mov64_imm(&mut self, dst: u8, imm: i32) {
        self.alu64_imm(alu::MOV, dst, imm);
    }

    /// `dst op= imm` (64-bit).
    pub fn alu64_imm(&mut self, op: u8, dst: u8, imm: i32) {
        self.push(Insn {
            code: class::ALU64 | op,
            dst,
            src: 0,
            off: 0,
            imm,
        });
    }

    /// `dst op= src` (64-bit).
    pub fn alu64_reg(&mut self, op: u8, dst: u8, src: u8) {
        self.push(Insn {
            code: class::ALU64 | op | SRC_X,
            dst,
            src,
            off: 0,
            imm: 0,
        });
    }

    /// `(u32) dst op= (u32) src` (32-bit, zero-extends into the upper half).
    pub fn alu32_reg(&mut self, op: u8, dst: u8, src: u8) {
        self.push(Insn {
            code: class::ALU | op | SRC_X,
            dst,
            src,
            off: 0,
            imm: 0,
        });
    }

    /// `(u32) dst op= imm` (32-bit).
    pub fn alu32_imm(&mut self, op: u8, dst: u8, imm: i32) {
        self.push(Insn {
            code: class::ALU | op,
            dst,
            src: 0,
            off: 0,
            imm,
        });
    }

    /// `dst = *(size *)(src + off)`.
    pub fn ldx(&mut self, size: Size, dst: u8, src: u8, off: i16) {
        self.push(Insn {
            code: class::LDX | MODE_MEM | size as u8,
            dst,
            src,
            off,
            imm: 0,
        });
    }

    /// `*(size *)(dst + off) = src`.
    pub fn stx(&mut self, size: Size, dst: u8, off: i16, src: u8) {
        self.push(Insn {
            code: class::STX | MODE_MEM | size as u8,
            dst,
            src,
            off,
            imm: 0,
        });
    }

    /// `*(size *)(dst + off) = imm`.
    pub fn st_imm(&mut self, size: Size, dst: u8, off: i16, imm: i32) {
        self.push(Insn {
            code: class::ST | MODE_MEM | size as u8,
            dst,
            src: 0,
            off,
            imm,
        });
    }

    /// `dst = map_fd` (`BPF_LD_IMM64` with `BPF_PSEUDO_MAP_FD`, 2 slots).
    pub fn ld_map_fd(&mut self, dst: u8, fd: i32) {
        self.push(Insn {
            code: class::LD | Size::DW as u8 | MODE_IMM,
            dst,
            src: PSEUDO_MAP_FD,
            off: 0,
            imm: fd,
        });
        self.push(Insn::default());
    }

    /// `if dst op imm goto target`.
    pub fn jmp_imm(&mut self, op: u8, dst: u8, imm: i32, target: Label) {
        self.push_jump(
            Insn {
                code: class::JMP | op,
                dst,
                src: 0,
                off: 0,
                imm,
            },
            target,
        );
    }

    /// `if dst op src goto target`.
    pub fn jmp_reg(&mut self, op: u8, dst: u8, src: u8, target: Label) {
        self.push_jump(
            Insn {
                code: class::JMP | op | SRC_X,
                dst,
                src,
                off: 0,
                imm: 0,
            },
            target,
        );
    }

    /// `goto target`.
    pub fn ja(&mut self, target: Label) {
        self.push_jump(
            Insn {
                code: class::JMP | jmp::JA,
                dst: 0,
                src: 0,
                off: 0,
                imm: 0,
            },
            target,
        );
    }

    /// `call helper`.
    pub fn call(&mut self, helper: i32) {
        self.push(Insn {
            code: class::JMP | jmp::CALL,
            dst: 0,
            src: 0,
            off: 0,
            imm: helper,
        });
    }

    /// `exit`.
    pub fn exit(&mut self) {
        self.push(Insn {
            code: class::JMP | jmp::EXIT,
            dst: 0,
            src: 0,
            off: 0,
            imm: 0,
        });
    }

    /// Resolves every jump and returns the final instruction stream.
    ///
    /// # Errors
    /// [`EbpfErrorKind::Encoding`] for an unbound label or an offset that
    /// does not fit `i16`.
    pub fn finish(mut self) -> Result<Vec<Insn>, EbpfError> {
        for &(at, Label(label)) in &self.fixups {
            let target =
                self.labels.get(label).copied().flatten().ok_or_else(|| {
                    EbpfError::new(EbpfErrorKind::Encoding, 0, "unbound BPF label")
                })?;
            let rel = i64::try_from(target).unwrap_or(i64::MAX)
                - i64::try_from(at).unwrap_or(i64::MAX)
                - 1;
            let off = i16::try_from(rel).map_err(|e| {
                EbpfError::new(
                    EbpfErrorKind::Encoding,
                    0,
                    format!("BPF jump offset {rel} overflows i16: {e}"),
                )
            })?;
            if let Some(insn) = self.insns.get_mut(at) {
                insn.off = off;
            }
        }
        Ok(self.insns)
    }
}

/// Which `bpf_sock_addr` hook a program serves.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Hook {
    /// TCP `connect()` (`BPF_CGROUP_INET{4,6}_CONNECT`).
    Connect,
    /// TCP `getpeername()` (`BPF_CGROUP_INET{4,6}_GETPEERNAME`), restoring the
    /// original Service `(VIP, vport)` from `BPF_MAP_TYPE_SK_STORAGE`.
    Getpeername,
}

/// IP family of a program / map.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Family {
    /// IPv4 (`*4` hooks, `rk_svc_v4`).
    V4,
    /// IPv6 (`*6` hooks, `rk_svc_v6`).
    V6,
}

impl Family {
    fn tag(self) -> i32 {
        i32::from(match self {
            Self::V4 => FAMILY_V4,
            Self::V6 => FAMILY_V6,
        })
    }

    /// Number of 32-bit address words.
    const fn words(self) -> i16 {
        match self {
            Self::V4 => 1,
            Self::V6 => 4,
        }
    }

    const fn ctx_ip(self) -> i16 {
        match self {
            Self::V4 => ctx::USER_IP4,
            Self::V6 => ctx::USER_IP6,
        }
    }

    const fn key_port(self) -> i16 {
        match self {
            Self::V4 => KEY + 4,
            Self::V6 => KEY + 16,
        }
    }

    const fn key_proto(self) -> i16 {
        match self {
            Self::V4 => KEY + 6,
            Self::V6 => KEY + 18,
        }
    }

    const fn key_slot(self) -> i16 {
        match self {
            Self::V4 => KEY + 8,
            Self::V6 => KEY + 20,
        }
    }
}

/// One program of the socket-LB set.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ProgSpec {
    /// Address family.
    pub family: Family,
    /// Hook.
    pub hook: Hook,
}

impl ProgSpec {
    /// The IPv4 programs.
    pub const V4: [Self; 2] = [
        Self::new(Family::V4, Hook::Connect),
        Self::new(Family::V4, Hook::Getpeername),
    ];
    /// The IPv6 programs.
    pub const V6: [Self; 2] = [
        Self::new(Family::V6, Hook::Connect),
        Self::new(Family::V6, Hook::Getpeername),
    ];

    /// Creates a spec.
    #[must_use]
    pub const fn new(family: Family, hook: Hook) -> Self {
        Self { family, hook }
    }

    /// `expected_attach_type` / `LINK_CREATE` attach type.
    #[must_use]
    pub const fn attach_type(&self) -> u32 {
        match (self.family, self.hook) {
            (Family::V4, Hook::Connect) => attach::INET4_CONNECT,
            (Family::V6, Hook::Connect) => attach::INET6_CONNECT,
            (Family::V4, Hook::Getpeername) => attach::INET4_GETPEERNAME,
            (Family::V6, Hook::Getpeername) => attach::INET6_GETPEERNAME,
        }
    }

    /// Kernel program name (`< 16` bytes).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match (self.family, self.hook) {
            (Family::V4, Hook::Connect) => "rk_connect4",
            (Family::V6, Hook::Connect) => "rk_connect6",
            (Family::V4, Hook::Getpeername) => "rk_peername4",
            (Family::V6, Hook::Getpeername) => "rk_peername6",
        }
    }
}

/// Map fds patched into the programs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MapFds {
    /// `rk_svc_v4`.
    pub svc_v4: i32,
    /// `rk_svc_v6`.
    pub svc_v6: i32,
    /// `rk_backend`.
    pub backend: i32,
    /// `rk_affinity`.
    pub affinity: i32,
    /// `rk_netns`.
    pub netns: i32,
    /// `rk_sk_revnat` (`BPF_MAP_TYPE_SK_STORAGE`).
    pub sk_revnat: i32,
}

// Stack frame layout for `connect{4,6}` (offsets from r10; disjoint, aligned).
/// `SvcKeyV{4,6}` lookup key (24 B).
const KEY: i16 = -24;
/// Master entry copy: count (u32).
const M_COUNT: i16 = -40;
/// Master entry copy: flags (u32).
const M_FLAGS: i16 = -36;
/// Master entry copy: service_id (u32).
const M_SERVICE_ID: i16 = -32;
/// Master entry copy: affinity timeout seconds (u32).
const M_TIMEOUT: i16 = -28;
/// `BackendKey` (`service_id: u32` at +0, `backend_id: u32` at +4; 8 B).
const BKEY: i16 = -48;
/// `AffinityKey` (`client_cookie: u64` at +0, `service_id: u32` at +8; 16 B).
const AFF_KEY: i16 = -64;
/// `AffinityVal` (`last_used_ns: u64` at +0, `backend_id: u32` at +8; 16 B).
const AFF_VAL: i16 = -80;
/// Selected backend address (16 B).
const BE_ADDR: i16 = -96;
/// Selected backend port (u16 padded to 8 B).
const BE_PORT: i16 = -104;
/// `NetnsKey` (`cookie: u64`; 8 B).
const NETNS_KEY: i16 = -112;
/// Scratch: affinity `last_used_ns` (8 B).
const LAST_USED: i16 = -120;
/// Lowest stack offset touched (zero-initialised in the prologue).
pub const STACK_BYTES: i16 = 120;

const NS_PER_SEC: i32 = 1_000_000_000;

fn zero_stack(a: &mut Asm) {
    let mut off = -STACK_BYTES;
    while off < 0 {
        a.st_imm(Size::DW, reg::R10, off, 0);
        off += 8;
    }
}

fn copy_words(a: &mut Asm, words: i16, src: u8, src_off: i16, dst: u8, dst_off: i16) {
    for i in 0..words {
        a.ldx(Size::W, reg::R1, src, src_off + 4 * i);
        a.stx(Size::W, dst, dst_off + 4 * i, reg::R1);
    }
}

fn lookup(a: &mut Asm, map_fd: i32, key_off: i16) {
    a.ld_map_fd(reg::R1, map_fd);
    a.mov64_reg(reg::R2, reg::R10);
    a.alu64_imm(alu::ADD, reg::R2, i32::from(key_off));
    a.call(helper::MAP_LOOKUP_ELEM);
}

fn update(a: &mut Asm, map_fd: i32, key_off: i16, val_off: i16) {
    a.ld_map_fd(reg::R1, map_fd);
    a.mov64_reg(reg::R2, reg::R10);
    a.alu64_imm(alu::ADD, reg::R2, i32::from(key_off));
    a.mov64_reg(reg::R3, reg::R10);
    a.alu64_imm(alu::ADD, reg::R3, i32::from(val_off));
    a.mov64_imm(reg::R4, 0); // BPF_ANY
    a.call(helper::MAP_UPDATE_ELEM);
}

/// Assembles one socket-LB program for `spec` against `fds`.
///
/// # Errors
/// [`EbpfErrorKind::Encoding`] on an internal assembler error.
pub fn build(spec: ProgSpec, fds: &MapFds) -> Result<Vec<Insn>, EbpfError> {
    match spec.hook {
        Hook::Connect => build_connect(spec.family, fds),
        Hook::Getpeername => build_getpeername(spec.family, fds),
    }
}

/// `connect{4,6}`: TCP VIP -> backend, with netns scoping, per-Service-port
/// validated ClientIP affinity, and fail-closed `sk_storage` VIP recording.
#[allow(clippy::too_many_lines)] // one linear program listing reads best unsplit.
fn build_connect(family: Family, fds: &MapFds) -> Result<Vec<Insn>, EbpfError> {
    let svc_fd = match family {
        Family::V4 => fds.svc_v4,
        Family::V6 => fds.svc_v6,
    };
    let words = family.words();
    let mut a = Asm::new();
    let pass = a.label();
    let netns_ok = a.label();
    let netns_wild = a.label();
    let select = a.label();
    let have_backend = a.label();
    let write_ctx = a.label();

    // Prologue: TCP only (UDP and SCTP stay on nftables conntrack).
    a.mov64_reg(reg::R6, reg::R1);
    zero_stack(&mut a);
    a.ldx(Size::W, reg::R7, reg::R6, ctx::PROTOCOL);
    a.jmp_imm(jmp::JNE, reg::R7, IPPROTO_TCP, pass);

    // P1-5: Netns-cookie scoping (fail-closed: socket netns must be in
    // `rk_netns`, or wildcard `0` must be explicitly programmed for a
    // dedicated node workload cgroup).
    // R2 P1-5: an exact entry with `allowed == 0` is an explicit deny (host
    // netns under `NetnsScope::PodNetns`) that wins over the wildcard.
    a.mov64_reg(reg::R1, reg::R6);
    a.call(helper::GET_NETNS_COOKIE);
    a.mov64_reg(reg::R8, reg::R0);
    a.stx(Size::DW, reg::R10, NETNS_KEY, reg::R8);
    lookup(&mut a, fds.netns, NETNS_KEY);
    a.jmp_imm(jmp::JEQ, reg::R0, 0, netns_wild);
    a.ldx(Size::W, reg::R1, reg::R0, 0);
    a.jmp_imm(jmp::JEQ, reg::R1, 0, pass);
    a.ja(netns_ok);
    a.bind(netns_wild);
    a.st_imm(Size::DW, reg::R10, NETNS_KEY, 0);
    lookup(&mut a, fds.netns, NETNS_KEY);
    a.jmp_imm(jmp::JEQ, reg::R0, 0, pass);
    a.ldx(Size::W, reg::R1, reg::R0, 0);
    a.jmp_imm(jmp::JEQ, reg::R1, 0, pass);
    a.bind(netns_ok);

    // Frontend key: (address, port, IPPROTO_TCP, slot 0).
    copy_words(&mut a, words, reg::R6, family.ctx_ip(), reg::R10, KEY);
    a.ldx(Size::W, reg::R1, reg::R6, ctx::USER_PORT);
    a.stx(Size::H, reg::R10, family.key_port(), reg::R1);
    a.stx(Size::B, reg::R10, family.key_proto(), reg::R7);

    // Master entry.
    lookup(&mut a, svc_fd, KEY);
    a.jmp_imm(jmp::JEQ, reg::R0, 0, pass);
    a.ldx(Size::H, reg::R1, reg::R0, 4);
    a.stx(Size::W, reg::R10, M_COUNT, reg::R1);
    // Zero endpoints: leave the address alone, nftables rejects / drops.
    a.jmp_imm(jmp::JEQ, reg::R1, 0, pass);
    a.ldx(Size::H, reg::R1, reg::R0, 6);
    a.stx(Size::W, reg::R10, M_FLAGS, reg::R1);
    a.ldx(Size::W, reg::R1, reg::R0, 8);
    a.stx(Size::W, reg::R10, M_SERVICE_ID, reg::R1);
    a.stx(Size::W, reg::R10, BKEY, reg::R1);
    a.ldx(Size::W, reg::R1, reg::R0, 12);
    a.stx(Size::W, reg::R10, M_TIMEOUT, reg::R1);

    // P1-11 & P1-12: ClientIP affinity keyed by `(netns_cookie, service_id)`,
    // validated against `rk_backend[(service_id, backend_id)]` so removing a
    // backend from Service A while it stays live in Service B never reuses it.
    a.ldx(Size::W, reg::R1, reg::R10, M_FLAGS);
    a.alu64_imm(alu::AND, reg::R1, i32::from(SVC_FLAG_AFFINITY));
    a.jmp_imm(jmp::JEQ, reg::R1, 0, select);
    a.stx(Size::DW, reg::R10, AFF_KEY, reg::R8);
    a.ldx(Size::W, reg::R1, reg::R10, M_SERVICE_ID);
    a.stx(Size::W, reg::R10, AFF_KEY + 8, reg::R1);
    lookup(&mut a, fds.affinity, AFF_KEY);
    a.jmp_imm(jmp::JEQ, reg::R0, 0, select);
    a.ldx(Size::DW, reg::R1, reg::R0, 0);
    a.stx(Size::DW, reg::R10, LAST_USED, reg::R1);
    a.ldx(Size::W, reg::R1, reg::R0, 8);
    a.stx(Size::W, reg::R10, BKEY + 4, reg::R1);
    a.call(helper::KTIME_GET_NS);
    a.ldx(Size::W, reg::R1, reg::R10, M_TIMEOUT);
    a.alu64_imm(alu::MUL, reg::R1, NS_PER_SEC);
    a.ldx(Size::DW, reg::R2, reg::R10, LAST_USED);
    a.alu64_reg(alu::ADD, reg::R1, reg::R2);
    a.jmp_reg(jmp::JGT, reg::R0, reg::R1, select);
    // Validate membership in THIS Service port before reusing or refreshing.
    lookup(&mut a, fds.backend, BKEY);
    a.jmp_imm(jmp::JNE, reg::R0, 0, have_backend);

    // Random slot in 1..=count.
    a.bind(select);
    a.call(helper::GET_PRANDOM_U32);
    a.ldx(Size::W, reg::R1, reg::R10, M_COUNT);
    a.alu32_reg(alu::MOD, reg::R0, reg::R1);
    a.alu32_imm(alu::ADD, reg::R0, 1);
    a.stx(Size::H, reg::R10, family.key_slot(), reg::R0);
    lookup(&mut a, svc_fd, KEY);
    a.jmp_imm(jmp::JEQ, reg::R0, 0, pass);
    a.ldx(Size::W, reg::R1, reg::R0, 0);
    a.stx(Size::W, reg::R10, BKEY + 4, reg::R1);
    lookup(&mut a, fds.backend, BKEY);
    a.jmp_imm(jmp::JEQ, reg::R0, 0, pass);

    // Stage selected backend address/port on stack.
    a.bind(have_backend);
    copy_words(&mut a, words, reg::R0, 0, reg::R10, BE_ADDR);
    a.ldx(Size::H, reg::R1, reg::R0, 16);
    a.stx(Size::H, reg::R10, BE_PORT, reg::R1);

    // P1-10: Save original `(vip, vport)` + `(backend, bport)` in per-socket
    // `BPF_MAP_TYPE_SK_STORAGE` for `getpeername{4,6}`. Fail-closed: if
    // `ctx->sk` is NULL or `bpf_sk_storage_get` returns NULL, abort rewrite
    // and fall through to nftables!
    a.ldx(Size::DW, reg::R2, reg::R6, ctx::SK);
    a.jmp_imm(jmp::JEQ, reg::R2, 0, pass);
    a.ld_map_fd(reg::R1, fds.sk_revnat);
    a.mov64_imm(reg::R3, 0); // NULL: populate directly into returned storage
    a.mov64_imm(reg::R4, BPF_SK_STORAGE_GET_F_CREATE);
    a.call(helper::SK_STORAGE_GET);
    a.jmp_imm(jmp::JEQ, reg::R0, 0, pass);

    copy_words(&mut a, words, reg::R10, KEY, reg::R0, 0);
    if family == Family::V4 {
        a.st_imm(Size::W, reg::R0, 4, 0);
        a.st_imm(Size::W, reg::R0, 8, 0);
        a.st_imm(Size::W, reg::R0, 12, 0);
    }
    a.ldx(Size::H, reg::R1, reg::R10, family.key_port());
    a.stx(Size::H, reg::R0, 16, reg::R1);
    a.st_imm(Size::B, reg::R0, 18, family.tag());
    a.st_imm(Size::B, reg::R0, 19, 0);
    copy_words(&mut a, words, reg::R10, BE_ADDR, reg::R0, 20);
    if family == Family::V4 {
        a.st_imm(Size::W, reg::R0, 24, 0);
        a.st_imm(Size::W, reg::R0, 28, 0);
        a.st_imm(Size::W, reg::R0, 32, 0);
    }
    a.ldx(Size::H, reg::R1, reg::R10, BE_PORT);
    a.stx(Size::H, reg::R0, 36, reg::R1);
    a.st_imm(Size::H, reg::R0, 38, 0);

    // Refresh the affinity entry (only after `sk_storage` succeeded).
    a.ldx(Size::W, reg::R1, reg::R10, M_FLAGS);
    a.alu64_imm(alu::AND, reg::R1, i32::from(SVC_FLAG_AFFINITY));
    a.jmp_imm(jmp::JEQ, reg::R1, 0, write_ctx);
    a.call(helper::KTIME_GET_NS);
    a.stx(Size::DW, reg::R10, AFF_VAL, reg::R0);
    a.ldx(Size::W, reg::R1, reg::R10, BKEY + 4);
    a.stx(Size::W, reg::R10, AFF_VAL + 8, reg::R1);
    update(&mut a, fds.affinity, AFF_KEY, AFF_VAL);

    // Rewrite the TCP connect destination to the backend.
    a.bind(write_ctx);
    copy_words(&mut a, words, reg::R10, BE_ADDR, reg::R6, family.ctx_ip());
    a.ldx(Size::H, reg::R1, reg::R10, BE_PORT);
    a.stx(Size::W, reg::R6, ctx::USER_PORT, reg::R1);

    a.bind(pass);
    a.mov64_imm(reg::R0, 1);
    a.exit();
    a.finish()
}

/// `getpeername{4,6}`: restores the original Service `(VIP, vport)` from
/// per-socket `BPF_MAP_TYPE_SK_STORAGE` when the socket's current peer matches
/// the rewritten `(backend, bport)`.
fn build_getpeername(family: Family, fds: &MapFds) -> Result<Vec<Insn>, EbpfError> {
    let words = family.words();
    let mut a = Asm::new();
    let out = a.label();

    a.mov64_reg(reg::R6, reg::R1);
    a.ldx(Size::DW, reg::R2, reg::R6, ctx::SK);
    a.jmp_imm(jmp::JEQ, reg::R2, 0, out);
    a.ld_map_fd(reg::R1, fds.sk_revnat);
    a.mov64_imm(reg::R3, 0); // NULL
    a.mov64_imm(reg::R4, 0); // lookup only (no create)
    a.call(helper::SK_STORAGE_GET);
    a.jmp_imm(jmp::JEQ, reg::R0, 0, out);

    // Verify family and peer address/port match the recorded rewrite.
    a.ldx(Size::B, reg::R1, reg::R0, 18);
    a.jmp_imm(jmp::JNE, reg::R1, family.tag(), out);
    for i in 0..words {
        a.ldx(Size::W, reg::R1, reg::R6, family.ctx_ip() + 4 * i);
        a.ldx(Size::W, reg::R2, reg::R0, 20 + 4 * i);
        a.jmp_reg(jmp::JNE, reg::R1, reg::R2, out);
    }
    a.ldx(Size::W, reg::R1, reg::R6, ctx::USER_PORT);
    a.alu64_imm(alu::AND, reg::R1, 0xffff);
    a.ldx(Size::H, reg::R2, reg::R0, 36);
    a.jmp_reg(jmp::JNE, reg::R1, reg::R2, out);

    // Restore original VIP + vport.
    copy_words(&mut a, words, reg::R0, 0, reg::R6, family.ctx_ip());
    a.ldx(Size::H, reg::R1, reg::R0, 16);
    a.stx(Size::W, reg::R6, ctx::USER_PORT, reg::R1);

    a.bind(out);
    a.mov64_imm(reg::R0, 1);
    a.exit();
    a.finish()
}

// The frame must fit the 512 B BPF stack.
const _: () = assert!(STACK_BYTES <= 512);
const _: () = assert!(STACK_BYTES % 8 == 0);
