//! Minimal, strict eBPF interpreter for the socket-LB programs.
//!
//! Executes the exact instruction stream `rk_proxy_ebpf::prog::build` emits
//! against [`InMemoryBpfMaps`], with typed registers (scalar vs ctx / stack /
//! map-value / socket / sk-storage / map pointers), an initialisation bitmap
//! for the stack, helper clobbering of `r1..=r5` and the same "forward jumps
//! only" restriction the programs are designed for. A program that would
//! dereference a possibly null map value or `sk_storage` pointer, read
//! uninitialised stack, or touch ctx with an invalid access width fails here
//! exactly where the kernel verifier would object.

use std::collections::BTreeMap;

use rk_proxy_ebpf::backend::BpfMapBackend;
use rk_proxy_ebpf::prog::{BPF_SK_STORAGE_GET_F_CREATE, Insn, Size, class, ctx, helper, jmp, reg};
use rk_proxy_ebpf::{InMemoryBpfMaps, MapKind};

/// `struct bpf_sock_addr` image (the fields the programs touch).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SockAddr {
    pub(crate) user_ip4: [u8; 4],
    pub(crate) user_ip6: [u8; 16],
    pub(crate) user_port: [u8; 2],
    pub(crate) protocol: u32,
}

impl SockAddr {
    fn to_bytes(self) -> [u8; 72] {
        let mut b = [0u8; 72];
        b[4..8].copy_from_slice(&self.user_ip4);
        b[8..24].copy_from_slice(&self.user_ip6);
        // `user_port`: the __be16 zero-extended into a host-endian u32.
        let port = u32::from(u16::from_ne_bytes(self.user_port));
        b[24..28].copy_from_slice(&port.to_ne_bytes());
        b[36..40].copy_from_slice(&self.protocol.to_ne_bytes());
        b
    }

    fn from_bytes(b: &[u8; 72], protocol: u32) -> Self {
        let mut s = Self {
            protocol,
            ..Self::default()
        };
        s.user_ip4.copy_from_slice(&b[4..8]);
        s.user_ip6.copy_from_slice(&b[8..24]);
        let port = u32::from_ne_bytes(b[24..28].try_into().unwrap());
        s.user_port = u16::try_from(port).unwrap().to_ne_bytes();
        s
    }
}

/// Helper environment.
#[derive(Clone, Debug)]
pub(crate) struct Env {
    pub(crate) fds: BTreeMap<i32, MapKind>,
    pub(crate) socket_cookie: u64,
    pub(crate) netns_cookie: u64,
    pub(crate) now_ns: u64,
    pub(crate) prandom: u32,
    pub(crate) sk_null: bool,
    pub(crate) sk_storage_fail: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum Val {
    Uninit,
    Scalar(u64),
    Ctx(i64),
    Stack(i64),
    Sock(u64),
    MapValue(MapKind, Vec<u8>, i64),
    SkStorage(u64, i64),
    Map(MapKind),
}

const STACK: usize = 512;

struct Machine<'a> {
    regs: [Val; 11],
    stack: [u8; STACK],
    init: [bool; STACK],
    ctx: [u8; 72],
    maps: &'a mut InMemoryBpfMaps,
    env: &'a Env,
}

fn width(size: Size) -> usize {
    size.bytes()
}

impl Machine<'_> {
    fn stack_idx(off: i64, len: usize) -> Result<usize, String> {
        let start = i64::try_from(STACK).unwrap() + off;
        let Ok(start_u) = usize::try_from(start) else {
            return Err(format!("stack access out of frame: off {off} len {len}"));
        };
        if start_u + len > STACK {
            return Err(format!("stack access out of frame: off {off} len {len}"));
        }
        if (off.rem_euclid(i64::try_from(len).unwrap())) != 0 {
            return Err(format!("misaligned stack access: off {off} len {len}"));
        }
        Ok(start_u)
    }

    fn read_stack(&self, off: i64, len: usize) -> Result<Vec<u8>, String> {
        let i = Self::stack_idx(off, len.clamp(1, 8)).or_else(|_| {
            // Indirect (helper) reads need not be naturally aligned.
            let start = i64::try_from(STACK).unwrap() + off;
            let Ok(start_u) = usize::try_from(start) else {
                return Err(format!("stack read out of frame: off {off} len {len}"));
            };
            if start_u + len > STACK {
                Err(format!("stack read out of frame: off {off} len {len}"))
            } else {
                Ok(start_u)
            }
        })?;
        if self.init[i..i + len].iter().any(|b| !b) {
            return Err(format!("uninitialised stack read at {off} (+{len})"));
        }
        Ok(self.stack[i..i + len].to_vec())
    }

    fn load(&mut self, base: &Val, off: i64, size: Size) -> Result<Val, String> {
        let n = width(size);
        let bytes: Vec<u8> = match base {
            Val::Ctx(b) => {
                let at = b + off;
                if at == i64::from(ctx::SK) && size == Size::DW {
                    return Ok(if self.env.sk_null {
                        Val::Scalar(0)
                    } else {
                        Val::Sock(self.env.socket_cookie)
                    });
                }
                if n != 4 || at % 4 != 0 || !(0..=36).contains(&at) {
                    return Err(format!("invalid ctx read at {at} size {n}"));
                }
                let Ok(at_u) = usize::try_from(at) else {
                    return Err(format!("invalid ctx read at {at} size {n}"));
                };
                self.ctx[at_u..at_u + 4].to_vec()
            }
            Val::Stack(b) => {
                let at = b + off;
                Self::stack_idx(at, n)?;
                self.read_stack(at, n)?
            }
            Val::MapValue(map, value, b) => {
                let at = usize::try_from(b + off)
                    .map_err(|e| format!("negative map value offset: {e}"))?;
                if at % n != 0 || at + n > value.len() {
                    return Err(format!("invalid {map:?} value read at {at} size {n}"));
                }
                value[at..at + n].to_vec()
            }
            Val::SkStorage(cookie, b) => {
                let at = usize::try_from(b + off)
                    .map_err(|e| format!("negative sk_storage offset: {e}"))?;
                let Some(value) = self.maps.sk_storage_get_mut(*cookie, false) else {
                    return Err(format!("dangling sk_storage read for cookie {cookie}"));
                };
                if at % n != 0 || at + n > value.len() {
                    return Err(format!("invalid sk_storage read at {at} size {n}"));
                }
                value[at..at + n].to_vec()
            }
            other => return Err(format!("load through non-pointer {other:?}")),
        };
        let mut buf = [0u8; 8];
        if cfg!(target_endian = "little") {
            buf[..n].copy_from_slice(&bytes);
        } else {
            buf[8 - n..].copy_from_slice(&bytes);
        }
        Ok(Val::Scalar(u64::from_ne_bytes(buf)))
    }

    fn store(&mut self, base: &Val, off: i64, size: Size, v: u64) -> Result<(), String> {
        let n = width(size);
        let all = v.to_ne_bytes();
        let bytes = if cfg!(target_endian = "little") {
            all[..n].to_vec()
        } else {
            all[8 - n..].to_vec()
        };
        match base {
            Val::Ctx(b) => {
                let at = b + off;
                let writable = at == i64::from(ctx::USER_IP4)
                    || at == i64::from(ctx::USER_PORT)
                    || (i64::from(ctx::USER_IP6)..i64::from(ctx::USER_IP6) + 16).contains(&at);
                if n != 4 || at % 4 != 0 || !writable {
                    return Err(format!("invalid ctx write at {at} size {n}"));
                }
                let Ok(at_u) = usize::try_from(at) else {
                    return Err(format!("invalid ctx write at {at} size {n}"));
                };
                self.ctx[at_u..at_u + 4].copy_from_slice(&bytes);
                Ok(())
            }
            Val::Stack(b) => {
                let at = b + off;
                let i = Self::stack_idx(at, n)?;
                self.stack[i..i + n].copy_from_slice(&bytes);
                self.init[i..i + n].iter_mut().for_each(|x| *x = true);
                Ok(())
            }
            Val::SkStorage(cookie, b) => {
                let at = usize::try_from(b + off)
                    .map_err(|e| format!("negative sk_storage write offset: {e}"))?;
                let Some(value) = self.maps.sk_storage_get_mut(*cookie, false) else {
                    return Err(format!("dangling sk_storage write for cookie {cookie}"));
                };
                if at % n != 0 || at + n > value.len() {
                    return Err(format!("invalid sk_storage write at {at} size {n}"));
                }
                value[at..at + n].copy_from_slice(&bytes);
                Ok(())
            }
            other => Err(format!("store through {other:?}")),
        }
    }

    fn scalar(&self, r: u8) -> Result<u64, String> {
        match &self.regs[usize::from(r)] {
            Val::Scalar(v) => Ok(*v),
            other => Err(format!("r{r} is not a scalar: {other:?}")),
        }
    }

    fn helper_key(&self, r: u8, len: usize) -> Result<Vec<u8>, String> {
        match &self.regs[usize::from(r)] {
            Val::Stack(off) => self.read_stack(*off, len),
            other => Err(format!("helper arg r{r} not a stack pointer: {other:?}")),
        }
    }

    fn call(&mut self, id: i32) -> Result<(), String> {
        let ret = match id {
            helper::MAP_LOOKUP_ELEM => {
                let Val::Map(map) = self.regs[1].clone() else {
                    return Err("lookup: r1 not a map".into());
                };
                let spec = map.spec();
                let key = self.helper_key(2, spec.key_size as usize)?;
                let mut value = vec![0u8; spec.value_size as usize];
                if self
                    .maps
                    .lookup(map, &key, &mut value)
                    .map_err(|e| e.to_string())?
                {
                    Val::MapValue(map, value, 0)
                } else {
                    Val::Scalar(0)
                }
            }
            helper::MAP_UPDATE_ELEM => {
                let Val::Map(map) = self.regs[1].clone() else {
                    return Err("update: r1 not a map".into());
                };
                let spec = map.spec();
                let key = self.helper_key(2, spec.key_size as usize)?;
                let value = self.helper_key(3, spec.value_size as usize)?;
                if self.scalar(4)? != 0 {
                    return Err("update: flags must be BPF_ANY".into());
                }
                self.maps
                    .update(map, &key, &value)
                    .map_err(|e| e.to_string())?;
                Val::Scalar(0)
            }
            helper::SK_STORAGE_GET => {
                let Val::Map(MapKind::SkRevNat) = self.regs[1].clone() else {
                    return Err("sk_storage_get: r1 must be rk_sk_revnat".into());
                };
                let Val::Sock(cookie) = self.regs[2].clone() else {
                    return Err(format!(
                        "sk_storage_get: r2 must be non-null sock pointer, got {:?}",
                        self.regs[2]
                    ));
                };
                let init_val = match &self.regs[3] {
                    Val::Scalar(0) => None,
                    Val::Stack(off) => {
                        Some(self.read_stack(*off, MapKind::SkRevNat.spec().value_size as usize)?)
                    }
                    other => {
                        return Err(format!("sk_storage_get: bad r3 {other:?}"));
                    }
                };
                let flags = self.scalar(4)?;
                let create = match flags {
                    0 => false,
                    f if f == u64::try_from(BPF_SK_STORAGE_GET_F_CREATE).unwrap() => true,
                    other => return Err(format!("sk_storage_get: bad flags {other}")),
                };
                if create && self.env.sk_storage_fail {
                    Val::Scalar(0)
                } else {
                    let existed = self.maps.sk_storage_get_mut(cookie, false).is_some();
                    if let Some(slot) = self.maps.sk_storage_get_mut(cookie, create) {
                        if let Some(bytes) = (!existed).then_some(init_val).flatten() {
                            slot.copy_from_slice(&bytes);
                        }
                        Val::SkStorage(cookie, 0)
                    } else {
                        Val::Scalar(0)
                    }
                }
            }
            helper::KTIME_GET_NS => Val::Scalar(self.env.now_ns),
            helper::GET_PRANDOM_U32 => Val::Scalar(u64::from(self.env.prandom)),
            helper::GET_NETNS_COOKIE => {
                if !matches!(self.regs[1], Val::Ctx(0)) {
                    return Err("netns_cookie helper needs ctx in r1".into());
                }
                Val::Scalar(self.env.netns_cookie)
            }
            other => return Err(format!("unknown helper {other}")),
        };
        self.regs[0] = ret;
        for r in &mut self.regs[1..=5] {
            *r = Val::Uninit;
        }
        Ok(())
    }
}

/// Structural checks the kernel loader / verifier would also enforce.
pub(crate) fn check_structure(insns: &[Insn]) -> Result<(), String> {
    let last = insns.last().ok_or("empty program")?;
    if last.code != class::JMP | jmp::EXIT {
        return Err("program does not end with exit".into());
    }
    let mut pc = 0usize;
    while pc < insns.len() {
        let i = insns[pc];
        if i.dst > 10 || i.src > 10 {
            return Err(format!("bad register at {pc}"));
        }
        let cls = i.code & 0x07;
        let writes_dst = matches!(cls, 0x04 | 0x07 | 0x01) || i.code == 0x18;
        if writes_dst && i.dst == reg::R10 {
            return Err(format!("write to r10 at {pc}"));
        }
        if i.code == 0x18 {
            let next = insns.get(pc + 1).ok_or("truncated ld_imm64")?;
            if *next != Insn::default() || i.src != 1 {
                return Err(format!("malformed map ld_imm64 at {pc}"));
            }
            pc += 2;
            continue;
        }
        if cls == class::JMP && !matches!(i.code & 0xf0, 0x80 | 0x90) {
            if i.off <= 0 && i.code & 0xf0 == jmp::JA {
                return Err(format!("backward/zero jump at {pc}"));
            }
            if i.off < 0 {
                return Err(format!("backward jump at {pc}"));
            }
            let target = pc + 1 + usize::try_from(i.off).unwrap();
            if target >= insns.len() {
                return Err(format!("jump out of program at {pc}"));
            }
        }
        pc += 1;
    }
    Ok(())
}

/// Runs `insns` on `sa`; returns `(r0, rewritten ctx)`.
pub(crate) fn run(
    insns: &[Insn],
    sa: SockAddr,
    maps: &mut InMemoryBpfMaps,
    env: &Env,
) -> Result<(u64, SockAddr), String> {
    check_structure(insns)?;
    let mut m = Machine {
        regs: core::array::from_fn(|_| Val::Uninit),
        stack: [0; STACK],
        init: [false; STACK],
        ctx: sa.to_bytes(),
        maps,
        env,
    };
    m.regs[1] = Val::Ctx(0);
    m.regs[10] = Val::Stack(0);
    let mut pc = 0usize;
    for _ in 0..4096 {
        let i = *insns.get(pc).ok_or("pc out of range")?;
        let cls = i.code & 0x07;
        let (dst, src) = (usize::from(i.dst), usize::from(i.src));
        let off = i64::from(i.off);
        pc += 1;
        match cls {
            c if c == class::LD => {
                let fd = i.imm;
                let map = *env.fds.get(&fd).ok_or(format!("unknown map fd {fd}"))?;
                m.regs[dst] = Val::Map(map);
                pc += 1;
            }
            c if c == class::LDX => {
                let size = Size::from_code(i.code);
                let base = m.regs[src].clone();
                let v = m.load(&base, off, size)?;
                m.regs[dst] = v;
            }
            c if c == class::ST || c == class::STX => {
                let size = Size::from_code(i.code);
                let v = if c == class::ST {
                    i64::from(i.imm).cast_unsigned()
                } else {
                    m.scalar(i.src)?
                };
                let base = m.regs[dst].clone();
                m.store(&base, off, size, v)?;
            }
            c if c == class::ALU64 || c == class::ALU => {
                let op = i.code & 0xf0;
                let use_reg = i.code & 0x08 != 0;
                let operand = if use_reg {
                    m.regs[src].clone()
                } else {
                    Val::Scalar(i64::from(i.imm).cast_unsigned())
                };
                let cur = m.regs[dst].clone();
                let out = match (op, cur, operand) {
                    (0xb0, _, v) => match v {
                        Val::Scalar(x) if c == class::ALU => Val::Scalar(x & 0xffff_ffff),
                        v => v,
                    },
                    (0x00, Val::Stack(p), Val::Scalar(x)) => Val::Stack(p + x.cast_signed()),
                    (0x00, Val::Ctx(p), Val::Scalar(x)) => Val::Ctx(p + x.cast_signed()),
                    (op, Val::Scalar(a), Val::Scalar(b)) => {
                        let (a, b) = if c == class::ALU {
                            (a & 0xffff_ffff, b & 0xffff_ffff)
                        } else {
                            (a, b)
                        };
                        let r = match op {
                            0x00 => a.wrapping_add(b),
                            0x20 => a.wrapping_mul(b),
                            0x50 => a & b,
                            0x90 => {
                                if b == 0 {
                                    a
                                } else {
                                    a % b
                                }
                            }
                            other => return Err(format!("unsupported alu op {other:#x}")),
                        };
                        Val::Scalar(if c == class::ALU { r & 0xffff_ffff } else { r })
                    }
                    (op, a, b) => return Err(format!("alu {op:#x} on {a:?}, {b:?}")),
                };
                m.regs[dst] = out;
            }
            c if c == class::JMP => {
                let op = i.code & 0xf0;
                match op {
                    0x80 => m.call(i.imm)?,
                    0x90 => {
                        let r0 = m.scalar(0)?;
                        let out = SockAddr::from_bytes(&m.ctx, sa.protocol);
                        return Ok((r0, out));
                    }
                    0x00 => pc += usize::try_from(i.off).unwrap(),
                    _ => {
                        let lhs = m.regs[dst].clone();
                        let rhs = if i.code & 0x08 != 0 {
                            m.regs[src].clone()
                        } else {
                            Val::Scalar(i64::from(i.imm).cast_unsigned())
                        };
                        let taken = match (lhs, rhs) {
                            (Val::Scalar(a), Val::Scalar(b)) => match op {
                                0x10 => a == b,
                                0x50 => a != b,
                                0x20 => a > b,
                                other => return Err(format!("unsupported jmp {other:#x}")),
                            },
                            // Non-null map/sock/sk_storage pointer compared against 0.
                            (
                                Val::MapValue(..) | Val::Sock(_) | Val::SkStorage(..),
                                Val::Scalar(0),
                            ) => match op {
                                0x10 => false,
                                0x50 => true,
                                other => return Err(format!("pointer jmp {other:#x}")),
                            },
                            (a, b) => return Err(format!("jmp on {a:?} vs {b:?}")),
                        };
                        if taken {
                            pc += usize::try_from(i.off).unwrap();
                        }
                    }
                }
            }
            other => return Err(format!("unsupported class {other:#x}")),
        }
    }
    Err("instruction budget exhausted".into())
}
