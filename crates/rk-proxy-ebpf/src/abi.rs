//! Shared `#[repr(C)]` BPF map ABI between the userspace map sync engine and
//! the in-kernel `cgroup/{connect,getpeername}{4,6}` programs.
//!
//! Every struct is plain bytes + native-endian integers, with compile-time
//! `size_of` / `align_of` / `offset_of` guards: the hand-assembled programs in
//! [`crate::prog`] address fields by these exact offsets.
//!
//! Byte order: IP addresses and L4 ports are stored in **network** order
//! (`[u8; N]`, exactly the bytes `bpf_sock_addr.user_ip4` / `user_port` hold),
//! every other integer (`backend_slot`, `backend_id`, `service_id`, ...) is
//! host-native, as BPF programs run in host endianness.

#![forbid(unsafe_code)]

use core::mem::{align_of, offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `BPF_MAP_TYPE_HASH`.
pub const BPF_MAP_TYPE_HASH: u32 = 1;
/// `BPF_MAP_TYPE_LRU_HASH`.
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
/// `BPF_MAP_TYPE_SK_STORAGE` (per-socket local storage, freed automatically on socket close).
pub const BPF_MAP_TYPE_SK_STORAGE: u32 = 24;
/// `BPF_F_NO_PREALLOC` (hash maps / sk_storage: memory is charged per live entry).
pub const BPF_F_NO_PREALLOC: u32 = 1;

/// `AF_INET` family tag stored in [`BackendVal::family`] / [`SkRevNatVal::family`].
pub const FAMILY_V4: u8 = 4;
/// `AF_INET6` family tag stored in [`BackendVal::family`] / [`SkRevNatVal::family`].
pub const FAMILY_V6: u8 = 6;

/// [`SvcVal::flags`]: `sessionAffinity: ClientIP` (consult `rk_affinity`).
pub const SVC_FLAG_AFFINITY: u16 = 1 << 0;
/// [`SvcVal::flags`]: frontend is a NodePort on a node address.
pub const SVC_FLAG_NODEPORT: u16 = 1 << 1;
/// [`SvcVal::flags`]: frontend is an ExternalIP / LoadBalancer VIP.
pub const SVC_FLAG_EXTERNAL: u16 = 1 << 2;

/// Hard per-node budget for all socket-LB maps (ADR-024 gate: `<= 2 MiB`).
pub const MAP_BUDGET_BYTES: u64 = 2 * 1024 * 1024;

/// Conservative `num_possible_cpus()` assumed by [`MapSpec::memlock_upper_bound`]
/// when sizing Linux 6.12 per-CPU lock, `bpf_mem_alloc` cache, and LRU reserve
/// overhead (`kernel/bpf/hashtab.c:2091-2124`).
pub const ASSUMED_POSSIBLE_CPUS: u64 = 64;

/// Fixed-size byte encoding shared with the BPF programs.
pub trait BpfPod: Copy + Sized + core::fmt::Debug {
    /// Exact encoded byte array (`[u8; size_of::<Self>()]`).
    type Bytes: AsRef<[u8]> + AsMut<[u8]> + Copy;

    /// Encodes `self` into its exact kernel byte layout.
    fn encode(&self) -> Self::Bytes;

    /// Decodes the exact kernel byte layout (`None` on a length mismatch).
    fn decode(bytes: &[u8]) -> Option<Self>;
}

/// Bounds-checked sequential writer (zero-panic: an overrun is ignored and
/// caught by the `const` size guards plus the round-trip tests).
struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn put(&mut self, bytes: &[u8]) {
        let end = self.pos.saturating_add(bytes.len());
        if let Some(dst) = self.buf.get_mut(self.pos..end) {
            dst.copy_from_slice(bytes);
        }
        self.pos = end;
    }
}

/// Bounds-checked sequential reader.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], expected: usize) -> Option<Self> {
        (bytes.len() == expected).then_some(Self { rest: bytes })
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, tail) = self.rest.split_first_chunk::<N>()?;
        self.rest = tail;
        Some(*head)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take::<2>().map(u16::from_ne_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take::<4>().map(u32::from_ne_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.take::<8>().map(u64::from_ne_bytes)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|[b]| b)
    }
}

macro_rules! guard_layout {
    ($ty:ty, size = $size:expr, align = $align:expr) => {
        const _: () = assert!(size_of::<$ty>() == $size);
        const _: () = assert!(align_of::<$ty>() == $align);
    };
}

/// `rk_svc_v4` key: one TCP frontend `(VIP, port, proto)` plus a backend slot
/// (`0` = master entry holding the backend count, `1..=count` = backends).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SvcKeyV4 {
    /// Frontend IPv4 address (network order).
    pub address: [u8; 4],
    /// Frontend L4 port (network order).
    pub dport: [u8; 2],
    /// `IPPROTO_TCP` (6).
    pub proto: u8,
    /// Reserved, always zero.
    pub pad0: u8,
    /// `0` = master entry, `1..=count` = backend slot.
    pub backend_slot: u16,
    /// Reserved, always zero.
    pub pad1: u16,
}

guard_layout!(SvcKeyV4, size = 12, align = 2);
const _: () = assert!(offset_of!(SvcKeyV4, dport) == 4);
const _: () = assert!(offset_of!(SvcKeyV4, proto) == 6);
const _: () = assert!(offset_of!(SvcKeyV4, backend_slot) == 8);

impl BpfPod for SvcKeyV4 {
    type Bytes = [u8; 12];

    fn encode(&self) -> Self::Bytes {
        let mut out = [0u8; 12];
        let mut w = Writer::new(&mut out);
        w.put(&self.address);
        w.put(&self.dport);
        w.put(&[self.proto, self.pad0]);
        w.put(&self.backend_slot.to_ne_bytes());
        w.put(&self.pad1.to_ne_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 12)?;
        Some(Self {
            address: r.take()?,
            dport: r.take()?,
            proto: r.u8()?,
            pad0: r.u8()?,
            backend_slot: r.u16()?,
            pad1: r.u16()?,
        })
    }
}

/// `rk_svc_v6` key (IPv6 twin of [`SvcKeyV4`]).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SvcKeyV6 {
    /// Frontend IPv6 address (network order).
    pub address: [u8; 16],
    /// Frontend L4 port (network order).
    pub dport: [u8; 2],
    /// `IPPROTO_TCP` (6).
    pub proto: u8,
    /// Reserved, always zero.
    pub pad0: u8,
    /// `0` = master entry, `1..=count` = backend slot.
    pub backend_slot: u16,
    /// Reserved, always zero.
    pub pad1: u16,
}

guard_layout!(SvcKeyV6, size = 24, align = 2);
const _: () = assert!(offset_of!(SvcKeyV6, dport) == 16);
const _: () = assert!(offset_of!(SvcKeyV6, proto) == 18);
const _: () = assert!(offset_of!(SvcKeyV6, backend_slot) == 20);

impl BpfPod for SvcKeyV6 {
    type Bytes = [u8; 24];

    fn encode(&self) -> Self::Bytes {
        let mut out = [0u8; 24];
        let mut w = Writer::new(&mut out);
        w.put(&self.address);
        w.put(&self.dport);
        w.put(&[self.proto, self.pad0]);
        w.put(&self.backend_slot.to_ne_bytes());
        w.put(&self.pad1.to_ne_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 24)?;
        Some(Self {
            address: r.take()?,
            dport: r.take()?,
            proto: r.u8()?,
            pad0: r.u8()?,
            backend_slot: r.u16()?,
            pad1: r.u16()?,
        })
    }
}

/// `rk_svc_v{4,6}` value. On the master entry (`backend_slot == 0`)
/// `backend_id == 0` and `count` / `flags` / `service_id` /
/// `affinity_timeout_s` describe the frontend; on slot entries `backend_id`
/// names the backend within `service_id` (the other fields mirror the master).
///
/// All frontends belonging to the same `ServicePortId` share one `service_id`,
/// so ClientIP session affinity (`rk_affinity`) and backend membership
/// (`rk_backend`) are scoped per Service port — matching nftables.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SvcVal {
    /// Backend id within `service_id` (slot entries) or `0` (master entry).
    pub backend_id: u32,
    /// Number of backend slots (`0` = zero endpoints: fall through to nftables).
    pub count: u16,
    /// `SVC_FLAG_*` bits.
    pub flags: u16,
    /// Stable Service-port id (`>= 1`), shared across all frontends of one Service port.
    pub service_id: u32,
    /// `sessionAffinity: ClientIP` timeout in seconds (`0` when disabled).
    pub affinity_timeout_s: u32,
}

guard_layout!(SvcVal, size = 16, align = 4);
const _: () = assert!(offset_of!(SvcVal, count) == 4);
const _: () = assert!(offset_of!(SvcVal, flags) == 6);
const _: () = assert!(offset_of!(SvcVal, service_id) == 8);
const _: () = assert!(offset_of!(SvcVal, affinity_timeout_s) == 12);

impl BpfPod for SvcVal {
    type Bytes = [u8; 16];

    fn encode(&self) -> Self::Bytes {
        let mut out = [0u8; 16];
        let mut w = Writer::new(&mut out);
        w.put(&self.backend_id.to_ne_bytes());
        w.put(&self.count.to_ne_bytes());
        w.put(&self.flags.to_ne_bytes());
        w.put(&self.service_id.to_ne_bytes());
        w.put(&self.affinity_timeout_s.to_ne_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 16)?;
        Some(Self {
            backend_id: r.u32()?,
            count: r.u16()?,
            flags: r.u16()?,
            service_id: r.u32()?,
            affinity_timeout_s: r.u32()?,
        })
    }
}

/// `rk_backend` key: `(service_id, backend_id)`.
///
/// Scoping backends by `service_id` guarantees that a sticky `rk_affinity`
/// hit validates membership in the **current** Service port: removing backend
/// X from Service A deletes `(A, X)` immediately even while X stays live for
/// Service B (`(B, X)`), closing the cross-service sticky-affinity prune race.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BackendKey {
    /// Owning Service-port id (`>= 1`).
    pub service_id: u32,
    /// Stable backend id (`>= 1`).
    pub backend_id: u32,
}

guard_layout!(BackendKey, size = 8, align = 4);
const _: () = assert!(offset_of!(BackendKey, service_id) == 0);
const _: () = assert!(offset_of!(BackendKey, backend_id) == 4);

impl BpfPod for BackendKey {
    type Bytes = [u8; 8];

    fn encode(&self) -> Self::Bytes {
        let mut out = [0u8; 8];
        let mut w = Writer::new(&mut out);
        w.put(&self.service_id.to_ne_bytes());
        w.put(&self.backend_id.to_ne_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 8)?;
        Some(Self {
            service_id: r.u32()?,
            backend_id: r.u32()?,
        })
    }
}

/// `rk_backend` value: one `(pod IP, targetPort, proto)` endpoint of a Service port.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BackendVal {
    /// Backend address (network order; IPv4 uses the first 4 bytes).
    pub address: [u8; 16],
    /// Backend L4 port (network order).
    pub port: [u8; 2],
    /// `IPPROTO_TCP` (6).
    pub proto: u8,
    /// [`FAMILY_V4`] / [`FAMILY_V6`].
    pub family: u8,
}

guard_layout!(BackendVal, size = 20, align = 1);
const _: () = assert!(offset_of!(BackendVal, port) == 16);

impl BpfPod for BackendVal {
    type Bytes = [u8; 20];

    fn encode(&self) -> Self::Bytes {
        let mut out = [0u8; 20];
        let mut w = Writer::new(&mut out);
        w.put(&self.address);
        w.put(&self.port);
        w.put(&[self.proto, self.family]);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 20)?;
        Some(Self {
            address: r.take()?,
            port: r.take()?,
            proto: r.u8()?,
            family: r.u8()?,
        })
    }
}

impl BackendVal {
    /// Builds the backend value for `(ip, port, proto)`.
    #[must_use]
    pub fn new(ip: IpAddr, port: u16, proto: u8) -> Self {
        let (address, family) = addr16(ip);
        Self {
            address,
            port: port.to_be_bytes(),
            proto,
            family,
        }
    }

    /// Decodes the backend IP address.
    #[must_use]
    pub fn ip(&self) -> IpAddr {
        ip_from16(self.address, self.family)
    }

    /// Decodes the backend L4 port (host order).
    #[must_use]
    pub const fn port_host(&self) -> u16 {
        u16::from_be_bytes(self.port)
    }
}

/// `rk_affinity` key (`BPF_MAP_TYPE_LRU_HASH`, written by the programs):
/// `sessionAffinity: ClientIP` keyed by `(client netns cookie, service_id)` so
/// every frontend of one Service port shares one sticky backend, matching
/// nftables' per-Service-port affinity map.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AffinityKey {
    /// Client netns cookie (`bpf_get_netns_cookie()`).
    pub client_cookie: u64,
    /// Service-port id (shared across all frontends of the same Service port).
    pub service_id: u32,
    /// Reserved, always zero.
    pub pad: u32,
}

guard_layout!(AffinityKey, size = 16, align = 8);
const _: () = assert!(offset_of!(AffinityKey, service_id) == 8);

impl BpfPod for AffinityKey {
    type Bytes = [u8; 16];

    fn encode(&self) -> Self::Bytes {
        let mut out = [0u8; 16];
        let mut w = Writer::new(&mut out);
        w.put(&self.client_cookie.to_ne_bytes());
        w.put(&self.service_id.to_ne_bytes());
        w.put(&self.pad.to_ne_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 16)?;
        Some(Self {
            client_cookie: r.u64()?,
            service_id: r.u32()?,
            pad: r.u32()?,
        })
    }
}

/// `rk_affinity` value.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AffinityVal {
    /// `bpf_ktime_get_ns()` of the last selection.
    pub last_used_ns: u64,
    /// Selected backend id (validated against `BackendKey { service_id, backend_id }`).
    pub backend_id: u32,
    /// Reserved, always zero.
    pub pad: u32,
}

guard_layout!(AffinityVal, size = 16, align = 8);
const _: () = assert!(offset_of!(AffinityVal, backend_id) == 8);

impl BpfPod for AffinityVal {
    type Bytes = [u8; 16];

    fn encode(&self) -> Self::Bytes {
        let mut out = [0u8; 16];
        let mut w = Writer::new(&mut out);
        w.put(&self.last_used_ns.to_ne_bytes());
        w.put(&self.backend_id.to_ne_bytes());
        w.put(&self.pad.to_ne_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 16)?;
        Some(Self {
            last_used_ns: r.u64()?,
            backend_id: r.u32()?,
            pad: r.u32()?,
        })
    }
}

/// `rk_netns` key (`BPF_MAP_TYPE_HASH`, userspace-owned): allowed network
/// namespace cookie (`bpf_get_netns_cookie(ctx)`), or `0` as the explicit
/// wildcard sentinel for a dedicated per-node workload cgroup subtree.
///
/// Fail-closed: if neither `cookie` nor `0` is present in `rk_netns`, the
/// BPF programs leave the socket untouched so isolated nodes sharing a cgroup
/// hierarchy with identical ClusterIPs never rewrite each other's sockets.
///
/// An exact `cookie` entry with [`NetnsVal::allowed`] `== 0` is an explicit
/// **deny** that wins over the wildcard (R2 P1-5: host-network sockets stay
/// on nftables). Deleting every `rk_netns` entry is the forward kill switch
/// (R2 P1-1): `connect{4,6}` stops rewriting while `getpeername{4,6}` (which
/// never consults `rk_netns`) keeps translating established sockets.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NetnsKey {
    /// Network namespace cookie (`0` = wildcard for dedicated node cgroup).
    pub cookie: u64,
}

guard_layout!(NetnsKey, size = 8, align = 8);

impl BpfPod for NetnsKey {
    type Bytes = [u8; 8];

    fn encode(&self) -> Self::Bytes {
        self.cookie.to_ne_bytes()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 8)?;
        Some(Self { cookie: r.u64()? })
    }
}

/// `rk_netns` value.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NetnsVal {
    /// Non-zero when the network namespace is managed by this proxy
    /// instance; `0` on an exact cookie is an explicit deny.
    pub allowed: u32,
}

guard_layout!(NetnsVal, size = 4, align = 4);

impl BpfPod for NetnsVal {
    type Bytes = [u8; 4];

    fn encode(&self) -> Self::Bytes {
        self.allowed.to_ne_bytes()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 4)?;
        Some(Self { allowed: r.u32()? })
    }
}

/// `rk_sk_revnat` value (`BPF_MAP_TYPE_SK_STORAGE`, per-socket local storage):
/// records the original `(VIP, vport)` and rewritten `(backend, bport)` on TCP
/// `connect{4,6}` so `getpeername{4,6}` restores the original VIP tuple and
/// never leaks the rewritten backend address/port. Automatically freed by the
/// kernel when the socket closes (zero global LRU eviction limit).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SkRevNatVal {
    /// Original Service VIP address (network order; IPv4 uses the first 4 bytes).
    pub vip_address: [u8; 16],
    /// Original Service VIP port (network order).
    pub vip_port: [u8; 2],
    /// [`FAMILY_V4`] / [`FAMILY_V6`].
    pub family: u8,
    /// Reserved, always zero.
    pub pad0: u8,
    /// Rewritten backend address (network order; IPv4 uses the first 4 bytes).
    pub backend_address: [u8; 16],
    /// Rewritten backend port (network order).
    pub backend_port: [u8; 2],
    /// Reserved, always zero.
    pub pad1: [u8; 2],
}

guard_layout!(SkRevNatVal, size = 40, align = 1);
const _: () = assert!(offset_of!(SkRevNatVal, vip_address) == 0);
const _: () = assert!(offset_of!(SkRevNatVal, vip_port) == 16);
const _: () = assert!(offset_of!(SkRevNatVal, family) == 18);
const _: () = assert!(offset_of!(SkRevNatVal, backend_address) == 20);
const _: () = assert!(offset_of!(SkRevNatVal, backend_port) == 36);

impl BpfPod for SkRevNatVal {
    type Bytes = [u8; 40];

    fn encode(&self) -> Self::Bytes {
        let mut out = [0u8; 40];
        let mut w = Writer::new(&mut out);
        w.put(&self.vip_address);
        w.put(&self.vip_port);
        w.put(&[self.family, self.pad0]);
        w.put(&self.backend_address);
        w.put(&self.backend_port);
        w.put(&self.pad1);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, 40)?;
        Some(Self {
            vip_address: r.take()?,
            vip_port: r.take()?,
            family: r.u8()?,
            pad0: r.u8()?,
            backend_address: r.take()?,
            backend_port: r.take()?,
            pad1: r.take()?,
        })
    }
}

/// Encodes `ip` into a 16-byte network-order buffer plus family tag.
#[must_use]
pub fn addr16(ip: IpAddr) -> ([u8; 16], u8) {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            ([a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], FAMILY_V4)
        }
        IpAddr::V6(v6) => (v6.octets(), FAMILY_V6),
    }
}

/// Inverse of [`addr16`].
#[must_use]
pub fn ip_from16(address: [u8; 16], family: u8) -> IpAddr {
    if family == FAMILY_V4 {
        let [a, b, c, d, ..] = address;
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    } else {
        IpAddr::V6(Ipv6Addr::from(address))
    }
}

/// One socket-LB map.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum MapKind {
    /// `rk_svc_v4`: IPv4 TCP frontends + backend slots.
    SvcV4 = 0,
    /// `rk_svc_v6`: IPv6 TCP frontends + backend slots.
    SvcV6 = 1,
    /// `rk_backend`: `(service_id, backend_id)` -> endpoint.
    Backend = 2,
    /// `rk_affinity`: ClientIP affinity keyed by `(netns_cookie, service_id)` (LRU).
    Affinity = 3,
    /// `rk_netns`: managed network-namespace cookie allowlist.
    Netns = 4,
    /// `rk_sk_revnat`: per-socket TCP reverse-NAT (`BPF_MAP_TYPE_SK_STORAGE`) for `getpeername`.
    SkRevNat = 5,
}

impl MapKind {
    /// Every map, in creation order.
    pub const ALL: [Self; 6] = [
        Self::SvcV4,
        Self::SvcV6,
        Self::Backend,
        Self::Affinity,
        Self::Netns,
        Self::SkRevNat,
    ];

    /// Static specification of this map.
    #[must_use]
    pub const fn spec(self) -> MapSpec {
        match self {
            Self::SvcV4 => MAP_SPECS[0],
            Self::SvcV6 => MAP_SPECS[1],
            Self::Backend => MAP_SPECS[2],
            Self::Affinity => MAP_SPECS[3],
            Self::Netns => MAP_SPECS[4],
            Self::SkRevNat => MAP_SPECS[5],
        }
    }
}

/// Static `BPF_MAP_CREATE` specification.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MapSpec {
    /// Kernel map name (`< 16` bytes).
    pub name: &'static str,
    /// `BPF_MAP_TYPE_*`.
    pub map_type: u32,
    /// Exact key size in bytes.
    pub key_size: u32,
    /// Exact value size in bytes.
    pub value_size: u32,
    /// `max_entries` (`0` for `BPF_MAP_TYPE_SK_STORAGE`).
    pub max_entries: u32,
    /// `map_flags`.
    pub flags: u32,
}

const fn round8(n: u64) -> u64 {
    (n + 7) & !7
}

const fn next_pow2(n: u64) -> u64 {
    let mut p = 1u64;
    while p < n {
        p <<= 1;
    }
    p
}

/// Linux SLUB/kmalloc size-class rounding (`kmalloc_size_roundup`).
const fn kmalloc_roundup(n: u64) -> u64 {
    if n <= 8 {
        8
    } else if n <= 16 {
        16
    } else if n <= 32 {
        32
    } else if n <= 64 {
        64
    } else if n <= 96 {
        96
    } else if n <= 128 {
        128
    } else if n <= 192 {
        192
    } else if n <= 256 {
        256
    } else {
        next_pow2(n)
    }
}

/// Conservative `sizeof(struct bpf_htab)` / `sizeof(struct bpf_local_storage_map)`.
const MAP_STRUCT_BYTES: u64 = 512;
/// `HASHTAB_MAP_LOCK_COUNT (8) * sizeof(int)` per possible CPU (`hashtab.c`).
const HTAB_MAP_LOCK_BYTES_PER_CPU: u64 = 32;
/// Conservative per-possible-CPU `bpf_mem_alloc` cache + `percpu_counter` bytes
/// for `BPF_F_NO_PREALLOC` hash maps (`kernel/bpf/hashtab.c:2091-2124`).
const HTAB_NO_PREALLOC_PCPU_BYTES_PER_CPU: u64 = 1024;
/// Conservative per-possible-CPU `bpf_lru_locallist` + `pcpu_freelist_head` bytes.
const HTAB_LRU_PCPU_BYTES_PER_CPU: u64 = 128;
/// Upper bound of `struct htab_elem` (`hlist_nulls_node` + union + hash) on 64-bit kernels.
const HTAB_ELEM_OVERHEAD: u64 = 48;
/// `bpf_mem_alloc` per-unit `struct llist_node` header on `NO_PREALLOC` entries.
const BPF_MEM_ALLOC_HDR_BYTES: u64 = 8;
/// `struct bucket` bytes (`hlist_nulls_head` + raw spinlock, padded).
const HTAB_BUCKET_BYTES: u64 = 16;

impl MapSpec {
    /// Conservative worst-case kernel memory of this map **when full**,
    /// modelling Linux 6.12 `kernel/bpf/hashtab.c:2091-2124`:
    ///
    /// * per-map struct header (`512 B`);
    /// * per-possible-CPU lock array + `bpf_mem_alloc` / `pcpu_freelist`
    ///   storage sized for [`ASSUMED_POSSIBLE_CPUS`] (`64`);
    /// * power-of-two bucket array (`next_pow2(max_entries) * 16 B`);
    /// * per-entry `struct htab_elem` (`hlist_nulls_node` + `bpf_mem_alloc`
    ///   unit header) + 8-byte rounded key and value, rounded up to the
    ///   Linux SLUB `kmalloc` slab size class;
    /// * for `BPF_MAP_TYPE_SK_STORAGE`: static `bpf_local_storage_map` header
    ///   and bucket array (per-socket entries are charged to socket memory and
    ///   freed automatically on close).
    #[must_use]
    #[allow(clippy::cast_lossless)] // `u64::from` is not `const`-callable on MSRV 1.85.
    pub const fn memlock_upper_bound(&self) -> u64 {
        if self.map_type == BPF_MAP_TYPE_SK_STORAGE {
            let sk_buckets = next_pow2(ASSUMED_POSSIBLE_CPUS * 16) * HTAB_BUCKET_BYTES;
            return MAP_STRUCT_BYTES + sk_buckets;
        }
        let entries = self.max_entries as u64;
        let buckets = next_pow2(entries) * HTAB_BUCKET_BYTES;
        let kv = round8(self.key_size as u64) + round8(self.value_size as u64);
        if self.flags & BPF_F_NO_PREALLOC != 0 {
            let slab_elem = kmalloc_roundup(HTAB_ELEM_OVERHEAD + BPF_MEM_ALLOC_HDR_BYTES + kv);
            let pcpu = ASSUMED_POSSIBLE_CPUS
                * (HTAB_MAP_LOCK_BYTES_PER_CPU + HTAB_NO_PREALLOC_PCPU_BYTES_PER_CPU);
            MAP_STRUCT_BYTES + pcpu + buckets + entries * slab_elem
        } else {
            // Preallocated LRU hash: `max_entries + num_possible_cpus()` elems
            // plus per-CPU LRU local lists and bucket locks.
            let elem = kmalloc_roundup(HTAB_ELEM_OVERHEAD + kv);
            let pcpu =
                ASSUMED_POSSIBLE_CPUS * (HTAB_MAP_LOCK_BYTES_PER_CPU + HTAB_LRU_PCPU_BYTES_PER_CPU);
            MAP_STRUCT_BYTES + pcpu + buckets + (entries + ASSUMED_POSSIBLE_CPUS) * elem
        }
    }
}

/// Every socket-LB map spec, indexed by [`MapKind`] discriminant.
#[allow(clippy::cast_possible_truncation)] // `size_of` of <= 40 B structs.
pub const MAP_SPECS: [MapSpec; 6] = [
    MapSpec {
        name: "rk_svc_v4",
        map_type: BPF_MAP_TYPE_HASH,
        key_size: size_of::<SvcKeyV4>() as u32,
        value_size: size_of::<SvcVal>() as u32,
        max_entries: 5120,
        flags: BPF_F_NO_PREALLOC,
    },
    MapSpec {
        name: "rk_svc_v6",
        map_type: BPF_MAP_TYPE_HASH,
        key_size: size_of::<SvcKeyV6>() as u32,
        value_size: size_of::<SvcVal>() as u32,
        max_entries: 1024,
        flags: BPF_F_NO_PREALLOC,
    },
    MapSpec {
        name: "rk_backend",
        map_type: BPF_MAP_TYPE_HASH,
        key_size: size_of::<BackendKey>() as u32,
        value_size: size_of::<BackendVal>() as u32,
        max_entries: 4096,
        flags: BPF_F_NO_PREALLOC,
    },
    MapSpec {
        name: "rk_affinity",
        map_type: BPF_MAP_TYPE_LRU_HASH,
        key_size: size_of::<AffinityKey>() as u32,
        value_size: size_of::<AffinityVal>() as u32,
        max_entries: 1024,
        flags: 0,
    },
    MapSpec {
        name: "rk_netns",
        map_type: BPF_MAP_TYPE_HASH,
        key_size: size_of::<NetnsKey>() as u32,
        value_size: size_of::<NetnsVal>() as u32,
        max_entries: 256,
        flags: BPF_F_NO_PREALLOC,
    },
    MapSpec {
        name: "rk_sk_revnat",
        map_type: BPF_MAP_TYPE_SK_STORAGE,
        key_size: 4,
        value_size: size_of::<SkRevNatVal>() as u32,
        max_entries: 0,
        flags: BPF_F_NO_PREALLOC,
    },
];

/// Worst-case memory of all socket-LB maps at full saturation.
#[must_use]
#[allow(clippy::indexing_slicing)] // BCE: `i < MAP_SPECS.len()` loop guard; const-eval makes any OOB a compile error.
pub const fn total_memlock_upper_bound() -> u64 {
    let mut total = 0u64;
    let mut i = 0;
    while i < MAP_SPECS.len() {
        total += MAP_SPECS[i].memlock_upper_bound();
        i += 1;
    }
    total
}

// ADR-024 hard gate: even with every map full under conservative Linux 6.12
// accounting (`ASSUMED_POSSIBLE_CPUS = 64`), socket LB stays `<= 2 MiB`/node.
const _: () = assert!(total_memlock_upper_bound() <= MAP_BUDGET_BYTES);
// Map names fit `BPF_OBJ_NAME_LEN` (16 incl. NUL).
#[allow(clippy::indexing_slicing)] // BCE: `i < MAP_SPECS.len()` loop guard; const-eval makes any OOB a compile error.
const _: () = {
    let mut i = 0;
    while i < MAP_SPECS.len() {
        assert!(MAP_SPECS[i].name.len() < 16);
        i += 1;
    }
};
// Slot numbers are u16, LRU maps must be preallocated, and SK_STORAGE requires
// `max_entries == 0`, `key_size == 4`, and `BPF_F_NO_PREALLOC`.
#[allow(clippy::cast_lossless)]
const _: () = assert!(MAP_SPECS[0].max_entries <= u16::MAX as u32);
const _: () = assert!(MAP_SPECS[3].flags & BPF_F_NO_PREALLOC == 0);
const _: () = assert!(MAP_SPECS[5].max_entries == 0);
const _: () = assert!(MAP_SPECS[5].key_size == 4);
const _: () = assert!(MAP_SPECS[5].flags & BPF_F_NO_PREALLOC != 0);
