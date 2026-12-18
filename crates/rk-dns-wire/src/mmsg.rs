//! Pre-allocated 32-packet UDP slab with Linux `recvmmsg(2)` / `sendmmsg(2)`
//! batching and portable `recv_from` / `send_to` fallback on non-Linux targets.

use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Instant;

use crate::wire::MAX_EDNS_UDP_PAYLOAD;

/// Fixed batch size per `recvmmsg` / `sendmmsg` syscall (ADR-023: 32 packets).
pub const UDP_BATCH_SIZE: usize = 32;

/// Fixed slot size per packet buffer (`1,232 B` EDNS0 UDP cap; 32 × 1,232 B = 39,424 B).
pub const UDP_SLOT_SIZE: usize = MAX_EDNS_UDP_PAYLOAD;

/// Total byte size of one 32-packet slab (`39,424 B`, `< 40 KiB`).
pub const UDP_SLAB_BYTES: usize = UDP_BATCH_SIZE * UDP_SLOT_SIZE;

/// Pre-allocated 32-packet RX/TX slab used by the UDP worker loop.
///
/// Allocated once at server startup so steady-state batched UDP DNS serving
/// performs zero heap allocations per packet and stays well under the ADR-023
/// `< 0.65 MiB` memory budget.
pub struct UdpBatchSlab {
    rx_bufs: Box<[u8]>,
    tx_bufs: Box<[u8]>,
    tx_lens: Box<[usize]>,
    #[cfg(target_os = "linux")]
    linux: LinuxMmsgState,
    #[cfg(not(target_os = "linux"))]
    portable: PortableState,
}

const _: () = assert!(core::mem::size_of::<UdpBatchSlab>() <= 256);

/// Linux `recvmmsg(2)` / `sendmmsg(2)` descriptor arrays (32 slots each).
///
/// **Static fields** are written once in [`LinuxMmsgState::new`] and never
/// touched again by this crate or by the kernel (`recvmmsg` only writes back
/// `msg_len`, `msg_flags`, `msg_namelen`, and `msg_controllen`; `sendmmsg`
/// only writes back `msg_len`):
/// * `rx_iovs[i].iov_len = UDP_SLOT_SIZE`
/// * `rx_msgs[i].msg_hdr.{msg_iovlen = 1, msg_control = NULL}`
/// * `tx_msgs[i].msg_hdr.{msg_iovlen = 1, msg_control = NULL, msg_controllen = 0}`
///
/// **Per-batch fields** are still reset before every syscall:
/// * pointers (`iov_base`, `msg_name`, `msg_iov`), re-derived from `&mut self`
///   each batch so their provenance is always fresh;
/// * RX: `msg_namelen = sizeof(sockaddr_storage)`, `msg_controllen = 0`,
///   `msg_flags = 0`, `msg_len = 0` (all kernel-written);
/// * TX: `iov_len = tx_lens[i]`, `msg_namelen = tx_addr_lens[i]`,
///   `msg_flags = 0`, `msg_len = 0`.
#[cfg(target_os = "linux")]
struct LinuxMmsgState {
    rx_addrs: Box<[libc::sockaddr_storage]>,
    rx_iovs: Box<[libc::iovec]>,
    rx_msgs: Box<[libc::mmsghdr]>,
    tx_addrs: Box<[libc::sockaddr_storage]>,
    tx_addr_lens: Box<[libc::socklen_t]>,
    tx_iovs: Box<[libc::iovec]>,
    tx_msgs: Box<[libc::mmsghdr]>,
}

#[cfg(not(target_os = "linux"))]
struct PortableState {
    rx_len: usize,
    rx_peer: Option<std::net::SocketAddr>,
    tx_peers: Box<[Option<std::net::SocketAddr>]>,
}

impl UdpBatchSlab {
    /// Allocates a new 32-packet RX/TX slab once on the heap.
    #[must_use]
    pub fn new() -> Self {
        let rx_bufs = vec![0u8; UDP_SLAB_BYTES].into_boxed_slice();
        let tx_bufs = vec![0u8; UDP_SLAB_BYTES].into_boxed_slice();
        let tx_lens = vec![0usize; UDP_BATCH_SIZE].into_boxed_slice();

        #[cfg(target_os = "linux")]
        let linux = LinuxMmsgState::new();
        #[cfg(not(target_os = "linux"))]
        let portable = PortableState {
            rx_len: 0,
            rx_peer: None,
            tx_peers: vec![None; UDP_BATCH_SIZE].into_boxed_slice(),
        };

        Self {
            rx_bufs,
            tx_bufs,
            tx_lens,
            #[cfg(target_os = "linux")]
            linux,
            #[cfg(not(target_os = "linux"))]
            portable,
        }
    }

    /// Returns total heap bytes owned by the RX + TX packet buffers.
    #[inline]
    #[must_use]
    pub fn packet_slab_bytes(&self) -> usize {
        self.rx_bufs.len() + self.tx_bufs.len()
    }

    /// Receives up to `UDP_BATCH_SIZE` (32) UDP datagrams in a single syscall on
    /// Linux (`recvmmsg(MSG_WAITFORONE)`), or 1 datagram on non-Linux targets.
    ///
    /// Returns `Ok(0)` on socket timeout (`WouldBlock` / `TimedOut`) or `EINTR`.
    pub fn recv_batch(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            self.recv_batch_linux(socket)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.recv_batch_portable(socket)
        }
    }

    /// Returns `true` if received packet `rx_idx` was clipped by the kernel
    /// (`MSG_TRUNC` on Linux) because the incoming datagram exceeded [`UDP_SLOT_SIZE`].
    #[inline]
    #[must_use]
    pub fn rx_is_truncated(&self, rx_idx: usize) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.linux
                .rx_msgs
                .get(rx_idx)
                .is_some_and(|m| (m.msg_hdr.msg_flags & libc::MSG_TRUNC) != 0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = rx_idx;
            false
        }
    }

    /// Returns the source [`SocketAddr`] of received packet `rx_idx`, if valid.
    #[must_use]
    pub fn rx_peer_addr(&self, rx_idx: usize) -> Option<SocketAddr> {
        #[cfg(target_os = "linux")]
        {
            self.rx_peer_addr_linux(rx_idx)
        }
        #[cfg(not(target_os = "linux"))]
        {
            if rx_idx == 0 {
                self.portable.rx_peer
            } else {
                None
            }
        }
    }

    /// Borrows received packet `rx_idx` (`0..received`).
    #[inline]
    #[must_use]
    pub fn rx_packet(&self, rx_idx: usize) -> &[u8] {
        let len = self.rx_packet_len(rx_idx).min(UDP_SLOT_SIZE);
        let start = rx_idx.saturating_mul(UDP_SLOT_SIZE);
        self.rx_bufs.get(start..start + len).unwrap_or(&[])
    }

    /// Disjointly borrows received packet `rx_idx` (`&[u8]`) and writable TX
    /// buffer `tx_idx` (`&mut [u8]`) for true zero-copy in-place resolution.
    #[inline]
    #[must_use]
    pub fn split_rx_tx_mut(&mut self, rx_idx: usize, tx_idx: usize) -> (&[u8], &mut [u8]) {
        let rx_len = self.rx_packet_len(rx_idx).min(UDP_SLOT_SIZE);
        let rx_start = rx_idx.saturating_mul(UDP_SLOT_SIZE);
        let tx_start = tx_idx.saturating_mul(UDP_SLOT_SIZE);
        let rx = self.rx_bufs.get(rx_start..rx_start + rx_len).unwrap_or(&[]);
        let tx = self
            .tx_bufs
            .get_mut(tx_start..tx_start + UDP_SLOT_SIZE)
            .unwrap_or(&mut []);
        (rx, tx)
    }

    /// Borrows the writable TX response buffer for slot `tx_idx` (`0..32`).
    #[inline]
    #[must_use]
    pub fn tx_buf_mut(&mut self, tx_idx: usize) -> &mut [u8] {
        let start = tx_idx.saturating_mul(UDP_SLOT_SIZE);
        self.tx_bufs
            .get_mut(start..start + UDP_SLOT_SIZE)
            .unwrap_or(&mut [])
    }

    /// Records that `tx_idx` contains a finalized `len`-byte response addressed
    /// to the peer that sent `rx_idx`.
    pub fn commit_tx(&mut self, tx_idx: usize, rx_idx: usize, len: usize) {
        if let Some(slot) = self.tx_lens.get_mut(tx_idx) {
            *slot = len.min(UDP_SLOT_SIZE);
        }
        #[cfg(target_os = "linux")]
        {
            if let (Some(&src_addr), Some(dst_addr)) = (
                self.linux.rx_addrs.get(rx_idx),
                self.linux.tx_addrs.get_mut(tx_idx),
            ) {
                *dst_addr = src_addr;
            }
            if let (Some(rx_msg), Some(dst_len)) = (
                self.linux.rx_msgs.get(rx_idx),
                self.linux.tx_addr_lens.get_mut(tx_idx),
            ) {
                *dst_len = rx_msg.msg_hdr.msg_namelen;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = rx_idx;
            if let Some(dst) = self.portable.tx_peers.get_mut(tx_idx) {
                *dst = self.portable.rx_peer;
            }
        }
    }

    /// Sends `tx_count` queued replies via `sendmmsg(2)` on Linux (or `send_to`
    /// fallback on non-Linux).
    pub fn send_batch(&mut self, socket: &UdpSocket, tx_count: usize) -> io::Result<usize> {
        let count = tx_count.min(UDP_BATCH_SIZE);
        if count == 0 {
            return Ok(0);
        }
        #[cfg(target_os = "linux")]
        {
            self.send_batch_linux(socket, count)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.send_batch_portable(socket, count)
        }
    }

    #[cfg(target_os = "linux")]
    fn rx_packet_len(&self, rx_idx: usize) -> usize {
        self.linux
            .rx_msgs
            .get(rx_idx)
            .map_or(0, |m| usize::try_from(m.msg_len).unwrap_or(0))
    }

    #[cfg(not(target_os = "linux"))]
    fn rx_packet_len(&self, rx_idx: usize) -> usize {
        if rx_idx == 0 { self.portable.rx_len } else { 0 }
    }

    #[cfg(not(target_os = "linux"))]
    fn recv_batch_portable(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        let Some(dst) = self.rx_bufs.get_mut(..UDP_SLOT_SIZE) else {
            return Ok(0);
        };
        match socket.recv_from(dst) {
            Ok((n, peer)) => {
                self.portable.rx_len = n;
                self.portable.rx_peer = Some(peer);
                Ok(1)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn send_batch_portable(&mut self, socket: &UdpSocket, count: usize) -> io::Result<usize> {
        let mut sent = 0usize;
        for idx in 0..count {
            let len = self.tx_lens.get(idx).copied().unwrap_or(0);
            let peer = self.portable.tx_peers.get(idx).copied().flatten();
            let start = idx.saturating_mul(UDP_SLOT_SIZE);
            if let (Some(addr), Some(payload)) = (peer, self.tx_bufs.get(start..start + len)) {
                if socket.send_to(payload, addr).is_ok() {
                    sent += 1;
                }
            }
        }
        Ok(sent)
    }
}

impl Default for UdpBatchSlab {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
impl LinuxMmsgState {
    fn new() -> Self {
        // SAFETY: `libc::sockaddr_storage` is a plain C POD struct where all-zero is valid.
        let zero_addr: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
        // SAFETY: `libc::iovec` is a plain C POD struct where all-zero is valid.
        let zero_iov: libc::iovec = unsafe { core::mem::zeroed() };
        // SAFETY: `libc::mmsghdr` is a plain C POD struct where all-zero is valid.
        let zero_mmsg: libc::mmsghdr = unsafe { core::mem::zeroed() };

        let mut state = Self {
            rx_addrs: vec![zero_addr; UDP_BATCH_SIZE].into_boxed_slice(),
            rx_iovs: vec![zero_iov; UDP_BATCH_SIZE].into_boxed_slice(),
            rx_msgs: vec![zero_mmsg; UDP_BATCH_SIZE].into_boxed_slice(),
            tx_addrs: vec![zero_addr; UDP_BATCH_SIZE].into_boxed_slice(),
            tx_addr_lens: vec![0; UDP_BATCH_SIZE].into_boxed_slice(),
            tx_iovs: vec![zero_iov; UDP_BATCH_SIZE].into_boxed_slice(),
            tx_msgs: vec![zero_mmsg; UDP_BATCH_SIZE].into_boxed_slice(),
        };
        state.init_static_fields();
        state
    }

    /// Writes the static (never kernel-written) descriptor fields once; see the
    /// type-level docs for the static vs. per-batch split.
    fn init_static_fields(&mut self) {
        for iov in &mut self.rx_iovs {
            iov.iov_len = UDP_SLOT_SIZE;
        }
        for mmsg in &mut self.rx_msgs {
            mmsg.msg_hdr.msg_iovlen = 1;
            mmsg.msg_hdr.msg_control = core::ptr::null_mut();
        }
        for mmsg in &mut self.tx_msgs {
            mmsg.msg_hdr.msg_iovlen = 1;
            mmsg.msg_hdr.msg_control = core::ptr::null_mut();
            mmsg.msg_hdr.msg_controllen = 0;
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
impl UdpBatchSlab {
    fn recv_batch_linux(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        use std::os::fd::AsRawFd;

        let addr_cap = libc::socklen_t::try_from(core::mem::size_of::<libc::sockaddr_storage>())
            .unwrap_or(128);

        for (((buf, addr), iov), mmsg) in self
            .rx_bufs
            .chunks_exact_mut(UDP_SLOT_SIZE)
            .zip(self.linux.rx_addrs.iter_mut())
            .zip(self.linux.rx_iovs.iter_mut())
            .zip(self.linux.rx_msgs.iter_mut())
        {
            // Static: `iov_len`, `msg_iovlen`, `msg_control` (set once in
            // `LinuxMmsgState::new`). Per-batch: pointers + kernel-written fields.
            iov.iov_base = buf.as_mut_ptr().cast::<libc::c_void>();

            mmsg.msg_hdr.msg_name = core::ptr::from_mut(addr).cast::<libc::c_void>();
            mmsg.msg_hdr.msg_namelen = addr_cap;
            mmsg.msg_hdr.msg_iov = core::ptr::from_mut(iov);
            mmsg.msg_hdr.msg_controllen = 0;
            mmsg.msg_hdr.msg_flags = 0;
            mmsg.msg_len = 0;
        }

        let batch_vlen = libc::c_uint::try_from(UDP_BATCH_SIZE).unwrap_or(32);
        // `libc::recvmmsg` takes `c_uint` on musl and `c_int` on glibc, while
        // `libc::MSG_WAITFORONE` is always `c_int` (0x10000).
        #[cfg(target_env = "musl")]
        let flags: libc::c_uint = libc::MSG_WAITFORONE.cast_unsigned();
        #[cfg(not(target_env = "musl"))]
        let flags: libc::c_int = libc::MSG_WAITFORONE;
        // SAFETY: `socket.as_raw_fd()` is a live UDP socket owned by the caller;
        // `rx_msgs` holds `UDP_BATCH_SIZE` valid `mmsghdr` entries pointing into
        // disjoint slices of `rx_bufs` and `rx_addrs` exclusively borrowed by `&mut self`.
        let rc = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                self.linux.rx_msgs.as_mut_ptr(),
                batch_vlen,
                flags,
                core::ptr::null_mut(),
            )
        };

        if rc < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(usize::try_from(rc).unwrap_or(0).min(UDP_BATCH_SIZE))
    }

    fn send_batch_linux(&mut self, socket: &UdpSocket, count: usize) -> io::Result<usize> {
        use std::os::fd::AsRawFd;

        for (((((buf, addr), iov), mmsg), &tx_len), &addr_len) in self
            .tx_bufs
            .chunks_exact_mut(UDP_SLOT_SIZE)
            .zip(self.linux.tx_addrs.iter_mut())
            .zip(self.linux.tx_iovs.iter_mut())
            .zip(self.linux.tx_msgs.iter_mut())
            .zip(self.tx_lens.iter())
            .zip(self.linux.tx_addr_lens.iter())
            .take(count)
        {
            // Static: `msg_iovlen`, `msg_control`, `msg_controllen` (set once in
            // `LinuxMmsgState::new`). Per-batch: pointers, lengths, flags.
            iov.iov_base = buf.as_mut_ptr().cast::<libc::c_void>();
            iov.iov_len = tx_len.min(UDP_SLOT_SIZE);

            mmsg.msg_hdr.msg_name = core::ptr::from_mut(addr).cast::<libc::c_void>();
            mmsg.msg_hdr.msg_namelen = addr_len;
            mmsg.msg_hdr.msg_iov = core::ptr::from_mut(iov);
            mmsg.msg_hdr.msg_flags = 0;
            mmsg.msg_len = 0;
        }

        let mut sent = 0usize;
        while sent < count {
            let remaining = libc::c_uint::try_from(count - sent).unwrap_or(1);
            // SAFETY: `sent < count <= UDP_BATCH_SIZE`, so `tx_msgs.add(sent)`
            // points to `remaining` initialized `mmsghdr` structs referencing
            // live TX buffers owned by `&mut self`.
            let rc = unsafe {
                libc::sendmmsg(
                    socket.as_raw_fd(),
                    self.linux.tx_msgs.as_mut_ptr().add(sent),
                    remaining,
                    0,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                return Err(err);
            }
            let n = usize::try_from(rc).unwrap_or(0);
            if n == 0 {
                break;
            }
            sent += n;
        }
        Ok(sent)
    }

    fn rx_peer_addr_linux(&self, rx_idx: usize) -> Option<SocketAddr> {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

        let addr = self.linux.rx_addrs.get(rx_idx)?;
        let namelen = usize::try_from(self.linux.rx_msgs.get(rx_idx)?.msg_hdr.msg_namelen).ok()?;
        let family = i32::from(addr.ss_family);

        if family == libc::AF_INET && namelen >= core::mem::size_of::<libc::sockaddr_in>() {
            // SAFETY: `addr` is a live `sockaddr_storage` initialized by `recvmmsg` with
            // `AF_INET` and `namelen >= size_of::<sockaddr_in>()`; `read_unaligned` handles
            // any alignment difference safely.
            let sin = unsafe {
                core::ptr::read_unaligned(core::ptr::from_ref(addr).cast::<libc::sockaddr_in>())
            };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be_bytes(sin.sin_port.to_ne_bytes());
            return Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }

        if family == libc::AF_INET6 && namelen >= core::mem::size_of::<libc::sockaddr_in6>() {
            // SAFETY: `addr` is a live `sockaddr_storage` initialized by `recvmmsg` with
            // `AF_INET6` and `namelen >= size_of::<sockaddr_in6>()`; `read_unaligned` handles
            // any alignment difference safely.
            let sin6 = unsafe {
                core::ptr::read_unaligned(core::ptr::from_ref(addr).cast::<libc::sockaddr_in6>())
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be_bytes(sin6.sin6_port.to_ne_bytes());
            return Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )));
        }

        None
    }
}

/// Fills `dst` with cryptographically unpredictable bytes from Linux
/// `getrandom(2)` (RFC 5452 §9.2 TXID entropy). Returns `true` when the entire
/// slice was filled without error.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn fill_os_random(dst: &mut [u8]) -> bool {
    let mut filled: usize = 0;
    while filled < dst.len() {
        let Some(rest) = dst.get_mut(filled..) else {
            return false;
        };
        // SAFETY: `rest` is an exclusively borrowed writable byte slice of
        // length `rest.len()` for the duration of the `getrandom(2)` syscall.
        let rc =
            unsafe { libc::getrandom(rest.as_mut_ptr().cast::<libc::c_void>(), rest.len(), 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        let n = usize::try_from(rc).unwrap_or(0);
        if n == 0 {
            return false;
        }
        filled += n;
    }
    true
}

/// Portable non-Linux stub so the caller falls back to `/dev/urandom`.
#[cfg(not(target_os = "linux"))]
pub(crate) fn fill_os_random(_dst: &mut [u8]) -> bool {
    false
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn encode_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::c_int, libc::socklen_t) {
    // SAFETY: `libc::sockaddr_storage` is a plain C POD struct where all-zero is valid.
    let mut storage: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: `libc::sockaddr_in` is a plain C POD struct where all-zero is valid.
            let mut sin: libc::sockaddr_in = unsafe { core::mem::zeroed() };
            sin.sin_family = libc::sa_family_t::try_from(libc::AF_INET).unwrap_or(2);
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            // SAFETY: `sockaddr_storage` is guaranteed large enough and aligned for `sockaddr_in`.
            unsafe {
                core::ptr::write(
                    core::ptr::from_mut(&mut storage).cast::<libc::sockaddr_in>(),
                    sin,
                );
            }
            let len =
                libc::socklen_t::try_from(core::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16);
            (storage, libc::AF_INET, len)
        }
        SocketAddr::V6(v6) => {
            // SAFETY: `libc::sockaddr_in6` is a plain C POD struct where all-zero is valid.
            let mut sin6: libc::sockaddr_in6 = unsafe { core::mem::zeroed() };
            sin6.sin6_family = libc::sa_family_t::try_from(libc::AF_INET6).unwrap_or(10);
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_scope_id = v6.scope_id();
            // SAFETY: `sockaddr_storage` is guaranteed large enough and aligned for `sockaddr_in6`.
            unsafe {
                core::ptr::write(
                    core::ptr::from_mut(&mut storage).cast::<libc::sockaddr_in6>(),
                    sin6,
                );
            }
            let len =
                libc::socklen_t::try_from(core::mem::size_of::<libc::sockaddr_in6>()).unwrap_or(28);
            (storage, libc::AF_INET6, len)
        }
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn create_nonblocking_tcp_socket(domain: libc::c_int) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};

    #[cfg(target_os = "linux")]
    // SAFETY: Creating a standard TCP socket with `SOCK_NONBLOCK | SOCK_CLOEXEC`.
    let raw_fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };

    #[cfg(not(target_os = "linux"))]
    // SAFETY: Creating a standard TCP socket; `FD_CLOEXEC` and `O_NONBLOCK`
    // are set immediately below via portable POSIX `fcntl(2)`.
    let raw_fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };

    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd >= 0` is a freshly created, uniquely owned socket descriptor.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    #[cfg(not(target_os = "linux"))]
    {
        use std::os::fd::AsRawFd;

        let fd = owned_fd.as_raw_fd();
        // SAFETY: `fd` is owned by `owned_fd`; reading descriptor flags via POSIX `fcntl(2)`.
        let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if fd_flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is owned by `owned_fd`; setting `FD_CLOEXEC` via POSIX `fcntl(2)`.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is owned by `owned_fd`; reading status flags via POSIX `fcntl(2)`.
        let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if fl_flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is owned by `owned_fd`; setting `O_NONBLOCK` via POSIX `fcntl(2)`.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(owned_fd)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn poll_connect_completion(
    fd: std::os::fd::RawFd,
    deadline: Instant,
    shutdown: &AtomicBool,
    poll_slice: Duration,
) -> io::Result<()> {
    let max_i32 = u128::try_from(i32::MAX).unwrap_or(2_147_483_647);
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown"));
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tcp connect timeout",
            ));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tcp connect timeout",
            ));
        }
        let slice = remaining.min(poll_slice);
        let timeout_ms = libc::c_int::try_from(slice.as_millis().max(1).min(max_i32)).unwrap_or(50);

        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `pollfd` for the duration of `poll(2)`.
        let prc = unsafe { libc::poll(core::ptr::from_mut(&mut pfd), 1, timeout_ms) };
        if prc < 0 {
            let perr = io::Error::last_os_error();
            if perr.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(perr);
        }
        if prc == 0 {
            continue;
        }

        let mut so_err: libc::c_int = 0;
        let mut opt_len =
            libc::socklen_t::try_from(core::mem::size_of::<libc::c_int>()).unwrap_or(4);
        // SAFETY: `fd` is owned by the caller for the duration of this function and
        // `so_err` / `opt_len` are valid writable pointers.
        let grc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                core::ptr::from_mut(&mut so_err).cast::<libc::c_void>(),
                core::ptr::from_mut(&mut opt_len),
            )
        };
        if grc < 0 {
            return Err(io::Error::last_os_error());
        }
        if so_err != 0 {
            return Err(io::Error::from_raw_os_error(so_err));
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "tcp connect poll error",
            ));
        }
        return Ok(());
    }
}

/// Returns a non-blocking TCP stream connected to `addr` before `deadline` while checking `shutdown`
/// every `poll_slice` via single-socket non-blocking `connect(2)` + `poll(POLLOUT)`
/// across all Unix targets.
///
/// The raw file descriptor is wrapped in [`std::os::fd::OwnedFd`] immediately
/// after `socket(2)` so every error, timeout, or shutdown path closes the
/// socket without leaking descriptors.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn connect_tcp_cancellable(
    addr: SocketAddr,
    deadline: Instant,
    shutdown: &AtomicBool,
    poll_slice: Duration,
) -> io::Result<TcpStream> {
    use std::os::fd::AsRawFd;

    if shutdown.load(Ordering::Acquire) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown"));
    }

    let (storage, domain, addr_len) = encode_sockaddr(addr);
    let owned_fd = create_nonblocking_tcp_socket(domain)?;

    // SAFETY: `owned_fd` is a live socket and `storage` contains an initialized
    // `sockaddr_in` or `sockaddr_in6` of length `addr_len`.
    let rc = unsafe {
        libc::connect(
            owned_fd.as_raw_fd(),
            core::ptr::from_ref(&storage).cast::<libc::sockaddr>(),
            addr_len,
        )
    };

    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }
        poll_connect_completion(owned_fd.as_raw_fd(), deadline, shutdown, poll_slice)?;
    }

    Ok(TcpStream::from(owned_fd))
}

/// Non-blocking self-pipe for instant zero-latency wakeup of a `poll(2)` loop
/// (e.g. the multiplexed UDP upstream forwarder).
///
/// Both ends are wrapped in [`std::os::fd::OwnedFd`] with `O_NONBLOCK` and
/// `FD_CLOEXEC`, guaranteeing leak-free teardown on drop.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) struct WakePipe {
    read_fd: std::os::fd::OwnedFd,
    write_fd: std::os::fd::OwnedFd,
}

#[cfg(unix)]
#[allow(unsafe_code)]
impl WakePipe {
    /// Creates a non-blocking, close-on-exec Unix pipe pair.
    pub(crate) fn new() -> io::Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let mut fds: [libc::c_int; 2] = [-1, -1];
        #[cfg(target_os = "linux")]
        // SAFETY: `fds` is a valid writable 2-element `c_int` array for `pipe2(2)`.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };

        #[cfg(not(target_os = "linux"))]
        // SAFETY: `fds` is a valid writable 2-element `c_int` array for `pipe(2)`.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };

        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe`/`pipe2` succeeded and returned two freshly owned file descriptors.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: `pipe`/`pipe2` succeeded and returned two freshly owned file descriptors.
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        #[cfg(not(target_os = "linux"))]
        {
            for fd in [read_fd.as_raw_fd(), write_fd.as_raw_fd()] {
                // SAFETY: `fd` is owned by `read_fd`/`write_fd`; setting `FD_CLOEXEC` and `O_NONBLOCK`.
                let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                if fd_flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is owned by `read_fd`/`write_fd`.
                if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is owned by `read_fd`/`write_fd`.
                let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                if fl_flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is owned by `read_fd`/`write_fd`.
                if unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        let _ = read_fd.as_raw_fd();

        Ok(Self { read_fd, write_fd })
    }

    /// Returns the raw read descriptor for registration with [`PollSet`].
    #[inline]
    pub(crate) fn read_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.read_fd.as_raw_fd()
    }

    /// Signals the reader side without blocking (retrying `EINTR`, coalescing
    /// redundant wakes on `EAGAIN`/`EWOULDBLOCK`).
    pub(crate) fn wake(&self) {
        use std::os::fd::AsRawFd;
        let byte: [u8; 1] = [1];
        loop {
            // SAFETY: `write_fd` is owned by `self` and `byte` is a valid 1-byte readable buffer.
            let rc = unsafe {
                libc::write(
                    self.write_fd.as_raw_fd(),
                    byte.as_ptr().cast::<libc::c_void>(),
                    1,
                )
            };
            if rc >= 0 {
                return;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // `WouldBlock` means the pipe already holds unread wake bytes; any other
            // error (e.g. closed peer during teardown) cannot be retried meaningfully.
            return;
        }
    }

    /// Drains all pending wake bytes without blocking.
    pub(crate) fn drain(&self) {
        use std::os::fd::AsRawFd;
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: `read_fd` is owned by `self` and `buf` is a valid 64-byte writable buffer.
            let rc = unsafe {
                libc::read(
                    self.read_fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if rc <= 0 {
                break;
            }
        }
    }
}

/// Reusable `poll(2)` descriptor set for zero-allocation single-threaded
/// multiplexed UDP and TCP I/O while keeping `server.rs` `#![forbid(unsafe_code)]`.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) struct PollSet {
    fds: Vec<libc::pollfd>,
}

#[cfg(unix)]
#[allow(unsafe_code)]
impl PollSet {
    /// Pre-allocates descriptor storage for up to `cap` file descriptors.
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            fds: Vec::with_capacity(cap),
        }
    }

    /// Clears registered descriptors while preserving allocated capacity.
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.fds.clear();
    }

    /// Heap bytes currently retained by the descriptor buffer.
    #[inline]
    pub(crate) fn retained_bytes(&self) -> usize {
        self.fds
            .capacity()
            .saturating_mul(core::mem::size_of::<libc::pollfd>())
    }

    /// Shrinks the descriptor buffer back to its baseline idle capacity after a burst.
    #[inline]
    pub(crate) fn shrink_if_idle(&mut self) {
        if self.fds.capacity() > 33 {
            self.fds = Vec::with_capacity(17);
        }
    }

    /// Registers `fd` for `POLLIN` readiness notifications.
    #[inline]
    pub(crate) fn push_read(&mut self, fd: std::os::fd::RawFd) {
        self.fds.push(libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
    }

    /// Registers a partially written TCP frame for writable readiness.
    pub(crate) fn push_write(&mut self, fd: std::os::fd::RawFd) {
        self.fds.push(libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        });
    }

    pub(crate) fn is_writable(&self, idx: usize) -> bool {
        self.fds
            .get(idx)
            .is_some_and(|p| (p.revents & libc::POLLOUT) != 0)
    }

    /// Waits for readiness on registered descriptors for up to `timeout_ms`
    /// milliseconds (`-1` waits indefinitely until a descriptor becomes ready).
    ///
    /// Returns `Ok(0)` on timeout or `EINTR`.
    pub(crate) fn poll(&mut self, timeout_ms: i32) -> io::Result<usize> {
        let nfds = libc::nfds_t::try_from(self.fds.len()).unwrap_or(0);
        // SAFETY: `self.fds` owns `nfds` contiguous valid `libc::pollfd` structs
        // exclusively borrowed by `&mut self` for the duration of `poll(2)`.
        let rc = unsafe { libc::poll(self.fds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(usize::try_from(rc).unwrap_or(0))
    }

    /// Returns `true` if descriptor at `idx` reported `POLLIN`.
    #[inline]
    pub(crate) fn is_readable(&self, idx: usize) -> bool {
        self.fds
            .get(idx)
            .is_some_and(|p| (p.revents & libc::POLLIN) != 0)
    }

    /// Returns `true` if descriptor at `idx` reported `POLLERR`, `POLLHUP`, or `POLLNVAL`.
    #[inline]
    pub(crate) fn has_error(&self, idx: usize) -> bool {
        self.fds
            .get(idx)
            .is_some_and(|p| (p.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0)
    }
}

/// Sends a single UDP datagram with `MSG_DONTWAIT` so a single-threaded forwarder
/// never blocks on downstream socket send-buffer pressure without mutating the
/// shared socket's `O_NONBLOCK` flag.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn send_udp_nonblocking(sock: &UdpSocket, buf: &[u8], peer: SocketAddr) {
    use std::os::fd::AsRawFd;
    let (storage, _family, addr_len) = encode_sockaddr(peer);
    loop {
        // SAFETY: `sock` is a valid open UDP fd, `buf` is valid for `buf.len()`, and
        // `storage` was populated by `encode_sockaddr` with length `addr_len`.
        let rc = unsafe {
            libc::sendto(
                sock.as_raw_fd(),
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
                libc::MSG_DONTWAIT,
                (&raw const storage).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc >= 0 {
            return;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return;
        }
    }
}

/// Portable non-Unix fallback.
#[cfg(not(unix))]
pub(crate) fn send_udp_nonblocking(sock: &UdpSocket, buf: &[u8], peer: SocketAddr) {
    drop(sock.send_to(buf, peer));
}

/// Portable single-attempt TCP connect fallback on non-Unix targets.
///
/// Uses the full remaining deadline in a single `connect_timeout` call instead
/// of aborting and restarting new connections every poll slice.
#[cfg(not(unix))]
pub(crate) fn connect_tcp_cancellable(
    addr: SocketAddr,
    deadline: Instant,
    shutdown: &AtomicBool,
    _poll_slice: Duration,
) -> io::Result<TcpStream> {
    if shutdown.load(Ordering::Acquire) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown"));
    }
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "tcp connect timeout",
        ));
    };
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "tcp connect timeout",
        ));
    }
    let stream = TcpStream::connect_timeout(&addr, remaining)?;
    if shutdown.load(Ordering::Acquire) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown"));
    }
    Ok(stream)
}
