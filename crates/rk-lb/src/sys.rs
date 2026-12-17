//! The one audited syscall adapter of `rk-lb`: `AF_PACKET` raw sockets bound
//! to one interface (Linux only), plus `/proc` and `/sys` readers for the
//! interface's MAC address and the routing table.
//!
//! Socket creation, `recv`, `send`, timeouts and name lookups go through
//! `rustix`; only the three calls it does not wrap use `libc` under
//! `unsafe`, each with its own `SAFETY` note: `bind` with a `sockaddr_ll`,
//! `PACKET_ADD_MEMBERSHIP` / `PACKET_DROP_MEMBERSHIP` with a `packet_mreq`,
//! and `SO_ATTACH_FILTER` with a classic BPF program (the IPv6 socket would
//! otherwise copy every IPv6 frame of the interface to user space).
#![allow(unsafe_code)]

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use crate::wire::{ETHERTYPE_ARP, ETHERTYPE_IPV6, Mac};

/// A raw `AF_PACKET` socket bound to one interface and ethertype.
#[derive(Debug)]
pub struct PacketSocket {
    fd: OwnedFd,
    ifindex: i32,
    ifname: String,
}

/// Classic BPF accepting IPv6 ICMPv6 neighbour solicitations only:
/// `ldb [20]` (next header) `== 58`, `ldb [54]` (ICMPv6 type) `== 135`.
const NS_FILTER: [libc::sock_filter; 6] = [
    bpf(0x30, 0, 0, 20),     // ldb [20]
    bpf(0x15, 0, 3, 58),     // jeq #58, next, drop
    bpf(0x30, 0, 0, 54),     // ldb [54]
    bpf(0x15, 0, 1, 135),    // jeq #135, accept, drop
    bpf(0x06, 0, 0, 0xffff), // ret #65535
    bpf(0x06, 0, 0, 0),      // ret #0
];

const fn bpf(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

impl PacketSocket {
    #[cfg(test)]
    pub(crate) fn test_pair() -> io::Result<(Self, std::os::unix::net::UnixDatagram)> {
        let (socket, peer) = std::os::unix::net::UnixDatagram::pair()?;
        peer.set_nonblocking(true)?;
        Ok((
            Self {
                fd: socket.into(),
                ifindex: 0,
                ifname: "test".into(),
            },
            peer,
        ))
    }

    /// Opens a socket receiving `ethertype` frames on `ifname` only.
    ///
    /// # Errors
    /// Unknown interface, missing `CAP_NET_RAW`, or a failed syscall.
    pub fn open(ifname: &str, ethertype: u16) -> io::Result<Self> {
        use rustix::net::{AddressFamily, SocketFlags, SocketType};
        if !matches!(ethertype, ETHERTYPE_ARP | ETHERTYPE_IPV6) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported ethertype",
            ));
        }
        // Protocol 0: the socket receives nothing until `bind` below names
        // the ethertype AND the interface, so no frame from another
        // interface is ever queued on it (with the ethertype here it would
        // see every interface's frames between `socket` and `bind`).
        let fd = rustix::net::socket_with(
            AddressFamily::PACKET,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let ifindex = i32::try_from(rustix::net::netdevice::name_to_index(&fd, ifname)?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let sock = Self {
            fd,
            ifindex,
            ifname: ifname.to_owned(),
        };
        if ethertype == ETHERTYPE_IPV6 {
            sock.attach_filter(&NS_FILTER)?;
        }
        sock.bind(ethertype)?;
        Ok(sock)
    }

    /// The interface name.
    #[must_use]
    pub fn ifname(&self) -> &str {
        &self.ifname
    }

    fn bind(&self, ethertype: u16) -> io::Result<()> {
        let addr = libc::sockaddr_ll {
            sll_family: u16::try_from(libc::AF_PACKET).unwrap_or(17),
            sll_protocol: ethertype.to_be(),
            sll_ifindex: self.ifindex,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let len = u32::try_from(core::mem::size_of::<libc::sockaddr_ll>()).unwrap_or(20);
        // SAFETY: `addr` is a fully initialised `sockaddr_ll` that outlives the
        // call, `len` is its exact size, and `self.fd` is an open socket.
        let rc = unsafe {
            libc::bind(
                self.fd.as_raw_fd(),
                core::ptr::from_ref(&addr).cast::<libc::sockaddr>(),
                len,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn attach_filter(&self, prog: &[libc::sock_filter]) -> io::Result<()> {
        let fprog = libc::sock_fprog {
            len: u16::try_from(prog.len()).unwrap_or(0),
            filter: prog.as_ptr().cast_mut(),
        };
        let len = u32::try_from(core::mem::size_of::<libc::sock_fprog>()).unwrap_or(16);
        // SAFETY: `fprog` points at `prog`, which outlives the call; the kernel
        // copies the program and never writes through the pointer.
        let rc = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                core::ptr::from_ref(&fprog).cast::<libc::c_void>(),
                len,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Joins (`join`) or leaves the link-layer multicast group `mac` (an
    /// IPv6 solicited-node group) on the interface.
    ///
    /// # Errors
    /// A failed syscall.
    pub fn multicast(&self, mac: Mac, join: bool) -> io::Result<()> {
        let mut addr = [0u8; 8];
        if let Some(head) = addr.get_mut(..6) {
            head.copy_from_slice(&mac);
        }
        let mreq = libc::packet_mreq {
            mr_ifindex: self.ifindex,
            mr_type: u16::try_from(libc::PACKET_MR_MULTICAST).unwrap_or(0),
            mr_alen: 6,
            mr_address: addr,
        };
        let opt = if join {
            libc::PACKET_ADD_MEMBERSHIP
        } else {
            libc::PACKET_DROP_MEMBERSHIP
        };
        let len = u32::try_from(core::mem::size_of::<libc::packet_mreq>()).unwrap_or(16);
        // SAFETY: `mreq` is fully initialised and outlives the call; the kernel
        // only reads it.
        let rc = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                opt,
                core::ptr::from_ref(&mreq).cast::<libc::c_void>(),
                len,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Bounds every [`Self::recv`].
    ///
    /// # Errors
    /// A failed syscall.
    pub fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        rustix::net::sockopt::set_socket_timeout(
            &self.fd,
            rustix::net::sockopt::Timeout::Recv,
            Some(timeout),
        )?;
        Ok(())
    }

    /// Receives one frame (`Ok(None)` on timeout).
    ///
    /// # Errors
    /// A failed syscall.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match rustix::net::recv(&self.fd, buf, rustix::net::RecvFlags::empty()) {
            Ok((n, _)) => Ok(Some(n)),
            Err(e) if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::INTR => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Sends one complete Ethernet frame out of the interface.
    ///
    /// # Errors
    /// A failed syscall.
    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        rustix::net::send(&self.fd, frame, rustix::net::SendFlags::empty())?;
        Ok(())
    }

    /// Nonblocking for this send only, leaving the worker's blocking recv intact.
    pub(crate) fn try_send(&self, frame: &[u8]) -> io::Result<()> {
        rustix::net::send(&self.fd, frame, rustix::net::SendFlags::DONTWAIT)?;
        Ok(())
    }
}

/// Parses a MAC address written `aa:bb:cc:dd:ee:ff`.
#[must_use]
pub fn parse_mac(s: &str) -> Option<Mac> {
    let mut out = [0u8; 6];
    let mut parts = s.trim().split(':');
    for b in &mut out {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// The MAC address of `ifname` (`/sys/class/net/<ifname>/address`).
///
/// # Errors
/// Missing interface or an unparsable address.
pub fn interface_mac(ifname: &str) -> io::Result<Mac> {
    if ifname.contains('/') || ifname.starts_with('.') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad interface name",
        ));
    }
    let s = std::fs::read_to_string(format!("/sys/class/net/{ifname}/address"))?;
    parse_mac(&s).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{ifname}: no Ethernet address"),
        )
    })
}

/// The interface the kernel routes `ip` through: the most specific matching
/// route of `/proc/net/route` (IPv4) or `/proc/net/ipv6_route` (IPv6). The
/// load-balancer address must live on that interface's layer-2 segment.
#[must_use]
pub fn route_interface(ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(_) => std::fs::read_to_string("/proc/net/route")
            .ok()
            .and_then(|t| crate::route::lookup_v4(&t, ip)),
        IpAddr::V6(_) => std::fs::read_to_string("/proc/net/ipv6_route")
            .ok()
            .and_then(|t| crate::route::lookup_v6(&t, ip)),
    }
}
