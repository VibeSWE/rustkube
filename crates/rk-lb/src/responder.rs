//! The speaker's packet loop on one interface (Linux): two OS threads, one
//! per family, answer ARP requests and neighbour solicitations for the
//! announced addresses ([`crate::wire::respond`]). [`Responder::set`] sends
//! the first announcement immediately and the workers repeat it twice, one second apart
//! (MetalLB sends gratuitous ARP on takeover the same way), so clients and
//! switches learn the new location at once instead of after their caches
//! expire.
//!
//! [`Responder::set`] replaces the announced set atomically; readers take a
//! cheap `Arc` snapshot per frame. Stopping a responder (or dropping it)
//! stops answering immediately; nothing is "withdrawn" on the wire, the next
//! announcer's announcement moves the clients.
//!
//! No async runtime: blocking `recv` with a 200 ms timeout so a stop request
//! is seen promptly.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::sys::{PacketSocket, interface_mac};
use crate::wire::{self, ETHERTYPE_ARP, ETHERTYPE_IPV6, Mac};

/// Announcements sent per newly announced address.
pub const ANNOUNCE_REPEATS: u8 = 3;
/// Gap between repeated announcements.
pub const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(200);

/// Counters of one responder.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Stats {
    /// Replies sent (ARP replies and neighbour advertisements).
    pub replies: u64,
    /// Announcements sent.
    pub announcements: u64,
    /// Failed sends or receives.
    pub errors: u64,
    /// The last error, if any.
    pub last_error: Option<String>,
}

struct Inner {
    ifname: String,
    mac: Mac,
    announced: RwLock<Arc<BTreeSet<IpAddr>>>,
    pending: Mutex<Vec<(IpAddr, Instant, u8)>>,
    stop: AtomicBool,
    replies: AtomicU64,
    announcements: AtomicU64,
    errors: AtomicU64,
    last_error: Mutex<Option<String>>,
    arp: PacketSocket,
    ndp: PacketSocket,
}

impl Inner {
    fn snapshot(&self) -> Arc<BTreeSet<IpAddr>> {
        Arc::clone(
            &self
                .announced
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    fn fail(&self, what: &str, e: &io::Error) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            Some(format!("{}: {what}: {e}", self.ifname));
    }

    /// Sends the due announcements of `v4` / IPv6 addresses.
    fn flush_due(&self, sock: &PacketSocket, v4: bool) {
        let now = Instant::now();
        let mut errs = Vec::new();
        {
            // Keep nonblocking sends serialized with `Responder::set` so a
            // withdrawn/re-added address cannot have an older repeat overtake
            // its fresh immediate announcement.
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let announced = self.snapshot();
            pending.retain_mut(|(ip, at, left)| {
                if !announced.contains(ip) {
                    return false;
                }
                if ip.is_ipv4() != v4 || *at > now {
                    return true;
                }
                match sock.try_send(&wire::announcement(self.mac, *ip)) {
                    Ok(()) => {
                        self.announcements.fetch_add(1, Ordering::Relaxed);
                        *left = left.saturating_sub(1);
                        *at = now + ANNOUNCE_INTERVAL;
                        *left > 0
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        true
                    }
                    Err(e) => {
                        errs.push(e);
                        *left = left.saturating_sub(1);
                        *at = now + ANNOUNCE_INTERVAL;
                        *left > 0
                    }
                }
            });
        }
        for e in errs {
            self.fail("announce", &e);
        }
    }
}

/// A running responder.
pub struct Responder {
    inner: Arc<Inner>,
    threads: Vec<JoinHandle<()>>,
}

impl core::fmt::Debug for Responder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Responder")
            .field("ifname", &self.inner.ifname)
            .finish_non_exhaustive()
    }
}

impl Responder {
    /// Opens `ifname`'s ARP and IPv6 sockets and starts answering (for no
    /// address yet).
    ///
    /// # Errors
    /// Unknown interface, no Ethernet address, or missing `CAP_NET_RAW`.
    pub fn start(ifname: &str) -> io::Result<Self> {
        let mac = interface_mac(ifname)?;
        let arp = PacketSocket::open(ifname, ETHERTYPE_ARP)?;
        let ndp = PacketSocket::open(ifname, ETHERTYPE_IPV6)?;
        arp.set_read_timeout(POLL)?;
        ndp.set_read_timeout(POLL)?;
        let mut responder = Self::from_sockets(ifname, mac, arp, ndp);
        let i4 = Arc::clone(&responder.inner);
        responder.threads.push(
            std::thread::Builder::new()
                .name(format!("rk-lb-arp-{ifname}"))
                .spawn(move || run(&i4, &i4.arp, true))?,
        );
        let i6 = Arc::clone(&responder.inner);
        responder.threads.push(
            std::thread::Builder::new()
                .name(format!("rk-lb-ndp-{ifname}"))
                .spawn(move || run(&i6, &i6.ndp, false))?,
        );
        Ok(responder)
    }

    fn from_sockets(ifname: &str, mac: Mac, arp: PacketSocket, ndp: PacketSocket) -> Self {
        let inner = Arc::new(Inner {
            ifname: ifname.to_owned(),
            mac,
            announced: RwLock::new(Arc::new(BTreeSet::new())),
            pending: Mutex::new(Vec::new()),
            stop: AtomicBool::new(false),
            replies: AtomicU64::new(0),
            announcements: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            last_error: Mutex::new(None),
            arp,
            ndp,
        });
        Self {
            inner,
            threads: Vec::new(),
        }
    }

    /// The interface.
    #[must_use]
    pub fn ifname(&self) -> &str {
        &self.inner.ifname
    }

    /// The interface's MAC address.
    #[must_use]
    pub fn mac(&self) -> Mac {
        self.inner.mac
    }

    /// The announced addresses.
    #[must_use]
    pub fn announced(&self) -> BTreeSet<IpAddr> {
        self.inner.snapshot().as_ref().clone()
    }

    /// Announces exactly `ips` from now on and returns the addresses that
    /// were not announced before (each gets [`ANNOUNCE_REPEATS`]
    /// announcements). IPv6 solicited-node groups are joined and left to
    /// match.
    pub fn set(&self, ips: BTreeSet<IpAddr>) -> Vec<IpAddr> {
        // Serialize updates with each other and with scheduling the next repeat.
        let mut pending = self
            .inner
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let old = self.inner.snapshot();
        let added: Vec<IpAddr> = ips.difference(&old).copied().collect();
        let groups = |set: &BTreeSet<IpAddr>| -> BTreeSet<Mac> {
            set.iter()
                .filter_map(|ip| match ip {
                    IpAddr::V6(v6) => Some(wire::ipv6_multicast_mac(wire::solicited_node(*v6))),
                    IpAddr::V4(_) => None,
                })
                .collect()
        };
        let (before, after) = (groups(&old), groups(&ips));
        pending.retain(|(ip, _, _)| ips.contains(ip));
        for mac in after.difference(&before) {
            if let Err(e) = self.inner.ndp.multicast(*mac, true) {
                self.inner.fail("join solicited-node group", &e);
            }
        }
        *self
            .inner
            .announced
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(ips);
        for mac in before.difference(&after) {
            if let Err(e) = self.inner.ndp.multicast(*mac, false) {
                self.inner.fail("leave solicited-node group", &e);
            }
        }
        let mut errs = Vec::new();
        for &ip in &added {
            let sock = if ip.is_ipv4() {
                &self.inner.arp
            } else {
                &self.inner.ndp
            };
            match sock.try_send(&wire::announcement(self.inner.mac, ip)) {
                Ok(()) => {
                    self.inner.announcements.fetch_add(1, Ordering::Relaxed);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    // Let the worker send all three if the caller would have to wait.
                    pending.push((ip, Instant::now(), ANNOUNCE_REPEATS));
                    continue;
                }
                Err(e) => errs.push(e),
            }
            pending.push((ip, Instant::now() + ANNOUNCE_INTERVAL, ANNOUNCE_REPEATS - 1));
        }
        drop(pending);
        for e in errs {
            self.inner.fail("announce", &e);
        }
        added
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        Stats {
            replies: self.inner.replies.load(Ordering::Relaxed),
            announcements: self.inner.announcements.load(Ordering::Relaxed),
            errors: self.inner.errors.load(Ordering::Relaxed),
            last_error: self
                .inner
                .last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }

    /// Stops answering and joins the threads.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            // A panicked responder thread has nothing left to clean up.
            drop(t.join());
        }
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run(inner: &Inner, sock: &PacketSocket, v4: bool) {
    let mut buf = vec![0u8; 2048];
    while !inner.stop.load(Ordering::SeqCst) {
        inner.flush_due(sock, v4);
        let n = match sock.recv(&mut buf) {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(e) => {
                inner.fail("receive", &e);
                std::thread::sleep(POLL);
                continue;
            }
        };
        let Some(frame) = buf.get(..n) else { continue };
        let announced = inner.snapshot();
        if announced.is_empty() {
            continue;
        }
        if let Some(reply) = wire::respond(frame, inner.mac, &announced) {
            match sock.send(&reply) {
                Ok(()) => {
                    inner.replies.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => inner.fail("reply", &e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_sends_first_arp_and_na_before_workers_poll() {
        let (arp, arp_peer) = PacketSocket::test_pair().unwrap();
        let (ndp, ndp_peer) = PacketSocket::test_pair().unwrap();
        let mac = [2, 0, 0, 0, 0, 1];
        // No worker threads or timers. Use an existing solicited-node group so
        // the test datagram socket needs no packet multicast membership.
        let responder = Responder::from_sockets("test", mac, arp, ndp);
        let existing: IpAddr = "fd00::1".parse().unwrap();
        *responder.inner.announced.write().unwrap() = Arc::new(BTreeSet::from([existing]));
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "fd01::1".parse().unwrap();
        let ips = BTreeSet::from([existing, v4, v6]);
        let before = Instant::now();
        assert_eq!(responder.set(ips.clone()), [v4, v6]);
        assert!(responder.set(ips).is_empty());
        for (ip, peer) in [(v4, arp_peer), (v6, ndp_peer)] {
            let mut buf = [0; 128];
            let n = peer.recv(&mut buf).unwrap();
            assert_eq!(buf.get(..n).unwrap(), wire::announcement(mac, ip));
            assert_eq!(
                peer.recv(&mut buf).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(responder.stats().announcements, 2);
        assert_eq!(responder.stats().errors, 0);
        let pending = responder.inner.pending.lock().unwrap();
        assert_eq!(pending.len(), 2);
        assert!(
            pending
                .iter()
                .all(|(_, at, left)| *at >= before + ANNOUNCE_INTERVAL && *left == 2)
        );
    }
}
