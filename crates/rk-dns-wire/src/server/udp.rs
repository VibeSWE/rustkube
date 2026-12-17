//! Bounded upstream UDP flights, ordered failover and per-client delivery.
use super::*;

const MAX_CLIENTS_PER_FLIGHT: usize = 64;
const COOLDOWN: Duration = Duration::from_secs(5);

/// Rebuild the preferred order only on health transitions. Each flight holds
/// a stable snapshot so retries cannot skip or repeat a server after a change.
#[derive(Default)]
struct Health {
    until: Vec<Option<Instant>>,
    order: Arc<[usize]>,
    dirty: bool,
}

const _: () = assert!(core::mem::size_of::<Health>() <= 64);

impl Health {
    fn route(&mut self, count: usize, now: Instant) -> Route {
        if self.until.len() != count {
            self.until.resize(count, None);
            self.dirty = true;
        }
        for expiry in &mut self.until {
            if expiry.is_some_and(|t| now >= t) {
                *expiry = None;
                self.dirty = true;
            }
        }
        if self.dirty {
            let mut order = Vec::with_capacity(count);
            for cooling in [false, true] {
                for (idx, expiry) in self.until.iter().enumerate() {
                    if expiry.is_some() == cooling {
                        order.push(idx);
                    }
                }
            }
            self.order = order.into();
            self.dirty = false;
        }
        Route {
            order: Arc::clone(&self.order),
            next: 0,
        }
    }

    fn report(&mut self, idx: usize, failed: bool) {
        if let Some(expiry) = self.until.get_mut(idx) {
            self.dirty |= expiry.is_some() != failed;
            *expiry = failed.then(|| Instant::now() + COOLDOWN);
        }
    }
}

struct Route {
    order: Arc<[usize]>,
    next: usize,
}

const _: () = assert!(core::mem::size_of::<Route>() <= 24);

struct Client {
    peer: SocketAddr,
    query: ParsedQuery,
    chase: Option<Box<CnameChaseCtx>>,
}

const _: () = assert!(core::mem::size_of::<Client>() <= 512);

impl Client {
    fn fail(&self, socket: &UdpSocket, ctx: &WorkerCtx, out: &mut [u8]) {
        ctx.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        if let Some(chase) = &self.chase {
            crate::mmsg::send_udp_nonblocking(socket, &chase.cname_resp, self.peer);
        } else if let Some(packet) =
            udp_error(&self.query, Rcode::SERVFAIL, out, ctx).and_then(|len| out.get(..len))
        {
            crate::mmsg::send_udp_nonblocking(socket, packet, self.peer);
        }
    }

    fn respond(
        &self,
        socket: &UdpSocket,
        ctx: &WorkerCtx,
        reply: &[u8],
        hdr: DnsHeader,
        out: &mut [u8],
    ) {
        let (len, truncated) = if let Some(chase) = &self.chase {
            let Some((n, code, tc)) = stitch_cname_and_upstream(
                &chase.orig_parsed,
                &chase.cname_resp,
                reply,
                Transport::Udp,
                ctx.edns_cap,
                out,
            ) else {
                crate::mmsg::send_udp_nonblocking(socket, &chase.cname_resp, self.peer);
                return;
            };
            ctx.stats.record_outcome(code, 0);
            (n, tc)
        } else if reply.len() > udp_budget(&self.query, ctx.edns_cap) {
            let Some(mut rb) =
                ResponseBuilder::new(out, &self.query, Transport::Udp, ctx.edns_cap, false, true)
            else {
                return;
            };
            rb.set_rcode(hdr.rcode_low4());
            rb.set_truncated();
            (rb.finish(), true)
        } else {
            let Some(dst) = out.get_mut(..reply.len()) else {
                return;
            };
            dst.copy_from_slice(reply);
            echo_question(dst, &self.query);
            (dst.len(), hdr.tc())
        };
        if truncated {
            ctx.stats.truncated.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(packet) = out.get(..len) {
            crate::mmsg::send_udp_nonblocking(socket, packet, self.peer);
        }
    }
}

struct Attempt {
    sock: UdpSocket,
    upstream: SocketAddr,
    idx: usize,
    id: u16,
    deadline: Instant,
}

const _: () = assert!(core::mem::size_of::<Attempt>() <= 80);

struct Flight {
    attempt: Attempt,
    route: Route,
    raw: Box<[u8]>,
    leader: Client,
    waiters: Vec<Client>,
    shareable: bool,
}

const _: () = assert!(core::mem::size_of::<Flight>() <= 704);

impl Flight {
    fn matches(&self, q: &ParsedQuery) -> bool {
        let other = &self.leader.query;
        self.shareable
            && q.qtype == other.qtype
            && q.qclass == other.qclass
            && q.header.flags == other.header.flags
            && q.edns_present == other.edns_present
            && q.edns.flags == other.edns.flags
            && q.edns.ext_rcode == other.edns.ext_rcode
            && q.qname.eq_wire_ignore_ascii_case(other.qname.wire_bytes())
    }

    fn clients(&self) -> impl Iterator<Item = &Client> {
        core::iter::once(&self.leader).chain(&self.waiters)
    }
}

pub(super) struct UdpMuxForwarder {
    inflight: Vec<Flight>,
    poll_set: PollSet,
    tx_scratch: ScratchBuf,
    rx_scratch: ScratchBuf,
    reply_buf: Box<[u8]>,
    rng: TxidRng,
    health: Health,
}

const _: () = assert!(core::mem::size_of::<UdpMuxForwarder>() <= 320);

impl UdpMuxForwarder {
    pub(super) fn with_rng(rng: TxidRng) -> Self {
        Self {
            inflight: Vec::with_capacity(16),
            poll_set: PollSet::with_capacity(17),
            tx_scratch: ScratchBuf::with_capacity(1280),
            rx_scratch: ScratchBuf::with_capacity(UPSTREAM_UDP_RX_BUF_LEN),
            reply_buf: vec![0u8; MAX_EDNS_UDP_PAYLOAD].into_boxed_slice(),
            rng,
            health: Health::default(),
        }
    }

    fn retained_bytes(&self) -> usize {
        let queries: usize = self
            .inflight
            .iter()
            .map(|q| q.raw.len() + q.waiters.capacity() * core::mem::size_of::<Client>())
            .sum();
        self.reply_buf.len()
            + self.tx_scratch.capacity()
            + self.rx_scratch.capacity()
            + self.poll_set.retained_bytes()
            + self.inflight.capacity() * core::mem::size_of::<Flight>()
            + queries
    }

    fn shrink_if_idle(&mut self) {
        if self.inflight.is_empty() {
            if self.inflight.capacity() > 16 {
                self.inflight.shrink_to(16);
            }
            self.poll_set.shrink_if_idle();
        }
    }

    fn dispatch(
        &mut self,
        raw: &[u8],
        q: &ParsedQuery,
        route: &mut Route,
        shareable: bool,
        ctx: &WorkerCtx,
    ) -> Option<Attempt> {
        self.tx_scratch.resize_zeroed(raw.len());
        let packet = self.tx_scratch.as_mut_slice();
        packet.copy_from_slice(raw);
        if q.has_edns() {
            if shareable {
                // One empty OPT and no other RRs. Advertise our receive cap
                // even if the first waiter requested only 512 bytes.
                write_u16_be(
                    packet,
                    DNS_HEADER_LEN + q.qname.wire_bytes().len() + 4 + 3,
                    ctx.edns_cap,
                );
            } else if q.edns.udp_payload_size > ctx.edns_cap {
                clamp_query_edns_udp_size(packet, ctx.edns_cap);
            }
        }
        while let Some(&idx) = route.order.get(route.next) {
            route.next += 1;
            if ctx.shutdown.load(Ordering::Acquire) {
                return None;
            }
            let upstream = *ctx.upstreams.get(idx)?;
            let id = self.rng.next_txid(q.header.id).ok()?;
            write_u16_be(packet, 0, id);
            // RFC 5452: a new ephemeral port and random TXID for every attempt.
            let bind = match upstream.ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind, 0)) else {
                continue;
            };
            if sock.set_nonblocking(true).is_err() {
                continue;
            }
            if sock.send_to(packet, upstream).is_err() {
                self.health.report(idx, true);
                continue;
            }
            return Some(Attempt {
                sock,
                upstream,
                idx,
                id,
                deadline: Instant::now() + ctx.upstream_timeout,
            });
        }
        None
    }

    pub(super) fn admit_query(
        &mut self,
        socket: &UdpSocket,
        peer: SocketAddr,
        packet: &[u8],
        orig: &ParsedQuery,
        chase: bool,
        ctx: &WorkerCtx,
    ) -> bool {
        let mut target = [0; MAX_EDNS_UDP_PAYLOAD];
        let mut client = Client {
            peer,
            query: *orig,
            chase: None,
        };
        let raw = if chase {
            let mut buf = [0; MAX_EDNS_UDP_PAYLOAD];
            let outcome = ctx.catalog.load().resolve_query(
                orig,
                Transport::Udp,
                ctx.edns_cap,
                true,
                &mut buf,
            );
            let ResolveOutcome::Responded { len, .. } = outcome else {
                client.fail(socket, ctx, &mut self.reply_buf);
                return false;
            };
            let Some(chain) = buf.get(..len) else {
                return false;
            };
            let Some((query, parsed)) = chase_query(orig, chain, ctx.edns_cap, &mut target) else {
                crate::mmsg::send_udp_nonblocking(socket, chain, peer);
                return false;
            };
            client.chase = Some(Box::new(CnameChaseCtx {
                orig_parsed: *orig,
                cname_resp: Box::from(chain),
            }));
            client.query = parsed;
            query
        } else {
            packet
        };
        let q = &client.query;
        // A synthetic target must also respect the original query's
        // eligibility (e.g. an ECS option or TSIG on the alias).
        let shareable = crate::cache::query_is_shareable(packet, orig);
        if shareable {
            if let Some(flight) = self.inflight.iter_mut().find(|f| f.matches(q)) {
                if flight.waiters.len() >= MAX_CLIENTS_PER_FLIGHT - 1 {
                    client.fail(socket, ctx, &mut self.reply_buf);
                    return false;
                }
                flight.waiters.push(client);
                return true;
            }
            // The previous flight may have completed during queue transit.
            let mut cached = [0; MAX_EDNS_UDP_PAYLOAD];
            if let Some(hit) = ctx.upstream_cache.lookup(
                raw,
                q,
                udp_budget(q, ctx.edns_cap),
                &mut cached,
                Instant::now(),
            ) {
                ctx.stats
                    .upstream_cache_hits
                    .fetch_add(1, Ordering::Relaxed);
                if client.chase.is_none() {
                    ctx.stats.record_outcome(hit.rcode, hit.outcome_flags);
                }
                if let Some(reply) = cached.get(..hit.len) {
                    if let Some(hdr) = DnsHeader::parse(reply) {
                        client.respond(socket, ctx, reply, hdr, &mut self.reply_buf);
                        return true;
                    }
                }
            }
        }
        if self.inflight.len() >= UDP_FORWARD_MAX_INFLIGHT {
            client.fail(socket, ctx, &mut self.reply_buf);
            return false;
        }
        let mut route = self.health.route(ctx.upstreams.len(), Instant::now());
        let Some(attempt) = self.dispatch(raw, q, &mut route, shareable, ctx) else {
            if !ctx.shutdown.load(Ordering::Acquire) {
                client.fail(socket, ctx, &mut self.reply_buf);
            }
            return false;
        };
        ctx.stats.upstream_forwarded.fetch_add(1, Ordering::Relaxed);
        self.inflight.push(Flight {
            attempt,
            route,
            raw: Box::from(raw),
            leader: client,
            waiters: Vec::new(),
            shareable,
        });
        true
    }

    fn fail_or_advance_slot(&mut self, idx: usize, socket: &UdpSocket, ctx: &WorkerCtx) {
        let mut flight = self.inflight.swap_remove(idx);
        self.health.report(flight.attempt.idx, true);
        if let Some(next) = self.dispatch(
            &flight.raw,
            &flight.leader.query,
            &mut flight.route,
            flight.shareable,
            ctx,
        ) {
            flight.attempt = next;
            self.inflight.push(flight);
        } else if !ctx.shutdown.load(Ordering::Acquire) {
            for client in flight.clients() {
                client.fail(socket, ctx, &mut self.reply_buf);
            }
        }
    }

    fn expire_deadlines(&mut self, now: Instant, socket: &UdpSocket, ctx: &WorkerCtx) {
        for idx in (0..self.inflight.len()).rev() {
            if self
                .inflight
                .get(idx)
                .is_some_and(|f| now >= f.attempt.deadline)
            {
                self.fail_or_advance_slot(idx, socket, ctx);
            }
        }
    }

    fn handle_ready_slot(&mut self, idx: usize, socket: &UdpSocket, ctx: &WorkerCtx) -> bool {
        self.rx_scratch.resize_zeroed(UPSTREAM_UDP_RX_BUF_LEN);
        let Some(flight) = self.inflight.get(idx) else {
            return false;
        };
        let attempt = &flight.attempt;
        for _ in 0..UDP_MUX_MAX_RECV_PER_SLOT {
            if ctx.shutdown.load(Ordering::Acquire) {
                return false;
            }
            if Instant::now() >= attempt.deadline {
                self.fail_or_advance_slot(idx, socket, ctx);
                return false;
            }
            let (n, peer) = match attempt.sock.recv_from(self.rx_scratch.as_mut_slice()) {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
                Err(_) => {
                    self.fail_or_advance_slot(idx, socket, ctx);
                    return false;
                }
            };
            if peer != attempt.upstream {
                continue;
            }
            let Some(reply) = self.rx_scratch.as_slice().get(..n) else {
                continue;
            };
            let Some(hdr) = validate_upstream_reply(reply, attempt.id, &flight.leader.query) else {
                continue;
            };
            self.health
                .report(attempt.idx, hdr.rcode_low4() == Rcode::SERVFAIL);
            let flight = self.inflight.swap_remove(idx);
            for client in flight.clients() {
                client.respond(socket, ctx, reply, hdr, &mut self.reply_buf);
            }
            if flight.shareable && !hdr.tc() && n <= usize::from(ctx.edns_cap) {
                ctx.upstream_cache
                    .insert(&flight.raw, &flight.leader.query, reply, Instant::now());
            }
            return false;
        }
        true
    }
}

pub(super) fn run_udp_forward_mux(
    reply_socket: &UdpSocket,
    pool: &UdpForwardPool,
    wake_pipe: &WakePipe,
    ctx: &WorkerCtx,
) {
    let mut mux = UdpMuxForwarder::with_rng(TxidRng::new());
    let mut mem_guard = PoolBytesGuard::new(&ctx.retained_pool_bytes, mux.retained_bytes());

    let mut deferred_work = false;
    while !ctx.shutdown.load(Ordering::Acquire) {
        // 1. Admit a bounded batch of newly queued queries so sustained traffic
        //    cannot starve ready upstream responses or deadline expiration.
        let mut admitted = 0usize;
        let mut admit_budget_hit = false;
        while let Some(lease) = pool.try_pop() {
            if ctx.shutdown.load(Ordering::Acquire) {
                return;
            }
            let Some(q) = lease.slot.as_ref().and_then(|s| s.packet.parsed.as_ref()) else {
                continue;
            };
            mux.admit_query(
                reply_socket,
                lease.peer(),
                lease.query(),
                q,
                lease.is_cname_chase(),
                ctx,
            );
            admitted += 1;
            if admitted >= UDP_MUX_MAX_ADMIT_PER_TICK {
                admit_budget_hit = true;
                break;
            }
        }

        // 2. Expire any in-flight queries that have hit their per-upstream timeout.
        let now = Instant::now();
        mux.expire_deadlines(now, reply_socket, ctx);
        mux.shrink_if_idle();
        mem_guard.update(mux.retained_bytes());

        if ctx.shutdown.load(Ordering::Acquire) {
            break;
        }

        // 3. Register wake pipe + all active in-flight UDP sockets in `poll(2)`.
        mux.poll_set.clear();
        mux.poll_set.push_read(wake_pipe.read_raw_fd());
        for entry in &mux.inflight {
            mux.poll_set.push_read(entry.attempt.sock.as_raw_fd());
        }
        let timeout_ms = if admit_budget_hit || deferred_work {
            0
        } else {
            poll_timeout(
                mux.inflight.iter().map(|f| f.attempt.deadline).min(),
                Instant::now(),
            )
        };
        deferred_work = false;
        if mux.poll_set.poll(timeout_ms).is_err() {
            if ctx.shutdown.load(Ordering::Acquire) {
                break;
            }
            continue;
        }

        if ctx.shutdown.load(Ordering::Acquire) {
            break;
        }

        if mux.poll_set.is_readable(0) {
            wake_pipe.drain();
        }

        // 4. Process ready in-flight sockets in reverse order so `swap_remove(idx)`
        //    never invalidates indices `< idx` still pending inspection in `poll_set`.
        let mut idx = mux.inflight.len();
        while idx > 0 {
            idx -= 1;
            let poll_idx = idx + 1;
            if (mux.poll_set.is_readable(poll_idx) || mux.poll_set.has_error(poll_idx))
                && mux.handle_ready_slot(idx, reply_socket, ctx)
            {
                deferred_work = true;
            }
        }
        mux.shrink_if_idle();
        mem_guard.update(mux.retained_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_reorders_only_new_flights_and_restores_primary_after_expiry() {
        let mut health = Health::default();
        let first = health.route(3, Instant::now());
        health.report(0, true);
        let next = health.route(3, Instant::now());
        assert_eq!(&*first.order, &[0, 1, 2]);
        assert_eq!(&*next.order, &[1, 2, 0]);
        let recovered = health.route(3, Instant::now() + COOLDOWN);
        assert_eq!(&*recovered.order, &[0, 1, 2]);
    }
}
