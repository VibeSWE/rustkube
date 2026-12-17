//! Non-blocking downstream DNS framing and bounded upstream TCP forwarding.

use super::*;

/// Shared downstream/upstream vectored write. The prefix can itself be
/// partially written, so offsets always count bytes from the frame start.
fn write_at(
    stream: &mut TcpStream,
    prefix: [u8; 2],
    payload: &[u8],
    offset: usize,
) -> io::Result<usize> {
    if offset < 2 {
        let head = prefix.get(offset..).unwrap_or_default();
        stream.write_vectored(&[IoSlice::new(head), IoSlice::new(payload)])
    } else {
        stream.write(payload.get(offset - 2..).unwrap_or_default())
    }
}

/// Only an upstream worker may wait for readiness. Reuse one descriptor
/// buffer per worker and leave socket options unchanged across frames.
fn transfer(
    poll: &mut PollSet,
    stream: &mut TcpStream,
    deadline: Instant,
    shutdown: &AtomicBool,
    len: usize,
    writing: bool,
    mut op: impl FnMut(&mut TcpStream, usize) -> io::Result<usize>,
) -> bool {
    let mut offset = 0;
    while offset < len {
        let now = Instant::now();
        if now >= deadline || shutdown.load(Ordering::Acquire) {
            return false;
        }
        match op(stream, offset) {
            Ok(0) => return false,
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll.clear();
                if writing {
                    poll.push_write(stream.as_raw_fd());
                } else {
                    poll.push_read(stream.as_raw_fd());
                }
                let wake = deadline.min(now + SHUTDOWN_POLL_SLICE);
                if poll.poll(poll_timeout(Some(wake), now)).is_err() {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

const CLIENT_LIMIT: usize = 64;
const FORWARD_WORKERS: usize = 4;
const JOB_LIMIT: usize = 32;
const IDLE_LIMIT: usize = 32;
const IDLE_PER_UPSTREAM: usize = 4;
const IDLE_TTL: Duration = Duration::from_secs(20);

struct Idle {
    addr: SocketAddr,
    stream: TcpStream,
    expires: Instant,
}

const _: () = assert!(core::mem::size_of::<Idle>() <= 64);

struct TcpPool(Mutex<Vec<Idle>>);

const _: () = assert!(core::mem::size_of::<TcpPool>() <= 64);

impl TcpPool {
    fn new() -> Self {
        Self(Mutex::new(Vec::with_capacity(IDLE_LIMIT)))
    }

    fn take(&self, addr: SocketAddr) -> Option<TcpStream> {
        let now = Instant::now();
        let mut pool = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = pool
            .iter()
            .rposition(|s| s.addr == addr && s.expires > now)?;
        Some(pool.swap_remove(idx).stream)
    }

    fn put(&self, addr: SocketAddr, stream: TcpStream) {
        let expires = Instant::now() + IDLE_TTL;
        let mut pool = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pool.len() < IDLE_LIMIT
            && pool.iter().filter(|s| s.addr == addr).count() < IDLE_PER_UPSTREAM
        {
            pool.push(Idle {
                addr,
                stream,
                expires,
            });
        }
    }

    fn expire(&self, now: Instant) -> Option<Instant> {
        let mut pool = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pool.retain(|s| s.expires > now);
        pool.iter().map(|s| s.expires).min()
    }
}

/// One outstanding transaction per stream. An I/O failure on an idle
/// connection permits one fresh dial within the same absolute deadline.
fn exchange(
    stream: &mut TcpStream,
    query: &[u8],
    reply: &mut ScratchBuf,
    deadline: Instant,
    shutdown: &AtomicBool,
    poll: &mut PollSet,
) -> bool {
    let Ok(len) = u16::try_from(query.len()) else {
        return false;
    };
    let prefix = len.to_be_bytes();
    if !transfer(
        poll,
        stream,
        deadline,
        shutdown,
        query.len() + 2,
        true,
        |s, offset| write_at(s, prefix, query, offset),
    ) {
        return false;
    }
    let mut read = |dst: &mut [u8]| {
        transfer(
            poll,
            stream,
            deadline,
            shutdown,
            dst.len(),
            false,
            |s, offset| s.read(dst.get_mut(offset..).unwrap_or_default()),
        )
    };
    let mut prefix = [0; 2];
    if !read(&mut prefix) {
        return false;
    }
    let n = usize::from(u16::from_be_bytes(prefix));
    if n < DNS_HEADER_LEN {
        return false;
    }
    reply.resize_zeroed(n);
    read(reply.as_mut_slice())
}

/// IXFR (251) and AXFR (252) can return multiple TCP DNS frames per query, so
/// they must never be cached or share pooled upstream connections.
const fn is_zone_transfer(qtype: RecordType) -> bool {
    matches!(qtype.0, 251 | 252)
}

fn forward_tcp(
    query: &mut [u8],
    parsed: &ParsedQuery,
    reply: &mut ScratchBuf,
    ctx: &WorkerCtx,
    pool: &TcpPool,
    rng: &mut TxidRng,
    poll: &mut PollSet,
) -> bool {
    let poolable = !is_zone_transfer(parsed.qtype);
    for &addr in &ctx.upstreams {
        let deadline = Instant::now() + ctx.upstream_timeout;
        let mut idle = if poolable { pool.take(addr) } else { None };
        loop {
            if ctx.shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
                break;
            }
            let Ok(id) = rng.next_txid(parsed.header.id) else {
                return false;
            };
            let reused = idle.is_some();
            let mut stream = if let Some(stream) = idle.take() {
                stream
            } else {
                let Ok(stream) =
                    connect_tcp_cancellable(addr, deadline, &ctx.shutdown, SHUTDOWN_POLL_SLICE)
                else {
                    break;
                };
                if stream.set_nodelay(true).is_err() {
                    break;
                }
                stream
            };
            write_u16_be(query, 0, id);
            let received = exchange(&mut stream, query, reply, deadline, &ctx.shutdown, poll);
            write_u16_be(query, 0, parsed.header.id);
            if !received && reused {
                continue;
            }
            if !received || validate_upstream_reply(reply.as_slice(), id, parsed).is_none() {
                break;
            }
            echo_question(reply.as_mut_slice(), parsed);
            if poolable {
                pool.put(addr, stream);
            }
            return true;
        }
    }
    false
}

#[derive(Default)]
struct Frame {
    rx: ScratchBuf,
    tx: ScratchBuf,
    chase: Option<Box<CnameChaseCtx>>,
    bypass_cache: bool,
}

const _: () = assert!(core::mem::size_of::<Frame>() <= 64);

#[derive(Clone, Copy)]
enum Resolution {
    Write(usize),
    Forward,
    Close,
}

impl Frame {
    fn resolve(&mut self, ctx: &WorkerCtx) -> Resolution {
        let recursion = !ctx.upstreams.is_empty();
        let mut parsed = parse_query(self.rx.as_slice());
        self.bypass_cache = false;
        let catalog = ctx.catalog.load();
        self.tx.resize_zeroed(TCP_RETAIN_BYTES);
        let mut outcome = catalog.resolve_parsed(
            &parsed,
            Transport::Tcp,
            ctx.edns_cap,
            recursion,
            self.tx.as_mut_slice(),
        );
        if outcome.is_truncated() {
            self.tx.resize_zeroed(MAX_TCP_MESSAGE_LEN);
            outcome = catalog.resolve_parsed(
                &parsed,
                Transport::Tcp,
                ctx.edns_cap,
                recursion,
                self.tx.as_mut_slice(),
            );
        }
        drop(catalog);
        match outcome {
            ResolveOutcome::Drop => return Resolution::Close,
            ResolveOutcome::Responded { len, rcode, flags } => {
                if !recursion
                    || flags & OUTCOME_FLAG_CHASE_CNAME == 0
                    || !self.prepare_chase(&mut parsed, len, ctx)
                {
                    ctx.stats.record_outcome(rcode, flags);
                    return Resolution::Write(len);
                }
            }
            ResolveOutcome::Upstream if !recursion => return self.fallback(ctx),
            ResolveOutcome::Upstream => {}
        }
        let ParseOutcome::Query(q) = parsed else {
            return Resolution::Close;
        };
        if self.bypass_cache || is_zone_transfer(q.qtype) {
            return Resolution::Forward;
        }
        let Some(hit) =
            ctx.upstream_cache
                .lookup_tcp(self.rx.as_slice(), &q, &mut self.tx, Instant::now())
        else {
            return Resolution::Forward;
        };
        ctx.stats
            .upstream_cache_hits
            .fetch_add(1, Ordering::Relaxed);
        if self.chase.is_none() {
            ctx.stats.record_outcome(hit.rcode, hit.outcome_flags);
        }
        Resolution::Write(self.finish_reply(hit.len, ctx))
    }

    fn prepare_chase(&mut self, parsed: &mut ParseOutcome, len: usize, ctx: &WorkerCtx) -> bool {
        let ParseOutcome::Query(orig) = *parsed else {
            return false;
        };
        let Some(chain) = self.tx.as_slice().get(..len) else {
            return false;
        };
        let mut buf = [0; MAX_EDNS_UDP_PAYLOAD];
        let Some((target, q)) = chase_query(&orig, chain, ctx.edns_cap, &mut buf) else {
            return false;
        };
        self.bypass_cache = !query_is_cacheable(self.rx.as_slice(), &orig);
        self.chase = Some(Box::new(CnameChaseCtx {
            orig_parsed: orig,
            cname_resp: Box::from(chain),
        }));
        self.rx.resize_zeroed(target.len());
        self.rx.as_mut_slice().copy_from_slice(target);
        *parsed = ParseOutcome::Query(q);
        true
    }

    fn finish_reply(&mut self, len: usize, ctx: &WorkerCtx) -> usize {
        let Some(chase) = self.chase.take() else {
            return len;
        };
        // Decompression may expand the stitched answer well beyond its input size.
        core::mem::swap(&mut self.rx, &mut self.tx);
        for cap in [TCP_RETAIN_BYTES, MAX_TCP_MESSAGE_LEN] {
            self.tx.resize_zeroed(cap);
            let Some(reply) = self.rx.as_slice().get(..len) else {
                break;
            };
            let Some((n, code, truncated)) = stitch_cname_and_upstream(
                &chase.orig_parsed,
                &chase.cname_resp,
                reply,
                Transport::Tcp,
                ctx.edns_cap,
                self.tx.as_mut_slice(),
            ) else {
                break;
            };
            if truncated
                && cap < MAX_TCP_MESSAGE_LEN
                && DnsHeader::parse(reply).is_some_and(|h| !h.tc())
            {
                continue;
            }
            ctx.stats
                .record_outcome(code, if truncated { OUTCOME_FLAG_TRUNCATED } else { 0 });
            return n;
        }
        self.restore_chain(&chase)
    }

    fn restore_chain(&mut self, chase: &CnameChaseCtx) -> usize {
        self.tx.resize_zeroed(chase.cname_resp.len());
        self.tx.as_mut_slice().copy_from_slice(&chase.cname_resp);
        chase.cname_resp.len()
    }

    fn fallback(&mut self, ctx: &WorkerCtx) -> Resolution {
        let recursion = !ctx.upstreams.is_empty();
        if recursion {
            ctx.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(chase) = self.chase.take() {
            return Resolution::Write(self.restore_chain(&chase));
        }
        self.tx.resize_zeroed(TCP_RETAIN_BYTES);
        build_fallback_rcode(
            self.rx.as_slice(),
            Transport::Tcp,
            ctx.edns_cap,
            recursion,
            if recursion {
                Rcode::SERVFAIL
            } else {
                ctx.no_upstream_rcode
            },
            self.tx.as_mut_slice(),
            &ctx.stats,
        )
        .map_or(Resolution::Close, Resolution::Write)
    }

    fn forward(
        &mut self,
        ctx: &WorkerCtx,
        pool: &TcpPool,
        rng: &mut TxidRng,
        poll: &mut PollSet,
    ) -> Resolution {
        let ParseOutcome::Query(q) = parse_query(self.rx.as_slice()) else {
            return Resolution::Close;
        };
        ctx.stats.upstream_forwarded.fetch_add(1, Ordering::Relaxed);
        if !forward_tcp(
            self.rx.as_mut_slice(),
            &q,
            &mut self.tx,
            ctx,
            pool,
            rng,
            poll,
        ) {
            return self.fallback(ctx);
        }
        let reply = self.tx.as_slice();
        if !self.bypass_cache && !is_zone_transfer(q.qtype) {
            ctx.upstream_cache.insert_for(
                Transport::Tcp,
                self.rx.as_slice(),
                &q,
                reply,
                Instant::now(),
            );
        }
        Resolution::Write(self.finish_reply(reply.len(), ctx))
    }
}

#[cfg(test)]
pub(super) fn test_failed_forward(
    query: &[u8],
    ctx: &WorkerCtx,
    filler: EntropyFillFn,
) -> DnsHeader {
    let mut frame = Frame::default();
    frame.rx.resize_zeroed(query.len());
    frame.rx.as_mut_slice().copy_from_slice(query);
    assert!(matches!(
        frame.forward(
            ctx,
            &TcpPool::new(),
            &mut TxidRng::with_filler(filler),
            &mut PollSet::with_capacity(1)
        ),
        Resolution::Write(_)
    ));
    DnsHeader::parse(frame.tx.as_slice()).expect("SERVFAIL header")
}

struct Job {
    client_id: u64,
    frame: Frame,
    expires: Instant,
    result: Resolution,
}

const _: () = assert!(core::mem::size_of::<Job>() <= 128);

pub(super) struct TcpIo {
    wake: WakePipe,
    pending: BoundedQueue<Box<Job>>,
    completed: BoundedQueue<Box<Job>>,
    pool: TcpPool,
}

const _: () = assert!(core::mem::size_of::<TcpIo>() <= 320);

impl TcpIo {
    pub(super) fn close(&self) {
        self.pending.close();
        self.completed.close();
        self.wake.wake();
    }

    fn worker(&self, ctx: &WorkerCtx) {
        let mut rng = TxidRng::new();
        let mut poll = PollSet::with_capacity(1);
        while let Some(mut job) = self.pending.pop() {
            if ctx.shutdown.load(Ordering::Acquire) {
                break;
            }
            job.result = if Instant::now() >= job.expires {
                job.frame.fallback(ctx)
            } else {
                job.frame.forward(ctx, &self.pool, &mut rng, &mut poll)
            };
            // Each waiting client owns exactly one job until completion.
            // The completion queue can hold the entire client table.
            if self.completed.try_push(job).is_err() {
                break;
            }
            self.wake.wake();
        }
    }
}

fn spawn_worker(
    io: &Arc<TcpIo>,
    ctx: &Arc<WorkerCtx>,
    idx: usize,
) -> Result<JoinHandle<()>, DnsError> {
    let worker = Arc::clone(io);
    let ctx = Arc::clone(ctx);
    thread::Builder::new()
        .name(format!("rk-dns-tcp-fwd-{idx}"))
        .stack_size(WORKER_THREAD_STACK_BYTES)
        .spawn(move || worker.worker(&ctx))
        .map_err(|e| DnsError::io("spawn tcp forwarder", e))
}

pub(super) fn start(
    listener: TcpListener,
    ctx: &Arc<WorkerCtx>,
    runtime: &mut ServerRuntime,
) -> Result<(), DnsError> {
    listener
        .set_nonblocking(true)
        .map_err(|e| DnsError::io("nonblocking tcp listener", e))?;
    let io = Arc::new(TcpIo {
        wake: WakePipe::new().map_err(|e| DnsError::io("tcp wake pipe", e))?,
        pending: BoundedQueue::new(JOB_LIMIT),
        completed: BoundedQueue::new(CLIENT_LIMIT),
        pool: TcpPool::new(),
    });
    runtime.tcp_io = Some(Arc::clone(&io));
    if !ctx.upstreams.is_empty() {
        for idx in 0..FORWARD_WORKERS {
            runtime.tcp_workers.push(spawn_worker(&io, ctx, idx)?);
        }
    }
    let ctx = Arc::clone(ctx);
    runtime.tcp_thread = Some(
        thread::Builder::new()
            .name("rk-dns-tcp".to_owned())
            .stack_size(WORKER_THREAD_STACK_BYTES)
            .spawn(move || run(&listener, &io, &ctx))
            .map_err(|e| DnsError::io("spawn tcp mux", e))?,
    );
    Ok(())
}

enum Phase {
    Read,
    Waiting,
    Write(usize),
}

struct Client {
    id: u64,
    stream: TcpStream,
    phase: Phase,
    prefix: [u8; 2],
    offset: usize,
    frame: Frame,
    deadline: Instant,
    served: usize,
}

const _: () = assert!(core::mem::size_of::<Client>() <= 160);

impl Client {
    fn begin_reply(&mut self, result: Resolution, ctx: &WorkerCtx) -> bool {
        let Resolution::Write(len) = result else {
            return false;
        };
        let Ok(n) = u16::try_from(len) else {
            return false;
        };
        self.frame.rx.reset_capped(TCP_RETAIN_BYTES);
        self.prefix = n.to_be_bytes();
        self.offset = 0;
        self.phase = Phase::Write(len);
        self.deadline = Instant::now() + ctx.upstream_timeout;
        self.write(ctx)
    }

    fn write(&mut self, ctx: &WorkerCtx) -> bool {
        let Phase::Write(len) = self.phase else {
            return false;
        };
        let Some(body) = self.frame.tx.as_slice().get(..len) else {
            return false;
        };
        let result = write_at(&mut self.stream, self.prefix, body, self.offset);
        match result {
            Ok(0) => return false,
            Ok(n) => self.offset += n,
            Err(e) => return retryable(&e),
        }
        if self.offset == len + 2 {
            self.served += 1;
            self.frame.tx.reset_capped(TCP_RETAIN_BYTES);
            self.offset = 0;
            self.phase = Phase::Read;
            self.deadline = Instant::now() + ctx.upstream_timeout;
        }
        self.served < MAX_TCP_QUERIES_PER_CONN
    }

    fn read(&mut self, io: &TcpIo, ctx: &WorkerCtx) -> bool {
        // At most two reads and one complete query per poll turn. Keep an
        // absolute frame deadline even when a peer trickles partial bytes.
        if self.offset < 2 {
            let Some(dst) = self.prefix.get_mut(self.offset..) else {
                return false;
            };
            match self.stream.read(dst) {
                Ok(0) => return false,
                Ok(n) => self.offset += n,
                Err(e) => return retryable(&e),
            }
            if self.offset < 2 {
                return true;
            }
            let len = usize::from(u16::from_be_bytes(self.prefix));
            if len < DNS_HEADER_LEN {
                return false;
            }
            self.frame.rx.resize_zeroed(len);
        }
        let Some(dst) = self.frame.rx.as_mut_slice().get_mut(self.offset - 2..) else {
            return false;
        };
        match self.stream.read(dst) {
            Ok(0) => return false,
            Ok(n) => self.offset += n,
            Err(e) => return retryable(&e),
        }
        if self.offset != self.frame.rx.as_slice().len() + 2 {
            return true;
        }
        ctx.stats.tcp_queries.fetch_add(1, Ordering::Relaxed);
        let result = self.frame.resolve(ctx);
        if !matches!(result, Resolution::Forward) {
            return self.begin_reply(result, ctx);
        }
        let job = Box::new(Job {
            client_id: self.id,
            frame: core::mem::take(&mut self.frame),
            expires: Instant::now() + ctx.upstream_timeout,
            result: Resolution::Close,
        });
        if let Err(job) = io.pending.try_push(job) {
            self.frame = job.frame;
            let result = self.frame.fallback(ctx);
            return self.begin_reply(result, ctx);
        }
        self.phase = Phase::Waiting;
        true
    }
}

fn retryable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn accept(listener: &TcpListener, clients: &mut Vec<Client>, next_id: &mut u64, ctx: &WorkerCtx) {
    for _ in 0..CLIENT_LIMIT {
        let Ok((stream, _)) = listener.accept() else {
            break;
        };
        if clients.len() >= CLIENT_LIMIT
            || stream.set_nonblocking(true).is_err()
            || stream.set_nodelay(true).is_err()
        {
            continue;
        }
        clients.push(Client {
            id: *next_id,
            stream,
            phase: Phase::Read,
            prefix: [0; 2],
            offset: 0,
            frame: Frame::default(),
            deadline: Instant::now() + ctx.upstream_timeout,
            served: 0,
        });
        *next_id = next_id.wrapping_add(1);
    }
}

fn run(listener: &TcpListener, io: &TcpIo, ctx: &WorkerCtx) {
    // PERF-ALLOW(hot-loop-alloc): one-time startup pre-allocation of TCP mux client slots outside the poll loop
    let mut clients = Vec::<Client>::with_capacity(CLIENT_LIMIT);
    let mut next_id = 0;
    let mut poll = PollSet::with_capacity(CLIENT_LIMIT + 2);
    let mut memory = PoolBytesGuard::new(&ctx.retained_pool_bytes, poll.retained_bytes());
    while !ctx.shutdown.load(Ordering::Acquire) {
        poll.clear();
        poll.push_read(io.wake.read_raw_fd());
        poll.push_read(listener.as_raw_fd());
        let now = Instant::now();
        let mut earliest = io.pool.expire(now);
        let mut bytes = poll.retained_bytes();
        for client in &clients {
            let fd = client.stream.as_raw_fd();
            match client.phase {
                Phase::Read => poll.push_read(fd),
                Phase::Write(_) => poll.push_write(fd),
                Phase::Waiting => {
                    // POSIX poll ignores negative descriptors. Leave the slot
                    // indexed while a bounded worker owns its frame.
                    poll.push_read(-1);
                    continue;
                }
            }
            bytes += client.frame.rx.capacity() + client.frame.tx.capacity();
            earliest = Some(earliest.map_or(client.deadline, |t| t.min(client.deadline)));
        }
        memory.update(bytes);
        if poll.poll(poll_timeout(earliest, now)).is_err() || ctx.shutdown.load(Ordering::Acquire) {
            break;
        }
        let now = Instant::now();
        for idx in (0..clients.len()).rev() {
            let Some(client) = clients.get_mut(idx) else {
                continue;
            };
            let keep = match client.phase {
                Phase::Waiting => true,
                _ if client.deadline <= now => false,
                Phase::Read if poll.is_readable(idx + 2) => client.read(io, ctx),
                Phase::Write(_) if poll.is_writable(idx + 2) => client.write(ctx),
                _ => !poll.has_error(idx + 2),
            };
            if !keep {
                clients.swap_remove(idx);
            }
        }
        if poll.is_readable(0) {
            io.wake.drain();
            while let Some(job) = io.completed.try_pop() {
                if let Some((idx, client)) = clients
                    .iter_mut()
                    .enumerate()
                    .find(|(_, c)| c.id == job.client_id)
                {
                    client.frame = job.frame;
                    if !client.begin_reply(job.result, ctx) {
                        clients.swap_remove(idx);
                    }
                }
            }
        }
        if poll.is_readable(1) {
            accept(listener, &mut clients, &mut next_id, ctx);
        }
    }
}
