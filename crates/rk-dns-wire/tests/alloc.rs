//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving **0 heap
//! allocations** on every steady-state `rk-dns-wire` query path:
//! `A`, `AAAA`, `SRV`, `CNAME`, `PTR` (`in-addr.arpa` & `ip6.arpa`), `TXT`
//! (`dns-version`), `SOA`, `ANY` (RFC 8482), `NOERROR/NODATA`, `NXDOMAIN`
//! (`ndots:5` probes), `FORMERR` (including compression loops), `BADVERS`,
//! `NOTIMP`, `REFUSED`, and external `ResolveOutcome::Upstream`.

#![allow(clippy::expect_used)]
#![allow(clippy::too_many_lines, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use rk_dns_wire::{
    CatalogBuilder, DnsCatalog, DnsClass, DnsHeader, EndpointRecord, MAX_EDNS_UDP_PAYLOAD,
    MAX_EDNS_UDP_PAYLOAD_U16, MAX_LABELS, ParseOutcome, ParsedQuery, PodRecord, PortProtocol,
    Rcode, RecordType, ResolveOutcome, ResponseBuilder, ScratchBuf, ServerStats, ServicePort,
    ServiceRecord, TCP_RETAIN_BYTES, Transport, UDP_FORWARD_SLOTS, UdpForwardPool, WireName,
    encode_query, parse_query,
};

struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
    reallocs: usize,
    bytes: usize,
}

thread_local! {
    static THREAD_ALLOC: Cell<ThreadAllocState> = const {
        Cell::new(ThreadAllocState {
            tracking: false,
            calls: 0,
            reallocs: 0,
            bytes: 0,
        })
    };
}

#[inline]
fn record_alloc(size: usize) {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            state.bytes = state.bytes.saturating_add(size);
            cell.set(state);
        }
    }) {}
}

/// Counts a `realloc` both as an allocator call and as a growth/shrink realloc.
#[inline]
fn record_realloc(new_size: usize) {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            state.reallocs = state.reallocs.saturating_add(1);
            state.bytes = state.bytes.saturating_add(new_size);
            cell.set(state);
        }
    }) {}
}

struct TrackingGuard {
    prev: bool,
}

impl TrackingGuard {
    fn enter() -> Self {
        let prev = THREAD_ALLOC.with(|cell| {
            let mut state = cell.get();
            let prev = state.tracking;
            state.tracking = true;
            state.calls = 0;
            state.reallocs = 0;
            state.bytes = 0;
            cell.set(state);
            prev
        });
        Self { prev }
    }
}

impl Drop for TrackingGuard {
    fn drop(&mut self) {
        if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
            let mut state = cell.get();
            state.tracking = self.prev;
            cell.set(state);
        }) {}
    }
}

// SAFETY: Delegates directly to `std::alloc::System` while counting only the
// current measuring thread's allocations via const-initialized native TLS.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_realloc(new_size);
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn assert_zero_allocs(label: &str, f: impl FnOnce()) {
    let _guard = TrackingGuard::enter();
    f();
    let (calls, bytes) = THREAD_ALLOC.with(|cell| {
        let s = cell.get();
        (s.calls, s.bytes)
    });
    assert_eq!(
        calls, 0,
        "expected 0 heap allocations for `{label}`, observed {calls} call(s) ({bytes} bytes)"
    );
}

fn build_fixture_catalog() -> DnsCatalog {
    let mut b = CatalogBuilder::new();
    b.add_service(ServiceRecord::cluster_ip(
        "default",
        "web",
        vec![
            IpAddr::V4(Ipv4Addr::new(10, 96, 0, 10)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x10, 0x96, 0, 0, 0, 0, 0x10)),
        ],
        vec![ServicePort::new("http", PortProtocol::Tcp, 80)],
    ));
    b.add_service(ServiceRecord::cluster_ip(
        "default",
        "v4only",
        vec![IpAddr::V4(Ipv4Addr::new(10, 96, 0, 20))],
        vec![],
    ));
    b.add_service(ServiceRecord::headless(
        "default",
        "db",
        vec![
            EndpointRecord::with_hostname(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 10)), "db-0"),
            EndpointRecord::with_hostname(
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0x244, 0, 0, 0, 0, 0, 0x10)),
                "db-0",
            ),
            EndpointRecord::ready(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 11))),
        ],
        vec![ServicePort::new("pg", PortProtocol::Tcp, 5432)],
    ));
    b.add_service(ServiceRecord::headless(
        "default",
        "empty-hl",
        vec![],
        vec![],
    ));
    b.add_service(ServiceRecord::headless(
        "default",
        "hl-v4only",
        vec![EndpointRecord::ready(IpAddr::V4(Ipv4Addr::new(
            10, 244, 0, 55,
        )))],
        vec![],
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "ext",
        "api.example.com",
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "alias-web",
        "web.default.svc.cluster.local",
    ));
    b.add_pod(PodRecord::new(
        "default",
        IpAddr::V4(Ipv4Addr::new(10, 244, 1, 5)),
    ));
    b.build().expect("fixture catalog builds cleanly")
}

fn make_query_buf(name: &str, qtype: RecordType, qclass: DnsClass, edns: Option<u16>) -> Vec<u8> {
    let wn = WireName::from_dotted(name).expect("valid dotted test name");
    let mut buf = vec![0u8; 512];
    let n = encode_query(0x1234, &wn, qtype, qclass, edns, &mut buf).expect("encode query");
    buf.truncate(n);
    buf
}

#[test]
fn zero_alloc_steady_state_all_query_paths() {
    let catalog = build_fixture_catalog();
    let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];

    let q_a = make_query_buf(
        "web.default.svc.cluster.local",
        RecordType::A,
        DnsClass::IN,
        Some(1232),
    );
    let q_aaaa = make_query_buf(
        "web.default.svc.cluster.local",
        RecordType::AAAA,
        DnsClass::IN,
        Some(1232),
    );
    let q_hl_host = make_query_buf(
        "db-0.db.default.svc.cluster.local",
        RecordType::A,
        DnsClass::IN,
        Some(1232),
    );
    let q_srv_cip = make_query_buf(
        "_http._tcp.web.default.svc.cluster.local",
        RecordType::SRV,
        DnsClass::IN,
        Some(1232),
    );
    let q_srv_hl = make_query_buf(
        "_pg._tcp.db.default.svc.cluster.local",
        RecordType::SRV,
        DnsClass::IN,
        Some(1232),
    );
    let q_cname = make_query_buf(
        "ext.default.svc.cluster.local",
        RecordType::CNAME,
        DnsClass::IN,
        Some(1232),
    );
    let q_cname_chase = make_query_buf(
        "alias-web.default.svc.cluster.local",
        RecordType::A,
        DnsClass::IN,
        Some(1232),
    );
    let q_pod_v4 = make_query_buf(
        "10-244-1-5.default.pod.cluster.local",
        RecordType::A,
        DnsClass::IN,
        Some(1232),
    );
    let q_pod_v6 = make_query_buf(
        "2001-db8--1.default.pod.cluster.local",
        RecordType::AAAA,
        DnsClass::IN,
        Some(1232),
    );
    let q_ptr_v4 = make_query_buf(
        "10.0.96.10.in-addr.arpa",
        RecordType::PTR,
        DnsClass::IN,
        Some(1232),
    );
    let q_ptr_v6 = make_query_buf(
        "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.9.0.0.0.1.0.0.0.0.d.f.ip6.arpa",
        RecordType::PTR,
        DnsClass::IN,
        Some(1232),
    );
    let q_txt = make_query_buf(
        "dns-version.cluster.local",
        RecordType::TXT,
        DnsClass::IN,
        Some(1232),
    );
    let q_soa = make_query_buf("cluster.local", RecordType::SOA, DnsClass::IN, Some(1232));
    let q_any = make_query_buf(
        "web.default.svc.cluster.local",
        RecordType::ANY,
        DnsClass::IN,
        Some(1232),
    );
    let q_nodata_v6 = make_query_buf(
        "v4only.default.svc.cluster.local",
        RecordType::AAAA,
        DnsClass::IN,
        Some(1232),
    );
    let q_nx_empty_hl = make_query_buf(
        "empty-hl.default.svc.cluster.local",
        RecordType::A,
        DnsClass::IN,
        Some(1232),
    );
    let q_nodata_hl_v6 = make_query_buf(
        "hl-v4only.default.svc.cluster.local",
        RecordType::AAAA,
        DnsClass::IN,
        Some(1232),
    );
    let q_rev_nodata = make_query_buf(
        "10.0.96.10.in-addr.arpa",
        RecordType::A,
        DnsClass::IN,
        Some(1232),
    );
    let q_nx_ndots4 = make_query_buf(
        "example.com.default.svc.cluster.local",
        RecordType::A,
        DnsClass::IN,
        Some(1232),
    );
    let q_nx_ndots6 = make_query_buf(
        "a.b.c.d.default.svc.cluster.local",
        RecordType::A,
        DnsClass::IN,
        Some(1232),
    );
    let q_upstream = make_query_buf("www.example.org", RecordType::A, DnsClass::IN, Some(1232));
    let q_refused_ch = make_query_buf("version.bind", RecordType::TXT, DnsClass::CH, Some(1232));

    // Malformed packets for FORMERR / BADVERS / NOTIMP.
    // Self-loop compression pointer at offset 12: [0xC0, 0x0C].
    let q_formerr_loop: [u8; 18] = [
        0xAA, 0xBB, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00,
        0x01, 0x00, 0x01,
    ];
    // QDCOUNT = 0 -> FORMERR.
    let q_formerr_qd0: [u8; 12] = [0x11, 0x22, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
    // UPDATE opcode (5) -> NOTIMP.
    let q_notimp: [u8; 12] = [0x33, 0x44, 0x28, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    // EDNS version = 1 -> BADVERS.
    let mut q_badvers = make_query_buf(
        "web.default.svc.cluster.local",
        RecordType::A,
        DnsClass::IN,
        Some(1232),
    );
    let opt_ver_idx = q_badvers.len() - 5;
    if let Some(slot) = q_badvers.get_mut(opt_ver_idx) {
        *slot = 1;
    }

    let cases: &[(&str, &[u8], Option<Rcode>)] = &[
        ("A ClusterIP", &q_a, Some(Rcode::NOERROR)),
        ("AAAA ClusterIP", &q_aaaa, Some(Rcode::NOERROR)),
        ("A Headless Hostname", &q_hl_host, Some(Rcode::NOERROR)),
        ("SRV ClusterIP", &q_srv_cip, Some(Rcode::NOERROR)),
        ("SRV Headless", &q_srv_hl, Some(Rcode::NOERROR)),
        ("CNAME ExternalName", &q_cname, Some(Rcode::NOERROR)),
        ("CNAME Internal Chase", &q_cname_chase, Some(Rcode::NOERROR)),
        ("Pod IPv4 A", &q_pod_v4, Some(Rcode::NOERROR)),
        ("Pod IPv6 AAAA", &q_pod_v6, Some(Rcode::NOERROR)),
        ("PTR in-addr.arpa", &q_ptr_v4, Some(Rcode::NOERROR)),
        ("PTR ip6.arpa", &q_ptr_v6, Some(Rcode::NOERROR)),
        ("TXT dns-version", &q_txt, Some(Rcode::NOERROR)),
        ("SOA apex", &q_soa, Some(Rcode::NOERROR)),
        ("ANY RFC8482", &q_any, Some(Rcode::NOERROR)),
        (
            "NOERROR NODATA v4only AAAA",
            &q_nodata_v6,
            Some(Rcode::NOERROR),
        ),
        (
            "NXDOMAIN empty headless",
            &q_nx_empty_hl,
            Some(Rcode::NXDOMAIN),
        ),
        (
            "NOERROR NODATA headless opposite family",
            &q_nodata_hl_v6,
            Some(Rcode::NOERROR),
        ),
        (
            "NOERROR NODATA reverse non-PTR",
            &q_rev_nodata,
            Some(Rcode::NOERROR),
        ),
        (
            "NXDOMAIN ndots:5 depth-4",
            &q_nx_ndots4,
            Some(Rcode::NXDOMAIN),
        ),
        (
            "NXDOMAIN ndots:5 depth-6",
            &q_nx_ndots6,
            Some(Rcode::NXDOMAIN),
        ),
        ("Upstream external", &q_upstream, None),
        ("REFUSED CH class", &q_refused_ch, Some(Rcode::REFUSED)),
        (
            "FORMERR compression loop",
            &q_formerr_loop,
            Some(Rcode::FORMERR),
        ),
        ("FORMERR qdcount=0", &q_formerr_qd0, Some(Rcode::FORMERR)),
        ("NOTIMP opcode", &q_notimp, Some(Rcode::NOTIMP)),
        ("BADVERS edns v1", &q_badvers, Some(Rcode::BADVERS)),
    ];

    for &(label, packet, expected_rcode) in cases {
        assert_zero_allocs(label, || {
            for _ in 0..16 {
                let outcome = catalog.resolve_packet(
                    black_box(packet),
                    Transport::Udp,
                    MAX_EDNS_UDP_PAYLOAD_U16,
                    false,
                    black_box(&mut out),
                );
                match expected_rcode {
                    Some(rc) => match outcome {
                        ResolveOutcome::Responded { rcode, len, .. } => {
                            assert_eq!(rcode, rc, "unexpected rcode for `{label}`");
                            assert!((12..=MAX_EDNS_UDP_PAYLOAD).contains(&len));
                        }
                        other => panic!("expected Responded for `{label}`, got {other:?}"),
                    },
                    None => assert_eq!(
                        outcome,
                        ResolveOutcome::Upstream,
                        "expected Upstream for `{label}`"
                    ),
                }
            }
        });
    }
}

#[test]
fn zero_alloc_scratch_buf_steady_state_reuse_and_cap() {
    let mut scratch = ScratchBuf::with_capacity(4096);
    assert_zero_allocs("ScratchBuf steady-state reuse <= 64 KiB", || {
        for _ in 0..32 {
            scratch.resize_zeroed(2048);
            black_box(scratch.as_mut_slice());
            scratch.reset();
        }
    });
    assert!(scratch.capacity() >= 4096);

    // Oversized allocation (> 64 KiB) is dropped on reset to protect RSS.
    scratch.resize_zeroed(ScratchBuf::MAX_RETAINED_CAPACITY + 1024);
    assert!(scratch.capacity() > ScratchBuf::MAX_RETAINED_CAPACITY);
    scratch.reset();
    assert_eq!(scratch.capacity(), 0);

    // Bounded TCP retention cap (4 KiB): stays zero-alloc at <= 4 KiB and drops > 4 KiB.
    let mut tcp_scratch = ScratchBuf::with_capacity(TCP_RETAIN_BYTES);
    assert_zero_allocs("ScratchBuf TCP 4 KiB steady-state reuse", || {
        for _ in 0..32 {
            tcp_scratch.resize_zeroed(2048);
            black_box(tcp_scratch.as_mut_slice());
            tcp_scratch.reset_capped(TCP_RETAIN_BYTES);
        }
    });
    assert_eq!(tcp_scratch.capacity(), TCP_RETAIN_BYTES);
    tcp_scratch.resize_zeroed(65_535);
    assert!(tcp_scratch.capacity() >= 65_535);
    tcp_scratch.reset_capped(TCP_RETAIN_BYTES);
    assert_eq!(tcp_scratch.capacity(), 0);
}

#[test]
fn zero_alloc_udp_forward_slot_pool_and_saturation_servfail() {
    let pool = UdpForwardPool::new(UDP_FORWARD_SLOTS);
    assert_eq!(pool.slot_count(), 128);
    assert_eq!(
        pool.buffer_bytes(),
        UDP_FORWARD_SLOTS * MAX_EDNS_UDP_PAYLOAD
    );

    let stats = ServerStats::default();
    let peer = SocketAddr::from(([127, 0, 0, 1], 53000));
    let query = make_query_buf("www.example.org", RecordType::A, DnsClass::IN, Some(1232));
    let mut tx_out = [0u8; MAX_EDNS_UDP_PAYLOAD];

    assert_zero_allocs(
        "UdpForwardPool enqueue + pop/return + saturation SERVFAIL",
        || {
            // Fill all pre-allocated slots with 0 heap allocations.
            for _ in 0..UDP_FORWARD_SLOTS {
                let fallback = pool.enqueue_or_servfail(
                    Some(peer),
                    black_box(&query),
                    MAX_EDNS_UDP_PAYLOAD_U16,
                    &mut tx_out,
                    &stats,
                );
                assert!(
                    fallback.is_none(),
                    "free slot must accept query without fallback"
                );
            }

            // Next enqueue hits saturation -> immediate SERVFAIL with 0 heap allocations!
            let servfail_len = pool
                .enqueue_or_servfail(
                    Some(peer),
                    black_box(&query),
                    MAX_EDNS_UDP_PAYLOAD_U16,
                    &mut tx_out,
                    &stats,
                )
                .expect("saturated pool must emit immediate SERVFAIL");
            let hdr = DnsHeader::parse(&tx_out[..servfail_len]).expect("valid SERVFAIL header");
            assert!(hdr.is_response());
            assert_eq!(hdr.rcode_low4(), Rcode::SERVFAIL);

            // Drain all slots via RAII leases, returning every slot to the free list.
            for _ in 0..UDP_FORWARD_SLOTS {
                let lease = pool.try_pop().expect("queued slot must be available");
                assert_eq!(lease.peer(), peer);
                assert_eq!(lease.query(), query.as_slice());
                drop(lease);
            }
            assert!(pool.try_pop().is_none());

            // Steady-state recycling: 64 full enqueue -> pop -> drop cycles with 0 allocs!
            for _ in 0..64 {
                assert!(pool.try_enqueue(peer, black_box(&query)));
                let lease = pool.try_pop().expect("recycled slot must be available");
                assert_eq!(lease.query().len(), query.len());
                drop(lease);
            }
        },
    );
}

/// Runs `f` with this thread's allocation tracking enabled and returns its
/// result plus `(allocator calls, reallocs)` observed while it ran.
fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let guard = TrackingGuard::enter();
    let out = f();
    let (calls, reallocs) = THREAD_ALLOC.with(|cell| {
        let s = cell.get();
        (s.calls, s.reallocs)
    });
    drop(guard);
    (out, calls, reallocs)
}

/// Deterministic 1,000-record builder: 250 dual-stack ClusterIP services with
/// 2 named ports, 250 headless services with 3 endpoints and 1 named port,
/// 250 ExternalName services, and 250 pods spread over 10 namespaces.
fn build_1000_record_builder() -> CatalogBuilder {
    let mut b = CatalogBuilder::new();
    for i in 0u16..1000 {
        let [hi, lo] = i.to_be_bytes();
        let ns = format!("ns{}", i % 10);
        match i % 4 {
            0 => {
                b.add_service(ServiceRecord::cluster_ip(
                    ns,
                    format!("svc{i}"),
                    vec![
                        IpAddr::V4(Ipv4Addr::new(10, 96, hi, lo)),
                        IpAddr::V6(Ipv6Addr::new(0xfd00, 0x96, 0, 0, 0, 0, 0, i)),
                    ],
                    vec![
                        ServicePort::new("http", PortProtocol::Tcp, 80),
                        ServicePort::new("metrics", PortProtocol::Tcp, 9090),
                    ],
                ));
            }
            1 => {
                b.add_service(ServiceRecord::headless(
                    ns,
                    format!("hl{i}"),
                    vec![
                        EndpointRecord::with_hostname(
                            IpAddr::V4(Ipv4Addr::new(10, 244, hi, lo)),
                            "pod-0",
                        ),
                        EndpointRecord::ready(IpAddr::V4(Ipv4Addr::new(10, 245, hi, lo))),
                        EndpointRecord::ready(IpAddr::V6(Ipv6Addr::new(
                            0xfd00, 0x244, 0, 0, 0, 0, 0, i,
                        ))),
                    ],
                    vec![ServicePort::new("pg", PortProtocol::Tcp, 5432)],
                ));
            }
            2 => {
                b.add_service(ServiceRecord::external_name(
                    ns,
                    format!("ext{i}"),
                    "api.example.com",
                ));
            }
            _ => {
                b.add_pod(PodRecord::new(
                    ns,
                    IpAddr::V4(Ipv4Addr::new(10, 246, hi, lo)),
                ));
            }
        }
    }
    b
}

/// Parsed EDNS query for a maximal 127-label QNAME (`a.a.….a.`, 255 wire bytes),
/// far past the 24-entry response compression table.
fn deep_qname_query() -> ParsedQuery {
    let dotted = ["a"; MAX_LABELS].join(".");
    let wn = WireName::from_dotted(&dotted).expect("127-label qname is valid");
    assert_eq!(wn.label_count(), MAX_LABELS);
    let mut buf = [0u8; 512];
    let n = encode_query(
        0x5151,
        &wn,
        RecordType::A,
        DnsClass::IN,
        Some(1232),
        &mut buf,
    )
    .expect("encode deep query");
    match parse_query(buf.get(..n).expect("encoded length in bounds")) {
        ParseOutcome::Query(q) => q,
        other => panic!("expected Query for deep qname, got {other:?}"),
    }
}

/// Probe: allocator calls and reallocs for one `CatalogBuilder::build` over
/// 1,000 records (measures the compile-time Vec growth, not record setup).
#[test]
fn probe_catalog_build_allocs_1000_records() {
    let builder = build_1000_record_builder();
    let (catalog, calls, reallocs) = measure_allocs(|| builder.build());
    let catalog = catalog.expect("1000-record catalog builds cleanly");
    black_box(&catalog);
    const CATALOG_BUILD_REALLOCS_BUDGET: usize = 9;
    assert!(
        reallocs <= CATALOG_BUILD_REALLOCS_BUDGET,
        "CATALOG_BUILD_REALLOCS measured {reallocs}"
    );
    const CATALOG_BUILD_ALLOCS_BUDGET: usize = 24;
    assert!(
        calls <= CATALOG_BUILD_ALLOCS_BUDGET,
        "CATALOG_BUILD_ALLOCS measured {calls}"
    );
}

/// Probe: allocator calls for 16 `ResponseBuilder::new` + `finish` rounds on a
/// 127-label QNAME (expected to stay at 0; the seeding work itself is probed by
/// the in-crate `wire::tests::probe_comp_seed_calls_deep_qname` counter).
#[test]
fn probe_response_builder_new_allocs_deep_qname() {
    let query = deep_qname_query();
    let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];
    let ((built, total_len), calls, _reallocs) = measure_allocs(|| {
        let mut built = 0usize;
        let mut total_len = 0usize;
        for _ in 0..16 {
            if let Some(b) = ResponseBuilder::new(
                black_box(&mut out),
                black_box(&query),
                Transport::Udp,
                MAX_EDNS_UDP_PAYLOAD_U16,
                true,
                false,
            ) {
                total_len = total_len.wrapping_add(b.finish());
                built += 1;
            }
        }
        (built, total_len)
    });
    assert_eq!(built, 16);
    assert!(total_len > 0);
    const RESPONSE_BUILDER_NEW_ALLOCS_BUDGET: usize = 0;
    assert_eq!(
        calls, RESPONSE_BUILDER_NEW_ALLOCS_BUDGET,
        "RESPONSE_BUILDER_NEW_ALLOCS measured {calls}"
    );
}

#[test]
fn wire_name_decode_from_packet_is_zero_alloc() {
    let wn = WireName::from_dotted("api.default.svc.cluster.local").expect("valid name");
    let mut pkt = [0u8; 512];
    let n = encode_query(
        0x4242,
        &wn,
        RecordType::A,
        DnsClass::IN,
        Some(1232),
        &mut pkt,
    )
    .expect("encode query");
    let slice = pkt.get(..n).expect("encoded bounds");
    // Warm up and verify 0 steady-state heap allocations on `WireName::decode_from_packet`.
    let (decoded, next_off) = WireName::decode_from_packet(slice, 12).expect("warmup decode");
    assert_eq!(decoded, wn);
    assert!(next_off > 12);
    let (res, calls, reallocs) = measure_allocs(|| {
        let mut total = 0usize;
        for _ in 0..64 {
            let (name, off) =
                WireName::decode_from_packet(black_box(slice), 12).expect("decode_from_packet");
            total = total.wrapping_add(off + name.wire_bytes().len());
        }
        total
    });
    assert!(res > 0);
    assert_eq!(
        calls, 0,
        "WireName::decode_from_packet allocated {calls} times"
    );
    assert_eq!(
        reallocs, 0,
        "WireName::decode_from_packet reallocated {reallocs} times"
    );
}
