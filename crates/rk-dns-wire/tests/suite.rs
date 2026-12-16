//! Comprehensive conformance, wire-edge-case, and live loopback UDP+TCP server
//! test suite for `rk-dns-wire` (Kubernetes DNS Specification 1.1.0 + RFC 1035
//! + RFC 6891 + RFC 8482 + ADR-023).

#![allow(
    clippy::too_many_lines,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::cognitive_complexity
)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rk_dns_wire::{
    AppendOutcome, CatalogBuilder, CatalogConfig, DNS_HEADER_LEN, DnsCatalog, DnsClass, DnsError,
    DnsHeader, DnsServer, DnsServerConfig, EDNS_OPT_RR_LEN, EdnsOpt, EndpointRecord,
    MAX_EDNS_UDP_PAYLOAD, MAX_EDNS_UDP_PAYLOAD_U16, MAX_TCP_MESSAGE_LEN, MAX_UDP_PAYLOAD_LEGACY,
    ParseOutcome, ParsedQuery, PodLookupMode, PodRecord, PortProtocol, QNAME_COMPRESSION_PTR,
    Rcode, RecordType, ResolveOutcome, ResponseBuilder, ServiceKind, ServicePort, ServiceRecord,
    SoaParams, Transport, UDP_BATCH_SIZE, UDP_SLAB_BYTES, UDP_SLOT_SIZE, UdpBatchSlab, WireName,
    encode_query, parse_dashed_pod_ip, parse_query, parse_reverse_arpa,
};

// ============================================================================
// Independent RFC 1035 response decoder for test assertions
// ============================================================================

#[derive(Debug, Clone, Eq, PartialEq)]
enum DecodedRdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Ptr(String),
    Txt(Vec<u8>),
    Hinfo(String, String),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
        target_raw: Vec<u8>,
    },
    Soa {
        mname: String,
        rname: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Opt {
        udp_payload: u16,
        ext_rcode: u8,
        version: u8,
        flags: u16,
    },
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct DecodedRr {
    owner: String,
    owner_offset_was_qname_ptr: bool,
    rr_type: RecordType,
    rr_class: u16,
    ttl: u32,
    rdata: DecodedRdata,
}

#[derive(Debug, Clone)]
struct DecodedPacket {
    header: DnsHeader,
    qname: Option<String>,
    qtype: Option<RecordType>,
    answers: Vec<DecodedRr>,
    authorities: Vec<DecodedRr>,
    additionals: Vec<DecodedRr>,
}

impl DecodedPacket {
    fn full_rcode(&self) -> Rcode {
        let ext = self
            .additionals
            .iter()
            .find_map(|rr| match rr.rdata {
                DecodedRdata::Opt { ext_rcode, .. } => Some(ext_rcode),
                _ => None,
            })
            .unwrap_or(0);
        Rcode::from_parts(self.header.rcode_low4().0, ext)
    }

    fn opt_record(&self) -> Option<(u16, u8, u8, u16)> {
        self.additionals.iter().find_map(|rr| match rr.rdata {
            DecodedRdata::Opt {
                udp_payload,
                ext_rcode,
                version,
                flags,
            } => Some((udp_payload, ext_rcode, version, flags)),
            _ => None,
        })
    }
}

fn wire_name_to_string(wn: &WireName) -> String {
    let mut parts = Vec::with_capacity(wn.label_count());
    for i in 0..wn.label_count() {
        let lab = wn.label(i).expect("label index valid");
        parts.push(String::from_utf8_lossy(lab).into_owned());
    }
    parts.join(".")
}

fn decode_response(pkt: &[u8]) -> DecodedPacket {
    let header = DnsHeader::parse(pkt).expect("valid 12-byte response header");
    let mut cur = DNS_HEADER_LEN;
    let mut qname = None;
    let mut qtype = None;

    for i in 0..header.qdcount {
        let (wn, next) = WireName::decode_from_packet(pkt, cur).expect("valid question name");
        let qt = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let _qc = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        if i == 0 {
            qname = Some(wire_name_to_string(&wn));
            qtype = Some(RecordType(qt));
        }
        cur = next + 4;
    }

    let parse_section = |count: u16, cur: &mut usize| -> Vec<DecodedRr> {
        let mut out = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let owner_offset_was_qname_ptr =
                pkt.get(*cur..*cur + 2) == Some(&QNAME_COMPRESSION_PTR);
            let (owner_wn, after_owner) =
                WireName::decode_from_packet(pkt, *cur).expect("valid RR owner name");
            let rr_type = RecordType(u16::from_be_bytes([pkt[after_owner], pkt[after_owner + 1]]));
            let rr_class = u16::from_be_bytes([pkt[after_owner + 2], pkt[after_owner + 3]]);
            let ttl = u32::from_be_bytes([
                pkt[after_owner + 4],
                pkt[after_owner + 5],
                pkt[after_owner + 6],
                pkt[after_owner + 7],
            ]);
            let rdlen = usize::from(u16::from_be_bytes([
                pkt[after_owner + 8],
                pkt[after_owner + 9],
            ]));
            let rdata_start = after_owner + 10;
            let rdata_end = rdata_start + rdlen;
            let rdata_slice = &pkt[rdata_start..rdata_end];

            let rdata = match rr_type {
                RecordType::A => {
                    assert_eq!(rdlen, 4);
                    DecodedRdata::A(Ipv4Addr::new(
                        rdata_slice[0],
                        rdata_slice[1],
                        rdata_slice[2],
                        rdata_slice[3],
                    ))
                }
                RecordType::AAAA => {
                    assert_eq!(rdlen, 16);
                    let arr: [u8; 16] = rdata_slice.try_into().expect("16 bytes");
                    DecodedRdata::Aaaa(Ipv6Addr::from(arr))
                }
                RecordType::CNAME => {
                    let (target, end) =
                        WireName::decode_from_packet(pkt, rdata_start).expect("valid CNAME target");
                    assert_eq!(end, rdata_end);
                    DecodedRdata::Cname(wire_name_to_string(&target))
                }
                RecordType::PTR => {
                    let (target, end) =
                        WireName::decode_from_packet(pkt, rdata_start).expect("valid PTR target");
                    assert_eq!(end, rdata_end);
                    DecodedRdata::Ptr(wire_name_to_string(&target))
                }
                RecordType::TXT => {
                    let n = usize::from(rdata_slice[0]);
                    assert_eq!(n + 1, rdlen);
                    DecodedRdata::Txt(rdata_slice[1..1 + n].to_vec())
                }
                RecordType::HINFO => {
                    let l1 = usize::from(rdata_slice[0]);
                    let s1 = String::from_utf8_lossy(&rdata_slice[1..1 + l1]).into_owned();
                    let l2 = usize::from(rdata_slice[1 + l1]);
                    let s2 =
                        String::from_utf8_lossy(&rdata_slice[2 + l1..2 + l1 + l2]).into_owned();
                    DecodedRdata::Hinfo(s1, s2)
                }
                RecordType::SRV => {
                    let priority = u16::from_be_bytes([rdata_slice[0], rdata_slice[1]]);
                    let weight = u16::from_be_bytes([rdata_slice[2], rdata_slice[3]]);
                    let port = u16::from_be_bytes([rdata_slice[4], rdata_slice[5]]);
                    let (target, end) = WireName::decode_from_packet(pkt, rdata_start + 6)
                        .expect("valid SRV target");
                    assert_eq!(end, rdata_end);
                    DecodedRdata::Srv {
                        priority,
                        weight,
                        port,
                        target: wire_name_to_string(&target),
                        target_raw: rdata_slice[6..].to_vec(),
                    }
                }
                RecordType::SOA => {
                    let (mname, p1) =
                        WireName::decode_from_packet(pkt, rdata_start).expect("valid SOA mname");
                    let (rname, p2) =
                        WireName::decode_from_packet(pkt, p1).expect("valid SOA rname");
                    assert_eq!(p2 + 20, rdata_end);
                    let serial = u32::from_be_bytes(pkt[p2..p2 + 4].try_into().unwrap());
                    let refresh = u32::from_be_bytes(pkt[p2 + 4..p2 + 8].try_into().unwrap());
                    let retry = u32::from_be_bytes(pkt[p2 + 8..p2 + 12].try_into().unwrap());
                    let expire = u32::from_be_bytes(pkt[p2 + 12..p2 + 16].try_into().unwrap());
                    let minimum = u32::from_be_bytes(pkt[p2 + 16..p2 + 20].try_into().unwrap());
                    DecodedRdata::Soa {
                        mname: wire_name_to_string(&mname),
                        rname: wire_name_to_string(&rname),
                        serial,
                        refresh,
                        retry,
                        expire,
                        minimum,
                    }
                }
                RecordType::OPT => {
                    let [ext_rcode, version, f0, f1] = ttl.to_be_bytes();
                    DecodedRdata::Opt {
                        udp_payload: rr_class,
                        ext_rcode,
                        version,
                        flags: u16::from_be_bytes([f0, f1]),
                    }
                }
                _ => DecodedRdata::Raw(rdata_slice.to_vec()),
            };

            out.push(DecodedRr {
                owner: wire_name_to_string(&owner_wn),
                owner_offset_was_qname_ptr,
                rr_type,
                rr_class,
                ttl,
                rdata,
            });
            *cur = rdata_end;
        }
        out
    };

    let answers = parse_section(header.ancount, &mut cur);
    let authorities = parse_section(header.nscount, &mut cur);
    let additionals = parse_section(header.arcount, &mut cur);
    assert_eq!(cur, pkt.len(), "response must contain no trailing garbage");

    DecodedPacket {
        header,
        qname,
        qtype,
        answers,
        authorities,
        additionals,
    }
}

fn build_query(id: u16, name: &str, qtype: RecordType, edns: Option<u16>) -> Vec<u8> {
    let wn = WireName::from_dotted(name).expect("valid test qname");
    let mut buf = vec![0u8; 512];
    let n = encode_query(id, &wn, qtype, DnsClass::IN, edns, &mut buf).expect("encode query");
    buf.truncate(n);
    buf
}

fn resolve_decoded(
    catalog: &DnsCatalog,
    name: &str,
    qtype: RecordType,
    transport: Transport,
    edns: Option<u16>,
) -> (ResolveOutcome, DecodedPacket) {
    let q = build_query(0x4242, name, qtype, edns);
    let mut out = vec![
        0u8;
        match transport {
            Transport::Udp => MAX_EDNS_UDP_PAYLOAD,
            Transport::Tcp => MAX_TCP_MESSAGE_LEN,
        }
    ];
    let outcome = catalog.resolve_packet(&q, transport, MAX_EDNS_UDP_PAYLOAD_U16, false, &mut out);
    let ResolveOutcome::Responded { len, .. } = outcome else {
        panic!("expected Responded for {name} {qtype:?}, got {outcome:?}");
    };
    let decoded = decode_response(&out[..len]);
    assert_eq!(decoded.header.id, 0x4242);
    assert_eq!(decoded.qtype, Some(qtype));
    assert!(decoded.header.is_response());
    (outcome, decoded)
}

fn sample_catalog() -> DnsCatalog {
    let mut b = CatalogBuilder::new();
    // Dual-stack ClusterIP service with named TCP + UDP ports.
    b.add_service(ServiceRecord::cluster_ip(
        "default",
        "web",
        vec![
            IpAddr::V4(Ipv4Addr::new(10, 96, 0, 10)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x10, 0x96, 0, 0, 0, 0, 0x10)),
        ],
        vec![
            ServicePort::new("http", PortProtocol::Tcp, 80),
            ServicePort::new("metrics", PortProtocol::Udp, 9090),
        ],
    ));
    // IPv4-only ClusterIP service (for NODATA AAAA test).
    b.add_service(ServiceRecord::cluster_ip(
        "kube-system",
        "kube-dns",
        vec![IpAddr::V4(Ipv4Addr::new(10, 96, 0, 10))],
        vec![
            ServicePort::new("dns", PortProtocol::Udp, 53),
            ServicePort::new("dns-tcp", PortProtocol::Tcp, 53),
        ],
    ));
    // Headless StatefulSet service with ready + unready + dual-stack + unnamed-host endpoints.
    let mut ep_override = EndpointRecord::ready(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 12)));
    ep_override.ports = vec![ServicePort::new("pg", PortProtocol::Tcp, 15432)];
    let mut ep_unready =
        EndpointRecord::with_hostname(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 99)), "db-unready");
    ep_unready.ready = false;
    b.add_service(ServiceRecord::headless(
        "prod",
        "db",
        vec![
            EndpointRecord::with_hostname(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 10)), "db-0"),
            EndpointRecord::with_hostname(
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0x244, 0, 0, 0, 0, 0, 0x10)),
                "db-0",
            ),
            EndpointRecord::with_hostname(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 11)), "db-1"),
            ep_override,
            ep_unready,
        ],
        vec![ServicePort::new("pg", PortProtocol::Tcp, 5432)],
    ));
    // Headless service with publishNotReadyAddresses = true.
    let mut ep_not_ready_pub =
        EndpointRecord::with_hostname(IpAddr::V4(Ipv4Addr::new(10, 244, 2, 1)), "init-0");
    ep_not_ready_pub.ready = false;
    b.add_service(ServiceRecord {
        namespace: "prod".to_owned(),
        name: "bootstrap".to_owned(),
        kind: ServiceKind::Headless {
            endpoints: vec![ep_not_ready_pub],
            publish_not_ready_addresses: true,
        },
        ports: vec![ServicePort::new("peer", PortProtocol::Tcp, 2380)],
    });
    // Empty headless service (0 ready endpoints -> NXDOMAIN + SOA per K8s DNS 1.1.0 §2.4.1).
    b.add_service(ServiceRecord::headless("prod", "empty", vec![], vec![]));
    // ExternalName service -> CNAME to external host.
    b.add_service(ServiceRecord::external_name(
        "default",
        "ext-api",
        "api.partner.example.com",
    ));
    // ExternalName service -> internal CNAME chaining to ClusterIP service.
    b.add_service(ServiceRecord::external_name(
        "prod",
        "web-alias",
        "web.default.svc.cluster.local",
    ));
    // Registered pods (IPv4 + IPv6) for reverse PTR and verified lookups.
    b.add_pod(PodRecord::new(
        "default",
        IpAddr::V4(Ipv4Addr::new(10, 244, 1, 55)),
    ));
    b.add_pod(PodRecord {
        namespace: "prod".to_owned(),
        ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42)),
        hostname: Some("worker-7".to_owned()),
        subdomain: Some("workers".to_owned()),
    });
    b.build().expect("sample catalog builds cleanly")
}

// ============================================================================
// 1. Kubernetes DNS 1.1.0 Conformance Tests
// ============================================================================

#[test]
fn k8s_dns_cluster_ip_dual_stack_and_case_preservation() {
    let cat = sample_catalog();

    // Mixed-case query must resolve case-insensitively AND echo original QNAME case.
    let (_, resp_a) = resolve_decoded(
        &cat,
        "WeB.DeFaUlT.SvC.ClUsTeR.LoCaL",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(resp_a.full_rcode(), Rcode::NOERROR);
    assert!(resp_a.header.aa());
    assert_eq!(
        resp_a.qname.as_deref(),
        Some("WeB.DeFaUlT.SvC.ClUsTeR.LoCaL")
    );
    assert_eq!(resp_a.answers.len(), 1);
    assert!(
        resp_a.answers[0].owner_offset_was_qname_ptr,
        "answer owner must use 0xC0 0x0C QNAME compression pointer"
    );
    assert_eq!(
        resp_a.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 96, 0, 10))
    );

    let (_, resp_aaaa) = resolve_decoded(
        &cat,
        "web.default.svc.cluster.local",
        RecordType::AAAA,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(resp_aaaa.full_rcode(), Rcode::NOERROR);
    assert_eq!(resp_aaaa.answers.len(), 1);
    assert_eq!(
        resp_aaaa.answers[0].rdata,
        DecodedRdata::Aaaa(Ipv6Addr::new(0xfd00, 0x10, 0x96, 0, 0, 0, 0, 0x10))
    );
}

#[test]
fn k8s_dns_headless_statefulset_and_publish_not_ready() {
    let cat = sample_catalog();

    // Service A returns only ready IPv4 endpoints (excludes db-unready 10.244.0.99).
    let (_, resp_a) = resolve_decoded(
        &cat,
        "db.prod.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(resp_a.full_rcode(), Rcode::NOERROR);
    let ips: Vec<Ipv4Addr> = resp_a
        .answers
        .iter()
        .filter_map(|rr| match rr.rdata {
            DecodedRdata::A(ip) => Some(ip),
            _ => None,
        })
        .collect();
    assert_eq!(
        ips,
        vec![
            Ipv4Addr::new(10, 244, 0, 10),
            Ipv4Addr::new(10, 244, 0, 11),
            Ipv4Addr::new(10, 244, 0, 12),
        ]
    );

    // Dual-stack StatefulSet pod `db-0.db.prod.svc.cluster.local` resolves both A and AAAA.
    let (_, host_a) = resolve_decoded(
        &cat,
        "db-0.db.prod.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(host_a.answers.len(), 1);
    assert_eq!(
        host_a.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 244, 0, 10))
    );
    let (_, host_aaaa) = resolve_decoded(
        &cat,
        "DB-0.db.prod.svc.cluster.local",
        RecordType::AAAA,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(host_aaaa.answers.len(), 1);
    assert_eq!(
        host_aaaa.answers[0].rdata,
        DecodedRdata::Aaaa(Ipv6Addr::new(0xfd00, 0x244, 0, 0, 0, 0, 0, 0x10))
    );

    // Synthesized dashed-IP hostname for endpoint without explicit hostname.
    let (_, synth_a) = resolve_decoded(
        &cat,
        "10-244-0-12.db.prod.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(synth_a.answers.len(), 1);
    assert_eq!(
        synth_a.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 244, 0, 12))
    );

    // Unready endpoint on normal headless service -> NXDOMAIN.
    let (_, unready) = resolve_decoded(
        &cat,
        "db-unready.db.prod.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(unready.full_rcode(), Rcode::NXDOMAIN);

    // publishNotReadyAddresses=true includes unready endpoint!
    let (_, pub_nr) = resolve_decoded(
        &cat,
        "init-0.bootstrap.prod.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(pub_nr.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        pub_nr.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 244, 2, 1))
    );
}

#[test]
fn k8s_dns_srv_cluster_ip_and_headless_uncompressed_target_rfc2782() {
    let cat = sample_catalog();

    // ClusterIP SRV.
    let q = build_query(
        0x1001,
        "_http._tcp.web.default.svc.cluster.local",
        RecordType::SRV,
        Some(1232),
    );
    let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];
    let ResolveOutcome::Responded { len, rcode, .. } =
        cat.resolve_packet(&q, Transport::Udp, 1232, false, &mut out)
    else {
        panic!("expected Responded");
    };
    assert_eq!(rcode, Rcode::NOERROR);
    let resp = decode_response(&out[..len]);
    assert_eq!(resp.answers.len(), 1);
    assert!(
        resp.answers[0].owner_offset_was_qname_ptr,
        "SRV owner name should still use 0xC0 0x0C QNAME compression pointer"
    );
    let expected_target_wire = WireName::from_dotted("web.default.svc.cluster.local")
        .unwrap()
        .wire_bytes()
        .to_vec();
    assert_eq!(
        resp.answers[0].rdata,
        DecodedRdata::Srv {
            priority: 0,
            weight: 100,
            port: 80,
            target: "web.default.svc.cluster.local".to_owned(),
            target_raw: expected_target_wire,
        },
        "RFC 2782: SRV Target RDATA field MUST be written uncompressed"
    );

    // Headless SRV: deduplicates dual-stack db-0, applies endpoint port override 15432 on 10-244-0-12,
    // and encodes every SRV Target completely uncompressed per RFC 2782.
    let (_, hl_srv) = resolve_decoded(
        &cat,
        "_pg._tcp.db.prod.svc.cluster.local",
        RecordType::SRV,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(hl_srv.full_rcode(), Rcode::NOERROR);
    assert_eq!(hl_srv.answers.len(), 3);
    let mut targets: Vec<(u16, String)> = Vec::new();
    for rr in &hl_srv.answers {
        assert!(rr.owner_offset_was_qname_ptr);
        let DecodedRdata::Srv {
            port,
            target,
            target_raw,
            ..
        } = &rr.rdata
        else {
            panic!("expected SRV");
        };
        let expected_raw = WireName::from_dotted(target).unwrap().wire_bytes().to_vec();
        assert_eq!(
            target_raw, &expected_raw,
            "RFC 2782: headless SRV target `{target}` must be encoded uncompressed"
        );
        targets.push((*port, target.clone()));
    }
    assert_eq!(
        targets,
        vec![
            (5432, "db-0.db.prod.svc.cluster.local".to_owned()),
            (5432, "db-1.db.prod.svc.cluster.local".to_owned()),
            (15432, "10-244-0-12.db.prod.svc.cluster.local".to_owned()),
        ]
    );
}

#[test]
fn k8s_dns_external_name_and_internal_cname_chase() {
    let cat = sample_catalog();

    // External target returns CNAME for both CNAME and A queries.
    let (_, resp_c) = resolve_decoded(
        &cat,
        "ext-api.default.svc.cluster.local",
        RecordType::CNAME,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(resp_c.full_rcode(), Rcode::NOERROR);
    assert_eq!(resp_c.answers.len(), 1);
    assert_eq!(
        resp_c.answers[0].rdata,
        DecodedRdata::Cname("api.partner.example.com".to_owned())
    );

    let (_, resp_a) = resolve_decoded(
        &cat,
        "ext-api.default.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(resp_a.full_rcode(), Rcode::NOERROR);
    assert_eq!(resp_a.answers.len(), 1);
    assert_eq!(
        resp_a.answers[0].rdata,
        DecodedRdata::Cname("api.partner.example.com".to_owned())
    );

    // Internal CNAME chase returns CNAME + target A record.
    let (_, chased) = resolve_decoded(
        &cat,
        "web-alias.prod.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(chased.full_rcode(), Rcode::NOERROR);
    assert_eq!(chased.answers.len(), 2);
    assert_eq!(
        chased.answers[0].rdata,
        DecodedRdata::Cname("web.default.svc.cluster.local".to_owned())
    );
    assert_eq!(
        chased.answers[1].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 96, 0, 10))
    );
}

#[test]
fn k8s_dns_pod_records_insecure_and_verified() {
    let cat = sample_catalog();

    // IPv4 pod record.
    let (_, p4) = resolve_decoded(
        &cat,
        "10-244-9-88.myns.pod.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(p4.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        p4.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 244, 9, 88))
    );

    // Opposite family on valid IPv4 pod -> NOERROR NODATA + SOA!
    let (out_nodata, p4_aaaa) = resolve_decoded(
        &cat,
        "10-244-9-88.myns.pod.cluster.local",
        RecordType::AAAA,
        Transport::Udp,
        Some(1232),
    );
    assert!(out_nodata.is_nodata());
    assert_eq!(p4_aaaa.full_rcode(), Rcode::NOERROR);
    assert!(p4_aaaa.answers.is_empty());
    assert_eq!(p4_aaaa.authorities.len(), 1);

    // IPv6 dashed pod record.
    let (_, p6) = resolve_decoded(
        &cat,
        "2001-db8--1.default.pod.cluster.local",
        RecordType::AAAA,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(p6.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        p6.answers[0].rdata,
        DecodedRdata::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
    );

    // Verified mode rejects unregistered pod IPs with NXDOMAIN.
    let mut vb = CatalogBuilder::with_config(CatalogConfig {
        pod_lookup_mode: PodLookupMode::Verified,
        ..CatalogConfig::default()
    });
    vb.add_pod(PodRecord::new(
        "default",
        IpAddr::V4(Ipv4Addr::new(10, 244, 1, 2)),
    ));
    let vcat = vb.build().unwrap();
    let (_, ok) = resolve_decoded(
        &vcat,
        "10-244-1-2.default.pod.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(ok.full_rcode(), Rcode::NOERROR);
    assert_eq!(ok.answers.len(), 1);

    let (_, miss) = resolve_decoded(
        &vcat,
        "10-244-1-3.default.pod.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(miss.full_rcode(), Rcode::NXDOMAIN);
}

#[test]
fn k8s_dns_reverse_ptr_v4_and_v6() {
    let cat = sample_catalog();

    // ClusterIP IPv4 PTR (shared IP 10.96.0.10 returns both web and kube-dns PTRs).
    let (_, ptr4) = resolve_decoded(
        &cat,
        "10.0.96.10.in-addr.arpa",
        RecordType::PTR,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(ptr4.full_rcode(), Rcode::NOERROR);
    let ptrs: Vec<String> = ptr4
        .answers
        .iter()
        .filter_map(|rr| match &rr.rdata {
            DecodedRdata::Ptr(p) => Some(p.clone()),
            _ => None,
        })
        .collect();
    assert!(ptrs.contains(&"web.default.svc.cluster.local".to_owned()));
    assert!(ptrs.contains(&"kube-dns.kube-system.svc.cluster.local".to_owned()));

    // Registered Pod IPv4 PTR.
    let (_, pod_ptr4) = resolve_decoded(
        &cat,
        "55.1.244.10.in-addr.arpa",
        RecordType::PTR,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(
        pod_ptr4.answers[0].rdata,
        DecodedRdata::Ptr("10-244-1-55.default.pod.cluster.local".to_owned())
    );

    // Registered Pod IPv6 PTR with hostname+subdomain -> `<hostname>.<subdomain>.<ns>.svc.<domain>`.
    let (_, pod_ptr6) = resolve_decoded(
        &cat,
        "2.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
        RecordType::PTR,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(pod_ptr6.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        pod_ptr6.answers[0].rdata,
        DecodedRdata::Ptr("worker-7.workers.prod.svc.cluster.local".to_owned())
    );

    // Unmatched reverse IP -> ResolveOutcome::Upstream!
    let q_ext_ptr = build_query(0x5555, "8.8.8.8.in-addr.arpa", RecordType::PTR, Some(1232));
    let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];
    assert_eq!(
        cat.resolve_packet(&q_ext_ptr, Transport::Udp, 1232, false, &mut out),
        ResolveOutcome::Upstream
    );

    // Direct parser unit checks.
    assert_eq!(
        parse_dashed_pod_ip(b"10-0-0-1"),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    assert_eq!(parse_dashed_pod_ip(b"01-0-0-1"), None);
    let rev_wn = WireName::from_dotted("1.0.0.127.in-addr.arpa").unwrap();
    assert_eq!(
        parse_reverse_arpa(&rev_wn),
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
}

#[test]
fn k8s_dns_version_txt_soa_any_and_nxdomain_vs_nodata() {
    let cat = sample_catalog();

    // dns-version.cluster.local TXT -> "1.1.0".
    let (_, ver) = resolve_decoded(
        &cat,
        "dns-version.cluster.local",
        RecordType::TXT,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(ver.full_rcode(), Rcode::NOERROR);
    assert_eq!(ver.answers.len(), 1);
    assert_eq!(ver.answers[0].rdata, DecodedRdata::Txt(b"1.1.0".to_vec()));

    // dns-version.cluster.local A -> NOERROR NODATA + SOA.
    let (out_v, ver_a) = resolve_decoded(
        &cat,
        "dns-version.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert!(out_v.is_nodata());
    assert_eq!(ver_a.full_rcode(), Rcode::NOERROR);
    assert!(ver_a.answers.is_empty());
    assert_eq!(ver_a.authorities.len(), 1);

    // Zone apex SOA.
    let (_, apex_soa) = resolve_decoded(
        &cat,
        "cluster.local",
        RecordType::SOA,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(apex_soa.full_rcode(), Rcode::NOERROR);
    assert_eq!(apex_soa.answers.len(), 1);
    assert!(matches!(
        &apex_soa.answers[0].rdata,
        DecodedRdata::Soa { mname, rname, minimum: 30, .. }
            if mname == "ns.dns.cluster.local" && rname == "hostmaster.cluster.local"
    ));

    // RFC 8482 ANY response on existing service -> HINFO "RFC8482" "".
    let (_, any_ok) = resolve_decoded(
        &cat,
        "web.default.svc.cluster.local",
        RecordType::ANY,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(any_ok.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        any_ok.answers[0].rdata,
        DecodedRdata::Hinfo("RFC8482".to_owned(), String::new())
    );

    // Classic NODATA cases: IPv4-only ClusterIP queried for AAAA, IPv4-only headless service
    // queried for AAAA (opposite family), existing SRV name queried for A, empty non-terminals.
    for (name, qtype) in [
        ("kube-dns.kube-system.svc.cluster.local", RecordType::AAAA),
        ("bootstrap.prod.svc.cluster.local", RecordType::AAAA),
        ("_http._tcp.web.default.svc.cluster.local", RecordType::A),
        ("_tcp.web.default.svc.cluster.local", RecordType::A),
        ("default.svc.cluster.local", RecordType::A),
        ("svc.cluster.local", RecordType::A),
    ] {
        let (outcome, resp) = resolve_decoded(&cat, name, qtype, Transport::Udp, Some(1232));
        assert!(outcome.is_nodata(), "expected NODATA for {name} {qtype:?}");
        assert_eq!(resp.full_rcode(), Rcode::NOERROR);
        assert!(resp.answers.is_empty());
        assert_eq!(resp.authorities.len(), 1);
        assert!(matches!(
            resp.authorities[0].rdata,
            DecodedRdata::Soa { .. }
        ));
    }

    // Classic NXDOMAIN cases including empty headless Service (K8s DNS 1.1.0 §2.4.1)
    // and ndots:5 search probes!
    for (name, qtype) in [
        ("empty.prod.svc.cluster.local", RecordType::A),
        ("empty.prod.svc.cluster.local", RecordType::AAAA),
        ("missing.default.svc.cluster.local", RecordType::A),
        ("example.com.default.svc.cluster.local", RecordType::A),
        ("api.github.com.default.svc.cluster.local", RecordType::A),
        ("a.b.c.d.default.svc.cluster.local", RecordType::A),
        ("_unknown._tcp.web.default.svc.cluster.local", RecordType::A),
        ("ghost.db.prod.svc.cluster.local", RecordType::A),
        ("not-an-ip.default.pod.cluster.local", RecordType::A),
    ] {
        let (outcome, resp) = resolve_decoded(&cat, name, qtype, Transport::Udp, Some(1232));
        assert!(!outcome.is_nodata());
        assert_eq!(
            resp.full_rcode(),
            Rcode::NXDOMAIN,
            "expected NXDOMAIN for {name} {qtype:?}"
        );
        assert!(resp.answers.is_empty());
        assert_eq!(resp.authorities.len(), 1);
        assert!(matches!(
            resp.authorities[0].rdata,
            DecodedRdata::Soa { .. }
        ));
    }
}

#[test]
fn k8s_dns_custom_cluster_domain() {
    let mut b = CatalogBuilder::with_config(CatalogConfig {
        cluster_domain: "corp.internal.k8s".to_owned(),
        ..CatalogConfig::default()
    });
    b.add_service(ServiceRecord::cluster_ip(
        "app",
        "api",
        vec![IpAddr::V4(Ipv4Addr::new(10, 100, 1, 1))],
        vec![],
    ));
    let cat = b.build().unwrap();

    let (_, resp) = resolve_decoded(
        &cat,
        "api.app.svc.corp.internal.k8s",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(resp.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        resp.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 100, 1, 1))
    );

    // Default `cluster.local` is external when custom domain is configured.
    let q = build_query(1, "api.app.svc.cluster.local", RecordType::A, Some(1232));
    let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];
    assert_eq!(
        cat.resolve_packet(&q, Transport::Udp, 1232, false, &mut out),
        ResolveOutcome::Upstream
    );
}

// ============================================================================
// 2. Wire Edge Cases, EDNS0 & Truncation (TC=1 -> TCP full retry)
// ============================================================================

#[test]
fn wire_malformed_loops_badvers_and_edns_clamping() {
    let cat = sample_catalog();
    let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];

    // 1. Truncated header (< 12 B) -> Drop.
    assert_eq!(
        cat.resolve_packet(&[0u8; 11], Transport::Udp, 1232, false, &mut out),
        ResolveOutcome::Drop
    );

    // 2. Packet with QR=1 (response) -> Drop.
    let mut qr1 = [0u8; 12];
    qr1[2] = 0x80;
    assert_eq!(
        cat.resolve_packet(&qr1, Transport::Udp, 1232, false, &mut out),
        ResolveOutcome::Drop
    );

    // 3. Self-loop compression pointer at offset 12 -> FORMERR.
    let self_loop: [u8; 18] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1,
    ];
    let ResolveOutcome::Responded { len, rcode, .. } =
        cat.resolve_packet(&self_loop, Transport::Udp, 1232, false, &mut out)
    else {
        panic!("expected FORMERR");
    };
    assert_eq!(rcode, Rcode::FORMERR);
    assert_eq!(decode_response(&out[..len]).full_rcode(), Rcode::FORMERR);

    // 4. Two-node compression pointer cycle (offset 12 -> 14, offset 14 -> 12) -> FORMERR.
    let cycle: [u8; 20] = [
        0x12, 0x35, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0x0E, 0xC0, 0x0C, 0, 1, 0, 1,
    ];
    let ResolveOutcome::Responded { rcode, .. } =
        cat.resolve_packet(&cycle, Transport::Udp, 1232, false, &mut out)
    else {
        panic!("expected FORMERR");
    };
    assert_eq!(rcode, Rcode::FORMERR);

    // 5. Invalid reserved label bits (0x40 / 0x80) -> FORMERR.
    let bad_label: [u8; 18] = [
        0x12, 0x36, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x41, b'a', 0x00, 0, 1, 0,
    ];
    let ResolveOutcome::Responded { rcode, .. } =
        cat.resolve_packet(&bad_label, Transport::Udp, 1232, false, &mut out)
    else {
        panic!("expected FORMERR");
    };
    assert_eq!(rcode, Rcode::FORMERR);

    // 6. Name > 255 wire bytes -> FORMERR (5 labels of 60 bytes = 305 bytes).
    let mut overlong = vec![0x12, 0x37, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for _ in 0..5 {
        overlong.push(60);
        overlong.extend_from_slice(&[b'a'; 60]);
    }
    overlong.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    let ResolveOutcome::Responded { rcode, .. } =
        cat.resolve_packet(&overlong, Transport::Udp, 1232, false, &mut out)
    else {
        panic!("expected FORMERR");
    };
    assert_eq!(rcode, Rcode::FORMERR);

    // 7. Non-QUERY opcode (UPDATE = 5) -> NOTIMP.
    let update: [u8; 12] = [0x12, 0x38, 0x28, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    let ResolveOutcome::Responded { rcode, .. } =
        cat.resolve_packet(&update, Transport::Udp, 1232, false, &mut out)
    else {
        panic!("expected NOTIMP");
    };
    assert_eq!(rcode, Rcode::NOTIMP);

    // 8. EDNS0 version != 0 -> BADVERS (extended RCODE 16, OPT echoed with version 0).
    let mut badvers = build_query(
        0x1239,
        "web.default.svc.cluster.local",
        RecordType::A,
        Some(4096),
    );
    let ver_pos = badvers.len() - 5;
    badvers[ver_pos] = 2; // EDNS version 2
    let ResolveOutcome::Responded { len, rcode, .. } =
        cat.resolve_packet(&badvers, Transport::Udp, 1232, false, &mut out)
    else {
        panic!("expected BADVERS");
    };
    assert_eq!(rcode, Rcode::BADVERS);
    let dec = decode_response(&out[..len]);
    assert_eq!(dec.full_rcode(), Rcode::BADVERS);
    assert_eq!(
        dec.header.qdcount, 1,
        "BADVERS must preserve valid Question"
    );
    assert_eq!(dec.qname.as_deref(), Some("web.default.svc.cluster.local"));
    assert_eq!(dec.qtype, Some(RecordType::A));
    assert_eq!(dec.opt_record(), Some((1232, 1, 0, 0)));

    // 9. EDNS0 client asks 4096 -> server advertises 1232 cap!
    let (_, edns_ok) = resolve_decoded(
        &cat,
        "web.default.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(4096),
    );
    assert_eq!(edns_ok.opt_record(), Some((1232, 0, 0, 0)));
}

#[test]
fn large_headless_truncation_udp_and_full_tcp() {
    let mut b = CatalogBuilder::new();
    let eps: Vec<EndpointRecord> = (0u8..100u8)
        .map(|i| {
            EndpointRecord::with_hostname(
                IpAddr::V4(Ipv4Addr::new(10, 244, 0, i + 1)),
                format!("pod-{i}"),
            )
        })
        .collect();
    b.add_service(ServiceRecord::headless("scale", "fleet", eps, vec![]));
    let cat = b.build().unwrap();

    // Legacy UDP (no EDNS0): capped at <= 512 B with TC = 1.
    let (out_legacy, dec_legacy) = resolve_decoded(
        &cat,
        "fleet.scale.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        None,
    );
    assert!(out_legacy.is_truncated());
    assert!(dec_legacy.header.tc());
    if let ResolveOutcome::Responded { len, .. } = out_legacy {
        assert!(len <= MAX_UDP_PAYLOAD_LEGACY);
    }
    assert!(!dec_legacy.answers.is_empty());
    assert!(dec_legacy.answers.len() < 100);

    // EDNS0 UDP (client advertises 4096): server clamps to <= 1232 B with TC = 1 + OPT RR.
    let (out_edns, dec_edns) = resolve_decoded(
        &cat,
        "fleet.scale.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(4096),
    );
    assert!(out_edns.is_truncated());
    assert!(dec_edns.header.tc());
    if let ResolveOutcome::Responded { len, .. } = out_edns {
        assert!(len <= MAX_EDNS_UDP_PAYLOAD);
        assert!(len > MAX_UDP_PAYLOAD_LEGACY + EDNS_OPT_RR_LEN);
    }
    assert_eq!(dec_edns.opt_record(), Some((1232, 0, 0, 0)));
    assert!(dec_edns.answers.len() > dec_legacy.answers.len());
    assert!(dec_edns.answers.len() < 100);

    // TCP: TC = 0 and ALL 100 A records returned!
    let (out_tcp, dec_tcp) = resolve_decoded(
        &cat,
        "fleet.scale.svc.cluster.local",
        RecordType::A,
        Transport::Tcp,
        Some(4096),
    );
    assert!(!out_tcp.is_truncated());
    assert!(!dec_tcp.header.tc());
    assert_eq!(dec_tcp.answers.len(), 100);
}

// ============================================================================
// 3. Live Loopback UDP + TCP Server, Batching, Hot-Swap & Upstream Forwarding
// ============================================================================

fn udp_exchange(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.send_to(query, server).unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).unwrap();
    buf.truncate(n);
    buf
}

fn tcp_exchange(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(server).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let len_u16 = u16::try_from(query.len()).unwrap();
    stream.write_all(&len_u16.to_be_bytes()).unwrap();
    stream.write_all(query).unwrap();

    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).unwrap();
    let resp_len = usize::from(u16::from_be_bytes(hdr));
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).unwrap();
    resp
}

#[test]
fn live_udp_batch_tcp_retry_and_catalog_hot_swap() {
    let mut b = CatalogBuilder::new();
    let eps: Vec<EndpointRecord> = (0u8..100u8)
        .map(|i| {
            EndpointRecord::with_hostname(
                IpAddr::V4(Ipv4Addr::new(10, 244, 5, i + 1)),
                format!("n-{i}"),
            )
        })
        .collect();
    b.add_service(ServiceRecord::headless("scale", "big", eps, vec![]));
    b.add_service(ServiceRecord::cluster_ip(
        "default",
        "svc-v1",
        vec![IpAddr::V4(Ipv4Addr::new(10, 96, 1, 1))],
        vec![],
    ));
    let cat1 = Arc::new(b.build().unwrap());

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.tcp_bind = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    let server = DnsServer::start(cfg, cat1).expect("start dns server");
    let udp_addr = server.udp_local_addr();
    let tcp_addr = server.tcp_local_addr().expect("tcp enabled");

    // 1. Burst 48 UDP queries on one client socket to exercise recvmmsg/sendmmsg batching.
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for i in 0u16..48u16 {
        let q = build_query(
            0x2000 + i,
            "svc-v1.default.svc.cluster.local",
            RecordType::A,
            Some(1232),
        );
        client.send_to(&q, udp_addr).unwrap();
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut rx = [0u8; 2048];
    for _ in 0..48 {
        let (n, _) = client.recv_from(&mut rx).unwrap();
        let dec = decode_response(&rx[..n]);
        assert_eq!(dec.full_rcode(), Rcode::NOERROR);
        assert_eq!(
            dec.answers[0].rdata,
            DecodedRdata::A(Ipv4Addr::new(10, 96, 1, 1))
        );
        seen_ids.insert(dec.header.id);
    }
    assert_eq!(seen_ids.len(), 48);

    // 2. Large headless service: UDP returns TC=1 (<= 1232 B), TCP retry returns all 100 A records!
    let q_big = build_query(
        0x7777,
        "big.scale.svc.cluster.local",
        RecordType::A,
        Some(4096),
    );
    let udp_resp = udp_exchange(udp_addr, &q_big);
    assert!(udp_resp.len() <= MAX_EDNS_UDP_PAYLOAD);
    let dec_udp = decode_response(&udp_resp);
    assert!(dec_udp.header.tc(), "UDP response must set TC=1");
    assert!(dec_udp.answers.len() < 100);

    let tcp_resp = tcp_exchange(tcp_addr, &q_big);
    let dec_tcp = decode_response(&tcp_resp);
    assert!(!dec_tcp.header.tc(), "TCP retry must have TC=0");
    assert_eq!(dec_tcp.answers.len(), 100);

    // 3. No upstream configured -> external query returns REFUSED cleanly.
    let q_ext = build_query(0x8888, "example.com", RecordType::A, Some(1232));
    let dec_refused = decode_response(&udp_exchange(udp_addr, &q_ext));
    assert_eq!(dec_refused.full_rcode(), Rcode::REFUSED);

    // 4. Atomic live catalog hot-swap: `svc-v2` goes from NXDOMAIN -> NOERROR immediately!
    let q_v2 = build_query(
        0x9001,
        "svc-v2.default.svc.cluster.local",
        RecordType::A,
        Some(1232),
    );
    assert_eq!(
        decode_response(&udp_exchange(udp_addr, &q_v2)).full_rcode(),
        Rcode::NXDOMAIN
    );

    let mut b2 = CatalogBuilder::new();
    b2.add_service(ServiceRecord::cluster_ip(
        "default",
        "svc-v2",
        vec![IpAddr::V4(Ipv4Addr::new(10, 96, 2, 2))],
        vec![],
    ));
    server.swap_catalog(Arc::new(b2.build().unwrap()));

    let dec_v2 = decode_response(&udp_exchange(udp_addr, &q_v2));
    assert_eq!(dec_v2.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        dec_v2.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 96, 2, 2))
    );

    let snap = server.stats().snapshot();
    assert!(snap.udp_queries >= 51);
    assert_eq!(snap.tcp_queries, 1);
    assert!(snap.truncated >= 1);
    assert!(snap.nxdomain >= 1);

    server.shutdown();
}

/// Binds a loopback UDP socket and TCP listener on the exact same port for mock
/// dual-transport upstream tests.
fn bind_dual_transport_mock() -> (UdpSocket, TcpListener, SocketAddr) {
    for _ in 0..32 {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        if let Ok(udp) = UdpSocket::bind(addr) {
            return (udp, tcp, addr);
        }
    }
    panic!("failed to bind matching UDP + TCP loopback port");
}

#[test]
fn live_udp_and_tcp_upstream_forwarding_remaps_txid() {
    // Launch a mock UDP + TCP upstream on the same address that answers
    // `www.ext.svc.example` with 203.0.113.7 and verifies forwarded txids differ
    // from the original client txid 0xBEEF on BOTH UDP and TCP.
    let (upstream_udp, upstream_tcp, upstream_addr) = bind_dual_transport_mock();
    upstream_udp
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    upstream_tcp.set_nonblocking(true).unwrap();

    let stop_mock = Arc::new(AtomicBool::new(false));
    let seen_udp_remapped = Arc::new(AtomicBool::new(false));
    let seen_tcp_remapped = Arc::new(AtomicBool::new(false));

    let mock_stop = Arc::clone(&stop_mock);
    let mock_udp_seen = Arc::clone(&seen_udp_remapped);
    let mock_tcp_seen = Arc::clone(&seen_tcp_remapped);
    let mock_thread = thread::Builder::new()
        .name("mock-upstream".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut mock_cat_b = CatalogBuilder::with_config(CatalogConfig {
                cluster_domain: "example".to_owned(),
                ..CatalogConfig::default()
            });
            mock_cat_b.add_service(ServiceRecord::cluster_ip(
                "ext",
                "www",
                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
                vec![],
            ));
            let mock_cat = mock_cat_b.build().unwrap();
            let mut rx = [0u8; 2048];
            let mut tx = [0u8; 2048];
            while !mock_stop.load(Ordering::Acquire) {
                if let Ok((n, peer)) = upstream_udp.recv_from(&mut rx) {
                    if n >= DNS_HEADER_LEN {
                        let req_id = u16::from_be_bytes([rx[0], rx[1]]);
                        if req_id != 0xBEEF {
                            mock_udp_seen.store(true, Ordering::Release);
                        }
                        if let ResolveOutcome::Responded { len, .. } =
                            mock_cat.resolve_packet(&rx[..n], Transport::Udp, 1232, true, &mut tx)
                        {
                            drop(upstream_udp.send_to(&tx[..len], peer));
                        }
                    }
                }
                if let Ok((mut stream, _)) = upstream_tcp.accept() {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut len_hdr = [0u8; 2];
                    if stream.read_exact(&mut len_hdr).is_ok() {
                        let req_len = usize::from(u16::from_be_bytes(len_hdr));
                        if req_len >= DNS_HEADER_LEN
                            && req_len <= rx.len()
                            && stream.read_exact(&mut rx[..req_len]).is_ok()
                        {
                            let req_id = u16::from_be_bytes([rx[0], rx[1]]);
                            if req_id != 0xBEEF {
                                mock_tcp_seen.store(true, Ordering::Release);
                            }
                            if let ResolveOutcome::Responded { len, .. } = mock_cat.resolve_packet(
                                &rx[..req_len],
                                Transport::Tcp,
                                1232,
                                true,
                                &mut tx,
                            ) {
                                let out_len = u16::try_from(len).unwrap().to_be_bytes();
                                drop(stream.write_all(&out_len));
                                drop(stream.write_all(&tx[..len]));
                            }
                        }
                    }
                }
            }
        })
        .unwrap();

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.tcp_bind = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![upstream_addr];
    cfg.upstream_timeout = Duration::from_secs(1);

    let server = DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).unwrap();
    let q = build_query(0xBEEF, "www.ext.svc.example", RecordType::A, Some(1232));

    // UDP upstream forward preserves client txid 0xBEEF while remapping upstream txid.
    let udp_resp = decode_response(&udp_exchange(server.udp_local_addr(), &q));
    assert_eq!(udp_resp.header.id, 0xBEEF);
    assert_eq!(udp_resp.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        udp_resp.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(203, 0, 113, 7))
    );
    assert!(seen_udp_remapped.load(Ordering::Acquire));

    // TCP upstream forward forwards over upstream TCP and remaps txid too (RFC 5625 §4.4.1).
    let tcp_resp = decode_response(&tcp_exchange(server.tcp_local_addr().unwrap(), &q));
    assert_eq!(tcp_resp.header.id, 0xBEEF);
    assert_eq!(tcp_resp.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        tcp_resp.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(203, 0, 113, 7))
    );
    assert!(seen_tcp_remapped.load(Ordering::Acquire));

    assert_eq!(server.stats().snapshot().upstream_forwarded, 2);
    server.shutdown();
    stop_mock.store(true, Ordering::Release);
    drop(mock_thread.join());
}

// ============================================================================
// 4. Astra 6.2 R1 P1 & P2 Regression Tests
// ============================================================================

#[test]
fn p1_1_two_headless_services_sharing_dual_stack_pod() {
    let shared_v4 = IpAddr::V4(Ipv4Addr::new(10, 244, 7, 7));
    let shared_v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x244, 0, 0, 0, 0, 0, 7));

    let mut b = CatalogBuilder::new();
    // Service A selects the shared dual-stack pod (plus a duplicate entry within itself).
    b.add_service(ServiceRecord::headless(
        "default",
        "hl-alpha",
        vec![
            EndpointRecord::with_hostname(shared_v4, "pod-0"),
            EndpointRecord::with_hostname(shared_v4, "pod-0"),
            EndpointRecord::with_hostname(shared_v6, "pod-0"),
        ],
        vec![],
    ));
    // Service B selects the EXACT same dual-stack pod!
    b.add_service(ServiceRecord::headless(
        "default",
        "hl-beta",
        vec![
            EndpointRecord::with_hostname(shared_v4, "pod-0"),
            EndpointRecord::with_hostname(shared_v6, "pod-0"),
        ],
        vec![],
    ));
    let cat = b.build().unwrap();

    for svc in [
        "hl-alpha.default.svc.cluster.local",
        "hl-beta.default.svc.cluster.local",
    ] {
        let (_, resp_a) = resolve_decoded(&cat, svc, RecordType::A, Transport::Udp, Some(1232));
        assert_eq!(resp_a.full_rcode(), Rcode::NOERROR);
        assert_eq!(
            resp_a.answers.len(),
            1,
            "{svc} must return deduplicated A record"
        );
        assert_eq!(
            resp_a.answers[0].rdata,
            DecodedRdata::A(Ipv4Addr::new(10, 244, 7, 7))
        );

        let (_, resp_aaaa) =
            resolve_decoded(&cat, svc, RecordType::AAAA, Transport::Udp, Some(1232));
        assert_eq!(resp_aaaa.full_rcode(), Rcode::NOERROR);
        assert_eq!(
            resp_aaaa.answers.len(),
            1,
            "{svc} must return deduplicated AAAA record"
        );
        assert_eq!(
            resp_aaaa.answers[0].rdata,
            DecodedRdata::Aaaa(Ipv6Addr::new(0xfd00, 0x244, 0, 0, 0, 0, 0, 7))
        );
    }
}

#[test]
fn p1_3_forwarded_udp_enforces_downstream_budget_with_tc1() {
    // Mock upstream ignores EDNS size and always sends a ~2000 B UDP answer!
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();
    let stop_mock = Arc::new(AtomicBool::new(false));
    let seen_clamped_opt = Arc::new(AtomicBool::new(false));

    let mock_stop = Arc::clone(&stop_mock);
    let mock_clamped = Arc::clone(&seen_clamped_opt);
    let mock_thread = thread::Builder::new()
        .name("mock-oversized-udp".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut b = CatalogBuilder::with_config(CatalogConfig {
                cluster_domain: "example".to_owned(),
                ..CatalogConfig::default()
            });
            let eps: Vec<EndpointRecord> = (0u8..120u8)
                .map(|i| {
                    EndpointRecord::with_hostname(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, i + 1)),
                        format!("h-{i}"),
                    )
                })
                .collect();
            b.add_service(ServiceRecord::headless("ext", "huge", eps, vec![]));
            let mock_cat = b.build().unwrap();

            let mut rx = [0u8; 2048];
            let mut tx = [0u8; 4096];
            while !mock_stop.load(Ordering::Acquire) {
                if let Ok((n, peer)) = upstream_sock.recv_from(&mut rx) {
                    if n >= DNS_HEADER_LEN {
                        // Check if outbound EDNS OPT UDP payload size was clamped <= 1232.
                        if let rk_dns_wire::ParseOutcome::Query(pq) =
                            rk_dns_wire::parse_query(&rx[..n])
                        {
                            if pq.has_edns() && pq.edns.udp_payload_size <= 1232 {
                                mock_clamped.store(true, Ordering::Release);
                            }
                        }
                        // Build a ~2000 B answer (using Transport::Tcp cap) and send it over UDP!
                        if let ResolveOutcome::Responded { len, .. } = mock_cat.resolve_packet(
                            &rx[..n],
                            Transport::Tcp,
                            MAX_EDNS_UDP_PAYLOAD_U16,
                            true,
                            &mut tx,
                        ) {
                            assert!(len > 1900, "mock oversized UDP reply must be ~2000 B");
                            drop(upstream_sock.send_to(&tx[..len], peer));
                        }
                    }
                }
            }
        })
        .unwrap();

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![upstream_addr];
    cfg.upstream_timeout = Duration::from_secs(1);
    let server = DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).unwrap();

    // 1. Legacy client (no EDNS, 512 B budget): must get well-formed TC=1 <= 512 B, no OPT, no clip!
    let q_legacy = build_query(0x3101, "huge.ext.svc.example", RecordType::A, None);
    let resp_legacy_raw = udp_exchange(server.udp_local_addr(), &q_legacy);
    assert!(resp_legacy_raw.len() <= MAX_UDP_PAYLOAD_LEGACY);
    let dec_legacy = decode_response(&resp_legacy_raw);
    assert_eq!(dec_legacy.header.id, 0x3101);
    assert!(dec_legacy.header.tc(), "legacy UDP must set TC=1");
    assert_eq!(dec_legacy.full_rcode(), Rcode::NOERROR);
    assert_eq!(dec_legacy.header.qdcount, 1);
    assert!(dec_legacy.answers.is_empty());
    assert!(dec_legacy.authorities.is_empty());
    assert!(dec_legacy.additionals.is_empty());

    // 2. EDNS client (advertises 4096, server caps at 1232 B): must get well-formed TC=1 + OPT!
    let q_edns = build_query(0x3102, "huge.ext.svc.example", RecordType::A, Some(4096));
    let resp_edns_raw = udp_exchange(server.udp_local_addr(), &q_edns);
    assert!(resp_edns_raw.len() <= MAX_EDNS_UDP_PAYLOAD);
    let dec_edns = decode_response(&resp_edns_raw);
    assert_eq!(dec_edns.header.id, 0x3102);
    assert!(dec_edns.header.tc(), "EDNS UDP must set TC=1");
    assert_eq!(dec_edns.full_rcode(), Rcode::NOERROR);
    assert_eq!(dec_edns.header.qdcount, 1);
    assert!(dec_edns.answers.is_empty());
    assert!(dec_edns.authorities.is_empty());
    assert_eq!(dec_edns.opt_record(), Some((1232, 0, 0, 0)));
    assert!(
        seen_clamped_opt.load(Ordering::Acquire),
        "outbound forwarded EDNS UDP size must be clamped to <= 1232"
    );

    server.shutdown();
    stop_mock.store(true, Ordering::Release);
    drop(mock_thread.join());
}

#[test]
fn p1_4_downstream_tcp_forwards_upstream_over_tcp_after_tc1() {
    let (upstream_udp, upstream_tcp, upstream_addr) = bind_dual_transport_mock();
    upstream_udp
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    upstream_tcp.set_nonblocking(true).unwrap();

    let stop_mock = Arc::new(AtomicBool::new(false));
    let mock_stop = Arc::clone(&stop_mock);
    let mock_thread = thread::Builder::new()
        .name("mock-tc1-tcp".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut b = CatalogBuilder::with_config(CatalogConfig {
                cluster_domain: "example".to_owned(),
                ..CatalogConfig::default()
            });
            let eps: Vec<EndpointRecord> = (0u8..100u8)
                .map(|i| {
                    EndpointRecord::with_hostname(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 101, i + 1)),
                        format!("n-{i}"),
                    )
                })
                .collect();
            b.add_service(ServiceRecord::headless("ext", "big", eps, vec![]));
            let mock_cat = b.build().unwrap();

            let mut rx = [0u8; 2048];
            let mut tx = [0u8; 4096];
            while !mock_stop.load(Ordering::Acquire) {
                // UDP upstream returns TC=1 (using 1232 B UDP cap).
                if let Ok((n, peer)) = upstream_udp.recv_from(&mut rx) {
                    if n >= DNS_HEADER_LEN {
                        if let ResolveOutcome::Responded { len, .. } =
                            mock_cat.resolve_packet(&rx[..n], Transport::Udp, 1232, true, &mut tx)
                        {
                            drop(upstream_udp.send_to(&tx[..len], peer));
                        }
                    }
                }
                // TCP upstream returns full >1500 B answer (all 100 A records, TC=0).
                if let Ok((mut stream, _)) = upstream_tcp.accept() {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut len_hdr = [0u8; 2];
                    if stream.read_exact(&mut len_hdr).is_ok() {
                        let req_len = usize::from(u16::from_be_bytes(len_hdr));
                        if req_len >= DNS_HEADER_LEN
                            && req_len <= rx.len()
                            && stream.read_exact(&mut rx[..req_len]).is_ok()
                        {
                            if let ResolveOutcome::Responded { len, .. } = mock_cat.resolve_packet(
                                &rx[..req_len],
                                Transport::Tcp,
                                1232,
                                true,
                                &mut tx,
                            ) {
                                assert!(len > 1500, "full TCP answer must exceed 1500 B");
                                let out_len = u16::try_from(len).unwrap().to_be_bytes();
                                drop(stream.write_all(&out_len));
                                drop(stream.write_all(&tx[..len]));
                            }
                        }
                    }
                }
            }
        })
        .unwrap();

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.tcp_bind = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![upstream_addr];
    cfg.upstream_timeout = Duration::from_secs(2);
    let server = DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).unwrap();

    let q = build_query(0x4401, "big.ext.svc.example", RecordType::A, Some(1232));

    // Step 1: downstream UDP receives TC=1.
    let udp_raw = udp_exchange(server.udp_local_addr(), &q);
    let dec_udp = decode_response(&udp_raw);
    assert_eq!(dec_udp.header.id, 0x4401);
    assert!(dec_udp.header.tc());
    assert!(dec_udp.answers.len() < 100);

    // Step 2: downstream TCP retry forwards to upstream over TCP and recovers all 100 records!
    let tcp_raw = tcp_exchange(server.tcp_local_addr().unwrap(), &q);
    assert!(tcp_raw.len() > 1500);
    let dec_tcp = decode_response(&tcp_raw);
    assert_eq!(dec_tcp.header.id, 0x4401);
    assert!(!dec_tcp.header.tc());
    assert_eq!(dec_tcp.answers.len(), 100);

    server.shutdown();
    stop_mock.store(true, Ordering::Release);
    drop(mock_thread.join());
}

#[test]
fn p1_5_upstream_rfc5452_rejects_mismatched_question_and_qr0() {
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();
    let stop_mock = Arc::new(AtomicBool::new(false));
    let seen_ids = Arc::new(std::sync::Mutex::new(Vec::<u16>::new()));

    let mock_stop = Arc::clone(&stop_mock);
    let mock_ids = Arc::clone(&seen_ids);
    let mock_thread = thread::Builder::new()
        .name("mock-rfc5452".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut b = CatalogBuilder::with_config(CatalogConfig {
                cluster_domain: "example".to_owned(),
                ..CatalogConfig::default()
            });
            b.add_service(ServiceRecord::cluster_ip(
                "ext",
                "real",
                vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))],
                vec![],
            ));
            b.add_service(ServiceRecord::cluster_ip(
                "ext",
                "stale",
                vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))],
                vec![],
            ));
            let mock_cat = b.build().unwrap();

            let mut rx = [0u8; 2048];
            let mut tx = [0u8; 2048];
            while !mock_stop.load(Ordering::Acquire) {
                if let Ok((n, peer)) = upstream_sock.recv_from(&mut rx) {
                    if n < DNS_HEADER_LEN {
                        continue;
                    }
                    let req_id = u16::from_be_bytes([rx[0], rx[1]]);
                    mock_ids.lock().unwrap().push(req_id);

                    // 1. Send packet with matching TXID & question, but WRONG QR=0!
                    let mut qr0 = rx[..n].to_vec();
                    qr0[2] &= 0x7F;
                    drop(upstream_sock.send_to(&qr0, peer));

                    // 2. Send packet with matching TXID & QR=1, but WRONG QNAME!
                    let wrong_q =
                        build_query(req_id, "stale.ext.svc.example", RecordType::A, Some(1232));
                    if let ResolveOutcome::Responded { len, .. } =
                        mock_cat.resolve_packet(&wrong_q, Transport::Udp, 1232, true, &mut tx)
                    {
                        drop(upstream_sock.send_to(&tx[..len], peer));
                    }

                    // 3. Send packet with matching TXID & QR=1 & QNAME, but WRONG QTYPE (AAAA)!
                    let wrong_type =
                        build_query(req_id, "real.ext.svc.example", RecordType::AAAA, Some(1232));
                    if let ResolveOutcome::Responded { len, .. } =
                        mock_cat.resolve_packet(&wrong_type, Transport::Udp, 1232, true, &mut tx)
                    {
                        drop(upstream_sock.send_to(&tx[..len], peer));
                    }

                    // 4. Finally send the genuine matching response!
                    if let ResolveOutcome::Responded { len, .. } =
                        mock_cat.resolve_packet(&rx[..n], Transport::Udp, 1232, true, &mut tx)
                    {
                        drop(upstream_sock.send_to(&tx[..len], peer));
                    }
                }
            }
        })
        .unwrap();

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![upstream_addr];
    cfg.upstream_timeout = Duration::from_secs(2);
    // Disable upstream cache so all 6 identical queries exercise RFC 5452 wire validation.
    cfg.upstream_cache = rk_dns_wire::UpstreamCacheConfig::disabled();
    let server = DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).unwrap();

    for i in 0u16..6u16 {
        let q = build_query(
            0x5500 + i,
            "real.ext.svc.example",
            RecordType::A,
            Some(1232),
        );
        let dec = decode_response(&udp_exchange(server.udp_local_addr(), &q));
        assert_eq!(dec.header.id, 0x5500 + i);
        assert_eq!(dec.full_rcode(), Rcode::NOERROR);
        assert_eq!(
            dec.answers[0].rdata,
            DecodedRdata::A(Ipv4Addr::new(198, 51, 100, 42)),
            "must reject stale/mismatched/QR=0 replies and accept only the genuine answer"
        );
    }

    let ids = seen_ids.lock().unwrap().clone();
    assert_eq!(ids.len(), 6);
    let unique: std::collections::BTreeSet<u16> = ids.iter().copied().collect();
    assert!(
        unique.len() >= 4,
        "upstream TXIDs must vary unpredictably, observed {ids:?}"
    );

    server.shutdown();
    stop_mock.store(true, Ordering::Release);
    drop(mock_thread.join());
}

#[test]
fn p1_6_upstream_blackhole_never_stalls_authoritative_or_shutdown() {
    // Silent blackhole UDP socket that never replies.
    let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![blackhole_addr];
    cfg.upstream_timeout = Duration::from_secs(5);

    let server = DnsServer::start(cfg, Arc::new(sample_catalog())).unwrap();
    let udp_addr = server.udp_local_addr();

    // Send 8 external queries (blackholed) + 8 authoritative queries concurrently!
    let ext_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let auth_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    auth_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();

    let t0 = Instant::now();
    for i in 0u16..8u16 {
        let q_ext = build_query(
            0x6000 + i,
            "blackhole.external.test",
            RecordType::A,
            Some(1232),
        );
        ext_sock.send_to(&q_ext, udp_addr).unwrap();
    }
    for i in 0u16..8u16 {
        let q_auth = build_query(
            0x6100 + i,
            "web.default.svc.cluster.local",
            RecordType::A,
            Some(1232),
        );
        auth_sock.send_to(&q_auth, udp_addr).unwrap();
    }

    let mut rx = [0u8; 2048];
    let mut auth_ids = std::collections::BTreeSet::new();
    for _ in 0..8 {
        let (n, _) = auth_sock.recv_from(&mut rx).unwrap();
        let dec = decode_response(&rx[..n]);
        assert_eq!(dec.full_rcode(), Rcode::NOERROR);
        assert_eq!(
            dec.answers[0].rdata,
            DecodedRdata::A(Ipv4Addr::new(10, 96, 0, 10))
        );
        auth_ids.insert(dec.header.id);
    }
    let auth_elapsed = t0.elapsed();
    assert_eq!(auth_ids.len(), 8);
    assert!(
        auth_elapsed < Duration::from_millis(100),
        "authoritative cluster DNS must never stall on upstream outage (took {auth_elapsed:?})"
    );

    // Shutdown must complete promptly even with in-flight blackholed upstream waits!
    let t_shut = Instant::now();
    server.shutdown();
    let shut_elapsed = t_shut.elapsed();
    assert!(
        shut_elapsed < Duration::from_millis(500),
        "shutdown hung on blackholed upstream (took {shut_elapsed:?})"
    );
    drop(blackhole);
}

#[test]
fn p1_7_tcp_slow_client_never_blocks_other_clients_or_shutdown() {
    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.tcp_bind = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstream_timeout = Duration::from_secs(2);

    let server = DnsServer::start(cfg, Arc::new(sample_catalog())).unwrap();
    let tcp_addr = server.tcp_local_addr().unwrap();

    // Slow TCP client connects, sends 1 partial length byte, and holds the socket open!
    let mut slow_client = TcpStream::connect(tcp_addr).unwrap();
    slow_client.write_all(&[0x00]).unwrap();
    slow_client.flush().unwrap();

    // Give the accept loop a moment to dispatch the slow client to a pool worker.
    thread::sleep(Duration::from_millis(15));

    // A second TCP client connects concurrently and must get an immediate answer!
    let t0 = Instant::now();
    let mut fast_client = TcpStream::connect(tcp_addr).unwrap();
    fast_client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    fast_client
        .set_write_timeout(Some(Duration::from_secs(1)))
        .unwrap();

    let q1 = build_query(
        0x7101,
        "web.default.svc.cluster.local",
        RecordType::A,
        Some(1232),
    );
    fast_client
        .write_all(&u16::try_from(q1.len()).unwrap().to_be_bytes())
        .unwrap();
    fast_client.write_all(&q1).unwrap();
    let mut hdr = [0u8; 2];
    fast_client.read_exact(&mut hdr).unwrap();
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(hdr))];
    fast_client.read_exact(&mut body).unwrap();
    let dec1 = decode_response(&body);
    assert_eq!(dec1.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        dec1.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 96, 0, 10))
    );
    assert!(
        t0.elapsed() < Duration::from_millis(100),
        "second TCP client was blocked by slow client"
    );

    // Persistent TCP connection must observe live atomic catalog swap on its 2nd framed query!
    let mut b2 = CatalogBuilder::new();
    b2.add_service(ServiceRecord::cluster_ip(
        "default",
        "fresh-tcp",
        vec![IpAddr::V4(Ipv4Addr::new(10, 96, 9, 9))],
        vec![],
    ));
    server.swap_catalog(Arc::new(b2.build().unwrap()));

    let q2 = build_query(
        0x7102,
        "fresh-tcp.default.svc.cluster.local",
        RecordType::A,
        Some(1232),
    );
    fast_client
        .write_all(&u16::try_from(q2.len()).unwrap().to_be_bytes())
        .unwrap();
    fast_client.write_all(&q2).unwrap();
    fast_client.read_exact(&mut hdr).unwrap();
    let mut body2 = vec![0u8; usize::from(u16::from_be_bytes(hdr))];
    fast_client.read_exact(&mut body2).unwrap();
    let dec2 = decode_response(&body2);
    assert_eq!(dec2.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        dec2.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 96, 9, 9))
    );

    // Server shutdown must complete promptly even while `slow_client` and `fast_client` remain open!
    let t_shut = Instant::now();
    server.shutdown();
    let shut_elapsed = t_shut.elapsed();
    assert!(
        shut_elapsed < Duration::from_millis(500),
        "TCP shutdown hung on open slow client (took {shut_elapsed:?})"
    );
    drop(slow_client);
    drop(fast_client);
}

#[test]
fn p2_cname_termination_reverse_soa_and_wire_edns_validation() {
    let mut b = CatalogBuilder::new();
    b.add_service(ServiceRecord::cluster_ip(
        "default",
        "v4only",
        vec![IpAddr::V4(Ipv4Addr::new(10, 96, 0, 50))],
        vec![],
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "loop-a",
        "loop-b.default.svc.cluster.local",
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "loop-b",
        "loop-a.default.svc.cluster.local",
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "self-loop",
        "self-loop.default.svc.cluster.local",
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "dangling",
        "does-not-exist.default.svc.cluster.local",
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "to-v4only",
        "v4only.default.svc.cluster.local",
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "to-external",
        "outside.example.net",
    ));
    b.add_pod(PodRecord::new(
        "default",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99)),
    ));
    let cat = b.build().unwrap();

    // 1. CNAME cycle (2-hop and self-loop) -> SERVFAIL with 0 answers (no duplicate aliases).
    for cyclic in [
        "loop-a.default.svc.cluster.local",
        "self-loop.default.svc.cluster.local",
    ] {
        let (_, resp) = resolve_decoded(&cat, cyclic, RecordType::A, Transport::Udp, Some(1232));
        assert_eq!(resp.full_rcode(), Rcode::SERVFAIL, "cycle {cyclic}");
        assert!(
            resp.answers.is_empty(),
            "cycle must not emit duplicate aliases"
        );
    }

    // 2. CNAME to missing in-zone authoritative target -> NXDOMAIN + CNAME + SOA.
    let (_, dangling) = resolve_decoded(
        &cat,
        "dangling.default.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(dangling.full_rcode(), Rcode::NXDOMAIN);
    assert_eq!(dangling.answers.len(), 1);
    assert_eq!(
        dangling.answers[0].rdata,
        DecodedRdata::Cname("does-not-exist.default.svc.cluster.local".to_owned())
    );
    assert_eq!(dangling.authorities.len(), 1);
    assert!(matches!(
        dangling.authorities[0].rdata,
        DecodedRdata::Soa { .. }
    ));

    // 3. CNAME to existing in-zone target lacking requested type (AAAA on v4only) -> NOERROR + CNAME + SOA.
    let (nodata_out, nodata_resp) = resolve_decoded(
        &cat,
        "to-v4only.default.svc.cluster.local",
        RecordType::AAAA,
        Transport::Udp,
        Some(1232),
    );
    assert!(nodata_out.is_nodata());
    assert_eq!(nodata_resp.full_rcode(), Rcode::NOERROR);
    assert_eq!(nodata_resp.answers.len(), 1);
    assert_eq!(
        nodata_resp.answers[0].rdata,
        DecodedRdata::Cname("v4only.default.svc.cluster.local".to_owned())
    );
    assert_eq!(nodata_resp.authorities.len(), 1);
    assert!(matches!(
        nodata_resp.authorities[0].rdata,
        DecodedRdata::Soa { .. }
    ));

    // 4. CNAME to out-of-zone target -> NOERROR + CNAME, NO SOA!
    let (_, ext_resp) = resolve_decoded(
        &cat,
        "to-external.default.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(ext_resp.full_rcode(), Rcode::NOERROR);
    assert_eq!(ext_resp.answers.len(), 1);
    assert!(ext_resp.authorities.is_empty());

    // 5. Reverse non-PTR query for known IPv4 / IPv6 reverse owners emits enclosing
    // `in-addr.arpa` / `ip6.arpa` SOA (NEVER `cluster.local` SOA!).
    let (rev4_out, rev4_resp) = resolve_decoded(
        &cat,
        "50.0.96.10.in-addr.arpa",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert!(rev4_out.is_nodata());
    assert_eq!(rev4_resp.full_rcode(), Rcode::NOERROR);
    assert_eq!(rev4_resp.authorities.len(), 1);
    assert_eq!(rev4_resp.authorities[0].owner, "in-addr.arpa");

    let (rev6_out, rev6_resp) = resolve_decoded(
        &cat,
        "9.9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
        RecordType::AAAA,
        Transport::Udp,
        Some(1232),
    );
    assert!(rev6_out.is_nodata());
    assert_eq!(rev6_resp.full_rcode(), Rcode::NOERROR);
    assert_eq!(rev6_resp.authorities.len(), 1);
    assert_eq!(rev6_resp.authorities[0].owner, "ip6.arpa");

    // 6. Wire & EDNS validation: forward pointer, header pointer in RR owner, OPT in Answer,
    // truncated OPT option TLV -> all FORMERR!
    let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];

    // Forward compression pointer in Question (offset 12 points to offset 16).
    let fwd_ptr_q: [u8; 22] = [
        0x10, 0x01, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x10, 0, 1, 0, 1, 0x01, b'a', 0x00,
        0x00,
    ];
    assert!(matches!(
        cat.resolve_packet(&fwd_ptr_q, Transport::Udp, 1232, false, &mut out),
        ResolveOutcome::Responded {
            rcode: Rcode::FORMERR,
            ..
        }
    ));

    // Compression pointer into 12-byte header (0xC0 0x04) in Additional RR owner -> FORMERR!
    let mut hdr_ptr_ar = build_query(
        0x1002,
        "v4only.default.svc.cluster.local",
        RecordType::A,
        None,
    );
    hdr_ptr_ar[11] = 1; // ARCOUNT = 1
    hdr_ptr_ar.extend_from_slice(&[0xC0, 0x04, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert!(matches!(
        cat.resolve_packet(&hdr_ptr_ar, Transport::Udp, 1232, false, &mut out),
        ResolveOutcome::Responded {
            rcode: Rcode::FORMERR,
            ..
        }
    ));

    // OPT record placed illegally in Answer section (ANCOUNT = 1) -> FORMERR!
    let mut opt_in_ans = build_query(
        0x1003,
        "v4only.default.svc.cluster.local",
        RecordType::A,
        None,
    );
    opt_in_ans[7] = 1; // ANCOUNT = 1
    opt_in_ans.extend_from_slice(&[0x00, 0x00, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    assert!(matches!(
        cat.resolve_packet(&opt_in_ans, Transport::Udp, 1232, false, &mut out),
        ResolveOutcome::Responded {
            rcode: Rcode::FORMERR,
            ..
        }
    ));

    // OPT record with truncated option TLV (RDLEN = 3, less than 4-byte TLV header) -> FORMERR!
    let mut bad_opt_tlv = build_query(
        0x1004,
        "v4only.default.svc.cluster.local",
        RecordType::A,
        None,
    );
    bad_opt_tlv[11] = 1; // ARCOUNT = 1
    bad_opt_tlv.extend_from_slice(&[
        0x00, 0x00, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 3, 0x00, 0x0A, 0x00,
    ]);
    assert!(matches!(
        cat.resolve_packet(&bad_opt_tlv, Transport::Udp, 1232, false, &mut out),
        ResolveOutcome::Responded {
            rcode: Rcode::FORMERR,
            ..
        }
    ));

    // Valid OPT with DO=1 and reserved Z bits set (0x800F) + valid 4-byte TLV -> echoes DO=1 with Z=0!
    let mut do_query = build_query(
        0x1005,
        "v4only.default.svc.cluster.local",
        RecordType::A,
        Some(1232),
    );
    let qlen = do_query.len();
    do_query[qlen - 4] = 0x80; // DO = 1
    do_query[qlen - 3] = 0x0F; // dirty Z bits (must be cleared)
    do_query[qlen - 1] = 4; // RDLEN = 4 (one empty option TLV: code=10, len=0)
    do_query.extend_from_slice(&[0x00, 0x0A, 0x00, 0x00]);
    let ResolveOutcome::Responded { len, rcode, .. } =
        cat.resolve_packet(&do_query, Transport::Udp, 1232, false, &mut out)
    else {
        panic!("expected Responded");
    };
    assert_eq!(rcode, Rcode::NOERROR);
    let dec_do = decode_response(&out[..len]);
    assert_eq!(dec_do.opt_record(), Some((1232, 0, 0, EdnsOpt::FLAG_DO)));

    // 7. Required negative SOA cannot fit in tight buffer -> sets TC=1!
    let q_nx = build_query(
        0x1006,
        "missing.default.svc.cluster.local",
        RecordType::A,
        None,
    );
    // Question is 12 + 35 + 4 = 51 B; give 70 B (fits question, NOT ~60 B SOA).
    let mut tiny_out = [0u8; 70];
    let outcome = cat.resolve_packet(&q_nx, Transport::Udp, 1232, false, &mut tiny_out);
    assert!(
        outcome.is_truncated(),
        "negative response whose SOA cannot fit must set TC=1"
    );
    let ResolveOutcome::Responded { len, rcode, .. } = outcome else {
        panic!("expected Responded");
    };
    assert_eq!(rcode, Rcode::NXDOMAIN);
    let dec_tiny = decode_response(&tiny_out[..len]);
    assert!(dec_tiny.header.tc());
    assert!(dec_tiny.authorities.is_empty());
}

// ============================================================================
// 5. Size Guards & ADR-023 Slab Memory Budget Sanity Check
// ============================================================================

#[test]
fn size_and_adr023_slab_memory_budget_sanity() {
    const {
        assert!(core::mem::size_of::<DnsError>() <= 24);
        assert!(core::mem::size_of::<DnsHeader>() == 12);
        assert!(core::mem::size_of::<WireName>() <= 512);
        assert!(UDP_BATCH_SIZE == 32);
        assert!(UDP_SLOT_SIZE == 1232);
        assert!(UDP_SLAB_BYTES == 39_424);
        assert!(UDP_SLAB_BYTES < 40 * 1024);
    }

    let slab = UdpBatchSlab::new();
    // RX + TX packet slabs = 78,848 B (~77 KiB), well under ADR-023's 0.65 MiB budget!
    assert_eq!(slab.packet_slab_bytes(), 2 * UDP_SLAB_BYTES);
    assert!(slab.packet_slab_bytes() < 650 * 1024);
}

// ============================================================================
// 6. Astra 6.2 R3 Regression Tests (P1-1..P1-4, P2-1..P2-3)
// ============================================================================

/// Returns a loopback address whose listener never accepts and whose accept queue
/// is full, so the kernel silently drops further SYNs and a connect to it stalls
/// until its own timeout. The listener and the queued client streams must be kept
/// alive for as long as the stall is needed.
fn saturated_loopback_listener() -> (SocketAddr, TcpListener, Vec<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut queued = Vec::new();
    // std's listen backlog is at most SOMAXCONN (4096 by default on Linux).
    for _ in 0..8192 {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(stream) => queued.push(stream),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                return (addr, listener, queued);
            }
            Err(e) => panic!(
                "filling the loopback accept queue failed after {} connects: {e}",
                queued.len()
            ),
        }
    }
    panic!(
        "loopback accept queue never filled after {} connects",
        queued.len()
    );
}

#[test]
fn r3_p1_1_tcp_upstream_connect_cancellable_on_shutdown() {
    // Local SYN blackhole: a loopback listener that never accepts, with its accept
    // queue filled. The kernel then drops every further SYN, so the server's upstream
    // TCP connect stalls deterministically, with no dependence on how the host's
    // network treats public RFC 5737 TEST-NET addresses (that probe flaked at the
    // second connection on cloud VMs).
    let (blackhole, _listener, _queued) = saturated_loopback_listener();

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.tcp_bind = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![blackhole];
    cfg.upstream_timeout = Duration::from_secs(5);

    let server = DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).unwrap();
    let tcp_addr = server.tcp_local_addr().unwrap();

    // Send a framed external TCP query so a TCP pool worker enters `connect_tcp_cancellable`.
    let mut client = TcpStream::connect(tcp_addr).unwrap();
    let q = build_query(0x9101, "blackhole.external.test", RecordType::A, Some(1232));
    client
        .write_all(&u16::try_from(q.len()).unwrap().to_be_bytes())
        .unwrap();
    client.write_all(&q).unwrap();
    client.flush().unwrap();

    // Wait briefly until the server worker has read the query and entered connect().
    let wait_deadline = Instant::now() + Duration::from_millis(500);
    while server.stats().snapshot().upstream_forwarded == 0 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let snap = server.stats().snapshot();
    assert!(
        snap.upstream_forwarded >= 1,
        "TCP worker should have initiated upstream TCP connect"
    );
    thread::sleep(Duration::from_millis(40));
    assert_eq!(
        server.stats().snapshot().upstream_errors,
        0,
        "upstream TCP connect must still be stalled in-flight before shutdown"
    );

    // Shutdown MUST cancel the in-flight TCP connect within < 400 ms (NOT wait 5 s!).
    let t_shut = Instant::now();
    server.shutdown();
    let shut_elapsed = t_shut.elapsed();
    assert!(
        shut_elapsed < Duration::from_millis(400),
        "shutdown stalled on blackholed TCP upstream connect (took {shut_elapsed:?})"
    );
    drop(client);
}

#[test]
fn r3_p1_2_udp_forwarding_randomizes_source_ports_and_csprng_txids() {
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();
    let stop_mock = Arc::new(AtomicBool::new(false));
    let observed = Arc::new(std::sync::Mutex::new(Vec::<(u16, u16)>::new()));

    let mock_stop = Arc::clone(&stop_mock);
    let mock_obs = Arc::clone(&observed);
    let mock_thread = thread::Builder::new()
        .name("mock-rfc5452-ports".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut b = CatalogBuilder::with_config(CatalogConfig {
                cluster_domain: "example".to_owned(),
                ..CatalogConfig::default()
            });
            b.add_service(ServiceRecord::cluster_ip(
                "ext",
                "rand",
                vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))],
                vec![],
            ));
            let mock_cat = b.build().unwrap();
            let mut rx = [0u8; 2048];
            let mut tx = [0u8; 2048];
            while !mock_stop.load(Ordering::Acquire) {
                if let Ok((n, peer)) = upstream_sock.recv_from(&mut rx) {
                    if n >= DNS_HEADER_LEN {
                        let req_id = u16::from_be_bytes([rx[0], rx[1]]);
                        mock_obs.lock().unwrap().push((peer.port(), req_id));
                        if let ResolveOutcome::Responded { len, .. } =
                            mock_cat.resolve_packet(&rx[..n], Transport::Udp, 1232, true, &mut tx)
                        {
                            drop(upstream_sock.send_to(&tx[..len], peer));
                        }
                    }
                }
            }
        })
        .unwrap();

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![upstream_addr];
    cfg.upstream_timeout = Duration::from_secs(2);
    // Disable upstream cache so all 12 identical queries exercise RFC 5452 source-port & TXID randomization.
    cfg.upstream_cache = rk_dns_wire::UpstreamCacheConfig::disabled();
    let server = DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).unwrap();

    let mut client_ids = Vec::new();
    for i in 0u16..12u16 {
        let cid = 0x8000 + i;
        client_ids.push(cid);
        let q = build_query(cid, "rand.ext.svc.example", RecordType::A, Some(1232));
        let dec = decode_response(&udp_exchange(server.udp_local_addr(), &q));
        assert_eq!(dec.header.id, cid);
        assert_eq!(dec.full_rcode(), Rcode::NOERROR);
        assert_eq!(
            dec.answers[0].rdata,
            DecodedRdata::A(Ipv4Addr::new(198, 51, 100, 77))
        );
    }

    let pairs = observed.lock().unwrap().clone();
    assert_eq!(pairs.len(), 12);
    let distinct_ports: std::collections::BTreeSet<u16> = pairs.iter().map(|&(p, _)| p).collect();
    let distinct_txids: std::collections::BTreeSet<u16> = pairs.iter().map(|&(_, id)| id).collect();
    assert!(
        distinct_ports.len() >= 6,
        "RFC 5452 §9.2 requires randomized ephemeral UDP source ports per query, got {} distinct ports: {pairs:?}",
        distinct_ports.len()
    );
    assert!(
        distinct_txids.len() >= 8,
        "RFC 5452 §9.2 requires unpredictable CSPRNG TXIDs, got {} distinct TXIDs: {pairs:?}",
        distinct_txids.len()
    );
    for (i, &(_, txid)) in pairs.iter().enumerate() {
        assert_ne!(
            txid, client_ids[i],
            "upstream TXID must be remapped away from client TXID"
        );
    }

    server.shutdown();
    stop_mock.store(true, Ordering::Release);
    drop(mock_thread.join());
}

#[test]
fn r3_p1_3_aggregate_pool_buffer_retention_under_budget() {
    // Build a large headless Service (500 endpoints -> ~8 KiB TCP response, well above 4 KiB).
    let mut b = CatalogBuilder::new();
    b.add_service(ServiceRecord::cluster_ip(
        "default",
        "web",
        vec![IpAddr::V4(Ipv4Addr::new(10, 96, 0, 10))],
        vec![],
    ));
    let mut eps = Vec::with_capacity(500);
    for i in 0u16..500u16 {
        let octet3 = u8::try_from(i / 250).unwrap();
        let octet4 = u8::try_from((i % 250) + 1).unwrap();
        eps.push(EndpointRecord::with_hostname(
            IpAddr::V4(Ipv4Addr::new(10, 244, octet3, octet4)),
            format!("pod-{i}"),
        ));
    }
    b.add_service(ServiceRecord::headless("default", "giant", eps, vec![]));
    let catalog = Arc::new(b.build().unwrap());

    // Mock upstream answering both UDP and large (~16 KiB) TCP frames.
    let upstream_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream_udp
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let upstream_addr = upstream_udp.local_addr().unwrap();
    let upstream_tcp = TcpListener::bind(upstream_addr).unwrap();
    upstream_tcp.set_nonblocking(true).unwrap();

    let stop_mock = Arc::new(AtomicBool::new(false));
    let mock_stop = Arc::clone(&stop_mock);
    let mock_thread = thread::Builder::new()
        .name("mock-r3-p1-3".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut mb = CatalogBuilder::with_config(CatalogConfig {
                cluster_domain: "example".to_owned(),
                ..CatalogConfig::default()
            });
            let mut big_eps = Vec::with_capacity(600);
            for i in 0u16..600u16 {
                let o3 = u8::try_from(i / 250).unwrap();
                let o4 = u8::try_from((i % 250) + 1).unwrap();
                big_eps.push(EndpointRecord::with_hostname(
                    IpAddr::V4(Ipv4Addr::new(198, 51, o3, o4)),
                    format!("u-{i}"),
                ));
            }
            mb.add_service(ServiceRecord::headless("ext", "huge", big_eps, vec![]));
            let mock_cat = mb.build().unwrap();

            let mut rx = vec![0u8; 65_535];
            let mut tx = vec![0u8; 65_535];
            while !mock_stop.load(Ordering::Acquire) {
                if let Ok((n, peer)) = upstream_udp.recv_from(&mut rx[..2048]) {
                    if n >= DNS_HEADER_LEN {
                        if let ResolveOutcome::Responded { len, .. } = mock_cat.resolve_packet(
                            &rx[..n],
                            Transport::Udp,
                            1232,
                            true,
                            &mut tx[..2048],
                        ) {
                            drop(upstream_udp.send_to(&tx[..len], peer));
                        }
                    }
                }
                if let Ok((mut stream, _)) = upstream_tcp.accept() {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut len_hdr = [0u8; 2];
                    if stream.read_exact(&mut len_hdr).is_ok() {
                        let req_len = usize::from(u16::from_be_bytes(len_hdr));
                        if req_len >= DNS_HEADER_LEN
                            && stream.read_exact(&mut rx[..req_len]).is_ok()
                        {
                            if let ResolveOutcome::Responded { len, .. } = mock_cat.resolve_packet(
                                &rx[..req_len],
                                Transport::Tcp,
                                1232,
                                true,
                                &mut tx,
                            ) {
                                let out_len = u16::try_from(len).unwrap().to_be_bytes();
                                drop(stream.write_all(&out_len));
                                drop(stream.write_all(&tx[..len]));
                            }
                        }
                    }
                }
            }
        })
        .unwrap();

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.tcp_bind = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![upstream_addr];
    cfg.upstream_timeout = Duration::from_secs(2);
    let server = DnsServer::start(cfg, catalog).unwrap();
    let udp_addr = server.udp_local_addr();
    let tcp_addr = server.tcp_local_addr().unwrap();

    // 1. Exercise authoritative UDP + forwarded UDP pools.
    let q_auth_udp = build_query(
        0xA101,
        "web.default.svc.cluster.local",
        RecordType::A,
        Some(1232),
    );
    assert_eq!(
        decode_response(&udp_exchange(udp_addr, &q_auth_udp)).full_rcode(),
        Rcode::NOERROR
    );
    let q_fwd_udp = build_query(0xA102, "huge.ext.svc.example", RecordType::A, Some(1232));
    assert_eq!(
        decode_response(&udp_exchange(udp_addr, &q_fwd_udp)).full_rcode(),
        Rcode::NOERROR
    );

    // 2. Exercise EVERY TCP pool worker with large > 8 KiB authoritative frames,
    // large ~10 KiB upstream TCP frames, AND a ~60 KiB oversized query frame!
    let q_giant = build_query(
        0xA103,
        "giant.default.svc.cluster.local",
        RecordType::A,
        Some(1232),
    );
    let q_huge_ext = build_query(0xA104, "huge.ext.svc.example", RecordType::A, Some(1232));

    // Oversized ~60 KiB query carrying a large Additional TXT RR so TCP `rx_buf` also grows > 4 KiB.
    let mut q_big_rx = build_query(0xA105, "web.default.svc.cluster.local", RecordType::A, None);
    q_big_rx[11] = 1; // ARCOUNT = 1
    // Owner = root (0x00), TYPE = TXT (16), CLASS = IN (1), TTL = 0, RDLEN = 60000
    q_big_rx.extend_from_slice(&[0x00, 0x00, 16, 0x00, 1, 0, 0, 0, 0]);
    q_big_rx.extend_from_slice(&60_000u16.to_be_bytes());
    q_big_rx.resize(q_big_rx.len() + 60_000, b'x');

    // Run 8 concurrent TCP clients to saturate all 4 TCP workers with large frames!
    let mut joins = Vec::new();
    for idx in 0..8usize {
        let q1 = q_giant.clone();
        let q2 = q_huge_ext.clone();
        let q3 = q_big_rx.clone();
        joins.push(thread::spawn(move || {
            let r1 = tcp_exchange(tcp_addr, &q1);
            assert!(
                r1.len() > 8000,
                "authoritative giant TCP response must exceed 8 KiB"
            );
            assert_eq!(decode_response(&r1).answers.len(), 500);

            let r2 = tcp_exchange(tcp_addr, &q2);
            assert!(
                r2.len() > 9000,
                "upstream huge TCP response must exceed 9 KiB"
            );
            assert_eq!(decode_response(&r2).answers.len(), 600);

            if idx < 4 {
                let r3 = tcp_exchange(tcp_addr, &q3);
                assert_eq!(decode_response(&r3).full_rcode(), Rcode::NOERROR);
            }
        }));
    }
    for j in joins {
        j.join().unwrap();
    }

    // Give TCP workers a brief moment to complete connection teardown & buffer reset.
    thread::sleep(Duration::from_millis(30));

    let retained = server.retained_pool_bytes();
    assert!(
        retained < 665_600,
        "aggregate retained pool buffer capacity must stay strictly < 0.65 MiB (665,600 B), observed {retained} B"
    );
    assert!(
        retained < 256 * 1024,
        "steady-state retained pool capacity across all active pools should stay < 256 KiB, observed {retained} B"
    );

    server.shutdown();
    stop_mock.store(true, Ordering::Release);
    drop(mock_thread.join());
}

#[test]
fn r3_p2_1_cname_to_5_label_named_port_srv() {
    let mut b = CatalogBuilder::new();
    b.add_service(ServiceRecord::cluster_ip(
        "default",
        "web",
        vec![IpAddr::V4(Ipv4Addr::new(10, 96, 0, 10))],
        vec![ServicePort::new("http", PortProtocol::Tcp, 80)],
    ));
    b.add_service(ServiceRecord::headless(
        "default",
        "db",
        vec![
            EndpointRecord::with_hostname(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 10)), "db-0"),
            EndpointRecord::with_hostname(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 11)), "db-1"),
        ],
        vec![ServicePort::new("pg", PortProtocol::Tcp, 5432)],
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "web-srv-alias",
        "_http._tcp.web.default.svc.cluster.local",
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "db-srv-alias",
        "_pg._tcp.db.default.svc.cluster.local",
    ));
    b.add_service(ServiceRecord::external_name(
        "default",
        "bad-port-alias",
        "_missing._tcp.web.default.svc.cluster.local",
    ));
    let cat = b.build().unwrap();

    // 1. Direct vs CNAME-chased ClusterIP 5-label named-port SRV match identically.
    let (_, direct_srv) = resolve_decoded(
        &cat,
        "_http._tcp.web.default.svc.cluster.local",
        RecordType::SRV,
        Transport::Udp,
        Some(1232),
    );
    let (_, alias_srv) = resolve_decoded(
        &cat,
        "web-srv-alias.default.svc.cluster.local",
        RecordType::SRV,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(alias_srv.full_rcode(), Rcode::NOERROR);
    assert_eq!(alias_srv.answers.len(), 2);
    assert_eq!(
        alias_srv.answers[0].rdata,
        DecodedRdata::Cname("_http._tcp.web.default.svc.cluster.local".to_owned())
    );
    assert_eq!(
        alias_srv.answers[1].owner,
        "_http._tcp.web.default.svc.cluster.local"
    );
    assert_eq!(alias_srv.answers[1].rdata, direct_srv.answers[0].rdata);

    // 2. CNAME-chased Headless 5-label named-port SRV emits all pod SRV targets.
    let (_, hl_alias) = resolve_decoded(
        &cat,
        "db-srv-alias.default.svc.cluster.local",
        RecordType::SRV,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(hl_alias.full_rcode(), Rcode::NOERROR);
    assert_eq!(hl_alias.answers.len(), 3);
    assert_eq!(
        hl_alias.answers[0].rdata,
        DecodedRdata::Cname("_pg._tcp.db.default.svc.cluster.local".to_owned())
    );
    assert!(matches!(
        &hl_alias.answers[1].rdata,
        DecodedRdata::Srv {
            priority: 0,
            weight: 50,
            port: 5432,
            target,
            ..
        } if target == "db-0.db.default.svc.cluster.local"
    ));
    assert!(matches!(
        &hl_alias.answers[2].rdata,
        DecodedRdata::Srv {
            priority: 0,
            weight: 50,
            port: 5432,
            target,
            ..
        } if target == "db-1.db.default.svc.cluster.local"
    ));

    // 3. Non-SRV QTYPE (A) on valid 5-label named-port CNAME target -> NOERROR NODATA + CNAME + SOA.
    let (nodata_out, nodata_resp) = resolve_decoded(
        &cat,
        "web-srv-alias.default.svc.cluster.local",
        RecordType::A,
        Transport::Udp,
        Some(1232),
    );
    assert!(nodata_out.is_nodata());
    assert_eq!(nodata_resp.full_rcode(), Rcode::NOERROR);
    assert_eq!(nodata_resp.answers.len(), 1);
    assert_eq!(nodata_resp.authorities.len(), 1);

    // 4. ANY on valid 5-label named-port CNAME target -> NOERROR + CNAME + RFC 8482 HINFO.
    let (_, any_resp) = resolve_decoded(
        &cat,
        "web-srv-alias.default.svc.cluster.local",
        RecordType::ANY,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(any_resp.full_rcode(), Rcode::NOERROR);
    assert_eq!(any_resp.answers.len(), 2);
    assert_eq!(any_resp.answers[1].rr_type, RecordType::HINFO);

    // 5. Missing named port behind CNAME -> NXDOMAIN + CNAME + SOA.
    let (_, nx_resp) = resolve_decoded(
        &cat,
        "bad-port-alias.default.svc.cluster.local",
        RecordType::SRV,
        Transport::Udp,
        Some(1232),
    );
    assert_eq!(nx_resp.full_rcode(), Rcode::NXDOMAIN);
    assert_eq!(nx_resp.answers.len(), 1);
    assert_eq!(nx_resp.authorities.len(), 1);
}

#[test]
fn r3_p2_2_strict_compression_pointer_target_validation() {
    let cat = sample_catalog();
    let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];

    let base_q = build_query(0xB201, "web.default.svc.cluster.local", RecordType::A, None);
    // QNAME starts at 12: `\x03web\x07default\x03svc\x07cluster\x05local\x00` (len = 31 -> ends at 43).
    // Offset 43 is QTYPE high byte `0x00`!
    let qtype_offset = base_q.len() - 4;
    assert_eq!(base_q[qtype_offset], 0x00);

    // 1. Backwards pointer into the `0x00` high byte of QTYPE -> MUST be rejected with FORMERR!
    let mut ptr_into_qtype = base_q.clone();
    ptr_into_qtype[11] = 1; // ARCOUNT = 1
    let ptr_qtype_hi = 0xC0 | u8::try_from((qtype_offset >> 8) & 0x3F).unwrap();
    let ptr_qtype_lo = u8::try_from(qtype_offset & 0xFF).unwrap();
    ptr_into_qtype.extend_from_slice(&[ptr_qtype_hi, ptr_qtype_lo, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert!(
        matches!(
            cat.resolve_packet(&ptr_into_qtype, Transport::Udp, 1232, false, &mut out),
            ResolveOutcome::Responded {
                rcode: Rcode::FORMERR,
                ..
            }
        ),
        "backwards pointer into QTYPE byte must return FORMERR"
    );

    // 2. Backwards pointer into the middle of a QNAME label (offset 13 = 'w') -> FORMERR!
    let mut ptr_mid_label = base_q.clone();
    ptr_mid_label[11] = 1;
    ptr_mid_label.extend_from_slice(&[0xC0, 13, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert!(
        matches!(
            cat.resolve_packet(&ptr_mid_label, Transport::Udp, 1232, false, &mut out),
            ResolveOutcome::Responded {
                rcode: Rcode::FORMERR,
                ..
            }
        ),
        "backwards pointer into mid-label character must return FORMERR"
    );

    // 3. Backwards pointer into a `0x00` byte inside a prior opaque TXT RR's RDATA -> FORMERR!
    let mut ptr_into_txt_rdata = base_q.clone();
    ptr_into_txt_rdata[11] = 2; // ARCOUNT = 2
    // First AR: owner = QNAME (0xC0 0x0C), TXT, IN, TTL=0, RDLEN=2, RDATA=[0x00, 0x00]
    let txt_rdata_offset = ptr_into_txt_rdata.len() + 12;
    ptr_into_txt_rdata.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 0, 0, 2, 0x00, 0x00]);
    assert_eq!(ptr_into_txt_rdata[txt_rdata_offset], 0x00);
    // Second AR: owner points into `txt_rdata_offset`!
    let ptr_hi = 0xC0 | u8::try_from((txt_rdata_offset >> 8) & 0x3F).unwrap();
    let ptr_lo = u8::try_from(txt_rdata_offset & 0xFF).unwrap();
    ptr_into_txt_rdata.extend_from_slice(&[ptr_hi, ptr_lo, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert!(
        matches!(
            cat.resolve_packet(&ptr_into_txt_rdata, Transport::Udp, 1232, false, &mut out),
            ResolveOutcome::Responded {
                rcode: Rcode::FORMERR,
                ..
            }
        ),
        "backwards pointer into opaque TXT RDATA must return FORMERR"
    );

    // 4. Legitimate pointer to QNAME (0xC0 0x0C) and to suffix label `default` (offset 16) -> accepted!
    let mut valid_ptrs = base_q;
    valid_ptrs[11] = 2;
    valid_ptrs.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
    valid_ptrs.extend_from_slice(&[0xC0, 16, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert!(
        matches!(
            cat.resolve_packet(&valid_ptrs, Transport::Udp, 1232, false, &mut out),
            ResolveOutcome::Responded {
                rcode: Rcode::NOERROR,
                ..
            }
        ),
        "valid pointers to previously decoded QNAME label boundaries must succeed"
    );
}

#[test]
fn r3_p2_3_tsig_signed_query_preserves_opt_payload_size() {
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();
    let stop_mock = Arc::new(AtomicBool::new(false));
    let seen_packets = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));

    let mock_stop = Arc::clone(&stop_mock);
    let mock_seen = Arc::clone(&seen_packets);
    let mock_thread = thread::Builder::new()
        .name("mock-tsig-upstream".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut b = CatalogBuilder::with_config(CatalogConfig {
                cluster_domain: "example".to_owned(),
                ..CatalogConfig::default()
            });
            b.add_service(ServiceRecord::cluster_ip(
                "ext",
                "small",
                vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))],
                vec![],
            ));
            let eps: Vec<EndpointRecord> = (0u8..100u8)
                .map(|i| {
                    EndpointRecord::with_hostname(
                        IpAddr::V4(Ipv4Addr::new(198, 51, 102, i + 1)),
                        format!("t-{i}"),
                    )
                })
                .collect();
            b.add_service(ServiceRecord::headless("ext", "oversized", eps, vec![]));
            let mock_cat = b.build().unwrap();

            let mut rx = [0u8; 2048];
            let mut tx = [0u8; 4096];
            while !mock_stop.load(Ordering::Acquire) {
                if let Ok((n, peer)) = upstream_sock.recv_from(&mut rx) {
                    if n >= DNS_HEADER_LEN {
                        mock_seen.lock().unwrap().push(rx[..n].to_vec());
                        // Resolve using TCP transport limit so `oversized.ext.svc.example`
                        // intentionally sends back a >1500 B UDP datagram to verify downstream clamping!
                        if let ResolveOutcome::Responded { len, .. } =
                            mock_cat.resolve_packet(&rx[..n], Transport::Tcp, 4096, true, &mut tx)
                        {
                            drop(upstream_sock.send_to(&tx[..len], peer));
                        }
                    }
                }
            }
        })
        .unwrap();

    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![upstream_addr];
    cfg.upstream_timeout = Duration::from_secs(2);
    let server = DnsServer::start(cfg, Arc::new(DnsCatalog::empty())).unwrap();

    // Helper: append an RFC 8945 TSIG RR (type 250, class ANY=255) to an EDNS0(4096) query.
    let make_tsig_query = |id: u16, name: &str| -> Vec<u8> {
        let mut q = build_query(id, name, RecordType::A, Some(4096));
        q[11] = 2; // ARCOUNT = 2 (OPT + TSIG)
        // TSIG owner: `key.example.`
        q.extend_from_slice(b"\x03key\x07example\x00");
        // TYPE = TSIG (250), CLASS = ANY (255), TTL = 0, RDLEN = 8, dummy MAC bytes
        q.extend_from_slice(&RecordType::TSIG.code().to_be_bytes());
        q.extend_from_slice(&DnsClass::ANY.code().to_be_bytes());
        q.extend_from_slice(&0u32.to_be_bytes());
        q.extend_from_slice(&8u16.to_be_bytes());
        q.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
        q
    };

    // 1. TSIG-signed query with OPT(4096) -> OPT payload size MUST remain 4096 untouched!
    let q_tsig_small = make_tsig_query(0xC301, "small.ext.svc.example");
    let dec_small = decode_response(&udp_exchange(server.udp_local_addr(), &q_tsig_small));
    assert_eq!(dec_small.header.id, 0xC301);
    assert_eq!(dec_small.full_rcode(), Rcode::NOERROR);
    assert_eq!(
        dec_small.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(198, 51, 100, 11))
    );

    // 2. TSIG-signed query whose upstream reply exceeds 1232 B -> still enforces downstream 1232 B cap (TC=1)!
    let q_tsig_big = make_tsig_query(0xC302, "oversized.ext.svc.example");
    let raw_big = udp_exchange(server.udp_local_addr(), &q_tsig_big);
    assert!(raw_big.len() <= MAX_EDNS_UDP_PAYLOAD);
    let dec_big = decode_response(&raw_big);
    assert_eq!(dec_big.header.id, 0xC302);
    assert!(
        dec_big.header.tc(),
        "oversized upstream reply must still emit TC=1 downstream"
    );

    // 3. Unsigned EDNS0(4096) query -> OPT payload size IS clamped to 1232 as usual.
    let q_unsigned = build_query(0xC303, "small.ext.svc.example", RecordType::A, Some(4096));
    let dec_unsigned = decode_response(&udp_exchange(server.udp_local_addr(), &q_unsigned));
    assert_eq!(dec_unsigned.full_rcode(), Rcode::NOERROR);

    let seen = seen_packets.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);

    // Both TSIG queries must arrive upstream with every byte after the 2-byte TXID untouched
    // (including OPT UDP payload size = 4096)!
    assert_eq!(
        &seen[0][2..],
        &q_tsig_small[2..],
        "TSIG-signed query must NOT have its OPT UDP payload size rewritten"
    );
    assert_eq!(
        &seen[1][2..],
        &q_tsig_big[2..],
        "TSIG-signed query must NOT have its OPT UDP payload size rewritten"
    );
    // Unsigned query MUST have its OPT UDP payload size clamped to 1232.
    let rk_dns_wire::ParseOutcome::Query(parsed_unsigned) = rk_dns_wire::parse_query(&seen[2])
    else {
        panic!("expected valid forwarded unsigned query");
    };
    assert_eq!(
        parsed_unsigned.edns.udp_payload_size,
        MAX_EDNS_UDP_PAYLOAD_U16
    );

    server.shutdown();
    stop_mock.store(true, Ordering::Release);
    drop(mock_thread.join());
}

#[test]
fn r4_p1_3_valid_name_offsets_bitmap_handles_over_260_labels_and_rejects_qtype() {
    let cat = sample_catalog();
    let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];

    let base_q = build_query(0xD401, "web.default.svc.cluster.local", RecordType::A, None);
    let qtype_offset = base_q.len() - 4;
    assert_eq!(base_q[qtype_offset], 0x00);

    // Track every valid label boundary recorded in the packet:
    // QNAME (`web.default.svc.cluster.local.`) contributes 6 boundaries (5 labels + root).
    let (qname, after_qname) = WireName::decode_from_packet(&base_q, DNS_HEADER_LEN).unwrap();
    let mut valid_boundaries: Vec<usize> = (0..qname.label_count())
        .map(|i| DNS_HEADER_LEN + qname.label_wire_offset(i).unwrap())
        .collect();
    valid_boundaries.push(after_qname - 1);
    assert_eq!(valid_boundaries.len(), 6);

    // Append 45 Additional TXT RRs, each with a 5-label uncompressed owner
    // (`a.b.c.d.e.` = 11 bytes -> 6 valid label boundaries each), totaling
    // 6 + 45 * 6 = 276 valid label boundaries (> 260, well past the old 256 cap).
    let mut pkt = base_q;
    let filler_rr_count: u16 = 45;
    for _ in 0..filler_rr_count {
        let owner_start = pkt.len();
        pkt.extend_from_slice(b"\x01a\x01b\x01c\x01d\x01e\x00");
        for rel in [0usize, 2, 4, 6, 8, 10] {
            valid_boundaries.push(owner_start + rel);
        }
        // TYPE = TXT(16), CLASS = IN(1), TTL = 0, RDLEN = 0
        pkt.extend_from_slice(&[0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
    }
    assert!(
        valid_boundaries.len() > 265,
        "expected >265 valid label boundaries, got {}",
        valid_boundaries.len()
    );

    // 1-indexed label #265 (index 264) sits past the old 256-entry limit!
    let target_265 = valid_boundaries[264];
    assert!(target_265 < 16_384);
    assert_eq!(pkt[target_265], 0x01);

    let total_arcount = filler_rr_count + 1;
    let [ar_hi, ar_lo] = total_arcount.to_be_bytes();

    // 1. Backward compression pointer to label #265 MUST validate cleanly (NO FORMERR!).
    let mut pkt_valid = pkt.clone();
    pkt_valid[10] = ar_hi;
    pkt_valid[11] = ar_lo;
    let ptr_hi = 0xC0 | u8::try_from((target_265 >> 8) & 0x3F).unwrap();
    let ptr_lo = u8::try_from(target_265 & 0xFF).unwrap();
    pkt_valid.extend_from_slice(&[ptr_hi, ptr_lo, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);

    let ResolveOutcome::Responded { len, rcode, .. } =
        cat.resolve_packet(&pkt_valid, Transport::Udp, 1232, false, &mut out)
    else {
        panic!("expected Responded for valid >260-label packet");
    };
    assert_eq!(
        rcode,
        Rcode::NOERROR,
        "backward compression pointer to label #265 must validate cleanly (no FORMERR)"
    );
    let dec = decode_response(&out[..len]);
    assert_eq!(dec.header.id, 0xD401);
    assert_eq!(
        dec.answers[0].rdata,
        DecodedRdata::A(Ipv4Addr::new(10, 96, 0, 10))
    );

    // 2. Same packet with backward pointer aimed at non-name QTYPE byte MUST still return FORMERR!
    let mut pkt_bad = pkt;
    pkt_bad[10] = ar_hi;
    pkt_bad[11] = ar_lo;
    let qtype_ptr_hi = 0xC0 | u8::try_from((qtype_offset >> 8) & 0x3F).unwrap();
    let qtype_ptr_lo = u8::try_from(qtype_offset & 0xFF).unwrap();
    pkt_bad.extend_from_slice(&[qtype_ptr_hi, qtype_ptr_lo, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert!(
        matches!(
            cat.resolve_packet(&pkt_bad, Transport::Udp, 1232, false, &mut out),
            ResolveOutcome::Responded {
                rcode: Rcode::FORMERR,
                ..
            }
        ),
        "backward pointer into non-name QTYPE byte must still return FORMERR"
    );

    // 3. Full 14-bit space coverage (>4096 B offset over TCP): valid pointer succeeds,
    //    pointer into opaque TXT RDATA returns FORMERR.
    let mut tcp_pkt = build_query(0xD402, "web.default.svc.cluster.local", RecordType::A, None);
    tcp_pkt[11] = 3; // ARCOUNT = 3
    // First AR: large opaque TXT RR pushing subsequent offsets past 4096 B.
    let pad_rdlen: u16 = 4200;
    let opaque_rdata_off = tcp_pkt.len() + 12;
    tcp_pkt.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 0]);
    tcp_pkt.extend_from_slice(&pad_rdlen.to_be_bytes());
    tcp_pkt.resize(tcp_pkt.len() + usize::from(pad_rdlen), 0x00);
    // Second AR: uncompressed owner past 4096 B.
    let high_label_off = tcp_pkt.len();
    assert!(high_label_off > 4096 && high_label_off < 16_384);
    tcp_pkt.extend_from_slice(b"\x04high\x04name\x00");
    tcp_pkt.extend_from_slice(&[0, 16, 0, 1, 0, 0, 0, 0, 0, 0]);
    // Third AR: pointer to `high_label_off` (>4096 B).
    let mut tcp_valid = tcp_pkt.clone();
    tcp_valid.extend_from_slice(&[
        0xC0 | u8::try_from((high_label_off >> 8) & 0x3F).unwrap(),
        u8::try_from(high_label_off & 0xFF).unwrap(),
        0,
        16,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    let mut tcp_out = vec![0u8; MAX_TCP_MESSAGE_LEN];
    assert!(matches!(
        cat.resolve_packet(&tcp_valid, Transport::Tcp, 1232, false, &mut tcp_out),
        ResolveOutcome::Responded {
            rcode: Rcode::NOERROR,
            ..
        }
    ));
    let mut tcp_bad = tcp_pkt;
    tcp_bad.extend_from_slice(&[
        0xC0 | u8::try_from((opaque_rdata_off >> 8) & 0x3F).unwrap(),
        u8::try_from(opaque_rdata_off & 0xFF).unwrap(),
        0,
        16,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    assert!(matches!(
        cat.resolve_packet(&tcp_bad, Transport::Tcp, 1232, false, &mut tcp_out),
        ResolveOutcome::Responded {
            rcode: Rcode::FORMERR,
            ..
        }
    ));
}

// ============================================================================
// Golden response bytes: every emitted byte, including which compression
// pointer (if any) each name uses, is the wire contract.
// ============================================================================

const GOLDEN_FNV64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const GOLDEN_FNV64_PRIME: u64 = 0x0000_0100_0000_01b3;

fn golden_fnv1a64(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(GOLDEN_FNV64_PRIME);
    }
    h
}

fn golden_wire(dotted: &str) -> Vec<u8> {
    WireName::from_dotted(dotted).unwrap().wire_bytes().to_vec()
}

fn golden_parsed(id: u16, dotted: &str, qtype: RecordType, edns: Option<u16>) -> ParsedQuery {
    let q = build_query(id, dotted, qtype, edns);
    match parse_query(&q) {
        ParseOutcome::Query(p) => p,
        other => panic!("expected Query for {dotted}, got {other:?}"),
    }
}

/// Renders one `ResponseBuilder` response into a `buf_len`-byte buffer and folds
/// the per-record append outcomes, the length, and every response byte into `h`.
fn golden_render(
    h: &mut u64,
    query: &ParsedQuery,
    transport: Transport,
    buf_len: usize,
    fill: impl FnOnce(&mut ResponseBuilder<'_>) -> Vec<AppendOutcome>,
) {
    let mut buf = vec![0u8; buf_len];
    let Some(mut b) = ResponseBuilder::new(
        &mut buf,
        query,
        transport,
        MAX_EDNS_UDP_PAYLOAD_U16,
        true,
        false,
    ) else {
        *h = golden_fnv1a64(*h, &[0xEE]);
        return;
    };
    let outcomes = fill(&mut b);
    let len = b.finish();
    for o in &outcomes {
        *h = golden_fnv1a64(*h, &[u8::from(*o == AppendOutcome::Added)]);
    }
    *h = golden_fnv1a64(*h, &u32::try_from(len).unwrap().to_le_bytes());
    *h = golden_fnv1a64(*h, &buf[..len]);
}

/// Resolves one query through the catalog and folds the outcome into `h`.
fn golden_resolve(
    h: &mut u64,
    cat: &DnsCatalog,
    id: u16,
    name: &str,
    qtype: RecordType,
    transport: Transport,
    edns: Option<u16>,
) {
    let q = build_query(id, name, qtype, edns);
    let mut out = vec![0u8; MAX_TCP_MESSAGE_LEN];
    match cat.resolve_packet(&q, transport, MAX_EDNS_UDP_PAYLOAD_U16, false, &mut out) {
        ResolveOutcome::Responded { len, rcode, flags } => {
            *h = golden_fnv1a64(*h, &[1, flags]);
            *h = golden_fnv1a64(*h, &rcode.0.to_le_bytes());
            *h = golden_fnv1a64(*h, &u32::try_from(len).unwrap().to_le_bytes());
            *h = golden_fnv1a64(*h, &out[..len]);
        }
        ResolveOutcome::Upstream => *h = golden_fnv1a64(*h, &[2]),
        ResolveOutcome::Drop => *h = golden_fnv1a64(*h, &[3]),
    }
}

/// FNV-1a 64 digest over a fixed fixture of rendered responses: QNAMEs with
/// more labels than the 24-entry compression table (34 and 127 labels, plus
/// the 23/24/25-label boundary), many answers sharing seeded and unseeded
/// suffixes, A/AAAA/CNAME/PTR/SRV/TXT/HINFO/SOA, NXDOMAIN, legacy-UDP and EDNS
/// truncation, TCP, a too-small buffer, and catalog-resolved responses.
#[test]
#[ignore = "golden pending pin"]
fn golden_response_bytes_compression_pointer_choices() {
    let mut h = GOLDEN_FNV64_OFFSET;

    let soa_owner = golden_wire("cluster.local");
    let soa_mname = golden_wire("ns.dns.cluster.local");
    let soa_rname = golden_wire("hostmaster.cluster.local");
    let soa = SoaParams {
        owner_wire: &soa_owner,
        mname_wire: &soa_mname,
        rname_wire: &soa_rname,
        serial: 1,
        refresh: 7200,
        retry: 1800,
        expire: 86_400,
        minimum: 30,
        ttl: 30,
    };

    // 1. 34-label QNAME: suffixes from label index 24 on (`l24.…`,
    //    `default.svc.cluster.local`, `cluster.local`, ...) are not seeded.
    let deep_labels: Vec<String> = (0..30).map(|i| format!("l{i:02}")).collect();
    let deep_dotted = format!("{}.default.svc.cluster.local", deep_labels.join("."));
    let suffix_from =
        |idx: usize| format!("{}.default.svc.cluster.local", deep_labels[idx..].join("."));
    let q_deep = golden_parsed(0x6001, &deep_dotted, RecordType::A, Some(1232));
    assert_eq!(q_deep.qname.label_count(), 34);
    let web = golden_wire("web.default.svc.cluster.local");
    let own_l05 = golden_wire(&suffix_from(5));
    let tgt_l10 = golden_wire(&format!("x.{}", suffix_from(10)));
    let ptr_l28 = golden_wire(&format!("p.{}", suffix_from(28)));
    let srv_l20 = golden_wire(&format!("srv.{}", suffix_from(20)));
    let tgt_l23 = golden_wire(&format!("y.{}", suffix_from(23)));
    let tgt_l24 = golden_wire(&format!("z.{}", suffix_from(24)));
    let owners_l25: Vec<Vec<u8>> = (0..10)
        .map(|i| golden_wire(&format!("h{i}.{}", suffix_from(25))))
        .collect();
    let owners_l03: Vec<Vec<u8>> = (0..6)
        .map(|i| golden_wire(&format!("g{i}.{}", suffix_from(3))))
        .collect();
    golden_render(&mut h, &q_deep, Transport::Udp, MAX_EDNS_UDP_PAYLOAD, |b| {
        let mut out = vec![
            b.add_answer_a(30, Ipv4Addr::new(10, 0, 0, 1)),
            b.add_answer_aaaa(30, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            b.add_answer_cname(None, 30, &web),
            b.add_answer_cname(Some(own_l05.as_slice()), 30, &tgt_l10),
            b.add_answer_cname(None, 30, &tgt_l23),
            b.add_answer_cname(None, 30, &tgt_l24),
            b.add_answer_ptr(30, &ptr_l28),
            b.add_answer_srv(30, 1, 10, 443, &srv_l20),
            b.add_answer_txt(30, b"golden"),
            b.add_answer_rfc8482_hinfo(30),
        ];
        out.extend(
            owners_l25
                .iter()
                .map(|o| b.add_answer_a_owned(o, 30, Ipv4Addr::new(10, 1, 0, 1))),
        );
        out.extend(
            owners_l03
                .iter()
                .map(|o| b.add_answer_aaaa_owned(o, 30, Ipv6Addr::LOCALHOST)),
        );
        out.extend([
            b.add_answer_srv_owned(&own_l05, 30, 0, 5, 8080, &web),
            b.add_answer_txt_owned(&tgt_l10, 30, b"suffix"),
            b.add_answer_rfc8482_hinfo_owned(&ptr_l28, 30),
            b.add_authority_soa(&soa),
        ]);
        out
    });

    // 2. Same deep QNAME as NXDOMAIN + Authority SOA (zone owner not seeded).
    golden_render(&mut h, &q_deep, Transport::Udp, MAX_EDNS_UDP_PAYLOAD, |b| {
        b.set_rcode(Rcode::NXDOMAIN);
        vec![b.add_authority_soa(&soa)]
    });

    // 3. Maximal 127-label QNAME (255 wire bytes): seeded suffixes are a×127..a×104.
    let a_run = |n: usize| vec!["a"; n].join(".");
    let max_dotted = a_run(127);
    let q_max = golden_parsed(0x6002, &max_dotted, RecordType::CNAME, Some(1232));
    assert_eq!(q_max.qname.label_count(), 127);
    let tgt_a100 = golden_wire(&format!("b.{}", a_run(100)));
    let tgt_a110 = golden_wire(&format!("c.{}", a_run(110)));
    let tgt_a104 = golden_wire(&format!("d.{}", a_run(104)));
    let tgt_a103 = golden_wire(&format!("e.{}", a_run(103)));
    let own_a1 = golden_wire("a");
    golden_render(&mut h, &q_max, Transport::Udp, MAX_EDNS_UDP_PAYLOAD, |b| {
        vec![
            b.add_answer_cname(None, 30, &tgt_a110),
            b.add_answer_cname(None, 30, &tgt_a104),
            b.add_answer_cname(None, 30, &tgt_a100),
            b.add_answer_cname(None, 30, &tgt_a103),
            b.add_answer_a_owned(&own_a1, 30, Ipv4Addr::new(10, 9, 9, 9)),
            b.add_answer_ptr(30, &tgt_a110),
            b.add_authority_soa(&soa),
        ]
    });

    // 4. Legacy 512 B UDP with the 127-label QNAME: truncation after the first
    //    unseeded target, rollback keeps the compression table consistent.
    let q_max_legacy = golden_parsed(0x6003, &max_dotted, RecordType::CNAME, None);
    golden_render(
        &mut h,
        &q_max_legacy,
        Transport::Udp,
        MAX_EDNS_UDP_PAYLOAD,
        |b| {
            vec![
                b.add_answer_cname(None, 30, &tgt_a110),
                b.add_answer_cname(None, 30, &tgt_a100),
                b.add_answer_cname(None, 30, &tgt_a103),
                b.add_answer_a(30, Ipv4Addr::new(10, 9, 9, 8)),
                b.add_authority_soa(&soa),
            ]
        },
    );

    // 5. Too-small output buffer: `ResponseBuilder::new` must refuse.
    golden_render(&mut h, &q_max, Transport::Udp, 100, |_b| Vec::new());

    // 6. 23 / 24 / 25-label QNAMEs straddling the 24-entry seed limit.
    for (i, n) in [23usize, 24, 25].into_iter().enumerate() {
        let labels: Vec<String> = (0..n).map(|j| format!("n{j}")).collect();
        let dotted = labels.join(".");
        let q = golden_parsed(
            0x6100 + u16::try_from(i).unwrap(),
            &dotted,
            RecordType::PTR,
            None,
        );
        assert_eq!(q.qname.label_count(), n);
        let last = golden_wire(&labels[n - 1]);
        let last2 = golden_wire(&format!("z.{}", labels[n - 2..].join(".")));
        golden_render(&mut h, &q, Transport::Udp, MAX_UDP_PAYLOAD_LEGACY, |b| {
            vec![
                b.add_answer_cname(None, 30, &last),
                b.add_answer_ptr(30, &last2),
                b.add_answer_a_owned(&last2, 30, Ipv4Addr::new(10, 2, 0, 1)),
                b.add_answer_a_owned(&last, 30, Ipv4Addr::new(10, 2, 0, 2)),
            ]
        });
    }

    // 7. Shallow QNAME whose answers fill the compression table (5 seeded + new
    //    owner labels) and keep going past it.
    let q_shallow = golden_parsed(
        0x6200,
        "web.default.svc.cluster.local",
        RecordType::A,
        Some(1232),
    );
    let shallow_owners: Vec<Vec<u8>> = (0..30)
        .map(|i| golden_wire(&format!("h{i}.s{}.default.svc.cluster.local", i % 3)))
        .collect();
    golden_render(
        &mut h,
        &q_shallow,
        Transport::Udp,
        MAX_EDNS_UDP_PAYLOAD,
        |b| {
            let mut out: Vec<AppendOutcome> = shallow_owners
                .iter()
                .map(|o| b.add_answer_a_owned(o, 30, Ipv4Addr::new(10, 3, 0, 1)))
                .collect();
            out.extend([b.add_authority_soa(&soa)]);
            out
        },
    );

    // 8. Legacy 512 B UDP truncation with many suffix-sharing AAAA owners.
    let q_trunc = golden_parsed(
        0x6300,
        "fleet.scale.svc.cluster.local",
        RecordType::AAAA,
        None,
    );
    let trunc_owners: Vec<Vec<u8>> = (0..40)
        .map(|i| golden_wire(&format!("pod-{i}.fleet.scale.svc.cluster.local")))
        .collect();
    golden_render(
        &mut h,
        &q_trunc,
        Transport::Udp,
        MAX_EDNS_UDP_PAYLOAD,
        |b| {
            let mut out: Vec<AppendOutcome> = trunc_owners
                .iter()
                .map(|o| b.add_answer_aaaa_owned(o, 30, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 7)))
                .collect();
            out.extend([b.add_authority_soa(&soa)]);
            out
        },
    );

    // 9. TCP with the deep QNAME and many owned answers sharing unseeded suffixes.
    let q_deep_tcp = golden_parsed(0x6400, &deep_dotted, RecordType::A, None);
    golden_render(&mut h, &q_deep_tcp, Transport::Tcp, 4096, |b| {
        (0u8..60)
            .map(|i| {
                let owner = &owners_l25[usize::from(i % 10)];
                b.add_answer_a_owned(owner, 30, Ipv4Addr::new(10, 4, 0, i))
            })
            .collect()
    });

    // 10. Catalog-resolved responses, including deep QNAMEs (34-label ip6.arpa
    //     PTR and 34-label NXDOMAIN) and a truncated headless answer.
    let cat = sample_catalog();
    let deep_nx_max = format!("{}.svc.cluster.local", a_run(118));
    let catalog_cases: &[(&str, RecordType, Option<u16>)] = &[
        ("web.default.svc.cluster.local", RecordType::A, Some(1232)),
        (
            "WeB.DeFault.svc.cluster.local",
            RecordType::AAAA,
            Some(1232),
        ),
        ("web.default.svc.cluster.local", RecordType::ANY, None),
        (
            "_http._tcp.web.default.svc.cluster.local",
            RecordType::SRV,
            Some(1232),
        ),
        (
            "_pg._tcp.db.prod.svc.cluster.local",
            RecordType::SRV,
            Some(1232),
        ),
        ("db.prod.svc.cluster.local", RecordType::A, None),
        (
            "db-0.db.prod.svc.cluster.local",
            RecordType::AAAA,
            Some(1232),
        ),
        (
            "ext-api.default.svc.cluster.local",
            RecordType::CNAME,
            Some(1232),
        ),
        (
            "ext-api.default.svc.cluster.local",
            RecordType::A,
            Some(1232),
        ),
        (
            "web-alias.prod.svc.cluster.local",
            RecordType::A,
            Some(1232),
        ),
        ("dns-version.cluster.local", RecordType::TXT, Some(1232)),
        ("cluster.local", RecordType::SOA, Some(1232)),
        ("10.0.96.10.in-addr.arpa", RecordType::PTR, Some(1232)),
        ("55.1.244.10.in-addr.arpa", RecordType::PTR, None),
        (
            "2.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            RecordType::PTR,
            Some(1232),
        ),
        (
            "9.9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            RecordType::PTR,
            Some(1232),
        ),
        (
            "kube-dns.kube-system.svc.cluster.local",
            RecordType::AAAA,
            Some(1232),
        ),
        ("empty.prod.svc.cluster.local", RecordType::A, Some(1232)),
        ("missing.default.svc.cluster.local", RecordType::A, None),
        (deep_dotted.as_str(), RecordType::A, Some(1232)),
        (deep_dotted.as_str(), RecordType::AAAA, None),
        (deep_nx_max.as_str(), RecordType::A, Some(1232)),
    ];
    for (i, &(name, qtype, edns)) in catalog_cases.iter().enumerate() {
        let id = 0x7000 + u16::try_from(i).unwrap();
        golden_resolve(&mut h, &cat, id, name, qtype, Transport::Udp, edns);
        golden_resolve(&mut h, &cat, id, name, qtype, Transport::Tcp, edns);
    }

    let mut fleet = CatalogBuilder::new();
    let eps: Vec<EndpointRecord> = (0u8..100u8)
        .map(|i| {
            EndpointRecord::with_hostname(
                IpAddr::V4(Ipv4Addr::new(10, 244, 0, i + 1)),
                format!("pod-{i}"),
            )
        })
        .collect();
    fleet.add_service(ServiceRecord::headless("scale", "fleet", eps, vec![]));
    let fleet = fleet.build().unwrap();
    for (i, edns) in [None, Some(4096)].into_iter().enumerate() {
        let id = 0x7100 + u16::try_from(i).unwrap();
        for transport in [Transport::Udp, Transport::Tcp] {
            golden_resolve(
                &mut h,
                &fleet,
                id,
                "fleet.scale.svc.cluster.local",
                RecordType::A,
                transport,
                edns,
            );
        }
    }

    const GOLDEN: u64 = 0; // owner pins from 87613e85
    assert_eq!(h, GOLDEN, "golden response digest measured {h:#018x}");
}

#[test]
fn external_name_out_of_zone_cname_chased_recursively_udp_and_tcp() {
    let (upstream_udp, upstream_tcp, upstream_addr) = bind_dual_transport_mock();
    upstream_udp
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    upstream_tcp.set_nonblocking(true).unwrap();

    let stop_mock = Arc::new(AtomicBool::new(false));
    let mock_stop = Arc::clone(&stop_mock);
    let mock_thread = thread::Builder::new()
        .name("mock-ext-cname-up".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut mock_cat_b = CatalogBuilder::with_config(CatalogConfig {
                cluster_domain: "example".to_owned(),
                ..CatalogConfig::default()
            });
            mock_cat_b.add_service(ServiceRecord::cluster_ip(
                "ext",
                "api",
                vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))],
                vec![],
            ));
            let mock_cat = mock_cat_b.build().unwrap();
            let mut rx = [0u8; 2048];
            let mut tx = [0u8; 2048];
            while !mock_stop.load(Ordering::Acquire) {
                if let Ok((n, peer)) = upstream_udp.recv_from(&mut rx) {
                    if n >= DNS_HEADER_LEN {
                        if let ResolveOutcome::Responded { len, .. } =
                            mock_cat.resolve_packet(&rx[..n], Transport::Udp, 1232, true, &mut tx)
                        {
                            drop(upstream_udp.send_to(&tx[..len], peer));
                        }
                    }
                }
                if let Ok((mut stream, _)) = upstream_tcp.accept() {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut len_hdr = [0u8; 2];
                    if stream.read_exact(&mut len_hdr).is_ok() {
                        let req_len = usize::from(u16::from_be_bytes(len_hdr));
                        if req_len >= DNS_HEADER_LEN
                            && req_len <= rx.len()
                            && stream.read_exact(&mut rx[..req_len]).is_ok()
                        {
                            if let ResolveOutcome::Responded { len, .. } = mock_cat.resolve_packet(
                                &rx[..req_len],
                                Transport::Tcp,
                                1232,
                                true,
                                &mut tx,
                            ) {
                                let out_len = u16::try_from(len).unwrap().to_be_bytes();
                                drop(stream.write_all(&out_len));
                                drop(stream.write_all(&tx[..len]));
                            }
                        }
                    }
                }
            }
        })
        .unwrap();

    let mut cat_b = CatalogBuilder::new();
    cat_b.add_service(ServiceRecord::external_name(
        "default",
        "ext-api",
        "api.ext.svc.example",
    ));
    let cat = Arc::new(cat_b.build().unwrap());
    let mut cfg = DnsServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.tcp_bind = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.upstreams = vec![upstream_addr];
    cfg.upstream_timeout = Duration::from_secs(2);
    let server = DnsServer::start(cfg, cat).expect("start dns server");

    let q = build_query(
        0xCAFE,
        "ext-api.default.svc.cluster.local",
        RecordType::A,
        Some(1232),
    );

    // 1. UDP chase: must return CNAME + chased A (198.51.100.42), NOERROR, RA=1.
    let udp_resp = decode_response(&udp_exchange(server.udp_local_addr(), &q));
    assert_eq!(udp_resp.header.id, 0xCAFE);
    assert_eq!(udp_resp.full_rcode(), Rcode::NOERROR);
    assert!(udp_resp.header.ra());
    assert!(
        udp_resp.answers.len() >= 2,
        "expected CNAME + chased A in UDP answer, got {:?}",
        udp_resp.answers
    );
    assert!(
        udp_resp
            .answers
            .iter()
            .any(|a| matches!(a.rdata, DecodedRdata::Cname(_))),
        "missing CNAME in UDP reply: {:?}",
        udp_resp.answers
    );
    assert!(
        udp_resp
            .answers
            .iter()
            .any(|a| a.rdata == DecodedRdata::A(Ipv4Addr::new(198, 51, 100, 42))),
        "missing chased A=198.51.100.42 in UDP reply: {:?}",
        udp_resp.answers
    );

    // 2. TCP chase: same CNAME + A answer over TCP.
    let tcp_resp = decode_response(&tcp_exchange(server.tcp_local_addr().unwrap(), &q));
    assert_eq!(tcp_resp.header.id, 0xCAFE);
    assert_eq!(tcp_resp.full_rcode(), Rcode::NOERROR);
    assert!(tcp_resp.answers.len() >= 2);
    assert!(
        tcp_resp
            .answers
            .iter()
            .any(|a| a.rdata == DecodedRdata::A(Ipv4Addr::new(198, 51, 100, 42))),
        "missing chased A=198.51.100.42 in TCP reply: {:?}",
        tcp_resp.answers
    );

    server.shutdown();
    stop_mock.store(true, Ordering::Release);
    drop(mock_thread.join());
}
