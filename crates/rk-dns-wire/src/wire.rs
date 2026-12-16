//! Zero-allocation RFC 1035 + EDNS0 (RFC 6891) wire parser and in-place encoder.
//!
//! All hot parsing and encoding paths operate strictly on caller-owned buffers
//! with zero heap allocations, zero `unsafe`, and zero panicking slice indexing.

#![forbid(unsafe_code)]

use core::net::{Ipv4Addr, Ipv6Addr};

use crate::error::{DnsError, DnsErrorKind};

/// Fixed DNS header length in bytes (RFC 1035 §4.1.1).
pub const DNS_HEADER_LEN: usize = 12;

/// Classic RFC 1035 UDP payload limit when no EDNS0 OPT record is present (`u16`).
pub const MAX_UDP_PAYLOAD_LEGACY_U16: u16 = 512;

/// ADR-023 / DNS Flag Day 2020 EDNS0 UDP payload cap (`u16`).
pub const MAX_EDNS_UDP_PAYLOAD_U16: u16 = 1232;

/// Classic RFC 1035 UDP payload limit when no EDNS0 OPT record is present.
pub const MAX_UDP_PAYLOAD_LEGACY: usize = MAX_UDP_PAYLOAD_LEGACY_U16 as usize;

/// ADR-023 / DNS Flag Day 2020 EDNS0 UDP payload cap (zero IPv6/Tailscale
/// 1280-MTU fragmentation).
pub const MAX_EDNS_UDP_PAYLOAD: usize = MAX_EDNS_UDP_PAYLOAD_U16 as usize;

/// Maximum RFC 1035 DNS message length over TCP (2-byte length prefix).
pub const MAX_TCP_MESSAGE_LEN: usize = 65_535;

/// Maximum uncompressed wire length of a DNS domain name (RFC 1035 §2.3.4).
pub const MAX_NAME_WIRE_LEN: usize = 255;

/// Maximum length of a single DNS label in octets (RFC 1035 §2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// Maximum number of non-root labels in a valid 255-byte domain name.
pub const MAX_LABELS: usize = 127;

/// Maximum RFC 1035 compression pointer hops allowed while decoding a name.
pub const MAX_COMPRESSION_JUMPS: usize = 16;

/// Two-byte RFC 1035 compression pointer targeting QNAME at byte offset 12.
pub const QNAME_COMPRESSION_PTR: [u8; 2] = [0xC0, 0x0C];

/// Fixed wire size of an empty EDNS0 OPT pseudo-RR (root name + 10-byte RR header).
pub const EDNS_OPT_RR_LEN: usize = 11;

// Header flag masks.
const FLAG_QR: u16 = 0x8000;
const FLAG_OPCODE_MASK: u16 = 0x7800;
const FLAG_OPCODE_SHIFT: u32 = 11;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const FLAG_AD: u16 = 0x0020;
const FLAG_CD: u16 = 0x0010;
const FLAG_RCODE_MASK: u16 = 0x000F;

/// DNS transport framing mode controlling response payload limits.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum Transport {
    /// UDP datagram transport (capped at 512 B legacy or `[512, 1232]` EDNS0).
    Udp = 0,
    /// RFC 1035 TCP transport (2-byte length prefix, up to 65,535 B).
    Tcp = 1,
}

const _: () = assert!(core::mem::size_of::<Transport>() == 1);

/// DNS Resource Record Type (`QTYPE` / `TYPE`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct RecordType(pub u16);

const _: () = assert!(core::mem::size_of::<RecordType>() == 2);

impl RecordType {
    /// IPv4 host address (`1`).
    pub const A: Self = Self(1);
    /// Authoritative name server (`2`).
    pub const NS: Self = Self(2);
    /// Canonical name alias (`5`).
    pub const CNAME: Self = Self(5);
    /// Start of a zone of authority (`6`).
    pub const SOA: Self = Self(6);
    /// Domain name pointer (`12`).
    pub const PTR: Self = Self(12);
    /// Host information (`13`, used by RFC 8482 minimal `ANY` response).
    pub const HINFO: Self = Self(13);
    /// Text strings (`16`).
    pub const TXT: Self = Self(16);
    /// IPv6 host address (`28`).
    pub const AAAA: Self = Self(28);
    /// Service locator (`33`, RFC 2782).
    pub const SRV: Self = Self(33);
    /// EDNS0 pseudo-RR (`41`, RFC 6891).
    pub const OPT: Self = Self(41);
    /// Transaction Signature (`250`, RFC 8945).
    pub const TSIG: Self = Self(250);
    /// Any/all cached records (`255`, RFC 8482).
    pub const ANY: Self = Self(255);

    /// Returns the raw big-endian wire code.
    #[inline]
    #[must_use]
    pub const fn code(self) -> u16 {
        self.0
    }
}

/// DNS Query/Record Class (`QCLASS` / `CLASS`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct DnsClass(pub u16);

const _: () = assert!(core::mem::size_of::<DnsClass>() == 2);

impl DnsClass {
    /// Internet class (`1`).
    pub const IN: Self = Self(1);
    /// Chaos class (`3`).
    pub const CH: Self = Self(3);
    /// Hesiod class (`4`).
    pub const HS: Self = Self(4);
    /// Any class (`255`).
    pub const ANY: Self = Self(255);

    /// Returns the raw wire code.
    #[inline]
    #[must_use]
    pub const fn code(self) -> u16 {
        self.0
    }
}

/// DNS Header Opcode (4-bit field).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(transparent)]
pub struct Opcode(pub u8);

const _: () = assert!(core::mem::size_of::<Opcode>() == 1);

impl Opcode {
    /// Standard query (`0`).
    pub const QUERY: Self = Self(0);
    /// Inverse query (`1`, obsolete).
    pub const IQUERY: Self = Self(1);
    /// Server status request (`2`).
    pub const STATUS: Self = Self(2);
    /// Zone change notification (`4`).
    pub const NOTIFY: Self = Self(4);
    /// Dynamic update (`5`).
    pub const UPDATE: Self = Self(5);
}

/// DNS 12-bit extended response code (RFC 1035 + RFC 6891).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(transparent)]
pub struct Rcode(pub u16);

const _: () = assert!(core::mem::size_of::<Rcode>() == 2);

impl Rcode {
    /// No error condition (`0`).
    pub const NOERROR: Self = Self(0);
    /// Format error (`1`).
    pub const FORMERR: Self = Self(1);
    /// Server failure (`2`).
    pub const SERVFAIL: Self = Self(2);
    /// Non-existent domain (`3`).
    pub const NXDOMAIN: Self = Self(3);
    /// Not implemented (`4`).
    pub const NOTIMP: Self = Self(4);
    /// Query refused (`5`).
    pub const REFUSED: Self = Self(5);
    /// Bad EDNS0 OPT version (`16`, RFC 6891 §6.1.3).
    pub const BADVERS: Self = Self(16);

    /// Lower 4 bits placed in the DNS header flags field.
    #[inline]
    #[must_use]
    pub const fn low4(self) -> u16 {
        self.0 & 0x000F
    }

    /// Upper 8 bits placed in the EDNS0 OPT TTL field.
    #[inline]
    #[must_use]
    pub const fn high8(self) -> u8 {
        let [_, lo] = (self.0 >> 4).to_be_bytes();
        lo
    }

    /// Combines a header low 4-bit rcode with an OPT upper 8-bit extended rcode.
    #[inline]
    #[must_use]
    pub const fn from_parts(low4: u16, high8: u8) -> Self {
        Self((low4 & 0x000F) | ((high8 as u16) << 4))
    }
}

/// Decoded 12-byte RFC 1035 DNS header.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DnsHeader {
    /// Transaction identifier.
    pub id: u16,
    /// Raw 16-bit flags word.
    pub flags: u16,
    /// Question count (`QDCOUNT`).
    pub qdcount: u16,
    /// Answer RR count (`ANCOUNT`).
    pub ancount: u16,
    /// Authority RR count (`NSCOUNT`).
    pub nscount: u16,
    /// Additional RR count (`ARCOUNT`).
    pub arcount: u16,
}

const _: () = assert!(core::mem::size_of::<DnsHeader>() == DNS_HEADER_LEN);

impl DnsHeader {
    /// Parses a 12-byte header from the prefix of `packet`.
    #[inline]
    #[must_use]
    pub fn parse(packet: &[u8]) -> Option<Self> {
        let hdr = packet.get(..DNS_HEADER_LEN)?;
        let id = read_u16_be(hdr, 0)?;
        let flags = read_u16_be(hdr, 2)?;
        let qdcount = read_u16_be(hdr, 4)?;
        let ancount = read_u16_be(hdr, 6)?;
        let nscount = read_u16_be(hdr, 8)?;
        let arcount = read_u16_be(hdr, 10)?;
        Some(Self {
            id,
            flags,
            qdcount,
            ancount,
            nscount,
            arcount,
        })
    }

    /// Encodes the header into the first 12 bytes of `out`.
    #[inline]
    pub fn write_to(self, out: &mut [u8]) -> bool {
        let Some(dst) = out.get_mut(..DNS_HEADER_LEN) else {
            return false;
        };
        let [i0, i1] = self.id.to_be_bytes();
        let [f0, f1] = self.flags.to_be_bytes();
        let [q0, q1] = self.qdcount.to_be_bytes();
        let [a0, a1] = self.ancount.to_be_bytes();
        let [n0, n1] = self.nscount.to_be_bytes();
        let [r0, r1] = self.arcount.to_be_bytes();
        dst.copy_from_slice(&[i0, i1, f0, f1, q0, q1, a0, a1, n0, n1, r0, r1]);
        true
    }

    /// Returns `true` if the `QR` bit is set (message is a response).
    #[inline]
    #[must_use]
    pub const fn is_response(self) -> bool {
        (self.flags & FLAG_QR) != 0
    }

    /// Returns the 4-bit opcode.
    #[inline]
    #[must_use]
    pub const fn opcode(self) -> Opcode {
        let [_, lo] = ((self.flags & FLAG_OPCODE_MASK) >> FLAG_OPCODE_SHIFT).to_be_bytes();
        Opcode(lo)
    }

    /// Returns `true` if the `AA` (Authoritative Answer) bit is set.
    #[inline]
    #[must_use]
    pub const fn aa(self) -> bool {
        (self.flags & FLAG_AA) != 0
    }

    /// Returns `true` if the `TC` (TrunCation) bit is set.
    #[inline]
    #[must_use]
    pub const fn tc(self) -> bool {
        (self.flags & FLAG_TC) != 0
    }

    /// Returns `true` if the `RD` (Recursion Desired) bit is set.
    #[inline]
    #[must_use]
    pub const fn rd(self) -> bool {
        (self.flags & FLAG_RD) != 0
    }

    /// Returns `true` if the `RA` (Recursion Available) bit is set.
    #[inline]
    #[must_use]
    pub const fn ra(self) -> bool {
        (self.flags & FLAG_RA) != 0
    }

    /// Returns `true` if the `AD` (Authentic Data) bit is set (RFC 4035).
    #[inline]
    #[must_use]
    pub const fn ad(self) -> bool {
        (self.flags & FLAG_AD) != 0
    }

    /// Returns `true` if the `CD` (Checking Disabled) bit is set (RFC 4035).
    #[inline]
    #[must_use]
    pub const fn cd(self) -> bool {
        (self.flags & FLAG_CD) != 0
    }

    /// Returns the lower 4-bit header response code.
    #[inline]
    #[must_use]
    pub const fn rcode_low4(self) -> Rcode {
        Rcode(self.flags & FLAG_RCODE_MASK)
    }
}

/// Parsed EDNS0 OPT pseudo-RR parameters (RFC 6891).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct EdnsOpt {
    /// Requestor's advertised UDP payload size (from OPT `CLASS`).
    pub udp_payload_size: u16,
    /// EDNS extended flags (bit 15 = `DO`, DNSSEC OK).
    pub flags: u16,
    /// Upper 8 bits of extended RCODE.
    pub ext_rcode: u8,
    /// EDNS version (must be `0`; nonzero yields `BADVERS`).
    pub version: u8,
}

const _: () = assert!(core::mem::size_of::<EdnsOpt>() <= 8);

impl EdnsOpt {
    /// DNSSEC OK (`DO`) flag bit in the OPT flags word.
    pub const FLAG_DO: u16 = 0x8000;

    /// Returns `true` when the client requested DNSSEC OK (`DO`).
    #[inline]
    #[must_use]
    pub const fn dnssec_ok(self) -> bool {
        (self.flags & Self::FLAG_DO) != 0
    }

    /// Computes the clamped UDP response budget in `[512, server_cap]`.
    #[inline]
    #[must_use]
    pub fn effective_udp_payload(self, server_cap: u16) -> usize {
        let cap = server_cap.clamp(MAX_UDP_PAYLOAD_LEGACY_U16, MAX_EDNS_UDP_PAYLOAD_U16);
        let effective = self.udp_payload_size.clamp(MAX_UDP_PAYLOAD_LEGACY_U16, cap);
        usize::from(effective)
    }
}

/// Uncompressed RFC 1035 domain name stored inline with O(1) label indexing.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WireName {
    wire: [u8; 256],
    label_offsets: [u8; MAX_LABELS],
    len: u16,
    label_count: u8,
}

const _: () = assert!(core::mem::size_of::<WireName>() <= 512);

impl WireName {
    /// Returns the root domain name `.` (`[0x00]`).
    #[inline]
    #[must_use]
    pub const fn root() -> Self {
        Self {
            wire: [0u8; 256],
            label_offsets: [0u8; MAX_LABELS],
            len: 1,
            label_count: 0,
        }
    }

    /// Parses a presentation-format dotted domain name (e.g. `"svc.cluster.local"`
    /// or `"svc.cluster.local."`) into uncompressed wire format.
    pub fn from_dotted(dotted: &str) -> Result<Self, DnsError> {
        let trimmed = dotted.strip_suffix('.').unwrap_or(dotted);
        if trimmed.is_empty() {
            return Ok(Self::root());
        }
        let mut out = Self::root();
        let mut pos: usize = 0;
        let mut count: usize = 0;

        for label in trimmed.split('.') {
            let bytes = label.as_bytes();
            if bytes.is_empty() || bytes.len() > MAX_LABEL_LEN {
                return Err(DnsError::new(
                    DnsErrorKind::InvalidName,
                    "empty or >63-byte DNS label",
                ));
            }
            if count >= MAX_LABELS || pos.saturating_add(1 + bytes.len() + 1) > MAX_NAME_WIRE_LEN {
                return Err(DnsError::new(
                    DnsErrorKind::NameTooLong,
                    "DNS name exceeds 255 wire bytes",
                ));
            }
            let Ok(pos_u8) = u8::try_from(pos) else {
                return Err(DnsError::new(
                    DnsErrorKind::NameTooLong,
                    "DNS label offset overflow",
                ));
            };
            let Ok(len_u8) = u8::try_from(bytes.len()) else {
                return Err(DnsError::new(
                    DnsErrorKind::InvalidName,
                    "DNS label length overflow",
                ));
            };
            if let Some(slot) = out.label_offsets.get_mut(count) {
                *slot = pos_u8;
            }
            if let Some(len_slot) = out.wire.get_mut(pos) {
                *len_slot = len_u8;
            }
            if let Some(dst) = out.wire.get_mut(pos + 1..pos + 1 + bytes.len()) {
                dst.copy_from_slice(bytes);
            }
            pos += 1 + bytes.len();
            count += 1;
        }

        if let Some(term) = out.wire.get_mut(pos) {
            *term = 0;
        }
        out.len = u16::try_from(pos + 1).unwrap_or(255);
        out.label_count = u8::try_from(count).unwrap_or(127);
        Ok(out)
    }

    /// Decodes a possibly compressed RFC 1035 domain name starting at `offset` in
    /// `packet`, returning `(WireName, next_offset_in_packet)`.
    ///
    /// Rejects forward/cyclic compression loops, reserved label types (`01`/`10`),
    /// labels > 63 bytes, names > 255 wire bytes, and out-of-bounds reads with
    /// zero heap allocations.
    pub fn decode_from_packet(
        packet: &[u8],
        offset: usize,
    ) -> Result<(Self, usize), WireParseFail> {
        let mut name = Self::root();
        let mut out_pos: usize = 0;
        let mut label_count: usize = 0;
        let mut cur = offset;
        let mut end_offset: Option<usize> = None;
        let mut jumps: usize = 0;
        let mut ptr_bound: usize = offset;

        loop {
            let Some(&tag) = packet.get(cur) else {
                return Err(WireParseFail::InvalidName);
            };
            let top2 = tag & 0xC0;
            if tag == 0 {
                let next_after = match end_offset {
                    Some(e) => e,
                    None => cur + 1,
                };
                if out_pos >= MAX_NAME_WIRE_LEN {
                    return Err(WireParseFail::NameTooLong);
                }
                if let Some(term) = name.wire.get_mut(out_pos) {
                    *term = 0;
                }
                name.len = u16::try_from(out_pos + 1).map_err(|_err| WireParseFail::NameTooLong)?;
                name.label_count =
                    u8::try_from(label_count).map_err(|_err| WireParseFail::NameTooLong)?;
                return Ok((name, next_after));
            }
            if top2 == 0xC0 {
                let Some(&b2) = packet.get(cur + 1) else {
                    return Err(WireParseFail::InvalidName);
                };
                if end_offset.is_none() {
                    end_offset = Some(cur + 2);
                }
                let ptr = (usize::from(tag & 0x3F) << 8) | usize::from(b2);
                if ptr < DNS_HEADER_LEN || ptr >= ptr_bound || ptr >= packet.len() {
                    return Err(WireParseFail::CompressionLoop);
                }
                if jumps >= MAX_COMPRESSION_JUMPS {
                    return Err(WireParseFail::CompressionLoop);
                }
                ptr_bound = ptr;
                jumps += 1;
                cur = ptr;
                continue;
            }
            if top2 != 0 {
                return Err(WireParseFail::InvalidName);
            }
            let lab_len = usize::from(tag);
            if lab_len > MAX_LABEL_LEN {
                return Err(WireParseFail::InvalidName);
            }
            let label_start = cur + 1;
            let label_end = label_start + lab_len;
            let Some(label_bytes) = packet.get(label_start..label_end) else {
                return Err(WireParseFail::InvalidName);
            };
            if label_count >= MAX_LABELS || out_pos + 1 + lab_len + 1 > MAX_NAME_WIRE_LEN {
                return Err(WireParseFail::NameTooLong);
            }
            let off_u8 = u8::try_from(out_pos).map_err(|_err| WireParseFail::NameTooLong)?;
            if let Some(off_slot) = name.label_offsets.get_mut(label_count) {
                *off_slot = off_u8;
            }
            if let Some(len_slot) = name.wire.get_mut(out_pos) {
                *len_slot = tag;
            }
            if let Some(dst) = name.wire.get_mut(out_pos + 1..out_pos + 1 + lab_len) {
                dst.copy_from_slice(label_bytes);
            }
            out_pos += 1 + lab_len;
            label_count += 1;
            cur = label_end;
        }
    }

    /// Returns the uncompressed wire-format bytes (including trailing `0x00`).
    #[inline]
    #[must_use]
    pub fn wire_bytes(&self) -> &[u8] {
        self.wire.get(..usize::from(self.len)).unwrap_or(&[0])
    }

    /// Returns the number of labels (excluding root).
    #[inline]
    #[must_use]
    pub const fn label_count(&self) -> usize {
        self.label_count as usize
    }

    /// Returns the `index`-th label from the left (`0` = leftmost label).
    #[inline]
    #[must_use]
    pub fn label(&self, index: usize) -> Option<&[u8]> {
        if index >= usize::from(self.label_count) {
            return None;
        }
        let off = usize::from(*self.label_offsets.get(index)?);
        let len = usize::from(*self.wire.get(off)?);
        self.wire.get(off + 1..off + 1 + len)
    }

    /// Returns the `index`-th label from the right (`0` = TLD / rightmost label).
    #[inline]
    #[must_use]
    pub fn label_from_right(&self, index: usize) -> Option<&[u8]> {
        let count = usize::from(self.label_count);
        let left_idx = count.checked_sub(1 + index)?;
        self.label(left_idx)
    }

    /// Returns the byte offset of label `index` within [`Self::wire_bytes`].
    #[inline]
    #[must_use]
    pub fn label_wire_offset(&self, index: usize) -> Option<usize> {
        if index >= usize::from(self.label_count) {
            return None;
        }
        self.label_offsets.get(index).map(|&o| usize::from(o))
    }

    /// Case-insensitively checks whether this name ends with the given slice of
    /// ASCII labels (ordered left-to-right, e.g. `&[b"cluster", b"local"]`).
    #[must_use]
    pub fn ends_with_labels(&self, suffix: &[&[u8]]) -> bool {
        let total = self.label_count();
        if total < suffix.len() {
            return false;
        }
        let start = total - suffix.len();
        for (i, expected) in suffix.iter().enumerate() {
            let Some(actual) = self.label(start + i) else {
                return false;
            };
            if !actual.eq_ignore_ascii_case(expected) {
                return false;
            }
        }
        true
    }

    /// Case-insensitively compares this name against an uncompressed wire-format
    /// byte slice (with trailing `0x00`).
    #[must_use]
    pub fn eq_wire_ignore_ascii_case(&self, other_wire: &[u8]) -> bool {
        wire_eq_ignore_ascii_case(self.wire_bytes(), other_wire)
    }
}

/// Zero-allocation wire parse failure reason.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum WireParseFail {
    /// Malformed label length, reserved label bits, or truncated name.
    InvalidName = 1,
    /// Compression pointer cycle or excessive pointer jumps.
    CompressionLoop = 2,
    /// Uncompressed name exceeded 255 bytes.
    NameTooLong = 3,
}

const _: () = assert!(core::mem::size_of::<WireParseFail>() == 1);

/// Validated single-question DNS query with optional EDNS0 OPT parameters.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ParsedQuery {
    /// Original 12-byte query header.
    pub header: DnsHeader,
    /// Decoded QNAME (original case preserved for RFC 4343 echo).
    pub qname: WireName,
    /// Requested RR type (`QTYPE`).
    pub qtype: RecordType,
    /// Requested RR class (`QCLASS`).
    pub qclass: DnsClass,
    /// EDNS0 parameters (valid when `edns_present != 0`).
    pub edns: EdnsOpt,
    /// `1` if a valid OPT pseudo-RR was present in the query, `0` otherwise.
    pub edns_present: u8,
}

const _: () = assert!(core::mem::size_of::<ParsedQuery>() <= 512);

impl ParsedQuery {
    /// Returns `true` if the query carried an EDNS0 OPT pseudo-RR.
    #[inline]
    #[must_use]
    pub const fn has_edns(&self) -> bool {
        self.edns_present != 0
    }
}

/// Zero-allocation result of parsing an incoming DNS packet.
///
/// The `Query` variant is kept inline (unboxed) so the hot steady-state parse
/// path never touches the heap.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum ParseOutcome {
    /// Well-formed standard query ready for catalog resolution.
    Query(ParsedQuery),
    /// Well-formed question whose EDNS version (`BADVERS`) or class (`REFUSED`)
    /// requires an immediate error response preserving the valid Question
    /// section (and OPT pseudo-RR for `BADVERS` / EDNS queries).
    QueryError {
        /// Parsed query whose Question section must be echoed.
        query: ParsedQuery,
        /// Response code to emit (`BADVERS` or `REFUSED`).
        rcode: Rcode,
    },
    /// Syntactically invalid or unsupported query requiring an immediate
    /// header-only error response (`FORMERR`, `NOTIMP`, `BADVERS`, or `REFUSED`).
    ErrorResponse {
        /// Original header transaction ID.
        id: u16,
        /// Original header flags (for echoing `RD` / `OPCODE`).
        flags: u16,
        /// Response code to emit.
        rcode: Rcode,
        /// `1` if an EDNS0 OPT record should be echoed (required for `BADVERS`).
        include_edns: u8,
    },
    /// Packet shorter than 12 bytes or already marked as a response (`QR = 1`);
    /// silently drop without replying.
    Drop,
}

// The inline `Query` payload is intentional (see above); pin it so the accepted
// large variant cannot silently grow past one `ParsedQuery` plus the rcode/tag.
const _: () =
    assert!(core::mem::size_of::<ParseOutcome>() <= core::mem::size_of::<ParsedQuery>() + 8);

/// Parses a raw incoming DNS query packet without allocating on the heap.
///
/// Enforces:
/// - 12-byte header bounds and `QR = 0`
/// - Standard `OPCODE = QUERY` (`NOTIMP` otherwise)
/// - `QDCOUNT = 1` (`FORMERR` otherwise)
/// - RFC 1035 label bounds & compression pointer loop detection (`FORMERR`)
/// - Optional single RFC 6891 EDNS0 OPT record in `ARCOUNT` with root owner name
///   (`FORMERR` if malformed/duplicate, `BADVERS` if `version != 0`)
/// - Internet class (`IN` or `ANY`; non-IN returns `REFUSED`)
#[must_use]
pub fn parse_query(packet: &[u8]) -> ParseOutcome {
    let Some(header) = DnsHeader::parse(packet) else {
        return ParseOutcome::Drop;
    };
    if header.is_response() {
        return ParseOutcome::Drop;
    }
    if header.opcode() != Opcode::QUERY {
        return ParseOutcome::ErrorResponse {
            id: header.id,
            flags: header.flags,
            rcode: Rcode::NOTIMP,
            include_edns: 0,
        };
    }
    if header.qdcount != 1 {
        return ParseOutcome::ErrorResponse {
            id: header.id,
            flags: header.flags,
            rcode: Rcode::FORMERR,
            include_edns: 0,
        };
    }

    let Ok((qname, after_name)) = WireName::decode_from_packet(packet, DNS_HEADER_LEN) else {
        return ParseOutcome::ErrorResponse {
            id: header.id,
            flags: header.flags,
            rcode: Rcode::FORMERR,
            include_edns: 0,
        };
    };
    let (Some(qtype_raw), Some(qclass_raw)) = (
        read_u16_be(packet, after_name),
        read_u16_be(packet, after_name + 2),
    ) else {
        return ParseOutcome::ErrorResponse {
            id: header.id,
            flags: header.flags,
            rcode: Rcode::FORMERR,
            include_edns: 0,
        };
    };
    let mut valid_offsets = ValidNameOffsets::new();
    record_qname_offsets(&qname, after_name, &mut valid_offsets);

    let mut cursor = after_name + 4;

    // Validate and skip any ANCOUNT / NSCOUNT records in the query.
    let skip_total = usize::from(header.ancount) + usize::from(header.nscount);
    for _ in 0..skip_total {
        let Some(next) = skip_rr(packet, cursor, &mut valid_offsets) else {
            return ParseOutcome::ErrorResponse {
                id: header.id,
                flags: header.flags,
                rcode: Rcode::FORMERR,
                include_edns: 0,
            };
        };
        cursor = next;
    }

    // Parse ARCOUNT, looking for at most one RFC 6891 OPT pseudo-RR.
    let mut edns_present: u8 = 0;
    let mut edns = EdnsOpt::default();
    for _ in 0..usize::from(header.arcount) {
        let Some(parsed_ar) = parse_additional_rr(packet, cursor, &mut valid_offsets) else {
            return ParseOutcome::ErrorResponse {
                id: header.id,
                flags: header.flags,
                rcode: Rcode::FORMERR,
                include_edns: 0,
            };
        };
        cursor = parsed_ar.next_offset;
        if parsed_ar.is_opt != 0 {
            if edns_present != 0 || parsed_ar.owner_is_root == 0 {
                return ParseOutcome::ErrorResponse {
                    id: header.id,
                    flags: header.flags,
                    rcode: Rcode::FORMERR,
                    include_edns: 0,
                };
            }
            edns_present = 1;
            edns = parsed_ar.opt;
        }
    }

    let parsed_query = ParsedQuery {
        header,
        qname,
        qtype: RecordType(qtype_raw),
        qclass: DnsClass(qclass_raw),
        edns,
        edns_present,
    };

    // RFC 6891 §6.1.3: unsupported EDNS version must return BADVERS with OPT(v0)
    // while preserving the valid Question section.
    if edns_present != 0 && edns.version != 0 {
        return ParseOutcome::QueryError {
            query: parsed_query,
            rcode: Rcode::BADVERS,
        };
    }

    if parsed_query.qclass != DnsClass::IN && parsed_query.qclass != DnsClass::ANY {
        return ParseOutcome::QueryError {
            query: parsed_query,
            rcode: Rcode::REFUSED,
        };
    }

    ParseOutcome::Query(parsed_query)
}

/// Zero-allocation 2 KiB stack bitmap of valid prior domain-name label and root
/// terminator offsets covering the full 14-bit RFC 1035 §4.1.4 compression
/// pointer space (`0..16384`).
///
/// Rejects backwards compression pointers that land inside non-name bytes
/// (such as a `0x00` octet inside `QTYPE`, `QCLASS`, RR headers, or opaque
/// RDATA) in O(1) time with zero heap allocations.
/// Number of label/root offsets recorded inline before the exact 2 KiB bitmap
/// is materialized. A normal query records well under this, so the 2 KiB stack
/// clear is skipped entirely on the steady-state path.
const SMALL_OFFSETS: usize = 64;

struct ValidNameOffsets {
    small: [u16; SMALL_OFFSETS],
    small_len: u16,
    big: Option<[u64; 256]>,
}

const _: () = assert!(core::mem::size_of::<ValidNameOffsets>() <= 2208);

impl ValidNameOffsets {
    #[inline]
    const fn new() -> Self {
        Self {
            small: [0u16; SMALL_OFFSETS],
            small_len: 0,
            big: None,
        }
    }

    #[inline]
    fn set(&mut self, offset: usize) {
        if let Some(bits) = self.big.as_mut() {
            mark_offset(bits, offset);
            return;
        }
        let Ok(off) = u16::try_from(offset) else {
            return;
        };
        let idx = usize::from(self.small_len);
        if let Some(slot) = self.small.get_mut(idx) {
            *slot = off;
            self.small_len += 1;
            return;
        }
        // Offset list is full: materialize the exact bitmap once and replay.
        let mut bits = [0u64; 256];
        if let Some(used) = self.small.get(..idx) {
            for &o in used {
                mark_offset(&mut bits, usize::from(o));
            }
        }
        mark_offset(&mut bits, offset);
        self.big = Some(bits);
    }

    #[inline]
    fn contains(&self, offset: usize) -> bool {
        if let Some(bits) = self.big.as_ref() {
            return bits
                .get(offset >> 6)
                .is_some_and(|&word| (word & (1u64 << (offset & 63))) != 0);
        }
        let Ok(off) = u16::try_from(offset) else {
            return false;
        };
        self.small
            .get(..usize::from(self.small_len))
            .is_some_and(|used| used.contains(&off))
    }
}

#[inline]
fn mark_offset(bits: &mut [u64; 256], offset: usize) {
    if let Some(word) = bits.get_mut(offset >> 6) {
        *word |= 1u64 << (offset & 63);
    }
}

fn record_qname_offsets(qname: &WireName, after_name: usize, valid: &mut ValidNameOffsets) {
    for idx in 0..qname.label_count() {
        if let Some(rel) = qname.label_wire_offset(idx) {
            valid.set(DNS_HEADER_LEN + rel);
        }
    }
    if let Some(root_off) = after_name.checked_sub(1) {
        valid.set(root_off);
    }
}

struct AdditionalRr {
    next_offset: usize,
    opt: EdnsOpt,
    is_opt: u8,
    owner_is_root: u8,
}

fn parse_additional_rr(
    packet: &[u8],
    offset: usize,
    valid_offsets: &mut ValidNameOffsets,
) -> Option<AdditionalRr> {
    let first_byte = *packet.get(offset)?;
    let owner_is_root = u8::from(first_byte == 0);
    let after_name = skip_wire_name(packet, offset, valid_offsets)?;
    let rr_type = read_u16_be(packet, after_name)?;
    let rr_class = read_u16_be(packet, after_name + 2)?;
    let rr_ttl = read_u32_be(packet, after_name + 4)?;
    let rdlen = usize::from(read_u16_be(packet, after_name + 8)?);
    let rdata_start = after_name + 10;
    let next_offset = rdata_start.checked_add(rdlen)?;
    if next_offset > packet.len() {
        return None;
    }

    if rr_type == RecordType::OPT.code() {
        // RFC 6891 §6.1.2: validate every OPT option TLV `{CODE: u16, LEN: u16, DATA}`
        // falls cleanly within the OPT RDATA boundaries.
        let mut opt_cur = rdata_start;
        while opt_cur < next_offset {
            if next_offset - opt_cur < 4 {
                return None;
            }
            let opt_len = usize::from(read_u16_be(packet, opt_cur + 2)?);
            opt_cur = opt_cur.checked_add(4)?.checked_add(opt_len)?;
            if opt_cur > next_offset {
                return None;
            }
        }
        let [ext_rcode, version, f0, f1] = rr_ttl.to_be_bytes();
        let flags = u16::from_be_bytes([f0, f1]);
        Some(AdditionalRr {
            next_offset,
            opt: EdnsOpt {
                udp_payload_size: rr_class,
                flags,
                ext_rcode,
                version,
            },
            is_opt: 1,
            owner_is_root,
        })
    } else {
        record_compressible_rdata_names(packet, rr_type, rdata_start, next_offset, valid_offsets)?;
        Some(AdditionalRr {
            next_offset,
            opt: EdnsOpt::default(),
            is_opt: 0,
            owner_is_root,
        })
    }
}

fn skip_rr(packet: &[u8], offset: usize, valid_offsets: &mut ValidNameOffsets) -> Option<usize> {
    let after_name = skip_wire_name(packet, offset, valid_offsets)?;
    let rr_type = read_u16_be(packet, after_name)?;
    // RFC 6891 §6.1.1: OPT pseudo-RR is strictly forbidden in Answer/Authority sections.
    if rr_type == RecordType::OPT.code() {
        return None;
    }
    let rdlen = usize::from(read_u16_be(packet, after_name + 8)?);
    let rdata_start = after_name.checked_add(10)?;
    let next = rdata_start.checked_add(rdlen)?;
    if next > packet.len() {
        return None;
    }
    record_compressible_rdata_names(packet, rr_type, rdata_start, next, valid_offsets)?;
    Some(next)
}

/// Records valid label offsets for RFC 1035 compressible RDATA domain names
/// (RFC 3597 §4 well-known types: NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR,
/// MINFO, MX) so subsequent RRs may legitimately compress against them while
/// opaque RDATA (A, AAAA, TXT, OPT, TSIG, etc.) can never be pointer targets.
fn record_compressible_rdata_names(
    packet: &[u8],
    rr_type: u16,
    rdata_start: usize,
    rdata_end: usize,
    valid_offsets: &mut ValidNameOffsets,
) -> Option<()> {
    match rr_type {
        // Single domain name RDATA: NS(2), MD(3), MF(4), CNAME(5), MB(7), MG(8), MR(9), PTR(12).
        2..=5 | 7..=9 | 12 => {
            let end = skip_wire_name(packet, rdata_start, valid_offsets)?;
            (end == rdata_end).then_some(())
        }
        // SOA(6): MNAME + RNAME + 20-byte fixed timers.
        6 => {
            let after_mname = skip_wire_name(packet, rdata_start, valid_offsets)?;
            let after_rname = skip_wire_name(packet, after_mname, valid_offsets)?;
            (after_rname.checked_add(20) == Some(rdata_end)).then_some(())
        }
        // MINFO(14): RMAILBX + EMAILBX.
        14 => {
            let after_rmail = skip_wire_name(packet, rdata_start, valid_offsets)?;
            let end = skip_wire_name(packet, after_rmail, valid_offsets)?;
            (end == rdata_end).then_some(())
        }
        // MX(15): 2-byte preference + EXCHANGE.
        15 => {
            let name_start = rdata_start.checked_add(2)?;
            if name_start > rdata_end {
                return None;
            }
            let end = skip_wire_name(packet, name_start, valid_offsets)?;
            (end == rdata_end).then_some(())
        }
        _ => Some(()),
    }
}

fn skip_wire_name(
    packet: &[u8],
    offset: usize,
    valid_offsets: &mut ValidNameOffsets,
) -> Option<usize> {
    let mut cur = offset;
    let mut end_offset: Option<usize> = None;
    let mut jumps: usize = 0;
    let mut ptr_bound: usize = offset;
    let mut expanded_bytes: usize = 0;
    let mut label_count: usize = 0;

    loop {
        let &tag = packet.get(cur)?;
        if tag == 0 {
            if expanded_bytes >= MAX_NAME_WIRE_LEN {
                return None;
            }
            if end_offset.is_none() {
                valid_offsets.set(cur);
            }
            return Some(end_offset.unwrap_or(cur + 1));
        }
        let top2 = tag & 0xC0;
        if top2 == 0xC0 {
            let &b2 = packet.get(cur + 1)?;
            if end_offset.is_none() {
                end_offset = Some(cur + 2);
            }
            let ptr = (usize::from(tag & 0x3F) << 8) | usize::from(b2);
            if ptr < DNS_HEADER_LEN
                || ptr >= ptr_bound
                || ptr >= packet.len()
                || !valid_offsets.contains(ptr)
            {
                return None;
            }
            if jumps >= MAX_COMPRESSION_JUMPS {
                return None;
            }
            ptr_bound = ptr;
            jumps += 1;
            cur = ptr;
            continue;
        }
        if top2 != 0 {
            return None;
        }
        let len = usize::from(tag);
        if len > MAX_LABEL_LEN {
            return None;
        }
        let next = cur.checked_add(1)?.checked_add(len)?;
        if next > packet.len() {
            return None;
        }
        expanded_bytes = expanded_bytes.checked_add(1 + len)?;
        label_count += 1;
        if label_count > MAX_LABELS || expanded_bytes + 1 > MAX_NAME_WIRE_LEN {
            return None;
        }
        if end_offset.is_none() {
            valid_offsets.set(cur);
        }
        cur = next;
    }
}

/// Clamps the EDNS0 OPT UDP payload size in a validated query packet to at most
/// `max_udp_size` before forwarding upstream over UDP.
///
/// Preserves the query bytes untouched when the Additional section contains an
/// RFC 8945 `TSIG` record (`RR type 250`) so the cryptographic MAC over OPT is
/// never invalidated.
pub(crate) fn clamp_query_edns_udp_size(packet: &mut [u8], max_udp_size: u16) {
    let Some(header) = DnsHeader::parse(packet) else {
        return;
    };
    if header.qdcount != 1 || header.arcount == 0 {
        return;
    }
    let Ok((qname, after_qname)) = WireName::decode_from_packet(packet, DNS_HEADER_LEN) else {
        return;
    };
    let mut valid_offsets = ValidNameOffsets::new();
    record_qname_offsets(&qname, after_qname, &mut valid_offsets);

    let mut cursor = after_qname.saturating_add(4);
    let skip_total = usize::from(header.ancount) + usize::from(header.nscount);
    for _ in 0..skip_total {
        let Some(next) = skip_rr(packet, cursor, &mut valid_offsets) else {
            return;
        };
        cursor = next;
    }

    let mut opt_patch: Option<(usize, u16)> = None;
    for _ in 0..usize::from(header.arcount) {
        let Some(after_name) = skip_wire_name(packet, cursor, &mut valid_offsets) else {
            return;
        };
        let Some(rr_type) = read_u16_be(packet, after_name) else {
            return;
        };
        let Some(rr_class) = read_u16_be(packet, after_name + 2) else {
            return;
        };
        let Some(rdlen) = read_u16_be(packet, after_name + 8) else {
            return;
        };
        if rr_type == RecordType::TSIG.code() {
            // RFC 8945: TSIG signs the Additional section including OPT; do not
            // rewrite OPT UDP payload size on TSIG-signed queries.
            return;
        }
        if rr_type == RecordType::OPT.code() {
            opt_patch = Some((after_name + 2, rr_class));
        }
        let Some(rdata_start) = after_name.checked_add(10) else {
            return;
        };
        let Some(next) = rdata_start.checked_add(usize::from(rdlen)) else {
            return;
        };
        if next > packet.len() {
            return;
        }
        if record_compressible_rdata_names(packet, rr_type, rdata_start, next, &mut valid_offsets)
            .is_none()
        {
            return;
        }
        cursor = next;
    }

    if let Some((class_offset, rr_class)) = opt_patch {
        if rr_class > max_udp_size {
            write_u16_be(packet, class_offset, max_udp_size);
        }
    }
}

/// Encodes a standard single-question DNS query directly into `out`.
///
/// Useful for callers, loopback clients, and tests without heap allocation.
pub fn encode_query(
    id: u16,
    qname: &WireName,
    qtype: RecordType,
    qclass: DnsClass,
    edns_udp_size: Option<u16>,
    out: &mut [u8],
) -> Result<usize, DnsError> {
    let wire = qname.wire_bytes();
    let opt_len = if edns_udp_size.is_some() {
        EDNS_OPT_RR_LEN
    } else {
        0
    };
    let total = DNS_HEADER_LEN + wire.len() + 4 + opt_len;
    if out.len() < total {
        return Err(DnsError::new(
            DnsErrorKind::BufferTooSmall,
            "query buffer too small",
        ));
    }
    let hdr = DnsHeader {
        id,
        flags: FLAG_RD,
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: u16::from(edns_udp_size.is_some()),
    };
    let _ = hdr.write_to(out);
    if let Some(dst) = out.get_mut(DNS_HEADER_LEN..DNS_HEADER_LEN + wire.len()) {
        dst.copy_from_slice(wire);
    }
    let qmeta = DNS_HEADER_LEN + wire.len();
    write_u16_be(out, qmeta, qtype.code());
    write_u16_be(out, qmeta + 2, qclass.code());
    if let Some(udp_size) = edns_udp_size {
        let opt_off = qmeta + 4;
        if let Some(opt_dst) = out.get_mut(opt_off..opt_off + EDNS_OPT_RR_LEN) {
            write_edns_opt_bytes(opt_dst, udp_size, 0, 0, 0);
        }
    }
    Ok(total)
}

/// Encodes a minimal header-only error response (`FORMERR`, `NOTIMP`, `BADVERS`,
/// `REFUSED`) directly into `out` with zero heap allocations.
#[must_use]
pub fn encode_error_response(
    id: u16,
    req_flags: u16,
    rcode: Rcode,
    include_edns: bool,
    server_edns_cap: u16,
    out: &mut [u8],
) -> usize {
    let opt_len = if include_edns { EDNS_OPT_RR_LEN } else { 0 };
    let total = DNS_HEADER_LEN + opt_len;
    if out.len() < total {
        return 0;
    }
    let flags = FLAG_QR | (req_flags & (FLAG_OPCODE_MASK | FLAG_RD)) | rcode.low4();
    let hdr = DnsHeader {
        id,
        flags,
        qdcount: 0,
        ancount: 0,
        nscount: 0,
        arcount: u16::from(include_edns),
    };
    let _ = hdr.write_to(out);
    if include_edns {
        if let Some(opt_dst) = out.get_mut(DNS_HEADER_LEN..DNS_HEADER_LEN + EDNS_OPT_RR_LEN) {
            let cap = server_edns_cap.clamp(MAX_UDP_PAYLOAD_LEGACY_U16, MAX_EDNS_UDP_PAYLOAD_U16);
            write_edns_opt_bytes(opt_dst, cap, rcode.high8(), 0, 0);
        }
    }
    total
}

/// Outcome of attempting to append a resource record to [`ResponseBuilder`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AppendOutcome {
    /// Record was appended completely within the payload budget.
    Added = 0,
    /// Record did not fit within the transport payload cap; builder rolled back
    /// the partial write and marked `TC = 1`.
    Truncated = 1,
}

const _: () = assert!(core::mem::size_of::<AppendOutcome>() == 1);

/// Maximum number of compression suffix anchors tracked per response.
const MAX_COMP_OFFSETS: usize = 24;

#[cfg(test)]
thread_local! {
    /// Test-only probe: `ResponseBuilder::record_comp_offset` calls on this thread.
    static COMP_RECORD_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Static SOA RDATA parameters for the cluster zone authority record.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SoaParams<'a> {
    /// Authoritative zone owner name in uncompressed wire format.
    pub owner_wire: &'a [u8],
    /// Primary master name (`MNAME`) in uncompressed wire format.
    pub mname_wire: &'a [u8],
    /// Responsible party mailbox (`RNAME`) in uncompressed wire format.
    pub rname_wire: &'a [u8],
    /// Zone serial number.
    pub serial: u32,
    /// Refresh interval in seconds.
    pub refresh: u32,
    /// Retry interval in seconds.
    pub retry: u32,
    /// Expire limit in seconds.
    pub expire: u32,
    /// Minimum / negative caching TTL in seconds.
    pub minimum: u32,
    /// RR TTL in seconds.
    pub ttl: u32,
}

const _: () = assert!(core::mem::size_of::<SoaParams<'static>>() <= 80);

/// Zero-allocation in-place RFC 1035 / EDNS0 wire response encoder.
///
/// Writes directly into a caller-owned `&mut [u8]` slice, emitting `0xC0 0x0C`
/// pointers for QNAME owner matches, general suffix compression for `PTR`,
/// `CNAME`, and `SOA` domain targets, uncompressed `SRV` targets per RFC 2782,
/// and strict UDP/EDNS0 payload caps with atomic rollback + `TC = 1` truncation.
pub struct ResponseBuilder<'a> {
    buf: &'a mut [u8],
    pos: usize,
    payload_limit: usize,
    id: u16,
    flags: u16,
    rcode: Rcode,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
    edns_udp_size: u16,
    edns_flags: u16,
    comp_offsets: [u16; MAX_COMP_OFFSETS],
    comp_len: u8,
}

const _: () = assert!(core::mem::size_of::<ResponseBuilder<'static>>() <= 128);

impl<'a> ResponseBuilder<'a> {
    /// Initializes a response encoder for `query` writing directly into `buf`.
    ///
    /// Returns `None` only if `buf` cannot fit the 12-byte header, echoed
    /// question, and optional 11-byte OPT record.
    #[must_use]
    pub fn new(
        buf: &'a mut [u8],
        query: &ParsedQuery,
        transport: Transport,
        server_edns_cap: u16,
        authoritative: bool,
        recursion_available: bool,
    ) -> Option<Self> {
        let edns_cap = server_edns_cap.clamp(MAX_UDP_PAYLOAD_LEGACY_U16, MAX_EDNS_UDP_PAYLOAD_U16);
        let include_edns = query.has_edns();
        let max_payload = match transport {
            Transport::Udp => {
                let transport_cap = if include_edns {
                    query.edns.effective_udp_payload(edns_cap)
                } else {
                    MAX_UDP_PAYLOAD_LEGACY
                };
                buf.len().min(transport_cap)
            }
            Transport::Tcp => buf.len().min(MAX_TCP_MESSAGE_LEN),
        };
        let opt_reserve = if include_edns { EDNS_OPT_RR_LEN } else { 0 };
        let payload_limit = max_payload.checked_sub(opt_reserve)?;

        let qwire = query.qname.wire_bytes();
        let question_end = DNS_HEADER_LEN + qwire.len() + 4;
        if question_end > payload_limit {
            return None;
        }

        buf.get_mut(DNS_HEADER_LEN..DNS_HEADER_LEN + qwire.len())?
            .copy_from_slice(qwire);
        write_u16_be(buf, DNS_HEADER_LEN + qwire.len(), query.qtype.code());
        write_u16_be(buf, DNS_HEADER_LEN + qwire.len() + 2, query.qclass.code());

        let mut flags = FLAG_QR | (query.header.flags & FLAG_RD);
        if authoritative {
            flags |= FLAG_AA;
        }
        if recursion_available {
            flags |= FLAG_RA;
        }

        let mut builder = Self {
            buf,
            pos: question_end,
            payload_limit,
            id: query.header.id,
            flags,
            rcode: Rcode::NOERROR,
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
            edns_udp_size: if include_edns { edns_cap } else { 0 },
            edns_flags: if include_edns && query.edns.version == 0 && query.edns.dnssec_ok() {
                EdnsOpt::FLAG_DO
            } else {
                0
            },
            comp_offsets: [0u16; MAX_COMP_OFFSETS],
            comp_len: 0,
        };

        // Seed compression table with every label suffix of QNAME starting at offset 12.
        //
        // Early break is byte-identical: `comp_len` only grows here (via
        // `record_comp_offset`), and once it reaches `MAX_COMP_OFFSETS` every
        // further `record_comp_offset` call returns without touching state, so
        // suffixes past the 24th were never stored and never usable as pointers.
        let count = query.qname.label_count();
        for idx in 0..count {
            if usize::from(builder.comp_len) >= MAX_COMP_OFFSETS {
                break;
            }
            if let Some(rel) = query.qname.label_wire_offset(idx) {
                builder.record_comp_offset(DNS_HEADER_LEN + rel);
            }
        }
        Some(builder)
    }

    /// Sets the response code (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, etc.).
    #[inline]
    pub fn set_rcode(&mut self, rcode: Rcode) {
        self.rcode = rcode;
    }

    /// Marks the `TC` (truncated) flag in the response header.
    #[inline]
    pub fn set_truncated(&mut self) {
        self.flags |= FLAG_TC;
    }

    /// Returns the number of answer records added so far.
    #[inline]
    #[must_use]
    pub const fn answer_count(&self) -> u16 {
        self.ancount
    }

    /// Appends an `A` record owned by QNAME (using the 2-byte `0xC0 0x0C` pointer).
    pub fn add_answer_a(&mut self, ttl: u32, addr: Ipv4Addr) -> AppendOutcome {
        let cp = self.checkpoint();
        if !self.write_bytes(&QNAME_COMPRESSION_PTR) || !self.write_a_rdata(ttl, addr) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends an `AAAA` record owned by QNAME (using `0xC0 0x0C`).
    pub fn add_answer_aaaa(&mut self, ttl: u32, addr: Ipv6Addr) -> AppendOutcome {
        let cp = self.checkpoint();
        if !self.write_bytes(&QNAME_COMPRESSION_PTR) || !self.write_aaaa_rdata(ttl, addr) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends a `CNAME` record owned by QNAME (or `owner_wire` if `Some`) with
    /// suffix compression on the target name.
    pub fn add_answer_cname(
        &mut self,
        owner_wire: Option<&[u8]>,
        ttl: u32,
        target_wire: &[u8],
    ) -> AppendOutcome {
        let cp = self.checkpoint();
        if !self.write_owner_or_qname(owner_wire) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        let Some(rdlen_pos) = self.reserve_rr_header(RecordType::CNAME, DnsClass::IN, ttl) else {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        };
        let rdata_start = self.pos;
        if !self.write_compressed_wire_name(target_wire) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        if !self.patch_rdlength(rdlen_pos, rdata_start) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends an `A` record with an arbitrary wire owner name (used when
    /// chasing internal CNAMEs).
    pub fn add_answer_a_owned(
        &mut self,
        owner_wire: &[u8],
        ttl: u32,
        addr: Ipv4Addr,
    ) -> AppendOutcome {
        let cp = self.checkpoint();
        if !self.write_compressed_wire_name(owner_wire) || !self.write_a_rdata(ttl, addr) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends an `AAAA` record with an arbitrary wire owner name (used when
    /// chasing internal CNAMEs).
    pub fn add_answer_aaaa_owned(
        &mut self,
        owner_wire: &[u8],
        ttl: u32,
        addr: Ipv6Addr,
    ) -> AppendOutcome {
        let cp = self.checkpoint();
        if !self.write_compressed_wire_name(owner_wire) || !self.write_aaaa_rdata(ttl, addr) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends a `PTR` record owned by QNAME with suffix compression on target.
    pub fn add_answer_ptr(&mut self, ttl: u32, target_wire: &[u8]) -> AppendOutcome {
        let cp = self.checkpoint();
        if !self.write_bytes(&QNAME_COMPRESSION_PTR) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        let Some(rdlen_pos) = self.reserve_rr_header(RecordType::PTR, DnsClass::IN, ttl) else {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        };
        let rdata_start = self.pos;
        if !self.write_compressed_wire_name(target_wire)
            || !self.patch_rdlength(rdlen_pos, rdata_start)
        {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends an `SRV` record owned by QNAME with an uncompressed `Target`
    /// domain name as required by RFC 2782.
    pub fn add_answer_srv(
        &mut self,
        ttl: u32,
        priority: u16,
        weight: u16,
        port: u16,
        target_wire: &[u8],
    ) -> AppendOutcome {
        self.add_answer_srv_with_owner(None, ttl, priority, weight, port, target_wire)
    }

    /// Appends an `SRV` record with an arbitrary wire owner name (used when
    /// chasing internal CNAMEs targeting 5-label named-port SRV records) and an
    /// uncompressed `Target` domain name per RFC 2782.
    pub fn add_answer_srv_owned(
        &mut self,
        owner_wire: &[u8],
        ttl: u32,
        priority: u16,
        weight: u16,
        port: u16,
        target_wire: &[u8],
    ) -> AppendOutcome {
        self.add_answer_srv_with_owner(Some(owner_wire), ttl, priority, weight, port, target_wire)
    }

    fn add_answer_srv_with_owner(
        &mut self,
        owner_wire: Option<&[u8]>,
        ttl: u32,
        priority: u16,
        weight: u16,
        port: u16,
        target_wire: &[u8],
    ) -> AppendOutcome {
        let cp = self.checkpoint();
        if !self.write_owner_or_qname(owner_wire) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        let Some(rdlen_pos) = self.reserve_rr_header(RecordType::SRV, DnsClass::IN, ttl) else {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        };
        let rdata_start = self.pos;
        if !self.write_u16(priority)
            || !self.write_u16(weight)
            || !self.write_u16(port)
            || !self.write_uncompressed_wire_name(target_wire)
            || !self.patch_rdlength(rdlen_pos, rdata_start)
        {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends a single-string `TXT` record owned by QNAME (`text.len() <= 255`).
    pub fn add_answer_txt(&mut self, ttl: u32, text: &[u8]) -> AppendOutcome {
        self.add_answer_txt_with_owner(None, ttl, text)
    }

    /// Appends a single-string `TXT` record with an arbitrary wire owner name.
    pub fn add_answer_txt_owned(
        &mut self,
        owner_wire: &[u8],
        ttl: u32,
        text: &[u8],
    ) -> AppendOutcome {
        self.add_answer_txt_with_owner(Some(owner_wire), ttl, text)
    }

    fn add_answer_txt_with_owner(
        &mut self,
        owner_wire: Option<&[u8]>,
        ttl: u32,
        text: &[u8],
    ) -> AppendOutcome {
        let Ok(txt_len) = u8::try_from(text.len()) else {
            return AppendOutcome::Truncated;
        };
        let rdlen = u16::from(txt_len) + 1;
        let cp = self.checkpoint();
        if !self.write_owner_or_qname(owner_wire)
            || !self.write_rr_fixed_header(RecordType::TXT, DnsClass::IN, ttl, rdlen)
            || !self.write_u8(txt_len)
            || !self.write_bytes(text)
        {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends the RFC 8482 minimal `HINFO "RFC8482" ""` record owned by QNAME
    /// in response to `QTYPE = ANY`.
    pub fn add_answer_rfc8482_hinfo(&mut self, ttl: u32) -> AppendOutcome {
        self.add_answer_rfc8482_hinfo_with_owner(None, ttl)
    }

    /// Appends the RFC 8482 minimal `HINFO "RFC8482" ""` record with an
    /// arbitrary wire owner name (used after chasing an internal CNAME).
    pub fn add_answer_rfc8482_hinfo_owned(&mut self, owner_wire: &[u8], ttl: u32) -> AppendOutcome {
        self.add_answer_rfc8482_hinfo_with_owner(Some(owner_wire), ttl)
    }

    fn add_answer_rfc8482_hinfo_with_owner(
        &mut self,
        owner_wire: Option<&[u8]>,
        ttl: u32,
    ) -> AppendOutcome {
        const RDATA: &[u8] = b"\x07RFC8482\x00";
        let cp = self.checkpoint();
        if !self.write_owner_or_qname(owner_wire)
            || !self.write_rr_fixed_header(RecordType::HINFO, DnsClass::IN, ttl, 9)
            || !self.write_bytes(RDATA)
        {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends an arbitrary Answer RR with a custom owner wire name and raw RDATA.
    pub fn add_answer_raw_owned(
        &mut self,
        owner_wire: &[u8],
        rtype: RecordType,
        rclass: DnsClass,
        ttl: u32,
        rdata: &[u8],
    ) -> AppendOutcome {
        let cp = self.checkpoint();
        if !self.write_compressed_wire_name(owner_wire) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        let Some(rdlen_pos) = self.reserve_rr_header(rtype, rclass, ttl) else {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        };
        let rdata_start = self.pos;
        if !self.write_bytes(rdata) || !self.patch_rdlength(rdlen_pos, rdata_start) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        self.ancount = self.ancount.saturating_add(1);
        AppendOutcome::Added
    }

    /// Appends a `SOA` record to the Answer section (when `QTYPE == SOA` at zone apex).
    pub fn add_answer_soa(&mut self, soa: &SoaParams<'_>) -> AppendOutcome {
        self.add_soa_internal(soa, false)
    }

    /// Appends a `SOA` record to the Authority section (for `NXDOMAIN` and `NODATA`).
    pub fn add_authority_soa(&mut self, soa: &SoaParams<'_>) -> AppendOutcome {
        self.add_soa_internal(soa, true)
    }

    fn add_soa_internal(&mut self, soa: &SoaParams<'_>, authority: bool) -> AppendOutcome {
        let cp = self.checkpoint();
        if !self.write_compressed_wire_name(soa.owner_wire) {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        let Some(rdlen_pos) = self.reserve_rr_header(RecordType::SOA, DnsClass::IN, soa.ttl) else {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        };
        let rdata_start = self.pos;
        if !self.write_compressed_wire_name(soa.mname_wire)
            || !self.write_compressed_wire_name(soa.rname_wire)
            || !self.write_soa_timers(soa)
            || !self.patch_rdlength(rdlen_pos, rdata_start)
        {
            self.rollback(cp);
            self.set_truncated();
            return AppendOutcome::Truncated;
        }
        if authority {
            self.nscount = self.nscount.saturating_add(1);
        } else {
            self.ancount = self.ancount.saturating_add(1);
        }
        AppendOutcome::Added
    }

    /// Finalizes the 12-byte header, appends the EDNS0 OPT pseudo-RR if the
    /// client advertised EDNS0, and returns the exact serialized packet length.
    #[must_use]
    pub fn finish(mut self) -> usize {
        if self.edns_udp_size > 0 {
            let opt_end = self.pos + EDNS_OPT_RR_LEN;
            if let Some(opt_dst) = self.buf.get_mut(self.pos..opt_end) {
                write_edns_opt_bytes(
                    opt_dst,
                    self.edns_udp_size,
                    self.rcode.high8(),
                    0,
                    self.edns_flags,
                );
                self.pos = opt_end;
                self.arcount = self.arcount.saturating_add(1);
            }
        }
        let hdr = DnsHeader {
            id: self.id,
            flags: (self.flags & !FLAG_RCODE_MASK) | self.rcode.low4(),
            qdcount: self.qdcount,
            ancount: self.ancount,
            nscount: self.nscount,
            arcount: self.arcount,
        };
        let _ = hdr.write_to(self.buf);
        self.pos
    }

    #[inline]
    fn checkpoint(&self) -> (usize, u8) {
        (self.pos, self.comp_len)
    }

    #[inline]
    fn rollback(&mut self, cp: (usize, u8)) {
        self.pos = cp.0;
        self.comp_len = cp.1;
    }

    fn record_comp_offset(&mut self, offset: usize) {
        #[cfg(test)]
        COMP_RECORD_CALLS.with(|c| c.set(c.get().saturating_add(1)));
        if offset >= 0x4000 {
            return;
        }
        let idx = usize::from(self.comp_len);
        if idx >= MAX_COMP_OFFSETS {
            return;
        }
        let Ok(off_u16) = u16::try_from(offset) else {
            return;
        };
        if let Some(slot) = self.comp_offsets.get_mut(idx) {
            *slot = off_u16;
            self.comp_len += 1;
        }
    }

    fn write_owner_or_qname(&mut self, owner_wire: Option<&[u8]>) -> bool {
        match owner_wire {
            None => self.write_bytes(&QNAME_COMPRESSION_PTR),
            Some(owner) => self.write_compressed_wire_name(owner),
        }
    }

    /// Writes an uncompressed wire-format domain name verbatim with no RFC 1035
    /// compression pointers (required for RFC 2782 SRV `Target`).
    fn write_uncompressed_wire_name(&mut self, wire_name: &[u8]) -> bool {
        if wire_name.is_empty() || wire_name.len() > MAX_NAME_WIRE_LEN {
            return false;
        }
        if wire_name.last() != Some(&0) {
            return false;
        }
        self.write_bytes(wire_name)
    }

    /// Writes an uncompressed wire-format domain name using RFC 1035 suffix
    /// compression against previously written names in `self.buf`.
    fn write_compressed_wire_name(&mut self, wire_name: &[u8]) -> bool {
        let mut cursor: usize = 0;
        loop {
            let Some(remaining) = wire_name.get(cursor..) else {
                return false;
            };
            let Some(&first) = remaining.first() else {
                return false;
            };
            if first == 0 {
                return self.write_u8(0);
            }
            if let Some(ptr_offset) = self.find_compression_target(remaining) {
                let ptr_bytes = (0xC000u16 | ptr_offset).to_be_bytes();
                return self.write_bytes(&ptr_bytes);
            }
            let lab_len = usize::from(first);
            let Some(label_with_len) = remaining.get(..1 + lab_len) else {
                return false;
            };
            let start_pos = self.pos;
            if !self.write_bytes(label_with_len) {
                return false;
            }
            self.record_comp_offset(start_pos);
            cursor += 1 + lab_len;
        }
    }

    fn find_compression_target(&self, candidate_wire: &[u8]) -> Option<u16> {
        let active = self.comp_offsets.get(..usize::from(self.comp_len))?;
        let written = self.buf.get(..self.pos)?;
        active
            .iter()
            .copied()
            .find(|&off| packet_name_eq_wire(written, usize::from(off), candidate_wire))
    }

    /// Writes the fixed 10-byte RR header plus 4-byte IPv4 RDATA in one copy.
    fn write_a_rdata(&mut self, ttl: u32, addr: Ipv4Addr) -> bool {
        let [t0, t1] = RecordType::A.code().to_be_bytes();
        let [c0, c1] = DnsClass::IN.code().to_be_bytes();
        let [q0, q1, q2, q3] = ttl.to_be_bytes();
        let [a, b, c, d] = addr.octets();
        self.write_bytes(&[t0, t1, c0, c1, q0, q1, q2, q3, 0, 4, a, b, c, d])
    }

    /// Writes the fixed 10-byte RR header plus 16-byte IPv6 RDATA in one copy.
    fn write_aaaa_rdata(&mut self, ttl: u32, addr: Ipv6Addr) -> bool {
        let [t0, t1] = RecordType::AAAA.code().to_be_bytes();
        let [c0, c1] = DnsClass::IN.code().to_be_bytes();
        let [q0, q1, q2, q3] = ttl.to_be_bytes();
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = addr.octets();
        self.write_bytes(&[
            t0, t1, c0, c1, q0, q1, q2, q3, 0, 16, a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p,
        ])
    }

    fn write_rr_fixed_header(
        &mut self,
        rr_type: RecordType,
        rr_class: DnsClass,
        ttl: u32,
        rdlen: u16,
    ) -> bool {
        let [t0, t1] = rr_type.code().to_be_bytes();
        let [c0, c1] = rr_class.code().to_be_bytes();
        let [q0, q1, q2, q3] = ttl.to_be_bytes();
        let [l0, l1] = rdlen.to_be_bytes();
        self.write_bytes(&[t0, t1, c0, c1, q0, q1, q2, q3, l0, l1])
    }

    /// Writes the five 32-bit SOA timer fields (`serial, refresh, retry,
    /// expire, minimum`) in one 20-byte copy.
    fn write_soa_timers(&mut self, soa: &SoaParams<'_>) -> bool {
        let [s0, s1, s2, s3] = soa.serial.to_be_bytes();
        let [r0, r1, r2, r3] = soa.refresh.to_be_bytes();
        let [t0, t1, t2, t3] = soa.retry.to_be_bytes();
        let [e0, e1, e2, e3] = soa.expire.to_be_bytes();
        let [m0, m1, m2, m3] = soa.minimum.to_be_bytes();
        self.write_bytes(&[
            s0, s1, s2, s3, r0, r1, r2, r3, t0, t1, t2, t3, e0, e1, e2, e3, m0, m1, m2, m3,
        ])
    }

    fn reserve_rr_header(
        &mut self,
        rr_type: RecordType,
        rr_class: DnsClass,
        ttl: u32,
    ) -> Option<usize> {
        if !self.write_u16(rr_type.code())
            || !self.write_u16(rr_class.code())
            || !self.write_u32(ttl)
        {
            return None;
        }
        let rdlen_pos = self.pos;
        if !self.write_u16(0) {
            return None;
        }
        Some(rdlen_pos)
    }

    fn patch_rdlength(&mut self, rdlen_pos: usize, rdata_start: usize) -> bool {
        let Some(len) = self.pos.checked_sub(rdata_start) else {
            return false;
        };
        let Ok(len_u16) = u16::try_from(len) else {
            return false;
        };
        write_u16_be(self.buf, rdlen_pos, len_u16);
        true
    }

    #[inline]
    fn write_u8(&mut self, v: u8) -> bool {
        let next = self.pos + 1;
        if next > self.payload_limit {
            return false;
        }
        let Some(slot) = self.buf.get_mut(self.pos) else {
            return false;
        };
        *slot = v;
        self.pos = next;
        true
    }

    #[inline]
    fn write_u16(&mut self, v: u16) -> bool {
        self.write_bytes(&v.to_be_bytes())
    }

    #[inline]
    fn write_u32(&mut self, v: u32) -> bool {
        self.write_bytes(&v.to_be_bytes())
    }

    #[inline]
    fn write_bytes(&mut self, src: &[u8]) -> bool {
        let Some(next) = self.pos.checked_add(src.len()) else {
            return false;
        };
        if next > self.payload_limit {
            return false;
        }
        let Some(dst) = self.buf.get_mut(self.pos..next) else {
            return false;
        };
        dst.copy_from_slice(src);
        self.pos = next;
        true
    }
}

/// Compares a possibly-compressed name inside `packet` at `offset` against an
/// uncompressed wire-format name `target_wire` (case-insensitive ASCII).
fn packet_name_eq_wire(packet: &[u8], mut offset: usize, target_wire: &[u8]) -> bool {
    let mut tpos: usize = 0;
    let mut jumps: usize = 0;
    loop {
        let Some(&tag) = packet.get(offset) else {
            return false;
        };
        if (tag & 0xC0) == 0xC0 {
            if jumps >= MAX_COMPRESSION_JUMPS {
                return false;
            }
            let Some(&b2) = packet.get(offset + 1) else {
                return false;
            };
            offset = (usize::from(tag & 0x3F) << 8) | usize::from(b2);
            jumps += 1;
            continue;
        }
        let Some(&ttag) = target_wire.get(tpos) else {
            return false;
        };
        if tag != ttag {
            return false;
        }
        if tag == 0 {
            return true;
        }
        let len = usize::from(tag);
        let (Some(a), Some(b)) = (
            packet.get(offset + 1..offset + 1 + len),
            target_wire.get(tpos + 1..tpos + 1 + len),
        ) else {
            return false;
        };
        if !a.eq_ignore_ascii_case(b) {
            return false;
        }
        offset += 1 + len;
        tpos += 1 + len;
    }
}

/// Compares two uncompressed DNS wire-format names case-insensitively.
#[must_use]
pub fn wire_eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut pos: usize = 0;
    while pos < a.len() {
        let (Some(&la), Some(&lb)) = (a.get(pos), b.get(pos)) else {
            return false;
        };
        if la != lb {
            return false;
        }
        if la == 0 {
            return pos + 1 == a.len();
        }
        let len = usize::from(la);
        let (Some(sa), Some(sb)) = (a.get(pos + 1..pos + 1 + len), b.get(pos + 1..pos + 1 + len))
        else {
            return false;
        };
        if !sa.eq_ignore_ascii_case(sb) {
            return false;
        }
        pos += 1 + len;
    }
    false
}

/// Writes an 11-byte EDNS0 OPT pseudo-RR (RFC 6891) into `dst` (must be >= 11 B).
#[inline]
pub fn write_edns_opt_bytes(
    dst: &mut [u8],
    udp_payload_size: u16,
    ext_rcode: u8,
    version: u8,
    flags: u16,
) {
    let Some(s) = dst.get_mut(..EDNS_OPT_RR_LEN) else {
        return;
    };
    let [t0, t1] = RecordType::OPT.code().to_be_bytes();
    let [c0, c1] = udp_payload_size.to_be_bytes();
    let [f0, f1] = flags.to_be_bytes();
    s.copy_from_slice(&[0x00, t0, t1, c0, c1, ext_rcode, version, f0, f1, 0x00, 0x00]);
}

#[inline]
pub(crate) fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes = buf.get(offset..offset + 2)?;
    let arr: [u8; 2] = bytes.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}

#[inline]
pub(crate) fn read_u32_be(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes = buf.get(offset..offset + 4)?;
    let arr: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

#[inline]
pub(crate) fn write_u16_be(buf: &mut [u8], offset: usize, val: u16) {
    if let Some(dst) = buf.get_mut(offset..offset + 2) {
        dst.copy_from_slice(&val.to_be_bytes());
    }
}

#[inline]
pub(crate) fn write_u32_be(buf: &mut [u8], offset: usize, val: u32) {
    if let Some(dst) = buf.get_mut(offset..offset + 4) {
        dst.copy_from_slice(&val.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    fn parsed(dotted: &str) -> ParsedQuery {
        let wn = WireName::from_dotted(dotted).unwrap();
        let mut buf = [0u8; 512];
        let n = encode_query(
            0x0101,
            &wn,
            RecordType::A,
            DnsClass::IN,
            Some(1232),
            &mut buf,
        )
        .unwrap();
        match parse_query(&buf[..n]) {
            ParseOutcome::Query(q) => q,
            other => panic!("expected Query for {dotted}, got {other:?}"),
        }
    }

    /// Probe: `record_comp_offset` calls made while `ResponseBuilder::new`
    /// seeds the compression table from a maximal 127-label QNAME.
    #[test]
    fn probe_comp_seed_calls_deep_qname() {
        let query = parsed(&["a"; MAX_LABELS].join("."));
        assert_eq!(query.qname.label_count(), MAX_LABELS);
        let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];
        COMP_RECORD_CALLS.with(|c| c.set(0));
        let built = ResponseBuilder::new(
            &mut out,
            &query,
            Transport::Udp,
            MAX_EDNS_UDP_PAYLOAD_U16,
            true,
            false,
        )
        .is_some();
        let n = COMP_RECORD_CALLS.with(Cell::get);
        assert!(built);
        const COMP_SEED_CALLS_BUDGET: usize = 24;
        assert!(n <= COMP_SEED_CALLS_BUDGET, "COMP_SEED_CALLS measured {n}");
    }

    /// Reference: the pre-early-break seeding loop from `ResponseBuilder::new`
    /// (87613e85), verbatim. It offers every QNAME label suffix to
    /// `record_comp_offset` and relies on that method's `MAX_COMP_OFFSETS` guard.
    fn reference_full_seed(builder: &mut ResponseBuilder<'_>, query: &ParsedQuery) {
        let count = query.qname.label_count();
        for idx in 0..count {
            if let Some(rel) = query.qname.label_wire_offset(idx) {
                builder.record_comp_offset(DNS_HEADER_LEN + rel);
            }
        }
    }

    /// The early-break seeding in `ResponseBuilder::new` leaves exactly the
    /// same compression table (all 24 slots + length) as the full reference
    /// loop for every QNAME shape from 1 to 127 labels, so every later
    /// compression-pointer choice (and thus every response byte) is identical.
    #[test]
    fn seed_early_break_matches_full_seed_loop() {
        let mut cases = 0usize;
        for width in (1usize..=8).chain([31, 63]) {
            let label = "x".repeat(width);
            let max_labels = MAX_LABELS.min((MAX_NAME_WIRE_LEN - 1) / (width + 1));
            for n in 1..=max_labels {
                let query = parsed(&vec![label.as_str(); n].join("."));
                assert_eq!(query.qname.label_count(), n);
                let mut out = [0u8; MAX_EDNS_UDP_PAYLOAD];
                let mut builder = ResponseBuilder::new(
                    &mut out,
                    &query,
                    Transport::Udp,
                    MAX_EDNS_UDP_PAYLOAD_U16,
                    true,
                    false,
                )
                .unwrap();
                let fast = (builder.comp_offsets, builder.comp_len);
                builder.comp_offsets = [0u16; MAX_COMP_OFFSETS];
                builder.comp_len = 0;
                reference_full_seed(&mut builder, &query);
                assert_eq!(
                    (builder.comp_offsets, builder.comp_len),
                    fast,
                    "label width {width}, {n} labels"
                );
                assert_eq!(usize::from(fast.1), n.min(MAX_COMP_OFFSETS));
                cases += 1;
            }
        }
        assert!(cases > 400, "only {cases} QNAME shapes checked");
    }
}
