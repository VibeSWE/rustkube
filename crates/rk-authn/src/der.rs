//! Pure-Rust, zero-unsafe ASN.1 DER and PEM codecs for X.509 v3 certificates.
//!
//! Avoids pulling external ASN.1/X.509 crate trees while strictly enforcing DER
//! canonical length encoding (rejecting indefinite lengths and non-minimal forms)
//! and RFC 5280 validity/extension semantics.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use zeroize::Zeroizing;

use crate::error::{AuthError, AuthResult};

/// Standard Base64 decoder matching Go's non-strict `base64.StdEncoding`
/// (used by `encoding/pem.Decode`): requires canonical `=` / `==` padding and
/// the standard alphabet while ignoring nonzero unused trailing bits in the
/// final padded quantum.
const B64_STANDARD_LENIENT_TRAILING: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

pub(crate) const TAG_BOOLEAN: u8 = 0x01;
pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_UTF8_STRING: u8 = 0x0C;
pub(crate) const TAG_PRINTABLE_STRING: u8 = 0x13;
pub(crate) const TAG_TELETEX_STRING: u8 = 0x14;
pub(crate) const TAG_IA5_STRING: u8 = 0x16;
pub(crate) const TAG_UTC_TIME: u8 = 0x17;
pub(crate) const TAG_GENERALIZED_TIME: u8 = 0x18;
pub(crate) const TAG_BMP_STRING: u8 = 0x1E;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_SET: u8 = 0x31;
pub(crate) const TAG_CTX_EXPLICIT_0: u8 = 0xA0;
pub(crate) const TAG_CTX_EXPLICIT_3: u8 = 0xA3;
pub(crate) const TAG_CTX_IMPLICIT_0: u8 = 0x80;
pub(crate) const TAG_CTX_IMPLICIT_1: u8 = 0x81;
pub(crate) const TAG_CTX_IMPLICIT_2: u8 = 0x82;
pub(crate) const TAG_CTX_IMPLICIT_7: u8 = 0x87;

/// OID `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`).
pub(crate) const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
/// OID `1.2.840.10045.2.1` (`id-ecPublicKey`).
pub(crate) const OID_ID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// OID `1.2.840.10045.3.1.7` (`prime256v1` / NIST P-256).
pub(crate) const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// OID `2.5.4.3` (`commonName` / `CN`).
pub(crate) const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.4.10` (`organizationName` / `O`).
pub(crate) const OID_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0A];
/// OID `1.3.6.1.4.1.57683.2` (Kubernetes X.509 User UID attribute,
/// `staging/src/k8s.io/apimachinery/pkg/apis/asn1/oid.go`).
pub(crate) const OID_USER_ID: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xC2, 0x53, 0x02];

/// OID `2.5.29.14` (`subjectKeyIdentifier`).
pub(crate) const OID_SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x0E];
/// OID `2.5.29.15` (`keyUsage`).
pub(crate) const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
/// OID `2.5.29.17` (`subjectAltName`).
pub(crate) const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// OID `2.5.29.19` (`basicConstraints`).
pub(crate) const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
/// OID `2.5.29.35` (`authorityKeyIdentifier`).
pub(crate) const OID_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x23];
/// OID `2.5.29.37` (`extKeyUsage`).
pub(crate) const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];

/// OID `1.3.6.1.5.5.7.3.1` (`id-kp-serverAuth`).
pub(crate) const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// OID `1.3.6.1.5.5.7.3.2` (`id-kp-clientAuth`).
pub(crate) const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// Maximum accepted DER input size (64 KiB) to bound parsing work.
const MAX_DER_BYTES: usize = 64 * 1024;
/// Maximum accepted PEM payload size (256 KiB).
const MAX_PEM_BYTES: usize = 256 * 1024;

// ============================================================================
// DER Encoding
// ============================================================================

pub(crate) fn write_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        if let Ok(b) = u8::try_from(len) {
            out.push(b);
        }
    } else if len <= 0xFF {
        out.push(0x81);
        if let Ok(b) = u8::try_from(len) {
            out.push(b);
        }
    } else if len <= 0xFFFF {
        let [hi, lo] = u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes();
        out.push(0x82);
        out.push(hi);
        out.push(lo);
    } else if len <= 0xFF_FFFF {
        let bytes = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
        out.push(0x83);
        if let Some(tail) = bytes.get(1..) {
            out.extend_from_slice(tail);
        }
    } else {
        let bytes = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
        out.push(0x84);
        out.extend_from_slice(&bytes);
    }
}

pub(crate) fn encode_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len().saturating_add(6));
    out.push(tag);
    write_length(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

pub(crate) fn encode_sequence(body: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_SEQUENCE, body)
}

pub(crate) fn encode_set(body: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_SET, body)
}

pub(crate) fn encode_oid(oid_bytes: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_OID, oid_bytes)
}

pub(crate) fn encode_boolean(val: bool) -> Vec<u8> {
    encode_tlv(TAG_BOOLEAN, &[if val { 0xFF } else { 0x00 }])
}

pub(crate) fn encode_octet_string(bytes: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_OCTET_STRING, bytes)
}

pub(crate) fn encode_utf8_string(s: &str) -> Vec<u8> {
    encode_tlv(TAG_UTF8_STRING, s.as_bytes())
}

pub(crate) fn encode_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len().saturating_add(1));
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    encode_tlv(TAG_BIT_STRING, &body)
}

/// Encodes a non-negative big-endian integer in minimal DER two's-complement form.
pub(crate) fn encode_integer_unsigned(bytes: &[u8]) -> Vec<u8> {
    let mut slice = bytes;
    while slice.len() > 1 && slice.first() == Some(&0x00) {
        if let Some(rest) = slice.get(1..) {
            slice = rest;
        } else {
            break;
        }
    }
    if slice.is_empty() {
        return encode_tlv(TAG_INTEGER, &[0x00]);
    }
    if slice.first().is_some_and(|&b| (b & 0x80) != 0) {
        let mut body = Vec::with_capacity(slice.len().saturating_add(1));
        body.push(0x00);
        body.extend_from_slice(slice);
        encode_tlv(TAG_INTEGER, &body)
    } else {
        encode_tlv(TAG_INTEGER, slice)
    }
}

pub(crate) fn encode_ecdsa_sha256_alg_id() -> Vec<u8> {
    // RFC 5758 §3.2: parameters MUST be omitted for ecdsa-with-SHA256.
    encode_sequence(&encode_oid(OID_ECDSA_WITH_SHA256))
}

pub(crate) fn encode_ec_p256_spki(uncompressed_point: &[u8]) -> AuthResult<Vec<u8>> {
    if uncompressed_point.len() != 65 || uncompressed_point.first() != Some(&0x04) {
        return Err(AuthError::crypto(
            "expected 65-byte uncompressed P-256 public key point",
        ));
    }
    let mut alg_body = Vec::with_capacity(24);
    alg_body.extend_from_slice(&encode_oid(OID_ID_EC_PUBLIC_KEY));
    alg_body.extend_from_slice(&encode_oid(OID_PRIME256V1));
    let alg = encode_sequence(&alg_body);
    let key_bits = encode_bit_string(uncompressed_point, 0);

    let mut spki_body = Vec::with_capacity(alg.len() + key_bits.len());
    spki_body.extend_from_slice(&alg);
    spki_body.extend_from_slice(&key_bits);
    Ok(encode_sequence(&spki_body))
}

fn encode_rdn(oid: &[u8], value: &str) -> Vec<u8> {
    let oid_der = encode_oid(oid);
    let val_der = encode_utf8_string(value);
    let mut atv_body = Vec::with_capacity(oid_der.len() + val_der.len());
    atv_body.extend_from_slice(&oid_der);
    atv_body.extend_from_slice(&val_der);
    encode_set(&encode_sequence(&atv_body))
}

/// Encodes an X.509 `Name` with `O` RDNs followed by `CN` and optional `UID`.
pub(crate) fn encode_name(common_name: &str, organizations: &[String]) -> Vec<u8> {
    encode_name_with_uid(common_name, organizations, None)
}

/// Encodes an X.509 `Name` with `O` RDNs, `CN`, and an optional Kubernetes User `UID`
/// (`1.3.6.1.4.1.57683.2`).
pub(crate) fn encode_name_with_uid(
    common_name: &str,
    organizations: &[String],
    uid: Option<&str>,
) -> Vec<u8> {
    let mut body = Vec::new();
    for org in organizations {
        if !org.is_empty() {
            body.extend_from_slice(&encode_rdn(OID_ORGANIZATION, org));
        }
    }
    if !common_name.is_empty() {
        body.extend_from_slice(&encode_rdn(OID_COMMON_NAME, common_name));
    }
    if let Some(uid_val) = uid {
        if !uid_val.is_empty() {
            body.extend_from_slice(&encode_rdn(OID_USER_ID, uid_val));
        }
    }
    encode_sequence(&body)
}

pub(crate) fn encode_extension(oid: &[u8], critical: bool, extn_value: &[u8]) -> Vec<u8> {
    let oid_der = encode_oid(oid);
    let val_der = encode_octet_string(extn_value);
    let mut body = Vec::with_capacity(oid_der.len() + val_der.len() + 4);
    body.extend_from_slice(&oid_der);
    if critical {
        body.extend_from_slice(&encode_boolean(true));
    }
    body.extend_from_slice(&val_der);
    encode_sequence(&body)
}

/// Encodes a Unix timestamp per RFC 5280 §4.1.2.5 (`UTCTime` for 1950..=2049,
/// `GeneralizedTime` for years >= 2050).
pub(crate) fn encode_x509_time(unix_secs: i64) -> AuthResult<Vec<u8>> {
    let days = unix_secs.div_euclid(86_400);
    let sod = u32::try_from(unix_secs.rem_euclid(86_400))
        .map_err(|_err| AuthError::invalid_argument("invalid second-of-day"))?;
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let minute = (sod / 60) % 60;
    let second = sod % 60;

    if (1950..=2049).contains(&year) {
        let yy = u32::try_from(year % 100)
            .map_err(|_err| AuthError::invalid_argument("invalid UTCTime year"))?;
        let mut buf = Vec::with_capacity(13);
        push2(&mut buf, yy);
        push2(&mut buf, month);
        push2(&mut buf, day);
        push2(&mut buf, hour);
        push2(&mut buf, minute);
        push2(&mut buf, second);
        buf.push(b'Z');
        Ok(encode_tlv(TAG_UTC_TIME, &buf))
    } else if (0..=9999).contains(&year) {
        let yyyy = u32::try_from(year)
            .map_err(|_err| AuthError::invalid_argument("invalid GeneralizedTime year"))?;
        let mut buf = Vec::with_capacity(15);
        push2(&mut buf, yyyy / 100);
        push2(&mut buf, yyyy % 100);
        push2(&mut buf, month);
        push2(&mut buf, day);
        push2(&mut buf, hour);
        push2(&mut buf, minute);
        push2(&mut buf, second);
        buf.push(b'Z');
        Ok(encode_tlv(TAG_GENERALIZED_TIME, &buf))
    } else {
        Err(AuthError::invalid_argument(
            "certificate timestamp outside RFC 5280 range",
        ))
    }
}

fn push2(out: &mut Vec<u8>, v: u32) {
    let hi = u8::try_from((v / 10) % 10).unwrap_or(0);
    let lo = u8::try_from(v % 10).unwrap_or(0);
    out.push(b'0' + hi);
    out.push(b'0' + lo);
}

// ============================================================================
// Calendar Helpers (Howard Hinnant's proleptic Gregorian algorithm)
// ============================================================================

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u32::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * i64::from(mp) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(m: u32, y: i64) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

// ============================================================================
// Strict DER Reader & X.509 Certificate Parser
// ============================================================================

/// Zero-copy strict DER TLV cursor.
pub(crate) struct DerReader<'a> {
    rest: &'a [u8],
}

impl<'a> DerReader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) const fn remaining(&self) -> &'a [u8] {
        self.rest
    }

    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    pub(crate) fn read_tlv(&mut self) -> AuthResult<(u8, &'a [u8])> {
        let (tag, body, _raw) = self.read_tlv_with_raw()?;
        Ok((tag, body))
    }

    /// Reads one TLV, returning `(identifier, body, raw)`.
    ///
    /// `identifier` is the first identifier octet. A high-tag-number
    /// identifier (low 5 bits `0x1f`) is consumed in full, matching Go
    /// `encoding/asn1.parseTagAndLength`; its first octet never equals any
    /// low-tag-number `TAG_*` constant, so `expect_tag` refuses it and callers
    /// that must reject the form test `identifier & 0x1f == 0x1f`.
    pub(crate) fn read_tlv_with_raw(&mut self) -> AuthResult<(u8, &'a [u8], &'a [u8])> {
        let start = self.rest;
        let (&tag, mut after_tag) = self
            .rest
            .split_first()
            .ok_or_else(|| AuthError::invalid_certificate("unexpected end of DER input"))?;
        if tag & 0x1F == 0x1F {
            after_tag = skip_high_tag_number(after_tag)?;
        }
        let (&len_byte, mut rem) = after_tag
            .split_first()
            .ok_or_else(|| AuthError::invalid_certificate("truncated DER length"))?;

        let len: usize = if (len_byte & 0x80) == 0 {
            usize::from(len_byte)
        } else {
            let num_bytes = usize::from(len_byte & 0x7F);
            if num_bytes == 0 || num_bytes > 4 {
                return Err(AuthError::invalid_certificate(
                    "invalid or indefinite DER length",
                ));
            }
            let len_slice = rem
                .get(..num_bytes)
                .ok_or_else(|| AuthError::invalid_certificate("truncated DER long length"))?;
            rem = rem
                .get(num_bytes..)
                .ok_or_else(|| AuthError::invalid_certificate("truncated DER long length"))?;
            if len_slice.first() == Some(&0x00) {
                return Err(AuthError::invalid_certificate(
                    "non-canonical DER length with leading zero",
                ));
            }
            let mut acc: usize = 0;
            for &b in len_slice {
                acc = (acc << 8) | usize::from(b);
            }
            if acc < 0x80 {
                return Err(AuthError::invalid_certificate(
                    "non-canonical DER long length for value < 128",
                ));
            }
            acc
        };

        let body = rem
            .get(..len)
            .ok_or_else(|| AuthError::invalid_certificate("truncated DER element body"))?;
        self.rest = rem
            .get(len..)
            .ok_or_else(|| AuthError::invalid_certificate("truncated DER element body"))?;
        let consumed = start.len().saturating_sub(self.rest.len());
        let raw = start
            .get(..consumed)
            .ok_or_else(|| AuthError::invalid_certificate("truncated DER raw slice"))?;
        Ok((tag, body, raw))
    }

    pub(crate) fn expect_tag(&mut self, expected: u8) -> AuthResult<&'a [u8]> {
        let (tag, body) = self.read_tlv()?;
        if tag != expected {
            return Err(AuthError::invalid_certificate(format!(
                "unexpected DER tag 0x{tag:02x}, expected 0x{expected:02x}"
            )));
        }
        Ok(body)
    }

    pub(crate) fn expect_tag_with_raw(&mut self, expected: u8) -> AuthResult<(&'a [u8], &'a [u8])> {
        let (tag, body, raw) = self.read_tlv_with_raw()?;
        if tag != expected {
            return Err(AuthError::invalid_certificate(format!(
                "unexpected DER tag 0x{tag:02x}, expected 0x{expected:02x}"
            )));
        }
        Ok((body, raw))
    }

    pub(crate) fn ensure_empty(&self) -> AuthResult<()> {
        if !self.rest.is_empty() {
            return Err(AuthError::invalid_certificate(
                "trailing bytes after DER structure",
            ));
        }
        Ok(())
    }
}

/// Consumes the base-128 tag number that follows a high-tag-number identifier
/// octet, mirroring Go `encoding/asn1.parseBase128Int` + `parseTagAndLength`:
/// the first octet must not be `0x80` (non-minimal), at most 5 octets are
/// accepted (a 6th is "too large"), the value must fit `i32::MAX`, and it
/// must be `>= 31` (smaller numbers belong in the low-tag-number form).
fn skip_high_tag_number(bytes: &[u8]) -> AuthResult<&[u8]> {
    let mut rest = bytes;
    let mut acc: i64 = 0;
    for shifted in 0..5u8 {
        let Some((&b, tail)) = rest.split_first() else {
            return Err(AuthError::invalid_certificate(
                "truncated DER high-tag-number identifier",
            ));
        };
        if shifted == 0 && b == 0x80 {
            return Err(AuthError::invalid_certificate(
                "non-minimal DER high-tag-number identifier",
            ));
        }
        acc = (acc << 7) | i64::from(b & 0x7F);
        rest = tail;
        if b & 0x80 == 0 {
            if acc > i64::from(i32::MAX) {
                return Err(AuthError::invalid_certificate(
                    "DER high-tag-number identifier too large",
                ));
            }
            if acc < 0x1F {
                return Err(AuthError::invalid_certificate(
                    "non-minimal DER high-tag-number identifier",
                ));
            }
            return Ok(rest);
        }
    }
    Err(AuthError::invalid_certificate(
        "DER high-tag-number identifier too large",
    ))
}

/// Compact bitflags extracted from X.509 v3 certificate extensions.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct CertFlags(u8);

impl CertFlags {
    const IS_CA: u8 = 1 << 0;
    const HAS_KEY_CERT_SIGN: u8 = 1 << 1;
    const HAS_EKU_EXTENSION: u8 = 1 << 2;
    const HAS_CLIENT_AUTH_EKU: u8 = 1 << 3;
    const HAS_SERVER_AUTH_EKU: u8 = 1 << 4;
    const HAS_KEY_USAGE_EXTENSION: u8 = 1 << 5;

    pub(crate) const fn is_ca(self) -> bool {
        (self.0 & Self::IS_CA) != 0
    }
    pub(crate) const fn has_key_usage_extension(self) -> bool {
        (self.0 & Self::HAS_KEY_USAGE_EXTENSION) != 0
    }
    pub(crate) const fn has_key_cert_sign(self) -> bool {
        (self.0 & Self::HAS_KEY_CERT_SIGN) != 0
    }
    pub(crate) const fn has_eku_extension(self) -> bool {
        (self.0 & Self::HAS_EKU_EXTENSION) != 0
    }
    pub(crate) const fn has_client_auth_eku(self) -> bool {
        (self.0 & Self::HAS_CLIENT_AUTH_EKU) != 0
    }
    pub(crate) const fn has_server_auth_eku(self) -> bool {
        (self.0 & Self::HAS_SERVER_AUTH_EKU) != 0
    }
}

/// Parsed fields of an X.509 v3 DER certificate needed for authentication and PKI checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedCertificate {
    /// Positive serial number bytes.
    pub serial: Vec<u8>,
    /// Subject Common Name (`CN`), if present.
    pub subject_cn: Option<String>,
    /// All Subject Organization (`O`) values in certificate order.
    pub subject_orgs: Vec<String>,
    /// Subject Kubernetes User `UID` (`1.3.6.1.4.1.57683.2`), if present.
    pub subject_uid: Option<String>,
    /// Exact raw DER bytes of the Subject `Name` TLV (`SEQUENCE`).
    pub subject_der: Vec<u8>,
    /// Issuer Common Name (`CN`), if present.
    pub issuer_cn: Option<String>,
    /// All Issuer Organization (`O`) values in certificate order.
    pub issuer_orgs: Vec<String>,
    /// Validity start timestamp (Unix seconds).
    pub not_before_unix: i64,
    /// Validity end timestamp (Unix seconds).
    pub not_after_unix: i64,
    /// Subject Alternative Name DNS entries.
    pub dns_names: Vec<String>,
    /// Subject Alternative Name IP entries.
    pub ip_addresses: Vec<IpAddr>,
    /// Subject Key Identifier extension value, if present.
    pub subject_key_id: Option<Vec<u8>>,
    /// Raw public key bytes from `SubjectPublicKeyInfo`.
    pub subject_public_key: Vec<u8>,
    flags: CertFlags,
}

impl ParsedCertificate {
    /// `true` when `BasicConstraints` sets `cA = TRUE`.
    #[inline]
    #[must_use]
    pub const fn is_ca(&self) -> bool {
        self.flags.is_ca()
    }

    /// `true` when a `KeyUsage` extension is present.
    #[inline]
    #[must_use]
    pub const fn has_key_usage_extension(&self) -> bool {
        self.flags.has_key_usage_extension()
    }

    /// `true` when `KeyUsage` sets the `keyCertSign` bit.
    #[inline]
    #[must_use]
    pub const fn has_key_cert_sign(&self) -> bool {
        self.flags.has_key_cert_sign()
    }

    /// `true` when an `ExtendedKeyUsage` extension is present.
    #[inline]
    #[must_use]
    pub const fn has_eku_extension(&self) -> bool {
        self.flags.has_eku_extension()
    }

    /// `true` when `ExtendedKeyUsage` contains `id-kp-clientAuth`.
    #[inline]
    #[must_use]
    pub const fn has_client_auth_eku(&self) -> bool {
        self.flags.has_client_auth_eku()
    }

    /// `true` when `ExtendedKeyUsage` contains `id-kp-serverAuth`.
    #[inline]
    #[must_use]
    pub const fn has_server_auth_eku(&self) -> bool {
        self.flags.has_server_auth_eku()
    }
}

/// Strictly parses a DER-encoded X.509 certificate.
pub fn parse_certificate(der: &[u8]) -> AuthResult<ParsedCertificate> {
    if der.is_empty() || der.len() > MAX_DER_BYTES {
        return Err(AuthError::invalid_certificate(
            "certificate DER is empty or exceeds size limit",
        ));
    }

    let mut outer = DerReader::new(der);
    let cert_body = outer.expect_tag(TAG_SEQUENCE)?;
    outer.ensure_empty()?;

    let mut cert = DerReader::new(cert_body);
    let tbs_body = cert.expect_tag(TAG_SEQUENCE)?;
    let _sig_alg = cert.expect_tag(TAG_SEQUENCE)?;
    let _sig_val = cert.expect_tag(TAG_BIT_STRING)?;
    cert.ensure_empty()?;

    let mut tbs = DerReader::new(tbs_body);

    // Optional explicit [0] Version (defaults to v1 = 0).
    if tbs.peek_tag() == Some(TAG_CTX_EXPLICIT_0) {
        let ver_wrap = tbs.expect_tag(TAG_CTX_EXPLICIT_0)?;
        let mut vr = DerReader::new(ver_wrap);
        let ver_bytes = vr.expect_tag(TAG_INTEGER)?;
        vr.ensure_empty()?;
        if ver_bytes.len() != 1 || ver_bytes.first().copied().unwrap_or(255) > 2 {
            return Err(AuthError::invalid_certificate("unsupported X.509 version"));
        }
    }

    let serial = tbs.expect_tag(TAG_INTEGER)?.to_vec();
    if serial.is_empty() {
        return Err(AuthError::invalid_certificate("empty certificate serial"));
    }
    let _tbs_sig_alg = tbs.expect_tag(TAG_SEQUENCE)?;
    let issuer_body = tbs.expect_tag(TAG_SEQUENCE)?;
    let validity_body = tbs.expect_tag(TAG_SEQUENCE)?;
    let (subject_body, subject_raw) = tbs.expect_tag_with_raw(TAG_SEQUENCE)?;
    let spki_body = tbs.expect_tag(TAG_SEQUENCE)?;

    let (issuer_cn, issuer_orgs, _issuer_uid) = parse_name(issuer_body)?;
    let (subject_cn, subject_orgs, subject_uid) = parse_name(subject_body)?;
    let subject_der = subject_raw.to_vec();
    let (not_before_unix, not_after_unix) = parse_validity(validity_body)?;
    let subject_public_key = parse_spki_key_bytes(spki_body)?;

    // Optional issuerUniqueID [1], subjectUniqueID [2].
    if tbs.peek_tag() == Some(TAG_CTX_IMPLICIT_1) {
        let _ = tbs.read_tlv()?;
    }
    if tbs.peek_tag() == Some(TAG_CTX_IMPLICIT_2) {
        let _ = tbs.read_tlv()?;
    }

    let mut flags = CertFlags::default();
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    let mut subject_key_id = None;

    if tbs.peek_tag() == Some(TAG_CTX_EXPLICIT_3) {
        let ext_wrap = tbs.expect_tag(TAG_CTX_EXPLICIT_3)?;
        let mut ew = DerReader::new(ext_wrap);
        let exts_body = ew.expect_tag(TAG_SEQUENCE)?;
        ew.ensure_empty()?;
        parse_extensions(
            exts_body,
            &mut flags,
            &mut dns_names,
            &mut ip_addresses,
            &mut subject_key_id,
        )?;
    }
    tbs.ensure_empty()?;

    Ok(ParsedCertificate {
        serial,
        subject_cn,
        subject_orgs,
        subject_uid,
        subject_der,
        issuer_cn,
        issuer_orgs,
        not_before_unix,
        not_after_unix,
        dns_names,
        ip_addresses,
        subject_key_id,
        subject_public_key,
        flags,
    })
}

fn parse_name(body: &[u8]) -> AuthResult<(Option<String>, Vec<String>, Option<String>)> {
    let mut r = DerReader::new(body);
    let mut cn: Option<String> = None;
    let mut orgs: Vec<String> = Vec::new();
    let mut uid: Option<String> = None;

    while !r.is_empty() {
        let rdn_set = r.expect_tag(TAG_SET)?;
        let mut set_r = DerReader::new(rdn_set);
        while !set_r.is_empty() {
            let atv = set_r.expect_tag(TAG_SEQUENCE)?;
            let mut atv_r = DerReader::new(atv);
            let oid = atv_r.expect_tag(TAG_OID)?;
            let (val_tag, val_bytes) = atv_r.read_tlv()?;
            atv_r.ensure_empty()?;

            if oid == OID_COMMON_NAME || oid == OID_ORGANIZATION || oid == OID_USER_ID {
                let text = decode_directory_string(val_tag, val_bytes)?;
                if oid == OID_COMMON_NAME {
                    cn = Some(text);
                } else if oid == OID_ORGANIZATION {
                    orgs.push(text);
                } else {
                    if uid.is_some() {
                        return Err(AuthError::invalid_certificate(
                            "duplicate X.509 Kubernetes User UID attribute (1.3.6.1.4.1.57683.2)",
                        ));
                    }
                    if text.is_empty() {
                        return Err(AuthError::invalid_certificate(
                            "empty X.509 Kubernetes User UID attribute (1.3.6.1.4.1.57683.2)",
                        ));
                    }
                    uid = Some(text);
                }
            }
        }
    }
    Ok((cn, orgs, uid))
}

fn decode_directory_string(tag: u8, bytes: &[u8]) -> AuthResult<String> {
    match tag {
        TAG_UTF8_STRING => {
            let s = core::str::from_utf8(bytes)
                .map_err(|_err| AuthError::invalid_certificate("invalid UTF-8 in X.509 Name"))?;
            Ok(s.to_owned())
        }
        TAG_TELETEX_STRING => {
            // Match Go `encoding/asn1.parseT61String`: interpret TeletexString /
            // T61String bytes directly as ISO-8859-1 (Latin-1) code points.
            let mut out = String::with_capacity(bytes.len());
            for &b in bytes {
                out.push(char::from(b));
            }
            Ok(out)
        }
        TAG_PRINTABLE_STRING => {
            if !bytes.iter().copied().all(is_printable_string_byte) {
                return Err(AuthError::invalid_certificate(
                    "invalid character in X.509 PrintableString",
                ));
            }
            let s = core::str::from_utf8(bytes).map_err(|_err| {
                AuthError::invalid_certificate("invalid PrintableString in X.509 Name")
            })?;
            Ok(s.to_owned())
        }
        TAG_IA5_STRING => {
            if !bytes.is_ascii() {
                return Err(AuthError::invalid_certificate(
                    "non-ASCII byte in X.509 IA5String",
                ));
            }
            let s = core::str::from_utf8(bytes).map_err(|_err| {
                AuthError::invalid_certificate("invalid IA5String in X.509 Name")
            })?;
            Ok(s.to_owned())
        }
        TAG_BMP_STRING => decode_bmp_string(bytes),
        _ => Err(AuthError::invalid_certificate(format!(
            "unsupported X.509 Name string tag 0x{tag:02x}"
        ))),
    }
}

/// Match Go `encoding/asn1.isPrintable(b, allowAsterisk, allowAmpersand)`.
fn is_printable_string_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b' ' | b'\''
                | b'('
                | b')'
                | b'+'
                | b','
                | b'-'
                | b'.'
                | b'/'
                | b':'
                | b'='
                | b'?'
                | b'*'
                | b'&'
        )
}

fn decode_bmp_string(bytes: &[u8]) -> AuthResult<String> {
    if bytes.len() % 2 != 0 {
        return Err(AuthError::invalid_certificate(
            "X.509 BMPString has odd byte length",
        ));
    }
    // Strip at most one trailing U+0000 terminator, matching Go's
    // `encoding/asn1.parseBMPString`.
    let bytes = bytes.strip_suffix(&[0x00, 0x00]).unwrap_or(bytes);
    let mut out = String::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let [hi, lo] = pair else { continue };
        let unit = u16::from_be_bytes([*hi, *lo]);
        if (0xD800..=0xDFFF).contains(&unit)
            || (0xFDD0..=0xFDEF).contains(&unit)
            || unit == 0xFFFE
            || unit == 0xFFFF
        {
            return Err(AuthError::invalid_certificate(
                "X.509 BMPString contains invalid UTF-16 code unit",
            ));
        }
        let ch = char::from_u32(u32::from(unit)).ok_or_else(|| {
            AuthError::invalid_certificate("invalid Unicode scalar in X.509 BMPString")
        })?;
        out.push(ch);
    }
    Ok(out)
}

fn parse_validity(body: &[u8]) -> AuthResult<(i64, i64)> {
    let mut r = DerReader::new(body);
    let (t1_tag, t1_bytes) = r.read_tlv()?;
    let (t2_tag, t2_bytes) = r.read_tlv()?;
    r.ensure_empty()?;
    let not_before = parse_x509_time(t1_tag, t1_bytes)?;
    let not_after = parse_x509_time(t2_tag, t2_bytes)?;
    Ok((not_before, not_after))
}

fn parse_digits(slice: &[u8]) -> AuthResult<u32> {
    let mut acc: u32 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err(AuthError::invalid_certificate(
                "non-digit byte in X.509 timestamp",
            ));
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    Ok(acc)
}

pub(crate) fn parse_x509_time(tag: u8, bytes: &[u8]) -> AuthResult<i64> {
    let (year, rest) = match tag {
        TAG_UTC_TIME => {
            if bytes.len() != 13 || bytes.last() != Some(&b'Z') {
                return Err(AuthError::invalid_certificate(
                    "invalid X.509 UTCTime format",
                ));
            }
            let yy = parse_digits(
                bytes
                    .get(0..2)
                    .ok_or_else(|| AuthError::invalid_certificate("truncated UTCTime"))?,
            )?;
            let year = if yy >= 50 {
                1900 + i64::from(yy)
            } else {
                2000 + i64::from(yy)
            };
            let rest = bytes
                .get(2..12)
                .ok_or_else(|| AuthError::invalid_certificate("truncated UTCTime"))?;
            (year, rest)
        }
        TAG_GENERALIZED_TIME => {
            if bytes.len() != 15 || bytes.last() != Some(&b'Z') {
                return Err(AuthError::invalid_certificate(
                    "invalid X.509 GeneralizedTime format",
                ));
            }
            let yyyy = parse_digits(
                bytes
                    .get(0..4)
                    .ok_or_else(|| AuthError::invalid_certificate("truncated GeneralizedTime"))?,
            )?;
            let rest = bytes
                .get(4..14)
                .ok_or_else(|| AuthError::invalid_certificate("truncated GeneralizedTime"))?;
            (i64::from(yyyy), rest)
        }
        _ => {
            return Err(AuthError::invalid_certificate(format!(
                "invalid X.509 time tag 0x{tag:02x}"
            )));
        }
    };

    let month = parse_digits(
        rest.get(0..2)
            .ok_or_else(|| AuthError::invalid_certificate("truncated X.509 month"))?,
    )?;
    let day = parse_digits(
        rest.get(2..4)
            .ok_or_else(|| AuthError::invalid_certificate("truncated X.509 day"))?,
    )?;
    let hour = parse_digits(
        rest.get(4..6)
            .ok_or_else(|| AuthError::invalid_certificate("truncated X.509 hour"))?,
    )?;
    let minute = parse_digits(
        rest.get(6..8)
            .ok_or_else(|| AuthError::invalid_certificate("truncated X.509 minute"))?,
    )?;
    let second = parse_digits(
        rest.get(8..10)
            .ok_or_else(|| AuthError::invalid_certificate("truncated X.509 second"))?,
    )?;

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(month, year)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(AuthError::invalid_certificate(
            "out-of-range X.509 calendar field",
        ));
    }

    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

fn parse_spki_key_bytes(spki_body: &[u8]) -> AuthResult<Vec<u8>> {
    let mut r = DerReader::new(spki_body);
    let _alg = r.expect_tag(TAG_SEQUENCE)?;
    let bits = r.expect_tag(TAG_BIT_STRING)?;
    r.ensure_empty()?;
    let (&unused, key_bytes) = bits
        .split_first()
        .ok_or_else(|| AuthError::invalid_certificate("empty SPKI bit string"))?;
    if unused != 0 {
        return Err(AuthError::invalid_certificate(
            "non-zero unused bits in SPKI bit string",
        ));
    }
    Ok(key_bytes.to_vec())
}

fn parse_extensions(
    exts_body: &[u8],
    flags: &mut CertFlags,
    dns_names: &mut Vec<String>,
    ip_addresses: &mut Vec<IpAddr>,
    subject_key_id: &mut Option<Vec<u8>>,
) -> AuthResult<()> {
    let mut r = DerReader::new(exts_body);
    while !r.is_empty() {
        let ext_seq = r.expect_tag(TAG_SEQUENCE)?;
        let mut er = DerReader::new(ext_seq);
        let oid = er.expect_tag(TAG_OID)?;
        if er.peek_tag() == Some(TAG_BOOLEAN) {
            let _crit = er.expect_tag(TAG_BOOLEAN)?;
        }
        let val = er.expect_tag(TAG_OCTET_STRING)?;
        er.ensure_empty()?;

        match oid {
            OID_BASIC_CONSTRAINTS => parse_basic_constraints(val, flags)?,
            OID_KEY_USAGE => parse_key_usage(val, flags)?,
            OID_EXT_KEY_USAGE => parse_eku(val, flags)?,
            OID_SUBJECT_ALT_NAME => parse_san(val, dns_names, ip_addresses)?,
            OID_SUBJECT_KEY_IDENTIFIER => {
                let mut sr = DerReader::new(val);
                let ski = sr.expect_tag(TAG_OCTET_STRING)?;
                sr.ensure_empty()?;
                *subject_key_id = Some(ski.to_vec());
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_basic_constraints(val: &[u8], flags: &mut CertFlags) -> AuthResult<()> {
    let mut r = DerReader::new(val);
    let seq = r.expect_tag(TAG_SEQUENCE)?;
    r.ensure_empty()?;
    let mut sr = DerReader::new(seq);
    if sr.peek_tag() == Some(TAG_BOOLEAN) {
        let b = sr.expect_tag(TAG_BOOLEAN)?;
        if b == [0xFF] {
            flags.0 |= CertFlags::IS_CA;
        } else if b != [0x00] {
            return Err(AuthError::invalid_certificate(
                "non-canonical BOOLEAN in BasicConstraints",
            ));
        }
    }
    Ok(())
}

fn parse_key_usage(val: &[u8], flags: &mut CertFlags) -> AuthResult<()> {
    flags.0 |= CertFlags::HAS_KEY_USAGE_EXTENSION;
    let mut r = DerReader::new(val);
    let bits = r.expect_tag(TAG_BIT_STRING)?;
    r.ensure_empty()?;
    let (&unused, octets) = bits
        .split_first()
        .ok_or_else(|| AuthError::invalid_certificate("empty KeyUsage bit string"))?;
    if unused > 7 {
        return Err(AuthError::invalid_certificate(
            "invalid unused bit count in KeyUsage",
        ));
    }
    // Bit 5 (MSB-first) is keyCertSign = 0x04 in the first octet.
    if let Some(&first) = octets.first() {
        let valid_bits_in_first = if octets.len() == 1 {
            8u8.saturating_sub(unused)
        } else {
            8
        };
        if valid_bits_in_first >= 6 && (first & 0x04) != 0 {
            flags.0 |= CertFlags::HAS_KEY_CERT_SIGN;
        }
    }
    Ok(())
}

fn parse_eku(val: &[u8], flags: &mut CertFlags) -> AuthResult<()> {
    flags.0 |= CertFlags::HAS_EKU_EXTENSION;
    let mut r = DerReader::new(val);
    let seq = r.expect_tag(TAG_SEQUENCE)?;
    r.ensure_empty()?;
    let mut sr = DerReader::new(seq);
    while !sr.is_empty() {
        let oid = sr.expect_tag(TAG_OID)?;
        if oid == OID_EKU_CLIENT_AUTH {
            flags.0 |= CertFlags::HAS_CLIENT_AUTH_EKU;
        } else if oid == OID_EKU_SERVER_AUTH {
            flags.0 |= CertFlags::HAS_SERVER_AUTH_EKU;
        }
    }
    Ok(())
}

/// [`decode_directory_string`] for sibling modules (CSR subject parsing).
pub(crate) fn decode_directory_string_pub(tag: u8, bytes: &[u8]) -> AuthResult<String> {
    decode_directory_string(tag, bytes)
}

/// Parses a SAN extension value into DNS / IP entries; returns `true` when
/// any other `GeneralName` type (e-mail, URI, directory name, …) is present.
pub(crate) fn parse_san_pub(
    val: &[u8],
    dns_names: &mut Vec<String>,
    ip_addresses: &mut Vec<IpAddr>,
) -> AuthResult<bool> {
    parse_san(val, dns_names, ip_addresses)?;
    let mut r = DerReader::new(val);
    let seq = r.expect_tag(TAG_SEQUENCE)?;
    let mut sr = DerReader::new(seq);
    let mut other = false;
    while !sr.is_empty() {
        let (tag, _body) = sr.read_tlv()?;
        other |= tag != TAG_CTX_IMPLICIT_2 && tag != TAG_CTX_IMPLICIT_7;
    }
    Ok(other)
}

fn parse_san(
    val: &[u8],
    dns_names: &mut Vec<String>,
    ip_addresses: &mut Vec<IpAddr>,
) -> AuthResult<()> {
    let mut r = DerReader::new(val);
    let seq = r.expect_tag(TAG_SEQUENCE)?;
    r.ensure_empty()?;
    let mut sr = DerReader::new(seq);
    while !sr.is_empty() {
        let (tag, body) = sr.read_tlv()?;
        // Go parses `GeneralNames` with `cryptobyte`, which refuses the
        // high-tag-number identifier form.
        if tag & 0x1F == 0x1F {
            return Err(AuthError::invalid_certificate(
                "high-tag-number DER form in subjectAltName",
            ));
        }
        match tag {
            TAG_CTX_IMPLICIT_2 => {
                let dns = core::str::from_utf8(body).map_err(|_err| {
                    AuthError::invalid_certificate("invalid UTF-8 in SAN dNSName")
                })?;
                dns_names.push(dns.to_owned());
            }
            TAG_CTX_IMPLICIT_7 => match body.len() {
                4 => {
                    let octets: [u8; 4] = body
                        .try_into()
                        .map_err(|_err| AuthError::invalid_certificate("invalid IPv4 SAN"))?;
                    ip_addresses.push(IpAddr::V4(Ipv4Addr::from(octets)));
                }
                16 => {
                    let octets: [u8; 16] = body
                        .try_into()
                        .map_err(|_err| AuthError::invalid_certificate("invalid IPv6 SAN"))?;
                    ip_addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {
                    return Err(AuthError::invalid_certificate(
                        "SAN iPAddress must be 4 or 16 bytes",
                    ));
                }
            },
            _ => {}
        }
    }
    Ok(())
}

// ============================================================================
// PEM Encoding / Decoding
// ============================================================================

/// Encodes `der` into standard 64-column PEM with `label` (e.g. `"CERTIFICATE"`).
#[must_use]
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64_STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 48);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Encodes sensitive DER material (private keys) into a [`Zeroizing<String>`] PEM block.
#[must_use]
pub fn encode_secret_pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(B64_STANDARD.encode(der));
    let mut out = Zeroizing::new(String::with_capacity(b64.len() + label.len() * 2 + 48));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Decodes all PEM blocks matching `expected_label` (e.g. `"CERTIFICATE"`).
pub fn decode_pem_all(pem: &str, expected_label: &str) -> AuthResult<Vec<Vec<u8>>> {
    if pem.len() > MAX_PEM_BYTES {
        return Err(AuthError::invalid_certificate("PEM input exceeds limit"));
    }
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let mut results = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if !in_block {
            if line == begin {
                in_block = true;
                b64.clear();
            }
        } else if line == end {
            in_block = false;
            let der = B64_STANDARD
                .decode(b64.as_bytes())
                .map_err(|_err| AuthError::invalid_certificate("invalid base64 in PEM block"))?;
            results.push(der);
            b64.clear();
        } else if !line.is_empty() {
            b64.push_str(line);
        }
    }

    if in_block {
        return Err(AuthError::invalid_certificate("unterminated PEM block"));
    }
    if results.is_empty() {
        return Err(AuthError::invalid_certificate(format!(
            "no PEM block found for label `{expected_label}`"
        )));
    }
    Ok(results)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(haystack.len());
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn split_pem_line(data: &[u8]) -> (&[u8], &[u8], usize) {
    let (line_end, consumed) = match data.iter().position(|&b| b == b'\n') {
        Some(i) => {
            let trimmed_end = if i > 0 && data.get(i - 1) == Some(&b'\r') {
                i - 1
            } else {
                i
            };
            (trimmed_end, i + 1)
        }
        None => (data.len(), data.len()),
    };
    let mut line = data.get(..line_end).unwrap_or_default();
    while let Some((&last, init)) = line.split_last() {
        if last == b' ' || last == b'\t' {
            line = init;
        } else {
            break;
        }
    }
    let rest = data.get(consumed..).unwrap_or_default();
    (line, rest, consumed)
}

/// Validates ASN.1 DER OBJECT IDENTIFIER content octets (X.690 §8.19 and Go
/// `encoding/asn1.parseObjectIdentifier` / `parseBase128Int`): non-empty body,
/// final octet has high bit `0` (no unterminated base-128 component), no
/// non-minimal leading `0x80` subidentifier octet, and every decoded base-128
/// component fits in `i32::MAX` (`<= 0x7FFF_FFFF`).
pub(crate) fn validate_der_oid(oid: &[u8], what: &str) -> AuthResult<()> {
    const MAX_OID_COMPONENT: u64 = 0x7FFF_FFFF;
    if oid.is_empty() {
        return Err(AuthError::invalid_certificate(format!("empty {what}")));
    }
    let mut shifted: u8 = 0;
    let mut value: u64 = 0;
    for &b in oid {
        // 5 * 7 bits == 35 bits -> any 6th byte is either non-minimal or > i32::MAX.
        if shifted == 5 {
            return Err(AuthError::invalid_certificate(format!(
                "base-128 OID component exceeds i32::MAX in {what}"
            )));
        }
        if shifted == 0 && b == 0x80 {
            return Err(AuthError::invalid_certificate(format!(
                "non-minimal base-128 OID component in {what}"
            )));
        }
        value = (value << 7) | u64::from(b & 0x7F);
        shifted += 1;
        if b & 0x80 == 0 {
            if value > MAX_OID_COMPONENT {
                return Err(AuthError::invalid_certificate(format!(
                    "base-128 OID component exceeds i32::MAX in {what}"
                )));
            }
            shifted = 0;
            value = 0;
        }
    }
    if shifted != 0 {
        return Err(AuthError::invalid_certificate(format!(
            "unterminated base-128 OID component in {what}"
        )));
    }
    Ok(())
}

/// Decodes the first valid PEM block in `data` (ignoring preamble and trailing
/// data, including non-UTF-8 bytes outside the block), mirroring Go 1.26.11
/// `encoding/pem.Decode` (`pem.go:89-198`), including single-candidate
/// line-boundary `-----BEGIN ` selection and non-strict `base64.StdEncoding`
/// decoding of nonzero unused trailing padding bits.
pub(crate) fn decode_first_pem_block(data: &[u8]) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>> {
    if data.len() > MAX_PEM_BYTES {
        return Err(AuthError::invalid_certificate("PEM input exceeds limit"));
    }
    const PEM_START_NO_NL: &[u8] = b"-----BEGIN ";
    const PEM_END: &[u8] = b"\n-----END ";
    const PEM_END_OF_LINE: &[u8] = b"-----";

    let Ok(pem_end_len) = isize::try_from(PEM_END.len()) else {
        return Ok(None);
    };

    let mut rest = data;
    let mut end_trailer_index: isize = 0;
    loop {
        // Go encoding/pem/pem.go:98-101
        let Ok(advance) = usize::try_from(end_trailer_index) else {
            return Ok(None);
        };
        let Some(next_rest) = rest.get(advance..) else {
            return Ok(None);
        };
        rest = next_rest;

        // Go encoding/pem/pem.go:106-117: find first `\n-----END `, then check
        // ONLY the single last `-----BEGIN ` before it; if it is not at a line
        // boundary, skip this candidate block (no backward re-search).
        let Some(end_idx_u) = find_subslice(rest, PEM_END) else {
            return Ok(None);
        };
        let Ok(mut end_index) = isize::try_from(end_idx_u) else {
            return Ok(None);
        };
        end_trailer_index = end_index + pem_end_len;

        let before_end = rest.get(..end_idx_u).unwrap_or_default();
        let Some(begin_idx_u) = rfind_subslice(before_end, PEM_START_NO_NL) else {
            continue;
        };
        if begin_idx_u > 0 && rest.get(begin_idx_u - 1) != Some(&b'\n') {
            continue;
        }
        let skip = begin_idx_u + PEM_START_NO_NL.len();
        let Ok(skip_i) = isize::try_from(skip) else {
            return Ok(None);
        };
        let Some(after_begin) = rest.get(skip..) else {
            return Ok(None);
        };
        rest = after_begin;
        end_index -= skip_i;
        end_trailer_index -= skip_i;

        // Go encoding/pem/pem.go:119-127
        let (type_line, after_type, consumed) = split_pem_line(rest);
        let Ok(consumed_i) = isize::try_from(consumed) else {
            return Ok(None);
        };
        rest = after_type;
        end_index -= consumed_i;
        end_trailer_index -= consumed_i;
        let Some(block_type) = type_line.strip_suffix(PEM_END_OF_LINE) else {
            continue;
        };

        // Go encoding/pem/pem.go:134-160: skip optional RFC 1421 `Key: Value` headers.
        let mut has_headers = false;
        loop {
            if rest.is_empty() {
                return Ok(None);
            }
            let (line, next, line_consumed) = split_pem_line(rest);
            if !line.contains(&b':') {
                break;
            }
            let Ok(line_consumed_i) = isize::try_from(line_consumed) else {
                return Ok(None);
            };
            has_headers = true;
            rest = next;
            end_index -= line_consumed_i;
            end_trailer_index -= line_consumed_i;
        }
        if has_headers && end_index < 0 {
            continue;
        }

        // Go encoding/pem/pem.go:164-180
        let Ok(et_idx) = usize::try_from(end_trailer_index) else {
            continue;
        };
        let Some(end_trailer_full) = rest.get(et_idx..) else {
            continue;
        };
        let end_trailer_len = block_type.len() + PEM_END_OF_LINE.len();
        let (Some(end_trailer), Some(rest_of_end_line)) = (
            end_trailer_full.get(..end_trailer_len),
            end_trailer_full.get(end_trailer_len..),
        ) else {
            continue;
        };
        if !end_trailer.starts_with(block_type) || !end_trailer.ends_with(PEM_END_OF_LINE) {
            continue;
        }
        let (trailing_on_end_line, _, _) = split_pem_line(rest_of_end_line);
        if !trailing_on_end_line.is_empty() {
            continue;
        }

        // Go encoding/pem/pem.go:182-191
        if end_index > 0 {
            let Ok(b64_end) = usize::try_from(end_index) else {
                continue;
            };
            let b64_raw = rest.get(..b64_end).unwrap_or_default();
            let mut b64_clean = Vec::with_capacity(b64_raw.len());
            for &b in b64_raw {
                if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    b64_clean.push(b);
                }
            }
            if let Ok(decoded) = B64_STANDARD_LENIENT_TRAILING.decode(&b64_clean) {
                return Ok(Some((block_type.to_vec(), decoded)));
            }
        } else {
            return Ok(Some((block_type.to_vec(), Vec::new())));
        }
    }
}

/// Decodes exactly one sensitive PEM block (e.g. `"PRIVATE KEY"`) into [`Zeroizing<Vec<u8>>`].
pub fn decode_pem_single_secret(pem: &str, expected_label: &str) -> AuthResult<Zeroizing<Vec<u8>>> {
    if pem.len() > MAX_PEM_BYTES {
        return Err(AuthError::crypto("PEM private key exceeds size limit"));
    }
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let mut in_block = false;
    let mut b64 = Zeroizing::new(String::new());
    let mut found: Option<Zeroizing<Vec<u8>>> = None;

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if !in_block {
            if line == begin {
                if found.is_some() {
                    return Err(AuthError::crypto("multiple private key PEM blocks found"));
                }
                in_block = true;
                b64.clear();
            }
        } else if line == end {
            in_block = false;
            let der = B64_STANDARD
                .decode(b64.as_bytes())
                .map_err(|_err| AuthError::crypto("invalid base64 in private key PEM"))?;
            found = Some(Zeroizing::new(der));
            b64.clear();
        } else if !line.is_empty() {
            b64.push_str(line);
        }
    }

    if in_block {
        return Err(AuthError::crypto("unterminated private key PEM block"));
    }
    found.ok_or_else(|| AuthError::crypto(format!("no `{expected_label}` PEM block found")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_reader_rejects_non_canonical_lengths() {
        // Indefinite length (0x80)
        assert!(
            DerReader::new(&[0x30, 0x80, 0x00, 0x00])
                .read_tlv()
                .is_err()
        );
        // Long form for len < 128 (0x81, 0x05)
        assert!(
            DerReader::new(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5])
                .read_tlv()
                .is_err()
        );
        // Leading zero in long length (0x82, 0x00, 0x80)
        let mut buf = vec![0x04, 0x82, 0x00, 0x80];
        buf.resize(buf.len() + 128, 0xAA);
        assert!(DerReader::new(&buf).read_tlv().is_err());
        // Truncated body
        assert!(DerReader::new(&[0x04, 0x05, 1, 2]).read_tlv().is_err());
    }

    #[test]
    fn der_reader_consumes_high_tag_number_identifiers_like_go() {
        // (input, expected raw length) for valid high-tag-number forms.
        let ok: [(&[u8], usize); 4] = [
            (&[0x9F, 0x1F, 0x00, 0xEE], 3),
            (&[0xBF, 0x1F, 0x02, 0x05, 0x00], 5),
            (&[0x9F, 0x81, 0x00, 0x01, 0xAA], 5),
            (&[0x9F, 0x87, 0xFF, 0xFF, 0xFF, 0x7F, 0x00], 7),
        ];
        for (input, raw_len) in ok {
            let mut r = DerReader::new(input);
            let (tag, _body, raw) = r.read_tlv_with_raw().expect("valid high tag");
            assert_eq!(tag, input.first().copied().unwrap_or_default());
            assert_eq!(raw.len(), raw_len, "{input:02x?}");
            assert_eq!(r.remaining().len(), input.len() - raw_len);
        }
        for bad in [
            &[0x9F, 0x80, 0x1F, 0x00][..], // non-minimal leading 0x80
            &[0x9F, 0x1E, 0x00][..],       // tag < 31 in long form
            &[0x9F, 0x00, 0x00][..],       // tag 0 in long form
            &[0x9F][..],                   // truncated identifier
            &[0x9F, 0x81, 0x81][..],       // truncated base-128
            &[0x9F, 0x1F][..],             // missing length
            &[0x9F, 0x88, 0x80, 0x80, 0x80, 0x00, 0x00][..], // > i32::MAX
            &[0x9F, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00][..], // 6 octets
        ] {
            assert!(DerReader::new(bad).read_tlv().is_err(), "{bad:02x?}");
        }
        // `expect_tag` never matches a high-tag identifier against a low tag.
        assert!(
            DerReader::new(&[0x3F, 0x10, 0x00])
                .expect_tag(TAG_SEQUENCE)
                .is_err()
        );
        assert!(
            DerReader::new(&[0x3F, 0x1F, 0x00])
                .expect_tag(TAG_SEQUENCE)
                .is_err()
        );
        // SAN GeneralNames refuse the high-tag form (Go `cryptobyte`).
        let san = encode_sequence(&[0x9F, 0x1F, 0x00]);
        assert!(parse_san_pub(&san, &mut Vec::new(), &mut Vec::new()).is_err());
    }

    #[test]
    fn x509_time_roundtrip_utc_and_generalized() {
        for ts in [
            0i64,          // 1970-01-01T00:00:00Z (UTCTime)
            1_750_000_000, // 2025-06-15T17:46:40Z (UTCTime)
            2_524_607_999, // 2049-12-31T23:59:59Z (UTCTime)
            2_524_608_000, // 2050-01-01T00:00:00Z (GeneralizedTime)
            4_102_444_800, // 2100-01-01T00:00:00Z (GeneralizedTime)
        ] {
            let encoded = encode_x509_time(ts).expect("encode time");
            let mut r = DerReader::new(&encoded);
            let (tag, body) = r.read_tlv().expect("read tlv");
            r.ensure_empty().expect("empty");
            if ts < 2_524_608_000 {
                assert_eq!(tag, TAG_UTC_TIME);
            } else {
                assert_eq!(tag, TAG_GENERALIZED_TIME);
            }
            assert_eq!(parse_x509_time(tag, body).expect("parse"), ts);
        }
    }

    #[test]
    fn pem_roundtrip_and_errors() {
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x05];
        let pem = encode_pem("CERTIFICATE", &der);
        let decoded = decode_pem_all(&pem, "CERTIFICATE").expect("decode");
        assert_eq!(decoded, vec![der]);

        assert!(decode_pem_all("-----BEGIN CERTIFICATE-----\nAAAA", "CERTIFICATE").is_err());
        assert!(decode_pem_all("no pem here", "CERTIFICATE").is_err());
    }

    #[test]
    fn directory_string_encodings_validated_and_bmp_decoded() {
        // PrintableString valid (including Go-permitted '&' and '*') & invalid ('@').
        assert_eq!(
            decode_directory_string(TAG_PRINTABLE_STRING, b"Alice-01 (admin)").unwrap(),
            "Alice-01 (admin)"
        );
        assert_eq!(
            decode_directory_string(TAG_PRINTABLE_STRING, b"R&D").unwrap(),
            "R&D"
        );
        assert_eq!(
            decode_directory_string(TAG_PRINTABLE_STRING, b"*.example.com").unwrap(),
            "*.example.com"
        );
        assert!(decode_directory_string(TAG_PRINTABLE_STRING, b"alice@example.com").is_err());

        // TeletexString / T61String uses ISO-8859-1 (Latin-1) byte-to-char mapping.
        assert_eq!(
            decode_directory_string(TAG_TELETEX_STRING, b"Caf\xe9 & Co.").unwrap(),
            "Caf\u{00E9} & Co."
        );

        // IA5String valid ASCII & invalid non-ASCII.
        assert_eq!(
            decode_directory_string(TAG_IA5_STRING, b"alice@example.com").unwrap(),
            "alice@example.com"
        );
        assert!(decode_directory_string(TAG_IA5_STRING, &[0x80]).is_err());

        // BMPString valid UTF-16BE ("Hi\u{00E9}"), single trailing U+0000 stripped,
        // double trailing U+0000 strips only one, odd length / surrogates / noncharacters rejected.
        let bmp_ok = [0x00, b'H', 0x00, b'i', 0x00, 0xE9];
        assert_eq!(
            decode_directory_string(TAG_BMP_STRING, &bmp_ok).unwrap(),
            "Hi\u{00E9}"
        );
        let bmp_nul = [
            0x00, b's', 0x00, b'y', 0x00, b's', 0x00, b't', 0x00, b'e', 0x00, b'm', 0x00, b':',
            0x00, b'm', 0x00, b'a', 0x00, b's', 0x00, b't', 0x00, b'e', 0x00, b'r', 0x00, b's',
            0x00, 0x00,
        ];
        assert_eq!(
            decode_directory_string(TAG_BMP_STRING, &bmp_nul).unwrap(),
            "system:masters"
        );
        let mut bmp_double_nul = bmp_nul.to_vec();
        bmp_double_nul.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(
            decode_directory_string(TAG_BMP_STRING, &bmp_double_nul).unwrap(),
            "system:masters\0"
        );
        assert_eq!(
            decode_directory_string(TAG_BMP_STRING, &[0x00, 0x00]).unwrap(),
            ""
        );
        assert!(decode_directory_string(TAG_BMP_STRING, &[0x00, b'A', 0x00]).is_err());
        assert!(decode_directory_string(TAG_BMP_STRING, &[0xD8, 0x00]).is_err());
        assert!(decode_directory_string(TAG_BMP_STRING, &[0xFF, 0xFE]).is_err());
        assert!(decode_directory_string(TAG_BMP_STRING, &[0xFF, 0xFF]).is_err());
        assert!(decode_directory_string(TAG_BMP_STRING, &[0xFD, 0xD0]).is_err());
    }

    #[test]
    fn first_pem_block_ignores_trailing_blocks_and_non_utf8() {
        let der1 = vec![0x30, 0x03, 0x02, 0x01, 0x01];
        let der2 = vec![0x30, 0x03, 0x02, 0x01, 0x02];
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xFF, 0xFE, b'\n']);
        buf.extend_from_slice(encode_pem("CERTIFICATE REQUEST", &der1).as_bytes());
        buf.extend_from_slice(encode_pem("CERTIFICATE REQUEST", &der2).as_bytes());
        buf.extend_from_slice(&[0x80, 0x81]);
        let (label, decoded) = decode_first_pem_block(&buf).unwrap().unwrap();
        assert_eq!(label, b"CERTIFICATE REQUEST");
        assert_eq!(decoded, der1);
        assert!(decode_first_pem_block(b"no pem here").unwrap().is_none());
    }

    #[test]
    fn first_pem_block_accepts_nonzero_unused_base64_padding_bits() {
        // 4 bytes (4 % 3 == 1) -> canonical base64 is "MAMCAQ=="; flipping bit 0
        // of 'Q' -> 'R' sets an unused trailing bit inside the final `==` quantum.
        let der_double_pad = vec![0x30, 0x03, 0x02, 0x01];
        let pem_double_pad =
            "-----BEGIN CERTIFICATE REQUEST-----\nMAMCAR==\n-----END CERTIFICATE REQUEST-----\n";
        let (label, decoded) = decode_first_pem_block(pem_double_pad.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(label, b"CERTIFICATE REQUEST");
        assert_eq!(decoded, der_double_pad);

        // 5 bytes (5 % 3 == 2) -> canonical base64 is "MAMCAQU="; flipping bit 0
        // of 'U' -> 'V' sets an unused trailing bit inside the final `=` quantum.
        let der_single_pad = vec![0x30, 0x03, 0x02, 0x01, 0x05];
        let pem_single_pad =
            "-----BEGIN CERTIFICATE REQUEST-----\nMAMCAQV=\n-----END CERTIFICATE REQUEST-----\n";
        let (label, decoded) = decode_first_pem_block(pem_single_pad.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(label, b"CERTIFICATE REQUEST");
        assert_eq!(decoded, der_single_pad);

        // Two-block PEM where block 1 has nonzero unused padding bits and block 2
        // is canonical: must select block 1 (matching Go encoding/pem.Decode).
        let mut two_blocks = pem_single_pad.as_bytes().to_vec();
        two_blocks.extend_from_slice(
            encode_pem("CERTIFICATE REQUEST", &[0x30, 0x03, 0x02, 0x01, 0x09]).as_bytes(),
        );
        let (_, selected) = decode_first_pem_block(&two_blocks).unwrap().unwrap();
        assert_eq!(selected, der_single_pad);

        // Invalid base64 (missing padding, invalid char) is still skipped just like Go.
        let bad_then_good = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\nMAMCAQU\n-----END CERTIFICATE REQUEST-----\n{}",
            encode_pem("CERTIFICATE REQUEST", &der_double_pad)
        );
        let (_, selected) = decode_first_pem_block(bad_then_good.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(selected, der_double_pad);
    }

    #[test]
    fn first_pem_block_skips_non_line_boundary_begin_matching_go() {
        let der1 = vec![0x30, 0x03, 0x02, 0x01, 0x01];
        let der2 = vec![0x30, 0x03, 0x02, 0x01, 0x02];
        let b64_1 = B64_STANDARD.encode(&der1);

        // Embedded non-line-boundary `-----BEGIN ` inside block 1's header:
        // Go 1.26.11 encoding/pem.Decode (pem.go:100-120) checks ONLY the
        // single last `-----BEGIN ` before `\n-----END ` and skips block 1
        // without searching backward, selecting block 2 instead.
        let embedded_then_valid = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\nX-Note: -----BEGIN embedded\n\n{b64_1}\n-----END CERTIFICATE REQUEST-----\n{}",
            encode_pem("CERTIFICATE REQUEST", &der2)
        );
        let (label, selected) = decode_first_pem_block(embedded_then_valid.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(label, b"CERTIFICATE REQUEST");
        assert_eq!(selected, der2);

        // Standalone block with embedded non-line-boundary `-----BEGIN ` -> None.
        let embedded_only = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\nX-Note: -----BEGIN embedded\n\n{b64_1}\n-----END CERTIFICATE REQUEST-----\n"
        );
        assert!(
            decode_first_pem_block(embedded_only.as_bytes())
                .unwrap()
                .is_none()
        );

        // Non-line-boundary `-----BEGIN CERTIFICATE REQUEST-----` (with valid
        // trailing `-----`) must ALSO be skipped, selecting block 2 instead.
        let prefixed_then_valid = format!(
            "prefix-----BEGIN CERTIFICATE REQUEST-----\n{b64_1}\n-----END CERTIFICATE REQUEST-----\n{}",
            encode_pem("CERTIFICATE REQUEST", &der2)
        );
        let (label, selected) = decode_first_pem_block(prefixed_then_valid.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(label, b"CERTIFICATE REQUEST");
        assert_eq!(selected, der2);
    }

    #[test]
    fn validate_der_oid_enforces_go_i32_max_component_cap() {
        // Exact i32::MAX (0x7FFF_FFFF = 2147483647) is accepted (1.2.2147483647).
        assert!(validate_der_oid(&[0x2A, 0x87, 0xFF, 0xFF, 0xFF, 0x7F], "test OID").is_ok());

        // i32::MAX + 1 (0x8000_0000 = 2147483648) is rejected.
        assert!(validate_der_oid(&[0x2A, 0x88, 0x80, 0x80, 0x80, 0x00], "test OID").is_err());

        // 6-byte base-128 component is rejected even if low bits are zero.
        assert!(validate_der_oid(&[0x2A, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00], "test OID").is_err());

        // First subidentifier (40*v1 + v2) exceeding i32::MAX is also rejected.
        assert!(validate_der_oid(&[0x88, 0x80, 0x80, 0x80, 0x00], "test OID").is_err());
    }
}
