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

use crate::ca::KeyUsageBits;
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
pub(crate) const TAG_NUMERIC_STRING: u8 = 0x12;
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
pub(crate) const TAG_CTX_IMPLICIT_6: u8 = 0x86;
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
/// OID `2.5.4.6` (`countryName` / `C`).
pub(crate) const OID_COUNTRY: &[u8] = &[0x55, 0x04, 0x06];
/// OID `2.5.4.8` (`stateOrProvinceName` / `ST`).
pub(crate) const OID_PROVINCE: &[u8] = &[0x55, 0x04, 0x08];
/// OID `2.5.4.7` (`localityName` / `L`).
pub(crate) const OID_LOCALITY: &[u8] = &[0x55, 0x04, 0x07];
/// OID `2.5.4.9` (`streetAddress`).
pub(crate) const OID_STREET_ADDRESS: &[u8] = &[0x55, 0x04, 0x09];
/// OID `2.5.4.17` (`postalCode`).
pub(crate) const OID_POSTAL_CODE: &[u8] = &[0x55, 0x04, 0x11];
/// OID `2.5.4.11` (`organizationalUnitName` / `OU`).
pub(crate) const OID_ORGANIZATIONAL_UNIT: &[u8] = &[0x55, 0x04, 0x0B];
/// OID `2.5.4.5` (`serialNumber`).
pub(crate) const OID_SERIAL_NUMBER: &[u8] = &[0x55, 0x04, 0x05];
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
    encode_name_full(
        common_name,
        organizations,
        &crate::csr::SubjectAttributes::default(),
        uid,
    )
}

/// One single-valued RDN holding [`encode_go_atv`].
fn encode_go_string_rdn(oid: &[u8], value: &str) -> Vec<u8> {
    encode_set(&encode_go_atv(oid, value))
}

/// One `AttributeTypeAndValue` whose value Go `encoding/asn1` would marshal
/// for a `string`: `PrintableString` when every byte is printable, else
/// `UTF8String`.
fn encode_go_atv(oid: &[u8], value: &str) -> Vec<u8> {
    // Go `encoding/asn1.isPrintable` with asterisk and ampersand rejected
    // (`makeBody` for an untagged `string`).
    let printable = value.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
            )
    });
    let tag = if printable {
        TAG_PRINTABLE_STRING
    } else {
        TAG_UTF8_STRING
    };
    let oid_der = encode_oid(oid);
    let val_der = encode_tlv(tag, value.as_bytes());
    let mut atv_body = Vec::with_capacity(oid_der.len() + val_der.len());
    atv_body.extend_from_slice(&oid_der);
    atv_body.extend_from_slice(&val_der);
    encode_sequence(&atv_body)
}

/// Go `pkix.Name.appendRDNs` for one attribute: nothing for no values,
/// else ONE multi-valued RDN holding every value, its `SET OF` elements in
/// DER order (Go `encoding/asn1` `setEncoder`: sorted by encoded bytes).
fn push_go_rdn(body: &mut Vec<u8>, oid: &[u8], values: &[String]) {
    if values.is_empty() {
        return;
    }
    let mut atvs: Vec<Vec<u8>> = values.iter().map(|v| encode_go_atv(oid, v)).collect();
    atvs.sort_unstable();
    body.extend_from_slice(&encode_set(&atvs.concat()));
}

/// Encodes an X.509 `Name` exactly as Go `asn1.Marshal(name.ToRDNSequence())`
/// does for a `pkix.Name` decoded from a request (upstream `authority.Sign`
/// copies `cr.Subject`): `C`, `ST`, `L`, `street`, `postalCode`, `O`, `OU`
/// each as one RDN grouping all of that attribute's values (empty values
/// included), then `CN` and `serialNumber` when non-empty; every value a
/// Go `string` (`PrintableString` or `UTF8String`). Nothing else survives
/// the `pkix.Name` round trip, so no `UID`.
pub(crate) fn encode_name_go(
    common_name: &str,
    organizations: &[String],
    attrs: &crate::csr::SubjectAttributes,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (oid, values) in [
        (OID_COUNTRY, attrs.country.as_slice()),
        (OID_PROVINCE, attrs.province.as_slice()),
        (OID_LOCALITY, attrs.locality.as_slice()),
        (OID_STREET_ADDRESS, attrs.street_address.as_slice()),
        (OID_POSTAL_CODE, attrs.postal_code.as_slice()),
        (OID_ORGANIZATION, organizations),
        (
            OID_ORGANIZATIONAL_UNIT,
            attrs.organizational_unit.as_slice(),
        ),
    ] {
        push_go_rdn(&mut body, oid, values);
    }
    if !common_name.is_empty() {
        body.extend_from_slice(&encode_go_string_rdn(OID_COMMON_NAME, common_name));
    }
    if let Some(serial) = attrs.serial_number.as_deref().filter(|s| !s.is_empty()) {
        body.extend_from_slice(&encode_go_string_rdn(OID_SERIAL_NUMBER, serial));
    }
    encode_sequence(&body)
}

/// The DER of an empty X.509 `Name` (`SEQUENCE {}`): Go `emptyASN1Subject`.
pub(crate) const EMPTY_NAME_DER: &[u8] = &[0x30, 0x00];

/// Encodes an X.509 `Name` in Go `pkix.Name.ToRDNSequence` attribute order
/// (`C`, `ST`, `L`, `street`, `postalCode`, `O`, `OU`, `CN`, `serialNumber`),
/// one RDN per value, then the optional Kubernetes User `UID`. With empty
/// `attrs` this is exactly [`encode_name_with_uid`]'s historical encoding
/// (`O` and `CN` as `UTF8String`, empty values skipped).
pub(crate) fn encode_name_full(
    common_name: &str,
    organizations: &[String],
    attrs: &crate::csr::SubjectAttributes,
    uid: Option<&str>,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (oid, values) in [
        (OID_COUNTRY, &attrs.country),
        (OID_PROVINCE, &attrs.province),
        (OID_LOCALITY, &attrs.locality),
        (OID_STREET_ADDRESS, &attrs.street_address),
        (OID_POSTAL_CODE, &attrs.postal_code),
    ] {
        for v in values {
            body.extend_from_slice(&encode_go_string_rdn(oid, v));
        }
    }
    for org in organizations {
        if !org.is_empty() {
            body.extend_from_slice(&encode_rdn(OID_ORGANIZATION, org));
        }
    }
    for ou in &attrs.organizational_unit {
        body.extend_from_slice(&encode_go_string_rdn(OID_ORGANIZATIONAL_UNIT, ou));
    }
    if !common_name.is_empty() {
        body.extend_from_slice(&encode_rdn(OID_COMMON_NAME, common_name));
    }
    if let Some(serial) = attrs.serial_number.as_deref().filter(|s| !s.is_empty()) {
        body.extend_from_slice(&encode_go_string_rdn(OID_SERIAL_NUMBER, serial));
    }
    if let Some(uid_val) = uid {
        if !uid_val.is_empty() {
            body.extend_from_slice(&encode_rdn(OID_USER_ID, uid_val));
        }
    }
    encode_sequence(&body)
}

/// A `subjectAltName` extension value (`GeneralNames`) in Go `marshalSANs`
/// order: `dNSName` [2], `rfc822Name` [1], `iPAddress` [7] (4 or 16 octets),
/// `uniformResourceIdentifier` [6].
pub(crate) fn encode_san_value(
    dns_names: &[String],
    email_addresses: &[String],
    ip_addresses: &[IpAddr],
    uris: &[String],
) -> Vec<u8> {
    let mut names = Vec::new();
    for dns in dns_names {
        names.extend_from_slice(&encode_tlv(TAG_CTX_IMPLICIT_2, dns.as_bytes()));
    }
    for email in email_addresses {
        names.extend_from_slice(&encode_tlv(TAG_CTX_IMPLICIT_1, email.as_bytes()));
    }
    for ip in ip_addresses {
        match ip {
            IpAddr::V4(v4) => {
                names.extend_from_slice(&encode_tlv(TAG_CTX_IMPLICIT_7, &v4.octets()));
            }
            IpAddr::V6(v6) => {
                names.extend_from_slice(&encode_tlv(TAG_CTX_IMPLICIT_7, &v6.octets()));
            }
        }
    }
    for uri in uris {
        names.extend_from_slice(&encode_tlv(TAG_CTX_IMPLICIT_6, uri.as_bytes()));
    }
    encode_sequence(&names)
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
    const SAN_CRITICAL: u8 = 1 << 6;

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
    pub(crate) const fn san_is_critical(self) -> bool {
        (self.0 & Self::SAN_CRITICAL) != 0
    }
}

/// Parsed fields of an X.509 v3 DER certificate needed for authentication and PKI checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedCertificate {
    /// Positive serial number bytes.
    pub serial: Vec<u8>,
    /// Subject Common Name (`CN`), if present (the LAST one when the
    /// Subject carries several: see [`Self::subject_cn_count`]).
    pub subject_cn: Option<String>,
    /// How many Common Name (`CN`) attributes the Subject carries; an
    /// identity check must reject a certificate with more than one, whose
    /// "the" CN is ambiguous.
    pub subject_cn_count: usize,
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
    /// Subject Alternative Name `rfc822Name` (e-mail) entries.
    pub email_addresses: Vec<String>,
    /// Subject Alternative Name `uniformResourceIdentifier` entries.
    pub uris: Vec<String>,
    /// Subject Key Identifier extension value, if present.
    pub subject_key_id: Option<Vec<u8>>,
    /// Raw public key bytes from `SubjectPublicKeyInfo`.
    pub subject_public_key: Vec<u8>,
    /// Exact raw DER bytes of the `SubjectPublicKeyInfo` TLV (`SEQUENCE`).
    pub subject_public_key_info_der: Vec<u8>,
    /// Parsed X.509 `KeyUsage` extension bits (empty if extension is absent).
    key_usage: KeyUsageBits,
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

    /// Parsed X.509 `KeyUsage` extension bits ([`KeyUsageBits::EMPTY`] if absent).
    #[inline]
    #[must_use]
    pub const fn key_usage(&self) -> KeyUsageBits {
        self.key_usage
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

    /// `true` when the `subjectAltName` extension is marked critical (Go
    /// `x509.CreateCertificate` does so exactly when the subject is empty,
    /// RFC 5280 4.2.1.6).
    #[inline]
    #[must_use]
    pub const fn san_is_critical(&self) -> bool {
        self.flags.san_is_critical()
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
    let (spki_body, spki_raw) = tbs.expect_tag_with_raw(TAG_SEQUENCE)?;

    let (issuer_cn, _issuer_cn_count, issuer_orgs, _issuer_uid) = parse_name(issuer_body)?;
    let (subject_cn, subject_cn_count, subject_orgs, subject_uid) = parse_name(subject_body)?;
    let subject_der = subject_raw.to_vec();
    let (not_before_unix, not_after_unix) = parse_validity(validity_body)?;
    let subject_public_key = parse_spki_key_bytes(spki_body)?;
    let subject_public_key_info_der = spki_raw.to_vec();

    // Optional issuerUniqueID [1], subjectUniqueID [2].
    if tbs.peek_tag() == Some(TAG_CTX_IMPLICIT_1) {
        let _ = tbs.read_tlv()?;
    }
    if tbs.peek_tag() == Some(TAG_CTX_IMPLICIT_2) {
        let _ = tbs.read_tlv()?;
    }

    let mut flags = CertFlags::default();
    let mut key_usage = KeyUsageBits::EMPTY;
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    let mut email_addresses = Vec::new();
    let mut uris = Vec::new();
    let mut subject_key_id = None;

    if tbs.peek_tag() == Some(TAG_CTX_EXPLICIT_3) {
        let ext_wrap = tbs.expect_tag(TAG_CTX_EXPLICIT_3)?;
        let mut ew = DerReader::new(ext_wrap);
        let exts_body = ew.expect_tag(TAG_SEQUENCE)?;
        ew.ensure_empty()?;
        parse_extensions(
            exts_body,
            &mut flags,
            &mut key_usage,
            &mut SanNames {
                dns_names: &mut dns_names,
                ip_addresses: &mut ip_addresses,
                email_addresses: &mut email_addresses,
                uris: &mut uris,
            },
            &mut subject_key_id,
        )?;
    }
    tbs.ensure_empty()?;

    Ok(ParsedCertificate {
        serial,
        subject_cn,
        subject_cn_count,
        subject_orgs,
        subject_uid,
        subject_der,
        issuer_cn,
        issuer_orgs,
        not_before_unix,
        not_after_unix,
        dns_names,
        ip_addresses,
        email_addresses,
        uris,
        subject_key_id,
        subject_public_key,
        subject_public_key_info_der,
        key_usage,
        flags,
    })
}

/// `(CN (the last one), number of CNs, O values, Kubernetes User UID)`.
type ParsedName = (Option<String>, usize, Vec<String>, Option<String>);

fn parse_name(body: &[u8]) -> AuthResult<ParsedName> {
    let mut r = DerReader::new(body);
    let mut cn: Option<String> = None;
    let mut cn_count = 0usize;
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
                    cn_count += 1;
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
    Ok((cn, cn_count, orgs, uid))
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

pub(crate) fn parse_spki_key_bytes(spki_body: &[u8]) -> AuthResult<Vec<u8>> {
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
    key_usage: &mut KeyUsageBits,
    sans: &mut SanNames<'_>,
    subject_key_id: &mut Option<Vec<u8>>,
) -> AuthResult<()> {
    let mut r = DerReader::new(exts_body);
    while !r.is_empty() {
        let ext_seq = r.expect_tag(TAG_SEQUENCE)?;
        let mut er = DerReader::new(ext_seq);
        let oid = er.expect_tag(TAG_OID)?;
        let mut critical = false;
        if er.peek_tag() == Some(TAG_BOOLEAN) {
            critical = er.expect_tag(TAG_BOOLEAN)? != [0x00];
        }
        let val = er.expect_tag(TAG_OCTET_STRING)?;
        er.ensure_empty()?;

        match oid {
            OID_BASIC_CONSTRAINTS => parse_basic_constraints(val, flags)?,
            OID_KEY_USAGE => parse_key_usage(val, flags, key_usage)?,
            OID_EXT_KEY_USAGE => parse_eku(val, flags)?,
            OID_SUBJECT_ALT_NAME => {
                if critical {
                    flags.0 |= CertFlags::SAN_CRITICAL;
                }
                parse_san(val, sans)?;
            }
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

fn parse_key_usage(
    val: &[u8],
    flags: &mut CertFlags,
    key_usage: &mut KeyUsageBits,
) -> AuthResult<()> {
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
    let parsed = KeyUsageBits::from_der_bit_string_octets(octets, unused);
    *key_usage = key_usage.union(parsed);
    if parsed.contains(KeyUsageBits::KEY_CERT_SIGN) {
        flags.0 |= CertFlags::HAS_KEY_CERT_SIGN;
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

/// Go `pkix.Name.FillFromRDNSequence` for the standard attributes beyond
/// `CN` / `O`: records `oid`'s value in `attrs` and returns `true` when
/// `oid` is one of them (`serialNumber`: the last one wins), else `false`.
pub(crate) fn collect_subject_attribute(
    oid: &[u8],
    tag: u8,
    value: &[u8],
    attrs: &mut crate::csr::SubjectAttributes,
) -> AuthResult<bool> {
    let list = match oid {
        OID_COUNTRY => &mut attrs.country,
        OID_PROVINCE => &mut attrs.province,
        OID_LOCALITY => &mut attrs.locality,
        OID_STREET_ADDRESS => &mut attrs.street_address,
        OID_POSTAL_CODE => &mut attrs.postal_code,
        OID_ORGANIZATIONAL_UNIT => &mut attrs.organizational_unit,
        OID_SERIAL_NUMBER => {
            attrs.serial_number = Some(decode_directory_string(tag, value)?);
            return Ok(true);
        }
        _ => return Ok(false),
    };
    list.push(decode_directory_string(tag, value)?);
    Ok(true)
}

/// One value of a certificate REQUEST's subject attribute as upstream
/// v1.37.3's Go (1.26) reads it (`x509.ParseCertificateRequest` ->
/// `encoding/asn1.Unmarshal` into `pkix.RDNSequence`, an `ANY` value
/// decoded only when universal and primitive, i.e. the tag compared as the
/// whole identifier octet):
///
/// * the string types (`UTF8String`, `PrintableString` with `*` and `&`,
///   `T61String` as Latin-1, `IA5String`, `BMPString`, and `NumericString`,
///   digits and spaces only) are validated and decoded: `Ok(Some)`;
/// * `INTEGER` (minimal, fits `int64`), `BIT STRING`, `OBJECT IDENTIFIER`,
///   `UTCTime`, `GeneralizedTime` (fractional seconds allowed) and
///   `BOOLEAN` are validated as `encoding/asn1` does, then `Ok(None)`: a
///   valid non-string value, which `pkix.Name.FillFromRDNSequence` skips;
///   `OCTET STRING`, `NULL` and every other identifier, constructed,
///   non-universal or high-tag-number (a valid one: the reader already
///   refused a malformed tag number as `parseTagAndLength` does), is not
///   decoded: `Ok(None)` too, so the attribute is dropped (a high-tag value
///   under `O` is no group);
/// * a value Go refuses is an error: Go then rejects the whole request
///   (create validation refuses it, and the signer never signs it).
///
/// Certificate subjects are not decoded here (see `decode_directory_string`).
///
/// # Errors
/// [`AuthError`] for a value Go's parser refuses.
pub(crate) fn decode_request_value(tag: u8, value: &[u8]) -> AuthResult<Option<String>> {
    let valid = match tag {
        TAG_UTF8_STRING | TAG_TELETEX_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING
        | TAG_BMP_STRING => return decode_directory_string(tag, value).map(Some),
        TAG_NUMERIC_STRING => {
            if !value.iter().all(|&b| b.is_ascii_digit() || b == b' ') {
                return Err(invalid_request_value("invalid NumericString"));
            }
            return Ok(Some(value.iter().map(|&b| char::from(b)).collect()));
        }
        TAG_INTEGER => go_int64_ok(value),
        TAG_BIT_STRING => go_bit_string_ok(value),
        TAG_OID => go_oid_ok(value),
        TAG_UTC_TIME => go_time_ok(value, false, true) || go_time_ok(value, false, false),
        TAG_GENERALIZED_TIME => go_time_ok(value, true, true),
        TAG_BOOLEAN => matches!(value, [0x00 | 0xff]),
        _ => true,
    };
    if valid {
        Ok(None)
    } else {
        Err(invalid_request_value(format!(
            "invalid ASN.1 value with tag 0x{tag:02x}"
        )))
    }
}

#[cold]
#[inline(never)]
fn invalid_request_value(detail: impl core::fmt::Display) -> AuthError {
    AuthError::invalid_certificate(format!(
        "invalid CSR subject: invalid attribute value: {detail}"
    ))
}

/// cryptobyte `ReadASN1Integer` into an `int64`.
fn go_int64_ok(v: &[u8]) -> bool {
    match v {
        [] => false,
        [_] => true,
        [0x00, b, ..] if b & 0x80 == 0 => false,
        [0xff, b, ..] if b & 0x80 != 0 => false,
        _ => v.len() <= 8,
    }
}

/// cryptobyte `ReadASN1BitString`.
fn go_bit_string_ok(v: &[u8]) -> bool {
    let Some((&padding, bits)) = v.split_first() else {
        return false;
    };
    if padding > 7 {
        return false;
    }
    match bits.last() {
        None => padding == 0,
        Some(&last) => last & ((1u8 << padding) - 1) == 0,
    }
}

/// cryptobyte `ReadASN1ObjectIdentifier`: base-128 components, each
/// minimal, at most 5 octets and below `2^31`.
fn go_oid_ok(v: &[u8]) -> bool {
    if v.is_empty() {
        return false;
    }
    let mut rest = v;
    while !rest.is_empty() {
        let mut ret: u32 = 0;
        let mut done = false;
        for i in 0..5 {
            let Some((&b, tail)) = rest.split_first() else {
                return false;
            };
            if ret >= 1 << (31 - 7) || (i == 0 && b == 0x80) {
                return false;
            }
            ret = (ret << 7) | u32::from(b & 0x7f);
            rest = tail;
            if b & 0x80 == 0 {
                done = true;
                break;
            }
        }
        if !done {
            return false;
        }
    }
    true
}

/// Two ASCII digits at the front of `s`.
fn two_digits(s: &[u8]) -> Option<(u32, &[u8])> {
    match s {
        [a, b, rest @ ..] if a.is_ascii_digit() && b.is_ascii_digit() => {
            Some((u32::from(a - b'0') * 10 + u32::from(b - b'0'), rest))
        }
        _ => None,
    }
}

/// `encoding/asn1`'s `UTCTime` (`0601021504Z0700`, else
/// `060102150405Z0700`) and `GeneralizedTime`
/// (`20060102150405.999999999Z0700`) checks: Go `time.Parse` with the
/// layout, then the value must be exactly what `Format` prints back (`Z`,
/// never `+0000`; a fraction of one to nine digits without a trailing
/// zero).
fn go_time_ok(v: &[u8], long_year: bool, seconds: bool) -> bool {
    let zone = go_time_zone(v, long_year, seconds);
    let zone = match zone {
        Some([b'.', rest @ ..]) if long_year => {
            let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            match rest.split_at_checked(digits) {
                Some((fraction, zone))
                    if (1..=9).contains(&digits) && fraction.last() != Some(&b'0') =>
                {
                    Some(zone)
                }
                _ => return false,
            }
        }
        zone => zone,
    };
    match zone {
        Some(b"Z") => true,
        Some([b'+' | b'-', zone @ ..]) => {
            let Some((hh, rest)) = two_digits(zone) else {
                return false;
            };
            let Some((mm, rest)) = two_digits(rest) else {
                return false;
            };
            rest.is_empty() && hh <= 24 && mm <= 59 && (hh, mm) != (0, 0)
        }
        _ => false,
    }
}

/// The zone suffix of a canonical [`go_time_ok`] date and time, or `None`.
fn go_time_zone(v: &[u8], long_year: bool, seconds: bool) -> Option<&[u8]> {
    let (year, rest) = if long_year {
        let (hi, rest) = two_digits(v)?;
        let (lo, rest) = two_digits(rest)?;
        (hi * 100 + lo, rest)
    } else {
        let (yy, rest) = two_digits(v)?;
        (if yy >= 69 { 1900 + yy } else { 2000 + yy }, rest)
    };
    let (month, rest) = two_digits(rest)?;
    let (day, rest) = two_digits(rest)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days {
        return None;
    }
    let (hour, rest) = two_digits(rest)?;
    let (minute, mut rest) = two_digits(rest)?;
    if hour > 23 || minute > 59 {
        return None;
    }
    if seconds {
        let (second, tail) = two_digits(rest)?;
        if second > 59 {
            return None;
        }
        rest = tail;
    }
    Some(rest)
}

/// [`collect_subject_attribute`] for a certificate REQUEST's subject, with
/// Go's value handling ([`decode_request_value`]): a valid non-string value
/// is skipped, a value Go refuses fails the request. Returns `true` when
/// `oid` is one of the collected attributes.
///
/// # Errors
/// [`AuthError`] for a value Go's parser refuses (any attribute).
pub(crate) fn collect_request_attribute(
    oid: &[u8],
    tag: u8,
    value: &[u8],
    attrs: &mut crate::csr::SubjectAttributes,
) -> AuthResult<bool> {
    let text = decode_request_value(tag, value)?;
    let list = match oid {
        OID_COUNTRY => &mut attrs.country,
        OID_PROVINCE => &mut attrs.province,
        OID_LOCALITY => &mut attrs.locality,
        OID_STREET_ADDRESS => &mut attrs.street_address,
        OID_POSTAL_CODE => &mut attrs.postal_code,
        OID_ORGANIZATIONAL_UNIT => &mut attrs.organizational_unit,
        OID_SERIAL_NUMBER => {
            if text.is_some() {
                attrs.serial_number = text;
            }
            return Ok(true);
        }
        _ => return Ok(false),
    };
    list.extend(text);
    Ok(true)
}

/// `uri` with its scheme lowercased, as Go `url.Parse` + `URL.String`
/// re-serialize a request's URI SAN (`spiffe://...` for `SPIFFE://...`).
pub(crate) fn go_url_with_lowercase_scheme(uri: &str) -> String {
    let mut out = uri.to_owned();
    let scheme_len = go_url_get_scheme(uri.as_bytes()).map_or(0, |(scheme, _)| scheme.len());
    if let Some(scheme) = out.get_mut(..scheme_len) {
        scheme.make_ascii_lowercase();
    }
    out
}

/// The standard attributes beyond `CN` / `O` (`C`, `ST`, `L`, `street`,
/// `postalCode`, `OU`, `serialNumber`) of a DER X.509 `Name` TLV, e.g.
/// [`ParsedCertificate::subject_der`].
///
/// # Errors
/// A malformed `Name` or attribute value.
pub fn parse_name_attributes(name_der: &[u8]) -> AuthResult<crate::csr::SubjectAttributes> {
    let mut outer = DerReader::new(name_der);
    let body = outer.expect_tag(TAG_SEQUENCE)?;
    outer.ensure_empty()?;
    let mut r = DerReader::new(body);
    let mut attrs = crate::csr::SubjectAttributes::default();
    while !r.is_empty() {
        let mut set_r = DerReader::new(r.expect_tag(TAG_SET)?);
        while !set_r.is_empty() {
            let mut atv_r = DerReader::new(set_r.expect_tag(TAG_SEQUENCE)?);
            let oid = atv_r.expect_tag(TAG_OID)?;
            let (tag, value) = atv_r.read_tlv()?;
            atv_r.ensure_empty()?;
            collect_subject_attribute(oid, tag, value, &mut attrs)?;
        }
    }
    Ok(attrs)
}

/// Parses a SAN extension value into DNS / IP entries; returns `true` when
/// any other `GeneralName` type (e-mail, URI, directory name, …) is present.
///
/// Same decoding (and failure set) as [`parse_san`], Go 1.26.11
/// `crypto/x509.parseSANExtension`.
pub(crate) fn parse_san_pub(
    val: &[u8],
    dns_names: &mut Vec<String>,
    ip_addresses: &mut Vec<IpAddr>,
) -> AuthResult<bool> {
    parse_san(
        val,
        &mut SanNames {
            dns_names,
            ip_addresses,
            email_addresses: &mut Vec::new(),
            uris: &mut Vec::new(),
        },
    )
}

/// The four `GeneralName` kinds Go `parseSANExtension` keeps (its
/// `dnsNames`, `emailAddresses`, `ipAddresses` and `uris`).
pub(crate) struct SanNames<'a> {
    /// `dNSName` [2].
    pub(crate) dns_names: &'a mut Vec<String>,
    /// `iPAddress` [7].
    pub(crate) ip_addresses: &'a mut Vec<IpAddr>,
    /// `rfc822Name` [1].
    pub(crate) email_addresses: &'a mut Vec<String>,
    /// `uniformResourceIdentifier` [6].
    pub(crate) uris: &'a mut Vec<String>,
}

/// [`parse_san`] for sibling modules (CSR extension parsing).
pub(crate) fn parse_san_names_pub(val: &[u8], sans: &mut SanNames<'_>) -> AuthResult<bool> {
    parse_san(val, sans)
}

/// Go 1.26.11 `crypto/x509` `forEachSAN` + `parseSANExtension`
/// (`parser.go:382-441`), line for line:
///
/// * `der.ReadASN1(&der, SEQUENCE)` overwrites `der` with the `GeneralNames`
///   contents, so bytes trailing the outer `SEQUENCE` are ignored (never an
///   error); an empty / non-`SEQUENCE` / malformed outer element fails.
/// * each element is read with `cryptobyte.ReadAnyASN1` (DER lengths, no
///   high-tag-number identifiers) and dispatched on `tag ^ 0x80`:
///   `rfc822Name` [1] and `dNSName` [2] must be `isIA5String` (every byte
///   `<= 0x7f`); `uniformResourceIdentifier` [6] must be `isIA5String`, pass
///   `net/url.Parse`, and a non-empty `Host` must satisfy `domainNameValid`;
///   `iPAddress` [7] must be 4 or 16 bytes. Every other tag (`otherName`,
///   `x400Address`, `directoryName`, `ediPartyName`, `registeredID`, or any
///   non-context tag) is skipped untouched.
///
/// The `rfc822Name`, `dNSName`, `uniformResourceIdentifier` and
/// `iPAddress` entries land in `sans`. Returns `true` when any element other
/// than `dNSName` / `iPAddress` is present.
fn parse_san(val: &[u8], sans: &mut SanNames<'_>) -> AuthResult<bool> {
    let mut r = DerReader::new(val);
    // No `ensure_empty`: Go reads the SEQUENCE into `der` itself.
    let seq = r.expect_tag(TAG_SEQUENCE)?;
    let mut sr = DerReader::new(seq);
    let mut other = false;
    while !sr.is_empty() {
        let (tag, body) = sr.read_tlv()?;
        // Go parses `GeneralNames` with `cryptobyte`, which refuses the
        // high-tag-number identifier form.
        if tag & 0x1F == 0x1F {
            return Err(AuthError::invalid_certificate(
                "high-tag-number DER form in subjectAltName",
            ));
        }
        other |= tag != TAG_CTX_IMPLICIT_2 && tag != TAG_CTX_IMPLICIT_7;
        match tag {
            TAG_CTX_IMPLICIT_1 => {
                // IA5 (all bytes `<= 0x7f`) is always valid UTF-8.
                let email = core::str::from_utf8(body)
                    .ok()
                    .filter(|_| is_ia5_string(body))
                    .ok_or_else(|| {
                        AuthError::invalid_certificate("x509: SAN rfc822Name is malformed")
                    })?;
                sans.email_addresses.push(email.to_owned());
            }
            TAG_CTX_IMPLICIT_2 => {
                // IA5 (all bytes `<= 0x7f`) is always valid UTF-8.
                let dns = core::str::from_utf8(body)
                    .ok()
                    .filter(|_| is_ia5_string(body))
                    .ok_or_else(|| {
                        AuthError::invalid_certificate("x509: SAN dNSName is malformed")
                    })?;
                sans.dns_names.push(dns.to_owned());
            }
            TAG_CTX_IMPLICIT_6 => {
                check_san_uri(body)?;
                // `check_san_uri` accepted it as IA5, hence UTF-8.
                if let Ok(uri) = core::str::from_utf8(body) {
                    sans.uris.push(uri.to_owned());
                }
            }
            TAG_CTX_IMPLICIT_7 => sans.ip_addresses.push(san_ip_address(body)?),
            _ => {}
        }
    }
    Ok(other)
}

/// `uniformResourceIdentifier` arm of Go `parseSANExtension`.
fn check_san_uri(body: &[u8]) -> AuthResult<()> {
    if !is_ia5_string(body) {
        return Err(AuthError::invalid_certificate(
            "x509: SAN uniformResourceIdentifier is malformed",
        ));
    }
    let host = go_url_parse(body)
        .ok_or_else(|| AuthError::invalid_certificate("x509: cannot parse SAN URI"))?;
    if !host.is_empty() && !go_domain_name_valid(&host) {
        return Err(AuthError::invalid_certificate(
            "x509: cannot parse SAN URI: invalid domain",
        ));
    }
    Ok(())
}

/// `iPAddress` arm of Go `parseSANExtension`: `net.IPv4len` or `net.IPv6len`.
fn san_ip_address(body: &[u8]) -> AuthResult<IpAddr> {
    if let Ok(octets) = <[u8; 4]>::try_from(body) {
        return Ok(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    if let Ok(octets) = <[u8; 16]>::try_from(body) {
        return Ok(IpAddr::V6(Ipv6Addr::from(octets)));
    }
    Err(AuthError::invalid_certificate(
        "x509: cannot parse IP address: must be 4 or 16 bytes",
    ))
}

/// Go `crypto/x509.isIA5String`: ranging over the string's runes, any rune
/// `> unicode.MaxASCII` fails. Invalid UTF-8 decodes to `U+FFFD`, so this is
/// exactly "every byte `<= 0x7f`".
fn is_ia5_string(b: &[u8]) -> bool {
    b.iter().all(|&c| c <= 0x7F)
}

/// Go `crypto/x509.domainNameValid(s, false)` (Go 1.26.11, `parser.go`):
/// empty is valid; otherwise no trailing `.`, every byte in `33..=126`, and
/// no empty label.
fn go_domain_name_valid(s: &[u8]) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.last() == Some(&b'.') {
        return false;
    }
    s.split(|&c| c == b'.')
        .all(|label| !label.is_empty() && label.iter().all(|&c| (33..=126).contains(&c)))
}

// ---------------------------------------------------------------------------
// Go 1.26.11 `net/url.Parse` (success / failure only) for SAN URIs.
// ---------------------------------------------------------------------------

/// Go `net/url` `unescape` modes that change validation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UrlUnescapeMode {
    /// `encodePath`, `encodeFragment`, `encodeUserPassword`: only `%XX`
    /// well-formedness is checked.
    Plain,
    /// `encodeHost`.
    Host,
    /// `encodeZone`.
    Zone,
}

/// Go `ishex` + `unhex`.
const fn url_unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `!shouldEscape(c, encodeHost)` (identical for `encodeZone`).
const fn url_host_byte_ok(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'"'
                | b'-'
                | b'_'
                | b'.'
                | b'~'
        )
}

/// Go `net/url.unescape(s, mode)` for the non-query modes.
fn go_url_unescape(s: &[u8], mode: UrlUnescapeMode) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s;
    while let Some((&c, after)) = rest.split_first() {
        if c == b'%' {
            let (Some(&h), Some(&l)) = (after.first(), after.get(1)) else {
                return None;
            };
            let (hi, lo) = (url_unhex(h)?, url_unhex(l)?);
            let pct25 = h == b'2' && l == b'5';
            if mode == UrlUnescapeMode::Host && hi < 8 && !pct25 {
                return None;
            }
            let v = (hi << 4) | lo;
            if mode == UrlUnescapeMode::Zone && !pct25 && v != b' ' && !url_host_byte_ok(v) {
                return None;
            }
            out.push(v);
            rest = after.get(2..)?;
        } else {
            if mode != UrlUnescapeMode::Plain && c < 0x80 && !url_host_byte_ok(c) {
                return None;
            }
            out.push(c);
            rest = after;
        }
    }
    Some(out)
}

/// Go `net/url.Parse(raw)`: `Some(u.Host)` on success, `None` on error.
fn go_url_parse(raw: &[u8]) -> Option<Vec<u8>> {
    // Cut off #frag; the control-byte check covers only the part before it.
    let (u, frag) = match raw.iter().position(|&c| c == b'#') {
        Some(p) => (raw.get(..p)?, raw.get(p + 1..)?),
        None => (raw, &[][..]),
    };
    let host = go_url_parse_inner(u)?;
    if !frag.is_empty() {
        go_url_unescape(frag, UrlUnescapeMode::Plain)?;
    }
    Some(host)
}

/// Go `net/url.parse(rawURL, viaRequest=false)`.
fn go_url_parse_inner(raw: &[u8]) -> Option<Vec<u8>> {
    // stringContainsCTLByte
    if raw.iter().any(|&c| c < b' ' || c == 0x7F) {
        return None;
    }
    if raw == b"*" {
        return Some(Vec::new());
    }
    let (scheme, rest) = go_url_get_scheme(raw)?;
    let scheme = scheme.to_ascii_lowercase();
    // Both the `ForceQuery` and `RawQuery` branches keep the bytes before the
    // first `?`; the query itself is never validated.
    let rest = match rest.iter().position(|&c| c == b'?') {
        Some(p) => rest.get(..p)?,
        None => rest,
    };
    if !rest.starts_with(b"/") {
        if !scheme.is_empty() {
            // Rootless paths are opaque and never validated.
            return Some(Vec::new());
        }
        let segment = rest.split(|&c| c == b'/').next().unwrap_or_default();
        if segment.contains(&b':') {
            return None;
        }
    }
    let mut host = Vec::new();
    let mut path = rest;
    if (!scheme.is_empty() || !rest.starts_with(b"///")) && rest.starts_with(b"//") {
        let after = rest.get(2..)?;
        let (authority, p) = match after.iter().position(|&c| c == b'/') {
            Some(i) => after.split_at_checked(i)?,
            None => (after, &[][..]),
        };
        host = go_url_parse_authority(&scheme, authority)?;
        path = p;
    }
    // setPath
    go_url_unescape(path, UrlUnescapeMode::Plain)?;
    Some(host)
}

/// Go `net/url.getScheme`: `None` only for a leading `:`.
fn go_url_get_scheme(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    for (i, &c) in raw.iter().enumerate() {
        if c.is_ascii_alphabetic() {
            continue;
        }
        if c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.') {
            if i == 0 {
                return Some((&[][..], raw));
            }
            continue;
        }
        if c == b':' {
            if i == 0 {
                return None;
            }
            return Some((raw.get(..i)?, raw.get(i + 1..)?));
        }
        return Some((&[][..], raw));
    }
    Some((&[][..], raw))
}

/// Go `net/url.parseAuthority`: returns the unescaped host.
fn go_url_parse_authority(scheme: &[u8], authority: &[u8]) -> Option<Vec<u8>> {
    let at = authority.iter().rposition(|&c| c == b'@');
    let host_part = match at {
        Some(i) => authority.get(i + 1..)?,
        None => authority,
    };
    let host = go_url_parse_host(scheme, host_part)?;
    if let Some(i) = at {
        let userinfo = authority.get(..i)?;
        if !userinfo.iter().all(|&c| url_userinfo_byte_ok(c)) {
            return None;
        }
        // `UserPassword` splits at the first `:`; each half is unescaped.
        let (user, password) = match userinfo.iter().position(|&c| c == b':') {
            Some(p) => (userinfo.get(..p)?, userinfo.get(p + 1..)?),
            None => (userinfo, &[][..]),
        };
        go_url_unescape(user, UrlUnescapeMode::Plain)?;
        go_url_unescape(password, UrlUnescapeMode::Plain)?;
    }
    Some(host)
}

/// Go `net/url.validUserinfo` byte set (RFC 3986 userinfo, plus `%` / `@`).
const fn url_userinfo_byte_ok(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'-' | b'.'
                | b'_'
                | b':'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
                | b'@'
        )
}

/// Go `net/url.validOptionalPort`: empty, or `:` followed by digits only.
fn go_url_valid_optional_port(port: &[u8]) -> bool {
    match port.split_first() {
        None => true,
        Some((&b':', digits)) => digits.iter().all(u8::is_ascii_digit),
        Some(_) => false,
    }
}

/// Go `net/url.parseHost` with the Go 1.26 default `urlstrictcolons=1`
/// (Kubernetes `go.mod`: `godebug default=go1.26`).
fn go_url_parse_host(scheme: &[u8], host: &[u8]) -> Option<Vec<u8>> {
    match host.iter().rposition(|&c| c == b'[') {
        Some(0) => go_url_parse_ip_literal(host),
        Some(_) => None,
        None => {
            if let Some(first) = host.iter().position(|&c| c == b':') {
                let last = host.iter().rposition(|&c| c == b':').unwrap_or(first);
                // Strict colons (Go 1.26 default) only for http / https.
                let i = if last != first && scheme != b"http" && scheme != b"https" {
                    last
                } else {
                    first
                };
                if !go_url_valid_optional_port(host.get(i..)?) {
                    return None;
                }
            }
            go_url_unescape(host, UrlUnescapeMode::Host)
        }
    }
}

/// The RFC 3986 / RFC 6874 IP-literal branch of Go `net/url.parseHost`
/// (`host` starts with its only `[`).
fn go_url_parse_ip_literal(host: &[u8]) -> Option<Vec<u8>> {
    let close = host.iter().rposition(|&c| c == b']')?;
    let colon_port = host.get(close + 1..)?;
    if !go_url_valid_optional_port(colon_port) {
        return None;
    }
    let colon_port = go_url_unescape(colon_port, UrlUnescapeMode::Host)?;
    let hostname = host.get(1..close)?;
    let mut unescaped = match hostname.windows(3).position(|w| w == b"%25") {
        Some(z) => {
            let mut h = go_url_unescape(hostname.get(..z)?, UrlUnescapeMode::Host)?;
            h.extend(go_url_unescape(hostname.get(z..)?, UrlUnescapeMode::Zone)?);
            h
        }
        None => go_url_unescape(hostname, UrlUnescapeMode::Host)?,
    };
    // netip.ParseAddr must succeed and not be IPv4.
    if !go_netip_parse_addr_is_ipv6(&unescaped) {
        return None;
    }
    let mut out = Vec::with_capacity(unescaped.len() + colon_port.len() + 2);
    out.push(b'[');
    out.append(&mut unescaped);
    out.push(b']');
    out.extend_from_slice(&colon_port);
    Some(out)
}

/// Go `net/netip.ParseAddr(s)` succeeds with a non-IPv4 (`!Is4`) address.
/// The first of `.` / `:` / `%` decides: `.` parses IPv4 (an error or `Is4`,
/// both rejected), `%` and "none" are errors, `:` parses IPv6.
fn go_netip_parse_addr_is_ipv6(s: &[u8]) -> bool {
    s.iter().find(|&&c| matches!(c, b'.' | b':' | b'%')) == Some(&b':') && go_netip_parse_ipv6(s)
}

/// Go `net/netip.parseIPv4Fields` success.
fn go_netip_parse_ipv4_fields(s: &[u8]) -> bool {
    let mut val: u32 = 0;
    let mut pos = 0u8;
    let mut dig_len = 0u8;
    let mut prev: Option<u8> = None;
    for (idx, &c) in s.iter().enumerate() {
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return false;
            }
            val = val * 10 + u32::from(c - b'0');
            dig_len = dig_len.saturating_add(1);
            if val > 255 {
                return false;
            }
        } else if c == b'.' {
            if idx == 0 || idx + 1 == s.len() || prev == Some(b'.') {
                return false;
            }
            if pos == 3 {
                return false;
            }
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return false;
        }
        prev = Some(c);
    }
    pos >= 3
}

/// Go `net/netip.parseIPv6` success.
fn go_netip_parse_ipv6(input: &[u8]) -> bool {
    let mut s = input;
    if let Some(p) = s.iter().position(|&c| c == b'%') {
        let (addr, zone) = s.split_at_checked(p).unwrap_or_default();
        if zone.len() <= 1 {
            // Empty zone after an explicit `%`.
            return false;
        }
        s = addr;
    }
    let mut ellipsis: Option<usize> = None;
    if let Some(rest) = s.strip_prefix(b"::") {
        if rest.is_empty() {
            return true;
        }
        ellipsis = Some(0);
        s = rest;
    }
    // `i < 16` needs an ellipsis to expand; `i == 16` forbids one (it must
    // expand to at least one zero group).
    let complete = |i: usize, ellipsis: Option<usize>| (i < 16) == ellipsis.is_some();
    let mut i = 0usize;
    while i < 16 {
        // Go fails on the fifth hex digit; four never overflow `u16`.
        let off = s.iter().take_while(|&&c| url_unhex(c).is_some()).count();
        if off == 0 || off > 4 {
            return false;
        }
        if s.get(off) == Some(&b'.') {
            // Embedded IPv4 replacing the final two groups.
            return (ellipsis.is_some() || i == 12)
                && i + 4 <= 16
                && go_netip_parse_ipv4_fields(s)
                && complete(i + 4, ellipsis);
        }
        i += 2;
        let Some((&c, after)) = s.get(off..).unwrap_or_default().split_first() else {
            return complete(i, ellipsis);
        };
        if c != b':' || after.is_empty() {
            return false;
        }
        s = after;
        if let Some(rest) = s.strip_prefix(b":") {
            if ellipsis.is_some() {
                return false;
            }
            if rest.is_empty() {
                return complete(i, Some(i));
            }
            ellipsis = Some(i);
            s = rest;
        }
    }
    // 16 bytes parsed: anything left is trailing garbage.
    s.is_empty() && complete(i, ellipsis)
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
        return Err(AuthError::invalid_certificate(format!(
            "empty {what}: asn1: syntax error: zero length OBJECT IDENTIFIER"
        )));
    }
    let mut shifted: u8 = 0;
    let mut value: u64 = 0;
    for &b in oid {
        // 5 * 7 bits == 35 bits -> any 6th byte is either non-minimal or > i32::MAX.
        if shifted == 5 {
            return Err(AuthError::invalid_certificate(format!(
                "base-128 OID component exceeds i32::MAX in {what}: asn1: structure error: base 128 \
                 integer too large"
            )));
        }
        if shifted == 0 && b == 0x80 {
            return Err(AuthError::invalid_certificate(format!(
                "non-minimal base-128 OID component in {what}: asn1: syntax error: integer is not \
                 minimally encoded"
            )));
        }
        value = (value << 7) | u64::from(b & 0x7F);
        shifted += 1;
        if b & 0x80 == 0 {
            if value > MAX_OID_COMPONENT {
                return Err(AuthError::invalid_certificate(format!(
                    "base-128 OID component exceeds i32::MAX in {what}: asn1: structure error: base \
                     128 integer too large"
                )));
            }
            shifted = 0;
            value = 0;
        }
    }
    if shifted != 0 {
        return Err(AuthError::invalid_certificate(format!(
            "unterminated base-128 OID component in {what}: asn1: syntax error: truncated base \
             128 integer"
        )));
    }
    Ok(())
}

/// One PEM block decoded with Go `encoding/pem.Decode` semantics.
struct DecodedPemBlock {
    block_type: Vec<u8>,
    has_headers: bool,
    bytes: Vec<u8>,
}

/// Decodes the next valid PEM block in `data` and returns `(block, rest)`,
/// mirroring Go 1.26.11 `encoding/pem.Decode` (`pem.go:89-198`), including
/// single-candidate line-boundary `-----BEGIN ` selection and non-strict
/// `base64.StdEncoding` decoding of nonzero unused trailing padding bits.
#[allow(clippy::too_many_lines)]
fn decode_pem_block_next(data: &[u8]) -> AuthResult<Option<(DecodedPemBlock, &[u8])>> {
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
        let (trailing_on_end_line, after_end_line, _) = split_pem_line(rest_of_end_line);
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
                return Ok(Some((
                    DecodedPemBlock {
                        block_type: block_type.to_vec(),
                        has_headers,
                        bytes: decoded,
                    },
                    after_end_line,
                )));
            }
        } else {
            return Ok(Some((
                DecodedPemBlock {
                    block_type: block_type.to_vec(),
                    has_headers,
                    bytes: Vec::new(),
                },
                after_end_line,
            )));
        }
    }
}

/// Decodes the first valid PEM block in `data` (ignoring preamble and trailing
/// data, including non-UTF-8 bytes outside the block), mirroring Go 1.26.11
/// `encoding/pem.Decode` (`pem.go:89-198`).
pub(crate) fn decode_first_pem_block(data: &[u8]) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>> {
    Ok(decode_pem_block_next(data)?.map(|(b, _)| (b.block_type, b.bytes)))
}

/// Parses one or more concatenated DER-encoded X.509 certificates, matching
/// Go `crypto/x509.ParseCertificates`.
fn parse_der_certificates(der: &[u8]) -> AuthResult<usize> {
    if der.is_empty() {
        return Ok(0);
    }
    let mut reader = DerReader::new(der);
    let mut count = 0_usize;
    while !reader.is_empty() {
        let (_body, raw) = reader.expect_tag_with_raw(TAG_SEQUENCE)?;
        let _cert = parse_certificate(raw)?;
        count += 1;
    }
    Ok(count)
}

/// Validates a `CertificateSigningRequest.status.certificate` PEM payload,
/// matching upstream `pkg/apis/certificates/validation/validation.go:105-141`
/// (`validateCertificate`).
///
/// Empty input is valid; otherwise the payload must contain one or more
/// `CERTIFICATE` PEM blocks with no PEM headers, each decoding to one or more
/// valid DER-encoded X.509 certificates.
pub fn validate_certificate_pem(mut pem_data: &[u8]) -> Result<(), String> {
    if pem_data.is_empty() {
        return Ok(());
    }
    let mut blocks = 0_usize;
    while let Some((block, rest)) = decode_pem_block_next(pem_data).map_err(|e| e.to_string())? {
        if block.block_type != b"CERTIFICATE" {
            let found = String::from_utf8_lossy(&block.block_type);
            return Err(format!(
                "only CERTIFICATE PEM blocks are allowed, found {found:?}"
            ));
        }
        if block.has_headers {
            return Err("no PEM block headers are permitted".to_owned());
        }
        blocks += 1;
        let certs = parse_der_certificates(&block.bytes).map_err(|e| e.to_string())?;
        if certs == 0 {
            return Err("found CERTIFICATE PEM block containing 0 certificates".to_owned());
        }
        pem_data = rest;
    }
    if blocks == 0 {
        return Err("must contain at least one CERTIFICATE PEM block".to_owned());
    }
    Ok(())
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

    /// Past 2100-03-01 the century term `doe / 36_524` of the calendar
    /// conversion is non-zero.
    #[test]
    fn x509_time_roundtrip_past_the_first_century_of_an_era() {
        for ts in [
            4_107_542_400i64,
            7_263_216_000,
            13_569_379_200,
            13_574_563_200,
        ] {
            // 2100-03-01, 2200-03-01, 2399-12-31, 2400-02-29 (all 00:00:00Z)
            let encoded = encode_x509_time(ts).expect("encode time");
            let mut r = DerReader::new(&encoded);
            let (tag, body) = r.read_tlv().expect("read tlv");
            assert_eq!(parse_x509_time(tag, body).expect("parse"), ts);
        }
        let encoded = encode_x509_time(4_107_542_400).expect("encode");
        let mut r = DerReader::new(&encoded);
        let (_, body) = r.read_tlv().expect("read tlv");
        assert_eq!(body, b"21000301000000Z");
    }

    /// 2000-02-29 is the one day of a 400-year era where `doe / 146_096` is 1.
    #[test]
    fn x509_time_roundtrip_across_the_era_leap_day() {
        for ts in [951_782_400i64, 951_868_800] {
            // 2000-02-29T00:00:00Z, 2000-03-01T00:00:00Z
            let encoded = encode_x509_time(ts).expect("encode time");
            let mut r = DerReader::new(&encoded);
            let (tag, body) = r.read_tlv().expect("read tlv");
            assert_eq!(
                body.get(..6),
                Some(if ts == 951_782_400 {
                    &b"000229"[..]
                } else {
                    &b"000301"[..]
                })
            );
            assert_eq!(parse_x509_time(tag, body).expect("parse"), ts);
        }
    }

    /// A validity date that does not exist (April 31, Feb 29 of a non-leap
    /// century) is a malformed certificate, not the next day.
    #[test]
    fn x509_time_rejects_days_past_the_end_of_the_month() {
        for ok in [&b"260430235959Z"[..], b"240229000000Z"] {
            assert!(parse_x509_time(TAG_UTC_TIME, ok).is_ok(), "{ok:?}");
        }
        assert!(parse_x509_time(TAG_GENERALIZED_TIME, b"20000229000000Z").is_ok());
        for bad in [
            &b"260431000000Z"[..],
            b"260631000000Z",
            b"260931000000Z",
            b"261131000000Z",
            b"250229000000Z",
        ] {
            assert!(parse_x509_time(TAG_UTC_TIME, bad).is_err(), "{bad:?}");
        }
        assert!(parse_x509_time(TAG_GENERALIZED_TIME, b"21000229000000Z").is_err());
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

    /// `(GeneralName tag, body, accepted)`, each verified against Go 1.26.11
    /// `x509.ParseCertificateRequest` (`parseSANExtension`).
    const GO_SAN_VECTORS: &[(u8, &[u8], bool)] = &[
        (0x86, b"spiffe://cluster.local/ns/default/sa/x", true),
        (0x86, b"https://example.com:8443/p?q=1#frag", true),
        (0x86, b"urn:uuid:123", true),
        (0x86, b"http://[::1]:80/", true),
        (0x86, b"http://[fe80::1%25eth0]/", true),
        (0x86, b"mailto:a@b", true),
        (0x86, b"", true),
        (0x86, b"/relative/path", true),
        (0x86, b"a/b:c", true),
        (0x86, b"http://user:p%40ss@host/", true),
        (0x86, b"x://a:1:2", true),
        (0x86, b"http://[::ffff:1.2.3.4]/", true),
        (0x86, b"a#\x01", true),
        (0x86, b"a:b/c", true),
        (0x86, b"*", true),
        (0x86, b"http://example.com.:80/", true),
        (0x86, b"x://h?%zz", true),
        (0x86, b"http://[fe80::1%25en%2B0]/", true),
        (0x86, b"http://[1:2:3:4:5:6:1.2.3.4]/", true),
        (0x86, b"x://[::1]:", true),
        (0x86, b"//h:1/p", true),
        (0x86, b"///a:b", true),
        (0x86, b"http://h?#", true),
        (0x86, b"x://a:b:c/", false),
        (0x86, b":bad", false),
        (0x86, b"http://[bad", false),
        (0x86, b"http://[1.2.3.4]/", false),
        (0x86, b"http://[::1%25]/", false),
        (0x86, b"http://a[b/", false),
        (0x86, b"http://host:port/", false),
        (0x86, b"http://a:1:2/", false),
        (0x86, b"http://ho st/", false),
        (0x86, b"http://host/%zz", false),
        (0x86, b"1a:b", false),
        (0x86, b"http://ex%C3%A9.com/", false),
        (0x86, b"http://example.com./", false),
        (0x86, b"http://a..b/", false),
        (0x86, b"http://%41/", false),
        (0x86, b"http://u^@h/", false),
        (0x86, b"a\x7fb", false),
        (0x86, b"x#%g0", false),
        (0x86, b"http://[::1]x/", false),
        (0x86, b"http://[1::2::3]/", false),
        (0x86, b"http://[1:2:3:4:5:6:7::8]/", false),
        (0x86, b"http://[fe80::1%25en%200]/", false),
        (0x86, "http://\u{e9}.com/".as_bytes(), false),
        (0x86, b"http://[12345::1]/", false),
        (0x86, b"http://[::1.2.3.04]/", false),
        (0x86, b"http://[1:2:3:4:5:1.2.3.4]/", false),
        (0x86, b"http://h/#%zz", false),
        (0x86, b"x://u%zz@h/", false),
        (0x86, b"x://u:%zz@h/", false),
        (0x86, b"http://[::1]%3A80/", false),
        (0x82, b"example.com", true),
        (0x82, "\u{e9}.example.com".as_bytes(), false),
        (0x82, b"a\x00b", true),
        (0x82, b"\x7f", true),
        (0x82, b"\x80", false),
        (0x81, b"a@example.com", true),
        (0x81, b"a\x80@example.com", false),
        (0x81, "\u{e9}@example.com".as_bytes(), false),
        (0x87, &[1, 2, 3, 4, 5], false),
        (0x87, &[1, 2, 3], false),
        (0x87, &[1, 2, 3, 4], true),
        (0x87, &[], false),
        (0xA0, &[0x80], true),
        (0xA4, &[0xFF], true),
        (0x88, &[0xFF], true),
        (0x30, &[0xFF], true),
    ];

    #[test]
    fn san_general_names_match_go_parse_san_extension() {
        for &(tag, body, accepted) in GO_SAN_VECTORS {
            let san = encode_sequence(&encode_tlv(tag, body));
            let (mut dns, mut ips) = (Vec::new(), Vec::new());
            let got = parse_san_pub(&san, &mut dns, &mut ips);
            assert_eq!(got.is_ok(), accepted, "tag {tag:#04x} body {body:?}");
            if accepted {
                // `has_other_sans` for everything but dNSName / iPAddress.
                assert_eq!(
                    got.ok(),
                    Some(tag != TAG_CTX_IMPLICIT_2 && tag != TAG_CTX_IMPLICIT_7)
                );
            }
        }
        // Go `der.ReadASN1(&der, SEQUENCE)` drops bytes after GeneralNames.
        let mut ip6 = [0u8; 16];
        ip6[15] = 1;
        let mut san = encode_sequence(
            &[
                encode_tlv(TAG_CTX_IMPLICIT_2, b"example.com"),
                encode_tlv(TAG_CTX_IMPLICIT_7, &ip6),
            ]
            .concat(),
        );
        san.extend_from_slice(&[0x05, 0x00, 0xFF]);
        let (mut dns, mut ips) = (Vec::new(), Vec::new());
        assert_eq!(parse_san_pub(&san, &mut dns, &mut ips).ok(), Some(false));
        assert_eq!(dns, ["example.com"]);
        assert_eq!(ips, [IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        // Still rejected: empty, non-SEQUENCE, truncated outer element.
        for bad in [&[][..], &[0x05, 0x00][..], &[0x30, 0x03, 0x82, 0x01][..]] {
            assert!(parse_san_pub(bad, &mut Vec::new(), &mut Vec::new()).is_err());
        }
    }

    #[test]
    fn validate_certificate_pem_matches_upstream_csr_validation() {
        // Empty input is valid (unset status.certificate).
        assert_eq!(validate_certificate_pem(b""), Ok(()));

        // Real single certificate and multi-block chain are valid.
        let ca = crate::ca::ClusterCa::generate(
            &crate::ca::CaBootstrapConfig::default(),
            &crate::clock::SystemClock,
        )
        .unwrap();
        let leaf = ca
            .sign_leaf(
                &crate::ca::LeafCertSpec::client("alice", vec!["devs".to_owned()]),
                &crate::clock::SystemClock,
            )
            .unwrap();
        assert_eq!(validate_certificate_pem(leaf.cert_pem.as_bytes()), Ok(()));
        let chain = format!("{}{}", leaf.cert_pem, ca.cert_pem());
        assert_eq!(validate_certificate_pem(chain.as_bytes()), Ok(()));

        // Two concatenated DER certificates inside a single CERTIFICATE PEM block.
        let mut concat_der = leaf.cert_der.clone();
        concat_der.extend_from_slice(ca.cert_der());
        let concat_pem = encode_pem("CERTIFICATE", &concat_der);
        assert_eq!(validate_certificate_pem(concat_pem.as_bytes()), Ok(()));

        // Trailing non-PEM text after a valid CERTIFICATE block is ignored like Go pem.Decode.
        let trailing = format!("{}trailing comment\n", leaf.cert_pem);
        assert_eq!(validate_certificate_pem(trailing.as_bytes()), Ok(()));

        // Exact N2 regression payload: truncated DER `MIIB` inside a CERTIFICATE block.
        let err = validate_certificate_pem(
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap_err();
        assert!(!err.is_empty());

        // No PEM block at all.
        assert_eq!(
            validate_certificate_pem(b"not a pem block").unwrap_err(),
            "must contain at least one CERTIFICATE PEM block"
        );

        // Wrong PEM block type.
        assert_eq!(
            validate_certificate_pem(
                b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
            )
            .unwrap_err(),
            r#"only CERTIFICATE PEM blocks are allowed, found "PUBLIC KEY""#
        );

        // PEM headers are forbidden.
        let with_header = leaf.cert_pem.replacen(
            "-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n",
            1,
        );
        assert_eq!(
            validate_certificate_pem(with_header.as_bytes()).unwrap_err(),
            "no PEM block headers are permitted"
        );

        // Empty CERTIFICATE block contains 0 certificates.
        assert_eq!(
            validate_certificate_pem(b"-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n")
                .unwrap_err(),
            "found CERTIFICATE PEM block containing 0 certificates"
        );

        // Valid block followed by a corrupt block fails.
        let good_then_bad = format!(
            "{}-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            leaf.cert_pem
        );
        assert!(validate_certificate_pem(good_then_bad.as_bytes()).is_err());
    }
}
