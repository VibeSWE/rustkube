//! Test certificates with every knob a TLS server-verification test needs
//! (`basicConstraints` `cA`, DNS / IP SANs, extended key usage, validity),
//! self-signed (`openssl req -x509`'s default shape: `cA: TRUE`) or issued
//! by another minted certificate; plus an in-memory TLS handshake.
//!
//! Self-contained (ring, rustls, base64 only): the integration suite
//! includes this file too (`#[path]`).

#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

/// `id-kp-serverAuth`.
pub(crate) const EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// `id-kp-clientAuth`.
pub(crate) const EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
/// `anyExtendedKeyUsage`.
pub(crate) const EKU_ANY: &[u8] = &[0x55, 0x1D, 0x25, 0x00];

/// What to mint.
#[derive(Clone, Debug)]
pub(crate) struct Spec {
    pub(crate) cn: String,
    pub(crate) ca: bool,
    pub(crate) dns: Vec<String>,
    pub(crate) ips: Vec<IpAddr>,
    /// Extended key usage OIDs (no extension when empty).
    pub(crate) eku: Vec<Vec<u8>>,
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
}

impl Spec {
    /// A `cA: TRUE` certificate for `localhost`, `hooks.webhooks.svc`,
    /// `127.0.0.1` and `::1`, valid for a day around now, no EKU.
    pub(crate) fn ca_leaf(cn: &str) -> Self {
        let now = now_unix();
        Self {
            cn: cn.to_owned(),
            ca: true,
            dns: vec!["localhost".to_owned(), "hooks.webhooks.svc".to_owned()],
            ips: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            eku: Vec::new(),
            not_before: now - 3600,
            not_after: now + 86_400,
        }
    }
}

/// A minted certificate and its key.
#[derive(Clone, Debug)]
pub(crate) struct Minted {
    pub(crate) cn: String,
    pub(crate) der: Vec<u8>,
    pub(crate) pem: String,
    pub(crate) key_pkcs8: Vec<u8>,
}

impl Minted {
    pub(crate) fn cert(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.der.clone())
    }

    pub(crate) fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8.clone()))
    }
}

pub(crate) fn now_unix() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}

/// A self-signed certificate.
pub(crate) fn self_signed(spec: &Spec) -> Minted {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    mint(spec, pkcs8.as_ref(), &spec.cn, pkcs8.as_ref())
}

/// A certificate issued (signed) by `issuer`.
pub(crate) fn issued_by(spec: &Spec, issuer: &Minted) -> Minted {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    mint(spec, pkcs8.as_ref(), &issuer.cn, &issuer.key_pkcs8)
}

fn mint(spec: &Spec, subject_key: &[u8], issuer_cn: &str, signer_key: &[u8]) -> Minted {
    let rng = SystemRandom::new();
    let subject =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, subject_key, &rng).unwrap();
    let signer =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, signer_key, &rng).unwrap();
    // ecdsa-with-SHA256
    let alg = seq(&tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
    ));
    let spki = seq(&cat(&[
        &seq(&cat(&[
            &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ])),
        &bits(subject.public_key().as_ref()),
    ]));
    let serial: Vec<u8> = {
        let mut s = [0u8; 16];
        ring::rand::SecureRandom::fill(&rng, &mut s).unwrap();
        s[0] &= 0x7F;
        s[0] |= 0x01;
        s.to_vec()
    };
    let tbs = seq(&cat(&[
        &tlv(0xA0, &tlv(0x02, &[0x02])),
        &tlv(0x02, &serial),
        &alg,
        &name(issuer_cn),
        &seq(&cat(&[&time(spec.not_before), &time(spec.not_after)])),
        &name(&spec.cn),
        &spki,
        &tlv(0xA3, &seq(&extensions(spec))),
    ]));
    let sig = signer.sign(&rng, &tbs).unwrap();
    let der = seq(&cat(&[&tbs, &alg, &bits(sig.as_ref())]));
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(core::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    Minted {
        cn: spec.cn.clone(),
        der,
        pem,
        key_pkcs8: subject_key.to_vec(),
    }
}

fn extensions(spec: &Spec) -> Vec<u8> {
    let mut out = Vec::new();
    // basicConstraints, critical.
    let bc = if spec.ca {
        seq(&tlv(0x01, &[0xFF]))
    } else {
        seq(&[])
    };
    out.extend(ext(&[0x55, 0x1D, 0x13], true, &bc));
    // keyUsage, critical: digitalSignature (+ keyCertSign for a CA).
    let ku = if spec.ca {
        tlv(0x03, &[0x02, 0x84])
    } else {
        tlv(0x03, &[0x07, 0x80])
    };
    out.extend(ext(&[0x55, 0x1D, 0x0F], true, &ku));
    let mut san = Vec::new();
    for d in &spec.dns {
        san.extend(tlv(0x82, d.as_bytes()));
    }
    for ip in &spec.ips {
        match ip {
            IpAddr::V4(v4) => san.extend(tlv(0x87, &v4.octets())),
            IpAddr::V6(v6) => san.extend(tlv(0x87, &v6.octets())),
        }
    }
    if !san.is_empty() {
        out.extend(ext(&[0x55, 0x1D, 0x11], false, &seq(&san)));
    }
    if !spec.eku.is_empty() {
        let oids: Vec<u8> = spec.eku.iter().flat_map(|o| tlv(0x06, o)).collect();
        out.extend(ext(&[0x55, 0x1D, 0x25], false, &seq(&oids)));
    }
    out
}

fn ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = tlv(0x06, oid);
    if critical {
        body.extend(tlv(0x01, &[0xFF]));
    }
    body.extend(tlv(0x04, value));
    seq(&body)
}

fn name(cn: &str) -> Vec<u8> {
    seq(&tlv(
        0x31,
        &seq(&cat(&[
            &tlv(0x06, &[0x55, 0x04, 0x03]),
            &tlv(0x0C, cn.as_bytes()),
        ])),
    ))
}

/// UTCTime for 1950..2050, else GeneralizedTime (RFC 5280 4.1.2.5).
fn time(unix: i64) -> Vec<u8> {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (secs / 3600, (secs / 60) % 60, secs % 60);
    if (1950..2050).contains(&y) {
        let s = format!("{:02}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z", y % 100);
        tlv(0x17, s.as_bytes())
    } else {
        let s = format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z");
        tlv(0x18, s.as_bytes())
    }
}

/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn bits(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0];
    body.extend_from_slice(bytes);
    tlv(0x03, &body)
}

fn seq(body: &[u8]) -> Vec<u8> {
    tlv(0x30, body)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap());
    } else {
        let len = n.to_be_bytes();
        let skip = len.iter().take_while(|b| **b == 0).count();
        let len = len.get(skip..).unwrap_or_default();
        out.push(0x80 | u8::try_from(len.len()).unwrap());
        out.extend_from_slice(len);
    }
    out.extend_from_slice(body);
    out
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

/// An in-memory TLS handshake of `client` against a server presenting
/// `served` (no client authentication requested), for `name`: the
/// client's error, if any.
pub(crate) fn handshake(
    client: Arc<rustls::ClientConfig>,
    served: &Minted,
    name: &str,
) -> Result<(), rustls::Error> {
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![served.cert()], served.key())
        .unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server_cfg)).unwrap();
    let name = ServerName::try_from(name.to_owned()).unwrap();
    let mut client = rustls::ClientConnection::new(client, name).unwrap();
    for _ in 0..16 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                server.read_tls(&mut rd).unwrap();
            }
            // A server-side failure is reported to the client as an alert.
            server.process_new_packets().ok();
        }
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                client.read_tls(&mut rd).unwrap();
            }
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("handshake did not finish");
}
