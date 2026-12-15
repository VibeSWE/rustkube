//! Local Cluster Root CA bootstrap, ECDSA P-256 leaf certificate issuance, and
//! atomic `0o600` key file persistence (`ring`-only per ADR-020).

use core::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::csr::{ParsedCsr, SubjectAttributes};
use crate::der::{
    self, OID_AUTHORITY_KEY_IDENTIFIER, OID_BASIC_CONSTRAINTS, OID_EKU_CLIENT_AUTH,
    OID_EKU_SERVER_AUTH, OID_EXT_KEY_USAGE, OID_KEY_USAGE, OID_SUBJECT_ALT_NAME,
    OID_SUBJECT_KEY_IDENTIFIER, TAG_CTX_EXPLICIT_0, TAG_CTX_EXPLICIT_3, TAG_CTX_IMPLICIT_0,
};
use crate::error::{AuthError, AuthResult};

/// Default CA validity (10 years in seconds).
pub const DEFAULT_CA_VALIDITY_SECS: u64 = 10 * 365 * 24 * 60 * 60;
/// Default leaf certificate validity (1 year in seconds).
pub const DEFAULT_LEAF_VALIDITY_SECS: u64 = 365 * 24 * 60 * 60;
/// Default `notBefore` backdate skew (5 minutes) to tolerate minor clock drift.
pub const DEFAULT_NOT_BEFORE_SKEW_SECS: u64 = 300;

/// Configuration for bootstrapping a self-signed Cluster Root CA.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaBootstrapConfig {
    /// Subject Common Name (`CN`, default `"rustkube-ca"`).
    pub common_name: String,
    /// Optional Subject Organization (`O`, default `Some("rustkube")`).
    pub organization: Option<String>,
    /// Certificate validity duration in seconds (default 10 years).
    pub validity_secs: u64,
    /// Backdate `notBefore` by this many seconds (default 300 s).
    pub not_before_skew_secs: u64,
}

impl Default for CaBootstrapConfig {
    fn default() -> Self {
        Self {
            common_name: "rustkube-ca".to_owned(),
            organization: Some("rustkube".to_owned()),
            validity_secs: DEFAULT_CA_VALIDITY_SECS,
            not_before_skew_secs: DEFAULT_NOT_BEFORE_SKEW_SECS,
        }
    }
}

/// Extended Key Usage selection for leaf certificates signed by [`ClusterCa`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum LeafKeyUsage {
    /// Client mTLS authentication (`id-kp-clientAuth`).
    ClientAuth,
    /// Server TLS authentication (`id-kp-serverAuth`).
    ServerAuth,
    /// Both server and client authentication (`id-kp-serverAuth`, `id-kp-clientAuth`).
    ClientAndServerAuth,
}

const _: () = assert!(core::mem::size_of::<LeafKeyUsage>() == 1);

/// X.509 v3 `KeyUsage` extension bitmask (RFC 5280 §4.2.1.3).
///
/// Bit positions match the ASN.1 `KeyUsage` `BIT STRING` definition (`0` =
/// `digitalSignature` through `8` = `decipherOnly`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct KeyUsageBits(u16);

const _: () = assert!(core::mem::size_of::<KeyUsageBits>() == 2);

impl KeyUsageBits {
    /// Empty key usage mask (no bits set).
    pub const EMPTY: Self = Self(0);
    /// `digitalSignature` (bit 0) — Kubernetes `"digital signature"` / `"signing"`.
    pub const DIGITAL_SIGNATURE: Self = Self(1 << 0);
    /// `contentCommitment` / `nonRepudiation` (bit 1) — Kubernetes `"content commitment"`.
    pub const CONTENT_COMMITMENT: Self = Self(1 << 1);
    /// `keyEncipherment` (bit 2) — Kubernetes `"key encipherment"`.
    pub const KEY_ENCIPHERMENT: Self = Self(1 << 2);
    /// `dataEncipherment` (bit 3) — Kubernetes `"data encipherment"`.
    pub const DATA_ENCIPHERMENT: Self = Self(1 << 3);
    /// `keyAgreement` (bit 4) — Kubernetes `"key agreement"`.
    pub const KEY_AGREEMENT: Self = Self(1 << 4);
    /// `keyCertSign` (bit 5) — Kubernetes `"cert sign"`.
    pub const KEY_CERT_SIGN: Self = Self(1 << 5);
    /// `cRLSign` (bit 6) — Kubernetes `"crl sign"`.
    pub const CRL_SIGN: Self = Self(1 << 6);
    /// `encipherOnly` (bit 7) — Kubernetes `"encipher only"`.
    pub const ENCIPHER_ONLY: Self = Self(1 << 7);
    /// `decipherOnly` (bit 8) — Kubernetes `"decipher only"`.
    pub const DECIPHER_ONLY: Self = Self(1 << 8);

    /// Raw bit representation (only bits `0..=8` are valid).
    #[inline]
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// `true` when no `KeyUsage` bits are set.
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// `true` when every bit set in `other` is also set in `self`.
    #[inline]
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Bitwise union of two `KeyUsageBits` masks.
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Maps Kubernetes `certificates.k8s.io/v1` `spec.usages` strings to X.509
    /// `KeyUsage` bits (matching upstream `KeyUsagesFromStrings`).
    ///
    /// Extended key usage strings (`"client auth"`, `"server auth"`, etc.) do
    /// not map to `KeyUsage` bits and are ignored here.
    #[must_use]
    pub fn from_csr_usages<S: AsRef<str>>(usages: &[S]) -> Self {
        let mut mask = Self::EMPTY;
        for u in usages {
            let bit = match u.as_ref() {
                "signing" | "digital signature" => Self::DIGITAL_SIGNATURE,
                "content commitment" => Self::CONTENT_COMMITMENT,
                "key encipherment" => Self::KEY_ENCIPHERMENT,
                "data encipherment" => Self::DATA_ENCIPHERMENT,
                "key agreement" => Self::KEY_AGREEMENT,
                "cert sign" => Self::KEY_CERT_SIGN,
                "crl sign" => Self::CRL_SIGN,
                "encipher only" => Self::ENCIPHER_ONLY,
                "decipher only" => Self::DECIPHER_ONLY,
                _ => Self::EMPTY,
            };
            mask = mask.union(bit);
        }
        mask
    }

    /// Encodes `self` as a canonical RFC 5280 / X.690 §11.2.2 DER `BIT STRING`
    /// with all trailing zero bits stripped.
    #[must_use]
    pub(crate) fn encode_der_bit_string(self) -> Vec<u8> {
        let mut b0: u8 = 0;
        for bit in 0u8..8u8 {
            if (self.0 & (1u16 << u16::from(bit))) != 0 {
                b0 |= 0x80u8 >> bit;
            }
        }
        if (self.0 & Self::DECIPHER_ONLY.0) != 0 {
            der::encode_bit_string(&[b0, 0x80], 7)
        } else if b0 != 0 {
            let unused = u8::try_from(b0.trailing_zeros()).unwrap_or(0);
            der::encode_bit_string(&[b0], unused)
        } else {
            der::encode_bit_string(&[], 0)
        }
    }

    /// Decodes X.509 `KeyUsage` `BIT STRING` octets and `unused` bit count into
    /// [`KeyUsageBits`].
    #[must_use]
    pub(crate) fn from_der_bit_string_octets(octets: &[u8], unused: u8) -> Self {
        let mut mask: u16 = 0;
        if let Some(&first) = octets.first() {
            let valid_in_first = if octets.len() == 1 {
                8u8.saturating_sub(unused)
            } else {
                8
            };
            for bit in 0u8..valid_in_first {
                if (first & (0x80u8 >> bit)) != 0 {
                    mask |= 1u16 << u16::from(bit);
                }
            }
        }
        if let Some(&second) = octets.get(1) {
            let valid_in_second = if octets.len() == 2 {
                8u8.saturating_sub(unused)
            } else {
                8
            };
            if valid_in_second >= 1 && (second & 0x80) != 0 {
                mask |= Self::DECIPHER_ONLY.0;
            }
        }
        Self(mask)
    }
}

impl core::ops::BitOr for KeyUsageBits {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl core::ops::BitOrAssign for KeyUsageBits {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Parameters describing a leaf certificate to be signed by [`ClusterCa`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeafCertSpec {
    /// Subject Common Name (`CN`) — becomes Kubernetes `username` for client certs.
    pub common_name: String,
    /// Subject Organization (`O`) entries — become Kubernetes `groups` for client certs.
    pub organizations: Vec<String>,
    /// Optional Subject Kubernetes User `UID` (`1.3.6.1.4.1.57683.2`) — becomes Kubernetes `Identity.uid`.
    pub uid: Option<String>,
    /// Subject Alternative Name DNS names (primarily for server certificates).
    pub dns_names: Vec<String>,
    /// Subject Alternative Name IP addresses (primarily for server certificates).
    pub ip_addresses: Vec<IpAddr>,
    /// Extended key usage (`clientAuth`, `serverAuth`, or both).
    pub usages: LeafKeyUsage,
    /// X.509 `KeyUsage` extension bits (default: [`KeyUsageBits::DIGITAL_SIGNATURE`]).
    pub key_usage: KeyUsageBits,
    /// Validity window in seconds from `clock.now_unix_secs()`.
    pub validity_secs: u64,
    /// Backdate `notBefore` by this many seconds (default 300 s).
    pub not_before_skew_secs: u64,
    /// The other standard subject attributes (`C`, `ST`, `L`, `street`,
    /// `postalCode`, `OU`, `serialNumber`; default none).
    pub subject_attributes: SubjectAttributes,
    /// Subject Alternative Name `rfc822Name`s (default none).
    pub email_addresses: Vec<String>,
    /// Subject Alternative Name `uniformResourceIdentifier`s (default none).
    pub uris: Vec<String>,
    /// `true` for [`Self::from_request`]: the subject and SANs are a
    /// signature-verified request's, signed as requested (an absent `CN`
    /// included) without the operator-input checks other leaves get.
    pub from_request: bool,
}

impl LeafCertSpec {
    /// Creates a client-authentication certificate specification (`CN` + `O` groups).
    #[must_use]
    pub fn client(common_name: impl Into<String>, organizations: Vec<String>) -> Self {
        Self {
            common_name: common_name.into(),
            organizations,
            uid: None,
            dns_names: Vec::new(),
            ip_addresses: Vec::new(),
            usages: LeafKeyUsage::ClientAuth,
            key_usage: KeyUsageBits::DIGITAL_SIGNATURE,
            validity_secs: DEFAULT_LEAF_VALIDITY_SECS,
            not_before_skew_secs: DEFAULT_NOT_BEFORE_SKEW_SECS,
            subject_attributes: SubjectAttributes::default(),
            email_addresses: Vec::new(),
            uris: Vec::new(),
            from_request: false,
        }
    }

    /// The certificate upstream `authority.Sign` (v1.37.3) builds from a
    /// parsed request: the request's subject as Go `pkix.Name` carries it
    /// (`CN`, which may be absent, `O` and the [`SubjectAttributes`]; other
    /// attributes such as the Kubernetes user `UID` are not part of
    /// `pkix.Name`'s marshalled form and are dropped, as upstream drops
    /// them) and its DNS, e-mail, IP and URI SANs. Every requested extension
    /// is discarded; the caller sets usages and lifetime (client
    /// authentication and the default lifetime until then).
    #[must_use]
    pub fn from_request(csr: &ParsedCsr) -> Self {
        Self {
            common_name: csr.subject_cn.clone().unwrap_or_default(),
            organizations: csr.subject_orgs.clone(),
            uid: None,
            dns_names: csr.dns_names.clone(),
            // Go `marshalSANs` writes `IP.To4()` when it exists, so an
            // IPv4-mapped IPv6 SAN is issued as 4 bytes.
            ip_addresses: csr.ip_addresses.iter().map(IpAddr::to_canonical).collect(),
            usages: LeafKeyUsage::ClientAuth,
            key_usage: KeyUsageBits::DIGITAL_SIGNATURE,
            validity_secs: DEFAULT_LEAF_VALIDITY_SECS,
            not_before_skew_secs: DEFAULT_NOT_BEFORE_SKEW_SECS,
            subject_attributes: csr.subject_attributes.clone(),
            email_addresses: csr.email_addresses.clone(),
            uris: csr
                .uris
                .iter()
                .map(|u| der::go_url_with_lowercase_scheme(u))
                .collect(),
            from_request: true,
        }
    }

    /// Creates a server-authentication certificate specification with SAN DNS names and IPs.
    #[must_use]
    pub fn server(
        common_name: impl Into<String>,
        dns_names: Vec<String>,
        ip_addresses: Vec<IpAddr>,
    ) -> Self {
        Self {
            common_name: common_name.into(),
            organizations: Vec::new(),
            uid: None,
            dns_names,
            ip_addresses,
            usages: LeafKeyUsage::ServerAuth,
            key_usage: KeyUsageBits::DIGITAL_SIGNATURE,
            validity_secs: DEFAULT_LEAF_VALIDITY_SECS,
            not_before_skew_secs: DEFAULT_NOT_BEFORE_SKEW_SECS,
            subject_attributes: SubjectAttributes::default(),
            email_addresses: Vec::new(),
            uris: Vec::new(),
            from_request: false,
        }
    }

    /// Sets an optional X.509 Subject Kubernetes User `UID` (`1.3.6.1.4.1.57683.2`).
    #[must_use]
    pub fn with_uid(mut self, uid: impl Into<String>) -> Self {
        self.uid = Some(uid.into());
        self
    }

    /// Sets the validity duration in seconds.
    #[must_use]
    pub const fn with_validity_secs(mut self, validity_secs: u64) -> Self {
        self.validity_secs = validity_secs;
        self
    }

    /// Sets the `notBefore` backdate skew in seconds.
    #[must_use]
    pub const fn with_not_before_skew_secs(mut self, skew_secs: u64) -> Self {
        self.not_before_skew_secs = skew_secs;
        self
    }

    /// Overrides the extended key usage.
    #[must_use]
    pub const fn with_usages(mut self, usages: LeafKeyUsage) -> Self {
        self.usages = usages;
        self
    }

    /// Overrides the X.509 `KeyUsage` extension bits.
    #[must_use]
    pub const fn with_key_usage(mut self, key_usage: KeyUsageBits) -> Self {
        self.key_usage = key_usage;
        self
    }

    /// Populates [`Self::key_usage`] from validated Kubernetes CSR `spec.usages`
    /// strings (e.g. `["digital signature", "key encipherment", "client auth"]`).
    #[must_use]
    pub fn with_csr_usages<S: AsRef<str>>(mut self, requested_usages: &[S]) -> Self {
        self.key_usage = KeyUsageBits::from_csr_usages(requested_usages);
        self
    }
}

/// Newly minted X.509 v3 leaf certificate and its zeroizing PKCS#8 private key.
pub struct SignedCertificate {
    /// DER-encoded leaf certificate.
    pub cert_der: Vec<u8>,
    /// PEM-encoded leaf certificate (`-----BEGIN CERTIFICATE-----`).
    pub cert_pem: String,
    /// PKCS#8 DER-encoded ECDSA P-256 private key (zeroized on drop).
    pub key_pkcs8_der: Zeroizing<Vec<u8>>,
    /// PKCS#8 PEM-encoded ECDSA P-256 private key (zeroized on drop).
    pub key_pem: Zeroizing<String>,
    /// Certificate `notBefore` (Unix seconds).
    pub not_before_unix: i64,
    /// Certificate `notAfter` (Unix seconds).
    pub not_after_unix: i64,
    /// Lowercase hex representation of the certificate serial number.
    pub serial_hex: String,
}

impl fmt::Debug for SignedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedCertificate")
            .field("serial_hex", &self.serial_hex)
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("cert_der_len", &self.cert_der.len())
            .field("key_pkcs8_der", &"[REDACTED]")
            .finish()
    }
}

/// Self-signed ECDSA P-256 Cluster Root CA capable of signing server and client leaf certs.
pub struct ClusterCa {
    cert_der: Vec<u8>,
    cert_pem: String,
    key_pkcs8_der: Zeroizing<Vec<u8>>,
    key_pem: Zeroizing<String>,
    key_pair: EcdsaKeyPair,
    subject_der: Vec<u8>,
    subject_key_id: Vec<u8>,
    not_before_unix: i64,
    not_after_unix: i64,
}

impl fmt::Debug for ClusterCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterCa")
            .field("cert_der_len", &self.cert_der.len())
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("key_pkcs8_der", &"[REDACTED]")
            .finish()
    }
}

impl ClusterCa {
    /// Generates a fresh self-signed ECDSA P-256 Cluster Root CA.
    pub fn generate(config: &CaBootstrapConfig, clock: &dyn Clock) -> AuthResult<Self> {
        validate_dn_component("CA common_name", &config.common_name)?;
        if let Some(org) = &config.organization {
            validate_dn_component("CA organization", org)?;
        }
        if config.validity_secs == 0 {
            return Err(AuthError::invalid_argument(
                "CA validity_secs must be greater than zero",
            ));
        }

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_err| AuthError::crypto("failed to generate P-256 CA keypair"))?;
        let key_pkcs8_der = Zeroizing::new(pkcs8.as_ref().to_vec());
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
                .map_err(|_err| AuthError::crypto("failed to parse generated P-256 CA keypair"))?;

        let now = clock.now_unix_secs();
        let skew = i64::try_from(config.not_before_skew_secs)
            .map_err(|_err| AuthError::invalid_argument("CA not_before_skew_secs overflow"))?;
        let validity = i64::try_from(config.validity_secs)
            .map_err(|_err| AuthError::invalid_argument("CA validity_secs overflow"))?;
        let not_before_unix = now.saturating_sub(skew);
        let not_after_unix = now
            .checked_add(validity)
            .ok_or_else(|| AuthError::invalid_argument("CA notAfter timestamp overflow"))?;

        let orgs: Vec<String> = config.organization.iter().cloned().collect();
        let subject_der = der::encode_name(&config.common_name, &orgs);
        let pub_key = key_pair.public_key().as_ref();
        let subject_key_id = compute_ski(pub_key);
        let serial = random_positive_serial(&rng)?;

        let exts = build_ca_extensions(&subject_key_id);
        let tbs = build_tbs_certificate(
            &serial,
            &subject_der,
            not_before_unix,
            not_after_unix,
            &subject_der,
            pub_key,
            &exts,
        )?;
        let cert_der = sign_tbs(&tbs, &key_pair, &rng)?;
        let cert_pem = der::encode_pem("CERTIFICATE", &cert_der);
        let key_pem = der::encode_secret_pem("PRIVATE KEY", &key_pkcs8_der);

        Ok(Self {
            cert_der,
            cert_pem,
            key_pkcs8_der,
            key_pem,
            key_pair,
            subject_der,
            subject_key_id: subject_key_id.to_vec(),
            not_before_unix,
            not_after_unix,
        })
    }

    /// Generates a fresh ECDSA P-256 **intermediate** CA signed by `self`
    /// (`BasicConstraints CA=true`, `keyCertSign`, `AuthorityKeyIdentifier` =
    /// this CA's SKI; `notAfter` never past this CA's). Leaves it signs
    /// verify against `self` only with the intermediate's certificate in the
    /// presented chain (multi-tier PKIs, chain-handling tests).
    pub fn sign_intermediate_ca(
        &self,
        config: &CaBootstrapConfig,
        clock: &dyn Clock,
    ) -> AuthResult<Self> {
        validate_dn_component("intermediate CA common_name", &config.common_name)?;
        if let Some(org) = &config.organization {
            validate_dn_component("intermediate CA organization", org)?;
        }
        if config.validity_secs == 0 {
            return Err(AuthError::invalid_argument(
                "intermediate CA validity_secs must be greater than zero",
            ));
        }
        let now = clock.now_unix_secs();
        if now < self.not_before_unix || now > self.not_after_unix {
            return Err(AuthError::expired_token(
                "issuing CA certificate is not valid at signing time",
            ));
        }
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_err| AuthError::crypto("failed to generate P-256 intermediate keypair"))?;
        let key_pkcs8_der = Zeroizing::new(pkcs8.as_ref().to_vec());
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
                .map_err(|_err| AuthError::crypto("failed to parse P-256 intermediate keypair"))?;
        let skew = i64::try_from(config.not_before_skew_secs)
            .map_err(|_err| AuthError::invalid_argument("CA not_before_skew_secs overflow"))?;
        let validity = i64::try_from(config.validity_secs)
            .map_err(|_err| AuthError::invalid_argument("CA validity_secs overflow"))?;
        let not_before_unix = now.saturating_sub(skew).max(self.not_before_unix);
        let not_after_unix = now
            .checked_add(validity)
            .ok_or_else(|| AuthError::invalid_argument("CA notAfter timestamp overflow"))?
            .min(self.not_after_unix);
        let orgs: Vec<String> = config.organization.iter().cloned().collect();
        let subject_der = der::encode_name(&config.common_name, &orgs);
        let pub_key = key_pair.public_key().as_ref();
        let subject_key_id = compute_ski(pub_key);
        let serial = random_positive_serial(&rng)?;
        let mut exts_body = Vec::new();
        let bc_val = der::encode_sequence(&der::encode_boolean(true));
        exts_body.extend_from_slice(&der::encode_extension(OID_BASIC_CONSTRAINTS, true, &bc_val));
        let ku_val = der::encode_bit_string(&[0x06], 1);
        exts_body.extend_from_slice(&der::encode_extension(OID_KEY_USAGE, true, &ku_val));
        let ski_val = der::encode_octet_string(&subject_key_id);
        exts_body.extend_from_slice(&der::encode_extension(
            OID_SUBJECT_KEY_IDENTIFIER,
            false,
            &ski_val,
        ));
        let aki_val =
            der::encode_sequence(&der::encode_tlv(TAG_CTX_IMPLICIT_0, &self.subject_key_id));
        exts_body.extend_from_slice(&der::encode_extension(
            OID_AUTHORITY_KEY_IDENTIFIER,
            false,
            &aki_val,
        ));
        let tbs = build_tbs_certificate(
            &serial,
            &self.subject_der,
            not_before_unix,
            not_after_unix,
            &subject_der,
            pub_key,
            &der::encode_sequence(&exts_body),
        )?;
        let cert_der = sign_tbs(&tbs, &self.key_pair, &rng)?;
        let cert_pem = der::encode_pem("CERTIFICATE", &cert_der);
        let key_pem = der::encode_secret_pem("PRIVATE KEY", &key_pkcs8_der);
        Ok(Self {
            cert_der,
            cert_pem,
            key_pkcs8_der,
            key_pem,
            key_pair,
            subject_der,
            subject_key_id: subject_key_id.to_vec(),
            not_before_unix,
            not_after_unix,
        })
    }

    /// Loads an existing Cluster Root CA from certificate and PKCS#8 private key PEM strings.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> AuthResult<Self> {
        let certs = der::decode_pem_all(cert_pem, "CERTIFICATE")?;
        let cert_der = certs
            .into_iter()
            .next()
            .ok_or_else(|| AuthError::invalid_certificate("CA PEM contains no certificates"))?;
        let parsed = der::parse_certificate(&cert_der)?;
        if !parsed.is_ca() || !parsed.has_key_usage_extension() || !parsed.has_key_cert_sign() {
            return Err(AuthError::invalid_certificate(
                "loaded CA certificate is missing BasicConstraints(CA=true) or KeyUsage(keyCertSign)",
            ));
        }
        if parsed.not_before_unix > parsed.not_after_unix {
            return Err(AuthError::invalid_certificate(
                "loaded CA certificate has inverted validity window (notBefore > notAfter)",
            ));
        }

        let key_pkcs8_der = der::decode_pem_single_secret(key_pem, "PRIVATE KEY")?;
        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
                .map_err(|_err| AuthError::crypto("invalid ECDSA P-256 PKCS#8 CA private key"))?;

        if key_pair.public_key().as_ref() != parsed.subject_public_key.as_slice() {
            return Err(AuthError::invalid_certificate(
                "CA private key does not match CA certificate public key",
            ));
        }

        // Preserve exact raw CA Subject DER bytes and raw SKI verbatim (regardless of length).
        let subject_der = parsed.subject_der;
        let subject_key_id = parsed
            .subject_key_id
            .unwrap_or_else(|| compute_ski(key_pair.public_key().as_ref()).to_vec());

        let canonical_cert_pem = der::encode_pem("CERTIFICATE", &cert_der);
        let canonical_key_pem = der::encode_secret_pem("PRIVATE KEY", &key_pkcs8_der);

        Ok(Self {
            cert_der,
            cert_pem: canonical_cert_pem,
            key_pkcs8_der,
            key_pem: canonical_key_pem,
            key_pair,
            subject_der,
            subject_key_id,
            not_before_unix: parsed.not_before_unix,
            not_after_unix: parsed.not_after_unix,
        })
    }

    /// Loads `ca.crt` + `ca.key` from `dir`, or bootstraps and persists them atomically
    /// (`ca.key` with mode `0o600`, `ca.crt` with mode `0o644`) if neither exists.
    ///
    /// Attempts a lock-free read-only load FIRST so pre-provisioned read-only PKI mounts
    /// (`0o555` / `EROFS`) load without opening any write handle or lockfile. Only acquires
    /// an exclusive lock (Unix `flock` on `ca.lock`) or crash-safe atomic publish (non-Unix)
    /// when the pair does not yet exist, re-checking before writing so concurrent initializers
    /// never generate divergent CAs or mismatched pairs. Fails closed if only one of the two
    /// files is present or if cert and key do not match.
    pub fn load_or_bootstrap(
        dir: &Path,
        config: &CaBootstrapConfig,
        clock: &dyn Clock,
    ) -> AuthResult<Self> {
        let cert_path = dir.join("ca.crt");
        let key_path = dir.join("ca.key");

        // Fast read-only path: if both `ca.crt` and `ca.key` already exist, load & validate
        // without creating directories or opening any lockfile for writing.
        if let Some(existing) = try_load_existing_ca(&cert_path, &key_path)? {
            return Ok(existing);
        }

        if !dir.is_dir() {
            fs::create_dir_all(dir).map_err(|e| {
                AuthError::io(format!(
                    "failed to create PKI directory {}: {e}",
                    dir.display()
                ))
            })?;
        }

        #[cfg(unix)]
        {
            let _lock = acquire_ca_lock(dir)?;
            load_or_bootstrap_locked(dir, &cert_path, &key_path, config, clock)
        }

        #[cfg(not(unix))]
        {
            let _ = (config, clock);
            Err(AuthError::io(format!(
                "ClusterCa::load_or_bootstrap creation in {} requires OS-released Unix flock; pre-provision ca.crt and ca.key or use ClusterCa::generate",
                dir.display()
            )))
        }
    }

    /// DER bytes of the Cluster Root CA certificate.
    #[inline]
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// PEM representation of the Cluster Root CA certificate.
    #[inline]
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// PKCS#8 DER bytes of the CA private key.
    #[inline]
    #[must_use]
    pub fn key_pkcs8_der(&self) -> &[u8] {
        &self.key_pkcs8_der
    }

    /// PKCS#8 PEM string of the CA private key.
    #[inline]
    #[must_use]
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// CA validity start timestamp (Unix seconds).
    #[inline]
    #[must_use]
    pub const fn not_before_unix(&self) -> i64 {
        self.not_before_unix
    }

    /// CA validity end timestamp (Unix seconds).
    #[inline]
    #[must_use]
    pub const fn not_after_unix(&self) -> i64 {
        self.not_after_unix
    }

    /// Mints a new ECDSA P-256 keypair and signs an X.509 v3 leaf certificate.
    pub fn sign_leaf(
        &self,
        spec: &LeafCertSpec,
        clock: &dyn Clock,
    ) -> AuthResult<SignedCertificate> {
        validate_leaf_spec(spec)?;
        let rng = SystemRandom::new();
        let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_err| AuthError::crypto("failed to generate P-256 leaf keypair"))?;
        let key_pkcs8_der = Zeroizing::new(leaf_pkcs8.as_ref().to_vec());
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
                .map_err(|_err| {
                    AuthError::crypto("failed to parse generated P-256 leaf keypair")
                })?;
        let serial = random_positive_serial(&rng)?;
        let issued = self.issue(spec, leaf_kp.public_key().as_ref(), &serial, clock, &rng)?;
        let key_pem = der::encode_secret_pem("PRIVATE KEY", &key_pkcs8_der);
        Ok(SignedCertificate {
            cert_der: issued.cert_der,
            cert_pem: issued.cert_pem,
            key_pkcs8_der,
            key_pem,
            not_before_unix: issued.not_before_unix,
            not_after_unix: issued.not_after_unix,
            serial_hex: issued.serial_hex,
        })
    }

    /// Signs an X.509 v3 leaf certificate for an EXTERNALLY held ECDSA P-256
    /// key (`uncompressed_point`, e.g. the verified public key of a
    /// `certificates.k8s.io/v1` CSR, see [`crate::csr::ParsedCsr`]).
    ///
    /// The serial number is **time-ordered** ([`time_ordered_serial`]): a
    /// later issuance by this process always carries a strictly greater
    /// serial than an earlier one (and is still 64 bits random), so a rotated
    /// kubelet client certificate is distinguishable by serial alone.
    pub fn sign_public_key(
        &self,
        spec: &LeafCertSpec,
        uncompressed_point: &[u8],
        clock: &dyn Clock,
    ) -> AuthResult<IssuedCertificate> {
        validate_leaf_spec(spec)?;
        let rng = SystemRandom::new();
        let serial = time_ordered_serial(&rng)?;
        self.issue(spec, uncompressed_point, &serial, clock, &rng)
    }

    /// Signs an X.509 v3 leaf certificate carrying an EXTERNALLY held,
    /// already-verified DER `SubjectPublicKeyInfo` (`spki_der`: e.g. RSA,
    /// ECDSA P-256/P-384, or Ed25519 from [`crate::csr::ParsedCsr::spki_der`]).
    ///
    /// Uses a time-ordered serial ([`time_ordered_serial`]) and computes the
    /// SubjectKeyIdentifier from the `subjectPublicKey` bit string bytes.
    pub fn sign_spki(
        &self,
        spec: &LeafCertSpec,
        spki_der: &[u8],
        clock: &dyn Clock,
    ) -> AuthResult<IssuedCertificate> {
        validate_leaf_spec(spec)?;
        let mut r = der::DerReader::new(spki_der);
        let spki_body = r.expect_tag(der::TAG_SEQUENCE)?;
        r.ensure_empty()?;
        let pub_key_bytes = der::parse_spki_key_bytes(spki_body)?;
        let rng = SystemRandom::new();
        let serial = time_ordered_serial(&rng)?;
        self.issue_spki(spec, spki_der, &pub_key_bytes, &serial, clock, &rng)
    }

    fn issue(
        &self,
        spec: &LeafCertSpec,
        leaf_pub: &[u8],
        serial: &[u8; 16],
        clock: &dyn Clock,
        rng: &SystemRandom,
    ) -> AuthResult<IssuedCertificate> {
        let spki_der = der::encode_ec_p256_spki(leaf_pub)?;
        self.issue_spki(spec, &spki_der, leaf_pub, serial, clock, rng)
    }

    fn issue_spki(
        &self,
        spec: &LeafCertSpec,
        spki_der: &[u8],
        leaf_pub: &[u8],
        serial: &[u8; 16],
        clock: &dyn Clock,
        rng: &SystemRandom,
    ) -> AuthResult<IssuedCertificate> {
        let now = clock.now_unix_secs();
        if now < self.not_before_unix {
            return Err(AuthError::not_yet_valid(
                "CA certificate is not yet valid at signing time",
            ));
        }
        if now > self.not_after_unix {
            return Err(AuthError::expired_token(
                "CA certificate has expired and cannot sign leaf certificates",
            ));
        }

        let skew = i64::try_from(spec.not_before_skew_secs)
            .map_err(|_err| AuthError::invalid_argument("leaf not_before_skew_secs overflow"))?;
        let validity = i64::try_from(spec.validity_secs)
            .map_err(|_err| AuthError::invalid_argument("leaf validity_secs overflow"))?;
        let not_before_unix = now.saturating_sub(skew);
        // A leaf never outlives its issuing CA.
        let not_after_unix = now
            .checked_add(validity)
            .ok_or_else(|| AuthError::invalid_argument("leaf notAfter timestamp overflow"))?
            .min(self.not_after_unix);

        // A request's subject is re-encoded as Go does for upstream's
        // `authority.Sign` (`Subject: cr.Subject`); other leaves keep the
        // historical encoding.
        let subject_der = if spec.from_request {
            der::encode_name_go(
                &spec.common_name,
                &spec.organizations,
                &spec.subject_attributes,
            )
        } else {
            der::encode_name_full(
                &spec.common_name,
                &spec.organizations,
                &spec.subject_attributes,
                spec.uid.as_deref(),
            )
        };
        let leaf_ski = compute_ski(leaf_pub);

        // RFC 5280 4.2.1.6 / Go `buildCertExtensions`: with an empty
        // subject the identity lives only in the SANs, which are then
        // critical.
        let san_critical = subject_der == der::EMPTY_NAME_DER;
        let exts = build_leaf_extensions(spec, &leaf_ski, &self.subject_key_id, san_critical);
        let tbs = build_tbs_certificate_with_spki(
            serial,
            &self.subject_der,
            not_before_unix,
            not_after_unix,
            &subject_der,
            spki_der,
            &exts,
        )?;
        let cert_der = sign_tbs(&tbs, &self.key_pair, rng)?;
        let cert_pem = der::encode_pem("CERTIFICATE", &cert_der);
        Ok(IssuedCertificate {
            cert_der,
            cert_pem,
            not_before_unix,
            not_after_unix,
            serial_hex: encode_hex(serial),
        })
    }
}

/// An X.509 v3 leaf certificate issued for an externally held key
/// ([`ClusterCa::sign_public_key`]); carries no private key material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuedCertificate {
    /// DER-encoded leaf certificate.
    pub cert_der: Vec<u8>,
    /// PEM-encoded leaf certificate (`-----BEGIN CERTIFICATE-----`).
    pub cert_pem: String,
    /// Certificate `notBefore` (Unix seconds).
    pub not_before_unix: i64,
    /// Certificate `notAfter` (Unix seconds).
    pub not_after_unix: i64,
    /// Lowercase hex representation of the certificate serial number.
    pub serial_hex: String,
}

fn validate_leaf_spec(spec: &LeafCertSpec) -> AuthResult<()> {
    if spec.from_request {
        // Go `x509.CreateCertificate` signs whatever subject and SANs the
        // verified request carried (its SANs already passed Go's
        // `parseSANExtension` rules when the request was parsed).
        return if spec.validity_secs == 0 {
            Err(AuthError::invalid_argument(
                "leaf validity_secs must be greater than zero",
            ))
        } else {
            Ok(())
        };
    }
    validate_dn_component("leaf common_name", &spec.common_name)?;
    for org in &spec.organizations {
        validate_dn_component("leaf organization", org)?;
    }
    if let Some(uid) = &spec.uid {
        validate_dn_component("leaf uid", uid)?;
    }
    for dns in &spec.dns_names {
        if dns.is_empty() || !dns.is_ascii() || dns.bytes().any(|b| b.is_ascii_control()) {
            return Err(AuthError::invalid_argument(format!(
                "invalid SAN DNS name {dns:?}"
            )));
        }
    }
    if spec.validity_secs == 0 {
        return Err(AuthError::invalid_argument(
            "leaf validity_secs must be greater than zero",
        ));
    }
    Ok(())
}

/// Last time-ordered serial prefix handed out by this process (nanoseconds).
static LAST_SERIAL_NANOS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A strictly positive 16-byte serial: 8 bytes of a process-monotonic
/// wall-clock nanosecond counter (big-endian) followed by 8 random bytes.
/// Serials minted later in the same process compare strictly greater
/// (byte-wise, all serials are 16 bytes with a non-zero, non-negative
/// leading byte until the year 2262).
pub fn time_ordered_serial(rng: &SystemRandom) -> AuthResult<[u8; 16]> {
    use core::sync::atomic::Ordering;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX >> 1))
        & (u64::MAX >> 1);
    let mut prev = LAST_SERIAL_NANOS.load(Ordering::Relaxed);
    let nanos = loop {
        let next = now.max(prev.saturating_add(1)) & (u64::MAX >> 1);
        match LAST_SERIAL_NANOS.compare_exchange_weak(
            prev,
            next,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => break next,
            Err(actual) => prev = actual,
        }
    };
    let mut serial = [0u8; 16];
    let (hi, lo) = serial.split_at_mut(8);
    hi.copy_from_slice(&nanos.max(1 << 56).to_be_bytes());
    rng.fill(lo)
        .map_err(|_err| AuthError::crypto("failed to generate random certificate serial"))?;
    Ok(serial)
}

/// Atomically writes secret key/kubeconfig bytes with `0o600` permissions (Unix).
pub fn write_secret_file_atomic(path: &Path, data: &[u8]) -> AuthResult<()> {
    write_file_atomic(path, data, 0o600)
}

/// Atomically writes public certificate bytes with `0o644` permissions (Unix).
pub fn write_public_file_atomic(path: &Path, data: &[u8]) -> AuthResult<()> {
    write_file_atomic(path, data, 0o644)
}

fn write_file_atomic(path: &Path, data: &[u8], mode: u32) -> AuthResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AuthError::invalid_argument("target path has no valid file name"))?;

    let rng = SystemRandom::new();
    let mut suffix = [0u8; 8];
    rng.fill(&mut suffix)
        .map_err(|_err| AuthError::crypto("failed to sample random temp filename"))?;
    let tmp_path: PathBuf = parent.join(format!(".{file_name}.{}.tmp", encode_hex(&suffix)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        drop(fs::remove_file(&tmp_path));
        return Err(AuthError::io(format!(
            "failed to write temporary file {}: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        drop(fs::remove_file(&tmp_path));
        return Err(AuthError::io(format!(
            "failed to atomically rename {} -> {}: {err}",
            tmp_path.display(),
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        let parent_dir = fs::File::open(parent).map_err(|err| {
            AuthError::io(format!(
                "failed to open parent directory {} for fsync: {err}",
                parent.display()
            ))
        })?;
        parent_dir.sync_all().map_err(|err| {
            AuthError::io(format!(
                "failed to fsync parent directory {}: {err}",
                parent.display()
            ))
        })?;
    }

    Ok(())
}

fn try_load_existing_ca(cert_path: &Path, key_path: &Path) -> AuthResult<Option<ClusterCa>> {
    // Read `ca.crt` FIRST so we never touch or allocate `ca.key` when `ca.crt` is missing
    // (including while polling for a peer publish) or unreadable.
    let cert_pem = match fs::read_to_string(cert_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(AuthError::io(format!(
                "failed to read {}: {e}",
                cert_path.display()
            )));
        }
    };
    // Wrap raw key bytes in `Zeroizing` immediately upon `fs::read` before any further
    // error-returning step (such as UTF-8 decoding or PEM parsing).
    let key_bytes = match fs::read(key_path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(AuthError::io(format!(
                "failed to read {}: {e}",
                key_path.display()
            )));
        }
    };
    let key_pem = std::str::from_utf8(&key_bytes).map_err(|e| {
        AuthError::io(format!(
            "failed to read {}: invalid UTF-8: {e}",
            key_path.display()
        ))
    })?;
    ClusterCa::from_pem(&cert_pem, key_pem).map(Some)
}

#[cfg(unix)]
fn load_or_bootstrap_locked(
    dir: &Path,
    cert_path: &Path,
    key_path: &Path,
    config: &CaBootstrapConfig,
    clock: &dyn Clock,
) -> AuthResult<ClusterCa> {
    let cert_exists = cert_path.exists();
    let key_exists = key_path.exists();

    match (cert_exists, key_exists) {
        (true, true) => {
            let cert_pem = fs::read_to_string(cert_path).map_err(|e| {
                AuthError::io(format!("failed to read {}: {e}", cert_path.display()))
            })?;
            let key_bytes = Zeroizing::new(fs::read(key_path).map_err(|e| {
                AuthError::io(format!("failed to read {}: {e}", key_path.display()))
            })?);
            let key_pem = std::str::from_utf8(&key_bytes).map_err(|e| {
                AuthError::io(format!(
                    "failed to read {}: invalid UTF-8: {e}",
                    key_path.display()
                ))
            })?;
            ClusterCa::from_pem(&cert_pem, key_pem)
        }
        (false, false) => {
            let ca = ClusterCa::generate(config, clock)?;
            write_secret_file_atomic(key_path, ca.key_pem.as_bytes())?;
            write_public_file_atomic(cert_path, ca.cert_pem.as_bytes())?;
            Ok(ca)
        }
        _ => Err(AuthError::io(format!(
            "incomplete PKI state in {}: expected both ca.crt and ca.key or neither",
            dir.display()
        ))),
    }
}

#[cfg(unix)]
struct CaLockGuard {
    _file: fs::File,
}

#[cfg(unix)]
fn acquire_ca_lock(dir: &Path) -> AuthResult<CaLockGuard> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let lock_path = dir.join("ca.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|err| {
            AuthError::io(format!(
                "failed to open CA lockfile {}: {err}",
                lock_path.display()
            ))
        })?;
    loop {
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive) {
            Ok(()) => return Ok(CaLockGuard { _file: file }),
            Err(rustix::io::Errno::INTR) => {}
            Err(err) => {
                return Err(AuthError::io(format!(
                    "failed to acquire exclusive lock on {}: {err}",
                    lock_path.display()
                )));
            }
        }
    }
}

// ============================================================================
// X.509 v3 Builders
// ============================================================================

fn validate_dn_component(label: &str, value: &str) -> AuthResult<()> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(AuthError::invalid_argument(format!(
            "{label} must be non-empty and contain no control characters"
        )));
    }
    Ok(())
}

fn random_positive_serial(rng: &SystemRandom) -> AuthResult<[u8; 16]> {
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|_err| AuthError::crypto("failed to generate random certificate serial"))?;
    // Ensure strictly positive 16-byte DER integer without requiring leading 0x00 padding.
    serial[0] = (serial[0] & 0x7F) | 0x01;
    Ok(serial)
}

pub(crate) fn compute_ski(pub_key_bytes: &[u8]) -> [u8; 20] {
    let hash = digest(&SHA256, pub_key_bytes);
    let mut out = [0u8; 20];
    if let Some(prefix) = hash.as_ref().get(..20) {
        out.copy_from_slice(prefix);
    }
    out
}

fn build_ca_extensions(ski: &[u8; 20]) -> Vec<u8> {
    let mut seq_body = Vec::new();
    // BasicConstraints (critical): SEQUENCE { BOOLEAN TRUE }
    let bc_val = der::encode_sequence(&der::encode_boolean(true));
    seq_body.extend_from_slice(&der::encode_extension(OID_BASIC_CONSTRAINTS, true, &bc_val));
    // KeyUsage (critical): keyCertSign (bit 5 = 0x04) | cRLSign (bit 6 = 0x02) -> 0x06, 1 unused bit.
    let ku_val = der::encode_bit_string(&[0x06], 1);
    seq_body.extend_from_slice(&der::encode_extension(OID_KEY_USAGE, true, &ku_val));
    // SubjectKeyIdentifier: OCTET STRING(ski)
    let ski_val = der::encode_octet_string(ski);
    seq_body.extend_from_slice(&der::encode_extension(
        OID_SUBJECT_KEY_IDENTIFIER,
        false,
        &ski_val,
    ));
    der::encode_sequence(&seq_body)
}

/// The extensions of the leaf `spec` (usages, key usage and SANs, the
/// latter critical when `san_critical`).
fn build_leaf_extensions(
    spec: &LeafCertSpec,
    leaf_ski: &[u8; 20],
    ca_ski: &[u8],
    san_critical: bool,
) -> Vec<u8> {
    let (usages, key_usage) = (spec.usages, spec.key_usage);
    let (dns_names, email_addresses, ip_addresses, uris) = (
        &spec.dns_names,
        &spec.email_addresses,
        &spec.ip_addresses,
        &spec.uris,
    );
    let mut seq_body = Vec::new();

    // BasicConstraints (critical): SEQUENCE {} (cA defaults to FALSE).
    let bc_val = der::encode_sequence(&[]);
    seq_body.extend_from_slice(&der::encode_extension(OID_BASIC_CONSTRAINTS, true, &bc_val));

    // KeyUsage (critical): emit the requested/validated X.509 KeyUsage bits
    // (e.g. digitalSignature | keyEncipherment for RSA TLS CSRs).
    if !key_usage.is_empty() {
        let ku_val = key_usage.encode_der_bit_string();
        seq_body.extend_from_slice(&der::encode_extension(OID_KEY_USAGE, true, &ku_val));
    }

    // ExtendedKeyUsage
    let mut eku_body = Vec::new();
    match usages {
        LeafKeyUsage::ClientAuth => {
            eku_body.extend_from_slice(&der::encode_oid(OID_EKU_CLIENT_AUTH));
        }
        LeafKeyUsage::ServerAuth => {
            eku_body.extend_from_slice(&der::encode_oid(OID_EKU_SERVER_AUTH));
        }
        LeafKeyUsage::ClientAndServerAuth => {
            eku_body.extend_from_slice(&der::encode_oid(OID_EKU_SERVER_AUTH));
            eku_body.extend_from_slice(&der::encode_oid(OID_EKU_CLIENT_AUTH));
        }
    }
    let eku_val = der::encode_sequence(&eku_body);
    seq_body.extend_from_slice(&der::encode_extension(OID_EXT_KEY_USAGE, false, &eku_val));

    // SubjectKeyIdentifier
    let ski_val = der::encode_octet_string(leaf_ski);
    seq_body.extend_from_slice(&der::encode_extension(
        OID_SUBJECT_KEY_IDENTIFIER,
        false,
        &ski_val,
    ));

    // AuthorityKeyIdentifier: SEQUENCE { [0] IMPLICIT ca_ski }
    if !ca_ski.is_empty() {
        let aki_val = der::encode_sequence(&der::encode_tlv(TAG_CTX_IMPLICIT_0, ca_ski));
        seq_body.extend_from_slice(&der::encode_extension(
            OID_AUTHORITY_KEY_IDENTIFIER,
            false,
            &aki_val,
        ));
    }

    // SubjectAltName (if any SAN was supplied), Go `marshalSANs` order.
    if !dns_names.is_empty()
        || !email_addresses.is_empty()
        || !ip_addresses.is_empty()
        || !uris.is_empty()
    {
        let san_val = der::encode_san_value(dns_names, email_addresses, ip_addresses, uris);
        seq_body.extend_from_slice(&der::encode_extension(
            OID_SUBJECT_ALT_NAME,
            san_critical,
            &san_val,
        ));
    }

    der::encode_sequence(&seq_body)
}

fn build_tbs_certificate(
    serial: &[u8],
    issuer_der: &[u8],
    not_before_unix: i64,
    not_after_unix: i64,
    subject_der: &[u8],
    pub_key_bytes: &[u8],
    extensions_seq: &[u8],
) -> AuthResult<Vec<u8>> {
    let spki_der = der::encode_ec_p256_spki(pub_key_bytes)?;
    build_tbs_certificate_with_spki(
        serial,
        issuer_der,
        not_before_unix,
        not_after_unix,
        subject_der,
        &spki_der,
        extensions_seq,
    )
}

fn build_tbs_certificate_with_spki(
    serial: &[u8],
    issuer_der: &[u8],
    not_before_unix: i64,
    not_after_unix: i64,
    subject_der: &[u8],
    spki_der: &[u8],
    extensions_seq: &[u8],
) -> AuthResult<Vec<u8>> {
    let mut tbs_body = Vec::with_capacity(512);
    // [0] EXPLICIT Version ::= INTEGER 2 (v3)
    tbs_body.extend_from_slice(&der::encode_tlv(
        TAG_CTX_EXPLICIT_0,
        &der::encode_integer_unsigned(&[2]),
    ));
    // serialNumber
    tbs_body.extend_from_slice(&der::encode_integer_unsigned(serial));
    // signature AlgorithmIdentifier
    tbs_body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
    // issuer
    tbs_body.extend_from_slice(issuer_der);
    // validity
    let mut validity_body = Vec::with_capacity(32);
    validity_body.extend_from_slice(&der::encode_x509_time(not_before_unix)?);
    validity_body.extend_from_slice(&der::encode_x509_time(not_after_unix)?);
    tbs_body.extend_from_slice(&der::encode_sequence(&validity_body));
    // subject
    tbs_body.extend_from_slice(subject_der);
    // subjectPublicKeyInfo
    tbs_body.extend_from_slice(spki_der);
    // [3] EXPLICIT Extensions
    tbs_body.extend_from_slice(&der::encode_tlv(TAG_CTX_EXPLICIT_3, extensions_seq));
    Ok(der::encode_sequence(&tbs_body))
}

fn sign_tbs(tbs_der: &[u8], signer: &EcdsaKeyPair, rng: &SystemRandom) -> AuthResult<Vec<u8>> {
    let sig = signer
        .sign(rng, tbs_der)
        .map_err(|_err| AuthError::crypto("ECDSA P-256 certificate signing failed"))?;
    let sig_alg = der::encode_ecdsa_sha256_alg_id();
    let sig_bits = der::encode_bit_string(sig.as_ref(), 0);

    let mut cert_body = Vec::with_capacity(tbs_der.len() + sig_alg.len() + sig_bits.len());
    cert_body.extend_from_slice(tbs_der);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&sig_bits);
    Ok(der::encode_sequence(&cert_body))
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    push_hex(&mut out, bytes);
    out
}

/// Appends the lowercase hex encoding of `bytes` to `out` (no allocation when
/// `out` already has `2 * bytes.len()` spare capacity).
pub(crate) fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;
    use crate::error::AuthErrorKind;

    const TEST_NOW: i64 = 1_750_000_000;

    /// root -> intermediate -> leaf: the leaf authenticates against the root
    /// only when the intermediate is part of the presented chain.
    #[test]
    fn intermediate_ca_chains_to_the_root() {
        let clock = FixedClock::new(TEST_NOW);
        let root = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("root");
        let inter = root
            .sign_intermediate_ca(
                &CaBootstrapConfig {
                    common_name: "rustkube-intermediate".to_owned(),
                    organization: None,
                    ..CaBootstrapConfig::default()
                },
                &clock,
            )
            .expect("intermediate");
        assert!(inter.not_after_unix() <= root.not_after_unix());
        let leaf = inter
            .sign_leaf(&LeafCertSpec::client("chained-user", Vec::new()), &clock)
            .expect("leaf");
        let authn = crate::X509Authenticator::new(
            crate::CaBundle::from_pem(root.cert_pem()).expect("bundle"),
        );
        let chain = format!("{}{}", leaf.cert_pem, inter.cert_pem());
        let id = authn
            .authenticate_pem_chain(&chain, &clock)
            .expect("leaf + intermediate verify against the root");
        assert_eq!(id.username, "chained-user");
        assert!(
            authn
                .authenticate_pem_chain(&leaf.cert_pem, &clock)
                .is_err()
        );
    }

    #[test]
    fn r4_p2_try_load_existing_ca_reads_cert_first_and_zeroizes_key_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("ca.crt");
        let key_path = dir.path().join("ca.key");

        // When ca.crt is missing, try_load_existing_ca must return Ok(None) WITHOUT
        // reading ca.key (even if ca.key contains invalid non-UTF-8 bytes!).
        fs::write(&key_path, [0xFF, 0xFE, 0x00, 0x80]).expect("write invalid-utf8 ca.key");
        let res = try_load_existing_ca(&cert_path, &key_path)
            .expect("missing ca.crt must return Ok(None) without reading ca.key");
        assert!(res.is_none());

        // Once ca.crt exists, reading invalid non-UTF-8 ca.key returns Io error (with raw
        // bytes wrapped in Zeroizing immediately on fs::read before UTF-8 decoding).
        let clock = FixedClock::new(TEST_NOW);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("gen ca");
        fs::write(&cert_path, ca.cert_pem()).expect("write ca.crt");
        let err = try_load_existing_ca(&cert_path, &key_path)
            .expect_err("invalid UTF-8 ca.key must fail once ca.crt exists");
        assert_eq!(err.kind(), AuthErrorKind::Io);

        // When both files are valid, try_load_existing_ca loads the matching CA.
        fs::write(&key_path, ca.key_pem()).expect("write valid ca.key");
        let loaded = try_load_existing_ca(&cert_path, &key_path)
            .expect("load valid ca")
            .expect("some ca");
        assert_eq!(loaded.cert_der(), ca.cert_der());
        assert_eq!(loaded.key_pkcs8_der(), ca.key_pkcs8_der());
    }

    /// A key file that exists but cannot be read is an error, never "no CA
    /// yet": only a missing file may lead to bootstrapping a new CA.
    #[test]
    fn unreadable_ca_key_is_an_error_not_a_missing_ca() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("ca.crt");
        let key_path = dir.path().join("ca.key");
        let clock = FixedClock::new(TEST_NOW);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("gen ca");
        fs::write(&cert_path, ca.cert_pem()).expect("write ca.crt");
        assert!(
            try_load_existing_ca(&cert_path, &key_path)
                .expect("missing ca.key")
                .is_none()
        );
        fs::create_dir(&key_path).expect("ca.key as a directory");
        let err = try_load_existing_ca(&cert_path, &key_path)
            .expect_err("a ca.key that cannot be read must fail");
        assert_eq!(err.kind(), AuthErrorKind::Io);

        // The same for ca.crt.
        let cert_dir = dir.path().join("crt-dir");
        fs::create_dir(&cert_dir).expect("ca.crt as a directory");
        let err = try_load_existing_ca(&cert_dir, &key_path)
            .expect_err("a ca.crt that cannot be read must fail");
        assert_eq!(err.kind(), AuthErrorKind::Io);
    }

    /// The issuing CA may sign from the first second of its validity.
    #[test]
    fn intermediate_can_be_signed_at_the_root_not_before() {
        let root = ClusterCa::generate(&CaBootstrapConfig::default(), &FixedClock::new(TEST_NOW))
            .expect("root");
        let cfg = CaBootstrapConfig {
            common_name: "rustkube-intermediate".to_owned(),
            organization: None,
            ..CaBootstrapConfig::default()
        };
        let start = root.not_before_unix();
        root.sign_intermediate_ca(&cfg, &FixedClock::new(start))
            .expect("signing at not_before");
        let err = root
            .sign_intermediate_ca(&cfg, &FixedClock::new(start - 1))
            .expect_err("signing before not_before");
        assert_eq!(err.kind(), AuthErrorKind::ExpiredToken);
    }

    /// SKI is the first 20 bytes of SHA-256(key) and differs per key, so
    /// AKI-based issuer selection cannot confuse two CAs.
    #[test]
    fn subject_key_identifier_is_a_per_key_digest() {
        let a = compute_ski(b"key-a");
        let b = compute_ski(b"key-b");
        assert_ne!(a, b);
        assert_eq!(
            a.as_slice(),
            digest(&SHA256, b"key-a").as_ref().get(..20).expect("20")
        );
    }

    #[test]
    fn validity_defaults_and_key_usage_bit_positions() {
        assert_eq!(DEFAULT_CA_VALIDITY_SECS, 315_360_000);
        assert_eq!(DEFAULT_LEAF_VALIDITY_SECS, 31_536_000);
        let bits = [
            KeyUsageBits::DIGITAL_SIGNATURE,
            KeyUsageBits::CONTENT_COMMITMENT,
        ];
        assert_eq!(bits.map(|b| b.0), [1, 2]);
    }

    #[test]
    fn r3a_p2_2_key_usage_bits_maps_all_k8s_csr_usages_and_encodes_canonically() {
        let all = KeyUsageBits::from_csr_usages(&[
            "digital signature",
            "content commitment",
            "key encipherment",
            "data encipherment",
            "key agreement",
            "cert sign",
            "crl sign",
            "encipher only",
            "decipher only",
            // EKU strings must be ignored by KeyUsage mapping.
            "client auth",
            "server auth",
        ]);
        for bit in [
            KeyUsageBits::DIGITAL_SIGNATURE,
            KeyUsageBits::CONTENT_COMMITMENT,
            KeyUsageBits::KEY_ENCIPHERMENT,
            KeyUsageBits::DATA_ENCIPHERMENT,
            KeyUsageBits::KEY_AGREEMENT,
            KeyUsageBits::KEY_CERT_SIGN,
            KeyUsageBits::CRL_SIGN,
            KeyUsageBits::ENCIPHER_ONLY,
            KeyUsageBits::DECIPHER_ONLY,
        ] {
            assert!(all.contains(bit), "missing bit {bit:?}");
        }
        assert_eq!(
            KeyUsageBits::from_csr_usages(&["signing"]),
            KeyUsageBits::DIGITAL_SIGNATURE
        );
        // Canonical DER BIT STRING for digitalSignature | keyEncipherment:
        // byte0 = 0x80 | 0x20 = 0xA0, 5 trailing unused bits.
        let rsa_ku = KeyUsageBits::from_csr_usages(&[
            "digital signature",
            "key encipherment",
            "server auth",
        ]);
        assert_eq!(
            rsa_ku,
            KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_ENCIPHERMENT
        );
        assert_eq!(rsa_ku.encode_der_bit_string(), vec![0x03, 0x02, 0x05, 0xA0]);
        // Canonical DER BIT STRING for digitalSignature | decipherOnly:
        // 2 octets [0x80, 0x80], 7 trailing unused bits.
        let two_byte = KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::DECIPHER_ONLY;
        assert_eq!(
            two_byte.encode_der_bit_string(),
            vec![0x03, 0x03, 0x07, 0x80, 0x80]
        );
    }

    #[test]
    fn r3a_p2_2_issued_rsa_and_ec_leaf_certs_carry_requested_key_usage_bits() {
        let clock = FixedClock::new(TEST_NOW);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("gen ca");

        // Construct a minimal syntactically valid DER RSA SubjectPublicKeyInfo
        // (rsaEncryption OID 1.2.840.113549.1.1.1 + NULL + BIT STRING RSAPublicKey)
        // to exercise ClusterCa::sign_spki with RSA keys.
        let oid_rsa: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
        let mut alg_body = der::encode_oid(oid_rsa);
        alg_body.extend_from_slice(&[0x05, 0x00]); // ASN.1 NULL
        let alg = der::encode_sequence(&alg_body);
        let mut rsa_pub_body = der::encode_integer_unsigned(&[0x01; 256]);
        rsa_pub_body.extend_from_slice(&der::encode_integer_unsigned(&[0x01, 0x00, 0x01]));
        let rsa_pub = der::encode_sequence(&rsa_pub_body);
        let mut spki_body = alg;
        spki_body.extend_from_slice(&der::encode_bit_string(&rsa_pub, 0));
        let rsa_spki_der = der::encode_sequence(&spki_body);

        let requested = [
            "digital signature".to_owned(),
            "key encipherment".to_owned(),
            "server auth".to_owned(),
        ];
        let spec = LeafCertSpec::server(
            "system:node:rsa-worker",
            vec!["rsa-worker.cluster.local".to_owned()],
            Vec::new(),
        )
        .with_csr_usages(&requested);

        let issued = ca
            .sign_spki(&spec, &rsa_spki_der, &clock)
            .expect("sign rsa spki");
        let parsed = der::parse_certificate(&issued.cert_der).expect("parse rsa leaf cert");
        assert!(parsed.has_key_usage_extension());
        assert_eq!(
            parsed.key_usage(),
            KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_ENCIPHERMENT,
            "issued RSA leaf cert must carry both digitalSignature and keyEncipherment"
        );
        assert!(parsed.has_server_auth_eku());

        // Default LeafCertSpec::client without .with_csr_usages keeps digitalSignature only.
        let default_leaf = ca
            .sign_leaf(
                &LeafCertSpec::client("system:node:ec-worker", vec!["system:nodes".to_owned()]),
                &clock,
            )
            .expect("sign default leaf");
        let parsed_default = der::parse_certificate(&default_leaf.cert_der).expect("parse default");
        assert_eq!(parsed_default.key_usage(), KeyUsageBits::DIGITAL_SIGNATURE);

        // Extended bit (decipherOnly) round-trips cleanly through sign_leaf + parse_certificate.
        let ext_leaf = ca
            .sign_leaf(
                &LeafCertSpec::client("system:node:ext-worker", vec!["system:nodes".to_owned()])
                    .with_csr_usages(&[
                        "digital signature",
                        "key agreement",
                        "decipher only",
                        "client auth",
                    ]),
                &clock,
            )
            .expect("sign extended leaf");
        let parsed_ext = der::parse_certificate(&ext_leaf.cert_der).expect("parse ext");
        assert_eq!(
            parsed_ext.key_usage(),
            KeyUsageBits::DIGITAL_SIGNATURE
                | KeyUsageBits::KEY_AGREEMENT
                | KeyUsageBits::DECIPHER_ONLY
        );
    }

    /// Go `asn1.Marshal(pkix.Name{C: [US], O: [ops dev ""], OU: [b-team
    /// a&team], CN: alice, SerialNumber: 7}.ToRDNSequence())` (Go 1.27):
    /// one RDN per attribute, its values sorted by encoded bytes
    /// (`a&team` is a `UTF8String`, 0x0c, so it sorts first), the empty `O`
    /// kept.
    const GO_GROUPED_NAME_HEX: &str = "306c310b300906035504061302555331213007060355040a1300300a06\
        0355040a1303646576300a060355040a13036f7073311e300d060355040b0c0661267465616d300d060355\
        040b1306622d7465616d310e300c06035504031305616c696365310a30080603550405130137";

    fn unhex(s: &str) -> Vec<u8> {
        let nibbles: Vec<u8> = s
            .chars()
            .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
            .collect();
        nibbles
            .chunks_exact(2)
            .map(|p| (p[0] << 4) | p[1])
            .collect()
    }

    /// Signs a request for `subject_der` (with `extensions`) the way the
    /// `kube-apiserver-client` signer does and parses the certificate.
    fn sign_request(subject_der: &[u8], extensions: &[Vec<u8>]) -> der::ParsedCertificate {
        let clock = FixedClock::new(TEST_NOW);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("gen ca");
        let g = crate::csr::generate_csr_with_subject_der(subject_der, extensions).unwrap();
        let parsed = crate::csr::parse_csr_pem_first(g.csr_pem.as_bytes()).unwrap();
        let spec = LeafCertSpec::from_request(&parsed);
        let issued = ca.sign_spki(&spec, &parsed.spki_der, &clock).unwrap();
        der::parse_certificate(&issued.cert_der).unwrap()
    }

    /// RC16FB-01-H: a request's repeated `O` / `OU` come out grouped as Go
    /// `pkix.Name.ToRDNSequence` groups them, byte for byte, whether the
    /// request already grouped them or put each value in its own RDN.
    #[test]
    fn rc17_fb01h_request_subject_is_reencoded_like_go() {
        let go = unhex(GO_GROUPED_NAME_HEX);
        let orgs = ["ops".to_owned(), "dev".to_owned(), String::new()];
        let attrs = crate::csr::SubjectAttributes {
            country: vec!["US".to_owned()],
            organizational_unit: vec!["b-team".to_owned(), "a&team".to_owned()],
            serial_number: Some("7".to_owned()),
            ..crate::csr::SubjectAttributes::default()
        };
        assert_eq!(crate::csr::encode_subject_name("alice", &orgs, &attrs), go);

        // The same values, one single-valued RDN each, in request order.
        let mut ungrouped = Vec::new();
        for (oid, value) in [
            (der::OID_COUNTRY, "US"),
            (der::OID_ORGANIZATION, "ops"),
            (der::OID_ORGANIZATIONAL_UNIT, "b-team"),
            (der::OID_ORGANIZATION, "dev"),
            (der::OID_ORGANIZATION, ""),
            (der::OID_ORGANIZATIONAL_UNIT, "a&team"),
            (der::OID_COMMON_NAME, "alice"),
            (der::OID_SERIAL_NUMBER, "7"),
        ] {
            let mut atv = der::encode_oid(oid);
            atv.extend_from_slice(&der::encode_utf8_string(value));
            ungrouped.extend_from_slice(&der::encode_set(&der::encode_sequence(&atv)));
        }
        let ungrouped = der::encode_sequence(&ungrouped);
        assert_ne!(ungrouped, go);

        for subject in [&go, &ungrouped] {
            let cert = sign_request(subject, &[]);
            assert_eq!(cert.subject_der, go);
            assert_eq!(cert.subject_orgs, ["", "dev", "ops"]);
        }
    }

    /// RC16FB-01-F: with an empty subject the SANs carry the whole identity
    /// and are critical (RFC 5280 4.2.1.6, Go `buildCertExtensions`); the
    /// `O`-only control keeps them non-critical.
    #[test]
    fn rc17_fb01f_san_is_critical_exactly_when_the_subject_is_empty() {
        let san = crate::csr::subject_alt_name_extension_all(
            &[],
            &[],
            &[],
            &["spiffe://cluster.local/ns/rc17/sa/app".to_owned()],
        );
        let empty = sign_request(der::EMPTY_NAME_DER, core::slice::from_ref(&san));
        assert_eq!(empty.subject_der, der::EMPTY_NAME_DER);
        assert_eq!(empty.uris, ["spiffe://cluster.local/ns/rc17/sa/app"]);
        assert!(empty.san_is_critical());

        let o_only = crate::csr::encode_subject_name(
            "",
            &["rc17-team".to_owned()],
            &crate::csr::SubjectAttributes::default(),
        );
        let control = sign_request(&o_only, &[san]);
        assert_eq!(control.subject_der, o_only);
        assert_eq!(control.subject_orgs, ["rc17-team"]);
        assert!(!control.san_is_critical());
    }

    /// RC16FB-01-I: a request subject `CN=alice` (`PrintableString`),
    /// `postalCode=78701` as `NumericString`, `serialNumber` as `INTEGER 7`
    /// and `OU` as `OCTET STRING`, raw bytes. Go 1.27
    /// `x509.ParseCertificateRequest` accepts it, keeps the postal code,
    /// skips the two non-string values, and upstream signs it with
    /// [`GO_NUMERIC_ISSUED_SUBJECT_HEX`].
    const RAW_NUMERIC_SUBJECT_HEX: &str = "303a310e300c06035504031305616c696365310e300c060355041112\
        053738373031310a30080603550405020107310c300a060355040b0403726177";
    /// Go `asn1.Marshal(csr.Subject.ToRDNSequence())` for
    /// [`RAW_NUMERIC_SUBJECT_HEX`]: the postal code re-encoded as a
    /// `PrintableString`.
    const GO_NUMERIC_ISSUED_SUBJECT_HEX: &str =
        "3020310e300c060355041113053738373031310e300c06035504031305616c696365";

    /// RC16FB-01-I: request subject attributes are read as Go reads them:
    /// `NumericString` accepted, non-string values skipped, and a value Go
    /// refuses fails the whole request; certificate parsing of the issued
    /// subject is unchanged.
    #[test]
    fn rc17_fb01i_request_attributes_decode_like_go() {
        let raw = unhex(RAW_NUMERIC_SUBJECT_HEX);
        let g = crate::csr::generate_csr_with_subject_der(&raw, &[]).unwrap();
        let parsed = crate::csr::parse_csr_pem_first(g.csr_pem.as_bytes()).unwrap();
        assert_eq!(parsed.subject_cn.as_deref(), Some("alice"));
        assert_eq!(
            parsed.subject_attributes,
            crate::csr::SubjectAttributes {
                postal_code: vec!["78701".to_owned()],
                ..crate::csr::SubjectAttributes::default()
            }
        );
        let cert = sign_request(&raw, &[]);
        assert_eq!(cert.subject_der, unhex(GO_NUMERIC_ISSUED_SUBJECT_HEX));
        assert_eq!(cert.subject_cn.as_deref(), Some("alice"));
        assert_eq!(
            der::parse_name_attributes(&cert.subject_der)
                .unwrap()
                .postal_code,
            ["78701"]
        );

        // Go refuses `78a01` as a NumericString, and with it the whole
        // request: so does create validation, and the request never parses
        // for signing.
        let bad_subject =
            one_attribute_subject(der::OID_POSTAL_CODE, der::TAG_NUMERIC_STRING, b"78a01");
        let g = crate::csr::generate_csr_with_subject_der(&bad_subject, &[]).unwrap();
        assert!(crate::csr::verify_pkcs10_pem(g.csr_pem.as_bytes()).is_err());
        assert!(crate::csr::parse_csr_pem_first(g.csr_pem.as_bytes()).is_err());
    }

    /// `SEQUENCE { SET { SEQUENCE { oid, tag value } } }`.
    fn one_attribute_subject(oid: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
        let mut atv = der::encode_oid(oid);
        atv.extend_from_slice(&der::encode_tlv(tag, value));
        der::encode_sequence(&der::encode_set(&der::encode_sequence(&atv)))
    }

    /// What upstream v1.37.3's Go (1.26.11) `x509.ParseCertificateRequest`
    /// (`encoding/asn1` into `pkix.RDNSequence`) makes of one subject
    /// attribute value.
    #[derive(Debug, PartialEq, Eq)]
    enum GoReads {
        /// Accepted as this string.
        Text(&'static str),
        /// Accepted, not a string: skipped by `FillFromRDNSequence`.
        Skipped,
        /// The whole request refused.
        Refused,
    }

    /// `(attribute OID, value tag, value, what Go makes of it)`, each
    /// recorded from Go 1.26.11 `x509.ParseCertificateRequest` of a request
    /// carrying that one attribute (Go 1.27, whose parser moved to
    /// cryptobyte, differs only in refusing fractional `GeneralizedTime`
    /// seconds).
    const GO_CASES: &[(&[u8], u8, &[u8], GoReads)] = {
        use GoReads::{Refused, Skipped, Text};
        &[
            (der::OID_ORGANIZATIONAL_UNIT, 0x12, b"78701", Text("78701")),
            (der::OID_POSTAL_CODE, 0x12, b"78701", Text("78701")),
            (der::OID_POSTAL_CODE, 0x12, b"78a01", Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x13, b"a@b", Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x13, b"a*b&", Text("a*b&")),
            (der::OID_ORGANIZATIONAL_UNIT, 0x0c, &[0xff], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x14, &[0xe9], Text("\u{e9}")),
            (der::OID_ORGANIZATIONAL_UNIT, 0x16, b"caf\xe9", Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x1e, &[0x00, 0x61], Text("a")),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x1e,
                &[0x00, 0x61, 0x00],
                Refused,
            ),
            (der::OID_ORGANIZATIONAL_UNIT, 0x1e, &[0xd8, 0x00], Refused),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x1e,
                &[0x00, 0x61, 0x00, 0x00],
                Text("a"),
            ),
            (der::OID_ORGANIZATIONAL_UNIT, 0x1e, &[0xff, 0xfe], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x1e, &[0xfd, 0xd0], Refused),
            (der::OID_SERIAL_NUMBER, 0x02, &[0x07], Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0x02, &[0x00, 0x07], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x02, &[0xff, 0x80], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x02, &[], Refused),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x02,
                &[1, 2, 3, 4, 5, 6, 7, 8],
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x02,
                &[1, 2, 3, 4, 5, 6, 7, 8, 9],
                Refused,
            ),
            (der::OID_ORGANIZATIONAL_UNIT, 0x03, &[0x00], Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0x03, &[0x01], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x03, &[0x07, 0x80], Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0x03, &[0x07, 0x81], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x03, &[0x08, 0xff], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x03, &[], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x06, &[0x2a, 0x03], Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0x06, &[], Refused),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x06,
                &[0x2a, 0x80, 0x01],
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x06,
                &[0x2a, 0xff, 0xff, 0xff, 0xff, 0x7f],
                Refused,
            ),
            (der::OID_ORGANIZATIONAL_UNIT, 0x06, &[0x2a, 0x81], Refused),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x06,
                &[0x8f, 0xff, 0xff, 0xff, 0x7f],
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x06,
                &[0x87, 0xff, 0xff, 0xff, 0x7f],
                Skipped,
            ),
            (der::OID_ORGANIZATIONAL_UNIT, 0x17, b"2601010000Z", Skipped),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000000Z",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000000+0000",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000000-0000",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000000+0130",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260230000000Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"000229000000Z",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"690229000000Z",
                Refused,
            ),
            (der::OID_ORGANIZATIONAL_UNIT, 0x17, b"2601012400Z", Refused),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000060Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000000+2400",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000000+2401",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000000+2500",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000000+0060",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"2601010000+0100",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x17,
                b"260101000000.5Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000Z",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000.5Z",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000.123456789Z",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000.000000001Z",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000.5+0100",
                Skipped,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000.50Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000.0Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000.Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000.1234567891Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000.5",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20260101000000,5Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"202601010000Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"21000229000000Z",
                Refused,
            ),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x18,
                b"20000229000000-2359",
                Skipped,
            ),
            (der::OID_ORGANIZATIONAL_UNIT, 0x01, &[0xff], Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0x01, &[0x00], Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0x01, &[0x01], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x01, &[0x00, 0x00], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x01, &[], Refused),
            (der::OID_ORGANIZATIONAL_UNIT, 0x05, &[], Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0x05, &[0x00], Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0x04, b"raw", Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0xa0, b"x", Skipped),
            (der::OID_ORGANIZATIONAL_UNIT, 0x30, &[], Skipped),
            (
                der::OID_ORGANIZATIONAL_UNIT,
                0x2c,
                &[0x0c, 0x01, 0x61],
                Skipped,
            ),
            (der::OID_ORGANIZATIONAL_UNIT, 0x80, &[0x01], Skipped),
            (der::OID_COMMON_NAME, 0x12, b"123", Text("123")),
            (der::OID_COMMON_NAME, 0x02, &[0x07], Skipped),
            (der::OID_COMMON_NAME, 0x13, b"a@b", Refused),
            (der::OID_ORGANIZATION, 0x12, b"42", Text("42")),
            (der::OID_ORGANIZATION, 0x04, b"o", Skipped),
            (der::OID_ORGANIZATION, 0x0c, &[0xff], Refused),
        ]
    };

    /// `CN=alice` as Go `pkix.Name.ToRDNSequence` encodes it: the subject
    /// Go issues when every other attribute is dropped.
    const CN_ALICE_NAME_DER: &[u8] = &[
        0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x05, b'a', b'l',
        b'i', b'c', b'e',
    ];

    /// `(attribute type OID contents, whole value element, Go accepts)` in a
    /// subject that also carries `CN=alice` (`UTF8String`), each recorded
    /// from Go 1.26.11 `x509.ParseCertificateRequest` (`encoding/asn1`): an
    /// invalid attribute type OID (known or not) or a malformed
    /// high-tag-number identifier refuses the request; a valid
    /// high-tag-number, constructed or non-universal value is not decoded
    /// and its attribute is dropped (under `O` too), so the issued subject
    /// is `CN=alice` alone.
    const GO_TYPE_AND_IDENTIFIER_CASES: &[(&[u8], &[u8], bool)] = &[
        // Attribute types.
        (&[0x80, 0x01], &[0x0c, 0x01, 0x61], false),
        (&[], &[0x0c, 0x01, 0x61], false),
        (&[0x55, 0x84], &[0x0c, 0x01, 0x61], false),
        (&[0x55, 0x80, 0x04, 0x0a], &[0x0c, 0x01, 0x61], false),
        (&[0x8f, 0xff, 0xff, 0xff, 0x7f], &[0x0c, 0x01, 0x61], false),
        (
            &[0x2a, 0x88, 0x80, 0x80, 0x80, 0x00],
            &[0x0c, 0x01, 0x61],
            false,
        ),
        (
            &[0x2a, 0x87, 0xff, 0xff, 0xff, 0x7f],
            &[0x0c, 0x01, 0x61],
            true,
        ),
        // Value identifiers.
        (&[0x55, 0x04, 0x0b], &[0x5f, 0x21, 0x01, 0x41], true),
        (&[0x55, 0x04, 0x0b], &[0x1f, 0x21, 0x01, 0x41], true),
        (&[0x55, 0x04, 0x0b], &[0x9f, 0x21, 0x01, 0x41], true),
        (&[0x55, 0x04, 0x0b], &[0x3f, 0x21, 0x00], true),
        (&[0x55, 0x04, 0x0b], &[0x1f, 0x81, 0x00, 0x01, 0x41], true),
        (
            &[0x55, 0x04, 0x0b],
            &[0x1f, 0x87, 0xff, 0xff, 0xff, 0x7f, 0x01, 0x41],
            true,
        ),
        (&[0x55, 0x04, 0x0b], &[0x5e, 0x01, 0x41], true),
        (&[0x55, 0x04, 0x03], &[0x1f, 0x21, 0x01, 0x41], true),
        (
            &[0x55, 0x04, 0x0a],
            &[0x1f, 0x81, 0x00, 0x03, b'a', b'b', b'c'],
            true,
        ),
        (&[0x55, 0x04, 0x0b], &[0x1f, 0x80, 0x21, 0x01, 0x41], false),
        (&[0x55, 0x04, 0x0b], &[0x1f, 0x1e, 0x01, 0x41], false),
        (
            &[0x55, 0x04, 0x0b],
            &[0x1f, 0x8f, 0x80, 0x80, 0x80, 0x00, 0x01, 0x41],
            false,
        ),
        (&[0x55, 0x04, 0x0b], &[0x1f, 0x21, 0x81], false),
        (&[0x55, 0x04, 0x0b], &[0x1f, 0x21, 0x82, 0x00, 0x01], false),
    ];

    /// RC16FB-01-I: a request subject keeping an ordinary `CN=alice` beside
    /// an invalid attribute type OID or a malformed identifier is refused at
    /// create (with Go's parse error) and never parsed for signing; beside a
    /// valid high-tag-number or other undecoded value it is accepted, the
    /// value is no `O` (no group), and the certificate's subject is exactly
    /// Go's `CN=alice` ([`GO_TYPE_AND_IDENTIFIER_CASES`]).
    #[test]
    fn rc17_fb01i_attribute_types_and_identifiers_match_go_parse() {
        for (oid, element, accepted) in GO_TYPE_AND_IDENTIFIER_CASES {
            let case = format!("type {oid:02x?} value {element:02x?}");
            let mut cn = der::encode_oid(der::OID_COMMON_NAME);
            cn.extend_from_slice(&der::encode_utf8_string("alice"));
            let mut atv = der::encode_tlv(der::TAG_OID, oid);
            atv.extend_from_slice(element);
            let mut rdns = der::encode_set(&der::encode_sequence(&cn));
            rdns.extend_from_slice(&der::encode_set(&der::encode_sequence(&atv)));
            let subject = der::encode_sequence(&rdns);
            let g = crate::csr::generate_csr_with_subject_der(&subject, &[]).unwrap();
            let pem = g.csr_pem.as_bytes();
            let created = crate::csr::verify_pkcs10_pem(pem);
            let parsed = crate::csr::parse_csr_pem_first(pem);
            if !accepted {
                assert!(created.is_err(), "{case}: create must refuse");
                assert!(parsed.is_err(), "{case}: never parsed for signing");
                continue;
            }
            created.unwrap_or_else(|e| panic!("{case}: create refused: {e}"));
            let parsed = parsed.unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(parsed.subject_cn.as_deref(), Some("alice"), "{case}");
            assert!(parsed.subject_orgs.is_empty(), "{case}: no group");
            let cert = sign_request(&subject, &[]);
            assert_eq!(cert.subject_der, CN_ALICE_NAME_DER, "{case}");
            assert!(cert.subject_orgs.is_empty(), "{case}");
        }
        // Go's parse errors, as upstream's create validation reports them.
        for (oid, go) in [
            (
                &[0x55, 0x80, 0x04, 0x0a][..],
                "asn1: syntax error: integer is not minimally encoded",
            ),
            (
                &[0x55, 0x84][..],
                "asn1: syntax error: truncated base 128 integer",
            ),
        ] {
            let mut cn = der::encode_oid(der::OID_COMMON_NAME);
            cn.extend_from_slice(&der::encode_utf8_string("alice"));
            let mut atv = der::encode_tlv(der::TAG_OID, oid);
            atv.extend_from_slice(&[0x0c, 0x01, 0x61]);
            let mut rdns = der::encode_set(&der::encode_sequence(&cn));
            rdns.extend_from_slice(&der::encode_set(&der::encode_sequence(&atv)));
            let g = crate::csr::generate_csr_with_subject_der(&der::encode_sequence(&rdns), &[])
                .unwrap();
            let e = crate::csr::verify_pkcs10_pem(g.csr_pem.as_bytes()).unwrap_err();
            assert!(e.to_string().contains(go), "{e}");
        }
        // The restriction checks see the subject after the drop, as Go's:
        // a high-tag `O` beside `O=system:nodes` leaves exactly
        // `[system:nodes]`; alone it leaves no group.
        let high_tag_o = [0x1f, 0x81, 0x00, 0x03, b'a', b'b', b'c'];
        let rdn = |oid: &[u8], element: &[u8]| {
            let mut atv = der::encode_tlv(der::TAG_OID, oid);
            atv.extend_from_slice(element);
            der::encode_set(&der::encode_sequence(&atv))
        };
        let node_cn = der::encode_tlv(0x13, b"system:node:n1");
        let nodes = der::encode_tlv(0x13, b"system:nodes");
        let usages = ["client auth".to_owned(), "digital signature".to_owned()];
        for (with_nodes, want) in [(true, Ok("n1")), (false, Err(()))] {
            let mut rdns = rdn(der::OID_COMMON_NAME, &node_cn);
            if with_nodes {
                rdns.extend_from_slice(&rdn(der::OID_ORGANIZATION, &nodes));
            }
            rdns.extend_from_slice(&rdn(der::OID_ORGANIZATION, &high_tag_o));
            let subject = der::encode_sequence(&rdns);
            let g = crate::csr::generate_csr_with_subject_der(&subject, &[]).unwrap();
            let parsed = crate::csr::parse_csr_pem_first(g.csr_pem.as_bytes()).unwrap();
            let expected: &[&str] = if with_nodes { &["system:nodes"] } else { &[] };
            assert_eq!(parsed.subject_orgs, expected);
            assert_eq!(
                crate::csr::validate_kubelet_client_csr(&parsed, &usages).map_err(|e| {
                    assert!(!e.is_empty());
                }),
                want
            );
        }
    }

    /// RC16FB-01-I: every attribute value of a request subject (`CN` and `O`
    /// included) is read as Go 1.26.11 reads it, case by case as recorded from
    /// `x509.ParseCertificateRequest` of a request carrying that one
    /// attribute: create validation refuses exactly the requests Go
    /// refuses, the signer never parses them, and an accepted one keeps the
    /// string values and skips the others.
    #[test]
    fn rc17_fb01i_request_values_match_go_parse() {
        use GoReads::{Refused, Text};
        for (oid, tag, value, want) in GO_CASES {
            let case = format!("oid {oid:02x?} tag 0x{tag:02x} value {value:02x?}");
            let subject = one_attribute_subject(oid, *tag, value);
            let g = crate::csr::generate_csr_with_subject_der(&subject, &[]).unwrap();
            let pem = g.csr_pem.as_bytes();
            let created = crate::csr::verify_pkcs10_pem(pem);
            let parsed = crate::csr::parse_csr_pem_first(pem);
            if *want == Refused {
                assert!(created.is_err(), "{case}: create must refuse");
                assert!(parsed.is_err(), "{case}: never parsed for signing");
                continue;
            }
            created.unwrap_or_else(|e| panic!("{case}: create refused: {e}"));
            let parsed = parsed.unwrap_or_else(|e| panic!("{case}: {e}"));
            let a = &parsed.subject_attributes;
            let got: Vec<String> = match *oid {
                o if o == der::OID_COMMON_NAME => parsed.subject_cn.clone().into_iter().collect(),
                o if o == der::OID_ORGANIZATION => parsed.subject_orgs.clone(),
                o if o == der::OID_ORGANIZATIONAL_UNIT => a.organizational_unit.clone(),
                o if o == der::OID_POSTAL_CODE => a.postal_code.clone(),
                _ => a.serial_number.clone().into_iter().collect(),
            };
            let expected: Vec<String> = match want {
                Text(t) => vec![(*t).to_owned()],
                _ => Vec::new(),
            };
            assert_eq!(got, expected, "{case}");
            let cert = sign_request(&subject, &[]);
            assert_eq!(cert.subject_cn, parsed.subject_cn, "{case}");
            assert_eq!(cert.subject_orgs, parsed.subject_orgs, "{case}");
        }
    }

    /// RC16FB-01-K: Go issues a request's IPv4-mapped IPv6 SAN as 4 bytes
    /// and its URI SAN with a lowercase scheme. Go 1.27 SAN value of
    /// `CreateCertificate` for `::ffff:10.0.0.7` and
    /// `SPIFFE://cluster.local/ns/a`.
    #[test]
    fn rc17_fb01k_request_ip_and_uri_sans_normalize_like_go() {
        const GO_SAN_HEX: &str = "302387040a000007861b7370696666653a2f2f636c75737465722e6c6f\
            63616c2f6e732f61";
        let mapped: IpAddr = "::ffff:10.0.0.7".parse().unwrap();
        let san = crate::csr::subject_alt_name_extension_all(
            &[],
            &[],
            &[mapped],
            &["SPIFFE://cluster.local/ns/a".to_owned()],
        );
        let cert = sign_request(der::EMPTY_NAME_DER, &[san]);
        let v4: IpAddr = "10.0.0.7".parse().unwrap();
        assert_eq!(cert.ip_addresses, [v4]);
        assert_eq!(cert.uris, ["spiffe://cluster.local/ns/a"]);
        assert_eq!(
            der::encode_san_value(&[], &[], &cert.ip_addresses, &cert.uris),
            unhex(GO_SAN_HEX)
        );

        // Other leaves keep the address as given.
        let clock = FixedClock::new(TEST_NOW);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).unwrap();
        let leaf = ca
            .sign_leaf(
                &LeafCertSpec::server("svc", vec!["svc".to_owned()], vec![mapped]),
                &clock,
            )
            .unwrap();
        let parsed = der::parse_certificate(&leaf.cert_der).unwrap();
        assert_eq!(parsed.ip_addresses, [mapped]);
    }
}
