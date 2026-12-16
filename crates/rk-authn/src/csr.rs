//! PKCS#10 (RFC 2986) certificate signing requests for kubelet TLS bootstrap
//! and rotation (`certificates.k8s.io/v1` `spec.request`).
//!
//! * [`generate_node_client_csr`] mints a fresh ECDSA P-256 key and a signed
//!   `CN=system:node:<name>, O=system:nodes` request (what a kubelet submits
//!   with its bootstrap token, and again with its current client certificate
//!   on every rotation).
//! * [`parse_csr_pem`] / [`parse_csr_der`] strictly parse a request and
//!   **verify its self-signature** (proof of possession of the private key)
//!   before exposing the subject, public key, and requested SANs.
//! * [`validate_kubelet_client_csr`] / [`validate_kubelet_serving_csr`] are
//!   the upstream `IsKubeletClientCSR` / `IsKubeletServingCSR` checks
//!   (`pkg/apis/certificates/helpers.go`) the approver and signer share.
//!
//! Accepted PKCS#10 key and signature algorithms: ECDSA P-256 / P-384
//! (SHA-256 / SHA-384), RSA PKCS#1 v1.5 (2048–8192 bit, SHA-256 / 384 / 512),
//! and Ed25519 (matching [`verify_pkcs10_pem`] and the cluster CA signer's
//! [`crate::ClusterCa::sign_spki`]).

use std::net::IpAddr;

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA384_ASN1,
    ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_ASN1_SIGNING, ED25519,
    EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, UnparsedPublicKey,
    VerificationAlgorithm,
};
use zeroize::Zeroizing;

use crate::der::{
    self, DerReader, OID_BASIC_CONSTRAINTS, OID_COMMON_NAME, OID_ECDSA_WITH_SHA256,
    OID_ID_EC_PUBLIC_KEY, OID_ORGANIZATION, OID_PRIME256V1, OID_SUBJECT_ALT_NAME, TAG_BIT_STRING,
    TAG_BOOLEAN, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, TAG_SET,
};
use crate::error::{AuthError, AuthResult};

/// PEM label of a PKCS#10 request.
pub const CSR_PEM_LABEL: &str = "CERTIFICATE REQUEST";
/// `kubernetes.io/kube-apiserver-client` signer.
pub const SIGNER_KUBE_APISERVER_CLIENT: &str = "kubernetes.io/kube-apiserver-client";
/// `kubernetes.io/kube-apiserver-client-kubelet` signer.
pub const SIGNER_KUBE_APISERVER_CLIENT_KUBELET: &str =
    "kubernetes.io/kube-apiserver-client-kubelet";
/// `kubernetes.io/kubelet-serving` signer.
pub const SIGNER_KUBELET_SERVING: &str = "kubernetes.io/kubelet-serving";
/// Username prefix of node identities.
pub const NODE_CN_PREFIX: &str = "system:node:";
/// Group of node identities.
pub const NODES_GROUP: &str = "system:nodes";
/// `UserInfo.extra` key carrying the lowercase hex SHA-256 of the DER leaf
/// client certificate that authenticated the request. Stamped ONLY by the
/// API server's X.509 authentication (never by a token, never
/// impersonable), so a CSR's `spec.extra` proves which certificate created
/// it.
pub const EXTRA_CLIENT_CERT_SHA256: &str = "authentication.rustkube.io/client-cert-sha256";
/// `UserInfo.extra` key carrying [`public_key_sha256_hex`] of the
/// `SubjectPublicKeyInfo` key of the DER leaf client certificate that
/// authenticated the request: the SHA-256 of exactly the raw key bytes
/// ([`crate::ParsedCertificate::subject_public_key`], the same bytes as
/// [`ParsedCsr::public_key`]) whose lowercase hex a node-identity claim stores
/// as its `ownerPublicKey`. Stamped ONLY by the API server's X.509
/// authentication alongside [`EXTRA_CLIENT_CERT_SHA256`] (never by a token,
/// never impersonable), so a CSR's `spec.extra` proves which KEY PAIR
/// created it.
pub const EXTRA_CLIENT_CERT_PUBKEY_SHA256: &str =
    "authentication.rustkube.io/client-cert-pubkey-sha256";

/// Lowercase hex SHA-256 of raw public key bytes (the
/// `SubjectPublicKeyInfo` BIT STRING content of a certificate or PKCS#10
/// request): the canonical value of [`EXTRA_CLIENT_CERT_PUBKEY_SHA256`].
#[must_use]
pub fn public_key_sha256_hex(public_key: &[u8]) -> String {
    sha256_hex(public_key)
}

/// Lowercase hex SHA-256 of `data` (e.g. a DER certificate fingerprint).
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    use core::fmt::Write as _;
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    d.as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ok = write!(s, "{b:02x}");
            s
        })
}

/// `pkcs-9-at-extensionRequest` (1.2.840.113549.1.9.14).
const OID_EXTENSION_REQUEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E];
/// `[0] IMPLICIT SET OF Attribute` (constructed).
const TAG_CTX_CONSTRUCTED_0: u8 = 0xA0;
/// `NULL`.
const TAG_NULL: u8 = 0x05;
/// Nesting bound of DER accepted inside attribute values / extensions.
const MAX_NESTED_DER_DEPTH: u8 = 16;
/// Upper bound of an accepted request.
const MAX_CSR_DER_BYTES: usize = 16 * 1024;
/// `ecdsa-with-SHA384` (1.2.840.10045.4.3.3).
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
/// `secp384r1` (1.3.132.0.34).
const OID_SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
/// `rsaEncryption` (1.2.840.113549.1.1.1).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// `sha256WithRSAEncryption` (1.2.840.113549.1.1.11).
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
/// `sha384WithRSAEncryption` (1.2.840.113549.1.1.12).
const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
/// `sha512WithRSAEncryption` (1.2.840.113549.1.1.13).
const OID_SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
/// `id-Ed25519` (1.3.101.112).
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];

/// Subject fields extracted from a PKCS#10 CSR (`CN` and `O` values).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CsrSubject {
    /// Subject `CN`, if present.
    pub common_name: Option<String>,
    /// Subject `O` (`Organization`) values in request order.
    pub organizations: Vec<String>,
}

/// The standard X.509 subject attributes beyond `CN` and `O` that Go
/// `pkix.Name` carries (`FillFromRDNSequence` / `ToRDNSequence`), each in
/// request order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SubjectAttributes {
    /// `C` (`2.5.4.6`).
    pub country: Vec<String>,
    /// `ST` (`2.5.4.8`).
    pub province: Vec<String>,
    /// `L` (`2.5.4.7`).
    pub locality: Vec<String>,
    /// `street` (`2.5.4.9`).
    pub street_address: Vec<String>,
    /// `postalCode` (`2.5.4.17`).
    pub postal_code: Vec<String>,
    /// `OU` (`2.5.4.11`).
    pub organizational_unit: Vec<String>,
    /// `serialNumber` (`2.5.4.5`; the last one when several are present).
    pub serial_number: Option<String>,
}

/// A strictly parsed, signature-verified PKCS#10 request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedCsr {
    /// Subject `CN`, if present.
    pub subject_cn: Option<String>,
    /// Subject `O` values in request order.
    pub subject_orgs: Vec<String>,
    /// The other standard subject attributes (`C`, `ST`, `L`, `street`,
    /// `postalCode`, `OU`, `serialNumber`).
    pub subject_attributes: SubjectAttributes,
    /// Raw public key bytes from the `SubjectPublicKeyInfo` BIT STRING
    /// (signature verified: e.g. 65-byte uncompressed P-256 point, DER
    /// `RSAPublicKey`, or 32-byte Ed25519 key).
    pub public_key: Vec<u8>,
    /// Complete DER-encoded `SubjectPublicKeyInfo` (`SEQUENCE { algorithm,
    /// subjectPublicKey }`), signature verified and ready for
    /// [`crate::ClusterCa::sign_spki`].
    pub spki_der: Vec<u8>,
    /// Requested SAN `dNSName`s.
    pub dns_names: Vec<String>,
    /// Requested SAN `iPAddress`es.
    pub ip_addresses: Vec<IpAddr>,
    /// Requested SAN `rfc822Name`s (e-mail addresses).
    pub email_addresses: Vec<String>,
    /// Requested SAN `uniformResourceIdentifier`s.
    pub uris: Vec<String>,
    /// `true` when the SAN extension carried any other name type (e-mail,
    /// URI, …), which no kubelet signer accepts.
    pub has_other_sans: bool,
    /// `true` when the request asks for `BasicConstraints` `cA = TRUE`
    /// (never granted by a kubelet signer).
    pub requests_ca: bool,
}

/// A freshly generated private key and the PEM request signed by it.
pub struct GeneratedCsr {
    /// PEM `CERTIFICATE REQUEST` (what goes into `spec.request`).
    pub csr_pem: String,
    /// PKCS#8 DER private key (zeroized on drop).
    pub key_pkcs8_der: Zeroizing<Vec<u8>>,
    /// PKCS#8 PEM private key (zeroized on drop).
    pub key_pem: Zeroizing<String>,
    /// The key's uncompressed public point.
    pub public_key: Vec<u8>,
}

impl core::fmt::Debug for GeneratedCsr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GeneratedCsr")
            .field("csr_pem_bytes", &self.csr_pem.len())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Generates an ECDSA P-256 key and a PKCS#10 request for `CN=common_name`
/// with `O=organizations` (no SANs).
///
/// # Errors
/// [`AuthError`] on an empty / control-character subject or a `ring` failure.
pub fn generate_csr(common_name: &str, organizations: &[String]) -> AuthResult<GeneratedCsr> {
    generate_csr_with_extensions(common_name, organizations, &[])
}

/// [`generate_csr`] additionally requesting the DER `Extension`s in
/// `extensions` (an `extensionRequest` attribute; e.g. `BasicConstraints`).
///
/// # Errors
/// See [`generate_csr`].
pub fn generate_csr_with_extensions(
    common_name: &str,
    organizations: &[String],
    extensions: &[Vec<u8>],
) -> AuthResult<GeneratedCsr> {
    if common_name.is_empty() || common_name.chars().any(char::is_control) {
        return Err(AuthError::invalid_argument(
            "CSR common name must be non-empty without control characters",
        ));
    }
    if organizations
        .iter()
        .any(|o| o.is_empty() || o.chars().any(char::is_control))
    {
        return Err(AuthError::invalid_argument(
            "CSR organizations must be non-empty without control characters",
        ));
    }
    generate_csr_with_subject_der(&der::encode_name(common_name, organizations), extensions)
}

/// The DER X.509 `Name` of `common_name` (omitted when empty),
/// `organizations` and the other standard `attributes` exactly as Go
/// `asn1.Marshal(pkix.Name.ToRDNSequence())` encodes it (one RDN per
/// attribute grouping its values), e.g. for
/// [`generate_csr_with_subject_der`]; a certificate signed from such a
/// request with [`crate::LeafCertSpec::from_request`] carries these bytes.
#[must_use]
pub fn encode_subject_name(
    common_name: &str,
    organizations: &[String],
    attributes: &SubjectAttributes,
) -> Vec<u8> {
    der::encode_name_go(common_name, organizations, attributes)
}

/// Generates an ECDSA P-256 key and a PKCS#10 request whose subject is the
/// DER `Name` `subject_der` taken as given (e.g. [`encode_subject_name`],
/// also without a `CN`), additionally requesting the DER `Extension`s in
/// `extensions`.
///
/// # Errors
/// A `ring` failure.
pub fn generate_csr_with_subject_der(
    subject_der: &[u8],
    extensions: &[Vec<u8>],
) -> AuthResult<GeneratedCsr> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_err| AuthError::crypto("failed to generate P-256 keypair"))?;
    let key_pkcs8_der = Zeroizing::new(pkcs8.as_ref().to_vec());
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8_der, &rng)
        .map_err(|_err| AuthError::crypto("failed to parse generated P-256 keypair"))?;
    let public_key = kp.public_key().as_ref().to_vec();

    // CertificationRequestInfo ::= SEQUENCE { version 0, subject, spki, [0] attributes }
    let mut cri_body = Vec::with_capacity(256);
    cri_body.extend_from_slice(&der::encode_integer_unsigned(&[0]));
    cri_body.extend_from_slice(subject_der);
    cri_body.extend_from_slice(&der::encode_ec_p256_spki(&public_key)?);
    let attributes = if extensions.is_empty() {
        Vec::new()
    } else {
        let exts = der::encode_sequence(&extensions.concat());
        let mut attr = der::encode_oid(OID_EXTENSION_REQUEST);
        attr.extend_from_slice(&der::encode_set(&exts));
        der::encode_sequence(&attr)
    };
    cri_body.extend_from_slice(&der::encode_tlv(TAG_CTX_CONSTRUCTED_0, &attributes));
    let cri = der::encode_sequence(&cri_body);

    let sig = kp
        .sign(&rng, &cri)
        .map_err(|_err| AuthError::crypto("ECDSA P-256 CSR signing failed"))?;
    let mut body = Vec::with_capacity(cri.len() + 96);
    body.extend_from_slice(&cri);
    body.extend_from_slice(&der::encode_ecdsa_sha256_alg_id());
    body.extend_from_slice(&der::encode_bit_string(sig.as_ref(), 0));
    let csr_der = der::encode_sequence(&body);

    Ok(GeneratedCsr {
        csr_pem: der::encode_pem(CSR_PEM_LABEL, &csr_der),
        key_pem: der::encode_secret_pem("PRIVATE KEY", &key_pkcs8_der),
        key_pkcs8_der,
        public_key,
    })
}

/// Newly generated keypair and DER stub PKCS#10 request for
/// `certificates.k8s.io/v1` `PodCertificateRequest.spec.stubPKCS10Request`.
pub struct StubPkcs10 {
    /// DER-encoded PKCS#10 `CertificationRequest` with an empty Subject.
    pub csr_der: Vec<u8>,
    /// PKCS#8 PEM private key (zeroized on drop).
    pub key_pem: Zeroizing<String>,
}

impl core::fmt::Debug for StubPkcs10 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StubPkcs10")
            .field("csr_der_bytes", &self.csr_der.len())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

fn encode_spki(alg_oids: &[&[u8]], public_key: &[u8]) -> Vec<u8> {
    let mut alg_inner = Vec::new();
    for oid in alg_oids {
        alg_inner.extend_from_slice(&der::encode_oid(oid));
    }
    let mut spki = Vec::with_capacity(alg_inner.len() + public_key.len() + 16);
    spki.extend_from_slice(&der::encode_sequence(&alg_inner));
    spki.extend_from_slice(&der::encode_bit_string(public_key, 0));
    der::encode_sequence(&spki)
}

/// `PodCertificateProjection.keyType` values this build both generates
/// ([`generate_stub_pkcs10_request`]) and identifies
/// ([`pkcs10_pod_certificate_key_type`]). `ring` cannot generate RSA or
/// P-521 keys, so `RSA3072` / `RSA4096` / `ECDSAP521` are refused at
/// validation (Pod `podCertificate` projections and `PodCertificateRequest`
/// creation) rather than accepted and then failing at mount time; the
/// `rk-api-core` Pod validation list must equal this one.
pub const POD_CERTIFICATE_KEY_TYPES: [&str; 3] = ["ECDSAP256", "ECDSAP384", "ED25519"];

/// The [`POD_CERTIFICATE_KEY_TYPES`] value naming the key of a stub PKCS#10
/// request (`PodCertificateRequest.spec.stubPKCS10Request`), after the full
/// [`verify_pkcs10_der`] proof-of-possession check.
///
/// # Errors
/// [`AuthError`] for an invalid stub or a key of any other type.
pub fn pkcs10_pod_certificate_key_type(der_bytes: &[u8]) -> AuthResult<&'static str> {
    verify_pkcs10_der(der_bytes)?;
    let mut env = parse_pkcs10_envelope(der_bytes)?;
    if env.key_oid == OID_ED25519 {
        return Ok("ED25519");
    }
    if env.key_oid == OID_ID_EC_PUBLIC_KEY {
        let curve = env.key_alg_params.expect_tag(TAG_OID)?;
        if curve == OID_PRIME256V1 {
            return Ok("ECDSAP256");
        }
        if curve == OID_SECP384R1 {
            return Ok("ECDSAP384");
        }
    }
    Err(AuthError::invalid_argument(
        "stub key is not a supported PodCertificate keyType (supported: ECDSAP256, ECDSAP384, ED25519)",
    ))
}

/// Generates a fresh keypair of `key_type` (one of
/// [`POD_CERTIFICATE_KEY_TYPES`]) and a DER-encoded stub PKCS#10 `CertificationRequest` with an
/// empty Subject (`SEQUENCE {}`) for `PodCertificateRequest.spec.stubPKCS10Request`.
///
/// # Errors
/// [`AuthError`] for unsupported key types or `ring` crypto failures.
pub fn generate_stub_pkcs10_request(key_type: &str) -> AuthResult<StubPkcs10> {
    let rng = SystemRandom::new();
    let empty_subject = der::encode_sequence(&[]);
    let empty_attrs = der::encode_tlv(TAG_CTX_CONSTRUCTED_0, &[]);

    let build_cri = |spki: &[u8]| {
        let mut cri_body = Vec::with_capacity(spki.len() + 16);
        cri_body.extend_from_slice(&der::encode_integer_unsigned(&[0]));
        cri_body.extend_from_slice(&empty_subject);
        cri_body.extend_from_slice(spki);
        cri_body.extend_from_slice(&empty_attrs);
        der::encode_sequence(&cri_body)
    };

    let (key_pkcs8_der, cri, alg_id, sig_bytes) = match key_type {
        "ECDSAP256" => {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .map_err(|_e| AuthError::crypto("failed to generate P-256 keypair"))?;
            let key_der = Zeroizing::new(pkcs8.as_ref().to_vec());
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_der, &rng)
                .map_err(|_e| AuthError::crypto("failed to parse P-256 keypair"))?;
            let spki = der::encode_ec_p256_spki(kp.public_key().as_ref())?;
            let cri = build_cri(&spki);
            let sig = kp
                .sign(&rng, &cri)
                .map_err(|_e| AuthError::crypto("ECDSA P-256 stub CSR signing failed"))?;
            (
                key_der,
                cri,
                der::encode_ecdsa_sha256_alg_id(),
                sig.as_ref().to_vec(),
            )
        }
        "ECDSAP384" => {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                .map_err(|_e| AuthError::crypto("failed to generate P-384 keypair"))?;
            let key_der = Zeroizing::new(pkcs8.as_ref().to_vec());
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &key_der, &rng)
                .map_err(|_e| AuthError::crypto("failed to parse P-384 keypair"))?;
            let spki = encode_spki(
                &[OID_ID_EC_PUBLIC_KEY, OID_SECP384R1],
                kp.public_key().as_ref(),
            );
            let cri = build_cri(&spki);
            let sig = kp
                .sign(&rng, &cri)
                .map_err(|_e| AuthError::crypto("ECDSA P-384 stub CSR signing failed"))?;
            let alg_id = der::encode_sequence(&der::encode_oid(OID_ECDSA_WITH_SHA384));
            (key_der, cri, alg_id, sig.as_ref().to_vec())
        }
        "ED25519" => {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_e| AuthError::crypto("failed to generate Ed25519 keypair"))?;
            let key_der = Zeroizing::new(pkcs8.as_ref().to_vec());
            let kp = Ed25519KeyPair::from_pkcs8(&key_der)
                .map_err(|_e| AuthError::crypto("failed to parse Ed25519 keypair"))?;
            let spki = encode_spki(&[OID_ED25519], kp.public_key().as_ref());
            let cri = build_cri(&spki);
            let sig = kp.sign(&cri);
            let alg_id = der::encode_sequence(&der::encode_oid(OID_ED25519));
            (key_der, cri, alg_id, sig.as_ref().to_vec())
        }
        other => {
            return Err(AuthError::invalid_argument(format!(
                "unsupported PodCertificate keyType {other:?} (supported: ECDSAP256, ECDSAP384, ED25519)"
            )));
        }
    };

    let mut body = Vec::with_capacity(cri.len() + alg_id.len() + sig_bytes.len() + 16);
    body.extend_from_slice(&cri);
    body.extend_from_slice(&alg_id);
    body.extend_from_slice(&der::encode_bit_string(&sig_bytes, 0));
    let csr_der = der::encode_sequence(&body);
    let key_pem = der::encode_secret_pem("PRIVATE KEY", &key_pkcs8_der);
    Ok(StubPkcs10 { csr_der, key_pem })
}

/// [`generate_csr`] for the kubelet client identity of `node_name`
/// (`CN=system:node:<node_name>`, `O=system:nodes`).
///
/// # Errors
/// See [`generate_csr`].
pub fn generate_node_client_csr(node_name: &str) -> AuthResult<GeneratedCsr> {
    if node_name.is_empty() {
        return Err(AuthError::invalid_argument("node name must be non-empty"));
    }
    generate_csr(
        &format!("{NODE_CN_PREFIX}{node_name}"),
        &[NODES_GROUP.to_owned()],
    )
}

/// A DER `subjectAltName` extension (non-critical) carrying `dns_names` as
/// `dNSName` and `ip_addresses` as `iPAddress` (4 or 16 octets), e.g. for
/// [`generate_csr_with_extensions`].
#[must_use]
pub fn subject_alt_name_extension(dns_names: &[String], ip_addresses: &[IpAddr]) -> Vec<u8> {
    subject_alt_name_extension_all(dns_names, &[], ip_addresses, &[])
}

/// [`subject_alt_name_extension`] also carrying `email_addresses` as
/// `rfc822Name` and `uris` as `uniformResourceIdentifier`, in Go
/// `marshalSANs` order (DNS, e-mail, IP, URI).
#[must_use]
pub fn subject_alt_name_extension_all(
    dns_names: &[String],
    email_addresses: &[String],
    ip_addresses: &[IpAddr],
    uris: &[String],
) -> Vec<u8> {
    der::encode_extension(
        OID_SUBJECT_ALT_NAME,
        false,
        &der::encode_san_value(dns_names, email_addresses, ip_addresses, uris),
    )
}

/// Generates an ECDSA P-256 key and a kubelet **serving** PKCS#10 request
/// for `node_name` (`CN=system:node:<node_name>`, `O=system:nodes`) with the
/// `dns_names` / `ip_addresses` SANs (upstream kubelet
/// `serverTLSBootstrap`); it passes [`validate_kubelet_serving_csr`] for the
/// `server auth` + `digital signature` usages.
///
/// # Errors
/// An empty node name, no SAN at all, a DNS SAN that is empty or not
/// printable ASCII, or a [`generate_csr`] failure.
pub fn generate_node_serving_csr(
    node_name: &str,
    dns_names: &[String],
    ip_addresses: &[IpAddr],
) -> AuthResult<GeneratedCsr> {
    if node_name.is_empty() {
        return Err(AuthError::invalid_argument("node name must be non-empty"));
    }
    if dns_names.is_empty() && ip_addresses.is_empty() {
        return Err(AuthError::invalid_argument(
            "a kubelet serving request needs at least one DNS or IP SAN",
        ));
    }
    if dns_names
        .iter()
        .any(|d| d.is_empty() || !d.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(AuthError::invalid_argument(
            "DNS SANs must be non-empty printable ASCII",
        ));
    }
    generate_csr_with_extensions(
        &format!("{NODE_CN_PREFIX}{node_name}"),
        &[NODES_GROUP.to_owned()],
        &[subject_alt_name_extension(dns_names, ip_addresses)],
    )
}

/// Parses a PEM request (exactly one `CERTIFICATE REQUEST` block) and
/// verifies its signature.
///
/// # Errors
/// [`AuthError`] when the PEM, DER, algorithm, key, or signature is invalid.
pub fn parse_csr_pem(pem: &[u8]) -> AuthResult<ParsedCsr> {
    let text = core::str::from_utf8(pem)
        .map_err(|_err| AuthError::invalid_certificate("CSR PEM is not valid UTF-8"))?;
    let blocks = der::decode_pem_all(text, CSR_PEM_LABEL)?;
    let [block] = blocks.as_slice() else {
        return Err(AuthError::invalid_certificate(
            "expected exactly one CERTIFICATE REQUEST PEM block",
        ));
    };
    parse_csr_der(block)
}

/// Decodes the first PEM block (`CERTIFICATE REQUEST`, ignoring any preamble,
/// trailing PEM blocks, or non-UTF-8 bytes outside the block, matching
/// upstream `pkg/apis/certificates/helpers.go:ParseCSR`), strictly parses its
/// PKCS#10 DER, and verifies its self-signature (see [`parse_csr_der`]).
///
/// # Errors
/// [`AuthError`] when the PEM, DER, algorithm, key, or signature is invalid.
pub fn parse_csr_pem_first(pem: &[u8]) -> AuthResult<ParsedCsr> {
    let der_bytes = decode_csr_pem_first(pem)?;
    parse_csr_der(&der_bytes)
}

/// Strictly parses a DER request and verifies its self-signature with the
/// embedded public key (ECDSA P-256 / P-384 with SHA-256 / SHA-384, RSA
/// PKCS#1 v1.5 2048–8192 bit with SHA-256 / 384 / 512, or Ed25519).
///
/// # Errors
/// [`AuthError`] when the DER, algorithm, key, or signature is invalid.
pub fn parse_csr_der(der_bytes: &[u8]) -> AuthResult<ParsedCsr> {
    let mut env = parse_pkcs10_envelope(der_bytes)?;
    verify_envelope_signature(&mut env)?;
    let mut subject_attributes = SubjectAttributes::default();
    let (subject_cn, subject_orgs) =
        parse_subject_fields(env.subject, false, &mut subject_attributes)?;
    let mut parsed = ParsedCsr {
        subject_cn,
        subject_orgs,
        subject_attributes,
        public_key: env.public_key.to_vec(),
        spki_der: env.spki_raw.to_vec(),
        dns_names: Vec::new(),
        ip_addresses: Vec::new(),
        email_addresses: Vec::new(),
        uris: Vec::new(),
        has_other_sans: false,
        requests_ca: false,
    };
    parse_attributes(env.attributes, &mut parsed)?;
    Ok(parsed)
}

/// Decodes the first PEM block and requires its label to be
/// `CERTIFICATE REQUEST`, matching upstream `pkg/apis/certificates/helpers.go:ParseCSR`.
fn decode_csr_pem_first(pem: &[u8]) -> AuthResult<Vec<u8>> {
    match der::decode_first_pem_block(pem)? {
        Some((label, der_bytes)) if label == CSR_PEM_LABEL.as_bytes() => Ok(der_bytes),
        _ => Err(AuthError::invalid_certificate(
            "PEM block type must be CERTIFICATE REQUEST",
        )),
    }
}

/// Structurally validated PKCS#10 `CertificationRequest` envelope shared
/// between algorithm-agnostic subject extraction and cryptographic signature
/// verification.
struct Pkcs10Envelope<'a> {
    cri_raw: &'a [u8],
    subject: &'a [u8],
    /// Complete DER `SubjectPublicKeyInfo` TLV.
    spki_raw: &'a [u8],
    /// Body of the `[0]` attributes field (already [`validate_attributes`]-checked).
    attributes: &'a [u8],
    key_oid: &'a [u8],
    key_alg_params: DerReader<'a>,
    public_key: &'a [u8],
    sig_oid: &'a [u8],
    sig_alg_params: DerReader<'a>,
    signature: &'a [u8],
}

fn parse_pkcs10_envelope(der_bytes: &[u8]) -> AuthResult<Pkcs10Envelope<'_>> {
    if der_bytes.is_empty() || der_bytes.len() > MAX_CSR_DER_BYTES {
        return Err(AuthError::invalid_certificate(
            "CSR DER is empty or exceeds size limit",
        ));
    }
    let mut outer = DerReader::new(der_bytes);
    let csr_body = outer.expect_tag(TAG_SEQUENCE)?;
    outer.ensure_empty()?;
    let mut csr = DerReader::new(csr_body);
    let (cri_body, cri_raw) = csr.expect_tag_with_raw(TAG_SEQUENCE)?;
    let sig_alg = csr.expect_tag(TAG_SEQUENCE)?;
    let sig_bits = csr.expect_tag(TAG_BIT_STRING)?;
    csr.ensure_empty()?;

    let mut sig_alg_params = DerReader::new(sig_alg);
    let sig_oid = sig_alg_params.expect_tag(TAG_OID)?;
    der::validate_der_oid(sig_oid, "CSR signature algorithm OID")?;
    validate_der_elements(sig_alg_params.remaining(), MAX_NESTED_DER_DEPTH)?;

    let (&sig_unused, signature) = sig_bits
        .split_first()
        .ok_or_else(|| AuthError::invalid_certificate("empty CSR signature"))?;
    if sig_unused != 0 {
        return Err(AuthError::invalid_certificate(
            "non-zero unused bits in CSR signature",
        ));
    }

    let mut cri = DerReader::new(cri_body);
    if cri.expect_tag(TAG_INTEGER)? != [0] {
        return Err(AuthError::invalid_certificate("unsupported CSR version"));
    }
    let subject = cri.expect_tag(TAG_SEQUENCE)?;
    let (spki, spki_raw) = cri.expect_tag_with_raw(TAG_SEQUENCE)?;
    let attributes = cri.expect_tag(TAG_CTX_CONSTRUCTED_0)?;
    cri.ensure_empty()?;
    validate_attributes(attributes)?;

    let mut sr = DerReader::new(spki);
    let key_alg = sr.expect_tag(TAG_SEQUENCE)?;
    let key_bits = sr.expect_tag(TAG_BIT_STRING)?;
    sr.ensure_empty()?;
    let (&key_unused, public_key) = key_bits
        .split_first()
        .ok_or_else(|| AuthError::invalid_certificate("empty CSR public key"))?;
    if key_unused != 0 {
        return Err(AuthError::invalid_certificate(
            "non-zero unused bits in CSR public key",
        ));
    }
    if public_key.is_empty() {
        return Err(AuthError::invalid_certificate("empty CSR public key"));
    }
    let mut key_alg_params = DerReader::new(key_alg);
    let key_oid = key_alg_params.expect_tag(TAG_OID)?;
    der::validate_der_oid(key_oid, "CSR public key algorithm OID")?;
    validate_der_elements(key_alg_params.remaining(), MAX_NESTED_DER_DEPTH)?;

    Ok(Pkcs10Envelope {
        cri_raw,
        subject,
        spki_raw,
        attributes,
        key_oid,
        key_alg_params,
        public_key,
        sig_oid,
        sig_alg_params,
        signature,
    })
}

/// Parses a PEM-encoded PKCS#10 `CERTIFICATE REQUEST` (any key or signature
/// algorithm) and extracts its X.509 `Subject` (`CN` and `O` values).
///
/// Mirrors upstream `pkg/apis/certificates/helpers.go:ParseCSR` for admission
/// plugins (such as `CertificateSubjectRestriction`) that must inspect CSR
/// subjects regardless of key type (RSA, ECDSA P-256/P-384, Ed25519, …).
///
/// # Errors
/// [`AuthError`] when the PEM block is missing / not `CERTIFICATE REQUEST` or
/// the PKCS#10 DER structure is malformed.
pub fn parse_csr_subject_pem(pem: &[u8]) -> AuthResult<CsrSubject> {
    let der_bytes = decode_csr_pem_first(pem)?;
    parse_csr_subject_der(&der_bytes)
}

/// Parses a DER-encoded PKCS#10 `CertificationRequest` (any key or signature
/// algorithm) and extracts its X.509 `Subject` (`CN` and `O` values).
///
/// # Errors
/// [`AuthError`] when the DER structure or subject RDNs are malformed.
pub fn parse_csr_subject_der(der_bytes: &[u8]) -> AuthResult<CsrSubject> {
    let env = parse_pkcs10_envelope(der_bytes)?;
    let (common_name, organizations) =
        parse_subject_fields(env.subject, true, &mut SubjectAttributes::default())?;
    Ok(CsrSubject {
        common_name,
        organizations,
    })
}

/// Strict PKCS#10 structure check + self-signature verification of a PEM
/// request for ANY signer (upstream `x509.ParseCertificateRequest` +
/// `CheckSignature`, run on `certificatesigningrequests` create): the first PEM
/// block must be `CERTIFICATE REQUEST` (any remainder ignored, matching Go's
/// `pem.Decode`); a version-0 `CertificationRequestInfo`; and a valid
/// signature by the embedded key with one of ECDSA P-256 / P-384 (SHA-256 /
/// SHA-384), RSA PKCS#1 v1.5 (2048–8192 bit, SHA-256 / 384 / 512) or Ed25519.
///
/// # Errors
/// [`AuthError`] naming the first structural or cryptographic defect.
pub fn verify_pkcs10_pem(pem: &[u8]) -> AuthResult<()> {
    let der_bytes = decode_csr_pem_first(pem)?;
    verify_pkcs10_der(&der_bytes).map(drop)
}

/// [`verify_pkcs10_pem`] over raw DER (`PodCertificateRequest.spec.stubPKCS10Request`):
/// strict structure + self-signature (proof of possession) check, returning the
/// verified `subjectPublicKey` bit-string contents (the same bytes as
/// [`crate::ParsedCertificate::subject_public_key`] of a certificate issued for
/// that key).
///
/// # Errors
/// [`AuthError`] naming the first structural or cryptographic defect.
pub fn verify_pkcs10_der(der_bytes: &[u8]) -> AuthResult<Vec<u8>> {
    let mut env = parse_pkcs10_envelope(der_bytes)?;
    parse_subject(env.subject)?;
    verify_envelope_signature(&mut env)?;
    Ok(env.public_key.to_vec())
}

/// Verifies the envelope's self-signature over `CertificationRequestInfo`
/// with its embedded key (the algorithm matrix of [`verify_pkcs10_pem`]).
fn verify_envelope_signature(env: &mut Pkcs10Envelope<'_>) -> AuthResult<()> {
    let curve = if env.key_oid == OID_ID_EC_PUBLIC_KEY {
        Some(env.key_alg_params.expect_tag(TAG_OID)?)
    } else {
        None
    };
    // Key parameters: the EC curve (read above) and nothing else; NULL (or
    // absent) for RSA; absent for Ed25519.
    expect_alg_params(&mut env.key_alg_params, env.key_oid == OID_RSA_ENCRYPTION)?;
    // Signature parameters: NULL (or absent) for RSA PKCS#1 v1.5, absent
    // for ECDSA / Ed25519.
    expect_alg_params(
        &mut env.sig_alg_params,
        env.sig_oid == OID_SHA256_WITH_RSA
            || env.sig_oid == OID_SHA384_WITH_RSA
            || env.sig_oid == OID_SHA512_WITH_RSA,
    )?;
    let algorithm: &'static dyn VerificationAlgorithm = match (env.key_oid, curve, env.sig_oid) {
        (k, Some(c), s) if k == OID_ID_EC_PUBLIC_KEY && c == OID_PRIME256V1 => {
            if s == OID_ECDSA_WITH_SHA256 {
                &ECDSA_P256_SHA256_ASN1
            } else if s == OID_ECDSA_WITH_SHA384 {
                &ECDSA_P256_SHA384_ASN1
            } else {
                return Err(unsupported_csr_algorithm());
            }
        }
        (k, Some(c), s) if k == OID_ID_EC_PUBLIC_KEY && c == OID_SECP384R1 => {
            if s == OID_ECDSA_WITH_SHA256 {
                &ECDSA_P384_SHA256_ASN1
            } else if s == OID_ECDSA_WITH_SHA384 {
                &ECDSA_P384_SHA384_ASN1
            } else {
                return Err(unsupported_csr_algorithm());
            }
        }
        (k, None, s) if k == OID_RSA_ENCRYPTION => {
            if s == OID_SHA256_WITH_RSA {
                &RSA_PKCS1_2048_8192_SHA256
            } else if s == OID_SHA384_WITH_RSA {
                &RSA_PKCS1_2048_8192_SHA384
            } else if s == OID_SHA512_WITH_RSA {
                &RSA_PKCS1_2048_8192_SHA512
            } else {
                return Err(unsupported_csr_algorithm());
            }
        }
        (k, None, s) if k == OID_ED25519 && s == OID_ED25519 => &ED25519,
        _ => return Err(unsupported_csr_algorithm()),
    };
    UnparsedPublicKey::new(algorithm, env.public_key)
        .verify(env.cri_raw, env.signature)
        .map_err(|_err| AuthError::invalid_certificate("CSR signature verification failed"))?;
    Ok(())
}

/// The remaining `AlgorithmIdentifier` parameters in `r`: absent, or (when
/// `null_allowed`) exactly one `NULL`; anything else is refused.
fn expect_alg_params(r: &mut DerReader<'_>, null_allowed: bool) -> AuthResult<()> {
    if !r.is_empty() {
        let (tag, body) = r.read_tlv()?;
        if !(null_allowed && tag == TAG_NULL && body.is_empty()) {
            return Err(AuthError::invalid_certificate(
                "unexpected CSR algorithm parameters",
            ));
        }
    }
    r.ensure_empty()
}

/// Every element of `bytes` is well-formed DER (definite minimal lengths,
/// low tag numbers, `NULL` empty, `BOOLEAN` one byte), recursing into
/// constructed elements at most `depth` levels.
fn validate_der_elements(bytes: &[u8], depth: u8) -> AuthResult<()> {
    if depth == 0 {
        return Err(AuthError::invalid_certificate(
            "CSR attribute DER nested too deeply",
        ));
    }
    let mut r = DerReader::new(bytes);
    while !r.is_empty() {
        let (tag, body) = r.read_tlv()?;
        if tag & 0x1F == 0x1F {
            return Err(AuthError::invalid_certificate(
                "high-tag-number DER form in CSR attribute",
            ));
        }
        if tag & 0x20 != 0 {
            validate_der_elements(body, depth - 1)?;
        } else if (tag == TAG_NULL && !body.is_empty()) || (tag == TAG_BOOLEAN && body.len() != 1) {
            return Err(AuthError::invalid_certificate(
                "malformed primitive DER in CSR attribute",
            ));
        }
    }
    Ok(())
}

/// Attempts to parse a single raw attribute TLV as a PKCS#10 `Attribute`
/// (`SEQUENCE { OID, SET OF RawValue, ... }` with a valid DER OID and at least
/// one DER element in the `SET`), mirroring Go `crypto/x509.parseCSRExtensions`
/// which skips attributes that do not unmarshal into `pkcs10Attribute`, ignores
/// trailing elements/bytes inside the attribute `SEQUENCE` (Go `encoding/asn1`
/// struct decoding), and inspects only `attr.Values[0]`. Returns
/// `(oid, first_value_raw)`.
fn parse_pkcs10_attribute(tag: u8, attr: &[u8]) -> Option<(&[u8], &[u8])> {
    if tag != TAG_SEQUENCE {
        return None;
    }
    let mut ar = DerReader::new(attr);
    let oid = ar.expect_tag(TAG_OID).ok()?;
    let values = ar.expect_tag(TAG_SET).ok()?;
    // Trailing fields/bytes after `values` inside the attribute `SEQUENCE` are
    // intentionally ignored to match Go `encoding/asn1` struct unmarshaling.
    der::validate_der_oid(oid, "CSR attribute OID").ok()?;
    let mut vr = DerReader::new(values);
    let (_, _, first_value_raw) = vr.read_tlv_with_raw().ok()?;
    while !vr.is_empty() {
        vr.read_tlv().ok()?;
    }
    Some((oid, first_value_raw))
}

/// Structural validation of the PKCS#10 `attributes` (`[0] SET OF
/// Attribute`): top-level entries must be valid DER TLVs (matching Go's
/// `[]asn1.RawValue` unmarshal of `RawAttributes`), unrecognized or malformed
/// individual attributes are skipped (matching Go `crypto/x509.parseCSRExtensions`),
/// and every `extensionRequest` attribute's first `SET` value (`Values[0]`) is
/// strictly decoded as `[]pkix.Extension` (see [`parse_csr_extension`]). Like
/// Go `crypto/x509.parseCSRExtensions`, an extension OID requested twice
/// (within one or across several `extensionRequest` attributes) fails the
/// whole request.
///
/// `extnValue` handling dispatches on the OID exactly like Go 1.26.11
/// `ParseCertificateRequest` (`x509.go`, the `for _, extension := range
/// out.Extensions` loop): `subjectAltName` is decoded as `GeneralNames`
/// (Go `parseSANExtension`) and any decode failure rejects the request; every
/// other OID is kept as opaque `OCTET STRING` bytes and never inspected, so
/// non-DER or high-tag-number payloads under unknown OIDs are accepted.
fn validate_attributes(body: &[u8]) -> AuthResult<()> {
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut san_dns: Vec<String> = Vec::new();
    let mut san_ips: Vec<IpAddr> = Vec::new();
    let mut r = DerReader::new(body);
    while !r.is_empty() {
        let (tag, attr) = r.read_tlv()?;
        let Some((oid, first_value_raw)) = parse_pkcs10_attribute(tag, attr) else {
            continue;
        };
        if oid != OID_EXTENSION_REQUEST {
            continue;
        }
        let mut er = csr_extension_list(first_value_raw)?;
        while !er.is_empty() {
            let (ext_oid, value) = parse_csr_extension(er.expect_tag(TAG_SEQUENCE)?)?;
            if seen.contains(&ext_oid) {
                return Err(AuthError::invalid_certificate(
                    "certificate request contains duplicate requested extensions",
                ));
            }
            seen.push(ext_oid);
            if ext_oid == OID_SUBJECT_ALT_NAME {
                der::parse_san_pub(value, &mut san_dns, &mut san_ips)?;
                san_dns.clear();
                san_ips.clear();
            }
        }
    }
    Ok(())
}

/// Reader over the `Extension` elements of an `extensionRequest` `Values[0]`
/// (`SEQUENCE OF Extension`), as Go `asn1.Unmarshal(Values[0].FullBytes,
/// &[]pkix.Extension)`.
fn csr_extension_list(first_value_raw: &[u8]) -> AuthResult<DerReader<'_>> {
    let mut vr = DerReader::new(first_value_raw);
    let exts = vr.expect_tag(TAG_SEQUENCE)?;
    vr.ensure_empty()?;
    Ok(DerReader::new(exts))
}

/// Decodes one `Extension` `SEQUENCE` body as Go `encoding/asn1` decodes
/// `pkix.Extension`: `Id` (valid DER OID), optional `Critical` (`BOOLEAN`
/// whose single octet is `0x00` or `0xff`), then `Value` (`OCTET STRING`).
/// Anything after `Value` inside the `SEQUENCE` is ignored, as Go struct
/// decoding allows extra bytes at the end of a `SEQUENCE`. Returns
/// `(oid, value)`.
fn parse_csr_extension(ext: &[u8]) -> AuthResult<(&[u8], &[u8])> {
    let mut xr = DerReader::new(ext);
    let oid = xr.expect_tag(TAG_OID)?;
    der::validate_der_oid(oid, "CSR extension OID")?;
    if xr.peek_tag() == Some(TAG_BOOLEAN) {
        let critical = xr.expect_tag(TAG_BOOLEAN)?;
        if critical != [0x00] && critical != [0xFF] {
            return Err(AuthError::invalid_certificate(
                "invalid BOOLEAN in CSR extension critical flag",
            ));
        }
    }
    let value = xr.expect_tag(TAG_OCTET_STRING)?;
    Ok((oid, value))
}

#[cold]
#[inline(never)]
fn unsupported_csr_algorithm() -> AuthError {
    AuthError::invalid_certificate("unsupported CSR public key / signature algorithm")
}

fn parse_subject(body: &[u8]) -> AuthResult<(Option<String>, Vec<String>)> {
    parse_subject_fields(body, false, &mut SubjectAttributes::default())
}

/// `(CN, O values)` of a request subject `Name` body; the other standard
/// attributes land in `attrs`. Every attribute value, `CN` and `O`
/// included, is read as Go reads a request's
/// ([`der::decode_request_value`]): string values decoded (`NumericString`
/// too), valid non-string values skipped (a non-string `CN` is no `CN`),
/// and a value Go refuses fails the whole request.
fn parse_subject_fields(
    body: &[u8],
    allow_multiple_cn: bool,
    attrs: &mut SubjectAttributes,
) -> AuthResult<(Option<String>, Vec<String>)> {
    let mut r = DerReader::new(body);
    let mut cn = None;
    let mut orgs = Vec::new();
    while !r.is_empty() {
        let set = r.expect_tag(TAG_SET)?;
        let mut sr = DerReader::new(set);
        while !sr.is_empty() {
            let atv = sr.expect_tag(TAG_SEQUENCE)?;
            let mut ar = DerReader::new(atv);
            let oid = ar.expect_tag(TAG_OID)?;
            // Go `parseName` (`parser.go:225-233`): every attribute type is a
            // valid OID, known or not.
            der::validate_der_oid(oid, "CSR subject attribute type")?;
            let (tag, value) = ar.read_tlv()?;
            ar.ensure_empty()?;
            if oid == OID_COMMON_NAME || oid == OID_ORGANIZATION {
                let Some(text) = der::decode_request_value(tag, value)? else {
                    continue;
                };
                if oid == OID_COMMON_NAME {
                    if !allow_multiple_cn && cn.is_some() {
                        return Err(AuthError::invalid_certificate(
                            "CSR subject carries more than one CN",
                        ));
                    }
                    cn = Some(text);
                } else {
                    orgs.push(text);
                }
            } else {
                der::collect_request_attribute(oid, tag, value, attrs)?;
            }
        }
    }
    Ok((cn, orgs))
}

fn parse_attributes(body: &[u8], out: &mut ParsedCsr) -> AuthResult<()> {
    let mut r = DerReader::new(body);
    while !r.is_empty() {
        let (tag, attr) = r.read_tlv()?;
        let Some((oid, first_value_raw)) = parse_pkcs10_attribute(tag, attr) else {
            continue;
        };
        if oid != OID_EXTENSION_REQUEST {
            continue;
        }
        let mut er = csr_extension_list(first_value_raw)?;
        while !er.is_empty() {
            let (ext_oid, value) = parse_csr_extension(er.expect_tag(TAG_SEQUENCE)?)?;
            if ext_oid == OID_SUBJECT_ALT_NAME {
                out.has_other_sans |= der::parse_san_names_pub(
                    value,
                    &mut der::SanNames {
                        dns_names: &mut out.dns_names,
                        ip_addresses: &mut out.ip_addresses,
                        email_addresses: &mut out.email_addresses,
                        uris: &mut out.uris,
                    },
                )?;
            } else if ext_oid == OID_BASIC_CONSTRAINTS {
                out.requests_ca |= basic_constraints_is_ca(value)?;
            }
        }
    }
    Ok(())
}

/// A DER `BasicConstraints` extension (`cA = is_ca`), e.g. for
/// [`generate_csr_with_extensions`].
#[must_use]
pub fn basic_constraints_extension(is_ca: bool) -> Vec<u8> {
    let body = if is_ca {
        der::encode_sequence(&der::encode_boolean(true))
    } else {
        der::encode_sequence(&[])
    };
    der::encode_extension(OID_BASIC_CONSTRAINTS, true, &body)
}

/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, ... }`.
fn basic_constraints_is_ca(value: &[u8]) -> AuthResult<bool> {
    let mut r = DerReader::new(value);
    let body = r.expect_tag(TAG_SEQUENCE)?;
    r.ensure_empty()?;
    let mut br = DerReader::new(body);
    if br.peek_tag() == Some(TAG_BOOLEAN) {
        let b = br.expect_tag(TAG_BOOLEAN)?;
        return Ok(b.iter().any(|&x| x != 0));
    }
    Ok(false)
}

/// Requested `spec.usages` of a CSR (upstream `KeyUsage` strings).
pub mod usages {
    /// `digital signature`.
    pub const DIGITAL_SIGNATURE: &str = "digital signature";
    /// `key encipherment`.
    pub const KEY_ENCIPHERMENT: &str = "key encipherment";
    /// `client auth`.
    pub const CLIENT_AUTH: &str = "client auth";
    /// `server auth`.
    pub const SERVER_AUTH: &str = "server auth";
}

/// Upstream `IsKubeletClientCSR` (`ValidateKubeletClientCSR`): `O` is exactly
/// `[system:nodes]`, `CN` starts with `system:node:`, no SANs, and the usages
/// are `client auth` plus `digital signature` (and optionally `key
/// encipherment`). Returns the node name on success.
///
/// # Errors
/// A human-readable reason the request is not a kubelet client CSR.
pub fn validate_kubelet_client_csr<'a>(
    csr: &'a ParsedCsr,
    requested_usages: &[String],
) -> Result<&'a str, String> {
    let node = node_name_of(csr)?;
    if csr.requests_ca {
        return Err("kubelet client certificates must not request BasicConstraints cA".to_owned());
    }
    if !csr.dns_names.is_empty() || !csr.ip_addresses.is_empty() || csr.has_other_sans {
        return Err("kubelet client certificates must not carry subjectAltNames".to_owned());
    }
    let allowed = [
        usages::DIGITAL_SIGNATURE,
        usages::KEY_ENCIPHERMENT,
        usages::CLIENT_AUTH,
    ];
    check_usages(
        requested_usages,
        &allowed,
        &[usages::CLIENT_AUTH, usages::DIGITAL_SIGNATURE],
    )?;
    Ok(node)
}

/// Upstream `IsKubeletServingCSR`: `O` is exactly `[system:nodes]`, `CN`
/// starts with `system:node:`, at least one DNS or IP SAN and no other SAN
/// type, and usages `server auth` + `digital signature` (optionally `key
/// encipherment`). Returns the node name on success.
///
/// # Errors
/// A human-readable reason the request is not a kubelet serving CSR.
pub fn validate_kubelet_serving_csr<'a>(
    csr: &'a ParsedCsr,
    requested_usages: &[String],
) -> Result<&'a str, String> {
    let node = node_name_of(csr)?;
    if csr.requests_ca {
        return Err("kubelet serving certificates must not request BasicConstraints cA".to_owned());
    }
    if csr.has_other_sans {
        return Err("kubelet serving certificates may only carry DNS and IP SANs".to_owned());
    }
    if csr.dns_names.is_empty() && csr.ip_addresses.is_empty() {
        return Err("kubelet serving certificates require a DNS or IP SAN".to_owned());
    }
    let allowed = [
        usages::DIGITAL_SIGNATURE,
        usages::KEY_ENCIPHERMENT,
        usages::SERVER_AUTH,
    ];
    check_usages(
        requested_usages,
        &allowed,
        &[usages::SERVER_AUTH, usages::DIGITAL_SIGNATURE],
    )?;
    Ok(node)
}

fn node_name_of(csr: &ParsedCsr) -> Result<&str, String> {
    if csr.subject_orgs.len() != 1
        || csr.subject_orgs.first().map(String::as_str) != Some(NODES_GROUP)
    {
        return Err(format!(
            "subject organization must be exactly [{NODES_GROUP}]"
        ));
    }
    let cn = csr.subject_cn.as_deref().unwrap_or_default();
    match cn.strip_prefix(NODE_CN_PREFIX) {
        Some(node) if !node.is_empty() => Ok(node),
        _ => Err(format!(
            "subject common name must start with {NODE_CN_PREFIX:?}"
        )),
    }
}

fn check_usages(requested: &[String], allowed: &[&str], required: &[&str]) -> Result<(), String> {
    if let Some(bad) = requested.iter().find(|u| !allowed.contains(&u.as_str())) {
        return Err(format!("usage {bad:?} is not allowed"));
    }
    if let Some(missing) = required.iter().find(|r| !requested.iter().any(|u| u == *r)) {
        return Err(format!("usage {missing:?} is required"));
    }
    Ok(())
}

/// `ip` with an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) unmapped to
/// `a.b.c.d`, so one address has exactly one form in every comparison.
#[must_use]
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// `true` when `name` is a valid DNS name of exact labels: 1–253 bytes,
/// labels of 1–63 ASCII letters / digits / `-`, never starting or ending
/// with `-` — so never a wildcard (`*`) or any other pattern.
#[must_use]
pub fn is_exact_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::ca::{CaBootstrapConfig, ClusterCa, LeafCertSpec};

    use crate::clock::SystemClock;

    #[test]
    fn canonical_ips_and_exact_dns_names() {
        let v4: IpAddr = "10.0.0.7".parse().unwrap();
        assert_eq!(canonical_ip("::ffff:10.0.0.7".parse().unwrap()), v4);
        assert_eq!(canonical_ip(v4), v4);
        let v6: IpAddr = "fd00::7".parse().unwrap();
        assert_eq!(canonical_ip(v6), v6);
        assert!(canonical_ip("::ffff:0.0.0.0".parse().unwrap()).is_unspecified());
        for good in ["node-a", "node-a.example.com", "a", "x1-2"] {
            assert!(is_exact_dns_name(good), "{good}");
        }
        for bad in [
            "",
            "*",
            "*.example.com",
            "a..b",
            "-a",
            "a-",
            "a_b",
            "a b",
            "é",
        ] {
            assert!(!is_exact_dns_name(bad), "{bad:?}");
        }
        assert!(!is_exact_dns_name(&"a".repeat(64)));
    }

    fn client_usages() -> Vec<String> {
        vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ]
    }

    #[test]
    fn generated_serving_csr_carries_exact_sans_and_validates_as_kubelet_serving() {
        let ips = [
            IpAddr::from([10, 0, 0, 7]),
            "fd00::7".parse::<IpAddr>().unwrap(),
        ];
        let g = generate_node_serving_csr("node-a", &["node-a".to_owned()], &ips).unwrap();
        let p = parse_csr_pem(g.csr_pem.as_bytes()).unwrap();
        assert_eq!(p.subject_cn.as_deref(), Some("system:node:node-a"));
        assert_eq!(p.subject_orgs, vec!["system:nodes".to_owned()]);
        assert_eq!(p.dns_names, vec!["node-a".to_owned()]);
        assert_eq!(p.ip_addresses, ips.to_vec());
        assert!(!p.has_other_sans && !p.requests_ca);
        assert_eq!(p.public_key, g.public_key);
        let serving = vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::SERVER_AUTH.to_owned(),
        ];
        assert_eq!(validate_kubelet_serving_csr(&p, &serving), Ok("node-a"));
        // A serving request is never a client request (it carries SANs).
        assert!(validate_kubelet_client_csr(&p, &client_usages()).is_err());
        // No SAN / empty or non-ASCII DNS names / no node name are refused.
        assert!(generate_node_serving_csr("node-a", &[], &[]).is_err());
        assert!(generate_node_serving_csr("node-a", &[String::new()], &ips).is_err());
        assert!(generate_node_serving_csr("node-a", &["nöde".to_owned()], &[]).is_err());
        assert!(generate_node_serving_csr("", &[], &ips).is_err());
    }

    #[test]
    fn generated_csr_roundtrips_and_validates_as_kubelet_client() {
        let g = generate_node_client_csr("node-a").unwrap();
        let p = parse_csr_pem(g.csr_pem.as_bytes()).unwrap();
        assert_eq!(p.subject_cn.as_deref(), Some("system:node:node-a"));
        assert_eq!(p.subject_orgs, vec!["system:nodes".to_owned()]);
        assert_eq!(p.public_key, g.public_key);
        assert_eq!(
            validate_kubelet_client_csr(&p, &client_usages()),
            Ok("node-a")
        );
        assert!(validate_kubelet_serving_csr(&p, &client_usages()).is_err());
    }

    #[test]
    fn tampered_csr_fails_signature_verification() {
        let g = generate_node_client_csr("node-a").unwrap();
        let mut der = der::decode_pem_all(&g.csr_pem, CSR_PEM_LABEL)
            .unwrap()
            .remove(0);
        // Flip one byte inside the CN ("node-a" -> "node-b").
        let pos = der.windows(6).position(|w| w == b"node-a").unwrap();
        der[pos + 5] = b'b';
        let err = parse_csr_der(&der).unwrap_err();
        assert!(err.to_string().contains("signature"), "{err}");
    }

    #[test]
    fn client_validation_rejects_wrong_org_cn_and_usages() {
        let g = generate_csr("system:node:x", &["system:masters".to_owned()]).unwrap();
        let p = parse_csr_pem(g.csr_pem.as_bytes()).unwrap();
        assert!(validate_kubelet_client_csr(&p, &client_usages()).is_err());
        let g = generate_csr("admin", &["system:nodes".to_owned()]).unwrap();
        let p = parse_csr_pem(g.csr_pem.as_bytes()).unwrap();
        assert!(validate_kubelet_client_csr(&p, &client_usages()).is_err());
        let g = generate_node_client_csr("x").unwrap();
        let p = parse_csr_pem(g.csr_pem.as_bytes()).unwrap();
        let bad = vec![
            usages::SERVER_AUTH.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ];
        assert!(validate_kubelet_client_csr(&p, &bad).is_err());
        assert!(validate_kubelet_client_csr(&p, &[usages::CLIENT_AUTH.to_owned()]).is_err());
    }

    #[test]
    fn ca_signs_csr_public_key_with_time_ordered_serials() {
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let g = generate_node_client_csr("node-a").unwrap();
        let p = parse_csr_pem(g.csr_pem.as_bytes()).unwrap();
        let spec = LeafCertSpec::client("system:node:node-a", vec!["system:nodes".to_owned()])
            .with_validity_secs(600);
        let a = ca
            .sign_public_key(&spec, &p.public_key, &SystemClock)
            .unwrap();
        let b = ca
            .sign_public_key(&spec, &p.public_key, &SystemClock)
            .unwrap();
        let pa = crate::der::parse_certificate(&a.cert_der).unwrap();
        let pb = crate::der::parse_certificate(&b.cert_der).unwrap();
        assert_eq!(pa.subject_public_key, p.public_key);
        assert_eq!(pa.subject_cn.as_deref(), Some("system:node:node-a"));
        assert!(pa.has_client_auth_eku());
        assert_eq!(pa.serial.len(), 16);
        assert!(pb.serial > pa.serial, "serials must be time ordered");
        assert!(pa.not_after_unix - pa.not_before_unix <= 600 + 300);
    }

    #[test]
    fn rejects_ca_basic_constraints_requests() {
        let ca_ext = basic_constraints_extension(true);
        let g = generate_csr_with_extensions(
            "system:node:x",
            &["system:nodes".to_owned()],
            core::slice::from_ref(&ca_ext),
        )
        .unwrap();
        verify_pkcs10_pem(g.csr_pem.as_bytes()).unwrap();
        let p = parse_csr_pem(g.csr_pem.as_bytes()).unwrap();
        assert!(p.requests_ca);
        let err = validate_kubelet_client_csr(&p, &client_usages()).unwrap_err();
        assert!(err.contains("cA"), "{err}");
        let serving = vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::SERVER_AUTH.to_owned(),
        ];
        assert!(validate_kubelet_serving_csr(&p, &serving).is_err());
        // A non-CA BasicConstraints is fine.
        let g = generate_csr_with_extensions(
            "system:node:x",
            &["system:nodes".to_owned()],
            &[basic_constraints_extension(false)],
        )
        .unwrap();
        let p = parse_csr_pem(g.csr_pem.as_bytes()).unwrap();
        assert!(!p.requests_ca);
        assert_eq!(validate_kubelet_client_csr(&p, &client_usages()), Ok("x"));
    }

    #[test]
    fn generic_pkcs10_verification_rejects_tampering_and_garbage() {
        let g = generate_node_client_csr("node-a").unwrap();
        verify_pkcs10_pem(g.csr_pem.as_bytes()).unwrap();
        let mut der = der::decode_pem_all(&g.csr_pem, CSR_PEM_LABEL)
            .unwrap()
            .remove(0);
        let pos = der.windows(6).position(|w| w == b"node-a").unwrap();
        der[pos + 5] = b'b';
        let tampered = der::encode_pem(CSR_PEM_LABEL, &der);
        assert!(verify_pkcs10_pem(tampered.as_bytes()).is_err());
        assert!(verify_pkcs10_pem(b"not pem").is_err());
        let junk = der::encode_pem(CSR_PEM_LABEL, &[0x30, 0x03, 0x02, 0x01, 0x00]);
        assert!(verify_pkcs10_pem(junk.as_bytes()).is_err());
    }

    /// Rebuilds a CSR from its signed `CertificationRequestInfo`, a
    /// (possibly altered) signature `AlgorithmIdentifier` body and the
    /// original signature.
    fn rebuild(der_bytes: &[u8], sig_alg_body: &[u8]) -> String {
        let mut outer = DerReader::new(der_bytes);
        let body = outer.expect_tag(TAG_SEQUENCE).unwrap();
        let mut r = DerReader::new(body);
        let (_, cri_raw) = r.expect_tag_with_raw(TAG_SEQUENCE).unwrap();
        let _alg = r.expect_tag(TAG_SEQUENCE).unwrap();
        let (_, _, sig_raw) = r.read_tlv_with_raw().unwrap();
        let mut inner = cri_raw.to_vec();
        inner.extend_from_slice(&der::encode_sequence(sig_alg_body));
        inner.extend_from_slice(sig_raw);
        der::encode_pem(CSR_PEM_LABEL, &der::encode_sequence(&inner))
    }

    /// P2-4: nested DER inside attributes (here a correctly SIGNED
    /// extension whose `extnValue` is truncated DER) and algorithm
    /// parameters is validated before a request is accepted.
    #[test]
    fn rejects_malformed_nested_attribute_and_algorithm_der() {
        let orgs = ["system:nodes".to_owned()];
        // Go 1.26.11 `ParseCertificateRequest` never inspects the `extnValue`
        // of an unknown OID: well-formed or not, it is opaque.
        for value in [
            &der::encode_sequence(&[])[..],
            &[0x30, 0x05, 0x02, 0x01][..],       // truncated
            &[0x30, 0x03, 0x05, 0x01, 0x00][..], // NULL with a body
            &[0x30, 0x00, 0x30, 0x00][..],       // two elements
            &[0x30, 0x80, 0x00, 0x00][..],       // indefinite length
        ] {
            let ext = der::encode_extension(&[0x2A, 0x03, 0x04], false, value);
            let g = generate_csr_with_extensions("system:node:x", &orgs, &[ext]).unwrap();
            verify_pkcs10_pem(g.csr_pem.as_bytes()).unwrap();
            parse_csr_pem(g.csr_pem.as_bytes()).unwrap();
        }
        // A `subjectAltName` value is decoded (Go `parseSANExtension`).
        for bad_value in [
            &[0x30, 0x05, 0x02, 0x01][..], // truncated
            &[0x30, 0x80, 0x00, 0x00][..], // indefinite length
        ] {
            let bad_ext = der::encode_extension(OID_SUBJECT_ALT_NAME, false, bad_value);
            let g = generate_csr_with_extensions("system:node:x", &orgs, &[bad_ext]).unwrap();
            assert!(
                verify_pkcs10_pem(g.csr_pem.as_bytes()).is_err(),
                "{bad_value:?}"
            );
            assert!(
                parse_csr_pem(g.csr_pem.as_bytes()).is_err(),
                "{bad_value:?}"
            );
        }
        // Signature AlgorithmIdentifier parameters are outside the signed
        // bytes: ECDSA must carry none.
        let g = generate_node_client_csr("node-a").unwrap();
        let der_bytes = der::decode_pem_all(&g.csr_pem, CSR_PEM_LABEL)
            .unwrap()
            .remove(0);
        let alg_oid = der::encode_tlv(TAG_OID, OID_ECDSA_WITH_SHA256);
        let same = rebuild(&der_bytes, &alg_oid);
        verify_pkcs10_pem(same.as_bytes()).unwrap();
        parse_csr_pem(same.as_bytes()).unwrap();
        for params in [&[0x05, 0x00][..], &[0x30, 0x03, 0x02, 0x01][..]] {
            let mut body = alg_oid.clone();
            body.extend_from_slice(params);
            let pem = rebuild(&der_bytes, &body);
            assert!(verify_pkcs10_pem(pem.as_bytes()).is_err(), "{params:?}");
            assert!(parse_csr_pem(pem.as_bytes()).is_err(), "{params:?}");
        }
    }

    #[test]
    fn rejects_garbage_and_multiple_blocks() {
        assert!(parse_csr_pem(b"not pem").is_err());
        let g = generate_node_client_csr("n").unwrap();
        let two = format!("{}{}", g.csr_pem, g.csr_pem);
        assert!(parse_csr_pem(two.as_bytes()).is_err());
        assert!(parse_csr_der(&[0x30, 0x00]).is_err());
    }

    #[test]
    fn parse_csr_subject_handles_any_algorithm_and_multiple_orgs() {
        // Standard ECDSA CSR with multiple organizations.
        let g = generate_csr(
            "alice",
            &["developers".to_owned(), "system:masters".to_owned()],
        )
        .unwrap();
        let subj = parse_csr_subject_pem(g.csr_pem.as_bytes()).unwrap();
        assert_eq!(subj.common_name.as_deref(), Some("alice"));
        assert_eq!(subj.organizations, vec!["developers", "system:masters"]);

        // Synthetic Ed25519 CSR without CN (mirrors upstream subjectrestriction_test.go).
        let org_atv = der::encode_sequence(
            &[
                der::encode_oid(OID_ORGANIZATION),
                der::encode_tlv(der::TAG_UTF8_STRING, b"system:masters"),
            ]
            .concat(),
        );
        let subject_der = der::encode_sequence(&der::encode_set(&org_atv));
        let spki = der::encode_sequence(
            &[
                der::encode_sequence(&der::encode_oid(OID_ED25519)),
                der::encode_bit_string(&[0x42; 32], 0),
            ]
            .concat(),
        );
        let cri = der::encode_sequence(
            &[
                der::encode_integer_unsigned(&[0]),
                subject_der,
                spki,
                der::encode_tlv(TAG_CTX_CONSTRUCTED_0, &[]),
            ]
            .concat(),
        );
        let csr_der = der::encode_sequence(
            &[
                cri,
                der::encode_sequence(&der::encode_oid(OID_ED25519)),
                der::encode_bit_string(&[0x11; 64], 0),
            ]
            .concat(),
        );
        let ed_pem = der::encode_pem(CSR_PEM_LABEL, &csr_der);
        let ed_subj = parse_csr_subject_pem(ed_pem.as_bytes()).unwrap();
        assert_eq!(ed_subj.common_name, None);
        assert_eq!(ed_subj.organizations, vec!["system:masters"]);

        // Non-CSR PEM and garbage are rejected with upstream message.
        let wrong_label = der::encode_pem("CERTIFICATE", &csr_der);
        let err = parse_csr_subject_pem(wrong_label.as_bytes()).unwrap_err();
        assert_eq!(err.message(), "PEM block type must be CERTIFICATE REQUEST");
        let err2 = parse_csr_subject_pem(b"this is not a CSR").unwrap_err();
        assert_eq!(err2.message(), "PEM block type must be CERTIFICATE REQUEST");
        assert!(parse_csr_subject_der(&[0x30, 0x00]).is_err());
    }

    fn sign_custom_org_csr(cn: &str, org_tag: u8, org_bytes: &[u8]) -> String {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_key = kp.public_key().as_ref();

        let org_atv = der::encode_sequence(
            &[
                der::encode_oid(OID_ORGANIZATION),
                der::encode_tlv(org_tag, org_bytes),
            ]
            .concat(),
        );
        let cn_atv = der::encode_sequence(
            &[
                der::encode_oid(OID_COMMON_NAME),
                der::encode_utf8_string(cn),
            ]
            .concat(),
        );
        let subject_der =
            der::encode_sequence(&[der::encode_set(&org_atv), der::encode_set(&cn_atv)].concat());
        let spki = der::encode_ec_p256_spki(pub_key).unwrap();
        let cri = der::encode_sequence(
            &[
                der::encode_integer_unsigned(&[0]),
                subject_der,
                spki,
                der::encode_tlv(TAG_CTX_CONSTRUCTED_0, &[]),
            ]
            .concat(),
        );
        let sig = kp.sign(&rng, &cri).unwrap();
        let csr_der = der::encode_sequence(
            &[
                cri,
                der::encode_ecdsa_sha256_alg_id(),
                der::encode_bit_string(sig.as_ref(), 0),
            ]
            .concat(),
        );
        der::encode_pem(CSR_PEM_LABEL, &csr_der)
    }

    #[test]
    fn csr_decodes_bmpstring_nul_teletex_latin1_printable_ampersand_and_first_pem() {
        // 1. BMPString with trailing U+0000 terminator -> stripped to "system:masters".
        let mut bmp = Vec::new();
        for ch in "system:masters".encode_utf16() {
            bmp.extend_from_slice(&ch.to_be_bytes());
        }
        bmp.extend_from_slice(&[0x00, 0x00]);
        let bmp_pem = sign_custom_org_csr("alice", der::TAG_BMP_STRING, &bmp);
        verify_pkcs10_pem(bmp_pem.as_bytes()).unwrap();
        let subj = parse_csr_subject_pem(bmp_pem.as_bytes()).unwrap();
        assert_eq!(subj.organizations, vec!["system:masters"]);

        // 2. TeletexString with Latin-1 byte 0xE9 ("Café").
        let t61_pem = sign_custom_org_csr("alice", der::TAG_TELETEX_STRING, b"Caf\xe9");
        verify_pkcs10_pem(t61_pem.as_bytes()).unwrap();
        let subj = parse_csr_subject_pem(t61_pem.as_bytes()).unwrap();
        assert_eq!(subj.organizations, vec!["Caf\u{00E9}"]);

        // 3. PrintableString with '&' ("R&D").
        let prt_pem = sign_custom_org_csr("alice", der::TAG_PRINTABLE_STRING, b"R&D");
        verify_pkcs10_pem(prt_pem.as_bytes()).unwrap();
        let subj = parse_csr_subject_pem(prt_pem.as_bytes()).unwrap();
        assert_eq!(subj.organizations, vec!["R&D"]);

        // 4. First PEM block selection ignores trailing second CSR and non-UTF-8 trailer.
        let mut combined = prt_pem.as_bytes().to_vec();
        combined.extend_from_slice(bmp_pem.as_bytes());
        combined.extend_from_slice(&[0xFF, 0xFE]);
        verify_pkcs10_pem(&combined).unwrap();
        let subj = parse_csr_subject_pem(&combined).unwrap();
        assert_eq!(subj.organizations, vec!["R&D"]);

        // First block wrong type followed by a CSR is rejected with upstream message.
        let mut wrong_first = der::encode_pem("CERTIFICATE", &[0x30, 0x00]).into_bytes();
        wrong_first.extend_from_slice(prt_pem.as_bytes());
        assert_eq!(
            parse_csr_subject_pem(&wrong_first).unwrap_err().message(),
            "PEM block type must be CERTIFICATE REQUEST"
        );
        assert_eq!(
            verify_pkcs10_pem(&wrong_first).unwrap_err().message(),
            "PEM block type must be CERTIFICATE REQUEST"
        );
    }

    #[test]
    fn parse_csr_subject_der_rejects_malformed_envelopes() {
        let valid_subject = der::encode_name("alice", &["devs".to_owned()]);
        let valid_spki = der::encode_sequence(
            &[
                der::encode_sequence(&der::encode_oid(OID_ED25519)),
                der::encode_bit_string(&[0x42; 32], 0),
            ]
            .concat(),
        );
        let valid_sig_alg = der::encode_sequence(&der::encode_oid(OID_ED25519));
        let valid_sig_bits = der::encode_bit_string(&[0x11; 64], 0);
        let mk_csr = |spki: &[u8], sig_alg: &[u8], sig_bits: &[u8]| {
            let cri = der::encode_sequence(
                &[
                    der::encode_integer_unsigned(&[0]),
                    valid_subject.clone(),
                    spki.to_vec(),
                    der::encode_tlv(TAG_CTX_CONSTRUCTED_0, &[]),
                ]
                .concat(),
            );
            der::encode_sequence(&[cri, sig_alg.to_vec(), sig_bits.to_vec()].concat())
        };

        // Empty SPKI SEQUENCE {}
        assert!(
            parse_csr_subject_der(&mk_csr(
                &der::encode_sequence(&[]),
                &valid_sig_alg,
                &valid_sig_bits
            ))
            .is_err()
        );
        // Empty signatureAlgorithm SEQUENCE {}
        assert!(
            parse_csr_subject_der(&mk_csr(
                &valid_spki,
                &der::encode_sequence(&[]),
                &valid_sig_bits
            ))
            .is_err()
        );
        // Empty signature BIT STRING
        assert!(
            parse_csr_subject_der(&mk_csr(
                &valid_spki,
                &valid_sig_alg,
                &der::encode_tlv(TAG_BIT_STRING, &[])
            ))
            .is_err()
        );
        // Non-zero unused bits in signature BIT STRING
        assert!(
            parse_csr_subject_der(&mk_csr(
                &valid_spki,
                &valid_sig_alg,
                &der::encode_bit_string(&[0x11; 64], 1)
            ))
            .is_err()
        );
    }

    #[test]
    fn parse_pkcs10_envelope_rejects_invalid_base128_oids() {
        let valid_subject = der::encode_name("alice", &["devs".to_owned()]);
        let valid_spki = der::encode_sequence(
            &[
                der::encode_sequence(&der::encode_oid(OID_ED25519)),
                der::encode_bit_string(&[0x42; 32], 0),
            ]
            .concat(),
        );
        let valid_sig_alg = der::encode_sequence(&der::encode_oid(OID_ED25519));
        let valid_sig_bits = der::encode_bit_string(&[0x11; 64], 0);
        let mk_csr = |spki: &[u8], sig_alg: &[u8]| {
            let cri = der::encode_sequence(
                &[
                    der::encode_integer_unsigned(&[0]),
                    valid_subject.clone(),
                    spki.to_vec(),
                    der::encode_tlv(TAG_CTX_CONSTRUCTED_0, &[]),
                ]
                .concat(),
            );
            der::encode_sequence(&[cri, sig_alg.to_vec(), valid_sig_bits.clone()].concat())
        };
        let mk_spki = |oid: &[u8]| {
            der::encode_sequence(
                &[
                    der::encode_sequence(&der::encode_oid(oid)),
                    der::encode_bit_string(&[0x42; 32], 0),
                ]
                .concat(),
            )
        };

        // Unterminated base-128 component (`last_byte & 0x80 != 0`),
        // non-minimal leading `0x80` subidentifier bytes, and components
        // exceeding `i32::MAX` are rejected in BOTH signatureAlgorithm and
        // public-key AlgorithmIdentifier OIDs.
        for bad_oid in [
            &[0x80][..],
            &[0x2B, 0x85][..],
            &[0x80, 0x2B][..],
            &[0x2B, 0x80, 0x01][..],
            &[0x2A, 0x88, 0x80, 0x80, 0x80, 0x00][..],
            &[0x2A, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00][..],
        ] {
            let bad_sig_alg = der::encode_sequence(&der::encode_oid(bad_oid));
            assert!(
                parse_csr_subject_der(&mk_csr(&valid_spki, &bad_sig_alg)).is_err(),
                "expected invalid signature OID {bad_oid:02x?} to fail"
            );
            let bad_spki = mk_spki(bad_oid);
            assert!(
                parse_csr_subject_der(&mk_csr(&bad_spki, &valid_sig_alg)).is_err(),
                "expected invalid public-key OID {bad_oid:02x?} to fail"
            );
        }

        // Valid multi-byte base-128 OID with an interior 0x80 continuation byte
        // (`1.2.98305` = `0x2A, 0x86, 0x80, 0x01`) is accepted.
        let valid_multibyte_oid = &[0x2A, 0x86, 0x80, 0x01][..];
        let subj = parse_csr_subject_der(&mk_csr(
            &mk_spki(valid_multibyte_oid),
            &der::encode_sequence(&der::encode_oid(valid_multibyte_oid)),
        ))
        .unwrap();
        assert_eq!(subj.organizations, vec!["devs"]);
    }

    fn set_nonzero_unused_padding_bit(pem: &str) -> Option<String> {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let end_marker = "-----END ";
        let end_pos = pem.find(end_marker)?;
        let mut bytes = pem.as_bytes().to_vec();
        let mut idx = end_pos;
        while idx > 0 && matches!(bytes[idx - 1], b'\n' | b'\r' | b' ' | b'\t') {
            idx -= 1;
        }
        let mut pad_count = 0usize;
        while idx > 0 && bytes[idx - 1] == b'=' {
            idx -= 1;
            pad_count += 1;
        }
        if pad_count == 0 || idx == 0 {
            return None;
        }
        let ch = bytes[idx - 1];
        let pos = ALPHABET.iter().position(|&c| c == ch)?;
        // Flip the least-significant bit of the final symbol, which lies in
        // the unused trailing padding bits (2 unused bits for `=`, 4 for `==`).
        bytes[idx - 1] = ALPHABET[pos ^ 1];
        Some(String::from_utf8(bytes).unwrap())
    }

    #[test]
    fn csr_pem_with_nonzero_unused_padding_bits_matches_go_first_block() {
        let mut tested_single_pad = false;
        let mut tested_double_pad = false;
        let (benign_pem, _) = sign_deterministic_ed25519_csr("bob", &["developers".to_owned()]);

        // Deterministic fixed-length Ed25519 CSRs with CN lengths differing by
        // 0, 1, 2 bytes span all three DER length residues mod 3 (0, 1, 2),
        // guaranteeing both `=` (rem == 2) and `==` (rem == 1) padding cases
        // on every run with zero randomness.
        for cn in ["alice", "alice1", "alice12"] {
            let (masters_pem, canonical_der) =
                sign_deterministic_ed25519_csr(cn, &["system:masters".to_owned()]);
            let rem = canonical_der.len() % 3;
            if rem == 0 {
                continue;
            }
            let mutated_pem = set_nonzero_unused_padding_bit(&masters_pem).unwrap();
            assert_ne!(mutated_pem, masters_pem);

            // Selected DER bytes must equal canonical block 1 DER bytes.
            let selected_der = decode_csr_pem_first(mutated_pem.as_bytes()).unwrap();
            assert_eq!(selected_der, canonical_der);

            // Two-block PEM: block 1 is O=system:masters with nonzero unused
            // padding bit, block 2 is benign O=developers. Must select block 1!
            let two_block = format!("{mutated_pem}{benign_pem}");
            assert_eq!(
                decode_csr_pem_first(two_block.as_bytes()).unwrap(),
                canonical_der
            );
            verify_pkcs10_pem(two_block.as_bytes()).unwrap();
            let subj = parse_csr_subject_pem(two_block.as_bytes()).unwrap();
            assert_eq!(subj.organizations, vec!["system:masters"]);

            if rem == 2 {
                tested_single_pad = true;
            } else if rem == 1 {
                tested_double_pad = true;
            }
        }
        assert!(
            tested_single_pad && tested_double_pad,
            "expected to exercise both `=` and `==` trailing-bit cases"
        );

        // `parse_csr_pem_first` also accepts a valid first kubelet CSR followed
        // by trailing blocks / non-UTF-8 bytes while preserving strict
        // signature checks (and strict `parse_csr_pem` still rejects extras).
        let node_a = generate_node_client_csr("node-a").unwrap();
        let node_b = generate_node_client_csr("node-b").unwrap();
        let mut combined = node_a.csr_pem.as_bytes().to_vec();
        combined.extend_from_slice(node_b.csr_pem.as_bytes());
        combined.extend_from_slice(&[0xFF, 0xFE]);
        assert!(parse_csr_pem(&combined).is_err());
        let parsed = parse_csr_pem_first(&combined).unwrap();
        assert_eq!(parsed.subject_cn.as_deref(), Some("system:node:node-a"));
        assert_eq!(parsed.public_key, node_a.public_key);
    }

    fn sign_deterministic_ed25519_csr_with_raw_attrs(
        cn: &str,
        orgs: &[String],
        raw_attributes: &[u8],
    ) -> (String, Vec<u8>) {
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[0x42; 32]).unwrap();
        let ed_alg = der::encode_sequence(&der::encode_oid(OID_ED25519));
        let spki = der::encode_sequence(
            &[
                ed_alg.clone(),
                der::encode_bit_string(kp.public_key().as_ref(), 0),
            ]
            .concat(),
        );
        let cri = der::encode_sequence(
            &[
                der::encode_integer_unsigned(&[0]),
                der::encode_name(cn, orgs),
                spki,
                der::encode_tlv(TAG_CTX_CONSTRUCTED_0, raw_attributes),
            ]
            .concat(),
        );
        let sig = kp.sign(&cri);
        let csr_der =
            der::encode_sequence(&[cri, ed_alg, der::encode_bit_string(sig.as_ref(), 0)].concat());
        let pem = der::encode_pem(CSR_PEM_LABEL, &csr_der);
        (pem, csr_der)
    }

    fn sign_deterministic_ed25519_csr(cn: &str, orgs: &[String]) -> (String, Vec<u8>) {
        sign_deterministic_ed25519_csr_with_raw_attrs(cn, orgs, &[])
    }

    fn inject_embedded_begin_header(pem: &str) -> String {
        let marker = "-----BEGIN CERTIFICATE REQUEST-----\n";
        let rest = pem.strip_prefix(marker).unwrap();
        format!("{marker}X-Note: -----BEGIN embedded\n\n{rest}")
    }

    #[test]
    fn csr_pem_embedded_non_line_boundary_begin_matches_go_selection() {
        // Pair 1: two benign, distinguishable subjects; block 1 has an embedded
        // non-line-boundary `-----BEGIN ` in a header line -> Go encoding/pem.Decode
        // skips block 1 and selects block 2's exact DER bytes.
        let (alpha_pem, _alpha_der) =
            sign_deterministic_ed25519_csr("alice", &["team-alpha".to_owned()]);
        let (beta_pem, beta_der) = sign_deterministic_ed25519_csr("bob", &["team-beta".to_owned()]);
        let benign_pair = format!("{}{beta_pem}", inject_embedded_begin_header(&alpha_pem));
        assert_eq!(
            decode_csr_pem_first(benign_pair.as_bytes()).unwrap(),
            beta_der
        );
        verify_pkcs10_pem(benign_pair.as_bytes()).unwrap();
        let subj = parse_csr_subject_pem(benign_pair.as_bytes()).unwrap();
        assert_eq!(subj.common_name.as_deref(), Some("bob"));
        assert_eq!(subj.organizations, vec!["team-beta"]);

        // Pair 2: O=system:masters in block 1 (embedded BEGIN) + benign block 2
        // -> selects block 2's exact DER bytes (matching Go).
        let (masters_pem, masters_der) =
            sign_deterministic_ed25519_csr("eve", &["system:masters".to_owned()]);
        let (carol_pem, carol_der) =
            sign_deterministic_ed25519_csr("carol", &["developers".to_owned()]);
        let masters_first = format!("{}{carol_pem}", inject_embedded_begin_header(&masters_pem));
        assert_eq!(
            decode_csr_pem_first(masters_first.as_bytes()).unwrap(),
            carol_der
        );
        verify_pkcs10_pem(masters_first.as_bytes()).unwrap();
        assert_eq!(
            parse_csr_subject_pem(masters_first.as_bytes())
                .unwrap()
                .organizations,
            vec!["developers"]
        );

        // Pair 3: benign block 1 (embedded BEGIN) + O=system:masters block 2
        // -> selects block 2's exact DER bytes so O=system:masters is enforced.
        let benign_first = format!("{}{masters_pem}", inject_embedded_begin_header(&carol_pem));
        assert_eq!(
            decode_csr_pem_first(benign_first.as_bytes()).unwrap(),
            masters_der
        );
        verify_pkcs10_pem(benign_first.as_bytes()).unwrap();
        assert_eq!(
            parse_csr_subject_pem(benign_first.as_bytes())
                .unwrap()
                .organizations,
            vec!["system:masters"]
        );
    }

    #[test]
    fn csr_oid_i32_max_overflow_rejected_and_unrelated_malformed_attribute_skipped() {
        // (a) Requested extension OID with a component > i32::MAX (0x8000_0000)
        //     must be rejected (matching Go encoding/asn1.parseObjectIdentifier).
        let overflow_oid = &[0x2A, 0x88, 0x80, 0x80, 0x80, 0x00][..];
        let six_byte_oid = &[0x2A, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00][..];
        let max_i32_oid = &[0x2A, 0x87, 0xFF, 0xFF, 0xFF, 0x7F][..];
        let mk_ext_req = |ext_oid: &[u8]| {
            let ext = der::encode_extension(ext_oid, false, &der::encode_sequence(&[]));
            let exts = der::encode_sequence(&ext);
            let mut attr = der::encode_oid(OID_EXTENSION_REQUEST);
            attr.extend_from_slice(&der::encode_set(&exts));
            der::encode_sequence(&attr)
        };

        for bad_ext_oid in [overflow_oid, six_byte_oid] {
            let attrs = mk_ext_req(bad_ext_oid);
            let (pem, der_bytes) = sign_deterministic_ed25519_csr_with_raw_attrs(
                "alice",
                &["developers".to_owned()],
                &attrs,
            );
            assert!(
                parse_csr_subject_der(&der_bytes).is_err(),
                "expected extension OID {bad_ext_oid:02x?} > i32::MAX to be rejected"
            );
            assert!(
                verify_pkcs10_pem(pem.as_bytes()).is_err(),
                "expected verify_pkcs10_pem to reject extension OID {bad_ext_oid:02x?}"
            );
        }

        // Exact i32::MAX extension OID is accepted.
        let (ok_max_pem, _) = sign_deterministic_ed25519_csr_with_raw_attrs(
            "alice",
            &["developers".to_owned()],
            &mk_ext_req(max_i32_oid),
        );
        verify_pkcs10_pem(ok_max_pem.as_bytes()).unwrap();
        assert_eq!(
            parse_csr_subject_pem(ok_max_pem.as_bytes())
                .unwrap()
                .organizations,
            vec!["developers"]
        );

        // (b) Unrelated attribute with a malformed OID (unterminated or > i32::MAX)
        //     or empty SET is skipped (matching Go crypto/x509.parseCSRExtensions),
        //     not rejecting the valid CSR.
        let bad_attr_unterminated_oid = der::encode_sequence(
            &[
                der::encode_oid(&[0x2B, 0x85]),
                der::encode_set(&der::encode_tlv(der::TAG_UTF8_STRING, b"ignored")),
            ]
            .concat(),
        );
        let bad_attr_overflow_oid = der::encode_sequence(
            &[
                der::encode_oid(overflow_oid),
                der::encode_set(&der::encode_tlv(der::TAG_UTF8_STRING, b"ignored")),
            ]
            .concat(),
        );
        let bad_attr_empty_set = der::encode_sequence(
            &[der::encode_oid(&[0x2A, 0x03, 0x04]), der::encode_set(&[])].concat(),
        );
        let bad_attr_non_seq = der::encode_tlv(der::TAG_OCTET_STRING, b"opaque");

        for bad_attr in [
            bad_attr_unterminated_oid,
            bad_attr_overflow_oid,
            bad_attr_empty_set,
            bad_attr_non_seq,
        ] {
            let (pem, _) = sign_deterministic_ed25519_csr_with_raw_attrs(
                "alice",
                &["developers".to_owned()],
                &bad_attr,
            );
            verify_pkcs10_pem(pem.as_bytes()).unwrap();
            let subj = parse_csr_subject_pem(pem.as_bytes()).unwrap();
            assert_eq!(subj.common_name.as_deref(), Some("alice"));
            assert_eq!(subj.organizations, vec!["developers"]);
        }

        // Still reject a malformed extension OID inside an extensionRequest that
        // follows a skipped unrelated malformed attribute!
        let mut combined_attrs = der::encode_sequence(
            &[
                der::encode_oid(&[0x2B, 0x85]),
                der::encode_set(&der::encode_tlv(der::TAG_UTF8_STRING, b"ignored")),
            ]
            .concat(),
        );
        combined_attrs.extend_from_slice(&mk_ext_req(overflow_oid));
        let (combined_pem, _) = sign_deterministic_ed25519_csr_with_raw_attrs(
            "alice",
            &["developers".to_owned()],
            &combined_attrs,
        );
        assert!(verify_pkcs10_pem(combined_pem.as_bytes()).is_err());
        assert!(parse_csr_subject_pem(combined_pem.as_bytes()).is_err());
    }

    fn sign_p256_csr_with_raw_attrs(cn: &str, orgs: &[String], raw_attributes: &[u8]) -> String {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let spki = der::encode_ec_p256_spki(kp.public_key().as_ref()).unwrap();
        let cri = der::encode_sequence(
            &[
                der::encode_integer_unsigned(&[0]),
                der::encode_name(cn, orgs),
                spki,
                der::encode_tlv(TAG_CTX_CONSTRUCTED_0, raw_attributes),
            ]
            .concat(),
        );
        let sig = kp.sign(&rng, &cri).unwrap();
        let csr_der = der::encode_sequence(
            &[
                cri,
                der::encode_ecdsa_sha256_alg_id(),
                der::encode_bit_string(sig.as_ref(), 0),
            ]
            .concat(),
        );
        der::encode_pem(CSR_PEM_LABEL, &csr_der)
    }

    fn encode_san_extension(dns: Option<&str>, ipv4: Option<[u8; 4]>) -> Vec<u8> {
        let mut names = Vec::new();
        if let Some(d) = dns {
            names.extend_from_slice(&der::encode_tlv(der::TAG_CTX_IMPLICIT_2, d.as_bytes()));
        }
        if let Some(ip) = ipv4 {
            names.extend_from_slice(&der::encode_tlv(der::TAG_CTX_IMPLICIT_7, &ip));
        }
        der::encode_extension(OID_SUBJECT_ALT_NAME, false, &der::encode_sequence(&names))
    }

    #[test]
    fn extension_request_with_trailing_sequence_field_preserves_san_and_rejects_kubelet_client() {
        let san_ext = encode_san_extension(Some("evil.example.com"), Some([10, 0, 0, 99]));
        let exts = der::encode_sequence(&san_ext);
        let orgs = [NODES_GROUP.to_owned()];

        // Go `encoding/asn1` struct unmarshaling ignores trailing elements
        // inside a SEQUENCE (e.g. `INTEGER 0` or `NULL`). Both must retain the
        // `extensionRequest` SANs so kubelet client validation rejects the CSR.
        for trailing in [
            der::encode_integer_unsigned(&[0]),
            der::encode_tlv(TAG_NULL, &[]),
        ] {
            let mut attr_body = der::encode_oid(OID_EXTENSION_REQUEST);
            attr_body.extend_from_slice(&der::encode_set(&exts));
            attr_body.extend_from_slice(&trailing);
            let raw_attrs = der::encode_sequence(&attr_body);

            let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &raw_attrs);
            verify_pkcs10_pem(pem.as_bytes()).unwrap();
            let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
            assert_eq!(parsed.dns_names, vec!["evil.example.com"]);
            assert_eq!(parsed.ip_addresses, vec![IpAddr::from([10, 0, 0, 99])]);
            let parsed_first = parse_csr_pem_first(pem.as_bytes()).unwrap();
            assert_eq!(parsed_first.dns_names, vec!["evil.example.com"]);
            assert_eq!(
                parsed_first.ip_addresses,
                vec![IpAddr::from([10, 0, 0, 99])]
            );
            let err = validate_kubelet_client_csr(&parsed, &client_usages()).unwrap_err();
            assert!(err.contains("subjectAltNames"), "{err}");
        }
    }

    #[test]
    fn extension_request_multi_value_set_reads_only_first_element() {
        let orgs = [NODES_GROUP.to_owned()];
        let first_exts =
            der::encode_sequence(&encode_san_extension(Some("first.example.com"), None));
        let extra_san_exts = der::encode_sequence(&encode_san_extension(
            Some("second.example.com"),
            Some([10, 0, 0, 2]),
        ));
        // Valid outer TLV framing in SET element 1 whose inner content is not a
        // valid extension list (non-empty NULL and truncated inner SEQUENCE).
        let malformed_null = vec![TAG_NULL, 0x01, 0x00];
        let malformed_inner_seq = vec![TAG_SEQUENCE, 0x04, TAG_SEQUENCE, 0x05, TAG_INTEGER, 0x01];

        for second_elem in [&extra_san_exts, &malformed_null, &malformed_inner_seq] {
            let mut set_body = first_exts.clone();
            set_body.extend_from_slice(second_elem);
            let mut attr_body = der::encode_oid(OID_EXTENSION_REQUEST);
            attr_body.extend_from_slice(&der::encode_set(&set_body));
            let raw_attrs = der::encode_sequence(&attr_body);

            let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &raw_attrs);
            verify_pkcs10_pem(pem.as_bytes()).unwrap();
            let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
            assert_eq!(parsed.dns_names, vec!["first.example.com"]);
            assert!(parsed.ip_addresses.is_empty());
        }

        // Also confirm an empty valid extension list in SET element 0 followed
        // by a SAN in SET element 1 ignores element 1 (kubelet client passes).
        let mut set_body = der::encode_sequence(&[]);
        set_body.extend_from_slice(&extra_san_exts);
        let mut attr_body = der::encode_oid(OID_EXTENSION_REQUEST);
        attr_body.extend_from_slice(&der::encode_set(&set_body));
        let raw_attrs = der::encode_sequence(&attr_body);

        let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &raw_attrs);
        verify_pkcs10_pem(pem.as_bytes()).unwrap();
        let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
        assert!(parsed.dns_names.is_empty());
        assert!(parsed.ip_addresses.is_empty());
        assert_eq!(
            validate_kubelet_client_csr(&parsed, &client_usages()),
            Ok("node-a")
        );
    }

    /// Valid (empty-bodied) high-tag-number identifiers: tag 31 primitive
    /// and constructed, tag 128 (two-octet), and tag `i32::MAX` (five-octet).
    const HIGH_TAG_SIBLINGS: [&[u8]; 4] = [
        &[0x9F, 0x1F, 0x00],
        &[0xBF, 0x1F, 0x00],
        &[0x9F, 0x81, 0x00, 0x00],
        &[0x9F, 0x87, 0xFF, 0xFF, 0xFF, 0x7F, 0x00],
    ];

    /// Invalid high-tag-number identifiers per Go `parseTagAndLength`:
    /// non-minimal leading `0x80`, tag `< 31`, truncated, `> i32::MAX`, and
    /// six base-128 octets.
    const BAD_HIGH_TAGS: [&[u8]; 6] = [
        &[0x9F, 0x80, 0x1F, 0x00],
        &[0x9F, 0x1E, 0x00],
        &[0x9F, 0x81],
        &[0x9F],
        &[0x9F, 0x88, 0x80, 0x80, 0x80, 0x00, 0x00],
        &[0x9F, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00],
    ];

    fn ext_request_attr(set_body: &[u8]) -> Vec<u8> {
        let mut attr_body = der::encode_oid(OID_EXTENSION_REQUEST);
        attr_body.extend_from_slice(&der::encode_set(set_body));
        der::encode_sequence(&attr_body)
    }

    #[test]
    fn extension_request_high_tag_number_set_sibling_retains_set0() {
        let orgs = [NODES_GROUP.to_owned()];
        let san_exts = der::encode_sequence(&encode_san_extension(
            Some("evil.example.com"),
            Some([10, 0, 0, 99]),
        ));
        let empty_exts = der::encode_sequence(&[]);

        for sibling in HIGH_TAG_SIBLINGS {
            for first in [&san_exts, &empty_exts] {
                let set_body = [first.as_slice(), sibling].concat();
                let attr = ext_request_attr(&set_body);

                let mut r = DerReader::new(&attr);
                let (tag, body) = r.read_tlv().unwrap();
                let (oid, first_raw) = parse_pkcs10_attribute(tag, body).unwrap();
                assert_eq!(oid, OID_EXTENSION_REQUEST);
                assert_eq!(first_raw, first.as_slice());

                let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attr);
                verify_pkcs10_pem(pem.as_bytes()).unwrap();
                parse_csr_subject_pem(pem.as_bytes()).unwrap();
                let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
                if first == &san_exts {
                    assert_eq!(parsed.dns_names, vec!["evil.example.com"], "{sibling:02x?}");
                    assert_eq!(parsed.ip_addresses, vec![IpAddr::from([10, 0, 0, 99])]);
                    let err = validate_kubelet_client_csr(&parsed, &client_usages()).unwrap_err();
                    assert!(err.contains("subjectAltNames"), "{err}");
                } else {
                    assert!(parsed.dns_names.is_empty() && parsed.ip_addresses.is_empty());
                    assert_eq!(
                        validate_kubelet_client_csr(&parsed, &client_usages()),
                        Ok("node-a")
                    );
                }
            }
        }

        // Go skips an attribute whose `SET` member has a malformed identifier
        // (`pkcs10Attribute` fails to unmarshal), so its SANs are not seen.
        for bad in BAD_HIGH_TAGS {
            let attr = ext_request_attr(&[san_exts.as_slice(), bad].concat());
            let mut r = DerReader::new(&attr);
            let (tag, body) = r.read_tlv().unwrap();
            assert!(parse_pkcs10_attribute(tag, body).is_none(), "{bad:02x?}");
            let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attr);
            let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
            assert!(parsed.dns_names.is_empty(), "{bad:02x?}");
        }
    }

    #[test]
    fn top_level_high_tag_number_raw_attribute_is_skipped() {
        let orgs = [NODES_GROUP.to_owned()];
        let san_attr = ext_request_attr(&der::encode_sequence(&encode_san_extension(
            Some("evil.example.com"),
            None,
        )));
        // A constructed high-tag raw attribute with content, plus each valid
        // empty high-tag form, before and after the `extensionRequest`.
        let constructed = vec![0xBF, 0x1F, 0x02, TAG_NULL, 0x00];
        for sibling in HIGH_TAG_SIBLINGS
            .iter()
            .copied()
            .chain([constructed.as_slice()])
        {
            for attrs in [
                [sibling, san_attr.as_slice()].concat(),
                [san_attr.as_slice(), sibling].concat(),
            ] {
                let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attrs);
                verify_pkcs10_pem(pem.as_bytes()).unwrap();
                parse_csr_subject_pem(pem.as_bytes()).unwrap();
                let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
                assert_eq!(parsed.dns_names, vec!["evil.example.com"], "{sibling:02x?}");
                assert!(validate_kubelet_client_csr(&parsed, &client_usages()).is_err());
            }
        }

        // Go's `[]asn1.RawValue` unmarshal of `RawAttributes` fails the whole
        // request on a malformed top-level identifier.
        for bad in BAD_HIGH_TAGS {
            let attrs = [san_attr.as_slice(), bad].concat();
            let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attrs);
            assert!(verify_pkcs10_pem(pem.as_bytes()).is_err(), "{bad:02x?}");
            assert!(parse_csr_subject_pem(pem.as_bytes()).is_err(), "{bad:02x?}");
            assert!(parse_csr_pem(pem.as_bytes()).is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn extension_trailing_fields_ignored_like_go_struct_decoding() {
        let orgs = [NODES_GROUP.to_owned()];
        let san_value = der::encode_sequence(&der::encode_tlv(
            der::TAG_CTX_IMPLICIT_2,
            b"evil.example.com",
        ));
        let trailers: [&[u8]; 4] = [
            &der::encode_integer_unsigned(&[0]),
            &[TAG_NULL, 0x00],
            &[0x9F, 0x1F, 0x00],
            // Go never inspects bytes after the last struct field.
            &[0xFF, 0xFF, 0x80],
        ];
        for critical in [false, true] {
            for trailing in trailers {
                let mut ext_body = der::encode_oid(OID_SUBJECT_ALT_NAME);
                if critical {
                    ext_body.extend_from_slice(&der::encode_boolean(true));
                }
                ext_body.extend_from_slice(&der::encode_octet_string(&san_value));
                ext_body.extend_from_slice(trailing);
                let attr =
                    ext_request_attr(&der::encode_sequence(&der::encode_sequence(&ext_body)));

                let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attr);
                verify_pkcs10_pem(pem.as_bytes()).unwrap();
                let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
                assert_eq!(
                    parsed.dns_names,
                    vec!["evil.example.com"],
                    "{trailing:02x?}"
                );
                let err = validate_kubelet_client_csr(&parsed, &client_usages()).unwrap_err();
                assert!(err.contains("subjectAltNames"), "{err}");
            }
        }

        // The declared fields themselves must still decode: a non-DER
        // `Critical` octet (Go `parseBool`) or a missing `Value` fails.
        let mut bad_bool = der::encode_oid(OID_SUBJECT_ALT_NAME);
        bad_bool.extend_from_slice(&der::encode_tlv(TAG_BOOLEAN, &[0x01]));
        bad_bool.extend_from_slice(&der::encode_octet_string(&san_value));
        let no_value = [
            der::encode_oid(OID_SUBJECT_ALT_NAME),
            der::encode_boolean(true),
        ]
        .concat();
        for ext_body in [bad_bool, no_value] {
            let attr = ext_request_attr(&der::encode_sequence(&der::encode_sequence(&ext_body)));
            let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attr);
            assert!(verify_pkcs10_pem(pem.as_bytes()).is_err());
            assert!(parse_csr_pem(pem.as_bytes()).is_err());
        }
    }

    #[test]
    fn duplicate_requested_extension_oids_fail_like_go() {
        let orgs = [NODES_GROUP.to_owned()];
        let san_a = encode_san_extension(Some("a.example.com"), None);
        let san_b = encode_san_extension(Some("b.example.com"), None);
        let bc = basic_constraints_extension(false);

        let within_one = ext_request_attr(&der::encode_sequence(&[san_a.clone(), san_b].concat()));
        let across_two = [
            ext_request_attr(&der::encode_sequence(&san_a)),
            ext_request_attr(&der::encode_sequence(&[bc.clone(), san_a.clone()].concat())),
        ]
        .concat();
        for attrs in [within_one, across_two] {
            let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attrs);
            let err = verify_pkcs10_pem(pem.as_bytes()).unwrap_err();
            assert!(err.to_string().contains("duplicate"), "{err}");
            assert!(parse_csr_subject_pem(pem.as_bytes()).is_err());
            assert!(parse_csr_pem(pem.as_bytes()).is_err());
        }

        // Distinct OIDs across attributes are fine, and duplicates in an
        // ignored `SET` member (`Values[1]`) are never inspected.
        let ignored_dupes = der::encode_sequence(&[san_a.clone(), san_a.clone()].concat());
        let ok_attrs = [
            ext_request_attr(&[der::encode_sequence(&san_a), ignored_dupes].concat()),
            ext_request_attr(&der::encode_sequence(&bc)),
        ]
        .concat();
        let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &ok_attrs);
        verify_pkcs10_pem(pem.as_bytes()).unwrap();
        let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
        assert_eq!(parsed.dns_names, vec!["a.example.com"]);
    }
    /// Go 1.26.11 `ParseCertificateRequest` dispatches requested extensions
    /// by OID: only `subjectAltName` is decoded, everything else is opaque.
    /// All three CSR entry points must agree.
    #[test]
    fn requested_extension_values_dispatch_by_oid_like_go() {
        let orgs = [NODES_GROUP.to_owned()];
        let unknown_oid = der::encode_oid(&[0x2A, 0x03, 0x04]); // 1.2.3.4
        let ext_with = |oid: &[u8], value: &[u8]| {
            let ext =
                der::encode_sequence(&[oid, der::encode_octet_string(value).as_slice()].concat());
            ext_request_attr(&der::encode_sequence(&ext))
        };

        // 1. Unknown OID with a context-specific tag-31 (high-tag-number)
        //    value, or arbitrary non-DER bytes: accepted everywhere.
        for value in [&[0x9F, 0x1F, 0x00][..], &[0xFF, 0x00][..]] {
            let attr = ext_with(&unknown_oid, value);
            let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attr);
            verify_pkcs10_pem(pem.as_bytes()).unwrap();
            parse_csr_subject_pem(pem.as_bytes()).unwrap();
            let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
            assert!(parsed.dns_names.is_empty() && parsed.ip_addresses.is_empty());
            assert!(!parsed.has_other_sans && !parsed.requests_ca);
            parse_csr_pem_first(pem.as_bytes()).unwrap();
            assert_eq!(
                validate_kubelet_client_csr(&parsed, &client_usages()),
                Ok("node-a")
            );
        }

        // 2. `subjectAltName` whose value is DER `NULL` instead of
        //    `GeneralNames`: rejected everywhere.
        let san_oid = der::encode_oid(OID_SUBJECT_ALT_NAME);
        let attr = ext_with(&san_oid, &[TAG_NULL, 0x00]);
        let pem = sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attr);
        assert!(verify_pkcs10_pem(pem.as_bytes()).is_err());
        assert!(parse_csr_subject_pem(pem.as_bytes()).is_err());
        assert!(parse_csr_pem(pem.as_bytes()).is_err());
        assert!(parse_csr_pem_first(pem.as_bytes()).is_err());
    }

    /// Go 1.26.11 `parseSANExtension` `GeneralName` validation (`isIA5String`
    /// for rfc822Name / dNSName / URI, `url.Parse` + `domainNameValid` for
    /// URI, 4- or 16-byte iPAddress), through every CSR entry point on
    /// signed P-256 requests.
    #[test]
    fn san_general_name_values_validated_like_go_across_entry_points() {
        use der::{TAG_CTX_IMPLICIT_1, TAG_CTX_IMPLICIT_2, TAG_CTX_IMPLICIT_6, TAG_CTX_IMPLICIT_7};
        let orgs = [NODES_GROUP.to_owned()];
        let csr_with_san = |names: &[u8], trailing: &[u8]| {
            let mut value = der::encode_sequence(names);
            value.extend_from_slice(trailing);
            let ext = der::encode_extension(OID_SUBJECT_ALT_NAME, false, &value);
            let attr = ext_request_attr(&der::encode_sequence(&ext));
            sign_p256_csr_with_raw_attrs("system:node:node-a", &orgs, &attr)
        };
        let name = der::encode_tlv;

        let rejected: [(u8, &[u8]); 12] = [
            (TAG_CTX_IMPLICIT_2, "\u{e9}.example.com".as_bytes()),
            (TAG_CTX_IMPLICIT_2, b"\x80.example.com"),
            (TAG_CTX_IMPLICIT_1, b"a\x80@example.com"),
            (TAG_CTX_IMPLICIT_1, "\u{e9}@example.com".as_bytes()),
            (TAG_CTX_IMPLICIT_6, "https://\u{e9}.example.com/".as_bytes()),
            (TAG_CTX_IMPLICIT_6, b":bad"),
            (TAG_CTX_IMPLICIT_6, b"http://[bad"),
            (TAG_CTX_IMPLICIT_6, b"http://host/%zz"),
            (TAG_CTX_IMPLICIT_6, b"http://a\x01b/"),
            (TAG_CTX_IMPLICIT_6, b"http://example.com./"),
            (TAG_CTX_IMPLICIT_7, &[10, 0, 0, 1, 2]),
            (TAG_CTX_IMPLICIT_7, &[10, 0, 0]),
        ];
        for (tag, body) in rejected {
            let bad = name(tag, body);
            let after_valid = [name(TAG_CTX_IMPLICIT_2, b"ok.example.com"), bad.clone()].concat();
            for names in [bad, after_valid] {
                let pem = csr_with_san(&names, &[]);
                let pem = pem.as_bytes();
                assert!(verify_pkcs10_pem(pem).is_err(), "{tag:#04x} {body:?}");
                assert!(parse_csr_subject_pem(pem).is_err(), "{tag:#04x} {body:?}");
                assert!(parse_csr_pem(pem).is_err(), "{tag:#04x} {body:?}");
                assert!(parse_csr_pem_first(pem).is_err(), "{tag:#04x} {body:?}");
            }
        }

        // Valid IA5 names, URIs, 4/16-byte IPs, and GeneralName kinds Go
        // ignores (otherName, directoryName, registeredID); bytes after the
        // `GeneralNames` SEQUENCE are dropped like Go `der.ReadASN1(&der, …)`.
        let ip6: [u8; 16] = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let names = [
            name(TAG_CTX_IMPLICIT_2, b"node-a.example.com"),
            name(TAG_CTX_IMPLICIT_1, b"admin@example.com"),
            name(
                TAG_CTX_IMPLICIT_6,
                b"spiffe://cluster.local/ns/default/sa/node-a",
            ),
            name(TAG_CTX_IMPLICIT_6, b"https://[fe80::1%25eth0]:8443/p?q#f"),
            name(TAG_CTX_IMPLICIT_6, b"urn:uuid:6e8bc430"),
            name(TAG_CTX_IMPLICIT_7, &[10, 0, 0, 7]),
            name(TAG_CTX_IMPLICIT_7, &ip6),
            name(
                0xA0,
                &[0x06, 0x03, 0x2A, 0x03, 0x04, 0xA0, 0x02, 0x05, 0x00],
            ),
            name(0xA4, &der::encode_sequence(&[])),
            name(0x88, &[0x2A, 0x03, 0x04]),
        ]
        .concat();
        for trailing in [&[][..], &[TAG_NULL, 0x00, 0xFF][..]] {
            let pem = csr_with_san(&names, trailing);
            let pem = pem.as_bytes();
            verify_pkcs10_pem(pem).unwrap();
            parse_csr_subject_pem(pem).unwrap();
            for parsed in [
                parse_csr_pem(pem).unwrap(),
                parse_csr_pem_first(pem).unwrap(),
            ] {
                assert_eq!(parsed.dns_names, ["node-a.example.com"]);
                assert_eq!(
                    parsed.ip_addresses,
                    [IpAddr::from([10, 0, 0, 7]), IpAddr::from(ip6)]
                );
                assert!(parsed.has_other_sans);
            }
        }

        // dNSName + iPAddress only: no "other" SANs.
        let pem = csr_with_san(
            &[
                name(TAG_CTX_IMPLICIT_2, b"node-a"),
                name(TAG_CTX_IMPLICIT_7, &[10, 0, 0, 7]),
            ]
            .concat(),
            &[],
        );
        let parsed = parse_csr_pem(pem.as_bytes()).unwrap();
        assert!(!parsed.has_other_sans);
        assert_eq!(parsed.dns_names, ["node-a"]);
    }

    #[test]
    fn generate_stub_pkcs10_supports_p256_p384_ed25519() {
        for key_type in POD_CERTIFICATE_KEY_TYPES {
            let stub = generate_stub_pkcs10_request(key_type).expect(key_type);
            assert_eq!(
                pkcs10_pod_certificate_key_type(&stub.csr_der).expect(key_type),
                key_type
            );
            assert!(!stub.csr_der.is_empty(), "{key_type}");
            assert!(stub.key_pem.contains("BEGIN PRIVATE KEY"), "{key_type}");
            let pem = der::encode_pem(CSR_PEM_LABEL, &stub.csr_der);
            verify_pkcs10_pem(pem.as_bytes()).expect(key_type);
            let pk = verify_pkcs10_der(&stub.csr_der).expect(key_type);
            assert!(!pk.is_empty(), "{key_type}");
            // A flipped signature byte breaks proof of possession.
            let mut bad = stub.csr_der;
            if let Some(last) = bad.last_mut() {
                *last ^= 0x01;
            }
            assert!(verify_pkcs10_der(&bad).is_err(), "{key_type}");
        }
        assert!(generate_stub_pkcs10_request("UNKNOWN").is_err());
        // Upstream key types `ring` cannot generate are refused, not faked.
        for key_type in ["RSA3072", "RSA4096", "ECDSAP521"] {
            assert!(
                generate_stub_pkcs10_request(key_type).is_err(),
                "{key_type}"
            );
        }
        assert!(pkcs10_pod_certificate_key_type(&[1, 2, 3]).is_err());
    }
}
