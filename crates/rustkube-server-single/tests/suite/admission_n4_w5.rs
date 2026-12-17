//! Shipped-server end-to-end tests for built-in admission plugins:
//! * **N4 (`CertificateSubjectRestriction`)** — rejects `system:masters` CSRs for
//!   `kubernetes.io/kube-apiserver-client` with `403 Forbidden`, while allowing
//!   non-masters CSRs and other signers.
//! * **W5 (`DefaultIngressClass`)** — defaults `spec.ingressClassName` on
//!   `Ingress` Create using upstream tie-breaking (newest `creationTimestamp`,
//!   then lowest alphabetical name), and respects explicit `spec.ingressClassName`
//!   and legacy `kubernetes.io/ingress.class` annotations.

#![allow(clippy::cast_possible_truncation)]
use std::collections::BTreeMap;
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _};
use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestSpec};
use rk_api_meta::ObjectMeta;
use rk_api_networking::{
    HTTPIngressPath, HTTPIngressRuleValue, Ingress, IngressBackend, IngressClass, IngressClassSpec,
    IngressRule, IngressServiceBackend, IngressSpec, ServiceBackendPort,
};
use rk_client_api::{
    ClientError, ContentFormat, CreateOptions, EncodedBody, GroupVersionKind, GroupVersionResource,
    Identity, NamespaceScope, RequestContext, ResourceObject, RkClient,
};
use rk_client_remote::RemoteClient;
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};
use tempfile::TempDir;

macro_rules! net_cert_obj {
    ($name:ident, $inner:ty, $group:expr, $version:expr, $resource:expr, $kind:expr, $ns:expr) => {
        #[derive(Clone, Debug, Default)]
        struct $name($inner);

        impl ResourceObject for $name {
            fn gvr() -> GroupVersionResource {
                GroupVersionResource::new($group, $version, $resource)
            }
            fn gvk() -> GroupVersionKind {
                GroupVersionKind::new($group, $version, $kind)
            }
            fn is_namespaced() -> bool {
                $ns
            }
            fn metadata(&self) -> &ObjectMeta {
                &self.0.metadata
            }
            fn metadata_mut(&mut self) -> &mut ObjectMeta {
                &mut self.0.metadata
            }
            fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
                let mut out = Vec::new();
                match format {
                    ContentFormat::Json => rk_wire::encode_json(&self.0, &mut out),
                    ContentFormat::Protobuf | ContentFormat::Cbor => {
                        rk_wire::encode_protobuf(&self.0, &mut out)
                    }
                }
                .map_err(|e| ClientError::codec(e.to_string()))?;
                Ok(EncodedBody::new(format, out))
            }
            fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
                let wf = match body.format {
                    ContentFormat::Json => rk_wire::WireFormat::Json,
                    ContentFormat::Protobuf | ContentFormat::Cbor => rk_wire::WireFormat::Protobuf,
                };
                let mut warnings = Vec::new();
                let inner: $inner = rk_wire::decode(
                    body.as_slice(),
                    wf,
                    &rk_wire::DecodeOptions::default(),
                    &mut warnings,
                )
                .map_err(|e| ClientError::codec(e.to_string()))?;
                Ok(Self(inner))
            }
        }
    };
}

net_cert_obj!(
    CsrObj,
    CertificateSigningRequest,
    "certificates.k8s.io",
    "v1",
    "certificatesigningrequests",
    "CertificateSigningRequest",
    false
);
net_cert_obj!(
    IngressClassObj,
    IngressClass,
    "networking.k8s.io",
    "v1",
    "ingressclasses",
    "IngressClass",
    false
);
net_cert_obj!(
    IngressObj,
    Ingress,
    "networking.k8s.io",
    "v1",
    "ingresses",
    "Ingress",
    true
);

fn sample_ingress(
    name: &str,
    class_name: Option<&str>,
    legacy_annotation: Option<&str>,
) -> IngressObj {
    let annotations = legacy_annotation.map(|val| {
        let mut m = BTreeMap::new();
        m.insert("kubernetes.io/ingress.class".to_owned(), val.to_owned());
        m
    });
    IngressObj(Ingress {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            annotations,
            ..ObjectMeta::default()
        },
        spec: IngressSpec {
            ingress_class_name: class_name.map(str::to_owned),
            rules: vec![IngressRule {
                host: String::new(),
                ingress_rule_value: rk_api_networking::IngressRuleValue {
                    http: Some(Box::new(HTTPIngressRuleValue {
                        paths: Some(vec![HTTPIngressPath {
                            path: "/".to_owned(),
                            path_type: Some("Prefix".to_owned()),
                            backend: IngressBackend {
                                service: Some(Box::new(IngressServiceBackend {
                                    name: "backend-svc".to_owned(),
                                    port: ServiceBackendPort {
                                        number: 80,
                                        ..ServiceBackendPort::default()
                                    },
                                })),
                                resource: None,
                            },
                        }]),
                    })),
                },
            }],
            ..IngressSpec::default()
        },
        ..Ingress::default()
    })
}

fn default_ingress_class(name: &str) -> IngressClassObj {
    let mut annotations = BTreeMap::new();
    annotations.insert(
        "ingressclass.kubernetes.io/is-default-class".to_owned(),
        "true".to_owned(),
    );
    IngressClassObj(IngressClass {
        metadata: ObjectMeta {
            name: name.to_owned(),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        spec: IngressClassSpec {
            controller: "example.com/ingress-controller".to_owned(),
            parameters: None,
        },
        ..IngressClass::default()
    })
}

/// Builds a cryptographically valid ECDSA P-256 self-signed PKCS#10 CSR whose
/// Subject `O` RDN uses an explicit ASN.1 string tag and raw value bytes (e.g.
/// `0x1E` `BMPString` with a trailing `U+0000` terminator).
fn signed_csr_with_org_tag(cn: &str, org_tag: u8, org_bytes: &[u8]) -> Vec<u8> {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(tag);
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();

    let org_rdn = tlv(
        0x31,
        &tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, 0x0A]), tlv(org_tag, org_bytes)].concat(),
        ),
    );
    let cn_rdn = tlv(
        0x31,
        &tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0C, cn.as_bytes())].concat(),
        ),
    );
    let subject = tlv(0x30, &[org_rdn, cn_rdn].concat());

    let spki_alg = tlv(
        0x30,
        &[
            tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]
        .concat(),
    );
    let mut pub_bits = Vec::with_capacity(1 + kp.public_key().as_ref().len());
    pub_bits.push(0x00);
    pub_bits.extend_from_slice(kp.public_key().as_ref());
    let spki = tlv(0x30, &[spki_alg, tlv(0x03, &pub_bits)].concat());

    let cri = tlv(
        0x30,
        &[tlv(0x02, &[0x00]), subject, spki, tlv(0xA0, &[])].concat(),
    );
    let sig = kp.sign(&rng, &cri).unwrap();
    let sig_alg = tlv(
        0x30,
        &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]),
    );
    let mut sig_bits = Vec::with_capacity(1 + sig.as_ref().len());
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(sig.as_ref());
    let csr_der = tlv(0x30, &[cri, sig_alg, tlv(0x03, &sig_bits)].concat());
    rk_authn::encode_pem("CERTIFICATE REQUEST", &csr_der).into_bytes()
}

/// Builds a deterministic, cryptographically valid Ed25519 self-signed PKCS#10
/// CSR whose DER length varies by exact CN length (`+0, +1, +2` bytes),
/// eliminating random ECDSA signature length variance in padding tests.
fn signed_deterministic_ed25519_csr(cn: &str, org: &str) -> String {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(tag);
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    let kp = Ed25519KeyPair::from_seed_unchecked(&[0x42; 32]).unwrap();
    let org_rdn = tlv(
        0x31,
        &tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, 0x0A]), tlv(0x0C, org.as_bytes())].concat(),
        ),
    );
    let cn_rdn = tlv(
        0x31,
        &tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0C, cn.as_bytes())].concat(),
        ),
    );
    let subject = tlv(0x30, &[org_rdn, cn_rdn].concat());
    let ed_alg = tlv(0x30, &tlv(0x06, &[0x2B, 0x65, 0x70]));
    let mut pub_bits = Vec::with_capacity(1 + kp.public_key().as_ref().len());
    pub_bits.push(0x00);
    pub_bits.extend_from_slice(kp.public_key().as_ref());
    let spki = tlv(0x30, &[ed_alg.clone(), tlv(0x03, &pub_bits)].concat());

    let cri = tlv(
        0x30,
        &[tlv(0x02, &[0x00]), subject, spki, tlv(0xA0, &[])].concat(),
    );
    let sig = kp.sign(&cri);
    let mut sig_bits = Vec::with_capacity(1 + sig.as_ref().len());
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(sig.as_ref());
    let csr_der = tlv(0x30, &[cri, ed_alg, tlv(0x03, &sig_bits)].concat());
    rk_authn::encode_pem("CERTIFICATE REQUEST", &csr_der)
}

/// Shipped-server proof for N4 (`CertificateSubjectRestriction`) over real mTLS HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_server_n4_certificate_subject_restriction() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    let make_csr = |name: &str, signer: &str, cn: &str, orgs: &[&str]| {
        let org_vec: Vec<String> = orgs.iter().map(|s| (*s).to_owned()).collect();
        let generated = rk_authn::generate_csr(cn, &org_vec).unwrap();
        CsrObj(CertificateSigningRequest {
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            spec: CertificateSigningRequestSpec {
                request: Some(generated.csr_pem.into_bytes()),
                signer_name: signer.to_owned(),
                usages: vec!["client auth".to_owned()],
                ..CertificateSigningRequestSpec::default()
            },
            ..CertificateSigningRequest::default()
        })
    };

    // 1. O=system:masters targeting kubernetes.io/kube-apiserver-client -> 403 Forbidden.
    let err = remote
        .create_typed(
            &ctx,
            &make_csr(
                "n4-masters",
                "kubernetes.io/kube-apiserver-client",
                "system:masters",
                &["system:masters"],
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(403), "expected 403, got {err}");
    assert!(
        err.to_string().contains(
            "use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"
        ),
        "unexpected error: {err}"
    );

    // 2. Multi-organization CSR containing system:masters -> 403 Forbidden.
    let err_multi = remote
        .create_typed(
            &ctx,
            &make_csr(
                "n4-multi",
                "kubernetes.io/kube-apiserver-client",
                "alice",
                &["engineering", "system:masters"],
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err_multi.status_code(),
        Some(403),
        "expected 403 on multi-O, got {err_multi}"
    );

    // 3. Non-masters CSR targeting kubernetes.io/kube-apiserver-client -> 201 Created.
    let created = remote
        .create_typed(
            &ctx,
            &make_csr(
                "n4-allowed",
                "kubernetes.io/kube-apiserver-client",
                "bob",
                &["engineering"],
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(created.0.metadata.name, "n4-allowed");

    // 4. system:masters CSR targeting a different signer -> 201 Created.
    let other_signer = remote
        .create_typed(
            &ctx,
            &make_csr(
                "n4-other-signer",
                "example.com/custom-signer",
                "system:masters",
                &["system:masters"],
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(other_signer.0.metadata.name, "n4-other-signer");

    // 5. Valid signed CSR with BMPString O="system:masters\0" (trailing U+0000
    //    stripped by Go encoding/asn1.parseBMPString) -> 403 Forbidden with the
    //    restricted-group message (never bypassed!).
    let mut bmp_masters = Vec::new();
    for unit in "system:masters".encode_utf16() {
        bmp_masters.extend_from_slice(&unit.to_be_bytes());
    }
    bmp_masters.extend_from_slice(&[0x00, 0x00]);
    let bmp_csr = CsrObj(CertificateSigningRequest {
        metadata: ObjectMeta {
            name: "n4-bmp-masters-nul".to_owned(),
            ..ObjectMeta::default()
        },
        spec: CertificateSigningRequestSpec {
            request: Some(signed_csr_with_org_tag("alice", 0x1E, &bmp_masters)),
            signer_name: "kubernetes.io/kube-apiserver-client".to_owned(),
            usages: vec!["client auth".to_owned()],
            ..CertificateSigningRequestSpec::default()
        },
        ..CertificateSigningRequest::default()
    });
    let err_bmp = remote
        .create_typed(&ctx, &bmp_csr, &CreateOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        err_bmp.status_code(),
        Some(403),
        "expected 403 for BMPString system:masters\\0, got {err_bmp}"
    );
    assert!(
        err_bmp.to_string().contains(
            "use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"
        ),
        "unexpected error for BMPString system:masters\\0: {err_bmp}"
    );

    // 6. Valid signed CSRs with PrintableString "R&D" and TeletexString Latin-1 "Café" -> 201 Created.
    for (name, tag, bytes) in [
        ("n4-printable-amp", 0x13u8, &b"R&D"[..]),
        ("n4-teletex-latin1", 0x14u8, &b"Caf\xe9"[..]),
    ] {
        let csr = CsrObj(CertificateSigningRequest {
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            spec: CertificateSigningRequestSpec {
                request: Some(signed_csr_with_org_tag("bob", tag, bytes)),
                signer_name: "kubernetes.io/kube-apiserver-client".to_owned(),
                usages: vec!["client auth".to_owned()],
                ..CertificateSigningRequestSpec::default()
            },
            ..CertificateSigningRequest::default()
        });
        let created = remote
            .create_typed(&ctx, &csr, &CreateOptions::default())
            .await
            .unwrap();
        assert_eq!(created.0.metadata.name, name);
    }

    // 7. Two-block PEM where block 1 is O=system:masters with a nonzero unused
    //    trailing base64 padding bit (`=` AND `==`) and block 2 is benign
    //    O=developers -> must select block 1 (matching Go encoding/pem.Decode)
    //    and return 403 Forbidden. Deterministic Ed25519 CN lengths (`+0/+1/+2`)
    //    guarantee both `=` and `==` cases with 0% flake.
    let flip_unused_pad_bit = |pem: &str| -> Option<(String, usize)> {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let end_pos = pem.find("-----END ")?;
        let mut bytes = pem.as_bytes().to_vec();
        let mut idx = end_pos;
        while idx > 0 && matches!(bytes[idx - 1], b'\n' | b'\r' | b' ' | b'\t') {
            idx -= 1;
        }
        let mut pads = 0usize;
        while idx > 0 && bytes[idx - 1] == b'=' {
            idx -= 1;
            pads += 1;
        }
        if pads == 0 || idx == 0 {
            return None;
        }
        let pos = ALPHABET.iter().position(|&c| c == bytes[idx - 1])?;
        bytes[idx - 1] = ALPHABET[pos ^ 1];
        Some((String::from_utf8(bytes).unwrap(), pads))
    };
    let benign_block = signed_deterministic_ed25519_csr("bob", "developers");
    let mut tested_masters_single = false;
    let mut tested_masters_double = false;
    for cn in ["eve", "eve1", "eve12"] {
        let candidate = signed_deterministic_ed25519_csr(cn, "system:masters");
        let Some((mutated, pads)) = flip_unused_pad_bit(&candidate) else {
            continue;
        };
        let two_block_pem = format!("{mutated}{benign_block}");
        let padded_two_block_csr = CsrObj(CertificateSigningRequest {
            metadata: ObjectMeta {
                name: format!("n4-padded-masters-two-block-{pads}"),
                ..ObjectMeta::default()
            },
            spec: CertificateSigningRequestSpec {
                request: Some(two_block_pem.into_bytes()),
                signer_name: "kubernetes.io/kube-apiserver-client".to_owned(),
                usages: vec!["client auth".to_owned()],
                ..CertificateSigningRequestSpec::default()
            },
            ..CertificateSigningRequest::default()
        });
        let err_padded = remote
            .create_typed(&ctx, &padded_two_block_csr, &CreateOptions::default())
            .await
            .unwrap_err();
        assert_eq!(
            err_padded.status_code(),
            Some(403),
            "expected 403 for padded system:masters first block ({pads} pad), got {err_padded}"
        );
        assert!(
            err_padded.to_string().contains(
                "use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"
            ),
            "unexpected error for padded system:masters first block: {err_padded}"
        );
        if pads == 1 {
            tested_masters_single = true;
        } else if pads == 2 {
            tested_masters_double = true;
        }
    }
    assert!(
        tested_masters_single && tested_masters_double,
        "expected deterministic `=` and `==` padded system:masters cases"
    );

    // 8. Benign CSR with a nonzero unused trailing base64 padding bit (`=` AND `==`)
    //    -> 201 Created.
    let mut tested_benign_single = false;
    let mut tested_benign_double = false;
    for cn in ["carol", "carol1", "carol12"] {
        let candidate = signed_deterministic_ed25519_csr(cn, "engineering");
        let Some((mutated, pads)) = flip_unused_pad_bit(&candidate) else {
            continue;
        };
        let name = format!("n4-padded-benign-{pads}");
        let padded_ok_csr = CsrObj(CertificateSigningRequest {
            metadata: ObjectMeta {
                name: name.clone(),
                ..ObjectMeta::default()
            },
            spec: CertificateSigningRequestSpec {
                request: Some(mutated.into_bytes()),
                signer_name: "kubernetes.io/kube-apiserver-client".to_owned(),
                usages: vec!["client auth".to_owned()],
                ..CertificateSigningRequestSpec::default()
            },
            ..CertificateSigningRequest::default()
        });
        let created_padded = remote
            .create_typed(&ctx, &padded_ok_csr, &CreateOptions::default())
            .await
            .unwrap();
        assert_eq!(created_padded.0.metadata.name, name);
        if pads == 1 {
            tested_benign_single = true;
        } else if pads == 2 {
            tested_benign_double = true;
        }
    }
    assert!(
        tested_benign_single && tested_benign_double,
        "expected deterministic `=` and `==` padded benign cases"
    );

    handle.shutdown().await.unwrap();
}

/// Shipped-server proof for W5 (`DefaultIngressClass`) over real mTLS HTTPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_server_w5_default_ingress_class() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());

    // 1. No default IngressClass -> Ingress keeps spec.ingressClassName == None.
    let ing_no_def = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-no-default", None, None),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(ing_no_def.0.spec.ingress_class_name, None);

    // 2. Create first default IngressClass ("aaa-nginx") -> Ingress defaults to it.
    remote
        .create_typed(
            &ctx,
            &default_ingress_class("aaa-nginx"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let ing_one = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-single-default", None, None),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        ing_one.0.spec.ingress_class_name.as_deref(),
        Some("aaa-nginx")
    );

    // 3. Explicit spec.ingressClassName and legacy annotation are preserved.
    let ing_explicit = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-explicit", Some("custom-class"), None),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        ing_explicit.0.spec.ingress_class_name.as_deref(),
        Some("custom-class")
    );
    let ing_legacy = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-legacy", None, Some("legacy-class")),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(ing_legacy.0.spec.ingress_class_name, None);

    // 4. Create a strictly newer default IngressClass ("zzz-traefik") after 1.1s
    //    (metav1.Time has second wire precision) -> newest wins despite higher name!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let newer_ic = remote
        .create_typed(
            &ctx,
            &default_ingress_class("zzz-traefik"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        newer_ic.0.metadata.creation_timestamp.unix_seconds() > 0,
        "creationTimestamp must be populated"
    );
    let ing_newer = remote
        .create_typed(
            &ctx,
            &sample_ingress("w5-newest-wins", None, None),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        ing_newer.0.spec.ingress_class_name.as_deref(),
        Some("zzz-traefik")
    );

    // Verify GET also returns the persisted defaulted class.
    let fetched = remote
        .get_typed::<IngressObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "w5-newest-wins",
            &rk_client_api::GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        fetched.0.spec.ingress_class_name.as_deref(),
        Some("zzz-traefik")
    );

    handle.shutdown().await.unwrap();
}
