//! Tests for `CertificateSubjectRestriction` (N4) and `DefaultIngressClass` (W5).

#![allow(clippy::cast_possible_truncation)]
use std::collections::BTreeMap;

use rk_admission::plugins::certificate_subject_restriction::{
    KUBE_APISERVER_CLIENT_SIGNER_NAME, PLUGIN_NAME as CERT_SUBJECT_PLUGIN, SYSTEM_MASTERS_GROUP,
};
use rk_admission::plugins::default_ingress_class::{
    ANNOTATION_INGRESS_CLASS, ANNOTATION_IS_DEFAULT_INGRESS_CLASS,
    PLUGIN_NAME as DEFAULT_INGRESS_PLUGIN,
};
use rk_admission::{
    AdmissionAttributes, AdmissionChain, AdmissionConfig, AdmissionErrorKind, AdmissionObject,
    AdmissionOperation, BuiltinPlugin, FakeClusterState, IngressClassInfo,
};
use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestSpec};
use rk_api_meta::{ObjectMeta, Time};
use rk_api_networking::{Ingress, IngressClass, IngressSpec};
use rk_client_api::{GroupVersionResource, Identity, Subresource};

fn csr_attrs(name: &str, op: AdmissionOperation) -> AdmissionAttributes {
    AdmissionAttributes::new(
        GroupVersionResource::new("certificates.k8s.io", "v1", "certificatesigningrequests"),
        op,
        Identity::apiserver(),
    )
    .with_name(name)
}

fn csr_object(name: &str, signer_name: &str, request_pem: Vec<u8>) -> AdmissionObject {
    AdmissionObject::certificate_signing_request(CertificateSigningRequest {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CertificateSigningRequestSpec {
            request: Some(request_pem),
            signer_name: signer_name.to_owned(),
            usages: vec!["client auth".to_owned()],
            ..CertificateSigningRequestSpec::default()
        },
        ..CertificateSigningRequest::default()
    })
}

fn ingress_attrs(ns: &str, name: &str, op: AdmissionOperation) -> AdmissionAttributes {
    AdmissionAttributes::new(
        GroupVersionResource::new("networking.k8s.io", "v1", "ingresses"),
        op,
        Identity::apiserver(),
    )
    .with_namespace(ns)
    .with_name(name)
}

fn ingress_object(
    ns: &str,
    name: &str,
    class_name: Option<&str>,
    legacy_annotation: Option<&str>,
) -> AdmissionObject {
    let annotations = legacy_annotation.map(|val| {
        let mut m = BTreeMap::new();
        m.insert(ANNOTATION_INGRESS_CLASS.to_owned(), val.to_owned());
        m
    });
    AdmissionObject::ingress(Ingress {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            annotations,
            ..ObjectMeta::default()
        },
        spec: IngressSpec {
            ingress_class_name: class_name.map(str::to_owned),
            ..IngressSpec::default()
        },
        ..Ingress::default()
    })
}

#[test]
fn default_config_enables_n4_w5_and_storage_protection() {
    let cfg = AdmissionConfig::all();
    assert!(cfg.is_enabled(BuiltinPlugin::CertificateSubjectRestriction));
    assert!(cfg.is_enabled(BuiltinPlugin::DefaultIngressClass));
    assert!(cfg.is_enabled(BuiltinPlugin::StorageObjectInUseProtection));
    assert!(cfg.is_enabled(BuiltinPlugin::DefaultStorageClass));
    assert!(cfg.is_enabled(BuiltinPlugin::PersistentVolumeClaimResize));
    assert!(cfg.is_enabled(BuiltinPlugin::RuntimeClass));
    assert_eq!(
        BuiltinPlugin::CertificateSubjectRestriction.as_str(),
        CERT_SUBJECT_PLUGIN
    );
    assert_eq!(
        BuiltinPlugin::DefaultIngressClass.as_str(),
        DEFAULT_INGRESS_PLUGIN
    );
}

#[test]
fn certificate_subject_restriction_matches_upstream_cases() {
    let chain = AdmissionChain::with_config(AdmissionConfig::only(
        BuiltinPlugin::CertificateSubjectRestriction,
    ));
    let state = FakeClusterState::with_defaults();

    // 1. Ignored resource passes.
    let other_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("foo", "v1", "bar"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut other_obj = AdmissionObject::other(ObjectMeta::default());
    chain
        .admit(&other_attrs, &mut other_obj, None, &state)
        .unwrap();

    // 2. Ignored subresource (`approval`, `status`) passes even without CSR payload.
    let approval_attrs = csr_attrs("csr-sub", AdmissionOperation::Create)
        .with_subresource(Subresource::Custom("approval".to_owned()));
    let mut dummy = AdmissionObject::other(ObjectMeta::default());
    chain
        .admit(&approval_attrs, &mut dummy, None, &state)
        .unwrap();

    // 3. Wrong object type on CSR Create -> 403 Forbidden.
    let attrs = csr_attrs("panda", AdmissionOperation::Create);
    let err = chain.admit(&attrs, &mut dummy, None, &state).unwrap_err();
    assert_eq!(err.kind(), AdmissionErrorKind::Forbidden);
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.plugin(), CERT_SUBJECT_PLUGIN);
    assert!(
        err.message()
            .contains("expected type CertificateSigningRequest"),
        "unexpected error: {}",
        err.message()
    );

    // 4. Other signer with `O=system:masters` is NOT restricted by this plugin.
    let masters_pem = rk_authn::generate_csr("system:masters", &[SYSTEM_MASTERS_GROUP.to_owned()])
        .unwrap()
        .csr_pem
        .into_bytes();
    let mut other_signer_csr = csr_object(
        "kubelet-signer-csr",
        rk_authn::SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        masters_pem.clone(),
    );
    chain
        .admit(
            &csr_attrs("kubelet-signer-csr", AdmissionOperation::Create),
            &mut other_signer_csr,
            None,
            &state,
        )
        .unwrap();

    // 5. Invalid CSR bytes with kube-apiserver-client signer -> 403 Forbidden.
    let mut bad_csr = csr_object(
        "bear",
        KUBE_APISERVER_CLIENT_SIGNER_NAME,
        b"this is not a CSR".to_vec(),
    );
    let err = chain
        .admit(
            &csr_attrs("bear", AdmissionOperation::Create),
            &mut bad_csr,
            None,
            &state,
        )
        .unwrap_err();
    assert_eq!(err.kind(), AdmissionErrorKind::Forbidden);
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.plugin(), CERT_SUBJECT_PLUGIN);
    assert_eq!(
        err.message(),
        r#"certificatesigningrequests.certificates.k8s.io "bear" is forbidden: failed to parse CSR: PEM block type must be CERTIFICATE REQUEST"#
    );

    // 6. Non-masters group with kube-apiserver-client signer -> allowed.
    let ok_pem = rk_authn::generate_csr("alice", &["system:admin".to_owned()])
        .unwrap()
        .csr_pem
        .into_bytes();
    let mut ok_csr = csr_object("ok-csr", KUBE_APISERVER_CLIENT_SIGNER_NAME, ok_pem);
    chain
        .admit(
            &csr_attrs("ok-csr", AdmissionOperation::Create),
            &mut ok_csr,
            None,
            &state,
        )
        .unwrap();

    // 7. Single `O=system:masters` with kube-apiserver-client signer -> 403 Forbidden.
    let mut masters_csr = csr_object(
        "pooh",
        KUBE_APISERVER_CLIENT_SIGNER_NAME,
        masters_pem.clone(),
    );
    let err = chain
        .admit(
            &csr_attrs("pooh", AdmissionOperation::Create),
            &mut masters_csr,
            None,
            &state,
        )
        .unwrap_err();
    assert_eq!(err.kind(), AdmissionErrorKind::Forbidden);
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.plugin(), CERT_SUBJECT_PLUGIN);
    assert_eq!(
        err.message(),
        r#"certificatesigningrequests.certificates.k8s.io "pooh" is forbidden: use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"#
    );

    // 8. Multiple `O` values including `system:masters` -> 403 Forbidden.
    let multi_org_pem = rk_authn::generate_csr(
        "sneaky",
        &[
            "developers".to_owned(),
            SYSTEM_MASTERS_GROUP.to_owned(),
            "ops".to_owned(),
        ],
    )
    .unwrap()
    .csr_pem
    .into_bytes();
    let mut multi_csr = csr_object(
        "multi-org",
        KUBE_APISERVER_CLIENT_SIGNER_NAME,
        multi_org_pem,
    );
    let err = chain
        .admit(
            &csr_attrs("multi-org", AdmissionOperation::Create),
            &mut multi_csr,
            None,
            &state,
        )
        .unwrap_err();
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.plugin(), CERT_SUBJECT_PLUGIN);

    // 9. Update/Delete operations are ignored (upstream Create-only handler).
    let mut update_csr = csr_object("pooh-upd", KUBE_APISERVER_CLIENT_SIGNER_NAME, masters_pem);
    chain
        .admit(
            &csr_attrs("pooh-upd", AdmissionOperation::Update),
            &mut update_csr,
            None,
            &state,
        )
        .unwrap();
    chain
        .admit(
            &csr_attrs("pooh-upd", AdmissionOperation::Delete),
            &mut update_csr,
            None,
            &state,
        )
        .unwrap();

    // 10. BMPString O="system:masters\0" (trailing U+0000 stripped per Go
    //     encoding/asn1.parseBMPString) -> 403 Forbidden.
    let synthetic_csr = |org_tag: u8, org_bytes: &[u8]| -> Vec<u8> {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(body.len() + 3);
            out.push(tag);
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else {
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        }
        let org_atv = tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, 0x0A]), tlv(org_tag, org_bytes)].concat(),
        );
        let subject = tlv(0x30, &tlv(0x31, &org_atv));
        let ed_alg = tlv(0x30, &tlv(0x06, &[0x2B, 0x65, 0x70]));
        let mut pub_bits = vec![0x00];
        pub_bits.extend_from_slice(&[0x42; 32]);
        let spki = tlv(0x30, &[ed_alg.clone(), tlv(0x03, &pub_bits)].concat());
        let cri = tlv(
            0x30,
            &[tlv(0x02, &[0x00]), subject, spki, tlv(0xA0, &[])].concat(),
        );
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(&[0x11; 64]);
        let der = tlv(0x30, &[cri, ed_alg, tlv(0x03, &sig_bits)].concat());
        rk_authn::encode_pem("CERTIFICATE REQUEST", &der).into_bytes()
    };

    let mut bmp_masters = Vec::new();
    for ch in SYSTEM_MASTERS_GROUP.encode_utf16() {
        bmp_masters.extend_from_slice(&ch.to_be_bytes());
    }
    bmp_masters.extend_from_slice(&[0x00, 0x00]);
    let mut bmp_csr = csr_object(
        "bmp-masters",
        KUBE_APISERVER_CLIENT_SIGNER_NAME,
        synthetic_csr(0x1E, &bmp_masters),
    );
    let err = chain
        .admit(
            &csr_attrs("bmp-masters", AdmissionOperation::Create),
            &mut bmp_csr,
            None,
            &state,
        )
        .unwrap_err();
    assert_eq!(err.kind(), AdmissionErrorKind::Forbidden);
    assert_eq!(err.status_code(), 403);
    assert_eq!(
        err.message(),
        r#"certificatesigningrequests.certificates.k8s.io "bmp-masters" is forbidden: use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"#
    );

    // 11. Benign PrintableString ("R&D") and TeletexString Latin-1 ("Café") -> allowed.
    for (name, tag, bytes) in [
        ("printable-amp", 0x13u8, &b"R&D"[..]),
        ("teletex-latin1", 0x14u8, &b"Caf\xe9"[..]),
    ] {
        let mut csr = csr_object(
            name,
            KUBE_APISERVER_CLIENT_SIGNER_NAME,
            synthetic_csr(tag, bytes),
        );
        chain
            .admit(
                &csr_attrs(name, AdmissionOperation::Create),
                &mut csr,
                None,
                &state,
            )
            .unwrap();
    }

    // 12. Two-block PEM where block 1 carries O=system:masters with a nonzero
    //     unused trailing base64 padding bit (`=` AND `==`) and block 2 is
    //     benign: must select block 1 (matching Go encoding/pem.Decode) and
    //     return 403 Forbidden. Uses deterministic fixed-length Ed25519 DER so
    //     CN lengths differing by 0, 1, 2 bytes deterministically hit both
    //     `len % 3 == 1` (`==`) and `len % 3 == 2` (`=`) with 0% flake.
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
    let deterministic_csr = |cn: &str, org: &str| -> String {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(body.len() + 3);
            out.push(tag);
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else {
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        }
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
        let mut pub_bits = vec![0x00];
        pub_bits.extend_from_slice(&[0x42; 32]);
        let spki = tlv(0x30, &[ed_alg.clone(), tlv(0x03, &pub_bits)].concat());
        let cri = tlv(
            0x30,
            &[tlv(0x02, &[0x00]), subject, spki, tlv(0xA0, &[])].concat(),
        );
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(&[0x11; 64]);
        let der = tlv(0x30, &[cri, ed_alg, tlv(0x03, &sig_bits)].concat());
        rk_authn::encode_pem("CERTIFICATE REQUEST", &der)
    };
    let benign_pem = deterministic_csr("bob", "developers");
    let mut tested_single_pad = false;
    let mut tested_double_pad = false;
    for cn in ["eve", "eve1", "eve12"] {
        let candidate = deterministic_csr(cn, SYSTEM_MASTERS_GROUP);
        let Some((mutated, pads)) = flip_unused_pad_bit(&candidate) else {
            continue;
        };
        let two_block_pem = format!("{mutated}{benign_pem}");
        let name = format!("padded-masters-first-{pads}");
        let mut two_block_csr = csr_object(
            &name,
            KUBE_APISERVER_CLIENT_SIGNER_NAME,
            two_block_pem.into_bytes(),
        );
        let err = chain
            .admit(
                &csr_attrs(&name, AdmissionOperation::Create),
                &mut two_block_csr,
                None,
                &state,
            )
            .unwrap_err();
        assert_eq!(err.kind(), AdmissionErrorKind::Forbidden);
        assert_eq!(err.status_code(), 403);
        assert_eq!(
            err.message(),
            format!(
                r#"certificatesigningrequests.certificates.k8s.io "{name}" is forbidden: use of kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"#
            )
        );
        if pads == 1 {
            tested_single_pad = true;
        } else if pads == 2 {
            tested_double_pad = true;
        }
    }
    assert!(
        tested_single_pad && tested_double_pad,
        "expected deterministic `=` and `==` trailing-bit admission checks"
    );
}

#[test]
fn default_ingress_class_matches_upstream_cases_and_tiebreaking() {
    let chain =
        AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::DefaultIngressClass));

    let make_ic = |name: &str, annotation: Option<&str>, ts: Time| {
        let annotations = annotation.map(|v| {
            let mut m = BTreeMap::new();
            m.insert(ANNOTATION_IS_DEFAULT_INGRESS_CLASS.to_owned(), v.to_owned());
            m
        });
        IngressClassInfo::from_ingress_class(&IngressClass {
            metadata: ObjectMeta {
                name: name.to_owned(),
                creation_timestamp: ts,
                annotations,
                ..ObjectMeta::default()
            },
            ..IngressClass::default()
        })
    };

    let non_default_false = make_ic(
        "nondefault-false",
        Some("false"),
        Time::from_unix_seconds(10),
    );
    let non_default_empty = make_ic("nondefault-empty", Some(""), Time::from_unix_seconds(10));
    let non_default_caps = make_ic("nondefault-caps", Some("TRUE"), Time::from_unix_seconds(10));
    let non_default_none = make_ic("nondefault-none", None, Time::from_unix_seconds(10));

    // 1. No default IngressClass -> spec.ingressClassName stays None.
    let mut state = FakeClusterState::with_defaults();
    for ic in [
        &non_default_false,
        &non_default_empty,
        &non_default_caps,
        &non_default_none,
    ] {
        state.add_ingress_class(ic.clone());
    }
    let attrs = ingress_attrs("default", "ing-none", AdmissionOperation::Create);
    let mut ing = ingress_object("default", "ing-none", None, None);
    chain.admit(&attrs, &mut ing, None, &state).unwrap();
    assert_eq!(ing.as_ingress().unwrap().spec.ingress_class_name, None);

    // 2. Single default -> sets spec.ingressClassName; idempotent on second run.
    let default1 = make_ic("default1", Some("true"), Time::ZERO);
    state.add_ingress_class(default1);
    let mut ing = ingress_object("default", "ing-one", None, None);
    chain.admit(&attrs, &mut ing, None, &state).unwrap();
    assert_eq!(
        ing.as_ingress().unwrap().spec.ingress_class_name.as_deref(),
        Some("default1")
    );
    let snapshot = ing.clone();
    chain.admit(&attrs, &mut ing, None, &state).unwrap();
    assert_eq!(ing, snapshot);

    // 3. Explicit spec.ingressClassName == Some("") -> NOT overwritten.
    let mut ing_empty = ingress_object("default", "ing-empty", Some(""), None);
    chain.admit(&attrs, &mut ing_empty, None, &state).unwrap();
    assert_eq!(
        ing_empty
            .as_ingress()
            .unwrap()
            .spec
            .ingress_class_name
            .as_deref(),
        Some("")
    );

    // 4. Explicit spec.ingressClassName == Some("foo") -> NOT overwritten.
    let mut ing_explicit = ingress_object("default", "ing-foo", Some("foo"), None);
    chain
        .admit(&attrs, &mut ing_explicit, None, &state)
        .unwrap();
    assert_eq!(
        ing_explicit
            .as_ingress()
            .unwrap()
            .spec
            .ingress_class_name
            .as_deref(),
        Some("foo")
    );

    // 5. Legacy annotation `kubernetes.io/ingress.class` (value "foo" or "") -> NOT overwritten.
    for val in ["foo", ""] {
        let mut ing_ann = ingress_object("default", "ing-ann", None, Some(val));
        chain.admit(&attrs, &mut ing_ann, None, &state).unwrap();
        assert_eq!(ing_ann.as_ingress().unwrap().spec.ingress_class_name, None);
    }

    // 6. Two defaults with identical creationTimestamp -> lowest alphabetical name wins.
    let default2 = make_ic("default2", Some("true"), Time::ZERO);
    state.add_ingress_class(default2);
    let mut ing_tie = ingress_object("default", "ing-tie", None, None);
    chain.admit(&attrs, &mut ing_tie, None, &state).unwrap();
    assert_eq!(
        ing_tie
            .as_ingress()
            .unwrap()
            .spec
            .ingress_class_name
            .as_deref(),
        Some("default1")
    );

    // 7. Two defaults with different creationTimestamps (even by 1ns) -> newest wins,
    //    even if its name is alphabetically greater!
    let mut timed_state = FakeClusterState::with_defaults();
    timed_state.add_ingress_class(make_ic(
        "aaa-older",
        Some("true"),
        Time::from_unix(1_640_995_200, 0),
    ));
    timed_state.add_ingress_class(make_ic(
        "zzz-newer",
        Some("true"),
        Time::from_unix(1_640_995_200, 1),
    ));
    let mut ing_newest = ingress_object("default", "ing-newest", None, None);
    chain
        .admit(&attrs, &mut ing_newest, None, &timed_state)
        .unwrap();
    assert_eq!(
        ing_newest
            .as_ingress()
            .unwrap()
            .spec
            .ingress_class_name
            .as_deref(),
        Some("zzz-newer")
    );

    // 8. Update / Delete / status subresource are untouched.
    for (op, sub) in [
        (AdmissionOperation::Update, None),
        (AdmissionOperation::Delete, None),
        (AdmissionOperation::Create, Some(Subresource::Status)),
    ] {
        let mut a = ingress_attrs("default", "ing-skip", op);
        if let Some(s) = sub {
            a = a.with_subresource(s);
        }
        let mut ing_skip = ingress_object("default", "ing-skip", None, None);
        chain.admit(&a, &mut ing_skip, None, &timed_state).unwrap();
        assert_eq!(ing_skip.as_ingress().unwrap().spec.ingress_class_name, None);
    }

    // 9. Wrong AdmissionObject type for ingresses Create -> 500 InternalError.
    let mut wrong_obj = AdmissionObject::other(ObjectMeta::default());
    let err = chain
        .admit(&attrs, &mut wrong_obj, None, &timed_state)
        .unwrap_err();
    assert_eq!(err.kind(), AdmissionErrorKind::Internal);
    assert_eq!(err.status_code(), 500);
    assert_eq!(err.plugin(), DEFAULT_INGRESS_PLUGIN);
}
