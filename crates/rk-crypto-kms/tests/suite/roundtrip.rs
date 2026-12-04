//! Round trips over `get`, `list_page`, `txn`, `batch_txn` and watch streams.

use bytes::Bytes;
use rk_crypto_kms::{
    AeadAlgorithm, EncryptionConfig, KmsEnvelopeOptions, KmsErrorKind, ResourceRule, Transformer,
    TransformerChain,
};
use rk_store_api::{
    BatchOp, BatchTxnRequest, KvStore, TxnOutcome, TxnRequest, WatchCursor, WatchEvent,
};

use crate::common::{
    MARKER, aead, block_on, committed, contains, kms, kms_with, local_kms, mem_store, secret_key,
    secret_value, secrets,
};

fn configs() -> Vec<(&'static str, &'static [u8], EncryptionConfig)> {
    vec![
        (
            "aead-aes",
            b"k8s:enc:rk-aead:v1:key1:",
            secrets(vec![aead("key1", AeadAlgorithm::Aes256Gcm, 1)]),
        ),
        (
            "aead-chacha",
            b"k8s:enc:rk-aead:v1:key2:",
            secrets(vec![aead("key2", AeadAlgorithm::ChaCha20Poly1305, 2)]),
        ),
        (
            "kms",
            b"k8s:enc:kms:v2:kms1:",
            secrets(vec![kms("kms1", local_kms("key-v1", 3))]),
        ),
        (
            "kms-rewrap",
            b"k8s:enc:kms:v2:kms2:",
            secrets(vec![kms_with(
                "kms2",
                local_kms("key-v1", 4),
                KmsEnvelopeOptions {
                    dek_max_writes: 2,
                    ..KmsEnvelopeOptions::default()
                },
            )]),
        ),
    ]
}

#[test]
fn get_list_txn_batch_roundtrip_with_ciphertext_at_rest() {
    for (label, prefix, cfg) in configs() {
        let store = mem_store(cfg);
        store.config().self_test().unwrap();
        let k = secret_key("default", "db");
        let v1 = secret_value("db", 1);

        // create → current is plaintext; raw store holds prefixed ciphertext.
        let out = block_on(store.txn(TxnRequest::create(k.clone(), v1.clone()))).unwrap();
        let TxnOutcome::Committed {
            rev: r1, current, ..
        } = out
        else {
            panic!("{label}: conflict");
        };
        assert_eq!(current.unwrap().value, v1, "{label}");
        let raw = block_on(store.inner().get(&k, None)).unwrap().0.unwrap();
        assert!(raw.value.starts_with(prefix), "{label}: stored prefix");
        assert!(
            !contains(&raw.value, MARKER.as_bytes()),
            "{label}: plaintext at rest"
        );
        assert_eq!(raw.mod_rev, r1);

        // get (latest and pinned revision).
        let (got, _) = block_on(store.get(&k, None)).unwrap();
        assert_eq!(got.unwrap().value, v1, "{label}");
        let (pinned, _) = block_on(store.get(&k, Some(r1))).unwrap();
        assert_eq!(pinned.unwrap().value, v1);

        // conflict carries the decrypted current value.
        let dup =
            block_on(store.txn(TxnRequest::create(k.clone(), secret_value("db", 9)))).unwrap();
        let TxnOutcome::Conflict { current, .. } = dup else {
            panic!("{label}: expected conflict");
        };
        assert_eq!(current.unwrap().value, v1);

        // rv_offset cannot address a ciphertext: rejected before commit, nothing written.
        let v2 = secret_value("db", 2);
        let rev_before = store.current_revision();
        assert_eq!(
            crate::common::crypto_kind(block_on(
                store.txn_typed(TxnRequest::update(k.clone(), r1, v2.clone()).with_rv_offset(3))
            )),
            KmsErrorKind::UnsupportedWrite,
            "{label}"
        );
        assert_eq!(store.current_revision(), rev_before);

        // update with precondition → prev plaintext.
        let out = block_on(store.txn(TxnRequest::update(k.clone(), r1, v2.clone()))).unwrap();
        let TxnOutcome::Committed {
            rev: r2,
            prev,
            current,
        } = out
        else {
            panic!("{label}: conflict");
        };
        assert_eq!(prev.unwrap().value, v1);
        assert_eq!(current.unwrap().value, v2);
        assert_eq!(block_on(store.get(&k, None)).unwrap().0.unwrap().value, v2);
        assert_eq!(
            block_on(store.get(&k, Some(r1))).unwrap().0.unwrap().value,
            v1
        );

        // Non-secret keys pass through byte-identical.
        let cm_key = Bytes::from_static(b"/registry/configmaps/default/cfg");
        let cm_val = Bytes::from_static(b"{\"kind\":\"ConfigMap\",\"data\":{\"a\":\"plain\"}}");
        committed(block_on(store.txn(TxnRequest::put(cm_key.clone(), cm_val.clone()))).unwrap());
        let raw_cm = block_on(store.inner().get(&cm_key, None))
            .unwrap()
            .0
            .unwrap();
        assert_eq!(raw_cm.value, cm_val);

        // Atomic batch: two Secrets + one ConfigMap at a single revision.
        let (ka, kb) = (secret_key("ns2", "a"), secret_key("ns2", "b"));
        let resp = block_on(store.batch_txn(BatchTxnRequest::new(vec![
            BatchOp::put(ka.clone(), secret_value("a", 1)),
            BatchOp::put(kb.clone(), secret_value("b", 1)),
            BatchOp::put(cm_key.clone(), Bytes::from_static(b"cm-2")),
            BatchOp::delete(k.clone()),
        ])))
        .unwrap();
        assert!(resp.mutated);
        assert_eq!(
            resp.results[0].current.as_ref().unwrap().value,
            secret_value("a", 1)
        );
        assert_eq!(
            resp.results[1].current.as_ref().unwrap().value,
            secret_value("b", 1)
        );
        assert_eq!(resp.results[2].prev.as_ref().unwrap().value, cm_val);
        assert_eq!(
            resp.results[3].prev.as_ref().unwrap().value,
            v2,
            "{label}: deleted prev"
        );
        for key in [&ka, &kb] {
            let raw = block_on(store.inner().get(key, None)).unwrap().0.unwrap();
            assert!(raw.value.starts_with(prefix));
            assert!(!contains(&raw.value, MARKER.as_bytes()));
        }

        // Paginated list over secrets and over a mixed prefix.
        let mut seen = Vec::new();
        let mut after: Option<Bytes> = None;
        loop {
            let page = block_on(store.list_page(b"/registry/secrets/", after.as_deref(), 1, None))
                .unwrap();
            seen.extend(
                page.entries
                    .iter()
                    .map(|e| (e.key.clone(), e.value.clone())),
            );
            match page.continue_after {
                Some(c) => after = Some(c),
                None => break,
            }
        }
        assert_eq!(
            seen,
            vec![
                (ka.clone(), secret_value("a", 1)),
                (kb.clone(), secret_value("b", 1))
            ]
        );
        let all = block_on(store.list_page(b"/registry/", None, 100, None)).unwrap();
        assert_eq!(all.entries.len(), 3);
        assert_eq!(all.entries[0].value, Bytes::from_static(b"cm-2"));

        // Delete via txn: prev decrypted.
        let out = block_on(store.txn(TxnRequest::delete(ka.clone(), None))).unwrap();
        let TxnOutcome::Committed { prev, current, .. } = out else {
            panic!("conflict");
        };
        assert_eq!(prev.unwrap().value, secret_value("a", 1));
        assert!(current.is_none());
        assert!(r2 > r1);
    }
}

#[test]
fn watch_streams_decrypt_entry_and_prev() {
    for (label, prefix, cfg) in configs() {
        let store = mem_store(cfg);
        let r0 = store.current_revision();
        let mut w = store.subscribe(b"/registry/", r0).unwrap();
        let mut raw_w = store.inner().subscribe(b"/registry/secrets/", r0).unwrap();
        let k = secret_key("default", "tls");
        let cm = Bytes::from_static(b"/registry/configmaps/default/x");
        let r1 = committed(
            block_on(store.txn(TxnRequest::create(k.clone(), secret_value("tls", 1)))).unwrap(),
        );
        committed(
            block_on(store.txn(TxnRequest::put(cm.clone(), Bytes::from_static(b"cm")))).unwrap(),
        );
        committed(
            block_on(store.txn(TxnRequest::update(k.clone(), r1, secret_value("tls", 2)))).unwrap(),
        );
        committed(block_on(store.txn(TxnRequest::delete(k.clone(), None))).unwrap());

        let mut events = Vec::new();
        while let Some(ev) = w.try_next().unwrap() {
            events.push(ev);
        }
        assert_eq!(events.len(), 4, "{label}");
        match &events[0] {
            WatchEvent::Added { entry } => assert_eq!(entry.value, secret_value("tls", 1)),
            other => panic!("{label}: {other:?}"),
        }
        match &events[1] {
            WatchEvent::Added { entry } => assert_eq!(entry.value, Bytes::from_static(b"cm")),
            other => panic!("{label}: {other:?}"),
        }
        match &events[2] {
            WatchEvent::Modified { entry, prev } => {
                assert_eq!(entry.value, secret_value("tls", 2));
                assert_eq!(prev.value, secret_value("tls", 1));
            }
            other => panic!("{label}: {other:?}"),
        }
        match &events[3] {
            WatchEvent::Deleted { prev, .. } => assert_eq!(prev.value, secret_value("tls", 2)),
            other => panic!("{label}: {other:?}"),
        }

        // The raw cursor sees only ciphertext.
        let mut raw_events = 0;
        while let Some(ev) = raw_w.try_next().unwrap() {
            raw_events += 1;
            if let WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } = &ev {
                assert!(entry.value.starts_with(prefix));
                assert!(!contains(&entry.value, MARKER.as_bytes()));
            }
        }
        assert_eq!(raw_events, 3);

        // WatchList: synthetic ADDED (decrypted) then the initial-events-end bookmark.
        committed(
            block_on(store.txn(TxnRequest::create(k.clone(), secret_value("tls", 3)))).unwrap(),
        );
        let mut wl = store.watch_list(b"/registry/secrets/").unwrap();
        match wl.try_next().unwrap().unwrap() {
            WatchEvent::Added { entry } => assert_eq!(entry.value, secret_value("tls", 3)),
            other => panic!("{label}: {other:?}"),
        }
        assert!(matches!(
            wl.try_next().unwrap().unwrap(),
            WatchEvent::Bookmark {
                initial_events_end: true,
                ..
            }
        ));
    }
}

#[test]
fn every_write_gets_a_fresh_salt_and_nonce() {
    let store = mem_store(secrets(vec![aead("k", AeadAlgorithm::Aes256Gcm, 7)]));
    let k = secret_key("a", "b");
    let v = secret_value("b", 1);
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..64 {
        committed(block_on(store.txn(TxnRequest::put(k.clone(), v.clone()))).unwrap());
        let raw = block_on(store.inner().get(&k, None)).unwrap().0.unwrap();
        assert!(seen.insert(raw.value.to_vec()), "ciphertext repeated");
    }
}

#[test]
fn kms_dek_is_cached_and_regenerated_after_write_budget() {
    let provider = local_kms("key-v1", 9);
    let store = mem_store(secrets(vec![kms_with(
        "kms1",
        provider,
        KmsEnvelopeOptions {
            dek_max_writes: 3,
            ..KmsEnvelopeOptions::default()
        },
    )]));
    for i in 0..7u32 {
        let name = format!("s{i}");
        committed(
            block_on(store.txn(TxnRequest::put(
                secret_key("ns", &name),
                secret_value(&name, i),
            )))
            .unwrap(),
        );
    }
    let cfg = store.config();
    let t = cfg.rules()[0].chain().write_transformer().as_kms().unwrap();
    assert_eq!(t.stats().dek_generations, 3, "7 writes / budget 3");
    assert_eq!(t.current_key_id().as_deref(), Some("key-v1"));
    for i in 0..7u32 {
        let name = format!("s{i}");
        let (e, _) = block_on(store.get(&secret_key("ns", &name), None)).unwrap();
        assert_eq!(e.unwrap().value, secret_value(&name, i));
    }
    assert_eq!(t.stats().kms_decrypts, 0, "every read hit the DEK cache");
    cfg.clear_dek_caches();
    let page = block_on(store.list_page(b"/registry/secrets/", None, 100, None)).unwrap();
    assert_eq!(page.entries.len(), 7);
    assert_eq!(t.stats().kms_decrypts, 3, "one unwrap per distinct DEK");
}

#[test]
fn config_validation_and_self_test() {
    let chain = || TransformerChain::new(vec![Transformer::identity()]).unwrap();
    assert_eq!(
        ResourceRule::new("/registry/secrets", chain())
            .unwrap_err()
            .kind(),
        KmsErrorKind::InvalidConfig
    );
    let dup = EncryptionConfig::new(vec![
        ResourceRule::new("/registry/secrets/", chain()).unwrap(),
        ResourceRule::new("/registry/secrets/", chain()).unwrap(),
    ]);
    assert_eq!(dup.unwrap_err().kind(), KmsErrorKind::InvalidConfig);
    assert_eq!(
        TransformerChain::new(Vec::new()).unwrap_err().kind(),
        KmsErrorKind::InvalidConfig
    );
    assert_eq!(
        TransformerChain::new(vec![
            aead("same", AeadAlgorithm::Aes256Gcm, 1),
            aead("same", AeadAlgorithm::ChaCha20Poly1305, 2),
        ])
        .unwrap_err()
        .kind(),
        KmsErrorKind::InvalidConfig
    );
    assert!(
        Transformer::aead("bad:name", AeadAlgorithm::Aes256Gcm, crate::common::key(1)).is_err()
    );

    // Longest prefix wins; configmaps get their own chain.
    let cfg = EncryptionConfig::new(vec![
        ResourceRule::new("/registry/", chain()).unwrap(),
        ResourceRule::new(
            "/registry/configmaps/",
            TransformerChain::single(aead("cm", AeadAlgorithm::Aes256Gcm, 5)),
        )
        .unwrap(),
    ])
    .unwrap();
    cfg.self_test().unwrap();
    let cm = cfg
        .encrypt_value(b"/registry/configmaps/a/b", &Bytes::from_static(b"x"))
        .unwrap();
    assert!(cm.starts_with(b"k8s:enc:rk-aead:v1:cm:"));
    let pod = cfg
        .encrypt_value(b"/registry/pods/a/b", &Bytes::from_static(b"x"))
        .unwrap();
    assert_eq!(pod, Bytes::from_static(b"x"));

    let provider = local_kms("key-v1", 1);
    let kms_cfg = secrets(vec![kms("kms1", provider.clone())]);
    kms_cfg.self_test().unwrap();
    provider.set_available(false);
    assert_eq!(
        kms_cfg.self_test().unwrap_err().kind(),
        KmsErrorKind::ProviderUnavailable
    );
}

#[test]
fn debug_output_never_leaks_key_material() {
    let cfg = secrets(vec![
        aead("k1", AeadAlgorithm::Aes256Gcm, 0x41),
        kms("kms1", local_kms("key-v1", 0x42)),
    ]);
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("<redacted>"));
    for leak in ["65, 65", "66, 66", "AAAA", "BBBB", "0x41", "0x42"] {
        assert!(!dbg.contains(leak), "{leak} in {dbg}");
    }
    let store = mem_store(cfg);
    committed(
        block_on(store.txn(TxnRequest::put(secret_key("a", "b"), secret_value("b", 1)))).unwrap(),
    );
    // A failure's message carries neither key bytes nor plaintext.
    block_on(store.inner().txn(TxnRequest::put(
        secret_key("a", "c"),
        Bytes::from(format!("k8s:enc:rk-aead:v1:k1:{MARKER}")),
    )))
    .unwrap();
    let e = block_on(store.get_typed(&secret_key("a", "c"), None)).unwrap_err();
    let msg = format!("{e} {e:?}");
    assert!(!msg.contains(MARKER), "{msg}");
    assert_eq!(e.crypto_kind(), Some(KmsErrorKind::UnsupportedFormat));
}
