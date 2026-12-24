//! Payload builders: ConfigMap / Secret / downwardAPI / token / projected,
//! plus token rotation thresholds.

use std::collections::BTreeMap;

use rk_projected::{
    ConfigMapData, ConfigMapProjection, DEFAULT_MODE, DownwardApiField, DownwardApiItem, Error,
    KeyToPath, MAX_PATH_DEPTH, MAX_REFRESH_INTERVAL_SECONDS, PodMetadata, ProjectionSource,
    SecretData, SecretProjection, ServiceAccountTokenProjection, TOKEN_OWNER_MODE, TokenLifetime,
    configmap_payload, downward_api_payload, format_map, go_quote, projected_payload,
    secret_payload, token_file_mode, token_payload, validate_item_path,
};

fn cm() -> ConfigMapData {
    ConfigMapData {
        data: BTreeMap::from([
            ("app.conf".into(), "port=80".into()),
            ("log".into(), "debug".into()),
        ]),
        binary_data: BTreeMap::from([("blob".into(), vec![0, 1, 2])]),
    }
}

fn ktp(key: &str, path: &str, mode: Option<u32>) -> KeyToPath {
    KeyToPath {
        key: key.into(),
        path: path.into(),
        mode,
        user: None,
    }
}

#[test]
fn configmap_all_keys_and_items() {
    let data = cm();
    let all = configmap_payload(
        &ConfigMapProjection {
            name: "cfg",
            object: Some(&data),
            items: &[],
            optional: false,
        },
        DEFAULT_MODE,
        None,
    )
    .unwrap();
    assert_eq!(all.keys().collect::<Vec<_>>(), ["app.conf", "blob", "log"]);
    assert_eq!(all["blob"].data, vec![0, 1, 2]);
    assert!(all.values().all(|f| f.mode == 0o644));

    let items = [
        ktp("app.conf", "etc/app.conf", Some(0o400)),
        ktp("blob", "bin/blob", None),
    ];
    let some = configmap_payload(
        &ConfigMapProjection {
            name: "cfg",
            object: Some(&data),
            items: &items,
            optional: false,
        },
        0o640,
        None,
    )
    .unwrap();
    assert_eq!(some.len(), 2);
    assert_eq!(some["etc/app.conf"].mode, 0o400);
    assert_eq!(some["bin/blob"].mode, 0o640);
}

#[test]
fn configmap_missing_object_and_keys() {
    let data = cm();
    let missing = ConfigMapProjection {
        name: "nope",
        object: None,
        items: &[],
        optional: false,
    };
    assert!(matches!(
        configmap_payload(&missing, DEFAULT_MODE, None),
        Err(Error::MissingObject { .. })
    ));
    let optional = ConfigMapProjection {
        optional: true,
        ..missing
    };
    assert!(
        configmap_payload(&optional, DEFAULT_MODE, None)
            .unwrap()
            .is_empty()
    );

    let items = [ktp("absent", "x", None), ktp("log", "log", None)];
    let strict = ConfigMapProjection {
        name: "cfg",
        object: Some(&data),
        items: &items,
        optional: false,
    };
    assert!(matches!(
        configmap_payload(&strict, DEFAULT_MODE, None),
        Err(Error::MissingKey { .. })
    ));
    let lax = ConfigMapProjection {
        optional: true,
        ..strict
    };
    assert_eq!(
        configmap_payload(&lax, DEFAULT_MODE, None).unwrap().len(),
        1
    );
}

#[test]
fn item_path_and_mode_validation() {
    let data = cm();
    for bad in ["../escape", "/abs", "..data", "a/../../b", ""] {
        let items = [ktp("log", bad, None)];
        let p = ConfigMapProjection {
            name: "cfg",
            object: Some(&data),
            items: &items,
            optional: false,
        };
        assert!(
            matches!(
                configmap_payload(&p, DEFAULT_MODE, None),
                Err(Error::InvalidItemPath { .. })
            ),
            "{bad:?}"
        );
    }
    let items = [ktp("log", "log", Some(0o4755))];
    let p = ConfigMapProjection {
        name: "cfg",
        object: Some(&data),
        items: &items,
        optional: false,
    };
    assert!(matches!(
        configmap_payload(&p, DEFAULT_MODE, None),
        Err(Error::InvalidMode { .. })
    ));
}

#[test]
fn secret_payload_bytes() {
    let s = SecretData {
        data: BTreeMap::from([("tls.key".into(), b"KEY".to_vec())]),
    };
    let p = secret_payload(
        &SecretProjection {
            name: "tls",
            object: Some(&s),
            items: &[],
            optional: false,
        },
        0o600,
        Some(7),
    )
    .unwrap();
    assert_eq!(p["tls.key"].data, b"KEY");
    assert_eq!((p["tls.key"].mode, p["tls.key"].fs_user), (0o600, Some(7)));
}

#[test]
fn downward_api_formats_like_upstream() {
    let pod = PodMetadata {
        name: "web-0".into(),
        namespace: "prod".into(),
        uid: "1234-abcd".into(),
        labels: BTreeMap::from([
            ("app".into(), "web".into()),
            ("tier".into(), "front \"end\"\n".into()),
        ]),
        annotations: BTreeMap::from([("note".into(), "tab\there\\".into())]),
    };
    let items = [
        DownwardApiItem {
            path: "name".into(),
            field: DownwardApiField::Name,
            mode: None,
            user: None,
        },
        DownwardApiItem {
            path: "ns".into(),
            field: DownwardApiField::Namespace,
            mode: Some(0o400),
            user: None,
        },
        DownwardApiItem {
            path: "uid".into(),
            field: DownwardApiField::Uid,
            mode: None,
            user: None,
        },
        DownwardApiItem {
            path: "labels".into(),
            field: DownwardApiField::Labels,
            mode: None,
            user: None,
        },
        DownwardApiItem {
            path: "annotations".into(),
            field: DownwardApiField::Annotations,
            mode: None,
            user: None,
        },
        DownwardApiItem {
            path: "cpu_limit".into(),
            field: DownwardApiField::Resolved(b"2".to_vec()),
            mode: None,
            user: None,
        },
    ];
    let p = downward_api_payload(&items, &pod, DEFAULT_MODE, None).unwrap();
    assert_eq!(p["name"].data, b"web-0");
    assert_eq!(p["ns"].mode, 0o400);
    assert_eq!(
        String::from_utf8(p["labels"].data.clone()).unwrap(),
        "app=\"web\"\ntier=\"front \\\"end\\\"\\n\""
    );
    assert_eq!(
        String::from_utf8(p["annotations"].data.clone()).unwrap(),
        "note=\"tab\\there\\\\\""
    );
    assert_eq!(p["cpu_limit"].data, b"2");
    assert_eq!(go_quote("é\u{1}\u{7f}"), "\"é\\x01\\x7f\"");
    assert_eq!(format_map(&BTreeMap::new()), "");
}

#[test]
fn token_expiration_validation() {
    for bad in [0, 599, (1_i64 << 32) + 1, -1] {
        let p = ServiceAccountTokenProjection {
            path: "token".into(),
            audience: None,
            expiration_seconds: bad,
        };
        assert!(
            matches!(
                token_payload(&p, b"t", 0o600, None, None, None),
                Err(Error::InvalidTokenExpiration(_))
            ),
            "{bad}"
        );
    }
    let p = ServiceAccountTokenProjection {
        path: "token".into(),
        audience: None,
        expiration_seconds: 600,
    };
    assert_eq!(
        token_payload(&p, b"t", 0o600, None, None, None).unwrap()["token"].data,
        b"t"
    );
}

#[test]
fn projected_merges_in_order_later_wins() {
    let data = cm();
    let secret = SecretData {
        data: BTreeMap::from([("log".into(), b"from-secret".to_vec())]),
    };
    let pod = PodMetadata {
        namespace: "prod".into(),
        ..PodMetadata::default()
    };
    let dapi = [DownwardApiItem {
        path: "namespace".into(),
        field: DownwardApiField::Namespace,
        mode: None,
        user: None,
    }];
    let tok = ServiceAccountTokenProjection {
        path: "token".into(),
        audience: None,
        expiration_seconds: 3600,
    };
    let sources = [
        ProjectionSource::ConfigMap(ConfigMapProjection {
            name: "cfg",
            object: Some(&data),
            items: &[],
            optional: false,
        }),
        ProjectionSource::Secret(SecretProjection {
            name: "s",
            object: Some(&secret),
            items: &[],
            optional: false,
        }),
        ProjectionSource::DownwardApi {
            items: &dapi,
            pod: &pod,
        },
        ProjectionSource::ServiceAccountToken {
            projection: &tok,
            token: b"jwt",
            fs_user: Some(1000),
            fs_group: None,
        },
    ];
    let merged = projected_payload(&sources, 0o640, None, None).unwrap();
    assert_eq!(
        merged.payload["log"].data, b"from-secret",
        "later source wins"
    );
    assert_eq!(merged.overridden, vec!["log".to_owned()]);
    assert_eq!(merged.payload["namespace"].data, b"prod");
    assert_eq!(merged.payload["token"].data, b"jwt");
    assert_eq!(
        (
            merged.payload["token"].mode,
            merged.payload["token"].fs_user
        ),
        (0o600, Some(1000)),
        "fsUser set: token is 0600 like upstream projected.go"
    );
    assert_eq!(merged.payload["app.conf"].mode, 0o640);
    assert_eq!(merged.payload.len(), 5);
}

#[test]
fn rotation_threshold_is_min_80pct_ttl_24h() {
    let one_hour = TokenLifetime::new(1_000, 3600);
    assert_eq!(one_hour.ttl(), 3600);
    assert_eq!(one_hour.refresh_at(), 1_000 + 2880);
    assert!(!one_hour.needs_refresh(1_000 + 2879));
    assert!(one_hour.needs_refresh(1_000 + 2880));
    assert_eq!(one_hour.refresh_at_with_jitter(10), 1_000 + 2870);
    assert_eq!(one_hour.refresh_at_with_jitter(1_000_000), 1_000);
    // 10 minute minimum.
    assert_eq!(TokenLifetime::new(0, 600).refresh_at(), 480);
    // 7-day tokens still rotate daily.
    let week = TokenLifetime::new(5, 7 * 86_400);
    assert_eq!(week.refresh_at(), 5 + MAX_REFRESH_INTERVAL_SECONDS);
    // Exactly 30h: 80% = 24h -> equal to the cap.
    assert_eq!(TokenLifetime::new(0, 30 * 3600).refresh_at(), 24 * 3600);
    // Non-multiple of 5 rounds down without overflow.
    assert_eq!(TokenLifetime::new(0, 7).refresh_at(), 5);
    assert_eq!(TokenLifetime::new(u64::MAX - 1, 3600).expires_at, u64::MAX);
}

/// HIGH: upstream `projected.go` writes the bound token `0600` whenever
/// `fsUser` or `fsGroup` is set (group bits then come from `fsGroup`), and
/// `defaultMode` otherwise.
#[test]
fn sa_token_mode_is_0600_with_fs_user_or_fs_group() {
    assert_eq!(token_file_mode(0o644, None, None), 0o644);
    assert_eq!(token_file_mode(0o644, Some(1000), None), TOKEN_OWNER_MODE);
    assert_eq!(token_file_mode(0o644, None, Some(2000)), 0o600);
    assert_eq!(token_file_mode(0o640, Some(1), Some(2)), 0o600);
    let tok = ServiceAccountTokenProjection {
        path: "token".into(),
        audience: None,
        expiration_seconds: 3600,
    };
    let src = |fs_user, fs_group| {
        [ProjectionSource::ServiceAccountToken {
            projection: &tok,
            token: b"jwt",
            fs_user,
            fs_group,
        }]
    };
    let mode = |fs_user, fs_group| {
        projected_payload(&src(fs_user, fs_group), DEFAULT_MODE, None, None)
            .unwrap()
            .payload["token"]
            .mode
    };
    assert_eq!(mode(None, None), 0o644);
    assert_eq!(mode(None, Some(2000)), 0o600);
    assert_eq!(mode(Some(1000), None), 0o600);
}

/// HIGH: a token source without its own `fs_user` / `fs_group` inherits the
/// volume-level ones (never shadowed by `None`), and the `0600` policy is
/// applied by `token_payload` itself for every caller.
#[test]
fn sa_token_inherits_volume_fs_user_and_fs_group() {
    let tok = ServiceAccountTokenProjection {
        path: "token".into(),
        audience: None,
        expiration_seconds: 3600,
    };
    let file = |token_user, token_group, vol_user, vol_group| {
        let src = [ProjectionSource::ServiceAccountToken {
            projection: &tok,
            token: b"jwt",
            fs_user: token_user,
            fs_group: token_group,
        }];
        let p = projected_payload(&src, DEFAULT_MODE, vol_user, vol_group).unwrap();
        (p.payload["token"].mode, p.payload["token"].fs_user)
    };
    // Volume-level fs_user only: inherited as owner, token becomes 0600.
    assert_eq!(file(None, None, Some(1000), None), (0o600, Some(1000)));
    // Volume-level fs_group only: 0600.
    assert_eq!(file(None, None, None, Some(2000)), (0o600, None));
    // Token-level values override the volume-level ones.
    assert_eq!(file(Some(7), None, Some(1000), None), (0o600, Some(7)));
    assert_eq!(
        file(None, Some(3), Some(1000), Some(2000)),
        (0o600, Some(1000))
    );
    // Neither: defaultMode.
    assert_eq!(file(None, None, None, None), (DEFAULT_MODE, None));
    // Non-token sources still get the volume fs_user and defaultMode.
    let data = cm();
    let src = [ProjectionSource::ConfigMap(ConfigMapProjection {
        name: "cfg",
        object: Some(&data),
        items: &[],
        optional: false,
    })];
    let p = projected_payload(&src, 0o640, Some(1000), Some(2000)).unwrap();
    assert_eq!(
        (p.payload["log"].mode, p.payload["log"].fs_user),
        (0o640, Some(1000))
    );

    // `token_payload` is the single entry point for the policy.
    let direct = |user, group, mode_override| {
        let p = token_payload(&tok, b"jwt", 0o644, mode_override, user, group).unwrap();
        (p["token"].mode, p["token"].fs_user)
    };
    assert_eq!(direct(None, None, None), (0o644, None));
    assert_eq!(
        direct(Some(1000), None, None),
        (TOKEN_OWNER_MODE, Some(1000))
    );
    assert_eq!(direct(None, Some(2000), None), (TOKEN_OWNER_MODE, None));
    // An explicit caller override wins.
    assert_eq!(
        direct(Some(1000), Some(2000), Some(0o440)),
        (0o440, Some(1000))
    );
}

/// HIGH: item paths deeper than `MAX_PATH_DEPTH` components are rejected
/// lexically (well below the 512-frame fd walker limit); `.` and empty
/// components do not count.
#[test]
fn item_path_depth_is_bounded_below_walker_limit() {
    let deep = |n: usize| vec!["d"; n].join("/");
    assert!(validate_item_path(&deep(MAX_PATH_DEPTH)).is_ok());
    assert!(validate_item_path(&format!("./{}", deep(MAX_PATH_DEPTH).replace('/', "/./"))).is_ok());
    assert!(validate_item_path(&deep(MAX_PATH_DEPTH).replace('/', "//")).is_ok());
    for n in [MAX_PATH_DEPTH + 1, 513, 1000, 2048] {
        let p = deep(n);
        assert!(p.len() <= 4096);
        assert!(
            matches!(validate_item_path(&p), Err(Error::InvalidItemPath { .. })),
            "{n} components accepted"
        );
    }
}

/// P0: `./..data` (and friends) clean to a writer-reserved name and must be
/// rejected *after* normalization.
#[test]
fn dot_slash_reserved_prefix_is_rejected_after_cleaning() {
    for bad in [
        "./..data",
        "./..data_tmp",
        ".//..data",
        "././..data/x",
        "./..2026_12_03_10_20_30.1",
        "./..anything",
    ] {
        assert!(
            matches!(validate_item_path(bad), Err(Error::InvalidItemPath { .. })),
            "{bad:?} must be rejected"
        );
    }
    for ok in ["a/..data", "./a/..b", "x..data", "./.data"] {
        assert!(validate_item_path(ok).is_ok(), "{ok:?}");
    }
}

/// Upstream `ResolvesFsUser` (KEP-5936): an item's `user` beats the
/// volume's `defaultUser`, and an item without one takes the default.
#[test]
fn item_user_overrides_the_default_user() {
    let data = cm();
    let secret = SecretData {
        data: BTreeMap::from([("a".into(), b"1".to_vec()), ("b".into(), b"2".to_vec())]),
    };
    let own = KeyToPath {
        user: Some(1001),
        ..ktp("a", "own", None)
    };
    let inherit = ktp("b", "inherit", Some(0o400));
    let items = [own, inherit];
    let secret_src = |items| SecretProjection {
        name: "s",
        object: Some(&secret),
        items,
        optional: false,
    };
    let owners = |p: &rk_projected::Payload| -> Vec<(String, Option<u32>)> {
        p.iter().map(|(k, f)| (k.clone(), f.fs_user)).collect()
    };
    for (default_user, want) in [(None, None), (Some(1000), Some(1000))] {
        let p = secret_payload(&secret_src(&items), DEFAULT_MODE, default_user).unwrap();
        assert_eq!(
            owners(&p),
            [("inherit".to_owned(), want), ("own".to_owned(), Some(1001))],
            "secret items with defaultUser {default_user:?}"
        );
        // Every key: only the default applies.
        let p = secret_payload(&secret_src(&[]), DEFAULT_MODE, default_user).unwrap();
        assert_eq!(owners(&p), [("a".to_owned(), want), ("b".to_owned(), want)]);

        let cm_items = [
            KeyToPath {
                user: Some(1001),
                ..ktp("app.conf", "own", None)
            },
            ktp("log", "inherit", None),
        ];
        let src = ConfigMapProjection {
            name: "cfg",
            object: Some(&data),
            items: &cm_items,
            optional: false,
        };
        let p = configmap_payload(&src, DEFAULT_MODE, default_user).unwrap();
        assert_eq!(
            owners(&p),
            [("inherit".to_owned(), want), ("own".to_owned(), Some(1001))],
            "configMap items with defaultUser {default_user:?}"
        );

        let item = |path: &str, user| DownwardApiItem {
            path: path.into(),
            field: DownwardApiField::Name,
            mode: None,
            user,
        };
        let p = downward_api_payload(
            &[item("own", Some(1001)), item("inherit", None)],
            &PodMetadata::default(),
            DEFAULT_MODE,
            default_user,
        )
        .unwrap();
        assert_eq!(
            owners(&p),
            [("inherit".to_owned(), want), ("own".to_owned(), Some(1001))],
            "downwardAPI items with defaultUser {default_user:?}"
        );
    }
}
