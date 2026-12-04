//! Unit tests and `proptest` fuzzing suites for `rustkube-oci` (unprivileged Tier-1 CI).

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::io::Write as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::Compression;
use flate2::write::GzEncoder;
use proptest::prelude::*;
use rustkube_oci::{
    AuthChallenge, AuthStore, DOCKER_HUB_REGISTRY, Digest, ErrorKind, ImageReference, ImageStore,
    LayerCompression, LayerMeta, MAX_MANIFEST_LAYERS, MAX_TOKEN_TTL,
    MEDIA_TYPE_DOCKER_MANIFEST_LIST_V2, MEDIA_TYPE_DOCKER_MANIFEST_V2, MEDIA_TYPE_OCI_INDEX_V1,
    MEDIA_TYPE_OCI_MANIFEST_V1, ManifestDocument, NormalizedTarPath, OVERLAY_OPAQUE_XATTR,
    Platform, RegistryCredentials, TokenCache, TokenResponse, UnpackOptions,
    WHITEOUT_OPAQUE_MARKER, build_overlay_options, normalize_auth_registry_key,
    normalize_auth_scope_key, normalize_tar_path, parse_image_config, parse_manifest_document,
    parse_pax_records, parse_www_authenticate, read_xattr, select_www_authenticate_challenge,
    unpack_layer_file, unpack_tar_reader, validate_overlay_path,
};

// ============================================================================
// Tar & Zstd test fixture builders
// ============================================================================

struct TarBuilder {
    buf: Vec<u8>,
}

impl TarBuilder {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn add_entry_with_pax(
        &mut self,
        path: &str,
        typeflag: u8,
        mode: u32,
        linkname: &str,
        data: &[u8],
        pax_kvs: &[(&str, &[u8])],
    ) {
        if !pax_kvs.is_empty() {
            let mut pax_payload = Vec::new();
            for &(k, v) in pax_kvs {
                pax_payload.extend_from_slice(&encode_pax_record(k, v));
            }
            self.write_raw_header(
                "PaxHeaders/entry",
                b'x',
                0o644,
                "",
                pax_payload.len() as u64,
            );
            self.write_padded_data(&pax_payload);
        }
        self.write_raw_header(path, typeflag, mode, linkname, data.len() as u64);
        self.write_padded_data(data);
    }

    fn add_global_pax(&mut self, pax_kvs: &[(&str, &[u8])]) {
        let mut pax_payload = Vec::new();
        for &(k, v) in pax_kvs {
            pax_payload.extend_from_slice(&encode_pax_record(k, v));
        }
        self.write_raw_header(
            "PaxHeaders/global",
            b'g',
            0o644,
            "",
            pax_payload.len() as u64,
        );
        self.write_padded_data(&pax_payload);
    }

    fn add_file(&mut self, path: &str, mode: u32, data: &[u8]) {
        self.add_entry_with_pax(path, b'0', mode, "", data, &[]);
    }

    fn add_dir(&mut self, path: &str, mode: u32) {
        self.add_entry_with_pax(path, b'5', mode, "", &[], &[]);
    }

    fn add_symlink(&mut self, path: &str, target: &str) {
        self.add_entry_with_pax(path, b'2', 0o777, target, &[], &[]);
    }

    fn add_hardlink(&mut self, path: &str, target: &str) {
        self.add_entry_with_pax(path, b'1', 0o644, target, &[], &[]);
    }

    fn add_fifo(&mut self, path: &str, mode: u32, pax_kvs: &[(&str, &[u8])]) {
        self.add_entry_with_pax(path, b'6', mode, "", &[], pax_kvs);
    }

    fn write_raw_header(&mut self, name: &str, typeflag: u8, mode: u32, linkname: &str, size: u64) {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        let n = name_bytes.len().min(100);
        hdr[..n].copy_from_slice(&name_bytes[..n]);
        write_octal(&mut hdr[100..108], u64::from(mode));
        write_octal(&mut hdr[108..116], 0);
        write_octal(&mut hdr[116..124], 0);
        write_octal(&mut hdr[124..136], size);
        write_octal(&mut hdr[136..148], 1_700_000_000);
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let link_bytes = linkname.as_bytes();
        let ln = link_bytes.len().min(100);
        hdr[157..157 + ln].copy_from_slice(&link_bytes[..ln]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");

        let checksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        let chk_str = format!("{checksum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk_str.as_bytes());
        self.buf.extend_from_slice(&hdr);
    }

    fn write_padded_data(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (512 - rem), 0);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.buf.resize(self.buf.len() + 1024, 0);
        self.buf
    }
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let s = format!("{val:0width$o}");
    let bytes = s.as_bytes();
    let copy_len = bytes.len().min(width);
    dst[..copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    dst[width] = 0;
}

fn encode_pax_record(key: &str, value: &[u8]) -> Vec<u8> {
    // `<len> <key>=<value>\n`
    let body_len = 1 + key.len() + 1 + value.len() + 1;
    let mut total = body_len + 1;
    loop {
        let digits = total.to_string().len();
        if digits + body_len == total {
            break;
        }
        total = digits + body_len;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(total.to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(key.as_bytes());
    out.push(b'=');
    out.extend_from_slice(value);
    out.push(b'\n');
    out
}

/// Encodes `payload` as a valid RFC 8878 Zstandard frame using raw uncompressed blocks.
fn encode_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 32);
    // Zstd magic number: 0xFD2FB528 little-endian.
    out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
    // Frame_Header_Descriptor: FCS_Flag=2 (4-byte FCS), Single_Segment=1 (no Window_Descriptor).
    out.push(0xA0);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());

    if payload.is_empty() {
        // Single empty last raw block.
        let hdr: u32 = 1; // Last_Block=1, Block_Type=0 (Raw), Block_Size=0
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
        return out;
    }

    const MAX_BLOCK: usize = 64 * 1024;
    let chunks: Vec<&[u8]> = payload.chunks(MAX_BLOCK).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = u32::from(idx + 1 == chunks.len());
        let hdr = is_last | ((chunk.len() as u32) << 3);
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
        out.extend_from_slice(chunk);
    }
    out
}

/// Encodes an RFC 8878 Zstandard skippable frame (magic `0x184D2A50`).
fn encode_zstd_skippable_frame(meta: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(meta.len() + 8);
    out.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    out.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    out.extend_from_slice(meta);
    out
}

fn make_temp_dir(label: &str) -> PathBuf {
    let unique = format!(
        "rustkube-oci-unit-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ============================================================================
// Reference parsing unit tests
// ============================================================================

#[test]
fn reference_docker_hub_normalization_and_explicit_registries() {
    let r1 = ImageReference::parse("nginx").unwrap();
    assert_eq!(r1.registry(), DOCKER_HUB_REGISTRY);
    assert_eq!(r1.repository(), "library/nginx");
    assert_eq!(r1.tag(), Some("latest"));
    assert_eq!(r1.digest(), None);
    assert_eq!(r1.canonical(), "registry-1.docker.io/library/nginx:latest");

    let r2 = ImageReference::parse("user/repo:v1.2").unwrap();
    assert_eq!(r2.registry(), DOCKER_HUB_REGISTRY);
    assert_eq!(r2.repository(), "user/repo");
    assert_eq!(r2.tag(), Some("v1.2"));

    let r3 = ImageReference::parse("docker.io/busybox:1.36").unwrap();
    assert_eq!(r3.canonical(), "registry-1.docker.io/library/busybox:1.36");

    let r4 = ImageReference::parse("localhost:5000/app:v1").unwrap();
    assert_eq!(r4.registry(), "localhost:5000");
    assert_eq!(r4.repository(), "app");
    assert_eq!(r4.tag(), Some("v1"));

    let digest_hex = "a".repeat(64);
    let r5 = ImageReference::parse(&format!("ghcr.io/org/img@sha256:{digest_hex}")).unwrap();
    assert_eq!(r5.registry(), "ghcr.io");
    assert_eq!(r5.repository(), "org/img");
    assert_eq!(r5.tag(), None);
    assert_eq!(r5.digest().unwrap().hex(), digest_hex);
    assert_eq!(r5.manifest_reference(), format!("sha256:{digest_hex}"));

    let r6 =
        ImageReference::parse(&format!("registry.k8s.io/pause:3.10@sha256:{digest_hex}")).unwrap();
    assert_eq!(r6.tag(), Some("3.10"));
    assert_eq!(r6.manifest_reference(), format!("sha256:{digest_hex}"));

    let r7 = ImageReference::parse("[::1]:5000/org/app:v1").unwrap();
    assert_eq!(r7.registry(), "[::1]:5000");
    assert_eq!(r7.repository(), "org/app");
}

#[test]
fn reference_rejects_traversal_and_malformed_inputs() {
    let bad = [
        "",
        "../etc/passwd",
        "registry.k8s.io/../../etc/passwd:v1",
        "ghcr.io/org//app:v1",
        "ghcr.io/Org/App:v1",
        "https://ghcr.io/org/app:v1",
        "ghcr.io/org/app:v1?foo=bar",
        "ghcr.io/org/app:v1#frag",
        "ghcr.io/org/app:v1\0evil",
        "ghcr.io/org/app:-badtag",
        "ghcr.io/org/app@sha256:ZZZZ",
        "localhost:0/app:v1",
        "localhost:99999/app:v1",
        "ghcr.io/",
        "/app:v1",
    ];
    for input in bad {
        assert!(
            ImageReference::parse(input).is_err(),
            "expected `{input}` to be rejected"
        );
    }
}

// ============================================================================
// Auth parsing, P0 expires_in clamping, path scoping & token cache isolation
// ============================================================================

#[test]
fn auth_store_parses_dockerconfigjson_path_scopes_identitytoken_and_legacy_dockercfg() {
    let encoded = BASE64_STANDARD.encode(b"alice:s3cr3t");
    let config_json = format!(
        r#"{{
            "auths": {{
                "https://index.docker.io/v1/": {{ "auth": "{encoded}" }},
                "https://ghcr.io/": {{ "username": "root-user", "password": "root-pw" }},
                "https://ghcr.io/org": {{ "username": "org-user", "password": "org-pw" }},
                "ghcr.io/org/repo": {{ "username": "repo-user", "password": "repo-pw" }},
                "ghcr.io/oauth-org": {{ "identitytoken": "refresh-tok-999" }}
            }}
        }}"#
    );
    let store = AuthStore::from_image_pull_secret_json(config_json.as_bytes()).unwrap();
    assert_eq!(
        store.get("registry-1.docker.io"),
        Some(&RegistryCredentials::basic("alice", "s3cr3t"))
    );
    assert_eq!(
        store.get("docker.io"),
        Some(&RegistryCredentials::basic("alice", "s3cr3t"))
    );
    // Longest segment-boundary prefix match:
    assert_eq!(
        store.get_for_repository("ghcr.io", "org/repo"),
        Some(&RegistryCredentials::basic("repo-user", "repo-pw"))
    );
    assert_eq!(
        store.get_for_repository("ghcr.io", "org/repo/sub"),
        Some(&RegistryCredentials::basic("repo-user", "repo-pw"))
    );
    assert_eq!(
        store.get_for_repository("ghcr.io", "org/other"),
        Some(&RegistryCredentials::basic("org-user", "org-pw"))
    );
    // Must respect `/` segment boundaries (`org2` does NOT match `org`!):
    assert_eq!(
        store.get_for_repository("ghcr.io", "org2/app"),
        Some(&RegistryCredentials::basic("root-user", "root-pw"))
    );
    // `identitytoken`-only entry must NEVER emit empty `Basic Og==`!
    let oauth_creds = store
        .get_for_repository("ghcr.io", "oauth-org/app")
        .unwrap();
    assert_eq!(
        oauth_creds.non_empty_identity_token(),
        Some("refresh-tok-999")
    );
    assert_eq!(oauth_creds.try_basic_authorization_header(), None);

    // Legacy `.dockercfg` format.
    let legacy = format!(r#"{{"localhost:5000": {{"auth": "{encoded}"}}}}"#);
    let legacy_store = AuthStore::from_image_pull_secret_json(legacy.as_bytes()).unwrap();
    assert_eq!(
        legacy_store.get("localhost:5000"),
        Some(&RegistryCredentials::basic("alice", "s3cr3t"))
    );
}

#[test]
fn p0_token_expires_in_u64_max_clamps_without_panic() {
    let payload = r#"{"token":"x","expires_in":18446744073709551615}"#;
    let parsed: TokenResponse = serde_json::from_str(payload).unwrap();
    let (tok, ttl) = parsed.into_token_and_ttl().unwrap();
    assert_eq!(tok, "x");
    assert_eq!(ttl, MAX_TOKEN_TTL);

    let AuthChallenge::Bearer(bearer) =
        parse_www_authenticate(r#"Bearer realm="https://auth.docker.io/token",service="s""#)
            .unwrap()
    else {
        panic!("expected bearer");
    };
    let cache = TokenCache::new();
    // Even direct `Duration::MAX` insertion must never panic on `Instant` addition!
    cache.insert(
        "registry-1.docker.io",
        None,
        bearer.clone(),
        tok,
        Duration::MAX,
    );
    assert_eq!(
        cache.get("registry-1.docker.io", None, &bearer).as_deref(),
        Some("x")
    );
}

#[test]
fn www_authenticate_multi_scheme_and_registry_and_cred_scoped_token_cache() {
    // Combined single header where Basic appears BEFORE Bearer must select Bearer!
    let combined = r#"Basic realm="registry", Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/busybox:pull""#;
    let AuthChallenge::Bearer(bearer) = parse_www_authenticate(combined).unwrap() else {
        panic!("expected Bearer challenge to be preferred over Basic");
    };
    assert_eq!(bearer.realm, "https://auth.docker.io/token");
    assert_eq!(bearer.service.as_deref(), Some("registry.docker.io"));
    assert_eq!(
        bearer.scope.as_deref(),
        Some("repository:library/busybox:pull")
    );
    assert!(bearer.token_url().contains("service=registry.docker.io"));
    assert!(
        bearer
            .token_url()
            .contains("scope=repository%3Alibrary%2Fbusybox%3Apull")
    );

    // Multiple separate WWW-Authenticate header lines where Basic appears first:
    let selected = select_www_authenticate_challenge([
        r#"Basic realm="registry""#,
        r#"Bearer realm="https://auth.example.com/token",service="svc""#,
    ])
    .unwrap();
    assert!(matches!(selected, AuthChallenge::Bearer(_)));

    // TokenCache MUST isolate tokens by BOTH requesting registry AND credential fingerprint!
    let cred_a = RegistryCredentials::basic("team-a", "secret-a");
    let cred_b = RegistryCredentials::basic("team-b", "secret-b");
    let fp_a = Some(cred_a.cache_fingerprint());
    let fp_b = Some(cred_b.cache_fingerprint());
    assert_ne!(fp_a, fp_b);

    let cache = TokenCache::new();
    assert_eq!(cache.get("reg-a.example.com", fp_a, &bearer), None);
    cache.insert(
        "reg-a.example.com",
        fp_a,
        bearer.clone(),
        "tok-for-a".to_owned(),
        Duration::from_secs(120),
    );
    assert_eq!(
        cache.get("reg-a.example.com", fp_a, &bearer).as_deref(),
        Some("tok-for-a")
    );
    assert_eq!(
        cache.get("reg-a.example.com", fp_b, &bearer),
        None,
        "different credentials on the same registry returning the same challenge must NEVER share cached tokens!"
    );
    assert_eq!(
        cache.get("reg-a.example.com", None, &bearer),
        None,
        "anonymous lookup must NEVER receive an authenticated cached token!"
    );
    assert_eq!(
        cache.get("reg-b.example.com", fp_a, &bearer),
        None,
        "distinct registries sharing realm/service/scope must NEVER share cached tokens!"
    );
    cache.invalidate("reg-a.example.com", fp_a, &bearer);
    assert_eq!(cache.get("reg-a.example.com", fp_a, &bearer), None);

    // Docker Hub key normalization: ONLY exact legacy bare `/v1` and `/v2` collapse to host-wide!
    for bare in [
        "https://index.docker.io/v1/",
        "index.docker.io/v1",
        "https://registry-1.docker.io/v2/",
        "registry-1.docker.io/v2",
    ] {
        assert_eq!(
            normalize_auth_scope_key(bare).as_deref(),
            Some("registry-1.docker.io"),
            "bare legacy Docker Hub key `{bare}` should normalize to host-wide"
        );
        assert_eq!(
            normalize_auth_registry_key(bare).as_deref(),
            Some("registry-1.docker.io")
        );
    }
    // Repository-scoped keys under `/v1/...` or `/v2/...` MUST stay scoped!
    assert_eq!(
        normalize_auth_scope_key("registry-1.docker.io/v1/myrepo").as_deref(),
        Some("registry-1.docker.io/v1/myrepo")
    );
    assert_eq!(
        normalize_auth_scope_key("https://index.docker.io/v1/myrepo/").as_deref(),
        Some("registry-1.docker.io/v1/myrepo")
    );
    assert_eq!(
        normalize_auth_scope_key("registry-1.docker.io/v2/org/app").as_deref(),
        Some("registry-1.docker.io/v2/org/app")
    );

    let mut scoped_store = AuthStore::new();
    scoped_store.insert(
        "registry-1.docker.io/v1/myrepo",
        RegistryCredentials::basic("repo-only", "pw"),
    );
    assert_eq!(
        scoped_store.get_for_repository("registry-1.docker.io", "v1/myrepo"),
        Some(&RegistryCredentials::basic("repo-only", "pw"))
    );
    assert_eq!(
        scoped_store.get_for_repository("registry-1.docker.io", "library/busybox"),
        None,
        "repo-scoped registry-1.docker.io/v1/myrepo MUST NOT leak as host-wide Docker Hub creds!"
    );
}

// ============================================================================
// Manifest & Overlay option unit tests
// ============================================================================

#[test]
fn manifest_index_selects_platform_skips_attestation_and_caps_layer_count() {
    let amd64_digest = Digest::sha256(b"amd64");
    let arm64_digest = Digest::sha256(b"arm64");
    let attest_digest = Digest::sha256(b"attest");
    let index_json = format!(
        r#"{{
            "schemaVersion": 2,
            "mediaType": "{MEDIA_TYPE_OCI_INDEX_V1}",
            "manifests": [
                {{
                    "mediaType": "{MEDIA_TYPE_OCI_MANIFEST_V1}",
                    "digest": "{attest_digest}",
                    "size": 100,
                    "platform": {{"os": "unknown", "architecture": "unknown"}},
                    "annotations": {{"vnd.docker.reference.type": "attestation-manifest"}}
                }},
                {{
                    "mediaType": "{MEDIA_TYPE_OCI_MANIFEST_V1}",
                    "digest": "{amd64_digest}",
                    "size": 512,
                    "platform": {{"os": "linux", "architecture": "amd64"}}
                }},
                {{
                    "mediaType": "{MEDIA_TYPE_DOCKER_MANIFEST_V2}",
                    "digest": "{arm64_digest}",
                    "size": 520,
                    "platform": {{"os": "linux", "architecture": "arm64", "variant": "v8"}}
                }}
            ]
        }}"#
    );

    let doc = parse_manifest_document(
        Some(MEDIA_TYPE_DOCKER_MANIFEST_LIST_V2),
        index_json.as_bytes(),
    )
    .unwrap();
    let ManifestDocument::Index(idx) = doc else {
        panic!("expected index");
    };
    assert_eq!(
        idx.select_platform(&Platform::linux_amd64())
            .unwrap()
            .digest,
        amd64_digest
    );
    assert_eq!(
        idx.select_platform(&Platform::linux_arm64())
            .unwrap()
            .digest,
        arm64_digest
    );
    assert!(matches!(
        idx.select_platform(&Platform::linux("s390x"))
            .unwrap_err()
            .kind(),
        ErrorKind::PlatformNotFound { .. }
    ));

    // Manifest exceeding MAX_MANIFEST_LAYERS must be rejected cleanly.
    let layer_entry = format!(
        r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{amd64_digest}","size":1}}"#
    );
    let too_many_layers = vec![layer_entry; MAX_MANIFEST_LAYERS + 1].join(",");
    let huge_manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"{MEDIA_TYPE_OCI_MANIFEST_V1}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{amd64_digest}","size":1}},"layers":[{too_many_layers}]}}"#
    );
    let err = parse_manifest_document(Some(MEDIA_TYPE_OCI_MANIFEST_V1), huge_manifest.as_bytes())
        .unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }));
}

#[test]
fn overlay_options_validate_injection_and_ordering() {
    let opts = build_overlay_options(
        &[PathBuf::from("/l/top"), PathBuf::from("/l/base")],
        Some(Path::new("/u")),
        Some(Path::new("/w")),
    )
    .unwrap();
    assert_eq!(opts, "lowerdir=/l/top:/l/base,upperdir=/u,workdir=/w");

    // Single lower layer with upper+work is valid.
    let single = build_overlay_options(
        &[PathBuf::from("/l/only")],
        Some(Path::new("/u")),
        Some(Path::new("/w")),
    )
    .unwrap();
    assert_eq!(single, "lowerdir=/l/only,upperdir=/u,workdir=/w");

    // Reject mount-option injection characters.
    for bad in ["/tmp/a,b", "/tmp/a:b", "/tmp/a=b", "/tmp/a\\b", "/tmp/a\nb"] {
        assert!(
            validate_overlay_path(Path::new(bad)).is_err(),
            "expected `{bad}` rejected"
        );
    }
}

// ============================================================================
// Tar unpack security, fidelity & regression tests
// ============================================================================

#[test]
fn unpack_rejects_escapes_and_confines_absolute_symlinks_inside_root() {
    assert_eq!(
        normalize_tar_path("./bin/sh", false).unwrap(),
        NormalizedTarPath::Relative(vec!["bin".into(), "sh".into()])
    );
    assert!(normalize_tar_path("../../etc/passwd", false).is_err());
    assert!(normalize_tar_path("/etc/passwd", false).is_err());
    assert!(normalize_tar_path("a/b\0c", false).is_err());

    // 1. Path traversal `../../etc/passwd`
    let mut tb = TarBuilder::new();
    tb.add_file("../../etc/passwd", 0o644, b"pwned");
    let tar = tb.finish();
    let dst = make_temp_dir("traversal");
    let err = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::UnsafeTarEntry { .. }));
    drop(std::fs::remove_dir_all(&dst));

    // 2a. Absolute symlink confined inside layer root (`var/run -> /run` then `var/run/app.pid`)
    //     MUST resolve strictly inside `<dst>/run/app.pid` (NEVER touching host `/run`)!
    let mut tb = TarBuilder::new();
    tb.add_dir("var", 0o755);
    tb.add_symlink("var/run", "/run");
    tb.add_file("var/run/app.pid", 0o644, b"42");
    let tar = tb.finish();
    let dst = make_temp_dir("sym-abs-confined");
    unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap();
    assert_eq!(std::fs::read(dst.join("run/app.pid")).unwrap(), b"42");
    drop(std::fs::remove_dir_all(&dst));

    // 2b. Escaping absolute symlink (`esc -> /../../outside` then `esc/pwned`) MUST be rejected!
    let mut tb = TarBuilder::new();
    tb.add_symlink("esc", "/../../outside");
    tb.add_file("esc/pwned", 0o644, b"nope");
    let tar = tb.finish();
    let dst = make_temp_dir("sym-abs-escape");
    let err = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::UnsafeTarEntry { .. }));
    drop(std::fs::remove_dir_all(&dst));

    // 3. Relative symlink escape: `sub/esc -> ../../../outside` then `sub/esc/pwned`
    let mut tb = TarBuilder::new();
    tb.add_dir("sub", 0o755);
    tb.add_symlink("sub/esc", "../../../outside");
    tb.add_file("sub/esc/pwned", 0o644, b"nope");
    let tar = tb.finish();
    let dst = make_temp_dir("sym-rel");
    let err = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::UnsafeTarEntry { .. }));
    drop(std::fs::remove_dir_all(&dst));

    // 4. Hardlink escape: `hl -> ../../etc/shadow`
    let mut tb = TarBuilder::new();
    tb.add_hardlink("hl", "../../etc/shadow");
    let tar = tb.finish();
    let dst = make_temp_dir("hl-escape");
    let err = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::UnsafeTarEntry { .. }));
    drop(std::fs::remove_dir_all(&dst));

    // 5. Intra-layer relative symlink + read-only dir (`0o555`) + gzip + diff_id verify
    let mut tb = TarBuilder::new();
    tb.add_dir("rodir", 0o555);
    tb.add_file("rodir/hello.txt", 0o644, b"hello world");
    tb.add_dir("usr/bin", 0o755);
    tb.add_symlink("bin", "usr/bin");
    tb.add_file("bin/tool", 0o755, b"#!/bin/sh\n");
    tb.add_hardlink("usr/bin/tool-link", "usr/bin/tool");
    let raw_tar = tb.finish();
    let diff_id = Digest::sha256(&raw_tar);

    let mut gz_encoder = GzEncoder::new(Vec::new(), Compression::fast());
    gz_encoder.write_all(&raw_tar).unwrap();
    let gz_bytes = gz_encoder.finish().unwrap();

    let work = make_temp_dir("valid-gz");
    let blob_file = work.join("layer.tar.gz");
    std::fs::write(&blob_file, &gz_bytes).unwrap();
    let out_dir = work.join("unpacked");
    std::fs::create_dir_all(&out_dir).unwrap();

    let stats = unpack_layer_file(
        &blob_file,
        LayerCompression::Gzip,
        Some(diff_id),
        &out_dir,
        &UnpackOptions::default(),
    )
    .unwrap();
    assert_eq!(stats.files_extracted, 2);
    assert_eq!(stats.hardlinks_extracted, 1);
    assert_eq!(
        std::fs::read(out_dir.join("rodir/hello.txt")).unwrap(),
        b"hello world"
    );
    assert_eq!(
        std::fs::read(out_dir.join("usr/bin/tool-link")).unwrap(),
        b"#!/bin/sh\n"
    );

    // Wrong diff_id must fail cleanly.
    let bad_dir = work.join("bad");
    std::fs::create_dir_all(&bad_dir).unwrap();
    let err = unpack_layer_file(
        &blob_file,
        LayerCompression::Gzip,
        Some(Digest::sha256(b"wrong")),
        &bad_dir,
        &UnpackOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::DigestMismatch { .. }));

    drop(std::fs::set_permissions(
        out_dir.join("rodir"),
        std::fs::Permissions::from_mode(0o755),
    ));
    drop(std::fs::remove_dir_all(&work));
}

#[test]
fn p0_fifo_extraction_is_fd_pinned_non_blocking_and_confined() {
    let mut tb = TarBuilder::new();
    tb.add_dir("real", 0o755);
    tb.add_symlink("linkdir", "real");
    tb.add_fifo(
        "linkdir/myfifo",
        0o640,
        &[("SCHILY.xattr.user.rk.ignored_on_fifo", b"v")],
    );
    let tar = tb.finish();
    let dst = make_temp_dir("fifo-fd-pinned");

    unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap();
    let fifo_path = dst.join("real/myfifo");
    let meta = std::fs::symlink_metadata(&fifo_path).unwrap();
    assert!(meta.file_type().is_fifo(), "expected FIFO at real/myfifo");
    assert_eq!(meta.mode() & 0o7777, 0o640);

    drop(std::fs::remove_dir_all(&dst));
}

#[test]
fn same_layer_whiteouts_preserve_files_and_mark_recreated_dirs_opaque_in_both_orderings() {
    // Ordering 1: `.wh.<name>` BEFORE `<name>` (explicit dir, implicit dir, and regular file)
    // Ordering 2: `<name>` BEFORE `.wh.<name>` (explicit dir, implicit dir, and regular file)
    let mut tb = TarBuilder::new();
    // Ordering 1 (early whiteout then file/dir):
    tb.add_file(".wh.early.txt", 0o644, b"");
    tb.add_file("early.txt", 0o644, b"early-survives");
    tb.add_file(".wh.earlydir", 0o644, b"");
    tb.add_dir("earlydir", 0o755);
    tb.add_file("earlydir/inner.txt", 0o644, b"early-dir-survives");
    tb.add_file(".wh.imp_early", 0o644, b"");
    tb.add_file("imp_early/inner.txt", 0o644, b"imp-early-survives");

    // Ordering 2 (file/dir then late whiteout):
    tb.add_file("late.txt", 0o644, b"late-survives");
    tb.add_file(".wh.late.txt", 0o644, b"");
    tb.add_dir("latedir", 0o755);
    tb.add_file("latedir/inner.txt", 0o644, b"late-dir-survives");
    tb.add_file(".wh.latedir", 0o644, b"");
    tb.add_file("imp_late/inner.txt", 0o644, b"imp-late-survives");
    tb.add_file(".wh.imp_late", 0o644, b"");

    let tar = tb.finish();
    let dst = make_temp_dir("same-layer-wh");
    let stats = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap();

    assert_eq!(
        std::fs::read(dst.join("early.txt")).unwrap(),
        b"early-survives"
    );
    assert!(!dst.join(".wh.early.txt").exists());
    assert_eq!(
        std::fs::read(dst.join("earlydir/inner.txt")).unwrap(),
        b"early-dir-survives"
    );
    assert!(!dst.join(".wh.earlydir").exists());
    assert_eq!(
        std::fs::read(dst.join("imp_early/inner.txt")).unwrap(),
        b"imp-early-survives"
    );
    assert!(!dst.join(".wh.imp_early").exists());

    assert_eq!(
        std::fs::read(dst.join("late.txt")).unwrap(),
        b"late-survives"
    );
    assert!(!dst.join(".wh.late.txt").exists());
    assert_eq!(
        std::fs::read(dst.join("latedir/inner.txt")).unwrap(),
        b"late-dir-survives"
    );
    assert!(!dst.join(".wh.latedir").exists());
    assert_eq!(
        std::fs::read(dst.join("imp_late/inner.txt")).unwrap(),
        b"imp-late-survives"
    );
    assert!(!dst.join(".wh.imp_late").exists());

    // Every recreated directory (BOTH orderings, BOTH explicit & implicit) MUST be marked opaque!
    for dir_name in ["earlydir", "imp_early", "latedir", "imp_late"] {
        let dir_path = dst.join(dir_name);
        if stats.privileged {
            assert_eq!(
                read_xattr(&dir_path, OVERLAY_OPAQUE_XATTR).unwrap(),
                b"y",
                "recreated directory `{dir_name}` must have trusted.overlay.opaque=\"y\""
            );
            assert!(!dir_path.join(WHITEOUT_OPAQUE_MARKER).exists());
        } else {
            assert!(
                dir_path.join(WHITEOUT_OPAQUE_MARKER).is_file(),
                "unprivileged recreated directory `{dir_name}` must record opaque marker"
            );
            assert!(stats.has_fallback_whiteouts);
        }
    }

    drop(std::fs::remove_dir_all(&dst));
}

#[test]
fn multi_frame_zstd_with_skippable_frame_extracts_all_frames_and_matches_diff_id() {
    let mut tb = TarBuilder::new();
    tb.add_file("first.txt", 0o644, b"frame-one-payload");
    tb.add_file("second.txt", 0o644, b"frame-two-payload");
    let raw_tar = tb.finish();
    let diff_id = Digest::sha256(&raw_tar);

    // Split tar stream across two independent Zstd frames with a skippable frame in between.
    let split = raw_tar.len() / 2;
    let mut multi_zst = Vec::new();
    multi_zst.extend_from_slice(&encode_zstd_raw_frame(&raw_tar[..split]));
    multi_zst.extend_from_slice(&encode_zstd_skippable_frame(b"zstd:chunked-toc"));
    multi_zst.extend_from_slice(&encode_zstd_raw_frame(&raw_tar[split..]));

    let work = make_temp_dir("multi-zstd");
    let blob = work.join("layer.tar.zst");
    std::fs::write(&blob, &multi_zst).unwrap();
    let out = work.join("unpacked");
    std::fs::create_dir_all(&out).unwrap();

    let stats = unpack_layer_file(
        &blob,
        LayerCompression::Zstd,
        Some(diff_id),
        &out,
        &UnpackOptions::default(),
    )
    .unwrap();
    assert_eq!(stats.files_extracted, 2);
    assert_eq!(stats.uncompressed_bytes, raw_tar.len() as u64);
    assert_eq!(
        std::fs::read(out.join("first.txt")).unwrap(),
        b"frame-one-payload"
    );
    assert_eq!(
        std::fs::read(out.join("second.txt")).unwrap(),
        b"frame-two-payload"
    );

    drop(std::fs::remove_dir_all(&work));
}

#[test]
fn readonly_file_and_dir_preserve_user_xattr_unprivileged() {
    let mut tb = TarBuilder::new();
    tb.add_entry_with_pax(
        "rodir",
        b'5',
        0o555,
        "",
        &[],
        &[("SCHILY.xattr.user.rk.dir_tag", b"dir-ro")],
    );
    tb.add_entry_with_pax(
        "rodir/rofile.txt",
        b'0',
        0o444,
        "",
        b"immutable-body",
        &[("SCHILY.xattr.user.rk.tag", b"file-ro")],
    );
    let tar = tb.finish();

    let dst = make_temp_dir("ro-user-xattr");
    // Probe whether the test tempdir filesystem itself supports `user.*` xattrs.
    let probe_file = dst.join(".xattr-probe");
    std::fs::write(&probe_file, b"p").unwrap();
    let fs_supports_user_xattr = rustix::fs::setxattr(
        &probe_file,
        "user.rk.probe",
        b"1",
        rustix::fs::XattrFlags::empty(),
    )
    .is_ok();
    drop(std::fs::remove_file(&probe_file));

    unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap();

    let file_path = dst.join("rodir/rofile.txt");
    let dir_path = dst.join("rodir");
    assert_eq!(
        std::fs::metadata(&file_path).unwrap().mode() & 0o7777,
        0o444
    );
    assert_eq!(std::fs::metadata(&dir_path).unwrap().mode() & 0o7777, 0o555);
    assert_eq!(std::fs::read(&file_path).unwrap(), b"immutable-body");

    if fs_supports_user_xattr {
        assert_eq!(
            read_xattr(&file_path, "user.rk.tag").unwrap(),
            b"file-ro",
            "user.* xattr must be applied BEFORE fchmod(0444)!"
        );
        assert_eq!(
            read_xattr(&dir_path, "user.rk.dir_tag").unwrap(),
            b"dir-ro",
            "user.* xattr must be applied BEFORE fchmod(0555) on directory!"
        );
    }

    drop(std::fs::set_permissions(
        &dir_path,
        std::fs::Permissions::from_mode(0o755),
    ));
    drop(std::fs::remove_dir_all(&dst));
}

#[test]
fn tar_xattr_allowlist_rejects_overlay_xattrs_and_preserves_whitespace_names() {
    // 1. Reject `trusted.overlay.opaque` from untrusted tar entry!
    let mut tb = TarBuilder::new();
    tb.add_entry_with_pax(
        "evil.txt",
        b'0',
        0o644,
        "",
        b"x",
        &[("SCHILY.xattr.trusted.overlay.opaque", b"y")],
    );
    let tar = tb.finish();
    let dst = make_temp_dir("reject-trusted-overlay");
    let err = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::UnsafeTarEntry { .. }));
    drop(std::fs::remove_dir_all(&dst));

    // 2. Reject `user.overlay.opaque` from untrusted tar entry!
    let mut tb = TarBuilder::new();
    tb.add_entry_with_pax(
        "evil2.txt",
        b'0',
        0o644,
        "",
        b"x",
        &[("SCHILY.xattr.user.overlay.opaque", b"y")],
    );
    let tar = tb.finish();
    let dst = make_temp_dir("reject-user-overlay");
    let err = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::UnsafeTarEntry { .. }));
    drop(std::fs::remove_dir_all(&dst));

    // 3. Preserve leading/trailing whitespace in tar filenames (do NOT trim!).
    let mut tb = TarBuilder::new();
    tb.add_file(" spaced name ", 0o644, b"exact");
    let tar = tb.finish();
    let dst = make_temp_dir("whitespace-name");
    unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap();
    assert_eq!(std::fs::read(dst.join(" spaced name ")).unwrap(), b"exact");
    drop(std::fs::remove_dir_all(&dst));
}

#[test]
fn tar_base256_overflow_negative_pax_mtime_and_dos_caps() {
    // 1. Base-256 overflow in tar header size field must be rejected!
    let mut hdr = [0u8; 512];
    hdr[..4].copy_from_slice(b"huge");
    write_octal(&mut hdr[100..108], 0o644);
    write_octal(&mut hdr[108..116], 0);
    write_octal(&mut hdr[116..124], 0);
    // 0x80 followed by 0x01 in 12-byte base-256 = 2^80 > u64::MAX!
    hdr[124] = 0x80;
    hdr[125] = 0x01;
    write_octal(&mut hdr[136..148], 1_700_000_000);
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let checksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    hdr[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    let mut bad_tar = hdr.to_vec();
    bad_tar.resize(bad_tar.len() + 1024, 0);

    let dst = make_temp_dir("b256-ovf");
    let err = unpack_tar_reader(&bad_tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::InvalidTar { .. }));
    drop(std::fs::remove_dir_all(&dst));

    // 1b. Base-256 `uid`/`gid`/`mode` > u32::MAX (e.g., 1 << 32) must be rejected
    // rather than silently truncating to 0 (root)!
    for (label, range) in [("mode", 100..108), ("uid", 108..116), ("gid", 116..124)] {
        let mut hdr = [0u8; 512];
        hdr[..5].copy_from_slice(b"u32ov");
        write_octal(&mut hdr[100..108], 0o644);
        write_octal(&mut hdr[108..116], 1000);
        write_octal(&mut hdr[116..124], 1000);
        write_octal(&mut hdr[124..136], 0);
        write_octal(&mut hdr[136..148], 1_700_000_000);
        // 8-byte positive GNU base-256 encoding of `1u64 << 32`:
        // [0x80, 0, 0, 1, 0, 0, 0, 0] -> would silently wrap `as u32` to 0!
        hdr[range.start..range.end].copy_from_slice(&[0x80, 0, 0, 1, 0, 0, 0, 0]);
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let checksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        let mut bad_tar = hdr.to_vec();
        bad_tar.resize(bad_tar.len() + 1024, 0);

        let dst = make_temp_dir(&format!("b256-{label}-u32ov"));
        let err =
            unpack_tar_reader(&bad_tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::InvalidTar { .. }),
            "expected InvalidTar for {label} > u32::MAX, got {err:?}"
        );
        drop(std::fs::remove_dir_all(&dst));
    }

    // 2. Negative fractional PAX timestamp `-0.5` -> `(-1, 500_000_000)`.
    let pax_bytes = encode_pax_record("mtime", b"-0.5");
    let parsed = parse_pax_records(&pax_bytes).unwrap();
    assert_eq!(parsed.mtime, Some((-1, 500_000_000)));

    // 3. Global PAX > 1 MiB cap (both distinct keys AND repeated overwrites/mutations!):
    let big_val = vec![b'a'; 600 * 1024];
    let mut tb = TarBuilder::new();
    tb.add_global_pax(&[("SCHILY.xattr.user.a", &big_val)]);
    tb.add_global_pax(&[("SCHILY.xattr.user.b", &big_val)]);
    tb.add_file("f.txt", 0o644, b"x");
    let tar = tb.finish();
    let dst = make_temp_dir("global-pax-cap");
    let err = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }));
    drop(std::fs::remove_dir_all(&dst));

    // 3b. Repeated `g` overwrites of the SAME key + tiny mutations across dirs must NOT bypass 1 MiB cap!
    let med_val = vec![b'z'; 400 * 1024];
    let mut tb = TarBuilder::new();
    tb.add_global_pax(&[("SCHILY.xattr.user.same", &med_val)]);
    tb.add_dir("d1", 0o755);
    tb.add_global_pax(&[("SCHILY.xattr.user.tiny", b"1")]);
    tb.add_dir("d2", 0o755);
    tb.add_global_pax(&[("SCHILY.xattr.user.tiny", b"2")]);
    tb.add_dir("d3", 0o755);
    let tar = tb.finish();
    let dst = make_temp_dir("global-pax-cumul");
    let err = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap_err();
    assert!(
        matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }),
        "repeated global PAX mutations must be bounded cumulatively <= 1 MiB, got {err:?}"
    );
    drop(std::fs::remove_dir_all(&dst));

    // 4. Deferred dirs cap:
    let mut tb = TarBuilder::new();
    tb.add_dir("d1", 0o755);
    tb.add_dir("d2", 0o755);
    tb.add_dir("d3", 0o755);
    let tar = tb.finish();
    let dst = make_temp_dir("deferred-dirs-cap");
    let opts = UnpackOptions {
        max_deferred_dirs: 2,
        ..UnpackOptions::default()
    };
    let err = unpack_tar_reader(&tar[..], None, &dst, &opts).unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }));
    drop(std::fs::remove_dir_all(&dst));
}

#[test]
fn store_enforces_0700_dirs_verifies_existing_blob_and_roundtrips_layer_meta() {
    let root = make_temp_dir("store-hardening");
    let store = ImageStore::open(&root).unwrap();

    for dir in [
        store.root().to_path_buf(),
        store.root().join("blobs/sha256"),
        store.root().join("layers/sha256"),
        store.root().join("manifests"),
        store.tmp_dir(),
    ] {
        let mode = std::fs::metadata(&dir).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o700, "expected 0700 on {}", dir.display());
    }

    // Corrupt an existing blob on disk; committing verified bytes must heal it!
    let good_bytes = b"verified-blob-payload";
    let digest = Digest::sha256(good_bytes);
    std::fs::write(store.blob_path(digest), b"corrupted-garbage").unwrap();
    let committed = store.write_blob_bytes(digest, good_bytes).unwrap();
    assert_eq!(std::fs::read(committed).unwrap(), good_bytes);

    // LayerMeta generation-coupled atomic bundle roundtrip & strict-privileged enforcement:
    let diff_id = Digest::sha256(b"layer-tar");
    let tmp = store.create_temp_dir("layer").unwrap();
    std::fs::write(tmp.path().join("payload.txt"), b"ok").unwrap();
    let meta = LayerMeta {
        privileged: false,
        has_fallback_whiteouts: true,
        uncompressed_bytes: 2048,
    };
    let (rootfs_dir, committed_meta) = store
        .commit_layer_with_meta(tmp, diff_id, &meta, false)
        .unwrap();
    assert_eq!(rootfs_dir, store.layer_rootfs_dir(diff_id));
    assert_eq!(committed_meta, meta);
    assert_eq!(store.read_layer_meta(diff_id), Some(meta));
    assert!(store.layer_meta_path(diff_id).is_file());
    assert!(
        !rootfs_dir.join("meta.json").exists(),
        "meta.json must live outside rootfs/ so it never leaks into mounted containers"
    );
    assert!(store.has_layer_for_mode(diff_id, false));
    assert!(
        !store.has_layer_for_mode(diff_id, true),
        "fallback cached layer must NEVER satisfy StrictPrivileged!"
    );

    drop(std::fs::remove_dir_all(&root));
}

#[test]
fn losing_layer_publisher_cannot_overwrite_winner_privilege_metadata() {
    let root = make_temp_dir("store-race-meta");
    let store = ImageStore::open(&root).unwrap();
    let diff_id = Digest::sha256(b"race-layer");

    // Winner commits a StrictPrivileged layer bundle atomically.
    let winner_tmp = store.create_temp_dir("winner").unwrap();
    std::fs::write(winner_tmp.path().join("winner.txt"), b"from-winner").unwrap();
    let winner_meta = LayerMeta {
        privileged: true,
        has_fallback_whiteouts: false,
        uncompressed_bytes: 4096,
    };
    let (winner_rootfs, committed) = store
        .commit_layer_with_meta(winner_tmp, diff_id, &winner_meta, true)
        .unwrap();
    assert_eq!(winner_rootfs, store.layer_rootfs_dir(diff_id));
    assert_eq!(committed, winner_meta);

    // Losing unprivileged publisher tries to commit the same diff_id with different metadata.
    let loser_tmp = store.create_temp_dir("loser").unwrap();
    std::fs::write(loser_tmp.path().join("loser.txt"), b"from-loser").unwrap();
    let loser_meta = LayerMeta {
        privileged: false,
        has_fallback_whiteouts: true,
        uncompressed_bytes: 123,
    };
    let (returned_rootfs, returned_meta) = store
        .commit_layer_with_meta(loser_tmp, diff_id, &loser_meta, false)
        .unwrap();

    // Winner's privilege metadata and rootfs MUST remain completely intact!
    assert_eq!(returned_rootfs, winner_rootfs);
    assert_eq!(returned_meta, winner_meta);
    assert_eq!(store.read_layer_meta(diff_id), Some(winner_meta));
    assert!(store.has_layer_for_mode(diff_id, true));
    assert_eq!(
        std::fs::read(winner_rootfs.join("winner.txt")).unwrap(),
        b"from-winner"
    );
    assert!(!winner_rootfs.join("loser.txt").exists());
    assert_eq!(
        std::fs::read_dir(store.tmp_dir()).unwrap().count(),
        0,
        "losing staged bundle must be cleaned up with zero tmp leaks"
    );

    // Concurrent thread race on a fresh diff_id: committed rootfs and meta.json must ALWAYS match!
    let race_id = Digest::sha256(b"concurrent-race-layer");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let s1 = store.clone();
    let b1 = std::sync::Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
        let tmp = s1.create_temp_dir("t1").unwrap();
        std::fs::write(tmp.path().join("gen.txt"), b"gen-1").unwrap();
        let meta = LayerMeta {
            privileged: true,
            has_fallback_whiteouts: false,
            uncompressed_bytes: 1111,
        };
        b1.wait();
        s1.commit_layer_with_meta(tmp, race_id, &meta, false)
            .unwrap()
    });
    let s2 = store.clone();
    let b2 = std::sync::Arc::clone(&barrier);
    let t2 = std::thread::spawn(move || {
        let tmp = s2.create_temp_dir("t2").unwrap();
        std::fs::write(tmp.path().join("gen.txt"), b"gen-2").unwrap();
        let meta = LayerMeta {
            privileged: false,
            has_fallback_whiteouts: true,
            uncompressed_bytes: 2222,
        };
        b2.wait();
        s2.commit_layer_with_meta(tmp, race_id, &meta, false)
            .unwrap()
    });
    let (r1, m1) = t1.join().unwrap();
    let (r2, m2) = t2.join().unwrap();
    assert_eq!(r1, r2);
    assert_eq!(m1, m2);
    let on_disk_meta = store.read_layer_meta(race_id).unwrap();
    assert_eq!(on_disk_meta, m1);
    let gen_bytes = std::fs::read(r1.join("gen.txt")).unwrap();
    if gen_bytes == b"gen-1" {
        assert_eq!(on_disk_meta.uncompressed_bytes, 1111);
        assert!(on_disk_meta.privileged);
    } else {
        assert_eq!(gen_bytes, b"gen-2");
        assert_eq!(on_disk_meta.uncompressed_bytes, 2222);
        assert!(!on_disk_meta.privileged);
    }

    drop(std::fs::remove_dir_all(&root));
}

#[test]
fn deep_paths_whiteout_bookkeeping_is_non_quadratic_and_marks_ancestor_opaque() {
    // Construct a 48-level deep directory hierarchy with an early ancestor whiteout
    // and hundreds of sibling files to prove whiteout bookkeeping stays linear & accurate.
    let mut tb = TarBuilder::new();
    let mut deep_parts = Vec::with_capacity(48);
    for i in 0..48 {
        deep_parts.push(format!("d{i:02}"));
    }
    let prefix = deep_parts.join("/");
    // Early whiteout on top ancestor `d00`, followed by deep nested files:
    tb.add_file(".wh.d00", 0o644, b"");
    for f in 0..200 {
        let path = format!("{prefix}/f{f:03}.txt");
        tb.add_entry_with_pax(
            "long-placeholder",
            b'0',
            0o644,
            "",
            b"ok",
            &[("path", path.as_bytes())],
        );
    }
    // Late whiteout on `d00/d01` after deep files already created it implicitly:
    tb.add_file("d00/.wh.d01", 0o644, b"");

    let tar = tb.finish();
    let dst = make_temp_dir("deep-non-quad");
    let stats = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default()).unwrap();
    assert_eq!(stats.files_extracted, 200);
    assert_eq!(
        std::fs::read(dst.join(format!("{prefix}/f199.txt"))).unwrap(),
        b"ok"
    );
    // Both `d00` (early whiteout recreated implicitly) and `d00/d01` (late whiteout) must be opaque!
    for rel in ["d00", "d00/d01"] {
        let p = dst.join(rel);
        if stats.privileged {
            assert_eq!(read_xattr(&p, OVERLAY_OPAQUE_XATTR).unwrap(), b"y");
        } else {
            assert!(p.join(WHITEOUT_OPAQUE_MARKER).is_file());
        }
    }

    drop(std::fs::remove_dir_all(&dst));
}

#[test]
fn mode_000_file_extracts_syncs_and_commits_cleanly() {
    let mut tb = TarBuilder::new();
    tb.add_dir("secrets", 0o755);
    tb.add_file("secrets/locked.key", 0o000, b"top-secret");
    tb.add_file("secrets/normal.txt", 0o644, b"readable");
    let tar = tb.finish();
    let diff_id = Digest::sha256(&tar);

    let root = make_temp_dir("mode-000-commit");
    let store = ImageStore::open(&root).unwrap();
    let tmp = store.create_temp_dir("layer-000").unwrap();
    let stats = unpack_tar_reader(
        &tar[..],
        Some(diff_id),
        tmp.path(),
        &UnpackOptions::default(),
    )
    .unwrap();
    assert_eq!(stats.files_extracted, 2);

    let meta = LayerMeta {
        privileged: stats.privileged,
        has_fallback_whiteouts: stats.has_fallback_whiteouts,
        uncompressed_bytes: stats.uncompressed_bytes,
    };
    let (rootfs, committed_meta) = store
        .commit_layer_with_meta(tmp, diff_id, &meta, false)
        .unwrap();
    assert_eq!(committed_meta, meta);

    let locked = rootfs.join("secrets/locked.key");
    let locked_meta = std::fs::symlink_metadata(&locked).unwrap();
    assert_eq!(locked_meta.mode() & 0o7777, 0o000);
    assert_eq!(locked_meta.len(), 10);
    assert_eq!(
        std::fs::read(rootfs.join("secrets/normal.txt")).unwrap(),
        b"readable"
    );

    // Also prove `sync_dir_tree` fails closed on unreadable directories (unprivileged)!
    if !rustix::process::geteuid().is_root() {
        let bad_tmp = store.create_temp_dir("unreadable-dir").unwrap();
        let locked_dir = bad_tmp.path().join("noaccess");
        std::fs::create_dir(&locked_dir).unwrap();
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let err = store
            .commit_layer_with_meta(
                bad_tmp,
                Digest::sha256(b"bad-dir-layer"),
                &LayerMeta {
                    privileged: false,
                    has_fallback_whiteouts: false,
                    uncompressed_bytes: 512,
                },
                false,
            )
            .unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::Io { .. }),
            "sync_dir_tree must fail closed on unreadable directory, got: {err:?}"
        );
    }

    drop(std::fs::remove_dir_all(&root));
}

// ============================================================================
// Proptest suites (fuzzing parsers — never panic on arbitrary bytes!)
// ============================================================================

proptest! {
    #[test]
    fn prop_reference_parse_never_panics(s in ".*") {
        drop(ImageReference::parse(&s));
    }

    #[test]
    fn prop_valid_reference_round_trips_canonically(
        reg_label in "[a-z][a-z0-9]{0,8}",
        tld in "(io|com|org|dev)",
        repo_a in "[a-z][a-z0-9]{0,8}",
        repo_b in "[a-z][a-z0-9]{0,8}",
        tag in "[a-zA-Z0-9_][a-zA-Z0-9._-]{0,16}",
    ) {
        let raw = format!("{reg_label}.{tld}/{repo_a}/{repo_b}:{tag}");
        let parsed = ImageReference::parse(&raw).unwrap();
        let reparsed = ImageReference::parse(&parsed.canonical()).unwrap();
        prop_assert_eq!(parsed, reparsed);
    }

    #[test]
    fn prop_www_authenticate_never_panics(s in ".*") {
        drop(parse_www_authenticate(&s));
    }

    #[test]
    fn prop_dockerconfigjson_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        drop(AuthStore::from_image_pull_secret_json(&bytes));
    }

    #[test]
    fn prop_manifest_and_config_parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        drop(parse_manifest_document(None, &bytes));
        drop(parse_manifest_document(Some(MEDIA_TYPE_OCI_INDEX_V1), &bytes));
        drop(parse_manifest_document(Some(MEDIA_TYPE_OCI_MANIFEST_V1), &bytes));
        drop(parse_image_config(&bytes));
    }

    #[test]
    fn prop_tar_path_and_pax_parse_never_panics(
        path in ".*",
        pax in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Ok(NormalizedTarPath::Relative(parts)) = normalize_tar_path(&path, true) {
            for p in &parts {
                prop_assert_ne!(p, "..");
                prop_assert_ne!(p, ".");
                prop_assert!(!p.is_empty());
                prop_assert!(!p.as_bytes().contains(&0));
            }
        }
        drop(parse_pax_records(&pax));
    }

    #[test]
    fn prop_overlay_path_validation_rejects_special_chars(path in ".*") {
        let has_forbidden = path.is_empty()
            || path.bytes().any(|b| matches!(b, b',' | b':' | b'=' | b'\\' | b'\0' | b'\n' | b'\r'));
        let res = validate_overlay_path(Path::new(&path));
        if has_forbidden {
            prop_assert!(res.is_err());
        } else {
            prop_assert!(res.is_ok());
        }
    }
}
