//! Unit tests and `proptest` fuzzing suites for `rustkube-oci` (unprivileged Tier-1 CI).

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::Compression;
use flate2::write::GzEncoder;
use proptest::prelude::*;
use rustkube_oci::{
    AbsoluteTarPathPolicy, AuthChallenge, AuthStore, BTRFS_SUPER_MAGIC, DOCKER_HUB_REGISTRY,
    Digest, EXT4_SUPER_MAGIC, ErrorKind, ImageReference, ImageStore, LayerCommitOp,
    LayerCompression, LayerDurability, LayerMeta, LayerSyncCounts, MANIFEST_RECORD_VERSION,
    MAX_MANIFEST_LAYERS, MAX_TOKEN_TTL, MEDIA_TYPE_DOCKER_MANIFEST_LIST_V2,
    MEDIA_TYPE_DOCKER_MANIFEST_V2, MEDIA_TYPE_OCI_INDEX_V1, MEDIA_TYPE_OCI_MANIFEST_V1,
    ManifestDocument, NormalizedTarPath, OVERLAY_OPAQUE_XATTR, OVERLAYFS_SUPER_MAGIC, Platform,
    RegistryCredentials, SYNCFS_FS_MAGIC_ALLOWLIST, StoredManifestRecord, TMPFS_MAGIC,
    TempDirGuard, TokenCache, TokenResponse, UnpackOptions, VerifiedLayerDescriptor,
    WHITEOUT_OPAQUE_MARKER, XFS_SUPER_MAGIC, build_overlay_options, classify_layer_durability,
    normalize_auth_registry_key, normalize_auth_scope_key, normalize_tar_path, parse_image_config,
    parse_manifest_document, parse_pax_records, parse_www_authenticate, platform_record_key,
    read_xattr, select_www_authenticate_challenge, unpack_layer_file, unpack_layer_file_staged,
    unpack_tar_reader, validate_overlay_path,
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
// Crate-perf round 2: thread-local `CountingAlloc` (probes) + FNV-1a goldens
// ============================================================================

/// Counts only the allocations of a thread that armed tracking, so the
/// other tests of this binary running in parallel never perturb a probe.
struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
    bytes: usize,
}

thread_local! {
    static THREAD_ALLOC: std::cell::Cell<ThreadAllocState> = const {
        std::cell::Cell::new(ThreadAllocState {
            tracking: false,
            calls: 0,
            bytes: 0,
        })
    };
}

#[inline]
fn record_alloc(size: usize) {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            state.bytes = state.bytes.saturating_add(size);
            cell.set(state);
        }
    }) {}
}

// SAFETY: Delegates directly to `std::alloc::System` while counting only the
// current measuring thread's allocations via const-initialized native TLS.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// Runs `f` with this thread's allocations counted: `(result, calls, bytes)`.
fn count_allocs<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    THREAD_ALLOC.with(|cell| {
        cell.set(ThreadAllocState {
            tracking: true,
            calls: 0,
            bytes: 0,
        });
    });
    let out = f();
    let state = THREAD_ALLOC.with(|cell| {
        let state = cell.get();
        cell.set(ThreadAllocState {
            tracking: false,
            ..state
        });
        state
    });
    (out, state.calls, state.bytes)
}

/// FNV-1a 64 over `bytes` (golden transcripts).
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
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
fn unpack_tailscale_style_absolute_paths_requires_opt_in_and_preserves_safety() {
    // Synthetic Tailscale 1.104.7-style final layer: 0555 dir + 0555 regular files.
    let mut tb = TarBuilder::new();
    tb.add_dir("/usr/local/bin", 0o555);
    tb.add_file("/usr/local/bin/operator", 0o555, b"synthetic-operator-bin");
    tb.add_file("/usr/local/bin/tailscale", 0o555, b"synthetic-tailscale");
    tb.add_file("/usr/local/bin/tailscaled", 0o555, b"synthetic-tailscaled");
    tb.add_file(
        "/usr/local/bin/containerboot",
        0o555,
        b"synthetic-containerboot",
    );
    let raw_tar = tb.finish();
    let diff_id = Digest::sha256(&raw_tar);

    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&raw_tar).unwrap();
    let gz_bytes = gz.finish().unwrap();

    let work = make_temp_dir("tailscale-abs");
    let blob = work.join("layer.tar.gz");
    std::fs::write(&blob, &gz_bytes).unwrap();

    // 1. Default strict policy MUST reject absolute tar member paths.
    let strict_dst = work.join("strict");
    std::fs::create_dir_all(&strict_dst).unwrap();
    let err = unpack_layer_file(
        &blob,
        LayerCompression::Gzip,
        Some(diff_id),
        &strict_dst,
        &UnpackOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::UnsafeTarEntry { .. }));

    // 2. Direct normalize_tar_path helper remains strictly relative.
    assert!(normalize_tar_path("/usr/local/bin/operator", false).is_err());

    // 3. Explicit opt-in unpacks cleanly, preserves 0555 modes, and verifies original diff_id.
    let opt_in = UnpackOptions {
        absolute_path_policy: AbsoluteTarPathPolicy::StripLeadingSlashes,
        ..UnpackOptions::default()
    };
    let ok_dst = work.join("opt-in");
    std::fs::create_dir_all(&ok_dst).unwrap();
    let stats = unpack_layer_file(
        &blob,
        LayerCompression::Gzip,
        Some(diff_id),
        &ok_dst,
        &opt_in,
    )
    .unwrap();
    assert_eq!(stats.dirs_extracted, 1);
    assert_eq!(stats.files_extracted, 4);
    assert_eq!(
        std::fs::read(ok_dst.join("usr/local/bin/operator")).unwrap(),
        b"synthetic-operator-bin"
    );
    assert_eq!(
        std::fs::metadata(ok_dst.join("usr/local/bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555
    );
    assert_eq!(
        std::fs::metadata(ok_dst.join("usr/local/bin/operator"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555
    );

    // 4. Tampered diff_id MUST still fail with opt-in enabled.
    let bad_digest_dst = work.join("bad-digest");
    std::fs::create_dir_all(&bad_digest_dst).unwrap();
    let err = unpack_layer_file(
        &blob,
        LayerCompression::Gzip,
        Some(Digest::sha256(b"tampered")),
        &bad_digest_dst,
        &opt_in,
    )
    .unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::DigestMismatch { .. }));

    // 5. Even with opt-in, unsafe absolute paths remain rejected.
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    for (label, bad_path) in [
        ("parent-escape", "/../etc/passwd"),
        ("nested-escape", "/usr/local/bin/../../etc/passwd"),
        ("root-slash", "/"),
        ("root-slashes", "///"),
        ("root-dot", "/."),
        ("whiteout", "/usr/local/bin/.wh.foo"),
        ("opaque-whiteout", "/usr/local/bin/.wh..wh..opq"),
    ] {
        let mut t = TarBuilder::new();
        t.add_file(bad_path, 0o644, b"x");
        cases.push((label, t.finish()));
    }
    {
        let mut t = TarBuilder::new();
        t.add_symlink("/usr/local/bin/link", "/etc/passwd");
        cases.push(("abs-symlink-member", t.finish()));
    }
    {
        let mut t = TarBuilder::new();
        t.add_file("usr/local/bin/target", 0o644, b"t");
        t.add_hardlink("/usr/local/bin/hl", "usr/local/bin/target");
        cases.push(("abs-hardlink-member", t.finish()));
    }
    {
        let mut t = TarBuilder::new();
        t.add_file("/usr/local/bin/target", 0o644, b"t");
        t.add_hardlink("usr/local/bin/hl", "/usr/local/bin/target");
        cases.push(("abs-hardlink-target", t.finish()));
    }
    {
        let mut t = TarBuilder::new();
        t.add_symlink("esc", "/../../outside");
        t.add_file("/esc/pwned", 0o644, b"nope");
        cases.push(("symlink-escape-with-abs-entry", t.finish()));
    }
    for (label, tar) in cases {
        let d = work.join(format!("bad-{label}"));
        std::fs::create_dir_all(&d).unwrap();
        let err = unpack_tar_reader(&tar[..], None, &d, &opt_in)
            .expect_err(&format!("{label} must be rejected even with opt-in"));
        assert!(
            matches!(err.kind(), ErrorKind::UnsafeTarEntry { .. }),
            "{label}: unexpected {err:?}"
        );
    }

    // 6. Confined symlink stays strictly inside root_fd with an absolute entry path.
    let mut t = TarBuilder::new();
    t.add_dir("var", 0o755);
    t.add_symlink("var/run", "/run");
    t.add_file("/var/run/app.pid", 0o644, b"99");
    let confined_dst = work.join("confined");
    std::fs::create_dir_all(&confined_dst).unwrap();
    unpack_tar_reader(&t.finish()[..], None, &confined_dst, &opt_in).unwrap();
    assert_eq!(
        std::fs::read(confined_dst.join("run/app.pid")).unwrap(),
        b"99"
    );

    drop(std::fs::set_permissions(
        ok_dst.join("usr/local/bin"),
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

/// Encodes `payload` as a multi-segment zstd frame with explicit RFC 8878
/// `Window_Descriptor` `(window_log, mantissa)` and optional 4-byte FCS.
fn encode_zstd_frame_with_window_desc(
    window_log: u8,
    mantissa: u8,
    with_fcs: bool,
    payload: &[u8],
) -> Vec<u8> {
    assert!((10..=41).contains(&window_log));
    assert!(mantissa <= 7);
    let mut out = Vec::with_capacity(payload.len() + 20);
    out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
    // Frame_Header_Descriptor: Single_Segment=0, optional FCS_Flag=2 (4-byte FCS).
    out.push(if with_fcs { 0x80 } else { 0x00 });
    out.push(((window_log - 10) << 3) | mantissa);
    if with_fcs {
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    }
    let hdr = 1u32 | ((payload.len() as u32) << 3); // Last_Block=1, Raw block.
    out.extend_from_slice(&hdr.to_le_bytes()[..3]);
    out.extend_from_slice(payload);
    out
}

fn unpack_zstd_bytes(
    label: &str,
    zst: &[u8],
    expected_diff_id: Option<Digest>,
) -> rustkube_oci::Result<()> {
    let work = make_temp_dir(label);
    let blob = work.join("layer.tar.zst");
    std::fs::write(&blob, zst).unwrap();
    let out = work.join("unpacked");
    std::fs::create_dir_all(&out).unwrap();
    let res = unpack_layer_file(
        &blob,
        LayerCompression::Zstd,
        expected_diff_id,
        &out,
        &UnpackOptions::default(),
    )
    .map(|_| ());
    drop(std::fs::remove_dir_all(&work));
    res
}

fn unpack_zstd_with_window_desc(
    label: &str,
    window_log: u8,
    mantissa: u8,
    with_fcs: bool,
) -> rustkube_oci::Result<()> {
    let mut tb = TarBuilder::new();
    tb.add_file("w.txt", 0o644, b"window");
    let raw_tar = tb.finish();
    let zst = encode_zstd_frame_with_window_desc(window_log, mantissa, with_fcs, &raw_tar);
    unpack_zstd_bytes(label, &zst, Some(Digest::sha256(&raw_tar)))
}

/// RUSTSEC-2026-0344 / header-window bound: every ordinary zstd frame's RFC 8878
/// declared window size is validated in pure Rust against `MAX_ZSTD_WINDOW_BYTES`
/// (100 MiB) *before* instantiating `zstd::stream::read::Decoder` (zero native
/// `libzstd` allocation on rejection, and immune to `libzstd`'s single-pass
/// small-frame shortcut). Intermediate 72–96 MiB windows remain accepted while
/// 104 MiB, 128 MiB (`--long=27`), and larger windows are rejected.
#[test]
fn zstd_frame_declaring_huge_window_is_rejected_without_allocating() {
    assert_eq!(
        rustkube_oci::unpack::MAX_ZSTD_WINDOW_BYTES,
        100 * 1024 * 1024
    );
    for (window_log, mantissa, with_fcs) in [
        (26u8, 5u8, false), // 64 + 40 = 104 MiB (> 100 MiB)
        (27, 0, false),     // 128 MiB
        (27, 0, true),      // 128 MiB with small known FCS (libzstd single-pass shortcut case)
        (32, 0, false),     // 4 GiB
        (41, 0, false),     // 2 TiB
    ] {
        let label = format!("zstd-window-{window_log}-m{mantissa}-fcs{with_fcs}");
        let (res, _calls, bytes) =
            count_allocs(|| unpack_zstd_with_window_desc(&label, window_log, mantissa, with_fcs));
        let msg = res
            .expect_err("a frame declaring a window above 100 MiB must be rejected")
            .to_string();
        assert!(
            msg.contains("window"),
            "window_log {window_log} m={mantissa}: unexpected error {msg}"
        );
        // `count_allocs` observes Rust-allocator bytes only (not native C `malloc`);
        // native decoder allocation is prevented structurally because the pure-Rust
        // frame-header check rejects oversized windows before `libzstd` is opened.
        assert!(
            bytes < 8 * 1024 * 1024,
            "window_log {window_log}: {bytes} B Rust-side allocations before rejecting"
        );
    }
    // Single-segment frame with no Window_Descriptor whose declared FCS exceeds 100 MiB
    // must also be rejected before invoking the native decoder.
    let mut single_seg_oversized = Vec::new();
    single_seg_oversized.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
    single_seg_oversized.push((2u8 << 6) | 0x20); // FCS_Field_Size=4 bytes, Single_Segment=1
    let over_cap: u32 = u32::try_from(rustkube_oci::unpack::MAX_ZSTD_WINDOW_BYTES).unwrap() + 1;
    single_seg_oversized.extend_from_slice(&over_cap.to_le_bytes());
    single_seg_oversized.extend_from_slice(&[0x01, 0x00, 0x00]); // empty Last_Block
    let err = unpack_zstd_bytes(
        "zstd-single-segment-oversized-fcs",
        &single_seg_oversized,
        None,
    )
    .expect_err("single-segment frame declaring FCS > 100 MiB must be rejected")
    .to_string();
    assert!(
        err.contains("window"),
        "single-segment oversized FCS: unexpected error {err}"
    );

    // 64, 72, 80, 88, and 96 MiB windows (`window_log=26`, mantissa 0..=4) stay accepted.
    for (mantissa, mib) in [(0u8, 64), (1, 72), (2, 80), (3, 88), (4, 96)] {
        unpack_zstd_with_window_desc(&format!("zstd-window-{mib}m"), 26, mantissa, false)
            .unwrap_or_else(|e| panic!("{mib} MiB window must be within the 100 MiB cap: {e}"));
    }
}

#[test]
fn zstd_rejects_oversized_concatenated_frame_skippable_only_truncated_and_trailing_garbage() {
    let mut tb = TarBuilder::new();
    tb.add_file("a.txt", 0o644, b"hello");
    let raw_tar = tb.finish();
    let split = raw_tar.len() / 2;

    // 1. Concatenated second frame declaring a 128 MiB window must be rejected.
    let mut concat_oversized = encode_zstd_raw_frame(&raw_tar[..split]);
    concat_oversized.extend_from_slice(&encode_zstd_frame_with_window_desc(
        27,
        0,
        true,
        &raw_tar[split..],
    ));
    let err = unpack_zstd_bytes("zstd-concat-oversized", &concat_oversized, None)
        .expect_err("concatenated oversized window must be rejected")
        .to_string();
    assert!(err.contains("window"), "unexpected error: {err}");

    // 2. Skippable-only stream (no ordinary frame) must be rejected.
    let skip_only = encode_zstd_skippable_frame(b"metadata-only");
    let err = unpack_zstd_bytes("zstd-skip-only", &skip_only, None)
        .expect_err("skippable-only stream must be rejected")
        .to_string();
    assert!(err.contains("empty zstd"), "unexpected error: {err}");

    // 3. Truncated skippable frame must be rejected.
    let mut trunc_skip = encode_zstd_skippable_frame(b"metadata-payload");
    trunc_skip.truncate(trunc_skip.len() - 3);
    assert!(
        unpack_zstd_bytes("zstd-trunc-skip", &trunc_skip, None).is_err(),
        "truncated skippable frame must be rejected"
    );

    // 4. Truncated final ordinary frame must be rejected.
    let mut trunc_frame = encode_zstd_raw_frame(&raw_tar);
    trunc_frame.truncate(trunc_frame.len() - 5);
    assert!(
        unpack_zstd_bytes("zstd-trunc-frame", &trunc_frame, None).is_err(),
        "truncated final zstd frame must be rejected"
    );

    // 5. Trailing garbage after a valid frame must be rejected.
    let mut trailing = encode_zstd_raw_frame(&raw_tar);
    trailing.extend_from_slice(b"JUNK");
    assert!(
        unpack_zstd_bytes("zstd-trailing-garbage", &trailing, None).is_err(),
        "trailing garbage after valid zstd frame must be rejected"
    );
}

// ----------------------------------------------------------------------------
// zstd dedup: `.tar+zstd` layers decode through libzstd (`zstd` crate, shared
// with rk-raft-store snapshots) instead of `ruzstd`. Decode-only: no stored
// format changes; every decoded byte still passes `diff_id` and the byte cap.
// ----------------------------------------------------------------------------

/// Frozen `.tar+zstd` layer produced by an independent encoder (`zstd` CLI
/// v1.5.7, `-19 --check`): two compressed frames with content checksums and a
/// skippable frame (magic `0x184D2A53`) between them, over a 10240-byte USTAR
/// tar of `a.txt` (`"rustkube-zstd-fixture\n"` x64) and `b.bin` (`0..=255` x4).
/// Any decoder change must still yield exactly [`ZSTD_CLI_FIXTURE_DIFF_ID`].
#[rustfmt::skip]
const ZSTD_CLI_FIXTURE: [u8; 463] = [
    0x28, 0xb5, 0x2f, 0xfd, 0x64, 0x00, 0x05, 0x65, 0x02, 0x00, 0x52, 0x03, 0x0c, 0x12, 0xa0, 0xbb,
    0x01, 0xe8, 0x12, 0xcf, 0x20, 0xdb, 0x56, 0xd5, 0x6e, 0xe7, 0xf7, 0x71, 0xc0, 0x79, 0x38, 0x05,
    0x20, 0x6d, 0xb3, 0x5b, 0x4a, 0x20, 0x6e, 0x4f, 0xa4, 0xd3, 0x8c, 0x5b, 0xef, 0x11, 0xbf, 0x86,
    0x5b, 0x1f, 0xc3, 0x93, 0x14, 0x55, 0x82, 0xcf, 0x54, 0x3c, 0x3b, 0x1e, 0x26, 0x09, 0x00, 0xce,
    0xe7, 0xac, 0xda, 0x1c, 0x50, 0x07, 0xe0, 0x12, 0xef, 0x84, 0xe1, 0xc5, 0x45, 0x17, 0x05, 0x30,
    0x28, 0x00, 0xd8, 0x4e, 0x00, 0x0e, 0xc9, 0x5a, 0xeb, 0xa3, 0x53, 0x2a, 0x4d, 0x18, 0x05, 0x00,
    0x00, 0x00, 0x6d, 0x65, 0x74, 0x61, 0x21, 0x28, 0xb5, 0x2f, 0xfd, 0x64, 0x00, 0x21, 0xd5, 0x0a,
    0x00, 0x14, 0x13, 0x64, 0x2d, 0x66, 0x69, 0x78, 0x74, 0x75, 0x72, 0x65, 0x0a, 0x72, 0x75, 0x73,
    0x74, 0x6b, 0x75, 0x62, 0x65, 0x2d, 0x7a, 0x73, 0x74, 0x00, 0x62, 0x2e, 0x62, 0x69, 0x6e, 0x00,
    0x30, 0x36, 0x34, 0x34, 0x00, 0x30, 0x32, 0x36, 0x36, 0x35, 0x30, 0x00, 0x20, 0x30, 0x00, 0x61,
    0x72, 0x00, 0x30, 0x30, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
    0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
    0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b,
    0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
    0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b,
    0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b,
    0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b,
    0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b,
    0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
    0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
    0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
    0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb,
    0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb,
    0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb,
    0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb,
    0xfc, 0xfd, 0xfe, 0xff, 0x0d, 0x00, 0xfc, 0x09, 0x3d, 0xf8, 0xfb, 0x1b, 0x58, 0x95, 0xa4, 0x3b,
    0xaa, 0x32, 0x29, 0x00, 0x00, 0x2e, 0xf1, 0x4e, 0x18, 0x2f, 0xef, 0xad, 0xa0, 0x00, 0x06, 0x05,
    0x00, 0x5b, 0x30, 0x41, 0xee, 0xa6, 0xc2, 0x59, 0xaa, 0xb3, 0x09, 0x67, 0x13, 0xb1, 0xed,
];

const ZSTD_CLI_FIXTURE_DIFF_ID: &str =
    "sha256:7ce19f51d86dec3ebb854efbf8c88615f50809ce5a126d8b7a1f9347a9708f0e";

fn unpack_zstd_blob(
    label: &str,
    blob: &[u8],
    diff_id: Option<Digest>,
    options: &UnpackOptions,
) -> (PathBuf, rustkube_oci::Result<rustkube_oci::UnpackStats>) {
    let work = make_temp_dir(label);
    let path = work.join("layer.tar.zst");
    std::fs::write(&path, blob).unwrap();
    let out = work.join("unpacked");
    std::fs::create_dir_all(&out).unwrap();
    let res = unpack_layer_file(&path, LayerCompression::Zstd, diff_id, &out, options);
    (work, res)
}

#[test]
fn zstd_cli_fixture_decodes_to_its_frozen_diff_id() {
    let diff_id = Digest::parse(ZSTD_CLI_FIXTURE_DIFF_ID).unwrap();
    let (work, res) = unpack_zstd_blob(
        "zstd-cli-fixture",
        &ZSTD_CLI_FIXTURE,
        Some(diff_id),
        &UnpackOptions::default(),
    );
    let stats = res.unwrap();
    assert_eq!(stats.files_extracted, 2);
    assert_eq!(stats.uncompressed_bytes, 10240);
    let out = work.join("unpacked");
    assert_eq!(
        std::fs::read(out.join("a.txt")).unwrap(),
        b"rustkube-zstd-fixture\n".repeat(64)
    );
    let b: Vec<u8> = (0..4).flat_map(|_| 0u8..=255).collect();
    assert_eq!(std::fs::read(out.join("b.bin")).unwrap(), b);
    drop(std::fs::remove_dir_all(&work));
}

#[test]
fn zstd_fixture_corruption_and_truncation_fail_closed() {
    let diff_id = Digest::parse(ZSTD_CLI_FIXTURE_DIFF_ID).unwrap();
    // Truncated inside a frame: `incomplete frame`, never a silent short layer.
    for cut in [ZSTD_CLI_FIXTURE.len() - 1, ZSTD_CLI_FIXTURE.len() - 5, 20] {
        let (work, res) = unpack_zstd_blob(
            "zstd-trunc",
            &ZSTD_CLI_FIXTURE[..cut],
            Some(diff_id),
            &UnpackOptions::default(),
        );
        assert!(res.is_err(), "truncated at {cut} must fail");
        drop(std::fs::remove_dir_all(&work));
    }
    // A flipped byte inside either compressed frame (frame 1 = bytes 0..90,
    // frame 2 = 103..463) trips the decoder, the XXH64 check or the `diff_id`.
    for at in [40, 300] {
        let mut bad = ZSTD_CLI_FIXTURE;
        bad[at] ^= 0x40;
        let (work, res) =
            unpack_zstd_blob("zstd-flip", &bad, Some(diff_id), &UnpackOptions::default());
        assert!(res.is_err(), "flip at {at} must fail");
        drop(std::fs::remove_dir_all(&work));
    }
    // A skippable frame's payload (bytes 98..103, `meta!`) is ignored by
    // design (RFC 8878 §3.1.2): flipping it still yields the exact layer.
    let mut skip = ZSTD_CLI_FIXTURE;
    skip[100] ^= 0x40;
    let (work, res) = unpack_zstd_blob(
        "zstd-skip-flip",
        &skip,
        Some(diff_id),
        &UnpackOptions::default(),
    );
    assert_eq!(res.unwrap().uncompressed_bytes, 10240);
    drop(std::fs::remove_dir_all(&work));
}

#[test]
fn zstd_rejects_empty_and_mislabelled_layers_as_invalid_tar() {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"not zstd").unwrap();
    let gz = gz.finish().unwrap();
    for (label, blob) in [("zstd-empty", Vec::new()), ("zstd-gzip", gz)] {
        let (work, res) = unpack_zstd_blob(label, &blob, None, &UnpackOptions::default());
        let err = res.unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::InvalidTar { .. }),
            "{label}: {err:?}"
        );
        drop(std::fs::remove_dir_all(&work));
    }
}

#[test]
fn zstd_bomb_is_stopped_by_the_unpacked_byte_cap() {
    let mut tb = TarBuilder::new();
    tb.add_file("zeros.bin", 0o644, &vec![0u8; 4 << 20]);
    #[allow(clippy::disallowed_methods, reason = "test fixture")]
    let blob = zstd::bulk::compress(&tb.finish(), 3).unwrap();
    assert!(
        blob.len() < 64 * 1024,
        "4 MiB of zeros compresses to {}",
        blob.len()
    );
    let options = UnpackOptions {
        max_unpacked_bytes: 1 << 20,
        ..UnpackOptions::default()
    };
    let (work, res) = unpack_zstd_blob("zstd-bomb", &blob, None, &options);
    let err = res.unwrap_err();
    assert!(
        matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }),
        "{err:?}"
    );
    drop(std::fs::remove_dir_all(&work));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// libzstd output at any level, split into any number of frames, with
    /// skippable frames interleaved, unpacks to the same tar `diff_id`.
    #[test]
    fn zstd_multi_frame_round_trip_any_level(
        payload in proptest::collection::vec(any::<u8>(), 0..8192),
        level in 1i32..=19,
        splits in proptest::collection::vec(0usize..12_000, 0..4),
    ) {
        let mut tb = TarBuilder::new();
        tb.add_file("p.bin", 0o644, &payload);
        let raw = tb.finish();
        let diff_id = Digest::sha256(&raw);
        let mut cuts: Vec<usize> = splits.iter().map(|&c| c % (raw.len() + 1)).collect();
        cuts.push(0);
        cuts.push(raw.len());
        cuts.sort_unstable();
        cuts.dedup();
        let mut blob = Vec::new();
        for w in cuts.windows(2) {
            #[allow(clippy::disallowed_methods, reason = "test fixture")]
            blob.extend_from_slice(&zstd::bulk::compress(&raw[w[0]..w[1]], level).unwrap());
            blob.extend_from_slice(&encode_zstd_skippable_frame(b"toc"));
        }
        let (work, res) =
            unpack_zstd_blob("zstd-prop", &blob, Some(diff_id), &UnpackOptions::default());
        let stats = res.unwrap();
        prop_assert_eq!(stats.uncompressed_bytes, raw.len() as u64);
        prop_assert_eq!(std::fs::read(work.join("unpacked/p.bin")).unwrap(), payload);
        drop(std::fs::remove_dir_all(&work));
    }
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

    // 3. Strip benign overlayfs copy-up `*.overlay.impure` PAX xattrs without failing
    //    (real upstream images like `curlimages/curl:8.11.1` carry `user.overlay.impure`),
    //    and ensure the xattr is never written to the unpacked filesystem.
    for xattr in ["user.overlay.impure", "trusted.overlay.impure"] {
        let mut tb = TarBuilder::new();
        let pax_key = format!("SCHILY.xattr.{xattr}");
        tb.add_entry_with_pax("dir", b'5', 0o755, "", b"", &[(&pax_key, b"y")]);
        tb.add_file("dir/hello.txt", 0o644, b"ok");
        let tar = tb.finish();
        let dst = make_temp_dir("strip-overlay-impure");
        let stats = unpack_tar_reader(&tar[..], None, &dst, &UnpackOptions::default())
            .expect("benign overlay.impure xattr must be stripped, not rejected");
        assert_eq!(stats.xattrs_applied, 0);
        assert_eq!(std::fs::read(dst.join("dir/hello.txt")).unwrap(), b"ok");
        #[cfg(target_os = "linux")]
        assert!(
            rustix::fs::getxattr(dst.join("dir"), xattr, &mut [0u8; 8]).is_err(),
            "{xattr} must never be written to the unpacked directory"
        );
        drop(std::fs::remove_dir_all(&dst));
    }

    // 4. Preserve leading/trailing whitespace in tar filenames (do NOT trim!).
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

    // Also prove `sync_dir_tree` (`LayerDurability::PerFile` commits) fails
    // closed on unreadable directories (unprivileged)!
    if !rustix::process::geteuid().is_root() {
        let store = ImageStore::open_with_durability(&root, LayerDurability::PerFile).unwrap();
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
// Layer durability (`LayerDurability::{SyncFs, PerFile}`) — sync-count contracts
// ============================================================================

#[test]
fn layer_durability_classifier_allowlist_and_kernel_gate() {
    for magic in SYNCFS_FS_MAGIC_ALLOWLIST {
        for (release, expected) in [
            ("5.7.0", LayerDurability::PerFile),
            ("5.7.19-rc1", LayerDurability::PerFile),
            ("4.19.0", LayerDurability::PerFile),
            ("5.8.0", LayerDurability::SyncFs),
            ("5.8", LayerDurability::SyncFs),
            ("5.8-rc3", LayerDurability::SyncFs),
            ("5.10.0", LayerDurability::SyncFs),
            ("6.19.10-200.fc44.x86_64", LayerDurability::SyncFs),
            ("7.2.5-3-omarchy", LayerDurability::SyncFs),
            ("10.0.0", LayerDurability::SyncFs),
            ("garbage", LayerDurability::PerFile),
            ("", LayerDurability::PerFile),
            ("6", LayerDurability::PerFile),
            ("6.", LayerDurability::PerFile),
            (".8.0", LayerDurability::PerFile),
            ("+6.1.0", LayerDurability::PerFile),
            ("6.x.0", LayerDurability::PerFile),
            ("99999999999.1.0", LayerDurability::PerFile),
        ] {
            assert_eq!(
                classify_layer_durability(magic, release),
                expected,
                "magic {magic:#x} release {release:?}"
            );
        }
    }
    assert_eq!(
        SYNCFS_FS_MAGIC_ALLOWLIST,
        [
            EXT4_SUPER_MAGIC,
            XFS_SUPER_MAGIC,
            BTRFS_SUPER_MAGIC,
            TMPFS_MAGIC
        ]
    );
    assert_eq!(
        (
            EXT4_SUPER_MAGIC,
            XFS_SUPER_MAGIC,
            BTRFS_SUPER_MAGIC,
            TMPFS_MAGIC
        ),
        (0xEF53, 0x5846_5342, 0x9123_683E, 0x0102_1994)
    );
    // overlayfs, NFS, FUSE, ramfs, unknown: always PerFile, whatever the kernel.
    for magic in [OVERLAYFS_SUPER_MAGIC, 0x6969, 0x6573_5546, 0x8584_58f6, 0] {
        for release in ["5.8.0", "6.19.10-200.fc44.x86_64", "7.2.5-3-omarchy"] {
            assert_eq!(
                classify_layer_durability(magic, release),
                LayerDurability::PerFile,
                "magic {magic:#x} release {release:?}"
            );
        }
    }
    assert_eq!(OVERLAYFS_SUPER_MAGIC, 0x794c_7630);
}

/// Multi-dir, multi-file layer: 5 directories in the staged tree (root,
/// `a`, `a/b`, `a/b/c`, `d`) and 5 regular files (+ symlink + hardlink).
fn sync_count_layer() -> (Vec<u8>, Vec<(&'static str, &'static [u8])>) {
    let files: Vec<(&'static str, &'static [u8])> = vec![
        ("top.txt", b"top"),
        ("a/one.txt", b"one"),
        ("a/b/two.bin", b"\x00\x01\x02two"),
        ("a/b/c/three.txt", b"three"),
        ("d/locked.key", b"locked"),
    ];
    let mut tb = TarBuilder::new();
    tb.add_dir("a", 0o755);
    tb.add_dir("a/b", 0o755);
    tb.add_dir("a/b/c", 0o750);
    tb.add_dir("d", 0o700);
    for &(path, data) in &files {
        let mode = if path == "d/locked.key" { 0o000 } else { 0o644 };
        tb.add_file(path, mode, data);
    }
    tb.add_symlink("a/link", "b/two.bin");
    tb.add_hardlink("d/hard.txt", "top.txt");
    (tb.finish(), files)
}

const SYNC_COUNT_LAYER_DIRS: u64 = 5;

/// Unpacks [`sync_count_layer`] via the store-driven staged path and commits
/// it, returning `(unpack stats, commit sync counts, committed rootfs)`.
fn unpack_and_commit_sync_count_layer(
    store: &ImageStore,
    label: &str,
) -> (rustkube_oci::UnpackStats, LayerSyncCounts, PathBuf) {
    let (tar, files) = sync_count_layer();
    let diff_id = Digest::sha256(&tar);
    let blob = store.root().join(format!("{label}.tar"));
    std::fs::write(&blob, &tar).unwrap();
    let before = store.layer_sync_counts();
    assert_eq!(before, LayerSyncCounts::default());
    let tmp = store.create_temp_dir("layer").unwrap();
    assert_eq!(tmp.durability(), store.durability());
    let stats = unpack_layer_file_staged(
        &blob,
        LayerCompression::None,
        Some(diff_id),
        &tmp,
        &UnpackOptions::default(),
    )
    .unwrap();
    assert_eq!(stats.files_extracted, files.len() as u64);
    let meta = LayerMeta {
        privileged: stats.privileged,
        has_fallback_whiteouts: stats.has_fallback_whiteouts,
        uncompressed_bytes: stats.uncompressed_bytes,
    };
    let (rootfs, committed) = store
        .commit_layer_with_meta(tmp, diff_id, &meta, false)
        .unwrap();
    assert_eq!(committed, meta);
    assert_eq!(rootfs, store.layer_rootfs_dir(diff_id));
    assert_eq!(store.read_layer_meta(diff_id), Some(meta));
    // Content intact (the mode-000 file is checked by size: unprivileged
    // test runs cannot open it).
    for &(path, data) in &files {
        let p = rootfs.join(path);
        if path == "d/locked.key" {
            let md = std::fs::symlink_metadata(&p).unwrap();
            assert_eq!(md.mode() & 0o7777, 0o000);
            assert_eq!(md.len(), data.len() as u64);
        } else {
            assert_eq!(std::fs::read(&p).unwrap(), data, "{path}");
        }
    }
    assert_eq!(
        std::fs::read_link(rootfs.join("a/link")).unwrap(),
        Path::new("b/two.bin")
    );
    assert_eq!(std::fs::read(rootfs.join("d/hard.txt")).unwrap(), b"top");
    assert!(
        std::fs::read_dir(store.tmp_dir()).unwrap().next().is_none(),
        "no staging leftovers in tmp/"
    );
    (stats, store.layer_sync_counts(), rootfs)
}

/// A store whose real classification is `SyncFs`: `TMPDIR` (a host
/// ext4/XFS/btrfs disk in CI) or else `/dev/shm` (tmpfs).
fn syncfs_store(label: &str) -> (ImageStore, PathBuf) {
    let candidates = [std::env::temp_dir(), PathBuf::from("/dev/shm")];
    candidates
        .iter()
        .find_map(|base| {
            let root = base.join(format!(
                "rustkube-oci-unit-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let store = ImageStore::open(&root).ok()?;
            if store.durability() == LayerDurability::SyncFs {
                return Some((store, root));
            }
            drop(std::fs::remove_dir_all(&root));
            None
        })
        .expect("a SyncFs-classified TMPDIR or /dev/shm (ext4/xfs/btrfs/tmpfs on Linux >= 5.8)")
}

#[test]
fn syncfs_store_unpack_skips_file_syncs_and_commits_with_one_syncfs() {
    let (store, root) = syncfs_store("syncfs-count");
    let (stats, counts, _rootfs) = unpack_and_commit_sync_count_layer(&store, "syncfs");
    assert_eq!(stats.file_syncs, 0, "per-file syncs deferred to syncfs");
    assert_eq!(
        counts,
        LayerSyncCounts {
            syncfs_calls: 1,
            tree_dir_fsyncs: 0,
        }
    );
    // A clone shares the counters (the puller clones the store).
    assert_eq!(store.layer_sync_counts(), counts);
    drop(std::fs::remove_dir_all(&root));
}

#[test]
fn per_file_store_syncs_every_file_and_the_dir_tree() {
    let (syncfs, root) = syncfs_store("perfile-count");
    drop(syncfs);
    // Downgrade of a SyncFs-capable store is always honoured.
    let store = ImageStore::open_with_durability(&root, LayerDurability::PerFile).unwrap();
    assert_eq!(store.durability(), LayerDurability::PerFile);
    let (stats, counts, _rootfs) = unpack_and_commit_sync_count_layer(&store, "perfile");
    assert_eq!(stats.file_syncs, stats.files_extracted);
    assert_eq!(stats.file_syncs, 5);
    assert_eq!(
        counts,
        LayerSyncCounts {
            syncfs_calls: 0,
            tree_dir_fsyncs: SYNC_COUNT_LAYER_DIRS,
        }
    );
    drop(std::fs::remove_dir_all(&root));
}

#[test]
fn file_sync_deferral_is_impossible_without_a_syncfs_store() {
    let (tar, files) = sync_count_layer();
    let diff_id = Digest::sha256(&tar);

    // 1. A PerFile store never hands out a deferring guard, so the staged
    //    unpack syncs every file regardless of caller options.
    let root = make_temp_dir("perfile-invariant");
    let store = ImageStore::open_with_durability(&root, LayerDurability::PerFile).unwrap();
    let blob = root.join("layer.tar");
    std::fs::write(&blob, &tar).unwrap();
    for _ in 0..2 {
        let tmp = store.create_temp_dir("layer").unwrap();
        assert_eq!(tmp.durability(), LayerDurability::PerFile);
        let stats = unpack_layer_file_staged(
            &blob,
            LayerCompression::None,
            Some(diff_id),
            &tmp,
            &UnpackOptions::default(),
        )
        .unwrap();
        assert_eq!(stats.file_syncs, files.len() as u64);
    }

    // 2. The non-staged entry points always sync per file, even into a
    //    SyncFs guard's directory.
    let (sync_store, sync_root) = syncfs_store("plain-entry-points");
    let tmp = sync_store.create_temp_dir("layer").unwrap();
    assert_eq!(tmp.durability(), LayerDurability::SyncFs);
    let stats = unpack_tar_reader(
        &tar[..],
        Some(diff_id),
        tmp.path(),
        &UnpackOptions::default(),
    )
    .unwrap();
    assert_eq!(stats.file_syncs, files.len() as u64);
    drop(tmp);

    // 3. The classifier is what `ImageStore::open` applies, and SyncFs can
    //    never be forced onto a store it classified PerFile.
    let release = rustix::system::uname()
        .release()
        .to_str()
        .unwrap()
        .to_owned();
    for base in [
        std::env::temp_dir(),
        PathBuf::from("/dev/shm"),
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
    ] {
        let dir = base.join(format!(
            "rustkube-oci-unit-classify-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let Ok(store) = ImageStore::open(&dir) else {
            continue;
        };
        let st = rustix::fs::statfs(&dir).unwrap();
        let expected = classify_layer_durability(u64::try_from(st.f_type).unwrap_or(0), &release);
        assert_eq!(store.durability(), expected, "{}", dir.display());
        if expected == LayerDurability::PerFile {
            let err = ImageStore::open_with_durability(&dir, LayerDurability::SyncFs).unwrap_err();
            assert!(matches!(err.kind(), ErrorKind::Store { .. }), "{err:?}");
        } else {
            assert_eq!(
                ImageStore::open_with_durability(&dir, LayerDurability::SyncFs)
                    .unwrap()
                    .durability(),
                LayerDurability::SyncFs
            );
        }
        drop(std::fs::remove_dir_all(&dir));
    }
    drop(std::fs::remove_dir_all(&root));
    drop(std::fs::remove_dir_all(&sync_root));
}

// ============================================================================
// Durability negative tests: commit op order (hook log) + crash points
// ============================================================================
//
// What these prove and what they do NOT:
// * The op-order tests pin that the staged tree flush (`syncfs`, or every
//   staged-dir `fsync` in `PerFile` mode) completes strictly BEFORE the
//   `meta.json` commit marker is written and BEFORE the publishing `rename`.
//   Power-loss durability of a published layer rests on exactly this order.
// * The crash-point tests SIGKILL a child process at each commit step and
//   prove atomic publication + recovery: after a restart a layer is either
//   absent through every lookup (and re-commits cleanly) or complete and
//   byte-identical; never "complete" with missing/corrupt content. SIGKILL
//   keeps the page cache, so they do NOT simulate a power cut; the true
//   power-cut gate is the post-merge VM `test-crash-powerloss`.

/// Records every [`LayerCommitOp`] of `store` (and its clones).
fn record_commit_ops(store: &ImageStore) -> Arc<Mutex<Vec<(Digest, LayerCommitOp)>>> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    store.set_layer_commit_hook(Some(Arc::new(move |diff_id, op| {
        sink.lock().unwrap().push((diff_id, op));
    })));
    log
}

/// Deterministic multi-dir layer with real dirty pages (several >64 KiB
/// files), an empty file and a symlink: 6 staged directories.
fn crash_layer() -> (Vec<u8>, Vec<(&'static str, Vec<u8>)>) {
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut files = Vec::new();
    for (i, path) in [
        "root.bin",
        "etc/conf.txt",
        "usr/lib/a.so",
        "usr/lib/deep/b.so",
        "var/empty.txt",
    ]
    .into_iter()
    .enumerate()
    {
        let len = if path == "var/empty.txt" {
            0
        } else {
            65_536 + i * 4_097
        };
        let data: Vec<u8> = (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed >> 24) as u8
            })
            .collect();
        files.push((path, data));
    }
    let mut tb = TarBuilder::new();
    for dir in ["etc", "usr", "usr/lib", "usr/lib/deep", "var"] {
        tb.add_dir(dir, 0o755);
    }
    for (path, data) in &files {
        tb.add_file(path, 0o644, data);
    }
    tb.add_symlink("usr/lib/link.so", "a.so");
    (tb.finish(), files)
}

/// Staged directories of [`crash_layer`]: root + 5.
const CRASH_LAYER_DIRS: usize = 6;

/// Unpacks [`crash_layer`] (stored as the uncompressed blob `diff_id`) into
/// a fresh store staging guard, verifying its `diff_id`.
fn stage_crash_layer(store: &ImageStore, diff_id: Digest) -> (TempDirGuard, LayerMeta) {
    let tmp = store.create_temp_dir("layer").unwrap();
    let stats = unpack_layer_file_staged(
        &store.blob_path(diff_id),
        LayerCompression::None,
        Some(diff_id),
        &tmp,
        &UnpackOptions::default(),
    )
    .unwrap();
    let meta = LayerMeta {
        privileged: stats.privileged,
        has_fallback_whiteouts: stats.has_fallback_whiteouts,
        uncompressed_bytes: stats.uncompressed_bytes,
    };
    (tmp, meta)
}

/// Asserts `diff_id` is complete through every lookup and its rootfs is
/// byte-identical (+ per-file SHA-256) to [`crash_layer`].
fn assert_crash_layer_intact(store: &ImageStore, diff_id: Digest, ctx: &str) {
    let (tar, files) = crash_layer();
    let cached = store.cached_layer_for_mode(diff_id, false);
    assert!(cached.is_some(), "{ctx}: layer must be complete");
    let (rootfs, meta) = cached.unwrap();
    assert!(store.has_layer(diff_id), "{ctx}");
    assert!(store.has_layer_for_mode(diff_id, false), "{ctx}");
    assert_eq!(store.read_layer_meta(diff_id), Some(meta), "{ctx}");
    assert_eq!(meta.uncompressed_bytes, tar.len() as u64, "{ctx}");
    assert!(
        store
            .cached_layer_for_blob(&crash_desc(&tar), false)
            .is_some(),
        "{ctx}"
    );
    for (path, data) in &files {
        let got = std::fs::read(rootfs.join(path));
        assert!(got.is_ok(), "{ctx}: {path}: {got:?}");
        let got = got.unwrap();
        assert_eq!(got.len(), data.len(), "{ctx}: {path} length");
        assert_eq!(
            Digest::sha256(&got),
            Digest::sha256(data),
            "{ctx}: {path} sha256"
        );
        assert!(got == *data, "{ctx}: {path} bytes");
    }
    assert_eq!(
        std::fs::read_link(rootfs.join("usr/lib/link.so")).unwrap(),
        Path::new("a.so"),
        "{ctx}"
    );
}

/// Asserts `diff_id` is NOT complete through any lookup.
fn assert_crash_layer_absent(store: &ImageStore, diff_id: Digest, ctx: &str) {
    let (tar, _) = crash_layer();
    assert!(!store.has_layer(diff_id), "{ctx}: has_layer");
    assert!(
        !store.has_layer_for_mode(diff_id, false),
        "{ctx}: has_layer_for_mode"
    );
    assert!(
        store.cached_layer_for_mode(diff_id, false).is_none(),
        "{ctx}: cached_layer_for_mode"
    );
    // `read_layer_meta` is the raw marker reader: never a valid marker
    // next to a `rootfs/` (it may be valid for a marker-only bundle, which
    // every completeness lookup above rejects).
    assert!(
        store.read_layer_meta(diff_id).is_none() || !store.layer_rootfs_dir(diff_id).exists(),
        "{ctx}: read_layer_meta + rootfs"
    );
    assert!(
        store
            .cached_layer_for_blob(&crash_desc(&tar), false)
            .is_none(),
        "{ctx}: cached_layer_for_blob (verified blob link present)"
    );
}

fn crash_desc(tar: &[u8]) -> VerifiedLayerDescriptor {
    VerifiedLayerDescriptor {
        blob_digest: Digest::sha256(tar),
        diff_id: Digest::sha256(tar),
        compression: LayerCompression::None,
        compressed_size: tar.len() as u64,
    }
}

fn crash_image() -> (ImageReference, Platform) {
    (
        ImageReference::parse("registry.local/crash/img:1").unwrap(),
        Platform::host_linux(),
    )
}

/// Seeds everything a pull persists around the layer commit EXCEPT the
/// layer bundle: the verified blob, its `blob_diff_links` record, the
/// config blob and a current manifest record. So `cached_layer_for_blob`
/// and `load_image` (the pull path's restart cache hit) are gated by the
/// layer bundle alone.
fn seed_crash_store(store: &ImageStore) -> Digest {
    let (tar, _) = crash_layer();
    let desc = crash_desc(&tar);
    store.write_blob_bytes(desc.blob_digest, &tar).unwrap();
    store.write_blob_diff_link(&desc).unwrap();
    let (reference, platform) = crash_image();
    let config = format!(
        "{{\"architecture\":\"{}\",\"os\":\"linux\",\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"{}\"]}}}}",
        platform.architecture, desc.diff_id
    );
    let config_digest = Digest::sha256(config.as_bytes());
    store
        .write_blob_bytes(config_digest, config.as_bytes())
        .unwrap();
    let record = StoredManifestRecord {
        record_version: MANIFEST_RECORD_VERSION,
        reference: reference.canonical(),
        platform: Some(platform.clone()),
        manifest_digest: Digest::sha256(b"crash-manifest"),
        config_digest,
        diff_ids: vec![desc.diff_id],
        verified_layers: vec![desc],
    };
    store
        .write_manifest_record(&platform_record_key(&reference, &platform), &record)
        .unwrap();
    desc.diff_id
}

fn load_crash_image(store: &ImageStore) -> Option<rustkube_oci::PulledImage> {
    let (reference, platform) = crash_image();
    store.load_image(&reference, &platform).unwrap()
}

/// Plants a torn `layers/sha256/<hex>`: `rootfs/` with a truncated file and
/// `meta.json` either missing (`corrupt_meta = false`) or garbage.
fn plant_torn_layer(store: &ImageStore, diff_id: Digest, corrupt_meta: bool) {
    let rootfs = store.layer_rootfs_dir(diff_id);
    std::fs::create_dir_all(rootfs.join("usr/lib")).unwrap();
    std::fs::write(rootfs.join("usr/lib/a.so"), b"truncated").unwrap();
    if corrupt_meta {
        std::fs::write(store.layer_meta_path(diff_id), b"{\"privileged\":fal").unwrap();
    }
}

fn op_index(ops: &[LayerCommitOp], op: LayerCommitOp) -> usize {
    let pos = ops.iter().position(|&o| o == op);
    assert!(pos.is_some(), "{op:?} missing from {ops:?}");
    pos.unwrap()
}

/// Ops of one commit of `diff_id`, plus `has_layer` sampled inside the
/// hook at each op (a store clone re-entering from the hook).
fn commit_crash_layer_logged(store: &ImageStore, diff_id: Digest) -> Vec<(LayerCommitOp, bool)> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    let probe = store.clone();
    store.set_layer_commit_hook(Some(Arc::new(move |d, op| {
        assert_eq!(d, diff_id);
        sink.lock().unwrap().push((op, probe.has_layer(d)));
    })));
    let (tmp, meta) = stage_crash_layer(store, diff_id);
    store
        .commit_layer_with_meta(tmp, diff_id, &meta, false)
        .unwrap();
    // Break the store -> hook -> store clone cycle.
    store.set_layer_commit_hook(None);
    let mut ops = log.lock().unwrap();
    std::mem::take(&mut *ops)
}

/// Asserts the commit protocol on a logged op sequence: exact sequence
/// `flush.., RootfsStaged, MetaWritten, MetaSynced, BundleDirFsynced,
/// [StaleMovedAside], Renamed, ParentDirFsynced`, every flush op strictly
/// before the `meta.json` marker and the `rename`, and the layer invisible
/// at every op before `Renamed` and visible from `Renamed` on.
fn assert_commit_protocol(
    logged: &[(LayerCommitOp, bool)],
    flush: &[LayerCommitOp],
    healed_stale: bool,
) {
    let ops: Vec<LayerCommitOp> = logged.iter().map(|&(op, _)| op).collect();
    let mut expected = flush.to_vec();
    expected.extend([
        LayerCommitOp::RootfsStaged,
        LayerCommitOp::MetaWritten,
        LayerCommitOp::MetaSynced,
        LayerCommitOp::BundleDirFsynced,
    ]);
    if healed_stale {
        expected.push(LayerCommitOp::StaleMovedAside);
    }
    expected.extend([LayerCommitOp::Renamed, LayerCommitOp::ParentDirFsynced]);
    assert_eq!(ops, expected);
    let marker = op_index(&ops, LayerCommitOp::MetaWritten);
    let renamed = op_index(&ops, LayerCommitOp::Renamed);
    for (i, op) in ops.iter().enumerate() {
        if flush.contains(op) {
            assert!(
                i < marker && i < renamed,
                "{op:?}@{i} not before marker/rename: {ops:?}"
            );
        }
    }
    assert!(marker < renamed);
    for (i, &(op, visible)) in logged.iter().enumerate() {
        assert_eq!(visible, i >= renamed, "has_layer at {op:?}: {logged:?}");
    }
}

/// (b) `SyncFs`: the single `syncfs` completes strictly before the
/// `meta.json` commit marker is written and before the publishing
/// `rename` (asserted on the op log, not counts); the layer is invisible
/// until the `rename`.
#[test]
fn syncfs_commit_flushes_staged_tree_strictly_before_marker_and_rename() {
    let (store, root) = syncfs_store("order-syncfs");
    let diff_id = seed_crash_store(&store);
    let logged = commit_crash_layer_logged(&store, diff_id);
    assert_commit_protocol(&logged, &[LayerCommitOp::StagedTreeSyncFs], false);
    assert_crash_layer_intact(&store, diff_id, "syncfs order");
    assert!(load_crash_image(&store).is_some());
    drop(std::fs::remove_dir_all(&root));
}

/// (b) `PerFile`: every staged directory `fsync` completes strictly before
/// the `meta.json` commit marker and the `rename`.
#[test]
fn per_file_commit_fsyncs_every_staged_dir_before_marker_and_rename() {
    let root = make_temp_dir("order-perfile");
    let store = ImageStore::open_with_durability(&root, LayerDurability::PerFile).unwrap();
    let diff_id = seed_crash_store(&store);
    let logged = commit_crash_layer_logged(&store, diff_id);
    assert_commit_protocol(
        &logged,
        &[LayerCommitOp::StagedTreeDirFsync; CRASH_LAYER_DIRS],
        false,
    );
    assert_crash_layer_intact(&store, diff_id, "perfile order");
    drop(std::fs::remove_dir_all(&root));
}

/// (a) Torn on-disk states (no process needed): `layers/sha256/<hex>` with a
/// truncated `rootfs/` and (1) no `meta.json`, (2) a corrupt `meta.json`,
/// (3) `meta.json` but no `rootfs/` are never complete through any lookup
/// or `load_image`; a fresh commit moves the torn bundle aside (still after
/// the flush and marker, before the `rename`) and publishes verified content.
#[test]
fn torn_layer_bundles_are_never_complete_and_a_fresh_commit_heals_them() {
    for case in ["no-meta", "corrupt-meta", "meta-no-rootfs"] {
        let (store, root) = syncfs_store(&format!("torn-{case}"));
        let diff_id = seed_crash_store(&store);
        match case {
            "no-meta" => plant_torn_layer(&store, diff_id, false),
            "corrupt-meta" => plant_torn_layer(&store, diff_id, true),
            _ => {
                std::fs::create_dir_all(store.layer_dir(diff_id)).unwrap();
                let meta = LayerMeta {
                    privileged: false,
                    has_fallback_whiteouts: false,
                    uncompressed_bytes: 1,
                };
                std::fs::write(
                    store.layer_meta_path(diff_id),
                    meta.to_json_bytes().unwrap(),
                )
                .unwrap();
            }
        }
        assert_crash_layer_absent(&store, diff_id, case);
        assert!(load_crash_image(&store).is_none(), "{case}: load_image");
        let logged = commit_crash_layer_logged(&store, diff_id);
        assert_commit_protocol(&logged, &[LayerCommitOp::StagedTreeSyncFs], true);
        assert_crash_layer_intact(&store, diff_id, case);
        assert!(load_crash_image(&store).is_some(), "{case}: load_image");
        drop(std::fs::remove_dir_all(&root));
    }
}

const CRASH_ROOT_ENV: &str = "RK_OCI_CRASH_ROOT";
const CRASH_AT_ENV: &str = "RK_OCI_CRASH_AT";
const CRASH_MODE_ENV: &str = "RK_OCI_CRASH_MODE";
const CRASH_CHILD_TEST: &str = "crash_child_commit_layer";
/// Pseudo crash point: SIGKILL after the unpack, before the commit starts.
const CRASH_BEFORE_COMMIT: &str = "BeforeCommit";

/// SIGKILLs the current process: no destructors (the staging guards stay on
/// disk), no `atexit`, no core dump.
fn sigkill_self() -> ! {
    // `abort` is only the unreachable fallback if `kill` itself failed.
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL).ok();
    std::process::abort()
}

/// Child half of the crash-point tests (re-exec'd by
/// [`run_crash_child`]); a no-op without `RK_OCI_CRASH_ROOT`, so plain
/// `--ignored` runs pass. Opens the seeded store, unpacks the layer into a
/// staging guard and commits it with a hook that SIGKILLs this process right
/// after the `RK_OCI_CRASH_AT` op succeeded.
#[test]
#[ignore = "child process of the crash-point tests; no-op without RK_OCI_CRASH_ROOT"]
fn crash_child_commit_layer() {
    let (Ok(root), Ok(at)) = (std::env::var(CRASH_ROOT_ENV), std::env::var(CRASH_AT_ENV)) else {
        return;
    };
    let store = if std::env::var(CRASH_MODE_ENV).as_deref() == Ok("perfile") {
        ImageStore::open_with_durability(&root, LayerDurability::PerFile).unwrap()
    } else {
        ImageStore::open(&root).unwrap()
    };
    let (tar, _) = crash_layer();
    let diff_id = Digest::sha256(&tar);
    let (tmp, meta) = stage_crash_layer(&store, diff_id);
    if at == CRASH_BEFORE_COMMIT {
        sigkill_self();
    }
    let target = at.clone();
    store.set_layer_commit_hook(Some(Arc::new(move |_, op| {
        if format!("{op:?}") == target {
            sigkill_self();
        }
    })));
    store
        .commit_layer_with_meta(tmp, diff_id, &meta, false)
        .unwrap();
    panic!("crash point {at} was never reached");
}

/// Re-execs this test binary (libtest and nextest alike) running only
/// [`crash_child_commit_layer`] and asserts it died by SIGKILL.
fn run_crash_child(root: &Path, mode: &str, at: &str) {
    use std::os::unix::process::ExitStatusExt as _;
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            CRASH_CHILD_TEST,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CRASH_ROOT_ENV, root)
        .env(CRASH_AT_ENV, at)
        .env(CRASH_MODE_ENV, mode)
        .output()
        .unwrap();
    assert_eq!(
        out.status.signal(),
        Some(9),
        "{mode}/{at}: child must die by SIGKILL at the crash point; status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Runs every crash point of `points` against a fresh seeded store (with a
/// pre-planted torn bundle when `torn`) and checks the restart invariant.
fn crash_points_case(mode: &str, points: &[&str], torn: bool) {
    for &at in points {
        let (store, root) = if mode == "perfile" {
            let root = make_temp_dir(&format!("crash-perfile-{at}"));
            let store = ImageStore::open_with_durability(&root, LayerDurability::PerFile).unwrap();
            (store, root)
        } else {
            syncfs_store(&format!("crash-syncfs-{at}"))
        };
        let ctx = format!("{mode}/{at}/torn={torn}");
        let diff_id = seed_crash_store(&store);
        if torn {
            plant_torn_layer(&store, diff_id, true);
        }
        drop(store);

        run_crash_child(&root, mode, at);

        let published = matches!(at, "Renamed" | "ParentDirFsynced");
        if !published {
            // The dead child's staging dirs are still in tmp/ (no
            // destructors ran): recovery must cope with them.
            assert!(
                std::fs::read_dir(root.join("tmp"))
                    .unwrap()
                    .next()
                    .is_some(),
                "{ctx}: expected leftover staging dirs"
            );
        }
        // "Restart": reopen the store with the leftovers in place.
        let store = if mode == "perfile" {
            ImageStore::open_with_durability(&root, LayerDurability::PerFile).unwrap()
        } else {
            ImageStore::open(&root).unwrap()
        };
        if published {
            assert_crash_layer_intact(&store, diff_id, &ctx);
            assert!(load_crash_image(&store).is_some(), "{ctx}: load_image");
            // A re-pull's commit reuses the published layer untouched.
            let log = record_commit_ops(&store);
            let (tmp, meta) = stage_crash_layer(&store, diff_id);
            store
                .commit_layer_with_meta(tmp, diff_id, &meta, false)
                .unwrap();
            assert!(
                !log.lock()
                    .unwrap()
                    .iter()
                    .any(|&(_, op)| op == LayerCommitOp::Renamed),
                "{ctx}: a complete layer is never replaced"
            );
            store.set_layer_commit_hook(None);
        } else {
            if !torn {
                // Nothing at all was published under `layers/sha256/<hex>`.
                assert!(!store.layer_dir(diff_id).exists(), "{ctx}: layer dir");
                assert!(store.read_layer_meta(diff_id).is_none(), "{ctx}: meta");
            }
            assert_crash_layer_absent(&store, diff_id, &ctx);
            assert!(load_crash_image(&store).is_none(), "{ctx}: load_image");
            // Re-pull: unpack + commit again over the leftovers.
            let (tmp, meta) = stage_crash_layer(&store, diff_id);
            store
                .commit_layer_with_meta(tmp, diff_id, &meta, false)
                .unwrap();
            assert_crash_layer_intact(&store, diff_id, &format!("{ctx} recommit"));
            assert!(
                load_crash_image(&store).is_some(),
                "{ctx}: load_image after recommit"
            );
        }
        drop(std::fs::remove_dir_all(&root));
    }
}

/// (a) `SyncFs` store, SIGKILL after each commit step (and before the
/// commit): before the `rename` the layer is absent everywhere (including
/// `cached_layer_for_blob` with a verified blob link and `load_image` with
/// a current manifest record) and re-commits to verified content over the
/// dead child's leftovers; from the `rename` on it is complete and
/// byte-identical. Proves atomic publication + recovery, NOT power-loss
/// durability (that rests on the syncfs-before-marker order asserted by
/// [`syncfs_commit_flushes_staged_tree_strictly_before_marker_and_rename`]
/// and is gated post-merge by the VM `test-crash-powerloss`).
#[test]
fn syncfs_commit_crash_points_never_publish_incomplete_layers() {
    let started = std::time::Instant::now();
    crash_points_case(
        "syncfs",
        &[
            CRASH_BEFORE_COMMIT,
            "StagedTreeSyncFs",
            "RootfsStaged",
            "MetaWritten",
            "MetaSynced",
            "BundleDirFsynced",
            "Renamed",
            "ParentDirFsynced",
        ],
        false,
    );
    // Healing a torn bundle: crash with the torn bundle still in place,
    // after it was moved aside, and after the replacement was published.
    crash_points_case(
        "syncfs",
        &["BundleDirFsynced", "StaleMovedAside", "Renamed"],
        true,
    );
    eprintln!("syncfs crash points: {:?}", started.elapsed());
}

/// (a) Same as the `SyncFs` crash points for a `PerFile` store (crash after
/// the first staged-dir `fsync`, the marker, and the `rename`).
#[test]
fn per_file_commit_crash_points_never_publish_incomplete_layers() {
    let started = std::time::Instant::now();
    crash_points_case(
        "perfile",
        &[
            CRASH_BEFORE_COMMIT,
            "StagedTreeDirFsync",
            "MetaWritten",
            "BundleDirFsynced",
            "Renamed",
        ],
        false,
    );
    eprintln!("perfile crash points: {:?}", started.elapsed());
}

// ============================================================================
// Crate-perf round 2: decode / unpack goldens + allocation probes
// ============================================================================

/// `sha256:` + 64 copies of the hex digit `c`.
fn sha_of(c: char) -> String {
    format!("sha256:{}", String::from(c).repeat(64))
}

fn golden_manifest_json() -> String {
    serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_OCI_MANIFEST_V1,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": sha_of('c'),
            "size": 1234
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": sha_of('1'),
                "size": 10,
                "annotations": { "k": "v" }
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
                "digest": sha_of('2'),
                "size": 20
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": sha_of('3'),
                "size": 30
            }
        ],
        "annotations": { "org.opencontainers.image.ref.name": "v1" }
    })
    .to_string()
}

fn golden_index_json() -> String {
    serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_OCI_INDEX_V1,
        "manifests": [
            {
                "mediaType": MEDIA_TYPE_OCI_MANIFEST_V1,
                "digest": sha_of('a'),
                "size": 500,
                "platform": { "os": "linux", "architecture": "amd64" }
            },
            {
                "mediaType": MEDIA_TYPE_OCI_MANIFEST_V1,
                "digest": sha_of('b'),
                "size": 501,
                "platform": { "os": "linux", "architecture": "arm64", "variant": "v8" }
            },
            {
                "mediaType": MEDIA_TYPE_OCI_MANIFEST_V1,
                "digest": sha_of('f'),
                "size": 502,
                "platform": { "os": "unknown", "architecture": "unknown" },
                "annotations": { "vnd.docker.reference.type": "attestation-manifest" }
            }
        ]
    })
    .to_string()
}

fn golden_config_json() -> String {
    serde_json::json!({
        "architecture": "amd64",
        "os": "linux",
        "config": { "Env": ["A=1"], "Cmd": ["sh"], "WorkingDir": "/w" },
        "rootfs": { "type": "layers", "diff_ids": [sha_of('d'), sha_of('e')] }
    })
    .to_string()
}

fn golden_record_json() -> String {
    serde_json::json!({
        "record_version": 3,
        "reference": "registry.example/app:v1",
        "platform": { "os": "linux", "architecture": "amd64" },
        "manifest_digest": sha_of('a'),
        "config_digest": sha_of('c'),
        "diff_ids": [sha_of('d')],
        "verified_layers": [{
            "blob_digest": sha_of('1'),
            "diff_id": sha_of('d'),
            "compression": "gzip",
            "compressed_size": 10
        }]
    })
    .to_string()
}

/// Every manifest / config / record / bare-digest decode outcome (values AND
/// error messages, including serde's `expected a string` type errors and
/// JSON-escaped digests that cannot be borrowed), one line per case.
fn manifest_decode_transcript() -> String {
    let manifest = golden_manifest_json();
    let index = golden_index_json();
    let config = golden_config_json();
    let quoted = |c: char| format!("\"{}\"", sha_of(c));
    let escaped = manifest.replacen(&quoted('1'), &quoted('1').replacen('s', "\\u0073", 1), 1);
    let escaped_bad = manifest.replacen(&quoted('1'), "\"\\u0073ha256:\\u0041\"", 1);
    let upper = manifest.replacen(&sha_of('1'), &format!("sha256:{}", "A".repeat(64)), 1);
    let sha512 = manifest.replacen(&sha_of('1'), &format!("sha512:{}", "1".repeat(64)), 1);
    let number = manifest.replacen(&quoted('c'), "5", 1);
    let null = manifest.replacen(&quoted('c'), "null", 1);
    let seq = manifest.replacen(&quoted('c'), "[]", 1);
    let short = manifest.replacen(&sha_of('2'), "sha256:abc", 1);
    let docker_ct = "application/vnd.docker.distribution.manifest.v2+json; charset=utf-8";
    let docs: Vec<(Option<&str>, &str)> = vec![
        (Some(MEDIA_TYPE_OCI_MANIFEST_V1), manifest.as_str()),
        (Some(docker_ct), manifest.as_str()),
        (None, manifest.as_str()),
        (Some(MEDIA_TYPE_OCI_INDEX_V1), index.as_str()),
        (Some(MEDIA_TYPE_DOCKER_MANIFEST_LIST_V2), index.as_str()),
        (None, index.as_str()),
        (Some(MEDIA_TYPE_OCI_MANIFEST_V1), escaped.as_str()),
        (None, escaped.as_str()),
        (Some(MEDIA_TYPE_OCI_MANIFEST_V1), escaped_bad.as_str()),
        (Some(MEDIA_TYPE_OCI_MANIFEST_V1), upper.as_str()),
        (Some(MEDIA_TYPE_OCI_MANIFEST_V1), sha512.as_str()),
        (Some(MEDIA_TYPE_OCI_MANIFEST_V1), number.as_str()),
        (Some(MEDIA_TYPE_OCI_MANIFEST_V1), null.as_str()),
        (Some(MEDIA_TYPE_OCI_MANIFEST_V1), seq.as_str()),
        (Some(MEDIA_TYPE_OCI_MANIFEST_V1), short.as_str()),
        (None, number.as_str()),
    ];
    let mut out = String::new();
    for (i, (ct, body)) in docs.iter().enumerate() {
        let r = parse_manifest_document(*ct, body.as_bytes());
        writeln!(out, "doc{i}: {r:?}").unwrap();
    }
    let config_escaped = config.replacen(&quoted('e'), &quoted('e').replacen('s', "\\u0073", 1), 1);
    let config_bad = config.replacen(&sha_of('e'), "sha256:zz", 1);
    let config_number = config.replacen(&quoted('d'), "7", 1);
    for (i, body) in [&config, &config_escaped, &config_bad, &config_number]
        .iter()
        .enumerate()
    {
        let r = parse_image_config(body.as_bytes());
        writeln!(out, "cfg{i}: {r:?}").unwrap();
    }
    let record = golden_record_json();
    let record_bad = record.replacen(&quoted('a'), "true", 1);
    for (i, body) in [&record, &record_bad].iter().enumerate() {
        let r = serde_json::from_str::<rustkube_oci::StoredManifestRecord>(body);
        writeln!(out, "rec{i}: {r:?}").unwrap();
    }
    let bare = [
        quoted('9'),
        quoted('9').replacen('s', "\\u0073", 1),
        "\"sha256:\"".to_owned(),
        "\"SHA256:x\"".to_owned(),
        "12".to_owned(),
        "{}".to_owned(),
        format!("[{},{}]", quoted('1'), quoted('2')),
    ];
    for (i, body) in bare.iter().enumerate() {
        let one = serde_json::from_str::<Digest>(body);
        let many = serde_json::from_str::<Vec<Digest>>(body);
        writeln!(out, "bare{i}: {one:?} | {many:?}").unwrap();
    }
    let values = [
        serde_json::json!(sha_of('8')),
        serde_json::json!("sha256:nothex"),
        serde_json::json!(7),
        serde_json::json!(null),
    ];
    for (i, v) in values.into_iter().enumerate() {
        let r = serde_json::from_value::<Digest>(v);
        writeln!(out, "value{i}: {r:?}").unwrap();
    }
    out
}

/// Golden: manifest / index / config / store-record / bare-digest decode
/// results are byte-identical to the a1b4ed6d decoder (values and errors).
#[test]
#[ignore = "golden pending pin"]
fn golden_manifest_and_digest_decode_fnv() {
    const GOLDEN: u64 = 0; // owner pins from a1b4ed6d
    let transcript = manifest_decode_transcript();
    let got = fnv1a64(transcript.as_bytes());
    assert_eq!(
        got, GOLDEN,
        "manifest/digest decode golden {got:#018x}\n{transcript}"
    );
}

/// Probe: heap allocations of decoding one manifest, one index, one image
/// config and one stored manifest record (per-pull / per-cache-check path).
#[test]
fn probe_manifest_and_config_decode_allocs() {
    let manifest = golden_manifest_json();
    let index = golden_index_json();
    let config = golden_config_json();
    let record = golden_record_json();
    let (ok, n, bytes) = count_allocs(|| {
        let m = parse_manifest_document(Some(MEDIA_TYPE_OCI_MANIFEST_V1), manifest.as_bytes());
        let i = parse_manifest_document(Some(MEDIA_TYPE_OCI_INDEX_V1), index.as_bytes());
        let c = parse_image_config(config.as_bytes());
        let r = serde_json::from_str::<rustkube_oci::StoredManifestRecord>(&record);
        [m.is_ok(), i.is_ok(), c.is_ok(), r.is_ok()]
    });
    assert_eq!(ok, [true; 4]);
    const MANIFEST_DECODE_ALLOCS_BUDGET: usize = 41;
    assert!(
        n <= MANIFEST_DECODE_ALLOCS_BUDGET,
        "MANIFEST_DECODE_ALLOCS measured {n} ({bytes} B)"
    );
}

/// Varied layer: implicit deep parents, a > 64 KiB file, a PAX long path,
/// relative / absolute / `..` directory symlinks written THROUGH (confined
/// resolution), and a hardlink. Privilege-independent (no whiteouts, no
/// ownership, no xattrs) so the golden holds as root and unprivileged.
fn golden_layer_tar() -> Vec<u8> {
    let big: Vec<u8> = (0..200_000usize)
        .map(|i| u8::try_from(i.wrapping_mul(31) % 251).unwrap())
        .collect();
    let long_path = format!("a/b/{}/tail.txt", "seg".repeat(40));
    let mut tb = TarBuilder::new();
    tb.add_file("a/b/c/d/e/f.txt", 0o644, b"deep");
    tb.add_file("a/big.bin", 0o600, &big);
    tb.add_entry_with_pax(
        "placeholder",
        b'0',
        0o640,
        "",
        b"long",
        &[("path", long_path.as_bytes())],
    );
    tb.add_dir("usr", 0o755);
    tb.add_dir("usr/lib", 0o755);
    tb.add_dir("usr/lib/x", 0o755);
    tb.add_file("usr/lib/x/lib.so", 0o755, &big[..3000]);
    tb.add_symlink("lnk", "usr/lib");
    tb.add_file("lnk/x/via-link.txt", 0o644, b"rel");
    tb.add_symlink("abs", "/usr/lib");
    tb.add_file("abs/x/via-abs.txt", 0o644, b"abs");
    tb.add_dir("sub", 0o755);
    tb.add_symlink("sub/up", "../usr");
    tb.add_file("sub/up/lib/x/via-up.txt", 0o644, b"up");
    tb.add_file("sub/up/lib/new/dir/made.txt", 0o644, b"made");
    tb.add_hardlink("usr/lib/x/lib-hard.so", "usr/lib/x/lib.so");
    tb.finish()
}

/// Two concatenated gzip members (exercises the multi-member decoder).
fn gzip_two_members(raw: &[u8]) -> Vec<u8> {
    let mid = (raw.len() / 1024) * 512;
    let mut out = Vec::new();
    for part in [&raw[..mid], &raw[mid..]] {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(part).unwrap();
        out.extend_from_slice(&enc.finish().unwrap());
    }
    out
}

/// Sorted listing of `root`: path, type, file mode / length / nlink / mtime /
/// content FNV, symlink targets. Directory modes are skipped (implicit parents
/// follow the umask).
fn tree_transcript(root: &Path) -> String {
    let mut lines = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let ft = meta.file_type();
            if ft.is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                lines.push(format!("{rel} -> {}", target.display()));
            } else if ft.is_dir() {
                lines.push(format!("{rel}/"));
                stack.push(path);
            } else if ft.is_file() {
                let data = std::fs::read(&path).unwrap();
                lines.push(format!(
                    "{rel} mode={:o} len={} nlink={} mtime={} fnv={:016x}",
                    meta.mode() & 0o7777,
                    data.len(),
                    meta.nlink(),
                    meta.mtime(),
                    fnv1a64(&data)
                ));
            } else {
                lines.push(format!("{rel} other"));
            }
        }
    }
    lines.sort();
    lines.join("\n")
}

fn unpack_outcome(r: &rustkube_oci::Result<rustkube_oci::UnpackStats>) -> String {
    match r {
        Ok(s) => format!(
            "ok bytes={} files={} dirs={} symlinks={} hardlinks={} whiteouts={} xattrs={}",
            s.uncompressed_bytes,
            s.files_extracted,
            s.dirs_extracted,
            s.symlinks_extracted,
            s.hardlinks_extracted,
            s.whiteouts_applied,
            s.xattrs_applied
        ),
        Err(e) => format!("err {e}"),
    }
}

/// Unpacks the golden layer as plain tar, two-member gzip, and a truncated
/// gzip; records stats, the extracted tree, and the error text.
fn unpack_golden_transcript(label: &str) -> String {
    let raw = golden_layer_tar();
    let diff_id = Digest::sha256(&raw);
    let gz = gzip_two_members(&raw);
    let truncated = gz[..gz.len() - 64].to_vec();
    let work = make_temp_dir(label);
    let mut out = format!("diff_id={diff_id}\n");
    let cases = [
        ("tar", LayerCompression::None, raw),
        ("gz", LayerCompression::Gzip, gz),
        ("gz-truncated", LayerCompression::Gzip, truncated),
    ];
    for (name, compression, bytes) in cases {
        let blob = work.join(format!("{name}.blob"));
        std::fs::write(&blob, &bytes).unwrap();
        let dst = work.join(name);
        std::fs::create_dir_all(&dst).unwrap();
        let r = unpack_layer_file(
            &blob,
            compression,
            Some(diff_id),
            &dst,
            &UnpackOptions::default(),
        );
        writeln!(out, "{name}: {}", unpack_outcome(&r)).unwrap();
        if r.is_ok() {
            out.push_str(&tree_transcript(&dst));
            out.push('\n');
        }
    }
    drop(std::fs::remove_dir_all(&work));
    out
}

/// Golden: layer unpack results (stats, extracted tree, errors) are
/// byte-identical to the a1b4ed6d unpacker.
#[test]
#[ignore = "golden pending pin"]
fn golden_layer_unpack_fnv() {
    const GOLDEN: u64 = 0; // owner pins from a1b4ed6d
    let transcript = unpack_golden_transcript("golden-unpack");
    let got = fnv1a64(transcript.as_bytes());
    assert_eq!(got, GOLDEN, "layer unpack golden {got:#018x}\n{transcript}");
}

/// Probe: heap allocation calls and bytes of unpacking the golden layer from
/// a two-member gzip blob (per-chunk decode path + per-entry path walk).
#[test]
fn probe_gzip_layer_unpack_allocs() {
    let raw = golden_layer_tar();
    let diff_id = Digest::sha256(&raw);
    let gz = gzip_two_members(&raw);
    let work = make_temp_dir("probe-unpack");
    let blob = work.join("layer.tar.gz");
    std::fs::write(&blob, &gz).unwrap();
    let dst = work.join("out");
    std::fs::create_dir_all(&dst).unwrap();
    let options = UnpackOptions::default();
    let (r, n, bytes) = count_allocs(|| {
        unpack_layer_file(&blob, LayerCompression::Gzip, Some(diff_id), &dst, &options)
            .map(|s| s.files_extracted)
    });
    drop(std::fs::remove_dir_all(&work));
    assert!(r.is_ok(), "{r:?}");
    const GZIP_UNPACK_ALLOCS_BUDGET: usize = 185;
    const GZIP_UNPACK_ALLOC_BYTES_BUDGET: usize = 188_066;
    assert!(
        n <= GZIP_UNPACK_ALLOCS_BUDGET,
        "GZIP_UNPACK_ALLOCS measured {n} ({bytes} B)"
    );
    assert!(
        bytes <= GZIP_UNPACK_ALLOC_BYTES_BUDGET,
        "GZIP_UNPACK_ALLOC_BYTES measured {bytes} ({n} calls)"
    );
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
