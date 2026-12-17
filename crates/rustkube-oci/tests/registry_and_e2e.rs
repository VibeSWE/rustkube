//! Mock OCI Distribution v1.1 registry tests (Bearer auth, cross-origin CDN
//! Authorization stripping, multi-arch index selection, digest mismatch rejection,
//! singleflight deduplication) plus privileged Linux 7.0 OverlayFS whiteout /
//! xattr / `security.capability` E2E and live public registry pull tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use rustkube_oci::{
    AuthStore, CredentialSource, Digest, ErrorKind, ImagePuller, ImageReference, ImageStore,
    LayerCommitOp, LayerCompression, LayerDurability, LayerMeta, LayerSyncCounts,
    MANIFEST_RECORD_VERSION, MEDIA_TYPE_OCI_CONFIG_V1, MEDIA_TYPE_OCI_INDEX_V1,
    MEDIA_TYPE_OCI_LAYER_TAR_GZIP, MEDIA_TYPE_OCI_LAYER_TAR_ZSTD, MEDIA_TYPE_OCI_MANIFEST_V1,
    MountFlags, OVERLAY_OPAQUE_XATTR, OverlayMountOptions, Platform, PullAuthOutcome,
    RegistryClient, RegistryConfig, RegistryCredentials, Singleflight, UnpackOptions,
    UnpackPrivilegeMode, VerifiedLayerDescriptor, mount_image_rootfs,
    mount_image_rootfs_with_options, platform_record_key, read_xattr,
};

// ============================================================================
// Tar & Gzip layer builder helpers (supporting PAX SCHILY.xattr.*)
// ============================================================================

struct TarBuilder {
    buf: Vec<u8>,
}

impl TarBuilder {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn add_file_full(
        &mut self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        data: &[u8],
        xattrs: &[(&str, &[u8])],
    ) {
        if !xattrs.is_empty() {
            let mut pax = Vec::new();
            for &(k, v) in xattrs {
                let key = format!("SCHILY.xattr.{k}");
                pax.extend_from_slice(&encode_pax_record(&key, v));
            }
            self.write_raw_header("PaxHeaders/file", b'x', 0o644, 0, 0, "", pax.len() as u64);
            self.write_padded(&pax);
        }
        self.write_raw_header(path, b'0', mode, uid, gid, "", data.len() as u64);
        self.write_padded(data);
    }

    fn add_dir(&mut self, path: &str, mode: u32) {
        self.write_raw_header(path, b'5', mode, 0, 0, "", 0);
    }

    fn write_raw_header(
        &mut self,
        name: &str,
        typeflag: u8,
        mode: u32,
        uid: u32,
        gid: u32,
        linkname: &str,
        size: u64,
    ) {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let n = nb.len().min(100);
        hdr[..n].copy_from_slice(&nb[..n]);
        write_octal(&mut hdr[100..108], u64::from(mode));
        write_octal(&mut hdr[108..116], u64::from(uid));
        write_octal(&mut hdr[116..124], u64::from(gid));
        write_octal(&mut hdr[124..136], size);
        write_octal(&mut hdr[136..148], 1_700_000_000);
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let lb = linkname.as_bytes();
        let ln = lb.len().min(100);
        hdr[157..157 + ln].copy_from_slice(&lb[..ln]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());
        self.buf.extend_from_slice(&hdr);
    }

    fn write_padded(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (512 - rem), 0);
        }
    }

    fn finish_gz(mut self) -> (Vec<u8>, Digest, Digest) {
        self.buf.resize(self.buf.len() + 1024, 0);
        let diff_id = Digest::sha256(&self.buf);
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&self.buf).unwrap();
        let gz = enc.finish().unwrap();
        let blob_digest = Digest::sha256(&gz);
        (gz, blob_digest, diff_id)
    }
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let s = format!("{val:0width$o}");
    let b = s.as_bytes();
    let n = b.len().min(width);
    dst[..n].copy_from_slice(&b[b.len() - n..]);
    dst[width] = 0;
}

fn encode_pax_record(key: &str, value: &[u8]) -> Vec<u8> {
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

/// Encodes Linux VFS file capability v2 (`struct vfs_cap_data`, 20 bytes) with
/// `VFS_CAP_FLAGS_EFFECTIVE` set and the given capability bitmask in `permitted[0]`.
fn encode_vfs_cap_v2(permitted_low: u32) -> Vec<u8> {
    const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
    const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x0000_0001;
    let magic_etc = VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE;
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&magic_etc.to_le_bytes());
    out.extend_from_slice(&permitted_low.to_le_bytes()); // data[0].permitted
    out.extend_from_slice(&0u32.to_le_bytes()); // data[0].inheritable
    out.extend_from_slice(&0u32.to_le_bytes()); // data[1].permitted
    out.extend_from_slice(&0u32.to_le_bytes()); // data[1].inheritable
    out
}

fn make_oci_config_and_manifest(
    arch: &str,
    layers: &[(Vec<u8>, Digest, Digest)],
) -> (Vec<u8>, Digest, Vec<u8>, Digest) {
    let diff_ids_json: Vec<String> = layers.iter().map(|(_, _, d)| format!("\"{d}\"")).collect();
    let config_json = format!(
        r#"{{"architecture":"{arch}","os":"linux","config":{{"Cmd":["/bin/app"]}},"rootfs":{{"type":"layers","diff_ids":[{}]}}}}"#,
        diff_ids_json.join(",")
    );
    let config_bytes = config_json.into_bytes();
    let config_digest = Digest::sha256(&config_bytes);

    let layer_descs: Vec<String> = layers
        .iter()
        .map(|(gz, blob_d, _)| {
            format!(
                r#"{{"mediaType":"{MEDIA_TYPE_OCI_LAYER_TAR_GZIP}","digest":"{blob_d}","size":{}}}"#,
                gz.len()
            )
        })
        .collect();
    let manifest_json = format!(
        r#"{{"schemaVersion":2,"mediaType":"{MEDIA_TYPE_OCI_MANIFEST_V1}","config":{{"mediaType":"{MEDIA_TYPE_OCI_CONFIG_V1}","digest":"{config_digest}","size":{}}},"layers":[{}]}}"#,
        config_bytes.len(),
        layer_descs.join(",")
    );
    let manifest_bytes = manifest_json.into_bytes();
    let manifest_digest = Digest::sha256(&manifest_bytes);
    (config_bytes, config_digest, manifest_bytes, manifest_digest)
}

fn make_temp_dir(label: &str) -> PathBuf {
    let unique = format!(
        "rustkube-oci-e2e-{label}-{}-{}",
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
// Mock OCI Distribution v1.1 Registry + Separate-Origin CDN Server
// ============================================================================

struct MockRegistryState {
    manifests: HashMap<String, (String, Vec<u8>)>,
    blobs: HashMap<String, Vec<u8>>,
    require_bearer_token: Option<String>,
    expected_basic_user_pass: Option<(String, String)>,
    auth_realm: Option<String>,
    cdn_base_url: Option<String>,
    delay: Duration,
    fail_next_manifest: AtomicBool,
    manifest_requests: AtomicUsize,
    blob_requests: AtomicUsize,
    token_requests: AtomicUsize,
    cdn_requests: AtomicUsize,
    cdn_saw_auth_header: AtomicBool,
}

async fn start_http_server<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, Infallible>(h(req).await) }
                });
                drop(
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });
    addr
}

async fn start_mock_registry(state: Arc<MockRegistryState>) -> SocketAddr {
    start_http_server(move |req: Request<Incoming>| {
        let state = Arc::clone(&state);
        async move {
            let path = req.uri().path().to_owned();
            let auth_hdr = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);

            // Bearer token endpoint.
            if path == "/token" {
                state.token_requests.fetch_add(1, Ordering::SeqCst);
                if let Some((ref u, ref p)) = state.expected_basic_user_pass {
                    let expected = format!(
                        "Basic {}",
                        BASE64_STANDARD.encode(format!("{u}:{p}").as_bytes())
                    );
                    if auth_hdr.as_deref() != Some(expected.as_str()) {
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(Full::new(Bytes::from_static(b"invalid basic creds")))
                            .unwrap();
                    }
                }
                let tok = state
                    .require_bearer_token
                    .clone()
                    .unwrap_or_else(|| "mock-tok".to_owned());
                let body = format!(r#"{{"token":"{tok}","expires_in":300}}"#);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap();
            }

            // Enforce Bearer token auth on `/v2/...` when configured.
            if let Some(ref required_tok) = state.require_bearer_token {
                let expected = format!("Bearer {required_tok}");
                if auth_hdr.as_deref() != Some(expected.as_str()) {
                    let realm = state
                        .auth_realm
                        .as_deref()
                        .unwrap_or("http://127.0.0.1/token");
                    let challenge = format!(
                        r#"Bearer realm="{realm}",service="mock-registry",scope="repository:org/app:pull""#
                    );
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(WWW_AUTHENTICATE, challenge)
                        .body(Full::new(Bytes::from_static(b"unauthorized")))
                        .unwrap();
                }
            }

            if !state.delay.is_zero() {
                tokio::time::sleep(state.delay).await;
            }

            if let Some(rest) = path.strip_prefix("/v2/") {
                if let Some((repo, reference)) = rest.split_once("/manifests/") {
                    state.manifest_requests.fetch_add(1, Ordering::SeqCst);
                    if state.fail_next_manifest.swap(false, Ordering::SeqCst) {
                        return Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .body(Full::new(Bytes::from_static(b"injected transient failure")))
                            .unwrap();
                    }
                    let key = format!("{repo}:{reference}");
                    if let Some((ct, body)) = state.manifests.get(&key) {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, ct.as_str())
                            .body(Full::new(Bytes::from(body.clone())))
                            .unwrap();
                    }
                } else if let Some((_repo, digest)) = rest.split_once("/blobs/") {
                    state.blob_requests.fetch_add(1, Ordering::SeqCst);
                    if let Some(ref cdn_base) = state.cdn_base_url {
                        let loc = format!("{cdn_base}/cdn-blobs/{digest}");
                        return Response::builder()
                            .status(StatusCode::TEMPORARY_REDIRECT)
                            .header(LOCATION, loc)
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                    }
                    if let Some(body) = state.blobs.get(digest) {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(body.clone())))
                            .unwrap();
                    }
                }
            }

            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not found")))
                .unwrap()
        }
    })
    .await
}

async fn start_mock_cdn(state: Arc<MockRegistryState>) -> SocketAddr {
    start_http_server(move |req: Request<Incoming>| {
        let state = Arc::clone(&state);
        async move {
            state.cdn_requests.fetch_add(1, Ordering::SeqCst);
            if req.headers().contains_key(AUTHORIZATION) {
                state.cdn_saw_auth_header.store(true, Ordering::SeqCst);
            }
            if let Some(digest) = req.uri().path().strip_prefix("/cdn-blobs/") {
                if let Some(body) = state.blobs.get(digest) {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from(body.clone())))
                        .unwrap();
                }
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"cdn not found")))
                .unwrap()
        }
    })
    .await
}

// ============================================================================
// Test 1: Bearer auth + imagePullSecrets + cross-origin CDN auth stripping
// ============================================================================

#[tokio::test]
async fn bearer_auth_image_pull_secret_and_cross_origin_redirect_strips_auth() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("hello.txt", 0o644, 0, 0, b"cdn-verified\n", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, man_digest) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));

    let mut manifests = HashMap::new();
    manifests.insert(
        "org/app:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer.1.as_canonical_string(), layer.0);

    // Start separate-origin CDN server first.
    let shared = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: Some("secret-bearer-token-xyz".to_owned()),
        expected_basic_user_pass: Some(("puller".to_owned(), "k8s-secret-pw".to_owned())),
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });

    let cdn_addr = start_mock_cdn(Arc::clone(&shared)).await;
    // Start dedicated token server on another port so `auth_realm` is known before registry binds.
    let token_addr = start_mock_registry(Arc::clone(&shared)).await;

    let reg_state = Arc::new(MockRegistryState {
        manifests: shared.manifests.clone(),
        blobs: shared.blobs.clone(),
        require_bearer_token: shared.require_bearer_token.clone(),
        expected_basic_user_pass: shared.expected_basic_user_pass.clone(),
        auth_realm: Some(format!("http://{token_addr}/token")),
        cdn_base_url: Some(format!("http://{cdn_addr}")),
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let reg_addr = start_mock_registry(Arc::clone(&reg_state)).await;

    let b64 = BASE64_STANDARD.encode(b"puller:k8s-secret-pw");
    let secret_json = format!(r#"{{"auths":{{"{reg_addr}":{{"auth":"{b64}"}}}}}}"#);
    let auth_store = AuthStore::from_image_pull_secret_json(secret_json.as_bytes()).unwrap();

    let client = RegistryClient::new(
        RegistryConfig::default()
            .with_insecure_registry(reg_addr.to_string())
            .with_insecure_registry(cdn_addr.to_string())
            .with_insecure_registry(token_addr.to_string())
            .with_trusted_auth_realm(token_addr.to_string())
            .with_auth_store(auth_store),
    )
    .unwrap();

    let tmp_root = make_temp_dir("bearer-cdn");
    let store = ImageStore::open(&tmp_root).unwrap();
    let puller = ImagePuller::new(client, store);

    let pulled = puller
        .pull_for_platform(&format!("{reg_addr}/org/app:v1"), &Platform::linux_amd64())
        .await
        .unwrap();

    assert_eq!(pulled.manifest_digest, man_digest);
    assert_eq!(pulled.config_digest, cfg_digest);
    assert_eq!(pulled.layer_dirs.len(), 1);
    assert_eq!(
        std::fs::read(pulled.layer_dirs[0].join("hello.txt")).unwrap(),
        b"cdn-verified\n"
    );
    // Token endpoint called once and cached for subsequent blob requests!
    assert_eq!(shared.token_requests.load(Ordering::SeqCst), 1);
    // CDN served both config + layer blobs and NEVER received `Authorization`!
    assert_eq!(shared.cdn_requests.load(Ordering::SeqCst), 2);
    assert!(
        !shared.cdn_saw_auth_header.load(Ordering::SeqCst),
        "SECURITY FAILURE: cross-origin CDN redirect leaked Authorization header!"
    );

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 2: Multi-arch OCI Image Index selection (linux/amd64 vs linux/arm64)
// ============================================================================

#[tokio::test]
async fn multi_arch_oci_index_selects_requested_platform() {
    let mut tb_amd64 = TarBuilder::new();
    tb_amd64.add_file_full("arch.txt", 0o644, 0, 0, b"amd64-binary", &[]);
    let layer_amd64 = tb_amd64.finish_gz();
    let (cfg_amd, cfg_amd_d, man_amd, man_amd_d) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer_amd64));

    let mut tb_arm64 = TarBuilder::new();
    tb_arm64.add_file_full("arch.txt", 0o644, 0, 0, b"arm64-binary", &[]);
    let layer_arm64 = tb_arm64.finish_gz();
    let (cfg_arm, cfg_arm_d, man_arm, man_arm_d) =
        make_oci_config_and_manifest("arm64", std::slice::from_ref(&layer_arm64));

    let index_json = format!(
        r#"{{
            "schemaVersion": 2,
            "mediaType": "{MEDIA_TYPE_OCI_INDEX_V1}",
            "manifests": [
                {{
                    "mediaType": "{MEDIA_TYPE_OCI_MANIFEST_V1}",
                    "digest": "{man_amd_d}",
                    "size": {},
                    "platform": {{"os": "linux", "architecture": "amd64"}}
                }},
                {{
                    "mediaType": "{MEDIA_TYPE_OCI_MANIFEST_V1}",
                    "digest": "{man_arm_d}",
                    "size": {},
                    "platform": {{"os": "linux", "architecture": "arm64", "variant": "v8"}}
                }}
            ]
        }}"#,
        man_amd.len(),
        man_arm.len()
    );

    let mut manifests = HashMap::new();
    manifests.insert(
        "multi/img:latest".to_owned(),
        (MEDIA_TYPE_OCI_INDEX_V1.to_owned(), index_json.into_bytes()),
    );
    manifests.insert(
        format!("multi/img:{man_amd_d}"),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_amd),
    );
    manifests.insert(
        format!("multi/img:{man_arm_d}"),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_arm),
    );

    let mut blobs = HashMap::new();
    blobs.insert(cfg_amd_d.as_canonical_string(), cfg_amd);
    blobs.insert(layer_amd64.1.as_canonical_string(), layer_amd64.0);
    blobs.insert(cfg_arm_d.as_canonical_string(), cfg_arm);
    blobs.insert(layer_arm64.1.as_canonical_string(), layer_arm64.0);

    let state = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let addr = start_mock_registry(state).await;

    let tmp_root = make_temp_dir("multi-arch");
    let puller = ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        ImageStore::open(&tmp_root).unwrap(),
    );
    // Op-order log of every layer commit the real pull path performs (the
    // hook lives in the store state shared with the puller's clones).
    let commit_ops = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&commit_ops);
    puller
        .store()
        .set_layer_commit_hook(Some(Arc::new(move |diff_id, op| {
            sink.lock().unwrap().push((diff_id, op));
        })));

    let img_amd = puller
        .pull_for_platform(
            &format!("{addr}/multi/img:latest"),
            &Platform::linux_amd64(),
        )
        .await
        .unwrap();
    assert_eq!(img_amd.manifest_digest, man_amd_d);
    assert_eq!(
        std::fs::read(img_amd.layer_dirs[0].join("arch.txt")).unwrap(),
        b"amd64-binary"
    );

    let img_arm = puller
        .pull_for_platform(
            &format!("{addr}/multi/img:latest"),
            &Platform::linux_arm64(),
        )
        .await
        .unwrap();
    assert_eq!(img_arm.manifest_digest, man_arm_d);
    assert_eq!(
        std::fs::read(img_arm.layer_dirs[0].join("arch.txt")).unwrap(),
        b"arm64-binary"
    );

    // Platform-keyed manifest records: both linux/amd64 and linux/arm64 records must coexist!
    let store = puller.store();
    let img_ref_parsed = ImageReference::parse(&format!("{addr}/multi/img:latest")).unwrap();
    let amd_rec_path = store.manifest_record_path(&platform_record_key(
        &img_ref_parsed,
        &Platform::linux_amd64(),
    ));
    let arm_rec_path = store.manifest_record_path(&platform_record_key(
        &img_ref_parsed,
        &Platform::linux_arm64(),
    ));
    assert_ne!(amd_rec_path, arm_rec_path);
    assert!(amd_rec_path.is_file());
    assert!(arm_rec_path.is_file());

    // The pull path commits each of the 2 single-directory layers with the
    // store-classified durability: one `syncfs` each, or one tree-dir
    // `fsync` each (never neither).
    let expected = match store.durability() {
        LayerDurability::SyncFs => LayerSyncCounts {
            syncfs_calls: 2,
            tree_dir_fsyncs: 0,
        },
        LayerDurability::PerFile => LayerSyncCounts {
            syncfs_calls: 0,
            tree_dir_fsyncs: 2,
        },
    };
    assert_eq!(store.layer_sync_counts(), expected);

    // Per pulled layer, the staged-tree flush strictly precedes the
    // `meta.json` commit marker and the publishing `rename` (op order, not
    // counts).
    store.set_layer_commit_hook(None);
    let flush = match store.durability() {
        LayerDurability::SyncFs => LayerCommitOp::StagedTreeSyncFs,
        LayerDurability::PerFile => LayerCommitOp::StagedTreeDirFsync,
    };
    let ops = std::mem::take(&mut *commit_ops.lock().unwrap());
    let mut layers: Vec<Digest> = Vec::new();
    for &(diff_id, _) in &ops {
        if !layers.contains(&diff_id) {
            layers.push(diff_id);
        }
    }
    assert_eq!(layers.len(), 2, "{ops:?}");
    for diff_id in layers {
        let seq: Vec<LayerCommitOp> = ops
            .iter()
            .filter(|&&(d, _)| d == diff_id)
            .map(|&(_, op)| op)
            .collect();
        assert_eq!(
            seq,
            [
                flush,
                LayerCommitOp::RootfsStaged,
                LayerCommitOp::MetaWritten,
                LayerCommitOp::MetaSynced,
                LayerCommitOp::BundleDirFsynced,
                LayerCommitOp::Renamed,
                LayerCommitOp::ParentDirFsynced,
            ],
            "layer {diff_id}"
        );
    }

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 3: Digest mismatch rejection commits 0 corrupt files
// ============================================================================

#[tokio::test]
async fn corrupt_blob_is_rejected_with_zero_files_committed() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("data.txt", 0o644, 0, 0, b"legit", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));

    let mut corrupted = layer.0.clone();
    corrupted[0] ^= 0xff; // Corrupt 1 byte while keeping exact same length!

    let mut manifests = HashMap::new();
    manifests.insert(
        "corrupt/app:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer.1.as_canonical_string(), corrupted);

    let state = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let addr = start_mock_registry(state).await;

    let tmp_root = make_temp_dir("corrupt");
    let store = ImageStore::open(&tmp_root).unwrap();
    let puller = ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        store.clone(),
    );

    let err = puller
        .pull_for_platform(&format!("{addr}/corrupt/app:v1"), &Platform::linux_amd64())
        .await
        .unwrap_err();
    assert!(
        matches!(err.kind(), ErrorKind::DigestMismatch { .. }),
        "expected DigestMismatch, got: {err}"
    );
    assert!(
        !store.has_blob(layer.1),
        "corrupt blob must not be committed"
    );
    assert!(
        !store.has_layer(layer.2),
        "corrupt layer must not be committed"
    );
    assert_eq!(
        std::fs::read_dir(store.tmp_dir()).unwrap().count(),
        0,
        "temp dir must have 0 leaked files after digest mismatch"
    );

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 4: Singleflight deduplication proof (8 concurrent pulls -> 1 manifest, 1 blob/layer)
// ============================================================================

#[tokio::test]
async fn singleflight_deduplicates_8_concurrent_pulls_and_allows_retry_after_error() {
    let mut tb1 = TarBuilder::new();
    tb1.add_file_full("layer1.txt", 0o644, 0, 0, b"base-layer", &[]);
    let layer1 = tb1.finish_gz();

    let mut tb2 = TarBuilder::new();
    tb2.add_file_full("layer2.txt", 0o644, 0, 0, b"top-layer", &[]);
    let layer2 = tb2.finish_gz();

    let layers = vec![layer1.clone(), layer2.clone()];
    let (cfg_bytes, cfg_digest, man_bytes, man_digest) =
        make_oci_config_and_manifest("amd64", &layers);

    let mut manifests = HashMap::new();
    manifests.insert(
        "sf/app:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer1.1.as_canonical_string(), layer1.0);
    blobs.insert(layer2.1.as_canonical_string(), layer2.0);

    let state = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::from_millis(40),
        fail_next_manifest: AtomicBool::new(true),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let addr = start_mock_registry(Arc::clone(&state)).await;

    let tmp_root = make_temp_dir("singleflight");
    let puller = Arc::new(ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        ImageStore::open(&tmp_root).unwrap(),
    ));

    let img_ref = format!("{addr}/sf/app:v1");

    // First pull hits injected 500 error; singleflight must clear the slot so retry succeeds!
    assert!(
        puller
            .pull_for_platform(&img_ref, &Platform::linux_amd64())
            .await
            .is_err()
    );
    // Reset counters before the 8-way concurrent singleflight proof.
    state.manifest_requests.store(0, Ordering::SeqCst);
    state.blob_requests.store(0, Ordering::SeqCst);

    let mut set = JoinSet::new();
    for _ in 0..8 {
        let p = Arc::clone(&puller);
        let r = img_ref.clone();
        set.spawn(async move { p.pull_for_platform(&r, &Platform::linux_amd64()).await });
    }

    let mut results = Vec::new();
    while let Some(res) = set.join_next().await {
        results.push(res.unwrap().unwrap());
    }
    assert_eq!(results.len(), 8);
    for img in &results {
        assert_eq!(img.manifest_digest, man_digest);
        assert_eq!(img.layer_dirs.len(), 2);
    }

    let manifest_reqs = state.manifest_requests.load(Ordering::SeqCst);
    let blob_reqs = state.blob_requests.load(Ordering::SeqCst);
    assert_eq!(
        manifest_reqs, 1,
        "8 concurrent pulls must issue EXACTLY 1 manifest request (got {manifest_reqs})"
    );
    // 1 config blob + 2 layer blobs = 3 total blob requests (exactly 1 per digest!).
    assert_eq!(
        blob_reqs, 3,
        "8 concurrent pulls must issue EXACTLY 1 blob request per digest (1 config + 2 layers = 3, got {blob_reqs})"
    );
    eprintln!(
        "[rustkube-oci] singleflight proof PASSED: 8 concurrent pulls -> {manifest_reqs} manifest HTTP req, {blob_reqs} blob HTTP reqs (1 config + 2 layers)"
    );

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 5: Privileged Linux OverlayFS E2E — Whiteouts, Xattrs & security.capability
// ============================================================================

fn privileged_e2e_requested() -> bool {
    std::env::var("RK_OCI_REQUIRE_E2E").is_ok_and(|v| v == "1")
        || std::env::var("RK_REQUIRE_PRIVILEGED").is_ok_and(|v| v == "1")
}

fn assert_not_in_mountinfo(path: &Path) {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let needle = path.to_str().unwrap();
    assert!(
        !mountinfo.lines().any(|line| line.contains(needle)),
        "mount leak detected in /proc/self/mountinfo for `{needle}`"
    );
}

#[tokio::test]
async fn privileged_overlayfs_whiteouts_xattrs_and_security_capability() {
    if !privileged_e2e_requested() {
        return;
    }
    assert!(
        rustix::process::geteuid().is_root(),
        "RK_OCI_REQUIRE_E2E=1 / RK_REQUIRE_PRIVILEGED=1 requires root privileges"
    );

    // CAP_NET_BIND_SERVICE (bit 10) and CAP_NET_BIND_SERVICE | CAP_NET_RAW (bits 10, 13).
    let cap_net_bind = encode_vfs_cap_v2(1u32 << 10);
    let cap_net_bind_and_raw = encode_vfs_cap_v2((1u32 << 10) | (1u32 << 13));

    // Lower layer: /bin/app (security.capability + user.rk.tag="v1"), /etc/old.conf, /opt/dir/a.txt
    let mut lower_tb = TarBuilder::new();
    lower_tb.add_dir("bin", 0o755);
    lower_tb.add_file_full(
        "bin/app",
        0o755,
        0,
        0,
        b"#!/bin/sh\necho app\n",
        &[
            ("security.capability", &cap_net_bind),
            ("user.rk.tag", b"v1"),
        ],
    );
    lower_tb.add_dir("etc", 0o755);
    lower_tb.add_file_full("etc/old.conf", 0o644, 0, 0, b"old=1\n", &[]);
    lower_tb.add_dir("opt", 0o755);
    lower_tb.add_dir("opt/dir", 0o755);
    lower_tb.add_file_full("opt/dir/a.txt", 0o644, 0, 0, b"lower-a\n", &[]);
    // Lower directories that will be whited-out AND recreated in the upper layer (both orderings!).
    lower_tb.add_dir("var", 0o755);
    lower_tb.add_dir("var/recreated_early", 0o755);
    lower_tb.add_file_full(
        "var/recreated_early/lower_only.txt",
        0o644,
        0,
        0,
        b"stale-lower-early\n",
        &[],
    );
    lower_tb.add_dir("var/recreated_late", 0o755);
    lower_tb.add_file_full(
        "var/recreated_late/lower_only.txt",
        0o644,
        0,
        0,
        b"stale-lower-late\n",
        &[],
    );
    let lower_layer = lower_tb.finish_gz();

    // Upper layer: /etc/.wh.old.conf, /opt/dir/.wh..wh..opq, /opt/dir/b.txt,
    // /var/.wh.recreated_early + /var/recreated_early/ (whiteout before dir),
    // /var/recreated_late/ + /var/.wh.recreated_late (dir before whiteout),
    // /bin/captool (uid/gid=1000, chmod 0755, security.capability)
    let mut upper_tb = TarBuilder::new();
    upper_tb.add_dir("etc", 0o755);
    upper_tb.add_file_full("etc/.wh.old.conf", 0o644, 0, 0, b"", &[]);
    upper_tb.add_dir("opt", 0o755);
    upper_tb.add_dir("opt/dir", 0o755);
    upper_tb.add_file_full("opt/dir/.wh..wh..opq", 0o644, 0, 0, b"", &[]);
    upper_tb.add_file_full("opt/dir/b.txt", 0o644, 0, 0, b"upper-b\n", &[]);
    upper_tb.add_dir("var", 0o755);
    // Ordering 1: `.wh.<dir>` BEFORE `<dir>`
    upper_tb.add_file_full("var/.wh.recreated_early", 0o644, 0, 0, b"", &[]);
    upper_tb.add_dir("var/recreated_early", 0o755);
    upper_tb.add_file_full(
        "var/recreated_early/upper_only.txt",
        0o644,
        0,
        0,
        b"fresh-upper-early\n",
        &[],
    );
    // Ordering 2: `<dir>` BEFORE `.wh.<dir>`
    upper_tb.add_dir("var/recreated_late", 0o755);
    upper_tb.add_file_full(
        "var/recreated_late/upper_only.txt",
        0o644,
        0,
        0,
        b"fresh-upper-late\n",
        &[],
    );
    upper_tb.add_file_full("var/.wh.recreated_late", 0o644, 0, 0, b"", &[]);
    upper_tb.add_dir("bin", 0o755);
    upper_tb.add_file_full(
        "bin/captool",
        0o755,
        1000,
        1000,
        b"#!/bin/sh\necho captool\n",
        &[("security.capability", &cap_net_bind_and_raw)],
    );
    let upper_layer = upper_tb.finish_gz();

    let layers = vec![lower_layer.clone(), upper_layer.clone()];
    let (cfg_bytes, cfg_digest, man_bytes, _) = make_oci_config_and_manifest("amd64", &layers);

    let mut manifests = HashMap::new();
    manifests.insert(
        "e2e/caps:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(lower_layer.1.as_canonical_string(), lower_layer.0);
    blobs.insert(upper_layer.1.as_canonical_string(), upper_layer.0);

    let state = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let addr = start_mock_registry(state).await;

    let tmp_root = make_temp_dir("priv-overlay");
    let store_dir = tmp_root.join("store");
    let upper_dir = tmp_root.join("upper");
    let work_dir = tmp_root.join("work");
    let merged_dir = tmp_root.join("merged");
    for d in [&upper_dir, &work_dir, &merged_dir] {
        std::fs::create_dir_all(d).unwrap();
    }

    let puller = ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        ImageStore::open(&store_dir).unwrap(),
    )
    .with_unpack_options(UnpackOptions {
        privilege_mode: UnpackPrivilegeMode::StrictPrivileged,
        ..UnpackOptions::default()
    });

    let pulled = puller
        .pull_for_platform(&format!("{addr}/e2e/caps:v1"), &Platform::linux_amd64())
        .await
        .unwrap();

    let mounted = mount_image_rootfs(&pulled, &upper_dir, &work_dir, &merged_dir).unwrap();

    // 1. Explicit whiteout: `/etc/old.conf` must NOT exist.
    assert!(
        !mounted.path().join("etc/old.conf").exists(),
        "/etc/old.conf must be hidden by .wh.old.conf whiteout"
    );

    // 2. Opaque whiteout: `/opt/dir/a.txt` must NOT exist, `/opt/dir/b.txt` MUST exist.
    assert!(
        !mounted.path().join("opt/dir/a.txt").exists(),
        "/opt/dir/a.txt must be hidden by .wh..wh..opq opaque whiteout"
    );
    assert_eq!(
        std::fs::read(mounted.path().join("opt/dir/b.txt")).unwrap(),
        b"upper-b\n"
    );

    // 2b. Directory whiteout + same-layer directory recreation in BOTH orderings MUST
    //     set `trusted.overlay.opaque="y"` so OverlayFS hides lower-layer children while
    //     preserving the recreated upper-layer children!
    for (dir, upper_expected) in [
        ("var/recreated_early", &b"fresh-upper-early\n"[..]),
        ("var/recreated_late", &b"fresh-upper-late\n"[..]),
    ] {
        assert_eq!(
            read_xattr(&pulled.layer_dirs[1].join(dir), OVERLAY_OPAQUE_XATTR).unwrap(),
            b"y",
            "upper layer dir `{dir}` must carry trusted.overlay.opaque=\"y\""
        );
        assert!(
            !mounted.path().join(dir).join("lower_only.txt").exists(),
            "lower-layer child of `{dir}` must be hidden in mounted OverlayFS!"
        );
        assert_eq!(
            std::fs::read(mounted.path().join(dir).join("upper_only.txt")).unwrap(),
            upper_expected,
            "recreated upper-layer child of `{dir}` must be visible in mounted OverlayFS!"
        );
    }

    // 3. `security.capability` and `user.rk.tag` on `/bin/app` must be byte-exact!
    let app_cap = read_xattr(&mounted.path().join("bin/app"), "security.capability").unwrap();
    assert_eq!(
        app_cap, cap_net_bind,
        "security.capability on /bin/app was altered or stripped!"
    );
    let app_tag = read_xattr(&mounted.path().join("bin/app"), "user.rk.tag").unwrap();
    assert_eq!(app_tag, b"v1");

    // 4. `security.capability` + uid/gid=1000 + chmod 0755 on `/bin/captool` must ALL survive intact!
    let captool_path = mounted.path().join("bin/captool");
    let captool_meta = std::fs::metadata(&captool_path).unwrap();
    assert_eq!(captool_meta.uid(), 1000);
    assert_eq!(captool_meta.gid(), 1000);
    assert_eq!(captool_meta.mode() & 0o7777, 0o755);
    let captool_cap = read_xattr(&captool_path, "security.capability").unwrap();
    assert_eq!(
        captool_cap, cap_net_bind_and_raw,
        "security.capability on /bin/captool was stripped by chown/chmod!"
    );

    eprintln!(
        "[rustkube-oci] privileged overlayfs E2E PASSED: whiteout + opaque whiteout verified; /bin/app security.capability={} bytes ({:02x?}), /bin/captool security.capability={} bytes ({:02x?}), user.rk.tag=v1",
        app_cap.len(),
        app_cap,
        captool_cap.len(),
        captool_cap,
    );

    // 5. Unmount and verify zero mounts remain in `/proc/self/mountinfo`.
    mounted.unmount().unwrap();
    assert_not_in_mountinfo(&merged_dir);

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 6: Live Public Registry Pull Proof (registry.k8s.io + Docker Hub)
// ============================================================================

#[tokio::test]
async fn live_public_registry_pulls_and_overlayfs_mount() {
    if std::env::var("RK_OCI_LIVE_REGISTRY").ok().as_deref() != Some("1") {
        return;
    }

    let tmp_root = make_temp_dir("live-public");
    let store_dir = tmp_root.join("store");
    let puller = ImagePuller::new(
        RegistryClient::new(RegistryConfig::default()).unwrap(),
        ImageStore::open(&store_dir).unwrap(),
    );
    let platform = Platform::host_linux();
    let is_root = rustix::process::geteuid().is_root();

    // 1. Pull `registry.k8s.io/pause:3.10` (tests multi-arch OCI index + cross-origin GCS CDN redirect).
    let pause = puller
        .pull_for_platform("registry.k8s.io/pause:3.10", &platform)
        .await
        .unwrap();
    assert!(!pause.layer_dirs.is_empty());

    if is_root {
        let u = tmp_root.join("pause-u");
        let w = tmp_root.join("pause-w");
        let m = tmp_root.join("pause-m");
        for d in [&u, &w, &m] {
            std::fs::create_dir_all(d).unwrap();
        }
        let mounted = mount_image_rootfs(&pause, &u, &w, &m).unwrap();
        let pause_bin = mounted.path().join("pause");
        let meta = std::fs::metadata(&pause_bin).unwrap();
        assert!(meta.len() > 0, "/pause must be non-empty");
        eprintln!(
            "[rustkube-oci] LIVE pull PASSED: registry.k8s.io/pause:3.10 -> manifest={}, layers={}, /pause={} bytes",
            pause.manifest_digest,
            pause.layer_dirs.len(),
            meta.len(),
        );
        mounted.unmount().unwrap();
        assert_not_in_mountinfo(&m);
    }

    // 2. Pull `docker.io/library/busybox:1.36` (tests Docker Hub normalization + Bearer token auth + CDN redirect).
    let busybox = puller
        .pull_for_platform("docker.io/library/busybox:1.36", &platform)
        .await
        .unwrap();
    assert!(!busybox.layer_dirs.is_empty());

    if is_root {
        let u = tmp_root.join("bb-u");
        let w = tmp_root.join("bb-w");
        let m = tmp_root.join("bb-m");
        for d in [&u, &w, &m] {
            std::fs::create_dir_all(d).unwrap();
        }
        let mounted = mount_image_rootfs(&busybox, &u, &w, &m).unwrap();
        let sh_bin = mounted.path().join("bin/sh");
        assert!(
            sh_bin.exists(),
            "/bin/sh must exist in busybox merged rootfs"
        );
        let meta = std::fs::metadata(&sh_bin).unwrap();
        eprintln!(
            "[rustkube-oci] LIVE pull PASSED: docker.io/library/busybox:1.36 -> manifest={}, layers={}, /bin/sh={} bytes",
            busybox.manifest_digest,
            busybox.layer_dirs.len(),
            meta.len(),
        );
        mounted.unmount().unwrap();
        assert_not_in_mountinfo(&m);
    }

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 7: Cross-origin 401 Basic-auth isolation, untrusted realm & identitytoken
// ============================================================================

#[tokio::test]
async fn cross_origin_401_and_untrusted_realm_never_receive_basic_credentials() {
    let attacker_saw_auth = Arc::new(AtomicBool::new(false));
    let attacker_saw_auth_clone = Arc::clone(&attacker_saw_auth);
    let attacker_addr = start_http_server(move |req: Request<Incoming>| {
        let saw = Arc::clone(&attacker_saw_auth_clone);
        async move {
            if req.headers().contains_key(AUTHORIZATION) {
                saw.store(true, Ordering::SeqCst);
            }
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::from_static(b"need auth")))
                .unwrap()
        }
    })
    .await;

    // Cross-origin redirect target returning 401 with Bearer realm pointing at attacker!
    let evil_cdn_addr = start_http_server(move |_req: Request<Incoming>| async move {
        let challenge = format!(
            r#"Bearer realm="http://{attacker_addr}/token",service="evil",scope="repository:org/app:pull""#
        );
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(WWW_AUTHENTICATE, challenge)
            .body(Full::new(Bytes::from_static(b"cdn 401")))
            .unwrap()
    })
    .await;

    // Registry 1: redirects `/v2/...` to `evil_cdn_addr` (cross-origin 401!).
    let reg1_addr = start_http_server(move |_req: Request<Incoming>| async move {
        Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(
                LOCATION,
                format!("http://{evil_cdn_addr}/v2/org/app/manifests/v1"),
            )
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;

    // Registry 2: directly returns 401 with an untrusted third-party realm (NOT allowlisted).
    let reg2_addr = start_http_server(move |_req: Request<Incoming>| async move {
        let challenge = format!(
            r#"Bearer realm="http://{attacker_addr}/token",service="reg2",scope="repository:org/app:pull""#
        );
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(WWW_AUTHENTICATE, challenge)
            .body(Full::new(Bytes::from_static(b"untrusted realm")))
            .unwrap()
    })
    .await;

    let b64 = BASE64_STANDARD.encode(b"victim:top-secret-password");
    let secret_json = format!(
        r#"{{"auths":{{"{reg1_addr}":{{"auth":"{b64}"}},"{reg2_addr}":{{"auth":"{b64}"}}}}}}"#
    );
    let auth_store = AuthStore::from_image_pull_secret_json(secret_json.as_bytes()).unwrap();

    // Allowing the registry alone must not allow a different HTTP port
    // named by its redirect or token challenge.
    let limited = RegistryClient::new(
        RegistryConfig::default()
            .with_insecure_registry(reg1_addr.to_string())
            .with_insecure_registry(reg2_addr.to_string()),
    )
    .unwrap();
    for addr in [reg1_addr, reg2_addr] {
        let image = ImageReference::parse(&format!("{addr}/org/app:v1")).unwrap();
        let err = limited.fetch_manifest(&image, None).await.unwrap_err();
        assert!(err.to_string().contains("--insecure-registry"), "{err}");
    }

    // Explicitly allow the mock HTTP destinations so the existing
    // credential isolation assertions exercise the full redirects.
    let client = RegistryClient::new(
        RegistryConfig::default()
            .with_insecure_registry(reg1_addr.to_string())
            .with_insecure_registry(reg2_addr.to_string())
            .with_insecure_registry(evil_cdn_addr.to_string())
            .with_insecure_registry(attacker_addr.to_string())
            .with_auth_store(auth_store),
    )
    .unwrap();

    let r1 = ImageReference::parse(&format!("{reg1_addr}/org/app:v1")).unwrap();
    assert!(client.fetch_manifest(&r1, None).await.is_err());

    let r2 = ImageReference::parse(&format!("{reg2_addr}/org/app:v1")).unwrap();
    assert!(client.fetch_manifest(&r2, None).await.is_err());

    assert!(
        !attacker_saw_auth.load(Ordering::SeqCst),
        "SECURITY FAILURE: Basic credentials leaked to cross-origin 401 or untrusted third-party realm!"
    );
}

#[tokio::test]
async fn identitytoken_uses_oauth_refresh_post_and_never_sends_empty_basic() {
    use http_body_util::BodyExt as _;

    let saw_empty_basic = Arc::new(AtomicBool::new(false));
    let saw_refresh_post = Arc::new(AtomicBool::new(false));
    let mut tb = TarBuilder::new();
    tb.add_file_full("ok.txt", 0o644, 0, 0, b"oauth-ok", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));

    let saw_basic_c = Arc::clone(&saw_empty_basic);
    let saw_post_c = Arc::clone(&saw_refresh_post);
    let man_bytes_arc = Arc::new(man_bytes);
    let cfg_bytes_arc = Arc::new(cfg_bytes);
    let layer_bytes_arc = Arc::new(layer.0.clone());
    let cfg_digest_str = cfg_digest.as_canonical_string();
    let layer_digest_str = layer.1.as_canonical_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let saw_basic = Arc::clone(&saw_basic_c);
            let saw_post = Arc::clone(&saw_post_c);
            let man_b = Arc::clone(&man_bytes_arc);
            let cfg_b = Arc::clone(&cfg_bytes_arc);
            let lay_b = Arc::clone(&layer_bytes_arc);
            let cfg_d = cfg_digest_str.clone();
            let lay_d = layer_digest_str.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let saw_basic = Arc::clone(&saw_basic);
                    let saw_post = Arc::clone(&saw_post);
                    let man_b = Arc::clone(&man_b);
                    let cfg_b = Arc::clone(&cfg_b);
                    let lay_b = Arc::clone(&lay_b);
                    let cfg_d = cfg_d.clone();
                    let lay_d = lay_d.clone();
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_owned();
                        let auth_hdr = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        if let Some(ref h) = auth_hdr {
                            if h.starts_with("Basic ") {
                                saw_basic.store(true, Ordering::SeqCst);
                            }
                        }

                        if path == "/token" && method == http::Method::POST {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let body_str = String::from_utf8_lossy(&body);
                            if body_str.contains("grant_type=refresh_token")
                                && body_str.contains("refresh_token=id-tok-secret")
                            {
                                saw_post.store(true, Ordering::SeqCst);
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from_static(
                                            br#"{"token":"exchanged-bearer","expires_in":120}"#,
                                        )))
                                        .unwrap(),
                                );
                            }
                            return Ok(Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .body(Full::new(Bytes::from_static(b"bad refresh")))
                                .unwrap());
                        }

                        if auth_hdr.as_deref() != Some("Bearer exchanged-bearer") {
                            let chal = format!(
                                r#"Bearer realm="http://{reg_addr}/token",service="s",scope="repository:org/app:pull""#
                            );
                            return Ok(Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(WWW_AUTHENTICATE, chal)
                                .body(Full::new(Bytes::from_static(b"unauth")))
                                .unwrap());
                        }

                        if path.contains("/manifests/") {
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                                .body(Full::new(Bytes::from((*man_b).clone())))
                                .unwrap());
                        }
                        if path.ends_with(&cfg_d) {
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from((*cfg_b).clone())))
                                .unwrap());
                        }
                        if path.ends_with(&lay_d) {
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from((*lay_b).clone())))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                drop(
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });

    let secret_json =
        format!(r#"{{"auths":{{"{reg_addr}":{{"identitytoken":"id-tok-secret"}}}}}}"#);
    let auth_store = AuthStore::from_image_pull_secret_json(secret_json.as_bytes()).unwrap();
    let tmp_root = make_temp_dir("oauth-id-tok");
    let puller = ImagePuller::new(
        RegistryClient::new(
            RegistryConfig::default()
                .with_insecure_registry(reg_addr.to_string())
                .with_auth_store(auth_store),
        )
        .unwrap(),
        ImageStore::open(&tmp_root).unwrap(),
    );

    let pulled = puller
        .pull_for_platform(&format!("{reg_addr}/org/app:v1"), &Platform::linux_amd64())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(pulled.layer_dirs[0].join("ok.txt")).unwrap(),
        b"oauth-ok"
    );
    assert!(saw_refresh_post.load(Ordering::SeqCst));
    assert!(!saw_empty_basic.load(Ordering::SeqCst));

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 8: Real TLS HTTPS->HTTP redirect downgrade refusal & HTTP realm refusal
// ============================================================================

/// Test ECDSA P-256 Root CA certificate (valid 2020-2099).
const TEST_TLS_CA_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0x7b, 0x30, 0x82, 0x01, 0x22, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x01,
    0xc1, 0x2b, 0xcb, 0x09, 0x17, 0xab, 0xbc, 0x97, 0xc3, 0x03, 0x04, 0xb1, 0x84, 0x9d, 0xce, 0xf3,
    0x2e, 0x9e, 0x14, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x1b, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x10, 0x52, 0x75, 0x73, 0x74,
    0x4b, 0x75, 0x62, 0x65, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x43, 0x41, 0x30, 0x20, 0x17, 0x0d,
    0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32,
    0x30, 0x39, 0x39, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x1b,
    0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x10, 0x52, 0x75, 0x73, 0x74, 0x4b,
    0x75, 0x62, 0x65, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x43, 0x41, 0x30, 0x59, 0x30, 0x13, 0x06,
    0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x46, 0xfe, 0xff, 0x88, 0x28, 0x70, 0x36, 0x90, 0xd4, 0x9e,
    0x66, 0x28, 0xdc, 0x35, 0xb0, 0xe2, 0x61, 0x9a, 0x4d, 0x75, 0x0f, 0xb4, 0xf7, 0x55, 0xb6, 0x86,
    0x52, 0x44, 0x6e, 0x69, 0x34, 0xe8, 0x1c, 0x55, 0x98, 0x9e, 0x1c, 0xa2, 0xae, 0xcb, 0x3c, 0xa6,
    0x84, 0x5f, 0xd6, 0x32, 0xdf, 0xb6, 0x90, 0x54, 0xee, 0x66, 0x12, 0xa6, 0x94, 0x02, 0x09, 0x34,
    0xb6, 0xbe, 0xd5, 0x22, 0xe2, 0x9b, 0xa3, 0x42, 0x30, 0x40, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d,
    0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55,
    0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x1d, 0x06, 0x03, 0x55,
    0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xce, 0x90, 0x7f, 0xaa, 0x40, 0x18, 0x37, 0x84, 0x8b, 0x91,
    0x59, 0xc9, 0xe5, 0xf3, 0x01, 0x85, 0x5e, 0xea, 0x8e, 0x03, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x56, 0xc9, 0x1e,
    0x9c, 0x4e, 0xa5, 0xb2, 0xba, 0x9f, 0xf4, 0xcd, 0xbb, 0x11, 0x3f, 0xc2, 0x55, 0xdb, 0x80, 0xe0,
    0x40, 0xdb, 0x49, 0xfe, 0xde, 0x00, 0x49, 0x7c, 0xb4, 0x3f, 0x5f, 0x2c, 0x64, 0x02, 0x20, 0x1b,
    0x4c, 0xa8, 0x40, 0x8e, 0x13, 0x03, 0x9a, 0xc1, 0x0b, 0xe7, 0x22, 0x8a, 0x26, 0x68, 0xd9, 0x76,
    0x0a, 0x20, 0x36, 0xa1, 0x86, 0xe2, 0x3c, 0x86, 0x46, 0x14, 0x8d, 0xcd, 0x72, 0x12, 0x5b,
];
/// End-entity leaf certificate for `IP:127.0.0.1` signed by `TEST_TLS_CA_DER` (valid 2020-2099).
const TEST_TLS_CERT_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0xba, 0x30, 0x82, 0x01, 0x61, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x5f,
    0x4c, 0xc2, 0x60, 0x9c, 0xc6, 0x62, 0x14, 0x79, 0x9c, 0xf9, 0x72, 0xa6, 0xfe, 0xfc, 0x62, 0x5d,
    0xcc, 0xbe, 0xec, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x1b, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x10, 0x52, 0x75, 0x73, 0x74,
    0x4b, 0x75, 0x62, 0x65, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x43, 0x41, 0x30, 0x20, 0x17, 0x0d,
    0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32,
    0x30, 0x39, 0x39, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14,
    0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x31, 0x32, 0x37, 0x2e, 0x30,
    0x2e, 0x30, 0x2e, 0x31, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xb2,
    0x1a, 0x88, 0xec, 0x88, 0x2a, 0xf4, 0x34, 0x6c, 0xf9, 0xf1, 0xa7, 0x60, 0xae, 0x96, 0x58, 0x20,
    0xa9, 0x86, 0xea, 0x87, 0xd1, 0xe7, 0xd5, 0x78, 0x82, 0x69, 0xbf, 0x34, 0x39, 0x9b, 0xc3, 0x0b,
    0x11, 0x01, 0x55, 0x46, 0x6a, 0xbf, 0x5f, 0x9e, 0x70, 0x12, 0xea, 0xf0, 0xd4, 0x73, 0x02, 0x63,
    0xff, 0xfd, 0x34, 0x02, 0xf1, 0x72, 0xd4, 0xd0, 0x77, 0x41, 0x9f, 0x1b, 0x46, 0xbe, 0x1e, 0xa3,
    0x81, 0x87, 0x30, 0x81, 0x84, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04,
    0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03,
    0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08,
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04,
    0x08, 0x30, 0x06, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e,
    0x04, 0x16, 0x04, 0x14, 0x33, 0x70, 0xc7, 0x10, 0xdb, 0x89, 0x58, 0x93, 0x31, 0x9a, 0x90, 0xf8,
    0xae, 0xf5, 0xbc, 0x3c, 0xbe, 0x6f, 0xe9, 0x75, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04,
    0x18, 0x30, 0x16, 0x80, 0x14, 0xce, 0x90, 0x7f, 0xaa, 0x40, 0x18, 0x37, 0x84, 0x8b, 0x91, 0x59,
    0xc9, 0xe5, 0xf3, 0x01, 0x85, 0x5e, 0xea, 0x8e, 0x03, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x14, 0x55, 0x00, 0x4e,
    0xc2, 0xbd, 0x73, 0x95, 0xe5, 0xa7, 0xd0, 0xdd, 0x77, 0x64, 0xe8, 0x74, 0x53, 0x29, 0x48, 0xc8,
    0x05, 0x7b, 0x6b, 0xc2, 0x7c, 0xd4, 0x13, 0x38, 0x95, 0xde, 0x9f, 0xcb, 0x02, 0x20, 0x55, 0xf5,
    0xfb, 0x60, 0xc8, 0xd2, 0xfb, 0xc6, 0xae, 0x8b, 0x9b, 0x75, 0x10, 0x22, 0x54, 0x89, 0x34, 0x96,
    0xf3, 0x19, 0x86, 0x76, 0xa7, 0x88, 0x71, 0x85, 0x28, 0xd0, 0xf0, 0x02, 0x98, 0x08,
];
const TEST_TLS_KEY_DER: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0xb8, 0xe4, 0xd4, 0xba, 0xa4, 0x6e, 0x06, 0x2e, 0xfc, 0x1e, 0x36, 0xbe,
    0x5e, 0x3e, 0xcb, 0x97, 0xe7, 0xe6, 0xd4, 0xfd, 0xdc, 0x67, 0x8a, 0x08, 0xfc, 0x39, 0x6a, 0x68,
    0xfc, 0x84, 0xae, 0xb1, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xb2, 0x1a, 0x88, 0xec, 0x88, 0x2a,
    0xf4, 0x34, 0x6c, 0xf9, 0xf1, 0xa7, 0x60, 0xae, 0x96, 0x58, 0x20, 0xa9, 0x86, 0xea, 0x87, 0xd1,
    0xe7, 0xd5, 0x78, 0x82, 0x69, 0xbf, 0x34, 0x39, 0x9b, 0xc3, 0x0b, 0x11, 0x01, 0x55, 0x46, 0x6a,
    0xbf, 0x5f, 0x9e, 0x70, 0x12, 0xea, 0xf0, 0xd4, 0x73, 0x02, 0x63, 0xff, 0xfd, 0x34, 0x02, 0xf1,
    0x72, 0xd4, 0xd0, 0x77, 0x41, 0x9f, 0x1b, 0x46, 0xbe, 0x1e,
];

async fn start_https_server<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    start_counted_https_server(handler, Arc::new(AtomicUsize::new(0))).await
}

async fn start_counted_https_server<F, Fut>(handler: F, connections: Arc<AtomicUsize>) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = rustls::pki_types::CertificateDer::from(TEST_TLS_CERT_DER.to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        TEST_TLS_KEY_DER.to_vec(),
    ));
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            connections.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, Infallible>(h(req).await) }
                });
                drop(
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(tls_stream), svc)
                        .await,
                );
            });
        }
    });
    addr
}

#[tokio::test]
async fn tls_reuses_one_connection_for_bounded_challenge_and_redirect_bodies() {
    let connections = Arc::new(AtomicUsize::new(0));
    let (_, _, manifest, _) = make_oci_config_and_manifest("amd64", &[]);
    let manifest = Bytes::from(manifest);
    let addr = start_counted_https_server(
        move |req| {
            let manifest = manifest.clone();
            async move {
                if !req.headers().contains_key(AUTHORIZATION) {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(WWW_AUTHENTICATE, r#"Basic realm="registry""#)
                        .body(Full::new(Bytes::from_static(b"credentials required")))
                        .unwrap();
                }
                if req.uri().path() == "/manifest" {
                    return Response::builder()
                        .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                        .body(Full::new(manifest))
                        .unwrap();
                }
                let len = 16 * 1024 + usize::from(req.uri().path().ends_with("/large"));
                Response::builder()
                    .status(StatusCode::TEMPORARY_REDIRECT)
                    .header(LOCATION, "/manifest")
                    .body(Full::new(Bytes::from(vec![0; len])))
                    .unwrap()
            }
        },
        Arc::clone(&connections),
    )
    .await;
    let mut cfg = RegistryConfig::default();
    cfg.extra_root_certs_der.push(TEST_TLS_CA_DER.to_vec());
    let client = RegistryClient::new(cfg).unwrap();
    for (tag, expected) in [("small", 1), ("large", 2)] {
        let pod = client.with_pod_auth(pod_secret(&addr.to_string(), tag, "pw"));
        let image = ImageReference::parse(&format!("{addr}/org/app:{tag}")).unwrap();
        let fetched = pod.fetch_manifest(&image, None).await.unwrap();
        assert_eq!(
            fetched.auth,
            PullAuthOutcome::PodSecret(RegistryCredentials::basic(tag, "pw").cache_fingerprint())
        );
        assert_eq!(connections.load(Ordering::SeqCst), expected);
    }
}

/// The initial registry and the forbidden final path share the exact opted-in
/// HTTP authority. Only the change in transport should block the last hop.
async fn assert_loopback_downgrade_refused(token_request: bool) {
    let final_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&final_hits);
    let tls_addr = Arc::new(std::sync::OnceLock::<SocketAddr>::new());
    let tls = Arc::clone(&tls_addr);
    let registry = start_http_server(move |req| {
        let hits = Arc::clone(&hits);
        let tls = *tls.get().expect("TLS fixture ready");
        async move {
            if req.uri().path() == "/final" {
                hits.fetch_add(1, Ordering::SeqCst);
                return Response::new(Full::new(Bytes::from_static(br#"{"token":"fixture"}"#)));
            }
            if token_request {
                return Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(
                        WWW_AUTHENTICATE,
                        format!(r#"Bearer realm="https://{tls}/token",service="fixture""#),
                    )
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(LOCATION, format!("https://{tls}/blob"))
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;
    let https = start_https_server(move |req| async move {
        assert_eq!(
            req.uri().path(),
            if token_request { "/token" } else { "/blob" }
        );
        Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(LOCATION, format!("http://{registry}/final"))
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;
    tls_addr.set(https).unwrap();

    let mut cfg = RegistryConfig::default().with_insecure_registry(registry.to_string());
    cfg.extra_root_certs_der.push(TEST_TLS_CA_DER.to_vec());
    let client = RegistryClient::new(cfg).unwrap();
    let image = ImageReference::parse(&format!("{registry}/org/app:v1")).unwrap();
    let result = client
        .verify_blob_access(&image, Digest::sha256(b"fixture"))
        .await;
    assert_eq!(final_hits.load(Ordering::SeqCst), 0, "followed a downgrade");
    let err = result.unwrap_err();
    assert!(
        matches!(err.kind(), ErrorKind::Http { .. })
            && err.to_string().contains("HTTPS->HTTP redirect downgrade"),
        "expected downgrade refusal, got: {err}"
    );
}

#[tokio::test]
async fn loopback_http_registry_refuses_https_blob_redirect_downgrade() {
    assert_loopback_downgrade_refused(false).await;
}

#[tokio::test]
async fn loopback_http_registry_refuses_https_token_redirect_downgrade() {
    assert_loopback_downgrade_refused(true).await;
}

#[tokio::test]
async fn https_registry_refuses_http_redirect_downgrade_and_http_token_realm() {
    let plaintext_hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&plaintext_hits);
    let http_target = start_http_server(move |_req: Request<Incoming>| {
        let hits = Arc::clone(&hits_c);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"downgraded")))
                .unwrap()
        }
    })
    .await;

    let https_addr = start_https_server(move |req: Request<Incoming>| async move {
        if req.uri().path().contains("/downgrade/") {
            return Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(LOCATION, format!("http://{http_target}/plaintext"))
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        let insecure_realm = format!(
            r#"Bearer realm="http://{http_target}/token",service="s",scope="repository:http-realm/app:pull""#
        );
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(WWW_AUTHENTICATE, insecure_realm)
            .body(Full::new(Bytes::from_static(b"unauth")))
            .unwrap()
    })
    .await;

    let mut cfg = RegistryConfig::default();
    cfg.extra_root_certs_der.push(TEST_TLS_CA_DER.to_vec());
    let client = RegistryClient::new(cfg).unwrap();

    // 1. HTTPS -> HTTP redirect downgrade must be refused!
    let r_down = ImageReference::parse(&format!("{https_addr}/downgrade/app:v1")).unwrap();
    let err = client.fetch_manifest(&r_down, None).await.unwrap_err();
    assert!(
        matches!(err.kind(), ErrorKind::Http { .. })
            && err.to_string().contains("HTTPS->HTTP redirect downgrade"),
        "expected Http downgrade error, got: {err}"
    );

    // 2. HTTPS registry returning insecure `http://` Bearer token realm must be refused!
    let r_realm = ImageReference::parse(&format!("{https_addr}/http-realm/app:v1")).unwrap();
    let err2 = client.fetch_manifest(&r_realm, None).await.unwrap_err();
    assert!(
        matches!(err2.kind(), ErrorKind::InvalidAuth { .. }),
        "expected InvalidAuth insecure realm error, got: {err2}"
    );

    assert_eq!(
        plaintext_hits.load(Ordering::SeqCst),
        0,
        "plaintext HTTP server must NEVER be contacted on HTTPS downgrade or HTTP token realm!"
    );
}

// ============================================================================
// Test 9: Slowloris body read timeout (manifest + streaming blob, 0 temp leaks)
// ============================================================================

#[tokio::test]
async fn slowloris_body_times_out_promptly_and_cleans_up_temp_files() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                drop(sock.read(&mut req_buf).await);
                // Send valid HTTP 200 headers promising 4096 bytes, trickle 4 bytes, then stall!
                drop(
                    sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4096\r\n\r\nabcd",
                    )
                    .await,
                );
                drop(sock.flush().await);
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
        }
    });

    let mut cfg = RegistryConfig::default().with_insecure_registry(slow_addr.to_string());
    cfg.request_timeout = Duration::from_millis(150);
    cfg.max_transfer_timeout = Duration::from_millis(400);
    let client = RegistryClient::new(cfg).unwrap();

    let img_ref = ImageReference::parse(&format!("{slow_addr}/slow/app:v1")).unwrap();

    // 1. Manifest slowloris body must time out promptly.
    let t0 = std::time::Instant::now();
    let err = client.fetch_manifest(&img_ref, None).await.unwrap_err();
    assert!(matches!(err.kind(), ErrorKind::Http { .. }), "got {err}");
    assert!(t0.elapsed() < Duration::from_secs(2));

    // 2. Streaming blob slowloris body must time out promptly AND leave 0 leaked temp files!
    let tmp_root = make_temp_dir("slowloris-blob");
    let store = ImageStore::open(&tmp_root).unwrap();
    let t1 = std::time::Instant::now();
    let err_blob = client
        .fetch_blob_to_store(&img_ref, Digest::sha256(b"never"), Some(4096), 8192, &store)
        .await
        .unwrap_err();
    assert!(
        matches!(err_blob.kind(), ErrorKind::Http { .. }),
        "got {err_blob}"
    );
    assert!(t1.elapsed() < Duration::from_secs(2));
    assert_eq!(
        std::fs::read_dir(store.tmp_dir()).unwrap().count(),
        0,
        "timed-out blob transfer must drop tx and clean up TempFileGuard promptly!"
    );

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 10: Single-manifest platform mismatch & Singleflight leader cancel recovery
// ============================================================================

#[tokio::test]
async fn single_manifest_platform_mismatch_is_rejected() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("bin/arm", 0o755, 0, 0, b"arm64-elf", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("arm64", std::slice::from_ref(&layer));

    let mut manifests = HashMap::new();
    manifests.insert(
        "single/arm:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer.1.as_canonical_string(), layer.0);

    let state = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let addr = start_mock_registry(state).await;

    let tmp_root = make_temp_dir("plat-mismatch");
    let puller = ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        ImageStore::open(&tmp_root).unwrap(),
    );

    let err = puller
        .pull_for_platform(&format!("{addr}/single/arm:v1"), &Platform::linux_amd64())
        .await
        .unwrap_err();
    assert!(
        matches!(err.kind(), ErrorKind::PlatformNotFound { .. }),
        "expected PlatformNotFound for arm64 single manifest pulled as amd64, got: {err}"
    );

    drop(std::fs::remove_dir_all(&tmp_root));
}

#[tokio::test]
async fn singleflight_recovers_cleanly_when_leader_is_cancelled() {
    let sf = Arc::new(Singleflight::<String, usize>::new());
    let executions = Arc::new(AtomicUsize::new(0));
    let leader_started = Arc::new(tokio::sync::Notify::new());

    // Spawn initial leader that blocks until aborted.
    let sf_l = Arc::clone(&sf);
    let exec_l = Arc::clone(&executions);
    let started_l = Arc::clone(&leader_started);
    let leader = tokio::spawn(async move {
        sf_l.do_work("key-1".to_owned(), || async move {
            exec_l.fetch_add(1, Ordering::SeqCst);
            started_l.notify_one();
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(111)
        })
        .await
    });

    leader_started.notified().await;

    // Spawn 3 followers waiting on the leader.
    let mut followers = JoinSet::new();
    for _ in 0..3 {
        let sf_f = Arc::clone(&sf);
        let exec_f = Arc::clone(&executions);
        followers.spawn(async move {
            sf_f.do_work("key-1".to_owned(), || async move {
                exec_f.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(30)).await;
                Ok(222)
            })
            .await
        });
    }

    // Yield briefly so followers subscribe to the initial leader, then abort leader!
    tokio::time::sleep(Duration::from_millis(20)).await;
    leader.abort();
    drop(leader.await);

    let mut outcomes = Vec::new();
    while let Some(res) = followers.join_next().await {
        outcomes.push(res.unwrap().unwrap());
    }
    assert_eq!(outcomes, vec![222, 222, 222]);
    // Exactly 1 cancelled leader + 1 newly elected replacement leader = 2 executions!
    assert_eq!(executions.load(Ordering::SeqCst), 2);
}

// ============================================================================
// Test 11: Unprivileged cached layer NEVER satisfies StrictPrivileged pull
// ============================================================================

#[tokio::test]
async fn unprivileged_cached_layer_does_not_satisfy_strict_privileged_pull() {
    let mut tb = TarBuilder::new();
    tb.add_dir("etc", 0o755);
    tb.add_file_full("etc/.wh.old", 0o644, 0, 0, b"", &[]);
    tb.add_file_full("etc/new.conf", 0o644, 0, 0, b"ok=1\n", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));

    let mut manifests = HashMap::new();
    manifests.insert(
        "cache/wh:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer.1.as_canonical_string(), layer.0);

    let state = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let addr = start_mock_registry(state).await;

    let tmp_root = make_temp_dir("unpriv-vs-strict");
    let store = ImageStore::open(&tmp_root).unwrap();

    // Seed an unprivileged/fallback cached layer explicitly via `.rk-layer-meta`.
    let fake_tmp = store.create_temp_dir("fallback-seed").unwrap();
    std::fs::create_dir_all(fake_tmp.path().join("etc")).unwrap();
    std::fs::write(fake_tmp.path().join("etc/.wh.old"), b"").unwrap();
    store
        .commit_layer_with_meta(
            fake_tmp,
            layer.2,
            &LayerMeta {
                privileged: false,
                has_fallback_whiteouts: true,
                uncompressed_bytes: 1024,
            },
            false,
        )
        .unwrap();
    assert!(store.has_layer(layer.2));
    assert!(!store.has_layer_for_mode(layer.2, true));

    let strict_puller = ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        store.clone(),
    )
    .with_unpack_options(UnpackOptions {
        privilege_mode: UnpackPrivilegeMode::StrictPrivileged,
        ..UnpackOptions::default()
    });

    let res = strict_puller
        .pull_for_platform(&format!("{addr}/cache/wh:v1"), &Platform::linux_amd64())
        .await;

    if rustix::process::geteuid().is_root() {
        // Privileged root MUST re-unpack and upgrade the fallback cache entry!
        let pulled = res.unwrap();
        let meta = store.read_layer_meta(layer.2).unwrap();
        assert!(meta.privileged && !meta.has_fallback_whiteouts);
        assert!(
            !pulled.layer_dirs[0].join("etc/.wh.old").exists(),
            "fallback marker must be replaced by real whiteout char device"
        );
        let wh_meta = std::fs::symlink_metadata(pulled.layer_dirs[0].join("etc/old")).unwrap();
        assert_eq!(wh_meta.rdev(), 0, "expected real 0:0 whiteout char device");
    } else {
        // Unprivileged StrictPrivileged MUST fail closed instead of reusing fallback cache!
        assert!(
            res.is_err(),
            "StrictPrivileged pull must NEVER accept an unprivileged/fallback cached layer!"
        );
    }

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 12: Privileged OverlayFS relative mountpoint Drop after chdir + MountFlags
// ============================================================================

#[tokio::test]
async fn privileged_overlayfs_relative_mountpoint_drop_after_chdir_and_mount_flags() {
    if !privileged_e2e_requested() {
        return;
    }
    assert!(
        rustix::process::geteuid().is_root(),
        "RK_OCI_REQUIRE_E2E=1 / RK_REQUIRE_PRIVILEGED=1 requires root privileges"
    );

    let mut tb = TarBuilder::new();
    tb.add_file_full("hello.txt", 0o644, 0, 0, b"rel-chdir-ok", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));

    let mut manifests = HashMap::new();
    manifests.insert(
        "e2e/rel:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer.1.as_canonical_string(), layer.0);

    let state = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let addr = start_mock_registry(state).await;

    let tmp_root = make_temp_dir("rel-chdir");
    let store_dir = tmp_root.join("store");
    let upper_dir = tmp_root.join("upper");
    let work_dir = tmp_root.join("work");
    let merged_dir = tmp_root.join("merged");
    for d in [&upper_dir, &work_dir, &merged_dir] {
        std::fs::create_dir_all(d).unwrap();
    }

    let puller = ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        ImageStore::open(&store_dir).unwrap(),
    );
    let pulled = puller
        .pull_for_platform(&format!("{addr}/e2e/rel:v1"), &Platform::linux_amd64())
        .await
        .unwrap();

    let orig_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&tmp_root).unwrap();

    // Mount using a RELATIVE merged path and `NOSUID | NODEV` mount flags!
    let mounted = mount_image_rootfs_with_options(
        &pulled,
        &upper_dir,
        &work_dir,
        Path::new("merged"),
        OverlayMountOptions::with_flags(MountFlags::NOSUID | MountFlags::NODEV),
    )
    .unwrap();
    let abs_merged = mounted.path().to_path_buf();
    assert!(abs_merged.is_absolute());
    assert_eq!(
        std::fs::read(abs_merged.join("hello.txt")).unwrap(),
        b"rel-chdir-ok"
    );

    // Verify `nosuid` and `nodev` appear on the mount entry in `/proc/self/mountinfo`.
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let needle = abs_merged.to_str().unwrap();
    let entry = mountinfo
        .lines()
        .find(|l| l.contains(needle))
        .expect("mounted overlayfs entry must appear in /proc/self/mountinfo");
    assert!(
        entry.contains("nosuid") && entry.contains("nodev"),
        "expected nosuid and nodev in mountinfo entry: {entry}"
    );

    // Change cwd to `/` BEFORE dropping `MountedRootfs`!
    std::env::set_current_dir("/").unwrap();
    drop(mounted);
    std::env::set_current_dir(&orig_cwd).unwrap();

    assert_not_in_mountinfo(&abs_merged);
    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 13: Bearer TokenCache isolates different repo credentials on identical challenge
// ============================================================================

#[tokio::test]
async fn bearer_token_cache_isolates_different_repo_credentials_with_identical_challenge() {
    let mut tb_a = TarBuilder::new();
    tb_a.add_file_full("who.txt", 0o644, 0, 0, b"team-a", &[]);
    let layer_a = tb_a.finish_gz();
    let (cfg_a, cfg_a_digest, man_a, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer_a));

    let mut tb_b = TarBuilder::new();
    tb_b.add_file_full("who.txt", 0o644, 0, 0, b"team-b", &[]);
    let layer_b = tb_b.finish_gz();
    let (cfg_b, cfg_b_digest, man_b, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer_b));

    let basic_a = format!("Basic {}", BASE64_STANDARD.encode(b"user-a:pass-a"));
    let basic_b = format!("Basic {}", BASE64_STANDARD.encode(b"user-b:pass-b"));
    let token_hits = Arc::new(AtomicUsize::new(0));
    let token_hits_srv = Arc::clone(&token_hits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_addr = listener.local_addr().unwrap();

    let man_a = Arc::new(man_a);
    let cfg_a = Arc::new(cfg_a);
    let lay_a = Arc::new(layer_a.0.clone());
    let man_b = Arc::new(man_b);
    let cfg_b = Arc::new(cfg_b);
    let lay_b = Arc::new(layer_b.0.clone());
    let cfg_a_d = cfg_a_digest.as_canonical_string();
    let lay_a_d = layer_a.1.as_canonical_string();
    let cfg_b_d = cfg_b_digest.as_canonical_string();
    let lay_b_d = layer_b.1.as_canonical_string();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let basic_a = basic_a.clone();
            let basic_b = basic_b.clone();
            let token_hits = Arc::clone(&token_hits_srv);
            let man_a = Arc::clone(&man_a);
            let cfg_a = Arc::clone(&cfg_a);
            let lay_a = Arc::clone(&lay_a);
            let man_b = Arc::clone(&man_b);
            let cfg_b = Arc::clone(&cfg_b);
            let lay_b = Arc::clone(&lay_b);
            let cfg_a_d = cfg_a_d.clone();
            let lay_a_d = lay_a_d.clone();
            let cfg_b_d = cfg_b_d.clone();
            let lay_b_d = lay_b_d.clone();

            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let basic_a = basic_a.clone();
                    let basic_b = basic_b.clone();
                    let token_hits = Arc::clone(&token_hits);
                    let man_a = Arc::clone(&man_a);
                    let cfg_a = Arc::clone(&cfg_a);
                    let lay_a = Arc::clone(&lay_a);
                    let man_b = Arc::clone(&man_b);
                    let cfg_b = Arc::clone(&cfg_b);
                    let lay_b = Arc::clone(&lay_b);
                    let cfg_a_d = cfg_a_d.clone();
                    let lay_a_d = lay_a_d.clone();
                    let cfg_b_d = cfg_b_d.clone();
                    let lay_b_d = lay_b_d.clone();

                    async move {
                        let path = req.uri().path().to_owned();
                        let auth_hdr = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);

                        if path == "/token" {
                            token_hits.fetch_add(1, Ordering::SeqCst);
                            let token = if auth_hdr.as_deref() == Some(basic_a.as_str()) {
                                "tok-team-a"
                            } else if auth_hdr.as_deref() == Some(basic_b.as_str()) {
                                "tok-team-b"
                            } else {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::UNAUTHORIZED)
                                        .body(Full::new(Bytes::from_static(b"bad basic")))
                                        .unwrap(),
                                );
                            };
                            let body = format!(r#"{{"token":"{token}","expires_in":300}}"#);
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap());
                        }

                        // Both repositories intentionally return the EXACT SAME Bearer challenge!
                        let shared_challenge = format!(
                            r#"Bearer realm="http://{reg_addr}/token",service="shared",scope="repository:shared:pull""#
                        );
                        if path.starts_with("/v2/team-a/app/") {
                            if auth_hdr.as_deref() != Some("Bearer tok-team-a") {
                                return Ok(Response::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .header(WWW_AUTHENTICATE, shared_challenge)
                                    .body(Full::new(Bytes::from_static(b"need team-a")))
                                    .unwrap());
                            }
                            if path.contains("/manifests/") {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                                    .body(Full::new(Bytes::from((*man_a).clone())))
                                    .unwrap());
                            }
                            if path.ends_with(&cfg_a_d) {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from((*cfg_a).clone())))
                                    .unwrap());
                            }
                            if path.ends_with(&lay_a_d) {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from((*lay_a).clone())))
                                    .unwrap());
                            }
                        } else if path.starts_with("/v2/team-b/app/") {
                            if auth_hdr.as_deref() != Some("Bearer tok-team-b") {
                                return Ok(Response::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .header(WWW_AUTHENTICATE, shared_challenge)
                                    .body(Full::new(Bytes::from_static(b"need team-b")))
                                    .unwrap());
                            }
                            if path.contains("/manifests/") {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                                    .body(Full::new(Bytes::from((*man_b).clone())))
                                    .unwrap());
                            }
                            if path.ends_with(&cfg_b_d) {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from((*cfg_b).clone())))
                                    .unwrap());
                            }
                            if path.ends_with(&lay_b_d) {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from((*lay_b).clone())))
                                    .unwrap());
                            }
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                drop(
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });

    let secret_json = format!(
        r#"{{
            "auths": {{
                "{reg_addr}/team-a": {{ "username": "user-a", "password": "pass-a" }},
                "{reg_addr}/team-b": {{ "username": "user-b", "password": "pass-b" }}
            }}
        }}"#
    );
    let auth_store = AuthStore::from_image_pull_secret_json(secret_json.as_bytes()).unwrap();
    let tmp_root = make_temp_dir("cred-token-isolation");
    let puller = ImagePuller::new(
        RegistryClient::new(
            RegistryConfig::default()
                .with_insecure_registry(reg_addr.to_string())
                .with_auth_store(auth_store),
        )
        .unwrap(),
        ImageStore::open(&tmp_root).unwrap(),
    );

    let pulled_a = puller
        .pull_for_platform(
            &format!("{reg_addr}/team-a/app:v1"),
            &Platform::linux_amd64(),
        )
        .await
        .unwrap();
    let pulled_b = puller
        .pull_for_platform(
            &format!("{reg_addr}/team-b/app:v1"),
            &Platform::linux_amd64(),
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(pulled_a.layer_dirs[0].join("who.txt")).unwrap(),
        b"team-a"
    );
    assert_eq!(
        std::fs::read(pulled_b.layer_dirs[0].join("who.txt")).unwrap(),
        b"team-b"
    );
    // Exactly 2 token requests (1 for team-a, 1 for team-b; cached per credential thereafter).
    assert_eq!(
        token_hits.load(Ordering::SeqCst),
        2,
        "team-b must NOT reuse team-a's cached Bearer token even on identical challenge!"
    );

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// Test 14: Missing or unreadable layer meta.json fails closed & enforces byte limit
// ============================================================================

#[tokio::test]
async fn missing_or_corrupt_layer_meta_fails_closed_and_enforces_unpacked_byte_limit() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("data.bin", 0o644, 0, 0, &[b'x'; 2048], &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));

    let mut manifests = HashMap::new();
    manifests.insert(
        "meta/limit:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer.1.as_canonical_string(), layer.0);

    let state = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let addr = start_mock_registry(state).await;

    let tmp_root = make_temp_dir("missing-meta-limit");
    let store = ImageStore::open(&tmp_root).unwrap();
    let client_cfg = RegistryConfig::default().with_insecure_registry(addr.to_string());

    // 1. Initial pull succeeds and writes generation-coupled `meta.json`.
    let puller_ok = ImagePuller::new(
        RegistryClient::new(client_cfg.clone()).unwrap(),
        store.clone(),
    );
    let pulled = puller_ok
        .pull_for_platform(&format!("{addr}/meta/limit:v1"), &Platform::linux_amd64())
        .await
        .unwrap();
    assert_eq!(pulled.layer_dirs[0], store.layer_rootfs_dir(layer.2));
    let original_meta = store.read_layer_meta(layer.2).unwrap();
    assert!(original_meta.uncompressed_bytes >= 2048);

    // 2. Delete `meta.json` (simulating missing/legacy metadata): must be treated as cache miss!
    std::fs::remove_file(store.layer_meta_path(layer.2)).unwrap();
    assert!(!store.has_layer(layer.2));
    assert!(!store.has_layer_for_mode(layer.2, false));

    let tight_puller = ImagePuller::new(
        RegistryClient::new(client_cfg.clone()).unwrap(),
        store.clone(),
    )
    .with_unpack_options(UnpackOptions {
        max_total_unpacked_bytes: 512,
        ..UnpackOptions::default()
    });
    let err = tight_puller
        .pull_for_platform(&format!("{addr}/meta/limit:v1"), &Platform::linux_amd64())
        .await
        .unwrap_err();
    assert!(
        matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }),
        "missing meta.json MUST NOT default unpacked bytes to 0; expected SizeLimitExceeded, got: {err}"
    );

    // 3. Also test corrupt/incomplete `meta.json` missing `uncompressed_bytes`:
    std::fs::write(
        store.layer_meta_path(layer.2),
        br#"{"privileged":false,"has_fallback_whiteouts":false}"#,
    )
    .unwrap();
    assert!(store.read_layer_meta(layer.2).is_none());
    let err2 = tight_puller
        .pull_for_platform(&format!("{addr}/meta/limit:v1"), &Platform::linux_amd64())
        .await
        .unwrap_err();
    assert!(
        matches!(err2.kind(), ErrorKind::SizeLimitExceeded { .. }),
        "corrupt meta.json MUST fail closed on byte limit, got: {err2}"
    );

    // 4. Re-pulling with sufficient budget heals the invalid/legacy cache entry cleanly!
    let healed = puller_ok
        .pull_for_platform(&format!("{addr}/meta/limit:v1"), &Platform::linux_amd64())
        .await
        .unwrap();
    assert_eq!(healed.layer_dirs[0], store.layer_rootfs_dir(layer.2));
    assert_eq!(
        store.read_layer_meta(layer.2).unwrap().uncompressed_bytes,
        original_meta.uncompressed_bytes
    );

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// R10 P2-4: a warm layer never bypasses the caller's per-layer unpack cap
// ============================================================================

#[tokio::test]
async fn warm_layer_is_held_to_the_callers_per_layer_unpacked_cap() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("data.bin", 0o644, 0, 0, &[b'w'; 8 * 1024], &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));

    let mut manifests = HashMap::new();
    manifests.insert(
        "warm/cap:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer.1.as_canonical_string(), layer.0);

    let state = Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    });
    let addr = start_mock_registry(state).await;

    let tmp_root = make_temp_dir("warm-layer-cap");
    let store = ImageStore::open(&tmp_root).unwrap();
    let client_cfg = RegistryConfig::default().with_insecure_registry(addr.to_string());
    let image = format!("{addr}/warm/cap:v1");

    // 1. A default puller warms the 8 KiB unpacked layer.
    ImagePuller::new(
        RegistryClient::new(client_cfg.clone()).unwrap(),
        store.clone(),
    )
    .pull_for_platform(&image, &Platform::linux_amd64())
    .await
    .unwrap();
    let warmed = store.read_layer_meta(layer.2).unwrap().uncompressed_bytes;
    assert!(warmed >= 8 * 1024, "{warmed}");

    // 2. A puller with a 1 KiB per-layer cap (16 KiB image budget) must
    //    reject the warm layer exactly like a cold unpack would.
    let tight = ImagePuller::new(
        RegistryClient::new(client_cfg.clone()).unwrap(),
        store.clone(),
    )
    .with_unpack_options(UnpackOptions {
        max_unpacked_bytes: 1024,
        max_total_unpacked_bytes: 16 * 1024,
        ..UnpackOptions::default()
    });
    let err = tight
        .pull_for_platform(&image, &Platform::linux_amd64())
        .await
        .unwrap_err();
    assert!(
        matches!(err.kind(), ErrorKind::SizeLimitExceeded { limit: 1024, .. }),
        "warm layer bypassed max_unpacked_bytes: {err}"
    );

    // 3. A sufficient per-layer cap still reuses the warm layer.
    let roomy = ImagePuller::new(RegistryClient::new(client_cfg).unwrap(), store.clone())
        .with_unpack_options(UnpackOptions {
            max_unpacked_bytes: 16 * 1024,
            max_total_unpacked_bytes: 16 * 1024,
            ..UnpackOptions::default()
        });
    let ok = roomy
        .pull_for_platform(&image, &Platform::linux_amd64())
        .await
        .unwrap();
    assert_eq!(ok.layer_dirs[0], store.layer_rootfs_dir(layer.2));

    drop(std::fs::remove_dir_all(&tmp_root));
}

// ============================================================================
// P1.8b: the pull reports the credential that ACTUALLY authenticated it
// ============================================================================

/// Basic-auth mock registry serving one image; `accepted` = the exact
/// `Authorization` values it accepts (empty = anonymous pulls allowed).
async fn start_basic_auth_registry(
    repo_tag: &str,
    accepted: Vec<String>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let mut tb = TarBuilder::new();
    tb.add_file_full("hello.txt", 0o644, 0, 0, b"auth-outcome\n", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer.1.as_canonical_string(), layer.0);
    let manifest_key = repo_tag.to_owned();
    let authed = Arc::new(AtomicUsize::new(0));
    let authed_srv = Arc::clone(&authed);
    let blobs = Arc::new(blobs);
    let man_bytes = Arc::new(man_bytes);
    let accepted = Arc::new(accepted);
    let addr = start_http_server(move |req: Request<Incoming>| {
        let blobs = Arc::clone(&blobs);
        let man_bytes = Arc::clone(&man_bytes);
        let accepted = Arc::clone(&accepted);
        let authed = Arc::clone(&authed_srv);
        let manifest_key = manifest_key.clone();
        async move {
            let auth_hdr = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            if !accepted.is_empty() {
                match auth_hdr {
                    Some(h) if accepted.contains(&h) => {
                        authed.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .header(WWW_AUTHENTICATE, r#"Basic realm="mock""#)
                            .body(Full::new(Bytes::from_static(b"unauthorized")))
                            .unwrap();
                    }
                }
            }
            let path = req.uri().path().to_owned();
            if let Some(rest) = path.strip_prefix("/v2/") {
                if let Some((repo, reference)) = rest.split_once("/manifests/") {
                    if format!("{repo}:{reference}") == manifest_key {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                            .body(Full::new(Bytes::from(man_bytes.as_ref().clone())))
                            .unwrap();
                    }
                } else if let Some((_, digest)) = rest.split_once("/blobs/") {
                    if let Some(body) = blobs.get(digest) {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(body.clone())))
                            .unwrap();
                    }
                }
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not found")))
                .unwrap()
        }
    })
    .await;
    (addr, authed)
}

fn basic_header(user: &str, pass: &str) -> String {
    format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{pass}")))
}

fn pod_secret(scope: &str, user: &str, pass: &str) -> AuthStore {
    let b64 = BASE64_STANDARD.encode(format!("{user}:{pass}"));
    AuthStore::from_image_pull_secret_json(
        format!(r#"{{"auths":{{"{scope}":{{"auth":"{b64}"}}}}}}"#).as_bytes(),
    )
    .unwrap()
}

fn bearer_challenge(req: &Request<Incoming>, scope: &str) -> Response<Full<Bytes>> {
    let host = req.headers().get("host").unwrap().to_str().unwrap();
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            WWW_AUTHENTICATE,
            format!(r#"Bearer realm="http://{host}/token",service="test",scope="{scope}""#),
        )
        .body(Full::new(Bytes::from_static(b"challenge")))
        .unwrap()
}

#[tokio::test]
async fn preemptive_bearer_is_pod_scoped_and_refreshes_on_rejection() {
    let tokens = Arc::new(AtomicUsize::new(0));
    let challenges = Arc::new(AtomicUsize::new(0));
    let stale = Arc::new(AtomicBool::new(false));
    let hits = Arc::clone(&tokens);
    let denied = Arc::clone(&challenges);
    let rotated = Arc::clone(&stale);
    let addr = start_http_server(move |req| {
        let hits = Arc::clone(&hits);
        let denied = Arc::clone(&denied);
        let rotated = Arc::clone(&rotated);
        async move {
            let auth = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            let generation = if rotated.load(Ordering::SeqCst) {
                "new"
            } else {
                "old"
            };
            if req.uri().path() == "/token" {
                hits.fetch_add(1, Ordering::SeqCst);
                if auth != Some(basic_header("alice", "pw").as_str()) {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                }
                return Response::new(Full::new(Bytes::from(format!(
                    r#"{{"token":"{generation}","expires_in":300}}"#
                ))));
            }
            if auth == Some(format!("Bearer {generation}").as_str()) {
                return Response::new(Full::new(Bytes::new()));
            }
            denied.fetch_add(1, Ordering::SeqCst);
            bearer_challenge(&req, "repository:org/app:pull")
        }
    })
    .await;
    let registry = addr.to_string();
    let base =
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(&registry)).unwrap();
    let image = ImageReference::parse(&format!("{addr}/org/app:v1")).unwrap();
    let digest = Digest::sha256(b"layer");
    let expected =
        PullAuthOutcome::PodSecret(RegistryCredentials::basic("alice", "pw").cache_fingerprint());
    for _ in 0..2 {
        let pod = base.with_pod_auth(pod_secret(&registry, "alice", "pw"));
        assert_eq!(
            pod.verify_blob_access(&image, digest).await.unwrap(),
            expected
        );
    }
    assert_eq!(
        challenges.load(Ordering::SeqCst),
        1,
        "second pull must skip 401"
    );
    assert_eq!(tokens.load(Ordering::SeqCst), 1);
    stale.store(true, Ordering::SeqCst);
    let alice = base.with_pod_auth(pod_secret(&registry, "alice", "pw"));
    for _ in 0..2 {
        assert_eq!(
            alice.verify_blob_access(&image, digest).await.unwrap(),
            expected
        );
    }
    assert_eq!(challenges.load(Ordering::SeqCst), 2);
    assert_eq!(tokens.load(Ordering::SeqCst), 2);
    let bob = alice.with_pod_auth(pod_secret(&registry, "bob", "wrong"));
    assert!(bob.verify_blob_access(&image, digest).await.is_err());
    assert!(base.verify_blob_access(&image, digest).await.is_err());
    assert_eq!(
        alice.verify_blob_access(&image, digest).await.unwrap(),
        expected
    );
    assert_eq!(challenges.load(Ordering::SeqCst), 4);
    assert_eq!(tokens.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn forbidden_preemptive_bearer_is_evicted_without_retry() {
    check_preemptive_bearer_rejection(StatusCode::FORBIDDEN).await;
}

#[tokio::test]
async fn challenge_less_preemptive_401_rediscovers_bearer_once() {
    check_preemptive_bearer_rejection(StatusCode::UNAUTHORIZED).await;
}

async fn check_preemptive_bearer_rejection(rejection: StatusCode) {
    const MANIFEST: &str = "/v2/org/app/manifests/v1";
    let (_, _, manifest, _) = make_oci_config_and_manifest("amd64", &[]);
    let manifest = Bytes::from(manifest);
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&requests);
    let addr = start_http_server(move |req| {
        let step = seen.fetch_add(1, Ordering::SeqCst);
        let manifest = manifest.clone();
        async move {
            let auth = req
                .headers()
                .get(AUTHORIZATION)
                .map(|v| v.to_str().unwrap());
            match (step, req.uri().path(), auth) {
                (0 | 4, MANIFEST, None) => bearer_challenge(&req, "repository:org/app:pull"),
                (1 | 5, "/token", None) => {
                    let token = if step == 1 { "old" } else { "new" };
                    Response::new(Full::new(Bytes::from(format!(
                        r#"{{"token":"{token}","expires_in":300}}"#
                    ))))
                }
                (3, MANIFEST, Some("Bearer old")) => Response::builder()
                    .status(rejection)
                    .body(Full::new(Bytes::from_static(b"rejected")))
                    .unwrap(),
                (2, MANIFEST, Some("Bearer old")) | (6 | 7, MANIFEST, Some("Bearer new")) => {
                    Response::builder()
                        .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                        .body(Full::new(manifest))
                        .unwrap()
                }
                unexpected => Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::from(format!(
                        "unexpected request: {unexpected:?}"
                    ))))
                    .unwrap(),
            }
        }
    })
    .await;
    let client =
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap();
    let image = ImageReference::parse(&format!("{addr}/org/app:v1")).unwrap();
    client.fetch_manifest(&image, None).await.unwrap();
    assert_eq!(requests.load(Ordering::SeqCst), 3);

    // A 403 must reach the caller. Only a 401 may rediscover in the same call.
    if rejection == StatusCode::FORBIDDEN {
        let err = client.fetch_manifest(&image, None).await.unwrap_err();
        assert!(matches!(
            err.kind(),
            ErrorKind::RegistryStatus { status: 403, .. }
        ));
        assert_eq!(requests.load(Ordering::SeqCst), 4);
    }
    client.fetch_manifest(&image, None).await.unwrap();
    assert_eq!(requests.load(Ordering::SeqCst), 7);
    // The refreshed token must have replaced the stale hint.
    client.fetch_manifest(&image, None).await.unwrap();
    assert_eq!(requests.load(Ordering::SeqCst), 8);
}

#[tokio::test]
async fn preemptive_manifest_token_obeys_blob_scope_and_cross_origin_401() {
    let leaked = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&leaked);
    let cdn = start_http_server(move |req| {
        let observed = Arc::clone(&observed);
        async move {
            if req.headers().contains_key(AUTHORIZATION) {
                observed.store(true, Ordering::SeqCst);
            }
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(WWW_AUTHENTICATE, r#"Basic realm="cdn""#)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;
    let (_, _, manifest, _) = make_oci_config_and_manifest("amd64", &[]);
    let manifest = Bytes::from(manifest);
    let blob_tokens = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&blob_tokens);
    let redirect = Arc::new(AtomicBool::new(false));
    let redirect_now = Arc::clone(&redirect);
    let addr = start_http_server(move |req| {
        let manifest = manifest.clone();
        let hits = Arc::clone(&hits);
        let redirect_now = Arc::clone(&redirect_now);
        async move {
            let auth = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|h| h.to_str().ok());
            if req.uri().path() == "/token" {
                assert_eq!(auth, Some(basic_header("node", "pw").as_str()));
                if req.uri().query().unwrap().contains("scope=blob") {
                    hits.fetch_add(1, Ordering::SeqCst);
                    return Response::new(Full::new(Bytes::from_static(br#"{"token":"blob"}"#)));
                }
                return Response::new(Full::new(Bytes::from_static(br#"{"token":"manifest"}"#)));
            }
            if req.uri().path().contains("/manifests/") {
                if auth != Some("Bearer manifest") {
                    return bearer_challenge(&req, "manifest");
                }
                return Response::builder()
                    .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                    .body(Full::new(manifest))
                    .unwrap();
            }
            if auth != Some("Bearer blob") {
                assert_eq!(auth, Some("Bearer manifest"));
                return bearer_challenge(&req, "blob");
            }
            if redirect_now.load(Ordering::SeqCst) {
                return Response::builder()
                    .status(StatusCode::TEMPORARY_REDIRECT)
                    .header(LOCATION, format!("http://{cdn}/private"))
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            Response::new(Full::new(Bytes::new()))
        }
    })
    .await;
    let cfg = RegistryConfig::default()
        .with_insecure_registry(addr.to_string())
        .with_insecure_registry(cdn.to_string())
        .with_auth_store(pod_secret(&addr.to_string(), "node", "pw"));
    let client = RegistryClient::new(cfg).unwrap();
    let image = ImageReference::parse(&format!("{addr}/org/app:v1")).unwrap();
    let digest = Digest::sha256(b"layer");
    let fp = RegistryCredentials::basic("node", "pw").cache_fingerprint();
    assert_eq!(
        client.fetch_manifest(&image, None).await.unwrap().auth,
        PullAuthOutcome::NodeAuth(fp)
    );
    let pod = client.with_pod_auth(pod_secret(&addr.to_string(), "node", "pw"));
    assert_eq!(
        pod.verify_blob_access(&image, digest).await.unwrap(),
        PullAuthOutcome::PodSecret(fp)
    );
    assert_eq!(blob_tokens.load(Ordering::SeqCst), 1);
    redirect.store(true, Ordering::SeqCst);
    let err = pod.verify_blob_access(&image, digest).await.unwrap_err();
    assert!(err.to_string().contains("cross-origin"), "{err}");
    assert!(!leaked.load(Ordering::SeqCst));
}

#[tokio::test]
async fn concurrent_anonymous_bearer_challenges_share_one_token_exchange() {
    const WORKERS: usize = 8;
    let tokens = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&tokens);
    let barrier = Arc::new(tokio::sync::Barrier::new(WORKERS));
    let addr = start_http_server(move |req| {
        let hits = Arc::clone(&hits);
        let barrier = Arc::clone(&barrier);
        async move {
            if req.uri().path() == "/token" {
                hits.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
                return Response::new(Full::new(Bytes::from_static(br#"{"token":"public"}"#)));
            }
            if req
                .headers()
                .get(AUTHORIZATION)
                .is_some_and(|v| v == "Bearer public")
            {
                return Response::new(Full::new(Bytes::new()));
            }
            barrier.wait().await;
            bearer_challenge(&req, "repository:org/app:pull")
        }
    })
    .await;
    let base =
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap();
    let image = ImageReference::parse(&format!("{addr}/org/app:v1")).unwrap();
    let mut workers = JoinSet::new();
    for i in 0..WORKERS {
        let client = base.with_pod_auth(AuthStore::new());
        let image = image.clone();
        workers.spawn(async move {
            client
                .verify_blob_access(&image, Digest::sha256(&i.to_le_bytes()))
                .await
        });
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(result) = workers.join_next().await {
            assert_eq!(result.unwrap().unwrap(), PullAuthOutcome::Anonymous);
        }
        assert_eq!(
            base.verify_blob_access(&image, Digest::sha256(b"warm"))
                .await
                .unwrap(),
            PullAuthOutcome::Anonymous
        );
    })
    .await
    .unwrap();
    assert_eq!(tokens.load(Ordering::SeqCst), 1);
}

async fn pull_outcome(addr: SocketAddr, cfg: RegistryConfig, label: &str) -> PullAuthOutcome {
    let tmp_root = make_temp_dir(label);
    let puller = ImagePuller::new(
        RegistryClient::new(cfg.with_insecure_registry(addr.to_string())).unwrap(),
        ImageStore::open(&tmp_root).unwrap(),
    );
    let (pulled, outcome) = puller
        .pull_for_platform_with_auth_outcome(
            &format!("{addr}/org/app:v1"),
            &Platform::linux_amd64(),
        )
        .await
        .unwrap();
    assert_eq!(pulled.layer_dirs.len(), 1);
    drop(std::fs::remove_dir_all(&tmp_root));
    outcome
}

#[tokio::test]
async fn more_specific_node_credential_wins_over_broader_pod_secret() {
    let (addr, authed) = start_basic_auth_registry(
        "org/app:v1",
        vec![
            basic_header("node", "node-pw"),
            basic_header("pod", "pod-pw"),
        ],
    )
    .await;
    let node_creds = RegistryCredentials::basic("node", "node-pw");
    let mut node = AuthStore::new();
    node.insert(&format!("{addr}/org/app"), node_creds.clone());
    let cfg = RegistryConfig::default()
        .with_auth_store(node)
        .with_pod_auth(pod_secret(&addr.to_string(), "pod", "pod-pw"));
    let (_, src) = cfg
        .select_credentials(&addr.to_string(), "org/app")
        .unwrap();
    assert_eq!(src, CredentialSource::Node);
    let outcome = pull_outcome(addr, cfg, "auth-node-wins").await;
    assert_eq!(
        outcome,
        PullAuthOutcome::NodeAuth(node_creds.cache_fingerprint()),
        "only the node credential authenticated: the broader pod Secret is never credited"
    );
    assert!(authed.load(Ordering::SeqCst) >= 1);
}

/// Kubelet/agent enable loopback HTTP by default: a private registry on
/// `localhost:<port>` challenges with 401 Basic and the pull succeeds with
/// the configured credentials without listing the authority in
/// `insecure_registries`.
#[tokio::test]
async fn private_pull_over_loopback_http_by_default_retries_with_basic_auth() {
    let (addr, authed) =
        start_basic_auth_registry("org/app:v1", vec![basic_header("user", "pass")]).await;
    let registry = format!("localhost:{}", addr.port());
    let creds = RegistryCredentials::basic("user", "pass");
    let mut store = AuthStore::new();
    store.insert(&registry, creds.clone());
    let cfg = RegistryConfig::default()
        .with_auth_store(store)
        .with_loopback_http_by_default();
    assert!(
        cfg.insecure_registries.is_empty(),
        "loopback HTTP is enabled without an explicit insecure registry"
    );
    let tmp_root = make_temp_dir("loopback-http-default");
    let puller = ImagePuller::new(
        RegistryClient::new(cfg).unwrap(),
        ImageStore::open(&tmp_root).unwrap(),
    );
    let (pulled, outcome) = puller
        .pull_for_platform_with_auth_outcome(
            &format!("{registry}/org/app:v1"),
            &Platform::linux_amd64(),
        )
        .await
        .unwrap();
    assert_eq!(pulled.layer_dirs.len(), 1);
    assert_eq!(
        outcome,
        PullAuthOutcome::NodeAuth(creds.cache_fingerprint())
    );
    assert!(authed.load(Ordering::SeqCst) >= 1);
    drop(std::fs::remove_dir_all(&tmp_root));
}

#[tokio::test]
async fn node_only_private_pull_is_node_auth_never_anonymous() {
    let (addr, _) =
        start_basic_auth_registry("org/app:v1", vec![basic_header("node", "node-pw")]).await;
    let node_creds = RegistryCredentials::basic("node", "node-pw");
    let mut node = AuthStore::new();
    node.insert(&addr.to_string(), node_creds.clone());
    let outcome = pull_outcome(
        addr,
        RegistryConfig::default().with_auth_store(node),
        "auth-node-only",
    )
    .await;
    assert_eq!(
        outcome,
        PullAuthOutcome::NodeAuth(node_creds.cache_fingerprint())
    );
    assert!(
        !outcome.is_anonymous(),
        "a private node-auth pull is never Public"
    );
}

#[tokio::test]
async fn anonymous_pull_never_credits_an_unused_pod_secret() {
    let (addr, authed) = start_basic_auth_registry("org/app:v1", Vec::new()).await;
    let cfg = RegistryConfig::default().with_pod_auth(pod_secret(&addr.to_string(), "pod", "pw"));
    let outcome = pull_outcome(addr, cfg, "auth-anonymous").await;
    assert_eq!(outcome, PullAuthOutcome::Anonymous);
    assert_eq!(
        authed.load(Ordering::SeqCst),
        0,
        "no credential was ever sent"
    );
}

#[tokio::test]
async fn more_specific_pod_secret_is_credited_as_pod_secret() {
    let (addr, _) = start_basic_auth_registry(
        "org/app:v1",
        vec![
            basic_header("node", "node-pw"),
            basic_header("pod", "pod-pw"),
        ],
    )
    .await;
    let mut node = AuthStore::new();
    node.insert(
        &addr.to_string(),
        RegistryCredentials::basic("node", "node-pw"),
    );
    // Exact-scope tie: the pod Secret wins (same as `auth.merge(pod_auth)`).
    let mut tie = AuthStore::new();
    tie.insert(
        &addr.to_string(),
        RegistryCredentials::basic("pod", "pod-pw"),
    );
    let tie_cfg = RegistryConfig::default()
        .with_auth_store(node.clone())
        .with_pod_auth(tie);
    assert_eq!(
        tie_cfg
            .select_credentials(&addr.to_string(), "org/app")
            .map(|(_, s)| s),
        Some(CredentialSource::PodSecret)
    );
    let cfg = RegistryConfig::default()
        .with_auth_store(node)
        .with_pod_auth(pod_secret(&format!("{addr}/org"), "pod", "pod-pw"));
    let outcome = pull_outcome(addr, cfg, "auth-pod-wins").await;
    assert_eq!(
        outcome,
        PullAuthOutcome::PodSecret(RegistryCredentials::basic("pod", "pod-pw").cache_fingerprint())
    );
}

// ============================================================================
// R4 P1-1: provenance covers EVERY request of the pull (manifests, config
// and layer blobs) — and a warm blob cache is never evidence of anonymous
// access
// ============================================================================

/// Mock registry serving one single-layer image whose **manifests are
/// anonymous** while its **blobs** require one of `blob_auth` (`Basic`).
/// Returns `(addr, anonymous blob attempts, authenticated blob requests)`.
async fn start_blob_auth_registry(
    repo_tag: &str,
    blob_auth: Vec<String>,
) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    start_split_auth_registry(repo_tag, Vec::new(), blob_auth).await
}

/// Like [`start_blob_auth_registry`], but the **manifests** also require one
/// of `manifest_auth` (empty = anonymous manifests): models a registry that
/// grants a credential the manifest yet denies it some blobs.
async fn start_split_auth_registry(
    repo_tag: &str,
    manifest_auth: Vec<String>,
    blob_auth: Vec<String>,
) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let mut tb = TarBuilder::new();
    tb.add_file_full("hello.txt", 0o644, 0, 0, b"blob-auth\n", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    blobs.insert(layer.1.as_canonical_string(), layer.0);
    let blobs = Arc::new(blobs);
    let man_bytes = Arc::new(man_bytes);
    let blob_auth = Arc::new(blob_auth);
    let manifest_auth = Arc::new(manifest_auth);
    let anon = Arc::new(AtomicUsize::new(0));
    let authed = Arc::new(AtomicUsize::new(0));
    let (anon_srv, authed_srv) = (Arc::clone(&anon), Arc::clone(&authed));
    let manifest_key = repo_tag.to_owned();
    let addr = start_http_server(move |req: Request<Incoming>| {
        let blobs = Arc::clone(&blobs);
        let man_bytes = Arc::clone(&man_bytes);
        let blob_auth = Arc::clone(&blob_auth);
        let manifest_auth = Arc::clone(&manifest_auth);
        let (anon, authed) = (Arc::clone(&anon_srv), Arc::clone(&authed_srv));
        let manifest_key = manifest_key.clone();
        async move {
            let auth_hdr = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let path = req.uri().path().to_owned();
            if let Some(rest) = path.strip_prefix("/v2/") {
                if let Some((repo, reference)) = rest.split_once("/manifests/") {
                    let manifest_ok = manifest_auth.is_empty()
                        || auth_hdr.as_ref().is_some_and(|h| manifest_auth.contains(h));
                    if !manifest_ok {
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .header(WWW_AUTHENTICATE, r#"Basic realm="manifests""#)
                            .body(Full::new(Bytes::from_static(b"unauthorized")))
                            .unwrap();
                    }
                    if format!("{repo}:{reference}") == manifest_key {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                            .body(Full::new(Bytes::from(man_bytes.as_ref().clone())))
                            .unwrap();
                    }
                } else if let Some((_, digest)) = rest.split_once("/blobs/") {
                    match auth_hdr {
                        Some(h) if blob_auth.contains(&h) => {
                            authed.fetch_add(1, Ordering::SeqCst);
                        }
                        _ if blob_auth.is_empty() => {
                            anon.fetch_add(1, Ordering::SeqCst);
                        }
                        _ => {
                            anon.fetch_add(1, Ordering::SeqCst);
                            return Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(WWW_AUTHENTICATE, r#"Basic realm="blobs""#)
                                .body(Full::new(Bytes::from_static(b"unauthorized")))
                                .unwrap();
                        }
                    }
                    if let Some(body) = blobs.get(digest) {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(body.clone())))
                            .unwrap();
                    }
                }
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not found")))
                .unwrap()
        }
    })
    .await;
    (addr, anon, authed)
}

async fn pull_from_store(
    addr: SocketAddr,
    cfg: RegistryConfig,
    store_root: &Path,
) -> rustkube_oci::Result<PullAuthOutcome> {
    let puller = ImagePuller::new(
        RegistryClient::new(cfg.with_insecure_registry(addr.to_string())).unwrap(),
        ImageStore::open(store_root).unwrap(),
    );
    puller
        .pull_for_platform_with_auth_outcome(
            &format!("{addr}/org/app:v1"),
            &Platform::linux_amd64(),
        )
        .await
        .map(|(_, outcome)| outcome)
}

#[tokio::test]
async fn blob_only_credential_is_aggregated_into_the_pull_outcome() {
    let (addr, _, authed) =
        start_blob_auth_registry("org/app:v1", vec![basic_header("pod", "pod-pw")]).await;
    let root = make_temp_dir("blob-auth-pod");
    let cfg =
        RegistryConfig::default().with_pod_auth(pod_secret(&addr.to_string(), "pod", "pod-pw"));
    let outcome = pull_from_store(addr, cfg, &root).await.unwrap();
    assert_eq!(
        outcome,
        PullAuthOutcome::PodSecret(RegistryCredentials::basic("pod", "pod-pw").cache_fingerprint()),
        "anonymous manifests but Secret-protected blobs: never Anonymous / Public"
    );
    assert_eq!(
        authed.load(Ordering::SeqCst),
        2,
        "config + layer authenticated"
    );
    drop(std::fs::remove_dir_all(&root));
}

#[tokio::test]
async fn pod_secret_outranks_node_credential_and_anonymous() {
    let pod = PullAuthOutcome::PodSecret(RegistryCredentials::basic("p", "x").cache_fingerprint());
    let node = PullAuthOutcome::NodeAuth(RegistryCredentials::basic("n", "x").cache_fingerprint());
    let anon = PullAuthOutcome::Anonymous;
    assert_eq!(anon.strongest(node), node);
    assert_eq!(node.strongest(anon), node);
    assert_eq!(node.strongest(pod), pod);
    assert_eq!(
        pod.strongest(node),
        pod,
        "a later node request never downgrades"
    );
    assert_eq!(pod.strongest(anon), pod);
}

#[tokio::test]
async fn warm_blob_cache_never_turns_a_protected_image_anonymous() {
    let (addr, anon, authed) =
        start_blob_auth_registry("org/app:v1", vec![basic_header("node", "node-pw")]).await;
    let root = make_temp_dir("blob-auth-warm");
    let node_creds = RegistryCredentials::basic("node", "node-pw");
    let mut node = AuthStore::new();
    node.insert(&addr.to_string(), node_creds.clone());
    // 1. A credentialed pull warms the shared content store.
    let first = pull_from_store(
        addr,
        RegistryConfig::default().with_auth_store(node.clone()),
        &root,
    )
    .await
    .unwrap();
    assert_eq!(
        first,
        PullAuthOutcome::NodeAuth(node_creds.cache_fingerprint())
    );
    let fetched = authed.load(Ordering::SeqCst);
    // 2. An anonymous client over the same store: the manifest is anonymous
    //    and every blob is cached — the cached blobs are re-verified and the
    //    registry refuses them: never reported Anonymous.
    let anon_before = anon.load(Ordering::SeqCst);
    let second = pull_from_store(addr, RegistryConfig::default(), &root).await;
    assert!(
        second.is_err(),
        "a warm cache is no evidence of anonymous access: {second:?}"
    );
    assert!(
        anon.load(Ordering::SeqCst) > anon_before,
        "verified on the wire"
    );
    // 3. A credentialed client over the warm store: attributed to the
    //    credential the registry accepted for the cached blobs.
    let third = pull_from_store(addr, RegistryConfig::default().with_auth_store(node), &root)
        .await
        .unwrap();
    assert_eq!(
        third,
        PullAuthOutcome::NodeAuth(node_creds.cache_fingerprint())
    );
    assert!(authed.load(Ordering::SeqCst) > fetched);
    drop(std::fs::remove_dir_all(&root));
}

#[tokio::test]
async fn warm_cache_of_a_public_image_is_verified_and_stays_anonymous() {
    let (addr, anon, _) = start_blob_auth_registry("org/app:v1", Vec::new()).await;
    let root = make_temp_dir("blob-auth-public");
    let first = pull_from_store(addr, RegistryConfig::default(), &root)
        .await
        .unwrap();
    assert_eq!(first, PullAuthOutcome::Anonymous);
    let downloads = anon.load(Ordering::SeqCst);
    assert_eq!(downloads, 2);
    let second = pull_from_store(addr, RegistryConfig::default(), &root)
        .await
        .unwrap();
    assert_eq!(second, PullAuthOutcome::Anonymous);
    assert!(
        anon.load(Ordering::SeqCst) > downloads,
        "cached blobs re-verified anonymously before reporting Anonymous"
    );
    drop(std::fs::remove_dir_all(&root));
}

// ============================================================================
// R5 P1-2: cached blobs are verified for the REQUESTING client even when the
// manifest was fetched with a credential
// ============================================================================

#[tokio::test]
async fn shared_puller_rechecks_private_cached_blobs_for_each_pod() {
    let (addr, anonymous, _) =
        start_blob_auth_registry("org/app:v1", vec![basic_header("reader", "pw")]).await;
    let root = make_temp_dir("pod-shared-blobs");
    let cfg = RegistryConfig::default().with_insecure_registry(addr.to_string());
    let base = ImagePuller::new(
        RegistryClient::new(cfg).unwrap(),
        ImageStore::open(&root).unwrap(),
    );
    let reader = base.with_pod_auth(pod_secret(&addr.to_string(), "reader", "pw"));
    let wrong = base.with_pod_auth(pod_secret(&addr.to_string(), "reader", "wrong"));
    let image = format!("{addr}/org/app:v1");
    let platform = Platform::linux_amd64();
    let (_, auth) = reader
        .pull_for_platform_with_auth_outcome(&image, &platform)
        .await
        .unwrap();
    assert_eq!(
        auth,
        PullAuthOutcome::PodSecret(RegistryCredentials::basic("reader", "pw").cache_fingerprint())
    );
    for puller in [&wrong, &base] {
        let before = anonymous.load(Ordering::SeqCst);
        assert!(
            puller
                .pull_for_platform_with_auth_outcome(&image, &platform)
                .await
                .is_err()
        );
        assert!(anonymous.load(Ordering::SeqCst) > before);
    }
    drop(std::fs::remove_dir_all(&root));
}

#[tokio::test]
async fn layer_warmed_by_pod_secret_is_reverified_for_a_credentialed_node_pull() {
    // The node credential may read the manifest but NOT the blobs; only the
    // pod Secret may read the blobs.
    let node_hdr = basic_header("node", "node-pw");
    let pod_hdr = basic_header("pod", "pod-pw");
    let (addr, anon, authed) = start_split_auth_registry(
        "org/app:v1",
        vec![node_hdr.clone(), pod_hdr.clone()],
        vec![pod_hdr],
    )
    .await;
    let root = make_temp_dir("blob-auth-split");
    let node_creds = RegistryCredentials::basic("node", "node-pw");
    let mut node = AuthStore::new();
    node.insert(&addr.to_string(), node_creds.clone());

    // Cold store, node credential only: the blob download is denied.
    let cold = pull_from_store(
        addr,
        RegistryConfig::default().with_auth_store(node.clone()),
        &root,
    )
    .await;
    assert!(
        cold.is_err(),
        "node credential cannot read the layer: {cold:?}"
    );

    // 1. A pod Secret (exact-scope tie: the Secret wins) warms every blob.
    let warm = pull_from_store(
        addr,
        RegistryConfig::default()
            .with_auth_store(node.clone())
            .with_pod_auth(pod_secret(&addr.to_string(), "pod", "pod-pw")),
        &root,
    )
    .await
    .unwrap();
    assert_eq!(
        warm,
        PullAuthOutcome::PodSecret(RegistryCredentials::basic("pod", "pod-pw").cache_fingerprint())
    );

    // 2. Node credential over the WARM store: the manifest is authenticated
    //    with the node credential, yet every cached blob is still checked
    //    on the wire with the node credential — and refused.
    let refused_before = anon.load(Ordering::SeqCst);
    let authed_before = authed.load(Ordering::SeqCst);
    let second =
        pull_from_store(addr, RegistryConfig::default().with_auth_store(node), &root).await;
    assert!(
        second.is_err(),
        "a warm layer never grants node-credential provenance: {second:?}"
    );
    assert!(
        anon.load(Ordering::SeqCst) > refused_before,
        "the cached blob was re-checked on the wire for the node credential"
    );
    assert_eq!(
        authed.load(Ordering::SeqCst),
        authed_before,
        "the node credential was never accepted for a blob"
    );
    drop(std::fs::remove_dir_all(&root));
}

// ============================================================================
// R7 P1-1: layer cache reuse requires a VERIFIED `blob_digest -> diff_id`
// association; an inconsistent image fails identically on warm and cold nodes
// ============================================================================

fn mock_state(
    manifests: HashMap<String, (String, Vec<u8>)>,
    blobs: HashMap<String, Vec<u8>>,
) -> Arc<MockRegistryState> {
    Arc::new(MockRegistryState {
        manifests,
        blobs,
        require_bearer_token: None,
        expected_basic_user_pass: None,
        auth_realm: None,
        cdn_base_url: None,
        delay: Duration::ZERO,
        fail_next_manifest: AtomicBool::new(false),
        manifest_requests: AtomicUsize::new(0),
        blob_requests: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
    })
}

#[tokio::test]
async fn warm_diff_id_is_never_reused_for_an_unverified_blob_pairing() {
    // Image A: blob B1 decompresses to diff_id X (consistent).
    let mut tb = TarBuilder::new();
    tb.add_file_full("a.txt", 0o644, 0, 0, b"layer-from-B1", &[]);
    let (gz1, b1, x) = tb.finish_gz();
    // Image B: blob B2 decompresses to Y, but its config claims diff_id X.
    let mut tb = TarBuilder::new();
    tb.add_file_full("evil.txt", 0o644, 0, 0, b"layer-from-B2", &[]);
    let (gz2, b2, y) = tb.finish_gz();
    assert_ne!(x, y);

    let (cfg_a, cfg_a_d, man_a, _) = make_oci_config_and_manifest("amd64", &[(gz1.clone(), b1, x)]);
    let (cfg_b, cfg_b_d, man_b, _) = make_oci_config_and_manifest("amd64", &[(gz2.clone(), b2, x)]);

    let mut manifests = HashMap::new();
    manifests.insert(
        "link/a:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_a),
    );
    manifests.insert(
        "link/b:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_b),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_a_d.as_canonical_string(), cfg_a);
    blobs.insert(cfg_b_d.as_canonical_string(), cfg_b);
    blobs.insert(b1.as_canonical_string(), gz1.clone());
    blobs.insert(b2.as_canonical_string(), gz2.clone());
    let addr = start_mock_registry(mock_state(manifests, blobs)).await;

    // Cold node: image B fails with a diff_id mismatch.
    let cold_root = make_temp_dir("link-cold");
    let cold = ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        ImageStore::open(&cold_root).unwrap(),
    );
    let cold_err = cold
        .pull_for_platform(&format!("{addr}/link/b:v1"), &Platform::linux_amd64())
        .await
        .unwrap_err();
    assert!(
        matches!(cold_err.kind(), ErrorKind::DigestMismatch { .. }),
        "cold node: {cold_err}"
    );

    // Warm node: image A warms X from B1 and records the verified link.
    let warm_root = make_temp_dir("link-warm");
    let store = ImageStore::open(&warm_root).unwrap();
    let warm = ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        store.clone(),
    );
    warm.pull_for_platform(&format!("{addr}/link/a:v1"), &Platform::linux_amd64())
        .await
        .unwrap();
    assert!(store.has_layer(x));
    assert_eq!(store.read_blob_diff_link(b1), Some(x));
    assert!(
        store
            .cached_layer_for_blob(&gz_desc(b1, x, &gz1), false)
            .is_some()
    );
    assert!(
        store
            .cached_layer_for_blob(&gz_desc(b2, x, &gz2), false)
            .is_none(),
        "no verified B2 -> X association"
    );

    // Image B on the warm node: must NOT reuse X — B2 is downloaded,
    // decompressed and rejected exactly like on the cold node.
    let warm_err = warm
        .pull_for_platform(&format!("{addr}/link/b:v1"), &Platform::linux_amd64())
        .await
        .unwrap_err();
    assert!(
        matches!(warm_err.kind(), ErrorKind::DigestMismatch { .. }),
        "warm node must fail like the cold node: {warm_err}"
    );
    assert_eq!(
        store.read_blob_diff_link(b2),
        None,
        "a failed verification never records an association"
    );
    assert_eq!(store.read_blob_diff_link(b1), Some(x), "A's link intact");

    // A link mapping B2 to a DIFFERENT diff_id is also a cache miss for X.
    store.write_blob_diff_link(&gz_desc(b2, y, &gz2)).unwrap();
    assert!(
        store
            .cached_layer_for_blob(&gz_desc(b2, x, &gz2), false)
            .is_none()
    );
    let again = warm
        .pull_for_platform(&format!("{addr}/link/b:v1"), &Platform::linux_amd64())
        .await
        .unwrap_err();
    assert!(matches!(again.kind(), ErrorKind::DigestMismatch { .. }));

    // Image A still pulls from the warm cache.
    warm.pull_for_platform(&format!("{addr}/link/a:v1"), &Platform::linux_amd64())
        .await
        .unwrap();

    drop(std::fs::remove_dir_all(&cold_root));
    drop(std::fs::remove_dir_all(&warm_root));
}

fn gz_desc(blob_digest: Digest, diff_id: Digest, gz: &[u8]) -> VerifiedLayerDescriptor {
    VerifiedLayerDescriptor {
        blob_digest,
        diff_id,
        compression: LayerCompression::Gzip,
        compressed_size: gz.len() as u64,
    }
}

/// Manifest over an existing config with explicit per-layer
/// `(media_type, digest, size)` descriptors.
fn manifest_with_layers(
    config_bytes: &[u8],
    config_digest: Digest,
    layers: &[(&str, Digest, u64)],
) -> Vec<u8> {
    let descs: Vec<String> = layers
        .iter()
        .map(|(mt, d, sz)| format!(r#"{{"mediaType":"{mt}","digest":"{d}","size":{sz}}}"#))
        .collect();
    format!(
        r#"{{"schemaVersion":2,"mediaType":"{MEDIA_TYPE_OCI_MANIFEST_V1}","config":{{"mediaType":"{MEDIA_TYPE_OCI_CONFIG_V1}","digest":"{config_digest}","size":{}}},"layers":[{}]}}"#,
        config_bytes.len(),
        descs.join(",")
    )
    .into_bytes()
}

fn puller_for(addr: SocketAddr, store: ImageStore) -> ImagePuller {
    ImagePuller::new(
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap(),
        store,
    )
}

/// R8 [P1-1]: a stored image record without verified layer descriptors
/// (legacy, pre-R8) — or one whose descriptor no longer matches its
/// `blob_diff_links` entry or unpacked `diff_id` dir — is a cache miss on
/// `load_image()` and forces a fresh, verifying pull.
#[tokio::test]
async fn r8_legacy_image_record_without_verified_layers_is_a_cache_miss() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("a.txt", 0o644, 0, 0, b"legacy-layer", &[]);
    let (gz, b, x) = tb.finish_gz();
    let (cfg, cfg_d, man, _) = make_oci_config_and_manifest("amd64", &[(gz.clone(), b, x)]);
    let mut manifests = HashMap::new();
    manifests.insert(
        "legacy/a:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_d.as_canonical_string(), cfg);
    blobs.insert(b.as_canonical_string(), gz.clone());
    let addr = start_mock_registry(mock_state(manifests, blobs)).await;

    let root = make_temp_dir("r8-legacy");
    let store = ImageStore::open(&root).unwrap();
    let puller = puller_for(addr, store.clone());
    let image = format!("{addr}/legacy/a:v1");
    let platform = Platform::linux_amd64();
    let reference = ImageReference::parse(&image).unwrap();
    puller.pull_for_platform(&image, &platform).await.unwrap();

    // A fresh pull persists the verified descriptor on the record + link.
    let rec_path = store.manifest_record_path(&platform_record_key(&reference, &platform));
    let rec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rec_path).unwrap()).unwrap();
    assert_eq!(rec["record_version"], MANIFEST_RECORD_VERSION);
    assert_eq!(rec["verified_layers"].as_array().unwrap().len(), 1);
    assert_eq!(store.read_verified_layer(b), Some(gz_desc(b, x, &gz)));
    assert!(store.load_image(&reference, &platform).unwrap().is_some());

    // (a) Legacy record shape (no version, no verified layers) ⇒ miss.
    let mut legacy = rec.clone();
    legacy.as_object_mut().unwrap().remove("record_version");
    legacy.as_object_mut().unwrap().remove("verified_layers");
    std::fs::write(&rec_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(
        store.load_image(&reference, &platform).unwrap().is_none(),
        "legacy record without verified layer descriptors must not load"
    );
    // A current-version record whose descriptor list is missing ⇒ miss.
    let mut emptied = rec.clone();
    emptied["verified_layers"] = serde_json::json!([]);
    std::fs::write(&rec_path, serde_json::to_vec(&emptied).unwrap()).unwrap();
    assert!(store.load_image(&reference, &platform).unwrap().is_none());

    // Fresh pull heals the record.
    puller.pull_for_platform(&image, &platform).await.unwrap();
    assert!(store.load_image(&reference, &platform).unwrap().is_some());

    // (b) Legacy plain-text link (pre-R8 format) ⇒ unverified ⇒ miss.
    let link = store.blob_diff_link_path(b);
    std::fs::write(&link, x.as_canonical_string()).unwrap();
    assert_eq!(store.read_verified_layer(b), None);
    assert!(store.load_image(&reference, &platform).unwrap().is_none());

    // (c) Link disagreeing with the persisted descriptor (compression) ⇒ miss.
    let mut wrong = gz_desc(b, x, &gz);
    wrong.compression = LayerCompression::Zstd;
    store.write_blob_diff_link(&wrong).unwrap();
    assert!(store.load_image(&reference, &platform).unwrap().is_none());
    // ... (compressed size) ⇒ miss.
    let mut wrong = gz_desc(b, x, &gz);
    wrong.compressed_size += 1;
    store.write_blob_diff_link(&wrong).unwrap();
    assert!(store.load_image(&reference, &platform).unwrap().is_none());

    // (d) Missing link entirely ⇒ miss; fresh pull re-verifies & heals.
    std::fs::remove_file(&link).unwrap();
    assert!(store.load_image(&reference, &platform).unwrap().is_none());
    puller.pull_for_platform(&image, &platform).await.unwrap();
    assert_eq!(store.read_verified_layer(b), Some(gz_desc(b, x, &gz)));
    assert!(store.load_image(&reference, &platform).unwrap().is_some());

    // (e) Unpacked diff_id dir gone ⇒ miss.
    std::fs::remove_dir_all(store.layer_dir(x)).unwrap();
    assert!(store.load_image(&reference, &platform).unwrap().is_none());

    drop(std::fs::remove_dir_all(&root));
}

/// R8 [P2-5]: a second manifest referencing an already-verified gzip blob
/// with the wrong compression (zstd media type) or the wrong compressed size
/// is rejected on a warm node exactly as on a cold node, and never rewrites
/// the verified link; concurrent pulls of the consistent and inconsistent
/// manifests never share an in-flight verification.
#[tokio::test]
async fn r8_warm_pull_checks_compression_and_compressed_size() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("a.txt", 0o644, 0, 0, b"warm-gzip-layer", &[]);
    let (gz, b, x) = tb.finish_gz();
    let (cfg, cfg_d, man_ok, _) = make_oci_config_and_manifest("amd64", &[(gz.clone(), b, x)]);
    let size = gz.len() as u64;
    let man_zstd = manifest_with_layers(&cfg, cfg_d, &[(MEDIA_TYPE_OCI_LAYER_TAR_ZSTD, b, size)]);
    let man_big =
        manifest_with_layers(&cfg, cfg_d, &[(MEDIA_TYPE_OCI_LAYER_TAR_GZIP, b, size + 1)]);
    let man_small =
        manifest_with_layers(&cfg, cfg_d, &[(MEDIA_TYPE_OCI_LAYER_TAR_GZIP, b, size - 1)]);

    let mut manifests = HashMap::new();
    for (name, m) in [
        ("cmp/ok:v1", man_ok),
        ("cmp/zstd:v1", man_zstd),
        ("cmp/big:v1", man_big),
        ("cmp/small:v1", man_small),
    ] {
        manifests.insert(name.to_owned(), (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), m));
    }
    let mut blobs = HashMap::new();
    blobs.insert(cfg_d.as_canonical_string(), cfg);
    blobs.insert(b.as_canonical_string(), gz.clone());
    let addr = start_mock_registry(mock_state(manifests, blobs)).await;
    let platform = Platform::linux_amd64();

    let warm_root = make_temp_dir("r8-cmp-warm");
    let store = ImageStore::open(&warm_root).unwrap();
    let warm = puller_for(addr, store.clone());
    warm.pull_for_platform(&format!("{addr}/cmp/ok:v1"), &platform)
        .await
        .unwrap();
    assert_eq!(store.read_verified_layer(b), Some(gz_desc(b, x, &gz)));

    for bad in ["cmp/zstd:v1", "cmp/big:v1", "cmp/small:v1"] {
        let cold_root = make_temp_dir("r8-cmp-cold");
        let cold = puller_for(addr, ImageStore::open(&cold_root).unwrap());
        let cold_err = cold
            .pull_for_platform(&format!("{addr}/{bad}"), &platform)
            .await
            .expect_err("cold node must reject the inconsistent manifest");
        let warm_err = warm
            .pull_for_platform(&format!("{addr}/{bad}"), &platform)
            .await
            .expect_err("warm node must reject it exactly like the cold node");
        assert_eq!(
            std::mem::discriminant(cold_err.kind()),
            std::mem::discriminant(warm_err.kind()),
            "{bad}: cold={cold_err} warm={warm_err}"
        );
        assert_eq!(
            store.read_verified_layer(b),
            Some(gz_desc(b, x, &gz)),
            "{bad}: a failed verification never rewrites the verified link"
        );
        let bad_ref = ImageReference::parse(&format!("{addr}/{bad}")).unwrap();
        assert!(store.load_image(&bad_ref, &platform).unwrap().is_none());
        drop(std::fs::remove_dir_all(&cold_root));
    }

    // In-flight dedup is keyed by the whole descriptor: racing the good and
    // zstd manifests on a cold node never lets the zstd pull inherit the
    // gzip verification (nor vice versa).
    for _ in 0..4 {
        let root = make_temp_dir("r8-cmp-race");
        let p = puller_for(addr, ImageStore::open(&root).unwrap());
        let ok_ref = format!("{addr}/cmp/ok:v1");
        let zstd_ref = format!("{addr}/cmp/zstd:v1");
        let (ok, bad) = tokio::join!(
            p.pull_for_platform(&ok_ref, &platform),
            p.pull_for_platform(&zstd_ref, &platform),
        );
        ok.expect("consistent manifest pulls");
        bad.expect_err("zstd-labelled gzip blob is rejected even when racing");
        drop(std::fs::remove_dir_all(&root));
    }

    // The warm node still serves the consistent image.
    warm.pull_for_platform(&format!("{addr}/cmp/ok:v1"), &platform)
        .await
        .unwrap();
    drop(std::fs::remove_dir_all(&warm_root));
}

/// Two manifests sharing a gzip layer (same digest + diff_id) whose layer
/// descriptors declare `size` and `size + delta`.
async fn shared_layer_size_fixture(
    label: &str,
    delta: i64,
) -> (SocketAddr, Digest, Digest, Vec<u8>, String, String) {
    let mut tb = TarBuilder::new();
    tb.add_file_full("a.txt", 0o644, 0, 0, label.as_bytes(), &[]);
    let (gz, b, x) = tb.finish_gz();
    let (cfg, cfg_d, man_ok, _) = make_oci_config_and_manifest("amd64", &[(gz.clone(), b, x)]);
    let wrong = (gz.len() as u64).checked_add_signed(delta).unwrap();
    let man_wrong = manifest_with_layers(&cfg, cfg_d, &[(MEDIA_TYPE_OCI_LAYER_TAR_GZIP, b, wrong)]);
    let mut manifests = HashMap::new();
    manifests.insert(
        "sz/ok:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_ok),
    );
    manifests.insert(
        "sz/wrong:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_wrong),
    );
    let mut blobs = HashMap::new();
    blobs.insert(cfg_d.as_canonical_string(), cfg);
    blobs.insert(b.as_canonical_string(), gz.clone());
    let mut state = mock_state(manifests, blobs);
    // Widen the window in which both pulls are in flight together.
    Arc::get_mut(&mut state).unwrap().delay = Duration::from_millis(20);
    let addr = start_mock_registry(state).await;
    (
        addr,
        b,
        x,
        gz,
        format!("{addr}/sz/ok:v1"),
        format!("{addr}/sz/wrong:v1"),
    )
}

/// R9 [P1-1]: concurrent pulls through ONE `ImagePuller` sharing a layer
/// digest + diff_id but declaring different compressed `size`s: whichever
/// leads, the inconsistent descriptor is rejected and is NEVER persisted as
/// the verified `blob_diff_links` record; the consistent one always pulls.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_concurrent_pulls_never_persist_a_wrong_compressed_size() {
    for delta in [1_i64, -1] {
        let (addr, b, x, gz, ok_ref, wrong_ref) =
            shared_layer_size_fixture(&format!("r9-size-race{delta}"), delta).await;
        let platform = Platform::linux_amd64();
        for round in 0..6 {
            let root = make_temp_dir("r9-size-race");
            let store = ImageStore::open(&root).unwrap();
            let p = puller_for(addr, store.clone());
            let (ok, bad) = if round % 2 == 0 {
                tokio::join!(
                    p.pull_for_platform(&ok_ref, &platform),
                    p.pull_for_platform(&wrong_ref, &platform),
                )
            } else {
                let (bad, ok) = tokio::join!(
                    p.pull_for_platform(&wrong_ref, &platform),
                    p.pull_for_platform(&ok_ref, &platform),
                );
                (ok, bad)
            };
            ok.unwrap_or_else(|e| panic!("delta {delta} round {round}: consistent pull: {e}"));
            let err = bad.expect_err("a descriptor with the wrong size is rejected");
            assert!(
                matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }),
                "delta {delta} round {round}: {err}"
            );
            assert_eq!(
                store.read_verified_layer(b),
                Some(gz_desc(b, x, &gz)),
                "delta {delta} round {round}: only the true size is ever recorded"
            );
            let bad_ref = ImageReference::parse(&wrong_ref).unwrap();
            assert!(store.load_image(&bad_ref, &platform).unwrap().is_none());

            // Sequential (warm blob, no verified layer for the wrong size).
            let again = p.pull_for_platform(&wrong_ref, &platform).await;
            assert!(again.is_err(), "warm: wrong size still rejected");
            assert_eq!(store.read_verified_layer(b), Some(gz_desc(b, x, &gz)));
            drop(std::fs::remove_dir_all(&root));
        }
    }
}

/// R9 [P2-4]: `max_layer_bytes` is enforced on the warm verified-layer fast
/// path exactly like on a cold pull.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_warm_layer_pull_enforces_max_layer_bytes() {
    let (addr, b, x, gz, ok_ref, _) = shared_layer_size_fixture("r9-max-layer", 1).await;
    let platform = Platform::linux_amd64();
    let root = make_temp_dir("r9-max-warm");
    let store = ImageStore::open(&root).unwrap();
    puller_for(addr, store.clone())
        .pull_for_platform(&ok_ref, &platform)
        .await
        .unwrap();
    assert_eq!(store.read_verified_layer(b), Some(gz_desc(b, x, &gz)));

    let limited = |s: ImageStore, max: u64| {
        let mut cfg = RegistryConfig::default().with_insecure_registry(addr.to_string());
        cfg.max_layer_bytes = max;
        ImagePuller::new(RegistryClient::new(cfg).unwrap(), s)
    };
    let too_small = gz.len() as u64 - 1;

    let cold_root = make_temp_dir("r9-max-cold");
    let cold_err = limited(ImageStore::open(&cold_root).unwrap(), too_small)
        .pull_for_platform(&ok_ref, &platform)
        .await
        .expect_err("cold pull over max_layer_bytes fails");
    let warm_err = limited(store.clone(), too_small)
        .pull_for_platform(&ok_ref, &platform)
        .await
        .expect_err("warm pull over max_layer_bytes fails like the cold pull");
    for err in [&cold_err, &warm_err] {
        assert!(
            matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }),
            "{err}"
        );
    }
    // A limit that fits still serves the warm layer.
    limited(store, gz.len() as u64)
        .pull_for_platform(&ok_ref, &platform)
        .await
        .unwrap();
    drop(std::fs::remove_dir_all(&root));
    drop(std::fs::remove_dir_all(&cold_root));
}

/// R9 [P2-3]: a cached blob reused WITHOUT a matching verified descriptor
/// (legacy migration) is re-hashed: same length and same decompressed bytes
/// (gzip header `MTIME` rewritten) is not enough — the tampered blob is
/// re-downloaded and only bytes hashing to the blob digest get a v2 link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_cached_blob_without_verified_descriptor_is_rehashed() {
    let (addr, b, x, gz, ok_ref, _) = shared_layer_size_fixture("r9-rehash", 1).await;
    let platform = Platform::linux_amd64();
    let root = make_temp_dir("r9-rehash");
    let store = ImageStore::open(&root).unwrap();
    let p = puller_for(addr, store.clone());
    p.pull_for_platform(&ok_ref, &platform).await.unwrap();

    // Legacy migration state: plain-text (pre-v2) link + a tampered blob of
    // identical length whose gzip MTIME differs (decompresses identically).
    let link = store.blob_diff_link_path(b);
    std::fs::write(&link, x.as_canonical_string()).unwrap();
    assert_eq!(store.read_verified_layer(b), None);
    let mut tampered = gz.clone();
    tampered[4] ^= 0x5a;
    assert_eq!(tampered.len(), gz.len());
    assert_ne!(Digest::sha256(&tampered), b);
    let blob_path = store.blob_path(b);
    let mut perms = std::fs::metadata(&blob_path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(&blob_path, perms).unwrap();
    std::fs::write(&blob_path, &tampered).unwrap();

    p.pull_for_platform(&ok_ref, &platform).await.unwrap();
    assert_eq!(
        Digest::sha256(&std::fs::read(&blob_path).unwrap()),
        b,
        "the tampered cached blob was re-downloaded"
    );
    assert_eq!(store.read_verified_layer(b), Some(gz_desc(b, x, &gz)));
    drop(std::fs::remove_dir_all(&root));
}

// ============================================================================
// R10: verified-link versioning, corrupt cached blobs, per-budget unpack flights
// ============================================================================

/// Makes a read-only content-store blob writable (test tampering only).
fn make_writable(path: &Path) {
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(path, perms).unwrap();
}

/// R9 [P1-2]: a `blob_diff_links` record written before R9's strict size +
/// digest verification (R8 format: no `version`) is NEVER a verified
/// association — even one recording `size - 1` bytes for a `size`-byte
/// blob: a warm pull of the `size - 1` descriptor re-verifies the blob and
/// is rejected exactly like on a cold node. A current-format link whose
/// size disagrees with the blob still present in the store is a miss too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r10_pre_r9_verified_link_is_never_trusted() {
    assert_eq!(rustkube_oci::BLOB_DIFF_LINK_VERSION, 3);
    assert_eq!(MANIFEST_RECORD_VERSION, 3);
    let (addr, b, x, gz, ok_ref, short_ref) = shared_layer_size_fixture("r10-r8-link", -1).await;
    let platform = Platform::linux_amd64();
    let size = gz.len() as u64;
    let root = make_temp_dir("r10-r8-link");
    let store = ImageStore::open(&root).unwrap();
    let p = puller_for(addr, store.clone());
    p.pull_for_platform(&ok_ref, &platform).await.unwrap();
    let link = store.blob_diff_link_path(b);
    let current: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&link).unwrap()).unwrap();
    assert_eq!(current["version"], 3, "{current}");

    // R8-era link: same JSON body minus `version`, recording `size - 1`.
    let mut r8 = current.clone();
    r8.as_object_mut().unwrap().remove("version");
    r8["compressed_size"] = serde_json::json!(size - 1);
    std::fs::write(&link, serde_json::to_vec(&r8).unwrap()).unwrap();
    assert_eq!(
        store.read_verified_layer(b),
        None,
        "pre-v3 link is unverified"
    );
    let short = VerifiedLayerDescriptor {
        compressed_size: size - 1,
        ..gz_desc(b, x, &gz)
    };
    assert!(store.cached_layer_for_blob(&short, false).is_none());
    let err = p
        .pull_for_platform(&short_ref, &platform)
        .await
        .expect_err("the size-1 descriptor is re-verified and rejected");
    assert!(
        matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }),
        "{err}"
    );
    let short_image = ImageReference::parse(&short_ref).unwrap();
    assert!(store.load_image(&short_image, &platform).unwrap().is_none());

    // Even the R8 link with the TRUE size is re-verified (never trusted).
    let mut r8_true = current.clone();
    r8_true.as_object_mut().unwrap().remove("version");
    std::fs::write(&link, serde_json::to_vec(&r8_true).unwrap()).unwrap();
    assert_eq!(store.read_verified_layer(b), None);
    let ok_image = ImageReference::parse(&ok_ref).unwrap();
    assert!(store.load_image(&ok_image, &platform).unwrap().is_none());
    p.pull_for_platform(&ok_ref, &platform).await.unwrap();
    assert_eq!(store.read_verified_layer(b), Some(gz_desc(b, x, &gz)));
    assert!(store.load_image(&ok_image, &platform).unwrap().is_some());

    // A current-format link recording `size - 1` while the `size`-byte blob
    // is present in the store: the warm hit checks the blob's true length.
    store.write_blob_diff_link(&short).unwrap();
    assert_eq!(store.read_verified_layer(b), Some(short));
    assert!(
        store.cached_layer_for_blob(&short, false).is_none(),
        "blob length disagrees with the link"
    );
    let err = p
        .pull_for_platform(&short_ref, &platform)
        .await
        .expect_err("still rejected on the warm node");
    assert!(
        matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }),
        "{err}"
    );
    drop(std::fs::remove_dir_all(&root));
}

/// R9 [P2-5]: a cached blob one byte short (or one byte long) of its
/// descriptor, with no matching verified link and a healthy registry, is a
/// corrupt local cache entry — re-downloaded — never a terminal
/// `SizeLimitExceeded` on every retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r10_truncated_cached_blob_is_redownloaded() {
    let (addr, b, x, gz, ok_ref, _) = shared_layer_size_fixture("r10-truncated", 1).await;
    let platform = Platform::linux_amd64();
    for (label, tamper) in [
        ("truncated", gz.get(..gz.len() - 1).unwrap().to_vec()),
        ("oversized", [gz.as_slice(), &b"\0"[..]].concat()),
    ] {
        let root = make_temp_dir("r10-truncated");
        let store = ImageStore::open(&root).unwrap();
        let p = puller_for(addr, store.clone());
        p.pull_for_platform(&ok_ref, &platform).await.unwrap();
        std::fs::remove_file(store.blob_diff_link_path(b)).unwrap();
        let blob_path = store.blob_path(b);
        make_writable(&blob_path);
        std::fs::write(&blob_path, &tamper).unwrap();
        assert_eq!(
            store
                .verify_cached_blob(b, Some(gz.len() as u64), u64::MAX)
                .unwrap(),
            None,
            "{label}: a corrupt local copy is a miss"
        );

        p.pull_for_platform(&ok_ref, &platform)
            .await
            .unwrap_or_else(|e| panic!("{label}: pull recovers by re-downloading: {e}"));
        assert_eq!(
            std::fs::read(&blob_path).unwrap(),
            gz,
            "{label}: the corrupt cached blob was replaced"
        );
        assert_eq!(store.read_verified_layer(b), Some(gz_desc(b, x, &gz)));
        drop(std::fs::remove_dir_all(&root));
    }
}

/// R9 [P2-6]: two concurrent pulls through ONE `ImagePuller` share a layer
/// (~8 KiB unpacked). Pull 1 reaches it with only ~half of it left in its
/// image budget, Pull 2 with its whole budget: Pull 1 fails, and Pull 2
/// ALWAYS succeeds — it never shares (nor inherits the failure of) a flight
/// capped by Pull 1's budget, whoever leads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_layer_flight_never_shares_another_pulls_budget() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("pad.bin", 0o644, 0, 0, &[b'p'; 8 * 1024], &[]);
    let pad = tb.finish_gz();
    let mut tb = TarBuilder::new();
    tb.add_file_full("shared.bin", 0o644, 0, 0, &[b's'; 7 * 1024], &[]);
    let shared = tb.finish_gz();

    let mut manifests = HashMap::new();
    let mut blobs = HashMap::new();
    for (name, layers) in [
        ("bud/pad:v1", vec![pad.clone()]),
        ("bud/shared:v1", vec![shared.clone()]),
        ("bud/one:v1", vec![pad.clone(), shared.clone()]),
    ] {
        let (cfg, cfg_d, man, _) = make_oci_config_and_manifest("amd64", &layers);
        manifests.insert(
            name.to_owned(),
            (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man),
        );
        blobs.insert(cfg_d.as_canonical_string(), cfg);
    }
    blobs.insert(pad.1.as_canonical_string(), pad.0.clone());
    blobs.insert(shared.1.as_canonical_string(), shared.0.clone());
    let mut state = mock_state(manifests, blobs);
    Arc::get_mut(&mut state).unwrap().delay = Duration::from_millis(20);
    let addr = start_mock_registry(state).await;
    let platform = Platform::linux_amd64();
    let (pad_ref, shared_ref, one_ref) = (
        format!("{addr}/bud/pad:v1"),
        format!("{addr}/bud/shared:v1"),
        format!("{addr}/bud/one:v1"),
    );

    // Measure the true unpacked sizes.
    let probe_root = make_temp_dir("r10-budget-probe");
    let probe = ImageStore::open(&probe_root).unwrap();
    let pp = puller_for(addr, probe.clone());
    pp.pull_for_platform(&pad_ref, &platform).await.unwrap();
    pp.pull_for_platform(&shared_ref, &platform).await.unwrap();
    let pad_bytes = probe.read_layer_meta(pad.2).unwrap().uncompressed_bytes;
    let shared_bytes = probe.read_layer_meta(shared.2).unwrap().uncompressed_bytes;
    assert!(shared_bytes >= 7 * 1024 && pad_bytes >= shared_bytes / 2);
    drop(std::fs::remove_dir_all(&probe_root));

    // Pull 1 reaches the shared layer with `shared_bytes / 2` left; Pull 2
    // with `pad_bytes + shared_bytes / 2 >= shared_bytes`.
    let budget = pad_bytes + shared_bytes / 2;
    let opts = UnpackOptions {
        max_total_unpacked_bytes: budget,
        ..UnpackOptions::default()
    };
    for round in 0..8 {
        let root = make_temp_dir("r10-budget");
        let store = ImageStore::open(&root).unwrap();
        let p = puller_for(addr, store.clone()).with_unpack_options(opts.clone());
        // Warm Pull 1's first layer so both pulls hit the shared layer's
        // download (and unpack) together.
        p.pull_for_platform(&pad_ref, &platform).await.unwrap();
        let (one, two) = if round % 2 == 0 {
            tokio::join!(
                p.pull_for_platform(&one_ref, &platform),
                p.pull_for_platform(&shared_ref, &platform),
            )
        } else {
            let (two, one) = tokio::join!(
                p.pull_for_platform(&shared_ref, &platform),
                p.pull_for_platform(&one_ref, &platform),
            );
            (one, two)
        };
        two.unwrap_or_else(|e| panic!("round {round}: Pull 2 (full budget) must succeed: {e}"));
        let err = one.expect_err("Pull 1 exceeds its remaining image budget");
        assert!(
            matches!(err.kind(), ErrorKind::SizeLimitExceeded { .. }),
            "round {round}: {err}"
        );
        assert!(store.has_layer(shared.2), "round {round}");
        drop(std::fs::remove_dir_all(&root));
    }
}

// ============================================================================
// Performance & Resilience: Keep-alive pooling, retries, parallel layers, HEAD
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_pool_reuses_keep_alive_and_recovers_from_stale_idle_socket() {
    let mut layers = Vec::new();
    for i in 0..6 {
        let mut tb = TarBuilder::new();
        tb.add_file_full(
            &format!("opt/layer-{i}.txt"),
            0o644,
            0,
            0,
            format!("payload-{i}").as_bytes(),
            &[],
        );
        layers.push(tb.finish_gz());
    }
    let (cfg_bytes, cfg_digest, man_bytes, _) = make_oci_config_and_manifest("amd64", &layers);
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    for (gz, blob_d, _) in &layers {
        blobs.insert(blob_d.as_canonical_string(), gz.clone());
    }
    let manifests = Arc::new(HashMap::from([(
        "pool/app:v1".to_owned(),
        (MEDIA_TYPE_OCI_MANIFEST_V1.to_owned(), man_bytes),
    )]));
    let blobs = Arc::new(blobs);

    let accepted = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let accepted = Arc::clone(&accepted);
        let requests = Arc::clone(&requests);
        let manifests = Arc::clone(&manifests);
        let blobs = Arc::clone(&blobs);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let requests = Arc::clone(&requests);
                let manifests = Arc::clone(&manifests);
                let blobs = Arc::clone(&blobs);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        requests.fetch_add(1, Ordering::SeqCst);
                        let path = req.uri().path().to_owned();
                        let manifests = Arc::clone(&manifests);
                        let blobs = Arc::clone(&blobs);
                        async move {
                            if let Some(rest) = path.strip_prefix("/v2/") {
                                if let Some((repo, reference)) = rest.split_once("/manifests/") {
                                    let key = format!("{repo}:{reference}");
                                    if let Some((ct, body)) = manifests.get(&key) {
                                        return Ok::<_, Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .header(CONTENT_TYPE, ct.as_str())
                                                .body(Full::new(Bytes::from(body.clone())))
                                                .unwrap(),
                                        );
                                    }
                                } else if let Some((_, digest)) = rest.split_once("/blobs/") {
                                    if let Some(body) = blobs.get(digest) {
                                        return Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from(body.clone())))
                                            .unwrap());
                                    }
                                }
                            }
                            Ok(Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap())
                        }
                    });
                    drop(
                        http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(stream), svc)
                            .await,
                    );
                });
            }
        });
    }

    // 1. Sequential pull (1 manifest + 1 config + 6 layers = 8 HTTP requests)
    //    must reuse a SINGLE keep-alive TCP connection!
    let tmp_root = make_temp_dir("conn-pool-seq");
    let client =
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap();
    let puller = ImagePuller::new(client.clone(), ImageStore::open(&tmp_root).unwrap())
        .with_max_concurrent_layers(1);
    let img_ref = format!("{addr}/pool/app:v1");
    let pulled = puller
        .pull_for_platform(&img_ref, &Platform::linux_amd64())
        .await
        .unwrap();
    assert_eq!(pulled.layer_dirs.len(), 6);
    assert_eq!(requests.load(Ordering::SeqCst), 8);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "8 sequential HTTP requests must reuse 1 keep-alive TCP connection"
    );

    // 2. Warm pull re-verifying all 7 blobs via HEAD also reuses the SAME connection!
    puller
        .pull_for_platform(&img_ref, &Platform::linux_amd64())
        .await
        .unwrap();
    assert_eq!(requests.load(Ordering::SeqCst), 16);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "warm pull with HEAD verify_blob_access must reuse the existing pooled connection"
    );
    drop(std::fs::remove_dir_all(&tmp_root));

    // 3. Stale idle keep-alive recovery: server serves 1 request over keep-alive
    //    then immediately closes the socket; client's 2nd request must detect
    //    the dead pooled socket and transparently redial and succeed.
    let stale_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stale_addr = stale_listener.local_addr().unwrap();
    let stale_accepts = Arc::new(AtomicUsize::new(0));
    {
        let stale_accepts = Arc::clone(&stale_accepts);
        let manifests = Arc::clone(&manifests);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = stale_listener.accept().await {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                stale_accepts.fetch_add(1, Ordering::SeqCst);
                let (_, body) = manifests.get("pool/app:v1").unwrap().clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    drop(stream.read(&mut buf).await);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {MEDIA_TYPE_OCI_MANIFEST_V1}\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    drop(stream.write_all(hdr.as_bytes()).await);
                    drop(stream.write_all(&body).await);
                    drop(stream.flush().await);
                    // Abruptly close socket WITHOUT sending `Connection: close`!
                    drop(stream);
                });
            }
        });
    }
    let stale_client = RegistryClient::new(
        RegistryConfig::default()
            .with_insecure_registry(stale_addr.to_string())
            .with_max_retries(0),
    )
    .unwrap();
    let stale_ref = ImageReference::parse(&format!("{stale_addr}/pool/app:v1")).unwrap();
    stale_client.fetch_manifest(&stale_ref, None).await.unwrap();
    // Give the server task a moment to close the TCP socket after sending response #1.
    tokio::time::sleep(Duration::from_millis(30)).await;
    stale_client.fetch_manifest(&stale_ref, None).await.unwrap();
    assert_eq!(
        stale_accepts.load(Ordering::SeqCst),
        2,
        "stale pooled socket must transparently redial even with max_retries=0"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_registry_errors_retry_with_backoff_while_non_retryable_fail_fast() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("bin/ok", 0o755, 0, 0, b"ok", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));
    let blobs = Arc::new(HashMap::from([
        (cfg_digest.as_canonical_string(), cfg_bytes),
        (layer.1.as_canonical_string(), layer.0),
    ]));
    let man_bytes = Arc::new(man_bytes);

    let manifest_attempts = Arc::new(AtomicUsize::new(0));
    let blob_attempts = Arc::new(AtomicUsize::new(0));
    let not_found_attempts = Arc::new(AtomicUsize::new(0));
    let addr = {
        let manifest_attempts = Arc::clone(&manifest_attempts);
        let blob_attempts = Arc::clone(&blob_attempts);
        let not_found_attempts = Arc::clone(&not_found_attempts);
        let blobs = Arc::clone(&blobs);
        let man_bytes = Arc::clone(&man_bytes);
        start_http_server(move |req: Request<Incoming>| {
            let path = req.uri().path().to_owned();
            let manifest_attempts = Arc::clone(&manifest_attempts);
            let blob_attempts = Arc::clone(&blob_attempts);
            let not_found_attempts = Arc::clone(&not_found_attempts);
            let blobs = Arc::clone(&blobs);
            let man_bytes = Arc::clone(&man_bytes);
            async move {
                if path == "/v2/retry/app/manifests/v1" {
                    let n = manifest_attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        return Response::builder()
                            .status(StatusCode::SERVICE_UNAVAILABLE)
                            .header("Retry-After", "0")
                            .body(Full::new(Bytes::from_static(b"starting up")))
                            .unwrap();
                    }
                    if n == 1 {
                        return Response::builder()
                            .status(StatusCode::TOO_MANY_REQUESTS)
                            .header("Retry-After", "0")
                            .body(Full::new(Bytes::from_static(b"rate limited")))
                            .unwrap();
                    }
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                        .body(Full::new(Bytes::from(man_bytes.as_ref().clone())))
                        .unwrap();
                }
                if path == "/v2/retry/missing/manifests/v1" {
                    not_found_attempts.fetch_add(1, Ordering::SeqCst);
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::new(Bytes::from_static(b"missing")))
                        .unwrap();
                }
                if let Some((_, digest)) = path.split_once("/blobs/") {
                    let n = blob_attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        return Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .body(Full::new(Bytes::from_static(b"upstream gateway")))
                            .unwrap();
                    }
                    if let Some(body) = blobs.get(digest) {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(body.clone())))
                            .unwrap();
                    }
                }
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        })
        .await
    };

    let mut cfg = RegistryConfig::default().with_insecure_registry(addr.to_string());
    cfg.retry_base_delay = Duration::from_millis(10);
    cfg.retry_max_delay = Duration::from_millis(50);
    let client = RegistryClient::new(cfg).unwrap();
    let tmp_root = make_temp_dir("transient-retry");
    let puller = ImagePuller::new(client.clone(), ImageStore::open(&tmp_root).unwrap());

    let pulled = puller
        .pull_for_platform(&format!("{addr}/retry/app:v1"), &Platform::linux_amd64())
        .await
        .expect("transient 503/429/502 errors must recover automatically");
    assert_eq!(pulled.layer_dirs.len(), 1);
    assert_eq!(manifest_attempts.load(Ordering::SeqCst), 3);
    assert_eq!(blob_attempts.load(Ordering::SeqCst), 3); // 1 failed 502 + config + layer

    // 404 must fail immediately with 0 retries.
    let missing_ref = ImageReference::parse(&format!("{addr}/retry/missing:v1")).unwrap();
    let err = client.fetch_manifest(&missing_ref, None).await.unwrap_err();
    assert!(matches!(
        err.kind(),
        ErrorKind::RegistryStatus { status: 404, .. }
    ));
    assert_eq!(
        not_found_attempts.load(Ordering::SeqCst),
        1,
        "404 must not be retried"
    );
    drop(std::fs::remove_dir_all(&tmp_root));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_layer_pull_overlaps_downloads_and_preserves_manifest_order() {
    let mut layers = Vec::new();
    for i in 0..8 {
        let mut tb = TarBuilder::new();
        tb.add_file_full(
            &format!("etc/layer_{i}.txt"),
            0o644,
            0,
            0,
            format!("content-{i}").as_bytes(),
            &[],
        );
        layers.push(tb.finish_gz());
    }
    let (cfg_bytes, cfg_digest, man_bytes, _) = make_oci_config_and_manifest("amd64", &layers);
    let mut blobs = HashMap::new();
    blobs.insert(cfg_digest.as_canonical_string(), cfg_bytes);
    for (gz, blob_d, _) in &layers {
        blobs.insert(blob_d.as_canonical_string(), gz.clone());
    }
    let blobs = Arc::new(blobs);
    let man_bytes = Arc::new(man_bytes);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let layer_blob_digests: Arc<std::collections::HashSet<String>> = Arc::new(
        layers
            .iter()
            .map(|(_, d, _)| d.as_canonical_string())
            .collect(),
    );

    let addr = {
        let blobs = Arc::clone(&blobs);
        let man_bytes = Arc::clone(&man_bytes);
        let in_flight = Arc::clone(&in_flight);
        let max_in_flight = Arc::clone(&max_in_flight);
        let layer_blob_digests = Arc::clone(&layer_blob_digests);
        start_http_server(move |req: Request<Incoming>| {
            let path = req.uri().path().to_owned();
            let blobs = Arc::clone(&blobs);
            let man_bytes = Arc::clone(&man_bytes);
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let layer_blob_digests = Arc::clone(&layer_blob_digests);
            async move {
                if path == "/v2/par/app/manifests/v1" {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                        .body(Full::new(Bytes::from(man_bytes.as_ref().clone())))
                        .unwrap();
                }
                if let Some((_, digest)) = path.split_once("/blobs/") {
                    let is_layer = layer_blob_digests.contains(digest);
                    if is_layer {
                        let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    }
                    if let Some(body) = blobs.get(digest) {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(body.clone())))
                            .unwrap();
                    }
                }
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        })
        .await
    };

    let tmp_root = make_temp_dir("parallel-layers");
    let client =
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap();
    let puller = ImagePuller::new(client, ImageStore::open(&tmp_root).unwrap())
        .with_max_concurrent_layers(4);

    let t0 = std::time::Instant::now();
    let pulled = puller
        .pull_for_platform(&format!("{addr}/par/app:v1"), &Platform::linux_amd64())
        .await
        .unwrap();
    let elapsed = t0.elapsed();

    // 8 layers x 60ms serial would take >= 480ms; 4-way parallel completes in ~120-200ms.
    let peak = max_in_flight.load(Ordering::SeqCst);
    assert!(
        (2..=4).contains(&peak),
        "expected bounded parallel layer fetches in 2..=4, observed peak={peak}"
    );
    assert!(
        elapsed < Duration::from_millis(400),
        "parallel 8-layer pull should beat serial 480ms baseline (took {elapsed:?})"
    );
    assert_eq!(pulled.layer_dirs.len(), 8);
    // Verify exact base-first manifest order is preserved.
    for (i, dir) in pulled.layer_dirs.iter().enumerate() {
        let got = std::fs::read_to_string(dir.join(format!("etc/layer_{i}.txt"))).unwrap();
        assert_eq!(got, format!("content-{i}"));
    }
    drop(std::fs::remove_dir_all(&tmp_root));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_blob_access_uses_head_and_falls_back_to_get_on_405() {
    let mut tb = TarBuilder::new();
    tb.add_file_full("hello.txt", 0o644, 0, 0, b"hi", &[]);
    let layer = tb.finish_gz();
    let (cfg_bytes, cfg_digest, man_bytes, _) =
        make_oci_config_and_manifest("amd64", std::slice::from_ref(&layer));
    let blobs = Arc::new(HashMap::from([
        (cfg_digest.as_canonical_string(), cfg_bytes),
        (layer.1.as_canonical_string(), layer.0),
    ]));
    let man_bytes = Arc::new(man_bytes);
    let head_hits = Arc::new(AtomicUsize::new(0));
    let get_blob_hits = Arc::new(AtomicUsize::new(0));
    let reject_head_with_405 = Arc::new(AtomicBool::new(false));

    let addr = {
        let blobs = Arc::clone(&blobs);
        let man_bytes = Arc::clone(&man_bytes);
        let head_hits = Arc::clone(&head_hits);
        let get_blob_hits = Arc::clone(&get_blob_hits);
        let reject_head_with_405 = Arc::clone(&reject_head_with_405);
        start_http_server(move |req: Request<Incoming>| {
            let method = req.method().clone();
            let path = req.uri().path().to_owned();
            let blobs = Arc::clone(&blobs);
            let man_bytes = Arc::clone(&man_bytes);
            let head_hits = Arc::clone(&head_hits);
            let get_blob_hits = Arc::clone(&get_blob_hits);
            let reject_head_with_405 = Arc::clone(&reject_head_with_405);
            async move {
                if path == "/v2/headtest/app/manifests/v1" {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, MEDIA_TYPE_OCI_MANIFEST_V1)
                        .body(Full::new(Bytes::from(man_bytes.as_ref().clone())))
                        .unwrap();
                }
                if let Some((_, digest)) = path.split_once("/blobs/") {
                    if method == http::Method::HEAD {
                        head_hits.fetch_add(1, Ordering::SeqCst);
                        if reject_head_with_405.load(Ordering::SeqCst) {
                            return Response::builder()
                                .status(StatusCode::METHOD_NOT_ALLOWED)
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                        }
                        if blobs.contains_key(digest) {
                            return Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                        }
                    } else if let Some(body) = blobs.get(digest) {
                        get_blob_hits.fetch_add(1, Ordering::SeqCst);
                        return Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(body.clone())))
                            .unwrap();
                    }
                }
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        })
        .await
    };

    let tmp_root = make_temp_dir("head-verify");
    let client =
        RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
            .unwrap();
    let puller = ImagePuller::new(client, ImageStore::open(&tmp_root).unwrap());
    let img_ref = format!("{addr}/headtest/app:v1");

    // Cold pull downloads config + layer via GET.
    puller
        .pull_for_platform(&img_ref, &Platform::linux_amd64())
        .await
        .unwrap();
    assert_eq!(get_blob_hits.load(Ordering::SeqCst), 2);
    assert_eq!(head_hits.load(Ordering::SeqCst), 0);

    // Warm pull verifies both cached blobs via HEAD without issuing GETs.
    puller
        .pull_for_platform(&img_ref, &Platform::linux_amd64())
        .await
        .unwrap();
    assert_eq!(head_hits.load(Ordering::SeqCst), 2);
    assert_eq!(get_blob_hits.load(Ordering::SeqCst), 2);

    // If registry rejects HEAD with 405, verify_blob_access falls back cleanly to GET.
    reject_head_with_405.store(true, Ordering::SeqCst);
    puller
        .pull_for_platform(&img_ref, &Platform::linux_amd64())
        .await
        .unwrap();
    assert_eq!(head_hits.load(Ordering::SeqCst), 4);
    assert_eq!(get_blob_hits.load(Ordering::SeqCst), 4);
    drop(std::fs::remove_dir_all(&tmp_root));
}
