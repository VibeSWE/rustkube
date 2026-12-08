//! End-to-end image pull benchmark for the REAL [`ImagePuller::pull`] path
//! (manifest/index resolution, streamed blob download + SHA-256 verification,
//! layer unpack, durability flushes, store commits) against an in-process,
//! plain-HTTP OCI Distribution registry on `127.0.0.1` (reached through
//! [`RegistryConfig::with_insecure_registry`], no library changes).
//!
//! The registry serves a local layout directory (written by an out-of-repo
//! fetcher script) fully preloaded into RAM, so only the store filesystem
//! under test sees disk I/O during a pull:
//!
//! ```text
//! <layout>/index.json            {"tags": {"<repo>:<tag>": "sha256:<hex>"},
//!                                 "mediaTypes": {"sha256:<hex>": "<manifest media type>"}}
//! <layout>/blobs/sha256/<hex>    manifests, image indexes, configs and layers
//! ```
//!
//! ```text
//! cargo build --release -p rustkube-oci --example unpack_bench
//! unpack_bench --layout <dir> --store <dir on the fs under test> \
//!     --image nginx:1.27.0-2 [--image ...] [--iters N] [--wal-probe]
//! ```
//!
//! `--image` is a `<repo>:<tag>` key of `index.json`, or any unique `/`-suffix
//! of one (`nginx:1.27.0-2` selects `e2e-test-images/nginx:1.27.0-2`). Every
//! iteration pulls into a fresh, empty store subdirectory with a fresh
//! [`ImagePuller`] (no warm cache, no singleflight state), prints one
//! `image=.. iter=.. pull_ms=.. layers=..` line, then deletes that subdirectory.
//! Before each pull the store filesystem is settled with `syncfs(2)` so the
//! previous iteration's deletion is not billed to the next pull.
//!
//! `--wal-probe` simulates a co-located `RustKube` WAL: a background thread
//! overwrites a preallocated 16 MiB ring file inside `--store` with a 4 KiB
//! `pwrite` + `fdatasync` every 10 ms. It runs 2 s idle before the first pull
//! (baseline) and throughout all pulls; samples taken while settling or
//! deleting stores are excluded. Latency percentiles are reported for the idle
//! and during-pull phases (overall and per image).

#![allow(
    unreachable_pub,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use rustkube_oci::{Digest, ImagePuller, ImageStore, RegistryClient, RegistryConfig};

const USAGE: &str = "usage: unpack_bench --layout <dir> --store <dir> --image <repo:tag> \
                     [--image ...] [--iters N] [--wal-probe]";

/// Puller runtime worker threads (unpack itself runs on the blocking pool).
const PULL_WORKERS: usize = 4;
/// Registry runtime worker threads (separate runtime: never steals puller workers).
const REGISTRY_WORKERS: usize = 2;

const WAL_PROBE_INTERVAL: Duration = Duration::from_millis(10);
const WAL_PROBE_BLOCK: usize = 4096;
const WAL_PROBE_RING_BYTES: u64 = 16 * 1024 * 1024;
const WAL_IDLE_BASELINE: Duration = Duration::from_secs(2);
/// WAL probe phase: idle baseline before any pull.
const PHASE_IDLE: u32 = 0;
/// WAL probe phase: settle/cleanup between pulls (not reported).
const PHASE_EXCLUDED: u32 = u32::MAX;
/// WAL probe "slow sample" threshold reported as `over_50ms`.
const WAL_SLOW: Duration = Duration::from_millis(50);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("unpack_bench: {err}");
            ExitCode::FAILURE
        }
    }
}

// ============================================================================
// CLI
// ============================================================================

struct Args {
    layout: PathBuf,
    store: PathBuf,
    images: Vec<String>,
    iters: u32,
    wal_probe: bool,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut layout = None;
    let mut store = None;
    let mut images = Vec::new();
    let mut iters: u32 = 1;
    let mut wal_probe = false;
    let mut argv = std::env::args().skip(1);
    while let Some(arg) = argv.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_owned(), Some(v.to_owned())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            inline
                .clone()
                .or_else(|| argv.next())
                .ok_or_else(|| format!("{name} requires a value\n{USAGE}"))
        };
        match flag.as_str() {
            "-h" | "--help" => return Ok(None),
            "--layout" => layout = Some(PathBuf::from(value("--layout")?)),
            "--store" => store = Some(PathBuf::from(value("--store")?)),
            "--image" => images.push(value("--image")?),
            "--iters" => {
                let raw = value("--iters")?;
                iters = raw
                    .parse()
                    .map_err(|err| format!("invalid --iters `{raw}`: {err}"))?;
                if iters == 0 {
                    return Err("--iters must be >= 1".to_owned());
                }
            }
            "--wal-probe" => wal_probe = true,
            other => return Err(format!("unknown argument `{other}`\n{USAGE}")),
        }
    }
    let layout = layout.ok_or_else(|| format!("missing --layout\n{USAGE}"))?;
    let store = store.ok_or_else(|| format!("missing --store\n{USAGE}"))?;
    if images.is_empty() {
        return Err(format!("missing --image\n{USAGE}"));
    }
    Ok(Some(Args {
        layout,
        store,
        images,
        iters,
        wal_probe,
    }))
}

// ============================================================================
// Local layout (preloaded into RAM)
// ============================================================================

struct Layout {
    /// `<repo>:<tag>` -> `sha256:<hex>` manifest (or image index) digest.
    tags: HashMap<String, String>,
    /// `sha256:<hex>` -> manifest / index media type (`Content-Type`).
    media_types: HashMap<String, String>,
    /// `sha256:<hex>` -> verified content.
    blobs: HashMap<String, Bytes>,
}

impl Layout {
    fn load(dir: &Path) -> Result<Self, String> {
        let index_path = dir.join("index.json");
        let raw =
            fs::read(&index_path).map_err(|err| format!("read {}: {err}", index_path.display()))?;
        let index: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|err| format!("parse {}: {err}", index_path.display()))?;
        let tags = string_map(&index, "tags")?;
        let media_types = string_map(&index, "mediaTypes")?;

        let blob_dir = dir.join("blobs").join("sha256");
        let entries = fs::read_dir(&blob_dir)
            .map_err(|err| format!("read_dir {}: {err}", blob_dir.display()))?;
        let mut blobs = HashMap::new();
        for entry in entries {
            let entry = entry.map_err(|err| format!("read_dir {}: {err}", blob_dir.display()))?;
            let name = entry.file_name();
            let Some(hex) = name.to_str() else { continue };
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let data = fs::read(entry.path())
                .map_err(|err| format!("read blob {}: {err}", entry.path().display()))?;
            let digest = format!("sha256:{hex}");
            let actual = Digest::sha256(&data).as_canonical_string();
            if actual != digest {
                return Err(format!("layout blob {digest} hashes to {actual}"));
            }
            blobs.insert(digest, Bytes::from(data));
        }
        for (tag, digest) in &tags {
            if !blobs.contains_key(digest) {
                return Err(format!("layout tag {tag} -> {digest}: blob missing"));
            }
        }
        Ok(Self {
            tags,
            media_types,
            blobs,
        })
    }

    /// Resolves `--image` to an `index.json` tag key (exact, or unique `/`-suffix).
    fn resolve(&self, image: &str) -> Result<String, String> {
        if self.tags.contains_key(image) {
            return Ok(image.to_owned());
        }
        let suffix = format!("/{image}");
        let mut hits = self.tags.keys().filter(|k| k.ends_with(&suffix));
        match (hits.next(), hits.next()) {
            (Some(key), None) => Ok(key.clone()),
            (Some(_), Some(_)) => Err(format!("--image {image} is ambiguous in the layout")),
            (None, _) => {
                let mut known: Vec<&str> = self.tags.keys().map(String::as_str).collect();
                known.sort_unstable();
                Err(format!(
                    "--image {image} not in layout (have: {})",
                    known.join(", ")
                ))
            }
        }
    }

    fn total_bytes(&self) -> usize {
        self.blobs.values().map(Bytes::len).sum()
    }
}

fn string_map(index: &serde_json::Value, field: &str) -> Result<HashMap<String, String>, String> {
    let obj = index
        .get(field)
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| format!("index.json: missing object `{field}`"))?;
    obj.iter()
        .map(|(k, v)| {
            v.as_str()
                .map(|s| (k.clone(), s.to_owned()))
                .ok_or_else(|| format!("index.json: `{field}.{k}` is not a string"))
        })
        .collect()
}

// ============================================================================
// In-process plain-HTTP OCI Distribution registry (GET/HEAD, anonymous)
// ============================================================================

fn start_registry(layout: Arc<Layout>) -> Result<(SocketAddr, tokio::runtime::Runtime), String> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(REGISTRY_WORKERS)
        .thread_name("bench-registry")
        .enable_all()
        .build()
        .map_err(|err| format!("registry runtime: {err}"))?;
    let listener = rt
        .block_on(TcpListener::bind("127.0.0.1:0"))
        .map_err(|err| format!("bind registry: {err}"))?;
    let addr = listener
        .local_addr()
        .map_err(|err| format!("registry local_addr: {err}"))?;
    rt.spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if stream.set_nodelay(true).is_err() {
                continue;
            }
            let layout = Arc::clone(&layout);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let resp = handle_registry_request(&layout, &req);
                    async move { Ok::<_, Infallible>(resp) }
                });
                drop(
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });
    Ok((addr, rt))
}

fn handle_registry_request(layout: &Layout, req: &Request<Incoming>) -> Response<Full<Bytes>> {
    let path = req.uri().path();
    if path == "/v2/" || path == "/v2" {
        return respond(
            StatusCode::OK,
            "application/json",
            None,
            Bytes::from_static(b"{}"),
        );
    }
    let Some(rest) = path.strip_prefix("/v2/") else {
        return not_found();
    };
    if let Some((repo, reference)) = rest.rsplit_once("/manifests/") {
        let digest = if reference.starts_with("sha256:") {
            Some(reference.to_owned())
        } else {
            layout.tags.get(&format!("{repo}:{reference}")).cloned()
        };
        let Some(digest) = digest else {
            return not_found();
        };
        let Some(body) = layout.blobs.get(&digest) else {
            return not_found();
        };
        let media_type = layout
            .media_types
            .get(&digest)
            .map_or("application/vnd.oci.image.manifest.v1+json", String::as_str);
        return respond(StatusCode::OK, media_type, Some(&digest), body.clone());
    }
    if let Some((_repo, digest)) = rest.rsplit_once("/blobs/") {
        if let Some(body) = layout.blobs.get(digest) {
            return respond(
                StatusCode::OK,
                "application/octet-stream",
                Some(digest),
                body.clone(),
            );
        }
    }
    not_found()
}

fn not_found() -> Response<Full<Bytes>> {
    respond(
        StatusCode::NOT_FOUND,
        "text/plain",
        None,
        Bytes::from_static(b"not found"),
    )
}

fn respond(
    status: StatusCode,
    content_type: &str,
    digest: Option<&str>,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let len = body.len();
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        headers.insert(CONTENT_TYPE, v);
    }
    headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
    if let Some(d) = digest.and_then(|d| HeaderValue::from_str(d).ok()) {
        headers.insert(HeaderName::from_static("docker-content-digest"), d);
    }
    resp
}

// ============================================================================
// WAL fdatasync latency probe
// ============================================================================

struct WalProbe {
    path: PathBuf,
    phase: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<io::Result<Vec<(u32, Duration)>>>,
}

impl WalProbe {
    fn start(path: PathBuf) -> io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        let chunk = vec![0u8; 1024 * 1024];
        let mut written = 0u64;
        while written < WAL_PROBE_RING_BYTES {
            file.write_all(&chunk)?;
            written += chunk.len() as u64;
        }
        file.sync_all()?;
        let phase = Arc::new(AtomicU32::new(PHASE_EXCLUDED));
        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let phase = Arc::clone(&phase);
            let stop = Arc::clone(&stop);
            thread::Builder::new()
                .name("wal-probe".to_owned())
                .spawn(move || probe_loop(&file, &phase, &stop))?
        };
        Ok(Self {
            path,
            phase,
            stop,
            handle,
        })
    }

    fn set_phase(&self, phase: u32) {
        self.phase.store(phase, Ordering::Release);
    }

    fn finish(self) -> Result<Vec<(u32, Duration)>, String> {
        self.stop.store(true, Ordering::Release);
        let samples = self
            .handle
            .join()
            .map_err(|_panic| "wal-probe thread panicked".to_owned())?
            .map_err(|err| format!("wal-probe I/O: {err}"))?;
        fs::remove_file(&self.path)
            .map_err(|err| format!("remove {}: {err}", self.path.display()))?;
        Ok(samples)
    }
}

/// `pwrite(4 KiB)` + `fdatasync` every [`WAL_PROBE_INTERVAL`] over a
/// preallocated ring; each sample is tagged with the phase current at its start.
fn probe_loop(
    file: &File,
    phase: &AtomicU32,
    stop: &AtomicBool,
) -> io::Result<Vec<(u32, Duration)>> {
    let slots = WAL_PROBE_RING_BYTES / WAL_PROBE_BLOCK as u64;
    let mut block = [0xA5u8; WAL_PROBE_BLOCK];
    let mut samples = Vec::with_capacity(64 * 1024);
    let mut seq: u64 = 0;
    let mut next = Instant::now();
    while !stop.load(Ordering::Acquire) {
        let ph = phase.load(Ordering::Acquire);
        if let Some(head) = block.get_mut(..8) {
            head.copy_from_slice(&seq.to_le_bytes());
        }
        let offset = (seq % slots) * WAL_PROBE_BLOCK as u64;
        let t0 = Instant::now();
        file.write_all_at(&block, offset)?;
        file.sync_data()?;
        samples.push((ph, t0.elapsed()));
        seq += 1;
        next += WAL_PROBE_INTERVAL;
        let now = Instant::now();
        if next > now {
            thread::sleep(next - now);
        } else {
            next = now;
        }
    }
    Ok(samples)
}

fn report_latency(label: &str, mut lat: Vec<Duration>) {
    if lat.is_empty() {
        println!("wal_probe {label} n=0");
        return;
    }
    lat.sort_unstable();
    let pct = |permille: usize| -> Duration {
        let idx = ((lat.len() - 1) * permille + 500) / 1000;
        lat.get(idx).copied().unwrap_or_default()
    };
    let slow = lat.iter().filter(|d| **d > WAL_SLOW).count();
    println!(
        "wal_probe {label} n={} p50_ms={:.3} p99_ms={:.3} max_ms={:.3} over_50ms={slow}",
        lat.len(),
        ms(pct(500)),
        ms(pct(990)),
        ms(lat.last().copied().unwrap_or_default()),
    );
}

// ============================================================================
// Filesystem helpers
// ============================================================================

/// `syncfs(2)` on the filesystem holding `dir`: settles dirty state between runs.
fn settle(dir: &Path) -> Result<(), String> {
    let f = File::open(dir).map_err(|err| format!("open {}: {err}", dir.display()))?;
    rustix::fs::syncfs(&f).map_err(|err| format!("syncfs {}: {err}", dir.display()))
}

fn fs_name(dir: &Path) -> String {
    match rustix::fs::statfs(dir) {
        Ok(st) => {
            let magic = i128::from(st.f_type);
            let name = match magic {
                0x9123_683e => "btrfs",
                0xef53 => "ext4",
                0x5846_5342 => "xfs",
                0x0102_1994 => "tmpfs",
                0x794c_7630 => "overlayfs",
                0x2fc1_2fc1 => "zfs",
                _ => "unknown",
            };
            format!("{name}(0x{magic:x})")
        }
        Err(err) => format!("unknown({err})"),
    }
}

/// `remove_dir_all`, retrying once after making read-only dirs (e.g. image
/// `0o555` dirs when not root) owner-writable.
fn remove_tree(dir: &Path) -> Result<(), String> {
    if fs::remove_dir_all(dir).is_ok() {
        return Ok(());
    }
    make_dirs_writable(dir).map_err(|err| format!("chmod {}: {err}", dir.display()))?;
    fs::remove_dir_all(dir).map_err(|err| format!("remove {}: {err}", dir.display()))
}

fn make_dirs_writable(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Ok(());
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            make_dirs_writable(&entry.path())?;
        }
    }
    Ok(())
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn median_ms(runs: &mut [Duration]) -> f64 {
    runs.sort_unstable();
    let mid = runs.len() / 2;
    match (
        runs.len() % 2,
        runs.get(mid),
        mid.checked_sub(1).and_then(|i| runs.get(i)),
    ) {
        (1, Some(m), _) => ms(*m),
        (0, Some(hi), Some(lo)) => (ms(*lo) + ms(*hi)) / 2.0,
        _ => 0.0,
    }
}

// ============================================================================
// Driver
// ============================================================================

struct ImageResult {
    display: String,
    runs: Vec<Duration>,
}

fn run() -> Result<(), String> {
    let Some(args) = parse_args()? else {
        println!("{USAGE}");
        return Ok(());
    };
    let load_start = Instant::now();
    let layout = Arc::new(Layout::load(&args.layout)?);
    let mut images = Vec::with_capacity(args.images.len());
    for image in &args.images {
        images.push((image.clone(), layout.resolve(image)?));
    }
    fs::create_dir_all(&args.store)
        .map_err(|err| format!("create {}: {err}", args.store.display()))?;
    let store_root = fs::canonicalize(&args.store)
        .map_err(|err| format!("canonicalize {}: {err}", args.store.display()))?;

    println!(
        "layout={} blobs={} bytes={} load_ms={:.1}",
        args.layout.display(),
        layout.blobs.len(),
        layout.total_bytes(),
        ms(load_start.elapsed()),
    );
    let (addr, _registry_rt) = start_registry(Arc::clone(&layout))?;
    let pull_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(PULL_WORKERS)
        .thread_name("bench-pull")
        .enable_all()
        .build()
        .map_err(|err| format!("pull runtime: {err}"))?;
    println!(
        "registry=http://{addr} store={} fs={} iters={} wal_probe={}",
        store_root.display(),
        fs_name(&store_root),
        args.iters,
        args.wal_probe,
    );

    let pid = std::process::id();
    let probe = if args.wal_probe {
        let probe = WalProbe::start(store_root.join(format!("wal-probe-{pid}.dat")))
            .map_err(|err| format!("start wal probe: {err}"))?;
        settle(&store_root)?;
        probe.set_phase(PHASE_IDLE);
        thread::sleep(WAL_IDLE_BASELINE);
        probe.set_phase(PHASE_EXCLUDED);
        Some(probe)
    } else {
        None
    };

    let mut results = Vec::with_capacity(images.len());
    let mut failures = 0u32;
    for (idx, (display, key)) in images.iter().enumerate() {
        let phase = u32::try_from(idx + 1).map_err(|err| format!("too many images: {err}"))?;
        let reference = format!("{addr}/{key}");
        let mut runs = Vec::with_capacity(usize::try_from(args.iters).unwrap_or(1));
        for iter in 1..=args.iters {
            let dir = store_root.join(format!("run-{pid}-{idx}-{iter}"));
            if dir.exists() {
                remove_tree(&dir)?;
            }
            settle(&store_root)?;
            let client = RegistryClient::new(
                RegistryConfig::default().with_insecure_registry(addr.to_string()),
            )
            .map_err(|err| format!("registry client: {err}"))?;
            let store =
                ImageStore::open(&dir).map_err(|err| format!("open {}: {err}", dir.display()))?;
            let puller = ImagePuller::new(client, store);

            if let Some(p) = &probe {
                p.set_phase(phase);
            }
            let t0 = Instant::now();
            let outcome = pull_rt.block_on(puller.pull(&reference));
            let elapsed = t0.elapsed();
            if let Some(p) = &probe {
                p.set_phase(PHASE_EXCLUDED);
            }
            drop(puller);

            match outcome {
                Ok(pulled) => {
                    println!(
                        "image={display} iter={iter} pull_ms={:.1} layers={}",
                        ms(elapsed),
                        pulled.layer_dirs.len()
                    );
                    runs.push(elapsed);
                }
                Err(err) => {
                    failures += 1;
                    println!(
                        "image={display} iter={iter} error after {:.1} ms: {err}",
                        ms(elapsed)
                    );
                }
            }
            remove_tree(&dir)?;
        }
        results.push(ImageResult {
            display: display.clone(),
            runs,
        });
    }

    if let Some(probe) = probe {
        let samples = probe.finish()?;
        let pick = |want: &dyn Fn(u32) -> bool| -> Vec<Duration> {
            samples
                .iter()
                .filter(|(ph, _)| want(*ph))
                .map(|(_, d)| *d)
                .collect()
        };
        report_latency("phase=idle", pick(&|ph| ph == PHASE_IDLE));
        report_latency(
            "phase=pull",
            pick(&|ph| ph != PHASE_IDLE && ph != PHASE_EXCLUDED),
        );
        for (idx, (display, _)) in images.iter().enumerate() {
            let Ok(phase) = u32::try_from(idx + 1) else {
                continue;
            };
            report_latency(
                &format!("phase=pull image={display}"),
                pick(&|ph| ph == phase),
            );
        }
    }

    for mut res in results {
        let min = res.runs.iter().min().copied().unwrap_or_default();
        let max = res.runs.iter().max().copied().unwrap_or_default();
        println!(
            "summary image={} runs={} median_pull_ms={:.1} min_pull_ms={:.1} max_pull_ms={:.1}",
            res.display,
            res.runs.len(),
            median_ms(&mut res.runs),
            ms(min),
            ms(max),
        );
    }
    if failures > 0 {
        return Err(format!("{failures} pull(s) failed"));
    }
    Ok(())
}
