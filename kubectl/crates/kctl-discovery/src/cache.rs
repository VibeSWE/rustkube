//! Ultra-fast single-file length-prefixed binary discovery cache with atomic writes.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use kctl_client::KubeClient;
use kctl_dyndoc::ScratchBuf;

use crate::error::{DiscoveryError, DiscoveryErrorKind, err_cold};
use crate::fetch::fetch_discovery;
use crate::now_unix_secs;
use crate::types::{ApiResource, DiscoverySnapshot, ResourceScope};

/// Magic header of the compact binary discovery cache.
pub const CACHE_MAGIC: &[u8; 4] = b"KDSC";
/// Current binary discovery cache format version.
pub const CACHE_VERSION: u8 = 1;

#[allow(dead_code)] // Used in compile-time layout guard below (Rust 1.87 MSRV).
const HEADER_LEN: usize = 4 + 1 + 4 + 4;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns a deterministic, filesystem-safe cache path for an API server URL.
#[must_use]
pub fn cache_path_for_server(cache_dir: &Path, server_url: &str) -> PathBuf {
    let normalized = server_url.trim().trim_end_matches('/');
    let hash = fnv1a64(normalized.as_bytes());
    cache_dir.join(format!("discovery-{hash:016x}.kdsc"))
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Encodes a discovery snapshot into a compact binary cache buffer.
pub fn encode_cache(snapshot: &DiscoverySnapshot, out: &mut ScratchBuf) {
    let mut payload = ScratchBuf::with_capacity(4096);
    encode_payload(snapshot, &mut payload);
    let payload_bytes = payload.as_slice();
    let payload_len = u32::try_from(payload_bytes.len()).unwrap_or(u32::MAX);
    let checksum = crc32(payload_bytes);

    out.reset();
    out.push_bytes(CACHE_MAGIC);
    out.push_byte(CACHE_VERSION);
    out.push_bytes(&payload_len.to_le_bytes());
    out.push_bytes(&checksum.to_le_bytes());
    out.push_bytes(payload_bytes);
}

/// Decodes a compact binary cache produced by [`encode_cache`].
///
/// # Errors
/// Returns [`DiscoveryErrorKind::InvalidCache`] when the header, checksum, lengths, or payload
/// bytes are corrupt, truncated, or unsupported.
pub fn decode_cache(bytes: &[u8]) -> Result<DiscoverySnapshot, DiscoveryError> {
    let mut reader = Reader::new(bytes);
    let magic = reader.read_exact(CACHE_MAGIC.len())?;
    if magic != CACHE_MAGIC {
        return Err(err_cold(
            DiscoveryErrorKind::InvalidCache,
            "cache magic header mismatch",
        ));
    }
    let version = reader.read_byte()?;
    if version != CACHE_VERSION {
        return Err(err_cold(
            DiscoveryErrorKind::InvalidCache,
            format!("unsupported cache version {version}"),
        ));
    }
    let payload_len = usize::try_from(reader.read_u32_le()?).unwrap_or(usize::MAX);
    let expected_crc = reader.read_u32_le()?;
    let payload = reader.read_exact(payload_len)?;
    if !reader.is_empty() {
        return Err(err_cold(
            DiscoveryErrorKind::InvalidCache,
            "trailing bytes after cache payload",
        ));
    }
    if crc32(payload) != expected_crc {
        return Err(err_cold(
            DiscoveryErrorKind::InvalidCache,
            "cache checksum mismatch",
        ));
    }
    let mut payload_reader = Reader::new(payload);
    let snapshot = decode_payload(&mut payload_reader)?;
    if !payload_reader.is_empty() {
        return Err(err_cold(
            DiscoveryErrorKind::InvalidCache,
            "trailing bytes inside cache payload",
        ));
    }
    Ok(snapshot)
}

fn encode_payload(snapshot: &DiscoverySnapshot, out: &mut ScratchBuf) {
    write_varint(out, snapshot.fetched_unix_secs);
    write_opt_str(out, snapshot.etag_api.as_deref());
    write_opt_str(out, snapshot.etag_apis.as_deref());
    write_string_list(out, &snapshot.api_versions);
    write_varint(
        out,
        u64::try_from(snapshot.resources.len()).unwrap_or(u64::MAX),
    );
    for resource in &snapshot.resources {
        encode_resource(resource, out);
    }
}

fn encode_resource(resource: &ApiResource, out: &mut ScratchBuf) {
    let mut flags = 0u8;
    if matches!(resource.scope, ResourceScope::Cluster) {
        flags |= 1;
    }
    if resource.preferred {
        flags |= 2;
    }
    out.push_byte(flags);
    write_str(out, &resource.group);
    write_str(out, &resource.version);
    write_str(out, &resource.resource);
    write_str(out, &resource.singular_name);
    write_str(out, &resource.kind);
    write_string_list(out, &resource.short_names);
    write_string_list(out, &resource.categories);
    write_string_list(out, &resource.verbs);
    write_string_list(out, &resource.subresources);
}

fn decode_payload(reader: &mut Reader<'_>) -> Result<DiscoverySnapshot, DiscoveryError> {
    let fetched_unix_secs = reader.read_varint()?;
    let etag_api = reader.read_opt_string()?;
    let etag_apis = reader.read_opt_string()?;
    let api_versions = reader.read_string_list()?;
    let resource_count = reader.read_count()?;
    let mut resources = Vec::with_capacity(resource_count.min(4096));
    for _ in 0..resource_count {
        resources.push(decode_resource(reader)?);
    }
    Ok(DiscoverySnapshot {
        resources,
        api_versions,
        etag_api,
        etag_apis,
        fetched_unix_secs,
    })
}

fn decode_resource(reader: &mut Reader<'_>) -> Result<ApiResource, DiscoveryError> {
    let flags = reader.read_byte()?;
    if flags & !0b11 != 0 {
        return Err(err_cold(
            DiscoveryErrorKind::InvalidCache,
            "invalid resource flags in cache",
        ));
    }
    let scope = if flags & 1 != 0 {
        ResourceScope::Cluster
    } else {
        ResourceScope::Namespaced
    };
    let preferred = flags & 2 != 0;
    Ok(ApiResource {
        group: reader.read_string()?,
        version: reader.read_string()?,
        resource: reader.read_string()?,
        singular_name: reader.read_string()?,
        kind: reader.read_string()?,
        scope,
        short_names: reader.read_string_list()?,
        categories: reader.read_string_list()?,
        verbs: reader.read_string_list()?,
        subresources: reader.read_string_list()?,
        preferred,
    })
}

/// Atomically writes a discovery snapshot cache file via a unique temporary file and rename.
///
/// # Errors
/// Returns [`DiscoveryErrorKind::Io`] when temporary file creation, writing, or rename fails.
pub fn save_cache(path: &Path, snapshot: &DiscoverySnapshot) -> Result<(), DiscoveryError> {
    let mut encoded = ScratchBuf::new();
    encode_cache(snapshot, &mut encoded);
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| io_error("create cache directory", parent, &error))?;
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("discovery.kdsc");
    let temp_path = write_unique_temp(parent, file_name, encoded.as_slice())?;
    if let Err(error) = fs::rename(&temp_path, path) {
        drop(fs::remove_file(&temp_path));
        return Err(io_error("rename cache file", path, &error));
    }
    Ok(())
}

fn write_unique_temp(
    parent: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<PathBuf, DiscoveryError> {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let temp_name = format!(".{file_name}.{}.{counter}.{nanos}.tmp", std::process::id());
    let temp_path = parent.join(temp_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .map_err(|error| io_error("create temporary cache file", &temp_path, &error))?;
    if let Err(error) = file.write_all(bytes) {
        drop(file);
        drop(fs::remove_file(&temp_path));
        return Err(io_error("write temporary cache file", &temp_path, &error));
    }
    if let Err(error) = file.sync_all() {
        drop(file);
        drop(fs::remove_file(&temp_path));
        return Err(io_error("sync temporary cache file", &temp_path, &error));
    }
    drop(file);
    Ok(temp_path)
}

/// Loads a cached snapshot if it exists, is valid, and is not expired.
///
/// Missing, expired, and corrupt cache files return `Ok(None)` so callers refresh gracefully.
///
/// # Errors
/// Returns [`DiscoveryErrorKind::Io`] when reading an existing file fails for a reason other
/// than `NotFound`.
pub fn load_cache(
    path: &Path,
    max_age_secs: u64,
    now_unix_secs: u64,
) -> Result<Option<DiscoverySnapshot>, DiscoveryError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error("read cache file", path, &error)),
    };
    let Ok(snapshot) = decode_cache(&bytes) else {
        return Ok(None);
    };
    if now_unix_secs.saturating_sub(snapshot.fetched_unix_secs) > max_age_secs {
        return Ok(None);
    }
    Ok(Some(snapshot))
}

/// Loads a fresh cached snapshot or fetches discovery using any stale cache entry for ETags.
///
/// When the cache is present but stale, it is loaded anyway and passed to
/// [`fetch_discovery`] so `304 Not Modified` responses can skip re-parsing. Successful fetches
/// are persisted atomically on a best-effort basis.
///
/// # Errors
/// Returns any [`DiscoveryError`] from loading an unreadable cache or from discovery fetching.
pub async fn load_or_fetch(
    client: &KubeClient,
    cache_path: Option<&Path>,
    ttl_secs: u64,
) -> Result<DiscoverySnapshot, DiscoveryError> {
    let now = now_unix_secs();
    let mut previous = None;
    if let Some(path) = cache_path {
        if let Some(snapshot) = load_cache(path, ttl_secs, now)? {
            return Ok(snapshot);
        }
        previous = load_cache(path, u64::MAX, now)?;
    }
    let snapshot = fetch_discovery(client, previous.as_ref()).await?;
    if let Some(path) = cache_path {
        drop(save_cache(path, &snapshot));
    }
    Ok(snapshot)
}

/// Removes the cached discovery snapshot for `server_url` on a best-effort basis.
///
/// Missing cache files are ignored so callers can invalidate after resource mutations without
/// having to probe whether a cache entry exists.
pub fn invalidate_cache(cache_dir: &Path, server_url: &str) {
    drop(fs::remove_file(cache_path_for_server(
        cache_dir, server_url,
    )));
}

/// Fetches discovery unconditionally and persists it to the cache for `server_url`.
///
/// This bypasses both the cache freshness TTL and any cached ETag validators, which is useful
/// when a freshly created or deleted CRD must become visible immediately. Cache write failures
/// are ignored so discovery still succeeds on read-only cache directories.
///
/// # Errors
/// Returns any [`DiscoveryError`] from fetching discovery.
pub async fn fetch_fresh_and_save(
    client: &KubeClient,
    cache_dir: &Path,
    server_url: &str,
) -> Result<DiscoverySnapshot, DiscoveryError> {
    let snapshot = fetch_discovery(client, None).await?;
    drop(save_cache(
        &cache_path_for_server(cache_dir, server_url),
        &snapshot,
    ));
    Ok(snapshot)
}

fn io_error(action: &str, path: &Path, error: &std::io::Error) -> DiscoveryError {
    err_cold(
        DiscoveryErrorKind::Io,
        format!("failed to {action} {}: {error}", path.display()),
    )
}

fn write_varint(out: &mut ScratchBuf, mut value: u64) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push_byte(byte);
        if value == 0 {
            break;
        }
    }
}

fn write_str(out: &mut ScratchBuf, value: &str) {
    write_varint(out, u64::try_from(value.len()).unwrap_or(u64::MAX));
    out.push_str(value);
}

fn write_opt_str(out: &mut ScratchBuf, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push_byte(1);
            write_str(out, text);
        }
        None => out.push_byte(0),
    }
}

fn write_string_list(out: &mut ScratchBuf, values: &[String]) {
    write_varint(out, u64::try_from(values.len()).unwrap_or(u64::MAX));
    for value in values {
        write_str(out, value);
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        let mut value = crc ^ u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(value & 1);
            value = (value >> 1) ^ (0xedb8_8320u32 & mask);
        }
        crc = value;
    }
    !crc
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn read_byte(&mut self) -> Result<u8, DiscoveryError> {
        let byte = *self.bytes.get(self.pos).ok_or_else(|| {
            err_cold(
                DiscoveryErrorKind::InvalidCache,
                "unexpected end of discovery cache",
            )
        })?;
        self.pos = self.pos.saturating_add(1);
        Ok(byte)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], DiscoveryError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| err_cold(DiscoveryErrorKind::InvalidCache, "cache length overflow"))?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(|| {
            err_cold(
                DiscoveryErrorKind::InvalidCache,
                "unexpected end of discovery cache",
            )
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32_le(&mut self) -> Result<u32, DiscoveryError> {
        let raw = self.read_exact(4)?;
        let bytes: [u8; 4] = raw.try_into().map_err(|_source| {
            err_cold(
                DiscoveryErrorKind::InvalidCache,
                "truncated 32-bit cache field",
            )
        })?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_varint(&mut self) -> Result<u64, DiscoveryError> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.read_byte()?;
            if shift > 63 || (shift == 63 && byte > 1) {
                return Err(err_cold(
                    DiscoveryErrorKind::InvalidCache,
                    "varint overflows u64 in discovery cache",
                ));
            }
            result |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift = shift.saturating_add(7);
        }
    }

    fn read_len(&mut self) -> Result<usize, DiscoveryError> {
        let raw = self.read_varint()?;
        usize::try_from(raw).map_err(|_source| {
            err_cold(
                DiscoveryErrorKind::InvalidCache,
                "cache length does not fit in usize",
            )
        })
    }

    fn read_count(&mut self) -> Result<usize, DiscoveryError> {
        let count = self.read_len()?;
        if count > self.remaining() {
            return Err(err_cold(
                DiscoveryErrorKind::InvalidCache,
                "cache item count exceeds remaining payload",
            ));
        }
        Ok(count)
    }

    fn read_string(&mut self) -> Result<String, DiscoveryError> {
        let len = self.read_len()?;
        let bytes = self.read_exact(len)?;
        let text = std::str::from_utf8(bytes).map_err(|_source| {
            err_cold(
                DiscoveryErrorKind::InvalidCache,
                "cache string is not valid UTF-8",
            )
        })?;
        Ok(text.to_owned())
    }

    fn read_opt_string(&mut self) -> Result<Option<String>, DiscoveryError> {
        match self.read_byte()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_string()?)),
            _ => Err(err_cold(
                DiscoveryErrorKind::InvalidCache,
                "invalid optional string tag in cache",
            )),
        }
    }

    fn read_string_list(&mut self) -> Result<Vec<String>, DiscoveryError> {
        let count = self.read_count()?;
        let mut values = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            values.push(self.read_string()?);
        }
        Ok(values)
    }
}

// Keep the header length assertion tied to the encoded layout.
const _: () = assert!(HEADER_LEN == 13);
