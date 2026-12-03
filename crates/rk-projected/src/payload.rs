//! Volume payloads and per-item `path` / `mode` validation (upstream
//! `atomic_writer.go` `validatePath` + API validation parity).

use std::collections::BTreeMap;

use crate::error::{Error, Result};

/// Upstream `maxPathLength`.
pub const MAX_PATH_LENGTH: usize = 4096;
/// Upstream `maxFileNameLength`.
pub const MAX_FILE_NAME_LENGTH: usize = 255;
/// Maximum number of components in a cleaned item path.
///
/// `MAX_PATH_LENGTH` alone would allow ~2048 components (`a/a/a/...`), far
/// beyond the [`rk_mount::DEFAULT_MAX_DEPTH`] (512) frame limit of the
/// fd-only walkers used for generation listing, `fsGroup` and orphan sweep
/// (`remove_tree_at`). Rejecting deep paths up front means the writer can
/// never stage a generation it later cannot list, rotate or remove.
pub const MAX_PATH_DEPTH: usize = 256;

// A generation adds one level (`..<timestamp>/`) on top of the item path;
// keep a wide margin below every walker's frame limit.
const _: () = assert!(MAX_PATH_DEPTH + 2 < rk_mount::DEFAULT_MAX_DEPTH);

/// Highest permitted item mode (`0777`).
pub const MAX_MODE: u32 = 0o777;

/// One file to project into a volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileProjection {
    /// File contents.
    pub data: Vec<u8>,
    /// File mode (`0..=0o777`).
    pub mode: u32,
    /// Optional owner UID (bound SA tokens with a uniform `runAsUser`).
    pub fs_user: Option<u32>,
}

impl FileProjection {
    /// A projection with `data` and `mode` and no owner override.
    #[must_use]
    pub fn new(data: impl Into<Vec<u8>>, mode: u32) -> Self {
        Self {
            data: data.into(),
            mode,
            fs_user: None,
        }
    }
}

/// Relative path → file. `BTreeMap` keeps write order deterministic.
pub type Payload = BTreeMap<String, FileProjection>;

/// Validates a payload item path exactly like upstream `validatePath`:
/// non-empty, ≤ 4096 bytes, relative, no component > 255 bytes, no `..`
/// component and **not starting with `..`** (which reserves `..data`,
/// `..data_tmp` and `..<timestamp>` for the writer). Additionally (beyond
/// upstream) at most [`MAX_PATH_DEPTH`] components after cleaning, so every
/// accepted path stays within the fd-only walkers' depth limit.
///
/// The reserved-prefix check runs on the *cleaned* path
/// ([`clean_item_path`]), so `./..data`, `.//..data_tmp` or
/// `./..2026_12_03_10_00_00.1` cannot slip a writer-reserved name into the
/// volume root.
///
/// # Errors
/// [`Error::InvalidItemPath`].
pub fn validate_item_path(path: &str) -> Result<()> {
    let invalid = |reason| Error::InvalidItemPath {
        path: path.to_owned(),
        reason,
    };
    if path.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if path.len() > MAX_PATH_LENGTH {
        return Err(invalid("longer than 4096 bytes"));
    }
    if path.starts_with('/') {
        return Err(invalid("must be a relative path"));
    }
    if path.contains('\0') {
        return Err(invalid("contains a NUL byte"));
    }
    for component in path.split('/') {
        if component == ".." {
            return Err(invalid("must not contain '..'"));
        }
        if component.len() > MAX_FILE_NAME_LENGTH {
            return Err(invalid("path component longer than 255 bytes"));
        }
    }
    if path
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .count()
        > MAX_PATH_DEPTH
    {
        return Err(invalid("more than 256 path components"));
    }
    let cleaned = clean_item_path(path);
    if cleaned.starts_with("..") || top_level(&cleaned).starts_with("..") {
        return Err(invalid("must not start with '..'"));
    }
    Ok(())
}

/// Validates a file mode (`0..=0o777`).
///
/// # Errors
/// [`Error::InvalidMode`].
pub fn validate_mode(path: &str, mode: u32) -> Result<()> {
    if mode > MAX_MODE {
        return Err(Error::InvalidMode {
            path: path.to_owned(),
            mode,
        });
    }
    Ok(())
}

/// Cleans a validated path (`filepath.Clean` for relative paths without
/// `..`): drops empty and `.` components.
#[must_use]
pub fn clean_item_path(path: &str) -> String {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    parts.join("/")
}

/// Validates and cleans a whole payload.
///
/// # Errors
/// [`Error::InvalidItemPath`] / [`Error::InvalidMode`]; also rejects two
/// keys that clean to the same path, or a path that is both a file and a
/// directory prefix of another.
pub fn validate_payload(payload: &Payload) -> Result<Payload> {
    let mut clean = Payload::new();
    for (path, file) in payload {
        validate_item_path(path)?;
        validate_mode(path, file.mode)?;
        let cleaned = clean_item_path(path);
        if cleaned.is_empty() {
            return Err(Error::InvalidItemPath {
                path: path.clone(),
                reason: "cleans to an empty path",
            });
        }
        if clean.insert(cleaned, file.clone()).is_some() {
            return Err(Error::InvalidItemPath {
                path: path.clone(),
                reason: "duplicate path after cleaning",
            });
        }
    }
    for path in clean.keys() {
        let mut prefix = path.as_str();
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            if clean.contains_key(parent) {
                return Err(Error::InvalidItemPath {
                    path: path.clone(),
                    reason: "a parent directory of this path is also a file",
                });
            }
            prefix = parent;
        }
    }
    Ok(clean)
}

/// The user-visible top-level name of a payload path (`a/b/c` → `a`).
#[must_use]
pub fn top_level(path: &str) -> &str {
    path.split_once('/').map_or(path, |(top, _)| top)
}
