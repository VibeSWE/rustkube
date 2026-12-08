//! Volume payloads and per-item `path` / `mode` validation (upstream
//! `atomic_writer.go` `validatePath` + API validation parity).

use std::borrow::Cow;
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
    validate_payload_cow(payload).map(Cow::into_owned)
}

/// `true` when [`clean_item_path`] would return `path` unchanged and
/// non-empty: no empty and no `.` component (no allocation).
fn is_clean_item_path(path: &str) -> bool {
    path.split('/').all(|c| !c.is_empty() && c != ".")
}

/// [`validate_payload`] without copying a payload whose keys are already
/// clean (plain item paths, and every payload a previous
/// [`validate_payload`] returned): same checks, in the same order, with the
/// same errors. A payload with any unclean key takes the copying path.
///
/// # Errors
/// As [`validate_payload`].
pub(crate) fn validate_payload_cow(payload: &Payload) -> Result<Cow<'_, Payload>> {
    if !payload.keys().all(|k| is_clean_item_path(k)) {
        return validate_payload_owned(payload).map(Cow::Owned);
    }
    // Every key cleans to itself, is non-empty and (map keys) unique, so
    // the cleaned-empty and duplicate checks of the owned path can never
    // fire and the cleaned map would equal `payload` key for key.
    for (path, file) in payload {
        validate_item_path(path)?;
        validate_mode(path, file.mode)?;
    }
    reject_file_parents(payload)?;
    Ok(Cow::Borrowed(payload))
}

fn validate_payload_owned(payload: &Payload) -> Result<Payload> {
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
    reject_file_parents(&clean)?;
    Ok(clean)
}

/// Rejects a (cleaned) path that is both a file and a directory prefix of
/// another, reporting the first offender in key order.
fn reject_file_parents(clean: &Payload) -> Result<()> {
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
    Ok(())
}

/// The user-visible top-level name of a payload path (`a/b/c` → `a`).
#[must_use]
pub fn top_level(path: &str) -> &str {
    path.split_once('/').map_or(path, |(top, _)| top)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{FileProjection, Payload, validate_payload, validate_payload_cow};
    use crate::error::{Error, Result};

    /// The pre-`Cow` `validate_payload`, verbatim, kept as the reference.
    fn reference(payload: &Payload) -> Result<Payload> {
        let mut clean = Payload::new();
        for (path, file) in payload {
            super::validate_item_path(path)?;
            super::validate_mode(path, file.mode)?;
            let cleaned = super::clean_item_path(path);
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

    fn payload(items: &[(&str, u32)]) -> Payload {
        items
            .iter()
            .map(|(p, m)| {
                (
                    (*p).to_owned(),
                    FileProjection::new(p.as_bytes().to_vec(), *m),
                )
            })
            .collect()
    }

    /// Same result (payload or exact error) as the reference for clean,
    /// unclean, conflicting and invalid payloads; borrowed exactly when
    /// every key is already clean and validation succeeds.
    #[test]
    fn cow_validation_matches_reference() {
        let deep = vec!["d"; super::MAX_PATH_DEPTH + 1].join("/");
        let long = "x".repeat(super::MAX_FILE_NAME_LENGTH + 1);
        let cases: Vec<(Payload, bool)> = vec![
            (payload(&[]), true),
            (
                payload(&[("token", 0o600), ("dir/sub/ca.crt", 0o644)]),
                true,
            ),
            (payload(&[("a", 0o644), ("a/b", 0o644)]), true),
            (payload(&[("a/b/c", 0o644), ("a/b", 0o644)]), true),
            (
                payload(&[("./token", 0o600), ("dir//sub/ca.crt", 0o644)]),
                false,
            ),
            (payload(&[("a", 0o644), ("./a", 0o600)]), false),
            (payload(&[("./a", 0o644), ("a/b", 0o644)]), false),
            (payload(&[("a/", 0o644), ("b", 0o644)]), false),
            (payload(&[("..data", 0o644)]), true),
            (payload(&[("./..data", 0o644)]), false),
            (payload(&[("a/../b", 0o644)]), true),
            (payload(&[("/abs", 0o644)]), false),
            (payload(&[("", 0o644)]), false),
            (payload(&[(".", 0o644)]), false),
            (payload(&[("./.", 0o644), ("z", 0o644)]), false),
            (payload(&[("nul\0", 0o644)]), true),
            (payload(&[(long.as_str(), 0o644)]), true),
            (payload(&[(deep.as_str(), 0o644)]), true),
            (payload(&[("a", 0o1000), ("b/..", 0o644)]), true),
            (payload(&[("a", 0o644), ("b", 0o7777)]), true),
            (payload(&[("./a", 0o644), ("b", 0o7777)]), false),
        ];
        for (i, (p, clean_keys)) in cases.iter().enumerate() {
            let want = format!("{:?}", reference(p));
            assert_eq!(format!("{:?}", validate_payload(p)), want, "case {i}");
            let cow = validate_payload_cow(p);
            let borrowed = matches!(cow, Ok(Cow::Borrowed(_)));
            assert_eq!(
                format!("{:?}", cow.map(Cow::into_owned)),
                want,
                "case {i} (cow)"
            );
            assert_eq!(
                borrowed,
                *clean_keys && reference(p).is_ok(),
                "case {i}: borrowed"
            );
        }
    }
}
