//! The CNI settings a node's kubelet runs with, persisted under its data
//! dir when the node starts (`<data-dir>/cni/node-cni-settings.json`), so
//! `rustkube uninstall` runs every CNI `DEL` with the plugin search path the
//! node's `ADD`s used (F-322) instead of re-deriving it from config files,
//! unit environment and quoting at uninstall time.
//!
//! The file sits next to the CNI result journals (their scans only take
//! `*.rkcni.*` names) and is replaced atomically (temp file, `fsync`,
//! `rename`, directory `fsync`). The node's CNI runtime exists only once
//! that write is durable ([`recorded_runtime`]): a failure fails the node's
//! startup, so no `ADD` ever runs under settings the record does not reflect
//! (durability over availability, F-322 R3-2). A
//! changed search path keeps the earlier dirs as [`NodeCniSettings::previous_bin_dirs`]
//! (searched after the current ones), so attachments added before a
//! `--cni-bin-dir` change are still deleted by their own plugins.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

/// File name under `<data-dir>/cni`.
pub const FILE_NAME: &str = "node-cni-settings.json";
/// Format version of the file.
pub const SCHEMA_VERSION: u64 = 1;
/// Most earlier search-path dirs kept.
pub const MAX_PREVIOUS_BIN_DIRS: usize = 16;
/// Largest accepted file.
pub const MAX_BYTES: u64 = 64 * 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// A node's effective CNI settings.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NodeCniSettings {
    /// Network config dir.
    pub conf_dir: PathBuf,
    /// Plugin search path, in order (absolute dirs).
    pub bin_dirs: Vec<PathBuf>,
    /// Dirs of earlier search paths not in [`Self::bin_dirs`], newest first.
    pub previous_bin_dirs: Vec<PathBuf>,
}

impl NodeCniSettings {
    /// The search path for a `DEL` of any attachment this node added:
    /// [`Self::bin_dirs`], then [`Self::previous_bin_dirs`].
    #[must_use]
    pub fn search_path(&self) -> Vec<PathBuf> {
        let mut out = self.bin_dirs.clone();
        for d in &self.previous_bin_dirs {
            if !out.contains(d) {
                out.push(d.clone());
            }
        }
        out
    }

    fn to_json(&self) -> Result<String, String> {
        let strs = |v: &[PathBuf]| -> Result<Vec<String>, String> {
            v.iter().map(|p| path_str(p).map(str::to_owned)).collect()
        };
        Ok(json!({
            "schemaVersion": SCHEMA_VERSION,
            "confDir": path_str(&self.conf_dir)?,
            "binDirs": strs(&self.bin_dirs)?,
            "previousBinDirs": strs(&self.previous_bin_dirs)?,
        })
        .to_string())
    }

    fn from_json(text: &str) -> Result<Self, String> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        match v.get("schemaVersion").and_then(Value::as_u64) {
            Some(SCHEMA_VERSION) => {}
            other => return Err(format!("unsupported schemaVersion {other:?}")),
        }
        let dirs = |key: &str| -> Result<Vec<PathBuf>, String> {
            let Some(arr) = v.get(key) else {
                return Ok(Vec::new());
            };
            let arr = arr
                .as_array()
                .ok_or_else(|| format!("{key} is not a list"))?;
            arr.iter()
                .map(|d| {
                    let s = d.as_str().ok_or_else(|| format!("{key}: not a string"))?;
                    let p = PathBuf::from(s);
                    if p.is_absolute() {
                        Ok(p)
                    } else {
                        Err(format!("{key}: {s:?} is not absolute"))
                    }
                })
                .collect()
        };
        let conf_dir = v
            .get("confDir")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .unwrap_or_default();
        let bin_dirs = dirs("binDirs")?;
        if bin_dirs.is_empty() {
            return Err("binDirs is empty".to_owned());
        }
        Ok(Self {
            conf_dir,
            bin_dirs,
            previous_bin_dirs: dirs("previousBinDirs")?,
        })
    }
}

fn path_str(p: &Path) -> Result<&str, String> {
    p.to_str()
        .ok_or_else(|| format!("{} is not UTF-8", p.display()))
}

/// `<data-dir>/cni/node-cni-settings.json`.
#[must_use]
pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join("cni").join(FILE_NAME)
}

/// The settings persisted in `data_dir` (`None`: no file, e.g. a node
/// started by a binary that did not write one).
///
/// # Errors
/// The file is not a regular file, unreadable, too large or malformed.
pub fn load(data_dir: &Path) -> Result<Option<NodeCniSettings>, String> {
    let p = path(data_dir);
    let meta = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", p.display()));
    }
    let mut text = String::new();
    File::open(&p)
        .and_then(|f| f.take(MAX_BYTES + 1).read_to_string(&mut text))
        .map_err(|e| format!("{}: {e}", p.display()))?;
    decode(&text, &p).map(Some)
}

/// The settings in `text`, read from `at` (named in errors), for a reader
/// that opened the file itself (uninstall opens it without following
/// symlinks or crossing mounts). At most [`MAX_BYTES`] + 1 bytes need to be
/// read.
///
/// # Errors
/// `text` is too large or malformed.
pub fn decode(text: &str, at: &Path) -> Result<NodeCniSettings, String> {
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_BYTES {
        return Err(format!("{}: larger than {MAX_BYTES} bytes", at.display()));
    }
    NodeCniSettings::from_json(text).map_err(|e| format!("{}: {e}", at.display()))
}

/// Persists `conf_dir` / `bin_dirs` as `data_dir`'s settings, keeping the
/// dirs of a different earlier search path as previous ones. Unchanged
/// settings are not rewritten.
///
/// # Errors
/// A path is not UTF-8, the earlier record exists but cannot be read (its
/// dirs would be lost: never overwritten), or the file cannot be written
/// durably.
pub fn record(data_dir: &Path, conf_dir: &Path, bin_dirs: &[PathBuf]) -> Result<(), String> {
    let earlier = load(data_dir).map_err(|e| {
        format!(
            "the earlier record cannot be read ({e}): fix or remove it; its plugin dirs are \
             what `rustkube uninstall` deletes the earlier pods' networks with"
        )
    })?;
    let mut previous: Vec<PathBuf> = Vec::new();
    if let Some(e) = &earlier {
        for d in e.bin_dirs.iter().chain(&e.previous_bin_dirs) {
            if !bin_dirs.contains(d) && !previous.contains(d) {
                previous.push(d.clone());
            }
        }
    }
    previous.truncate(MAX_PREVIOUS_BIN_DIRS);
    let settings = NodeCniSettings {
        conf_dir: conf_dir.to_path_buf(),
        bin_dirs: bin_dirs.to_vec(),
        previous_bin_dirs: previous,
    };
    if earlier.as_ref() == Some(&settings) {
        return Ok(());
    }
    write_atomic(&path(data_dir), settings.to_json()?.as_bytes())
}

/// The node's CNI runtime (`conf_dir`, `bin_dirs`, journals in
/// `<data_dir>/cni`), returned only after [`record`] made exactly these
/// settings durable: the caller fails the node's startup on `Err`, so it
/// never runs an `ADD` with a search path its record does not hold (a
/// stale record would send `rustkube uninstall`'s `DEL`s to the old dirs).
///
/// # Errors
/// As [`record`].
pub fn recorded_runtime(
    data_dir: &Path,
    conf_dir: PathBuf,
    bin_dirs: Vec<PathBuf>,
) -> Result<rk_cni::CniRuntime, String> {
    record(data_dir, &conf_dir, &bin_dirs).map_err(|e| {
        format!(
            "persist the node's CNI settings in {}: {e}",
            path(data_dir).display()
        )
    })?;
    Ok(rk_cni::CniRuntime::new(rk_cni::CniRuntimeConfig {
        conf_dir,
        bin_dirs,
        state_dir: data_dir.join("cni"),
        ..rk_cni::CniRuntimeConfig::default()
    }))
}

#[cfg(test)]
thread_local! {
    /// Test fault: the next write fails after its temp file is durable,
    /// before the `rename`.
    static FAIL_BEFORE_RENAME: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = target
        .parent()
        .ok_or_else(|| format!("{}: no parent dir", target.display()))?;
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{FILE_NAME}.tmp-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        drop(f);
        #[cfg(test)]
        if FAIL_BEFORE_RENAME.with(|c| c.replace(false)) {
            return Err(format!("rename {}: injected failure", tmp.display()));
        }
        fs::rename(&tmp, target)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), target.display()))?;
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("fsync {}: {e}", dir.display()))
    })();
    if res.is_err() {
        drop(fs::remove_file(&tmp));
    }
    res
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn pb(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn record_then_load_round_trips_and_keeps_earlier_dirs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path();
        assert_eq!(load(data).unwrap(), None);
        record(
            data,
            Path::new("/etc/cni/net.d"),
            &[pb("/opt/a"), pb("/opt/b")],
        )
        .unwrap();
        let s = load(data).unwrap().unwrap();
        assert_eq!(s.conf_dir, pb("/etc/cni/net.d"));
        assert_eq!(s.bin_dirs, [pb("/opt/a"), pb("/opt/b")]);
        assert!(s.previous_bin_dirs.is_empty());
        assert_eq!(s.search_path(), [pb("/opt/a"), pb("/opt/b")]);
        // A changed path: the old dirs are searched after the new ones.
        record(
            data,
            Path::new("/etc/cni/net.d"),
            &[pb("/opt/b"), pb("/opt/c")],
        )
        .unwrap();
        let s = load(data).unwrap().unwrap();
        assert_eq!(s.previous_bin_dirs, [pb("/opt/a")]);
        assert_eq!(s.search_path(), [pb("/opt/b"), pb("/opt/c"), pb("/opt/a")]);
        // No temp file is left next to it.
        let names: Vec<String> = fs::read_dir(data.join("cni"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, [FILE_NAME]);
    }

    #[test]
    fn previous_dirs_are_capped() {
        let tmp = tempfile::TempDir::new().unwrap();
        for i in 0..(MAX_PREVIOUS_BIN_DIRS + 4) {
            record(tmp.path(), Path::new("/c"), &[pb(&format!("/opt/{i}"))]).unwrap();
        }
        let s = load(tmp.path()).unwrap().unwrap();
        assert_eq!(s.previous_bin_dirs.len(), MAX_PREVIOUS_BIN_DIRS);
        assert_eq!(
            s.previous_bin_dirs.first(),
            Some(&pb(&format!("/opt/{}", MAX_PREVIOUS_BIN_DIRS + 2)))
        );
    }

    /// R3-2: a node restarted with B whose record write fails before the
    /// rename (A durable from its earlier start) gets no CNI runtime, so its
    /// startup fails and it runs no `ADD` under B; A stays the record, no
    /// temp file is left, and the next successful start records B with A
    /// as an earlier dir.
    #[test]
    fn a_failed_replacement_yields_no_runtime_and_keeps_the_old_record() {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path();
        let conf = pb("/etc/cni/net.d");
        recorded_runtime(data, conf.clone(), vec![pb("/opt/a")]).unwrap();
        FAIL_BEFORE_RENAME.with(|c| c.set(true));
        let e = recorded_runtime(data, conf.clone(), vec![pb("/opt/b")]).unwrap_err();
        assert!(e.contains("injected failure"), "{e}");
        let s = load(data).unwrap().unwrap();
        assert_eq!(s.bin_dirs, [pb("/opt/a")]);
        let names: Vec<String> = fs::read_dir(data.join("cni"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, [FILE_NAME]);
        recorded_runtime(data, conf, vec![pb("/opt/b")]).unwrap();
        assert_eq!(
            load(data).unwrap().unwrap().search_path(),
            [pb("/opt/b"), pb("/opt/a")]
        );
    }

    /// An unreadable earlier record is never overwritten (its dirs are the
    /// only record of where earlier `ADD`s found their plugins).
    #[test]
    fn an_unreadable_earlier_record_refuses_the_write() {
        let tmp = tempfile::TempDir::new().unwrap();
        let p = path(tmp.path());
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "garbage").unwrap();
        let e = recorded_runtime(tmp.path(), pb("/c"), vec![pb("/opt/b")]).unwrap_err();
        assert!(e.contains("earlier record cannot be read"), "{e}");
        assert_eq!(fs::read_to_string(&p).unwrap(), "garbage");
    }

    #[test]
    fn malformed_or_foreign_files_are_errors_not_settings() {
        let tmp = tempfile::TempDir::new().unwrap();
        let p = path(tmp.path());
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        for bad in [
            "nope",
            r#"{"schemaVersion":2,"binDirs":["/opt/a"]}"#,
            r#"{"schemaVersion":1,"binDirs":[]}"#,
            r#"{"schemaVersion":1,"binDirs":["relative/bin"]}"#,
            r#"{"schemaVersion":1,"binDirs":"/opt/a"}"#,
        ] {
            fs::write(&p, bad).unwrap();
            assert!(load(tmp.path()).is_err(), "{bad}");
        }
        fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", &p).unwrap();
        let e = load(tmp.path()).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
    }
}
