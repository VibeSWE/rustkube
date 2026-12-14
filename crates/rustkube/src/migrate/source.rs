//! The source-neutral view of a snapshot: the live keyspace at the source's head
//! revision, exactly as the source recorded it (keys, raw values, per-key revisions).

use std::cell::RefCell;
use std::path::Path;

use super::{Error, ErrorKind, bolt, bundle, sqlite};

/// One live key of the source keyspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceKv {
    /// Storage key (`/registry/...`).
    pub key: Vec<u8>,
    /// Raw stored value (protobuf envelope or JSON).
    pub value: Vec<u8>,
    /// Source revision that created the key.
    pub create_rev: u64,
    /// Source revision of the last modification.
    pub mod_rev: u64,
    /// Modifications since creation (`1` on create).
    pub version: u64,
    /// Bound etcd lease (`0` = none).
    pub lease: i64,
}

/// Which reader produced a [`Source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// etcd v3 bbolt snapshot (`etcdctl snapshot save`, `k3s etcd-snapshot`).
    Etcd,
    /// K3s / kine SQLite `state.db` (its `-wal` sidecar must hold no frame).
    Sqlite,
    /// JSON object export (`kubectl get -o json` `List`s).
    Bundle,
}

impl Format {
    /// Stable name (`etcd`, `sqlite`, `bundle`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Etcd => "etcd",
            Self::Sqlite => "sqlite",
            Self::Bundle => "bundle",
        }
    }

    /// Parses `--format` (`auto` is `None`).
    pub fn parse(s: &str) -> Result<Option<Self>, String> {
        match s {
            "auto" => Ok(None),
            "etcd" => Ok(Some(Self::Etcd)),
            "sqlite" | "kine" => Ok(Some(Self::Sqlite)),
            "bundle" | "json" => Ok(Some(Self::Bundle)),
            o => Err(format!("unknown --format `{o}` (auto|etcd|sqlite|bundle)")),
        }
    }
}

/// A key the source reader itself refused (e.g. an unmappable bundle item).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceReject {
    /// What the item was (key or `<apiVersion>/<kind> <ns>/<name>`).
    pub key: String,
    /// Why it was refused.
    pub reason: String,
    /// `--skip-rejects` cannot drop it (RC16FA-04-E: an unkeyable DRA item).
    pub mandatory: bool,
}

/// The live keyspace of one snapshot.
#[derive(Debug)]
pub struct Source {
    /// Reader used.
    pub format: Format,
    /// Live keys (any order; the planner sorts).
    pub kvs: Vec<SourceKv>,
    /// Source head revision (`>=` every `mod_rev`).
    pub head_rev: u64,
    /// Source compaction floor (`0` = unknown / never compacted).
    pub compacted_rev: u64,
    /// Items the reader could not turn into keys.
    pub rejects: Vec<SourceReject>,
    /// Integrity facts worth reporting (e.g. a verified SHA-256 trailer).
    pub notes: Vec<String>,
}

/// Detects the format of `data` from its leading bytes.
#[must_use]
pub fn detect(data: &[u8]) -> Option<Format> {
    if sqlite::looks_like(data) {
        return Some(Format::Sqlite);
    }
    if bolt::looks_like(data) {
        return Some(Format::Etcd);
    }
    let first = data.iter().find(|b| !b.is_ascii_whitespace());
    matches!(first, Some(b'{' | b'[')).then_some(Format::Bundle)
}

/// DO-NOT-LAND negative control: the r10 test seam, grafted onto r9c.
/// A [`observe_sqlite_read`] observer.
pub type Observer = Box<dyn FnMut(&str)>;

thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = const { RefCell::new(None) };
}

/// Test seam, never set by the shipped binary: `observer` runs on this thread at each
/// named stage of a SQLite source read — `"opened"` (the input is open and its
/// identity taken, nothing else resolved) and `"pinned"` (its directory, database and
/// sidecars are pinned and checked; the payload is not read yet) — so a test can
/// change the file system deterministically inside those windows. Returns the
/// previous observer.
#[doc(hidden)]
pub fn observe_sqlite_read(observer: Option<Observer>) -> Option<Observer> {
    OBSERVER.with(|o| core::mem::replace(&mut *o.borrow_mut(), observer))
}

fn stage(at: &str) {
    OBSERVER.with(|o| {
        if let Some(f) = o.borrow_mut().as_mut() {
            f(at);
        }
    });
}

/// Reads the snapshot at `path` (`format = None` detects it).
pub fn read(path: &Path, format: Option<Format>) -> Result<Source, Error> {
    let data = std::fs::read(path).map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("read snapshot `{}`: {e}", path.display()),
        )
    })?;
    let Some(format) = format.or_else(|| detect(&data)) else {
        return Err(Error::new(
            ErrorKind::Unsupported,
            format!(
                "`{}` is neither an etcd v3 (bbolt) snapshot, a SQLite database nor a JSON bundle",
                path.display()
            ),
        ));
    };
    match format {
        Format::Etcd => bolt::read_etcd(&data),
        Format::Sqlite => {
            stage("opened");
            let (data, wal) = read_sqlite_pair(path)?;
            sqlite::read_kine(&data, wal.as_deref())
        }
        Format::Bundle => bundle::read_bundle(&data),
    }
}

fn io_err(what: &Path, e: &std::io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("read `{}`: {e}", what.display()))
}

fn ambiguous(msg: &str) -> Error {
    Error::new(
        ErrorKind::Refused,
        format!(
            "{msg}: copy state.db (with its state.db-wal, if any) into one fresh directory \
             and import the copy; nothing was written"
        ),
    )
}

/// `path` with `-wal` appended.
fn wal_of(path: &Path) -> std::path::PathBuf {
    let mut w = path.as_os_str().to_owned();
    w.push("-wal");
    w.into()
}

/// RC16FA-03-D: reads a SQLite database and its `-wal` sidecar from ONE resolved
/// path. SQLite's unix VFS resolves symlinks before it derives the WAL name, so the
/// sidecar of a symlinked `state.db` is the real file's, never the alias's: both
/// reads use the canonical path, and the database is read through the descriptor
/// whose identity was checked. Ambiguous names are refused: a database with more
/// than one hard link (another name may carry its own sidecar), an alias whose own
/// `-wal` is a different file or a dangling link, and a dangling sidecar link.
fn read_sqlite_pair(path: &Path) -> Result<(Vec<u8>, Option<Vec<u8>>), Error> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let real = std::fs::canonicalize(path).map_err(|e| io_err(path, &e))?;
    let mut f = std::fs::File::open(&real).map_err(|e| io_err(&real, &e))?;
    let m = f.metadata().map_err(|e| io_err(&real, &e))?;
    if m.nlink() > 1 {
        return Err(ambiguous(&format!(
            "`{}` has {} hard links, so its -wal sidecar is ambiguous",
            real.display(),
            m.nlink()
        )));
    }
    stage("pinned");
    let mut data = Vec::new();
    f.read_to_end(&mut data).map_err(|e| io_err(&real, &e))?;
    let real_wal = wal_of(&real);
    let wal = match std::fs::read(&real_wal) {
        Ok(w) => Some(w),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(&real_wal).is_ok() {
                return Err(ambiguous(&format!(
                    "`{}` is a dangling link",
                    real_wal.display()
                )));
            }
            None
        }
        Err(e) => return Err(io_err(&real_wal, &e)),
    };
    let alias_wal = wal_of(path);
    match std::fs::symlink_metadata(&alias_wal) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&alias_wal, &e)),
        Ok(_) => {
            // The same file reached through a symlinked directory is fine; a second
            // sidecar, or a dangling one, is not.
            let same = match (std::fs::metadata(&alias_wal), std::fs::metadata(&real_wal)) {
                (Ok(a), Ok(r)) => (a.dev(), a.ino()) == (r.dev(), r.ino()),
                _ => false,
            };
            if !same {
                return Err(ambiguous(&format!(
                    "`{}` resolves to `{}`, but `{}` is not that file's -wal sidecar (a \
                     different file or a dangling link)",
                    path.display(),
                    real.display(),
                    alias_wal.display()
                )));
            }
        }
    }
    Ok((data, wal))
}
