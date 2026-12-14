//! The source-neutral view of a snapshot: the live keyspace at the source's head
//! revision, exactly as the source recorded it (keys, raw values, per-key revisions).

use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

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

/// How many leading bytes format detection reads before a reader is chosen
/// (RC16FA-03-G): every format's magic sits inside them, and so does a bundle's first
/// non-blank byte unless it is preceded by that much whitespace (then the rest is
/// read too).
const HEADER_LEN: u64 = 4096;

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

/// Reads the snapshot at `path` (`format = None` detects it). The input is opened
/// once and its payload read once (RC16FA-03-G): the format is detected from a short
/// header, and a SQLite database is then pinned and checked ([`read_sqlite`]) before
/// the rest of it is read.
pub fn read(path: &Path, format: Option<Format>) -> Result<Source, Error> {
    let mut f = File::open(path).map_err(|e| io_err(path, &e))?;
    let mut data = Vec::new();
    f.by_ref()
        .take(HEADER_LEN)
        .read_to_end(&mut data)
        .map_err(|e| io_err(path, &e))?;
    let mut whole = u64::try_from(data.len()).is_ok_and(|n| n < HEADER_LEN);
    let unsupported = || {
        Error::new(
            ErrorKind::Unsupported,
            format!(
                "`{}` is neither an etcd v3 (bbolt) snapshot, a SQLite database nor a JSON bundle",
                path.display()
            ),
        )
    };
    let format = match format.or_else(|| detect(&data)) {
        Some(fmt) => fmt,
        None if whole => return Err(unsupported()),
        None => {
            f.read_to_end(&mut data).map_err(|e| io_err(path, &e))?;
            whole = true;
            detect(&data).ok_or_else(unsupported)?
        }
    };
    if format == Format::Sqlite {
        return read_sqlite(path, f, data);
    }
    if !whole {
        f.read_to_end(&mut data).map_err(|e| io_err(path, &e))?;
    }
    if format == Format::Etcd {
        bolt::read_etcd(&data)
    } else {
        bundle::read_bundle(&data)
    }
}

fn io_err(what: &Path, e: &std::io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("read `{}`: {e}", what.display()))
}

fn os_err(what: &Path, e: Errno) -> Error {
    io_err(what, &e.into())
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

/// RC16FA-03-F: the source changed while it was being opened or read.
fn changed(path: &Path, what: &str) -> Error {
    Error::new(
        ErrorKind::Refused,
        format!(
            "`{}` changed while it was read ({what}): stop K3s and import a stable copy of \
             state.db (with its state.db-wal, if any); nothing was written",
            path.display()
        ),
    )
}

/// RC16FA-03-H: an error resolving or opening the input's directories after the input
/// itself was opened. A path component that is gone (or no longer a directory) means
/// the source moved under the import: refused like any other change, not an I/O error
/// (a source missing from the outset fails before this, at the first open).
fn vanished(path: &Path, what: &Path, e: Errno) -> Error {
    if e == Errno::NOENT || e == Errno::NOTDIR {
        changed(path, "a directory on its path disappeared")
    } else {
        os_err(what, e)
    }
}

/// [`vanished`] for a `std::io::Error`.
fn vanished_io(path: &Path, what: &Path, e: &std::io::Error) -> Error {
    Errno::from_io_error(e).map_or_else(|| io_err(what, e), |n| vanished(path, what, n))
}

/// `name` with `-wal` appended.
fn wal_name(name: &OsStr) -> OsString {
    let mut w = name.to_owned();
    w.push("-wal");
    w
}

/// The `(dev, ino)` identity of a stat.
const fn ident(st: &Stat) -> (u64, u64) {
    (st.st_dev, st.st_ino)
}

/// The parent directory and file name of `path`.
fn split(path: &Path) -> Result<(&Path, &OsStr), Error> {
    match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) => Ok((
            if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            },
            name,
        )),
        _ => Err(Error::new(
            ErrorKind::Io,
            format!("`{}` names no file", path.display()),
        )),
    }
}

/// Opens directory `dir` (its last component must not be a symlink) of the input
/// `path`.
fn open_dir(path: &Path, dir: &Path) -> Result<OwnedFd, Error> {
    rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| vanished(path, dir, e))
}

/// Opens `name` relative to the pinned `dir` without following a symlink or blocking,
/// only as a regular file: `Ok(None)` when it does not exist; a symlink (dangling or
/// not) or any other file type is refused.
fn open_regular(dir: &OwnedFd, name: &OsStr, shown: &Path) -> Result<Option<(File, Stat)>, Error> {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(e) if e == Errno::NOENT => return Ok(None),
        Err(e) if e == Errno::LOOP => {
            return Err(ambiguous(&format!(
                "`{}` is a symlink (possibly dangling), so the database's -wal sidecar is \
                 ambiguous",
                shown.display()
            )));
        }
        Err(e) => return Err(os_err(shown, e)),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| os_err(shown, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(ambiguous(&format!(
            "`{}` is not a regular file",
            shown.display()
        )));
    }
    Ok(Some((File::from(fd), st)))
}

/// The identity, link count and size of the entry `name` in `dir`, not following a
/// symlink (`None`: absent).
fn stat_at(dir: &OwnedFd, name: &OsStr, shown: &Path) -> Result<Option<Stat>, Error> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(st)),
        Err(e) if e == Errno::NOENT => Ok(None),
        Err(e) => Err(os_err(shown, e)),
    }
}

/// What [`read_sqlite`] pinned: the database's directory, the database and its
/// sidecar, and (for an alias) the alias's directory.
struct Pinned {
    real: PathBuf,
    dir: OwnedFd,
    dir_st: Stat,
    db: Stat,
    wal: Option<Stat>,
    /// The pinned sidecar, read through this descriptor.
    wal_file: Option<File>,
    alias: Option<(OwnedFd, OsString)>,
}

impl Pinned {
    /// RC16FA-03-D: an alias's own `-wal` must be absent or the very sidecar pinned
    /// (the same file reached through a symlinked directory); a second sidecar or a
    /// symlink there is refused.
    fn check_alias(&self, path: &Path) -> Result<(), Error> {
        let Some((dir, name)) = &self.alias else {
            return Ok(());
        };
        match stat_at(dir, name, path)? {
            None => Ok(()),
            Some(a) if self.wal.as_ref().is_some_and(|w| ident(w) == ident(&a)) => Ok(()),
            Some(_) => Err(ambiguous(&format!(
                "`{}` resolves to `{}`, but `{}-wal` is not that file's -wal sidecar (a \
                 different file or a link)",
                path.display(),
                self.real.display(),
                path.display()
            ))),
        }
    }

    /// RC16FA-03-F: after the read, the path still resolves to the pinned directory,
    /// whose entries still name the pinned database and sidecar (presence, identity,
    /// size), and the database still has one link and the size that was read.
    fn recheck(
        &self,
        path: &Path,
        db: &File,
        len: usize,
        wal_len: Option<usize>,
    ) -> Result<(), Error> {
        let real = std::fs::canonicalize(path).map_err(|_gone| changed(path, "its path"))?;
        let (dir_path, name) = split(&self.real)?;
        let dir_now = rustix::fs::stat(dir_path).map_err(|_gone| changed(path, "its directory"))?;
        if real != self.real || ident(&dir_now) != ident(&self.dir_st) {
            return Err(changed(path, "its directory was moved or replaced"));
        }
        let db_now = rustix::fs::fstat(db).map_err(|e| os_err(path, e))?;
        let size = |st: &Stat| u64::try_from(st.st_size).ok();
        let same_db = ident(&db_now) == ident(&self.db)
            && db_now.st_nlink == 1
            && size(&db_now) == size(&self.db)
            && size(&db_now) == u64::try_from(len).ok();
        let named = stat_at(&self.dir, name, path)?.is_some_and(|st| ident(&st) == ident(&self.db));
        if !same_db || !named {
            return Err(changed(path, "the database"));
        }
        let wal_now = stat_at(&self.dir, &wal_name(name), path)?;
        let same_wal = match (&self.wal, &wal_now) {
            (None, None) => wal_len.is_none(),
            (Some(a), Some(b)) => {
                ident(a) == ident(b)
                    && size(a) == size(b)
                    && size(b) == wal_len.and_then(|n| u64::try_from(n).ok())
            }
            _ => false,
        };
        if !same_wal {
            return Err(changed(path, "its -wal sidecar"));
        }
        self.check_alias(path)
    }
}

/// RC16FA-03-D/F/G: reads a SQLite database (`f`, opened at `path`, whose first bytes
/// are `data`) and its `-wal` sidecar from ONE pinned directory. SQLite's unix VFS
/// resolves symlinks before it derives the WAL name, so the sidecar of a symlinked
/// `state.db` is the real file's: the resolved directory is pinned by a descriptor,
/// the database and sidecar are opened relative to it (never following a symlink),
/// and the database there must be the very file that was opened and detected
/// (`dev`, `ino`). Refused: a database with more than one hard link, a symlinked or
/// non-regular sidecar, an alias whose own `-wal` is another file, a sidecar that may
/// hold frames (from its size, before the payload is read), and any change of the
/// path, directory, database or sidecar between pinning and the end of the read.
fn read_sqlite(path: &Path, mut f: File, mut data: Vec<u8>) -> Result<Source, Error> {
    let input = rustix::fs::fstat(&f).map_err(|e| os_err(path, e))?;
    stage("opened");
    let mut p = pin(path, &input)?;
    if let Some(w) = &p.wal {
        sqlite::check_wal_len(u64::try_from(w.st_size).unwrap_or(u64::MAX))?;
    }
    stage("pinned");
    f.read_to_end(&mut data).map_err(|e| io_err(path, &e))?;
    let wal = match p.wal_file.take() {
        Some(w) => {
            let mut bytes = Vec::new();
            w.take(sqlite::MIN_WAL_LEN)
                .read_to_end(&mut bytes)
                .map_err(|e| io_err(path, &e))?;
            Some(bytes)
        }
        None => None,
    };
    p.recheck(path, &f, data.len(), wal.as_ref().map(Vec::len))?;
    sqlite::read_kine(&data, wal.as_deref())
}

/// Pins the directory of `path`'s resolved database, the database (which must be the
/// file `input` describes) and its sidecar; see [`read_sqlite`].
fn pin(path: &Path, input: &Stat) -> Result<Pinned, Error> {
    let real = std::fs::canonicalize(path).map_err(|e| vanished_io(path, path, &e))?;
    let (dir_path, name) = split(&real)?;
    let dir = open_dir(path, dir_path)?;
    let dir_st = rustix::fs::fstat(&dir).map_err(|e| os_err(dir_path, e))?;
    let db = match open_regular(&dir, name, &real) {
        Ok(Some((_, st))) if ident(&st) == ident(input) => st,
        Ok(_) | Err(_) => return Err(changed(path, "it no longer names the opened database")),
    };
    if db.st_nlink > 1 {
        return Err(ambiguous(&format!(
            "`{}` has {} hard links, so its -wal sidecar is ambiguous",
            real.display(),
            db.st_nlink
        )));
    }
    let wal_path = real.with_file_name(wal_name(name));
    let (wal_file, wal) = open_regular(&dir, &wal_name(name), &wal_path)?.unzip();
    let abs = std::path::absolute(path).map_err(|e| vanished_io(path, path, &e))?;
    let alias = if abs == real {
        None
    } else {
        let (alias_dir, alias_name) = split(&abs)?;
        let d = rustix::fs::open(
            alias_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| vanished(path, alias_dir, e))?;
        Some((d, wal_name(alias_name)))
    };
    let p = Pinned {
        real,
        dir,
        dir_st,
        db,
        wal,
        wal_file,
        alias,
    };
    p.check_alias(path)?;
    Ok(p)
}
