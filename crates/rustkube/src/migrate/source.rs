//! The source-neutral view of a snapshot: the live keyspace at the source's head
//! revision, exactly as the source recorded it (keys, raw values, per-key revisions).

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
    /// K3s / kine SQLite `state.db` (plus its `-wal` sidecar).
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
    /// Whether `--skip-rejects` must not drop it (F-329: an unreadable
    /// CustomResourceDefinition would silently drop all of its objects).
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
            let mut wal_path = path.as_os_str().to_owned();
            wal_path.push("-wal");
            let wal = match std::fs::read(&wal_path) {
                Ok(w) => Some(w),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(Error::new(
                        ErrorKind::Io,
                        format!("read `{}`: {e}", Path::new(&wal_path).display()),
                    ));
                }
            };
            sqlite::read_kine(&data, wal.as_deref())
        }
        Format::Bundle => bundle::read_bundle(&data),
    }
}
