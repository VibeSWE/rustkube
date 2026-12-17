//! `cargo xtask apigen`: offline Kubernetes API type + descriptor-table
//! generator (Track 03, node `xtask-apigen`).
//!
//! Input is the checked-in, version-pinned schema IR under `apigen/ir/`
//! (extracted from `k8s.io/api` by `tools/apigen-ir`, cross-checked against
//! `generated.proto`, the Go markers and upstream OpenAPI v3). Output is
//! deterministic Rust per API group: plain structs plus relocation-free
//! `FieldDesc` / `MessageDesc` / SMP / defaults / `KindEntry` tables.
//! Generation is pure Rust and needs neither Go nor the network.
//!
//! * `cargo xtask apigen` regenerates every configured output directory.
//! * `cargo xtask apigen --check` regenerates in memory and fails on any
//!   missing, stale or unexpected file (the Tier-1 CI gate).
//! * `cargo xtask apigen --measure` links all generated tables into a release
//!   probe and reports section sizes and dynamic relocations.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub mod emit;
pub mod ir;
pub mod manifest;
pub mod measure;
pub mod model;
pub mod names;
pub mod sha256;

pub use emit::GeneratedFile;
pub use ir::Ir;
pub use manifest::{DEFAULT_MANIFEST, Manifest};
pub use model::Model;

/// Every way generation can fail. Invariant violations abort generation
/// instead of producing tables that would silently truncate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApigenError {
    /// Filesystem error.
    Io {
        /// Path.
        path: String,
        /// OS error text.
        msg: String,
    },
    /// Malformed JSON.
    Json {
        /// Path.
        path: String,
        /// Parser error text.
        msg: String,
    },
    /// An IR group file does not match the digest recorded in `index.json`.
    IrDigest {
        /// Path.
        file: String,
        /// Digest in the index.
        expected: String,
        /// Digest of the file.
        actual: String,
    },
    /// Structurally invalid IR (dangling reference, bad default, ...).
    Ir(String),
    /// Invalid manifest.
    Manifest(String),
    /// More than 255 fields in one message.
    TooManyFields {
        /// Message.
        msg: String,
        /// Field count.
        n: usize,
    },
    /// More than 255 flattened JSON names in one object.
    TooManyFlatNames {
        /// Message.
        msg: String,
        /// Flattened name count.
        n: usize,
    },
    /// A JSON member sits deeper than 4 field indexes (`Loc.path: [u8; 4]`).
    InlineTooDeep {
        /// Message.
        msg: String,
        /// JSON member (or inline field).
        json: String,
        /// Depth reached.
        depth: usize,
    },
    /// Two fields share a protobuf tag.
    DuplicateTag {
        /// Message.
        msg: String,
        /// Tag.
        tag: u32,
        /// First field.
        first: String,
        /// Second field.
        second: String,
    },
    /// Two members share a JSON name after inline flattening.
    DuplicateJsonName {
        /// Message.
        msg: String,
        /// JSON name.
        name: String,
    },
    /// Rust identifier collision or invalid identifier.
    IdentCollision {
        /// Where.
        scope: String,
        /// Identifier.
        ident: String,
        /// Detail.
        detail: String,
    },
    /// A message carries a custom marshaler that no well-known kind maps.
    CustomMarshaler {
        /// Message.
        msg: String,
        /// Detected methods.
        methods: String,
    },
    /// A field kind / shape outside the supported lattice.
    UnknownKind {
        /// Message.
        msg: String,
        /// Field.
        field: String,
        /// `shape/kind`.
        kind: String,
    },
    /// A path component (directory or file) the generator reads or writes is
    /// a symbolic link; the generator never follows one.
    Symlink(String),
    /// Invalid generated output set (duplicate path, path outside its crate's
    /// output directory).
    Output(String),
    /// A table offset or index does not fit its integer width.
    OffsetOverflow {
        /// Group key.
        group: String,
        /// Table.
        table: &'static str,
        /// Value that did not fit.
        value: usize,
        /// Largest representable value.
        max: usize,
    },
}

impl fmt::Display for ApigenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, msg } => write!(f, "{path}: {msg}"),
            Self::Json { path, msg } => write!(f, "{path}: invalid JSON: {msg}"),
            Self::IrDigest {
                file,
                expected,
                actual,
            } => write!(
                f,
                "{file}: SHA-256 {actual} does not match index.json ({expected}); \
                 regenerate the IR with tools/apigen-ir/refresh.sh instead of editing it"
            ),
            Self::Ir(m) => write!(f, "invalid IR: {m}"),
            Self::Symlink(p) => write!(
                f,
                "{p}: is a symbolic link; apigen refuses to read, write or delete through \
                 symlinks (replace it with a real directory / file)"
            ),
            Self::Output(m) => write!(f, "invalid generated output: {m}"),
            Self::Manifest(m) => write!(f, "invalid manifest: {m}"),
            Self::TooManyFields { msg, n } => write!(
                f,
                "{msg}: {n} fields; field indexes are u8 and 255 is the TAG_LUT sentinel \
                 (max 255)"
            ),
            Self::TooManyFlatNames { msg, n } => {
                write!(
                    f,
                    "{msg}: {n} flattened JSON names (max 255 duplicate-detection slots)"
                )
            }
            Self::InlineTooDeep { msg, json, depth } => write!(
                f,
                "{msg}: JSON member {json} is {depth} field indexes deep through inline structs \
                 (max 4: Loc.path is [u8; 4])"
            ),
            Self::DuplicateTag {
                msg,
                tag,
                first,
                second,
            } => {
                write!(
                    f,
                    "{msg}: protobuf tag {tag} used by both {first} and {second}"
                )
            }
            Self::DuplicateJsonName { msg, name } => {
                write!(
                    f,
                    "{msg}: duplicate JSON name {name:?} after inline flattening"
                )
            }
            Self::IdentCollision {
                scope,
                ident,
                detail,
            } => {
                write!(
                    f,
                    "{scope}: Rust identifier `{ident}` collides or is invalid ({detail})"
                )
            }
            Self::CustomMarshaler { msg, methods } => write!(
                f,
                "{msg}: unmapped custom marshaler ({methods}); map it to a well-known Kind and \
                 hand-write its codec"
            ),
            Self::UnknownKind { msg, field, kind } => {
                write!(
                    f,
                    "{msg}.{field}: kind {kind} is outside the supported Kind lattice"
                )
            }
            Self::OffsetOverflow {
                group,
                table,
                value,
                max,
            } => write!(
                f,
                "{group}: {table} offset/index {value} exceeds {max}; widen the table or split \
                 the group (never truncated)"
            ),
        }
    }
}

impl std::error::Error for ApigenError {}

/// One difference between generated and checked-in output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Drift {
    /// Expected file absent.
    Missing(String),
    /// File differs; first differing line (1-based).
    Stale {
        /// Path.
        path: String,
        /// First differing line.
        line: usize,
    },
    /// File in an output directory that the generator does not produce.
    Unexpected(String),
    /// File in the IR directory that `index.json` does not list (the IR is
    /// an input: it is reported, never deleted).
    UnexpectedIr(String),
}

impl fmt::Display for Drift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(p) => write!(f, "missing:    {p}"),
            Self::Stale { path, line } => {
                write!(f, "stale:      {path} (first difference at line {line})")
            }
            Self::Unexpected(p) => write!(f, "unexpected: {p}"),
            Self::UnexpectedIr(p) => write!(
                f,
                "unexpected: {p} (not listed in the IR index.json; remove it or rerun \
                 tools/apigen-ir/refresh.sh)"
            ),
        }
    }
}

/// Loads the manifest and IR under `root` and lowers them.
pub fn load(root: &Path, manifest_path: &Path) -> Result<(Manifest, Model), ApigenError> {
    let manifest = Manifest::load(root, manifest_path)?;
    let ir = Ir::load(root, &manifest.ir_dir()?)?;
    let model = model::lower(&ir, &manifest)?;
    Ok((manifest, model))
}

/// Generates every output file (in memory).
pub fn generate(
    root: &Path,
    manifest_path: &Path,
) -> Result<(Model, Vec<GeneratedFile>), ApigenError> {
    let (_, model) = load(root, manifest_path)?;
    let files = emit::generate(&model);
    Ok((model, files))
}

fn io_err(path: &Path, e: &std::io::Error) -> ApigenError {
    ApigenError::Io {
        path: path.display().to_string(),
        msg: e.to_string(),
    }
}

/// Walks the components of the repository-relative path `rel` below `root`
/// without following symbolic links. Returns whether the full path exists;
/// fails on the first component that is a symlink. `root` itself may be one.
pub fn ensure_no_symlink(root: &Path, rel: &str) -> Result<bool, ApigenError> {
    let mut cur = root.to_path_buf();
    let mut shown = String::new();
    for c in rel.split('/').filter(|c| !c.is_empty() && *c != ".") {
        cur.push(c);
        if !shown.is_empty() {
            shown.push('/');
        }
        shown.push_str(c);
        match fs::symlink_metadata(&cur) {
            Ok(md) if md.file_type().is_symlink() => return Err(ApigenError::Symlink(shown)),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io_err(&cur, &e)),
        }
    }
    Ok(true)
}

/// Repository-relative paths of every file under `dir` (recursively),
/// refusing symlinks anywhere below it.
fn files_under(root: &Path, dir: &str) -> Result<BTreeSet<String>, ApigenError> {
    let mut out = BTreeSet::new();
    if !ensure_no_symlink(root, dir)? {
        return Ok(out);
    }
    let mut stack = vec![dir.to_owned()];
    while let Some(dir) = stack.pop() {
        let abs = root.join(&dir);
        let entries = match fs::read_dir(&abs) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err(&abs, &e)),
        };
        for entry in entries {
            let entry = entry.map_err(|e| io_err(&abs, &e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = format!("{dir}/{name}");
            // `DirEntry::file_type` does not follow symlinks.
            let ty = entry.file_type().map_err(|e| io_err(&entry.path(), &e))?;
            if ty.is_symlink() {
                return Err(ApigenError::Symlink(path));
            }
            if ty.is_dir() {
                stack.push(path);
            } else {
                out.insert(path);
            }
        }
    }
    Ok(out)
}

/// Repository-relative paths of every file currently under the output
/// directories of `model`.
fn existing_files(root: &Path, model: &Model) -> Result<BTreeSet<String>, ApigenError> {
    let mut out = BTreeSet::new();
    for c in &model.crates {
        out.extend(files_under(root, &c.out_dir)?);
    }
    Ok(out)
}

/// Checks the generated file set before anything touches the disk: every
/// path is canonical, lies inside exactly its crate's output directory and
/// appears once across the whole manifest.
pub fn validate_outputs(model: &Model, files: &[GeneratedFile]) -> Result<(), ApigenError> {
    let mut seen = BTreeSet::new();
    for f in files {
        let canon =
            manifest::safe_rel_path("generated file", &f.path).map_err(ApigenError::Output)?;
        if canon != f.path {
            return Err(ApigenError::Output(format!(
                "{:?} is not in canonical form ({canon:?})",
                f.path
            )));
        }
        if !seen.insert(f.path.as_str()) {
            return Err(ApigenError::Output(format!(
                "{} is generated twice (duplicate output path)",
                f.path
            )));
        }
        let owners = model
            .crates
            .iter()
            .filter(|c| {
                f.path
                    .strip_prefix(c.out_dir.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            })
            .count();
        if owners != 1 {
            return Err(ApigenError::Output(format!(
                "{} lies inside {owners} crate output directories (want exactly 1)",
                f.path
            )));
        }
    }
    Ok(())
}

fn first_diff_line(a: &[u8], b: &[u8]) -> usize {
    let n = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    1 + a
        .get(..n)
        .map_or(0, |p| p.iter().filter(|&&c| c == b'\n').count())
}

/// Compares generated files with the working tree, and the IR directory with
/// its `index.json`. Never follows symlinks.
pub fn check(
    root: &Path,
    model: &Model,
    files: &[GeneratedFile],
) -> Result<Vec<Drift>, ApigenError> {
    validate_outputs(model, files)?;
    let mut drift = Vec::new();
    let expected: BTreeSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
    for f in files {
        if !ensure_no_symlink(root, &f.path)? {
            drift.push(Drift::Missing(f.path.clone()));
            continue;
        }
        let abs = root.join(&f.path);
        match fs::read(&abs) {
            Ok(bytes) if bytes == f.contents.as_bytes() => {}
            Ok(bytes) => drift.push(Drift::Stale {
                path: f.path.clone(),
                line: first_diff_line(&bytes, f.contents.as_bytes()),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                drift.push(Drift::Missing(f.path.clone()));
            }
            Err(e) => return Err(io_err(&abs, &e)),
        }
    }
    for p in existing_files(root, model)? {
        if !expected.contains(p.as_str()) {
            drift.push(Drift::Unexpected(p));
        }
    }
    let ir_expected: BTreeSet<String> = std::iter::once("index.json".to_owned())
        .chain(model.ir_files.iter().cloned())
        .map(|f| format!("{}/{f}", model.ir_dir))
        .collect();
    for p in files_under(root, &model.ir_dir)? {
        if !ir_expected.contains(&p) {
            drift.push(Drift::UnexpectedIr(p));
        }
    }
    Ok(drift)
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Writes `contents` to `abs` atomically: a fresh sibling temporary file
/// (`create_new`, so never an existing file or symlink) is written, synced
/// and renamed over the target. Readers see the old or the new file, never a
/// partial one.
fn atomic_write(abs: &Path, contents: &[u8]) -> Result<(), ApigenError> {
    let parent = abs
        .parent()
        .ok_or_else(|| ApigenError::Output(format!("{} has no parent directory", abs.display())))?;
    let name = abs
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (tmp, mut fh) = loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{name}.apigen-tmp-{}-{seq}", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(fh) => break (tmp, fh),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_err(&tmp, &e)),
        }
    };
    let res = fh
        .write_all(contents)
        .and_then(|()| fh.sync_all())
        .map_err(|e| io_err(&tmp, &e))
        // PERF-ALLOW(unfsynced-dir-rename): developer-run checked-in codegen; git tracks final files.
        .and_then(|()| fs::rename(&tmp, abs).map_err(|e| io_err(abs, &e)));
    if res.is_err() {
        // Best-effort temp file cleanup while propagating atomic-write error.
        drop(fs::remove_file(&tmp));
    }
    res
}

/// Writes changed files (atomically) and removes unexpected ones; returns
/// what changed. All outputs are validated and every path is checked for
/// symlinks before the first byte is written; the IR is never modified.
pub fn write(
    root: &Path,
    model: &Model,
    files: &[GeneratedFile],
) -> Result<Vec<Drift>, ApigenError> {
    let drift = check(root, model, files)?;
    let stray_ir: Vec<String> = drift
        .iter()
        .filter(|d| matches!(d, Drift::UnexpectedIr(_)))
        .map(ToString::to_string)
        .collect();
    if !stray_ir.is_empty() {
        return Err(ApigenError::Ir(format!(
            "the IR directory holds files its index.json does not list:\n  {}",
            stray_ir.join("\n  ")
        )));
    }
    for d in &drift {
        match d {
            Drift::Missing(p) | Drift::Stale { path: p, .. } => {
                let Some(f) = files.iter().find(|f| &f.path == p) else {
                    continue;
                };
                // Re-check right before writing (the parent may have to be
                // created; it must not be a symlink).
                ensure_no_symlink(root, p)?;
                let abs = root.join(p);
                if let Some(parent) = abs.parent() {
                    fs::create_dir_all(parent).map_err(|e| io_err(parent, &e))?;
                }
                ensure_no_symlink(root, p)?;
                atomic_write(&abs, f.contents.as_bytes())?;
            }
            Drift::Unexpected(p) => {
                ensure_no_symlink(root, p)?;
                let abs = root.join(p);
                fs::remove_file(&abs).map_err(|e| io_err(&abs, &e))?;
            }
            Drift::UnexpectedIr(_) => {}
        }
    }
    Ok(drift)
}

/// Parsed `cargo xtask apigen` options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOptions {
    /// Repository root.
    pub root: PathBuf,
    /// Manifest path relative to `root`.
    pub manifest: PathBuf,
    /// `--check`.
    pub check: bool,
    /// `--measure`.
    pub measure: bool,
    /// `--measure-dir`.
    pub measure_dir: PathBuf,
    /// `--cargo` (only with `--measure`; see [`measure::resolve_cargo`]).
    pub cargo: Option<PathBuf>,
}

/// Usage text for `cargo xtask apigen`.
pub const USAGE: &str = "\
Usage: cargo xtask apigen [--check | --measure] [--root <dir>] [--manifest <path>]
                          [--measure-dir <dir>] [--cargo <path>]

  (no flag)    Regenerate every output directory listed in apigen/manifest.json
               from the checked-in IR (offline, pure Rust).
  --check      Regenerate in memory; exit non-zero listing every missing, stale or
               unexpected generated file (Tier-1 CI gate).
  --measure    Build a release probe linking every generated table (opt-level=s,
               RELR when the linker supports it) and print section sizes and
               dynamic relocation counts. Default dir target/apigen-measure
               (the probe goes into a fresh run-* directory below it).
  --cargo      cargo binary for --measure. Default: $XTASK_CARGO, else $CARGO,
               else `cargo` (`cargo xtask` overwrites CARGO with its own path,
               so use XTASK_CARGO or --cargo to override it there).
  --manifest   Repository-relative manifest path (default apigen/manifest.json);
               refused when it or a parent directory is a symlink.
";

/// Parses `apigen` arguments.
pub fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let mut o = CliOptions {
        root: PathBuf::from("."),
        manifest: PathBuf::from(DEFAULT_MANIFEST),
        check: false,
        measure: false,
        measure_dir: PathBuf::from("target/apigen-measure"),
        cargo: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} requires a value\n\n{USAGE}"))
        };
        match a.as_str() {
            "--check" => o.check = true,
            "--measure" => o.measure = true,
            "--root" => o.root = PathBuf::from(val("--root")?),
            "--manifest" => o.manifest = PathBuf::from(val("--manifest")?),
            "--measure-dir" => o.measure_dir = PathBuf::from(val("--measure-dir")?),
            "--cargo" => o.cargo = Some(PathBuf::from(val("--cargo")?)),
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("unknown apigen option `{other}`\n\n{USAGE}")),
        }
    }
    if o.check && o.measure {
        return Err(format!("--check and --measure are exclusive\n\n{USAGE}"));
    }
    if o.cargo.is_some() && !o.measure {
        return Err(format!("--cargo only applies to --measure\n\n{USAGE}"));
    }
    Ok(o)
}

/// Runs `cargo xtask apigen` with parsed options; returns the report to
/// print (the caller owns stdout).
pub fn run(o: &CliOptions) -> Result<String, String> {
    use std::fmt::Write as _;
    let start = Instant::now();
    let (model, files) = generate(&o.root, &o.manifest).map_err(|e| e.to_string())?;
    let summary = format!(
        "{} groups, {} messages, {} files",
        model.groups.len(),
        model.message_count(),
        files.len()
    );
    if o.measure {
        let cargo = measure::resolve_cargo(
            o.cargo.as_deref(),
            std::env::var_os(measure::XTASK_CARGO_ENV),
            std::env::var_os("CARGO"),
        );
        return measure::run(&o.root, &o.measure_dir, &cargo, &model, &files);
    }
    if o.check {
        let drift = check(&o.root, &model, &files).map_err(|e| e.to_string())?;
        if drift.is_empty() {
            return Ok(format!(
                "apigen --check: generated code is fresh ({summary}, {} ms)\n",
                start.elapsed().as_millis()
            ));
        }
        let lines: Vec<String> = drift.iter().map(|d| format!("  {d}")).collect();
        return Err(format!(
            "apigen --check: {} generated file(s) out of date:\n{}\nrun `cargo xtask apigen` \
             and commit the result",
            drift.len(),
            lines.join("\n")
        ));
    }
    let changed = write(&o.root, &model, &files).map_err(|e| e.to_string())?;
    let mut report = String::new();
    // `fmt::Write` on `String` is infallible.
    #[allow(clippy::let_underscore_must_use)]
    {
        for d in &changed {
            let _ = writeln!(report, "  {d}");
        }
        let _ = writeln!(
            report,
            "apigen: {summary}; {} changed ({} ms)",
            changed.len(),
            start.elapsed().as_millis()
        );
    }
    Ok(report)
}
