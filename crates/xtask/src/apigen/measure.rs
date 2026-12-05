//! `cargo xtask apigen --measure`: links every generated table into a
//! stripped release probe and reports section sizes and dynamic relocations
//! (Steering rule #3: efficiency claims are measured, not asserted).
//!
//! The probe is a throwaway cargo workspace in a fresh, uniquely named
//! directory (`run-<pid>-<nanos>-<seq>`, created with `create_dir`) under
//! `--measure-dir` (default `target/apigen-measure`, which must not be a
//! symlink): one crate per manifest crate that `#[path]` includes the
//! generated module plus stub well-known types, a `probe` binary that walks
//! every `Schema` and touches every companion table, and a `baseline` binary
//! with the same I/O and no tables. Every probe file is written with
//! `create_new` and every crate name was validated as a plain Cargo
//! identifier first, so nothing is written through a symlink or outside the
//! fresh directory. Both binaries are built with `opt-level = "s"`, fat LTO,
//! `codegen-units = 1` and `panic = "abort"`, once with RELR
//! (`-z pack-relative-relocs`) and once with plain RELA. The probe directory
//! is removed after a successful run.
//!
//! The cargo used is `--cargo <path>`, else `$XTASK_CARGO`, else `$CARGO`,
//! else `cargo` (see [`resolve_cargo`]): `cargo xtask` overwrites `CARGO`
//! with its own path, so only `XTASK_CARGO` / `--cargo` can override it
//! there. `--measure` fails if any build or probe run fails, or if the
//! generated output is stale.
//!
//! # Phase-1 architecture and measured table cost
//!
//! ```text
//! k8s.io/api + apimachinery v0.37.3 ─┐
//! generated.proto, Go markers ───────┼─ tools/apigen-ir (Go, by hand) ─▶ apigen/ir/v1.37.3/*.json
//! OpenAPI v3 (11 docs, sha256-pinned)┘                                   │ (checked in, sha256 per file)
//!                                                                        ▼
//! apigen/manifest.json ──────── cargo xtask apigen (pure Rust, offline) ─▶ crates/rk-api-<group>/src/generated/ (×12)
//! ```
//!
//! * IR extraction (`tools/apigen-ir`, see its package documentation) is
//!   the only Go and the only network step. It covers 12 v1 groups (meta,
//!   core, apps, authentication, authorization, autoscaling, coordination,
//!   discovery, events, networking, policy, rbac): 410 messages, 1,689
//!   fields, 216 SMP-annotated fields, 138 defaults and 42 kinds,
//!   cross-checked against `generated.proto`, the Go markers and the
//!   SHA-256-pinned upstream OpenAPI v3 documents (372 messages, 1,394
//!   fields, all 42 kinds).
//! * Generation (`crates/xtask/src/apigen`) is pure Rust with no new
//!   dependencies: `ir.rs` loads the IR and verifies each group file's digest
//!   against `index.json`, `model.rs` lowers it and enforces every invariant,
//!   `emit.rs` prints one module per group plus a crate `mod.rs`.
//!   `schema.rs.in` (the shared descriptor contract) is emitted once into
//!   `rk-api-meta`. Every output lives inside its real crate
//!   (`crates/rk-api-<group>/src/generated`; `rk-api-meta` compiles against
//!   the hand-written `rk_api_meta::wellknown`). There is one crate per group; each depends only on
//!   `rk-api-meta`, or also on `rk-api-core`, and the integration tests
//!   compile each alone under `rustc -D warnings`.
//! * Path confinement: manifest `ir` / `out_dir` paths are plain relative
//!   paths, output directories are pairwise disjoint and do not overlap the
//!   IR, crate names are plain Cargo identifiers, the manifest itself and
//!   every IR / output path are refused when they (or a parent below the
//!   repository root) are symlinks, and outputs are written atomically.
//! * Gate: `cargo xtask apigen --check` (Tier-1, `scripts/ci-tier1.sh`)
//!   lists every missing, stale or unexpected file in about 70 ms.
//!
//! ## Table layout (zero relocations)
//!
//! Every row is `#[repr(C)]` plain integers with a compile-time size
//! assertion: no `&'static str`, slice or function pointer, so the tables
//! live entirely in `.rodata` and add no dynamic relocations to a PIE.
//! Strings are `NameRef { off: u16, len: u16 }` into each group's
//! deduplicated `NAMES` blob; messages are global `MsgId: u16`; fields are
//! `u8` indexes. Typed access is static dispatch (`Message::visit_field` /
//! `visit_field_mut` as a `match`, generic `FieldVisitor(Mut)` /
//! `ValueVisitor(Mut)`): no `dyn`, no vtables, no relocations.
//!
//! | Table         | Row                  | Content |
//! |---------------|----------------------|---------|
//! | `NAMES`       | `[u8; N]`            | JSON / type names, merge keys, GVK strings, default literals (substring-deduplicated) |
//! | `MESSAGES`    | `MessageDesc`, 14 B  | name, field range, proto-order range, tag-LUT range, max tag, flags |
//! | `FIELDS`      | `FieldDesc`, 8 B     | name (`u16` off + `u8` len), element `MsgId`, tag `u8`, `Kind` (5 bits) + `Shape` (3 bits), flags |
//! | `PROTO_ORDER` | `u8`                 | field indexes sorted by tag (encoding) |
//! | `TAG_LUT`     | `u8`                 | dense tag → field index, 255 = unknown (decoding) |
//! | `SMP`         | `SmpMeta`, 14 B      | patch strategy, merge key, listType, list-map keys, mapType / structType |
//! | `DEFAULTS`    | `DefaultEntry`, 24 B | message, field, root, op, JSON literal, upstream function, rule, gate |
//! | `KINDS`       | `KindEntry`, 38 B    | GVK, list kind, plural, singular, scope, short names, categories, subresources |
//! | `NAME_LISTS`  | `NameRef`, 4 B       | list-map keys, short names, categories, subresources |
//!
//! `FieldDesc` packs losslessly to 8 B (`name_off u16 + msg u16 + tag u8 +
//! name_len u8 + kind_shape u8 + flags u8`; was 10 B, saving 3,378 B over
//! 1,689 fields). The largest Phase-1 protobuf tag is 44; a tag above 255
//! aborts generation (`OffsetOverflow { table: "FieldDesc.tag" }`).
//!
//! ## Measured on a gboat `large` sandbox
//!
//! 8 vCPUs (AMD EPYC 7B12), rustc 1.100.1, GNU ld 2.42.
//!
//! | group               | crate                   | messages | fields | NAMES B | table B |
//! |---------------------|-------------------------|---------:|-------:|--------:|--------:|
//! | `meta/v1`           | `rk-api-meta`           |       38 |    162 |    1441 |    3930 |
//! | `core/v1`           | `rk-api-core`           |      243 |   1069 |   11440 |   31105 |
//! | `apps/v1`           | `rk-api-apps`           |       30 |    135 |    1578 |    4264 |
//! | `authentication/v1` | `rk-api-authentication` |       10 |     32 |     402 |    1023 |
//! | `authorization/v1`  | `rk-api-authorization`  |       15 |     54 |     634 |    1697 |
//! | `autoscaling/v1`    | `rk-api-autoscaling`    |        8 |     26 |     456 |     928 |
//! | `coordination/v1`   | `rk-api-coordination`   |        3 |     13 |     160 |     369 |
//! | `discovery/v1`      | `rk-api-discovery`      |        8 |     27 |     329 |     871 |
//! | `events/v1`         | `rk-api-events`         |        3 |     21 |     239 |     532 |
//! | `networking/v1`     | `rk-api-networking`     |       35 |     89 |    1047 |    2955 |
//! | `policy/v1`         | `rk-api-policy`         |        5 |     21 |     328 |     685 |
//! | `rbac/v1`           | `rk-api-rbac`           |       12 |     40 |     401 |    1329 |
//! | **total**           | 12 crates               |  **410** |**1689**|**18455**|**49688**|
//!
//! Release link (opt-level s, fat LTO, PIE):
//!
//! | build | binary               |   file |  .text | .rodata | .data.rel.ro | .rela.dyn | .rela.plt | .relr.dyn | dyn relocs |
//! |-------|----------------------|-------:|-------:|--------:|-------------:|----------:|----------:|----------:|-----------:|
//! | RELR  | baseline             | 277304 | 217376 |   20559 |         5672 |      1392 |        48 |       128 |        343 |
//! | RELR  | probe                | 555448 | 417376 |   77279 |         5672 |      1392 |        48 |       128 |        343 |
//! | RELR  | **probe - baseline** | 278144 | 200000 |   56720 |        **0** |         0 |         0 |         0 |      **0** |
//! | RELA  | baseline             | 283840 | 217376 |   20559 |         5672 |      8184 |        48 |         0 |        343 |
//! | RELA  | probe                | 561984 | 417376 |   77279 |         5672 |      8184 |        48 |         0 |        343 |
//! | RELA  | **probe - baseline** | 278144 | 200000 |   56720 |        **0** |         0 |         0 |         0 |      **0** |
//!
//! * Tables: all 12 groups add 49.7 KB of tables; the rest of the 56.7 KB
//!   `.rodata` delta is probe strings plus the PC-relative jump tables of the
//!   generated `visit_field` / `visit_field_mut` `match`es.
//! * Tables plus accessors add +0 B `.data.rel.ro` and +0 dynamic
//!   relocations (`.rela.dyn`, `.rela.plt`, `.relr.dyn`) under RELR and RELA.
//! * The +200 KB `.text` is the probe's generic visitor monomorphized for all
//!   410 messages × {shared, mutable}; a consumer pays only for the visitors
//!   it instantiates.
//! * The baseline shares the probe's std `BTreeMap` runtime (two
//!   `navigate.rs` panic `Location`s, one relocation each), so the delta is
//!   the generated code alone.
//!
//! Refresh this section from the output of `cargo xtask apigen --measure`
//! on a gboat `large` sandbox whenever the IR or the table layout changes.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::emit::GeneratedFile;
use super::model::{GroupModel, Model};

/// Stub well-known types used by the probe and the compile test. The real
/// ones (codecs ported from the spike) are hand-written in `rk-api-meta`; the
/// generated code only needs `Clone + Debug + Default + PartialEq`.
pub const WELLKNOWN_STUB: &str = r#"//! Stub well-known types (measurement / compile-test only).

/// `metav1.Time` stub.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Time(pub i64);
/// `metav1.MicroTime` stub.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MicroTime(pub i64, pub u32);
/// `metav1.Duration` stub.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Duration(pub i64);
/// `resource.Quantity` stub.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Quantity(pub String);
/// `intstr.IntOrString` stub.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IntOrString(pub String);
/// `metav1.FieldsV1` stub.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FieldsV1(pub Vec<u8>);
/// `runtime.RawExtension` stub.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawExtension(pub Vec<u8>);

/// `apiextensions/v1.JSON` stub.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Json(pub Vec<u8>);
/// `interface{}` stub.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Any(pub Vec<u8>);

use crate::generated::schema::{Kind, Value, ValueVisitor, ValueVisitorMut, WellKnown};

macro_rules! well_known {
    ($($t:ident),* $(,)?) => {$(
        impl Value for $t {
            #[inline]
            fn accept<V: ValueVisitor>(&self, v: &mut V) {
                v.well_known(self);
            }
            #[inline]
            fn accept_mut<V: ValueVisitorMut>(&mut self, v: &mut V) {
                v.well_known(self);
            }
        }
        impl WellKnown for $t {
            const KIND: Kind = Kind::$t;
        }
    )*};
}

well_known!(Time, MicroTime, Duration, Quantity, IntOrString, FieldsV1, RawExtension, Json, Any);
"#;

/// Library source for one generated crate: the stub well-known module (when
/// the crate owns it) plus the generated module included by absolute path.
pub fn crate_lib_rs(model_crate: &super::manifest::CrateSpec, generated_mod: &Path) -> String {
    let mut s = String::from(
        "//! Generated API crate wrapper (apigen probe).\n\n#![forbid(unsafe_code)]\n\n",
    );
    if model_crate.wellknown_path == "crate::wellknown" {
        s.push_str("pub mod wellknown {\n");
        for l in WELLKNOWN_STUB.lines() {
            if l.starts_with("//!") {
                continue;
            }
            if !l.is_empty() {
                s.push_str("    ");
            }
            s.push_str(l);
            s.push('\n');
        }
        s.push_str("}\n\n");
    }
    // `fmt::Write` on `String` is infallible.
    #[allow(clippy::let_underscore_must_use)]
    let _ = writeln!(s, "#[path = {:?}]", generated_mod.display().to_string());
    s.push_str("#[rustfmt::skip]\npub mod generated;\n");
    s
}

fn crate_ident(name: &str) -> String {
    name.replace('-', "_")
}

/// Creates `dir` (one component, parent must exist). Never follows a
/// symlink: `mkdir` fails with `AlreadyExists` on any existing entry,
/// including a symlink planted at that name.
fn create_fresh_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Writes a new file. `create_new` (`O_CREAT | O_EXCL`) never opens an
/// existing file and never follows a symlink at `path`, so nothing outside
/// the fresh probe directory can be written through a planted link.
pub fn write_new_file(path: &Path, contents: &str) -> Result<(), String> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(contents.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Prepares `<measure dir>/run-<pid>-<nanos>-<seq>`, a directory this process
/// just created (so nothing in it predates the run). The measure directory
/// itself is created if missing and must be a real directory, not a symlink.
pub fn fresh_probe_dir(base: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(base).map_err(|e| format!("{}: {e}", base.display()))?;
    let md = fs::symlink_metadata(base).map_err(|e| format!("{}: {e}", base.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!(
            "{}: measure directory is a symbolic link; apigen --measure refuses to write \
             through symlinks",
            base.display()
        ));
    }
    if !md.is_dir() {
        return Err(format!("{}: not a directory", base.display()));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for _ in 0..64 {
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("run-{}-{nanos}-{seq}", std::process::id()));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
    }
    Err(format!(
        "{}: could not create a fresh probe directory",
        base.display()
    ))
}

/// Visitors that walk a value through the generated `Message` / `Value`
/// accessors (everything static: no trait objects, so no vtables).
const PROBE_VISITORS: &str = r"
struct Count(usize);

impl FieldVisitor for Count {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        self.0 += 1;
        value.accept(self);
    }
}

impl FieldVisitorMut for Count {
    fn field<T: Value + Default>(&mut self, _idx: u8, value: &mut T) {
        self.0 += 1;
        value.accept_mut(self);
    }
}

impl ValueVisitor for Count {
    fn bool(&mut self, _: bool) {}
    fn i32(&mut self, _: i32) {}
    fn i64(&mut self, _: i64) {}
    fn u32(&mut self, _: u32) {}
    fn u64(&mut self, _: u64) {}
    fn f64(&mut self, _: f64) {}
    fn str(&mut self, _: &str) {}
    fn bytes(&mut self, _: &[u8]) {}
    fn well_known<W: WellKnown>(&mut self, _: &W) {}
    fn message<M: Message>(&mut self, v: &M) {
        v.visit_fields(self);
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        if let Some(v) = v {
            v.accept(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        for x in v {
            x.accept(self);
        }
    }
    fn map<T: Value + Default>(&mut self, v: &BTreeMap<String, T>) {
        for x in v.values() {
            x.accept(self);
        }
    }
}

impl ValueVisitorMut for Count {
    fn bool(&mut self, _: &mut bool) {}
    fn i32(&mut self, _: &mut i32) {}
    fn i64(&mut self, _: &mut i64) {}
    fn u32(&mut self, _: &mut u32) {}
    fn u64(&mut self, _: &mut u64) {}
    fn f64(&mut self, _: &mut f64) {}
    fn string(&mut self, _: &mut String) {}
    fn bytes(&mut self, _: &mut Vec<u8>) {}
    fn well_known<W: WellKnown>(&mut self, _: &mut W) {}
    fn message<M: Message>(&mut self, v: &mut M) {
        let mut i = 0;
        while v.visit_field_mut(i, self) {
            i += 1;
        }
    }
    fn option<T: Value + Default>(&mut self, v: &mut Option<T>) {
        if let Some(v) = v {
            v.accept_mut(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &mut Vec<T>) {
        for x in v {
            x.accept_mut(self);
        }
    }
    fn map<T: Value + Default>(&mut self, v: &mut BTreeMap<String, T>) {
        for x in v.values_mut() {
            x.accept_mut(self);
        }
    }
}

/// Fields visited on a default value, through the read and write accessors.
fn visit<M: Message>() -> (usize, usize) {
    let mut m = black_box(M::default());
    let mut r = Count(0);
    m.visit_fields(&mut r);
    let mut w = Count(0);
    let mut i = 0;
    while m.visit_field_mut(i, &mut w) {
        i += 1;
    }
    black_box(&m);
    (r.0, w.0)
}
";

fn probe_main(model: &Model) -> String {
    let schema = model
        .crates
        .iter()
        .find(|c| c.spec.schema_module)
        .map_or_else(String::new, |c| crate_ident(&c.spec.name));
    let mut s = format!(
        "//! Touches every generated table and accessor so LTO keeps them all.\n\n\
         use std::collections::BTreeMap;\nuse std::hint::black_box;\n\n\
         use {schema}::generated::schema::{{\n    FieldVisitor, FieldVisitorMut, Message, Value, \
         ValueVisitor, ValueVisitorMut, WellKnown,\n}};\n{PROBE_VISITORS}\n\
         fn main() {{\n    let (mut msgs, mut fields, mut type_names, mut json_names) = \
         (0usize, 0usize, 0usize, 0usize);\n"
    );
    for c in &model.crates {
        let ci = crate_ident(&c.spec.name);
        let Some(first) = c.groups.first().and_then(|&g| model.groups.get(g)) else {
            continue;
        };
        let n: usize = c
            .groups
            .iter()
            .filter_map(|&g| model.groups.get(g))
            .map(|g| g.messages.len())
            .sum();
        // `fmt::Write` on `String` is infallible.
        #[allow(clippy::let_underscore_must_use)]
        let _ = writeln!(
            s,
            "    for id in {}..{} {{\n        if let Some(sc) = {ci}::generated::schema_of(black_box(id as u16)) {{\n            \
             msgs += 1;\n            fields += sc.fields.len();\n            type_names += sc.name.len();\n            \
             for i in 0..sc.fields.len() {{\n                json_names += sc.json_name(i).map_or(0, str::len);\n            }}\n        }}\n    }}",
            first.msg_base,
            usize::from(first.msg_base) + n
        );
    }
    s.push_str("    let (mut smp, mut defaults, mut kinds, mut lists, mut names) = (0usize, 0usize, 0usize, 0usize, 0usize);\n");
    s.push_str("    let (mut visited, mut visited_mut) = (0usize, 0usize);\n");
    // `fmt::Write` on `String` is infallible.
    #[allow(clippy::let_underscore_must_use)]
    for g in &model.groups {
        let Some(c) = model.crates.get(g.crate_idx) else {
            continue;
        };
        let p = format!("{}::generated::{}", crate_ident(&c.spec.name), g.module);
        let _ = writeln!(
            s,
            "    smp += black_box(&{p}::SMP).iter().filter(|r| {p}::smp(r.msg, r.field).is_some()).count();\n    \
             defaults += black_box(&{p}::DEFAULTS).iter().map(|d| {p}::name(d.value).map_or(0, str::len) + {p}::name(d.func).map_or(0, str::len)).sum::<usize>();\n    \
             defaults += {p}::defaults_for_root(black_box(0)).count();\n    \
             kinds += black_box(&{p}::KINDS).iter().filter_map(|k| {p}::name(k.plural)).count();\n    \
             lists += black_box(&{p}::NAME_LISTS).len();\n    \
             names += black_box(&{p}::NAMES).len();"
        );
        for m in &g.messages {
            let _ = writeln!(
                s,
                "    let (r, w) = visit::<{p}::{}>();\n    visited += r;\n    visited_mut += w;",
                m.name
            );
        }
    }
    s.push_str(
        "    println!(\"messages={msgs} fields={fields} type_name_bytes={type_names} json_name_bytes={json_names} \
         smp={smp} default_bytes={defaults} kinds={kinds} name_lists={lists} names_bytes={names} \
         visited_fields={visited} visited_fields_mut={visited_mut}\");\n}\n",
    );
    s
}

/// Same I/O *and the same std runtime* as the probe, no generated code: the
/// probe's visitor walks `BTreeMap` values (`values()` / `values_mut()`), and
/// std's B-tree navigation carries two `#[track_caller]`-free panic
/// `Location`s (`alloc/src/collections/btree/navigate.rs`) that live in
/// `.data.rel.ro` with one relocation each. Every RustKube binary that uses a
/// `BTreeMap` pays those already, so the baseline pays them too (without
/// dropping its map, which the probe never does either) and the delta
/// is the cost of the generated tables and accessors alone.
const BASELINE_MAIN: &str = r#"//! Same I/O and std runtime as the probe, no tables.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::mem::ManuallyDrop;

fn main() {
    let v = black_box([0usize; 11]);
    // Never dropped: the probe drops only maps it can prove empty, so B-tree
    // deallocation (another `navigate.rs` panic `Location`) is not part of it.
    let mut m = ManuallyDrop::new(black_box(BTreeMap::<String, usize>::new()));
    // Visited through an opaque `&mut` exactly like the probe's map visitors.
    let r: &mut BTreeMap<String, usize> = black_box(&mut *m);
    let mut seen = 0usize;
    for x in r.values() {
        seen += *x;
    }
    // Mutated without counting, like `Count`'s `map` (counting `values_mut()`
    // iterations would pull in one more B-tree panic `Location`).
    for x in r.values_mut() {
        *x += 1;
    }
    println!("messages={} fields={} type_name_bytes={} json_name_bytes={} smp={} \
        default_bytes={} kinds={} name_lists={} names_bytes={} visited_fields={} visited_fields_mut={}",
        v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9] + seen, v[10]);
}
"#;

/// Writes the probe workspace into a fresh, uniquely named directory below
/// `dir` (see [`fresh_probe_dir`]); returns that directory.
///
/// Every crate name was validated by the manifest
/// ([`super::manifest::validate_crate_name`]) before it reaches a path join
/// here, every directory is created with `create_dir` and every file with
/// `create_new`, so nothing is ever written through a symlink.
pub fn write_probe(root: &Path, dir: &Path, model: &Model) -> Result<PathBuf, String> {
    let base = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        root.join(dir)
    };
    for c in &model.crates {
        super::manifest::validate_crate_name(&c.spec.name)?;
    }
    let root_abs = fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?;
    let dir = fresh_probe_dir(&base)?;
    let mut members = Vec::new();
    for c in &model.crates {
        members.push(format!("\"{}\"", c.spec.name));
        let mut deps = String::new();
        // `fmt::Write` on `String` is infallible.
        #[allow(clippy::let_underscore_must_use)]
        for d in &c.spec.deps {
            let _ = writeln!(deps, "{d} = {{ path = \"../{d}\" }}");
        }
        create_fresh_dir(&dir.join(&c.spec.name))?;
        create_fresh_dir(&dir.join(&c.spec.name).join("src"))?;
        write_new_file(
            &dir.join(&c.spec.name).join("Cargo.toml"),
            &format!(
                "[package]\nname = \"{}\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n\
                 [dependencies]\n{deps}",
                c.spec.name
            ),
        )?;
        let gen_mod = root_abs.join(&c.out_dir).join("mod.rs");
        write_new_file(
            &dir.join(&c.spec.name).join("src").join("lib.rs"),
            &crate_lib_rs(&c.spec, &gen_mod),
        )?;
    }
    let mut all_deps = String::new();
    // `fmt::Write` on `String` is infallible.
    #[allow(clippy::let_underscore_must_use)]
    for c in &model.crates {
        let _ = writeln!(all_deps, "{0} = {{ path = \"../{0}\" }}", c.spec.name);
    }
    for sub in ["probe", "baseline"] {
        create_fresh_dir(&dir.join(sub))?;
        create_fresh_dir(&dir.join(sub).join("src"))?;
    }
    write_new_file(
        &dir.join("probe/Cargo.toml"),
        &format!(
            "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n\
             [dependencies]\n{all_deps}"
        ),
    )?;
    write_new_file(&dir.join("probe/src/main.rs"), &probe_main(model))?;
    write_new_file(
        &dir.join("baseline/Cargo.toml"),
        "[package]\nname = \"baseline\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n",
    )?;
    write_new_file(&dir.join("baseline/src/main.rs"), BASELINE_MAIN)?;
    write_new_file(
        &dir.join("Cargo.toml"),
        &format!(
            "# Generated by `cargo xtask apigen --measure`; not part of the RustKube workspace.\n\
             [workspace]\nresolver = \"3\"\nmembers = [{}, \"probe\", \"baseline\"]\n\n\
             [profile.release]\nopt-level = \"s\"\nlto = \"fat\"\ncodegen-units = 1\npanic = \"abort\"\n\
             strip = \"symbols\"\n",
            members.join(", ")
        ),
    )?;
    Ok(dir)
}

/// Section sizes and relocation counts of one ELF64 little-endian binary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElfStats {
    /// File size.
    pub file: u64,
    /// `.text`.
    pub text: u64,
    /// `.rodata`.
    pub rodata: u64,
    /// `.data.rel.ro`.
    pub data_rel_ro: u64,
    /// `.data`.
    pub data: u64,
    /// `.eh_frame`.
    pub eh_frame: u64,
    /// `.rela.dyn` bytes.
    pub rela_dyn: u64,
    /// `.rela.dyn` entries.
    pub rela_entries: u64,
    /// `R_X86_64_RELATIVE` / `R_AARCH64_RELATIVE` entries in `.rela.dyn`.
    pub rela_relative: u64,
    /// `.rela.plt` bytes.
    pub rela_plt: u64,
    /// `.rela.plt` entries (`JUMP_SLOT` / `IRELATIVE`, applied at load time
    /// with `-z now`, counted by `readelf -r` like `.rela.dyn`).
    pub rela_plt_entries: u64,
    /// `.relr.dyn` bytes.
    pub relr_dyn: u64,
    /// Relocations encoded by `.relr.dyn`.
    pub relr_relocs: u64,
}

impl ElfStats {
    /// Dynamic relocations (`.rela.dyn` + `.rela.plt` entries + the
    /// relocations `.relr.dyn` encodes), as `readelf -r` counts them.
    pub fn relocations(&self) -> u64 {
        self.rela_entries + self.rela_plt_entries + self.relr_relocs
    }
}

fn rd<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u16_at(b: &[u8], at: usize) -> Option<u64> {
    rd::<2>(b, at).map(|x| u64::from(u16::from_le_bytes(x)))
}

fn u32_at(b: &[u8], at: usize) -> Option<u64> {
    rd::<4>(b, at).map(|x| u64::from(u32::from_le_bytes(x)))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    rd::<8>(b, at).map(u64::from_le_bytes)
}

fn usz(v: u64) -> Option<usize> {
    usize::try_from(v).ok()
}

/// Parses section headers of an ELF64 LE file (`None` if not one).
pub fn elf_stats(b: &[u8]) -> Option<ElfStats> {
    if b.get(..4)? != b"\x7fELF" || *b.get(4)? != 2 || *b.get(5)? != 1 {
        return None;
    }
    let machine = u16_at(b, 0x12)?;
    let relative = match machine {
        62 => 8,     // EM_X86_64: R_X86_64_RELATIVE
        183 => 1027, // EM_AARCH64: R_AARCH64_RELATIVE
        _ => u64::MAX,
    };
    let shoff = usz(u64_at(b, 0x28)?)?;
    let shentsize = usz(u16_at(b, 0x3a)?)?;
    let shnum = usz(u16_at(b, 0x3c)?)?;
    let shstrndx = usz(u16_at(b, 0x3e)?)?;
    let sh = |i: usize, field: usize, wide: bool| -> Option<u64> {
        let at = shoff
            .checked_add(i.checked_mul(shentsize)?)?
            .checked_add(field)?;
        if wide { u64_at(b, at) } else { u32_at(b, at) }
    };
    let strtab_off = usz(sh(shstrndx, 24, true)?)?;
    let mut st = ElfStats {
        file: b.len() as u64,
        ..ElfStats::default()
    };
    for i in 0..shnum {
        let name_off = usz(sh(i, 0, false)?)?;
        let start = strtab_off.checked_add(name_off)?;
        let rest = b.get(start..)?;
        let end = rest.iter().position(|&c| c == 0)?;
        let name = rest.get(..end)?;
        let off = usz(sh(i, 24, true)?)?;
        let size = sh(i, 32, true)?;
        match name {
            b".text" => st.text = size,
            b".rodata" => st.rodata = size,
            b".data.rel.ro" => st.data_rel_ro = size,
            b".data" => st.data = size,
            b".eh_frame" => st.eh_frame = size,
            b".rela.dyn" => {
                st.rela_dyn = size;
                st.rela_entries = size / 24;
                for e in 0..usz(size / 24)? {
                    let at = off.checked_add(e.checked_mul(24)?.checked_add(8)?)?;
                    let info = u64_at(b, at)?;
                    if info & 0xffff_ffff == relative {
                        st.rela_relative += 1;
                    }
                }
            }
            b".rela.plt" => {
                st.rela_plt = size;
                st.rela_plt_entries = size / 24;
            }
            b".relr.dyn" => {
                st.relr_dyn = size;
                for e in 0..usz(size / 8)? {
                    let w = u64_at(b, off.checked_add(e.checked_mul(8)?)?)?;
                    st.relr_relocs += if w & 1 == 0 {
                        1
                    } else {
                        u64::from((w >> 1).count_ones())
                    };
                }
            }
            _ => {}
        }
    }
    Some(st)
}

/// Environment variable that overrides the cargo used by `--measure`.
///
/// `cargo xtask ...` (the alias) runs xtask through cargo, which always
/// overwrites `CARGO` with its own path before spawning it, so
/// `CARGO=/bin/false cargo xtask apigen --measure` cannot override anything.
/// `XTASK_CARGO` survives the alias.
pub const XTASK_CARGO_ENV: &str = "XTASK_CARGO";

/// The cargo `--measure` builds the probe with: `--cargo <path>`, else
/// `$XTASK_CARGO`, else `$CARGO` (set by cargo for `cargo xtask` and by
/// `cargo test`), else `cargo` from `PATH`. Empty values count as unset.
pub fn resolve_cargo(
    flag: Option<&Path>,
    xtask_cargo: Option<OsString>,
    cargo: Option<OsString>,
) -> PathBuf {
    if let Some(p) = flag.filter(|p| !p.as_os_str().is_empty()) {
        return p.to_path_buf();
    }
    xtask_cargo
        .filter(|v| !v.is_empty())
        .or_else(|| cargo.filter(|v| !v.is_empty()))
        .map_or_else(|| PathBuf::from("cargo"), PathBuf::from)
}

fn cargo_build(cargo: &Path, dir: &Path, target: &Path, rustflags: &str) -> Result<(), String> {
    let out = Command::new(cargo)
        .args(["build", "--release", "--quiet", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .args(["-p", "probe", "-p", "baseline"])
        .env("CARGO_TARGET_DIR", target)
        .env("RUSTFLAGS", rustflags)
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .output()
        .map_err(|e| format!("spawning {}: {e}", cargo.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{} exited with {}: {}",
            cargo.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

fn run_probe(bin: &Path) -> Result<String, String> {
    let o = Command::new(bin)
        .output()
        .map_err(|e| format!("running {}: {e}", bin.display()))?;
    if !o.status.success() {
        return Err(format!(
            "{} exited with {}: {}",
            bin.display(),
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

fn stats_of(path: &Path) -> Result<ElfStats, String> {
    let b = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    elf_stats(&b).ok_or_else(|| format!("{}: not an ELF64 LE binary", path.display()))
}

/// Byte size of every generated table, from the model.
pub fn table_bytes(model: &Model) -> (usize, Vec<(String, usize)>) {
    let mut rows = Vec::new();
    let mut total = 0;
    for g in &model.groups {
        let n = g.names.as_str().len()
            + g.messages.len() * 14
            + g.field_count() * 8
            + g.proto_order.len()
            + g.tag_lut.len()
            + g.name_lists.len() * 4
            + g.smp.len() * 14
            + g.defaults.len() * 24
            + g.kinds.len() * 38;
        total += n;
        rows.push((g.key.clone(), n));
    }
    (total, rows)
}

/// Builds the probe with `cargo` (see [`resolve_cargo`]) and renders the
/// Markdown report. The fresh probe directory is removed after a successful
/// measurement and kept (and named in the error) after a failed one.
pub fn run(
    root: &Path,
    dir: &Path,
    cargo: &Path,
    model: &Model,
    files: &[GeneratedFile],
) -> Result<String, String> {
    let drift = super::check(root, model, files).map_err(|e| e.to_string())?;
    if !drift.is_empty() {
        return Err("generated output is stale; run `cargo xtask apigen` before --measure".into());
    }
    let dir = write_probe(root, dir, model)?;
    match measure_in(&dir, cargo, model) {
        Ok(mut r) => {
            // Best-effort cleanup of temporary measurement workspace.
            drop(fs::remove_dir_all(&dir));
            // `fmt::Write` on `String` is infallible.
            #[allow(clippy::let_underscore_must_use)]
            let _ = writeln!(r, "probe workspace: `{}` (removed)", dir.display());
            Ok(r)
        }
        Err(e) => Err(format!("{e}\n(probe workspace kept at {})", dir.display())),
    }
}

// `fmt::Write` on `String` is infallible.
#[allow(clippy::let_underscore_must_use)]
fn measure_in(dir: &Path, cargo: &Path, model: &Model) -> Result<String, String> {
    let mut r = String::new();
    let fields: usize = model.groups.iter().map(GroupModel::field_count).sum();
    let names: usize = model.groups.iter().map(|g| g.names.as_str().len()).sum();
    let smp: usize = model.groups.iter().map(|g| g.smp.len()).sum();
    let defaults: usize = model.groups.iter().map(|g| g.defaults.len()).sum();
    let kinds: usize = model.groups.iter().map(|g| g.kinds.len()).sum();
    let (table_total, per_group) = table_bytes(model);
    let _ = writeln!(r, "## apigen tables (Kubernetes {})\n", model.kubernetes);
    let _ = writeln!(
        r,
        "{} groups, {} messages, {fields} fields, {smp} SMP rows, {defaults} defaults, {kinds} kinds; \
         NAMES {names} B; all tables {table_total} B\n",
        model.groups.len(),
        model.message_count()
    );
    r.push_str("| group | messages | fields | NAMES B | table B |\n|---|---:|---:|---:|---:|\n");
    for (g, (key, bytes)) in model.groups.iter().zip(&per_group) {
        let _ = writeln!(
            r,
            "| `{key}` | {} | {} | {} | {bytes} |",
            g.messages.len(),
            g.field_count(),
            g.names.as_str().len()
        );
    }
    r.push('\n');
    let mut variants = vec![("RELR", "-C link-arg=-Wl,-z,pack-relative-relocs")];
    variants.push(("RELA", ""));
    r.push_str(
        "| build | binary | file | .text | .rodata | .data.rel.ro | .rela.dyn | .rela.plt | .relr.dyn | dyn relocs |\n\
         |---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n",
    );
    let mut probe_out = String::new();
    for (label, flags) in variants {
        let target = dir.join(format!("target-{}", label.to_ascii_lowercase()));
        cargo_build(cargo, dir, &target, flags).map_err(|e| {
            format!("apigen --measure: {label} build of the probe workspace failed:\n{e}")
        })?;
        let mut pair = Vec::new();
        for bin in ["baseline", "probe"] {
            let path = target.join("release").join(bin);
            let s = stats_of(&path)?;
            let _ = writeln!(
                r,
                "| {label} | {bin} | {} | {} | {} | {} | {} | {} | {} | {} |",
                s.file,
                s.text,
                s.rodata,
                s.data_rel_ro,
                s.rela_dyn,
                s.rela_plt,
                s.relr_dyn,
                s.relocations()
            );
            // Run both binaries: a probe that crashes is a failed measurement.
            let out = run_probe(&path).map_err(|e| format!("apigen --measure: {e}"))?;
            if bin == "probe" && probe_out.is_empty() {
                probe_out = out;
            }
            pair.push(s);
        }
        if let [b, p] = pair.as_slice() {
            let d = |x: u64, y: u64| i128::from(y) - i128::from(x);
            let _ = writeln!(
                r,
                "| {label} | **probe - baseline** | {} | {} | {} | {} | {} | {} | {} | **{}** |",
                d(b.file, p.file),
                d(b.text, p.text),
                d(b.rodata, p.rodata),
                d(b.data_rel_ro, p.data_rel_ro),
                d(b.rela_dyn, p.rela_dyn),
                d(b.rela_plt, p.rela_plt),
                d(b.relr_dyn, p.relr_dyn),
                d(b.relocations(), p.relocations())
            );
        }
    }
    let _ = writeln!(r, "\nprobe output: `{probe_out}`");
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::elf_stats;
    use std::ffi::OsString;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn temp(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "apigen-measure-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        drop(fs::remove_dir_all(&d));
        fs::create_dir_all(&d).expect("mkdir");
        d
    }

    #[test]
    fn cargo_override_precedence() {
        let os = |s: &str| Some(OsString::from(s));
        let r = super::resolve_cargo;
        assert_eq!(
            r(Some(Path::new("/bin/false")), os("/x"), os("/y")),
            PathBuf::from("/bin/false")
        );
        // `cargo xtask` sets CARGO to itself; XTASK_CARGO still wins.
        assert_eq!(
            r(None, os("/bin/false"), os("/usr/bin/cargo")),
            PathBuf::from("/bin/false")
        );
        assert_eq!(r(None, None, os("/bin/false")), PathBuf::from("/bin/false"));
        assert_eq!(r(None, os(""), os("/c")), PathBuf::from("/c"));
        assert_eq!(r(Some(Path::new("")), None, None), PathBuf::from("cargo"));
        assert_eq!(r(None, None, None), PathBuf::from("cargo"));
    }

    #[test]
    fn fresh_probe_dirs_are_unique_and_new() {
        let base = temp("fresh");
        let a = super::fresh_probe_dir(&base.join("m")).expect("fresh a");
        let b = super::fresh_probe_dir(&base.join("m")).expect("fresh b");
        assert_ne!(a, b);
        assert!(a.starts_with(base.join("m")) && a.is_dir() && b.is_dir());
        drop(fs::remove_dir_all(&base));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_measure_dir_and_probe_files() {
        use std::os::unix::fs::symlink;
        let base = temp("sym");
        let victim = temp("sym-victim");
        // The measure directory itself is a symlink to a victim directory.
        let link = base.join("measure");
        symlink(&victim, &link).expect("symlink");
        let r = super::fresh_probe_dir(&link);
        assert!(
            r.as_ref().is_err_and(|e| e.contains("symbolic link")),
            "{r:?}"
        );
        assert_eq!(fs::read_dir(&victim).expect("read_dir").count(), 0);

        // A probe file path already holding a symlink to a victim file is
        // never followed (create_new / O_EXCL).
        let target = victim.join("victim.rs");
        fs::write(&target, "victim").expect("write");
        let planted = base.join("Cargo.toml");
        symlink(&target, &planted).expect("symlink");
        assert!(super::write_new_file(&planted, "pwned").is_err());
        assert_eq!(fs::read_to_string(&target).expect("read"), "victim");
        // A dangling symlink is not created through either.
        let dangling = base.join("lib.rs");
        let dangling_target = victim.join("created.rs");
        symlink(&dangling_target, &dangling).expect("symlink");
        assert!(super::write_new_file(&dangling, "pwned").is_err());
        assert!(!dangling_target.exists());
        // ... and a fresh directory is never created through a symlink.
        let dir_link = base.join("probe");
        symlink(&victim, &dir_link).expect("symlink");
        assert!(super::create_fresh_dir(&dir_link).is_err());

        drop(fs::remove_dir_all(&base));
        drop(fs::remove_dir_all(&victim));
    }

    #[test]
    fn rejects_non_elf() {
        assert!(elf_stats(b"not an elf").is_none());
        assert!(elf_stats(b"\x7fELF\x02\x01").is_none());
    }

    #[test]
    fn hostile_offsets_do_not_overflow() {
        // A 64-byte ELF64 header whose section-header offset is u64::MAX:
        // every range end must be computed with checked arithmetic.
        let mut h = vec![0u8; 64];
        h[..6].copy_from_slice(b"\x7fELF\x02\x01");
        h[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        h[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        h[0x3c..0x3e].copy_from_slice(&1u16.to_le_bytes());
        assert!(elf_stats(&h).is_none());
        assert!(super::rd::<8>(&h, usize::MAX - 2).is_none());
    }

    #[test]
    fn counts_rela_plt() {
        let s = super::ElfStats {
            rela_entries: 339,
            rela_plt_entries: 2,
            relr_relocs: 0,
            ..super::ElfStats::default()
        };
        assert_eq!(s.relocations(), 341);
    }

    #[test]
    fn parses_own_test_binary() {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let Ok(bytes) = std::fs::read(exe) else {
            return;
        };
        if bytes.get(..4) == Some(b"\x7fELF".as_slice()) {
            let s = elf_stats(&bytes);
            assert!(
                s.as_ref().is_some_and(|s| s.text > 0 && s.file > 0),
                "{s:?}"
            );
        }
    }
}
