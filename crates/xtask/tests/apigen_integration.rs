//! Integration tests for `cargo xtask apigen`: determinism, the `--check`
//! staleness gate, path confinement and symlink refusal, SMP / defaults /
//! `KindEntry` content of the checked-in IR, nullable maps, that every
//! per-group crate compiles on its own, and a runtime smoke test of the
//! generated accessors.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use xtask::apigen::model::{DefaultOp, ListType, Model, flag, patch};
use xtask::apigen::{self, DEFAULT_MANIFEST, GeneratedFile, Manifest, manifest, sha256};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory.
struct Temp {
    root: PathBuf,
}

impl Temp {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rustkube-apigen-test-{label}-{}-{seq}",
            std::process::id()
        ));
        drop(fs::remove_dir_all(&root));
        fs::create_dir_all(&root).expect("create temp dir");
        Self { root }
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("mkdir");
    for e in fs::read_dir(from).expect("read_dir") {
        let e = e.expect("entry");
        let dst = to.join(e.file_name());
        if e.file_type().expect("file type").is_dir() {
            copy_dir(&e.path(), &dst);
        } else {
            fs::copy(e.path(), &dst).expect("copy");
        }
    }
}

/// Every crate `out_dir` of the checked-in manifest (each crate generates
/// straight into its own `crates/<crate>/src/generated`), sorted.
///
/// The manifest goes through the generator's own [`Manifest::load`] (no
/// symlinks, strict schema, safe repository-relative and pairwise-disjoint
/// `out_dir`s) **before** any test copies into or deletes from these paths,
/// so a malformed or hostile manifest can never steer the tests outside the
/// scratch repository.
fn out_dirs() -> Vec<String> {
    let m = Manifest::load(&repo_root(), Path::new(DEFAULT_MANIFEST))
        .expect("checked-in apigen manifest must load");
    let mut dirs: Vec<String> = m
        .crates
        .iter()
        .map(|c| {
            manifest::safe_rel_path(&format!("{}: out_dir", c.name), &c.out_dir)
                .expect("manifest out_dir must be a safe relative path")
        })
        .collect();
    dirs.sort();
    dirs
}

/// Removes every generated output directory under `root`, propagating the
/// first I/O error (a silently surviving directory would let the
/// determinism check compare stale output with itself).
fn remove_outputs(root: &Path) -> std::io::Result<()> {
    for d in out_dirs() {
        fs::remove_dir_all(root.join(d))?;
    }
    Ok(())
}

/// A scratch repository holding a copy of `apigen/` (IR, manifest) and, with
/// `with_out`, every checked-in output directory.
///
/// The source manifest is validated by [`Manifest::load`] (via [`out_dirs`])
/// first, before anything is copied — whether or not `with_out` is set — and
/// only those validated output paths are copied.
fn scratch_repo(label: &str, with_out: bool) -> Temp {
    let dirs = out_dirs();
    let t = Temp::new(label);
    let src = repo_root().join("apigen");
    fs::create_dir_all(t.root.join("apigen")).expect("mkdir");
    copy_dir(&src.join("ir"), &t.root.join("apigen/ir"));
    fs::copy(
        src.join("manifest.json"),
        t.root.join("apigen/manifest.json"),
    )
    .expect("copy");
    if with_out {
        for d in &dirs {
            copy_dir(&repo_root().join(d), &t.root.join(d));
        }
    }
    t
}

fn xtask(args: &[&str], root: &Path) -> Output {
    xtask_env(args, root, &[])
}

fn xtask_env(args: &[&str], root: &Path, env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xtask"));
    cmd.arg("apigen").args(args).arg("--root").arg(root);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run xtask")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// `(path, sha256)` of every file under every output directory, sorted.
fn out_digests(root: &Path) -> Vec<(String, String)> {
    let mut v = Vec::new();
    let mut stack: Vec<PathBuf> = out_dirs().iter().map(|d| root.join(d)).collect();
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).expect("read_dir") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p.strip_prefix(root).expect("prefix").display().to_string();
                v.push((rel, sha256::hex(&fs::read(&p).expect("read"))));
            }
        }
    }
    v.sort();
    v
}

fn load() -> (Model, Vec<GeneratedFile>) {
    apigen::generate(&repo_root(), Path::new(DEFAULT_MANIFEST)).expect("apigen generate")
}

#[test]
fn regeneration_is_deterministic() {
    let t = scratch_repo("det", false);
    let first = xtask(&[], &t.root);
    assert!(first.status.success(), "{}", text(&first));
    let a = out_digests(&t.root);
    remove_outputs(&t.root).expect("remove generated outputs");
    let second = xtask(&[], &t.root);
    assert!(second.status.success(), "{}", text(&second));
    let b = out_digests(&t.root);
    assert_eq!(a, b, "two regenerations differ");
    assert_eq!(
        a,
        out_digests(&repo_root()),
        "regeneration differs from checked-in output"
    );
    // In-memory generation is deterministic too.
    let (_, x) = load();
    let (_, y) = load();
    assert_eq!(x, y);
}

/// Every per-group crate compiles its generated tables directly: each
/// `out_dir` is `crates/<crate>/src/generated`, the crate exposes
/// `pub mod generated;`, and the legacy `apigen/out` staging tree is gone.
#[test]
fn every_crate_generates_into_its_own_src() {
    let dirs = out_dirs();
    assert_eq!(dirs.len(), 25, "{dirs:?}");
    for d in &dirs {
        let krate = d
            .strip_prefix("crates/")
            .and_then(|r| r.strip_suffix("/src/generated"))
            .unwrap_or_else(|| panic!("out_dir {d} is not crates/<crate>/src/generated"));
        assert!(krate.starts_with("rk-api-"), "{d}");
        let lib = fs::read_to_string(repo_root().join(format!("crates/{krate}/src/lib.rs")))
            .expect("lib.rs");
        assert!(lib.contains("pub mod generated;"), "{krate}");
        assert!(repo_root().join(d).join("mod.rs").is_file(), "{d}");
    }
    assert!(!repo_root().join("apigen/out").exists());
}

/// `rk-api-meta` compiles the generated `meta/v1` tables directly: its
/// `out_dir` is inside the crate and nothing is left under `apigen/out`.
#[test]
fn rk_api_meta_generates_into_its_crate() {
    let dirs = out_dirs();
    assert!(
        dirs.contains(&"crates/rk-api-meta/src/generated".to_owned()),
        "{dirs:?}"
    );
    assert!(!repo_root().join("apigen/out/rk-api-meta").exists());
    let lib =
        fs::read_to_string(repo_root().join("crates/rk-api-meta/src/lib.rs")).expect("lib.rs");
    assert!(lib.contains("pub mod generated;"));
    for f in ["mod.rs", "schema.rs", "meta_v1.rs"] {
        assert!(
            repo_root()
                .join("crates/rk-api-meta/src/generated")
                .join(f)
                .is_file(),
            "{f}"
        );
    }
}

#[test]
fn checked_in_output_is_fresh() {
    let o = xtask(&["--check"], &repo_root());
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("generated code is fresh"), "{}", text(&o));
}

#[test]
fn check_detects_stale_missing_and_unexpected_files() {
    let t = scratch_repo("drift", true);
    let ok = xtask(&["--check"], &t.root);
    assert!(ok.status.success(), "{}", text(&ok));

    // Stale.
    let apps = t.root.join("crates/rk-api-apps/src/generated/apps_v1.rs");
    let mut s = fs::read_to_string(&apps).expect("read");
    s.push_str("// hand edit\n");
    fs::write(&apps, s).expect("write");
    let o = xtask(&["--check"], &t.root);
    assert!(!o.status.success());
    assert!(
        text(&o).contains("stale:      crates/rk-api-apps/src/generated/apps_v1.rs"),
        "{}",
        text(&o)
    );

    // Missing.
    fs::remove_file(t.root.join("crates/rk-api-meta/src/generated/schema.rs")).expect("rm");
    let o = xtask(&["--check"], &t.root);
    assert!(!o.status.success());
    assert!(
        text(&o).contains("missing:    crates/rk-api-meta/src/generated/schema.rs"),
        "{}",
        text(&o)
    );

    // Unexpected.
    fs::write(
        t.root.join("crates/rk-api-core/src/generated/extra.rs"),
        "// extra\n",
    )
    .expect("write");
    let o = xtask(&["--check"], &t.root);
    assert!(!o.status.success());
    let out = text(&o);
    assert!(
        out.contains("unexpected: crates/rk-api-core/src/generated/extra.rs"),
        "{out}"
    );
    assert!(out.contains("3 generated file(s) out of date"), "{out}");

    // Regeneration repairs all three.
    let fix = xtask(&[], &t.root);
    assert!(fix.status.success(), "{}", text(&fix));
    let ok = xtask(&["--check"], &t.root);
    assert!(ok.status.success(), "{}", text(&ok));
    assert_eq!(out_digests(&t.root), out_digests(&repo_root()));
}

#[test]
fn tampered_ir_is_rejected() {
    let t = scratch_repo("ir", true);
    let p = t.root.join("apigen/ir/v1.37.3/rbac_v1.json");
    let s = fs::read_to_string(&p)
        .expect("read")
        .replacen("\"Role\"", "\"Rolf\"", 1);
    fs::write(&p, s).expect("write");
    let o = xtask(&["--check"], &t.root);
    assert!(!o.status.success());
    assert!(
        text(&o).contains("does not match index.json"),
        "{}",
        text(&o)
    );
}

fn msg_field<'a>(
    m: &'a Model,
    group: &str,
    msg: &str,
    json: &str,
) -> (&'a apigen::model::GroupModel, u16, u8) {
    let g = m.group(group).expect("group");
    let mm = g.message(msg).expect("message");
    let fi = mm
        .fields
        .iter()
        .position(|f| f.ir.json == json)
        .expect("field");
    (g, mm.id, u8::try_from(fi).expect("u8"))
}

#[test]
fn smp_podspec_containers_merge_on_name() {
    let (m, files) = load();
    let (g, id, fi) = msg_field(&m, "core/v1", "PodSpec", "containers");
    let row = g
        .smp
        .iter()
        .find(|r| r.msg == id && r.field == fi)
        .expect("SMP row");
    assert_eq!(row.strategy, patch::MERGE);
    assert_eq!(g.name(row.merge_key), "name");
    assert_eq!(row.list_type, ListType::Map);
    assert_eq!(g.name_list(row.keys_off, row.n_keys), ["name"]);
    let core = files
        .iter()
        .find(|f| f.path.ends_with("core_v1.rs"))
        .expect("core_v1.rs");
    assert!(
        core.contents.contains("// PodSpec.containers"),
        "SMP row comment missing"
    );
}

fn default_of<'a>(
    m: &'a Model,
    group: &str,
    msg: &str,
    json: &str,
) -> Vec<&'a apigen::model::DefaultRow> {
    let (g, id, fi) = msg_field(m, group, msg, json);
    g.defaults
        .iter()
        .filter(|d| d.msg == id && d.field == fi)
        .collect()
}

#[test]
fn defaults_for_pod_service_and_deployment() {
    let (m, _) = load();
    let check = |group: &str, msg: &str, json: &str, op: DefaultOp, value: &str, root: &str| {
        let rows = default_of(&m, group, msg, json);
        let g = m.group(group).expect("group");
        assert!(
            rows.iter()
                .any(|d| d.op == op && g.name(d.value) == value && d.ir.root == root),
            "{msg}.{json}: no {op:?} {value} default (root {root:?}) in {rows:?}"
        );
    };
    // Pod (SetDefaults_PodSpec / SetDefaults_Pod).
    check(
        "core/v1",
        "PodSpec",
        "restartPolicy",
        DefaultOp::SetIfEmpty,
        "\"Always\"",
        "",
    );
    check(
        "core/v1",
        "PodSpec",
        "dnsPolicy",
        DefaultOp::SetIfEmpty,
        "\"ClusterFirst\"",
        "",
    );
    check(
        "core/v1",
        "PodSpec",
        "terminationGracePeriodSeconds",
        DefaultOp::SetIfNil,
        "30",
        "",
    );
    check(
        "core/v1",
        "PodSpec",
        "schedulerName",
        DefaultOp::SetIfEmpty,
        "\"default-scheduler\"",
        "",
    );
    check(
        "core/v1",
        "PodSpec",
        "enableServiceLinks",
        DefaultOp::SetIfNil,
        "true",
        "core/v1.Pod",
    );
    // Service.
    let svc = "core/v1.Service";
    check(
        "core/v1",
        "ServiceSpec",
        "type",
        DefaultOp::SetIfEmpty,
        "\"ClusterIP\"",
        svc,
    );
    check(
        "core/v1",
        "ServiceSpec",
        "sessionAffinity",
        DefaultOp::SetIfEmpty,
        "\"None\"",
        svc,
    );
    check(
        "core/v1",
        "ServicePort",
        "protocol",
        DefaultOp::SetIfEmpty,
        "\"TCP\"",
        svc,
    );
    // Deployment.
    check(
        "apps/v1",
        "DeploymentSpec",
        "replicas",
        DefaultOp::SetIfNil,
        "1",
        "",
    );
    check(
        "apps/v1",
        "DeploymentSpec",
        "revisionHistoryLimit",
        DefaultOp::SetIfNil,
        "10",
        "",
    );
    check(
        "apps/v1",
        "DeploymentSpec",
        "progressDeadlineSeconds",
        DefaultOp::SetIfNil,
        "600",
        "",
    );
    check(
        "apps/v1",
        "DeploymentStrategy",
        "type",
        DefaultOp::SetIfEmpty,
        "\"RollingUpdate\"",
        "",
    );
    check(
        "apps/v1",
        "RollingUpdateDeployment",
        "maxSurge",
        DefaultOp::SetIfNil,
        "\"25%\"",
        "",
    );
}

#[test]
fn kind_entries_for_pod_namespace_and_deployment() {
    let (m, _) = load();
    let kind = |group: &str, kind: &str| {
        let g = m.group(group).expect("group");
        let k = g
            .kinds
            .iter()
            .find(|k| g.name(k.kind) == kind)
            .expect("kind");
        (g, k)
    };
    let (g, pod) = kind("core/v1", "Pod");
    assert_eq!(g.name(pod.plural), "pods");
    assert_eq!(g.name(pod.group), "");
    assert_eq!(g.name(pod.version), "v1");
    assert_eq!(pod.flags & 1, 1, "Pod is namespaced");
    assert_eq!(g.name(pod.list_kind), "PodList");
    assert!(g.name_list(pod.sub_off, pod.n_sub).contains(&"status"));
    assert_eq!(pod.msg, g.message("Pod").expect("Pod").id);

    let (g, ns) = kind("core/v1", "Namespace");
    assert_eq!(g.name(ns.plural), "namespaces");
    assert_eq!(ns.flags & 1, 0, "Namespace is cluster-scoped");
    assert_eq!(g.name_list(ns.short_off, ns.n_short), ["ns"]);

    let (g, dep) = kind("apps/v1", "Deployment");
    assert_eq!(g.name(dep.plural), "deployments");
    assert_eq!(g.name(dep.group), "apps");
    assert_eq!(g.name(dep.version), "v1");
    assert_eq!(dep.flags & 1, 1, "Deployment is namespaced");
    assert!(g.name_list(dep.sub_off, dep.n_sub).contains(&"scale"));
}

fn rustc() -> String {
    std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned())
}

/// Compiles every generated crate as its own rlib, in manifest order, with
/// only its declared dependencies as `--extern`s; returns the rlibs.
fn compile_crates(m: &Model, dir: &Path) -> Vec<(String, PathBuf)> {
    let root = repo_root();
    let mut rlibs: Vec<(String, PathBuf)> = Vec::new();
    for c in &m.crates {
        let ident = c.spec.name.replace('-', "_");
        let lib = dir.join(format!("{ident}.rs"));
        let gen_mod = root.join(&c.out_dir).join("mod.rs");
        fs::write(&lib, apigen::measure::crate_lib_rs(&c.spec, &gen_mod)).expect("write lib");
        let mut cmd = Command::new(rustc());
        cmd.args([
            "--edition",
            "2024",
            "--crate-type",
            "rlib",
            "-D",
            "warnings",
        ])
        .args(["--crate-name", &ident, "--out-dir"])
        .arg(dir)
        .arg("-L")
        .arg(dir);
        for d in &c.spec.deps {
            let dep = d.replace('-', "_");
            let (_, path) = rlibs
                .iter()
                .find(|(n, _)| *n == dep)
                .expect("dependency compiled first");
            cmd.arg("--extern").arg(format!("{dep}={}", path.display()));
        }
        let o = cmd.arg(&lib).output().expect("run rustc");
        assert!(o.status.success(), "rustc {ident}:\n{}", text(&o));
        rlibs.push((ident.clone(), dir.join(format!("lib{ident}.rlib"))));
    }
    rlibs
}

#[test]
fn every_per_group_crate_compiles_independently() {
    let (m, _) = load();
    // graph.yaml `rk-api-core`: per-group crates compile independently.
    let names: Vec<&str> = m.crates.iter().map(|c| c.spec.name.as_str()).collect();
    for want in [
        "rk-api-meta",
        "rk-api-core",
        "rk-api-apps",
        "rk-api-authentication",
        "rk-api-authorization",
        "rk-api-autoscaling",
        "rk-api-coordination",
        "rk-api-discovery",
        "rk-api-events",
        "rk-api-networking",
        "rk-api-policy",
        "rk-api-rbac",
        "rk-api-scheduling",
        "rk-api-batch",
        "rk-api-storage",
        "rk-api-node",
        "rk-api-certificates",
        "rk-api-admissionregistration",
        "rk-api-flowcontrol",
        "rk-api-resource",
        "rk-api-storagemigration",
        "rk-api-apiextensions",
        "rk-api-apiregistration",
    ] {
        assert!(names.contains(&want), "{want} missing from {names:?}");
    }
    assert_eq!(m.crates.len(), 25);
    assert_eq!(m.groups.len(), 37);
    for c in &m.crates {
        assert!(
            !c.groups.is_empty(),
            "{} holds at least one group",
            c.spec.name
        );
    }
    let t = Temp::new("rustc");
    let rlibs = compile_crates(&m, &t.root);
    assert_eq!(rlibs.len(), 25);
}

const SMOKE_MAIN: &str = r#"//! Runtime smoke test of the generated tables and accessors.

use std::collections::BTreeMap;

use rk_api_apps::generated::apps_v1;
use rk_api_autoscaling::generated::autoscaling_v1::{Scale, ScaleSpec, ScaleStatus};
use rk_api_core::generated::core_v1::{self, Namespace, Pod, PodSpec, ReplicationController, Secret};
use rk_api_meta::generated::meta_v1::{self, ObjectMeta};
use rk_api_meta::generated::schema::{
    FieldDesc, FieldVisitor, FieldVisitorMut, Kind, Message, NULLABLE, NULLABLE_VALUE, Shape,
    Value,
};

struct Idx(Vec<u8>);

impl FieldVisitor for Idx {
    fn field<T: Value>(&mut self, idx: u8, _value: &T) {
        self.0.push(idx);
    }
}

impl FieldVisitorMut for Idx {
    fn field<T: Value + Default>(&mut self, idx: u8, value: &mut T) {
        self.0.push(idx);
        *value = T::default();
    }
}

fn field_index<M: Message>(json: &str) -> usize {
    let sc = M::schema().expect("schema");
    (0..sc.fields.len()).find(|&i| sc.json_name(i) == Some(json)).expect("field")
}

fn main() {
    assert_eq!(std::mem::size_of::<FieldDesc>(), 8);

    // Nullable maps and map values (Secret.data: map[string][]byte).
    let sc = Secret::schema().expect("Secret schema");
    let f = sc.fields[field_index::<Secret>("data")];
    assert_eq!((f.kind(), f.shape()), (Kind::Bytes, Shape::Map));
    assert!(f.has(NULLABLE) && f.has(NULLABLE_VALUE));
    let mut data: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    data.insert("nil".into(), None);
    data.insert("empty".into(), Some(Vec::new()));
    let s = Secret { data: Some(data), ..Secret::default() };
    assert_ne!(s.data.as_ref().and_then(|d| d.get("nil")), s.data.as_ref().and_then(|d| d.get("empty")));
    let empty = ObjectMeta { labels: Some(BTreeMap::new()), ..ObjectMeta::default() };
    assert_ne!(empty, ObjectMeta::default(), "nil vs {{}} labels must differ");

    // Index-based accessors visit FIELDS in order.
    let mut v = Idx(Vec::new());
    Pod::default().visit_fields(&mut v);
    assert_eq!(v.0, (0..Pod::FIELD_COUNT).collect::<Vec<u8>>());
    assert_eq!(usize::from(Pod::FIELD_COUNT), Pod::schema().expect("Pod").fields.len());
    let mut p = Pod::default();
    let mut w = Idx(Vec::new());
    assert!(p.visit_field_mut(1, &mut w));
    assert!(!p.visit_field_mut(Pod::FIELD_COUNT, &mut w));
    assert_eq!(<Pod as Message>::MSG, Pod::MSG);

    // Cross-group defaults keyed by the owning root object.
    let ns: Vec<_> = core_v1::defaults_for_root(Namespace::MSG).collect();
    assert!(ns.iter().any(|d| d.msg == ObjectMeta::MSG
        && core_v1::name(d.rule) == Some("namespace.metadataNameLabel")));
    let rc: Vec<_> = core_v1::defaults_for_root(ReplicationController::MSG).collect();
    assert!(rc.iter().any(|d| d.msg == ObjectMeta::MSG
        && core_v1::name(d.rule) == Some("replicationController.labelsFromTemplateLabels")));
    assert!(meta_v1::defaults(ObjectMeta::MSG).iter().all(|d| d.root == rk_api_meta::generated::schema::NO_MSG));

    // PodLevelResources && !PodLevelResourcesFixDefaulting.
    assert!(core_v1::defaults(PodSpec::MSG).iter().any(|d| core_v1::name(d.rule)
        == Some("pod.podLevelResources")
        && core_v1::name(d.gate) == Some("PodLevelResources,!PodLevelResourcesFixDefaulting")));

    // The scale subresource has its payload type.
    let _ = (Scale::default(), ScaleSpec::default(), ScaleStatus::default());
    assert!(apps_v1::kind_by_plural("deployments").is_some());
    assert_eq!(rk_api_apps::generated::schema_of(ObjectMeta::MSG).map(|s| s.name), Some("ObjectMeta"));
    assert_eq!(rk_api_apps::generated::schema_of(Pod::MSG).map(|s| s.name), Some("Pod"));
    assert_eq!(rk_api_meta::generated::KUBERNETES_VERSION, "v1.37.3");
    println!("apigen smoke ok");
}
"#;

#[test]
fn generated_accessors_work_at_runtime() {
    let (m, _) = load();
    let t = Temp::new("smoke");
    let rlibs = compile_crates(&m, &t.root);
    let main = t.root.join("smoke.rs");
    fs::write(&main, SMOKE_MAIN).expect("write smoke");
    let bin = t.root.join("smoke-bin");
    let mut cmd = Command::new(rustc());
    cmd.args(["--edition", "2024", "-D", "warnings", "-o"])
        .arg(&bin)
        .arg("-L")
        .arg(&t.root);
    for (name, path) in &rlibs {
        cmd.arg("--extern")
            .arg(format!("{name}={}", path.display()));
    }
    let o = cmd.arg(&main).output().expect("run rustc");
    assert!(o.status.success(), "rustc smoke:\n{}", text(&o));
    let o = Command::new(&bin).output().expect("run smoke");
    assert!(o.status.success(), "smoke:\n{}", text(&o));
    assert!(text(&o).contains("apigen smoke ok"), "{}", text(&o));
}

#[test]
fn phase1_closure_has_scale_topology_and_apply_options() {
    let (m, _) = load();
    let has = |group: &str, msg: &str| m.group(group).and_then(|g| g.message(msg)).is_some();
    for (g, msg) in [
        ("autoscaling/v1", "Scale"),
        ("autoscaling/v1", "ScaleSpec"),
        ("autoscaling/v1", "ScaleStatus"),
        ("autoscaling/v1", "HorizontalPodAutoscaler"),
        ("core/v1", "TopologySelectorTerm"),
        ("core/v1", "TopologySelectorLabelRequirement"),
        ("meta/v1", "ApplyOptions"),
        ("meta/v1", "RootPaths"),
    ] {
        assert!(has(g, msg), "{g}.{msg} missing");
    }
    let scale = m
        .group("autoscaling/v1")
        .and_then(|g| g.message("Scale"))
        .expect("Scale");
    assert_ne!(scale.flags & 1, 0, "Scale is a top-level object");
    // Every advertised `scale` subresource now has its payload in the closure.
    let mut with_scale = Vec::new();
    for g in &m.groups {
        for k in &g.kinds {
            if g.name_list(k.sub_off, k.n_sub).contains(&"scale") {
                with_scale.push(g.name(k.kind).to_owned());
            }
        }
    }
    with_scale.sort();
    assert_eq!(
        with_scale,
        [
            "Deployment",
            "ReplicaSet",
            "ReplicationController",
            "StatefulSet"
        ]
    );
    let hpa = default_of(
        &m,
        "autoscaling/v1",
        "HorizontalPodAutoscalerSpec",
        "minReplicas",
    );
    assert!(
        hpa.iter()
            .any(|d| d.op == DefaultOp::SetIfNil && d.ir.value == "1")
    );
}

#[test]
fn maps_and_slice_map_values_are_nullable() {
    let (m, files) = load();
    let fl = |group: &str, msg: &str, json: &str| {
        let (g, id, fi) = msg_field(&m, group, msg, json);
        let mm = g.messages.iter().find(|x| x.id == id).expect("msg");
        mm.fields[usize::from(fi)].flags
    };
    let secret = fl("core/v1", "Secret", "data");
    assert_ne!(secret & flag::NULLABLE, 0);
    assert_ne!(secret & flag::NULLABLE_VALUE, 0);
    let extra = fl("authentication/v1", "UserInfo", "extra");
    assert_ne!(extra & flag::NULLABLE_VALUE, 0);
    for (g, msg, json) in [
        ("meta/v1", "ObjectMeta", "labels"),
        ("core/v1", "NodeStatus", "allocatable"),
        ("core/v1", "NodeStatus", "capacity"),
        ("core/v1", "ConfigMap", "data"),
    ] {
        let f = fl(g, msg, json);
        assert_ne!(
            f & flag::NULLABLE,
            0,
            "{msg}.{json} must be Option<BTreeMap>"
        );
        assert_eq!(f & flag::NULLABLE_VALUE, 0, "{msg}.{json}");
    }
    let src = |suffix: &str| {
        files
            .iter()
            .find(|f| f.path.ends_with(suffix))
            .map(|f| f.contents.clone())
            .expect("file")
    };
    let core = src("rk-api-core/src/generated/core_v1.rs");
    assert!(core.contains("pub data: Option<BTreeMap<String, Option<Vec<u8>>>>,"));
    assert!(core.contains("pub allocatable: Option<BTreeMap<String, wk::Quantity>>,"));
    let meta = src("rk-api-meta/src/generated/meta_v1.rs");
    assert!(meta.contains("pub labels: Option<BTreeMap<String, String>>,"));
    let authn = src("rk-api-authentication/src/generated/authentication_v1.rs");
    assert!(authn.contains("pub extra: Option<BTreeMap<String, Option<Vec<String>>>>,"));
}

#[test]
fn cross_group_defaults_are_keyed_by_root() {
    let (m, files) = load();
    let core = m.group("core/v1").expect("core");
    let meta = m.group("meta/v1").expect("meta");
    let object_meta = meta.message("ObjectMeta").expect("ObjectMeta").id;
    for (root, rule) in [
        ("Namespace", "namespace.metadataNameLabel"),
        (
            "ReplicationController",
            "replicationController.labelsFromTemplateLabels",
        ),
    ] {
        let rid = core.message(root).expect("root").id;
        assert!(
            core.defaults
                .iter()
                .any(|d| d.root == rid && d.msg == object_meta && core.name(d.rule) == rule),
            "{root}: {rule}"
        );
    }
    assert!(
        files
            .iter()
            .filter(|f| f.path.ends_with("_v1.rs"))
            .all(|f| f.contents.contains("pub fn defaults_for_root(root: MsgId)"))
    );
    let pod_res = default_of(&m, "core/v1", "PodSpec", "resources");
    assert!(
        pod_res
            .iter()
            .any(|d| core.name(d.gate) == "PodLevelResources,!PodLevelResourcesFixDefaulting")
    );
}

#[test]
fn kinds_are_sorted_by_plural() {
    let (m, _) = load();
    for g in &m.groups {
        let plurals: Vec<&str> = g.kinds.iter().map(|k| g.name(k.plural)).collect();
        let mut sorted = plurals.clone();
        sorted.sort_unstable();
        assert_eq!(plurals, sorted, "{}", g.key);
    }
}

#[test]
fn check_reports_unexpected_ir_files_and_write_keeps_them() {
    let t = scratch_repo("irextra", true);
    let extra = t.root.join("apigen/ir/v1.37.3/stray.json");
    fs::write(&extra, "{}\n").expect("write");
    let o = xtask(&["--check"], &t.root);
    assert!(!o.status.success());
    assert!(
        text(&o).contains("unexpected: apigen/ir/v1.37.3/stray.json"),
        "{}",
        text(&o)
    );
    let o = xtask(&[], &t.root);
    assert!(!o.status.success(), "write must refuse a stray IR file");
    assert!(extra.exists(), "the IR is input: never deleted");
}

#[test]
fn generated_output_paths_are_unique_and_confined() {
    let (m, files) = load();
    assert!(apigen::validate_outputs(&m, &files).is_ok());
    let mut dup = files.clone();
    dup.push(files[0].clone());
    assert!(matches!(
        apigen::validate_outputs(&m, &dup),
        Err(apigen::ApigenError::Output(_))
    ));
    let mut stray = files.clone();
    stray.push(GeneratedFile {
        path: "apigen/elsewhere.rs".into(),
        contents: String::new(),
    });
    assert!(apigen::validate_outputs(&m, &stray).is_err());
}

fn write_manifest(root: &Path, edit: impl Fn(&mut serde_json::Value)) {
    let p = root.join("apigen/manifest.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&p).expect("read")).expect("json");
    edit(&mut v);
    fs::write(&p, serde_json::to_string_pretty(&v).expect("ser")).expect("write");
}

#[test]
fn manifest_rejects_root_dot_and_nested_out_dirs() {
    for (bad, want) in [
        (".", "repository root"),
        ("./", "repository root"),
        ("..", "`..`"),
        ("crates/rk-api-core", "nested"),
        ("crates/rk-api-core/src/generated/.", "nested"),
        ("apigen/ir/v1.37.3", "IR directory"),
    ] {
        let t = scratch_repo("manifest", true);
        write_manifest(&t.root, |v| {
            v["crates"][2]["out_dir"] = serde_json::Value::from(bad);
        });
        for args in [&["--check"][..], &[][..]] {
            let o = xtask(args, &t.root);
            assert!(!o.status.success(), "out_dir {bad:?} accepted");
            assert!(text(&o).contains(want), "{bad:?}: {}", text(&o));
        }
        // Nothing outside the generator's directories was touched.
        assert!(t.root.join("apigen/manifest.json").exists());
        assert!(t.root.join("apigen/ir/v1.37.3/index.json").exists());
    }
}

#[cfg(unix)]
#[test]
fn refuses_symlinked_output_dirs_and_files() {
    use std::os::unix::fs::symlink;
    // Output directory replaced by a symlink to a victim directory.
    let t = scratch_repo("symdir", true);
    let victim = Temp::new("victim");
    fs::write(victim.root.join("keep.txt"), "keep").expect("write");
    let dir = t.root.join("crates/rk-api-rbac/src/generated");
    fs::remove_dir_all(&dir).expect("rm");
    symlink(&victim.root, &dir).expect("symlink");
    for args in [&["--check"][..], &[][..]] {
        let o = xtask(args, &t.root);
        assert!(!o.status.success());
        assert!(text(&o).contains("symbolic link"), "{}", text(&o));
    }
    assert!(victim.root.join("keep.txt").exists(), "victim was cleaned");
    assert!(
        !victim.root.join("rbac_v1.rs").exists(),
        "wrote through symlink"
    );

    // A generated file replaced by a symlink to a victim file.
    let t = scratch_repo("symfile", true);
    let victim = Temp::new("victimfile");
    let target = victim.root.join("victim.rs");
    fs::write(&target, "victim").expect("write");
    let file = t.root.join("crates/rk-api-rbac/src/generated/rbac_v1.rs");
    fs::remove_file(&file).expect("rm");
    symlink(&target, &file).expect("symlink");
    for args in [&["--check"][..], &[][..]] {
        let o = xtask(args, &t.root);
        assert!(!o.status.success());
        assert!(text(&o).contains("symbolic link"), "{}", text(&o));
    }
    assert_eq!(fs::read_to_string(&target).expect("read"), "victim");

    // An unexpected symlink inside an output directory is not deleted
    // through.
    let t = scratch_repo("symextra", true);
    let victim = Temp::new("victimextra");
    let target = victim.root.join("victim.rs");
    fs::write(&target, "victim").expect("write");
    symlink(
        &target,
        t.root.join("crates/rk-api-rbac/src/generated/extra.rs"),
    )
    .expect("symlink");
    let o = xtask(&[], &t.root);
    assert!(!o.status.success());
    assert!(target.exists());
}

#[cfg(unix)]
#[test]
fn refuses_symlinked_ir() {
    use std::os::unix::fs::symlink;
    let t = scratch_repo("symir", true);
    let p = t.root.join("apigen/ir/v1.37.3/rbac_v1.json");
    let copy = t.root.join("rbac_v1.json");
    fs::rename(&p, &copy).expect("mv");
    symlink(&copy, &p).expect("symlink");
    let o = xtask(&["--check"], &t.root);
    assert!(!o.status.success());
    assert!(text(&o).contains("symbolic link"), "{}", text(&o));
}

#[test]
fn ir_index_group_files_are_confined() {
    let t = scratch_repo("irpath", true);
    let p = t.root.join("apigen/ir/v1.37.3/index.json");
    let s = fs::read_to_string(&p).expect("read").replacen(
        "\"rbac_v1.json\"",
        "\"../../manifest.json\"",
        1,
    );
    fs::write(&p, s).expect("write");
    let o = xtask(&["--check"], &t.root);
    assert!(!o.status.success());
    assert!(text(&o).contains("plain"), "{}", text(&o));
}

/// Runs `apigen --measure` against the real repository with a probe
/// directory under a fresh temp dir; `XTASK_CARGO` is cleared unless set in
/// `env`, so the outer environment cannot leak into the test.
fn measure_with(args: &[&str], env: &[(&str, &str)]) -> Output {
    let t = Temp::new("measure");
    let dir_s = t.root.join("probe").display().to_string();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xtask"));
    cmd.arg("apigen")
        .args(["--measure", "--measure-dir", &dir_s])
        .args(args)
        .arg("--root")
        .arg(repo_root())
        .env_remove("XTASK_CARGO");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run xtask")
}

fn assert_cargo_failed(o: &Output, what: &str) {
    assert!(!o.status.success(), "{what}: {}", text(o));
    assert!(
        text(o).contains("build of the probe workspace failed") && text(o).contains("/bin/false"),
        "{what}: {}",
        text(o)
    );
}

#[cfg(unix)]
#[test]
fn measure_fails_when_cargo_fails() {
    // Direct invocation: CARGO is honoured.
    let o = measure_with(&[], &[("CARGO", "/bin/false")]);
    assert_cargo_failed(&o, "CARGO=/bin/false");
}

#[cfg(unix)]
#[test]
fn measure_cargo_override_survives_cargo_xtask() {
    // `cargo xtask` overwrites CARGO with the real cargo before spawning
    // xtask; XTASK_CARGO must still win over it.
    let real_cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let o = measure_with(
        &[],
        &[
            ("CARGO", real_cargo.as_str()),
            ("XTASK_CARGO", "/bin/false"),
        ],
    );
    assert_cargo_failed(&o, "XTASK_CARGO=/bin/false under cargo's CARGO");
    // --cargo wins over both environment variables.
    let o = measure_with(
        &["--cargo", "/bin/false"],
        &[
            ("CARGO", real_cargo.as_str()),
            ("XTASK_CARGO", real_cargo.as_str()),
        ],
    );
    assert_cargo_failed(&o, "--cargo /bin/false");
}

#[test]
fn cargo_flag_requires_measure() {
    let o = xtask(&["--check", "--cargo", "/bin/false"], &repo_root());
    assert!(!o.status.success());
    assert!(
        text(&o).contains("--cargo only applies to --measure"),
        "{}",
        text(&o)
    );
}

#[test]
fn manifest_rejects_path_like_crate_names() {
    for bad in ["../escape", "a/b", "..", "Rk"] {
        let t = scratch_repo("crname", true);
        write_manifest(&t.root, |v| {
            v["crates"][2]["name"] = serde_json::Value::from(bad);
        });
        for args in [&["--check"][..], &[][..]] {
            let o = xtask(args, &t.root);
            assert!(!o.status.success(), "crate name {bad:?} accepted");
            assert!(text(&o).contains("crate name"), "{bad:?}: {}", text(&o));
        }
    }
}

#[cfg(unix)]
#[test]
fn refuses_symlinked_manifest() {
    use std::os::unix::fs::symlink;
    let t = scratch_repo("symmanifest", true);
    let outside = Temp::new("symmanifest-target");
    let target = outside.root.join("manifest.json");
    fs::rename(t.root.join("apigen/manifest.json"), &target).expect("mv");
    symlink(&target, t.root.join("apigen/manifest.json")).expect("symlink");
    let before = out_digests(&t.root);
    for args in [&["--check"][..], &[][..]] {
        let o = xtask(args, &t.root);
        assert!(!o.status.success(), "symlinked manifest accepted");
        assert!(text(&o).contains("symbolic link"), "{}", text(&o));
    }
    assert_eq!(out_digests(&t.root), before, "output changed");
}

#[cfg(unix)]
#[test]
fn refresh_sh_validates_k8s_tag_before_touching_anything() {
    let root = repo_root();
    let victim = Temp::new("tagvictim");
    fs::write(victim.root.join("keep"), "keep").expect("write");
    let rel = format!("../../..{}", victim.root.display());
    for (tag, want) in [
        (rel.as_str(), "K8S_TAG must match"),
        ("../../../../tmp/victim", "K8S_TAG must match"),
        ("v1.37", "K8S_TAG must match"),
        ("v1.37.3\nx", "K8S_TAG must match"),
        ("v1.36.0", "does not match go.mod"),
    ] {
        let o = Command::new("bash")
            .arg(root.join("tools/apigen-ir/refresh.sh"))
            .arg("--check")
            .env("K8S_TAG", tag)
            .env("OPENAPI_DIR", victim.root.join("none"))
            .output()
            .expect("run refresh.sh");
        assert_eq!(o.status.code(), Some(2), "{tag:?}: {}", text(&o));
        assert!(text(&o).contains(want), "{tag:?}: {}", text(&o));
    }
    assert!(victim.root.join("keep").exists());
}
