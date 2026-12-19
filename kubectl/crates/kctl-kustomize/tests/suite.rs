//! Golden Kustomize parity suite and 29-resource multi-overlay benchmark fixture.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use kctl_dyndoc::ScratchBuf;
use kctl_kustomize::{BuildOptions, KustomizeErrorKind, build, build_yaml};
use kctl_yaml::{YamlLimits, parse_yaml_stream};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn golden_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/kustomize")
}

fn positive_cases() -> [(&'static str, &'static str); 5] {
    [
        ("01-basic-resources", "input"),
        ("02-overlays-transform", "input/overlays/prod"),
        ("03-generators-hash", "input/overlays/prod"),
        ("04-patches-smp-json6902", "input"),
        ("05-components-replacements", "input"),
    ]
}

#[test]
fn golden_positive_cases_match_expected_yaml_byte_for_byte() {
    for (case, input) in positive_cases() {
        let case_root = golden_root().join(case);
        let input_dir = case_root.join(input);
        let expected = fs::read_to_string(case_root.join("expected.yaml")).expect("read expected");
        let mut out = ScratchBuf::new();
        build_yaml(&input_dir, BuildOptions::default(), &mut out)
            .unwrap_or_else(|error| panic!("{case} build failed: {error}"));
        assert_eq!(
            out.as_str(),
            expected,
            "canonical YAML mismatch for golden case {case}"
        );

        let docs = build(&input_dir, BuildOptions::default())
            .unwrap_or_else(|error| panic!("{case} build() failed: {error}"));
        let expected_docs = parse_yaml_stream(&expected, YamlLimits::default())
            .unwrap_or_else(|error| panic!("{case} expected parse failed: {error}"));
        assert_eq!(
            docs.len(),
            expected_docs.len(),
            "document count mismatch for {case}"
        );
        for (index, (actual, wanted)) in docs.iter().zip(expected_docs.iter()).enumerate() {
            assert!(
                actual.doc_eq(wanted),
                "structural mismatch in {case} document {index}"
            );
        }
    }
}

#[test]
fn golden_negative_cases_fail_closed() {
    let traversal_root = golden_root().join("06-negative-traversal/input");
    let mut out = ScratchBuf::new();
    let traversal = build_yaml(&traversal_root, BuildOptions::default(), &mut out)
        .expect_err("traversal case must fail");
    assert_eq!(
        traversal.kind(),
        KustomizeErrorKind::TraversalForbidden,
        "unexpected traversal error: {traversal}"
    );

    let cycle_root = golden_root().join("07-negative-cycle/input");
    let cycle = build_yaml(&cycle_root, BuildOptions::default(), &mut out)
        .expect_err("cycle case must fail");
    assert_eq!(
        cycle.kind(),
        KustomizeErrorKind::Cycle,
        "unexpected cycle error: {cycle}"
    );
}

struct TempTree {
    path: PathBuf,
}

impl Drop for TempTree {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.path));
    }
}

fn write_yaml(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture directory");
    }
    fs::write(path, text).expect("write fixture file");
}

fn create_synthetic_topology() -> TempTree {
    let unique = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!(
        "kctl-kustomize-synthetic-{}-{unique}",
        std::process::id()
    ));
    drop(fs::remove_dir_all(&root));
    fs::create_dir_all(&root).expect("create synthetic root");
    let base = root.join("base");
    let items = base.join("items");

    write_yaml(
        &base.join("namespace.yaml"),
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: bench\n",
    );
    write_yaml(
        &base.join("deployment.yaml"),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: bench-app\n  labels:\n    app: bench-app\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: bench-app\n  template:\n    metadata:\n      labels:\n        app: bench-app\n    spec:\n      containers:\n        - name: app\n          image: ghcr.io/example/bench-app:1.0.0\n          ports:\n            - name: http\n              containerPort: 8080\n          env:\n            - name: LOG_LEVEL\n              value: info\n",
    );
    write_yaml(
        &base.join("service.yaml"),
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: bench-svc\n  labels:\n    app: bench-app\nspec:\n  selector:\n    app: bench-app\n  ports:\n    - name: http\n      port: 80\n      targetPort: 8080\n",
    );
    for index in 1..=24 {
        write_yaml(
            &items.join(format!("item-{index:02}.yaml")),
            &format!(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bench-item-{index:02}\n  labels:\n    bench-item: \"{index:02}\"\ndata:\n  index: \"{index:02}\"\n  value: \"synthetic-fixture-value-{index:02}\"\n"
            ),
        );
    }
    let mut resource_lines = vec![
        "  - namespace.yaml".to_owned(),
        "  - deployment.yaml".to_owned(),
        "  - service.yaml".to_owned(),
    ];
    for index in 1..=24 {
        resource_lines.push(format!("  - items/item-{index:02}.yaml"));
    }
    write_yaml(
        &base.join("kustomization.yaml"),
        &format!(
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: bench\nresources:\n{}\nconfigMapGenerator:\n  - name: app-config\n    literals:\n      - LOG_LEVEL=info\n      - RETRIES=3\n      - ENABLE_METRICS=true\n      - MAX_CONNECTIONS=128\n  - name: feature-flags\n    literals:\n      - beta=false\n      - bulk_apply=true\n      - streaming_logs=true\n",
            resource_lines.join("\n")
        ),
    );

    let staging = root.join("overlays/staging");
    write_yaml(
        &staging.join("kustomization.yaml"),
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ../../base\nnameSuffix: -staging\nreplicas:\n  - name: bench-app\n    count: 2\npatches:\n  - target:\n      kind: Service\n      name: bench-svc\n    patch: |-\n      - op: replace\n        path: /spec/ports/0/port\n        value: 8080\n",
    );

    let prod = root.join("overlays/prod");
    write_yaml(
        &prod.join("patch-deployment.yaml"),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: bench-app\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          env:\n            - name: PROD_MODE\n              value: \"true\"\n",
    );
    write_yaml(
        &prod.join("kustomization.yaml"),
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ../../base\nnameSuffix: -prod\nconfigMapGenerator:\n  - name: app-config\n    behavior: merge\n    literals:\n      - LOG_LEVEL=warn\nreplicas:\n  - name: bench-app\n    count: 5\npatches:\n  - path: patch-deployment.yaml\n    target:\n      kind: Deployment\n      name: bench-app\n  - target:\n      kind: Service\n      name: bench-svc\n    patch: |-\n      - op: replace\n        path: /spec/ports/0/port\n        value: 8443\n",
    );

    TempTree { path: root }
}

#[test]
fn synthetic_multi_overlay_topology_has_29_resources_and_is_fast() {
    let tree = create_synthetic_topology();
    let prod = tree.path.join("overlays/prod");
    let mut out = ScratchBuf::with_capacity(64 * 1024);
    let start = Instant::now();
    build_yaml(&prod, BuildOptions::default(), &mut out).expect("build prod overlay");
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 5_000,
        "synthetic topology build took {elapsed:?}"
    );

    let docs = build(&prod, BuildOptions::default()).expect("build prod docs");
    assert_eq!(docs.len(), 29, "expected 27 base + 2 generated resources");
    let yaml = out.as_str();
    assert!(yaml.contains("name: bench-app-prod"));
    assert!(yaml.contains("name: bench-svc-prod"));
    assert!(yaml.contains("replicas: 5"));
    assert!(yaml.contains("port: 8443"));
    assert!(yaml.contains("name: PROD_MODE"));
    assert!(yaml.contains("name: app-config-"));
    assert!(yaml.contains("name: feature-flags-"));
    assert!(yaml.contains("name: bench-item-01-prod"));
    assert!(yaml.contains("name: bench-item-24-prod"));
    assert!(yaml.contains("LOG_LEVEL: warn"));

    let staging = tree.path.join("overlays/staging");
    let mut staging_out = ScratchBuf::new();
    build_yaml(&staging, BuildOptions::default(), &mut staging_out).expect("build staging overlay");
    assert_eq!(
        build(&staging, BuildOptions::default())
            .expect("build staging docs")
            .len(),
        29
    );
    assert!(staging_out.as_str().contains("name: bench-app-staging"));
    assert!(staging_out.as_str().contains("replicas: 2"));
}

#[test]
fn legacy_lowercase_nameprefix_and_namesuffix_aliases_apply() {
    let unique = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!(
        "kctl-kustomize-lowercase-alias-{}-{unique}",
        std::process::id()
    ));
    drop(fs::remove_dir_all(&root));
    write_yaml(
        &root.join("kustomization.yaml"),
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnameprefix: test-\nnamesuffix: -dev\nresources:\n  - configmap.yaml\n",
    );
    write_yaml(
        &root.join("configmap.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\ndata:\n  A: one\n",
    );
    let docs = build(&root, BuildOptions::default()).expect("build lowercase aliases");
    assert_eq!(docs.len(), 1);
    let doc = &docs[0];
    let metadata = doc
        .get_field(doc.root(), "metadata")
        .expect("metadata field");
    let name = doc
        .get_field(metadata, "name")
        .and_then(|id| doc.as_str(id))
        .expect("metadata.name");
    assert_eq!(name, "test-demo-dev");
    drop(fs::remove_dir_all(&root));
}

#[test]
fn loader_blocks_deep_parent_traversal_and_invalid_single_node_yaml() {
    let unique = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!(
        "kctl-kustomize-loader-sec-{}-{unique}",
        std::process::id()
    ));
    drop(fs::remove_dir_all(&root));

    // 1. Deep `../` popping past `/` must still fail with TraversalForbidden (never NotFound or inline fallback).
    let deep = root.join("deep-escape");
    write_yaml(
        &deep.join("kustomization.yaml"),
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nconfigMapGenerator:\n  - name: g\n    files:\n      - ../../../../../../../../../../nonexistent-secret.txt\n",
    );
    let err = build(&deep, BuildOptions::default()).expect_err("deep ../ must be forbidden");
    assert_eq!(
        err.kind(),
        KustomizeErrorKind::TraversalForbidden,
        "unexpected error for deep ../: {err}"
    );

    let deep_patch = root.join("deep-patch");
    write_yaml(
        &deep_patch.join("kustomization.yaml"),
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - cm.yaml\npatchesStrategicMerge:\n  - ../../../../../../../../../../nonexistent-patch.yaml\n",
    );
    write_yaml(
        &deep_patch.join("cm.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n",
    );
    let err = build(&deep_patch, BuildOptions::default())
        .expect_err("deep ../ in patchesStrategicMerge must be forbidden");
    assert_eq!(
        err.kind(),
        KustomizeErrorKind::TraversalForbidden,
        "unexpected patch error for deep ../: {err}"
    );

    // 2. Nonexistent intermediate component + `..` must NOT ancestor-snap (kustomize#5979 class).
    let snap = root.join("ancestor-snap");
    write_yaml(
        &snap.join("kustomization.yaml"),
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - does-not-exist/../cm.yaml\n",
    );
    write_yaml(
        &snap.join("cm.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n",
    );
    let err = build(&snap, BuildOptions::default()).expect_err("missing/../cm.yaml must fail");
    assert_eq!(
        err.kind(),
        KustomizeErrorKind::NotFound,
        "unexpected ancestor-snap error: {err}"
    );

    // 3. Symlink + `..` resolves via OS canonicalization rather than premature lexical collapse.
    #[cfg(unix)]
    {
        let sym = root.join("symlink-res");
        write_yaml(&sym.join("a/b/keep.txt"), "ok\n");
        write_yaml(
            &sym.join("a/target.yaml"),
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: via-symlink\n",
        );
        std::os::unix::fs::symlink(sym.join("a/b"), sym.join("link")).expect("symlink");
        write_yaml(
            &sym.join("kustomization.yaml"),
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - link/../target.yaml\n",
        );
        let docs = build(&sym, BuildOptions::default()).expect("symlink-relative in-root resource");
        assert_eq!(docs.len(), 1);
    }

    // 4. Single-node non-null invalid YAML documents (`{}`) must error instead of being silently dropped.
    let bad_yaml = root.join("single-node-invalid");
    write_yaml(
        &bad_yaml.join("kustomization.yaml"),
        "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - empty-map.yaml\n",
    );
    write_yaml(&bad_yaml.join("empty-map.yaml"), "{}\n");
    let err = build(&bad_yaml, BuildOptions::default()).expect_err("{} resource must fail");
    assert_eq!(
        err.kind(),
        KustomizeErrorKind::InvalidResource,
        "unexpected single-node yaml error: {err}"
    );

    drop(fs::remove_dir_all(&root));
}
