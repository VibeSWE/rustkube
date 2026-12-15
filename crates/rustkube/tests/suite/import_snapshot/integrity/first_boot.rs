//! RC16FA-02/08: the imported data dir's first boot through the shipped server code
//! verifies the import checkpoint with the restore guard, and import refuses targets
//! the server would open with another layout.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rk_raft_store_snapshot::{ClusterManifest, MANIFEST_FILE, SEED_FILE, Voter};
use rk_store_api::Revision;
use rustkube::migrate::write::{IMPORT_CLUSTER_TOKEN, IMPORT_PEER_URL, IMPORT_PENDING_FILE};
use serde_json::{Value, json};

use super::{cm_doc, import, list, ns_doc, s, secret_doc, test_dir, write_fixture};

/// Relative path → file bytes (`None` for a directory).
type Tree = BTreeMap<String, Option<Vec<u8>>>;

/// Every file (with its bytes) and directory under `dir`, by relative path — except
/// the server's empty `.init.lock` (a lock file, taken before the restore gate).
fn tree(dir: &Path) -> Tree {
    fn walk(base: &Path, d: &Path, out: &mut Tree) {
        let Ok(rd) = fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().display().to_string();
            if rel == ".init.lock" {
                continue;
            }
            if p.is_dir() {
                out.insert(rel, None);
                walk(base, &p, out);
            } else {
                out.insert(rel, Some(fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if src.is_dir() {
            copy_tree(&src, &dst);
        } else {
            fs::copy(&src, &dst).unwrap();
        }
    }
}

/// A ready-to-boot import of a Namespace, ConfigMap and Secret.
fn import_fixture(root: &Path, name: &str, cm_value: &str) -> std::path::PathBuf {
    let p = write_fixture(
        root,
        &format!("{name}.json"),
        &list(
            vec![ns_doc(), cm_doc("11", cm_value), secret_doc()],
            json!({"resourceVersion": "20"}),
        ),
    );
    let dd = root.join(name);
    let (code, v, err) = import(&[s(&p), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    dd
}

fn checkpoint(dd: &Path) -> std::path::PathBuf {
    dd.join("store/checkpoints/checkpoint-00000000000000000001.chk")
}

/// RC16FA-02: the shipped server's first boot on an imported data dir verifies the
/// import checkpoint with the restore guard. Removed, truncated or replaced (another
/// valid index-1 checkpoint) media, or an unfinished import, are refused before
/// anything is written; HA starts refuse the imported dir; the intact copy serves the
/// imported objects.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_boot_verifies_the_imported_checkpoint() {
    use rk_client_api::RequestContext;
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use rustkube_server_single::{
        ControlPlaneServer, HaClusterConfig, ServerConfig, SingleNodeServer, StorageMode,
    };

    let root = test_dir("integrity-first-boot");
    let golden = import_fixture(&root, "golden", "sentinel");
    let other = import_fixture(&root, "other", "different");
    // The import binds its checkpoint in a one-voter manifest.
    let m = ClusterManifest::load(&golden).unwrap();
    assert!(m.is_single_voter(), "{m:?}");
    assert_eq!(m.restore_index, 1);
    assert_eq!(
        m.restored_head_rev,
        Revision(rk_store_api::INITIAL_REVISION + 20)
    );
    assert!(!golden.join(IMPORT_PENDING_FILE).exists());
    assert_ne!(
        fs::read(checkpoint(&golden)).unwrap(),
        fs::read(checkpoint(&other)).unwrap()
    );

    let refused = |name: &str, mutate: &dyn Fn(&Path)| {
        let dd = root.join(format!("boot-{name}"));
        copy_tree(&golden, &dd);
        mutate(&dd);
        (dd.clone(), tree(&dd))
    };
    let cases: Vec<(&str, std::path::PathBuf, Tree, &str)> = vec![
        {
            let (d, t) = refused("removed", &|d| fs::remove_file(checkpoint(d)).unwrap());
            ("removed", d, t, "refusing restored data dir")
        },
        {
            let (d, t) = refused("truncated", &|d| {
                let b = fs::read(checkpoint(d)).unwrap();
                fs::write(checkpoint(d), &b[..b.len() / 2]).unwrap();
            });
            ("truncated", d, t, "refusing restored data dir")
        },
        {
            let (d, t) = refused("replaced", &|d| {
                fs::copy(checkpoint(&other), checkpoint(d)).unwrap();
            });
            ("replaced", d, t, "refusing restored data dir")
        },
        {
            let (d, t) = refused("pending", &|d| {
                fs::write(d.join(IMPORT_PENDING_FILE), b"x").unwrap();
            });
            ("pending", d, t, IMPORT_PENDING_FILE)
        },
    ];
    for (name, dd, before, want) in cases {
        let r = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(&dd))).await;
        let Err(e) = r else {
            panic!("{name}: the server started on damaged import media");
        };
        assert!(e.to_string().contains(want), "{name}: {e}");
        assert!(tree(&dd) == before, "{name}: a refused start wrote nothing");
    }

    // An HA start on the imported standalone dir refuses it (never an empty ha/).
    let ha_dd = root.join("boot-ha");
    copy_tree(&golden, &ha_dd);
    let before = tree(&ha_dd);
    let mut cfg = ServerConfig::for_tests(&ha_dd);
    cfg.disable_agent = true;
    cfg.storage = StorageMode::Durable;
    cfg.metrics_bind_addr = None;
    cfg.pki_dir = Some(root.join("ha-pki"));
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    cfg.ha = Some(HaClusterConfig {
        node_id: 1,
        initial_cluster: BTreeMap::from([(1, addr)]),
        ..HaClusterConfig::default()
    });
    let Err(e) = Box::pin(ControlPlaneServer::start(cfg)).await else {
        panic!("an HA voter started on an imported standalone data dir");
    };
    assert!(e.to_string().contains("restored data dir"), "{e}");
    assert!(tree(&ha_dd) == before, "the refused HA start wrote nothing");
    assert!(!ha_dd.join("ha").exists());

    // The intact copy boots through the guard and serves the imported objects.
    let ok = root.join("boot-intact");
    copy_tree(&golden, &ok);
    let server = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(&ok)))
        .await
        .unwrap_or_else(|e| panic!("intact import failed to start: {e}"));
    let admin = RemoteClient::from_config(
        RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
            .unwrap()
            .with_wire_format(WirePreference::JsonOnly),
    )
    .unwrap();
    let ctx = RequestContext::default();
    let (_f, cm) = admin
        .get_path(&ctx, "/api/v1/namespaces/demo/configmaps/c1")
        .await
        .unwrap();
    let cm: Value = serde_json::from_slice(&cm).unwrap();
    assert_eq!(cm["data"]["k"], "sentinel", "{cm}");
    assert_eq!(
        cm["metadata"]["uid"],
        "d0000000-0000-4000-8000-000000000002"
    );
    let (_f, sec) = admin
        .get_path(&ctx, "/api/v1/namespaces/demo/secrets/s1")
        .await
        .unwrap();
    let sec: Value = serde_json::from_slice(&sec).unwrap();
    assert_eq!(sec["data"]["pw"], "c2VudGluZWw=", "{sec}");
    server.shutdown().await.unwrap();
    // A restart (later checkpoints, WAL) still opens through the same guard.
    let again = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(&ok)))
        .await
        .unwrap_or_else(|e| panic!("restart failed: {e}"));
    again.shutdown().await.unwrap();
}

/// RC16FA-08: forced import refuses HA, seeded, legacy-layout and restored targets
/// (nothing changes), and a forced re-import over a finished import is refused too.
#[test]
fn forced_import_refuses_other_layouts() {
    let root = test_dir("integrity-layouts");
    let p = write_fixture(
        &root,
        "b.json",
        &list(vec![ns_doc(), cm_doc("11", "v"), secret_doc()], json!({})),
    );
    let force = |dd: &Path| import(&[s(&p), "--data-dir", s(dd), "--format", "bundle", "--force"]);
    let restored = ClusterManifest {
        cluster_id: "restored-0123".into(),
        node_id: "default".into(),
        voters: vec![Voter {
            name: "default".into(),
            peer_url: IMPORT_PEER_URL.into(),
        }],
        restored_from_sha256: "00".repeat(32),
        restored_head_rev: Revision(1),
        restored_compacted_rev: Revision(0),
        restore_term: 1,
        restore_index: 1,
        bootstrap_checkpoint_sha256: [7; 32],
    };
    assert_ne!(restored.cluster_id, IMPORT_CLUSTER_TOKEN);
    type Setup = Box<dyn Fn(&Path)>;
    let setups: Vec<(&str, Setup)> = vec![
        (
            "ha-only",
            Box::new(|d| fs::create_dir_all(d.join("ha/wal")).unwrap()),
        ),
        (
            "ha-and-store",
            Box::new(|d| {
                fs::create_dir_all(d.join("ha/wal")).unwrap();
                fs::create_dir_all(d.join("store/wal")).unwrap();
            }),
        ),
        (
            "seeded",
            Box::new(|d| fs::write(d.join(SEED_FILE), b"seed").unwrap()),
        ),
        (
            "legacy",
            Box::new(|d| fs::create_dir_all(d.join("rk-wal")).unwrap()),
        ),
        (
            "restored",
            Box::new(move |d| {
                fs::create_dir_all(d.join("store/wal")).unwrap();
                fs::create_dir_all(d.join("store/checkpoints")).unwrap();
                fs::write(d.join(MANIFEST_FILE), restored.encode().unwrap()).unwrap();
            }),
        ),
    ];
    for (name, setup) in setups {
        let dd = root.join(name);
        fs::create_dir_all(&dd).unwrap();
        setup(&dd);
        let before = tree(&dd);
        let (code, v, err) = force(&dd);
        assert_eq!(code, 4, "{name}: {v} {err}");
        assert_eq!(v["error"]["kind"], "refused", "{name}: {v}");
        assert!(tree(&dd) == before, "{name}: nothing changed");
    }

    // Re-import over a finished import (RC16FA-02-A/08-C): refused with or without
    // --force, with the move-aside hint; nothing changes.
    let dd = root.join("reimport");
    let (code, first, _) = import(&[s(&p), "--data-dir", s(&dd), "--format", "bundle"]);
    assert_eq!(code, 0, "{first}");
    let before = tree(&dd);
    let (code, v, err) = force(&dd);
    assert_eq!(code, 4, "{v} {err}");
    assert_eq!(v["error"]["kind"], "refused", "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("fresh --data-dir"),
        "{v}"
    );
    assert!(tree(&dd) == before, "nothing changed");
    assert!(!dd.join(IMPORT_PENDING_FILE).exists());
}

/// RC16FA-08-C: a server running on the data dir (here an ephemeral one on a durable
/// dir whose `store/` holds a previous server's WAL, with no manifest) never has that
/// store exchanged under it: a forced import is refused and nothing changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forced_import_never_exchanges_a_store_under_a_running_server() {
    use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};

    let root = test_dir("integrity-ephemeral");
    let dd = root.join("dd");
    let durable = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(&dd)))
        .await
        .unwrap_or_else(|e| panic!("durable start failed: {e}"));
    durable.shutdown().await.unwrap();
    assert!(dd.join("store").is_dir());
    let mut cfg = ServerConfig::for_tests(&dd);
    cfg.storage = StorageMode::Ephemeral;
    let ephemeral = Box::pin(SingleNodeServer::start(cfg))
        .await
        .unwrap_or_else(|e| panic!("ephemeral start failed: {e}"));
    let p = write_fixture(
        &root,
        "b.json",
        &list(vec![ns_doc(), cm_doc("11", "v"), secret_doc()], json!({})),
    );
    let before = tree(&dd);
    for extra in [&["--force"][..], &[][..]] {
        let mut args = vec![s(&p), "--data-dir", s(&dd), "--format", "bundle"];
        args.extend_from_slice(extra);
        let (code, v, err) = import(&args);
        assert_eq!(code, 4, "{extra:?}: {v} {err}");
        assert_eq!(v["error"]["kind"], "refused", "{v}");
        assert!(tree(&dd) == before, "{extra:?}: nothing changed");
    }
    ephemeral.shutdown().await.unwrap();
    assert!(!dd.join(MANIFEST_FILE).exists());
    assert!(!dd.join(IMPORT_PENDING_FILE).exists());
}

/// RC16FA-04-B: an import whose head leaves exactly `MIN_WRITE_HEADROOM` revisions
/// (the most the import accepts) boots through the guard, completes its bootstrap and
/// takes a write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_highest_accepted_head_boots_and_writes() {
    use rk_api_core::ConfigMap;
    use rk_api_meta::ObjectMeta;
    use rk_client_api::{CreateOptions, RequestContext, RkClient as _};
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use rk_controller_manager::resource::Kube;
    use rk_store_api::{INITIAL_REVISION, MAX_REVISION};
    use rustkube::migrate::write::MIN_WRITE_HEADROOM;
    use rustkube_server_single::{ServerConfig, SingleNodeServer};

    let root = test_dir("integrity-headroom");
    let list_rv = MAX_REVISION - INITIAL_REVISION - MIN_WRITE_HEADROOM;
    let p = write_fixture(
        &root,
        "edge.json",
        &list(
            vec![ns_doc(), cm_doc("11", "v"), secret_doc()],
            json!({"resourceVersion": list_rv.to_string()}),
        ),
    );
    let dd = root.join("dd");
    let (code, v, err) = import(&[s(&p), "--data-dir", s(&dd), "--format", "bundle"]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(
        ClusterManifest::load(&dd).unwrap().restored_head_rev,
        Revision(MAX_REVISION - MIN_WRITE_HEADROOM)
    );
    let server = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(&dd)))
        .await
        .unwrap_or_else(|e| panic!("boundary import failed to start: {e}"));
    let admin = RemoteClient::from_config(
        RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
            .unwrap()
            .with_wire_format(WirePreference::JsonOnly),
    )
    .unwrap();
    let ctx = RequestContext::default();
    let cm = Kube::new(ConfigMap {
        metadata: ObjectMeta {
            name: "after-import".to_owned(),
            namespace: "demo".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([("k".to_owned(), "w".to_owned())])),
        ..ConfigMap::default()
    });
    Box::pin(admin.create_typed(&ctx, &cm, &CreateOptions::default()))
        .await
        .unwrap_or_else(|e| panic!("a write after the boundary import failed: {e}"));
    let (_f, got) = admin
        .get_path(&ctx, "/api/v1/namespaces/demo/configmaps/after-import")
        .await
        .unwrap();
    let got: Value = serde_json::from_slice(&got).unwrap();
    assert_eq!(got["data"]["k"], "w", "{got}");
    server.shutdown().await.unwrap();
}

/// The exact marker an interrupted import leaves.
const MARKER: &[u8] = b"rustkube migrate import-snapshot in progress: re-run it with --force\n";

/// RC16FA-02-A: every state an interrupted publication can leave (the marker first,
/// then the manifest, then the store) is refused by the server and by both snapshot
/// save modes with nothing written. A forced retry finishes an import that had not
/// placed its store yet (and the result serves the data); once the store is placed,
/// --force refuses too (move the directory aside), with nothing changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_publication_is_never_opened_or_exported() {
    use rk_client_api::RequestContext;
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use rustkube_server_single::{ServerConfig, SingleNodeServer};

    let root = test_dir("integrity-interrupted");
    let golden = import_fixture(&root, "golden", "sentinel");
    let source = root.join("golden.json");
    type Setup<'a> = Box<dyn Fn(&Path) + 'a>;
    let states: Vec<(&str, Setup<'_>)> = vec![
        ("marker-only", Box::new(|_d| {})),
        (
            "manifest-no-store",
            Box::new(|d| {
                fs::copy(golden.join(MANIFEST_FILE), d.join(MANIFEST_FILE))
                    .map(drop)
                    .unwrap();
            }),
        ),
        ("manifest-and-store", Box::new(|d| copy_tree(&golden, d))),
    ];
    for (name, setup) in &states {
        let dd = root.join(format!("state-{name}"));
        fs::create_dir_all(&dd).unwrap();
        setup(&dd);
        fs::write(dd.join(IMPORT_PENDING_FILE), MARKER).unwrap();
        let before = tree(&dd);
        let r = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(&dd))).await;
        let Err(e) = r else {
            panic!("{name}: the server started on an unfinished import");
        };
        assert!(e.to_string().contains(IMPORT_PENDING_FILE), "{name}: {e}");
        let out = root.join(format!("{name}.rksnap"));
        for mode in [&["--from-checkpoint"][..], &crate::SAVE_FLAGS[..]] {
            let mut args = vec!["ctl", "snapshot", "save", s(&out), "--data-dir", s(&dd)];
            args.extend_from_slice(mode);
            let o = crate::cli(&args);
            assert_eq!(o.code, 4, "{name} {mode:?}: {} {}", o.stdout, o.stderr);
            assert!(
                o.stderr.contains(IMPORT_PENDING_FILE),
                "{name}: {}",
                o.stderr
            );
            assert!(!out.exists(), "{name}: no archive");
        }
        assert!(tree(&dd) == before, "{name}: nothing written");
        let (code, v, err) = import(&[s(&source), "--data-dir", s(&dd), "--force"]);
        if *name == "manifest-and-store" {
            // The store is placed: --force never replaces a store.
            assert_eq!(code, 4, "{name}: {v} {err}");
            assert!(tree(&dd) == before, "{name}: nothing changed");
            continue;
        }
        // The forced retry finishes the import.
        assert_eq!(code, 0, "{name}: {v} {err}");
        assert!(!dd.join(IMPORT_PENDING_FILE).exists(), "{name}");
        assert_eq!(
            fs::read(dd.join(MANIFEST_FILE)).unwrap(),
            fs::read(golden.join(MANIFEST_FILE)).unwrap(),
            "{name}"
        );
    }
    // A finished retry boots and serves the imported data.
    let dd = root.join("state-manifest-no-store");
    let server = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(&dd)))
        .await
        .unwrap_or_else(|e| panic!("the finished import failed to start: {e}"));
    let admin = RemoteClient::from_config(
        RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
            .unwrap()
            .with_wire_format(WirePreference::JsonOnly),
    )
    .unwrap();
    let (_f, cm) = admin
        .get_path(
            &RequestContext::default(),
            "/api/v1/namespaces/demo/configmaps/c1",
        )
        .await
        .unwrap();
    let cm: Value = serde_json::from_slice(&cm).unwrap();
    assert_eq!(cm["data"]["k"], "sentinel", "{cm}");
    server.shutdown().await.unwrap();
}

/// RC16FA-02-B: a source stored at the marker path, or linked from it, is never
/// truncated, followed or removed by a forced import (refused, nothing changed).
#[test]
fn a_source_at_the_marker_path_is_never_touched() {
    let root = test_dir("integrity-marker-path");
    let bytes = list(vec![ns_doc(), cm_doc("11", "v"), secret_doc()], json!({}));

    let dd = root.join("source-at-marker");
    fs::create_dir_all(&dd).unwrap();
    let src = write_fixture(&dd, IMPORT_PENDING_FILE, &bytes);
    let before = tree(&dd);
    let (code, v, err) = import(&[
        s(&src),
        "--data-dir",
        s(&dd),
        "--format",
        "bundle",
        "--force",
    ]);
    assert_eq!(code, 4, "{v} {err}");
    assert!(
        tree(&dd) == before,
        "the source is untouched and nothing was written"
    );
    assert_eq!(fs::read(&src).unwrap(), bytes);

    let dd = root.join("linked-marker");
    fs::create_dir_all(&dd).unwrap();
    let src = write_fixture(&root, "linked.json", &bytes);
    std::os::unix::fs::symlink(&src, dd.join(IMPORT_PENDING_FILE)).unwrap();
    let (code, v, err) = import(&[
        s(&src),
        "--data-dir",
        s(&dd),
        "--format",
        "bundle",
        "--force",
    ]);
    assert_eq!(code, 4, "{v} {err}");
    assert_eq!(fs::read(&src).unwrap(), bytes);
    assert!(
        fs::symlink_metadata(dd.join(IMPORT_PENDING_FILE))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_dir(&dd).unwrap().count(), 1);
}

/// RC16FA-02-E: the import's own source inside a `.rk-import-*` directory of the data
/// dir (a backup) is never removed: a forced import is refused with or without a
/// pending marker, and the source and the directory stay byte-identical.
#[test]
fn a_source_in_a_staging_named_directory_is_never_removed() {
    let root = test_dir("integrity-staging-named");
    let bytes = list(vec![ns_doc(), cm_doc("11", "v"), secret_doc()], json!({}));
    for with_marker in [false, true] {
        let dd = root.join(format!("dd-{with_marker}"));
        let backup = dd.join(".rk-import-backup");
        fs::create_dir_all(&backup).unwrap();
        let src = write_fixture(&backup, "source.json", &bytes);
        if with_marker {
            fs::write(dd.join(IMPORT_PENDING_FILE), MARKER).unwrap();
        }
        let before = tree(&dd);
        for force in [true, false] {
            let mut args = vec![s(&src), "--data-dir", s(&dd), "--format", "bundle"];
            if force {
                args.push("--force");
            }
            let (code, v, err) = import(&args);
            assert_eq!(code, 4, "{with_marker} {force}: {v} {err}");
            assert!(
                tree(&dd) == before,
                "{with_marker} {force}: nothing changed"
            );
        }
        assert_eq!(fs::read(&src).unwrap(), bytes);
    }
}

/// RC16FA-02-E: a forced retry never removes anything. The staging directory an
/// interrupted import's marker names, holding the retry's own SOURCE at
/// `store/wal/source.json`, a backup under `store/checkpoints/` and substituted
/// manifest bytes, stays byte for byte: a successful retry stages anew, finishes and
/// lists the leftover; a failing one (a rejected key: exit 6) changes nothing.
#[test]
fn a_forced_retry_keeps_the_interrupted_staging_dir_and_its_source() {
    let root = test_dir("integrity-staging-retry");
    let staging = ".rk-import-0123456789abcdef0123456789abcdef";
    let marker = format!(
        "rustkube migrate import-snapshot in progress (staging {staging}): re-run it with \
         --force to finish it; once store/ is in place --force refuses: move the directory \
         aside and import into a fresh --data-dir\n"
    );
    let good = list(vec![ns_doc(), cm_doc("11", "v"), secret_doc()], json!({}));
    let widget = json!({"apiVersion": "example.org/v1", "kind": "Widget",
        "metadata": {"name": "w", "namespace": "demo"}});
    let bad = list(vec![ns_doc(), widget], json!({}));
    let mut fails = Vec::new();
    for (label, bytes, want) in [("success", &good, 0), ("failure", &bad, 6)] {
        let dd = root.join(label);
        let store = dd.join(staging).join("store");
        fs::create_dir_all(store.join("checkpoints")).unwrap();
        fs::create_dir_all(store.join("wal")).unwrap();
        let src = write_fixture(&store.join("wal"), "source.json", bytes);
        fs::write(store.join("checkpoints").join("backup.chk"), b"backup").unwrap();
        fs::write(dd.join(staging).join(MANIFEST_FILE), b"substituted").unwrap();
        fs::write(dd.join(IMPORT_PENDING_FILE), &marker).unwrap();
        let kept = tree(&dd.join(staging));
        let before = tree(&dd);
        let args = [
            s(&src),
            "--data-dir",
            s(&dd),
            "--format",
            "bundle",
            "--force",
        ];
        let (code, v, err) = import(&args);
        if code != want {
            fails.push(format!("{label}: exit {want}: {code} {v} {err}"));
        }
        if tree(&dd.join(staging)) != kept || fs::read(&src).unwrap() != *bytes {
            fails.push(format!(
                "{label}: the staging dir and its source are untouched"
            ));
        }
        if want == 0 {
            let listed = v["leftover_staging"] == json!([dd.join(staging).display().to_string()]);
            let mut names: Vec<String> = fs::read_dir(&dd)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n != ".init.lock")
                .collect();
            names.sort();
            if !listed || names != [staging, MANIFEST_FILE, "store"] {
                fails.push(format!("{label}: finished, leftover listed: {names:?} {v}"));
            }
        } else if tree(&dd) != before {
            fails.push(format!("{label}: nothing changed"));
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

/// RC16FA-08-A: an import while a server initializing the data dir holds
/// `.init.lock` is refused with nothing published (the server, once it has the lock,
/// would re-check the restore gate; the import must not slip in under it).
#[test]
fn a_held_init_lock_refuses_the_import() {
    let root = test_dir("integrity-init-lock");
    let bytes = list(vec![ns_doc(), cm_doc("11", "v"), secret_doc()], json!({}));
    // A server initializing the (empty) data dir holds `.init.lock`.
    let dd = root.join("init-locked");
    fs::create_dir_all(&dd).unwrap();
    let held = fs::File::create(dd.join(".init.lock")).unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let src = write_fixture(&root, "plain.json", &bytes);
    let (code, v, err) = import(&[s(&src), "--data-dir", s(&dd), "--format", "bundle"]);
    assert_eq!(code, 4, "{v} {err}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains(".init.lock"),
        "{v}"
    );
    assert!(tree(&dd).is_empty(), "nothing published");
    drop(held);
    let (code, v, err) = import(&[s(&src), "--data-dir", s(&dd), "--format", "bundle"]);
    assert_eq!(code, 0, "{v} {err}");
}
