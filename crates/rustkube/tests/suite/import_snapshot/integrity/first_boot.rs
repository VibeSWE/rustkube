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
/// (nothing changes), and a forced re-import over a previous import replaces its store
/// and manifest together, keeping both.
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

    // Re-import over an import: store and manifest replaced together, both kept.
    let dd = root.join("reimport");
    let (code, first, _) = import(&[s(&p), "--data-dir", s(&dd), "--format", "bundle"]);
    assert_eq!(code, 0, "{first}");
    let m1 = fs::read(dd.join(MANIFEST_FILE)).unwrap();
    let (code, v, err) = force(&dd);
    assert_eq!(code, 0, "{v} {err}");
    let kept = v["replaced_manifest"].as_str().unwrap();
    assert_eq!(fs::read(kept).unwrap(), m1);
    assert!(Path::new(v["replaced_store"].as_str().unwrap()).is_dir());
    assert_eq!(
        fs::read(dd.join(MANIFEST_FILE)).unwrap(),
        m1,
        "deterministic"
    );
    assert!(!dd.join(IMPORT_PENDING_FILE).exists());
}

// ------------------------------------------------------------------------------------
// Verification only (migrate-integrity-proof workflow, never lands): cases 5-7 through
// the shipped release binaries. The imports run `RUSTKUBE_BIN` (see `import`), the
// first starts run `RUSTKUBE_SERVER_SINGLE_BIN server --single-node ...`.

/// Case 5 alone: a forced import over an HA-only data dir is refused, nothing changes.
#[test]
fn proof_forced_import_refuses_ha_only_layout() {
    let root = test_dir("proof-ha-only");
    let p = write_fixture(
        &root,
        "b.json",
        &list(vec![ns_doc(), cm_doc("11", "v"), secret_doc()], json!({})),
    );
    let dd = root.join("ha-only");
    fs::create_dir_all(dd.join("ha/wal")).unwrap();
    let before = tree(&dd);
    let (code, v, err) = import(&[s(&p), "--data-dir", s(&dd), "--format", "bundle", "--force"]);
    assert_eq!(code, 4, "ha-only: {v} {err}");
    assert_eq!(v["error"]["kind"], "refused", "ha-only: {v}");
    assert!(tree(&dd) == before, "ha-only: nothing changed");
}

/// The release binaries under test; both must be set (no in-process fallback).
fn release_server_bin() -> std::path::PathBuf {
    assert!(
        std::env::var_os("RUSTKUBE_BIN").is_some(),
        "RUSTKUBE_BIN (release rustkube for the import) must be set"
    );
    std::env::var_os("RUSTKUBE_SERVER_SINGLE_BIN")
        .map(std::path::PathBuf::from)
        .expect("RUSTKUBE_SERVER_SINGLE_BIN (release server binary) must be set")
}

#[derive(Debug)]
enum BootOutcome {
    Exited(std::process::ExitStatus),
    Ready(String),
    Timeout,
}

/// A spawned release server, killed on drop; stdout/stderr captured.
struct ReleaseBoot {
    child: std::process::Child,
    out: std::sync::Arc<std::sync::Mutex<String>>,
    err: std::sync::Arc<std::sync::Mutex<String>>,
}

impl ReleaseBoot {
    fn spawn(bin: &Path, dd: &Path, node: &str) -> Self {
        use std::io::{BufRead as _, BufReader, Read};
        use std::process::{Command, Stdio};
        use std::sync::{Arc, Mutex};
        fn drain(r: impl Read + Send + 'static, buf: Arc<Mutex<String>>) {
            drop(std::thread::spawn(move || {
                let mut r = BufReader::new(r);
                let mut line = String::new();
                loop {
                    line.clear();
                    match r.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Ok(mut b) = buf.lock() {
                                if b.len() < 256 * 1024 {
                                    b.push_str(&line);
                                }
                            }
                        }
                    }
                }
            }));
        }
        let mut child = Command::new(bin)
            .args([
                "server",
                "--single-node",
                "--fake-runtime",
                "--no-metrics",
                "--no-proxy",
                "--bind-addr=127.0.0.1:0",
                "--advertise-host=127.0.0.1",
                "--wal-fdatasync",
                "--allow-volatile-wal",
            ])
            .arg(format!("--node-name={node}"))
            .arg(format!("--data-dir={}", dd.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", bin.display()));
        let out = Arc::new(Mutex::new(String::new()));
        let err = Arc::new(Mutex::new(String::new()));
        drain(child.stdout.take().unwrap(), Arc::clone(&out));
        drain(child.stderr.take().unwrap(), Arc::clone(&err));
        Self { child, out, err }
    }

    fn banner(&self) -> Option<String> {
        self.out
            .lock()
            .unwrap()
            .lines()
            .find(|l| l.contains(" api=https://"))
            .map(str::to_owned)
    }

    /// Waits until the server prints its ready banner, exits, or `secs` pass.
    fn wait(&mut self, secs: u64) -> BootOutcome {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        loop {
            if let Some(b) = self.banner() {
                return BootOutcome::Ready(b);
            }
            if let Some(st) = self.child.try_wait().unwrap() {
                std::thread::sleep(std::time::Duration::from_millis(300));
                if let Some(b) = self.banner() {
                    return BootOutcome::Ready(b);
                }
                return BootOutcome::Exited(st);
            }
            if std::time::Instant::now() >= deadline {
                return BootOutcome::Timeout;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    fn logs(&self) -> String {
        format!(
            "stdout:\n{}\nstderr:\n{}",
            self.out.lock().unwrap(),
            self.err.lock().unwrap()
        )
    }
}

impl Drop for ReleaseBoot {
    fn drop(&mut self) {
        let _ignored = self.child.kill();
        let _ignored = self.child.wait();
    }
}

/// Cases 6: the first release-binary start of an import whose index-1 checkpoint was
/// `removed`, `truncated` or `replaced` (another import's checkpoint) must exit
/// non-zero without serving, and leave the data dir byte-identical.
fn first_boot_release_binary_refuses(name: &str) {
    let bin = release_server_bin();
    let root = test_dir(&format!("proof-rb-{name}"));
    let golden = import_fixture(&root, "golden", "sentinel");
    let other = import_fixture(&root, "other", "different");
    assert_ne!(
        fs::read(checkpoint(&golden)).unwrap(),
        fs::read(checkpoint(&other)).unwrap()
    );
    let dd = root.join(format!("boot-{name}"));
    copy_tree(&golden, &dd);
    match name {
        "removed" => fs::remove_file(checkpoint(&dd)).unwrap(),
        "truncated" => {
            let b = fs::read(checkpoint(&dd)).unwrap();
            fs::write(checkpoint(&dd), &b[..b.len() / 2]).unwrap();
        }
        "replaced" => {
            fs::copy(checkpoint(&other), checkpoint(&dd)).unwrap();
        }
        other => panic!("unknown case {other}"),
    }
    let before = tree(&dd);
    let mut boot = ReleaseBoot::spawn(&bin, &dd, &format!("mip-{name}"));
    let outcome = boot.wait(90);
    let logs = boot.logs();
    println!("{name}: first start outcome {outcome:?}\n{logs}");
    match outcome {
        BootOutcome::Exited(st) => {
            assert!(!st.success(), "{name}: the refused start exited 0\n{logs}");
        }
        BootOutcome::Ready(b) => {
            panic!("{name}: the release server started on damaged import media: {b}")
        }
        BootOutcome::Timeout => panic!("{name}: neither refused nor ready in 90s\n{logs}"),
    }
    assert!(
        !logs.contains(" api=https://"),
        "{name}: a refused start never serves\n{logs}"
    );
    drop(boot);
    let after = tree(&dd);
    let changed: Vec<&String> = before
        .keys()
        .chain(after.keys())
        .filter(|k| before.get(*k) != after.get(*k))
        .collect();
    assert!(
        changed.is_empty(),
        "{name}: a refused start wrote nothing; changed paths: {changed:?}"
    );
}

#[test]
fn first_boot_release_binary_refuses_removed_checkpoint() {
    first_boot_release_binary_refuses("removed");
}

#[test]
fn first_boot_release_binary_refuses_truncated_checkpoint() {
    first_boot_release_binary_refuses("truncated");
}

#[test]
fn first_boot_release_binary_refuses_replaced_checkpoint() {
    first_boot_release_binary_refuses("replaced");
}

/// Case 7 (control): the release server's first start on a pristine copy of the import
/// serves the imported ConfigMap (sentinel data) and Secret to the admin kubeconfig.
#[test]
fn first_boot_release_binary_serves_intact_import() {
    use rk_client_api::RequestContext;
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};

    let bin = release_server_bin();
    let root = test_dir("proof-rb-intact");
    let golden = import_fixture(&root, "golden", "sentinel");
    let dd = root.join("boot-intact");
    copy_tree(&golden, &dd);
    let mut boot = ReleaseBoot::spawn(&bin, &dd, "mip-intact");
    let banner = match boot.wait(120) {
        BootOutcome::Ready(b) => b,
        o => panic!("intact import did not start ({o:?})\n{}", boot.logs()),
    };
    println!("intact banner: {banner}");
    let api = banner
        .split_whitespace()
        .find_map(|t| t.strip_prefix("api=https://"))
        .unwrap()
        .to_owned();
    // Point the admin kubeconfig at the address the banner reports.
    let kc = fs::read_to_string(dd.join("admin.kubeconfig")).unwrap();
    let kc: String = kc
        .lines()
        .map(|l| {
            let t = l.trim_start();
            if t.starts_with("server: ") {
                format!("{}server: https://{api}\n", &l[..l.len() - t.len()])
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    let kc_path = root.join("intact.kubeconfig");
    fs::write(&kc_path, kc).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let admin = RemoteClient::from_config(
            RemoteClientConfig::from_kubeconfig_file(&kc_path)
                .unwrap()
                .with_wire_format(WirePreference::JsonOnly),
        )
        .unwrap();
        let ctx = RequestContext::default();
        let (_f, cm) = admin
            .get_path(&ctx, "/api/v1/namespaces/demo/configmaps/c1")
            .await
            .unwrap_or_else(|e| panic!("GET configmap c1: {e}\n{}", boot.logs()));
        let cm: Value = serde_json::from_slice(&cm).unwrap();
        assert_eq!(cm["data"]["k"], "sentinel", "{cm}");
        assert_eq!(
            cm["metadata"]["uid"],
            "d0000000-0000-4000-8000-000000000002"
        );
        let (_f, sec) = admin
            .get_path(&ctx, "/api/v1/namespaces/demo/secrets/s1")
            .await
            .unwrap_or_else(|e| panic!("GET secret s1: {e}\n{}", boot.logs()));
        let sec: Value = serde_json::from_slice(&sec).unwrap();
        assert_eq!(sec["data"]["pw"], "c2VudGluZWw=", "{sec}");
        println!("INTACT served configmap c1 + secret s1");
    });
}
