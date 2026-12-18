//! Integration tests for `rustkube migrate preflight` using strictly synthetic,
//! disposable fixtures under `CARGO_TARGET_TMPDIR`. Never reads live host paths,
//! live clusters, real backups, or real credentials.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::SystemTime;

use serde_json::{Value, json};

use super::{Gated as _, SAVE_FLAGS, cli, s, source, test_dir};

fn write_bundle(path: &Path, items: Vec<Value>) {
    let list = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": Value::Array(items),
    });
    fs::write(path, serde_json::to_vec_pretty(&list).unwrap()).unwrap();
}

fn make_exec(path: &Path) {
    fs::write(path, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn make_default_cni_bins(bin_dir: &Path) {
    fs::create_dir_all(bin_dir).unwrap();
    for p in ["ptp", "host-local", "portmap"] {
        make_exec(&bin_dir.join(p));
    }
}

fn parse_json(stdout: &str) -> Value {
    assert_eq!(
        stdout.lines().count(),
        1,
        "expected exactly one JSON line on stdout, got:\n{stdout}"
    );
    serde_json::from_str(stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"))
}

fn find_check<'a>(v: &'a Value, id: &str) -> &'a Value {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("missing check `{id}` in:\n{v}"))
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, (bool, bool, u64, Option<SystemTime>, u32)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            continue;
        };
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::MetadataExt as _;
            meta.mode()
        };
        #[cfg(not(unix))]
        let mode = 0;
        let rel = cur.strip_prefix(root).unwrap().to_path_buf();
        let is_symlink = meta.file_type().is_symlink();
        let is_dir = meta.is_dir();
        out.insert(
            rel,
            (is_dir, is_symlink, meta.len(), meta.modified().ok(), mode),
        );
        if is_dir && !is_symlink {
            for entry in fs::read_dir(&cur).unwrap().flatten() {
                stack.push(entry.path());
            }
        }
    }
    out
}

fn sample_cm(name: &str, uid: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": name, "namespace": "default", "uid": uid },
        "data": { "k": "v" }
    })
}

fn sample_local_path_pv(
    name: &str,
    uid: &str,
    path: &str,
    reclaim: &str,
    node: Option<&str>,
    handoff: bool,
) -> Value {
    let mut anns = serde_json::Map::new();
    anns.insert(
        "pv.kubernetes.io/provisioned-by".to_owned(),
        json!("rancher.io/local-path"),
    );
    if handoff {
        anns.insert(
            "local.csi.rustkube.io/ownership-handoff".to_owned(),
            json!("true"),
        );
    }
    let mut spec = json!({
        "capacity": { "storage": "1Gi" },
        "accessModes": ["ReadWriteOnce"],
        "persistentVolumeReclaimPolicy": reclaim,
        "storageClassName": "local-path",
        "hostPath": { "path": path, "type": "DirectoryOrCreate" },
    });
    if let Some(n) = node {
        spec["nodeAffinity"] = json!({
            "required": {
                "nodeSelectorTerms": [{
                    "matchExpressions": [{
                        "key": "kubernetes.io/hostname",
                        "operator": "In",
                        "values": [n]
                    }]
                }]
            }
        });
    }
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolume",
        "metadata": {
            "name": name,
            "uid": uid,
            "annotations": Value::Object(anns),
        },
        "spec": spec,
    })
}

fn spawn_single_http_server(
    response: &'static [u8],
) -> (u16, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            hits_c.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            drop(stream.read(&mut buf));
            drop(stream.write_all(response));
            drop(stream.flush());
        }
    });
    (port, hits, handle)
}

#[test]
fn clean_cutover_deterministic_and_strictly_read_only() {
    let root = test_dir("preflight-clean");
    let snap = root.join("source.json");
    write_bundle(
        &snap,
        vec![
            sample_cm("app-cfg", "uid-cm-1"),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": { "name": "web", "namespace": "default", "uid": "uid-dep-1" },
                "spec": {
                    "replicas": 1,
                    "selector": { "matchLabels": { "app": "web" } },
                    "template": {
                        "metadata": { "labels": { "app": "web" } },
                        "spec": {
                            "containers": [{ "name": "web", "image": "nginx:1.25" }]
                        }
                    }
                }
            }),
        ],
    );
    let (src_dir, _) = source(&root);
    let backup = root.join("backup.rksnap");
    let mut save_args = vec![
        "ctl",
        "snapshot",
        "save",
        s(&backup),
        "--data-dir",
        s(&src_dir),
    ];
    save_args.extend(SAVE_FLAGS);
    assert_eq!(cli(&save_args).code, 0);

    let net_d = root.join("net.d");
    fs::create_dir_all(&net_d).unwrap();
    let bin_dir = root.join("cni-bin");
    make_default_cni_bins(&bin_dir);
    let reg_cfg = root.join("registries.yaml");
    fs::write(&reg_cfg, b"# empty registries\n").unwrap();
    let tok = root.join("token");
    fs::write(&tok, b"TOKEN_FILE_CANARY_9911").unwrap();
    let tls = root.join("tls-backup");
    fs::create_dir_all(&tls).unwrap();
    fs::write(tls.join("ca.crt"), b"TLS_CANARY_9922").unwrap();
    let enc = root.join("enc.json");
    fs::write(&enc, b"{\"secret\":\"ENC_CANARY_9933\"}").unwrap();
    let data_dir = root.join("fresh-data-dir");

    let before = snapshot_tree(&root);
    let args = [
        "migrate",
        "preflight",
        s(&snap),
        "--data-dir",
        s(&data_dir),
        "--node-name",
        "node-1",
        "--cni-conf-dir",
        s(&net_d),
        "--cni-bin-dir",
        s(&bin_dir),
        "--registries-config",
        s(&reg_cfg),
        "--backup-snapshot",
        s(&backup),
        "--k3s-token-file",
        s(&tok),
        "--k3s-tls-backup",
        s(&tls),
        "--k3s-encryption-config",
        s(&enc),
        "-o",
        "json",
    ];
    let o1 = cli(&args);
    let o2 = cli(&args);
    assert_eq!(o1.code, 0, "stdout={} stderr={}", o1.stdout, o1.stderr);
    assert!(o1.stderr.is_empty());
    assert_eq!(o1.stdout, o2.stdout, "JSON output must be deterministic");
    assert!(!data_dir.exists(), "preflight must never create --data-dir");

    let after = snapshot_tree(&root);
    assert_eq!(before, after, "preflight must not mutate any fixture files");

    let v = parse_json(&o1.stdout);
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["ok"], true);
    assert_eq!(v["command"], "preflight");
    assert_eq!(v["counts"]["block"], 0);
    assert_eq!(v["counts"]["warn"], 0);
    assert_eq!(v["restore_verified"], false);
    assert_eq!(find_check(&v, "cni.config")["status"], "pass");
    assert_eq!(find_check(&v, "cni.plugins")["status"], "pass");
    assert_eq!(find_check(&v, "backup.control_plane")["status"], "pass");
    assert_eq!(
        find_check(&v, "backup.control_plane")["details"]["restore_verified"],
        false
    );
    assert_eq!(
        find_check(&v, "backup.restore_prerequisites")["status"],
        "pass"
    );
    assert_eq!(
        find_check(&v, "backup.offline_evidence")["status"],
        "unverified"
    );
    assert_eq!(
        find_check(&v, "target.host_preflight")["status"],
        "unverified"
    );
    let k3s_rt = find_check(&v, "target.k3s_runtime");
    assert_eq!(k3s_rt["status"], "unverified");
    assert_eq!(k3s_rt["details"]["checked"], false);
    assert_eq!(k3s_rt["details"]["fencing_verified"], false);
    assert_eq!(k3s_rt["details"]["visibility_only"], true);
    assert!(!v["offline_limits"].as_array().unwrap().is_empty());

    // Text output is also deterministic and contains no prerequisite file canaries.
    let mut text_args = args.to_vec();
    text_args.truncate(text_args.len() - 2);
    let t1 = cli(&text_args);
    let t2 = cli(&text_args);
    assert_eq!(t1.code, 0);
    assert_eq!(t1.stdout, t2.stdout, "text output must be deterministic");
    for canary in [
        "TOKEN_FILE_CANARY_9911",
        "TLS_CANARY_9922",
        "ENC_CANARY_9933",
    ] {
        assert!(!o1.stdout.contains(canary));
        assert!(!t1.stdout.contains(canary));
    }
}

#[test]
fn missing_inputs_usage_errors_redaction_and_real_binary_exit_codes() {
    let root = test_dir("preflight-usage");
    // 1. No source or optional flags: all input checks unverified, exit 0.
    let o = cli(&["migrate", "preflight", "-o", "json"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = parse_json(&o.stdout);
    assert_eq!(v["ok"], true);
    assert_eq!(v["verdict"], "unverified");
    assert_eq!(v["all_inputs_verified"], false);
    for id in [
        "snapshot.source",
        "snapshot.plan",
        "target.data_dir",
        "target.k3s_runtime",
        "cni.config",
        "cni.plugins",
        "pv.adoption_guard",
        "workloads.kernel_interface_mounts",
        "backup.control_plane",
        "backup.offline_evidence",
    ] {
        assert_eq!(find_check(&v, id)["status"], "unverified", "{id}");
    }

    // 2. Non-existent source blocks (exit 6), but CNI check still runs.
    let net_d = root.join("net.d");
    fs::create_dir_all(&net_d).unwrap();
    let o = cli(&[
        "migrate",
        "preflight",
        s(&root.join("missing.db")),
        "--cni-conf-dir",
        s(&net_d),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6, "{}", o.stdout);
    let v = parse_json(&o.stdout);
    assert_eq!(v["ok"], false);
    assert_eq!(find_check(&v, "snapshot.source")["status"], "block");
    assert_eq!(find_check(&v, "snapshot.plan")["status"], "unverified");
    assert_eq!(find_check(&v, "cni.config")["status"], "pass");

    // 3. Corrupt source blocks (exit 6).
    let junk = root.join("junk.db");
    fs::write(&junk, b"not a snapshot").unwrap();
    let o = cli(&["migrate", "preflight", s(&junk), "-o", "json"]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "snapshot.source")["status"],
        "block"
    );

    // 4. Usage errors return exit 2, single JSON line, empty stderr, redacted secrets.
    for bad in [
        &["migrate", "preflight", "--bogus", "-o", "json"][..],
        &[
            "migrate",
            "preflight",
            "--data-dir",
            "--force",
            "-o",
            "json",
        ],
        &["migrate", "preflight", "--format", "bogus", "-o", "json"],
        &[
            "migrate",
            "preflight",
            "--network-policy",
            "bogus",
            "-o",
            "json",
        ],
        &[
            "migrate",
            "preflight",
            "--pv-backup",
            "no-equals",
            "-o",
            "json",
        ],
        &["migrate", "preflight", "--pv-backup", "a=", "-o", "json"],
        &[
            "migrate",
            "preflight",
            "--pv-backup",
            "a=/x",
            "--pv-backup",
            "a=/y",
            "-o",
            "json",
        ],
        &[
            "migrate",
            "preflight",
            "--probe-registry",
            "example.com:5000",
            "-o",
            "json",
        ],
        &[
            "migrate",
            "preflight",
            "--probe-registry",
            "169.254.169.254:80",
            "-o",
            "json",
        ],
        &[
            "migrate",
            "preflight",
            "--probe-registry",
            "https://127.0.0.1:5000",
            "-o",
            "json",
        ],
        &[
            "migrate",
            "preflight",
            "--probe-registry",
            "http://u:CANARY_PROBE_PW@127.0.0.1:5000",
            "-o",
            "json",
        ],
        &[
            "migrate",
            "preflight",
            "--insecure-registry",
            "http://u:CANARY_INSEC_PW@127.0.0.1:5000",
            "-o",
            "json",
        ],
        &["migrate", "preflight", "a", "b", "-o", "json"],
    ] {
        let o = cli(bad);
        assert_eq!(o.code, 2, "{bad:?}: {} {}", o.stdout, o.stderr);
        assert!(o.stderr.is_empty(), "{bad:?}: {}", o.stderr);
        let v = parse_json(&o.stdout);
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["kind"], "usage");
        assert!(
            !o.stdout.contains("CANARY_PROBE_PW"),
            "{bad:?}: {}",
            o.stdout
        );
        assert!(
            !o.stdout.contains("CANARY_INSEC_PW"),
            "{bad:?}: {}",
            o.stdout
        );
    }

    // 5. Help texts mention preflight.
    for h in [
        &["--help"][..],
        &["migrate", "--help"],
        &["migrate", "preflight", "--help"],
    ] {
        let o = cli(h);
        assert_eq!(o.code, 0, "{h:?}");
        assert!(o.stdout.contains("preflight"), "{h:?}: {}", o.stdout);
    }

    // 6. Real binary exit codes (0, 2, 6).
    let bin = env!("CARGO_BIN_EXE_rustkube");
    assert_eq!(
        Command::new(bin)
            .args(["migrate", "preflight"])
            .gated_output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        Command::new(bin)
            .args(["migrate", "preflight", "--bogus"])
            .gated_output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        Command::new(bin)
            .args(["migrate", "preflight", s(&root.join("missing.db"))])
            .gated_output()
            .unwrap()
            .status
            .code(),
        Some(6)
    );
}

#[test]
fn cni_plugins_and_conflicting_configs() {
    let root = test_dir("preflight-cni");
    let net_d = root.join("net.d");
    let bin_dir = root.join("bin");
    fs::create_dir_all(&net_d).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    // Missing plugins for default CNI -> block.
    make_exec(&bin_dir.join("ptp"));
    make_exec(&bin_dir.join("host-local"));
    let o = cli(&[
        "migrate",
        "preflight",
        "--cni-conf-dir",
        s(&net_d),
        "--cni-bin-dir",
        s(&bin_dir),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "cni.plugins")["status"],
        "block"
    );

    // Non-executable portmap -> block.
    fs::write(bin_dir.join("portmap"), b"not exec").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(bin_dir.join("portmap"), fs::Permissions::from_mode(0o644)).unwrap();
    }
    let o = cli(&[
        "migrate",
        "preflight",
        "--cni-conf-dir",
        s(&net_d),
        "--cni-bin-dir",
        s(&bin_dir),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "cni.plugins")["status"],
        "block"
    );
    make_exec(&bin_dir.join("portmap"));

    // Podman + loopback only -> ignored, default CNI used (pass).
    fs::write(
        net_d.join("87-podman-bridge.conflist"),
        r#"{"cniVersion":"1.0.0","name":"podman","plugins":[{"type":"bridge","bridge":"cni-podman0"}]}"#,
    )
    .unwrap();
    fs::write(
        net_d.join("200-loopback.conf"),
        r#"{"cniVersion":"1.0.0","name":"lo","type":"loopback"}"#,
    )
    .unwrap();
    let o = cli(&[
        "migrate",
        "preflight",
        "--cni-conf-dir",
        s(&net_d),
        "--cni-bin-dir",
        s(&bin_dir),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = parse_json(&o.stdout);
    assert_eq!(find_check(&v, "cni.config")["status"], "pass");
    assert_eq!(find_check(&v, "cni.plugins")["status"], "pass");

    // Leftover K3s flannel + missing flannel/bridge plugins -> warn config, block plugins.
    fs::write(
        net_d.join("10-flannel.conflist"),
        r#"{"cniVersion":"1.0.0","name":"cbr0","plugins":[{"type":"flannel"},{"type":"portmap"}]}"#,
    )
    .unwrap();
    fs::write(
        net_d.join("20-calico.conflist"),
        r#"{"cniVersion":"1.0.0","name":"k8s-pod-network","plugins":[{"type":"calico"}]}"#,
    )
    .unwrap();
    let o = cli(&[
        "migrate",
        "preflight",
        "--cni-conf-dir",
        s(&net_d),
        "--cni-bin-dir",
        s(&bin_dir),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    let v = parse_json(&o.stdout);
    let cfg = find_check(&v, "cni.config");
    assert_eq!(cfg["status"], "warn");
    assert_eq!(cfg["details"]["k3s_flannel_detected"], true);
    assert_eq!(
        cfg["details"]["shadowed_files"],
        json!(["20-calico.conflist"])
    );
    assert_eq!(find_check(&v, "cni.plugins")["status"], "block");

    // Install flannel + bridge -> plugins pass.
    make_exec(&bin_dir.join("flannel"));
    make_exec(&bin_dir.join("bridge"));
    let o = cli(&[
        "migrate",
        "preflight",
        "--cni-conf-dir",
        s(&net_d),
        "--cni-bin-dir",
        s(&bin_dir),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{}", o.stdout);

    // Loopback sorting BEFORE flannel -> block (kubelet picks loopback!).
    fs::write(
        net_d.join("05-loopback.conf"),
        r#"{"cniVersion":"1.0.0","name":"lo","type":"loopback"}"#,
    )
    .unwrap();
    let o = cli(&[
        "migrate",
        "preflight",
        "--cni-conf-dir",
        s(&net_d),
        "--cni-bin-dir",
        s(&bin_dir),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "cni.config")["status"],
        "block"
    );
    fs::remove_file(net_d.join("05-loopback.conf")).unwrap();

    // Corrupt config sorting before valid config -> warn.
    fs::write(net_d.join("01-corrupt.conf"), b"{not json").unwrap();
    let o = cli(&[
        "migrate",
        "preflight",
        "--cni-conf-dir",
        s(&net_d),
        "--cni-bin-dir",
        s(&bin_dir),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0);
    let v = parse_json(&o.stdout);
    let cfg = find_check(&v, "cni.config");
    assert_eq!(cfg["status"], "warn");
    assert!(cfg["details"]["strict_first_file_error"].is_string());

    // Empty dir with --no-default-cni -> block.
    let empty = root.join("empty-net.d");
    fs::create_dir_all(&empty).unwrap();
    let o = cli(&[
        "migrate",
        "preflight",
        "--cni-conf-dir",
        s(&empty),
        "--no-default-cni",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "cni.config")["status"],
        "block"
    );
}

#[test]
fn registry_dependencies_no_auto_probe_and_explicit_probe() {
    let root = test_dir("preflight-registry");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let unused_port = listener.local_addr().unwrap().port();

    let snap = root.join("snap.json");
    write_bundle(
        &snap,
        vec![json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1", "namespace": "default", "uid": "uid-p1" },
            "spec": {
                "containers": [
                    { "name": "a", "image": format!("127.0.0.1:{unused_port}/app:v1") },
                    { "name": "b", "image": "registry.local:5000/svc:v2" }
                ]
            }
        })],
    );
    let reg_cfg = root.join("registries.yaml");
    fs::write(
        &reg_cfg,
        "\
mirrors:
  docker.io:
    endpoint:
      - \"https://user:REG_CANARY_EP_PW@mirror.local:5000?token=REG_CANARY_EP_TOK\"
configs:
  \"registry.local:5000\":
    auth:
      username: \"alice\"
      password: \"REG_CANARY_AUTH_PW\"
      identitytoken: \"REG_CANARY_IDTOK\"
",
    )
    .unwrap();

    // Without --probe-registry: MUST NOT connect to the listener.
    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--registries-config",
        s(&reg_cfg),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(
        listener.accept().is_err(),
        "preflight must never auto-probe registries from snapshot or registries.yaml"
    );
    let v = parse_json(&o.stdout);
    assert_eq!(find_check(&v, "registry.dependencies")["status"], "warn");
    assert_eq!(
        find_check(&v, "registry.availability")["status"],
        "unverified"
    );
    assert_eq!(
        find_check(&v, "registry.dependencies")["details"]["registries_config"]["configs"]["registry.local:5000"]
            ["has_auth"],
        true
    );
    for canary in [
        "REG_CANARY_EP_PW",
        "REG_CANARY_EP_TOK",
        "REG_CANARY_AUTH_PW",
        "REG_CANARY_IDTOK",
    ] {
        assert!(!o.stdout.contains(canary), "leaked {canary}: {}", o.stdout);
    }

    // Explicit --probe-registry returning 200 OK.
    let (p200, hits200, h200) =
        spawn_single_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    let o = cli(&[
        "migrate",
        "preflight",
        "--probe-registry",
        &format!("127.0.0.1:{p200}"),
        "-o",
        "json",
    ]);
    h200.join().unwrap();
    assert_eq!(hits200.load(Ordering::SeqCst), 1);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = parse_json(&o.stdout);
    let avail = find_check(&v, "registry.availability");
    assert_eq!(avail["status"], "pass");
    assert_eq!(avail["details"]["explicit_probes"][0]["http_status"], 200);

    // Explicit --probe-registry returning 401 with secret header/body -> reachable, auth_required, no leak.
    let (p401, hits401, h401) = spawn_single_http_server(
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"x\",token=\"HDR_CANARY\"\r\n\r\nBODY_CANARY",
    );
    let o = cli(&[
        "migrate",
        "preflight",
        "--probe-registry",
        &format!("http://127.0.0.1:{p401}"),
        "-o",
        "json",
    ]);
    h401.join().unwrap();
    assert_eq!(hits401.load(Ordering::SeqCst), 1);
    assert_eq!(o.code, 0);
    assert!(!o.stdout.contains("HDR_CANARY"));
    assert!(!o.stdout.contains("BODY_CANARY"));
    let v = parse_json(&o.stdout);
    let avail = find_check(&v, "registry.availability");
    assert_eq!(
        avail["details"]["explicit_probes"][0]["auth_required"],
        true
    );

    // Explicit --probe-registry returning 500 -> block.
    let (p500, _, h500) = spawn_single_http_server(b"HTTP/1.1 500 Internal Server Error\r\n\r\n");
    let o = cli(&[
        "migrate",
        "preflight",
        "--probe-registry",
        &format!("127.0.0.1:{p500}"),
        "-o",
        "json",
    ]);
    h500.join().unwrap();
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "registry.availability")["status"],
        "block"
    );
}

#[test]
fn pv_adoption_affinity_paths_and_ownership_handoff_fencing() {
    let root = test_dir("preflight-pv");
    let k3s_root = root.join("k3s-storage");
    fs::create_dir_all(&k3s_root).unwrap();
    let pv_dir = k3s_root.join("pvc-1_default_data");
    let snap = root.join("snap.json");

    // 1. Delete reclaim policy -> block.
    write_bundle(
        &snap,
        vec![sample_local_path_pv(
            "pvc-1",
            "uid-pv-1",
            s(&pv_dir),
            "Delete",
            Some("node-1"),
            false,
        )],
    );
    let o = cli(&["migrate", "preflight", s(&snap), "-o", "json"]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "pv.adoption_guard")["status"],
        "block"
    );

    // 2. Retain, missing node affinity -> block.
    write_bundle(
        &snap,
        vec![sample_local_path_pv(
            "pvc-1",
            "uid-pv-1",
            s(&pv_dir),
            "Retain",
            None,
            false,
        )],
    );
    let o = cli(&["migrate", "preflight", s(&snap), "-o", "json"]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "pv.node_affinity")["status"],
        "block"
    );

    // 3. Retain, valid affinity, without --adopt-k3s-local-path -> block;
    //    without --old-writers-stopped -> unverified, NO `kubectl annotate pv` advice.
    write_bundle(
        &snap,
        vec![sample_local_path_pv(
            "pvc-1",
            "uid-pv-1",
            s(&pv_dir),
            "Retain",
            Some("node-1"),
            false,
        )],
    );
    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--k3s-storage-root",
        s(&k3s_root),
        "--node-name",
        "node-1",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    let v = parse_json(&o.stdout);
    assert_eq!(find_check(&v, "pv.adoption_opt_in")["status"], "block");
    assert_eq!(find_check(&v, "pv.paths")["status"], "block");
    let ho = find_check(&v, "pv.ownership_handoff");
    assert_eq!(ho["status"], "unverified");
    assert!(
        !ho["remediation"]
            .as_str()
            .unwrap()
            .contains("kubectl annotate"),
        "must NOT advise annotating ownership-handoff before old writers are stopped: {ho}"
    );

    // 4. Symlink PV directory -> block.
    #[cfg(unix)]
    {
        let decoy = root.join("decoy");
        fs::create_dir_all(&decoy).unwrap();
        std::os::unix::fs::symlink(&decoy, &pv_dir).unwrap();
        let o = cli(&[
            "migrate",
            "preflight",
            s(&snap),
            "--k3s-storage-root",
            s(&k3s_root),
            "--adopt-k3s-local-path",
            "--node-name",
            "node-1",
            "-o",
            "json",
        ]);
        assert_eq!(o.code, 6);
        assert_eq!(
            find_check(&parse_json(&o.stdout), "pv.paths")["status"],
            "block"
        );
        fs::remove_file(&pv_dir).unwrap();
    }

    // 5. Real PV directory + --adopt-k3s-local-path + --old-writers-stopped -> paths pass, handoff advises annotate.
    fs::create_dir_all(&pv_dir).unwrap();
    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--k3s-storage-root",
        s(&k3s_root),
        "--adopt-k3s-local-path",
        "--old-writers-stopped",
        "--node-name",
        "node-1",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = parse_json(&o.stdout);
    assert_eq!(find_check(&v, "pv.paths")["status"], "pass");
    assert_eq!(find_check(&v, "pv.adoption_opt_in")["status"], "pass");
    let ho = find_check(&v, "pv.ownership_handoff");
    assert_eq!(ho["status"], "warn");
    assert!(
        ho["remediation"]
            .as_str()
            .unwrap()
            .contains("kubectl annotate pv pvc-1 local.csi.rustkube.io/ownership-handoff=true")
    );

    // 6. Already annotated ownership-handoff=true WITHOUT --old-writers-stopped -> block!
    write_bundle(
        &snap,
        vec![sample_local_path_pv(
            "pvc-1",
            "uid-pv-1",
            s(&pv_dir),
            "Retain",
            Some("node-1"),
            true,
        )],
    );
    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--k3s-storage-root",
        s(&k3s_root),
        "--adopt-k3s-local-path",
        "--node-name",
        "node-1",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "pv.ownership_handoff")["status"],
        "block"
    );

    // 7. --no-local-csi with local-path PV -> block.
    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--no-local-csi",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "pv.adoption_opt_in")["status"],
        "block"
    );
}

#[test]
fn host_path_helm_charts_and_duplicate_provisioner() {
    let root = test_dir("preflight-workloads");
    let snap = root.join("snap.json");
    write_bundle(
        &snap,
        vec![
            json!({
                "apiVersion": "apps/v1",
                "kind": "DaemonSet",
                "metadata": { "name": "agent", "namespace": "kube-system", "uid": "uid-ds-1" },
                "spec": {
                    "selector": { "matchLabels": { "app": "agent" } },
                    "template": {
                        "metadata": { "labels": { "app": "agent" } },
                        "spec": {
                            "containers": [{
                                "name": "c",
                                "image": "nginx:1.25",
                                "volumeMounts": [
                                    { "name": "sock", "mountPath": "/run/c.sock", "readOnly": true },
                                    { "name": "logs", "mountPath": "/var/log/app", "readOnly": false }
                                ]
                            }],
                            "volumes": [
                                { "name": "sock", "hostPath": { "path": "/run/k3s/containerd/containerd.sock", "type": "Socket" } },
                                { "name": "logs", "hostPath": { "path": "/var/log/app", "type": "DirectoryOrCreate" } }
                            ]
                        }
                    }
                }
            }),
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {
                    "name": "helmcharts.helm.cattle.io",
                    "uid": "f0000000-0000-4000-8000-000000000099",
                    "generation": 1,
                    "creationTimestamp": "2026-01-02T03:04:05Z"
                },
                "spec": {
                    "group": "helm.cattle.io",
                    "scope": "Namespaced",
                    "names": { "plural": "helmcharts", "singular": "helmchart", "kind": "HelmChart", "listKind": "HelmChartList" },
                    "conversion": { "strategy": "None" },
                    "versions": [{
                        "name": "v1",
                        "served": true,
                        "storage": true,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "properties": {
                                    "spec": {
                                        "type": "object",
                                        "properties": {
                                            "chart": { "type": "string" },
                                            "version": { "type": "string" },
                                            "repo": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        }
                    }]
                },
                "status": {
                    "acceptedNames": { "plural": "helmcharts", "singular": "helmchart", "kind": "HelmChart", "listKind": "HelmChartList" },
                    "storedVersions": ["v1"]
                }
            }),
            json!({
                "apiVersion": "helm.cattle.io/v1",
                "kind": "HelmChart",
                "metadata": { "name": "traefik", "namespace": "kube-system", "uid": "uid-hc-1" },
                "spec": {
                    "chart": "traefik",
                    "version": "1.0.0",
                    "repo": "https://u:HELM_CANARY_PW@charts.example.com?k=HELM_CANARY_TOK"
                }
            }),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": { "name": "local-path-provisioner", "namespace": "kube-system", "uid": "uid-lpp" },
                "spec": {
                    "replicas": 1,
                    "selector": { "matchLabels": { "app": "local-path-provisioner" } },
                    "template": {
                        "metadata": { "labels": { "app": "local-path-provisioner" } },
                        "spec": {
                            "containers": [{ "name": "lpp", "image": "rancher/local-path-provisioner:v0.0.28" }]
                        }
                    }
                }
            }),
        ],
    );

    let o = cli(&["migrate", "preflight", s(&snap), "-o", "json"]);
    assert_eq!(o.code, 6, "{}", o.stdout);
    assert!(!o.stdout.contains("HELM_CANARY_PW"));
    assert!(!o.stdout.contains("HELM_CANARY_TOK"));
    let v = parse_json(&o.stdout);
    let hp = find_check(&v, "workloads.host_path");
    assert_eq!(hp["status"], "warn");
    assert_eq!(hp["details"]["k3s_managed_path_count"], 1);
    assert_eq!(hp["details"]["workload_non_local_path_count"], 2);
    let hc = find_check(&v, "workloads.helm_charts");
    assert_eq!(hc["status"], "warn");
    assert_eq!(hc["details"]["helm_chart_count"], 1);
    assert_eq!(find_check(&v, "storage.provisioners")["status"], "block");

    // With --no-local-csi, duplicate provisioner becomes warn.
    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--no-local-csi",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "storage.provisioners")["status"],
        "warn"
    );
}

#[test]
fn legacy_sa_tokens_block_rollback_even_with_reissue_and_redact_values() {
    let root = test_dir("preflight-sa-tokens");
    let snap = root.join("snap.json");
    // base64("SECRET_DATA_CANARY") = "U0VDUkVUX0RBVEFfQ0FOQVJZ"
    // base64("SA_JWT_CANARY_DATA") = "U0FfSldUX0NBTkFSWV9EQVRB"
    write_bundle(
        &snap,
        vec![
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": "app-secret", "namespace": "default", "uid": "uid-s-1" },
                "type": "Opaque",
                "data": { "password": "U0VDUkVUX0RBVEFfQ0FOQVJZ" }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": "legacy-tok-1", "namespace": "default", "uid": "uid-s-2" },
                "type": "kubernetes.io/service-account-token",
                "data": { "token": "U0FfSldUX0NBTkFSWV9EQVRB" }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": "legacy-tok-2", "namespace": "default", "uid": "uid-s-3" },
                "type": "kubernetes.io/service-account-token",
                "stringData": { "token": "SA_JWT_CANARY_STR" }
            }),
        ],
    );

    // Without --reissue-legacy-sa-tokens -> block import & rollback.
    let o1 = cli(&["migrate", "preflight", s(&snap), "-o", "json"]);
    assert_eq!(o1.code, 6);
    let v1 = parse_json(&o1.stdout);
    let c1 = find_check(&v1, "secrets.legacy_sa_tokens");
    assert_eq!(c1["status"], "block");
    assert_eq!(c1["details"]["blocks_import"], true);
    assert_eq!(c1["details"]["blocks_rollback"], true);

    // With --reissue-legacy-sa-tokens -> STILL exit 6 because rollback is blocked!
    let o2 = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--reissue-legacy-sa-tokens",
        "-o",
        "json",
    ]);
    assert_eq!(o2.code, 6, "{}", o2.stdout);
    let v2 = parse_json(&o2.stdout);
    assert_eq!(
        find_check(&v2, "secrets.legacy_sa_tokens")["status"],
        "warn"
    );
    let rb = find_check(&v2, "secrets.legacy_sa_tokens_rollback");
    assert_eq!(rb["status"], "block");
    assert_eq!(rb["details"]["blocks_import"], false);
    assert_eq!(rb["details"]["blocks_rollback"], true);
    assert_eq!(
        find_check(&v2, "snapshot.secrets_encryption")["status"],
        "warn"
    );

    let t2 = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--reissue-legacy-sa-tokens",
    ]);
    for out in [
        &o1.stdout, &o1.stderr, &o2.stdout, &o2.stderr, &t2.stdout, &t2.stderr,
    ] {
        for canary in [
            "SECRET_DATA_CANARY",
            "U0VDUkVUX0RBVEFfQ0FOQVJZ",
            "SA_JWT_CANARY_DATA",
            "U0FfSldUX0NBTkFSWV9EQVRB",
            "SA_JWT_CANARY_STR",
        ] {
            assert!(!out.contains(canary), "leaked secret canary {canary}");
        }
    }
}

#[test]
fn backup_coverage_pv_data_data_dir_and_network_policy() {
    let root = test_dir("preflight-backup");
    let k3s_root = root.join("k3s");
    let pv_a_dir = k3s_root.join("pv-a_default_a");
    let pv_b_dir = k3s_root.join("pv-b_default_b");
    fs::create_dir_all(&pv_a_dir).unwrap();
    fs::create_dir_all(&pv_b_dir).unwrap();

    let snap = root.join("snap.json");
    write_bundle(
        &snap,
        vec![
            sample_local_path_pv("pv-a", "uid-a", s(&pv_a_dir), "Retain", Some("n1"), false),
            sample_local_path_pv("pv-b", "uid-b", s(&pv_b_dir), "Retain", Some("n1"), false),
            json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": { "name": "deny", "namespace": "default", "uid": "uid-np-1" },
                "spec": { "podSelector": {} }
            }),
        ],
    );

    // Same file as source -> warn; 0-byte backup -> block; partial PV backup -> block.
    let empty_file = root.join("empty.snap");
    fs::write(&empty_file, b"").unwrap();
    let bk_a = root.join("bk-a.tar");
    fs::write(&bk_a, b"PV_BACKUP_BYTES").unwrap();
    let bk_b = root.join("bk-b-dir");
    fs::create_dir_all(&bk_b).unwrap();
    fs::write(bk_b.join("data"), b"ok").unwrap();

    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--k3s-storage-root",
        s(&k3s_root),
        "--adopt-k3s-local-path",
        "--node-name",
        "n1",
        "--backup-snapshot",
        s(&snap),
        "--pv-backup",
        &format!("pv-a={}", s(&bk_a)),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    let v = parse_json(&o.stdout);
    assert_eq!(find_check(&v, "backup.control_plane")["status"], "warn");
    assert_eq!(find_check(&v, "backup.pv_data")["status"], "block");

    // Overlapping PV backup (inside pv-a dir) -> block.
    let overlap = pv_a_dir.join("inside.tar");
    fs::write(&overlap, b"x").unwrap();
    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--k3s-storage-root",
        s(&k3s_root),
        "--adopt-k3s-local-path",
        "--node-name",
        "n1",
        "--pv-backup",
        &format!("pv-a={}", s(&overlap)),
        "--pv-backup",
        &format!("pv-b={}", s(&bk_b)),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    assert_eq!(
        find_check(&parse_json(&o.stdout), "backup.pv_data")["status"],
        "block"
    );

    // Both PVs covered separately -> pass (restore_verified: false).
    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--k3s-storage-root",
        s(&k3s_root),
        "--adopt-k3s-local-path",
        "--node-name",
        "n1",
        "--pv-backup",
        &format!("pv-a={}", s(&bk_a)),
        "--pv-backup",
        &format!("pv-b={}", s(&bk_b)),
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = parse_json(&o.stdout);
    let pvb = find_check(&v, "backup.pv_data");
    assert_eq!(pvb["status"], "pass");
    assert_eq!(pvb["details"]["restore_verified"], false);

    // Non-empty data dir + empty backup + empty token file + network-policy=off -> all block.
    let used_dir = root.join("used-data");
    fs::create_dir_all(used_dir.join("store")).unwrap();
    let o = cli(&[
        "migrate",
        "preflight",
        s(&snap),
        "--data-dir",
        s(&used_dir),
        "--backup-snapshot",
        s(&empty_file),
        "--k3s-token-file",
        s(&empty_file),
        "--network-policy",
        "off",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 6);
    let v = parse_json(&o.stdout);
    assert_eq!(find_check(&v, "target.data_dir")["status"], "block");
    assert_eq!(find_check(&v, "backup.control_plane")["status"], "block");
    assert_eq!(
        find_check(&v, "backup.restore_prerequisites")["status"],
        "block"
    );
    assert_eq!(find_check(&v, "snapshot.plan")["status"], "block");
}

fn sample_node(
    name: &str,
    uid: &str,
    ready: Option<&str>,
    heartbeat: Option<&str>,
    kubelet_version: &str,
) -> Value {
    let mut conditions = Vec::new();
    if let Some(status) = ready {
        let mut cond = json!({
            "type": "Ready",
            "status": status,
        });
        if let Some(hb) = heartbeat {
            cond["lastHeartbeatTime"] = json!(hb);
        }
        conditions.push(cond);
    }
    json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": { "name": name, "uid": uid },
        "spec": { "podCIDR": "10.42.0.0/24" },
        "status": {
            "conditions": conditions,
            "nodeInfo": { "kubeletVersion": kubelet_version }
        }
    })
}

#[test]
fn preserved_nodes_warn_with_operator_csr_and_fresh_post_join_signals() {
    let root = test_dir("preflight-preserved-nodes");
    let snap = root.join("three-workers.json");
    // Deliberately unsorted to verify deterministic sorting by node name.
    write_bundle(
        &snap,
        vec![
            sample_node(
                "worker-3",
                "uid-node-3",
                Some("True"),
                Some("2026-01-10T12:00:03Z"),
                "v1.31.4+k3s1",
            ),
            sample_node(
                "worker-1",
                "uid-node-1",
                Some("True"),
                Some("2026-01-10T12:00:01Z"),
                "v1.31.4+k3s1",
            ),
            sample_node(
                "worker-2",
                "uid-node-2",
                Some("True"),
                Some("2026-01-10T12:00:02Z"),
                "v1.31.4+k3s1",
            ),
        ],
    );

    let before = snapshot_tree(&root);
    let args = [
        "migrate",
        "preflight",
        s(&snap),
        "--node-name",
        "worker-2",
        "-o",
        "json",
    ];
    let o1 = cli(&args);
    let o2 = cli(&args);
    assert_eq!(o1.code, 0, "stdout={} stderr={}", o1.stdout, o1.stderr);
    assert!(o1.stderr.is_empty());
    assert_eq!(o1.stdout, o2.stdout, "JSON output must be deterministic");
    assert_eq!(before, snapshot_tree(&root), "preflight must be read-only");

    let v = parse_json(&o1.stdout);
    assert_eq!(v["ok"], true);
    assert_eq!(v["has_warnings"], true);
    assert_eq!(v["counts"]["block"], 0);
    assert_eq!(v["counts"]["warn"], 1);
    assert!(
        v["offline_limits"].as_array().unwrap().iter().any(|l| l
            .as_str()
            .unwrap_or("")
            .contains("preserved Node live join")),
        "missing preserved Node offline limit: {}",
        v["offline_limits"]
    );

    let c = find_check(&v, "snapshot.preserved_nodes");
    assert_eq!(c["status"], "warn");
    assert_eq!(c["category"], "snapshot");
    assert_eq!(c["details"]["preserved_count"], 3);
    assert_eq!(c["details"]["stale_ready_count"], 3);
    assert_eq!(
        c["details"]["stale_ready_nodes"],
        json!(["worker-1", "worker-2", "worker-3"])
    );
    assert_eq!(c["details"]["target_node_preserved"], true);
    assert_eq!(
        c["details"]["bootstrap_denial_reason"],
        "NodeIdentityAlreadyClaimed"
    );
    assert_eq!(
        c["details"]["signer_name"],
        "kubernetes.io/kube-apiserver-client-kubelet"
    );
    assert_eq!(
        c["details"]["client_cert_path"],
        "<agent-data-dir>/pki/kubelet-client-current.pem"
    );
    assert_eq!(
        c["details"]["claim_configmap_format"],
        "kube-system/rk-node-claim-<node>"
    );
    let nodes = c["details"]["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[0]["name"], "worker-1");
    assert_eq!(nodes[0]["uid"], "uid-node-1");
    assert_eq!(nodes[0]["ready_status"], "True");
    assert_eq!(nodes[0]["last_heartbeat_time"], "2026-01-10T12:00:01Z");
    assert_eq!(nodes[0]["kubelet_version"], "v1.31.4+k3s1");
    assert_eq!(nodes[1]["name"], "worker-2");
    assert_eq!(nodes[2]["name"], "worker-3");

    let msg = c["message"].as_str().unwrap();
    for needle in [
        "3 preserved Node",
        "worker-1, worker-2, worker-3",
        "3 show Ready=True",
        "stale snapshot heartbeats",
        "NodeIdentityAlreadyClaimed",
    ] {
        assert!(msg.contains(needle), "message missing `{needle}`: {msg}");
    }

    let rem = c["remediation"].as_str().unwrap();
    for needle in [
        "do not delete or recreate Nodes",
        "system:masters",
        "kubernetes.io/kube-apiserver-client-kubelet",
        "CN=system:node:<node>",
        "O=system:nodes",
        "digital signature",
        "client auth",
        "kubectl certificate approve",
        "kube-system/rk-node-claim-<node>",
        "kubelet-client-current.pem",
        "0600",
        "selfnodeclient",
        "do not trust imported Ready status",
        "metadata.uid",
        "lastHeartbeatTime",
        "kubeletVersion",
        "kube-node-lease",
        "renewTime",
    ] {
        assert!(
            rem.contains(needle),
            "remediation missing `{needle}`: {rem}"
        );
    }
    assert!(
        !rem.contains("kubectl delete"),
        "remediation must never advise deleting Nodes: {rem}"
    );

    // Text output is deterministic and surfaces the warning + remediation.
    let t1 = cli(&["migrate", "preflight", s(&snap), "--node-name", "worker-2"]);
    let t2 = cli(&["migrate", "preflight", s(&snap), "--node-name", "worker-2"]);
    assert_eq!(t1.code, 0);
    assert_eq!(t1.stdout, t2.stdout);
    assert!(t1.stdout.contains("snapshot.preserved_nodes"));
    assert!(t1.stdout.contains("NodeIdentityAlreadyClaimed"));
    assert!(t1.stdout.contains("kubelet-client-current.pem"));

    // NotReady preserved Node still warns (identity is still claimed), with stale_ready_count=0,
    // and redacts credential-like strings in kubeletVersion.
    let not_ready_snap = root.join("not-ready.json");
    write_bundle(
        &not_ready_snap,
        vec![sample_node(
            "worker-nr",
            "uid-node-nr",
            Some("False"),
            None,
            "v1.31.4+https://u:NODE_VER_CANARY@example.com",
        )],
    );
    let o_nr = cli(&["migrate", "preflight", s(&not_ready_snap), "-o", "json"]);
    assert_eq!(o_nr.code, 0, "{}", o_nr.stdout);
    assert!(!o_nr.stdout.contains("NODE_VER_CANARY"));
    let v_nr = parse_json(&o_nr.stdout);
    let c_nr = find_check(&v_nr, "snapshot.preserved_nodes");
    assert_eq!(c_nr["status"], "warn");
    assert_eq!(c_nr["details"]["preserved_count"], 1);
    assert_eq!(c_nr["details"]["stale_ready_count"], 0);
    assert_eq!(c_nr["details"]["target_node_preserved"], false);

    // Zero Nodes -> pass; no snapshot -> unverified.
    let empty_snap = root.join("empty.json");
    write_bundle(&empty_snap, vec![sample_cm("only-cm", "uid-cm-only")]);
    let o_empty = cli(&["migrate", "preflight", s(&empty_snap), "-o", "json"]);
    assert_eq!(o_empty.code, 0, "{}", o_empty.stdout);
    let v_empty = parse_json(&o_empty.stdout);
    let c_empty = find_check(&v_empty, "snapshot.preserved_nodes");
    assert_eq!(c_empty["status"], "pass");
    assert_eq!(c_empty["details"]["preserved_count"], 0);

    let o_none = cli(&["migrate", "preflight", "-o", "json"]);
    assert_eq!(o_none.code, 0);
    assert_eq!(
        find_check(&parse_json(&o_none.stdout), "snapshot.preserved_nodes")["status"],
        "unverified"
    );

    // `migrate import-snapshot --precheck` surfaces a concise preserved-Node note in text mode
    // while keeping `-o json` valid single-line JSON.
    let pre_txt = cli(&["migrate", "import-snapshot", s(&snap), "--precheck"]);
    assert_eq!(pre_txt.code, 0, "{}", pre_txt.stderr);
    assert!(
        pre_txt.stdout.contains("3 preserved Node(s)")
            && pre_txt.stdout.contains("NodeIdentityAlreadyClaimed"),
        "{}",
        pre_txt.stdout
    );
    let pre_json = cli(&[
        "migrate",
        "import-snapshot",
        s(&snap),
        "--precheck",
        "-o",
        "json",
    ]);
    assert_eq!(pre_json.code, 0, "{}", pre_json.stderr);
    assert_eq!(parse_json(&pre_json.stdout)["ok"], true);

    // CLI help surfaces preserved Node guidance.
    assert!(
        cli(&["migrate", "--help"])
            .stdout
            .contains("preserved Node identities")
    );
    assert!(
        cli(&["migrate", "preflight", "--help"])
            .stdout
            .contains("NodeIdentityAlreadyClaimed")
    );
    let agent_help = cli(&["agent", "--help"]).stdout;
    assert!(agent_help.contains("NodeIdentityAlreadyClaimed"));
    assert!(agent_help.contains("kubelet-client-current.pem"));
    assert!(agent_help.contains("selfnodeclient"));
}

fn intel_gpu_ds(include_sys_drm: bool) -> Value {
    let mut mounts = vec![
        json!({ "name": "devfs", "mountPath": "/dev/dri", "readOnly": true }),
        json!({ "name": "kubeletsockets", "mountPath": "/var/lib/kubelet/device-plugins" }),
        json!({ "name": "cdipath", "mountPath": "/var/run/cdi" }),
    ];
    let mut volumes = vec![
        json!({ "name": "devfs", "hostPath": { "path": "/dev/dri", "type": "Directory" } }),
        json!({ "name": "kubeletsockets", "hostPath": { "path": "/var/lib/kubelet/device-plugins", "type": "Directory" } }),
        json!({ "name": "cdipath", "hostPath": { "path": "/var/run/cdi", "type": "DirectoryOrCreate" } }),
    ];
    if include_sys_drm {
        mounts.push(json!({ "name": "sysfs", "mountPath": "/sys/class/drm", "readOnly": true }));
        volumes.push(json!({ "name": "sysfs", "hostPath": { "path": "/sys/class/drm", "type": "Directory" } }));
    }
    json!({
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": { "name": "intel-gpu-plugin", "namespace": "kube-system", "uid": "uid-ds-intel-gpu" },
        "spec": {
            "selector": { "matchLabels": { "app": "intel-gpu-plugin" } },
            "template": {
                "metadata": { "labels": { "app": "intel-gpu-plugin" } },
                "spec": {
                    "containers": [{
                        "name": "intel-gpu-plugin",
                        "image": "intel/intel-gpu-plugin:0.37.1",
                        "securityContext": {
                            "allowPrivilegeEscalation": false,
                            "readOnlyRootFilesystem": true
                        },
                        "volumeMounts": mounts
                    }],
                    "volumes": volumes
                }
            }
        }
    })
}

#[test]
#[allow(clippy::too_many_lines)]
fn kernel_interface_mounts_and_intel_gpu_plugin_preflight() {
    let root = test_dir("preflight-intel-gpu");

    // 1. Standard upstream-shaped Intel GPU plugin DS blocks on /sys/class/drm with guidance.
    let bad_snap = root.join("intel-gpu-standard.json");
    write_bundle(&bad_snap, vec![intel_gpu_ds(true)]);
    let before = snapshot_tree(&root);
    let o1 = cli(&["migrate", "preflight", s(&bad_snap), "-o", "json"]);
    let o2 = cli(&["migrate", "preflight", s(&bad_snap), "-o", "json"]);
    assert_eq!(o1.code, 6, "{}", o1.stdout);
    assert_eq!(o1.stdout, o2.stdout, "JSON output must be deterministic");
    assert_eq!(before, snapshot_tree(&root));
    let v = parse_json(&o1.stdout);
    let km = find_check(&v, "workloads.kernel_interface_mounts");
    assert_eq!(km["status"], "block");
    assert_eq!(km["details"]["total"], 1);
    assert_eq!(km["details"]["active_count"], 1);
    assert_eq!(km["details"]["redundant_ro_sysfs_count"], 1);
    let item = &km["details"]["items"][0];
    assert_eq!(item["kind"], "DaemonSet");
    assert_eq!(item["name"], "intel-gpu-plugin");
    assert_eq!(item["mount_path"], "/sys/class/drm");
    assert_eq!(item["host_path"], "/sys/class/drm");
    assert_eq!(item["volume_name"], "sysfs");
    assert_eq!(item["read_only"], true);
    assert_eq!(item["target_fs"], "sysfs");
    assert_eq!(item["redundant_ro_sysfs"], true);
    assert_eq!(item["device_plugin_workload"], true);
    let guidance = item["guidance"].as_str().unwrap();
    assert!(guidance.contains("read-only sysfs at /sys"), "{guidance}");
    assert!(guidance.contains("/dev/dri"), "{guidance}");
    assert!(
        guidance.contains("/var/lib/kubelet/device-plugins"),
        "{guidance}"
    );
    assert!(guidance.contains("DeviceSpecs"), "{guidance}");
    let rem = km["remediation"].as_str().unwrap();
    assert!(rem.contains("/dev/dri"), "{rem}");
    assert!(rem.contains("DeviceSpecs"), "{rem}");

    // 2. Compatible DS (redundant /sys/class/drm removed, /dev/dri + device-plugins + cdi kept) passes.
    let ok_snap = root.join("intel-gpu-compatible.json");
    write_bundle(&ok_snap, vec![intel_gpu_ds(false)]);
    let o = cli(&["migrate", "preflight", s(&ok_snap), "-o", "json"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = parse_json(&o.stdout);
    let km = find_check(&v, "workloads.kernel_interface_mounts");
    assert_eq!(km["status"], "pass");
    assert_eq!(km["details"]["total"], 0);

    // 3. Inactive workload (replicas=0) warns instead of blocking.
    let inactive_snap = root.join("inactive.json");
    write_bundle(
        &inactive_snap,
        vec![json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "scaled-down", "namespace": "default", "uid": "uid-dep-0" },
            "spec": {
                "replicas": 0,
                "selector": { "matchLabels": { "app": "sd" } },
                "template": {
                    "metadata": { "labels": { "app": "sd" } },
                    "spec": {
                        "containers": [{
                            "name": "c",
                            "image": "busybox:1.36",
                            "volumeMounts": [{ "name": "drm", "mountPath": "/sys/class/drm", "readOnly": true }]
                        }],
                        "volumes": [{ "name": "drm", "hostPath": { "path": "/sys/class/drm", "type": "Directory" } }]
                    }
                }
            }
        })],
    );
    let o = cli(&["migrate", "preflight", s(&inactive_snap), "-o", "json"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = parse_json(&o.stdout);
    let km = find_check(&v, "workloads.kernel_interface_mounts");
    assert_eq!(km["status"], "warn");
    assert_eq!(km["details"]["active_count"], 0);
    assert_eq!(km["details"]["inactive_count"], 1);

    // 4. Classification edge cases: normalization, non-redundant sysfs, netns, userns, proc, cgroup2.
    let edge_snap = root.join("edges.json");
    write_bundle(
        &edge_snap,
        vec![
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "edges", "namespace": "default", "uid": "uid-pod-edges" },
                "spec": {
                    "containers": [{
                        "name": "main",
                        "image": "busybox:1.36",
                        "volumeMounts": [
                            // Ignored (not under /sys or /proc)
                            { "name": "drm", "mountPath": "/host-sys/class/drm", "readOnly": true },
                            { "name": "drm", "mountPath": "/sysfs-x", "readOnly": true },
                            { "name": "drm", "mountPath": "/procfoo", "readOnly": true },
                            // Redundant via normalization + subPath
                            { "name": "drm", "mountPath": "/sys/class/../class/drm/", "readOnly": true },
                            { "name": "sysclass", "mountPath": "/sys/class/backlight", "subPath": "backlight", "readOnly": true },
                            // Non-redundant: writable, mismatched host, emptyDir, subPathExpr
                            { "name": "drm", "mountPath": "/sys/class/drm-rw", "readOnly": false },
                            { "name": "drm", "mountPath": "/sys/class/other", "readOnly": true },
                            { "name": "empty", "mountPath": "/sys/class/empty", "readOnly": true },
                            { "name": "sysclass", "mountPath": "/sys/class/expr", "subPathExpr": "$(X)", "readOnly": true },
                            // Non-redundant: cgroup view, masked paths, netns without hostNetwork, procfs
                            { "name": "sysroot", "mountPath": "/sys", "readOnly": true },
                            { "name": "cgroup", "mountPath": "/sys/fs/cgroup", "readOnly": true },
                            { "name": "firmware", "mountPath": "/sys/firmware", "readOnly": true },
                            { "name": "powercap", "mountPath": "/sys/devices/virtual/powercap", "readOnly": true },
                            { "name": "thermal", "mountPath": "/sys/devices/system/cpu/cpu0/thermal_throttle", "readOnly": true },
                            { "name": "devices", "mountPath": "/sys/devices", "readOnly": true },
                            { "name": "net", "mountPath": "/sys/class/net", "readOnly": true },
                            { "name": "sysclass", "mountPath": "/sys/class", "readOnly": true },
                            { "name": "procsys", "mountPath": "/proc/sys", "readOnly": true }
                        ]
                    }],
                    "initContainers": [{
                        "name": "init",
                        "image": "busybox:1.36",
                        "volumeMounts": [
                            { "name": "drm", "mountPath": "/sys/class/drm", "readOnly": true }
                        ]
                    }],
                    "volumes": [
                        { "name": "drm", "hostPath": { "path": "/sys/class/drm", "type": "Directory" } },
                        { "name": "sysclass", "hostPath": { "path": "/sys/class", "type": "Directory" } },
                        { "name": "sysroot", "hostPath": { "path": "/sys", "type": "Directory" } },
                        { "name": "cgroup", "hostPath": { "path": "/sys/fs/cgroup", "type": "Directory" } },
                        { "name": "firmware", "hostPath": { "path": "/sys/firmware", "type": "Directory" } },
                        { "name": "powercap", "hostPath": { "path": "/sys/devices/virtual/powercap", "type": "Directory" } },
                        { "name": "thermal", "hostPath": { "path": "/sys/devices/system/cpu/cpu0/thermal_throttle", "type": "Directory" } },
                        { "name": "devices", "hostPath": { "path": "/sys/devices", "type": "Directory" } },
                        { "name": "net", "hostPath": { "path": "/sys/class/net", "type": "Directory" } },
                        { "name": "procsys", "hostPath": { "path": "/proc/sys", "type": "Directory" } },
                        { "name": "empty", "emptyDir": {} }
                    ]
                }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "hostnet", "namespace": "default", "uid": "uid-pod-hn" },
                "spec": {
                    "hostNetwork": true,
                    "containers": [{
                        "name": "c",
                        "image": "busybox:1.36",
                        "volumeMounts": [
                            { "name": "net", "mountPath": "/sys/class/net", "readOnly": true }
                        ]
                    }],
                    "volumes": [
                        { "name": "net", "hostPath": { "path": "/sys/class/net", "type": "Directory" } }
                    ]
                }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "userns", "namespace": "default", "uid": "uid-pod-un" },
                "spec": {
                    "hostUsers": false,
                    "containers": [{
                        "name": "c",
                        "image": "busybox:1.36",
                        "volumeMounts": [
                            { "name": "drm", "mountPath": "/sys/class/drm", "readOnly": true }
                        ]
                    }],
                    "volumes": [
                        { "name": "drm", "hostPath": { "path": "/sys/class/drm", "type": "Directory" } }
                    ]
                }
            }),
        ],
    );
    let o = cli(&["migrate", "preflight", s(&edge_snap), "-o", "json"]);
    assert_eq!(o.code, 6, "{}", o.stdout);
    let v = parse_json(&o.stdout);
    let km = find_check(&v, "workloads.kernel_interface_mounts");
    assert_eq!(km["status"], "block");
    let items = km["details"]["items"].as_array().unwrap();
    let find_item = |pod_name: &str, ctr: &str, dst: &str| -> &Value {
        items
            .iter()
            .find(|i| i["name"] == pod_name && i["container"] == ctr && i["mount_path"] == dst)
            .unwrap_or_else(|| panic!("missing item {pod_name}/{ctr}:{dst} in {items:#?}"))
    };
    assert!(
        !items
            .iter()
            .any(|i| i["mount_path"] == "/host-sys/class/drm")
    );
    assert!(!items.iter().any(|i| i["mount_path"] == "/sysfs-x"));
    assert!(!items.iter().any(|i| i["mount_path"] == "/procfoo"));

    assert_eq!(
        find_item("edges", "main", "/sys/class/drm")["redundant_ro_sysfs"],
        true
    );
    assert_eq!(
        find_item("edges", "init", "/sys/class/drm")["redundant_ro_sysfs"],
        true
    );
    assert_eq!(
        find_item("edges", "init", "/sys/class/drm")["container_kind"],
        "initContainer"
    );
    assert_eq!(
        find_item("edges", "main", "/sys/class/backlight")["redundant_ro_sysfs"],
        true
    );
    assert_eq!(
        find_item("hostnet", "c", "/sys/class/net")["redundant_ro_sysfs"],
        true
    );

    for (pod, dst, fs) in [
        ("edges", "/sys/class/drm-rw", "sysfs"),
        ("edges", "/sys/class/other", "sysfs"),
        ("edges", "/sys/class/empty", "sysfs"),
        ("edges", "/sys/class/expr", "sysfs"),
        ("edges", "/sys", "sysfs"),
        ("edges", "/sys/fs/cgroup", "cgroup2"),
        ("edges", "/sys/firmware", "sysfs"),
        ("edges", "/sys/devices/virtual/powercap", "sysfs"),
        (
            "edges",
            "/sys/devices/system/cpu/cpu0/thermal_throttle",
            "sysfs",
        ),
        ("edges", "/sys/devices", "sysfs"),
        ("edges", "/sys/class/net", "sysfs"),
        ("edges", "/sys/class", "sysfs"),
        ("edges", "/proc/sys", "procfs"),
        ("userns", "/sys/class/drm", "sysfs"),
    ] {
        let ctr = if pod == "edges" { "main" } else { "c" };
        let it = find_item(pod, ctr, dst);
        assert_eq!(it["target_fs"], fs, "{it:#}");
        assert_eq!(it["redundant_ro_sysfs"], false, "{it:#}");
    }
}

#[allow(clippy::too_many_arguments)]
fn sample_remote_apiservice(
    name: &str,
    group: &str,
    version: &str,
    uid: &str,
    svc_ns: &str,
    svc_name: &str,
    port: i32,
    insecure: bool,
    ca_bundle_b64: Option<&str>,
) -> Value {
    let mut spec = json!({
        "group": group,
        "version": version,
        "service": { "namespace": svc_ns, "name": svc_name, "port": port },
        "insecureSkipTLSVerify": insecure,
        "groupPriorityMinimum": 100,
        "versionPriority": 100
    });
    if let Some(ca) = ca_bundle_b64 {
        spec["caBundle"] = json!(ca);
    }
    json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": { "name": name, "uid": uid },
        "spec": spec
    })
}

fn sample_local_apiservice(name: &str, group: &str, version: &str, uid: &str) -> Value {
    json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": name,
            "uid": uid,
            "labels": { "kube-aggregator.kubernetes.io/automanaged": "onstart" }
        },
        "spec": {
            "group": group,
            "version": version,
            "groupPriorityMinimum": 100,
            "versionPriority": 100
        }
    })
}

fn sample_metrics_server_deployment() -> Value {
    json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "metrics-server",
            "namespace": "kube-system",
            "uid": "uid-deploy-metrics-server"
        },
        "spec": {
            "replicas": 1,
            "selector": { "matchLabels": { "k8s-app": "metrics-server" } },
            "template": {
                "metadata": { "labels": { "k8s-app": "metrics-server" } },
                "spec": {
                    "containers": [{
                        "name": "metrics-server",
                        "image": "rancher/mirrored-metrics-server:v0.7.0"
                    }]
                }
            }
        }
    })
}

#[test]
#[allow(clippy::too_many_lines)]
fn api_services_warn_on_insecure_tls_and_preserve_verified_providers() {
    // Base64 of "CA_BUNDLE_CANARY_12345" — must never leak in preflight output.
    const CA_B64: &str = "Q0FfQlVORExFX0NBTkFSWV8xMjM0NQ==";
    const CA_RAW: &str = "CA_BUNDLE_CANARY_12345";

    let root = test_dir("preflight-api-services");

    // 1. Default K3s v1beta1.metrics.k8s.io (insecureSkipTLSVerify=true) + Deployment
    //    + custom verified KEDA APIService + server-managed local v1.apps (skipped).
    let k3s_snap = root.join("k3s-metrics-and-keda.json");
    write_bundle(
        &k3s_snap,
        vec![
            sample_local_apiservice("v1.apps", "apps", "v1", "uid-local-apps"),
            sample_metrics_server_deployment(),
            sample_remote_apiservice(
                "v1beta1.external.metrics.k8s.io",
                "external.metrics.k8s.io",
                "v1beta1",
                "uid-as-keda",
                "keda",
                "keda-operator-metrics-apiserver",
                443,
                false,
                Some(CA_B64),
            ),
            sample_remote_apiservice(
                "v1beta1.metrics.k8s.io",
                "metrics.k8s.io",
                "v1beta1",
                "uid-as-metrics",
                "kube-system",
                "metrics-server",
                443,
                true,
                None,
            ),
        ],
    );

    let before = snapshot_tree(&root);
    let args = ["migrate", "preflight", s(&k3s_snap), "-o", "json"];
    let o1 = cli(&args);
    let o2 = cli(&args);
    assert_eq!(o1.code, 0, "stdout={} stderr={}", o1.stdout, o1.stderr);
    assert!(o1.stderr.is_empty());
    assert_eq!(o1.stdout, o2.stdout, "JSON output must be deterministic");
    assert_eq!(before, snapshot_tree(&root), "preflight must be read-only");
    assert!(!o1.stdout.contains(CA_B64), "caBundle base64 must not leak");
    assert!(!o1.stdout.contains(CA_RAW), "caBundle bytes must not leak");

    let v = parse_json(&o1.stdout);
    assert_eq!(v["ok"], true);
    assert_eq!(v["has_warnings"], true);
    assert_eq!(v["counts"]["block"], 0);
    assert!(
        v["offline_limits"].as_array().unwrap().iter().any(|l| l
            .as_str()
            .unwrap_or("")
            .contains("remote APIService TLS reachability")),
        "missing APIService offline limit: {}",
        v["offline_limits"]
    );

    let c = find_check(&v, "snapshot.api_services");
    assert_eq!(c["status"], "warn");
    assert_eq!(c["category"], "snapshot");
    let d = &c["details"];
    assert_eq!(d["remote_count"], 2);
    assert_eq!(d["insecure_count"], 1);
    assert_eq!(d["verified_count"], 1);
    assert_eq!(d["verified_with_ca_bundle_count"], 1);
    assert_eq!(d["default_k3s_metrics_server_insecure"], true);
    assert_eq!(d["overrides_builtin_metrics_insecure"], true);
    assert_eq!(d["metrics_server_deployment_present"], true);
    assert_eq!(d["strict_tls_default"], true);
    let insec = d["insecure_apiservices"].as_array().unwrap();
    assert_eq!(insec.len(), 1);
    assert_eq!(insec[0]["name"], "v1beta1.metrics.k8s.io");
    assert_eq!(insec[0]["service"], "kube-system/metrics-server");
    assert_eq!(insec[0]["is_default_k3s_metrics_server"], true);
    assert_eq!(insec[0]["overrides_builtin_metrics"], true);
    assert_eq!(insec[0]["insecure_skip_tls_verify"], true);
    let pres = d["preserved_apiservices"].as_array().unwrap();
    assert_eq!(pres.len(), 1);
    assert_eq!(pres[0]["name"], "v1beta1.external.metrics.k8s.io");
    assert_eq!(pres[0]["has_ca_bundle"], true);
    assert_eq!(pres[0]["insecure_skip_tls_verify"], false);

    let msg = c["message"].as_str().unwrap();
    for needle in [
        "apiregistration.k8s.io/v1 APIService v1beta1.metrics.k8s.io",
        "kube-system/metrics-server",
        "Deployment kube-system/metrics-server",
        "insecureSkipTLSVerify=true",
        "overrides RustKube's built-in local metrics API",
        "allow_insecure_apiservice_tls=false",
        "Available=False / FailedDiscoveryCheck",
        "503",
        "kubectl top",
        "v1beta1.external.metrics.k8s.io",
        "preserved as imported",
    ] {
        assert!(msg.contains(needle), "message missing `{needle}`: {msg}");
    }

    let rem = c["remediation"].as_str().unwrap();
    for needle in [
        "do not pass --allow-insecure-apiservice-tls",
        "never automatically deletes or mutates",
        "do not delete the kube-system/metrics-server Deployment or Service",
        "kubectl get apiservice v1beta1.metrics.k8s.io -o yaml > v1beta1.metrics.k8s.io.backup.yaml",
        "kubectl delete apiservice v1beta1.metrics.k8s.io",
        "Available=True (Local",
        "kubectl top nodes",
        "spec.caBundle",
        "v1beta1.external.metrics.k8s.io",
        "untouched",
    ] {
        assert!(
            rem.contains(needle),
            "remediation missing `{needle}`: {rem}"
        );
    }

    // Text output is deterministic and includes the check + remediation.
    let t1 = cli(&["migrate", "preflight", s(&k3s_snap)]);
    let t2 = cli(&["migrate", "preflight", s(&k3s_snap)]);
    assert_eq!(t1.code, 0);
    assert_eq!(t1.stdout, t2.stdout);
    assert!(t1.stdout.contains("snapshot.api_services"));
    assert!(t1.stdout.contains("v1beta1.metrics.k8s.io.backup.yaml"));
    assert!(!t1.stdout.contains(CA_B64));

    // `migrate import-snapshot --precheck` prints a concise note in text mode and still
    // plans importing both external APIServices unchanged (no automatic deletion/mutation).
    let pre_txt = cli(&["migrate", "import-snapshot", s(&k3s_snap), "--precheck"]);
    assert_eq!(pre_txt.code, 0, "{}", pre_txt.stderr);
    assert!(
        pre_txt.stdout.contains("insecureSkipTLSVerify=true")
            && pre_txt.stdout.contains("v1beta1.metrics.k8s.io")
            && pre_txt.stdout.contains("kubectl top"),
        "{}",
        pre_txt.stdout
    );
    let pre_json = cli(&[
        "migrate",
        "import-snapshot",
        s(&k3s_snap),
        "--precheck",
        "-o",
        "json",
    ]);
    assert_eq!(pre_json.code, 0, "{}", pre_json.stderr);
    let pre_v = parse_json(&pre_json.stdout);
    assert_eq!(pre_v["ok"], true);
    assert_eq!(pre_v["resources"]["apiservices.apiregistration.k8s.io"], 2);

    // 1b. Default K3s v1beta1.metrics.k8s.io without the Deployment in the snapshot still warns
    //     with default_k3s_metrics_server_insecure=true and metrics_server_deployment_present=false.
    let k3s_no_dep = root.join("k3s-metrics-no-dep.json");
    write_bundle(
        &k3s_no_dep,
        vec![sample_remote_apiservice(
            "v1beta1.metrics.k8s.io",
            "metrics.k8s.io",
            "v1beta1",
            "uid-as-metrics-nodep",
            "kube-system",
            "metrics-server",
            443,
            true,
            None,
        )],
    );
    let o_nodep = cli(&["migrate", "preflight", s(&k3s_no_dep), "-o", "json"]);
    assert_eq!(o_nodep.code, 0, "{}", o_nodep.stdout);
    let v_nodep = parse_json(&o_nodep.stdout);
    let c_nodep = find_check(&v_nodep, "snapshot.api_services");
    assert_eq!(c_nodep["status"], "warn");
    assert_eq!(
        c_nodep["details"]["default_k3s_metrics_server_insecure"],
        true
    );
    assert_eq!(
        c_nodep["details"]["metrics_server_deployment_present"],
        false
    );
    assert!(
        !c_nodep["message"]
            .as_str()
            .unwrap()
            .contains("Deployment kube-system/metrics-server")
    );

    // 2. Only verified remote APIServices (including verified v1beta1.metrics.k8s.io) -> pass.
    let verified_snap = root.join("verified-only.json");
    write_bundle(
        &verified_snap,
        vec![
            sample_remote_apiservice(
                "v1beta1.metrics.k8s.io",
                "metrics.k8s.io",
                "v1beta1",
                "uid-as-metrics-ok",
                "kube-system",
                "metrics-server",
                443,
                false,
                Some(CA_B64),
            ),
            sample_remote_apiservice(
                "v1beta1.external.metrics.k8s.io",
                "external.metrics.k8s.io",
                "v1beta1",
                "uid-as-keda-ok",
                "keda",
                "keda-operator-metrics-apiserver",
                443,
                false,
                Some(CA_B64),
            ),
        ],
    );
    let o_ver = cli(&["migrate", "preflight", s(&verified_snap), "-o", "json"]);
    assert_eq!(o_ver.code, 0, "{}", o_ver.stdout);
    let v_ver = parse_json(&o_ver.stdout);
    let c_ver = find_check(&v_ver, "snapshot.api_services");
    assert_eq!(c_ver["status"], "pass");
    assert_eq!(c_ver["details"]["insecure_count"], 0);
    assert_eq!(c_ver["details"]["verified_count"], 2);
    assert_eq!(c_ver["details"]["verified_with_ca_bundle_count"], 2);
    assert_eq!(c_ver["remediation"], "");
    let pre_ver = cli(&[
        "migrate",
        "import-snapshot",
        s(&verified_snap),
        "--precheck",
    ]);
    assert_eq!(pre_ver.code, 0);
    assert!(!pre_ver.stdout.contains("insecureSkipTLSVerify"));

    // 3. Non-default insecure v1beta1.metrics.k8s.io + non-metrics insecure APIService.
    let other_snap = root.join("other-insecure.json");
    write_bundle(
        &other_snap,
        vec![
            sample_remote_apiservice(
                "v1alpha1.wardle.example.com",
                "wardle.example.com",
                "v1alpha1",
                "uid-as-wardle",
                "wardle",
                "api",
                8443,
                true,
                None,
            ),
            sample_remote_apiservice(
                "v1beta1.metrics.k8s.io",
                "metrics.k8s.io",
                "v1beta1",
                "uid-as-custom-metrics",
                "monitoring",
                "custom-metrics-server",
                443,
                true,
                None,
            ),
        ],
    );
    let o_other = cli(&["migrate", "preflight", s(&other_snap), "-o", "json"]);
    assert_eq!(o_other.code, 0, "{}", o_other.stdout);
    let v_other = parse_json(&o_other.stdout);
    let c_other = find_check(&v_other, "snapshot.api_services");
    assert_eq!(c_other["status"], "warn");
    assert_eq!(
        c_other["details"]["default_k3s_metrics_server_insecure"],
        false
    );
    assert_eq!(
        c_other["details"]["overrides_builtin_metrics_insecure"],
        true
    );
    assert_eq!(c_other["details"]["insecure_count"], 2);
    let rem_other = c_other["remediation"].as_str().unwrap();
    assert!(
        rem_other.contains("monitoring/custom-metrics-server"),
        "{rem_other}"
    );
    assert!(
        rem_other.contains("v1alpha1.wardle.example.com"),
        "{rem_other}"
    );
    assert!(
        rem_other.contains("no local controller will re-register them"),
        "{rem_other}"
    );

    // 4. Non-metrics insecure APIService alone -> must not suggest deleting any APIService.
    let wardle_only = root.join("wardle-only.json");
    write_bundle(
        &wardle_only,
        vec![sample_remote_apiservice(
            "v1alpha1.wardle.example.com",
            "wardle.example.com",
            "v1alpha1",
            "uid-as-wardle-only",
            "wardle",
            "api",
            8443,
            true,
            None,
        )],
    );
    let o_w = cli(&["migrate", "preflight", s(&wardle_only), "-o", "json"]);
    assert_eq!(o_w.code, 0, "{}", o_w.stdout);
    let v_w = parse_json(&o_w.stdout);
    let c_w = find_check(&v_w, "snapshot.api_services");
    assert_eq!(c_w["status"], "warn");
    assert_eq!(c_w["details"]["overrides_builtin_metrics_insecure"], false);
    assert!(
        !c_w["remediation"]
            .as_str()
            .unwrap()
            .contains("kubectl delete apiservice"),
        "must not advise deleting non-metrics APIService: {}",
        c_w["remediation"]
    );

    // 5. Zero remote APIServices (only local automanaged) -> pass; no/missing snapshot -> unverified.
    let empty_snap = root.join("empty.json");
    write_bundle(
        &empty_snap,
        vec![
            sample_cm("only-cm", "uid-cm-only"),
            sample_local_apiservice(
                "v1beta1.metrics.k8s.io",
                "metrics.k8s.io",
                "v1beta1",
                "uid-loc-m",
            ),
        ],
    );
    let o_empty = cli(&["migrate", "preflight", s(&empty_snap), "-o", "json"]);
    assert_eq!(o_empty.code, 0, "{}", o_empty.stdout);
    let v_empty = parse_json(&o_empty.stdout);
    let c_empty = find_check(&v_empty, "snapshot.api_services");
    assert_eq!(c_empty["status"], "pass");
    assert_eq!(c_empty["details"]["remote_count"], 0);

    let o_none = cli(&["migrate", "preflight", "-o", "json"]);
    assert_eq!(o_none.code, 0);
    assert_eq!(
        find_check(&parse_json(&o_none.stdout), "snapshot.api_services")["status"],
        "unverified"
    );

    let o_miss = cli(&[
        "migrate",
        "preflight",
        s(&root.join("missing.db")),
        "-o",
        "json",
    ]);
    assert_eq!(o_miss.code, 6);
    assert_eq!(
        find_check(&parse_json(&o_miss.stdout), "snapshot.api_services")["status"],
        "unverified"
    );

    // 6. CLI help surfaces aggregated APIService guidance.
    assert!(
        cli(&["migrate", "--help"])
            .stdout
            .contains("aggregated APIServices")
    );
    assert!(
        cli(&["migrate", "preflight", "--help"])
            .stdout
            .contains("v1beta1.metrics.k8s.io")
    );
}
