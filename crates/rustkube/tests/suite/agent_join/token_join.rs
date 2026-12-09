//! The two-command join against a real server in `--enable-agent-join`
//! mode with NO static tokens: `rustkube token create` prints the command,
//! that exact command (`RUSTKUBE_JOIN_TOKEN=K10… rustkube agent --join …`,
//! the secret never in argv) joins a worker that runs a scheduled Pod; then
//! `token list` never shows the secret, `token delete` revokes it live (the
//! joined node still restarts on its own credentials, with or without the
//! token), expired / signing-only token Secrets never authenticate, a
//! fresh node with the revoked token gets `agent.join.token-rejected` and
//! one without a token is told how to get one, a wrong CA hash is a hard
//! failure, and against a server without agent join `token create` fails
//! and leaves no dormant token Secret behind.

use std::ffi::OsString;

use rustkube::agent::{AgentCommand, parse_args_with_env};
use rustkube::token::{JOIN_TOKEN_ENV, ca_spki_hash};

use super::*;

/// Runs the `rustkube` CLI on a plain OS thread (it builds its own runtime).
async fn cli(args: &[&str]) -> (u8, String) {
    let argv: Vec<OsString> = std::iter::once("rustkube")
        .chain(args.iter().copied())
        .map(OsString::from)
        .collect();
    tokio::task::spawn_blocking(move || {
        std::thread::spawn(move || {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = rustkube::run(&argv, &mut out, &mut err);
            out.extend_from_slice(&err);
            (code, String::from_utf8_lossy(&out).into_owned())
        })
        .join()
        .unwrap()
    })
    .await
    .unwrap()
}

async fn create_token(kubeconfig: &str) -> serde_json::Value {
    let (code, out) = cli(&["token", "create", "--kubeconfig", kubeconfig, "-o", "json"]).await;
    assert_eq!(code, 0, "{out}");
    serde_json::from_str(&out).unwrap()
}

/// `true` when `token` authenticates (any answer but `401`).
async fn authenticates(url: &str, ca: &Path, token: &str) -> bool {
    let r = bootstrap_client(url, ca, token)
        .get_typed::<Kube<CertificateSigningRequest>>(
            &ctx(),
            NamespaceScope::Cluster,
            "probe",
            &GetOptions::default(),
        )
        .await;
    !matches!(r, Err(e) if e.status_code() == Some(401))
}

fn token_secret(id: &str, pairs: &[(&str, &str)]) -> Kube<Secret> {
    let mut data: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::from([
        ("token-id".to_owned(), Some(id.as_bytes().to_vec())),
        (
            "token-secret".to_owned(),
            Some(b"0123456789abcdef".to_vec()),
        ),
    ]);
    for (k, v) in pairs {
        data.insert((*k).to_owned(), Some(v.as_bytes().to_vec()));
    }
    Kube::new(Secret {
        metadata: meta(&format!("bootstrap-token-{id}"), "kube-system"),
        type_: "bootstrap.kubernetes.io/token".to_owned(),
        data: Some(data),
        ..Secret::default()
    })
}

/// The printed `join_command` split into its environment token and the
/// agent's argv (minus `rustkube agent`), plus test-only flags.
fn join_args(cmd: &str, node: &str, dir: &Path) -> (String, Vec<String>) {
    let mut it = cmd.split_whitespace();
    let env = it
        .next()
        .and_then(|w| w.strip_prefix(&format!("{JOIN_TOKEN_ENV}=")))
        .unwrap_or_else(|| panic!("{cmd}: must start with {JOIN_TOKEN_ENV}="))
        .to_owned();
    assert_eq!((it.next(), it.next()), (Some("rustkube"), Some("agent")));
    let mut words: Vec<String> = it.map(str::to_owned).collect();
    let data = dir.join(node);
    let flags = [
        "--node-name",
        node,
        "--pod-cidr",
        "10.244.7.0/24",
        "--fake-runtime",
    ];
    words.extend(flags.map(str::to_owned));
    words.push("--data-dir".to_owned());
    words.push(data.to_str().unwrap().to_owned());
    (env, words)
}

fn agent_cfg((env, words): &(String, Vec<String>)) -> AgentConfig {
    agent_cfg_env(words, Some(env))
}

/// The agent config of `words` with `env` as [`JOIN_TOKEN_ENV`] (`None`:
/// unset, as on a restart by a systemd unit).
fn agent_cfg_env(words: &[String], env: Option<&str>) -> AgentConfig {
    let lookup = |k: &str| env.filter(|_| k == JOIN_TOKEN_ENV).map(str::to_owned);
    let Ok(AgentCommand::Run(cfg)) = parse_args_with_env(words, lookup) else {
        panic!("the printed join command must parse");
    };
    let mut cfg = *cfg;
    cfg.cert_expiration = Some(Duration::from_secs(600));
    cfg.lease_renew_interval = Some(Duration::from_millis(300));
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_create_then_join_is_two_commands() {
    let dir = test_dir("token-join");
    let server = Box::pin(SingleNodeServer::start(join_config(&dir, Vec::new())))
        .await
        .unwrap();
    let kc = server.kubeconfig_path().to_str().unwrap().to_owned();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();

    // 1. `rustkube token create` on the control plane.
    let v = create_token(&kc).await;
    // kubeadm's --discovery-token-ca-cert-hash: the CA's SPKI hash.
    let hash = ca_spki_hash(server.pki().ca_cert_der()).unwrap();
    assert_eq!(v["ca_cert_hash"], format!("sha256:{hash}"));
    let warnings = v["warnings"].to_string();
    assert!(warnings.contains("loopback"), "{warnings}");
    assert!(!warnings.contains("does not accept"), "{warnings}");
    let cmd = v["join_command"].as_str().unwrap().to_owned();
    let prefix = format!("{JOIN_TOKEN_ENV}=K10{hash}::");
    assert!(cmd.starts_with(&prefix), "{cmd}");
    let token = v["token"].as_str().unwrap().to_owned();
    let (id, secret) = token.split_once('.').unwrap();
    let joined = join_args(&cmd, "joined-1", &dir);
    assert!(joined.0.ends_with(&token));
    assert!(
        !joined.1.join(" ").contains(secret),
        "the secret is never in argv"
    );

    // 2. The printed command joins a worker that runs a scheduled Pod.
    let agent = Box::pin(start_agent(agent_cfg(&joined))).await.unwrap();
    eventually("joined-1 Ready", WAIT, || node_ready(&admin, "joined-1")).await;
    admin
        .create_typed(&ctx(), &service_account("sa-j"), &CreateOptions::default())
        .await
        .unwrap();
    let mut p = pod("on-joined", "joined-1", "sa-j", "s1", "c1");
    p.0.spec.volumes.clear();
    admin
        .create_typed(&ctx(), &p, &CreateOptions::default())
        .await
        .unwrap();
    let running = eventually("Pod running on joined-1", WAIT, || {
        running_on(&admin, "on-joined")
    })
    .await;
    assert_eq!(running.spec.node_name, "joined-1");

    // 3. `token list` shows the ID, never the secret.
    let (code, out) = cli(&["token", "list", "--kubeconfig", &kc, "-o", "json"]).await;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(id) && !out.contains(secret), "{out}");

    // 4. A wrong CA hash is a hard failure, before any credential is sent.
    let wrong = cmd.replace(&hash, &"0".repeat(64));
    let err = Box::pin(start_agent(agent_cfg(&join_args(&wrong, "joined-2", &dir))))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("agent.join.ca-pin-mismatch"), "{err}");
    assert!(!err.contains(secret), "{err}");
    assert!(node_ready(&admin, "joined-2").await.is_none());

    // 5. `token delete` revokes it live.
    assert!(authenticates(&url, &ca, &token).await);
    let (code, out) = cli(&["token", "delete", id, "--kubeconfig", &kc]).await;
    assert_eq!(code, 0, "{out}");
    eventually("deleted token rejected", WAIT, || async {
        (!authenticates(&url, &ca, &token).await).then_some(())
    })
    .await;
    // The joined node restarts with the same command on its own
    // credentials and stored CA: the revoked token is no longer needed...
    assert!(agent.shutdown().await.is_none());
    let agent = Box::pin(start_agent(agent_cfg(&joined))).await.unwrap();
    eventually("joined-1 Ready after restart", WAIT, || {
        node_ready(&admin, "joined-1")
    })
    .await;
    // ...nor given at all (a systemd unit or reboot without the token).
    assert!(agent.shutdown().await.is_none());
    let agent = Box::pin(start_agent(agent_cfg_env(&joined.1, None)))
        .await
        .unwrap();
    eventually("joined-1 Ready after a token-less restart", WAIT, || {
        node_ready(&admin, "joined-1")
    })
    .await;
    // A fresh node with the revoked token: an actionable error (the CA pin
    // still holds; the API server rejects the token itself).
    let err = Box::pin(start_agent(agent_cfg(&join_args(&cmd, "joined-3", &dir))))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("agent.join.token-rejected"), "{err}");
    assert!(err.contains("rustkube token create"), "{err}");
    assert!(!err.contains(secret), "{err}");
    // ...and a fresh node without any token is a usage error.
    let words = join_args(&cmd, "joined-4", &dir).1;
    let e = parse_args_with_env(&words, |_| None).unwrap_err();
    assert!(e.contains(JOIN_TOKEN_ENV), "{e}");

    // 6. Expired and signing-only Secrets never authenticate (checked once a
    //    later valid Secret proves the watch has seen them).
    for s in [
        token_secret(
            "expird",
            &[
                ("usage-bootstrap-authentication", "true"),
                ("expiration", "2020-01-01T00:00:00Z"),
            ],
        ),
        token_secret("signng", &[("usage-bootstrap-signing", "true")]),
        token_secret("validd", &[("usage-bootstrap-authentication", "true")]),
    ] {
        admin
            .create_typed(&ctx(), &s, &CreateOptions::default())
            .await
            .unwrap();
    }
    eventually("valid Secret token accepted", WAIT, || async {
        authenticates(&url, &ca, "validd.0123456789abcdef")
            .await
            .then_some(())
    })
    .await;
    for t in ["expird.0123456789abcdef", "signng.0123456789abcdef"] {
        assert!(!authenticates(&url, &ca, t).await, "{t}");
    }
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();

    // 7. Without agent join, `token create` fails with the fix and deletes
    //    the Secret again: no dormant token goes live on a later
    //    `--enable-agent-join` restart.
    let dir = test_dir("token-nojoin");
    let mut config = ServerConfig::for_tests(dir.join("server"));
    config.node_name = "cp".to_owned();
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let kc = server.kubeconfig_path().to_str().unwrap().to_owned();
    let (code, out) = cli(&["token", "create", "--kubeconfig", &kc, "-o", "json"]).await;
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("does not accept") && out.contains("--enable-agent-join"),
        "{out}"
    );
    assert!(
        !out.contains("K10"),
        "no join command for a dead token: {out}"
    );
    let (code, out) = cli(&["token", "list", "--kubeconfig", &kc, "-o", "json"]).await;
    assert_eq!(code, 0, "{out}");
    let listed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(listed["tokens"], serde_json::json!([]), "{out}");
    server.shutdown().await.unwrap();
}
