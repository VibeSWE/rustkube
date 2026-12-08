//! `rustkube token create|list|delete`: bootstrap tokens for adding nodes.
//!
//! `create` stores a kubeadm-style `kube-system/bootstrap-token-<id>`
//! Secret (`usage-bootstrap-authentication: "true"`, `expiration` = now +
//! `--ttl`) through the admin kubeconfig and prints the whole join command
//! `RUSTKUBE_JOIN_TOKEN=K10<ca-hash>::<id>.<secret> rustkube agent --join
//! https://<server>`: the token travels in the environment, never in the
//! long-running agent's argv (`ps`, `/proc/<pid>/cmdline`). `<ca-hash>` is
//! kubeadm's `--discovery-token-ca-cert-hash`: the SHA-256 of the cluster
//! CA's `SubjectPublicKeyInfo` ([`ca_spki_hash`]; `openssl x509 -pubkey
//! -noout -in ca.crt | openssl pkey -pubin -outform der | sha256sum`).
//! The server honours such Secrets only in agent-join mode
//! ([`rustkube_server_single::bootstrap_tokens`]): when it does not accept
//! the new token, `create` deletes it again and fails with the fix, so no
//! dormant credential is left to go live on a later `--enable-agent-join`
//! restart. The secret is printed once (the command's output), never by
//! `list` or in an error. Exit codes: `0` ok, `1` kubeconfig / API
//! failure, `2` usage; `-o json` prints one `{"ok":…}` object like the
//! other commands.

use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use rk_api_certificates::CertificateSigningRequest;
use rk_api_core::Secret;
use rk_api_meta::{ObjectMeta, Time};
use rk_client_api::{
    CreateOptions, DeleteOptions, GetOptions, ListOptions, NamespaceScope, RequestContext, RkClient,
};
use rk_client_remote::{CaTrust, RemoteClient, RemoteClientConfig};
use rk_controller_manager::resource::Kube;
use rustkube_server_single::bootstrap_tokens::{
    BOOTSTRAP_TOKEN_NAMESPACE as NS, BOOTSTRAP_TOKEN_SECRET_PREFIX as PREFIX,
    BOOTSTRAP_TOKEN_SECRET_TYPE as TYPE,
};
use zeroize::Zeroizing;

use crate::json::{self, Obj};

/// Usage of `rustkube token`.
pub const USAGE: &str = "\
usage: rustkube token create [--ttl DURATION] [--description TEXT] [--kubeconfig PATH] [-o json]
       rustkube token list   [--kubeconfig PATH] [-o json]
       rustkube token delete <ID> [--kubeconfig PATH] [-o json]

Bootstrap tokens let `rustkube agent --join` add worker nodes. Run on the
control plane; the server must run with --enable-agent-join.

  --ttl <DURATION>      lifetime, e.g. 24h, 90m, 1h30m, at most 87600h;
                        0 = never expires (default: 24h)
  --description <TEXT>  shown by `token list`
  --kubeconfig <PATH>   admin kubeconfig (default: <data-dir>/admin.kubeconfig)
  --data-dir <PATH>     server data dir (default: the server's default)
  -o json               one JSON object on stdout
";

/// Default `--ttl` (kubeadm's).
pub const DEFAULT_TTL: Duration = Duration::from_secs(24 * 3600);
/// Prefix of a join token (`K10<ca-hash>::<id>.<secret>`).
pub const JOIN_TOKEN_PREFIX: &str = "K10";
/// Environment variable `rustkube agent --join` reads the join token from
/// (the printed join command sets it, keeping the secret off argv).
pub const JOIN_TOKEN_ENV: &str = "RUSTKUBE_JOIN_TOKEN";
/// Longest `--ttl` (10 years).
const MAX_TTL: Duration = Duration::from_secs(87_600 * 3600);
/// How long `create` waits for the server to accept a new token.
const ACCEPT_WAIT: Duration = Duration::from_secs(5);

/// Lowercase hex SHA-256 of a certificate's DER `SubjectPublicKeyInfo`
/// (kubeadm's `--discovery-token-ca-cert-hash`, without `sha256:`);
/// `None` when `cert_der` is not a certificate.
#[must_use]
pub fn ca_spki_hash(cert_der: &[u8]) -> Option<String> {
    rk_authn::parse_certificate(cert_der)
        .ok()
        .map(|c| rk_authn::sha256_hex(&c.subject_public_key_info_der))
}

/// A join token: pinned cluster CA hash + bootstrap token.
pub struct JoinToken {
    /// [`ca_spki_hash`] of the cluster CA.
    pub ca_hash: String,
    /// `<id>.<secret>`.
    pub token: Zeroizing<String>,
}

impl core::fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "JoinToken {{ ca_hash: {}, token: [REDACTED] }}",
            self.ca_hash
        )
    }
}

impl JoinToken {
    /// `K10<ca_hash>::<token>`.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{JOIN_TOKEN_PREFIX}{}::{}",
            self.ca_hash,
            self.token.as_str()
        ))
    }

    /// Parses `K10<64 lowercase hex>::<id>.<secret>`.
    ///
    /// # Errors
    /// What is malformed; never the token's secret.
    pub fn parse(s: &str) -> Result<Self, String> {
        let form = "the join token must be K10<64 hex CA hash>::<6 [a-z0-9]>.<16 [a-z0-9]>, as \
                    printed by `rustkube token create`";
        let (hash, token) = s
            .strip_prefix(JOIN_TOKEN_PREFIX)
            .and_then(|b| b.split_once("::"))
            .ok_or(form)?;
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if hash.len() != 64
            || !hash.bytes().all(hex)
            || rk_authn::BootstrapToken::parse(token).is_err()
        {
            return Err(form.to_owned());
        }
        Ok(Self {
            ca_hash: hash.to_owned(),
            token: Zeroizing::new(token.to_owned()),
        })
    }
}

#[derive(Debug)]
enum Sub {
    Create(Duration, Option<String>),
    List,
    Delete(String),
}

/// Parses `--ttl`: `0`, or `<n>h|m|s` segments (`1h30m`).
fn parse_ttl(raw: &str) -> Result<Duration, String> {
    if raw == "0" {
        return Ok(Duration::ZERO);
    }
    let bad = || format!("invalid --ttl {raw:?} (e.g. 24h, 90m, 1h30m, or 0)");
    let (mut total, mut n) = (0u64, None::<u64>);
    for c in raw.chars() {
        let unit = match c {
            '0'..='9' => {
                let d = u64::from(c.to_digit(10).unwrap_or(0));
                let v = n
                    .unwrap_or(0)
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(d));
                n = Some(v.ok_or_else(bad)?);
                continue;
            }
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return Err(bad()),
        };
        let add = n
            .take()
            .ok_or_else(bad)?
            .checked_mul(unit)
            .ok_or_else(bad)?;
        total = total.checked_add(add).ok_or_else(bad)?;
    }
    if n.is_some() || total == 0 {
        return Err(bad());
    }
    let ttl = Duration::from_secs(total);
    if ttl > MAX_TTL {
        return Err(format!(
            "--ttl {raw:?} is too long (at most 87600h; 0 = never expires)"
        ));
    }
    Ok(ttl)
}

fn parse(args: &[String]) -> Result<Option<(Sub, PathBuf)>, String> {
    let (mut ttl, mut desc, mut kubeconfig, mut data_dir, mut pos) =
        (None, None, None, None, Vec::new());
    let mut it = args.iter();
    let sub = it
        .next()
        .ok_or("missing `token` command (create, list or delete)")?;
    while let Some(arg) = it.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(None);
        }
        if !arg.starts_with('-') {
            pos.push(arg.clone());
            continue;
        }
        let (flag, value) = match arg.split_once('=') {
            Some((k, v)) => (k, v.to_owned()),
            None => (
                arg.as_str(),
                it.next()
                    .filter(|v| !v.starts_with("--"))
                    .ok_or_else(|| format!("missing value for {arg}"))?
                    .clone(),
            ),
        };
        match flag {
            "--ttl" => ttl = Some(parse_ttl(&value)?),
            "--description" => desc = Some(value),
            "--kubeconfig" => kubeconfig = Some(PathBuf::from(value)),
            "--data-dir" => data_dir = Some(PathBuf::from(value)),
            "-o" | "--output" if value == "json" || value == "text" => {}
            other => return Err(format!("unrecognized flag or value: {other}")),
        }
    }
    let create_only = ttl.is_some() || desc.is_some();
    let sub = match (sub.as_str(), pos.as_slice()) {
        ("-h" | "--help", _) => return Ok(None),
        ("create", []) => Sub::Create(ttl.unwrap_or(DEFAULT_TTL), desc),
        ("list", []) if !create_only => Sub::List,
        // Never echo the argument: it may be a whole `<id>.<secret>`.
        ("delete", [id]) if !create_only => {
            if id.len() != 6
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                return Err("token delete takes the 6-character token ID".to_owned());
            }
            Sub::Delete(id.clone())
        }
        _ => {
            return Err("bad `token` arguments (see --help)".to_owned());
        }
    };
    let kubeconfig = kubeconfig.unwrap_or_else(|| {
        data_dir
            .unwrap_or_else(rustkube_server_single::cli::default_data_dir)
            .join("admin.kubeconfig")
    });
    Ok(Some((sub, kubeconfig)))
}

/// `n` uniformly random `[a-z0-9]` characters from the system CSPRNG.
fn random_chars(n: usize) -> Result<Zeroizing<String>, String> {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let rng = ring::rand::SystemRandom::new();
    let mut out = Zeroizing::new(String::with_capacity(n));
    let mut buf = Zeroizing::new([0u8; 64]);
    while out.len() < n {
        ring::rand::SecureRandom::fill(&rng, buf.as_mut_slice())
            .map_err(|_e| "the system random number generator failed".to_owned())?;
        // 252 = 7 * 36: rejection sampling keeps every character equally likely.
        for &b in buf.iter().filter(|&&b| b < 252).take(n - out.len()) {
            out.push(char::from(
                ALPHABET.get(usize::from(b % 36)).copied().unwrap_or(b'a'),
            ));
        }
    }
    Ok(out)
}

/// A failure: JSON `kind` (`io` / `api`) and message (cause + fix).
type Failure = (&'static str, String);

/// The single CA certificate (DER) in a PEM / DER bundle.
fn cluster_ca_der(bundle: &[u8]) -> Result<Vec<u8>, String> {
    let ders = match core::str::from_utf8(bundle) {
        Ok(text) if text.contains("-----BEGIN") => {
            rk_authn::decode_pem_all(text, "CERTIFICATE").map_err(|e| format!("CA bundle: {e}"))?
        }
        _ => vec![bundle.to_vec()],
    };
    let mut cas = ders
        .into_iter()
        .filter(|d| rk_authn::parse_certificate(d).is_ok_and(|c| c.is_ca()));
    match (cas.next(), cas.next()) {
        (Some(ca), None) => Ok(ca),
        _ => Err(
            "certificate-authority must hold exactly one CA certificate (the cluster CA, as \
                  in the server's admin.kubeconfig)"
                .to_owned(),
        ),
    }
}

/// The admin client, server URL and cluster CA (PEM, hash) of a kubeconfig.
struct Cluster {
    client: RemoteClient,
    server: String,
    ca_pem: String,
    ca_hash: String,
}

fn connect(path: &std::path::Path) -> Result<Cluster, Failure> {
    let ctx = |e: String| {
        let msg = format!(
            "{}: {e}\nfix: run this on the control plane as the user that started the server, \
             or pass --kubeconfig PATH (or --data-dir DIR)",
            path.display()
        );
        ("io", msg)
    };
    let cfg = RemoteClientConfig::from_kubeconfig_file(path).map_err(|e| ctx(e.to_string()))?;
    let bundle = match &cfg.ca_trust {
        CaTrust::Pem(p) => p.clone(),
        CaTrust::Der(d) => d.first().cloned().unwrap_or_default(),
        CaTrust::File(f) => std::fs::read(f).map_err(|e| ctx(format!("{}: {e}", f.display())))?,
        CaTrust::WebPkiRoots | CaTrust::InsecureSkipVerify => {
            return Err(ctx("no certificate-authority to pin".to_owned()));
        }
    };
    let ca_der = cluster_ca_der(&bundle).map_err(ctx)?;
    let ca_hash =
        ca_spki_hash(&ca_der).ok_or_else(|| ctx("unparsable CA certificate".to_owned()))?;
    let server = cfg.server_url.trim_end_matches('/').to_owned();
    let client = RemoteClient::from_config(cfg).map_err(|e| ctx(e.to_string()))?;
    Ok(Cluster {
        client,
        server,
        ca_pem: rk_authn::encode_pem("CERTIFICATE", &ca_der),
        ca_hash,
    })
}

/// `server` with an explicit port, and whether its host is loopback /
/// unspecified (unreachable for remote nodes).
#[must_use]
pub fn join_url(server: &str) -> (String, bool) {
    let auth = server
        .strip_prefix("https://")
        .unwrap_or(server)
        .split('/')
        .next()
        .unwrap_or_default();
    let (host, port) = match auth.strip_prefix('[') {
        Some(v6) => v6
            .split_once(']')
            .map_or((v6, false), |(h, r)| (h, r.starts_with(':'))),
        None => auth
            .rsplit_once(':')
            .map_or((auth, false), |(h, _)| (h, true)),
    };
    let local = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
    let port = if port { "" } else { ":443" };
    (format!("https://{auth}{port}"), local)
}

fn api_fail(what: &str, e: &rk_client_api::ClientError) -> Failure {
    let fix = if e.is_forbidden() || e.is_unauthorized() {
        "\nfix: use the server's admin.kubeconfig (cluster-admin)"
    } else if e.status_code().is_none() {
        "\nfix: check the server is running and reachable at the kubeconfig's server URL"
    } else {
        ""
    };
    ("api", format!("{what}: {e}{fix}"))
}

/// `Ok(true)` once `token` authenticates at the server (any answer but 401).
async fn accepted(c: &Cluster, token: &str) -> Result<bool, String> {
    let cfg = RemoteClientConfig::new(c.server.clone())
        .map_err(|e| format!("{e}"))?
        .with_ca_pem(c.ca_pem.clone())
        .with_bearer_token(token);
    let probe = RemoteClient::from_config(cfg).map_err(|e| format!("{e}"))?;
    let deadline = Instant::now() + ACCEPT_WAIT;
    loop {
        let r = probe
            .get_typed::<Kube<CertificateSigningRequest>>(
                &RequestContext::default(),
                NamespaceScope::Cluster,
                "rustkube-token-probe",
                &GetOptions::default(),
            )
            .await;
        match r {
            Err(e) if e.is_unauthorized() && Instant::now() < deadline => {}
            Err(e) if e.is_unauthorized() => return Ok(false),
            Err(e) if e.status_code().is_none() => return Err(e.to_string()),
            _ => return Ok(true),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn opt_json(v: Option<&str>) -> String {
    v.map_or_else(|| "null".to_owned(), json::string)
}

async fn create(c: &Cluster, ttl: Duration, desc: Option<&str>) -> Result<String, Failure> {
    let io = |e: String| ("io", e);
    let expires = if ttl.is_zero() {
        None
    } else {
        let at = SystemTime::now()
            .checked_add(ttl)
            .ok_or_else(|| io("--ttl is too long".to_owned()))?;
        let mut b = Vec::new();
        Time::from_system_time(at).write_rfc3339(&mut b);
        Some(String::from_utf8(b).unwrap_or_default())
    };
    let mut attempt = 0;
    let (id, token) = loop {
        attempt += 1;
        let (id, secret) = (random_chars(6).map_err(io)?, random_chars(16).map_err(io)?);
        let mut data = vec![
            ("token-id", id.as_str()),
            ("token-secret", secret.as_str()),
            ("usage-bootstrap-authentication", "true"),
        ];
        data.extend(expires.as_deref().map(|e| ("expiration", e)));
        data.extend(desc.map(|d| ("description", d)));
        let data = data
            .into_iter()
            .map(|(k, v)| (k.to_owned(), Some(v.as_bytes().to_vec())));
        let obj = Kube::new(Secret {
            metadata: ObjectMeta {
                name: format!("{PREFIX}{}", id.as_str()),
                namespace: NS.to_owned(),
                ..ObjectMeta::default()
            },
            type_: TYPE.to_owned(),
            data: Some(data.collect()),
            ..Secret::default()
        });
        let ctx = RequestContext::default();
        match c
            .client
            .create_typed(&ctx, &obj, &CreateOptions::default())
            .await
        {
            Ok(_) => {
                let token = Zeroizing::new(format!("{}.{}", id.as_str(), secret.as_str()));
                break (id.as_str().to_owned(), token);
            }
            // A 6-character ID collision: draw another.
            Err(e) if e.is_already_exists() && attempt < 3 => {}
            Err(e) => return Err(api_fail("cannot create the bootstrap token Secret", &e)),
        }
    };
    let join = JoinToken {
        ca_hash: c.ca_hash.clone(),
        token,
    };
    let (url, local) = join_url(&c.server);
    let mut warnings = Vec::new();
    if local {
        warnings.push(format!(
            "{url} is a loopback address: remote nodes cannot reach it.\nfix: restart the server \
             with --bind-addr 0.0.0.0:6443 --advertise-host <IP or name the nodes can reach> \
             --enable-agent-join, then run `rustkube token create` again"
        ));
    }
    match Box::pin(accepted(c, &join.token)).await {
        Ok(true) => {}
        Ok(false) => {
            // Never leave a dormant credential that a later
            // `--enable-agent-join` restart would turn live.
            let removed = Box::pin(delete(c, &id)).await.is_ok();
            let left = if removed {
                "the token was deleted again"
            } else {
                "deleting it failed: run `rustkube token delete <ID>` (see `token list`)"
            };
            return Err((
                "api",
                format!(
                    "the server does not accept bootstrap tokens: token Secrets are honoured only \
                     in agent-join mode; {left}.\nfix: restart the server with \
                     --enable-agent-join, then run `rustkube token create` again"
                ),
            ));
        }
        Err(e) => warnings.push(format!(
            "could not check the new token against the server: {e}"
        )),
    }
    let command = format!(
        "{JOIN_TOKEN_ENV}={} rustkube agent --join {url}",
        join.encode().as_str()
    );
    let command = Zeroizing::new(command);
    Ok(Obj::new()
        .bool("ok", true)
        .str("command", "token create")
        .str("id", &id)
        .str("token", &join.token)
        .str("ca_cert_hash", &format!("sha256:{}", c.ca_hash))
        .str("server", &url)
        .raw("expires", &opt_json(expires.as_deref()))
        .str("join_command", &command)
        .raw(
            "warnings",
            &json::array(warnings.iter().map(|w| json::string(w))),
        )
        .finish())
}

fn field(s: &Secret, k: &str) -> Option<String> {
    let v = s.data.as_ref()?.get(k)?.as_deref()?;
    core::str::from_utf8(v)
        .ok()
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// Lists token IDs (never secrets) as one JSON object.
async fn list(c: &Cluster) -> Result<String, Failure> {
    let opts = ListOptions {
        field_selector: format!("type={TYPE}"),
        ..ListOptions::default()
    };
    let scope = NamespaceScope::Namespaced(NS.to_owned());
    let items = c
        .client
        .list_typed::<Kube<Secret>>(&RequestContext::default(), scope, &opts)
        .await
        .map_err(|e| api_fail("cannot list bootstrap tokens", &e))?
        .items;
    let now = Time::from_system_time(SystemTime::now()).unix_seconds();
    let rows = items.iter().filter_map(|k| {
        let id = k.0.metadata.name.strip_prefix(PREFIX)?;
        let exp = field(&k.0, "expiration");
        let expired = exp
            .as_deref()
            .and_then(|e| Time::parse(e).ok())
            .is_some_and(|t| t.unix_seconds() <= now);
        let desc = field(&k.0, "description").unwrap_or_default();
        Some(
            Obj::new()
                .str("id", id)
                .raw("expires", &opt_json(exp.as_deref()))
                .bool("expired", expired)
                .str("description", &desc)
                .finish(),
        )
    });
    let rows = json::array(rows);
    Ok(Obj::new()
        .bool("ok", true)
        .str("command", "token list")
        .raw("tokens", &rows)
        .finish())
}

async fn delete(c: &Cluster, id: &str) -> Result<String, Failure> {
    let name = format!("{PREFIX}{id}");
    let scope = NamespaceScope::Namespaced(NS.to_owned());
    let ctx = RequestContext::default();
    match c
        .client
        .delete_typed::<Kube<Secret>>(&ctx, scope, &name, &DeleteOptions::default())
        .await
    {
        Ok(_) => Ok(Obj::new()
            .bool("ok", true)
            .str("command", "token delete")
            .str("id", id)
            .finish()),
        Err(e) if e.is_not_found() => Err((
            "api",
            format!("no bootstrap token {id}\nfix: `rustkube token list` shows the IDs"),
        )),
        Err(e) => Err(api_fail("cannot delete the bootstrap token", &e)),
    }
}

/// Human rendering of a successful result object.
fn print_text(out: &mut dyn Write, err: &mut dyn Write, v: &serde_json::Value) {
    use serde_json::Value;
    let s = |o: &Value, k: &str| {
        o.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let items = |k: &str| {
        v.get(k)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    match s(v, "command").as_str() {
        "token create" => {
            drop(writeln!(out, "{}", s(v, "join_command")));
            let exp = v.get("expires").and_then(Value::as_str);
            let exp = exp.map_or_else(|| "never expires".to_owned(), |e| format!("expires {e}"));
            drop(writeln!(err, "bootstrap token {} {exp}", s(v, "id")));
            for w in items("warnings") {
                drop(writeln!(err, "warning: {}", w.as_str().unwrap_or_default()));
            }
        }
        "token list" => {
            drop(writeln!(out, "{:<8}{:<32}DESCRIPTION", "ID", "EXPIRES"));
            for t in items("tokens") {
                let mut exp = t
                    .get("expires")
                    .and_then(Value::as_str)
                    .unwrap_or("<never>")
                    .to_owned();
                if t.get("expired").and_then(Value::as_bool) == Some(true) {
                    exp.push_str(" (expired)");
                }
                drop(writeln!(
                    out,
                    "{:<8}{exp:<32}{}",
                    s(&t, "id"),
                    s(&t, "description")
                ));
            }
        }
        _ => drop(writeln!(out, "bootstrap token {} deleted", s(v, "id"))),
    }
}

/// Runs `rustkube token …` (`args` after the `token` word).
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let as_json = crate::wants_json(args);
    let (sub, kubeconfig) = match parse(args) {
        Ok(Some(p)) => p,
        Ok(None) => return crate::help(out, USAGE),
        Err(msg) => return crate::usage_or_json(out, err, as_json, "token", &msg, USAGE),
    };
    let command = match &sub {
        Sub::Create(..) => "token create",
        Sub::List => "token list",
        Sub::Delete(_) => "token delete",
    };
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ("io", format!("tokio runtime: {e}")))
        .and_then(|rt| {
            rt.block_on(Box::pin(async {
                let c = connect(&kubeconfig)?;
                match &sub {
                    Sub::Create(ttl, desc) => Box::pin(create(&c, *ttl, desc.as_deref())).await,
                    Sub::List => Box::pin(list(&c)).await,
                    Sub::Delete(id) => Box::pin(delete(&c, id)).await,
                }
            }))
        });
    match result {
        Ok(o) if as_json => {
            drop(writeln!(out, "{o}"));
            0
        }
        Ok(o) => {
            match serde_json::from_str(&o) {
                Ok(v) => print_text(out, err, &v),
                Err(_e) => drop(writeln!(out, "{o}")),
            }
            0
        }
        Err((kind, message)) if as_json => {
            let body = Obj::new()
                .str("kind", kind)
                .num("exit_code", 1)
                .str("message", &message);
            let o = Obj::new().bool("ok", false).str("command", command);
            drop(writeln!(out, "{}", o.raw("error", &body.finish()).finish()));
            1
        }
        Err((_, message)) => {
            drop(writeln!(err, "rustkube {command}: {message}"));
            1
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_ttl_and_subcommands() {
        assert_eq!(parse_ttl("24h").unwrap(), DEFAULT_TTL);
        assert_eq!(parse_ttl("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_ttl("0").unwrap(), Duration::ZERO);
        for bad in ["", "24", "1d", "h", "-1h", "0h", "1hm"] {
            assert!(parse_ttl(bad).is_err(), "{bad}");
        }
        // Near u64::MAX (and anything past 10 years) is a usage error, not
        // an overflow panic when the expiry is computed.
        assert_eq!(parse_ttl("87600h").unwrap(), MAX_TTL);
        for huge in [
            "87601h",
            "18446744073709551615s",
            "5124095576030431h",
            "99999999999999999999h",
        ] {
            assert!(parse_ttl(huge).is_err(), "{huge}");
        }
        let a = [
            "create",
            "--ttl=2h",
            "--description",
            "rack 3",
            "-o",
            "json",
            "--data-dir",
            "/d",
        ];
        let (sub, kc) = parse(&args(&a)).unwrap().unwrap();
        assert!(matches!(&sub, Sub::Create(t, Some(d)) if t.as_secs() == 7200 && d == "rack 3"));
        assert_eq!(kc, PathBuf::from("/d/admin.kubeconfig"));
        let (sub, kc) = parse(&args(&["create", "--kubeconfig", "/k"]))
            .unwrap()
            .unwrap();
        assert!(matches!(sub, Sub::Create(t, None) if t == DEFAULT_TTL));
        assert_eq!(kc, PathBuf::from("/k"));
        assert!(matches!(
            parse(&args(&["list"])).unwrap().unwrap().0,
            Sub::List
        ));
        let (sub, _) = parse(&args(&["delete", "abc123"])).unwrap().unwrap();
        assert!(matches!(sub, Sub::Delete(ref i) if i == "abc123"));
        assert!(parse(&args(&["create", "--help"])).unwrap().is_none());
        for bad in [
            &["frob"][..],
            &["list", "x"],
            &["delete"],
            &["create", "--ttl"],
            &["list", "--ttl", "1h"],
            &[],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    /// Mistyping a full token into `token delete` never echoes its secret.
    #[test]
    fn errors_never_echo_a_secret() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(
            &args(&["delete", "abc123.0123456789abcdef"]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, crate::EXIT_USAGE);
        assert!(!String::from_utf8_lossy(&err).contains("0123456789abcdef"));
        let hash = "ab".repeat(32);
        for bad in [
            format!("K11{hash}::abc123.0123456789abcdef"),
            format!("K10{}::abc123.0123456789abcdef", "AB".repeat(32)),
            format!("K10{hash}abc123.0123456789abcdef"),
            format!("K10{hash}::abc123.0123456789ABCDEF"),
        ] {
            let e = JoinToken::parse(&bad).unwrap_err();
            assert!(!e.contains("0123456789"), "{e}");
        }
    }

    #[test]
    fn join_tokens_and_urls() {
        let hash = "ab".repeat(32);
        let token = Zeroizing::new("abc123.0123456789abcdef".to_owned());
        let back = JoinToken::parse(
            &JoinToken {
                ca_hash: hash.clone(),
                token,
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(back.ca_hash, hash);
        assert_eq!(back.token.as_str(), "abc123.0123456789abcdef");
        assert!(!format!("{back:?}").contains("0123456789abcdef"));
        let (id, secret) = (random_chars(6).unwrap(), random_chars(16).unwrap());
        assert!(rk_authn::BootstrapToken::new(id.as_str(), secret.as_str()).is_ok());
        assert_ne!(random_chars(16).unwrap(), secret);
        let url = |u: &str| join_url(u);
        assert_eq!(
            url("https://10.0.0.5:6443"),
            ("https://10.0.0.5:6443".to_owned(), false)
        );
        assert_eq!(
            url("https://cp.lan"),
            ("https://cp.lan:443".to_owned(), false)
        );
        for local in [
            "https://127.0.0.1:6443",
            "https://localhost/",
            "https://[::1]:6443",
            "https://0.0.0.0:6443",
        ] {
            assert!(url(local).1, "{local}");
        }
        assert!(!url("https://[fd00::5]:6443").1);
    }

    #[test]
    fn ca_bundle_must_hold_exactly_one_ca() {
        let cfg = rk_authn::CaBootstrapConfig::default();
        let ca = rk_authn::ClusterCa::generate(&cfg, &rk_authn::SystemClock).unwrap();
        assert_eq!(
            cluster_ca_der(ca.cert_pem().as_bytes()).unwrap(),
            ca.cert_der()
        );
        assert_eq!(cluster_ca_der(ca.cert_der()).unwrap(), ca.cert_der());
        assert!(cluster_ca_der(format!("{0}{0}", ca.cert_pem()).as_bytes()).is_err());
        // kubeadm's hash: SHA-256 of the SPKI, not of the whole certificate.
        let spki = rk_authn::parse_certificate(ca.cert_der())
            .unwrap()
            .subject_public_key_info_der;
        assert_eq!(
            ca_spki_hash(ca.cert_der()).unwrap(),
            rk_authn::sha256_hex(&spki)
        );
        assert_ne!(
            ca_spki_hash(ca.cert_der()).unwrap(),
            rk_authn::sha256_hex(ca.cert_der())
        );
        assert!(ca_spki_hash(b"not a certificate").is_none());
    }
}
