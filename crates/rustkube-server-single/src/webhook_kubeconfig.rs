//! Hardened webhook kubeconfig parsing, URL validation, and `rustls` client TLS
//! configuration (including optional mTLS client certificates and CA/token file
//! paths) shared by `TokenReview`, `SubjectAccessReview`, and audit webhooks.

use std::path::Path;
use std::sync::Arc;

use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use crate::audit_policy::parse_yaml_or_json;
use crate::error::{ServerError, err_config};
use crate::webhook_auth::{WebhookEndpoint, decode_base64_standard, read_bounded_config_file};

/// Validates that `server` is a syntactically valid `http://` or `https://` URL
/// with a non-empty host.
///
/// # Errors
/// [`ServerError`] on malformed URL, unsupported scheme, or missing host.
pub(crate) fn validate_webhook_url(server: &str) -> Result<(), ServerError> {
    if server.is_empty() || server.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(err_config(
            "webhook URL must be non-empty without whitespace or control characters",
        ));
    }
    let uri: http::Uri = server
        .parse()
        .map_err(|e| err_config(format!("invalid webhook URL: {e}")))?;
    match uri.scheme_str() {
        Some("http" | "https") => {}
        Some(other) => {
            return Err(err_config(format!(
                "unsupported webhook URL scheme {other:?} (expected http or https)"
            )));
        }
        None => return Err(err_config("webhook URL missing http:// or https:// scheme")),
    }
    if uri.host().is_none_or(str::is_empty) {
        return Err(err_config("webhook URL missing host"));
    }
    Ok(())
}

/// Parses a Kubernetes webhook kubeconfig string (YAML or JSON).
///
/// When `base_dir` is `Some`, relative `certificate-authority`,
/// `client-certificate`, `client-key`, and `tokenFile` paths are resolved
/// against `base_dir` (matching upstream `client-go`). Honors `current-context`
/// when present and falls back to `clusters[0]` / `users[0]` otherwise.
///
/// # Errors
/// [`ServerError`] on malformed kubeconfig, invalid URL, unsupported
/// `insecure-skip-tls-verify: true`, malformed base64/UTF-8, conflicting inline
/// and file-path entries, or missing/invalid PEM material.
pub(crate) fn parse_kubeconfig_with_base(
    raw: &str,
    base_dir: Option<&Path>,
) -> Result<WebhookEndpoint, ServerError> {
    let val = parse_yaml_or_json(raw)?;
    let (cluster_name, user_name) = resolve_context_names(&val)?;
    let cluster = select_named_or_first(&val, "clusters", "cluster", cluster_name.as_deref())
        .ok_or_else(|| err_config("webhook kubeconfig missing cluster entry"))?;
    let server = cluster
        .get("server")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err_config("webhook kubeconfig missing cluster.server"))?
        .to_owned();
    let insecure_skip_tls_verify = cluster
        .get("insecure-skip-tls-verify")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if insecure_skip_tls_verify {
        return Err(err_config(
            "webhook kubeconfig `insecure-skip-tls-verify: true` is not supported; configure `certificate-authority` or `certificate-authority-data`",
        ));
    }
    let ca_pem = load_pem_field(
        cluster,
        "certificate-authority-data",
        "certificate-authority",
        base_dir,
    )?;

    let user = select_named_or_first(&val, "users", "user", user_name.as_deref());
    let bearer_token = match user {
        Some(u) => load_token_field(u, base_dir)?,
        None => None,
    };
    let (client_cert, client_key) = match user {
        Some(u) => (
            load_pem_field(u, "client-certificate-data", "client-certificate", base_dir)?,
            load_pem_field(u, "client-key-data", "client-key", base_dir)?,
        ),
        None => (None, None),
    };

    let ep = WebhookEndpoint::new(server, bearer_token, ca_pem, false)?;
    match (client_cert, client_key) {
        (Some(cert), Some(key)) => ep.with_client_cert(cert, key),
        (None, None) => Ok(ep),
        (Some(_), None) => Err(err_config(
            "webhook kubeconfig sets client certificate without client key",
        )),
        (None, Some(_)) => Err(err_config(
            "webhook kubeconfig sets client key without client certificate",
        )),
    }
}

fn resolve_context_names(
    val: &serde_json::Value,
) -> Result<(Option<String>, Option<String>), ServerError> {
    let Some(current) = val
        .get("current-context")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok((None, None));
    };
    let ctx = select_named(&val["contexts"], "context", current).ok_or_else(|| {
        err_config(format!(
            "webhook kubeconfig current-context {current:?} not found in contexts"
        ))
    })?;
    let cluster = ctx
        .get("cluster")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let user = ctx
        .get("user")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Ok((cluster, user))
}

fn select_named<'a>(
    list: &'a serde_json::Value,
    inner_key: &str,
    name: &str,
) -> Option<&'a serde_json::Value> {
    list.as_array()?.iter().find_map(|entry| {
        (entry.get("name").and_then(serde_json::Value::as_str) == Some(name))
            .then(|| entry.get(inner_key))
            .flatten()
    })
}

fn select_named_or_first<'a>(
    val: &'a serde_json::Value,
    list_key: &str,
    inner_key: &str,
    name: Option<&str>,
) -> Option<&'a serde_json::Value> {
    let list = val.get(list_key)?;
    if let Some(n) = name {
        return select_named(list, inner_key, n);
    }
    list.as_array()?.first()?.get(inner_key)
}

fn load_pem_field(
    obj: &serde_json::Value,
    data_key: &str,
    file_key: &str,
    base_dir: Option<&Path>,
) -> Result<Option<String>, ServerError> {
    let data = obj
        .get(data_key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty());
    let file = obj
        .get(file_key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty());
    match (data, file) {
        (Some(_), Some(_)) => Err(err_config(format!(
            "webhook kubeconfig must not set both {data_key} and {file_key}"
        ))),
        (Some(b64), None) => {
            let bytes = decode_base64_standard(b64).map_err(|_decode_err| {
                err_config(format!("webhook kubeconfig invalid base64 in {data_key}"))
            })?;
            let pem = String::from_utf8(bytes).map_err(|_utf8_err| {
                err_config(format!("webhook kubeconfig non-UTF-8 PEM in {data_key}"))
            })?;
            Ok(Some(pem))
        }
        (None, Some(rel)) => {
            let p = Path::new(rel);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                base_dir
                    .ok_or_else(|| {
                        err_config(format!(
                            "webhook kubeconfig relative {file_key} requires loading from a file"
                        ))
                    })?
                    .join(p)
            };
            read_bounded_config_file(&resolved, file_key).map(Some)
        }
        (None, None) => Ok(None),
    }
}

fn load_token_field(
    user: &serde_json::Value,
    base_dir: Option<&Path>,
) -> Result<Option<String>, ServerError> {
    let inline = user
        .get("token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty());
    let file = user
        .get("tokenFile")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty());
    match (inline, file) {
        (Some(_), Some(_)) => Err(err_config(
            "webhook kubeconfig must not set both user.token and user.tokenFile",
        )),
        (Some(tok), None) => Ok(Some(tok.to_owned())),
        (None, Some(rel)) => {
            let p = Path::new(rel);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                base_dir
                    .ok_or_else(|| {
                        err_config(
                            "webhook kubeconfig relative user.tokenFile requires loading from a file",
                        )
                    })?
                    .join(p)
            };
            let raw = read_bounded_config_file(&resolved, "user.tokenFile")?;
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty() {
                return Err(err_config("webhook kubeconfig user.tokenFile is empty"));
            }
            Ok(Some(trimmed))
        }
        (None, None) => Ok(None),
    }
}

fn decode_private_key_pem(pem: &str) -> Result<PrivateKeyDer<'static>, String> {
    if let Ok(der) = rk_authn::decode_pem_single_secret(pem, "PRIVATE KEY") {
        return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec())));
    }
    if let Ok(der) = rk_authn::decode_pem_single_secret(pem, "RSA PRIVATE KEY") {
        return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der.to_vec())));
    }
    if let Ok(der) = rk_authn::decode_pem_single_secret(pem, "EC PRIVATE KEY") {
        return Ok(PrivateKeyDer::Sec1(
            rustls_pki_types::PrivateSec1KeyDer::from(der.to_vec()),
        ));
    }
    Err(
        "webhook client key PEM must contain PRIVATE KEY, RSA PRIVATE KEY, or EC PRIVATE KEY"
            .to_owned(),
    )
}

/// Builds a `rustls::ClientConfig` for a webhook endpoint (CA roots + optional mTLS identity).
///
/// # Errors
/// Returns a descriptive error string on invalid CA PEM, client cert/key PEM, or TLS setup.
pub(crate) fn build_tls_config(
    ca_pem: Option<&str>,
    client_cert_pem: Option<&str>,
    client_key_pem: Option<&Zeroizing<String>>,
) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(pem) = ca_pem {
        let certs = rk_authn::decode_pem_all(pem, "CERTIFICATE")
            .map_err(|e| format!("decode webhook CA PEM: {e}"))?;
        if certs.is_empty() {
            return Err("webhook CA PEM contains no CERTIFICATE blocks".to_owned());
        }
        for cert in certs {
            roots
                .add(CertificateDer::from(cert))
                .map_err(|e| format!("add webhook CA cert: {e}"))?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions: {e}"))?
        .with_root_certificates(roots);
    let mut cfg = match (client_cert_pem, client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let chain: Vec<CertificateDer<'static>> =
                rk_authn::decode_pem_all(cert_pem, "CERTIFICATE")
                    .map_err(|e| format!("decode webhook client cert PEM: {e}"))?
                    .into_iter()
                    .map(CertificateDer::from)
                    .collect();
            if chain.is_empty() {
                return Err("webhook client cert PEM contains no CERTIFICATE blocks".to_owned());
            }
            let key = decode_private_key_pem(key_pem.as_str())?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| format!("configure webhook mTLS client cert: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err("webhook client cert and key must both be set".to_owned()),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}
