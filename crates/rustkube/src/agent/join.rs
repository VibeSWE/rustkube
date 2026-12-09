//! `rustkube agent --join URL` with a `K10<ca-hash>::<id>.<secret>` join
//! token: cluster CA discovery pinned by hash (kubeadm
//! `--discovery-token-ca-cert-hash`: SHA-256 of the CA's DER
//! `SubjectPublicKeyInfo`, [`crate::token::ca_spki_hash`]).
//!
//! [`discover_cluster_ca`] fetches the certificate chain the API server
//! presents over TLS WITHOUT trusting it (the handshake signature is still
//! checked against the presented leaf), then [`pin_cluster_ca`] accepts it
//! only when:
//!
//! 1. some certificate in that chain has the pinned SPKI hash, AND it is a
//!    CA (`BasicConstraints cA`) — a hash of the leaf is refused;
//! 2. the leaf is not a node certificate (`O=system:nodes` /
//!    `CN=system:node:*`): kubelet-serving certificates come from the same
//!    cluster CA, so a node must never pass as the API server;
//! 3. the leaf verifies under WebPKI against that CA ALONE as trust anchor
//!    for the URL's host — so a man in the middle that forwards the real
//!    (public) CA certificate next to its own leaf is refused too.
//!
//! The pinned CA is then written to `<data-dir>/pki/ca.crt` and the agent
//! continues exactly like `--server URL --ca-cert <that file>
//! --bootstrap-token <id>.<secret>`: every later connection verifies the
//! server against that CA. The pin is checked on EVERY start: a restart
//! whose stored CA already has the pinned hash ([`stored_ca_matches`])
//! skips only the network fetch; otherwise discovery runs again, and a
//! mismatch is a hard failure. A data dir whose stored CA is ANOTHER
//! cluster's while it holds node credentials is refused before anything is
//! written ([`ensure_cluster_ca`], `agent.join.other-cluster`); credentials
//! are never deleted automatically.
//!
//! A joined node restarts WITHOUT the token (systemd unit, reboot: the
//! token expires after 24 h anyway): `--join URL` alone runs on the stored
//! credentials, trusting the CA pinned at the first join
//! ([`has_stored_join`]).

use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use super::{AgentError, agent_err};

/// File (under `<data-dir>/pki`) the discovered cluster CA is written to.
pub const DISCOVERED_CA_FILE: &str = "ca.crt";
/// Connect / handshake timeout of discovery.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// An actionable join error (diagnose-style `code` / `cause` / `fix`).
#[cold]
#[inline(never)]
fn join_err(code: &str, msg: &str, cause: &str, fix: &str) -> AgentError {
    agent_err(format!(
        "{msg}\n  code: {code}\n  cause: {cause}\n  fix: {fix}"
    ))
}

/// Host and port of an `https://host[:port][/…]` URL.
fn host_port(url: &str) -> Result<(String, u16), AgentError> {
    let bad = || {
        join_err(
            "agent.join.bad-url",
            &format!("--join {url:?} is not an https://HOST[:PORT] URL"),
            "the URL is malformed",
            "use the URL `rustkube token create` printed, e.g. https://10.0.0.5:6443",
        )
    };
    let authority = url
        .strip_prefix("https://")
        .ok_or_else(bad)?
        .split('/')
        .next()
        .unwrap_or_default();
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (h, rest) = v6.split_once(']').ok_or_else(bad)?;
            (h, rest.strip_prefix(':'))
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    let port = port
        .map_or(Ok(443), str::parse::<u16>)
        .map_err(|_e| bad())?;
    if host.is_empty() {
        return Err(bad());
    }
    Ok((host.to_owned(), port))
}

/// The TLS name to verify `host` as.
fn server_name(host: &str) -> Result<ServerName<'static>, AgentError> {
    ServerName::try_from(host.to_owned())
        .map_err(|e| agent_err(format!("--join host {host:?}: {e}")))
}

/// The workspace TLS backend (ring; no aws-lc / post-quantum KEMs), as in
/// `rk-apiserver`.
fn provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

/// Records the presented chain; verifies only the handshake signature.
#[derive(Debug)]
struct CaptureChain {
    chain: Mutex<Vec<CertificateDer<'static>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CaptureChain {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut chain = self.chain.lock().unwrap_or_else(PoisonError::into_inner);
        chain.clear();
        chain.push(end_entity.clone().into_owned());
        chain.extend(intermediates.iter().map(|c| c.clone().into_owned()));
        // Not trusted here: `pin_cluster_ca` decides after the handshake.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Accepts `chain` (leaf first, as presented by `server`) only when it
/// contains a CA certificate whose SHA-256(DER) is `pin` and the leaf
/// verifies against that CA alone for `name` (see the module docs).
/// Returns the CA's DER.
///
/// # Errors
/// A hash mismatch, a pinned leaf, or a leaf the pinned CA did not issue.
pub fn pin_cluster_ca(
    chain: &[CertificateDer<'static>],
    name: &ServerName<'static>,
    pin: &str,
    server: &str,
) -> Result<Vec<u8>, AgentError> {
    let fix = "run `rustkube token create` on the control plane again and use the exact command \
               it prints; never work around this check";
    let hash = |c: &CertificateDer<'_>| crate::token::ca_spki_hash(c.as_ref());
    let Some(ca) = chain.iter().find(|c| hash(c).as_deref() == Some(pin)) else {
        let served: Vec<String> = chain
            .iter()
            .map(|c| hash(c).unwrap_or_else(|| "unparsable".to_owned()))
            .collect();
        return Err(join_err(
            "agent.join.ca-pin-mismatch",
            &format!(
                "{server} presented no certificate with the --token CA hash {pin} (presented: {})",
                served.join(", ")
            ),
            "the token belongs to another cluster, the cluster CA changed, or something between \
             this host and the server is intercepting TLS",
            fix,
        ));
    };
    if !rk_authn::parse_certificate(ca.as_ref()).is_ok_and(|c| c.is_ca()) {
        return Err(join_err(
            "agent.join.ca-pin-not-ca",
            "the --token CA hash matches a non-CA certificate (e.g. the server's own leaf)",
            "the hash must be of the cluster CA certificate",
            fix,
        ));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca.clone())
        .map_err(|e| agent_err(format!("pinned CA is unusable as a trust anchor: {e}")))?;
    let provider = provider();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|e| agent_err(format!("pinned CA verifier: {e}")))?;
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or_else(|| agent_err("the server presented no certificate"))?;
    let leaf_cert = rk_authn::parse_certificate(leaf.as_ref())
        .map_err(|e| agent_err(format!("{server}'s certificate is unparsable: {e}")))?;
    if leaf_cert.subject_orgs.iter().any(|o| o == "system:nodes")
        || leaf_cert
            .subject_cn
            .as_deref()
            .is_some_and(|cn| cn.starts_with("system:node:"))
    {
        return Err(join_err(
            "agent.join.node-certificate",
            &format!("{server} presented a NODE certificate, not the API server's"),
            "a node (kubelet-serving) certificate from the cluster CA is posing as the API \
             server: the --join address reaches a node, or a node is intercepting TLS",
            "use the control plane's address `rustkube token create` printed, and investigate \
             the node that answered",
        ));
    }
    verifier
        .verify_server_cert(leaf, intermediates, name, &[], UnixTime::now())
        .map_err(|e| {
            join_err(
                "agent.join.ca-pin-untrusted-leaf",
                &format!("{server}'s certificate does not verify against the pinned CA: {e}"),
                "the server certificate was not issued by the pinned cluster CA for this \
                 address (interception, or a URL/IP the server certificate does not name)",
                "use the --join URL `rustkube token create` printed; if the server's address \
                 changed, restart it with --advertise-host <that address> and create a new token",
            )
        })?;
    Ok(ca.to_vec())
}

/// `true` when `ca_file` holds exactly one CA certificate whose SPKI hash
/// is `pin` (a previous discovery's result): the restart then skips the
/// network fetch.
#[must_use]
pub fn stored_ca_matches(ca_file: &Path, pin: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(ca_file) else {
        return false;
    };
    match rk_authn::decode_pem_all(&text, "CERTIFICATE").as_deref() {
        Ok([der]) => {
            rk_authn::parse_certificate(der).is_ok_and(|c| c.is_ca())
                && crate::token::ca_spki_hash(der).as_deref() == Some(pin)
        }
        _ => false,
    }
}

/// `true` when `<data_dir>/pki` holds a node credential (client or
/// serving certificate): the data dir has joined a cluster.
#[must_use]
pub fn has_node_credentials(data_dir: &Path) -> bool {
    let pki = data_dir.join("pki");
    [
        super::CLIENT_CERT_FILE,
        super::kubelet_endpoint::SERVING_CERT_FILE,
    ]
    .iter()
    .any(|f| pki.join(f).symlink_metadata().is_ok())
}

/// `true` when `<data_dir>` holds a completed join: the pinned CA
/// ([`DISCOVERED_CA_FILE`]) and the node client certificate. `--join`
/// without a token then restarts on them.
#[must_use]
pub fn has_stored_join(data_dir: &Path) -> bool {
    let pki = data_dir.join("pki");
    [DISCOVERED_CA_FILE, super::CLIENT_CERT_FILE]
        .iter()
        .all(|f| pki.join(f).symlink_metadata().is_ok())
}

/// Makes `ca_file` (`<data_dir>/pki/`[`DISCOVERED_CA_FILE`]) the CA pinned
/// by `pin`: a stored CA with that hash is kept (no network); a stored CA of
/// ANOTHER cluster next to node credentials ([`has_node_credentials`]) is
/// refused before anything is written; otherwise the CA is discovered
/// ([`discover_cluster_ca`]).
///
/// # Errors
/// `agent.join.other-cluster`, or a discovery failure.
pub fn ensure_cluster_ca(
    server: &str,
    ca_file: &Path,
    pin: &str,
    data_dir: &Path,
) -> Result<(), AgentError> {
    if stored_ca_matches(ca_file, pin) {
        return Ok(());
    }
    if ca_file.symlink_metadata().is_ok() && has_node_credentials(data_dir) {
        let stored = std::fs::read_to_string(ca_file)
            .ok()
            .and_then(|t| rk_authn::decode_pem_all(&t, "CERTIFICATE").ok())
            .and_then(|ders| {
                ders.first()
                    .and_then(|d| crate::token::ca_spki_hash(d.as_slice()))
            })
            .unwrap_or_else(|| "unreadable".to_owned());
        let dir = data_dir.display();
        return Err(join_err(
            "agent.join.other-cluster",
            &format!(
                "{dir} belongs to another cluster (CA hash {stored}); the join token pins CA \
                 hash {pin}"
            ),
            "this data dir holds node credentials issued by another cluster's CA, which this \
             cluster rejects",
            &format!(
                "to join this cluster, stop the agent and remove {dir} (or use a fresh \
                 --data-dir); to rejoin the old cluster, use a token of that cluster"
            ),
        ));
    }
    discover_cluster_ca(server, pin, data_dir).map(drop)
}

/// The bootstrap credential was rejected (`401`) during TLS bootstrap.
#[cold]
#[inline(never)]
#[must_use]
pub fn token_rejected(server: &str, e: &AgentError) -> AgentError {
    join_err(
        "agent.join.token-rejected",
        &format!("{server} rejected the bootstrap token: {e}"),
        "the join token is unknown, expired or revoked",
        "run `rustkube token create` on the control plane and use the command it prints",
    )
}

/// `--join` without a token whose stored client certificate is no longer
/// usable (expired, or for another node name).
#[cold]
#[inline(never)]
#[must_use]
pub fn needs_token(data_dir: &Path) -> AgentError {
    join_err(
        "agent.join.needs-token",
        &format!(
            "{}/pki holds no usable node client certificate and no join token was given",
            data_dir.display()
        ),
        "a restart without the join token reuses the node's own certificate, which is expired \
         or for another --node-name",
        "run `rustkube token create` on the control plane and use the command it prints (with \
         the same --data-dir)",
    )
}

/// Fetches `server`'s presented chain over an untrusted TLS handshake.
fn fetch_chain(
    host: &str,
    port: u16,
    name: &ServerName<'static>,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let provider = provider();
    let capture = Arc::new(CaptureChain {
        chain: Mutex::new(Vec::new()),
        provider: Arc::clone(&provider),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("{e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&capture) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    let config = Arc::new(config);
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?
        .collect();
    let mut last = format!("{host} resolved to no address");
    for addr in addrs {
        let mut sock = match TcpStream::connect_timeout(&addr, DISCOVERY_TIMEOUT) {
            Ok(s) => s,
            Err(e) => {
                last = format!("connect {addr}: {e}");
                continue;
            }
        };
        sock.set_read_timeout(Some(DISCOVERY_TIMEOUT))
            .and_then(|()| sock.set_write_timeout(Some(DISCOVERY_TIMEOUT)))
            .map_err(|e| format!("{e}"))?;
        let mut conn = rustls::ClientConnection::new(Arc::clone(&config), name.clone())
            .map_err(|e| format!("{e}"))?;
        while conn.is_handshaking() {
            conn.complete_io(&mut sock)
                .map_err(|e| format!("TLS handshake with {addr}: {e}"))?;
        }
        conn.send_close_notify();
        while conn.wants_write() && conn.write_tls(&mut sock).is_ok() {}
        let chain =
            core::mem::take(&mut *capture.chain.lock().unwrap_or_else(PoisonError::into_inner));
        return Ok(chain);
    }
    Err(last)
}

/// Discovers the cluster CA of `server` pinned by `pin` (see the module
/// docs) and writes it as PEM to `<data_dir>/pki/`[`DISCOVERED_CA_FILE`]
/// (`0600`, atomic). Returns the CA's DER.
///
/// # Errors
/// The server is unreachable, or the pin does not hold.
pub fn discover_cluster_ca(
    server: &str,
    pin: &str,
    data_dir: &Path,
) -> Result<Vec<u8>, AgentError> {
    let (host, port) = host_port(server)?;
    let name = server_name(&host)?;
    let chain = fetch_chain(&host, port, &name).map_err(|e| {
        join_err(
            "agent.join.unreachable",
            &format!("cannot fetch the server certificate from {server}: {e}"),
            "the control plane is not reachable from this host",
            "check the server runs with --bind-addr 0.0.0.0:6443 and that this host can reach \
             the --join address and port (firewall, routing)",
        )
    })?;
    let ca = pin_cluster_ca(&chain, &name, pin, server)?;
    let pem = rk_authn::encode_pem("CERTIFICATE", &ca);
    let (dir, pki_dir) = super::open_pki_dir(data_dir)?;
    super::write_private_file(&dir, &pki_dir, DISCOVERED_CA_FILE, pem.as_bytes())?;
    Ok(ca)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock};

    use super::*;

    fn ca() -> ClusterCa {
        ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap()
    }

    fn leaf(ca: &ClusterCa) -> CertificateDer<'static> {
        let spec = LeafCertSpec::server(
            "kube-apiserver",
            vec!["cp.lan".to_owned()],
            vec!["10.0.0.5".parse().unwrap()],
        );
        CertificateDer::from(ca.sign_leaf(&spec, &SystemClock).unwrap().cert_der)
    }

    fn der(ca: &ClusterCa) -> CertificateDer<'static> {
        CertificateDer::from(ca.cert_der().to_vec())
    }

    fn ip() -> ServerName<'static> {
        server_name("10.0.0.5").unwrap()
    }

    fn spki(der: &[u8]) -> String {
        crate::token::ca_spki_hash(der).unwrap()
    }

    #[test]
    fn pinned_ca_that_issued_the_leaf_is_accepted() {
        let ca = ca();
        let pin = spki(ca.cert_der());
        let chain = [leaf(&ca), der(&ca)];
        assert_eq!(
            pin_cluster_ca(&chain, &ip(), &pin, "s").unwrap(),
            ca.cert_der()
        );
        let dns = server_name("cp.lan").unwrap();
        assert!(pin_cluster_ca(&chain, &dns, &pin, "s").is_ok());
    }

    #[test]
    fn hash_mismatch_is_a_hard_failure() {
        let ca = ca();
        let chain = [leaf(&ca), der(&ca)];
        let e = pin_cluster_ca(&chain, &ip(), &"00".repeat(32), "s").unwrap_err();
        assert!(e.to_string().contains("agent.join.ca-pin-mismatch"), "{e}");
        // The pin is the SPKI hash (kubeadm's), not a hash of the whole cert.
        let whole = rk_authn::sha256_hex(ca.cert_der());
        assert!(pin_cluster_ca(&chain, &ip(), &whole, "s").is_err());
    }

    /// A hash of the leaf (not a CA) is never accepted as the pin.
    #[test]
    fn pinning_the_leaf_is_refused() {
        let ca = ca();
        let l = leaf(&ca);
        let pin = spki(l.as_ref());
        let e = pin_cluster_ca(&[l, der(&ca)], &ip(), &pin, "s").unwrap_err();
        assert!(e.to_string().contains("agent.join.ca-pin-not-ca"), "{e}");
    }

    /// A man in the middle presenting the REAL cluster CA next to its own
    /// leaf (issued by another CA) is refused.
    #[test]
    fn real_ca_next_to_a_foreign_leaf_is_refused() {
        let (real, evil) = (ca(), ca());
        let pin = spki(real.cert_der());
        let chain = [leaf(&evil), der(&real)];
        let e = pin_cluster_ca(&chain, &ip(), &pin, "s").unwrap_err();
        assert!(
            e.to_string().contains("agent.join.ca-pin-untrusted-leaf"),
            "{e}"
        );
        // ...and a leaf of the pinned CA for another address too.
        let other = server_name("10.0.0.6").unwrap();
        assert!(pin_cluster_ca(&[leaf(&real), der(&real)], &other, &pin, "s").is_err());
    }

    /// A node's kubelet-serving certificate from the SAME cluster CA, valid
    /// for the address, is never accepted as the API server.
    #[test]
    fn node_certificate_posing_as_the_api_server_is_refused() {
        let ca = ca();
        let pin = spki(ca.cert_der());
        for (cn, orgs) in [
            ("system:node:w1", vec!["system:nodes".to_owned()]),
            ("system:node:w1", Vec::new()),
            ("kube-apiserver", vec!["system:nodes".to_owned()]),
        ] {
            let mut spec = LeafCertSpec::server(cn, Vec::new(), vec!["10.0.0.5".parse().unwrap()]);
            spec.organizations = orgs;
            let node = CertificateDer::from(ca.sign_leaf(&spec, &SystemClock).unwrap().cert_der);
            let e = pin_cluster_ca(&[node, der(&ca)], &ip(), &pin, "s").unwrap_err();
            assert!(
                e.to_string().contains("agent.join.node-certificate"),
                "{cn}: {e}"
            );
        }
    }

    #[test]
    fn join_urls_parse() {
        assert_eq!(
            host_port("https://10.0.0.5:6443").unwrap(),
            ("10.0.0.5".to_owned(), 6443)
        );
        assert_eq!(
            host_port("https://cp.lan/").unwrap(),
            ("cp.lan".to_owned(), 443)
        );
        assert_eq!(
            host_port("https://[fd00::5]:6443").unwrap(),
            ("fd00::5".to_owned(), 6443)
        );
        for bad in ["http://cp:6443", "cp:6443", "https://:6443", "https://cp:x"] {
            assert!(host_port(bad).is_err(), "{bad}");
        }
    }

    /// End to end over a real (untrusted) TLS handshake: the served chain is
    /// captured, pinned and written to `pki/ca.crt`; a wrong pin writes nothing.
    #[test]
    fn discovery_fetches_pins_and_stores_the_ca() {
        let ca = ca();
        let spec = LeafCertSpec::server(
            "kube-apiserver",
            Vec::new(),
            vec!["127.0.0.1".parse().unwrap()],
        );
        let signed = ca.sign_leaf(&spec, &SystemClock).unwrap();
        let chain = vec![
            CertificateDer::from(signed.cert_der.clone()),
            CertificateDer::from(ca.cert_der().to_vec()),
        ];
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(signed.key_pkcs8_der.to_vec().into());
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut c = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                while c.is_handshaking() {
                    if c.complete_io(&mut s).is_err() {
                        break;
                    }
                }
            }
        });
        let dir = std::env::temp_dir().join(format!("rk-join-disc-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let bad = discover_cluster_ca(&url, &"11".repeat(32), &dir).unwrap_err();
        assert!(bad.to_string().contains("ca-pin-mismatch"), "{bad}");
        assert!(!dir.join("pki").join(DISCOVERED_CA_FILE).exists());
        let pin = spki(ca.cert_der());
        let stored_ca = dir.join("pki").join(DISCOVERED_CA_FILE);
        assert!(!stored_ca_matches(&stored_ca, &pin));
        assert_eq!(
            discover_cluster_ca(&url, &pin, &dir).unwrap(),
            ca.cert_der()
        );
        let stored = std::fs::read_to_string(dir.join("pki").join(DISCOVERED_CA_FILE)).unwrap();
        assert_eq!(
            rk_authn::decode_pem_all(&stored, "CERTIFICATE").unwrap(),
            vec![ca.cert_der().to_vec()]
        );
        // A restart skips the fetch only for the SAME pin.
        assert!(stored_ca_matches(&stored_ca, &pin));
        assert!(!stored_ca_matches(&stored_ca, &"11".repeat(32)));
        assert!(!stored_ca_matches(
            &stored_ca,
            &rk_authn::sha256_hex(ca.cert_der())
        ));
        srv.join().unwrap();
        drop(std::fs::remove_dir_all(&dir));
    }

    /// A data dir that joined cluster X is never re-pinned to cluster Y:
    /// refused before anything is written (no network), nothing deleted.
    #[test]
    fn rejoining_another_cluster_is_refused_untouched() {
        let (x, y) = (ca(), ca());
        let dir = std::env::temp_dir().join(format!("rk-join-other-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let pki = dir.join("pki");
        std::fs::create_dir_all(&pki).unwrap();
        let ca_file = pki.join(DISCOVERED_CA_FILE);
        let x_pem = rk_authn::encode_pem("CERTIFICATE", x.cert_der());
        std::fs::write(&ca_file, &x_pem).unwrap();
        // Nothing listens there: reaching the network would fail differently.
        let url = "https://127.0.0.1:1";
        let (pin_x, pin_y) = (spki(x.cert_der()), spki(y.cert_der()));
        // No node credentials yet: discovery may re-pin (and fails offline).
        assert!(!has_node_credentials(&dir) && !has_stored_join(&dir));
        let e = ensure_cluster_ca(url, &ca_file, &pin_y, &dir).unwrap_err();
        assert!(e.to_string().contains("agent.join.unreachable"), "{e}");
        for cred in [super::super::CLIENT_CERT_FILE, "kubelet-server-current.pem"] {
            std::fs::write(pki.join(cred), "x").unwrap();
            assert!(has_node_credentials(&dir));
            let e = ensure_cluster_ca(url, &ca_file, &pin_y, &dir)
                .unwrap_err()
                .to_string();
            assert!(e.contains("agent.join.other-cluster"), "{e}");
            assert!(e.contains(&pin_x) && e.contains(&pin_y), "{e}");
            assert!(e.contains("remove") && e.contains("--data-dir"), "{e}");
            assert_eq!(std::fs::read_to_string(&ca_file).unwrap(), x_pem);
            assert!(pki.join(cred).exists(), "credentials are never deleted");
            // The SAME cluster restarts offline on its stored CA.
            ensure_cluster_ca(url, &ca_file, &pin_x, &dir).unwrap();
            std::fs::remove_file(pki.join(cred)).unwrap();
        }
        std::fs::write(pki.join(super::super::CLIENT_CERT_FILE), "x").unwrap();
        assert!(has_stored_join(&dir));
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn missing_token_error_says_what_to_do() {
        let e = needs_token(Path::new("/d")).to_string();
        assert!(
            e.contains("agent.join.needs-token") && e.contains("/d/pki"),
            "{e}"
        );
    }

    #[test]
    fn rejected_token_error_says_what_to_do() {
        let e = token_rejected("https://cp:6443", &agent_err("get CSR c: HTTP 401"));
        let e = e.to_string();
        assert!(e.contains("agent.join.token-rejected"), "{e}");
        assert!(e.contains("expired or revoked") && e.contains("rustkube token create"));
    }
}
