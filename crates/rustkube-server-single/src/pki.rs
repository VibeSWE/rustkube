//! Persistent single-node cluster PKI and atomic `admin.kubeconfig` generation.
//!
//! Layout under `<data-dir>/pki/`:
//! * `ca.crt` (`0644`) / `ca.key` (`0600`) — self-signed ECDSA P-256 Cluster Root CA
//! * `apiserver.crt` (`0644`) / `apiserver.key` (`0600`) — serving leaf cert with
//!   SANs covering loopback, `localhost`, `--advertise-host`, `--node-ip`, the
//!   `kubernetes` Service ClusterIP and in-cluster DNS names
//! * `admin.crt` (`0644`) / `admin.key` (`0600`) — admin client cert
//!   (`CN=kubernetes-admin`, `O=system:masters`)
//! * `sa.key` (`0600`) — ServiceAccount JWT ES256 signing key
//!
//! All files are reused across restarts so the CA and admin credentials stay
//! stable and existing kubeconfigs remain valid.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;

use rk_apiserver::TlsConfig;
use rk_authn::{
    AdminKubeconfig, AuthenticatorChain, BootstrapTokenAuthenticator, CaBootstrapConfig, CaBundle,
    ClusterCa, LeafCertSpec, ServiceAccountTokenAuthenticator, SigningKey, SigningKeyRing,
    SystemClock, X509Authenticator, decode_pem_all, decode_pem_single_secret, parse_certificate,
    write_public_file_atomic, write_secret_file_atomic,
};
use rk_client_api::GROUP_SYSTEM_MASTERS;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use crate::config::ServerConfig;
use crate::error::{ServerError, err_io, err_pki};

/// Admin client certificate Common Name (`CN=kubernetes-admin`).
pub const ADMIN_COMMON_NAME: &str = "kubernetes-admin";
/// Kubeconfig cluster name.
pub const CLUSTER_NAME: &str = "rustkube";
/// Kubeconfig context name.
pub const CONTEXT_NAME: &str = "kubernetes-admin@rustkube";
/// ServiceAccount JWT issuer URL.
pub const SA_ISSUER: &str = "https://kubernetes.default.svc.cluster.local";

/// Loaded / bootstrapped cluster PKI material.
pub struct ClusterPki {
    ca: ClusterCa,
    apiserver_cert_der: Vec<u8>,
    apiserver_key_pkcs8_der: Zeroizing<Vec<u8>>,
    admin_cert_pem: String,
    admin_key_pem: Zeroizing<String>,
    sa_signing_key: SigningKey,
}

impl core::fmt::Debug for ClusterPki {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterPki")
            .field("ca", &self.ca)
            .field("apiserver_cert_der_len", &self.apiserver_cert_der.len())
            .field("sa_kid", &self.sa_signing_key.kid())
            .finish_non_exhaustive()
    }
}

impl ClusterPki {
    /// Loads existing PKI from `config.pki_dir()`, generating and atomically
    /// persisting any missing material.
    ///
    /// # Errors
    /// [`ServerError`] on filesystem or cryptographic failure.
    pub fn load_or_bootstrap(config: &ServerConfig) -> Result<Self, ServerError> {
        let dir = config.pki_dir();
        fs::create_dir_all(&dir)
            .map_err(|e| err_io(format!("create pki dir {}: {e}", dir.display())))?;
        let clock = SystemClock;

        let ca = ClusterCa::load_or_bootstrap(&dir, &CaBootstrapConfig::default(), &clock)
            .map_err(|e| err_pki(format!("cluster CA: {e}")))?;

        let (dns_sans, ip_sans) = apiserver_sans(config);
        let (apiserver_cert_der, apiserver_key_pkcs8_der) =
            load_or_issue_apiserver(&dir, &ca, &dns_sans, &ip_sans, clock)?;

        let (admin_cert_pem, admin_key_pem) = load_or_issue_admin(&dir, &ca, clock)?;
        let sa_signing_key = load_or_create_sa_key(&dir)?;

        Ok(Self {
            ca,
            apiserver_cert_der,
            apiserver_key_pkcs8_der,
            admin_cert_pem,
            admin_key_pem,
            sa_signing_key,
        })
    }

    /// Cluster CA certificate PEM.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        self.ca.cert_pem()
    }

    /// Cluster CA certificate DER.
    #[must_use]
    pub fn ca_cert_der(&self) -> &[u8] {
        self.ca.cert_der()
    }

    /// Admin client certificate PEM (`CN=kubernetes-admin`, `O=system:masters`).
    #[must_use]
    pub fn admin_cert_pem(&self) -> &str {
        &self.admin_cert_pem
    }

    /// Builds a [`TlsConfig`] for `rk-apiserver` / metrics HTTPS with mTLS
    /// verification against the cluster CA.
    #[must_use]
    pub fn tls_config(&self) -> TlsConfig {
        TlsConfig {
            cert_chain: vec![
                CertificateDer::from(self.apiserver_cert_der.clone()),
                CertificateDer::from(self.ca.cert_der().to_vec()),
            ],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                self.apiserver_key_pkcs8_der.as_slice().to_vec(),
            )),
            client_ca: vec![CertificateDer::from(self.ca.cert_der().to_vec())],
        }
    }

    /// Builds the full [`AuthenticatorChain`]:
    /// X.509 mTLS -> bound ServiceAccount JWT -> bootstrap token, with
    /// **anonymous authentication disabled** (401 Unauthorized).
    ///
    /// # Errors
    /// [`ServerError`] if authenticator initialization fails.
    pub fn authenticator_chain(&self) -> Result<AuthenticatorChain, ServerError> {
        let ca_bundle = CaBundle::from_single_der(self.ca.cert_der())
            .map_err(|e| err_pki(format!("x509 CA bundle: {e}")))?;
        let x509 = Arc::new(X509Authenticator::new(ca_bundle));

        let sa_key = SigningKey::from_pkcs8_der(
            Zeroizing::new(self.sa_signing_key.pkcs8_der().to_vec()),
            Some(self.sa_signing_key.kid().to_owned()),
        )
        .map_err(|e| err_pki(format!("clone SA signing key: {e}")))?;
        let ring = Arc::new(SigningKeyRing::new(sa_key));
        let sa_auth = Arc::new(
            ServiceAccountTokenAuthenticator::new(SA_ISSUER, ring)
                .map_err(|e| err_pki(format!("SA token authenticator: {e}")))?,
        );
        let bootstrap = Arc::new(BootstrapTokenAuthenticator::default());

        Ok(AuthenticatorChain::new()
            .with_x509(x509)
            .with_service_account(sa_auth)
            .with_bootstrap(bootstrap)
            .with_allow_anonymous(false))
    }

    /// Renders an [`AdminKubeconfig`] pointing at `server_url` with embedded CA
    /// and persistent `kubernetes-admin` client cert/key.
    #[must_use]
    pub fn admin_kubeconfig(&self, server_url: &str) -> AdminKubeconfig {
        AdminKubeconfig {
            cluster_name: CLUSTER_NAME.to_owned(),
            server_url: server_url.to_owned(),
            context_name: CONTEXT_NAME.to_owned(),
            user_name: ADMIN_COMMON_NAME.to_owned(),
            ca_cert_pem: self.ca.cert_pem().to_owned(),
            client_cert_pem: self.admin_cert_pem.clone(),
            client_key_pem: self.admin_key_pem.clone(),
        }
    }

    /// Atomically writes `admin.kubeconfig` (`0600`) to `path`. If `path`
    /// already contains identical YAML bytes, it is left untouched.
    ///
    /// # Errors
    /// [`ServerError`] on encoding or filesystem failure.
    pub fn write_admin_kubeconfig(
        &self,
        path: &Path,
        server_url: &str,
    ) -> Result<AdminKubeconfig, ServerError> {
        let kc = self.admin_kubeconfig(server_url);
        let yaml = kc
            .to_yaml()
            .map_err(|e| err_pki(format!("encode admin kubeconfig: {e}")))?;
        if let Ok(existing) = fs::read(path) {
            if existing == yaml.as_bytes() {
                return Ok(kc);
            }
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    err_io(format!(
                        "create kubeconfig parent dir {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        write_secret_file_atomic(path, yaml.as_bytes())
            .map_err(|e| err_pki(format!("write admin kubeconfig {}: {e}", path.display())))?;
        Ok(kc)
    }

    /// Signs a custom client certificate under the cluster CA (useful for
    /// tests or additional component credentials).
    ///
    /// # Errors
    /// [`ServerError`] if signing fails.
    pub fn issue_client_cert(
        &self,
        common_name: &str,
        groups: Vec<String>,
    ) -> Result<rk_authn::SignedCertificate, ServerError> {
        let spec = LeafCertSpec::client(common_name, groups);
        self.ca
            .sign_leaf(&spec, &SystemClock)
            .map_err(|e| err_pki(format!("sign client cert for {common_name:?}: {e}")))
    }
}

fn apiserver_sans(config: &ServerConfig) -> (Vec<String>, Vec<IpAddr>) {
    let mut dns = vec![
        "localhost".to_owned(),
        "kubernetes".to_owned(),
        "kubernetes.default".to_owned(),
        "kubernetes.default.svc".to_owned(),
        "kubernetes.default.svc.cluster.local".to_owned(),
    ];
    let mut ips = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(config.kubernetes_service_ip()),
    ];
    let bind_ip = config.bind_addr.ip();
    if !bind_ip.is_unspecified() && !ips.contains(&bind_ip) {
        ips.push(bind_ip);
    }
    if !config.node_ip.is_unspecified() && !ips.contains(&config.node_ip) {
        ips.push(config.node_ip);
    }
    if let Some(adv) = &config.advertise_host {
        let stripped = adv.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        } else if !stripped.is_empty() && !dns.iter().any(|d| d == stripped) {
            dns.push(stripped.to_owned());
        }
    }
    (dns, ips)
}

fn load_or_issue_apiserver(
    dir: &Path,
    ca: &ClusterCa,
    dns_sans: &[String],
    ip_sans: &[IpAddr],
    clock: SystemClock,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), ServerError> {
    let cert_path = dir.join("apiserver.crt");
    let key_path = dir.join("apiserver.key");

    if cert_path.exists() && key_path.exists() {
        if let (Ok(cert_pem), Ok(key_pem)) = (
            fs::read_to_string(&cert_path),
            fs::read_to_string(&key_path),
        ) {
            if let (Ok(certs), Ok(key_der)) = (
                decode_pem_all(&cert_pem, "CERTIFICATE"),
                decode_pem_single_secret(&key_pem, "PRIVATE KEY"),
            ) {
                if let Some(leaf) = certs.into_iter().next() {
                    if let Ok(parsed) = parse_certificate(&leaf) {
                        let now = rk_authn::Clock::now_unix_secs(&clock);
                        if parsed.not_before_unix <= now && now < parsed.not_after_unix {
                            return Ok((leaf, key_der));
                        }
                    }
                }
            }
        }
    }

    let spec = LeafCertSpec::server("kube-apiserver", dns_sans.to_vec(), ip_sans.to_vec());
    let signed = ca
        .sign_leaf(&spec, &clock)
        .map_err(|e| err_pki(format!("sign apiserver serving cert: {e}")))?;
    write_public_file_atomic(&cert_path, signed.cert_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", cert_path.display())))?;
    write_secret_file_atomic(&key_path, signed.key_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", key_path.display())))?;
    Ok((signed.cert_der, signed.key_pkcs8_der))
}

fn load_or_issue_admin(
    dir: &Path,
    ca: &ClusterCa,
    clock: SystemClock,
) -> Result<(String, Zeroizing<String>), ServerError> {
    let cert_path = dir.join("admin.crt");
    let key_path = dir.join("admin.key");

    if cert_path.exists() && key_path.exists() {
        let cert_pem = fs::read_to_string(&cert_path)
            .map_err(|e| err_io(format!("read {}: {e}", cert_path.display())))?;
        let key_pem = Zeroizing::new(
            fs::read_to_string(&key_path)
                .map_err(|e| err_io(format!("read {}: {e}", key_path.display())))?,
        );
        // Validate the persisted client cert against the active CA.
        let bundle = CaBundle::from_single_der(ca.cert_der())
            .map_err(|e| err_pki(format!("CA bundle: {e}")))?;
        let x509 = X509Authenticator::new(bundle);
        if x509.authenticate_pem_chain(&cert_pem, &clock).is_ok()
            && decode_pem_single_secret(&key_pem, "PRIVATE KEY").is_ok()
        {
            return Ok((cert_pem, key_pem));
        }
    }

    let spec = LeafCertSpec::client(ADMIN_COMMON_NAME, vec![GROUP_SYSTEM_MASTERS.to_owned()]);
    let signed = ca
        .sign_leaf(&spec, &clock)
        .map_err(|e| err_pki(format!("sign admin client cert: {e}")))?;
    write_public_file_atomic(&cert_path, signed.cert_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", cert_path.display())))?;
    write_secret_file_atomic(&key_path, signed.key_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", key_path.display())))?;
    Ok((signed.cert_pem, signed.key_pem))
}

fn load_or_create_sa_key(dir: &Path) -> Result<SigningKey, ServerError> {
    let path = dir.join("sa.key");
    if path.exists() {
        let pem = Zeroizing::new(
            fs::read_to_string(&path)
                .map_err(|e| err_io(format!("read {}: {e}", path.display())))?,
        );
        return SigningKey::from_pem(&pem, None)
            .map_err(|e| err_pki(format!("parse {}: {e}", path.display())));
    }
    let key = SigningKey::generate().map_err(|e| err_pki(format!("generate SA key: {e}")))?;
    let pem = key.to_pem();
    write_secret_file_atomic(&path, pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", path.display())))?;
    Ok(key)
}
