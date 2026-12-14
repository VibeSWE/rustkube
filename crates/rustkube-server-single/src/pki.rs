//! Persistent single-node cluster PKI and atomic `admin.kubeconfig` generation.
//!
//! Layout under `<data-dir>/pki/` (mode `0700`):
//! * `ca.crt` (`0644`) / `ca.key` (`0600`) — self-signed ECDSA P-256 Cluster Root CA
//! * `apiserver.crt` (`0644`) / `apiserver.key` (`0600`) — serving leaf cert with
//!   SANs covering loopback, `localhost`, `--advertise-host`, `--node-ip`, the
//!   `kubernetes` Service ClusterIP and in-cluster DNS names
//! * `admin.crt` (`0644`) / `admin.key` (`0600`) — admin client cert
//!   (`CN=kubernetes-admin`, `O=system:masters`)
//! * `sa.key` (`0600`) — ServiceAccount JWT ES256 signing key
//! * `front-proxy/ca.crt` (`0644`) / `front-proxy/ca.key` (`0600`) — the
//!   separate front-proxy CA (`CN=front-proxy-ca`) extension API servers trust
//!   through `requestheader-client-ca-file`
//! * `front-proxy-client.crt` (`0644`) / `front-proxy-client.key` (`0600`) —
//!   the aggregator's client certificate (`CN=front-proxy-client`, signed by
//!   the front-proxy CA) presented to extension API servers
//!
//! All files are reused across restarts once validated (file type, `0600`
//! permissions on secrets, CA signature, key-pair match, validity window, EKU,
//! SANs / subject identity), serialized under an exclusive `<data-dir>/.init.lock`.

use std::collections::BTreeSet;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use rk_apiserver::aggregation::FRONT_PROXY_CLIENT_CN;
use rk_apiserver::{AggregationConfig, TlsConfig};
use rk_authn::{
    AdminKubeconfig, AuthenticatorChain, BootstrapToken, BootstrapTokenAuthenticator,
    CaBootstrapConfig, CaBundle, Clock as _, ClusterCa, LeafCertSpec,
    ServiceAccountTokenAuthenticator, SigningKey, SigningKeyRing, SystemClock, X509Authenticator,
    decode_pem_all, decode_pem_single_secret, parse_certificate, write_public_file_atomic,
    write_secret_file_atomic,
};
use rk_client_api::GROUP_SYSTEM_MASTERS;
use rk_informer::ShutdownSignal;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use zeroize::Zeroizing;

use crate::config::ServerConfig;
use crate::error::{ServerError, err_cancelled, err_io, err_pki, err_storage};

/// Admin client certificate Common Name (`CN=kubernetes-admin`).
pub const ADMIN_COMMON_NAME: &str = "kubernetes-admin";
/// Dedicated webhook mTLS client certificate Common Name.
pub const WEBHOOK_CLIENT_COMMON_NAME: &str = "system:kube-apiserver-webhook-client";
/// Kubeconfig cluster name.
pub const CLUSTER_NAME: &str = "rustkube";
/// Kubeconfig context name.
pub const CONTEXT_NAME: &str = "kubernetes-admin@rustkube";
/// ServiceAccount JWT issuer URL.
pub const SA_ISSUER: &str = "https://kubernetes.default.svc.cluster.local";

/// Exclusive file lock guarding `<data-dir>` PKI initialization and storage opening.
pub(crate) struct InitLockGuard {
    _file: File,
}

fn open_init_lock_file(data_dir: &Path) -> Result<(File, PathBuf), ServerError> {
    ensure_private_dir(data_dir)?;
    let lock_path = data_dir.join(".init.lock");
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(err_pki(format!(
                "init lock path {} must be a regular file (not a symlink or directory)",
                lock_path.display()
            )));
        }
        Ok(_) | Err(_) => {}
    }

    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};

        let fd = rustix::fs::open(
            &lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| err_io(format!("open init lock {}: {e}", lock_path.display())))?;
        Ok((File::from(fd), lock_path))
    }

    #[cfg(not(unix))]
    {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| err_io(format!("open init lock {}: {e}", lock_path.display())))?;
        Ok((file, lock_path))
    }
}

/// Acquires an exclusive `flock` on `<data-dir>/.init.lock` (`0600`, no symlink
/// traversal) after creating `<data-dir>` durably with mode `0700`.
pub(crate) fn acquire_init_lock(data_dir: &Path) -> Result<InitLockGuard, ServerError> {
    let (file, lock_path) = open_init_lock_file(data_dir)?;

    #[cfg(unix)]
    {
        use rustix::fs::FlockOperation;

        loop {
            match rustix::fs::flock(&file, FlockOperation::LockExclusive) {
                Ok(()) => return Ok(InitLockGuard { _file: file }),
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => {
                    return Err(err_io(format!(
                        "acquire exclusive flock on {}: {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = lock_path;
        Ok(InitLockGuard { _file: file })
    }
}

/// Acquires `<data-dir>/.init.lock` with a single non-blocking exclusive
/// `flock(LOCK_EX | LOCK_NB)` on an **already existing** data directory.
///
/// Used by offline maintenance commands (such as `store delete-key`) so they
/// immediately refuse to run while a server is initializing or holding the
/// data-dir lock, without creating a non-existent data directory.
pub(crate) fn try_acquire_init_lock(data_dir: &Path) -> Result<InitLockGuard, ServerError> {
    let meta = fs::symlink_metadata(data_dir)
        .map_err(|e| err_io(format!("stat data-dir {}: {e}", data_dir.display())))?;
    if !meta.file_type().is_dir() {
        return Err(err_io(format!(
            "data-dir {} must be an existing directory (not a symlink or file)",
            data_dir.display()
        )));
    }
    let lock_path = data_dir.join(".init.lock");
    match fs::symlink_metadata(&lock_path) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(err_pki(format!(
                "init lock path {} must be a regular file (not a symlink or directory)",
                lock_path.display()
            )));
        }
        Ok(_) | Err(_) => {}
    }

    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};

        let fd = rustix::fs::open(
            &lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| err_io(format!("open init lock {}: {e}", lock_path.display())))?;
        File::from(fd)
    };

    #[cfg(not(unix))]
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| err_io(format!("open init lock {}: {e}", lock_path.display())))?;

    #[cfg(unix)]
    {
        use rustix::fs::FlockOperation;

        loop {
            match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(InitLockGuard { _file: file }),
                Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    return Err(err_storage(format!(
                        "data-dir lock {} is held by another process; stop the server before running offline store repair",
                        lock_path.display()
                    )));
                }
                Err(e) => {
                    return Err(err_io(format!(
                        "acquire non-blocking exclusive flock on {}: {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = lock_path;
        Ok(InitLockGuard { _file: file })
    }
}

/// Read-only variant of [`try_acquire_init_lock`] for `--dry-run`: never
/// creates `<data-dir>/.init.lock` and opens an existing lock file read-only
/// (`O_RDONLY | O_NOFOLLOW`), taking a non-blocking exclusive `flock` when it
/// exists so a starting server still excludes inspection without touching disk.
pub(crate) fn try_acquire_init_lock_readonly(
    data_dir: &Path,
) -> Result<Option<InitLockGuard>, ServerError> {
    let meta = fs::symlink_metadata(data_dir)
        .map_err(|e| err_io(format!("stat data-dir {}: {e}", data_dir.display())))?;
    if !meta.file_type().is_dir() {
        return Err(err_io(format!(
            "data-dir {} must be an existing directory (not a symlink or file)",
            data_dir.display()
        )));
    }
    let lock_path = data_dir.join(".init.lock");
    match fs::symlink_metadata(&lock_path) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(err_pki(format!(
                "init lock path {} must be a regular file (not a symlink or directory)",
                lock_path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(err_io(format!(
                "stat init lock {}: {e}",
                lock_path.display()
            )));
        }
    }

    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};

        let fd = rustix::fs::open(
            &lock_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| err_io(format!("open init lock {}: {e}", lock_path.display())))?;
        File::from(fd)
    };

    #[cfg(not(unix))]
    let file = File::open(&lock_path)
        .map_err(|e| err_io(format!("open init lock {}: {e}", lock_path.display())))?;

    #[cfg(unix)]
    {
        use rustix::fs::FlockOperation;

        loop {
            match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Some(InitLockGuard { _file: file })),
                Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    return Err(err_storage(format!(
                        "data-dir lock {} is held by another process; stop the server before running offline store repair",
                        lock_path.display()
                    )));
                }
                Err(e) => {
                    return Err(err_io(format!(
                        "acquire non-blocking exclusive flock on {}: {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = lock_path;
        Ok(Some(InitLockGuard { _file: file }))
    }
}

/// Acquires `<data-dir>/.init.lock` using non-blocking `flock(LOCK_EX | LOCK_NB)`
/// inside a cancellable async retry loop (`25ms` backoff) so `SIGINT`/`SIGTERM`
/// cancels startup immediately even while another process holds `.init.lock`.
pub(crate) async fn acquire_init_lock_cancellable(
    data_dir: &Path,
    shutdown: &mut ShutdownSignal,
) -> Result<InitLockGuard, ServerError> {
    if shutdown.is_triggered() {
        return Err(err_cancelled(
            "startup cancelled before acquiring .init.lock",
        ));
    }
    let dir = data_dir.to_path_buf();
    let (file, lock_path) = tokio::task::spawn_blocking(move || open_init_lock_file(&dir))
        .await
        .map_err(|e| err_io(format!("open init lock task failed: {e}")))??;

    #[cfg(unix)]
    {
        use rustix::fs::FlockOperation;

        loop {
            if shutdown.is_triggered() {
                return Err(err_cancelled(
                    "startup cancelled while waiting for .init.lock",
                ));
            }
            match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(InitLockGuard { _file: file }),
                Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    tokio::select! {
                        () = shutdown.cancelled() => {
                            return Err(err_cancelled(
                                "startup cancelled while waiting for .init.lock",
                            ));
                        }
                        // PERF-ALLOW(fast-polling-timer): cancellable non-blocking .init.lock retry
                        () = tokio::time::sleep(Duration::from_millis(25)) => {}
                    }
                }
                Err(e) => {
                    return Err(err_io(format!(
                        "acquire non-blocking exclusive flock on {}: {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = lock_path;
        Ok(InitLockGuard { _file: file })
    }
}

fn parent_dir_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| {
            if path.is_absolute() {
                Path::new("/")
            } else {
                Path::new(".")
            }
        })
}

/// Creates `path` and every missing ancestor top-down with `mode`, walking ALL
/// components of `path` and `fsync`ing every component's parent directory (even
/// for already-existing ancestors, so a retry after a crash between `mkdir(a)`
/// and `fsync(parent(a))` still durably syncs `parent(a)`). Rejects symlink
/// components along the path.
pub(crate) fn create_dir_all_durable(path: &Path, mode: u32) -> Result<(), ServerError> {
    create_dir_all_durable_with_sync(path, mode, &mut sync_dir_path)
}

/// Same as [`create_dir_all_durable`] with an injectable `sync_dir` callback
/// (for deterministic unit testing of ancestor parent `fsync` coverage).
///
/// # Errors
/// [`ServerError`] if any path component is a symlink/non-directory, cannot be
/// created or chmodded, or `sync_dir` fails.
pub fn create_dir_all_durable_with_sync(
    path: &Path,
    mode: u32,
    sync_dir: &mut impl FnMut(&Path) -> Result<(), ServerError>,
) -> Result<(), ServerError> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }

    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    return Err(err_io(format!(
                        "directory path {} exists and is not a real directory (symlink or file)",
                        cur.display()
                    )));
                }
                // Always fsync this component's parent even if `cur` already existed:
                // an earlier run may have crashed between `mkdir(cur)` and `fsync(parent(cur))`.
                sync_dir(parent_dir_of(&cur))?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt as _;
                    builder.mode(mode);
                }
                #[cfg(not(unix))]
                let _ = mode;

                match builder.create(&cur) {
                    Ok(()) => {}
                    Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur).map_err(|se| {
                            err_io(format!("stat directory {}: {se}", cur.display()))
                        })?;
                        if !meta.file_type().is_dir() {
                            return Err(err_io(format!(
                                "directory path {} is not a real directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(ce) => {
                        return Err(err_io(format!("create directory {}: {ce}", cur.display())));
                    }
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    fs::set_permissions(&cur, fs::Permissions::from_mode(mode)).map_err(|pe| {
                        err_io(format!("chmod {:04o} {}: {pe}", mode, cur.display()))
                    })?;
                }
                sync_dir(parent_dir_of(&cur))?;
            }
            Err(e) => {
                return Err(err_io(format!("stat directory {}: {e}", cur.display())));
            }
        }
    }

    Ok(())
}

/// Ensures `parent/child` exists as a private `0700` non-symlink directory
/// without re-walking ancestors above `parent` (which the caller has already
/// made durable). `parent` is `fsync`ed whenever `sync_parent` is `true` OR
/// whenever `child` had to be created here.
pub(crate) fn ensure_private_child_dir(
    parent: &Path,
    child: &str,
    sync_parent: bool,
) -> Result<PathBuf, ServerError> {
    let path = parent.join(child);
    let mut created = false;
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(err_io(format!(
                    "directory path {} exists and is not a real directory (symlink or file)",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => created = true,
                Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&path)
                        .map_err(|se| err_io(format!("stat directory {}: {se}", path.display())))?;
                    if !meta.file_type().is_dir() {
                        return Err(err_io(format!(
                            "directory path {} is not a real directory",
                            path.display()
                        )));
                    }
                }
                Err(ce) => {
                    return Err(err_io(format!("create directory {}: {ce}", path.display())));
                }
            }
        }
        Err(e) => {
            return Err(err_io(format!("stat directory {}: {e}", path.display())));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| err_io(format!("stat private dir {}: {e}", path.display())))?;
        if !meta.file_type().is_dir() {
            return Err(err_io(format!(
                "private dir {} is not a real directory",
                path.display()
            )));
        }
        if (meta.permissions().mode() & 0o777) != 0o700 {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .map_err(|e| err_io(format!("chmod 0700 {}: {e}", path.display())))?;
        }
    }
    if created || sync_parent {
        sync_dir_path(parent)?;
    }
    Ok(path)
}

/// Ensures `path` exists as a private `0700` non-symlink directory, durably
/// `fsync`ing every created ancestor.
pub(crate) fn ensure_private_dir(path: &Path) -> Result<(), ServerError> {
    create_dir_all_durable(path, 0o700)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = fs::symlink_metadata(path)
            .map_err(|e| err_io(format!("stat private dir {}: {e}", path.display())))?;
        if !meta.file_type().is_dir() {
            return Err(err_io(format!(
                "private dir {} is not a real directory",
                path.display()
            )));
        }
        if (meta.permissions().mode() & 0o777) != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|e| err_io(format!("chmod 0700 {}: {e}", path.display())))?;
        }
    }
    Ok(())
}

fn sync_dir_path(dir: &Path) -> Result<(), ServerError> {
    #[cfg(unix)]
    {
        File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(|e| err_io(format!("fsync directory {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Verifies `path` is a regular file (NOT a symlink) with no group/world
/// permissions (`(mode & 0o077) == 0`). Fails closed on any violation.
pub(crate) fn validate_secret_file(path: &Path) -> Result<(), ServerError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| err_io(format!("stat secret file {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(err_pki(format!(
            "secret file {} must be a regular file (symlinks and non-regular files are forbidden)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(err_pki(format!(
                "secret file {} has insecure permissions {:04o} (must have no group/world access, e.g. 0600)",
                path.display(),
                mode
            )));
        }
    }
    Ok(())
}

/// Verifies `path` is a regular file (NOT a symlink).
fn validate_public_file(path: &Path) -> Result<(), ServerError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| err_io(format!("stat certificate file {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(err_pki(format!(
            "certificate file {} must be a regular file (symlinks are forbidden)",
            path.display()
        )));
    }
    Ok(())
}

/// Loaded / bootstrapped cluster PKI material.
pub struct ClusterPki {
    ca: ClusterCa,
    apiserver_cert_der: Vec<u8>,
    apiserver_key_pkcs8_der: Zeroizing<Vec<u8>>,
    admin_cert_pem: String,
    admin_key_pem: Zeroizing<String>,
    webhook_client_cert_der: Vec<u8>,
    webhook_client_key_pkcs8_der: Zeroizing<Vec<u8>>,
    sa_signing_key: SigningKey,
    front_proxy: FrontProxyPki,
}

/// Front-proxy CA and the aggregator's client credentials signed by it.
struct FrontProxyPki {
    ca_cert_pem: String,
    /// The full validated `front-proxy-client.crt` chain, leaf first and
    /// every intermediate after it, exactly as presented to extension API
    /// servers (an extension trusting only the front-proxy root needs the
    /// intermediates to build the path).
    client_chain_der: Vec<Vec<u8>>,
    client_key_pkcs8_der: Zeroizing<Vec<u8>>,
}

impl FrontProxyPki {
    /// The client certificate chain handed to `rustls` (leaf first).
    fn client_chain(&self) -> Vec<CertificateDer<'static>> {
        self.client_chain_der
            .iter()
            .map(|d| CertificateDer::from(d.clone()))
            .collect()
    }
}

/// Subdirectory of `<data-dir>/pki/` holding the front-proxy CA.
const FRONT_PROXY_DIR: &str = "front-proxy";
/// Common name of the front-proxy CA.
pub const FRONT_PROXY_CA_COMMON_NAME: &str = "front-proxy-ca";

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
    /// persisting any missing material under an exclusive `<data-dir>/.init.lock`.
    ///
    /// # Errors
    /// [`ServerError`] on filesystem, permission, or cryptographic failure.
    pub fn load_or_bootstrap(config: &ServerConfig) -> Result<Self, ServerError> {
        let _lock = acquire_init_lock(&config.data_dir)?;
        Self::load_or_bootstrap_locked(config)
    }

    /// Same as [`Self::load_or_bootstrap`], assuming the caller already holds
    /// [`InitLockGuard`] for `config.data_dir`.
    pub(crate) fn load_or_bootstrap_locked(config: &ServerConfig) -> Result<Self, ServerError> {
        let dir = config.pki_dir();
        let shared_pki = config.pki_dir.is_some();
        if shared_pki {
            ensure_private_dir(&dir)?;
        } else {
            ensure_private_child_dir(&config.data_dir, "pki", false)?;
        }
        // When using an explicit shared `--pki-dir`, serialize any lazy CA / SA /
        // admin bootstrap under `<pki-dir>/.init.lock` so concurrent voters on one
        // host never race while initializing shared material (reusing the
        // caller's held `<data-dir>/.init.lock` when both name one directory).
        let _shared_lock = acquire_shared_pki_lock(config, &dir)?;
        let clock = SystemClock;

        let (dns_sans, ip_sans) = apiserver_sans(config);
        if !path_entry_exists(&dir.join("ca.crt"))? {
            return Self::bootstrap_fresh_parallel(
                config, &dir, shared_pki, &dns_sans, &ip_sans, clock,
            );
        }

        let ca = load_or_bootstrap_ca(config, clock)?;
        let (apiserver_cert_der, apiserver_key_pkcs8_der) = if shared_pki {
            load_shared_or_issue_local_apiserver(
                &dir,
                &config.data_dir.join("pki"),
                &ca,
                &dns_sans,
                &ip_sans,
                clock,
            )?
        } else {
            load_or_issue_apiserver(&dir, &ca, &dns_sans, &ip_sans, clock)?
        };

        let (admin_cert_pem, admin_key_pem) = load_or_issue_admin(&dir, &ca, clock)?;
        let (webhook_client_cert_der, webhook_client_key_pkcs8_der) =
            load_or_issue_webhook_client(&dir, &ca, clock)?;
        let sa_signing_key = load_or_create_sa_key(&dir)?;
        let front_proxy = load_or_bootstrap_front_proxy(&dir, clock)?;

        Ok(Self {
            ca,
            apiserver_cert_der,
            apiserver_key_pkcs8_der,
            admin_cert_pem,
            admin_key_pem,
            webhook_client_cert_der,
            webhook_client_key_pkcs8_der,
            sa_signing_key,
            front_proxy,
        })
    }

    /// Fresh PKI bootstrap: CA, SA signing key, and front-proxy PKI touch
    /// disjoint files; run them concurrently so keygen and ext4/xfs metadata
    /// `fsync`s coalesce, then issue the three leaf certs in parallel.
    fn bootstrap_fresh_parallel(
        config: &ServerConfig,
        dir: &Path,
        shared_pki: bool,
        dns_sans: &[String],
        ip_sans: &[IpAddr],
        clock: SystemClock,
    ) -> Result<Self, ServerError> {
        let (ca_res, sa_res, fp_res) = std::thread::scope(|s| {
            let ca_h = s.spawn(|| load_or_bootstrap_ca(config, clock));
            let sa_h = s.spawn(|| load_or_create_sa_key(dir));
            let fp_res = load_or_bootstrap_front_proxy(dir, clock);
            let ca_res = ca_h
                .join()
                .unwrap_or_else(|_| Err(err_pki("CA bootstrap thread panicked")));
            let sa_res = sa_h
                .join()
                .unwrap_or_else(|_| Err(err_pki("SA key bootstrap thread panicked")));
            (ca_res, sa_res, fp_res)
        });
        let ca = ca_res?;
        let sa_signing_key = sa_res?;
        let front_proxy = fp_res?;

        let (api_res, admin_res, webhook_res) = std::thread::scope(|s| {
            let api_h = s.spawn(|| {
                if shared_pki {
                    load_shared_or_issue_local_apiserver(
                        dir,
                        &config.data_dir.join("pki"),
                        &ca,
                        dns_sans,
                        ip_sans,
                        clock,
                    )
                } else {
                    load_or_issue_apiserver(dir, &ca, dns_sans, ip_sans, clock)
                }
            });
            let admin_h = s.spawn(|| load_or_issue_admin(dir, &ca, clock));
            let webhook_res = load_or_issue_webhook_client(dir, &ca, clock);
            let api_res = api_h
                .join()
                .unwrap_or_else(|_| Err(err_pki("apiserver cert thread panicked")));
            let admin_res = admin_h
                .join()
                .unwrap_or_else(|_| Err(err_pki("admin cert thread panicked")));
            (api_res, admin_res, webhook_res)
        });
        let (apiserver_cert_der, apiserver_key_pkcs8_der) = api_res?;
        let (admin_cert_pem, admin_key_pem) = admin_res?;
        let (webhook_client_cert_der, webhook_client_key_pkcs8_der) = webhook_res?;

        Ok(Self {
            ca,
            apiserver_cert_der,
            apiserver_key_pkcs8_der,
            admin_cert_pem,
            admin_key_pem,
            webhook_client_cert_der,
            webhook_client_key_pkcs8_der,
            sa_signing_key,
            front_proxy,
        })
    }

    /// Front-proxy CA certificate PEM (`requestheader-client-ca-file`).
    #[must_use]
    pub fn front_proxy_ca_pem(&self) -> &str {
        &self.front_proxy.ca_cert_pem
    }

    /// The aggregation layer's configuration over the persistent PKI: the
    /// `front-proxy-client` certificate (signed by the front-proxy CA) is
    /// presented to extension API servers, and
    /// `kube-system/extension-apiserver-authentication` publishes the
    /// cluster CA as `client-ca-file` and the front-proxy CA as
    /// `requestheader-client-ca-file` (allowed names `[front-proxy-client]`,
    /// `X-Remote-*` headers).
    #[must_use]
    pub fn aggregation_config(&self) -> AggregationConfig {
        AggregationConfig::new(
            self.front_proxy.client_chain(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                self.front_proxy.client_key_pkcs8_der.as_slice().to_vec(),
            )),
            self.front_proxy.ca_cert_pem.clone(),
            self.ca.cert_pem().to_owned(),
        )
    }

    /// HA control-plane voters: loads the PROVISIONED shared cluster identity
    /// from `config.pki_dir()` and NEVER generates an independent cluster CA,
    /// admin identity, or ServiceAccount signing key (`sa.key`).
    ///
    /// Every file of [`HA_REQUIRED_PKI_FILES`] (minted once by
    /// `rustkube-server-single ha-pki --out <DIR>` and distributed to every
    /// voter via `--pki-dir`) must already exist and validate; otherwise startup
    /// fails closed so no voter can join quorum and serve under a divergent CA
    /// or `sa.key` (clients would see TLS / token authentication failures
    /// depending on which voter serves them). Only a per-node serving
    /// certificate signed by the SHARED CA may be issued (under
    /// `<data-dir>/pki`) when the shared `apiserver.crt` SANs do not cover this
    /// voter's addresses.
    ///
    /// Assumes the caller holds [`InitLockGuard`] for `config.data_dir`.
    ///
    /// # Errors
    /// [`ServerError`] naming every missing shared PKI file, or on any
    /// validation / cryptographic failure.
    pub(crate) fn load_provisioned_ha_locked(config: &ServerConfig) -> Result<Self, ServerError> {
        let dir = config.pki_dir();
        let mut missing = Vec::new();
        for name in HA_REQUIRED_PKI_FILES {
            if !path_entry_exists(&dir.join(name))? {
                missing.push(name);
            }
        }
        if !missing.is_empty() {
            return Err(err_pki(format!(
                "HA control-plane voters require the provisioned shared cluster PKI in {} \
                 (mint it once with `rustkube-server-single ha-pki --out <DIR>` and pass the \
                 same directory to every voter via --pki-dir); refusing to generate an \
                 independent cluster CA / sa.key; missing: {}",
                dir.display(),
                missing.join(", ")
            )));
        }
        let _shared_lock = acquire_shared_pki_lock(config, &dir)?;
        validate_public_file(&dir.join("ca.crt"))?;
        validate_secret_file(&dir.join("ca.key"))?;
        validate_public_file(&dir.join("admin.crt"))?;
        validate_secret_file(&dir.join("admin.key"))?;
        validate_public_file(&dir.join("apiserver.crt"))?;
        validate_secret_file(&dir.join("apiserver.key"))?;
        validate_secret_file(&dir.join("sa.key"))?;
        let clock = SystemClock;
        // Both `ca.crt` and `ca.key` exist (checked above), so this only loads.
        let ca = ClusterCa::load_or_bootstrap(&dir, &CaBootstrapConfig::default(), &clock)
            .map_err(|e| err_pki(format!("load provisioned cluster CA: {e}")))?;
        let (dns_sans, ip_sans) = apiserver_sans(config);
        let (apiserver_cert_der, apiserver_key_pkcs8_der) = load_shared_or_issue_local_apiserver(
            &dir,
            &config.data_dir.join("pki"),
            &ca,
            &dns_sans,
            &ip_sans,
            clock,
        )?;
        let (admin_cert_pem, admin_key_pem) = load_provisioned_admin(&dir, &ca, clock)?;
        let (webhook_client_cert_der, webhook_client_key_pkcs8_der) =
            load_or_issue_webhook_client(&dir, &ca, clock)?;
        let sa_signing_key = load_existing_sa_key(&dir)?;
        let front_proxy = load_or_bootstrap_front_proxy(&dir, clock)?;
        Ok(Self {
            ca,
            apiserver_cert_der,
            apiserver_key_pkcs8_der,
            admin_cert_pem,
            admin_key_pem,
            webhook_client_cert_der,
            webhook_client_key_pkcs8_der,
            sa_signing_key,
            front_proxy,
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

    /// Builds the cluster's ServiceAccount JWT issuer and verifier backed by
    /// the persistent `sa.key` signing key.
    ///
    /// # Errors
    /// [`ServerError`] if the signing key or authenticator cannot be initialized.
    pub fn service_account_token_authenticator(
        &self,
    ) -> Result<Arc<ServiceAccountTokenAuthenticator>, ServerError> {
        self.service_account_token_authenticator_for(&[], None)
    }

    /// [`Self::service_account_token_authenticator`] for the
    /// `--service-account-issuer` values `issuers` (empty: [`SA_ISSUER`]; the
    /// first signs, all verify and are the default API audiences, upstream
    /// `pkg/kubeapiserver/options/authentication.go:616`) and an optional
    /// `--service-account-jwks-uri`.
    ///
    /// Matches upstream `StaticPublicKeysGetter` (`pkg/serviceaccount/jwt.go:292, :366`):
    /// only the canonical SPKI-sha256 `kid` is indexed; tokens carrying an
    /// unknown non-empty `kid` (such as a legacy RFC 7638 thumbprint) are
    /// rejected with `401 Unauthorized`.
    ///
    /// # Errors
    /// [`ServerError`] on an invalid issuer / JWKS URI or signing key.
    pub fn service_account_token_authenticator_for(
        &self,
        issuers: &[String],
        jwks_uri: Option<&str>,
    ) -> Result<Arc<ServiceAccountTokenAuthenticator>, ServerError> {
        let sa_key = SigningKey::from_pkcs8_der(
            Zeroizing::new(self.sa_signing_key.pkcs8_der().to_vec()),
            Some(self.sa_signing_key.kid().to_owned()),
        )
        .map_err(|e| err_pki(format!("clone SA signing key: {e}")))?;
        let ring = Arc::new(SigningKeyRing::new(sa_key));
        let (primary, extra) = match issuers.split_first() {
            Some((first, rest)) => (first.as_str(), rest.to_vec()),
            None => (SA_ISSUER, Vec::new()),
        };
        let mut sa_auth = ServiceAccountTokenAuthenticator::new(primary, ring)
            .and_then(|a| a.with_additional_issuers(extra))
            .map_err(|e| err_pki(format!("--service-account-issuer: {e}")))?;
        if !issuers.is_empty() {
            sa_auth = sa_auth
                .with_default_audiences(issuers.to_vec())
                .map_err(|e| err_pki(format!("--service-account-issuer: {e}")))?;
        }
        if let Some(uri) = jwks_uri.filter(|u| !u.is_empty()) {
            sa_auth = sa_auth
                .with_jwks_uri(uri)
                .map_err(|e| err_pki(format!("--service-account-jwks-uri: {e}")))?;
        }
        Ok(Arc::new(sa_auth))
    }

    /// Builds the full [`AuthenticatorChain`]:
    /// X.509 mTLS -> bound ServiceAccount JWT -> bootstrap token,
    /// **anonymous denied by default** (`.with_allow_anonymous(false)`).
    /// Callers such as `SingleNodeServer` opt in explicitly via
    /// [`AuthenticatorChain::with_allow_anonymous`].
    ///
    /// # Errors
    /// [`ServerError`] if authenticator initialization fails.
    pub fn authenticator_chain(&self) -> Result<AuthenticatorChain, ServerError> {
        let sa_auth = self.service_account_token_authenticator()?;
        self.authenticator_chain_with_sa(sa_auth)
    }

    /// Same as [`Self::authenticator_chain`], reusing a shared
    /// [`ServiceAccountTokenAuthenticator`] instance (e.g., the issuer wired
    /// into [`rk_apiserver::ApiPipeline::with_token_issuer`]).
    ///
    /// # Errors
    /// [`ServerError`] if authenticator initialization fails.
    pub fn authenticator_chain_with_sa(
        &self,
        sa_auth: Arc<ServiceAccountTokenAuthenticator>,
    ) -> Result<AuthenticatorChain, ServerError> {
        self.authenticator_chain_with_tokens(sa_auth, Vec::new())
    }

    /// [`Self::authenticator_chain_with_sa`] additionally accepting the
    /// `<id>.<secret>` kubelet TLS-bootstrap `tokens` (group
    /// `system:bootstrappers`; agent-join mode).
    ///
    /// # Errors
    /// [`ServerError`] on an invalid CA bundle or malformed bootstrap token.
    pub fn authenticator_chain_with_tokens(
        &self,
        sa_auth: Arc<ServiceAccountTokenAuthenticator>,
        tokens: Vec<BootstrapToken>,
    ) -> Result<AuthenticatorChain, ServerError> {
        let ca_bundle = CaBundle::from_single_der(self.ca.cert_der())
            .map_err(|e| err_pki(format!("x509 CA bundle: {e}")))?;
        let x509 = Arc::new(X509Authenticator::new(ca_bundle));
        let bootstrap = Arc::new(BootstrapTokenAuthenticator::new(tokens));

        Ok(AuthenticatorChain::new()
            .with_x509(x509)
            .with_service_account(sa_auth)
            .with_bootstrap(bootstrap)
            .with_allow_anonymous(false))
    }

    /// An independent handle on the cluster CA (for the in-process kubelet
    /// CSR signer).
    ///
    /// # Errors
    /// [`ServerError`] if the CA material fails to reload.
    pub fn signing_ca(&self) -> Result<Arc<ClusterCa>, ServerError> {
        ClusterCa::from_pem(self.ca.cert_pem(), self.ca.key_pem())
            .map(Arc::new)
            .map_err(|e| err_pki(format!("reload cluster CA: {e}")))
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

    /// Atomically writes `admin.kubeconfig` (`0600`) to `path`.
    ///
    /// Always checks file type (rejecting symlinks/non-regular files) and mode
    /// (`(mode & 0o077) == 0`). If an existing regular file already has secure
    /// permissions AND identical YAML bytes, it is left untouched; if its mode
    /// is overly permissive (e.g. `0644`) or its contents differ, it is
    /// atomically replaced with a fresh `0600` file.
    ///
    /// # Errors
    /// [`ServerError`] on encoding, symlink/non-regular target, or filesystem failure.
    pub fn write_admin_kubeconfig(
        &self,
        path: &Path,
        server_url: &str,
    ) -> Result<AdminKubeconfig, ServerError> {
        let kc = self.admin_kubeconfig(server_url);
        let yaml = kc
            .to_yaml()
            .map_err(|e| err_pki(format!("encode admin kubeconfig: {e}")))?;

        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(err_pki(format!(
                        "admin kubeconfig path {} must be a regular file (symlinks are forbidden)",
                        path.display()
                    )));
                }
                let perms_ok = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        (meta.permissions().mode() & 0o077) == 0
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                };
                if perms_ok {
                    if let Ok(existing) = fs::read(path) {
                        if existing == yaml.as_bytes() {
                            return Ok(kc);
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(err_io(format!(
                    "stat admin kubeconfig {}: {e}",
                    path.display()
                )));
            }
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                create_dir_all_durable(parent, 0o700)?;
            }
        }
        write_secret_file_atomic(path, yaml.as_bytes())
            .map_err(|e| err_pki(format!("write admin kubeconfig {}: {e}", path.display())))?;
        Ok(kc)
    }

    /// Builds the webhook mTLS [`rk_apiserver::ClientIdentity`]: loads the
    /// explicit `--admission-webhook-client-cert` /
    /// `--admission-webhook-client-key` pair when configured, otherwise returns
    /// the dedicated cluster-CA-signed `webhook-client` identity
    /// (`CN=system:kube-apiserver-webhook-client`).
    ///
    /// # Errors
    /// [`ServerError`] if configured files are missing, symlinked, overly
    /// permissive, malformed, or mismatched.
    pub fn webhook_client_identity(
        &self,
        config: &ServerConfig,
    ) -> Result<rk_apiserver::ClientIdentity, ServerError> {
        if let (Some(cert_path), Some(key_path)) = (
            config.admission_webhook_client_cert.as_deref(),
            config.admission_webhook_client_key.as_deref(),
        ) {
            validate_public_file(cert_path)?;
            validate_secret_file(key_path)?;
            let cert_pem = fs::read(cert_path)
                .map_err(|e| err_io(format!("read {}: {e}", cert_path.display())))?;
            let key_pem = Zeroizing::new(
                fs::read(key_path)
                    .map_err(|e| err_io(format!("read {}: {e}", key_path.display())))?,
            );
            return rk_apiserver::ClientIdentity::from_pem_bytes(&cert_pem, &key_pem)
                .map_err(err_pki);
        }
        Ok(rk_apiserver::ClientIdentity {
            chain: vec![CertificateDer::from(self.webhook_client_cert_der.clone())],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                self.webhook_client_key_pkcs8_der.as_slice().to_vec(),
            )),
        })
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

    /// Signs a serving certificate for this node's kubelet endpoint under the
    /// cluster CA (`CN=system:node:<node-name>`; SANs: the node name and,
    /// unless unspecified, the node IP the API server dials). It is issued
    /// anew on every start and never written to disk.
    ///
    /// # Errors
    /// [`ServerError`] if signing fails.
    pub fn issue_kubelet_serving_cert(
        &self,
        node_name: &str,
        node_ip: IpAddr,
    ) -> Result<rk_authn::SignedCertificate, ServerError> {
        let ips = if node_ip.is_unspecified() {
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]
        } else {
            vec![node_ip]
        };
        let spec = LeafCertSpec::server(
            format!("system:node:{node_name}"),
            vec![node_name.to_owned()],
            ips,
        );
        self.ca
            .sign_leaf(&spec, &SystemClock)
            .map_err(|e| err_pki(format!("sign kubelet serving cert for {node_name:?}: {e}")))
    }
}

/// Shared cluster identity files an HA voter requires in `--pki-dir` (written
/// by `ha-pki`); a voter never generates any of them.
pub const HA_REQUIRED_PKI_FILES: [&str; 7] = [
    "ca.crt",
    "ca.key",
    "apiserver.crt",
    "apiserver.key",
    "admin.crt",
    "admin.key",
    "sa.key",
];

/// `true` iff `a` and `b` both exist and resolve to the same directory inode
/// (`(st_dev, st_ino)` on Unix).
pub(crate) fn same_directory(a: &Path, b: &Path) -> Result<bool, ServerError> {
    let meta = |p: &Path| match fs::metadata(p) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err_io(format!("stat {}: {e}", p.display()))),
    };
    let (Some(ma), Some(mb)) = (meta(a)?, meta(b)?) else {
        return Ok(false);
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
    }
    #[cfg(not(unix))]
    {
        drop((ma, mb));
        let canon = |p: &Path| {
            fs::canonicalize(p).map_err(|e| err_io(format!("canonicalize {}: {e}", p.display())))
        };
        Ok(canon(a)? == canon(b)?)
    }
}

/// Takes `<pki-dir>/.init.lock` for an explicit shared `--pki-dir`, EXCEPT when
/// `pki_dir` is the very same directory inode as `<data-dir>`: the caller
/// already holds that `.init.lock`, and a second independently opened
/// descriptor's blocking exclusive `flock` would conflict with it inside this
/// one process (deadlocking startup and SIGTERM shutdown), so the held lock is
/// reused instead.
fn acquire_shared_pki_lock(
    config: &ServerConfig,
    dir: &Path,
) -> Result<Option<InitLockGuard>, ServerError> {
    if config.pki_dir.is_none() || same_directory(dir, &config.data_dir)? {
        return Ok(None);
    }
    acquire_init_lock(dir).map(Some)
}

fn path_entry_exists(path: &Path) -> Result<bool, ServerError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(err_io(format!("stat {}: {e}", path.display()))),
    }
}

/// Returns `true` if ANY non-directory entry (file, symlink, socket, etc.) other
/// than `pki/ca.key` and `.init.lock` exists anywhere under `config.data_dir`
/// (recursively) or at `config.kubeconfig_path()`.
///
/// Orphan `ca.key` recovery is allowed ONLY when `ca.key` itself and `.init.lock`
/// are the sole files present across the entire data directory and kubeconfig path.
fn has_existing_cluster_artifacts(config: &ServerConfig) -> Result<bool, ServerError> {
    let allowed_ca_key = config.pki_dir().join("ca.key");
    let allowed_init_lock = config.data_dir.join(".init.lock");

    // Check configured kubeconfig_path explicitly in case it lives outside `data_dir`.
    let kc_path = config.kubeconfig_path();
    if kc_path != allowed_ca_key && kc_path != allowed_init_lock && path_entry_exists(&kc_path)? {
        return Ok(true);
    }

    let root = &config.data_dir;
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(err_io(format!("stat {}: {e}", root.display()))),
    };
    if !meta.file_type().is_dir() {
        return Ok(true);
    }

    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let entries =
            fs::read_dir(&dir).map_err(|e| err_io(format!("read_dir {}: {e}", dir.display())))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| err_io(format!("read_dir entry in {}: {e}", dir.display())))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| err_io(format!("file_type {}: {e}", path.display())))?;
            if ft.is_dir() {
                stack.push(path);
            } else if path != allowed_ca_key && path != allowed_init_lock {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Loads an existing CA (validating regular files & `0600` key perms) or
/// bootstraps a fresh one. Recovers cleanly from an interrupted first CA
/// bootstrap where `ca.key` was written before a crash prevented `ca.crt` from
/// being published ONLY when NO issued certs, kubeconfig, or store data exist.
/// If any cluster artifact exists while `ca.crt` is missing, FAILS CLOSED
/// without touching or unlinking `ca.key`.
fn load_or_bootstrap_ca(
    config: &ServerConfig,
    clock: SystemClock,
) -> Result<ClusterCa, ServerError> {
    let dir = config.pki_dir();
    let cert_path = dir.join("ca.crt");
    let key_path = dir.join("ca.key");
    let cert_exists = path_entry_exists(&cert_path)?;
    let key_exists = path_entry_exists(&key_path)?;

    match (cert_exists, key_exists) {
        (true, true) => {
            validate_public_file(&cert_path)?;
            validate_secret_file(&key_path)?;
            ClusterCa::load_or_bootstrap(&dir, &CaBootstrapConfig::default(), &clock)
                .map_err(|e| err_pki(format!("load cluster CA: {e}")))
        }
        (false, true) => {
            if has_existing_cluster_artifacts(config)? {
                return Err(err_pki(format!(
                    "refusing to replace CA: {} is missing while {} and existing cluster artifacts (issued certs, kubeconfig, or store data) are present",
                    cert_path.display(),
                    key_path.display()
                )));
            }
            // True interrupted first CA initialization (`ca.key` is always written before
            // `ca.crt` and no cluster artifacts exist yet): verify `ca.key` is not a symlink,
            // clean up the orphan, and bootstrap a fresh CA pair.
            validate_secret_file(&key_path)?;
            fs::remove_file(&key_path)
                .map_err(|e| err_io(format!("remove orphan {}: {e}", key_path.display())))?;
            sync_dir_path(&dir)?;
            ClusterCa::load_or_bootstrap(&dir, &CaBootstrapConfig::default(), &clock)
                .map_err(|e| err_pki(format!("bootstrap cluster CA after recovery: {e}")))
        }
        (true, false) => Err(err_pki(format!(
            "incomplete CA state in {}: ca.crt exists without ca.key",
            dir.display()
        ))),
        (false, false) => ClusterCa::load_or_bootstrap(&dir, &CaBootstrapConfig::default(), &clock)
            .map_err(|e| err_pki(format!("bootstrap cluster CA: {e}"))),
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
    if let Some(ep_ip) = config.kubernetes_endpoint_ip() {
        let ip = IpAddr::V4(ep_ip);
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    let add_host_san = |raw: &str, dns: &mut Vec<String>, ips: &mut Vec<IpAddr>| {
        let host = crate::config::strip_optional_port(raw);
        let stripped = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            if !ip.is_unspecified() && !ips.contains(&ip) {
                ips.push(ip);
            }
        } else if !stripped.is_empty()
            && stripped
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
            && !dns.iter().any(|d| d == stripped)
        {
            dns.push(stripped.to_owned());
        }
    };
    if let Some(adv) = &config.advertise_host {
        add_host_san(adv, &mut dns, &mut ips);
    }
    let ext = config.external_host();
    add_host_san(&ext, &mut dns, &mut ips);
    (dns, ips)
}

fn verify_ecdsa_key_matches_cert(key_der: &[u8], subject_public_key: &[u8]) -> bool {
    let rng = SystemRandom::new();
    let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key_der, &rng) else {
        return false;
    };
    kp.public_key().as_ref() == subject_public_key
}

/// Mints shared cluster PKI material (`ca.{crt,key}`, `admin.{crt,key}`,
/// `sa.key`, and `apiserver.{crt,key}` with default SANs plus `extra_sans`) into
/// `dir` for multi-voter HA control planes (`ha-pki`). Refuses to overwrite an
/// existing `ca.crt`.
pub(crate) fn write_shared_cluster_pki(
    dir: &Path,
    extra_sans: &[String],
) -> Result<(), ServerError> {
    ensure_private_dir(dir)?;
    let ca_cert_path = dir.join("ca.crt");
    if path_entry_exists(&ca_cert_path)? {
        return Err(err_pki(format!(
            "{} already exists; refusing to replace an existing cluster CA",
            ca_cert_path.display()
        )));
    }
    let clock = SystemClock;
    let ca = ClusterCa::load_or_bootstrap(dir, &CaBootstrapConfig::default(), &clock)
        .map_err(|e| err_pki(format!("generate cluster CA: {e}")))?;
    let cfg = ServerConfig::new(dir);
    let (mut dns_sans, mut ip_sans) = apiserver_sans(&cfg);
    for san in extra_sans {
        let stripped = san.trim().trim_start_matches('[').trim_end_matches(']');
        if stripped.is_empty() {
            continue;
        }
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            if !ip_sans.contains(&ip) {
                ip_sans.push(ip);
            }
        } else if !dns_sans.iter().any(|d| d == stripped) {
            dns_sans.push(stripped.to_owned());
        }
    }
    let _ = load_or_issue_apiserver(dir, &ca, &dns_sans, &ip_sans, clock)?;
    let _ = load_or_issue_admin(dir, &ca, clock)?;
    let _ = load_or_create_sa_key(dir)?;
    let _ = load_or_bootstrap_front_proxy(dir, clock)?;
    Ok(())
}

fn verify_server_cert_against_ca(
    leaf_der: &[u8],
    key_der: &[u8],
    ca: &ClusterCa,
    required_dns: &[String],
    required_ips: &[IpAddr],
    allow_superset: bool,
    clock: SystemClock,
) -> bool {
    let Ok(parsed) = parse_certificate(leaf_der) else {
        return false;
    };
    let now = clock.now_unix_secs();
    if now < 0 || parsed.not_before_unix > now || now >= parsed.not_after_unix {
        return false;
    }
    if parsed.is_ca() || !parsed.has_eku_extension() || !parsed.has_server_auth_eku() {
        return false;
    }
    if !verify_ecdsa_key_matches_cert(key_der, &parsed.subject_public_key) {
        return false;
    }

    // Verify required DNS and IP SAN sets (exact match for per-node single-node
    // PKI so stale advertised hosts are pruned; superset match for shared HA PKI).
    let got_dns: BTreeSet<&str> = parsed.dns_names.iter().map(String::as_str).collect();
    let want_dns: BTreeSet<&str> = required_dns.iter().map(String::as_str).collect();
    if allow_superset {
        if !want_dns.is_subset(&got_dns) {
            return false;
        }
    } else if got_dns != want_dns {
        return false;
    }
    let got_ips: BTreeSet<IpAddr> = parsed.ip_addresses.iter().copied().collect();
    let want_ips: BTreeSet<IpAddr> = required_ips.iter().copied().collect();
    if allow_superset {
        if !want_ips.is_subset(&got_ips) {
            return false;
        }
    } else if got_ips != want_ips {
        return false;
    }

    // Cryptographically verify CA signature and RFC 5280 serverAuth usage.
    let ca_cert = CertificateDer::from(ca.cert_der());
    let Ok(anchor) = webpki::anchor_from_trusted_cert(&ca_cert) else {
        return false;
    };
    let leaf_cert = CertificateDer::from(leaf_der);
    let Ok(end_entity) = webpki::EndEntityCert::try_from(&leaf_cert) else {
        return false;
    };
    let now_time = UnixTime::since_unix_epoch(Duration::from_secs(now.unsigned_abs()));
    end_entity
        .verify_for_usage(
            rk_authn::x509::SUPPORTED_X509_ALGS,
            &[anchor],
            &[],
            now_time,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .is_ok()
}

/// Shared `--pki-dir` serving cert resolution: reuses `shared_dir/apiserver.{crt,key}`
/// read-only when its SANs already cover `(dns_sans, ip_sans)`; otherwise issues (or
/// reloads) a per-node serving cert under `local_dir` signed by the shared `ca` so
/// concurrent HA voters never overwrite each other's serving certificates.
fn load_shared_or_issue_local_apiserver(
    shared_dir: &Path,
    local_dir: &Path,
    ca: &ClusterCa,
    dns_sans: &[String],
    ip_sans: &[IpAddr],
    clock: SystemClock,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), ServerError> {
    let cert_path = shared_dir.join("apiserver.crt");
    let key_path = shared_dir.join("apiserver.key");
    if path_entry_exists(&cert_path)? && path_entry_exists(&key_path)? {
        validate_secret_file(&key_path)?;
        validate_public_file(&cert_path)?;
        let cert_pem = fs::read_to_string(&cert_path)
            .map_err(|e| err_io(format!("read {}: {e}", cert_path.display())))?;
        let key_pem = Zeroizing::new(
            fs::read_to_string(&key_path)
                .map_err(|e| err_io(format!("read {}: {e}", key_path.display())))?,
        );
        if let (Ok(certs), Ok(key_der)) = (
            decode_pem_all(&cert_pem, "CERTIFICATE"),
            decode_pem_single_secret(&key_pem, "PRIVATE KEY"),
        ) {
            if let Some(leaf) = certs.into_iter().next() {
                if verify_server_cert_against_ca(
                    &leaf, &key_der, ca, dns_sans, ip_sans, true, clock,
                ) {
                    return Ok((leaf, key_der));
                }
            }
        }
    }
    ensure_private_dir(local_dir)?;
    load_or_issue_apiserver(local_dir, ca, dns_sans, ip_sans, clock)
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

    let cert_exists = path_entry_exists(&cert_path)?;
    let key_exists = path_entry_exists(&key_path)?;
    if key_exists {
        validate_secret_file(&key_path)?;
    }
    if cert_exists {
        validate_public_file(&cert_path)?;
    }

    if cert_exists && key_exists {
        let cert_pem = fs::read_to_string(&cert_path)
            .map_err(|e| err_io(format!("read {}: {e}", cert_path.display())))?;
        let key_pem = Zeroizing::new(
            fs::read_to_string(&key_path)
                .map_err(|e| err_io(format!("read {}: {e}", key_path.display())))?,
        );
        if let (Ok(certs), Ok(key_der)) = (
            decode_pem_all(&cert_pem, "CERTIFICATE"),
            decode_pem_single_secret(&key_pem, "PRIVATE KEY"),
        ) {
            if let Some(leaf) = certs.into_iter().next() {
                if verify_server_cert_against_ca(
                    &leaf, &key_der, ca, dns_sans, ip_sans, false, clock,
                ) {
                    return Ok((leaf, key_der));
                }
            }
        }
    }

    let spec = LeafCertSpec::server("kube-apiserver", dns_sans.to_vec(), ip_sans.to_vec());
    let signed = ca
        .sign_leaf(&spec, &clock)
        .map_err(|e| err_pki(format!("sign apiserver serving cert: {e}")))?;
    // Publish key (0600) first, then cert (0644), under `.init.lock`.
    write_secret_file_atomic(&key_path, signed.key_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", key_path.display())))?;
    write_public_file_atomic(&cert_path, signed.cert_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", cert_path.display())))?;
    Ok((signed.cert_der, signed.key_pkcs8_der))
}

fn load_or_issue_admin(
    dir: &Path,
    ca: &ClusterCa,
    clock: SystemClock,
) -> Result<(String, Zeroizing<String>), ServerError> {
    let cert_path = dir.join("admin.crt");
    let key_path = dir.join("admin.key");

    let cert_exists = path_entry_exists(&cert_path)?;
    let key_exists = path_entry_exists(&key_path)?;
    if key_exists {
        validate_secret_file(&key_path)?;
    }
    if cert_exists {
        validate_public_file(&cert_path)?;
    }

    if cert_exists && key_exists {
        let cert_pem = fs::read_to_string(&cert_path)
            .map_err(|e| err_io(format!("read {}: {e}", cert_path.display())))?;
        let key_pem = Zeroizing::new(
            fs::read_to_string(&key_path)
                .map_err(|e| err_io(format!("read {}: {e}", key_path.display())))?,
        );
        // Reuse rk-authn's full cryptographic verifier (CA signature + validity +
        // clientAuth EKU + private-key/public-key pair match), then assert the
        // exact expected admin identity (`CN=kubernetes-admin`, `O=system:masters`).
        let probe = AdminKubeconfig {
            cluster_name: CLUSTER_NAME.to_owned(),
            server_url: "https://127.0.0.1:6443".to_owned(),
            context_name: CONTEXT_NAME.to_owned(),
            user_name: ADMIN_COMMON_NAME.to_owned(),
            ca_cert_pem: ca.cert_pem().to_owned(),
            client_cert_pem: cert_pem.clone(),
            client_key_pem: key_pem.clone(),
        };
        if let Ok(identity) = probe.verify(&clock) {
            if identity.username == ADMIN_COMMON_NAME
                && identity.groups.iter().any(|g| g == GROUP_SYSTEM_MASTERS)
            {
                return Ok((cert_pem, key_pem));
            }
        }
    }

    let spec = LeafCertSpec::client(ADMIN_COMMON_NAME, vec![GROUP_SYSTEM_MASTERS.to_owned()]);
    let signed = ca
        .sign_leaf(&spec, &clock)
        .map_err(|e| err_pki(format!("sign admin client cert: {e}")))?;
    write_secret_file_atomic(&key_path, signed.key_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", key_path.display())))?;
    write_public_file_atomic(&cert_path, signed.cert_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", cert_path.display())))?;
    Ok((signed.cert_pem, signed.key_pem))
}

/// Loads (validating file types, `0600` keys, signature, validity, EKU,
/// key-pair match and `CN=front-proxy-client`) or bootstraps the front-proxy
/// CA under `<pki>/front-proxy/` and the aggregator's client certificate.
/// A `ca.key` orphaned by an interrupted first bootstrap (no `ca.crt` was
/// ever published and no client credential was issued, so nothing can trust
/// it yet) is replaced; a `ca.key` whose `ca.crt` is missing while
/// `front-proxy-client.{crt,key}` exist fails startup instead (the key is
/// kept). A client certificate that no longer verifies against the CA is
/// reissued; a verifying one is reused with its full chain (leaf +
/// intermediates).
fn load_or_bootstrap_front_proxy(
    dir: &Path,
    clock: SystemClock,
) -> Result<FrontProxyPki, ServerError> {
    let ca_dir = ensure_private_child_dir(dir, FRONT_PROXY_DIR, true)?;
    let ca_cert_path = ca_dir.join("ca.crt");
    let ca_key_path = ca_dir.join("ca.key");
    let ca_cert_exists = path_entry_exists(&ca_cert_path)?;
    let ca_key_exists = path_entry_exists(&ca_key_path)?;
    if ca_key_exists {
        validate_secret_file(&ca_key_path)?;
    }
    let cert_path = dir.join("front-proxy-client.crt");
    let key_path = dir.join("front-proxy-client.key");
    let cert_exists = path_entry_exists(&cert_path)?;
    let key_exists = path_entry_exists(&key_path)?;
    if ca_cert_exists {
        validate_public_file(&ca_cert_path)?;
    } else if ca_key_exists {
        if cert_exists || key_exists {
            // The CA already issued the persisted front-proxy client
            // credentials (and `requestheader-client-ca-file` may have been
            // handed to extension API servers): its certificate is missing,
            // not orphaned. Never destroy an established CA key.
            return Err(front_proxy_ca_cert_missing(&ca_cert_path, &ca_key_path));
        }
        // Interrupted first bootstrap: `ca.key` was written but `ca.crt`
        // never published and nothing was issued, so nothing can trust it.
        fs::remove_file(&ca_key_path)
            .map_err(|e| err_io(format!("remove orphan {}: {e}", ca_key_path.display())))?;
        sync_dir_path(&ca_dir)?;
    }
    let ca = ClusterCa::load_or_bootstrap(
        &ca_dir,
        &CaBootstrapConfig {
            common_name: FRONT_PROXY_CA_COMMON_NAME.to_owned(),
            organization: None,
            ..CaBootstrapConfig::default()
        },
        &clock,
    )
    .map_err(|e| err_pki(format!("load front-proxy CA: {e}")))?;

    if key_exists {
        validate_secret_file(&key_path)?;
    }
    if cert_exists {
        validate_public_file(&cert_path)?;
    }
    if cert_exists && key_exists {
        let cert_pem = fs::read_to_string(&cert_path)
            .map_err(|e| err_io(format!("read {}: {e}", cert_path.display())))?;
        let key_pem = Zeroizing::new(
            fs::read_to_string(&key_path)
                .map_err(|e| err_io(format!("read {}: {e}", key_path.display())))?,
        );
        // rk-authn's client-certificate verifier: CA signature, validity,
        // clientAuth EKU and key-pair match, then the exact identity.
        let probe = AdminKubeconfig {
            cluster_name: CLUSTER_NAME.to_owned(),
            server_url: "https://127.0.0.1:6443".to_owned(),
            context_name: CONTEXT_NAME.to_owned(),
            user_name: FRONT_PROXY_CLIENT_CN.to_owned(),
            ca_cert_pem: ca.cert_pem().to_owned(),
            client_cert_pem: cert_pem.clone(),
            client_key_pem: key_pem.clone(),
        };
        if probe
            .verify(&clock)
            .is_ok_and(|id| id.username == FRONT_PROXY_CLIENT_CN)
        {
            // The whole verified chain (leaf + intermediates) is kept.
            if let (Ok(chain), Ok(key_der)) = (
                decode_pem_all(&cert_pem, "CERTIFICATE"),
                decode_pem_single_secret(&key_pem, "PRIVATE KEY"),
            ) {
                if !chain.is_empty() {
                    return Ok(FrontProxyPki {
                        ca_cert_pem: ca.cert_pem().to_owned(),
                        client_chain_der: chain,
                        client_key_pkcs8_der: key_der,
                    });
                }
            }
        }
    }
    let signed = ca
        .sign_leaf(
            &LeafCertSpec::client(FRONT_PROXY_CLIENT_CN, Vec::new()),
            &clock,
        )
        .map_err(|e| err_pki(format!("sign front-proxy client cert: {e}")))?;
    write_secret_file_atomic(&key_path, signed.key_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", key_path.display())))?;
    write_public_file_atomic(&cert_path, signed.cert_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", cert_path.display())))?;
    Ok(FrontProxyPki {
        ca_cert_pem: ca.cert_pem().to_owned(),
        client_chain_der: vec![signed.cert_der],
        client_key_pkcs8_der: signed.key_pkcs8_der,
    })
}

#[cold]
#[inline(never)]
fn front_proxy_ca_cert_missing(ca_cert_path: &Path, ca_key_path: &Path) -> ServerError {
    err_pki(format!(
        "front-proxy CA certificate {} is missing while its key {} and the front-proxy client \
         credentials it issued exist; refusing to replace an established CA key: restore {} \
         (or remove the whole front-proxy PKI deliberately)",
        ca_cert_path.display(),
        ca_key_path.display(),
        ca_cert_path.display(),
    ))
}

fn load_or_issue_webhook_client(
    dir: &Path,
    ca: &ClusterCa,
    clock: SystemClock,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), ServerError> {
    let cert_path = dir.join("webhook-client.crt");
    let key_path = dir.join("webhook-client.key");

    let cert_exists = path_entry_exists(&cert_path)?;
    let key_exists = path_entry_exists(&key_path)?;
    if key_exists {
        validate_secret_file(&key_path)?;
    }
    if cert_exists {
        validate_public_file(&cert_path)?;
    }

    if cert_exists && key_exists {
        let cert_pem = fs::read_to_string(&cert_path)
            .map_err(|e| err_io(format!("read {}: {e}", cert_path.display())))?;
        let key_pem = Zeroizing::new(
            fs::read_to_string(&key_path)
                .map_err(|e| err_io(format!("read {}: {e}", key_path.display())))?,
        );
        let probe = AdminKubeconfig {
            cluster_name: CLUSTER_NAME.to_owned(),
            server_url: "https://127.0.0.1:6443".to_owned(),
            context_name: CONTEXT_NAME.to_owned(),
            user_name: WEBHOOK_CLIENT_COMMON_NAME.to_owned(),
            ca_cert_pem: ca.cert_pem().to_owned(),
            client_cert_pem: cert_pem.clone(),
            client_key_pem: key_pem.clone(),
        };
        if let Ok(identity) = probe.verify(&clock) {
            if identity.username == WEBHOOK_CLIENT_COMMON_NAME
                && identity.groups.iter().all(|g| g == "system:authenticated")
            {
                if let (Ok(certs), Ok(key_der)) = (
                    decode_pem_all(&cert_pem, "CERTIFICATE"),
                    decode_pem_single_secret(&key_pem, "PRIVATE KEY"),
                ) {
                    if let Some(leaf) = certs.into_iter().next() {
                        return Ok((leaf, key_der));
                    }
                }
            }
        }
    }

    let spec = LeafCertSpec::client(WEBHOOK_CLIENT_COMMON_NAME, Vec::new());
    let signed = ca
        .sign_leaf(&spec, &clock)
        .map_err(|e| err_pki(format!("sign webhook client cert: {e}")))?;
    write_secret_file_atomic(&key_path, signed.key_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", key_path.display())))?;
    write_public_file_atomic(&cert_path, signed.cert_pem.as_bytes())
        .map_err(|e| err_pki(format!("write {}: {e}", cert_path.display())))?;
    Ok((signed.cert_der, signed.key_pkcs8_der))
}

fn load_or_create_sa_key(dir: &Path) -> Result<SigningKey, ServerError> {
    let path = dir.join("sa.key");
    if path_entry_exists(&path)? {
        validate_secret_file(&path)?;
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

/// HA: loads and verifies the PROVISIONED admin client identity
/// (`CN=kubernetes-admin`, `O=system:masters`, signed by the shared CA);
/// never re-issues it.
fn load_provisioned_admin(
    dir: &Path,
    ca: &ClusterCa,
    clock: SystemClock,
) -> Result<(String, Zeroizing<String>), ServerError> {
    let cert_path = dir.join("admin.crt");
    let key_path = dir.join("admin.key");
    let cert_pem = fs::read_to_string(&cert_path)
        .map_err(|e| err_io(format!("read {}: {e}", cert_path.display())))?;
    let key_pem = Zeroizing::new(
        fs::read_to_string(&key_path)
            .map_err(|e| err_io(format!("read {}: {e}", key_path.display())))?,
    );
    let probe = AdminKubeconfig {
        cluster_name: CLUSTER_NAME.to_owned(),
        server_url: "https://127.0.0.1:6443".to_owned(),
        context_name: CONTEXT_NAME.to_owned(),
        user_name: ADMIN_COMMON_NAME.to_owned(),
        ca_cert_pem: ca.cert_pem().to_owned(),
        client_cert_pem: cert_pem.clone(),
        client_key_pem: key_pem.clone(),
    };
    let identity = probe.verify(&clock).map_err(|e| {
        err_pki(format!(
            "provisioned {} does not verify against the shared cluster CA: {e}",
            cert_path.display()
        ))
    })?;
    if identity.username != ADMIN_COMMON_NAME
        || !identity.groups.iter().any(|g| g == GROUP_SYSTEM_MASTERS)
    {
        return Err(err_pki(format!(
            "provisioned {} is not the cluster admin identity (CN={ADMIN_COMMON_NAME}, O={GROUP_SYSTEM_MASTERS})",
            cert_path.display()
        )));
    }
    Ok((cert_pem, key_pem))
}

/// HA: loads the PROVISIONED shared ServiceAccount signing key; never generates one.
fn load_existing_sa_key(dir: &Path) -> Result<SigningKey, ServerError> {
    let path = dir.join("sa.key");
    validate_secret_file(&path)?;
    let pem = Zeroizing::new(
        fs::read_to_string(&path).map_err(|e| err_io(format!("read {}: {e}", path.display())))?,
    );
    SigningKey::from_pem(&pem, None).map_err(|e| err_pki(format!("parse {}: {e}", path.display())))
}
#[cfg(test)]
mod tests {
    use super::*;

    fn front_proxy_dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pki");
        ensure_private_dir(&dir).unwrap();
        (tmp, dir)
    }

    /// Astra R1 P1-1: a front-proxy `ca.key` whose `ca.crt` vanished after
    /// it issued the persisted client credentials is never unlinked —
    /// startup fails and the key survives; only a truly orphaned key (no
    /// issuance evidence) is replaced.
    #[test]
    fn missing_front_proxy_ca_cert_with_issued_client_fails_and_keeps_key() {
        let (_tmp, dir) = front_proxy_dir();
        let first = load_or_bootstrap_front_proxy(&dir, SystemClock).unwrap();
        let ca_crt = dir.join(FRONT_PROXY_DIR).join("ca.crt");
        let ca_key = dir.join(FRONT_PROXY_DIR).join("ca.key");
        let key_before = fs::read(&ca_key).unwrap();
        fs::remove_file(&ca_crt).unwrap();

        let err = load_or_bootstrap_front_proxy(&dir, SystemClock)
            .err()
            .expect("missing front-proxy CA cert must fail");
        assert!(err.message().contains("refusing to replace"), "{err}");
        assert_eq!(fs::read(&ca_key).unwrap(), key_before, "ca.key was touched");
        assert!(!ca_crt.exists());

        // Either issued credential alone is evidence too.
        fs::remove_file(dir.join("front-proxy-client.crt")).unwrap();
        assert!(load_or_bootstrap_front_proxy(&dir, SystemClock).is_err());
        assert_eq!(fs::read(&ca_key).unwrap(), key_before);

        // Restoring the certificate recovers the same CA.
        fs::write(&ca_crt, &first.ca_cert_pem).unwrap();
        let again = load_or_bootstrap_front_proxy(&dir, SystemClock).unwrap();
        assert_eq!(again.ca_cert_pem, first.ca_cert_pem);

        // No issuance evidence at all: an interrupted first bootstrap's
        // orphan key is replaced by a fresh CA.
        let (_tmp2, fresh) = front_proxy_dir();
        let orphan_dir = fresh.join(FRONT_PROXY_DIR);
        ensure_private_dir(&orphan_dir).unwrap();
        write_secret_file_atomic(&orphan_dir.join("ca.key"), &key_before).unwrap();
        let rebuilt = load_or_bootstrap_front_proxy(&fresh, SystemClock).unwrap();
        assert!(fresh.join("front-proxy-client.crt").exists());
        assert_ne!(fs::read(orphan_dir.join("ca.key")).unwrap(), key_before);
        assert_eq!(rebuilt.client_chain_der.len(), 1);
    }

    /// Astra R1 P1-2: a front-proxy client certificate issued through an
    /// intermediate (root -> intermediate -> leaf) is reused with its FULL
    /// chain, and the whole chain is what `rustls` presents.
    #[test]
    fn front_proxy_client_chain_keeps_intermediates() {
        let (_tmp, dir) = front_proxy_dir();
        let _boot = load_or_bootstrap_front_proxy(&dir, SystemClock).unwrap();
        let ca_dir = dir.join(FRONT_PROXY_DIR);
        let root = ClusterCa::from_pem(
            &fs::read_to_string(ca_dir.join("ca.crt")).unwrap(),
            &fs::read_to_string(ca_dir.join("ca.key")).unwrap(),
        )
        .unwrap();
        let inter = root
            .sign_intermediate_ca(
                &CaBootstrapConfig {
                    common_name: "front-proxy-intermediate".to_owned(),
                    organization: None,
                    ..CaBootstrapConfig::default()
                },
                &SystemClock,
            )
            .unwrap();
        let leaf = inter
            .sign_leaf(
                &LeafCertSpec::client(FRONT_PROXY_CLIENT_CN, Vec::new()),
                &SystemClock,
            )
            .unwrap();
        let chain_pem = format!("{}{}", leaf.cert_pem, inter.cert_pem());
        write_public_file_atomic(&dir.join("front-proxy-client.crt"), chain_pem.as_bytes())
            .unwrap();
        write_secret_file_atomic(&dir.join("front-proxy-client.key"), leaf.key_pem.as_bytes())
            .unwrap();

        let fp = load_or_bootstrap_front_proxy(&dir, SystemClock).unwrap();
        assert_eq!(
            fp.client_chain_der,
            vec![leaf.cert_der.clone(), inter.cert_der().to_vec()],
            "the verified chain must be reused whole, not reissued or truncated"
        );
        let presented = fp.client_chain();
        assert_eq!(presented.len(), 2);
        assert_eq!(presented[0].as_ref(), leaf.cert_der.as_slice());
        assert_eq!(presented[1].as_ref(), inter.cert_der());
        // The files were reused, not rewritten.
        assert_eq!(
            fs::read_to_string(dir.join("front-proxy-client.crt")).unwrap(),
            chain_pem
        );
    }

    /// Runs `f` on a helper thread, failing (instead of hanging the suite) if it
    /// does not finish within `secs` seconds.
    fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let _worker = std::thread::spawn(move || {
            let _sent = tx.send(f());
        });
        match rx.recv_timeout(Duration::from_secs(secs)) {
            Ok(v) => v,
            Err(e) => panic!("operation did not complete within {secs}s (deadlock?): {e}"),
        }
    }

    #[test]
    fn same_data_and_pki_dir_reuses_held_init_lock_without_deadlock() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("rk");
        let mut cfg = ServerConfig::for_tests(&root);
        cfg.pki_dir = Some(root.clone());
        // `--data-dir X --pki-dir X`: first boot generates, restart reloads.
        let first = cfg.clone();
        let pki = within(60, move || ClusterPki::load_or_bootstrap(&first)).unwrap();
        let second = cfg.clone();
        let again = within(60, move || ClusterPki::load_or_bootstrap(&second)).unwrap();
        assert_eq!(pki.ca_cert_pem(), again.ca_cert_pem());
        assert!(same_directory(&root, &cfg.pki_dir()).unwrap());

        // A held `<data-dir>/.init.lock` (as `ControlPlaneServer` startup holds it)
        // must be reused, not re-acquired through a second descriptor.
        let held = cfg.clone();
        within(60, move || {
            let _guard = acquire_init_lock(&held.data_dir).unwrap();
            ClusterPki::load_or_bootstrap_locked(&held).map(|_| ())
        })
        .unwrap();

        // A distinct directory still gets its own `<pki-dir>/.init.lock`.
        let other = tmp.path().join("other-pki");
        ensure_private_dir(&other).unwrap();
        assert!(!same_directory(&root, &other).unwrap());
        assert!(!same_directory(&root, &tmp.path().join("absent")).unwrap());
    }

    #[test]
    fn ha_voter_fails_closed_without_provisioned_shared_pki_and_sa_key() {
        let tmp = tempfile::TempDir::new().unwrap();
        let pki_dir = tmp.path().join("pki");
        let mut cfg = ServerConfig::for_tests(tmp.path().join("node-1"));
        cfg.pki_dir = Some(pki_dir.clone());

        // 1. Empty / absent shared PKI: fail closed, generate NOTHING.
        let err = ClusterPki::load_provisioned_ha_locked(&cfg).unwrap_err();
        assert!(err.to_string().contains("ca.crt"), "{err}");
        assert!(err.to_string().contains("sa.key"), "{err}");
        for name in HA_REQUIRED_PKI_FILES {
            assert!(
                !pki_dir.join(name).exists(),
                "HA voter must never generate {name}"
            );
        }

        // 2. Fully provisioned (`ha-pki`) shared PKI loads.
        write_shared_cluster_pki(&pki_dir, &[]).unwrap();
        let ca_before = fs::read(pki_dir.join("ca.crt")).unwrap();
        let sa_before = fs::read(pki_dir.join("sa.key")).unwrap();
        let pki = ClusterPki::load_provisioned_ha_locked(&cfg).unwrap();
        assert_eq!(pki.ca_cert_pem().as_bytes(), ca_before.as_slice());

        // 3. Missing ONLY `sa.key`: fail closed and never mint an independent key.
        fs::remove_file(pki_dir.join("sa.key")).unwrap();
        let err = ClusterPki::load_provisioned_ha_locked(&cfg).unwrap_err();
        assert!(err.to_string().contains("sa.key"), "{err}");
        assert!(!pki_dir.join("sa.key").exists());
        assert!(!cfg.data_dir.join("pki").join("sa.key").exists());

        // 4. Missing ONLY the CA key: fail closed, CA untouched.
        fs::write(pki_dir.join("sa.key"), &sa_before).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(pki_dir.join("sa.key"), fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(ClusterPki::load_provisioned_ha_locked(&cfg).is_ok());
        fs::remove_file(pki_dir.join("ca.key")).unwrap();
        let err = ClusterPki::load_provisioned_ha_locked(&cfg).unwrap_err();
        assert!(err.to_string().contains("ca.key"), "{err}");
        assert_eq!(fs::read(pki_dir.join("ca.crt")).unwrap(), ca_before);
    }

    #[test]
    fn webhook_client_identity_auto_minted_and_override() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ServerConfig::for_tests(dir.path());
        let pki = ClusterPki::load_or_bootstrap(&cfg).unwrap();

        // Auto-minted dedicated webhook client cert is persisted and reused.
        let cert_path = cfg.pki_dir().join("webhook-client.crt");
        let key_path = cfg.pki_dir().join("webhook-client.key");
        assert!(cert_path.is_file());
        assert!(key_path.is_file());
        let id1 = pki.webhook_client_identity(&cfg).unwrap();
        assert_eq!(id1.chain.len(), 1);
        let leaf1 = id1.chain.first().unwrap().as_ref();
        let parsed = parse_certificate(leaf1).unwrap();
        assert_eq!(
            parsed.subject_cn.as_deref(),
            Some(WEBHOOK_CLIENT_COMMON_NAME)
        );
        assert!(parsed.subject_orgs.is_empty());

        let cert_bytes = fs::read(&cert_path).unwrap();
        let pki2 = ClusterPki::load_or_bootstrap(&cfg).unwrap();
        assert_eq!(fs::read(&cert_path).unwrap(), cert_bytes);
        let id2 = pki2.webhook_client_identity(&cfg).unwrap();
        assert_eq!(id2.chain.first().unwrap().as_ref(), leaf1);

        // Explicit flag override loads a distinct client cert/key pair.
        let custom = pki
            .issue_client_cert("custom-webhook-client", Vec::new())
            .unwrap();
        let custom_cert = dir.path().join("custom.crt");
        let custom_key = dir.path().join("custom.key");
        write_public_file_atomic(&custom_cert, custom.cert_pem.as_bytes()).unwrap();
        write_secret_file_atomic(&custom_key, custom.key_pem.as_bytes()).unwrap();

        let mut cfg_override = cfg.clone();
        cfg_override.admission_webhook_client_cert = Some(custom_cert.clone());
        cfg_override.admission_webhook_client_key = Some(custom_key.clone());
        let id3 = pki.webhook_client_identity(&cfg_override).unwrap();
        assert_eq!(
            id3.chain.first().unwrap().as_ref(),
            custom.cert_der.as_slice()
        );

        // Mismatched cert/key override fails fast at startup.
        let other = pki
            .issue_client_cert("other-webhook-client", Vec::new())
            .unwrap();
        let bad_key = dir.path().join("other.key");
        write_secret_file_atomic(&bad_key, other.key_pem.as_bytes()).unwrap();
        cfg_override.admission_webhook_client_key = Some(bad_key);
        assert!(pki.webhook_client_identity(&cfg_override).is_err());
    }
}
