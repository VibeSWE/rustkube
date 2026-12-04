//! [`ServerConfig`]: everything `rustkube-server-single server --single-node`
//! accepts, with upstream-flavoured defaults.

use core::fmt;
use core::str::FromStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use crate::error::{ServerError, err_config};

/// Default `--bind-addr` (upstream `--secure-port=6443`, loopback only).
pub const DEFAULT_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6443);
/// Default `--metrics-bind-addr` (HTTPS, same PKI and authn/authz as the API).
pub const DEFAULT_METRICS_BIND_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10260);
/// Default `--service-cidr` (upstream `--service-cluster-ip-range`).
pub const DEFAULT_SERVICE_CIDR: &str = "10.96.0.0/12";
/// Default `--pod-cidr` (`--cluster-cidr`).
pub const DEFAULT_POD_CIDR: &str = "10.244.0.0/16";
/// Default `--node-name`.
pub const DEFAULT_NODE_NAME: &str = "rustkube-node";
/// Default `--data-dir`.
pub const DEFAULT_DATA_DIR: &str = "/var/lib/rustkube";
/// Default `rustkube-rt` API socket (`--runtime-socket`), aligned with
/// `rustkube-kubelet-rt`'s `RtRuntimeConfig::default()`.
pub const DEFAULT_RUNTIME_SOCKET: &str = "/run/rustkube/rt.sock";
/// Default maximum wait for kubelet health and Node `Ready=True` during startup.
pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
/// The ClusterIP range `rk-apiserver`'s allocator serves
/// ([`rk_apiserver::alloc::DEFAULT_SERVICE_CIDR`]); `--service-cidr` must match
/// it so `default/kubernetes` and auto-allocated Services agree.
pub const APISERVER_SERVICE_RANGE: Ipv4Cidr = Ipv4Cidr {
    addr: rk_apiserver::alloc::DEFAULT_SERVICE_CIDR.0,
    prefix: rk_apiserver::alloc::DEFAULT_SERVICE_CIDR.1,
};

/// An IPv4 CIDR block (`10.96.0.0/12`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Cidr {
    /// Network address (host bits zero).
    pub addr: Ipv4Addr,
    /// Prefix length (`0..=32`).
    pub prefix: u8,
}

const _: () = assert!(core::mem::size_of::<Ipv4Cidr>() <= 8);

impl Ipv4Cidr {
    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        }
    }

    /// First usable host address (`network + 1`): the `kubernetes` Service
    /// ClusterIP for a service CIDR.
    #[must_use]
    pub fn first_host(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr).wrapping_add(1))
    }

    /// `true` if `other` lies entirely inside `self`.
    #[must_use]
    pub fn contains_cidr(self, other: Self) -> bool {
        other.prefix >= self.prefix && (u32::from(other.addr) & self.mask()) == u32::from(self.addr)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = ServerError;

    fn from_str(s: &str) -> Result<Self, ServerError> {
        let (ip, bits) = s
            .split_once('/')
            .ok_or_else(|| err_config(format!("invalid CIDR {s:?}: missing '/<prefix>'")))?;
        let addr: Ipv4Addr = ip
            .parse()
            .map_err(|e| err_config(format!("invalid CIDR {s:?}: {e}")))?;
        let prefix: u8 = bits
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| err_config(format!("invalid CIDR {s:?}: prefix must be 0..=32")))?;
        let cidr = Self { addr, prefix };
        if u32::from(addr) & !cidr.mask() != 0 {
            return Err(err_config(format!(
                "invalid CIDR {s:?}: host bits set (did you mean {}/{prefix}?)",
                Ipv4Addr::from(u32::from(addr) & cidr.mask())
            )));
        }
        Ok(cidr)
    }
}

/// Where cluster state lives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageMode {
    /// `rk_raft_store::RaftStore` over `rk-wal` segments in `<data-dir>/store/wal`
    /// and checkpoints in `<data-dir>/store/checkpoints` (default).
    Durable,
    /// The same `RaftStore` state machine (`rk-mvcc-cacher`) over a volatile
    /// in-memory WAL ring and checkpoint store: nothing survives a restart.
    Ephemeral,
}

/// `rk-wal` durability mode for [`StorageMode::Durable`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WalSync {
    /// Run `rk-wal`'s start-up probe and use its pick (production default).
    Probe,
    /// Buffered writes + `fdatasync` per group commit (fast start-up, tests).
    Fdatasync,
}

/// WAL geometry and durability knobs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalTuning {
    /// Segment size in bytes (production: 64 MiB).
    pub segment_bytes: u64,
    /// Segments in the recycled ring.
    pub slots: u32,
    /// Sync mode.
    pub sync: WalSync,
    /// Permit a volatile filesystem (tmpfs) for the WAL (tests only).
    pub allow_volatile: bool,
}

impl Default for WalTuning {
    fn default() -> Self {
        Self {
            segment_bytes: rk_wal::DEFAULT_SEGMENT_LEN,
            slots: 4,
            sync: WalSync::Probe,
            allow_volatile: false,
        }
    }
}

/// Container runtime backing the in-process kubelet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeMode {
    /// `rustkube-kubelet-rt::RtPodRuntime` talking to a `rustkube-rt`
    /// supervisor on `socket`, with the `rustkube-oci` image service, host
    /// volumes and `rk-cni` networking (production).
    Rt {
        /// `rustkube-rt` API socket.
        socket: PathBuf,
    },
    /// Deterministic in-memory `rk_kubelet::fake` runtime, images, volumes and
    /// network: the full API path (scheduling, binding, status) is real, no
    /// process is started and no privilege is needed (CI, sandboxes).
    Fake,
}

/// Complete single-node server configuration.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Root of PKI (`pki/`), store (`store/`), kubelet state and the default
    /// admin kubeconfig.
    pub data_dir: PathBuf,
    /// HTTPS listen address (`:0` picks an ephemeral port).
    pub bind_addr: SocketAddr,
    /// Host written into the admin kubeconfig `server:` URL (default: the
    /// bind IP, or `127.0.0.1` for an unspecified bind IP).
    pub advertise_host: Option<String>,
    /// HTTPS `/metrics` + health listener (`None` disables it).
    pub metrics_bind_addr: Option<SocketAddr>,
    /// Node name (`system:node:<node-name>` kubelet identity).
    pub node_name: String,
    /// Node `InternalIP`.
    pub node_ip: IpAddr,
    /// Storage backend.
    pub storage: StorageMode,
    /// WAL tuning ([`StorageMode::Durable`] only).
    pub wal: WalTuning,
    /// Admin kubeconfig path (default `<data-dir>/admin.kubeconfig`).
    pub kubeconfig_out: Option<PathBuf>,
    /// Service ClusterIP range (must lie inside [`APISERVER_SERVICE_RANGE`]).
    pub service_cidr: Ipv4Cidr,
    /// Pod network range assigned to the node (`spec.podCIDR`).
    pub pod_cidr: Ipv4Cidr,
    /// Kubelet container runtime.
    pub runtime: RuntimeMode,
    /// Optional JSON-lines audit log file (in addition to the in-memory ring).
    pub audit_log_path: Option<PathBuf>,
    /// In-memory audit ring capacity (most recent events).
    pub audit_capacity: usize,
    /// `automountServiceAccountToken` of the bootstrapped / controller-created
    /// `default` ServiceAccounts. `false` by default: `rk-apiserver` does not
    /// serve the `serviceaccounts/token` (TokenRequest) subresource yet, so a
    /// projected token volume could never be materialised by the kubelet.
    pub automount_default_sa_token: bool,
    /// Maximum time startup waits for kubelet health and Node `Ready=True`
    /// (with `not-ready` taint cleared) before failing with a timeout error.
    pub startup_timeout: Duration,
}

impl ServerConfig {
    /// Defaults rooted at `data_dir`: durable store, `rustkube-rt` runtime.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            bind_addr: DEFAULT_BIND_ADDR,
            advertise_host: None,
            metrics_bind_addr: Some(DEFAULT_METRICS_BIND_ADDR),
            node_name: DEFAULT_NODE_NAME.to_owned(),
            node_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            storage: StorageMode::Durable,
            wal: WalTuning::default(),
            kubeconfig_out: None,
            service_cidr: Ipv4Cidr {
                addr: Ipv4Addr::new(10, 96, 0, 0),
                prefix: 12,
            },
            pod_cidr: Ipv4Cidr {
                addr: Ipv4Addr::new(10, 244, 0, 0),
                prefix: 16,
            },
            runtime: RuntimeMode::Rt {
                socket: PathBuf::from(DEFAULT_RUNTIME_SOCKET),
            },
            audit_log_path: None,
            audit_capacity: 16_384,
            automount_default_sa_token: false,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
        }
    }

    /// Hermetic test profile: ephemeral port, fake runtime, small
    /// `fdatasync` WAL ring on a possibly-volatile filesystem, metrics on an
    /// ephemeral port.
    #[must_use]
    pub fn for_tests(data_dir: impl Into<PathBuf>) -> Self {
        let mut c = Self::new(data_dir);
        c.bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        c.metrics_bind_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        c.runtime = RuntimeMode::Fake;
        c.wal = WalTuning {
            segment_bytes: 4 << 20,
            slots: 4,
            sync: WalSync::Fdatasync,
            allow_volatile: true,
        };
        c.startup_timeout = Duration::from_secs(5);
        c
    }

    /// Admin kubeconfig path.
    #[must_use]
    pub fn kubeconfig_path(&self) -> PathBuf {
        self.kubeconfig_out
            .clone()
            .unwrap_or_else(|| self.data_dir.join("admin.kubeconfig"))
    }

    /// `<data-dir>/pki`.
    #[must_use]
    pub fn pki_dir(&self) -> PathBuf {
        self.data_dir.join("pki")
    }

    /// `<data-dir>/store`.
    #[must_use]
    pub fn store_dir(&self) -> PathBuf {
        self.data_dir.join("store")
    }

    /// Host for the kubeconfig `server:` URL (bare IPv6 addresses are bracketed).
    #[must_use]
    pub fn advertise_host(&self) -> String {
        if let Some(h) = &self.advertise_host {
            let stripped = h.trim_start_matches('[').trim_end_matches(']');
            if let Ok(IpAddr::V6(v6)) = stripped.parse::<IpAddr>() {
                return format!("[{v6}]");
            }
            return h.clone();
        }
        match self.bind_addr.ip() {
            ip if ip.is_unspecified() => "127.0.0.1".to_owned(),
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        }
    }

    /// The `kubernetes` Service ClusterIP (first host of the service CIDR).
    #[must_use]
    pub fn kubernetes_service_ip(&self) -> Ipv4Addr {
        self.service_cidr.first_host()
    }

    /// Rejects configurations that can never work.
    ///
    /// # Errors
    /// [`ServerError`] naming the offending flag.
    pub fn validate(&self) -> Result<(), ServerError> {
        rk_client_api::Identity::node(&self.node_name)
            .map_err(|e| err_config(format!("--node-name {:?}: {e}", self.node_name)))?;
        if !is_dns1123_subdomain(&self.node_name) {
            return Err(err_config(format!(
                "--node-name {:?} is not a lowercase RFC 1123 subdomain",
                self.node_name
            )));
        }
        if self.service_cidr != APISERVER_SERVICE_RANGE {
            return Err(err_config(format!(
                "--service-cidr {} must match the apiserver ClusterIP allocator range {APISERVER_SERVICE_RANGE}",
                self.service_cidr
            )));
        }
        if self.startup_timeout.is_zero() {
            return Err(err_config("startup_timeout must be > 0"));
        }
        if self.service_cidr.prefix >= 31 {
            return Err(err_config("--service-cidr must hold at least two hosts"));
        }
        if self.pod_cidr.prefix > 30 {
            return Err(err_config("--pod-cidr is too small"));
        }
        if self.audit_capacity == 0 {
            return Err(err_config("--audit-capacity must be >= 1"));
        }
        if self.wal.slots < 2 || self.wal.segment_bytes < (1 << 20) {
            return Err(err_config(
                "WAL ring needs >= 2 segments of >= 1 MiB (--wal-segment-mib)",
            ));
        }
        Ok(())
    }
}

/// RFC 1123 subdomain (Kubernetes object names).
#[must_use]
pub fn is_dns1123_subdomain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b.first().is_some_and(u8::is_ascii_alphanumeric)
                && b.last().is_some_and(u8::is_ascii_alphanumeric)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parse_and_first_host() {
        let c: Ipv4Cidr = "10.96.0.0/12".parse().unwrap();
        assert_eq!(c.first_host(), Ipv4Addr::new(10, 96, 0, 1));
        assert!(APISERVER_SERVICE_RANGE.contains_cidr(c));
        let inner: Ipv4Cidr = "10.100.0.0/16".parse().unwrap();
        assert!(APISERVER_SERVICE_RANGE.contains_cidr(inner));
        let outside: Ipv4Cidr = "192.168.0.0/16".parse().unwrap();
        assert!(!APISERVER_SERVICE_RANGE.contains_cidr(outside));
        assert!("10.96.0.1/12".parse::<Ipv4Cidr>().is_err());
        assert!("10.96.0.0".parse::<Ipv4Cidr>().is_err());
        assert!("10.96.0.0/33".parse::<Ipv4Cidr>().is_err());
    }

    #[test]
    fn validate_rejects_bad_flags() {
        let mut c = ServerConfig::for_tests("/tmp/x");
        assert!(c.validate().is_ok());
        c.node_name = "Bad_Node".into();
        assert!(c.validate().is_err());
        c.node_name = "n1".into();
        c.service_cidr = "192.168.0.0/16".parse().unwrap();
        assert!(c.validate().is_err());
        // Sub-range of 10.96.0.0/12 must also be rejected because rk-apiserver's
        // allocator is fixed to 10.96.0.0/12.
        c.service_cidr = "10.100.0.0/16".parse().unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn advertise_host_defaults_and_ipv6_bracketing() {
        let mut c = ServerConfig::new("/d");
        assert_eq!(c.advertise_host(), "127.0.0.1");
        c.bind_addr = "0.0.0.0:6443".parse().unwrap();
        assert_eq!(c.advertise_host(), "127.0.0.1");
        c.bind_addr = "[::1]:6443".parse().unwrap();
        assert_eq!(c.advertise_host(), "[::1]");
        c.advertise_host = Some("::1".into());
        assert_eq!(c.advertise_host(), "[::1]");
        c.advertise_host = Some("[2001:db8::1]".into());
        assert_eq!(c.advertise_host(), "[2001:db8::1]");
        c.advertise_host = Some("2001:db8::2".into());
        assert_eq!(c.advertise_host(), "[2001:db8::2]");
        c.advertise_host = Some("api.example.test".into());
        assert_eq!(c.advertise_host(), "api.example.test");
    }
}
