//! `br_netfilter` precondition of native NetworkPolicy on bridged CNIs.
//!
//! Same-node pod-to-pod traffic over a Linux bridge reaches the `forward`
//! hook (where `inet rustkube_netpol` enforces) only when the `br_netfilter`
//! module is loaded and `net.bridge.bridge-nf-call-iptables` /
//! `bridge-nf-call-ip6tables` are `1`. Without them that traffic is silently
//! not enforced, so `--network-policy=native` ensures them itself (as kubeadm
//! preflight, K3s and flannel setups do) and, when it cannot, the enforcer
//! reports degraded instead of claiming enforcement. The sysctls are per
//! network namespace: call [`ensure`] in the netns holding the pods' bridge.
//! Routed CNIs (no bridge anywhere) skip the check. Writes are idempotent, so
//! a CNI setup that sets the same values does not conflict.

use std::path::PathBuf;

/// `net.bridge.bridge-nf-call-iptables` under `/proc/sys`.
pub const SYSCTL_IPTABLES: &str = "net/bridge/bridge-nf-call-iptables";
/// `net.bridge.bridge-nf-call-ip6tables` under `/proc/sys`.
pub const SYSCTL_IP6TABLES: &str = "net/bridge/bridge-nf-call-ip6tables";

/// How to fix a [`BridgeNfOutcome::Failed`] node.
pub const BRIDGE_NF_FIX: &str = "as root: modprobe br_netfilter; sysctl -w \
net.bridge.bridge-nf-call-iptables=1 net.bridge.bridge-nf-call-ip6tables=1 (or use a routed CNI)";

/// The host operations [`ensure`] needs (faked in tests).
pub trait BridgeHost {
    /// True when pods may be bridged (a bridge interface or a bridge-based
    /// CNI config exists).
    fn bridge_in_use(&self) -> bool;
    /// The sysctl's value, `None` when it does not exist (module absent).
    fn read_sysctl(&self, key: &str) -> Option<String>;
    /// Writes the sysctl.
    ///
    /// # Errors
    /// The write failed (read-only `/proc/sys`, not root).
    fn write_sysctl(&mut self, key: &str, value: &str) -> std::io::Result<()>;
    /// Loads `br_netfilter`.
    ///
    /// # Errors
    /// The module is missing or loading it failed.
    fn load_module(&mut self) -> Result<(), String>;
}

/// Result of [`ensure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeNfOutcome {
    /// No bridge in use (routed CNI): nothing to ensure.
    NotNeeded,
    /// Both sysctls were already `1`.
    AlreadyEnabled,
    /// Set now (`loaded_module`: `br_netfilter` was loaded first).
    Enabled {
        /// `br_netfilter` had to be loaded.
        loaded_module: bool,
    },
    /// Could not be ensured: same-node bridged traffic is NOT enforced.
    Failed(String),
}

impl BridgeNfOutcome {
    /// The failure reason, if any.
    #[must_use]
    pub fn failure(&self) -> Option<&str> {
        match self {
            Self::Failed(why) => Some(why),
            _ => None,
        }
    }
}

fn dotted(key: &str) -> String {
    key.replace('/', ".")
}

fn is_on(v: Option<String>) -> bool {
    v.is_some_and(|s| s.trim() == "1")
}

/// Ensures `br_netfilter` and both `bridge-nf-call-*` sysctls when a bridge
/// is in use, then reads them back.
pub fn ensure(host: &mut impl BridgeHost) -> BridgeNfOutcome {
    if !host.bridge_in_use() {
        return BridgeNfOutcome::NotNeeded;
    }
    let keys = [SYSCTL_IPTABLES, SYSCTL_IP6TABLES];
    if keys.iter().all(|k| is_on(host.read_sysctl(k))) {
        return BridgeNfOutcome::AlreadyEnabled;
    }
    let mut loaded_module = false;
    if host.read_sysctl(SYSCTL_IPTABLES).is_none() {
        if let Err(e) = host.load_module() {
            return BridgeNfOutcome::Failed(format!("br_netfilter is not available: {e}"));
        }
        loaded_module = true;
        if host.read_sysctl(SYSCTL_IPTABLES).is_none() {
            return BridgeNfOutcome::Failed(
                "br_netfilter is loaded but net.bridge sysctls are absent in this network namespace"
                    .to_owned(),
            );
        }
    }
    for k in keys {
        if !is_on(host.read_sysctl(k)) {
            if let Err(e) = host.write_sysctl(k, "1") {
                return BridgeNfOutcome::Failed(format!("cannot set {}=1: {e}", dotted(k)));
            }
        }
    }
    if let Some(k) = keys.iter().find(|k| !is_on(host.read_sysctl(k))) {
        return BridgeNfOutcome::Failed(format!("{} does not read back as 1", dotted(k)));
    }
    BridgeNfOutcome::Enabled { loaded_module }
}

/// The live host: `/proc/sys`, `/proc/modules` + `modprobe`, and bridges seen
/// in `/sys/class/net` or a `bridge`/`flannel` config in the CNI conf dir.
#[derive(Clone, Debug)]
pub struct SysBridgeHost {
    /// CNI config directory scanned for a bridge-based network.
    pub cni_conf_dir: PathBuf,
    /// Treat a bridge as in use regardless (tests, explicit opt-in).
    pub assume_bridge: bool,
}

impl SysBridgeHost {
    /// A host whose CNI configs live in `cni_conf_dir`.
    #[must_use]
    pub fn new(cni_conf_dir: impl Into<PathBuf>) -> Self {
        Self {
            cni_conf_dir: cni_conf_dir.into(),
            assume_bridge: false,
        }
    }
}

/// Bridges CNIs create for pods (`docker0` and other host bridges are not
/// pod networks and do not count).
const POD_BRIDGES: [&str; 2] = ["cni0", "cbr0"];

/// True when a CNI network config puts pods on a Linux bridge (`bridge`, or
/// `flannel`, which delegates to one). Routed plugins such as `ptp` (the
/// built-in default: one veth per pod, routed through the host's forward
/// hook) do not.
#[must_use]
pub fn cni_config_bridges(config: &str) -> bool {
    let s: String = config.chars().filter(|c| !c.is_whitespace()).collect();
    s.contains(r#""type":"bridge""#) || s.contains(r#""type":"flannel""#)
}

fn dir_entries(dir: &std::path::Path) -> impl Iterator<Item = PathBuf> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
}

impl BridgeHost for SysBridgeHost {
    fn bridge_in_use(&self) -> bool {
        self.assume_bridge
            || POD_BRIDGES.iter().any(|b| {
                std::path::Path::new("/sys/class/net")
                    .join(b)
                    .join("bridge")
                    .is_dir()
            })
            || dir_entries(&self.cni_conf_dir)
                .any(|p| std::fs::read_to_string(p).is_ok_and(|s| cni_config_bridges(&s)))
    }

    fn read_sysctl(&self, key: &str) -> Option<String> {
        std::fs::read_to_string(std::path::Path::new("/proc/sys").join(key)).ok()
    }

    fn write_sysctl(&mut self, key: &str, value: &str) -> std::io::Result<()> {
        std::fs::write(std::path::Path::new("/proc/sys").join(key), value)
    }

    fn load_module(&mut self) -> Result<(), String> {
        let loaded = std::fs::read_to_string("/proc/modules")
            .is_ok_and(|m| m.lines().any(|l| l.starts_with("br_netfilter ")));
        if loaded {
            return Ok(());
        }
        match std::process::Command::new("modprobe")
            .arg("br_netfilter")
            .status()
        {
            Ok(s) if s.success() => Ok(()),
            Ok(s) => Err(format!("modprobe br_netfilter: {s}")),
            Err(e) => Err(format!("modprobe br_netfilter: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Fake {
        bridge: bool,
        module_available: bool,
        read_only: bool,
        sticky_zero: bool,
        sysctls: BTreeMap<String, String>,
        loads: usize,
    }

    impl BridgeHost for Fake {
        fn bridge_in_use(&self) -> bool {
            self.bridge
        }
        fn read_sysctl(&self, key: &str) -> Option<String> {
            self.sysctls.get(key).cloned()
        }
        fn write_sysctl(&mut self, key: &str, value: &str) -> std::io::Result<()> {
            if self.read_only {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            if !self.sticky_zero {
                self.sysctls.insert(key.to_owned(), value.to_owned());
            }
            Ok(())
        }
        fn load_module(&mut self) -> Result<(), String> {
            self.loads += 1;
            if !self.module_available {
                return Err("module not found".to_owned());
            }
            for k in [SYSCTL_IPTABLES, SYSCTL_IP6TABLES] {
                self.sysctls
                    .entry(k.to_owned())
                    .or_insert_with(|| "0".to_owned());
            }
            Ok(())
        }
    }

    /// `br_netfilter` loads, but its sysctls never appear (another netns).
    struct NoNs;

    impl BridgeHost for NoNs {
        fn bridge_in_use(&self) -> bool {
            true
        }
        fn read_sysctl(&self, _: &str) -> Option<String> {
            None
        }
        fn write_sysctl(&mut self, _: &str, _: &str) -> std::io::Result<()> {
            Ok(())
        }
        fn load_module(&mut self) -> Result<(), String> {
            Ok(())
        }
    }

    fn loaded(v: &str) -> Fake {
        let mut f = Fake {
            bridge: true,
            module_available: true,
            ..Fake::default()
        };
        for k in [SYSCTL_IPTABLES, SYSCTL_IP6TABLES] {
            f.sysctls.insert(k.to_owned(), format!("{v}\n"));
        }
        f
    }

    #[test]
    fn only_bridged_cni_configs_need_br_netfilter() {
        let ptp = r#"{"cniVersion":"1.0.0","name":"rustkube","plugins":[
            {"type": "ptp", "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.244.0.0/16"}]]}},
            {"type": "portmap", "capabilities": {"portMappings": true}}]}"#;
        let bridge =
            r#"{"cniVersion":"1.0.0","name":"b","plugins":[{"type": "bridge", "bridge": "cni0"}]}"#;
        let flannel = r#"{"name":"cbr0","plugins":[{"type":"flannel","delegate":{"isDefaultGateway":true}}]}"#;
        assert!(!cni_config_bridges(ptp));
        assert!(cni_config_bridges(bridge));
        assert!(cni_config_bridges(flannel));
    }

    #[test]
    fn routed_cni_skips_the_check() {
        let mut f = Fake::default();
        assert_eq!(ensure(&mut f), BridgeNfOutcome::NotNeeded);
        assert_eq!(f.loads, 0);
    }

    #[test]
    fn already_enabled_touches_nothing() {
        let mut f = loaded("1");
        f.read_only = true;
        assert_eq!(ensure(&mut f), BridgeNfOutcome::AlreadyEnabled);
        assert_eq!(f.loads, 0);
    }

    #[test]
    fn loads_the_module_and_sets_both_sysctls() {
        let mut f = Fake {
            bridge: true,
            module_available: true,
            ..Fake::default()
        };
        assert_eq!(
            ensure(&mut f),
            BridgeNfOutcome::Enabled {
                loaded_module: true
            }
        );
        assert_eq!(f.sysctls[SYSCTL_IPTABLES], "1");
        assert_eq!(f.sysctls[SYSCTL_IP6TABLES], "1");
        // Built in / already loaded but off: only the sysctls are written.
        let mut f = loaded("0");
        assert_eq!(
            ensure(&mut f),
            BridgeNfOutcome::Enabled {
                loaded_module: false
            }
        );
        assert_eq!(f.loads, 0);
    }

    #[test]
    fn failures_are_reported_never_claimed() {
        let mut missing = Fake {
            bridge: true,
            ..Fake::default()
        };
        assert!(
            ensure(&mut missing)
                .failure()
                .unwrap()
                .contains("not available")
        );
        let mut ro = loaded("0");
        ro.read_only = true;
        assert!(
            ensure(&mut ro)
                .failure()
                .unwrap()
                .contains("bridge-nf-call-iptables=1")
        );
        let mut sticky = loaded("0");
        sticky.sticky_zero = true;
        assert!(ensure(&mut sticky).failure().unwrap().contains("read back"));
        // Loaded, but the sysctls never appear in this netns.
        assert!(ensure(&mut NoNs).failure().unwrap().contains("absent"));
    }

    /// Real host, run as root in a throwaway netns:
    /// `sudo unshare -n <rk-proxy lib test exe> --ignored --exact
    /// bridge_nf::tests::real_host_enables_bridge_netfilter`.
    #[test]
    #[ignore = "needs root in a private network namespace (sudo unshare -n)"]
    fn real_host_enables_bridge_netfilter() {
        let mut h = SysBridgeHost::new("/nonexistent");
        h.assume_bridge = true;
        let r = ensure(&mut h);
        assert!(r.failure().is_none(), "{r:?}");
        for k in [SYSCTL_IPTABLES, SYSCTL_IP6TABLES] {
            assert_eq!(h.read_sysctl(k).unwrap().trim(), "1");
        }
        assert_eq!(ensure(&mut h), BridgeNfOutcome::AlreadyEnabled);
    }
}
