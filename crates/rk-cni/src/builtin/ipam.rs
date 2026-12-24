//! Pure-Rust, zero-`unsafe` `host-local` IPAM compatible with upstream CNI
//! `containernetworking/plugins` on-disk layout (`<dataDir>/<network>/lock`,
//! `<dataDir>/<network>/<ip>`, `<dataDir>/<network>/last_reserved_ip.0`).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, flock};
use serde_json::Value;

use crate::error::CniError;

const DEFAULT_DATA_DIR: &str = "/var/lib/cni/networks";
const LAST_RESERVED_PREFIX: &str = "last_reserved_ip.";

/// One parsed IPv4 IPAM range from `ipam.ranges`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Ipv4RangeSpec {
    pub(crate) network: Ipv4Addr,
    pub(crate) prefix_len: u8,
    pub(crate) range_start: Ipv4Addr,
    pub(crate) range_end: Ipv4Addr,
    pub(crate) gateway: Ipv4Addr,
}

/// One parsed IPv4 route from `ipam.routes`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Ipv4RouteSpec {
    pub(crate) dst: Ipv4Addr,
    pub(crate) dst_len: u8,
    pub(crate) gw: Option<Ipv4Addr>,
}

/// Parsed `host-local` IPAM configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HostLocalConfig {
    pub(crate) network_name: String,
    pub(crate) data_dir: PathBuf,
    pub(crate) ranges: Vec<Ipv4RangeSpec>,
    pub(crate) routes: Vec<Ipv4RouteSpec>,
}

/// Result of a `host-local` IPv4 allocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AllocatedIpv4 {
    pub(crate) ip: Ipv4Addr,
    pub(crate) prefix_len: u8,
    pub(crate) gateway: Ipv4Addr,
    pub(crate) routes: Vec<Ipv4RouteSpec>,
}

/// Parse an IPv4 CIDR string (`a.b.c.d/len`).
pub(crate) fn parse_ipv4_cidr(raw: &str) -> Result<(Ipv4Addr, u8), CniError> {
    let (ip_str, len_str) = raw
        .split_once('/')
        .ok_or_else(|| CniError::invalid_config(format!("invalid IPv4 CIDR '{raw}'")))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|e| CniError::invalid_config(format!("invalid IPv4 address '{ip_str}': {e}")))?;
    let prefix_len: u8 = len_str
        .parse()
        .map_err(|e| CniError::invalid_config(format!("invalid prefix length '{len_str}': {e}")))?;
    if prefix_len > 32 {
        return Err(CniError::invalid_config(format!(
            "IPv4 prefix length {prefix_len} > 32 in '{raw}'"
        )));
    }
    Ok((ip, prefix_len))
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX
            .checked_shl(u32::from(32 - prefix_len))
            .unwrap_or(0)
    }
}

fn parse_range_obj(obj: &Value) -> Result<Ipv4RangeSpec, CniError> {
    let subnet_str = obj
        .get("subnet")
        .and_then(Value::as_str)
        .ok_or_else(|| CniError::invalid_config("host-local range missing 'subnet'"))?;
    let (ip, prefix_len) = parse_ipv4_cidr(subnet_str)?;
    if prefix_len == 0 || prefix_len > 30 {
        return Err(CniError::invalid_config(format!(
            "host-local IPv4 subnet '{subnet_str}' must have prefix length 1..=30"
        )));
    }
    let mask = ipv4_mask(prefix_len);
    let net_u32 = u32::from(ip) & mask;
    let bcast_u32 = net_u32 | !mask;
    let first_usable = net_u32.saturating_add(1);
    let last_usable = bcast_u32.saturating_sub(1);

    let gateway = match obj.get("gateway").and_then(Value::as_str) {
        Some(gw_str) => gw_str
            .parse::<Ipv4Addr>()
            .map_err(|e| CniError::invalid_config(format!("invalid gateway '{gw_str}': {e}")))?,
        None => Ipv4Addr::from(first_usable),
    };
    let range_start = match obj.get("rangeStart").and_then(Value::as_str) {
        Some(s) => s
            .parse::<Ipv4Addr>()
            .map_err(|e| CniError::invalid_config(format!("invalid rangeStart '{s}': {e}")))?,
        None => Ipv4Addr::from(first_usable),
    };
    let range_end = match obj.get("rangeEnd").and_then(Value::as_str) {
        Some(s) => s
            .parse::<Ipv4Addr>()
            .map_err(|e| CniError::invalid_config(format!("invalid rangeEnd '{s}': {e}")))?,
        None => Ipv4Addr::from(last_usable),
    };

    let start_u32 = u32::from(range_start);
    let end_u32 = u32::from(range_end);
    if start_u32 < net_u32 || end_u32 > bcast_u32 || start_u32 > end_u32 {
        return Err(CniError::invalid_config(format!(
            "host-local range {range_start}..={range_end} outside subnet {subnet_str}"
        )));
    }

    Ok(Ipv4RangeSpec {
        network: Ipv4Addr::from(net_u32),
        prefix_len,
        range_start,
        range_end,
        gateway,
    })
}

/// Parse `host-local` IPAM settings from a plugin's stdin JSON object.
pub(crate) fn parse_config(plugin_json: &Value) -> Result<HostLocalConfig, CniError> {
    let network_name = plugin_json
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| CniError::invalid_config("CNI config missing 'name'"))?;
    if network_name.is_empty()
        || network_name.contains('/')
        || network_name.contains('\0')
        || network_name == "."
        || network_name == ".."
    {
        return Err(CniError::invalid_config(format!(
            "invalid CNI network name '{network_name}'"
        )));
    }

    let ipam = plugin_json
        .get("ipam")
        .and_then(Value::as_object)
        .ok_or_else(|| CniError::invalid_config("ptp plugin missing 'ipam' object"))?;
    let ipam_type = ipam.get("type").and_then(Value::as_str).unwrap_or_default();
    if ipam_type != "host-local" {
        return Err(CniError::invalid_config(format!(
            "built-in ptp only supports 'host-local' IPAM (got '{ipam_type}'); install external CNI plugins in /opt/cni/bin"
        )));
    }

    let data_dir = match ipam.get("dataDir").and_then(Value::as_str) {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => PathBuf::from(DEFAULT_DATA_DIR),
    };

    let mut ranges = Vec::new();
    if let Some(range_sets) = ipam.get("ranges").and_then(Value::as_array) {
        for set in range_sets {
            if let Some(arr) = set.as_array() {
                for entry in arr {
                    ranges.push(parse_range_obj(entry)?);
                }
            }
        }
    } else if ipam.get("subnet").is_some() {
        ranges.push(parse_range_obj(&Value::Object(ipam.clone()))?);
    }

    if ranges.is_empty() {
        return Err(CniError::invalid_config(
            "host-local IPAM requires at least one IPv4 range",
        ));
    }

    let mut routes = Vec::new();
    if let Some(raw_routes) = ipam.get("routes").and_then(Value::as_array) {
        for r in raw_routes {
            let dst_str = r
                .get("dst")
                .and_then(Value::as_str)
                .ok_or_else(|| CniError::invalid_config("host-local route missing 'dst'"))?;
            let (dst, dst_len) = parse_ipv4_cidr(dst_str)?;
            let gw = match r.get("gw").and_then(Value::as_str) {
                Some(s) if !s.is_empty() => Some(s.parse::<Ipv4Addr>().map_err(|e| {
                    CniError::invalid_config(format!("invalid route gw '{s}': {e}"))
                })?),
                _ => None,
            };
            routes.push(Ipv4RouteSpec { dst, dst_len, gw });
        }
    }

    Ok(HostLocalConfig {
        network_name: network_name.to_owned(),
        data_dir,
        ranges,
        routes,
    })
}

fn network_dir(cfg: &HostLocalConfig) -> PathBuf {
    cfg.data_dir.join(&cfg.network_name)
}

fn lock_network_dir(dir: &Path) -> Result<File, CniError> {
    fs::create_dir_all(dir)
        .map_err(|e| CniError::io(format!("create IPAM dir {}", dir.display()), e))?;
    let lock_path = dir.join("lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| CniError::io(format!("open IPAM lock {}", lock_path.display()), e))?;
    flock(&lock_file, FlockOperation::LockExclusive)
        .map_err(|e| CniError::io(format!("flock IPAM lock {}", lock_path.display()), e.into()))?;
    Ok(lock_file)
}

fn read_last_reserved(dir: &Path, range_idx: usize) -> Option<Ipv4Addr> {
    let p = dir.join(format!("{LAST_RESERVED_PREFIX}{range_idx}"));
    let raw = fs::read_to_string(p).ok()?;
    raw.trim().parse::<Ipv4Addr>().ok()
}

fn write_last_reserved(dir: &Path, range_idx: usize, ip: Ipv4Addr) {
    let p = dir.join(format!("{LAST_RESERVED_PREFIX}{range_idx}"));
    let tmp = dir.join(format!(".{LAST_RESERVED_PREFIX}{range_idx}.tmp"));
    let written = File::create(&tmp).and_then(|mut f| {
        f.write_all(ip.to_string().as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &p)
    });
    if written.is_err() {
        drop(fs::remove_file(&tmp));
    }
}

fn lease_matches(content: &str, container_id: &str, ifname: &str) -> bool {
    let mut lines = content.lines();
    let Some(cid) = lines.next() else {
        return false;
    };
    if cid.trim() != container_id {
        return false;
    }
    match lines.next() {
        Some(iface) if !iface.trim().is_empty() => iface.trim() == ifname,
        _ => true,
    }
}

/// Allocate the next available IPv4 address for `(container_id, ifname)`.
pub(crate) fn allocate(
    cfg: &HostLocalConfig,
    container_id: &str,
    ifname: &str,
) -> Result<AllocatedIpv4, CniError> {
    let dir = network_dir(cfg);
    let _lock = lock_network_dir(&dir)?;

    for (range_idx, range) in cfg.ranges.iter().enumerate() {
        let net_u32 = u32::from(range.network);
        let bcast_u32 = net_u32 | !ipv4_mask(range.prefix_len);
        let gw_u32 = u32::from(range.gateway);
        let start_u32 = u32::from(range.range_start);
        let end_u32 = u32::from(range.range_end);
        let total = end_u32.saturating_sub(start_u32).saturating_add(1);

        let initial = match read_last_reserved(&dir, range_idx).map(u32::from) {
            Some(last) if (start_u32..=end_u32).contains(&last) => {
                if last >= end_u32 {
                    start_u32
                } else {
                    last.saturating_add(1)
                }
            }
            _ => start_u32,
        };

        let mut cur = initial;
        for _ in 0..total {
            if cur != net_u32 && cur != bcast_u32 && cur != gw_u32 {
                let ip = Ipv4Addr::from(cur);
                let lease_path = dir.join(ip.to_string());
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lease_path)
                {
                    Ok(mut file) => {
                        let body = format!("{container_id}\n{ifname}\n");
                        if let Err(e) = file
                            .write_all(body.as_bytes())
                            .and_then(|()| file.sync_all())
                        {
                            drop(file);
                            drop(fs::remove_file(&lease_path));
                            return Err(CniError::io(
                                format!("write IPAM lease {}", lease_path.display()),
                                e,
                            ));
                        }
                        write_last_reserved(&dir, range_idx, ip);
                        return Ok(AllocatedIpv4 {
                            ip,
                            prefix_len: range.prefix_len,
                            gateway: range.gateway,
                            routes: cfg.routes.clone(),
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(CniError::io(
                            format!("create IPAM lease {}", lease_path.display()),
                            e,
                        ));
                    }
                }
            }
            cur = if cur >= end_u32 {
                start_u32
            } else {
                cur.saturating_add(1)
            };
        }
    }

    Err(CniError::invalid_config(format!(
        "host-local IPAM: no IPv4 addresses available in network '{}'",
        cfg.network_name
    )))
}

/// Release any IPv4 lease held by `(container_id, ifname)`. Idempotent.
pub(crate) fn release(
    cfg: &HostLocalConfig,
    container_id: &str,
    ifname: &str,
) -> Result<(), CniError> {
    let dir = network_dir(cfg);
    if !dir.is_dir() {
        return Ok(());
    }
    let _lock = lock_network_dir(&dir)?;
    let entries = fs::read_dir(&dir)
        .map_err(|e| CniError::io(format!("read IPAM dir {}", dir.display()), e))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.parse::<Ipv4Addr>().is_err() {
            continue;
        }
        let path = entry.path();
        if let Ok(content) = fs::read_to_string(&path) {
            if lease_matches(&content, container_id, ifname) {
                drop(fs::remove_file(&path));
            }
        }
    }
    Ok(())
}

/// Verify that `(container_id, ifname)` currently owns a lease on disk.
pub(crate) fn check(
    cfg: &HostLocalConfig,
    container_id: &str,
    ifname: &str,
) -> Result<(), CniError> {
    let dir = network_dir(cfg);
    if !dir.is_dir() {
        return Err(CniError::invalid_config(format!(
            "host-local IPAM dir {} missing during CHECK",
            dir.display()
        )));
    }
    let _lock = lock_network_dir(&dir)?;
    let entries = fs::read_dir(&dir)
        .map_err(|e| CniError::io(format!("read IPAM dir {}", dir.display()), e))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.parse::<Ipv4Addr>().is_err() {
            continue;
        }
        if let Ok(content) = fs::read_to_string(entry.path()) {
            if lease_matches(&content, container_id, ifname) {
                return Ok(());
            }
        }
    }
    Err(CniError::invalid_config(format!(
        "host-local IPAM: no active lease for container '{container_id}' ifname '{ifname}'"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(dir: &Path, subnet: &str) -> HostLocalConfig {
        let v = serde_json::json!({
            "name": "rustkube",
            "ipam": {
                "type": "host-local",
                "dataDir": dir.display().to_string(),
                "ranges": [[{ "subnet": subnet }]],
                "routes": [{ "dst": "0.0.0.0/0" }]
            }
        });
        parse_config(&v).unwrap_or_else(|e| panic!("parse_config: {e}"))
    }

    #[test]
    fn allocate_skips_gateway_wraps_and_releases_cleanly() {
        let dir = std::env::temp_dir().join(format!("rk-cni-ipam-test-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        // /29 has .0 (net), .1 (gw), .2..=.6 (5 usable), .7 (bcast).
        let cfg = test_cfg(&dir, "10.244.0.0/29");

        let a1 = allocate(&cfg, "cid-1", "eth0").unwrap_or_else(|e| panic!("a1: {e}"));
        assert_eq!(a1.ip, Ipv4Addr::new(10, 244, 0, 2));
        assert_eq!(a1.gateway, Ipv4Addr::new(10, 244, 0, 1));
        assert_eq!(a1.prefix_len, 29);
        check(&cfg, "cid-1", "eth0").unwrap_or_else(|e| panic!("check a1: {e}"));

        let a2 = allocate(&cfg, "cid-2", "eth0").unwrap_or_else(|e| panic!("a2: {e}"));
        assert_eq!(a2.ip, Ipv4Addr::new(10, 244, 0, 3));

        let a3 = allocate(&cfg, "cid-3", "eth0").unwrap_or_else(|e| panic!("a3: {e}"));
        let a4 = allocate(&cfg, "cid-4", "eth0").unwrap_or_else(|e| panic!("a4: {e}"));
        let a5 = allocate(&cfg, "cid-5", "eth0").unwrap_or_else(|e| panic!("a5: {e}"));
        assert_eq!(a3.ip, Ipv4Addr::new(10, 244, 0, 4));
        assert_eq!(a4.ip, Ipv4Addr::new(10, 244, 0, 5));
        assert_eq!(a5.ip, Ipv4Addr::new(10, 244, 0, 6));

        // Exhausted subnet returns an error.
        assert!(allocate(&cfg, "cid-6", "eth0").is_err());

        // Release cid-2 -> check fails, next allocate wraps around to .3.
        release(&cfg, "cid-2", "eth0").unwrap_or_else(|e| panic!("release: {e}"));
        assert!(check(&cfg, "cid-2", "eth0").is_err());
        // Idempotent second release succeeds.
        release(&cfg, "cid-2", "eth0").unwrap_or_else(|e| panic!("release2: {e}"));

        let a6 = allocate(&cfg, "cid-6", "eth0").unwrap_or_else(|e| panic!("a6: {e}"));
        assert_eq!(a6.ip, Ipv4Addr::new(10, 244, 0, 3));
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn parse_config_validates_fields_and_supports_explicit_range_and_routes() {
        // Rejects bad network names and unsupported IPAM types
        assert!(
            parse_config(&serde_json::json!({"name": "../bad", "ipam": {"type": "host-local"}}))
                .is_err()
        );
        assert!(
            parse_config(&serde_json::json!({"name": "rk", "ipam": {"type": "dhcp"}})).is_err()
        );
        assert!(parse_config(&serde_json::json!({"name": "rk", "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.0.0.0/31"}]]}})).is_err());
        assert!(parse_config(&serde_json::json!({"name": "rk", "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.0.0.0/24", "rangeStart": "10.0.1.1"}]]}})).is_err());

        // Supports explicit rangeStart, rangeEnd, gateway, and routes with gw
        let cfg = parse_config(&serde_json::json!({
            "name": "custom",
            "ipam": {
                "type": "host-local",
                "dataDir": "/tmp/ipam",
                "ranges": [[{
                    "subnet": "10.244.5.0/24",
                    "rangeStart": "10.244.5.10",
                    "rangeEnd": "10.244.5.20",
                    "gateway": "10.244.5.254"
                }]],
                "routes": [{ "dst": "0.0.0.0/0", "gw": "10.244.5.254" }]
            }
        }))
        .unwrap_or_else(|e| panic!("parse custom: {e}"));
        assert_eq!(cfg.network_name, "custom");
        assert_eq!(cfg.ranges.len(), 1);
        let r0 = cfg
            .ranges
            .first()
            .copied()
            .unwrap_or_else(|| panic!("no range"));
        assert_eq!(r0.gateway, Ipv4Addr::new(10, 244, 5, 254));
        assert_eq!(r0.range_start, Ipv4Addr::new(10, 244, 5, 10));
        assert_eq!(r0.range_end, Ipv4Addr::new(10, 244, 5, 20));
        assert_eq!(cfg.routes.len(), 1);
        let rt0 = cfg
            .routes
            .first()
            .copied()
            .unwrap_or_else(|| panic!("no route"));
        assert_eq!(rt0.gw, Some(Ipv4Addr::new(10, 244, 5, 254)));

        // Legacy flat subnet syntax
        let flat = parse_config(&serde_json::json!({
            "name": "legacy",
            "ipam": { "type": "host-local", "subnet": "10.244.6.0/24" }
        }))
        .unwrap_or_else(|e| panic!("parse flat: {e}"));
        assert_eq!(
            flat.ranges.first().map(|r| r.network),
            Some(Ipv4Addr::new(10, 244, 6, 0))
        );
    }
}
