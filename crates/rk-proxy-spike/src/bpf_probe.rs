//! Optional eBPF socket-LB capability, `BPF_MAP_TYPE_SK_STORAGE` +
//! `BPF_F_NO_PREALLOC` memory budget, and cgroup `connect4`/`sendmsg4`
//! coexistence probe (ADR-008 / ADR-023 / ADR-024).
//!
//! Keeps `#![forbid(unsafe_code)]` across the entire spike crate by driving
//! `clang` + `bpftool` (the exact tool specified by ADR-024's `bpftool map show`
//! gate) for the Phase-0 kernel probe and measurement, while providing pure-Rust
//! strict JSON parsers and budget evaluators tested in unprivileged Tier-1 CI.

use std::fmt::Write as _;
use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use serde::Deserialize;

use crate::error::SpikeError;

/// ADR-023 target BPF map memory budget per node: `< 0.35 MiB` (367,001 bytes).
pub const ADR023_TARGET_BPF_MEMLOCK_BYTES: u64 = 367_001;

/// ADR-024 hard release gate for total kernel networking BPF maps: `<= 2 MiB`.
pub const ADR024_HARD_GATE_BPF_MEMLOCK_BYTES: u64 = 2 * 1024 * 1024;

/// `BPF_F_NO_PREALLOC` map flag (`uapi/linux/bpf.h`).
pub const BPF_F_NO_PREALLOC: u32 = 1 << 0;

/// Configured `max_entries` for `rk_svc_v4` (`BPF_MAP_TYPE_HASH | BPF_F_NO_PREALLOC`).
pub const RK_SVC_V4_MAX_ENTRIES: u32 = 1024;

/// Configured `max_entries` for `rk_ep_v4` (`BPF_MAP_TYPE_HASH | BPF_F_NO_PREALLOC`).
pub const RK_EP_V4_MAX_ENTRIES: u32 = 4096;

/// Configured `max_entries` for `rk_udp_revnat` (`BPF_MAP_TYPE_LRU_HASH`).
pub const RK_UDP_REVNAT_MAX_ENTRIES: u32 = 2048;

/// Exact raw byte length of `struct rk_proxy_stats` (`8 x u64 = 64` bytes).
const RK_STATS_RAW_VALUE_BYTES: usize = 64;

/// Map names created by [`SOCKET_LB_PROBE_C`].
pub const PROBE_MAP_NAMES: &[&str] = &[
    "rk_svc_v4",
    "rk_ep_v4",
    "rk_revnat_sk",
    "rk_udp_revnat",
    "rk_stats",
];

static DIR_NONCE: AtomicU64 = AtomicU64::new(1);

/// Self-contained minimal C eBPF program exercising the exact ADR-023 map
/// architecture:
/// * `rk_svc_v4`: `BPF_MAP_TYPE_HASH` + `BPF_F_NO_PREALLOC` with inline 1st backend (`max_entries = 1024`)
/// * `rk_ep_v4`: `BPF_MAP_TYPE_HASH` + `BPF_F_NO_PREALLOC` overflow backends (`max_entries = 4096`)
/// * `rk_revnat_sk`: `BPF_MAP_TYPE_SK_STORAGE` + `BPF_F_NO_PREALLOC` (0 prealloc, auto-freed on close)
/// * `rk_udp_revnat`: `BPF_MAP_TYPE_LRU_HASH` (2,048 entries fallback for multi-VIP UDP)
/// * `rk_stats`: `BPF_MAP_TYPE_PERCPU_ARRAY` (1 x 64B slot; never `PERCPU_HASH`)
/// * `cgroup/connect4` + `cgroup/sendmsg4` hooks rewriting ClusterIP -> backend IP:port
pub const SOCKET_LB_PROBE_C: &str = r#"
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_SK_STORAGE 24
#define BPF_F_NO_PREALLOC (1U << 0)
#define BPF_LOCAL_STORAGE_GET_F_CREATE (1ULL << 0)

#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

struct bpf_sock {
    __u32 bound_dev_if;
    __u32 family;
    __u32 type;
    __u32 protocol;
    __u32 mark;
    __u32 priority;
    __u32 src_ip4;
    __u32 src_ip6[4];
    __u32 src_port;
    __u32 dst_port;
    __u32 dst_ip4;
    __u32 dst_ip6[4];
    __u32 state;
    int rx_queue_mapping;
};

struct bpf_sock_addr {
    __u32 user_family;
    __u32 user_ip4;
    __u32 user_ip6[4];
    __u32 user_port;
    __u32 family;
    __u32 type;
    __u32 protocol;
    __u32 msg_src_ip4;
    __u32 msg_src_ip6[4];
    struct bpf_sock *sk;
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static void *(*bpf_sk_storage_get)(void *map, void *sk, void *value, __u64 flags) = (void *)107;

struct svc_key_v4 {
    __u32 ip;       /* network byte order */
    __u16 port;     /* network byte order */
    __u8 proto;     /* IPPROTO_TCP / IPPROTO_UDP */
    __u8 pad;
};

struct svc_val_v4 {
    __u32 backend_ip;   /* inline 1st backend (ADR-023: 1-lookup fast path) */
    __u16 backend_port; /* network byte order */
    __u16 ep_count;
    __u32 flags;
    __u32 reserved[3];
};

struct ep_key_v4 {
    __u32 vip;
    __u16 vport;
    __u8 proto;
    __u8 pad;
    __u32 idx;
};

struct ep_val_v4 {
    __u32 ip;
    __u16 port;
    __u16 flags;
};

struct revnat_val_v4 {
    __u32 orig_ip;
    __u16 orig_port;
    __u8 proto;
    __u8 pad;
    __u64 cookie;
};

struct udp_revnat_key {
    __u32 backend_ip;
    __u16 backend_port;
    __u16 local_port;
    __u32 netns_cookie;
};

struct udp_revnat_val {
    __u32 orig_ip;
    __u16 orig_port;
    __u16 pad;
    __u32 flags;
};

struct rk_proxy_stats {
    __u64 connect4_hits;
    __u64 sendmsg4_hits;
    __u64 sk_storage_writes;
    __u64 sk_storage_failures;
    __u64 reserved[4];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct svc_key_v4);
    __type(value, struct svc_val_v4);
} rk_svc_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct ep_key_v4);
    __type(value, struct ep_val_v4);
} rk_ep_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct revnat_val_v4);
} rk_revnat_sk SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 2048);
    __type(key, struct udp_revnat_key);
    __type(value, struct udp_revnat_val);
} rk_udp_revnat SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct rk_proxy_stats);
} rk_stats SEC(".maps");

static __always_inline int rewrite_v4(struct bpf_sock_addr *ctx, int is_sendmsg) {
    struct svc_key_v4 key = {};
    key.ip = ctx->user_ip4;
    key.port = (__u16)(ctx->user_port & 0xffffU);
    key.proto = (__u8)ctx->protocol;

    struct svc_val_v4 *val = bpf_map_lookup_elem(&rk_svc_v4, &key);
    if (!val || val->ep_count == 0) {
        return 1;
    }

    __u32 zero = 0;
    struct rk_proxy_stats *st = bpf_map_lookup_elem(&rk_stats, &zero);

    if (ctx->sk) {
        struct revnat_val_v4 *rev = bpf_sk_storage_get(
            &rk_revnat_sk,
            ctx->sk,
            0,
            BPF_LOCAL_STORAGE_GET_F_CREATE
        );
        if (rev) {
            rev->orig_ip = key.ip;
            rev->orig_port = key.port;
            rev->proto = key.proto;
            if (st) {
                st->sk_storage_writes += 1;
            }
        } else if (st) {
            st->sk_storage_failures += 1;
        }
    }

    ctx->user_ip4 = val->backend_ip;
    ctx->user_port = (__u32)val->backend_port;

    if (st) {
        if (is_sendmsg) {
            st->sendmsg4_hits += 1;
        } else {
            st->connect4_hits += 1;
        }
    }
    return 1;
}

SEC("cgroup/connect4")
int rk_connect4(struct bpf_sock_addr *ctx) {
    return rewrite_v4(ctx, 0);
}

SEC("cgroup/sendmsg4")
int rk_sendmsg4(struct bpf_sock_addr *ctx) {
    return rewrite_v4(ctx, 1);
}

char LICENSE[] SEC("license") = "GPL";
"#;

/// Subset of `bpftool map show -j` JSON fields relevant to ADR-023/ADR-024 gates.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct BpfMapInfo {
    /// Kernel map ID.
    pub id: u32,
    /// Map type string (`"hash"`, `"sk_storage"`, `"lru_hash"`, `"percpu_array"`, ...).
    #[serde(rename = "type")]
    pub map_type: String,
    /// Map name (up to 15 chars in kernel; may be omitted for unnamed system maps).
    #[serde(default)]
    pub name: String,
    /// Key size in bytes.
    #[serde(default)]
    pub bytes_key: u32,
    /// Value size in bytes.
    #[serde(default)]
    pub bytes_value: u32,
    /// Configured `max_entries`.
    #[serde(default)]
    pub max_entries: u32,
    /// Actual kernel `bytes_memlock` charged to memcg / RLIMIT_MEMLOCK (REQUIRED).
    pub bytes_memlock: u64,
    /// Kernel map creation flags (`BPF_F_NO_PREALLOC = 0x1`, etc.).
    #[serde(default)]
    pub flags: u32,
}

/// Summary of `bpftool map show -j` memory accounting against ADR-023 & ADR-024.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BpfBudgetReport {
    /// Matched RustKube BPF maps.
    pub maps: Vec<BpfMapInfo>,
    /// Sum of `bytes_memlock` across `maps`.
    pub total_bytes_memlock: u64,
    /// `true` when every expected map name in `filter_names` was matched (or `maps` is
    /// non-empty when unfiltered).
    pub all_expected_present: bool,
    /// `true` when `all_expected_present && total_bytes_memlock > 0 && total_bytes_memlock < 367_001`
    /// (`0.35 MiB`, ADR-023 target).
    pub within_adr023_target: bool,
    /// `true` when `all_expected_present && total_bytes_memlock > 0 && total_bytes_memlock <= 2 MiB`
    /// (ADR-024 hard gate).
    pub within_adr024_gate: bool,
}

/// Kernel BPF feature probe results from `bpftool feature probe kernel -j`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelBpfFeatures {
    /// `BPF_MAP_TYPE_SK_STORAGE` supported.
    pub sk_storage_map: bool,
    /// `BPF_MAP_TYPE_HASH` supported.
    pub hash_map: bool,
    /// `BPF_MAP_TYPE_LRU_HASH` supported.
    pub lru_hash_map: bool,
    /// `BPF_MAP_TYPE_PERCPU_ARRAY` supported.
    pub percpu_array_map: bool,
    /// `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` (`cgroup/connect4`, `cgroup/sendmsg4`) supported.
    pub cgroup_sock_addr_prog: bool,
}

/// Aggregated per-CPU counters read back from `rk_stats`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SocketLbStats {
    /// Total `cgroup/connect4` rewrites across all CPUs.
    pub connect4_hits: u64,
    /// Total `cgroup/sendmsg4` rewrites across all CPUs.
    pub sendmsg4_hits: u64,
    /// Successful `bpf_sk_storage_get(..., CREATE)` writes into `BPF_MAP_TYPE_SK_STORAGE`.
    pub sk_storage_writes: u64,
    /// Failed `bpf_sk_storage_get` calls (must be 0).
    pub sk_storage_failures: u64,
}

fn evaluate_bpf_map_infos(
    all: Vec<BpfMapInfo>,
    filter_names: &[&str],
) -> Result<BpfBudgetReport, SpikeError> {
    let maps: Vec<BpfMapInfo> = if filter_names.is_empty() {
        all
    } else {
        all.into_iter()
            .filter(|m| filter_names.iter().any(|&n| m.name == n))
            .collect()
    };

    let all_expected_present = if filter_names.is_empty() {
        !maps.is_empty()
    } else {
        filter_names
            .iter()
            .all(|&want| maps.iter().any(|m| m.name == want))
    };

    let mut total_bytes_memlock = 0u64;
    for m in &maps {
        total_bytes_memlock = total_bytes_memlock
            .checked_add(m.bytes_memlock)
            .ok_or_else(|| {
                SpikeError::new(
                    "evaluate_bpf_map_budget",
                    "bytes_memlock sum overflowed u64",
                )
            })?;
    }

    let non_vacuous = all_expected_present && total_bytes_memlock > 0;
    Ok(BpfBudgetReport {
        maps,
        total_bytes_memlock,
        all_expected_present,
        within_adr023_target: non_vacuous && total_bytes_memlock < ADR023_TARGET_BPF_MEMLOCK_BYTES,
        within_adr024_gate: non_vacuous
            && total_bytes_memlock <= ADR024_HARD_GATE_BPF_MEMLOCK_BYTES,
    })
}

/// Parse a single `bpftool map show pinned <path> -j` JSON object into [`BpfMapInfo`].
///
/// Fails closed if required fields (including `bytes_memlock`) are absent or malformed.
pub fn parse_pinned_map_info(bpftool_json: &str) -> Result<BpfMapInfo, SpikeError> {
    serde_json::from_str(bpftool_json)
        .map_err(|e| SpikeError::new("parse bpftool map show pinned JSON", e.to_string()))
}

/// Parse per-pin `bpftool map show pinned <pin_dir>/<map_name> -j` JSON objects
/// and compute an ADR-023/ADR-024 budget report scoped strictly to those owned pins.
pub fn evaluate_pinned_bpf_map_budget(
    per_pin_jsons: &[&str],
    expected_names: &[&str],
) -> Result<BpfBudgetReport, SpikeError> {
    let mut maps = Vec::with_capacity(per_pin_jsons.len());
    for json in per_pin_jsons {
        maps.push(parse_pinned_map_info(json)?);
    }
    evaluate_bpf_map_infos(maps, expected_names)
}

/// Parse `bpftool map show -j` JSON output and compute an ADR-023/ADR-024 budget report
/// filtered to maps whose names appear in `filter_names` (or all maps when empty).
///
/// Fails closed if `bytes_memlock` is missing or if summing overflows `u64`.
/// `within_adr023_target` and `within_adr024_gate` require ALL requested maps to be
/// present AND `total_bytes_memlock > 0` (preventing vacuous empty-match passes).
pub fn evaluate_bpf_map_budget(
    bpftool_json: &str,
    filter_names: &[&str],
) -> Result<BpfBudgetReport, SpikeError> {
    let all: Vec<BpfMapInfo> = serde_json::from_str(bpftool_json)
        .map_err(|e| SpikeError::new("parse bpftool map show JSON", e.to_string()))?;
    evaluate_bpf_map_infos(all, filter_names)
}

/// Parse `bpftool feature probe kernel -j` JSON output for required ADR-023 features.
pub fn parse_kernel_bpf_features(probe_json: &str) -> Result<KernelBpfFeatures, SpikeError> {
    let val: serde_json::Value = serde_json::from_str(probe_json)
        .map_err(|e| SpikeError::new("parse bpftool feature probe JSON", e.to_string()))?;
    let map_types = val.get("map_types");
    let prog_types = val.get("program_types");
    let flag = |section: Option<&serde_json::Value>, key: &str| -> bool {
        section
            .and_then(|s| s.get(key))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };
    Ok(KernelBpfFeatures {
        sk_storage_map: flag(map_types, "have_sk_storage_map_type"),
        hash_map: flag(map_types, "have_hash_map_type"),
        lru_hash_map: flag(map_types, "have_lru_hash_map_type"),
        percpu_array_map: flag(map_types, "have_percpu_array_map_type"),
        cgroup_sock_addr_prog: flag(prog_types, "have_cgroup_sock_addr_prog_type"),
    })
}

/// Atomically create a fresh private (`0o700`) unique child directory inside `parent`.
///
/// Uses non-recursive `mkdir(..., 0o700)` (`EEXIST` retry with kernel CSPRNG entropy)
/// so pre-existing directories or symlinks are NEVER overwritten or deleted.
pub fn create_private_unique_dir(parent: &Path, prefix: &str) -> Result<PathBuf, SpikeError> {
    let pid = std::process::id();
    for _ in 0..32 {
        let mut rnd = [0u8; 8];
        // Best-effort CSPRNG salt; pid + atomic nonce already guarantee uniqueness.
        #[allow(clippy::let_underscore_must_use)]
        let _ = rustix::rand::getrandom(&mut rnd, rustix::rand::GetRandomFlags::empty());
        let nonce = DIR_NONCE.fetch_add(1, Ordering::Relaxed);
        let rnd_val = u64::from_ne_bytes(rnd);
        let candidate = parent.join(format!("{prefix}_{pid}_{nonce:x}_{rnd_val:016x}"));
        match DirBuilder::new()
            .recursive(false)
            .mode(0o700)
            .create(&candidate)
        {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(SpikeError::io(
                    format!("create private dir in {}", parent.display()),
                    &e,
                ));
            }
        }
    }
    Err(SpikeError::new(
        "create_private_unique_dir",
        format!("exhausted unique directory retries in {}", parent.display()),
    ))
}

/// RAII guard for a private temporary directory created by this invocation.
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, SpikeError> {
        let dir = create_private_unique_dir(&std::env::temp_dir(), prefix)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

/// Locate a working `bpftool` executable on the host (handling Ubuntu's
/// `/usr/lib/linux-gcp-tools-*/bpftool` wrapper mismatch automatically).
pub fn find_bpftool() -> Result<PathBuf, SpikeError> {
    let mut candidates = vec![PathBuf::from("bpftool"), PathBuf::from("/usr/sbin/bpftool")];
    for base in ["/usr/lib"] {
        if let Ok(entries) = fs::read_dir(base) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("linux-") && name_str.contains("tools") {
                    let cand = entry.path().join("bpftool");
                    if cand.is_file() {
                        candidates.push(cand);
                    }
                }
            }
        }
    }
    for cand in candidates {
        if let Ok(out) = Command::new(&cand).arg("version").output() {
            if out.status.success() {
                return Ok(cand);
            }
        }
    }
    Err(SpikeError::new(
        "find_bpftool",
        "no working bpftool binary found in PATH or /usr/lib/linux-*tools*",
    ))
}

/// Run `bpftool feature probe kernel -j` and decode the required ADR-023 features.
pub fn probe_kernel_bpf_features(bpftool: &Path) -> Result<KernelBpfFeatures, SpikeError> {
    let out = Command::new(bpftool)
        .args(["feature", "probe", "kernel", "-j"])
        .output()
        .map_err(|e| SpikeError::io("exec bpftool feature probe", &e))?;
    if !out.status.success() {
        return Err(SpikeError::new(
            "bpftool feature probe",
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_kernel_bpf_features(&stdout)
}

/// Live loaded and attached eBPF socket-LB probe (RAII cleanup on `Drop`).
///
/// Always creates fresh private child directories inside `pin_parent` and
/// `cgroup_parent` and ONLY deletes directories created by this instance.
pub struct LiveBpfSocketLb {
    bpftool: PathBuf,
    pin_dir: PathBuf,
    cgroup_dir: Option<PathBuf>,
    attached_connect4: bool,
    attached_sendmsg4: bool,
}

impl LiveBpfSocketLb {
    /// Compile [`SOCKET_LB_PROBE_C`] inside a private `0o700` RAII temp directory
    /// with `clang -O2 -g -target bpf`, load and pin programs/maps into a fresh
    /// unique child directory under `pin_parent` (e.g. `/sys/fs/bpf`), and attach
    /// `cgroup/connect4` + `cgroup/sendmsg4` to a fresh unique cgroup v2 directory
    /// under `cgroup_parent` (e.g. `/sys/fs/cgroup`).
    pub fn load_and_attach(
        bpftool: PathBuf,
        pin_parent: &Path,
        cgroup_parent: &Path,
    ) -> Result<Self, SpikeError> {
        let tmp_dir = TempDirGuard::create("rk_proxy_bpf_build")?;
        let c_path = tmp_dir.path().join("rk_socket_lb.c");
        let obj_path = tmp_dir.path().join("rk_socket_lb.o");
        fs::write(&c_path, SOCKET_LB_PROBE_C)
            .map_err(|e| SpikeError::io("write bpf C source", &e))?;

        let compile = Command::new("clang")
            .args(["-O2", "-g", "-target", "bpf", "-c"])
            .arg(&c_path)
            .arg("-o")
            .arg(&obj_path)
            .output()
            .map_err(|e| SpikeError::io("exec clang -target bpf", &e))?;
        if !compile.status.success() {
            return Err(SpikeError::new(
                "clang -target bpf",
                String::from_utf8_lossy(&compile.stderr).into_owned(),
            ));
        }

        // Establish exclusive ownership of a fresh pin directory before invoking bpftool.
        let pin_dir = create_private_unique_dir(pin_parent, "rk_proxy_spike_bpf")?;
        let mut guard = Self {
            bpftool,
            pin_dir,
            cgroup_dir: None,
            attached_connect4: false,
            attached_sendmsg4: false,
        };

        let load = Command::new(&guard.bpftool)
            .args(["prog", "loadall"])
            .arg(&obj_path)
            .arg(&guard.pin_dir)
            .arg("pinmaps")
            .arg(&guard.pin_dir)
            .output()
            .map_err(|e| SpikeError::io("exec bpftool prog loadall", &e))?;
        drop(tmp_dir);
        if !load.status.success() {
            return Err(SpikeError::new(
                "bpftool prog loadall",
                String::from_utf8_lossy(&load.stderr).into_owned(),
            ));
        }

        let cgroup_dir = create_private_unique_dir(cgroup_parent, "rk_proxy_spike_cg")?;
        guard.cgroup_dir = Some(cgroup_dir);

        guard.attach_prog("connect4", "rk_connect4")?;
        guard.attached_connect4 = true;
        guard.attach_prog("sendmsg4", "rk_sendmsg4")?;
        guard.attached_sendmsg4 = true;

        Ok(guard)
    }

    fn attach_prog(&self, attach_type: &str, prog_pin_name: &str) -> Result<(), SpikeError> {
        let Some(cg_dir) = &self.cgroup_dir else {
            return Err(SpikeError::new(
                "bpftool cgroup attach",
                "missing cgroup_dir",
            ));
        };
        let out = Command::new(&self.bpftool)
            .args(["cgroup", "attach"])
            .arg(cg_dir)
            .arg(attach_type)
            .arg("pinned")
            .arg(self.pin_dir.join(prog_pin_name))
            .output()
            .map_err(|e| SpikeError::io("bpftool cgroup attach", &e))?;
        if !out.status.success() {
            return Err(SpikeError::new(
                format!("bpftool cgroup attach {attach_type}"),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        Ok(())
    }

    /// Measure real `bytes_memlock` of ONLY this instance's 5 owned pinned maps
    /// via per-pin `bpftool map show pinned <pin_dir>/<map_name> -j` queries.
    pub fn measure_budget(&self) -> Result<BpfBudgetReport, SpikeError> {
        let mut per_pin_jsons = Vec::with_capacity(PROBE_MAP_NAMES.len());
        for &map_name in PROBE_MAP_NAMES {
            let pin_path = self.pin_dir.join(map_name);
            let out = Command::new(&self.bpftool)
                .args(["map", "show", "pinned"])
                .arg(&pin_path)
                .arg("-j")
                .output()
                .map_err(|e| {
                    SpikeError::io(
                        format!("bpftool map show pinned {}", pin_path.display()),
                        &e,
                    )
                })?;
            if !out.status.success() {
                return Err(SpikeError::new(
                    format!("bpftool map show pinned {}", pin_path.display()),
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                ));
            }
            per_pin_jsons.push(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let refs: Vec<&str> = per_pin_jsons.iter().map(String::as_str).collect();
        evaluate_pinned_bpf_map_budget(&refs, PROBE_MAP_NAMES)
    }

    /// Insert or update a single-backend ClusterIP entry in `rk_svc_v4`.
    pub fn upsert_service_v4(
        &self,
        vip: Ipv4Addr,
        vport: u16,
        proto: u8,
        backend_ip: Ipv4Addr,
        backend_port: u16,
    ) -> Result<(), SpikeError> {
        let (key_bytes, val_bytes) =
            encode_svc_v4_entry(vip, vport, proto, backend_ip, backend_port, 1);

        let mut cmd = Command::new(&self.bpftool);
        cmd.args(["map", "update", "pinned"])
            .arg(self.pin_dir.join("rk_svc_v4"))
            .arg("key")
            .arg("hex");
        for b in key_bytes {
            cmd.arg(format!("{b:02x}"));
        }
        cmd.arg("value").arg("hex");
        for b in val_bytes {
            cmd.arg(format!("{b:02x}"));
        }
        let out = cmd
            .output()
            .map_err(|e| SpikeError::io("bpftool map update rk_svc_v4", &e))?;
        if !out.status.success() {
            return Err(SpikeError::new(
                "bpftool map update rk_svc_v4",
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        Ok(())
    }

    /// Bulk-populate `svc_count` entries into `rk_svc_v4` and `ep_count` entries into
    /// `rk_ep_v4` via a single `bpftool batch file` invocation so `bytes_memlock` can be
    /// measured accurately on genuinely populated `BPF_F_NO_PREALLOC` maps.
    pub fn populate_synthetic_cluster(
        &self,
        svc_count: u32,
        ep_count: u32,
    ) -> Result<(), SpikeError> {
        let tmp = TempDirGuard::create("rk_proxy_bpf_batch")?;
        let batch_path = tmp.path().join("populate.batch");
        let svc_pin = self.pin_dir.join("rk_svc_v4");
        let ep_pin = self.pin_dir.join("rk_ep_v4");
        let mut script = String::with_capacity((svc_count as usize + ep_count as usize) * 180);

        // `fmt::Write` on `String` is infallible.
        #[allow(clippy::let_underscore_must_use)]
        for i in 0..svc_count {
            let vip = Ipv4Addr::new(10, 96, ((i >> 8) & 0xff) as u8 + 10, (i & 0xff) as u8);
            let be = Ipv4Addr::new(10, 244, ((i >> 8) & 0xff) as u8 + 10, (i & 0xff) as u8);
            let (k, v) = encode_svc_v4_entry(vip, 80, 6, be, 8080, 1);
            let _ = write!(script, "map update pinned {} key hex", svc_pin.display());
            for b in k {
                let _ = write!(script, " {b:02x}");
            }
            script.push_str(" value hex");
            for b in v {
                let _ = write!(script, " {b:02x}");
            }
            script.push('\n');
        }

        // `fmt::Write` on `String` is infallible.
        #[allow(clippy::let_underscore_must_use)]
        for i in 0..ep_count {
            // Map 4 overflow endpoints per Service independently of `svc_count` so
            // repeated calls with larger `ep_count` overwrite existing keys cleanly.
            let svc_idx = i / 4;
            let vip = Ipv4Addr::new(
                10,
                96,
                ((svc_idx >> 8) & 0xff) as u8 + 10,
                (svc_idx & 0xff) as u8,
            );
            let be = Ipv4Addr::new(10, 244, ((i >> 8) & 0xff) as u8 + 20, (i & 0xff) as u8);
            let (k, v) = encode_ep_v4_entry(vip, 80, 6, i, be, 8080);
            let _ = write!(script, "map update pinned {} key hex", ep_pin.display());
            for b in k {
                let _ = write!(script, " {b:02x}");
            }
            script.push_str(" value hex");
            for b in v {
                let _ = write!(script, " {b:02x}");
            }
            script.push('\n');
        }

        fs::write(&batch_path, &script)
            .map_err(|e| SpikeError::io("write bpftool populate batch", &e))?;
        let out = Command::new(&self.bpftool)
            .args(["batch", "file"])
            .arg(&batch_path)
            .output()
            .map_err(|e| SpikeError::io("exec bpftool batch file", &e))?;
        if !out.status.success() {
            return Err(SpikeError::new(
                "bpftool batch file populate",
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        Ok(())
    }

    /// Read and sum per-CPU counters from `rk_stats` via `bpftool map lookup -j`.
    pub fn read_stats(&self) -> Result<SocketLbStats, SpikeError> {
        let out = Command::new(&self.bpftool)
            .args(["map", "lookup", "pinned"])
            .arg(self.pin_dir.join("rk_stats"))
            .args(["key", "hex", "00", "00", "00", "00", "-j"])
            .output()
            .map_err(|e| SpikeError::io("bpftool map lookup rk_stats", &e))?;
        if !out.status.success() {
            return Err(SpikeError::new(
                "bpftool map lookup rk_stats",
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_percpu_stats_json(&stdout)
    }

    /// Path to the bpffs directory owned by this probe instance.
    #[must_use]
    pub fn pin_dir(&self) -> &Path {
        &self.pin_dir
    }

    /// Path to the cgroup v2 directory where `rk_connect4` / `rk_sendmsg4` are attached.
    #[must_use]
    pub fn cgroup_dir(&self) -> &Path {
        self.cgroup_dir.as_deref().unwrap_or_else(|| Path::new(""))
    }
}

fn encode_svc_v4_entry(
    vip: Ipv4Addr,
    vport: u16,
    proto: u8,
    backend_ip: Ipv4Addr,
    backend_port: u16,
    ep_count: u16,
) -> ([u8; 8], [u8; 24]) {
    let vip_b = vip.octets();
    let vp_b = vport.to_be_bytes();
    let key_bytes = [
        vip_b[0], vip_b[1], vip_b[2], vip_b[3], vp_b[0], vp_b[1], proto, 0,
    ];

    let be_b = backend_ip.octets();
    let bp_b = backend_port.to_be_bytes();
    let count_b = ep_count.to_ne_bytes();
    let mut val_bytes = [0u8; 24];
    val_bytes[0..4].copy_from_slice(&be_b);
    val_bytes[4..6].copy_from_slice(&bp_b);
    val_bytes[6..8].copy_from_slice(&count_b);
    (key_bytes, val_bytes)
}

fn encode_ep_v4_entry(
    vip: Ipv4Addr,
    vport: u16,
    proto: u8,
    idx: u32,
    backend_ip: Ipv4Addr,
    backend_port: u16,
) -> ([u8; 12], [u8; 8]) {
    let vip_b = vip.octets();
    let vp_b = vport.to_be_bytes();
    let idx_b = idx.to_ne_bytes();
    let key_bytes = [
        vip_b[0], vip_b[1], vip_b[2], vip_b[3], vp_b[0], vp_b[1], proto, 0, idx_b[0], idx_b[1],
        idx_b[2], idx_b[3],
    ];

    let be_b = backend_ip.octets();
    let bp_b = backend_port.to_be_bytes();
    let val_bytes = [be_b[0], be_b[1], be_b[2], be_b[3], bp_b[0], bp_b[1], 0, 0];
    (key_bytes, val_bytes)
}

impl Drop for LiveBpfSocketLb {
    fn drop(&mut self) {
        if let Some(cg_dir) = &self.cgroup_dir {
            if self.attached_connect4 {
                // Best-effort cgroup BPF detach during Drop.
                drop(
                    Command::new(&self.bpftool)
                        .args(["cgroup", "detach"])
                        .arg(cg_dir)
                        .arg("connect4")
                        .arg("pinned")
                        .arg(self.pin_dir.join("rk_connect4"))
                        .output(),
                );
            }
            if self.attached_sendmsg4 {
                // Best-effort cgroup BPF detach during Drop.
                drop(
                    Command::new(&self.bpftool)
                        .args(["cgroup", "detach"])
                        .arg(cg_dir)
                        .arg("sendmsg4")
                        .arg("pinned")
                        .arg(self.pin_dir.join("rk_sendmsg4"))
                        .output(),
                );
            }
        }
        // Only remove the unique pin directory created by this invocation.
        drop(fs::remove_dir_all(&self.pin_dir));
        if let Some(cg_dir) = &self.cgroup_dir {
            // Kernel cgroup v2 teardown after BPF detach can momentarily return EBUSY.
            for attempt in 0..64 {
                match fs::remove_dir(cg_dir) {
                    Err(e) if e.kind() != ErrorKind::NotFound && attempt < 63 => {
                        thread::yield_now();
                    }
                    Ok(()) | Err(_) => break,
                }
            }
        }
    }
}

fn parse_u64_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<u64, SpikeError> {
    obj.get(field)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            SpikeError::new(
                "parse rk_stats JSON",
                format!("missing or non-u64 field `{field}`"),
            )
        })
}

fn checked_acc(dst: &mut u64, delta: u64, field: &str) -> Result<(), SpikeError> {
    *dst = dst.checked_add(delta).ok_or_else(|| {
        SpikeError::new(
            "parse rk_stats JSON",
            format!("counter `{field}` overflowed u64"),
        )
    })?;
    Ok(())
}

/// Parse `bpftool map lookup ... -j` output for the `rk_stats` `PERCPU_ARRAY`,
/// supporting both BTF-formatted JSON (`"formatted"."values"` / object values)
/// and raw little-endian hex byte arrays (`["0x01", "0x00", ...]`).
///
/// Fails closed on empty `values`, missing `"value"` entries, unrecognized JSON
/// shapes, non-hex byte elements, truncated byte arrays, or `u64` counter overflow.
pub fn parse_percpu_stats_json(json: &str) -> Result<SocketLbStats, SpikeError> {
    let val: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| SpikeError::new("parse rk_stats JSON", e.to_string()))?;
    let mut totals = SocketLbStats::default();

    let values = val
        .get("formatted")
        .and_then(|f| f.get("values"))
        .and_then(serde_json::Value::as_array)
        .or_else(|| val.get("values").and_then(serde_json::Value::as_array))
        .ok_or_else(|| SpikeError::new("parse rk_stats JSON", "missing `values` array"))?;

    if values.is_empty() {
        return Err(SpikeError::new(
            "parse rk_stats JSON",
            "`values` array is empty",
        ));
    }

    for cpu_entry in values {
        let entry_val = cpu_entry
            .get("value")
            .ok_or_else(|| SpikeError::new("parse rk_stats JSON", "missing per-CPU `value`"))?;
        if let Some(obj) = entry_val.as_object() {
            checked_acc(
                &mut totals.connect4_hits,
                parse_u64_field(obj, "connect4_hits")?,
                "connect4_hits",
            )?;
            checked_acc(
                &mut totals.sendmsg4_hits,
                parse_u64_field(obj, "sendmsg4_hits")?,
                "sendmsg4_hits",
            )?;
            checked_acc(
                &mut totals.sk_storage_writes,
                parse_u64_field(obj, "sk_storage_writes")?,
                "sk_storage_writes",
            )?;
            checked_acc(
                &mut totals.sk_storage_failures,
                parse_u64_field(obj, "sk_storage_failures")?,
                "sk_storage_failures",
            )?;
        } else if let Some(arr) = entry_val.as_array() {
            if arr.len() != RK_STATS_RAW_VALUE_BYTES {
                return Err(SpikeError::new(
                    "parse rk_stats JSON",
                    format!(
                        "raw stats byte array length {} != expected {RK_STATS_RAW_VALUE_BYTES} bytes",
                        arr.len()
                    ),
                ));
            }
            let mut bytes = Vec::with_capacity(RK_STATS_RAW_VALUE_BYTES);
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    SpikeError::new(
                        "parse rk_stats JSON",
                        "non-string element in raw byte array",
                    )
                })?;
                let hex = s
                    .strip_prefix("0x")
                    .or_else(|| s.strip_prefix("0X"))
                    .unwrap_or(s);
                let byte = u8::from_str_radix(hex, 16).map_err(|e| {
                    SpikeError::new(
                        "parse rk_stats JSON",
                        format!("invalid hex byte `{s}` in raw stats array: {e}"),
                    )
                })?;
                bytes.push(byte);
            }
            let read_u64 = |off: usize| -> Result<u64, SpikeError> {
                let slice = bytes
                    .get(off..off + 8)
                    .ok_or_else(|| SpikeError::new("parse rk_stats JSON", "offset out of range"))?;
                let arr8 = <[u8; 8]>::try_from(slice).map_err(|e| {
                    SpikeError::new("parse rk_stats JSON", format!("invalid 8B slice: {e}"))
                })?;
                Ok(u64::from_ne_bytes(arr8))
            };
            checked_acc(&mut totals.connect4_hits, read_u64(0)?, "connect4_hits")?;
            checked_acc(&mut totals.sendmsg4_hits, read_u64(8)?, "sendmsg4_hits")?;
            checked_acc(
                &mut totals.sk_storage_writes,
                read_u64(16)?,
                "sk_storage_writes",
            )?;
            checked_acc(
                &mut totals.sk_storage_failures,
                read_u64(24)?,
                "sk_storage_failures",
            )?;
        } else {
            return Err(SpikeError::new(
                "parse rk_stats JSON",
                "unrecognized per-CPU `value` shape (expected object or hex byte array)",
            ));
        }
    }
    Ok(totals)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn budget_evaluator_filters_and_checks_adr023_threshold() {
        let sample = r#"[
            {"id": 1, "type": "hash", "name": "rk_svc_v4", "bytes_key": 8, "bytes_value": 24, "max_entries": 1024, "bytes_memlock": 16384, "flags": 1},
            {"id": 2, "type": "hash", "name": "rk_ep_v4", "bytes_key": 12, "bytes_value": 8, "max_entries": 4096, "bytes_memlock": 32768, "flags": 1},
            {"id": 3, "type": "sk_storage", "name": "rk_revnat_sk", "bytes_key": 4, "bytes_value": 16, "max_entries": 0, "bytes_memlock": 4096, "flags": 1},
            {"id": 4, "type": "lru_hash", "name": "rk_udp_revnat", "bytes_key": 12, "bytes_value": 12, "max_entries": 2048, "bytes_memlock": 221184, "flags": 0},
            {"id": 5, "type": "percpu_array", "name": "rk_stats", "bytes_key": 4, "bytes_value": 64, "max_entries": 1, "bytes_memlock": 4096, "flags": 0},
            {"id": 99, "type": "hash", "name": "unrelated_map", "bytes_key": 4, "bytes_value": 4, "max_entries": 100, "bytes_memlock": 9999999, "flags": 0}
        ]"#;
        let report = evaluate_bpf_map_budget(sample, PROBE_MAP_NAMES).unwrap();
        assert_eq!(report.maps.len(), 5);
        assert!(report.all_expected_present);
        assert_eq!(report.total_bytes_memlock, 278_528);
        assert!(report.within_adr023_target);
        assert!(report.within_adr024_gate);
        assert_eq!(report.maps[2].map_type, "sk_storage");
        assert_eq!(report.maps[2].flags & BPF_F_NO_PREALLOC, BPF_F_NO_PREALLOC);
    }

    #[test]
    fn budget_evaluator_rejects_missing_memlock_overflow_and_vacuous_matches() {
        // Missing required `bytes_memlock` must fail deserialization.
        let missing_memlock = r#"[{"id": 1, "type": "hash", "name": "rk_svc_v4"}]"#;
        assert!(evaluate_bpf_map_budget(missing_memlock, PROBE_MAP_NAMES).is_err());

        // Overflowing u64 sum must return Err instead of panicking or wrapping.
        let overflow = format!(
            r#"[
                {{"id": 1, "type": "hash", "name": "rk_svc_v4", "bytes_memlock": {}}},
                {{"id": 2, "type": "hash", "name": "rk_ep_v4", "bytes_memlock": 1}}
            ]"#,
            u64::MAX
        );
        assert!(evaluate_bpf_map_budget(&overflow, PROBE_MAP_NAMES).is_err());

        // Empty list must NOT vacuously pass budget gates.
        let empty_rep = evaluate_bpf_map_budget("[]", PROBE_MAP_NAMES).unwrap();
        assert!(!empty_rep.all_expected_present);
        assert!(!empty_rep.within_adr023_target);
        assert!(!empty_rep.within_adr024_gate);

        // Missing one required probe map must NOT pass budget gates.
        let partial = r#"[
            {"id": 1, "type": "hash", "name": "rk_svc_v4", "bytes_memlock": 16384},
            {"id": 2, "type": "hash", "name": "rk_ep_v4", "bytes_memlock": 32768},
            {"id": 3, "type": "sk_storage", "name": "rk_revnat_sk", "bytes_memlock": 448},
            {"id": 4, "type": "lru_hash", "name": "rk_udp_revnat", "bytes_memlock": 197504}
        ]"#;
        let partial_rep = evaluate_bpf_map_budget(partial, PROBE_MAP_NAMES).unwrap();
        assert!(!partial_rep.all_expected_present);
        assert!(!partial_rep.within_adr023_target);
        assert!(!partial_rep.within_adr024_gate);

        // All 5 present with zero total bytes must NOT pass budget gates.
        let zero_total = r#"[
            {"id": 1, "type": "hash", "name": "rk_svc_v4", "bytes_memlock": 0},
            {"id": 2, "type": "hash", "name": "rk_ep_v4", "bytes_memlock": 0},
            {"id": 3, "type": "sk_storage", "name": "rk_revnat_sk", "bytes_memlock": 0},
            {"id": 4, "type": "lru_hash", "name": "rk_udp_revnat", "bytes_memlock": 0},
            {"id": 5, "type": "percpu_array", "name": "rk_stats", "bytes_memlock": 0}
        ]"#;
        let zero_rep = evaluate_bpf_map_budget(zero_total, PROBE_MAP_NAMES).unwrap();
        assert!(zero_rep.all_expected_present);
        assert!(!zero_rep.within_adr023_target);
        assert!(!zero_rep.within_adr024_gate);
    }

    #[test]
    fn parse_percpu_stats_sums_across_cpus() {
        let sample = r#"{
            "key": 0,
            "values": [
                {"cpu": 0, "value": {"connect4_hits": 2, "sendmsg4_hits": 1, "sk_storage_writes": 3, "sk_storage_failures": 0}},
                {"cpu": 1, "value": {"connect4_hits": 4, "sendmsg4_hits": 0, "sk_storage_writes": 4, "sk_storage_failures": 0}}
            ]
        }"#;
        let stats = parse_percpu_stats_json(sample).unwrap();
        assert_eq!(stats.connect4_hits, 6);
        assert_eq!(stats.sendmsg4_hits, 1);
        assert_eq!(stats.sk_storage_writes, 7);
        assert_eq!(stats.sk_storage_failures, 0);
    }

    #[test]
    fn parse_percpu_stats_decodes_raw_hex_byte_arrays() {
        let mut cpu0 = vec!["0x00".to_owned(); 64];
        cpu0[0] = "0x01".to_owned(); // connect4_hits = 1
        cpu0[8] = "0x02".to_owned(); // sendmsg4_hits = 2
        cpu0[16] = "0x03".to_owned(); // sk_storage_writes = 3
        let sample = serde_json::json!({
            "key": ["0x00", "0x00", "0x00", "0x00"],
            "values": [
                { "cpu": 0, "value": cpu0 }
            ]
        })
        .to_string();
        let stats = parse_percpu_stats_json(&sample).unwrap();
        assert_eq!(stats.connect4_hits, 1);
        assert_eq!(stats.sendmsg4_hits, 2);
        assert_eq!(stats.sk_storage_writes, 3);
        assert_eq!(stats.sk_storage_failures, 0);
    }

    #[test]
    fn pinned_budget_evaluator_parses_per_pin_objects_and_rejects_partial_or_malformed() {
        let per_pin = [
            r#"{"id": 11, "type": "hash", "name": "rk_svc_v4", "bytes_key": 8, "bytes_value": 24, "max_entries": 1024, "bytes_memlock": 28544, "flags": 1}"#,
            r#"{"id": 12, "type": "hash", "name": "rk_ep_v4", "bytes_key": 12, "bytes_value": 8, "max_entries": 4096, "bytes_memlock": 86912, "flags": 1}"#,
            r#"{"id": 13, "type": "sk_storage", "name": "rk_revnat_sk", "bytes_key": 4, "bytes_value": 16, "max_entries": 0, "bytes_memlock": 448, "flags": 1}"#,
            r#"{"id": 14, "type": "lru_hash", "name": "rk_udp_revnat", "bytes_key": 12, "bytes_value": 12, "max_entries": 2048, "bytes_memlock": 197504, "flags": 0}"#,
            r#"{"id": 15, "type": "percpu_array", "name": "rk_stats", "bytes_key": 4, "bytes_value": 64, "max_entries": 1, "bytes_memlock": 832, "flags": 0}"#,
        ];
        let report = evaluate_pinned_bpf_map_budget(&per_pin, PROBE_MAP_NAMES).unwrap();
        assert_eq!(report.maps.len(), 5);
        assert!(report.all_expected_present);
        assert_eq!(report.total_bytes_memlock, 314_240);
        assert!(report.within_adr023_target);
        assert!(report.within_adr024_gate);

        // Missing one pin fails completeness gate.
        let partial = evaluate_pinned_bpf_map_budget(&per_pin[..4], PROBE_MAP_NAMES).unwrap();
        assert!(!partial.all_expected_present);
        assert!(!partial.within_adr023_target);
        assert!(!partial.within_adr024_gate);

        // Missing `bytes_memlock` in a single-pin object fails closed.
        assert!(
            parse_pinned_map_info(r#"{"id": 11, "type": "hash", "name": "rk_svc_v4"}"#).is_err()
        );
    }

    #[test]
    fn parse_percpu_stats_fails_closed_on_malformed_shapes_and_non_hex() {
        assert!(parse_percpu_stats_json(r#"{"values": []}"#).is_err());
        assert!(parse_percpu_stats_json(r#"{"values": [{"cpu": 0}]}"#).is_err());
        assert!(parse_percpu_stats_json(r#"{"values": [{"cpu": 0, "value": 42}]}"#).is_err());
        assert!(
            parse_percpu_stats_json(r#"{"values": [{"cpu": 0, "value": {"connect4_hits": 1}}]}"#)
                .is_err()
        );
        assert!(parse_percpu_stats_json(r#"{"values": [{"cpu": 0, "value": ["0xzz"]}]}"#).is_err());
        assert!(
            parse_percpu_stats_json(r#"{"values": [{"cpu": 0, "value": ["0x01", "0x02"]}]}"#)
                .is_err()
        );

        // 32-byte raw stats array MUST be rejected (expected exact 64B = 8 x u64).
        let raw_32 = serde_json::json!({
            "values": [{ "cpu": 0, "value": vec!["0x00"; 32] }]
        })
        .to_string();
        assert!(parse_percpu_stats_json(&raw_32).is_err());

        // 65-byte raw stats array MUST also be rejected.
        let raw_65 = serde_json::json!({
            "values": [{ "cpu": 0, "value": vec!["0x00"; 65] }]
        })
        .to_string();
        assert!(parse_percpu_stats_json(&raw_65).is_err());

        // 64-byte raw stats array with invalid hex byte MUST be rejected.
        let mut bad_hex_64 = vec!["0x00"; 64];
        bad_hex_64[7] = "0xzz";
        let raw_bad_hex = serde_json::json!({
            "values": [{ "cpu": 0, "value": bad_hex_64 }]
        })
        .to_string();
        assert!(parse_percpu_stats_json(&raw_bad_hex).is_err());
    }

    #[test]
    fn private_temp_dir_has_mode_0700_and_cleans_up_on_drop() {
        let path = {
            let guard = TempDirGuard::create("rk_proxy_unit_test").unwrap();
            let meta = fs::metadata(guard.path()).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
            guard.path().to_path_buf()
        };
        assert!(!path.exists(), "TempDirGuard must remove directory on Drop");
    }

    #[test]
    fn parse_feature_probe_extracts_required_flags() {
        let sample = r#"{
            "map_types": {
                "have_hash_map_type": true,
                "have_lru_hash_map_type": true,
                "have_percpu_array_map_type": true,
                "have_sk_storage_map_type": true
            },
            "program_types": {
                "have_cgroup_sock_addr_prog_type": true
            }
        }"#;
        let f = parse_kernel_bpf_features(sample).unwrap();
        assert!(f.sk_storage_map);
        assert!(f.hash_map);
        assert!(f.lru_hash_map);
        assert!(f.percpu_array_map);
        assert!(f.cgroup_sock_addr_prog);
    }

    proptest! {
        #[test]
        fn bpf_json_parsers_never_panic_on_arbitrary_input(s in ".*") {
            drop(evaluate_bpf_map_budget(&s, PROBE_MAP_NAMES));
            drop(parse_pinned_map_info(&s));
            drop(parse_kernel_bpf_features(&s));
            drop(parse_percpu_stats_json(&s));
        }
    }
}
