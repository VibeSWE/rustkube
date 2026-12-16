//! Strict 4-tier Cargo workspace DAG and ADR-020 dependency hygiene linter.
//!
//! Parses `cargo metadata --format-version 1` JSON directly using `serde_json`
//! and checks every workspace member against:
//! 1. Zero `common` god-crate policy (Track 10 §2.1).
//! 2. Strict 4-tier DAG ordering (Tier 0 -> Tier 1 -> Tier 2 -> Tier 3) and
//!    isolation of dev-only test tooling (`rk-dst`).
//! 3. Tier-0 purity: zero async runtimes (`tokio`, `async-std`, `smol`, etc.).
//! 4. Storage isolation: Tier-2 services (`rk-scheduler*`, `rk-controller*`,
//!    `rk-kubelet*`, `rk-proxy*`) and non-storage crates must never transitively
//!    import `rk-store-*`. Only `rk-apiserver*`, storage engine crates
//!    (`rk-wal`, `rk-mvcc*`, `rk-cacher`, `rk-raft-store*`, `rk-etcd-shim`),
//!    server binaries (`rustkube`, `rustkube-server*`), and test tooling
//!    (`rk-dst*`) may depend on `rk-store-*`.
//! 5. ADR-020 dependency hygiene on shipped/core crates: bans `rayon`, `tonic`
//!    (outside opt-in interop shims), `hickory-*` (in core daemon/crates),
//!    `serde_json`'s `preserve_order` feature, and `aws-lc-rs` unless behind an
//!    explicit `fips` feature.
//! 6. Opt-in backends ([`OPT_IN_BACKEND_CRATES`], e.g. `rustkube-cri-client`)
//!    are never in another workspace crate's normal (default-feature)
//!    dependency closure, so they are never linked into a default build.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

pub use crate::perf_lint::parse_hot_crates_from_cargo_toml;

/// Architectural tier of a workspace crate in the RustKube 4-tier DAG.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CrateTier {
    /// Tier 0: Pure data & contracts (zero async runtime, zero I/O).
    Tier0,
    /// Tier 1: Independent leaf engines.
    Tier1,
    /// Tier 2: Subsystem services (`rk-apiserver*`, `rk-scheduler*`,
    /// `rk-controller*`, `rk-kubelet*`, `rk-proxy*`).
    Tier2,
    /// Tier 3: Shipped binaries and workspace tooling (`rustkube*`, `xtask`).
    Tier3,
    /// Dev-only test harnesses (`rk-dst`, `*-harness`). Never linked into
    /// shipped binaries.
    TestTooling,
}

impl fmt::Display for CrateTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tier0 => f.write_str("Tier 0 (pure data/contracts)"),
            Self::Tier1 => f.write_str("Tier 1 (leaf engine)"),
            Self::Tier2 => f.write_str("Tier 2 (subsystem service)"),
            Self::Tier3 => f.write_str("Tier 3 (binary/tooling)"),
            Self::TestTooling => f.write_str("TestTooling (dev-only)"),
        }
    }
}

/// Machine-readable rule identifier for a [`Violation`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RuleId {
    /// Banned monolithic `common` god-crate.
    BannedGodCrate,
    /// Upward or forbidden cross-tier workspace dependency.
    TierDagViolation,
    /// Tier-0 crate transitively importing an async runtime.
    Tier0AsyncRuntime,
    /// Tier-2 non-apiserver crate transitively importing `rk-store-*`.
    Tier2StoreIsolation,
    /// Non-allowlisted Tier-1 or Tier-3 agent crate importing `rk-store-*`.
    StoreIsolation,
    /// Non-apiserver Tier-2 crate importing `rk-apiserver*` directly.
    Tier2ApiserverIsolation,
    /// Shipped crate importing a banned crate per ADR-020 (`rayon`, `tonic`,
    /// `hickory-*`).
    Adr020BannedCrate,
    /// Shipped crate pulling `serde_json` with `preserve_order` enabled.
    Adr020SerdeJsonPreserveOrder,
    /// Shipped crate pulling `aws-lc-rs` / `aws-lc-sys` without explicit `fips`
    /// feature.
    Adr020AwsLcWithoutFips,
    /// Designated hot data-plane kernel crate missing `[profile.release.package.<name>] opt-level = 3`.
    HotCrateMissingOptLevel3,
    /// Hot `opt-level = 3` Tier-0/1 kernel crate transitively pulling a heavy/cold normal dependency.
    HotCrateColdDep,
    /// Workspace crate linking an opt-in backend ([`OPT_IN_BACKEND_CRATES`])
    /// through its default normal-dependency closure.
    OptInBackendLinkedByDefault,
    /// Crate-local `[lints]` mirror that differs from `[workspace.lints]` (other than
    /// `unsafe_code = "deny"`), so later workspace lint additions would silently skip it.
    LintMirrorDrift,
    /// Three-way hot-crate list drift across root `Cargo.toml` (`opt-level = 3`),
    /// [`DESIGNATED_HOT_KERNEL_CRATES`], and root `AGENTS.md` §2.
    HotCrateParityDrift,
    /// Non-allowlisted workspace crate enabling `unsafe_code` in production `src/`.
    UnsafeCodeNotAllowlisted,
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::BannedGodCrate => "banned-god-crate",
            Self::TierDagViolation => "tier-dag-violation",
            Self::Tier0AsyncRuntime => "tier0-async-runtime",
            Self::Tier2StoreIsolation => "tier2-store-isolation",
            Self::StoreIsolation => "store-isolation",
            Self::Tier2ApiserverIsolation => "tier2-apiserver-isolation",
            Self::Adr020BannedCrate => "adr020-banned-crate",
            Self::Adr020SerdeJsonPreserveOrder => "adr020-serde-json-preserve-order",
            Self::Adr020AwsLcWithoutFips => "adr020-aws-lc-without-fips",
            Self::HotCrateMissingOptLevel3 => "hot-crate-missing-opt-level-3",
            Self::HotCrateColdDep => "hot-crate-cold-dep",
            Self::OptInBackendLinkedByDefault => "opt-in-backend-linked-by-default",
            Self::LintMirrorDrift => "lint-mirror-drift",
            Self::HotCrateParityDrift => "hot-crate-parity-drift",
            Self::UnsafeCodeNotAllowlisted => "unsafe-code-not-allowlisted",
        };
        f.write_str(s)
    }
}

/// A single dependency or workspace guardrail violation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Violation {
    /// The rule that was violated.
    pub rule: RuleId,
    /// The offending workspace crate name.
    pub crate_name: String,
    /// Human-readable explanation.
    pub message: String,
    /// Dependency path from `crate_name` to the offending dependency, if any.
    pub path: Vec<String>,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.rule, self.crate_name, self.message)?;
        if !self.path.is_empty() {
            write!(f, " (path: {})", self.path.join(" -> "))?;
        }
        Ok(())
    }
}

/// Summary report returned by [`check_metadata`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LintReport {
    /// Workspace crates inspected alongside their resolved tier.
    pub inspected: Vec<(String, CrateTier)>,
    /// All violations found (empty when clean).
    pub violations: Vec<Violation>,
}

impl LintReport {
    /// Returns `true` when zero violations were found.
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }
}

/// Minimal subset of `cargo metadata --format-version 1` needed for `dep-lint`.
#[derive(Clone, Debug, Deserialize)]
pub struct CargoMetadata {
    /// All packages in the dependency graph.
    pub packages: Vec<Package>,
    /// Package IDs belonging to the workspace.
    pub workspace_members: Vec<String>,
    /// Resolved dependency graph.
    pub resolve: Option<Resolve>,
    /// Workspace root directory reported by `cargo metadata` (used to read root `Cargo.toml`).
    #[serde(default)]
    pub workspace_root: Option<String>,
}

/// Package entry in `cargo metadata`.
#[derive(Clone, Debug, Deserialize)]
pub struct Package {
    /// Unique Cargo package identifier.
    pub id: String,
    /// Crate name.
    pub name: String,
    /// Declared manifest dependencies (including optional and kind metadata).
    #[serde(default)]
    pub dependencies: Vec<ManifestDep>,
    /// Declared features on this package.
    #[serde(default)]
    pub features: BTreeMap<String, Vec<String>>,
    /// Path to this package's `Cargo.toml` (used by the `[lints]` mirror check).
    #[serde(default)]
    pub manifest_path: Option<String>,
}

/// Declared dependency entry inside [`Package::dependencies`].
#[derive(Clone, Debug, Deserialize)]
pub struct ManifestDep {
    /// Target crate name.
    pub name: String,
    /// Dependency kind (`None` for normal, `Some("dev")`, `Some("build")`).
    pub kind: Option<String>,
    /// Whether the dependency is declared `optional = true`.
    #[serde(default)]
    pub optional: bool,
    /// Explicit features enabled on the target crate by this dependency edge.
    #[serde(default)]
    pub features: Vec<String>,
    /// Optional Cargo package rename (`package = ...` / alias).
    pub rename: Option<String>,
}

/// Resolved graph section of `cargo metadata`.
#[derive(Clone, Debug, Deserialize)]
pub struct Resolve {
    /// Resolved dependency nodes.
    pub nodes: Vec<ResolveNode>,
}

/// Single package node in `cargo metadata`'s resolved dependency graph.
#[derive(Clone, Debug, Deserialize)]
pub struct ResolveNode {
    /// Package ID matching [`Package::id`].
    pub id: String,
    /// Flat list of all resolved dependency package IDs.
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// Detailed dependency edges including dependency kind (`normal`, `dev`, `build`).
    #[serde(default)]
    pub deps: Vec<NodeDep>,
    /// Resolved active features for this package.
    #[serde(default)]
    pub features: Vec<String>,
}

/// Detailed dependency edge inside [`ResolveNode::deps`].
#[derive(Clone, Debug, Deserialize)]
pub struct NodeDep {
    /// Target package ID.
    pub pkg: String,
    /// Dependency kinds attached to this edge.
    #[serde(default)]
    pub dep_kinds: Vec<DepKindInfo>,
}

/// Dependency kind metadata inside [`NodeDep::dep_kinds`].
#[derive(Clone, Debug, Deserialize)]
pub struct DepKindInfo {
    /// `None` for normal runtime dependencies, `Some("dev")` or `Some("build")`
    /// otherwise.
    pub kind: Option<String>,
}

/// Explicit Tier-0 crates from Track 10 §2.1 & `docs/build-graph/graph.yaml`.
const TIER0_EXACT: &[&str] = &[
    "rk-metrics",
    "rk-meta-soa",
    "rk-store-api",
    "rk-client-api",
    "rk-api-meta",
    "rk-dyndoc",
    "rk-schema",
    "rk-cel",
];

/// Explicit Tier-1 leaf engine crates that would otherwise match a Tier-2 or
/// Tier-3 prefix (for example `rustkube-oci`, `rk-controller-runtime`,
/// `rk-proxy-model`, `rk-proxy-ebpf`, `rk-proxy-nft`).
///
/// `rustkube-cri-client` is deliberately **not** listed: it implements the
/// Tier-2 `rk-kubelet` `PodRuntime` trait (build-graph `depends_on:
/// rk-kubelet-core`), so it is a Tier-3 adapter like `rustkube-kubelet-rt`.
const TIER1_EXACT: &[&str] = &[
    "rk-wal",
    "rk-mvcc",
    "rk-mvcc-cacher",
    "rk-cacher",
    "rk-raft-store",
    "rk-etcd-shim",
    "rk-wire",
    "rk-ssa",
    "rk-stream",
    "rk-crd",
    "rk-authn",
    "rk-authz",
    "rk-admission",
    "rk-crypto",
    "rk-apf",
    "rk-client-remote",
    "rk-informer",
    "rk-workqueue",
    "rk-controller-runtime",
    "rk-mount",
    "rk-projected",
    "rk-volume-manager",
    "rk-csi-node",
    "rk-csi-local",
    "rk-cni",
    "rk-proxy-model",
    "rk-proxy-ebpf",
    "rk-proxy-nft",
    "rk-dns",
    "rk-dns-wire",
    "rk-metrics-api",
    "rustkube-oci",
];

/// Opt-in backend crates (build-graph "not linked in default build"): no
/// other non-test workspace crate may reach them through its resolved normal
/// dependency closure. Wiring one into a binary must go through a
/// non-default Cargo feature.
pub const OPT_IN_BACKEND_CRATES: &[&str] = &["rustkube-cri-client"];

/// Returns `true` if `name` is in [`OPT_IN_BACKEND_CRATES`].
#[must_use]
pub fn is_opt_in_backend_crate(name: &str) -> bool {
    OPT_IN_BACKEND_CRATES.contains(&name)
}

/// Async runtime crates forbidden in Tier 0.
const TIER0_BANNED_ASYNC_RUNTIMES: &[&str] = &[
    "tokio",
    "tokio-util",
    "async-std",
    "async-executor",
    "smol",
    "futures-executor",
    "monoio",
    "glommio",
    "compio",
];

/// Designated hot data-plane kernel crates that MUST declare an explicit
/// `[profile.release.package.<name>] opt-level = 3` override in root `Cargo.toml`.
pub const DESIGNATED_HOT_KERNEL_CRATES: &[&str] = &[
    "rk-meta-soa",
    "rk-metrics",
    "rk-mvcc-cacher",
    "rk-wire",
    "rk-wal",
    "rk-scheduler-core",
    "rk-authz-eval",
    "rk-dns-wire",
    "rk-cel",
    "rk-dyndoc",
    "rk-store-api",
];

/// Workspace crates explicitly allowlisted to use `#[allow(unsafe_code)]` /
/// `#![allow(unsafe_code)]` in production `src/` (FFI / Linux syscalls).
///
/// Every other workspace crate inherits `unsafe_code = "deny"` from
/// `[workspace.lints.rust]` and may only allow `unsafe_code` inside `tests/`
/// (e.g., `CountingAlloc` `unsafe impl GlobalAlloc`) or `#[cfg(test)]`.
pub const UNSAFE_CODE_SRC_ALLOWLIST: &[(&str, &str)] = &[
    (
        "rk-csi-local",
        "Linux btrfs ioctl syscalls (src/btrfs_ioctl.rs)",
    ),
    (
        "rk-dns-wire",
        "Linux recvmmsg/sendmmsg socket batching (src/mmsg.rs)",
    ),
    (
        "rk-kubelet-streaming",
        "Linux PTY/termios syscalls (src/sys.rs)",
    ),
    (
        "rk-lb",
        "Linux raw socket / ARP / NDP syscalls (src/sys.rs)",
    ),
    ("rk-mount", "Linux openat2 / mount syscalls (src/mkdir.rs)"),
    ("rk-proxy-ebpf", "Linux bpf(2) syscalls (src/sys.rs)"),
    (
        "rk-runtime-spike",
        "Linux container-runtime spike syscalls (src/sys.rs)",
    ),
    (
        "rustkube-rt",
        "Linux container/namespace syscalls (src/sys.rs)",
    ),
    (
        "rustkube-server-single",
        "glibc malloc_trim FFI (src/heap_trim.rs)",
    ),
];

/// Returns `true` if `name` is allowlisted for `allow(unsafe_code)` in `src/`.
#[must_use]
pub fn is_unsafe_code_src_allowlisted(name: &str) -> bool {
    UNSAFE_CODE_SRC_ALLOWLIST
        .iter()
        .any(|&(krate, _reason)| krate == name)
}

/// Heavy/cold dependencies forbidden in normal dependencies of hot `opt-level = 3`
/// Tier-0/1 kernel crates unless explicitly allowlisted below with written justification.
pub const HOT_CRATE_BANNED_COLD_DEPS: &[&str] = &[
    "tokio",
    "serde_json",
    "regex",
    "hyper",
    "tonic",
    "prost",
    "reqwest",
    "clap",
];

/// Written allowlist of `(hot_crate, cold_dep, justification)` exemptions for
/// [`RuleId::HotCrateColdDep`].
///
/// Currently empty: none of the hot Tier-0/1 kernel crates (`rk-meta-soa`,
/// `rk-metrics`, `rk-mvcc-cacher`, `rk-store-api`, etc.) require any of
/// [`HOT_CRATE_BANNED_COLD_DEPS`] in normal dependencies.
const HOT_CRATE_COLD_DEP_ALLOWLIST: &[(&str, &str, &str)] = &[];

/// Returns `true` if `name` is in [`DESIGNATED_HOT_KERNEL_CRATES`].
#[must_use]
pub fn is_designated_hot_kernel_crate(name: &str) -> bool {
    DESIGNATED_HOT_KERNEL_CRATES.contains(&name)
}

fn is_hot_crate_cold_dep_allowlisted(hot_crate: &str, cold_dep: &str) -> bool {
    HOT_CRATE_COLD_DEP_ALLOWLIST
        .iter()
        .any(|&(krate, dep, _justification)| krate == hot_crate && dep == cold_dep)
}

/// Classifies a workspace crate into its RustKube architectural tier using the
/// explicit tier table plus prefix conventions so newly added Phase 1–3 crates
/// are automatically checked without brittle false positives.
pub fn classify_tier(name: &str) -> CrateTier {
    if name == "rk-dst" || name.starts_with("rk-dst-") {
        return CrateTier::TestTooling;
    }

    if TIER0_EXACT.contains(&name) || name.starts_with("rk-api-") || name.starts_with("rk-store-") {
        return CrateTier::Tier0;
    }

    if TIER1_EXACT.contains(&name)
        || name.starts_with("rk-raft-store-")
        || name.starts_with("rk-ssa-")
        || name.starts_with("rk-authz-")
        || name.starts_with("rk-admission-")
        || name.starts_with("rk-crypto-")
        || name.starts_with("rk-csi-")
    {
        return CrateTier::Tier1;
    }

    if name == "rk-apiserver"
        || name.starts_with("rk-apiserver-")
        || name == "rk-scheduler"
        || name.starts_with("rk-scheduler-")
        || name == "rk-controller-manager"
        || name.starts_with("rk-controller-")
        || name.starts_with("rk-controllers-")
        || name == "rk-kubelet"
        || name.starts_with("rk-kubelet-")
        || name == "rk-proxy"
        || name.starts_with("rk-proxy-")
    {
        return CrateTier::Tier2;
    }

    if name == "xtask"
        || name.starts_with("xtask-")
        || name == "rustkube"
        || name.starts_with("rustkube-")
    {
        return CrateTier::Tier3;
    }

    // Any newly introduced `rk-*` leaf library defaults to Tier 1 so it is still
    // subject to DAG ordering, storage isolation, and ADR-020 hygiene.
    CrateTier::Tier1
}

/// Returns `true` if `name` is a banned monolithic `common` god-crate.
pub fn is_banned_god_crate(name: &str) -> bool {
    name == "common"
        || name.ends_with("-common")
        || name.starts_with("common-")
        || name == "shared"
        || name == "rk-shared"
        || name == "rustkube-shared"
}

/// Returns `true` if `name` is a RustKube storage contract or storage engine crate
/// (`rk-store-*`, `rk-wal`, `rk-mvcc*`, `rk-cacher`, `rk-raft-store*`).
pub fn is_store_crate(name: &str) -> bool {
    name.starts_with("rk-store-")
        || name == "rk-wal"
        || name == "rk-mvcc"
        || name == "rk-mvcc-cacher"
        || name == "rk-cacher"
        || name == "rk-raft-store"
        || name.starts_with("rk-raft-store-")
}

/// Returns `true` if `name` is an `rk-apiserver` family crate.
pub fn is_apiserver_crate(name: &str) -> bool {
    name == "rk-apiserver" || name.starts_with("rk-apiserver-")
}

/// Returns `true` if workspace crate `name` is permitted to depend on storage crates.
///
/// Per Track 10 §2.1 & ADR-013, only `rk-apiserver*`, storage engine crates
/// (`rk-wal`, `rk-mvcc*`, `rk-cacher`, `rk-raft-store*`, `rk-etcd-shim`),
/// server binaries (`rustkube`, `rustkube-server*`), and `rk-dst*` test tooling
/// may depend on storage crates. Narrower single-edge exceptions live in
/// [`STORE_EDGE_EXCEPTIONS`] (see [`is_allowed_store_edge`]).
pub fn is_allowed_store_dependent(name: &str) -> bool {
    is_store_crate(name)
        || is_apiserver_crate(name)
        || name == "rk-dst"
        || name.starts_with("rk-dst-")
        || name == "rk-etcd-shim"
        || name == "rustkube"
        || name == "rustkube-server"
        || name.starts_with("rustkube-server-")
}

/// Exact `(dependent, storage crate)` edges allowed outside
/// [`is_allowed_store_dependent`].
///
/// `rk-crypto-kms` (Track 04 §2.5 encryption at rest) wraps the Tier-0
/// `rk_store_api::KvStore` *contract* between the API server and whichever engine is
/// configured. It may depend on exactly `rk-store-api` and on no storage engine
/// (`rk-wal`, `rk-mvcc*`, `rk-cacher`, `rk-raft-store*`), and no other `rk-crypto*`
/// crate inherits the exception.
pub const STORE_EDGE_EXCEPTIONS: &[(&str, &str)] = &[("rk-crypto-kms", "rk-store-api")];

/// Returns `true` if workspace crate `root` may (transitively or directly) depend on
/// storage crate `dep`: either `root` is a blanket-allowed store dependent, or the
/// exact edge is listed in [`STORE_EDGE_EXCEPTIONS`].
pub fn is_allowed_store_edge(root: &str, dep: &str) -> bool {
    is_allowed_store_dependent(root)
        || STORE_EDGE_EXCEPTIONS
            .iter()
            .any(|&(r, d)| r == root && d == dep)
}

/// Returns `true` if `name` is a shipped/core crate subject to ADR-020
/// dependency hygiene (excludes `xtask*` build tooling, `rk-dst*` test tooling,
/// and Phase-0 measurement/spike crates ending in `-spike`).
pub fn is_shipped_crate(name: &str, tier: CrateTier) -> bool {
    if tier == CrateTier::TestTooling {
        return false;
    }
    if name == "xtask" || name.starts_with("xtask-") || name.ends_with("-spike") {
        return false;
    }
    true
}

/// Returns `true` if `name` is permitted to use `tonic` as a standalone
/// feature-gated/interop shim outside the core daemon (`rk-etcd-shim` for
/// upstream Go test interop, `rustkube-cri-client` for opt-in CRI v1).
fn is_tonic_shim_crate(name: &str) -> bool {
    name == "rk-etcd-shim" || name == "rustkube-cri-client"
}

/// Returns `true` if `name` is the standalone opt-in Hickory DNS crate
/// (never linked into the core `rustkube` daemon per ADR-020 / ADR-023).
fn is_hickory_opt_in_crate(name: &str) -> bool {
    name == "rk-dns"
}

/// Returns `true` if `name` is permitted to use `prost` (standalone interop shims).
fn is_prost_shim_crate(name: &str) -> bool {
    name == "rk-etcd-shim" || name == "rustkube-cri-client" || name == "rk-csi-node"
}

/// Returns `true` if `name` is an isolated kernel-helper / eBPF loader crate
/// permitted to link `aya` (ADR-020).
fn is_aya_loader_crate(name: &str) -> bool {
    name == "rk-proxy-ebpf" || name == "rustkube-helper" || name.starts_with("rustkube-helper-")
}

/// Returns `true` if `name` is permitted to link `libnftnl` (isolated nft crate).
fn is_libnftnl_crate(name: &str) -> bool {
    name == "rk-proxy-nft"
}

/// Runs `cargo metadata --format-version 1` and parses the JSON output.
pub fn load_cargo_metadata(manifest_path: Option<&Path>) -> Result<CargoMetadata, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let mut cmd = Command::new(cargo);
    cmd.args(["metadata", "--format-version", "1"]);
    if let Some(path) = manifest_path {
        cmd.arg("--manifest-path").arg(path);
    }

    let output = cmd
        .output()
        .map_err(|err| format!("failed to execute `cargo metadata`: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`cargo metadata --format-version 1` exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }

    serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("failed to parse `cargo metadata` JSON: {err}"))
}

/// Parses pre-captured `cargo metadata --format-version 1` JSON text.
pub fn parse_metadata_json(json: &str) -> Result<CargoMetadata, String> {
    serde_json::from_str(json).map_err(|err| format!("failed to parse metadata JSON: {err}"))
}

/// Extracts normal (and optionally build) resolved dependency package IDs for a node.
fn non_dev_dep_ids(node: &ResolveNode, include_build: bool) -> Vec<&str> {
    if !node.deps.is_empty() {
        node.deps
            .iter()
            .filter(|dep| {
                dep.dep_kinds.is_empty()
                    || dep.dep_kinds.iter().any(|kind| {
                        kind.kind.is_none()
                            || (include_build && kind.kind.as_deref() == Some("build"))
                    })
            })
            .map(|dep| dep.pkg.as_str())
            .collect()
    } else {
        node.dependencies.iter().map(String::as_str).collect()
    }
}

/// Computes all transitively reachable packages from `root_id` via normal
/// (and optionally build) dependencies, returning a map from reachable
/// `PackageId` to shortest path of crate names `[root_name, ..., target_name]`.
fn reachable_deps<'a>(
    root_id: &'a str,
    packages: &'a BTreeMap<&'a str, &'a Package>,
    nodes: &'a BTreeMap<&'a str, &'a ResolveNode>,
    include_build: bool,
) -> BTreeMap<&'a str, Vec<String>> {
    let mut visited: BTreeMap<&'a str, Vec<String>> = BTreeMap::new();
    let Some(root_pkg) = packages.get(root_id) else {
        return visited;
    };

    let mut queue: VecDeque<(&'a str, Vec<String>)> = VecDeque::new();
    let root_path = vec![root_pkg.name.clone()];
    visited.insert(root_id, root_path.clone());
    queue.push_back((root_id, root_path));

    while let Some((curr_id, curr_path)) = queue.pop_front() {
        let Some(node) = nodes.get(curr_id) else {
            continue;
        };
        for next_id in non_dev_dep_ids(node, include_build) {
            if visited.contains_key(next_id) {
                continue;
            }
            let next_name = packages
                .get(next_id)
                .map_or_else(|| next_id.to_owned(), |p| p.name.clone());
            let mut next_path = curr_path.clone();
            next_path.push(next_name);
            visited.insert(next_id, next_path.clone());
            queue.push_back((next_id, next_path));
        }
    }

    // Remove the root itself so callers inspect strictly dependencies.
    visited.remove(root_id);
    visited
}

/// Returns `true` if `pkg`'s own manifest enables `serde_json`'s `preserve_order`
/// feature via a non-dev dependency or feature table entry.
fn manifest_enables_serde_json_preserve_order(pkg: &Package) -> bool {
    let mut serde_json_aliases: BTreeSet<&str> = BTreeSet::new();
    for dep in &pkg.dependencies {
        if dep.kind.as_deref() == Some("dev") {
            continue;
        }
        if dep.name == "serde_json" {
            if dep.features.iter().any(|f| f == "preserve_order") {
                return true;
            }
            serde_json_aliases.insert(dep.rename.as_deref().unwrap_or("serde_json"));
        }
    }
    for targets in pkg.features.values() {
        for target in targets {
            let trimmed = target.strip_prefix("dep:").unwrap_or(target);
            if let Some((dep_key, feat)) = trimmed.split_once('/') {
                let dep_key = dep_key.trim_end_matches('?');
                if feat == "preserve_order" && serde_json_aliases.contains(dep_key) {
                    return true;
                }
            }
        }
    }
    false
}

/// Returns `true` if `pkg` properly gates every `aws-lc-rs`/`aws-lc-sys` dependency
/// as `optional = true` and only reachable through a non-default `fips` feature.
fn aws_lc_properly_fips_gated(pkg: &Package) -> bool {
    let mut aws_aliases: BTreeSet<&str> = BTreeSet::new();
    for dep in &pkg.dependencies {
        if dep.kind.as_deref() == Some("dev") {
            continue;
        }
        if dep.name == "aws-lc-rs" || dep.name == "aws-lc-sys" {
            if !dep.optional {
                return false;
            }
            aws_aliases.insert(dep.rename.as_deref().unwrap_or(dep.name.as_str()));
        }
    }
    if aws_aliases.is_empty() {
        // Not directly declared here — must be explicitly gated via `fips` feature
        // without enabling `fips` in `default`.
        let default_enables_fips = pkg
            .features
            .get("default")
            .is_some_and(|v| v.iter().any(|item| item == "fips"));
        return pkg.features.contains_key("fips") && !default_enables_fips;
    }

    // Ensure `default` never reaches `fips` or any aws-lc dep.
    if let Some(default_items) = pkg.features.get("default") {
        for item in default_items {
            let key = item
                .strip_prefix("dep:")
                .unwrap_or(item)
                .split('/')
                .next()
                .unwrap_or("")
                .trim_end_matches('?');
            if key == "fips" || aws_aliases.contains(key) {
                return false;
            }
        }
    }

    // Ensure only the `fips` feature references aws-lc aliases.
    let mut fips_mentions_aws = false;
    for (feat_name, items) in &pkg.features {
        for item in items {
            let key = item
                .strip_prefix("dep:")
                .unwrap_or(item)
                .split('/')
                .next()
                .unwrap_or("")
                .trim_end_matches('?');
            if aws_aliases.contains(key) {
                if feat_name == "fips" {
                    fips_mentions_aws = true;
                } else {
                    return false;
                }
            }
        }
    }
    fips_mentions_aws
}

/// Validates a parsed [`CargoMetadata`] graph against all RustKube 4-tier DAG,
/// hot-vs-cold crate boundary, and ADR-020 dependency guardrails.
///
/// When [`CargoMetadata::workspace_root`] is populated (as returned by real
/// `cargo metadata`), this automatically reads `<workspace_root>/Cargo.toml`
/// to parse `[profile.release.package.<name>] opt-level = 3` overrides and
/// enforce [`RuleId::HotCrateMissingOptLevel3`] and [`RuleId::HotCrateColdDep`].
///
/// It also enforces [`RuleId::LintMirrorDrift`]: every workspace member whose
/// `Cargo.toml` carries its own `[lints.*]` tables must mirror `[workspace.lints]`
/// exactly, except that `unsafe_code` may be `"deny"` instead of `"forbid"`.
/// A member with neither its own tables nor `[lints] workspace = true` is also
/// reported, since it would build with none of the workspace lints.
pub fn check_metadata(metadata: &CargoMetadata) -> Result<LintReport, String> {
    let Some(ref ws_root) = metadata.workspace_root else {
        return check_metadata_with_hot_crates(metadata, None);
    };
    let manifest_path = Path::new(ws_root).join("Cargo.toml");
    let raw = fs::read_to_string(&manifest_path).map_err(|err| {
        format!(
            "failed to read workspace manifest `{}` for hot-crate profile checks: {err}",
            manifest_path.display()
        )
    })?;
    let hot_crates = parse_hot_crates_from_cargo_toml(&raw);
    let mut report = check_metadata_with_hot_crates(metadata, Some(&hot_crates))?;
    let ws_lints = parse_lint_tables(&raw, "workspace.lints");
    let members: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();

    check_hot_crate_parity(ws_root, metadata, &members, &hot_crates, &mut report)?;

    for pkg in &metadata.packages {
        let Some(path) = pkg.manifest_path.as_deref() else {
            continue;
        };
        if !members.contains(pkg.id.as_str()) {
            continue;
        }
        check_member_lints_and_unsafe(pkg, path, &ws_lints, &mut report)?;
    }
    Ok(report)
}

fn check_hot_crate_parity(
    ws_root: &str,
    metadata: &CargoMetadata,
    members: &BTreeSet<&str>,
    hot_crates: &BTreeSet<String>,
    report: &mut LintReport,
) -> Result<(), String> {
    let member_names: BTreeSet<&str> = metadata
        .packages
        .iter()
        .filter(|pkg| members.contains(pkg.id.as_str()))
        .map(|pkg| pkg.name.as_str())
        .collect();
    for hot in hot_crates {
        if member_names.contains(hot.as_str()) && !is_designated_hot_kernel_crate(hot) {
            report.violations.push(Violation {
                rule: RuleId::HotCrateParityDrift,
                crate_name: hot.clone(),
                message: format!(
                    "workspace crate `{hot}` declares `[profile.release.package.{hot}] opt-level = 3` in root `Cargo.toml` but is missing from `dep_lint::DESIGNATED_HOT_KERNEL_CRATES`"
                ),
                path: Vec::new(),
            });
        }
    }
    let agents_md_path = Path::new(ws_root).join("AGENTS.md");
    if !agents_md_path.is_file() {
        return Ok(());
    }
    let agents_raw = fs::read_to_string(&agents_md_path).map_err(|err| {
        format!(
            "failed to read `{}` for hot-crate parity checks: {err}",
            agents_md_path.display()
        )
    })?;
    let Some(agents_hot) = parse_agents_md_hot_crates(&agents_raw) else {
        return Ok(());
    };
    let designated: BTreeSet<String> = DESIGNATED_HOT_KERNEL_CRATES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    for missing in designated.difference(&agents_hot) {
        report.violations.push(Violation {
            rule: RuleId::HotCrateParityDrift,
            crate_name: missing.clone(),
            message: format!(
                "designated hot kernel `{missing}` is missing from root `AGENTS.md` §2 hot-kernel list"
            ),
            path: Vec::new(),
        });
    }
    for extra in agents_hot.difference(&designated) {
        report.violations.push(Violation {
            rule: RuleId::HotCrateParityDrift,
            crate_name: extra.clone(),
            message: format!(
                "root `AGENTS.md` §2 lists `{extra}` as a hot kernel, but it is not in `dep_lint::DESIGNATED_HOT_KERNEL_CRATES`"
            ),
            path: Vec::new(),
        });
    }
    Ok(())
}

fn check_member_lints_and_unsafe(
    pkg: &Package,
    path: &str,
    ws_lints: &BTreeMap<String, String>,
    report: &mut LintReport,
) -> Result<(), String> {
    let crate_raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read crate manifest `{path}`: {err}"))?;
    let crate_lints = parse_lint_tables(&crate_raw, "lints");
    if crate_lints.is_empty() && !ws_lints.is_empty() && !inherits_workspace_lints(&crate_raw) {
        report.violations.push(Violation {
            rule: RuleId::LintMirrorDrift,
            crate_name: pkg.name.clone(),
            message: "no `[lints]` table: the crate silently skips `[workspace.lints]`; add `[lints] workspace = true`".to_owned(),
            path: Vec::new(),
        });
    } else {
        let drift = lint_mirror_drift(ws_lints, &crate_lints, lint_mirror_exemptions(&pkg.name));
        if !drift.is_empty() {
            report.violations.push(Violation {
                rule: RuleId::LintMirrorDrift,
                crate_name: pkg.name.clone(),
                message: format!(
                    "crate-local `[lints]` must mirror `[workspace.lints]` exactly (only `unsafe_code = \"deny\"` may differ): {}",
                    drift.join("; ")
                ),
                path: Vec::new(),
            });
        }
    }
    let Some(crate_dir) = Path::new(path).parent() else {
        return Ok(());
    };
    let src_dir = crate_dir.join("src");
    if !src_dir.is_dir() {
        return Ok(());
    }
    let unsafe_hits = find_src_unsafe_allows(&src_dir)?;
    if !unsafe_hits.is_empty() && !is_unsafe_code_src_allowlisted(&pkg.name) {
        report.violations.push(Violation {
            rule: RuleId::UnsafeCodeNotAllowlisted,
            crate_name: pkg.name.clone(),
            message: format!(
                "production `src/` enables `unsafe_code` at {} without being listed in `dep_lint::UNSAFE_CODE_SRC_ALLOWLIST`",
                unsafe_hits.join(", ")
            ),
            path: Vec::new(),
        });
    } else if unsafe_hits.is_empty() && is_unsafe_code_src_allowlisted(&pkg.name) {
        report.violations.push(Violation {
            rule: RuleId::UnsafeCodeNotAllowlisted,
            crate_name: pkg.name.clone(),
            message: format!(
                "crate `{}` is in `dep_lint::UNSAFE_CODE_SRC_ALLOWLIST` but no longer allows `unsafe_code` in `src/`; remove the stale allowlist entry",
                pkg.name
            ),
            path: Vec::new(),
        });
    }
    Ok(())
}

/// Extracts the backticked crate names on the `Hot \`opt-level = 3\` kernels (...)`
/// line of root `AGENTS.md` §2.
#[must_use]
pub fn parse_agents_md_hot_crates(agents_md: &str) -> Option<BTreeSet<String>> {
    let line = agents_md
        .lines()
        .find(|l| l.contains("Hot `opt-level = 3` kernels ("))?;
    let after_open = line.split("kernels (").nth(1)?;
    let inside = after_open.split(')').next()?;
    let mut out = BTreeSet::new();
    let mut rest = inside;
    while let Some(start) = rest.find('`') {
        let tail = &rest[start + 1..];
        let Some(end) = tail.find('`') else {
            break;
        };
        let name = tail[..end].trim();
        if !name.is_empty() {
            out.insert(name.to_owned());
        }
        rest = &tail[end + 1..];
    }
    Some(out)
}

fn find_src_unsafe_allows(src_dir: &Path) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    collect_rs_files_recursive(src_dir, &mut files)?;
    files.sort();
    let mut hits = Vec::new();
    for file in files {
        let raw = fs::read_to_string(&file)
            .map_err(|err| format!("failed to read `{}`: {err}", file.display()))?;
        for line_no in find_unsafe_allow_lines_in_source(&raw) {
            let rel = file.strip_prefix(src_dir).unwrap_or(&file);
            hits.push(format!("src/{}:{line_no}", rel.display()));
        }
    }
    Ok(hits)
}

fn collect_rs_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory `{}`: {err}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to read entry in `{}`: {err}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files_recursive(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// Returns 1-based line numbers of `#[allow(unsafe_code)]` / `#![allow(unsafe_code)]`
/// / `#[expect(unsafe_code)]` / `#[cfg_attr(..., allow(unsafe_code))]` in non-test
/// code (ignoring comments and `#[cfg(test)]` modules/functions).
#[must_use]
pub fn find_unsafe_allow_lines_in_source(source: &str) -> Vec<usize> {
    crate::perf_lint::find_non_test_unsafe_allow_lines(source)
}

/// Parses the `[<prefix>.<tool>]` lint tables of a `Cargo.toml` into
/// `"<tool>.<lint>" -> value` with all whitespace removed from the value
/// (so `{ level = "warn", priority = -1 }` compares by content).
///
/// Only the dotted-table form (`[lints.rust]`, `[workspace.lints.clippy]`) is
/// recognised; `[lints] workspace = true` yields an empty map.
#[must_use]
pub fn parse_lint_tables(cargo_toml: &str, prefix: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut tool: Option<String> = None;
    for raw_line in cargo_toml.lines() {
        let line = crate::perf_lint::strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            tool = header
                .trim()
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix('.'))
                .filter(|t| !t.is_empty() && !t.contains('.'))
                .map(str::to_owned);
            continue;
        }
        if let (Some(t), Some((k, v))) = (tool.as_deref(), line.split_once('=')) {
            let value: String = v.chars().filter(|c| !c.is_whitespace()).collect();
            out.insert(format!("{t}.{}", k.trim()), value);
        }
    }
    out
}

/// Whether a member manifest opts into `[workspace.lints]`, in any of the
/// spellings Cargo accepts: a `[lints]` table with `workspace = true`, a
/// top-level `lints.workspace = true`, or `lints = { workspace = true }`.
///
/// A manifest with neither this nor its own `[lints.<tool>]` tables silently
/// compiles with rustc/clippy defaults (see [`check_metadata`]).
#[must_use]
pub fn inherits_workspace_lints(cargo_toml: &str) -> bool {
    let mut in_lints = false;
    let mut top_level = true;
    for raw_line in cargo_toml.lines() {
        let line = crate::perf_lint::strip_toml_comment(raw_line).trim();
        if let Some(header) = line.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            in_lints = header.trim() == "lints";
            top_level = false;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (k.trim(), v.trim());
        if in_lints && key == "workspace" {
            return value == "true";
        }
        if top_level && key.starts_with("lints") {
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if matches!(
                compact.as_str(),
                "lints.workspace=true" | "lints={workspace=true}"
            ) {
                return true;
            }
        }
    }
    false
}
/// Pre-existing lint-mirror drift, tolerated per crate until the code is cleaned up
/// (ratchet: a NEW missing lint still fails, and an entry whose lint is now present
/// fails as stale, so this list can only shrink).
///
/// - `rustkube-rt`: about 177 `let _ =` and 23 `map_err(|_| ..)` sites predate these
///   workspace lints; enabling them is a dedicated cleanup, not a perf change.
/// - `rk-runtime-spike`: throwaway spike; `disallowed_methods` was never mirrored.
pub const LINT_MIRROR_EXEMPT: &[(&str, &[&str])] = &[
    (
        "rustkube-rt",
        &[
            "clippy.cast_lossless",
            "clippy.checked_conversions",
            "clippy.let_underscore_future",
            "clippy.let_underscore_must_use",
            "clippy.map_err_ignore",
        ],
    ),
    ("rk-runtime-spike", &["clippy.disallowed_methods"]),
];

/// The [`LINT_MIRROR_EXEMPT`] entries for `crate_name` (empty when none).
#[must_use]
pub fn lint_mirror_exemptions(crate_name: &str) -> &'static [&'static str] {
    for (name, lints) in LINT_MIRROR_EXEMPT {
        if *name == crate_name {
            return lints;
        }
    }
    &[]
}

/// Differences between a crate-local lint mirror and `[workspace.lints]`.
///
/// Returns an empty list when `krate` is empty (the crate inherits with
/// `[lints] workspace = true`, or declares no lints; [`check_metadata`] reports the
/// latter separately) or matches exactly, with the
/// single allowed deviation `rust.unsafe_code = "deny"`. Lints listed in `exempt`
/// may be missing; an exempt lint that is present reports a stale exemption.
#[must_use]
pub fn lint_mirror_drift(
    workspace: &BTreeMap<String, String>,
    krate: &BTreeMap<String, String>,
    exempt: &[&str],
) -> Vec<String> {
    if krate.is_empty() {
        return Vec::new();
    }
    let mut drift = Vec::new();
    for (lint, want) in workspace {
        let is_exempt = exempt.contains(&lint.as_str());
        match krate.get(lint) {
            None if is_exempt => {}
            Some(_) if is_exempt => drift.push(format!(
                "`{lint}` is mirrored now: remove its stale `LINT_MIRROR_EXEMPT` entry"
            )),
            None => drift.push(format!("missing `{lint} = {want}`")),
            Some(got) if got == want => {}
            Some(got) if lint == "rust.unsafe_code" && got == "\"deny\"" => {}
            Some(got) => drift.push(format!("`{lint}` is {got}, workspace has {want}")),
        }
    }
    for lint in krate.keys() {
        if !workspace.contains_key(lint) {
            drift.push(format!("extra `{lint}` not in `[workspace.lints]`"));
        }
    }
    drift
}

/// Validates a parsed [`CargoMetadata`] graph using an explicitly supplied set
/// of `opt-level = 3` hot crates (or `None` when no root `Cargo.toml` is
/// available, as in minimal in-memory unit-test graphs).
pub fn check_metadata_with_hot_crates(
    metadata: &CargoMetadata,
    hot_crates: Option<&BTreeSet<String>>,
) -> Result<LintReport, String> {
    let resolve = metadata.resolve.as_ref().ok_or_else(|| {
        "cargo metadata JSON has no `resolve` graph (run without `--no-deps`)".to_owned()
    })?;

    let packages: BTreeMap<&str, &Package> = metadata
        .packages
        .iter()
        .map(|p| (p.id.as_str(), p))
        .collect();
    let nodes: BTreeMap<&str, &ResolveNode> =
        resolve.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let workspace_set: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();

    let mut inspected = Vec::new();
    let mut violations = Vec::new();

    let mut sorted_members: Vec<&str> = workspace_set.iter().copied().collect();
    sorted_members.sort_by_key(|id| packages.get(id).map_or(*id, |p| p.name.as_str()));

    for member_id in sorted_members {
        let Some(root_pkg) = packages.get(member_id) else {
            continue;
        };
        let root_name = root_pkg.name.as_str();
        let root_tier = classify_tier(root_name);
        inspected.push((root_name.to_owned(), root_tier));

        // Rule 1: Zero `common` god-crate policy.
        if is_banned_god_crate(root_name) {
            violations.push(Violation {
                rule: RuleId::BannedGodCrate,
                crate_name: root_name.to_owned(),
                message: format!(
                    "crate `{root_name}` violates Track 10 §2.1 zero-`common` god-crate policy; split into focused Tier-0/Tier-1 crates"
                ),
                path: Vec::new(),
            });
        }

        // Check Tier-0 build dependencies too so Tier 0 cannot import upward
        // workspace crates via `[build-dependencies]`.
        let include_build = root_tier == CrateTier::Tier0;
        let reachable = reachable_deps(member_id, &packages, &nodes, include_build);
        let shipped = is_shipped_crate(root_name, root_tier);

        check_hot_crate_boundaries(
            member_id,
            root_name,
            root_tier,
            include_build,
            hot_crates,
            &reachable,
            &packages,
            &nodes,
            &mut violations,
        );

        check_declared_store_deps(
            root_pkg,
            root_tier,
            include_build,
            &reachable,
            &packages,
            &mut violations,
        );

        let has_manifest_deps = !root_pkg.dependencies.is_empty()
            || reachable
                .keys()
                .any(|id| packages.get(id).is_some_and(|p| !p.dependencies.is_empty()));
        let closure_enables_preserve_order = closure_has_serde_preserve_order(
            root_pkg,
            has_manifest_deps,
            &reachable,
            &packages,
            &nodes,
        );

        for (dep_id, path) in &reachable {
            let Some(dep_pkg) = packages.get(dep_id) else {
                continue;
            };
            let dep_name = dep_pkg.name.as_str();

            if workspace_set.contains(dep_id) {
                check_workspace_dep(root_name, root_tier, dep_name, path, &mut violations);
            }

            check_opt_in_backend_dep(root_name, root_tier, dep_name, path, &mut violations);
            check_tier0_async_dep(root_name, root_tier, dep_name, path, &mut violations);

            // Rule 4: Storage isolation (`rk-store-*`, `rk-wal`, `rk-mvcc*`, `rk-cacher`, `rk-raft-store*`).
            if is_store_crate(dep_name) && !is_allowed_store_edge(root_name, dep_name) {
                let rule = if root_tier == CrateTier::Tier2 {
                    RuleId::Tier2StoreIsolation
                } else {
                    RuleId::StoreIsolation
                };
                violations.push(Violation {
                    rule,
                    crate_name: root_name.to_owned(),
                    message: format!(
                        "{root_tier} crate `{root_name}` must not transitively import `{dep_name}` (only `rk-apiserver*`, storage crates, server binaries, and `rk-dst` may depend on storage crates)"
                    ),
                    path: path.clone(),
                });
            }

            // Rule 5: ADR-020 dependency hygiene on shipped/core crates.
            if shipped {
                check_adr020_dep(
                    root_pkg,
                    member_id,
                    dep_name,
                    path,
                    has_manifest_deps,
                    closure_enables_preserve_order,
                    &nodes,
                    &mut violations,
                );
            }
        }
    }

    Ok(LintReport {
        inspected,
        violations,
    })
}

#[allow(clippy::too_many_arguments)]
fn check_hot_crate_boundaries(
    member_id: &str,
    root_name: &str,
    root_tier: CrateTier,
    include_build: bool,
    hot_crates: Option<&BTreeSet<String>>,
    reachable: &BTreeMap<&str, Vec<String>>,
    packages: &BTreeMap<&str, &Package>,
    nodes: &BTreeMap<&str, &ResolveNode>,
    violations: &mut Vec<Violation>,
) {
    // Rule A: Every designated hot kernel crate present in the workspace MUST
    // declare `[profile.release.package.<name>] opt-level = 3` in root Cargo.toml.
    if let Some(hot_set) = hot_crates {
        if is_designated_hot_kernel_crate(root_name) && !hot_set.contains(root_name) {
            violations.push(Violation {
                rule: RuleId::HotCrateMissingOptLevel3,
                crate_name: root_name.to_owned(),
                message: format!(
                    "designated hot data-plane kernel crate `{root_name}` must declare `[profile.release.package.{root_name}] opt-level = 3` in root `Cargo.toml`"
                ),
                path: Vec::new(),
            });
        }
    }

    // Rule B: Every hot `opt-level = 3` (or designated hot) Tier-0/1 kernel
    // crate MUST NOT transitively depend in normal deps on heavy/cold deps.
    let is_hot_tier01 = matches!(root_tier, CrateTier::Tier0 | CrateTier::Tier1)
        && (is_designated_hot_kernel_crate(root_name)
            || hot_crates.is_some_and(|set| set.contains(root_name)));
    if !is_hot_tier01 {
        return;
    }

    let owned_normal;
    let normal_reachable = if include_build {
        owned_normal = reachable_deps(member_id, packages, nodes, false);
        &owned_normal
    } else {
        reachable
    };

    for (dep_id, path) in normal_reachable {
        let Some(dep_pkg) = packages.get(dep_id) else {
            continue;
        };
        let dep_name = dep_pkg.name.as_str();
        if HOT_CRATE_BANNED_COLD_DEPS.contains(&dep_name)
            && !is_hot_crate_cold_dep_allowlisted(root_name, dep_name)
        {
            violations.push(Violation {
                rule: RuleId::HotCrateColdDep,
                crate_name: root_name.to_owned(),
                message: format!(
                    "hot `opt-level = 3` {root_tier} kernel crate `{root_name}` must not transitively depend on heavy/cold crate `{dep_name}` in normal dependencies"
                ),
                path: path.clone(),
            });
        }
    }
}

/// Rule 6: opt-in backends stay out of every default build.
fn check_opt_in_backend_dep(
    root_name: &str,
    root_tier: CrateTier,
    dep_name: &str,
    path: &[String],
    violations: &mut Vec<Violation>,
) {
    if is_opt_in_backend_crate(dep_name)
        && dep_name != root_name
        && root_tier != CrateTier::TestTooling
    {
        violations.push(Violation {
            rule: RuleId::OptInBackendLinkedByDefault,
            crate_name: root_name.to_owned(),
            message: format!(
                "opt-in backend `{dep_name}` must not be linked by default; gate the dependency of `{root_name}` behind a non-default Cargo feature"
            ),
            path: path.to_vec(),
        });
    }
}

/// Rule 3: Tier-0 zero-async-runtime purity.
fn check_tier0_async_dep(
    root_name: &str,
    root_tier: CrateTier,
    dep_name: &str,
    path: &[String],
    violations: &mut Vec<Violation>,
) {
    if root_tier == CrateTier::Tier0 && TIER0_BANNED_ASYNC_RUNTIMES.contains(&dep_name) {
        violations.push(Violation {
            rule: RuleId::Tier0AsyncRuntime,
            crate_name: root_name.to_owned(),
            message: format!(
                "Tier-0 crate `{root_name}` must not depend on async runtime `{dep_name}`"
            ),
            path: path.to_vec(),
        });
    }
}

fn check_declared_store_deps(
    root_pkg: &Package,
    root_tier: CrateTier,
    include_build: bool,
    reachable: &BTreeMap<&str, Vec<String>>,
    packages: &BTreeMap<&str, &Package>,
    violations: &mut Vec<Violation>,
) {
    let root_name = root_pkg.name.as_str();
    let mut declared_checked: BTreeSet<&str> = BTreeSet::new();
    for mdep in &root_pkg.dependencies {
        if mdep.kind.as_deref() == Some("dev") {
            continue;
        }
        if mdep.kind.as_deref() == Some("build") && !include_build {
            continue;
        }
        if !declared_checked.insert(mdep.name.as_str()) {
            continue;
        }
        if is_store_crate(&mdep.name) && !is_allowed_store_edge(root_name, &mdep.name) {
            let already_reported = reachable
                .keys()
                .any(|id| packages.get(id).is_some_and(|p| p.name == mdep.name));
            if !already_reported {
                let rule = if root_tier == CrateTier::Tier2 {
                    RuleId::Tier2StoreIsolation
                } else {
                    RuleId::StoreIsolation
                };
                violations.push(Violation {
                    rule,
                    crate_name: root_name.to_owned(),
                    message: format!(
                        "{root_tier} crate `{root_name}` declares forbidden storage dependency `{}` (even if optional)",
                        mdep.name
                    ),
                    path: vec![root_name.to_owned(), mdep.name.clone()],
                });
            }
        }
    }
}

fn closure_has_serde_preserve_order(
    root_pkg: &Package,
    has_manifest_deps: bool,
    reachable: &BTreeMap<&str, Vec<String>>,
    packages: &BTreeMap<&str, &Package>,
    nodes: &BTreeMap<&str, &ResolveNode>,
) -> bool {
    if has_manifest_deps {
        manifest_enables_serde_json_preserve_order(root_pkg)
            || reachable.keys().any(|id| {
                packages
                    .get(id)
                    .is_some_and(|p| manifest_enables_serde_json_preserve_order(p))
            })
    } else {
        reachable.keys().any(|id| {
            packages.get(id).is_some_and(|p| p.name == "serde_json")
                && nodes
                    .get(id)
                    .is_some_and(|n| n.features.iter().any(|f| f == "preserve_order"))
        })
    }
}

fn check_workspace_dep(
    root_name: &str,
    root_tier: CrateTier,
    dep_name: &str,
    path: &[String],
    violations: &mut Vec<Violation>,
) {
    let dep_tier = classify_tier(dep_name);
    let tier_forbidden = match root_tier {
        CrateTier::Tier0 => dep_tier != CrateTier::Tier0,
        CrateTier::Tier1 => !matches!(dep_tier, CrateTier::Tier0 | CrateTier::Tier1),
        CrateTier::Tier2 => matches!(dep_tier, CrateTier::Tier3 | CrateTier::TestTooling),
        CrateTier::Tier3 => dep_tier == CrateTier::TestTooling,
        CrateTier::TestTooling => false,
    };

    if tier_forbidden {
        violations.push(Violation {
            rule: RuleId::TierDagViolation,
            crate_name: root_name.to_owned(),
            message: format!(
                "{root_tier} crate `{root_name}` must not depend on {dep_tier} crate `{dep_name}`"
            ),
            path: path.to_vec(),
        });
    }

    // Rule 2b: Non-apiserver Tier-2 crates must depend on `rk-client-api`,
    // never directly on `rk-apiserver*`.
    if root_tier == CrateTier::Tier2
        && !is_apiserver_crate(root_name)
        && is_apiserver_crate(dep_name)
    {
        violations.push(Violation {
            rule: RuleId::Tier2ApiserverIsolation,
            crate_name: root_name.to_owned(),
            message: format!(
                "Tier-2 service `{root_name}` must talk via `rk-client-api`, not import `{dep_name}`"
            ),
            path: path.to_vec(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn check_adr020_dep(
    root_pkg: &Package,
    member_id: &str,
    dep_name: &str,
    path: &[String],
    has_manifest_deps: bool,
    closure_enables_preserve_order: bool,
    nodes: &BTreeMap<&str, &ResolveNode>,
    violations: &mut Vec<Violation>,
) {
    let root_name = root_pkg.name.as_str();
    let banned_msg: Option<String> = match dep_name {
        "rayon" | "rayon-core" => Some(format!(
            "ADR-020/ADR-022 bans `{dep_name}` in shipped crates (use bounded `RkFutexCpuPool`)"
        )),
        "tonic" if !is_tonic_shim_crate(root_name) => Some(
            "ADR-020 bans `tonic` in shipped/core crates (use bare `hyper` 1.x; only standalone `rk-etcd-shim`/`rustkube-cri-client` may use `tonic`)".to_owned(),
        ),
        "hickory-proto" | "hickory-server" | "hickory-resolver" | "hickory-client"
            if !is_hickory_opt_in_crate(root_name) =>
        {
            Some(format!(
                "ADR-020/ADR-023 bans `{dep_name}` in the core daemon and core crates (use zero-alloc `rk-dns-wire`)"
            ))
        }
        "prost" | "prost-types" if !is_prost_shim_crate(root_name) => Some(format!(
            "ADR-016/ADR-020 bans `{dep_name}` in core crates (use `FieldDesc` streaming codec)"
        )),
        "aya" if !is_aya_loader_crate(root_name) => Some(
            "ADR-020 bans `aya` in the core daemon (isolate eBPF loader in `rk-proxy-ebpf`/`rustkube-helper`)".to_owned(),
        ),
        "libnftnl" if !is_libnftnl_crate(root_name) => Some(
            "ADR-020 bans `libnftnl` outside `rk-proxy-nft` (use direct netlink)".to_owned(),
        ),
        "rtnetlink" => Some(
            "ADR-020 bans `rtnetlink` in shipped crates (use lightweight direct netlink)".to_owned(),
        ),
        _ => None,
    };

    if let Some(message) = banned_msg {
        violations.push(Violation {
            rule: RuleId::Adr020BannedCrate,
            crate_name: root_name.to_owned(),
            message,
            path: path.to_vec(),
        });
    }

    if dep_name == "serde_json" && closure_enables_preserve_order {
        violations.push(Violation {
            rule: RuleId::Adr020SerdeJsonPreserveOrder,
            crate_name: root_name.to_owned(),
            message:
                "ADR-020 bans `serde_json`'s `preserve_order` feature (pulls in `indexmap` bloat)"
                    .to_owned(),
            path: path.to_vec(),
        });
    }

    if dep_name == "aws-lc-rs" || dep_name == "aws-lc-sys" {
        let allowed = if has_manifest_deps {
            aws_lc_properly_fips_gated(root_pkg)
        } else {
            let root_features: BTreeSet<&str> = nodes
                .get(member_id)
                .map(|n| n.features.iter().map(String::as_str).collect())
                .unwrap_or_default();
            root_features.contains("fips") && !root_features.contains("default")
        };
        if !allowed {
            violations.push(Violation {
                rule: RuleId::Adr020AwsLcWithoutFips,
                crate_name: root_name.to_owned(),
                message: format!(
                    "ADR-020 bans `{dep_name}` unless declared `optional = true` and gated exclusively behind a non-default `fips` feature (use single `ring` crypto by default)"
                ),
                path: path.to_vec(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper builder for concise synthetic `CargoMetadata` graphs in unit tests.
    struct MockGraph {
        packages: Vec<Package>,
        workspace_members: Vec<String>,
        nodes: Vec<ResolveNode>,
    }

    impl MockGraph {
        fn new() -> Self {
            Self {
                packages: Vec::new(),
                workspace_members: Vec::new(),
                nodes: Vec::new(),
            }
        }

        fn add_pkg(
            &mut self,
            name: &str,
            workspace: bool,
            normal_deps: &[&str],
            dev_deps: &[&str],
            features: &[&str],
        ) {
            let id = format!("{name} 0.1.0");
            self.packages.push(Package {
                id: id.clone(),
                name: name.to_owned(),
                dependencies: Vec::new(),
                features: BTreeMap::new(),
                manifest_path: None,
            });
            if workspace {
                self.workspace_members.push(id.clone());
            }
            let mut deps = Vec::new();
            let mut flat = Vec::new();
            for dep in normal_deps {
                let dep_id = format!("{dep} 0.1.0");
                flat.push(dep_id.clone());
                deps.push(NodeDep {
                    pkg: dep_id,
                    dep_kinds: vec![DepKindInfo { kind: None }],
                });
            }
            for dep in dev_deps {
                let dep_id = format!("{dep} 0.1.0");
                flat.push(dep_id.clone());
                deps.push(NodeDep {
                    pkg: dep_id,
                    dep_kinds: vec![DepKindInfo {
                        kind: Some("dev".to_owned()),
                    }],
                });
            }
            self.nodes.push(ResolveNode {
                id,
                dependencies: flat,
                deps,
                features: features.iter().map(|s| (*s).to_owned()).collect(),
            });
        }

        fn build(self) -> CargoMetadata {
            CargoMetadata {
                packages: self.packages,
                workspace_members: self.workspace_members,
                resolve: Some(Resolve { nodes: self.nodes }),
                workspace_root: None,
            }
        }
    }

    #[test]
    fn lint_mirror_drift_allows_only_unsafe_code_deny() {
        let ws = parse_lint_tables(
            "[workspace.lints.rust]\nunsafe_code = \"forbid\"\nrust_2018_idioms = { level = \"warn\", priority = -1 }\n\n[workspace.lints.clippy]\ntodo = \"deny\" # trailing\n[profile.release]\nopt-level = 3\n",
            "workspace.lints",
        );
        assert_eq!(ws.len(), 3);
        let exact = parse_lint_tables(
            "[package]\nname = \"x\"\n[lints.rust]\nunsafe_code = \"deny\"\nrust_2018_idioms = {level=\"warn\",priority=-1}\n[lints.clippy]\ntodo = \"deny\"\n",
            "lints",
        );
        assert!(lint_mirror_drift(&ws, &exact, &[]).is_empty());
        let inherits = parse_lint_tables("[lints]\nworkspace = true\n", "lints");
        assert!(inherits.is_empty());
        assert!(lint_mirror_drift(&ws, &inherits, &[]).is_empty());
        let drifted = parse_lint_tables(
            "[lints.rust]\nunsafe_code = \"allow\"\nrust_2018_idioms = { level = \"warn\", priority = -1 }\n[lints.clippy]\nextra = \"warn\"\n",
            "lints",
        );
        assert_eq!(
            lint_mirror_drift(&ws, &drifted, &[]),
            vec![
                "missing `clippy.todo = \"deny\"`".to_owned(),
                "`rust.unsafe_code` is \"allow\", workspace has \"forbid\"".to_owned(),
                "extra `clippy.extra` not in `[workspace.lints]`".to_owned(),
            ]
        );
        // Exempt + missing passes; exempt + present is a stale exemption.
        let no_todo = parse_lint_tables(
            "[lints.rust]\nunsafe_code = \"deny\"\nrust_2018_idioms = { level = \"warn\", priority = -1 }\n",
            "lints",
        );
        assert!(lint_mirror_drift(&ws, &no_todo, &["clippy.todo"]).is_empty());
        let stale = lint_mirror_drift(&ws, &exact, &["clippy.todo"]);
        assert_eq!(stale.len(), 1);
        assert!(stale[0].contains("stale `LINT_MIRROR_EXEMPT` entry"));
        assert_eq!(
            lint_mirror_exemptions("rk-runtime-spike"),
            ["clippy.disallowed_methods"]
        );
        assert!(lint_mirror_exemptions("rk-wal").is_empty());
    }

    #[test]
    fn inherits_workspace_lints_accepts_cargo_spellings_only() {
        assert!(inherits_workspace_lints(
            "[package]\nname = \"x\"\n\n[lints]\nworkspace = true # inherit\n"
        ));
        assert!(inherits_workspace_lints(
            "lints.workspace = true\n[package]\nname = \"x\"\n"
        ));
        assert!(inherits_workspace_lints(
            "lints = { workspace = true }\n[package]\nname = \"x\"\n"
        ));
        // No table at all, or `workspace = true` under some other table.
        assert!(!inherits_workspace_lints(
            "lints = { otherworkspace = true }"
        ));
        assert!(!inherits_workspace_lints("[package]\nname = \"x\"\n"));
        assert!(!inherits_workspace_lints(
            "[dependencies]\nserde = { workspace = true }\n[package]\nversion.workspace = true\n"
        ));
        assert!(!inherits_workspace_lints("[lints]\n# workspace = true\n"));
        assert!(!inherits_workspace_lints("[lints]\nworkspace = false\n"));
    }

    #[test]
    fn member_without_lints_table_is_lint_mirror_drift() {
        let dir = std::env::temp_dir().join(format!("rk-dep-lint-no-lints-{}", std::process::id()));
        fs::create_dir_all(dir.join("bare")).unwrap();
        fs::create_dir_all(dir.join("inherit")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"bare\", \"inherit\"]\n[workspace.lints.clippy]\ntodo = \"deny\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("bare/Cargo.toml"),
            "[package]\nname = \"rk-bare\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("inherit/Cargo.toml"),
            "[package]\nname = \"rk-inherit\"\n[lints]\nworkspace = true\n",
        )
        .unwrap();
        let mut g = MockGraph::new();
        g.add_pkg("rk-bare", true, &[], &[], &[]);
        g.add_pkg("rk-inherit", true, &[], &[], &[]);
        let mut metadata = g.build();
        for pkg in &mut metadata.packages {
            let sub = if pkg.name == "rk-bare" {
                "bare"
            } else {
                "inherit"
            };
            pkg.manifest_path = Some(
                dir.join(sub)
                    .join("Cargo.toml")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        metadata.workspace_root = Some(dir.to_string_lossy().into_owned());
        let report = check_metadata(&metadata).unwrap();
        drop(fs::remove_dir_all(&dir));
        let drift: Vec<&Violation> = report
            .violations
            .iter()
            .filter(|v| v.rule == RuleId::LintMirrorDrift)
            .collect();
        assert_eq!(drift.len(), 1, "{drift:?}");
        assert_eq!(drift[0].crate_name, "rk-bare");
        assert!(drift[0].message.contains("add `[lints] workspace = true`"));
    }

    #[test]
    fn tier_classification_matches_track10_and_graph_yaml() {
        let cases = [
            ("rk-store-api", CrateTier::Tier0),
            ("rk-meta-soa", CrateTier::Tier0),
            ("rk-metrics", CrateTier::Tier0),
            ("rk-client-api", CrateTier::Tier0),
            ("rk-api-core", CrateTier::Tier0),
            ("rk-api-groups-rest", CrateTier::Tier0),
            ("rk-cel", CrateTier::Tier0),
            ("rk-wal", CrateTier::Tier1),
            ("rk-mvcc-cacher", CrateTier::Tier1),
            ("rk-raft-store-ha", CrateTier::Tier1),
            ("rk-controller-runtime", CrateTier::Tier1),
            ("rk-proxy-ebpf", CrateTier::Tier1),
            ("rustkube-oci", CrateTier::Tier1),
            ("rustkube-cri-client", CrateTier::Tier3),
            ("rk-brand-new-leaf", CrateTier::Tier1),
            ("rk-apiserver", CrateTier::Tier2),
            ("rk-apiserver-core", CrateTier::Tier2),
            ("rk-scheduler", CrateTier::Tier2),
            ("rk-scheduler-core", CrateTier::Tier2),
            ("rk-controller-manager", CrateTier::Tier2),
            ("rk-controllers-workloads", CrateTier::Tier2),
            ("rk-kubelet", CrateTier::Tier2),
            ("rk-kubelet-core", CrateTier::Tier2),
            ("rk-proxy", CrateTier::Tier2),
            ("rustkube", CrateTier::Tier3),
            ("rustkube-anchor", CrateTier::Tier3),
            ("rustkube-rt", CrateTier::Tier3),
            ("xtask", CrateTier::Tier3),
            ("rk-dst", CrateTier::TestTooling),
        ];
        for (name, expected) in cases {
            assert_eq!(classify_tier(name), expected, "crate `{name}`");
        }
    }

    #[test]
    fn rejects_tier2_direct_and_transitive_store_import() {
        let mut g = MockGraph::new();
        g.add_pkg("rk-store-api", true, &[], &[], &[]);
        g.add_pkg("rk-helper-leaf", true, &["rk-store-api"], &[], &[]);
        g.add_pkg("rk-scheduler", true, &["rk-store-api"], &[], &[]);
        g.add_pkg("rk-kubelet-core", true, &["rk-helper-leaf"], &[], &[]);
        g.add_pkg("rk-controller-manager", true, &["rk-store-api"], &[], &[]);
        g.add_pkg("rk-proxy", true, &["rk-helper-leaf"], &[], &[]);
        g.add_pkg("rk-apiserver", true, &["rk-store-api"], &[], &[]);

        let report = check_metadata(&g.build()).expect("valid metadata");
        let tier2_store_offenders: BTreeSet<&str> = report
            .violations
            .iter()
            .filter(|v| v.rule == RuleId::Tier2StoreIsolation)
            .map(|v| v.crate_name.as_str())
            .collect();

        assert_eq!(
            tier2_store_offenders,
            BTreeSet::from([
                "rk-controller-manager",
                "rk-kubelet-core",
                "rk-proxy",
                "rk-scheduler",
            ])
        );
        // rk-apiserver is explicitly allowed to depend on rk-store-api.
        assert!(
            !report
                .violations
                .iter()
                .any(|v| v.crate_name == "rk-apiserver")
        );
    }

    #[test]
    fn allows_allowed_store_dependents_and_dev_dep_on_rk_dst() {
        let mut g = MockGraph::new();
        g.add_pkg("rk-store-api", true, &[], &[], &[]);
        g.add_pkg("rk-client-api", true, &[], &[], &[]);
        g.add_pkg("rk-mvcc-cacher", true, &["rk-store-api"], &[], &[]);
        g.add_pkg("rk-raft-store-single", true, &["rk-store-api"], &[], &[]);
        g.add_pkg("rk-etcd-shim", true, &["rk-store-api"], &[], &[]);
        g.add_pkg("rk-apiserver-core", true, &["rk-store-api"], &[], &[]);
        g.add_pkg("rk-crypto-kms", true, &["rk-store-api"], &[], &[]);
        g.add_pkg("rk-dst", true, &["rk-store-api"], &[], &[]);
        g.add_pkg(
            "rk-scheduler-core",
            true,
            &["rk-client-api"],
            &["rk-dst"],
            &[],
        );

        let report = check_metadata(&g.build()).expect("valid metadata");
        assert!(
            report.is_ok(),
            "expected clean report, got: {:?}",
            report.violations
        );
    }

    #[test]
    fn store_edge_exception_is_exactly_rk_crypto_kms_to_rk_store_api() {
        assert!(is_allowed_store_edge("rk-crypto-kms", "rk-store-api"));
        for (root, dep) in [
            ("rk-crypto-kms", "rk-wal"),
            ("rk-crypto-kms", "rk-mvcc-cacher"),
            ("rk-crypto-kms", "rk-raft-store"),
            ("rk-crypto-kms", "rk-cacher"),
            ("rk-crypto", "rk-store-api"),
            ("rk-crypto-other", "rk-store-api"),
            ("rk-crypto-kms-extra", "rk-store-api"),
        ] {
            assert!(!is_allowed_store_edge(root, dep), "{root} -> {dep}");
            assert!(!is_allowed_store_dependent(root), "{root}");
        }

        // Resolved graph: the exact edge passes; an engine edge (even transitive
        // through rk-store-api's sibling) and another rk-crypto crate are rejected.
        let mut g = MockGraph::new();
        g.add_pkg("rk-store-api", true, &[], &[], &[]);
        g.add_pkg("rk-wal", true, &[], &[], &[]);
        g.add_pkg("rk-crypto-kms", true, &["rk-store-api", "rk-wal"], &[], &[]);
        g.add_pkg("rk-crypto-other", true, &["rk-store-api"], &[], &[]);
        let report = check_metadata(&g.build()).expect("valid metadata");
        let offenders: BTreeSet<(&str, &str)> = report
            .violations
            .iter()
            .filter(|v| v.rule == RuleId::StoreIsolation)
            .map(|v| {
                (
                    v.crate_name.as_str(),
                    v.path.last().map_or("", String::as_str),
                )
            })
            .collect();
        assert!(
            offenders.contains(&("rk-crypto-kms", "rk-wal")),
            "{offenders:?}"
        );
        assert!(
            offenders.contains(&("rk-crypto-other", "rk-store-api")),
            "{offenders:?}"
        );
        assert!(
            !offenders.contains(&("rk-crypto-kms", "rk-store-api")),
            "{offenders:?}"
        );
    }

    #[test]
    fn rejects_tier0_upward_dep_and_tokio() {
        let mut g = MockGraph::new();
        g.add_pkg("tokio", false, &[], &[], &[]);
        g.add_pkg("rk-wire", true, &[], &[], &[]);
        g.add_pkg("rk-api-core", true, &["rk-wire", "tokio"], &[], &[]);

        let report = check_metadata(&g.build()).expect("valid metadata");
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.rule == RuleId::TierDagViolation && v.crate_name == "rk-api-core")
        );
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.rule == RuleId::Tier0AsyncRuntime && v.crate_name == "rk-api-core")
        );
    }

    #[test]
    fn rejects_adr020_banned_crates_and_features() {
        let mut g = MockGraph::new();
        g.add_pkg("rayon", false, &[], &[], &[]);
        g.add_pkg("tonic", false, &[], &[], &[]);
        g.add_pkg("hickory-proto", false, &[], &[], &[]);
        g.add_pkg("hickory-server", false, &[], &[], &[]);
        g.add_pkg("serde_json", false, &[], &[], &["std", "preserve_order"]);
        g.add_pkg("aws-lc-rs", false, &[], &[], &[]);
        g.add_pkg("common", true, &[], &[], &[]);
        g.add_pkg(
            "rk-scheduler",
            true,
            &["rayon", "tonic", "serde_json", "aws-lc-rs"],
            &[],
            &[],
        );
        g.add_pkg(
            "rustkube",
            true,
            &["hickory-proto", "hickory-server"],
            &[],
            &[],
        );

        let report = check_metadata(&g.build()).expect("valid metadata");
        let rules: BTreeSet<RuleId> = report.violations.iter().map(|v| v.rule).collect();
        assert!(rules.contains(&RuleId::BannedGodCrate));
        assert!(rules.contains(&RuleId::Adr020BannedCrate));
        assert!(rules.contains(&RuleId::Adr020SerdeJsonPreserveOrder));
        assert!(rules.contains(&RuleId::Adr020AwsLcWithoutFips));
    }

    #[test]
    fn opt_in_backend_is_never_in_a_default_closure() {
        // `rustkube-cri-client` itself may use tonic/prost and depend on the
        // Tier-2 kubelet core; dev-dependencies on it are fine.
        let mut g = MockGraph::new();
        g.add_pkg("tonic", false, &[], &[], &[]);
        g.add_pkg("prost", false, &[], &[], &[]);
        g.add_pkg("rk-kubelet", true, &[], &[], &[]);
        g.add_pkg(
            "rustkube-cri-client",
            true,
            &["rk-kubelet", "tonic", "prost"],
            &[],
            &[],
        );
        g.add_pkg(
            "rustkube-kubelet-rt",
            true,
            &["rk-kubelet"],
            &["rustkube-cri-client"],
            &[],
        );
        let report = check_metadata(&g.build()).expect("valid metadata");
        assert!(report.is_ok(), "{:?}", report.violations);

        // A shipped binary linking it (directly or transitively) is rejected.
        let mut g = MockGraph::new();
        g.add_pkg("rk-kubelet", true, &[], &[], &[]);
        g.add_pkg("rustkube-cri-client", true, &["rk-kubelet"], &[], &[]);
        g.add_pkg(
            "rustkube-kubelet-rt",
            true,
            &["rustkube-cri-client"],
            &[],
            &[],
        );
        g.add_pkg("rustkube", true, &["rustkube-kubelet-rt"], &[], &[]);
        let report = check_metadata(&g.build()).expect("valid metadata");
        let offenders: BTreeSet<&str> = report
            .violations
            .iter()
            .filter(|v| v.rule == RuleId::OptInBackendLinkedByDefault)
            .map(|v| v.crate_name.as_str())
            .collect();
        assert_eq!(
            offenders,
            BTreeSet::from(["rustkube", "rustkube-kubelet-rt"]),
            "{:?}",
            report.violations
        );
    }

    #[test]
    fn allows_aws_lc_rs_when_explicit_fips_feature_active() {
        let mut g = MockGraph::new();
        g.add_pkg("aws-lc-rs", false, &[], &[], &[]);
        g.add_pkg("rk-crypto-kms", true, &["aws-lc-rs"], &[], &["fips"]);

        let report = check_metadata(&g.build()).expect("valid metadata");
        assert!(
            report.is_ok(),
            "expected fips-gated aws-lc-rs to pass, got: {:?}",
            report.violations
        );
    }

    #[test]
    fn rejects_designated_hot_kernel_missing_opt_level_3() {
        let mut g = MockGraph::new();
        g.add_pkg("rk-meta-soa", true, &[], &[], &[]);
        g.add_pkg("rk-wire", true, &[], &[], &[]);
        g.add_pkg("rk-scheduler-core", true, &[], &[], &[]);

        let meta = g.build();
        let mut hot = BTreeSet::new();
        hot.insert("rk-meta-soa".to_owned());

        let report = check_metadata_with_hot_crates(&meta, Some(&hot)).expect("valid metadata");
        let missing: BTreeSet<&str> = report
            .violations
            .iter()
            .filter(|v| v.rule == RuleId::HotCrateMissingOptLevel3)
            .map(|v| v.crate_name.as_str())
            .collect();
        assert_eq!(missing, BTreeSet::from(["rk-scheduler-core", "rk-wire"]));

        hot.insert("rk-wire".to_owned());
        hot.insert("rk-scheduler-core".to_owned());
        let clean = check_metadata_with_hot_crates(&meta, Some(&hot)).expect("valid metadata");
        assert!(
            clean.is_ok(),
            "expected clean report once opt-level = 3 is declared, got: {:?}",
            clean.violations
        );
    }

    #[test]
    fn rejects_all_heavy_cold_deps_in_hot_tier01_crates_only() {
        let mut g = MockGraph::new();
        for cold_dep in HOT_CRATE_BANNED_COLD_DEPS {
            g.add_pkg(cold_dep, false, &[], &[], &[]);
        }
        g.add_pkg("rk-helper-trans", true, &["reqwest", "clap"], &[], &[]);
        g.add_pkg(
            "rk-wal",
            true,
            &[
                "tokio",
                "serde_json",
                "regex",
                "hyper",
                "tonic",
                "prost",
                "rk-helper-trans",
            ],
            &[],
            &[],
        );
        // Hot crate with heavy deps ONLY in dev-dependencies must pass.
        g.add_pkg("rk-metrics", true, &[], &["tokio", "serde_json"], &[]);
        // Cold Tier-1 crate with tokio/serde_json/regex is allowed under hot-crate rule.
        g.add_pkg(
            "rk-cold-leaf",
            true,
            &["tokio", "serde_json", "regex"],
            &[],
            &[],
        );

        let meta = g.build();
        let hot = BTreeSet::from(["rk-wal".to_owned(), "rk-metrics".to_owned()]);
        let report = check_metadata_with_hot_crates(&meta, Some(&hot)).expect("valid metadata");

        let caught_deps: BTreeSet<&str> = report
            .violations
            .iter()
            .filter(|v| v.rule == RuleId::HotCrateColdDep && v.crate_name == "rk-wal")
            .filter_map(|v| v.path.last().map(String::as_str))
            .collect();
        let expected: BTreeSet<&str> = HOT_CRATE_BANNED_COLD_DEPS.iter().copied().collect();
        assert_eq!(caught_deps, expected);

        assert!(
            !report
                .violations
                .iter()
                .any(|v| v.rule == RuleId::HotCrateColdDep && v.crate_name == "rk-metrics"),
            "dev-dependencies must not trigger HotCrateColdDep"
        );
        assert!(
            !report
                .violations
                .iter()
                .any(|v| v.rule == RuleId::HotCrateColdDep && v.crate_name == "rk-cold-leaf"),
            "cold crates must not trigger HotCrateColdDep"
        );
    }

    #[test]
    fn parses_agents_md_hot_crates_and_detects_non_test_unsafe_allows() {
        let agents = "## 2. Hot vs. Cold\n- Hot `opt-level = 3` kernels (`rk-wal`, `rk-wire`, `rk-store-api`) MUST declare...\n";
        let parsed = parse_agents_md_hot_crates(agents).expect("hot kernels line");
        assert_eq!(
            parsed,
            BTreeSet::from([
                "rk-store-api".to_owned(),
                "rk-wal".to_owned(),
                "rk-wire".to_owned(),
            ])
        );

        let prod_src = "#[allow(unsafe_code)]\nfn f() {}\n#[cfg(test)]\nmod t { #[allow(unsafe_code)] fn g() {} }\n";
        assert_eq!(find_unsafe_allow_lines_in_source(prod_src), vec![1]);

        let test_only =
            "// #[allow(unsafe_code)]\n#[cfg(test)]\nmod t { #[allow(unsafe_code)] fn g() {} }\n";
        assert!(find_unsafe_allow_lines_in_source(test_only).is_empty());
    }
}
