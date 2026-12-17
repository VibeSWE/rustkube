//! Linux loader: creates the six maps (including `BPF_MAP_TYPE_SK_STORAGE`
//! with minimal inline BTF), loads the hand-assembled `connect{4,6}` and
//! `getpeername{4,6}` programs, and attaches them to a validated non-root
//! node-scoped cgroup v2 directory with `BPF_LINK_CREATE`.
//!
//! * **Verified attach target (R2 P1-6):** when [`EbpfConfig::cgroup_fd`] is
//!   set, `BPF_LINK_CREATE` targets exactly that identity-verified directory
//!   fd; `cgroup_path` is never re-opened (diagnostics only), so swapping the
//!   path after verification cannot redirect the attachment. Wildcard netns
//!   scopes refuse to attach without it.
//! * **Forward vs reverse lifetime (R2 P1-4):** [`BpfMapBackend::detach`]
//!   closes only the forward `connect{4,6}` links. The `getpeername{4,6}`
//!   links stay attached while the [`LinuxSocketLb`] lives and, with
//!   [`EbpfConfig::pin_dir`], are pinned in bpffs together with the
//!   `rk_sk_revnat` socket storage: the next proxy instance reopens the
//!   pinned map (so its programs read and write the same per-socket records)
//!   and atomically swaps each pinned link to its own program
//!   (`BPF_LINK_UPDATE`), so established rewritten sockets keep their Service
//!   `peer_addr()` across fallback **and** restart.
//!
//! * **Pins are required when configured (R3 P1-2):** with
//!   [`EbpfConfig::pin_dir`] set, failing to create the per-cgroup pin
//!   directory, to pin `rk_sk_revnat`, or to pin any reverse link fails
//!   [`LinuxSocketLb::open`] **before** a forward hook exists
//!   (`attach_hooks`: reverse hooks, then the pin gate, then forward
//!   hooks), so a rewritten socket never outlives its reverse translation.
//!
//! Forward links are never pinned: a crashed process never leaves
//! `connect{4,6}` rewriting against maps nobody maintains.

#![forbid(unsafe_code)]

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::abi::{BPF_MAP_TYPE_SK_STORAGE, MAP_SPECS, MapKind, MapSpec};
use crate::backend::BpfMapBackend;
use crate::desired::{CGROUP_ROOT_PATH, EbpfConfig};
use crate::error::{EACCES, EINVAL, ENOENT, EbpfError, EbpfErrorKind};
use crate::prog::{self, BPF_PROG_TYPE_CGROUP_SOCK_ADDR, Hook, MapFds, ProgSpec};
use crate::sys;

/// Verifier log buffer captured when a program is rejected.
const VERIFIER_LOG_BYTES: usize = 64 * 1024;
/// Verifier log tail kept in the error detail.
const VERIFIER_LOG_TAIL: usize = 2048;

fn errno_of(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

/// Builds a minimal valid BTF v1 blob describing:
/// * type id `1`: `u32` (`BTF_KIND_INT`, 4 bytes) — `BPF_MAP_TYPE_SK_STORAGE` key;
/// * type id `2`: `struct sk_revnat_val` (`BTF_KIND_STRUCT`, 40 bytes = 10 `u32` words).
fn build_sk_revnat_btf(value_size: u32) -> Vec<u8> {
    const BTF_MAGIC: u16 = 0xeb9f;
    const BTF_VERSION: u8 = 1;
    const BTF_HEADER_LEN: u32 = 24;
    const BTF_KIND_INT: u32 = 1;
    const BTF_KIND_STRUCT: u32 = 4;

    let words = value_size / 4;
    // Offset 0 is always the empty string (`\0`).
    let mut strings = vec![0u8];
    let u32_off = u32::try_from(strings.len()).unwrap_or(0);
    strings.extend_from_slice(b"u32\0");
    let struct_off = u32::try_from(strings.len()).unwrap_or(0);
    strings.extend_from_slice(b"sk_revnat_val\0");
    let mut member_offs = Vec::with_capacity(usize::try_from(words).unwrap_or(10));
    for i in 0..words {
        member_offs.push(u32::try_from(strings.len()).unwrap_or(0));
        let label = format!("w{i}");
        strings.extend_from_slice(label.as_bytes());
        strings.push(0);
    }

    let mut types = Vec::new();
    // Type 1: `u32` (BTF_KIND_INT, 4 bytes, 32 bits, unsigned).
    types.extend_from_slice(&u32_off.to_ne_bytes());
    types.extend_from_slice(&(BTF_KIND_INT << 24).to_ne_bytes());
    types.extend_from_slice(&4u32.to_ne_bytes());
    types.extend_from_slice(&32u32.to_ne_bytes()); // bits=32, off=0, enc=0

    // Type 2: `struct sk_revnat_val` (BTF_KIND_STRUCT, `value_size` bytes, `words` members).
    types.extend_from_slice(&struct_off.to_ne_bytes());
    types.extend_from_slice(&((BTF_KIND_STRUCT << 24) | words).to_ne_bytes());
    types.extend_from_slice(&value_size.to_ne_bytes());
    for (i, name_off) in member_offs.into_iter().enumerate() {
        let bit_off = u32::try_from(i).unwrap_or(0).saturating_mul(32);
        types.extend_from_slice(&name_off.to_ne_bytes());
        types.extend_from_slice(&1u32.to_ne_bytes()); // type id 1 (`u32`)
        types.extend_from_slice(&bit_off.to_ne_bytes());
    }

    let type_len = u32::try_from(types.len()).unwrap_or(0);
    let str_len = u32::try_from(strings.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(24 + types.len() + strings.len());
    out.extend_from_slice(&BTF_MAGIC.to_ne_bytes());
    out.push(BTF_VERSION);
    out.push(0); // flags
    out.extend_from_slice(&BTF_HEADER_LEN.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // type_off
    out.extend_from_slice(&type_len.to_ne_bytes());
    out.extend_from_slice(&type_len.to_ne_bytes()); // str_off
    out.extend_from_slice(&str_len.to_ne_bytes());
    out.extend_from_slice(&types);
    out.extend_from_slice(&strings);
    out
}

/// `BPF_LINK_TYPE_CGROUP`.
const BPF_LINK_TYPE_CGROUP: u32 = 3;
/// Bytes of `struct bpf_map_info` / `struct bpf_link_info` read back.
const OBJ_INFO_BYTES: usize = 96;

/// The cgroup directory `BPF_LINK_CREATE` attaches to (R2 P1-6).
#[derive(Debug)]
pub(crate) enum AttachTarget<'a> {
    /// The caller's identity-verified fd, used as-is (never re-resolved).
    Verified(BorrowedFd<'a>),
    /// Opened from `cgroup_path` (explicit cookie-allowlist scopes only).
    Opened(File),
}

impl AttachTarget<'_> {
    /// The fd passed as `BPF_LINK_CREATE` `target_fd`.
    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Verified(fd) => *fd,
            Self::Opened(f) => f.as_fd(),
        }
    }
}

/// `(st_dev, st_ino, is_dir)` of an open fd (via `dup`, never a path lookup).
pub(crate) fn fd_identity(fd: BorrowedFd<'_>) -> io::Result<(u64, u64, bool)> {
    let meta = File::from(fd.try_clone_to_owned()?).metadata()?;
    Ok((meta.dev(), meta.ino(), meta.is_dir()))
}

/// Resolves the attach target for `cfg` (R2 P1-6): the verified
/// [`EbpfConfig::cgroup_fd`] when present, otherwise — only for explicit
/// cookie-allowlist scopes — `cg_path` opened once. The target must be a
/// directory and never the root cgroup.
///
/// # Errors
/// [`EbpfErrorKind::InvalidConfig`] for a wildcard scope without a verified
/// fd, a non-directory, the root cgroup, or an unopenable path.
pub(crate) fn resolve_attach_target<'a>(
    cfg: &'a EbpfConfig,
    cg_path: &Path,
) -> Result<AttachTarget<'a>, EbpfError> {
    let target = if let Some(verified) = cfg.cgroup_fd.as_ref() {
        AttachTarget::Verified(verified.fd())
    } else if cfg.netns_scope.is_wildcard() {
        return Err(EbpfError::new(
            EbpfErrorKind::InvalidConfig,
            EINVAL,
            format!(
                "wildcard netns scope requires an identity-verified cgroup_fd (refusing to re-open {} by path)",
                cg_path.display()
            ),
        ));
    } else {
        AttachTarget::Opened(File::open(cg_path).map_err(|e| {
            let errno = errno_of(&e);
            EbpfError::new(
                if errno == ENOENT || errno == EACCES {
                    EbpfErrorKind::InvalidConfig
                } else {
                    EbpfErrorKind::Unsupported
                },
                errno,
                format!("open cgroup {}: {e}", cg_path.display()),
            )
        })?)
    };
    let (dev, ino, is_dir) = fd_identity(target.fd()).map_err(|e| {
        EbpfError::new(
            EbpfErrorKind::InvalidConfig,
            errno_of(&e),
            format!("fstat cgroup {}: {e}", cg_path.display()),
        )
    })?;
    if !is_dir {
        return Err(EbpfError::new(
            EbpfErrorKind::InvalidConfig,
            EINVAL,
            format!("cgroup target {} is not a directory", cg_path.display()),
        ));
    }
    if std::fs::metadata(CGROUP_ROOT_PATH).is_ok_and(|root| root.dev() == dev && root.ino() == ino)
    {
        return Err(EbpfError::new(
            EbpfErrorKind::InvalidConfig,
            EINVAL,
            format!(
                "refusing to attach socket LB to the root cgroup ({} is {CGROUP_ROOT_PATH})",
                cg_path.display()
            ),
        ));
    }
    Ok(target)
}

/// Decoded `struct bpf_map_info` prefix.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PinnedMapInfo {
    pub(crate) map_type: u32,
    pub(crate) key_size: u32,
    pub(crate) value_size: u32,
    pub(crate) max_entries: u32,
    pub(crate) map_flags: u32,
}

/// Decoded `struct bpf_link_info` prefix (cgroup links).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PinnedLinkInfo {
    pub(crate) link_type: u32,
    pub(crate) cgroup_id: u64,
    pub(crate) attach_type: u32,
}

fn ne_u32(b: &[u8], off: usize) -> Option<u32> {
    let w: [u8; 4] = b.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_ne_bytes(w))
}

fn ne_u64(b: &[u8], off: usize) -> Option<u64> {
    let w: [u8; 8] = b.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_ne_bytes(w))
}

impl PinnedMapInfo {
    /// `type@0, id@4, key_size@8, value_size@12, max_entries@16, map_flags@20`.
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        Some(Self {
            map_type: ne_u32(b, 0)?,
            key_size: ne_u32(b, 8)?,
            value_size: ne_u32(b, 12)?,
            max_entries: ne_u32(b, 16)?,
            map_flags: ne_u32(b, 20)?,
        })
    }

    /// `true` when a pinned map can be reused as `spec` by this build.
    pub(crate) fn matches(&self, spec: &MapSpec) -> bool {
        self.map_type == spec.map_type
            && self.key_size == spec.key_size
            && self.value_size == spec.value_size
            && self.max_entries == spec.max_entries
            && self.map_flags == spec.flags
    }
}

impl PinnedLinkInfo {
    /// `type@0, id@4, prog_id@8, union@16 { cgroup_id@16, attach_type@24 }`.
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        Some(Self {
            link_type: ne_u32(b, 0)?,
            cgroup_id: ne_u64(b, 16)?,
            attach_type: ne_u32(b, 24)?,
        })
    }

    /// `true` when a pinned link may be swapped to a new reverse program:
    /// a cgroup link of the same attach type on the same cgroup.
    pub(crate) fn reusable_for(&self, cgroup_id: u64, attach_type: u32) -> bool {
        self.link_type == BPF_LINK_TYPE_CGROUP
            && self.cgroup_id == cgroup_id
            && self.attach_type == attach_type
    }
}

/// Per-cgroup bpffs pin directory `<pin_dir>/cg-<cgroup id>`
/// ([`crate::pins::cgroup_pin_dir`]).
#[derive(Debug)]
pub(crate) struct PinSet {
    dir: PathBuf,
}

impl PinSet {
    /// Creates (if needed) the per-cgroup pin directory.
    ///
    /// # Errors
    /// R3 P1-2 (fail closed): an unknown cgroup id (`0`) or a pin directory
    /// that cannot be created — the caller then attaches nothing.
    pub(crate) fn prepare(base: &Path, cgroup_id: u64) -> Result<Self, EbpfError> {
        if cgroup_id == 0 {
            return Err(EbpfError::new(
                EbpfErrorKind::InvalidConfig,
                EINVAL,
                "cannot pin reverse translation: attach cgroup id unknown",
            ));
        }
        let dir = crate::pins::cgroup_pin_dir(base, cgroup_id);
        std::fs::create_dir_all(&dir).map_err(|e| {
            EbpfError::from_setup_errno(
                errno_of(&e),
                format!("create bpffs pin directory {}: {e}", dir.display()),
            )
        })?;
        Ok(Self { dir })
    }

    /// The pin path of `name` inside this directory.
    ///
    /// # Errors
    /// [`EbpfErrorKind::InvalidConfig`] when the path contains a NUL byte.
    pub(crate) fn path(&self, name: &str) -> Result<CString, EbpfError> {
        let p = self.dir.join(name);
        CString::new(p.as_os_str().as_bytes()).map_err(|e| {
            EbpfError::new(
                EbpfErrorKind::InvalidConfig,
                EINVAL,
                format!("bpffs pin path {}: {e}", p.display()),
            )
        })
    }

    fn unpin(&self, name: &str) -> bool {
        std::fs::remove_file(self.dir.join(name)).is_ok()
    }
}

fn obj_info(fd: BorrowedFd<'_>) -> Option<Vec<u8>> {
    let mut info = vec![0u8; OBJ_INFO_BYTES];
    let n = sys::obj_info(fd, &mut info).ok()?;
    info.truncate(n.min(OBJ_INFO_BYTES));
    Some(info)
}

/// One step sink of [`attach_hooks`] (R3 P1-2).
pub(crate) trait HookAttacher {
    /// A loaded program.
    type Prog;
    /// Attaches (and, when configured, pins) one reverse `getpeername` hook.
    fn reverse(&mut self, spec: ProgSpec, prog: Self::Prog) -> Result<(), EbpfError>;
    /// Gate between reverse and forward hooks: `Err` unless reverse
    /// translation is as durable as configured.
    fn reverse_durable(&self) -> Result<(), EbpfError>;
    /// Attaches one forward `connect` hook.
    fn forward(&mut self, spec: ProgSpec, prog: Self::Prog) -> Result<(), EbpfError>;
}

/// Attaches every reverse hook, then checks [`HookAttacher::reverse_durable`],
/// and only then attaches the forward hooks: any reverse attach or pin
/// failure returns before a single forward rewrite exists (R3 P1-2).
///
/// # Errors
/// The first failed step.
pub(crate) fn attach_hooks<A: HookAttacher>(
    attacher: &mut A,
    loaded: Vec<(ProgSpec, A::Prog)>,
) -> Result<(), EbpfError> {
    let (reverse, forward): (Vec<_>, Vec<_>) = loaded
        .into_iter()
        .partition(|(spec, _)| spec.hook == Hook::Getpeername);
    for (spec, prog) in reverse {
        attacher.reverse(spec, prog)?;
    }
    attacher.reverse_durable()?;
    for (spec, prog) in forward {
        attacher.forward(spec, prog)?;
    }
    Ok(())
}

/// [`HookAttacher`] over a [`LinuxSocketLb`] being opened.
struct LinuxAttacher<'a, 'b> {
    lb: &'a mut LinuxSocketLb,
    target: BorrowedFd<'b>,
    cgroup_id: u64,
    pins: Option<&'a PinSet>,
    cg_path: &'a Path,
}

impl HookAttacher for LinuxAttacher<'_, '_> {
    type Prog = OwnedFd;

    fn reverse(&mut self, spec: ProgSpec, prog: OwnedFd) -> Result<(), EbpfError> {
        self.lb.attach_reverse(
            spec,
            prog,
            self.target,
            self.cgroup_id,
            self.pins,
            self.cg_path,
        )
    }

    fn reverse_durable(&self) -> Result<(), EbpfError> {
        if self.pins.is_some() && !self.lb.reverse_pinned() {
            return Err(EbpfError::new(
                EbpfErrorKind::Unsupported,
                EINVAL,
                "reverse translation is not fully pinned in bpffs; refusing forward rewrites",
            ));
        }
        Ok(())
    }

    fn forward(&mut self, spec: ProgSpec, prog: OwnedFd) -> Result<(), EbpfError> {
        let link = create_link(spec, prog.as_fd(), self.target, self.cg_path)?;
        self.lb.forward_progs.push(prog);
        self.lb.forward_links.push(link);
        Ok(())
    }
}

/// Live socket-LB maps + attached programs.
#[derive(Debug)]
pub struct LinuxSocketLb {
    maps: Vec<sys::BpfMapFd>,
    /// Forward `connect{4,6}` programs + links (closed by `detach`).
    forward_progs: Vec<OwnedFd>,
    forward_links: Vec<OwnedFd>,
    /// Reverse `getpeername{4,6}` programs + links: never closed by
    /// `detach` (R2 P1-4).
    reverse_progs: Vec<OwnedFd>,
    reverse_links: Vec<OwnedFd>,
    /// `rk_sk_revnat` was reopened from a pin left by a previous instance.
    reused_revnat: bool,
    /// `rk_sk_revnat` is pinned in bpffs.
    pinned_revnat: bool,
    /// Reverse links that are pinned in bpffs.
    pinned_reverse_links: usize,
    /// Reverse links swapped in place from a previous instance's pin.
    reused_reverse_links: usize,
}

impl LinuxSocketLb {
    /// Returns the calling thread's kernel network-namespace cookie
    /// (`SO_NETNS_COOKIE`), matching `bpf_get_netns_cookie(ctx)`.
    ///
    /// # Errors
    /// [`EbpfErrorKind::Unsupported`] if the kernel does not support `SO_NETNS_COOKIE`.
    pub fn current_netns_cookie() -> Result<u64, EbpfError> {
        sys::current_netns_cookie()
            .map_err(|e| EbpfError::from_setup_errno(errno_of(&e), format!("SO_NETNS_COOKIE: {e}")))
    }

    /// Creates the maps only (no programs, no attach): a cheap capability
    /// probe that also serves map-level tests on privileged hosts.
    ///
    /// # Errors
    /// [`EbpfErrorKind::Unsupported`] with the kernel `errno` (`EPERM`
    /// without `CAP_BPF`, `ENOSYS` without `bpf(2)`).
    pub fn create_maps() -> Result<Self, EbpfError> {
        Self::create_maps_pinned(None)
    }

    fn create_maps_pinned(pins: Option<&PinSet>) -> Result<Self, EbpfError> {
        let mut lb = Self {
            maps: Vec::with_capacity(MAP_SPECS.len()),
            forward_progs: Vec::new(),
            forward_links: Vec::new(),
            reverse_progs: Vec::new(),
            reverse_links: Vec::new(),
            reused_revnat: false,
            pinned_revnat: false,
            pinned_reverse_links: 0,
            reused_reverse_links: 0,
        };
        for spec in &MAP_SPECS {
            let fd = if spec.map_type == BPF_MAP_TYPE_SK_STORAGE {
                lb.open_revnat(spec, pins)?
            } else {
                create_map(spec)?
            };
            lb.maps.push(fd);
        }
        Ok(lb)
    }

    /// R2 P1-4: reuses a compatible pinned `rk_sk_revnat` (so sockets
    /// rewritten by a previous instance keep their records), otherwise
    /// creates and pins a fresh one.
    fn open_revnat(
        &mut self,
        spec: &MapSpec,
        pins: Option<&PinSet>,
    ) -> Result<sys::BpfMapFd, EbpfError> {
        let Some(pins) = pins else {
            return create_map(spec);
        };
        let path = pins.path(spec.name)?;
        if let Ok(fd) = sys::obj_get(&path) {
            let compatible = obj_info(fd.as_fd())
                .and_then(|b| PinnedMapInfo::parse(&b))
                .is_some_and(|info| info.matches(spec));
            if compatible {
                if let Ok(map_fd) = sys::BpfMapFd::from_pinned_fd(fd) {
                    self.reused_revnat = true;
                    self.pinned_revnat = true;
                    return Ok(map_fd);
                }
            }
            pins.unpin(spec.name);
        }
        let fd = create_map(spec)?;
        // R3 P1-2: a configured pin that cannot be established fails the
        // load (no forward hook is ever attached).
        sys::obj_pin(fd.as_fd(), &path).map_err(|e| {
            EbpfError::from_setup_errno(
                errno_of(&e),
                format!("BPF_OBJ_PIN {} at {path:?}: {e}", spec.name),
            )
        })?;
        self.pinned_revnat = true;
        Ok(fd)
    }

    /// Creates the maps, loads the programs (IPv6 hooks only when
    /// `cfg.enable_ipv6`) and attaches them to the validated non-root
    /// cgroup: reverse `getpeername{4,6}` first (pinned / swapped in place
    /// when `cfg.pin_dir` is set), then — only once reverse translation is
    /// as durable as configured — forward `connect{4,6}` (`attach_hooks`).
    ///
    /// # Errors
    /// * [`EbpfErrorKind::InvalidConfig`]: `cfg.cgroup_path` is missing,
    ///   relative, points to root `/sys/fs/cgroup`, cannot be opened, or a
    ///   wildcard scope lacks a verified `cgroup_fd`;
    /// * [`EbpfErrorKind::Unsupported`]: missing privilege / kernel support
    ///   (map creation, program load without a verifier verdict, attach);
    /// * [`EbpfErrorKind::VerifierRejected`]: the verifier refused a program
    ///   (the detail carries the log tail);
    /// * R3 P1-2: with `cfg.pin_dir` set, the pin directory, the
    ///   `rk_sk_revnat` pin or a reverse-link pin could not be established
    ///   (no forward hook was attached).
    pub fn open(cfg: &EbpfConfig) -> Result<Self, EbpfError> {
        // P1-5: Validate non-root node-scoped cgroup BEFORE creating maps or attaching.
        let cg_path = cfg.validated_cgroup_path()?;
        // R2 P1-6: attach to the verified fd, never a second path lookup.
        let target = resolve_attach_target(cfg, cg_path)?;
        let cgroup_id = fd_identity(target.fd()).map_or(0, |(_, ino, _)| ino);
        // R3 P1-2: a configured pin directory is required (fail closed
        // before any map, program or link exists).
        let pins = match cfg.pin_dir.as_deref() {
            Some(base) => Some(PinSet::prepare(base, cgroup_id)?),
            None => None,
        };
        let mut lb = Self::create_maps_pinned(pins.as_ref())?;
        let fds = lb.map_fds();
        let mut specs: Vec<ProgSpec> = ProgSpec::V4.to_vec();
        if cfg.enable_ipv6 {
            specs.extend(ProgSpec::V6);
        }
        let mut loaded = Vec::with_capacity(specs.len());
        for spec in &specs {
            loaded.push((*spec, load_program(*spec, &fds)?));
        }
        let mut attacher = LinuxAttacher {
            lb: &mut lb,
            target: target.fd(),
            cgroup_id,
            pins: pins.as_ref(),
            cg_path,
        };
        attach_hooks(&mut attacher, loaded)?;
        Ok(lb)
    }

    /// R2 P1-4: swaps a compatible pinned reverse link to `prog`
    /// (`BPF_LINK_UPDATE`, no gap in translation), otherwise creates a new
    /// link and pins it.
    ///
    /// # Errors
    /// R3 P1-2: with `pins` configured, a link that cannot be pinned.
    fn attach_reverse(
        &mut self,
        spec: ProgSpec,
        prog: OwnedFd,
        target: BorrowedFd<'_>,
        cgroup_id: u64,
        pins: Option<&PinSet>,
        cg_path: &Path,
    ) -> Result<(), EbpfError> {
        let pin = match pins {
            Some(set) => Some((set, set.path(spec.name())?)),
            None => None,
        };
        if let Some((set, path)) = &pin {
            if let Ok(link) = sys::obj_get(path) {
                let reusable = obj_info(link.as_fd())
                    .and_then(|b| PinnedLinkInfo::parse(&b))
                    .is_some_and(|i| i.reusable_for(cgroup_id, spec.attach_type()));
                if reusable && sys::link_update(link.as_fd(), prog.as_fd()).is_ok() {
                    self.reverse_progs.push(prog);
                    self.reverse_links.push(link);
                    self.pinned_reverse_links += 1;
                    self.reused_reverse_links += 1;
                    return Ok(());
                }
                set.unpin(spec.name());
            }
        }
        let link = create_link(spec, prog.as_fd(), target, cg_path)?;
        if let Some((_, path)) = &pin {
            sys::obj_pin(link.as_fd(), path).map_err(|e| {
                EbpfError::from_setup_errno(
                    errno_of(&e),
                    format!("BPF_OBJ_PIN {} at {path:?}: {e}", spec.name()),
                )
            })?;
            self.pinned_reverse_links += 1;
        }
        self.reverse_progs.push(prog);
        self.reverse_links.push(link);
        Ok(())
    }

    /// Raw map fds as patched into the programs.
    fn map_fds(&self) -> MapFds {
        use std::os::fd::AsRawFd;
        let fd = |k: MapKind| self.maps.get(k as usize).map_or(-1, AsRawFd::as_raw_fd);
        MapFds {
            svc_v4: fd(MapKind::SvcV4),
            svc_v6: fd(MapKind::SvcV6),
            backend: fd(MapKind::Backend),
            affinity: fd(MapKind::Affinity),
            netns: fd(MapKind::Netns),
            sk_revnat: fd(MapKind::SkRevNat),
        }
    }

    /// Number of attached program links (forward + reverse).
    #[must_use]
    pub fn attached_links(&self) -> usize {
        self.forward_links.len() + self.reverse_links.len()
    }

    /// Number of attached forward `connect{4,6}` links.
    #[must_use]
    pub fn forward_links(&self) -> usize {
        self.forward_links.len()
    }

    /// Number of attached reverse `getpeername{4,6}` links.
    #[must_use]
    pub fn reverse_links(&self) -> usize {
        self.reverse_links.len()
    }

    /// `true` when `rk_sk_revnat` was reopened from a previous instance's pin.
    #[must_use]
    pub fn reused_pinned_revnat(&self) -> bool {
        self.reused_revnat
    }

    /// `true` when `rk_sk_revnat` and every reverse link are pinned in bpffs.
    #[must_use]
    pub fn reverse_pinned(&self) -> bool {
        self.pinned_revnat && self.pinned_reverse_links == self.reverse_links.len()
    }

    /// Reverse links swapped in place from a previous instance's pins.
    #[must_use]
    pub fn reused_reverse_links(&self) -> usize {
        self.reused_reverse_links
    }

    fn map(&self, map: MapKind) -> Result<&sys::BpfMapFd, EbpfError> {
        self.maps
            .get(map as usize)
            .ok_or_else(|| EbpfError::new(EbpfErrorKind::Encoding, 0, "map fd missing"))
    }
}

fn create_map(spec: &MapSpec) -> Result<sys::BpfMapFd, EbpfError> {
    if spec.map_type == BPF_MAP_TYPE_SK_STORAGE {
        let btf_blob = build_sk_revnat_btf(spec.value_size);
        let btf_fd = sys::btf_load(&btf_blob).map_err(|e| {
            EbpfError::from_setup_errno(errno_of(&e), format!("BPF_BTF_LOAD {}: {e}", spec.name))
        })?;
        sys::map_create(
            spec.map_type,
            spec.key_size,
            spec.value_size,
            spec.max_entries,
            spec.flags,
            spec.name,
            Some((btf_fd.as_fd(), 1, 2)),
        )
    } else {
        sys::map_create(
            spec.map_type,
            spec.key_size,
            spec.value_size,
            spec.max_entries,
            spec.flags,
            spec.name,
            None,
        )
    }
    .map_err(|e| {
        EbpfError::from_setup_errno(errno_of(&e), format!("BPF_MAP_CREATE {}: {e}", spec.name))
    })
}

fn create_link(
    spec: ProgSpec,
    prog: BorrowedFd<'_>,
    target: BorrowedFd<'_>,
    cg_path: &Path,
) -> Result<OwnedFd, EbpfError> {
    sys::link_create(prog, target, spec.attach_type()).map_err(|e| {
        EbpfError::from_setup_errno(
            errno_of(&e),
            format!(
                "BPF_LINK_CREATE {} -> {}: {e}",
                spec.name(),
                cg_path.display()
            ),
        )
    })
}

fn load_program(spec: ProgSpec, fds: &MapFds) -> Result<OwnedFd, EbpfError> {
    let insns = prog::encode_program(&prog::build(spec, fds)?);
    let license = c"GPL";
    let attach = spec.attach_type();
    match sys::prog_load(
        BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        &insns,
        license,
        spec.name(),
        attach,
        &mut [],
    ) {
        Ok(fd) => Ok(fd),
        Err(first) => {
            let errno = errno_of(&first);
            // Re-run with a verifier log to tell "rejected" from "unsupported".
            let mut log = vec![0u8; VERIFIER_LOG_BYTES];
            let retry = sys::prog_load(
                BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
                &insns,
                license,
                spec.name(),
                attach,
                &mut log,
            );
            let text = verifier_tail(&log);
            match retry {
                Ok(fd) => Ok(fd),
                Err(_) if !text.is_empty() && (errno == EINVAL || errno == EACCES) => {
                    Err(EbpfError::new(
                        EbpfErrorKind::VerifierRejected,
                        errno,
                        format!("BPF_PROG_LOAD {}: {first}; verifier: {text}", spec.name()),
                    ))
                }
                Err(_) => Err(EbpfError::from_setup_errno(
                    errno,
                    format!("BPF_PROG_LOAD {}: {first}", spec.name()),
                )),
            }
        }
    }
}

fn verifier_tail(log: &[u8]) -> String {
    let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
    let body = log.get(..end).unwrap_or_default();
    let start = body.len().saturating_sub(VERIFIER_LOG_TAIL);
    String::from_utf8_lossy(body.get(start..).unwrap_or_default())
        .trim()
        .to_owned()
}

fn check_len(map: MapKind, key: &[u8], value: Option<usize>) -> Result<(), EbpfError> {
    let spec = map.spec();
    let key_ok = key.len() == spec.key_size as usize;
    let val_ok = value.is_none_or(|v| v == spec.value_size as usize);
    if key_ok && val_ok {
        Ok(())
    } else {
        Err(EbpfError::new(
            EbpfErrorKind::Encoding,
            EINVAL,
            format!("{}: key/value size mismatch", spec.name),
        ))
    }
}

fn map_err(map: MapKind, op: &str, e: &io::Error) -> EbpfError {
    EbpfError::new(
        EbpfErrorKind::MapOp,
        errno_of(e),
        format!("{op} {}: {e}", map.spec().name),
    )
}

impl BpfMapBackend for LinuxSocketLb {
    fn update(&mut self, map: MapKind, key: &[u8], value: &[u8]) -> Result<(), EbpfError> {
        check_len(map, key, Some(value.len()))?;
        self.map(map)?
            .update(key, value)
            .map_err(|e| map_err(map, "BPF_MAP_UPDATE_ELEM", &e))
    }

    fn delete(&mut self, map: MapKind, key: &[u8]) -> Result<bool, EbpfError> {
        check_len(map, key, None)?;
        self.map(map)?
            .delete(key)
            .map_err(|e| map_err(map, "BPF_MAP_DELETE_ELEM", &e))
    }

    fn lookup(&self, map: MapKind, key: &[u8], value: &mut [u8]) -> Result<bool, EbpfError> {
        check_len(map, key, Some(value.len()))?;
        self.map(map)?
            .lookup(key, value)
            .map_err(|e| map_err(map, "BPF_MAP_LOOKUP_ELEM", &e))
    }

    fn keys(&self, map: MapKind) -> Result<Vec<Vec<u8>>, EbpfError> {
        if map.spec().map_type == BPF_MAP_TYPE_SK_STORAGE {
            return Ok(Vec::new());
        }
        let handle = self.map(map)?;
        let size = map.spec().key_size as usize;
        let cap = map.spec().max_entries as usize;
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut next = vec![0u8; size];
        let mut more = handle
            .next_key(None, &mut next)
            .map_err(|e| map_err(map, "BPF_MAP_GET_NEXT_KEY", &e))?;
        // Bounded walk: a concurrently mutated LRU map can restart the
        // iteration, so never loop past `max_entries` keys.
        while more && out.len() < cap {
            out.push(next.clone());
            more = handle
                .next_key(out.last().map(Vec::as_slice), &mut next)
                .map_err(|e| map_err(map, "BPF_MAP_GET_NEXT_KEY", &e))?;
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// R2 P1-4: closes only the forward `connect{4,6}` links; reverse
    /// `getpeername{4,6}` translation stays attached.
    fn detach(&mut self) {
        self.forward_links.clear();
        self.forward_progs.clear();
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::os::fd::AsRawFd;

    use super::*;
    use crate::desired::{CgroupDirFd, NetnsScope};
    use crate::prog::{Family, attach};

    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "rk-proxy-ebpf-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn r2_p1_6_verified_fd_is_the_attach_target_and_immune_to_path_swap() {
        let base = scratch("swap");
        let path = base.join("pods");
        std::fs::create_dir(&path).expect("mkdir");
        let verified = File::open(&path).expect("open verified dir");
        let verified_ino = verified.metadata().expect("meta").ino();
        let verified = CgroupDirFd::new(OwnedFd::from(verified));
        let raw = verified.fd().as_raw_fd();
        let cfg = EbpfConfig {
            cgroup_path: Some(path.clone()),
            netns_scope: NetnsScope::AllInCgroup,
            cgroup_fd: Some(verified),
            ..EbpfConfig::default()
        };

        // The pathname is swapped AFTER the server verified and pinned the fd.
        std::fs::rename(&path, base.join("pods.old")).expect("rename");
        std::fs::create_dir(&path).expect("mkdir swapped");
        let swapped_ino = std::fs::metadata(&path).expect("meta").ino();
        assert_ne!(swapped_ino, verified_ino);

        let target = resolve_attach_target(&cfg, &path).expect("verified target");
        assert!(matches!(target, AttachTarget::Verified(_)));
        assert_eq!(
            target.fd().as_raw_fd(),
            raw,
            "BPF_LINK_CREATE target_fd must be the verified fd itself"
        );
        let (_, ino, is_dir) = fd_identity(target.fd()).expect("fstat");
        assert!(is_dir);
        assert_eq!(ino, verified_ino, "attach target is the verified directory");
        assert_ne!(ino, swapped_ino, "never the directory now at the path");
        drop(target);
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn r2_p1_6_wildcard_scope_never_reopens_the_cgroup_path() {
        let base = scratch("nofd");
        for scope in [
            NetnsScope::AllInCgroup,
            NetnsScope::PodNetns {
                host_netns_cookies: vec![7],
            },
        ] {
            let cfg = EbpfConfig {
                cgroup_path: Some(base.clone()),
                netns_scope: scope,
                ..EbpfConfig::default()
            };
            let err = resolve_attach_target(&cfg, &base).expect_err("wildcard without fd");
            assert_eq!(err.kind(), EbpfErrorKind::InvalidConfig);
        }
        // Explicit cookie allowlists may still open the path once.
        let cfg = EbpfConfig {
            cgroup_path: Some(base.clone()),
            netns_scope: NetnsScope::Allowed(vec![7]),
            ..EbpfConfig::default()
        };
        assert!(matches!(
            resolve_attach_target(&cfg, &base).expect("explicit allowlist"),
            AttachTarget::Opened(_)
        ));
        // A verified fd that is not a directory is refused.
        let file = base.join("f");
        std::fs::write(&file, b"x").expect("write");
        let cfg = EbpfConfig {
            cgroup_path: Some(file.clone()),
            netns_scope: NetnsScope::AllInCgroup,
            cgroup_fd: Some(CgroupDirFd::new(OwnedFd::from(
                File::open(&file).expect("open"),
            ))),
            ..EbpfConfig::default()
        };
        assert_eq!(
            resolve_attach_target(&cfg, &file)
                .expect_err("not a directory")
                .kind(),
            EbpfErrorKind::InvalidConfig
        );
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn r2_p1_4_pinned_revnat_map_and_reverse_link_reuse_decisions() {
        let spec = MapKind::SkRevNat.spec();
        let map_info = |ty: u32, key: u32, val: u32, max: u32, flags: u32| {
            let mut b = vec![0u8; OBJ_INFO_BYTES];
            b[0..4].copy_from_slice(&ty.to_ne_bytes());
            b[4..8].copy_from_slice(&99u32.to_ne_bytes());
            b[8..12].copy_from_slice(&key.to_ne_bytes());
            b[12..16].copy_from_slice(&val.to_ne_bytes());
            b[16..20].copy_from_slice(&max.to_ne_bytes());
            b[20..24].copy_from_slice(&flags.to_ne_bytes());
            PinnedMapInfo::parse(&b).expect("map info")
        };
        let (t, k, v, m, f) = (
            spec.map_type,
            spec.key_size,
            spec.value_size,
            spec.max_entries,
            spec.flags,
        );
        assert!(map_info(t, k, v, m, f).matches(&spec), "same ABI: reuse");
        assert!(
            !map_info(t, k, v + 4, m, f).matches(&spec),
            "value layout changed"
        );
        assert!(!map_info(1, k, v, m, f).matches(&spec), "not SK_STORAGE");
        assert!(!map_info(t, k, v, m, f ^ 1).matches(&spec), "flags differ");
        assert!(PinnedMapInfo::parse(&[0u8; 8]).is_none(), "truncated info");

        let link_info = |ty: u32, cg: u64, at: u32| {
            let mut b = vec![0u8; OBJ_INFO_BYTES];
            b[0..4].copy_from_slice(&ty.to_ne_bytes());
            b[8..12].copy_from_slice(&5u32.to_ne_bytes());
            b[16..24].copy_from_slice(&cg.to_ne_bytes());
            b[24..28].copy_from_slice(&at.to_ne_bytes());
            PinnedLinkInfo::parse(&b).expect("link info")
        };
        let cg = 0x1234_5678_9abc;
        assert!(
            link_info(3, cg, attach::INET4_GETPEERNAME).reusable_for(cg, attach::INET4_GETPEERNAME)
        );
        assert!(
            link_info(3, cg, attach::INET6_GETPEERNAME).reusable_for(cg, attach::INET6_GETPEERNAME)
        );
        assert!(
            !link_info(3, cg + 1, attach::INET4_GETPEERNAME)
                .reusable_for(cg, attach::INET4_GETPEERNAME),
            "other cgroup"
        );
        assert!(
            !link_info(3, cg, attach::INET4_CONNECT).reusable_for(cg, attach::INET4_GETPEERNAME),
            "forward link is never reused"
        );
        assert!(
            !link_info(2, cg, attach::INET4_GETPEERNAME)
                .reusable_for(cg, attach::INET4_GETPEERNAME),
            "not a cgroup link"
        );

        // Pin directory is per cgroup id, so instances on different cgroups never collide.
        let base = scratch("pins");
        let a = PinSet::prepare(&base, 11).expect("pin dir a");
        let b = PinSet::prepare(&base, 12).expect("pin dir b");
        assert_ne!(
            a.path("rk_sk_revnat").expect("path a"),
            b.path("rk_sk_revnat").expect("path b")
        );
        assert!(base.join("cg-11").is_dir() && base.join("cg-12").is_dir());
        assert!(!a.unpin("rk_peername4"), "nothing pinned yet");
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    /// R3 P1-2: the per-cgroup pin directory is required — an unusable pin
    /// root or an unknown cgroup id is an error (never a silent `None`), and
    /// a dotted node name maps to a bpffs-safe directory.
    #[test]
    fn r3_p1_2_pin_directory_failures_are_errors_and_node_dirs_are_bpffs_safe() {
        let base = scratch("pinfail");
        let file = base.join("not-a-dir");
        std::fs::write(&file, b"x").expect("write");
        let err = PinSet::prepare(&file, 11).expect_err("pin root is a regular file");
        assert_ne!(err.errno(), 0, "{err}");
        let err = PinSet::prepare(&base, 0).expect_err("cgroup id 0");
        assert_eq!(err.kind(), EbpfErrorKind::InvalidConfig);

        let node = EbpfConfig::node_pin_dir_in(&base, "worker.example.org").expect("node dir");
        let set = PinSet::prepare(&node, 4242).expect("dotted node pin dir");
        let path = set.path("rk_sk_revnat").expect("pin path");
        let rel = PathBuf::from(std::ffi::OsStr::from_bytes(path.as_bytes()));
        let rel = rel.strip_prefix(&base).expect("under base").to_path_buf();
        for comp in rel.components() {
            let c = comp.as_os_str().as_bytes();
            assert!(!c.contains(&b'.'), "bpffs rejects '.': {rel:?}");
        }
        assert_ne!(
            EbpfConfig::node_pin_dir_in(&base, "worker.example.org"),
            EbpfConfig::node_pin_dir_in(&base, "worker-example-org"),
        );
        assert_eq!(
            EbpfConfig::node_pin_dir("worker.example.org"),
            Some(Path::new(crate::DEFAULT_PIN_ROOT).join("worker_dexample_dorg"))
        );
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    /// Records [`attach_hooks`] steps; fails the chosen step.
    #[derive(Default)]
    struct FakeAttacher {
        steps: Vec<(Hook, Family)>,
        fail_reverse_pin: bool,
        reverse_not_durable: bool,
    }

    impl HookAttacher for FakeAttacher {
        type Prog = ();

        fn reverse(&mut self, spec: ProgSpec, (): ()) -> Result<(), EbpfError> {
            if self.fail_reverse_pin {
                return Err(EbpfError::from_setup_errno(1, "BPF_OBJ_PIN: EPERM"));
            }
            self.steps.push((spec.hook, spec.family));
            Ok(())
        }

        fn reverse_durable(&self) -> Result<(), EbpfError> {
            if self.reverse_not_durable {
                return Err(EbpfError::new(
                    EbpfErrorKind::Unsupported,
                    EINVAL,
                    "unpinned",
                ));
            }
            Ok(())
        }

        fn forward(&mut self, spec: ProgSpec, (): ()) -> Result<(), EbpfError> {
            self.steps.push((spec.hook, spec.family));
            Ok(())
        }
    }

    fn all_programs() -> Vec<(ProgSpec, ())> {
        // Forward specs first on purpose: the driver must still attach
        // every reverse hook (and pass the gate) before any forward hook.
        ProgSpec::V4
            .into_iter()
            .chain(ProgSpec::V6)
            .map(|s| (s, ()))
            .collect()
    }

    /// R3 P1-2: a reverse pin failure — or reverse translation that is not
    /// fully pinned — refuses every forward `connect` hook.
    #[test]
    fn r3_p1_2_pin_failure_refuses_forward_hook_attachment() {
        let mut ok = FakeAttacher::default();
        attach_hooks(&mut ok, all_programs()).expect("attach");
        assert_eq!(ok.steps.len(), 4);
        let first_forward = ok
            .steps
            .iter()
            .position(|(h, _)| *h == Hook::Connect)
            .expect("forward attached");
        assert!(
            ok.steps
                .iter()
                .skip(first_forward)
                .all(|(h, _)| *h == Hook::Connect),
            "every reverse hook precedes every forward hook: {:?}",
            ok.steps
        );
        assert_eq!(first_forward, 2);
        assert!(ok.steps.contains(&(Hook::Getpeername, Family::V6)));

        let mut pin_fails = FakeAttacher {
            fail_reverse_pin: true,
            ..FakeAttacher::default()
        };
        attach_hooks(&mut pin_fails, all_programs()).expect_err("pin failure");
        assert!(
            pin_fails.steps.iter().all(|(h, _)| *h != Hook::Connect),
            "no forward hook after a reverse pin failure"
        );

        let mut not_durable = FakeAttacher {
            reverse_not_durable: true,
            ..FakeAttacher::default()
        };
        attach_hooks(&mut not_durable, all_programs()).expect_err("gate");
        assert_eq!(not_durable.steps.len(), 2, "reverse only");
        assert!(
            not_durable
                .steps
                .iter()
                .all(|(h, _)| *h == Hook::Getpeername)
        );
    }
}
