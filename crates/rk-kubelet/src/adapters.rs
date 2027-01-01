//! Production adapters for the Tier-1 node libraries:
//! [`CniNetwork`] (`rk-cni`) and [`OciImageService`] (`rustkube-oci`).
//! [`crate::volumes::HostVolumeManager`] (`rk-projected`) lives with the
//! volume plan. The `rustkube-rt` [`crate::runtime::PodRuntime`] adapter is the
//! Tier-3 crate `rustkube-kubelet-rt` (`dep-lint` forbids Tier-2 → Tier-3).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rk_cni::{
    Attachment, CniResult, CniRuntime, JournalEntry, JournalState, PodArgs, RuntimeConfigInput,
    derive_sandbox_container_id,
};
use rustkube_oci::{
    AuthStore, ImagePuller, ImageReference, ImageStore, Platform, PullAuthOutcome, PulledImage,
    RegistryClient, RegistryConfig, UnpackOptions,
};

use crate::error::{ErrorKind, Result, err};
use crate::runtime::{
    ImageAccess, ImageRef, ImageService, ListedImage, NetworkAttachment, PodIps, PodNetwork,
    RegistryAuth, TeardownHold,
};

/// `IP/prefix` → `IP`.
#[must_use]
pub fn strip_prefix_len(addr: &str) -> String {
    addr.split_once('/').map_or(addr, |(ip, _)| ip).to_owned()
}

/// IPs of a CNI result (IPv4 first, like the kubelet's `podIPs` ordering).
#[must_use]
pub fn cni_result_ips(res: &CniResult) -> PodIps {
    PodIps {
        ips: res
            .pod_ips("eth0", false)
            .into_iter()
            .map(|ip| ip.to_string())
            .collect(),
    }
}

/// In-process pod-IP cache of [`CniNetwork`] plus the per-sandbox teardown
/// fence that keeps a racing [`PodNetwork::status`] from repopulating it.
#[derive(Debug, Default)]
struct IpCache {
    ips: HashMap<String, PodIps>,
    /// Monotonic teardown epoch: bumped when any `teardown` starts and when
    /// it finishes.
    teardown_epoch: u64,
    /// Sandboxes (pod UIDs) with a `teardown` in flight (count: concurrent
    /// teardowns of the same sandbox).
    in_teardown: HashMap<String, u32>,
    /// `status` journal reads in flight.
    status_reads: u32,
    /// Epoch at which a sandbox's teardown last finished, kept only while a
    /// `status` read is in flight (cleared when the last one completes, so
    /// it never grows with the number of pods ever torn down).
    torn_down_at: HashMap<String, u64>,
}

impl IpCache {
    /// Publishes the IPs of a finished `ADD` started at teardown epoch
    /// `epoch_before` — unless a teardown of `pod_uid` is in flight, or any
    /// teardown started or finished since (epoch moved): such an `ADD` may
    /// have raced the `DEL` and its IP must never be served by `status`.
    /// Returns whether the IPs were cached.
    fn publish_setup(&mut self, pod_uid: &str, epoch_before: u64, ips: &PodIps) -> bool {
        if self.in_teardown.contains_key(pod_uid) || self.teardown_epoch != epoch_before {
            return false;
        }
        self.ips.insert(pod_uid.to_owned(), ips.clone());
        true
    }
}

/// `rk-cni` pod network over the default network in `/etc/cni/net.d`.
#[derive(Debug)]
pub struct CniNetwork {
    cni: Arc<CniRuntime>,
    ifname: String,
    cache: Arc<Mutex<IpCache>>,
    add_gate: Option<CniAddGate>,
}

/// Shared admission gate for new CNI `ADD`s (F-158): while it is closed,
/// [`CniNetwork`] refuses every [`PodNetwork::setup`] (`Err`, the kubelet
/// retries) and reports itself not [`PodNetwork::ready`], so no pod is
/// attached to a default network whose pod-CIDR ownership has not been
/// confirmed. [`PodNetwork::teardown`] (`DEL`) is never gated: releasing
/// an attachment must always be possible.
///
/// The node-network reconciler that owns the default conflist opens the
/// gate after its first authoritative pass (a conflist that matches an
/// ownership-checked claim, or a user conflist it never touches) and closes
/// it again whenever a pass withholds the claim or fails to quiesce a stale
/// conflist.
#[derive(Clone, Debug)]
pub struct CniAddGate(Arc<CniAddGateInner>);

#[derive(Debug)]
struct CniAddGateInner {
    open: AtomicBool,
    epoch: AtomicU64,
    changed: tokio::sync::Notify,
}

impl CniAddGate {
    /// A gate that refuses `ADD` until [`Self::open`].
    #[must_use]
    pub fn closed() -> Self {
        Self(Arc::new(CniAddGateInner {
            open: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            changed: tokio::sync::Notify::new(),
        }))
    }

    /// Opens (`true`) or closes (`false`) the gate, bumping [`Self::epoch`]
    /// and waking all [`Self::wait_changed`] waiters when the state changes.
    pub fn set(&self, open: bool) {
        if self.0.open.swap(open, Ordering::SeqCst) != open {
            self.0.epoch.fetch_add(1, Ordering::SeqCst);
            self.0.changed.notify_waiters();
        }
    }

    /// Admits new `ADD`s.
    pub fn open(&self) {
        self.set(true);
    }

    /// Refuses new `ADD`s (in-flight ones are not interrupted).
    pub fn close(&self) {
        self.set(false);
    }

    /// Whether new `ADD`s are admitted.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.0.open.load(Ordering::SeqCst)
    }

    /// Monotonic transition counter; bumps once on every open/close flip.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.0.epoch.load(Ordering::SeqCst)
    }

    /// Resolves once the gate has transitioned at least once since `seen`
    /// (captured via [`Self::epoch`]).
    ///
    /// Registers the waiter *before* checking the epoch so a concurrent
    /// [`Self::set`] cannot slip between the load and the sleep.
    pub async fn wait_changed(&self, seen: u64) {
        loop {
            let notified = self.0.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.0.epoch.load(Ordering::SeqCst) != seen {
                return;
            }
            notified.await;
        }
    }

    /// The admission check every gated [`PodNetwork`] applies: no gate, or
    /// an open one, admits a new `ADD` (shared with
    /// [`crate::fake::FakeNetwork::set_add_gate`]).
    #[must_use]
    pub fn admits(gate: Option<&Self>) -> bool {
        gate.is_none_or(Self::is_open)
    }
}

/// Fence of one sandbox's `teardown` (released on drop — also when the
/// `teardown` future is dropped mid-`DEL`): on entry and exit the sandbox's
/// cached IPs are forgotten and the epoch is bumped; while it is held,
/// `status` of that sandbox is inconclusive and never caches.
struct TeardownFence {
    cache: Arc<Mutex<IpCache>>,
    pod_uid: String,
}

impl TeardownFence {
    fn enter(cache: &Arc<Mutex<IpCache>>, pod_uid: &str) -> Self {
        let mut c = cache.lock().unwrap_or_else(PoisonError::into_inner);
        *c.in_teardown.entry(pod_uid.to_owned()).or_insert(0) += 1;
        c.teardown_epoch = c.teardown_epoch.wrapping_add(1);
        c.ips.remove(pod_uid);
        drop(c);
        Self {
            cache: Arc::clone(cache),
            pod_uid: pod_uid.to_owned(),
        }
    }
}

impl Drop for TeardownFence {
    fn drop(&mut self) {
        let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        c.ips.remove(&self.pod_uid);
        c.teardown_epoch = c.teardown_epoch.wrapping_add(1);
        let done = c.in_teardown.get_mut(&self.pod_uid).is_none_or(|n| {
            *n = n.saturating_sub(1);
            *n == 0
        });
        if done {
            c.in_teardown.remove(&self.pod_uid);
        }
        if c.status_reads > 0 {
            let epoch = c.teardown_epoch;
            c.torn_down_at.insert(self.pod_uid.clone(), epoch);
        }
    }
}

/// One in-flight `status` journal read (released on drop, so a cancelled
/// `status` never leaks the read count).
struct StatusRead {
    cache: Arc<Mutex<IpCache>>,
    open: bool,
}

impl StatusRead {
    /// Starts a journal read of `pod_uid`: `Err(())` while a teardown of it
    /// is in flight, else the guard plus the current epoch. A cached IP is
    /// never returned in place of the read: the journal may have changed
    /// (or turned malformed) since it was cached.
    fn begin(cache: &Arc<Mutex<IpCache>>, pod_uid: &str) -> core::result::Result<(Self, u64), ()> {
        let mut c = cache.lock().unwrap_or_else(PoisonError::into_inner);
        // The teardown fence wins over any cached IP: an IP published by a
        // racing `ADD` is never reported while a teardown of the sandbox is
        // in flight.
        if c.in_teardown.contains_key(pod_uid) {
            return Err(());
        }
        c.status_reads = c.status_reads.saturating_add(1);
        let epoch = c.teardown_epoch;
        drop(c);
        Ok((
            Self {
                cache: Arc::clone(cache),
                open: true,
            },
            epoch,
        ))
    }

    /// Ends the read. Unless a teardown of `pod_uid` overlapped it (still
    /// in flight, or finished after `epoch_before`), caches `ips` (or
    /// evicts a stale cached IP when the journal holds none) and returns
    /// `true`; an overlapped read caches nothing and is `false`.
    fn finish(mut self, pod_uid: &str, epoch_before: u64, ips: Option<&PodIps>) -> bool {
        self.open = false;
        let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let raced = c.in_teardown.contains_key(pod_uid)
            || c.torn_down_at
                .get(pod_uid)
                .is_some_and(|at| *at > epoch_before);
        Self::release(&mut c);
        if raced {
            return false;
        }
        match ips {
            Some(ips) => {
                c.ips.insert(pod_uid.to_owned(), ips.clone());
            }
            None => {
                c.ips.remove(pod_uid);
            }
        }
        true
    }

    fn release(c: &mut IpCache) {
        c.status_reads = c.status_reads.saturating_sub(1);
        if c.status_reads == 0 {
            c.torn_down_at.clear();
        }
    }
}

impl Drop for StatusRead {
    fn drop(&mut self) {
        if self.open {
            let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            Self::release(&mut c);
        }
    }
}

/// `true` ONLY when default-network discovery failed because no network is
/// configured at all — the config directory is missing or holds zero
/// candidate config files ([`rk_cni::CniErrorKind::NoNetworkConfigured`]).
///
/// Every other failure is inconclusive: an I/O error (including a dangling
/// or looping symlink, or a candidate vanishing between `readdir` and
/// `open`, which surface as `NotFound` / `ELOOP` I/O errors) or a parse
/// error.
#[must_use]
pub fn no_network_configured(e: &rk_cni::CniError) -> bool {
    e.is_no_network_configured()
}

impl CniNetwork {
    /// Wraps a configured [`CniRuntime`].
    #[must_use]
    pub fn new(cni: CniRuntime) -> Self {
        Self {
            cni: Arc::new(cni),
            ifname: "eth0".to_owned(),
            cache: Arc::new(Mutex::new(IpCache::default())),
            add_gate: None,
        }
    }

    /// Gates new `ADD`s on `gate` (see [`CniAddGate`]); `DEL` is unaffected.
    #[must_use]
    pub fn with_add_gate(mut self, gate: CniAddGate) -> Self {
        self.add_gate = Some(gate);
        self
    }

    fn add_admitted(&self) -> bool {
        CniAddGate::admits(self.add_gate.as_ref())
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, IpCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn attachment(&self, att: &NetworkAttachment) -> Attachment {
        Attachment {
            container_id: derive_sandbox_container_id(&att.pod_uid, 0),
            netns: att.netns.clone(),
            ifname: self.ifname.clone(),
            pod_args: PodArgs {
                pod_namespace: att.namespace.clone(),
                pod_name: att.name.clone(),
                pod_infra_container_id: derive_sandbox_container_id(&att.pod_uid, 0),
                pod_uid: att.pod_uid.clone(),
                ..PodArgs::default()
            },
            runtime_config: cni_runtime_config(att),
        }
    }
}

/// `runtimeConfig` of a sandbox's CNI attachment: its `hostPort` forwards
/// as `portMappings` (only handed to plugins declaring the
/// `portMappings` capability, e.g. `portmap`). `rk-cni` journals it with
/// the `ADD`, so a later `DEL` — even one issued with only the pod UID
/// known (orphan sweep, kubelet restart) — replays exactly the mappings the
/// `ADD` installed and the plugin removes every forwarding rule it created.
#[must_use]
pub fn cni_runtime_config(att: &NetworkAttachment) -> RuntimeConfigInput {
    RuntimeConfigInput {
        port_mappings: att
            .port_mappings
            .iter()
            .map(|m| rk_cni::types::PortMapping {
                host_port: m.host_port,
                container_port: m.container_port,
                protocol: m.protocol.as_cni_str().to_owned(),
                host_ip: m.host_ip.clone(),
            })
            .collect(),
        ..RuntimeConfigInput::default()
    }
}

fn cni_err(op: &str, e: &rk_cni::CniError) -> crate::error::Error {
    err(ErrorKind::Network, format!("CNI {op}: {e}"))
}

fn join_err(e: &tokio::task::JoinError) -> crate::error::Error {
    err(ErrorKind::Network, format!("CNI worker: {e}"))
}

/// Every `rk-cni` journal entry (committed ADD, pending ADD, deleting
/// intent) of one sandbox (`container_id` + `ifname`) across **all**
/// network names — not just the current default network, which may have
/// changed since the sandbox was attached.
///
/// # Errors
/// Journal scan failure.
pub fn sandbox_journal_entries(
    cni: &CniRuntime,
    container_id: &str,
    ifname: &str,
) -> core::result::Result<Vec<JournalEntry>, rk_cni::CniError> {
    let j = cni.journal();
    let mut out: Vec<JournalEntry> = Vec::new();
    for e in j
        .list_committed()?
        .into_iter()
        .chain(j.list_pending()?)
        .chain(j.list_deleting()?)
    {
        if e.container_id == container_id && e.ifname == ifname {
            out.push(e);
        }
    }
    Ok(out)
}

/// Strict, all-suffix scan of the journal: valid entries of every kind
/// plus every malformed record ([`rk_cni::JournalRecordScan`]).
struct StrictJournal {
    /// Valid committed (with result), pending and deleting entries.
    entries: Vec<JournalEntry>,
    /// Decodable malformed records (owner known from their content).
    malformed_entries: Vec<JournalEntry>,
    /// Malformed records whose owner is **unknown**: undecodable,
    /// unreadable, a symlink or other non-regular file — or a decodable
    /// record stored under a file name that is not its own key's (its
    /// content and its name disagree on the owner). Such a record may
    /// belong to ANY sandbox.
    unknown_owner: Vec<(PathBuf, String)>,
    /// Identity-mismatched records among [`Self::unknown_owner`] whose
    /// decoded tuple hashes to their file name's digest
    /// ([`rk_cni::JournalRecordScan::digest_owned`]): `(path, record)`. The
    /// record's `(container_id, ifname)` is its digest-verified owner; the
    /// record itself is never adopted nor replayed.
    digest_owned: Vec<(PathBuf, JournalEntry)>,
}

impl StrictJournal {
    /// Decodable malformed records of sandbox `(container_id, ifname)`.
    fn malformed_of<'a>(
        &'a self,
        container_id: &'a str,
        ifname: &'a str,
    ) -> impl Iterator<Item = &'a JournalEntry> + 'a {
        self.malformed_entries
            .iter()
            .filter(move |e| e.container_id == container_id && e.ifname == ifname)
    }
}

/// Path of one journal record kind for `(network, container_id, ifname)`.
type RecordPathFn = fn(&rk_cni::ResultJournal, &str, &str, &str) -> PathBuf;

fn scan_journal_strict(cni: &CniRuntime) -> core::result::Result<StrictJournal, rk_cni::CniError> {
    let j = cni.journal();
    let mut out = StrictJournal {
        entries: Vec::new(),
        malformed_entries: Vec::new(),
        unknown_owner: Vec::new(),
        digest_owned: Vec::new(),
    };
    let kinds: [(rk_cni::JournalRecordScan, RecordPathFn); 3] = [
        (j.scan_committed()?, rk_cni::ResultJournal::committed_path),
        (j.scan_pending()?, rk_cni::ResultJournal::pending_path),
        (j.scan_deleting()?, rk_cni::ResultJournal::deleting_path),
    ];
    for (scan, path_of) in kinds {
        // A decodable malformed record's owner is known only when it sits
        // under its own key's file name.
        let owned: Vec<PathBuf> = scan
            .malformed_entries
            .iter()
            .map(|e| path_of(j, &e.network_name, &e.container_id, &e.ifname))
            .collect();
        out.entries.extend(scan.entries);
        out.unknown_owner.extend(
            scan.malformed
                .into_iter()
                .filter(|(path, _)| !owned.contains(path)),
        );
        out.malformed_entries.extend(scan.malformed_entries);
        out.digest_owned.extend(scan.digest_owned);
    }
    Ok(out)
}

/// `Err` naming a malformed record of this sandbox.
#[cold]
#[inline(never)]
fn malformed_of_sandbox(bad: &JournalEntry) -> rk_cni::CniError {
    rk_cni::CniError::journal(
        "read CNI journal",
        format!(
            "malformed record of this sandbox on network '{}': state {:?} / result {} contradicts its file suffix",
            bad.network_name,
            bad.state,
            if bad.result.is_some() {
                "present"
            } else {
                "missing"
            }
        ),
    )
}

/// Path function of the journal record kind named by a file suffix.
fn record_path_fn(state: JournalState) -> RecordPathFn {
    match state {
        JournalState::Committed => rk_cni::ResultJournal::committed_path,
        JournalState::Pending => rk_cni::ResultJournal::pending_path,
        JournalState::Deleting => rk_cni::ResultJournal::deleting_path,
    }
}

impl StrictJournal {
    /// The first malformed record of **unknown** owner that may be a record
    /// of sandbox `(container_id, ifname)` — on **any** network, whether or
    /// not this sandbox has valid state there.
    ///
    /// Journal records live at `<prefix>-<sha256(network, container id,
    /// ifname)>.rkcni.<kind>`, and `DEL` / the journal only ever read or
    /// retire a sandbox's records at its own keyed paths, so the file name
    /// is what attributes an unknown-owner record — but only its **digest**
    /// proves anything: the sanitized prefix is never injective (leading
    /// dots stripped — `.net-b` → `net-b` —, characters substituted —
    /// `net/b` → `net_b` —, names truncated to 48 characters), so it never
    /// names the record's network.
    ///
    /// 0. A record whose decoded `(network_name, container_id, ifname)`
    ///    hashes to its file name's digest ([`Self::digest_owned`], e.g.
    ///    `A`'s record copied to `backup-net-a-<A's digest>.rkcni.committed`
    ///    after `A`'s own record was removed) has a digest-verified owner:
    ///    returned iff that owner is this sandbox — never another's.
    /// 1. A file name outside the writer's **exact** key grammar
    ///    ([`rk_cni::parse_journal_key_filename`]: e.g.
    ///    `00-corrupt.rkcni.committed`, or a 55-character
    ///    `backup-<prefix>-<digest>` prefix) is a stray non-journal file:
    ///    never any sandbox's record path ⇒ skipped.
    /// 2. Its digest is this sandbox's key on a candidate network ⇒
    ///    **this sandbox's** ⇒ returned (e.g. `B`'s `.deleting` on `net-b`
    ///    holding garbage next to `B`'s valid `.committed` on `net-a`).
    /// 3. Its digest is the key of another sandbox `A` known to the journal
    ///    (a decodable record names it) on a candidate network ⇒ provably
    ///    `A`'s ⇒ skipped.
    /// 4. Otherwise its owner is unproven — it may be this sandbox's record
    ///    on a network no longer named anywhere (e.g. a previous network
    ///    `net/b`, sanitized to `net_b`) ⇒ returned (**fail closed**).
    ///
    /// Candidate networks: every network named by a decodable journal
    /// record, `default_network`, and the prefix's dot-stripped preimages
    /// ([`rk_cni::journal_prefix_preimages`]: `net-b`, `.net-b`, …).
    fn unknown_owner_of(
        &self,
        j: &rk_cni::ResultJournal,
        container_id: &str,
        ifname: &str,
        default_network: Option<&str>,
    ) -> Option<&(PathBuf, String)> {
        if self.unknown_owner.is_empty() {
            return None;
        }
        let decodable = || {
            self.entries
                .iter()
                .chain(&self.malformed_entries)
                .chain(self.digest_owned.iter().map(|(_, e)| e))
        };
        let mut networks: Vec<&str> = decodable().map(|e| e.network_name.as_str()).collect();
        networks.extend(default_network);
        networks.sort_unstable();
        networks.dedup();
        let mut others: Vec<(&str, &str)> = decodable()
            .filter(|e| e.container_id != container_id || e.ifname != ifname)
            .map(|e| (e.container_id.as_str(), e.ifname.as_str()))
            .collect();
        others.sort_unstable();
        others.dedup();
        self.unknown_owner.iter().find(|(path, _)| {
            // Digest-verified owner: this sandbox's iff it names this one.
            if let Some((_, e)) = self.digest_owned.iter().find(|(p, _)| p == path) {
                return e.container_id == container_id && e.ifname == ifname;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            let Some(key) = rk_cni::parse_journal_key_filename(name) else {
                return false;
            };
            let path_of = record_path_fn(key.state);
            // Only the digest proves ownership: a grammar-valid prefix
            // (e.g. `backup-net-a`) never names the record's network.
            let is_key = |net: &str, cid: &str, ifn: &str| {
                let p = path_of(j, net, cid, ifn);
                p.file_name()
                    .and_then(|n| n.to_str())
                    .and_then(rk_cni::parse_journal_key_filename)
                    .is_some_and(|k| k.digest == key.digest)
            };
            let preimages: Vec<String> = rk_cni::journal_prefix_preimages(key.prefix).collect();
            let candidates = || {
                networks
                    .iter()
                    .copied()
                    .chain(preimages.iter().map(String::as_str))
            };
            if candidates().any(|n| is_key(n, container_id, ifname)) {
                return true;
            }
            // Proven another known sandbox's ⇒ never this one's; otherwise
            // the owner is unproven ⇒ fail closed.
            !candidates().any(|n| others.iter().any(|&(c, i)| is_key(n, c, i)))
        })
    }
}

/// Strict variant of [`sandbox_journal_entries`] for liveness decisions.
///
/// **Every** journal file of every suffix is scanned first
/// ([`rk_cni::ResultJournal::scan_committed`] / `scan_pending` /
/// `scan_deleting`): only records whose content matches their suffix are
/// valid (`.committed` ⇒ `Committed` + result, `.pending` ⇒ `Pending`,
/// `.deleting` ⇒ `Deleting`); undecodable records, symlinks (dangling or
/// not), other non-regular files and suffix/state mismatches are malformed.
///
/// * A malformed record that decodes and belongs to this sandbox (e.g. a
///   `.deleting` file holding `state: committed` + a result): `Err` — it is
///   never adopted as a live attachment, nor taken as "no attachment".
/// * A malformed record that decodes to ANOTHER sandbox (owner known, and
///   stored under its own key's file name) never affects this sandbox: it
///   cannot block this sandbox's adoption, nor its stale-sandbox recovery.
/// * A malformed record of unknown owner that may be this sandbox's on
///   **any** network ([`StrictJournal::unknown_owner_of`]: its file name is
///   this sandbox's `.committed` / `.pending` / `.deleting` key on a
///   candidate network, or cannot be attributed at all — e.g. `B`'s
///   `.deleting` on `net-b` holding garbage while `B` has a valid
///   `.committed` on `net-a`): `Err` — never suppressed by a valid entry of
///   this sandbox on the same or another network.
/// * Every other unknown-owner record is provably another sandbox's (its
///   digest is another known sandbox's key): this sandbox's entries are
///   returned — possibly none, e.g. a detached `B` beside `A`'s malformed
///   `.deleting` — so an unrelated pod's corrupt record never blocks this
///   sandbox's restart adoption, nor reports a detached one as attached.
///   An unattributable record is never "another's": it fails closed above.
///
/// # Errors
/// Journal scan failure (any I/O error other than a missing state
/// directory), a malformed record of this sandbox, or an unknown-owner
/// malformed record that may be this sandbox's (any network, or unproven).
pub fn sandbox_journal_entries_strict(
    cni: &CniRuntime,
    container_id: &str,
    ifname: &str,
) -> core::result::Result<Vec<JournalEntry>, rk_cni::CniError> {
    let scan = scan_journal_strict(cni)?;
    if let Some(bad) = scan.malformed_of(container_id, ifname).next() {
        return Err(malformed_of_sandbox(bad));
    }
    // A malformed record of unknown owner that may be THIS sandbox's — on
    // any network, e.g. `B`'s `.deleting` on `net-b` while `B`'s valid
    // `.committed` is on `net-a` — is an unreadable record of this sandbox:
    // never suppressed by a valid entry.
    let default = cni.discover_default_network().ok().map(|c| c.name);
    if let Some(bad) =
        scan.unknown_owner_of(cni.journal(), container_id, ifname, default.as_deref())
    {
        return Err(unknown_owner_of_sandbox(bad));
    }
    // Every other unknown-owner record is provably another sandbox's (its
    // digest is another known sandbox's key): it never blocks this one,
    // whether or not this sandbox has valid state of its own.
    Ok(scan
        .entries
        .into_iter()
        .filter(|e| e.container_id == container_id && e.ifname == ifname)
        .collect())
}

/// `Err` naming an unknown-owner malformed record that may be this
/// sandbox's ([`StrictJournal::unknown_owner_of`]).
#[cold]
#[inline(never)]
fn unknown_owner_of_sandbox((path, why): &(PathBuf, String)) -> rk_cni::CniError {
    rk_cni::CniError::journal(
        "read CNI journal",
        format!(
            "malformed journal record {} of unknown owner may be this sandbox's: {why}",
            path.display()
        ),
    )
}

/// The attachment `DEL` replays for a **decodable malformed** record `e`
/// of THIS sandbox (e.g. a `.committed` file with only a wrong `state`).
///
/// `DEL` cannot adopt such a record itself (it is corrupt, so `DEL` falls
/// back to the caller's attachment), yet its recorded pod arguments are
/// still this sandbox's: the orphan sweep supplies an attachment with an
/// empty `K8S_POD_NAME` / `K8S_POD_NAMESPACE`, and plugins keying IPAM
/// allocations on them would fail to release the lease. The recorded
/// non-empty `pod_args`, `netns` and `runtime_config` are preferred over the
/// caller's (same precedence as a valid record's replay,
/// [`JournalEntry::merge_with_caller`]); the caller's values only fill
/// fields the record left empty.
///
/// Only ever called with a record of this sandbox: `e` is one of
/// [`StrictJournal::malformed_of`] — same `container_id` and `ifname`,
/// stored under its own key's file name (a record stored under another
/// sandbox's file name has an unknown owner and is never replayed).
fn recorded_attachment(e: &JournalEntry, a: &Attachment) -> Attachment {
    debug_assert!(e.container_id == a.container_id && e.ifname == a.ifname);
    let mut out = a.clone();
    out.pod_args = e.pod_args.merge_with_fallback(&a.pod_args);
    if !e.netns.as_os_str().is_empty() {
        out.netns.clone_from(&e.netns);
    }
    if out.runtime_config == RuntimeConfigInput::default() {
        out.runtime_config.clone_from(&e.runtime_config);
    }
    out
}

/// Outcome of [`del_recorded`].
struct DelRecorded {
    /// Network names released.
    done: Vec<String>,
    /// Whether the strict scan saw a malformed journal record of unknown
    /// owner that may be this sandbox's ([`StrictJournal::unknown_owner_of`]
    /// — e.g. its attachment on another network: the released set may then
    /// be incomplete).
    corrupt_seen: bool,
}

/// Replays `DEL` against every network that still holds journal state for
/// this sandbox (using the **recorded** network config of that entry),
/// except `skip`, and reports whether an unknown-owner malformed record
/// that may be this sandbox's was observed (strict scan; `default` is the
/// current default network name, a candidate for attributing such a
/// record) so the caller never treats a partial release as a complete one.
///
/// A **decodable malformed** record of this sandbox (owner and network
/// known, e.g. a wrong-state `.deleting` on a previous network `A`) is
/// never discarded: its recorded network is targeted too — `DEL` refuses a
/// corrupt `.pending` / `.deleting` intent (leaving it untouched for an
/// operator, so this is `Err`) and releases a corrupt `.committed` — and
/// the journal is re-scanned: `Ok` is never returned while a malformed
/// record of this sandbox remains on disk.
fn del_recorded(
    cni: &CniRuntime,
    a: &Attachment,
    skip: Option<&str>,
    default: Option<&str>,
) -> core::result::Result<DelRecorded, rk_cni::CniError> {
    let scan = scan_journal_strict(cni)?;
    let corrupt_seen = scan
        .unknown_owner_of(cni.journal(), &a.container_id, &a.ifname, default)
        .is_some();
    let mine_malformed: Vec<&JournalEntry> =
        scan.malformed_of(&a.container_id, &a.ifname).collect();
    let mut done: Vec<String> = Vec::new();
    for e in &scan.entries {
        if e.container_id != a.container_id || e.ifname != a.ifname {
            continue;
        }
        if skip == Some(e.network_name.as_str()) || done.contains(&e.network_name) {
            continue;
        }
        cni.del(&e.config_list, a)?;
        done.push(e.network_name.clone());
    }
    for e in &mine_malformed {
        if !done.contains(&e.network_name) {
            cni.del(&e.config_list, &recorded_attachment(e, a))?;
            done.push(e.network_name.clone());
        }
    }
    if !mine_malformed.is_empty() {
        let rescan = scan_journal_strict(cni)?;
        if let Some(bad) = rescan.malformed_of(&a.container_id, &a.ifname).next() {
            return Err(malformed_of_sandbox(bad));
        }
    }
    Ok(DelRecorded { done, corrupt_seen })
}

/// `Err` when the journal still holds a malformed record of unknown owner
/// that may be the sandbox being torn down, on ANY network
/// ([`StrictJournal::unknown_owner_of`]; e.g. its `.committed` file on a
/// previous default network holding another sandbox's record, or garbage):
/// its release cannot be proven.
fn fail_if_unknown_owner_remains(
    cni: &CniRuntime,
    a: &Attachment,
    default: Option<&str>,
) -> core::result::Result<(), rk_cni::CniError> {
    let rescan = scan_journal_strict(cni)?;
    match rescan.unknown_owner_of(cni.journal(), &a.container_id, &a.ifname, default) {
        None => Ok(()),
        Some((path, why)) => Err(rk_cni::CniError::journal(
            "read CNI journal",
            format!(
                "malformed journal record {} of unknown owner remains after DEL: {why}",
                path.display()
            ),
        )),
    }
}

impl PodNetwork for CniNetwork {
    /// `ADD` on the default network — but only after any attachment state
    /// this sandbox still has on **another** network (e.g. a `DEL`
    /// interrupted before the default network changed) was released with a
    /// `DEL` against that recorded network.
    ///
    /// The resulting IPs are published to the status cache ONLY if no
    /// `teardown` of the sandbox is in flight and none started or finished
    /// while `ADD` ran (teardown epoch unchanged): an `ADD` racing a
    /// `teardown` never leaves a stale IP for [`PodNetwork::status`].
    ///
    /// `ADD` never starts while a `teardown` of the same sandbox is in
    /// flight ([`TeardownFence`] — held until the blocking `DEL` actually
    /// finished, even when the `teardown` future was dropped): such an
    /// `ADD` is `Err` (retry), so an abandoned `DEL` can never release the
    /// attachment this `ADD` creates.
    ///
    /// While the [`CniAddGate`] is closed, `ADD` is refused (`Err`, retry)
    /// before any CNI state is touched.
    async fn setup(&self, att: &NetworkAttachment) -> Result<PodIps> {
        if !self.add_admitted() {
            return Err(err(
                ErrorKind::Network,
                "CNI ADD withheld: the node's pod-CIDR ownership is not confirmed yet (retry)",
            ));
        }
        let epoch_before = {
            let c = self.lock_cache();
            if c.in_teardown.contains_key(&att.pod_uid) {
                return Err(err(
                    ErrorKind::Network,
                    "CNI ADD: a teardown of this sandbox is in progress (retry)",
                ));
            }
            c.teardown_epoch
        };
        let cni = Arc::clone(&self.cni);
        let a = self.attachment(att);
        let res = tokio::task::spawn_blocking(move || {
            let cfg = cni
                .discover_default_network()
                .map_err(|e| cni_err("ADD", &e))?;
            del_recorded(&cni, &a, Some(&cfg.name), Some(&cfg.name))
                .map_err(|e| cni_err("DEL (stale attachment on a previous network)", &e))?;
            cni.add(&cfg, &a).map_err(|e| cni_err("ADD", &e))
        })
        .await
        .map_err(|e| join_err(&e))??;
        let ips = cni_result_ips(&res);
        let _published = self
            .lock_cache()
            .publish_setup(&att.pod_uid, epoch_before, &ips);
        Ok(ips)
    }

    /// `DEL` of every network with recorded state for the sandbox (by
    /// sandbox identity, across default-network changes).
    ///
    /// The cached pod IPs are forgotten **before** `DEL` runs and again when
    /// it finishes, and the sandbox is fenced for the whole `DEL`
    /// ([`TeardownFence`]): a concurrent [`PodNetwork::status`] that read the
    /// committed record before the deleting intent was written can never
    /// re-cache that IP, so a `DEL` that fails midway leaves only its
    /// deleting intent — never a cached live IP. The fence is owned by the
    /// blocking `DEL` job itself, so dropping the `teardown` future while
    /// `DEL` is still running keeps the sandbox fenced until `DEL` actually
    /// finishes (and evicts the IP cache only then).
    ///
    /// A decodable malformed record of THIS sandbox is never discarded: its
    /// recorded network is targeted too (`DEL` refuses a corrupt
    /// `.pending` / `.deleting` intent ⇒ `Err`), and the teardown is never
    /// `Ok` while such a record remains ([`del_recorded`]).
    ///
    /// When the journal recorded one or more attachments for the sandbox, all
    /// of them were released, AND the strict scan saw no malformed journal
    /// record of unknown owner that may be this sandbox's
    /// ([`StrictJournal::unknown_owner_of`]), the teardown is complete: the current
    /// default network configuration is never consulted (a corrupt current
    /// conflist cannot wedge a pod whose recorded attachment was released).
    ///
    /// With no journal state — or when a malformed journal record of unknown
    /// owner may be this sandbox's (e.g. its undecodable committed record on
    /// network B next to a readable one on A) —
    /// the current default network is also released (unless already
    /// released above), discovered **fail-closed**
    /// ([`CniRuntime::discover_default_network_strict`]): if the first
    /// config file cannot be inspected, read or parsed (including a
    /// dangling symlink or a file vanishing mid-scan), the teardown is `Err`
    /// (never a `DEL` against a later, valid file while the first one's IPAM
    /// allocation leaks) — only [`rk_cni::CniErrorKind::NoNetworkConfigured`]
    /// is a no-op. When such an unknown-owner malformed record was seen, the
    /// journal is re-scanned after every `DEL`: the teardown is `Err` while
    /// ANY unknown-owner record that may be this sandbox's remains on disk
    /// (e.g. on a previous default network). On `Err` the caller must keep
    /// the sandbox and retry.
    async fn teardown(&self, att: &NetworkAttachment) -> Result<()> {
        self.teardown_inner(att, None).await
    }

    /// [`PodNetwork::teardown`] with `hold` moved into the blocking `DEL`
    /// job next to the fence: both are released only once `DEL` actually
    /// finished, even if this future is dropped while it is queued or
    /// running.
    async fn teardown_held(&self, att: &NetworkAttachment, hold: TeardownHold) -> Result<()> {
        self.teardown_inner(att, Some(hold)).await
    }

    /// The committed IPs of the sandbox, or `Ok(None)` when it has none —
    /// including whenever a `DEL` is in progress or was interrupted
    /// (`PendingDel` / deleting intent on **any** network): a half-torn-down
    /// attachment is never reported live, so a restarted kubelet tears it
    /// down (replaying the `DEL` on the recorded network) and re-`ADD`s
    /// instead of adopting a stale IP.
    ///
    /// The journal is read strictly on **every** call
    /// ([`sandbox_journal_entries_strict`]) — the in-memory IP cache is
    /// never trusted on its own: a record of this sandbox that was moved,
    /// removed or became malformed after the IP was cached (e.g. its
    /// `.committed` file renamed to `.deleting`) is observed immediately,
    /// and the cached IP is evicted.
    ///
    /// `Err` = inconclusive (the caller must not treat it as "no network"):
    /// the journal could not be read, a record of this sandbox is malformed,
    /// a malformed record of unknown owner may be this sandbox's on **any**
    /// network (even one where it has no valid record — a valid `.committed`
    /// on another network never hides it), or a `teardown` of this sandbox
    /// overlapped the journal read. Only an observation made with no
    /// overlapping teardown is cached.
    async fn status(&self, pod_uid: &str) -> Result<Option<PodIps>> {
        self.status_inner(pod_uid).await
    }

    /// `true` while the sandbox may hold attachment state: a cached IP, a
    /// valid or decodable malformed journal record of it on **any**
    /// network, or ANY malformed journal record of unknown owner (it may be
    /// this sandbox's). `Ok(false)` only when the journal proves the
    /// sandbox detached: a malformed record whose owner is known to be
    /// another sandbox never counts.
    ///
    /// Reporting an unknown-owner record as attached never skips a `DEL`:
    /// the caller runs [`PodNetwork::teardown`], which releases the default
    /// network and re-scans — `Ok` once no unknown-owner record that may be
    /// this sandbox's remains (e.g. `DEL` on the default network retired
    /// its corrupt `.committed`), `Err` (retry, pod termination never
    /// completes) while one remains, e.g. on a previous default network.
    async fn attached(&self, pod_uid: &str) -> Result<bool> {
        self.attached_inner(pod_uid).await
    }

    /// `false` while the [`CniAddGate`] is closed, else whether a default
    /// network is configured.
    async fn ready(&self) -> bool {
        if !self.add_admitted() {
            return false;
        }
        let cni = Arc::clone(&self.cni);
        tokio::task::spawn_blocking(move || cni.discover_default_network().is_ok())
            .await
            .unwrap_or(false)
    }

    fn ready_epoch(&self) -> u64 {
        self.add_gate.as_ref().map_or(0, CniAddGate::epoch)
    }

    async fn wait_ready_changed(&self, seen: u64) {
        if let Some(gate) = &self.add_gate {
            gate.wait_changed(seen).await;
        } else {
            core::future::pending::<()>().await;
        }
    }
}

impl CniNetwork {
    async fn teardown_inner(
        &self,
        att: &NetworkAttachment,
        hold: Option<TeardownHold>,
    ) -> Result<()> {
        let fence = TeardownFence::enter(&self.cache, &att.pod_uid);
        let cni = Arc::clone(&self.cni);
        let a = self.attachment(att);
        let res = tokio::task::spawn_blocking(move || {
            // Held until `DEL` finishes, even if `teardown` is cancelled.
            let _fence = fence;
            let _hold = hold;
            let default = cni.discover_default_network().ok().map(|c| c.name);
            let DelRecorded { done, corrupt_seen } =
                del_recorded(&cni, &a, None, default.as_deref())?;
            if !done.is_empty() && !corrupt_seen {
                return Ok(());
            }
            match cni.discover_default_network_strict() {
                Ok(cfg) if done.contains(&cfg.name) => {}
                Ok(cfg) => cni.del(&cfg, &a)?,
                // No network configured at all: no attachment state left.
                Err(e) if no_network_configured(&e) => {}
                Err(e) => return Err(e),
            }
            if corrupt_seen {
                // An unknown-owner corrupt record that survived every `DEL`
                // may be this sandbox's attachment on a network that is no
                // longer the default: never report the teardown complete.
                fail_if_unknown_owner_remains(&cni, &a, default.as_deref())?;
            }
            Ok::<(), rk_cni::CniError>(())
        })
        .await;
        res.map_err(|e| join_err(&e))?
            .map_err(|e| cni_err("DEL", &e))?;
        Ok(())
    }

    async fn status_inner(&self, pod_uid: &str) -> Result<Option<PodIps>> {
        let Ok((read, epoch_before)) = StatusRead::begin(&self.cache, pod_uid) else {
            return Err(err(
                ErrorKind::Network,
                "CNI status: a teardown of this sandbox is in progress (retry)",
            ));
        };
        // Kubelet restart: recover the committed ADD result from the journal
        // (the sandbox may be attached to a network that is no longer the
        // default one).
        let cni = Arc::clone(&self.cni);
        let cid = derive_sandbox_container_id(pod_uid, 0);
        let ifname = self.ifname.clone();
        let entry = tokio::task::spawn_blocking(move || {
            let entries = sandbox_journal_entries_strict(&cni, &cid, &ifname)?;
            if entries.iter().any(|e| e.state == JournalState::Deleting) {
                return Ok(None);
            }
            // Prefer the committed result on the current default network;
            // the sandbox may still be attached to a previous default one.
            let committed: Vec<JournalEntry> = entries
                .into_iter()
                .filter(|e| e.state == JournalState::Committed)
                .collect();
            let default = cni.discover_default_network().ok().map(|c| c.name);
            let pick = default
                .and_then(|n| committed.iter().position(|e| e.network_name == n))
                .unwrap_or(0);
            Ok::<_, rk_cni::CniError>(committed.into_iter().nth(pick))
        })
        .await
        .map_err(|e| join_err(&e))
        .and_then(|r| r.map_err(|e| cni_err("journal", &e)));
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                // Inconclusive: a previously cached IP is no longer trusted.
                self.lock_cache().ips.remove(pod_uid);
                return Err(e);
            }
        };
        let ips = entry.and_then(|e| e.result).map(|r| cni_result_ips(&r));
        if !read.finish(pod_uid, epoch_before, ips.as_ref()) {
            // A teardown of this sandbox overlapped the journal read: what
            // was read may be the record its `DEL` is releasing. Never
            // cached, never reported live.
            return Err(err(
                ErrorKind::Network,
                "CNI status: a teardown overlapped the journal read (retry)",
            ));
        }
        Ok(ips)
    }

    async fn attached_inner(&self, pod_uid: &str) -> Result<bool> {
        if self.lock_cache().ips.contains_key(pod_uid) {
            return Ok(true);
        }
        // Committed *and* unfinished (pending ADD / interrupted DEL) entries
        // on **any** network: a failed DEL that already dropped the committed
        // record still leaves its deleting intent, and a default-network
        // change never hides a previous attachment, so teardown is always
        // retried against the recorded network. A malformed record that
        // decodes to this sandbox (e.g. a `.deleting` file with the wrong
        // state) is attachment state too — never "detached" — and so is any
        // malformed record of unknown owner that may be this sandbox's
        // ([`StrictJournal::unknown_owner_of`]: e.g. its `.committed` whose
        // `config_list.name` contradicts its network), so "detached" cannot
        // be proven and teardown must run. A record provably another
        // sandbox's never makes this one attached.
        let cni = Arc::clone(&self.cni);
        let cid = derive_sandbox_container_id(pod_uid, 0);
        let ifname = self.ifname.clone();
        tokio::task::spawn_blocking(move || {
            let scan = scan_journal_strict(&cni)?;
            let default = cni.discover_default_network().ok().map(|c| c.name);
            Ok::<bool, rk_cni::CniError>(
                scan.unknown_owner_of(cni.journal(), &cid, &ifname, default.as_deref())
                    .is_some()
                    || scan
                        .entries
                        .iter()
                        .chain(&scan.malformed_entries)
                        .any(|e| e.container_id == cid && e.ifname == ifname),
            )
        })
        .await
        .map_err(|e| join_err(&e))?
        .map_err(|e| cni_err("journal", &e))
    }
}

/// Name of the credential-provenance journal inside the image store root.
pub const PULL_RECORDS_FILE: &str = "kubelet-pull-records";

/// `rustkube-oci` image service (streaming pull, singleflight, content store)
/// with persisted credential provenance (upstream `image_manager.go`
/// `EnsureImageExists` pull records): an image pulled with pod
/// `imagePullSecrets` is only reusable by pods presenting the same registry
/// credential, and locally cached images are rediscovered from the on-disk
/// store after a kubelet restart.
///
/// Provenance fails closed: an on-disk image without a record — or every
/// image, when the journal is unreadable or corrupt — is
/// [`ImageAccess::Unknown`] and never served from the cache without a pull.
pub struct OciImageService {
    puller: ImagePuller,
    store_root: PathBuf,
    pulled: Mutex<HashMap<String, ImageRef>>,
    journal: Arc<PullJournal>,
    /// Node registry credentials read at every pull ([`Self::with_kubelet_root`]).
    node_auth_file: Option<PathBuf>,
    /// The store belongs to another process ([`Self::sharing_store`]).
    shared_store: bool,
}

/// Repository of a canonical image reference, without tag and digest.
fn reference_repo(reference: &str) -> &str {
    let repo = reference.split_once('@').map_or(reference, |(r, _)| r);
    repo.rsplit_once(':')
        .filter(|(_, tag)| !tag.contains('/'))
        .map_or(repo, |(r, _)| r)
}

impl core::fmt::Debug for OciImageService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OciImageService")
            .field("store_root", &self.store_root)
            .finish_non_exhaustive()
    }
}

fn oci_err(op: &str, e: &rustkube_oci::Error) -> crate::error::Error {
    err(ErrorKind::Image, format!("{op}: {e}"))
}

/// Converts a pulled image into the kubelet's [`ImageRef`] (access defaults
/// to [`ImageAccess::Unknown`]; the service overlays its pull records).
#[must_use]
pub fn image_ref_from_pulled(p: &PulledImage) -> ImageRef {
    let cfg = p.config.config.clone().unwrap_or_default();
    let reference = p.reference.to_string();
    let repo = reference_repo(&reference);
    ImageRef {
        image: reference.clone(),
        image_id: format!("{repo}@{}", p.manifest_digest),
        entrypoint: cfg.entrypoint.unwrap_or_default(),
        cmd: cfg.cmd.unwrap_or_default(),
        env: cfg.env.unwrap_or_default(),
        working_dir: cfg.working_dir.unwrap_or_default(),
        user: cfg.user.unwrap_or_default(),
        stop_signal: cfg
            .stop_signal
            .as_deref()
            .and_then(crate::lifecycle::parse_stop_signal),
        layers: p.overlay_lower_dirs(),
        access: ImageAccess::Unknown,
    }
}

/// Schema version of the pull-record journal written by this kubelet.
///
/// * `v1` (no header): recorded the pod's *configured* Secret (or `Public`
///   whenever the pod had none) instead of the credential that actually
///   authenticated the pull, so a node-credential pull could be recorded as
///   `Public` and a merged multi-credential record cannot prove which single
///   credential authenticated. Every `v1` record is ignored (fail closed:
///   [`ImageAccess::Unknown`] until a fresh, authenticated pull).
/// * `v2` (header `version: 2`, written by R4/R5): source-tagged identities
///   observed on the wire, **but** an R4 kubelet credited only the manifest
///   request, so an image with an anonymous manifest and credential-protected
///   blobs could be journaled `Public`, and an R5 kubelet skipped re-checking
///   cached blobs for a credentialed manifest pull. Every `v2` record is
///   ignored too (fail closed: each pre-R6 grant needs a fresh verified pull).
/// * `v3`: first line [`PULL_RECORDS_HEADER`]; every credential identity is
///   source-tagged ([`NODE_CRED_PREFIX`] / [`POD_CRED_PREFIX`]) and is the
///   aggregate outcome observed on the wire for the manifest(s) **and every
///   config/layer blob**, cached blobs included ([`PullAuthOutcome`]).
pub const PULL_RECORDS_VERSION: u32 = 3;
/// First line of a `v3` pull-record journal.
pub const PULL_RECORDS_HEADER: &str = "version: 3";
/// Identity prefix of a node-wide registry credential.
pub const NODE_CRED_PREFIX: &str = "node:";
/// Identity prefix of a pod `imagePullSecrets` credential.
pub const POD_CRED_PREFIX: &str = "pod:";

const _: () = assert!(PULL_RECORDS_VERSION == 3);

fn valid_cred_id(id: &str) -> bool {
    [NODE_CRED_PREFIX, POD_CRED_PREFIX]
        .iter()
        .any(|p| id.strip_prefix(p).is_some_and(|rest| !rest.is_empty()))
}

/// Credential identities an observed pull outcome credits (empty =
/// anonymous). Exactly the one credential the registry accepted.
#[must_use]
pub fn outcome_credential_ids(outcome: &PullAuthOutcome) -> Vec<String> {
    match outcome {
        PullAuthOutcome::Anonymous => Vec::new(),
        PullAuthOutcome::NodeAuth(fp) => vec![format!("{NODE_CRED_PREFIX}{fp}")],
        PullAuthOutcome::PodSecret(fp) => vec![format!("{POD_CRED_PREFIX}{fp}")],
    }
}

/// Parses the pull-record journal: header [`PULL_RECORDS_HEADER`], then
/// `<imageID>\t-` = public, `<imageID>\t<id>,<id>` = credential-bound
/// (later lines win).
///
/// * `None` when any line is malformed: a corrupt journal is never
///   partially trusted (the caller treats every image as
///   [`ImageAccess::Unknown`]).
/// * A legacy unversioned (`v1`) or `v2` journal yields **no** records (see
///   [`PULL_RECORDS_VERSION`]): its records cannot prove which credential
///   authenticated every blob of the pull.
#[must_use]
pub fn parse_pull_records(text: &str) -> Option<HashMap<String, ImageAccess>> {
    let mut out = HashMap::new();
    let mut lines = text.lines().filter(|l| !l.is_empty());
    if lines.next() != Some(PULL_RECORDS_HEADER) {
        // Empty, legacy (`v1` unversioned, `v2`) or unknown-version
        // journal: no record is trusted.
        return Some(out);
    }
    for line in lines {
        let (id, creds) = line.split_once('\t')?;
        if id.is_empty() || creds.is_empty() || creds.contains('\t') {
            return None;
        }
        let access = if creds == "-" {
            ImageAccess::Public
        } else {
            let ids: Vec<String> = creds.split(',').map(str::to_owned).collect();
            if !ids.iter().all(|i| valid_cred_id(i)) {
                return None;
            }
            ImageAccess::Credentials(ids)
        };
        out.insert(id.to_owned(), access);
    }
    Some(out)
}

/// Serialises pull records ([`PULL_RECORDS_HEADER`], then sorted, one line
/// per image; [`ImageAccess::Unknown`] entries carry no provenance and are
/// omitted).
#[must_use]
pub fn render_pull_records(records: &HashMap<String, ImageAccess>) -> String {
    let mut ids: Vec<&String> = records.keys().collect();
    ids.sort();
    let mut out = String::from(PULL_RECORDS_HEADER);
    out.push('\n');
    for id in ids {
        let creds = match records.get(id) {
            Some(ImageAccess::Credentials(c)) if !c.is_empty() => c.join(","),
            Some(ImageAccess::Public) => "-".to_owned(),
            _ => continue,
        };
        out.push_str(id);
        out.push('\t');
        out.push_str(&creds);
        out.push('\n');
    }
    out
}

/// Merges a successful pull into the record of `image_id`: an anonymous pull
/// makes the image public; a credentialed pull adds the credential ids.
#[must_use]
pub fn merge_access(prev: Option<&ImageAccess>, used: &[String]) -> ImageAccess {
    if used.is_empty() {
        return ImageAccess::Public;
    }
    let mut ids = match prev {
        Some(ImageAccess::Credentials(c)) => c.clone(),
        _ => Vec::new(),
    };
    for u in used {
        if !ids.contains(u) {
            ids.push(u.clone());
        }
    }
    ImageAccess::Credentials(ids)
}

/// Durable credential-provenance journal ([`PULL_RECORDS_FILE`]).
///
/// Writes are serialised by `persist` (merge + render + write + rename all
/// happen under it, so the last rename always carries every merged record);
/// each write goes to a unique temp file which is `fsync`ed before the
/// atomic rename, followed by an `fsync` of the store directory. The
/// in-memory grant is published **only after** that durable write
/// succeeded: a failed write (`ENOSPC`, I/O error) never makes an
/// unpersisted grant visible to [`Self::access_of`].
#[derive(Debug)]
pub struct PullJournal {
    root: PathBuf,
    records: Mutex<HashMap<String, ImageAccess>>,
    persist: Mutex<()>,
    seq: AtomicU64,
}

impl PullJournal {
    /// Loads the journal under `root`. A missing journal is empty; an
    /// unreadable, corrupt or legacy (`v1` / `v2`) one is discarded (fail closed:
    /// every on-disk image is [`ImageAccess::Unknown`] until pulled again).
    #[must_use]
    pub fn load(root: PathBuf) -> Self {
        let records = match std::fs::read_to_string(root.join(PULL_RECORDS_FILE)) {
            Ok(text) => parse_pull_records(&text).unwrap_or_default(),
            Err(_) => HashMap::new(),
        };
        Self {
            root,
            records: Mutex::new(records),
            persist: Mutex::new(()),
            seq: AtomicU64::new(0),
        }
    }

    /// Provenance of `image_id` ([`ImageAccess::Unknown`] without a record).
    #[must_use]
    pub fn access_of(&self, image_id: &str) -> ImageAccess {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(image_id)
            .cloned()
            .unwrap_or(ImageAccess::Unknown)
    }

    /// Records the provenance of a pull and persists the journal durably;
    /// the in-memory record is only updated once the write succeeded.
    ///
    /// # Errors
    /// [`ErrorKind::Image`] when the journal cannot be written (the
    /// previous in-memory provenance is left untouched).
    pub fn record(&self, image_id: &str, used: &[String]) -> Result<ImageAccess> {
        if let Some(bad) = used.iter().find(|u| !valid_cred_id(u)) {
            return Err(err(
                ErrorKind::Image,
                format!("persist pull records: untagged credential identity {bad:?}"),
            ));
        }
        let tmp = self.root.join(format!(
            "{PULL_RECORDS_FILE}.tmp.{}.{}",
            std::process::id(),
            self.seq.fetch_add(1, Ordering::Relaxed)
        ));
        let dst = self.root.join(PULL_RECORDS_FILE);
        let guard = self.persist.lock().unwrap_or_else(PoisonError::into_inner);
        // Prepare the next state on a copy; `persist` serialises writers, so
        // nobody else mutates `records` until we publish below.
        let (text, access) = {
            let g = self.records.lock().unwrap_or_else(PoisonError::into_inner);
            let next = merge_access(g.get(image_id), used);
            let mut staged = g.clone();
            drop(g);
            staged.insert(image_id.to_owned(), next.clone());
            (render_pull_records(&staged), next)
        };
        let written = write_durably(&tmp, &dst, &self.root, text.as_bytes());
        if written.is_ok() {
            // Durable: publish the grant.
            self.records
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(image_id.to_owned(), access.clone());
        }
        drop(guard);
        if written.is_err() {
            let _cleanup = std::fs::remove_file(&tmp).is_err();
        }
        written.map_err(|e| err(ErrorKind::Image, format!("persist pull records: {e}")))?;
        Ok(access)
    }
}

/// `tmp` ← `bytes` (fsync) → rename onto `dst` → fsync `dir`.
fn write_durably(
    tmp: &std::path::Path,
    dst: &std::path::Path,
    dir: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, dst)?;
    std::fs::File::open(dir)?.sync_all()
}

impl OciImageService {
    /// Opens the content store at `store_root` with registry `config`
    /// (node-wide credentials only).
    ///
    /// The puller built here is **shared by every pod**: pod
    /// `imagePullSecrets` are only ever layered onto a dedicated per-pull
    /// client ([`ImageService::pull_image`]). A `config` carrying
    /// [`RegistryConfig::pod_auth`] is rejected, so a pod credential can
    /// never be retained by the shared client and silently authenticate
    /// later pulls of pods that do not hold it.
    ///
    /// # Errors
    /// Non-empty `config.pod_auth`; store / client construction failure.
    pub fn new(store_root: impl Into<PathBuf>, config: RegistryConfig) -> Result<Self> {
        if !config.pod_auth.is_empty() {
            return Err(err(
                ErrorKind::Invalid,
                "OciImageService: RegistryConfig.pod_auth must be empty (pod imagePullSecrets are per pull, never stored in the shared registry client)",
            ));
        }
        let store_root = store_root.into();
        let store = ImageStore::open(store_root.clone()).map_err(|e| oci_err("open store", &e))?;
        let client = RegistryClient::new(config).map_err(|e| oci_err("registry client", &e))?;
        Ok(Self {
            puller: ImagePuller::new(client, store),
            journal: Arc::new(PullJournal::load(store_root.clone())),
            store_root,
            pulled: Mutex::new(HashMap::new()),
            node_auth_file: None,
            shared_store: false,
        })
    }

    /// Configures [`UnpackOptions`] for every layer unpack (including per-pod
    /// authenticated pulls).
    #[must_use]
    pub fn with_unpack_options(mut self, options: UnpackOptions) -> Self {
        self.puller = self.puller.with_unpack_options(options);
        self
    }

    /// Configures maximum concurrent OCI layer downloads/unpacks shared across
    /// all pulls on this node (clamped to `1..=16`).
    #[must_use]
    pub fn with_max_concurrent_layers(mut self, concurrency: usize) -> Self {
        self.puller = self.puller.with_max_concurrent_layers(concurrency);
        self
    }

    /// The provenance journal.
    #[must_use]
    pub fn journal(&self) -> &Arc<PullJournal> {
        &self.journal
    }
}

/// Pod `imagePullSecrets` merged in order (a later Secret overrides an
/// earlier one for the same registry scope, exactly like the puller).
/// Unparsable payloads are skipped.
#[must_use]
pub fn merged_pull_auth(pull_secrets: &[Vec<u8>]) -> AuthStore {
    let mut auth = AuthStore::new();
    for s in pull_secrets {
        if let Ok(one) = AuthStore::from_image_pull_secret_json(s) {
            auth.merge(one);
        }
    }
    auth
}

/// Source-tagged identity of the **one** credential the registry client
/// would present for `image` given the node-wide credentials `node_auth`
/// and the pod's `pull_secrets` (most specific scope across both; a pod
/// Secret wins an exact tie — [`RegistryConfig::select_credentials`]).
/// Overridden, shadowed or non-matching Secrets are never credited. Empty =
/// anonymous.
#[must_use]
pub fn oci_credential_ids(
    node_auth: &AuthStore,
    image: &str,
    pull_secrets: &[Vec<u8>],
) -> Vec<String> {
    let Ok(reference) = ImageReference::parse(image) else {
        return Vec::new();
    };
    let cfg = RegistryConfig {
        auth: node_auth.clone(),
        pod_auth: merged_pull_auth(pull_secrets),
        ..RegistryConfig::default()
    };
    let selected = cfg.select_credentials(reference.registry(), reference.repository());
    outcome_credential_ids(&PullAuthOutcome::from_selected(selected))
}

/// The credential a pull of `image` presents (the same selection as
/// [`oci_credential_ids`]: most specific scope across the node credentials
/// `node_auth` and the pod's `pull_secrets`, a pod Secret winning an exact
/// tie), as a CRI-style [`RegistryAuth`]. `None` = anonymous.
///
/// `server_address` is an `https://` URL whose authority is exactly the
/// selected registry's canonical `host[:port]` (e.g.
/// `https://registry-1.docker.io`, `https://ghcr.io`,
/// `https://registry.local:5000`). Containerd's `ParseAuth` runs Go's
/// `url.Parse` on it and only presents the credential when `u.Host`
/// equals the host it is contacting — never to a mirror or any other
/// registry its resolver contacts. A bare authority would parse to an
/// empty `u.Host` and the credential would reach nobody. Only `u.Host` is
/// compared, so the scheme does not select the transport.
#[must_use]
pub fn oci_registry_auth(
    node_auth: &AuthStore,
    image: &str,
    pull_secrets: &[Vec<u8>],
) -> Option<RegistryAuth> {
    let reference = ImageReference::parse(image).ok()?;
    let cfg = RegistryConfig {
        auth: node_auth.clone(),
        pod_auth: merged_pull_auth(pull_secrets),
        ..RegistryConfig::default()
    };
    let (creds, _source) = cfg.select_credentials(reference.registry(), reference.repository())?;
    Some(RegistryAuth {
        username: creds.username.clone(),
        password: creds.password.clone(),
        auth: String::new(),
        server_address: format!("https://{}", reference.registry()),
        identity_token: creds.identity_token.clone().unwrap_or_default(),
        registry_token: String::new(),
    })
}

/// Extracts a JSON string value for `"key": "value"` in a flat/pretty manifest record.
fn extract_json_string(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let after_key = text.split_once(&needle)?.1;
    let after_colon = after_key.trim_start().strip_prefix(':')?;
    let rest = after_colon.trim_start().strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

/// Collects every `sha256:<64 hex>` hex digest appearing in `text`.
fn collect_sha256_hex(text: &str, out: &mut std::collections::HashSet<String>) {
    let mut rest = text;
    while let Some((_, after)) = rest.split_once("sha256:") {
        if let Some(hex) = after.get(..64) {
            if hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.insert(hex.to_ascii_lowercase());
            }
        }
        rest = after;
    }
}

fn image_ref_matches_in_use(
    reference: &str,
    manifest_digest: Option<&str>,
    in_use_raw: &std::collections::HashSet<String>,
    in_use_canonical: &std::collections::HashSet<String>,
) -> bool {
    if in_use_raw.contains(reference) || in_use_canonical.contains(reference) {
        return true;
    }
    if let Ok(parsed) = ImageReference::parse(reference) {
        if in_use_canonical.contains(&parsed.canonical()) {
            return true;
        }
    }
    if let Some(digest) = manifest_digest {
        if in_use_raw.iter().any(|u| u.ends_with(digest)) {
            return true;
        }
    }
    false
}

fn reclaim_oci_store_unused(
    store_root: &std::path::Path,
    in_use: &std::collections::HashSet<String>,
    only: Option<&std::collections::HashSet<String>>,
) -> Result<(usize, Vec<String>)> {
    use std::collections::HashSet;
    let in_use_canonical: HashSet<String> = in_use
        .iter()
        .filter_map(|r| ImageReference::parse(r).ok().map(|p| p.canonical()))
        .collect();
    let manifests_dir = store_root.join("manifests");
    if !manifests_dir.exists() {
        return Ok((0, Vec::new()));
    }
    // Acquire the store-wide GC coordination lock and scan live in-flight pull
    // pins BEFORE scanning `manifests/*.json`: any layer/blob pinned by a
    // concurrent pull (even one reusing a layer from a retiring image whose
    // manifest we are about to remove) is added to `referenced_hex` and can
    // never be unlinked before that pull publishes its manifest.
    let store = ImageStore::open(store_root).map_err(|e| oci_err("open store for gc", &e))?;
    let gc_lock = store
        .acquire_gc_lock()
        .map_err(|e| oci_err("acquire gc lock", &e))?;
    let mut referenced_hex: HashSet<String> = HashSet::new();
    let mut any_unparseable = false;
    match gc_lock.collect_pinned_hex() {
        Ok(pinned) => referenced_hex.extend(pinned),
        Err(_) => any_unparseable = true,
    }
    // Every `sha256:<hex>` named by a GC root is pinned directly: the
    // persisted image-volume records name each lower layer of a mounted
    // overlay, which must survive even after its manifest is retired.
    for root in in_use {
        collect_sha256_hex(root, &mut referenced_hex);
    }
    let entries = match std::fs::read_dir(&manifests_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, Vec::new())),
        Err(e) => return Err(err(ErrorKind::Image, format!("read manifests dir: {e}"))),
    };
    let mut candidate_hex: HashSet<String> = HashSet::new();
    let mut removed_refs: Vec<String> = Vec::new();
    for ent in entries {
        let Ok(ent) = ent else {
            any_unparseable = true;
            continue;
        };
        let path = ent.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            any_unparseable = true;
            continue;
        };
        let Some(reference) = extract_json_string(&text, "reference") else {
            any_unparseable = true;
            continue;
        };
        let manifest_digest = extract_json_string(&text, "manifest_digest");
        if only.is_some_and(|only| !only.contains(&reference))
            || image_ref_matches_in_use(
                &reference,
                manifest_digest.as_deref(),
                in_use,
                &in_use_canonical,
            )
        {
            collect_sha256_hex(&text, &mut referenced_hex);
        } else if std::fs::remove_file(&path).is_ok() {
            collect_sha256_hex(&text, &mut candidate_hex);
            removed_refs.push(reference);
        }
    }
    // Only sweep digests that belonged to a manifest we just removed (and are
    // not referenced by any kept manifest), and only when every manifest was
    // readable — so a concurrent in-flight pull whose manifest is not written
    // yet can never lose its newly downloaded blobs or unpacked layers.
    if !any_unparseable && !candidate_hex.is_empty() {
        let to_delete: HashSet<String> =
            candidate_hex.difference(&referenced_hex).cloned().collect();
        let sweep_dir = |rel: &str, is_dir: bool| {
            let dir = store_root.join(rel);
            for hex in &to_delete {
                let p = dir.join(hex);
                let _rm = if is_dir {
                    std::fs::remove_dir_all(&p).is_err()
                } else {
                    std::fs::remove_file(&p).is_err()
                };
            }
        };
        sweep_dir("layers/sha256", true);
        sweep_dir("blobs/sha256", false);
        sweep_dir("blob_diff_links/sha256", false);
    }
    Ok((removed_refs.len(), removed_refs))
}

impl ImageService for OciImageService {
    async fn image_status(&self, image: &str) -> Result<Option<ImageRef>> {
        if let Some(r) = self.cached(image) {
            return Ok(Some(r));
        }
        // Not pulled by this process: the on-disk store survives restarts.
        let Ok(reference) = ImageReference::parse(image) else {
            return Ok(None);
        };
        let root = self.store_root.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            let store = ImageStore::open(root)?;
            store.load_image(&reference, &Platform::host_linux())
        })
        .await
        .map_err(|e| err(ErrorKind::Image, format!("image store task: {e}")))?
        .map_err(|e| oci_err("load image", &e))?;
        let Some(pulled) = loaded else {
            return Ok(None);
        };
        let mut r = image_ref_from_pulled(&pulled);
        // No record (or a corrupt journal) ⇒ `Unknown`: never served to a
        // pod without a fresh, authenticated pull.
        r.access = self.journal.access_of(&r.image_id);
        self.remember(image, &r);
        Ok(Some(r))
    }

    async fn pull_image(&self, image: &str, pull_secrets: &[Vec<u8>]) -> Result<ImageRef> {
        // Unchanged credentials keep the shared puller (and its singleflight).
        let on_disk = match self.node_auth() {
            std::borrow::Cow::Owned(auth) => Some(self.puller.with_node_auth(auth)),
            std::borrow::Cow::Borrowed(_) => None,
        };
        let puller = on_disk.as_ref().unwrap_or(&self.puller);
        let (pulled, outcome) = if pull_secrets.is_empty() {
            puller
                .pull_with_auth_outcome(image)
                .await
                .map_err(|e| oci_err("pull", &e))?
        } else {
            // Per-pod credentials: a dedicated client over the shared content
            // store, with the pod Secrets layered over (not merged into) the
            // node credentials so the client reports which one authenticated.
            let mut auth = AuthStore::new();
            for s in pull_secrets {
                let one = AuthStore::from_image_pull_secret_json(s)
                    .map_err(|e| oci_err("imagePullSecrets", &e))?;
                auth.merge(one);
            }
            let puller = puller.with_pod_auth(auth);
            Box::pin(puller.pull_with_auth_outcome(image))
                .await
                .map_err(|e| oci_err("pull", &e))?
        };
        // Exactly the credential the registry accepted (observed on the
        // wire by `rustkube-oci`), never recomputed from the pod's Secrets:
        // a more specific node credential is credited as node auth, and an
        // anonymous pull never credits an unused Secret.
        let used = outcome_credential_ids(&outcome);
        let mut r = image_ref_from_pulled(&pulled);
        if self.shared_store {
            return Ok(r);
        }
        let journal = Arc::clone(&self.journal);
        let image_id = r.image_id.clone();
        r.access = tokio::task::spawn_blocking(move || journal.record(&image_id, &used))
            .await
            .map_err(|e| err(ErrorKind::Image, format!("pull record task: {e}")))??;
        self.remember(image, &r);
        Ok(r)
    }

    fn credential_ids(&self, image: &str, pull_secrets: &[Vec<u8>]) -> Vec<String> {
        oci_credential_ids(&self.node_auth(), image, pull_secrets)
    }

    fn registry_auth(&self, image: &str, pull_secrets: &[Vec<u8>]) -> Option<RegistryAuth> {
        oci_registry_auth(&self.node_auth(), image, pull_secrets)
    }

    async fn reclaim_unused(&self, in_use: &std::collections::HashSet<String>) -> Result<usize> {
        self.reclaim(in_use, None).await
    }

    async fn reclaim_images(
        &self,
        images: &std::collections::HashSet<String>,
        in_use: &std::collections::HashSet<String>,
    ) -> Result<usize> {
        self.reclaim(in_use, Some(images)).await
    }

    async fn list_images(&self) -> Result<Vec<ListedImage>> {
        let root = self.store_root.clone();
        let records = tokio::task::spawn_blocking(move || ImageStore::open(root)?.list_records())
            .await
            .map_err(|e| err(ErrorKind::Image, format!("image store task: {e}")))?
            .map_err(|e| oci_err("list images", &e))?;
        Ok(records
            .into_iter()
            .map(|r| ListedImage {
                image_id: format!("{}@{}", reference_repo(&r.reference), r.manifest_digest),
                image: r.reference,
            })
            .collect())
    }
}

mod kubelet_root;

#[cfg(test)]
mod tests {
    use super::*;
    use rustkube_oci::RegistryCredentials;
    use std::time::Duration;

    mod kubelet_root;

    #[test]
    fn dual_stack_cni_filters_host_and_duplicate_family_addresses() {
        let result = CniResult::from_plugin_stdout(
            br#"{
            "cniVersion":"1.0.0",
            "interfaces":[{"name":"veth0"},{"name":"eth0","sandbox":"/ns/pod"}],
            "ips":[{"interface":0,"address":"192.0.2.1/24"},
                   {"interface":1,"address":"fd77:2:1::2/64"},
                   {"interface":1,"address":"10.244.0.2/24"},
                   {"interface":1,"address":"10.244.0.3/24"}]
        }"#,
        )
        .unwrap();
        assert_eq!(cni_result_ips(&result).ips, ["10.244.0.2", "fd77:2:1::2"]);
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "rk-kubelet-pull-records-{tag}-{}",
            std::process::id()
        ));
        let _fresh = std::fs::remove_dir_all(&d).is_err();
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    fn pod(id: &str) -> String {
        format!("{POD_CRED_PREFIX}{id}")
    }

    #[test]
    fn pull_records_round_trip_and_merge() {
        let mut m = HashMap::new();
        m.insert("r/a@sha256:1".to_owned(), ImageAccess::Public);
        m.insert(
            "r/b@sha256:2".to_owned(),
            ImageAccess::Credentials(vec![pod("x"), format!("{NODE_CRED_PREFIX}y")]),
        );
        let text = render_pull_records(&m);
        assert!(text.starts_with("version: 3\n"), "{text:?}");
        assert_eq!(parse_pull_records(&text), Some(m.clone()));
        let merged = merge_access(m.get("r/b@sha256:2"), &[pod("z"), pod("x")]);
        assert_eq!(
            merged,
            ImageAccess::Credentials(vec![pod("x"), format!("{NODE_CRED_PREFIX}y"), pod("z")])
        );
        assert!(merged.allows(&[pod("z")]));
        assert!(!merged.allows(&[pod("w")]));
        assert!(
            !merged.allows(&[]),
            "no credentials never unlock a private image"
        );
        assert_eq!(merge_access(Some(&merged), &[]), ImageAccess::Public);
    }

    #[test]
    fn missing_or_corrupt_provenance_fails_closed() {
        assert!(!ImageAccess::default().allows(&[]), "default is Unknown");
        assert!(!ImageAccess::Unknown.allows(&[pod("x")]));
        for bad in [
            "version: 3\nr/a@sha256:1",
            "version: 3\nr/a@sha256:1\t",
            "version: 3\n\t-",
            "version: 3\nr/a\tpod:x,,pod:y",
            "version: 3\nr/a\t-\tz",
            "version: 3\nr/a\tuntagged",
            "version: 3\nr/a\tpod:",
        ] {
            assert_eq!(parse_pull_records(bad), None, "{bad:?} is corrupt");
        }

        // Missing journal: an on-disk image has no record → Unknown.
        let dir = scratch("missing");
        let j = PullJournal::load(dir.clone());
        assert_eq!(j.access_of("r/a@sha256:1"), ImageAccess::Unknown);

        // Corrupt journal: nothing in it is trusted (not even valid lines).
        std::fs::write(
            dir.join(PULL_RECORDS_FILE),
            "version: 3\nr/a@sha256:1\t-\ngarbage-without-tab\n",
        )
        .expect("write");
        let j = PullJournal::load(dir.clone());
        assert_eq!(j.access_of("r/a@sha256:1"), ImageAccess::Unknown);

        // Unreadable journal (a directory in its place) → Unknown.
        let dir2 = scratch("unreadable");
        std::fs::create_dir_all(dir2.join(PULL_RECORDS_FILE)).expect("mkdir");
        let j = PullJournal::load(dir2.clone());
        assert_eq!(j.access_of("r/a@sha256:1"), ImageAccess::Unknown);
        let _c = std::fs::remove_dir_all(&dir).is_err();
        let _c = std::fs::remove_dir_all(&dir2).is_err();
    }

    /// R3 P1.8b: a legacy unversioned (`v1`) journal — including merged
    /// multi-credential records that cannot prove which single credential
    /// authenticated, and `Public` records that may really have been
    /// node-credential pulls — is invalidated on load.
    #[test]
    fn legacy_unversioned_multi_credential_journal_is_invalidated() {
        let dir = scratch("legacy-v1");
        let fp_a = "sha256:aaaa";
        let fp_b = "sha256:bbbb";
        std::fs::write(
            dir.join(PULL_RECORDS_FILE),
            format!("r/multi@sha256:1\t{fp_a},{fp_b}\nr/one@sha256:2\t{fp_a}\nr/pub@sha256:3\t-\n"),
        )
        .expect("legacy journal");
        let j = PullJournal::load(dir.clone());
        for id in ["r/multi@sha256:1", "r/one@sha256:2", "r/pub@sha256:3"] {
            assert_eq!(j.access_of(id), ImageAccess::Unknown, "{id} must re-verify");
        }
        assert!(!j.access_of("r/multi@sha256:1").allows(&[fp_a.to_owned()]));
        assert!(!j.access_of("r/multi@sha256:1").allows(&[pod(fp_b)]));
        // A fresh authenticated pull rewrites the journal as `v3`.
        j.record("r/multi@sha256:1", &[pod(fp_b)]).expect("record");
        let text = std::fs::read_to_string(dir.join(PULL_RECORDS_FILE)).expect("read");
        assert!(text.starts_with(PULL_RECORDS_HEADER), "{text:?}");
        let reloaded = PullJournal::load(dir.clone());
        assert_eq!(
            reloaded.access_of("r/multi@sha256:1"),
            ImageAccess::Credentials(vec![pod(fp_b)])
        );
        assert_eq!(reloaded.access_of("r/one@sha256:2"), ImageAccess::Unknown);
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// R5 P1-1: an R4/R5 (`v2`) journal may hold a `Public` grant for an
    /// image whose manifest was anonymous but whose blobs are protected (R4
    /// credited only the manifest). Every `v2` record — `Public` and
    /// credential-bound alike — is invalidated on load, so a Secret-less
    /// `IfNotPresent` / `Never` pod cannot run it without a fresh, fully
    /// verified pull.
    #[test]
    fn v2_journal_public_grant_is_invalidated_on_upgrade() {
        let dir = scratch("legacy-v2");
        std::fs::write(
            dir.join(PULL_RECORDS_FILE),
            "version: 2\nr/blobs-protected@sha256:1\t-\nr/cred@sha256:2\tpod:sha256:aaaa\n",
        )
        .expect("v2 journal");
        assert_eq!(
            parse_pull_records("version: 2\nr/blobs-protected@sha256:1\t-\n"),
            Some(HashMap::new()),
            "a v2 journal yields no record"
        );
        let j = PullJournal::load(dir.clone());
        let public = j.access_of("r/blobs-protected@sha256:1");
        assert_eq!(public, ImageAccess::Unknown, "the v2 Public grant is gone");
        assert!(!public.allows(&[]), "a Secret-less pod must pull again");
        assert_eq!(j.access_of("r/cred@sha256:2"), ImageAccess::Unknown);
        // A fresh verified pull rewrites the journal as `v3`, dropping every
        // stale `v2` line.
        j.record("r/cred@sha256:2", &[pod("sha256:aaaa")])
            .expect("record");
        let text = std::fs::read_to_string(dir.join(PULL_RECORDS_FILE)).expect("read");
        assert!(text.starts_with("version: 3\n"), "{text:?}");
        assert!(!text.contains("blobs-protected"), "{text:?}");
        let reloaded = PullJournal::load(dir.clone());
        assert_eq!(
            reloaded.access_of("r/blobs-protected@sha256:1"),
            ImageAccess::Unknown
        );
        assert!(
            reloaded
                .access_of("r/cred@sha256:2")
                .allows(&[pod("sha256:aaaa")])
        );
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// R3 P1.8a: a failed durable write (`ENOSPC`, I/O error) never
    /// publishes the unpersisted grant in memory.
    #[test]
    fn failed_journal_write_never_publishes_an_in_memory_grant() {
        let dir = scratch("enospc");
        let j = PullJournal::load(dir.clone());
        j.record("r/a@sha256:1", &[pod("old")])
            .expect("first record");
        // The store directory disappears (stand-in for ENOSPC / EIO): the
        // temp-file create fails.
        std::fs::remove_dir_all(&dir).expect("rm store");
        let e = j.record("r/a@sha256:1", &[pod("new")]);
        assert!(e.is_err(), "write must fail");
        let e2 = j.record("r/b@sha256:2", &[]);
        assert!(e2.is_err(), "write must fail");
        assert_eq!(
            j.access_of("r/a@sha256:1"),
            ImageAccess::Credentials(vec![pod("old")]),
            "the unpersisted credential is never granted"
        );
        assert!(!j.access_of("r/a@sha256:1").allows(&[pod("new")]));
        assert_eq!(
            j.access_of("r/b@sha256:2"),
            ImageAccess::Unknown,
            "an unpersisted Public record is never published"
        );
        // Once the disk is back, the next successful write publishes.
        std::fs::create_dir_all(&dir).expect("mkdir");
        j.record("r/a@sha256:1", &[pod("new")]).expect("record");
        assert!(j.access_of("r/a@sha256:1").allows(&[pod("new")]));
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    #[test]
    fn concurrent_records_are_all_durably_persisted() {
        let dir = scratch("concurrent");
        let j = Arc::new(PullJournal::load(dir.clone()));
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let j = Arc::clone(&j);
                std::thread::spawn(move || {
                    for k in 0..8 {
                        j.record(
                            &format!("r/img{i}@sha256:{k}"),
                            &[pod(&format!("cred-{i}"))],
                        )
                        .expect("record");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("join");
        }
        let reloaded = PullJournal::load(dir.clone());
        for i in 0..16 {
            for k in 0..8 {
                assert_eq!(
                    reloaded.access_of(&format!("r/img{i}@sha256:{k}")),
                    ImageAccess::Credentials(vec![pod(&format!("cred-{i}"))]),
                    "record {i}/{k} lost"
                );
            }
        }
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("ls")
            .filter_map(core::result::Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "no temp files left behind");
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// R3 P1.8b: the recorded provenance is exactly the outcome observed by
    /// the registry client.
    #[test]
    fn recorded_provenance_is_the_observed_pull_outcome() {
        let node = RegistryCredentials::basic("node", "pw").cache_fingerprint();
        let secret = RegistryCredentials::basic("pod", "pw").cache_fingerprint();
        // Node credential authenticated: only node auth, never Public, never
        // the pod Secret.
        let used = outcome_credential_ids(&PullAuthOutcome::NodeAuth(node));
        assert_eq!(used, vec![format!("{NODE_CRED_PREFIX}{node}")]);
        let access = merge_access(None, &used);
        assert_ne!(access, ImageAccess::Public);
        assert!(!access.allows(&[format!("{POD_CRED_PREFIX}{secret}")]));
        assert!(!access.allows(&[]));
        // Anonymous pull: Public, no Secret credited.
        let used = outcome_credential_ids(&PullAuthOutcome::Anonymous);
        assert!(used.is_empty());
        assert_eq!(merge_access(None, &used), ImageAccess::Public);
        // Pod Secret authenticated.
        assert_eq!(
            outcome_credential_ids(&PullAuthOutcome::PodSecret(secret)),
            vec![format!("{POD_CRED_PREFIX}{secret}")]
        );
    }

    #[tokio::test]
    async fn unfinished_cni_teardown_is_still_reported_attached() {
        let dir = scratch("cni");
        let conf = dir.join("net.d");
        std::fs::create_dir_all(&conf).expect("mkdir");
        std::fs::write(
            conf.join("10-test.conflist"),
            r#"{"cniVersion":"1.0.0","name":"testnet","plugins":[{"type":"bridge"}]}"#,
        )
        .expect("conflist");
        let runtime = CniRuntime::new(rk_cni::CniRuntimeConfig {
            conf_dir: conf,
            state_dir: dir.join("results"),
            ..rk_cni::CniRuntimeConfig::default()
        });
        let cfg = runtime.discover_default_network().expect("network");
        let net = CniNetwork::new(runtime);
        let uid = "pod-uid-1";
        assert!(!net.attached(uid).await.expect("attached"));
        // A DEL interrupted after the committed record was dropped: only the
        // deleting intent remains — `status` no longer sees it, `attached` must.
        let att = net.attachment(&NetworkAttachment {
            pod_uid: uid.to_owned(),
            netns: dir.join("netns"),
            ..NetworkAttachment::default()
        });
        net.cni
            .journal()
            .write_deleting(&rk_cni::JournalEntry::new_deleting(&cfg, &att, None))
            .expect("deleting intent");
        assert_eq!(net.status(uid).await.expect("status"), None);
        assert!(net.attached(uid).await.expect("attached"));
        net.cni
            .journal()
            .write_pending(&rk_cni::JournalEntry::new_pending(&cfg, &att))
            .expect("pending intent");
        assert!(net.attached("other-uid").await.is_ok_and(|a| !a));
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    fn write_plugin(path: &std::path::Path, tag: &str, trace: &std::path::Path) {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        let script = format!(
            r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "{tag}:$CNI_COMMAND" >> "{trace}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","ips":[{{"address":"10.66.0.7/24"}}]}}'
fi
exit 0
"#,
            trace = trace.display()
        );
        let mut f = std::fs::File::create(path).expect("plugin");
        f.write_all(script.as_bytes()).expect("write plugin");
        f.sync_all().expect("sync plugin");
        drop(f);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// A chained plugin that appends `<CNI_COMMAND> <stdin>` to `log`.
    fn write_stdin_logging_plugin(path: &std::path::Path, log: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let script = format!(
            r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
{{ printf '%s ' "$CNI_COMMAND"; tr -d '\n'; echo; }} >> "{log}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","ips":[{{"address":"10.66.0.7/24"}}]}}'
fi
exit 0
"#,
            log = log.display()
        );
        std::fs::write(path, script).expect("plugin");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// Conformance `HostPort … same hostPort but different hostIP and
    /// protocol`: the pod's `hostPort` forwards reach a `portMappings`
    /// capable plugin (`portmap`) as `runtimeConfig.portMappings` with their
    /// exact `hostIP` and lower-case protocol (and never reach a plugin
    /// without the capability); a `DEL` issued with only the pod UID known
    /// (orphan sweep / restart) replays the journaled mappings, so the
    /// plugin removes the forwarding rules it installed.
    #[tokio::test]
    async fn host_port_mappings_reach_portmap_and_del_replays_them() {
        use crate::runtime::{HostPortMapping, PortProtocol};
        let dir = scratch("cni-portmap");
        let cfg = cni_fixture(&dir);
        let pm_log = dir.join("portmap.log");
        let main_log = dir.join("main.log");
        write_stdin_logging_plugin(&dir.join("bin").join("plug-pm"), &pm_log);
        write_stdin_logging_plugin(&dir.join("bin").join("plug-main"), &main_log);
        std::fs::write(
            dir.join("net.d").join("10-a.conflist"),
            r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"plug-main"},{"type":"plug-pm","capabilities":{"portMappings":true}}]}"#,
        )
        .expect("conflist");
        let net = CniNetwork::new(CniRuntime::new(cfg.clone()));
        let uid = "pod-hostport";
        let att = NetworkAttachment {
            port_mappings: vec![
                HostPortMapping {
                    host_port: 54323,
                    container_port: 8080,
                    protocol: PortProtocol::Udp,
                    host_ip: "192.168.104.4".to_owned(),
                },
                HostPortMapping {
                    host_port: 54323,
                    container_port: 8080,
                    protocol: PortProtocol::Tcp,
                    host_ip: "127.0.0.1".to_owned(),
                },
            ],
            ..natt(&dir, uid)
        };
        assert_eq!(
            net.setup(&att).await.expect("ADD").ips,
            vec!["10.66.0.7".to_owned()]
        );
        let pm = std::fs::read_to_string(&pm_log).expect("portmap log");
        let add = pm.lines().find(|l| l.starts_with("ADD ")).expect("ADD");
        for want in [
            "\"portMappings\"",
            "\"hostPort\":54323",
            "\"containerPort\":8080",
            "\"protocol\":\"udp\"",
            "\"protocol\":\"tcp\"",
            "\"hostIP\":\"192.168.104.4\"",
            "\"hostIP\":\"127.0.0.1\"",
        ] {
            assert!(add.contains(want), "{want} missing in {add}");
        }
        let main = std::fs::read_to_string(&main_log).expect("main log");
        assert!(
            !main.contains("portMappings"),
            "capability-less plugin got portMappings: {main}"
        );
        // The exact `portMappings` array (no nested arrays inside its objects).
        fn port_mappings_array(line: &str) -> &str {
            let key = "\"portMappings\":[";
            let start = line.find(key).expect("portMappings key");
            let rest = line.get(start..).expect("portMappings slice");
            let end = rest.find(']').expect("portMappings end");
            rest.get(..=end).expect("portMappings array")
        }
        let add_pm = port_mappings_array(add).to_owned();
        // Teardown from a freshly constructed adapter (a restarted kubelet)
        // knowing only the UID: the on-disk journal replays the exact array.
        let net = CniNetwork::new(CniRuntime::new(cfg));
        net.teardown(&natt(&dir, uid)).await.expect("DEL");
        let pm = std::fs::read_to_string(&pm_log).expect("portmap log");
        let del = pm.lines().find(|l| l.starts_with("DEL ")).expect("DEL");
        assert_eq!(
            port_mappings_array(del),
            add_pm,
            "DEL must replay the journaled portMappings verbatim: {del}"
        );
        assert!(!net.attached(uid).await.expect("attached"));
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// `cni_runtime_config` maps every forward 1:1 and carries nothing else.
    #[test]
    fn cni_runtime_config_maps_port_mappings_only() {
        use crate::runtime::{HostPortMapping, PortProtocol};
        assert_eq!(
            cni_runtime_config(&NetworkAttachment::default()),
            RuntimeConfigInput::default()
        );
        let rc = cni_runtime_config(&NetworkAttachment {
            port_mappings: vec![HostPortMapping {
                host_port: 80,
                container_port: 8080,
                protocol: PortProtocol::Sctp,
                host_ip: String::new(),
            }],
            ..NetworkAttachment::default()
        });
        assert_eq!(
            rc.port_mappings,
            vec![rk_cni::types::PortMapping {
                host_port: 80,
                container_port: 8080,
                protocol: "sctp".to_owned(),
                host_ip: String::new(),
            }]
        );
        assert_eq!(
            RuntimeConfigInput {
                port_mappings: Vec::new(),
                ..rc
            },
            RuntimeConfigInput::default()
        );
    }

    /// R3 P1.5/P1.6: an interrupted `DEL` on network A, then a kubelet
    /// restart with default network B: the worker still sees A's pending
    /// teardown (by sandbox identity, across network names) and `setup`
    /// completes `DEL` on A **before** `ADD` on B.
    #[tokio::test]
    async fn interrupted_del_on_old_network_is_replayed_before_add_on_new_default() {
        let dir = scratch("cni-netchange");
        let conf = dir.join("net.d");
        let bin = dir.join("bin");
        std::fs::create_dir_all(&conf).expect("mkdir");
        std::fs::create_dir_all(&bin).expect("mkdir");
        let trace = dir.join("trace.log");
        write_plugin(&bin.join("plug-a"), "a", &trace);
        write_plugin(&bin.join("plug-b"), "b", &trace);
        let cni_cfg = || rk_cni::CniRuntimeConfig {
            conf_dir: conf.clone(),
            bin_dirs: vec![bin.clone()],
            state_dir: dir.join("results"),
            netns_dir: dir.join("netns"),
            mtu_policy: rk_cni::MtuPolicy::Disabled,
            sysfs_net_dir: dir.join("sysfs"),
            flannel_net_conf_path: dir.join("flannel.json"),
            ..rk_cni::CniRuntimeConfig::default()
        };
        std::fs::write(
            conf.join("10-a.conflist"),
            r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"plug-a"}]}"#,
        )
        .expect("conflist a");
        let uid = "pod-netchange";
        let natt = NetworkAttachment {
            pod_uid: uid.to_owned(),
            netns: dir.join("netns-of-pod"),
            ..NetworkAttachment::default()
        };
        let runtime_a = CniRuntime::new(cni_cfg());
        let cfg_a = runtime_a.discover_default_network().expect("net-a");
        let net_a = CniNetwork::new(runtime_a);
        let ips = net_a.setup(&natt).await.expect("ADD on A");
        assert_eq!(ips.ips, vec!["10.66.0.7".to_owned()]);
        // The DEL on A is interrupted after its deleting intent was written.
        let att = net_a.attachment(&natt);
        let interrupted =
            net_a
                .cni
                .del_with_failpoint(&cfg_a, &att, rk_cni::FailPoint::AfterDeletingIntent);
        assert!(interrupted.is_err());
        drop(net_a);

        // Kubelet restart with a different default network B.
        std::fs::remove_file(conf.join("10-a.conflist")).expect("rm a");
        std::fs::write(
            conf.join("10-b.conflist"),
            r#"{"cniVersion":"1.1.0","name":"net-b","plugins":[{"type":"plug-b"}]}"#,
        )
        .expect("conflist b");
        std::fs::write(&trace, "").expect("reset trace");
        let net_b = CniNetwork::new(CniRuntime::new(cni_cfg()));
        assert!(
            net_b.attached(uid).await.expect("attached"),
            "A's pending teardown is found by sandbox identity"
        );
        let ips = net_b.setup(&natt).await.expect("ADD on B");
        assert_eq!(ips.ips, vec!["10.66.0.7".to_owned()]);
        let lines: Vec<String> = std::fs::read_to_string(&trace)
            .expect("trace")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            lines,
            vec!["a:DEL".to_owned(), "b:ADD".to_owned()],
            "DEL on the recorded network A strictly before ADD on B"
        );
        let left =
            sandbox_journal_entries(&net_b.cni, &att.container_id, &att.ifname).expect("journal");
        assert!(
            left.iter().all(|e| e.network_name == "net-b"),
            "nothing left on A: {left:?}"
        );
        // Teardown releases B (by recorded identity) and leaves nothing.
        std::fs::write(&trace, "").expect("reset trace");
        net_b.teardown(&natt).await.expect("DEL");
        assert!(!net_b.attached(uid).await.expect("attached"));
        let lines = std::fs::read_to_string(&trace).expect("trace");
        assert_eq!(lines.lines().collect::<Vec<_>>(), vec!["b:DEL"]);
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// R4 P1-2: an interrupted `DEL` (deleting intent on disk) hides the
    /// committed result from `status` — even a legacy journal where the
    /// committed record was kept next to the deleting intent — so restart
    /// adoption never reuses a half-torn-down attachment.
    #[tokio::test]
    async fn interrupted_del_is_never_reported_as_a_live_ip() {
        let dir = scratch("cni-pendingdel");
        let conf = dir.join("net.d");
        let bin = dir.join("bin");
        std::fs::create_dir_all(&conf).expect("mkdir");
        std::fs::create_dir_all(&bin).expect("mkdir");
        let trace = dir.join("trace.log");
        write_plugin(&bin.join("plug-a"), "a", &trace);
        std::fs::write(
            conf.join("10-a.conflist"),
            r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"plug-a"}]}"#,
        )
        .expect("conflist");
        let cni_cfg = || rk_cni::CniRuntimeConfig {
            conf_dir: conf.clone(),
            bin_dirs: vec![bin.clone()],
            state_dir: dir.join("results"),
            netns_dir: dir.join("netns"),
            mtu_policy: rk_cni::MtuPolicy::Disabled,
            sysfs_net_dir: dir.join("sysfs"),
            flannel_net_conf_path: dir.join("flannel.json"),
            ..rk_cni::CniRuntimeConfig::default()
        };
        let uid = "pod-pendingdel";
        let natt = NetworkAttachment {
            pod_uid: uid.to_owned(),
            netns: dir.join("netns-of-pod"),
            ..NetworkAttachment::default()
        };
        let net = CniNetwork::new(CniRuntime::new(cni_cfg()));
        let cfg = net.cni.discover_default_network().expect("net-a");
        net.setup(&natt).await.expect("ADD");
        assert!(net.status(uid).await.expect("status").is_some());
        // Crash after the plugin already ran its DEL (part of the network
        // is gone): the committed marker must not survive.
        let att = net.attachment(&natt);
        let crashed = net
            .cni
            .del_with_failpoint(&cfg, &att, rk_cni::FailPoint::AfterPluginDel(0));
        assert!(crashed.is_err());
        assert!(
            net.cni
                .journal()
                .load_committed("net-a", &att.container_id, &att.ifname)
                .expect("journal")
                .is_none(),
            "rk-cni drops the committed marker once the DEL intent is durable"
        );
        // Restarted kubelet (empty IP cache).
        let restarted = CniNetwork::new(CniRuntime::new(cni_cfg()));
        assert_eq!(restarted.status(uid).await.expect("status"), None);
        assert!(restarted.attached(uid).await.expect("attached"));
        // Legacy state (committed kept beside the deleting intent): still
        // `None` while the DEL is unfinished.
        restarted.teardown(&natt).await.expect("replayed DEL");
        let res = restarted.setup(&natt).await.expect("ADD");
        assert_eq!(res.ips, vec!["10.66.0.7".to_owned()]);
        let entry = restarted
            .cni
            .journal()
            .load_committed("net-a", &att.container_id, &att.ifname)
            .expect("journal")
            .expect("committed");
        restarted
            .cni
            .journal()
            .write_deleting(&JournalEntry::new_deleting(&cfg, &att, entry.result))
            .expect("deleting intent");
        let fresh = CniNetwork::new(CniRuntime::new(cni_cfg()));
        assert_eq!(fresh.status(uid).await.expect("status"), None);
        // A DEL that fails midway in-process never leaves a cached live IP.
        fresh.teardown(&natt).await.expect("DEL");
        fresh.setup(&natt).await.expect("ADD");
        assert!(fresh.status(uid).await.expect("status").is_some());
        std::fs::write(
            bin.join("plug-a"),
            "#!/bin/sh\nif [ \"$CNI_COMMAND\" = VERSION ]; then echo '{\"cniVersion\":\"1.1.0\",\"supportedVersions\":[\"1.0.0\",\"1.1.0\"]}'; exit 0; fi\nexit 1\n",
        )
        .expect("failing plugin");
        assert!(fresh.teardown(&natt).await.is_err());
        assert_eq!(fresh.status(uid).await.expect("status"), None);
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// A one-network CNI fixture (`net-a`, plugin `plug-a` handing out
    /// `10.66.0.7`) under `dir`.
    fn cni_fixture(dir: &std::path::Path) -> rk_cni::CniRuntimeConfig {
        let conf = dir.join("net.d");
        let bin = dir.join("bin");
        std::fs::create_dir_all(&conf).expect("mkdir");
        std::fs::create_dir_all(&bin).expect("mkdir");
        write_plugin(&bin.join("plug-a"), "a", &dir.join("trace.log"));
        std::fs::write(
            conf.join("10-a.conflist"),
            r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"plug-a"}]}"#,
        )
        .expect("conflist");
        rk_cni::CniRuntimeConfig {
            conf_dir: conf,
            bin_dirs: vec![bin],
            state_dir: dir.join("results"),
            netns_dir: dir.join("netns"),
            mtu_policy: rk_cni::MtuPolicy::Disabled,
            sysfs_net_dir: dir.join("sysfs"),
            flannel_net_conf_path: dir.join("flannel.json"),
            ..rk_cni::CniRuntimeConfig::default()
        }
    }

    fn natt(dir: &std::path::Path, uid: &str) -> NetworkAttachment {
        NetworkAttachment {
            pod_uid: uid.to_owned(),
            netns: dir.join("netns-of-pod"),
            ..NetworkAttachment::default()
        }
    }

    /// F-158: while the [`CniAddGate`] is closed no `ADD` reaches the
    /// plugin and the network is not ready; `DEL` of an attachment made
    /// while it was open still runs (teardown is never gated).
    #[tokio::test]
    async fn closed_add_gate_withholds_add_but_keeps_del() {
        let dir = scratch("cni-add-gate");
        let cfg = cni_fixture(&dir);
        let gate = CniAddGate::closed();
        let net = CniNetwork::new(CniRuntime::new(cfg.clone())).with_add_gate(gate.clone());
        let trace = dir.join("trace.log");
        let traced = || std::fs::read_to_string(&trace).unwrap_or_default();

        assert!(!net.ready().await, "a closed gate is not ready");
        let res = net.setup(&natt(&dir, "pod-gated")).await;
        assert!(
            res.as_ref()
                .err()
                .is_some_and(|e| e.detail().contains("withheld")),
            "ADD must be withheld while the gate is closed: {res:?}"
        );
        assert!(
            !traced().contains("ADD"),
            "no plugin ADD while gated: {:?}",
            traced()
        );
        net.teardown(&natt(&dir, "pod-gated"))
            .await
            .expect("DEL of a never-attached sandbox runs while gated");

        gate.open();
        assert!(net.ready().await, "an open gate with a conflist is ready");
        net.setup(&natt(&dir, "pod-a"))
            .await
            .expect("ADD once open");
        assert!(traced().contains("ADD"), "{:?}", traced());

        gate.close();
        assert!(!net.ready().await);
        assert!(net.setup(&natt(&dir, "pod-b")).await.is_err());
        net.teardown(&natt(&dir, "pod-a"))
            .await
            .expect("DEL is never gated");
        assert!(traced().contains("DEL"), "{:?}", traced());
        assert!(!net.attached("pod-a").await.expect("attached"));
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// R5 P1-3: a malformed committed record of a Ready sandbox is an
    /// inconclusive `status` (`Err`), never `Ok(None)` (which would make the
    /// restarted kubelet kill the healthy pod).
    #[tokio::test]
    async fn malformed_committed_record_is_an_inconclusive_status() {
        let dir = scratch("cni-corrupt-committed");
        let cfg = cni_fixture(&dir);
        let uid = "pod-corrupt";
        let net = CniNetwork::new(CniRuntime::new(cfg.clone()));
        net.setup(&natt(&dir, uid)).await.expect("ADD");
        let att = net.attachment(&natt(&dir, uid));
        let committed = net
            .cni
            .journal()
            .committed_path("net-a", &att.container_id, &att.ifname);
        assert!(committed.exists());
        std::fs::write(&committed, b"{\"schema_version\":1,\"state\":\"comm").expect("corrupt");
        // Restarted kubelet (empty IP cache).
        let restarted = CniNetwork::new(CniRuntime::new(cfg.clone()));
        let st = restarted.status(uid).await;
        assert!(
            st.is_err(),
            "corrupt committed record is inconclusive: {st:?}"
        );
        assert!(
            st.as_ref()
                .err()
                .is_some_and(|e| e.detail().contains("malformed")),
            "{st:?}"
        );
        // Still inconclusive on retry (nothing was cached, nothing dropped).
        assert!(restarted.status(uid).await.is_err());
        assert!(committed.exists(), "the record is left in place");
        // A malformed record of another sandbox is just as inconclusive for
        // this one (its owner cannot be recovered from a corrupt file).
        assert!(restarted.status("other-uid").await.is_err());
        // An unrelated, *healthy* journal reads fine once it is repaired.
        std::fs::remove_file(&committed).expect("rm");
        assert_eq!(restarted.status(uid).await.expect("status"), None);
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// R8 P2-10: an `ADD` whose IPs arrive while a teardown of the sandbox
    /// is in flight — or after a teardown started and finished during the
    /// `ADD` (epoch moved) — never publishes them; and `status` checks the
    /// teardown fence BEFORE the cached IPs.
    #[test]
    fn add_racing_a_teardown_never_publishes_its_ips() {
        let cache = Arc::new(Mutex::new(IpCache::default()));
        let ip = PodIps {
            ips: vec!["10.66.0.7".to_owned()],
        };
        let lock = |c: &Arc<Mutex<IpCache>>| {
            c.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .teardown_epoch
        };
        // Teardown in flight when ADD finishes.
        let before = lock(&cache);
        let fence = TeardownFence::enter(&cache, "p");
        assert!(!cache.lock().expect("c").publish_setup("p", before, &ip));
        drop(fence);
        assert!(cache.lock().expect("c").ips.is_empty());
        // Teardown started AND finished while ADD ran.
        let before = lock(&cache);
        drop(TeardownFence::enter(&cache, "p"));
        assert!(!cache.lock().expect("c").publish_setup("p", before, &ip));
        assert!(cache.lock().expect("c").ips.is_empty());
        // No overlap: published.
        let before = lock(&cache);
        assert!(cache.lock().expect("c").publish_setup("p", before, &ip));
        // A cached IP never wins over an in-flight teardown fence.
        cache
            .lock()
            .expect("c")
            .in_teardown
            .insert("p".to_owned(), 1);
        assert!(StatusRead::begin(&cache, "p").is_err());
    }

    /// R5 P2-2: a `status` journal read that overlaps a `teardown` of the
    /// same sandbox never re-caches the IP it read — even when that `DEL`
    /// then fails.
    #[test]
    fn status_read_overlapping_a_teardown_never_caches() {
        let cache = Arc::new(Mutex::new(IpCache::default()));
        let ip = PodIps {
            ips: vec!["10.66.0.7".to_owned()],
        };
        let ips_of = |c: &Arc<Mutex<IpCache>>| {
            c.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .ips
                .get("p")
                .cloned()
        };
        // status reads the committed record, then teardown starts + its
        // DEL fails, then status finishes: not cached.
        let Ok((read, epoch)) = StatusRead::begin(&cache, "p") else {
            panic!("read starts")
        };
        let fence = TeardownFence::enter(&cache, "p");
        drop(fence);
        assert!(!read.finish("p", epoch, Some(&ip)), "overlapped");
        assert_eq!(ips_of(&cache), None);
        // Teardown still in flight when status finishes: not cached.
        let Ok((read, epoch)) = StatusRead::begin(&cache, "p") else {
            panic!("read starts")
        };
        let fence = TeardownFence::enter(&cache, "p");
        assert!(!read.finish("p", epoch, Some(&ip)));
        assert_eq!(ips_of(&cache), None);
        // While the teardown is in flight a new read is refused outright.
        assert!(StatusRead::begin(&cache, "p").is_err());
        drop(fence);
        // A teardown of ANOTHER sandbox never disturbs this one.
        let Ok((read, epoch)) = StatusRead::begin(&cache, "p") else {
            panic!("read starts")
        };
        drop(TeardownFence::enter(&cache, "q"));
        assert!(read.finish("p", epoch, Some(&ip)));
        assert_eq!(ips_of(&cache), Some(ip));
        // Bookkeeping never leaks.
        drop(TeardownFence::enter(&cache, "p"));
        let Ok((read, _)) = StatusRead::begin(&cache, "p") else {
            panic!("read starts")
        };
        drop(read);
        let c = cache.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(c.status_reads, 0);
        assert!(c.in_teardown.is_empty());
        assert!(c.torn_down_at.is_empty());
    }

    /// R5 P2-2 end to end: `status` calls racing a slow `DEL` that fails
    /// never return (or leave cached) the stale IP afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_status_and_failing_del_never_return_a_stale_ip() {
        let dir = scratch("cni-status-race");
        let cfg = cni_fixture(&dir);
        let uid = "pod-race";
        let net = Arc::new(CniNetwork::new(CniRuntime::new(cfg.clone())));
        let a = natt(&dir, uid);
        net.setup(&a).await.expect("ADD");
        // Restarted kubelet: the cache is empty, `status` reads the journal.
        let net = Arc::new(CniNetwork::new(CniRuntime::new(cfg.clone())));
        assert!(net.status(uid).await.expect("status").is_some());
        // DEL becomes slow and fails.
        std::fs::write(
            cfg.bin_dirs[0].join("plug-a"),
            "#!/bin/sh\nif [ \"$CNI_COMMAND\" = VERSION ]; then echo '{\"cniVersion\":\"1.1.0\",\"supportedVersions\":[\"1.0.0\",\"1.1.0\"]}'; exit 0; fi\nsleep 0.3\nexit 1\n",
        )
        .expect("failing plugin");
        let n2 = Arc::clone(&net);
        let a2 = a.clone();
        let td = tokio::spawn(async move { n2.teardown(&a2).await });
        let mut readers = Vec::new();
        for _ in 0..8 {
            let n = Arc::clone(&net);
            readers.push(tokio::spawn(async move {
                let mut seen = Vec::new();
                for _ in 0..20 {
                    seen.push(n.status("pod-race").await);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                seen
            }));
        }
        assert!(td.await.expect("join").is_err(), "DEL fails");
        for r in readers {
            let _seen = r.await.expect("join");
        }
        // After the failed DEL: the deleting intent hides the attachment,
        // and no racing read left the stale IP cached.
        for _ in 0..3 {
            assert_eq!(net.status(uid).await.expect("status"), None);
        }
        assert!(net.lock_cache().ips.is_empty());
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// R5 P2-3: with no journal state, a default-network config that cannot
    /// be read or parsed makes `teardown` fail (IPAM may still hold an
    /// allocation) — only "no network configured" is a clean no-op.
    #[tokio::test]
    async fn corrupt_default_network_without_journal_fails_teardown() {
        let dir = scratch("cni-corrupt-conf");
        let cfg = cni_fixture(&dir);
        std::fs::write(cfg.conf_dir.join("10-a.conflist"), b"{ not json").expect("corrupt");
        let net = CniNetwork::new(CniRuntime::new(cfg.clone()));
        let a = natt(&dir, "pod-noconf");
        let e = net.teardown(&a).await;
        assert!(e.is_err(), "corrupt conflist + no journal: {e:?}");
        // Unreadable config dir (a file in its place) is an error as well.
        std::fs::remove_dir_all(&cfg.conf_dir).expect("rm");
        std::fs::write(&cfg.conf_dir, b"").expect("file");
        assert!(net.teardown(&a).await.is_err());
        // Cleanly unconfigured: empty or missing config dir → Ok.
        std::fs::remove_file(&cfg.conf_dir).expect("rm");
        assert!(no_network_configured(
            &net.cni.discover_default_network().expect_err("missing")
        ));
        net.teardown(&a).await.expect("missing conf dir");
        std::fs::create_dir_all(&cfg.conf_dir).expect("mkdir");
        net.teardown(&a).await.expect("empty conf dir");
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    /// R4 P1-4: the shared OCI client never retains a pod credential.
    #[test]
    fn shared_image_service_rejects_pod_auth() {
        let dir = scratch("oci-podauth");
        let pod_auth = AuthStore::from_image_pull_secret_json(
            br#"{"auths":{"registry.local":{"username":"pod","password":"pw"}}}"#,
        )
        .expect("secret");
        let cfg = RegistryConfig::default().with_pod_auth(pod_auth);
        let e = OciImageService::new(dir.join("store"), cfg).expect_err("pod_auth rejected");
        assert_eq!(e.kind(), ErrorKind::Invalid);
        let mut node = AuthStore::new();
        node.insert("registry.local", RegistryCredentials::basic("node", "pw"));
        let svc = OciImageService::new(
            dir.join("store"),
            RegistryConfig::default().with_auth_store(node),
        )
        .expect("node-only config");
        assert!(svc.puller.client().config().pod_auth.is_empty());
        assert!(!svc.puller.client().config().auth.is_empty());
        // A pull without Secrets presents only the node credential.
        assert!(
            svc.credential_ids("registry.local/app:1", &[])
                .iter()
                .all(|i| i.starts_with(NODE_CRED_PREFIX))
        );
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    // ---- R4 P1-1: provenance over a registry whose blobs are protected ----

    /// Minimal one-file ustar archive (uncompressed OCI layer).
    fn tar_one(name: &str, data: &[u8]) -> Vec<u8> {
        fn octal(dst: &mut [u8], v: u64) {
            let s = format!("{v:0w$o}", w = dst.len() - 1);
            dst[..s.len()].copy_from_slice(s.as_bytes());
        }
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        octal(&mut h[100..108], 0o644);
        octal(&mut h[108..116], 0);
        octal(&mut h[116..124], 0);
        octal(&mut h[124..136], data.len() as u64);
        octal(&mut h[136..148], 0);
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
        let s = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(s.as_bytes());
        let mut out = h.to_vec();
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    /// HTTP/1.1 mock registry: manifests anonymous, blobs require
    /// `Authorization: <blob_auth>` (Basic). Returns its address.
    async fn blob_protected_registry(blob_auth: &'static str) -> std::net::SocketAddr {
        use rustkube_oci::Digest;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let layer = tar_one("hello.txt", b"protected\n");
        let layer_d = Digest::sha256(&layer);
        let config = format!(
            r#"{{"architecture":"{}","os":"linux","config":{{"Cmd":["/hello"]}},"rootfs":{{"type":"layers","diff_ids":["{layer_d}"]}}}}"#,
            Platform::host_linux().architecture
        )
        .into_bytes();
        let config_d = Digest::sha256(&config);
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_d}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer_d}","size":{}}}]}}"#,
            config.len(),
            layer.len()
        )
        .into_bytes();
        let blobs: Arc<HashMap<String, Vec<u8>>> = Arc::new(HashMap::from([
            (config_d.to_string(), config),
            (layer_d.to_string(), layer),
        ]));
        let manifest = Arc::new(manifest);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = l.accept().await {
                let blobs = Arc::clone(&blobs);
                let manifest = Arc::clone(&manifest);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&req).into_owned();
                    let path = text.split_whitespace().nth(1).unwrap_or("").to_owned();
                    let authed = text.lines().any(|l| {
                        l.split_once(':').is_some_and(|(k, v)| {
                            k.eq_ignore_ascii_case("authorization") && v.trim() == blob_auth
                        })
                    });
                    let (status, extra, ctype, body): (&str, &str, &str, Vec<u8>) =
                        if path.contains("/manifests/") {
                            (
                                "200 OK",
                                "",
                                "application/vnd.oci.image.manifest.v1+json",
                                manifest.as_ref().clone(),
                            )
                        } else if let Some(d) = path.split("/blobs/").nth(1) {
                            match blobs.get(d) {
                                Some(b) if authed => {
                                    ("200 OK", "", "application/octet-stream", b.clone())
                                }
                                Some(_) => (
                                    "401 Unauthorized",
                                    "WWW-Authenticate: Basic realm=\"blobs\"\r\n",
                                    "text/plain",
                                    b"unauthorized".to_vec(),
                                ),
                                None => ("404 Not Found", "", "text/plain", Vec::new()),
                            }
                        } else {
                            ("404 Not Found", "", "text/plain", Vec::new())
                        };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                        body.len()
                    );
                    let _w = sock.write_all(head.as_bytes()).await.is_err();
                    let _w = sock.write_all(&body).await.is_err();
                    let _f = sock.shutdown().await.is_err();
                });
            }
        });
        addr
    }

    /// R4 P1-1: anonymous manifests but Secret-protected blobs are recorded
    /// as credential-bound (the blob requests count), never `Public`; and a
    /// later Secret-less pull over the **warm** blob cache neither succeeds
    /// anonymously nor upgrades the record to `Public`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blob_credentials_and_warm_cache_never_journal_public() {
        // base64("pod:pw")
        let addr = blob_protected_registry("Basic cG9kOnB3").await;
        let dir = scratch("oci-blob-auth");
        let svc = OciImageService::new(
            dir.join("store"),
            RegistryConfig::default().with_insecure_registry(addr.to_string()),
        )
        .expect("service");
        let image = format!("{addr}/team/app:1");
        let secret = format!(r#"{{"auths":{{"{addr}":{{"username":"pod","password":"pw"}}}}}}"#)
            .into_bytes();
        let pulled = svc
            .pull_image(&image, std::slice::from_ref(&secret))
            .await
            .expect("pull with the pod Secret");
        let expected = svc.credential_ids(&image, std::slice::from_ref(&secret));
        assert!(expected.iter().all(|i| i.starts_with(POD_CRED_PREFIX)));
        assert_eq!(pulled.access, ImageAccess::Credentials(expected.clone()));
        assert!(!pulled.access.allows(&[]), "never Public");
        // Warm cache, no Secret: the cached blobs are re-verified and refused.
        let anon = svc.pull_image(&image, &[]).await;
        assert!(anon.is_err(), "no anonymous access to the blobs: {anon:?}");
        assert_eq!(
            svc.journal().access_of(&pulled.image_id),
            ImageAccess::Credentials(expected.clone()),
            "the record is never upgraded to Public"
        );
        let reloaded = PullJournal::load(dir.join("store"));
        assert_eq!(
            reloaded.access_of(&pulled.image_id),
            ImageAccess::Credentials(expected)
        );
        let _c = std::fs::remove_dir_all(&dir).is_err();
    }

    #[test]
    fn credential_ids_follow_the_registry_scope() {
        let none = AuthStore::new();
        let secret = br#"{"auths":{"registry.local":{"username":"u","password":"p"}}}"#.to_vec();
        let other = br#"{"auths":{"ghcr.io":{"username":"u","password":"p"}}}"#.to_vec();
        let ids = oci_credential_ids(&none, "registry.local/app:1", &[secret, other.clone()]);
        assert_eq!(ids.len(), 1);
        assert!(ids.iter().all(|i| i.starts_with(POD_CRED_PREFIX)));
        assert!(oci_credential_ids(&none, "registry.local/app:1", &[other]).is_empty());
        let rotated = br#"{"auths":{"registry.local":{"username":"u","password":"q"}}}"#.to_vec();
        assert_ne!(
            oci_credential_ids(&none, "registry.local/app:1", &[rotated]),
            ids
        );
    }

    #[test]
    fn registry_auth_is_the_selected_credential_and_redacted() {
        let none = AuthStore::new();
        let secret =
            br#"{"auths":{"registry.local":{"username":"u","password":"s3cret"}}}"#.to_vec();
        let other = br#"{"auths":{"ghcr.io":{"username":"x","password":"y"}}}"#.to_vec();
        let auth = oci_registry_auth(&none, "registry.local/app:1", &[other.clone(), secret])
            .expect("matching Secret");
        assert_eq!(
            (auth.username.as_str(), auth.password.as_str()),
            ("u", "s3cret")
        );
        let shown = format!("{auth:?}");
        assert!(
            !shown.contains("s3cret") && shown.contains("<redacted>"),
            "{shown}"
        );
        assert_eq!(auth.server_address, "https://registry.local");
        assert!(oci_registry_auth(&none, "registry.local/app:1", &[other]).is_none());
        assert!(oci_registry_auth(&none, "registry.local/app:1", &[]).is_none());
    }

    /// `url.Parse(addr).Host` as Go computes it (a `scheme://` prefix is
    /// required for an authority; `ghcr.io` or `host:5000` alone has none).
    fn go_url_host(addr: &str) -> &str {
        let Some((scheme, rest)) = addr.split_once(':') else {
            return "";
        };
        let valid_scheme = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        match rest.strip_prefix("//") {
            Some(after) if valid_scheme => after.split(['/', '?', '#']).next().unwrap_or(""),
            _ => "",
        }
    }

    /// Containerd `ParseAuth(auth, host)`: whether the credential is
    /// presented to registry `host`.
    fn containerd_presents(auth: &RegistryAuth, host: &str) -> bool {
        auth.server_address.is_empty() || go_url_host(&auth.server_address) == host
    }

    /// Astra R3 P1-10 / R4 P1: the forwarded credential names the selected
    /// registry (`AuthConfig.server_address`) as a URL whose Go-parsed host
    /// is that registry's authority, so containerd presents it to that
    /// registry and never to a mirror or another host.
    #[test]
    fn registry_auth_keeps_the_selected_registry_authority() {
        let none = AuthStore::new();
        let cases = [
            (
                br#"{"auths":{"https://index.docker.io/v1/":{"username":"d","password":"p"}}}"#
                    .to_vec(),
                "library/busybox:1.36",
                "registry-1.docker.io",
            ),
            (
                br#"{"auths":{"ghcr.io":{"username":"g","password":"p"}}}"#.to_vec(),
                "ghcr.io/org/app:1",
                "ghcr.io",
            ),
            (
                br#"{"auths":{"myreg.local:5000":{"username":"m","password":"p"}}}"#.to_vec(),
                "myreg.local:5000/team/app@sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "myreg.local:5000",
            ),
        ];
        let mirrors = ["mirror.gcr.io", "registry.mirror.local:5000", "myreg.local"];
        for (secret, image, authority) in cases {
            let auth = oci_registry_auth(&none, image, &[secret]).expect(image);
            assert_eq!(
                auth.server_address,
                format!("https://{authority}"),
                "{image}"
            );
            assert_eq!(go_url_host(&auth.server_address), authority, "{image}");
            assert!(
                containerd_presents(&auth, authority),
                "{image}: selected registry"
            );
            for mirror in mirrors {
                assert!(
                    !containerd_presents(&auth, mirror),
                    "{image}: mirror {mirror}"
                );
            }
            // The R4 regression: a bare authority has no Go URL host, so
            // even the selected registry would get no credential.
            assert_eq!(go_url_host(authority), "", "{authority}");
        }
    }

    #[test]
    fn only_the_winning_credential_is_credited() {
        let none = AuthStore::new();
        let image = "registry.local/app:1";
        let invalid =
            br#"{"auths":{"registry.local":{"username":"u","password":"WRONG"}}}"#.to_vec();
        let valid = br#"{"auths":{"registry.local":{"username":"u","password":"right"}}}"#.to_vec();
        // The later Secret overrides the earlier one for the same scope: the
        // pull authenticated with `valid` only.
        let used = oci_credential_ids(&none, image, &[invalid.clone(), valid.clone()]);
        assert_eq!(
            used,
            oci_credential_ids(&none, image, std::slice::from_ref(&valid))
        );
        assert_eq!(used.len(), 1);
        let access = merge_access(None, &used);
        // A later pod holding only the overridden (invalid) Secret is denied.
        assert!(!access.allows(&oci_credential_ids(
            &none,
            image,
            std::slice::from_ref(&invalid)
        )));
        assert!(access.allows(&oci_credential_ids(
            &none,
            image,
            std::slice::from_ref(&valid)
        )));
        // Order matters exactly like for the puller.
        assert!(!access.allows(&oci_credential_ids(&none, image, &[valid, invalid])));
    }

    /// R3 P1.8b: a more specific node credential shadows a broader pod
    /// Secret: the presented identity is the node credential (so a node-auth
    /// pull record admits every pod the node credential would authenticate,
    /// and never a pod merely holding the broader Secret).
    #[test]
    fn more_specific_node_credential_is_the_presented_identity() {
        let image = "registry.local/team/app:1";
        let mut node = AuthStore::new();
        node.insert(
            "registry.local/team",
            RegistryCredentials::basic("node", "pw"),
        );
        let broad = br#"{"auths":{"registry.local":{"username":"pod","password":"pw"}}}"#.to_vec();
        let node_id = format!(
            "{NODE_CRED_PREFIX}{}",
            RegistryCredentials::basic("node", "pw").cache_fingerprint()
        );
        assert_eq!(
            oci_credential_ids(&node, image, std::slice::from_ref(&broad)),
            vec![node_id.clone()]
        );
        assert_eq!(oci_credential_ids(&node, image, &[]), vec![node_id.clone()]);
        let access = merge_access(None, &[node_id]);
        assert!(access.allows(&oci_credential_ids(&node, image, &[])));
        assert!(!access.allows(&oci_credential_ids(&AuthStore::new(), image, &[broad])));
    }

    #[tokio::test]
    async fn oci_reclaim_unused_removes_unreferenced_manifests_layers_and_blobs() {
        use std::collections::HashSet;
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = loop {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("rk-oci-reclaim-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                break p;
            }
        };
        let _store = ImageStore::open(&root).expect("open store");
        let keep_hex = "a".repeat(64);
        let drop_hex = "b".repeat(64);
        let keep_cfg = "c".repeat(64);
        let drop_cfg = "d".repeat(64);
        let inflight_blob = "e".repeat(64);
        std::fs::create_dir_all(root.join("layers/sha256").join(&keep_hex)).unwrap();
        std::fs::create_dir_all(root.join("layers/sha256").join(&drop_hex)).unwrap();
        std::fs::write(root.join("blobs/sha256").join(&keep_cfg), b"keep").unwrap();
        std::fs::write(root.join("blobs/sha256").join(&drop_cfg), b"drop").unwrap();
        std::fs::write(root.join("blobs/sha256").join(&inflight_blob), b"pulling").unwrap();
        std::fs::write(
            root.join("manifests/keep.json"),
            format!(
                r#"{{"reference":"registry.local/keep:1","manifest_digest":"sha256:{keep_cfg}","config_digest":"sha256:{keep_cfg}","diff_ids":["sha256:{keep_hex}"]}}"#
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("manifests/drop.json"),
            format!(
                r#"{{"reference":"registry.local/drop:1","manifest_digest":"sha256:{drop_cfg}","config_digest":"sha256:{drop_cfg}","diff_ids":["sha256:{drop_hex}"]}}"#
            ),
        )
        .unwrap();

        let svc = OciImageService::new(&root, RegistryConfig::default()).unwrap();
        let in_use = HashSet::from(["registry.local/keep:1".to_owned()]);
        let removed = svc.reclaim_unused(&in_use).await.unwrap();
        assert_eq!(removed, 1);
        assert!(root.join("manifests/keep.json").exists());
        assert!(!root.join("manifests/drop.json").exists());
        assert!(root.join("layers/sha256").join(&keep_hex).exists());
        assert!(!root.join("layers/sha256").join(&drop_hex).exists());
        assert!(root.join("blobs/sha256").join(&keep_cfg).exists());
        assert!(!root.join("blobs/sha256").join(&drop_cfg).exists());
        assert!(
            root.join("blobs/sha256").join(&inflight_blob).exists(),
            "in-flight pull blob with no manifest yet must not be deleted"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A layer named only by an image-volume GC root (`sha256:<diff_id>`)
    /// survives while the manifest that pulled it is reclaimed: the
    /// read-only overlay of a still-mounted image volume keeps its lowers.
    #[tokio::test]
    async fn oci_reclaim_unused_keeps_layers_pinned_by_image_volume_roots() {
        use std::collections::HashSet;
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = loop {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("rk-oci-ivroot-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                break p;
            }
        };
        let _store = ImageStore::open(&root).expect("open store");
        let mounted = "1".repeat(64);
        let gone = "2".repeat(64);
        let cfg = "3".repeat(64);
        std::fs::create_dir_all(root.join("layers/sha256").join(&mounted)).unwrap();
        std::fs::create_dir_all(root.join("layers/sha256").join(&gone)).unwrap();
        std::fs::write(root.join("blobs/sha256").join(&cfg), b"cfg").unwrap();
        std::fs::write(
            root.join("manifests/vol.json"),
            format!(
                r#"{{"reference":"registry.local/vol:1","manifest_digest":"sha256:{cfg}","config_digest":"sha256:{cfg}","diff_ids":["sha256:{mounted}","sha256:{gone}"]}}"#
            ),
        )
        .unwrap();
        let svc = OciImageService::new(&root, RegistryConfig::default()).unwrap();
        // The pod object is gone; only the persisted record's layer root is.
        let in_use = HashSet::from([format!("sha256:{mounted}")]);
        assert_eq!(svc.reclaim_unused(&in_use).await.unwrap(), 1);
        assert!(!root.join("manifests/vol.json").exists());
        assert!(
            root.join("layers/sha256").join(&mounted).exists(),
            "a lower layer of a mounted image volume must never be reclaimed"
        );
        assert!(!root.join("layers/sha256").join(&gone).exists());
        assert!(!root.join("blobs/sha256").join(&cfg).exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Blocker 9 regression: when a retiring image shares a layer with a
    /// concurrent in-flight pull (whose manifest is not yet published), image
    /// GC removes the retiring image and its exclusive layers while keeping
    /// the pinned shared layer intact through manifest publication.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn oci_reclaim_unused_preserves_shared_layer_pinned_by_concurrent_pull() {
        use rustkube_oci::{
            Digest, LayerCompression, MANIFEST_RECORD_VERSION, Platform, StoredManifestRecord,
            VerifiedLayerDescriptor, platform_record_key,
        };
        use std::collections::HashSet;

        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = loop {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("rk-oci-reclaim-pin-{}-{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                break p;
            }
        };
        let store = ImageStore::open(&root).expect("open store");
        let shared_blob = Digest::sha256(b"shared-layer-compressed");
        let shared_diff = Digest::sha256(b"shared-layer-uncompressed");
        let old_blob = Digest::sha256(b"old-only-compressed");
        let old_diff = Digest::sha256(b"old-only-uncompressed");
        let old_cfg = Digest::sha256(b"old-config");
        let old_manifest = Digest::sha256(b"old-manifest");
        let new_cfg = Digest::sha256(b"new-config");
        let new_manifest = Digest::sha256(b"new-manifest");

        // Populate retiring image A sharing `shared_blob` / `shared_diff`.
        for d in [shared_blob, old_blob, old_cfg, new_cfg] {
            std::fs::write(store.blob_path(d), b"blob-bytes").unwrap();
        }
        for d in [shared_diff, old_diff] {
            std::fs::create_dir_all(store.layer_rootfs_dir(d)).unwrap();
            std::fs::write(store.layer_rootfs_dir(d).join("file.txt"), b"layer").unwrap();
        }
        for (blob, diff) in [(shared_blob, shared_diff), (old_blob, old_diff)] {
            std::fs::write(store.blob_diff_link_path(blob), diff.hex().as_bytes()).unwrap();
        }
        let old_ref = ImageReference::parse("registry.local/retiring:1").unwrap();
        let old_key = platform_record_key(&old_ref, &Platform::host_linux());
        store
            .write_manifest_record(
                &old_key,
                &StoredManifestRecord {
                    record_version: MANIFEST_RECORD_VERSION,
                    reference: old_ref.canonical(),
                    platform: Some(Platform::host_linux()),
                    manifest_digest: old_manifest,
                    config_digest: old_cfg,
                    diff_ids: vec![shared_diff, old_diff],
                    verified_layers: vec![
                        VerifiedLayerDescriptor {
                            blob_digest: shared_blob,
                            diff_id: shared_diff,
                            compression: LayerCompression::Gzip,
                            compressed_size: 10,
                        },
                        VerifiedLayerDescriptor {
                            blob_digest: old_blob,
                            diff_id: old_diff,
                            compression: LayerCompression::Gzip,
                            compressed_size: 10,
                        },
                    ],
                },
            )
            .unwrap();

        // Concurrent in-flight pull of image B reuses `shared_blob` / `shared_diff`
        // and pins them BEFORE its manifest is published.
        let mut pull_pin = store.begin_pull_pin().unwrap();
        pull_pin
            .pin_digests(&[new_manifest, new_cfg, shared_blob, shared_diff])
            .unwrap();

        // Image GC runs concurrently while image A is retiring (not in `in_use`)
        // and image B's manifest is not yet on disk.
        let svc = OciImageService::new(&root, RegistryConfig::default()).unwrap();
        let removed = svc.reclaim_unused(&HashSet::new()).await.unwrap();
        assert_eq!(removed, 1, "retiring image manifest must be removed");
        // Retiring image's exclusive content is deleted.
        assert!(!store.layer_dir(old_diff).exists());
        assert!(!store.blob_path(old_blob).exists());
        assert!(!store.blob_diff_link_path(old_blob).exists());
        // Shared layer + blob pinned by the in-flight pull MUST survive GC!
        assert!(
            store
                .layer_rootfs_dir(shared_diff)
                .join("file.txt")
                .exists(),
            "shared unpacked layer must survive concurrent GC while pinned"
        );
        assert!(
            store.blob_path(shared_blob).exists(),
            "shared compressed blob must survive concurrent GC while pinned"
        );
        assert!(
            store.blob_diff_link_path(shared_blob).exists(),
            "shared blob_diff_link must survive concurrent GC while pinned"
        );

        // Image B publishes its manifest, then drops its pull pin.
        let new_ref = ImageReference::parse("registry.local/incoming:2").unwrap();
        let new_key = platform_record_key(&new_ref, &Platform::host_linux());
        store
            .write_manifest_record(
                &new_key,
                &StoredManifestRecord {
                    record_version: MANIFEST_RECORD_VERSION,
                    reference: new_ref.canonical(),
                    platform: Some(Platform::host_linux()),
                    manifest_digest: new_manifest,
                    config_digest: new_cfg,
                    diff_ids: vec![shared_diff],
                    verified_layers: vec![VerifiedLayerDescriptor {
                        blob_digest: shared_blob,
                        diff_id: shared_diff,
                        compression: LayerCompression::Gzip,
                        compressed_size: 10,
                    }],
                },
            )
            .unwrap();
        drop(pull_pin);

        // Subsequent GC keeping incoming:2 preserves shared layer; GC with
        // empty in_use removes incoming:2 and finally reclaims shared layer.
        let keep_new = HashSet::from(["registry.local/incoming:2".to_owned()]);
        assert_eq!(svc.reclaim_unused(&keep_new).await.unwrap(), 0);
        assert!(
            store
                .layer_rootfs_dir(shared_diff)
                .join("file.txt")
                .exists()
        );
        assert_eq!(svc.reclaim_unused(&HashSet::new()).await.unwrap(), 1);
        assert!(!store.layer_dir(shared_diff).exists());
        assert!(!store.blob_path(shared_blob).exists());

        std::fs::remove_dir_all(&root).unwrap();
    }
}
