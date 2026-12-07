//! High-level spec-strict CNI 1.0/1.1 runtime orchestrator.
//!
//! Coordinates lexicographical config discovery, per-sandbox concurrency
//! locking (keyed by `container_id` with a writer-preferring GC barrier),
//! Tailscale/underlay validation & MTU clamping, write-ahead intent journaling
//! (`pending` -> `committed`, durable `deleting` intent), forward `ADD`,
//! strict reverse `DEL`, `CHECK`, CNI 1.1.0 `STATUS` / `GC`, and crash recovery.

use std::collections::HashSet;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use crate::config::{
    NetworkConfigList, discover_default_network, discover_default_network_strict,
    discover_network_configs,
};
use crate::error::{CniError, CniErrorKind};
use crate::exec::{DEFAULT_BIN_DIR, DEFAULT_TIMEOUT, ExecEnv, PluginExecutor};
use crate::journal::{DEFAULT_STATE_DIR, JournalEntry, ResultJournal};
use crate::lock::SandboxLocker;
use crate::mtu::{
    DEFAULT_FLANNEL_NET_CONF_PATH, DEFAULT_SYSFS_NET_DIR, MtuPolicy, ResolvedMtuPlan,
    apply_plugin_config_mtu, apply_pod_route_mtu_clamp, resolve_mtu_plan,
    validate_network_for_underlay_with_flannel_conf,
};
use crate::netns::{DEFAULT_NETNS_DIR, NetnsManager, netns_is_proven_dead};
use crate::types::{Attachment, CniCommand, CniResult, CniVersion, ValidAttachment, VersionInfo};

/// Default CNI configuration directory.
pub const DEFAULT_CONF_DIR: &str = "/etc/cni/net.d";

/// Deterministic crash-injection hooks for testing write-ahead journal recovery.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum FailPoint {
    /// Normal execution (no crash injected).
    #[default]
    None,
    /// Simulate an abrupt crash immediately after plugin `idx` finishes `ADD`
    /// (without running rollback or committing the journal).
    AfterPluginAdd(usize),
    /// Simulate an abrupt crash after the entire `ADD` plugin chain has
    /// succeeded (e.g., `host-local` IPAM has already allocated an IP on disk!)
    /// and **before** the atomic `pending` -> `committed` journal rename.
    AfterAddBeforeCommit,
    /// Simulate an abrupt crash right after persisting the durable `.deleting`
    /// intent and before running reverse `DEL`.
    AfterDeletingIntent,
    /// Simulate an abrupt crash immediately after plugin `idx` finishes `DEL`
    /// during reverse teardown (leaving `.deleting` on disk).
    AfterPluginDel(usize),
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum DelErrorMode {
    /// Normal `DEL`: stop on first plugin error, preserving journal records for retry.
    StopOnFirstError,
    /// Rollback / crash-recovery / GC stale teardown: attempt all remaining plugins
    /// in reverse order and report errors so journal is retained on failure.
    BestEffortContinue,
}

/// Configuration for [`CniRuntime`].
#[derive(Clone, Debug)]
pub struct CniRuntimeConfig {
    /// Directory containing CNI `.conflist`, `.conf`, and `.json` files (default `/etc/cni/net.d`).
    pub conf_dir: PathBuf,
    /// Ordered directories searched for CNI plugin binaries (default `["/opt/cni/bin"]`).
    pub bin_dirs: Vec<PathBuf>,
    /// Directory for durable write-ahead intent journals and committed results
    /// (default `/var/lib/cni/results`).
    pub state_dir: PathBuf,
    /// Directory where `nsfs` network namespaces are pinned (default `/run/netns`).
    pub netns_dir: PathBuf,
    /// Per-plugin subprocess execution deadline (default 30s).
    pub timeout: Duration,
    /// Underlay MTU detection and clamping policy (default `Auto` with ADR-023 per-route `RTAX_MTU`).
    pub mtu_policy: MtuPolicy,
    /// Sysfs net directory used to probe underlay MTU/type (default `/sys/class/net`).
    pub sysfs_net_dir: PathBuf,
    /// Stock Flannel `net-conf.json` path checked for `Backend.Type == "host-gw"`
    /// over L3 TUN underlays (default `/etc/kube-flannel/net-conf.json`).
    pub flannel_net_conf_path: PathBuf,
}

impl Default for CniRuntimeConfig {
    fn default() -> Self {
        Self {
            conf_dir: PathBuf::from(DEFAULT_CONF_DIR),
            bin_dirs: vec![PathBuf::from(DEFAULT_BIN_DIR)],
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            netns_dir: PathBuf::from(DEFAULT_NETNS_DIR),
            timeout: DEFAULT_TIMEOUT,
            mtu_policy: MtuPolicy::default(),
            sysfs_net_dir: PathBuf::from(DEFAULT_SYSFS_NET_DIR),
            flannel_net_conf_path: PathBuf::from(DEFAULT_FLANNEL_NET_CONF_PATH),
        }
    }
}

/// Summary returned by [`CniRuntime::recover_pending`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RecoveryReport {
    /// Uncommitted `.pending` or interrupted `.deleting` entries torn down via strict reverse `DEL`.
    pub reclaimed: Vec<ValidAttachment>,
    /// Stale `.pending` files whose committed record already existed (unlinked without teardown).
    pub finalized_stale_pending: Vec<ValidAttachment>,
    /// Entries whose recovery `DEL` failed (their journal files remain on disk for retry).
    pub failed: Vec<(ValidAttachment, String)>,
    /// Corrupt `.pending` / `.deleting` files quarantined individually without aborting recovery.
    pub quarantined_corrupt: Vec<(PathBuf, String)>,
}

/// Spec-strict CNI 1.0.0 / 1.1.0 runtime orchestrator (`libcni` equivalent).
#[derive(Debug)]
pub struct CniRuntime {
    cfg: CniRuntimeConfig,
    executor: PluginExecutor,
    journal: ResultJournal,
    netns: NetnsManager,
    locker: SandboxLocker,
}

impl CniRuntime {
    /// Construct a new [`CniRuntime`] from `cfg`.
    pub fn new(cfg: CniRuntimeConfig) -> Self {
        let executor = PluginExecutor::new(cfg.bin_dirs.clone(), cfg.timeout);
        let journal = ResultJournal::new(cfg.state_dir.clone());
        let netns = NetnsManager::new(cfg.netns_dir.clone());
        Self {
            cfg,
            executor,
            journal,
            netns,
            locker: SandboxLocker::new(),
        }
    }

    /// Access the active runtime configuration.
    pub fn config(&self) -> &CniRuntimeConfig {
        &self.cfg
    }

    /// Access the durable write-ahead [`ResultJournal`].
    pub fn journal(&self) -> &ResultJournal {
        &self.journal
    }

    /// Access the pure-syscall [`NetnsManager`].
    pub fn netns(&self) -> &NetnsManager {
        &self.netns
    }

    /// Discover the default network configuration (first valid file in lexicographical filename order).
    pub fn discover_default_network(&self) -> Result<NetworkConfigList, CniError> {
        discover_default_network(&self.cfg.conf_dir)
    }

    /// Fail-closed default-network discovery
    /// ([`crate::config::discover_default_network_strict`]): a corrupt first
    /// config file is `Err`, never skipped in favour of a later one.
    pub fn discover_default_network_strict(&self) -> Result<NetworkConfigList, CniError> {
        discover_default_network_strict(&self.cfg.conf_dir)
    }

    /// Discover all valid network configurations in lexicographical filename order.
    pub fn discover_all_networks(&self) -> Result<Vec<NetworkConfigList>, CniError> {
        discover_network_configs(&self.cfg.conf_dir)
    }

    /// Resolve the current underlay & pod MTU clamping plan from sysfs.
    pub fn resolve_mtu_plan(&self) -> Result<ResolvedMtuPlan, CniError> {
        resolve_mtu_plan(&self.cfg.mtu_policy, &self.cfg.sysfs_net_dir)
    }

    /// Query a plugin's supported CNI versions via `CNI_COMMAND=VERSION` (mtime-cached).
    pub fn version(&self, plugin_type: &str) -> Result<VersionInfo, CniError> {
        self.executor.query_version(plugin_type)
    }

    /// Attach a sandbox to `config` by executing the plugin chain in forward order (`ADD`),
    /// with write-ahead intent journaling, underlay validation, and automatic MTU clamping.
    pub fn add(
        &self,
        config: &NetworkConfigList,
        attachment: &Attachment,
    ) -> Result<CniResult, CniError> {
        self.add_with_failpoint(config, attachment, FailPoint::None)
    }

    /// Same as [`Self::add`], with an explicit [`FailPoint`] for crash-recovery testing.
    pub fn add_with_failpoint(
        &self,
        config: &NetworkConfigList,
        attachment: &Attachment,
        failpoint: FailPoint,
    ) -> Result<CniResult, CniError> {
        validate_attachment_for_add(attachment)?;
        let _guard = self.locker.lock_sandbox(&attachment.container_id);

        // 0. Under the per-sandbox lock, check if this attachment already has an
        //    incomplete DEL or an existing committed record BEFORE touching plugin 0.
        //    Retrying ADD on an already-committed attachment converges on the cached
        //    result and NEVER runs rollback DEL against a live attachment!
        if self
            .journal
            .load_deleting(&config.name, &attachment.container_id, &attachment.ifname)?
            .is_some()
        {
            return Err(CniError::journal(
                "ADD",
                format!(
                    "attachment network='{}' container='{}' ifname='{}' has an incomplete DEL in progress; finish DEL or run recover_pending first",
                    config.name, attachment.container_id, attachment.ifname
                ),
            ));
        }

        if let Some(committed) = self.journal.load_committed(
            &config.name,
            &attachment.container_id,
            &attachment.ifname,
        )? {
            // Remove any leftover stale `.pending` file for this committed attachment.
            self.journal.remove_pending(
                &config.name,
                &attachment.container_id,
                &attachment.ifname,
            )?;
            return committed.result.ok_or_else(|| {
                CniError::journal(
                    "ADD",
                    format!(
                        "committed journal record for network='{}' container='{}' ifname='{}' is missing cached result",
                        config.name, attachment.container_id, attachment.ifname
                    ),
                )
            });
        }

        // 1. Probe underlay, reject incompatible configs (e.g. flannel host-gw over L3 TUN tailscale0),
        //    and apply plugin-config MTU clamp if selected.
        let mtu_plan = self.resolve_mtu_plan()?;
        validate_network_for_underlay_with_flannel_conf(
            config,
            mtu_plan.underlay.as_ref(),
            Some(&self.cfg.flannel_net_conf_path),
        )?;
        let mut effective_config = apply_plugin_config_mtu(config, &mtu_plan);

        // 2. Negotiate / validate that all plugins support a compatible CNI version
        //    (handling both `cniVersion` and `cniVersions`) before mutating state.
        effective_config.cni_version = self.negotiate_chain_version(&effective_config, None)?;

        let cni_args = attachment.pod_args.to_cni_args()?;
        let netns_str = attachment.netns.to_string_lossy().into_owned();

        // 3. Before writing a new `.pending` intent, resolve any existing unresolved
        //    `.pending` record for `(network, container_id, ifname)` via reverse `DEL`
        //    using its saved config/args/IPAM dataDir and clear it so retrying `ADD`
        //    with a different config (e.g. a new IPAM dataDir) never leaks the prior lease.
        if let Some(existing_pending) = self.journal.load_pending(
            &effective_config.name,
            &attachment.container_id,
            &attachment.ifname,
        )? {
            let pending_att = existing_pending.to_attachment();
            let pending_cni_args = pending_att.pod_args.to_cni_args()?;
            let last_idx = existing_pending.config_list.plugins.len().saturating_sub(1);
            self.exec_reverse_del(
                &existing_pending.config_list,
                last_idx,
                &pending_att,
                &pending_cni_args,
                existing_pending.result.as_ref(),
                DelErrorMode::BestEffortContinue,
                FailPoint::None,
            )?;
            self.journal.remove_pending(
                &existing_pending.network_name,
                &existing_pending.container_id,
                &existing_pending.ifname,
            )?;
        }

        // 4. Write-ahead intent journal BEFORE plugin 0 executes (fsync + atomic rename + dir fsync).
        let mut journal_entry = JournalEntry::new_pending(&effective_config, attachment);
        self.journal.write_pending(&journal_entry)?;

        // 4. Execute plugin chain in strict forward order (0..N), threading prevResult.
        let mut final_result = self.exec_forward_add_chain(
            &effective_config,
            attachment,
            &netns_str,
            &cni_args,
            &mut journal_entry,
            failpoint,
        )?;

        // 5. Apply ADR-023 per-route RTAX_MTU clamping inside the pod netns (keeping veth 1500+GSO/GRO).
        if let Err(clamp_err) = apply_pod_route_mtu_clamp(&attachment.netns, &mtu_plan) {
            let last_idx = effective_config.plugins.len().saturating_sub(1);
            let rollback_res = self.exec_reverse_del(
                &effective_config,
                last_idx,
                attachment,
                &cni_args,
                Some(&final_result),
                DelErrorMode::BestEffortContinue,
                FailPoint::None,
            );
            if rollback_res.is_ok() {
                // Best-effort cleanup while returning `clamp_err`; any surviving `.pending`
                // record is cleaned up idempotently by `recover_pending()`.
                drop(self.journal.remove_pending(
                    &effective_config.name,
                    &attachment.container_id,
                    &attachment.ifname,
                ));
            }
            return Err(clamp_err);
        }

        // Reflect clamped route MTU in the returned CniResult routes if applicable.
        if let Some(clamp_mtu) = mtu_plan.clamp_mtu {
            for route in &mut final_result.routes {
                if route.mtu.is_none_or(|m| m > clamp_mtu) {
                    route.mtu = Some(clamp_mtu);
                }
            }
        }

        // 6. Crash-injection point right after ADD succeeded (IPAM allocated!) and BEFORE journal commit.
        if failpoint == FailPoint::AfterAddBeforeCommit {
            return Err(CniError::new(CniErrorKind::SimulatedCrash {
                point: "AfterAddBeforeCommit",
            }));
        }

        // 7. Atomically commit the durable journal record (`pending` -> `committed` + fsync).
        self.journal.commit(&journal_entry, final_result.clone())?;
        Ok(final_result)
    }

    fn exec_forward_add_chain(
        &self,
        effective_config: &NetworkConfigList,
        attachment: &Attachment,
        netns_str: &str,
        cni_args: &str,
        journal_entry: &mut JournalEntry,
        failpoint: FailPoint,
    ) -> Result<CniResult, CniError> {
        let mut prev_result: Option<CniResult> = None;
        for (idx, plugin) in effective_config.plugins.iter().enumerate() {
            let step_res: Result<CniResult, CniError> = (|| {
                let stdin_bytes = effective_config.build_plugin_stdin(
                    plugin,
                    prev_result.as_ref(),
                    Some(&attachment.runtime_config),
                    None,
                )?;
                let env = ExecEnv {
                    command: CniCommand::Add,
                    container_id: Some(&attachment.container_id),
                    netns: Some(netns_str),
                    ifname: Some(&attachment.ifname),
                    cni_args: Some(cni_args),
                };
                let out = self
                    .executor
                    .exec(&plugin.plugin_type, &env, &stdin_bytes)?;
                serde_json::from_slice(&out.stdout).map_err(|e| {
                    CniError::json(
                        format!("decode CNI ADD result from '{}'", plugin.plugin_type),
                        e,
                    )
                })
            })();

            match step_res {
                Ok(parsed) => {
                    prev_result = Some(parsed);
                    journal_entry.completed_plugins = idx + 1;
                    journal_entry.result = prev_result.clone();

                    if failpoint == FailPoint::AfterPluginAdd(idx) {
                        // Persist partial progress and abort WITHOUT cleanup to simulate SIGKILL!
                        self.journal.write_pending(journal_entry)?;
                        return Err(CniError::new(CniErrorKind::SimulatedCrash {
                            point: "AfterPluginAdd",
                        }));
                    }
                }
                Err(add_err) => {
                    // Roll back in strict reverse order including plugin `idx` (which may have
                    // partially allocated IPAM state before failing or returning invalid JSON).
                    let rollback_res = self.exec_reverse_del(
                        effective_config,
                        idx,
                        attachment,
                        cni_args,
                        prev_result.as_ref(),
                        DelErrorMode::BestEffortContinue,
                        FailPoint::None,
                    );
                    if rollback_res.is_ok() {
                        // Best-effort cleanup while returning `add_err`; any surviving `.pending`
                        // record is cleaned up idempotently by `recover_pending()`.
                        drop(self.journal.remove_pending(
                            &effective_config.name,
                            &attachment.container_id,
                            &attachment.ifname,
                        ));
                    }
                    // If rollback failed, keep `.pending` on disk so `recover_pending()` retries!
                    return Err(add_err);
                }
            }
        }

        Ok(prev_result.unwrap_or_else(|| CniResult {
            cni_version: effective_config.cni_version.clone(),
            ..Default::default()
        }))
    }

    /// Detach a sandbox from `config` by executing the plugin chain in **strict
    /// reverse order** (`N-1` down to `0`), persisting a durable `.deleting` intent
    /// before teardown and replaying saved journaled `config_list`, `prevResult`,
    /// `pod_args`, `runtime_config`, and `netns` (omitting `CNI_NETNS` if the
    /// netns path no longer exists). A plugin that rejects a `CNI_NETNS` which
    /// `statfs` proves is no namespace (a dead pin: the empty mountpoint file
    /// of a detached `nsfs` bind mount, [`crate::netns_is_proven_dead`]) is
    /// retried once without it, so IPAM is still released.
    ///
    /// Normal `DEL` stops on the first plugin error, retaining journal records so
    /// retries or [`Self::recover_pending`] can complete teardown cleanly.
    pub fn del(&self, config: &NetworkConfigList, attachment: &Attachment) -> Result<(), CniError> {
        self.del_with_failpoint(config, attachment, FailPoint::None)
    }

    /// Same as [`Self::del`], with an explicit [`FailPoint`] for interrupted-DEL testing.
    pub fn del_with_failpoint(
        &self,
        config: &NetworkConfigList,
        attachment: &Attachment,
        failpoint: FailPoint,
    ) -> Result<(), CniError> {
        validate_attachment_ids(attachment)?;
        let _guard = self.locker.lock_sandbox(&attachment.container_id);

        // A corrupt **committed** record (undecodable, or contradicting its
        // suffix) is an unreadable cached result, not a reason to refuse
        // teardown: `DEL` proceeds idempotently with the caller's network
        // config and no cached `prevResult`, and the corrupt record is
        // removed only once `DEL` succeeded.
        //
        // A corrupt `.deleting` or `.pending` **intent** is NEVER discarded:
        // it may carry the only record of the config list / IPAM `dataDir`
        // that allocated the lease, so running a replacement chain and
        // overwriting it would leak the original allocation. `DEL` fails
        // (the intent is left untouched) until an operator repairs it.
        // A non-regular record (symlink, FIFO, socket, device, directory) is
        // corrupt ([`CniErrorKind::MalformedRecord`], detected without ever
        // blocking on it); transient I/O errors always fail the `DEL`.
        let mut corrupt_committed = false;
        let deleting = self.journal.load_deleting(
            &config.name,
            &attachment.container_id,
            &attachment.ifname,
        )?;
        let pending = self.journal.load_pending(
            &config.name,
            &attachment.container_id,
            &attachment.ifname,
        )?;
        let committed = match tolerate_corrupt(self.journal.load_committed(
            &config.name,
            &attachment.container_id,
            &attachment.ifname,
        ))? {
            Some(entry) => entry,
            None => {
                corrupt_committed = true;
                None
            }
        };

        // Prefer the journaled record (`deleting` -> `committed` -> `pending`) so
        // restart teardown replays exact recorded `config_list`, `prevResult`, `pod_args`,
        // `runtime_config`, and `netns` verbatim (using caller `pod_args`/`runtime_config`
        // only when no journal record exists).
        let journaled = deleting
            .as_ref()
            .or(committed.as_ref())
            .or(pending.as_ref());
        let effective_config = journaled.map_or(config, |e| &e.config_list);
        let prev_result = deleting
            .as_ref()
            .and_then(|e| e.result.as_ref())
            .or_else(|| committed.as_ref().and_then(|e| e.result.as_ref()))
            .or_else(|| pending.as_ref().and_then(|e| e.result.as_ref()));
        let effective_attachment = match journaled {
            Some(entry) => entry.merge_with_caller(attachment),
            None => attachment.clone(),
        };

        let cni_args = effective_attachment.pod_args.to_cni_args()?;

        // Persist durable `.deleting` intent BEFORE executing reverse DEL so an
        // interrupted DEL is always replayed by `recover_pending()`.
        let deleting_entry = JournalEntry::new_deleting(
            effective_config,
            &effective_attachment,
            prev_result.cloned(),
        );
        self.journal.write_deleting(&deleting_entry)?;
        // The attachment is now `PendingDel`: drop the committed marker so a
        // crash mid-DEL never leaves a live-looking committed result behind
        // (a restarted kubelet would otherwise adopt the half-torn-down
        // network). The `.deleting` record carries the recorded config,
        // `prevResult`, `pod_args` and netns, so `DEL` replay is unaffected.
        // A corrupt committed record (never live-looking: strict scans report
        // it as malformed) is kept until `DEL` succeeded.
        if !corrupt_committed || deleting_entry.network_name != config.name {
            self.journal.remove_committed(
                &deleting_entry.network_name,
                &attachment.container_id,
                &attachment.ifname,
            )?;
        }

        if failpoint == FailPoint::AfterDeletingIntent {
            return Err(CniError::new(CniErrorKind::SimulatedCrash {
                point: "AfterDeletingIntent",
            }));
        }

        let last_idx = effective_config.plugins.len().saturating_sub(1);
        self.exec_reverse_del(
            effective_config,
            last_idx,
            &effective_attachment,
            &cni_args,
            prev_result,
            DelErrorMode::StopOnFirstError,
            failpoint,
        )?;

        // Remove committed and pending first, and remove `.deleting` LAST so any
        // crash mid-cleanup still triggers idempotent replay on restart.
        self.journal.remove_committed(
            &config.name,
            &attachment.container_id,
            &attachment.ifname,
        )?;
        self.journal
            .remove_pending(&config.name, &attachment.container_id, &attachment.ifname)?;
        self.journal
            .remove_deleting(&config.name, &attachment.container_id, &attachment.ifname)?;
        Ok(())
    }

    /// Verify a live attachment via CNI `CHECK` in forward order, supplying the
    /// persisted `prevResult`, `pod_args`, `runtime_config`, and `netns` from disk.
    /// Honors `config.disable_check`.
    pub fn check(
        &self,
        config: &NetworkConfigList,
        attachment: &Attachment,
    ) -> Result<(), CniError> {
        if config.disable_check {
            return Ok(());
        }
        validate_attachment_ids(attachment)?;

        let _guard = self.locker.lock_sandbox(&attachment.container_id);
        let cached = self
            .journal
            .load_committed(&config.name, &attachment.container_id, &attachment.ifname)?
            .ok_or_else(|| {
                CniError::journal(
                    "CHECK",
                    format!(
                        "no committed CNI result cached for network='{}' container='{}' ifname='{}'",
                        config.name, attachment.container_id, attachment.ifname
                    ),
                )
            })?;

        let prev_result = cached.result.as_ref().ok_or_else(|| {
            CniError::journal(
                "CHECK",
                format!(
                    "committed CNI record missing result for network='{}' container='{}' ifname='{}'",
                    config.name, attachment.container_id, attachment.ifname
                ),
            )
        })?;

        let effective_config = &cached.config_list;
        let ver = effective_config.parsed_version()?;
        if !ver.supports_check() {
            return Err(CniError::new(CniErrorKind::UnsupportedVersion {
                required: ">= 0.4.0".to_string(),
                found: effective_config.cni_version.clone(),
            }));
        }

        let effective_attachment = cached.merge_with_caller(attachment);
        validate_attachment_for_add(&effective_attachment)?;

        let cni_args = effective_attachment.pod_args.to_cni_args()?;
        let netns_str = effective_attachment.netns.to_string_lossy().into_owned();

        for plugin in &effective_config.plugins {
            let stdin_bytes = effective_config.build_plugin_stdin(
                plugin,
                Some(prev_result),
                Some(&effective_attachment.runtime_config),
                None,
            )?;
            let env = ExecEnv {
                command: CniCommand::Check,
                container_id: Some(&effective_attachment.container_id),
                netns: Some(&netns_str),
                ifname: Some(&effective_attachment.ifname),
                cni_args: Some(&cni_args),
            };
            self.executor
                .exec(&plugin.plugin_type, &env, &stdin_bytes)?;
        }

        Ok(())
    }

    /// Run CNI 1.1.0 `STATUS` across all plugins in `config` in forward order.
    pub fn status(&self, config: &NetworkConfigList) -> Result<(), CniError> {
        let mut effective_config = config.clone();
        effective_config.cni_version =
            self.negotiate_chain_version(&effective_config, Some(CniVersion::V1_1_0))?;

        for plugin in &effective_config.plugins {
            let stdin_bytes = effective_config.build_plugin_stdin(plugin, None, None, None)?;
            let env = ExecEnv::for_command(CniCommand::Status);
            self.executor
                .exec(&plugin.plugin_type, &env, &stdin_bytes)?;
        }
        Ok(())
    }

    /// Run CNI 1.1.0 `GC` under the writer-preferring exclusive GC barrier:
    ///
    /// 1. For every cached committed attachment belonging to `config.name` that
    ///    is **not** in `valid_attachments`, execute reverse `DEL` using its
    ///    journaled parameters (`config_list`, `prevResult`, `pod_args`,
    ///    `runtime_config`, and `netns` if it still exists else omitted), and
    ///    remove the committed record **only** if `DEL` succeeds.
    /// 2. Execute plugin `GC` in **configuration (forward) order**, injecting
    ///    both `cni.dev/valid-attachments` and `cni.dev/attachments`, collecting
    ///    all errors across the chain.
    pub fn gc(
        &self,
        config: &NetworkConfigList,
        valid_attachments: &[ValidAttachment],
    ) -> Result<(), CniError> {
        if config.disable_gc {
            return Ok(());
        }

        // Writer-preferring exclusive barrier: block new operations immediately and
        // wait for all in-flight operations to drain before GC runs.
        let _gc_guard = self.locker.lock_gc();

        let live: HashSet<(&str, &str)> = valid_attachments
            .iter()
            .map(|va| (va.container_id.as_str(), va.ifname.as_str()))
            .collect();

        let mut errors: Vec<CniError> = Vec::new();

        // 1. Reclaim stale cached committed attachments via reverse DEL (using each
        //    entry's own saved `config_list`) BEFORE negotiating versions / running
        //    plugin `GC` on the current config, so a newly added missing plugin in the
        //    current config never blocks reclaiming old attachments' IPAM leases.
        for entry in self.journal.list_committed_for_network(&config.name)? {
            if live.contains(&(entry.container_id.as_str(), entry.ifname.as_str())) {
                continue;
            }

            let att = entry.to_attachment();
            let cni_args = match att.pod_args.to_cni_args() {
                Ok(a) => a,
                Err(err) => {
                    errors.push(err);
                    continue;
                }
            };

            let deleting_entry =
                JournalEntry::new_deleting(&entry.config_list, &att, entry.result.clone());
            if let Err(err) = self.journal.write_deleting(&deleting_entry) {
                errors.push(err);
                continue;
            }

            let last_idx = entry.config_list.plugins.len().saturating_sub(1);
            match self.exec_reverse_del(
                &entry.config_list,
                last_idx,
                &att,
                &cni_args,
                entry.result.as_ref(),
                DelErrorMode::BestEffortContinue,
                FailPoint::None,
            ) {
                Ok(()) => {
                    if let Err(err) = self.journal.remove_committed(
                        &entry.network_name,
                        &entry.container_id,
                        &entry.ifname,
                    ) {
                        errors.push(err);
                        continue;
                    }
                    if let Err(err) = self.journal.remove_pending(
                        &entry.network_name,
                        &entry.container_id,
                        &entry.ifname,
                    ) {
                        errors.push(err);
                    }
                    if let Err(err) = self.journal.remove_deleting(
                        &entry.network_name,
                        &entry.container_id,
                        &entry.ifname,
                    ) {
                        errors.push(err);
                    }
                }
                Err(err) => {
                    // Preserve the committed & deleting records so future GC / recovery retries!
                    errors.push(err);
                }
            }
        }

        // 2. Negotiate CNI >= 1.1.0 for the current config and run plugin `GC` in
        //    configuration (forward) order, collecting all errors.
        let mut effective_config = config.clone();
        match self.negotiate_chain_version(&effective_config, Some(CniVersion::V1_1_0)) {
            Ok(negotiated) => {
                effective_config.cni_version = negotiated;
                for plugin in &effective_config.plugins {
                    let stdin_bytes = match effective_config.build_plugin_stdin(
                        plugin,
                        None,
                        None,
                        Some(valid_attachments),
                    ) {
                        Ok(b) => b,
                        Err(err) => {
                            errors.push(err);
                            continue;
                        }
                    };
                    let env = ExecEnv::for_command(CniCommand::Gc);
                    if let Err(err) = self.executor.exec(&plugin.plugin_type, &env, &stdin_bytes) {
                        errors.push(err);
                    }
                }
            }
            Err(err) => {
                errors.push(err);
            }
        }

        if errors.is_empty() {
            return Ok(());
        }
        if errors.len() == 1 {
            if let Some(err) = errors.pop() {
                return Err(err);
            }
        }
        let combined = errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        Err(CniError::journal(
            "GC",
            format!("{} GC errors: {combined}", errors.len()),
        ))
    }

    /// Scan `state_dir` for interrupted `.deleting` and uncommitted `.pending`
    /// write-ahead intent entries left behind by a prior crash, quarantine any
    /// corrupt files individually, and reclaim resources via strict reverse `DEL`.
    pub fn recover_pending(&self) -> Result<RecoveryReport, CniError> {
        let deleting_scan = self.journal.scan_deleting_with_quarantine()?;
        let pending_scan = self.journal.scan_pending_with_quarantine()?;

        let mut report = RecoveryReport::default();
        report.quarantined_corrupt.extend(deleting_scan.quarantined);
        report.quarantined_corrupt.extend(pending_scan.quarantined);

        // 1. Replay interrupted `.deleting` entries first.
        for entry in deleting_scan.entries {
            self.recover_deleting_entry(&entry, &mut report)?;
        }

        // 2. Replay uncommitted `.pending` entries.
        for entry in pending_scan.entries {
            self.recover_pending_entry(&entry, &mut report)?;
        }

        Ok(report)
    }

    fn recover_deleting_entry(
        &self,
        entry: &JournalEntry,
        report: &mut RecoveryReport,
    ) -> Result<(), CniError> {
        let _guard = self.locker.lock_sandbox(&entry.container_id);
        let va = ValidAttachment {
            container_id: entry.container_id.clone(),
            ifname: entry.ifname.clone(),
        };

        let Some(current) =
            self.journal
                .load_deleting(&entry.network_name, &entry.container_id, &entry.ifname)?
        else {
            return Ok(());
        };

        let attachment = current.to_attachment();
        let cni_args = attachment.pod_args.to_cni_args().unwrap_or_default();
        let last_idx = current.config_list.plugins.len().saturating_sub(1);

        match self.exec_reverse_del(
            &current.config_list,
            last_idx,
            &attachment,
            &cni_args,
            current.result.as_ref(),
            DelErrorMode::BestEffortContinue,
            FailPoint::None,
        ) {
            Ok(()) => {
                self.journal.remove_committed(
                    &current.network_name,
                    &current.container_id,
                    &current.ifname,
                )?;
                self.journal.remove_pending(
                    &current.network_name,
                    &current.container_id,
                    &current.ifname,
                )?;
                self.journal.remove_deleting(
                    &current.network_name,
                    &current.container_id,
                    &current.ifname,
                )?;
                report.reclaimed.push(va);
            }
            Err(err) => {
                report.failed.push((va, err.to_string()));
            }
        }
        Ok(())
    }

    fn recover_pending_entry(
        &self,
        entry: &JournalEntry,
        report: &mut RecoveryReport,
    ) -> Result<(), CniError> {
        let _guard = self.locker.lock_sandbox(&entry.container_id);
        let va = ValidAttachment {
            container_id: entry.container_id.clone(),
            ifname: entry.ifname.clone(),
        };

        // Re-check under the lock in case `.deleting` replay or another caller removed it.
        let Some(current) =
            self.journal
                .load_pending(&entry.network_name, &entry.container_id, &entry.ifname)?
        else {
            return Ok(());
        };

        // If an unresolved `.deleting` record exists for the same key, defer
        // to it. A corrupt sibling record of this key is never "absent":
        // this entry is reported failed (left for an operator) instead of
        // replaying a `DEL` that may race the corrupt record's owner — and
        // instead of aborting recovery of every other sandbox.
        let deleting = self.journal.load_deleting(
            &current.network_name,
            &current.container_id,
            &current.ifname,
        );
        let committed = self.journal.load_committed(
            &current.network_name,
            &current.container_id,
            &current.ifname,
        );
        let (deleting, committed) = match (deleting, committed) {
            (Ok(d), Ok(c)) => (d, c),
            (Err(e), _) | (_, Err(e)) if e.is_corrupt_record() => {
                report.failed.push((va, e.to_string()));
                return Ok(());
            }
            (Err(e), _) | (_, Err(e)) => return Err(e),
        };
        if deleting.is_some() {
            return Ok(());
        }

        // If the committed record already exists, the crash happened right after
        // atomic commit and before unlinking `.pending` — simply remove `.pending`.
        if committed.is_some() {
            self.journal.remove_pending(
                &current.network_name,
                &current.container_id,
                &current.ifname,
            )?;
            report.finalized_stale_pending.push(va);
            return Ok(());
        }

        // Otherwise, the crash happened during ADD or between ADD and commit.
        // Run strict reverse DEL across the entire effective plugin chain so every
        // plugin (especially IPAM like `host-local`) reclaims any allocated state.
        let attachment = current.to_attachment();
        let cni_args = attachment.pod_args.to_cni_args().unwrap_or_default();
        let last_idx = current.config_list.plugins.len().saturating_sub(1);

        match self.exec_reverse_del(
            &current.config_list,
            last_idx,
            &attachment,
            &cni_args,
            current.result.as_ref(),
            DelErrorMode::BestEffortContinue,
            FailPoint::None,
        ) {
            Ok(()) => {
                self.journal.remove_pending(
                    &current.network_name,
                    &current.container_id,
                    &current.ifname,
                )?;
                report.reclaimed.push(va);
            }
            Err(err) => {
                // Retain `.pending` on disk so a subsequent recovery pass can retry.
                report.failed.push((va, err.to_string()));
            }
        }
        Ok(())
    }

    fn negotiate_chain_version(
        &self,
        config: &NetworkConfigList,
        min_required: Option<CniVersion>,
    ) -> Result<String, CniError> {
        let candidates = config.candidate_versions()?;
        let eligible: Vec<CniVersion> = match min_required {
            Some(min_ver) => candidates.into_iter().filter(|v| *v >= min_ver).collect(),
            None => candidates,
        };
        if eligible.is_empty() {
            return Err(CniError::new(CniErrorKind::UnsupportedVersion {
                required: min_required
                    .map_or_else(|| "1.0.0 or 1.1.0".to_string(), |v| v.to_string()),
                found: config.cni_version.clone(),
            }));
        }

        let mut plugin_infos = Vec::with_capacity(config.plugins.len());
        for plugin in &config.plugins {
            let info = self.executor.query_version(&plugin.plugin_type)?;
            plugin_infos.push((plugin.plugin_type.as_str(), info));
        }

        for candidate in &eligible {
            let cand_str = candidate.to_string();
            if plugin_infos
                .iter()
                .all(|(_, info)| info.supports(&cand_str))
            {
                return Ok(cand_str);
            }
        }

        let wanted = eligible
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" or ");
        let details = plugin_infos
            .iter()
            .map(|(p, info)| format!("{p}: [{}]", info.supported_versions.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        Err(CniError::new(CniErrorKind::UnsupportedVersion {
            required: format!("all plugins supporting {wanted}"),
            found: details,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_reverse_del(
        &self,
        config: &NetworkConfigList,
        from_idx: usize,
        attachment: &Attachment,
        cni_args: &str,
        prev_result: Option<&CniResult>,
        mode: DelErrorMode,
        failpoint: FailPoint,
    ) -> Result<(), CniError> {
        if config.plugins.is_empty() {
            return Ok(());
        }
        let max_idx = from_idx.min(config.plugins.len() - 1);

        // For DEL, omit `CNI_NETNS` when the path is empty OR no longer exists on disk
        // so plugins (like `bridge` / `host-local`) tear down IPAM cleanly after netns removal.
        let netns_opt = if !attachment.netns.as_os_str().is_empty() && attachment.netns.exists() {
            Some(attachment.netns.to_string_lossy().into_owned())
        } else {
            None
        };

        let mut first_err: Option<CniError> = None;

        // Strict reverse order: max_idx down to 0!
        for (idx, plugin) in config.plugins[..=max_idx].iter().enumerate().rev() {
            let run = |netns: Option<&str>| -> Result<(), CniError> {
                let stdin_bytes = config.build_plugin_stdin(
                    plugin,
                    prev_result,
                    Some(&attachment.runtime_config),
                    None,
                )?;
                let env = ExecEnv {
                    command: CniCommand::Del,
                    container_id: Some(&attachment.container_id),
                    netns,
                    ifname: Some(&attachment.ifname),
                    cni_args: Some(cni_args),
                };
                self.executor
                    .exec(&plugin.plugin_type, &env, &stdin_bytes)?;
                Ok(())
            };
            // A dead netns pin (its `nsfs` bind mount already detached, only
            // the empty mountpoint file left — e.g. on `tmpfs`) still
            // "exists", but names no namespace: every reference plugin
            // (`ns.GetNS`) fails `DEL` with "unknown FS magic", forever. Only
            // when the plugin itself rejected the call (`PluginFailed`) AND
            // `statfs` PROVES the path is not a namespace is that plugin's
            // `DEL` retried once without `CNI_NETNS` (CNI spec: `DEL` of a
            // gone namespace still releases IPAM / host-side state). A live
            // (or unprovable) namespace, a timeout or a missing plugin never
            // retries: its error is the real one. `ADD` / `CHECK` never get
            // here (they always require a namespace).
            let step_res = match run(netns_opt.as_deref()) {
                Err(e)
                    if matches!(e.kind(), CniErrorKind::PluginFailed(_))
                        && netns_opt.is_some()
                        && netns_is_proven_dead(&attachment.netns) =>
                {
                    run(None)
                }
                other => other,
            };

            match step_res {
                Ok(()) => {
                    if failpoint == FailPoint::AfterPluginDel(idx) {
                        return Err(CniError::new(CniErrorKind::SimulatedCrash {
                            point: "AfterPluginDel",
                        }));
                    }
                }
                Err(err) => match mode {
                    DelErrorMode::StopOnFirstError => return Err(err),
                    DelErrorMode::BestEffortContinue => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                },
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

/// `Ok(Some(record))` for a readable journal record (present or absent),
/// `Ok(None)` for a record that exists but is corrupt (undecodable JSON, or
/// content contradicting its suffix — [`CniError::is_corrupt_record`]),
/// `Err` for every other failure (I/O: never mistaken for "corrupt").
fn tolerate_corrupt(
    loaded: Result<Option<JournalEntry>, CniError>,
) -> Result<Option<Option<JournalEntry>>, CniError> {
    match loaded {
        Ok(entry) => Ok(Some(entry)),
        Err(e) if e.is_corrupt_record() => Ok(None),
        Err(e) => Err(e),
    }
}

fn validate_attachment_ids(attachment: &Attachment) -> Result<(), CniError> {
    if attachment.container_id.trim().is_empty() {
        return Err(CniError::invalid_config(
            "CNI_CONTAINERID must not be empty",
        ));
    }
    if attachment.container_id.contains('\0') {
        return Err(CniError::invalid_config(
            "CNI_CONTAINERID must not contain interior NUL bytes",
        ));
    }
    if attachment.ifname.trim().is_empty() {
        return Err(CniError::invalid_config("CNI_IFNAME must not be empty"));
    }
    if attachment.ifname.contains('\0') {
        return Err(CniError::invalid_config(
            "CNI_IFNAME must not contain interior NUL bytes",
        ));
    }
    if attachment.netns.as_os_str().as_bytes().contains(&0) {
        return Err(CniError::invalid_config(
            "CNI_NETNS must not contain interior NUL bytes",
        ));
    }
    Ok(())
}

fn validate_attachment_for_add(attachment: &Attachment) -> Result<(), CniError> {
    validate_attachment_ids(attachment)?;
    if attachment.netns.as_os_str().is_empty() {
        return Err(CniError::invalid_config(
            "CNI_NETNS must not be empty for ADD/CHECK",
        ));
    }
    Ok(())
}
