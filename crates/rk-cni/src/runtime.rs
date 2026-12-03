//! High-level spec-strict CNI 1.0/1.1 runtime orchestrator.
//!
//! Coordinates lexicographical config discovery, per-sandbox concurrency
//! locking, Tailscale/underlay validation & MTU clamping, write-ahead intent
//! journaling (`pending` -> `committed` atomic rename + `fsync`), forward `ADD`,
//! strict reverse `DEL`, `CHECK`, CNI 1.1.0 `STATUS` / `GC`, and crash recovery.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use crate::config::{
    NetworkConfigList, discover_default_network, discover_network_configs,
};
use crate::error::{CniError, CniErrorKind};
use crate::exec::{DEFAULT_BIN_DIR, DEFAULT_TIMEOUT, ExecEnv, PluginExecutor};
use crate::journal::{DEFAULT_STATE_DIR, JournalEntry, ResultJournal};
use crate::lock::SandboxLocker;
use crate::mtu::{
    DEFAULT_SYSFS_NET_DIR, MtuPolicy, ResolvedMtuPlan, apply_plugin_config_mtu,
    apply_pod_route_mtu_clamp, resolve_mtu_plan, validate_network_for_underlay,
};
use crate::netns::{DEFAULT_NETNS_DIR, NetnsManager};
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
        }
    }
}

/// Summary returned by [`CniRuntime::recover_pending`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RecoveryReport {
    /// Pending entries that were uncommitted and torn down via strict reverse `DEL`.
    pub reclaimed: Vec<ValidAttachment>,
    /// Stale `.pending` files whose committed record already existed (unlinked without teardown).
    pub finalized_stale_pending: Vec<ValidAttachment>,
    /// Entries whose recovery `DEL` failed (their `.pending` files remain on disk for retry).
    pub failed: Vec<(ValidAttachment, String)>,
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
        Self { cfg, executor, journal, netns, locker: SandboxLocker::new() }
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
        let _guard = self.locker.lock_attachment(&attachment.container_id, &attachment.ifname);

        // 1. Probe underlay, reject incompatible configs (e.g. flannel host-gw over L3 TUN tailscale0),
        //    and apply plugin-config MTU clamp if selected.
        let mtu_plan = self.resolve_mtu_plan()?;
        validate_network_for_underlay(config, mtu_plan.underlay.as_ref())?;
        let effective_config = apply_plugin_config_mtu(config, &mtu_plan);

        // 2. Validate that all plugins support the config's cniVersion before mutating kernel/IPAM state.
        self.verify_chain_versions(&effective_config)?;

        let cni_args = attachment.pod_args.to_cni_args()?;
        let netns_str = attachment.netns.to_string_lossy().into_owned();

        // 3. Write-ahead intent journal BEFORE plugin 0 executes (fsync + atomic rename + dir fsync).
        let mut journal_entry = JournalEntry::new_pending(&effective_config, attachment);
        self.journal.write_pending(&journal_entry)?;

        // 4. Execute plugin chain in strict forward order (0..N), threading prevResult.
        let mut prev_result: Option<CniResult> = None;
        for (idx, plugin) in effective_config.plugins.iter().enumerate() {
            let stdin_bytes = effective_config.build_plugin_stdin(
                plugin,
                prev_result.as_ref(),
                Some(&attachment.runtime_config),
                None,
            )?;

            let env = ExecEnv {
                command: CniCommand::Add,
                container_id: Some(&attachment.container_id),
                netns: Some(&netns_str),
                ifname: Some(&attachment.ifname),
                cni_args: Some(&cni_args),
            };

            match self.executor.exec(&plugin.plugin_type, &env, &stdin_bytes) {
                Ok(out) => {
                    let parsed: CniResult = serde_json::from_slice(&out.stdout).map_err(|e| {
                        CniError::json(
                            format!("decode CNI ADD result from '{}'", plugin.plugin_type),
                            e,
                        )
                    })?;
                    prev_result = Some(parsed);
                    journal_entry.completed_plugins = idx + 1;
                    journal_entry.result = prev_result.clone();

                    if failpoint == FailPoint::AfterPluginAdd(idx) {
                        // Persist partial progress if needed and abort WITHOUT cleanup to simulate SIGKILL!
                        let _ = self.journal.write_pending(&journal_entry);
                        return Err(CniError::new(CniErrorKind::SimulatedCrash {
                            point: "AfterPluginAdd",
                        }));
                    }
                }
                Err(add_err) => {
                    // Roll back in strict reverse order including plugin `idx` (which may have
                    // partially allocated IPAM state before failing).
                    let rollback_res = self.exec_reverse_del(
                        &effective_config,
                        idx,
                        attachment,
                        &cni_args,
                        prev_result.as_ref(),
                    );
                    if rollback_res.is_ok() {
                        let _ = self.journal.remove_pending(
                            &effective_config.name,
                            &attachment.container_id,
                            &attachment.ifname,
                        );
                    }
                    // If rollback failed, keep `.pending` on disk so `recover_pending()` retries!
                    return Err(add_err);
                }
            }
        }

        let mut final_result = prev_result.unwrap_or_else(|| CniResult {
            cni_version: effective_config.cni_version.clone(),
            ..Default::default()
        });

        // 5. Apply ADR-023 per-route RTAX_MTU clamping inside the pod netns (keeping veth 1500+GSO/GRO).
        if let Err(clamp_err) = apply_pod_route_mtu_clamp(&attachment.netns, &mtu_plan) {
            let last_idx = effective_config.plugins.len().saturating_sub(1);
            let rollback_res = self.exec_reverse_del(
                &effective_config,
                last_idx,
                attachment,
                &cni_args,
                Some(&final_result),
            );
            if rollback_res.is_ok() {
                let _ = self.journal.remove_pending(
                    &effective_config.name,
                    &attachment.container_id,
                    &attachment.ifname,
                );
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

    /// Detach a sandbox from `config` by executing the plugin chain in **strict
    /// reverse order** (`N-1` down to `0`), passing cached `prevResult` from disk.
    ///
    /// Idempotent and valid even when `attachment.netns` is empty or already removed.
    /// Journal entries are removed ONLY after reverse `DEL` succeeds; on failure
    /// the journal is retained so retries never lose `prevResult`.
    pub fn del(&self, config: &NetworkConfigList, attachment: &Attachment) -> Result<(), CniError> {
        validate_attachment_ids(attachment)?;
        let _guard = self.locker.lock_attachment(&attachment.container_id, &attachment.ifname);

        let committed = self.journal.load_committed(
            &config.name,
            &attachment.container_id,
            &attachment.ifname,
        )?;
        let pending = self.journal.load_pending(
            &config.name,
            &attachment.container_id,
            &attachment.ifname,
        )?;

        // Prefer the exact effective config_list & prevResult persisted at ADD time.
        let effective_config = committed
            .as_ref()
            .or(pending.as_ref())
            .map(|e| &e.config_list)
            .unwrap_or(config);
        let prev_result = committed
            .as_ref()
            .and_then(|e| e.result.as_ref())
            .or_else(|| pending.as_ref().and_then(|e| e.result.as_ref()));

        let cni_args = attachment.pod_args.to_cni_args()?;
        let last_idx = effective_config.plugins.len().saturating_sub(1);

        self.exec_reverse_del(effective_config, last_idx, attachment, &cni_args, prev_result)?;

        // Remove journal files only after DEL succeeded cleanly.
        self.journal.remove_committed(&config.name, &attachment.container_id, &attachment.ifname)?;
        self.journal.remove_pending(&config.name, &attachment.container_id, &attachment.ifname)?;
        Ok(())
    }

    /// Verify a live attachment via CNI `CHECK` in forward order, supplying the
    /// persisted `prevResult` from disk. Honors `config.disable_check`.
    pub fn check(
        &self,
        config: &NetworkConfigList,
        attachment: &Attachment,
    ) -> Result<(), CniError> {
        if config.disable_check {
            return Ok(());
        }
        validate_attachment_for_add(attachment)?;
        let ver = config.parsed_version()?;
        if !ver.supports_check() {
            return Err(CniError::new(CniErrorKind::UnsupportedVersion {
                required: ">= 0.4.0".to_string(),
                found: config.cni_version.clone(),
            }));
        }

        let _guard = self.locker.lock_attachment(&attachment.container_id, &attachment.ifname);
        let cached = self.journal.load_committed(
            &config.name,
            &attachment.container_id,
            &attachment.ifname,
        )?;
        let prev_result = cached.as_ref().and_then(|e| e.result.as_ref()).ok_or_else(|| {
            CniError::journal(
                "CHECK",
                format!(
                    "no committed CNI result cached for network='{}' container='{}' ifname='{}'",
                    config.name, attachment.container_id, attachment.ifname
                ),
            )
        })?;

        let effective_config = cached.as_ref().map(|e| &e.config_list).unwrap_or(config);
        let cni_args = attachment.pod_args.to_cni_args()?;
        let netns_str = attachment.netns.to_string_lossy().into_owned();

        for plugin in &effective_config.plugins {
            let stdin_bytes = effective_config.build_plugin_stdin(
                plugin,
                Some(prev_result),
                Some(&attachment.runtime_config),
                None,
            )?;
            let env = ExecEnv {
                command: CniCommand::Check,
                container_id: Some(&attachment.container_id),
                netns: Some(&netns_str),
                ifname: Some(&attachment.ifname),
                cni_args: Some(&cni_args),
            };
            self.executor.exec(&plugin.plugin_type, &env, &stdin_bytes)?;
        }

        Ok(())
    }

    /// Run CNI 1.1.0 `STATUS` across all plugins in `config` in forward order.
    pub fn status(&self, config: &NetworkConfigList) -> Result<(), CniError> {
        let ver = config.parsed_version()?;
        if !ver.supports_status() {
            return Err(CniError::new(CniErrorKind::UnsupportedVersion {
                required: "1.1.0".to_string(),
                found: config.cni_version.clone(),
            }));
        }
        self.verify_chain_versions(config)?;

        for plugin in &config.plugins {
            let stdin_bytes = config.build_plugin_stdin(plugin, None, None, None)?;
            let env = ExecEnv::for_command(CniCommand::Status);
            self.executor.exec(&plugin.plugin_type, &env, &stdin_bytes)?;
        }
        Ok(())
    }

    /// Run CNI 1.1.0 `GC` across all plugins in `config` in reverse order with
    /// `"cni.dev/valid-attachments"`, excluding concurrent `ADD`/`DEL`/`CHECK`
    /// operations via the GC barrier, and prune stale committed journal files.
    pub fn gc(
        &self,
        config: &NetworkConfigList,
        valid_attachments: &[ValidAttachment],
    ) -> Result<(), CniError> {
        if config.disable_gc {
            return Ok(());
        }
        let ver = config.parsed_version()?;
        if !ver.supports_gc() {
            return Err(CniError::new(CniErrorKind::UnsupportedVersion {
                required: "1.1.0".to_string(),
                found: config.cni_version.clone(),
            }));
        }
        self.verify_chain_versions(config)?;

        // Exclusive barrier: wait for in-flight ADD/DEL and prevent new ones during GC.
        let _gc_guard = self.locker.lock_gc();

        let mut first_err: Option<CniError> = None;
        for plugin in config.plugins.iter().rev() {
            let stdin_bytes =
                config.build_plugin_stdin(plugin, None, None, Some(valid_attachments))?;
            let env = ExecEnv::for_command(CniCommand::Gc);
            if let Err(err) = self.executor.exec(&plugin.plugin_type, &env, &stdin_bytes)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }

        // Prune committed journal files for this network absent from `valid_attachments`.
        let live: HashSet<(&str, &str)> = valid_attachments
            .iter()
            .map(|va| (va.container_id.as_str(), va.ifname.as_str()))
            .collect();
        for entry in self.journal.list_committed_for_network(&config.name)? {
            if !live.contains(&(entry.container_id.as_str(), entry.ifname.as_str())) {
                self.journal.remove_committed(
                    &entry.network_name,
                    &entry.container_id,
                    &entry.ifname,
                )?;
            }
        }

        Ok(())
    }

    /// Scan `state_dir` for uncommitted `*.pending` write-ahead intent entries
    /// left behind by a prior crash and reclaim their resources via strict
    /// reverse `DEL`.
    pub fn recover_pending(&self) -> Result<RecoveryReport, CniError> {
        let pending_entries = self.journal.list_pending()?;
        let mut report = RecoveryReport::default();

        for entry in pending_entries {
            let _guard = self.locker.lock_attachment(&entry.container_id, &entry.ifname);
            let va = ValidAttachment {
                container_id: entry.container_id.clone(),
                ifname: entry.ifname.clone(),
            };

            // If the committed record already exists, the crash happened right after
            // atomic commit and before unlinking `.pending` — simply remove `.pending`.
            if self
                .journal
                .load_committed(&entry.network_name, &entry.container_id, &entry.ifname)?
                .is_some()
            {
                self.journal.remove_pending(
                    &entry.network_name,
                    &entry.container_id,
                    &entry.ifname,
                )?;
                report.finalized_stale_pending.push(va);
                continue;
            }

            // Otherwise, the crash happened during ADD or between ADD and commit.
            // Run strict reverse DEL across the entire effective plugin chain so every
            // plugin (especially IPAM like `host-local`) reclaims any allocated state.
            let attachment = entry.to_attachment();
            let cni_args = attachment.pod_args.to_cni_args().unwrap_or_default();
            let last_idx = entry.config_list.plugins.len().saturating_sub(1);

            match self.exec_reverse_del(
                &entry.config_list,
                last_idx,
                &attachment,
                &cni_args,
                entry.result.as_ref(),
            ) {
                Ok(()) => {
                    self.journal.remove_pending(
                        &entry.network_name,
                        &entry.container_id,
                        &entry.ifname,
                    )?;
                    report.reclaimed.push(va);
                }
                Err(err) => {
                    // Retain `.pending` on disk so a subsequent recovery pass can retry.
                    report.failed.push((va, err.to_string()));
                }
            }
        }

        Ok(report)
    }

    fn verify_chain_versions(&self, config: &NetworkConfigList) -> Result<(), CniError> {
        let wanted: CniVersion = config.parsed_version()?;
        let wanted_str = wanted.to_string();
        for plugin in &config.plugins {
            let info = self.executor.query_version(&plugin.plugin_type)?;
            if !info.supports(&wanted_str) {
                return Err(CniError::new(CniErrorKind::UnsupportedVersion {
                    required: format!("plugin '{}' supporting {}", plugin.plugin_type, wanted_str),
                    found: info.supported_versions.join(", "),
                }));
            }
        }
        Ok(())
    }

    fn exec_reverse_del(
        &self,
        config: &NetworkConfigList,
        from_idx: usize,
        attachment: &Attachment,
        cni_args: &str,
        prev_result: Option<&CniResult>,
    ) -> Result<(), CniError> {
        if config.plugins.is_empty() {
            return Ok(());
        }
        let max_idx = from_idx.min(config.plugins.len() - 1);
        let netns_str = attachment.netns.to_string_lossy().into_owned();
        let mut first_err: Option<CniError> = None;

        // Strict reverse order: max_idx down to 0!
        for plugin in config.plugins[..=max_idx].iter().rev() {
            let stdin_bytes = config.build_plugin_stdin(
                plugin,
                prev_result,
                Some(&attachment.runtime_config),
                None,
            )?;
            let env = ExecEnv {
                command: CniCommand::Del,
                container_id: Some(&attachment.container_id),
                netns: if netns_str.is_empty() { None } else { Some(&netns_str) },
                ifname: Some(&attachment.ifname),
                cni_args: Some(cni_args),
            };
            if let Err(err) = self.executor.exec(&plugin.plugin_type, &env, &stdin_bytes)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

fn validate_attachment_ids(attachment: &Attachment) -> Result<(), CniError> {
    if attachment.container_id.trim().is_empty() {
        return Err(CniError::invalid_config("CNI_CONTAINERID must not be empty"));
    }
    if attachment.ifname.trim().is_empty() {
        return Err(CniError::invalid_config("CNI_IFNAME must not be empty"));
    }
    Ok(())
}

fn validate_attachment_for_add(attachment: &Attachment) -> Result<(), CniError> {
    validate_attachment_ids(attachment)?;
    if attachment.netns.as_os_str().is_empty() {
        return Err(CniError::invalid_config("CNI_NETNS must not be empty for ADD/CHECK"));
    }
    Ok(())
}
