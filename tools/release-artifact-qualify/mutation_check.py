#!/usr/bin/env python3
"""Mutation checks for qualify_artifact.py and its RC producer package_rc.py (PKG_MUTANTS).

Each mutant seeds one qualification bug (a disabled gate, a loosened budget, a
widened allowlist, ...) into a private copy of the harness and runs the unit
tests that guard it. Every mutant must be KILLED (tests fail); a SURVIVED
mutant means a gate could silently regress. The unmutated copy must pass the
same selection first, and every mutation anchor must match exactly once so
the list cannot rot. Exit 0 iff all mutants are killed.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
FILES = ("qualify_artifact.py", "test_unit.py", "fake_server_single.py", "package_rc.py", "test_package_rc.py")
T = "test_unit."
P = "test_package_rc."

# (id, old, new, tests that must kill it)
MUTANTS: list[tuple[str, str, str, list[str]]] = [
    ("size-budget-loosened", "if size > spec.budget_bytes:", "if size > spec.budget_bytes + MIB:",
     [T + "PipelineTests.test_over_budget_binary_refused"]),
    ("full-budget-drift", "CI_TIER1_FULL_LIMIT_BYTES = 48 * MIB", "CI_TIER1_FULL_LIMIT_BYTES = 49 * MIB",
     [T + "RepoContractTests"]),
    ("agent-budget-drift", "CI_TIER1_AGENT_LIMIT_BYTES = 25 * MIB", "CI_TIER1_AGENT_LIMIT_BYTES = 48 * MIB",
     [T + "RepoContractTests"]),
    ("missing-binary-ignored",
     '                entry["present"] = False\n                inv_fail("missing-binary", f"{p} not found")\n',
     '                entry["present"] = False\n',
     [T + "PipelineTests.test_missing_binary_refused"]),
    ("symlink-allowed",
     '                if e.errno == errno.ELOOP:\n                    inv_fail("symlink", f"{p} is a symlink; qualify the real artifact file")',
     '                if e.errno == errno.ELOOP:\n                    pass',
     [T + "PipelineTests.test_non_executable_symlink_and_empty_refused"]),
    ("exec-bit-ignored", "if not _is_executable_stat(st):", "if False:",
     [T + "PipelineTests.test_non_executable_symlink_and_empty_refused"]),
    ("pie-always-true",
     "return PT_INTERP in self.seg_types() or bool(self.dyn_flags(DT_FLAGS_1) & DF_1_PIE)", "return True",
     [T + "ElfTests"]),
    ("exec-stack-allowed", "    elif stack_exec:\n", "    elif False:\n", [T + "ElfTests"]),
    ("missing-gnu-stack-allowed", "if stack_exec is None:", "if False:", [T + "ElfTests"]),
    ("relro-ignored", "if not info.has_relro:", "if False:", [T + "ElfTests"]),
    ("bind-now-always", "or bool(self.dyn_flags(DT_FLAGS_1) & DF_1_NOW)", "or True", [T + "ElfTests"]),
    ("needed-allowlist-off", "if lib not in ALLOWED_NEEDED:", "if False:", [T + "ElfTests"]),
    ("needed-allowlist-widened", '        "libpthread.so.0",\n', '        "libpthread.so.0",\n        "libssl.so.3",\n',
     [T + "ElfTests"]),
    ("textrel-allowed", "if info.textrel:", "if False:", [T + "ElfTests"]),
    ("rpath-allowed", "if info.rpaths:", "if False:", [T + "ElfTests"]),
    ("symtab-ignored", 'n == ".symtab" or n.startswith(".debug")', 'n.startswith(".debug")', [T + "ElfTests"]),
    ("mixed-machine-allowed", "if len(arches) > 1:", "if False:", [T + "PipelineTests.test_mixed_machine_refused"]),
    ("readelf-stack-blind", 'facts["gnu_stack_exec"] = bool(facts["gnu_stack_exec"]) or "E" in flags',
     'facts["gnu_stack_exec"] = False', [T + "ElfTests"]),
    ("manifest-mismatch-ignored", "if expected != actual_hex:", "if False:", [T + "ManifestTests", T + "PipelineTests"]),
    ("manifest-missing-entry-blurred", "if expected is None:", "if expected is None and False:",
     [T + "ManifestTests", T + "PipelineTests"]),
    ("manifest-unsafe-names", "if not _safe_basename(name):", "if False:", [T + "ManifestTests"]),
    ("artifact-digest-unchecked",
     "if opts.expect_artifact_digest is not None and opts.expect_artifact_digest != artifact_digest:", "if False:",
     [T + "PipelineTests.test_expected_artifact_digest"]),
    ("version-debug-allowed", "for marker in VERSION_FORBIDDEN_MARKERS:", "for marker in ():",
     [T + "PipelineTests.test_version_rejections"]),
    ("version-skew-allowed", "if len(set(versions.values())) > 1:", "if False:",
     [T + "PipelineTests.test_version_rejections"]),
    ("version-kube-unchecked", "if m.group(2) != EXPECTED_KUBE_VERSION:", "if False:",
     [T + "PipelineTests.test_version_rejections"]),
    ("version-rc-ignored", '    if rc != 0:\n        fails.append(("version-rc"', '    if rc < 0:\n        fails.append(("version-rc"',
     [T + "PipelineTests.test_version_rejections"]),
    ("cold-start-budget-off", "if cold_ms > budgets.max_cold_start_ms:", "if cold_ms > budgets.max_cold_start_ms * 100:",
     [T + "SmokeTests.test_cold_start_budget_enforced"]),
    ("rss-budget-off", "elif rss > budgets.max_idle_rss_kib:", "elif rss > budgets.max_idle_rss_kib * 100:",
     [T + "SmokeTests.test_idle_rss_budget_enforced"]),
    ("nonzero-shutdown-accepted", "if rc is not None and rc != 0:", "if rc is not None and rc < 0:",
     [T + "SmokeTests.test_nonzero_shutdown_rejected"]),
    ("shutdown-timeout-silent",
     '                    fail("shutdown-timeout", f"no exit within {budgets.shutdown_timeout_s}s of SIGTERM; SIGKILLed")\n', "",
     [T + "SmokeTests.test_ignored_sigterm_rejected"]),
    ("leaked-tmp-ignored", "            if leaked:\n", "            if False:\n", [T + "SmokeTests.test_leaked_temp_files_rejected"]),
    ("orphans-ignored", '            if survivors:\n                fail("leaked-child-processes"',
     '            if False:\n                fail("leaked-child-processes"', [T + "SmokeTests.test_orphaned_children_rejected"]),
    ("version-compiler-unchecked", 'if ver.get("compiler") != EXPECTED_VERSION_COMPILER:', "if False:",
     [T + "SmokeTests.test_version_endpoint_checked"]),
    ("watch-delete-unchecked", 'if "DELETED" not in types:', "if False:",
     [T + "SmokeTests.test_missing_watch_delete_rejected"]),
    ("loopback-guard-off", 'if u.hostname not in ("127.0.0.1", "localhost", "::1"):', "if False:",
     [T + "SmokeTests.test_kubeconfig_refuses_non_loopback"]),
    # P1-1: partial runs, non-finite thresholds, auto-version fail closed
    ("p1-1-partial-earns-pass", "    elif partial_reasons or missing_evidence:\n", "    elif missing_evidence:\n",
     [T + "R2GateEvidenceTests.test_partial_run_with_full_evidence_is_still_partial"]),
    ("p1-1-non-finite-threshold-allowed",
     "if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:\n        raise UsageError(",
     "if isinstance(val, bool) or not isinstance(val, (int, float)) or val <= 0:\n        raise UsageError(",
     [T + "CliTests.test_non_finite_and_non_positive_thresholds_exit_2"]),
    ("p1-1-auto-version-fail-open",
     '        expect = workspace_version(root)\n        if expect is None:\n            raise UsageError(',
     '        expect = workspace_version(root)\n        if False:\n            raise UsageError(',
     [T + "CliTests.test_expect_version_auto_fails_closed_without_cargo_toml"]),
    # P1-2: abort execution gates on prior inventory/manifest/elf failure
    ("p1-2-prior-failure-does-not-abort-exec",
     'prior_failed = any(f.gate in ("tarball", "inventory", "manifest", "sbom", "elf") for f in fails)',
     'prior_failed = False',
     [T + "PipelineTests.test_prior_failures_abort_version_and_smoke"]),
    # P1-3: hash-vs-execution TOCTOU elimination & source swap detection
    ("p1-3-version-source-swap-unchecked",
     "drift = _verify_source_unchanged(bin_dir / src_name, identities[src_name], digests[src_name])",
     "drift = None",
     [T + "PipelineTests.test_binary_swap_between_inventory_and_exec_caught"]),
    ("p1-3-smoke-source-swap-unchecked",
     '                if drift_after is not None:\n                    sfails.append(Failure("smoke", "artifact-changed", drift_after, SERVER_BINARY))',
     '                if False:\n                    sfails.append(Failure("smoke", "artifact-changed", drift_after, SERVER_BINARY))',
     [T + "PipelineTests.test_binary_swap_between_inventory_and_exec_caught"]),
    # P1-4: full canonical manifest digest (companions) + reject dir/symlink SHA256SUMS
    ("p1-4-companion-excluded-from-digest",
     "canonical_digests.update(verified_extra)",
     "pass",
     [T + "PipelineTests.test_artifact_digest_includes_verified_companion_files"]),
    ("p1-4-manifest-dir-symlink-ignored",
     "if src is None and os.path.lexists(default_manifest):",
     "if src is None and default_manifest.is_file():",
     [T + "PipelineTests.test_default_manifest_rejects_dir_and_symlink"]),
    # P1-5: safe exclusive private temp writers + symlink/alias guards
    ("p1-5-report-out-alias-unchecked",
     "        if dest_cands & prot_cands:\n            return prot",
     "        if False:\n            return prot",
     [T + "CliTests.test_writers_use_private_temp_and_reject_symlinks_and_aliases",
      T + "CliTests.test_report_out_never_overwrites_checksum_mismatching_companion"]),
    ("p1-5-hardlink-alias-unchecked",
     "if (pst.st_dev, pst.st_ino) in dest_ids:\n                    return prot",
     "if False:\n                    return prot",
     [T + "CliTests.test_writers_use_private_temp_and_reject_symlinks_and_aliases"]),
    ("p1-5-output-symlink-allowed",
     '    if stat.S_ISLNK(st.st_mode):\n        raise UsageError(f"{label}',
     '    if False:\n        raise UsageError(f"{label}',
     [T + "CliTests.test_writers_use_private_temp_and_reject_symlinks_and_aliases"]),
    # P1-6: full ELF architecture parity (class, data, machine) in Python + readelf
    ("p1-6-mixed-arch-machine-only",
     "arches = {i.arch_tuple for i in elf_infos.values()}",
     "arches = {i.machine for i in elf_infos.values()}",
     [T + "ElfTests.test_elf32_be_and_elf64_le_same_machine_rejected"]),
    ("p1-6-readelf-data-unchecked",
     '        "elf_data": info.elf_data,\n',
     '        "elf_data": facts["elf_data"],\n',
     [T + "ElfTests.test_elf32_be_and_elf64_le_same_machine_rejected"]),
    # P1-7: zero-length PT_GNU_RELRO rejected in Python + readelf
    ("p1-7-zero-relro-accepted-python",
     "return any(s[0] == PT_GNU_RELRO and s[4] > 0 and s[5] > 0 for s in self.segments)",
     "return any(s[0] == PT_GNU_RELRO for s in self.segments)",
     [T + "ElfTests.test_zero_length_relro_rejected"]),
    ("p1-7-zero-relro-accepted-readelf",
     '            if filesz > 0 and memsz > 0:\n                facts["relro"] = True',
     '            if True:\n                facts["relro"] = True',
     [T + "ElfTests.test_zero_length_relro_rejected"]),
    # P1-8: kubeconfig exact host + port validation before first HTTP request
    ("p1-8-kubeconfig-port-unchecked",
     "if expected_port is not None and u.port != expected_port:",
     "if False:",
     [T + "SmokeTests.test_kubeconfig_must_match_assigned_host_and_port"]),
    ("p1-8-kubeconfig-host-unchecked",
     "if expected_host is not None and u.hostname != expected_host:",
     "if False:",
     [T + "SmokeTests.test_kubeconfig_must_match_assigned_host_and_port"]),
    # P1-9: follow-up GET after PUT verifies v2 and resourceVersion
    ("p1-9-get-after-update-unchecked",
     'if st != 200 or got2_data != {"k": "v2"} or not got2_rv or got2_rv != rv2:',
     "if False:",
     [T + "SmokeTests.test_get_after_update_verifies_value_and_rv"]),
    # P1-10: detached session orphans + early-exit cleanup + default_runner cleanup
    ("p1-10-detached-orphans-ignored",
     '            if token_needle in env_bytes.split(b"\\x00"):\n                matched.add(pid)\n    changed = True\n',
     '            if False:\n                matched.add(pid)\n    changed = False\n',
     [T + "SmokeTests.test_detached_orphan_in_separate_session_detected_and_killed"]),
    ("p1-10-early-exit-cleanup-skipped",
     "        if proc is not None:\n            try:\n                left = _kill_owned(proc, pidfd=pidfd, run_token=run_token, tracked=tracked)\n",
     "        if proc is not None and proc.poll() is None:\n            try:\n                left = _kill_owned(proc, pidfd=pidfd, run_token=run_token, tracked=tracked)\n",
     [T + "SmokeTests.test_early_exit_still_cleans_up_children"]),
    # P1-11: spontaneous rc=0 exit before SIGTERM rejected
    ("p1-11-early-zero-exit-before-sigterm-accepted",
     "            if not delivered:\n",
     "            if False:\n",
     [T + "SmokeTests.test_spontaneous_zero_exit_before_sigterm_rejected"]),
    # P1-12: cleanup failure & leaked mounts turn smoke into fail
    ("p1-12-cleanup-failure-swallowed",
     '            errs = safe_remove_tree(run)\n            if errs:\n                rec["run_dir"] = str(run_dir)\n                fail("cleanup-failed"',
     '            errs = safe_remove_tree(run)\n            if False:\n                rec["run_dir"] = str(run_dir)\n                fail("cleanup-failed"',
     [T + "SmokeTests.test_cleanup_failure_turns_smoke_into_fail"]),
    ("p1-12-leaked-mounts-ignored",
     "            if leaked_mounts:\n",
     "            if False:\n",
     [T + "SmokeTests.test_leaked_mount_or_unreadable_mount_table_never_reaches_deletion"]),
    # --- Astra R2 blockers ---------------------------------------------------------------
    # R2 P0-1: fail closed on mounts / unreadable mount table; FD-relative removal
    ("r2-01-mount-inspection-skipped", "            leaked_mounts = _inspect_mounts(run)\n",
     "            leaked_mounts = []\n",
     [T + "SmokeTests.test_leaked_mount_or_unreadable_mount_table_never_reaches_deletion"]),
    ("r2-01-unreadable-mount-table-ignored",
     'raise MountInspectionError(errno.EIO, f"cannot read mount table {path}: {e}") from e',
     "return []",
     [T + "R2CleanupTests.test_unreadable_or_malformed_mount_table_raises"]),
    ("r2-01-smoke-deletes-despite-mounts", "        elif preserve:\n", "        elif False:\n",
     [T + "SmokeTests.test_leaked_mount_or_unreadable_mount_table_never_reaches_deletion"]),
    # R2 P0-2: ownership never inferred from cwd
    ("r2-02-cwd-ownership",
     "        if tracked and tracked.get(pid) == starttime:\n            matched.add(pid)\n            continue\n",
     "        try:\n"
     "            if os.readlink(proc_root / str(pid) / \"cwd\") == os.readlink(proc_root / str(leader_pid) / \"cwd\"):\n"
     "                matched.add(pid)\n                continue\n"
     "        except OSError:\n            pass\n"
     "        if tracked and tracked.get(pid) == starttime:\n            matched.add(pid)\n            continue\n",
     [T + "R2OwnershipTests", T + "SmokeTests.test_smoke_teardown_never_signals_unrelated_process_in_run_dir"]),
    # R2 P1-3: record-only handlers + explicit checkpoints
    ("r2-03-checkpoint-noop",
     "    if _CANCEL.pending is not None:\n        raise QualifyCancelled(_CANCEL.pending)",
     "    if False:\n        raise QualifyCancelled(_CANCEL.pending)",
     [T + "R2CancellationTests"]),
    ("r2-03-handlers-not-installed", "        signal.signal(sig, _record_cancel_signal)\n", "        pass\n",
     [T + "R2CancellationTests.test_library_mode_sigint_is_deferred_and_redelivered_after_teardown",
      T + "SmokeTests.test_sigint_during_teardown_is_deferred_until_cleanup_completes"]),
    # R2 P1-4: private pinned TLS dir, exclusive no-follow credential files
    ("r2-04-tls-dir-not-private-checked", "        if st.st_mode & 0o077:\n", "        if False:\n",
     [T + "R2TlsTests.test_symlinked_or_non_private_tls_dir_refused"]),
    ("r2-04-tls-write-through-existing",
     "    try:\n        os.unlink(name, dir_fd=dir_fd)\n    except FileNotFoundError:\n        pass\n"
     "    fd = os.open(name, _OPEN_CREATE_EXCL_FLAGS, mode, dir_fd=dir_fd)",
     "    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode, dir_fd=dir_fd)",
     [T + "R2TlsTests.test_hardlink_and_symlink_leaves_never_written_through"]),
    # R2 P1-5: verify + exec the pinned staged FD
    ("r2-05-staged-verify-noop",
     '    """None iff the staged memfd is still the pinned, fully sealed inode with its SHA-256."""\n',
     '    """None iff the staged memfd is still the pinned, fully sealed inode with its SHA-256."""\n    return None\n',
     [T + "R2StagedIntegrityTests.test_staged_binary_tampering_detected"]),
    ("r2-05-exec-by-path",
     '        popen_kw["executable"] = f"/proc/self/fd/{exec_fd}"\n        popen_kw["pass_fds"] = (exec_fd,)',
     "        pass",
     [T + "R2StagedIntegrityTests.test_default_runner_executes_the_pinned_fd_not_the_path"]),
    # R2 P1-6: strict tarball extraction + exact SBOM digests
    ("r2-06-tar-traversal-allowed", 'if any(p == ".." for p in parts):', "if False:",
     [T + "R2TarballTests"]),
    ("r2-06-tar-links-allowed", "            elif m.issym() or m.islnk():\n", "            elif False:\n",
     [T + "R2TarballTests"]),
    ("r2-06-sbom-digest-unchecked", "        elif got != {digest}:\n", "        elif False:\n",
     [T + "R2SbomTests"]),
    # R2 P1-7: counts_for_gate needs ALL digest-bound graph.yaml evidence
    ("r2-07-missing-evidence-earns-pass", "    elif partial_reasons or missing_evidence:\n", "    elif partial_reasons:\n",
     [T + "R2GateEvidenceTests", T + "CliTests.test_report_out_and_exit_codes"]),
    ("r2-07-evidence-digest-unbound",
     'if artifact_digest is None or doc.get("artifact_digest") != artifact_digest:', "if False:",
     [T + "R2GateEvidenceTests.test_unbound_or_failing_evidence_fails"]),
    # R2 P1-8: e_entry inside an executable PT_LOAD
    ("r2-08-entry-unchecked", "    if not info.entry_in_exec_load:\n", "    if False:\n",
     [T + "R2ElfEntryTests"]),
    ("r2-08-entry-ignores-pf-x", "        if not (p_flags & PF_X) or p_filesz <= 0:\n            continue",
     "        if p_filesz <= 0:\n            continue", [T + "R2ElfEntryTests"]),
    # R2 P1-9: requested wakeup limit fails closed
    ("r2-09-unmeasurable-wakeups-ignored",
     '                if wps is None:\n                    fail("idle-wakeups-unmeasurable"',
     '                if False:\n                    fail("idle-wakeups-unmeasurable"',
     [T + "SmokeTests.test_requested_wakeup_limit_fails_closed_without_valid_samples"]),
    ("r2-09-negative-delta-allowed", "        if cnt < base:\n", "        if False:\n",
     [T + "R2WakeupTests"]),
    # R2 P1-10: SIGTERM attribution (stop handshake, ESRCH = already exited)
    ("r2-10-no-stop-handshake", "            if r.si_code == os.CLD_STOPPED:\n", "            if True:\n",
     [T + "R2SigtermAttributionTests"]),
    ("r2-10-esrch-credited",
     '    except ProcessLookupError:\n        term_err = "ESRCH on SIGTERM: server already exited"',
     '    except ProcessLookupError:\n        term_err = None',
     [T + "R2SigtermAttributionTests.test_esrch_means_already_exited"]),
    # R2 P1-11: every API value type-checked; every exception becomes a FAIL report
    ("r2-11-list-items-unchecked",
     '        if item_problems:\n            fails.append(("crud-list"',
     '        if False:\n            fails.append(("crud-list"',
     [T + "CliTests.test_crud_watch_smoke_type_checks_every_api_item"]),
    ("r2-11-gate-exception-escapes",
     "    except Exception as e:  # P1-11: every unexpected error is routed into a FAIL report.\n",
     "    except OSError as e:\n",
     [T + "CliTests.test_any_smoke_exception_overwrites_stale_pass_with_fail"]),
    # R2 P1-12: --report-out protects every declared entry and every input
    ("r2-12-declared-names-unprotected",
     "            for n in _declared_names_in_file(m):\n", "            for n in ():\n",
     [T + "CliTests.test_report_out_never_overwrites_checksum_mismatching_companion"]),
    ("r2-12-inputs-unprotected",
     "        inputs=[opts.tarball, opts.sbom, *opts.evidence_paths().values(), *opts.implicit_inputs],\n",
     "        inputs=[],\n",
     [T + "CliTests.test_report_out_never_overwrites_checksum_mismatching_companion"]),
    # R3 P0-1: pidfd-only signalling; SIGCHLD reset; reaped-leader ids never matched
    ("r3-p0-1-numeric-kill-fallback",
     "    if pidfd is None or send is None:\n        raise UnsignalableError(",
     "    if pidfd is None or send is None:\n        return os.kill(pid, sig)\n        raise UnsignalableError(",
     [T + "R3TeardownTests.test_unsignalable_process_is_never_killed_by_numeric_pid"]),
    ("r3-p0-1-identity-numeric-kill",
     "    if pidfd is None:\n        return False\n    try:\n        cur = _read_proc_stat_entry(",
     "    if pidfd is None:\n        os.kill(pid, sig)\n        return True\n    try:\n        cur = _read_proc_stat_entry(",
     [T + "R3TeardownTests.test_unsignalable_process_is_never_killed_by_numeric_pid"]),
    ("r3-p0-1-sigchld-not-reset",
     'outside the main thread")\n    signal.signal(signal.SIGCHLD, signal.SIG_DFL)\n',
     'outside the main thread")\n    pass\n',
     [T + "R3TeardownTests.test_inherited_sigchld_ignore_is_reset"]),
    ("r3-p0-1-main-sigchld-not-reset",
     "    if threading.current_thread() is threading.main_thread():\n        signal.signal(signal.SIGCHLD, signal.SIG_DFL)\n    else:\n        _ensure_sigchld_default()\n",
     "    if True:\n        pass\n",
     [T + "R3TeardownTests.test_inherited_sigchld_ignore_is_reset"]),
    ("r3-p0-1-reaped-leader-ids-matched",
     "        if leader_reserved and (pid == leader_pid or pgrp == leader_pid or sid == leader_pid):\n",
     "        if (pid == leader_pid or pgrp == leader_pid or sid == leader_pid):\n",
     [T + "R3TeardownTests.test_reaped_leader_ids_are_never_matched_numerically"]),
    ("r3-p0-1-leader-unreaped-fail-open",
     "    except OSError:\n        return False\n    return True\n\n\ndef _wait_exit_nowait",
     "    except OSError:\n        return True\n    return True\n\n\ndef _wait_exit_nowait",
     [T + "R3TeardownTests.test_reaped_leader_ids_are_never_matched_numerically"]),
    ("r3-p0-1-killpg-unverified",
     "        reserved = _leader_unreaped(proc, pidfd)\n        if reserved:\n",
     "        reserved = _leader_unreaped(proc, pidfd)\n        if True:\n",
     [T + "R3TeardownTests.test_reaped_leader_ids_are_never_matched_numerically"]),
    # R3 P0-2: every mountinfo record strictly validated before any unlink
    ("r3-p0-2-field-count-unchecked", "    if len(f) < 10:\n", "    if False:\n",
     [T + "R3MountinfoTests.test_every_malformed_record_fails_closed"]),
    ("r3-p0-2-ids-unchecked", "    if not (_MI_NUM.fullmatch(f[0]) and _MI_NUM.fullmatch(f[1])):\n", "    if False:\n",
     [T + "R3MountinfoTests.test_every_malformed_record_fails_closed"]),
    ("r3-p0-2-dev-unchecked", "    if not _MI_DEV.fullmatch(f[2]):\n", "    if False:\n",
     [T + "R3MountinfoTests.test_every_malformed_record_fails_closed"]),
    ("r3-p0-2-mount-point-unchecked",
     '    if not (f[3].startswith(b"/") or _MI_PSEUDO_ROOT.fullmatch(f[3])) or not f[4].startswith(b"/"):\n',
     '    if not (f[3].startswith(b"/") or _MI_PSEUDO_ROOT.fullmatch(f[3])):\n',
     [T + "R3MountinfoTests", T + "SmokeTests.test_malformed_mountinfo_never_reaches_deletion"]),
    ("r3-p0-2-root-unchecked",
     '    if not (f[3].startswith(b"/") or _MI_PSEUDO_ROOT.fullmatch(f[3])) or not f[4].startswith(b"/"):\n',
     '    if not f[4].startswith(b"/"):\n',
     [T + "R3MountinfoTests.test_every_malformed_record_fails_closed"]),
    ("r3-p0-2-options-unchecked", "    if not f[5]:\n", "    if False:\n",
     [T + "R3MountinfoTests.test_every_malformed_record_fails_closed"]),
    ("r3-p0-2-separator-guessed",
     "        raise MountInspectionError(errno.EIO, f\"mountinfo record lacks the '-' separator: {line[:160]!r}\") from None\n",
     "        sep = len(f) - 4\n",
     [T + "R3MountinfoTests.test_every_malformed_record_fails_closed"]),
    ("r3-p0-2-optional-fields-unchecked", "    if not all(_MI_OPTIONAL.fullmatch(o) for o in f[6:sep]):\n", "    if False:\n",
     [T + "R3MountinfoTests.test_every_malformed_record_fails_closed"]),
    ("r3-p0-2-tail-unchecked", "    if len(f) - sep - 1 != 3 or not f[sep + 1] or not f[sep + 3]:\n", "    if False:\n",
     [T + "R3MountinfoTests.test_every_malformed_record_fails_closed"]),
    ("r3-p0-2-truncation-ignored", '    if not data.endswith(b"\\n"):\n', "    if False:\n",
     [T + "R3MountinfoTests.test_every_malformed_record_fails_closed",
      T + "SmokeTests.test_malformed_mountinfo_never_reaches_deletion"]),
    # R3 P1-3: removal verified on the pinned inode (st_nlink == 0)
    ("r3-p1-3-root-nlink-unchecked", "    if nlink != 0:\n", "    if False:\n",
     [T + "R3RemovalTests"]),
    ("r3-p1-3-child-nlink-unchecked", "            if os.fstat(cfd).st_nlink != 0:\n", "            if False:\n",
     [T + "R3RemovalTests"]),
    # R3 P1-4: unknown /proc state and reap timeouts are never a clean teardown
    ("r3-p1-4-listing-error-swallowed",
     '        raise ProcessStateUnknown(e.errno or errno.EIO, f"cannot list {proc_root}: {e}") from e\n',
     "        return {}\n",
     [T + "R3TeardownTests.test_unknown_proc_state_is_never_a_clean_teardown"]),
    ("r3-p1-4-stat-error-treated-as-exit",
     '    except OSError as e:\n        raise ProcessStateUnknown(e.errno or errno.EIO, f"cannot read {pid_dir}/stat: {e}") from e\n',
     "    except OSError:\n        return None\n",
     [T + "R3TeardownTests.test_unknown_proc_state_is_never_a_clean_teardown"]),
    ("r3-p1-4-unknown-not-raised", "    if unknown is not None:\n        raise unknown\n", "    if False:\n        raise unknown\n",
     [T + "R3TeardownTests.test_unknown_proc_state_is_never_a_clean_teardown"]),
    ("r3-p1-4-runner-unknown-swallowed",
     '                    teardown_errs.append(f"owned-process state unknown: {e}")\n',
     "                    pass\n",
     [T + "R3TeardownTests.test_unknown_proc_state_is_never_a_clean_teardown"]),
    ("r3-p1-4-reap-timeout-swallowed",
     "    except subprocess.TimeoutExpired:\n        return False\n    return True\n",
     "    except subprocess.TimeoutExpired:\n        return True\n    return True\n",
     [T + "R3TeardownTests.test_reap_timeout_fails_teardown"]),
    # R3 P1-5: one atomic commit point; pre-replace signals never publish PASS
    ("r3-p1-5-pending-not-checked",
     "    with _cancel_signals_blocked():\n        sig = _pending_cancel_signal()\n",
     "    with _cancel_signals_blocked():\n        sig = None\n",
     [T + "R3CommitTests"]),
    ("r3-p1-5-no-pre-replace-guard",
     "            if commit_guard is not None and commit_guard():\n",
     "            if False:\n",
     [T + "R3CommitTests"]),
    ("r3-p1-5-sigpending-ignored",
     "        held = sorted(int(s) for s in sigpending() if s in _CANCEL_SIGNALS)\n",
     "        held = []\n",
     [T + "R3CommitTests"]),
    ("r3-p1-5-late-signal-overrides-exit",
     "        return _main(ns, runner=runner, smoke_runner=smoke_runner, repo_root=repo_root)\n",
     "        rc = _main(ns, runner=runner, smoke_runner=smoke_runner, repo_root=repo_root)\n"
     "        late = _pending_cancel_signal()\n"
     "        return 128 + late if late is not None else rc\n",
     [T + "R3CommitTests"]),
    # R3 P1-6: directory fsync after every replace; non-durable PASS retracted
    ("r3-p1-6-no-dir-fsync",
     "        try:\n            os.fsync(pfd)\n        except OSError as e:\n",
     "        try:\n            pass\n        except OSError as e:\n",
     [T + "R3CommitTests"]),
    ("r3-p1-6-pass-not-retracted",
     '                if report.get("verdict") != "FAIL":\n                    # Never leave a non-durable',
     "                if False:\n                    # Never leave a non-durable",
     [T + "R3CommitTests"]),
    # R3 P1-7: 96 MiB ceiling is the 3-node PSS SUM
    ("r3-p1-7-per-node-pss",
     "                if cluster_pss > MAX_CLUSTER_PSS_MIB:\n",
     "                if max(pss_values) > MAX_CLUSTER_PSS_MIB:\n",
     [T + "R3EvidenceTests.test_pss_ceiling_is_the_three_node_sum", T + "R2GateEvidenceTests"]),
    # F-095 ruling 2026-12-09: rc2 hard gate RK <= K3s same-scope per node; < 6/s reported only; BPF must be measured
    ("f095-rk-above-k3s-allowed", "                if wk > k3s_wk:\n", "                if False:\n",
     [T + "F095IdleGateTests.test_rustkube_must_not_exceed_k3s_on_any_node"]),
    ("f095-adr-goal-blocks", "                if wk > k3s_wk:\n",
     "                if wk > k3s_wk or wk >= MAX_IDLE_WAKEUPS_PER_S:\n",
     [T + "F095IdleGateTests.test_adr_goal_is_reported_not_blocking", T + "F095IdleGateTests.test_report_carries_the_adr_goal"]),
    ("f095-negative-k3s-baseline-allowed", "                if k3s_wk is None or k3s_wk < 0:\n",
     "                if k3s_wk is None:\n", [T + "F095IdleGateTests.test_missing_or_invalid_k3s_baseline_is_invalid"]),
    ("f095-k3s-baseline-optional", "                if k3s_wk is None or k3s_wk < 0:\n",
     "                if k3s_wk is not None and k3s_wk < 0:\n",
     [T + "F095IdleGateTests.test_missing_or_invalid_k3s_baseline_is_invalid"]),
    ("f095-bpf-not-measured-allowed", ' or "not measured" in method.lower():', ":",
     [T + "F095IdleGateTests.test_not_measured_bpf_is_invalid"]),
    ("f095-adr-goal-misreported", "    return all(v < MAX_IDLE_WAKEUPS_PER_S for v in vals if v is not None)",
     "    return True", [T + "F095IdleGateTests.test_adr_goal_is_reported_not_blocking",
                       T + "F095IdleGateTests.test_report_carries_the_adr_goal"]),
    # Single executable (multicall RC): strict alias links, full budget, server role via argv[0], role memory
    ("mc-tar-alias-target-unchecked", 'norm.rsplit("/", 1)[-1] in alias_links and m.linkname == MULTICALL_EXE:',
     'norm.rsplit("/", 1)[-1] in alias_links:', [T + "MulticallArtifactTests.test_tarball_link_negatives_fail"]),
    ("mc-tar-alias-name-unchecked", 'if m.issym() and norm.rsplit("/", 1)[-1] in alias_links and ',
     "if m.issym() and ", [T + "MulticallArtifactTests.test_tarball_link_negatives_fail"]),
    ("mc-tar-alias-without-exe", '        if links and not any(n.rsplit("/", 1)[-1] == MULTICALL_EXE for n, _ in files):\n',
     "        if False:\n", [T + "MulticallArtifactTests.test_tarball_link_negatives_fail"]),
    ("mc-tar-alias-not-exempt", "                if entry_name in aliases_ok:\n", "                if False:\n",
     [T + "MulticallArtifactTests.test_tarball_with_alias_symlinks_qualifies"]),
    ("mc-bin-alias-target-unchecked", "        if target != MULTICALL_EXE:\n", "        if False:\n",
     [T + "MulticallArtifactTests.test_bad_aliases_in_a_bin_dir_fail"]),
    ("mc-bin-alias-copy-allowed", "        if not entry.is_symlink():\n", "        if False:\n",
     [T + "MulticallArtifactTests.test_bad_aliases_in_a_bin_dir_fail"]),
    ("mc-alias-undeclared-allowed", "        if entry.name not in declared:\n", "        if False:\n",
     [T + "MulticallArtifactTests.test_bad_aliases_in_a_bin_dir_fail",
      P + "MulticallPackageTests.test_undeclared_alias_with_rc_fails"]),
    ("mc-extra-link-allowed", '            if entry.is_symlink():\n                problems.append(("extra-link"',
     '            if False:\n                problems.append(("extra-link"',
     [T + "MulticallArtifactTests.test_bad_aliases_in_a_bin_dir_fail"]),
    ("mc-agent-budget-on-single-exe", 'MULTICALL_SPEC = BinarySpec(MULTICALL_EXE, CI_TIER1_FULL_LIMIT_BYTES, "full"',
     'MULTICALL_SPEC = BinarySpec(MULTICALL_EXE, CI_TIER1_AGENT_LIMIT_BYTES, "full"',
     [T + "MulticallArtifactTests.test_single_exe_is_held_to_the_full_not_the_agent_budget"]),
    ("mc-agent-budget-silently-passes",
     'budgets_rec["agent"] = {"limit_bytes": CI_TIER1_AGENT_LIMIT_BYTES, "status": "not-applicable",',
     'budgets_rec["agent"] = {"limit_bytes": CI_TIER1_AGENT_LIMIT_BYTES, "status": "pass",',
     [T + "MulticallArtifactTests.test_bin_dir_qualifies_as_one_exe_with_full_budget"]),
    # User decision 2026-12-08 (size cap removed for now): the multicall exe size is informational, still ELF-checked
    ("mc-size-informational-flipped-to-gate", "size_gate=False)", "size_gate=True)",
     [T + "MulticallArtifactTests.test_multicall_size_is_informational_but_still_fully_elf_checked",
      T + "MulticallArtifactTests.test_single_exe_is_held_to_the_full_not_the_agent_budget"]),
    ("mc-informational-skips-elf",
     "                    read_cap = MAX_INFORMATIONAL_READ_BYTES\n                if size > read_cap:\n"
     "                    if not spec.size_gate:\n",
     "                    read_cap = spec.budget_bytes + MIB\n                if size > read_cap:\n"
     "                    if False:\n",
     [T + "MulticallArtifactTests.test_multicall_size_is_informational_but_still_fully_elf_checked"]),
    ("mc-informational-sanity-cap-removed", "                    read_cap = MAX_INFORMATIONAL_READ_BYTES\n",
     '                    read_cap = float("inf")\n',
     [T + "MulticallArtifactTests.test_multicall_above_the_sanity_read_cap_is_too_large_to_qualify"]),
    ("mc-informational-cap-check-dropped",
     "                    if not spec.size_gate:\n                        inv_fail(\"too-large-to-qualify\",",
     "                    if False:\n                        inv_fail(\"too-large-to-qualify\",",
     [T + "MulticallArtifactTests.test_multicall_above_the_sanity_read_cap_is_too_large_to_qualify"]),
    ("split-size-gate-dropped-after-read",
     "            if spec.size_gate:\n                if actual_size > spec.budget_bytes and size <= spec.budget_bytes:",
     "            if False:\n                if actual_size > spec.budget_bytes and size <= spec.budget_bytes:",
     [T + "MulticallArtifactTests.test_growth_between_fstat_and_read_is_rechecked"]),
    ("mc-informational-post-read-cap-dropped",
     "                if actual_size > MAX_INFORMATIONAL_READ_BYTES:", "                if False:",
     [T + "MulticallArtifactTests.test_growth_between_fstat_and_read_is_rechecked"]),
    ("mc-server-role-version-skipped",
     'spec.name in (MULTICALL_EXE, SERVER_BINARY)]', "spec.name in (MULTICALL_EXE,)]",
     [T + "MulticallArtifactTests.test_server_version_is_checked_through_the_alias_role"]),
    ("mc-smoke-argv0-not-server", "srec, sfails = smoke_runner(pathlib.Path(SERVER_BINARY), ",
     "srec, sfails = smoke_runner(pathlib.Path(server_src), ",
     [T + "MulticallArtifactTests.test_smoke_runs_the_single_exe_as_server_and_reports_role_memory"]),
    ("mc-role-memory-claims-unstarted-roles", '        out[role] = {"measured": False, "reason": ROLES_NOT_STARTED_REASON}',
     '        out[role] = {"measured": True, "reason": ROLES_NOT_STARTED_REASON}',
     [T + "MulticallArtifactTests.test_smoke_runs_the_single_exe_as_server_and_reports_role_memory"]),
    ("mc-layout-missing-server-is-multicall", 'return "multicall" if (bin_dir / SERVER_BINARY).is_symlink() else "split"',
     'return "split" if (bin_dir / SERVER_BINARY).is_file() else "multicall"',
     [T + "MulticallArtifactTests.test_layout_resolution"]),
    ("mc-rc-manifest-ignored", 'return "multicall" if rc_aliases else "split"', 'return "split"',
     [T + "MulticallArtifactTests.test_layout_resolution",
      P + "MulticallPackageTests.test_multicall_end_to_end_package_evidence_and_qualify"]),
    ("mc-alias-integrity-unchecked", "            if now != target:\n", "            if False:\n",
     [T + "MulticallArtifactTests.test_alias_retargeted_during_the_run_fails_integrity"]),
    # R3 P1-8: every shipped tarball file bound into artifact_digest
    ("r3-p1-8-unaccounted-files-allowed",
     "                elif entry_name not in canonical_digests:\n",
     "                elif False:\n",
     [T + "R3EvidenceTests"]),
    ("r3-p1-8-noncanonical-manifest-allowed",
     "                    if src_text_for_tar(bin_dir) != manifest_text:\n",
     "                    if False:\n",
     [T + "R3EvidenceTests"]),
    # R3 P1-9: executables run from sealed memfds only
    ("r3-p1-9-unsealed", "        fcntl.fcntl(wfd, F_ADD_SEALS, _MEMFD_SEALS)\n", "        pass\n",
     [T + "R3StagingTests"]),
    ("r3-p1-9-seals-unverified",
     "        if seals & _MEMFD_SEALS != _MEMFD_SEALS:\n            raise StagingError(errno.EPERM,",
     "        if False:\n            raise StagingError(errno.EPERM,",
     [T + "R3StagingTests"]),
    ("r3-p1-9-smoke-execs-path",
     "            own_exec_fd, _digest = stage_sealed_memfd(server_bin.name, src_bytes)\n",
     "            own_exec_fd, _digest = os.open(server_bin, os.O_RDONLY | os.O_CLOEXEC), \"\"\n",
     [T + "SmokeTests.test_direct_smoke_executes_a_sealed_memfd_copy"]),
    # R3 P1-10: incremental tar iteration, limits per member
    ("r3-p1-10-member-limit-off", "            if count > TARBALL_MAX_MEMBERS:\n", "            if False:\n",
     [T + "R3TarballLimitTests"]),
    ("r3-p1-10-bytes-limit-off", "            if total > TARBALL_MAX_UNPACKED_BYTES:\n", "            if False:\n",
     [T + "R3TarballLimitTests"]),
    ("r3-p1-10-getmembers-prescan", "        count = 0\n", "        tf.getmembers()\n        count = 0\n",
     [T + "R3TarballLimitTests"]),
    # R3 P1-11: e_entry must be file-backed (filesz + offset), checked by readelf too
    ("r3-p1-11-entry-uses-memsz",
     "        if p_vaddr <= entry < p_vaddr + p_filesz:\n",
     "        if p_vaddr <= entry < p_vaddr + _p_memsz:\n",
     [T + "R2ElfEntryTests", T + "R3ElfEntryTests"]),
    ("r3-p1-11-entry-offset-unchecked",
     "            if 0 <= p_offset + (entry - p_vaddr) < file_size:\n",
     "            if True:\n",
     [T + "R2ElfEntryTests", T + "R3ElfEntryTests"]),
    ("r3-p1-11-readelf-entry-unchecked",
     '        "entry": info.entry,\n        "entry_in_exec_load": info.entry_in_exec_load,\n',
     '        "entry": info.entry,\n        "entry_in_exec_load": facts["entry_in_exec_load"],\n',
     [T + "R3ElfEntryTests"]),
    # R3 P1-12: a thread exiting inside the window makes wakeups unmeasurable
    ("r3-p1-12-exited-thread-dropped", "    if exited:\n", "    if False:\n",
     [T + "R2WakeupTests"]),
    # R3 P1-13: ESRCH on SIGCONT never credited; graceful shutdown must be log-attributed
    ("r3-p1-13-sigcont-esrch-swallowed",
     '        return False, term_err or "ESRCH on SIGCONT: server vanished before resume; SIGTERM handling unconfirmed"\n',
     "        pass\n",
     [T + "R2SigtermAttributionTests.test_esrch_means_already_exited"]),
    ("r3-p1-13-shutdown-unattributed-accepted", "                    if not attributed:\n", "                    if False:\n",
     [T + "SmokeTests.test_clean_exit_without_sigterm_handling_is_not_attributed"]),
    ("r3-p1-13-pre-sigterm-log-credited",
     '                        _read_log_from(run.fd, "server.log", log_mark)\n',
     '                        _read_log_from(run.fd, "server.log", 0)\n',
     [T + "SmokeTests.test_clean_exit_without_sigterm_handling_is_not_attributed"]),
    # R3 P1-14: every list item and watch event validated before name filtering
    ("r3-p1-14-list-meta-unchecked",
     '    for key in ("name", "uid", "resourceVersion"):\n',
     '    for key in ("name",):\n',
     [T + "R3ApiValidationTests"]),
    ("r3-p1-14-event-type-coerced",
     '    if not isinstance(etype, str):\n        return f"event type {etype!r} is not a string"\n'
     '    if etype not in _WATCH_OBJECT_EVENTS:\n        return f"unexpected event type {etype!r}"\n',
     "    etype = str(etype)\n",
     [T + "R3ApiValidationTests"]),
    ("r3-p1-14-event-filtered-before-validation",
     "            why = watch_event_problem(ev)\n            if why is not None:\n",
     '            if _as_dict(_as_dict(_as_dict(ev).get("object")).get("metadata")).get("name") != name:\n'
     "                continue\n"
     "            why = watch_event_problem(ev)\n            if why is not None:\n",
     [T + "R3ApiValidationTests"]),
    # R3 P1-15: exact manifest names and implicit inputs (Cargo.toml) protected
    ("r3-p1-15-exact-manifest-names-dropped",
     "        if exact:\n            add(exact.group(2))\n",
     "        if False:\n            add(exact.group(2))\n",
     [T + "R3ReportOutProtectionTests.test_exact_manifest_names_are_protected"]),
    ("r3-p1-15-cargo-toml-unprotected",
     '        implicit.append((root / "Cargo.toml").absolute())\n',
     "        pass\n",
     [T + "R3ReportOutProtectionTests.test_implicit_cargo_toml_is_protected"]),
    # R3 P1-16: argparse errors publish a protected FAIL report and exit 2
    ("r3-p1-16-parse-error-not-invalidated",
     "        except ArgParseFailure as e:\n            return _argparse_failure(args, str(e), repo_root)\n",
     "        except ArgParseFailure:\n            return 2\n",
     [T + "R3ReportOutProtectionTests.test_argparse_errors_invalidate_stale_pass"]),
    ("r3-p1-16-parse-error-protection-skipped",
     'gate="usage"), protected + others)\n',
     'gate="usage"), [])\n',
     [T + "R3ReportOutProtectionTests.test_argparse_error_report_never_overwrites_an_input"]),
    ("r3-p1-16-unknown-flag-values-unprotected",
     'gate="usage"), protected + others)\n',
     'gate="usage"), protected)\n',
     [T + "R3ReportOutProtectionTests.test_argparse_error_report_never_overwrites_an_input"]),
    # R4 P1-1: memfd sealing works when fcntl lacks F_ADD_SEALS/F_GET_SEALS/F_SEAL_* (Python 3.12 builds)
    ("r4-p1-1-add-seals-no-fallback",
     'F_ADD_SEALS: int = getattr(fcntl, "F_ADD_SEALS", 1033)\n',
     'F_ADD_SEALS: int = getattr(fcntl, "F_ADD_SEALS", None)\n',
     [T + "R4SealAbiFallbackTests"]),
    ("r4-p1-1-get-seals-no-fallback",
     'F_GET_SEALS: int = getattr(fcntl, "F_GET_SEALS", 1034)\n',
     'F_GET_SEALS: int = getattr(fcntl, "F_GET_SEALS", None)\n',
     [T + "R4SealAbiFallbackTests"]),
    ("r4-p1-1-seal-seal-wrong-abi",
     'F_SEAL_SEAL: int = getattr(fcntl, "F_SEAL_SEAL", 0x0001)\n',
     'F_SEAL_SEAL: int = getattr(fcntl, "F_SEAL_SEAL", 0)\n',
     [T + "R4SealAbiFallbackTests"]),
    ("r4-p1-1-seal-shrink-wrong-abi",
     'F_SEAL_SHRINK: int = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)\n',
     'F_SEAL_SHRINK: int = getattr(fcntl, "F_SEAL_SHRINK", 0)\n',
     [T + "R4SealAbiFallbackTests"]),
    ("r4-p1-1-seal-grow-wrong-abi",
     'F_SEAL_GROW: int = getattr(fcntl, "F_SEAL_GROW", 0x0004)\n',
     'F_SEAL_GROW: int = getattr(fcntl, "F_SEAL_GROW", 0)\n',
     [T + "R4SealAbiFallbackTests"]),
    ("r4-p1-1-seal-write-wrong-abi",
     'F_SEAL_WRITE: int = getattr(fcntl, "F_SEAL_WRITE", 0x0008)\n',
     'F_SEAL_WRITE: int = getattr(fcntl, "F_SEAL_WRITE", 0)\n',
     [T + "R4SealAbiFallbackTests"]),
    ("r4-p1-1-seal-future-write-wrong-abi",
     'F_SEAL_FUTURE_WRITE: int = getattr(fcntl, "F_SEAL_FUTURE_WRITE", 0x0010)\n',
     'F_SEAL_FUTURE_WRITE: int = getattr(fcntl, "F_SEAL_FUTURE_WRITE", 0x0008)\n',
     [T + "R4SealAbiFallbackTests"]),
    ("r4-p1-1-stage-uses-fcntl-attr",
     "        fcntl.fcntl(wfd, F_ADD_SEALS, _MEMFD_SEALS)\n",
     "        fcntl.fcntl(wfd, fcntl.F_ADD_SEALS, _MEMFD_SEALS)\n",
     [T + "R4SealAbiFallbackTests"]),
    ("r4-p1-1-verify-uses-fcntl-attr",
     "        seals = fcntl.fcntl(sf.fd, F_GET_SEALS)\n",
     "        seals = fcntl.fcntl(sf.fd, fcntl.F_GET_SEALS)\n",
     [T + "R4SealAbiFallbackTests"]),
    # F-086: PGO optional (absent -> pgo=none, still counts) but a supplied doc is still validated;
    # with --rc the SBOM must bind exactly the RC commit.
    ("f086-pgo-required-again",
     '("tarball", "sbom") + tuple(\n    k for k in EVIDENCE_KINDS if k not in OPTIONAL_EVIDENCE\n)',
     '("tarball", "sbom") + EVIDENCE_KINDS',
     [T + "R2GateEvidenceTests.test_missing_pgo_still_counts_and_reports_none", T + "RepoContractTests"]),
    ("f086-pgo-none-unreported", '        report["pgo"] = "none"\n', '        report["pgo"] = None\n',
     [T + "R2GateEvidenceTests.test_missing_pgo_still_counts_and_reports_none"]),
    ("f086-supplied-pgo-unvalidated",
     "            if path is None:\n                continue\n            item: dict",
     '            if path is None or kind == "pgo-provenance":\n                continue\n            item: dict',
     [T + "R2GateEvidenceTests.test_supplied_invalid_pgo_still_fails"]),
    ("f086-pgo-verdict-lenient",
     'report["pgo"] = "use" if pgo_item.get("status") == "pass" else "unverified"', 'report["pgo"] = "use"',
     [T + "R2GateEvidenceTests.test_supplied_invalid_pgo_still_fails"]),
    ("f086-sbom-commit-unbound", 'if rc_commit is not None and sgate["commits"] != [rc_commit]:', "if False:",
     [T + "SbomCommitBindingTests"]),
    ("f086-sbom-extra-commit-allowed", 'sgate["commits"] != [rc_commit]:', 'rc_commit not in sgate["commits"]:',
     [T + "SbomCommitBindingTests"]),
]

# Mutants of the F-086 producer (package_rc.py). Never select
# test_end_to_end_package_and_evidence_qualify_with_rc: it needs the in-repo RC hook path.
PKG_MUTANTS: list[tuple[str, str, str, list[str]]] = [
    ("pkg-required-binaries-unchecked", "    if missing:\n", "    if False:\n",
     [P + "PackageTests.test_rc_missing_required_binary_is_refused"]),
    ("pkg-tar-unsorted", "for name in sorted({**files, **links}, key=lambda n: n.encode()):",
     "for name in {**files, **links}:",
     [P + "PackageTests.test_tarball_is_deterministic_sorted_and_pax_free"]),
    ("pkg-tar-owner-leaks", "ti.uid = ti.gid = 0", "ti.uid = ti.gid = 1",
     [P + "PackageTests.test_tarball_is_deterministic_sorted_and_pax_free"]),
    ("pkg-gzip-mtime-leaks", "mtime=0, compresslevel=9", "compresslevel=9",
     [P + "PackageTests.test_tarball_is_deterministic_sorted_and_pax_free"]),
    ("pkg-sbom-crate-checksum-dropped", '            comp["hashes"] = [{"alg": "SHA-256", "content": c["checksum"]}]\n',
     "            pass\n", [P + "PackageTests.test_sbom_lists_every_cargo_lock_package_and_binds_commit"]),
    ("pkg-sbom-commit-unbound", "{\"name\": qa.SBOM_COMMIT_PROPERTY, \"value\": commit}",
     "{\"name\": \"rustkube:source\", \"value\": commit}",
     [P + "PackageTests.test_sbom_lists_every_cargo_lock_package_and_binds_commit"]),
    ("pkg-sbom-clash-ignored", "    if clash:\n", "    if False:\n",
     [P + "PackageTests.test_crate_checksum_named_like_a_binary_is_refused"]),
    ("pkg-cargo-lock-checksum-unchecked", 'if "checksum" in ent and not _HEX64.fullmatch(ent["checksum"]):', "if False:",
     [P + "PackageTests.test_bad_cargo_lock_is_refused"]),
    ("pkg-conformance-result-lenient",
     'ok = v["conformance-100-run"] == "PASS" and passed == total and not v["reasons"]', "ok = passed > 0",
     [P + "EvidenceTests.test_conformance_failures_are_never_pass"]),
    ("pkg-chaos-binary-unbound", "    if got != want:\n", "    if False:\n",
     [P + "EvidenceTests.test_chaos_unbound_report_is_refused"]),
    ("pkg-chaos-rc-block-unchecked", "        if bad:\n", "        if False:\n",
     [P + "EvidenceTests.test_chaos_unbound_report_is_refused"]),
    ("pkg-chaos-outcome-unchecked", 'ok = (rep.get("outcome") == "PASS" and ', "ok = (",
     [P + "EvidenceTests.test_chaos_non_pass_source_is_never_pass"]),
    ("pkg-chaos-counts-unchecked", ' and rep.get("counts_for_gate") is True', "",
     [P + "EvidenceTests.test_chaos_non_pass_source_is_never_pass"]),
    ("pkg-chaos-scenarios-unchecked", "and passed > 0 and failed == 0)", ")",
     [P + "EvidenceTests.test_chaos_non_pass_source_is_never_pass"]),
    ("pkg-three-node-commit-unbound", 'if m.get("commit") != manifest["commit"]:', "if False:",
     [P + "EvidenceTests.test_three_node_unbound_or_malformed_is_refused"]),
    ("pkg-three-node-binary-unbound", "if rc_sha256(manifest, name) != sha:", "if False:",
     [P + "EvidenceTests.test_three_node_unbound_or_malformed_is_refused"]),
    ("pkg-three-node-count-unchecked", "len(nodes) != qa.THREE_NODE_COUNT:", "len(nodes) < 1:",
     [P + "EvidenceTests.test_three_node_unbound_or_malformed_is_refused"]),
    ("pkg-three-node-budget-ignored", 'doc.update(result="fail" if problems else "pass"', 'doc.update(result="pass"',
     [P + "EvidenceTests.test_three_node_pass_and_budget_fail",
      P + "EvidenceTests.test_three_node_rk_above_k3s_fails_and_adr_goal_never_blocks"]),
    # Multicall RC: the tarball ships `<alias> -> rustkube` links (never in SHA256SUMS); aliases bind to rustkube
    ("pkg-mc-alias-link-target", "links = {a: qa.MULTICALL_EXE for a in aliases}",
     'links = {a: "./" + qa.MULTICALL_EXE for a in aliases}',
     [P + "MulticallPackageTests.test_multicall_end_to_end_package_evidence_and_qualify"]),
    ("pkg-mc-aliases-dropped", 'build_tarball(rc_id, payload, commit_time, sorted(manifest.get("multicall_aliases") or ()))',
     "build_tarball(rc_id, payload, commit_time)",
     [P + "MulticallPackageTests.test_multicall_end_to_end_package_evidence_and_qualify"]),
    ("pkg-mc-alias-without-exe", "    if aliases and qa.MULTICALL_EXE not in payload:\n", "    if False:\n",
     [P + "MulticallPackageTests.test_aliases_without_the_exe_are_refused"]),
    ("pkg-mc-alias-sha-unresolved", '        rec = manifest["binaries"].get(qa.MULTICALL_EXE)\n', "        rec = None\n",
     [P + "MulticallPackageTests.test_multicall_end_to_end_package_evidence_and_qualify"]),
    # F-095: the K3s baseline must come from the same venue / idle workload and be paired node by node
    ("pkg-three-node-venue-unchecked", '        if m["venue"].get(key) != k["venue"].get(key):', "        if False:",
     [P + "EvidenceTests.test_three_node_baseline_from_another_venue_or_workload_is_refused"]),
    ("pkg-three-node-workload-unchecked", '        if m["workload"].get(key) != k["workload"].get(key):', "        if False:",
     [P + "EvidenceTests.test_three_node_baseline_from_another_venue_or_workload_is_refused"]),
    ("pkg-three-node-target-unchecked", '    if m.get("target") != target:', "    if False:",
     [P + "EvidenceTests.test_three_node_baseline_from_another_venue_or_workload_is_refused",
      P + "EvidenceTests.test_three_node_unbound_or_malformed_is_refused"]),
    ("pkg-three-node-running-workload-allowed", '    if m["workload"].get("workload_stopped") is not True:', "    if False:",
     [P + "EvidenceTests.test_three_node_baseline_from_another_venue_or_workload_is_refused"]),
    ("pkg-three-node-k3s-sha-unchecked", 'or not _HEX64.fullmatch(kbins["k3s"]):', ":",
     [P + "EvidenceTests.test_three_node_baseline_from_another_venue_or_workload_is_refused"]),
    ("pkg-three-node-pairing-misordered", "for rn, kn in zip(rk_nodes, k3s_nodes):",
     "for rn, kn in zip(rk_nodes, reversed(k3s_nodes)):", [P + "EvidenceTests.test_three_node_pairs_by_sorted_node_name"]),
    ("pkg-three-node-nodes-unsorted", '    return sorted(clean, key=lambda n: n["node"])', "    return clean",
     [P + "EvidenceTests.test_three_node_pairs_by_sorted_node_name"]),
    ("pkg-three-node-bpf-not-measured", ' or "not measured" in method.lower():', ":",
     [P + "EvidenceTests.test_three_node_unbound_or_malformed_is_refused",
      P + "EvidenceTests.test_three_node_baseline_from_another_venue_or_workload_is_refused"]),
    ("pkg-three-node-adr-flag-wrong", '"adr_goal_6_per_s_met": rn["idle_wakeups_per_s"] < qa.MAX_IDLE_WAKEUPS_PER_S',
     '"adr_goal_6_per_s_met": True', [P + "EvidenceTests.test_three_node_rk_above_k3s_fails_and_adr_goal_never_blocks"]),
]


def run_tests(workdir: pathlib.Path, tests: list[str], py_flags: list[str]) -> tuple[int, str]:
    env = dict(os.environ)
    env.update({
        "RK_QUALIFY_MUTANT": "1",
        "RK_QUALIFY_REPO_ROOT": str(REPO),
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    r = subprocess.run(
        [sys.executable, *py_flags, "-m", "unittest", "-q", *tests],
        cwd=workdir, env=env, capture_output=True, text=True, timeout=600, check=False,
    )
    return r.returncode, (r.stdout + r.stderr)[-1500:]


def prepare(root: pathlib.Path, name: str, old: str | None, new: str | None,
            target_name: str = "qualify_artifact.py") -> pathlib.Path:
    d = root / name
    d.mkdir()
    for f in FILES:
        shutil.copy2(HERE / f, d / f)
    if old is not None and new is not None:
        target = d / target_name
        src = target.read_text()
        n = src.count(old)
        if n != 1:
            raise ValueError(f"mutation anchor for {name!r} matched {n} times (want exactly 1)")
        mutated = src.replace(old, new, 1)
        try:
            compile(mutated, str(target), "exec")
        except SyntaxError as e:
            raise ValueError(f"mutant {name!r} is not valid Python (would be a false kill): {e}") from e
        target.write_text(mutated)
    return d


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Mutation checks for qualify_artifact.py + package_rc.py")
    ap.add_argument("--json", action="store_true", help="print a JSON summary on stdout")
    ap.add_argument("--jobs", type=int, default=min(12, os.cpu_count() or 1))
    ap.add_argument("-O", dest="opt", action="count", default=0, help="run tests with python -O / -OO")
    ns = ap.parse_args(argv)
    py_flags = ["-" + "O" * ns.opt] if ns.opt else []
    t0 = time.monotonic()
    results: list[dict[str, object]] = []
    mutants = [(*m, "qualify_artifact.py") for m in MUTANTS] + [(*m, "package_rc.py") for m in PKG_MUTANTS]
    ids = [m[0] for m in mutants]
    if len(set(ids)) != len(ids):
        sys.stderr.write("duplicate mutant ids\n")
        return 2
    with tempfile.TemporaryDirectory(prefix="rk-qualify-mut-") as td:
        root = pathlib.Path(td)
        all_tests = sorted({t for m in mutants for t in m[3]})
        base = prepare(root, "baseline", None, None)
        rc, out = run_tests(base, all_tests, py_flags)
        if rc != 0:
            sys.stderr.write(f"baseline (unmutated) selection FAILED; mutation results would be meaningless:\n{out}\n")
            return 2

        def one(m: tuple[str, str, str, list[str], str]) -> dict[str, object]:
            mid, old, new, tests, target = m
            try:
                d = prepare(root, mid, old, new, target)
            except ValueError as e:
                return {"id": mid, "status": "invalid", "detail": str(e)}
            rc, out = run_tests(d, tests, py_flags)
            return {"id": mid, "status": "killed" if rc != 0 else "survived", "tests": tests,
                    **({} if rc != 0 else {"detail": out})}

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, ns.jobs)) as ex:
            results = list(ex.map(one, mutants))
    killed = sum(1 for r in results if r["status"] == "killed")
    for r in results:
        sys.stderr.write(f"mutant {r['id']:<34} {str(r['status']).upper()}\n")
        if r["status"] != "killed":
            sys.stderr.write(f"  {r.get('detail', '')}\n")
    elapsed = round(time.monotonic() - t0, 1)
    sys.stderr.write(f"mutation score: {killed}/{len(results)} killed in {elapsed}s\n")
    if ns.json:
        sys.stdout.write(json.dumps({"killed": killed, "total": len(results), "elapsed_s": elapsed,
                                     "mutants": results}, indent=2) + "\n")
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
