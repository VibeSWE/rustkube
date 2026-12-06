#!/usr/bin/env python3
"""Mutation check for `shadow_soak.py`: each mutation disables one safety
check or SLO rule; `test_unit.py` must fail ("KILLED") for every one of them.

Run: ``python3 tools/shadow-soak/mutation_check.py`` (exit 0 = all killed).
Each mutant runs in a private temporary copy; the checkout is never modified.
"""

from __future__ import annotations

import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

#: (id, exact original snippet, replacement). Each snippet must occur once.
MUTATIONS: list[tuple[str, str, str]] = [
    ("kubectl-allowlist-open", 'raise SoakError(f"refusing non-read-only kubectl invocation {args!r}")', "return"),
    ("same-kubeconfig-allowed", 'if same_file and (src.context or "") == (tgt.context or ""):', "if False:"),
    ("same-endpoint-allowed", "if normalize_endpoint(s_url) == normalize_endpoint(t_url):", "if False:"),
    ("same-uid-allowed", "        if ua == ub:\n", "        if False:\n"),
    ("unproven-distinct-allowed", 'checks.append(Check("distinct_cluster_uids", proven,',
     'checks.append(Check("distinct_cluster_uids", True,'),
    ("target-identity-any", "and all(ident.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())",
     "and any(ident.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())"),
    ("rustkube-source-allowed", "elif looks_like_rustkube(doc):", "elif False:"),
    ("writable-source-allowed", "            writable.append(f\"*: {verb!r} on '*.*'\")\n", "            pass\n"),
    ("world-readable-kubeconfig", "elif os.stat(path).st_mode & 0o004:", "elif False:"),
    ("render-root-allowed", 'if not ns.run_as_user or ns.run_as_user in ("root", "0"):', "if not ns.run_as_user:"),
    ("render-public-bind", 'raise SoakError(f"--status-addr {ns.status_addr} must bind loopback")', "pass"),
    ("isolation-always-on", '    if _strict_bool(ns, "exclusive_passive_target"):\n        args.append',
     "    if True:\n        args.append"),
    ("protect-system-full", "ProtectSystem=strict\nProtectHome=read-only\nPrivateTmp=yes\nPrivateDevices",
     "ProtectSystem=full\nProtectHome=read-only\nPrivateTmp=yes\nPrivateDevices"),
    ("mirror-readyz-503-ok", '    if st != 200:\n        violate("mirror_readyz"', '    if st not in (200, 503):\n        violate("mirror_readyz"'),
    ("metrics-contract-silent", '            problems.append(f"missing {name}")', "            pass"),
    ("watcher-threshold-off-by-one", "if v is not None and v > slo[key]:", "if v is not None and v > slo[key] + 1:"),
    ("target-identity-not-rechecked", "if not ok or not is_rustkube_version(vdoc):", "if not ok:"),
    ("error-rate-ignored", 'delta > slo["max_errors_per_hour"] * dt_h', "delta > 1e12"),
    ("restart-undetected", "values[name] < pm[name] for name in MIRROR_COUNTERS",
     "values[name] < pm[name] - 1e12 for name in MIRROR_COUNTERS"),
    ("stall-undetected", "        if prev_progress == progress:\n", "        if False:\n"),
    ("rss-leak-ignored", 'rss > base * (1 + slo["rss_growth_max_ratio"])', "rss > base * 100"),
    ("drift-no-intersection", "persistent = set(k1) & set(k2)", "persistent = set(k1) | set(k2)"),
    ("verify-incoherent-accepted", 'if (rc == 0) != (not doc["diffs"]):', "if False:"),
    ("torn-tail-not-repaired", '                    line = b"\\n" + line', "                    pass"),
    ("config-typos-accepted", "    if unknown:\n        raise SoakError(f\"unknown --config keys", "    if False:\n        raise SoakError(f\"unknown --config keys"),
    ("report-gap-ignored", "            elif gap > max_gap:", "            elif gap > max_gap * 1000:"),
    ("report-pass-early", "    elif current >= target_secs and drift_ok:", "    elif drift_ok:"),
    ("report-stale-ignored", "    if stale and not allow_stale:", "    if False:"),
    ("report-malformed-ignored", '        reasons.append(f"{ledger.malformed_lines} malformed ledger lines")', "        pass"),
    ("rollback-writers-ignored", "if not argv or os.path.basename(argv[0]) != MIRROR_BIN_NAME:", "if True:"),
    ("rollback-quiescence-skipped", "quiet = fp1 is not None and fp1 == fp2", "quiet = fp1 is not None"),
    ("rollback-unit-state-ignored", 'inactive = props.get("ActiveState") in ("inactive", "failed")', "inactive = True or None"),
    ("rollback-port-ignored", 'Check("status_port_closed", not port_open,', 'Check("status_port_closed", True,'),
    ("rollback-overwrites-bundle", "        os.mkdir(fdir, 0o700)  # never reuse/overwrite an existing bundle",
     "        os.makedirs(fdir, 0o700, exist_ok=True)"),
    # -- Astra R1 P1-1: every mirror start/restart is verified before exec
    ("p1-1-unit-execs-mirror-directly", "for a in start_verified_argv(ns))", "for a in mirror_argv)"),
    ("p1-1-start-verified-execs-unchecked", "    if not ok:\n        hard = pin is None", "    if False:\n        hard = pin is None"),
    ("p1-1-identity-pin-ignored", "pin_ok = identity_key(pin) == identity_key(ident)", "pin_ok = True"),
    ("p1-1-missing-pin-accepted", 'checks.append(Check("identity_pin_match", False, perr))', "pass"),
    ("p1-1-failed-preflight-repins", "    if ok and ident is not None:\n", "    if ident is not None:\n"),
    # -- P1-2: effective per-namespace RBAC, fail-closed
    ("p1-2-namespaced-rules-ignored", "rule_writable, rule_unknown, n_ns = effective_source_grants(src)",
     "rule_writable, rule_unknown, n_ns = [], [], 0"),
    ("p1-2-non-read-verb-accepted", "        bad = vs - SOURCE_READ_VERBS\n", "        bad = set()\n"),
    ("p1-2-nonresource-write-accepted", "    return vs - SOURCE_NONRESOURCE_READ_VERBS", "    return set()"),
    ("p1-2-incomplete-accepted", 'if "incomplete" in (err or "").lower():', "if False:"),
    ("p1-2-unlistable-namespaces-accepted",
     'return writable, [f"cannot list source namespaces: {lerr}"], 0', "return writable, [], 0"),
    ("p1-2-failed-review-accepted",
     '            unverifiable.append(f"{ns}: `auth can-i --list` exited {rc}: {(err or out).strip()[:200]}")\n',
     "            pass\n"),
    ("p1-2-unparseable-row-skipped",
     '            return None, f"unparseable `auth can-i --list` row {line[:160]!r}"', "            continue"),
    # -- P1-3: strict JSON booleans
    ("p1-3-config-bool-truthy", 'ok, want = isinstance(val, bool), "a JSON boolean (true/false)"',
     'ok, want = True, "a JSON boolean (true/false)"'),
    ("p1-3-strict-bool-truthy", "    if not isinstance(val, bool):\n        raise SoakError(f\"{key} must be a boolean",
     "    if False:\n        raise SoakError(f\"{key} must be a boolean"),
    # -- P1-4: systemctl probe failures are recorded, never dropped
    ("p1-4-systemctl-failure-swallowed", '            violate("mirror_unit_probe", perr)', "            pass"),
    ("p1-4-invalid-mainpid-ignored",
     """                violate("mirror_unit_probe", f"{ns.mirror_unit} MainPID={props['MainPID']!r} is not a PID")""",
     "                pass"),
    ("p1-4-probe-crash-dropped", "    except Exception as exc:  # noqa: BLE001", "    except ZeroDivisionError as exc:  # noqa: BLE001"),
    # -- P1-5: persistent drift keyed by (gvr, namespace, name)
    ("p1-5-drift-key-includes-kind", "obj = f\"{d.get('gvr', '')}|{d.get('namespace', '')}|{d.get('name', '')}\"",
     "obj = f\"{d.get('gvr', '')}|{d.get('namespace', '')}|{d.get('name', '')}|{kind}\""),
    # -- P1-6: measurable WAL + statvfs free bytes/percent
    ("p1-6-unmeasured-wal-accepted", '        if slo["require_wal_probe"]:', "        if False:"),
    ("p1-6-negative-wal-metric-accepted", "                and metric > 0:", "                and True:"),
    ("p1-6-free-percent-ignored", "    if pct < min_pct:", "    if False:"),
    ("p1-6-zero-total-statvfs-accepted", "    if total <= 0 or free < 0:", "    if False:"),
    # -- P1-7: future-dated ledger samples
    ("p1-7-future-samples-accepted", "    if future:\n", "    if False:\n"),
    # -- P1-8: identity-bound ledger and streak
    ("p1-8-identity-change-keeps-streak", '            if identity_key(rec.get("identity")) != prev_key:', "            if False:"),
    ("p1-8-identity-not-required", '    if identity_key(rec.get("identity")) is None:\n        p.append("identity")',
     '    if False:\n        p.append("identity")'),
    ("p1-8-health-pin-mismatch-ignored", "        elif identity_key(pin) != cur_key:", "        elif False:"),
    ("p1-8-health-unknown-identity-ok", '        violate("cluster_identity_unknown",', '        (lambda *_: None)("cluster_identity_unknown",'),
    ("p1-8-identity-not-recorded", '    rec["identity"] = {"source": s_id, "target": t_id}', '    rec["identity"] = {}'),
    # -- P1-9: /proc visibility errors fail the writer check
    ("p1-9-proc-enumeration-error-ignored", 'return found, [f"cannot enumerate {env.proc_root}: {exc}"]', "return found, []"),
    ("p1-9-cmdline-error-skipped", "            if exc.errno in VANISHED_PID_ERRNOS:\n", "            if True:\n"),
    ("p1-9-visibility-errors-ignored", "not writers and not proc_errors,", "not writers,"),
    # -- P1-10: successful LISTs + collection resourceVersion
    ("p1-10-404-collection-accepted", '            return None, f"{path}: LIST failed: {str(doc)[:200]}"', "            continue"),
    ("p1-10-collection-rv-not-hashed", 'h.update(f"{path}|collection-rv|{crv}\\n".encode())', "pass"),
    ("p1-10-collection-rv-optional", "        if not isinstance(crv, str) or not crv:\n", "        if False:\n"),
    # == Astra R2 ==
    # -- R2 P1-1: recognizable source /version; definite conflicts exit 2
    ("r2-1-source-unidentified-accepted",
     '    elif not is_kubernetes_version(doc):\n        checks.append(Check("source_not_rustkube", False,',
     '    elif False:\n        checks.append(Check("source_not_rustkube", False,'),
    ("r2-1-k8s-version-any-dict", "    if not isinstance(doc, dict):\n        return False\n    major, minor, git",
     "    if isinstance(doc, dict):\n        return True\n    major, minor, git"),
    ("r2-1-k8s-version-fields-optional",
     "    if not all(isinstance(v, str) and v for v in (major, minor, git)):\n        return False",
     "    if not isinstance(git, str):\n        return False"),
    ("r2-1-k8s-version-mismatch-accepted",
     'return int(m.group(1)) == int(major) and int(m.group(2)) == int(minor.rstrip("+"))', "return True"),
    ("r2-1-rustkube-without-version-info", "return is_kubernetes_version(doc) and all(", "return all("),
    ("r2-1-fatal-verdicts-retryable", " or any(not c.ok and c.fatal for c in checks)", ""),
    ("r2-1-same-endpoint-retryable", '({normalize_endpoint(s_url)}); refusing",\n                            fatal=True))',
     '({normalize_endpoint(s_url)}); refusing"))'),
    ("r2-1-same-uid-retryable", 'same cluster; refusing",\n                                fatal=True))',
     'same cluster; refusing"))'),
    ("r2-1-same-kubeconfig-retryable",
     '"source and target use the same kubeconfig file and context; refusing", fatal=True))',
     '"source and target use the same kubeconfig file and context; refusing"))'),
    ("r2-1-unidentified-source-retryable", 'refusing an unidentified source",\n                            fatal=True))',
     'refusing an unidentified source"))'),
    ("r2-1-non-rustkube-target-retryable", '{RUSTKUBE_IDENTITY}, got {_version_identity(doc)})", fatal=True))',
     '{RUSTKUBE_IDENTITY}, got {_version_identity(doc)})"))'),
    ("r2-1-writable-source-retryable", 'msg + "; refusing", fatal=bool(writable)))', 'msg + "; refusing"))'),
    ("r2-1-flag-mismatch-retryable", 'f"all {len(needed)} flags advertised", fatal=True))',
     'f"all {len(needed)} flags advertised"))'),
    # -- R2 P1-2: dangerous subresources (incl. wildcards) + paginated namespaces
    ("r2-2-dangerous-coverage-ignored", "        if dangerous_coverage(resource):\n            return vs\n",
     "        if False:\n            return vs\n"),
    ("r2-2-star-resource-not-wildcard", 'if (resource == "*" and sub in ("", "*"))',
     'if (resource == "*" and sub in ("*",))'),
    ("r2-2-star-subresource-not-wildcard", '(sub == d_sub and resource in ("*", d_res))',
     "(sub == d_sub and resource == d_res)"),
    ("r2-2-star-group-not-wildcard", 'if group not in ("*", d_group):', "if group != d_group:"),
    ("r2-2-res-star-not-covering", 'or (resource == d_res and sub == "*")', "or False"),
    ("r2-2-ssar-dangerous-skipped", "    sub_granted, sub_unknown = dangerous_subresource_grants(src)",
     "    sub_granted, sub_unknown = [], []"),
    ("r2-2-ssar-unknown-ignored", '                unknown.append(f"can-i {verb} {res}/{sub}: {detail}")',
     "                pass"),
    ("r2-2-required-read-on-star",
     "    for r in SOURCE_REQUIRED_READ_RESOURCES:\n        for v in SOURCE_REQUIRED_VERBS:",
     '    for r in ("*.*",):\n        for v in SOURCE_REQUIRED_VERBS:'),
    ("r2-2-continue-not-followed", '        if not nxt:\n            if "remainingItemCount" in md:',
     '        if True:\n            if "remainingItemCount" in md:'),
    ("r2-2-cycle-not-detected", "        if nxt in seen:\n", "        if False:\n"),
    ("r2-2-malformed-continue-accepted",
     '        if not isinstance(nxt, str):\n            return None, f"{path}: malformed metadata.continue',
     '        if False:\n            return None, f"{path}: malformed metadata.continue'),
    ("r2-2-page-limit-returns-truncated",
     '    return None, f"{path}: still paginating after {LIST_MAX_PAGES} pages of {LIST_PAGE_LIMIT}; refusing a truncated list"',
     '    return items, ""'),
    ("r2-2-fingerprint-continue-accepted",
     '        if nxt:\n            return None, f"{path}: LIST response is a truncated page (metadata.continue set)"',
     '        if False:\n            return None, f"{path}: LIST response is a truncated page (metadata.continue set)"'),
    # -- R2 P1-3: finite numbers / strict integer SLOs everywhere
    ("r2-3-float-slo-non-finite", "            ok = is_finite_number(value) and value >= 0",
     "            ok = isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0"),
    ("r2-3-int-slo-accepts-float", "            ok = isinstance(value, int) and is_finite_number(value) and value >= 0",
     "            ok = isinstance(value, (int, float)) and is_finite_number(value) and value >= 0"),
    ("r2-3-int-slo-accepts-bool", "            ok = isinstance(value, int) and is_finite_number(value) and value >= 0",
     "            ok = isinstance(value, int) and (isinstance(value, bool) or is_finite_number(value)) and value >= 0"),
    ("r2-3-is-finite-number-lax",
     "    if not isinstance(value, (int, float)) or isinstance(value, bool):\n        return False\n    try:\n        return math.isfinite(value)\n    except OverflowError:\n        return False",
     "    return isinstance(value, (int, float))"),
    ("r2-3-ledger-nan-accepted",
     "    return json.loads(\n        raw,\n        parse_constant=_reject_json_constant,\n        parse_float=_finite_json_float,\n        parse_int=_finite_json_int,\n    )",
     "    return json.loads(raw)"),
    ("r2-3-metric-nan-accepted", "        if not math.isfinite(v) or v < 0:", "        if False:"),
    ("r2-3-flag-inf-accepted", "    if not math.isfinite(value) or value < 0:\n        raise argparse.ArgumentTypeError",
     "    if False:\n        raise argparse.ArgumentTypeError"),
    ("r2-3-progress-ts-future-trusted", "return float(cand) if is_finite_number(cand) and cand <= ts else ts",
     "return float(cand) if is_finite_number(cand) else ts"),
    ("r2-3-target-storage-nan-kept", "if is_finite_number(prom.value(m))}", "if prom.value(m) is not None}"),
    # -- R2 P1-4: an active unit must have MainPID > 0
    ("r2-4-mainpid-zero-ok", "            elif main_pid <= 0:", "            elif False:"),
    ("r2-4-no-process-source-ok", '        violate("mirror_process_unmonitored",',
     '        (lambda *_: None)("mirror_process_unmonitored",'),
    # -- R2 P1-5: persistence only from two complete passes
    ("r2-5-threshold-skips-pass-two", "                    if k1:\n                        # Persistence",
     '                    if len(k1) > slo["max_persistent_drift_objects"]:\n                        # Persistence'),
    ("r2-5-failed-pass-two-certifies", "                    if k1 and second is None:", "                    if False:"),
    ("r2-5-pass-two-result-ignored", "                                k2 = drift_keys(second)",
     "                                k2 = drift_keys(first)"),
    # -- R2 P1-6: an unreadable WAL dir is not a measurement
    ("r2-6-walk-errors-ignored", '    if errors:\n        return None, f"cannot size',
     '    if False:\n        return None, f"cannot size'),
    ("r2-6-walk-onerror-dropped",
     'os.walk(path, onerror=lambda exc: errors.append(f"{exc.filename}: {exc.strerror}"))', "os.walk(path)"),
    ("r2-6-lstat-error-skipped", '                errors.append(f"{os.path.join(root, name)}: {exc.strerror or exc}")',
     "                pass"),
    ("r2-6-health-uses-invalid-size", "            wal_bytes, werr = dir_size(ns.target_wal_dir)",
     '            wal_bytes, werr = (dir_size(ns.target_wal_dir)[0] or 0), ""'),
    ("r2-6-preflight-invalid-size-ok",
     'checks.append(Check("target_wal_size", False, serr))',
     'checks.append(Check("target_wal_size", True, serr))'),
    ("r2-6-rollback-invalid-size-copies", "            if need is None:\n", "            if False:\n"),
    # -- R2 P1-8: identities need endpoint AND anchor uids
    ("r2-8-anchors-optional",
     '    if not isinstance(side, dict) or set(side) != {"endpoint", "anchor_uids"}:\n        return False\n',
     '    if isinstance(side, dict) and side.get("endpoint"):\n        return True\n'),
    ("r2-8-empty-uid-accepted", "isinstance(uid, str) and uid.strip() == uid and uid", "isinstance(uid, str)"),
    ("r2-8-unknown-anchor-accepted", "all(ns in IDENTITY_ANCHOR_NAMESPACES and isinstance", "all(isinstance"),
    ("r2-8-identity-key-lax",
     "    if not valid_cluster_identity(src) or not valid_cluster_identity(tgt):\n        return None",
     "    if not isinstance(src, dict) or not isinstance(tgt, dict) or not src or not tgt:\n        return None"),
    # -- R2 P1-10: raw GETs must be observed as HTTP 200
    ("r2-10-any-2xx-accepted", "        bad = [s for s in statuses if s != 200]\n",
     "        bad = [s for s in statuses if not 200 <= s < 300]\n"),
    ("r2-10-missing-status-accepted", "        if not statuses:\n", "        if False:\n"),
    ("r2-10-status-not-logged", 'rc, out, err = self.run(["get", "--raw", path], status_log=True)',
     'rc, out, err = self.run(["get", "--raw", path], status_log=False)'),
    ("r2-10-path-not-matched", "        if not got.path.endswith(want.path):\n            continue",
     "        if False:\n            continue"),
    ("r2-10-query-not-matched", "        if any(got_q.get(k) != v for k, v in want_q.items()):\n            continue",
     "        if False:\n            continue"),
    ("r2-10-first-status-wins", "        statuses.append(int(m.group(2)))",
     "        if not statuses:\n            statuses.append(int(m.group(2)))"),
    # == Astra R3 ==
    # -- R3 P1-1: reject null/malformed continue + terminal remainingItemCount != 0 / non-int
    ("r3-1-null-continue-accepted",
     '        nxt = md["continue"] if "continue" in md else ""\n        if not isinstance(nxt, str):\n            return None, f"{path}: malformed metadata.continue',
     '        nxt = md.get("continue") or ""\n        if not isinstance(nxt, str):\n            return None, f"{path}: malformed metadata.continue'),
    ("r3-1-remaining-count-ignored",
     '            if "remainingItemCount" in md:\n                rem = md["remainingItemCount"]',
     '            if False:\n                rem = md["remainingItemCount"]'),
    ("r3-1-remaining-positive-accepted",
     '                if not isinstance(rem, int) or isinstance(rem, bool) or rem != 0:\n                    return None, f"{path}: terminal LIST',
     '                if not isinstance(rem, int) or isinstance(rem, bool) or rem < 0:\n                    return None, f"{path}: terminal LIST'),
    ("r3-1-fingerprint-null-continue-accepted",
     '        nxt = md["continue"] if "continue" in md else ""\n        if not isinstance(nxt, str):\n            return None, f"{path}: LIST response has malformed metadata.continue',
     '        nxt = md.get("continue") or ""\n        if not isinstance(nxt, str):\n            return None, f"{path}: LIST response has malformed metadata.continue'),
    ("r3-1-fingerprint-remaining-ignored",
     '        if "remainingItemCount" in md:\n            rem = md["remainingItemCount"]',
     '        if False:\n            rem = md["remainingItemCount"]'),
    # -- R3 P1-2: sequence of HTTP statuses, reject any 3xx redirect or non-200
    ("r3-2-last-status-overwrites-redirect", "        bad = [s for s in statuses if s != 200]\n",
     "        bad = [s for s in statuses[-1:] if s != 200]\n"),
    ("r3-2-first-status-only", "        bad = [s for s in statuses if s != 200]\n",
     "        bad = [s for s in statuses[:1] if s != 200]\n"),
    ("r3-2-redirect-3xx-allowed", "        bad = [s for s in statuses if s != 200]\n",
     "        bad = [s for s in statuses if s != 200 and not (300 <= s < 400)]\n"),
    # -- R3 P1-3: incomplete drift coverage on pass 1 or pass 2 never clears drift
    ("r3-3-pass1-incomplete-ignored", "                inc1 = incomplete_verify_diffs(first)", "                inc1 = []"),
    ("r3-3-pass2-incomplete-clears-drift",
     "                        inc2 = incomplete_verify_diffs(second) if second is not None else []",
     "                        inc2 = []"),
    ("r3-3-gvr-unavailable-not-incomplete", '    "target_gvr_unavailable",', '    "__disabled_gvr_unavailable__",'),
    ("r3-3-discovery-failed-not-incomplete", '    "source_discovery_failed",', '    "__disabled_discovery_failed__",'),
    # -- R3 P1-4: rollback re-verifies live target endpoint + anchor UIDs against pin
    ("r3-4-rollback-pin-mismatch-ok", "        id_ok = (t_id == pinned_tgt)", "        id_ok = True"),
    ("r3-4-rollback-endpoint-only", "        id_ok = (t_id == pinned_tgt)",
     '        id_ok = (t_id["endpoint"] == pinned_tgt["endpoint"])'),
    ("r3-4-rollback-uids-only", "        id_ok = (t_id == pinned_tgt)",
     '        id_ok = (t_id["anchor_uids"] == pinned_tgt["anchor_uids"])'),
    ("r3-4-rollback-missing-pin-ok", "    if pin is None:\n        id_ok, id_detail = False, pin_err",
     "    if pin is None:\n        id_ok, id_detail = True, pin_err"),
    ("r3-4-rollback-quiescent-despite-mismatch",
     '    if not id_ok:\n        steps.append(Check("target_quiescent", False,',
     '    if False:\n        steps.append(Check("target_quiescent", False,'),
    # -- R3 P1-5: explicit --mirror-pid liveness verified regardless of require_rss_probe
    ("r3-5-mirror-pid-liveness-skipped",
     "    if ns.mirror_pid is not None:\n        alive, alive_detail = check_pid_alive(env, ns.mirror_pid)",
     "    if False:\n        alive, alive_detail = check_pid_alive(env, ns.mirror_pid)"),
    ("r3-5-mirror-pid-gated-by-rss",
     '        if not alive:\n            violate("mirror_pid_dead", alive_detail)',
     '        if not alive and slo["require_rss_probe"]:\n            violate("mirror_pid_dead", alive_detail)'),
    ("r3-5-zombie-pid-accepted", '    if not state or state in ("Z", "X", "x"):', "    if not state:"),
    ("r3-5-kill-esrch-ignored",
     '        except ProcessLookupError:\n            return False, f"pid {pid} is not running (ESRCH)"',
     "        except ProcessLookupError:\n            pass"),
    # -- R3 P1-6: definite exit 2 vs transient exit 1
    ("r3-6-denied-read-retryable",
     '        checks.append(Check("source_credentials_can_read", False, "; ".join(parts), fatal=bool(denied_read)))',
     '        checks.append(Check("source_credentials_can_read", False, "; ".join(parts)))'),
    ("r3-6-unknown-read-fatal",
     '        checks.append(Check("source_credentials_can_read", False, "; ".join(parts), fatal=bool(denied_read)))',
     '        checks.append(Check("source_credentials_can_read", False, "; ".join(parts), fatal=True))'),
    ("r3-6-incomplete-skips-disclosed-write",
     '        if "incomplete" in (err or "").lower():\n            incomplete = True\n            unverifiable.append(f"{ns}: rules evaluation incomplete: {err.strip()[:200]}")',
     '        if "incomplete" in (err or "").lower():\n            incomplete = True\n            unverifiable.append(f"{ns}: rules evaluation incomplete: {err.strip()[:200]}")\n            continue'),
    ("r3-6-target-html-version-retryable",
     '                            f"target /version returned non-JSON payload ({doc}); refusing a non-RustKube target",\n                            fatal=True))',
     '                            f"target /version returned non-JSON payload ({doc}); refusing a non-RustKube target"))'),
    ("r3-6-source-html-version-retryable",
     '                            f"source /version returned non-JSON payload ({doc}); refusing a non-Kubernetes source",\n                            fatal=True))',
     '                            f"source /version returned non-JSON payload ({doc}); refusing a non-Kubernetes source"))'),
    # -- R3 P1-7: preflight verifies target storage metric fallback when target_wal_dir unset
    ("r3-7-preflight-wal-metric-skipped", '    elif slo["require_wal_probe"] and ident is not None:',
     "    elif False and ident is not None:"),
    ("r3-7-preflight-wal-metric-negative-ok", "            if is_finite_number(metric) and metric > 0:",
     "            if is_finite_number(metric):"),
    ("r3-7-preflight-wal-metric-max-ignored",
     '                checks.append(Check("target_wal_size", wal_bytes <= slo["max_wal_bytes"],',
     '                checks.append(Check("target_wal_size", True,'),
    # -- R3 P1-8: OverflowError guard + unrepresentable ledger timestamps/numbers
    ("r3-8-is-finite-overflow-uncaught",
     "    try:\n        return math.isfinite(value)\n    except OverflowError:\n        return False",
     "    return math.isfinite(value)"),
    ("r3-8-strict-json-allows-huge-int", "        parse_int=_finite_json_int,\n", ""),
    ("r3-8-ledger-unrepresentable-ts-accepted", 'not is_valid_timestamp(rec.get("ts")):',
     'not is_finite_number(rec.get("ts")):'),
    ("r3-8-int-slo-allows-huge-int",
     "            ok = isinstance(value, int) and is_finite_number(value) and value >= 0",
     "            ok = isinstance(value, int) and not isinstance(value, bool) and value >= 0"),
    # == Astra R4 ==
    # -- R4 P1-1: rollback authenticates the local unit before ANY systemctl call
    ("r4-1-unit-name-unchecked", "    if not SHADOW_UNIT_NAME.match(unit):\n", "    if False:\n"),
    ("r4-1-unit-header-unchecked", '    if text.split("\\n", 1)[0] != UNIT_HEADER:', "    if False:"),
    ("r4-1-unit-marker-unchecked", "    if marker != [SHADOW_UNIT_MARKER_VALUE]:", "    if False:"),
    ("r4-1-unit-execstart-unchecked",
     'if len(argv) < 3 or os.path.basename(argv[1]) != "shadow_soak.py" or argv[2] != "start-verified":',
     "if False:"),
    ("r4-1-unit-mirror-bin-unchecked", "        elif validate_mirror_bin_name(mirror_bin):", "        elif False:"),
    ("r4-1-unit-second-execstart-ok", "    if len(execs) != 1 or", "    if len(execs) < 1 or"),
    ("r4-1-unit-alias-followed", '    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |', "    flags = os.O_RDONLY |"),
    ("r4-1-unit-world-writable-ok", "        if st.st_mode & 0o022:", "        if False:"),
    ("r4-1-rollback-skips-auth",
     "        auth = authenticate_shadow_unit(env, ns.systemd_scope, ns.mirror_unit)\n"
     "        confirm_loaded_unit(env, ns.systemd_scope, ns.mirror_unit, auth)\n",
     '        auth = AuthenticatedUnit(os.path.realpath(ns.mirror_unit), "unchecked", [])\n'),
    ("r4-1-loaded-unit-unconfirmed", "        confirm_loaded_unit(env, ns.systemd_scope, ns.mirror_unit, auth)\n", ""),
    ("r4-1-loaded-unit-alias-ok", '    if props["Id"] != unit:', "    if False:"),
    ("r4-1-render-any-unit-name", "    if not SHADOW_UNIT_NAME.match(ns.mirror_unit):", "    if False:"),
    # -- R4 P1-2: no RBAC bypass; write grant AND incomplete review both refuse
    ("r4-2-incomplete-review-passes", 'Check("source_credentials_readonly", False, msg + "; refusing"',
     'Check("source_credentials_readonly", not writable, msg + "; refusing"'),
    ("r4-2-write-grant-passes", 'Check("source_credentials_readonly", False, msg + "; refusing"',
     'Check("source_credentials_readonly", not unknown, msg + "; refusing"'),
    # -- R4 P1-3: verify coverage counters
    ("r4-3-zero-gvrs-accepted", '    if doc["checked_gvrs"] <= 0:', '    if doc["checked_gvrs"] < 0:'),
    ("r4-3-coverage-unchecked", "    cerr = verify_coverage_problem(doc)", '    cerr = ""'),
    ("r4-3-counter-types-unchecked",
     "        if not isinstance(v, int) or isinstance(v, bool) or not is_finite_number(v) or v < 0:",
     "        if v is None:"),
    ("r4-3-report-zero-coverage-drift-counts", 'and _pos_int(drift.get("checked_gvrs"))', "and True"),
    # -- R4 P1-4: complete evidence re-judged under the active SLOs
    ("r4-4-evidence-ignored", "            ok = not problems", "            ok = True"),
    ("r4-4-slo-digest-unbound", '    if rec.get("slo_digest") != slo_digest(slo):', "    if False:"),
    ("r4-4-null-rss-ok", '    if not (_pos_int(proc.get("rss_bytes")) and proc["rss_bytes"] <= slo["max_rss_bytes"]):',
     "    if False:"),
    ("r4-4-null-wal-ok", '    if not (_pos_int(storage.get("wal_bytes")) and', '    if False and (_pos_int(storage.get("wal_bytes")) and'),
    ("r4-4-drift-cadence-disable-passes", "    if interval <= 0:\n        # Sign-off REQUIRES", "    if False:\n        # Sign-off REQUIRES"),
    ("r4-4-drift-disabled-not-a-reason", "    if interval <= 0:\n        reasons.append(drift_detail)",
     "    if False:\n        reasons.append(drift_detail)"),
    ("r4-4-latest-evidence-not-required", "    elif not qualified[-1]:", "    elif False:"),
    # -- R4 P1-5: target writes, p95 commit latency, 3-node PSS
    ("r4-5-commit-p95-ignored", '        elif p95 > slo["max_commit_p95_secs"]:', "        elif False:"),
    ("r4-5-idle-window-ok", '        elif commits <= 0:\n            violate("commit_p95_unmeasured"',
     '        elif False:\n            violate("commit_p95_unmeasured"'),
    ("r4-5-unbounded-p95-ok", "        elif p95 is None:\n", "        elif False:\n"),
    ("r4-5-histogram-missing-ok", '                violate("commit_latency_unmonitored", herr)', "                pass"),
    ("r4-5-write-stall-ignored", '    if derived["target_write_stall_secs"] > slo["max_target_write_stall_secs"]:', "    if False:"),
    ("r4-5-source-progress-is-write-progress",
     "moved = writes is not None and prev_writes is not None and writes > prev_writes and commits > 0",
     "moved = True"),
    ("r4-5-pss-node-count-unchecked",
     "    if len(specs) != CONTROL_PLANE_NODES:", "    if False:"),
    ("r4-5-pss-max-ignored", '        if total_pss > slo["max_control_plane_pss_bytes"]:', "        if False:"),
    ("r4-5-report-p95-not-required", '    if not _num_le(derived.get("commit_p95_secs"),',
     '    if False and _num_le(derived.get("commit_p95_secs"),'),
    ("r4-5-report-pss-not-required", "    if not (isinstance(pss, dict) and len(pss) == CONTROL_PLANE_NODES",
     "    if False and (isinstance(pss, dict) and len(pss) == CONTROL_PLANE_NODES"),
    ("r4-5-p95-ceiling-overridable", "        if ceiling is not None and slo[key] > ceiling:", "        if False:"),
    # -- R4 P1-6: an unmeasured zero WAL is refused
    ("r4-6-health-zero-wal-dir-ok", "            elif wal_bytes <= 0 or not has_wal_bytes(ns.target_wal_dir):",
     "            elif False:"),
    ("r4-6-preflight-zero-wal-dir-ok", "            elif size <= 0:\n", "            elif False:\n"),
    # -- R4 P1-7: stop first, signal-shielded, forensic failures recorded
    ("r4-7-signals-not-deferred", '    if not hasattr(signal, "pthread_sigmask"):\n        yield',
     "    if True:\n        yield"),
    ("r4-7-forensic-failure-aborts", "        except (OSError, shutil.Error) as exc:\n            steps.append(Check(\"forensics_written\"",
     "        except ZeroDivisionError as exc:\n            steps.append(Check(\"forensics_written\""),
    ("r4-7-bundle-failure-aborts", '        except OSError as exc:\n            steps.append(Check("forensics_bundle"',
     '        except ZeroDivisionError as exc:\n            steps.append(Check("forensics_bundle"'),
    # -- R4 P1-8: complete writes, atomic publish, failure = FAIL exit
    ("r4-8-short-write-ignored", "        view = view[n:]", "        view = view[len(view):]"),
    ("r4-8-temp-file-left", "                os.unlink(tmp)\n", "                pass\n"),
    ("r4-8-publish-failure-keeps-verdict", '            report["verdict"] = "FAIL"', "            pass"),
    # -- R5 P1-1: pinned O_NOFOLLOW/fstat read + loaded unit == authenticated file
    ("r5-1-group-writable-ok", "        if st.st_mode & 0o022:", "        if st.st_mode & 0o002:"),
    ("r5-1-untrusted-unit-dir-ok", "    if not _trusted_owner(dst):", "    if False:"),
    ("r5-1-drop-ins-ok", '    if props["DropInPaths"].strip():', "    if False:"),
    ("r5-1-pending-reload-ok", '    if props["NeedDaemonReload"] != "no":', "    if False:"),
    ("r5-1-loaded-argv-unchecked", '    elif m.group("argv") not in want or', "    elif False or"),
    ("r5-1-second-loaded-execstart-ok", "if len(entries) == 1 else None", "if entries else None"),
    # -- R5 P1-2: one mirror-binary name rule everywhere
    ("r5-2-name-rule-prefix", "    if os.path.basename(path) != MIRROR_BIN_NAME:",
     "    if not os.path.basename(path).startswith(MIRROR_BIN_NAME):"),
    ("r5-2-render-skips-name-rule", "    if render_bin_problem:\n", "    if False:\n"),
    ("r5-2-start-verified-skips-name-rule", "    if name_problem or path is None:", "    if path is None:"),
    # -- R5 P1-3: signals deferred before authentication; stop never gated on the state dir
    ("r5-3-auth-outside-deferral",
     "    with signals_deferred():\n        auth = authenticate_shadow_unit(env, ns.systemd_scope, ns.mirror_unit)\n"
     "        confirm_loaded_unit(env, ns.systemd_scope, ns.mirror_unit, auth)\n",
     "    auth = authenticate_shadow_unit(env, ns.systemd_scope, ns.mirror_unit)\n"
     "    confirm_loaded_unit(env, ns.systemd_scope, ns.mirror_unit, auth)\n    with signals_deferred():\n"),
    ("r5-3-state-dir-gates-stop", "    steps: list[Check] = []\n    # 1. stop FIRST",
     "    if evidence_dir_problem(ns.state_dir):\n        raise SoakError(\"state dir unusable\", EXIT_FAIL)\n"
     "    steps: list[Check] = []\n    # 1. stop FIRST"),
    ("r5-3-evidence-storage-unchecked", "    if storage_problem:\n", "    if False:\n"),
    # -- R5 P1-4/P1-5: strict histogram windows (_count required, baseline required)
    ("r5-4-count-series-optional", "    if not seen_count:\n", "    if False:\n"),
    ("r5-5-lifetime-baseline-fallback", "    perr = hist_problem(prev)\n",
     '    prev = prev if prev is not None else {"buckets": [[b, 0] for b, _ in cur["buckets"]], "count": 0}\n'
     "    perr = hist_problem(prev)\n"),
    ("r5-5-reset-accepted", "    if d_count < 0 or any(d < 0 for d in deltas):", "    if False:"),
    ("r5-5-non-cumulative-delta-accepted", "    if any(b < a for a, b in zip(deltas, deltas[1:])):", "    if False:"),
    ("r5-5-inf-ne-count-snapshot-accepted", '    if h["buckets"][-1][1] != count:', "    if False:"),
    ("r5-5-health-invalid-window-ignored", '        if cproblem:\n            violate("commit_window_invalid"',
     '        if False:\n            violate("commit_window_invalid"'),
    # -- R5 P1-6: COMBINED 3-node PSS <= 96 MiB, in health and report, not overridable
    ("r5-6-per-node-pss-gate", "        total_pss = sum(measured)", "        total_pss = max(measured)"),
    ("r5-6-report-combined-pss-ignored", "    elif sum(pss.values()) > pss_limit:", "    elif False:"),
    ("r5-6-pss-ceiling-overridable", ',\n                                  "max_control_plane_pss_bytes": CONTROL_PLANE_PSS_CEILING_BYTES}',
     ',\n                                  "max_control_plane_pss_bytes": 1 << 62}'),
    # -- R5 P1-7: canonical, distinct voter endpoints
    ("r5-7-endpoint-dedupe-off", "    if len(set(names)) != len(names) or len(set(endpoints)) != len(endpoints):",
     "    if len(set(names)) != len(names):"),
    ("r5-7-raw-endpoint-compare", "    endpoints = [canonical_pss_url(u) for _, u in out]",
     "    endpoints = [u for _, u in out]"),
    ("r5-7-fragment-kept", '    return f"{scheme}://{host}:{port}{path}" + (f"?{query}" if query else "")',
     '    return f"{scheme}://{host}:{port}{path}" + (f"?{query}" if query else "") + p.fragment'),
    ("r5-7-loopback-not-collapsed", '"loopback" if ip.is_loopback else', '"loopback" if False else'),
    ("r5-7-default-port-implicit", '    port = port if port is not None else (443 if scheme == "https" else 80)',
     "    port = port if port is not None else 0"),
    ("r5-7-report-voters-unchecked", '    if pss_voters_problem(pss, cp.get("pss_endpoints")):', "    if False:"),
    ("r5-7-report-voters-raw", "    canon = [canonical_pss_url(e) if isinstance(e, str) else None",
     "    canon = [e if isinstance(e, str) else None"),
    # -- R5 P1-8: report re-derives windows from RAW measurements
    ("r5-8-raw-window-skipped", "    p += raw_window_problems(rec, prev, slo)", "    p += []"),
    ("r5-8-no-baseline-counts", '    if not isinstance(prev, dict):\n        return ["no_baseline"]',
     '    if not isinstance(prev, dict):\n        return []'),
    ("r5-8-flat-raw-writes-ok",
     "    elif sum(cur_m[n] for n in MIRROR_WRITE_COUNTERS) <= sum(prev_m[n] for n in MIRROR_WRITE_COUNTERS):",
     "    elif False:"),
    ("r5-8-raw-commit-window-ignored", '    if cproblem:\n        p.append("commit_window_raw")',
     '    if False:\n        p.append("commit_window_raw")'),
    ("r5-8-raw-commits-flat-ok", '    elif commits <= 0:\n        p.append("target_commits_flat")',
     '    elif False:\n        p.append("target_commits_flat")'),
    ("r5-8-raw-p95-ignored", '        p.append("commit_p95_raw")', "        pass"),
    ("r5-8-drift-counters-optional", "    if not all(_whole(drift.get(k)) for k in DRIFT_RECORD_COUNTERS):", "    if False:"),
    # -- R5 P1-9: drift cadence over the streak's ledger suffix only
    ("r5-9-cadence-whole-ledger", "    suffix = recs[streak_idx:] if streak_idx is not None else []", "    suffix = recs"),
    ("r5-9-cadence-by-timestamp", "    suffix = recs[streak_idx:] if streak_idx is not None else []",
     '    suffix = [r for r in recs if streak_start is not None and float(r["ts"]) >= streak_start]'),
    # -- R5 P1-10: a configured WAL dir must hold WAL bytes; no gauge fallback; no empty backup
    ("r5-10-symlink-only-wal-ok", "            elif wal_bytes <= 0 or not has_wal_bytes(ns.target_wal_dir):",
     "            elif wal_bytes <= 0:"),
    ("r5-10-gauge-fallback-for-configured-dir", "    elif wal_bytes is None:\n        metric =",
     "    if wal_bytes is None:\n        metric ="),
    ("r5-10-rollback-empty-wal-backed-up", "            elif need <= 0 or not has_wal_bytes(ns.target_wal_dir):",
     "            elif False:"),
    # -- R5 P1-11: one signal-deferred atomic publisher; stdout after commit
    ("r5-11-pending-signal-ignored", "            if pending:\n", "            if False:\n"),
    ("r5-11-publisher-not-deferred", "    with signals_deferred():\n        fd = os.open(tmp,",
     "    with contextlib.nullcontext():\n        fd = os.open(tmp,"),
    ("r5-11-no-retract-after-rename", "            if committed:\n", "            if False:\n"),
    ("r5-11-exclusive-clobbers", "            if exclusive:\n", "            if False:\n"),
    ("r5-11-stdout-before-commit", "        if ns.report_out:\n            try:\n                publish_atomic(ns.report_out, text)",
     "        env.out(text)\n        if ns.report_out:\n            try:\n                publish_atomic(ns.report_out, text)"),
    ("r5-11-rollback-report-in-place",
     '                publish_atomic(os.path.join(fdir, "rollback-report.json"),\n'
     '                               json.dumps(report, indent=2, sort_keys=True) + "\\n", exclusive=True, mode=0o600)',
     '                _write_excl(os.path.join(fdir, "rollback-report.json"),\n'
     '                            (json.dumps(report, indent=2, sort_keys=True) + "\\n").encode())'),
]


def run_tests(workdir: str) -> tuple[int, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [sys.executable, *(["-O"] * sys.flags.optimize), "-m", "unittest", "discover", "-s", workdir, "-p", "test_unit.py"],
        capture_output=True, text=True, env=env, timeout=600, check=False,
    )
    lines = [l for l in proc.stderr.splitlines() if l.startswith(("FAILED", "OK", "Ran "))]
    return proc.returncode, " ".join(lines)


def make_copy(root: str, name: str, mutate: tuple[str, str] | None) -> str:
    dst = os.path.join(root, name)
    shutil.copytree(HERE, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    if mutate:
        path = os.path.join(dst, "shadow_soak.py")
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        old, new = mutate
        count = src.count(old)
        if count != 1:
            raise SystemExit(f"mutation {name}: snippet occurs {count} times (must be exactly 1): {old!r}")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src.replace(old, new))
    return dst


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="shadow-soak-mut-") as root:
        rc, summary = run_tests(make_copy(root, "baseline", None))
        print(f"baseline: rc={rc} {summary}")
        if rc != 0:
            print("baseline must pass before mutants mean anything")
            return 1
        dirs = {mid: make_copy(root, mid, (old, new)) for mid, old, new in MUTATIONS}
        survived = []
        workers = max(2, min(8, os.cpu_count() or 2))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {mid: pool.submit(run_tests, d) for mid, d in dirs.items()}
            for mid, _old, _new in MUTATIONS:
                rc, summary = futures[mid].result()
                status = "KILLED" if rc != 0 else "SURVIVED"
                if rc == 0:
                    survived.append(mid)
                print(f"{status:8} {mid:40} {summary}")
        print(f"mutants: {len(MUTATIONS)} killed: {len(MUTATIONS) - len(survived)} survived: {len(survived)}")
        return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
