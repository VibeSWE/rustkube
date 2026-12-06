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
    ("rollback-writers-ignored", 'if not argv or os.path.basename(argv[0]) != "rk-shadow-mirror":', "if True:"),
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
    ("p1-6-negative-wal-metric-accepted", "                and metric >= 0:", "                and True:"),
    ("p1-6-free-percent-ignored", "    if pct < min_pct:", "    if False:"),
    ("p1-6-zero-total-statvfs-accepted", "    if total <= 0 or free < 0:", "    if False:"),
    # -- P1-7: future-dated ledger samples
    ("p1-7-future-samples-accepted", "    if future:\n", "    if False:\n"),
    # -- P1-8: identity-bound ledger and streak
    ("p1-8-identity-change-keeps-streak", '            if identity_key(rec.get("identity")) != prev_key:', "            if False:"),
    ("p1-8-identity-not-required", '            identity_key(rec.get("identity")) is not None\n', "            True\n"),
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
    ("r2-1-writable-source-retryable", "warning=allow_writable, fatal=bool(writable)))", "warning=allow_writable))"),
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
    ("r2-2-required-read-on-star", "for r in SOURCE_REQUIRED_READ_RESOURCES for v in SOURCE_REQUIRED_VERBS",
     'for r in ("*.*",) for v in SOURCE_REQUIRED_VERBS'),
    ("r2-2-continue-not-followed", '        if not nxt:\n            return items, ""', '        if True:\n            return items, ""'),
    ("r2-2-cycle-not-detected", "        if nxt in seen:\n", "        if False:\n"),
    ("r2-2-malformed-continue-accepted",
     '        if not isinstance(nxt, str):\n            return None, f"{path}: malformed metadata.continue',
     '        if False:\n            return None, f"{path}: malformed metadata.continue'),
    ("r2-2-page-limit-returns-truncated",
     '    return None, f"{path}: still paginating after {LIST_MAX_PAGES} pages of {LIST_PAGE_LIMIT}; refusing a truncated list"',
     '    return items, ""'),
    ("r2-2-fingerprint-continue-accepted", '        if (doc.get("metadata") or {}).get("continue"):', "        if False:"),
    # -- R2 P1-3: finite numbers / strict integer SLOs everywhere
    ("r2-3-float-slo-non-finite", "            ok = is_finite_number(value) and value >= 0",
     "            ok = isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0"),
    ("r2-3-int-slo-accepts-float", "            ok = isinstance(value, int) and not isinstance(value, bool) and value >= 0",
     "            ok = isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0"),
    ("r2-3-int-slo-accepts-bool", "            ok = isinstance(value, int) and not isinstance(value, bool) and value >= 0",
     "            ok = isinstance(value, int) and value >= 0"),
    ("r2-3-is-finite-number-lax",
     "    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)",
     "    return isinstance(value, (int, float))"),
    ("r2-3-ledger-nan-accepted",
     "return json.loads(raw, parse_constant=_reject_json_constant, parse_float=_finite_json_float)",
     "return json.loads(raw)"),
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
    ("r2-5-threshold-skips-pass-two", "                if k1:\n                    # Persistence",
     '                if len(k1) > slo["max_persistent_drift_objects"]:\n                    # Persistence'),
    ("r2-5-failed-pass-two-certifies", "                if k1 and second is None:", "                if False:"),
    ("r2-5-pass-two-result-ignored", "                        k2 = drift_keys(second)",
     "                        k2 = drift_keys(first)"),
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
     'checks.append(Check("target_wal_size", size is not None and size <= slo["max_wal_bytes"],',
     'checks.append(Check("target_wal_size", (size or 0) <= slo["max_wal_bytes"],'),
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
    ("r2-10-any-2xx-accepted", "        if status != 200:\n", "        if status is not None and not 200 <= status < 300:\n"),
    ("r2-10-missing-status-accepted", "        if status != 200:\n", "        if status is not None and status != 200:\n"),
    ("r2-10-status-not-logged", 'rc, out, err = self.run(["get", "--raw", path], status_log=True)',
     'rc, out, err = self.run(["get", "--raw", path], status_log=False)'),
    ("r2-10-path-not-matched", "        if not got.path.endswith(want.path):\n            continue",
     "        if False:\n            continue"),
    ("r2-10-query-not-matched", "        if any(got_q.get(k) != v for k, v in want_q.items()):\n            continue",
     "        if False:\n            continue"),
    ("r2-10-first-status-wins", "        status = int(m.group(2))", "        status = int(m.group(2)) if status is None else status"),
]


def run_tests(workdir: str) -> tuple[int, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", workdir, "-p", "test_unit.py"],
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
