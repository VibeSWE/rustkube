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
    ("target-identity-any", "return all(ident.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())",
     "return any(ident.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())"),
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
     'return writable, [f"cannot list source namespaces: {str(doc)[:200]}"], 0', "return writable, [], 0"),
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
                print(f"{status:8} {mid:32} {summary}")
        print(f"mutants: {len(MUTATIONS)} killed: {len(MUTATIONS) - len(survived)} survived: {len(survived)}")
        return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
