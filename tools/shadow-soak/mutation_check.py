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
    ("writable-source-allowed", "            writable.append(verb)\n", "            pass\n"),
    ("world-readable-kubeconfig", "elif os.stat(path).st_mode & 0o004:", "elif False:"),
    ("render-root-allowed", 'if not ns.run_as_user or ns.run_as_user in ("root", "0"):', "if not ns.run_as_user:"),
    ("render-public-bind", 'raise SoakError(f"--status-addr {ns.status_addr} must bind loopback")', "pass"),
    ("isolation-always-on", "    if ns.exclusive_passive_target:\n        args.append", "    if True:\n        args.append"),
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
    ("drift-no-intersection", "persistent = k1 & drift_keys(second)", "persistent = k1 | drift_keys(second)"),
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
