#!/usr/bin/env python3
"""preguard.py - PRE-EMPTIVE K3s etcd guard for a conformance run on an operator host that also runs a K3s
server (reuses tools/shadow-soak's watchdog logic: same journal scan, same limits).

  preguard.py arm [--unit U] [--baseline-secs N]   -> one JSON line: the arm-time baseline
  preguard.py check <baseline-json> [--unit U]     -> one status line; exit 0 ok, 20 TRIP, 30 unreadable

`check` reads `journalctl -u <unit> --since -60s` (read-only) and trips, as the shadow-soak watchdog does,
BEFORE etcd loses its leader: on ANY "slow fdatasync" above WATCHDOG_FDATASYNC_MAX_SECS (1 s), on more
"apply request took too long" lines in 60 s than max(3 x baseline per minute, 30), on an NRestarts
change since `arm`, or when the unit is not active. An unreadable journal exits 30 (the caller fails
closed after WATCHDOG_JOURNAL_MAX_FAILURES consecutive 30s)."""
import importlib.util
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
_SS_PATH = HERE.parent / "shadow-soak" / "shadow_soak.py"


def _load_shadow_soak():
    spec = importlib.util.spec_from_file_location("rk_shadow_soak", _SS_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["rk_shadow_soak"] = mod  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(mod)
    return mod


ss = _load_shadow_soak()


def _run(argv: list[str]) -> tuple[int, str, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=20)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 99, "", str(exc)


def journal(unit: str, secs: int) -> dict:
    rc, out, err = _run(["journalctl", "-u", unit, "--since", f"-{secs}s", "--no-pager", "-o", "cat"])
    if rc != 0:
        return {"ok": False, "error": f"journalctl exited {rc}: {(err or out).strip()[:200]}"}
    blind = next((m for m in ss.K3S_JOURNAL_BLIND_MARKERS if m in err or m in out), "")
    if blind:
        return {"ok": False, "error": f"journalctl cannot read the system journal ({blind!r})"}
    return {"ok": True, "window_secs": secs, **ss.scan_k3s_journal(out)}


def unit_state(unit: str) -> dict:
    rc, out, _ = _run(["systemctl", "show", unit, "-p", "NRestarts", "--value"])
    nr = int(out.strip()) if rc == 0 and out.strip().isdigit() else None
    _, act, _ = _run(["systemctl", "is-active", unit])
    return {"nrestarts": nr, "nrestarts_raw": out.strip(), "active": act.strip() == "active", "state": act.strip()}


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    unit = "k3s"
    if "--unit" in argv:
        i = argv.index("--unit")
        unit = argv[i + 1]
        del argv[i : i + 2]
    if argv[0] == "arm":
        secs = ss.K3S_JOURNAL_BASELINE_SECS
        if "--baseline-secs" in argv:
            secs = int(argv[argv.index("--baseline-secs") + 1])
        j, u = journal(unit, secs), unit_state(unit)
        if not j["ok"] or u["nrestarts"] is None:
            print(json.dumps({"error": j.get("error") or f"NRestarts unreadable: {u['nrestarts_raw']!r}"}))
            return 30
        print(json.dumps({"k3s_nrestarts": u["nrestarts"], "k3s_apply_slow_per_min": j["apply_slow"] * 60.0 / secs,
                          "baseline_secs": secs, "unit": unit}))
        return 0
    if argv[0] == "check" and len(argv) >= 2:
        base = json.loads(argv[1])
        j, u = journal(unit, ss.K3S_JOURNAL_WINDOW_SECS), unit_state(unit)
        if not j["ok"]:
            print(f"UNREADABLE {j['error']}")
            return 30
        trips = []
        if u["nrestarts"] is None or u["nrestarts"] != base.get("k3s_nrestarts"):
            trips.append(f"{unit} NRestarts {base.get('k3s_nrestarts')} at arm -> {u['nrestarts_raw']!r}")
        if not u["active"]:
            trips.append(f"{unit} is {u['state']!r}")
        if j["slow_fdatasync_over_limit"] > 0:
            trips.append(f"{j['slow_fdatasync_over_limit']} slow fdatasync > {ss.WATCHDOG_FDATASYNC_MAX_SECS:g}s in 60s "
                         f"(max {j['slow_fdatasync_max_secs']}s)")
        limit = ss.apply_slow_limit(base)
        if j["apply_slow"] > limit:
            trips.append(f"{j['apply_slow']} slow applies in 60s > {limit:g}")
        status = f"fdatasync>1s={j['slow_fdatasync_over_limit']} max_fdatasync={j['slow_fdatasync_max_secs']} " \
                 f"applies60s={j['apply_slow']}/{limit:g} nrestarts={u['nrestarts_raw']}"
        if trips:
            ex = (j["fdatasync_excerpt"] or j["apply_slow_excerpt"] or [""])[0][:300]
            print(f"TRIP {'; '.join(trips)} | {status} | {ex}")
            return 20
        print(f"ok {status}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
