#!/usr/bin/env python3
"""preguard.py - PRE-EMPTIVE K3s etcd guard for a conformance run on an operator host that also runs a K3s
server. It reuses tools/shadow-soak's watchdog logic: the same journal scan, the same slow-fdatasync rule
(shadow_soak.fdatasync_trip) and the same slow-apply limit.

  preguard.py arm [--unit U] [--baseline-secs N]   -> one JSON line: the arm-time baseline and the rule
  preguard.py check <baseline-json> [--unit U]     -> one status line; exit 0 ok, 20 TRIP, 30 unreadable
  preguard.py fdatasync-filter                      stdin `journalctl -o short-iso` lines -> stdout
                                                    "<timestamp> slow fdatasync <secs>s" for each one > 1 s

`check` reads `journalctl -u <unit> --since -60s` (read-only) and trips BEFORE etcd loses its leader:
  - slow fdatasync (shadow_soak's rule; default: ANY single sync >= 3 s, or >= 3 syncs > 1 s in 60 s),
  - more "apply request took too long" lines in 60 s than max(3 x baseline per minute, 30),
  - an NRestarts change since `arm`, or the unit not active.
An unreadable journal exits 30 (the caller fails closed after WATCHDOG_JOURNAL_MAX_FAILURES consecutive
30s). FAIL CLOSED: an invalid rule, a renamed knob or ANY unexpected error in `check` is a TRIP (exit 20);
callers must also treat any exit other than 0 / 30 as a trip.

Rule overrides (each validated by shadow_soak.fdatasync_rule_problem; unset = the shadow-soak default):
  RK_PREGUARD_FDATASYNC_MAX_SECS     any single sync >= this trips
  RK_PREGUARD_FDATASYNC_BURST_COUNT  this many syncs ...
  RK_PREGUARD_FDATASYNC_BURST_SECS   ... each > this many seconds, within 60 s, trip"""
import importlib.util
import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
_SS_PATH = HERE.parent / "shadow-soak" / "shadow_soak.py"
#: Every slow fdatasync above this is logged (operator request: "log every fdatasync over 1 s").
LOG_SECS = 1.0
#: Knobs of an older preguard; refused (never silently ignored) so an old wrapper cannot run looser or
#: stricter than it believes.
RENAMED_KNOBS = ("RK_PREGUARD_FDATASYNC_TRIP_SECS", "RK_PREGUARD_FDATASYNC_BURST")
_ENV_KEYS = {"max_secs": ("RK_PREGUARD_FDATASYNC_MAX_SECS", float),
             "burst_count": ("RK_PREGUARD_FDATASYNC_BURST_COUNT", int),
             "burst_secs": ("RK_PREGUARD_FDATASYNC_BURST_SECS", float)}


def _load_shadow_soak():
    spec = importlib.util.spec_from_file_location("rk_shadow_soak", _SS_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["rk_shadow_soak"] = mod  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(mod)
    return mod


ss = _load_shadow_soak()


def fdatasync_rule(env: dict) -> dict:
    """The effective slow-fdatasync rule; raises ValueError when it is invalid or a renamed knob is set."""
    old = [k for k in RENAMED_KNOBS if env.get(k)]
    if old:
        raise ValueError(f"{', '.join(old)} no longer exist: use RK_PREGUARD_FDATASYNC_MAX_SECS / _BURST_COUNT / "
                         f"_BURST_SECS (shadow-soak rule)")
    rule = dict(ss.FDATASYNC_RULE_DEFAULTS)
    for key, (name, conv) in _ENV_KEYS.items():
        raw = env.get(name)
        if raw:
            try:
                rule[key] = conv(raw)
            except ValueError:
                raise ValueError(f"{name}={raw!r} is not a valid {conv.__name__}") from None
    problem = ss.fdatasync_rule_problem(rule)
    if problem:
        raise ValueError(problem)
    return rule


def fdatasync_filter(src, dst) -> int:
    """Copy each journal line's timestamp and duration for every slow fdatasync above LOG_SECS."""
    for line in src:
        if "slow fdatasync" not in line:
            continue
        took = ss.etcd_took_secs(line)
        if took is not None and float(took) > LOG_SECS:
            dst.write(f"{line.split(' ', 1)[0]} slow fdatasync {float(took):.3f}s\n")
            dst.flush()
    return 0


def _run(argv: list[str]) -> tuple[int, str, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=20)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 99, "", str(exc)


def journal(unit: str, secs: int, rule: dict) -> dict:
    rc, out, err = _run(["journalctl", "-u", unit, "--since", f"-{secs}s", "--no-pager", "-o", "cat"])
    if rc != 0:
        return {"ok": False, "error": f"journalctl exited {rc}: {(err or out).strip()[:200]}"}
    blind = next((m for m in ss.K3S_JOURNAL_BLIND_MARKERS if m in err or m in out), "")
    if blind:
        return {"ok": False, "error": f"journalctl cannot read the system journal ({blind!r})"}
    return {"ok": True, "window_secs": secs, **ss.scan_k3s_journal(out, rule)}


def unit_state(unit: str) -> dict:
    rc, out, _ = _run(["systemctl", "show", unit, "-p", "NRestarts", "--value"])
    nr = int(out.strip()) if rc == 0 and out.strip().isdigit() else None
    _, act, _ = _run(["systemctl", "is-active", unit])
    return {"nrestarts": nr, "nrestarts_raw": out.strip(), "active": act.strip() == "active", "state": act.strip()}


def check(base: dict, unit: str, rule: dict) -> tuple[int, str]:
    j, u = journal(unit, ss.K3S_JOURNAL_WINDOW_SECS, rule), unit_state(unit)
    if not j["ok"]:
        return 30, f"UNREADABLE {j['error']}"
    trips = []
    if u["nrestarts"] is None or u["nrestarts"] != base.get("k3s_nrestarts"):
        trips.append(f"{unit} NRestarts {base.get('k3s_nrestarts')} at arm -> {u['nrestarts_raw']!r}")
    if not u["active"]:
        trips.append(f"{unit} is {u['state']!r}")
    ft = ss.fdatasync_trip(j)
    if ft:
        trips.append(ft["detail"])
    limit = ss.apply_slow_limit(base)
    if j["apply_slow"] > limit:
        trips.append(f"{j['apply_slow']} slow applies in 60s > {limit:g}")
    status = (f"fdatasync>={rule['max_secs']:g}s={j['slow_fdatasync_at_or_over_max']} "
              f">{rule['burst_secs']:g}s={j['slow_fdatasync_over_burst_secs']}/{rule['burst_count']} "
              f"max_fdatasync={j['slow_fdatasync_max_secs']} applies60s={j['apply_slow']}/{limit:g} "
              f"nrestarts={u['nrestarts_raw']}")
    if trips:
        ex = (j["fdatasync_excerpt"] or j["apply_slow_excerpt"] or [""])[0][:300]
        return 20, f"TRIP {'; '.join(trips)} | {status} | {ex}"
    return 0, f"ok {status}"


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    if argv[0] == "fdatasync-filter":
        return fdatasync_filter(sys.stdin, sys.stdout)
    unit = "k3s"
    if "--unit" in argv:
        i = argv.index("--unit")
        unit = argv[i + 1]
        del argv[i : i + 2]
    try:
        rule = fdatasync_rule(dict(os.environ))
    except ValueError as exc:  # fail closed: a bad rule must never silence the guard
        print(f"TRIP bad preguard config: {exc}" if argv[0] == "check" else json.dumps({"error": str(exc)}))
        return 20 if argv[0] == "check" else 2
    if argv[0] == "arm":
        secs = ss.K3S_JOURNAL_BASELINE_SECS
        if "--baseline-secs" in argv:
            secs = int(argv[argv.index("--baseline-secs") + 1])
        j, u = journal(unit, secs, rule), unit_state(unit)
        if not j["ok"] or u["nrestarts"] is None:
            print(json.dumps({"error": j.get("error") or f"NRestarts unreadable: {u['nrestarts_raw']!r}"}))
            return 30
        print(json.dumps({"k3s_nrestarts": u["nrestarts"], "k3s_apply_slow_per_min": j["apply_slow"] * 60.0 / secs,
                          "baseline_secs": secs, "unit": unit, "fdatasync_rule": rule}))
        return 0
    if argv[0] == "check" and len(argv) >= 2:
        try:
            rc, line = check(json.loads(argv[1]), unit, rule)
        except Exception as exc:  # noqa: BLE001 - fail closed: a crashing guard is a tripped guard
            rc, line = 20, f"TRIP preguard error (fail closed): {type(exc).__name__}: {exc}"[:600]
        print(line)
        return rc
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
