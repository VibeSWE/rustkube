#!/usr/bin/env python3
"""pr52_watch.py <point> <csi-local-dir> <server-pid> <timeout-s>    (PR52-A2-10 kill points, run as root)

Release bytes have no fault-injection hook (the unit tests' FAIL_SYNC_DIR is a test-only thread local), so the kill
points are reached by racing the server: this polls <csi-local>/volumes and <csi-local>/state/volumes every ~0.2 ms
and sends SIGKILL to the exact server pid as soon as the requested step is observable:
  fill    a new staging directory .rk-new-v-<nonce>/d holds >= 20 entries (the copy is in progress)
  rename  a new final volume directory pvc-* appeared (after the install rename; the Ready record may still be missing)
  ready   a new state record <id>.json with phase "ready" appeared (CreateVolume persisted Ready; the PV may not exist)
Prints one JSON line: the point, whether it fired, and what was on disk right after the kill (staging dirs, new final
dirs, the phase of every new record), so a run whose race landed elsewhere is reported as such.
"""
import json, os, re, signal, sys, time

point, root, pid, timeout = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
vols, recs = os.path.join(root, "volumes"), os.path.join(root, "state", "volumes")
PHASE = re.compile(r'"phase"\s*:\s*"([a-zA-Z]+)"')


def ls(d):
    try:
        return set(os.listdir(d))
    except OSError:
        return set()


def phase(name):
    try:
        with open(os.path.join(recs, name), errors="replace") as fh:
            m = PHASE.search(fh.read())
            return m.group(1) if m else "?"
    except OSError:
        return "-"


pre_vols = ls(vols)
pre_ready = {n for n in ls(recs) if n.endswith(".json") and phase(n) == "ready"}
deadline = time.time() + timeout
fired, why = False, ""
while time.time() < deadline and not fired:
    now = ls(vols)
    if point == "fill":
        for n in now:
            if n.startswith(".rk-new-v-"):
                try:
                    if len(os.listdir(os.path.join(vols, n, "d"))) >= 20:
                        fired, why = True, n
                        break
                except OSError:
                    pass
    elif point == "rename":
        new = sorted(n for n in now - pre_vols if n.startswith("pvc-"))
        if new:
            fired, why = True, new[0]
    elif point == "ready":
        for n in ls(recs):
            if n.endswith(".json") and n not in pre_ready and n.startswith("pvc-") and phase(n) == "ready":
                fired, why = True, n
                break
    if fired:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            why += " (server already gone)"
        break
    time.sleep(0.0002)
t = time.time()
after_vols = ls(vols)
out = {
    "point": point, "fired": fired, "trigger": why, "t": round(t, 6),
    "staging": sorted(n for n in after_vols if n.startswith(".rk-new-v-")),
    "new_final": sorted(n for n in after_vols - pre_vols if n.startswith("pvc-")),
    "records": {n: phase(n) for n in sorted(ls(recs)) if n.startswith("pvc-") and n not in pre_ready},
}
print(json.dumps(out, sort_keys=True))
sys.exit(0 if fired else 2)
