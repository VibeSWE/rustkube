#!/usr/bin/env python3
"""F-295 repro (DO NOT LAND): do hostUsers:false pods survive a server restart / an rt respawn?

Reuses the F-294 fixture's venue (tools/f294-rt-rollback-fixture/fixture.py) with ONE binary.
Pods: plain, userns (hostUsers: false), procmount (hostUsers: false + procMount: Unmasked).
Modes:
  server  SIGTERM the server (detach), start it again on the same bytes (adopt); rt untouched.
  rt      SIGKILL rt only; the anchor respawns it; the server keeps running.
  both    server detach + adopt, then SIGKILL rt (the F-294 self-rollback sequence).
After the event, for WATCH s: every original container process must stay alive, the pod Ready
with restartCount 0, and its sandbox must not be re-created (rt log `sandbox_created pod=<uid>`).
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                "f294-rt-rollback-fixture"))
import fixture as fx  # noqa: E402

WATCH = 60.0
fx.PODS = {
    "plain": fx.pod("plain", "295001"),
    "userns": fx.pod("userns", "295002", spec_extra={"hostUsers": False}),
    "procmount": fx.pod("procmount", "295003", spec_extra={"hostUsers": False},
                        csc={"procMount": "Unmasked"}),
}
fx.MARKERS = {k: v["spec"]["containers"][0]["command"][2] for k, v in fx.PODS.items()}


def f294_pods():
    """--f294-pods: the F-294 fixture's four pods (plain, privileged, procmount, apparmor)."""
    fx.PODS = {
        "plain": fx.pod("plain", "294001"),
        "privileged": fx.pod("privileged", "294002", csc={"privileged": True}),
        "procmount": fx.pod("procmount", "294003", spec_extra={"hostUsers": False},
                            csc={"procMount": "Unmasked"}),
        "apparmor": fx.pod("apparmor", "294004", csc={"appArmorProfile": {
            "type": "Localhost", "localhostProfile": fx.PROFILE}}),
    }
    fx.MARKERS = {k: v["spec"]["containers"][0]["command"][2] for k, v in fx.PODS.items()}


def events_for(v, name):
    code, ev = v.api.req("GET", "/api/v1/namespaces/default/events?fieldSelector="
                         f"involvedObject.name%3Df294-{name}")
    if code != 200 or not isinstance(ev, dict):
        return [f"events: HTTP {code}"]
    return [f"{e.get('reason')}: {(e.get('message') or '')[:220]} (x{e.get('count', 1)})"
            for e in ev.get("items", []) if e.get("reason") not in ("Scheduled", "Pulled", "Created",
                                                                     "Started", "Pulling")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--mode", required=True, choices=("server", "rt", "both"))
    ap.add_argument("--work", required=True)
    ap.add_argument("--cni-bin-dir", required=True)
    ap.add_argument("--busybox", default="/bin/busybox")
    ap.add_argument("--swap", action="store_true",
                    help="repoint <W>/bin at a byte-identical copy at another path before the restart")
    ap.add_argument("--f294-pods", action="store_true")
    a = ap.parse_args()
    if a.f294_pods:
        f294_pods()
    os.makedirs(a.work, mode=0o700, exist_ok=True)
    v = fx.Venue(a)
    reg = None
    try:
        if a.f294_pods:
            fx.setup_apparmor()
        fx.setup_cgroup()
        v.cni_conf = fx.write_cni(v.work)
        img = os.path.join(v.work, "image")
        fx.sh([sys.executable, "-I", fx.OCI, "build", "--busybox", a.busybox, "--out", img])
        reg = subprocess.Popen([sys.executable, "-I", fx.OCI, "serve", "--dir", img, "--port",
                                str(fx.REG_PORT)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        fx.link_bins(v.work, os.path.abspath(a.bin))
        err = v.start_server("first")
        if err:
            raise fx.SetupError(err)
        for c, body in fx.PODS.items():
            code, resp = v.api.req("POST", "/api/v1/namespaces/default/pods", body)
            if code != 201:
                raise fx.SetupError(f"create pod {c} -> {code}: {resp}")
        pids = fx.wait_pods_running(v)
        uids = {c: v.api.pod(c)["metadata"]["uid"] for c in fx.PODS}
        cids = {c: fx.container_status(v.api.pod(c))[1].get("containerID") for c in fx.PODS}
        fx.log(f"baseline pids={pids} uids={uids}")
        off = os.path.getsize(v.rt_log)
        if a.mode in ("server", "both"):
            rc = v.stop_server()
            fx.log(f"server stopped rc={rc} (detach); rt={fx.rt_procs()}")
            if a.swap:
                cp = os.path.join(v.work, "copy", "rustkube")
                os.makedirs(os.path.dirname(cp), exist_ok=True)
                fx.sh(["cp", a.bin, cp])
                fx.link_bins(v.work, cp)
                fx.log(f"<W>/bin now -> {cp}")
            err = v.start_server("second")
            if err:
                fx.log(f"SECOND SERVER: {err}")
        if a.mode in ("rt", "both"):
            victims = [p for p, _ in fx.rt_procs()]
            for p in victims:
                os.kill(p, signal.SIGKILL)
            fx.log(f"SIGKILLed rt {victims}")
        died = {}
        t0 = time.monotonic()
        while time.monotonic() - t0 < WATCH:
            for c, p in pids.items():
                if c not in died and not os.path.exists(f"/proc/{p}"):
                    died[c] = round(time.monotonic() - t0, 2)
                    fx.log(f"{c}: original pid {p} DIED at +{died[c]}s")
            time.sleep(0.25)
        with open(v.rt_log, errors="replace") as f:
            f.seek(off)
            rtl = f.readlines()
        print(f"\n==== F-295 repro mode={a.mode} ====", flush=True)
        for c in fx.PODS:
            running, cs = fx.container_status(v.api.pod(c))
            churn = sum(1 for ln in rtl if f"sandbox_created pod={uids[c]}" in ln)
            stops = [ln.strip()[:200] for ln in rtl
                     if ("stop_escalated" in ln or "sandbox_stopped" in ln)
                     and (uids[c] in ln or (cids[c] or "#").split("//")[-1][:16] in ln)][:3]
            ok = c not in died and running and not cs.get("restartCount") and churn == 0
            print(f"CASE {a.mode}/{c} {'PASS' if ok else 'FAIL'} died_at={died.get(c)} "
                  f"running={running} restarts={cs.get('restartCount')} sandbox_recreated={churn} "
                  f"state={json.dumps(cs.get('state'))[:160]}")
            for s in stops:
                print(f"    rt: {s}")
            for e in events_for(v, c)[:8]:
                print(f"    event: {e}")
        print("---- rt log after the event (filtered) ----")
        for ln in rtl:
            if "sandbox_created" in ln or "sandbox_removed" in ln:
                continue
            print("  " + ln.rstrip()[:300])
        print("---- server log tail ----\n" + "\n".join(v.tail(v.server_log, 40)))
        return 0
    except fx.SetupError as e:
        fx.log(f"SETUP ERROR: {e}")
        for path in (v.server_log, v.rt_log):
            if path:
                print(f"---- {path} (tail) ----\n" + "\n".join(v.tail(path, 60)), flush=True)
        return 2
    finally:
        fx.cleanup(v)
        if reg:
            reg.kill()


if __name__ == "__main__":
    sys.exit(main())
