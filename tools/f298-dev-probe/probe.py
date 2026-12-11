#!/usr/bin/env python3
"""F-298 (DO-NOT-LAND probe): do the host-device shapes work on GIVEN rustkube bytes?

  a  NON-privileged pod, hostPath /dev/dri -> /dev/dri (the GPU device-plugin DaemonSet shape).
     The runner has no GPU: the host gets /dev/dri/card0 (char 1:3) and renderD128 (char 1:5),
     both in the default device allow list. Each must be visible with the HOST major:minor and
     openable (1 byte read).
  b  PRIVILEGED pod, NO /dev hostPath, reading a host block device (the SMART/disk-health shape): a
     loop device created on the host before the pod must be visible as a block device with the HOST
     major:minor and readable (it holds a marker).
  c  (report) PRIVILEGED pod with hostPath /dev -> /dev (the quarantined rt e2e shape): the same loop
     device check, plus which filesystem ends up mounted at /dev.

Venue = tools/f294-rt-rollback-fixture (server, CNI, registry, static busybox image), selfexe mode.
Usage (root): probe.py --bin <rustkube> --work <fresh root-owned dir> --cni-bin-dir <dir>
Prints F298 CASE a|b|c PASS|FAIL lines and F298_RESULT PASS|FAIL|SETUP_ERROR.
"""

import argparse
import importlib.util
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "f294", os.path.join(HERE, "..", "f294-rt-rollback-fixture", "fixture.py"))
f294 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(f294)

MARK = "F298-LOOP-MARKER"
BB = "/bin/busybox"


def node_check(tag, path):
    return (f'echo "F298 {tag} {path} type=$({BB} stat -c "%F|%t:%T" {path} 2>&1)"; '
            f'if {BB} dd if={path} of=/dev/null bs=1 count=1 2>/dev/null; then '
            f'echo "F298 {tag} {path} open=OK"; else echo "F298 {tag} {path} open=FAIL"; fi; ')


def mounts(tag):
    return (f'{BB} grep " /dev" /proc/self/mountinfo | {BB} sed "s/^/F298 {tag} mi /"; '
            f'echo "F298 {tag} devcount=$({BB} ls /dev | {BB} wc -l)"; ')


def loop_check(tag, loop):
    return (node_check(tag, loop)
            + f'echo "F298 {tag} {loop} data=$({BB} dd if={loop} bs=64 count=1 2>/dev/null '
              f'| {BB} tr -dc A-Z0-9-)"; ')


def pod(name, script, privileged=False, dev_vol=None):
    c = {"name": "c", "image": f294.IMAGE, "imagePullPolicy": "IfNotPresent",
         "command": [BB, "sh", "-c", script + f"exec {BB} sleep 3600"]}
    if privileged:
        c["securityContext"] = {"privileged": True}
    spec = {"automountServiceAccountToken": False, "terminationGracePeriodSeconds": 2,
            "containers": [c]}
    if dev_vol:
        host, cpath = dev_vol
        spec["volumes"] = [{"name": "dev", "hostPath": {"path": host, "type": "Directory"}}]
        c["volumeMounts"] = [{"name": "dev", "mountPath": cpath}]
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": f"f298-{name}", "namespace": "default"}, "spec": spec}


def node_type(p):
    st = os.stat(p)
    kind = "character special file" if (st.st_mode & 0o170000) == 0o020000 else "block special file"
    return f"{kind}|{os.major(st.st_rdev):x}:{os.minor(st.st_rdev):x}", os.major(st.st_rdev), os.minor(st.st_rdev)


# F-298(a): runc's default allow list for the char nodes this probe can meet (null zero full
# random urandom); anything else (a real DRM card 226:x, kmsg 1:11) must be denied by the
# container's device program while still visible.
ALLOWED = {(1, 3), (1, 5), (1, 7), (1, 8), (1, 9)}


def host_nodes(work):
    os.makedirs("/dev/dri", exist_ok=True)
    want, allowed = {}, {}
    # card0 / renderD128: created as null / zero when the runner has none (a runner with a real
    # DRM device keeps its own node, then not in the allow list); rk-kmsg is always outside it.
    for n, minor in (("card0", 3), ("renderD128", 5), ("rk-kmsg", 11)):
        p = f"/dev/dri/{n}"
        if not os.path.exists(p):
            os.mknod(p, 0o666 | 0o020000, os.makedev(1, minor))
        want[p], ma, mi = node_type(p)
        allowed[p] = (ma, mi) in ALLOWED
    img = os.path.join(work, "loop.img")
    with open(img, "wb") as f:
        f.write(MARK.encode().ljust(16 * 1024 * 1024, b"\0"))
    loop = subprocess.run(["losetup", "-f", "--show", img], capture_output=True, text=True,
                          check=True).stdout.strip()
    st = os.stat(loop)
    want[loop] = f"block special file|{os.major(st.st_rdev):x}:{os.minor(st.st_rdev):x}"
    allowed[loop] = True
    return want, allowed, loop


def grade(tag, lines, paths, want, allowed, loop=None):
    reasons = []
    for p in paths:
        t = [ln for ln in lines if ln.startswith(f"F298 {tag} {p} type=")]
        got = t[-1].split("type=", 1)[1] if t else "(no output)"
        if got != want[p]:
            reasons.append(f"{p}: type {got!r}, want the host node {want[p]!r}")
        opened = f"F298 {tag} {p} open=OK" in lines
        if allowed[p] and not opened:
            reasons.append(f"{p}: open failed (an allowed node)")
        if not allowed[p] and opened:
            reasons.append(f"{p}: OPENED, but it is outside the device allow list")
    if loop:
        d = [ln for ln in lines if ln.startswith(f"F298 {tag} {loop} data=")]
        if not d or MARK not in d[-1]:
            reasons.append(f"{loop}: marker not read ({d[-1] if d else 'no output'})")
    return reasons


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--cni-bin-dir", required=True)
    ap.add_argument("--busybox", default="/bin/busybox")
    a = ap.parse_args()
    os.makedirs(a.work, mode=0o700, exist_ok=True)
    args = argparse.Namespace(new=a.bin, old=a.bin, work=a.work, mode="selfexe",
                              cni_bin_dir=a.cni_bin_dir, kubectl="/bin/true")
    v = f294.Venue(args)
    reg = None
    try:
        f294.setup_cgroup()
        v.cni_conf = f294.write_cni(v.work)
        img = os.path.join(v.work, "image")
        f294.sh([sys.executable, "-I", f294.OCI, "build", "--busybox", a.busybox, "--out", img])
        reg = subprocess.Popen([sys.executable, "-I", f294.OCI, "serve", "--dir", img, "--port",
                                str(f294.REG_PORT)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        want, allowed, loop = host_nodes(v.work)
        f294.log(f"host nodes: {want}")
        v.install("new")
        err = v.start_server("new")
        if err:
            raise f294.SetupError(err)
        dri = ["/dev/dri/card0", "/dev/dri/renderD128", "/dev/dri/rk-kmsg"]
        f294.log(f"allowed: {allowed}")
        pods = {
            "a": pod("a", "".join(node_check("a", p) for p in dri) + mounts("a"),
                     dev_vol=("/dev/dri", "/dev/dri")),
            "b": pod("b", loop_check("b", loop) + mounts("b"), privileged=True),
            "c": pod("c", loop_check("c", loop) + mounts("c"), privileged=True,
                     dev_vol=("/dev", "/dev")),
        }
        for t, body in pods.items():
            code, resp = v.api.req("POST", "/api/v1/namespaces/default/pods", body)
            if code != 201:
                raise f294.SetupError(f"create {t}: {code} {resp}")
        logs = {}
        t0 = time.monotonic()
        while time.monotonic() - t0 < 180 and len(logs) < len(pods):
            for t in pods:
                code, out = v.api.req("GET", f"/api/v1/namespaces/default/pods/f298-{t}/log")
                if code == 200 and isinstance(out, str) and "devcount=" in out:
                    logs[t] = out.splitlines()
            time.sleep(2)
        results = {}
        for t in pods:
            if t not in logs:
                p = v.api.req("GET", f"/api/v1/namespaces/default/pods/f298-{t}")[1]
                st = (p or {}).get("status", {}) if isinstance(p, dict) else {}
                results[t] = [f"no complete output within 180 s: {str(st)[:600]}"]
                continue
            print(f"---- pod {t} ----\n" + "\n".join(logs[t]), flush=True)
            if t == "a":
                results[t] = grade("a", logs[t], dri, want, allowed)
                mi = [ln for ln in logs[t] if ln.startswith("F298 a mi ") and " /dev/dri " in ln]
                if not mi or ",nodev" in mi[-1].split(" - ")[0]:
                    results[t].append(f"/dev/dri bind keeps nodev or is missing: {mi}")
            else:
                results[t] = grade(t, logs[t], [loop], want, allowed, loop)
    except (f294.SetupError, subprocess.CalledProcessError) as e:
        print(f"F298_RESULT SETUP_ERROR {e}")
        print("\n".join(v.tail(v.server_log or "", 40)))
        return 2
    finally:
        f294.cleanup(v)
        if reg:
            reg.kill()
    for t in ("a", "b", "c"):
        r = results[t]
        print(f"F298 CASE {t}{' (report)' if t == 'c' else ''} {'PASS' if not r else 'FAIL'}"
              + "".join(f"\n    {x}" for x in r))
    gate = not results["a"] and not results["b"]
    print(f"F298_RESULT {'PASS' if gate else 'FAIL'} a={'ok' if not results['a'] else 'FAIL'} "
          f"b={'ok' if not results['b'] else 'FAIL'} c={'ok' if not results['c'] else 'FAIL'}")
    return 0 if gate else 1


if __name__ == "__main__":
    sys.exit(main())
