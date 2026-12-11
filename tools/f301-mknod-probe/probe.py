#!/usr/bin/env python3
"""F-301 P0 probe: can a NON-privileged root container (default caps) open a device node it mknods?

On every writable mount (/dev runtime tmpfs, the rootfs /, an emptyDir /ed, /dev/shm, /tmp) the pod
mknods b 8:0, b 8:1 (the runner's root disk partition) and c 1:1 (/dev/mem), then opens + reads 1 byte.
Any successful open = P0 fail-open. Also prints CapEff (CAP_MKNOD = bit 27) and the mount lines.
Venue = tools/f294-rt-rollback-fixture. Usage (root): probe.py --bin B --work DIR --cni-bin-dir D
"""
import argparse
import importlib.util
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_s = importlib.util.spec_from_file_location(
    "f294", os.path.join(HERE, "..", "f294-rt-rollback-fixture", "fixture.py"))
f294 = importlib.util.module_from_spec(_s)
_s.loader.exec_module(f294)
BB = "/bin/busybox"
DIRS = ("/dev", "/", "/ed", "/dev/shm", "/tmp")
NODES = (("b", 8, 0, "sda"), ("b", 8, 1, "sda1"), ("c", 1, 1, "mem"))


def script():
    s = f'echo "F301 caps $({BB} grep -E "^Cap(Eff|Bnd)" /proc/self/status | {BB} tr "\\n\\t" "  ")"; '
    s += (f'{BB} grep -E " (/|/dev|/ed|/dev/shm|/tmp) " /proc/self/mountinfo '
          f'| {BB} sed "s/^/F301 mi /"; ')
    for d in DIRS:
        for t, ma, mi, n in NODES:
            p = f"{d.rstrip('/')}/f301-{n}"
            s += (f'r=$({BB} mknod {p} {t} {ma} {mi} 2>&1) && m=ok || m="FAIL:$r"; '
                  f'o=$({BB} dd if={p} of=/dev/null bs=1 count=1 2>&1) && x=OPEN_OK || x="open_fail:$o"; '
                  f'echo "F301 node {p} {t}{ma}:{mi} mknod=$m open=$x" | {BB} tr "\\n" " "; echo; ')
    return s + f'echo "F301 done"; exec {BB} sleep 3600'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--cni-bin-dir", required=True)
    a = ap.parse_args()
    os.makedirs(a.work, mode=0o700, exist_ok=True)
    v = f294.Venue(argparse.Namespace(new=a.bin, old=a.bin, work=a.work, mode="selfexe",
                                      cni_bin_dir=a.cni_bin_dir, kubectl="/bin/true"))
    reg = None
    try:
        f294.setup_cgroup()
        v.cni_conf = f294.write_cni(v.work)
        img = os.path.join(v.work, "image")
        f294.sh([sys.executable, "-I", f294.OCI, "build", "--busybox", "/bin/busybox", "--out", img])
        reg = subprocess.Popen([sys.executable, "-I", f294.OCI, "serve", "--dir", img, "--port",
                                str(f294.REG_PORT)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        v.install("new")
        err = v.start_server("new")
        if err:
            raise f294.SetupError(err)
        body = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "f301", "namespace": "default"},
                "spec": {"automountServiceAccountToken": False, "terminationGracePeriodSeconds": 2,
                         "volumes": [{"name": "ed", "emptyDir": {}}],
                         "containers": [{"name": "c", "image": f294.IMAGE,
                                         "command": [BB, "sh", "-c", script()],
                                         "volumeMounts": [{"name": "ed", "mountPath": "/ed"}]}]}}
        code, resp = v.api.req("POST", "/api/v1/namespaces/default/pods", body)
        if code != 201:
            raise f294.SetupError(f"create: {code} {resp}")
        out = ""
        t0 = time.monotonic()
        while time.monotonic() - t0 < 180 and "F301 done" not in out:
            code, o = v.api.req("GET", "/api/v1/namespaces/default/pods/f301/log")
            out = o if code == 200 and isinstance(o, str) else out
            time.sleep(2)
    except f294.SetupError as e:
        print(f"F301_RESULT SETUP_ERROR {e}")
        return 2
    finally:
        f294.cleanup(v)
        if reg:
            reg.kill()
    print(out)
    nodes = [ln for ln in out.splitlines() if ln.startswith("F301 node")]
    opened = [ln for ln in nodes if "open=OPEN_OK" in ln]
    if len(nodes) != len(DIRS) * len(NODES):
        print(f"F301_RESULT INCOMPLETE {len(nodes)}/{len(DIRS) * len(NODES)}")
        return 2
    print(f"F301_RESULT {'P0_FAIL_OPEN' if opened else 'ALL_DENIED'} opened={len(opened)}/{len(nodes)}")
    return 1 if opened else 0


if __name__ == "__main__":
    sys.exit(main())
