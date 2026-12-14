"""Isolated RC16 registration checkpoint and restart test, using the S6 venue."""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import time

spec = importlib.util.spec_from_file_location("s6", Path(__file__).with_name("e2e.py"))
s6 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s6)
f294 = s6.f294


def require(ok, message):
    if not ok:
        raise f294.SetupError(message)


def probe(t, device, case):
    fail = case == "failed"
    v = t.v
    v.install("new")
    error = v.start_server("fresh")
    require(not error, error)
    ck = Path(v.data) / "kubelet" / "checkpoints" / "device_manager_state"
    tmp = ck.with_suffix(".tmp")
    require(ck.parent.is_dir() and not ck.exists() and not tmp.exists(), "need a fresh checkpoint directory")
    if fail:
        # Simulate an I/O failure for the temporary registration file only.
        tmp.mkdir()
    t.start_plugin(device)
    expected = ("0","0") if fail else ("3","3")
    require(s6.wait_until(lambda: t.node_res() == expected, 120), "unexpected initial capacity")
    require(v.tail(t.plugin_log, 1, r"ListAndWatch: 3 healthy"), "plugin must have served devices")
    for _ in range(25):
        require(t.node_res() == expected, "resource changed before restart")
        time.sleep(1)
    print(f"registration fail={fail} before={t.node_res()} persisted={ck.is_file()}", flush=True)
    require(ck.is_file() == (not fail), "unexpected checkpoint state")
    require(not t.allocs(), "device allocated before restart")
    v.server.kill()
    require(v.server.wait(timeout=30) == -9, "server did not terminate as expected")
    t.stop_plugin()
    if fail:
        tmp.rmdir()
    require(ck.is_file() == (not fail), "checkpoint changed")
    if case == "corrupt":
        ck.write_bytes(b"broken checkpoint")
    if case == "legacy":
        # Reproduce a previously advertised resource with neither file available.
        ck.unlink()
        ck.with_name("device_manager_resources").unlink()
    print(f"RC16-03 case={case}", flush=True)
    error = v.start_server("recovery")
    require(not error, error)
    require(Path(s6.DP_DIR, "kubelet.sock").is_socket(), "device service unavailable")
    time.sleep(25)
    require(v.node_ready(), "node did not remain ready")
    resumed = t.node_res()
    print(f"registration fail={fail} restarted={resumed} ready=True plugin_stopped=True", flush=True)
    cmd = (f'if [ -b {device} ]; then echo device-present; else echo device-absent; fi; '
           f'echo "plugin-env=${{FOO:-missing}}"; exec {s6.BB} sleep 300')
    body = s6.pod("restart", cmd)
    require("nodeName" not in body["spec"], "must schedule normally")
    t.create(body)
    s6.wait_until(lambda: (t.get("restart") or {}).get("status", {}).get("phase") in ("Running", "Failed"), 45)
    pod = t.get("restart")
    require(pod is not None, "test Pod missing")
    print("registration", t.brief("restart"), flush=True)
    phase = pod.get("status", {}).get("phase")
    node = pod["spec"].get("nodeName")
    limit = pod["spec"]["containers"][0]["resources"]["limits"][s6.RES]
    require(str(limit) == "1", "missing GPU request")
    if phase == "Running":
        logs = s6.wait_until(lambda: t.logs("restart"), 20)
        require(logs, "container logs unavailable")
        print(f"registration node={node} limit={limit} logs={logs} allocations={len(t.allocs())}", flush=True)
        if (fail and node == f294.NODE and resumed == ("3", "3") and not t.allocs()
                and "device-absent" in logs and "plugin-env=missing" in logs):
            print("registration REPRODUCED: Pod ran without requested device", flush=True)
            return 1
        raise f294.SetupError("unexpected running state")
    require(phase == "Pending" and not node and resumed == ("0", "0"), "inconclusive scheduling evidence")
    print(f"registration fail={fail} capacity withdrawn, Pod stays unscheduled", flush=True)
    # A direct binding cannot bypass the kubelet's device decision.
    bound = s6.pod("bound", cmd)
    bound["spec"]["nodeName"] = f294.NODE
    t.create(bound)
    require(s6.wait_until(lambda: (t.get("bound") or {}).get("status", {}).get("phase") in ("Failed", "Running"), 60),
            "no terminal binding decision")
    status = t.get("bound")["status"]
    print("RC16-03 direct binding", t.brief("bound"), flush=True)
    require(status.get("phase") == "Failed" and status.get("reason") == "UnexpectedAdmissionError"
            and not any(c.get("containerID") for c in status.get("containerStatuses", [])) and not t.allocs(),
            "bound Pod was not refused before device-less creation")
    # Re-registration must release this exact Pending Pod and allocate once.
    uid = pod["metadata"]["uid"]
    t.start_plugin(device)
    require(not t.case1() and ck.is_file(), "no capacity or saved checkpoint after retry")
    require(s6.wait_until(lambda: (t.get("restart") or {}).get("status", {}).get("phase") == "Running", 150),
            "pending Pod did not run after re-registration")
    require(t.get("restart")["metadata"]["uid"] == uid, "pod replaced")
    logs = s6.wait_until(lambda: t.logs("restart"), 30)
    require(logs and "device-present" in logs and "plugin-env=plugin" in logs, f"missing plugin outputs {logs}")
    require(len(t.allocs()) == 1, "expected a single allocation")
    print("PASS same Pod Running with device and plugin environment, Allocate=1", flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--cni-bin-dir", required=True)
    parser.add_argument("--plugin-python", required=True)
    parser.add_argument("--case", choices=("failed", "persisted", "corrupt", "legacy"), required=True)
    a = parser.parse_args()
    work = "/var/lib/rk-f300"
    require(os.getenv("GITHUB_ACTIONS") == "true" and not os.path.lexists(work), "disposable CI only")
    require(not os.path.lexists(s6.DP_DIR) or (not os.path.islink(s6.DP_DIR)
            and os.path.isdir(s6.DP_DIR) and not os.listdir(s6.DP_DIR)), "need empty plugin dir")
    os.makedirs(work, mode=0o700)
    v = f294.Venue(argparse.Namespace(new=a.bin, old=a.bin, work=work, mode="selfexe",
                                     cni_bin_dir=a.cni_bin_dir, kubectl="/bin/true"))
    t = s6.E2E(v, a)
    reg = device = None
    linked = False
    try:
        f294.setup_cgroup()
        v.cni_conf = f294.write_cni(v.work)
        img = os.path.join(v.work, "image")
        f294.sh([sys.executable, "-I", f294.OCI, "build", "--busybox", "/bin/busybox", "--out", img])
        reg = subprocess.Popen([sys.executable, "-I", f294.OCI, "serve", "--dir", img,
                                "--port", str(f294.REG_PORT)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        device = s6.loop_dev(work, "a", s6.MARK_A)[0]
        os.makedirs(os.path.dirname(s6.BY_PATH), exist_ok=True)
        os.symlink(os.path.relpath(device, os.path.dirname(s6.BY_PATH)), s6.BY_PATH)
        linked = True
        return probe(t, device, a.case)
    except f294.SetupError as e:
        print(f"SETUP_ERROR {e}")
        print("\n".join(t.diag()))
        return 2
    finally:
        t.stop_plugin()
        f294.cleanup(v)
        if reg:
            reg.kill()
            reg.wait()
        if linked:
            os.unlink(s6.BY_PATH)
        if device:
            subprocess.run(["losetup", "-d", device], check=False)


if __name__ == "__main__":
    sys.exit(main())
