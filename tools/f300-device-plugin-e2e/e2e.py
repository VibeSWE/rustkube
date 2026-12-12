#!/usr/bin/env python3
"""F-300 S6: device-plugin end-to-end check for GIVEN rustkube bytes (upstream-shaped expectations).

Written against the agreed device-plugin behaviour (upstream kubelet v1beta1 semantics), not the
implementation. Venue = tools/f294-rt-rollback-fixture (one `rustkube server --single-node
--spawn-runtime`, CNI bridge, local registry, static busybox image), selfexe mode. The device plugin
is fakeplugin.py (the Intel GPU plugin's shape: gpu.intel.com/i915, 3 shared devices) registering on
/var/lib/kubelet/device-plugins/kubelet.sock. The "GPU" is a loop block device A (container path =
host path, never /dev/dri/card0, which is real on some runners); its sibling B is a second loop
device that is NOT allocated. Each holds a marker; /dev/rk-f300/by-path/<pci>-card -> A is the
plugin's read-only Mount.

Cases (gating unless marked report):
  1 capacity    node capacity and allocatable show gpu.intel.com/i915 = 3
  2 device      a NON-privileged pod requesting 1 is scheduled and Running; A is the host node
                (type, major:minor), opens O_RDWR, takes a write the host reads back; a mknod'ed
                node of B on nodev /dev fails with EACCES. A separate observer reads both loop
                markers before joining the container cgroup, then reads A and must get EPERM
                opening B with the same host mounts. The by-path Mount opens, reads
                A's marker and is mounted ro; exactly one Allocate (main response shape: devices +
                ro mount + one CDI name, which is ignored)
  3 env         the pod's FOO=pod wins over the plugin's FOO=plugin
  4 restart     server (kubelet) restart: the plugin re-registers, the pod keeps Running with the
                same container id and restart count, still opens A, and no second Allocate
  6 userns      hostUsers: false + 1 device: phase Failed, reason UnexpectedAdmissionError, a
                message naming hostUsers / user namespace, no container, no Allocate
  7 cdi_only    an Allocate answering ONLY cdi_devices: CreateContainerConfigError naming CDI
  5 removal     plugin stopped and its socket removed: allocatable drops to 0 within 60 s and a
                new pod requesting 1 stays Pending (45 s); report: capacity, the running pod
  5b grace      (report, --grace-wait > 0) capacity for the resource goes after the endpoint grace

Usage (root): e2e.py --bin <rustkube> --work <fresh root-owned dir> --cni-bin-dir <dir>
                     --plugin-python <python with pinned grpcio + grpcio-tools>
                     [--server-arg <flag>]... [--grace-wait 400]
Prints F300 CASE <n> PASS|FAIL lines and F300_RESULT PASS|FAIL|SETUP_ERROR (exit 0 / 1 / 2).
"""

import argparse
import importlib.util
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "f294", os.path.join(HERE, "..", "f294-rt-rollback-fixture", "fixture.py"))
f294 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(f294)

RES = "gpu.intel.com/i915"
DP_DIR = "/var/lib/kubelet/device-plugins"
ENDPOINT = "gpu.intel.com-i915.sock"
BY_PATH = "/dev/rk-f300/by-path/pci-0000:00:02.0-card"
BB = "/bin/busybox"
MARK_A, MARK_B, WMARK, WOFF = "F300-LOOP-A", "F300-LOOP-B", "F300W", 8192
NS = "/api/v1/namespaces/default/pods"
CASES = ("1", "2", "3", "4", "6", "7", "5")
NAMES = {"1": "capacity", "2": "device", "3": "env", "4": "restart", "6": "userns",
         "7": "cdi_only", "5": "removal"}


def log(msg):
    f294.log(f"[f300] {msg}")


def wait_until(fn, timeout, step=2.0):
    t0 = time.monotonic()
    while True:
        r = fn()
        if r or time.monotonic() - t0 > timeout:
            return r
        time.sleep(step)


def runtime_caps():
    """Read-only diagnostic after failure, using the rustkube-rt api.rs v1 Capabilities frame."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
        sock.settimeout(3)
        try:
            sock.connect(os.path.join(f294.RUN_DIR, "rt.sock"))
            sock.sendall(struct.pack("<3sBBIB", b"RKR", 1, 1, 1, 26))
            resp = sock.recv(64)
        except OSError as e:
            return f"unavailable ({e})"
    if len(resp) != 18 or not resp.startswith(struct.pack("<3sBBIB", b"RKR", 1, 2, 1, 16)):
        return f"no capabilities response ({len(resp)} bytes)"
    return f"bits={struct.unpack_from('<Q', resp, 10)[0]:#x}"


def loop_dev(work, name, mark):
    img = os.path.join(work, f"{name}.img")
    with open(img, "wb") as f:
        f.write(mark.encode().ljust(16 * 1024 * 1024, b"\0"))
    dev = subprocess.run(["losetup", "-f", "--show", img], capture_output=True, text=True,
                         check=True).stdout.strip()
    st = os.stat(dev)
    return dev, os.major(st.st_rdev), os.minor(st.st_rdev)


def container_script(a_dev, b_majmin):
    """Checks once, then a tick every 3 s re-opening A (case 4 reads ticks after the restart)."""
    return f"""
BB={BB}; A={a_dev}; BP={BY_PATH}
o() {{ echo "F300 $*"; }}
t() {{ tag=$1; shift; r=$("$@" 2>&1); rc=$?; r=$(echo $r); \
if [ $rc = 0 ]; then o "$tag=OK"; else o "$tag=FAIL $r"; fi; }}
o "env FOO=$FOO"
o "A type=$($BB stat -c '%F|%t:%T' $A 2>&1)"
t "A rw" $BB sh -c "exec 3<>$A"
t "A write" $BB sh -c "printf {WMARK} | $BB dd of=$A bs=1 seek={WOFF} conv=notrunc"
o "A data=$($BB dd if=$A bs=64 count=1 2>/dev/null | $BB tr -dc A-Z0-9-)"
o "BP type=$($BB stat -c '%F|%t:%T' $BP 2>&1)"
t "BP open" $BB dd if=$BP of=/dev/null bs=1 count=1
o "BP data=$($BB dd if=$BP bs=64 count=1 2>/dev/null | $BB tr -dc A-Z0-9-)"
t "SIB mknod" $BB mknod /dev/f300-sib b {b_majmin[0]} {b_majmin[1]}
t "SIB open" $BB dd if=/dev/f300-sib of=/dev/null bs=1 count=1
$BB grep -E " ($A|$BP|/dev) " /proc/self/mountinfo | $BB sed 's/^/F300 mi /'
o ready
i=0
while :; do i=$((i+1)); t "tick $i" $BB dd if=$A of=/dev/null bs=1 count=1; $BB sleep 3; done
"""


def pod(name, script, request=True, env=None, host_users=None):
    c = {"name": "c", "image": f294.IMAGE, "imagePullPolicy": "IfNotPresent",
         "command": [BB, "sh", "-c", script]}
    if request:
        c["resources"] = {"limits": {RES: "1"}}
    if env:
        c["env"] = [{"name": k, "value": v} for k, v in env.items()]
    spec = {"automountServiceAccountToken": False, "terminationGracePeriodSeconds": 1,
            "containers": [c]}
    if host_users is not None:
        spec["hostUsers"] = host_users
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": f"f300-{name}", "namespace": "default"}, "spec": spec}


class E2E:
    def __init__(self, v, a):
        self.v, self.a = v, a
        self.calls = os.path.join(v.work, "allocate-calls.jsonl")
        self.mode_file = os.path.join(v.work, "plugin-mode")
        self.plugin_log = os.path.join(v.work, "plugin.log")
        self.plugin = None

    # ------------------------------------------------------------ helpers

    def start_plugin(self, a_dev):
        with open(self.mode_file, "w") as f:
            f.write("normal")
        cmd = [self.a.plugin_python, "-I", os.path.join(HERE, "fakeplugin.py"), "--dir", DP_DIR,
               "--node", a_dev, "--by-path", BY_PATH, "--mode-file", self.mode_file,
               "--calls", self.calls]
        lf = open(self.plugin_log, "a")
        self.plugin = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT)
        log(f"fake plugin pid {self.plugin.pid}")

    def stop_plugin(self):
        if self.plugin and self.plugin.poll() is None:
            self.plugin.terminate()
            try:
                self.plugin.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.plugin.kill()
                self.plugin.wait()
        if self.plugin is None:
            return
        sock = os.path.join(DP_DIR, ENDPOINT)
        if os.path.lexists(sock):
            os.unlink(sock)

    def allocs(self):
        try:
            with open(self.calls) as f:
                return [json.loads(ln) for ln in f if ln.strip()]
        except OSError:
            return []

    def node_res(self):
        if self.v.api is None:
            return None, None
        code, n = self.v.api.req("GET", f"/api/v1/nodes/{f294.NODE}")
        if code != 200 or not isinstance(n, dict):
            return None, None
        st = n.get("status", {})
        return (st.get("capacity") or {}).get(RES), (st.get("allocatable") or {}).get(RES)

    def get(self, name):
        code, p = self.v.api.req("GET", f"{NS}/f300-{name}")
        return p if code == 200 and isinstance(p, dict) else None

    def logs(self, name):
        code, out = self.v.api.req("GET", f"{NS}/f300-{name}/log")
        return out.splitlines() if code == 200 and isinstance(out, str) else []

    def create(self, body):
        code, resp = self.v.api.req("POST", NS, body)
        if code != 201:
            raise f294.SetupError(f"create {body['metadata']['name']}: {code} {str(resp)[:400]}")

    def delete(self, name):
        self.v.api.req("DELETE", f"{NS}/f300-{name}", {"gracePeriodSeconds": 0})
        return wait_until(lambda: self.get(name) is None, 90)

    def brief(self, name):
        p = self.get(name) or {}
        st = p.get("status", {})
        return json.dumps({"phase": st.get("phase"), "reason": st.get("reason"),
                           "message": st.get("message"), "nodeName": p.get("spec", {}).get(
                               "nodeName"), "conditions": st.get("conditions"),
                           "containerStatuses": st.get("containerStatuses")})[:900]

    def diag(self):
        out = [f"device-plugin dir: {sorted(os.listdir(DP_DIR)) if os.path.isdir(DP_DIR) else 'absent'}",
               f"node {RES}: capacity/allocatable = {self.node_res()}",
               f"Allocate calls: {self.allocs()}",
               f"rt Capabilities: {runtime_caps()}"]
        if self.v.api is not None:
            code, events = self.v.api.req("GET", "/api/v1/events")
            out.append(f"Node and test pod events (HTTP {code}):")
            if code == 200 and isinstance(events, dict):
                for ev in events.get("items") or []:
                    name = (ev.get("involvedObject") or {}).get("name", "")
                    if name == f294.NODE or name.startswith("f300-"):
                        out.append(f"  {name} {ev.get('reason')}: {str(ev.get('message'))[:350]}")
        out += ["plugin log:"] + ["  " + ln for ln in self.v.tail(self.plugin_log, 15)]
        pat = r"(?i)device|plugin|alloc|cdi|kubelet\.sock|hostUsers|bpf|isolation|capabilit"
        out += ["server log (device lines):"] + ["  " + ln[:300] for ln in
                                                 self.v.tail(self.v.server_log or "", 25, pat)]
        out += ["rt log (device lines):"] + ["  " + ln[:300] for ln in
                                             self.v.tail(self.v.rt_log, 15, pat)]
        return out

    # ------------------------------------------------------------ cases

    def case1(self):
        r = wait_until(lambda: self.node_res() == ("3", "3"), 180)
        return [] if r else [f"capacity/allocatable never ('3','3') within 180 s: {self.node_res()}"]

    def device_policy(self, uid, cid, a, b):
        # Resolve the live payload by its API container ID. The observer independently
        # verifies the leaf name, membership, loop identities and both backing files.
        pattern = rf"RK rt started id={re.escape(cid)} pid=(\d+) "
        starts = self.v.tail(self.v.rt_log, 2, pattern)
        if not uid or not cid or len(starts) != 1:
            return [f"cannot identify one live main container for {cid!r}"]
        pid = int(re.search(pattern, starts[0]).group(1))
        args = [f294.CG_BASE, pid, uid, cid, self.v.work, [(*a, MARK_A), (*b, MARK_B)]]
        try:
            result = subprocess.run([sys.executable, "-I", os.path.join(HERE, "device_probe.py"),
                                     json.dumps(args)], timeout=15, capture_output=True, text=True)
        except (OSError, subprocess.TimeoutExpired) as err:
            return [f"device observer failed: {err}"]
        print(result.stdout, end="", flush=True)
        if result.returncode or not result.stdout.rstrip().endswith(f"pid={pid} A=OK B=EPERM"):
            return [f"device observer failed ({result.returncode}): {result.stderr[-700:]}"]
        return []

    def case2_3(self, a, b):
        a_dev, a_maj, a_min = a
        self.create(pod("main", container_script(a_dev, b[1:]), env={"FOO": "pod"}))
        lines = wait_until(lambda: (lambda ls: ls if "F300 ready" in ls else None)(
            self.logs("main")), 180)
        if not lines:
            r = [f"pod not Running with complete output within 180 s: {self.brief('main')}"]
            return r, ["not reached (case 2)"]
        print("---- pod main ----\n" + "\n".join(ln for ln in lines if not ln.startswith(
            "F300 tick")), flush=True)
        p = self.get("main") or {}
        running, cs = f294.container_status(p)
        r2 = []
        if p.get("spec", {}).get("nodeName") != f294.NODE or not running:
            r2.append(f"not scheduled + Running: {self.brief('main')}")

        def has(s):
            return s in lines

        def val(prefix):
            m = [ln for ln in lines if ln.startswith(prefix)]
            return m[-1][len(prefix):] if m else "(no output)"
        want = f"block special file|{a_maj:x}:{a_min:x}"
        if val("F300 A type=") != want:
            r2.append(f"A type {val('F300 A type=')!r}, want the host node {want!r}")
        for tag in ("A rw", "A write", "BP open"):
            if not has(f"F300 {tag}=OK"):
                r2.append(f"{tag}: {[ln for ln in lines if ln.startswith(f'F300 {tag}=')]}")
        if MARK_A not in val("F300 A data="):
            r2.append(f"A data {val('F300 A data=')!r}, want {MARK_A}")
        if MARK_A not in val("F300 BP data="):
            r2.append(f"by-path data {val('F300 BP data=')!r}, want {MARK_A}")
        with open(a_dev, "rb") as f:
            f.seek(WOFF)
            got = f.read(len(WMARK))
        if got != WMARK.encode():
            r2.append(f"host reads {got!r} at {a_dev}+{WOFF}, want the container's {WMARK!r}")
        sib = [ln for ln in lines if ln.startswith("F300 SIB ")]
        # nodev rejects this open independently of the device cgroup.
        dev_mount = [ln.split() for ln in lines if ln.startswith("F300 mi ") and " /dev " in ln]
        if not any(len(m) > 7 and m[6] == "/dev" and "nodev" in m[7].split(",")
                   for m in dev_mount):
            r2.append(f"missing nodev on /dev: {dev_mount}")
        if not has("F300 SIB mknod=OK") or not any(
                ln.startswith("F300 SIB open=FAIL") and "Permission denied" in ln for ln in sib):
            r2.append(f"expected mknod then EACCES on nodev /dev: {sib}")
        r2.extend(self.device_policy(p.get("metadata", {}).get("uid"), f294.cid_of(cs), a, b))
        mi = [ln for ln in lines if ln.startswith("F300 mi ") and f" {BY_PATH} " in ln]
        if not mi or not re.search(r"(^|,)ro(,|$)", mi[-1].split()[7] if len(
                mi[-1].split()) > 7 else ""):
            r2.append(f"by-path mount missing or not ro: {mi}")
        al = self.allocs()
        if len(al) != 1 or al[0]["mode"] != "normal":
            r2.append(f"want exactly one (normal) Allocate, got {al}")
        r3 = [] if has("F300 env FOO=pod") else [f"env: {val('F300 env ')!r}, want FOO=pod"]
        return r2, r3

    def last_tick(self):
        ticks = [re.match(r"F300 tick (\d+)=(OK|FAIL)(.*)", ln) for ln in self.logs("main")]
        ticks = [m for m in ticks if m]
        return (int(ticks[-1].group(1)), ticks[-1].group(2), ticks[-1].group(3)) if ticks else None

    def case4(self):
        p0 = self.get("main")
        if not f294.container_status(p0)[0]:
            return [f"main not Running before the restart: {self.brief('main')}"]
        cs0 = f294.container_status(p0)[1]
        n0, t0 = len(self.allocs()), self.last_tick()
        log(f"restart: allocs={n0} cid={f294.cid_of(cs0)} tick={t0}")
        rc = self.v.stop_server()
        log(f"server stopped rc={rc}")
        offset = os.path.getsize(self.plugin_log)
        err = self.v.start_server("restart", extra=self.a.server_arg or ())
        if err:
            return [f"server restart: {err}"]
        r = []
        # Node status may still reflect the previous server. Require fresh plugin evidence too.
        def registered():
            return (self.v.tail(self.plugin_log, 1, r"\] registered ", since=offset)
                    and self.v.tail(self.plugin_log, 1, r"ListAndWatch: 3 healthy", since=offset)
                    and self.node_res()[1] == "3")

        if not wait_until(registered, 120):
            r.append(f"no fresh registration, ListAndWatch and allocatable=3 within 120 s: "
                     f"{self.node_res()}")
        n1 = self.last_tick()  # ticks after this one ran after the restart was complete
        t1 = wait_until(lambda: (lambda t: t if t and n1 and t[0] > n1[0] + 1 else None)(
            self.last_tick()), 60)
        if not t1:
            r.append(f"no new tick after the restart (before {t0}, after {n1}, now "
                     f"{self.last_tick()})")
        elif t1[1] != "OK":
            r.append(f"after the restart the pod cannot open the device: tick {t1}")
        time.sleep(15)  # a late re-Allocate would show up here
        p1 = self.get("main")
        running, cs1 = f294.container_status(p1)
        if not running or f294.cid_of(cs1) != f294.cid_of(cs0) or \
                cs1.get("restartCount") != cs0.get("restartCount"):
            r.append(f"pod not the same Running container: before {f294.cid_of(cs0)} "
                     f"rc={cs0.get('restartCount')}, after {self.brief('main')}")
        if n0 != 1 or len(self.allocs()) != 1:
            r.append(f"want one Allocate across restart, before={n0}, after={self.allocs()}")
        return r

    def case6(self):
        n0 = len(self.allocs())
        self.create(pod("userns", "exec /bin/busybox sleep 3600", host_users=False))
        p = wait_until(lambda: (lambda p: p if p and p.get("status", {}).get("phase") in (
            "Failed", "Running", "Succeeded") else None)(self.get("userns")), 120)
        st = (p or {}).get("status", {})
        r = []
        if st.get("phase") != "Failed" or st.get("reason") != "UnexpectedAdmissionError":
            r.append(f"want phase Failed / UnexpectedAdmissionError: {self.brief('userns')}")
        if not re.search(r"(?i)hostUsers|user namespace", st.get("message") or ""):
            r.append(f"message names neither hostUsers nor user namespace: {st.get('message')!r}")
        for cs in st.get("containerStatuses") or []:
            if f294.cid_of(cs) or (cs.get("state") or {}).get("running"):
                r.append(f"a container was created: {json.dumps(cs)[:300]}")
        if len(self.allocs()) != n0:
            r.append(f"Allocate called for the rejected pod: {self.allocs()[n0:]}")
        return r

    def case7(self):
        n0 = len(self.allocs())
        with open(self.mode_file, "w") as f:
            f.write("cdi-only")
        self.create(pod("cdi", "exec /bin/busybox sleep 3600"))

        def waiting():
            p = self.get("cdi") or {}
            cs = (p.get("status", {}).get("containerStatuses") or [{}])[0]
            w = (cs.get("state") or {}).get("waiting") or {}
            return w if w.get("reason") == "CreateContainerConfigError" or (
                cs.get("state") or {}).get("running") else None
        w = wait_until(waiting, 150)
        with open(self.mode_file, "w") as f:
            f.write("normal")
        r = []
        if not w or w.get("reason") != "CreateContainerConfigError":
            r.append(f"want waiting CreateContainerConfigError: {self.brief('cdi')}")
        elif not re.search(r"(?i)cdi", w.get("message") or ""):
            r.append(f"CreateContainerConfigError message does not name CDI: {w.get('message')!r}")
        new = self.allocs()[n0:]
        if not new or any(c["mode"] != "cdi-only" for c in new):
            r.append(f"want the cdi-only Allocate(s) for this pod, got {new}")
        if not self.delete("cdi"):
            log("WARN: f300-cdi still present 90 s after delete")
        return r

    def case5(self):
        self.stop_plugin()
        log("plugin stopped, socket removed")
        r = []
        if not wait_until(lambda: self.node_res()[1] == "0", 60):
            r.append(f"allocatable not 0 within 60 s of the plugin removal: {self.node_res()}")
        log(f"after removal capacity/allocatable = {self.node_res()} (capacity stays until grace)")
        self.create(pod("late", "exec /bin/busybox sleep 3600"))
        t0 = time.monotonic()
        while time.monotonic() - t0 < 45:
            p = self.get("late") or {}
            st = p.get("status", {})
            if st.get("phase") != "Pending" or any(
                    (cs.get("state") or {}).get("running") for cs in st.get("containerStatuses") or []):
                r.append(f"new pod left Pending: {self.brief('late')}")
                break
            time.sleep(3)
        log(f"report: late pod {self.brief('late')}")
        log(f"report: main still Running = {f294.container_status(self.get('main'))[0]}")
        return r

    def case5b(self, wait):
        ok = wait_until(lambda: self.node_res()[0] in (None, "0"), wait, step=10)
        return [] if ok else [f"capacity still {self.node_res()[0]} {wait} s after the removal"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--cni-bin-dir", required=True)
    ap.add_argument("--plugin-python", required=True)
    ap.add_argument("--busybox", default="/bin/busybox")
    ap.add_argument("--server-arg", action="append", default=[])
    ap.add_argument("--grace-wait", type=int, default=0)
    a = ap.parse_args()
    # This venue owns the plugin directory. Never run alongside another kubelet or plugin.
    if os.path.lexists(DP_DIR) and (os.path.islink(DP_DIR) or not os.path.isdir(DP_DIR)
                                   or os.listdir(DP_DIR)):
        print(f"F300_RESULT SETUP_ERROR need an empty device-plugin directory: {DP_DIR}")
        return 2
    log("grpc-go-compatible registration via grpcio with localhost authority")
    log(f"uid={os.geteuid()} cgroup_v2={os.path.isfile('/sys/fs/cgroup/cgroup.controllers')}")
    os.makedirs(a.work, mode=0o700, exist_ok=True)
    args = argparse.Namespace(new=a.bin, old=a.bin, work=a.work, mode="selfexe",
                              cni_bin_dir=a.cni_bin_dir, kubectl="/bin/true")
    v = f294.Venue(args)
    t = E2E(v, a)
    reg = None
    loops = []
    linked = False
    res = {}
    report = None
    try:
        f294.setup_cgroup()
        v.cni_conf = f294.write_cni(v.work)
        img = os.path.join(v.work, "image")
        f294.sh([sys.executable, "-I", f294.OCI, "build", "--busybox", a.busybox, "--out", img])
        reg = subprocess.Popen([sys.executable, "-I", f294.OCI, "serve", "--dir", img, "--port",
                                str(f294.REG_PORT)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        dev_a = loop_dev(v.work, "a", MARK_A)
        loops.append(dev_a[0])
        dev_b = loop_dev(v.work, "b", MARK_B)
        loops.append(dev_b[0])
        os.makedirs(os.path.dirname(BY_PATH), exist_ok=True)
        os.symlink(os.path.relpath(dev_a[0], os.path.dirname(BY_PATH)), BY_PATH)
        linked = True
        log(f"A={dev_a} B={dev_b} by-path {BY_PATH} -> {os.readlink(BY_PATH)}")
        t.start_plugin(dev_a[0])
        v.install("new")
        err = v.start_server("new", extra=a.server_arg or ())
        if err:
            raise f294.SetupError(err)
        res["1"] = t.case1()
        if res["1"]:
            print("\n".join(t.diag()), flush=True)
        else:
            res["2"], res["3"] = t.case2_3(dev_a, dev_b)
            if res["2"]:
                print("\n".join(t.diag()), flush=True)
            res["4"] = t.case4()
            res["6"] = t.case6()
            res["7"] = t.case7()
            res["5"] = t.case5()
            if any(res[c] for c in ("4", "6", "7", "5")):
                print("\n".join(t.diag()), flush=True)
            if a.grace_wait > 0:
                report = t.case5b(a.grace_wait)
    except (f294.SetupError, subprocess.CalledProcessError, OSError) as e:
        print(f"F300_RESULT SETUP_ERROR {e}")
        print("\n".join(v.tail(v.server_log or "", 40)))
        print("\n".join(t.diag()))
        return 2
    finally:
        t.stop_plugin()
        f294.cleanup(v)
        if reg:
            reg.kill()
            reg.wait()
        if linked and os.path.islink(BY_PATH):
            os.unlink(BY_PATH)
        for dev in loops:
            subprocess.run(["losetup", "-d", dev], check=False)
    for c in CASES:
        r = res.get(c, ["not reached"])
        print(f"F300 CASE {c} {NAMES[c]} {'PASS' if not r else 'FAIL'}"
              + "".join(f"\n    {x}" for x in r))
    if report is not None:
        print(f"F300 CASE 5b grace (report) {'PASS' if not report else 'FAIL'}"
              + "".join(f"\n    {x}" for x in report))
    ok = all(not res.get(c, ["not reached"]) for c in CASES)
    print(f"F300_RESULT {'PASS' if ok else 'FAIL'} "
          + " ".join(f"{c}={'ok' if not res.get(c, ['x']) else 'FAIL'}" for c in CASES))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
