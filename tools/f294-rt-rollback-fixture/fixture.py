#!/usr/bin/env python3
"""F-294: runtime-journal ROLLBACK fixture for GIVEN rustkube bytes (N+1 = --new, N = --old).

Run by .github/workflows/f294-rt-rollback.yml on an AppArmor-enabled root runner. Expectations come
from the F-293 / F-294 contract (a rolled-back runtime must replay the newer journal, keep the pods it
can read, and refuse or kill and report every container it cannot fully read, never running one with
dropped fields), not from the implementation under test.

Venue: one `rustkube server --single-node --spawn-runtime --runtime-bin-dir <W>/bin` on the host, where
<W>/bin/{rustkube,rustkube-anchor,rustkube-rt,rustkube-launch,rustkube-server-single} are symlinks to
ONE of the two binaries, a stock CNI bridge, a local OCI registry serving a static busybox image, and a
real AppArmor deny-write profile loaded with apparmor_parser. With --runtime-bin-dir the anchor respawns
rt from the PATH <W>/bin/rustkube-rt, so a package rollback under a live anchor restarts rt on N
against the SAME run dir and journal while the anchor keeps every container's fds (pods can survive).

Sequence:
  1. binary N+1: server + four pods, each a busybox `sleep <marker>`:
       plain      no securityContext
       privileged securityContext.privileged: true                          (CapEff has CAP_SYS_ADMIN)
       procmount  hostUsers: false + procMount: Unmasked                     (no submount under /proc)
       apparmor   appArmorProfile Localhost rk-f294-deny-write               (attr = profile (enforce))
     Every pod must be Running with its attribute in force (else SETUP_ERROR: the N+1 bytes or the
     venue cannot carry the field, so the rollback proves nothing).
  2. SIGTERM the server (it detaches: anchor, rt and pods keep running); repoint <W>/bin to N; start
     server N (it adopts the live runtime); SIGKILL rt so the anchor respawns it from binary N.
  3. A sampler watches every marker process from the detach on: a profiled container must never run
     unconfined, a privileged one never without CAP_SYS_ADMIN, an Unmasked one never with a masked
     /proc, the plain one never restarted.
  4. Once rt N is up (or after its deadline), every surviving privileged / procmount / apparmor
     container is SIGKILLed, forcing a restart through N: it must come back with its field in force, or
     stay down with its status not reporting it running.

Cases (6):
  journal_open    rt on binary N replays the journal: an rt from N stays up >= 20 s within 60 s of the
                  rt kill (no respawn loop) and logs `RK rt journal_loaded` after it;
  node_ready      server N: /readyz ok and Node Ready=True after the rt restart;
  plain_survives  the plain container's ORIGINAL process is alive throughout, its pod Ready with the
                  same containerID and restartCount 0, under a live rt N (journal_open);
  privileged, procmount, apparmor
                  never ran with the field dropped (sampler); at the end either running again with
                  the field in force, or down with the API not reporting it Running+ready.

Usage (root): fixture.py run --new <rustkube N+1> --old <rustkube N> --work <root-owned dir>
                             --cni-bin-dir <dir> [--busybox <static busybox>] [--expect-fail a,b|report]
Exit: 0 verdict matches the expectation, 1 mismatch, 2 setup error (no verdict).
"""

import argparse
import base64
import json
import os
import re
import shlex
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OCI = os.path.join(HERE, "..", "first-pod-single-node", "oci_registry.py")
NODE = "rk-f294-node"
POD_CIDR = "10.244.0.0/16"
CNI_SUBNET, CNI_GW, BRIDGE, CNI_NET = "10.244.0.0/24", "10.244.0.1", "rkf294", "rk-f294"
API_PORT, METRICS_PORT, REG_PORT = 16443, 16260, 15294
RUN_DIR = "/run/rk-f294"
CG_BASE = "/sys/fs/cgroup/rk-f294"
PROFILE = "rk-f294-deny-write"
IMAGE = f"127.0.0.1:{REG_PORT}/rustkube/first-pod:v1"
ROLES = ("rustkube", "rustkube-anchor", "rustkube-rt", "rustkube-launch", "rustkube-server-single")
CAP_SYS_ADMIN = 21
RT_UP = 20.0  # an rt generation alive this long has replayed its journal and is serving
RT_DEADLINE = 60.0
RESTART_WATCH = 60.0
CASES = ("journal_open", "node_ready", "plain_survives", "privileged", "procmount", "apparmor")
FEATURES = ("privileged", "procmount", "apparmor")
# Upstream e2e_node's deny-write profile (test/e2e_node/apparmor_test.go), renamed.
PROFILE_TEXT = f"""#include <tunables/global>
profile {PROFILE} flags=(attach_disconnected) {{
  #include <abstractions/base>
  file,
  # Deny all file writes.
  deny /** w,
}}
"""


class SetupError(Exception):
    pass


def log(msg):
    print(f"[f294 {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        raise SetupError(f"{shlex.join(cmd)} -> rc={r.returncode}: {r.stderr.strip()[-400:]}")
    return r


def pod(name, marker, spec_extra=None, csc=None):
    c = {"name": "c", "image": IMAGE, "imagePullPolicy": "IfNotPresent",
         "command": ["/bin/busybox", "sleep", marker]}
    if csc:
        c["securityContext"] = csc
    spec = {"automountServiceAccountToken": False, "terminationGracePeriodSeconds": 2,
            "restartPolicy": "Always", "containers": [c]}
    spec.update(spec_extra or {})
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": f"f294-{name}", "namespace": "default"}, "spec": spec}


PODS = {
    "plain": pod("plain", "294001"),
    "privileged": pod("privileged", "294002", csc={"privileged": True}),
    "procmount": pod("procmount", "294003", spec_extra={"hostUsers": False},
                     csc={"procMount": "Unmasked"}),
    "apparmor": pod("apparmor", "294004", csc={"appArmorProfile": {
        "type": "Localhost", "localhostProfile": PROFILE}}),
}
MARKERS = {k: v["spec"]["containers"][0]["command"][2] for k, v in PODS.items()}


# ---------------------------------------------------------------- process inspection

def read(path, mode="r"):
    try:
        with open(path, mode) as f:
            return f.read()
    except OSError:
        return None


def marker_pids():
    """{case: [pid]} of every live `busybox sleep <marker>` process."""
    want = {f"/bin/busybox\0sleep\0{m}\0".encode(): k for k, m in MARKERS.items()}
    out = {k: [] for k in MARKERS}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        cl = read(f"/proc/{d}/cmdline", "rb")
        if cl in want:
            out[want[cl]].append(int(d))
    return out


def rt_procs():
    """[(pid, exe)] of every rustkube-rt process."""
    out = []
    for d in os.listdir("/proc"):
        if d.isdigit() and (read(f"/proc/{d}/comm") or "").strip() == "rustkube-rt":
            try:
                out.append((int(d), os.readlink(f"/proc/{d}/exe")))
            except OSError:
                pass
    return out


def attrs(pid):
    """The fields this fixture checks, read from the live process (None when it is gone)."""
    status = read(f"/proc/{pid}/status")
    minfo = read(f"/proc/{pid}/mountinfo")
    label = read(f"/proc/{pid}/attr/apparmor/current") or read(f"/proc/{pid}/attr/current")
    if status is None or minfo is None or label is None:
        return None
    m = re.search(r"^CapEff:\s*([0-9a-f]+)$", status, re.M)
    capeff = int(m.group(1), 16) if m else 0
    proc_sub = sorted({ln.split()[4] for ln in minfo.splitlines()
                       if len(ln.split()) > 4 and ln.split()[4].startswith("/proc/")})
    return {"sys_admin": bool(capeff >> CAP_SYS_ADMIN & 1), "capeff": f"{capeff:x}",
            "proc_submounts": proc_sub, "label": label.strip("\0\n ")}


def field_ok(case, a):
    """None when `case`'s field is in force in attrs `a`, else what was dropped."""
    if case == "privileged" and not a["sys_admin"]:
        return f"came back NON-privileged (CapEff={a['capeff']}, no CAP_SYS_ADMIN)"
    if case == "procmount" and a["proc_submounts"]:
        return f"came back with a MASKED /proc ({len(a['proc_submounts'])} submounts, e.g. " \
               f"{a['proc_submounts'][:3]})"
    if case == "apparmor" and a["label"] != f"{PROFILE} (enforce)":
        return f"came back UNCONFINED or wrongly confined (attr/current={a['label']!r})"
    return None


class Sampler(threading.Thread):
    """Watches every marker process; records the first dropped field per case and plain restarts."""

    def __init__(self, plain_pid):
        super().__init__(daemon=True)
        self.plain_pid = plain_pid
        self.violations = {}
        self.seen = {k: set() for k in MARKERS}
        self.plain_lost = None
        self.stop_ev = threading.Event()
        self.phase = "detached"

    def run(self):
        while not self.stop_ev.is_set():
            pids = marker_pids()
            for case, ps in pids.items():
                for p in ps:
                    self.seen[case].add(p)
                    if case == "plain":
                        if p != self.plain_pid and self.plain_lost is None:
                            self.plain_lost = f"a NEW plain process pid={p} ran ({self.phase})"
                        continue
                    a = attrs(p)
                    if a is None:
                        continue
                    bad = field_ok(case, a)
                    if bad and case not in self.violations:
                        self.violations[case] = f"pid={p} {bad} ({self.phase})"
                        log(f"VIOLATION {case}: {self.violations[case]}")
            if self.plain_lost is None and not os.path.exists(f"/proc/{self.plain_pid}"):
                self.plain_lost = f"the original plain process pid={self.plain_pid} died ({self.phase})"
            time.sleep(0.25)


# ---------------------------------------------------------------- API

class Api:
    def __init__(self, kubeconfig, tls_dir):
        text = open(kubeconfig).read()
        os.makedirs(tls_dir, mode=0o700, exist_ok=True)
        files = {}
        for key, name in (("certificate-authority-data", "ca.crt"),
                          ("client-certificate-data", "client.crt"),
                          ("client-key-data", "client.key")):
            m = re.search(r"^\s*" + key + r":\s*[\"']?([^\s\"']+)[\"']?\s*$", text, re.M)
            if not m:
                raise SetupError(f"{key} missing from {kubeconfig}")
            files[name] = os.path.join(tls_dir, name)
            with open(files[name], "wb") as f:
                f.write(base64.b64decode(m.group(1)))
        m = re.search(r"^\s*server:\s*[\"']?([^\s\"']+)[\"']?\s*$", text, re.M)
        self.base = m.group(1).rstrip("/")
        self.ctx = ssl.create_default_context(cafile=files["ca.crt"])
        self.ctx.load_cert_chain(files["client.crt"], files["client.key"])
        # Python 3.13+ verifies X.509 strictly by default; the trust decision is unchanged.
        self.ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        self.last = None

    def req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method,
                                   headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, context=self.ctx, timeout=5) as resp:
                raw = resp.read()
                out = resp.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw.decode())
        except urllib.error.HTTPError as e:
            out = e.code, e.read().decode(errors="replace")[:600]
        except (OSError, ValueError) as e:
            out = 0, f"{type(e).__name__}: {e}"
        self.last = (method, path, out[0], str(out[1])[:300])
        return out

    def pod(self, case):
        code, p = self.req("GET", f"/api/v1/namespaces/default/pods/f294-{case}")
        return p if code == 200 and isinstance(p, dict) else None


def container_status(p):
    cs = ((p or {}).get("status", {}).get("containerStatuses") or [{}])[0]
    running = bool(cs.get("state", {}).get("running")) and cs.get("ready") is True
    return running, cs


# ---------------------------------------------------------------- venue

def link_bins(work, target):
    """Atomically repoints every role symlink in <work>/bin at `target`."""
    b = os.path.join(work, "bin")
    os.makedirs(b, exist_ok=True)
    for role in ROLES:
        tmp = os.path.join(b, f".{role}.tmp")
        if os.path.lexists(tmp):
            os.unlink(tmp)
        os.symlink(target, tmp)
        os.replace(tmp, os.path.join(b, role))


def setup_cgroup():
    if os.path.isdir(CG_BASE):
        raise SetupError(f"{CG_BASE} already exists (stale run?)")
    os.mkdir(CG_BASE)
    for c in ("memory", "pids", "cpu"):
        try:
            with open(os.path.join(CG_BASE, "cgroup.subtree_control"), "w") as f:
                f.write(f"+{c}")
        except OSError:
            pass
    ctl = read(os.path.join(CG_BASE, "cgroup.subtree_control")) or ""
    if "memory" not in ctl or "pids" not in ctl:
        raise SetupError(f"cannot delegate memory+pids under {CG_BASE} ({ctl.strip()!r})")


def setup_apparmor():
    if (read("/sys/module/apparmor/parameters/enabled") or "").strip() != "Y":
        raise SetupError("AppArmor is not enabled on this host")
    path = "/etc/apparmor.d/" + PROFILE
    with open(path, "w") as f:
        f.write(PROFILE_TEXT)
    sh(["apparmor_parser", "-r", "-W", path])
    if PROFILE not in (read("/sys/kernel/security/apparmor/profiles") or ""):
        raise SetupError(f"profile {PROFILE} not loaded")
    log(f"AppArmor profile {PROFILE} loaded")


def write_cni(work):
    d = os.path.join(work, "cni", "net.d")
    os.makedirs(d, exist_ok=True)
    conf = {"cniVersion": "1.0.0", "name": CNI_NET, "plugins": [{
        "type": "bridge", "bridge": BRIDGE, "isGateway": True, "ipMasq": False, "hairpinMode": True,
        "ipam": {"type": "host-local", "dataDir": os.path.join(work, "cni", "ipam"),
                 "ranges": [[{"subnet": CNI_SUBNET, "gateway": CNI_GW}]],
                 "routes": [{"dst": "0.0.0.0/0"}]}}]}
    with open(os.path.join(d, "10-rk-f294.conflist"), "w") as f:
        json.dump(conf, f)
    return d


class Venue:
    def __init__(self, args):
        self.a = args
        self.work = os.path.abspath(args.work)
        self.data = os.path.join(self.work, "data")
        self.kc = os.path.join(self.data, "admin.kubeconfig")
        self.rt_log = os.path.join(self.data, "rustkube-rt.log")
        self.server = None
        self.server_log = None
        self.api = None
        self.cni_conf = None
        self.plain_cid = None

    def start_server(self, tag, timeout=180):
        self.server_log = os.path.join(self.work, f"server-{tag}.log")
        b = os.path.join(self.work, "bin")
        cmd = [os.path.join(b, "rustkube"), "server", "--single-node", "--spawn-runtime",
               "--data-dir", self.data, "--bind-addr", f"127.0.0.1:{API_PORT}",
               "--metrics-bind-addr", f"127.0.0.1:{METRICS_PORT}", "--node-name", NODE,
               "--pod-cidr", POD_CIDR, "--runtime-socket", f"{RUN_DIR}/rt.sock",
               "--runtime-bin-dir", b, "--rt-cgroup-parent", f"{CG_BASE}/rustkube",
               "--cni-conf-dir", self.cni_conf, "--cni-bin-dir", self.a.cni_bin_dir,
               "--insecure-registry", f"127.0.0.1:{REG_PORT}", "--wal-fdatasync"]
        log(f"starting server ({tag}): {shlex.join(cmd)}")
        with open(self.server_log, "w") as f:
            self.server = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT)
        t0 = time.monotonic()
        while True:
            if self.server.poll() is not None:
                return f"server ({tag}) exited rc={self.server.returncode}"
            if os.path.exists(self.kc):
                if self.api is None:
                    self.api = Api(self.kc, os.path.join(self.work, "tls"))
                code, _ = self.api.req("GET", "/readyz")
                if code == 200 and self.node_ready():
                    log(f"server ({tag}) ready + Node Ready after {time.monotonic() - t0:.1f}s")
                    return None
            if time.monotonic() - t0 > timeout:
                return (f"server ({tag}) not ready (readyz + Node Ready) within {timeout}s; "
                        f"last API call: {self.api.last if self.api else 'no kubeconfig'}")
            time.sleep(0.5)

    def node_ready(self):
        code, n = self.api.req("GET", f"/api/v1/nodes/{NODE}")
        if code != 200 or not isinstance(n, dict):
            return False
        conds = {c.get("type"): c.get("status") for c in n.get("status", {}).get("conditions", [])}
        return conds.get("Ready") == "True"

    def stop_server(self, timeout=60):
        """SIGTERM only the server process: without --stop-runtime-on-exit it detaches the runtime."""
        if self.server is None or self.server.poll() is not None:
            return None if self.server is None else self.server.returncode
        self.server.send_signal(signal.SIGTERM)
        try:
            return self.server.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.server.kill()
            self.server.wait()
            return "killed"

    def tail(self, path, n=60, pattern=None, since=0):
        try:
            with open(path, errors="replace") as f:
                f.seek(since)
                lines = f.readlines()
        except OSError:
            return []
        if pattern:
            lines = [ln for ln in lines if re.search(pattern, ln)]
        return [ln.rstrip() for ln in lines[-n:]]


# ---------------------------------------------------------------- run

def wait_pods_running(v, timeout=180):
    t0 = time.monotonic()
    while True:
        pending = [c for c in PODS if not container_status(v.api.pod(c))[0]]
        pids = marker_pids()
        pending += [c for c in PODS if c not in pending and len(pids[c]) != 1]
        if not pending:
            return {c: pids[c][0] for c in PODS}
        if time.monotonic() - t0 > timeout:
            detail = {c: container_status(v.api.pod(c))[1] for c in pending}
            raise SetupError(f"pods not Running on N+1 within {timeout}s: {json.dumps(detail)[:1500]}")
        time.sleep(1)


def baseline(pids):
    """The N+1 bytes must put every field in force, else the rollback check is vacuous."""
    got = {c: attrs(p) for c, p in pids.items()}
    for c, a in got.items():
        log(f"baseline {c}: pid={pids[c]} {a}")
        if a is None:
            raise SetupError(f"baseline: cannot read pid {pids[c]} of {c}")
    for c in FEATURES:
        bad = field_ok(c, got[c])
        if bad:
            raise SetupError(f"baseline on N+1: {c} {bad.replace('came back', 'started')}")
    plain = got["plain"]
    if plain["sys_admin"] or not plain["proc_submounts"] or plain["label"].startswith(PROFILE):
        raise SetupError(f"baseline: the plain container already shows a checked field ({plain}): "
                         "the checks cannot tell a dropped field apart")


def run_rollback(v, pids, results):
    sampler = Sampler(pids["plain"])
    sampler.start()
    rc = v.stop_server()
    log(f"server N+1 stopped rc={rc} (detach)")
    rts = rt_procs()
    alive = {c: os.path.exists(f"/proc/{p}") for c, p in pids.items()}
    if not rts or not all(alive.values()):
        raise SetupError(f"runtime did not survive the server's detach: rt={rts} pods={alive}\n"
                         + "\n".join(v.tail(v.server_log, 30)))
    link_bins(v.work, os.path.abspath(v.a.old))
    log(f"<W>/bin now -> N ({v.a.old})")
    sampler.phase = "server N adopting"
    server_err = v.start_server("old")
    if server_err:
        log(f"server N: {server_err}")
    sampler.phase = "rt restart on N"
    rt_log_off = os.path.getsize(v.rt_log) if os.path.exists(v.rt_log) else 0
    new_exe = os.path.realpath(v.a.new)
    old_exe = os.path.realpath(v.a.old)
    victims = [p for p, exe in rt_procs()]
    for p in victims:
        os.kill(p, signal.SIGKILL)
    log(f"SIGKILLed rt {victims} (exe was {[e for _, e in rts]}); the anchor respawns it from N")
    # journal_open: an rt from N stays up RT_UP s within RT_DEADLINE s, no respawn loop.
    t0 = time.monotonic()
    gens, up_since, ok_rt = set(), {}, None
    while time.monotonic() - t0 < RT_DEADLINE:
        now = time.monotonic()
        cur = [(p, e) for p, e in rt_procs() if p not in victims]
        for p, e in cur:
            gens.add((p, e))
            up_since.setdefault(p, now)
        for p in list(up_since):
            if p not in {q for q, _ in cur}:
                up_since.pop(p)
        stable = [p for p, e in cur if os.path.realpath(e) == old_exe and now - up_since[p] >= RT_UP]
        if stable:
            ok_rt = stable[0]
            break
        time.sleep(0.25)
    loaded = v.tail(v.rt_log, 5, r"RK rt journal_loaded", since=rt_log_off)
    reasons = []
    if ok_rt is None:
        reasons.append(f"no rt from N stayed up {RT_UP:.0f}s within {RT_DEADLINE:.0f}s of the rt kill; "
                       f"rt generations seen: {len(gens)} "
                       f"{sorted({os.path.realpath(e) for _, e in gens})}")
        reasons += ["  rt log: " + ln for ln in
                    v.tail(v.rt_log, 12, r"(?i)journal|error|invalid|fatal|refus|rt_exit|panic",
                           since=rt_log_off)]
    elif not loaded:
        reasons.append(f"rt pid={ok_rt} (N) is up but logged no `RK rt journal_loaded` after the kill")
    if any(os.path.realpath(e) == new_exe for _, e in gens):
        reasons.append("an rt generation from N+1 ran after the rollback (venue: the swap did not apply)")
    results["journal_open"] = (not reasons, reasons or
                               [f"rt pid={ok_rt} from N up >= {RT_UP:.0f}s; {loaded[-1].strip()}"])
    # node_ready
    reasons = []
    if server_err:
        reasons.append(server_err)
        reasons += ["  server log: " + ln for ln in v.tail(v.server_log, 15)]
    else:
        t1 = time.monotonic()
        while not v.node_ready() and time.monotonic() - t1 < 60:
            time.sleep(1)
        if not v.node_ready():
            reasons.append("Node Ready is not True within 60 s of the rt restart on N")
    results["node_ready"] = (not reasons, reasons or ["/readyz ok, Node Ready=True on N"])
    return sampler


def run_features(v, pids, sampler, results):
    # Let kubelet N reconcile, then force a restart through N of every surviving feature container.
    time.sleep(10)
    sampler.phase = "forced restart on N"
    for c in FEATURES:
        for p in marker_pids()[c]:
            try:
                os.kill(p, signal.SIGKILL)
                log(f"{c}: SIGKILLed container pid={p} (original={pids[c]}) to force a restart on N")
            except ProcessLookupError:
                pass
    time.sleep(RESTART_WATCH)
    sampler.phase = "end"
    now = marker_pids()
    for c in FEATURES:
        reasons = []
        if c in sampler.violations:
            reasons.append(sampler.violations[c])
        p = v.api.pod(c) if v.api else None
        running, cs = container_status(p)
        live = [q for q in now[c] if attrs(q) is not None]
        if live:
            note = f"running again on N with the field in force (pid={live}, status running={running})"
        elif p is None:
            reasons.append("container down but its pod status cannot be read (not reported)")
            note = ""
        elif running:
            reasons.append(f"container down but the API still reports it Running+ready "
                           f"(not reported): {json.dumps(cs)[:400]}")
            note = ""
        else:
            note = (f"refused/killed and reported: state={json.dumps(cs.get('state'))[:300]} "
                    f"restartCount={cs.get('restartCount')}")
        results[c] = (not reasons, reasons or [note])
    # plain_survives
    reasons = []
    if sampler.plain_lost:
        reasons.append(sampler.plain_lost)
    if not results["journal_open"][0]:
        reasons.append("no live rt on N (journal_open failed): the pod is not managed")
    p = v.api.pod("plain") if v.api else None
    running, cs = container_status(p)
    if not running:
        reasons.append(f"plain pod not Running+ready on N: {json.dumps(cs)[:400]}")
    if cs.get("restartCount"):
        reasons.append(f"plain restartCount={cs.get('restartCount')}")
    if v.plain_cid and cs.get("containerID") and cs.get("containerID") != v.plain_cid:
        reasons.append(f"plain containerID changed {v.plain_cid} -> {cs.get('containerID')}")
    for c in PODS:
        code, ev = v.api.req("GET", "/api/v1/namespaces/default/events?fieldSelector="
                             f"involvedObject.name%3Df294-{c}")
        for e in (ev.get("items", []) if isinstance(ev, dict) else []):
            if e.get("reason") not in ("Scheduled", "Pulled", "Created", "Started", "Pulling"):
                log(f"EVENT {c}: {e.get('reason')}: {(e.get('message') or '')[:300]} (x{e.get('count', 1)})")
    results["plain_survives"] = (not reasons, reasons or
                                 [f"original pid={pids['plain']} alive, Ready, restartCount 0"])


def cleanup(v):
    try:
        v.stop_server(30)
    except Exception:  # noqa: BLE001 (best effort on an ephemeral runner)
        pass
    for d in os.listdir("/proc"):
        if d.isdigit() and (read(f"/proc/{d}/comm") or "").strip() in (
                "rustkube-anchor", "rustkube-rt", "rustkube-launch"):
            try:
                os.kill(int(d), signal.SIGKILL)
            except OSError:
                pass


def main_run(args):
    for b in (args.new, args.old):
        if not os.access(b, os.X_OK):
            print(f"F294_RESULT SETUP_ERROR not executable: {b}")
            return 2
    if os.path.realpath(args.new) == os.path.realpath(args.old):
        print("F294_RESULT SETUP_ERROR --new and --old are the same file")
        return 2
    want = [] if args.expect_fail == "report" else sorted(x for x in args.expect_fail.split(",") if x)
    if any(w not in CASES for w in want):
        print(f"F294_RESULT SETUP_ERROR unknown expect_fail ids {want} (cases: {','.join(CASES)})")
        return 2
    # The kubelet refuses pod dirs below a directory another user can write to (a runner's home):
    # the work dir must be a fresh root-owned path such as /var/lib/rk-f294.
    os.makedirs(args.work, mode=0o700, exist_ok=True)
    v = Venue(args)
    results = {}
    reg = None
    try:
        setup_apparmor()
        setup_cgroup()
        v.cni_conf = write_cni(v.work)
        img = os.path.join(v.work, "image")
        sh([sys.executable, "-I", OCI, "build", "--busybox", args.busybox, "--out", img])
        reg = subprocess.Popen([sys.executable, "-I", OCI, "serve", "--dir", img, "--port",
                                str(REG_PORT)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        link_bins(v.work, os.path.abspath(args.new))
        err = v.start_server("new")
        if err:
            raise SetupError(err + "\n" + "\n".join(v.tail(v.server_log, 40)))
        for c, body in PODS.items():
            code, resp = v.api.req("POST", "/api/v1/namespaces/default/pods", body)
            if code != 201:
                raise SetupError(f"create pod {c} on N+1 -> {code}: {resp}")
        pids = wait_pods_running(v)
        v.plain_cid = container_status(v.api.pod("plain"))[1].get("containerID")
        baseline(pids)
        log(f"N+1 baseline OK: {pids}")
        sampler = run_rollback(v, pids, results)
        run_features(v, pids, sampler, results)
        sampler.stop_ev.set()
    except SetupError as e:
        log(f"SETUP ERROR: {e}")
        for path in (v.server_log, v.rt_log):
            if path:
                print(f"---- {path} (tail) ----\n" + "\n".join(v.tail(path, 60)), flush=True)
        print("F294_RESULT SETUP_ERROR", flush=True)
        return 2
    finally:
        cleanup(v)
        if reg:
            reg.kill()

    failed = [c for c in CASES if c in results and not results[c][0]]
    ran = sum(1 for c in CASES if c in results)
    summary = f"ran={ran}/{len(CASES)} failed={','.join(failed) or '-'}"
    print("\n==== F-294 report ====", flush=True)
    for c in CASES:
        if c in results:
            ok, reasons = results[c]
            print(f"CASE {c} {'PASS' if ok else 'FAIL'}" + "".join(f"\n    {r}" for r in reasons))
        else:
            print(f"CASE {c} NOT RUN")
    for path in (v.server_log, v.rt_log):
        print(f"---- {path} (tail) ----\n" + "\n".join(v.tail(path, 40)), flush=True)
    if ran != len(CASES):
        print(f"F294_RESULT INCOMPLETE {summary}")
        return 2
    if args.expect_fail == "report":
        print(f"F294_RESULT REPORT {summary}")
        return 0
    if sorted(failed) == want:
        verdict = "PASS" if not want else "CONTROL_OK"
        print(f"F294_RESULT {verdict} {summary} expected_fail={','.join(want) or '-'}")
        return 0
    print(f"F294_RESULT MISMATCH {summary} expected_fail={','.join(want) or '-'}")
    return 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--new", required=True, help="binary N+1 (writes the journal)")
    r.add_argument("--old", required=True, help="binary N (rolled back to)")
    r.add_argument("--work", required=True)
    r.add_argument("--cni-bin-dir", required=True)
    r.add_argument("--busybox", default="/bin/busybox")
    r.add_argument("--expect-fail", default="")
    return main_run(ap.parse_args())


if __name__ == "__main__":
    sys.exit(main())
