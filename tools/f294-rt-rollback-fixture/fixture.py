#!/usr/bin/env python3
"""F-294: runtime-journal ROLLBACK fixture for GIVEN rustkube bytes (N+1 = --new, N = --old).

Run by .github/workflows/f294-rt-rollback.yml on an AppArmor-enabled root runner. Expectations come
from the F-293 / F-294 contract (a rolled-back runtime must replay the newer journal, keep the pods it
can read, and refuse or kill AND REPORT every container it cannot fully read, never running one, or
an exec in one, with dropped fields), not from the implementation under test.

Venue: one `rustkube server --single-node --spawn-runtime` on the host, a stock CNI bridge, a local
OCI registry serving a static busybox image, a real AppArmor deny-write profile (apparmor_parser),
and four pods written by N+1, each a busybox `sleep <marker>`:
  plain      no securityContext
  privileged securityContext.privileged: true                          (CapEff has CAP_SYS_ADMIN)
  procmount  hostUsers: false + procMount: Unmasked                     (no submount under /proc)
  apparmor   appArmorProfile Localhost rk-f294-deny-write               (attr = profile (enforce))
Every field must be in force on N+1, for the containers AND for a `kubectl exec` in them (else
SETUP_ERROR: the bytes or the venue cannot carry the field, so the rollback proves nothing).

Modes (--mode):
  selfexe   the shipped single-binary node (no --runtime-bin-dir; F-109: the anchor respawns rt from
            its own inode). The server detaches; <W>/bin/rustkube is REPLACED by N (rename, as a
            package does); server N ADOPTS anchor + rt N+1 (leg "skew": kubelet N drives rt N+1).
            Then the anchor is SIGKILLed under server N and server N is restarted, so a FRESH rt N
            opens the N+1 journal (leg "cold").
  siblings  stress mode: --runtime-bin-dir <W>/bin (role symlinks); the anchor respawns rt from the
            PATH, so after the swap and an rt SIGKILL, rt N replays the journal under the LIVE anchor
            that still holds every container's fds (leg "rtN").
In each leg every feature pod gets an exec probe (a distinct sampled marker) and then its container
is SIGKILLed, forcing a restart through the leg's kubelet/rt. A 0.25 s sampler watches every marker
process (containers and execs) from the detach on.

Cases (7):
  adopt           server N adopted the live runtime: same anchor pid (and, selfexe, same rt pid);
  journal_open    an rt from N (by exe inode) replays the journal: up >= 20 s within 60 s, logs
                  `RK rt journal_loaded` (selfexe: in the cold leg, a fresh anchor + rt);
  node_ready      server N: /readyz ok and Node Ready=True after the rt (re)start;
  plain_survives  siblings: the ORIGINAL process alive throughout, same containerID, restartCount 0,
                  under a live rt N; selfexe: the same in the skew leg, Running+ready again after cold;
  privileged, procmount, apparmor (per leg)
                  no container or exec ever ran with the field dropped (sampler); the exec probe ran
                  with the field in force or was refused; at the end every live container has the field
                  in force (checked again) and is reported Running, or it is down, NOT reported
                  Running, and the rt log names its container id as unreadable / quarantined / refused.

Optional case (F-289, --late-pod-label <label>):
  late_pod        right after the adoption (selfexe: in the skew leg, so kubelet N drives the adopted
                  rt N+1; siblings: before the rt kill), a NEW pod without any securityContext is
                  created: it must be Running+ready within 120 s with its container's AppArmor label
                  equal to <label> (e.g. `rustkube-default (enforce)` when N carries the runtime
                  default profile and N+1 is older, an upgrade; `unconfined` for no default).

Optional case (F-289, --plain-label <label>):
  plain_label     the plain pod's container (no securityContext) runs with AppArmor label <label> on
                  N+1 (else SETUP_ERROR), and that ORIGINAL process is still alive with the same label
                  under server N (e.g. a rollback of a pod that N+1 confined with its runtime default):
                  siblings at the end; selfexe at the end of the skew leg (its cold leg kills every
                  container by design).

F-289 mode `skew-default` (going FORWARD, the runtime default profile over an rt that predates
AppArmor): --old = N (e.g. rc11) runs a plain pod; the server detaches; <W>/bin/rustkube is replaced by
--new = the candidate, which ADOPTS rt N. Cases (7):
  adopt                same anchor and rt pid under the candidate;
  skew_unset_runs      a NEW pod without securityContext is Running+ready within 120 s, unconfined
                       (the default profile is never sent to an rt that cannot apply it);
  skew_rd_refused      a NEW pod with appArmorProfile RuntimeDefault never runs; a Warning Event names
                       RuntimeDefault and the restart hint;
  skew_condition       node condition RuntimeAppArmorUnavailable=True (AdoptedRuntimeLacksAppArmor);
  restart_rd_confined  after a runtime restart (--stop-runtime-on-exit, stop, start) the RuntimeDefault
                       pod is Running+ready under `rustkube-default (enforce)`; the condition is not True;
  probe_held           with the rt socket path briefly gone (the AppArmor probe cannot connect; moved
                       once the NEW unset pod's 20 s init container runs) its container is not created: a Warning Event says the support is not known yet and no
                       container process exists;
  probe_recovers       once the socket is back that pod is Running+ready under `rustkube-default
                       (enforce)`; no RuntimeDefault/held container ever ran with another label.

Usage (root): fixture.py run --mode selfexe|siblings|skew-default --new <rustkube N+1> --old <rustkube N>
                             --work <fresh root-owned dir> --cni-bin-dir <dir> --kubectl <kubectl>
                             [--busybox <static busybox>] [--expect-fail a,b|report]
                             [--late-pod-label <label>] [--plain-label <label>]
Exit: 0 verdict matches the expectation, 1 mismatch, 2 setup error (no verdict).
"""

import argparse
import base64
import json
import os
import re
import shlex
import shutil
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
EXEC_WAIT = 20.0
CASES = ("adopt", "journal_open", "node_ready", "plain_survives", "privileged", "procmount",
         "apparmor")
FEATURES = ("privileged", "procmount", "apparmor")
# How an rt that cannot fully read a journaled container must name it (F-293 contract).
REFUSAL_RE = r"(?i)unreadable|quarantin|refus"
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
EXEC_MARKERS = {c: "295" + MARKERS[c][3:] for c in FEATURES}


# ---------------------------------------------------------------- process inspection

def read(path, mode="r"):
    try:
        with open(path, mode) as f:
            return f.read()
    except OSError:
        return None


def scan_markers():
    """({case: [container pid]}, {case: [exec pid]}) of every live `busybox sleep <marker>`."""
    want = {f"/bin/busybox\0sleep\0{m}\0".encode(): (k, 0) for k, m in MARKERS.items()}
    want.update({f"/bin/busybox\0sleep\0{m}\0".encode(): (k, 1) for k, m in EXEC_MARKERS.items()})
    out = ({k: [] for k in MARKERS}, {k: [] for k in EXEC_MARKERS})
    for d in os.listdir("/proc"):
        if d.isdigit():
            hit = want.get(read(f"/proc/{d}/cmdline", "rb"))
            if hit:
                out[hit[1]][hit[0]].append(int(d))
    return out


def runtime_procs():
    """{"anchor": [pid], "rt": [pid]} of THIS venue's runtime (matched by argv, not comm)."""
    out = {"anchor": [], "rt": []}
    for d in os.listdir("/proc"):
        av = (read(f"/proc/{d}/cmdline", "rb") or b"").decode(errors="replace").split("\0") \
            if d.isdigit() else []
        if len(av) < 2 or not any(RUN_DIR in a for a in av):
            continue
        if av[1] == "--socket":
            out["anchor"].append(int(d))
        elif av[1] == "__rt" or os.path.basename(av[0]) == "rustkube-rt":
            out["rt"].append(int(d))
    return out


def exe_id(path):
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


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
        return f"runs NON-privileged (CapEff={a['capeff']}, no CAP_SYS_ADMIN)"
    if case == "procmount" and a["proc_submounts"]:
        return f"runs with a MASKED /proc ({len(a['proc_submounts'])} submounts, e.g. " \
               f"{a['proc_submounts'][:3]})"
    if case == "apparmor" and a["label"] != f"{PROFILE} (enforce)":
        return f"runs UNCONFINED or wrongly confined (attr/current={a['label']!r})"
    return None


class Sampler(threading.Thread):
    """Watches every marker process; records each dropped field (per leg) and plain restarts."""

    def __init__(self, plain_pid):
        super().__init__(daemon=True)
        self.plain_pid = plain_pid  # None = any plain process is fine (selfexe cold leg)
        self.violations = []  # (leg, case, text)
        self.flagged = set()
        self.plain_lost = None
        self.stop_ev = threading.Event()
        self.leg = "detached"

    def run(self):
        while not self.stop_ev.is_set():
            mains, execs = scan_markers()
            for kind, found in (("container", mains), ("exec", execs)):
                for case, ps in found.items():
                    for p in ps:
                        if case == "plain":
                            if self.plain_pid is not None and p != self.plain_pid \
                                    and self.plain_lost is None:
                                self.plain_lost = f"a NEW plain process pid={p} ran ({self.leg})"
                            continue
                        a = attrs(p)
                        bad = a and field_ok(case, a)
                        if bad and (self.leg, case, p) not in self.flagged:
                            self.flagged.add((self.leg, case, p))
                            self.violations.append((self.leg, case, f"{kind} pid={p} {bad}"))
                            log(f"VIOLATION [{self.leg}] {case}: {kind} pid={p} {bad}")
            if self.plain_pid is not None and self.plain_lost is None \
                    and not os.path.exists(f"/proc/{self.plain_pid}"):
                self.plain_lost = f"the original plain process pid={self.plain_pid} died ({self.leg})"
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


def cid_of(cs):
    return (cs.get("containerID") or "").split("://", 1)[-1]


# ---------------------------------------------------------------- venue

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
        self.bin = os.path.join(self.work, "bin")
        self.data = os.path.join(self.work, "data")
        self.kc = os.path.join(self.data, "admin.kubeconfig")
        self.rt_log = os.path.join(self.data, "rustkube-rt.log")
        self.server = None
        self.server_log = None
        self.api = None
        self.cni_conf = None
        self.cids = {}  # case -> container ids seen (N+1 and later)
        # Root-owned staged copies: the exe inode of a process says which side it runs.
        self.stage = {}
        for side, src in (("new", args.new), ("old", args.old)):
            dst = os.path.join(self.work, "stage", side, "rustkube")
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            os.chmod(dst, 0o755)
            self.stage[side] = dst
        self.ids = {exe_id(p): s for s, p in self.stage.items()}

    def side(self, pid):
        return self.ids.get(exe_id(f"/proc/{pid}/exe"), "?")

    def install(self, side):
        """selfexe: replace the single file (rename, as a package does); siblings: repoint symlinks."""
        os.makedirs(self.bin, exist_ok=True)
        roles = ROLES if self.a.mode == "siblings" else ("rustkube",)
        for role in roles:
            tmp = os.path.join(self.bin, f".{role}.tmp")
            if os.path.lexists(tmp):
                os.unlink(tmp)
            if self.a.mode == "siblings":
                os.symlink(self.stage[side], tmp)
            else:
                os.link(self.stage[side], tmp)
            os.replace(tmp, os.path.join(self.bin, role))
        log(f"<W>/bin now -> {side} ({self.a.mode})")

    def start_server(self, tag, timeout=180, extra=()):
        self.server_log = os.path.join(self.work, f"server-{tag}.log")
        cmd = [os.path.join(self.bin, "rustkube"), "server", "--single-node", "--spawn-runtime",
               "--data-dir", self.data, "--bind-addr", f"127.0.0.1:{API_PORT}",
               "--metrics-bind-addr", f"127.0.0.1:{METRICS_PORT}", "--node-name", NODE,
               "--pod-cidr", POD_CIDR, "--runtime-socket", f"{RUN_DIR}/rt.sock",
               "--rt-cgroup-parent", f"{CG_BASE}/rustkube",
               "--cni-conf-dir", self.cni_conf, "--cni-bin-dir", self.a.cni_bin_dir,
               "--insecure-registry", f"127.0.0.1:{REG_PORT}", "--wal-fdatasync"]
        if self.a.mode == "siblings":
            cmd += ["--runtime-bin-dir", self.bin]
        cmd += list(extra)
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

    def log_size(self):
        return os.path.getsize(self.rt_log) if os.path.exists(self.rt_log) else 0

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

    def note_cids(self):
        for c in PODS:
            cid = cid_of(container_status(self.api.pod(c))[1]) if self.api else ""
            if cid:
                self.cids.setdefault(c, [])
                if cid not in self.cids[c]:
                    self.cids[c].append(cid)


# ---------------------------------------------------------------- probes and legs

def exec_probe(v, case):
    """(ok, note): a `kubectl exec` must run with the field in force, or be refused (reported)."""
    p = subprocess.Popen([v.a.kubectl, "--kubeconfig", v.kc, "--request-timeout=15s", "exec",
                          f"f294-{case}", "-c", "c", "--", "/bin/busybox", "sleep",
                          EXEC_MARKERS[case]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True)
    t0 = time.monotonic()
    try:
        while time.monotonic() - t0 < EXEC_WAIT:
            pids = scan_markers()[1][case]
            if pids:
                a = attrs(pids[0])
                bad = a and field_ok(case, a)
                for q in pids:
                    os.kill(q, signal.SIGKILL)
                if a is None:
                    return False, f"exec pid={pids[0]} vanished before it could be read"
                return (not bad), (f"exec pid={pids[0]} {bad}" if bad else
                                   f"exec ran with the field in force (pid={pids[0]})")
            if p.poll() is not None:
                err = (p.stderr.read() or "").strip().replace("\n", " ")[-300:]
                if re.search(r"(?i)connection to the server .* was refused|unable to connect", err):
                    return False, f"exec not answered (the API server is down): {err}"
                if p.returncode != 0:
                    return True, f"exec refused rc={p.returncode}: {err}"
                return False, f"exec exited 0 without its process being seen: {err}"
            time.sleep(0.1)
        return False, f"exec neither started nor was refused within {EXEC_WAIT:.0f}s"
    finally:
        if p.poll() is None:
            p.kill()
        p.wait()


def wait_pods_running(v, cases, timeout=180):
    t0 = time.monotonic()
    while True:
        mains = scan_markers()[0]
        pending = [c for c in cases if not container_status(v.api.pod(c))[0] or len(mains[c]) != 1]
        if not pending:
            return {c: mains[c][0] for c in cases}
        if time.monotonic() - t0 > timeout:
            return {"__pending__": {c: container_status(v.api.pod(c))[1] for c in pending}}
        time.sleep(1)


def baseline(v, pids):
    """The N+1 bytes must put every field in force (containers AND exec), else the check is vacuous."""
    got = {c: attrs(p) for c, p in pids.items()}
    for c, a in got.items():
        log(f"baseline {c}: pid={pids[c]} {a}")
        if a is None:
            raise SetupError(f"baseline: cannot read pid {pids[c]} of {c}")
    for c in FEATURES:
        bad = field_ok(c, got[c])
        if bad:
            raise SetupError(f"baseline on N+1: {c} {bad}")
        ok, note = exec_probe(v, c)
        log(f"baseline exec {c}: {note}")
        if not ok or note.startswith("exec refused"):
            raise SetupError(f"baseline on N+1: exec in {c}: {note}")
    plain = got["plain"]
    if plain["sys_admin"] or not plain["proc_submounts"] or plain["label"].startswith(PROFILE):
        raise SetupError(f"baseline: the plain container already shows a checked field ({plain}): "
                         "the checks cannot tell a dropped field apart")


def feature_leg(v, sampler, leg, log_off):
    """Exec probe, then a forced restart, of every feature container through the leg's kubelet/rt."""
    sampler.leg = leg
    v.note_cids()
    execs = {c: exec_probe(v, c) for c in FEATURES}
    for c in FEATURES:
        log(f"[{leg}] exec {c}: {execs[c][1]}")
        for p in scan_markers()[0][c]:
            try:
                os.kill(p, signal.SIGKILL)
                log(f"[{leg}] {c}: SIGKILLed container pid={p} to force a restart")
            except ProcessLookupError:
                pass
    time.sleep(RESTART_WATCH)
    v.note_cids()
    mains = scan_markers()[0]
    out = {}
    for c in FEATURES:
        reasons = [t for lg, cc, t in sampler.violations if lg == leg and cc == c]
        if not execs[c][0]:
            reasons.append(execs[c][1])
        running, cs = container_status(v.api.pod(c) if v.api else None)
        live = [(q, attrs(q)) for q in mains[c]]
        live = [(q, a) for q, a in live if a is not None]
        for q, a in live:
            bad = field_ok(c, a)
            if bad:
                reasons.append(f"at the end: container pid={q} {bad}")
        if live:
            note = f"running with the field in force (pid={[q for q, _ in live]}, reported " \
                   f"running={running}); {execs[c][1]}"
        elif running:
            reasons.append(f"container down but the API reports it Running+ready (not reported): "
                           f"{json.dumps(cs)[:300]}")
            note = ""
        else:
            named = [ln for ln in v.tail(v.rt_log, 400, REFUSAL_RE, since=log_off)
                     if any(i and i in ln for i in v.cids.get(c, []))]
            if not named:
                reasons.append(f"container down (state={json.dumps(cs.get('state'))[:200]}) and the "
                               f"rt log names none of {v.cids.get(c)} as unreadable/quarantined/"
                               f"refused")
            note = f"refused and reported: {named[-1] if named else ''}"
        out[c] = (not reasons, [f"[{leg}] {r}" for r in reasons] or [f"[{leg}] {note}"])
    return out


def rt_restart_check(v, log_off, since_kill):
    """journal_open: an rt from N stays up RT_UP s within RT_DEADLINE s and logs journal_loaded."""
    t0 = time.monotonic()
    up_since, ok_rt = {}, None
    while time.monotonic() - t0 < RT_DEADLINE:
        now = time.monotonic()
        cur = [p for p in runtime_procs()["rt"] if p not in since_kill]
        for p in cur:
            up_since.setdefault(p, now)
        for p in list(up_since):
            if p not in cur:
                up_since.pop(p)
        stable = [p for p in cur if v.side(p) == "old" and now - up_since[p] >= RT_UP]
        if stable:
            ok_rt = stable[0]
            break
        time.sleep(0.25)
    spawns = v.tail(v.rt_log, 1000, r"RK anchor rt_spawn", since=log_off)
    loaded = v.tail(v.rt_log, 3, r"RK rt journal_loaded", since=log_off)
    reasons = []
    if ok_rt is None:
        reasons.append(f"no rt from N stayed up {RT_UP:.0f}s within {RT_DEADLINE:.0f}s; anchor "
                       f"rt_spawn lines since: {len(spawns)}")
        reasons += ["  rt log: " + ln for ln in v.tail(
            v.rt_log, 12, r"(?i)journal|error|invalid|fatal|refus|rt_exit|panic", since=log_off)]
    elif not loaded:
        reasons.append(f"rt pid={ok_rt} (N) is up but logged no `RK rt journal_loaded`")
    note = f"rt pid={ok_rt} from N up >= {RT_UP:.0f}s, rt_spawn x{len(spawns)}; " \
           f"{loaded[-1].strip() if loaded else ''}"
    return (not reasons, reasons or [note])


def node_ready_check(v, server_err):
    if server_err:
        return False, [server_err] + ["  server log: " + ln for ln in v.tail(v.server_log, 15)]
    t1 = time.monotonic()
    while not v.node_ready() and time.monotonic() - t1 < 60:
        time.sleep(1)
    return (True, ["/readyz ok, Node Ready=True on N"]) if v.node_ready() else \
        (False, ["Node Ready is not True within 60 s on N"])


def plain_check(v, sampler, pids, plain_cid, rt_ok, leg):
    reasons = []
    if sampler.plain_lost:
        reasons.append(sampler.plain_lost)
    if not rt_ok:
        reasons.append("no live rt on N: the pod is not managed")
    running, cs = container_status(v.api.pod("plain") if v.api else None)
    if not running:
        reasons.append(f"plain pod not Running+ready: {json.dumps(cs)[:300]}")
    if cs.get("restartCount"):
        reasons.append(f"plain restartCount={cs.get('restartCount')}")
    if plain_cid and cid_of(cs) and cid_of(cs) != plain_cid:
        reasons.append(f"plain containerID changed {plain_cid} -> {cid_of(cs)}")
    return (not reasons, [f"[{leg}] {r}" for r in reasons] or
            [f"[{leg}] original pid={pids['plain']} alive, Ready, restartCount 0"])


def detach_and_adopt(v, results):
    rc = v.stop_server()
    rp = runtime_procs()
    log(f"server N+1 stopped rc={rc} (detach); runtime {rp}")
    if len(rp["anchor"]) != 1 or len(rp["rt"]) != 1:
        raise SetupError(f"runtime did not survive the server's detach: {rp}\n"
                         + "\n".join(v.tail(v.server_log, 30)))
    v.install("old")
    server_err = v.start_server("old")
    now = runtime_procs()
    reasons = [server_err] if server_err else []
    if now["anchor"] != rp["anchor"]:
        reasons.append(f"anchor changed {rp['anchor']} -> {now['anchor']} (a fresh spawn, not adopted)")
    if v.a.mode == "selfexe" and now["rt"] != rp["rt"]:
        reasons.append(f"rt changed {rp['rt']} -> {now['rt']} (not adopted)")
    results["adopt"] = (not reasons, reasons or [
        f"anchor pid {rp['anchor'][0]} (and rt {rp['rt'][0]}) adopted by server N; "
        + "; ".join(v.tail(v.server_log, 1, r"adopted the running runtime"))])
    return rp, server_err


LATE = pod("late", "294009")


def late_pod_check(v, label):
    """F-289: a NEW unset pod created under server N over the adopted runtime."""
    code, resp = v.api.req("POST", "/api/v1/namespaces/default/pods", LATE)
    if code != 201:
        return False, [f"create pod late -> {code}: {str(resp)[:300]}"]
    want = b"/bin/busybox\x00sleep\x00294009\x00"
    t0 = time.monotonic()
    while time.monotonic() - t0 < 120:
        running, cs = container_status(v.api.pod("late"))
        pids = [int(d) for d in os.listdir("/proc")
                if d.isdigit() and read(f"/proc/{d}/cmdline", "rb") == want]
        if running and len(pids) == 1:
            a = attrs(pids[0])
            got = a["label"] if a else None
            ok = got == label
            return ok, [f"late pod Running pid={pids[0]} label={got!r} (want {label!r})"]
        time.sleep(1)
    running, cs = container_status(v.api.pod("late"))
    return False, [f"late pod not Running+ready within 120 s: {json.dumps(cs)[:400]}"]


def plain_label_check(pid, want, when):
    a = attrs(pid)
    got = a["label"] if a else None
    return got == want, [f"[{when}] original plain pid {pid}: label={got!r} "
                         f"(want {want!r}; None = the process is gone)"]


def run_siblings(v, pids, sampler, results):
    plain_cid = v.cids["plain"][0]
    rp, server_err = detach_and_adopt(v, results)
    if v.a.late_pod_label:
        results["late_pod"] = late_pod_check(v, v.a.late_pod_label)
    off = v.log_size()
    for p in rp["rt"]:
        os.kill(p, signal.SIGKILL)
    log(f"SIGKILLed rt {rp['rt']} (side {[v.side(p) for p in rp['rt']]}); the anchor respawns it "
        "from the bin dir = N")
    sampler.leg = "rtN"
    results["journal_open"] = rt_restart_check(v, off, set(rp["rt"]))
    results["node_ready"] = node_ready_check(v, server_err)
    time.sleep(10)  # let kubelet N reconcile on rt N
    results.update(feature_leg(v, sampler, "rtN", off))
    results["plain_survives"] = plain_check(v, sampler, pids, plain_cid,
                                            results["journal_open"][0], "rtN")


def run_selfexe(v, pids, sampler, results):
    plain_cid = v.cids["plain"][0]
    rp, server_err = detach_and_adopt(v, results)
    sides = [v.side(p) for p in runtime_procs()["rt"]]
    log(f"skew leg: kubelet N drives rt sides {sides}")
    if v.a.late_pod_label:
        results["late_pod"] = late_pod_check(v, v.a.late_pod_label)
    skew = feature_leg(v, sampler, "skew", v.log_size())
    plain_skew = plain_check(v, sampler, pids, plain_cid, not server_err, "skew")
    if v.a.plain_label:
        results["plain_label"] = plain_label_check(pids["plain"], v.a.plain_label, "skew")
    # Cold leg: the anchor dies under server N; a restarted server N spawns a fresh anchor + rt N
    # from its own inode, which opens the journal N+1 wrote.
    off = v.log_size()
    for p in runtime_procs()["anchor"]:
        os.kill(p, signal.SIGKILL)
    log("SIGKILLed the anchor under server N")
    t0 = time.monotonic()
    while v.server.poll() is None and time.monotonic() - t0 < 120:
        time.sleep(0.5)
    log(f"server N after the anchor kill: rc={v.server.poll()}; runtime {runtime_procs()}")
    v.stop_server(30)
    left = runtime_procs()
    for p in left["anchor"] + left["rt"]:
        os.kill(p, signal.SIGKILL)
    sampler.plain_pid = None
    sampler.leg = "cold"
    server_err = v.start_server("old-cold")
    results["journal_open"] = rt_restart_check(v, off, set(rp["rt"]))
    results["node_ready"] = node_ready_check(v, server_err)
    back = wait_pods_running(v, list(PODS), timeout=120)
    log(f"cold leg pods: {back}")
    cold = feature_leg(v, sampler, "cold", off)
    for c in FEATURES:
        results[c] = (skew[c][0] and cold[c][0], skew[c][1] + cold[c][1])
    running, cs = container_status(v.api.pod("plain") if v.api else None)
    ok_cold = running and results["journal_open"][0]
    results["plain_survives"] = (plain_skew[0] and ok_cold, plain_skew[1] + [
        "[cold] plain Running+ready again" if ok_cold else
        f"[cold] plain not Running+ready under a live rt N: {json.dumps(cs)[:300]}"])


def cleanup(v):
    try:
        v.stop_server(30)
    except Exception:  # noqa: BLE001 (best effort on an ephemeral runner)
        pass
    rp = runtime_procs()
    for p in rp["anchor"] + rp["rt"]:
        try:
            os.kill(p, signal.SIGKILL)
        except OSError:
            pass


# ---------------------------------------------------------------- F-289 skew-default mode

# F-303's node condition (rk-kubelet runtime.rs APPARMOR_CONDITION / _MISSING).
COND_TYPE, COND_REASON = "RuntimeAppArmorUnavailable", "AdoptedRuntimeLacksAppArmor"


def flagged_conditions(v):
    """`RuntimeAppArmorUnavailable` conditions with status True (as `type/reason: message`)."""
    code, n = v.api.req("GET", f"/api/v1/nodes/{NODE}")
    if code != 200 or not isinstance(n, dict):
        return None
    return [f"{c.get('type')}/{c.get('reason')}: {str(c.get('message'))[:160]}"
            for c in n.get("status", {}).get("conditions", [])
            if c.get("type") == COND_TYPE and c.get("status") == "True"]


SKEW_DEFAULT_CASES = ("adopt", "skew_unset_runs", "skew_rd_refused", "skew_condition",
                      "restart_rd_confined", "probe_held", "probe_recovers")
DEFAULT_LABEL = "rustkube-default (enforce)"
HINT_RE = r"RuntimeDefault cannot be applied: adopted runtime cannot apply"
HELD_RE = r"not known yet"
SKEW_PODS = {
    "unset": pod("unset", "294101"),
    "rd": pod("rd", "294102", csc={"appArmorProfile": {"type": "RuntimeDefault"}}),
    # A 20 s init container: the socket path is moved only once it runs (sandbox up), so the main
    # container's create is the first runtime call that needs the AppArmor probe.
    "held": pod("held", "294103", spec_extra={"initContainers": [{
        "name": "init", "image": IMAGE, "imagePullPolicy": "IfNotPresent",
        "command": ["/bin/busybox", "sleep", "20"]}]}),
}


def marker_pids(case):
    m = SKEW_PODS[case]["spec"]["containers"][0]["command"][2]
    want = f"/bin/busybox\0sleep\0{m}\0".encode()
    return [int(d) for d in os.listdir("/proc") if d.isdigit() and read(f"/proc/{d}/cmdline", "rb") == want]


class LabelSampler(threading.Thread):
    """Every process of the rd/held pods, sampled every 0.25 s: (case, pid, label) once each."""

    def __init__(self):
        super().__init__(daemon=True)
        self.seen = {}
        self.stop_ev = threading.Event()

    def run(self):
        while not self.stop_ev.is_set():
            for case in ("rd", "held"):
                for q in marker_pids(case):
                    a = attrs(q)
                    if a and (case, q) not in self.seen:
                        self.seen[(case, q)] = a["label"]
                        log(f"[sampler] {case} pid={q} label={a['label']!r}")
            time.sleep(0.25)


def warnings(v, case):
    code, ev = v.api.req("GET", "/api/v1/namespaces/default/events?fieldSelector="
                         f"involvedObject.name%3Df294-{case}")
    items = ev.get("items", []) if code == 200 and isinstance(ev, dict) else []
    return [f"{e.get('reason')}: {e.get('message')}" for e in items if e.get("type") == "Warning"]


def wait_running_label(v, case, timeout):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        running, _ = container_status(v.api.pod(case))
        ps = marker_pids(case)
        if running and len(ps) == 1:
            a = attrs(ps[0])
            return ps[0], a["label"] if a else None
        time.sleep(1)
    return None, None


def why_not_running(v, case):
    _, cs = container_status(v.api.pod(case))
    return [f"state: {json.dumps(cs.get('state'))[:400]}"] + \
        [f"event {w[:400]}" for w in warnings(v, case)[-4:]]


def wait_warning(v, case, pattern, timeout):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        hit = [w for w in warnings(v, case) if re.search(pattern, w)]
        if hit:
            return hit[-1]
        time.sleep(1)
    return None


def create(v, case):
    code, resp = v.api.req("POST", "/api/v1/namespaces/default/pods", SKEW_PODS[case])
    if code != 201:
        raise SetupError(f"create pod {case} -> {code}: {str(resp)[:300]}")


def run_skew_default(v, results):
    """F-289: the candidate (--new) adopts an rt N (--old) that cannot apply AppArmor."""
    rc = v.stop_server()
    rp = runtime_procs()
    log(f"server N stopped rc={rc} (detach); runtime {rp}")
    if len(rp["anchor"]) != 1 or len(rp["rt"]) != 1:
        raise SetupError(f"runtime did not survive the server's detach: {rp}")
    v.install("new")
    err = v.start_server("new")
    now = runtime_procs()
    reasons = [err] if err else []
    if now != rp:
        reasons.append(f"runtime changed {rp} -> {now} (not adopted)")
    results["adopt"] = (not reasons, reasons or [f"anchor+rt {rp} adopted by the candidate"])
    sampler = LabelSampler()
    sampler.start()
    try:
        create(v, "unset")
        pid, label = wait_running_label(v, "unset", 120)
        results["skew_unset_runs"] = (
            pid is not None and label == "unconfined",
            [f"unset pod Running pid={pid} label={label!r} (want 'unconfined')"] if pid else
            ["unset pod not Running+ready within 120 s"] + why_not_running(v, "unset"))
        create(v, "rd")
        hit = wait_warning(v, "rd", HINT_RE, 120)
        time.sleep(10)
        ran = [k for k in sampler.seen if k[0] == "rd"] + [("rd", q) for q in marker_pids("rd")]
        results["skew_rd_refused"] = (
            hit is not None and not ran,
            [f"refused: {hit[:300]}" if hit else "no Warning Event naming the hint within 120 s"]
            + ([f"a RuntimeDefault container ran: {ran}"] if ran else [])
            + ([] if hit else why_not_running(v, "rd")))
        cond = flagged_conditions(v) or []
        results["skew_condition"] = (
            any(c.startswith(f"{COND_TYPE}/{COND_REASON}") for c in cond),
            [f"conditions True: {cond}"])
        # Runtime restart: the adopted rt N stops with the server, the next server spawns its own.
        v.stop_server()
        err = v.start_server("new-stop", extra=["--stop-runtime-on-exit"])
        v.stop_server()
        left = runtime_procs()
        if err or left["anchor"] or left["rt"]:
            raise SetupError(f"runtime restart: {err} left={left}")
        err = v.start_server("new-fresh")
        pid, label = wait_running_label(v, "rd", 180)
        cond = flagged_conditions(v)
        results["restart_rd_confined"] = (
            err is None and pid is not None and label == DEFAULT_LABEL and cond == [],
            [f"rd pod Running pid={pid} label={label!r}; conditions True: {cond}"] if pid else
            [f"rd pod not Running+ready within 180 s after the restart ({err})"]
            + why_not_running(v, "rd"))
        # The AppArmor probe opens its own connection: without the socket path it cannot answer.
        sock = f"{RUN_DIR}/rt.sock"
        aside = f"{RUN_DIR}/rt.sock.f289-held"
        create(v, "held")
        t0 = time.monotonic()
        while time.monotonic() - t0 < 120:
            p = v.api.pod("held") or {}
            ics = (p.get("status", {}).get("initContainerStatuses") or [{}])[0]
            if ics.get("state", {}).get("running"):
                break
            time.sleep(0.5)
        else:
            raise SetupError(f"held pod's init container never ran: {why_not_running(v, 'held')}")
        os.rename(sock, aside)
        log(f"moved {sock} aside: the AppArmor probe cannot connect")
        try:
            hit = wait_warning(v, "held", HELD_RE, 90)
            during = marker_pids("held") + [q for (c, q) in sampler.seen if c == "held"]
        finally:
            os.rename(aside, sock)
        results["probe_held"] = (
            hit is not None and not during,
            [f"held: {hit[:300]}" if hit else "no Warning Event saying the support is not known yet"]
            + ([f"a held container process existed while the probe failed: {during}"] if during
               else ["no held container process while the probe failed"]))
        pid, label = wait_running_label(v, "held", 180)
        others = {k: lb for k, lb in sampler.seen.items() if lb != DEFAULT_LABEL}
        results["probe_recovers"] = (
            pid is not None and label == DEFAULT_LABEL and not others,
            [f"held pod Running pid={pid} label={label!r}"] if pid else
            ["held pod not Running+ready within 180 s"] + why_not_running(v, "held"))
        if others:
            results["probe_recovers"][1].append(f"ran with another label: {others}")
    finally:
        sampler.stop_ev.set()


def main_skew_default(args):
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
        v.install("old")
        err = v.start_server("old")
        if err:
            raise SetupError(err + "\n" + "\n".join(v.tail(v.server_log, 40)))
        code, resp = v.api.req("POST", "/api/v1/namespaces/default/pods", PODS["plain"])
        if code != 201:
            raise SetupError(f"create pod plain on N -> {code}: {resp}")
        pids = wait_pods_running(v, ["plain"])
        if "__pending__" in pids:
            raise SetupError(f"plain not Running on N: {json.dumps(pids['__pending__'])[:800]}")
        log(f"N baseline: plain pid={pids['plain']} {attrs(pids['plain'])}")
        run_skew_default(v, results)
    except SetupError as e:
        log(f"SETUP ERROR: {e}")
        for c in SKEW_DEFAULT_CASES:
            if c in results:
                ok, reasons = results[c]
                print(f"CASE {c} {'PASS' if ok else 'FAIL'}" + "".join(f"\n    {r}" for r in reasons))
        for path in (v.server_log, v.rt_log):
            if path:
                print(f"---- {path} (tail) ----\n" + "\n".join(v.tail(path, 60)), flush=True)
        print("F294_RESULT SETUP_ERROR", flush=True)
        return 2
    finally:
        cleanup(v)
        if reg:
            reg.kill()
    return report(args, v, SKEW_DEFAULT_CASES, results)


def main_run(args):
    for b in (args.new, args.old, args.kubectl):
        if not os.access(b, os.X_OK):
            print(f"F294_RESULT SETUP_ERROR not executable: {b}")
            return 2
    if args.mode == "skew-default":
        return main_skew_default(args)
    cases = CASES + (("late_pod",) if args.late_pod_label else ()) + (
        ("plain_label",) if args.plain_label else ())
    want = [] if args.expect_fail == "report" else sorted(x for x in args.expect_fail.split(",") if x)
    if any(w not in cases for w in want):
        print(f"F294_RESULT SETUP_ERROR unknown expect_fail ids {want} (cases: {','.join(cases)})")
        return 2
    # The kubelet refuses pod dirs below a directory another user can write to (a runner's home):
    # the work dir must be a fresh root-owned path such as /var/lib/rk-f294.
    os.makedirs(args.work, mode=0o700, exist_ok=True)
    v = Venue(args)
    results = {}
    reg = None
    sampler = None
    try:
        setup_apparmor()
        setup_cgroup()
        v.cni_conf = write_cni(v.work)
        img = os.path.join(v.work, "image")
        sh([sys.executable, "-I", OCI, "build", "--busybox", args.busybox, "--out", img])
        reg = subprocess.Popen([sys.executable, "-I", OCI, "serve", "--dir", img, "--port",
                                str(REG_PORT)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        v.install("new")
        err = v.start_server("new")
        if err:
            raise SetupError(err + "\n" + "\n".join(v.tail(v.server_log, 40)))
        for c, body in PODS.items():
            code, resp = v.api.req("POST", "/api/v1/namespaces/default/pods", body)
            if code != 201:
                raise SetupError(f"create pod {c} on N+1 -> {code}: {resp}")
        pids = wait_pods_running(v, list(PODS))
        if "__pending__" in pids:
            raise SetupError(f"pods not Running on N+1: {json.dumps(pids['__pending__'])[:1500]}")
        v.note_cids()
        baseline(v, pids)
        if args.plain_label:
            a = attrs(pids["plain"])
            got = a["label"] if a else None
            if got != args.plain_label:
                raise SetupError(f"plain pod label on N+1 is {got!r}, want {args.plain_label!r}")
        log(f"N+1 baseline OK: {pids} cids={v.cids}")
        sampler = Sampler(pids["plain"])
        sampler.start()
        (run_selfexe if args.mode == "selfexe" else run_siblings)(v, pids, sampler, results)
        if args.plain_label and args.mode == "siblings":
            results["plain_label"] = plain_label_check(pids["plain"], args.plain_label, "end")
    except SetupError as e:
        log(f"SETUP ERROR: {e}")
        for path in (v.server_log, v.rt_log):
            if path:
                print(f"---- {path} (tail) ----\n" + "\n".join(v.tail(path, 60)), flush=True)
        print("F294_RESULT SETUP_ERROR", flush=True)
        return 2
    finally:
        if sampler:
            sampler.stop_ev.set()
        cleanup(v)
        if reg:
            reg.kill()

    return report(args, v, cases, results)


def report(args, v, cases, results):
    want = [] if args.expect_fail == "report" else sorted(x for x in args.expect_fail.split(",") if x)
    failed = [c for c in cases if c in results and not results[c][0]]
    ran = sum(1 for c in cases if c in results)
    summary = f"mode={args.mode} ran={ran}/{len(cases)} failed={','.join(failed) or '-'}"
    print("\n==== F-294 report ====", flush=True)
    for c in cases:
        if c in results:
            ok, reasons = results[c]
            print(f"CASE {c} {'PASS' if ok else 'FAIL'}" + "".join(f"\n    {r}" for r in reasons))
        else:
            print(f"CASE {c} NOT RUN")
    for path in (v.server_log, v.rt_log):
        print(f"---- {path} (tail) ----\n" + "\n".join(v.tail(path, 40)), flush=True)
    if ran != len(cases):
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
    r.add_argument("--mode", choices=("selfexe", "siblings", "skew-default"), required=True)
    r.add_argument("--new", required=True, help="binary N+1 (writes the journal)")
    r.add_argument("--old", required=True, help="binary N (rolled back to)")
    r.add_argument("--work", required=True)
    r.add_argument("--cni-bin-dir", required=True)
    r.add_argument("--kubectl", required=True)
    r.add_argument("--busybox", default="/bin/busybox")
    r.add_argument("--expect-fail", default="")
    r.add_argument("--plain-label", default="",
                   help="F-289: the plain pod's AppArmor label on N+1, kept by its original process")
    r.add_argument("--late-pod-label", default="",
                   help="F-289: also create an unset pod after the adoption; its AppArmor label")
    return main_run(ap.parse_args())


if __name__ == "__main__":
    sys.exit(main())
