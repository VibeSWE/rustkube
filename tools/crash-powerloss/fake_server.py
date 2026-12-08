#!/usr/bin/env python3
"""Fake `rustkube-server-single` for tools/crash-powerloss unit tests ONLY.

Never a qualification target: it exists so `test_unit.py` can drive the real
harness end-to-end (real processes, real signals, real mTLS, real rk-wal v2
segment files) in seconds. Durability model: every mutation is one rk-wal v2
frame written to the active segment before the HTTP response (see FAKE_RK_FSYNC);
recovery follows the rk-wal contract (segments ordered by epoch, each ends at
its first bad frame, a chain break refuses start-up, seal-on-open).

Fault knobs (JSON object in env `FAKE_RK_FAULTS`, all default off):
  identity            dict merged into /version (e.g. a non-RustKube gitCommit)
  drop_key_on_restart drop every record of the last-written key on replay
  rv_regress          restart the RV counter far below the recovered maximum
  corrupt_content     alter one recovered object's payload annotation
  uid_change          alter one recovered object's UID
  midfile             "truncate" | "recover_intact" | "arbitrary_exit" | "crc_banner_bind_fail" | "signal_death" |
                      "touch_other_file" | "wal_warn_then_config_fatal" | "info_panicked_wal" | "wal_error_then_oom"
  torn_tail           "refuse": refuse start-up when the last segment ends in a bad frame
  drop_followup_writes drop writes from the 2nd start upon the 3rd start (tests torn-tail 2nd restart)
  reject_kind         kind name (e.g. "Lease") whose POST/PUT always returns HTTP 503
  post_empty_201      return HTTP 201 with an empty body without persisting on one POST
  put_uid_change      alter the returned UID on PUT responses
  put_rv_same         return a non-increasing RV (same as base_rv) on PUT responses
  watch_resume_empty  return HTTP 200 with 0 events when resuming watch from a past RV
  watch_resume_stream stream replayed history (persisted in the WAL across restarts) instead of 410
                      when resuming from a past RV
  watch_resume_drop_history  like watch_resume_stream, but silently drop every pre-restart event
  sigterm_exit_code   exit status on SIGTERM (default 0)
  sigterm_hang        ignore SIGTERM so harness times out and force-kills
  spawn_orphan        leave a setsid child holding the WAL flock (first start only)
  no_controller       disable the Deployment rv-bumping "controller"
  log_secret_echo     emit sensitive argv/Bearer lines to stderr to verify redaction
  readopt_restart     (no --fake-runtime) on the 2nd start, "restart" the sentinel pod's container
                      (new containerID, restartCount+1) instead of re-adopting it
  leak_netns_on_restart  (no --fake-runtime) on the 2nd start, leave an extra netns entry behind
  teardown_leak       (no --fake-runtime) pod DELETE leaves its netns + IPAM entries behind
Without `--fake-runtime` the fake models a REAL external pod runtime: Pods persist in
<data-dir>/fake-pods.json across SIGKILL (re-adopted with identical containerID /
restartCount / startedAt / podIP) and each pod owns `netns-<uid>` and `ipam/<ip>` entries
under env `FAKE_RK_RUNTIME_DIR` (a host dir that outlives the server), removed on DELETE.
Env `FAKE_RK_ARGV_LOG`: append each start's argv as one JSON line.
Env `FAKE_RK_COMMIT_LATENCY_MS` (default 50): delay between persisting an object write
and acknowledging it (models fdatasync latency), so a SIGKILL can land while a write
the harness already handed to the transport is still unacknowledged (R5 P1-5).
Env `FAKE_RK_FSYNC=1`: fdatasync every frame. Off by default: the unit tests only
SIGKILL the fake (the page cache survives process death), and a loaded host's
fsync latency must not turn into spurious client timeouts.
"""

from __future__ import annotations

import base64
import fcntl
import http.server
import importlib.util
import json
import os
import pathlib
import random
import re
import signal
import ssl
import subprocess
import sys
import threading
import time
import uuid
from typing import Any
from urllib.parse import parse_qs, urlsplit

HERE = pathlib.Path(__file__).resolve().parent


def _load_harness() -> Any:
    path = pathlib.Path(os.environ.get("CRASH_POWERLOSS_HARNESS", HERE / "test_crash_powerloss.py"))
    spec = importlib.util.spec_from_file_location("crash_powerloss_harness_for_fake", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load harness from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


h = _load_harness()
FAULTS: dict[str, Any] = json.loads(os.environ.get("FAKE_RK_FAULTS") or "{}")
FSYNC = os.environ.get("FAKE_RK_FSYNC") == "1"
RESOURCE_KIND = {res: kind for kind, (_p, res, _v) in h.KINDS.items()}
PATH_RE = re.compile(
    r"^(?P<prefix>/api/v1|/apis/[a-z0-9.]+/v1)/namespaces/(?P<ns>[a-z0-9-]+)/(?P<res>[a-z]+)(?:/(?P<name>[a-z0-9.-]+))?$"
)


SA_RE = re.compile(r"^/api/v1/namespaces/(?P<ns>[a-z0-9-]+)/serviceaccounts/default$")
SA_MISSING_GETS = [int(FAULTS.get("sa_missing_gets") or 0)]  # 404s before ServiceAccount/default "appears"
POD_RE = re.compile(r"^/api/v1/namespaces/(?P<ns>[a-z0-9-]+)/pods(?:/(?P<name>[a-z0-9.-]+))?$")
PODS: dict[str, dict[str, Any]] = {}
PODS_LOCK = threading.Lock()
PODS_FILE: pathlib.Path | None = None
RUNTIME_DIR = pathlib.Path(os.environ["FAKE_RK_RUNTIME_DIR"]) if os.environ.get("FAKE_RK_RUNTIME_DIR") else None
REAL_RUNTIME = False


def save_pods() -> None:
    if PODS_FILE is None:
        return
    tmp = PODS_FILE.with_name(PODS_FILE.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(PODS, fh)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, PODS_FILE)


def runtime_entries(pod: dict[str, Any]) -> list[pathlib.Path]:
    if RUNTIME_DIR is None:
        return []
    return [RUNTIME_DIR / f"netns-{pod['metadata']['uid']}", RUNTIME_DIR / "ipam" / pod["status"]["podIP"]]


def load_pods(data_dir: pathlib.Path, start_num: int) -> None:
    global PODS_FILE
    PODS_FILE = data_dir / "fake-pods.json"
    if PODS_FILE.is_file():
        PODS.update(json.loads(PODS_FILE.read_text()))
    if not REAL_RUNTIME or start_num != 2:
        return
    if FAULTS.get("readopt_restart"):
        for pod in PODS.values():
            for c in pod["status"]["containerStatuses"]:
                c["containerID"] = f"rk://{uuid.uuid4().hex}"
                c["restartCount"] += 1
                c["state"]["running"]["startedAt"] = "2026-01-01T00:00:09Z"
        save_pods()
    if FAULTS.get("leak_netns_on_restart") and RUNTIME_DIR is not None:
        (RUNTIME_DIR / "netns-leaked-by-restart").write_text("x")


def commit_latency() -> None:
    time.sleep(max(0.0, float(os.environ.get("FAKE_RK_COMMIT_LATENCY_MS", "50"))) / 1000.0)


def die(code: int, msg: str) -> None:
    sys.stderr.write(f"fake-rustkube: {msg}\n")
    sys.stderr.flush()
    os._exit(code)


def parse_argv(argv: list[str]) -> dict[str, Any]:
    if argv[:1] != ["server"] or "--single-node" not in argv:
        die(64, "expected `server --single-node`")
    opts: dict[str, Any] = {"flags": set(), "data_dir": None, "bind": None, "seg_mib": 1}
    it = iter(argv[1:])
    for a in it:
        if a in ("--data-dir", "--bind-addr", "--wal-segment-mib", "--wal-slots", "--node-name"):
            v = next(it)
            if a == "--data-dir":
                opts["data_dir"] = pathlib.Path(v)
            elif a == "--bind-addr":
                opts["bind"] = v
            elif a == "--wal-segment-mib":
                opts["seg_mib"] = int(v)
        else:
            opts["flags"].add(a.split("=", 1)[0])
    if opts["data_dir"] is None or opts["bind"] is None:
        die(64, "--data-dir and --bind-addr are required by the fake")
    return opts


# ---------------------------------------------------------------------------
# PKI + kubeconfig (openssl CLI; persisted under <data-dir>/pki like the real server)
# ---------------------------------------------------------------------------


def ensure_pki(pki: pathlib.Path) -> None:
    if (pki / "client.crt").is_file():
        return
    pki.mkdir(parents=True, exist_ok=True, mode=0o700)

    def ossl(*args: str) -> None:
        subprocess.run(["openssl", *args], cwd=pki, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    ossl("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.crt", "-days", "2", "-subj", "/CN=fake-rk-ca",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name, cn, eku, san in (
        ("server", "fake-rk-apiserver", "serverAuth", "subjectAltName=IP:127.0.0.1\n"),
        ("client", "admin", "clientAuth", ""),
    ):
        (pki / f"{name}.ext").write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={eku}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n{san}"
        )
        ossl("req", *ec, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/O=system:masters/CN={cn}")
        ossl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
             "-out", f"{name}.crt", "-days", "2", "-extfile", f"{name}.ext")


def write_kubeconfig(data_dir: pathlib.Path, pki: pathlib.Path, port: int) -> None:
    b64 = lambda n: base64.b64encode((pki / n).read_bytes()).decode()  # noqa: E731
    text = (
        "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n"
        f"    certificate-authority-data: {b64('ca.crt')}\n    server: https://127.0.0.1:{port}\n  name: fake\n"
        "contexts:\n- context:\n    cluster: fake\n    user: admin\n  name: fake\ncurrent-context: fake\n"
        f"users:\n- name: admin\n  user:\n    client-certificate-data: {b64('client.crt')}\n"
        f"    client-key-data: {b64('client.key')}\n"
    )
    tmp = data_dir / "admin.kubeconfig.tmp"
    tmp.write_text(text)
    os.replace(tmp, data_dir / "admin.kubeconfig")


# ---------------------------------------------------------------------------
# Durable store over rk-wal v2 segments
# ---------------------------------------------------------------------------


class Store:
    def __init__(self, wal_dir: pathlib.Path, seg_len: int) -> None:
        self.wal_dir = wal_dir
        self.seg_len = seg_len
        self.lock = threading.Condition()
        self.objects: dict[str, dict[str, Any]] = {}
        self.namespaces: set[str] = set()
        self.rv = 0
        self.events: list[tuple[int, str, str, dict[str, Any]]] = []
        self.next_seq = 1
        self.next_index = 1
        self.max_epoch = 0
        self.max_slot = -1
        self.seg_fd: int | None = None
        self.seg_epoch = 0
        self.seg_off = 0

    def recover(self, start_num: int = 1) -> None:
        view = h.scan_wal_dir(self.wal_dir)
        segs = view["segments"]
        for p in h.segment_paths(self.wal_dir):
            self.max_slot = max(self.max_slot, int(h.SEGMENT_NAME_RE.match(p.name).group(1)))
        if view["corrupt_headers"] or view["chain_breaks"]:
            mf = FAULTS.get("midfile")
            if mf == "arbitrary_exit":
                die(42, "failed to bind port: address already in use")
            if mf == "crc_banner_bind_fail":
                sys.stderr.write("INFO rustkube: WAL CRC32C enabled\n")
                sys.stderr.flush()
                die(1, "failed to bind HTTPS listener 127.0.0.1:6443: address already in use")
            if mf == "signal_death":
                sys.stderr.write("fake-rustkube: WAL corrupt before crash\n")
                sys.stderr.flush()
                os.kill(os.getpid(), signal.SIGABRT)
                time.sleep(1)
            if mf == "wal_warn_then_config_fatal":
                sys.stderr.write("WARN rk-wal: ignoring corrupt WAL backup seg-0000.wal.bak\n")
                sys.stderr.flush()
                die(1, "FATAL configuration file missing")
            if mf == "info_panicked_wal":
                # R4 P1-8a: an INFO line's body (`panicked`, `corrupt WAL`) never makes it fatal.
                die(1, "INFO previous worker panicked at corrupt WAL backup seg-0000.wal.bak")
            if mf == "wal_error_then_oom":
                # R4 P1-8b: a later non-WAL terminating diagnostic overrides the earlier WAL error.
                sys.stderr.write("fake-rustkube: ERROR rk-wal: corrupt frame (bad crc) in seg-0000.wal\n")
                sys.stderr.flush()
                die(1, "startup aborted: out of memory")
            if mf == "touch_other_file":
                (self.wal_dir.parent / "checkpoint.tmp").write_bytes(b"mutated-during-refusal")
                die(3, f"error: rk-wal: corrupt: chain break {view['chain_breaks']}; refusing")
            if mf not in ("truncate", "recover_intact"):
                die(3, f"error: rk-wal: corrupt: chain break {view['chain_breaks']} corrupt headers {view['corrupt_headers']}; refusing")
            if mf == "truncate":
                keep = [segs[0]] if segs else []
                for prev, cur in zip(segs, segs[1:]):
                    if (cur.header.base_seq, cur.header.base_index) != (prev.next_seq, prev.next_index):
                        break
                    keep.append(cur)
                segs = keep
        if segs and FAULTS.get("torn_tail") == "refuse" and segs[-1].stop_reason not in ("clean-end", "segment-full"):
            die(5, f"WAL tail frame invalid ({segs[-1].stop_reason}); refusing")
        records: list[dict[str, Any]] = []
        if FAULTS.get("midfile") == "recover_intact" and (view["corrupt_headers"] or view["chain_breaks"]):
            backup = self.wal_dir.parent.parent / "fake-intact-records.jsonl"
            if backup.is_file():
                records = [json.loads(line) for line in backup.read_text().splitlines() if line.strip()]
        else:
            for s in segs:
                payloads: list[tuple[int, bytes]] = []
                h.scan_segment(s.path, payloads)
                records += [json.loads(data) for kind, data in payloads if kind == h.REC_ENTRY]
                self.max_epoch = max(self.max_epoch, s.header.epoch)
        if view["segments"]:
            self.max_epoch = max(x.header.epoch for x in view["segments"])
        if segs:
            self.next_seq, self.next_index = segs[-1].next_seq, segs[-1].next_index
        if records and FAULTS.get("drop_key_on_restart"):
            victim = next(r["key"] for r in reversed(records) if r["op"] == "put")
            records = [r for r in records if r.get("key") != victim]
        if records and FAULTS.get("drop_followup_writes") and start_num >= 3:
            records = [r for r in records if r.get("start_num", 1) < 2]
        for r in records:
            self.rv = max(self.rv, r["rv"])
            if r["op"] == "ns":
                self.namespaces.add(r["name"])
            elif r["op"] == "put":
                typ = "MODIFIED" if r["key"] in self.objects else "ADDED"
                self.objects[r["key"]] = r["obj"]
                # Watch history is persisted in the WAL and replayed across restarts.
                self.events.append((r["rv"], typ, r["key"].rsplit("/", 1)[0], json.loads(json.dumps(r["obj"]))))
            elif r["op"] == "del":
                self.objects.pop(r["key"], None)
                self.events.append((r["rv"], "DELETED", r["key"].rsplit("/", 1)[0], json.loads(json.dumps(r["obj"]))))
        if records and self.objects:
            victim_key = sorted(self.objects)[0]
            if FAULTS.get("corrupt_content"):
                self.objects[victim_key]["metadata"].setdefault("annotations", {})[h.PAYLOAD_ANNOTATION] = "corrupted"
            if FAULTS.get("uid_change"):
                self.objects[victim_key]["metadata"]["uid"] = str(uuid.uuid4())
        if records and FAULTS.get("rv_regress"):
            self.rv = max(1, self.rv // 4)

    def _activate(self) -> None:
        if self.seg_fd is not None:
            os.close(self.seg_fd)
        self.max_slot += 1
        self.max_epoch += 1
        path = self.wal_dir / f"seg-{self.max_slot:04d}.wal"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        os.ftruncate(fd, self.seg_len)
        os.pwrite(fd, h.encode_segment_header(self.max_epoch, self.max_slot, self.next_seq, self.next_index, self.seg_len), 0)
        if FSYNC:
            os.fsync(fd)
            dfd = os.open(self.wal_dir, os.O_RDONLY | os.O_DIRECTORY)
            os.fsync(dfd)
            os.close(dfd)
        self.seg_fd, self.seg_epoch, self.seg_off = fd, self.max_epoch, h.BLOCK

    def commit(self, rec: dict[str, Any]) -> None:
        """Caller holds self.lock. Durable before return."""
        rec = {**rec, "start_num": START_NUM}
        data = json.dumps(rec).encode()
        if self.seg_fd is None or self.seg_off + h.align_up(h.FRAME_HEADER_LEN + 4 + len(data)) > self.seg_len:
            self._activate()
        frame = h.encode_frame(self.seg_epoch, self.next_seq, self.next_index, [(h.REC_ENTRY, data)])
        os.pwrite(self.seg_fd, frame, self.seg_off)
        if FSYNC:
            os.fdatasync(self.seg_fd)
        if FAULTS.get("midfile") == "recover_intact":
            backup = self.wal_dir.parent.parent / "fake-intact-records.jsonl"
            with open(backup, "ab") as bfh:
                bfh.write(data + b"\n")
        self.seg_off += len(frame)
        self.next_seq += 1
        self.next_index += 1

    def mutate(self, op: str, key: str, obj: dict[str, Any], event: str, coll: str) -> dict[str, Any]:
        with self.lock:
            self.rv += 1
            obj["metadata"]["resourceVersion"] = str(self.rv)
            self.commit({"op": op, "key": key, "obj": obj, "rv": self.rv})
            if op == "put":
                self.objects[key] = obj
            else:
                self.objects.pop(key, None)
            self.events.append((self.rv, event, coll, json.loads(json.dumps(obj))))
            self.lock.notify_all()
            return json.loads(json.dumps(obj))


STORE: Store
START_RV = 0
START_NUM = 1


def controller_loop(stop: threading.Event) -> None:
    rng = random.Random(7)
    while not stop.wait(0.05):
        with STORE.lock:
            deps = [k for k in STORE.objects if k.startswith("deployments/")]
            if not deps:
                continue
            key = rng.choice(deps)
            obj = json.loads(json.dumps(STORE.objects[key]))
            obj["metadata"].setdefault("annotations", {})["deployment.kubernetes.io/revision"] = "1"
            obj["status"] = {"observedGeneration": rng.randint(1, 9)}
            STORE.mutate("put", key, obj, "MODIFIED", key.rsplit("/", 1)[0])


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def setup(self) -> None:
        self.request.settimeout(10)
        self.request.do_handshake()
        self.request.settimeout(None)
        super().setup()

    def log_message(self, *_a: Any) -> None:
        pass

    def _send(self, code: int, obj: Any) -> None:
        body = json.dumps(obj).encode() if not isinstance(obj, bytes) else obj
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _status(self, code: int, reason: str) -> None:
        self._send(code, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": reason, "code": code})

    def _body(self) -> dict[str, Any]:
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n)) if n else {}

    def _route(self) -> tuple[Any, ...] | None:
        u = urlsplit(self.path)
        m = PATH_RE.match(u.path)
        if not m or m.group("res") not in RESOURCE_KIND:
            return None
        res, ns, name = m.group("res"), m.group("ns"), m.group("name")
        return res, ns, name, f"{res}/{ns}", parse_qs(u.query)

    def _pod_request(self, method: str) -> bool:
        m = POD_RE.match(urlsplit(self.path).path)
        if m is None:
            return False
        ns, name = m.group("ns"), m.group("name")
        if method == "POST" and not name:
            body = self._body()
            if SA_MISSING_GETS[0] > 0:  # ServiceAccount admission: default SA not materialized yet
                self._status(403, "Forbidden")
                return True
            name = body["metadata"]["name"]
            key = f"{ns}/{name}"
            with PODS_LOCK:
                if key in PODS:
                    self._status(409, "AlreadyExists")
                    return True
                n = len(PODS) + 5
                body["metadata"].update(namespace=ns, uid=str(uuid.uuid4()), resourceVersion="1")
                body["status"] = {
                    "phase": "Running",
                    "podIP": f"10.88.0.{n}",
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "containerStatuses": [
                        {"name": c["name"], "containerID": f"rk://{uuid.uuid4().hex}", "restartCount": 0, "ready": True,
                         "state": {"running": {"startedAt": "2026-01-01T00:00:01Z"}}}
                        for c in body["spec"]["containers"]
                    ],
                }
                PODS[key] = body
                save_pods()
                if REAL_RUNTIME:
                    for e in runtime_entries(body):
                        e.parent.mkdir(parents=True, exist_ok=True)
                        e.write_text("x")
            self._send(201, body)
            return True
        key = f"{ns}/{name}"
        if method == "GET" and name:
            with PODS_LOCK:
                pod = PODS.get(key)
            self._send(200, pod) if pod else self._status(404, "NotFound")
            return True
        if method == "DELETE" and name:
            with PODS_LOCK:
                pod = PODS.pop(key, None)
                if pod is None:
                    self._status(404, "NotFound")
                    return True
                save_pods()
                if REAL_RUNTIME and not FAULTS.get("teardown_leak"):
                    for e in runtime_entries(pod):
                        e.unlink(missing_ok=True)
            self._send(200, pod)
            return True
        self._status(405, "MethodNotAllowed")
        return True

    def do_GET(self) -> None:  # noqa: N802
        if self._pod_request("GET"):
            return
        path = urlsplit(self.path).path
        sa = SA_RE.match(path)
        if sa is not None:
            if SA_MISSING_GETS[0] > 0:
                SA_MISSING_GETS[0] -= 1
                return self._status(404, "NotFound")
            return self._send(200, {"apiVersion": "v1", "kind": "ServiceAccount",
                                    "metadata": {"name": "default", "namespace": sa.group("ns")}})
        if path == "/readyz":
            return self._send(200, b"ok")
        if path == "/version":
            ident = {"major": "1", "minor": "37", "gitVersion": "v1.37.0-fake", "gitCommit": "rustkube", "compiler": "rustc", "platform": "linux/amd64"}
            ident.update(FAULTS.get("identity") or {})
            return self._send(200, ident)
        r = self._route()
        if r is None:
            return self._status(404, "NotFound")
        res, ns, name, coll, q = r
        if name:
            with STORE.lock:
                obj = STORE.objects.get(f"{coll}/{name}")
            return self._send(200, obj) if obj else self._status(404, "NotFound")
        if q.get("watch", [""])[0] in ("1", "true"):
            return self._watch(coll, int(q.get("resourceVersion", ["0"])[0] or 0), float(q.get("timeoutSeconds", ["30"])[0]))
        with STORE.lock:
            items = [o for k, o in STORE.objects.items() if k.startswith(coll + "/")]
            rv = STORE.rv
        self._send(200, {"kind": RESOURCE_KIND[res] + "List", "metadata": {"resourceVersion": str(rv)}, "items": items})

    def _watch(self, coll: str, since: int, timeout: float) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def chunk(obj: Any) -> None:
            data = json.dumps(obj).encode() + b"\n"
            self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
            self.wfile.flush()

        try:
            drop_history = bool(FAULTS.get("watch_resume_drop_history"))
            if FAULTS.get("watch_resume_empty") and since and since < STORE.rv:
                pass
            elif since and since < START_RV and not (FAULTS.get("watch_resume_stream") or drop_history):
                chunk({"type": "ERROR", "object": {"kind": "Status", "code": 410, "reason": "Expired"}})
            else:
                deadline = time.monotonic() + timeout
                sent = max(since, START_RV) if (drop_history and since) else since
                while time.monotonic() < deadline:
                    with STORE.lock:
                        pend = [e for e in STORE.events if e[0] > sent and e[2] == coll]
                        if not pend:
                            STORE.lock.wait(min(0.2, max(0.01, deadline - time.monotonic())))
                            continue
                    for rv, typ, _c, obj in pend:
                        chunk({"type": typ, "object": obj})
                        sent = rv
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True

    def do_POST(self) -> None:  # noqa: N802
        if self._pod_request("POST"):
            return
        body = self._body()
        if urlsplit(self.path).path == "/api/v1/namespaces":
            name = body["metadata"]["name"]
            with STORE.lock:
                if name in STORE.namespaces:
                    return self._status(409, "AlreadyExists")
                STORE.rv += 1
                STORE.commit({"op": "ns", "name": name, "rv": STORE.rv})
                STORE.namespaces.add(name)
            return self._send(201, {"kind": "Namespace", "metadata": {"name": name}})
        r = self._route()
        if r is None or r[2]:
            return self._status(405, "MethodNotAllowed")
        res, ns, _n, coll, _q = r
        if FAULTS.get("reject_kind") == RESOURCE_KIND.get(res):
            return self._status(503, "ServiceUnavailable")
        if FAULTS.get("post_empty_201") and RESOURCE_KIND.get(res) == "ConfigMap":
            return self._send(201, b"")
        name = (body.get("metadata") or {}).get("name")
        with STORE.lock:
            if ns not in STORE.namespaces:
                return self._status(404, "NamespaceNotFound")
            if f"{coll}/{name}" in STORE.objects:
                return self._status(409, "AlreadyExists")
            body["metadata"].update(namespace=ns, uid=str(uuid.uuid4()), creationTimestamp="2026-01-01T00:00:00Z")
            obj = STORE.mutate("put", f"{coll}/{name}", body, "ADDED", coll)
        commit_latency()
        self._send(201, obj)

    def do_PUT(self) -> None:  # noqa: N802
        body = self._body()
        r = self._route()
        if r is None or not r[2]:
            return self._status(405, "MethodNotAllowed")
        _res, ns, name, coll, _q = r
        if FAULTS.get("reject_kind") == RESOURCE_KIND.get(_res):
            return self._status(503, "ServiceUnavailable")
        key = f"{coll}/{name}"
        meta = body.setdefault("metadata", {})
        with STORE.lock:
            cur = STORE.objects.get(key)
            if cur is None:
                return self._status(404, "NotFound")
            if meta.get("resourceVersion") not in (None, cur["metadata"]["resourceVersion"]):
                return self._status(409, "Conflict")
            if meta.get("uid") not in (None, cur["metadata"]["uid"]):
                return self._status(409, "Conflict")
            base_rv_str = cur["metadata"]["resourceVersion"]
            meta.update(namespace=ns, uid=cur["metadata"]["uid"], creationTimestamp=cur["metadata"]["creationTimestamp"])
            obj = STORE.mutate("put", key, body, "MODIFIED", coll)
            if FAULTS.get("put_uid_change"):
                obj["metadata"]["uid"] = str(uuid.uuid4())
            if FAULTS.get("put_rv_same"):
                obj["metadata"]["resourceVersion"] = base_rv_str
        commit_latency()
        self._send(200, obj)

    def do_DELETE(self) -> None:  # noqa: N802
        if self._pod_request("DELETE"):
            return
        r = self._route()
        if r is None or not r[2]:
            return self._status(405, "MethodNotAllowed")
        _res, _ns, name, coll, _q = r
        key = f"{coll}/{name}"
        with STORE.lock:
            cur = STORE.objects.get(key)
            if cur is None:
                return self._status(404, "NotFound")
            obj = STORE.mutate("del", key, json.loads(json.dumps(cur)), "DELETED", coll)
        self._send(200, obj)


def main() -> None:
    global STORE, START_RV, START_NUM, REAL_RUNTIME
    argv = sys.argv[1:]
    if argv[:1] in (["--version"], ["-V"]):
        print("rustkube-server-single fake")
        return
    opts = parse_argv(argv)
    if FAULTS.get("log_secret_echo"):
        sys.stderr.write(f"fake-rustkube: starting argv={' '.join(argv)} Authorization: Bearer top-secret-bearer-token-9876\n")
        sys.stderr.flush()
    if os.environ.get("FAKE_RK_ARGV_LOG"):
        with open(os.environ["FAKE_RK_ARGV_LOG"], "a", encoding="utf-8") as fh:
            fh.write(json.dumps(argv) + "\n")
    data_dir: pathlib.Path = opts["data_dir"]
    count_file = data_dir / "fake-start-count"
    START_NUM = int(count_file.read_text()) + 1 if count_file.is_file() else 1
    count_file.write_text(str(START_NUM))
    wal_dir = data_dir / "store" / "wal"
    wal_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_fd = os.open(wal_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        die(4, "WAL directory locked by another process")
    marker = data_dir / "fake-orphan-spawned"
    if FAULTS.get("spawn_orphan") and not marker.exists():
        marker.write_text("1")
        subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(120)"],
            pass_fds=(lock_fd,), start_new_session=True, cwd=wal_dir,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    REAL_RUNTIME = "--fake-runtime" not in opts["flags"]
    load_pods(data_dir, START_NUM)
    STORE = Store(wal_dir, opts["seg_mib"] << 20)
    STORE.recover(START_NUM)
    START_RV = STORE.rv
    pki = data_dir / "pki"
    ensure_pki(pki)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pki / "server.crt"), str(pki / "server.key"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(str(pki / "ca.crt"))
    host, port = opts["bind"].rsplit(":", 1)
    httpd = http.server.ThreadingHTTPServer((host, int(port)), Handler)
    httpd.daemon_threads = True
    # Handshake in the per-connection thread (Handler.setup), never in the accept loop.
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
    write_kubeconfig(data_dir, pki, int(port))
    stop = threading.Event()
    if FAULTS.get("sigterm_hang"):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    else:
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    if not FAULTS.get("no_controller"):
        threading.Thread(target=controller_loop, args=(stop,), daemon=True).start()
    stop.wait()
    httpd.shutdown()
    with STORE.lock:
        if STORE.seg_fd is not None and FSYNC:
            os.fsync(STORE.seg_fd)
    os.close(lock_fd)
    sys.stdout.flush()
    os._exit(int(FAULTS.get("sigterm_exit_code", 0)))


if __name__ == "__main__":
    main()
