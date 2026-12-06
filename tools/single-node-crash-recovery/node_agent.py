#!/usr/bin/env python3
"""Node-side agent for Phase-1 single-node crash & power-cut recovery testing.

Runs on the target Linux host (or inside a local sandbox with --local-smoke) to:
  1. Prepare a hermetic OCI busybox image and CNI bridge/host-local config.
  2. Drive a real `rustkube server --single-node` (durable NOCOW WAL + RaftStore
     + kubelet + rk-cni) paired with an independently supervised
     `rustkube-anchor` -> `rustkube-rt` runtime so running pods survive control
     plane crashes.
  3. Execute N `kill -9` cycles under active concurrent POST + PUT API writes,
     verifying on every single cycle:
     - 0 lost acknowledged writes (exact full `data` map + SHA-256 + monotonic RV)
     - 0 torn/corrupt uncertain in-flight POST or PUT writes (existing keys with
       uncertain PUTs must remain present and match exact old_data or new_data)
     - Verified live in-flight writes (`in_flight > 0`) at SIGKILL and exact
       `-SIGKILL` child exit status
     - 0 WAL corruption, btrfs FS_NOCOW_FL '+C', and advancing binary WAL
       segment/frame index on every filesystem
     - Running pod re-adopted, NOT restarted: strict `/proc/<pid>/cgroup`
       `pod-<uid>/ctr-<id>` binding, identical PID / `/proc/<pid>/stat`
       starttime / containerID / startedAt / podIP, `restartCount == 0`, Pod
       `Ready` condition `True`, live HTTP reachability, and fresh post-restart
       kubelet readiness probe (`/kubelet-probe`) recorded in CRI logs.
  4. Serve as the in-VM server/runtime supervisor during external hard
     power-cut cycles, bridging `127.0.0.1:<api_port>` out of the isolated
     network namespace over a private Unix socket so the host orchestrator can
     drive mTLS API writes and maintain the durable ground-truth ledger outside
     the VM.

Stdlib only (zero third-party Python dependencies).
"""

from __future__ import annotations

import argparse
import base64
import datetime
import gzip
import hashlib
import http.client
import http.server
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
from typing import Any

# Pinned stock containernetworking/plugins (not part of K3s).
CNI_PLUGINS_VERSION = "v1.9.0"
CNI_PLUGINS_SHA256 = {
    "x86_64": "58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28",
    "aarch64": "01a7a5c0f38a855c92b02344675628340e1f4d987e401d7d746d405ef8a4b252",
}

OCI_REPO = "rustkube/crash-test"
OCI_TAG = "v1"
MT_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
MT_CONFIG = "application/vnd.oci.image.config.v1+json"
MT_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
BUSYBOX_APPLETS = ("sh", "sleep", "httpd", "cat", "ls", "ps", "ip", "hostname", "wget")

POD_NAME = "crash-test-pod"
POD_CONTAINER_NAME = "web"
POD_MARKER = "rustkube-crash-recovery-ok"
KUBELET_PROBE_PATH = "/kubelet-probe"
CONTAINER_ID_PREFIX = "rustkube://"
ROLLING_KEYS = ("cm-rolling-0", "cm-rolling-1")

CNI_BRIDGE = "rkcr0"
CNI_NET = "rk-crash-net"
CNI_SUBNET = "10.244.0.0/24"
CNI_GATEWAY = "10.244.0.1"
POD_CIDR = "10.244.0.0/16"
NODE_NAME = "rk-crash-node"

# rk-wal v2 binary layout (crates/rk-wal/src/frame.rs).
WAL_BLOCK_SIZE = 4096
WAL_SEG_MAGIC = b"RKWS"
WAL_FRAME_MAGIC = b"RKWF"
WAL_FORMAT_VERSION = 2
WAL_SEG_HDR_STRUCT = struct.Struct("<4sBBHQIIQQQI")  # 52 bytes
WAL_FRAME_HDR_STRUCT = struct.Struct("<4sBBHQQQIIII")  # 48 bytes

TRANSPORT_ERRORS = (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError)


class ProtocolViolationError(RuntimeError):
    """Raised when an HTTP 200/201 response violates JSON or resourceVersion invariants."""


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    sys.stderr.write(f"[{ts}] [node-agent] {msg}\n")
    sys.stderr.flush()


def sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_boot_id() -> str:
    p = pathlib.Path("/proc/sys/kernel/random/boot_id")
    if p.is_file():
        return p.read_text().strip()
    return "unknown"


# ---------------------------------------------------------------------------
# Protocol parsing & strict RV validation (never downgrade 200/201 failures)
# ---------------------------------------------------------------------------


MAX_U64 = (1 << 64) - 1  # 18446744073709551615 (20 decimal digits)


def parse_positive_int_rv(obj: Any, context: str) -> int:
    """Extract and validate a strictly positive u64 integer metadata.resourceVersion."""
    if not isinstance(obj, dict):
        raise ProtocolViolationError(f"{context}: expected JSON object, got {type(obj).__name__}")
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        raise ProtocolViolationError(f"{context}: missing or non-object metadata")
    rv_raw = meta.get("resourceVersion")
    if isinstance(rv_raw, bool) or not isinstance(rv_raw, (str, int)):
        raise ProtocolViolationError(f"{context}: missing or invalid resourceVersion: {rv_raw!r}")
    if isinstance(rv_raw, int):
        if rv_raw <= 0 or rv_raw > MAX_U64:
            raise ProtocolViolationError(f"{context}: resourceVersion out of u64 range: {rv_raw!r}")
        return rv_raw
    rv_str = rv_raw.strip()
    if not rv_str or not rv_str.isascii() or not rv_str.isdigit() or len(rv_str) > 20:
        raise ProtocolViolationError(
            f"{context}: invalid/non-u64 resourceVersion (len={len(rv_str)}): {rv_str[:64]!r}"
        )
    rv = int(rv_str)
    if rv <= 0 or rv > MAX_U64:
        raise ProtocolViolationError(f"{context}: resourceVersion out of u64 range: {rv}")
    return rv


def parse_acked_write_response(status: int, raw_body: bytes, context: str) -> tuple[dict[str, Any], int]:
    """Validate an HTTP 200/201 write response body and return (parsed_obj, rv).

    Raises ProtocolViolationError on empty body, malformed JSON, non-object
    root, missing metadata, or missing/malformed/non-u64/non-positive resourceVersion.
    """
    if status not in (200, 201):
        raise ProtocolViolationError(f"{context}: expected HTTP 200/201, got HTTP {status}")
    if not raw_body:
        raise ProtocolViolationError(f"{context}: HTTP {status} returned empty body")
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ProtocolViolationError(f"{context}: HTTP {status} returned malformed JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ProtocolViolationError(f"{context}: HTTP {status} JSON root is not an object")
    rv = parse_positive_int_rv(parsed, f"{context} (HTTP {status})")
    return parsed, rv


# ---------------------------------------------------------------------------
# /proc inspection (strict cgroup binding, PID, starttime ticks, namespaces)
# ---------------------------------------------------------------------------


def parse_proc_stat_starttime(stat_text: str) -> int:
    """Extract field 22 (starttime in clock ticks) from /proc/<pid>/stat.

    Safely handles comm names containing spaces or closing parentheses by
    splitting on the rightmost ')'.
    """
    idx = stat_text.rfind(")")
    if idx < 0:
        raise ValueError(f"malformed /proc/stat line: {stat_text!r}")
    fields = stat_text[idx + 1 :].split()
    # fields[0] is field 3 (state), so field 22 (starttime) is index 19.
    if len(fields) <= 19:
        raise ValueError(f"too few fields in /proc/stat: {len(fields)}")
    return int(fields[19])


def strip_container_id_prefix(container_id: str) -> str:
    if container_id.startswith(CONTAINER_ID_PREFIX):
        return container_id[len(CONTAINER_ID_PREFIX) :]
    return container_id


def cgroup_matches_container(cgroup_text: str, pod_uid: str, container_id: str) -> bool:
    """Return True iff /proc/<pid>/cgroup binds the process to pod-<uid>/ctr-<id>.

    Matches crates/rustkube-rt/src/ids.rs:109 (`<cgroup_parent>/pod-<uid>/ctr-<id>`).
    Compares exact final two path components so prefixes/substrings cannot spoof.
    """
    raw_id = strip_container_id_prefix(container_id)
    if not pod_uid or not raw_id:
        return False
    expected_pod = f"pod-{pod_uid}"
    expected_ctr = f"ctr-{raw_id}"
    for line in cgroup_text.splitlines():
        parts = line.strip().split(":", 2)
        if len(parts) != 3:
            continue
        cg_path = parts[2].rstrip("/")
        segs = [s for s in cg_path.split("/") if s]
        if len(segs) >= 2 and segs[-2] == expected_pod and segs[-1] == expected_ctr:
            return True
    return False


def find_container_pids_for_pod(
    pod_uid: str,
    container_id: str,
    proc_root: pathlib.Path = pathlib.Path("/proc"),
) -> list[tuple[int, int]]:
    """Return [(pid, starttime_ticks), ...] strictly bound to pod-<uid>/ctr-<id>."""
    matches: list[tuple[int, int]] = []
    if not pod_uid or not strip_container_id_prefix(container_id) or not proc_root.is_dir():
        return matches
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            cgroup_text = (entry / "cgroup").read_text()
        except OSError:
            continue
        if not cgroup_matches_container(cgroup_text, pod_uid, container_id):
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        parts = [p for p in cmdline.split(b"\x00") if p]
        if len(parts) >= 3 and parts[0] == b"/bin/busybox" and parts[1] == b"httpd":
            try:
                stat_text = (entry / "stat").read_text()
                starttime = parse_proc_stat_starttime(stat_text)
            except (OSError, ValueError):
                continue
            matches.append((pid, starttime))
    matches.sort()
    return matches


def verify_container_namespaces(pid: int) -> None:
    """Ensure container PID lives in distinct net/pid/mnt/uts/ipc namespaces."""
    for ns in ("net", "pid", "mnt", "uts", "ipc"):
        cns = os.readlink(f"/proc/{pid}/ns/{ns}")
        hns = os.readlink(f"/proc/self/ns/{ns}")
        if cns == hns:
            raise RuntimeError(f"container pid {pid} shares host {ns} namespace ({cns})")


# ---------------------------------------------------------------------------
# CRI container log inspection (proves restarted kubelet actively probes pod)
# ---------------------------------------------------------------------------


def container_log_dir(data_dir: pathlib.Path, pod_uid: str, pod_name: str = POD_NAME) -> pathlib.Path:
    """Exact match to crates/rk-kubelet/src/lifecycle.rs::log_path."""
    return data_dir / "logs" / f"default_{pod_name}_{pod_uid}" / POD_CONTAINER_NAME


def parse_cri_rfc3339_ns(ts_str: str) -> int | None:
    """Parse an RFC3339Nano UTC timestamp (e.g. 2026-12-05T07:05:18.123456789Z) to epoch ns."""
    m = re.fullmatch(
        r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})",
        ts_str.strip(),
    )
    if not m:
        return None
    base_str, frac_str, tz_str = m.group(1), m.group(2) or "", m.group(3)
    iso = base_str + ("+00:00" if tz_str == "Z" else tz_str)
    try:
        dt = datetime.datetime.fromisoformat(iso)
    except ValueError:
        return None
    sec = int(dt.timestamp())
    ns = int(frac_str.ljust(9, "0")[:9]) if frac_str else 0
    return sec * 1_000_000_000 + ns


def inspect_kubelet_probes(log_dir: pathlib.Path) -> tuple[int, int]:
    """Return (probe_hit_count, latest_probe_epoch_ns) from container CRI logs."""
    if not log_dir.is_dir():
        return 0, 0
    count = 0
    latest_ns = 0
    needle = f"GET {KUBELET_PROBE_PATH}"
    for p in sorted(log_dir.glob("0.log*")):
        if not p.is_file():
            continue
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if needle not in line:
                continue
            count += 1
            first_tok = line.split(" ", 1)[0]
            ts_ns = parse_cri_rfc3339_ns(first_tok)
            if ts_ns is not None and ts_ns > latest_ns:
                latest_ns = ts_ns
    return count, latest_ns


# ---------------------------------------------------------------------------
# Hermetic OCI image builder & local Distribution registry
# ---------------------------------------------------------------------------


def _tar_add(
    tf: tarfile.TarFile,
    name: str,
    *,
    data: bytes | None = None,
    mode: int = 0o755,
    kind: bytes = tarfile.REGTYPE,
    link: str = "",
) -> None:
    ti = tarfile.TarInfo(name)
    ti.mtime = 0
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    ti.mode = mode
    ti.type = kind
    if kind == tarfile.SYMTYPE:
        ti.linkname = link
    if data is not None:
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    else:
        tf.addfile(ti)


def build_oci_image(busybox: pathlib.Path, out_dir: pathlib.Path, marker: str = POD_MARKER) -> dict[str, Any]:
    bb = busybox.read_bytes()
    if bb[:4] != b"\x7fELF":
        raise RuntimeError(f"{busybox} is not an ELF binary")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for d in ("bin", "etc", "tmp", "www", "proc", "dev", "sys"):
            _tar_add(tf, d, kind=tarfile.DIRTYPE, mode=0o1777 if d == "tmp" else 0o755)
        _tar_add(tf, "bin/busybox", data=bb, mode=0o755)
        for applet in BUSYBOX_APPLETS:
            _tar_add(tf, f"bin/{applet}", kind=tarfile.SYMTYPE, link="busybox", mode=0o777)
        _tar_add(tf, "www/index.html", data=(marker + "\n").encode("utf-8"), mode=0o644)
        _tar_add(tf, f"www{KUBELET_PROBE_PATH}", data=b"ok\n", mode=0o644)
        _tar_add(tf, "etc/passwd", data=b"root:x:0:0:root:/:/bin/sh\n", mode=0o644)
        _tar_add(tf, "etc/group", data=b"root:x:0:\n", mode=0o644)
    layer_tar = raw.getvalue()
    layer_gz = gzip.compress(layer_tar, compresslevel=6, mtime=0)
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine, "amd64")
    config = {
        "architecture": arch,
        "os": "linux",
        "config": {
            "Env": ["PATH=/bin"],
            "Entrypoint": ["/bin/busybox"],
            "Cmd": ["httpd", "-f", "-vv", "-p", "8080", "-h", "/www"],
            "WorkingDir": "/",
        },
        "rootfs": {"type": "layers", "diff_ids": [sha256_prefixed(layer_tar)]},
        "history": [{"created_by": "tools/single-node-crash-recovery/node_agent.py"}],
    }
    config_b = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest = {
        "schemaVersion": 2,
        "mediaType": MT_MANIFEST,
        "config": {"mediaType": MT_CONFIG, "digest": sha256_prefixed(config_b), "size": len(config_b)},
        "layers": [{"mediaType": MT_LAYER, "digest": sha256_prefixed(layer_gz), "size": len(layer_gz)}],
    }
    manifest_b = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    blobs = out_dir / "blobs"
    blobs.mkdir(parents=True, exist_ok=True)
    for blob in (layer_gz, config_b, manifest_b):
        (blobs / sha256_prefixed(blob).split(":", 1)[1]).write_bytes(blob)
    index = {"repo": OCI_REPO, "tag": OCI_TAG, "manifest": sha256_prefixed(manifest_b)}
    (out_dir / "index.json").write_text(json.dumps(index))
    return index


class _OciRegistryHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    root: pathlib.Path = pathlib.Path(".")
    index: dict[str, Any] = {}

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _send(self, code: int, body: bytes, ctype: str, digest: str = "") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Docker-Distribution-API-Version", "registry/2.0")
        if digest:
            self.send_header("Docker-Content-Digest", digest)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _blob(self, digest: str) -> bytes | None:
        m = re.fullmatch(r"sha256:([0-9a-f]{64})", digest)
        if not m:
            return None
        p = self.root / "blobs" / m.group(1)
        return p.read_bytes() if p.is_file() else None

    def _not_found(self, code: str) -> None:
        body = json.dumps({"errors": [{"code": code, "message": self.path}]}).encode("utf-8")
        self._send(404, body, "application/json")

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/v2", "/v2/"):
            self._send(200, b"{}", "application/json")
            return
        m = re.fullmatch(r"/v2/(.+)/(manifests|blobs)/([^/]+)", path)
        if not m or m.group(1) != self.index["repo"]:
            self._not_found("NAME_UNKNOWN")
            return
        kind, ref = m.group(2), m.group(3)
        if kind == "manifests":
            digest = self.index["manifest"] if ref == self.index["tag"] else ref
            body = self._blob(digest) if digest == self.index["manifest"] else None
            if body is None:
                self._not_found("MANIFEST_UNKNOWN")
                return
            self._send(200, body, MT_MANIFEST, digest)
            return
        body = self._blob(ref)
        if body is None:
            self._not_found("BLOB_UNKNOWN")
            return
        self._send(200, body, "application/octet-stream", ref)

    do_HEAD = do_GET


def start_oci_registry_thread(image_dir: pathlib.Path, port: int) -> http.server.ThreadingHTTPServer:
    _OciRegistryHandler.root = image_dir
    _OciRegistryHandler.index = json.loads((image_dir / "index.json").read_text())
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), _OciRegistryHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


# ---------------------------------------------------------------------------
# Opaque TLS-passthrough TCP <-> Unix bridge across network namespaces
# ---------------------------------------------------------------------------


def _pump_bidirectional(a: socket.socket, b: socket.socket) -> None:
    def _one_way(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=_one_way, args=(a, b), daemon=True)
    t2 = threading.Thread(target=_one_way, args=(b, a), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    for s in (a, b):
        try:
            s.close()
        except OSError:
            pass


class SocketBridge:
    """Minimal raw-byte TCP <-> Unix socket relay (never terminates TLS)."""

    def __init__(self, listener: socket.socket, connector: Any, cleanup_path: pathlib.Path | None = None) -> None:
        self._listener = listener
        self._connector = connector
        self._cleanup_path = cleanup_path
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    @classmethod
    def tcp_to_unix(cls, listen_port: int, unix_sock: pathlib.Path) -> "SocketBridge":
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", listen_port))
        srv.listen(64)
        srv.settimeout(0.5)

        def _connect() -> socket.socket:
            u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            u.settimeout(5.0)
            u.connect(str(unix_sock))
            u.settimeout(None)
            return u

        return cls(srv, _connect)

    @classmethod
    def unix_to_tcp(cls, unix_sock: pathlib.Path, target_port: int) -> "SocketBridge":
        unix_sock.unlink(missing_ok=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(unix_sock))
        os.chmod(unix_sock, 0o600)
        srv.listen(64)
        srv.settimeout(0.5)

        def _connect() -> socket.socket:
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t.settimeout(5.0)
            t.connect(("127.0.0.1", target_port))
            t.settimeout(None)
            return t

        return cls(srv, _connect, cleanup_path=unix_sock)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                upstream = self._connector()
            except OSError:
                try:
                    client.close()
                except OSError:
                    pass
                continue
            threading.Thread(target=_pump_bidirectional, args=(client, upstream), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        if self._cleanup_path is not None:
            self._cleanup_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# HTTPS mTLS API client (pure stdlib)
# ---------------------------------------------------------------------------


def extract_kubeconfig_tls(
    kubeconfig_path: pathlib.Path, out_dir: pathlib.Path
) -> tuple[str, pathlib.Path, pathlib.Path, pathlib.Path]:
    """Parse server URL and write ca.crt, client.crt, client.key (0600)."""
    text = kubeconfig_path.read_text()
    server_m = re.search(r"^\s*server:\s*(\S+)\s*$", text, re.M)
    if not server_m:
        raise RuntimeError(f"server URL missing from {kubeconfig_path}")
    server_url = server_m.group(1).strip().strip('"').strip("'")
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    paths: dict[str, pathlib.Path] = {}
    for key, fname in (
        ("certificate-authority-data", "ca.crt"),
        ("client-certificate-data", "client.crt"),
        ("client-key-data", "client.key"),
    ):
        m = re.search(r"^\s*" + key + r":\s*(\S+)\s*$", text, re.M)
        if not m:
            raise RuntimeError(f"{key} missing from {kubeconfig_path}")
        dest = out_dir / fname
        b64_val = m.group(1).strip().strip('"').strip("'")
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, base64.b64decode(b64_val))
        finally:
            os.close(fd)
        paths[fname] = dest
    return server_url, paths["ca.crt"], paths["client.crt"], paths["client.key"]


class K8sClient:
    """Thread-safe minimal HTTPS mTLS client for RustKube API verification."""

    def __init__(
        self,
        host: str,
        port: int,
        ca_crt: pathlib.Path,
        client_crt: pathlib.Path,
        client_key: pathlib.Path,
    ) -> None:
        self.host = host
        self.port = port
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(ca_crt))
        ctx.load_cert_chain(certfile=str(client_crt), keyfile=str(client_key))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        self._ctx = ctx

    @classmethod
    def from_kubeconfig(
        cls,
        kubeconfig: pathlib.Path,
        tls_dir: pathlib.Path,
        *,
        host_override: str | None = None,
        port_override: int | None = None,
    ) -> "K8sClient":
        url, ca, cert, key = extract_kubeconfig_tls(kubeconfig, tls_dir)
        m = re.fullmatch(r"https://([^:/]+):(\d+)", url)
        if not m:
            raise RuntimeError(f"unsupported server URL in kubeconfig: {url!r}")
        host = host_override or m.group(1)
        port = port_override if port_override is not None else int(m.group(2))
        return cls(host, port, ca, cert, key)

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, bytes]:
        conn = http.client.HTTPSConnection(self.host, self.port, context=self._ctx, timeout=timeout)
        try:
            headers = {"Accept": "application/json"}
            payload: bytes | None = None
            if body is not None:
                payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, data
        finally:
            conn.close()

    def get_json(self, path: str, timeout: float = 10.0) -> tuple[int, dict[str, Any]]:
        status, data = self.request("GET", path, timeout=timeout)
        if not data:
            return status, {}
        parsed = json.loads(data.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ProtocolViolationError(f"GET {path}: HTTP {status} JSON root is not an object")
        return status, parsed

    def create_configmap_raw(
        self,
        name: str,
        data: dict[str, str],
        cycle: int,
        timeout: float = 10.0,
    ) -> tuple[int, bytes]:
        obj = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": name,
                "namespace": "default",
                "labels": {
                    "app": "crash-recovery",
                    "cycle": str(cycle),
                },
            },
            "data": data,
        }
        return self.request("POST", "/api/v1/namespaces/default/configmaps", body=obj, timeout=timeout)

    def put_configmap_raw(
        self,
        name: str,
        data: dict[str, str],
        cycle: int,
        rv: str | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, bytes]:
        meta: dict[str, Any] = {
            "name": name,
            "namespace": "default",
            "labels": {"app": "crash-recovery", "cycle": str(cycle)},
        }
        if rv is not None:
            meta["resourceVersion"] = rv
        obj = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": meta,
            "data": data,
        }
        return self.request("PUT", f"/api/v1/namespaces/default/configmaps/{name}", body=obj, timeout=timeout)

    def create_configmap(
        self, name: str, data: dict[str, str], cycle: int, timeout: float = 10.0
    ) -> tuple[int, dict[str, Any], int]:
        st, raw = self.create_configmap_raw(name, data, cycle, timeout=timeout)
        if st in (200, 201):
            obj, rv = parse_acked_write_response(st, raw, f"POST configmap/{name}")
            return st, obj, rv
        return st, (json.loads(raw.decode("utf-8")) if raw else {}), 0

    def put_configmap(
        self,
        name: str,
        data: dict[str, str],
        cycle: int,
        rv: str | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, Any], int]:
        st, raw = self.put_configmap_raw(name, data, cycle, rv=rv, timeout=timeout)
        if st in (200, 201):
            obj, new_rv = parse_acked_write_response(st, raw, f"PUT configmap/{name}")
            return st, obj, new_rv
        return st, (json.loads(raw.decode("utf-8")) if raw else {}), 0

    def list_configmaps(self) -> tuple[int, dict[str, Any]]:
        return self.get_json("/api/v1/namespaces/default/configmaps", timeout=30.0)

    def create_pod(
        self, reg_port: int, pod_name: str = POD_NAME, *, fake_runtime: bool = False
    ) -> tuple[int, dict[str, Any]]:
        container: dict[str, Any] = {
            "name": POD_CONTAINER_NAME,
            "image": f"127.0.0.1:{reg_port}/{OCI_REPO}:{OCI_TAG}",
            "imagePullPolicy": "IfNotPresent",
            "command": ["/bin/busybox", "httpd", "-f", "-vv", "-p", "8080", "-h", "/www"],
            "ports": [{"containerPort": 8080}],
        }
        if not fake_runtime:
            container["readinessProbe"] = {
                "httpGet": {"path": KUBELET_PROBE_PATH, "port": 8080},
                "periodSeconds": 1,
                "timeoutSeconds": 2,
                "failureThreshold": 3,
            }
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": pod_name,
                "namespace": "default",
                "labels": {"app": "crash-test"},
            },
            "spec": {
                "automountServiceAccountToken": False,
                "terminationGracePeriodSeconds": 5,
                "containers": [container],
            },
        }
        status, data = self.request("POST", "/api/v1/namespaces/default/pods", body=pod)
        parsed = json.loads(data.decode("utf-8")) if data else {}
        return status, parsed

    def get_pod(self, pod_name: str = POD_NAME) -> tuple[int, dict[str, Any]]:
        return self.get_json(f"/api/v1/namespaces/default/pods/{pod_name}")


# ---------------------------------------------------------------------------
# Verification helpers (pure functions — unit tested in test_harness.py)
# ---------------------------------------------------------------------------


def make_payload(tag: str, cycle: int, seq: int) -> tuple[str, str]:
    """Build deterministic ~512B verifiable ConfigMap payload + sha256."""
    raw = f"rk-durability|tag={tag}|cycle={cycle}|seq={seq}|" + ("0123456789abcdef" * 28)
    return raw, sha256_hex(raw)


def make_cm_data(tag: str, cycle: int, seq: int) -> dict[str, str]:
    """Build the complete ConfigMap `data` map compared in exact full-map checks."""
    payload, digest = make_payload(tag, cycle, seq)
    return {
        "payload": payload,
        "sha256": digest,
        "cycle": str(cycle),
        "seq": str(seq),
    }


def _data_sha_valid(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    payload = data.get("payload")
    digest = data.get("sha256")
    return isinstance(payload, str) and isinstance(digest, str) and sha256_hex(payload) == digest


def verify_ledger_against_items(
    expected_acked: dict[str, dict[str, Any]],
    observed_items: dict[str, dict[str, Any]],
    list_rv: int,
    max_acked_rv: int,
    uncertain: dict[str, dict[str, Any]] | None = None,
    *,
    min_list_rv: int = 0,
) -> list[str]:
    """Verify every acknowledged & uncertain write (full data map) and RV monotonicity.

    Returns a list of error strings (empty list == PASS).
    """
    errors: list[str] = []
    if list_rv <= 0:
        errors.append(f"INVALID_LIST_RV: list resourceVersion {list_rv} must be > 0")
    if list_rv < max_acked_rv:
        errors.append(f"RV_REGRESSION: list resourceVersion {list_rv} < max_acked_rv {max_acked_rv}")
    if list_rv < min_list_rv:
        errors.append(f"RV_REGRESSION: list resourceVersion {list_rv} < prior list_rv {min_list_rv}")

    uncertain_puts: set[str] = set()
    if uncertain:
        for name, unc in uncertain.items():
            op = str(unc.get("op") or "POST").upper()
            obs = observed_items.get(name)
            if op == "PUT":
                uncertain_puts.add(name)
                if obs is None:
                    errors.append(f"LOST_WRITE: existing ConfigMap {name!r} with uncertain PUT is missing")
                    continue
                got_data = obs.get("data")
                old_data = unc.get("old_data")
                new_data = unc.get("new_data")
                if not isinstance(got_data, dict) or (got_data != old_data and got_data != new_data):
                    errors.append(
                        f"TORN_WRITE: uncertain PUT ConfigMap {name!r} data matches neither exact old_data nor exact new_data"
                    )
                    continue
                if not _data_sha_valid(got_data):
                    errors.append(f"TORN_WRITE: uncertain PUT ConfigMap {name!r} failed sha256 integrity")
                    continue
                try:
                    obs_rv = parse_positive_int_rv(obs, f"observed PUT {name}")
                except ProtocolViolationError as exc:
                    errors.append(f"CORRUPT_WRITE: {exc}")
                    continue
                old_rv = int(unc.get("old_rv") or 0)
                if obs_rv < old_rv:
                    errors.append(f"RV_REGRESSION: uncertain PUT ConfigMap {name!r} rv {obs_rv} < old_rv {old_rv}")
                elif got_data == new_data and old_rv > 0 and obs_rv <= old_rv:
                    errors.append(
                        f"RV_NON_MONOTONIC: committed uncertain PUT ConfigMap {name!r} rv {obs_rv} <= old_rv {old_rv}"
                    )
            else:
                if name in expected_acked:
                    continue
                if obs is None:
                    continue  # Cleanly absent (did not commit before crash) — valid.
                got_data = obs.get("data")
                new_data = unc.get("new_data")
                if not isinstance(got_data, dict) or got_data != new_data or not _data_sha_valid(got_data):
                    errors.append(f"TORN_WRITE: uncertain POST ConfigMap {name!r} present with corrupted/mismatched data")
                    continue
                try:
                    parse_positive_int_rv(obs, f"observed POST {name}")
                except ProtocolViolationError as exc:
                    errors.append(f"CORRUPT_WRITE: {exc}")

    for name, exp in expected_acked.items():
        if name in uncertain_puts:
            continue  # Presence + exact old_data/new_data + RV verified above.
        obs = observed_items.get(name)
        if obs is None:
            errors.append(f"LOST_WRITE: acknowledged ConfigMap {name!r} (rv={exp.get('rv')}) is missing")
            continue
        got_data = obs.get("data")
        exp_data = exp["data"]
        if not isinstance(got_data, dict) or got_data != exp_data:
            errors.append(f"CORRUPT_WRITE: ConfigMap {name!r} full data map mismatch")
            continue
        if not _data_sha_valid(got_data):
            errors.append(f"CORRUPT_WRITE: ConfigMap {name!r} sha256 integrity mismatch")
            continue
        try:
            obs_rv = parse_positive_int_rv(obs, f"observed {name}")
        except ProtocolViolationError as exc:
            errors.append(f"CORRUPT_WRITE: {exc}")
            continue
        exp_rv = int(exp.get("rv") or 0)
        if obs_rv < exp_rv:
            errors.append(f"RV_REGRESSION: ConfigMap {name!r} rv {obs_rv} < acked rv {exp_rv}")

    return errors


def reconcile_uncertain_into_acked(
    acked: dict[str, dict[str, Any]],
    uncertain: dict[str, dict[str, Any]],
    observed_items: dict[str, dict[str, Any]],
    max_acked_rv: int,
) -> tuple[int, dict[str, int]]:
    """After verification passes, fold verified uncertain outcomes into acked.

    Returns (new_max_acked_rv, stats_dict).
    """
    stats = {"promoted_posts": 0, "absent_posts": 0, "committed_puts": 0, "rolled_back_puts": 0}
    for name, unc in list(uncertain.items()):
        op = str(unc.get("op") or "POST").upper()
        obs = observed_items.get(name)
        if op == "PUT":
            if obs is None:
                raise RuntimeError(f"cannot reconcile missing uncertain PUT {name!r}")
            obs_rv = parse_positive_int_rv(obs, f"reconcile PUT {name}")
            got_data = dict(obs["data"])
            acked[name] = {"data": got_data, "rv": obs_rv, "cycle": int(unc.get("cycle") or 0)}
            if obs_rv > max_acked_rv:
                max_acked_rv = obs_rv
            if got_data == unc.get("new_data"):
                stats["committed_puts"] += 1
            else:
                stats["rolled_back_puts"] += 1
        else:
            if obs is not None and name not in acked:
                obs_rv = parse_positive_int_rv(obs, f"reconcile POST {name}")
                acked[name] = {"data": dict(obs["data"]), "rv": obs_rv, "cycle": int(unc.get("cycle") or 0)}
                if obs_rv > max_acked_rv:
                    max_acked_rv = obs_rv
                stats["promoted_posts"] += 1
            elif obs is None:
                stats["absent_posts"] += 1
    uncertain.clear()
    return max_acked_rv, stats


def pod_ready_condition(pod: dict[str, Any]) -> bool:
    """Return True iff Pod status.conditions has type=='Ready' and status=='True'."""
    conds = (pod.get("status") or {}).get("conditions") or []
    for cond in conds:
        if isinstance(cond, dict) and cond.get("type") == "Ready" and cond.get("status") == "True":
            return True
    return False


def verify_pod_readoption(
    baseline: dict[str, Any],
    current_pod: dict[str, Any],
    live_pids: list[tuple[int, int]],
    http_body: str | None,
    expected_marker: str = POD_MARKER,
    *,
    probes_before: int | None = None,
    probes_after: int | None = None,
    latest_probe_ns: int | None = None,
    min_probe_ns: int | None = None,
) -> list[str]:
    """Verify running pod was genuinely re-adopted across server kill -9, NEVER restarted."""
    errors: list[str] = []
    meta = current_pod.get("metadata") or {}
    st = current_pod.get("status") or {}
    cs_list = st.get("containerStatuses") or []

    if meta.get("uid") != baseline["pod_uid"]:
        errors.append(f"POD_UID_CHANGED: {baseline['pod_uid']} -> {meta.get('uid')}")
    if st.get("phase") != "Running":
        errors.append(f"POD_NOT_RUNNING: phase={st.get('phase')!r}")
    if not pod_ready_condition(current_pod):
        errors.append(f"POD_CONDITION_NOT_READY: conditions={st.get('conditions')!r}")
    if st.get("podIP") != baseline["pod_ip"]:
        errors.append(f"POD_IP_CHANGED: {baseline['pod_ip']} -> {st.get('podIP')}")
    if not cs_list:
        errors.append("POD_NO_CONTAINER_STATUS")
    else:
        cs = cs_list[0]
        if cs.get("ready") is not True:
            errors.append(f"CONTAINER_NOT_READY: ready={cs.get('ready')!r}")
        if cs.get("containerID") != baseline["container_id"]:
            errors.append(f"CONTAINER_ID_CHANGED: {baseline['container_id']} -> {cs.get('containerID')}")
        rc = cs.get("restartCount", -1)
        if rc != 0:
            errors.append(f"CONTAINER_RESTARTED: restartCount={rc} (expected 0)")
        started_at = ((cs.get("state") or {}).get("running") or {}).get("startedAt")
        if not started_at:
            errors.append(f"CONTAINER_NOT_RUNNING_STATE: state={cs.get('state')!r}")
        elif baseline.get("started_at") and started_at != baseline["started_at"]:
            errors.append(f"CONTAINER_STARTED_AT_CHANGED: {baseline['started_at']} -> {started_at}")

    if len(live_pids) != 1:
        errors.append(f"CONTAINER_PID_COUNT: expected 1 cgroup-bound container pid, found {live_pids}")
    else:
        pid, starttime = live_pids[0]
        if pid != baseline["pid"]:
            errors.append(f"CONTAINER_PID_CHANGED: {baseline['pid']} -> {pid}")
        if starttime != baseline["starttime"]:
            errors.append(f"CONTAINER_STARTTIME_CHANGED: {baseline['starttime']} -> {starttime} (PID reused!)")

    if http_body is None or http_body.strip() != expected_marker:
        errors.append(f"POD_HTTP_FAILED: got {http_body!r}, expected {expected_marker!r}")

    if probes_before is not None and probes_after is not None:
        if probes_after <= probes_before:
            errors.append(
                f"KUBELET_READOPTION_NO_FRESH_PROBE: probe hits did not advance after restart "
                f"(before={probes_before}, after={probes_after})"
            )
        elif min_probe_ns is not None and latest_probe_ns is not None and latest_probe_ns < min_probe_ns:
            errors.append(
                f"KUBELET_READOPTION_STALE_PROBE_TS: latest probe ts {latest_probe_ns} < restart ts {min_probe_ns}"
            )

    return errors


# ---------------------------------------------------------------------------
# Runtime / filesystem / WAL binary inspection / HTTP helpers
# ---------------------------------------------------------------------------


def probe_http_pod(pod_ip: str, timeout: float = 3.0) -> str | None:
    try:
        with urllib.request.urlopen(f"http://{pod_ip}:8080/", timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return resp.read().decode("utf-8", errors="replace").strip()
    except Exception:
        return None


def verify_wal_nocow(wal_dir: pathlib.Path) -> dict[str, Any]:
    """Inspect WAL filesystem type and FS_NOCOW_FL ('+C') on btrfs."""
    fs_type = subprocess.check_output(["stat", "-fc", "%T", str(wal_dir)], text=True).strip()
    info: dict[str, Any] = {"fs_type": fs_type, "nocow_checked": False, "nocow_ok": False, "segments": []}
    if fs_type != "btrfs":
        return info
    lsattr = shutil.which("lsattr")
    if not lsattr:
        raise RuntimeError("lsattr not found on btrfs host; cannot verify NOCOW +C")
    dir_out = subprocess.check_output([lsattr, "-d", str(wal_dir)], text=True).strip()
    dir_flags = dir_out.split()[0] if dir_out else ""
    dir_has_c = "C" in dir_flags
    segs = sorted(wal_dir.glob("seg-*.wal"))
    if not segs:
        raise RuntimeError(f"no seg-*.wal files found in {wal_dir}")
    seg_results = []
    all_c = dir_has_c
    for seg in segs:
        out = subprocess.check_output([lsattr, str(seg)], text=True).strip()
        flags = out.split()[0] if out else ""
        has_c = "C" in flags
        seg_results.append({"name": seg.name, "flags": flags, "nocow": has_c})
        if not has_c:
            all_c = False
    info["nocow_checked"] = True
    info["dir_flags"] = dir_flags
    info["segments"] = seg_results
    info["nocow_ok"] = all_c
    if not all_c:
        raise RuntimeError(f"WAL NOCOW +C verification failed on btrfs: {info}")
    return info


def inspect_wal_state(
    wal_dir: pathlib.Path,
    ckpt_dir: pathlib.Path | None = None,
    *,
    require_nonempty: bool = True,
) -> dict[str, Any]:
    """Verify btrfs NOCOW +C (when on btrfs) AND filesystem-agnostic binary WAL progress.

    Parses rk-wal v2 segment (`RKWS`) and frame (`RKWF`) headers from `seg-*.wal`
    files so real WAL progress (non-zero frames, bytes, advancing max_index) is
    verified on btrfs, ext4, xfs, or tmpfs alike.
    """
    info = verify_wal_nocow(wal_dir)
    segs = sorted(wal_dir.glob("seg-*.wal"))
    if not segs:
        raise RuntimeError(f"no seg-*.wal files found in {wal_dir}")

    valid_segments = 0
    valid_frames = 0
    total_records = 0
    total_payload_bytes = 0
    max_epoch = 0
    max_seq = 0
    max_index = 0

    for seg in segs:
        size = seg.stat().st_size
        if size < WAL_BLOCK_SIZE:
            continue
        with open(seg, "rb") as fh:
            hdr_raw = fh.read(WAL_SEG_HDR_STRUCT.size)
            if len(hdr_raw) < WAL_SEG_HDR_STRUCT.size:
                continue
            magic, ver, _rsvd, hdr_len, seg_epoch, _slot, _r2, _base_seq, _base_idx, seg_len, _crc = (
                WAL_SEG_HDR_STRUCT.unpack(hdr_raw)
            )
            if magic != WAL_SEG_MAGIC or ver != WAL_FORMAT_VERSION or hdr_len != WAL_SEG_HDR_STRUCT.size:
                continue
            if seg_len < 2 * WAL_BLOCK_SIZE or seg_epoch == 0:
                continue
            valid_segments += 1
            if seg_epoch > max_epoch:
                max_epoch = seg_epoch

            offset = WAL_BLOCK_SIZE
            limit = min(size, seg_len)
            while offset + WAL_FRAME_HDR_STRUCT.size <= limit:
                fh.seek(offset)
                fhdr_raw = fh.read(WAL_FRAME_HDR_STRUCT.size)
                if len(fhdr_raw) < WAL_FRAME_HDR_STRUCT.size:
                    break
                (
                    fmagic,
                    fver,
                    _fflags,
                    fhdr_len,
                    fepoch,
                    fseq,
                    first_index,
                    payload_len,
                    records,
                    frame_len,
                    _fcrc,
                ) = WAL_FRAME_HDR_STRUCT.unpack(fhdr_raw)
                if (
                    fmagic != WAL_FRAME_MAGIC
                    or fver != WAL_FORMAT_VERSION
                    or fhdr_len != WAL_FRAME_HDR_STRUCT.size
                    or fepoch != seg_epoch
                    or frame_len < WAL_BLOCK_SIZE
                    or (frame_len % WAL_BLOCK_SIZE) != 0
                    or offset + frame_len > limit
                ):
                    break
                valid_frames += 1
                total_records += records
                total_payload_bytes += payload_len
                if fseq > max_seq:
                    max_seq = fseq
                if records > 0:
                    last_idx = first_index + records - 1
                    if last_idx > max_index:
                        max_index = last_idx
                offset += frame_len

    ckpt_files: list[str] = []
    ckpt_bytes = 0
    if ckpt_dir is not None and ckpt_dir.is_dir():
        for cp in sorted(ckpt_dir.glob("*.chk")):
            ckpt_files.append(cp.name)
            try:
                ckpt_bytes += cp.stat().st_size
            except OSError:
                pass

    info.update({
        "segment_file_count": len(segs),
        "valid_segments": valid_segments,
        "valid_frames": valid_frames,
        "total_records": total_records,
        "total_payload_bytes": total_payload_bytes,
        "max_epoch": max_epoch,
        "max_seq": max_seq,
        "max_index": max_index,
        "checkpoint_files": ckpt_files,
        "checkpoint_bytes": ckpt_bytes,
    })

    if require_nonempty:
        if valid_segments < 1:
            raise RuntimeError(f"WAL has 0 valid RKWS v2 segments in {wal_dir}: {info}")
        if valid_frames < 1 or total_payload_bytes <= 0 or max_index < 1:
            raise RuntimeError(f"WAL shows no durable committed frames/bytes in {wal_dir}: {info}")
    return info


def ensure_cni_plugins(work_dir: pathlib.Path, cni_bin_override: pathlib.Path | None) -> pathlib.Path:
    if cni_bin_override is not None:
        for plugin in ("bridge", "host-local"):
            if not (cni_bin_override / plugin).is_file():
                raise RuntimeError(f"missing CNI plugin {cni_bin_override / plugin}")
        return cni_bin_override
    cni_dir = work_dir / "cni-bin"
    if (cni_dir / "bridge").is_file() and (cni_dir / "host-local").is_file():
        return cni_dir
    machine = os.uname().machine
    expected_sha = CNI_PLUGINS_SHA256.get(machine)
    if not expected_sha:
        raise RuntimeError(f"unsupported arch {machine}; pass --cni-bin-dir")
    arch = "amd64" if machine == "x86_64" else "arm64"
    cache_dir = work_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    tgz = cache_dir / f"cni-plugins-linux-{arch}-{CNI_PLUGINS_VERSION}.tgz"
    if not tgz.is_file() or hashlib.sha256(tgz.read_bytes()).hexdigest() != expected_sha:
        url = (
            f"https://github.com/containernetworking/plugins/releases/download/"
            f"{CNI_PLUGINS_VERSION}/cni-plugins-linux-{arch}-{CNI_PLUGINS_VERSION}.tgz"
        )
        log(f"downloading pinned CNI plugins {CNI_PLUGINS_VERSION} ({arch})")
        tmp = tgz.with_suffix(".tmp")
        urllib.request.urlretrieve(url, tmp)
        got = hashlib.sha256(tmp.read_bytes()).hexdigest()
        if got != expected_sha:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"CNI plugins sha256 mismatch: got {got}, expected {expected_sha}")
        tmp.replace(tgz)
    cni_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tgz, "r:gz") as tf:
        for member_name in ("./bridge", "./host-local", "./loopback"):
            try:
                m = tf.getmember(member_name)
            except KeyError:
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            dest = cni_dir / pathlib.Path(member_name).name
            dest.write_bytes(f.read())
            os.chmod(dest, 0o755)
    return cni_dir


def write_cni_config(work_dir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    conf_dir = work_dir / "cni" / "net.d"
    ipam_dir = work_dir / "cni" / "ipam"
    conf_dir.mkdir(parents=True, exist_ok=True)
    ipam_dir.mkdir(parents=True, exist_ok=True)
    conflist = {
        "cniVersion": "1.0.0",
        "name": CNI_NET,
        "plugins": [
            {
                "type": "bridge",
                "bridge": CNI_BRIDGE,
                "isGateway": True,
                "ipMasq": False,
                "hairpinMode": True,
                "ipam": {
                    "type": "host-local",
                    "dataDir": str(ipam_dir),
                    "ranges": [[{"subnet": CNI_SUBNET, "gateway": CNI_GATEWAY}]],
                    "routes": [{"dst": "0.0.0.0/0"}],
                },
            }
        ],
    }
    (conf_dir / "10-rk-crash.conflist").write_text(json.dumps(conflist, indent=2) + "\n")
    return conf_dir, ipam_dir


def wait_for_rt_socket(sock_path: pathlib.Path, proc: subprocess.Popen[bytes], timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"rustkube-anchor exited early with code {proc.returncode}")
        if sock_path.exists():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                s.settimeout(1.0)
                s.connect(str(sock_path))
                return
            except OSError:
                pass
            finally:
                s.close()
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for rustkube-rt socket {sock_path}")


def start_external_runtime(
    bin_dir: pathlib.Path,
    run_dir: pathlib.Path,
    data_dir: pathlib.Path,
    cg_rt: pathlib.Path,
    anchor_name: str,
    log_path: pathlib.Path,
) -> subprocess.Popen[bytes]:
    run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(run_dir, 0o700)
    (data_dir / "logs").mkdir(parents=True, exist_ok=True)
    cg_rt.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(bin_dir / "rustkube-anchor"),
        "--socket",
        anchor_name,
        "--",
        str(bin_dir / "rustkube-rt"),
        "--anchor",
        anchor_name,
        "--run-dir",
        str(run_dir),
        "--launch",
        str(bin_dir / "rustkube-launch"),
        "--log-root",
        str(data_dir / "logs"),
        "--cgroup-parent",
        str(cg_rt),
    ]
    log_f = open(log_path, "ab")
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    finally:
        log_f.close()
    wait_for_rt_socket(run_dir / "rt.sock", proc)
    return proc


def stop_process_group(proc: subprocess.Popen[bytes] | None, grace_s: float = 10.0) -> None:
    if proc is None:
        return
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = None
    if proc.poll() is None:
        try:
            if pgid is not None:
                os.killpg(pgid, signal.SIGTERM)
            else:
                proc.terminate()
        except OSError:
            pass
        try:
            proc.wait(timeout=grace_s)
        except subprocess.TimeoutExpired:
            try:
                if pgid is not None:
                    os.killpg(pgid, signal.SIGKILL)
                else:
                    proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass


def start_single_node_server(
    bin_dir: pathlib.Path,
    data_dir: pathlib.Path,
    run_dir: pathlib.Path,
    cni_conf_dir: pathlib.Path,
    cni_bin_dir: pathlib.Path,
    api_port: int,
    metrics_port: int,
    reg_port: int,
    wal_segment_mib: int,
    wal_slots: int,
    wal_fdatasync: bool,
    allow_volatile_wal: bool,
    fake_runtime: bool,
    log_path: pathlib.Path,
) -> subprocess.Popen[bytes]:
    server_bin = bin_dir / "rustkube-server-single"
    if not server_bin.is_file():
        server_bin = bin_dir / "rustkube"
    cmd = [
        str(server_bin),
        "server",
        "--single-node",
        "--data-dir",
        str(data_dir),
        "--bind-addr",
        f"127.0.0.1:{api_port}",
        "--metrics-bind-addr",
        f"127.0.0.1:{metrics_port}",
        "--node-name",
        NODE_NAME,
        "--pod-cidr",
        POD_CIDR,
        "--wal-segment-mib",
        str(wal_segment_mib),
        "--wal-slots",
        str(wal_slots),
    ]
    if fake_runtime:
        cmd.append("--fake-runtime")
    else:
        cmd.extend([
            "--runtime-socket",
            str(run_dir / "rt.sock"),
            "--cni-conf-dir",
            str(cni_conf_dir),
            "--cni-bin-dir",
            str(cni_bin_dir),
            "--insecure-registry",
            f"127.0.0.1:{reg_port}",
        ])
    if wal_fdatasync:
        cmd.append("--wal-fdatasync")
    if allow_volatile_wal:
        cmd.append("--allow-volatile-wal")

    log_f = open(log_path, "ab")
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    finally:
        log_f.close()
    return proc


def wait_server_ready(
    proc: subprocess.Popen[bytes],
    kubeconfig: pathlib.Path,
    tls_dir: pathlib.Path,
    timeout_s: float = 90.0,
) -> K8sClient:
    deadline = time.monotonic() + timeout_s
    client: K8sClient | None = None
    last_err = "not started"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"rustkube-server-single exited during startup (rc={proc.returncode})")
        if kubeconfig.is_file() and kubeconfig.stat().st_size > 0:
            try:
                if client is None:
                    client = K8sClient.from_kubeconfig(kubeconfig, tls_dir)
                st, _ = client.request("GET", "/readyz", timeout=3.0)
                if st == 200:
                    nst, node = client.get_json(f"/api/v1/nodes/{NODE_NAME}", timeout=3.0)
                    if nst == 200:
                        conds = {c["type"]: c["status"] for c in (node.get("status") or {}).get("conditions") or []}
                        if conds.get("Ready") == "True":
                            return client
                        last_err = f"node Ready={conds.get('Ready')!r}"
                else:
                    last_err = f"/readyz HTTP {st}"
            except Exception as e:
                last_err = str(e)
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for server ready after {timeout_s}s (last: {last_err})")


def wait_pod_running(
    client: K8sClient,
    *,
    fake_runtime: bool,
    expected_uid: str | None = None,
    timeout_s: float = 120.0,
) -> dict[str, Any]:
    """Wait until Pod is Running + Pod Ready condition True + container ready + cgroup PID + HTTP 200."""
    deadline = time.monotonic() + timeout_s
    last_pod: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            st, pod = client.get_pod(POD_NAME)
            if st == 200:
                last_pod = pod
                meta = pod.get("metadata") or {}
                pst = pod.get("status") or {}
                cs_list = pst.get("containerStatuses") or []
                pod_uid = str(meta.get("uid") or "")
                if expected_uid is not None and pod_uid != expected_uid:
                    raise RuntimeError(f"persisted pod UID changed: {expected_uid} -> {pod_uid}")
                if (
                    pst.get("phase") == "Running"
                    and pod_ready_condition(pod)
                    and cs_list
                    and cs_list[0].get("ready") is True
                    and cs_list[0].get("containerID")
                ):
                    if fake_runtime:
                        return pod
                    pod_ip = pst.get("podIP") or ""
                    cid = str(cs_list[0]["containerID"])
                    pids = find_container_pids_for_pod(pod_uid, cid)
                    if pod_ip and len(pids) == 1:
                        body = probe_http_pod(pod_ip, timeout=2.0)
                        if body == POD_MARKER:
                            return pod
        except RuntimeError:
            raise
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"pod {POD_NAME} did not reach Running+Ready in {timeout_s}s; last={json.dumps(last_pod)}")


# ---------------------------------------------------------------------------
# Namespace & cgroup isolation wrapper (rootless or root)
# ---------------------------------------------------------------------------


def detect_isolation_mode(requested: str) -> tuple[str, list[str]]:
    if requested == "none":
        return "none", []
    if requested in ("auto", "root") and os.geteuid() == 0:
        return "root", []
    if requested == "root":
        raise RuntimeError("--mode root requires euid 0")
    r = subprocess.run(
        [
            "unshare",
            "--user",
            "--map-auto",
            "--map-root-user",
            "--net",
            "--mount",
            "sh",
            "-c",
            '[ "$(cat /proc/self/setgroups)" = allow ]',
        ],
        capture_output=True,
    )
    if r.returncode == 0:
        return "rootless", ["--map-auto", "--map-root-user"]
    raise RuntimeError(
        "needs root or unprivileged user namespaces with newuidmap/newgidmap (/etc/subuid,/etc/subgid)"
    )


def reexec_in_namespace(args: argparse.Namespace, *, bridge_api_port: int | None = None) -> int:
    """Re-execute this script inside delegated cgroup + isolated net/mount/pid ns."""
    mode, userns_map = detect_isolation_mode(args.mode)
    if mode == "none":
        return -1  # Caller executes directly.

    if mode == "rootless" and not os.environ.get("RK_CR_IN_SCOPE"):
        cmd = [
            "systemd-run",
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "-p",
            "Delegate=yes",
            "env",
            "RK_CR_IN_SCOPE=1",
            sys.executable,
            os.path.abspath(__file__),
            *sys.argv[1:],
        ]
        os.execvp(cmd[0], cmd)

    orig_cg_rel = pathlib.Path("/proc/self/cgroup").read_text().strip().split(":", 2)[2]
    orig_cg = pathlib.Path("/sys/fs/cgroup" + orig_cg_rel)
    if mode == "root":
        cg_base = pathlib.Path(f"/sys/fs/cgroup/rk-crash-{os.getpid()}")
        cg_base.mkdir(exist_ok=True)
    else:
        cg_base = orig_cg

    harness_cg = cg_base / "harness"
    harness_cg.mkdir(exist_ok=True)
    (harness_cg / "cgroup.procs").write_text(f"{os.getpid()}\n")
    for ctrl in ("memory", "pids", "cpu"):
        try:
            (cg_base / "cgroup.subtree_control").write_text(f"+{ctrl}\n")
        except OSError:
            pass
    subtree = (cg_base / "cgroup.subtree_control").read_text()
    if "memory" not in subtree or "pids" not in subtree:
        raise RuntimeError(f"cannot delegate memory+pids controllers under {cg_base} (got {subtree!r})")

    outer_bridge: SocketBridge | None = None
    bridge_sock = pathlib.Path(args.work_dir) / "api-bridge.sock"
    if bridge_api_port is not None:
        outer_bridge = SocketBridge.tcp_to_unix(bridge_api_port, bridge_sock)

    ns_cmd = ["unshare"]
    if mode == "rootless":
        ns_cmd.extend(["--user", *userns_map])
    ns_cmd.extend([
        "--net",
        "--mount",
        "--pid",
        "--fork",
        "--mount-proc",
        "--propagation",
        "private",
        sys.executable,
        os.path.abspath(__file__),
        *sys.argv[1:],
    ])
    env = dict(os.environ)
    env["RK_CR_INNER"] = "1"
    env["RK_CR_CG_BASE"] = str(cg_base)
    env["RK_CR_MODE"] = mode
    if bridge_api_port is not None:
        env["RK_CR_API_BRIDGE_SOCK"] = str(bridge_sock)
    try:
        res = subprocess.run(ns_cmd, env=env)
        return res.returncode
    finally:
        if outer_bridge is not None:
            outer_bridge.close()
        if cg_base.is_dir():
            if mode == "root":
                try:
                    (orig_cg / "cgroup.procs").write_text(f"{os.getpid()}\n")
                except OSError:
                    pass
            for root_d, dirs, _ in os.walk(cg_base, topdown=False):
                for d in dirs:
                    full_d = pathlib.Path(root_d) / d
                    if mode == "rootless" and full_d == harness_cg:
                        continue
                    try:
                        os.rmdir(full_d)
                    except OSError:
                        pass
            if mode == "root":
                try:
                    os.rmdir(cg_base)
                except OSError:
                    pass


def setup_inner_mounts(work_dir: pathlib.Path) -> None:
    """Mount private /run tmpfs, remount /sys keeping cgroupfs, bring up lo."""
    cg_tmp = work_dir / ".cgroupfs"
    cg_tmp.mkdir(parents=True, exist_ok=True)
    r1 = subprocess.run(["mount", "--rbind", "/sys/fs/cgroup", str(cg_tmp)], capture_output=True)
    if r1.returncode == 0:
        r2 = subprocess.run(["mount", "-t", "sysfs", "sysfs", "/sys"], capture_output=True)
        if r2.returncode == 0:
            subprocess.run(["mount", "--move", str(cg_tmp), "/sys/fs/cgroup"], capture_output=True)
    subprocess.check_call(["mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", "/run"])
    subprocess.check_call(["ip", "link", "set", "lo", "up"])


# ---------------------------------------------------------------------------
# Subcommand: prepare
# ---------------------------------------------------------------------------


def cmd_prepare(args: argparse.Namespace) -> int:
    work_dir = pathlib.Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    fs_type = subprocess.check_output(["stat", "-fc", "%T", str(work_dir)], text=True).strip()
    if fs_type in ("tmpfs", "ramfs") and not args.allow_volatile_wal:
        raise RuntimeError(
            f"work_dir {work_dir} is on volatile filesystem {fs_type!r}; use a persistent btrfs/ext4 path"
        )

    if not args.fake_runtime:
        busybox = pathlib.Path(args.busybox or shutil.which("busybox") or "")
        if not busybox.is_file():
            raise RuntimeError("static busybox binary required (pass --busybox)")
        image_dir = work_dir / "image"
        index = build_oci_image(busybox, image_dir, marker=POD_MARKER)
        cni_bin = ensure_cni_plugins(work_dir, pathlib.Path(args.cni_bin_dir) if args.cni_bin_dir else None)
        cni_conf, cni_ipam = write_cni_config(work_dir)
    else:
        index = {}
        cni_bin = work_dir / "cni-bin"
        cni_conf = work_dir / "cni" / "net.d"
        cni_ipam = work_dir / "cni" / "ipam"

    summary = {
        "work_dir": str(work_dir),
        "fs_type": fs_type,
        "boot_id": read_boot_id(),
        "image": index,
        "cni_bin_dir": str(cni_bin),
        "cni_conf_dir": str(cni_conf),
        "cni_ipam_dir": str(cni_ipam),
    }
    print(json.dumps(summary))
    return 0


# ---------------------------------------------------------------------------
# Subcommand: run-kill-cycles
# ---------------------------------------------------------------------------


def run_kill_write_storm(
    client: Any,
    *,
    cycle: int,
    writes_per_cycle: int,
    acked_ledger: dict[str, dict[str, Any]],
    rolling_state: dict[str, dict[str, Any]],
    max_acked_rv: int,
    trigger_kill: Any,
    timeout_s: float = 30.0,
    writer_join_timeout_s: float = 15.0,
    num_post_workers: int = 2,
    rolling_keys: tuple[str, ...] = ROLLING_KEYS,
) -> dict[str, Any]:
    """Drive concurrent POST + rolling-PUT writers and fire `trigger_kill()` under lock.

    Invariants enforced:
    - `in_flight_writes` and `put_in_flight_writes` ONLY count active uncompleted
      HTTP RPCs on the wire (decremented immediately when HTTP returns/raises,
      strictly before response parsing or ledger updates).
    - Trigger gate requires `acked >= writes_per_cycle`, `put_acks >= 1`,
      `in_flight_writes > 0`, AND `put_in_flight_writes > 0`, verified under lock
      immediately before calling `trigger_kill()`.
    - Every writer thread catches ALL `Exception`s, appends to `fatal_errors`,
      and sets `abort_event` + `stop_writers` so no dead writer is ever masked.
    """
    cycle_acked_count = 0
    cycle_put_acks = 0
    cycle_uncertain: dict[str, dict[str, Any]] = {}
    acked_ops_delta = 0
    uncertain_ops_delta = 0
    uncertain_puts_delta = 0
    in_flight_writes = 0
    put_in_flight_writes = 0
    fatal_errors: list[str] = []
    lock = threading.Lock()
    cond = threading.Condition(lock)
    stop_writers = threading.Event()
    abort_event = threading.Event()
    kill_triggered = threading.Event()
    seq_counter = [0]

    def _record_fatal(msg: str) -> None:
        with lock:
            fatal_errors.append(msg)
            abort_event.set()
            stop_writers.set()
            cond.notify_all()

    def post_worker(worker_id: int) -> None:
        nonlocal max_acked_rv, acked_ops_delta, uncertain_ops_delta
        nonlocal cycle_acked_count, in_flight_writes
        try:
            last_rv = 0
            while not stop_writers.is_set() and not abort_event.is_set():
                with lock:
                    if fatal_errors or abort_event.is_set() or stop_writers.is_set():
                        return
                    seq = seq_counter[0]
                    seq_counter[0] += 1
                    cm_name = f"cm-k{cycle:04d}-{seq:04d}"
                    cm_data = make_cm_data(f"k-w{worker_id}", cycle, seq)
                    cycle_uncertain[cm_name] = {
                        "op": "POST",
                        "old_data": None,
                        "new_data": cm_data,
                        "old_rv": 0,
                        "cycle": cycle,
                    }
                    in_flight_writes += 1
                    cond.notify_all()

                transport_exc: BaseException | None = None
                st_code = 0
                raw_body = b""
                try:
                    st_code, raw_body = client.create_configmap_raw(cm_name, cm_data, cycle, timeout=10.0)
                except TRANSPORT_ERRORS as exc:
                    transport_exc = exc
                finally:
                    # Strictly decrement HTTP in-flight counter immediately on RPC return/error,
                    # BEFORE parsing, validation, or ACK state updates!
                    with lock:
                        in_flight_writes -= 1
                        cond.notify_all()

                if transport_exc is not None:
                    with lock:
                        uncertain_ops_delta += 1
                        if not kill_triggered.is_set() and not stop_writers.is_set():
                            fatal_errors.append(
                                f"cycle {cycle}: POST {cm_name} transport error before SIGKILL: {transport_exc}"
                            )
                            abort_event.set()
                            stop_writers.set()
                            cond.notify_all()
                    break

                if st_code in (200, 201):
                    # NEVER catch/downgrade malformed 200/201 to uncertain!
                    try:
                        _cm_obj, rv = parse_acked_write_response(st_code, raw_body, f"cycle {cycle} POST {cm_name}")
                    except ProtocolViolationError as exc:
                        _record_fatal(str(exc))
                        return
                    if last_rv > 0 and rv <= last_rv:
                        _record_fatal(
                            f"cycle {cycle}: sequential POST {cm_name} RV did not advance ({rv} <= {last_rv})"
                        )
                        return
                    last_rv = rv
                    with lock:
                        cycle_uncertain.pop(cm_name, None)
                        acked_ledger[cm_name] = {"data": cm_data, "rv": rv, "cycle": cycle}
                        if rv > max_acked_rv:
                            max_acked_rv = rv
                        acked_ops_delta += 1
                        cycle_acked_count += 1
                        cond.notify_all()
                else:
                    with lock:
                        uncertain_ops_delta += 1
                        if not kill_triggered.is_set() and not stop_writers.is_set():
                            fatal_errors.append(
                                f"cycle {cycle}: POST {cm_name} unexpected HTTP {st_code} before SIGKILL: "
                                f"{raw_body[:200]!r}"
                            )
                            abort_event.set()
                            stop_writers.set()
                            cond.notify_all()
                    break
        except Exception as exc:
            _record_fatal(f"cycle {cycle}: POST worker-{worker_id} unexpected {type(exc).__name__}: {exc}")

    def put_worker(rname: str, worker_idx: int) -> None:
        nonlocal max_acked_rv, acked_ops_delta, uncertain_ops_delta, uncertain_puts_delta
        nonlocal cycle_acked_count, cycle_put_acks, in_flight_writes, put_in_flight_writes
        try:
            while not stop_writers.is_set() and not abort_event.is_set():
                with lock:
                    if fatal_errors or abort_event.is_set() or stop_writers.is_set():
                        return
                    cur = rolling_state[rname]
                    old_data = dict(cur["data"])
                    old_rv = int(cur["rv"])
                    next_seq = int(cur["seq"]) + 1
                    cur["seq"] = next_seq
                    new_data = make_cm_data(f"rolling-{worker_idx}", cycle, next_seq)
                    cycle_uncertain[rname] = {
                        "op": "PUT",
                        "old_data": old_data,
                        "new_data": new_data,
                        "old_rv": old_rv,
                        "cycle": cycle,
                    }
                    in_flight_writes += 1
                    put_in_flight_writes += 1
                    cond.notify_all()

                transport_exc: BaseException | None = None
                st_code = 0
                raw_body = b""
                try:
                    st_code, raw_body = client.put_configmap_raw(
                        rname, new_data, cycle, rv=str(old_rv), timeout=10.0
                    )
                except TRANSPORT_ERRORS as exc:
                    transport_exc = exc
                finally:
                    # Strictly decrement HTTP in-flight counters immediately on RPC return/error,
                    # BEFORE parsing, validation, or ACK state updates!
                    with lock:
                        in_flight_writes -= 1
                        put_in_flight_writes -= 1
                        cond.notify_all()

                if transport_exc is not None:
                    with lock:
                        uncertain_ops_delta += 1
                        uncertain_puts_delta += 1
                        if not kill_triggered.is_set() and not stop_writers.is_set():
                            fatal_errors.append(
                                f"cycle {cycle}: PUT {rname} transport error before SIGKILL: {transport_exc}"
                            )
                            abort_event.set()
                            stop_writers.set()
                            cond.notify_all()
                    break

                if st_code in (200, 201):
                    # NEVER catch/downgrade malformed 200/201 to uncertain!
                    try:
                        _cm_obj, new_rv = parse_acked_write_response(
                            st_code, raw_body, f"cycle {cycle} PUT {rname}"
                        )
                    except ProtocolViolationError as exc:
                        _record_fatal(str(exc))
                        return
                    # Sequential PUT must strictly advance predecessor RV!
                    if new_rv <= old_rv:
                        _record_fatal(
                            f"cycle {cycle}: sequential PUT {rname} RV did not advance ({new_rv} <= {old_rv})"
                        )
                        return
                    with lock:
                        cycle_uncertain.pop(rname, None)
                        acked_ledger[rname] = {"data": new_data, "rv": new_rv, "cycle": cycle}
                        rolling_state[rname]["data"] = new_data
                        rolling_state[rname]["rv"] = new_rv
                        if new_rv > max_acked_rv:
                            max_acked_rv = new_rv
                        acked_ops_delta += 1
                        cycle_acked_count += 1
                        cycle_put_acks += 1
                        cond.notify_all()
                else:
                    with lock:
                        uncertain_ops_delta += 1
                        uncertain_puts_delta += 1
                        if not kill_triggered.is_set() and not stop_writers.is_set():
                            fatal_errors.append(
                                f"cycle {cycle}: PUT {rname} unexpected HTTP {st_code} before SIGKILL: "
                                f"{raw_body[:200]!r}"
                            )
                            abort_event.set()
                            stop_writers.set()
                            cond.notify_all()
                    break
        except Exception as exc:
            _record_fatal(f"cycle {cycle}: PUT worker-{worker_idx} ({rname}) unexpected {type(exc).__name__}: {exc}")

    workers = [
        *[
            threading.Thread(target=post_worker, args=(i,), name=f"phase-a-post-{i}", daemon=True)
            for i in range(num_post_workers)
        ],
        *[
            threading.Thread(
                target=put_worker, args=(rname, idx), name=f"phase-a-put-{idx}-{rname}", daemon=True
            )
            for idx, rname in enumerate(rolling_keys)
        ],
    ]
    for w in workers:
        w.start()

    in_flight_at_kill = 0
    put_in_flight_at_kill = 0
    err_snapshot: list[str] = []
    trigger_exc: BaseException | None = None

    deadline = time.monotonic() + timeout_s
    with cond:
        while not fatal_errors and not abort_event.is_set() and not (
            cycle_acked_count >= writes_per_cycle
            and cycle_put_acks >= 1
            and in_flight_writes > 0
            and put_in_flight_writes > 0
        ):
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            cond.wait(timeout=min(rem, 0.25))

        if fatal_errors or abort_event.is_set():
            stop_writers.set()
            err_snapshot = list(fatal_errors) or [f"cycle {cycle}: writer aborted unexpectedly"]
        elif not (
            cycle_acked_count >= writes_per_cycle
            and cycle_put_acks >= 1
            and in_flight_writes > 0
            and put_in_flight_writes > 0
        ):
            stop_writers.set()
            err_snapshot = [
                f"cycle {cycle}: writers did not reach {writes_per_cycle} acks + >=1 PUT + "
                f"in_flight>0 + put_in_flight>0 within {timeout_s:.1f}s "
                f"(acked={cycle_acked_count}, put_acks={cycle_put_acks}, "
                f"in_flight={in_flight_writes}, put_in_flight={put_in_flight_writes})"
            ]
        else:
            # Sample and verify under lock immediately before firing SIGKILL!
            in_flight_at_kill = in_flight_writes
            put_in_flight_at_kill = put_in_flight_writes
            kill_triggered.set()
            try:
                trigger_kill()
            except BaseException as exc:
                trigger_exc = exc
            finally:
                stop_writers.set()

    join_deadline = time.monotonic() + writer_join_timeout_s
    for w in workers:
        w.join(timeout=max(0.0, join_deadline - time.monotonic()))
    stalled_workers = [w.name for w in workers if w.is_alive()]

    if err_snapshot:
        raise RuntimeError("; ".join(err_snapshot))
    if trigger_exc is not None:
        raise trigger_exc
    if stalled_workers:
        raise RuntimeError(
            f"cycle {cycle}: {len(stalled_workers)} writer thread(s) still alive after "
            f"{writer_join_timeout_s:.1f}s join deadline: {stalled_workers}"
        )
    if fatal_errors:
        raise RuntimeError(f"cycle {cycle}: fatal protocol/write error: {fatal_errors[:5]}")

    return {
        "cycle_uncertain": cycle_uncertain,
        "max_acked_rv": max_acked_rv,
        "acked_ops_delta": acked_ops_delta,
        "uncertain_ops_delta": uncertain_ops_delta,
        "uncertain_puts_delta": uncertain_puts_delta,
        "in_flight_at_kill": in_flight_at_kill,
        "put_in_flight_at_kill": put_in_flight_at_kill,
    }


def cmd_run_kill_cycles(args: argparse.Namespace) -> int:
    if args.kill_cycles < 1:
        raise RuntimeError(f"--kill-cycles must be >= 1, got {args.kill_cycles}")
    if args.writes_per_cycle < 1:
        raise RuntimeError(f"--writes-per-cycle must be >= 1, got {args.writes_per_cycle}")

    if not args.fake_runtime and not os.environ.get("RK_CR_INNER"):
        rc = reexec_in_namespace(args)
        if rc != -1:
            return rc

    work_dir = pathlib.Path(args.work_dir)
    bin_dir = pathlib.Path(args.bin_dir)
    data_dir = work_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    tls_dir = work_dir / "tls"
    logs_dir = work_dir / "harness-logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    kubeconfig = data_dir / "admin.kubeconfig"
    wal_dir = data_dir / "store" / "wal"
    ckpt_dir = data_dir / "store" / "checkpoints"

    if not args.fake_runtime:
        setup_inner_mounts(work_dir)
        run_dir = pathlib.Path("/run/rustkube")
        cg_base = pathlib.Path(os.environ.get("RK_CR_CG_BASE", "/sys/fs/cgroup"))
        cg_rt = cg_base / "rustkube"
        cni_bin = ensure_cni_plugins(work_dir, pathlib.Path(args.cni_bin_dir) if args.cni_bin_dir else None)
        cni_conf, _ = write_cni_config(work_dir)
        reg_srv = start_oci_registry_thread(work_dir / "image", args.reg_port)
    else:
        run_dir = work_dir / "run"
        cg_rt = work_dir / "cg"
        cni_bin = work_dir / "cni-bin"
        cni_conf = work_dir / "cni" / "net.d"
        reg_srv = None

    anchor_proc: subprocess.Popen[bytes] | None = None
    server_proc: subprocess.Popen[bytes] | None = None

    try:
        if not args.fake_runtime:
            log("starting external rustkube-anchor -> rustkube-rt supervisor")
            anchor_proc = start_external_runtime(
                bin_dir=bin_dir,
                run_dir=run_dir,
                data_dir=data_dir,
                cg_rt=cg_rt,
                anchor_name=f"rk-crash-{os.getpid()}",
                log_path=logs_dir / "anchor-rt.log",
            )

        log("starting initial rustkube-server-single")
        server_proc = start_single_node_server(
            bin_dir=bin_dir,
            data_dir=data_dir,
            run_dir=run_dir,
            cni_conf_dir=cni_conf,
            cni_bin_dir=cni_bin,
            api_port=args.api_port,
            metrics_port=args.metrics_port,
            reg_port=args.reg_port,
            wal_segment_mib=args.wal_segment_mib,
            wal_slots=args.wal_slots,
            wal_fdatasync=args.wal_fdatasync,
            allow_volatile_wal=args.allow_volatile_wal,
            fake_runtime=args.fake_runtime,
            log_path=logs_dir / "server-000.log",
        )
        client = wait_server_ready(server_proc, kubeconfig, tls_dir)
        wal_info_initial = inspect_wal_state(wal_dir, ckpt_dir, require_nonempty=True)
        log(
            f"initial server ready; WAL fs={wal_info_initial['fs_type']} "
            f"nocow={wal_info_initial['nocow_ok']} frames={wal_info_initial['valid_frames']} "
            f"max_index={wal_info_initial['max_index']}"
        )

        # Create persistent pod and record cgroup-bound baseline identity.
        st, pod_resp = client.create_pod(args.reg_port, POD_NAME, fake_runtime=args.fake_runtime)
        if st not in (200, 201, 409):
            raise RuntimeError(f"create pod failed: HTTP {st} {pod_resp}")
        pod = wait_pod_running(client, fake_runtime=args.fake_runtime)
        cs0 = (pod.get("status") or {})["containerStatuses"][0]
        pod_uid = str(pod["metadata"]["uid"])
        container_id = str(cs0["containerID"])
        pod_log_dir = container_log_dir(data_dir, pod_uid, POD_NAME)

        if not args.fake_runtime:
            pids = find_container_pids_for_pod(pod_uid, container_id)
            if len(pids) != 1:
                raise RuntimeError(f"expected 1 cgroup-bound container pid for {pod_uid}/{container_id}, got {pids}")
            cpid, cstart = pids[0]
            verify_container_namespaces(cpid)
            http_ok = probe_http_pod(pod["status"]["podIP"])
            if http_ok != POD_MARKER:
                raise RuntimeError(f"initial pod HTTP check failed: {http_ok!r}")
            # Wait for at least one initial kubelet readiness probe to land in CRI logs.
            probe_deadline = time.monotonic() + 15.0
            init_probes = 0
            while time.monotonic() < probe_deadline:
                init_probes, _ = inspect_kubelet_probes(pod_log_dir)
                if init_probes >= 1:
                    break
                time.sleep(0.1)
            if init_probes < 1:
                raise RuntimeError(f"initial pod CRI log {pod_log_dir} recorded 0 kubelet readiness probes")
        else:
            cpid, cstart = 0, 0

        baseline = {
            "pod_uid": pod_uid,
            "pod_ip": pod["status"].get("podIP", ""),
            "container_id": container_id,
            "started_at": ((cs0.get("state") or {}).get("running") or {}).get("startedAt", ""),
            "restart_count": cs0.get("restartCount", 0),
            "pid": cpid,
            "starttime": cstart,
        }
        log(f"baseline pod Running+Ready: {baseline}")

        # Ground-truth ledger of every HTTP-acknowledged write.
        acked_ledger: dict[str, dict[str, Any]] = {}
        max_acked_rv = 0
        max_observed_list_rv = 0
        total_acked_ops = 0
        total_uncertain_ops = 0
        total_uncertain_puts = 0
        total_committed_uncertain_puts = 0
        total_rolled_back_uncertain_puts = 0
        min_in_flight_at_kill: int | None = None
        min_put_in_flight_at_kill: int | None = None
        total_in_flight_at_kill = 0
        total_put_in_flight_at_kill = 0
        restart_latencies_ms: list[float] = []

        # Seed rolling ConfigMaps so concurrent PUTs exercise live in-place updates during crashes.
        rolling_state: dict[str, dict[str, Any]] = {}
        for idx, rname in enumerate(ROLLING_KEYS):
            rdata = make_cm_data(f"rolling-{idx}", 0, 0)
            st_r, _resp_r, rv_r = client.create_configmap(rname, rdata, 0)
            if st_r not in (200, 201):
                raise RuntimeError(f"failed to create rolling ConfigMap {rname}: HTTP {st_r}")
            acked_ledger[rname] = {"data": rdata, "rv": rv_r, "cycle": 0}
            rolling_state[rname] = {"data": rdata, "rv": rv_r, "seq": 0}
            if rv_r > max_acked_rv:
                max_acked_rv = rv_r
            total_acked_ops += 1

        t_all_start = time.monotonic()

        for cycle in range(1, args.kill_cycles + 1):
            def _fire_sigkill() -> None:
                if server_proc is None:
                    raise RuntimeError(f"cycle {cycle}: server_proc is unexpectedly None before SIGKILL")
                if server_proc.poll() is not None:
                    raise RuntimeError(
                        f"cycle {cycle}: rustkube-server-single exited prematurely before SIGKILL (rc={server_proc.returncode})"
                    )
                os.kill(server_proc.pid, signal.SIGKILL)

            storm = run_kill_write_storm(
                client,
                cycle=cycle,
                writes_per_cycle=args.writes_per_cycle,
                acked_ledger=acked_ledger,
                rolling_state=rolling_state,
                max_acked_rv=max_acked_rv,
                trigger_kill=_fire_sigkill,
                timeout_s=30.0,
            )
            cycle_uncertain = storm["cycle_uncertain"]
            max_acked_rv = storm["max_acked_rv"]
            total_acked_ops += storm["acked_ops_delta"]
            total_uncertain_ops += storm["uncertain_ops_delta"]
            total_uncertain_puts += storm["uncertain_puts_delta"]
            in_flight_at_kill = storm["in_flight_at_kill"]
            put_in_flight_at_kill = storm["put_in_flight_at_kill"]

            if server_proc is None:
                raise RuntimeError(f"cycle {cycle}: server_proc is unexpectedly None after SIGKILL")
            kill_rc = server_proc.wait(timeout=15.0)
            server_proc = None
            if kill_rc != -signal.SIGKILL:
                raise RuntimeError(
                    f"cycle {cycle}: expected killed server exit status {-signal.SIGKILL} (SIGKILL), got {kill_rc}"
                )

            total_in_flight_at_kill += in_flight_at_kill
            total_put_in_flight_at_kill += put_in_flight_at_kill
            if min_in_flight_at_kill is None or in_flight_at_kill < min_in_flight_at_kill:
                min_in_flight_at_kill = in_flight_at_kill
            if min_put_in_flight_at_kill is None or put_in_flight_at_kill < min_put_in_flight_at_kill:
                min_put_in_flight_at_kill = put_in_flight_at_kill

            # Verify pod survived while control-plane process is completely dead!
            if not args.fake_runtime:
                live_dead = find_container_pids_for_pod(baseline["pod_uid"], baseline["container_id"])
                if live_dead != [(baseline["pid"], baseline["starttime"])]:
                    raise RuntimeError(
                        f"cycle {cycle}: cgroup-bound pod did not survive server kill -9! "
                        f"expected {[(baseline['pid'], baseline['starttime'])]}, got {live_dead}"
                    )
                body_dead = probe_http_pod(baseline["pod_ip"], timeout=2.0)
                if body_dead != POD_MARKER:
                    raise RuntimeError(f"cycle {cycle}: pod HTTP unreachable while server dead: {body_dead!r}")
                # Allow any last pre-SIGKILL TCP probe line to settle, then snapshot probe baseline.
                time.sleep(0.05)
                probes_before, _ = inspect_kubelet_probes(pod_log_dir)
                restart_wall_ns = time.time_ns()
            else:
                probes_before = 0
                restart_wall_ns = 0

            # Restart rustkube-server-single against the SAME data-dir and SAME rt.sock.
            t_restart = time.monotonic()
            server_proc = start_single_node_server(
                bin_dir=bin_dir,
                data_dir=data_dir,
                run_dir=run_dir,
                cni_conf_dir=cni_conf,
                cni_bin_dir=cni_bin,
                api_port=args.api_port,
                metrics_port=args.metrics_port,
                reg_port=args.reg_port,
                wal_segment_mib=args.wal_segment_mib,
                wal_slots=args.wal_slots,
                wal_fdatasync=args.wal_fdatasync,
                allow_volatile_wal=args.allow_volatile_wal,
                fake_runtime=args.fake_runtime,
                log_path=logs_dir / f"server-{cycle:03d}.log",
            )
            client = wait_server_ready(server_proc, kubeconfig, tls_dir)
            restart_ms = (time.monotonic() - t_restart) * 1000.0
            restart_latencies_ms.append(restart_ms)

            # P2-3: Verify EVERY acknowledged key in the FULL ledger on EVERY single kill cycle!
            lst_st, lst = client.list_configmaps()
            if lst_st != 200:
                raise RuntimeError(f"cycle {cycle}: list configmaps failed: HTTP {lst_st}")
            list_rv = parse_positive_int_rv(lst, f"cycle {cycle} list_configmaps")
            obs_map = {item["metadata"]["name"]: item for item in (lst.get("items") or [])}
            errs = verify_ledger_against_items(
                acked_ledger,
                obs_map,
                list_rv,
                max_acked_rv,
                uncertain=cycle_uncertain,
                min_list_rv=max_observed_list_rv,
            )
            if errs:
                raise RuntimeError(f"cycle {cycle}: durability verification FAILED: {errs[:10]}")

            max_acked_rv, rec_stats = reconcile_uncertain_into_acked(
                acked_ledger, cycle_uncertain, obs_map, max_acked_rv
            )
            total_committed_uncertain_puts += rec_stats["committed_puts"]
            total_rolled_back_uncertain_puts += rec_stats["rolled_back_puts"]
            if list_rv > max_observed_list_rv:
                max_observed_list_rv = list_rv

            # Resync rolling ConfigMaps with the authoritative recovered state & RV.
            for rname in ROLLING_KEYS:
                robj = obs_map.get(rname)
                if robj is None:
                    raise RuntimeError(f"cycle {cycle}: rolling ConfigMap {rname} missing after verification")
                rolling_state[rname]["data"] = dict(robj["data"])
                rolling_state[rname]["rv"] = parse_positive_int_rv(robj, f"cycle {cycle} {rname}")

            # Verify running pod genuinely re-adopted by the restarted kubelet (NOT restarted!).
            pod_errs: list[str] = ["not checked"]
            adopt_deadline = time.monotonic() + 15.0
            while time.monotonic() < adopt_deadline:
                pst, cur_pod = client.get_pod(POD_NAME)
                if pst == 200:
                    if args.fake_runtime:
                        if pod_ready_condition(cur_pod) and (cur_pod.get("status") or {}).get("phase") == "Running":
                            pod_errs = []
                            break
                        pod_errs = [f"fake pod not Running+Ready: {cur_pod.get('status')}"]
                    else:
                        live_pids = find_container_pids_for_pod(baseline["pod_uid"], baseline["container_id"])
                        body_now = probe_http_pod(baseline["pod_ip"], timeout=2.0)
                        probes_now, latest_probe_ns = inspect_kubelet_probes(pod_log_dir)
                        pod_errs = verify_pod_readoption(
                            baseline,
                            cur_pod,
                            live_pids,
                            body_now,
                            probes_before=probes_before,
                            probes_after=probes_now,
                            latest_probe_ns=latest_probe_ns,
                            min_probe_ns=restart_wall_ns,
                        )
                        if not pod_errs:
                            break
                time.sleep(0.1)
            if pod_errs:
                raise RuntimeError(f"cycle {cycle}: pod re-adoption FAILED: {pod_errs}")

            if cycle == 1 or cycle % 10 == 0 or cycle == args.kill_cycles:
                log(
                    f"kill-9 cycle {cycle}/{args.kill_cycles} OK "
                    f"(restart={restart_ms:.0f}ms, acked_total={len(acked_ledger)} keys/{total_acked_ops} ops, "
                    f"in_flight={in_flight_at_kill}, rv={list_rv}, pod_pid={baseline['pid']} restarts=0)"
                )

        # Final WAL NOCOW + binary progress check after all kill -9 cycles (P2-2).
        wal_info_after = inspect_wal_state(wal_dir, ckpt_dir, require_nonempty=True)
        if wal_info_after["max_index"] <= wal_info_initial["max_index"]:
            raise RuntimeError(
                f"WAL max_index did not advance across {args.kill_cycles} kill cycles: "
                f"initial={wal_info_initial['max_index']} after={wal_info_after['max_index']}"
            )

        # Save durable ledger JSON so Phase B (power cuts) can continue verifying every key!
        ledger_out = {
            "acked": acked_ledger,
            "max_acked_rv": max_acked_rv,
            "max_observed_list_rv": max_observed_list_rv,
            "total_acked_ops": total_acked_ops,
            "total_uncertain_ops": total_uncertain_ops,
            "wal_max_index": wal_info_after["max_index"],
            "rolling_keys": list(ROLLING_KEYS),
            "baseline_pod": baseline,
        }
        ledger_path = pathlib.Path(args.ledger_out) if args.ledger_out else (work_dir / "ledger.json")
        ledger_path.write_text(json.dumps(ledger_out))

        elapsed = time.monotonic() - t_all_start
        summary = {
            "phase": "kill-9",
            "kill_cycles_passed": args.kill_cycles,
            "unique_acked_keys": len(acked_ledger),
            "total_acked_ops": total_acked_ops,
            "total_uncertain_ops": total_uncertain_ops,
            "total_uncertain_puts": total_uncertain_puts,
            "uncertain_puts_committed": total_committed_uncertain_puts,
            "uncertain_puts_rolled_back": total_rolled_back_uncertain_puts,
            "min_in_flight_at_kill": min_in_flight_at_kill or 0,
            "min_put_in_flight_at_kill": min_put_in_flight_at_kill or 0,
            "avg_in_flight_at_kill": round(total_in_flight_at_kill / args.kill_cycles, 2),
            "total_put_in_flight_at_kill": total_put_in_flight_at_kill,
            "lost_writes": 0,
            "max_acked_rv": max_acked_rv,
            "max_observed_list_rv": max_observed_list_rv,
            "pod_uid": baseline["pod_uid"],
            "pod_pid": baseline["pid"],
            "pod_starttime": baseline["starttime"],
            "pod_container_id": baseline["container_id"],
            "pod_restart_count": 0,
            "wal_initial_index": wal_info_initial["max_index"],
            "wal_final_index": wal_info_after["max_index"],
            "wal_nocow": wal_info_after,
            "checkpoint_files": wal_info_after.get("checkpoint_files", []),
            "restart_ms_min": round(min(restart_latencies_ms), 1) if restart_latencies_ms else 0.0,
            "restart_ms_median": round(sorted(restart_latencies_ms)[len(restart_latencies_ms) // 2], 1)
            if restart_latencies_ms
            else 0.0,
            "restart_ms_max": round(max(restart_latencies_ms), 1) if restart_latencies_ms else 0.0,
            "elapsed_s": round(elapsed, 2),
            "ledger_path": str(ledger_path),
            "boot_id": read_boot_id(),
        }
        print(json.dumps(summary))
        return 0
    finally:
        stop_process_group(server_proc, grace_s=15.0)
        stop_process_group(anchor_proc, grace_s=10.0)
        if reg_srv is not None:
            reg_srv.shutdown()


# ---------------------------------------------------------------------------
# Subcommand: powercut-worker (supervises server + runtime + API bridge in VM)
# ---------------------------------------------------------------------------


def _emit_event(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def cmd_powercut_worker(args: argparse.Namespace) -> int:
    """Bring up single-node server + runtime, verify pod/WAL, bridge API port to host.

    During Phase B, ALL API writes and ground-truth ledger durability checks are
    driven directly by the host orchestrator over an SSH local port forward to
    `127.0.0.1:<api_port>`, which is bridged transparently (raw encrypted TLS
    bytes) into the isolated network namespace.
    """
    if not args.fake_runtime and not os.environ.get("RK_CR_INNER"):
        rc = reexec_in_namespace(args, bridge_api_port=args.api_port)
        if rc != -1:
            return rc

    work_dir = pathlib.Path(args.work_dir)
    bin_dir = pathlib.Path(args.bin_dir)
    data_dir = work_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    tls_dir = work_dir / "tls"
    logs_dir = work_dir / "harness-logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    kubeconfig = data_dir / "admin.kubeconfig"
    wal_dir = data_dir / "store" / "wal"
    ckpt_dir = data_dir / "store" / "checkpoints"

    inner_bridge: SocketBridge | None = None
    if not args.fake_runtime:
        setup_inner_mounts(work_dir)
        run_dir = pathlib.Path("/run/rustkube")
        cg_base = pathlib.Path(os.environ.get("RK_CR_CG_BASE", "/sys/fs/cgroup"))
        cg_rt = cg_base / "rustkube"
        cni_bin = ensure_cni_plugins(work_dir, pathlib.Path(args.cni_bin_dir) if args.cni_bin_dir else None)
        cni_conf, _ = write_cni_config(work_dir)
        reg_srv = start_oci_registry_thread(work_dir / "image", args.reg_port)
        bridge_sock_env = os.environ.get("RK_CR_API_BRIDGE_SOCK", "")
        if bridge_sock_env:
            inner_bridge = SocketBridge.unix_to_tcp(pathlib.Path(bridge_sock_env), args.api_port)
    else:
        run_dir = work_dir / "run"
        cg_rt = work_dir / "cg"
        cni_bin = work_dir / "cni-bin"
        cni_conf = work_dir / "cni" / "net.d"
        reg_srv = None

    anchor_proc: subprocess.Popen[bytes] | None = None
    server_proc: subprocess.Popen[bytes] | None = None

    try:
        if not args.fake_runtime:
            anchor_proc = start_external_runtime(
                bin_dir=bin_dir,
                run_dir=run_dir,
                data_dir=data_dir,
                cg_rt=cg_rt,
                anchor_name=f"rk-pc-{os.getpid()}",
                log_path=logs_dir / f"pc-anchor-{args.cycle:02d}.log",
            )

        t_boot = time.monotonic()
        server_proc = start_single_node_server(
            bin_dir=bin_dir,
            data_dir=data_dir,
            run_dir=run_dir,
            cni_conf_dir=cni_conf,
            cni_bin_dir=cni_bin,
            api_port=args.api_port,
            metrics_port=args.metrics_port,
            reg_port=args.reg_port,
            wal_segment_mib=args.wal_segment_mib,
            wal_slots=args.wal_slots,
            wal_fdatasync=args.wal_fdatasync,
            allow_volatile_wal=args.allow_volatile_wal,
            fake_runtime=args.fake_runtime,
            log_path=logs_dir / f"pc-server-{args.cycle:02d}.log",
        )
        client = wait_server_ready(server_proc, kubeconfig, tls_dir)
        boot_ms = (time.monotonic() - t_boot) * 1000.0
        wal_info = inspect_wal_state(wal_dir, ckpt_dir, require_nonempty=True)

        # Ensure persisted pod recovers cleanly on boot (or create on cycle 1 if Phase A was skipped).
        pst, _ = client.get_pod(POD_NAME)
        if pst == 404:
            if args.expected_pod_uid:
                raise RuntimeError(
                    f"powercut cycle {args.cycle}: persisted pod {POD_NAME} (uid={args.expected_pod_uid}) vanished!"
                )
            cst, cresp = client.create_pod(args.reg_port, POD_NAME, fake_runtime=args.fake_runtime)
            if cst not in (200, 201, 409):
                raise RuntimeError(f"create pod failed: HTTP {cst} {cresp}")
        elif pst != 200:
            raise RuntimeError(f"GET pod failed: HTTP {pst}")

        # P1-5: wait_pod_running enforces Pod Ready condition True + container ready +
        # strict cgroup-bound PID + live HTTP 200 marker!
        pod = wait_pod_running(
            client,
            fake_runtime=args.fake_runtime,
            expected_uid=args.expected_pod_uid or None,
            timeout_s=120.0,
        )
        cs0 = (pod.get("status") or {})["containerStatuses"][0]
        pod_uid = str(pod["metadata"]["uid"])
        cid = str(cs0.get("containerID") or "")
        pids = find_container_pids_for_pod(pod_uid, cid) if not args.fake_runtime else [(0, 0)]
        if not args.fake_runtime and len(pids) != 1:
            raise RuntimeError(f"powercut cycle {args.cycle}: expected 1 cgroup-bound pod PID, got {pids}")

        _emit_event({
            "event": "ready",
            "cycle": args.cycle,
            "boot_id": read_boot_id(),
            "server_boot_ms": round(boot_ms, 1),
            "pod_uid": pod_uid,
            "pod_ip": pod["status"].get("podIP", ""),
            "pod_container_id": cid,
            "pod_pid": pids[0][0] if pids else 0,
            "pod_ready_condition": pod_ready_condition(pod),
            "wal_nocow": wal_info,
            "checkpoint_files": wal_info.get("checkpoint_files", []),
        })

        # Keep server + runtime alive until host sends "stop\n" / closes stdin
        # (for verify-only / clean shutdown) or cuts VM power. Fail loudly if
        # rustkube-server-single crashes unexpectedly before then!
        stop_requested = threading.Event()

        def _watch_stdin() -> None:
            try:
                for line in sys.stdin:
                    if line.strip() == "stop":
                        break
            except Exception:
                pass
            finally:
                stop_requested.set()

        t_in = threading.Thread(target=_watch_stdin, daemon=True)
        t_in.start()

        while not stop_requested.is_set():
            if server_proc.poll() is not None:
                raise RuntimeError(
                    f"powercut cycle {args.cycle}: rustkube-server-single exited unexpectedly (rc={server_proc.returncode})"
                )
            if anchor_proc is not None and anchor_proc.poll() is not None:
                raise RuntimeError(
                    f"powercut cycle {args.cycle}: rustkube-anchor exited unexpectedly (rc={anchor_proc.returncode})"
                )
            stop_requested.wait(timeout=0.1)

        _emit_event({"event": "shutdown", "cycle": args.cycle})
        return 0
    except BaseException as exc:
        if not isinstance(exc, SystemExit):
            try:
                _emit_event({"event": "error", "cycle": args.cycle, "error": f"{type(exc).__name__}: {exc}"})
            except Exception:
                pass
        raise
    finally:
        if inner_bridge is not None:
            inner_bridge.close()
        stop_process_group(server_proc, grace_s=15.0)
        stop_process_group(anchor_proc, grace_s=10.0)
        if reg_srv is not None:
            reg_srv.shutdown()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_prep = sub.add_parser("prepare", help="Build hermetic OCI image & CNI config")
    p_prep.add_argument("--work-dir", required=True)
    p_prep.add_argument("--busybox", default="")
    p_prep.add_argument("--cni-bin-dir", default="")
    p_prep.add_argument("--allow-volatile-wal", action="store_true")
    p_prep.add_argument("--fake-runtime", action="store_true")

    def add_common_run_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--work-dir", required=True)
        p.add_argument("--bin-dir", required=True)
        p.add_argument("--cni-bin-dir", default="")
        p.add_argument("--mode", choices=("auto", "rootless", "root", "none"), default="auto")
        p.add_argument("--api-port", type=int, default=6443)
        p.add_argument("--metrics-port", type=int, default=10260)
        p.add_argument("--reg-port", type=int, default=5000)
        p.add_argument("--wal-segment-mib", type=int, default=16)
        p.add_argument("--wal-slots", type=int, default=4)
        p.add_argument("--wal-fdatasync", action="store_true")
        p.add_argument("--allow-volatile-wal", action="store_true")
        p.add_argument("--fake-runtime", action="store_true")

    p_kill = sub.add_parser("run-kill-cycles", help="Run N kill -9 durability & pod re-adoption cycles")
    add_common_run_args(p_kill)
    p_kill.add_argument("--kill-cycles", type=int, default=100)
    p_kill.add_argument("--writes-per-cycle", type=int, default=8)
    p_kill.add_argument("--ledger-out", default="")

    p_pc = sub.add_parser("powercut-worker", help="In-VM server/runtime supervisor for hard power-cut cycles")
    add_common_run_args(p_pc)
    p_pc.add_argument("--cycle", type=int, required=True)
    p_pc.add_argument("--expected-pod-uid", default="")

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.cmd == "prepare":
        return cmd_prepare(args)
    if args.cmd == "run-kill-cycles":
        return cmd_run_kill_cycles(args)
    if args.cmd == "powercut-worker":
        return cmd_powercut_worker(args)
    raise RuntimeError(f"unknown cmd: {args.cmd}")


if __name__ == "__main__":
    sys.exit(main())
