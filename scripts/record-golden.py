#!/usr/bin/env python3
"""Record verbatim rk-dst golden transcripts against pinned upstream kube-apiserver + etcd.

This script downloads (with SHA256 verification) pinned upstream `kube-apiserver` and
`etcd`/`etcdctl` binaries, launches an ephemeral loopback cluster (single-node etcd +
kube-apiserver with token auth and AlwaysAllow authorization), drives deterministic
Kubernetes REST/watch/subresource scenarios over HTTPS, and writes verbatim JSON
transcripts compatible with `crates/rk-dst/src/oracle.rs`.

Intended to run inside an ephemeral `gboat` sandbox (via `scripts/record-golden.sh`)
or directly inside a sandbox/CI container via `scripts/record-golden.sh --local`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import http.client
import json
import os
import platform
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PINNED_K8S_VERSION = "v1.37.3"
PINNED_ETCD_VERSION = "3.7.3"

K8S_SHA256: dict[tuple[str, str], str] = {
    (
        "v1.37.3",
        "amd64",
    ): "2c834e8bdf2c75ecdf8688634da436eddd972a8222358189171f927ed3356fd9",
    (
        "v1.37.3",
        "arm64",
    ): "b7930e7ef9786181a296bf198315b48615d26b1fab04a416fb2bbbae5f293fcb",
}

ETCD_SHA256: dict[tuple[str, str], str] = {
    (
        "3.7.3",
        "amd64",
    ): "5dfa9cc3b3ce3b4b491fbcc2057d3daa166bcc6676f743fcd20f8e5760cb9775",
    (
        "3.7.3",
        "arm64",
    ): "ce4c08f5f43d99f0d1993552ce2906829c0366077a97e5e52529337f151a29fb",
}

INITIAL_EVENTS_END = "k8s.io/initial-events-end"
AUTH_TOKEN = "rustkube-golden-recorder-token"


def log(msg: str) -> None:
    print(f"[record-golden] {msg}", file=sys.stderr, flush=True)


def detect_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "amd64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    raise RuntimeError(f"Unsupported architecture: {m}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def fetch_text(url: str, timeout: int = 60) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "rustkube-golden-recorder"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8").strip()


def download_verified(url: str, dest: Path, expected_sha256: str) -> None:
    expected = expected_sha256.strip().lower()
    if dest.exists():
        actual = sha256_file(dest)
        if actual == expected:
            log(f"Using cached {dest.name} (sha256 verified: {actual[:12]}...)")
            return
        log(f"Cached {dest.name} sha256 mismatch ({actual} != {expected}); re-downloading")
        dest.unlink()

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + f".tmp.{os.getpid()}")
    try:
        log(f"Downloading {url}")
        req = urllib.request.Request(url, headers={"User-Agent": "rustkube-golden-recorder"})
        with urllib.request.urlopen(req, timeout=300) as resp, tmp.open("wb") as out:
            shutil.copyfileobj(resp, out, length=1024 * 1024)
        actual = sha256_file(tmp)
        if actual != expected:
            raise RuntimeError(
                f"SHA256 mismatch for {url}: expected {expected}, got {actual}"
            )
        os.replace(tmp, dest)
        log(f"Verified {dest.name} (sha256: {actual})")
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def resolve_k8s_sha256(version: str, arch: str, override: str | None) -> str:
    if override:
        return override.strip().lower()
    key = (version, arch)
    if key in K8S_SHA256:
        return K8S_SHA256[key]
    url = f"https://dl.k8s.io/release/{version}/bin/linux/{arch}/kube-apiserver.sha256"
    log(f"Version {version}/{arch} not in pinned table; fetching upstream checksum from {url}")
    return fetch_text(url).split()[0].lower()


def resolve_etcd_sha256(version: str, arch: str, override: str | None) -> str:
    if override:
        return override.strip().lower()
    key = (version, arch)
    if key in ETCD_SHA256:
        return ETCD_SHA256[key]
    url = f"https://github.com/etcd-io/etcd/releases/download/v{version}/SHA256SUMS"
    filename = f"etcd-v{version}-linux-{arch}.tar.gz"
    log(f"Version {version}/{arch} not in pinned table; fetching upstream SHA256SUMS from {url}")
    for line in fetch_text(url).splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].lstrip("*") == filename:
            return parts[0].lower()
    raise RuntimeError(f"Could not find {filename} in {url}")


@dataclass
class Binaries:
    kube_apiserver: Path
    etcd: Path
    etcdctl: Path
    k8s_version_line: str
    etcd_version_line: str


def extract_verified_etcd_binaries(
    etcd_tarball: Path,
    prefix: str,
    targets: list[tuple[str, Path]],
) -> None:
    """Verify cached etcd/etcdctl binaries against the SHA256-verified tarball,
    re-extracting atomically whenever a binary is missing or its SHA256 differs.
    """
    with tarfile.open(etcd_tarball, "r:gz") as tf:
        for member_name, dest_path in targets:
            full_member = f"{prefix}/{member_name}"
            member = tf.getmember(full_member)
            src = tf.extractfile(member)
            if src is None:
                raise RuntimeError(f"Missing {full_member} in {etcd_tarball}")
            existing_sha = (
                sha256_file(dest_path)
                if dest_path.is_file() and not dest_path.is_symlink()
                else None
            )
            tmp = dest_path.with_suffix(f".tmp.{os.getpid()}")
            try:
                h = hashlib.sha256()
                with src, tmp.open("wb") as out:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        h.update(chunk)
                        out.write(chunk)
                expected_sha = h.hexdigest()
                if existing_sha == expected_sha:
                    dest_path.chmod(0o755)
                    log(
                        f"Using cached {dest_path.name} "
                        f"(sha256 verified against tarball: {expected_sha[:12]}...)"
                    )
                    continue
                if existing_sha is not None:
                    log(
                        f"Cached {dest_path.name} sha256 mismatch "
                        f"({existing_sha} != {expected_sha}); re-extracting"
                    )
                actual_tmp_sha = sha256_file(tmp)
                if actual_tmp_sha != expected_sha:
                    raise RuntimeError(
                        f"Extracted {dest_path.name} sha256 mismatch: "
                        f"expected {expected_sha}, got {actual_tmp_sha}"
                    )
                tmp.chmod(0o755)
                os.replace(tmp, dest_path)
                log(f"Extracted verified {dest_path.name} (sha256: {expected_sha})")
            finally:
                if tmp.exists():
                    tmp.unlink(missing_ok=True)


def ensure_binaries(
    bin_dir: Path,
    k8s_version: str,
    etcd_version: str,
    k8s_sha256: str | None,
    etcd_sha256: str | None,
) -> Binaries:
    arch = detect_arch()
    version_dir = bin_dir / f"k8s-{k8s_version}-etcd-{etcd_version}-{arch}"
    version_dir.mkdir(parents=True, exist_ok=True)

    apiserver_path = version_dir / "kube-apiserver"
    k8s_url = f"https://dl.k8s.io/release/{k8s_version}/bin/linux/{arch}/kube-apiserver"
    download_verified(k8s_url, apiserver_path, resolve_k8s_sha256(k8s_version, arch, k8s_sha256))
    apiserver_path.chmod(0o755)

    etcd_tarball = version_dir / f"etcd-v{etcd_version}-linux-{arch}.tar.gz"
    etcd_url = (
        f"https://github.com/etcd-io/etcd/releases/download/v{etcd_version}/"
        f"etcd-v{etcd_version}-linux-{arch}.tar.gz"
    )
    download_verified(etcd_url, etcd_tarball, resolve_etcd_sha256(etcd_version, arch, etcd_sha256))

    etcd_path = version_dir / "etcd"
    etcdctl_path = version_dir / "etcdctl"
    prefix = f"etcd-v{etcd_version}-linux-{arch}"
    extract_verified_etcd_binaries(
        etcd_tarball,
        prefix,
        [("etcd", etcd_path), ("etcdctl", etcdctl_path)],
    )

    k8s_ver = subprocess.check_output([str(apiserver_path), "--version"], text=True).strip()
    if k8s_version not in k8s_ver:
        raise RuntimeError(f"kube-apiserver version mismatch: expected {k8s_version}, got {k8s_ver!r}")

    etcd_ver_out = subprocess.check_output([str(etcd_path), "--version"], text=True).strip()
    etcd_ver_line = etcd_ver_out.splitlines()[0].strip()
    if etcd_version not in etcd_ver_line:
        raise RuntimeError(f"etcd version mismatch: expected {etcd_version}, got {etcd_ver_line!r}")

    log(f"Pinned binaries ready: {k8s_ver} | {etcd_ver_line}")
    return Binaries(
        kube_apiserver=apiserver_path,
        etcd=etcd_path,
        etcdctl=etcdctl_path,
        k8s_version_line=k8s_ver,
        etcd_version_line=etcd_ver_line,
    )


def pick_free_ports(count: int) -> list[int]:
    """Allocate `count` guaranteed-distinct loopback TCP ports by keeping all
    bound sockets open simultaneously until every port has been assigned.
    """
    sockets: list[socket.socket] = []
    try:
        ports: list[int] = []
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            sockets.append(s)
            ports.append(int(s.getsockname()[1]))
        if len(set(ports)) != count:
            raise RuntimeError(f"Failed to allocate {count} distinct loopback ports: {ports}")
        return ports
    finally:
        for s in sockets:
            s.close()


def generate_pki(work_dir: Path) -> dict[str, Path]:
    cert = work_dir / "apiserver.crt"
    key = work_dir / "apiserver.key"
    sa_key = work_dir / "sa.key"
    token_file = work_dir / "tokens.csv"
    ext_cfg = work_dir / "openssl.cnf"
    ext_cfg.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_req\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = kube-apiserver\n"
        "[v3_req]\n"
        "subjectAltName = IP:127.0.0.1,DNS:localhost\n"
        "keyUsage = critical, digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = serverAuth\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-config",
            str(ext_cfg),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "genrsa", "-out", str(sa_key), "2048"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    token_file.write_text(f'{AUTH_TOKEN},admin,1,"system:masters"\n', encoding="utf-8")
    return {"cert": cert, "key": key, "sa_key": sa_key, "token_file": token_file}


def terminate_proc(proc: subprocess.Popen[Any] | None, name: str) -> None:
    if proc is None:
        return
    try:
        pgid: int | None = os.getpgid(proc.pid)
    except ProcessLookupError:
        pgid = None
    if proc.poll() is not None and pgid is None:
        return

    def _send(sig: int) -> None:
        try:
            if pgid is not None:
                os.killpg(pgid, sig)
            elif proc.poll() is None:
                proc.send_signal(sig)
        except ProcessLookupError:
            pass

    try:
        _send(signal.SIGTERM)
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        log(f"Force-killing {name} process group (pid={proc.pid})")
        _send(signal.SIGKILL)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
    except BaseException:
        _send(signal.SIGKILL)
        raise


class EphemeralCluster:
    """Single-node etcd + kube-apiserver on ephemeral loopback ports."""

    def __init__(
        self,
        bins: Binaries,
        *,
        watch_cache: bool = True,
        disable_sa_admission: bool = False,
    ) -> None:
        self.bins = bins
        self.watch_cache = watch_cache
        self.disable_sa_admission = disable_sa_admission
        self.work_dir: Path | None = None
        self.etcd_proc: subprocess.Popen[Any] | None = None
        self.api_proc: subprocess.Popen[Any] | None = None
        self.etcd_port: int = 0
        self.peer_port: int = 0
        self.api_port: int = 0
        self.ssl_ctx: ssl.SSLContext | None = None

    def __enter__(self) -> "EphemeralCluster":
        self.work_dir = Path(tempfile.mkdtemp(prefix="rk-golden-cluster-"))
        try:
            pki = generate_pki(self.work_dir)
            self.etcd_port, self.peer_port, self.api_port = pick_free_ports(3)
            etcd_data = self.work_dir / "etcd-data"

            with (self.work_dir / "etcd.log").open("wb") as etcd_log:
                self.etcd_proc = subprocess.Popen(
                    [
                        str(self.bins.etcd),
                        f"--data-dir={etcd_data}",
                        f"--listen-client-urls=http://127.0.0.1:{self.etcd_port}",
                        f"--advertise-client-urls=http://127.0.0.1:{self.etcd_port}",
                        f"--listen-peer-urls=http://127.0.0.1:{self.peer_port}",
                        f"--initial-advertise-peer-urls=http://127.0.0.1:{self.peer_port}",
                        f"--initial-cluster=default=http://127.0.0.1:{self.peer_port}",
                        "--log-level=error",
                    ],
                    stdout=etcd_log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            self._wait_etcd_ready()

            api_args = [
                str(self.bins.kube_apiserver),
                f"--etcd-servers=http://127.0.0.1:{self.etcd_port}",
                "--bind-address=127.0.0.1",
                f"--secure-port={self.api_port}",
                f"--tls-cert-file={pki['cert']}",
                f"--tls-private-key-file={pki['key']}",
                f"--service-account-key-file={pki['sa_key']}",
                f"--service-account-signing-key-file={pki['sa_key']}",
                "--service-account-issuer=https://kubernetes.default.svc",
                f"--token-auth-file={pki['token_file']}",
                "--authorization-mode=AlwaysAllow",
                "--allow-privileged=true",
                f"--watch-cache={'true' if self.watch_cache else 'false'}",
                "--v=1",
            ]
            if self.disable_sa_admission:
                api_args.append("--disable-admission-plugins=ServiceAccount")

            with (self.work_dir / "apiserver.log").open("wb") as api_log:
                self.api_proc = subprocess.Popen(
                    api_args,
                    stdout=api_log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )

            self.ssl_ctx = ssl.create_default_context(cafile=str(pki["cert"]))
            self._wait_apiserver_ready()
            log(
                f"Cluster ready (etcd=:{self.etcd_port}, kube-apiserver=:{self.api_port}, "
                f"watch_cache={self.watch_cache}, disable_sa_admission={self.disable_sa_admission})"
            )
            return self
        except BaseException as exc:
            if not isinstance(exc, KeyboardInterrupt):
                self._dump_logs()
            self.__exit__(type(exc), exc, exc.__traceback__)
            raise

    def _dump_logs(self) -> None:
        if not self.work_dir:
            return
        for name in ("etcd.log", "apiserver.log"):
            p = self.work_dir / name
            if p.exists():
                tail = p.read_text(encoding="utf-8", errors="replace").splitlines()[-40:]
                if tail:
                    log(f"--- tail of {name} ---")
                    for line in tail:
                        print(line, file=sys.stderr)

    def _wait_etcd_ready(self) -> None:
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if self.etcd_proc and self.etcd_proc.poll() is not None:
                raise RuntimeError(f"etcd exited early with code {self.etcd_proc.returncode}")
            res = subprocess.run(
                [
                    str(self.bins.etcdctl),
                    f"--endpoints=http://127.0.0.1:{self.etcd_port}",
                    "endpoint",
                    "health",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if res.returncode == 0:
                return
            time.sleep(0.15)
        raise RuntimeError("Timed out waiting for etcd to become healthy")

    def _wait_apiserver_ready(self) -> None:
        deadline = time.monotonic() + 60.0
        url = f"https://127.0.0.1:{self.api_port}/readyz"
        while time.monotonic() < deadline:
            if self.api_proc and self.api_proc.poll() is not None:
                raise RuntimeError(f"kube-apiserver exited early with code {self.api_proc.returncode}")
            try:
                req = urllib.request.Request(
                    url,
                    headers={"Authorization": f"Bearer {AUTH_TOKEN}"},
                )
                with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=2) as resp:
                    if resp.status == 200:
                        return
            except Exception:
                pass
            time.sleep(0.25)
        raise RuntimeError("Timed out waiting for kube-apiserver /readyz")

    def etcd_revision(self) -> int:
        out = subprocess.check_output(
            [
                str(self.bins.etcdctl),
                f"--endpoints=http://127.0.0.1:{self.etcd_port}",
                "endpoint",
                "status",
                "--write-out=json",
            ],
            text=True,
        )
        data = json.loads(out)
        return int(data[0]["Status"]["header"]["revision"])

    def etcd_compact(self, rev: int) -> None:
        subprocess.run(
            [
                str(self.bins.etcdctl),
                f"--endpoints=http://127.0.0.1:{self.etcd_port}",
                "compact",
                str(rev),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

    def ensure_namespace(self, namespace: str) -> None:
        if namespace == "default":
            return
        url = f"https://127.0.0.1:{self.api_port}/api/v1/namespaces"
        payload = json.dumps(
            {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace}}
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {AUTH_TOKEN}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=15):
                return
        except urllib.error.HTTPError as e:
            if e.code == 409:
                return
            raise

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            try:
                terminate_proc(self.api_proc, "kube-apiserver")
            finally:
                terminate_proc(self.etcd_proc, "etcd")
        finally:
            self.api_proc = None
            self.etcd_proc = None
            if self.work_dir and self.work_dir.exists():
                shutil.rmtree(self.work_dir, ignore_errors=True)


def api_base_path(api_group: str | None) -> str:
    if not api_group or api_group == "v1":
        return "/api/v1"
    return f"/apis/{api_group}"


def resolve_placeholder_token(token: str, responses: list[dict[str, Any]]) -> str:
    if not token.startswith("$rv:"):
        return token
    parts = token[len("$rv:") :].split(":")
    try:
        step_idx = int(parts[0])
    except ValueError:
        return token
    if step_idx < 0 or step_idx >= len(responses):
        raise RuntimeError(f"Placeholder {token!r} references out-of-range step {step_idx}")
    resp = responses[step_idx]
    if len(parts) == 1:
        rv = (resp.get("body") or {}).get("metadata", {}).get("resourceVersion")
        if not isinstance(rv, str):
            raise RuntimeError(f"Placeholder {token!r} could not find body.metadata.resourceVersion")
        return rv
    if len(parts) == 3 and parts[1] == "event":
        ev_idx = int(parts[2])
        events = resp.get("events") or []
        if ev_idx < 0 or ev_idx >= len(events):
            raise RuntimeError(f"Placeholder {token!r} event index {ev_idx} out of range")
        rv = (events[ev_idx].get("object") or {}).get("metadata", {}).get("resourceVersion")
        if not isinstance(rv, str):
            raise RuntimeError(f"Placeholder {token!r} event has no resourceVersion")
        return rv
    raise RuntimeError(f"Unsupported placeholder syntax: {token!r}")


def resolve_placeholders(obj: Any, responses: list[dict[str, Any]]) -> Any:
    if isinstance(obj, str):
        return resolve_placeholder_token(obj, responses)
    if isinstance(obj, list):
        return [resolve_placeholders(x, responses) for x in obj]
    if isinstance(obj, dict):
        return {k: resolve_placeholders(v, responses) for k, v in obj.items()}
    return obj


def max_recorded_rv(responses: list[dict[str, Any]]) -> int | None:
    best: int | None = None

    def consider(val: Any) -> None:
        nonlocal best
        if isinstance(val, str) and val.isdigit():
            n = int(val)
            if best is None or n > best:
                best = n

    for r in responses:
        body = r.get("body")
        if isinstance(body, dict):
            consider((body.get("metadata") or {}).get("resourceVersion"))
            for item in body.get("items") or []:
                if isinstance(item, dict):
                    consider((item.get("metadata") or {}).get("resourceVersion"))
        for ev in r.get("events") or []:
            if isinstance(ev, dict):
                consider(((ev.get("object") or {}).get("metadata") or {}).get("resourceVersion"))
    return best


class RecorderClient:
    """Executes `rk-dst` ApiRequest steps against an EphemeralCluster."""

    def __init__(self, cluster: EphemeralCluster) -> None:
        self.cluster = cluster

    def _http_json(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        url = f"https://127.0.0.1:{self.cluster.api_port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {AUTH_TOKEN}",
            "Accept": "application/json",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, context=self.cluster.ssl_ctx, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                parsed = json.loads(raw) if raw else None
                return {"code": resp.status, "body": parsed}
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8")
            parsed = json.loads(raw) if raw else None
            return {"code": err.code, "body": parsed}

    def _watch(
        self, path: str, *, send_initial_events: bool, socket_timeout: int
    ) -> dict[str, Any]:
        conn = http.client.HTTPSConnection(
            "127.0.0.1",
            self.cluster.api_port,
            timeout=socket_timeout,
            context=self.cluster.ssl_ctx,
        )
        try:
            conn.request(
                "GET",
                path,
                headers={
                    "Authorization": f"Bearer {AUTH_TOKEN}",
                    "Accept": "application/json",
                },
            )
            resp = conn.getresponse()
            if resp.status >= 400:
                raw = resp.read().decode("utf-8")
                return {"code": resp.status, "body": json.loads(raw) if raw else None}

            events: list[dict[str, Any]] = []
            while True:
                line = resp.readline()
                if not line:
                    break
                text = line.decode("utf-8").strip()
                if not text:
                    continue
                ev = json.loads(text)
                events.append(ev)
                ev_type = ev.get("type")
                if ev_type == "ERROR":
                    break
                if send_initial_events and ev_type == "BOOKMARK":
                    ann = (ev.get("object") or {}).get("metadata", {}).get("annotations") or {}
                    if ann.get(INITIAL_EVENTS_END) == "true":
                        break
            return {"code": resp.status, "body": None, "events": events}
        finally:
            conn.close()

    def execute(self, request: dict[str, Any], prior_responses: list[dict[str, Any]]) -> dict[str, Any]:
        req = resolve_placeholders(copy.deepcopy(request), prior_responses)
        verb = req["verb"]

        if verb == "compact":
            target_rev = max_recorded_rv(prior_responses)
            if target_rev is None:
                target_rev = self.cluster.etcd_revision()
            self.cluster.etcd_compact(target_rev)
            return {"code": 200, "body": {}}

        base = api_base_path(req.get("api_group"))
        ns = req["namespace"]
        res = req["resource"]
        sub = req.get("subresource")

        if verb == "create":
            name = req.get("name")
            if name and sub:
                path = f"{base}/namespaces/{ns}/{res}/{name}/{sub}"
            elif name:
                path = f"{base}/namespaces/{ns}/{res}/{name}"
            else:
                path = f"{base}/namespaces/{ns}/{res}"
            return self._http_json("POST", path, req["body"])

        if verb == "get":
            name = req["name"]
            path = f"{base}/namespaces/{ns}/{res}/{name}"
            if sub:
                path = f"{path}/{sub}"
            return self._http_json("GET", path)

        if verb == "update":
            name = req["name"]
            path = f"{base}/namespaces/{ns}/{res}/{name}"
            if sub:
                path = f"{path}/{sub}"
            return self._http_json("PUT", path, req["body"])

        if verb == "delete":
            name = req["name"]
            path = f"{base}/namespaces/{ns}/{res}/{name}"
            if sub:
                path = f"{path}/{sub}"
            rv = req.get("resource_version")
            body = None
            if rv is not None:
                body = {
                    "apiVersion": "v1",
                    "kind": "DeleteOptions",
                    "preconditions": {"resourceVersion": rv},
                }
            return self._http_json("DELETE", path, body)

        if verb == "list":
            params: dict[str, str] = {}
            if req.get("label_selector"):
                params["labelSelector"] = req["label_selector"]
            qs = f"?{urllib.parse.urlencode(params)}" if params else ""
            path = f"{base}/namespaces/{ns}/{res}{qs}"
            return self._http_json("GET", path)

        if verb == "watch":
            send_initial = bool(req.get("send_initial_events", False))
            params = {"watch": "true"}
            if req.get("label_selector"):
                params["labelSelector"] = req["label_selector"]
            if send_initial:
                timeout_seconds = 15
                params["sendInitialEvents"] = "true"
                params["resourceVersionMatch"] = "NotOlderThan"
                params["allowWatchBookmarks"] = "true"
                params["timeoutSeconds"] = str(timeout_seconds)
            else:
                timeout_seconds = 5
                if req.get("resource_version") is not None:
                    params["resourceVersion"] = req["resource_version"]
                params["timeoutSeconds"] = str(timeout_seconds)
            qs = urllib.parse.urlencode(params)
            path = f"{base}/namespaces/{ns}/{res}?{qs}"
            return self._watch(
                path,
                send_initial_events=send_initial,
                socket_timeout=timeout_seconds + 15,
            )

        raise RuntimeError(f"Unsupported verb: {verb!r}")


@dataclass
class Scenario:
    key: str
    filename: str
    name: str
    description: str
    watch_cache: bool
    disable_sa_admission: bool
    namespaces: list[str]
    steps: list[dict[str, Any]]
    source_notes: list[str] = field(default_factory=list)


def minimal_pod(name: str, *, labels: dict[str, str] | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name}
    if labels:
        meta["labels"] = labels
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": meta,
        "spec": {
            "automountServiceAccountToken": False,
            "containers": [
                {
                    "name": "app",
                    "image": "registry.k8s.io/pause:3.10",
                }
            ],
        },
    }


def build_scenarios() -> dict[str, Scenario]:
    scenarios = [
        Scenario(
            key="configmap_crud",
            filename="configmap_crud.json",
            name="configmap-crud-cas",
            description=(
                "Create / AlreadyExists / Get / CAS Update / stale-RV Conflict / "
                "NotFound / List / Delete preconditions. Recorded verbatim from "
                "upstream kube-apiserver; uids, timestamps and managedFields are "
                "normalised away at replay."
            ),
            watch_cache=True,
            disable_sa_admission=False,
            namespaces=["default"],
            steps=[
                {
                    "note": "create",
                    "request": {
                        "verb": "create",
                        "resource": "configmaps",
                        "namespace": "default",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {"name": "app-config", "labels": {"app": "web"}},
                            "data": {"mode": "blue"},
                        },
                    },
                },
                {
                    "note": "create again -> 409 AlreadyExists",
                    "request": {
                        "verb": "create",
                        "resource": "configmaps",
                        "namespace": "default",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {"name": "app-config"},
                            "data": {"mode": "green"},
                        },
                    },
                },
                {
                    "note": "get",
                    "request": {
                        "verb": "get",
                        "resource": "configmaps",
                        "namespace": "default",
                        "name": "app-config",
                    },
                },
                {
                    "note": "CAS update with the create RV",
                    "request": {
                        "verb": "update",
                        "resource": "configmaps",
                        "namespace": "default",
                        "name": "app-config",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {
                                "name": "app-config",
                                "resourceVersion": "$rv:0",
                                "labels": {"app": "web"},
                            },
                            "data": {"mode": "green"},
                        },
                    },
                },
                {
                    "note": "update with the now-stale RV -> 409 Conflict",
                    "request": {
                        "verb": "update",
                        "resource": "configmaps",
                        "namespace": "default",
                        "name": "app-config",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {
                                "name": "app-config",
                                "resourceVersion": "$rv:0",
                            },
                            "data": {"mode": "red"},
                        },
                    },
                },
                {
                    "note": "get missing -> 404",
                    "request": {
                        "verb": "get",
                        "resource": "configmaps",
                        "namespace": "default",
                        "name": "nope",
                    },
                },
                {
                    "note": "list (items omit apiVersion/kind; list RV is cluster-wide)",
                    "request": {
                        "verb": "list",
                        "resource": "configmaps",
                        "namespace": "default",
                    },
                },
                {
                    "note": "delete with stale precondition -> 409",
                    "request": {
                        "verb": "delete",
                        "resource": "configmaps",
                        "namespace": "default",
                        "name": "app-config",
                        "resource_version": "$rv:0",
                    },
                },
                {
                    "note": "delete",
                    "request": {
                        "verb": "delete",
                        "resource": "configmaps",
                        "namespace": "default",
                        "name": "app-config",
                    },
                },
                {
                    "note": "delete again -> 404",
                    "request": {
                        "verb": "delete",
                        "resource": "configmaps",
                        "namespace": "default",
                        "name": "app-config",
                    },
                },
            ],
        ),
        Scenario(
            key="watch_semantics",
            filename="watch_semantics.json",
            name="watch-resume-selector-watchlist-410",
            description=(
                "Watch resume from RV, selector-transition synthesis (DELETED carries "
                "the previous object stamped with the event RV), WatchList initial "
                "events + initial-events-end BOOKMARK, 410 Expired ERROR event after "
                "compaction. Recorded verbatim from upstream kube-apiserver."
            ),
            watch_cache=False,
            disable_sa_admission=False,
            namespaces=["team-a"],
            source_notes=["--watch-cache=false", "compaction via etcdctl"],
            steps=[
                {
                    "request": {
                        "verb": "create",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "body": {
                            "metadata": {"name": "a", "labels": {"tier": "fe"}},
                            "data": {"v": "1"},
                        },
                    },
                },
                {
                    "request": {
                        "verb": "create",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "body": {
                            "metadata": {"name": "b", "labels": {"tier": "be"}},
                            "data": {"v": "1"},
                        },
                    },
                },
                {
                    "note": "resume after a: only b is delivered",
                    "expect_events": [("ADDED", "b")],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "resource_version": "$rv:0",
                    },
                },
                {
                    "note": "move a from tier=fe to tier=be",
                    "request": {
                        "verb": "update",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "name": "a",
                        "body": {
                            "metadata": {
                                "name": "a",
                                "resourceVersion": "$rv:0",
                                "labels": {"tier": "be"},
                            },
                            "data": {"v": "2"},
                        },
                    },
                },
                {
                    "note": "tier=fe watcher sees a selector-exit DELETED carrying the OLD object at the NEW RV",
                    "expect_events": [("DELETED", "a")],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "resource_version": "$rv:1",
                        "label_selector": "tier=fe",
                    },
                },
                {
                    "note": "tier=be watcher sees a selector-enter ADDED",
                    "expect_events": [("ADDED", "a")],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "resource_version": "$rv:1",
                        "label_selector": "tier=be",
                    },
                },
                {
                    "note": "WatchList: sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true",
                    "expect_events": [("ADDED", "a"), ("ADDED", "b"), ("BOOKMARK", None)],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "label_selector": "tier=be",
                        "send_initial_events": True,
                    },
                },
                {
                    "note": "etcdctl compact <current>",
                    "request": {"verb": "compact"},
                },
                {
                    "note": "resume from a compacted RV -> ERROR event with 410 Expired",
                    "expect_events": [("ERROR", None)],
                    "expect_error_code": 410,
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "resource_version": "$rv:0",
                    },
                },
                {
                    "request": {
                        "verb": "delete",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "name": "b",
                    },
                },
                {
                    "note": "resume from WatchList bookmark RV / compaction floor ($rv:6:event:2): DELETED b carries the last object at the deletion RV",
                    "expect_events": [("DELETED", "b")],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "team-a",
                        "resource_version": "$rv:6:event:2",
                    },
                },
            ],
        ),
        Scenario(
            key="watchlist",
            filename="watchlist.json",
            name="watchlist-initial-events-and-resume",
            description=(
                "KEP-3157 WatchList semantics: empty-namespace initial-events-end "
                "BOOKMARK, unfiltered and label-filtered initial ADDED stream + "
                "BOOKMARK, and seamless Watch resume from the BOOKMARK RV via "
                "$rv:N:event:M. Recorded verbatim from upstream kube-apiserver."
            ),
            watch_cache=False,
            disable_sa_admission=False,
            namespaces=["wl-test"],
            source_notes=["--watch-cache=false"],
            steps=[
                {
                    "note": "WatchList on empty namespace still emits initial-events-end BOOKMARK",
                    "expect_events": [("BOOKMARK", None)],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "wl-test",
                        "send_initial_events": True,
                    },
                },
                {
                    "note": "create cm-1 (app=api)",
                    "request": {
                        "verb": "create",
                        "resource": "configmaps",
                        "namespace": "wl-test",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {"name": "cm-1", "labels": {"app": "api"}},
                            "data": {"v": "1"},
                        },
                    },
                },
                {
                    "note": "create cm-2 (app=worker)",
                    "request": {
                        "verb": "create",
                        "resource": "configmaps",
                        "namespace": "wl-test",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {"name": "cm-2", "labels": {"app": "worker"}},
                            "data": {"v": "1"},
                        },
                    },
                },
                {
                    "note": "create cm-3 (app=api)",
                    "request": {
                        "verb": "create",
                        "resource": "configmaps",
                        "namespace": "wl-test",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {"name": "cm-3", "labels": {"app": "api"}},
                            "data": {"v": "1"},
                        },
                    },
                },
                {
                    "note": "unfiltered WatchList streams all 3 objects + initial-events-end BOOKMARK",
                    "expect_events": [
                        ("ADDED", "cm-1"),
                        ("ADDED", "cm-2"),
                        ("ADDED", "cm-3"),
                        ("BOOKMARK", None),
                    ],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "wl-test",
                        "send_initial_events": True,
                    },
                },
                {
                    "note": "selector-filtered WatchList streams matching objects (cm-1, cm-3) + BOOKMARK",
                    "expect_events": [
                        ("ADDED", "cm-1"),
                        ("ADDED", "cm-3"),
                        ("BOOKMARK", None),
                    ],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "wl-test",
                        "label_selector": "app=api",
                        "send_initial_events": True,
                    },
                },
                {
                    "note": "mutate cm-1 after WatchList snapshot",
                    "request": {
                        "verb": "update",
                        "resource": "configmaps",
                        "namespace": "wl-test",
                        "name": "cm-1",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {
                                "name": "cm-1",
                                "resourceVersion": "$rv:1",
                                "labels": {"app": "api"},
                            },
                            "data": {"v": "2"},
                        },
                    },
                },
                {
                    "note": "delete cm-3 after WatchList snapshot",
                    "request": {
                        "verb": "delete",
                        "resource": "configmaps",
                        "namespace": "wl-test",
                        "name": "cm-3",
                    },
                },
                {
                    "note": "resume watch from WatchList bookmark RV ($rv:5:event:2) delivers MODIFIED cm-1 and DELETED cm-3",
                    "expect_events": [("MODIFIED", "cm-1"), ("DELETED", "cm-3")],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "wl-test",
                        "resource_version": "$rv:5:event:2",
                        "label_selector": "app=api",
                    },
                },
            ],
        ),
        Scenario(
            key="compaction_410",
            filename="compaction_410.json",
            name="compaction-410-expired-and-recovery",
            description=(
                "Storage compaction floor boundary and 410 Expired recovery: watch "
                "below compaction floor yields ERROR 410 Expired, watch at the exact "
                "compaction floor succeeds, and relist/WatchList recovery establishes "
                "a fresh cursor for subsequent watches. Recorded verbatim from "
                "upstream kube-apiserver."
            ),
            watch_cache=False,
            disable_sa_admission=False,
            namespaces=["compact-test"],
            source_notes=["--watch-cache=false", "compaction via etcdctl"],
            steps=[
                {
                    "note": "create item-1 v1",
                    "request": {
                        "verb": "create",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {"name": "item-1", "labels": {"tier": "core"}},
                            "data": {"v": "1"},
                        },
                    },
                },
                {
                    "note": "update item-1 v2",
                    "request": {
                        "verb": "update",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "name": "item-1",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {
                                "name": "item-1",
                                "resourceVersion": "$rv:0",
                                "labels": {"tier": "core"},
                            },
                            "data": {"v": "2"},
                        },
                    },
                },
                {
                    "note": "update item-1 v3",
                    "request": {
                        "verb": "update",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "name": "item-1",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {
                                "name": "item-1",
                                "resourceVersion": "$rv:1",
                                "labels": {"tier": "core"},
                            },
                            "data": {"v": "3"},
                        },
                    },
                },
                {
                    "note": "update item-1 v4 (establishes compaction floor strictly past $rv:1 + 1)",
                    "request": {
                        "verb": "update",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "name": "item-1",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {
                                "name": "item-1",
                                "resourceVersion": "$rv:2",
                                "labels": {"tier": "core"},
                            },
                            "data": {"v": "4"},
                        },
                    },
                },
                {
                    "note": "compact storage to step 3 revision",
                    "request": {"verb": "compact"},
                },
                {
                    "note": "watch from compacted RV ($rv:0) -> ERROR 410 Expired",
                    "expect_events": [("ERROR", None)],
                    "expect_error_code": 410,
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "resource_version": "$rv:0",
                    },
                },
                {
                    "note": "watch from compacted RV ($rv:1) -> ERROR 410 Expired",
                    "expect_events": [("ERROR", None)],
                    "expect_error_code": 410,
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "resource_version": "$rv:1",
                    },
                },
                {
                    "note": "watch at exact compaction floor ($rv:3) succeeds with no events",
                    "expect_events": [],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "resource_version": "$rv:3",
                    },
                },
                {
                    "note": "relist after 410 to obtain a fresh RV",
                    "request": {
                        "verb": "list",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                    },
                },
                {
                    "note": "create item-2 after relist",
                    "request": {
                        "verb": "create",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {"name": "item-2", "labels": {"tier": "core"}},
                            "data": {"v": "1"},
                        },
                    },
                },
                {
                    "note": "resume watch from post-compaction list RV ($rv:8) delivers ADDED item-2",
                    "expect_events": [("ADDED", "item-2")],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "resource_version": "$rv:8",
                    },
                },
                {
                    "note": "WatchList recovery after compaction streams live objects + BOOKMARK",
                    "expect_events": [
                        ("ADDED", "item-1"),
                        ("ADDED", "item-2"),
                        ("BOOKMARK", None),
                    ],
                    "request": {
                        "verb": "watch",
                        "resource": "configmaps",
                        "namespace": "compact-test",
                        "send_initial_events": True,
                    },
                },
            ],
        ),
        Scenario(
            key="pods_status",
            filename="pods_status.json",
            name="pods-status-subresource",
            description=(
                "Pod /status subresource isolation and CAS: GET /status, PUT /status "
                "updates status while ignoring spec edits, stale-RV PUT /status -> "
                "409 Conflict, missing pod GET/PUT /status -> 404 NotFound. Recorded "
                "verbatim from upstream kube-apiserver."
            ),
            watch_cache=True,
            disable_sa_admission=True,
            namespaces=["subres-status"],
            source_notes=["--disable-admission-plugins=ServiceAccount"],
            steps=[
                {
                    "note": "create pod (starts in Pending phase)",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-status",
                        "body": minimal_pod("status-demo", labels={"app": "demo"}),
                    },
                },
                {
                    "note": "GET pods/status",
                    "request": {
                        "verb": "get",
                        "resource": "pods",
                        "namespace": "subres-status",
                        "name": "status-demo",
                        "subresource": "status",
                    },
                },
                {
                    "note": "PUT pods/status updates status and ignores attempted spec image change",
                    "request": {
                        "verb": "update",
                        "resource": "pods",
                        "namespace": "subres-status",
                        "name": "status-demo",
                        "subresource": "status",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "status-demo",
                                "namespace": "subres-status",
                                "resourceVersion": "$rv:0",
                                "labels": {"app": "demo"},
                            },
                            "spec": {
                                "automountServiceAccountToken": False,
                                "containers": [
                                    {
                                        "name": "app",
                                        "image": "tampered.invalid/should-be-ignored:latest",
                                    }
                                ],
                            },
                            "status": {
                                "phase": "Running",
                                "podIP": "10.42.0.10",
                                "podIPs": [{"ip": "10.42.0.10"}],
                                "qosClass": "BestEffort",
                                "conditions": [
                                    {
                                        "type": "Ready",
                                        "status": "True",
                                        "lastProbeTime": None,
                                        "lastTransitionTime": "2026-01-01T00:00:00Z",
                                    }
                                ],
                            },
                        },
                    },
                },
                {
                    "note": "GET main pod reflects updated status and original untouched spec",
                    "request": {
                        "verb": "get",
                        "resource": "pods",
                        "namespace": "subres-status",
                        "name": "status-demo",
                    },
                },
                {
                    "note": "PUT pods/status with stale RV -> 409 Conflict",
                    "request": {
                        "verb": "update",
                        "resource": "pods",
                        "namespace": "subres-status",
                        "name": "status-demo",
                        "subresource": "status",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "status-demo",
                                "namespace": "subres-status",
                                "resourceVersion": "$rv:0",
                            },
                            "status": {"phase": "Succeeded"},
                        },
                    },
                },
                {
                    "note": "GET missing pod /status -> 404 NotFound",
                    "request": {
                        "verb": "get",
                        "resource": "pods",
                        "namespace": "subres-status",
                        "name": "missing-pod",
                        "subresource": "status",
                    },
                },
                {
                    "note": "PUT missing pod /status -> 404 NotFound",
                    "request": {
                        "verb": "update",
                        "resource": "pods",
                        "namespace": "subres-status",
                        "name": "missing-pod",
                        "subresource": "status",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "missing-pod",
                                "namespace": "subres-status",
                            },
                            "status": {"phase": "Running"},
                        },
                    },
                },
            ],
        ),
        Scenario(
            key="binding",
            filename="binding.json",
            name="pods-binding-subresource",
            description=(
                "Pod /binding subresource: POST /binding assigns spec.nodeName and "
                "PodScheduled=True condition, re-binding an already bound pod is "
                "rejected, and binding a missing pod returns 404 NotFound. Recorded "
                "verbatim from upstream kube-apiserver."
            ),
            watch_cache=True,
            disable_sa_admission=True,
            namespaces=["subres-binding"],
            source_notes=["--disable-admission-plugins=ServiceAccount"],
            steps=[
                {
                    "note": "create unbound pod",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-binding",
                        "body": minimal_pod("bind-demo", labels={"app": "sched"}),
                    },
                },
                {
                    "note": "POST pods/binding assigns pod to worker-1 -> 201 Status Success",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-binding",
                        "name": "bind-demo",
                        "subresource": "binding",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "Binding",
                            "metadata": {
                                "name": "bind-demo",
                                "namespace": "subres-binding",
                            },
                            "target": {
                                "apiVersion": "v1",
                                "kind": "Node",
                                "name": "worker-1",
                            },
                        },
                    },
                },
                {
                    "note": "GET bound pod shows spec.nodeName=worker-1 and PodScheduled=True",
                    "request": {
                        "verb": "get",
                        "resource": "pods",
                        "namespace": "subres-binding",
                        "name": "bind-demo",
                    },
                },
                {
                    "note": "re-bind already bound pod -> 409 Conflict",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-binding",
                        "name": "bind-demo",
                        "subresource": "binding",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "Binding",
                            "metadata": {
                                "name": "bind-demo",
                                "namespace": "subres-binding",
                            },
                            "target": {
                                "apiVersion": "v1",
                                "kind": "Node",
                                "name": "worker-2",
                            },
                        },
                    },
                },
                {
                    "note": "bind missing pod -> 404 NotFound",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-binding",
                        "name": "no-such-pod",
                        "subresource": "binding",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "Binding",
                            "metadata": {
                                "name": "no-such-pod",
                                "namespace": "subres-binding",
                            },
                            "target": {
                                "apiVersion": "v1",
                                "kind": "Node",
                                "name": "worker-1",
                            },
                        },
                    },
                },
            ],
        ),
        Scenario(
            key="eviction",
            filename="eviction.json",
            name="pods-eviction-subresource",
            description=(
                "Pod /eviction subresource (policy/v1): successful eviction deletes "
                "an unprotected pod, missing-pod eviction returns 404 NotFound, and "
                "eviction blocked by a policy/v1 PodDisruptionBudget with "
                "disruptionsAllowed=0 returns 429 TooManyRequests. Recorded verbatim "
                "from upstream kube-apiserver."
            ),
            watch_cache=True,
            disable_sa_admission=True,
            namespaces=["subres-eviction"],
            source_notes=["--disable-admission-plugins=ServiceAccount"],
            steps=[
                {
                    "note": "create unprotected pod",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-eviction",
                        "body": minimal_pod("evict-free", labels={"app": "free"}),
                    },
                },
                {
                    "note": "POST pods/eviction on unprotected pod -> 201 Status Success",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-eviction",
                        "name": "evict-free",
                        "subresource": "eviction",
                        "body": {
                            "apiVersion": "policy/v1",
                            "kind": "Eviction",
                            "metadata": {
                                "name": "evict-free",
                                "namespace": "subres-eviction",
                            },
                            "deleteOptions": {"gracePeriodSeconds": 0},
                        },
                    },
                },
                {
                    "note": "GET evicted pod -> 404 NotFound",
                    "request": {
                        "verb": "get",
                        "resource": "pods",
                        "namespace": "subres-eviction",
                        "name": "evict-free",
                    },
                },
                {
                    "note": "POST pods/eviction on already-gone pod -> 404 NotFound",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-eviction",
                        "name": "evict-free",
                        "subresource": "eviction",
                        "body": {
                            "apiVersion": "policy/v1",
                            "kind": "Eviction",
                            "metadata": {
                                "name": "evict-free",
                                "namespace": "subres-eviction",
                            },
                        },
                    },
                },
                {
                    "note": "create PDB-protected pod",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-eviction",
                        "body": minimal_pod("evict-guarded", labels={"app": "guarded"}),
                    },
                },
                {
                    "note": "mark guarded pod Running+Ready via pods/status so PDB applies",
                    "request": {
                        "verb": "update",
                        "resource": "pods",
                        "namespace": "subres-eviction",
                        "name": "evict-guarded",
                        "subresource": "status",
                        "body": {
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": "evict-guarded",
                                "namespace": "subres-eviction",
                                "resourceVersion": "$rv:4",
                                "labels": {"app": "guarded"},
                            },
                            "status": {
                                "phase": "Running",
                                "podIP": "10.42.0.20",
                                "podIPs": [{"ip": "10.42.0.20"}],
                                "qosClass": "BestEffort",
                                "conditions": [
                                    {
                                        "type": "Ready",
                                        "status": "True",
                                        "lastProbeTime": None,
                                        "lastTransitionTime": "2026-01-01T00:00:00Z",
                                    }
                                ],
                            },
                        },
                    },
                },
                {
                    "note": "create policy/v1 PodDisruptionBudget for app=guarded",
                    "request": {
                        "verb": "create",
                        "api_group": "policy/v1",
                        "resource": "poddisruptionbudgets",
                        "namespace": "subres-eviction",
                        "body": {
                            "apiVersion": "policy/v1",
                            "kind": "PodDisruptionBudget",
                            "metadata": {
                                "name": "guarded-pdb",
                                "namespace": "subres-eviction",
                            },
                            "spec": {
                                "minAvailable": 1,
                                "selector": {"matchLabels": {"app": "guarded"}},
                            },
                        },
                    },
                },
                {
                    "note": "update PDB status to observedGeneration=1, disruptionsAllowed=0",
                    "request": {
                        "verb": "update",
                        "api_group": "policy/v1",
                        "resource": "poddisruptionbudgets",
                        "namespace": "subres-eviction",
                        "name": "guarded-pdb",
                        "subresource": "status",
                        "body": {
                            "apiVersion": "policy/v1",
                            "kind": "PodDisruptionBudget",
                            "metadata": {
                                "name": "guarded-pdb",
                                "namespace": "subres-eviction",
                                "resourceVersion": "$rv:6",
                            },
                            "status": {
                                "observedGeneration": 1,
                                "disruptionsAllowed": 0,
                                "currentHealthy": 1,
                                "desiredHealthy": 1,
                                "expectedPods": 1,
                            },
                        },
                    },
                },
                {
                    "note": "POST pods/eviction blocked by PDB -> 429 TooManyRequests",
                    "request": {
                        "verb": "create",
                        "resource": "pods",
                        "namespace": "subres-eviction",
                        "name": "evict-guarded",
                        "subresource": "eviction",
                        "body": {
                            "apiVersion": "policy/v1",
                            "kind": "Eviction",
                            "metadata": {
                                "name": "evict-guarded",
                                "namespace": "subres-eviction",
                            },
                        },
                    },
                },
                {
                    "note": "GET guarded pod confirms it was NOT deleted when PDB blocked eviction",
                    "request": {
                        "verb": "get",
                        "resource": "pods",
                        "namespace": "subres-eviction",
                        "name": "evict-guarded",
                    },
                },
            ],
        ),
    ]
    return {s.key: s for s in scenarios}


def verify_watch_drain(
    scenario_key: str,
    step_idx: int,
    step_def: dict[str, Any],
    resp: dict[str, Any],
) -> None:
    req = step_def["request"]
    if req.get("verb") != "watch":
        return
    if resp.get("code") != 200:
        raise RuntimeError(
            f"Scenario {scenario_key!r} step {step_idx}: watch returned HTTP {resp.get('code')} "
            f"instead of 200: {resp.get('body')!r}"
        )
    events = resp.get("events")
    if not isinstance(events, list):
        raise RuntimeError(
            f"Scenario {scenario_key!r} step {step_idx}: watch response missing 'events' list"
        )
    if req.get("send_initial_events"):
        if not events:
            raise RuntimeError(
                f"Scenario {scenario_key!r} step {step_idx}: WatchList drained empty "
                f"(expected initial-events-end BOOKMARK)"
            )
        last = events[-1]
        ann = ((last.get("object") or {}).get("metadata") or {}).get("annotations") or {}
        if last.get("type") != "BOOKMARK" or ann.get(INITIAL_EVENTS_END) != "true":
            raise RuntimeError(
                f"Scenario {scenario_key!r} step {step_idx}: WatchList did not end with "
                f"initial-events-end BOOKMARK (last event: {last!r})"
            )
    expected = step_def.get("expect_events")
    if isinstance(expected, list):
        actual_summary = [
            (
                ev.get("type"),
                ((ev.get("object") or {}).get("metadata") or {}).get("name"),
            )
            for ev in events
        ]
        if len(events) != len(expected):
            raise RuntimeError(
                f"Scenario {scenario_key!r} step {step_idx}: watch drained {len(events)} event(s) "
                f"{actual_summary!r}, expected {len(expected)} {expected!r} "
                f"(note={step_def.get('note')!r})"
            )
        for ev_idx, (ev, (exp_type, exp_name)) in enumerate(zip(events, expected)):
            actual_type = ev.get("type")
            actual_name = ((ev.get("object") or {}).get("metadata") or {}).get("name")
            if actual_type != exp_type:
                raise RuntimeError(
                    f"Scenario {scenario_key!r} step {step_idx} event {ev_idx}: expected type "
                    f"{exp_type!r}, got {actual_type!r} (object={ev.get('object')!r}, "
                    f"note={step_def.get('note')!r})"
                )
            if exp_name is not None and actual_name != exp_name:
                raise RuntimeError(
                    f"Scenario {scenario_key!r} step {step_idx} event {ev_idx}: expected object "
                    f"name {exp_name!r} for {exp_type!r}, got {actual_name!r} "
                    f"(note={step_def.get('note')!r})"
                )
    elif expected is not None and len(events) != expected:
        raise RuntimeError(
            f"Scenario {scenario_key!r} step {step_idx}: watch drained {len(events)} event(s), "
            f"expected {expected} (note={step_def.get('note')!r})"
        )
    expected_err = step_def.get("expect_error_code")
    if expected_err is not None:
        if not events or events[0].get("type") != "ERROR":
            raise RuntimeError(
                f"Scenario {scenario_key!r} step {step_idx}: expected ERROR watch event with code "
                f"{expected_err}, got {events!r}"
            )
        actual_err = (events[0].get("object") or {}).get("code")
        if actual_err != expected_err:
            raise RuntimeError(
                f"Scenario {scenario_key!r} step {step_idx}: expected ERROR code {expected_err}, "
                f"got {actual_err!r}"
            )
    else:
        for ev_idx, ev in enumerate(events):
            if ev.get("type") == "ERROR":
                raise RuntimeError(
                    f"Scenario {scenario_key!r} step {step_idx} event {ev_idx}: unexpected ERROR "
                    f"watch event: {ev!r} (note={step_def.get('note')!r})"
                )


def record_scenario(
    scenario: Scenario, bins: Binaries, *, env_label: str
) -> dict[str, Any]:
    log(f"Recording scenario {scenario.key!r} -> {scenario.filename}")
    with EphemeralCluster(
        bins,
        watch_cache=scenario.watch_cache,
        disable_sa_admission=scenario.disable_sa_admission,
    ) as cluster:
        for ns in scenario.namespaces:
            cluster.ensure_namespace(ns)

        client = RecorderClient(cluster)
        prior_responses: list[dict[str, Any]] = []
        recorded_steps: list[dict[str, Any]] = []

        for idx, step_def in enumerate(scenario.steps):
            req = step_def["request"]
            resp = client.execute(req, prior_responses)
            verify_watch_drain(scenario.key, idx, step_def, resp)
            prior_responses.append(resp)
            entry: dict[str, Any] = {}
            if step_def.get("note"):
                entry["note"] = step_def["note"]
            entry["request"] = req
            entry["response"] = resp
            recorded_steps.append(entry)
            ev_summary = f", {len(resp['events'])} events" if "events" in resp else ""
            log(f"  step {idx}: {req['verb']} -> HTTP {resp['code']}{ev_summary}")

    details = [bins.etcd_version_line, *scenario.source_notes, f"live recording on {env_label}"]
    source = f"kube-apiserver {bins.k8s_version_line} ({', '.join(details)})"
    return {
        "name": scenario.name,
        "source": source,
        "description": scenario.description,
        "steps": recorded_steps,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Record verbatim rk-dst golden transcripts from pinned kube-apiserver + etcd."
    )
    p.add_argument(
        "--scenarios",
        default="all",
        help="Comma-separated scenario keys or 'all' (default: all)",
    )
    p.add_argument(
        "--out-dir",
        type=Path,
        default=Path("crates/rk-dst/tests/golden"),
        help="Directory to write golden JSON fixtures (default: crates/rk-dst/tests/golden)",
    )
    p.add_argument(
        "--bin-dir",
        type=Path,
        default=Path(os.environ.get("GOLDEN_BIN_DIR", "/tmp/rustkube-golden-bin")),
        help="Cache directory for downloaded pinned binaries",
    )
    p.add_argument(
        "--k8s-version",
        default=PINNED_K8S_VERSION,
        help=f"Pinned kube-apiserver version (default: {PINNED_K8S_VERSION})",
    )
    p.add_argument(
        "--etcd-version",
        default=PINNED_ETCD_VERSION,
        help=f"Pinned etcd version without leading 'v' (default: {PINNED_ETCD_VERSION})",
    )
    p.add_argument("--k8s-sha256", default=None, help="Override kube-apiserver SHA256")
    p.add_argument("--etcd-sha256", default=None, help="Override etcd tarball SHA256")
    p.add_argument(
        "--env-label",
        default="gboat",
        help="Recording environment label written into transcript 'source' (default: gboat)",
    )
    p.add_argument("--list", action="store_true", help="List available scenario keys and exit")
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    all_scenarios = build_scenarios()
    if args.list:
        for key, sc in all_scenarios.items():
            print(f"{key}\t{sc.filename}\t{sc.name}")
        return 0

    if args.scenarios == "all":
        selected = list(all_scenarios.values())
    else:
        selected = []
        for raw_key in args.scenarios.split(","):
            key = raw_key.strip()
            if not key:
                continue
            if key not in all_scenarios:
                raise SystemExit(
                    f"Unknown scenario {key!r}. Available: {', '.join(all_scenarios)}"
                )
            selected.append(all_scenarios[key])

    # Ensure clean teardown on SIGTERM/SIGINT so no orphan kube-apiserver/etcd stays behind.
    def _handle_sig(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"Received signal {signum}")

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    bins = ensure_binaries(
        args.bin_dir,
        args.k8s_version,
        args.etcd_version,
        args.k8s_sha256,
        args.etcd_sha256,
    )
    args.out_dir.mkdir(parents=True, exist_ok=True)

    for sc in selected:
        transcript = record_scenario(sc, bins, env_label=args.env_label)
        out_path = args.out_dir / sc.filename
        out_path.write_text(json.dumps(transcript, indent=2) + "\n", encoding="utf-8")
        log(f"Wrote {out_path} ({len(transcript['steps'])} steps)")

    log(f"Done: recorded {len(selected)} golden transcript(s) into {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
