#!/usr/bin/env python3
"""Upstream Kubernetes `test/cmd/*.sh` compatibility runner for `kctl`.

Python 3 standard-library only.

Subcommands:
  fetch --k8s-version v1.38.0 --dest DIR [--force]
      Sparse-clones kubernetes/kubernetes at the requested tag and reports the
      exact count of `test/cmd/*.sh` files.
  list --k8s-src DIR
      Lists `<file_stem>:<function_name>` for every `run_*_tests` function in
      `test/cmd/*.sh` (excluding `legacy-script.sh` and `util.sh`).
  run --kctl PATH --k8s-src DIR --k8s-bin-dir DIR [--suite PATTERN ...]
      [--timeout-secs 60] [--junit-out FILE] [--report FILE]
      [--compare-go PATH] [--keep-workdir] [--max-suites N]
      [--skip-cluster] [--allow-failures]
      Starts an isolated etcd + kube-apiserver + kube-controller-manager on
      ephemeral loopback ports, exposes `kctl` as `bin/kubectl` first on PATH,
      executes each selected upstream `run_*_tests` via `exec_suite.sh`, and
      emits deterministic JSON + ratchet-compatible JUnit XML reports.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
KUBERNETES_VERSION = "v1.38.0"
KUBERNETES_REPO = "https://github.com/kubernetes/kubernetes.git"
SPARSE_PATHS = (
    "test/cmd",
    "test/fixtures",
    "test/e2e/testing-manifests",
    "hack/lib",
    "hack/make-rules",
    "hack/testdata",
    "staging/src/k8s.io/kubectl/testdata",
    "staging/src/k8s.io/kubectl/examples",
)
EXCLUDED_SCRIPT_FILES = {"legacy-script.sh", "util.sh"}
# Functions matching run_*_tests that are never invoked standalone by upstream
# test/cmd/legacy-script.sh:
# - crd/run_non_native_resource_tests: nested helper called only inside
#   run_crd_tests.
# - get/run_kubectl_response_compression_tests: never invoked in
#   test/cmd/legacy-script.sh; the Table response (~2.8 KiB) is below
#   kube-apiserver's 128 KiB gzip threshold.
NON_STANDALONE_SUITES = frozenset(
    {
        "upstream-cmd/crd/run_non_native_resource_tests",
        "upstream-cmd/get/run_kubectl_response_compression_tests",
    }
)
SUITE_CLASS = "upstream-cmd"
EXIT_SKIPPED = 77
TIMEOUT_EXIT_CODE = 124
SYSTEM_NAMESPACES = frozenset(
    {"default", "kube-system", "kube-public", "kube-node-lease"}
)
# Suites that omit create_and_use_new_namespace even though upstream
# test/cmd/legacy-script.sh runs them after another suite switched the shared
# kubeconfig context to a fresh random namespace. Give them the same fresh
# namespace instead of the default namespace (which contains the built-in
# "kubernetes" service).
NEW_NAMESPACE_PRELUDE_SUITES = frozenset(
    {"create:run_kubectl_create_kustomization_directory_tests"}
)

HERE = Path(__file__).resolve().parent
EXEC_SUITE_SH = HERE / "exec_suite.sh"

# Matches:
#   run_foo_tests() {
#   function run_foo_tests() {
#   function run_foo_tests {
#   run_foo_tests {
_RUN_FUNC_RE = re.compile(
    r"^\s*(?:function\s+)?(run_[A-Za-z0-9_]+_tests)\s*(?:\(\s*\))?\s*\{",
    re.MULTILINE,
)
_XML_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


class RunnerError(RuntimeError):
    """Raised for harness/CLI/environment errors."""


@dataclass
class SuiteResult:
    status: str
    exit_code: int
    duration_ms: float
    output: str


# ---------------------------------------------------------------------------
# Discovery and CLI helpers
# ---------------------------------------------------------------------------


def discover_run_functions(script: Path) -> list[str]:
    try:
        source = script.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise RunnerError(f"cannot read {script}: {exc}") from exc
    names = [match.group(1) for match in _RUN_FUNC_RE.finditer(source)]
    return list(dict.fromkeys(names))


def discover_tests(k8s_src: Path) -> list[dict[str, str]]:
    cmd_dir = k8s_src / "test" / "cmd"
    if not cmd_dir.is_dir():
        raise RunnerError(f"upstream test/cmd directory not found: {cmd_dir}")
    entries: list[dict[str, str]] = []
    for script in sorted(cmd_dir.glob("*.sh"), key=lambda path: path.name):
        if script.name in EXCLUDED_SCRIPT_FILES:
            continue
        stem = script.stem
        for function in discover_run_functions(script):
            suite_id = f"{SUITE_CLASS}/{stem}/{function}"
            if suite_id in NON_STANDALONE_SUITES:
                continue
            entries.append(
                {
                    "file": script.name,
                    "file_stem": stem,
                    "function": function,
                    "id": suite_id,
                }
            )
    entries.sort(key=lambda entry: (entry["file_stem"], entry["function"]))
    return entries


def count_cmd_sh_files(k8s_src: Path) -> int:
    cmd_dir = k8s_src / "test" / "cmd"
    if not cmd_dir.is_dir():
        raise RunnerError(f"upstream test/cmd directory not found: {cmd_dir}")
    return len(list(cmd_dir.glob("*.sh")))


def suite_matches(pattern: str, entry: dict[str, str]) -> bool:
    full = f"{entry['file_stem']}:{entry['function']}"
    candidates = (full, entry["file_stem"], entry["function"], entry["id"])
    if any(ch in pattern for ch in "*?["):
        return any(fnmatch.fnmatchcase(candidate, pattern) for candidate in candidates)
    return any(pattern == candidate or pattern in candidate for candidate in candidates)


def select_tests(
    tests: list[dict[str, str]],
    patterns: list[str] | None,
    max_suites: int | None,
) -> list[dict[str, str]]:
    selected = tests
    if patterns:
        selected = [
            entry
            for entry in tests
            if any(suite_matches(pattern, entry) for pattern in patterns)
        ]
    selected = sorted(selected, key=lambda entry: entry["id"])
    if max_suites is not None:
        if max_suites < 0:
            raise RunnerError("--max-suites must be >= 0")
        selected = selected[:max_suites]
    return selected


def extract_failure_excerpt(output: str, max_lines: int = 40, max_chars: int = 1500) -> str:
    """Return the last max_chars of the last max_lines of combined output."""
    if not output:
        return ""
    lines = output.splitlines()
    tail = lines[-max_lines:] if max_lines > 0 else lines
    text = "\n".join(tail).strip()
    if max_chars > 0 and len(text) > max_chars:
        return text[-max_chars:]
    return text


# ---------------------------------------------------------------------------
# JUnit XML and deterministic JSON report
# ---------------------------------------------------------------------------


def _xml_safe(value: str) -> str:
    return _XML_CONTROL_RE.sub("", value)


def _status_attr(status: str) -> str:
    if status == "pass":
        return "passed"
    if status == "skipped":
        return "skipped"
    return "failed"


def write_junit_xml(
    tests: list[dict[str, Any]], path: Path, suite_name: str = SUITE_CLASS
) -> None:
    ordered = sorted(tests, key=lambda entry: str(entry["id"]))
    failures = sum(1 for entry in ordered if entry.get("status") in ("fail", "timeout"))
    skipped = sum(1 for entry in ordered if entry.get("status") == "skipped")
    total_time = sum(float(entry.get("duration_ms", 0.0)) for entry in ordered) / 1000.0
    root = ET.Element("testsuites")
    suite = ET.SubElement(
        root,
        "testsuite",
        {
            "name": suite_name,
            "tests": str(len(ordered)),
            "failures": str(failures),
            "errors": "0",
            "skipped": str(skipped),
            "time": f"{total_time:.3f}",
        },
    )
    for entry in ordered:
        status = str(entry.get("status", "fail"))
        case = ET.SubElement(
            suite,
            "testcase",
            {
                "classname": suite_name,
                "name": str(entry["id"]),
                "time": f"{float(entry.get('duration_ms', 0.0)) / 1000.0:.3f}",
                "status": _status_attr(status),
            },
        )
        if status in ("fail", "timeout"):
            excerpt = str(entry.get("failure_excerpt") or "")
            default_text = "timeout" if status == "timeout" else "failed"
            message = _xml_safe(excerpt or default_text)
            lines = message.splitlines()
            first_line = lines[0][:300] if lines else message[:300]
            failure = ET.SubElement(case, "failure", {"message": first_line})
            failure.text = message
        elif status == "skipped":
            message = _xml_safe(str(entry.get("failure_excerpt") or "skipped"))
            ET.SubElement(case, "skipped", {"message": message[:300]})
    if hasattr(ET, "indent"):
        ET.indent(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def build_report(tests: list[dict[str, Any]], k8s_version: str) -> dict[str, Any]:
    ordered = sorted(tests, key=lambda entry: str(entry["id"]))
    counts = {
        status: sum(1 for entry in ordered if entry.get("status") == status)
        for status in ("pass", "fail", "timeout", "skipped")
    }
    total = len(ordered)
    pass_rate = round(100.0 * counts["pass"] / total, 2) if total else 0.0
    summary = {
        "total": total,
        "pass": counts["pass"],
        "fail": counts["fail"],
        "timeout": counts["timeout"],
        "skipped": counts["skipped"],
        "k8s_version": k8s_version,
        "pass_rate_pct": pass_rate,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "suite": SUITE_CLASS,
        "k8s_version": k8s_version,
        "summary": summary,
        "tests": ordered,
    }


def write_report_json(report: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def print_summary(report: dict[str, Any]) -> None:
    print(f"{'test_id':<68} {'status':<8} {'duration_ms':>12} {'exit':>5} {'go':<8}")
    for entry in report["tests"]:
        print(
            f"{entry['id']:<68} {str(entry.get('status', '')):<8} "
            f"{float(entry.get('duration_ms', 0.0)):>12.3f} "
            f"{int(entry.get('exit_code', 0)):>5} "
            f"{str(entry.get('go_kubectl_status', '-')):<8}"
        )
    summary = report["summary"]
    print("-" * 106)
    print(
        "Summary: "
        f"pass={summary['pass']} fail={summary['fail']} "
        f"timeout={summary['timeout']} skipped={summary['skipped']} "
        f"total={summary['total']} "
        f"pass_rate={summary['pass_rate_pct']}% "
        f"k8s_version={summary['k8s_version']}"
    )


# ---------------------------------------------------------------------------
# Free loopback ports, TLS material, kubeconfig, cluster processes
# ---------------------------------------------------------------------------


def pick_free_port(used: set[int] | None = None, host: str = "127.0.0.1") -> int:
    if used is None:
        used = set()
    for _ in range(128):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, 0))
            port = int(sock.getsockname()[1])
        if port not in used:
            used.add(port)
            return port
    raise RunnerError(f"unable to allocate a free loopback port on {host}")


def _run_openssl(args: list[str]) -> None:
    proc = subprocess.run(
        ["openssl", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RunnerError(
            f"openssl {' '.join(args)} failed with code {proc.returncode}: "
            f"{proc.stderr.strip()}"
        )


def generate_certs(cert_dir: Path) -> dict[str, Path]:
    if shutil.which("openssl") is None:
        raise RunnerError("openssl is required to generate cluster certificates")
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_key = cert_dir / "ca.key"
    ca_crt = cert_dir / "ca.crt"
    server_key = cert_dir / "apiserver.key"
    server_csr = cert_dir / "apiserver.csr"
    server_crt = cert_dir / "apiserver.crt"
    admin_key = cert_dir / "admin.key"
    admin_csr = cert_dir / "admin.csr"
    admin_crt = cert_dir / "admin.crt"
    sa_key = cert_dir / "sa.key"
    ca_srl = cert_dir / "ca.srl"

    _run_openssl(
        [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "2", "-keyout", str(ca_key), "-out", str(ca_crt),
            "-subj", "/CN=127.0.0.1",
        ]
    )
    _run_openssl(
        [
            "req", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-keyout", str(server_key), "-out", str(server_csr),
            "-subj", "/CN=kube-apiserver",
        ]
    )
    server_ext = cert_dir / "apiserver.ext"
    server_ext.write_text(
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
        "extendedKeyUsage=serverAuth\n",
        encoding="utf-8",
    )
    _run_openssl(
        [
            "x509", "-req", "-in", str(server_csr), "-CA", str(ca_crt),
            "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(server_crt),
            "-days", "2", "-sha256", "-extfile", str(server_ext),
        ]
    )

    _run_openssl(
        [
            "req", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-keyout", str(admin_key), "-out", str(admin_csr),
            "-subj", "/CN=admin/O=system:masters",
        ]
    )
    admin_ext = cert_dir / "admin.ext"
    admin_ext.write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")
    serial_args = ["-CAserial", str(ca_srl)] if ca_srl.exists() else ["-CAcreateserial"]
    _run_openssl(
        [
            "x509", "-req", "-in", str(admin_csr), "-CA", str(ca_crt),
            "-CAkey", str(ca_key), *serial_args, "-out", str(admin_crt),
            "-days", "2", "-sha256", "-extfile", str(admin_ext),
        ]
    )
    _run_openssl(["genrsa", "-out", str(sa_key), "2048"])
    return {
        "ca_crt": ca_crt,
        "ca_key": ca_key,
        "server_crt": server_crt,
        "server_key": server_key,
        "admin_crt": admin_crt,
        "admin_key": admin_key,
        "sa_key": sa_key,
    }


def write_kubeconfig(
    path: Path,
    server: str,
    ca_crt: Path | str,
    client_crt: Path | str,
    client_key: Path | str,
    namespace: str = "default",
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = (
        "apiVersion: v1\n"
        "kind: Config\n"
        "clusters:\n"
        "- cluster:\n"
        f"    certificate-authority: {json.dumps(str(ca_crt))}\n"
        f"    server: {json.dumps(server)}\n"
        "  name: local\n"
        "contexts:\n"
        "- context:\n"
        "    cluster: local\n"
        f"    namespace: {namespace}\n"
        "    user: test-admin\n"
        "  name: test\n"
        "current-context: test\n"
        "users:\n"
        "- name: test-admin\n"
        "  user:\n"
        f"    client-certificate: {json.dumps(str(client_crt))}\n"
        f"    client-key: {json.dumps(str(client_key))}\n"
    )
    path.write_text(content, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def write_skip_kubeconfig(path: Path, server: str = "https://127.0.0.1:6443") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = (
        "apiVersion: v1\n"
        "kind: Config\n"
        "clusters:\n"
        "- cluster:\n"
        f"    server: {json.dumps(server)}\n"
        "    insecure-skip-tls-verify: true\n"
        "  name: local\n"
        "contexts:\n"
        "- context:\n"
        "    cluster: local\n"
        "    namespace: default\n"
        "    user: test-admin\n"
        "  name: test\n"
        "current-context: test\n"
        "users:\n"
        "- name: test-admin\n"
        "  user:\n"
        "    token: skip-cluster\n"
    )
    path.write_text(content, encoding="utf-8")


def _log_tail(path: Path | None, lines: int = 30) -> str:
    if path is None or not path.exists():
        return ""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(content.splitlines()[-lines:])


def wait_for_http(
    url: str,
    *,
    timeout: float,
    name: str,
    process: subprocess.Popen[Any] | None = None,
    log_path: Path | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> None:
    deadline = time.monotonic() + timeout
    last_error: str = ""
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            tail = _log_tail(log_path)
            raise RunnerError(
                f"{name} exited early with code {process.returncode}"
                + (f"; log tail:\n{tail}" if tail else "")
            )
        try:
            request = urllib.request.Request(url)
            with urllib.request.urlopen(
                request, timeout=2.0, context=ssl_context
            ) as response:
                if 200 <= response.status < 300:
                    return
                last_error = f"HTTP {response.status}"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last_error = str(exc)
        time.sleep(0.25)
    tail = _log_tail(log_path)
    raise RunnerError(
        f"timed out after {timeout:.1f}s waiting for {name} at {url}: {last_error}"
        + (f"; log tail:\n{tail}" if tail else "")
    )


class UpstreamCluster:
    def __init__(
        self,
        workdir: Path,
        k8s_bin_dir: Path | None,
        *,
        k8s_src: Path | None = None,
        skip_cluster: bool = False,
    ) -> None:
        self.workdir = workdir
        self.k8s_bin_dir = k8s_bin_dir
        self.k8s_src = k8s_src
        self.skip_cluster = skip_cluster
        self.processes: list[tuple[str, subprocess.Popen[Any], Path]] = []
        self.kubeconfig = workdir / "kubeconfig"
        self.etcd_port = 2379
        self.etcd_peer_port = 2380
        self.api_port = 6443
        self.ctrlmgr_port = 10257

    def start(self) -> None:
        used: set[int] = set()
        self.etcd_port = pick_free_port(used)
        self.etcd_peer_port = pick_free_port(used)
        self.api_port = pick_free_port(used)
        self.ctrlmgr_port = pick_free_port(used)
        server = f"https://127.0.0.1:{self.api_port}"
        if self.skip_cluster:
            write_skip_kubeconfig(self.kubeconfig, server)
            return

        if self.k8s_bin_dir is None:
            raise RunnerError("--k8s-bin-dir is required unless --skip-cluster is set")
        bin_dir = self.workdir / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        for name in ("kube-apiserver", "kube-controller-manager", "etcd"):
            source = self.k8s_bin_dir / name
            if not source.is_file():
                raise RunnerError(f"required upstream binary not found: {source}")
            link = bin_dir / name
            if link.exists() or link.is_symlink():
                link.unlink()
            os.symlink(os.path.abspath(str(source)), link)

        logs = self.workdir / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        certs = generate_certs(self.workdir / "certs")
        write_kubeconfig(
            self.kubeconfig,
            server,
            certs["ca_crt"],
            certs["admin_crt"],
            certs["admin_key"],
        )
        etcd_data = self.workdir / "etcd-data"
        etcd_data.mkdir(parents=True, exist_ok=True)

        etcd_url = f"http://127.0.0.1:{self.etcd_port}"
        etcd_peer_url = f"http://127.0.0.1:{self.etcd_peer_port}"
        etcd_log = logs / "etcd.log"
        etcd_cmd = [
            str(bin_dir / "etcd"),
            "--name", "default",
            "--data-dir", str(etcd_data),
            "--listen-client-urls", etcd_url,
            "--advertise-client-urls", etcd_url,
            "--listen-peer-urls", etcd_peer_url,
            "--initial-advertise-peer-urls", etcd_peer_url,
            "--initial-cluster", f"default={etcd_peer_url}",
            "--initial-cluster-state", "new",
            "--initial-cluster-token", "kctl-upstream-cmd",
        ]
        etcd_proc = self._spawn("etcd", etcd_cmd, etcd_log)
        wait_for_http(
            f"{etcd_url}/health",
            timeout=30.0,
            name="etcd",
            process=etcd_proc,
            log_path=etcd_log,
        )

        apiserver_log = logs / "kube-apiserver.log"
        apiserver_cmd = [
            str(bin_dir / "kube-apiserver"),
            f"--etcd-servers={etcd_url}",
            "--bind-address=127.0.0.1",
            f"--secure-port={self.api_port}",
            "--service-cluster-ip-range=10.0.0.0/24",
            f"--client-ca-file={certs['ca_crt']}",
            f"--tls-cert-file={certs['server_crt']}",
            f"--tls-private-key-file={certs['server_key']}",
            f"--service-account-key-file={certs['sa_key']}",
            f"--service-account-signing-key-file={certs['sa_key']}",
            "--service-account-issuer=https://kubernetes.default.svc",
            "--authorization-mode=RBAC,AlwaysAllow",
            "--enable-admission-plugins=LimitRanger,ResourceQuota",
            "--disable-admission-plugins=ServiceAccount,DefaultStorageClass,"
            "DefaultTolerationSeconds,MutatingAdmissionWebhook,"
            "ValidatingAdmissionWebhook,StorageObjectInUseProtection",
            "--runtime-config=api/v1",
            "--allow-privileged=true",
        ]
        if self.k8s_src is not None:
            token_auth_file = (
                self.k8s_src / "hack" / "testdata" / "auth-tokens.csv"
            )
            if token_auth_file.is_file():
                apiserver_cmd.append(f"--token-auth-file={token_auth_file}")
        apiserver_proc = self._spawn(
            "kube-apiserver", apiserver_cmd, apiserver_log
        )
        api_ssl = ssl.create_default_context(cafile=str(certs["ca_crt"]))
        api_ssl.load_cert_chain(
            certfile=str(certs["admin_crt"]), keyfile=str(certs["admin_key"])
        )
        wait_for_http(
            f"{server}/readyz",
            timeout=120.0,
            name="kube-apiserver",
            process=apiserver_proc,
            log_path=apiserver_log,
            ssl_context=api_ssl,
        )

        ctrlmgr_log = logs / "kube-controller-manager.log"
        ctrlmgr_cmd = [
            str(bin_dir / "kube-controller-manager"),
            f"--kubeconfig={self.kubeconfig}",
            f"--authentication-kubeconfig={self.kubeconfig}",
            f"--authorization-kubeconfig={self.kubeconfig}",
            "--bind-address=127.0.0.1",
            f"--secure-port={self.ctrlmgr_port}",
            "--leader-elect=false",
            f"--tls-cert-file={certs['server_crt']}",
            f"--tls-private-key-file={certs['server_key']}",
            f"--client-ca-file={certs['ca_crt']}",
            f"--cluster-signing-cert-file={certs['ca_crt']}",
            f"--cluster-signing-key-file={certs['ca_key']}",
            # Explicitly disable root-ca-certificate-publisher-controller: omitting the
            # root CA flag is not enough, the controller still publishes
            # kube-root-ca.crt in fresh namespaces (tests expect 0 ConfigMaps).
            "--controllers=*,-root-ca-certificate-publisher-controller",
            f"--service-account-private-key-file={certs['sa_key']}",
        ]
        ctrlmgr_proc = self._spawn(
            "kube-controller-manager", ctrlmgr_cmd, ctrlmgr_log
        )
        wait_for_http(
            f"https://127.0.0.1:{self.ctrlmgr_port}/healthz",
            timeout=45.0,
            name="kube-controller-manager",
            process=ctrlmgr_proc,
            log_path=ctrlmgr_log,
            ssl_context=api_ssl,
        )

    def bootstrap_node(self, kubectl_path: str) -> None:
        """Create the synthetic `127.0.0.1` Node like upstream test-cmd.sh."""
        node_manifest = (
            "{\n"
            '  "kind": "Node",\n'
            '  "apiVersion": "v1",\n'
            '  "metadata": {\n'
            '    "name": "127.0.0.1",\n'
            '    "annotations": {\n'
            '      "save-managers": "true"\n'
            "    }\n"
            "  },\n"
            '  "status": {\n'
            '    "capacity": {\n'
            '      "memory": "1Gi"\n'
            "    }\n"
            "  }\n"
            "}\n"
        )
        cmd = [
            kubectl_path,
            "--kubeconfig",
            str(self.kubeconfig),
            "create",
            "-f",
            "-",
        ]
        proc = subprocess.run(
            cmd,
            input=node_manifest,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RunnerError(
                f"failed to bootstrap synthetic node via {kubectl_path}: "
                f"{(proc.stderr or proc.stdout).strip()}"
            )

    def _cleanup_kubectl(self, kctl_path: str | None = None) -> str | None:
        if self.k8s_bin_dir is not None:
            go_kubectl = self.k8s_bin_dir / "kubectl"
            if go_kubectl.is_file():
                return str(go_kubectl)
        if kctl_path:
            return kctl_path
        linked = self.workdir / "bin" / "kubectl"
        return str(linked) if linked.exists() else None

    def reset_default_namespace(
        self,
        kubeconfig: Path | None = None,
        *,
        failed: bool = False,
        kctl_path: str | None = None,
        timeout: float = 20.0,
    ) -> None:
        """Best-effort reset of the suite kubeconfig's namespace to default.

        On failed/timed-out suites, also delete leftover cluster state so
        subsequent suites are not poisoned: namespaced objects in ``default``,
        non-system namespaces, CRDs, and CSRs. All errors are swallowed.
        """
        kubectl = self._cleanup_kubectl(kctl_path)
        if not kubectl:
            return
        target_kubeconfig = self.kubeconfig if kubeconfig is None else kubeconfig
        env = dict(os.environ)
        env["KUBECONFIG"] = str(target_kubeconfig)

        def _run(args: list[str], *, capture: bool = False) -> str:
            try:
                proc = subprocess.run(
                    [kubectl, *args],
                    env=env,
                    stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    text=capture,
                    timeout=timeout,
                    check=False,
                )
            except Exception:
                return ""
            if capture:
                return proc.stdout or ""
            return ""

        _run(["config", "set-context", "--current", "--namespace=default"])
        if not failed:
            return
        _run(
            [
                "delete",
                "deployments,replicasets,statefulsets,daemonsets,pods,"
                "replicationcontrollers,jobs,cronjobs,configmaps,secrets,"
                "persistentvolumeclaims",
                "--namespace=default",
                "--all",
                "--ignore-not-found=true",
                "--wait=false",
            ]
        )
        _run(
            [
                "delete",
                "roles,rolebindings,ingresses,horizontalpodautoscalers,"
                "poddisruptionbudgets,resourcequotas,limitranges",
                "--namespace=default",
                "--all",
                "--ignore-not-found=true",
                "--wait=false",
            ]
        )
        _run(
            [
                "delete",
                "serviceaccounts",
                "--namespace=default",
                "--field-selector",
                "metadata.name!=default",
                "--ignore-not-found=true",
                "--wait=false",
            ]
        )
        _run(
            [
                "delete",
                "services",
                "--namespace=default",
                "--field-selector",
                "metadata.name!=kubernetes",
                "--ignore-not-found=true",
                "--wait=false",
            ]
        )
        namespace_names = _run(["get", "namespaces", "-o", "name"], capture=True)
        leftover_namespaces: list[str] = []
        for line in namespace_names.splitlines():
            name = line.strip()
            if name.startswith("namespace/"):
                name = name[len("namespace/"):]
            if name and name not in SYSTEM_NAMESPACES:
                leftover_namespaces.append(name)
        if leftover_namespaces:
            _run(
                [
                    "delete",
                    "namespaces",
                    *leftover_namespaces,
                    "--ignore-not-found=true",
                    "--wait=true",
                    "--timeout=15s",
                ]
            )
        _run(
            [
                "delete",
                "customresourcedefinitions",
                "--all",
                "--ignore-not-found=true",
                "--wait=true",
                "--timeout=15s",
            ]
        )
        _run(
            [
                "delete",
                "certificatesigningrequests",
                "--all",
                "--ignore-not-found=true",
                "--wait=true",
                "--timeout=15s",
            ]
        )

    def _spawn(
        self, name: str, cmd: list[str], log_path: Path
    ) -> subprocess.Popen[Any]:
        try:
            with open(log_path, "wb") as log_file:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
        except OSError as exc:
            raise RunnerError(f"failed to start {name}: {exc}") from exc
        self.processes.append((name, proc, log_path))
        return proc

    def stop(self) -> None:
        for _name, proc, _log_path in reversed(self.processes):
            if proc.poll() is not None:
                continue
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                continue
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        self.processes.clear()


def build_base_env(
    k8s_src: Path,
    workdir: Path,
    kubeconfig: Path,
    api_port: int,
    *,
    etcd_port: int = 2379,
    ctrlmgr_port: int = 10257,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    env = dict(os.environ if base_env is None else base_env)
    bin_dir = workdir / "bin"
    env.update(
        {
            "KUBE_ROOT": str(k8s_src),
            "KUBECONFIG": str(kubeconfig),
            "KUBE_API_HOST": "127.0.0.1",
            "API_HOST": "127.0.0.1",
            "KUBE_MASTER_IP": "127.0.0.1",
            "API_PORT": str(api_port),
            "SECURE_API_PORT": str(api_port),
            "KUBE_MASTER_URL": f"https://127.0.0.1:{api_port}",
            "ETCD_HOST": "127.0.0.1",
            "ETCD_PORT": str(etcd_port),
            "SECURE_CTLRMGR_PORT": str(ctrlmgr_port),
            "KUBE_OUTPUT_HOSTBIN": str(bin_dir),
            "KUBE_OUTPUT_BINPATH": str(bin_dir),
            "KUBE_TEMP": str(workdir / "tmp"),
            "TMPDIR": str(workdir / "tmp"),
            "HARNESS_BIN_DIR": str(bin_dir),
            "PATH": f"{bin_dir}:{env.get('PATH', '')}",
            "SUPPORTED_RESOURCES": "*",
            "LANG": "C",
            "PROXY_HOST": "127.0.0.1",
        }
    )
    # Match upstream test-cmd.sh: only LANG=C is set. Keeping LC_ALL or
    # LC_MESSAGES would override the per-command LANG=... locales used by
    # help/run_kubectl_help_tests.
    env.pop("LC_ALL", None)
    env.pop("LC_MESSAGES", None)
    if not env.get("ALLOW_SKEW"):
        env["ALLOW_SKEW"] = "1"
    return env


def _link_kubectl(bin_dir: Path, target: str) -> None:
    link = bin_dir / "kubectl"
    tmp_link = bin_dir / f".kubectl.{os.getpid()}.tmp"
    if tmp_link.exists() or tmp_link.is_symlink():
        tmp_link.unlink()
    os.symlink(os.path.abspath(target), tmp_link)
    os.replace(tmp_link, link)


def _kill_process_group(proc: subprocess.Popen[Any]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def run_suite_process(
    env: dict[str, str], timeout_secs: float, cwd: Path
) -> SuiteResult:
    if not EXEC_SUITE_SH.is_file():
        raise RunnerError(f"missing shell harness wrapper: {EXEC_SUITE_SH}")
    cmd = ["bash", str(EXEC_SUITE_SH)]
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=str(cwd),
            env=env,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
    except OSError as exc:
        raise RunnerError(f"failed to start suite wrapper: {exc}") from exc
    timed_out = False
    try:
        output, _ = proc.communicate(timeout=timeout_secs)
        returncode = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_process_group(proc)
        output, _ = proc.communicate()
        returncode = TIMEOUT_EXIT_CODE
    duration_ms = round((time.monotonic() - started) * 1000.0, 3)
    if timed_out:
        status = "timeout"
    elif returncode == 0:
        status = "pass"
    elif returncode == EXIT_SKIPPED:
        status = "skipped"
    else:
        status = "fail"
    return SuiteResult(
        status=status,
        exit_code=returncode,
        duration_ms=duration_ms,
        output=output or "",
    )


def _copy_kubeconfig(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    try:
        target.chmod(0o600)
    except OSError:
        pass


def _safe_suite_name(entry: dict[str, str]) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{entry['file_stem']}__{entry['function']}")


def suite_needs_new_namespace_prelude(entry: dict[str, str]) -> bool:
    return f"{entry['file_stem']}:{entry['function']}" in NEW_NAMESPACE_PRELUDE_SUITES


# ---------------------------------------------------------------------------
# Subcommand implementations
# ---------------------------------------------------------------------------


def cmd_fetch(args: argparse.Namespace) -> int:
    dest = Path(args.dest).resolve()
    if dest.exists():
        if args.force:
            shutil.rmtree(dest)
        elif not (dest / ".git").is_dir():
            raise RunnerError(
                f"--dest exists and is not a git checkout: {dest} (use --force to replace)"
            )
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not (dest / ".git").is_dir():
        clone_cmd = [
            "git", "clone", "--depth", "1", "--filter=blob:none", "--sparse",
            "--branch", args.k8s_version, KUBERNETES_REPO, str(dest),
        ]
        proc = subprocess.run(clone_cmd, text=True, check=False)
        if proc.returncode != 0:
            raise RunnerError(f"git clone failed with code {proc.returncode}")
    sparse_cmd = [
        "git", "-C", str(dest), "sparse-checkout", "set", "--cone", *SPARSE_PATHS,
    ]
    proc = subprocess.run(sparse_cmd, text=True, check=False)
    if proc.returncode != 0:
        raise RunnerError(f"git sparse-checkout failed with code {proc.returncode}")
    sh_count = count_cmd_sh_files(dest)
    tests = discover_tests(dest)
    print(
        f"fetch: discovered {sh_count} test/cmd/*.sh files "
        f"and {len(tests)} run_*_tests functions in {dest}"
    )
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    tests = discover_tests(Path(args.k8s_src).resolve())
    for entry in tests:
        print(f"{entry['file_stem']}:{entry['function']}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    kctl_abs = os.path.abspath(args.kctl)
    if not Path(kctl_abs).is_file():
        raise RunnerError(f"--kctl binary not found: {kctl_abs}")
    compare_go: str | None = None
    if args.compare_go:
        compare_go = os.path.abspath(args.compare_go)
        if not Path(compare_go).is_file():
            raise RunnerError(f"--compare-go binary not found: {compare_go}")
    k8s_src = Path(args.k8s_src).resolve()
    tests = discover_tests(k8s_src)
    selected = select_tests(tests, args.suite, args.max_suites)
    k8s_bin_dir = Path(args.k8s_bin_dir).resolve()
    timeout_secs = float(args.timeout_secs)
    if timeout_secs <= 0:
        raise RunnerError("--timeout-secs must be > 0")

    if not selected:
        report = build_report([], args.k8s_version)
        if args.junit_out:
            write_junit_xml(report["tests"], Path(args.junit_out))
        if args.report:
            write_report_json(report, Path(args.report))
        print_summary(report)
        return 0

    workdir = Path(tempfile.mkdtemp(prefix="kctl-upstream-cmd-"))
    cluster = UpstreamCluster(
        workdir,
        k8s_bin_dir,
        k8s_src=k8s_src,
        skip_cluster=bool(args.skip_cluster),
    )
    results: list[dict[str, Any]] = []
    try:
        bin_dir = workdir / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        for subdir in ("logs", "tmp", "home", "kubeconfigs"):
            (workdir / subdir).mkdir(parents=True, exist_ok=True)
        _link_kubectl(bin_dir, kctl_abs)
        cluster.start()
        apiserver_crt = workdir / "certs" / "apiserver.crt"
        if apiserver_crt.is_file():
            shutil.copy2(apiserver_crt, workdir / "tmp" / "apiserver.crt")
        if not args.skip_cluster:
            cluster.bootstrap_node(compare_go if compare_go else kctl_abs)
        base_env = build_base_env(
            k8s_src,
            workdir,
            cluster.kubeconfig,
            cluster.api_port,
            etcd_port=cluster.etcd_port,
            ctrlmgr_port=cluster.ctrlmgr_port,
        )

        for entry in selected:
            safe_name = _safe_suite_name(entry)
            suite_home = workdir / "home" / safe_name
            suite_home.mkdir(parents=True, exist_ok=True)
            suite_kubeconfig = workdir / "kubeconfigs" / f"{safe_name}.kubeconfig"
            _copy_kubeconfig(cluster.kubeconfig, suite_kubeconfig)
            new_namespace_prelude = "1" if suite_needs_new_namespace_prelude(entry) else "0"
            env = dict(base_env)
            env.update(
                {
                    "HOME": str(suite_home),
                    "KUBECONFIG": str(suite_kubeconfig),
                    "SUITE_FILE": entry["file"],
                    "SUITE_FUNCTION": entry["function"],
                    "SUITE_NEW_NAMESPACE": new_namespace_prelude,
                }
            )
            result = run_suite_process(env, timeout_secs, workdir)
            kctl_failed = result.status in ("fail", "timeout")
            suite_failed = kctl_failed
            entry_report: dict[str, Any] = {
                "id": entry["id"],
                "status": result.status,
                "duration_ms": result.duration_ms,
                "exit_code": result.exit_code,
                "failure_excerpt": (
                    extract_failure_excerpt(result.output)
                    if result.status in ("fail", "timeout")
                    else ""
                ),
            }
            if not args.skip_cluster:
                # Reset the suite kubeconfig's namespace to default; on failure
                # also clean up cluster leftovers before any Go comparison run.
                cluster.reset_default_namespace(
                    suite_kubeconfig,
                    failed=kctl_failed,
                    kctl_path=kctl_abs,
                )
            if compare_go and kctl_failed:
                go_home = workdir / "home" / f"{safe_name}__go"
                go_home.mkdir(parents=True, exist_ok=True)
                go_kubeconfig = (
                    workdir / "kubeconfigs" / f"{safe_name}__go.kubeconfig"
                )
                _copy_kubeconfig(cluster.kubeconfig, go_kubeconfig)
                go_env = dict(base_env)
                go_env.update(
                    {
                        "HOME": str(go_home),
                        "KUBECONFIG": str(go_kubeconfig),
                        "SUITE_FILE": entry["file"],
                        "SUITE_FUNCTION": entry["function"],
                        "SUITE_NEW_NAMESPACE": new_namespace_prelude,
                    }
                )
                go_failed = False
                try:
                    _link_kubectl(bin_dir, compare_go)
                    go_result = run_suite_process(go_env, timeout_secs, workdir)
                    go_failed = go_result.status in ("fail", "timeout")
                    suite_failed = suite_failed or go_failed
                    entry_report["go_kubectl_status"] = (
                        "pass"
                        if go_result.status in ("pass", "skipped")
                        else go_result.status
                    )
                    entry_report["go_kubectl_failure_excerpt"] = (
                        extract_failure_excerpt(go_result.output)
                        if go_result.status in ("fail", "timeout")
                        else ""
                    )
                finally:
                    _link_kubectl(bin_dir, kctl_abs)
                if not args.skip_cluster:
                    cluster.reset_default_namespace(
                        go_kubeconfig,
                        failed=go_failed,
                        kctl_path=kctl_abs,
                    )
            results.append(entry_report)
    finally:
        cluster.stop()
        if args.keep_workdir:
            print(f"upstream-cmd: kept workdir at {workdir}")
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    report = build_report(results, args.k8s_version)
    if args.junit_out:
        write_junit_xml(report["tests"], Path(args.junit_out))
    if args.report:
        write_report_json(report, Path(args.report))
    print_summary(report)
    if args.allow_failures:
        return 0
    summary = report["summary"]
    return 0 if summary["fail"] == 0 and summary["timeout"] == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Upstream Kubernetes test/cmd/*.sh compatibility runner for kctl"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    fetch_parser = subparsers.add_parser(
        "fetch", help="sparse clone upstream kubernetes test/cmd sources"
    )
    fetch_parser.add_argument(
        "--k8s-version", default=KUBERNETES_VERSION,
        help="upstream Kubernetes git tag/version (default: %(default)s)",
    )
    fetch_parser.add_argument("--dest", required=True, help="destination checkout dir")
    fetch_parser.add_argument(
        "--force", action="store_true", help="replace an existing destination checkout"
    )
    fetch_parser.set_defaults(func=cmd_fetch)

    list_parser = subparsers.add_parser(
        "list", help="list discovered run_*_tests functions"
    )
    list_parser.add_argument("--k8s-src", required=True, help="upstream k8s checkout")
    list_parser.set_defaults(func=cmd_list)

    run_parser = subparsers.add_parser(
        "run", help="run upstream test/cmd suites against kctl"
    )
    run_parser.add_argument("--kctl", required=True, help="path to kctl binary")
    run_parser.add_argument("--k8s-src", required=True, help="upstream k8s checkout")
    run_parser.add_argument(
        "--k8s-bin-dir", required=True,
        help="directory containing kube-apiserver, kube-controller-manager, etcd",
    )
    run_parser.add_argument(
        "--suite", action="append", default=None,
        help="suite pattern (repeatable; substring or glob over file:function/id)",
    )
    run_parser.add_argument(
        "--timeout-secs", type=float, default=60.0,
        help="per-suite timeout in seconds (default: %(default)s)",
    )
    run_parser.add_argument("--junit-out", default=None, help="JUnit XML output path")
    run_parser.add_argument("--report", default=None, help="JSON report output path")
    run_parser.add_argument(
        "--compare-go", default=None,
        help="upstream Go kubectl path used to re-run failing/timed-out suites",
    )
    run_parser.add_argument(
        "--keep-workdir", action="store_true",
        help="keep the isolated temporary workdir on exit",
    )
    run_parser.add_argument(
        "--max-suites", type=int, default=None,
        help="limit the number of selected suites",
    )
    run_parser.add_argument(
        "--skip-cluster", action="store_true",
        help="offline harness-test mode: skip etcd/apiserver/controller startup",
    )
    run_parser.add_argument(
        "--allow-failures", action="store_true",
        help="always exit 0 even if suites fail or time out",
    )
    run_parser.add_argument(
        "--k8s-version", default=KUBERNETES_VERSION,
        help="Kubernetes version recorded in the JSON report (default: %(default)s)",
    )
    run_parser.set_defaults(func=cmd_run)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except RunnerError as exc:
        print(f"upstream-cmd: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
