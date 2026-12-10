#!/usr/bin/env python3
"""Phase-1 S test-gate `test-coredns-stock`: Stock CoreDNS runs and resolves Services.

Verifies unmodified upstream stock CoreDNS (`registry.k8s.io/coredns/coredns`)
running as a Deployment + `kube-dns` Service on single-node RustKube
(`rustkube server --single-node --spawn-runtime` with in-process
`rk-controller-manager`, `rk-proxy`, and `rk-cni`):

  1. Unmodified stock CoreDNS (pinned version + digest) authenticates to the
     RustKube apiserver using its projected ServiceAccount token + CA
     (`kube-root-ca.crt` + `KUBERNETES_SERVICE_HOST`/`PORT` + RBAC
     `system:coredns`), syncs informers cleanly (0 informer/watch errors), and
     passes its own `/ready:8181` & `/health:8080` probes.
  2. Pod `/etc/resolv.conf` inside a real `ClusterFirst` workload pod matches:
     - `nameserver <kube-dns-cluster-ip>`
     - `search <ns>.svc.<cluster-domain> svc.<cluster-domain> <cluster-domain>`
     - `options ndots:5`
  3. Real workload pod queries `<kube-dns-cluster-ip>:53` over BOTH UDP and TCP:
     - `A` record for ClusterIP Service and Headless Service (all pod IPs)
     - `SRV` record for ClusterIP Service and Headless Service
     - `PTR` record for ClusterIP Services (`<rev-ip>.in-addr.arpa`)
     - Search-domain short-name resolution via container `/etc/resolv.conf`
  4. Dynamic Service + EndpointSlice create/delete reactivity and sustained
     informer watch/churn stability (with configurable `--soak-seconds`, e.g.
     `86400` for the 24h soak hook).

All remote host, SSH, binary, and work-dir settings are parameterized via CLI
flags. Runtime verdicts never rely on Python `assert` (safe under
`PYTHONOPTIMIZE=1`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from typing import Any

# Official unmodified upstream CoreDNS image (pinned tag + multi-arch index digest).
DEFAULT_COREDNS_VERSION = "v1.13.1"
DEFAULT_COREDNS_DIGEST = (
    "sha256:9b9128672209474da07c91439bf15ed704ae05ad918dd6454e5b6ae14e35fee6"
)
DEFAULT_COREDNS_IMAGE = (
    f"registry.k8s.io/coredns/coredns:{DEFAULT_COREDNS_VERSION}@{DEFAULT_COREDNS_DIGEST}"
)

DEFAULT_CLUSTER_DNS = "10.96.0.10"
DEFAULT_CLUSTER_DOMAIN = "cluster.local"
DEFAULT_POD_CIDR = "10.244.0.0/16"
DEFAULT_CNI_SUBNET = "10.244.0.0/24"
DEFAULT_CNI_GATEWAY = "10.244.0.1"
DEFAULT_CNI_BRIDGE = "rkcd0"
DEFAULT_CNI_NET = "rk-coredns-stock"
DEFAULT_NODE_NAME = "rk-coredns-node"
DEFAULT_TEST_NAMESPACE = "dns-test"

CNI_PLUGINS_VERSION = "v1.9.0"
CNI_PLUGINS_SHA256_AMD64 = (
    "58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"
)
REQUIRED_BINS = (
    "rustkube",
    "rustkube-server-single",
    "rustkube-anchor",
    "rustkube-rt",
    "rustkube-launch",
)
RUN_DIR_PREFIX = "rk-coredns-run-"
COREDNS_REPO = "registry.k8s.io/coredns/coredns"
# A soak counts as the full 24h informer soak only at/after this many seconds.
FULL_SOAK_SECONDS = 86400
PROXY_NFT_TABLE = ("inet", "rustkube_proxy")
# Probe client keeps running for the whole (up to 24h+) soak window.
PROBE_CLIENT_CMD = "while true; do sleep 3600; done"
# `/proc/<pid>/cgroup` (v2) leaf of a rustkube-rt container: `.../pod-<uid>/ctr-<id>`.
CGROUP_POD_CTR_RE = re.compile(r"/pod-([0-9A-Za-z-]+)/ctr-[^/\s]+$")
# CRI log files of one container: live `<attempt>.log` + rotations `<attempt>.log.<ts>`.
CRI_LOG_NAME_RE = re.compile(r"^(\d+)\.log(?:\.(.+))?$")
# Evidence CoreDNS actually started its server and loaded the Corefile.
COREDNS_STARTUP_EVIDENCE = (
    re.compile(r"CoreDNS-\d+\.\d+\.\d+"),
    re.compile(r"plugin/reload: Running configuration"),
)

# RFC 1035 DNS constants.
DNS_TYPE_A = 1
DNS_TYPE_CNAME = 5
DNS_TYPE_PTR = 12
DNS_TYPE_SRV = 33
DNS_CLASS_IN = 1
RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3
RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

# Log patterns indicating CoreDNS informer / watch / auth / loop failures.
COREDNS_ERROR_PATTERNS = (
    re.compile(r"Failed to watch", re.IGNORECASE),
    re.compile(r"Failed to list", re.IGNORECASE),
    re.compile(r"plugin/loop:.*Loop", re.IGNORECASE),
    re.compile(r"Unauthorized|Forbidden", re.IGNORECASE),
    re.compile(r"reflector\.go.*error", re.IGNORECASE),
    re.compile(r"x509:.*certificate", re.IGNORECASE),
)


class VerificationError(RuntimeError):
    """Explicit test-gate failure (never elided by PYTHONOPTIMIZE=1)."""


class FatalVerificationError(VerificationError):
    """A failure no retry can fix: [`wait_until`] re-raises it at once."""


def check(condition: bool, message: str) -> None:
    """Runtime check replacement for `assert` (PYTHONOPTIMIZE=1 safe)."""
    if not condition:
        raise VerificationError(message)


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    sys.stderr.write(f"[{ts}] [coredns-stock] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# Input / safety validators
# ---------------------------------------------------------------------------


def validate_ssh_host(ssh_host: str) -> str:
    """Reject empty, whitespace/control-char, or leading-dash SSH host operands."""
    if not ssh_host:
        raise VerificationError("SSH host must not be empty")
    if ssh_host.startswith("-"):
        raise VerificationError(
            f"invalid --ssh-host {ssh_host!r}: must not start with '-' (SSH option injection guard)"
        )
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in ssh_host):
        raise VerificationError(
            f"invalid --ssh-host {ssh_host!r}: contains whitespace or control characters"
        )
    return ssh_host


def validate_coredns_image(image: str) -> tuple[str, str]:
    """Validate that the CoreDNS image is an unmodified digest-pinned upstream reference."""
    if not image or "@sha256:" not in image:
        raise VerificationError(
            f"--coredns-image must be digest-pinned with '@sha256:<64-hex>' (got {image!r})"
        )
    repo_tag, digest_hex = image.rsplit("@sha256:", 1)
    if len(digest_hex) != 64 or not all(c in "0123456789abcdef" for c in digest_hex):
        raise VerificationError(
            f"--coredns-image has invalid sha256 digest {digest_hex!r}"
        )
    last = repo_tag.rsplit("/", 1)[-1]
    repo = repo_tag.rsplit(":", 1)[0] if ":" in last else repo_tag
    if repo != COREDNS_REPO:
        raise VerificationError(
            f"--coredns-image must point to unmodified upstream registry.k8s.io/coredns/coredns (got {repo_tag!r})"
        )
    return repo_tag, f"sha256:{digest_hex}"


def validate_run_dir_under_base(run_dir: str, base_dir: str) -> str:
    """Ensure run_dir is strictly a unique direct child beneath base_dir."""
    base_clean = base_dir.rstrip("/")
    run_clean = run_dir.rstrip("/")
    if not base_clean or base_clean == "/" or not base_clean.startswith("/"):
        raise VerificationError(f"refusing unsafe --work-dir {base_dir!r}")
    if not run_clean or run_clean == base_clean:
        raise VerificationError(f"run_dir {run_dir!r} must be strictly beneath {base_dir!r}")
    prefix = base_clean + "/" + RUN_DIR_PREFIX
    if not run_clean.startswith(prefix):
        raise VerificationError(
            f"run_dir {run_dir!r} does not start with expected prefix {prefix!r}"
        )
    rel = run_clean[len(base_clean) + 1 :]
    if "/" in rel or rel in (".", "..") or ".." in rel:
        raise VerificationError(
            f"run_dir {run_dir!r} is not a single safe child beneath {base_dir!r}"
        )
    return run_clean


def validate_cli_args(args: argparse.Namespace) -> None:
    """Validate CLI arguments before any remote or node operations."""
    validate_coredns_image(args.coredns_image)
    if args.soak_seconds < 0:
        raise VerificationError(f"--soak-seconds must be >= 0 (got {args.soak_seconds})")
    if args.churn_cycles < 1:
        raise VerificationError(f"--churn-cycles must be >= 1 (got {args.churn_cycles})")
    if not args.work_dir or args.work_dir.rstrip("/") in ("", "/") or not args.work_dir.startswith("/"):
        raise VerificationError(
            f"--work-dir must be a non-root absolute path (got {args.work_dir!r})"
        )
    if not args.node_local and not args.ssh_host:
        raise VerificationError("either --ssh-host <host> or --node-local is required")
    if args.ssh_host:
        validate_ssh_host(args.ssh_host)


# ---------------------------------------------------------------------------
# Pure-Python RFC 1035 DNS wire encoder/decoder (UDP + TCP)
# ---------------------------------------------------------------------------


def encode_dns_name(name: str) -> bytes:
    """Encode a dotted domain name into RFC 1035 wire labels."""
    clean = name.strip(".")
    if not clean:
        return b"\x00"
    out = bytearray()
    for label in clean.split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise VerificationError(f"invalid DNS label {label!r} in {name!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a possibly compressed RFC 1035 domain name, returning (fqdn, next_offset)."""
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen: set[int] = set()
    cur = offset
    while True:
        if cur >= len(packet):
            raise VerificationError("truncated DNS name in response packet")
        if cur in seen:
            raise VerificationError("DNS compression pointer loop detected")
        seen.add(cur)
        length = packet[cur]
        if length == 0:
            if not jumped:
                next_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(packet):
                raise VerificationError("truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[cur + 1]
            if not jumped:
                next_offset = cur + 2
                jumped = True
            cur = ptr
            continue
        if (length & 0xC0) != 0:
            raise VerificationError(f"unsupported DNS label type byte 0x{length:02x}")
        cur += 1
        end = cur + length
        if end > len(packet):
            raise VerificationError("truncated DNS label payload")
        labels.append(packet[cur:end].decode("ascii", errors="replace"))
        cur = end
    fqdn = ".".join(labels) + "." if labels else "."
    return fqdn, next_offset


def build_dns_query(qname: str, qtype: int, txid: int = 0x4242) -> bytes:
    """Build a standard recursive RFC 1035 DNS query packet."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = encode_dns_name(qname) + struct.pack("!HH", qtype, DNS_CLASS_IN)
    return header + question


def parse_dns_response(packet: bytes, expected_txid: int | None = None) -> dict[str, Any]:
    """Parse an RFC 1035 DNS response packet into structured A / SRV / PTR / CNAME records."""
    if len(packet) < 12:
        raise VerificationError(f"DNS response too short ({len(packet)} bytes)")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    if expected_txid is not None and txid != (expected_txid & 0xFFFF):
        raise VerificationError(f"DNS txid mismatch: got 0x{txid:04x}, expected 0x{expected_txid:04x}")
    qr = (flags >> 15) & 1
    if qr != 1:
        raise VerificationError("DNS packet is not a response (QR=0)")
    rcode = flags & 0x0F
    tc = bool((flags >> 9) & 1)
    offset = 12
    for _ in range(qdcount):
        _, offset = decode_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise VerificationError("truncated DNS question section")
        offset += 4

    answers: list[dict[str, Any]] = []
    for _ in range(ancount):
        rname, offset = decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise VerificationError("truncated DNS answer header")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata_end = offset + rdlength
        if rdata_end > len(packet):
            raise VerificationError("truncated DNS answer rdata")
        rec: dict[str, Any] = {
            "name": rname,
            "type": rtype,
            "class": rclass,
            "ttl": ttl,
        }
        if rtype == DNS_TYPE_A and rdlength == 4:
            rec["type_name"] = "A"
            rec["address"] = socket.inet_ntoa(packet[offset:rdata_end])
        elif rtype == DNS_TYPE_PTR:
            rec["type_name"] = "PTR"
            target, _ = decode_dns_name(packet, offset)
            rec["target"] = target
        elif rtype == DNS_TYPE_CNAME:
            rec["type_name"] = "CNAME"
            target, _ = decode_dns_name(packet, offset)
            rec["target"] = target
        elif rtype == DNS_TYPE_SRV and rdlength >= 6:
            rec["type_name"] = "SRV"
            priority, weight, port = struct.unpack("!HHH", packet[offset : offset + 6])
            target, _ = decode_dns_name(packet, offset + 6)
            rec["priority"] = priority
            rec["weight"] = weight
            rec["port"] = port
            rec["target"] = target
        else:
            rec["type_name"] = f"TYPE{rtype}"
            rec["rdata_hex"] = packet[offset:rdata_end].hex()
        answers.append(rec)
        offset = rdata_end

    return {
        "txid": txid,
        "rcode": rcode,
        "rcode_name": RCODE_NAMES.get(rcode, f"RCODE{rcode}"),
        "truncated": tc,
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
        "answers": answers,
    }


def reverse_ipv4_ptr(ip: str) -> str:
    """Convert an IPv4 address like '10.96.0.10' into '10.0.96.10.in-addr.arpa'."""
    octets = ip.strip().split(".")
    if len(octets) != 4:
        raise VerificationError(f"invalid IPv4 address for PTR: {ip!r}")
    for part in octets:
        if not part.isdigit() or not (0 <= int(part) <= 255):
            raise VerificationError(f"invalid IPv4 octet {part!r} in {ip!r}")
    return ".".join(reversed(octets)) + ".in-addr.arpa"


def dns_query_udp(server_ip: str, port: int, qname: str, qtype: int, timeout: float = 3.0) -> dict[str, Any]:
    """Send a single DNS query over UDP and return the parsed response."""
    txid = int(time.monotonic_ns() & 0xFFFF) ^ (qtype << 8)
    txid &= 0xFFFF
    wire = build_dns_query(qname, qtype, txid=txid)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(wire, (server_ip, port))
        data, addr = sock.recvfrom(4096)
    check(
        addr[0] == server_ip and addr[1] == port,
        f"UDP DNS reply came from {addr[0]}:{addr[1]}, expected {server_ip}:{port} (broken DNAT reverse conntrack?)",
    )
    return parse_dns_response(data, expected_txid=txid)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise VerificationError(f"unexpected EOF reading {n} bytes from TCP DNS socket")
        buf.extend(chunk)
    return bytes(buf)


def dns_query_tcp(server_ip: str, port: int, qname: str, qtype: int, timeout: float = 3.0) -> dict[str, Any]:
    """Send a single DNS query over TCP (2-byte length prefix, RFC 1035 §4.2.2)."""
    txid = (int(time.monotonic_ns() & 0xFFFF) ^ (qtype << 8) ^ 0x1357) & 0xFFFF
    wire = build_dns_query(qname, qtype, txid=txid)
    framed = struct.pack("!H", len(wire)) + wire
    with socket.create_connection((server_ip, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(framed)
        resp_len = struct.unpack("!H", _recv_exact(sock, 2))[0]
        data = _recv_exact(sock, resp_len)
    return parse_dns_response(data, expected_txid=txid)


# ---------------------------------------------------------------------------
# Pure validators (unit-tested offline!)
# ---------------------------------------------------------------------------


def validate_pod_resolv_conf(
    content: str,
    expected_nameserver: str,
    expected_namespace: str,
    cluster_domain: str = DEFAULT_CLUSTER_DOMAIN,
) -> dict[str, Any]:
    """Validate that a ClusterFirst pod's /etc/resolv.conf matches Kubernetes contract."""
    nameservers: list[str] = []
    searches: list[str] = []
    options: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        parts = line.split()
        kw = parts[0]
        if kw == "nameserver" and len(parts) >= 2:
            nameservers.append(parts[1])
        elif kw == "search":
            searches.extend(parts[1:])
        elif kw == "options":
            options.extend(parts[1:])

    want_searches = [
        f"{expected_namespace}.svc.{cluster_domain}",
        f"svc.{cluster_domain}",
        cluster_domain,
    ]
    check(
        expected_nameserver in nameservers,
        f"pod /etc/resolv.conf missing nameserver {expected_nameserver!r}; got {nameservers!r} (raw={content!r})",
    )
    check(
        searches[:3] == want_searches,
        f"pod /etc/resolv.conf search mismatch: got {searches!r}, want prefix {want_searches!r} (raw={content!r})",
    )
    check(
        "ndots:5" in options,
        f"pod /etc/resolv.conf missing 'options ndots:5'; got {options!r} (raw={content!r})",
    )
    return {
        "nameservers": nameservers,
        "searches": searches,
        "options": options,
    }


def validate_coredns_resolv_conf_no_loop(content: str, cluster_dns: str) -> list[str]:
    """Ensure CoreDNS pod's dnsPolicy=Default /etc/resolv.conf has no self/loopback loop."""
    nameservers: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        parts = line.split()
        if parts[0] == "nameserver" and len(parts) >= 2:
            nameservers.append(parts[1])
    check(
        cluster_dns not in nameservers,
        f"CoreDNS /etc/resolv.conf must not point at cluster DNS {cluster_dns!r} (loop): {nameservers!r}",
    )
    for ns in nameservers:
        check(
            not ns.startswith("127.") and ns != "::1",
            f"CoreDNS /etc/resolv.conf must not contain loopback nameserver {ns!r}: {nameservers!r}",
        )
    return nameservers


def scan_coredns_logs_for_errors(log_text: str) -> list[str]:
    """Return any CoreDNS log lines indicating informer, watch, auth, or loop errors."""
    hits: list[str] = []
    for line in log_text.splitlines():
        for pat in COREDNS_ERROR_PATTERNS:
            if pat.search(line):
                hits.append(line.strip())
                break
    return hits


def check_coredns_startup_evidence(log_text: str) -> None:
    """Fail closed unless the CoreDNS log is non-empty and shows server startup."""
    check(bool(log_text.strip()), "CoreDNS container log is empty or missing")
    for pat in COREDNS_STARTUP_EVIDENCE:
        check(
            any(pat.search(line) for line in log_text.splitlines()),
            f"CoreDNS log lacks startup/readiness evidence matching {pat.pattern!r}",
        )


def soak_summary(requested_s: int, elapsed_s: float) -> dict[str, Any]:
    """Classify a soak run: only a >= 24h requested AND elapsed soak is `full_24h`."""
    full = requested_s >= FULL_SOAK_SECONDS and elapsed_s >= FULL_SOAK_SECONDS
    return {
        "soak_mode": "full_24h" if requested_s >= FULL_SOAK_SECONDS else "smoke",
        "full_24h_soak": full,
        "soak_requested_s": requested_s,
        "soak_elapsed_s": round(elapsed_s, 2),
    }


def headless_srv_targets_ok(answers: list[dict[str, Any]], headless_fqdn: str, pod_ips: list[str]) -> bool:
    """Headless SRV: one record per endpoint with DISTINCT per-pod targets
    (`<dashed-ip>.<svc-fqdn>.`) covering exactly `pod_ips`."""
    srv = [a for a in answers if a.get("type") == DNS_TYPE_SRV and a.get("port") == 8080]
    targets = [str(a.get("target", "")) for a in srv]
    suffix = f".{headless_fqdn}."
    if len(targets) != len(pod_ips) or len(set(targets)) != len(targets):
        return False
    if not all(t.endswith(suffix) for t in targets):
        return False
    labels = sorted(t[: -len(suffix)] for t in targets)
    return labels == sorted(ip.replace(".", "-") for ip in pod_ips)


def render_corefile(cluster_domain: str = DEFAULT_CLUSTER_DOMAIN, cache_ttl: int = 2) -> str:
    """Render an upstream-standard CoreDNS Corefile for single-node RustKube."""
    return (
        ".:53 {\n"
        "    errors\n"
        "    health {\n"
        "        lameduck 5s\n"
        "    }\n"
        "    ready\n"
        f"    kubernetes {cluster_domain} in-addr.arpa ip6.arpa {{\n"
        "        pods insecure\n"
        "        fallthrough in-addr.arpa ip6.arpa\n"
        f"        ttl {cache_ttl}\n"
        "    }\n"
        "    prometheus :9153\n"
        "    forward . /etc/resolv.conf {\n"
        "        max_concurrent 1000\n"
        "    }\n"
        f"    cache {cache_ttl}\n"
        "    loop\n"
        "    reload\n"
        "    loadbalance\n"
        "}\n"
    )


def build_coredns_manifests(
    coredns_image: str,
    cluster_dns: str = DEFAULT_CLUSTER_DNS,
    cluster_domain: str = DEFAULT_CLUSTER_DOMAIN,
    cache_ttl: int = 2,
) -> list[tuple[str, dict[str, Any]]]:
    """Build official unmodified CoreDNS RBAC, ConfigMap, Deployment, and kube-dns Service."""
    sa = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "coredns", "namespace": "kube-system"},
    }
    cr = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "system:coredns"},
        "rules": [
            {
                "apiGroups": [""],
                "resources": ["endpoints", "services", "pods", "namespaces"],
                "verbs": ["list", "watch"],
            },
            {
                "apiGroups": ["discovery.k8s.io"],
                "resources": ["endpointslices"],
                "verbs": ["list", "watch"],
            },
        ],
    }
    crb = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "system:coredns"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "system:coredns",
        },
        "subjects": [
            {
                "kind": "ServiceAccount",
                "name": "coredns",
                "namespace": "kube-system",
            }
        ],
    }
    cm = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "coredns", "namespace": "kube-system"},
        "data": {"Corefile": render_corefile(cluster_domain=cluster_domain, cache_ttl=cache_ttl)},
    }
    deploy = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "coredns",
            "namespace": "kube-system",
            "labels": {"k8s-app": "kube-dns"},
        },
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"k8s-app": "kube-dns"}},
            "template": {
                "metadata": {"labels": {"k8s-app": "kube-dns"}},
                "spec": {
                    "serviceAccountName": "coredns",
                    "dnsPolicy": "Default",
                    "securityContext": {
                        "runAsUser": 65532,
                        "runAsGroup": 65532,
                        "fsGroup": 65532,
                        "runAsNonRoot": True,
                    },
                    "containers": [
                        {
                            "name": "coredns",
                            "image": coredns_image,
                            "imagePullPolicy": "IfNotPresent",
                            "args": ["-conf", "/etc/coredns/Corefile"],
                            "ports": [
                                {"containerPort": 53, "name": "dns", "protocol": "UDP"},
                                {"containerPort": 53, "name": "dns-tcp", "protocol": "TCP"},
                                {"containerPort": 9153, "name": "metrics", "protocol": "TCP"},
                            ],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "capabilities": {
                                    "add": ["NET_BIND_SERVICE"],
                                    "drop": ["ALL"],
                                },
                                "readOnlyRootFilesystem": True,
                                "runAsUser": 65532,
                                "runAsGroup": 65532,
                                "runAsNonRoot": True,
                            },
                            "livenessProbe": {
                                "httpGet": {"path": "/health", "port": 8080, "scheme": "HTTP"},
                                "initialDelaySeconds": 2,
                                "periodSeconds": 5,
                                "timeoutSeconds": 3,
                                "failureThreshold": 5,
                            },
                            "readinessProbe": {
                                "httpGet": {"path": "/ready", "port": 8181, "scheme": "HTTP"},
                                "initialDelaySeconds": 1,
                                "periodSeconds": 2,
                                "timeoutSeconds": 3,
                                "failureThreshold": 5,
                            },
                            "volumeMounts": [
                                {
                                    "name": "config-volume",
                                    "mountPath": "/etc/coredns",
                                    "readOnly": True,
                                }
                            ],
                        }
                    ],
                    "volumes": [
                        {
                            "name": "config-volume",
                            "configMap": {
                                "name": "coredns",
                                "items": [{"key": "Corefile", "path": "Corefile"}],
                            },
                        }
                    ],
                },
            },
        },
    }
    svc = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": "kube-dns",
            "namespace": "kube-system",
            "labels": {"k8s-app": "kube-dns"},
        },
        "spec": {
            "selector": {"k8s-app": "kube-dns"},
            "clusterIP": cluster_dns,
            "ports": [
                {"name": "dns", "port": 53, "protocol": "UDP", "targetPort": 53},
                {"name": "dns-tcp", "port": 53, "protocol": "TCP", "targetPort": 53},
                {"name": "metrics", "port": 9153, "protocol": "TCP", "targetPort": 9153},
            ],
        },
    }
    return [
        ("/api/v1/namespaces/kube-system/serviceaccounts", sa),
        ("/apis/rbac.authorization.k8s.io/v1/clusterroles", cr),
        ("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", crb),
        ("/api/v1/namespaces/kube-system/configmaps", cm),
        ("/apis/apps/v1/namespaces/kube-system/deployments", deploy),
        ("/api/v1/namespaces/kube-system/services", svc),
    ]


# ---------------------------------------------------------------------------
# Minimal mTLS Kubernetes API client (stdlib only, parsed from admin.kubeconfig)
# ---------------------------------------------------------------------------


class KubeClient:
    """Zero-dependency HTTPS mTLS client parsed from RustKube's admin.kubeconfig."""

    def __init__(self, kubeconfig_path: pathlib.Path, tls_dir: pathlib.Path) -> None:
        text = kubeconfig_path.read_text(encoding="utf-8")
        m_srv = re.search(r'server:\s*["\']?(https://[^\s"\']+)["\']?', text)
        check(m_srv is not None, f"missing server URL in {kubeconfig_path}")
        assert_srv = m_srv.group(1)  # type: ignore[union-attr]
        host_port = assert_srv.removeprefix("https://").rstrip("/")
        if host_port.startswith("["):
            host, port_s = host_port[1:].rsplit("]:", 1)
        else:
            host, port_s = host_port.rsplit(":", 1)
        self.host = host
        self.port = int(port_s)

        tls_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        paths: dict[str, pathlib.Path] = {}
        for key, fname in (
            ("certificate-authority-data", "ca.crt"),
            ("client-certificate-data", "client.crt"),
            ("client-key-data", "client.key"),
        ):
            m = re.search(rf'{key}:\s*["\']?([A-Za-z0-9+/=]+)["\']?', text)
            check(m is not None, f"missing {key} in {kubeconfig_path}")
            out = tls_dir / fname
            out.write_bytes(base64.b64decode(m.group(1)))  # type: ignore[union-attr]
            os.chmod(out, 0o600)
            paths[key] = out

        self.ctx = ssl.create_default_context(cafile=str(paths["certificate-authority-data"]))
        self.ctx.load_cert_chain(
            certfile=str(paths["client-certificate-data"]),
            keyfile=str(paths["client-key-data"]),
        )

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        timeout: float = 15.0,
    ) -> tuple[int, Any]:
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)
        try:
            headers = {"Accept": "application/json"}
            payload: bytes | None = None
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        if not raw:
            return status, None
        try:
            return status, json.loads(raw.decode("utf-8"))
        except Exception:
            return status, raw.decode("utf-8", errors="replace")

    def get(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
        return self.request("GET", path, timeout=timeout)

    def post(self, path: str, obj: dict[str, Any], timeout: float = 15.0) -> tuple[int, Any]:
        return self.request("POST", path, body=obj, timeout=timeout)

    def delete(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
        return self.request("DELETE", path, timeout=timeout)

    def create_or_ok(self, path: str, obj: dict[str, Any]) -> dict[str, Any]:
        status, data = self.post(path, obj)
        if status in (200, 201):
            return data if isinstance(data, dict) else {}
        if status == 409:
            return {}
        raise VerificationError(f"POST {path} failed (HTTP {status}): {data}")


# ---------------------------------------------------------------------------
# Tiny local OCI registry serving a static busybox image for test pods
# ---------------------------------------------------------------------------


def build_busybox_oci_layout(busybox_bin: pathlib.Path, out_dir: pathlib.Path) -> str:
    """Build a minimal OCI image layout with static busybox + /bin/{sh,sleep,cat,httpd,nslookup,nc}."""
    blobs = out_dir / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)

    layer_tar = out_dir / "layer.tar"
    with tarfile.open(layer_tar, "w") as tf:
        for d in ("bin", "etc", "tmp", "www"):
            di = tarfile.TarInfo(d)
            di.type = tarfile.DIRTYPE
            di.mode = 0o755
            tf.addfile(di)
        bb_bytes = busybox_bin.read_bytes()
        bi = tarfile.TarInfo("bin/busybox")
        bi.size = len(bb_bytes)
        bi.mode = 0o755
        import io

        tf.addfile(bi, io.BytesIO(bb_bytes))
        for applet in ("sh", "sleep", "cat", "httpd", "nslookup", "nc", "echo", "wget"):
            li = tarfile.TarInfo(f"bin/{applet}")
            li.type = tarfile.SYMTYPE
            li.linkname = "busybox"
            tf.addfile(li)
        idx = b"rustkube-dns-backend-ok\n"
        ii = tarfile.TarInfo("www/index.html")
        ii.size = len(idx)
        ii.mode = 0o644
        tf.addfile(ii, io.BytesIO(idx))

    layer_bytes = layer_tar.read_bytes()
    layer_sha = hashlib.sha256(layer_bytes).hexdigest()
    (blobs / layer_sha).write_bytes(layer_bytes)
    layer_tar.unlink()

    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": ["PATH=/bin"],
            "Entrypoint": ["/bin/sh", "-c"],
            "Cmd": ["sleep 3600"],
            "WorkingDir": "/",
        },
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{layer_sha}"]},
    }
    cfg_bytes = json.dumps(config, separators=(",", ":")).encode("utf-8")
    cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
    (blobs / cfg_sha).write_bytes(cfg_bytes)

    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "size": len(cfg_bytes),
            "digest": f"sha256:{cfg_sha}",
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "size": len(layer_bytes),
                "digest": f"sha256:{layer_sha}",
            }
        ],
    }
    man_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    man_sha = hashlib.sha256(man_bytes).hexdigest()
    (blobs / man_sha).write_bytes(man_bytes)
    (out_dir / "manifest.json").write_bytes(man_bytes)
    return f"sha256:{man_sha}"


def start_local_oci_registry(layout_dir: pathlib.Path) -> tuple[Any, int, threading.Thread]:
    """Start a minimal loopback HTTP OCI v2 registry serving `busybox:test`."""
    import http.server

    blobs_dir = layout_dir / "blobs" / "sha256"
    manifest_bytes = (layout_dir / "manifest.json").read_bytes()
    manifest_digest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str, extra: dict[str, str] | None = None, head: bool = False) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            if not head and body:
                self.wfile.write(body)

        def do_HEAD(self) -> None:
            self._handle(head=True)

        def do_GET(self) -> None:
            self._handle(head=False)

        def _handle(self, head: bool) -> None:
            if self.path in ("/v2/", "/v2"):
                self._send(200, b"{}", "application/json", head=head)
                return
            if "/manifests/" in self.path:
                self._send(
                    200,
                    manifest_bytes,
                    "application/vnd.oci.image.manifest.v1+json",
                    extra={"Docker-Content-Digest": manifest_digest},
                    head=head,
                )
                return
            if "/blobs/sha256:" in self.path:
                dig = self.path.rsplit("sha256:", 1)[1]
                p = blobs_dir / dig
                if p.is_file():
                    self._send(
                        200,
                        p.read_bytes(),
                        "application/octet-stream",
                        extra={"Docker-Content-Digest": f"sha256:{dig}"},
                        head=head,
                    )
                    return
            self._send(404, b"not found", "text/plain", head=head)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, t


# ---------------------------------------------------------------------------
# Node-local helpers (CNI, networking, pod PID discovery, nsenter execution)
# ---------------------------------------------------------------------------


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def detect_host_ipv4() -> str:
    """Detect the primary non-loopback IPv4 address of the Linux node."""
    proc = subprocess.run(
        ["ip", "-4", "-o", "route", "get", "1.1.1.1"],
        capture_output=True,
        text=True,
        check=False,
    )
    m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)\b", proc.stdout)
    if m and not m.group(1).startswith("127."):
        return m.group(1)
    proc2 = subprocess.run(
        ["ip", "-4", "-o", "addr", "show", "scope", "global"],
        capture_output=True,
        text=True,
        check=False,
    )
    for line in proc2.stdout.splitlines():
        m2 = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", line)
        if m2 and not m2.group(1).startswith("127."):
            return m2.group(1)
    raise VerificationError("could not detect a non-loopback IPv4 address on the node")


def ensure_cni_plugins(
    work_dir: pathlib.Path,
    cni_bin_override: pathlib.Path | None,
    *,
    require_portmap: bool = False,
) -> pathlib.Path:
    required = ("ptp", "host-local", "portmap") if require_portmap else ("ptp", "host-local")
    if cni_bin_override is not None:
        for plugin in required:
            check((cni_bin_override / plugin).is_file(), f"missing CNI plugin {cni_bin_override / plugin}")
        return cni_bin_override
    cni_dir = work_dir / "cni-bin"
    if all((cni_dir / plugin).is_file() for plugin in required):
        return cni_dir
    arch = os.uname().machine
    check(arch == "x86_64", f"unsupported arch {arch!r} without --cni-bin-dir")
    cache_dir = pathlib.Path("/var/cache/rustkube-cni")
    cache_dir.mkdir(parents=True, exist_ok=True)
    tgz = cache_dir / f"cni-plugins-linux-amd64-{CNI_PLUGINS_VERSION}.tgz"
    if not tgz.is_file():
        url = (
            "https://github.com/containernetworking/plugins/releases/download/"
            f"{CNI_PLUGINS_VERSION}/cni-plugins-linux-amd64-{CNI_PLUGINS_VERSION}.tgz"
        )
        log(f"downloading CNI plugins {CNI_PLUGINS_VERSION}")
        tmp = tgz.with_suffix(".tgz.tmp")
        urllib.request.urlretrieve(url, tmp)
        tmp.replace(tgz)
    digest = hashlib.sha256(tgz.read_bytes()).hexdigest()
    check(
        digest == CNI_PLUGINS_SHA256_AMD64,
        f"CNI plugins sha256 mismatch: got {digest}, want {CNI_PLUGINS_SHA256_AMD64}",
    )
    cni_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tgz, "r:gz") as tf:
        for member in tf.getmembers():
            base = pathlib.Path(member.name).name
            if base in ("ptp", "bridge", "host-local", "loopback", "portmap") and member.isfile():
                src = tf.extractfile(member)
                check(src is not None, f"could not extract {base} from CNI archive")
                dest = cni_dir / base
                dest.write_bytes(src.read())  # type: ignore[union-attr]
                os.chmod(dest, 0o755)
    return cni_dir


def write_cni_config(
    work_dir: pathlib.Path,
    bridge: str = DEFAULT_CNI_BRIDGE,
    ip_masq: bool = False,
    portmap: bool = False,
) -> tuple[pathlib.Path, pathlib.Path]:
    """Write the single-node ptp CNI config.

    `ip_masq` turns on the plugin's source NAT for traffic leaving the node.
    Without it pods reach Services and other pods but nothing off-node, so
    CoreDNS cannot forward a non-cluster name to the node's upstream resolver
    and such a lookup stalls until the client's resolver gives up.

    `portmap` chains the CNI `portmap` plugin (`capabilities.portMappings=true`,
    `snat=true`) so `hostPort` forwards work (required for CNCF conformance;
    off by default to keep the minimal/K3s-safe profile unchanged).
    """
    del bridge  # ptp routes every pod veth through host L3 + conntrack (no L2 bridge bypass)
    conf_dir = work_dir / "cni" / "net.d"
    ipam_dir = work_dir / "cni" / "ipam"
    conf_dir.mkdir(parents=True, exist_ok=True)
    ipam_dir.mkdir(parents=True, exist_ok=True)
    plugins: list[dict[str, Any]] = [
        {
            "type": "ptp",
            "ipMasq": ip_masq,
            "ipam": {
                "type": "host-local",
                "dataDir": str(ipam_dir),
                "ranges": [[{"subnet": DEFAULT_CNI_SUBNET, "gateway": DEFAULT_CNI_GATEWAY}]],
                "routes": [{"dst": "0.0.0.0/0"}],
            },
        }
    ]
    if portmap:
        plugins.append({"type": "portmap", "capabilities": {"portMappings": True}, "snat": True})
    conf = {
        "cniVersion": "1.0.0",
        "name": DEFAULT_CNI_NET,
        "plugins": plugins,
    }
    (conf_dir / "10-rk-coredns.conflist").write_text(json.dumps(conf, indent=2), encoding="utf-8")
    return conf_dir, ipam_dir


def cgroup_pod_uid(cgroup_text: str) -> str | None:
    """Pod UID of a `/proc/<pid>/cgroup` (v2 `0::<path>`) whose leaf is
    `.../pod-<uid>/ctr-<id>`; `None` for anything else."""
    for line in cgroup_text.splitlines():
        if not line.startswith("0::"):
            continue
        m = CGROUP_POD_CTR_RE.search(line[3:].strip())
        if m:
            return m.group(1)
    return None


def pid_pod_uid(pid: int) -> str | None:
    try:
        text = pathlib.Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
    except OSError:
        return None
    return cgroup_pod_uid(text)


def find_pod_container_pid(cgroup_root: pathlib.Path, pod_uid: str) -> int:
    """Locate a live container PID inside `<cgroup_root>/**/pod-<pod_uid>/ctr-*/cgroup.procs`
    whose own `/proc/<pid>/cgroup` confirms that pod."""
    pod_dir_name = f"pod-{pod_uid}"
    for root, dirs, _files in os.walk(cgroup_root):
        if pod_dir_name in dirs:
            pdir = pathlib.Path(root) / pod_dir_name
            for sub in sorted(pdir.iterdir()):
                if not sub.name.startswith("ctr-"):
                    continue
                procs = sub / "cgroup.procs"
                if procs.is_file():
                    lines = [ln.strip() for ln in procs.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    for ln in lines:
                        if pid_pod_uid(int(ln)) == pod_uid:
                            return int(ln)
    raise VerificationError(f"could not locate live container PID for pod UID {pod_uid} under {cgroup_root}")


def proc_start_time(pid: int) -> int:
    """Kernel start time (clock ticks since boot, `/proc/<pid>/stat` field 22)
    of `pid`: together with the PID it names one process instance."""
    stat = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    # `comm` (field 2) may hold spaces/parens: split after its LAST ')'.
    rest = stat[stat.rindex(")") + 2 :].split()
    return int(rest[19])


# Namespaces entered for an in-pod exec, as `nsenter` long options.
POD_EXEC_NAMESPACES = ("mnt", "uts", "ipc", "net", "pid")
NSENTER_OPTION = {"mnt": "--mount", "uts": "--uts", "ipc": "--ipc", "net": "--net", "pid": "--pid"}


class PinnedProcess:
    """One pod container process pinned by a `pidfd` plus `O_RDONLY` fds of
    its `/proc/<pid>/ns/*` and an `O_PATH` fd of its `/proc/<pid>/root`.

    Every namespace entry and root read goes through `/proc/self/fd/<N>`
    (handed over with `pass_fds`), never through `/proc/<pid>/...` again, so
    a recycled PID can never redirect a probe into another process. The fds
    are opened only after `pidfd_open`; the pin is accepted only if, after
    all fds are open, the pidfd is still alive, the start time is unchanged
    and the cgroup still names the expected pod (a live pidfd'd process
    cannot have its PID reused)."""

    def __init__(self, pid: int, pidfd: int, start_time: int, ns_fds: dict[str, int], root_fd: int) -> None:
        self.pid = pid
        self.pidfd = pidfd
        self.start_time = start_time
        self.ns_fds = ns_fds
        self.root_fd = root_fd

    @classmethod
    def pin(
        cls,
        pid: int,
        expected_pod_uid: str,
        pod_uid_of: Any = None,
        start_time_of: Any = None,
    ) -> "PinnedProcess":
        pod_uid_of = pod_uid_of or pid_pod_uid
        start_time_of = start_time_of or proc_start_time
        before = start_time_of(pid)
        pidfd = os.pidfd_open(pid)
        fds: list[int] = [pidfd]
        try:
            ns_fds: dict[str, int] = {}
            for ns in POD_EXEC_NAMESPACES:
                fd = os.open(f"/proc/{pid}/ns/{ns}", os.O_RDONLY | os.O_CLOEXEC)
                fds.append(fd)
                ns_fds[ns] = fd
            root_fd = os.open(f"/proc/{pid}/root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
            fds.append(root_fd)
            pinned = cls(pid, pidfd, before, ns_fds, root_fd)
            pinned.verify(expected_pod_uid, pod_uid_of, start_time_of)
            return pinned
        except BaseException:
            for fd in fds:
                os.close(fd)
            raise

    def alive(self) -> bool:
        try:
            signal.pidfd_send_signal(self.pidfd, 0)
        except ProcessLookupError:
            return False
        return True

    def verify(self, expected_pod_uid: str, pod_uid_of: Any = None, start_time_of: Any = None) -> None:
        """Fails unless this pidfd'd process is alive, still has the pinned
        start time and is still in `pod-<expected_pod_uid>/ctr-*`. Liveness
        is checked before and after the `/proc/<pid>` reads so they cannot
        observe a recycled PID."""
        pod_uid_of = pod_uid_of or pid_pod_uid
        start_time_of = start_time_of or proc_start_time
        check(self.alive(), f"pinned pid {self.pid} exited")
        try:
            start = start_time_of(self.pid)
            uid = pod_uid_of(self.pid)
        except (OSError, ValueError, IndexError) as exc:
            raise VerificationError(f"pinned pid {self.pid}: /proc inspection failed: {exc}") from exc
        check(self.alive(), f"pinned pid {self.pid} exited during verification")
        check(start == self.start_time, f"pid {self.pid} start time changed ({start} != {self.start_time}): PID reused")
        check(uid == expected_pod_uid, f"pinned pid {self.pid} is not in pod {expected_pod_uid} (cgroup pod {uid})")

    def fd_path(self, fd: int) -> str:
        return f"/proc/self/fd/{fd}"

    def nsenter_argv(self, namespaces: tuple[str, ...], argv: list[str]) -> tuple[list[str], tuple[int, ...]]:
        """`nsenter` argv entering `namespaces` via the pinned fds, and the
        fds to hand over with `pass_fds`."""
        opts = [f"{NSENTER_OPTION[ns]}={self.fd_path(self.ns_fds[ns])}" for ns in namespaces]
        return ["nsenter", *opts, "--", *argv], tuple(self.ns_fds[ns] for ns in namespaces)

    def root_read_argv(self, container_path: str) -> tuple[list[str], tuple[int, ...]]:
        """A helper that `chroot`s into the pinned root (via
        `/proc/self/fd/<root_fd>`, so absolute in-image symlinks resolve inside
        the container root) and prints one file; works for distroless images."""
        code = (
            "import os, sys; os.chroot(sys.argv[1]); os.chdir('/'); "
            "sys.stdout.buffer.write(open(sys.argv[2], 'rb').read())"
        )
        return [sys.executable, "-I", "-c", code, self.fd_path(self.root_fd), container_path], (self.root_fd,)

    def close(self) -> None:
        for fd in (*self.ns_fds.values(), self.root_fd, self.pidfd):
            try:
                os.close(fd)
            except OSError:
                pass
        self.ns_fds = {}


class PodProcess:
    """A pod's container process. Before EVERY namespace entry the API object
    must still have the original UID and be Running, and the pinned process
    (see [`PinnedProcess`]) must still be alive in `pod-<uid>/ctr-<id>`; a
    dead pin is replaced by a freshly pinned live container process."""

    def __init__(self, kube: "KubeClient", cgroup_root: pathlib.Path, namespace: str, name: str, uid: str) -> None:
        self.kube = kube
        self.cgroup_root = cgroup_root
        self.namespace = namespace
        self.name = name
        self.uid = uid
        self._pinned: PinnedProcess | None = None

    def pinned(self) -> PinnedProcess:
        st, pod = self.kube.get(f"/api/v1/namespaces/{self.namespace}/pods/{self.name}")
        check(st == 200 and isinstance(pod, dict), f"pod {self.namespace}/{self.name} vanished (HTTP {st})")
        uid = (pod.get("metadata") or {}).get("uid")
        check(uid == self.uid, f"pod {self.namespace}/{self.name} was replaced (uid {uid} != {self.uid})")
        phase = (pod.get("status") or {}).get("phase")
        check(phase == "Running", f"pod {self.namespace}/{self.name} is {phase}, not Running")
        if self._pinned is not None:
            try:
                self._pinned.verify(self.uid)
                return self._pinned
            except VerificationError:
                self._pinned.close()
                self._pinned = None
        self._pinned = PinnedProcess.pin(find_pod_container_pid(self.cgroup_root, self.uid), self.uid)
        return self._pinned

    def close(self) -> None:
        if self._pinned is not None:
            self._pinned.close()
            self._pinned = None


def nsenter_read_file(target: PinnedProcess, container_path: str) -> str:
    """Read a file inside the pinned container root (no `/bin/sh` needed)."""
    argv, fds = target.root_read_argv(container_path)
    proc = subprocess.run(argv, capture_output=True, pass_fds=fds, timeout=15.0, check=False)
    if proc.returncode != 0:
        raise VerificationError(
            f"reading {container_path} in pinned root of pid {target.pid} failed (rc={proc.returncode}): "
            f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    return proc.stdout.decode("utf-8")


def nsenter_exec_in_pod(target: PinnedProcess, argv: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    """Execute a command inside the pinned container's full namespaces."""
    cmd, fds = target.nsenter_argv(POD_EXEC_NAMESPACES, argv)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, pass_fds=fds, check=False)


def nsenter_dns_query(
    target: PinnedProcess,
    server_ip: str,
    port: int,
    qname: str,
    qtype: int,
    proto: str,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Execute a real RFC 1035 UDP or TCP DNS query from INSIDE the workload pod's network namespace."""
    self_path = str(pathlib.Path(__file__).resolve())
    cmd, fds = target.nsenter_argv(
        ("net",),
        [
            sys.executable,
            self_path,
            "--dns-probe",
            "--server",
            server_ip,
            "--port",
            str(port),
            "--qname",
            qname,
            "--qtype",
            str(qtype),
            "--proto",
            proto,
            "--timeout",
            str(timeout),
        ],
    )
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5.0, pass_fds=fds, check=False)
    if proc.returncode != 0:
        raise VerificationError(
            f"in-pod DNS query ({proto} {qname} type={qtype} @{server_ip}:{port}) failed "
            f"(rc={proc.returncode}): {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def nsenter_http_get(target: PinnedProcess, ip: str, port: int, path: str = "/", timeout: float = 5.0) -> tuple[int, str]:
    """Perform a plain HTTP GET from inside the pod's network namespace."""
    code_snip = (
        "import http.client, json, sys; "
        "c = http.client.HTTPConnection(sys.argv[1], int(sys.argv[2]), timeout=float(sys.argv[4])); "
        "c.request('GET', sys.argv[3]); "
        "r = c.getresponse(); "
        "b = r.read().decode('utf-8', errors='replace'); "
        "print(json.dumps({'status': r.status, 'body': b}))"
    )
    cmd, fds = target.nsenter_argv(("net",), [sys.executable, "-c", code_snip, ip, str(port), path, str(timeout)])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5.0, pass_fds=fds, check=False)
    if proc.returncode != 0:
        raise VerificationError(
            f"in-pod HTTP GET http://{ip}:{port}{path} failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    parsed = json.loads(proc.stdout)
    return int(parsed["status"]), str(parsed["body"])


def wait_until(desc: str, timeout: float, interval: float, fn: Any) -> Any:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            res = fn()
            if res is not None and res is not False:
                return res
        except FatalVerificationError:
            raise
        except Exception as exc:
            last_err = exc
        time.sleep(interval)
    suffix = f" (last error: {last_err})" if last_err else ""
    raise VerificationError(f"timed out after {timeout:.1f}s waiting for {desc}{suffix}")


def pod_log_files(
    logs_root: pathlib.Path,
    namespace: str,
    pod_name: str,
    pod_uid: str,
    container: str,
    attempt: int | None = None,
) -> list[pathlib.Path]:
    """CRI log files of exactly one container of one pod UID
    (`<root>/<ns>_<name>_<uid>/<container>/<attempt>.log[.<ts>]`), oldest
    first: per attempt, timestamped rotations (sorted) before the live file.
    With `attempt`, only that container attempt (= its restartCount)."""
    cdir = logs_root / f"{namespace}_{pod_name}_{pod_uid}" / container
    if not cdir.is_dir():
        return []
    keyed: list[tuple[int, int, str, pathlib.Path]] = []
    for p in cdir.iterdir():
        m = CRI_LOG_NAME_RE.match(p.name)
        if m is None or not p.is_file() or p.is_symlink():
            continue
        if attempt is not None and int(m.group(1)) != attempt:
            continue
        rot = m.group(2)
        keyed.append((int(m.group(1)), 0 if rot is not None else 1, rot or "", p))
    return [k[3] for k in sorted(keyed)]


def read_pod_logs(
    logs_root: pathlib.Path,
    namespace: str,
    pod_name: str,
    pod_uid: str,
    container: str,
    attempt: int | None = None,
) -> str:
    """Concatenated CRI log text of one container (see [`pod_log_files`])."""
    return "".join(
        p.read_text(encoding="utf-8", errors="replace")
        for p in pod_log_files(logs_root, namespace, pod_name, pod_uid, container, attempt)
    )


def container_identity(pod: dict[str, Any], container: str) -> tuple[str, int]:
    """`(containerID, restartCount)` of one running container of a pod object."""
    statuses = (pod.get("status") or {}).get("containerStatuses") or []
    for cs in statuses:
        if cs.get("name") != container:
            continue
        cid = cs.get("containerID") or ""
        restarts = cs.get("restartCount")
        check(
            isinstance(cid, str) and bool(cid) and isinstance(restarts, int) and restarts >= 0,
            f"container {container}: incomplete status {cs}",
        )
        check("running" in (cs.get("state") or {}), f"container {container} is not running: {cs.get('state')}")
        return cid, restarts
    raise VerificationError(f"pod has no status for container {container}")


def check_container_continuity(start: tuple[str, int], end: tuple[str, int], what: str) -> None:
    """The soak must observe ONE uninterrupted container attempt: zero
    restarts at the start, and the very same container id with zero restarts
    at the end."""
    check(start[1] == 0, f"{what} had already restarted {start[1]}x at soak start ({start[0]})")
    check(
        end == start,
        f"{what} did not run continuously through the soak: start={start} end={end}",
    )


def classify_negative_answer(resp: dict[str, Any]) -> bool:
    """A name whose endpoints/Service were removed. `True` for a complete,
    untruncated NXDOMAIN, or NOERROR with zero A records; `False` while a
    stale NOERROR answer with A records is still served; and a fatal error
    for SERVFAIL, REFUSED, any other rcode, or a truncated response."""
    if resp.get("truncated"):
        raise FatalVerificationError(f"truncated DNS response after removal: {resp}")
    rcode = resp.get("rcode")
    a_records = [a for a in resp.get("answers") or [] if a.get("type") == DNS_TYPE_A]
    if rcode == RCODE_NXDOMAIN:
        return True
    if rcode == RCODE_NOERROR:
        return not a_records
    raise FatalVerificationError(
        f"DNS {resp.get('rcode_name', rcode)} after removal (want NXDOMAIN or NOERROR/0 A): {resp}"
    )


NFT_LIST_TABLES_ARGV = ("nft", "-j", "list", "tables")


def classify_nft_tables_json(returncode: int, stdout: str, stderr: str) -> bool:
    """Whether `nft -j list tables` lists exactly `PROXY_NFT_TABLE` (same
    family AND name). The listing itself must succeed: any non-zero exit —
    whatever its stderr says, "No such file or directory" included — and any
    malformed JSON is a verification failure, never "absent". Absence is
    only ever concluded from a complete, well-formed table listing."""
    family, name = PROXY_NFT_TABLE
    what = f"nftables table listing ({' '.join(NFT_LIST_TABLES_ARGV)})"
    if returncode != 0:
        raise VerificationError(f"cannot inspect {what}: rc={returncode}: {stderr.strip()}")
    try:
        doc = json.loads(stdout)
    except ValueError as exc:
        raise VerificationError(f"malformed {what} JSON: {exc}") from exc
    items = doc.get("nftables") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        raise VerificationError(f"malformed {what}: no top-level \"nftables\" array")
    found = False
    for item in items:
        if not isinstance(item, dict):
            raise VerificationError(f"malformed {what} entry: {item!r}")
        if "table" not in item:
            continue
        tbl = item["table"]
        if not (isinstance(tbl, dict) and isinstance(tbl.get("family"), str) and isinstance(tbl.get("name"), str)):
            raise VerificationError(f"malformed {what} table entry: {tbl!r}")
        if tbl["family"] == family and tbl["name"] == name:
            found = True
    return found


def nft_table_exists() -> bool:
    try:
        proc = subprocess.run(
            list(NFT_LIST_TABLES_ARGV), capture_output=True, text=True, timeout=30.0, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerificationError(f"cannot run nft: {exc}") from exc
    return classify_nft_tables_json(proc.returncode, proc.stdout, proc.stderr)


def record_nft_teardown(teardown: dict[str, Any]) -> None:
    """Record whether the server removed its own proxy table on SIGTERM.
    The harness NEVER deletes it: a table still present (or one that
    cannot be inspected) is only reported, and `finalize_report` fails the
    run on it."""
    try:
        teardown["nft_table_removed_by_server"] = not nft_table_exists()
    except VerificationError as exc:
        teardown["nft_table_removed_by_server"] = None
        teardown["nft_inspection_error"] = str(exc)


# ---------------------------------------------------------------------------
# Node-local test execution
# ---------------------------------------------------------------------------


def finalize_report(result: dict[str, Any] | None, teardown: dict[str, Any]) -> dict[str, Any]:
    """Gate the run on a clean server shutdown and on the server removing its
    own nftables table, then mark the report `"status": "PASS"` (only here,
    after both teardown checks)."""
    check(result is not None, "test-coredns-stock produced no report")
    check(
        teardown.get("server_exit") == "sigterm" and teardown.get("server_rc") == 0,
        f"rustkube server did not shut down cleanly on SIGTERM: {teardown}",
    )
    check(
        teardown.get("nft_table_removed_by_server") is True,
        f"rustkube server left nftables table {' '.join(PROXY_NFT_TABLE)} behind after SIGTERM "
        f"(or it could not be inspected): {teardown}",
    )
    final = dict(result or {})
    final["teardown"] = teardown
    final["status"] = "PASS"
    return final


def run_node_local(args: argparse.Namespace) -> dict[str, Any]:
    check(os.geteuid() == 0, "--node-local requires root privileges (CAP_NET_ADMIN + mount/cgroup)")
    bin_dir = pathlib.Path(args.bin_dir).resolve()
    for b in REQUIRED_BINS:
        check((bin_dir / b).is_file(), f"missing required binary {bin_dir / b}")

    busybox_path = pathlib.Path(shutil.which("busybox") or "/usr/bin/busybox")
    check(busybox_path.is_file(), f"missing static busybox binary at {busybox_path}")

    base_work = pathlib.Path(args.work_dir).resolve()
    base_work.mkdir(parents=True, exist_ok=True)
    run_id = f"{RUN_DIR_PREFIX}{int(time.time())}-{os.getpid()}"
    run_dir = base_work / run_id
    validate_run_dir_under_base(str(run_dir), str(base_work))
    run_dir.mkdir(parents=True, mode=0o755)

    # Short socket path (< 108B sun_path limit) in dedicated 0700 dir.
    rt_run_dir = pathlib.Path(f"/run/rkcd-{os.getpid()}")
    rt_run_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(rt_run_dir, 0o700)

    cg_parent = pathlib.Path(f"/sys/fs/cgroup/rkcd-{os.getpid()}")
    cg_parent.mkdir(parents=True, exist_ok=True)

    # This run must own the proxy table it later verifies is torn down:
    # never start over (or clean up) a pre-existing foreign one.
    check(
        not nft_table_exists(),
        f"nftables table {' '.join(PROXY_NFT_TABLE)} already exists before this run (not ours; refusing)",
    )

    # Save & enable net.ipv4.ip_forward so pod -> ClusterIP -> pod forwarding works.
    ip_fwd_path = pathlib.Path("/proc/sys/net/ipv4/ip_forward")
    prev_ip_fwd = ip_fwd_path.read_text(encoding="utf-8").strip()
    changed_ip_fwd = prev_ip_fwd != "1"
    if changed_ip_fwd:
        ip_fwd_path.write_text("1\n", encoding="utf-8")

    server_proc: subprocess.Popen[Any] | None = None
    reg_srv: Any = None
    pinned_pods: list[PodProcess] = []
    server_log_path = run_dir / "server.log"
    data_dir = run_dir / "data"
    bridge = DEFAULT_CNI_BRIDGE
    result: dict[str, Any] | None = None
    teardown: dict[str, Any] = {}
    report: dict[str, Any] = {
        "coredns_image": args.coredns_image,
        "cluster_dns": args.cluster_dns,
        "cluster_domain": args.cluster_domain,
    }

    try:
        cni_bin_dir = ensure_cni_plugins(
            run_dir, pathlib.Path(args.cni_bin_dir) if args.cni_bin_dir else None
        )
        cni_conf_dir, _ = write_cni_config(run_dir, bridge=bridge)

        # Build local tiny static busybox OCI image for workload/client pods only
        # (CoreDNS itself is pulled directly from official upstream registry.k8s.io).
        oci_dir = run_dir / "busybox-oci"
        build_busybox_oci_layout(busybox_path, oci_dir)
        reg_srv, reg_port, _ = start_local_oci_registry(oci_dir)
        busybox_image = f"127.0.0.1:{reg_port}/library/busybox:test"

        host_ipv4 = detect_host_ipv4()
        api_port = pick_free_port()
        metrics_port = pick_free_port()
        log(
            f"starting rustkube server --single-node --spawn-runtime "
            f"(api=0.0.0.0:{api_port}, node_ip={host_ipv4}, cluster_dns={args.cluster_dns})"
        )
        server_cmd = [
            str(bin_dir / "rustkube"),
            "server",
            "--single-node",
            "--spawn-runtime", "--stop-runtime-on-exit",
            "--no-coredns",  # this gate deploys and verifies its own CoreDNS
            "--data-dir",
            str(data_dir),
            "--bind-addr",
            f"0.0.0.0:{api_port}",
            "--advertise-host",
            "127.0.0.1",
            "--metrics-bind-addr",
            f"127.0.0.1:{metrics_port}",
            "--node-name",
            DEFAULT_NODE_NAME,
            "--node-ip",
            host_ipv4,
            "--pod-cidr",
            DEFAULT_POD_CIDR,
            "--cluster-dns",
            args.cluster_dns,
            "--cluster-domain",
            args.cluster_domain,
            "--runtime-socket",
            str(rt_run_dir / "rt.sock"),
            "--runtime-bin-dir",
            str(bin_dir),
            "--rt-cgroup-parent",
            str(cg_parent),
            "--cni-conf-dir",
            str(cni_conf_dir),
            "--cni-bin-dir",
            str(cni_bin_dir),
            "--insecure-registry",
            f"127.0.0.1:{reg_port}",
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ]
        log_fh = open(server_log_path, "wb")
        server_proc = subprocess.Popen(server_cmd, stdout=log_fh, stderr=subprocess.STDOUT)

        kc_path = data_dir / "admin.kubeconfig"

        def check_readyz() -> KubeClient | None:
            if server_proc is not None and server_proc.poll() is not None:
                tail = server_log_path.read_text(encoding="utf-8", errors="replace")[-3000:]
                raise VerificationError(
                    f"rustkube exited prematurely (rc={server_proc.returncode}):\n{tail}"
                )
            if not kc_path.is_file() or kc_path.stat().st_size == 0:
                return None
            cli = KubeClient(kc_path, run_dir / "tls")
            st, _ = cli.get("/readyz", timeout=3.0)
            return cli if st == 200 else None

        kube: KubeClient = wait_until("/readyz == 200", 60.0, 0.25, check_readyz)
        log("apiserver /readyz = 200")

        # Verify kube-root-ca.crt published by RootCaPublisher in kube-system & default.
        wait_until(
            "kube-system/kube-root-ca.crt ConfigMap",
            20.0,
            0.25,
            lambda: kube.get("/api/v1/namespaces/kube-system/configmaps/kube-root-ca.crt")[0] == 200,
        )
        # Verify default/kubernetes EndpointSlice exists and points at host_ipv4:api_port.
        st_kes, kes = kube.get("/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes")
        check(st_kes == 200, f"default/kubernetes EndpointSlice missing (HTTP {st_kes}): {kes}")
        # Verify rk-proxy nftables table exists (exact family + name).
        check(nft_table_exists(), f"rk-proxy nftables table {' '.join(PROXY_NFT_TABLE)} missing")
        log("RootCaPublisher, default/kubernetes EndpointSlice, and rk-proxy nftables verified")

        # -------------------------------------------------------------------
        # Phase 2: Deploy unmodified stock CoreDNS + kube-dns Service
        # -------------------------------------------------------------------
        log(f"deploying unmodified stock CoreDNS ({args.coredns_image})")
        for path, obj in build_coredns_manifests(
            coredns_image=args.coredns_image,
            cluster_dns=args.cluster_dns,
            cluster_domain=args.cluster_domain,
            cache_ttl=2,
        ):
            kube.create_or_ok(path, obj)

        def wait_coredns_pod() -> dict[str, Any] | None:
            st, data = kube.get("/api/v1/namespaces/kube-system/pods")
            if st != 200 or not isinstance(data, dict):
                return None
            for pod in data.get("items") or []:
                labels = (pod.get("metadata") or {}).get("labels") or {}
                if labels.get("k8s-app") != "kube-dns":
                    continue
                status = pod.get("status") or {}
                phase = status.get("phase")
                pod_ip = status.get("podIP") or ""
                conds = {c.get("type"): c.get("status") for c in (status.get("conditions") or [])}
                if phase == "Running" and pod_ip and conds.get("Ready") == "True":
                    return pod
            return None

        coredns_pod: dict[str, Any] = wait_until(
            "CoreDNS pod Running + Ready=True (via /ready:8181 probe)",
            120.0,
            0.5,
            wait_coredns_pod,
        )
        coredns_pod_name = coredns_pod["metadata"]["name"]
        coredns_pod_uid = coredns_pod["metadata"]["uid"]
        coredns = PodProcess(kube, cg_parent, "kube-system", coredns_pod_name, coredns_pod_uid)
        pinned_pods.append(coredns)
        coredns_pod_ip = coredns_pod["status"]["podIP"]
        log(f"stock CoreDNS Running & Ready: pod={coredns_pod_name} ip={coredns_pod_ip}")

        # Verify kube-dns EndpointSlice has CoreDNS PodIP ready (UDP 53 + TCP 53).
        def wait_kubedns_slice() -> dict[str, Any] | None:
            st, data = kube.get("/apis/discovery.k8s.io/v1/namespaces/kube-system/endpointslices")
            if st != 200 or not isinstance(data, dict):
                return None
            for sl in data.get("items") or []:
                labels = (sl.get("metadata") or {}).get("labels") or {}
                if labels.get("kubernetes.io/service-name") != "kube-dns":
                    continue
                eps = sl.get("endpoints") or []
                for ep in eps:
                    addrs = ep.get("addresses") or []
                    ready = (ep.get("conditions") or {}).get("ready")
                    if coredns_pod_ip in addrs and ready is True:
                        return sl
            return None

        wait_until("kube-dns EndpointSlice ready", 20.0, 0.25, wait_kubedns_slice)

        # Verify projected SA token + CA + Corefile + loop-free /etc/resolv.conf inside CoreDNS pod.
        coredns_sa_token = nsenter_read_file(
            coredns.pinned(), "/var/run/secrets/kubernetes.io/serviceaccount/token"
        ).strip()
        coredns_sa_ca = nsenter_read_file(
            coredns.pinned(), "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
        )
        coredns_sa_ns = nsenter_read_file(
            coredns.pinned(), "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
        ).strip()
        coredns_resolv = nsenter_read_file(coredns.pinned(), "/etc/resolv.conf")
        check(len(coredns_sa_token.split(".")) == 3, "CoreDNS projected SA token is not a JWT")
        check("BEGIN CERTIFICATE" in coredns_sa_ca, "CoreDNS projected ca.crt missing PEM header")
        check(coredns_sa_ns == "kube-system", f"CoreDNS projected namespace={coredns_sa_ns!r}, want 'kube-system'")
        coredns_upstreams = validate_coredns_resolv_conf_no_loop(coredns_resolv, args.cluster_dns)
        log(f"CoreDNS projected SA token/CA/namespace & upstream resolv.conf verified (upstreams={coredns_upstreams})")

        # -------------------------------------------------------------------
        # Phase 3: Create test namespace + client pod + backend pods/Services
        # -------------------------------------------------------------------
        ns = DEFAULT_TEST_NAMESPACE
        kube.create_or_ok("/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
        wait_until(
            f"{ns}/default ServiceAccount",
            15.0,
            0.2,
            lambda: kube.get(f"/api/v1/namespaces/{ns}/serviceaccounts/default")[0] == 200,
        )

        def make_pod(name: str, cmd: list[str], labels: dict[str, str], port: int | None = None) -> dict[str, Any]:
            c: dict[str, Any] = {
                "name": "app",
                "image": busybox_image,
                "imagePullPolicy": "IfNotPresent",
                "command": ["/bin/sh", "-c"],
                "args": cmd,
            }
            if port is not None:
                c["ports"] = [{"name": "http", "containerPort": port, "protocol": "TCP"}]
                c["readinessProbe"] = {
                    "tcpSocket": {"port": port},
                    "initialDelaySeconds": 1,
                    "periodSeconds": 1,
                }
            return {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": name, "namespace": ns, "labels": labels},
                "spec": {
                    "dnsPolicy": "ClusterFirst",
                    "automountServiceAccountToken": False,
                    "containers": [c],
                },
            }

        kube.create_or_ok(
            f"/api/v1/namespaces/{ns}/pods",
            make_pod("dns-client", [PROBE_CLIENT_CMD], {"app": "dns-client"}),
        )
        kube.create_or_ok(
            f"/api/v1/namespaces/{ns}/pods",
            make_pod("backend-a", ["exec httpd -f -p 8080 -h /www"], {"app": "web"}, port=8080),
        )
        kube.create_or_ok(
            f"/api/v1/namespaces/{ns}/pods",
            make_pod("backend-b", ["exec httpd -f -p 8080 -h /www"], {"app": "web"}, port=8080),
        )

        def wait_pod_ready(pod_name: str) -> dict[str, Any] | None:
            st, pod = kube.get(f"/api/v1/namespaces/{ns}/pods/{pod_name}")
            if st != 200 or not isinstance(pod, dict):
                return None
            status = pod.get("status") or {}
            conds = {c.get("type"): c.get("status") for c in (status.get("conditions") or [])}
            if status.get("phase") == "Running" and status.get("podIP") and conds.get("Ready") == "True":
                return pod
            return None

        client_pod = wait_until("dns-client pod Ready", 60.0, 0.25, lambda: wait_pod_ready("dns-client"))
        backend_a = wait_until("backend-a pod Ready", 60.0, 0.25, lambda: wait_pod_ready("backend-a"))
        backend_b = wait_until("backend-b pod Ready", 60.0, 0.25, lambda: wait_pod_ready("backend-b"))

        client = PodProcess(kube, cg_parent, ns, "dns-client", client_pod["metadata"]["uid"])
        pinned_pods.append(client)
        backend_ips = sorted([backend_a["status"]["podIP"], backend_b["status"]["podIP"]])
        log(f"workload pods Ready: client={client_pod['status']['podIP']} backends={backend_ips}")

        # Verify Exit Criterion 2: Pod /etc/resolv.conf INSIDE dns-client container!
        client_resolv_proc = nsenter_exec_in_pod(client.pinned(), ["/bin/cat", "/etc/resolv.conf"])
        check(
            client_resolv_proc.returncode == 0,
            f"failed to read /etc/resolv.conf inside dns-client container: {client_resolv_proc.stderr}",
        )
        client_resolv_text = client_resolv_proc.stdout
        parsed_resolv = validate_pod_resolv_conf(
            client_resolv_text,
            expected_nameserver=args.cluster_dns,
            expected_namespace=ns,
            cluster_domain=args.cluster_domain,
        )
        report["pod_resolv_conf"] = {
            "raw": client_resolv_text,
            "parsed": parsed_resolv,
        }
        log(f"PASS EC2: dns-client /etc/resolv.conf verified:\n{client_resolv_text.rstrip()}")

        # Create ClusterIP Service + Headless Service targeting backend-a & backend-b.
        web_svc = kube.create_or_ok(
            f"/api/v1/namespaces/{ns}/services",
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "web-svc", "namespace": ns},
                "spec": {
                    "selector": {"app": "web"},
                    "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}],
                },
            },
        )
        web_svc_ip = web_svc["spec"]["clusterIP"]
        check(bool(web_svc_ip) and web_svc_ip != "None", f"web-svc missing ClusterIP: {web_svc}")

        kube.create_or_ok(
            f"/api/v1/namespaces/{ns}/services",
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "web-headless", "namespace": ns},
                "spec": {
                    "clusterIP": "None",
                    "selector": {"app": "web"},
                    "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}],
                },
            },
        )

        def wait_service_endpoints(svc_name: str, expected_ips: list[str]) -> bool:
            st, data = kube.get(f"/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices")
            if st != 200 or not isinstance(data, dict):
                return False
            found: set[str] = set()
            for sl in data.get("items") or []:
                labels = (sl.get("metadata") or {}).get("labels") or {}
                if labels.get("kubernetes.io/service-name") != svc_name:
                    continue
                for ep in sl.get("endpoints") or []:
                    if (ep.get("conditions") or {}).get("ready") is True:
                        found.update(ep.get("addresses") or [])
            return sorted(found) == sorted(expected_ips)

        wait_until("web-svc EndpointSlice (2 backends)", 20.0, 0.25, lambda: wait_service_endpoints("web-svc", backend_ips))
        wait_until(
            "web-headless EndpointSlice (2 backends)",
            20.0,
            0.25,
            lambda: wait_service_endpoints("web-headless", backend_ips),
        )
        log(f"Services ready: web-svc={web_svc_ip}, web-headless=None -> {backend_ips}")

        # -------------------------------------------------------------------
        # Phase 4: Verify Exit Criterion 1 — A / SRV / PTR over UDP AND TCP!
        # -------------------------------------------------------------------
        domain = args.cluster_domain
        dns_results: dict[str, Any] = {}

        def query_both(label: str, qname: str, qtype: int, validator: Any) -> dict[str, Any]:
            per_proto: dict[str, Any] = {}
            for proto in ("udp", "tcp"):
                resp = wait_until(
                    f"DNS {proto.upper()} {label} ({qname})",
                    15.0,
                    0.3,
                    lambda p=proto: _attempt_query(
                        client.pinned(), args.cluster_dns, 53, qname, qtype, p, validator
                    ),
                )
                per_proto[proto] = resp
            dns_results[label] = per_proto
            return per_proto

        def _attempt_query(
            target: PinnedProcess, srv: str, port: int, qname: str, qtype: int, proto: str, validator: Any
        ) -> dict[str, Any] | None:
            resp = nsenter_dns_query(target, srv, port, qname, qtype, proto)
            if validator(resp):
                return resp
            return None

        # 4a. ClusterIP A record
        web_fqdn = f"web-svc.{ns}.svc.{domain}"
        query_both(
            "clusterip_A",
            web_fqdn,
            DNS_TYPE_A,
            lambda r: r["rcode"] == RCODE_NOERROR
            and [a.get("address") for a in r["answers"] if a.get("type") == DNS_TYPE_A] == [web_svc_ip],
        )

        # 4b. Headless Service A records (both backend pod IPs)
        headless_fqdn = f"web-headless.{ns}.svc.{domain}"
        query_both(
            "headless_A",
            headless_fqdn,
            DNS_TYPE_A,
            lambda r: r["rcode"] == RCODE_NOERROR
            and sorted(a.get("address", "") for a in r["answers"] if a.get("type") == DNS_TYPE_A) == backend_ips,
        )

        # 4c. ClusterIP SRV record (_http._tcp.web-svc.dns-test.svc.cluster.local)
        web_srv_qname = f"_http._tcp.{web_fqdn}"
        query_both(
            "clusterip_SRV",
            web_srv_qname,
            DNS_TYPE_SRV,
            lambda r: r["rcode"] == RCODE_NOERROR
            and any(
                a.get("type") == DNS_TYPE_SRV
                and a.get("port") == 80
                and a.get("target") == f"{web_fqdn}."
                for a in r["answers"]
            ),
        )

        # 4d. Headless SRV records (_http._tcp.web-headless.dns-test.svc.cluster.local)
        headless_srv_qname = f"_http._tcp.{headless_fqdn}"
        query_both(
            "headless_SRV",
            headless_srv_qname,
            DNS_TYPE_SRV,
            lambda r: r["rcode"] == RCODE_NOERROR
            and headless_srv_targets_ok(r["answers"], headless_fqdn, backend_ips),
        )

        # 4e. Reverse PTR records for web-svc, kube-dns, and kubernetes.default
        web_ptr_qname = reverse_ipv4_ptr(web_svc_ip)
        query_both(
            "web_svc_PTR",
            web_ptr_qname,
            DNS_TYPE_PTR,
            lambda r: r["rcode"] == RCODE_NOERROR
            and any(
                a.get("type") == DNS_TYPE_PTR and a.get("target") == f"{web_fqdn}."
                for a in r["answers"]
            ),
        )
        kubedns_ptr_qname = reverse_ipv4_ptr(args.cluster_dns)
        query_both(
            "kube_dns_PTR",
            kubedns_ptr_qname,
            DNS_TYPE_PTR,
            lambda r: r["rcode"] == RCODE_NOERROR
            and any(
                a.get("type") == DNS_TYPE_PTR and a.get("target") == f"kube-dns.kube-system.svc.{domain}."
                for a in r["answers"]
            ),
        )
        k8s_ptr_qname = reverse_ipv4_ptr("10.96.0.1")
        query_both(
            "kubernetes_PTR",
            k8s_ptr_qname,
            DNS_TYPE_PTR,
            lambda r: r["rcode"] == RCODE_NOERROR
            and any(
                a.get("type") == DNS_TYPE_PTR and a.get("target") == f"kubernetes.default.svc.{domain}."
                for a in r["answers"]
            ),
        )

        # 4f. Short-name resolution inside container via /etc/resolv.conf search path + ndots:5
        nslookup_proc = nsenter_exec_in_pod(client.pinned(), ["/bin/nslookup", "-type=a", "web-svc"])
        check(
            f"Name:\t{web_fqdn}" in nslookup_proc.stdout and f"Address: {web_svc_ip}" in nslookup_proc.stdout,
            f"in-container `nslookup -type=a web-svc` failed (rc={nslookup_proc.returncode}): "
            f"stdout={nslookup_proc.stdout!r} stderr={nslookup_proc.stderr!r}",
        )
        dns_results["short_name_nslookup"] = nslookup_proc.stdout.strip()

        # 4g. End-to-end HTTP GET using short Service name (`http://web-svc/`) inside dns-client container!
        wget_proc = nsenter_exec_in_pod(client.pinned(), ["/bin/wget", "-qO-", "http://web-svc/"])
        check(
            wget_proc.returncode == 0 and "rustkube-dns-backend-ok" in wget_proc.stdout,
            f"in-container `wget -qO- http://web-svc/` failed (rc={wget_proc.returncode}): "
            f"stdout={wget_proc.stdout!r} stderr={wget_proc.stderr!r}",
        )
        report["dns_answers"] = dns_results
        report["service_http_check"] = {
            "url": "http://web-svc/",
            "cluster_ip": web_svc_ip,
            "status": 200,
            "body": wget_proc.stdout.strip(),
        }
        log("PASS EC1: A (ClusterIP + Headless), SRV (ClusterIP + Headless), PTR (web-svc + kube-dns) over UDP & TCP + short-name nslookup + HTTP dataplane verified!")

        # -------------------------------------------------------------------
        # Phase 5: Dynamic Service create/delete reactivity & watch soak (EC3)
        # -------------------------------------------------------------------
        t_create = time.monotonic()
        dyn_svc = kube.create_or_ok(
            f"/api/v1/namespaces/{ns}/services",
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "dyn-svc", "namespace": ns},
                "spec": {
                    "selector": {"app": "web"},
                    "ports": [{"name": "http", "port": 8081, "targetPort": 8080, "protocol": "TCP"}],
                },
            },
        )
        dyn_ip = dyn_svc["spec"]["clusterIP"]
        dyn_fqdn = f"dyn-svc.{ns}.svc.{domain}"
        wait_until(
            "dynamic Service A record",
            15.0,
            0.15,
            lambda: _attempt_query(
                client.pinned(),
                args.cluster_dns,
                53,
                dyn_fqdn,
                DNS_TYPE_A,
                "udp",
                lambda r: r["rcode"] == RCODE_NOERROR
                and [a.get("address") for a in r["answers"] if a.get("type") == DNS_TYPE_A] == [dyn_ip],
            ),
        )
        create_latency_s = time.monotonic() - t_create

        # Verify dynamic Service over TCP too.
        dyn_tcp = nsenter_dns_query(client.pinned(), args.cluster_dns, 53, dyn_fqdn, DNS_TYPE_A, "tcp")
        check(
            dyn_tcp["rcode"] == RCODE_NOERROR
            and [a.get("address") for a in dyn_tcp["answers"] if a.get("type") == DNS_TYPE_A] == [dyn_ip],
            f"dynamic Service TCP A mismatch: {dyn_tcp}",
        )

        # Delete dyn-svc and measure latency until CoreDNS returns NXDOMAIN.
        t_delete = time.monotonic()
        st_del, _ = kube.delete(f"/api/v1/namespaces/{ns}/services/dyn-svc")
        check(st_del in (200, 202), f"DELETE dyn-svc failed: HTTP {st_del}")
        wait_until(
            "dynamic Service removal (NXDOMAIN)",
            20.0,
            0.25,
            lambda: _attempt_query(
                client.pinned(),
                args.cluster_dns,
                53,
                dyn_fqdn,
                DNS_TYPE_A,
                "udp",
                lambda r: classify_negative_answer(r) and r["rcode"] == RCODE_NXDOMAIN,
            ),
        )
        delete_latency_s = time.monotonic() - t_delete
        log(
            f"PASS EC3 dynamic reactivity: add={create_latency_s:.3f}s, "
            f"delete->NXDOMAIN={delete_latency_s:.3f}s"
        )

        def headless_a(fqdn: str) -> dict[str, Any]:
            return nsenter_dns_query(client.pinned(), args.cluster_dns, 53, fqdn, DNS_TYPE_A, "udp")

        def churn_headless_slice(i: int) -> dict[str, Any]:
            """Headless EndpointSlice churn: a selector-less headless Service
            with a hand-managed EndpointSlice; the slice ADD must appear in
            DNS and its REMOVE must disappear again."""
            hl_name = f"churn-hl-{i}"
            hl_fqdn = f"{hl_name}.{ns}.svc.{domain}"
            addrs = sorted([f"10.244.0.{200 + (i % 25)}", f"10.244.0.{230 + (i % 25)}"])
            kube.create_or_ok(
                f"/api/v1/namespaces/{ns}/services",
                {
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": hl_name, "namespace": ns},
                    "spec": {
                        "clusterIP": "None",
                        "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}],
                    },
                },
            )
            slice_name = f"{hl_name}-manual"
            kube.create_or_ok(
                f"/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices",
                {
                    "apiVersion": "discovery.k8s.io/v1",
                    "kind": "EndpointSlice",
                    "metadata": {
                        "name": slice_name,
                        "namespace": ns,
                        "labels": {"kubernetes.io/service-name": hl_name},
                    },
                    "addressType": "IPv4",
                    "endpoints": [{"addresses": [a], "conditions": {"ready": True}} for a in addrs],
                    "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
                },
            )
            t0 = time.monotonic()
            wait_until(
                f"headless churn {hl_name} slice add",
                15.0,
                0.2,
                lambda: (lambda r: r["rcode"] == RCODE_NOERROR
                         and sorted(a.get("address", "") for a in r["answers"] if a.get("type") == DNS_TYPE_A) == addrs)(
                    headless_a(hl_fqdn)
                ),
            )
            add_s = time.monotonic() - t0
            st_sd, _ = kube.delete(f"/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices/{slice_name}")
            check(st_sd in (200, 202), f"DELETE EndpointSlice {slice_name} failed: HTTP {st_sd}")
            t1 = time.monotonic()
            wait_until(
                f"headless churn {hl_name} slice remove",
                15.0,
                0.2,
                lambda: classify_negative_answer(headless_a(hl_fqdn)),
            )
            remove_s = time.monotonic() - t1
            st_hd, _ = kube.delete(f"/api/v1/namespaces/{ns}/services/{hl_name}")
            check(st_hd in (200, 202), f"DELETE {hl_name} failed: HTTP {st_hd}")
            return {"add_s": round(add_s, 3), "remove_s": round(remove_s, 3)}

        # Continuous watch/churn soak window (configurable up to 86400s for 24h soak).
        headless_churn: list[dict[str, Any]] = []
        def coredns_container() -> tuple[str, int]:
            st_cd, cd_pod = kube.get(f"/api/v1/namespaces/kube-system/pods/{coredns_pod_name}")
            check(st_cd == 200 and isinstance(cd_pod, dict), f"CoreDNS pod vanished (HTTP {st_cd})")
            check(
                (cd_pod.get("metadata") or {}).get("uid") == coredns_pod_uid,
                f"CoreDNS pod {coredns_pod_name} was replaced during the run",
            )
            return container_identity(cd_pod, "coredns")

        # P1-8: the soak covers ONE uninterrupted CoreDNS container attempt.
        coredns_at_soak_start = coredns_container()
        check_container_continuity(coredns_at_soak_start, coredns_at_soak_start, "CoreDNS")
        soak_start = time.monotonic()
        soak_deadline = soak_start + float(args.soak_seconds)
        churn_done = 0
        while churn_done < args.churn_cycles or time.monotonic() < soak_deadline:
            churn_name = f"churn-svc-{churn_done}"
            c_svc = kube.create_or_ok(
                f"/api/v1/namespaces/{ns}/services",
                {
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": churn_name, "namespace": ns},
                    "spec": {
                        "selector": {"app": "web"},
                        "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}],
                    },
                },
            )
            c_ip = c_svc["spec"]["clusterIP"]
            c_fqdn = f"{churn_name}.{ns}.svc.{domain}"
            wait_until(
                f"churn {churn_name} A",
                15.0,
                0.2,
                lambda fqdn=c_fqdn, ip=c_ip: _attempt_query(
                    client.pinned(),
                    args.cluster_dns,
                    53,
                    fqdn,
                    DNS_TYPE_A,
                    "udp",
                    lambda r: r["rcode"] == RCODE_NOERROR
                    and [a.get("address") for a in r["answers"] if a.get("type") == DNS_TYPE_A] == [ip],
                ),
            )
            st_cdel, _ = kube.delete(f"/api/v1/namespaces/{ns}/services/{churn_name}")
            check(st_cdel in (200, 202), f"DELETE {churn_name} failed: HTTP {st_cdel}")
            headless_churn.append(churn_headless_slice(churn_done))
            churn_done += 1
            if churn_done >= args.churn_cycles and time.monotonic() < soak_deadline:
                # Verify CoreDNS /ready + /health + live query during remaining soak window.
                r_st, _ = nsenter_http_get(client.pinned(), coredns_pod_ip, 8181, "/ready")
                h_st, _ = nsenter_http_get(client.pinned(), coredns_pod_ip, 8080, "/health")
                check(r_st == 200 and h_st == 200, f"CoreDNS probes degraded during soak: ready={r_st} health={h_st}")
                time.sleep(min(2.0, max(0.0, soak_deadline - time.monotonic())))

        soak_elapsed = time.monotonic() - soak_start
        # Verify CoreDNS Prometheus metrics & zero informer/watch errors in CoreDNS logs!
        m_st, m_body = nsenter_http_get(client.pinned(), coredns_pod_ip, 9153, "/metrics")
        check(m_st == 200 and "coredns_dns_requests_total" in m_body, f"CoreDNS metrics probe failed: HTTP {m_st}")

        coredns_at_soak_end = coredns_container()
        check_container_continuity(coredns_at_soak_start, coredns_at_soak_end, "CoreDNS")
        # Logs of exactly that container attempt (its restartCount).
        coredns_logs = read_pod_logs(
            data_dir / "logs",
            "kube-system",
            coredns_pod_name,
            coredns_pod_uid,
            "coredns",
            attempt=coredns_at_soak_start[1],
        )
        check_coredns_startup_evidence(coredns_logs)
        log_errors = scan_coredns_logs_for_errors(coredns_logs)
        check(
            not log_errors,
            f"CoreDNS logs contained informer/watch/auth/loop errors: {log_errors[:10]}",
        )
        report["informer_sync"] = {
            "coredns_pod": coredns_pod_name,
            "coredns_pod_ip": coredns_pod_ip,
            "coredns_container_id": coredns_at_soak_start[0],
            "coredns_restart_count": coredns_at_soak_end[1],
            "create_latency_s": round(create_latency_s, 3),
            "delete_latency_s": round(delete_latency_s, 3),
            "churn_cycles": churn_done,
            "headless_slice_churn": headless_churn,
            "coredns_log_error_count": len(log_errors),
            "coredns_log_lines": len(coredns_logs.splitlines()),
            **soak_summary(args.soak_seconds, soak_elapsed),
        }
        log(
            f"PASS EC3 informer stability: churn_cycles={churn_done} (+{len(headless_churn)} headless slice add/remove), "
            f"soak={soak_elapsed:.1f}s mode={report['informer_sync']['soak_mode']}, coredns_log_errors=0"
        )
        result = report

    finally:
        log("tearing down single-node RustKube and cleaning node state")
        for pp in pinned_pods:
            pp.close()
        server_started = server_proc is not None
        if server_proc is not None and server_proc.poll() is None:
            server_proc.send_signal(signal.SIGTERM)
            try:
                server_proc.wait(timeout=45)
                teardown["server_exit"] = "sigterm"
            except subprocess.TimeoutExpired:
                server_proc.kill()
                server_proc.wait(timeout=10)
                teardown["server_exit"] = "killed"
        elif server_proc is not None:
            teardown["server_exit"] = "exited-early"
        if server_proc is not None:
            teardown["server_rc"] = server_proc.returncode
        if reg_srv is not None:
            try:
                reg_srv.shutdown()
                reg_srv.server_close()
            except Exception:
                pass
        # The server must remove its own proxy table on SIGTERM; the harness
        # never deletes it (a leftover table is a teardown failure only).
        if server_started:
            record_nft_teardown(teardown)
        # Restore net.ipv4.ip_forward only if this run changed it.
        if changed_ip_fwd:
            try:
                ip_fwd_path.write_text(f"{prev_ip_fwd}\n", encoding="utf-8")
            except Exception:
                pass
        # Clean cgroup parent & rt runtime dir.
        if cg_parent.is_dir():
            for root, dirs, _ in os.walk(cg_parent, topdown=False):
                for d in dirs:
                    try:
                        (pathlib.Path(root) / d).rmdir()
                    except OSError:
                        pass
            try:
                cg_parent.rmdir()
            except OSError:
                pass
        shutil.rmtree(rt_run_dir, ignore_errors=True)
        if not args.keep_workdir:
            # Unmount any pod tmpfs mounts strictly beneath run_dir (deepest-first) before rmtree.
            run_prefix = str(run_dir) + "/"
            try:
                mounts_text = pathlib.Path("/proc/mounts").read_text(encoding="utf-8", errors="replace")
                submounts = [
                    line.split(" ")[1]
                    for line in mounts_text.splitlines()
                    if len(line.split(" ")) >= 2 and line.split(" ")[1].startswith(run_prefix)
                ]
                for mp in sorted(set(submounts), key=len, reverse=True):
                    subprocess.run(["umount", "-l", mp], capture_output=True, check=False)
            except OSError:
                pass
            shutil.rmtree(run_dir, ignore_errors=True)
            try:
                base_work.rmdir()
            except OSError:
                pass

    return finalize_report(result, teardown)


# ---------------------------------------------------------------------------
# Host-side remote SSH orchestrator
# ---------------------------------------------------------------------------


def build_ssh_base_cmd(ssh_host: str, ssh_config: str | None) -> list[str]:
    validate_ssh_host(ssh_host)
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
    if ssh_config:
        cmd.extend(["-F", ssh_config])
    cmd.append("--")
    cmd.append(ssh_host)
    return cmd


def remote_stage_script(parent: str) -> str:
    """Shell snippet (run as the SSH user) that creates an exclusive 0700
    `mktemp -d` staging dir under `parent` and prints its path. `parent` must
    be a real (non-symlink) directory owned by the SSH user and not writable
    by group/others, so nobody else can swap the files `sudo python3` runs."""
    q = shlex.quote(parent.rstrip("/"))
    return (
        "set -eu; umask 077; "
        f"p={q}; "
        'mkdir -p -m 0700 -- "$p"; '
        'if [ -L "$p" ] || [ ! -d "$p" ]; then echo "stage parent is not a real directory" >&2; exit 3; fi; '
        'if [ "$(stat -c %u -- "$p")" != "$(id -u)" ]; then echo "stage parent not owned by $(id -un)" >&2; exit 3; fi; '
        'm=$(stat -c %a -- "$p"); if [ $(( 0$m & 022 )) -ne 0 ]; then echo "stage parent is group/world-writable ($m)" >&2; exit 3; fi; '
        f'd=$(mktemp -d -- "$p/{RUN_DIR_PREFIX}stage-XXXXXXXXXX"); chmod 0700 -- "$d"; '
        'mkdir -m 0700 -- "$d/bin"; printf "%s\\n" "$d"'
    )


def run_remote(args: argparse.Namespace) -> dict[str, Any]:
    ssh_host = validate_ssh_host(args.ssh_host)
    bin_dir = pathlib.Path(args.bin_dir).resolve()
    for b in REQUIRED_BINS:
        check((bin_dir / b).is_file(), f"missing local binary {bin_dir / b}")

    ssh_cmd = build_ssh_base_cmd(ssh_host, args.ssh_config)
    self_path = pathlib.Path(__file__).resolve()
    stage_dir = ""

    def ssh_run(remote_cmd: str, check_rc: bool = True) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run([*ssh_cmd, remote_cmd], capture_output=True, text=True, check=False)
        if check_rc and proc.returncode != 0:
            raise VerificationError(
                f"remote command failed (rc={proc.returncode}): {remote_cmd}\n"
                f"stdout: {proc.stdout[-2000:]}\nstderr: {proc.stderr[-2000:]}"
            )
        return proc

    try:
        out = ssh_run(remote_stage_script(args.work_dir)).stdout.strip()
        stage_dir = validate_run_dir_under_base(out, args.work_dir)
        log(f"staging binaries and harness onto {ssh_host}:{stage_dir} (exclusive 0700)")
        scp_base = ["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
        if args.ssh_config:
            scp_base.extend(["-F", args.ssh_config])
        bin_files = [str(bin_dir / b) for b in REQUIRED_BINS]
        proc = subprocess.run(
            [*scp_base, *bin_files, f"{ssh_host}:{stage_dir}/bin/"],
            capture_output=True,
            text=True,
            check=False,
        )
        check(proc.returncode == 0, f"scp binaries failed: {proc.stderr}")
        proc2 = subprocess.run(
            [*scp_base, str(self_path), f"{ssh_host}:{stage_dir}/test_coredns_stock.py"],
            capture_output=True,
            text=True,
            check=False,
        )
        check(proc2.returncode == 0, f"scp harness failed: {proc2.stderr}")
        ssh_run(f"chmod 0700 {shlex.quote(stage_dir)}/bin/* {shlex.quote(stage_dir)}/test_coredns_stock.py")

        remote_argv = [
            "sudo",
            "python3",
            f"{stage_dir}/test_coredns_stock.py",
            "--node-local",
            "--bin-dir",
            f"{stage_dir}/bin",
            "--work-dir",
            args.work_dir,
            "--coredns-image",
            args.coredns_image,
            "--cluster-dns",
            args.cluster_dns,
            "--cluster-domain",
            args.cluster_domain,
            "--soak-seconds",
            str(args.soak_seconds),
            "--churn-cycles",
            str(args.churn_cycles),
        ]
        if args.cni_bin_dir:
            remote_argv.extend(["--cni-bin-dir", args.cni_bin_dir])
        if args.keep_workdir:
            remote_argv.append("--keep-workdir")

        log(f"executing test-coredns-stock on {ssh_host}")
        run_proc = subprocess.run(
            [*ssh_cmd, " ".join(shlex.quote(x) for x in remote_argv)],
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            check=False,
        )
        check(
            run_proc.returncode == 0,
            f"remote test-coredns-stock failed (rc={run_proc.returncode})",
        )
        report = json.loads(run_proc.stdout)
        return report
    finally:
        if stage_dir and not args.keep_workdir:
            ssh_run(f"sudo rm -rf -- {shlex.quote(stage_dir)}", check_rc=False)
            ssh_run(f"rmdir -- {shlex.quote(args.work_dir.rstrip('/'))} 2>/dev/null || true", check_rc=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Phase-1 S test-gate `test-coredns-stock`: Stock CoreDNS runs and resolves Services."
    )
    p.add_argument("--ssh-host", default="", help="Remote SSH host alias or target (parameterized; never hardcoded)")
    p.add_argument("--ssh-config", default="", help="Optional SSH config file path (-F)")
    p.add_argument("--node-local", action="store_true", help="Run directly on the target Linux node (requires root)")
    p.add_argument("--bin-dir", default="target/release", help="Directory containing rustkube* binaries")
    p.add_argument("--work-dir", default="/tmp/rk-coredns-stock", help="Base work directory on target node")
    p.add_argument("--cni-bin-dir", default="", help="Optional pre-installed CNI plugins directory")
    p.add_argument("--coredns-image", default=DEFAULT_COREDNS_IMAGE, help="Digest-pinned upstream CoreDNS image")
    p.add_argument("--cluster-dns", default=DEFAULT_CLUSTER_DNS, help="kube-dns Service ClusterIP")
    p.add_argument("--cluster-domain", default=DEFAULT_CLUSTER_DOMAIN, help="Cluster DNS domain suffix")
    p.add_argument(
        "--soak-seconds",
        type=int,
        default=15,
        help="Continuous watch/churn soak duration in seconds (pass 86400 for 24h soak hook)",
    )
    p.add_argument("--churn-cycles", type=int, default=3, help="Number of dynamic Service create/resolve/delete cycles")
    p.add_argument("--keep-workdir", action="store_true", help="Preserve work directory after exit")
    p.add_argument("--report-out", default="", help="Optional path to write JSON report")

    # Internal in-pod DNS probe sub-mode (invoked via nsenter -n).
    p.add_argument("--dns-probe", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--server", default="", help=argparse.SUPPRESS)
    p.add_argument("--port", type=int, default=53, help=argparse.SUPPRESS)
    p.add_argument("--qname", default="", help=argparse.SUPPRESS)
    p.add_argument("--qtype", type=int, default=DNS_TYPE_A, help=argparse.SUPPRESS)
    p.add_argument("--proto", choices=("udp", "tcp"), default="udp", help=argparse.SUPPRESS)
    p.add_argument("--timeout", type=float, default=3.0, help=argparse.SUPPRESS)
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.dns_probe:
        if args.proto == "udp":
            res = dns_query_udp(args.server, args.port, args.qname, args.qtype, timeout=args.timeout)
        else:
            res = dns_query_tcp(args.server, args.port, args.qname, args.qtype, timeout=args.timeout)
        print(json.dumps(res))
        return 0

    validate_cli_args(args)
    if args.node_local:
        report = run_node_local(args)
    else:
        report = run_remote(args)

    encoded = json.dumps(report, indent=2)
    if args.report_out:
        pathlib.Path(args.report_out).write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    return 0


def load_tests(loader: Any, standard_tests: Any, pattern: Any) -> Any:
    """`python3 -m unittest tools/coredns-stock/test_coredns_stock.py` runs
    the offline unit suite in the sibling `test_unit.py`."""
    here = str(pathlib.Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import test_unit  # noqa: PLC0415

    standard_tests.addTests(loader.loadTestsFromModule(test_unit))
    return standard_tests


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VerificationError as exc:
        log(f"FAIL: {exc}")
        raise SystemExit(1)
