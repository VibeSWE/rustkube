#!/usr/bin/env python3
"""Offline unit tests for tools/coredns-stock/test_coredns_stock.py (PYTHONOPTIMIZE=1 safe)."""

from __future__ import annotations

import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import test_coredns_stock as mod  # noqa: E402


def _make_dns_response(txid: int, qname: str, qtype: int, rcode: int, answers: list[tuple[str, int, bytes]]) -> bytes:
    flags = 0x8180 | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    question = mod.encode_dns_name(qname) + struct.pack("!HH", qtype, mod.DNS_CLASS_IN)
    body = bytearray(header + question)
    for rname, rtype, rdata in answers:
        body.extend(mod.encode_dns_name(rname))
        body.extend(struct.pack("!HHIH", rtype, mod.DNS_CLASS_IN, 30, len(rdata)))
        body.extend(rdata)
    return bytes(body)


class TestValidatorsAndManifests(unittest.TestCase):
    def test_validate_ssh_host_rejects_option_injection(self) -> None:
        self.assertEqual(mod.validate_ssh_host("example-node"), "example-node")
        for bad in ("", "-oProxyCommand=id", "host name", "host\nname"):
            with self.assertRaises(mod.VerificationError):
                mod.validate_ssh_host(bad)

    def test_validate_coredns_image_requires_upstream_digest_pin(self) -> None:
        repo, dig = mod.validate_coredns_image(mod.DEFAULT_COREDNS_IMAGE)
        self.assertTrue(repo.startswith("registry.k8s.io/coredns/coredns:"))
        self.assertTrue(dig.startswith("sha256:"))
        for bad in (
            "registry.k8s.io/coredns/coredns:v1.13.1",
            "docker.io/evil/coredns:v1.13.1@" + mod.DEFAULT_COREDNS_DIGEST,
            "registry.k8s.io/coredns/coredns:v1.13.1@sha256:short",
            # Strict repository equality (no prefix look-alikes).
            "registry.k8s.io/coredns/coredns-evil:v1.13.1@" + mod.DEFAULT_COREDNS_DIGEST,
            "registry.k8s.io/coredns/corednsx@" + mod.DEFAULT_COREDNS_DIGEST,
            "registry.k8s.io/coredns/coredns/sub:v1@" + mod.DEFAULT_COREDNS_DIGEST,
        ):
            with self.assertRaises(mod.VerificationError):
                mod.validate_coredns_image(bad)

    def test_validate_run_dir_under_base(self) -> None:
        ok = mod.validate_run_dir_under_base(
            "/tmp/rk-coredns-stock/rk-coredns-run-123", "/tmp/rk-coredns-stock"
        )
        self.assertEqual(ok, "/tmp/rk-coredns-stock/rk-coredns-run-123")
        for bad_run, bad_base in (
            ("/tmp/rk-coredns-stock", "/tmp/rk-coredns-stock"),
            ("/tmp/rk-coredns-stock/other", "/tmp/rk-coredns-stock"),
            ("/tmp/rk-coredns-stock/rk-coredns-run-1/sub", "/tmp/rk-coredns-stock"),
            ("/rk-coredns-run-1", "/"),
        ):
            with self.assertRaises(mod.VerificationError):
                mod.validate_run_dir_under_base(bad_run, bad_base)

    def test_validate_pod_resolv_conf(self) -> None:
        good = (
            "nameserver 10.96.0.10\n"
            "search dns-test.svc.cluster.local svc.cluster.local cluster.local\n"
            "options ndots:5\n"
        )
        parsed = mod.validate_pod_resolv_conf(good, "10.96.0.10", "dns-test")
        self.assertEqual(parsed["nameservers"], ["10.96.0.10"])
        self.assertEqual(parsed["options"], ["ndots:5"])

        # Wrong nameserver, missing ndots:5, or wrong namespace search must fail.
        for bad in (
            "nameserver 8.8.8.8\nsearch dns-test.svc.cluster.local svc.cluster.local cluster.local\noptions ndots:5\n",
            "nameserver 10.96.0.10\nsearch default.svc.cluster.local svc.cluster.local cluster.local\noptions ndots:5\n",
            "nameserver 10.96.0.10\nsearch dns-test.svc.cluster.local svc.cluster.local cluster.local\n",
        ):
            with self.assertRaises(mod.VerificationError):
                mod.validate_pod_resolv_conf(bad, "10.96.0.10", "dns-test")

    def test_validate_coredns_resolv_conf_no_loop(self) -> None:
        self.assertEqual(
            mod.validate_coredns_resolv_conf_no_loop("nameserver 192.0.2.1\n", "10.96.0.10"),
            ["192.0.2.1"],
        )
        with self.assertRaises(mod.VerificationError):
            mod.validate_coredns_resolv_conf_no_loop("nameserver 10.96.0.10\n", "10.96.0.10")
        with self.assertRaises(mod.VerificationError):
            mod.validate_coredns_resolv_conf_no_loop("nameserver 127.0.0.53\n", "10.96.0.10")

    def test_scan_coredns_logs_for_errors(self) -> None:
        clean = ".:53\nCoreDNS-1.13.1\nlinux/amd64\n"
        self.assertEqual(mod.scan_coredns_logs_for_errors(clean), [])
        dirty = (
            "E0101 reflector.go:150] Failed to watch *v1.Service: Unauthorized\n"
            "[FATAL] plugin/loop: Loop (127.0.0.1:53 -> :53) detected\n"
        )
        hits = mod.scan_coredns_logs_for_errors(dirty)
        self.assertEqual(len(hits), 2)

    def test_build_coredns_manifests_complete(self) -> None:
        manifests = mod.build_coredns_manifests(mod.DEFAULT_COREDNS_IMAGE)
        kinds = [obj["kind"] for _, obj in manifests]
        self.assertEqual(
            kinds,
            ["ServiceAccount", "ClusterRole", "ClusterRoleBinding", "ConfigMap", "Deployment", "Service"],
        )
        cr = manifests[1][1]
        self.assertEqual(cr["metadata"]["name"], "system:coredns")
        deploy = manifests[4][1]
        self.assertEqual(deploy["spec"]["template"]["spec"]["dnsPolicy"], "Default")
        self.assertEqual(
            deploy["spec"]["template"]["spec"]["containers"][0]["image"],
            mod.DEFAULT_COREDNS_IMAGE,
        )
        svc = manifests[5][1]
        self.assertEqual(svc["spec"]["clusterIP"], mod.DEFAULT_CLUSTER_DNS)

    def test_reverse_ipv4_ptr(self) -> None:
        self.assertEqual(mod.reverse_ipv4_ptr("10.96.0.10"), "10.0.96.10.in-addr.arpa")
        with self.assertRaises(mod.VerificationError):
            mod.reverse_ipv4_ptr("999.0.0.1")


class TestR1HarnessHardening(unittest.TestCase):
    def test_untagged_upstream_repo_is_accepted(self) -> None:
        repo, _ = mod.validate_coredns_image("registry.k8s.io/coredns/coredns@" + mod.DEFAULT_COREDNS_DIGEST)
        self.assertEqual(repo, mod.COREDNS_REPO)

    def test_probe_client_loops_forever(self) -> None:
        self.assertEqual(mod.PROBE_CLIENT_CMD, "while true; do sleep 3600; done")

    def test_cgroup_pod_uid_requires_pod_ctr_leaf(self) -> None:
        uid = "0b9c6c1e-1f1d-4c7e-9a43-6a3f3e2b1c00"
        self.assertEqual(mod.cgroup_pod_uid(f"0::/rkcd-1/pod-{uid}/ctr-abc123\n"), uid)
        for bad in (
            f"0::/rkcd-1/pod-{uid}\n",
            f"0::/rkcd-1/pod-{uid}/ctr-abc/extra\n",
            "0::/user.slice/session-1.scope\n",
            f"1:name=systemd:/pod-{uid}/ctr-abc\n",
        ):
            self.assertIsNone(mod.cgroup_pod_uid(bad), bad)

    def test_pod_log_files_by_uid_with_rotations_in_order(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cur = root / "kube-system_coredns-x_uid-1" / "coredns"
            stale = root / "kube-system_coredns-x_uid-0" / "coredns"
            cur.mkdir(parents=True)
            stale.mkdir(parents=True)
            (stale / "0.log").write_text("STALE\n", encoding="utf-8")
            (cur / "0.log").write_text("live0\n", encoding="utf-8")
            (cur / "0.log.20260101T000002Z").write_text("rot0b\n", encoding="utf-8")
            (cur / "0.log.20260101T000001Z").write_text("rot0a\n", encoding="utf-8")
            (cur / "1.log").write_text("live1\n", encoding="utf-8")
            (cur / "notes.txt").write_text("x\n", encoding="utf-8")
            names = [p.name for p in mod.pod_log_files(root, "kube-system", "coredns-x", "uid-1", "coredns")]
            self.assertEqual(
                names, ["0.log.20260101T000001Z", "0.log.20260101T000002Z", "0.log", "1.log"]
            )
            text = mod.read_pod_logs(root, "kube-system", "coredns-x", "uid-1", "coredns")
            self.assertEqual(text, "rot0a\nrot0b\nlive0\nlive1\n")
            self.assertNotIn("STALE", text)
            self.assertEqual(mod.read_pod_logs(root, "kube-system", "coredns-x", "uid-9", "coredns"), "")

    def test_coredns_log_evidence_fails_closed(self) -> None:
        good = (
            "2026-01-01T00:00:00Z stdout F .:53\n"
            "2026-01-01T00:00:00Z stdout F [INFO] plugin/reload: Running configuration SHA512 = ab\n"
            "2026-01-01T00:00:00Z stdout F CoreDNS-1.13.1\n"
        )
        mod.check_coredns_startup_evidence(good)
        for bad in ("", "  \n", ".:53\nCoreDNS-1.13.1\n", "[INFO] plugin/reload: Running configuration\n"):
            with self.assertRaises(mod.VerificationError):
                mod.check_coredns_startup_evidence(bad)

    def test_soak_summary_modes(self) -> None:
        self.assertEqual(mod.soak_summary(15, 16.0)["soak_mode"], "smoke")
        self.assertFalse(mod.soak_summary(15, 90000.0)["full_24h_soak"])
        s = mod.soak_summary(86400, 86400.5)
        self.assertEqual((s["soak_mode"], s["full_24h_soak"]), ("full_24h", True))
        s = mod.soak_summary(86400, 100.0)
        self.assertEqual((s["soak_mode"], s["full_24h_soak"]), ("full_24h", False))

    def test_headless_srv_targets_must_be_distinct_per_pod(self) -> None:
        fqdn = "web-headless.dns-test.svc.cluster.local"
        ips = ["10.244.0.5", "10.244.0.6"]

        def srv(t: str) -> dict:
            return {"type": mod.DNS_TYPE_SRV, "port": 8080, "target": t}

        good = [srv(f"10-244-0-5.{fqdn}."), srv(f"10-244-0-6.{fqdn}.")]
        self.assertTrue(mod.headless_srv_targets_ok(good, fqdn, ips))
        self.assertFalse(mod.headless_srv_targets_ok([srv(f"{fqdn}."), srv(f"{fqdn}.")], fqdn, ips))
        self.assertFalse(mod.headless_srv_targets_ok([good[0], good[0]], fqdn, ips))
        self.assertFalse(mod.headless_srv_targets_ok(good[:1], fqdn, ips))
        self.assertFalse(
            mod.headless_srv_targets_ok([good[0], srv(f"10-244-0-9.{fqdn}.")], fqdn, ips)
        )

    def test_remote_stage_is_exclusive_mktemp_under_verified_parent(self) -> None:
        script = mod.remote_stage_script("/tmp/rk-coredns-stock/")
        self.assertIn("umask 077", script)
        self.assertIn('mktemp -d -- "$p/rk-coredns-run-stage-XXXXXXXXXX"', script)
        self.assertIn("stat -c %u", script)
        self.assertIn("& 022", script)
        self.assertIn('[ -L "$p" ]', script)
        self.assertIn("p=/tmp/rk-coredns-stock;", script)
        quoted = mod.remote_stage_script("/tmp/a b;rm -rf x")
        self.assertIn("p='/tmp/a b;rm -rf x';", quoted)
        ok = mod.validate_run_dir_under_base(
            "/tmp/rk-coredns-stock/rk-coredns-run-stage-AbC123xyz0", "/tmp/rk-coredns-stock"
        )
        self.assertTrue(ok.endswith("stage-AbC123xyz0"))


class TestDnsWireCodecAndLoopbackTransport(unittest.TestCase):
    def test_parse_a_srv_ptr_and_compression(self) -> None:
        qname = "web-svc.dns-test.svc.cluster.local"
        a_pkt = _make_dns_response(
            0x1234,
            qname,
            mod.DNS_TYPE_A,
            mod.RCODE_NOERROR,
            [(qname, mod.DNS_TYPE_A, socket.inet_aton("10.96.42.7"))],
        )
        parsed_a = mod.parse_dns_response(a_pkt, expected_txid=0x1234)
        self.assertEqual(parsed_a["rcode"], mod.RCODE_NOERROR)
        self.assertEqual(parsed_a["answers"][0]["address"], "10.96.42.7")

        srv_q = "_http._tcp.web-svc.dns-test.svc.cluster.local"
        srv_rdata = struct.pack("!HHH", 0, 100, 80) + mod.encode_dns_name(qname)
        srv_pkt = _make_dns_response(
            0x2345,
            srv_q,
            mod.DNS_TYPE_SRV,
            mod.RCODE_NOERROR,
            [(srv_q, mod.DNS_TYPE_SRV, srv_rdata)],
        )
        parsed_srv = mod.parse_dns_response(srv_pkt, expected_txid=0x2345)
        self.assertEqual(parsed_srv["answers"][0]["port"], 80)
        self.assertEqual(parsed_srv["answers"][0]["target"], qname + ".")

        ptr_q = "7.42.96.10.in-addr.arpa"
        ptr_pkt = _make_dns_response(
            0x3456,
            ptr_q,
            mod.DNS_TYPE_PTR,
            mod.RCODE_NOERROR,
            [(ptr_q, mod.DNS_TYPE_PTR, mod.encode_dns_name(qname))],
        )
        parsed_ptr = mod.parse_dns_response(ptr_pkt, expected_txid=0x3456)
        self.assertEqual(parsed_ptr["answers"][0]["target"], qname + ".")

        # Test pointer compression (0xC0 0x0C pointing back to question name at offset 12).
        header = struct.pack("!HHHHHH", 0x7777, 0x8180, 1, 1, 0, 0)
        question = mod.encode_dns_name(qname) + struct.pack("!HH", mod.DNS_TYPE_A, mod.DNS_CLASS_IN)
        ans = b"\xc0\x0c" + struct.pack("!HHIH", mod.DNS_TYPE_A, mod.DNS_CLASS_IN, 60, 4) + socket.inet_aton("10.96.1.2")
        parsed_comp = mod.parse_dns_response(header + question + ans, expected_txid=0x7777)
        self.assertEqual(parsed_comp["answers"][0]["name"], qname + ".")
        self.assertEqual(parsed_comp["answers"][0]["address"], "10.96.1.2")

    def test_udp_and_tcp_dns_client_roundtrip(self) -> None:
        qname = "demo.default.svc.cluster.local"
        ip = "10.96.9.9"

        # Loopback mock UDP server.
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind(("127.0.0.1", 0))
        udp_port = udp_sock.getsockname()[1]

        def serve_udp() -> None:
            data, addr = udp_sock.recvfrom(4096)
            txid = struct.unpack("!H", data[:2])[0]
            resp = _make_dns_response(
                txid, qname, mod.DNS_TYPE_A, mod.RCODE_NOERROR, [(qname, mod.DNS_TYPE_A, socket.inet_aton(ip))]
            )
            udp_sock.sendto(resp, addr)
            udp_sock.close()

        t_udp = threading.Thread(target=serve_udp, daemon=True)
        t_udp.start()
        r_udp = mod.dns_query_udp("127.0.0.1", udp_port, qname, mod.DNS_TYPE_A)
        t_udp.join(timeout=3.0)
        self.assertEqual(r_udp["answers"][0]["address"], ip)

        # Loopback mock TCP server.
        tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_srv.bind(("127.0.0.1", 0))
        tcp_srv.listen(1)
        tcp_port = tcp_srv.getsockname()[1]

        def serve_tcp() -> None:
            conn, _ = tcp_srv.accept()
            hdr = mod._recv_exact(conn, 2)
            req_len = struct.unpack("!H", hdr)[0]
            req = mod._recv_exact(conn, req_len)
            txid = struct.unpack("!H", req[:2])[0]
            resp = _make_dns_response(
                txid, qname, mod.DNS_TYPE_A, mod.RCODE_NOERROR, [(qname, mod.DNS_TYPE_A, socket.inet_aton(ip))]
            )
            conn.sendall(struct.pack("!H", len(resp)) + resp)
            conn.close()
            tcp_srv.close()

        t_tcp = threading.Thread(target=serve_tcp, daemon=True)
        t_tcp.start()
        r_tcp = mod.dns_query_tcp("127.0.0.1", tcp_port, qname, mod.DNS_TYPE_A)
        t_tcp.join(timeout=3.0)
        self.assertEqual(r_tcp["answers"][0]["address"], ip)

    def test_no_runtime_assert_statements_in_harness(self) -> None:
        src = (TOOLS_DIR / "test_coredns_stock.py").read_text(encoding="utf-8")
        for idx, line in enumerate(src.splitlines(), start=1):
            stripped = line.lstrip()
            self.assertFalse(
                stripped.startswith("assert ") or stripped.startswith("assert("),
                f"test_coredns_stock.py:{idx} must not use `assert` (breaks PYTHONOPTIMIZE=1)",
            )

    def test_kubeconfig_parser_handles_quoted_yaml_fields(self) -> None:
        import base64
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "admin.kubeconfig"
            ca_b64 = base64.b64encode(b"ca-pem").decode("ascii")
            crt_b64 = base64.b64encode(b"crt-pem").decode("ascii")
            key_b64 = base64.b64encode(b"key-pem").decode("ascii")
            p.write_text(
                "apiVersion: v1\n"
                "clusters:\n"
                "- cluster:\n"
                f'    certificate-authority-data: "{ca_b64}"\n'
                '    server: "https://127.0.0.1:6443"\n'
                "users:\n"
                "- user:\n"
                f'    client-certificate-data: "{crt_b64}"\n'
                f'    client-key-data: "{key_b64}"\n',
                encoding="utf-8",
            )
            # KubeClient.__init__ loads SSL certs after extracting files, so ssl.SSLError
            # proves regex extraction + base64 decode succeeded on quoted YAML values.
            tls_dir = pathlib.Path(td) / "tls"
            with self.assertRaises(Exception):
                mod.KubeClient(p, tls_dir)
            self.assertEqual((tls_dir / "ca.crt").read_bytes(), b"ca-pem")
            self.assertEqual((tls_dir / "client.crt").read_bytes(), b"crt-pem")
            self.assertEqual((tls_dir / "client.key").read_bytes(), b"key-pem")


def _dns(rcode: int, answers: list[dict] | None = None, truncated: bool = False) -> dict:
    return {
        "rcode": rcode,
        "rcode_name": mod.RCODE_NAMES.get(rcode, f"RCODE{rcode}"),
        "truncated": truncated,
        "answers": answers or [],
    }


def _sleeper() -> subprocess.Popen:
    return subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL)


def _reap(p: subprocess.Popen) -> None:
    p.kill()
    p.wait()


def _open_fds() -> set[str]:
    return set(os.listdir("/proc/self/fd"))


def _nft_json(*tables: tuple[str, str]) -> str:
    items: list[dict] = [{"metainfo": {"version": "1.0.9", "json_schema_version": 1}}]
    items += [{"table": {"family": f, "name": n, "handle": i + 1}} for i, (f, n) in enumerate(tables)]
    return json.dumps({"nftables": items})


class TestR3NftTableListing(unittest.TestCase):
    """R3 P1-8: presence/absence only from a successful, well-formed
    `nft -j list tables`, matching exact family AND name."""

    def test_nonzero_exit_fails_even_with_enoent_text(self) -> None:
        for stderr in (
            "Error: No such file or directory\nlist table inet rustkube_proxy\n",
            "netlink: ENOENT\n",
            "Error: Could not process rule: Operation not permitted\n",
            "",
        ):
            with self.assertRaises(mod.VerificationError, msg=stderr):
                mod.classify_nft_tables_json(1, _nft_json(), stderr)

    def test_present_matching_table(self) -> None:
        self.assertTrue(mod.classify_nft_tables_json(0, _nft_json(("ip", "nat"), ("inet", "rustkube_proxy")), ""))

    def test_absent_table(self) -> None:
        self.assertFalse(mod.classify_nft_tables_json(0, _nft_json(), ""))
        self.assertFalse(mod.classify_nft_tables_json(0, _nft_json(("inet", "filter")), ""))

    def test_different_family_or_name_is_not_a_match(self) -> None:
        for other in (("ip", "rustkube_proxy"), ("ip6", "rustkube_proxy"), ("inet", "rustkube_proxy2")):
            self.assertFalse(mod.classify_nft_tables_json(0, _nft_json(other), ""), other)

    def test_malformed_json_fails(self) -> None:
        for bad in (
            "",
            "not json",
            "{",
            "[]",
            json.dumps({"nftables": {}}),
            json.dumps({"tables": []}),
            json.dumps({"nftables": ["x"]}),
            json.dumps({"nftables": [{"table": {"family": "inet"}}]}),
            json.dumps({"nftables": [{"table": "inet rustkube_proxy"}]}),
        ):
            with self.assertRaises(mod.VerificationError, msg=bad):
                mod.classify_nft_tables_json(0, bad, "")

    def test_nft_table_exists_runs_json_listing(self) -> None:
        ok = subprocess.CompletedProcess([], 0, _nft_json(("inet", "rustkube_proxy")), "")
        with mock.patch.object(mod.subprocess, "run", return_value=ok) as run:
            self.assertTrue(mod.nft_table_exists())
        self.assertEqual(run.call_args.args[0], ["nft", "-j", "list", "tables"])
        enoent = subprocess.CompletedProcess([], 1, "", "Error: No such file or directory\n")
        with mock.patch.object(mod.subprocess, "run", return_value=enoent):
            with self.assertRaises(mod.VerificationError):
                mod.nft_table_exists()
        with mock.patch.object(mod.subprocess, "run", side_effect=FileNotFoundError("nft")):
            with self.assertRaises(mod.VerificationError):
                mod.nft_table_exists()


class TestR3NoHarnessNftDelete(unittest.TestCase):
    """R3 P1-7: the harness never deletes the proxy table; a remaining
    table is reported only as a teardown failure."""

    def test_leftover_table_is_reported_never_deleted(self) -> None:
        left = subprocess.CompletedProcess([], 0, _nft_json(("inet", "rustkube_proxy")), "")
        teardown: dict = {"server_exit": "sigterm", "server_rc": 0}
        with mock.patch.object(mod.subprocess, "run", return_value=left) as run:
            mod.record_nft_teardown(teardown)
        for call in run.call_args_list:
            self.assertEqual(call.args[0], ["nft", "-j", "list", "tables"], call)
        self.assertIs(teardown["nft_table_removed_by_server"], False)
        self.assertNotIn("nft_table_fallback_deleted", teardown)
        with self.assertRaises(mod.VerificationError):
            mod.finalize_report({"informer_sync": {}}, teardown)

    def test_inspection_error_is_reported_never_deleted(self) -> None:
        bad = subprocess.CompletedProcess([], 1, "", "Error: No such file or directory\n")
        teardown: dict = {"server_exit": "sigterm", "server_rc": 0}
        with mock.patch.object(mod.subprocess, "run", return_value=bad) as run:
            mod.record_nft_teardown(teardown)
        self.assertEqual(run.call_count, 1)
        self.assertIsNone(teardown["nft_table_removed_by_server"])
        self.assertIn("nft_inspection_error", teardown)
        with self.assertRaises(mod.VerificationError):
            mod.finalize_report({"informer_sync": {}}, teardown)

    def test_removed_table_passes(self) -> None:
        gone = subprocess.CompletedProcess([], 0, _nft_json(), "")
        teardown: dict = {"server_exit": "sigterm", "server_rc": 0}
        with mock.patch.object(mod.subprocess, "run", return_value=gone):
            mod.record_nft_teardown(teardown)
        self.assertEqual(mod.finalize_report({"informer_sync": {}}, teardown)["status"], "PASS")

    def test_harness_source_has_no_nft_delete(self) -> None:
        src = pathlib.Path(mod.__file__).read_text(encoding="utf-8")
        self.assertNotRegex(src, r'"nft"[^\n]*"delete"')
        self.assertNotIn("nft_table_fallback_deleted", src)


class TestR2NegativeDnsAndSoakContinuity(unittest.TestCase):
    """P1-8: strict negative answers, one uninterrupted CoreDNS attempt."""

    def test_negative_answer_classification(self) -> None:
        a = {"type": mod.DNS_TYPE_A, "address": "10.244.0.200"}
        cname = {"type": mod.DNS_TYPE_CNAME, "target": "x."}
        self.assertTrue(mod.classify_negative_answer(_dns(mod.RCODE_NXDOMAIN)))
        self.assertTrue(mod.classify_negative_answer(_dns(mod.RCODE_NOERROR)))
        self.assertTrue(mod.classify_negative_answer(_dns(mod.RCODE_NOERROR, [cname])))
        self.assertFalse(mod.classify_negative_answer(_dns(mod.RCODE_NOERROR, [a])))
        for bad in (
            _dns(2),  # SERVFAIL
            _dns(5),  # REFUSED
            _dns(4),  # NOTIMP
            _dns(mod.RCODE_NXDOMAIN, truncated=True),
            _dns(mod.RCODE_NOERROR, truncated=True),
        ):
            with self.assertRaises(mod.FatalVerificationError, msg=str(bad)):
                mod.classify_negative_answer(bad)

    def test_wait_until_stops_on_fatal_but_retries_transient(self) -> None:
        t0 = time.monotonic()
        with self.assertRaises(mod.FatalVerificationError):
            mod.wait_until("servfail", 30.0, 0.01, lambda: mod.classify_negative_answer(_dns(2)))
        self.assertLess(time.monotonic() - t0, 5.0)
        seq = iter([_dns(mod.RCODE_NOERROR, [{"type": mod.DNS_TYPE_A}]), _dns(mod.RCODE_NXDOMAIN)])
        self.assertTrue(mod.wait_until("stale then gone", 5.0, 0.01, lambda: mod.classify_negative_answer(next(seq))))

    def test_container_identity_and_continuity(self) -> None:
        def pod(cid: str, restarts: int, running: bool = True) -> dict:
            state = {"running": {"startedAt": "2026-01-01T00:00:00Z"}} if running else {"waiting": {}}
            return {
                "status": {
                    "containerStatuses": [
                        {"name": "sidecar", "containerID": "rk://side", "restartCount": 7, "state": state},
                        {"name": "coredns", "containerID": cid, "restartCount": restarts, "state": state},
                    ]
                }
            }

        start = mod.container_identity(pod("rk://c1", 0), "coredns")
        self.assertEqual(start, ("rk://c1", 0))
        mod.check_container_continuity(start, mod.container_identity(pod("rk://c1", 0), "coredns"), "CoreDNS")
        for end in (("rk://c2", 0), ("rk://c1", 1), ("rk://c2", 1)):
            with self.assertRaises(mod.VerificationError, msg=str(end)):
                mod.check_container_continuity(start, end, "CoreDNS")
        with self.assertRaises(mod.VerificationError):
            mod.check_container_continuity(("rk://c1", 2), ("rk://c1", 2), "CoreDNS")
        for bad in (pod("", 0), pod("rk://c1", 0, running=False), {"status": {}}):
            with self.assertRaises(mod.VerificationError):
                mod.container_identity(bad, "coredns")

    def test_log_files_scoped_to_one_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cur = root / "kube-system_coredns-x_uid-1" / "coredns"
            cur.mkdir(parents=True)
            (cur / "0.log.20260101T000001Z").write_text("rot0\n", encoding="utf-8")
            (cur / "0.log").write_text("live0\n", encoding="utf-8")
            (cur / "1.log").write_text("Failed to watch\n", encoding="utf-8")
            names = [p.name for p in mod.pod_log_files(root, "kube-system", "coredns-x", "uid-1", "coredns", 0)]
            self.assertEqual(names, ["0.log.20260101T000001Z", "0.log"])
            self.assertEqual(
                mod.read_pod_logs(root, "kube-system", "coredns-x", "uid-1", "coredns", attempt=1),
                "Failed to watch\n",
            )


class TestR2PinnedPodProcess(unittest.TestCase):
    """P1-9: pidfd + namespace/root fds, verified after pinning."""

    def test_pin_holds_fds_of_the_target_and_builds_fd_paths(self) -> None:
        child = _sleeper()
        try:
            pin = mod.PinnedProcess.pin(child.pid, "u1", pod_uid_of=lambda _pid: "u1")
            try:
                for ns, fd in pin.ns_fds.items():
                    self.assertEqual(os.readlink(f"/proc/self/fd/{fd}"), os.readlink(f"/proc/{child.pid}/ns/{ns}"))
                self.assertEqual(os.readlink(f"/proc/self/fd/{pin.root_fd}"), "/")
                self.assertEqual(pin.start_time, mod.proc_start_time(child.pid))
                argv, fds = pin.nsenter_argv(("net",), ["/bin/true"])
                self.assertEqual(argv, ["nsenter", f"--net=/proc/self/fd/{pin.ns_fds['net']}", "--", "/bin/true"])
                self.assertEqual(fds, (pin.ns_fds["net"],))
                argv, fds = pin.nsenter_argv(mod.POD_EXEC_NAMESPACES, ["/bin/cat"])
                self.assertNotIn("-t", argv)
                self.assertFalse(any(str(child.pid) in a for a in argv), argv)
                self.assertEqual(len(fds), len(mod.POD_EXEC_NAMESPACES))
                rargv, rfds = pin.root_read_argv("/etc/resolv.conf")
                self.assertIn(f"/proc/self/fd/{pin.root_fd}", rargv)
                self.assertEqual(rfds, (pin.root_fd,))
                self.assertTrue(pin.alive())
                pin.verify("u1", pod_uid_of=lambda _pid: "u1")
            finally:
                pin.close()
        finally:
            _reap(child)

    def test_pin_rejects_wrong_pod_or_reused_pid_and_leaks_no_fds(self) -> None:
        child = _sleeper()
        try:
            before = _open_fds()
            with self.assertRaises(mod.VerificationError):
                mod.PinnedProcess.pin(child.pid, "u1", pod_uid_of=lambda _pid: "other")
            ticks = iter([100, 101])
            with self.assertRaises(mod.VerificationError):
                mod.PinnedProcess.pin(child.pid, "u1", pod_uid_of=lambda _pid: "u1", start_time_of=lambda _p: next(ticks))
            self.assertEqual(_open_fds(), before)
        finally:
            _reap(child)

    def test_dead_pin_is_detected(self) -> None:
        child = _sleeper()
        pin = mod.PinnedProcess.pin(child.pid, "u1", pod_uid_of=lambda _pid: "u1")
        try:
            _reap(child)
            self.assertFalse(pin.alive())
            with self.assertRaises(mod.VerificationError):
                pin.verify("u1", pod_uid_of=lambda _pid: "u1")
        finally:
            pin.close()

    def test_pod_process_repins_after_container_restart(self) -> None:
        class FakeKube:
            uid = "u1"

            def get(self, _path: str) -> tuple[int, dict]:
                return 200, {"metadata": {"uid": self.uid}, "status": {"phase": "Running"}}

        kube = FakeKube()
        a, b = _sleeper(), _sleeper()
        target = {"pid": a.pid}
        pp = mod.PodProcess(kube, pathlib.Path("/nonexistent"), "ns", "p", "u1")  # type: ignore[arg-type]
        try:
            with mock.patch.object(mod, "pid_pod_uid", return_value="u1"), mock.patch.object(
                mod, "find_pod_container_pid", side_effect=lambda _root, _uid: target["pid"]
            ):
                first = pp.pinned()
                self.assertEqual(first.pid, a.pid)
                self.assertIs(pp.pinned(), first)
                _reap(a)
                target["pid"] = b.pid
                second = pp.pinned()
                self.assertEqual(second.pid, b.pid)
                self.assertEqual(first.ns_fds, {})
                kube.uid = "u2"
                with self.assertRaises(mod.VerificationError):
                    pp.pinned()
        finally:
            pp.close()
            _reap(b)
            if a.returncode is None:
                _reap(a)

    @unittest.skipUnless(os.geteuid() == 0, "chroot/setns need root")
    def test_reads_and_nsenter_go_through_pinned_fds(self) -> None:
        child = _sleeper()
        try:
            pin = mod.PinnedProcess.pin(child.pid, "u1", pod_uid_of=lambda _pid: "u1")
            try:
                with tempfile.NamedTemporaryFile("w", delete=False) as f:
                    f.write("pinned-root-ok\n")
                try:
                    self.assertEqual(mod.nsenter_read_file(pin, f.name), "pinned-root-ok\n")
                finally:
                    os.unlink(f.name)
                out = mod.nsenter_exec_in_pod(pin, ["/bin/sh", "-c", "echo in-ns"])
                self.assertEqual((out.returncode, out.stdout), (0, "in-ns\n"), out.stderr)
            finally:
                pin.close()
        finally:
            _reap(child)


class TestR2FinalReport(unittest.TestCase):
    """P2-3: top-level PASS only after both teardown checks."""

    def test_pass_only_after_teardown_checks(self) -> None:
        good = {"server_exit": "sigterm", "server_rc": 0, "nft_table_removed_by_server": True}
        out = mod.finalize_report({"informer_sync": {}}, dict(good))
        self.assertEqual(out["status"], "PASS")
        self.assertEqual(out["teardown"], good)
        for bad in (
            {**good, "server_exit": "killed"},
            {**good, "server_rc": 1},
            {**good, "nft_table_removed_by_server": False},
            {**good, "nft_table_removed_by_server": None, "nft_inspection_error": "EPERM"},
        ):
            with self.assertRaises(mod.VerificationError, msg=str(bad)):
                mod.finalize_report({"informer_sync": {}}, bad)
        with self.assertRaises(mod.VerificationError):
            mod.finalize_report(None, dict(good))


class TestCniProfiles(unittest.TestCase):
    """Minimal default vs conformance (ipMasq + portmap) CNI config."""

    def test_write_cni_config_minimal_default_and_conformance_portmap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            conf_dir, _ = mod.write_cni_config(root / "min")
            min_cfg = json.loads((conf_dir / "10-rk-coredns.conflist").read_text(encoding="utf-8"))
            self.assertEqual([p["type"] for p in min_cfg["plugins"]], ["ptp"])
            self.assertFalse(min_cfg["plugins"][0]["ipMasq"])

            conf_dir2, _ = mod.write_cni_config(root / "conf", ip_masq=True, portmap=True)
            conf_cfg = json.loads((conf_dir2 / "10-rk-coredns.conflist").read_text(encoding="utf-8"))
            self.assertEqual([p["type"] for p in conf_cfg["plugins"]], ["ptp", "portmap"])
            self.assertTrue(conf_cfg["plugins"][0]["ipMasq"])
            self.assertEqual(
                conf_cfg["plugins"][1],
                {"type": "portmap", "capabilities": {"portMappings": True}, "snat": True},
            )

    def test_ensure_cni_plugins_require_portmap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cni_bin = root / "bin"
            cni_bin.mkdir()
            for name in ("ptp", "host-local"):
                (cni_bin / name).write_bytes(b"")
            self.assertEqual(mod.ensure_cni_plugins(root, cni_bin, require_portmap=False), cni_bin)
            with self.assertRaises(mod.VerificationError):
                mod.ensure_cni_plugins(root, cni_bin, require_portmap=True)
            (cni_bin / "portmap").write_bytes(b"")
            self.assertEqual(mod.ensure_cni_plugins(root, cni_bin, require_portmap=True), cni_bin)


if __name__ == "__main__":
    unittest.main()
