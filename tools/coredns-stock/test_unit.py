#!/usr/bin/env python3
"""Offline unit tests for tools/coredns-stock/test_coredns_stock.py (PYTHONOPTIMIZE=1 safe)."""

from __future__ import annotations

import pathlib
import socket
import struct
import sys
import threading
import unittest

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


if __name__ == "__main__":
    unittest.main()
