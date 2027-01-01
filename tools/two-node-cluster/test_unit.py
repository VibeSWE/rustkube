#!/usr/bin/env python3
"""Offline unit tests for tools/two-node-cluster (no cluster, no ssh, no root).

    python3 -m unittest discover -s tools/two-node-cluster -p 'test_*.py' -v
    python3 -O -m unittest discover -s tools/two-node-cluster -p 'test_*.py' -v

The end-to-end driver tests run the real `main()` against a fake runner that
decodes each node-side program (`python3 -I -` on stdin) and answers like the
two nodes would, so check ordering, required-check failures and teardown ordering
are observed exactly as the harness performs them.
"""

from __future__ import annotations

import ast
import base64
import contextlib
import errno
import io
import ipaddress
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))

import two_node_cluster as t  # noqa: E402
import sctp_probe  # noqa: E402

A, B = "node-a.test", "node-b.test"
BASE_ARGS = [
    "--server-host", A,
    "--agent-host", B,
    "--server-bin-dir", "/opt/rk/bin",
    "--agent-bin-dir", "/opt/rk/bin",
    "--server-cni-bin-dir", "/opt/rk/cni",
    "--agent-cni-bin-dir", "/opt/rk/cni",
    "--run-id", "abcd1234",
]


def args(cmd: str = "run", *extra: str) -> list[str]:
    return [cmd, *BASE_ARGS, *extra]


def plan(**kw) -> t.Plan:
    base = dict(
        run_id="abcd1234",
        server_host=A,
        agent_host=B,
        server_bin_dir="/opt/rk/bin",
        agent_bin_dir="/opt/rk/bin",
        server_cni_bin_dir="/opt/rk/cni",
        agent_cni_bin_dir="/opt/rk/cni",
        server_ip="192.0.2.10",
        agent_ip="192.0.2.11",
    )
    base.update(kw)
    return t.Plan(**base)


def plan6(**kw) -> t.Plan:
    """node A + node B + 4 more workers."""
    return plan(extra_agents=[{"host": f"node-{c}.test", "ip": f"192.0.2.{12 + i}", "pod_cidr": f"10.247.{2 + i}.0/24"} for i, c in enumerate("cdef")], **kw)


def parse(argv: list[str]):
    a = t.build_parser().parse_args(argv)
    return a, t.plan_from_args(a)


def errors(argv: list[str]) -> list[str]:
    a, p = parse(argv)
    return t.validate_args(a, p)


def source_flags(path: Path, *, stop_at_tests: bool = True) -> set[str]:
    text = path.read_text(encoding="utf-8")
    if stop_at_tests:
        # The test module, not a lone `#[cfg(test)]` item earlier in the file.
        text = re.split(r"#\[cfg\(test\)\]\s*mod tests\b", text, maxsplit=1)[0]
    return set(re.findall(r'"(--[a-z0-9][a-z0-9-]*)"', text))


def flags_of(argv: list[str]) -> list[str]:
    return [a.split("=", 1)[0] for a in argv if a.startswith("--") and a != "--"]


# --------------------------------------------------------------------------


class CliValidation(unittest.TestCase):
    def test_defaults_are_valid(self):
        self.assertEqual(errors(args()), [])
        self.assertEqual(errors(args("up")), [])
        self.assertEqual(errors(args("plan")), [])

    def test_required_flags(self):
        for missing in ("--server-host", "--agent-host", "--server-bin-dir", "--agent-bin-dir", "--server-cni-bin-dir", "--agent-cni-bin-dir"):
            argv = list(BASE_ARGS)
            i = argv.index(missing)
            del argv[i : i + 2]
            with self.subTest(missing=missing), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                t.build_parser().parse_args(["run", *argv])

    def test_teardown_needs_run_id_and_valid_hosts(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            t.build_parser().parse_args(["teardown", "--server-host", A, "--agent-host", B])
        self.assertEqual(errors(["teardown", "--server-host", A, "--agent-host", B, "--run-id", "abcd1234"]), [])
        self.assertTrue(errors(["teardown", "--server-host", A, "--agent-host", B, "--run-id", "ABCD"]))
        self.assertTrue(errors(["teardown", "--server-host=-oProxyCommand=x", "--agent-host", B, "--run-id", "abcd1234"]))

    def test_bad_run_id_hosts_and_paths(self):
        self.assertTrue(any("run id" in e for e in errors([*args(), "--run-id", "Bad_ID"])))
        self.assertTrue(errors(["run", *[x if x != B else A for x in BASE_ARGS]]))  # same node twice
        self.assertTrue(any("host" in e for e in errors(["run", "--server-host=-oProxyCommand=sh", *BASE_ARGS[2:]])))
        self.assertTrue(any("absolute" in e for e in errors(["run", *[x if x != "/opt/rk/cni" else "cni" for x in BASE_ARGS]])))

    def test_local_hosts_allowed_together(self):
        argv = ["run", *[("local" if x in (A, B) else x) for x in BASE_ARGS]]
        self.assertEqual(errors(argv), [])

    def test_port_collisions_rejected(self):
        for flag, port in (("--api-port", "6443"), ("--api-port", "10250"), ("--kubelet-port", "10250"), ("--metrics-port", "10260"),
                           ("--api-port", "29500"), ("--api-port", "31000"), ("--metrics-port", "40000"), ("--api-port", "80"),
                           ("--agent-kubelet-port", "10250"), ("--agent-kubelet-port", "10248"), ("--agent-kubelet-port", "6443"),
                           ("--agent-kubelet-port", "29100"), ("--agent-kubelet-port", "45000"), ("--agent-kubelet-port", "0")):
            with self.subTest(flag=flag, port=port):
                self.assertTrue(errors(args("run", flag, port)), f"{flag} {port} accepted")
        self.assertTrue(any("distinct" in e for e in errors(args("run", "--api-port", "17000", "--metrics-port", "17000"))))
        self.assertTrue(any("distinct" in e for e in errors(args("run", "--agent-kubelet-port", "20250"))))
        self.assertEqual(errors(args("run", "--agent-kubelet-port", "21000")), [])

    def test_node_port_range(self):
        self.assertTrue(any("overlaps K3s" in e for e in errors(args("run", "--node-port-range", "30000-30100"))))
        self.assertTrue(errors(args("run", "--node-port-range", "500-600")))
        self.assertTrue(errors(args("run", "--node-port-range", "29999-29000")))
        self.assertTrue(errors(args("run", "--node-port-range", "x")))

    def test_cidr_collisions_rejected(self):
        cases = [
            ("--cluster-cidr", "10.42.0.0/16"),  # K3s pods
            ("--service-cidr", "10.43.0.0/16"),  # K3s services
            ("--service-cidr", "10.96.0.0/12"),  # RustKube default (nightly)
            ("--cluster-cidr", "10.244.0.0/16"),
            ("--service-cidr", "10.247.0.0/16"),  # == cluster cidr
            ("--agent-pod-cidr", "10.247.0.0/24"),  # == server pod cidr
            ("--agent-pod-cidr", "10.200.1.0/24"),  # outside cluster cidr
            ("--cluster-dns", "10.247.0.10"),
            ("--cluster-dns", "10.248.0.0"),
            ("--server-pod-cidr", "10.247.0.0/30"),
            ("--cluster-cidr", "fd00::/64"),
            ("--server-pod-cidr", "10.247.0.1/24"),  # host bits set
        ]
        for flag, val in cases:
            with self.subTest(flag=flag, val=val):
                self.assertTrue(errors(args("run", flag, val)), f"{flag} {val} accepted")
        self.assertTrue(errors(args("run", "--k3s-cidrs", "10.247.0.0/16")))

    def test_node_ips(self):
        self.assertTrue(errors(args("run", "--server-ip", "10.247.0.5")))
        self.assertTrue(errors(args("run", "--server-ip", "192.0.2.1", "--agent-ip", "192.0.2.1")))
        self.assertTrue(errors(args("run", "--agent-ip", "fe80::1")))
        self.assertEqual(errors(args("run", "--server-ip", "192.0.2.1", "--agent-ip", "192.0.2.2")), [])

    def test_remote_base_rejections(self):
        for base in ("/", "relative", "/var/lib/rancher/x", "/var/lib", "/tmp/rk", "/var/tmp/rk", "/var/lib/kubelet", "/var/lib/cni/x",
                     "/etc/cni", "/run/k3s/x", "/var/lib/rustkube", "/var/lib/rk/../rancher", "/opt", "/var/lib/rk-two-node/"):
            with self.subTest(base=base):
                self.assertTrue(errors(args("run", "--remote-base", base)), base)
        self.assertEqual(errors(args("run", "--remote-base", "/srv/rk2n")), [])

    def test_hook_flags(self):
        self.assertTrue(any("e2e-test" in e for e in errors(args("run", "--conformance-focus", "multinode"))))
        self.assertEqual(errors(args("run", "--conformance-focus", "multinode", "--e2e-test", "/opt/e2e.test")), [])
        self.assertTrue(errors(args("run", "--keep-alive-secs", "5")))
        self.assertTrue(errors(args("up", "--keep-alive")))
        self.assertEqual(errors(args("run", "--keep-alive", "--keep-alive-secs", "5", "--run-cmd", "true")), [])

    def test_ssh_options_cannot_weaken_host_keys(self):
        for o in ("StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null", "ProxyCommand=sh -c x", "LocalCommand=x"):
            with self.subTest(o=o):
                self.assertTrue(errors(args("run", "--ssh-option", o)))
        self.assertEqual(errors(args("run", "--ssh-option", "ConnectTimeout=5")), [])

    def test_image_validation(self):
        self.assertEqual(t.plan_violations(plan(image="registry.k8s.io/e2e-test-images/busybox:1.36.1-1")), [])
        for bad in ("Busybox", "busybox;rm", "busy box", ""):
            self.assertTrue(t.plan_violations(plan(image=bad)), bad)

    def test_multinode_focus_matches_exactly_the_two_specs(self):
        rx = re.compile(t.multinode_focus())
        for spec in t.MULTINODE_SPECS:
            self.assertTrue(rx.search(spec), spec)
        self.assertFalse(rx.search("[sig-apps] Daemon set should run and stop simple daemon [Conformance]"))
        self.assertEqual(t.resolve_focus("multinode"), t.multinode_focus())
        self.assertEqual(t.resolve_focus("Foo"), "Foo")
        self.assertIsNone(t.resolve_focus(None))


class FlagsMatchShippedBinaries(unittest.TestCase):
    """Every flag the harness renders is parsed by today's binaries."""

    def test_server_flags(self):
        known = source_flags(REPO / "crates/rustkube-server-single/src/cli.rs")
        used = set(flags_of(t.server_argv(plan(resolv_conf="/etc/resolv.conf"))))
        self.assertTrue(used, "no flags rendered")
        self.assertEqual(used - known, set())
        for f in ("--no-local-csi", "--enable-agent-join", "--bootstrap-token-file", "--advertise-host", "--kubelet-port", "--cni-conf-dir", "--pod-cidr", "--spawn-runtime"):
            self.assertIn(f, used)

    def test_agent_flags(self):
        known = source_flags(REPO / "crates/rustkube/src/agent.rs")
        for proxy in (True, False):
            used = set(flags_of(t.agent_argv(plan(agent_proxy=proxy))))
            self.assertEqual(used - known, set())
            self.assertIn("--kubelet-port", used)
            self.assertIn("--client-ca-file", used)
            self.assertIn("--cgroup-parent", used)
            self.assertIn("--cluster-dns", used)
        self.assertNotIn("--spawn-runtime", flags_of(t.agent_argv(plan())))
        argv = t.agent_argv(plan(resolv_conf="/run/systemd/resolve/resolv.conf"))
        self.assertEqual(set(flags_of(argv)) - known, set())
        self.assertEqual(argv[argv.index("--cluster-dns") + 1], t.DEFAULT_CLUSTER_DNS)
        self.assertEqual(argv[argv.index("--resolv-conf") + 1], "/run/systemd/resolve/resolv.conf")
        self.assertNotIn("--resolv-conf", t.agent_argv(plan()))

    def test_serving_signer_matches_rk_authn(self):
        src = (REPO / "crates/rk-authn/src/csr.rs").read_text(encoding="utf-8")
        self.assertRegex(src, r'pub const SIGNER_KUBELET_SERVING: &str =\s*"' + re.escape(t.SIGNER_KUBELET_SERVING) + '"')

    def test_csr_identity_of_a_real_rust_serving_request(self):
        # A kubelet-serving PKCS#10 request generated by the Rust side (the
        # controller's Ed25519 signing fixture): CN, DNS and IP SANs.
        src = (REPO / "crates/rk-controller-manager/src/csr.rs").read_text(encoding="utf-8")
        m = re.search(r'const ED25519_SERVING_CSR: &str = "\\\n(-----BEGIN CERTIFICATE REQUEST-----.*?-----END CERTIFICATE REQUEST-----)', src, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(t.csr_identity(m.group(1).encode()), (["system:node:ed-node"], ["ed-node"], ["10.0.0.10"]))

    def test_runtime_flags(self):
        argv = t.rt_argv(plan())
        sep = argv.index("--")
        # The anchor's flags live in its library CLI since the single `rustkube`
        # executable (the bin is a thin wrapper); fall back to the bin on older trees.
        anchor_cli = REPO / "crates/rustkube-anchor/src/cli.rs"
        anchor_src = anchor_cli if anchor_cli.exists() else REPO / "crates/rustkube-anchor/src/bin/rustkube-anchor.rs"
        anchor_known = source_flags(anchor_src, stop_at_tests=False)
        rt_known = source_flags(REPO / "crates/rustkube-rt/src/rt.rs")
        self.assertEqual(set(flags_of(argv[:sep])) - anchor_known, set())
        self.assertEqual(set(flags_of(argv[sep + 1 :])) - rt_known, set())
        self.assertTrue(argv[sep + 1].endswith("/rustkube-rt"))

    def test_server_single_has_no_agent_subcommand(self):
        main_rs = (REPO / "crates/rustkube-server-single/src/cli.rs").read_text(encoding="utf-8")
        # `--disable agent` (apply_disable) is a component switch, not a subcommand.
        main_rs = re.sub(r"\nfn apply_disable\(.*?\n}\n", "\n", main_rs, flags=re.S)
        self.assertNotIn('"agent" =>', main_rs, "rustkube-server-single grew `agent`: the harness uses `rustkube agent`")
        self.assertEqual(t.agent_argv(plan())[:2], ["/opt/rk/bin/rustkube", "agent"])

    def test_agent_kubelet_port_is_private(self):
        # rk-kubelet's default (what a plain agent would otherwise publish) is K3s's kubelet port: the
        # harness always passes its own.
        cfg = (REPO / "crates/rk-kubelet/src/config.rs").read_text(encoding="utf-8")
        m = re.search(r"pub const KUBELET_PORT: i32 = (\d+);", cfg)
        self.assertIsNotNone(m)
        self.assertIn(int(m.group(1)), t.K3S_TCP_PORTS)
        self.assertEqual(t.DEFAULT_AGENT_KUBELET_PORT, 20251)
        self.assertNotIn(t.DEFAULT_AGENT_KUBELET_PORT, t.K3S_TCP_PORTS)
        self.assertNotEqual(t.DEFAULT_AGENT_KUBELET_PORT, t.DEFAULT_KUBELET_PORT)

    def test_proxy_table_name_matches_rk_proxy(self):
        src = (REPO / "crates/rk-proxy-nft/src/transaction.rs").read_text(encoding="utf-8")
        self.assertIn(f'pub const RUSTKUBE_TABLE: &str = "{t.PROXY_TABLE[1]}";', src)


class Rendering(unittest.TestCase):
    def test_dual_stack_service_route_requires_node_source(self):
        p = plan(dual_stack=True, cni_profile="conformance", iface="host0")
        route = [{"dev": "host0", "prefsrc": "fd77:1::1"}]
        self.assertFalse(p.ipv6_service_route_ok("server", []))
        self.assertTrue(p.ipv6_service_route_ok("server", route))
        self.assertFalse(p.ipv6_service_route_ok("agent", route))
        self.assertFalse(p.ipv6_service_route_ok("server", [{"dev": "lo", "prefsrc": "fd77:1::1"}]))

    def test_dual_stack_routed_node_blocks(self):
        p = plan(dual_stack=True, cni_profile="conformance", iface="host0")
        for index, role in enumerate(p.roles(), 1):
            args = t.server_argv(p) if role == "server" else t.agent_argv(p)
            self.assertIn(f"fd77:1::{index},fd77:2:0:{index}::/64", args)
            ipam = p.conflist(role)["plugins"][0]["ipam"]
            self.assertEqual(ipam["ranges"][1][0]["rangeStart"], f"fd77:2:0:{index}::2")
            self.assertEqual(ipam["routes"][-1]["dst"], "::/0")
        self.assertIn(p.service_cidr + ",fd77:3::/112", t.server_argv(p))
        self.assertNotIn("--ipv6-node-network", t.server_argv(plan()))
        self.assertTrue(t.plan_violations(plan(dual_stack=True)))


    def setUp(self):
        self.p = plan()

    def test_local_csi_is_opt_in(self):
        self.assertIn("--no-local-csi", t.server_argv(self.p))
        self.assertIn("--no-local-csi", t.agent_argv(self.p))
        self.p.local_csi = True
        self.assertNotIn("--no-local-csi", t.agent_argv(self.p))
        argv = t.server_argv(self.p)
        self.assertNotIn("--no-local-csi", argv)
        self.assertEqual(argv[:4], ["/opt/rk/bin/rustkube-server-single", "server", "--single-node", "--spawn-runtime"])

    def test_allow_insecure_apiservice_tls_is_opt_in(self):
        self.assertNotIn("--allow-insecure-apiservice-tls", t.server_argv(self.p))
        self.p.allow_insecure_apiservice_tls = True
        argv = t.server_argv(self.p)
        self.assertIn("--allow-insecure-apiservice-tls", argv)
        known = source_flags(REPO / "crates/rustkube-server-single/src/cli.rs")
        self.assertEqual(set(flags_of(argv)) - known, set())

    def test_lb_mode_is_opt_in(self):
        self.assertNotIn("--lb-mode", t.server_argv(self.p))
        self.assertNotIn("--lb-interface", t.agent_argv(self.p))
        self.p.lb_mode = "l2"
        self.p.lb_pool = "10.77.0.240-10.77.0.250"
        self.p.iface = "host0"
        s_argv = t.server_argv(self.p)
        a_argv = t.agent_argv(self.p)
        self.assertIn("--lb-mode", s_argv)
        self.assertIn("--lb-pool", s_argv)
        self.assertIn("--lb-interface", s_argv)
        self.assertIn("--lb-interface", a_argv)
        self.assertNotIn("--lb-mode", a_argv)
        known = (
            source_flags(REPO / "crates/rustkube-server-single/src/cli.rs")
            | source_flags(REPO / "crates/rustkube-server-single/src/lb.rs")
        )
        self.assertEqual(set(flags_of(s_argv)) - known, set())

    def test_runtime_config_is_opt_in(self):
        self.assertNotIn("--runtime-config", t.server_argv(self.p))
        self.p.runtime_config = "resource.k8s.io/v1beta2=true"
        argv = t.server_argv(self.p)
        self.assertEqual(argv[argv.index("--runtime-config") + 1], "resource.k8s.io/v1beta2=true")
        self.assertNotIn("--runtime-config", t.agent_argv(self.p))
        known = source_flags(REPO / "crates/rustkube-server-single/src/cli.rs")
        self.assertEqual(set(flags_of(argv)) - known, set())

    def test_terminated_pod_gc_threshold_is_opt_in(self):
        flag = "--terminated-pod-gc-threshold"
        self.assertNotIn(flag, t.server_argv(self.p))
        self.p.terminated_pod_gc_threshold = 100
        argv = t.server_argv(self.p)
        self.assertEqual(argv[argv.index(flag) + 1], "100")
        self.assertNotIn(flag, t.agent_argv(self.p))
        self.assertIn(flag, source_flags(REPO / "crates/rustkube-server-single/src/cli.rs"))

    def test_server_argv_values(self):
        argv = t.server_argv(self.p)
        kv = dict(zip(argv[2:], argv[3:]))
        self.assertEqual(argv[:5], ["/opt/rk/bin/rustkube-server-single", "server", "--single-node", "--no-local-csi", "--spawn-runtime"])
        self.assertEqual(kv["--bind-addr"], "192.0.2.10:16443")
        self.assertEqual(kv["--advertise-host"], "192.0.2.10")
        self.assertEqual(kv["--metrics-bind-addr"], "127.0.0.1:16260")
        self.assertEqual(kv["--controller-manager-port"], "10257")
        self.assertEqual(kv["--scheduler-port"], "10259")
        self.assertEqual(kv["--kubelet-port"], "20250")
        self.assertEqual(kv["--pod-cidr"], "10.247.0.0/24")
        self.assertEqual(kv["--service-cidr"], "10.248.0.0/16")
        self.assertEqual(kv["--service-node-port-range"], "29000-29999")
        self.assertEqual(kv["--rt-cgroup-parent"], "/sys/fs/cgroup/rk2n-abcd1234-server")
        self.assertTrue(kv["--runtime-socket"].endswith("/rt/rt.sock"))
        self.assertNotIn("--bootstrap-token", argv, "token must never be on argv")
        for path_flag in ("--data-dir", "--runtime-socket", "--cni-conf-dir", "--bootstrap-token-file"):
            self.assertTrue(kv[path_flag].startswith(self.p.workdir("server") + "/"), path_flag)

    def test_agent_and_rt_argv(self):
        argv = t.agent_argv(self.p)
        kv = dict(zip(argv[2:], argv[3:]))
        self.assertEqual(kv["--node-ip"], "192.0.2.11")
        self.assertEqual(kv["--kubelet-port"], "20251")
        other = t.agent_argv(plan(agent_kubelet_port=21000))
        self.assertEqual(dict(zip(other[2:], other[3:]))["--kubelet-port"], "21000")
        self.assertEqual(kv["--pod-cidr"], "10.247.1.0/24")
        self.assertNotIn("--bootstrap-token", argv)
        for f in ("--bootstrap-kubeconfig", "--data-dir", "--runtime-socket", "--cni-conf-dir"):
            self.assertTrue(kv[f].startswith(self.p.workdir("agent") + "/"), f)
        self.assertIn("--enable-proxy", argv)
        self.assertIn("--disable-proxy", t.agent_argv(plan(agent_proxy=False)))
        # Inbound kubelet clients chain to the RustKube CA the agent node holds.
        self.assertEqual(kv["--client-ca-file"], self.p.paths("agent")["ca"])
        self.assertTrue(kv["--client-ca-file"].startswith(self.p.workdir("agent") + "/"))
        rt = t.rt_argv(self.p)
        rkv = dict(zip(rt, rt[1:]))
        self.assertEqual(rkv["--socket"], "rk2n-abcd1234-agent")
        self.assertEqual(rkv["--anchor"], "rk2n-abcd1234-agent")
        self.assertEqual(rkv["--run-dir"] + "/rt.sock", kv["--runtime-socket"])
        self.assertEqual(rkv["--volume-root"], rkv["--allow-host-path"] + "/pods")
        self.assertEqual(rkv["--cgroup-parent"], "/sys/fs/cgroup/rk2n-abcd1234-agent")
        # The agent reads pod usage under the SAME parent rustkube-rt uses.
        self.assertEqual(kv["--cgroup-parent"], rkv["--cgroup-parent"])
        self.assertEqual(rkv["--allow-host-path"], kv["--data-dir"] + "/kubelet")

    def test_serving_approve_args_and_payload(self):
        self.assertEqual(
            t.serving_approve_args("csr-x"),
            ["replace", "--raw", "/apis/certificates.k8s.io/v1/certificatesigningrequests/csr-x/approval", "-f", "-"],
        )
        with self.assertRaises(t.HarnessError):
            t.serving_approve_args("../bad")
        item = serving_csr_item("csr-x", "rk2n-abcd1234-wk", "192.0.2.11", uid="u-1", rv="42")
        payload = t.serving_approve_payload(item)
        self.assertEqual(payload["apiVersion"], "certificates.k8s.io/v1")
        self.assertEqual(payload["kind"], "CertificateSigningRequest")
        self.assertEqual(payload["metadata"]["uid"], "u-1")
        self.assertEqual(payload["metadata"]["resourceVersion"], "42")
        self.assertEqual(payload["status"]["conditions"][-1]["type"], "Approved")
        self.assertEqual(payload["status"]["conditions"][-1]["status"], "True")

    def test_csr_identity_rejects_multi_pem_and_malformed_extensions(self):
        good = fake_serving_csr_pem(["system:node:wk"], ["wk"], ["192.0.2.11"])
        evil = fake_serving_csr_pem(["system:node:wk"], ["evil.example"], ["192.0.2.10"])
        # Multi-block PEM, leading/trailing text, inline marker: all refused.
        for bad_pem in (
            good + evil,
            evil + good,
            b"prefix\n" + good,
            good + b"suffix\n",
            b"junk " + good,
            good.replace(b"\n", b"\r"),
        ):
            with self.assertRaises(t.HarnessError):
                t.csr_identity(bad_pem)
        # Trailing field appended inside the SAN Extension SEQUENCE (OID, extnValue, trailing OCTET STRING)
        # must be rejected so harness and signer cannot read different SANs.
        name = _der(0x31, _der(0x30, _der(0x06, bytes.fromhex("550403")) + _der(0x0C, b"system:node:wk")))
        evil_san = _der(0x30, _der(0x82, b"evil.example") + _der(0x87, ipaddress.ip_address("192.0.2.10").packed))
        good_san = _der(0x30, _der(0x82, b"wk") + _der(0x87, ipaddress.ip_address("192.0.2.11").packed))
        trailing_ext = _der(0x30, _der(0x06, bytes.fromhex("551d11")) + _der(0x04, evil_san) + _der(0x04, good_san))
        dup_ext = _der(0x30, _der(0x06, bytes.fromhex("551d11")) + _der(0x04, good_san)) * 2
        for exts in (trailing_ext, dup_ext):
            attr = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d01090e")) + _der(0x31, _der(0x30, exts)))
            spki = _der(0x30, _der(0x30, _der(0x06, bytes.fromhex("2a8648ce3d0201"))) + _der(0x03, b"\x00\x04"))
            info = _der(0x30, _der(0x02, b"\x00") + _der(0x30, name) + spki + _der(0xA0, attr))
            req = _der(0x30, info + _der(0x30, _der(0x06, bytes.fromhex("2a8648ce3d040302"))) + _der(0x03, b"\x00\x30\x00"))
            b64 = base64.b64encode(req).decode()
            pem = f"-----BEGIN CERTIFICATE REQUEST-----\n{b64}\n-----END CERTIFICATE REQUEST-----\n".encode()
            with self.assertRaises(t.HarnessError):
                t.csr_identity(pem)

    def test_pending_serving_csr_is_checked_before_approval(self):
        node, ip = "rk2n-abcd1234-wk", "192.0.2.11"
        good = serving_csr_item("csr-b", node, ip)
        self.assertEqual(t.pending_serving_csr([good], node, ip)["metadata"]["name"], "csr-b")
        # Not (yet) there, decided, another signer or requester: skipped.
        approved = serving_csr_item("csr-old", node, ip)
        approved["status"] = {"conditions": [{"type": "Approved", "status": "True"}]}
        client = serving_csr_item("csr-client", node, ip)
        client["spec"]["signerName"] = "kubernetes.io/kube-apiserver-client-kubelet"
        other = serving_csr_item("csr-other", "rk2n-abcd1234-cp", "192.0.2.10")
        self.assertIsNone(t.pending_serving_csr([], node, ip))
        self.assertIsNone(t.pending_serving_csr([approved, client, other], node, ip))
        self.assertEqual(t.pending_serving_csr([approved, client, other, good], node, ip)["metadata"]["name"], "csr-b")
        # Missing uid or resourceVersion is fatal (cannot bind approval safely).
        for missing in ("uid", "resourceVersion"):
            bad_meta = serving_csr_item("csr-nometa", node, ip)
            bad_meta["metadata"].pop(missing)
            with self.assertRaises(t.FatalCheck, msg=missing):
                t.pending_serving_csr([bad_meta], node, ip)
        # Anything but exactly CN=system:node:<B>, DNS <B>, IP <B's IP>: never approved.
        for kw in (
            {"cns": ["system:node:rk2n-abcd1234-cp"]},
            {"cns": [f"system:node:{node}", f"system:node:{node}"]},
            {"cns": []},
            {"dns": [node, "evil.example"]},
            {"dns": ["*." + node]},
            {"dns": []},
            {"ips": ["192.0.2.10"]},
            {"ips": [ip, "192.0.2.10"]},
            {"ips": []},
        ):
            with self.assertRaises(t.FatalCheck, msg=kw):
                t.pending_serving_csr([serving_csr_item("csr-bad", node, ip, **kw)], node, ip)
        junk = serving_csr_item("csr-junk", node, ip)
        junk["spec"]["request"] = base64.b64encode(b"not a csr").decode()
        with self.assertRaises(t.FatalCheck):
            t.pending_serving_csr([junk], node, ip)
        with self.assertRaises(t.HarnessError):
            t.pending_serving_csr([good], node, None)

    def test_resource_metrics_need_cpu_and_memory_of_the_pod(self):
        good = resource_metrics_text("ns1", "sleep-b")
        self.assertIn("sleep-b", t.check_resource_metrics(good, "ns1", "sleep-b"))
        for text in (
            "",
            good.replace("container_memory_working_set_bytes", "container_memory_rss"),
            good.replace("container_cpu_usage_seconds_total", "node_cpu_usage_seconds_total"),
            good.replace('pod="sleep-b"', 'pod="sleep-a"'),
            good.replace('namespace="ns1"', 'namespace="other"'),
            good.replace(" 1234567 ", " 0 "),
        ):
            with self.assertRaises(t.HarnessError):
                t.check_resource_metrics(text, "ns1", "sleep-b")

    def test_unknown_ip_refused(self):
        with self.assertRaises(t.HarnessError):
            t.server_argv(plan(server_ip=None))
        with self.assertRaises(t.HarnessError):
            t.agent_argv(plan(agent_ip=None))

    def test_cni_conflist_is_private_and_bridgeless(self):
        for role in t.ROLES:
            c = t.cni_conflist(self.p.pod_cidr(role), self.p.paths(role)["cni_ipam_dir"])
            types = [pl["type"] for pl in c["plugins"]]
            self.assertEqual(types, ["ptp", "loopback"])
            self.assertNotIn("bridge", types)
            self.assertNotIn("portmap", types)
            self.assertNotIn(c["name"], ("cbr0", "k8s-pod-network", "flannel"))
            ptp = c["plugins"][0]
            self.assertIs(ptp["ipMasq"], False)
            self.assertTrue(ptp["ipam"]["dataDir"].startswith(self.p.workdir(role) + "/"))
            net = ipaddress.ip_network(ptp["ipam"]["ranges"][0][0]["subnet"])
            self.assertEqual(str(net), self.p.pod_cidr(role))
            self.assertIn(ipaddress.ip_address(ptp["ipam"]["ranges"][0][0]["gateway"]), net)

    def test_cni_conformance_profile(self):
        p = plan(cni_profile="conformance")
        for role in t.ROLES:
            c = p.conflist(role)
            self.assertEqual(c["name"], f"rk2n-{p.run_id}")
            self.assertEqual([pl["type"] for pl in c["plugins"]], ["ptp", "portmap", "loopback"])
            ptp, pm = c["plugins"][0], c["plugins"][1]
            self.assertIs(ptp["ipMasq"], True)
            self.assertEqual(pm, {"type": "portmap", "capabilities": {"portMappings": True}, "snat": True})
            r = ptp["ipam"]["ranges"][0][0]
            # masquerade exempts the whole cluster CIDR; allocation stays in the node's /24
            self.assertEqual(r["subnet"], p.cluster_cidr)
            node = ipaddress.ip_network(p.pod_cidr(role))
            for k in ("rangeStart", "rangeEnd", "gateway"):
                self.assertIn(ipaddress.ip_address(r[k]), node)
            self.assertNotEqual(r["gateway"], r["rangeStart"])
            self.assertTrue(ptp["ipam"]["dataDir"].startswith(p.workdir(role) + "/"))
        self.assertEqual(plan().cni_network(), "rk2n")
        with self.assertRaises(t.HarnessError):
            t.cni_conflist("10.99.0.0/24", "/x", profile="conformance", cluster_cidr="10.247.0.0/16")
        with self.assertRaises(t.HarnessError):
            t.cni_conflist("10.247.0.0/24", "/x", profile="bogus")
        self.assertTrue(any("cni-profile" in v for v in t.plan_violations(plan(cni_profile="bogus"))))
        self.assertEqual(t.plan_violations(p), [])

    def test_conformance_profile_uses_upstream_node_port_range(self):
        # Upstream e2e asserts NodePorts lie in 30000-32767 ("out-of-range nodePort" otherwise).
        _, iso = parse(args("plan"))
        self.assertEqual(iso.node_port_range, "29000-29999")
        _, conf = parse(args("plan", "--cni-profile", "conformance", "--server-ip", "192.0.2.11", "--agent-ip", "192.0.2.12"))
        self.assertEqual(conf.node_port_range, "30000-32767")
        # Upstream e2e probes the canonical kubelet port 10250 on each node IP.
        self.assertEqual(conf.kubelet_port, 10250)
        self.assertEqual(conf.agent_kubelet_port, 10250)
        self.assertEqual(t.plan_violations(conf), [])
        self.assertIn("--service-node-port-range", (sa := t.server_argv(conf)))
        self.assertEqual(sa[sa.index("--service-node-port-range") + 1], "30000-32767")
        # The isolated (K3s-coexisting) profile still refuses the K3s range.
        _, bad = parse(args("plan", "--node-port-range", "30000-32767"))
        self.assertTrue(any("overlaps K3s NodePort range" in v for v in t.plan_violations(bad)))
        _, explicit = parse(args("plan", "--cni-profile", "conformance", "--node-port-range", "31000-31999"))
        self.assertEqual(explicit.node_port_range, "31000-31999")

    def test_cni_nat_cleanup_only_this_network(self):
        rules = "\n".join([
            "-P POSTROUTING ACCEPT",
            "-N CNI-HOSTPORT-DNAT",
            "-N CNI-aaaa",
            "-N CNI-bbbb",
            "-N CNI-DN-cccc",
            '-A POSTROUTING -s 10.247.0.2/32 -m comment --comment "name: \\"rk2n-abcd1234\\" id: \\"c1\\"" -j CNI-aaaa',
            '-A POSTROUTING -s 10.247.0.9/32 -m comment --comment "name: \\"rk-cpl\\" id: \\"zz\\"" -j CNI-bbbb',
            '-A CNI-aaaa -d 10.247.0.0/16 -m comment --comment "name: \\"rk2n-abcd1234\\" id: \\"c1\\"" -j ACCEPT',
            '-A CNI-aaaa ! -d 224.0.0.0/4 -m comment --comment "name: \\"rk2n-abcd1234\\" id: \\"c1\\"" -j MASQUERADE',
            '-A CNI-bbbb ! -d 224.0.0.0/4 -m comment --comment "name: \\"rk-cpl\\" id: \\"zz\\"" -j MASQUERADE',
            '-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \\"rk2n-abcd1234\\" id: \\"c2\\"" -m multiport --dports 8080 -j CNI-DN-cccc',
            "-A CNI-HOSTPORT-MASQ -m mark --mark 0x2000/0x2000 -j MASQUERADE",
        ])
        dels, chains = t.cni_nat_cleanup(rules, "rk2n-abcd1234")
        self.assertEqual(len(dels), 4)
        self.assertTrue(all(d[:4] == ["iptables", "-t", "nat", "-D"] for d in dels))
        self.assertEqual([d[4] for d in dels], ["POSTROUTING", "CNI-HOSTPORT-DNAT", "CNI-aaaa", "CNI-aaaa"])
        self.assertIn('name: "rk2n-abcd1234" id: "c1"', dels[0])
        self.assertEqual(chains, ["CNI-DN-cccc", "CNI-aaaa"])
        self.assertEqual(t.cni_nat_cleanup(rules, "rk2n-zzzz9999"), ([], []))
        # the shared portmap chains are never ours to delete
        self.assertFalse(any(c.startswith("CNI-HOSTPORT-") for c in chains))

    def test_bootstrap_kubeconfig(self):
        kc = t.bootstrap_kubeconfig("https://192.0.2.10:16443", b"PEM", "abcdef.0123456789abcdef", "rk2n-x-wk")
        self.assertIn('server: "https://192.0.2.10:16443"', kc)
        self.assertIn('token: "abcdef.0123456789abcdef"', kc)
        self.assertIn("certificate-authority-data: UEVN", kc)
        self.assertIn("current-context: rk2n", kc)

    def test_tokens_and_run_ids(self):
        for _ in range(50):
            self.assertRegex(t.new_bootstrap_token(), r"^[a-z0-9]{6}\.[a-z0-9]{16}$")
            self.assertRegex(t.new_run_id(), t.RUN_ID_RE)

    def test_systemd_run_argv(self):
        argv = t.systemd_run_argv("rk2n-abcd1234-agent-rt.service", ["/bin/x", "a b"], "/w/l.log", "/w", "desc")
        self.assertEqual(argv[0], "systemd-run")
        self.assertIn("--collect", argv)
        self.assertIn("--property=KillMode=control-group", argv)
        self.assertEqual(argv[argv.index("--") + 1 :], ["/bin/x", "a b"])
        with self.assertRaises(t.HarnessError):
            t.systemd_run_argv("k3s.service", ["/bin/x"], "/w/l", "/w", "d")

    def test_server_kill_mode_matches_installed_service(self):
        argv = t.server_argv(plan())
        self.assertIn("--stop-runtime-on-exit", argv)  # the default harness argv keeps the transient path
        self.assertEqual(t.server_kill_mode(argv), "control-group")
        self.assertEqual(t.server_kill_mode([a for a in argv if a != "--stop-runtime-on-exit"]), "process")
        self.assertEqual(t.server_kill_mode(t.agent_argv(plan())), "control-group")

    def test_unit_file_text(self):
        txt = t.unit_file_text(["/opt/b/rustkube-server-single", "server", "--spawn-runtime"], "/w/s.log", "/w", "rk two-node abc server", {"RK_MVCC_STATS_SECS": "10"}, "process")
        self.assertIn("ExecStart=/opt/b/rustkube-server-single server --spawn-runtime\n", txt)
        self.assertIn("KillMode=process\n", txt)
        self.assertIn("StandardOutput=append:/w/s.log\n", txt)
        self.assertIn("Environment=RUST_LOG=info\n", txt)
        self.assertIn("Environment=RK_MVCC_STATS_SECS=10\n", txt)
        txt_argv0 = t.unit_file_text(
            ["/opt/b/rustkube-server-single", "server", "--spawn-runtime"],
            "/w/s.log",
            "/w",
            "rk two-node abc server",
            None,
            "control-group",
            argv0="kubelet",
        )
        self.assertIn("ExecStart=@/opt/b/rustkube-server-single kubelet server --spawn-runtime\n", txt_argv0)
        for bad_argv0 in ("", "a b", "kubelet;rm", "../kubelet"):
            with self.assertRaises(t.HarnessError):
                t.unit_file_text(["/x", "server"], "/l", "/w", "d", None, "control-group", argv0=bad_argv0)
        for bad_argv in (["/x", "a b"], ["/x", "%n"], ["/x", "$HOME"], ["/x", "a;b"], ["/x", 'a"b']):
            with self.assertRaises(t.HarnessError):
                t.unit_file_text(bad_argv, "/l", "/w", "d", None, "process")
        with self.assertRaises(t.HarnessError):
            t.unit_file_text(["/x"], "/l", "/w", "d", None, "mixed")
        with self.assertRaises(t.HarnessError):
            t._unit_file("k3s.service")

    def test_start_unit_path_selection(self):
        calls = []
        orig = (t.sh, t.UNIT_FILE_DIR, t.unit_state)
        with tempfile.TemporaryDirectory() as d:
            try:
                t.sh = lambda argv, timeout=None: (calls.append(argv), (0, "", ""))[1]
                t.UNIT_FILE_DIR = d
                u = "rk2n-abcd1234-server-server.service"
                argv = t.server_argv(plan())
                t._start_unit(u, argv, "/w/l", "/w", "desc")
                self.assertEqual(calls[-1][0], "systemd-run")  # default argv: transient, unchanged
                self.assertFalse(os.path.exists(os.path.join(d, u)))
                u_conf = "rk2n-abcd1234-agent-agent.service"
                t._start_unit(u_conf, t.agent_argv(plan()), "/w/l", "/w", "desc", argv0="kubelet")
                self.assertEqual(calls[-1], ["systemctl", "start", u_conf])
                self.assertIn("ExecStart=@/opt/rk/bin/rustkube kubelet agent ", open(os.path.join(d, u_conf)).read())
                t._start_unit(u, [a for a in argv if a != "--stop-runtime-on-exit"], "/w/l", "/w", "desc")
                self.assertEqual(calls[-1], ["systemctl", "start", u])
                self.assertIn("KillMode=process\n", open(os.path.join(d, u)).read())
                t._start_unit(u, argv, "/w/l", "/w", "desc")  # unit file exists: stays a unit file, control-group
                self.assertEqual(calls[-1], ["systemctl", "start", u])
                self.assertIn("KillMode=control-group\n", open(os.path.join(d, u)).read())
                t.unit_state = lambda unit: ("loaded", "inactive")
                self.assertIn("unit file removed", t._stop_unit(u))
                self.assertFalse(os.path.exists(os.path.join(d, u)))
                self.assertIn(["systemctl", "kill", "--kill-whom=all", "--signal=SIGKILL", u], calls)
            finally:
                t.sh, t.UNIT_FILE_DIR, t.unit_state = orig

    def test_kubelet_service_names_the_worker_agent_kubelet(self):
        self.assertNotIn("--healthz-port", t.agent_argv(plan(cni_profile="conformance")))
        p = plan(cni_profile="conformance", kubelet_service=True)
        argv = t.agent_argv(p)
        self.assertEqual(argv[argv.index("--healthz-port") + 1], "10248")
        self.assertNotIn("--healthz-port", t.server_argv(p))
        self.assertFalse(any("--kubelet-service" in v for v in t.plan_violations(p)))
        self.assertTrue(any("--kubelet-service" in v for v in t.plan_violations(plan(kubelet_service=True))))
        self.assertTrue(t.Plan(**json.loads(json.dumps(p.__dict__))).kubelet_service)  # reaches the node side
        orig = (t.sh, t.UNIT_FILE_DIR, t.unit_state)
        with tempfile.TemporaryDirectory() as d:
            try:
                t.sh = lambda argv, timeout=None: (0, "", "")
                t.UNIT_FILE_DIR = d
                t.unit_state = lambda unit: ("loaded", "inactive")
                u, alias = "rk2n-abcd1234-agent-agent.service", os.path.join(d, "kubelet.service")
                for _ in range(2):  # a second start keeps the alias
                    t._start_unit(u, argv, "/w/l", "/w", "desc", argv0="kubelet", alias=t.KUBELET_ALIAS)
                    self.assertEqual(os.readlink(alias), os.path.join(d, u))
                with open(alias) as f:
                    self.assertIn("Restart=always\n", f.read())
                t._stop_unit(u)
                self.assertFalse(os.path.lexists(alias))
                os.symlink("/lib/systemd/system/other.service", alias)  # somebody else's kubelet stays
                with self.assertRaises(OSError):
                    t._start_unit(u, argv, "/w/l", "/w", "desc", argv0="kubelet", alias=t.KUBELET_ALIAS)
                t._stop_unit(u)
                self.assertTrue(os.path.lexists(alias))
                with self.assertRaises(t.HarnessError):
                    t._start_unit(u, argv, "/w/l", "/w", "desc", alias=t.KUBELET_ALIAS)
            finally:
                t.sh, t.UNIT_FILE_DIR, t.unit_state = orig

    def test_node_log_query_is_opt_in(self):
        for argv in (t.server_argv(self.p), t.agent_argv(self.p)):
            self.assertNotIn("--enable-system-log-query", argv)
        p = plan(cni_profile="conformance", kubelet_service=True, node_log_query=True)
        for argv, src in ((t.server_argv(p), "crates/rustkube-server-single/src/cli.rs"), (t.agent_argv(p), "crates/rustkube/src/agent.rs")):
            self.assertIn("--enable-system-log-query", argv)
            self.assertIn("--enable-system-log-query", source_flags(REPO / src))
        self.assertFalse(any("--node-log-query" in v for v in t.plan_violations(p)))
        self.assertTrue(any("--node-log-query" in v for v in t.plan_violations(plan(node_log_query=True))))

    def test_journal_bastion_uses_only_this_runs_node_names(self):
        with self.assertRaises(t.HarnessError):
            plan().journal_hosts()
        p = plan(node_log_query=True, kubelet_service=True, cni_profile="conformance")
        self.assertEqual(p.journal_hosts().splitlines(), [
            "192.0.2.10 rk2n-abcd1234-cp # rk-journal-abcd1234",
            "192.0.2.11 rk2n-abcd1234-wk # rk-journal-abcd1234",
        ])
        # Feed the real redacted report to the shell driver's renderer without
        # SSH or any access to the machine's hosts file.
        driver = (REPO / "tools/nightly-conformance/nightly-2n.sh").read_text()
        renderer = driver.split("<<'PYHOSTS'", 1)[1].split("\n", 1)[1].split("\nPYHOSTS", 1)[0]
        with tempfile.TemporaryDirectory() as d:
            report = Path(d) / "cluster-up.json"
            report.write_text(json.dumps(t.Cluster(p, []).report(None)))
            cmd = [sys.executable, "-I", "-", str(Path(t.__file__).parent), str(report)]
            good = subprocess.run([*cmd, p.run_id], input=renderer, text=True, capture_output=True, check=True)
            self.assertEqual(good.stdout, p.journal_hosts())
            bad = subprocess.run([*cmd, "other000"], input=renderer, text=True, capture_output=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, "")
        p.agent_ip = "192.0.2.11 other"
        with self.assertRaises(ValueError):
            p.journal_hosts()
        p.run_id = "other run"
        with self.assertRaises(t.HarnessError):
            p.journal_hosts()

    def test_kubelet_journal_unit_is_run_scoped(self):
        p = plan(cni_profile="conformance", kubelet_service=True, node_log_query=True)
        orig = (t.sh, t.UNIT_FILE_DIR)
        calls = []
        with tempfile.TemporaryDirectory() as d:
            try:
                t.sh = lambda argv, timeout=None: (calls.append(argv), (0, "", ""))[1]
                t.UNIT_FILE_DIR = d
                path = os.path.join(d, "kubelet.service")
                t._start_kubelet_journal(p, "agent")
                self.assertIn(p.paths("agent")["log"], Path(path).read_text())
                with self.assertRaises(t.HarnessError):
                    t._start_kubelet_journal(p, "server")
                self.assertTrue(t._stop_kubelet_journal(p.run_id))
                t._start_kubelet_journal(p, "server")
                self.assertIn(p.paths("server")["log"], Path(path).read_text())
                self.assertEqual(calls[-1], ["systemctl", "start", "kubelet.service"])
                self.assertEqual(t._stop_kubelet_journal("other000"), "")  # another run's stays
                self.assertTrue(os.path.exists(path))
                self.assertNotEqual(t._stop_kubelet_journal(p.run_id), "")
                self.assertFalse(os.path.exists(path))
                self.assertEqual(t._stop_kubelet_journal(p.run_id), "")
            finally:
                t.sh, t.UNIT_FILE_DIR = orig

    def test_worker_journals_its_own_agent_log_under_kubelet(self):
        p = plan(cni_profile="conformance", kubelet_service=True, node_log_query=True)
        paths = p.paths("agent")
        unit = p.unit("agent", "agent")
        with (tempfile.TemporaryDirectory() as d,
              mock.patch.object(t, "UNIT_FILE_DIR", d),
              mock.patch.object(t, "sh", return_value=(0, "", "")) as sh,
              mock.patch.object(t.Plan, "paths", return_value=dict(paths, workdir=d)),
              mock.patch.object(t, "_rt_socket_ready", return_value=True),
              mock.patch.object(t, "unit_state", return_value=("loaded", "active")),
              mock.patch.object(t.time, "sleep")):
            t.start_agent_units(p, "agent")
            worker = Path(d, unit).read_text()
            self.assertIn("PartOf=kubelet.service\n", worker)
            self.assertIn("Restart=always\n", worker)
            journal = Path(d, "kubelet.service")
            self.assertFalse(journal.is_symlink())
            text = journal.read_text()
            self.assertIn(f"Wants={unit}\n", text)
            self.assertIn("StandardOutput=journal\n", text)
            self.assertIn(f"ExecStart=/usr/bin/tail -n +1 -F {paths['log']}\n", text)
            sh.assert_any_call(["systemctl", "start", "kubelet.service"], timeout=60)
            self.assertTrue(t._stop_kubelet_journal(p.run_id))
            self.assertFalse(journal.exists())

    def test_kubelet_journal_command_copies_the_node_agent_lines(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "server.log")
            Path(log).write_text("rustkube level=INFO component=csi event=a\nrustkube level=INFO component=scheduler event=b\nkubelet dra: c\n")
            exec_start = next(line for line in t.kubelet_journal_unit("abcd1234", log).splitlines() if line.startswith("ExecStart="))
            argv = shlex.split(exec_start.removeprefix("ExecStart="))
            argv[2] = argv[2].replace(" -F ", " ")  # end at the end of the file
            out = subprocess.run(argv, capture_output=True, text=True, timeout=30).stdout.splitlines()
            self.assertEqual(out, ["rustkube level=INFO component=csi event=a", "kubelet dra: c"])

    def test_mvcc_stats_env_is_opt_in_and_server_only(self):
        u = "rk2n-abcd1234-server-server.service"
        self.assertEqual(t.server_env(plan()), {})
        self.assertNotIn("--setenv=RK_MVCC_STATS_SECS", " ".join(t.systemd_run_argv(u, ["/x"], "/l", "/w", "d", t.server_env(plan()))))
        argv = t.systemd_run_argv(u, ["/x"], "/l", "/w", "d", t.server_env(plan(mvcc_stats_secs=10)))
        self.assertIn("--setenv=RK_MVCC_STATS_SECS=10", argv)
        self.assertLess(argv.index("--setenv=RK_MVCC_STATS_SECS=10"), argv.index("--"))
        self.assertFalse(any("--mvcc-stats-secs" in v for v in t.plan_violations(plan(mvcc_stats_secs=10))))
        for bad in (-1, 3601, "10"):
            self.assertTrue(any("--mvcc-stats-secs" in v for v in t.plan_violations(plan(mvcc_stats_secs=bad))), bad)
        with self.assertRaises(t.HarnessError):
            t.systemd_run_argv(u, ["/x"], "/l", "/w", "d", {"ld_preload": "x"})
        with self.assertRaises(t.HarnessError):
            t.systemd_run_argv(u, ["/x"], "/l", "/w", "d", {"RK_X": "a b;c"})

    def test_routes_tagged(self):
        self.assertEqual(t.route_add_argv("10.247.1.0/24", "192.0.2.11", "eth0")[-2:], ["proto", "247"])
        self.assertEqual(t.route_del_argv("10.247.1.0/24"), ["ip", "route", "del", "10.247.1.0/24", "proto", "247"])

    def test_names_and_paths_are_run_scoped(self):
        p = self.p
        for role in t.ROLES:
            for k, v in p.paths(role).items():
                self.assertTrue(v.startswith(p.workdir(role) + "/") or v == p.workdir(role), (role, k, v))
                for fp in t.FOREIGN_PATHS:
                    self.assertFalse(t.is_within(v, fp), (role, k, v, fp))
            for u in p.units(role):
                self.assertTrue(u.startswith(f"rk2n-abcd1234-{role}-") and u.endswith(".service"))
            self.assertTrue(p.cgroup(role).startswith("/sys/fs/cgroup/rk2n-abcd1234-"))
        self.assertNotEqual(p.node_name("server"), p.node_name("agent"))
        self.assertNotEqual(p.workdir("server"), p.workdir("agent"))
        self.assertEqual(p.units("agent"), ["rk2n-abcd1234-agent-agent.service", "rk2n-abcd1234-agent-rt.service"])

    def test_hooks(self):
        argv = t.run_cmd_argv(self.p, "kubectl get nodes")
        self.assertEqual(argv[:2], ["env", "-i"])
        self.assertEqual(argv[-3:], ["bash", "-c", "kubectl get nodes"])
        env = dict(a.split("=", 1) for a in argv[2:-3])
        self.assertEqual(env["KUBECONFIG"], self.p.paths("server")["admin_kubeconfig"])
        self.assertEqual(env["RK2N_AGENT_NODE"], "rk2n-abcd1234-wk")
        c = t.conformance_argv(plan(e2e_test="/opt/e2e.test"), t.multinode_focus())
        self.assertIn("/opt/e2e.test", c)
        self.assertIn("--provider=skeleton", c)
        self.assertIn(f"--ginkgo.focus={t.multinode_focus()}", c)
        with self.assertRaises(t.HarnessError):
            t.conformance_argv(self.p, "x")

    def test_plan_subcommand_offline(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = t.main(args("plan", "--conformance-focus", "multinode", "--e2e-test", "/opt/e2e.test", "--run-cmd", "true"))
        self.assertEqual(rc, 0)
        doc = json.loads(out.getvalue())
        self.assertEqual(doc["run_id"], "abcd1234")
        self.assertIn("<server-ip>:16443", " ".join(doc["server_argv"]))
        self.assertNotIn(A, out.getvalue())
        self.assertNotIn(B, out.getvalue())


class SshAndRemoteProgram(unittest.TestCase):
    def test_ssh_argv(self):
        argv = t.ssh_argv(A, ["-o", "ConnectTimeout=5"], ["sudo", "-n", "python3", "-I", "-"])
        self.assertEqual(argv[0], "ssh")
        self.assertIn("BatchMode=yes", argv)
        self.assertFalse(any("StrictHostKeyChecking" in a for a in argv))
        self.assertEqual(argv[-3:-1], [A, "--"])
        self.assertEqual(shlex.split(argv[-1]), ["sudo", "-n", "python3", "-I", "-"])
        with self.assertRaises(t.HarnessError):
            t.ssh_argv("-oProxyCommand=x", [], ["true"])

    def test_remote_quoting_round_trips(self):
        nasty = ["env", "-i", "A=1", "bash", "-c", "echo 'x y' \"$HOME\"; rm -rf / # not run"]
        argv = t.host_argv(A, [], nasty)
        self.assertEqual(shlex.split(argv[-1]), ["sudo", "-n", *nasty])

    def test_local_host(self):
        self.assertEqual(t.host_argv("local", [], ["python3", "-I", "-"]), ["sudo", "-n", "python3", "-I", "-"])
        self.assertEqual(t.host_argv("local", [], ["true"], sudo=False), ["true"])

    def test_parse_result(self):
        self.assertEqual(t.parse_result('noise\nRK2N-RESULT {"ok": true, "result": 1}\n'), {"ok": True, "result": 1})
        self.assertIsNone(t.parse_result("RK2N-RESULT {bad"))
        self.assertIsNone(t.parse_result("nothing"))

    def test_remote_program_executes_under_python_isolated(self):
        """The real program text (this file + trailer) under `python3 -I -`:
        the CLI main must NOT run, the op must, and secrets stay off argv."""
        src = (HERE / "two_node_cluster.py").read_text(encoding="utf-8")
        payload = {"plan": plan().to_dict(), "token": "abcdef.0123456789abcdef"}
        prog = t.remote_program(src, "no-such-op", payload)
        r = subprocess.run([sys.executable, "-I", "-"], input=prog, capture_output=True, text=True, timeout=60)
        res = t.parse_result(r.stdout)
        self.assertIsNotNone(res, r.stderr)
        self.assertFalse(res["ok"])
        self.assertIn("unknown op", res["error"])
        self.assertEqual(r.returncode, 1)
        prog = t.remote_program(src, "facts", {"plan": plan().to_dict(), "role": "server"})
        r = subprocess.run([sys.executable, "-I", "-"], input=prog, capture_output=True, text=True, timeout=60)
        res = t.parse_result(r.stdout)
        self.assertIsNotNone(res, r.stderr)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["result"]["role"], "server")


class NodeParsers(unittest.TestCase):
    TCP = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:192B 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"  # 6443 LISTEN
        "   1: 0100007F:280A 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2\n"  # 10250 LISTEN
        "   2: 0100007F:4E20 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 3\n"  # 20000 ESTABLISHED
    )

    def test_listening_ports(self):
        self.assertEqual(t.listening_tcp_ports(self.TCP), {6443, 10250})
        self.assertEqual(t.listening_tcp_ports("header\ngarbage line\n"), set())
        self.assertEqual(t.bound_udp_ports("h\n   0: 00000000:2118 00000000:0000 07 0 0 0\n"), {8472})

    def test_overlapping_routes(self):
        routes = [
            {"dst": "default", "gateway": "192.0.2.1", "dev": "eth0"},
            {"dst": "10.42.0.0/24", "dev": "cni0", "protocol": "kernel"},
            {"dst": "10.42.1.0/24", "dev": "flannel.1", "gateway": "10.42.1.0"},
            {"dst": "10.247.1.0/24", "dev": "eth0", "protocol": "247"},
            {"dst": "10.248.3.4", "dev": "lo", "type": "local", "table": "local"},
            {"dst": "fd00::/64", "dev": "eth0"},
            "junk",
        ]
        hits = t.overlapping_routes(routes, ["10.247.0.0/16", "10.248.0.0/16"])
        self.assertEqual(len(hits), 2)
        self.assertTrue(hits[0].startswith("10.247.1.0/24"))
        self.assertEqual(t.overlapping_routes(routes, ["10.250.0.0/16"]), [])
        self.assertEqual(t.overlapping_routes("not a list", ["10.0.0.0/8"]), [])

    def test_addrs(self):
        addrs = [
            {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"}]},
            {"ifname": "eth0", "addr_info": [{"family": "inet6", "local": "fe80::1", "prefixlen": 64}, {"family": "inet", "local": "192.0.2.10", "prefixlen": 24, "scope": "global"}]},
            {"ifname": "cni0", "addr_info": [{"family": "inet", "local": "10.42.0.1", "prefixlen": 24, "scope": "global"}]},
        ]
        self.assertEqual(t.iface_ipv4(addrs, "eth0"), "192.0.2.10")
        self.assertIsNone(t.iface_ipv4(addrs, "eth1"))
        self.assertEqual(t.overlapping_addrs(addrs, ["10.247.0.0/16"]), [])
        self.assertEqual(t.overlapping_addrs(addrs, ["10.42.0.0/16"]), ["cni0: 10.42.0.1/24"])

    def test_route_is_direct(self):
        self.assertEqual(t.route_is_direct([{"dst": "192.0.2.11", "dev": "eth0", "prefsrc": "192.0.2.10"}], "eth0")[0], True)
        ok, why = t.route_is_direct([{"dst": "198.51.100.7", "gateway": "192.0.2.1", "dev": "eth0"}], "eth0")
        self.assertFalse(ok)
        self.assertIn("gateway", why)
        self.assertFalse(t.route_is_direct([{"dst": "198.18.0.2", "dev": "tailscale0"}], "eth0")[0])
        self.assertFalse(t.route_is_direct([], "eth0")[0])

    def test_proxy_table_and_route_ownership(self):
        self.assertTrue(t.nft_table_listed("table inet rustkube_netpol\n", t.NETPOL_TABLE))
        self.assertFalse(t.nft_table_listed("table inet rustkube_netpol_x\n", t.NETPOL_TABLE))
        self.assertEqual([k for _, k in t.RUN_TABLES], ["owns_proxy_table", "owns_netpol_table"])
        self.assertTrue(t.proxy_table_listed("table ip filter\ntable inet rustkube_proxy\n"))
        self.assertFalse(t.proxy_table_listed("table inet rustkube_proxy_x\ntable ip nat\n"))
        self.assertTrue(t.our_route_present([{"dst": "10.247.1.0/24", "protocol": "247"}], "10.247.1.0/24"))
        self.assertTrue(t.our_route_present([{"dst": "10.247.1.0/24", "protocol": 247}], "10.247.1.0/24"))
        self.assertFalse(t.our_route_present([{"dst": "10.247.1.0/24", "protocol": "boot"}], "10.247.1.0/24"))
        self.assertFalse(t.our_route_present([{"dst": "10.247.2.0/24", "protocol": "247"}], "10.247.1.0/24"))

    def test_safe_dir_chain(self):
        with tempfile.TemporaryDirectory() as d:
            bad = t.safe_dir_chain(d)  # owned by the test user (or root in CI): never by uid 0 AND 0755 chain under /tmp
            self.assertIsNotNone(bad)


class Invariants(unittest.TestCase):
    def test_default_plan_clean(self):
        self.assertEqual(t.plan_violations(plan()), [])

    def test_defaults_avoid_k3s_and_rustkube(self):
        p = plan()
        for port in (p.api_port, p.metrics_port, p.kubelet_port, p.agent_kubelet_port):
            self.assertNotIn(port, t.K3S_TCP_PORTS)
            self.assertNotIn(port, t.RUSTKUBE_DEFAULT_TCP_PORTS)
        mine = [ipaddress.ip_network(c) for c in (p.cluster_cidr, p.service_cidr)]
        for other in (*t.K3S_DEFAULT_CIDRS, *t.RUSTKUBE_DEFAULT_CIDRS):
            for m in mine:
                self.assertFalse(m.overlaps(ipaddress.ip_network(other)), (m, other))
        self.assertFalse(t.ranges_overlap(t.parse_port_range(p.node_port_range), t.parse_port_range(p.k3s_node_port_range)))

    def test_coexistence_matrix_covers_every_shared_resource(self):
        rows = {r[0]: r for r in t.COEXISTENCE}
        for need in ("api-port", "kubelet-port", "metrics-healthz", "netfilter", "cni-conf-dir", "cni-plugins", "cni-ipam-state",
                     "pod-cidr", "routes", "runtime", "kubelet-state", "cgroups", "sysctls", "node-ports", "mounts", "netns"):
            self.assertIn(need, rows)
        gaps = [r for r in t.COEXISTENCE if r[3].startswith("gap")]
        self.assertEqual(gaps, [], "no known coexistence gaps")
        self.assertTrue(rows["kubelet-port"][3].startswith("isolated"))
        self.assertIn("--kubelet-port", rows["kubelet-port"][2])
        for r in t.COEXISTENCE:
            self.assertEqual(len(r), 4)
            self.assertTrue(all(isinstance(x, str) and x for x in r))


class Mounts(unittest.TestCase):
    @staticmethod
    def mi(*points: str) -> bytes:
        return b"".join(f"{i} 1 0:1 / {p} rw - tmpfs tmpfs rw\n".encode() for i, p in enumerate(points, 30))

    def test_strictly_under_order_and_siblings(self):
        raw = self.mi("/w/rk2n-x", "/w/rk2n-x/a", "/w/rk2n-x/a/b", "/w/rk2n-x2/c", "/w/rk2n-x/a", "/other", "/w/rk2n-x/a/../e")
        self.assertEqual(t.mounts_strictly_under(b"/w/rk2n-x", raw), [b"/w/rk2n-x/a/b", b"/w/rk2n-x/a", b"/w/rk2n-x/a"])
        self.assertEqual(t.mounts_strictly_under(b"/", raw), [])
        self.assertEqual(t.mounts_strictly_under(b"/w/rk2n-x/", raw), [])
        self.assertEqual(t.mounts_strictly_under(b"rel", raw), [])

    def test_octal_escapes(self):
        raw = self.mi("/w/rk2n-x/with\\040space")
        self.assertEqual(t.mounts_strictly_under(b"/w/rk2n-x", raw), [b"/w/rk2n-x/with space"])

    def test_detach_deepest_first_never_outside_never_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d) + "/rk2n-abcd1234-agent"
            os.makedirs(f"{root}/a/b")
            os.makedirs(f"{root}/real")
            os.symlink(f"{root}/real", f"{root}/link")
            mounted = [root + "/a", root + "/a/b", root + "/link/x", d + "/rk2n-abcd1234-agent-sibling/x", "/etc"]
            calls: list[bytes] = []

            def mountinfo():
                return self.mi(*mounted)

            def umount(p: bytes) -> int:
                calls.append(p)
                mounted.remove(os.fsdecode(p))
                return 0

            clear, warns = t.detach_mounts_under(root, mountinfo=mountinfo, umount=umount)
            self.assertEqual(calls, [os.fsencode(root + "/a/b"), os.fsencode(root + "/a")])
            self.assertFalse(clear)  # the symlinked one is refused and remains
            self.assertTrue(any("symlink" in w for w in warns))
            self.assertIn("/etc", mounted)

    def test_detach_fail_safe(self):
        self.assertEqual(t.detach_mounts_under("/w/x", mountinfo=lambda: None)[0], False)
        with tempfile.TemporaryDirectory() as d:
            root = os.path.realpath(d)
            os.makedirs(root + "/m")
            ok, warns = t.detach_mounts_under(root, mountinfo=lambda: self.mi(root + "/m"), umount=lambda p: errno.EPERM)
            self.assertFalse(ok)
            self.assertTrue(any("Operation not permitted" in w for w in warns))
            calls = []
            seq = [self.mi(root + "/m"), b""]
            ok, _ = t.detach_mounts_under(root, mountinfo=lambda: seq.pop(0) if seq else b"", umount=lambda p: calls.append(p) or errno.EINVAL)
            self.assertTrue(ok)


class Teardown(unittest.TestCase):
    def test_step_order(self):
        a = t.teardown_steps("agent")
        s = t.teardown_steps("server")
        self.assertEqual(a[:2], ["stop:agent", "stop:rt"])  # kubelet before its runtime
        self.assertEqual(s[0], "stop:server")
        for steps in (a, s):
            self.assertLess(steps.index("kill-cgroup"), steps.index("mounts"))
            self.assertLess(steps.index("mounts"), steps.index("workdir"))
            self.assertEqual(steps[-1], "verify")
            self.assertLess(steps.index("kill-cgroup"), steps.index("cni-nat"))
            self.assertTrue(all(st.startswith("stop:") for st in steps[: steps.index("kill-cgroup")]))
        self.assertIn("sysctl", s)
        self.assertNotIn("sysctl", a)

    def test_kill_cgroup_refuses_foreign(self):
        for bad in ("/sys/fs/cgroup/kubepods", "/sys/fs/cgroup/rk2n-abcd1234-agent/../kubepods", "/sys/fs/cgroup/rk2n-zzzz9999-agent", "/sys/fs/cgroup"):
            with self.subTest(bad=bad), self.assertRaises(t.HarnessError):
                t._kill_cgroup(bad, "abcd1234")

    def _sandbox(self, d: str, state: dict | None, mounts: list[str] | None = None):
        """A fake node: base dir, workdir with state, cgroup dir; returns patches."""
        base = os.path.realpath(d) + "/base/rk-two-node"
        p = plan(remote_base=base)
        role = "agent"
        wd = p.workdir(role)
        os.makedirs(wd + "/agent-data/kubelet/pods")
        if state is not None:
            Path(wd, "state.json").write_text(json.dumps(state))
        cg_root = Path(d) / "cgroup"
        cg = cg_root / f"rk2n-{p.run_id}-{role}"
        (cg / "pod-x").mkdir(parents=True)
        calls: list[list[str]] = []
        routes = {"present": True}
        # F-274: both node-network tables a run leaves behind when its processes are killed.
        tables = {"present": {"inet rustkube_proxy", "inet rustkube_netpol"}}

        def fake_sh(argv, **kw):
            calls.append(list(argv))
            if argv[:3] == ["nft", "list", "tables"]:
                return 0, "".join(f"table {x}\n" for x in ["ip filter", *sorted(tables["present"])]), ""
            if argv[:3] == ["nft", "delete", "table"]:
                tables["present"].discard(" ".join(argv[3:5]))
                return 0, "", ""
            if argv[:4] == ["ip", "-j", "route", "show"]:
                return 0, json.dumps([{"dst": argv[4], "protocol": "247"}] if routes["present"] else []), ""
            if argv[:3] == ["ip", "route", "del"]:
                routes["present"] = False
                return 0, "", ""
            return 0, "", ""

        mi = [m for m in (mounts or [])]
        patches = [
            mock.patch.object(t, "sh", side_effect=fake_sh),
            mock.patch.object(t, "unit_state", return_value=("not-found", "inactive")),
            mock.patch.object(t, "CGROUP_ROOT", cg_root),
            mock.patch.object(t, "read_mountinfo", side_effect=lambda: Mounts.mi(*mi)),
            mock.patch.object(t, "stray_processes", return_value=[]),
        ]
        return p, role, wd, cg, calls, patches, tables

    def run_teardown(self, *a, **kw):
        with tempfile.TemporaryDirectory() as d:
            p, role, wd, cg, calls, patches, tables = self._sandbox(d, *a, **kw)
            with contextlib.ExitStack() as st:
                for pt in patches:
                    st.enter_context(pt)
                # cgroup.kill does not exist in a plain dir: _kill_cgroup then rmdirs bottom-up.
                res = t.node_teardown(p, role)
            return res, calls, os.path.exists(wd), cg.exists(), tables

    def test_full_teardown_owned(self):
        res, calls, wd_left, cg_left, tables = self.run_teardown(
            {"run_id": "abcd1234", "role": "agent", "owns_proxy_table": True, "owns_netpol_table": True}
        )
        self.assertTrue(res["ok"], res)
        self.assertFalse(wd_left)
        self.assertFalse(cg_left)
        self.assertIn(["nft", "delete", "table", "inet", "rustkube_proxy"], calls)
        # F-274: the netpol table goes too, or the next run's node (a new name) is refused by it.
        self.assertIn(["nft", "delete", "table", "inet", "rustkube_netpol"], calls)
        self.assertEqual(tables["present"], set())
        self.assertIn(["ip", "route", "del", "10.247.0.0/24", "proto", "247"], calls)  # agent deletes its route to A's pods
        self.assertEqual(list(res["steps"]), t.teardown_steps("agent"))

    def test_foreign_proxy_table_is_kept(self):
        res, calls, *_ = self.run_teardown({"run_id": "abcd1234", "role": "agent", "owns_proxy_table": False})
        self.assertNotIn(["nft", "delete", "table", "inet", "rustkube_proxy"], calls)
        self.assertFalse(res["ok"])
        self.assertIn("kept", res["steps"]["nft-table"])
        res, calls, *_ = self.run_teardown(None)  # no state at all: never delete
        self.assertNotIn(["nft", "delete", "table", "inet", "rustkube_proxy"], calls)
        self.assertNotIn(["nft", "delete", "table", "inet", "rustkube_netpol"], calls)

    def test_netpol_table_deleted_only_with_ownership_record(self):
        # F-274: a state file without the record (an older run) keeps the netpol table and says so.
        res, calls, *_ = self.run_teardown({"run_id": "abcd1234", "role": "agent", "owns_proxy_table": True})
        self.assertIn(["nft", "delete", "table", "inet", "rustkube_proxy"], calls)
        self.assertNotIn(["nft", "delete", "table", "inet", "rustkube_netpol"], calls)
        self.assertFalse(res["ok"])
        self.assertIn("inet rustkube_netpol: kept", res["steps"]["nft-table"])
        self.assertTrue(any("rustkube_netpol exists but this run has no ownership record" in x for x in res["problems"]))

    def test_recorded_plan_cidrs_win(self):
        with tempfile.TemporaryDirectory() as d:
            base = os.path.realpath(d) + "/base/rk-two-node"
            rec = plan(remote_base=base, server_pod_cidr="10.250.7.0/24", cluster_cidr="10.250.0.0/16", agent_pod_cidr="10.250.8.0/24")
            flags = plan(remote_base=base)
            q = t.plan_for_teardown(flags, "agent", {"plan": rec.to_dict(), "role": "agent"})
            self.assertEqual(q.server_pod_cidr, "10.250.7.0/24")
            other = plan(remote_base=base, run_id="zzzz9999").to_dict()
            self.assertIs(t.plan_for_teardown(flags, "agent", {"plan": other, "role": "agent"}), flags)
            self.assertIs(t.plan_for_teardown(flags, "server", {"plan": rec.to_dict(), "role": "agent"}), flags)
            self.assertIs(t.plan_for_teardown(flags, "agent", {"plan": {"bogus": 1}, "role": "agent"}), flags)

    def test_lingering_mount_keeps_workdir(self):
        with tempfile.TemporaryDirectory() as d:
            p, role, wd, cg, calls, patches, _ = self._sandbox(d, {"run_id": "abcd1234", "role": "agent", "owns_proxy_table": True, "owns_netpol_table": True})
            stuck = wd + "/agent-data/kubelet/pods"
            patches[3] = mock.patch.object(t, "read_mountinfo", side_effect=lambda: Mounts.mi(stuck))
            with contextlib.ExitStack() as st:
                for pt in patches:
                    st.enter_context(pt)
                st.enter_context(mock.patch.object(t, "_umount2_detach", return_value=errno.EBUSY))
                res = t.node_teardown(p, role)
            self.assertFalse(res["ok"])
            self.assertTrue(os.path.isdir(wd), "workdir must stay while mounts remain (rmtree would descend)")
            self.assertTrue(any("mounts remain" in x for x in res["problems"]))
            self.assertFalse(cg.exists())  # later steps still ran

    def test_remove_workdir_refuses_foreign(self):
        with tempfile.TemporaryDirectory() as d:
            base = os.path.realpath(d)
            p = plan(remote_base=base)
            os.makedirs(base + "/elsewhere")
            os.symlink(base + "/elsewhere", p.workdir("agent"))
            with self.assertRaises(t.HarnessError):
                t._remove_workdir(p, "agent")
            self.assertTrue(os.path.isdir(base + "/elsewhere"))

    def test_stray_processes(self):
        with tempfile.TemporaryDirectory() as d:
            proc = Path(d)
            p = plan()
            for pid, cg, cmd in (
                (101, "0::/system.slice/rk2n-abcd1234-agent-rt.service\n", b"rustkube-anchor\0--socket\0x"),
                (102, "0::/rk2n-abcd1234-agent/pod-1/ctr-2\n", b"sleep\0003600"),
                (103, "0::/kubepods/besteffort/pod9\n", b"pause"),
                (104, "0::/user.slice\n", (p.workdir("agent") + "/x").encode()),
                (105, "0::/system.slice/k3s.service\n", b"k3s\0server"),
            ):
                (proc / str(pid)).mkdir()
                (proc / str(pid) / "cgroup").write_text(cg)
                (proc / str(pid) / "cmdline").write_bytes(cmd)
            found = t.stray_processes(p, "agent", proc_root=proc)
            self.assertEqual(sorted(int(x.split(":")[0]) for x in found), [101, 102, 104])


class ReadinessChecks(unittest.TestCase):
    def node(self, name, ip, cidr, ready="True", taints=None):
        return {
            "metadata": {"name": name},
            "spec": {"podCIDR": cidr, **({"taints": taints} if taints else {})},
            "status": {"conditions": [{"type": "Ready", "status": ready}], "addresses": [{"type": "InternalIP", "address": ip}]},
        }

    def nodes(self, **over):
        p = plan()
        items = [self.node(p.node_name("server"), p.server_ip, p.server_pod_cidr), self.node(p.node_name("agent"), p.agent_ip, p.agent_pod_cidr)]
        for k, v in over.items():
            items[1][k] = v
        return p, {"items": items}

    def test_nodes_ready(self):
        p, n = self.nodes()
        self.assertIn("Ready", t.check_nodes(n, p))

    def test_nodes_failures(self):
        p = plan()
        bad = [
            {"items": [self.node(p.node_name("server"), p.server_ip, p.server_pod_cidr)]},
            {"items": [self.node(p.node_name("server"), p.server_ip, p.server_pod_cidr), self.node(p.node_name("agent"), p.agent_ip, p.agent_pod_cidr, ready="False")]},
            {"items": [self.node(p.node_name("server"), p.server_ip, p.server_pod_cidr), self.node(p.node_name("agent"), "127.0.0.1", p.agent_pod_cidr)]},
            {"items": [self.node(p.node_name("server"), p.server_ip, p.server_pod_cidr), self.node(p.node_name("agent"), p.agent_ip, "10.42.0.0/24")]},
            {"items": [self.node(p.node_name("server"), p.server_ip, p.server_pod_cidr), self.node(p.node_name("agent"), p.agent_ip, p.agent_pod_cidr, taints=[{"key": "x", "effect": "NoSchedule"}])]},
        ]
        for i, n in enumerate(bad):
            with self.subTest(i=i), self.assertRaises(t.HarnessError):
                t.check_nodes(n, p)
        ok = {"items": [self.node(p.node_name("server"), p.server_ip, p.server_pod_cidr), self.node(p.node_name("agent"), p.agent_ip, p.agent_pod_cidr, taints=[{"key": "x", "effect": "PreferNoSchedule"}])]}
        t.check_nodes(ok, p)

    def pod(self, node, phase="Running", ready="True", ip="10.247.1.5"):
        return {"spec": {"nodeName": node}, "status": {"phase": phase, "podIP": ip, "conditions": [{"type": "Ready", "status": ready}]}}

    def test_pod_checks(self):
        self.assertIn("10.247.1.5", t.check_pod_running(self.pod("b"), "x", "b"))
        for pod in (None, self.pod("a"), self.pod("b", ready="False"), self.pod("b", phase="Pending")):
            with self.assertRaises(t.HarnessError):
                t.check_pod_running(pod, "x", "b")
        self.assertIsNone(t.check_pod_succeeded(self.pod("b"), "x", "b"))
        self.assertIn("Succeeded", t.check_pod_succeeded(self.pod("b", phase="Succeeded"), "x", "b"))
        with self.assertRaises(t.FatalCheck):
            t.check_pod_succeeded(self.pod("b", phase="Failed"), "x", "b")
        with self.assertRaises(t.HarnessError):
            t.check_pod_succeeded(self.pod("a", phase="Succeeded"), "x", "b")
        self.assertEqual(t.pod_ip(self.pod("b")), "10.247.1.5")
        with self.assertRaises(t.HarnessError):
            t.pod_ip({"status": {}})

    def test_timeout_reports_scheduling_and_runtime_reasons_before_teardown(self):
        p = self.pod("b", phase="Pending", ready="False")
        p["status"]["containerStatuses"] = [
            {"state": {"waiting": {"reason": "ImagePullBackOff", "message": "private details"}}},
            {"state": {"waiting": {"reason": "invalid\nreason"}}},
        ]
        p["status"]["conditions"][0]["reason"] = "ContainersNotReady"
        cl = t.Cluster(plan(), [], runner=object(), source="")
        with self.assertRaises(t.HarnessError) as fail:
            cl.wait("sleepers Running", lambda: t.check_pod_running(p, "sleep-a", "b"), timeout=0)
        self.assertIn("reasons=ImagePullBackOff,ContainersNotReady on b", str(fail.exception))
        self.assertNotIn("private", str(fail.exception))
        self.assertNotIn("invalid", str(fail.exception))
        p = {"status": {"conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}]}}
        with self.assertRaisesRegex(t.HarnessError, "Unschedulable"):
            t.check_pod_running(p, "sleep-a", "b")

    def test_startup_failure_includes_pressure_without_masking_pod_reason(self):
        cl = t.Cluster(plan(), [], runner=object(), source="")
        node = {"metadata": {"name": cl.plan.node_name("agent")}, "status": {"conditions": [
            {"type": "DiskPressure", "status": "True", "message": "private details"},
            {"type": "MemoryPressure", "status": "False"},
        ]}}
        with mock.patch.object(cl, "kubectl") as kubectl:
            self.assertEqual(cl.wait_for_startup_pods("pods", lambda: "ok"), "ok")
            kubectl.assert_not_called()
            kubectl.return_value = {"stdout": json.dumps({"items": [node]})}
            with mock.patch.object(cl, "wait", side_effect=t.HarnessError("pod sleep-a Pending")):
                with self.assertRaises(t.HarnessError) as failed:
                    cl.wait_for_startup_pods("pods", None)
                self.assertEqual(str(failed.exception), "pod sleep-a Pending (node conditions: agent=DiskPressure)")
                kubectl.side_effect = t.HarnessError("unavailable")
                with self.assertRaisesRegex(t.HarnessError, "^pod sleep-a Pending$"):
                    cl.wait_for_startup_pods("pods", None)

    def test_discovery(self):
        self.assertIn("group-versions", t.check_discovery("v1\napps/v1\ncertificates.k8s.io/v1\ncoordination.k8s.io/v1\n"))
        with self.assertRaises(t.HarnessError):
            t.check_discovery("v1\napps/v1\n")

    def test_wait_does_not_retry_fatal(self):
        cl = t.Cluster(plan(), [], runner=object(), source="")
        n = {"calls": 0}

        def fn():
            n["calls"] += 1
            raise t.FatalCheck("pod Failed")

        with self.assertRaises(t.FatalCheck):
            cl.wait("x", fn, timeout=60, interval=0)
        self.assertEqual(n["calls"], 1)
        with mock.patch.object(t.time, "sleep"):
            with self.assertRaises(t.HarnessError):
                cl.wait("y", lambda: None, timeout=0, interval=0)


class Manifests(unittest.TestCase):
    def test_placement(self):
        s = t.sleeper_pod("ns", "sleep-b", "rk2n-x-wk", "nodeSelector", "busybox:1.36", "abcd1234")
        self.assertEqual(s["spec"]["nodeSelector"], {"kubernetes.io/hostname": "rk2n-x-wk"})
        self.assertNotIn("nodeName", s["spec"])
        w = t.web_pod("ns", "web-a", "rk2n-x-cp", "busybox:1.36", "abcd1234")
        self.assertEqual(w["spec"]["nodeName"], "rk2n-x-cp")
        self.assertIn(t.WEB_MARKER, w["spec"]["containers"][0]["command"][2])
        with self.assertRaises(t.HarnessError):
            t._pod("ns", "x", "n", "affinity", "img", "r", "true", "Always")

    def test_probe(self):
        pr = t.probe_pod("ns", "api-direct-b", "rk2n-x-wk", "busybox:1.36", "abcd1234", "https://192.0.2.10:16443/version", "HTTP/")
        env = {e["name"]: e["value"] for e in pr["spec"]["containers"][0]["env"]}
        self.assertEqual(env["RK2N_URL"], "https://192.0.2.10:16443/version")
        self.assertEqual(pr["spec"]["restartPolicy"], "Never")
        svc = t.probe_pod("ns", "api-svc-b", "n", "busybox:1.36", "abcd1234", None, "HTTP/")
        self.assertNotIn("RK2N_URL", {e["name"] for e in svc["spec"]["containers"][0]["env"]})
        self.assertIn("KUBERNETES_SERVICE_HOST", t.PROBE_SCRIPT)
        for bad in ("http://x;rm -rf /:80/", "https://$(id):1/", "ftp://1.2.3.4:21/"):
            with self.assertRaises(t.HarnessError):
                t.probe_pod("ns", "p", "n", "img", "r", bad, "x")

    def test_probe_script_is_valid_sh(self):
        if not os.path.exists("/bin/sh"):
            self.skipTest("no /bin/sh")
        r = subprocess.run(["/bin/sh", "-n", "-c", t.PROBE_SCRIPT], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


# --------------------------------------------------------------------------
# End-to-end driver against a fake two-node runner.
# --------------------------------------------------------------------------

TRAILER = re.compile(r"raise SystemExit\(_node_entry\((.*)\)\)\n?$", re.S)


def resource_metrics_text(ns: str, pod: str) -> str:
    """A `/metrics/resource` body with `ns/pod` container samples."""
    labels = f'container="main",namespace="{ns}",pod="{pod}"'
    return (
        "# HELP container_cpu_usage_seconds_total [STABLE] Cumulative cpu time consumed by the container in core-seconds\n"
        "# TYPE container_cpu_usage_seconds_total counter\n"
        f"container_cpu_usage_seconds_total{{{labels}}} 0.031 1700000000000\n"
        "# TYPE container_memory_working_set_bytes gauge\n"
        f"container_memory_working_set_bytes{{{labels}}} 1234567 1700000000000\n"
        "node_cpu_usage_seconds_total 12.5 1700000000000\n"
    )


def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    k = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | k]) + n.to_bytes(k, "big") + body


def fake_serving_csr_pem(cns: list[str], dns: list[str], ips: list[str]) -> bytes:
    """A structurally valid kubelet serving PKCS#10 PEM (dummy key and
    signature: `csr_identity` decodes, the control plane verifies)."""
    name = _der(0x31, _der(0x30, _der(0x06, bytes.fromhex("55040a")) + _der(0x0C, b"system:nodes")))
    name += b"".join(_der(0x31, _der(0x30, _der(0x06, bytes.fromhex("550403")) + _der(0x0C, cn.encode()))) for cn in cns)
    general = b"".join(_der(0x82, d.encode()) for d in dns) + b"".join(_der(0x87, ipaddress.ip_address(i).packed) for i in ips)
    ext = _der(0x30, _der(0x06, bytes.fromhex("551d11")) + _der(0x04, _der(0x30, general)))
    attr = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d01090e")) + _der(0x31, _der(0x30, ext)))
    spki = _der(0x30, _der(0x30, _der(0x06, bytes.fromhex("2a8648ce3d0201"))) + _der(0x03, b"\x00\x04"))
    info = _der(0x30, _der(0x02, b"\x00") + _der(0x30, name) + spki + _der(0xA0, attr))
    req = _der(0x30, info + _der(0x30, _der(0x06, bytes.fromhex("2a8648ce3d040302"))) + _der(0x03, b"\x00\x30\x00"))
    b64 = base64.b64encode(req).decode()
    lines = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN CERTIFICATE REQUEST-----\n{lines}\n-----END CERTIFICATE REQUEST-----\n".encode()


def serving_csr_item(
    name: str,
    node: str,
    ip: str,
    *,
    cns=None,
    dns=None,
    ips=None,
    uid: str = "uid-csr-b",
    rv: str = "101",
) -> dict:
    """`kubectl get certificatesigningrequests -o json` item: `node`'s
    pending kubelet serving CSR (subject / SANs overridable)."""
    pem = fake_serving_csr_pem(
        [f"system:node:{node}"] if cns is None else cns,
        [node] if dns is None else dns,
        [ip] if ips is None else ips,
    )
    return {
        "metadata": {"name": name, "uid": uid, "resourceVersion": rv},
        "spec": {"signerName": t.SIGNER_KUBELET_SERVING, "username": f"system:node:{node}", "request": base64.b64encode(pem).decode()},
        "status": {},
    }


class FakeNodes(t.Runner):
    """Answers node-side programs like nodes A and B would."""

    def __init__(
        self,
        *,
        fail_op: tuple[str, str] | None = None,
        agent_streaming: bool = True,
        logs_failures: int = 0,
        approve_conflicts: int = 0,
        replacement_bad_after_conflict: bool = False,
        interrupt_on_sleep: bool = False,
    ):
        self.calls: list[tuple[str, str]] = []
        self.kubectl_calls: list[list[str]] = []
        self.applied: dict[str, dict] = {}
        self.fail_op = fail_op
        self.agent_streaming = agent_streaming
        # UID+RV-bound `/approval` PUT of node B's serving CSR happened.
        self.serving_approved = False
        self.extra_approved: list[str] = []  # roles of the extra workers whose serving CSR was approved
        self.approve_conflicts = approve_conflicts
        self.replacement_bad_after_conflict = replacement_bad_after_conflict
        self.csr_generation = 0
        # `kubectl logs sleep-b` fails this many times first (serving cert
        # not approved / installed yet).
        self.logs_failures = logs_failures
        self.passthrough: list[list[str]] = []
        self.argvs: list[list[str]] = []
        self.tokens: list[str] = []

    @property
    def secret_seen_on_argv(self) -> bool:
        return any(tok in a for tok in self.tokens for argv in self.argvs for a in argv)

    @staticmethod
    def host_of(argv: list[str]) -> str:
        return argv[argv.index("--") - 1] if "--" in argv else "local"

    def run(self, argv, *, input_text=None, timeout=300, capture=True):
        self.argvs.append(list(argv))
        host = self.host_of(argv)
        role = {A: "server", B: "agent"}.get(host, host)
        if not capture:
            self.passthrough.append(argv)
            return 0, "", ""
        m = TRAILER.search((input_text or "").rstrip("\n").splitlines()[-1])
        assert m, "program has no trailer"
        req = json.loads(ast.literal_eval(m.group(1)))
        op, pl = req["op"], req["payload"]
        self.calls.append((role, op))
        if self.fail_op == (role, op):
            return 1, t.RESULT_MARK + json.dumps({"ok": False, "error": "boom"}) + "\n", ""
        p = t.Plan.from_dict(pl["plan"])
        if role not in t.ROLES:  # an extra worker's host
            role = next(r for r in p.workers() if p.host(r) == host)
            self.calls[-1] = (role, op)
        assert pl.get("role", role) == role, (pl["role"], role)
        res = self.answer(role, op, pl, p)
        return 0, "log line\n" + t.RESULT_MARK + json.dumps({"ok": True, "result": res}) + "\n", ""

    def answer(self, role, op, pl, p):
        if op == "facts":
            return {"role": role, "ip": f"192.0.2.{10 + p.roles().index(role)}"}
        if op == "preflight":
            return {"ok": True, "violations": [], "warnings": [], "facts": {"role": role}}
        if op == "up-server":
            assert re.fullmatch(r"[a-z0-9]{6}\.[a-z0-9]{16}", pl["token"]) and t.RUN_ID_RE.match(p.run_id)
            self.tokens.append(pl["token"])
            return {"ca_b64": "UEVN", "admin_kubeconfig": "/x"}
        if op == "up-agent":
            assert pl["ca_b64"] == "UEVN"
            return {"started": True}
        if op == "teardown":
            return {"ok": True, "steps": {s: "ok" for s in t.teardown_steps(role)}, "problems": []}
        if op == "kubectl":
            return self.kubectl(p, pl["args"], pl.get("stdin"))
        raise AssertionError(op)

    def kubectl(self, p, a, stdin):
        self.kubectl_calls.append(a)
        ok = lambda out="": {"rc": 0, "stdout": out, "stderr": ""}  # noqa: E731
        if a == ["api-versions"]:
            return ok("v1\napps/v1\ncertificates.k8s.io/v1\ncoordination.k8s.io/v1\n")
        if a[:2] == ["get", "certificatesigningrequests"]:
            uid = f"uid-csr-b-{self.csr_generation}"
            rv = str(101 + self.csr_generation)
            kw = {"dns": ["evil.example"]} if (self.replacement_bad_after_conflict and self.csr_generation > 0) else {}
            items = [serving_csr_item("csr-b", p.node_name("agent"), p.agent_ip, uid=uid, rv=rv, **kw)]
            if self.serving_approved:
                items[0]["status"] = {"conditions": [{"type": "Approved", "status": "True"}]}
            items += [serving_csr_item(f"csr-{r}", p.node_name(r), p.ip(r)) for r in p.workers()[1:] if r not in self.extra_approved]
            return ok(json.dumps({"items": items}))
        if a[:2] == ["replace", "--raw"] and a != t.serving_approve_args("csr-b"):
            self.extra_approved.append(next(r for r in p.workers() if a == t.serving_approve_args(f"csr-{r}")))
            return ok()
        if a[:2] == ["replace", "--raw"]:
            assert a == t.serving_approve_args("csr-b"), a
            body = json.loads(stdin)
            want_uid = f"uid-csr-b-{self.csr_generation}"
            want_rv = str(101 + self.csr_generation)
            assert body["metadata"]["uid"] == want_uid, body["metadata"]
            assert body["metadata"]["resourceVersion"] == want_rv, body["metadata"]
            assert body["status"]["conditions"][-1]["type"] == "Approved"
            if self.approve_conflicts > 0:
                self.approve_conflicts -= 1
                self.csr_generation += 1
                return {"rc": 1, "stdout": "", "stderr": "Error from server (Conflict): UID precondition failed"}
            self.serving_approved = True
            return ok(json.dumps(body))
        if a[:2] == ["get", "--raw"]:
            assert a[2] == f"/api/v1/nodes/{p.node_name('agent')}/proxy/metrics/resource", a
            return ok(resource_metrics_text(p.namespace(), "sleep-b"))
        if a[:2] == ["get", "nodes"]:
            rc = ReadinessChecks()
            return ok(json.dumps({"items": [rc.node(p.node_name(r), p.ip(r), p.pod_cidr(r)) for r in p.roles()]}))
        if a[0] == "apply":
            doc = json.loads(stdin)
            for item in doc.get("items", [doc]):
                self.applied[item["metadata"]["name"]] = item
            return ok()
        if "serviceaccount" in a:
            return ok()
        if a[2:4] == ["get", "pods"]:
            items = []
            for i, (name, m) in enumerate(self.applied.items()):
                if m["kind"] != "Pod":
                    continue
                node = m["spec"].get("nodeName") or m["spec"]["nodeSelector"]["kubernetes.io/hostname"]
                phase = "Succeeded" if m["spec"]["restartPolicy"] == "Never" else "Running"
                items.append({"metadata": {"name": name}, "spec": {"nodeName": node}, "status": {"phase": phase, "podIP": f"10.247.{0 if node.endswith('cp') else 1}.{i + 2}", "conditions": [{"type": "Ready", "status": "True"}]}})
            return ok(json.dumps({"items": items}))
        if a[2] == "logs":
            if a[3] == "sleep-b" and (not self.agent_streaming or self.logs_failures > 0):
                self.logs_failures -= 1
                return {"rc": 1, "stdout": "", "stderr": "error: x509: certificate signed by unknown authority"}
            return ok(t.SLEEPER_MARKER + "\n")
        if a[2] == "exec":
            return ok("rk2n-exec-ok\n")
        if a[0] == "delete":
            return ok()
        raise AssertionError(a)


class ExtraAgents(unittest.TestCase):
    """More workers than node B: each is a full node of its own, and no --extra-agent-host changes nothing."""

    def test_default_is_the_two_node_plan(self):
        self.assertEqual(plan().roles(), t.ROLES)
        self.assertEqual(plan().peers("agent"), ["server"])

    def test_every_node_routes_to_every_other(self):
        p = plan6()
        self.assertEqual(t.plan_violations(p), [])
        self.assertEqual(t.Plan.from_dict(json.loads(json.dumps(p.to_dict()))), p)
        routes = t.render_plan(p, None, None)["routes"]
        self.assertEqual(len(routes), 6)
        for role, argvs in routes.items():
            text = [" ".join(a) for a in argvs]
            self.assertEqual(len(text), 5, role)
            for other in p.peers(role):
                self.assertTrue(any(p.pod_cidr(other) in x and p.ip(other) in x for x in text), (role, other))
            self.assertFalse(any(p.pod_cidr(role) in x for x in text), role)

    def test_names_and_argv_are_per_worker(self):
        p = plan6()
        for of in (p.node_name, p.workdir, p.cgroup, p.anchor_name, p.host, p.ip, p.pod_cidr):
            self.assertEqual(len({of(r) for r in p.roles()}), 6, of)
        argv = t.agent_argv(p, "agent3")
        self.assertEqual(argv[argv.index("--node-name") + 1], "rk2n-abcd1234-wk3")
        self.assertEqual(argv[argv.index("--node-ip") + 1], "192.0.2.13")
        self.assertEqual(argv[argv.index("--pod-cidr") + 1], "10.247.3.0/24")
        for a in argv + t.rt_argv(p, "agent3"):
            self.assertNotIn(p.workdir("agent") + "/", a)
            self.assertNotIn(p.workdir("agent2") + "/", a)
        with self.assertRaises(t.HarnessError):
            p.host("agent7")

    def test_cli_and_violations(self):
        _, p = parse(args("run", "--extra-agent-host", "c.test", "--extra-agent-host", "d.test"))
        self.assertEqual([(e["host"], e["pod_cidr"]) for e in p.extra_agents], [("c.test", "10.247.2.0/24"), ("d.test", "10.247.3.0/24")])
        self.assertEqual(t.plan_violations(p), [])
        extra = {"host": "node-c.test", "ip": "192.0.2.12", "pod_cidr": "10.247.2.0/24"}
        for change in ({"host": B}, {"host": "-x"}, {"ip": "192.0.2.11"}, {"pod_cidr": "10.247.1.0/24"}, {"pod_cidr": "198.51.100.0/24"}, {"pod_cidr": ""}):
            self.assertTrue(t.plan_violations(plan(extra_agents=[{**extra, **change}])), change)
        many = [f"--extra-agent-host=n{i}.test" for i in range(t.MAX_EXTRA_AGENTS + 1)]
        self.assertTrue(t.plan_violations(parse(args("run", *many))[1]))

    def test_nodes_check_covers_the_extra_workers(self):
        p, node = plan6(), ReadinessChecks().node
        items = [node(p.node_name(r), p.ip(r), p.pod_cidr(r)) for r in p.roles()]
        self.assertIn("wk5", t.check_nodes({"items": items}, p))
        with self.assertRaises(t.HarnessError):
            t.check_nodes({"items": items[:-1]}, p)


class DriverEndToEnd(unittest.TestCase):
    def setUp(self):
        self.saved = {s: signal.getsignal(s) for s in t.SIGNALS}
        self.tmp = tempfile.TemporaryDirectory()
        self.report = os.path.join(self.tmp.name, "report.json")

    def tearDown(self):
        for s, h in self.saved.items():
            signal.signal(s, h)
        self.tmp.cleanup()

    def go(self, runner, *extra, cmd="run"):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            rc = t.main(args(cmd, "--report", self.report, *extra), runner=runner)
        rep = json.loads(Path(self.report).read_text())
        return rc, rep, err.getvalue()

    def test_cold_start_image_and_explicit_override_reach_every_probe(self):
        for extra, expected in [((), t.DEFAULT_IMAGE), (("--image", "example.org/local/alpine:3.21"), "example.org/local/alpine:3.21")]:
            fr = FakeNodes()
            rc, rep, _ = self.go(fr, *extra)
            self.assertEqual(rc, 0, rep)
            images = {p["spec"]["containers"][0]["image"] for p in fr.applied.values() if p["kind"] == "Pod"}
            self.assertEqual(images, {expected})
        self.assertRegex(t.DEFAULT_IMAGE, r"^mirror\.gcr\.io/library/alpine:3\.21@sha256:[0-9a-f]{64}$")

    def test_pending_after_binding_reports_both_nodes_before_teardown(self):
        fr = FakeNodes()
        original = fr.kubectl
        now = 0

        def pending(p, args, stdin):
            nonlocal now
            if args[:2] == ["get", "--raw"] and "/events?" in args[2]:
                self.assertIn(f"/namespaces/{p.namespace()}/events?limit=100", args[2])
                event = {"type": "Warning", "involvedObject": {"kind": "Pod", "name": "sleep-a"},
                         "reason": "Failed", "message": "Failed to pull image: 502 https://auth.docker.io/?sensitive"}
                return {"rc": 0, "stdout": json.dumps({"items": [event] * 100})}
            response = original(p, args, stdin)
            if args[2:4] == ["get", "pods"]:
                items = json.loads(response["stdout"])["items"]
                pod = next(i for i in items if i["metadata"]["name"] == "sleep-a")
                pod["status"] = {"phase": "Pending", "podIP": "10.247.0.7", "conditions": [{"type": "Ready", "status": "False"}],
                                 "containerStatuses": [{"name": "main", "state": {"waiting": {
                                     "reason": "ImagePullBackOff", "message": "sensitive" * 5000}}}]}
                response["stdout"] = json.dumps({"items": items})
                now = 300
            return response

        fr.kubectl = pending
        with mock.patch.object(t.time, "monotonic", side_effect=lambda: now), mock.patch.object(t.time, "sleep") as delay:
            rc, rep, log = self.go(fr, cmd="up")
        delay.assert_not_called()
        self.assertNotEqual(rc, 0)
        self.assertEqual(rep["verdict"], "fail")
        failure = rep["checks"][-1]
        self.assertEqual(failure["name"], "schedule-nodeselector")
        self.assertIn("sleepers Running (300s)", failure["detail"])
        self.assertIn("sleep-a@rk2n-abcd1234-cp Pending Ready=False IP=10.247.0.7", failure["detail"])
        self.assertIn("main waiting ImagePullBackOff", failure["detail"])
        self.assertIn("sleep-b@rk2n-abcd1234-wk Running", failure["detail"])
        self.assertEqual(failure["detail"].count("sleep-a: Failed (failed to pull image, auth.docker.io, 502)"), 1)
        self.assertIn(failure["detail"], log)
        self.assertNotIn("sensitive", log)
        self.assertEqual(fr.calls[-2:], [("agent", "teardown"), ("server", "teardown")])

    def test_warning_collection_is_bounded_and_best_effort(self):
        cluster = t.Cluster(plan(), [])
        for response in ({"rc": 1}, {"rc": 0, "stdout": "truncated"}, t.HarnessError("ssh timeout")):
            with mock.patch.object(cluster, "node_call", side_effect=[response]) as call:
                self.assertEqual(cluster.pod_warnings("ns", {}), "pod warnings unavailable")
            call.assert_called_once()
            self.assertEqual(call.call_args.kwargs["timeout"], 7)
            self.assertEqual(call.call_args.args[2]["timeout"], 4)

    def test_snapshot_distinguishes_unscheduled_from_failed_network_probe(self):
        pods = {
            "sleep-a": {"status": {"conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}]}},
            "net-a-to-b": {"spec": {"nodeName": "cp"}, "status": {"phase": "Failed", "podIP": "10.247.0.4",
                            "containerStatuses": [{"name": "main", "state": {"terminated": {"reason": "Error", "exitCode": 1}}}]}},
            "web-b": {"status": {"reason": "x" * 9999}},
            "other": {"status": {"reason": "unrelated"}},
        }
        detail = t.pod_snapshot(pods)
        self.assertIn("sleep-a@unbound", detail)
        self.assertIn("PodScheduled=Unschedulable", detail)
        self.assertIn("net-a-to-b@cp Failed", detail)
        self.assertIn("IP=10.247.0.4 main terminated Error 1", detail)
        self.assertNotIn("unrelated", detail)
        self.assertLess(len(detail), 1000)

    def test_happy_path(self):
        fr = FakeNodes()
        rc, rep, _ = self.go(fr, "--run-cmd", "kubectl get nodes", "--conformance-focus", "multinode", "--e2e-test", "/opt/e2e.test")
        self.assertEqual(rc, 0, rep)
        self.assertEqual(rep["verdict"], "pass")
        st = {c["name"]: c["status"] for c in rep["checks"]}
        for need in ("plan-invariants", "preflight-server", "preflight-agent", "server-ready", "agent-started", "discovery", "nodes-ready",
                     "schedule-nodeselector", "schedule-nodename", "pod-to-api-direct-a", "pod-to-api-direct-b", "pod-to-api-service-a",
                     "pod-to-api-service-b", "pod-network-a-to-b", "pod-network-b-to-a", "logs-exec-server-node",
                     "logs-exec-agent-node", "agent-serving-approval", "agent-node-resource-metrics", "run-cmd", "conformance"):
            self.assertEqual(st.get(need), "pass", need)
        self.assertNotIn("known-gap", st.values())
        # The serving CSR is inspected after nodes-ready and approved before
        # any node-B streaming; exec follows logs; metrics follow both.
        kc = fr.kubectl_calls
        first = lambda pred: next(i for i, a in enumerate(kc) if pred(a))  # noqa: E731
        approve = first(lambda a: a[:2] == ["replace", "--raw"])
        self.assertLess(first(lambda a: a[:2] == ["get", "nodes"]), first(lambda a: a[:2] == ["get", "certificatesigningrequests"]))
        self.assertLess(first(lambda a: a[:2] == ["get", "certificatesigningrequests"]), approve)
        self.assertEqual(sum(a[:2] == ["replace", "--raw"] for a in kc), 1)
        logs_b = first(lambda a: a[2:4] == ["logs", "sleep-b"])
        self.assertLess(approve, logs_b)
        self.assertLess(logs_b, first(lambda a: a[2:4] == ["exec", "sleep-b"]))
        self.assertLess(first(lambda a: a[2:4] == ["exec", "sleep-b"]), first(lambda a: a[:2] == ["get", "--raw"]))
        ops = fr.calls
        self.assertLess(ops.index(("server", "up-server")), ops.index(("agent", "up-agent")))
        td = [c for c in ops if c[1] == "teardown"]
        self.assertEqual(td, [("agent", "teardown"), ("server", "teardown")])
        self.assertLess(fr.kubectl_calls.index(["delete", "namespace", "rk2n-abcd1234", "--wait=true", "--timeout=60s", "--ignore-not-found"]), len(fr.kubectl_calls))
        self.assertEqual(len(fr.tokens), 1)
        self.assertFalse(fr.secret_seen_on_argv)
        self.assertNotIn(fr.tokens[0], json.dumps(rep))
        self.assertEqual(len(fr.passthrough), 2)
        self.assertIn("bash", fr.passthrough[0][-1])
        self.assertIn("--provider=skeleton", fr.passthrough[1][-1])
        # cross-node probes target the OTHER node's web pod IP
        b_url = {e["name"]: e["value"] for e in fr.applied["net-b-to-a"]["spec"]["containers"][0]["env"]}["RK2N_URL"]
        self.assertTrue(b_url.startswith("http://10.247.0."))
        self.assertEqual(fr.applied["net-b-to-a"]["spec"]["nodeName"], "rk2n-abcd1234-wk")
        self.assertNotIn(A, json.dumps(rep))
        self.assertEqual(rep["teardown_ok"], True)

    def test_extra_workers_join_and_are_torn_down_first(self):
        fr = FakeNodes()
        rc, rep, _ = self.go(fr, "--extra-agent-host", "node-c.test", "--extra-agent-host", "node-d.test")
        self.assertEqual((rc, rep["verdict"]), (0, "pass"), rep)
        st = {c["name"]: c["status"] for c in rep["checks"]}
        for role in ("agent", "agent2", "agent3"):
            for need in (f"preflight-{role}", f"{role}-started", f"{role}-serving-approval"):
                self.assertEqual(st.get(need), "pass", need)
        self.assertEqual(fr.extra_approved, ["agent2", "agent3"])
        self.assertEqual([r for r, op in fr.calls if op == "teardown"], ["agent3", "agent2", "agent", "server"])
        self.assertEqual([e["ip"] for e in rep["plan"]["extra_agents"]], ["192.0.2.12", "192.0.2.13"])
        self.assertNotIn("node-c.test", json.dumps(rep))

    def test_first_agent_logs_wait_is_bounded_and_retried(self):
        fr = FakeNodes(logs_failures=2)
        with mock.patch.object(t.time, "sleep"):
            rc, rep, _ = self.go(fr)
        self.assertEqual(rc, 0, rep)
        self.assertEqual({c["name"]: c["status"] for c in rep["checks"]}["logs-exec-agent-node"], "pass")
        self.assertEqual(sum(1 for a in fr.kubectl_calls if a[2:4] == ["logs", "sleep-b"]), 3)
        self.assertEqual(sum(1 for a in fr.kubectl_calls if a[2:4] == ["exec", "sleep-b"]), 1)

    def test_serving_approval_retries_and_revalidates_after_conflict(self):
        # Transient 409 Conflict (CSR recreated with a new UID/RV): harness re-lists,
        # re-validates, and approves the new UID/RV.
        fr = FakeNodes(approve_conflicts=1)
        with mock.patch.object(t.time, "sleep"):
            rc, rep, _ = self.go(fr)
        self.assertEqual(rc, 0, rep)
        self.assertEqual({c["name"]: c["status"] for c in rep["checks"]}["agent-serving-approval"], "pass")
        self.assertEqual(sum(1 for a in fr.kubectl_calls if a[:2] == ["replace", "--raw"]), 2)
        self.assertGreaterEqual(sum(1 for a in fr.kubectl_calls if a[:2] == ["get", "certificatesigningrequests"]), 2)
        # If the replacement CSR under the same name carries bad SANs, re-validation fails fatally
        # and does NOT send a second approval PUT.
        bad = FakeNodes(approve_conflicts=1, replacement_bad_after_conflict=True)
        with mock.patch.object(t.time, "sleep"):
            rc, rep, _ = self.go(bad)
        self.assertEqual(rc, 1, rep)
        self.assertEqual({c["name"]: c["status"] for c in rep["checks"]}["agent-serving-approval"], "fail")
        self.assertEqual(sum(1 for a in bad.kubectl_calls if a[:2] == ["replace", "--raw"]), 1)
        self.assertFalse(bad.serving_approved)

    def test_agent_streaming_is_required(self):
        fr = FakeNodes(agent_streaming=False)
        with mock.patch.object(t, "STREAMING_WAIT_SECS", 0):
            rc, rep, _ = self.go(fr)
        self.assertEqual(rc, 1)
        self.assertEqual(rep["verdict"], "fail")
        self.assertEqual({c["name"]: c["status"] for c in rep["checks"]}["logs-exec-agent-node"], "fail")
        self.assertEqual([c for c in fr.calls if c[1] == "teardown"], [("agent", "teardown"), ("server", "teardown")])

    def test_no_agent_proxy_skips_service_probe_on_b(self):
        fr = FakeNodes()
        rc, rep, _ = self.go(fr, "--no-agent-proxy")
        self.assertEqual(rc, 0)
        self.assertNotIn("api-svc-b", fr.applied)
        self.assertNotIn("pod-to-api-service-b", {c["name"] for c in rep["checks"]})

    def test_preflight_failure_starts_and_tears_down_nothing(self):
        fr = FakeNodes(fail_op=("agent", "preflight"))
        rc, rep, _ = self.go(fr)
        self.assertEqual(rc, 1)
        self.assertNotIn(("server", "up-server"), fr.calls)
        self.assertFalse([c for c in fr.calls if c[1] == "teardown"])
        self.assertEqual(rep["verdict"], "fail")

    def test_server_up_failure_still_tears_down_both(self):
        fr = FakeNodes(fail_op=("server", "up-server"))
        rc, rep, _ = self.go(fr)
        self.assertEqual(rc, 1)
        self.assertNotIn(("agent", "up-agent"), fr.calls)
        self.assertEqual([c for c in fr.calls if c[1] == "teardown"], [("agent", "teardown"), ("server", "teardown")])

    def test_agent_teardown_failure_still_tears_down_server(self):
        fr = FakeNodes(fail_op=("agent", "teardown"))
        rc, rep, _ = self.go(fr)
        self.assertEqual(rc, 1)
        self.assertIn(("server", "teardown"), fr.calls)
        self.assertFalse(rep["teardown_ok"])
        self.assertEqual(rep["verdict"], "fail")

    def test_up_leaves_cluster_running(self):
        fr = FakeNodes()
        rc, rep, err = self.go(fr, cmd="up")
        self.assertEqual(rc, 0)
        self.assertFalse([c for c in fr.calls if c[1] == "teardown"])
        self.assertIn("left running", err)

    def test_keep_alive_signal_tears_down(self):
        fr = FakeNodes()

        def sig(_secs):
            raise t.Interrupted(signal.SIGTERM)

        with mock.patch.object(t.time, "sleep", side_effect=sig):
            rc, rep, _ = self.go(fr, "--keep-alive")
        self.assertEqual(rc, 0, rep)
        self.assertEqual([c for c in fr.calls if c[1] == "teardown"], [("agent", "teardown"), ("server", "teardown")])

    def test_signal_mid_checks_is_a_failure_with_teardown(self):
        fr = FakeNodes()
        orig = fr.kubectl

        def boom(p, a, stdin):
            if a[:2] == ["get", "nodes"]:
                raise t.Interrupted(signal.SIGINT)
            return orig(p, a, stdin)

        fr.kubectl = boom
        rc, rep, _ = self.go(fr)
        self.assertEqual(rc, 1)
        self.assertEqual(rep["verdict"], "fail")
        self.assertEqual([c for c in fr.calls if c[1] == "teardown"], [("agent", "teardown"), ("server", "teardown")])

    def test_teardown_subcommand(self):
        fr = FakeNodes()
        with contextlib.redirect_stderr(io.StringIO()):
            rc = t.main(["teardown", "--server-host", A, "--agent-host", B, "--run-id", "abcd1234", "--report", self.report], runner=fr)
        self.assertEqual(rc, 0)
        self.assertEqual([c for c in fr.calls if c[1] == "teardown"], [("agent", "teardown"), ("server", "teardown")])

    def test_invalid_args_exit_2_without_touching_nodes(self):
        fr = FakeNodes()
        with contextlib.redirect_stderr(io.StringIO()):
            rc = t.main(args("run", "--api-port", "6443"), runner=fr)
        self.assertEqual(rc, 2)
        self.assertEqual(fr.calls, [])


class NodeSctp(unittest.TestCase):
    def test_distinct_service_and_target_ports(self):
        pod, svc = sctp_probe.resources("echo", "worker", "nonce")
        self.assertEqual(pod["metadata"]["labels"], svc["spec"]["selector"])
        self.assertEqual(pod["spec"]["nodeName"], "worker")
        self.assertFalse(pod["spec"].get("hostNetwork"))
        port = svc["spec"]["ports"][0]
        self.assertEqual(port, {"protocol": "SCTP", "port": 8080, "targetPort": 9090})
        self.assertEqual(pod["spec"]["containers"][0]["ports"],
                         [{"protocol": "SCTP", "containerPort": port["targetPort"]}])

    def test_wrong_endpoint_and_missing_reply_fail(self):
        with mock.patch.object(sctp_probe.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, "other")
            with self.assertRaises(ValueError):
                sctp_probe.probe("192.0.2.1", 8080, "nonce")
            run.return_value = subprocess.CompletedProcess([], 1, "", "timeout")
            with self.assertRaisesRegex(RuntimeError, "timeout"):
                sctp_probe.probe("192.0.2.1", 9090, "nonce")


class RepoHygiene(unittest.TestCase):
    def test_no_fleet_names_or_private_ips_committed(self):
        for f in (HERE / "two_node_cluster.py", HERE / "run.sh", HERE / "test_unit.py"):
            text = f.read_text(encoding="utf-8")
            banned = "|".join(("rk-" + "test-" + "node", "rk-" + "test-" + "k3s", "mini" + "-pc", r"192\.168\.\d+\.\d+", r"\b100\.\d+\.\d+\.\d+"))
            self.assertNotRegex(text, banned, f.name)

    def test_run_sh_is_executable_and_never_builds(self):
        sh_text = (HERE / "run.sh").read_text(encoding="utf-8")
        self.assertTrue(os.access(HERE / "run.sh", os.X_OK))
        self.assertNotRegex(sh_text, r"(?m)^[^#]*\bcargo\b")


if __name__ == "__main__":
    unittest.main()
