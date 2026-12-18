#!/usr/bin/env python3
"""Offline unit and end-to-end tests for run_upstream_cmd.py.

Run:
  python3 -m unittest -v kubectl/tools/upstream-tests/test_upstream_runner.py
"""

from __future__ import annotations

import inspect
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import run_upstream_cmd as runner  # noqa: E402

RUNNER = HERE / "run_upstream_cmd.py"
LEDGER = HERE / "upstream-ledger.toml"
RATCHET = HERE.parent / "conformance" / "ratchet.py"


def run_cli(*args: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RUNNER), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )


def write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def make_fake_k8s_src(root: Path, scripts: dict[str, str]) -> Path:
    cmd_dir = root / "test" / "cmd"
    cmd_dir.mkdir(parents=True, exist_ok=True)
    hack_lib = root / "hack" / "lib"
    hack_lib.mkdir(parents=True, exist_ok=True)
    (hack_lib / "init.sh").write_text(
        'KUBE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"\n'
        'THIS_PLATFORM_BIN="${KUBE_ROOT}/_output/bin"\n',
        encoding="utf-8",
    )
    (hack_lib / "test.sh").write_text(
        'kube::test::if_has_string() { [[ "$1" == *"$2"* ]]; }\n',
        encoding="utf-8",
    )
    for name, content in scripts.items():
        (cmd_dir / name).write_text(content, encoding="utf-8")
    return root


class DiscoveryTest(unittest.TestCase):
    def test_list_discovers_sorted_functions_and_ignores_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            src = make_fake_k8s_src(
                Path(raw_tmp) / "k8s",
                {
                    "util.sh": "run_util_tests() {\n  :\n}\n",
                    "legacy-script.sh": "function run_legacy_tests() {\n  :\n}\n",
                    "alpha.sh": (
                        "run_alpha_second_tests() {\n  :\n}\n"
                        "function run_alpha_first_tests() {\n  :\n}\n"
                        "helper_not_a_test() {\n  :\n}\n"
                    ),
                    "beta.sh": "run_beta_tests() {\n  :\n}\n",
                },
            )
            discovered = runner.discover_tests(src)
            pairs = [f"{e['file_stem']}:{e['function']}" for e in discovered]
            self.assertEqual(
                pairs,
                [
                    "alpha:run_alpha_first_tests",
                    "alpha:run_alpha_second_tests",
                    "beta:run_beta_tests",
                ],
            )
            self.assertEqual(runner.count_cmd_sh_files(src), 4)

            proc = run_cli("list", "--k8s-src", str(src))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.splitlines(), pairs)

            selected = runner.select_tests(discovered, ["*_second*"], None)
            self.assertEqual([e["function"] for e in selected], ["run_alpha_second_tests"])
            selected = runner.select_tests(discovered, ["beta:"], 1)
            self.assertEqual([e["id"] for e in selected], ["upstream-cmd/beta/run_beta_tests"])
            selected = runner.select_tests(discovered, None, 2)
            self.assertEqual(len(selected), 2)

    def test_missing_test_cmd_dir_raises(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            with self.assertRaises(runner.RunnerError):
                runner.discover_tests(Path(raw_tmp))

    def test_sparse_paths_include_e2e_testing_manifests(self) -> None:
        self.assertIn("test/e2e/testing-manifests", runner.SPARSE_PATHS)
        self.assertIn("test/cmd", runner.SPARSE_PATHS)
        self.assertIn("hack/testdata", runner.SPARSE_PATHS)

    def test_discover_excludes_non_standalone_suites(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            src = make_fake_k8s_src(
                Path(raw_tmp) / "k8s",
                {
                    "crd.sh": (
                        "run_crd_tests() {\n  run_non_native_resource_tests\n}\n"
                        "run_non_native_resource_tests() {\n  :\n}\n"
                    ),
                    "get.sh": (
                        "run_kubectl_get_tests() {\n  :\n}\n"
                        "run_kubectl_response_compression_tests() {\n  :\n}\n"
                    ),
                },
            )
            discovered = runner.discover_tests(src)
            ids = [entry["id"] for entry in discovered]
            self.assertEqual(
                ids,
                [
                    "upstream-cmd/crd/run_crd_tests",
                    "upstream-cmd/get/run_kubectl_get_tests",
                ],
            )
            for excluded in runner.NON_STANDALONE_SUITES:
                self.assertNotIn(excluded, ids)


class PortTest(unittest.TestCase):
    def test_pick_free_port_is_valid_and_unique_with_used_set(self) -> None:
        used: set[int] = set()
        ports = [runner.pick_free_port(used) for _ in range(8)]
        self.assertEqual(len(set(ports)), 8)
        self.assertTrue(used.issuperset(ports))
        for port in ports:
            self.assertGreater(port, 0)
            self.assertLessEqual(port, 65535)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", ports[-1]))


class ControllerManagerAndNamespaceResetTest(unittest.TestCase):
    def test_controller_manager_omits_root_ca_file(self) -> None:
        source = inspect.getsource(runner.UpstreamCluster.start)
        self.assertNotIn("--root-ca-file", source)
        self.assertIn("--cluster-signing-cert-file", source)
        self.assertIn("--cluster-signing-key-file", source)
        self.assertIn("--kubeconfig=", source)
        self.assertIn(
            "--controllers=*,-root-ca-certificate-publisher-controller", source
        )

    def test_reset_default_namespace_on_pass_only_resets_context(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            cluster = runner.UpstreamCluster(tmp / "work", k8s_bin_dir)
            kubeconfig = tmp / "suite.kubeconfig"
            kctl = tmp / "kctl"
            completed = subprocess.CompletedProcess(["kubectl"], 0)
            with mock.patch.object(
                runner.subprocess, "run", return_value=completed
            ) as run:
                cluster.reset_default_namespace(
                    kubeconfig, failed=False, kctl_path=str(kctl), timeout=3.0
                )
            self.assertEqual(run.call_count, 1)
            cmd = run.call_args.args[0]
            self.assertEqual(cmd[0], str(kctl))
            self.assertEqual(
                cmd[1:], ["config", "set-context", "--current", "--namespace=default"]
            )
            kwargs = run.call_args.kwargs
            self.assertEqual(kwargs["env"]["KUBECONFIG"], str(kubeconfig))
            self.assertEqual(kwargs["timeout"], 3.0)
            self.assertFalse(kwargs["check"])

    def test_reset_default_namespace_on_failure_deletes_leftovers(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            go_kubectl = k8s_bin_dir / "kubectl"
            write_executable(go_kubectl, "#!/usr/bin/env bash\nexit 0\n")
            cluster = runner.UpstreamCluster(tmp / "work", k8s_bin_dir)
            kubeconfig = tmp / "suite.kubeconfig"
            kctl = tmp / "kctl"
            completed = subprocess.CompletedProcess(["kubectl"], 0)
            with mock.patch.object(
                runner.subprocess, "run", return_value=completed
            ) as run:
                cluster.reset_default_namespace(
                    kubeconfig, failed=True, kctl_path=str(kctl)
                )
            commands = [call.args[0] for call in run.call_args_list]
            # Prefer the upstream Go kubectl when present in --k8s-bin-dir.
            self.assertTrue(all(cmd[0] == str(go_kubectl) for cmd in commands))
            self.assertEqual(
                commands[0][1:],
                ["config", "set-context", "--current", "--namespace=default"],
            )
            self.assertEqual(commands[1][1:3], ["delete", (
                "deployments,replicasets,statefulsets,daemonsets,pods,"
                "replicationcontrollers,jobs,cronjobs,configmaps,secrets,"
                "persistentvolumeclaims"
            )])
            self.assertIn("--namespace=default", commands[1])
            self.assertIn("--all", commands[1])
            self.assertIn("--ignore-not-found=true", commands[1])
            self.assertIn("--wait=false", commands[1])
            self.assertEqual(commands[2][1:3], ["delete", (
                "roles,rolebindings,ingresses,horizontalpodautoscalers,"
                "poddisruptionbudgets,resourcequotas,limitranges"
            )])
            self.assertIn("--namespace=default", commands[2])
            self.assertIn("--all", commands[2])
            self.assertEqual(commands[3][1:4], [
                "delete", "serviceaccounts", "--namespace=default"
            ])
            self.assertIn("metadata.name!=default", commands[3])
            self.assertEqual(commands[4][1:4], [
                "delete", "services", "--namespace=default"
            ])
            self.assertIn("metadata.name!=kubernetes", commands[4])
            self.assertEqual(commands[5][1:4], [
                "get", "namespaces", "-o"
            ])
            # The final cleanup deletes CRDs even when there are no namespaces.
            self.assertEqual(commands[6][1:3], [
                "delete", "customresourcedefinitions"
            ])
            self.assertIn("--all", commands[6])
            self.assertIn("--ignore-not-found=true", commands[6])
            self.assertIn("--wait=true", commands[6])
            self.assertIn("--timeout=15s", commands[6])
            self.assertEqual(commands[7][1:3], [
                "delete", "certificatesigningrequests"
            ])
            self.assertIn("--all", commands[7])
            self.assertIn("--ignore-not-found=true", commands[7])
            self.assertIn("--wait=true", commands[7])
            self.assertIn("--timeout=15s", commands[7])
            for call in run.call_args_list:
                kwargs = call.kwargs
                self.assertEqual(kwargs["env"]["KUBECONFIG"], str(kubeconfig))
                self.assertLessEqual(kwargs["timeout"], 20.0)

    def test_reset_default_namespace_deletes_leftover_namespaces(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            go_kubectl = k8s_bin_dir / "kubectl"
            write_executable(go_kubectl, "#!/usr/bin/env bash\nexit 0\n")
            cluster = runner.UpstreamCluster(tmp / "work", k8s_bin_dir)
            kubeconfig = tmp / "suite.kubeconfig"
            kctl = tmp / "kctl"
            responses = [
                subprocess.CompletedProcess(["kubectl"], 0),
                subprocess.CompletedProcess(["kubectl"], 0),
                subprocess.CompletedProcess(["kubectl"], 0),
                subprocess.CompletedProcess(["kubectl"], 0),
                subprocess.CompletedProcess(["kubectl"], 0),
                subprocess.CompletedProcess(
                    ["kubectl"],
                    0,
                    stdout=(
                        "namespace/default\n"
                        "namespace/kube-system\n"
                        "namespace/kube-public\n"
                        "namespace/kube-node-lease\n"
                        "namespace/nsb\n"
                        "namespace/test-events\n"
                    ),
                ),
                subprocess.CompletedProcess(["kubectl"], 0),
                subprocess.CompletedProcess(["kubectl"], 0),
                subprocess.CompletedProcess(["kubectl"], 0),
            ]
            with mock.patch.object(
                runner.subprocess, "run", side_effect=responses
            ) as run:
                cluster.reset_default_namespace(
                    kubeconfig, failed=True, kctl_path=str(kctl), timeout=4.0
                )
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(len(commands), 9)
            ns_delete = commands[6]
            self.assertEqual(ns_delete[1:4], ["delete", "namespaces", "nsb"])
            self.assertIn("test-events", ns_delete)
            self.assertNotIn("default", ns_delete)
            self.assertNotIn("kube-system", ns_delete)
            self.assertIn("--ignore-not-found=true", ns_delete)
            self.assertIn("--wait=true", ns_delete)
            self.assertIn("--timeout=15s", ns_delete)
            self.assertEqual(commands[7][1:3], [
                "delete", "customresourcedefinitions"
            ])
            self.assertEqual(commands[8][1:3], [
                "delete", "certificatesigningrequests"
            ])
            self.assertIn("--all", commands[8])
            self.assertIn("--ignore-not-found=true", commands[8])
            self.assertIn("--wait=true", commands[8])
            self.assertIn("--timeout=15s", commands[8])
            # The namespace lookup must capture stdout with text mode.
            get_kwargs = run.call_args_list[5].kwargs
            self.assertEqual(get_kwargs["stdout"], subprocess.PIPE)
            self.assertTrue(get_kwargs["text"])
            for call in run.call_args_list:
                self.assertEqual(call.kwargs["env"]["KUBECONFIG"], str(kubeconfig))
                self.assertEqual(call.kwargs["timeout"], 4.0)

    def test_reset_default_namespace_swallows_errors(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            cluster = runner.UpstreamCluster(tmp / "work", k8s_bin_dir)
            with mock.patch.object(
                runner.subprocess, "run", side_effect=OSError("kubectl missing")
            ):
                cluster.reset_default_namespace(
                    tmp / "suite.kubeconfig",
                    failed=True,
                    kctl_path=str(tmp / "kctl"),
                )


class HarnessConfigTest(unittest.TestCase):
    def test_ca_certificate_uses_upstream_expected_cn(self) -> None:
        source = inspect.getsource(runner.generate_certs)
        self.assertIn('"-subj", "/CN=127.0.0.1"', source)
        self.assertNotIn("kctl-upstream-ca", source)

    def test_generated_ca_certificate_subject_is_127_0_0_1(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl not available")
        with tempfile.TemporaryDirectory() as raw_tmp:
            certs = runner.generate_certs(Path(raw_tmp) / "certs")
            proc = subprocess.run(
                [
                    "openssl", "x509", "-in", str(certs["ca_crt"]),
                    "-noout", "-subject",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("CN=127.0.0.1", proc.stdout.replace(" ", ""))

    def test_build_base_env_clears_locale_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            env = runner.build_base_env(
                tmp / "k8s",
                tmp / "workdir",
                tmp / "kubeconfig",
                6443,
                base_env={
                    "PATH": "/usr/bin",
                    "LANG": "en_US.UTF-8",
                    "LC_ALL": "C",
                    "LC_MESSAGES": "C",
                },
            )
            self.assertEqual(env["LANG"], "C")
            self.assertNotIn("LC_ALL", env)
            self.assertNotIn("LC_MESSAGES", env)

    def test_exec_suite_locale_tls_and_namespace_prelude(self) -> None:
        script = (HERE / "exec_suite.sh").read_text(encoding="utf-8")
        self.assertIn("unset LC_ALL LC_MESSAGES", script)
        self.assertNotIn("export LC_ALL=C", script)
        self.assertIn("--insecure-skip-tls-verify", script)
        self.assertIn("SUITE_NEW_NAMESPACE", script)
        self.assertIn("create_and_use_new_namespace", script)

    def test_suite_needs_new_namespace_prelude(self) -> None:
        kustomization = {
            "file_stem": "create",
            "function": "run_kubectl_create_kustomization_directory_tests",
        }
        convert = {"file_stem": "convert", "function": "run_convert_tests"}
        self.assertTrue(runner.suite_needs_new_namespace_prelude(kustomization))
        self.assertFalse(runner.suite_needs_new_namespace_prelude(convert))


class CompareGoCleanupTest(unittest.TestCase):
    def test_cleanup_runs_between_kctl_and_compare_go_and_after_go(self) -> None:
        class FakeCluster:
            instances: list["FakeCluster"] = []

            def __init__(
                self, workdir, k8s_bin_dir, *, k8s_src=None, skip_cluster=False
            ) -> None:
                self.workdir = workdir
                self.k8s_bin_dir = k8s_bin_dir
                self.kubeconfig = workdir / "kubeconfig"
                self.api_port = 6443
                self.etcd_port = 2379
                self.ctrlmgr_port = 10257
                self.reset_calls: list[tuple[str, bool]] = []
                FakeCluster.instances.append(self)

            def start(self) -> None:
                self.kubeconfig.write_text("apiVersion: v1\n", encoding="utf-8")

            def bootstrap_node(self, kubectl_path: str) -> None:
                pass

            def reset_default_namespace(
                self,
                kubeconfig=None,
                *,
                failed: bool = False,
                kctl_path: str | None = None,
                timeout: float = 20.0,
            ) -> None:
                self.reset_calls.append((Path(kubeconfig).name, failed))

            def stop(self) -> None:
                pass

        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            src = make_fake_k8s_src(
                tmp / "k8s",
                {"compare.sh": "run_compare_tests() {\n  :\n}\n"},
            )
            kctl = tmp / "fake-kctl"
            write_executable(kctl, "#!/usr/bin/env bash\nexit 0\n")
            go_kubectl = tmp / "go-kubectl"
            write_executable(go_kubectl, "#!/usr/bin/env bash\nexit 0\n")
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            results = [
                runner.SuiteResult("fail", 1, 1.0, "kctl failed"),
                runner.SuiteResult("timeout", 124, 2.0, "go timed out"),
            ]
            FakeCluster.instances = []
            with mock.patch.object(runner, "UpstreamCluster", FakeCluster), \
                 mock.patch.object(
                     runner, "run_suite_process", side_effect=results
                 ), mock.patch.object(runner, "_link_kubectl"):
                code = runner.main(
                    [
                        "run",
                        "--kctl", str(kctl),
                        "--k8s-src", str(src),
                        "--k8s-bin-dir", str(k8s_bin_dir),
                        "--suite", "compare",
                        "--compare-go", str(go_kubectl),
                        "--allow-failures",
                    ]
                )
            self.assertEqual(code, 0)
            cluster = FakeCluster.instances[0]
            self.assertEqual(len(cluster.reset_calls), 2)
            self.assertEqual(cluster.reset_calls[0][1], True)
            self.assertTrue(cluster.reset_calls[0][0].endswith(".kubeconfig"))
            self.assertNotIn("__go", cluster.reset_calls[0][0])
            self.assertEqual(cluster.reset_calls[1][1], True)
            self.assertIn("__go", cluster.reset_calls[1][0])


class ReportAndExcerptTest(unittest.TestCase):
    def test_failure_excerpt_takes_tail_and_caps_length(self) -> None:
        output = "\n".join(f"line-{index}" for index in range(1, 61))
        excerpt = runner.extract_failure_excerpt(output)
        self.assertNotIn("line-1\n", excerpt)
        self.assertIn("line-21", excerpt)
        self.assertIn("line-60", excerpt)
        self.assertEqual(len(excerpt.splitlines()), 40)
        self.assertLessEqual(len(excerpt), 1500)

        huge = "\n".join("x" * 500 for _ in range(40))
        self.assertEqual(len(runner.extract_failure_excerpt(huge)), 1500)
        self.assertEqual(runner.extract_failure_excerpt(""), "")

    def test_deterministic_report_schema_and_summary(self) -> None:
        tests = [
            {
                "id": "upstream-cmd/z/run_z_tests",
                "status": "timeout",
                "duration_ms": 50.0,
                "exit_code": 124,
                "failure_excerpt": "timed out",
            },
            {
                "id": "upstream-cmd/a/run_a_tests",
                "status": "pass",
                "duration_ms": 10.0,
                "exit_code": 0,
                "failure_excerpt": "",
            },
            {
                "id": "upstream-cmd/b/run_b_tests",
                "status": "skipped",
                "duration_ms": 1.0,
                "exit_code": 77,
                "failure_excerpt": "",
            },
            {
                "id": "upstream-cmd/c/run_c_tests",
                "status": "fail",
                "duration_ms": 20.0,
                "exit_code": 1,
                "failure_excerpt": "boom",
            },
        ]
        report = runner.build_report(tests, "v1.38.0")
        self.assertEqual(
            report["summary"],
            {
                "total": 4,
                "pass": 1,
                "fail": 1,
                "timeout": 1,
                "skipped": 1,
                "k8s_version": "v1.38.0",
                "pass_rate_pct": 25.0,
            },
        )
        self.assertEqual(
            [entry["id"] for entry in report["tests"]],
            [
                "upstream-cmd/a/run_a_tests",
                "upstream-cmd/b/run_b_tests",
                "upstream-cmd/c/run_c_tests",
                "upstream-cmd/z/run_z_tests",
            ],
        )
        with tempfile.TemporaryDirectory() as raw_tmp:
            out1 = Path(raw_tmp) / "r1.json"
            out2 = Path(raw_tmp) / "r2.json"
            runner.write_report_json(report, out1)
            runner.write_report_json(report, out2)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())
            loaded = json.loads(out1.read_text(encoding="utf-8"))
            self.assertEqual(loaded, report)
            self.assertEqual(
                out1.read_text(encoding="utf-8"),
                json.dumps(loaded, indent=2, sort_keys=True) + "\n",
            )

    def test_junit_xml_is_ratchet_ingest_compatible(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            ledger = tmp / "ledger.toml"
            shutil.copyfile(LEDGER, ledger)
            shipped = tomllib.loads(LEDGER.read_text(encoding="utf-8"))
            self.assertEqual(shipped["schema_version"], 1)
            self.assertEqual(shipped["kubernetes_version"], "v1.38.0")
            self.assertEqual(shipped["kustomize_version"], "v5.8.3")
            self.assertTrue(shipped["tests"])
            self.assertTrue(
                all(entry["id"].startswith("upstream-cmd/") for entry in shipped["tests"])
            )
            pass_ids = [entry["id"] for entry in shipped["tests"]]
            tests = [
                {
                    "id": pass_ids[0],
                    "status": "pass",
                    "duration_ms": 12.5,
                    "exit_code": 0,
                    "failure_excerpt": "",
                },
                {
                    "id": pass_ids[1],
                    "status": "pass",
                    "duration_ms": 13.5,
                    "exit_code": 0,
                    "failure_excerpt": "",
                },
            ]
            if len(pass_ids) > 2:
                tests.extend(
                    {
                        "id": test_id,
                        "status": "pass",
                        "duration_ms": 1.0,
                        "exit_code": 0,
                        "failure_excerpt": "",
                    }
                    for test_id in pass_ids[2:]
                )
            junit = tmp / "results.xml"
            runner.write_junit_xml(tests, junit)
            tree = ET.parse(junit)
            root = tree.getroot()
            cases = list(root.iter("testcase"))
            self.assertEqual({case.get("classname") for case in cases}, {"upstream-cmd"})
            self.assertEqual(
                [case.get("name") for case in cases], sorted(t["id"] for t in tests)
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(RATCHET),
                    "ingest-junit",
                    "--junit",
                    str(junit),
                    "--ledger",
                    str(ledger),
                    "--promote",
                    "--report",
                    str(tmp / "ratchet-report.json"),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            promoted = tomllib.loads(ledger.read_text(encoding="utf-8"))
            for entry in promoted["tests"]:
                self.assertEqual(entry["status"], "pass")
            ratchet_report = json.loads((tmp / "ratchet-report.json").read_text(encoding="utf-8"))
            self.assertEqual(ratchet_report["summary"]["pass"], len(pass_ids))

    def test_junit_xml_failure_timeout_and_skipped_nodes(self) -> None:
        tests = [
            {
                "id": "upstream-cmd/f/a",
                "status": "fail",
                "duration_ms": 5.0,
                "exit_code": 3,
                "failure_excerpt": "first error\nsecond line",
            },
            {
                "id": "upstream-cmd/t/b",
                "status": "timeout",
                "duration_ms": 1000.0,
                "exit_code": 124,
                "failure_excerpt": "partial output",
            },
            {
                "id": "upstream-cmd/s/c",
                "status": "skipped",
                "duration_ms": 1.0,
                "exit_code": 77,
                "failure_excerpt": "",
            },
        ]
        with tempfile.TemporaryDirectory() as raw_tmp:
            path = Path(raw_tmp) / "out.xml"
            runner.write_junit_xml(tests, path)
            root = ET.parse(path).getroot()
            suite = next(root.iter("testsuite"))
            self.assertEqual(suite.get("tests"), "3")
            self.assertEqual(suite.get("failures"), "2")
            self.assertEqual(suite.get("skipped"), "1")
            cases = {case.get("name"): case for case in root.iter("testcase")}
            self.assertEqual(cases["upstream-cmd/f/a"].get("status"), "failed")
            self.assertIsNotNone(cases["upstream-cmd/f/a"].find("failure"))
            self.assertEqual(
                cases["upstream-cmd/f/a"].find("failure").get("message"), "first error"
            )
            self.assertIsNotNone(cases["upstream-cmd/t/b"].find("failure"))
            self.assertIsNotNone(cases["upstream-cmd/s/c"].find("skipped"))


class EndToEndRunTest(unittest.TestCase):
    def test_run_skip_cluster_full_report_and_excerpts(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            src = make_fake_k8s_src(
                tmp / "k8s",
                {
                    "alpha.sh": (
                        "run_pass_tests() {\n"
                        "  echo pass-ok\n"
                        "  kubectl version --client\n"
                        "}\n"
                        "run_fail_tests() {\n"
                        "  for i in $(seq 1 60); do echo \"line-${i}\"; done\n"
                        "  echo boom >&2\n"
                        "  return 3\n"
                        "}\n"
                        "run_timeout_tests() {\n"
                        "  sleep 30\n"
                        "}\n"
                        "run_skip_tests() {\n"
                        "  echo skipping\n"
                        "  return 77\n"
                        "}\n"
                    ),
                },
            )
            kctl = tmp / "fake-kctl"
            write_executable(kctl, "#!/usr/bin/env bash\necho \"fake-kctl $*\"\nexit 0\n")
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            report_path = tmp / "report.json"
            junit_path = tmp / "junit.xml"
            proc = run_cli(
                "run",
                "--kctl", str(kctl),
                "--k8s-src", str(src),
                "--k8s-bin-dir", str(k8s_bin_dir),
                "--timeout-secs", "1",
                "--junit-out", str(junit_path),
                "--report", str(report_path),
                "--skip-cluster",
                "--allow-failures",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(
                report["summary"],
                {
                    "total": 4,
                    "pass": 1,
                    "fail": 1,
                    "timeout": 1,
                    "skipped": 1,
                    "k8s_version": "v1.38.0",
                    "pass_rate_pct": 25.0,
                },
            )
            by_fn = {entry["id"].rsplit("/", 1)[1]: entry for entry in report["tests"]}
            self.assertEqual(by_fn["run_pass_tests"]["status"], "pass")
            self.assertEqual(by_fn["run_pass_tests"]["exit_code"], 0)
            self.assertEqual(by_fn["run_pass_tests"]["failure_excerpt"], "")
            self.assertEqual(by_fn["run_fail_tests"]["status"], "fail")
            self.assertEqual(by_fn["run_fail_tests"]["exit_code"], 3)
            excerpt = by_fn["run_fail_tests"]["failure_excerpt"]
            self.assertIn("line-60", excerpt)
            self.assertNotIn("line-1\n", excerpt)
            self.assertLessEqual(len(excerpt), 1500)
            self.assertEqual(by_fn["run_timeout_tests"]["status"], "timeout")
            self.assertEqual(by_fn["run_timeout_tests"]["exit_code"], 124)
            self.assertEqual(by_fn["run_skip_tests"]["status"], "skipped")
            self.assertEqual(by_fn["run_skip_tests"]["exit_code"], 77)
            self.assertIn("pass=1 fail=1 timeout=1 skipped=1 total=4", proc.stdout)

            root = ET.parse(junit_path).getroot()
            names = sorted(case.get("name") for case in root.iter("testcase"))
            self.assertEqual(
                names,
                [
                    "upstream-cmd/alpha/run_fail_tests",
                    "upstream-cmd/alpha/run_pass_tests",
                    "upstream-cmd/alpha/run_skip_tests",
                    "upstream-cmd/alpha/run_timeout_tests",
                ],
            )

            # Without --allow-failures the runner must exit non-zero on failures/timeouts.
            strict = run_cli(
                "run",
                "--kctl", str(kctl),
                "--k8s-src", str(src),
                "--k8s-bin-dir", str(k8s_bin_dir),
                "--suite", "alpha:run_pass_tests",
                "--skip-cluster",
            )
            self.assertEqual(strict.returncode, 0, strict.stdout + strict.stderr)
            failing = run_cli(
                "run",
                "--kctl", str(kctl),
                "--k8s-src", str(src),
                "--k8s-bin-dir", str(k8s_bin_dir),
                "--suite", "run_fail",
                "--skip-cluster",
            )
            self.assertNotEqual(failing.returncode, 0)

    def test_run_exports_expected_env_and_kubectl_shim(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            src = make_fake_k8s_src(
                tmp / "k8s",
                {
                    "env.sh": (
                        "run_env_tests() {\n"
                        "  echo \"KUBE_ROOT=${KUBE_ROOT}\"\n"
                        "  echo \"KUBECONFIG=${KUBECONFIG}\"\n"
                        "  echo \"KUBE_TEMP=${KUBE_TEMP}\"\n"
                        "  echo \"KUBE_OUTPUT_HOSTBIN=${KUBE_OUTPUT_HOSTBIN}\"\n"
                        "  echo \"API_PORT=${API_PORT}\"\n"
                        "  echo \"KUBE_API_HOST=${KUBE_API_HOST}\"\n"
                        "  echo \"API_HOST=${API_HOST}\"\n"
                        "  echo \"KUBE_MASTER_URL=${KUBE_MASTER_URL}\"\n"
                        "  echo \"KUBE_MASTER_IP=${KUBE_MASTER_IP}\"\n"
                        "  if [[ -f \"${KUBECONFIG}\" ]]; then echo kubeconfig_exists=yes; else echo kubeconfig_exists=no; fi\n"
                        "  case \":${PATH}:\" in *\":${HARNESS_BIN_DIR}:\"*) echo path_has_harness=yes;; *) echo path_has_harness=no;; esac\n"
                        "  echo \"KUBECTL=$(command -v kubectl)\"\n"
                        "  echo \"THIS_PLATFORM_BIN=${THIS_PLATFORM_BIN}\"\n"
                        "  kubectl --help\n"
                        "  echo \"id_field=${id_field}\"\n"
                        "  echo \"SUITE_NEW_NAMESPACE=${SUITE_NEW_NAMESPACE}\"\n"
                        "  return 9\n"
                        "}\n"
                    ),
                },
            )
            kctl = tmp / "fake-kctl"
            write_executable(kctl, "#!/usr/bin/env bash\necho \"fake-kctl $*\"\nexit 0\n")
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            report_path = tmp / "env-report.json"
            proc = run_cli(
                "run",
                "--kctl", str(kctl),
                "--k8s-src", str(src),
                "--k8s-bin-dir", str(k8s_bin_dir),
                "--suite", "env:run_env_tests",
                "--report", str(report_path),
                "--skip-cluster",
                "--allow-failures",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            entry = json.loads(report_path.read_text(encoding="utf-8"))["tests"][0]
            self.assertEqual(entry["status"], "fail")
            excerpt = entry["failure_excerpt"]
            self.assertIn(f"KUBE_ROOT={src.resolve()}", excerpt)
            self.assertIn("kubeconfig_exists=yes", excerpt)
            self.assertIn("path_has_harness=yes", excerpt)
            self.assertIn("KUBE_API_HOST=127.0.0.1", excerpt)
            self.assertIn("API_HOST=127.0.0.1", excerpt)
            self.assertIn("KUBE_MASTER_IP=127.0.0.1", excerpt)
            self.assertRegex(excerpt, r"API_PORT=\d+")
            self.assertRegex(excerpt, r"KUBE_MASTER_URL=https://127\.0\.0\.1:\d+")
            self.assertRegex(excerpt, r"KUBE_OUTPUT_HOSTBIN=.*/bin")
            self.assertRegex(excerpt, r"KUBE_TEMP=.*/tmp")
            self.assertRegex(excerpt, r"KUBECTL=.*/bin/kubectl")
            self.assertRegex(excerpt, r"THIS_PLATFORM_BIN=.*/bin")
            self.assertIn("fake-kctl --help", excerpt)
            self.assertIn("id_field=.metadata.name", excerpt)
            self.assertIn("SUITE_NEW_NAMESPACE=0", excerpt)

    def test_compare_go_reruns_failed_suite(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            src = make_fake_k8s_src(
                tmp / "k8s",
                {
                    "compare.sh": (
                        "run_compare_tests() {\n"
                        "  kubectl version --client\n"
                        "}\n"
                    ),
                },
            )
            kctl = tmp / "fake-kctl"
            write_executable(kctl, "#!/usr/bin/env bash\nexit 7\n")
            go_kubectl = tmp / "go-kubectl"
            write_executable(
                go_kubectl, "#!/usr/bin/env bash\necho go-kubectl-ok\nexit 0\n"
            )
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            report_path = tmp / "compare-report.json"
            proc = run_cli(
                "run",
                "--kctl", str(kctl),
                "--k8s-src", str(src),
                "--k8s-bin-dir", str(k8s_bin_dir),
                "--suite", "compare",
                "--compare-go", str(go_kubectl),
                "--report", str(report_path),
                "--skip-cluster",
                "--allow-failures",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            entry = json.loads(report_path.read_text(encoding="utf-8"))["tests"][0]
            self.assertEqual(entry["id"], "upstream-cmd/compare/run_compare_tests")
            self.assertEqual(entry["status"], "fail")
            self.assertEqual(entry["go_kubectl_status"], "pass")
            self.assertIn("go_kubectl_status", entry)
            self.assertEqual(entry.get("go_kubectl_failure_excerpt"), "")

    def test_compare_go_captures_failure_excerpt_when_go_fails(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            src = make_fake_k8s_src(
                tmp / "k8s",
                {
                    "compare.sh": (
                        "run_compare_fail_tests() {\n"
                        "  kubectl version --client\n"
                        "}\n"
                    ),
                },
            )
            kctl = tmp / "fake-kctl"
            write_executable(kctl, "#!/usr/bin/env bash\necho kctl-boom >&2\nexit 7\n")
            go_kubectl = tmp / "go-kubectl"
            write_executable(
                go_kubectl,
                "#!/usr/bin/env bash\n"
                "for i in $(seq 1 60); do echo \"go-line-${i}\"; done\n"
                "echo go-boom >&2\n"
                "exit 5\n",
            )
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            report_path = tmp / "compare-fail-report.json"
            proc = run_cli(
                "run",
                "--kctl", str(kctl),
                "--k8s-src", str(src),
                "--k8s-bin-dir", str(k8s_bin_dir),
                "--suite", "compare",
                "--compare-go", str(go_kubectl),
                "--report", str(report_path),
                "--skip-cluster",
                "--allow-failures",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            entry = json.loads(report_path.read_text(encoding="utf-8"))["tests"][0]
            self.assertEqual(entry["status"], "fail")
            self.assertEqual(entry["go_kubectl_status"], "fail")
            go_excerpt = entry["go_kubectl_failure_excerpt"]
            self.assertIn("go-line-60", go_excerpt)
            self.assertIn("go-boom", go_excerpt)
            self.assertNotIn("go-line-1\n", go_excerpt)
            self.assertIn("kctl-boom", entry["failure_excerpt"])
            self.assertLessEqual(len(go_excerpt), 1500)
            self.assertEqual(len(go_excerpt.splitlines()), 40)


    def test_new_namespace_prelude_env_is_set_for_kustomization_suite(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = Path(raw_tmp)
            src = make_fake_k8s_src(
                tmp / "k8s",
                {
                    "create.sh": (
                        "run_kubectl_create_kustomization_directory_tests() {\n"
                        "  echo \"SUITE_NEW_NAMESPACE=${SUITE_NEW_NAMESPACE}\"\n"
                        "  return 9\n"
                        "}\n"
                        "run_kubectl_create_validate_tests() {\n"
                        "  echo \"SUITE_NEW_NAMESPACE=${SUITE_NEW_NAMESPACE}\"\n"
                        "  return 9\n"
                        "}\n"
                    ),
                },
            )
            kctl = tmp / "fake-kctl"
            write_executable(kctl, "#!/usr/bin/env bash\nexit 0\n")
            k8s_bin_dir = tmp / "k8s-bin"
            k8s_bin_dir.mkdir()
            report_path = tmp / "prelude-report.json"
            proc = run_cli(
                "run",
                "--kctl", str(kctl),
                "--k8s-src", str(src),
                "--k8s-bin-dir", str(k8s_bin_dir),
                "--suite", "create:run_kubectl_create_kustomization_directory_tests",
                "--report", str(report_path),
                "--skip-cluster",
                "--allow-failures",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            entry = json.loads(report_path.read_text(encoding="utf-8"))["tests"][0]
            self.assertIn("SUITE_NEW_NAMESPACE=1", entry["failure_excerpt"])


if __name__ == "__main__":
    unittest.main()
