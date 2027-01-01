#!/usr/bin/env python3
"""Unit tests for tools/kubectl-test-cmd (no network, no cluster): python3 -I test_unit.py"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


plan = _load("plan")
compare = _load("compare")

LEGACY = """\
record_command record_command_canary
runTests() {
  if [[ -n "${WHAT-}" ]]; then
    for pkg in ${WHAT}
    do
        record_command "run_${pkg}_tests"
    done
  fi
  record_command run_kubectl_version_tests
  record_command run_RESTMapper_evaluation_tests

  # find all resources
  kubectl "${kube_flags[@]}" api-resources
  # find all namespaced resources that support list by name and get them
  kubectl "${kube_flags[@]}" api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl "${kube_flags[@]}" get -o name

  if kube::test::if_supports_resource "${pods}" ; then
    record_command run_pod_tests
  fi
  record_command run_kubectl_diff_same_names
  record_command run_secrets_test
  record_command run_wait_tests
}
"""


class PlanTest(unittest.TestCase):
    def test_functions_in_order_without_canary_or_what_loop(self) -> None:
        self.assertEqual(plan.functions(LEGACY), [
            "run_kubectl_version_tests", "run_RESTMapper_evaluation_tests", "run_pod_tests",
            "run_kubectl_diff_same_names", "run_secrets_test", "run_wait_tests"])

    def test_entries_map_shims_and_insert_inline_step(self) -> None:
        rows = plan.entries(LEGACY, (HERE / "shims.sh").read_text())
        self.assertEqual([r["what"] for r in rows], [
            "kubectl_version", "RESTMapper_evaluation", "inline_api_resources_get_all", "pod",
            "kubectl_diff_same_names", "secrets_test", "wait"])
        self.assertEqual([r["junit"] for r in rows if r["shim"]], [
            "run_inline_api_resources_get_all_tests", "run_kubectl_diff_same_names_tests", "run_secrets_test_tests"])

    def test_missing_shim_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            plan.entries(LEGACY.replace("run_wait_tests", "run_wait_once"), (HERE / "shims.sh").read_text())

    def test_no_inline_step_when_upstream_drops_it(self) -> None:
        legacy = LEGACY.replace("--verbs=list", "--verbs=get")
        rows = plan.entries(legacy, (HERE / "shims.sh").read_text())
        self.assertNotIn("inline_api_resources_get_all", [r["what"] for r in rows])

    def test_shards_are_contiguous_and_complete(self) -> None:
        rows = [{"what": str(i)} for i in range(10)]
        s = plan.shard(rows, 3)
        self.assertEqual([len(v) for v in s.values()], [4, 3, 3])
        self.assertEqual([r["what"] for v in s.values() for r in v], [str(i) for i in range(10)])
        self.assertEqual(list(plan.shard(rows[:2], 2)), ["s1", "s2"])

    def test_shard_never_starts_without_its_own_namespace(self) -> None:
        rows = [{"what": str(i), "fresh_ns": i not in (3, 4)} for i in range(9)]
        s = plan.shard(rows, 3)
        self.assertEqual([[r["what"] for r in v] for v in s.values()],
                         [["0", "1", "2", "3", "4"], ["5"], ["6", "7", "8"]])
        self.assertEqual(len(plan.shard([{"what": "a", "fresh_ns": True}, {"what": "b", "fresh_ns": False}], 2)), 1)

    def test_function_bodies_and_marking(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            (p / "a.sh").write_text("run_a_tests() {\n  create_and_use_new_namespace\n}\n"
                                    "function run_b_tests() {\n  kubectl get pods\n}\n")
            bodies = plan.function_bodies(p)
        rows = [{"name": "run_a_tests"}, {"name": "run_b_tests"}, {"name": "(inline) x"}]
        plan.mark_self_contained(rows, bodies)
        self.assertEqual([r["fresh_ns"] for r in rows], [True, False, False])

    def test_main_writes_what_files(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            k = pathlib.Path(d) / "k8s" / "test" / "cmd"
            k.mkdir(parents=True)
            (k / "legacy-script.sh").write_text(LEGACY)
            (k / "wait.sh").write_text("run_wait_tests() {\n  create_and_use_new_namespace\n}\n")
            out = pathlib.Path(d) / "plan"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = plan.main(["--k8s", str(k.parent.parent), "--shards", "2", "--only", "pod|wait|secrets",
                                "--out", str(out), "--matrix-out", str(out / "m.json")])
            self.assertEqual(rc, 0)
            self.assertEqual((out / "s1.what").read_text(), "pod secrets_test\n")
            self.assertEqual((out / "s2.what").read_text(), "wait\n")
            self.assertEqual(json.loads((out / "m.json").read_text()), ["s1", "s2"])
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(plan.main(["--k8s", str(k.parent.parent), "--only", "nomatch", "--out", str(out)]), 2)


def _junit(cases: dict[str, bool]) -> str:
    body = "".join(
        f'<testcase assertions="1" name="{n}" time="1" classname="test-cmd">'
        + ("" if ok else '<failure type="ScriptError"><![CDATA[x ]] <testcase y]]></failure>')
        + "<system-err><![CDATA[]]></system-err></testcase>\n" for n, ok in cases.items())
    return f'<?xml version="1.0"?>\n<testsuites><testsuite name="test-cmd">{body}</testsuite></testsuites>\n'


def _shard(root: pathlib.Path, cases: dict[str, bool], log: str) -> None:
    (root / "junit").mkdir(parents=True)
    (root / "junit" / "junit_test-cmd.xml").write_text(_junit(cases))
    (root / "test-cmd.log").write_text(log)


RK_LOG = """\
+++ Running case: test-cmd.run_a_tests
ok
+++ exit code: 0
+++ Running case: test-cmd.run_b_tests
Error from server (InternalError): boom
!!! [1210 10:00:00] Call tree:
!!! Error in ./test/cmd/b.sh:10
  'kubectl create -f x' exited with status 1
+++ exit code: 1
+++ Running case: test-cmd.run_c_tests
noise
./test/cmd/c.sh:5: FAIL!
Get pods {{range.items}}{{.metadata.name}}:{{end}}
  Expected: a:b:
  Got:      b:a:
+++ exit code: 1
+++ Running case: test-cmd.run_d_tests
error: You must be logged in to the server (Unauthorized)
!!! Error in ./test/cmd/d.sh:3
+++ exit code: 1
"""


class CompareTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(self.tmp.name)
        self.rk, self.up = t / "rk", t / "up"
        _shard(self.rk / "s1", {"run_a_tests": True, "run_b_tests": False, "run_c_tests": False,
                                "run_d_tests": False}, RK_LOG)
        _shard(self.up / "s1", {"run_a_tests": True, "run_b_tests": True, "run_c_tests": True,
                                "run_d_tests": True, "run_e_tests": False}, "")
        self.plan = {"functions": [{"name": f"run_{x}_tests", "junit": f"run_{x}_tests", "shard": "s1"}
                                   for x in "abcde"]}
        self.devs = json.loads((HERE / "deviations.json").read_text())["deviations"] + [
            {"id": "D-TEST-AUTHN", "evidence_re": r"Unauthorized|\b401\b|must be logged in"},
        ]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_classes_and_hints(self) -> None:
        rows = {r["junit"]: r for r in compare.compare(self.plan, self.rk, self.up, self.devs)}
        self.assertEqual(rows["run_a_tests"]["class"], "pass")
        self.assertEqual(rows["run_b_tests"]["class"], "gap")
        self.assertIn("server-error", rows["run_b_tests"]["hints"])
        self.assertTrue(any("Error in ./test/cmd/b.sh:10" in l for l in rows["run_b_tests"]["evidence"]))
        self.assertTrue(any("InternalError" in l for l in rows["run_b_tests"]["evidence"]))
        self.assertIn("cosmetic?", rows["run_c_tests"]["hints"])
        self.assertIn("D-TEST-AUTHN", rows["run_d_tests"]["hints"])
        self.assertEqual(rows["run_e_tests"]["rk"], "missing")
        self.assertEqual(rows["run_e_tests"]["class"], "both-fail")

    def test_admission_variant_keeps_gap_and_records_up_adm(self) -> None:
        adm = pathlib.Path(self.tmp.name) / "adm"
        _shard(adm / "s1", {"run_a_tests": True, "run_b_tests": False, "run_c_tests": True,
                            "run_d_tests": True, "run_e_tests": False}, "")
        rows = {r["junit"]: r for r in compare.compare(self.plan, self.rk, self.up, self.devs, adm)}
        self.assertEqual(rows["run_b_tests"]["class"], "gap")
        self.assertEqual(rows["run_b_tests"]["up_adm"], "fail")
        self.assertEqual(rows["run_c_tests"]["class"], "gap")
        self.assertEqual(rows["run_e_tests"]["class"], "both-fail")

    def test_without_upstream_everything_failing_is_unknown(self) -> None:
        rows = compare.compare(self.plan, self.rk, None, self.devs)
        self.assertEqual({r["class"] for r in rows}, {"pass", "unknown"})

    def test_hints_ignore_output_of_earlier_assertions(self) -> None:
        dump = ['"name": "kube-api-access-abcde"'] + ["ok"] * compare.HINT_WINDOW
        fail = ["\x1b[1m\x1b[31mFAIL!\x1b(B\x1b[m", "message:failed to decode patched object"]
        sec = compare.log_sections("+++ Running case: test-cmd.run_x_tests\n"
                                   + "\n".join(dump + fail) + "\n+++ exit code: 1\n")["run_x_tests"]
        self.assertIn("FAIL!", sec)  # colour escapes are stripped
        self.assertNotIn("kube-api-access", compare.hint_text(sec))
        self.assertIn("kube-api-access", compare.hint_text(dump[-5:] + dump[:1] + fail))

    def test_cosmetic_hint_needs_same_words(self) -> None:
        self.assertFalse(compare.cosmetic_hint(["  Expected: a:b:", "  Got:      a:c:"]))
        self.assertFalse(compare.cosmetic_hint(["  Expected: a:b:", "  Got:      a:b:"]))
        self.assertTrue(compare.cosmetic_hint(["  Expected: x  y", "  Got:      y x"]))

    def test_main_writes_reports(self) -> None:
        out = pathlib.Path(self.tmp.name) / "report"
        p = pathlib.Path(self.tmp.name) / "plan.json"
        p.write_text(json.dumps(self.plan))
        with contextlib.redirect_stdout(io.StringIO()):
            rc = compare.main(["--plan", str(p), "--rk", str(self.rk), "--up", str(self.up),
                               "--note", "t", "--out", str(out)])
        self.assertEqual(rc, 0)
        s = (out / "summary.txt").read_text()
        self.assertIn("gaps (upstream pass, RustKube fail/missing): 3", s)
        self.assertIn("=== run_b_tests", (out / "gaps.txt").read_text())


class FilesTest(unittest.TestCase):
    def test_pins(self) -> None:
        p = json.loads((HERE / "pins.json").read_text())
        self.assertRegex(p["commit"], r"^[0-9a-f]{40}$")
        for b in list(p["binaries"].values()) + [p["etcd"]]:
            self.assertRegex(b["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(b["url"].startswith("https://"))
            self.assertIn(p["tag"], b["url"]) if "dl.k8s.io" in b["url"] else None
        for name in ("kubectl", "kubectl-convert"):
            self.assertEqual(sorted(p["binaries"][name]["sides"]), ["rustkube", "upstream"])

    def test_every_deviation_is_implemented_and_named(self) -> None:
        devs = json.loads((HERE / "deviations.json").read_text())["deviations"]
        ids = [d["id"] for d in devs]
        self.assertEqual(len(ids), len(set(ids)))
        src = "".join((HERE / f).read_text() for f in ("rk-driver.sh", "rk-test-cmd.sh", "upstream-test-cmd.sh"))
        for d in devs:
            self.assertTrue(d["id"] in src, f"{d['id']} is not referenced by a driver")
            if "evidence_re" in d:
                re.compile(d["evidence_re"])
        for used in set(re.findall(r"\bD-[A-Z]+(?:-[A-Z]+)*\b", src)):
            self.assertIn(used, ids, f"driver names {used} but deviations.json lacks it")

    def test_shell_syntax(self) -> None:
        for f in ("fetch.sh", "rk-test-cmd.sh", "rk-driver.sh", "upstream-test-cmd.sh", "shims.sh"):
            r = subprocess.run(["bash", "-n", str(HERE / f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{f}: {r.stderr}")

    def test_help(self) -> None:
        for f in ("fetch.sh", "rk-test-cmd.sh", "upstream-test-cmd.sh"):
            r = subprocess.run(["bash", str(HERE / f), "--help"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f)
            self.assertIn("Usage:", r.stdout, f)

    def test_drivers_refuse_empty_what(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "k8s").mkdir()
            w = pathlib.Path(d) / "s.what"
            w.write_text(" \n")
            r = subprocess.run(["bash", str(HERE / "upstream-test-cmd.sh"), "--w", d, "--what-file", str(w),
                                "--out", str(pathlib.Path(d) / "o")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_rustkube_shard_keeps_apiserver_cert_private(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            lib = root / "k8s/hack/lib"
            lib.mkdir(parents=True)
            for name in ("init.sh", "test.sh"):
                (lib / name).touch()
            script = root / "rk-test-cmd.sh"
            script.write_text((HERE / script.name).read_text())
            (root / "s.what").write_text("kubectl_config_set\n")
            # Stand in for the driver and its prerequisites. Never start or kill a server.
            (root / "rk-driver.sh").write_text(
                'set -eu\necho shard > "$TMPDIR/apiserver.crt"\n'
                'test -z "${LC_ALL-}${LC_MESSAGES-}${LANGUAGE-}${V-}" && test "$LANG" = C.UTF-8 || exit 9\n'
                'test ! -e "$KUBECONFIG" || exit 10\n'
                'echo isolated > "$KUBECONFIG"\n'
                'echo "$TMPDIR" > "$ARTIFACTS/cert-dir"\n'
                'echo "<testsuites/>" > "$KUBE_JUNIT_REPORT_DIR/junit_test-cmd.xml"\n')
            for cmd in ("id", "pkill", "curl", "openssl"):
                stub = root / cmd
                stub.write_text("#!/bin/sh\necho 1000\n")
                stub.chmod(0o755)
            cert = root / "apiserver.crt"
            cert.write_text("existing\n")
            env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], RUNNER_TEMP=d, TMPDIR=d,
                       LC_ALL="C", LC_MESSAGES="C", LANGUAGE="fr", V=d, KUBECONFIG=str(cert))
            r = subprocess.run(["bash", script, "--w", d, "--bin", root / "id",
                                "--what-file", root / "s.what", "--out", root / "out"],
                               env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(cert.read_text(), "existing\n")
            self.assertFalse(list(root.glob("kubectl-config.*")))
            self.assertFalse(pathlib.Path((root / "out/artifacts/cert-dir").read_text().strip()).exists())

    def test_no_markdown_and_no_private_identifiers(self) -> None:
        self.assertEqual([p for p in HERE.rglob("*") if p.suffix.lower() in (".md", ".markdown")], [])
        bad = [re.compile(p) for p in (r"/home/", r"\.ssh/", r"\b192\.168\.", r"\b100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.",
                                       r"\.ts\.net\b")]
        for f in HERE.iterdir():
            if f.is_file() and f.suffix in (".sh", ".py", ".json"):
                text = f.read_text()
                if f.name == "test_unit.py":
                    continue
                for rx in bad:
                    self.assertIsNone(rx.search(text), f"{f.name}: {rx.pattern}")


if __name__ == "__main__":
    unittest.main()
