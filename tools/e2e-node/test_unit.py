#!/usr/bin/env python3
"""Unit tests for tools/e2e-node (classify.py needs analysis, plan.py selection/regexes, the workflow).

Run: python3 -m unittest tools/e2e-node/test_unit.py
"""
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import classify  # noqa: E402
import plan  # noqa: E402

LIST = os.path.join(HERE, "node-conformance-v1.37.3.tsv")
WORKFLOW = os.path.join(REPO, ".github", "workflows", "e2e-node.yml")


def matches(rx, focus_text, description="E2eNode Suite"):
    return re.search(rx, f"{description} {focus_text}") is not None


class ClassifyTest(unittest.TestCase):
    GO = '''package e2enode

func restartKubelet(ctx context.Context, running bool) {}

// helperThatRestarts reaches a seed through a package function.
func helperThatRestarts(ctx context.Context) { restartKubelet(ctx, true) }

func (s *server) Get(x int) { restartKubelet(nil, true) }

var _ = SIGDescribe("Outer", func() {
	ginkgo.BeforeEach(func() { setup() })
	ginkgo.Context("needs restart", func() {
		ginkgo.BeforeEach(func(ctx context.Context) { helperThatRestarts(ctx) })
		ginkgo.It("a", func(ctx context.Context) { work() })
	})
	ginkgo.Context("plain", func() {
		ginkgo.It("b", func(ctx context.Context) { s.Get(1); x := "restartKubelet(" ; _ = x })
		ginkgo.It("c", func(ctx context.Context) { getCRIClient(ctx) })
	})
})
'''

    def package(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "test", "e2e_node"))
        with open(os.path.join(d, "test", "e2e_node", "x_test.go"), "w") as f:
            f.write(self.GO)
        return classify.Package(os.path.join(d, "test", "e2e_node"))

    def report(self):
        lines = self.GO.splitlines()

        def ln(needle):
            return next(i + 1 for i, line in enumerate(lines) if needle in line)

        def loc(line):
            return {"FileName": "/go/src/k8s.io/kubernetes/test/e2e_node/x_test.go", "LineNumber": line}

        def spec(ctx, leaf):
            return {"LeafNodeType": "It", "State": "passed", "LeafNodeText": leaf,
                    "ContainerHierarchyTexts": ["Outer", ctx],
                    "ContainerHierarchyLocations": [loc(ln('SIGDescribe("Outer"')), loc(ln(f'Context("{ctx}"'))],
                    "LeafNodeLocation": loc(ln(f'It("{leaf}"'))}
        return [{"SpecReports": [spec("needs restart", "a"), spec("plain", "b"), spec("plain", "c")]}]

    def test_needs_follow_setup_nodes_and_package_calls_only(self):
        rows = dict(classify.classify(self.report(), self.package()))
        # A container's BeforeEach reaching a seed through a package function counts...
        self.assertEqual(rows["Outer needs restart a"], ["kubelet-restart"])
        # ...a method named like a call site, a string literal and a sibling's body do not.
        self.assertEqual(rows["Outer plain b"], [])
        self.assertEqual(rows["Outer plain c"], ["cri"])

    def test_strip_code_keeps_offsets(self):
        src = 'a := "x{y}" // }\nb := `{`\n/* { */ c'
        out = classify.strip_code(src)
        self.assertEqual(len(out), len(src))
        self.assertNotIn("{", out)
        self.assertEqual(out.count("\n"), src.count("\n"))


class ListTest(unittest.TestCase):
    def test_checked_in_list(self):
        rows = plan.read_list(LIST)
        self.assertEqual(len(rows), 623)  # 617 + 6 "with AppArmor" (host variants)
        self.assertTrue(all("[NodeConformance]" in n for n, _ in rows))
        # Every spec that restarts or reconfigures the kubelet, or dials CRI / podresources, is out of
        # phase 1, whatever its tags.
        for n, needs in rows:
            if needs:
                self.assertIsNone(plan.classify(n, needs), n)

    def test_tiers(self):
        rows = plan.read_list(LIST)
        d = plan.build_plan(rows, "default", 3)
        s = plan.build_plan(rows, "slow", 3)
        a = plan.build_plan(rows, "all", 3)
        ser = plan.build_plan(rows, "serial", 1)
        self.assertEqual(d["selected"], 438)
        self.assertEqual(d["selected"] + s["selected"], a["selected"])
        self.assertEqual(ser["selected"], 9)
        names = {x for sh in d["shards"] for x in sh["names"]}
        self.assertFalse(any("[Slow]" in x or "[Serial]" in x for x in names))
        ser_names = [x for sh in ser["shards"] for x in sh["names"]]
        self.assertTrue(all("[Serial]" in x and "[NodeConformance]" in x for x in ser_names))
        self.assertFalse(any("[Disruptive]" in x or "[Flaky]" in x or "[Alpha]" in x or "[Feature:" in x for x in ser_names))
        self.assertEqual(sum(1 for x in ser_names if "KubeletPSI" in x), 3)
        self.assertTrue(any("/configz" in x for x in ser_names))
        self.assertTrue(any("MirrorPod" in x for x in ser_names))
        self.assertEqual(sum(1 for x in ser_names if "Container Runtime blackbox test" in x), 4)
        needs_by_name = dict(rows)
        self.assertTrue(all(needs_by_name[x] == () for x in ser_names))

        p2 = plan.build_plan(rows, "phase2", 1)
        p2_names = [x for sh in p2["shards"] for x in sh["names"]]
        self.assertEqual(p2["selected"], 2)
        self.assertTrue(any("MirrorPod when kubelet restarts" in x for x in p2_names))
        self.assertTrue(any("podresources metrics" in x for x in p2_names))
        self.assertTrue(all("cri" not in needs_by_name[x] and "kubelet-config" not in needs_by_name[x] for x in p2_names))

    def test_host_variants(self):
        # An AppArmor host registers the "with AppArmor" specs, not the "without" ones: the host's
        # dry-run (host_registered) decides, and the other variant is recorded as excluded.
        rows = plan.read_list(LIST)
        registered = {plan.norm(n) for n, _ in rows if "without AppArmor" not in n}
        d = plan.build_plan(rows, "default", 3, registered=registered)
        self.assertEqual(d["selected"], 436)
        names = {x for sh in d["shards"] for x in sh["names"]}
        self.assertFalse(any("without AppArmor" in x for x in names))
        self.assertEqual(plan.excluded_summary(rows, registered)[plan.NOT_REGISTERED], 2)
        # Empty-container double spaces in the list still match the host's names.
        sigkill = next(n for n, _ in rows if "  " in n)
        self.assertIsNone(plan.exclusion_reason(sigkill, (), {plan.norm(sigkill)}))


class PlanTest(unittest.TestCase):
    def test_exclusions(self):
        r = plan.exclusion_reason
        self.assertEqual(r("[sig-node] x [NodeConformance] [Serial]"), "Serial")
        self.assertEqual(r("[sig-node] x [Disruptive]"), "Disruptive")
        self.assertEqual(r("[sig-node] x [FeatureGate:Y] [Alpha]"), "Alpha")
        self.assertEqual(r("[sig-node] x [Feature:CPUManager]"), "Feature:CPUManager")
        self.assertEqual(r("[sig-node] x", ("cri",)), "needs cri")
        self.assertIsNone(r("[sig-node] x [FeatureGate:Y] [Beta] [NodeConformance]"))
        self.assertEqual(plan.classify("[sig-node] x [Slow]"), "slow")

    def test_focus_is_exact_and_tolerates_empty_container_texts(self):
        full = "[sig-node] Pod SIGKILL [LinuxOnly]  The containers terminated (137) [NodeConformance]"
        rx = plan.focus_regex([full, "[sig-node] a.b"])
        # Ginkgo's focus text drops the empty container text: one space.
        self.assertTrue(matches(rx, full.replace("  ", " ")))
        self.assertTrue(matches(rx, full))
        self.assertTrue(matches(rx, "[sig-node] a.b"))
        self.assertFalse(matches(rx, "[sig-node] axb"))
        self.assertFalse(matches(rx, "[sig-node] a.b and more"))

    def test_shards_partition_and_cli(self):
        rows = plan.read_list(LIST)
        p = plan.build_plan(rows, "default", 3, limit=10)
        names = [x for s in p["shards"] for x in s["names"]]
        self.assertEqual(len(names), 10)
        self.assertEqual(len(set(names)), 10)
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "plan.py"), "--list", LIST,
                                "--tier", "default", "--shards", "2", "--out", d,
                                "--matrix-out", os.path.join(d, "m.json")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(d, "m.json")) as f:
                self.assertEqual(json.load(f), ["s00", "s01"])
            with open(os.path.join(d, "plan.json")) as f:
                j = json.load(f)
            self.assertEqual(j["selected"], 438)
            self.assertNotIn("focus", j["shards"][0])
            with open(os.path.join(d, "s00.focus")) as f:
                self.assertTrue(f.read().startswith("(?:^|\\s)(?:"))
        with self.assertRaises(ValueError):
            plan.build_plan(rows, "nope", 1)


class WorkflowTest(unittest.TestCase):
    def test_workflow_references_the_harness(self):
        with open(WORKFLOW) as f:
            wf = f.read()
        for f in ("tools/e2e-node/plan.py", "tools/e2e-node/run-rustkube.sh", "tools/e2e-node/run-upstream.sh",
                  "tools/e2e-node/common.sh", "tools/e2e-node/node-conformance-v1.37.3.tsv",
                  "tools/e2e-extended/compare.py"):
            self.assertIn(f, wf)
            self.assertTrue(os.path.exists(os.path.join(REPO, f)), f)
        # The sha256 pin of the test tarball is the ledger's.
        with open(os.path.join(REPO, "conformance", "ledger.toml")) as f:
            pin = re.search(r"SHA256: ([0-9a-f]{64})", f.read()).group(1)
        self.assertIn(pin, wf)
        with open(os.path.join(HERE, "common.sh")) as f:
            self.assertIn(pin, f.read())
        self.assertIn("options: [default, slow, all, serial, phase2]", wf)
        self.assertIn('if [ "$TIER" = "serial" ] || [ "$TIER" = "phase2" ]; then procs=1; fi', wf)

    def test_shell_syntax_and_help(self):
        for s in ("run-rustkube.sh", "run-upstream.sh", "common.sh"):
            r = subprocess.run(["bash", "-n", os.path.join(HERE, s)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{s}: {r.stderr}")
        for s in ("run-rustkube.sh", "run-upstream.sh"):
            r = subprocess.run(["bash", os.path.join(HERE, s), "--help"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Usage:", r.stdout)
            r = subprocess.run(["bash", os.path.join(HERE, s)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, s)
        with open(os.path.join(HERE, "run-rustkube.sh")) as f:
            rk_sh = f.read()
        self.assertIn("/run/systemd/system/kubelet-rustkube.service", rk_sh)
        self.assertIn("/run/systemd/system/rustkube-agent-rt.service", rk_sh)
        self.assertIn("systemctl start rustkube-agent-rt", rk_sh)
        self.assertIn("systemctl start kubelet-rustkube", rk_sh)
        self.assertIn("--disable-agent", rk_sh)
        self.assertIn("--healthz-port 10248", rk_sh)
        self.assertIn("--read-only-port 10255", rk_sh)
        self.assertIn("/var/lib/rustkube-agent/kubelet/pod-resources", rk_sh)
        self.assertIn("kubernetes.io/kubelet-serving", rk_sh)


class PrivacyTest(unittest.TestCase):
    def test_no_private_identifiers(self):
        spec = importlib.util.spec_from_file_location(
            "nightly_unit", os.path.join(REPO, "tools", "nightly-conformance", "test_unit.py"))
        nightly = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(nightly)
        self.assertEqual(nightly.privacy_findings([pathlib.Path(HERE)]), [])


if __name__ == "__main__":
    unittest.main()
