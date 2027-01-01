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
import require_pass  # noqa: E402

LIST = os.path.join(HERE, "node-conformance-v1.38.0.tsv")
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
        self.assertEqual(len(rows), 634)  # 628 + 6 "with AppArmor" (host variants)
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
        self.assertEqual(d["selected"], 446)
        self.assertEqual(d["selected"] + s["selected"], a["selected"])
        self.assertEqual(ser["selected"], 14)
        names = {x for sh in d["shards"] for x in sh["names"]}
        self.assertFalse(any("[Slow]" in x or "[Serial]" in x for x in names))
        ser_names = [x for sh in ser["shards"] for x in sh["names"]]
        self.assertTrue(all("[Serial]" in x and "[NodeConformance]" in x for x in ser_names))
        self.assertFalse(any("[Disruptive]" in x or "[Flaky]" in x or "[Alpha]" in x or
                             "[Feature:" in x.replace("[Feature:NodeSwap]", "") for x in ser_names))
        self.assertEqual(sum("[Feature:NodeSwap]" in x for x in ser_names), 5)
        self.assertFalse(plan.is_pure_serial("[Serial] [Feature:NodeSwap]"))
        self.assertFalse(plan.is_pure_serial("[Serial] [NodeConformance] [Feature:NodeSwap]", ("kubelet-config",)))
        self.assertEqual(sum(1 for x in ser_names if "KubeletPSI" in x), 3)
        self.assertTrue(any("/configz" in x for x in ser_names))
        self.assertTrue(any("MirrorPod" in x for x in ser_names))
        self.assertEqual(sum(1 for x in ser_names if "Container Runtime blackbox test" in x), 4)
        needs_by_name = dict(rows)
        self.assertTrue(all(needs_by_name[x] == () for x in ser_names))

        p2 = plan.build_plan(rows, "phase2", 1)
        p2_names = [x for sh in p2["shards"] for x in sh["names"]]
        self.assertEqual(p2["selected"], 6)
        self.assertTrue(any("podresources metrics" in x for x in p2_names))
        self.assertEqual(sum(1 for x in p2_names if "GarbageCollect Garbage Collection Test" in x), 3)
        self.assertEqual(sum(1 for x in p2_names if "Device Plugin Failures Pod Status" in x), 2)
        self.assertTrue(all("kubelet-config" not in needs_by_name[x] for x in p2_names))
        # Specs that write over CRI while the kubelet is down stay out.
        self.assertFalse(any({"cri", "kubelet-restart"} <= set(needs_by_name[x]) for x in p2_names))

    def test_isolated_cases(self):
        rows = plan.read_list(LIST)
        owner = {}
        for tier in ("all", "serial", "phase2", *plan.ISOLATED):
            for s in plan.build_plan(rows, tier, 5)["shards"]:
                for n in s["names"]:
                    # No case runs in two tiers.
                    self.assertNotIn(n, owner, f"{tier} and {owner.get(n)}")
                    owner[n] = tier
        # Together the tiers leave no [NodeConformance] case out.
        self.assertEqual(set(owner), set(dict(rows)))
        self.assertEqual({t for n, t in owner.items() if "[Feature:NodeSwap]" in n}, {"serial"})
        gaps = {n for n, t in owner.items() if t in plan.ISOLATED}
        self.assertEqual(len(gaps), 25)
        for tier, count in (("config", 3), ("restart", 3), ("oom", 5), ("tls", 2),
                            ("cri-write", 6), ("cpu", 2), ("sriov", 1), ("cri-metrics", 1),
                            ("registry", 1), ("runtime-outage", 1)):
            shards = plan.build_plan(rows, tier, 1)["shards"]
            self.assertEqual(len(shards), count)
            for shard in shards:
                self.assertEqual(shard["count"], 1)
                name, = shard["names"]
                gaps.remove(name)
                self.assertEqual([n for n, _ in rows if matches(shard["focus"], n)], [name])
            with self.assertRaises(ValueError):
                plan.build_plan(rows, tier, 1, registered=set())
            with self.assertRaises(ValueError):
                plan.build_plan(rows, tier, 1, limit=1)
        self.assertEqual(gaps, set())

    def test_only_the_sriov_case_loads_the_device_plugin_image(self):
        rows = plan.read_list(LIST)
        loads = []
        for tier in ("cpu", "sriov"):
            for shard in plan.build_plan(rows, tier, 1)["shards"]:
                r = subprocess.run(["bash", "-c", '. "$1"; FOCUS=$2; needs_sriovdp_image', "sh",
                                    os.path.join(HERE, "common.sh"), shard["focus"]], check=False)
                loads.append((tier, r.returncode))
        self.assertEqual(loads, [("cpu", 1), ("cpu", 1), ("sriov", 0)])

    def test_require_pass_checks_each_side(self):
        selection = {"selected": 1, "shards": [{"id": "s00", "names": ["case"]}]}
        with tempfile.TemporaryDirectory() as d:
            roots = [pathlib.Path(d) / side for side in ("rk", "up")]
            for root in roots:
                shard = root / "s00"
                shard.mkdir(parents=True)
                (shard / "ginkgo.log").write_text("EXIT=0\n")
                (shard / "host.txt").write_text("side=x\n")
                junit = shard / "junit_01.xml"
                for state in ("", "<skipped/>", "<failure/>", "<error/>"):
                    if state:
                        junit.write_text(f'<testsuite><testcase name="[It] case">{state}</testcase></testsuite>')
                    with self.assertRaises(ValueError):
                        require_pass.require_pass(selection, roots)
                junit.write_text('<testsuite><testcase name="[It] case"/></testsuite>')
            require_pass.require_pass(selection, roots)
            (roots[0] / "s00" / "ginkgo.log").write_text("EXIT=1\n")
            with self.assertRaises(ValueError):
                require_pass.require_pass(selection, roots)
            # A side that never took a fresh host does not count.
            (roots[0] / "s00" / "ginkgo.log").write_text("EXIT=0\n")
            (roots[1] / "s00" / "host.txt").unlink()
            with self.assertRaises(ValueError):
                require_pass.require_pass(selection, roots)

    def test_ordered_containers_stay_in_one_shard(self):
        d = plan.build_plan(plan.read_list(LIST), "default", 3)
        shards = {}
        for sh in d["shards"]:
            for n in sh["names"]:
                shards.setdefault(plan.shard_unit(n), set()).add(sh["id"])
        self.assertEqual({u: s for u, s in shards.items() if len(s) > 1}, {})
        lifecycle = [u for u in shards if u.startswith("[sig-node] Containers Lifecycle when ")]
        self.assertGreater(len(lifecycle), 15)
        counts = [sh["count"] for sh in d["shards"]]
        self.assertLessEqual(max(counts) - min(counts), 1)

    def test_host_variants(self):
        # An AppArmor host registers the "with AppArmor" specs, not the "without" ones: the host's
        # dry-run (host_registered) decides, and the other variant is recorded as excluded.
        rows = plan.read_list(LIST)
        registered = {plan.norm(n) for n, _ in rows if "without AppArmor" not in n}
        d = plan.build_plan(rows, "default", 3, registered=registered)
        self.assertEqual(d["selected"], 444)
        names = {x for sh in d["shards"] for x in sh["names"]}
        self.assertFalse(any("without AppArmor" in x for x in names))
        self.assertEqual(plan.excluded_summary(rows, registered)[plan.NOT_REGISTERED], 2)
        # The list has the names of the JUnit reports: no gap for an empty container text.
        self.assertFalse([n for n, _ in rows if "  " in n])
        spec = {"ContainerHierarchyTexts": ["[sig-node] x", "", ""], "LeafNodeText": "y"}
        self.assertEqual(classify.spec_name(spec), "[sig-node] x y")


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
            self.assertEqual(j["selected"], 446)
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
                  "tools/e2e-node/common.sh", "tools/e2e-node/node-conformance-v1.38.0.tsv",
                  "tools/e2e-extended/compare.py"):
            self.assertIn(f, wf)
            self.assertTrue(os.path.exists(os.path.join(REPO, f)), f)
        # The sha256 pin of the test tarball is the ledger's.
        with open(os.path.join(REPO, "conformance", "ledger.toml")) as f:
            pin = re.search(r"SHA256: ([0-9a-f]{64})", f.read()).group(1)
        self.assertIn(pin, wf)
        with open(os.path.join(HERE, "common.sh")) as f:
            self.assertIn(pin, f.read())
        # Every tier can be dispatched, and the isolated ones are treated as such.
        options, = re.findall(r"options: \[(default, .*)\]", wf)
        self.assertEqual(set(options.split(", ")),
                         {"default", "slow", "all", "serial", "phase2", *plan.ISOLATED})
        self.assertIn("serial|phase2) procs=1 ;;", wf)
        isolated, = re.findall(r"([a-z0-9|-]+)\) procs=1 isolated=true ;;", wf)
        self.assertEqual(set(isolated.split("|")), set(plan.ISOLATED))

    def test_every_schedule_picks_a_tier_and_compares_with_upstream(self):
        with open(WORKFLOW) as f:
            wf = f.read()
        crons = re.findall(r'- cron: "([^"]+)"', wf)
        tiers = dict(re.findall(r"github\.event\.schedule == '([^']+)' && '([\w-]+)'", wf))
        self.assertEqual(sorted(crons), sorted(tiers))
        self.assertEqual(sorted(tiers.values()), sorted({"all", "phase2", "serial", *plan.ISOLATED} - {"sriov"}))
        # `inputs` is empty in a scheduled run.
        self.assertIn("(github.event_name == 'schedule' || inputs.upstream || inputs.fail_on_gap ||", wf)
        self.assertIn("(github.event_name == 'schedule' || inputs.fail_on_gap) && '--fail-on-gap'", wf)
        self.assertNotIn("inputs.tier ==", wf)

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
        self.assertIn("/var/lib/rustkube/kubelet/pods", rk_sh)
        self.assertIn("/var/lib/rustkube-agent/kubelet/pods", rk_sh)
        self.assertIn('ln -s "$PODS_SRC" /var/lib/kubelet/pods', rk_sh)
        self.assertIn("kubernetes.io/kubelet-serving", rk_sh)
        self.assertIn("ensure_nfs_client", rk_sh)
        self.assertLess(rk_sh.index('read_focus "$FOCUS_FILE"'), rk_sh.index("ensure_nfs_client"))
        with open(os.path.join(HERE, "run-upstream.sh")) as f:
            up_sh = f.read()
        self.assertIn("ensure_nfs_client", up_sh)
        self.assertLess(up_sh.index('read_focus "$FOCUS_FILE"'), up_sh.index("ensure_nfs_client"))

        # Functional checks for ensure_nfs_client in common.sh:
        # 1. Only the serial tier focus triggers NFS client installation.
        rows = plan.read_list(LIST)
        common_sh = os.path.join(HERE, "common.sh")
        for tier, shards in (("default", 3), ("slow", 3), ("all", 5), ("phase2", 1)):
            for sh in plan.build_plan(rows, tier, shards)["shards"]:
                r = subprocess.run(
                    ["bash", "-c", f'set -euo pipefail; source "{common_sh}"; FOCUS="$1"; RK_E2E_MOUNT_NFS=/nonexistent ensure_nfs_client', "_", sh["focus"]],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0, f"tier {tier}/{sh['id']} should not trigger nfs install: {r.stderr}")

        serial_focus = plan.build_plan(rows, "serial", 1)["shards"][0]["focus"]
        with tempfile.TemporaryDirectory() as d:
            fake_bin = os.path.join(d, "bin")
            os.makedirs(fake_bin)
            log_file = os.path.join(d, "calls.log")
            fake_mount_nfs = os.path.join(d, "mount.nfs")
            with open(os.path.join(fake_bin, "apt-get"), "w") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    f'echo "apt-get $*" >> "{log_file}"\n'
                    'if [[ "$*" == *"install"*"nfs-common"* ]]; then\n'
                    f'  printf "#!/bin/sh\\nexit 0\\n" > "{fake_mount_nfs}"\n'
                    f'  chmod 0755 "{fake_mount_nfs}"\n'
                    "fi\n"
                )
            os.chmod(os.path.join(fake_bin, "apt-get"), 0o755)
            with open(os.path.join(fake_bin, "modprobe"), "w") as f:
                f.write(f'#!/usr/bin/env bash\necho "modprobe $*" >> "{log_file}"\n')
            os.chmod(os.path.join(fake_bin, "modprobe"), 0o755)

            # Missing mount.nfs -> installs nfs-common and loads nfs modules.
            r = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; PATH="{fake_bin}:$PATH"; source "{common_sh}"; FOCUS="$1"; RK_E2E_MOUNT_NFS="{fake_mount_nfs}" ensure_nfs_client', "_", serial_focus],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            with open(log_file) as f:
                calls = f.read().splitlines()
            self.assertTrue(any("apt-get" in c and "install" in c and "nfs-common" in c for c in calls), calls)
            self.assertTrue(any(c.startswith("modprobe -a nfs") for c in calls), calls)

            # Already executable mount.nfs -> skips apt-get, still probes modules.
            os.remove(log_file)
            r = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; PATH="{fake_bin}:$PATH"; source "{common_sh}"; FOCUS="$1"; RK_E2E_MOUNT_NFS="{fake_mount_nfs}" ensure_nfs_client', "_", serial_focus],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            with open(log_file) as f:
                calls = f.read().splitlines()
            self.assertFalse(any(c.startswith("apt-get") for c in calls), calls)
            self.assertTrue(any(c.startswith("modprobe -a nfs") for c in calls), calls)

            # Fail closed (exit 4) when mount.nfs is still absent after install.
            os.remove(fake_mount_nfs)
            r = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; PATH="{fake_bin}:$PATH"; source "{common_sh}"; FOCUS="$1"; RK_E2E_MOUNT_NFS="{d}/still-missing" ensure_nfs_client', "_", serial_focus],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 4, r.stderr + r.stdout)

        # Astra 6.3 L3: EXIT cleanup trap must be installed before creating any
        # /run/systemd/system/*.service unit file or invoking systemctl.
        trap_pos = rk_sh.index("trap cleanup EXIT")
        for needle in (
            '> "$RT_UNIT_FILE"',
            '> "$UNIT_FILE"',
            "systemctl daemon-reload",
            "systemctl start rustkube-agent-rt",
            "systemctl start kubelet-rustkube",
        ):
            pos = rk_sh.find(needle, trap_pos)
            self.assertNotEqual(pos, -1, f"missing {needle!r} after trap cleanup EXIT")
            # Ensure no unit write or start happens before the EXIT trap is armed.
            if needle.startswith("> ") or needle.startswith("systemctl start"):
                self.assertEqual(
                    rk_sh.find(needle),
                    pos,
                    f"{needle!r} must not appear before trap cleanup EXIT",
                )

        # Functional check in a disposable bash subshell: verify the exact
        # cleanup() body from run-rustkube.sh removes created unit files and
        # calls systemctl stop + daemon-reload when systemctl start fails under set -e.
        m = re.search(r"(cleanup\(\) \{\n.*?\n  \}\n  trap cleanup EXIT)", rk_sh, re.S)
        self.assertIsNotNone(m, "systemd cleanup() function not found")
        with tempfile.TemporaryDirectory() as d:
            fake_bin = os.path.join(d, "bin")
            os.makedirs(fake_bin)
            log_file = os.path.join(d, "systemctl.log")
            fake_sc = os.path.join(fake_bin, "systemctl")
            with open(fake_sc, "w") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    f'echo "$*" >> "{log_file}"\n'
                    'if [ "${1:-}" = "start" ]; then exit 1; fi\n'
                    "exit 0\n"
                )
            os.chmod(fake_sc, 0o755)
            unit_a = os.path.join(d, "rustkube-agent-rt.service")
            unit_b = os.path.join(d, "kubelet-rustkube.service")
            unit_c = os.path.join(d, "rustkube-cri.service")
            script = (
                "set -euo pipefail\n"
                f'PATH="{fake_bin}:$PATH"\n'
                'SRV=""\n'
                f'RT_UNIT_FILE="{unit_a}"\n'
                f'UNIT_FILE="{unit_b}"\n'
                f'CRI_UNIT_FILE="{unit_c}"\n'
                f"{m.group(1)}\n"
                'echo "[Unit]" > "$RT_UNIT_FILE"\n'
                'echo "[Unit]" > "$UNIT_FILE"\n'
                'echo "[Unit]" > "$CRI_UNIT_FILE"\n'
                "systemctl daemon-reload\n"
                "systemctl start rustkube-agent-rt\n"
            )
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, "failed start must abort under set -e")
            self.assertFalse(os.path.exists(unit_a), "RT_UNIT_FILE leaked after failure")
            self.assertFalse(os.path.exists(unit_b), "UNIT_FILE leaked after failure")
            self.assertFalse(os.path.exists(unit_c), "CRI_UNIT_FILE leaked after failure")
            with open(log_file) as f:
                calls = f.read().splitlines()
            self.assertIn("stop kubelet-rustkube", calls)
            self.assertIn("stop rustkube-agent-rt", calls)
            self.assertGreaterEqual(calls.count("daemon-reload"), 2)


class HostTest(unittest.TestCase):
    """common.sh claim_host: one run per host, on a host that can run the suite."""

    def host(self):
        root = pathlib.Path(tempfile.mkdtemp())
        (root / "sys/fs/cgroup").mkdir(parents=True)
        (root / "sys/fs/cgroup/cgroup.controllers").write_text("cpu memory\n")
        (root / "run/systemd/system").mkdir(parents=True)
        return root

    def claim(self, root, side, *binary, machine="x86_64"):
        r = subprocess.run(
            ["bash", "-c", 'set -euo pipefail; . "$1"; uname() { if [ "$1" = -m ]; then echo "$MACHINE"; '
             'else command uname "$@"; fi; }; shift; claim_host "$@"', "_", os.path.join(HERE, "common.sh"),
             side, str(root / "out" / side), *map(str, binary)],
            env={**os.environ, "RK_E2E_ROOT": str(root), "RK_E2E_RUNNER": "pool-a", "MACHINE": machine},
            capture_output=True, text=True, check=False)
        return r.returncode, r.stdout + r.stderr

    def test_a_host_runs_one_side_once(self):
        for first, second in (("rustkube", "upstream"), ("upstream", "rustkube"), ("upstream", "upstream")):
            root = self.host()
            code, log = self.claim(root, first)
            self.assertEqual(code, 0, log)
            facts = dict(x.split("=", 1) for x in (root / "out" / first / "host.txt").read_text().splitlines())
            self.assertEqual((facts["side"], facts["runner"], facts["arch"]), (first, "pool-a", "x86_64"))
            self.assertTrue(facts["kernel"])
            code, log = self.claim(root, second)
            self.assertEqual(code, 4, log)
            self.assertIn(f"already ran the suite ({first}", log)

    def test_state_of_another_node_is_refused(self):
        for left in ("var/lib/rustkube", "var/lib/rustkube-agent", "sys/fs/cgroup/kubepods", "sys/class/net/cni0",
                     "var/lib/kubelet/pods", "var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/a"):
            root = self.host()
            (root / left).mkdir(parents=True)
            code, log = self.claim(root, "upstream")
            self.assertEqual(code, 4, left)
            self.assertIn("fresh host", log)
            self.assertFalse((root / "var/lib/rk-node-e2e-host").exists())
        # What a GitHub-hosted runner has is fine: an empty kubelet root, containerd never used for CRI.
        root = self.host()
        (root / "var/lib/kubelet").mkdir(parents=True)
        (root / "var/lib/containerd/io.containerd.content.v1.content").mkdir(parents=True)
        self.assertEqual(self.claim(root, "upstream")[0], 0)

    def test_an_incompatible_host_is_refused(self):
        root = self.host()
        self.assertEqual(self.claim(root, "upstream", machine="aarch64")[0], 4)
        broken = root / "rustkube"
        broken.write_text("#!/bin/sh\necho \"version 'GLIBC_2.39' not found\" >&2\nexit 1\n")
        broken.chmod(0o755)
        code, log = self.claim(root, "rustkube", broken)
        self.assertEqual(code, 4)
        self.assertIn("GLIBC_2.39", log)
        broken.write_text("#!/bin/sh\necho rustkube 1\n")
        for gone in ("sys/fs/cgroup/cgroup.controllers", "run/systemd/system"):
            root2 = self.host()
            p = root2 / gone
            p.rename(root2 / "gone")
            self.assertEqual(self.claim(root2, "rustkube", broken)[0], 4, gone)
        # A refused host was not used up.
        code, log = self.claim(root, "rustkube", broken)
        self.assertEqual(code, 0, log)
        self.assertIn("binary=rustkube 1", (root / "out/rustkube/host.txt").read_text())

    def test_both_sides_claim_their_host_first(self):
        for script in ("run-rustkube.sh", "run-upstream.sh"):
            with open(os.path.join(HERE, script)) as f:
                sh = f.read()
            claim = sh.index("\nclaim_host ")
            for later in ("\nensure_nfs_client", "\nfetch_suite", "systemctl stop"):
                self.assertLess(claim, sh.index(later), f"{script} {later}")
        with open(WORKFLOW) as f:
            wf = f.read()
        self.assertIn("runs-on: ${{ needs.resolve.outputs.runner }}", wf)
        self.assertIn("runs-on: ${{ needs.resolve.outputs.upstream_runner }}", wf)
        self.assertNotIn("runner ubuntu-24.04,", wf)


class PrivacyTest(unittest.TestCase):
    def test_no_private_identifiers(self):
        spec = importlib.util.spec_from_file_location(
            "nightly_unit", os.path.join(REPO, "tools", "nightly-conformance", "test_unit.py"))
        nightly = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(nightly)
        self.assertEqual(nightly.privacy_findings([pathlib.Path(HERE)]), [])


if __name__ == "__main__":
    unittest.main()
