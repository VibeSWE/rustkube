#!/usr/bin/env python3
"""Unit tests for tools/e2e-extended (plan.py selection/sharding/regexes, compare.py buckets).

Run: python3 -m unittest tools/e2e-extended/test_unit.py
"""
import json
import os
import re
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import compare  # noqa: E402
import focused  # noqa: E402
import local_ssd  # noqa: E402
import plan  # noqa: E402

LIST = os.path.join(REPO, "tools", "e2e-disruptive", "upstream-e2e-v1.38.0-list-tests.txt")
WORKFLOW = os.path.join(REPO, ".github", "workflows", "e2e-extended.yml")


def matches(rx, name, description="Kubernetes e2e suite"):
    """Ginkgo matches --focus against '<suite description> <spec text>'."""
    return re.search(rx, f"{description} {name}") is not None


class ConntrackGuestTest(unittest.TestCase):
    def test_existing_images_and_symlinks_are_never_overwritten(self):
        import subprocess
        script = os.path.join(HERE, "conntrack-guest.sh")
        with tempfile.TemporaryDirectory() as tmp:
            source = os.path.join(tmp, "base")
            with open(source, "wb") as f:
                f.write(b"unchanged")
            for name in ("disk.qcow2", "kernel", "ramfs"):
                path = os.path.join(tmp, name)
                for target in (source, source + ".missing"):
                    os.symlink(target, path)
                    result = subprocess.run(["bash", script, source], cwd=tmp)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(os.readlink(path), target)
                    os.unlink(path)
            with open(source, "rb") as f:
                self.assertEqual(f.read(), b"unchanged")
            self.assertEqual(os.listdir(tmp), ["base"])


class LocalSsdTest(unittest.TestCase):
    def test_binds_only_unique_mounted_filesystems(self):
        def disk(i, node):
            fs = f"12345678-1234-1234-1234-{i:012d}"
            return dict(uuid=fs, type="disk", serial=f"rk-local-{i}", rota=False,
                        fstype="ext4", mountpoints=[f"/mnt/rk-local/{node}/{fs}"])
        a, b = disk(1, "rkA"), disk(2, "rkB")
        result = local_ssd.bindings(["rkB", "rkA"], [a, b])
        self.assertEqual(result["rkA"], "Bind=" + a["mountpoints"][0] +
                         ":/mnt/disks/by-uuid/google-local-ssds-scsi-fs/" + a["uuid"])
        for changes in (dict(rota=True), dict(mountpoints=["/"]), dict(uuid=""),
                        dict(serial="rk-local-1"), dict(type="part"), dict(fstype="swap"),
                        dict(uuid=a["uuid"], mountpoints=["/mnt/rk-local/rkB/" + a["uuid"]])):
            with self.assertRaises(ValueError):
                local_ssd.bindings(["rkA", "rkB"], [a, {**b, **changes}])
        with self.assertRaises(ValueError):
            local_ssd.bindings(["rkA", "rkA"], [a])


class ClassifyTest(unittest.TestCase):
    def test_tiers(self):
        c = plan.classify
        self.assertEqual(c("[sig-network] DNS should resolve a thing"), "default")
        self.assertEqual(c("[sig-apps] Deployment rolls over [Serial]"), "default")
        self.assertEqual(c("[sig-storage] Volume io works [Slow]"), "slow")
        self.assertEqual(c("[sig-network] NetworkPolicy allows x [Feature:NetworkPolicy]"), "default")
        self.assertEqual(c("[sig-node] gate x [FeatureGate:Foo] [Beta]"), "default")

    def test_exclusions(self):
        r = plan.exclusion_reason
        self.assertEqual(r("[sig-apps] Deployment works [Conformance]"), "Conformance")
        self.assertEqual(r("[sig-node] reboot it [Disruptive]"), "Disruptive")
        self.assertEqual(r("[sig-node] x [Flaky]"), "Flaky")
        self.assertEqual(r("[sig-node] x [FeatureGate:Foo] [Alpha]"), "Alpha")
        self.assertEqual(r("[sig-node] x [FeatureGate:Foo] [Beta] [Feature:OffByDefault]"), "OffByDefault")
        self.assertEqual(r("[sig-storage] x [Driver: gcepd] [Provider:gce]"), "Provider")
        self.assertEqual(r("[sig-windows] x"), "Windows")
        self.assertEqual(r("[sig-node] x [Feature:SELinux]"), "Feature:SELinux")
        # an allowed feature does not rescue an always-excluded tag
        self.assertEqual(r("[sig-network] x [Feature:NetworkPolicy] [Disruptive]"), "Disruptive")
        self.assertIsNone(r("[sig-network] x [Feature:NetworkPolicy]"))


class RegexTest(unittest.TestCase):
    def test_exact_match_only(self):
        names = ["[sig-x] a.b (c) [Serial]", "[sig-x] plain"]
        rx = plan.focus_regex(names)
        for n in names:
            self.assertTrue(matches(rx, n), n)
        self.assertFalse(matches(rx, "[sig-x] plain and longer"))
        self.assertFalse(matches(rx, "[sig-x] axb (c) [Serial]"))   # '.' is literal
        self.assertFalse(matches(rx, "[sig-y] prefix [sig-x] plainer"))
        self.assertTrue(matches(rx, "[sig-x] plain", description=""))

    def test_escape_is_go_compatible(self):
        # Go RE2 rejects escaped non-punctuation (e.g. '\ '): only metacharacters get a backslash.
        esc = plan.go_escape("a b-c/d:e,f'g\"h[i]$")
        self.assertNotIn("\\ ", esc)
        self.assertNotIn("\\-", esc)
        self.assertEqual(esc, "a b-c/d:e,f'g\"h\\[i\\]\\$")


class PlanTest(unittest.TestCase):
    def test_dualstack_venue_requires_both_families_on_each_node(self):
        import runpy
        check = runpy.run_path(os.path.join(HERE, "check-dualstack.py"))["check_nodes"]
        nodes = [{"metadata": {"name": f"node-{n}"},
                  "status": {"addresses": [{"type": "InternalIP", "address": ip}
                                           for ip in (f"192.0.2.{n}", f"fd77:1::{n}")]},
                  "spec": {"podCIDRs": [f"10.247.{n}.0/24", f"fd77:2:0:{n}::/64"]}} for n in (1, 2)]
        check(nodes)
        nodes[1]["status"]["addresses"].pop()
        with self.assertRaises(ValueError):
            check(nodes)

    def test_network_specs_have_a_matching_venue(self):
        for name in self.names:
            if "sig-network" not in plan.tags(name) or plan._base_exclusion(plan.tags(name)):
                continue
            tiers = [t for t in ("all", "features", "dualstack", "ipv6-egress") if plan.in_tier(name, t)]
            self.assertEqual(len(tiers), 1, name)
            if "[Feature:Networking-IPv6]" in name:
                self.assertEqual(tiers, ["ipv6-egress"])

    def test_dualstack_exact_pinned_set(self):
        names = plan.read_list(LIST)
        expected = {n for n in names if "[Feature:IPv6DualStack]" in n}
        self.assertEqual(len(expected), 23)
        self.assertEqual({n for n in names if plan.in_tier(n, "dualstack")}, expected)
        for name in expected:
            self.assertFalse(plan.in_tier(name, "all"))
            for tag in ("[Provider:gce]", "[sig-windows]", "[Feature:Unknown]"):
                self.assertFalse(plan.in_tier(name + tag, "dualstack"))

    @classmethod
    def setUpClass(cls):
        cls.names = plan.read_list(LIST)

    def test_source_list(self):
        self.assertEqual(len(self.names), 3303)

    def test_tiers_disjoint_and_all_is_union(self):
        d = {n for n in self.names if plan.in_tier(n, "default")}
        s = {n for n in self.names if plan.in_tier(n, "slow")}
        f = {n for n in self.names if plan.in_tier(n, "features")}
        a = {n for n in self.names if plan.in_tier(n, "all")}
        self.assertFalse(d & s)
        self.assertFalse(f & a)
        self.assertEqual(a, d | s)
        self.assertGreater(len(d), 1070)
        self.assertGreater(len(f), 125)
        for feat in ("InPlacePodVerticalScaling", "VolumeAttributesClass",
                     "UserNamespacesSupport",
                     "EnvFiles", "SCTPConnectivity", "StorageCapacityScoring",
                     "LocalhostNodePorts", "VolumeSnapshotDataSource", "VolumeGroupSnapshotDataSource"):
            self.assertTrue(any(f"[Feature:{feat}]" in n for n in a), f"missing graduated Feature:{feat}")
        self.assertFalse(any("[Conformance]" in n or "[Disruptive]" in n for n in (a | f)))
        self.assertFalse(any("[Alpha]" in n or "[Feature:OffByDefault]" in n or "[Feature:SELinux]" in n for n in f))
        for feat in plan.FEATURE_PROBES:
            self.assertTrue(any(f"[Feature:{feat}]" in n for n in f), f"missing probe Feature:{feat}")

    def test_linux_node_log_queries_include_ssh_probes(self):
        probes = [n for n in self.names if "[Feature:NodeLogQuery]" in n]
        selected = [n for n in probes if plan.in_features_tier(n)]
        self.assertEqual(len(selected), 6)
        self.assertFalse(any("Microsoft-Windows" in n for n in selected))
        ssh = [n for n in selected if "[Provider:" in n]
        self.assertEqual(len(ssh), 2)
        self.assertTrue(any("last three lines" in n for n in ssh))
        self.assertTrue(any("pattern container" in n for n in ssh))
        for n in ssh:
            self.assertFalse(plan.in_features_tier(n.replace("gce,aws,local,azure", "gce")))
            self.assertFalse(plan.in_features_tier(n + " [Alpha]"))
            self.assertFalse(plan.in_disruptive_tier(n))

    def test_every_linux_feature_runs_or_says_what_it_lacks(self):
        outside = [n for n in self.names if plan._base_exclusion(plan.tags(n)) is None
                   and not any(plan.in_tier(n, t) for t in plan.TIERS)]
        selinux = [n for n in outside if "[Feature:SELinux]" in n]
        self.assertEqual(len(selinux), 41)
        rest = [t[len("Feature:"):] for n in outside if n not in selinux for t in plan.tags(n) if t.startswith("Feature:")]
        self.assertEqual(len(rest), len(outside) - 41)
        self.assertEqual(len(rest), 9)
        self.assertEqual(set(rest), set(plan.FEATURE_DEFERRED))
        self.assertFalse(set(plan.FEATURE_DEFERRED) & (plan.FEATURE_ALLOW | plan.FEATURE_PROBES))
        self.assertTrue(all(plan.FEATURE_DEFERRED.values()))

    def test_uncovered_linux_features_are_probed(self):
        f = [n for n in self.names if plan.in_tier(n, "features")]
        for feat, count in {"Example": 3, "HostAccess": 1, "RuntimeHandler": 2, "ComprehensiveNamespaceDraining": 1,
                            "SchedulerAsyncPreemption": 1, "KubeletInUserNamespace": 1, "PodGarbageCollector": 1,
                            "ExperimentalResourceUsageTracking": 1}.items():
            self.assertEqual(sum(f"[Feature:{feat}]" in n for n in f), count, feat)

    def test_pod_gc_spec_has_a_cluster_of_its_own(self):
        gc = next(n for n in self.names if "[Feature:PodGarbageCollector]" in n)
        self.assertTrue(plan.ALONE_FEATURES <= plan.FEATURE_PROBES)
        for shards in (1, 6, 10):
            p = plan.build_plan(self.names, "features", shards)
            self.assertEqual([s["names"] for s in p["shards"] if gc in s["names"]], [[gc]])
            self.assertEqual(len(p["shards"]), shards + 1)
            self.assertEqual(len({s["id"] for s in p["shards"]}), shards + 1)
            got = sorted(n for s in p["shards"] for n in s["names"])
            self.assertEqual(got, sorted(n for n in self.names if plan.in_tier(n, "features")))
        only = plan.build_plan(self.names, "features", 1, only="PodGarbageCollector")
        self.assertEqual([s["names"] for s in only["shards"]], [[gc]])
        self.assertEqual(len(plan.build_plan(self.names, "default", 6)["shards"]), 6)

    def test_linux_feature_rechecks_stay_visible(self):
        features = [name for name in self.names if plan.in_tier(name, "features")]
        self.assertEqual(sum("with v1beta2 API" in n for n in features), 2)
        self.assertEqual(sum("Feature:NodeLogQuery" in n and "Windows" not in n for n in features), 6)
        for part in ("change the type and ports of a UDP service", "load balancer cleanup finalizer",
                     "only allow access from service loadbalancer source ranges"):
            self.assertEqual(sum(part in n for n in features), 1)
        default = [name for name in self.names if plan.in_tier(name, "all")]
        self.assertEqual(sum("SelfSubjectReview testing SSR in different API groups" in n for n in default), 3)
        self.assertTrue(any("TCP CLOSE_WAIT timeout" in n for n in default))

    def test_zones_tier(self):
        z = {n for n in self.names if plan.in_tier(n, "zones")}
        self.assertLess(z, {n for n in self.names if plan.in_tier(n, "all")})
        self.assertTrue(200 < len(z) < 400, len(z))
        for part in ("Traffic Distribution should", "Topology Hints should", "Multi-AZ Clusters should",
                     "PodTopologySpread", "on different node"):
            self.assertTrue(any(part in n for n in z), part)
        self.assertFalse(any("[sig-node]" in n for n in z))
        spread = {n for n in self.names if "volumes spread across nodes" in n}
        self.assertEqual(len(spread), 2)
        self.assertTrue(spread <= z)
        self.assertTrue(all(plan.in_tier(n, "slow") for n in spread))

    def test_disruptive_tier(self):
        d = {n for n in self.names if plan.in_tier(n, "disruptive")}
        self.assertTrue(60 < len(d) < 110, len(d))
        self.assertFalse(d & {n for n in self.names if plan.in_tier(n, "all")})
        self.assertTrue(all("[Disruptive]" in n or "[Provider:gce,aws,local,azure]" in n for n in d))
        for part in ("Kubelet should not restart containers across restart", "SSH to all nodes", "after restarting apiserver",
                     "is force deleted while the kubelet is down", "Host cleanup after disrupting NFS"):
            self.assertTrue(any(part in n for n in d), part)
        self.assertFalse(any("iscsi" in n or "[Alpha]" in n or "[Provider:gce,aws]" in n for n in d))

    def test_iscsi_tier(self):
        i = {n for n in self.names if plan.in_tier(n, "iscsi")}
        self.assertTrue(50 < len(i) < 80, len(i))
        self.assertTrue(all("[Driver: iscsi]" in n and "[Disruptive]" not in n for n in i))
        self.assertTrue(any("[Slow]" in n for n in i) and any("VolumeSourceXFS" in n for n in i))
        for tier in ("all", "features", "zones", "disruptive"):
            self.assertFalse([n for n in self.names if plan.in_tier(n, tier) and "iscsi" in n], tier)

    def test_shards_partition_and_balance(self):
        p = plan.build_plan(self.names, "default", 6)
        got = [n for s in p["shards"] for n in s["names"]]
        self.assertEqual(len(got), len(set(got)))
        self.assertEqual(set(got), {n for n in self.names if plan.in_tier(n, "default")})
        sizes = [s["count"] for s in p["shards"]]
        self.assertLessEqual(max(sizes) - min(sizes), 1)
        serial = [s["serial"] for s in p["shards"]]
        self.assertLessEqual(max(serial) - min(serial), 1)
        for s in p["shards"]:
            self.assertLessEqual(len(s["focus"].encode()), plan.MAX_FOCUS_BYTES)
            for n in s["names"]:
                self.assertTrue(matches(s["focus"], n))

    def test_focus_selects_nothing_outside_its_shard(self):
        p = plan.build_plan(self.names, "default", 3)
        rx = re.compile(p["shards"][0]["focus"])
        mine = set(p["shards"][0]["names"])
        stray = [n for n in self.names if n not in mine and rx.search("Kubernetes e2e suite " + n)]
        self.assertEqual(stray, [])

    def test_by_design_needs_the_exact_check(self):
        sub = next(n for n in self.names if "subPath should unmount if pod is force deleted while kubelet is down" in n)
        nfs = next(n for n in self.names if "deleting the (active) client pod" in n)
        blk = next(n for n in self.names if "(block volmode)] disruptive" in n and "force deleted" in n)
        for rx, _, _ in compare.BY_DESIGN:
            self.assertTrue(any(rx.search(n) and plan.in_tier(n, "disruptive") for n in self.names), rx.pattern)
        at = "[FAILED] Expected grep exit code of 0, got 1\nIn [It] at: k8s.io/kubernetes/test/e2e/storage/utils/utils.go:%d @ 12/25/26"
        stuck = "[FAILED] Expected an error to have occurred.  Got:\n    nil\nIn [It] at: k8s.io/kubernetes/test/e2e/node/kubelet.go:%d @ x"
        for name, msg, want in ((sub, at % 149, True), (sub, at % 192, False), (blk, at % 263, True), (blk, at % 149, False),
                                (nfs, stuck % 424, True), (nfs, stuck % 434, False)):
            with tempfile.TemporaryDirectory() as d:
                case = ET.Element("testcase", name="[It] " + name, status="failed")
                ET.SubElement(case, "failure", message=msg)
                suite = ET.Element("testsuites")
                suite.append(case)
                os.mkdir(os.path.join(d, "s00"))
                ET.ElementTree(suite).write(os.path.join(d, "s00", "junit_01.xml"))
                owners = {name: "s00"}
                why = compare.by_design(d, owners)
                self.assertEqual(name in why, want, msg)
                rows, counts, _ = compare.compare([name], {name: "fail"}, {name: "pass"}, None, why)
                self.assertEqual(rows[0][3], "by-design" if want else "gap")
                text = compare.render(rows, counts, [], {}, True, False, (), why)
                self.assertEqual("### Deliberate differences (1;" in text, want)

    def test_known_storage_failure_cannot_mask_another_failure(self):
        name = next(n for n in self.names if "subPath should remount stale subpath bind mount" in n)
        owners = {name: "s00"}
        known = ("failure", "subPath bind-mount target must exist")
        for other in [("failure", "mount timed out"), ("error", "interrupted")]:
            for attempts in [(known, other), (other, known)]:
                with tempfile.TemporaryDirectory() as d:
                    for i, (kind, message) in enumerate(attempts):
                        directory = os.path.join(d, "s00", str(i))
                        os.makedirs(directory)
                        case = ET.Element("testcase", name="[It] " + name, status="failed")
                        ET.SubElement(case, kind, message=message)
                        ET.ElementTree(case).write(os.path.join(directory, "junit_01.xml"))
                    states, _ = compare.load_side(d, owners)
                    _, counts, _ = compare.compare([name], states, {name: "pass"},
                                                   deliberate=compare.by_design(d, owners))
                    self.assertEqual(counts, {"gap": 1})

    def test_only_picks_matching_specs_of_the_tier(self):
        p = plan.build_plan(self.names, "default", 1, only=r"AppArmor load")
        got = p["shards"][0]["names"]
        self.assertTrue(got and all("AppArmor load" in n for n in got))
        for bad in ("no such spec", "("):
            with self.assertRaises(ValueError):
                plan.build_plan(self.names, "default", 1, only=bad)

    def test_limit_and_guards(self):
        p = plan.build_plan(self.names, "default", 2, limit=12)
        self.assertEqual(p["selected"], 12)
        self.assertEqual(sum(s["count"] for s in p["shards"]), 12)
        with self.assertRaises(ValueError):
            plan.build_plan(self.names, "all", 1)          # one shard of everything: regex too big
        with self.assertRaises(ValueError):
            plan.build_plan(self.names, "nope", 2)

    def test_cli_writes_plan(self):
        with tempfile.TemporaryDirectory() as d:
            rc = plan.main(["--list", LIST, "--tier", "slow", "--shards", "3", "--out", d,
                            "--matrix-out", os.path.join(d, "m.json")])
            self.assertEqual(rc, 0)
            with open(os.path.join(d, "m.json")) as f:
                self.assertEqual(json.load(f), ["s00", "s01", "s02"])
            with open(os.path.join(d, "plan.json")) as f:
                pj = json.load(f)
            self.assertNotIn("focus", pj["shards"][0])
            self.assertTrue(os.path.getsize(os.path.join(d, "s02.focus")) > 0)


def junit(path, cases):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    body = []
    for name, st in cases:
        inner = {"pass": "", "fail": "<failure message='x'/>",
                 "skip": "<skipped message='skipped - Requires&#10;3&#9;zones'/>"}[st]
        body.append(f'<testcase name="[It] {name}" status="{ {"pass": "passed", "fail": "failed", "skip": "skipped"}[st] }">{inner}</testcase>')
    with open(path, "w") as f:
        f.write('<testsuites><testsuite name="e2e">'
                '<testcase name="[SynchronizedBeforeSuite]" status="passed"></testcase>'
                + "".join(body) + "</testsuite></testsuites>")


class CompareTest(unittest.TestCase):
    def test_storage_coverage_keeps_both_in_tree_sides(self):
        spec = "[sig-storage] In-tree Volumes [Driver: iscsi] case"
        with tempfile.TemporaryDirectory() as d:
            rows, _, _ = compare.compare([spec], {spec: "skip"}, {})
            compare.write_storage_coverage(d, rows, {spec: "Requires 3 zones"}, {})
            with open(os.path.join(d, "storage-coverage.tsv")) as report:
                _, rk, up = report.read().splitlines()
            self.assertIn("rustkube\tiscsi\tskip\tmulti-zone topology\tRequires 3 zones", rk)
            self.assertIn("upstream\tiscsi\tmissing\t\tno matching JUnit result", up)
            self.assertEqual(compare.prerequisite(spec, "skipping test until flakiness is resolved"),
                             "upstream-disabled")


    def test_skip_parity_requires_evidence_and_never_counts_a_pass(self):
        name = "[sig-network] example"
        cases = [(name, "skip")]
        for up, expected in [(cases, 0), ([], 1), ([(name, "pass")], 1)]:
            rc, counts, _ = self.run_one([name], cases, up, "--fail-on-unmatched-skip")
            self.assertEqual((rc, counts["unmatched_skips"]), (expected, expected))
            self.assertNotIn("both-pass", counts["buckets"])
        self.assertFalse(compare.shared_skip(name, "", ""))
        self.assertFalse(compare.shared_skip(name, "unspecified", "unspecified"))
        self.assertFalse(compare.shared_skip(name, "requires zones", "requires CSI"))
        prefix = "expected SelfSubjectReview API group/version, got []v1.APIGroup{"
        auth = "[sig-auth] SelfSubjectReview testing SSR in different API groups authentication/v1beta1"
        self.assertTrue(compare.shared_skip(auth, prefix + "a}", prefix + "b}"))
        self.assertFalse(compare.shared_skip(name, prefix + "a}", prefix + "b}"))
        self.assertEqual(self.run_one([name], cases, cases, "--fail-on-incomplete")[0], 1)

    def test_buckets(self):
        b = compare.bucket
        self.assertEqual(b("fail", "pass"), "gap")
        self.assertEqual(b("skip", "pass"), "gap-skip")
        self.assertEqual(b("missing", "pass"), "gap-missing")
        self.assertEqual(b("pass", "pass"), "both-pass")
        self.assertEqual(b("fail", "fail"), "both-fail")
        self.assertEqual(b("pass", "fail"), "rk-only-pass")
        self.assertEqual(b("fail", "skip"), "rk-fail-up-skip")
        self.assertEqual(b("pass", "missing"), "up-missing")

    def test_end_to_end(self):
        names = ["[sig-a] one", "[sig-a] two", "[sig-b] three", "[sig-b] four", "[sig-b] five"]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "plan.json"), "w") as f:
                json.dump({"tier": "default", "limit": 0,
                           "shards": [{"id": "s00", "names": names[:3]}, {"id": "s01", "names": names[3:]}]}, f)
            junit(os.path.join(d, "rk", "s00", "full", "junit_01.xml"),
                  [(names[0], "pass"), (names[1], "fail"), (names[2], "skip"), ("[sig-z] not planned", "fail")])
            # s01 died on RustKube: no JUnit -> missing
            junit(os.path.join(d, "up", "s00", "junit_01.xml"), [(names[0], "pass"), (names[1], "pass"), (names[2], "pass")])
            junit(os.path.join(d, "up", "s01", "junit_01.xml"), [(names[3], "pass"), (names[4], "fail")])
            with open(os.path.join(d, "base.txt"), "w") as f:
                f.write("# old passes\n[sig-a] one\n[sig-a] two\n")
            out = os.path.join(d, "out")
            rc = compare.main(["--plan", os.path.join(d, "plan.json"), "--rk", os.path.join(d, "rk"),
                               "--up", os.path.join(d, "up"), "--baseline", os.path.join(d, "base.txt"),
                               "--fail-on-regression", "--out", out])
            self.assertEqual(rc, 1)
            with open(os.path.join(out, "counts.json")) as f:
                c = json.load(f)
            self.assertEqual(c["buckets"], {"both-pass": 1, "gap": 1, "gap-skip": 1, "gap-missing": 1, "other": 1})
            self.assertEqual(c["regressions"], 1)
            with open(os.path.join(out, "skip-reasons.tsv")) as f:
                self.assertEqual(f.read().splitlines()[1:], ["gap-skip\trustkube\tRequires 3 zones\t[sig-b] three"])
            with open(os.path.join(out, "summary.txt")) as f:
                s = f.read()
            self.assertIn("[sig-a] two", s)
            self.assertIn("Regressions vs baseline: **1**", s)
            with open(os.path.join(out, "rk-pass.txt")) as f:
                self.assertEqual([x for x in f.read().splitlines() if not x.startswith("#")], ["[sig-a] one"])

    def test_component_constraint_suffix_is_not_part_of_the_name(self):
        n = "[sig-node] [DRA] x [KubeletMinVersion:1.34] [FeatureGate:DynamicResourceAllocation]"
        self.assertEqual(compare.spec_name(f"[It] {n} [kubelet: [>=1.34]]"), n)
        self.assertEqual(compare.spec_name(f"[It] {n} [etcd: [>=3.5, <4]] [kubelet: [>=1.34]]"), n)
        self.assertEqual(compare.spec_name(f"[It] {n}"), n)
        self.assertIsNone(compare.spec_name("[SynchronizedBeforeSuite]"))

    def test_no_listed_name_looks_like_a_constraint_suffix(self):
        # Stripping must never shorten a real spec name.
        for n in plan.read_list(LIST):
            self.assertEqual(compare.spec_name("[It] " + n), n)

    def run_one(self, planned, rk, up, *flags):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "plan.json"), "w") as f:
                json.dump({"tier": "features", "shards": [{"id": "s00", "names": planned}]}, f)
            junit(os.path.join(d, "rk", "s00", "junit_01.xml"), rk)
            junit(os.path.join(d, "up", "s00", "junit_01.xml"), up)
            out = os.path.join(d, "out")
            rc = compare.main(["--plan", os.path.join(d, "plan.json"), "--rk", os.path.join(d, "rk"),
                               "--up", os.path.join(d, "up"), "--out", out, *flags])
            with open(os.path.join(out, "counts.json")) as f:
                counts = json.load(f)
            with open(os.path.join(out, "summary.txt")) as f:
                return rc, counts, f.read()

    def test_gap_behind_a_constraint_suffix_is_counted(self):
        n, ran = "[sig-node] [DRA] x [KubeletMinVersion:1.34]", "[sig-node] [DRA] x [KubeletMinVersion:1.34] [kubelet: [>=1.34]]"
        rc, c, _ = self.run_one([n], [(ran.replace(">", "&gt;"), "fail")], [(ran.replace(">", "&gt;"), "pass")])
        self.assertEqual((rc, c["buckets"], c["unmatched"]), (0, {"gap": 1}, 0))

    def test_retry_cannot_erase_a_failure(self):
        n = "[sig-node] transient"
        with tempfile.TemporaryDirectory() as retry:
            junit(os.path.join(retry, "junit_01.xml"), [(n, "pass")])
            for status in ("skip", "fail", "pass", "missing"):
                cases = [] if status == "missing" else [(n, status)]
                rc, counts, _ = self.run_one([n], cases, [(n, "pass")],
                                              "--retry", retry, "--fail-on-incomplete")
                self.assertEqual(rc, int(status != "pass"))
                self.assertEqual(counts["buckets"].get("both-pass", 0), int(status == "pass"))

    def test_fail_on_gap(self):
        x, y = "[sig-a] x", "[sig-a] y"
        for rk, up, want in (
            ([(x, "pass")], [(x, "pass")], 0),
            ([], [], 1),
            ([], [(x, "skip")], 1),
            ([], [(x, "fail")], 1),
            ([(x, "skip")], [(x, "skip")], 0),
            ([(x, "fail")], [(x, "fail")], 0),  # the venue, not RustKube
            ([(x, "fail")], [(x, "pass")], 1),
            ([(x, "skip")], [(x, "pass")], 1),
            ([(y, "pass")], [(x, "pass"), (y, "pass")], 1),  # no RustKube result
            ([(x, "pass")], [(y, "pass")], 1),  # nothing to compare with
        ):
            with self.subTest(rk=rk, up=up):
                planned = sorted({n for n, _ in rk + up})
                self.assertEqual(self.run_one(planned, rk, up, "--fail-on-gap")[0], want)
                self.assertEqual(self.run_one(planned, rk, up)[0], 0)

    def test_unmatched_names_fail_the_report(self):
        rc, c, s = self.run_one(["[sig-a] x"], [("[sig-a] x renamed", "fail"), ("[sig-a] other", "skip")],
                                [("[sig-a] x renamed", "pass")])
        self.assertEqual((rc, c["buckets"], c["unmatched"]), (1, {"up-missing": 1}, 1))
        self.assertIn("**1 specs ran under a name that is not in the plan", s)
        self.assertIn("- [sig-a] x renamed", s)

    def test_a_dead_shard_is_missing_not_skipped(self):
        # Every shard lists the specs of the others as skipped. s00 died upstream: only s01 has a JUnit.
        a, b, c = "[sig-a] a", "[sig-a] b", "[sig-b] c"
        plan_ = {"shards": [{"id": "s00", "names": [a]}, {"id": "s01", "names": [b, c]}]}
        with tempfile.TemporaryDirectory() as d:
            junit(os.path.join(d, "s01", "full", "junit_01.xml"), [(a, "skip"), (b, "skip"), (c, "pass")])
            up, reasons = compare.load_side(d, compare.shard_owners(plan_))
            self.assertEqual(reasons, {b: "Requires 3 zones"})
            self.assertEqual(up, {b: "skip", c: "pass"})
            rows, _, _ = compare.compare([a, b, c], {a: "fail", b: "skip", c: "pass"}, up)
            self.assertEqual([r[3] for r in rows], ["up-missing", "both-skip", "both-pass"])

    def test_skip_reason_removed_when_a_spec_runs(self):
        name = "[sig-a] retry"
        with tempfile.TemporaryDirectory() as d:
            junit(os.path.join(d, "s00", "junit_01.xml"), [(name, "skip"), (name, "pass"), (name, "skip")])
            self.assertEqual(compare.load_side(d, {name: "s00"}), ({name: "pass"}, {}))

    def test_failure_without_an_upstream_result_is_listed(self):
        _, c, s = self.run_one(["[sig-a] x", "[sig-a] y"], [("[sig-a] x", "fail"), ("[sig-a] y", "pass")], [("[sig-a] y", "pass")])
        self.assertEqual(c["buckets"], {"up-missing": 1, "both-pass": 1})
        self.assertIn("RustKube failures without an upstream result (1;", s)

    def test_without_upstream(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "plan.json"), "w") as f:
                json.dump({"tier": "slow", "shards": [{"id": "s00", "names": ["[sig-a] x"]}]}, f)
            junit(os.path.join(d, "rk", "s00", "junit_01.xml"), [("[sig-a] x", "fail")])
            out = os.path.join(d, "out")
            self.assertEqual(compare.main(["--plan", os.path.join(d, "plan.json"), "--rk", os.path.join(d, "rk"),
                                           "--out", out]), 0)
            with open(os.path.join(out, "summary.txt")) as f:
                s = f.read()
            self.assertIn("Upstream baseline: not run", s)
            self.assertIn("[sig-a] x", s)


class PinsTest(unittest.TestCase):
    def test_kind_script_uses_the_nightly_pins(self):
        with open(os.path.join(REPO, "tools", "nightly-conformance", "setup-node.sh")) as f:
            node = f.read()
        with open(os.path.join(HERE, "run-upstream-kind.sh")) as f:
            kind = f.read()
        kt = re.search(r"kubernetes-test-linux-amd64\.tar\.gz ([0-9a-f]{64})", node).group(1)
        kubectl = re.search(r"bin/linux/amd64/kubectl ([0-9a-f]{64})", node).group(1)
        self.assertIn(f"KT_SHA256={kt}", kind)
        self.assertIn(f"KUBECTL_SHA256={kubectl}", kind)

    def test_both_two_node_paths_pass_num_nodes_2(self):
        # F-178: with --num-nodes unset, upstream sets NumNodes only in ginkgo proc 1, so on procs 2..N
        # node-count-gated specs skip ("Requires at least 2 nodes (not -1)"). Both the RustKube harness and
        # the kind reference have two nodes by default and must pass the same e2e.test flags.
        with open(os.path.join(REPO, "tools", "nightly-conformance", "nightly-2n.sh")) as f:
            rk = f.read()
        with open(os.path.join(HERE, "run-upstream-kind.sh")) as f:
            kind = f.read()
        flags = "--allowed-not-ready-nodes=0 --num-nodes="
        self.assertEqual(rk.count(flags + '2 "${X[@]}"'), 1)  # before the opt-in extras, so they can override
        self.assertEqual(kind.count(flags + '"$NODES" ${E2E_EXTRA[@]+"${E2E_EXTRA[@]}"} )'), 1)  # same order
        self.assertIn("NODES=2;", kind)
        self.assertIn('meta E2E_NUM_NODES "${#NODES[@]}"', rk)
        # more workers: the real count goes first among the extras, so RK_2N_E2E_EXTRA_ARGS still wins
        self.assertIn('nn="--num-nodes=${#NODES[@]} "', rk)
        self.assertIn('"$nn${RK_2N_E2E_EXTRA_ARGS:-}"', rk)

    def test_kind_script_refuses_an_empty_focus(self):
        # An empty ginkgo --focus selects all 3,206 specs (the first smoke run did exactly that).
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            empty = os.path.join(d, "s00.focus")
            open(empty, "w").close()
            r = subprocess.run(["bash", os.path.join(HERE, "run-upstream-kind.sh"), "--focus-file", empty,
                                "--out", os.path.join(d, "out")], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        with open(os.path.join(HERE, "run-upstream-kind.sh")) as f:
            body = f.read()
        # the focus is read once, before the run cds into --out (a relative path would read nothing)
        self.assertEqual(body.count('$(cat "$FOCUS_FILE")'), 1)
        self.assertLess(body.index('FOCUS=$(cat "$FOCUS_FILE")'), body.index('cd "$OUT"'))

    def test_both_sides_install_the_snapshot_add_on(self):
        with open(WORKFLOW) as f:
            wf = f.read()
        # RustKube serves metrics.k8s.io itself, so only kind gets metrics-server.
        for var, more in (("RK_2N_SETUP_CMD", ""), ("SETUP", r" && bash tools/e2e-extended/install-metrics-server\.sh")):
            self.assertRegex(wf, rf"\b{var}: \$\{{\{{ [^\n]* \|\| 'bash tools/e2e-extended/install-snapshots\.sh{more}' \}}\}}")
        self.assertIn('--setup-cmd "$SETUP"', wf)
        with open(os.path.join(HERE, "install-snapshots.sh")) as f:
            body = f.read()
        self.assertEqual(len(re.findall(r"^(?:CRDS=\"|CONTROLLER=\")?[\w./-]+\.yaml:[0-9a-f]{64}\"?$", body, re.M)), 8)
        self.assertIn("kubernetes/kubernetes/v1.38.0/", body)

    def test_both_sides_have_the_same_loop_devices(self):
        with open(WORKFLOW) as f:
            n = int(re.search(r'RK_NSPAWN_LOOP: "(\d+)"', f.read()).group(1))
        with open(os.path.join(HERE, "run-upstream-kind.sh")) as f:
            body = f.read()
        self.assertIn(f"for i in $(seq 0 {n - 1}); do", body)
        # A container gets the device nodes that exist when it starts.
        self.assertLess(body.index("mknod"), body.index("kind create cluster"))

    def test_downloads_outlast_a_short_outage(self):
        # curl waits 1, 2, 4, ... seconds between tries: 3 tries gave up on a 503 after 7 s and lost a whole shard,
        # 8 tries last about 4 minutes.
        for name in [WORKFLOW] + [os.path.join(HERE, f) for f in sorted(os.listdir(HERE)) if f.endswith(".sh")]:
            with open(name) as f:
                for line in f:
                    if "curl " in line and "https://" in line or "curl -fsSL" in line:
                        self.assertIn("--retry 8 --retry-all-errors", line, name)

    def test_zones_tier_has_six_labelled_nodes_on_both_sides(self):
        with open(WORKFLOW) as f:
            wf = f.read()
        self.assertEqual(wf.count("== 'zones' && ' && bash tools/e2e-extended/label-zones.sh' || ''"), 2)
        self.assertIn("== 'zones' && 'rkA rkB rkC rkD rkE rkF' || ", wf)
        self.assertIn("== 'zones' && '6' || ", wf)

    def test_disruptive_tier_is_the_same_on_both_sides(self):
        with open(WORKFLOW) as f:
            wf = f.read()
        self.assertEqual(wf.count("== 'disruptive' && 'bash tools/e2e-extended/dedicate-control-plane.sh' || "), 2)
        self.assertEqual(wf.count("== 'disruptive' && '1' || inputs.procs"), 2)
        for part in ("'rkA rkB rkC' || 'rkA rkB'", "'3' || '2'", "${SSH:+--ssh}", "RK_2N_E2E_SSH: ", 'RK_NSPAWN_NODE_SSH="$RK_NSPAWN_NODE_SSH"'):
            self.assertIn(part, wf)

    def test_kind_ssh_key_is_private_even_under_permissive_umask(self):
        import subprocess
        from pathlib import Path
        script = (Path(HERE) / "run-upstream-kind.sh").read_text()
        start = script.index("install -d -m 0700 /root/.ssh")
        setup = script[start:script.index("systemctl start ssh", start)]
        with tempfile.TemporaryDirectory() as d:
            key = Path(d) / ".ssh" / "authorized_keys"
            for data in ("first key", "replacement key"):
                if key.exists():
                    key.chmod(0o666)
                subprocess.run(["sh", "-ec", "umask 000; " + setup.replace("/root/.ssh", "./.ssh")],
                               cwd=d, input=data, text=True, check=True)
                self.assertEqual(key.read_text(), data)
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)

    def test_features_tier_configures_both_venues(self):
        # Without these, nine of its specs failed on both sides, so the diff said nothing about RustKube.
        with open(os.path.join(HERE, "run-upstream-kind.sh")) as f:
            kind = f.read()
        for part in ('resource.k8s.io/v1beta2: "true"', "enableSystemLogHandler: true", "enableSystemLogQuery: true",
                     "exclude-from-external-load-balancers- ", "cloud-provider-kind --gateway-channel disabled"):
            self.assertIn(part, kind)
        self.assertIn("--features) FEATURES=1; SSH=1;", kind)
        # Only this tier: the others run on a plain cluster, and a dead provider ends the shard.
        self.assertEqual(kind.count('if [ "$FEATURES" = 1 ]; then'), 3)
        self.assertLess(kind.index("--timeout=180s >/dev/null \\\n    || { tail -40 \"$OUT/cloud-provider-kind.log"), kind.index('"$T/ginkgo" --procs'))
        with open(WORKFLOW) as f:
            wf = f.read()
        self.assertIn("FEATURES: ${{ needs.resolve.outputs.tier == 'features' && '1' || '' }}", wf)
        self.assertIn("${FEATURES:+--features}", wf)
        self.assertIn("RK_2N_RUNTIME_CONFIG: ${{ needs.resolve.outputs.tier == 'features' && 'resource.k8s.io/v1beta2=true' || '' }}", wf)
        self.assertIn("RK_2N_NODE_LOG_QUERY: ${{ needs.resolve.outputs.tier == 'features' && '1' || '' }}", wf)
        # The PodGarbageCollector spec waits for exactly 100 terminated pods; both defaults are 12500.
        self.assertIn('name: terminated-pod-gc-threshold\n        value: "100"', kind)
        self.assertIn("RK_2N_POD_GC_THRESHOLD: ${{ needs.resolve.outputs.tier == 'features' && '100' || '' }}", wf)
        with open(os.path.join(REPO, "tools", "nightly-conformance", "nightly-2n.sh")) as f:
            self.assertIn('${POD_GC:+--terminated-pod-gc-threshold "$POD_GC"}', f.read())

    def test_pod_gc_threshold_is_validated_and_never_qualifies(self):
        import subprocess
        sh = ["bash", os.path.join(REPO, "tools", "nightly-conformance", "nightly-2n.sh"), "--server-node", "a", "--agent-node", "b"]
        for env, why in (({"RK_2N_POD_GC_THRESHOLD": "0"}, "bad RK_2N_POD_GC_THRESHOLD"),
                         ({"RK_2N_POD_GC_THRESHOLD": "1;x"}, "bad RK_2N_POD_GC_THRESHOLD"),
                         ({"RK_2N_POD_GC_THRESHOLD": "100", "RK_RC_MANIFEST": "/nonexistent"}, "RK_2N_POD_GC_THRESHOLD is refused")):
            r = subprocess.run(sh, env=dict(os.environ, **env), capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn(why, r.stdout)

    def test_features_tier_runs_from_outside_the_cluster(self):
        with open(WORKFLOW) as f:
            wf = f.read()
        self.assertIn("RK_2N_E2E_CLIENT: ${{ needs.resolve.outputs.tier == 'features' && 'rkC' || '' }}", wf)
        self.assertIn('case $n in rkA|rkB|"$RK_2N_E2E_CLIENT") ;; *)', wf)  # so it is not also an agent
        both = "contains(fromJSON('[\"disruptive\",\"features\"]'), needs.resolve.outputs.tier) && "
        self.assertEqual(wf.count(both + "'1' || "), 3)  # node SSH: nspawn, nightly-2n.sh, kind
        self.assertIn(both + "'rkA rkB rkC' || 'rkA rkB'", wf)

    def test_e2e_client_is_no_node_and_never_qualifies(self):
        import subprocess
        sh = ["bash", os.path.join(REPO, "tools", "nightly-conformance", "nightly-2n.sh"), "--server-node", "a", "--agent-node", "b"]
        for env, why in (({"RK_2N_E2E_CLIENT": "c", "RK_RC_MANIFEST": "/nonexistent"}, "RK_2N_E2E_CLIENT is refused"),
                         ({"RK_2N_E2E_CLIENT": "a"}, "must not be a node"), ({"RK_2N_E2E_CLIENT": "c;d"}, "bad node name"),
                         ({"RK_2N_E2E_CLIENT": "c", "RK_NIGHTLY_REFUSE_NODES": "c"}, "refusing c")):
            r = subprocess.run(sh, env=dict(os.environ, **env), capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn(why, r.stdout)

    def test_dedicate_control_plane_taints_only_that_node(self):
        import subprocess
        for nodes, want in (("node/c-control-plane node/c-worker", "c-control-plane"),
                            ("node/rk2n-ab-cp node/rk2n-ab-wk", "rk2n-ab-cp"), ("node/a node/b", None)):
            with tempfile.TemporaryDirectory() as d:
                fake, calls = os.path.join(d, "kubectl"), os.path.join(d, "calls")
                with open(fake, "w") as f:
                    f.write(f'#!/bin/sh\n[ "$1" != get ] || printf "%s\\n" {nodes}\n[ "$1" != taint ] || [ "$3" = nodes ] || exit 1\n[ "$1" != taint ] || echo "$*" >> {calls}\n')
                os.chmod(fake, 0o755)
                r = subprocess.run(["bash", os.path.join(HERE, "dedicate-control-plane.sh")],
                                   env=dict(os.environ, KUBECTL=fake), capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0 if want else 4, r.stdout + r.stderr)
                self.assertEqual(os.path.exists(calls), want is not None)
                if want:
                    with open(calls) as f:
                        self.assertEqual(f.read(), f"taint --overwrite nodes {want} node-role.kubernetes.io/control-plane=:NoSchedule\n")

    def test_e2e_ssh_is_refused_on_a_qualifying_run(self):
        import subprocess
        env = dict(os.environ, RK_2N_E2E_SSH="1", RK_RC_MANIFEST="/nonexistent")
        r = subprocess.run(["bash", os.path.join(REPO, "tools", "nightly-conformance", "nightly-2n.sh"),
                            "--server-node", "a", "--agent-node", "b"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("RK_2N_E2E_SSH is refused", r.stdout)

    def test_label_zones_puts_two_nodes_in_each_zone(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            fake, calls = os.path.join(d, "kubectl"), os.path.join(d, "calls")
            with open(fake, "w") as f:
                f.write('#!/bin/sh\n[ "$1 $3" != "get -o" ] || for i in $(seq "$N"); do echo "node/n$i"; done\n'
                        f'[ "$1" != label ] || echo "$*" >> {calls}\n')
            os.chmod(fake, 0o755)
            run = lambda n: subprocess.run(  # noqa: E731
                ["bash", os.path.join(HERE, "label-zones.sh")], env=dict(os.environ, KUBECTL=fake, N=str(n)),
                capture_output=True, text=True, timeout=60)
            self.assertEqual(run(2).returncode, 4)
            r = run(6)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(calls) as f:
                zones = re.findall(r"(node/n\d) .*topology\.kubernetes\.io/zone=(\S+)", f.read())
        self.assertEqual(len({n for n, _ in zones}), 6)
        self.assertEqual(sorted(z for _, z in zones), ["zone-a", "zone-a", "zone-b", "zone-b", "zone-c", "zone-c"])

    def test_extra_agents_are_refused_on_a_qualifying_run(self):
        import subprocess
        sh = ["bash", os.path.join(REPO, "tools", "nightly-conformance", "nightly-2n.sh"),
              "--server-node", "a", "--agent-node", "b"]
        for extra, env, why in (
            (["--extra-agent", "c", "--focus", "x"], {"RK_RC_MANIFEST": "/nonexistent"}, "refused with RK_RC_MANIFEST"),
            (["--extra-agent", "b", "--focus", "x"], {}, "a host of its own"),
        ):
            r = subprocess.run(sh + extra, env=dict(os.environ, **env), capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn(why, r.stdout)

    def test_setup_cmd_is_refused_on_a_qualifying_run(self):
        import subprocess
        env = dict(os.environ, RK_2N_SETUP_CMD="true", RK_RC_MANIFEST="/nonexistent")
        r = subprocess.run(["bash", os.path.join(REPO, "tools", "nightly-conformance", "nightly-2n.sh"),
                            "--server-node", "a", "--agent-node", "b"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("RK_2N_SETUP_CMD is refused", r.stdout)

    def test_workflow_wires_the_tools(self):
        with open(WORKFLOW) as f:
            wf = f.read()
        self.assertIn('extra+=(--fail-on-incomplete)', wf)
        self.assertIn("EXPECT_UPSTREAM: ${{ github.event_name == 'schedule' || inputs.upstream }}", wf)
        self.assertIn('extra+=(--baseline "$base" --fail-on-regression)', wf)
        self.assertIn('if [[ "$EXPECT_UPSTREAM" == true ]]; then extra+=(--fail-on-gap)', wf)
        for needle in ("tools/e2e-extended/plan.py", "tools/e2e-extended/compare.py",
                       "tools/e2e-extended/run-upstream-kind.sh", "tools/e2e-extended/run-upstream-host.sh",
                       "tools/e2e-extended/run-rustkube-host.sh", "tools/e2e-extended/iscsi-two-nodes.sh", "--verify-e2e", "nightly-2n.sh",
                       "89e7fd9a555575ac5a2ba9a093474fbb094ba2692d41ecffbe179ab067487b29",
                       "empty focus", 'RK_2N_LOCAL_CSI: "1"', 'RK_2N_ALLOW_INSECURE_APISERVICE_TLS: "1"'):
            self.assertIn(needle, wf)

    def test_every_schedule_picks_a_tier_with_its_own_queue(self):
        with open(WORKFLOW) as f:
            wf = f.read()
        crons = re.findall(r'- cron: "([^"]+)"', wf)
        tiers = dict(re.findall(r"github\.event\.schedule == '([^']+)' && '([\w-]+)'", wf))
        self.assertEqual(sorted(crons), sorted(tiers))
        # ipv6-egress needs public IPv6, which the runners lack.
        self.assertEqual(sorted(tiers.values()), sorted(set(plan.TIERS) - {"all", "ipv6-egress"}))
        group, = re.findall(r"^  group: (.*)$", wf, re.M)
        self.assertTrue(group.endswith("-${{ inputs.tier || github.event.schedule || 'default' }}"), group)


class ExtendedFocusTest(unittest.TestCase):
    def test_only_exact_success_counts(self):
        name = "[sig-network] literal (a+b) [Privileged]"
        passed = f'<testcase name="[It] {name}" status="passed"/>'
        other = '<testcase name="[It] other" status="skipped"><skipped/></testcase>'

        def verify(cases, exit_code=0, succeeded="true", reason=""):
            report = ET.fromstring(
                f'<testsuite><properties><property name="SuiteSucceeded" value="{succeeded}"/>'
                f'<property name="SpecialSuiteFailureReason" value="{reason}"/></properties>'
                f'{cases}</testsuite>')
            focused.verify(name, report, f"EXIT={exit_code}\n")

        verify(passed + other)
        for cases in ["", other, passed * 2, passed.replace("passed", "skipped"),
                      passed.replace("/>", "><skipped/></testcase>"),
                      passed + passed.replace(name, "other"), passed + "<failure/>"]:
            with self.subTest(cases=cases), self.assertRaises(ValueError):
                verify(cases)
        for kwargs in [dict(exit_code=1), dict(succeeded="false"), dict(reason="interrupted")]:
            with self.assertRaises(ValueError):
                verify(passed, **kwargs)


if __name__ == "__main__":
    unittest.main()
