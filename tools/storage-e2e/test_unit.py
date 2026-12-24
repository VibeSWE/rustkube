#!/usr/bin/env python3
"""Unit tests for tools/storage-e2e (testdriver honesty + parity, plan.py, compare.py, scripts, pins).

Run: python3 -I tools/storage-e2e/test_unit.py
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
WORKFLOW = os.path.join(REPO, ".github", "workflows", "storage-e2e.yml")
EXT_WORKFLOW = os.path.join(REPO, ".github", "workflows", "e2e-extended.yml")


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


plan = load(os.path.join(HERE, "plan.py"), "storage_e2e_plan")
compare = load(os.path.join(HERE, "compare.py"), "storage_e2e_compare")


def read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as f:
        return f.read()


def testdriver(name):
    """The subset of a testdriver YAML these files use: top-level scalars, DriverInfo scalars, the
    SupportedSizeRange, TopologyKeys and Capabilities maps (no YAML library on a bare runner)."""
    doc = {"caps": {}, "topology": [], "size": {}, "class": {}}
    section = sub = None
    for raw in read("tools", "storage-e2e", name).splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if line.strip().startswith("- "):
            if sub == "TopologyKeys":
                doc["topology"].append(line.strip()[2:])
            continue
        key, _, val = line.strip().partition(":")
        val = val.strip().strip('"')
        if indent == 0:
            section, sub = key, None
            if val:
                doc[key] = val
        elif indent == 2:
            sub = key
            if section == "StorageClass":
                doc["class"][key] = val
            elif val:
                doc[key] = val
        elif sub == "Capabilities":
            doc["caps"][key] = val == "true"
        elif sub == "SupportedSizeRange":
            doc["size"][key] = val
    return doc


def junit(path, cases):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    body = []
    for name, st, msg in cases:
        inner = {"pass": "", "fail": f"<failure message='x'>{msg}</failure>", "skip": "<skipped/>"}[st]
        body.append(f'<testcase name="[It] {name}">{inner}</testcase>')
    with open(path, "w") as f:
        f.write('<testsuites><testsuite name="e2e">' + "".join(body) + "</testsuite></testsuites>")


class TestdriverTest(unittest.TestCase):
    rk = testdriver("local-csi.testdriver.yaml")
    hp = testdriver("hostpath-baseline.testdriver.yaml")

    def test_same_specs_on_both_sides(self):
        # Identical capabilities and size range: the baseline runs exactly the RustKube spec set.
        self.assertEqual(self.rk["caps"], self.hp["caps"])
        self.assertEqual(self.rk["size"], self.hp["size"])
        self.assertEqual(len(self.rk["topology"]), 1)
        self.assertEqual(len(self.hp["topology"]), 1)
        self.assertEqual(set(self.rk["class"]), {"FromExistingClassName"})
        self.assertEqual(set(self.hp["class"]), {"FromExistingClassName"})
        for d in (self.rk, self.hp):
            self.assertNotIn("InlineVolumes", d)
            self.assertNotIn("SnapshotClass", d)
            self.assertNotIn("ClientNodeName", d)  # the hostpath one is appended by the installer only

    def test_every_capability_is_stated(self):
        stated = {"persistence", "exec", "multipods", "singleNodeVolume", "controllerExpansion",
                  "nodeExpansion", "onlineExpansion", "offlineExpansion", "topology", "readWriteOncePod",
                  "block", "fsGroup", "snapshotDataSource", "pvcDataSource", "capacity", "RWX", "volumeLimits"}
        self.assertEqual(set(self.rk["caps"]), stated)

    def test_names_and_topology_match_the_driver_source(self):
        drv = read("crates", "rk-csi-local", "src", "driver.rs")
        name = re.search(r'pub const DRIVER_NAME: &str = "([^"]+)"', drv).group(1)
        key = re.search(r'pub const TOPOLOGY_KEY: &str = "([^"]+)"', drv).group(1)
        self.assertEqual(self.rk["Name"], name)
        self.assertEqual(self.rk["topology"], [key])
        self.assertEqual(self.hp["Name"], "hostpath.csi.k8s.io")

    def test_capabilities_match_the_driver_source(self):
        caps = self.rk["caps"]
        ctl = read("crates", "rk-csi-local", "src", "controller.rs")
        prov = read("crates", "rustkube-server-single", "src", "csi_provisioner.rs").partition("#[cfg(test)]")[0]
        get_caps = ctl[ctl.index("pub fn controller_get_capabilities"):][:900]
        self.assertTrue(caps["controllerExpansion"])
        self.assertIn("ControllerRpcType::ExpandVolume", get_caps)
        self.assertTrue(caps["readWriteOncePod"])
        self.assertIn("ControllerRpcType::SingleNodeMultiWriter", get_caps)
        self.assertFalse(caps["block"])
        self.assertIn("raw block volumes are not supported by local.csi.rustkube.io", ctl)
        # Only PVC sources are resolved by the in-process provisioner.
        self.assertTrue(caps["pvcDataSource"])
        self.assertIn("ControllerRpcType::CloneVolume", get_caps)
        self.assertIn("VolumeContentSource::volume(", prov)
        self.assertIn('kind != "PersistentVolumeClaim"', prov)
        self.assertFalse(caps["snapshotDataSource"])
        self.assertNotIn("VolumeContentSource::snapshot(", prov)
        csidriver = prov[prov.index("spec: CSIDriverSpec {"):][:400]
        self.assertFalse(caps["capacity"])
        self.assertIn("storage_capacity: Some(false)", csidriver)
        self.assertIn('volume_lifecycle_modes: vec!["Persistent".to_owned()]', csidriver)  # no InlineVolumes
        self.assertTrue(caps["fsGroup"])
        self.assertIn('fs_group_policy: Some("File".to_owned())', csidriver)
        # the bootstrapped class the testdriver copies: WaitForFirstConsumer + expansion allowed.
        self.assertEqual(self.rk["class"]["FromExistingClassName"], "local-csi")
        self.assertIn('pub const STORAGE_CLASS_LOCAL_CSI: &str = "local-csi";', prov)
        self.assertIn('volume_binding_mode: Some("WaitForFirstConsumer".to_owned()),', prov)
        self.assertIn("allow_volume_expansion: Some(true),", prov)

    def test_baseline_class_matches_local_csi(self):
        sc = read("tools", "storage-e2e", "hostpath-baseline.storageclass.yaml")
        self.assertIn(f"name: {self.hp['class']['FromExistingClassName']}\n", sc)
        for line in ("provisioner: hostpath.csi.k8s.io", "reclaimPolicy: Delete",
                     "volumeBindingMode: WaitForFirstConsumer", "allowVolumeExpansion: true"):
            self.assertIn(line + "\n", sc)


class PlanTest(unittest.TestCase):
    D = "local.csi.rustkube.io"
    NAMES = [
        f"External Storage [Driver: {D}] [Testpattern: Dynamic PV (default fs)] volumes should store data",
        f"External Storage [Driver: {D}] [Testpattern: Dynamic PV (default fs)] subPath should work [Slow]",
        f"External Storage [Driver: {D}] [Testpattern: Dynamic PV (default fs)] disrupt it [Disruptive]",
        f"External Storage [Driver: {D}] [Testpattern: Dynamic PV (default fs)] x [Provider:gce]",
        "External Storage [Driver: other.csi] [Testpattern: Dynamic PV (default fs)] volumes should store data",
        "[sig-storage] In-tree Volumes [Driver: local] one",
        "[sig-storage] In-tree Volumes [Driver: local] two",
    ]

    def test_read_names_takes_raw_list_output(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "list.txt")
            with open(p, "w") as f:
                f.write("I1211 noise line\n")
                f.write("".join(f"k8s.io/kubernetes/test/e2e/x.go:{i}: {n}\n" for i, n in enumerate(self.NAMES)))
                f.write("[sig-storage] In-tree Volumes [Driver: local] one\n")  # plain names too, deduped
            self.assertEqual(plan.read_names(p), sorted(self.NAMES))

    def test_external_selection_and_exclusions(self):
        picked, excluded = plan.external_specs(self.NAMES, self.D)
        self.assertEqual(len(picked), 2)
        self.assertTrue(all(n.startswith(plan.external_prefix(self.D)) for n in picked))
        self.assertEqual(excluded, {"Disruptive": 1, "Provider": 1})

    def test_build_both_suites(self):
        intree = ["[sig-storage] In-tree Volumes [Driver: local] two"]
        p = plan.build(self.NAMES, self.D, "both", intree, 2)
        self.assertEqual(p["selected"], 3)
        self.assertEqual(sorted(p["suites"].values()), ["external", "external", "intree"])
        self.assertEqual(sum(s["count"] for s in p["shards"]), 3)
        flat = [n for s in p["shards"] for n in s["names"]]
        self.assertEqual(sorted(flat), sorted(p["suites"]))
        for s in p["shards"]:
            for n in s["names"]:
                self.assertRegex(f"Kubernetes e2e suite {n}", s["focus"])

    def test_baseline_focus_selects_the_same_specs_under_the_baseline_driver(self):
        b = "hostpath.csi.k8s.io"
        intree = ["[sig-storage] In-tree Volumes [Driver: local] two"]
        p = plan.build(self.NAMES, self.D, "both", intree, 1, baseline_driver=b)
        s = p["shards"][0]
        for n in s["names"]:
            up = plan.to_baseline(n, self.D, b)
            self.assertRegex(f"Kubernetes e2e suite {up}", s["up_focus"])
            if n.startswith("External"):
                self.assertNotRegex(f"Kubernetes e2e suite {n}", s["up_focus"])
                self.assertIn(f"[Driver: {b}]", up)
        with tempfile.TemporaryDirectory() as d:
            plan.write(p, d)
            with open(os.path.join(d, "s00.up.focus")) as f:
                self.assertEqual(f.read(), s["up_focus"])
            with open(os.path.join(d, "plan.json")) as f:
                slim = json.load(f)
            self.assertNotIn("up_focus", slim["shards"][0])
            self.assertEqual(slim["baseline_driver"], b)

    def test_guards(self):
        with self.assertRaises(ValueError):
            plan.build(self.NAMES, self.D, "intree", ["[sig-storage] not a spec"], 1)
        with self.assertRaises(ValueError):
            plan.build(self.NAMES, "missing.csi", "external", [], 1)  # list made without the testdriver
        with self.assertRaises(ValueError):
            plan.build(self.NAMES, self.D, "external", [], 11)

    def test_intree_representative_list_is_wellformed(self):
        lines = read("tools", "storage-e2e", "intree-representative.txt").splitlines()
        names = [x for x in lines if x and not x.startswith("#")]
        self.assertGreater(len(names), 50)
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(n.startswith("[sig-storage] ") for n in names), names[:3])
        self.assertFalse([n for n in names if n.startswith("External Storage")])


class CompareTest(unittest.TestCase):
    def test_baseline_driver_names_map_onto_rustkube(self):
        m = compare.mapper("hostpath.csi.k8s.io", "local.csi.rustkube.io")
        self.assertEqual(m("External Storage [Driver: hostpath.csi.k8s.io] [Testpattern: x] y"),
                         "External Storage [Driver: local.csi.rustkube.io] [Testpattern: x] y")
        self.assertEqual(m("[sig-storage] In-tree x"), "[sig-storage] In-tree x")

    def test_first_failure(self):
        text = ("some preamble\n  [FAILED] PVC never bound: timed out\n"
                "  In [It] at: k8s.io/kubernetes/test/e2e/storage/testsuites/volumes.go:212 @ 12/11/26\n")
        self.assertEqual(compare.first_failure(text), "[FAILED] PVC never bound: timed out @ It volumes.go:212")

    def test_end_to_end(self):
        rk_d, up_d = "local.csi.rustkube.io", "hostpath.csi.k8s.io"
        ext = [f"External Storage [Driver: {rk_d}] [Testpattern: t] spec {i}" for i in range(3)]
        intree = ["[sig-storage] In-tree one"]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "plan.json"), "w") as f:
                json.dump({"tier": "storage-both", "driver": rk_d, "limit": 0,
                           "suites": {**dict.fromkeys(ext, "external"), intree[0]: "intree"},
                           "shards": [{"id": "s00", "names": ext + intree}]}, f)
            junit(os.path.join(d, "rk", "s00", "junit_01.xml"),
                  [(ext[0], "pass", ""), (ext[1], "fail", "[FAILED] boom\nIn [It] at: a/b/c.go:7"),
                   (ext[2], "pass", ""), (intree[0], "fail", "[FAILED] nope")])
            junit(os.path.join(d, "up", "s00", "junit_01.xml"),
                  [(n.replace(rk_d, up_d), "pass", "") for n in ext] + [(intree[0], "pass", "")])
            out = os.path.join(d, "out")
            rc = compare.main(["--plan", os.path.join(d, "plan.json"), "--rk", os.path.join(d, "rk"),
                               "--up", os.path.join(d, "up"), "--out", out])
            self.assertEqual(rc, 0)
            with open(os.path.join(out, "counts.json")) as f:
                c = json.load(f)
            self.assertEqual(c["buckets"], {"both-pass": 2, "gap": 2})
            self.assertEqual(c["by_suite"], {"external/both-pass": 2, "external/gap": 1, "intree/gap": 1})
            with open(os.path.join(out, "failures.tsv")) as f:
                rows = f.read().splitlines()[1:]
            self.assertIn(f"gap\texternal\t{ext[1]}\t[FAILED] boom @ It c.go:7", rows)
            with open(os.path.join(out, "summary.txt")) as f:
                self.assertIn("Storage e2e (local.csi.rustkube.io external suite", f.read())


class PrivacyTest(unittest.TestCase):
    def test_no_private_identifiers(self):
        nc = load(os.path.join(REPO, "tools", "nightly-conformance", "test_unit.py"), "nightly_conformance_tests")
        self.assertEqual(nc.privacy_findings([pathlib.Path(HERE)]), [])
        self.assertEqual([p for p in pathlib.Path(HERE).rglob("*") if p.suffix.lower() in (".md", ".markdown")], [])


def sh(*argv):
    return subprocess.run(["bash", *argv], capture_output=True, text=True, timeout=60, check=False)


class ScriptsTest(unittest.TestCase):
    SCRIPTS = ("csi-sanity.sh", "install-csi-hostpath.sh")

    def test_syntax_and_help(self):
        for s in self.SCRIPTS:
            p = os.path.join(HERE, s)
            self.assertEqual(sh("-n", p).returncode, 0, s)
            r = sh(p, "--help")
            self.assertEqual(r.returncode, 0, s)
            self.assertIn("Usage:", r.stdout, s)
            self.assertNotIn("set -euo", r.stdout, s)

    def test_usage_errors_exit_2(self):
        self.assertEqual(sh(os.path.join(HERE, "csi-sanity.sh")).returncode, 2)
        self.assertEqual(sh(os.path.join(HERE, "csi-sanity.sh"), "--serve", "/bin/true", "--sanity", "/bin/true",
                            "--out", "x", "--backend", "zfs").returncode, 2)
        self.assertEqual(sh(os.path.join(HERE, "install-csi-hostpath.sh")).returncode, 2)

    def test_hostpath_install_is_pinned(self):
        s = read("tools", "storage-e2e", "install-csi-hostpath.sh")
        self.assertRegex(s, r"\nHP_TAG=v\d+\.\d+\.\d+\n")
        self.assertRegex(s, r"\nHP_COMMIT=[0-9a-f]{40}\n")
        self.assertIn('[ "$got" = "$HP_COMMIT" ]', s)
        self.assertEqual(len(re.findall(r"^volumesnapshot\w*:[0-9a-f]{64}", s.split('SNAP_CRDS="', 1)[1], re.M)), 3)
        self.assertIn("sha256sum -c", s)


class WorkflowTest(unittest.TestCase):
    def test_workflow_wires_the_tools_and_pins(self):
        wf = read(".github", "workflows", "storage-e2e.yml")
        for needle in ("tools/storage-e2e/plan.py", "tools/storage-e2e/compare.py", "--verify-e2e",
                       "tools/storage-e2e/csi-sanity.sh", "tools/storage-e2e/install-csi-hostpath.sh",
                       "tools/e2e-extended/run-upstream-kind.sh", "nightly-2n.sh", "RK_2N_LOCAL_CSI=1",
                       "RK_NSPAWN_LOOP", "--storage.testdriver=", "csi-sanity-serve", "t3/wave5-batch",
                       "max-parallel", "schedule:", "workflow_dispatch:"):
            self.assertIn(needle, wf)
        kt = re.search(r"89e7fd9a[0-9a-f]{56}", read(".github", "workflows", "e2e-extended.yml")).group(0)
        self.assertIn(kt, wf)
        self.assertTrue(re.search(r"\n  CSI_SANITY_VERSION: v5\.\d+\.\d+ ", wf), "csi-sanity pin")
        self.assertIn('csi-test/v5/cmd/csi-sanity@$CSI_SANITY_VERSION"', wf)
        self.assertNotIn("@latest", wf)


if __name__ == "__main__":
    unittest.main()
