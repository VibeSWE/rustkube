#!/usr/bin/env python3
"""Unit tests for tools/storage-e2e (testdriver honesty + parity, plan.py, compare.py, scripts, pins).

Run: python3 -I tools/storage-e2e/test_unit.py
"""
import csv
import importlib.util
from unittest.mock import patch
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


class AlternativeTests(unittest.TestCase):
    alt = load(os.path.join(HERE, "alternatives.py"), "storage_alternatives")

    def test_different_driver_stays_distinct(self):
        suffix = "multiVolume should access to two volumes with different volume mode on the same node [Slow]"
        pattern = "[Testpattern: Dynamic PV (filesystem volmode)] "
        names = [f"[sig-storage] [Driver: {driver}] {pattern}{suffix}" for driver in ("one", "two")]
        rows = [{"test": n, "category": "block-pattern-only"} for n in names]
        other = "External Storage [Driver: local.csi.rustkube.io] [Testpattern: Dynamic PV (block volmode)] " + suffix
        catalogs = {"local-csi-block": set(names)}
        self.assertEqual(self.alt.build(rows, catalogs)[1], {"original": set(names)})
        catalogs["local-csi-block"].add(other)
        links, groups = self.alt.build(rows, catalogs)
        self.assertEqual(groups, {"original": set(names), "local-csi-block": {other}})
        self.assertEqual(links, dict.fromkeys(names, other))
        cross = names[0].replace("the same node", "different node")
        self.assertIsNone(self.alt.target(cross, "block-pattern-only"))
        fixture, mixed = self.alt.target(cross, "block-pattern-only", shared_block=True)
        self.assertEqual(fixture, "network-block")
        self.assertIn("[Driver: netpool.rustkube.io]", mixed)
        self.assertIn("on different node", mixed)
        with self.assertRaises(ValueError):
            self.alt.build(rows * 2, catalogs)

    def test_preserve_policy_and_exclusions(self):
        name = "[Testpattern: Dynamic Snapshot (retain policy)] snapshottable check deletion (ephemeral)"
        self.assertIsNone(self.alt.target(name, "upstream-disabled"))
        fixture, other = self.alt.target(name, "requires-ephemeral")
        self.assertEqual(fixture, "local-csi-block")
        self.assertIn("[Testpattern: Ephemeral Snapshot (retain policy)]", other)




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
        # The default profile has no snapshotter. The opt-in profile adds one.
        self.assertTrue(caps["pvcDataSource"])
        self.assertIn("ControllerRpcType::CloneVolume", get_caps)
        self.assertIn("VolumeContentSource::volume(", prov)
        self.assertIn('("", "PersistentVolumeClaim")', prov)
        self.assertFalse(caps["snapshotDataSource"])
        self.assertIn("self.restore_snapshot(", prov)
        self.assertTrue(testdriver("local-csi-snapshot.testdriver.yaml")["caps"]["snapshotDataSource"])
        self.assertTrue(testdriver("nfs-csi.testdriver.yaml")["caps"]["RWX"])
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


class SharedStorageTest(unittest.TestCase):
    nfs = load(os.path.join(HERE, "install-nfs.py"), "storage_e2e_nfs")

    def test_root_squashed_export_keeps_server_ownership(self):
        obj = {"kind": "CSIDriver", "metadata": {"name": "nfs.csi.k8s.io"},
               "spec": {"fsGroupPolicy": "File", "attachRequired": False}}
        self.assertEqual(self.nfs.driver_info([obj])["spec"],
                         {"fsGroupPolicy": "None", "attachRequired": False})
        self.assertFalse(testdriver("nfs-csi.testdriver.yaml")["caps"]["fsGroup"])

    def test_node_registration_and_publication_paths(self):
        node = "rk2n-abc-wk2"
        root = "/var/lib/rk-two-node/rk2n-abc-agent2/agent-data/kubelet"
        pods = "/var/lib/kubelet/pods"
        socket = "/var/lib/kubelet/plugins/nfs/csi.sock"
        container = {"env": [{"name": "DRIVER_REG_SOCK_PATH", "value": socket}],
                     "volumeMounts": [{"mountPath": pods}]}
        spec = {"volumes": [{"hostPath": {"path": pods}}], "containers": [container]}
        template = {"kind": "DaemonSet", "metadata": {"name": "driver"},
                    "spec": {"selector": {"matchLabels": {}},
                             "template": {"metadata": {"labels": {}}, "spec": spec}}}
        obj = self.nfs.plugin(template, node)
        pod = obj["spec"]["template"]
        self.assertEqual(pod["metadata"]["labels"], obj["spec"]["selector"]["matchLabels"])
        self.assertEqual(pod["spec"]["nodeSelector"]["kubernetes.io/hostname"], node)
        self.assertEqual(pod["spec"]["volumes"][0]["hostPath"]["path"], root + "/csi/pods")
        c = pod["spec"]["containers"][0]
        self.assertEqual(c["env"][0]["value"], root + "/plugins/nfs/csi.sock")
        self.assertEqual(c["volumeMounts"][0]["mountPath"], root + "/csi/pods")
        self.assertEqual(container["env"][0]["value"], socket)
        with self.assertRaises(ValueError):
            self.nfs.paths("other-cluster")

    def test_singleton_controller(self):
        containers = [{"args": [flag, "--v=2"]} for flag in ("-leader-election", "--leader-election")]
        pod = {"containers": containers, "volumes": []}
        obj = {"kind": "Deployment", "spec": {"replicas": 1, "template": {"spec": pod}}}
        result = self.nfs.plugin(obj, "rk2n-abc-cp")
        self.assertEqual(result["spec"]["strategy"]["type"], "Recreate")
        for container in result["spec"]["template"]["spec"]["containers"]:
            self.assertEqual(container["args"], ["--leader-election=false", "--v=2"])
        obj["spec"]["replicas"] = 2
        with self.assertRaises(ValueError):
            self.nfs.plugin(obj, "rk2n-abc-cp")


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

    def test_plain_external_names_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "names.txt"
            p.write_text("\n".join(self.NAMES))
            self.assertEqual(plan.read_names(p), sorted(self.NAMES))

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


class PairedFixtureTest(unittest.TestCase):
    fixtures = load(os.path.join(HERE, "fixtures.py"), "storage_fixtures")

    def test_matching_profiles(self):
        for profile in self.fixtures.PROFILES:
            local, host = self.fixtures.pair(profile)
            self.assertIn("Name: local.csi.rustkube.io", local)
            self.assertIn("Name: hostpath.csi.k8s.io", host)
            for driver in (local, host):
                self.assertEqual("block: true" in driver, profile in ("block", "performance"))
                self.assertEqual("SnapshotClass:" in driver, profile in ("block", "snapshot"))
                self.assertEqual("VolumeAttributesClass:" in driver, profile == "modify")
                self.assertEqual("PerformanceTestOptions:" in driver, profile == "performance")
                if profile == "performance":
                    self.assertIn("FromName: true", driver)
                    self.assertIn("ProvisioningOptions:", driver)

    def test_mismatched_capabilities(self):
        local, host = self.fixtures.pair("filesystem")
        with patch.object(self.fixtures, "template", side_effect=[local, host.replace("block: false", "block: true")]):
            with self.assertRaisesRegex(ValueError, "mismatch"):
                self.fixtures.pair("filesystem")


class CompareTest(unittest.TestCase):
    def test_driver_mapping_is_only_at_external_prefix(self):
        for name in ("[sig-storage] In-tree Volumes [Driver: old] x",
                     "External Storage [Driver: other] x [Driver: old]"):
            self.assertEqual(plan.to_baseline(name, "old", "new"), name)
            self.assertEqual(compare.mapper("old", "new")(name), name)

    def test_paired_storage_coverage(self):
        external = "External Storage [Driver: local] volume-modify"
        local = "[sig-storage] PersistentVolumes-local [LocalVolumeType: gce-localssd-scsi-fs] x"
        iscsi = "[sig-storage] In-tree Volumes [Driver: iscsi] x"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "plan").write_text(json.dumps({
                "driver": "local", "baseline_driver": "reference",
                "shards": [{"id": "s00", "names": [external, local, iscsi]}]}))
            for side, driver, reason in (("rk", "local", "no VolumeAttributesClass"),
                                         ("up", "reference", "unsupported feature")):
                file = root / side / "s00" / "junit_01.xml"
                file.parent.mkdir(parents=True)
                file.write_text(f'<testsuite><testcase name="[It] {external.replace("local", driver)}">'
                                f'<skipped message="skipped - {reason}&#10;here"/></testcase>'
                                f'<testcase name="[It] {local}"><skipped>Requires localSSD</skipped>'
                                '</testcase></testsuite>')
            args = ["--plan", str(root / "plan"), "--rk", str(root / "rk"), "--up", str(root / "up"),
                    "--out", tmp, "--fail-on-gap"]
            self.assertEqual(compare.main(args), 1)
            with (root / "storage-coverage.tsv").open() as f:
                rows = {(r["spec"], r["side"]): r for r in csv.DictReader(f, delimiter="\t")}
            self.assertEqual(len(rows), 6)
            self.assertEqual(rows[external, "upstream"]["driver"], "reference")
            self.assertEqual(rows[external, "rustkube"]["reason"], "no VolumeAttributesClass here")
            self.assertEqual(rows[external, "upstream"]["prerequisite"], "unsupported by driver")
            for side in ("rustkube", "upstream"):
                self.assertEqual(rows[local, side]["reason"], "Requires localSSD")
                self.assertEqual(rows[iscsi, side]["state"], "missing")
                self.assertEqual(rows[iscsi, side]["driver"], "iscsi")
            upstream = root / "up/s00/junit_01.xml"
            junit(upstream, [(external, "pass", "")])
            self.assertEqual(compare.main(args), 1)
            counts = json.loads((root / "counts.json").read_text())
            self.assertEqual(counts["unmatched"], 1)
            self.assertFalse(counts["upstream_run"])
            upstream.write_text("<broken")
            self.assertEqual(compare.main(args), 1)
            self.assertFalse(json.loads((root / "counts.json").read_text())["upstream_run"])
            self.assertEqual((root / "rk-pass.txt").read_text(), "")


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
            args = ["--plan", os.path.join(d, "plan.json"), "--rk", os.path.join(d, "rk"),
                    "--up", os.path.join(d, "up"), "--out", out]
            self.assertEqual(compare.main(args), 0)
            self.assertEqual(compare.main([*args, "--fail-on-gap"]), 1)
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


class StorageResultsTest(unittest.TestCase):
    report = load(os.path.join(HERE, "storage-results.py"), "storage_results")

    def test_recheck_reasons_and_duplicate_plan(self):
        import io
        for reason, expected in [
            ("skipped - until DialFromNode supports SCTP #96482", "upstream-disabled"),
            ("/proc/net/nf_conntrack not available", "kernel-conntrack"),
            ("Requires at least 1 scsi fs localSSD", "requires-scsi-local-ssd"),
            ('volume type "DynamicPV" is not ephemeral', "requires-ephemeral"),
            ("driver does not support ROX access mode", "no-rox"),
            ("unknown reason", "unclassified"),
        ]:
            self.assertEqual(self.report.category(reason), expected)
        with self.assertRaisesRegex(ValueError, "duplicate selection"):
            self.report.results("r", ["x", "x"], io.BytesIO(b"<testsuite/>"))

    def test_only_selected_names_and_real_skips_count(self):
        import io
        xml = b"""<testsuite>
        <testcase name="[It] original"><skipped message="only supports singleNodeVolume"/></testcase>
        <testcase name="[It] peer" status="passed"/>
        <testcase name="[It] unrelated"><skipped/></testcase></testsuite>"""
        rows = self.report.results("a", ["original", "peer"], io.BytesIO(xml))
        self.assertEqual(set(rows), {"original", "peer"})
        self.assertEqual(rows["original"]["category"], "node-local")
        self.assertEqual(rows["peer"]["status"], "passed")
        with self.assertRaises(ValueError):
            self.report.results("b", ["missing"], io.BytesIO(xml))

    def test_original_skips_vs_alternative_coverage_and_reruns(self):
        import csv
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            orig_names = root / "original.txt"
            extra_names = root / "extra.txt"
            ct_names = root / "ct.txt"
            retry_names = root / "retry.txt"
            orig_names.write_text("orig-rwx\norig-conntrack\n", encoding="utf-8")
            extra_names.write_text("extra-clone\nextra-block\n", encoding="utf-8")
            ct_names.write_text("orig-conntrack\n", encoding="utf-8")
            retry_names.write_text("extra-clone\n", encoding="utf-8")

            base_xml = root / "base.xml"
            base_xml.write_text("""<testsuites><testsuite name="e2e">
              <properties>
                <property name="DryRun" value="false"/>
                <property name="FlakeAttempts" value="0"/>
                <property name="SpecialSuiteFailureReason" value=""/>
              </properties>
              <testcase name="[SynchronizedBeforeSuite]" status="passed" time="0.01"/>
              <testcase name="[It] orig-rwx" status="skipped" time="0.2">
                <skipped message="skipped - Driver csi-hostpath doesn't support RWX -- skipping"/>
              </testcase>
              <testcase name="[It] orig-conntrack" status="skipped" time="1.5">
                <skipped message="skipped - /proc/net/nf_conntrack not available"/>
              </testcase>
              <testcase name="[It] extra-block" status="passed" time="12.5"/>
              <testcase name="[It] extra-clone" status="failed" time="30.0">
                <failure message="" type="failed">[FAILED] clone timed out
In [It] at: fixtures.go:10</failure>
              </testcase>
              <testcase name="[It] unfocused" status="skipped" time="0"><skipped message="skipped"/></testcase>
            </testsuite></testsuites>""", encoding="utf-8")

            serial_xml = root / "serial.xml"
            serial_xml.write_text("""<testsuites><testsuite name="e2e">
              <testcase name="[It] orig-conntrack" status="failed" time="4.2">
                <failure message="" type="failed">[FAILED] wrong timeout</failure>
              </testcase>
              <testcase name="[It] extra-clone" status="passed" time="20.1"/>
              <testcase name="[It] orig-rwx" status="skipped" time="0"><skipped message="skipped"/></testcase>
            </testsuite></testsuites>""", encoding="utf-8")

            patched_xml = root / "patched.xml"
            patched_xml.write_text("""<testsuites><testsuite name="e2e">
              <testcase name="[It] orig-conntrack" status="passed" time="5.5"/>
              <testcase name="[It] extra-clone" status="skipped" time="0"><skipped message="skipped"/></testcase>
            </testsuite></testsuites>""", encoding="utf-8")

            out_csv = root / "out.csv"
            out_summary = root / "summary.json"
            rc = self.report.main([
                "--run", "original", str(orig_names), str(base_xml),
                "--run", "extra", str(extra_names), str(base_xml),
                "--rerun", "serial", str(ct_names), str(serial_xml),
                "--rerun", "serial", str(retry_names), str(serial_xml),
                "--rerun", "patched", str(ct_names), str(patched_xml),
                "--out", str(out_csv),
                "--summary", str(out_summary),
            ])
            self.assertEqual(rc, 0)
            with out_csv.open(encoding="utf-8", newline="") as f:
                reader = csv.DictReader(f)
                self.assertEqual(reader.fieldnames,
                                 ["run", "test", "status", "seconds", "category", "reason", "serial", "patched"])
                rows = list(reader)
            self.assertEqual([(r["run"], r["test"], r["status"], r["serial"], r["patched"]) for r in rows], [
                ("original", "orig-conntrack", "skipped", "failure", "passed"),
                ("original", "orig-rwx", "skipped", "", ""),
                ("extra", "extra-block", "passed", "", ""),
                ("extra", "extra-clone", "failure", "passed", ""),
            ])
            self.assertEqual(rows[0]["category"], "kernel-conntrack")
            self.assertEqual(rows[1]["category"], "no-rwx")
            self.assertEqual(rows[3]["reason"], "[FAILED] clone timed out")

            summary = json.loads(out_summary.read_text(encoding="utf-8"))
            self.assertEqual(summary["unresolved_failures"], 0)
            self.assertEqual(summary["stages"], ["serial", "patched"])
            self.assertEqual(summary["runs"]["original"]["initial"], {"skipped": 2})
            self.assertEqual(summary["runs"]["original"]["final"], {"passed": 1, "skipped": 1})
            self.assertEqual(summary["runs"]["original"]["initial_skip_categories"],
                             {"kernel-conntrack": 1, "no-rwx": 1})
            self.assertEqual(summary["runs"]["original"]["skip_categories"], {"no-rwx": 1})
            self.assertEqual(summary["runs"]["original"]["transitions"],
                             {"skipped -> serial:failure -> patched:passed": 1})
            self.assertEqual(summary["runs"]["extra"]["initial"], {"failure": 1, "passed": 1})
            self.assertEqual(summary["runs"]["extra"]["final"], {"passed": 2})
            self.assertEqual(summary["runs"]["extra"]["transitions"], {"failure -> serial:passed": 1})

    def test_rejects_missing_out_of_focus_and_duplicate_results(self):
        import io
        oof_xml = b"""<testsuite>
          <testcase name="[It] a" status="skipped" time="0"><skipped message="skipped"/></testcase>
          <testcase name="[It] b" status="pending" time="0"><skipped message="pending"/></testcase>
          <testcase name="[It] c" status="passed" time="1.0"/>
        </testsuite>"""
        for missing_name in ("a", "b", "not-there"):
            with self.assertRaisesRegex(ValueError, "missing"):
                self.report.results("r", [missing_name], io.BytesIO(oof_xml))

        dup_xml = b"""<testsuite>
          <testcase name="[It] c" status="failed" time="1.0"><failure>boom</failure></testcase>
          <testcase name="[It] c" status="passed" time="1.0"/>
        </testsuite>"""
        with self.assertRaisesRegex(ValueError, "duplicate case"):
            self.report.results("r", ["c"], io.BytesIO(dup_xml))

        valid_xml = b'<testsuite><testcase name="[It] c" status="passed" time="1.0"/></testsuite>'
        for bad_names in ([], [""], [" c"], ["c "]):
            with self.assertRaises(ValueError):
                self.report.results("r", bad_names, io.BytesIO(valid_xml))

        with self.assertRaisesRegex(ValueError, "duplicate cases across runs"):
            self.report.collect([("a", ["c"], io.BytesIO(valid_xml)), ("b", ["c"], io.BytesIO(valid_xml))])

        with self.assertRaisesRegex(ValueError, "not in base runs"):
            self.report.collect(
                [("orig", ["c"], io.BytesIO(valid_xml))],
                [("serial", ["other"], io.BytesIO(b'<testsuite><testcase name="[It] other" status="passed" time="1.0"/></testsuite>'))],
            )

        with self.assertRaisesRegex(ValueError, "duplicate cases in rerun stage"):
            self.report.collect(
                [("orig", ["c"], io.BytesIO(valid_xml))],
                [("serial", ["c"], io.BytesIO(valid_xml)), ("serial", ["c"], io.BytesIO(valid_xml))],
            )

        with self.assertRaisesRegex(ValueError, "chronological order"):
            self.report.collect(
                [("orig", ["c"], io.BytesIO(valid_xml))],
                [
                    ("serial", ["c"], io.BytesIO(valid_xml)),
                    ("patched", ["c"], io.BytesIO(valid_xml)),
                    ("serial", ["c"], io.BytesIO(valid_xml)),
                ],
            )

        with self.assertRaisesRegex(ValueError, "reserved column"):
            self.report.collect([("orig", ["c"], io.BytesIO(valid_xml))], [("status", ["c"], io.BytesIO(valid_xml))])

    def test_avoids_false_passes(self):
        import io
        for xml, msg in [
            (b'<testsuite><properties><property name="DryRun" value="true"/></properties>'
             b'<testcase name="[It] a" status="passed" time="1.0"/></testsuite>', "dry run"),
            (b'<testsuite><properties><property name="FlakeAttempts" value="2"/></properties>'
             b'<testcase name="[It] a" status="passed" time="1.0"/></testsuite>', "flake retries"),
            (b'<testsuite><properties><property name="SpecialSuiteFailureReason" value="aborted"/></properties>'
             b'<testcase name="[It] a" status="passed" time="1.0"/></testsuite>', "suite failure"),
            (b'<testsuite><testcase name="[SynchronizedBeforeSuite]" status="failed" time="0.1"><failure>bad</failure></testcase>'
             b'<testcase name="[It] a" status="passed" time="1.0"/></testsuite>', "suite lifecycle failure"),
            (b'<testsuite><testcase name="[It] a" time="1.0"/></testsuite>', "missing final status"),
            (b'<testsuite><testcase name="[It] a" status="passed" time="0"/></testsuite>', "non-positive duration"),
            (b'<testsuite><testcase name="[It] a" status="passed" time="-1"/></testsuite>', "invalid duration"),
            (b'<testsuite><testcase name="a" status="passed" time="1.0"/></testsuite>', "missing"),
        ]:
            with self.assertRaisesRegex(ValueError, msg, msg=xml.decode()):
                self.report.results("r", ["a"], io.BytesIO(xml))

        # Child failure/error/skipped or failing status attr always override status="passed" and skipped.
        conflict_xml = b"""<testsuite>
          <testcase name="[It] p_fail" status="passed" time="1.0"><failure>boom</failure></testcase>
          <testcase name="[It] p_err" status="passed" time="1.0"><error>err</error></testcase>
          <testcase name="[It] p_skip" status="passed" time="1.0"><skipped message="skipped - Driver local doesn't support RWX"/></testcase>
          <testcase name="[It] timeout_skip" status="timedout" time="1.0"><skipped message="skipped - ignored"/></testcase>
          <testcase name="[It] versioned [kubelet: [>=1.36]]" status="passed" time="2.0"/>
        </testsuite>"""
        rows = self.report.results("r", ["p_fail", "p_err", "p_skip", "timeout_skip", "versioned"], io.BytesIO(conflict_xml))
        self.assertEqual(rows["p_fail"]["status"], "failure")
        self.assertEqual(rows["p_err"]["status"], "error")
        self.assertEqual(rows["p_skip"]["status"], "skipped")
        self.assertEqual(rows["p_skip"]["category"], "no-rwx")
        self.assertEqual(rows["timeout_skip"]["status"], "failure")
        self.assertEqual(rows["versioned"]["status"], "passed")

    def test_rerun_regressions_and_skip_cannot_clear_failure(self):
        import io
        base_xml = b"""<testsuite>
          <testcase name="[It] fail_then_skip" status="failed" time="1.0"><failure>boom</failure></testcase>
          <testcase name="[It] pass_then_fail" status="passed" time="1.0"/>
          <testcase name="[It] pass_then_skip" status="passed" time="1.0"/>
          <testcase name="[It] flip_back" status="failed" time="1.0"><failure>boom</failure></testcase>
        </testsuite>"""
        r1_xml = b"""<testsuite>
          <testcase name="[It] fail_then_skip" status="skipped" time="0.5"><skipped message="skipped - Driver local doesn't support RWX"/></testcase>
          <testcase name="[It] pass_then_fail" status="failed" time="1.0"><failure>regressed</failure></testcase>
          <testcase name="[It] pass_then_skip" status="skipped" time="0.5"><skipped message="skipped - Driver local doesn't support RWX"/></testcase>
          <testcase name="[It] flip_back" status="passed" time="1.0"/>
        </testsuite>"""
        r2_xml = b"""<testsuite>
          <testcase name="[It] flip_back" status="failed" time="1.0"><failure>regressed again</failure></testcase>
        </testsuite>"""
        names = ["fail_then_skip", "pass_then_fail", "pass_then_skip", "flip_back"]
        rows, stages = self.report.collect(
            [("extra", names, io.BytesIO(base_xml))],
            [("serial", names, io.BytesIO(r1_xml)), ("patched", ["flip_back"], io.BytesIO(r2_xml))],
        )
        by_name = {r["test"]: r for r in rows}
        self.assertEqual(self.report.final_status(by_name["fail_then_skip"], stages), "failure")
        self.assertEqual(self.report.final_status(by_name["pass_then_fail"], stages), "failure")
        self.assertEqual(self.report.final_status(by_name["pass_then_skip"], stages), "skipped")
        self.assertEqual(self.report.final_status(by_name["flip_back"], stages), "failure")
        summary = self.report.summarize(rows, stages)
        self.assertEqual(summary["unresolved_failures"], 3)
        self.assertEqual(summary["runs"]["extra"]["final"], {"failure": 3, "skipped": 1})
        self.assertIn("failure -> serial:skipped (unresolved:failure)", summary["runs"]["extra"]["transitions"])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nf = root / "names.txt"
            nf.write_text("\n".join(names) + "\n", encoding="utf-8")
            (root / "base.xml").write_bytes(base_xml)
            (root / "r1.xml").write_bytes(r1_xml)
            (root / "r2.xml").write_bytes(r2_xml)
            (root / "flip.txt").write_text("flip_back\n", encoding="utf-8")
            rc = self.report.main([
                "--run", "extra", str(nf), str(root / "base.xml"),
                "--rerun", "serial", str(nf), str(root / "r1.xml"),
                "--rerun", "patched", str(root / "flip.txt"), str(root / "r2.xml"),
                "--out", str(root / "out.csv"),
                "--summary", str(root / "summary.json"),
            ])
            self.assertEqual(rc, 1)
            bad_rc = self.report.main([
                "--run", "extra", str(root / "flip.txt"), str(root / "r1.xml"),
                "--rerun", "serial", str(nf), str(root / "r1.xml"),
                "--out", str(root / "bad.csv"),
                "--summary", str(root / "bad.json"),
            ])
            self.assertEqual(bad_rc, 2)


class ScriptsTest(unittest.TestCase):
    def test_shared_lab_helpers_and_block_opt_in(self):
        for script in ("shared-block-handoff.sh", "nfs-recovery.sh", "install-local-snapshotter.sh"):
            self.assertEqual(sh("-n", os.path.join(HERE, script)).returncode, 0, script)
        block = testdriver("local-csi-block.testdriver.yaml")["caps"]
        self.assertTrue(block["block"] and block["singleNodeVolume"])
        self.assertFalse(block.get("RWX"))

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
                       "max-parallel", "schedule:", "workflow_dispatch:", "--fail-on-gap", '${FAIL_ON_GAP:+"$FAIL_ON_GAP"}'):
            self.assertIn(needle, wf)
        kt = re.search(r"89e7fd9a[0-9a-f]{56}", read(".github", "workflows", "e2e-extended.yml")).group(0)
        self.assertIn(kt, wf)
        self.assertTrue(re.search(r"\n  CSI_SANITY_VERSION: v5\.\d+\.\d+ ", wf), "csi-sanity pin")
        self.assertIn('csi-test/v5/cmd/csi-sanity@$CSI_SANITY_VERSION"', wf)
        self.assertNotIn("@latest", wf)

    def test_every_schedule_picks_a_profile_with_its_own_queue(self):
        wf = read(".github", "workflows", "storage-e2e.yml")
        crons = re.findall(r'- cron: "([^"]+)"', wf)
        profiles = dict(re.findall(r"github\.event\.schedule == '([^']+)' && '([\w-]+)'", wf))
        self.assertEqual(sorted(crons), sorted(profiles))
        options, = re.findall(r"storage_profile:\n.*\n.*\n\s+options: \[(.*)\]", wf)
        self.assertEqual(sorted(profiles.values()), sorted(options.split(", ")))
        group, = re.findall(r"^  group: (.*)$", wf, re.M)
        self.assertTrue(group.endswith("-${{ inputs.storage_profile || github.event.schedule || 'filesystem' }}"), group)
        self.assertIn("needs.resolve.outputs.profile == 'filesystem'", wf)


class BlockFencingTests(unittest.TestCase):
    controller = load(os.path.join(HERE, "block-failover.py"), "block_failover")

    def test_fence_requires_exit_before_flush(self):
        from unittest.mock import Mock, patch
        calls = Mock()
        calls.exporter.poll.return_value = None
        with patch.object(os, "fdatasync", calls.flush):
            self.controller.fence(calls.exporter, 42, 5)
        self.assertEqual([call[0] for call in calls.mock_calls],
                         ["exporter.poll", "exporter.terminate", "exporter.wait", "flush"])
        calls.flush.assert_called_once_with(42)

    def test_stalled_fence_or_failed_flush_must_not_promote(self):
        from unittest.mock import Mock, patch
        exporter = Mock()
        exporter.poll.return_value = None
        exporter.wait.side_effect = subprocess.TimeoutExpired("qemu-nbd", 5)
        with patch.object(os, "fdatasync") as flush:
            with self.assertRaises(subprocess.TimeoutExpired):
                self.controller.fence(exporter, 42, 5)
            flush.assert_not_called()
            exporter.wait.side_effect = None
            flush.side_effect = OSError("flush failed")
            with self.assertRaises(OSError):
                self.controller.fence(exporter, 42, 5)

    def observe(self, events):
        from unittest.mock import patch
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as stream, patch.object(self.controller, "event"):
            with os.fdopen(writer, "wb") as out:
                out.write(events)
            return self.controller.observe(stream, "active", 2, 2, 8)

    def test_stale_epoch_cannot_advance_sequence(self):
        result = self.observe(b"RK-RECOVER active old 8\nRK-COMMIT old 9\n")
        self.assertEqual(result, ("disconnect", 8))
        result = self.observe(b"RK-RECOVER active old 9\r\nRK-COMMIT active 10\r\n")
        self.assertEqual(result, ("disconnect", 10))

    def test_no_rollback_or_false_heartbeats(self):
        for events in (b"RK-RECOVER active old 7\n", b"RK-COMMIT active 9\n",
                       b"RK-RECOVER active old 8\nRK-COMMIT active 8\n",
                       b"RK-RECOVER active old 8\nRK-COMMIT active 11\n"):
            with self.subTest(events=events), self.assertRaises(RuntimeError):
                self.observe(events)


class ReplicationTests(unittest.TestCase):
    volume = load(os.path.join(HERE, "replicated-volume.py"), "replicated_volume")
    failover = load(os.path.join(HERE, "ceph-failover.py"), "ceph_failover")

    def test_rejoin_checks_health_while_client_is_blocked(self):
        from threading import Event
        from unittest.mock import patch
        order = []
        started, clean = Event(), Event()

        def execute(*args):
            if "FragmentPath" in args:
                return "/run/systemd/transient/rk-osd-2.service"
            if "ActiveState" in args:
                return "failed"
            order.append(args[2])

        def measure():
            order.append("measure")
            started.set()
            self.assertTrue(clean.wait(3), "health probe blocked behind client")
            raise RuntimeError("slow write")

        def recovered():
            self.assertTrue(started.wait(3), "client blocked behind health probe")
            order.append("clean")
            clean.set()

        with (patch.object(self.failover, "run", side_effect=execute),
              patch.object(self.failover, "healthy", return_value=True),
              patch.object(self.failover, "wait_clean", side_effect=recovered)):
            with self.assertRaisesRegex(RuntimeError, "slow write"):
                with self.failover.crash("osd", 2, measure):
                    order.append("degraded")
            self.assertEqual(order, ["kill", "degraded", "start", "measure", "clean"])
            order.clear()
            with self.assertRaisesRegex(RuntimeError, "failed sample"):
                with self.failover.crash("osd", 2, measure):
                    raise RuntimeError("failed sample")
            self.assertEqual(order, ["kill", "start", "clean"])

    def test_rejoin_waits_for_clean_if_client_cannot_start(self):
        from unittest.mock import patch
        with (patch.object(self.failover, "run", side_effect=[
                "/run/systemd/transient/rk-osd-2.service", "", "failed", ""]),
              patch.object(self.failover, "healthy", return_value=True),
              patch.object(self.failover, "ThreadPoolExecutor") as executor,
              patch.object(self.failover, "wait_clean") as recovered):
            executor.return_value.__enter__.return_value.submit.side_effect = RuntimeError("busy")
            with self.assertRaisesRegex(RuntimeError, "busy"):
                with self.failover.crash("osd", 2, lambda: None):
                    pass
            recovered.assert_called_once()

    def test_rejoin_rechecks_health_after_client_finishes(self):
        from unittest.mock import Mock, patch
        measure = Mock()
        with (patch.object(self.failover, "run", side_effect=[
                "/run/systemd/transient/rk-osd-2.service", "", "failed", ""]),
              patch.object(self.failover, "healthy", side_effect=[True, False]),
              patch.object(self.failover, "wait_clean") as recovered):
            with self.assertRaisesRegex(RuntimeError, "degraded during rejoin"):
                with self.failover.crash("osd", 2, measure):
                    pass
            recovered.assert_called_once()
            measure.assert_called_once()

    def test_rejoin_refuses_fault_when_baseline_writes_degrade_health(self):
        from unittest.mock import patch
        with (patch.object(self.failover, "run"),
              patch.object(self.failover, "wait_clean") as ready,
              patch.object(self.failover, "measure_phase") as measure,
              patch.object(self.failover, "healthy", return_value=False),
              patch.object(self.failover, "crash") as crash):
            with self.assertRaisesRegex(RuntimeError, "baseline measurement"):
                self.failover.rejoin()
            ready.assert_called_once()
            measure.assert_called_once_with("healthy")
            crash.assert_not_called()

    def test_rejoin_requires_matching_reads_and_final_health(self):
        from unittest.mock import patch, MagicMock
        for digest, healthy in [("different", True), ("expected", False), ("expected", True)]:
            commands = []

            def execute(*args):
                commands.append(args)
                if "sha256sum" in args:
                    return digest if args[1] == "rkB" else "expected"

            with (patch.object(self.failover, "run", side_effect=execute),
                  patch.object(self.failover, "wait_clean"),
                  patch.object(self.failover, "crash", return_value=MagicMock()),
                  patch.object(self.failover, "measure_phase"),
                  patch.object(self.failover, "healthy", side_effect=[True, healthy])):
                ok = healthy and digest == "expected"
                if ok:
                    self.failover.rejoin()
                else:
                    with self.assertRaises(RuntimeError):
                        self.failover.rejoin()
                self.assertEqual(any("rm" in c for c in commands), ok)
                self.assertTrue(any("conv=fsync,excl" in c for c in commands))

    def test_prebound_shared_volume(self):
        nodes = ["client-a", "client-b"]
        pv, claim = self.volume.manifests(nodes, "team", "share", 256)
        spec = pv["spec"]
        self.assertEqual(spec["claimRef"], claim["metadata"])
        self.assertEqual(claim["spec"]["volumeName"], pv["metadata"]["name"])
        self.assertEqual(spec["persistentVolumeReclaimPolicy"], "Retain")
        self.assertEqual(spec["local"]["path"], "/mnt/share/data")
        self.assertEqual(spec["capacity"], {"storage": "256Mi"})
        self.assertEqual(claim["spec"]["resources"]["requests"], spec["capacity"])
        for obj in (pv, claim):
            self.assertEqual(obj["spec"]["storageClassName"], "")
            self.assertEqual(obj["spec"]["accessModes"], ["ReadWriteMany"])
        self.assertEqual(spec["nodeAffinity"]["required"]["nodeSelectorTerms"], [
            {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": nodes}]}
        ])

    def test_invalid_clients_paths_and_capacity(self):
        for nodes in ([], ["a"], ["a", "a"], ["a", ""], ["a", "b/c"]):
            with self.assertRaises(ValueError):
                self.volume.manifests(nodes, "team", "share", 1)
        for name, size in (("../other", 1), ("share", 0), ("share", -1)):
            with self.assertRaises(ValueError):
                self.volume.manifests(["a", "b"], "team", name, size)

    def test_no_second_fault_before_full_recovery(self):
        status = {"pgmap": {"num_pgs": 25, "pgs_by_state": [{"state_name": "active+clean", "count": 25}]},
                  "health": {"status": "HEALTH_OK"}, "quorum_names": ["a", "b", "c"],
                  "fsmap": {"up": 1, "up:standby": 1},
                  "osdmap": {"num_up_osds": 3, "num_in_osds": 3}}
        self.assertTrue(self.failover.complete(status))
        for missing in status:
            self.assertFalse(self.failover.complete({k: v for k, v in status.items() if k != missing}))
        for field, degraded in [
            ("quorum_names", ["a", "b"]), ("fsmap", {"up": 1}),
            ("health", {"status": "HEALTH_WARN"}),
            ("osdmap", {"num_up_osds": 2, "num_in_osds": 3}),
            ("pgmap", {"pgs_by_state": []}),
            ("pgmap", {"num_pgs": 25, "pgs_by_state": [{"state_name": "active+clean", "count": 24}]}),
            ("pgmap", {"num_pgs": 25, "pgs_by_state": [{"state_name": "active+degraded", "count": 25}]}),
        ]:
            self.assertFalse(self.failover.complete({**status, field: degraded}), field)

    def test_recovery_retries_monitor_timeout_within_deadline(self):
        from unittest.mock import call, patch
        timeout = subprocess.TimeoutExpired("ceph", 40)
        with (patch.object(self.failover, "time") as clock,
              patch.object(self.failover, "ceph", side_effect=[timeout, {}, "clean"]) as probe,
              patch.object(self.failover, "complete", side_effect=lambda s: s == "clean")):
            clock.monotonic.side_effect = [0, 41, 55]
            self.failover.check_recovery(iter(["modify", "modify"]), 60)
            self.assertEqual(probe.call_args_list, [call("status", timeout=t) for t in (40, 19, 5)])

    def test_remote_monitor_event_wakes_recovery_after_banner(self):
        from unittest.mock import patch
        with (patch.object(self.failover.subprocess, "Popen") as launch,
              patch.object(self.failover, "check_recovery") as check):
            watch = launch.return_value.__enter__.return_value
            watch.stdout = iter(["  cluster:", "    health: HEALTH_OK", "2026-12-30 mon.a event"])
            self.failover.wait_clean()
            self.assertEqual(launch.call_args.args[0][-2:], ["ceph", "-w"])
            self.assertEqual(list(check.call_args.args[0]), ["2026-12-30 mon.a event"])
            watch.terminate.assert_called_once()

    def test_quiet_recovery_gets_a_final_bounded_probe(self):
        from unittest.mock import patch
        with (patch.object(self.failover, "time") as clock,
              patch.object(self.failover, "ceph") as probe):
            probe.side_effect = [{}, {"health": {"checks": {"BLUESTORE_SLOW_OP_ALERT": {}}}}]
            clock.monotonic.side_effect = [0, 170]
            with self.assertRaisesRegex(RuntimeError, "BLUESTORE_SLOW_OP_ALERT"):
                self.failover.check_recovery(iter([]), 180)
            self.assertEqual(probe.call_count, 2)
            probe.assert_called_with("status", timeout=10)

    def test_recovery_rejects_timeout_and_buffered_events_after_deadline(self):
        from unittest.mock import patch
        with (patch.object(self.failover, "time") as clock,
              patch.object(self.failover, "ceph", side_effect=subprocess.TimeoutExpired("ceph", 3)) as probe):
            clock.monotonic.side_effect = [57, 60]
            with self.assertRaisesRegex(RuntimeError, "fully replicated"):
                self.failover.check_recovery(iter(["modify", "modify"]), 60)
            probe.assert_called_once_with("status", timeout=3)

    def test_offline_requires_majority_and_replacement_primaries(self):
        from unittest.mock import Mock
        drill = load(os.path.join(HERE, "ceph-cross.py"), "ceph_cross")
        with tempfile.TemporaryDirectory() as tmp:
            drill.state = pathlib.Path(tmp) / "state"
            drill.state.write_text(json.dumps(["value", "/share/probe", "obj"]))
            for mds, quorum, replicas, primary, valid in [
                ("a", ["a", "b"], [1, 0], 1, True),
                ("b", ["a", "b"], [1, 0], 1, False),
                ("a", ["a"], [1, 0], 1, False),
                ("a", ["a", "b"], [0, 2], 0, False),
                ("a", ["a", "b"], [0, 1], -1, False),
            ]:
                drill.pod = Mock(side_effect=["value", "value-after"])
                drill.write = Mock()
                drill.active_mds = Mock(return_value=mds)
                drill.ceph = Mock(side_effect=[{"quorum_names": quorum},
                                              {"acting": replicas, "acting_primary": primary}])
                if valid:
                    drill.verify(False)
                else:
                    with self.assertRaises(RuntimeError):
                        drill.verify(False)

    def test_three_guest_failover(self):
        from unittest.mock import Mock
        drill = load(os.path.join(HERE, "ceph-cross.py"), "ceph_three")
        with tempfile.TemporaryDirectory() as tmp:
            drill.state = pathlib.Path(tmp) / "state"
            for missing in range(3):
                survivors = sorted({0, 1, 2} - {missing})
                quorum = ["abc"[i] for i in survivors]
                drill.state.write_text(json.dumps(["token", "/share/probe", "obj", missing]))
                drill.pod = Mock(side_effect=["token", "token-after"])
                drill.write = Mock()
                drill.active_mds = Mock(return_value=quorum[0])
                drill.ceph = Mock(side_effect=[{"quorum_names": quorum},
                                               {"acting": survivors, "acting_primary": survivors[0]}])
                drill.verify(False)
                drill.pod = Mock(side_effect=["token", "token-after"])
                drill.ceph = Mock(side_effect=[{"quorum_names": quorum},
                                               {"acting": survivors, "acting_primary": missing}])
                with self.assertRaises(RuntimeError):
                    drill.verify(False)

    def test_raw_disk_stats_distinguish_write_through_from_missing_data(self):
        latency = load(os.path.join(HERE, "ceph-latency.py"), "ceph_latency")
        start = ("vdc", "write through", [1] * 17)
        stats = [1] * 17
        stats[4], stats[7] = 5, 31
        row = latency.device_delta(start, ("vdc", "write through", stats))
        self.assertEqual(row["write_mean_ms"], 7.5)
        self.assertEqual(row["flush_count"], 0)
        self.assertIsNone(row["flush_mean_ms"])
        stats[15], stats[16] = 3, 15
        row = latency.device_delta(start, ("vdc", "write through", stats))
        self.assertEqual(row["flush_mean_ms"], 7)
        for end in [("vde", "write through", stats), ("vdc", "write back", stats),
                    ("vdc", "write through", stats[:15]), ("vdc", "write through", [0] * 17)]:
            with self.assertRaises(ValueError):
                latency.device_delta(start, end)

    def test_commit_delta(self):
        latency = load(os.path.join(HERE, "ceph-latency.py"), "ceph_latency")
        start = {"avgcount": 100, "sum": 20}
        self.assertEqual(latency.mean_ms(start, {"avgcount": 104, "sum": 21}), 250)
        for end in (start, {"avgcount": 101, "sum": 1}, {"avgcount": 1, "sum": 21}):
            with self.assertRaises(ValueError):
                latency.mean_ms(start, end)

    def test_profile_experiment_restores_all_local_osds(self):
        from unittest.mock import patch
        latency = load(os.path.join(HERE, "ceph-latency.py"), "ceph_latency")
        for failure in ("none", "partial", "writer"):
            modes = ["balanced"] * 3
            samples = []

            def profile(i, value=None):
                if value is not None:
                    modes[i] = value
                    if failure == "partial" and value == "high_client_ops" and i == 1:
                        raise RuntimeError("timeout after write")
                return modes[i]

            def writer(*args, **kwargs):
                self.assertEqual(len(set(modes)), 1)
                samples.append(modes[0])
                if failure == "writer" and modes[0] == "high_client_ops":
                    raise RuntimeError("measurement failed")
                return "{}"

            with (patch.object(latency, "profile", side_effect=profile),
                  patch.object(latency.subprocess, "check_output", side_effect=writer)):
                if failure == "none":
                    latency.compare_profiles(2)
                    self.assertEqual(samples, ["balanced", "high_client_ops", "high_client_ops", "balanced"])
                else:
                    with self.assertRaises(RuntimeError):
                        latency.compare_profiles(2)
                self.assertEqual(modes, ["balanced"] * 3)
                modes[2] = "custom"
                with self.assertRaisesRegex(RuntimeError, "expected three"):
                    latency.compare_profiles(2)
                self.assertEqual(modes, ["balanced", "balanced", "custom"])

    def test_durable_write_tail_uses_paired_write_and_sync(self):
        latency = load(os.path.join(HERE, "ceph-latency.py"), "ceph_latency")
        parts = latency.breakdown([20, 19, 18], [10, 18, 1])
        self.assertEqual(parts["write_max_ms"], 18)
        self.assertEqual(parts["sync_max_ms"], 17)
        self.assertEqual(parts["slowest"], {"index": 0, "write_ms": 10, "sync_ms": 10})
        for writes in ([], [2], [-1], [float("nan")]):
            with self.assertRaises(ValueError):
                latency.breakdown([1], writes)
        with tempfile.TemporaryDirectory() as tmp:
            result = json.loads(subprocess.check_output(
                [sys.executable, "-I", "-", "8", tmp], input=latency.writer, text=True))
            parts = latency.breakdown(result["samples"], result["writes"])
            self.assertEqual(parts["sync_count"], 8)
            self.assertEqual(os.listdir(tmp), [])

    def test_commit_distribution(self):
        latency = load(os.path.join(HERE, "ceph-latency.py"), "ceph_latency")
        self.assertEqual(latency.summary(list(range(64, 0, -1))),
                         {"fsync_count": 64, "fsync_median_ms": 32.5,
                          "fsync_p95_ms": 61, "fsync_p99_ms": 64, "fsync_max_ms": 64})
        for invalid in ([], [-1], [float("nan")], [float("inf")]):
            with self.assertRaises(ValueError):
                latency.summary(invalid)

    def test_peer_disks_reserve_holes_without_mutating_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = pathlib.Path(tmp, "source")
            with src.open("wb") as f:
                f.seek(4 * 1024 * 1024 - 4)
                f.write(b"data")
            cmd = ["bash", os.path.join(HERE, "ceph-peer-disks.sh"), src, src]
            subprocess.run(cmd, cwd=tmp, check=True)
            for name in ("osd.raw", "mon.raw"):
                image = pathlib.Path(tmp, name)
                self.assertGreaterEqual(image.stat().st_blocks * 512, src.stat().st_size)
                self.assertEqual(image.read_bytes(), src.read_bytes())
                self.assertFalse(image.samefile(src))
            self.assertNotEqual(subprocess.run(cmd, cwd=tmp).returncode, 0)

    def test_peer_raw_allocation_flushes_and_defaults_to_sparse(self):
        script = os.path.join(HERE, "ceph-peer-disks.sh")
        for mode, expected in (("", "sparse,fsync"), ("initialized", "fsync"),
                               ("sparse", "sparse,fsync"), ("typo", None)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                (root / "source").write_bytes(b"metadata")
                for name, body in (("debugfs", "printf block"),
                                   ("dd", 'cat >/dev/null; echo "$*" > calls; truncate -s 5G data.raw.partial')):
                    fake = root / name
                    fake.write_text("#!/bin/sh\n" + body + "\n")
                    fake.chmod(0o700)
                env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"],
                           RK_CEPH_LAB_ALLOCATION=mode)
                result = subprocess.run(["bash", script, "--raw", "source", "source"],
                                        cwd=tmp, env=env)
                if expected is None:
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(list(root.glob("*.raw*")))
                    continue
                self.assertEqual(result.returncode, 0)
                self.assertIn("conv=" + expected, (root / "calls").read_text().split())

    def test_peer_raw_export_refuses_short_or_preexisting_data(self):
        script = os.path.join(HERE, "ceph-peer-disks.sh")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "source").write_bytes(b"metadata")
            debugfs = root / "debugfs"
            debugfs.write_text("#!/bin/sh\nprintf short")
            debugfs.chmod(0o700)
            env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])
            cmd = ["bash", script, "--raw", "source", "source"]
            self.assertNotEqual(subprocess.run(cmd, cwd=tmp, env=env).returncode, 0)
            self.assertFalse((root / "osd.raw").exists())
            self.assertFalse((root / "data.raw").exists())
            for partial in root.glob("*.partial"):
                partial.unlink()
            (root / "data.raw").symlink_to("source")
            self.assertNotEqual(subprocess.run(cmd, cwd=tmp, env=env).returncode, 0)
            self.assertEqual((root / "source").read_bytes(), b"metadata")

    def test_rejoin_mount_uses_only_the_returning_worker(self):
        script = os.path.join(HERE, "ceph-mount.sh")
        with tempfile.TemporaryDirectory() as tmp:
            def stub(name, body):
                path = pathlib.Path(tmp, name)
                path.write_text("#!/bin/sh\nset -eu\n" + body)
                path.chmod(0o700)

            stub("hostname", "echo rkextlab")
            stub("sudo", """
case "$*" in
  "ceph fs subvolume getpath rkfs rkshare") echo /volumes/_nogroup/rkshare/abc ;;
  "ceph mon dump -f json") echo '{"mons":[{"public_addrs":{"addrvec":[{"type":"v2","addr":"192.0.2.1:3300"}]}}]}' ;;
  *) exit 99 ;;
esac
""")
            stub("ssh", 'echo "$*"; cat >/dev/null')
            env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])
            for node in ("rkB", "rkC"):
                output = subprocess.check_output(["bash", script, "--rejoin", node],
                                                 stdin=subprocess.DEVNULL, env=env, text=True)
                self.assertEqual(output.splitlines(), [
                    f"{node} sudo bash -se -- rkshare{node.lower()} 192.0.2.1:3300 /volumes/_nogroup/rkshare/abc",
                    f"{node} sudo test -d /mnt/rkshare/data"])
            for flag, nodes in [("0", ["rkA", "rkB"]), ("1", ["rkA", "rkB", "rkC"])]:
                output = subprocess.check_output(["bash", script, "--restore"],
                                                 env=dict(env, RK_SECOND_WORKER=flag),
                                                 stdin=subprocess.DEVNULL, text=True)
                self.assertEqual([line.split()[0] for line in output.splitlines()], nodes * 2)
                self.assertNotIn("mkdir", output)
            for args in (["--rejoin", "rkA"], ["--rejoin"], ["--rejoin", "rkC", "rkB"],
                         ["--restore", "rkA"]):
                self.assertEqual(subprocess.run(["bash", script, *args], env=env).returncode, 2)

    def test_native_peer_console_and_machine(self):
        script = os.path.join(HERE, "ceph-peer-run.sh")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for f in ("osd.raw", "mon.raw", "kernel", "peer.gz"):
                (root / f).write_bytes(b"fixture")
            uname = root / "uname"
            uname.write_text('#!/bin/sh\ncase "$1" in -s) echo "$TEST_OS";; -m) echo "$TEST_ARCH";; esac\n')
            uname.chmod(0o700)
            with (root / "data.raw").open("xb") as f:
                f.truncate(5 * 1024**3)
            for system, arch, console in (("Linux", "aarch64", "ttyAMA0"),
                                          ("Linux", "x86_64", "ttyS0"),
                                          ("Darwin", "arm64", "ttyAMA0")):
                env = dict(os.environ, TEST_ARCH=arch, TEST_OS=system, PATH=tmp + os.pathsep + os.environ["PATH"],
                           QEMU="/bin/echo", PEER_ID="0")
                args = subprocess.check_output(["bash", script], cwd=tmp, env=env, text=True)
                self.assertIn("console=" + console, args)
                self.assertEqual("-machine virt,gic-version=3" in args, arch != "x86_64")
                self.assertIn("-accel hvf" if system == "Darwin" else "-accel kvm", args)
                backend = "threads" if system == "Darwin" else "native"
                self.assertEqual(args.count("cache=directsync,aio=" + backend), 3)

    def test_three_peer_disk_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(HERE, "ceph-peer-run.sh")
            for f in ("osd.raw", "mon.raw", "kernel", "peer.gz"):
                pathlib.Path(tmp, f).write_bytes(b"test")
            for i in range(3):
                env = dict(os.environ, PEER_ID=str(i), QEMU="/bin/echo")
                args = subprocess.check_output(["bash", script], cwd=tmp, env=env, text=True)
                self.assertEqual(args.count("cache=directsync,aio=native"), 2)
                self.assertIn("-smp 3 ", args)
                single = subprocess.check_output(["bash", script], cwd=tmp,
                            env=dict(env, PEER_CPUS="1"), text=True)
                self.assertIn("-smp 1 ", single)
                self.assertEqual(single.count("cache=directsync,aio=native"), 2)
                for invalid in ("0", "1,sockets=2"):
                    self.assertEqual(subprocess.run(["bash", script], cwd=tmp,
                                     env=dict(env, PEER_CPUS=invalid)).returncode, 2)
                self.assertNotIn("no-flush", args)
                for mode in ("unsafe", "writeback", "none,cache.no-flush=on"):
                    self.assertNotEqual(subprocess.run(["bash", script], cwd=tmp,
                                        env=dict(env, PEER_CACHE=mode)).returncode, 0)
                baseline = subprocess.check_output(["bash", script], cwd=tmp,
                            env=dict(env, PEER_CACHE="none"), text=True)
                self.assertEqual(baseline.count("cache=none,aio=native"), 2)
                self.assertIn("iothread=data,serial=rk-osd-" + str(i), args)
                self.assertIn("iothread=monitor,serial=rk-mon-" + str(i), args)
                self.assertIn("mac=52:54:00:de:ad:0" + str(i), args)
            env["PEER_ID"] = "3"
            self.assertNotEqual(subprocess.run(["bash", script], cwd=tmp, env=env).returncode, 0)
            env["PEER_ID"] = "2"
            data = pathlib.Path(tmp, "data.raw")
            data.touch()
            self.assertNotEqual(subprocess.run(["bash", script], cwd=tmp, env=env).returncode, 0)
            with data.open("wb") as f:
                f.truncate(5368709120)
            args = subprocess.check_output(["bash", script], cwd=tmp, env=env, text=True)
            self.assertEqual(args.count("cache=directsync,aio=native"), 3)
            self.assertIn("drive=blue,iothread=blue,serial=rk-data-2", args)
            self.assertLess(args.index("drive=mon,"), args.index("drive=blue,"))

    def test_lab_script_syntax(self):
        for script in ["compute-guest.sh", "compute-rejoin.sh", "compute-pack.sh", "physical-tunnel.sh",
                       "ceph-lab.sh", "ceph-mount.sh", "ceph-pods.sh", "ceph-reattach.sh",
                       "ceph-recovery.sh", "ceph-restore-init.sh", "ceph-peer-init.sh",
                       "ceph-peer-disks.sh", "ceph-peer-links.sh", "ceph-peer-pack.sh",
                       "ceph-peer-run.sh", "ceph-shared-dir.sh"]:
            subprocess.run(["bash", "-n", os.path.join(HERE, script)], check=True)


class DiskComparisonTests(unittest.TestCase):
    def test_resume_requires_real_monitor_majority(self):
        script = pathlib.Path(HERE, "ceph-lab.sh").read_text()
        fn = script[script.index("startup_quorum() {"):script.index("resume() {")]
        stub = '''
timeout() {
    [[ "$*" == "180 ceph quorum_status -f json" ]] || return 2
    printf '%s' "$REPLY_JSON"
    return "$REPLY_STATUS"
}
'''
        for members, status, ok in [
            (["a", "b", "c"], 0, True), (["b", "c"], 0, True),
            (["a"], 0, False), (["a", "a"], 0, False), (["a", "d"], 0, False),
            ("ab", 0, False), (["a", "b"], 124, False),
        ]:
            env = dict(os.environ, REPLY_JSON=json.dumps({"quorum_names": members}), REPLY_STATUS=str(status))
            result = subprocess.run(["bash", "-eo", "pipefail", "-c", stub + fn + "startup_quorum"],
                                    env=env, capture_output=True)
            self.assertEqual(result.returncode == 0, ok, (members, status, result.stderr))

    def test_raw_export_rejects_short_data_and_partial_queues(self):
        script = ["bash", os.path.join(HERE, "ceph-lab-disks.sh")]
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            for i in range(3, 6):
                (root / f"local{i}.raw").write_bytes(b"metadata")
            fake = root / "debugfs"
            fake.write_text("#!/bin/sh\nprintf truncated\n")
            fake.chmod(0o700)
            env = dict(os.environ, PATH=temp + os.pathsep + os.environ["PATH"])
            self.assertNotEqual(subprocess.run(script + ["prepare-raw", "."], cwd=temp, env=env).returncode, 0)
            self.assertFalse((root / "raw").exists())
            subprocess.run(script + ["prepare", "."], cwd=temp, check=True)
            (root / "raw/dedicated").touch()
            launch = script + ["run", "printf", "%s\\n"]
            for i in range(3, 6):
                self.assertNotEqual(subprocess.run(launch, cwd=temp).returncode, 0)
                with (root / f"raw/data{i}.raw").open("xb") as f:
                    f.truncate(5 * 1024**3)
            for policy in ("", "none", "directsync"):
                env = dict(os.environ, RK_CEPH_LAB_CACHE=policy)
                args = subprocess.check_output(launch, cwd=temp, text=True, env=env)
                self.assertEqual(args.count("serial=rk-data-"), 3)
                mode = policy or "directsync"
                self.assertEqual(args.count(f"cache={mode},aio=native"), 6)
                for i in range(3, 6):
                    self.assertIn(f"id=raw{i},format=raw,cache={mode},aio=native", args)
                    self.assertIn(f"drive=raw{i},iothread=dataio{i},serial=rk-data-{i}", args)
                self.assertNotIn("no-flush", args)

    def test_raw_allocation_keeps_fsync_and_rejects_unknown_modes(self):
        script = ["bash", os.path.join(HERE, "ceph-lab-disks.sh"), "prepare-raw", "."]
        for mode, expected in (("sparse", "sparse,fsync"), ("initialized", "fsync"),
                               ("typo", None)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                root = pathlib.Path(temp)
                for i in range(3, 6):
                    (root / f"local{i}.raw").write_bytes(b"metadata")
                for name, body in (("debugfs", "printf block"),
                                   ("dd", 'cat >/dev/null; echo "$*" >> calls; truncate -s 5G "${5#of=}"')):
                    fake = root / name
                    fake.write_text("#!/bin/sh\n" + body + "\n")
                    fake.chmod(0o700)
                env = dict(os.environ, PATH=temp + os.pathsep + os.environ["PATH"],
                           RK_CEPH_LAB_ALLOCATION=mode)
                result = subprocess.run(script, cwd=temp, env=env)
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((root / "raw").exists())
                    continue
                self.assertEqual(result.returncode, 0)
                calls = (root / "calls").read_text().splitlines()
                self.assertEqual(len(calls), 3)
                for call in calls:
                    self.assertIn("conv=" + expected, call.split())

    def test_lab_uses_independent_images_and_flush_capable_queues(self):
        script = ["bash", os.path.join(HERE, "ceph-lab-disks.sh")]
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            prepare = script + ["prepare", "."]
            for i in range(3, 6):
                (root / f"local{i}.raw").write_bytes(bytes([i]))
            subprocess.run(prepare, cwd=temp, check=True)
            self.assertNotEqual(subprocess.run(prepare, cwd=temp).returncode, 0)
            run = script + ["run", "printf", "%s\\n"]
            env = os.environ.copy()
            env.pop("RK_CEPH_LAB_CACHE", None)
            args = subprocess.check_output(run, cwd=temp, env=env, text=True)
            self.assertEqual(args.count("format=raw,cache=directsync,aio=native"), 3)
            self.assertNotIn("no-flush", args)
            baseline = subprocess.check_output(run, cwd=temp, text=True,
                                               env=dict(env, RK_CEPH_LAB_CACHE="none"))
            self.assertEqual(baseline.count("format=raw,cache=none,aio=native"), 3)
            for mode in ("unsafe", "none,cache.no-flush=on"):
                bad = subprocess.run(run, cwd=temp, env=dict(env, RK_CEPH_LAB_CACHE=mode))
                self.assertEqual(bad.returncode, 2)
            for i in range(3, 6):
                disk = root / "raw" / f"{i}.raw"
                self.assertEqual(disk.read_bytes(), bytes([i]))
                self.assertFalse(disk.samefile(root / f"local{i}.raw"))
                self.assertIn(f"drive=sc{i},iothread=io{i},serial=rk-local-{i}", args)
            disk.unlink()
            disk.symlink_to(root / "local5.raw")
            self.assertNotEqual(subprocess.run(run, cwd=temp).returncode, 0)

    def test_new_osd_allocation_never_replaces_existing_data(self):
        script = pathlib.Path(HERE, "ceph-lab.sh").read_text()
        function = script[script.index("create_block() {"):script.index("storage() {")]
        with tempfile.TemporaryDirectory() as temp:
            for mode in ["sparse", "initialized", "invalid"]:
                path = pathlib.Path(temp, mode)
                cmd = ["bash", "-ec", function + 'create_block "$1" 1', "bash", str(path)]
                env = dict(os.environ, RK_CEPH_LAB_ALLOCATION=mode)
                result = subprocess.run(cmd, env=env, capture_output=True)
                if mode == "invalid":
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(path.exists())
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(path.stat().st_size, 1024 * 1024)
                path.write_bytes(b"durable")
                self.assertNotEqual(subprocess.run(cmd, env=env, capture_output=True).returncode, 0)
                self.assertEqual(path.read_bytes(), b"durable")

    @unittest.skipUnless(hasattr(os, "posix_fallocate"), "requires POSIX allocation")
    def test_scratch_allocation_flushes_every_sample(self):
        from unittest.mock import patch
        latency = load(os.path.join(HERE, "ceph-latency.py"), "ceph_latency")
        with tempfile.TemporaryDirectory() as temp, patch.object(latency.os, "fsync") as flush:
            sentinel = pathlib.Path(temp) / "block"
            sentinel.write_bytes(b"untouched")
            result = latency.compare_allocation(temp, 2)
            self.assertEqual(set(result), {"sparse", "reserved", "overwrite"})
            for row in result.values():
                self.assertEqual(row["fsync_count"], 128)
            self.assertEqual(flush.call_count, 3 * (128 + 2))
            self.assertEqual(os.listdir(temp), ["block"])
            self.assertEqual(sentinel.read_bytes(), b"untouched")

    def test_refuses_same_device(self):
        latency = load(os.path.join(HERE, "ceph-latency.py"), "ceph_latency")
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "distinct"):
                latency.compare_disks(temp, temp, 2)
            self.assertFalse(os.listdir(temp))


class WorkloadFailoverTests(unittest.TestCase):
    check = load(os.path.join(HERE, "workload-check.py"), "workload_check")
    workload = load(os.path.join(HERE, "workload-failover.py"), "workload_failover")

    def test_manifest_permits_relocation(self):
        svc, deploy = self.workload.resources("rk2n-12345678-wk")
        spec = deploy["spec"]
        pod = spec["template"]["spec"]
        self.assertEqual(svc["spec"]["selector"], spec["template"]["metadata"]["labels"])
        self.assertEqual(spec["replicas"], 1)
        self.assertEqual(spec["strategy"]["type"], "Recreate")
        self.assertNotIn("nodeSelector", pod)
        self.assertEqual(set(pod["affinity"]["nodeAffinity"]),
                         {"preferredDuringSchedulingIgnoredDuringExecution"})
        self.assertEqual({t["key"].split("/")[1] for t in pod["tolerations"]
                          if t["effect"] == "NoExecute" and t["tolerationSeconds"] == 0},
                         {"not-ready", "unreachable"})
        with self.assertRaises(ValueError):
            self.workload.resources("production")

    def test_two_workers_exclude_control_plane(self):
        for worker in ("wk", "wk2"):
            _, deploy = self.workload.resources("rk2n-12345678-" + worker, workers_only=True)
            affinity = deploy["spec"]["template"]["spec"]["affinity"]["nodeAffinity"]
            required = affinity["requiredDuringSchedulingIgnoredDuringExecution"]
            match, = required["nodeSelectorTerms"][0]["matchExpressions"]
            self.assertEqual(match, {"key": "kubernetes.io/hostname", "operator": "In",
                                    "values": ["rk2n-12345678-wk", "rk2n-12345678-wk2"]})
        with self.assertRaises(ValueError):
            self.workload.resources("rk2n-12345678-cp", workers_only=True)

    def test_peer_boot_clock_uses_fastest_offset_and_handles_legacy_server(self):
        init = pathlib.Path(HERE, "ceph-peer-init.sh").read_text()
        snippet = init[init.index("sample=0"):init.index("osd_dir=")]
        snippet = snippet.replace("/usr/bin/date", "guest_date").replace("/run/clock", "clock")
        stub = """
        set -eu
        net=10.77.0 id=1
        guest_date() {
            if [ "$1" = -s ]; then echo "$2"; return; fi
            head -1 times
            sed -i '1d' times
        }
        nc() {
            head -1 replies
            sed -i '1d' replies
        }
        """
        for replies, times, expected in (
            ("200.1 3\n201.01 3\n202.1 3\n", "100\n101\n101\n101.02\n102\n103\n104\n", 204),
            ("200.5\n", "100\n101\n102\n", 202),
            ("200.5 99\n", "100\n101\n102\n", None),
            ("invalid\n", "100\n101\n102\n", None),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                pathlib.Path(tmp, "times").write_text(times)
                pathlib.Path(tmp, "replies").write_text(replies)
                result = subprocess.run(["sh", "-c", stub + snippet], cwd=tmp, capture_output=True, text=True)
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertAlmostEqual(float(result.stdout.removeprefix("@")), expected)

    def test_peer_latency_uses_qdev_and_keeps_tail_counts_separate(self):
        from unittest.mock import Mock
        latency = load(os.path.join(HERE, "ceph-peer-latency.py"), "peer_latency")
        drives = [{"device": name, "qdev": "/" + name} for name in ("osd", "mon", "blue")]
        call = Mock(side_effect=[{}, {"name": "other"}])
        with self.assertRaisesRegex(ValueError, "identity"):
            latency.measure(call, True)
        self.assertEqual(call.call_count, 2)
        call = Mock(side_effect=[{}, {"name": "rkpeer"}, drives, {}, {}, {}])
        latency.measure(call, True)
        call.assert_called_with("block-latency-histogram-set", id="/blue", boundaries=latency.LIMITS_NS)
        rows = []
        for drive in drives:
            stats = {}
            for op in ("rd", "wr", "flush"):
                bins = [0] * (len(latency.LIMITS_MS) + 1)
                if drive["device"] == "blue" and op == "wr":
                    bins[0], bins[latency.LIMITS_MS.index(1000) + 1], bins[-1] = 100, 2, 1
                stats[op + "_latency_histogram"] = {"bins": bins, "boundaries": latency.LIMITS_NS}
            rows.append(dict(drive, stats=stats))
        result = latency.report(rows)
        self.assertEqual(result["blue"]["wr"]["count"], 103)
        self.assertEqual(result["blue"]["wr"]["at_least_ms"][1000], 3)
        self.assertEqual(result["blue"]["wr"]["at_least_ms"][2000], 1)
        self.assertEqual(result["blue"]["flush"]["count"], 0)
        self.assertEqual(result["mon"]["wr"]["count"], 0)
        rows[0]["stats"].clear()
        with self.assertRaisesRegex(ValueError, "histogram"):
            latency.report(rows)

    def test_stop_checks_guest_before_quit(self):
        import socket
        script = os.path.join(HERE, "guest-stop.py")
        for name in ("other-vm", "rk-compute-rkB"):
            with tempfile.TemporaryDirectory(dir="/tmp") as tmp, socket.socket(socket.AF_UNIX) as server:
                server.settimeout(5)
                server.bind(os.path.join(tmp, "rkB.sock"))
                server.listen()
                with subprocess.Popen([sys.executable, script, "rkB"], cwd=tmp,
                                      stderr=subprocess.PIPE) as proc:
                    conn, _ = server.accept()
                    with conn, conn.makefile("rb") as stream:
                        conn.settimeout(5)
                        conn.sendall(b'{"QMP":{}}\n')
                        self.assertEqual(json.loads(stream.readline())["execute"], "qmp_capabilities")
                        conn.sendall(b'{"event":"RESET"}\n{"return":{}}\n')
                        self.assertEqual(json.loads(stream.readline())["execute"], "query-name")
                        conn.sendall((json.dumps({"return": {"name": name}}) + "\n").encode())
                        if name == "other-vm":
                            self.assertEqual(stream.readline(), b"")
                            self.assertIn(b"unexpected VM identity", proc.communicate(timeout=5)[1])
                        else:
                            self.assertEqual(json.loads(stream.readline())["execute"], "quit")
                            conn.sendall(b'{"return":{}}\n')
                            self.assertEqual(proc.wait(timeout=5), 0)

    def test_isolated_tunnel(self):
        script = os.path.join(HERE, "physical-tunnel.sh")
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, "ssh").symlink_to("/bin/echo")
            env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])
            for guest, port in [("0", 47990), ("1", 47991), ("2", 47992),
                                ("rkB", 47993), ("rkC", 47994)]:
                args = subprocess.check_output(["bash", script, guest, "user@host", "true"],
                                               env=env, text=True)
                self.assertIn(f"127.0.0.1:{port}:127.0.0.1:{port}", args)
                self.assertIn("ProxyCommand=socat STDIO TCP4:%h:%p,maxseg=900,nodelay", args)
                self.assertIn("ExitOnForwardFailure=yes", args)
                changed = subprocess.check_output(["bash", script, guest, "user@host", "true"],
                            env=dict(env, RK_DRIVER_PORT="27990"), text=True)
                self.assertIn(f"127.0.0.1:{port}:127.0.0.1:27990", changed)
            for bad in ("0", "65536", "80", "9000:host:80"):
                self.assertEqual(subprocess.run(["bash", script, "0", "user@host", "true"],
                                 env=dict(env, RK_DRIVER_PORT=bad)).returncode, 2)
            for guest in ("rkA", "3", "rkB;"):
                self.assertNotEqual(subprocess.run(["bash", script, guest, "user@host", "true"],
                                                    env=env).returncode, 0)

    def test_driver_overlay_is_private_and_has_an_independent_queue(self):
        cmd = ["bash", os.path.join(HERE, "ceph-peer-links.sh"), "/bin/echo"]
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "disk.qcow2").touch()
            (root / "link.qcow2").symlink_to("disk.qcow2")
            env = dict(os.environ, RK_DRIVER_OVERLAY="disk.qcow2")
            args = subprocess.check_output(cmd, cwd=tmp, env=env, text=True)
            self.assertIn("-object iothread,id=driverio", args)
            self.assertIn("drive=osdisk,iothread=driverio,bootindex=1", args)
            self.assertNotIn("no-flush", args)
            self.assertEqual(args.count("-netdev stream,"), 3)
            for path in ("missing.qcow2", "../disk.qcow2", "link.qcow2", "disk,cache=unsafe.qcow2"):
                self.assertEqual(subprocess.run(cmd, cwd=tmp, env=dict(env, RK_DRIVER_OVERLAY=path)).returncode, 2)

    def test_ceph_driver_links_keep_peer_order_and_refuse_existing_paths(self):
        cmd = ["bash", os.path.join(HERE, "ceph-peer-links.sh"), "/bin/echo", "-name", "lab"]
        with tempfile.TemporaryDirectory() as tmp:
            args = subprocess.check_output(cmd, cwd=tmp, text=True).split()
            self.assertEqual(args[:2], ["-name", "lab"])
            args = args[2:]
            for i in range(3):
                self.assertEqual(args[4*i+1], f"stream,id=l{i},server=on,addr.type=unix,addr.path={tmp}/l{i}.sock")
                self.assertIn(f"netdev=l{i},mac=52:54:00:de:da:0{i}", args[4*i+3])
            pathlib.Path(tmp).chmod(0o755)
            self.assertEqual(subprocess.run(cmd, cwd=tmp).returncode, 2)
            pathlib.Path(tmp).chmod(0o700)
            pathlib.Path(tmp, "l2.sock").symlink_to("missing")
            self.assertEqual(subprocess.run(cmd, cwd=tmp).returncode, 2)

    def test_ceph_stream_forwarding_and_peer_endpoint(self):
        import socket
        tunnel = os.path.join(HERE, "physical-tunnel.sh")
        peer = os.path.join(HERE, "ceph-peer-run.sh")
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as listener:
            root = pathlib.Path(tmp)
            path = str(root / "driver.sock")
            listener.bind(path)
            (root / "ssh").symlink_to("/bin/echo")
            for name in ("osd.raw", "mon.raw", "kernel", "peer.gz"):
                (root / name).write_bytes(b"test")
            env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"],
                       RK_DRIVER_SOCKET=path, QEMU="/bin/echo", PEER_ID="1")
            cmd = ["bash", tunnel, "1", "user@host", "true"]
            # Some sshd versions bind Unix forwards as root. Retain the
            # loopback option on that end without changing the driver.
            self.assertIn("127.0.0.1:47991:" + path,
                          subprocess.check_output(cmd, env=env, text=True))
            remote = dict(env, RK_PEER_SOCKET="/private/new.sock")
            self.assertIn("/private/new.sock:" + path,
                          subprocess.check_output(cmd, env=remote, text=True))
            args = subprocess.check_output(["bash", peer], cwd=tmp, text=True,
                                           env=dict(env, PEER_SOCKET=path))
            self.assertIn("stream,id=lan,server=off,addr.type=unix,addr.path=" + path, args)
            self.assertNotIn("connect=127.", args)
            (root / "link").symlink_to(path)
            for bad in ("", "relative", str(root / "link"), str(root / "kernel"),
                        "/tmp/a,server=on", "/tmp/a:22"):
                self.assertEqual(subprocess.run(cmd, env=dict(env, RK_DRIVER_SOCKET=bad)).returncode, 2)
                self.assertEqual(subprocess.run(["bash", peer], cwd=tmp,
                                 env=dict(env, PEER_SOCKET=bad)).returncode, 2)
            self.assertEqual(subprocess.run(cmd, env=dict(env, RK_DRIVER_PORT="27991")).returncode, 2)
            self.assertEqual(subprocess.run(cmd, env=dict(env, RK_PEER_SOCKET="/x:22")).returncode, 2)
            self.assertEqual(subprocess.run(["bash", peer], cwd=tmp,
                             env=dict(env, PEER_SOCKET=path, PEER_PORT="47991")).returncode, 2)

    def test_guest_uses_dedicated_root_and_socket(self):
        script = os.path.join(HERE, "compute-guest.sh")
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("kernel", "initrd", "rkB.raw", "rkC.raw"):
                pathlib.Path(tmp, name).write_bytes(b"fixture")
            for node, port in [("rkB", 47993), ("rkC", 47994)]:
                args = subprocess.check_output(["bash", script, node], cwd=tmp,
                          env=dict(os.environ, QEMU="/bin/echo"), text=True)
                self.assertIn("file=" + node + ".raw,", args)
                self.assertIn("unix:" + node + ".sock,", args)
                self.assertIn("connect=127.0.0.1:" + str(port), args)
                small = subprocess.check_output(["bash", script, node], cwd=tmp,
                        env=dict(os.environ, QEMU="/bin/echo", RK_COMPUTE_MEMORY_MIB="768"), text=True)
                self.assertIn("-m 768 ", small)
            for invalid in ("767", "4097", "1024,slots=9", "1G"):
                env = dict(os.environ, QEMU="/bin/echo", RK_COMPUTE_MEMORY_MIB=invalid)
                self.assertEqual(subprocess.run(["bash", script, "rkC"], cwd=tmp, env=env).returncode, 2)
            pathlib.Path(tmp, "rkB.pid").touch()
            for node in ("rkA", "rkB", "../rkC"):
                self.assertNotEqual(subprocess.run(["bash", script, node], cwd=tmp,
                                    env=dict(os.environ, QEMU="/bin/echo")).returncode, 0)

    def test_receipt_and_routing(self):
        pod = {"metadata": {"uid": "new"}, "spec": {"nodeName": "cp"},
               "status": {"conditions": [{"type": "Ready", "status": "True"}]}}
        old = {"uid": "old", "node": "wk", "service": "same"}
        route = {"conditions": {"ready": True}, "targetRef": {"uid": "new"}}
        stale = {"conditions": {"ready": False}, "targetRef": {"uid": "old"}}
        args = [[pod], "cp", "same", "new old", "new", old, [route, stale]]
        moved = self.check.verify(*args)
        self.assertEqual(moved["uid"], "new")
        self.assertEqual(self.check.verify(*args, recovered=moved), moved)
        for field in moved:
            with self.assertRaisesRegex(ValueError, "during recovery"):
                self.check.verify(*args, recovered={**moved, field: "changed"})
        with self.assertRaisesRegex(ValueError, "terminating"):
            self.check.verify(*args[:-1], [{**route, "conditions": {"terminating": True}}])
        for index, bad in [(0, [pod, pod]), (1, "wk"), (2, "changed"), (3, "new empty"),
                           (4, "old"), (6, []), (6, [route, route])]:
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.check.verify(*args[:index], bad, *args[index+1:])

    def test_storage_refuses_false_redundancy(self):
        osds = [{"osd": i, "public_addr": f"10.77.0.{i+2}:6801", "up": 1, "in": 1} for i in range(3)]
        pools = [{"pool_name": name, "pool": i, "size": 3, "min_size": 2, "pg_num": 1}
                 for i, name in enumerate(("rkdata", "rkmeta"))]
        groups = [{"pgid": f"{i}.0", "state": "active+clean", "acting": [0, 1, 2]}
                  for i in range(2)]
        report = {"osds": osds, "pools": pools}
        self.check.storage(report, list("abc"), groups, None)
        subnet = osds[0]["public_addr"].rsplit(".", 1)[0]
        local = [{**o, "public_addr": f"{subnet}.1:{6800+i}/123"} for i, o in enumerate(osds)]
        colocated = {**report, "osds": local}
        with self.assertRaisesRegex(ValueError, "independent peer"):
            self.check.storage(colocated, list("abc"), groups, None)
        self.check.storage(colocated, list("abc"), groups, None, local_osds=True)
        with self.assertRaisesRegex(ValueError, "physical storage"):
            self.check.storage(colocated, list("bc"), groups, 0, local_osds=True)
        for address in (f"{subnet}.1:6801/456", f"{subnet}.1:0", f"{subnet}.1:65536", f"{subnet}.2:6800"):
            local[0]["public_addr"] = address
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "distinct local"):
                self.check.storage(colocated, list("abc"), groups, None, local_osds=True)
        with self.assertRaises(ValueError):
            self.check.storage(report, list("abc"), [{**groups[0], "state": "active+clean+inconsistent"}, groups[1]], None)
        with self.assertRaises(ValueError):
            self.check.storage({**report, "pools": [{**pools[0], "pg_num": 2}, pools[1]]},
                               list("abc"), groups + [groups[0]], None)
        osds[0]["up"] = 0
        for group in groups:
            group.update(state="active+undersized+degraded", acting=[1, 2])
        self.check.storage(report, list("bc"), groups, 0)
        for target, key, value in [(osds[1], "in", 0), (groups[0], "acting", [1, 1, 2]),
                                   (groups[0], "acting", [1]), (groups[1], "state", "peering"),
                                   (osds[1], "public_addr", osds[2]["public_addr"]),
                                   (pools[0], "min_size", 1), (pools[1], "size", 2)]:
            original = target[key]
            target[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check.storage(report, list("bc"), groups, 0)
            target[key] = original


if __name__ == "__main__":
    unittest.main()
