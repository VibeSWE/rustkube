"""Offline tests. Use the real ledger, package reader, nightly analyzer and RC gates."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import tomllib
import unittest
import uuid
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import proof as p
import release
from proof import c, sq, package_rc as pk, rc

REPO = HERE.parents[1]
COMMIT = "a" * 40
IDS = sorted(p.ledger_ids(REPO / "conformance/ledger.toml"))
TOTAL = len(IDS)
REPORT = dict(status="passed", passed=TOTAL, total=TOTAL + 1, skipped=1, failed=0)


TAG = "v1.0.0"


def candidate(root, target=release.AMD64):
    """Build a tiny real multicall package, with non-executable fixture contents."""
    root.mkdir()
    payload = {name: name.encode() for name, _, _ in rc.SHIPPED_BINARIES}
    bins = {name: dict(package=name, bin=name, size_bytes=len(d), sha256=hashlib.sha256(d).hexdigest())
            for name, d in payload.items()}
    aliases = sorted(rc.MULTICALL_ALIASES)
    rid = f"{TAG}-{target}"
    manifest = dict(schema=rc.SCHEMA_VERSION, rc_id=rid, branch=f"refs/tags/{TAG}", commit=COMMIT,
                    builder="pre-built", profile="release", cargo_profile=dict(lto="fat", codegen_units=1),
                    binaries=bins, multicall_aliases=aliases, results_file="results.jsonl")
    c.save_json(root / "manifest.json", manifest)
    tar, sums = pk.build_tarball(rid, payload, 1, aliases)
    archive, sbom = root / f"rustkube-{rid}.tar.gz", root / f"rustkube-{rid}.cdx.json"
    archive.write_bytes(tar)
    (root / "SHA256SUMS").write_text(sums)
    c.save_json(sbom, pk.build_sbom(manifest, 'version=4\n[[package]]\nname="rustkube"\nversion="1.0.0"\n', 1))
    c.save_json(root / "package.json", dict(
        ok=True, rc_id=rid, commit=COMMIT, manifest_sha256=rc.load_manifest(root / "manifest.json")[1],
        artifact_digest=pk.artifact_digest(manifest), binaries=pk.binary_digests(manifest),
        multicall_aliases=aliases, tarball_sha256=sq.sha256_file(archive), sbom_sha256=sq.sha256_file(sbom)))
    shutil.copyfile(REPO / "conformance/ledger.toml", root / "ledger.toml")
    (root / "BUILDINFO.txt").write_text(
        f"commit={COMMIT}\nprofile=release\nproduct_version=1.0.0\nrustc=test\ncommand=build\n"
        f"release_tag={TAG}\ntarball_sha256={sq.sha256_file(archive)}\n")
    (root / "seed-label.txt").write_text("baseline\n")
    (root / "seed-results.tsv").write_text("".join(f"passed\ts00\t1\t{i}\t\n" for i in IDS))


def suite(number=1):
    suite = ET.Element("testsuite", tests=str(TOTAL + 1), skipped="1", errors="0", failures="0",
                       name="Kubernetes e2e suite", time="2800", timestamp=f"2026-01-01T0{number}:00:05")
    props = ET.SubElement(suite, "properties")
    for key, val in p.SUITE.items():
        ET.SubElement(props, "property", name=key, value=val)
    for name in IDS:
        ET.SubElement(suite, "testcase", name="[It] " + name, status="passed", time="1")
    other = ET.SubElement(suite, "testcase", name="[It] unrelated test", status="skipped")
    ET.SubElement(other, "skipped")
    return suite


def log():
    return (f'Starting e2e run "{uuid.uuid4()}" on Ginkgo node 1\nRan {TOTAL} of {TOTAL + 1} Specs\n'
            f"SUCCESS! -- {TOTAL} Passed | 0 Failed | 0 Pending | 1 Skipped\n")


def seal(run):
    (run / "SHA256SUMS").write_text(c.checksums(run))


def report(root, number):
    cand = root / "candidate"
    run = root / ("first" if number == 1 else "second")
    sub = run / p.SUB
    sub.mkdir(parents=True)
    ev = run / "evidence"
    ev.mkdir()
    cluster = f"cluster{number}"
    plan = {"run_id": cluster, **{k: [f"/opt/rk-cert-{COMMIT[:8]}/bin/{b}"] for k, b in
            [("server_argv", "rustkube-server-single"), ("rt_argv", "rustkube-anchor"), ("agent_argv", "rustkube")]}}
    c.save_json(ev / "cluster-plan.json", plan)
    c.save_json(ev / "coredns.json", {})
    (ev / "sonobuoy-results-e2e.txt").write_text(
        f"Plugin: e2e\nStatus: passed\nTotal: {TOTAL + 1}\nPassed: {TOTAL}\nFailed: 0\nSkipped: 1\n")
    versions = sq.load_json(sq.VERSIONS_FILE)
    images = sq.image_pins(versions)
    pins = [sq.sonobuoy_pin(versions, "linux/amd64"),
            sq.kubectl_pin(versions, sq.load_json(sq.SKEW_VERSIONS), "linux/amd64")]
    prod = c.product_fields(c.load_product(), "1.0.0")
    bins = {n: hashlib.sha256(b"rustkube").hexdigest() for n in sq.REQUIRED_BINS}
    for name in ("agent.sha256", "server.sha256"):
        (run / name).write_text("".join(f"{digest}  {n}\n" for n, digest in bins.items()))
    prov = dict(
        commit=COMMIT, manifest_sha256=rc.load_manifest(cand / "manifest.json")[1], build=c.read_build(cand),
        product=prod, harness_commit=COMMIT, harness_modified=False, github={}, binaries=bins,
        harness_files={n: sq.sha256_file(HERE / n) for n in c.RUNNER_FILES},
        server=dict(serverVersion=dict(gitCommit="rustkube", compiler="rustc", major="1", minor="38",
                                       gitVersion=c.K8S_VERSION)),
        nodes=dict(node_count=2, ready_count=2, nodes=[
            dict(name=f"rk2n-{cluster}-{role}", ready=True, taints=0) for role in ("cp", "wk")]),
        commands=dict(sonobuoy_run=c.sonobuoy_run_argv(images)), images=images,
        tools={pin.name: dict(binary_sha256=pin.binary_sha256, version=pin.version) for pin in pins},
        started=f"2026-01-01T0{number}:00:00Z", finished=f"2026-01-01T0{number}:50:00Z",
        status="complete", sonobuoy_run_exit=0, results_tarball_sha256=str(number) * 64)
    c.save_json(run / "provenance.json", prov)
    (sub / "PRODUCT.yaml").write_text(c.render_product_yaml(prod))
    (sub / "README.md").write_text(c.render_readme(prov, plan))
    (sub / "junit_01.xml").write_bytes(ET.tostring(suite(number)))
    (sub / "e2e.log").write_text(log())
    seal(run)
    return run


class SuiteTests(unittest.TestCase):
    def test_startup_diagnostic_excludes_command_output(self):
        import json
        script = Path(__file__).with_name("certify-2n.sh").read_text()
        code = script.split("<<'PYFAIL'\n", 1)[1].split("\nPYFAIL", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            src, dest = (Path(directory) / name for name in ("input", "output"))
            step = {"name": "server-ready", "status": "fail", "secs": 180}
            src.write_text(json.dumps({"checks": [{**step, "detail": "private"}], "plan": "private"}))
            result = subprocess.run([sys.executable, "-IB", "-", str(src), str(dest)],
                                    input=code, text=True, capture_output=True, check=True)
            self.assertEqual(json.loads(dest.read_text()), [step])
            self.assertIn("server-ready", result.stdout)
            self.assertNotIn("private", result.stdout + result.stderr)

    def test_freeze_requires_tool_versions_before_creating_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "manifest.json"
            manifest.write_text('{"rc_id":"test-x86_64-unknown-linux-gnu"}')
            for tool in ("rustc", "cargo"):
                for command in ("exit 7", "exit 0"):
                    with self.subTest(tool=tool, command=command):
                        for name in ("rustc", "cargo"):
                            stub = root / name
                            stub.write_text("#!/bin/sh\n" + (command if name == tool else f"echo {name} 1.0"))
                            stub.chmod(0o755)
                        out = root / "candidate"
                        r = subprocess.run(["bash", HERE / "freeze.sh", manifest, root, "1", out],
                                           cwd=REPO, capture_output=True,
                                           env=dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"]))
                        self.assertEqual(r.returncode, 7 if command == "exit 7" else 1, r.stderr)
                        self.assertFalse(out.exists())

    def test_require_matching_log_and_plugin(self):
        xml = ET.tostring(suite())
        with self.assertRaisesRegex(c.CertifyError, "e2e.log"):
            p.check_suite(xml, log().replace("SUCCESS!", "FAIL!"), set(IDS), REPORT)
        with self.assertRaisesRegex(c.CertifyError, "plugin"):
            p.check_suite(xml, log(), set(IDS), {**REPORT, "passed": TOTAL - 1})

    def test_failure_identified_before_generic_suite_marker(self):
        xml = suite()
        xml.find(".//property[@name='SuiteSucceeded']").set("value", "false")
        case = xml.find("testcase")
        case.set("status", "failed")
        ET.SubElement(case, "failure", message="private diagnostics")
        xml.set("failures", "1")
        with self.assertRaises(c.CertifyError) as exc:
            p.check_suite(ET.tostring(xml), log(), set(IDS), REPORT)
        self.assertIn(IDS[0], str(exc.exception))
        self.assertNotIn("private diagnostics", str(exc.exception))

    def test_require_unfiltered_serial_run(self):
        for name, value in (("DryRun", "true"), ("ParallelTotal", "2"), ("SkipStrings", "slow"),
                            ("FlakeAttempts", "2"), ("FocusStrings", "some"), ("SuiteSucceeded", "false")):
            xml = suite()
            xml.find(f".//property[@name='{name}']").set("value", value)
            with self.subTest(name=name), self.assertRaises(c.CertifyError):
                p.check_suite(ET.tostring(xml), log(), set(IDS), REPORT)

    def test_no_partial_duplicate_skipped_or_failed_test(self):
        for action in ("missing", "duplicate", "skipped", "failed", "interrupted"):
            xml = suite()
            a, b = xml.findall("testcase")[:2]
            if action == "missing":
                xml.remove(a)
            elif action == "duplicate":
                a.set("name", b.get("name"))
            else:
                a.set("status", action)
            with self.subTest(action=action), self.assertRaises(c.CertifyError):
                p.check_suite(ET.tostring(xml), log(), set(IDS), REPORT)

    def test_identifies_incomplete_plugin_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "results.tar"
            for content, error in [(None, "missing"), (b"  ", "empty")]:
                with tarfile.open(path, "w") as tar:
                    for name, data in (("e2e.log", b"log"), ("junit_01.xml", content)):
                        if data is not None:
                            member = tarfile.TarInfo(c.E2E_MEMBER_DIR + name)
                            member.size = len(data)
                            tar.addfile(member, io.BytesIO(data))
                with self.assertRaisesRegex(c.CertifyError, error + ".*junit_01.xml"):
                    c.read_e2e_members(path)

    def test_retrieve_only_original_e2e_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "results.tar"
            with tarfile.open(path, "w") as tar:
                for name in ("junit_01.xml", "e2e.log", "other"):
                    data = name.encode() + b"\r\n"
                    member = tarfile.TarInfo(c.E2E_MEMBER_DIR + name)
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))
            self.assertEqual(c.read_e2e_members(path), {n: n.encode() + b"\r\n" for n in ("junit_01.xml", "e2e.log")})
            with tarfile.open(path, "a") as tar:
                tar.addfile(tarfile.TarInfo(c.E2E_MEMBER_DIR + "e2e.log"))
            with self.assertRaisesRegex(c.CertifyError, "duplicate"):
                c.read_e2e_members(path)


class ProofTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cand = self.root / "candidate"
        candidate(self.cand)
        self.first = report(self.root, 1)
        self.second = report(self.root, 2)

    def cli(self, command, error=None):
        proc = subprocess.run([sys.executable, "-IB" + "O" * sys.flags.optimize, HERE / "proof.py", command,
                               "--commit", COMMIT, self.root], text=True, capture_output=True)
        if error:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(error, proc.stderr)
            if command == "pair":
                self.assertFalse((self.root / "qualification").exists())
        else:
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_pair_and_offline_replay(self):
        self.cli("pair")
        self.cli("verify")
        q = self.root / "qualification"
        verdict = sq.load_json(q / "proof.json")
        self.assertEqual(verdict["conformance-100"], "READY")
        for info in verdict["runs"]:
            self.assertEqual((info["passed"], info["regressions"], info["ginkgo_workers"]), (TOTAL, 0, 1))
            self.assertTrue(any("compacted away" in row["id"] for row in info["timing_sensitive"]))
        self.assertEqual(rc.rc_status(q / "manifest.json")["gates"]["conformance-100"]["counting_passes"], 2)
        self.assertEqual(p.ledger_ids(q / "ledger-proposed.toml"), set(IDS))
        (q / "results.jsonl").write_text("")
        seal(q)
        self.cli("verify", "qualification differs")

    def test_replayed_cluster_or_e2e_is_refused(self):
        shutil.copytree(self.first, self.second, dirs_exist_ok=True)
        self.cli("pair", "repeated evidence: cluster")
        report_path = self.second / p.SUB / "e2e.log"
        data = report_path.read_bytes()
        shutil.rmtree(self.second)
        report(self.root, 2)
        report_path.write_bytes(data)
        seal(self.second)
        self.cli("pair", "repeated evidence: e2e_run")

    def test_overlap_wrong_invocation_or_wrong_build(self):
        path = self.second / "provenance.json"
        original = path.read_bytes()
        for key, value, error in (("started", "2026-01-01T01:49:00Z", "overlap"),
                                  ("commands", {"sonobuoy_run": ["sonobuoy", "run"]}, "unmodified"),
                                  ("commit", "b" * 40, "provenance"),
                                  ("status", "failed", "did not finish"),
                                  ("binaries", {}, "different binaries")):
            with self.subTest(key=key):
                path.write_bytes(original)
                doc = sq.load_json(path)
                doc[key] = value
                c.save_json(path, doc)
                seal(self.second)
                self.cli("pair", error)

    def test_untrusted_inputs(self):
        (self.first / "agent.sha256").write_text("")
        self.cli("pair", "checksums differ")
        seal(self.first)
        self.cli("pair", "agent binary measurements")
        next(self.cand.glob("*.tar.gz")).write_bytes(b"different")
        self.cli("pair", "tarball digest")

    def test_release_must_ship_the_qualified_pair(self):
        self.cli("pair")
        readme = (self.second / p.SUB / "README.md").read_text()
        self.assertIn(f"releases/download/{TAG}/rustkube-{TAG}-conformance.zip", readme)
        self.assertIn(c.read_build(self.cand)["tarball_sha256"], readme)
        dist, arm = self.root / "dist", self.root / "arm"
        dist.mkdir()
        candidate(arm, release.REQUIRED[1])
        for src in (self.cand, arm):
            pkg = sq.load_json(src / "package.json")
            prefix = f"rustkube-{pkg['rc_id']}"
            for ext in ("tar.gz", "cdx.json", *release.FILES):
                filename = f"{prefix}.{ext}"
                shutil.copyfile(src / release.FILES.get(ext, filename), dist / filename)
            report_path = dist / f"{prefix}.qualify.json"
            c.save_json(report_path, dict(verdict="PARTIAL-PASS", rc=pkg, failures=[],
                                         artifact_digest=pkg["artifact_digest"]))
        def check():
            return release.check_files(self.root, dist, TAG, COMMIT)

        prefix = check()
        with self.assertRaisesRegex(c.CertifyError, "public proof layout"):
            (self.second / "extra-file").touch()
            check()
        (self.second / "extra-file").unlink()
        for ext in ("tar.gz", "cdx.json", "package.json", "rc-manifest.json", "SHA256SUMS"):
            path = dist / f"{prefix}.{ext}"
            data = path.read_bytes()
            with self.subTest(ext=ext), self.assertRaises(c.CertifyError):
                path.write_bytes(data + b" ")
                check()
            path.write_bytes(data)
        with self.assertRaisesRegex(c.CertifyError, "tagged candidate"):
            release.check_files(self.root, dist, "v1.0.0-rc.2", COMMIT)
        with self.assertRaisesRegex(c.CertifyError, "unexpected release files"):
            (dist / "orphan-musl.tar.gz").touch()
            check()
        (dist / "orphan-musl.tar.gz").unlink()
        with self.assertRaisesRegex(c.CertifyError, "qualification mismatch"):
            doc = sq.load_json(report_path)
            doc["verdict"] = "FAIL"
            c.save_json(report_path, doc)
            check()
        with self.assertRaisesRegex(c.CertifyError, "missing qualification"):
            report_path.unlink()
            check()

    def freeze(self, order=None):
        """Replace the candidate with the real freeze.sh output for the same package."""
        stubs, target, out = (self.root / name for name in ("stubs", "target", "frozen"))
        stubs.mkdir()
        for tool in ("rustc", "cargo"):
            (stubs / tool).write_text(f"#!/bin/sh\necho {tool} 1.0\n")
            (stubs / tool).chmod(0o755)
        (target / "idle-layout").mkdir(parents=True)
        if order is not None:
            (target / "idle-layout" / c.IDLE_ORDER).write_bytes(order)
        env = {k: v for k, v in os.environ.items() if not k.startswith("RUSTKUBE_")}
        env.update(PATH=f"{stubs}:{env['PATH']}", CARGO_TARGET_DIR=str(target))
        subprocess.run(["bash", HERE / "freeze.sh", self.cand / "manifest.json", self.cand, TAG[1:], out, TAG],
                       cwd=REPO, env=env, check=True, capture_output=True)
        # freeze.sh records this checkout's commit. The fixture package has its own.
        info = out / "BUILDINFO.txt"
        head, rest = info.read_text().split("\n", 1)
        self.assertRegex(head, "^commit=[0-9a-f]{40}$")
        info.write_text(f"commit={COMMIT}\n{rest}")
        for name in ("seed-label.txt", "seed-results.tsv", "ledger.toml"):
            shutil.copyfile(self.cand / name, out / name)
        for path in (self.cand, self.first, self.second):
            shutil.rmtree(path)
        out.rename(self.cand)
        for number in (1, 2):
            report(self.root, number)

    def build_from_readme(self):
        """Run the README's build commands from a source checkout with a stub build script."""
        readme = (self.second / p.SUB / "README.md").read_text()
        block = readme.split("    git clone ", 1)[1].split("\n", 1)[1].split("\n\n", 1)[0]
        src = Path(tempfile.mkdtemp(dir=self.root))
        (src / "scripts").mkdir()
        script = src / "scripts/build-release.sh"
        script.write_text('#!/bin/sh\ncase $RUSTKUBE_IDLE_LAYOUT in [01]) ;; *) cat "$RUSTKUBE_IDLE_LAYOUT" ;; esac\n')
        script.chmod(0o755)
        return subprocess.run(["bash", "-euc", textwrap.dedent(block)], cwd=src, text=True, capture_output=True,
                              env=dict(os.environ, CANDIDATE=str(self.cand)))

    def test_idle_layout_list_ships_with_its_build_instructions(self):
        self.freeze(b"first\nsecond\n")
        prefix = f"rustkube-{TAG}-{release.AMD64}"
        order = self.cand / c.IDLE_ORDER
        self.assertEqual(c.read_build(self.cand)["idle_layout_sha256"], sq.sha256_file(order))
        self.cli("pair")
        release.check_public_files(self.root, prefix)
        built = self.build_from_readme()
        self.assertEqual((built.returncode, built.stdout), (0, f"{c.IDLE_ORDER}: OK\nfirst\nsecond\n"), built.stderr)
        # A changed or missing list breaks the instructions. Every check must refuse it.
        order.write_bytes(b"other\n")
        self.cli("verify", "idle layout list digest mismatch")
        self.assertNotEqual(self.build_from_readme().returncode, 0)
        order.unlink()
        self.cli("verify", "idle layout list and build record disagree")
        with self.assertRaisesRegex(c.CertifyError, "public proof layout"):
            release.check_public_files(self.root, prefix)

    def test_build_without_idle_layout_list(self):
        self.freeze()
        self.assertNotIn("idle_layout_sha256", c.read_build(self.cand))
        self.cli("pair")
        release.check_public_files(self.root, f"rustkube-{TAG}-{release.AMD64}")
        self.assertNotIn(c.IDLE_ORDER, (self.second / p.SUB / "README.md").read_text())
        self.assertEqual(self.build_from_readme().returncode, 0)
        # An unrecorded list must not reach the public bundle.
        (self.cand / c.IDLE_ORDER).write_text("first\n")
        self.cli("verify", "idle layout list and build record disagree")
        with self.assertRaisesRegex(c.CertifyError, "public proof layout"):
            release.check_public_files(self.root, f"rustkube-{TAG}-{release.AMD64}")

    def test_readme_matches_the_proven_venue(self):
        readme = (self.second / p.SUB / "README.md").read_text()
        setup = f'sudo env RK_NSPAWN_DNS="{c.NSPAWN_DNS}" '
        self.assertIn(setup + "tools/nightly-conformance/setup-nspawn.sh", readme)
        self.assertIn(setup, (REPO / ".github/actions/serial-conformance/action.yml").read_text())
        # The README names one kubectl version for the nodes and the harness.
        kubectl = sq.kubectl_pin(sq.load_json(sq.VERSIONS_FILE), sq.load_json(sq.SKEW_VERSIONS), "linux/amd64")
        upstream = sq.load_json(REPO / "tools/kubectl-test-cmd/pins.json")["binaries"]["kubectl"]
        self.assertEqual((kubectl.version, kubectl.url, kubectl.sha256),
                         (c.K8S_VERSION, upstream["url"], upstream["sha256"]))
        self.assertIn(f"{kubectl.url} {kubectl.sha256} ",
                      (REPO / "tools/nightly-conformance/setup-node.sh").read_text())

    def test_incomplete_baseline_and_missing_confirmation(self):
        shutil.rmtree(self.second)
        self.cli("pair", "second")
        (self.cand / "seed-results.tsv").write_text("")
        self.cli("pair", "complete full-run baseline")

    def test_one_run_must_pass_before_confirmation(self):
        args = [sys.executable, "-IB", HERE / "proof.py", "check", "--candidate", self.cand,
                "--commit", COMMIT, "--run", self.first]
        subprocess.run(args, check=True, capture_output=True)
        xml = suite()
        xml.find(".//property[@name='ParallelTotal']").set("value", "3")
        (self.first / p.SUB / "junit_01.xml").write_bytes(ET.tostring(xml))
        seal(self.first)
        failed = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("ParallelTotal", failed.stderr)
        self.assertFalse((self.root / "qualification").exists())

    def test_workflow_qualification_with_runner_errexit(self):
        # Exercise the workflow's actual shell under the runner's bash -e.
        # Exit 1 is shared by PARTIAL-PASS and FAIL, so both signals matter.
        workflow = (REPO / ".github/workflows/release.yml").read_text()
        step = workflow.split("        id: qualify\n", 1)[1].split("\n      - ", 1)[0]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        dist = self.root / "dist"
        dist.mkdir()
        c.save_json(dist / "package.json", {"artifact_digest": "a" * 64})
        stub = self.root / "tools/release-artifact-qualify/run.sh"
        stub.parent.mkdir(parents=True)
        stub.write_text('#!/bin/sh\necho "$REPORT" > "dist/rustkube-$RC_ID.qualify.json"\nexit "$STATUS"\n')
        stub.chmod(0o755)
        output = self.root / "outputs"
        for status, verdict, ok in ((0, "PASS", True), (1, "PARTIAL-PASS", True),
                                    (1, "FAIL", False), (1, "PASS", False), (0, "PARTIAL-PASS", False),
                                    (2, "PARTIAL-PASS", False), (1, None, False)):
            with self.subTest(status=status, verdict=verdict):
                output.write_text("")
                report = '{"verdict":"' + verdict + '"}' if verdict else "malformed"
                env = dict(os.environ, RUNNER_TEMP=str(self.root), RC_ID="probe", GITHUB_OUTPUT=str(output),
                           REPORT=report, STATUS=str(status))
                result = subprocess.run(["bash", "-eo", "pipefail", "-c", script], cwd=self.root,
                                        env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
                self.assertEqual(output.read_text(), f"verdict={verdict or 'FAIL'}\n")

    def test_standalone_build_prerequisites(self):
        workflow = (REPO / ".github/workflows/conformance-proof.yml").read_text()
        before_build = workflow.split("tools/certify/build.sh source", 1)[0]
        channel = tomllib.loads((REPO / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        self.assertIn(f"uses: dtolnay/rust-toolchain@{channel}\n", before_build)
        self.assertIn("sudo apt-get install -y --no-install-recommends lld", before_build)
        self.assertIn("ld.lld --version", before_build)

    def test_workflow_verify_replays_pinned_junit_paths(self):
        # Exercise the verify job's actual replay shell against the real proof.py and pinned layout.
        workflow = (REPO / ".github/workflows/conformance-proof.yml").read_text()
        self.assertNotIn("v1.37", workflow)
        step = workflow.split("      - name: Recheck both reports and replay the release gates\n", 1)[1].split(
            "\n      - ", 1
        )[0]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        self.assertNotRegex(script, r"/v\d+\.\d+/rustkube/junit_01\.xml")
        self.assertNotIn("v*", script)
        versions = sq.load_json(sq.VERSIONS_FILE)
        self.assertEqual(versions["kubernetes_version"], c.K8S_VERSION)
        self.assertEqual(p.SUB.as_posix(), f"{c.K8S_MINOR_DIR}/rustkube")
        self.assertEqual((TOTAL, rc.CONFORMANCE_TOTAL, c.load_product()["conformance_specs"]), (467, 467, 467))

        runner_temp = self.root / "runner-temp"
        proof_root = runner_temp / "proof"
        proof_root.mkdir(parents=True)
        for name in ("candidate", "first", "second"):
            (self.root / name).rename(proof_root / name)

        calls_log = self.root / "cargo-calls.jsonl"
        summary = self.root / "step-summary.md"
        stub_bin = self.root / "bin"
        stub_bin.mkdir()
        stub_cargo = stub_bin / "cargo"
        stub_cargo.write_text(textwrap.dedent(f"""\
            #!{sys.executable}
            import json, os, pathlib, sys
            args = sys.argv[1:]
            for flag in ("--ledger", "--baseline", "--junit-xml"):
                if flag in args:
                    target = pathlib.Path(args[args.index(flag) + 1])
                    if not target.is_file() or target.stat().st_size == 0:
                        sys.exit(f"missing or empty {{flag}} file: {{target}}")
            with open(os.environ["CALLS_LOG"], "a", encoding="utf-8") as fh:
                fh.write(json.dumps(args) + "\\n")
        """))
        stub_cargo.chmod(0o755)

        env = dict(
            os.environ,
            RUNNER_TEMP=str(runner_temp),
            COMMIT=COMMIT,
            MANIFEST=sq.sha256_file(proof_root / "candidate/manifest.json"),
            GITHUB_STEP_SUMMARY=str(summary),
            CALLS_LOG=str(calls_log),
            PATH=f"{stub_bin}:{os.environ['PATH']}",
        )
        result = subprocess.run(["bash", "-eo", "pipefail", "-c", script], cwd=REPO,
                                env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

        calls = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
        ledger = str(proof_root / "qualification/ledger-proposed.toml")
        expected_calls = [
            ["xtask", "ledger-check", "--ledger", ledger, "--baseline", str(proof_root / "candidate/ledger.toml")],
            ["xtask", "conformance-ratchet", "verify", "--ledger", ledger,
             "--junit-xml", str(proof_root / "first" / p.SUB / "junit_01.xml")],
            ["xtask", "conformance-ratchet", "verify", "--ledger", ledger,
             "--junit-xml", str(proof_root / "second" / p.SUB / "junit_01.xml")],
        ]
        self.assertEqual(calls, expected_calls)
        self.assertIn(f"Two serial {TOTAL}/{TOTAL} passes for `{COMMIT}`.", summary.read_text(encoding="utf-8"))

    def test_workflow_order_and_disposable_jobs(self):
        workflow = (REPO / ".github/workflows/conformance-proof.yml").read_text()
        for job, deps in (("first", "build"), ("second", "[build, first]"), ("verify", "[build, first, second]")):
            self.assertIn(f"  {job}:\n    needs: {deps}\n", workflow)
        self.assertEqual(workflow.count("tools/certify/build.sh"), 1)
        self.assertEqual(workflow.count("uses: ./.github/actions/serial-conformance"), 2)
        self.assertNotIn("continue-on-error", workflow)
        self.assertIn("workflow_call:", workflow)
        self.assertIn("if: inputs.candidate", workflow)
        ship = (REPO / ".github/workflows/release.yml").read_text()
        self.assertIn("uses: ./.github/workflows/conformance-proof.yml", ship)
        self.assertIn("needs: [build, proof]", ship)
        self.assertIn("needs: [proof, assemble]", ship)
        self.assertIn("python3 -IB tools/certify/release.py", ship)
        self.assertNotIn("--clobber", ship)


if __name__ == "__main__":
    unittest.main()
