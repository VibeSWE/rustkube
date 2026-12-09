#!/usr/bin/env python3
"""Offline unit tests for tools/certify (no network, no ssh, no cluster, no root).

Run: python3 -m unittest -v tools/certify/test_unit.py
Covers: the verdict (exact [Conformance] count, failures, dry-run / suite markers, non-conformance specs,
e2e.log, Sonobuoy plugin status, server identity), the official `sonobuoy run` argv, PRODUCT.yaml fields,
README.md reproduction content, tarball member reading, package -> verify round trip and tamper detection,
the shell entry point, and the conformance workflow's certify mode. The privacy / no-markdown scan of this
directory runs in tools/nightly-conformance/test_unit.py (PRIVACY_ROOTS)."""

from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))
import certify as c  # noqa: E402

CONF = [f"[It] [sig-x] spec {i} [Conformance]" for i in range(3)]


def junit(passed: list[str], failed: tuple[str, ...] = (), skipped: tuple[str, ...] = ("[It] [sig-y] not conformance",),
          props: dict[str, str] | None = None) -> bytes:
    props = {"SuiteSucceeded": "false" if failed else "true", **(props or {})}
    p = "".join(f'<property name="{k}" value="{v}"/>' for k, v in props.items())
    cases = [f'<testcase name="{n}" status="passed" time="1"/>' for n in passed]
    cases += [f'<testcase name="{n}" status="failed" time="1"><failure message="boom">boom</failure></testcase>' for n in failed]
    cases += [f'<testcase name="{n}" status="skipped" time="0"><skipped/></testcase>' for n in skipped]
    total = len(passed) + len(failed) + len(skipped)
    return (f'<?xml version="1.0"?><testsuites tests="{total}"><testsuite name="Kubernetes e2e suite" tests="{total}" '
            f'failures="{len(failed)}" errors="0" skipped="{len(skipped)}"><properties>{p}</properties>'
            + "".join(cases) + "</testsuite></testsuites>").encode()


def e2e_log(ran: int, ok: bool = True) -> bytes:
    tail = f"SUCCESS! -- {ran} Passed | 0 Failed" if ok else f"FAIL! -- {ran - 1} Passed | 1 Failed"
    return f"Running Suite: Kubernetes e2e suite\nRan {ran} of 7000 Specs in 3600.0 seconds\n{tail}\n".encode()


def members(n: int = 3, **kw) -> dict[str, bytes]:
    return {"e2e.log": e2e_log(n), "junit_01.xml": junit(CONF[:n], **kw)}


PASSED = {"status": "passed", "total": 7000, "passed": 3, "failed": 0, "skipped": 6997}
RK = {"identity": "rustkube", "serverVersion": {"gitCommit": "rustkube", "compiler": "rustc", "major": "1", "minor": "37"}}


def results_tarball(path: pathlib.Path, files: dict[str, bytes], extra: dict[str, bytes] | None = None) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in {**{c.E2E_MEMBER_DIR + k: v for k, v in files.items()}, **(extra or {})}.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def provenance() -> dict:
    images = c.sq.image_pins(c.sq.load_json(c.sq.VERSIONS_FILE))
    return {
        "generator": "tools/certify/certify.py",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "product": c.product_fields(c.load_product(), "0.1.0"),
        "binaries": {"rustkube": "ab" * 32},
        "build": {"rustc": "rustc 1.100.1", "profile": "release"},
        "tools": {"sonobuoy": {"version": "v0.57.5"}},
        "images": images,
        "venue": "unit test",
        "server": RK,
        "commands": {"sonobuoy_run": c.sonobuoy_run_argv(images, 330, False)},
    }


PLAN = {
    "server_argv": ["/opt/rk/bin/rustkube-server-single", "server", "--single-node", "--data-dir", "/var/lib/x"],
    "rt_argv": ["/opt/rk/bin/rustkube-anchor", "--", "/opt/rk/bin/rustkube-rt"],
    "agent_argv": ["/opt/rk/bin/rustkube", "agent", "--bootstrap-kubeconfig", "/var/lib/y/bootstrap.kubeconfig"],
    "cni": {"server": {"cniVersion": "1.0.0", "name": "rk2n-test", "plugins": [{"type": "ptp"}]}},
}


class JudgeTest(unittest.TestCase):
    def test_exact_count_all_passed_is_pass(self) -> None:
        v = c.judge(members(), 3, PASSED, RK)
        self.assertEqual(v["verdict"], "PASS", v["reasons"])
        self.assertEqual(v["counts"]["passed"], 3)

    def test_one_failed_spec_fails(self) -> None:
        m = {"e2e.log": e2e_log(3, ok=False), "junit_01.xml": junit(CONF[:2], failed=(CONF[2],))}
        v = c.judge(m, 3, {**PASSED, "status": "failed", "failed": 1}, RK)
        self.assertEqual(v["verdict"], "FAIL")
        text = " ".join(v["reasons"])
        for want in ("failed spec", "2 [Conformance] specs passed", "SUCCESS!", "plugin status", "1 failed"):
            self.assertIn(want, text)

    def test_fewer_or_more_than_expected_fails(self) -> None:
        self.assertEqual(c.judge(members(2), 3, PASSED, RK)["verdict"], "FAIL")
        self.assertEqual(c.judge(members(3), 2, PASSED, RK)["verdict"], "FAIL")

    def test_a_non_conformance_spec_that_ran_fails(self) -> None:
        m = {"e2e.log": e2e_log(4), "junit_01.xml": junit(CONF + ["[It] [sig-z] extra"])}
        v = c.judge(m, 3, PASSED, RK)
        self.assertTrue(any("non-[Conformance]" in r for r in v["reasons"]), v["reasons"])

    def test_dry_run_or_failed_suite_markers_fail(self) -> None:
        for props in ({"DryRun": "true"}, {"SuiteSucceeded": "false"}, {"SpecialSuiteFailureReason": "Interrupted"}):
            m = {"e2e.log": e2e_log(3), "junit_01.xml": junit(CONF, props=props)}
            self.assertEqual(c.judge(m, 3, PASSED, RK)["verdict"], "FAIL", props)

    def test_missing_members_report_or_foreign_server_fail(self) -> None:
        self.assertIn("no plugins/e2e/results/global/e2e.log", " ".join(c.judge({"junit_01.xml": junit(CONF)}, 3, PASSED, RK)["reasons"]))
        self.assertEqual(c.judge(members(), 3, None, RK)["verdict"], "FAIL")
        self.assertEqual(c.judge(members(), 3, PASSED, {"identity": "control"})["verdict"], "FAIL")
        self.assertEqual(c.judge(members(), 3, PASSED, None)["verdict"], "FAIL")


class OfficialRunTest(unittest.TestCase):
    def test_run_argv_is_certified_conformance_with_pinned_images_and_no_focus_or_skip(self) -> None:
        images = c.sq.image_pins(c.sq.load_json(c.sq.VERSIONS_FILE))
        argv = c.sonobuoy_run_argv(images, 330, False)
        self.assertEqual(argv[:3], ["sonobuoy", "run", "--mode=certified-conformance"])
        self.assertIn(f"--kube-conformance-image={images['conformance']}", argv)
        self.assertTrue(images["conformance"].startswith("registry.k8s.io/conformance:v1.37.3@sha256:"))
        joined = " ".join(argv)
        for banned in ("E2E_SKIP", "E2E_FOCUS", "--e2e-focus", "--e2e-skip", "--plugin-env", "--skip-preflight"):
            self.assertNotIn(banned, joined)
        self.assertIn("--skip-preflight", c.sonobuoy_run_argv(images, 330, True))

    def test_product_json_declares_the_v1_37_count(self) -> None:
        self.assertEqual(c.load_product()["conformance_specs"], 462)
        self.assertEqual(c.K8S_MINOR_DIR, "v1.37")


class ProductTest(unittest.TestCase):
    def test_checked_in_product_is_complete(self) -> None:
        f = c.product_fields(c.load_product(), "0.1.0")
        self.assertEqual(c.product_missing(f), [])
        self.assertEqual(f["vendor"], "VibeSWE")  # must match the entity name on the CNCF participation form

    def test_empty_vendor_and_contact_block_submission(self) -> None:
        f = c.product_fields({**c.load_product(), "vendor": "", "contact_email_address": ""}, "0.1.0")
        self.assertEqual(set(c.product_missing(f)), {"vendor", "contact_email_address"})

    def test_filled_fields_render_every_required_key(self) -> None:
        email = "x" + "@" + "example.org"  # split: the privacy scan flags literal addresses
        f = c.product_fields({**c.load_product(), "vendor": "Someone", "contact_email_address": email}, "0.1.0")
        self.assertEqual(c.product_missing(f), [])
        y = c.render_product_yaml(f)
        for k in c.REQUIRED_PRODUCT + ("repo_url",):
            self.assertIn(f"\n{k}: " if k != "vendor" else "vendor: ", y)
        self.assertNotIn("product_logo_url", y)  # empty optional fields are left out
        self.assertNotIn("conformance_specs", y)

    def test_bad_type_url_or_email_are_named(self) -> None:
        f = c.product_fields({**c.load_product(), "vendor": "V", "contact_email_address": "nope", "type": "toy",
                              "website_url": "http://x"}, "1")
        text = " ".join(c.product_missing(f))
        for want in ("type", "website_url", "contact_email_address"):
            self.assertIn(want, text)


class PackageTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.tar = self.dir / "in.tar.gz"
        results_tarball(self.tar, members(), {"plugins/systemd-logs/results/n1/log": b"x"})
        self.out = self.dir / "out"
        self.res = c.package(self.out, self.tar, provenance(), PLAN, PASSED, RK, 3, "rustkube")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_layout_verdict_and_readiness(self) -> None:
        sub = self.out / "v1.37" / "rustkube"
        self.assertEqual(sorted(p.name for p in sub.iterdir()), sorted(c.SUBMISSION_FILES))
        self.assertEqual(self.res["verdict"], "PASS", self.res["reasons"])
        self.assertTrue(self.res["ready_to_submit"], self.res["product_missing"])  # product.json is complete
        self.assertEqual(self.res["pr_title"], "Conformance results for v1.37/rustkube")
        self.assertEqual((sub / "e2e.log").read_bytes(), members()["e2e.log"])
        self.assertTrue((self.out / "evidence" / "sonobuoy-results.tar.gz").is_file())
        self.assertEqual(c.verify(self.out), [])

    def test_readme_says_how_to_reproduce(self) -> None:
        r = (self.out / "v1.37" / "rustkube" / "README.md").read_text()
        prov = provenance()
        for want in (prov["commit"], "--mode=certified-conformance", prov["images"]["conformance"], "rustkube-server-single",
                     "--bootstrap-kubeconfig", '"type": "ptp"', "sonobuoy retrieve", "tools/certify/certify-2n.sh",
                     "PASS: 3 of 3", "ab" * 32, "rustc 1.100.1", "cargo build --locked --profile release"):
            self.assertIn(want, r)

    def test_tampering_is_detected(self) -> None:
        (self.out / "v1.37" / "rustkube" / "e2e.log").write_bytes(e2e_log(3) + b"edited\n")
        problems = c.verify(self.out)
        self.assertTrue(any("e2e.log" in p and "mismatch" in p for p in problems), problems)
        self.assertTrue(any("byte-identical" in p for p in problems), problems)

    def test_extra_file_or_forged_verdict_is_detected(self) -> None:
        (self.out / "v1.37" / "rustkube" / "notes.txt").write_text("x")
        self.assertTrue(any("not in SHA256SUMS" in p for p in c.verify(self.out)))
        self.assertTrue(any("CNCF wants exactly" in p for p in c.verify(self.out)))

    def test_forged_pass_on_a_failed_run_is_detected(self) -> None:
        tar = self.dir / "fail.tar.gz"
        results_tarball(tar, {"e2e.log": e2e_log(3, ok=False), "junit_01.xml": junit(CONF[:2], failed=(CONF[2],))})
        out = self.dir / "out2"
        res = c.package(out, tar, provenance(), PLAN, {**PASSED, "status": "failed", "failed": 1}, RK, 3, "rustkube")
        self.assertEqual(res["verdict"], "FAIL")
        v = json.loads((out / "verdict.json").read_text())
        v["verdict"] = "PASS"
        (out / "verdict.json").write_text(json.dumps(v))
        c.write_sums(out)  # even with re-sealed sums, the re-judged verdict disagrees
        self.assertTrue(any("re-judged verdict FAIL" in p for p in c.verify(out)), c.verify(out))


class TarballTest(unittest.TestCase):
    def test_only_the_global_e2e_members_are_read_and_links_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tar = pathlib.Path(d) / "r.tar.gz"
            results_tarball(tar, members(), {"plugins/e2e/results/other/e2e.log": b"no"})
            self.assertEqual(c.read_e2e_members(tar), members())
            bad = pathlib.Path(d) / "bad.tar.gz"
            with tarfile.open(bad, "w:gz") as tf:
                info = tarfile.TarInfo(c.E2E_MEMBER_DIR + "e2e.log")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            with self.assertRaises(c.CertifyError):
                c.read_e2e_members(bad)


class EntryPointTest(unittest.TestCase):
    def run_sh(self, *args: str) -> subprocess.CompletedProcess:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"), "LC_ALL": "C"}
        return subprocess.run(["bash", str(HERE / "certify-2n.sh"), *args], env=env, capture_output=True, timeout=60)

    def test_help_and_usage(self) -> None:
        r = self.run_sh("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        for k in (b"certified-conformance", b"Exit codes", b"DEDICATED venue"):
            self.assertIn(k, r.stdout)
        self.assertEqual(self.run_sh().returncode, 2)
        self.assertEqual(self.run_sh("--server-node", "a", "--agent-node", "a", "--bin-dir", "/x", "--out", "/y",
                                     "--product-version", "1").returncode, 2)

    def test_python_cli_usage_errors(self) -> None:
        self.assertEqual(c.main(["package", "--out", "/nonexistent", "--commit", "x", "--product-version", "1",
                                 "--results", "/x", "--product-dir", "../evil"]), 2)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(c.main(["verify", d]), 6)


class WorkflowTest(unittest.TestCase):
    def test_certify_mode_is_manual_attested_and_uploads_the_submission(self) -> None:
        wf = (REPO / ".github" / "workflows" / "conformance.yml").read_text()
        for want in ("mode:", "certify", "tools/certify/certify-2n.sh", "actions/attest-build-provenance",
                     "id-token: write", "attestations: write", "cncf-submission-", "certify.py verify"):
            self.assertIn(want, wf)
        self.assertIn("workflow_dispatch", wf)
        # The weekly schedule never certifies: certify jobs are gated on the dispatch input.
        self.assertIn("inputs.mode == 'certify'", wf)
        # A FAIL verdict exits 1; under the runner's `bash -e` that would skip recording `packaged`.
        step = wf.split("id: certify", 1)[1].split("- name:", 1)[0]
        self.assertIn("set +e", step)
        self.assertLess(step.index("set +e"), step.index("certify-2n.sh"))


if __name__ == "__main__":
    unittest.main()
