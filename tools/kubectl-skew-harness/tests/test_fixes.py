"""Regression tests for the review fixes (false-green gates, cleanup safety,
credential handling, install verification, normalisation scope, transports).

    python3 -m unittest discover -s tools/kubectl-skew-harness/tests -v
"""

import base64
import hashlib
import io
import json
import os
import shutil
import signal
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from skewharness import cli, controlplane, install, proto
from skewharness.diffing import (
    DiffError,
    diff_dirs,
    diff_step,
    diff_transcripts,
    text_diff,
)
from skewharness.dsl import jp, py
from skewharness.engine import Ctx, Res, Step, run_step
from skewharness.groups import GROUPS
from skewharness.groups.watch import _bookmark_covers_initial
from skewharness.kube import KubeClient, decode_binary, load_client_cert
from skewharness.normalize import Normalizer, pin_initial_events_end
from skewharness.util import atomic_write_text, split_klog, transport_evidence


def make_ctx(tmp: Path, **kw) -> Ctx:
    work = tmp / "work"
    work.mkdir(parents=True, exist_ok=True)
    ctx = Ctx(group="g", tool="kubectl", slot="1.37", version="v1.37.3", minor=37, features=frozenset({"api", "controllers"}),
              ns="rk-skew-g-137", work=work, kubeconfig=tmp / "kc", bins={"kubectl": "/bin/false"},
              norm=Normalizer([("rk-skew-g-137", "<ns>")]), client=None, images={}, **kw)
    ctx.vars.update({"ns": ctx.ns, "work": str(work)})
    return ctx


def step_rec(**kw) -> dict:
    base = {"id": "s", "kind": "kubectl", "compare": "full", "cmd": ["get", "cm"], "status": "pass", "rc": 0,
            "stdout": "a\n", "stderr": "", "checks": [{"check": "out contains 'a'", "ok": True}]}
    base.update(kw)
    return base


# ---- A1: diffing fails closed ---------------------------------------------------------------

class DiffStepAlwaysComparesStatusChecksRc(unittest.TestCase):
    def test_status_difference(self):
        self.assertIn('status: expected "pass" got "fail"', diff_step(step_rec(), step_rec(status="fail")))

    def test_failed_check_is_a_difference_even_with_identical_output(self):
        got = diff_step(step_rec(), step_rec(checks=[{"check": "out contains 'a'", "ok": False}]))
        self.assertTrue(any(line.startswith("checks/0:") and "FAILED" in line for line in got), got)

    def test_rc_compared_for_compare_none_and_rc(self):
        for mode in ("none", "rc"):
            e = step_rec(compare=mode, stdout=None, stderr=None)
            self.assertEqual(diff_step(e, {**e, "rc": 1}), ["rc: expected 0 got 1"], mode)
            self.assertEqual(diff_step(e, {**e, "stdout": "different"}), [], mode)  # payload not compared

    def test_compare_none_still_compares_status_and_checks(self):
        e = step_rec(compare="none", stdout=None, stderr=None)
        self.assertTrue(diff_step(e, {**e, "status": "fail"}))
        self.assertTrue(diff_step(e, {**e, "checks": []}))

    def test_skip_vs_pass(self):
        self.assertTrue(diff_step(step_rec(status="skip"), step_rec()))
        self.assertEqual(diff_step(step_rec(status="skip"), step_rec(status="skip", rc=None)), [])

    def test_cmd_and_transport_compared(self):
        self.assertTrue(diff_step(step_rec(), step_rec(cmd=["get", "secret"])))
        e = step_rec(transport={"negotiated": "websocket"})
        self.assertTrue(diff_step(e, {**e, "transport": {"negotiated": "spdy"}}))

    def test_trailing_newline_is_a_difference(self):
        self.assertTrue(text_diff("x\n", "x", "stdout"))
        self.assertTrue(diff_step(step_rec(stdout="x\n"), step_rec(stdout="x")))
        self.assertTrue(text_diff("a\x0bb", "a\nb", "s"))  # str.splitlines() would hide this
        self.assertEqual(text_diff("x\n", "x\n", "stdout"), [])

    def test_transcript_level_status_and_profile(self):
        e = {"group": "crud", "profile": "control-plane", "status": "PASS", "counts": {"pass": 1}, "steps": []}
        self.assertTrue(diff_transcripts(e, {**e, "profile": "full-cluster"}))
        self.assertTrue(diff_transcripts(e, {**e, "status": "SKIP"}))


class DiffDirsFailsClosed(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.exp, self.act = self.tmp / "exp", self.tmp / "act"

    def write(self, root: Path, group: str, client: str, steps=None):
        p = root / group / f"{client}.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"group": group, "status": "PASS", "steps": steps if steps is not None else [step_rec()]}))

    def test_missing_or_empty_expected_dir(self):
        self.act.mkdir()
        with self.assertRaises(DiffError):
            diff_dirs(self.exp, self.act)
        self.exp.mkdir()
        with self.assertRaises(DiffError):
            diff_dirs(self.exp, self.act)

    def test_missing_actual_dir(self):
        self.write(self.exp, "crud", "kubectl-1.37")
        with self.assertRaises(DiffError):
            diff_dirs(self.exp, self.act)

    def test_unknown_group_client_and_empty_selection(self):
        self.write(self.exp, "crud", "kubectl-1.37")
        self.write(self.act, "crud", "kubectl-1.37")
        with self.assertRaises(DiffError):
            diff_dirs(self.exp, self.act, groups=["nope"], known_groups=GROUPS)
        with self.assertRaises(DiffError):
            diff_dirs(self.exp, self.act, clients=["oc-4.1"])
        with self.assertRaises(DiffError):
            diff_dirs(self.exp, self.act, groups=["watch"], known_groups=GROUPS)  # known group, no transcripts
        with self.assertRaises(DiffError):
            diff_dirs(self.exp, self.act, clients=["kubectl-1.38"])

    def test_union_reports_missing_and_unexpected(self):
        self.write(self.exp, "crud", "kubectl-1.37")
        self.write(self.exp, "crud", "kubectl-1.36")
        self.write(self.act, "crud", "kubectl-1.37")
        self.write(self.act, "watch", "kubectl-1.37")
        got = diff_dirs(self.exp, self.act)
        self.assertEqual(got["crud/kubectl-1.37"], [])
        self.assertEqual(got["crud/kubectl-1.36"], ["transcript missing from actual"])
        self.assertTrue(got["watch/kubectl-1.37"][0].startswith("unexpected transcript"))

    def test_cli_diff_exit_codes(self):
        self.write(self.exp, "crud", "kubectl-1.37")
        self.write(self.act, "crud", "kubectl-1.37")
        out = io.StringIO()
        with _redirect(out):
            self.assertEqual(cli.main(["diff", str(self.exp), str(self.act)]), 0)
            self.assertEqual(cli.main(["diff", str(self.exp), str(self.tmp / "none")]), 2)
            self.assertEqual(cli.main(["diff", str(self.exp), str(self.act), "--group", "bogus"]), 2)
        self.write(self.act, "crud", "kubectl-1.37", steps=[step_rec(stdout="b\n")])
        with _redirect(out):
            self.assertEqual(cli.main(["diff", str(self.exp), str(self.act)]), 1)


class _redirect:
    def __init__(self, buf):
        self.buf = buf

    def __enter__(self):
        self.old = sys.stdout, sys.stderr
        sys.stdout = sys.stderr = self.buf

    def __exit__(self, *a):
        sys.stdout, sys.stderr = self.old


class SkipOnlyRunsAreNotPass(unittest.TestCase):
    def test_overall(self):
        skip = {"status": "SKIP"}
        ok = {"status": "PASS"}
        self.assertEqual(cli.overall_status([ok, skip]), "SKIP")
        self.assertEqual(cli.exit_code("SKIP"), cli.EXIT_SKIP)
        self.assertEqual(cli.overall_status([ok, skip], allow_skip=True), "PASS")
        self.assertEqual(cli.overall_status([]), "SKIP")
        self.assertEqual(cli.overall_status([ok, {"status": "PASS", "cleanup_errors": ["x"]}]), "FAIL")
        self.assertEqual(cli.overall_status([ok, {"status": "PASS", "golden_diffs": 2}]), "FAIL")
        self.assertEqual(cli.exit_code("PASS"), 0)
        self.assertEqual(cli.exit_code("FAIL"), 1)


# ---- A2: failed steps are recorded, never crash --------------------------------------------

class StepFailuresAreRecorded(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.ctx = make_ctx(self.tmp)

    def test_rollout_status_waits_for_the_restart_generation(self):
        from skewharness.groups.rollout_scale_events import steps
        step = next(s for s in steps() if s.id == "status-no-watch")
        self.assertIn("--watch=false", step.args)
        self.assertTrue(0 < step.retry <= 30)
        replies = [Res(0, "Waiting for deployment spec update to be observed...\n"),
                   Res(0, 'Waiting for deployment "rd1" rollout to finish...\n')]
        with mock.patch("skewharness.engine._exec_proc", side_effect=replies) as run, \
                mock.patch("skewharness.engine.time.sleep"):
            result = run_step(step, self.ctx)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(result["status"], "pass")
        self.assertIn("rd1", self.ctx.raw[step.id])

    def test_filter_exception_becomes_fail(self):
        s = py("p", lambda ctx: Res(0, '{"a": 1}', "", data={"a": 1}), parse="json", filter=lambda d: d["missing"])
        rec = run_step(s, self.ctx)
        self.assertEqual(rec["status"], "fail")
        self.assertTrue(any(c["check"] == "filter/normalise output" and not c["ok"] and "KeyError" in c["detail"] for c in rec["checks"]))
        self.assertEqual(rec["stdout"], '{"a": 1}')  # unfiltered output kept for diagnosis

    def test_non_json_output_fails_json_step(self):
        s = py("p", lambda ctx: Res(0, "Error: not json\n", "boom"), parse="json", checks=[jp("a", 1)])
        rec = run_step(s, self.ctx)
        self.assertEqual(rec["status"], "fail")
        self.assertTrue(any(c["check"] == "stdout parses as json" and not c["ok"] for c in rec["checks"]))
        self.assertEqual(rec["stderr"], "boom")

    def test_step_raising_becomes_fail(self):
        def boom(ctx):
            raise RuntimeError("helper exploded")
        rec = run_step(py("p", boom), self.ctx)
        self.assertEqual(rec["status"], "fail")
        self.assertIn("helper exploded", rec["stderr"])
        self.assertIsNone(rec["rc"])

    def test_interrupt_is_not_swallowed(self):
        def stop(ctx):
            raise cli.Interrupted(signal.SIGTERM)
        with self.assertRaises(cli.Interrupted):
            run_step(py("p", stop), self.ctx)

    def test_atomic_write(self):
        p = self.tmp / "d" / "summary.json"
        atomic_write_text(p, "one\n")
        atomic_write_text(p, "two\n")
        self.assertEqual(p.read_text(), "two\n")
        self.assertEqual(sorted(x.name for x in p.parent.iterdir()), ["summary.json"])  # no temp files left


# ---- B3: ownership-verified cleanup ------------------------------------------------------------

class FakeClient:
    """Records requests; serves canned responses keyed by (method, path)."""

    def __init__(self, responses=None, log: Path | None = None):
        self.responses = responses or {}
        self.calls = []
        self.log = log
        self.server, self.context, self.proxy_url = "https://127.0.0.1:6443", "test", ""

    def request(self, method, path, headers=None, body=None, timeout=30):
        b = json.loads(body) if body else None
        self.calls.append((method, path, b))
        if self.log:
            with open(self.log, "a") as f:
                f.write(json.dumps([method, path, b]) + "\n")
        status, rbody = self.responses.get((method, path), (404, {"kind": "Status", "code": 404}))
        if callable(status):
            status, rbody = status(b)
        data = {"status": status, "headers": {}, "body": rbody}
        return Res(0 if status < 400 else 1, json.dumps(data), data=data)


CRD = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/skewwidgets.x.skew.rustkube.dev"
OURS_CRD = {"metadata": {"uid": "uid-1", "labels": {"skew.rustkube.dev/run-id": "run1"}}}


class UidPreconditionedCleanup(unittest.TestCase):
    def test_crd_deleted_only_with_recorded_uid_precondition(self):
        c = FakeClient({("GET", CRD): (200, OURS_CRD), ("DELETE", CRD): (200, {})})
        owner = cli.RunOwner(c, "run1")
        owner.adopt_crd("skewwidgets.x.skew.rustkube.dev", "uid-1")
        self.assertEqual(owner.delete_crd("skewwidgets.x.skew.rustkube.dev"), [])
        method, path, body = c.calls[-1]
        self.assertEqual((method, path), ("DELETE", CRD))
        self.assertEqual(body["preconditions"], {"uid": "uid-1"})

    def test_foreign_crd_never_deleted(self):
        # create failed (AlreadyExists) -> no uid captured; the existing CRD has another run's label.
        c = FakeClient({("GET", CRD): (200, {"metadata": {"uid": "theirs", "labels": {cli.RUN_ID_LABEL: "other-run"}}})})
        owner = cli.RunOwner(c, "run1")
        owner.adopt_crd("skewwidgets.x.skew.rustkube.dev", None)
        self.assertEqual(owner.delete_crd("skewwidgets.x.skew.rustkube.dev"), [])
        self.assertFalse([x for x in c.calls if x[0] == "DELETE"])

    def test_crd_adopted_by_run_id_label_after_interrupt(self):
        c = FakeClient({("GET", CRD): (200, {"metadata": {"uid": "ours", "labels": {cli.RUN_ID_LABEL: "run1"}}}),
                        ("DELETE", CRD): (200, {})})
        owner = cli.RunOwner(c, "run1")
        owner.adopt_crd("skewwidgets.x.skew.rustkube.dev", None)
        owner.delete_crd("skewwidgets.x.skew.rustkube.dev")
        self.assertEqual(c.calls[-1][2]["preconditions"], {"uid": "ours"})

    def test_uid_conflict_is_surfaced(self):
        c = FakeClient({("GET", CRD): (200, OURS_CRD),
                        ("DELETE", CRD): (409, {"message": "Precondition failed: UID in precondition: uid-1, UID in object meta: other"})})
        owner = cli.RunOwner(c, "run1")
        owner.adopt_crd("skewwidgets.x.skew.rustkube.dev", "uid-1")
        errs = owner.delete_crd("skewwidgets.x.skew.rustkube.dev")
        self.assertEqual(len(errs), 1)
        self.assertIn("uid precondition failed", errs[0])

    def test_namespace_needs_matching_uid_and_run_label(self):
        ns = "/api/v1/namespaces/rk-skew-crud-137"
        c = FakeClient({("GET", ns): (200, {"metadata": {"uid": "u1", "labels": {cli.RUN_ID_LABEL: "another-run", cli.LABEL: "true"}}})})
        owner = cli.RunOwner(c, "run1")
        owner.namespaces["rk-skew-crud-137"] = "u1"
        errs = owner.delete_namespace("rk-skew-crud-137")
        self.assertTrue(errs and "left alone" in errs[0])
        self.assertFalse([x for x in c.calls if x[0] == "DELETE"])
        c.responses[("GET", ns)] = (200, {"metadata": {"uid": "u1", "labels": {cli.RUN_ID_LABEL: "run1"}}})
        c.responses[("DELETE", ns)] = (200, {})
        owner.namespaces["rk-skew-crud-137"] = "u1"
        self.assertEqual(owner.delete_namespace("rk-skew-crud-137"), [])
        self.assertEqual(c.calls[-1][2]["preconditions"], {"uid": "u1"})

    def test_prepare_refuses_existing_namespaces(self):
        ns = "/api/v1/namespaces/rk-skew-crud-137"
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        foreign = FakeClient({("GET", ns): (200, {"metadata": {"uid": "x", "labels": {}}})})
        with self.assertRaisesRegex(cli.PrepareError, "not created by this harness"):
            cli.prepare_namespace(cli.RunOwner(foreign, "run1"), "rk-skew-crud-137", frozenset({"api"}), Path("/bin/true"), tmp / "kc", {})
        stale = FakeClient({("GET", ns): (200, {"metadata": {"uid": "x", "labels": {cli.LABEL: "true", cli.RUN_ID_LABEL: "old"}}})})
        for kw in ({}, {"keep_namespaces": True, "reclaim_stale": True}):
            with self.assertRaisesRegex(cli.PrepareError, "already exists"):
                cli.prepare_namespace(cli.RunOwner(stale, "run1"), "rk-skew-crud-137", frozenset({"api"}), Path("/bin/true"), tmp / "kc", {}, **kw)
        self.assertFalse([x for x in stale.calls if x[0] in ("DELETE", "POST")])

    def test_created_namespace_carries_run_id_and_is_recorded(self):
        c = FakeClient({("POST", "/api/v1/namespaces"): (lambda b: (201, {"metadata": {**b["metadata"], "uid": "new-uid"}}), None)})
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        owner = cli.RunOwner(c, "run1")
        cli.prepare_namespace(owner, "rk-skew-crud-137", frozenset({"api"}), Path("/bin/true"), tmp / "kc", {})
        posted = [x for x in c.calls if x[0] == "POST"][0][2]
        self.assertEqual(posted["metadata"]["labels"], {cli.LABEL: "true", cli.RUN_ID_LABEL: "run1"})
        self.assertEqual(owner.namespaces, {"rk-skew-crud-137": "new-uid"})


SIGTERM_SCRIPT = textwrap.dedent('''
    import json, sys, time
    from pathlib import Path
    from types import SimpleNamespace
    sys.path.insert(0, sys.argv[1])
    sys.path.insert(0, sys.argv[2])
    from skewharness import cli
    from skewharness.dsl import crd_steps, py
    from skewharness.engine import Res
    from skewharness.groups import Group
    from test_fixes import FakeClient
    tmp = Path(sys.argv[3])
    NS = "/api/v1/namespaces/rk-skew-sig-137"
    CRD = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/skewwidgets.sig137.rk-skew.skew.rustkube.dev"
    state = {}
    def post_ns(b):
        state["ns"] = {"metadata": {**b["metadata"], "uid": "ns-uid"}}
        return 201, state["ns"]
    def get_ns(b):
        return (200, state["ns"]) if "ns" in state else (404, {})
    client = FakeClient({("POST", "/api/v1/namespaces"): (post_ns, None), ("GET", NS): (get_ns, None),
                         ("GET", CRD): (200, {"metadata": {"uid": "crd-uid", "labels": {cli.RUN_ID_LABEL: "run-sig"}}}),
                         ("DELETE", NS): (200, {}), ("DELETE", CRD): (200, {})}, log=tmp / "calls.log")
    def created_crd(ctx):
        ctx.vars["crd_uid"] = "crd-uid"
        return Res(0)
    def block(ctx):
        (tmp / "started").write_text("1")
        time.sleep(60)
        return Res(0)
    steps = lambda: [py("crd", created_crd), py("block", block)]
    group = Group("sig", "sig", "test-sig", "", steps, uses_crd=True)
    args = SimpleNamespace(profile="control-plane", helm_kubectl="1.37", namespace="rk-skew", workdir=tmp, images={}, verbose=False,
                           keep_namespaces=False, reclaim_stale_namespaces=False, fail_fast=False, keep_workdir=False)
    versions = {"kubectl": {"1.37": {"version": "v1.37.3"}}}
    owner = cli.RunOwner(client, "run-sig")
    with cli.SignalGuard() as guard:
        results, interrupted = cli.execute_plan([(group, "1.37")], args, {"kubectl@1.37": "/bin/true"}, tmp / "kc", client,
                                                {}, versions, tmp / "out", owner, guard)
    sys.exit(interrupted.exit_code if interrupted else 0)
''')


class SigtermCleansUp(unittest.TestCase):
    def run_signal(self, sig: int, expected_rc: int):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        script = tmp / "child.py"
        script.write_text(SIGTERM_SCRIPT)
        p = subprocess.Popen([sys.executable, str(script), str(HERE), str(HERE / "tests"), str(tmp)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 30
        while not (tmp / "started").exists():
            if p.poll() is not None or time.monotonic() > deadline:
                self.fail(f"child did not start: {p.communicate()}")
            time.sleep(0.05)
        p.send_signal(sig)
        out, err = p.communicate(timeout=30)
        self.assertEqual(p.returncode, expected_rc, err)
        calls = [json.loads(line) for line in (tmp / "calls.log").read_text().splitlines()]
        deletes = {(c[1], json.dumps(c[2]["preconditions"])) for c in calls if c[0] == "DELETE"}
        self.assertIn(("/api/v1/namespaces/rk-skew-sig-137", '{"uid": "ns-uid"}'), deletes)
        self.assertIn(("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/skewwidgets.sig137.rk-skew.skew.rustkube.dev", '{"uid": "crd-uid"}'), deletes)
        self.assertIn("interrupted by", err)

    def test_sigterm_exit_143(self):
        self.run_signal(signal.SIGTERM, 143)

    def test_sigint_exit_130(self):
        self.run_signal(signal.SIGINT, 130)


# ---- B4: credentials and the non-loopback guard ---------------------------------------------

def _openssl_pair(d: Path):
    if not shutil.which("openssl"):
        return None
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
                    "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem")], check=True, capture_output=True)
    return (d / "c.pem").read_bytes(), (d / "k.pem").read_bytes()


def _fake_kubectl(d: Path, cfg: dict) -> Path:
    p = d / "kubectl"
    p.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.write({json.dumps(json.dumps(cfg))})\n")
    p.chmod(0o755)
    return p


class CredentialFilesNeverLinger(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.work = self.tmp / "work"
        self.work.mkdir()

    def leftovers(self):
        return [p for p in self.work.rglob("*")]

    def test_invalid_key_still_unlinked(self):
        with self.assertRaises(ssl.SSLError):
            load_client_cert(ssl.create_default_context(), b"not a cert", b"not a key", self.work)
        self.assertEqual(self.leftovers(), [])

    def test_valid_key_unlinked_after_load(self):
        pair = _openssl_pair(self.tmp)
        if pair is None:
            self.skipTest("openssl not available")
        load_client_cert(ssl.create_default_context(), *pair, self.work)
        self.assertEqual(self.leftovers(), [])

    def test_refused_remote_run_leaves_no_key(self):
        pair = _openssl_pair(self.tmp)
        if pair is None:
            self.skipTest("openssl not available")
        cfg = {"current-context": "homelab", "clusters": [{"name": "c", "cluster": {"server": "https://192.168.1.10:6443", "insecure-skip-tls-verify": True}}],
               "users": [{"name": "u", "user": {"client-certificate-data": base64.b64encode(pair[0]).decode(),
                                                 "client-key-data": base64.b64encode(pair[1]).decode()}}]}
        client = KubeClient(_fake_kubectl(self.tmp, cfg), self.tmp / "kc", self.work)
        with self.assertRaises(SystemExit):
            cli.check_target(client, None)
        self.assertEqual(self.leftovers(), [])
        self.assertFalse(list(self.tmp.rglob("c.key")))

    def test_proxy_url_requires_confirm_context(self):
        cfg = {"current-context": "tunnel", "clusters": [{"name": "c", "cluster": {"server": "https://127.0.0.1:6443", "proxy-url": "http://10.0.0.5:3128",
                                                                                    "insecure-skip-tls-verify": True}}],
               "users": [{"name": "u", "user": {"token": "t"}}]}
        client = KubeClient(_fake_kubectl(self.tmp, cfg), self.tmp / "kc", self.work)
        self.assertEqual(client.proxy_url, "http://10.0.0.5:3128")
        with self.assertRaisesRegex(SystemExit, "proxy-url"):
            cli.check_target(client, None)
        with self.assertRaises(SystemExit):
            cli.check_target(client, "wrong-context")
        cli.check_target(client, "tunnel")  # explicit confirmation passes
        cli.check_target(SimpleNamespace(server="https://127.0.0.1:6443", proxy_url="", context="x"), None)  # plain loopback passes
        with self.assertRaises(SystemExit):
            cli.check_target(SimpleNamespace(server="https://10.1.2.3:6443", proxy_url="", context="x"), None)

    def test_unsupported_proxy_scheme_refused(self):
        cfg = {"current-context": "s", "clusters": [{"name": "c", "cluster": {"server": "https://127.0.0.1:6443", "proxy-url": "socks5://h:1080"}}],
               "users": [{"name": "u", "user": {"token": "t"}}]}
        with self.assertRaises(SystemExit):
            KubeClient(_fake_kubectl(self.tmp, cfg), self.tmp / "kc", self.work)


# ---- B5: install cache + control plane safety ----------------------------------------------

class InstallVerifiesAgainstPin(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.cache = self.tmp / "cache"

    def pin(self, path: Path, member=None) -> install.Pin:
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        return install.Pin("kubectl", "1.37", "v1.37.3", path.as_uri(), sha, member, "kubectl")

    def test_raw_binary_tamper_detected_even_with_matching_sidecar(self):
        src = self.tmp / "kubectl.bin"
        src.write_bytes(b"#!/bin/sh\necho real\n")
        pin = self.pin(src)
        dest = install.install_pin(self.cache, pin, log=lambda m: None)
        self.assertTrue(install.cached_ok(dest, pin))
        dest.write_bytes(b"#!/bin/sh\necho evil\n")
        dest.with_name(dest.name + ".sha256").write_text(hashlib.sha256(dest.read_bytes()).hexdigest() + "\n")  # forged sidecar
        self.assertFalse(install.cached_ok(dest, pin))
        install.install_pin(self.cache, pin, log=lambda m: None)  # re-downloads
        self.assertEqual(dest.read_bytes(), b"#!/bin/sh\necho real\n")

    def test_tarball_member_verified_through_kept_archive(self):
        tgz = self.tmp / "helm.tgz"
        with tarfile.open(tgz, "w:gz") as tf:
            data = b"helm-binary"
            ti = tarfile.TarInfo("linux-amd64/helm")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        pin = self.pin(tgz, member="linux-amd64/helm")
        dest = install.install_pin(self.cache, pin, log=lambda m: None)
        self.assertEqual(dest.read_bytes(), b"helm-binary")
        self.assertTrue(install.cached_ok(dest, pin))
        dest.write_bytes(b"tampered")
        self.assertFalse(install.cached_ok(dest, pin))
        install.install_pin(self.cache, pin, log=lambda m: None)
        install.archive_path(dest).write_bytes(b"tampered archive")
        self.assertFalse(install.cached_ok(dest, pin))

    def test_unsupported_platform_is_an_error(self):
        versions = install.load_versions()
        with self.assertRaises(SystemExit) as cm:
            install.install(self.cache, plat="darwin/arm64", versions=versions, log=lambda m: None)
        self.assertNotIn(cm.exception.code, (0, None))
        self.assertIn("darwin/arm64", str(cm.exception.code))
        with self.assertRaises(SystemExit):
            install.all_pins(versions, plat="linux/arm64", control_plane=True)  # control plane is amd64-only
        self.assertTrue(install.all_pins(versions, plat="linux/arm64"))


class ControlPlaneSafety(unittest.TestCase):
    def test_down_requires_sandbox(self):
        old = os.environ.pop("SKEW_HARNESS_SANDBOX", None)
        try:
            with self.assertRaisesRegex(SystemExit, "sandbox"):
                controlplane.down(Path(tempfile.gettempdir()) / "nonexistent-skew-cp")
        finally:
            if old is not None:
                os.environ["SKEW_HARNESS_SANDBOX"] = old

    def test_down_never_signals_a_mismatched_pid(self):
        # Deterministic on the first run: the identity is read only once the child
        # has exec'd (argv0 / start time settled), argv0 is the absolute path we
        # exec'd, SKEW_HARNESS_SANDBOX is restored exactly, and the child is
        # reaped in every outcome.
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        sleep = shutil.which("sleep") or "/bin/sleep"
        p = subprocess.Popen([sleep, "60"], start_new_session=True)

        def reap():
            if p.poll() is None:
                p.kill()
            p.wait(timeout=10)
        self.addCleanup(reap)
        deadline = time.monotonic() + 10
        while controlplane._proc_argv0(p.pid) != sleep or controlplane._proc_start_time(p.pid) is None:
            self.assertLess(time.monotonic(), deadline, "child never exec'd")
            time.sleep(0.01)
        good = {"pid": p.pid, "start_time": controlplane._proc_start_time(p.pid), "argv0": sleep}
        self.assertTrue(controlplane.owns(good))
        self.assertFalse(controlplane.owns({**good, "start_time": "1"}))  # pid reused by something else
        self.assertFalse(controlplane.owns({**good, "argv0": "/usr/bin/etcd"}))
        (tmp / "etcd.pid").write_text(json.dumps({**good, "start_time": "1"}))
        (tmp / "kube-apiserver.pid").write_text(str(p.pid))  # legacy bare pid: never trusted
        with mock.patch.dict(os.environ, {"SKEW_HARNESS_SANDBOX": "1"}), _redirect(io.StringIO()):
            controlplane.down(tmp, grace=1)
        self.assertIsNone(p.poll(), "down() signalled a process it does not own")
        self.assertFalse((tmp / "etcd.pid").exists())
        self.assertFalse((tmp / "kube-apiserver.pid").exists())
        (tmp / "etcd.pid").write_text(json.dumps(good))
        with mock.patch.dict(os.environ, {"SKEW_HARNESS_SANDBOX": "1"}):
            controlplane.down(tmp, grace=10)
        self.assertEqual(p.wait(timeout=10), -signal.SIGTERM)
        self.assertFalse((tmp / "etcd.pid").exists())

    def test_port_check(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen()
            port = s.getsockname()[1]
            self.assertFalse(controlplane._port_free(port))
            with self.assertRaises(SystemExit):
                controlplane._require_ports_free([port])


# ---- C6 / C7: normalisation ---------------------------------------------------------------------

class ScopedNormalisation(unittest.TestCase):
    def test_configmap_data_keys_kept(self):
        cm = {"metadata": {"name": "x", "resourceVersion": "4711"},
              "data": {"resourceVersion": "12", "token": "plain-user-value", "continue": "yes"}}
        out = Normalizer().json(cm)
        self.assertEqual(out["metadata"]["resourceVersion"], "<rv>")
        self.assertEqual(out["data"], {"resourceVersion": "12", "token": "plain-user-value", "continue": "yes"})

    def test_known_generated_paths_still_normalised(self):
        out = Normalizer().json({"status": {"token": "abc.def"}, "metadata": {"continue": "eyJ2Ijoi", "resourceVersion": "9"},
                                 "involvedObject": {"resourceVersion": "8"}, "regarding": {"resourceVersion": "7"}})
        self.assertEqual(out["status"]["token"], "<token>")
        self.assertEqual(out["metadata"]["continue"], "<continue>")
        self.assertEqual(out["involvedObject"]["resourceVersion"], "<rv>")
        self.assertEqual(out["regarding"]["resourceVersion"], "<rv>")

    def test_rank_mode_ignores_user_data(self):
        evs = [{"type": "ADDED", "object": {"metadata": {"resourceVersion": "100"}, "data": {"resourceVersion": "5"}}}]
        out = Normalizer().docs(evs)
        self.assertEqual(out[0]["object"]["metadata"]["resourceVersion"], "RV#1")
        self.assertEqual(out[0]["object"]["data"]["resourceVersion"], "5")

    def test_text_rv_scoped_by_parent(self):
        y = 'data:\n  resourceVersion: "12"\nmetadata:\n  name: x\n  resourceVersion: "4711"\n'
        self.assertEqual(Normalizer().text(y), 'data:\n  resourceVersion: "12"\nmetadata:\n  name: x\n  resourceVersion: "<rv>"\n')
        j = '{\n    "data": {\n        "resourceVersion": "12"\n    },\n    "metadata": {\n        "resourceVersion": "4711"\n    }\n}\n'
        out = Normalizer().text(j)
        self.assertIn('"resourceVersion": "12"', out)
        self.assertIn('"resourceVersion": "<rv>"', out)
        compact = '{"data":{"resourceVersion":"12"},"metadata":{"name":"a","resourceVersion":"4711"}}'
        self.assertEqual(Normalizer().text(compact), '{"data":{"resourceVersion":"12"},"metadata":{"name":"a","resourceVersion":"<rv>"}}')
        lst = "items:\n- apiVersion: v1\n  metadata:\n    resourceVersion: \"5\"\n  data:\n    resourceVersion: \"6\"\n"
        self.assertEqual(Normalizer().text(lst), "items:\n- apiVersion: v1\n  metadata:\n    resourceVersion: \"<rv>\"\n  data:\n    resourceVersion: \"6\"\n")

    def test_base64_jwt_redacted(self):
        b64 = base64.b64encode(b'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl').decode()
        self.assertEqual(Normalizer().json({"data": {"token": b64}})["data"]["token"], "<b64-jwt>")

    def test_key_collisions_are_kept_not_overwritten(self):
        n = Normalizer()
        out = n.json({"f:podIPs": {'k:{"ip":"10.42.0.5"}': {"a": 1}, 'k:{"ip":"10.42.0.6"}': {"b": 2}}})
        self.assertEqual(out["f:podIPs"], {'k:{"ip":"<ip>"}': {"a": 1}, 'k:{"ip":"<ip>"}<collision:2>': {"b": 2}})
        self.assertEqual(n.collisions, ['k:{"ip":"<ip>"}'])

    def test_ipv6(self):
        out = Normalizer().json({"status": {"podIPs": [{"ip": "fd00:10:42::5"}], "hostIP": "2001:db8::1"}})
        self.assertEqual(out["status"], {"podIPs": [{"ip": "<ip>"}], "hostIP": "<ip>"})
        self.assertEqual(Normalizer().text("pod IP fd00:10:42::5 and [::1]:8080 at 19:06:25\n"), "pod IP <ip> and [::1]:<port> at 19:06:25\n")
        key = Normalizer().key('k:{"ip":"fd00:10:42::5"}')
        self.assertEqual(key, 'k:{"ip":"<ip>"}')


class WatchListBookmark(unittest.TestCase):
    def events(self, bm_rv: str):
        return [{"type": "ADDED", "object": {"metadata": {"name": "a", "resourceVersion": "10"}}},
                {"type": "ADDED", "object": {"metadata": {"name": "b", "resourceVersion": "11"}}},
                {"type": "BOOKMARK", "object": {"metadata": {"resourceVersion": bm_rv, "annotations": {"k8s.io/initial-events-end": "true"}}}}]

    def test_bookmark_equal_or_ahead_normalise_identically(self):
        same = Normalizer().docs(self.events("11"))
        ahead = Normalizer().docs(self.events("12"))  # unrelated write between the initial events and the bookmark
        self.assertEqual(same, ahead)
        self.assertEqual(same[2]["object"]["metadata"]["resourceVersion"], "<initial-events-end>")
        self.assertEqual([e["object"]["metadata"]["resourceVersion"] for e in same[:2]], ["RV#1", "RV#2"])

    def test_stale_bookmark_is_visible(self):
        evs = self.events("9")
        pin_initial_events_end(evs)
        self.assertEqual(evs[2]["object"]["metadata"]["resourceVersion"], "<initial-events-end:stale>")

    def test_check(self):
        ok, _ = _bookmark_covers_initial(Res(0, data=self.events("12")), None)
        self.assertTrue(ok)
        ok, _ = _bookmark_covers_initial(Res(0, data=self.events("9")), None)
        self.assertFalse(ok)


class CmdRedaction(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.ctx = make_ctx(self.tmp)

    def test_captured_vars_recorded_as_placeholders(self):
        cont = "eyJ2IjoibWV0YS5rOHMuaW8vdjEiLCJydiI6OTEzNCwic3RhcnQiOiJjaHVuay0yXHUwMDAwIn0"
        self.ctx.vars.update({"cont1": cont, "rv_w2": "9325"})
        self.ctx.captured.update({"cont1", "rv_w2"})
        s = Step(id="p", kind="http", http={"path": "/api/v1/namespaces/${ns}/configmaps?limit=3&continue=${cont1}&resourceVersion=${rv_w2}"})
        rec = run_step(Step(id="k", kind="kubectl", args=["get", "--raw", "/x?watch=1&resourceVersion=${rv_w2}"], requires=frozenset({"nodes"})), self.ctx)
        self.assertEqual(rec["cmd"], ["get", "--raw", "/x?watch=1&resourceVersion=<rv_w2>"])
        from skewharness.engine import _record_cmd
        self.assertEqual(_record_cmd(s, self.ctx), ["GET", "/api/v1/namespaces/<ns>/configmaps?limit=3&continue=<cont1>&resourceVersion=<rv_w2>"])

    def test_raw_cursors_and_rvs_redacted_as_backstop(self):
        s = self.ctx.record_str("/c?continue=eyJ2IjoibWV0YS5rOHMuaW8vdjEiLCJydiI6OTEzNCwic3Rh&resourceVersion=12475&x=resourceVersion=0")
        self.assertEqual(s, "/c?continue=<continue>&resourceVersion=<rv>&x=resourceVersion=0")
        self.assertEqual(self.ctx.record_str("--resource-version=12345"), "--resource-version=<rv>")
        self.assertEqual(self.ctx.record_str("continue=garbage"), "continue=garbage")  # literal test input, not a cursor


# ---- D8: transport evidence -------------------------------------------------------------------

WS_LOG = '''I1203 20:56:14.528801    3244 round_trippers.go:527] "Request" verb="GET" url="https://127.0.0.1:6443/api/v1/namespaces/p/pods/p1" headers=<
\tAccept: application/json, */*
 >
I1203 20:56:14.535014    3244 round_trippers.go:632] "Response" status="200 OK" headers=<
\tContent-Type: application/json
 > milliseconds=6
I1203 20:56:14.537263    3244 round_trippers.go:527] "Request" verb="GET" url="https://127.0.0.1:6443/api/v1/namespaces/p/pods/p1/exec?command=echo&stdout=true" headers=<
\tSec-Websocket-Protocol: v5.channel.k8s.io
\tUser-Agent: kubectl/v1.37.3 (linux/amd64) kubernetes/f81a9c5
 >
I1203 20:56:14.552365    3244 round_trippers.go:632] "Response" status="101 Switching Protocols" headers=<
\tConnection: Upgrade
\tSec-Websocket-Protocol: v5.channel.k8s.io
\tUpgrade: websocket
 > milliseconds=15
err
I1203 20:56:14.580552    3244 websocket.go:512] "Closed channel -- returning"
'''

SPDY_REQ = '''I1203 20:56:24.741162    3535 round_trippers.go:527] "Request" verb="POST" url="https://127.0.0.1:6443/api/v1/namespaces/p/pods/p1/exec?command=echo" headers=<
\tX-Stream-Protocol-Version: v5.channel.k8s.io
\tX-Stream-Protocol-Version: v4.channel.k8s.io
 >
I1203 20:56:24.757769    3535 round_trippers.go:632] "Response" status="101 Switching Protocols" headers=<
\tConnection: Upgrade
\tUpgrade: SPDY/3.1
\tX-Stream-Protocol-Version: v4.channel.k8s.io
 > milliseconds=16
'''

FAILED_WS = '''I1203 20:56:14.537263    3244 round_trippers.go:527] "Request" verb="GET" url="https://127.0.0.1:6443/api/v1/namespaces/p/pods/p1/exec?command=echo" headers=<
\tSec-Websocket-Protocol: v5.channel.k8s.io
 >
I1203 20:56:14.552365    3244 round_trippers.go:632] "Response" status="400 Bad Request" headers=<
\tContent-Type: application/json
 > milliseconds=15
'''


class TransportEvidence(unittest.TestCase):
    def test_websocket(self):
        ev = transport_evidence(WS_LOG)
        self.assertEqual((ev["negotiated"], ev["protocol"], ev["fallback"]), ("websocket", "v5.channel.k8s.io", False))
        self.assertEqual(split_klog(WS_LOG)[1].strip(), "err")

    def test_spdy(self):
        ev = transport_evidence(SPDY_REQ)
        self.assertEqual((ev["negotiated"], ev["protocol"], ev["fallback"]), ("spdy", "v4.channel.k8s.io", False))

    def test_silent_fallback_detected(self):
        ev = transport_evidence(FAILED_WS + SPDY_REQ)
        self.assertEqual(ev["negotiated"], "spdy")
        self.assertTrue(ev["fallback"])
        self.assertEqual([a["offered"] for a in ev["attempts"]], ["websocket", "spdy"])

    def test_step_fails_on_fallback_and_strips_klog(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        ctx = make_ctx(tmp)
        rec = run_step(py("x", lambda c: Res(0, "out\n", FAILED_WS + SPDY_REQ), transport="websocket"), ctx)
        self.assertEqual(rec["status"], "fail")
        self.assertEqual(rec["transport"]["negotiated"], "spdy")
        ok = run_step(py("y", lambda c: Res(0, "out\n", WS_LOG), transport="websocket"), ctx)
        self.assertEqual(ok["status"], "pass")
        self.assertEqual(ok["stderr"].strip(), "err")


# ---- D: protobuf decoding ------------------------------------------------------------------------

def _configmap_pb(name: str, data: dict, labels: dict) -> bytes:
    meta = proto.enc(1, name) + proto.enc(3, "rk-skew-tbl-137") + proto.enc(5, "0b6f6c55-3a6f-4c1e-9d7e-1f2a3b4c5d6e") + proto.enc(6, "4711") \
        + proto.enc(8, proto.enc(1, 1796331352)) + proto.enc_map(11, labels)
    return proto.enc(1, meta) + proto.enc_map(2, data)


class ProtobufDecoding(unittest.TestCase):
    def test_configmap_envelope(self):
        body = proto.envelope("v1", "ConfigMap", _configmap_pb("t1", {"a": "1", "b": "2"}, {"tier": "web"}))
        out = decode_binary("application/vnd.kubernetes.protobuf", body)
        self.assertEqual(out["magic"], "6b387300")
        obj = out["unknown"]["object"]
        self.assertEqual((out["unknown"]["apiVersion"], out["unknown"]["kind"]), ("v1", "ConfigMap"))
        self.assertEqual(obj["metadata"]["name"], "t1")
        self.assertEqual(obj["metadata"]["labels"], {"tier": "web"})
        self.assertEqual(obj["data"], {"a": "1", "b": "2"})
        self.assertTrue(obj["metadata"]["creationTimestamp"].endswith("Z"))
        norm = Normalizer([("rk-skew-tbl-137", "<ns>")]).json(out)
        self.assertEqual(norm["unknown"]["object"]["metadata"]["resourceVersion"], "<rv>")
        self.assertEqual(norm["unknown"]["object"]["metadata"]["namespace"], "<ns>")

    def test_magic_only_is_not_enough(self):
        out = decode_binary("application/vnd.kubernetes.protobuf", b"k8s\x00\xff\xff\xff")
        self.assertIn("decodeError", out)
        out = decode_binary("application/vnd.kubernetes.protobuf", b"nope")
        self.assertIn("decodeError", out)

    def test_watch_frames(self):
        def frame(t, name):
            ev = proto.enc(1, t) + proto.enc(2, proto.enc(1, proto.envelope("v1", "ConfigMap", _configmap_pb(name, {"x": "1"}, {}))))
            env = proto.envelope("meta.k8s.io/v1", "WatchEvent", ev)
            return struct.pack(">I", len(env)) + env
        out = decode_binary("application/vnd.kubernetes.protobuf;stream=watch", frame("ADDED", "a") + frame("MODIFIED", "a"))
        self.assertEqual([(e["type"], e["object"]["metadata"]["name"]) for e in out["events"]], [("ADDED", "a"), ("MODIFIED", "a")])
        # The first 4 bytes are a frame length (varies with RV digits), not a magic: never recorded.
        self.assertNotIn("magic", out)

    def test_status(self):
        st = proto.enc(2, "Failure") + proto.enc(4, "NotAcceptable") + proto.enc(6, 406)
        out = decode_binary("application/vnd.kubernetes.protobuf", proto.envelope("v1", "Status", st))
        self.assertEqual(out["unknown"]["object"]["code"], 406)
        self.assertEqual(out["unknown"]["object"]["reason"], "NotAcceptable")

    def test_openapi_v2_summary(self):
        doc = proto.enc(1, "2.0") + proto.enc(2, proto.enc(1, "Kubernetes") + proto.enc(2, "v1.37.3")) \
            + proto.enc(9, proto.enc(1, proto.enc(1, "io.k8s.api.core.v1.ConfigMap")) + proto.enc(1, proto.enc(1, "io.k8s.api.core.v1.Pod")))
        out = decode_binary("application/com.github.proto-openapi.spec.v2@v1.0+protobuf", doc)
        self.assertEqual(out["openapi"], {"swagger": "2.0", "title": "Kubernetes", "definitions": ["io.k8s.api.core.v1.ConfigMap", "io.k8s.api.core.v1.Pod"]})


class GroupWiring(unittest.TestCase):
    def test_crd_create_captures_uid_and_crd_groups_declare_it(self):
        for g in GROUPS.values():
            steps = g.build()
            creates = [s for s in steps if s.id.endswith("crd-create")]
            self.assertEqual(bool(creates), g.uses_crd, g.name)
            for s in creates:
                self.assertIn("crd_uid", s.capture)
                self.assertIn("-o", s.args)

    def test_streaming_steps_assert_transport(self):
        steps = {s.id: s for s in GROUPS["exec-attach-cp"].build()}
        for sid in ("exec-rc-ws", "exec-tty-ws", "attach-ws"):
            self.assertEqual(steps[sid].transport, "websocket")
        for sid in ("exec-rc-spdy", "exec-tty-resize-spdy", "attach-spdy"):
            self.assertEqual(steps[sid].transport, "spdy")
        pf = {s.id: s for s in GROUPS["port-forward-proxy"].build()}
        self.assertEqual(pf["pf-pod-ws-stop"].transport, "websocket")
        self.assertEqual(pf["pf-pod-spdy-stop"].transport, "spdy")
        # kubectl 1.38 ignores the SPDY opt-out: forced-SPDY steps are limited to <= 1.37.
        for sid in ("exec-rc-spdy", "exec-tty-resize-spdy", "attach-spdy"):
            self.assertEqual(steps[sid].max_minor, 37)
        for sid in ("exec-rc-ws", "attach-ws"):
            self.assertIsNone(steps[sid].max_minor)
        for sid in ("pf-pod-spdy", "pf-pod-spdy-ready", "pf-pod-spdy-get", "pf-pod-spdy-stop"):
            self.assertEqual(pf[sid].max_minor, 37)
        self.assertIsNone(pf["pf-pod-ws-stop"].max_minor)

    def test_harness_stopped_followers_do_not_compare_stderr(self):
        logs = {s.id: s for s in GROUPS["logs"].build()}
        watch = {s.id: s for s in GROUPS["watch"].build()}
        self.assertEqual(logs["follow-stop"].compare, "stdout")
        self.assertEqual(watch["watch-stop"].compare, "stdout")

    def test_grace_shorten_asserts_api_response_not_kubelet_timing(self):
        steps = {s.id: s for s in GROUPS["crud"].build()}
        s = steps["grace-pod-shorten"]
        self.assertEqual((s.kind, s.http["method"], s.http["body"]["gracePeriodSeconds"]), ("http", "DELETE", 1))
        self.assertGreaterEqual(steps["grace-pod-gone"].retry, 60 + 30)

    def test_watch_expired_accepts_410_or_empty_replay_only(self):
        from skewharness.groups import watch as w
        err = {"type": "ERROR", "object": {"kind": "Status", "code": 410, "reason": "Expired"}}
        raw = lambda body: Res(0, data={"status": 200, "body": body})
        self.assertTrue(w._expired(raw(err), None)[0])
        self.assertTrue(w._expired(raw({"stream": []}), None)[0])
        self.assertTrue(w._expired(raw(None), None)[0])  # empty body: no events
        added = {"type": "ADDED", "object": {"kind": "ConfigMap"}}
        self.assertFalse(w._expired(raw({"stream": [added]}), None)[0])
        self.assertFalse(w._expired(raw({"stream": [err, err]}), None)[0])
        self.assertFalse(w._expired(raw({"type": "ERROR", "object": {"code": 500, "reason": "InternalError"}}), None)[0])
        step = {s.id: s for s in GROUPS["watch"].build()}["watch-expired-410"]
        self.assertEqual(step.compare, "rc")

    def test_new_coverage_present(self):
        ids = {g: {s.id for s in GROUPS[g].build()} for g in GROUPS}
        for g, sid in [("crud", "fin-terminating"), ("crud", "grace-pod-terminating"), ("watch", "watch-expired-410"),
                       ("watch", "watch-resume-after-relist"), ("watch", "watch-bookmark"), ("watch", "list-rv-exact"),
                       ("discovery", "openapi-v2-protobuf"), ("discovery", "disco-crd-cached-after-refresh"),
                       ("table-and-negotiation", "protobuf-watch"), ("table-and-negotiation", "as-table-pods"),
                       ("patch-edit", "raw-put-stale-rv-409"), ("apply-ssa", "ssa-managed-fields-hidden"), ("auth", "as-user-extra"),
                       ("exec-attach-cp", "cp-pending-source"), ("helm", "web-to-api-service")]:
            self.assertIn(sid, ids[g], f"{g}: {sid}")


if __name__ == "__main__":
    unittest.main()
