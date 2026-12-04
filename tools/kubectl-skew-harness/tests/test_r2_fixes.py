"""Regression tests for the Astra 6.2 R2 polish fixes.

    python3 -m unittest discover -s tools/kubectl-skew-harness/tests -v

1. `run --expected` and standalone `diff` agree (unattributed diffs, cleanup failures)
2. CRD cleanup re-checks the run-id label; non-404 ownership lookups are errors
3. watch-410 accepts only "" or exactly one ERROR 410 Expired WatchEvent
4. whole process groups are killed (exited leaders, timeouts, control-plane rollback)
5. strict protobuf envelopes and watch frames
6. YAML/JSON text normalisation of metadata.continue / status.token
7. `diff` client validation against the pinned matrix and documented exit codes
"""

import importlib.util
import io
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))

from skewharness import cli, controlplane, engine, proto, util
from skewharness.diffing import DiffError, diff_dirs, known_client_ids
from skewharness.dsl import bg_start, bg_stop, k, py
from skewharness.engine import Res, cleanup_bg, run_step
from skewharness.groups import Group
from skewharness.groups import watch as w
from skewharness.install import load_versions
from skewharness.kube import decode_binary
from skewharness.normalize import Normalizer, scope_rv_text
from test_fixes import FakeClient, _redirect, make_ctx, step_rec

CRD_NAME = "skewwidgets.x.skew.rustkube.dev"
CRD = f"/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{CRD_NAME}"
NS = "rk-skew-r2-137"
NS_PATH = f"/api/v1/namespaces/{NS}"


def tmpdir(tc: unittest.TestCase) -> Path:
    d = Path(tempfile.mkdtemp())
    tc.addCleanup(shutil.rmtree, d, True)
    return d


def write_transcript(root: Path, group: str, client: str, **kw) -> Path:
    p = root / group / f"{client}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    t = {"group": group, "status": "PASS", "steps": [step_rec()], **kw}
    p.write_text(json.dumps(t))
    return p


def diff_rc(*argv: str) -> int:
    with _redirect(io.StringIO()):
        try:
            return cli.main(["diff", *argv])
        except SystemExit as e:  # argparse errors
            return e.code


def wait_dead(pid: int, timeout: float = 10) -> bool:
    """True once `pid` is gone or a zombie (reparented workers may not be reaped at once)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not controlplane._alive(pid):
            return True
        time.sleep(0.02)
    return False


def read_pid(path: Path, timeout: float = 10) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            txt = path.read_text().strip()
        except OSError:
            txt = ""
        if txt:
            return int(txt)
        time.sleep(0.02)
    raise AssertionError(f"{path} never written")


# ---- 1. run --expected and diff agree ---------------------------------------------------

def _finish_args(expected: Path, **kw):
    return SimpleNamespace(expected=str(expected), allow_skip=False, profile="control-plane", json=False, **kw)


def _run_finish(expected: Path, out: Path, names, results):
    versions = load_versions()
    owner = cli.RunOwner(FakeClient(), "run1")
    with _redirect(io.StringIO()):
        return cli._finish(_finish_args(expected), names, results, None, owner, {"serverVersion": "v1.37.3"},
                           SimpleNamespace(context="test"), versions, ["1.37"], ["3"], "t0", out, cli.SignalGuard())


class RunExpectedAgreesWithDiff(unittest.TestCase):
    def test_unexpected_transcript_fails_run_and_diff(self):
        tmp = tmpdir(self)
        exp, out = tmp / "golden", tmp / "out"
        for root in (exp, out):
            write_transcript(root, "crud", "kubectl-1.37")
            write_transcript(root, "helm", "helm-3")
        write_transcript(out, "crud", "helm-3")  # stale / unexpected transcript in --out
        results = [{"group": "crud", "client": "kubectl-1.37", "version": "v1.37.3", "status": "PASS", "pass": 1, "fail": 0, "skip": 0, "seconds": 0},
                   {"group": "helm", "client": "helm-3", "version": "v3.22.1", "status": "PASS", "pass": 1, "fail": 0, "skip": 0, "seconds": 0}]
        overall = _run_finish(exp, out, ["crud", "helm"], results)
        self.assertEqual(overall, "FAIL")
        self.assertEqual(cli.exit_code(overall), 1)
        summary = json.loads((out / "summary.json").read_text())
        self.assertEqual(summary["overall"], "FAIL")
        self.assertEqual(summary["golden_diffs_unattributed"], {"crud/helm-3": 1})
        golden_diff = json.loads((out / "golden-diff.json").read_text())
        self.assertTrue(golden_diff["crud/helm-3"][0].startswith("unexpected transcript"))
        self.assertEqual(diff_rc(str(exp), str(out)), 1)  # standalone diff agrees

    def test_missing_transcript_fails_run(self):
        tmp = tmpdir(self)
        exp, out = tmp / "golden", tmp / "out"
        for root in (exp, out):
            write_transcript(root, "crud", "kubectl-1.37")
            write_transcript(root, "helm", "helm-3")
        write_transcript(exp, "crud", "helm-3")  # golden the run never produced
        results = [{"group": "crud", "client": "kubectl-1.37", "version": "v", "status": "PASS", "pass": 1, "fail": 0, "skip": 0, "seconds": 0},
                   {"group": "helm", "client": "helm-3", "version": "v", "status": "PASS", "pass": 1, "fail": 0, "skip": 0, "seconds": 0}]
        self.assertEqual(_run_finish(exp, out, ["crud", "helm"], results), "FAIL")
        self.assertEqual(diff_rc(str(exp), str(out)), 1)

    def test_clean_run_passes_and_diff_is_zero(self):
        tmp = tmpdir(self)
        exp, out = tmp / "golden", tmp / "out"
        for root in (exp, out):
            write_transcript(root, "crud", "kubectl-1.37")
        results = [{"group": "crud", "client": "kubectl-1.37", "version": "v", "status": "PASS", "pass": 1, "fail": 0, "skip": 0, "seconds": 0}]
        self.assertEqual(_run_finish(exp, out, ["crud"], results), "PASS")
        self.assertNotIn("golden_diffs_unattributed", json.loads((out / "summary.json").read_text()))
        self.assertEqual(diff_rc(str(exp), str(out)), 0)

    def test_overall_status_golden_failed(self):
        self.assertEqual(cli.overall_status([{"status": "PASS"}], golden_failed=True), "FAIL")
        self.assertEqual(cli.overall_status([], golden_failed=True), "FAIL")


def _run_one_group(tmp: Path, client: FakeClient, uses_crd: bool = False, crd_uid: str | None = None):
    def ok(ctx):
        if crd_uid:
            ctx.vars["crd_uid"] = crd_uid
        return Res(0, "fine\n")
    group = Group("r2", "r2", "test-r2", "", lambda: [py("ok", ok)], uses_crd=uses_crd)
    args = SimpleNamespace(profile="control-plane", helm_kubectl="1.37", namespace="rk-skew", workdir=tmp, images={}, verbose=False,
                           keep_namespaces=False, reclaim_stale_namespaces=False, fail_fast=False, keep_workdir=False)
    versions = {"kubectl": {"1.37": {"version": "v1.37.3"}}}
    owner = cli.RunOwner(client, "run-r2")
    with _redirect(io.StringIO()):
        res = cli.run_group(group, "1.37", args, {"kubectl@1.37": "/bin/true"}, tmp / "kc", client, {}, versions, tmp / "out", owner,
                            cli.SignalGuard())
    return res, json.loads((tmp / "out" / "r2" / "kubectl-1.37.json").read_text())


def _ns_client(delete_status: int = 200, get_status: int | None = None, extra: dict | None = None) -> FakeClient:
    state = {}

    def post_ns(b):
        state["ns"] = {"metadata": {**b["metadata"], "uid": "ns-uid"}}
        return 201, state["ns"]

    def get_ns(b):
        if get_status is not None and "ns" in state and state.get("gets", 0) >= 1:
            return get_status, {"kind": "Status", "code": get_status}
        state["gets"] = state.get("gets", 0) + 1
        return (200, state["ns"]) if "ns" in state else (404, {})
    return FakeClient({("POST", "/api/v1/namespaces"): (post_ns, None), ("GET", NS_PATH): (get_ns, None),
                       ("DELETE", NS_PATH): (delete_status, {"message": "service unavailable"}), **(extra or {})})


class CleanupFailureFailsTranscript(unittest.TestCase):
    def test_namespace_delete_503_fails_transcript_and_diff(self):
        tmp = tmpdir(self)
        res, transcript = _run_one_group(tmp, _ns_client(delete_status=503))
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(res["cleanup_errors"] and "503" in res["cleanup_errors"][0])
        self.assertEqual(transcript["status"], "FAIL")
        self.assertIn("503", transcript["cleanup_errors"][0])
        self.assertEqual(transcript["counts"], {"pass": 1, "fail": 0, "skip": 0})
        # A golden recorded from a clean run differs from it: standalone diff exits 1.
        tmp2 = tmpdir(self)
        _, golden = _run_one_group(tmp2, _ns_client())
        self.assertEqual(golden["status"], "PASS")
        self.assertNotIn("cleanup_errors", golden)
        exp = tmp / "golden"
        (exp / "r2").mkdir(parents=True)
        (exp / "r2" / "kubectl-1.37.json").write_text(json.dumps(golden))
        got = diff_dirs(exp, tmp / "out")
        self.assertTrue(any("transcript status" in line for line in got["r2/kubectl-1.37"]))
        self.assertTrue(any("cleanup_errors" in line for line in got["r2/kubectl-1.37"]))
        self.assertEqual(diff_rc(str(exp), str(tmp / "out")), 1)
        self.assertEqual(diff_rc(str(exp), str(tmp2 / "out")), 0)
        self.assertEqual(cli.overall_status([res]), "FAIL")

    def test_namespace_lookup_503_during_cleanup_fails(self):
        tmp = tmpdir(self)
        res, transcript = _run_one_group(tmp, _ns_client(get_status=503))
        self.assertEqual(transcript["status"], "FAIL")
        self.assertTrue(any("503" in e for e in transcript["cleanup_errors"]))


# ---- 2. CRD ownership --------------------------------------------------------------------

class CrdOwnershipAlwaysChecked(unittest.TestCase):
    def test_recorded_uid_but_foreign_run_label_is_never_deleted(self):
        c = FakeClient({("GET", CRD): (200, {"metadata": {"uid": "uid-1", "labels": {cli.RUN_ID_LABEL: "another-run"}}}),
                        ("DELETE", CRD): (200, {})})
        owner = cli.RunOwner(c, "run1")
        self.assertEqual(owner.adopt_crd(CRD_NAME, "uid-1"), [])
        errs = owner.delete_crd(CRD_NAME)
        self.assertTrue(errs and "left alone" in errs[0])
        self.assertFalse([x for x in c.calls if x[0] == "DELETE"])

    def test_recorded_uid_but_label_missing_is_never_deleted(self):
        c = FakeClient({("GET", CRD): (200, {"metadata": {"uid": "uid-1"}}), ("DELETE", CRD): (200, {})})
        owner = cli.RunOwner(c, "run1")
        owner.adopt_crd(CRD_NAME, "uid-1")
        self.assertTrue(owner.delete_crd(CRD_NAME))
        self.assertFalse([x for x in c.calls if x[0] == "DELETE"])

    def test_recorded_uid_and_our_label_deletes_with_precondition(self):
        c = FakeClient({("GET", CRD): (200, {"metadata": {"uid": "uid-1", "labels": {cli.RUN_ID_LABEL: "run1"}}}), ("DELETE", CRD): (200, {})})
        owner = cli.RunOwner(c, "run1")
        owner.adopt_crd(CRD_NAME, "uid-1")
        self.assertEqual(owner.delete_crd(CRD_NAME), [])
        self.assertEqual([x[0] for x in c.calls], ["GET", "DELETE"])
        self.assertEqual(c.calls[-1][2]["preconditions"], {"uid": "uid-1"})

    def test_crd_already_gone_is_not_an_error(self):
        owner = cli.RunOwner(FakeClient(), "run1")
        owner.adopt_crd(CRD_NAME, "uid-1")
        self.assertEqual(owner.delete_crd(CRD_NAME), [])

    def test_non_404_lookup_errors_are_cleanup_errors(self):
        c = FakeClient({("GET", CRD): (503, {"message": "unavailable"}), ("GET", NS_PATH): (503, {})})
        owner = cli.RunOwner(c, "run1")
        errs = owner.adopt_crd(CRD_NAME, None)
        self.assertTrue(errs and "503" in errs[0])
        self.assertEqual(owner.crds, {})
        errs = owner.adopt_namespace(NS)
        self.assertTrue(errs and "503" in errs[0])
        owner.crds[CRD_NAME] = "uid-1"
        errs = owner.delete_crd(CRD_NAME)
        self.assertTrue(errs and "503" in errs[0])
        self.assertFalse([x for x in c.calls if x[0] == "DELETE"])
        # 404 stays "nothing to clean up".
        quiet = cli.RunOwner(FakeClient(), "run1")
        self.assertEqual(quiet.adopt_crd(CRD_NAME, None), [])
        self.assertEqual(quiet.adopt_namespace(NS), [])

    def test_crd_lookup_503_fails_the_group_transcript(self):
        tmp = tmpdir(self)
        name = "skewwidgets.r2137.rk-skew.skew.rustkube.dev"
        c = _ns_client(extra={("GET", f"/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}"): (503, {"message": "unavailable"})})
        res, transcript = _run_one_group(tmp, c, uses_crd=True)  # no crd_uid captured: ownership must be looked up
        self.assertEqual(transcript["status"], "FAIL")
        self.assertTrue(any("crd" in e and "503" in e for e in transcript["cleanup_errors"]))
        self.assertEqual(cli.overall_status([res]), "FAIL")


# ---- 3. strict watch-410 ------------------------------------------------------------------

ERR_410 = {"type": "ERROR", "object": {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
                                       "message": "too old resource version: 1 (4711)", "reason": "Expired", "code": 410}}


def http_res(raw: bytes) -> Res:
    """A Res as KubeClient.request builds it (raw body + leniently parsed data)."""
    text = raw.decode("utf-8", "replace")
    try:
        body = json.loads(text) if text.strip() else None
    except ValueError:
        try:
            from skewharness.normalize import parse_json_stream
            body = {"stream": parse_json_stream(text)}
        except ValueError:
            body = text
    data = {"status": 200, "headers": {}, "body": body}
    return Res(0, json.dumps(data), "", data=data, raw=raw)


class StrictWatch410(unittest.TestCase):
    def ok(self, raw: bytes) -> bool:
        return w._expired(http_res(raw), None)[0]

    def test_accepts_empty_body_or_one_expired_error_event(self):
        self.assertTrue(self.ok(b""))
        self.assertTrue(self.ok(json.dumps(ERR_410).encode() + b"\n"))
        self.assertTrue(self.ok(json.dumps(ERR_410).encode()))

    def test_rejects_plain_text_and_non_watch_event_json(self):
        cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "w4"}, "data": {"z": "1"}}
        for raw in (b"hello, this is not a watch stream\n", json.dumps(cm).encode() + b"\n", json.dumps(ERR_410["object"]).encode(),
                    b"null", b"\n", b"   ", json.dumps({"type": "ERROR"}).encode(), json.dumps({"type": "BOGUS", "object": {}}).encode(),
                    json.dumps({"type": "ERROR", "object": "x"}).encode(), json.dumps({**ERR_410, "extra": 1}).encode(),
                    json.dumps(ERR_410).encode() + b"\ntrailing garbage\n", json.dumps(ERR_410).encode() + b" {}\n"):
            self.assertFalse(self.ok(raw), raw)

    def test_rejects_other_watch_events(self):
        added = {"type": "ADDED", "object": {"kind": "ConfigMap", "metadata": {"name": "w4"}}}
        err500 = {"type": "ERROR", "object": {"kind": "Status", "code": 500, "reason": "InternalError"}}
        not_status = {"type": "ERROR", "object": {"kind": "ConfigMap", "code": 410, "reason": "Expired"}}
        for evs in ([added], [ERR_410, ERR_410], [err500], [not_status], [ERR_410, added]):
            raw = b"".join(json.dumps(e).encode() + b"\n" for e in evs)
            self.assertFalse(self.ok(raw), evs)

    def test_parse_watch_body(self):
        evs = [{"type": t, "object": {"kind": "ConfigMap"}} for t in ("ADDED", "MODIFIED", "DELETED", "BOOKMARK")] + [ERR_410]
        self.assertEqual(w.parse_watch_body(b"".join(json.dumps(e).encode() + b"\n" for e in evs)), evs)
        self.assertEqual(w.parse_watch_body(b""), [])
        with self.assertRaises(ValueError):
            w.parse_watch_body(b'{"kind": "ConfigMap"}\n')
        with self.assertRaises(ValueError):
            w.parse_watch_body(b"plain text")

    def test_data_only_fallback_is_strict_too(self):
        bare = lambda body: Res(0, data={"status": 200, "body": body})
        self.assertTrue(w._expired(bare(None), None)[0])
        self.assertTrue(w._expired(bare(ERR_410), None)[0])
        self.assertFalse(w._expired(bare("not json"), None)[0])
        self.assertFalse(w._expired(bare({"kind": "ConfigMap", "metadata": {}}), None)[0])
        self.assertFalse(w._expired(bare({"stream": [ERR_410, {"kind": "ConfigMap"}]}), None)[0])

    def test_check_description_unchanged(self):
        # The description is recorded in the goldens: stricter validation must not change it.
        self.assertEqual(w._expired(http_res(b""), None)[1],
                         "watch from a too-old RV: exactly one ERROR event 410 Expired, or (history still held) an empty replay")

    def test_bookmark_check_rejects_non_watch_payload(self):
        ctx = SimpleNamespace(vars={"rv_bm": "5"})
        bm = {"type": "BOOKMARK", "object": {"kind": "ConfigMap", "apiVersion": "v1", "metadata": {"resourceVersion": "9"}}}
        self.assertTrue(w._bookmark_checks(http_res(json.dumps(bm).encode() + b"\n"), ctx)[0])
        self.assertFalse(w._bookmark_checks(http_res(json.dumps(bm["object"]).encode()), ctx)[0])
        self.assertFalse(w._bookmark_checks(http_res(b"BOOKMARK"), ctx)[0])


class StrictWatchListOrdering(unittest.TestCase):
    @staticmethod
    def _added(name: str, rv: str) -> dict:
        return {"type": "ADDED", "object": {"kind": "ConfigMap", "apiVersion": "v1", "metadata": {"name": name, "resourceVersion": rv}}}

    @staticmethod
    def _progress_bm(rv: str) -> dict:
        return {"type": "BOOKMARK", "object": {"kind": "ConfigMap", "apiVersion": "v1", "metadata": {"resourceVersion": rv}}}

    @staticmethod
    def _end_bm(rv: str) -> dict:
        return {
            "type": "BOOKMARK",
            "object": {
                "kind": "ConfigMap",
                "apiVersion": "v1",
                "metadata": {"resourceVersion": rv, "annotations": {w.INITIAL_EVENTS_END: "true"}},
            },
        }

    def test_accepts_exact_seeded_added_then_end_bookmark_and_trailing_progress(self):
        good = [self._added("w3a", "10"), self._added("w3b", "11"), self._end_bm("12")]
        ok, desc = w._initial_events_end(Res(0, data=good), None)
        self.assertTrue(ok)
        self.assertEqual(desc, "2 initial ADDED events then a BOOKMARK annotated k8s.io/initial-events-end=true")
        self.assertTrue(w._bookmark_covers_initial(Res(0, data=good), None)[0])

        # Reverse order of seeded objects + optional progress bookmark after end bookmark is valid.
        good_rev = [self._added("w3b", "11"), self._added("w3a", "10"), self._end_bm("11"), self._progress_bm("15")]
        self.assertTrue(w._initial_events_end(Res(0, data=good_rev), None)[0])
        self.assertTrue(w._bookmark_covers_initial(Res(0, data=good_rev), None)[0])

    def test_rejects_added_after_end_bookmark_and_interleaved_progress(self):
        # Exact P1-1 regression: ADDED w3a, progress bookmark, end bookmark, then ADDED w3b.
        repro = [self._added("w3a", "10"), self._progress_bm("11"), self._end_bm("12"), self._added("w3b", "13")]
        self.assertFalse(w._initial_events_end(Res(0, data=repro), None)[0])

        # Extra ADDED after the end bookmark must also be rejected.
        extra_after = [self._added("w3a", "10"), self._added("w3b", "11"), self._end_bm("12"), self._added("w3c", "13")]
        self.assertFalse(w._initial_events_end(Res(0, data=extra_after), None)[0])

        # Duplicate seeded object (missing w3b) or wrong object name before end bookmark.
        dup_before = [self._added("w3a", "10"), self._added("w3a", "11"), self._end_bm("12")]
        self.assertFalse(w._initial_events_end(Res(0, data=dup_before), None)[0])
        wrong_name = [self._added("w3a", "10"), self._added("w3x", "11"), self._end_bm("12")]
        self.assertFalse(w._initial_events_end(Res(0, data=wrong_name), None)[0])

        # Progress bookmark before initial events shifts end bookmark off index 2.
        early_bm = [self._progress_bm("9"), self._added("w3a", "10"), self._added("w3b", "11"), self._end_bm("12")]
        self.assertFalse(w._initial_events_end(Res(0, data=early_bm), None)[0])

        # Duplicate end bookmark or non-bookmark event after end bookmark.
        dup_end = [self._added("w3a", "10"), self._added("w3b", "11"), self._end_bm("12"), self._end_bm("13")]
        self.assertFalse(w._initial_events_end(Res(0, data=dup_end), None)[0])
        mod_after = [
            self._added("w3a", "10"),
            self._added("w3b", "11"),
            self._end_bm("12"),
            {"type": "MODIFIED", "object": {"kind": "ConfigMap", "metadata": {"name": "w3a", "resourceVersion": "13"}}},
        ]
        self.assertFalse(w._initial_events_end(Res(0, data=mod_after), None)[0])

        # End bookmark RV older than initial ADDED RV fails _bookmark_covers_initial.
        stale_bm = [self._added("w3a", "10"), self._added("w3b", "12"), self._end_bm("11")]
        self.assertFalse(w._bookmark_covers_initial(Res(0, data=stale_bm), None)[0])


# ---- 4. process groups -------------------------------------------------------------------

LEADER_EXITS = 'sleep 60 & echo $! > "$1"; exit 0'


def spawn_exiting_leader(tmp: Path) -> tuple[subprocess.Popen, int]:
    """A group leader that forks a worker and exits at once; returns (leader, worker pid)."""
    pidf = tmp / "worker.pid"
    p = subprocess.Popen(["sh", "-c", LEADER_EXITS, "sh", str(pidf)], start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    util.register_child(p, pgid=p.pid)
    worker = read_pid(pidf)
    p.wait(timeout=10)  # leader gone (and reaped); the worker is still in its group
    return p, worker


class ProcessGroupsAlwaysKilled(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir(self)
        self.workers: list[int] = []
        self.addCleanup(self._kill_workers)

    def _kill_workers(self):
        for pid in self.workers:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def leader(self):
        p, worker = spawn_exiting_leader(self.tmp)
        self.workers.append(worker)
        self.assertTrue(controlplane._alive(worker))
        self.assertEqual(os.getpgid(worker), p.pid)
        return p, worker

    def test_kill_process_group_after_leader_exited(self):
        p, worker = self.leader()
        util.kill_process_group(p, signal.SIGKILL)
        self.assertTrue(wait_dead(worker))
        util.unregister_child(p)

    def test_kill_children_reaches_workers_of_exited_leaders(self):
        p, worker = self.leader()
        util.kill_children(grace=0.5)
        self.assertTrue(wait_dead(worker))

    def test_cleanup_bg_kills_group_of_exited_leader(self):
        ctx = make_ctx(self.tmp)
        p, worker = self.leader()
        ctx.bg["watch"] = (p, self.tmp / "o", self.tmp / "e")
        cleanup_bg(ctx)
        self.assertTrue(wait_dead(worker))
        self.assertEqual(ctx.bg, {})

    def test_bg_stop_kills_group_of_exited_leader(self):
        ctx = make_ctx(self.tmp)
        p, worker = self.leader()
        (self.tmp / "o").write_text("")
        (self.tmp / "e").write_text("")
        ctx.bg["watch"] = (p, self.tmp / "o", self.tmp / "e")
        rec = run_step(bg_stop("watch-stop", "watch", rc=0), ctx)
        self.assertEqual(rec["status"], "pass")
        self.assertTrue(wait_dead(worker))

    def test_step_timeout_kills_whole_group(self):
        ctx = make_ctx(self.tmp)
        fake = self.tmp / "kubectl"
        pidf = self.tmp / "timeout-worker.pid"
        fake.write_text(f'#!/bin/sh\nsleep 60 &\necho $! > "{pidf}"\nwait\n')
        fake.chmod(0o755)
        ctx.bins["kubectl"] = str(fake)
        rec = run_step(k("slow", "get", "cm", timeout=1, rc=None, compare="rc"), ctx)
        worker = read_pid(pidf)
        self.workers.append(worker)
        self.assertIsNone(rec["rc"])
        self.assertTrue(wait_dead(worker), "a worker survived the timed-out step")

    def test_run_in_group_normal_exit(self):
        rc, out, err = util.run_in_group(["sh", "-c", "cat; echo err >&2; exit 3"], "in\n", 10, dict(os.environ), self.tmp)
        self.assertEqual((rc, out, err), (3, "in\n", "err\n"))

    def test_run_in_group_sigterm_between_spawn_and_register(self):
        real_popen = subprocess.Popen
        real_register = util.register_child
        spawned: list[subprocess.Popen] = []
        events: list[str] = []
        registered_pgids: list[int | None] = []
        sleep = shutil.which("sleep") or "/bin/sleep"

        def cleanup_spawned():
            for p in spawned:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                for pipe in (p.stdin, p.stdout, p.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
                util.unregister_child(p)

        self.addCleanup(cleanup_spawned)

        def racing_popen(*args, **kwargs):
            proc = real_popen(*args, **kwargs)
            spawned.append(proc)
            events.append("spawned")
            os.kill(os.getpid(), signal.SIGTERM)
            events.append("sigterm_sent")
            return proc

        def spying_register(p, pgid=None):
            res = real_register(p, pgid=pgid)
            self.assertIn(p, util._CHILDREN)
            registered_pgids.append(util.child_pgid(p))
            events.append("registered")
            return res

        with cli.SignalGuard() as guard, _redirect(io.StringIO()), \
                mock.patch.object(util.subprocess, "Popen", side_effect=racing_popen), \
                mock.patch.object(util, "register_child", side_effect=spying_register):
            with self.assertRaises(cli.Interrupted) as cm:
                util.run_in_group([sleep, "60"], None, 30, dict(os.environ), self.tmp)
            events.append("interrupted")
            with guard.deferred():
                util.kill_children(grace=0.5)

        self.assertEqual(len(spawned), 1)
        proc = spawned[0]
        self.assertEqual(cm.exception.signum, signal.SIGTERM)
        self.assertEqual(cm.exception.exit_code, 143)
        self.assertEqual(guard.received, signal.SIGTERM)
        self.assertEqual(events, ["spawned", "sigterm_sent", "registered", "interrupted"])
        self.assertEqual(registered_pgids, [proc.pid])
        self.assertIsNotNone(proc.poll(), "spawned child was not reaped after SIGTERM")
        self.assertTrue(wait_dead(proc.pid), "spawned child survived SIGTERM during spawn-to-register window")
        self.assertFalse(util.group_alive(proc.pid), "spawned process group survived SIGTERM")
        self.assertNotIn(proc, util._CHILDREN)

    def test_bg_start_sigterm_between_spawn_and_register(self):
        real_popen = subprocess.Popen
        real_register = engine.register_child
        spawned: list[subprocess.Popen] = []
        events: list[str] = []
        ctx = make_ctx(self.tmp)
        fake = self.tmp / "kubectl"
        fake.write_text("#!/bin/sh\nexec sleep 60\n")
        fake.chmod(0o755)
        ctx.bins["kubectl"] = str(fake)

        def cleanup_spawned():
            for p in spawned:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                util.unregister_child(p)

        self.addCleanup(cleanup_spawned)

        def racing_popen(*args, **kwargs):
            proc = real_popen(*args, **kwargs)
            spawned.append(proc)
            events.append("spawned")
            os.kill(os.getpid(), signal.SIGTERM)
            events.append("sigterm_sent")
            return proc

        def spying_register(p, pgid=None):
            res = real_register(p, pgid=pgid)
            events.append("registered")
            return res

        with cli.SignalGuard() as guard, _redirect(io.StringIO()), \
                mock.patch.object(engine.subprocess, "Popen", side_effect=racing_popen), \
                mock.patch.object(engine, "register_child", side_effect=spying_register):
            with self.assertRaises(cli.Interrupted) as cm:
                run_step(bg_start("bg-race", "get", "cm"), ctx)
            events.append("interrupted")
            self.assertEqual(len(spawned), 1)
            self.assertIn(spawned[0], util._CHILDREN)
            with guard.deferred():
                killed = util.kill_children(grace=0.5)

        proc = spawned[0]
        self.assertEqual(cm.exception.signum, signal.SIGTERM)
        self.assertEqual(events, ["spawned", "sigterm_sent", "registered", "interrupted"])
        self.assertEqual(killed, 1)
        self.assertIsNotNone(proc.poll())
        self.assertTrue(wait_dead(proc.pid))
        self.assertFalse(util.group_alive(proc.pid))


class ControlPlaneRollback(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir(self)
        self.addCleanup(controlplane.rollback_started)
        controlplane._STARTED.clear()

    def test_pidfile_write_failure_rolls_back(self):
        (self.tmp / "etcd.pid").mkdir()  # the pid file cannot be written
        sleep = shutil.which("sleep") or "/bin/sleep"
        with self.assertRaises(OSError):
            controlplane._spawn(self.tmp, "etcd", [sleep, "60"])
        self.assertEqual(len(controlplane._STARTED), 1)  # tracked before the pid file write
        p = controlplane._STARTED[0].proc
        self.assertEqual(controlplane.rollback_started(self.tmp, grace=5), ["etcd"])
        self.assertIsNotNone(p.poll())
        self.assertEqual(controlplane._STARTED, [])

    def test_up_failure_kills_everything_started(self):
        sleep = shutil.which("sleep") or "/bin/sleep"
        procs = []

        def fake_up(d, cache, controllers, port):
            controlplane._spawn(d, "etcd", [sleep, "60"])
            procs.append(controlplane._STARTED[-1].proc)
            (d / "kube-apiserver.pid").mkdir()  # pid file write fails for the 2nd daemon
            try:
                controlplane._spawn(d, "kube-apiserver", [sleep, "61"])
            finally:
                procs.append(controlplane._STARTED[-1].proc)
            raise AssertionError("unreachable")
        with mock.patch.dict(os.environ, {"SKEW_HARNESS_SANDBOX": "1"}), \
                mock.patch.object(controlplane, "_up", fake_up), mock.patch.object(controlplane, "_require_ports_free", lambda ports: None), \
                _redirect(io.StringIO()):
            with self.assertRaises(IsADirectoryError) as cm:
                controlplane.up(self.tmp, self.tmp / "cache")
        self.assertIn("kube-apiserver.pid", str(cm.exception))
        self.assertTrue((self.tmp / "kube-apiserver.pid").is_dir())  # down() left the non-file alone
        self.assertEqual(len(procs), 2)
        for p in procs:
            self.assertIsNotNone(p.poll(), "a daemon started by a failed `up` is still running")
        self.assertFalse((self.tmp / "etcd.pid").exists())

    def test_readiness_failure_kills_worker_children_too(self):
        pidf = self.tmp / "w.pid"

        def fake_up(d, cache, controllers, port):
            controlplane._spawn(d, "etcd", ["sh", "-c", f'sleep 60 & echo $! > "{pidf}"; wait'])
            read_pid(pidf)  # the daemon has forked its worker
            raise SystemExit("control plane not ready (/readyz); see logs")
        with mock.patch.dict(os.environ, {"SKEW_HARNESS_SANDBOX": "1"}), \
                mock.patch.object(controlplane, "_up", fake_up), mock.patch.object(controlplane, "_require_ports_free", lambda ports: None), \
                _redirect(io.StringIO()):
            with self.assertRaises(SystemExit):
                controlplane.up(self.tmp, self.tmp / "cache")
        worker = read_pid(pidf)
        self.addCleanup(lambda: os.kill(worker, signal.SIGKILL) if controlplane._alive(worker) else None)
        self.assertTrue(wait_dead(worker))

    def test_control_plane_up_sigterm_between_spawn_and_register(self):
        real_popen = subprocess.Popen
        real_rollback = controlplane.rollback_started
        spawned: list[subprocess.Popen] = []
        sleep = shutil.which("sleep") or "/bin/sleep"

        def cleanup_spawned():
            for p in spawned:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass

        self.addCleanup(cleanup_spawned)

        class UnhandledSigterm(BaseException):
            pass

        def outer_sigterm(signum, frame):
            raise UnhandledSigterm(signum)

        old_handler = signal.signal(signal.SIGTERM, outer_sigterm)
        self.addCleanup(signal.signal, signal.SIGTERM, old_handler)

        for action, inner_name, daemon in (("up", "_up", "etcd"), ("k3s-up", "_k3s_up", "k3s")):
            with self.subTest(action=action):
                run_dir = self.tmp / action
                events: list[str] = []
                active_guards_during_spawn: list[int] = []
                rollback_stopped: list[list[str]] = []
                case_spawned: list[subprocess.Popen] = []

                class TrackingList(list):
                    def append(self, item):
                        super().append(item)
                        events.append("registered")

                def racing_popen(*args, **kwargs):
                    active_guards_during_spawn.append(len(util._ACTIVE_GUARDS))
                    proc = real_popen(*args, **kwargs)
                    spawned.append(proc)
                    case_spawned.append(proc)
                    events.append("spawned")
                    os.kill(os.getpid(), signal.SIGTERM)
                    events.append("sigterm_sent")
                    return proc

                def spying_rollback(d=None, grace=10):
                    events.append("rollback")
                    stopped = real_rollback(d, grace=grace)
                    rollback_stopped.append(stopped)
                    return stopped

                def fake_inner(d, *_rest):
                    controlplane._spawn(d, daemon, [sleep, "60"])
                    raise AssertionError("Interrupted should have been raised on exit from _spawn")

                tracked = TrackingList()
                with mock.patch.dict(os.environ, {"SKEW_HARNESS_SANDBOX": "1"}), \
                        mock.patch.object(controlplane, "_STARTED", tracked), \
                        mock.patch.object(controlplane, inner_name, fake_inner), \
                        mock.patch.object(controlplane, "_require_ports_free", lambda ports: None), \
                        mock.patch.object(controlplane.subprocess, "Popen", side_effect=racing_popen), \
                        mock.patch.object(controlplane, "rollback_started", side_effect=spying_rollback), \
                        _redirect(io.StringIO()):
                    rc = cli.main(["control-plane", action, "--dir", str(run_dir)])

                self.assertEqual(rc, 128 + signal.SIGTERM)
                self.assertEqual(active_guards_during_spawn, [1])
                self.assertEqual(util._ACTIVE_GUARDS, [])
                self.assertEqual(events, ["spawned", "sigterm_sent", "registered", "rollback"])
                self.assertEqual(rollback_stopped, [[daemon]])
                self.assertEqual(len(case_spawned), 1)
                proc = case_spawned[0]
                self.assertIsNotNone(proc.poll(), f"spawned {daemon} daemon was not reaped on rollback")
                self.assertTrue(wait_dead(proc.pid), f"spawned {daemon} daemon survived SIGTERM rollback")
                self.assertFalse(util.group_alive(proc.pid), f"spawned {daemon} process group survived rollback")
                self.assertEqual(tracked, [])
                self.assertFalse((run_dir / f"{daemon}.pid").exists())


# ---- 5. protobuf strictness --------------------------------------------------------------

def _cm(name: str) -> bytes:
    return proto.enc(1, proto.enc(1, name))


def _frame(env: bytes) -> bytes:
    return struct.pack(">I", len(env)) + env


def _watch_event(t: str = "ADDED", name: str = "a") -> bytes:
    return proto.enc(1, t) + proto.enc(2, proto.enc(1, proto.envelope("v1", "ConfigMap", _cm(name))))


class StrictProtobuf(unittest.TestCase):
    def test_bare_magic_rejected_by_envelope_decoder(self):
        with self.assertRaisesRegex(proto.ProtoError, "empty"):
            proto.decode_unknown(b"k8s\x00")
        self.assertIn("decodeError", decode_binary("application/vnd.kubernetes.protobuf", b"k8s\x00"))

    def test_envelope_without_kind_rejected(self):
        with self.assertRaises(proto.ProtoError):
            proto.decode_unknown(proto.MAGIC + proto.enc(2, _cm("a")))  # no typeMeta
        with self.assertRaises(proto.ProtoError):
            proto.decode_unknown(proto.envelope("v1", "", _cm("a")))

    def test_valid_envelope_still_decodes(self):
        out = proto.decode_unknown(proto.envelope("v1", "ConfigMap", _cm("a")))
        self.assertEqual(out["object"]["metadata"]["name"], "a")

    def test_watch_frame_outer_kind_must_be_watch_event(self):
        good = _frame(proto.envelope("meta.k8s.io/v1", "WatchEvent", _watch_event()))
        self.assertEqual(proto.decode_watch_stream(good)[0]["type"], "ADDED")
        for kind in ("Secret", "Status", "ConfigMap"):
            bad = _frame(proto.envelope("v1", kind, _watch_event()))
            with self.assertRaisesRegex(proto.ProtoError, "WatchEvent"):
                proto.decode_watch_stream(good + bad)
            self.assertIn("decodeError", decode_binary("application/vnd.kubernetes.protobuf;stream=watch", bad))

    def test_bare_watch_event_frames_as_kube_apiserver_sends_them(self):
        evs = proto.decode_watch_stream(_frame(_watch_event("MODIFIED", "t1")))
        self.assertEqual([(e["type"], e["object"]["kind"], e["object"]["metadata"]["name"]) for e in evs], [("MODIFIED", "ConfigMap", "t1")])

    def test_bare_frame_must_look_exactly_like_a_watch_event(self):
        with self.assertRaisesRegex(proto.ProtoError, "not a WatchEvent"):
            proto.decode_watch_stream(_frame(_cm("t1")))  # a bare ConfigMap message (field 1 = metadata... + extra)
        with self.assertRaisesRegex(proto.ProtoError, "not a WatchEvent"):
            proto.decode_watch_stream(_frame(_watch_event() + proto.enc(3, "x")))
        with self.assertRaises(proto.ProtoError):  # object raw is not an envelope
            proto.decode_watch_stream(_frame(proto.enc(1, "ADDED") + proto.enc(2, proto.enc(1, _cm("a")))))
        with self.assertRaisesRegex(proto.ProtoError, "without an object"):
            proto.decode_watch_stream(_frame(proto.enc(1, "ADDED")))

    def test_watch_frame_with_bad_envelope_or_type_rejected(self):
        with self.assertRaises(proto.ProtoError):
            proto.decode_watch_stream(_frame(b"k8s\x00"))
        with self.assertRaisesRegex(proto.ProtoError, "event type"):
            proto.decode_watch_stream(_frame(proto.envelope("meta.k8s.io/v1", "WatchEvent", _watch_event("EXPLODED"))))


# ---- 6. YAML text normalisation ----------------------------------------------------------

YAML_LIST = """apiVersion: v1
items:
- apiVersion: v1
  data:
    continue: user-continue
    token: user-token
  kind: ConfigMap
  metadata:
    annotations:
      continue: annotation-continue
      token: annotation-token
    name: c1
    resourceVersion: "41"
kind: List
metadata:
  continue: eyJ2IjoibWV0YS5rOHMuaW8vdjEiLCJydiI6NDEsInN0YXJ0IjoiYzFcdTAwMDAifQ
  resourceVersion: "41"
"""

YAML_TOKEN = """apiVersion: authentication.k8s.io/v1
kind: TokenRequest
metadata:
  name: sa
spec:
  audiences:
  - https://kubernetes.default.svc
status:
  expirationTimestamp: "2026-12-03T00:00:00Z"
  token: eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln
"""


class YamlOpaqueTextScoped(unittest.TestCase):
    def test_list_metadata_continue_normalised_user_keys_kept(self):
        out = scope_rv_text(YAML_LIST)
        self.assertIn("metadata:\n  continue: <continue>\n", out)
        self.assertIn("    continue: user-continue\n    token: user-token\n", out)
        self.assertIn("      continue: annotation-continue\n      token: annotation-token\n", out)
        self.assertNotIn("eyJ2Ijoi", out)

    def test_status_token_normalised(self):
        out = scope_rv_text(YAML_TOKEN)
        self.assertIn("status:\n  expirationTimestamp: \"2026-12-03T00:00:00Z\"\n  token: <token>\n", out)
        self.assertIn("metadata:\n  name: sa\n", out)

    def test_quoted_values_and_json_text(self):
        self.assertEqual(scope_rv_text("metadata:\n  continue: \"abc\"\n"), "metadata:\n  continue: \"<continue>\"\n")
        self.assertEqual(scope_rv_text("status:\n  token: 'abc'\n"), "status:\n  token: '<token>'\n")
        multi = '{\n  "data": {\n    "token": "keep"\n  },\n  "metadata": {\n    "continue": "abc"\n  },\n  "status": {\n    "token": "t"\n  }\n}'
        got = scope_rv_text(multi)
        self.assertIn('"token": "keep"', got)
        self.assertIn('"continue": "<continue>"', got)
        self.assertIn('"token": "<token>"', got)
        self.assertEqual(scope_rv_text('{"data":{"continue":"x"},"metadata":{"continue":"y"}}'),
                         '{"data":{"continue":"x"},"metadata":{"continue":"<continue>"}}')

    def test_empty_and_non_string_values_kept(self):
        for s in ('metadata:\n  continue: ""\n', "metadata:\n  continue: null\n", "status:\n  token: true\n", "metadata:\n  continue:\n"):
            self.assertEqual(scope_rv_text(s), s)

    def test_text_normaliser_applies_it(self):
        out = Normalizer().text(YAML_TOKEN + "---\n" + YAML_LIST)
        self.assertIn("  token: <token>", out)
        self.assertIn("  continue: <continue>", out)
        self.assertIn("    token: user-token", out)
        self.assertNotIn("<jwt>", out)


# ---- 7. diff: client validation and exit codes ----------------------------------------------

class DiffExitCodes(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir(self)
        self.exp, self.act = self.tmp / "exp", self.tmp / "act"
        for root in (self.exp, self.act):
            write_transcript(root, "crud", "kubectl-1.37")

    def test_known_client_ids_come_from_versions(self):
        ids = known_client_ids(load_versions())
        self.assertIn("kubectl-1.37", ids)
        self.assertIn("helm-4", ids)
        self.assertNotIn("kubectl-9.99", ids)

    def test_exit_0_identical(self):
        self.assertEqual(diff_rc(str(self.exp), str(self.act)), 0)
        self.assertEqual(diff_rc(str(self.exp), str(self.act), "--client", "kubectl-1.37", "--group", "crud"), 0)

    def test_exit_1_differences(self):
        write_transcript(self.act, "crud", "kubectl-1.37", steps=[step_rec(stdout="b\n")])
        self.assertEqual(diff_rc(str(self.exp), str(self.act)), 1)

    def test_exit_1_trailing_newline(self):
        write_transcript(self.act, "crud", "kubectl-1.37", steps=[step_rec(stdout="a")])
        self.assertEqual(diff_rc(str(self.exp), str(self.act)), 1)

    def test_exit_1_missing_and_unexpected_transcripts(self):
        write_transcript(self.exp, "crud", "kubectl-1.36")
        self.assertEqual(diff_rc(str(self.exp), str(self.act)), 1)  # missing from actual
        (self.exp / "crud" / "kubectl-1.36.json").unlink()
        write_transcript(self.act, "watch", "kubectl-1.37")
        self.assertEqual(diff_rc(str(self.exp), str(self.act)), 1)  # unexpected extra

    def test_exit_2_missing_or_empty_baseline_or_actual(self):
        self.assertEqual(diff_rc(str(self.tmp / "nope"), str(self.act)), 2)
        (self.tmp / "empty").mkdir()
        self.assertEqual(diff_rc(str(self.tmp / "empty"), str(self.act)), 2)
        self.assertEqual(diff_rc(str(self.exp), str(self.tmp / "nope")), 2)

    def test_exit_2_unknown_group_or_client(self):
        self.assertEqual(diff_rc(str(self.exp), str(self.act), "--group", "bogus"), 2)
        self.assertEqual(diff_rc(str(self.exp), str(self.act), "--client", "oc-4.1"), 2)
        # Present on both sides but not in the pinned client matrix: still an error.
        for root in (self.exp, self.act):
            write_transcript(root, "crud", "kubectl-9.99")
        self.assertEqual(diff_rc(str(self.exp), str(self.act), "--client", "kubectl-9.99"), 2)
        self.assertEqual(diff_rc(str(self.exp), str(self.act), "--client", "kubectl-1.37,kubectl-9.99"), 2)
        with self.assertRaisesRegex(DiffError, "pinned"):
            diff_dirs(self.exp, self.act, clients=["kubectl-9.99"], known_clients=known_client_ids(load_versions()))

    def test_exit_2_nothing_to_compare_and_bad_args(self):
        self.assertEqual(diff_rc(str(self.exp), str(self.act), "--client", "helm-4"), 2)  # pinned, but no transcripts
        self.assertEqual(diff_rc(str(self.exp)), 2)  # argparse: missing positional
        self.assertEqual(diff_rc(str(self.exp), str(self.act), "--max-lines", "many"), 2)


# ---- 8. kubectl-watch: strict LIST-before-WATCH request ordering ---------------------------

def _load_test_watch():
    path = HERE.parent / "kubectl-watch" / "test_watch.py"
    spec = importlib.util.spec_from_file_location("rk_test_watch_r3", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StrictListBeforeWatchOrder(unittest.TestCase):
    COLLECTION = "/api/v1/namespaces/watch-1-37/configmaps"
    ITEM = "/api/v1/namespaces/watch-1-37/configmaps/res-auto"
    SELECTOR = "res=auto"

    @classmethod
    def setUpClass(cls):
        cls.tw = _load_test_watch()

    def _req(self, target: str, *, method: str = "GET", status: int = 200) -> dict:
        return {"method": method, "status": status, "target": target}

    def test_accepts_list_then_watch_with_exact_path_and_selector(self):
        list_req = self._req(f"{self.COLLECTION}?labelSelector=res%3Dauto")
        watch_req = self._req(f"{self.COLLECTION}?labelSelector=res%3Dauto&resourceVersion=42&watch=true")
        self.assertEqual(
            self.tw._find_list_before_watch([list_req, watch_req], self.COLLECTION, self.SELECTOR),
            (list_req, watch_req),
        )
        # Explicit watch=false on LIST is also accepted.
        list_false = self._req(f"{self.COLLECTION}?labelSelector=res%3Dauto&watch=false")
        self.assertEqual(
            self.tw._find_list_before_watch([list_false, watch_req], self.COLLECTION, self.SELECTOR),
            (list_false, watch_req),
        )

    def test_rejects_watch_before_list(self):
        watch_req = self._req(f"{self.COLLECTION}?labelSelector=res%3Dauto&resourceVersion=42&watch=true")
        list_req = self._req(f"{self.COLLECTION}?labelSelector=res%3Dauto")
        self.assertIsNone(
            self.tw._find_list_before_watch([watch_req, list_req], self.COLLECTION, self.SELECTOR)
        )
        # Even if a second WATCH appears after the trailing LIST, the first matching WATCH had no prior LIST.
        self.assertIsNone(
            self.tw._find_list_before_watch([watch_req, list_req, watch_req], self.COLLECTION, self.SELECTOR)
        )

    def test_rejects_item_get_instead_of_collection_list(self):
        item_get = self._req(f"{self.ITEM}?labelSelector=res%3Dauto")
        watch_req = self._req(f"{self.COLLECTION}?labelSelector=res%3Dauto&resourceVersion=42&watch=true")
        self.assertIsNone(
            self.tw._find_list_before_watch([item_get, watch_req], self.COLLECTION, self.SELECTOR)
        )
        # Also reject non-200 LIST, wrong selector, or missing selector.
        for bad_list in (
            self._req(f"{self.COLLECTION}?labelSelector=res%3Dauto", status=500),
            self._req(f"{self.COLLECTION}?labelSelector=res%3Dother"),
            self._req(f"{self.COLLECTION}"),
            self._req(f"{self.COLLECTION}?labelSelector=res%3Dauto&watch="),
        ):
            self.assertIsNone(
                self.tw._find_list_before_watch([bad_list, watch_req], self.COLLECTION, self.SELECTOR),
                bad_list,
            )


if __name__ == "__main__":
    unittest.main()
