"""Unit + mock-HTTPS end-to-end tests for tools/client-libs-polyglot.

Run (all three must pass):
    python3 -m unittest discover -s tools/client-libs-polyglot -p 'test_unit.py' -v
    python3 -O  -m unittest discover -s tools/client-libs-polyglot -p 'test_unit.py' -v
    python3 -OO -m unittest discover -s tools/client-libs-polyglot -p 'test_unit.py' -v

Stdlib only. The orchestrator runs in-process against mock_apiserver.MockServer
with scripted fake drivers (--driver-cmd), so the gate logic (identity refusal,
RBAC 403 enforcement, toolchain-skip never PASS, cleanup, redaction) is
exercised over real mTLS/bearer HTTPS. TestPythonDriverContract additionally
runs the real Python driver (kubernetes==<pin>) when an interpreter with the
pinned client is available (RK_POLYGLOT_PYTHON, the orchestrator's cached
venv, or this interpreter), and skips with the reason otherwise.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mock_apiserver as mk  # noqa: E402
import run_polyglot as rp  # noqa: E402

VERSIONS = json.loads((HERE / "versions.json").read_text())
PINS = {lang: VERSIONS["languages"][lang]["version"] for lang in rp.LANGS}
_TMP: tempfile.TemporaryDirectory | None = None
PKI: Path | None = None


def setUpModule() -> None:
    global _TMP, PKI
    _TMP = tempfile.TemporaryDirectory(prefix="rkpg-test-")
    PKI = Path(_TMP.name) / "pki"
    mk.make_pki(PKI)


def tearDownModule() -> None:
    if _TMP is not None:
        _TMP.cleanup()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

IDENTITY = {"gitCommit": "rustkube", "compiler": "rustc"}


def good_steps(lang: str, ns: str, identity: dict | None = None, skip_pod_io: bool = False,
               run_id: str = "abcd1234", ns_uid: str = "uid-ns-1") -> list[dict]:
    identity = identity or IDENTITY
    expected_sa = rp._expected_rbac_user(run_id)
    ev = {
        "version": dict(identity, gitVersion="v1.37.3"),
        "discovery": {"has_core_v1": True, "has_apps": True, "has_configmaps": True},
        "openapi_v3": {"configmap_schema": True},
        "namespace_create": {"namespace": ns, "uid": ns_uid, "http_status": 201, "nonce_label_verified": True},
        "configmap_crud": {"created_rv": "10", "updated_rv": "11", "deleted": True},
        "not_found_status": {"status": 404, "apiVersion": "v1", "kind": "Status", "status_field": "Failure",
                             "reason": "NotFound", "code": 404},
        "list_pagination": {"pages": 3, "items": 5, "terminated": True},
        "watch_resume": {"first_event_type": "ADDED", "resume_from_rv": "12", "resumed_event_type": "MODIFIED"},
        "patch_merge": {"content_type": "application/merge-patch+json", "verified": True},
        "patch_strategic": {"content_type": "application/strategic-merge-patch+json", "verified": True},
        "patch_apply": {"content_type": "application/apply-patch+yaml", "operation": "Apply", "manager": f"rk-polyglot-{lang}"},
        "rbac_forbidden": {"status": 403, "reason": "Forbidden", "authenticated": True,
                           "username": expected_sa, "message_names_user": True},
        "pod_logs": {"marker_found": True},
        "pod_exec": {"marker_found": True, "exit_code": 0},
        "namespace_delete": {"namespace": ns, "uid": ns_uid, "accepted": True},
    }
    out = []
    for name in rp.REQUIRED_STEPS:
        if skip_pod_io and name in rp.POD_IO_STEPS:
            out.append({"name": name, "status": "skipped", "detail": "--skip-pod-io", "evidence": {}})
        else:
            out.append({"name": name, "status": "pass", "detail": "", "evidence": dict(ev[name])})
    return out


def good_result(c: rp.LangContext) -> dict:
    return {"schema": rp.RESULT_SCHEMA, "lang": c.lang, "client_version": c.expected_client_version,
            "namespace": c.namespace, "run_id": c.run_id,
            "steps": good_steps(c.lang, c.namespace, c.identity, c.skip_pod_io, run_id=c.run_id)}


def ctx(lang: str = "python", skip_pod_io: bool = False) -> rp.LangContext:
    return rp.LangContext(lang, rp.lang_namespace(lang, "abcd1234"), "abcd1234", PINS[lang], dict(IDENTITY), skip_pod_io)


def step(result: dict, name: str) -> dict:
    return next(s for s in result["steps"] if s["name"] == name)


def base_report(**over) -> dict:
    rep = {
        "requested_langs": list(rp.LANGS),
        "languages": {lang: {"status": "pass"} for lang in rp.LANGS},
        "preflight": {"rbac": {"ok": True}},
        "cleanup": {"ok": True},
        "secrets_dir_removal": {"removed": True},
        "pending_ledger": [],
        "errors": [],
        "driver_overrides": [],
        "allow_control": False,
        "skip_pod_io": False,
        "target": {
            "mode": "boot",
            "kind": "rustkube",
            "server_binary": {"profile_hint": "release", "release_provenance": True},
        },
    }
    rep.update(over)
    return rep


def make_minimal_elf64(sections: list[tuple[str, int]]) -> bytes:
    """Build a valid minimal 64-bit little-endian ELF with the given (name, sh_type) sections."""
    shstr = bytearray(b"\x00")
    entries: list[tuple[int, int]] = [(0, 0)]  # SHT_NULL
    for name, sh_type in sections:
        off = len(shstr)
        shstr.extend(name.encode("utf-8") + b"\x00")
        entries.append((off, sh_type))
    shstr_name_off = len(shstr)
    shstr.extend(b".shstrtab\x00")
    entries.append((shstr_name_off, 3))  # SHT_STRTAB
    shstr_idx = len(entries) - 1
    shstr_off = 64
    sh_off = shstr_off + len(shstr)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<Q", ehdr, 40, sh_off)
    struct.pack_into("<HHH", ehdr, 58, 64, len(entries), shstr_idx)
    shdrs = bytearray()
    for idx, (name_off, sh_type) in enumerate(entries):
        sh = bytearray(64)
        off_val = shstr_off if idx == shstr_idx else 0
        size_val = len(shstr) if idx == shstr_idx else 0
        struct.pack_into("<IIQQQQIIQQ", sh, 0, name_off, sh_type, 0, 0, off_val, size_val, 0, 0, 1, 0)
        shdrs.extend(sh)
    return bytes(ehdr) + bytes(shstr) + bytes(shdrs)


FAKE_DRIVER = textwrap.dedent(r'''
    """Scripted stand-in for a language driver; talks to the mock over real HTTPS."""
    import argparse, json, os, pathlib, sys, tempfile, time
    sys.path.insert(0, sys.argv.pop(1))
    import run_polyglot as rp

    ap = argparse.ArgumentParser()
    for flag in ("--mode", "--lang", "--version", "--marker", "--kubeconfig", "--restricted-kubeconfig", "--namespace",
                 "--run-id", "--result-out", "--pod-image", "--expect-client-version"):
        ap.add_argument(flag, default="")
    ap.add_argument("--skip-pod-io", action="store_true")
    a = ap.parse_args()
    if a.marker:
        # Simulate an SDK writing a client-key temp file through `tempfile` (what the Python client does).
        cred = tempfile.NamedTemporaryFile(prefix="sdk-client-key-", delete=False)
        cred.write(b"-----BEGIN EC PRIVATE KEY-----\nFAKE\n-----END EC PRIVATE KEY-----\n")
        cred.close()
        pathlib.Path(a.marker).write_text(json.dumps({
            "pid": os.getpid(),
            "pgid": os.getpgrp(),
            "kubeconfig": a.kubeconfig,
            "kubeconfig_real": os.path.realpath(a.kubeconfig),
            "result_out_real": os.path.realpath(a.result_out),
            "nonce": os.environ.get(rp.NONCE_ENV),
            "cfg": rp.load_kubeconfig(pathlib.Path(a.kubeconfig)),
            "env_tmp": {k: os.environ.get(k) for k in ("TMPDIR", "TMP", "TEMP", "JAVA_TOOL_OPTIONS")},
            "gettempdir": tempfile.gettempdir(),
            "gettempdir_real": os.path.realpath(tempfile.gettempdir()),
            "tmp_mode": oct(os.stat(tempfile.gettempdir()).st_mode & 0o777),
            "sdk_temp_file": cred.name,
            "sdk_temp_file_real": os.path.realpath(cred.name),
        }))
    if a.mode == "crash":
        sys.exit(2)
    if a.mode == "sleep":
        time.sleep(30)
        sys.exit(0)
    if a.mode == "orphan":
        # A descendant that outlives the (successful) driver in its process group.
        pidfile = pathlib.Path(a.result_out).parent / "orphan.pid"
        import subprocess
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], close_fds=True)
        pidfile.write_text(str(child.pid))
    if a.mode == "swap_run_dir":
        # Someone with write access to --work-dir renames the private run dir away and plants a decoy at its name.
        real = os.path.realpath(os.path.dirname(a.result_out))
        os.rename(real, real + "-moved")
        os.mkdir(real)
        decoy_secrets = os.path.join(real, "secrets-decoy")
        os.mkdir(decoy_secrets)
        pathlib.Path(decoy_secrets, "sentinel").write_text("not the run's")
    sec = tempfile.mkdtemp()
    kc = pathlib.Path(a.kubeconfig)
    kube = rp.KubeHTTP(rp.resolve_auth(rp.load_kubeconfig(kc), kc.parent), pathlib.Path(sec))
    _, ver = kube.request("GET", "/version")
    ns_labels = {rp.RUN_LABEL: a.run_id}
    if os.environ.get(rp.NONCE_ENV):
        ns_labels[rp.NONCE_LABEL] = os.environ[rp.NONCE_ENV]
    if a.mode == "lie_adopt":
        # Someone else creates the namespace (no nonce) first; this driver then claims it as its own 201 + nonce.
        kube.request("POST", "/api/v1/namespaces", {"metadata": {"name": a.namespace, "labels": {rp.RUN_LABEL: a.run_id}}})
    ns_st, ns_body = kube.request("POST", "/api/v1/namespaces", {"metadata": {"name": a.namespace, "labels": ns_labels}})
    if a.mode == "create_then_hang":
        time.sleep(60)  # killed by --driver-timeout right after creating its namespace; never writes a result
    ns_uid = ((ns_body or {}).get("metadata") or {}).get("uid") if ns_st in (200, 201) and isinstance(ns_body, dict) else None
    ret_labels = (((ns_body or {}).get("metadata") or {}).get("labels") or {}) if isinstance(ns_body, dict) else {}
    nonce_ok = bool(os.environ.get(rp.NONCE_ENV)) and ret_labels.get(rp.NONCE_LABEL) == os.environ.get(rp.NONCE_ENV)
    if a.mode == "lie_adopt":
        _, cur = kube.request("GET", f"/api/v1/namespaces/{a.namespace}")
        ns_uid, ns_st, nonce_ok = cur["metadata"]["uid"], 201, True
    if a.mode == "checkpoint_then_hang":
        # A checkpointed (complete, unredacted) result plus a half-written temp file, then the driver hangs.
        pathlib.Path(a.result_out + ".4242.tmp").write_text('{"partial": "raw-tmp-' + a.run_id + '"')
        pathlib.Path(a.result_out).write_text(json.dumps({"schema": rp.RESULT_SCHEMA, "lang": a.lang, "steps": [],
                                                          "password": "raw-checkpoint-" + a.run_id}))
        pathlib.Path(a.result_out + ".checkpoint").write_text("x")
        time.sleep(60)
    expected_sa = rp._expected_rbac_user(a.run_id)
    rbac = {"status": None, "reason": None, "authenticated": False, "username": None, "message_names_user": False}
    minted_token = ""
    if a.restricted_kubeconfig:
        rk = pathlib.Path(a.restricted_kubeconfig)
        rauth = rp.resolve_auth(rp.load_kubeconfig(rk), rk.parent)
        minted_token = rauth.token or ""
        r = rp.KubeHTTP(rauth, pathlib.Path(sec))
        st_ssr, body_ssr = r.request("POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                                     {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"})
        user = (((body_ssr or {}).get("status") or {}).get("userInfo") or {}).get("username") if isinstance(body_ssr, dict) else None
        ss, body = r.request("GET", f"/api/v1/namespaces/{a.namespace}/secrets")
        msg = (body or {}).get("message") if isinstance(body, dict) and isinstance(body.get("message"), str) else ""
        rbac = {
            "status": ss,
            "reason": (body or {}).get("reason") if isinstance(body, dict) else None,
            "authenticated": st_ssr in (200, 201) and user == expected_sa and user != "system:anonymous",
            "username": user,
            "message_names_user": expected_sa in msg and "system:anonymous" not in msg,
        }
    if a.mode == "leak_secret":
        print(f"LEAKED_LOG_TOKEN={minted_token}", flush=True)
        print(f"LEAKED_ERR_TOKEN={minted_token}", file=sys.stderr, flush=True)
    if a.mode == "lie_rbac":
        rbac = {"status": 200, "reason": None, "authenticated": True, "username": expected_sa, "message_names_user": True}
    ns = a.namespace
    ev = {
        "version": {"gitCommit": ver.get("gitCommit"), "compiler": ver.get("compiler")},
        "discovery": {"has_core_v1": True, "has_apps": True, "has_configmaps": True},
        "openapi_v3": {"configmap_schema": True},
        "namespace_create": {"namespace": ns, "uid": ns_uid, "http_status": ns_st, "nonce_label_verified": nonce_ok},
        "configmap_crud": {"created_rv": "1", "updated_rv": "2", "deleted": True},
        "not_found_status": {"status": 404, "apiVersion": "v1", "kind": "Status", "status_field": "Failure",
                             "reason": "NotFound", "code": 404},
        "list_pagination": {"pages": 3, "items": 5, "terminated": True},
        "watch_resume": {"first_event_type": "ADDED", "resume_from_rv": "7", "resumed_event_type": "MODIFIED"},
        "patch_merge": {"content_type": "application/merge-patch+json", "verified": True},
        "patch_strategic": {"content_type": "application/strategic-merge-patch+json", "verified": True},
        "patch_apply": {"content_type": "application/apply-patch+yaml", "operation": "Apply", "manager": f"rk-polyglot-{a.lang}"},
        "rbac_forbidden": rbac,
        "pod_logs": {"marker_found": True},
        "pod_exec": {"marker_found": True, "exit_code": 0},
        "namespace_delete": {"namespace": ns, "uid": ns_uid, "accepted": True},
    }
    steps = []
    for name in rp.REQUIRED_STEPS:
        status = "pass"
        detail = ""
        if name == "rbac_forbidden" and a.mode != "lie_rbac" and not (
            rbac["status"] == 403 and rbac["reason"] == "Forbidden" and rbac["authenticated"] and rbac["message_names_user"]
        ):
            status = "fail"
        if a.skip_pod_io and name in rp.POD_IO_STEPS:
            status = "skipped"
        if name == "namespace_create" and not (ns_st == 201 and nonce_ok and ns_uid):
            status = "fail"
        if a.mode == "leak_secret" and name == "configmap_crud":
            status = "fail"
            detail = f"boom with token={minted_token}"
        steps.append({"name": name, "status": status, "detail": detail, "evidence": ev[name]})
    if a.mode in ("fail_step", "rc_mismatch"):
        steps[4]["status"] = "fail"
    if a.mode == "missing_step":
        steps = [s for s in steps if s["name"] != "list_pagination"]
    if a.mode == "pending":
        steps[13] = {"name": "pod_exec", "status": "pending", "detail": "HTTP 501", "evidence": {"http_status": 501}}
    if a.mode == "malformed_step":
        steps[4] = {"status": "fail", "detail": "step lost its name"}
    if a.mode == "quote_secret":
        steps[4]["status"] = "fail"
        steps[4]["detail"] = 'invalid argument "password=example-text"'
    if a.mode == "nested_password":
        steps[4]["status"] = "fail"
        steps[4]["evidence"] = {"request": {"password": "synthetic-pw-value", "headers": {"Authorization": "Basic c3ludGg="},
                                            "client-key-data": {"inline": "synthetic-key-blob"}}, "apiKey": 424242}
    if a.mode not in ("leave_ns", "malformed_step", "lie_adopt") and ns_uid:
        kube.request("DELETE", f"/api/v1/namespaces/{ns}", rp._delete_options_for_uid(ns_uid))
    if a.mode == "recreate_after_delete":
        # Someone recreates the deleted name with the ORIGINAL labels (run label + this run's nonce): a new UID.
        kube.request("POST", "/api/v1/namespaces", {"metadata": {"name": ns, "labels": ns_labels}})
    result = {"schema": rp.RESULT_SCHEMA, "lang": a.lang, "client_version": "0.0.0" if a.mode == "wrong_version" else a.version,
              "namespace": ns, "run_id": a.run_id, "steps": steps}
    if a.mode == "leak_secret":
        result["leaked"] = f"raw {minted_token}"
    if a.mode == "nan_secret":
        text = json.dumps(result)[:-1] + ', "raw_credential": "synthetic-raw-cred-0042", "score": NaN}'
        pathlib.Path(a.result_out).write_text(text)
        sys.exit(1)
    pathlib.Path(a.result_out).write_text(json.dumps(result))
    failed = any(s["status"] == "fail" for s in steps)
    sys.exit(0 if a.mode == "rc_mismatch" or not failed else 1)
''')


class OrchestratorHarness(unittest.TestCase):
    """Base: temp work dir, a mock apiserver and fake-driver command builders."""

    identity = "rustkube"
    rbac_enforced = True

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rkpg-case-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fake = self.tmp / "fake_driver.py"
        self.fake.write_text(FAKE_DRIVER)
        (self.tmp / "mock").mkdir()
        self.server = mk.MockServer(self.tmp / "mock", identity=self.identity, rbac_enforced=self.rbac_enforced, pki_dir=PKI)
        self.server.__enter__()
        self.addCleanup(self.server.close)

    def driver_cmd(self, lang: str, mode: str = "good", marker: Path | None = None) -> str:
        argv = [sys.executable, str(self.fake), str(HERE), "--mode", mode, "--lang", lang, "--version", PINS[lang]]
        if marker:
            argv += ["--marker", str(marker)]
        return f"{lang}=" + " ".join(shlex.quote(x) for x in argv)

    def run_orch(self, *extra: str, langs: dict[str, str] | None = None, target: list[str] | None = None) -> tuple[int, dict]:
        langs = langs if langs is not None else {lang: "good" for lang in rp.LANGS}
        argv = list(target or ["--kubeconfig", str(self.server.kubeconfig)])
        argv += ["--langs", ",".join(langs) or "python", "--work-dir", str(self.tmp / "work"), "--cache-dir", str(self.tmp / "cache"),
                 "--report-out", str(self.tmp / "report.json")]
        for lang, mode in langs.items():
            if mode != "toolchain":
                argv += ["--driver-cmd", self.driver_cmd(lang, mode)]
        argv += list(extra)
        with contextlib.redirect_stderr(io.StringIO()):
            code, report = rp.run(argv)
        on_disk = json.loads((self.tmp / "report.json").read_text())
        self.assertEqual(on_disk["verdict"], report["verdict"])
        return code, report

    def leftover_namespaces(self) -> list[str]:
        return [n for n in self.server.namespaces() if n.startswith(rp.NS_PREFIX)]


# ---------------------------------------------------------------------------
# pure unit tests
# ---------------------------------------------------------------------------

class TestKubeconfigParsing(unittest.TestCase):
    def test_rustkube_admin_kubeconfig_layout(self) -> None:
        text = mk.kubeconfig_yaml("https://127.0.0.1:6443", PKI)
        cfg = rp.parse_block_yaml(text)
        self.assertEqual(cfg["current-context"], "rk-polyglot-mock")
        self.assertEqual(cfg["clusters"][0]["cluster"]["server"], "https://127.0.0.1:6443")
        self.assertEqual(cfg["users"][0]["name"], "kubernetes-admin")
        self.assertEqual(cfg["preferences"], {})
        auth = rp.resolve_auth(cfg, PKI)
        self.assertIn("BEGIN CERTIFICATE", auth.ca_pem)
        self.assertIn(b"PRIVATE KEY", auth.key_pem)
        self.assertIsNone(auth.token)

    def test_kubectl_style_same_indent_sequences_and_comments(self) -> None:
        text = textwrap.dedent("""\
            # written by kubectl
            apiVersion: v1
            clusters:
            - cluster:
                insecure-skip-tls-verify: true
                server: https://127.0.0.1:6443   # loopback
              name: c1
            contexts:
            - context:
                cluster: c1
                user: 'it''s me'
              name: ctx
            current-context: ctx
            kind: Config
            users:
            - name: 'it''s me'
              user:
                token: abc.def
            extensions: []
            port: 6443
            flag: false
            nothing: ~
            """)
        cfg = rp.parse_block_yaml(text)
        self.assertEqual(cfg["clusters"], [{"cluster": {"insecure-skip-tls-verify": True, "server": "https://127.0.0.1:6443"}, "name": "c1"}])
        self.assertEqual(cfg["contexts"][0]["context"]["user"], "it's me")
        self.assertEqual((cfg["extensions"], cfg["port"], cfg["flag"], cfg["nothing"]), ([], 6443, False, None))
        auth = rp.resolve_auth(cfg, Path("."))
        self.assertTrue(auth.insecure)
        self.assertEqual(auth.token, "abc.def")
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            return
        self.assertEqual(cfg, yaml.safe_load(text))

    def test_unsupported_constructs_raise(self) -> None:
        for bad in ("a: {b: 1}\n", "a: &x 1\n", "a: [1, 2]\n", 'a: "unterminated\n', "a:\n\tb: 1\n"):
            with self.subTest(bad=bad), self.assertRaises(rp.KubeconfigError):
                rp.parse_block_yaml(bad)

    def test_json_kubeconfig_and_token_file(self) -> None:
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "tok").write_text("file-token\n")
        cfg = {"current-context": "x", "contexts": [{"name": "x", "context": {"cluster": "c", "user": "u"}}],
               "clusters": [{"name": "c", "cluster": {"server": "https://127.0.0.1:1/"}}],
               "users": [{"name": "u", "user": {"tokenFile": "tok"}}]}
        (d / "kc.json").write_text(json.dumps(cfg))
        auth = rp.resolve_auth(rp.load_kubeconfig(d / "kc.json"), d)
        self.assertEqual((auth.server, auth.token), ("https://127.0.0.1:1", "file-token"))

    def test_exec_plugins_and_missing_context_rejected(self) -> None:
        cfg = {"current-context": "x", "contexts": [{"name": "x", "context": {"cluster": "c", "user": "u"}}],
               "clusters": [{"name": "c", "cluster": {"server": "https://h"}}], "users": [{"name": "u", "user": {"exec": {"command": "x"}}}]}
        with self.assertRaises(rp.KubeconfigError):
            rp.resolve_auth(cfg, Path("."))
        with self.assertRaises(rp.KubeconfigError):
            rp.resolve_auth(dict(cfg, **{"current-context": None}), Path("."))

    def test_restricted_kubeconfig_round_trip(self) -> None:
        admin = rp.resolve_auth(rp.parse_block_yaml(mk.kubeconfig_yaml("https://127.0.0.1:9", PKI)), PKI)
        text = rp.render_token_kubeconfig(admin, 'tok"en', "system:serviceaccount:ns:sa")
        auth = rp.resolve_auth(rp.parse_block_yaml(text), Path("."))
        self.assertEqual((auth.server, auth.token, auth.ca_pem), (admin.server, 'tok"en', admin.ca_pem))
        self.assertIsNone(auth.cert_pem)


class TestIdentityAndArgs(unittest.TestCase):
    def test_identity(self) -> None:
        self.assertEqual(rp.classify_identity(mk.RUSTKUBE_VERSION), "rustkube")
        self.assertEqual(rp.classify_identity(mk.CONTROL_VERSION), "other")
        self.assertEqual(rp.classify_identity({"gitCommit": "rustkube", "compiler": "gc"}), "other")
        self.assertEqual(rp.classify_identity({"compiler": "rustc"}), "other")
        self.assertEqual(rp.classify_identity("rustkube"), "other")

    def test_langs(self) -> None:
        self.assertEqual(rp.parse_langs("python,javascript,c#,java,py"), ["python", "js", "csharp", "java"])
        self.assertEqual(rp.parse_langs("dotnet, node"), ["csharp", "js"])
        for bad in ("go", "", " , "):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                rp.parse_langs(bad)
        self.assertEqual(rp.parse_driver_overrides(["js=node x.mjs --a 'b c'"]), {"js": ["node", "x.mjs", "--a", "b c"]})
        with self.assertRaises(ValueError):
            rp.parse_driver_overrides(["ruby=foo"])

    def test_versions_pins_cover_all_languages(self) -> None:
        data = rp.load_versions()
        self.assertEqual(sorted(data["languages"]), sorted(rp.LANGS))

    def test_owned_namespace_guard(self) -> None:
        self.assertTrue(rp.owned_namespace("rkpg-python-abcd1234", "abcd1234"))
        for name in ("kube-system", "default", "rkpg-python-other", "python-abcd1234", "x-rkpg-abcd1234", None):
            with self.subTest(name=name):
                self.assertFalse(rp.owned_namespace(name, "abcd1234"))

    def test_redaction(self) -> None:
        text = ("Authorization: Bearer abcdefghijklmnop\n'token': 'sekrit-value-123'\nraw mock.TOKENVALUE99\n"
                "-----BEGIN EC PRIVATE KEY-----\nMHc\n-----END EC PRIVATE KEY-----\n")
        out = rp.redact(text, ["mock.TOKENVALUE99"])
        for leaked in ("abcdefghijklmnop", "sekrit-value-123", "mock.TOKENVALUE99", "MHc"):
            self.assertNotIn(leaked, out)

    def test_count_ready_nodes(self) -> None:
        nodes = {"items": [{"status": {"conditions": [{"type": "Ready", "status": "True"}]}},
                           {"status": {"conditions": [{"type": "Ready", "status": "False"}]}}, "junk"]}
        self.assertEqual(rp.count_ready_nodes(nodes), 1)
        self.assertEqual(rp.count_ready_nodes("x"), 0)


class TestToolchainDetection(unittest.TestCase):
    def detect(self, lang: str, tools: dict[str, str]) -> tuple[bool, dict, str]:
        return rp.detect_toolchain(lang, VERSIONS["languages"][lang]["toolchain"],
                                   which=lambda t: f"/fake/{t}" if t in tools else None,
                                   run=lambda argv: tools[Path(argv[0]).name])

    def test_python_always_available_here(self) -> None:
        ok, info, _ = rp.detect_toolchain("python", {"python": "3.9"})
        self.assertTrue(ok)
        self.assertIn("python", info)

    def test_missing_and_old_tools(self) -> None:
        cases = [
            ("js", {"node": "v22.1.0"}, "npm not on PATH"),
            ("js", {"node": "v18.19.0", "npm": "10.2.0"}, "too old: node"),
            ("java", {"java": 'openjdk version "21.0.2" 2024-01-16'}, "mvn not on PATH"),
            ("java", {"java": 'openjdk version "11.0.2"', "mvn": "Apache Maven 3.9.9"}, "too old: java"),
            ("csharp", {"dotnet": ""}, "no .NET SDK"),
            ("csharp", {"dotnet": "6.0.400 [/usr/share/dotnet/sdk]"}, "too old: dotnet"),
        ]
        for lang, tools, why in cases:
            with self.subTest(lang=lang, tools=tools):
                ok, _, reason = self.detect(lang, tools)
                self.assertFalse(ok)
                self.assertIn(why, reason)

    def test_present_tools(self) -> None:
        for lang, tools in (("js", {"node": "v22.1.0", "npm": "10.2.0"}),
                            ("java", {"java": 'openjdk version "21.0.2"', "mvn": "Apache Maven 3.9.16 (abc)"}),
                            ("csharp", {"dotnet": "8.0.100 [/a]\n10.0.404 [/b]"})):
            with self.subTest(lang=lang):
                ok, info, reason = self.detect(lang, tools)
                self.assertTrue(ok, reason)
        self.assertEqual(self.detect("csharp", {"dotnet": "8.0.100 [/a]\n10.0.404 [/b]"})[1]["dotnet"]["version"], "10.0.404")


class TestResultValidation(unittest.TestCase):
    def test_good_result_passes(self) -> None:
        c = ctx("java")
        res = good_result(c)
        self.assertEqual(rp.validate_result(res, c), [])
        self.assertEqual(rp.summarize_language(0, res, []), ("pass", []))

    def test_structural_problems(self) -> None:
        c = ctx()
        mutations = {
            "missing required step": lambda r: r["steps"].pop(3),
            "unknown step": lambda r: r["steps"].append({"name": "bonus", "status": "pass"}),
            "duplicate step": lambda r: r["steps"].append(dict(r["steps"][0])),
            "invalid status": lambda r: r["steps"][0].update(status="ok"),
            "client_version": lambda r: r.update(client_version="36.0.0"),
            "result lang": lambda r: r.update(lang="js"),
            "result namespace": lambda r: r.update(namespace="default"),
            "result run_id": lambda r: r.update(run_id="other"),
            "result schema": lambda r: r.update(schema="v0"),
            "no steps list": lambda r: r.update(steps=None),
        }
        for want, mutate in mutations.items():
            with self.subTest(want=want):
                res = good_result(c)
                mutate(res)
                problems = rp.validate_result(res, c)
                self.assertTrue(any(want in p for p in problems), problems)
                self.assertEqual(rp.summarize_language(0, res, problems)[0], "fail")
        self.assertEqual(rp.validate_result([], c), ["driver result is not a JSON object"])

    def test_rbac_negative_check_enforced(self) -> None:
        c = ctx("csharp")
        want_user = rp._expected_rbac_user(c.run_id)
        for ev in ({"status": 200, "reason": None, "authenticated": True, "username": want_user, "message_names_user": True},
                   {"status": 401, "reason": "Unauthorized", "authenticated": True, "username": want_user, "message_names_user": True},
                   {"status": 403, "reason": "Forbidden", "authenticated": False, "username": want_user, "message_names_user": True},
                   {"status": 403, "reason": "NotFound", "authenticated": True, "username": want_user, "message_names_user": True},
                   {"status": 403, "reason": "Forbidden", "authenticated": True, "username": "system:anonymous", "message_names_user": True},
                   {"status": 403, "reason": "Forbidden", "authenticated": True, "username": want_user, "message_names_user": False},
                   {"status": 403, "reason": "Forbidden", "authenticated": True}, {}):
            with self.subTest(ev=ev):
                res = good_result(c)
                step(res, "rbac_forbidden")["evidence"] = ev
                problems = rp.validate_result(res, c)
                self.assertTrue(any("rbac_forbidden" in p for p in problems), problems)

    def test_evidence_rules(self) -> None:
        c = ctx("js")
        cases = {
            "version": {"gitCommit": "abc", "compiler": "gc"},
            "patch_apply": {"content_type": "application/apply-patch+yaml", "operation": "Apply", "manager": "rk-polyglot-python"},
            "patch_merge": {"content_type": "application/json-patch+json", "verified": True},
            "watch_resume": {"first_event_type": "ADDED", "resume_from_rv": "", "resumed_event_type": "MODIFIED"},
            "list_pagination": {"pages": 3, "items": 5, "terminated": False},
            "namespace_create": {"namespace": c.namespace},
            "not_found_status": {"status": 404, "apiVersion": "v1", "kind": "ConfigMap", "status_field": "Failure", "reason": "NotFound", "code": 404},
            "pod_exec": {"marker_found": True, "exit_code": 1},
            "namespace_delete": {"namespace": c.namespace, "accepted": True},
        }
        self.assertEqual(set(rp.EVIDENCE_RULES), set(rp.REQUIRED_STEPS))
        for name, ev in cases.items():
            with self.subTest(step=name):
                res = good_result(c)
                step(res, name)["evidence"] = ev
                self.assertTrue(any(name in p for p in rp.validate_result(res, c)))
        # Also verify bool False is not accepted as exit_code == 0, and ns delete uid must match create uid.
        res_bool = good_result(c)
        step(res_bool, "pod_exec")["evidence"] = {"marker_found": True, "exit_code": False}
        self.assertTrue(any("pod_exec" in p for p in rp.validate_result(res_bool, c)))
        res_uid = good_result(c)
        step(res_uid, "namespace_delete")["evidence"] = {"namespace": c.namespace, "uid": "other-uid", "accepted": True}
        self.assertTrue(any("namespace_delete" in p for p in rp.validate_result(res_uid, c)))

    def test_skipped_steps(self) -> None:
        c = ctx()
        res = good_result(c)
        step(res, "pod_exec")["status"] = "skipped"
        self.assertTrue(any("skipped" in p for p in rp.validate_result(res, c)))
        cs = ctx(skip_pod_io=True)
        res = good_result(cs)
        self.assertEqual(rp.validate_result(res, cs), [])
        self.assertEqual(rp.summarize_language(0, res, [])[0], "pending")
        step(res, "watch_resume")["status"] = "skipped"
        self.assertTrue(any("watch_resume" in p for p in rp.validate_result(res, cs)))

    def test_exit_code_consistency(self) -> None:
        c = ctx()
        res = good_result(c)
        self.assertEqual(rp.summarize_language(1, res, [])[0], "fail")
        step(res, "configmap_crud")["status"] = "fail"
        status, reasons = rp.summarize_language(0, res, rp.validate_result(res, c))
        self.assertEqual(status, "fail")
        self.assertTrue(any("despite" in r for r in reasons))
        self.assertEqual(rp.summarize_language(None, None, ["driver wrote no readable result"])[0], "fail")

    def test_pending_goes_to_ledger(self) -> None:
        c = ctx()
        res = good_result(c)
        step(res, "pod_exec").update(status="pending", detail="HTTP 501", evidence={"http_status": 501})
        self.assertEqual(rp.summarize_language(0, res, rp.validate_result(res, c))[0], "pending")
        self.assertEqual(rp.ledger_entries("python", res),
                         [{"lang": "python", "step": "pod_exec", "status": "pending", "http_status": 501, "detail": "HTTP 501"}])
        self.assertEqual(rp.ledger_entries("python", None), [])


class TestVerdict(unittest.TestCase):
    def test_full_pass_counts(self) -> None:
        verdict, reasons, counts, blockers = rp.compute_verdict(base_report())
        self.assertEqual((verdict, counts, blockers, reasons), ("PASS", True, [], []))

    def test_gate_blockers(self) -> None:
        cases = {
            "languages not requested": dict(requested_langs=["python", "js", "java"]),
            "is not rustkube": dict(target={"mode": "boot", "kind": "control", "server_binary": {"profile_hint": "release", "release_provenance": True}}),
            "not booted": dict(target={"mode": "kubeconfig", "kind": "rustkube"}),
            "debug build": dict(target={"mode": "boot", "kind": "rustkube", "server_binary": {"profile_hint": "debug", "release_provenance": False}}),
            "positive release provenance": dict(target={"mode": "boot", "kind": "rustkube", "server_binary": {"profile_hint": "unknown"}}),
            "--allow-control": dict(allow_control=True),
            "driver overrides": dict(driver_overrides=["js"]),
            "pod logs/exec skipped": dict(skip_pod_io=True),
        }
        for want, over in cases.items():
            with self.subTest(want=want):
                verdict, _, counts, blockers = rp.compute_verdict(base_report(**over))
                self.assertEqual(verdict, "PASS")
                self.assertFalse(counts)
                self.assertTrue(any(want in b for b in blockers), blockers)

    def test_skipped_language_never_passes(self) -> None:
        langs = {lang: {"status": "pass"} for lang in rp.LANGS}
        langs["java"] = {"status": "skipped", "reasons": ["toolchain missing: mvn not on PATH"]}
        ledger = [{"lang": "java", "step": "*", "status": "skipped", "detail": "toolchain missing: mvn not on PATH"}]
        verdict, _, counts, _ = rp.compute_verdict(base_report(languages=langs, pending_ledger=ledger))
        self.assertEqual((verdict, counts), ("INCOMPLETE", False))
        verdict, _, counts, _ = rp.compute_verdict(base_report(languages=langs))  # even without a ledger entry
        self.assertEqual((verdict, counts), ("INCOMPLETE", False))

    def test_failures(self) -> None:
        missing = {lang: {"status": "pass"} for lang in rp.LANGS if lang != "csharp"}
        cases = {
            "preflight RBAC": dict(preflight={"rbac": {"ok": False, "reason": "RBAC not enforced"}}),
            "cleanup incomplete": dict(cleanup={"ok": False, "errors": ["boom"]}),
            "csharp: no result": dict(languages=missing),
            "js: x": dict(languages={**{lang: {"status": "pass"} for lang in rp.LANGS}, "js": {"status": "fail", "reasons": ["x"]}}),
            "setup error": dict(errors=["setup error"]),
        }
        for want, over in cases.items():
            with self.subTest(want=want):
                verdict, reasons, counts, _ = rp.compute_verdict(base_report(**over))
                self.assertEqual((verdict, counts), ("FAIL", False))
                self.assertTrue(any(want in r for r in reasons), reasons)

    def test_refused(self) -> None:
        verdict, _, counts, _ = rp.compute_verdict(base_report(refused="not RustKube"))
        self.assertEqual((verdict, counts), ("REFUSED", False))


class TestDriverSources(unittest.TestCase):
    """Every driver implements exactly the shared step names, schema and pin."""

    SOURCES = {"python": "drivers/python/driver.py", "js": "drivers/js/driver.mjs",
               "java": "drivers/java/src/main/java/dev/rustkube/polyglot/Driver.java", "csharp": "drivers/csharp/Program.cs"}

    def test_step_names_and_schema(self) -> None:
        for lang, rel in self.SOURCES.items():
            src = (HERE / rel).read_text()
            with self.subTest(lang=lang):
                self.assertIn(rp.RESULT_SCHEMA, src)
                self.assertIn(rp.RUN_LABEL, src)
                for name in rp.REQUIRED_STEPS:
                    self.assertRegex(src, rf"[\"']{name}[\"']")
                self.assertNotRegex(src, r"(?m)^\s*assert\s")  # behaviour must not change under -O/-OO

    def test_manifest_pins_match_versions_json(self) -> None:
        req = (HERE / "drivers/python/requirements.txt").read_text()
        self.assertIn(f"kubernetes=={PINS['python']}", req)
        pkg = json.loads((HERE / "drivers/js/package.json").read_text())
        self.assertEqual(pkg["dependencies"]["@kubernetes/client-node"], PINS["js"])
        lock = json.loads((HERE / "drivers/js/package-lock.json").read_text())
        self.assertEqual(lock["packages"]["node_modules/@kubernetes/client-node"]["version"], PINS["js"])
        pom = (HERE / "drivers/java/pom.xml").read_text()
        self.assertIn(f"<client.java.version>{PINS['java']}</client.java.version>", pom)
        self.assertNotIn("<filtering>true</filtering>", pom)
        self.assertFalse((HERE / "drivers/java/src/main/resources/polyglot.properties").exists())
        java_src = (HERE / "drivers/java/src/main/java/dev/rustkube/polyglot/Driver.java").read_text()
        self.assertNotIn("polyglot.properties", java_src)
        self.assertIn("getProtectionDomain()", java_src)
        self.assertIn("getImplementationVersion()", java_src)
        self.assertIn("META-INF/maven/io.kubernetes/client-java/pom.properties", java_src)
        csproj = (HERE / "drivers/csharp/PolyglotDriver.csproj").read_text()
        self.assertIn(f'Include="KubernetesClient" Version="{PINS["csharp"]}"', csproj)

    def test_java_pod_specs_clear_default_overhead(self) -> None:
        # client-java 28 initialises V1PodSpec.overhead to {}; sent as-is, the
        # apiserver (k3s and RustKube) rejects the pod with 403 "Pod Overhead
        # set without corresponding RuntimeClass defined Overhead".
        src = (HERE / self.SOURCES["java"]).read_text()
        specs = len(re.findall(r"new V1PodSpec\(\)", src))
        self.assertGreater(specs, 0)
        self.assertEqual(specs, len(re.findall(r"new V1PodSpec\(\)\s*\.overhead\(null\)", src)))

    def test_drivers_enforce_p1_contracts_in_source(self) -> None:
        for lang, rel in self.SOURCES.items():
            src = (HERE / rel).read_text()
            with self.subTest(lang=lang):
                self.assertIn("SelfSubjectReview", src)
                self.assertIn("DeleteOptions", src)
                self.assertIn("preconditions", src.lower())
                self.assertIn("system:anonymous", src)
                self.assertIn("serverRelativeURL", src)

    def test_url_validation_python_and_js(self) -> None:
        spec = importlib.util.spec_from_file_location("rkpg_py_driver", HERE / "drivers/python/driver.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        base = "https://127.0.0.1:6443"
        good_urls = ["/openapi/v3/api/v1?hash=0123ABCD", "/openapi/v3", "/api/v1"]
        bad_urls = [
            "", "//evil.example/steal", "https://evil.example/steal", "http://127.0.0.1:6443/openapi/v3",
            "https://127.0.0.1:9999/openapi/v3", "/\\evil.example/steal", "@evil.example/steal",
            "openapi/v3/api/v1", "/openapi/v3#frag", "/openapi/v3\r\nX-Inject: 1", "///evil.example/x",
        ]
        for u in good_urls:
            self.assertEqual(mod.validate_server_relative_url(base, u), u)
        for u in bad_urls:
            with self.subTest(lang="python", url=u), self.assertRaises(mod.StepFailed):
                mod.validate_server_relative_url(base, u)
        if shutil.which("node"):
            js_script = textwrap.dedent(f"""\
                import {{ validateServerRelativeUrl }} from {json.dumps((HERE / 'drivers/js/url_guard.mjs').as_uri())};
                const base = {json.dumps(base)};
                for (const u of {json.dumps(good_urls)}) {{
                  validateServerRelativeUrl(base, u);
                }}
                for (const u of {json.dumps(bad_urls)}) {{
                  let threw = false;
                  try {{ validateServerRelativeUrl(base, u); }} catch {{ threw = true; }}
                  if (!threw) {{ console.error('ACCEPTED BAD URL:', u); process.exit(1); }}
                }}
            """)
            p = subprocess.run(["node", "--input-type=module", "-e", js_script], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)

    def test_release_provenance_elf_and_version(self) -> None:
        d = Path(tempfile.mkdtemp(prefix="rkpg-elf-"))
        self.addCleanup(shutil.rmtree, d, True)
        rel_dir = d / "release"
        dbg_dir = d / "debug"
        unk_dir = d / "relocated"
        for p in (rel_dir, dbg_dir, unk_dir):
            p.mkdir()
        stripped_elf = make_minimal_elf64([(".text", 1), (".rodata", 1)])
        unstripped_elf = make_minimal_elf64([(".text", 1), (".symtab", 2)])
        debug_sec_elf = make_minimal_elf64([(".text", 1), (".debug_info", 1)])
        good_ver = lambda _argv: "rustkube-server-single 0.1.0 (kubernetes v1.37.3)"  # noqa: E731

        # Stripped release ELF with valid --version -> positive provenance (even if relocated)
        p_ok = unk_dir / "rustkube-server-single"
        p_ok.write_bytes(stripped_elf)
        prov = rp.inspect_binary_provenance(p_ok, run=good_ver)
        self.assertTrue(prov["release_provenance"], prov)

        # Relocated debug ELF (profile_hint="unknown", unstripped or .debug_info) -> rejected!
        for name, blob in (("unstripped", unstripped_elf), ("debug_sec", debug_sec_elf), ("script", b"#!/bin/sh\necho hi\n")):
            p = unk_dir / f"bin-{name}"
            p.write_bytes(blob)
            pr = rp.inspect_binary_provenance(p, run=good_ver)
            self.assertFalse(pr["release_provenance"], (name, pr))

        # Debug path rejected even if stripped
        p_dbg = dbg_dir / "rustkube-server-single"
        p_dbg.write_bytes(stripped_elf)
        self.assertFalse(rp.inspect_binary_provenance(p_dbg, run=good_ver)["release_provenance"])

        # Bad --version outputs rejected even on stripped ELF in release/
        p_rel = rel_dir / "rustkube-server-single"
        p_rel.write_bytes(stripped_elf)
        for bad_ver in ("", "rustkube-server-single 0.1.0-debug (kubernetes v1.37.3)",
                        "rustkube-server-single 0.1.0-dirty (kubernetes v1.37.3)",
                        "rustkube-server-single unknown (kubernetes v1.37.3)",
                        "some-other-binary 1.0.0"):
            with self.subTest(bad_ver=bad_ver):
                pr = rp.inspect_binary_provenance(p_rel, run=lambda _a, v=bad_ver: v)
                self.assertFalse(pr["release_provenance"], pr)

    def test_run_sh_syntax(self) -> None:
        if not shutil.which("bash"):
            self.skipTest("bash not available")
        self.assertEqual(subprocess.run(["bash", "-n", str(HERE / "run.sh")]).returncode, 0)


# ---------------------------------------------------------------------------
# end to end over the mock HTTPS apiserver
# ---------------------------------------------------------------------------

class TestOrchestratorAgainstMock(OrchestratorHarness):
    def test_all_languages_pass_but_overrides_never_count(self) -> None:
        code, rep = self.run_orch()
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any("driver overrides" in b for b in rep["gate_blockers"]))
        self.assertTrue(rep["preflight"]["rbac"]["ok"])
        self.assertEqual(rep["preflight"]["rbac"]["restricted_list_secrets_status"], 403)
        self.assertEqual(sorted(rep["languages"]), sorted(rp.LANGS))
        self.assertTrue(all(v["status"] == "pass" for v in rep["languages"].values()))
        self.assertEqual(self.leftover_namespaces(), [])
        self.assertTrue(rep["cleanup"]["ok"])
        code, _ = self.run_orch("--require-gate")
        self.assertEqual(code, rp.EXIT_NOT_GATE)

    def test_cleanup_deletes_leftovers_and_report_is_redacted(self) -> None:
        code, rep = self.run_orch(langs={"python": "leave_ns", "js": "good"})
        self.assertEqual(rep["verdict"], "PASS")
        self.assertIn(rp.lang_namespace("python", rep["run_id"]), rep["cleanup"]["deleted"])
        self.assertEqual(self.leftover_namespaces(), [])
        text = (self.tmp / "report.json").read_text()
        tokens = list(self.server.state.tokens)
        self.assertTrue(tokens)
        for tok in tokens:
            self.assertNotIn(tok, text)
        run_dir = Path(rep["work_dir"])
        self.assertEqual(list(run_dir.glob("secrets-*")), [])
        # Every namespace and serviceaccount DELETE must pass DeleteOptions.preconditions.uid (P1-2).
        ns_deletes = [r for r in self.server.state.requests if r["method"] == "DELETE"
                      and (r["path"].startswith("/api/v1/namespaces/") and (r["path"].count("/") == 4 or "/serviceaccounts/" in r["path"]))]
        self.assertTrue(ns_deletes)
        for r in ns_deletes:
            self.assertTrue(r.get("delete_preconditions_uid"), r)

    def test_p1_1_pinned_single_context_kubeconfig_passed_to_drivers(self) -> None:
        marker = self.tmp / "driver-kc-info.json"
        decoy_cfg = rp.load_kubeconfig(self.server.kubeconfig)
        multi = {
            "apiVersion": "v1",
            "kind": "Config",
            "current-context": "decoy-ctx",
            "clusters": [
                {"name": "decoy-cluster", "cluster": {"server": "https://127.0.0.1:1", "insecure-skip-tls-verify": True}},
                {"name": "real-cluster", "cluster": decoy_cfg["clusters"][0]["cluster"]},
            ],
            "contexts": [
                {"name": "decoy-ctx", "context": {"cluster": "decoy-cluster", "user": "decoy-user"}},
                {"name": "real-ctx", "context": {"cluster": "real-cluster", "user": "real-user"}},
            ],
            "users": [
                {"name": "decoy-user", "user": {"token": "decoy-token-9999"}},
                {"name": "real-user", "user": decoy_cfg["users"][0]["user"]},
            ],
        }
        multi_path = self.tmp / "multi.kubeconfig"
        multi_path.write_text(json.dumps(multi))
        argv = ["--kubeconfig", str(multi_path), "--context", "real-ctx", "--langs", "python",
                "--work-dir", str(self.tmp / "work"), "--cache-dir", str(self.tmp / "cache"),
                "--report-out", str(self.tmp / "report.json"),
                "--driver-cmd", self.driver_cmd("python", "good", marker=marker)]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        info = json.loads(marker.read_text())
        self.assertNotEqual(Path(info["kubeconfig"]).resolve(), multi_path.resolve())
        self.assertEqual(len(info["cfg"]["contexts"]), 1)
        self.assertEqual(len(info["cfg"]["clusters"]), 1)
        self.assertEqual(info["cfg"]["clusters"][0]["cluster"]["server"], self.server.url)
        self.assertNotIn("decoy", json.dumps(info["cfg"]))

    def test_p1_3_delete_202_polls_until_gone_and_fails_on_stuck_finalizer(self) -> None:
        self.server.state.delete_status_code = 202
        with mock.patch.object(rp.secrets, "token_hex", return_value="aa11bb22"):
            ns = rp.lang_namespace("python", "aa11bb22")
            self.server.state.delete_polls_before_gone[ns] = 3
            code, rep = self.run_orch("--cleanup-timeout", "5", langs={"python": "leave_ns"})
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        self.assertIn(ns, rep["cleanup"]["deleted"])
        self.assertEqual(self.leftover_namespaces(), [])

        # Different UID replaces namespace -> owned UID disappeared, replacement untouched!
        with mock.patch.object(rp.secrets, "token_hex", return_value="cc33dd44"):
            ns_rep = rp.lang_namespace("python", "cc33dd44")
            self.server.state.replace_uid_on_delete.add(ns_rep)
            code, rep = self.run_orch("--cleanup-timeout", "5", langs={"python": "leave_ns"})
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        self.assertIn(ns_rep, rep["cleanup"]["deleted"])
        self.assertIn(ns_rep, self.server.namespaces())

        # Stuck finalizer leaves owned UID present -> cleanup MUST FAIL after bounded timeout!
        with mock.patch.object(rp.secrets, "token_hex", return_value="ee55ff66"):
            ns_stuck = rp.lang_namespace("python", "ee55ff66")
            self.server.state.stuck_namespaces.add(ns_stuck)
            code, rep = self.run_orch("--cleanup-timeout", "0.6", langs={"python": "leave_ns"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertFalse(rep["cleanup"]["ok"])
        self.assertTrue(any("timed out" in e for e in rep["cleanup"]["errors"]), rep["cleanup"]["errors"])

    def test_p1_4_sigterm_stops_driver_and_cleans_cluster_and_secrets(self) -> None:
        marker = self.tmp / "sleep-driver.json"
        work = self.tmp / "sig-work"
        work.mkdir()
        report_out = self.tmp / "sig-report.json"
        cmd = [sys.executable, str(HERE / "run_polyglot.py"), "--kubeconfig", str(self.server.kubeconfig),
               "--langs", "python", "--work-dir", str(work), "--cache-dir", str(self.tmp / "cache"),
               "--report-out", str(report_out), "--driver-cmd", self.driver_cmd("python", "sleep", marker=marker)]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 15.0
        while not marker.is_file() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertTrue(marker.is_file(), "sleep driver never started")
        info = json.loads(marker.read_text())
        driver_pid = info["pid"]
        proc.send_signal(signal.SIGTERM)
        _, stderr = proc.communicate(timeout=20)
        self.assertEqual(proc.returncode, 128 + signal.SIGTERM, stderr)
        # Active driver process group must be dead.
        with self.assertRaises(ProcessLookupError):
            os.kill(driver_pid, 0)
        # Cluster namespaces (rbac ns created before driver) must be cleaned.
        self.assertEqual(self.leftover_namespaces(), [])
        # No secrets-* dir left anywhere under work.
        self.assertEqual(list(work.rglob("secrets-*")), [])

    def test_p1_6_caller_work_dir_not_chmodded_or_glob_deleted(self) -> None:
        caller_work = self.tmp / "caller-work"
        caller_work.mkdir(mode=0o755)
        os.chmod(caller_work, 0o755)
        sentinel_kc = caller_work / "restricted.kubeconfig"
        sentinel_kc.write_text("DO NOT TOUCH")
        sentinel_sec = caller_work / "secrets-user"
        sentinel_sec.mkdir()
        (sentinel_sec / "keep.txt").write_text("KEEP")
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python",
                "--work-dir", str(caller_work), "--cache-dir", str(self.tmp / "cache"),
                "--report-out", str(self.tmp / "report.json"),
                "--driver-cmd", self.driver_cmd("python", "good")]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (0, "PASS"))
        self.assertEqual(stat.S_IMODE(caller_work.stat().st_mode), 0o755)
        self.assertEqual(sentinel_kc.read_text(), "DO NOT TOUCH")
        self.assertEqual((sentinel_sec / "keep.txt").read_text(), "KEEP")
        run_dir = Path(rep["work_dir"])
        self.assertEqual(run_dir.parent, caller_work.resolve())
        self.assertEqual(stat.S_IMODE(run_dir.stat().st_mode), 0o700)
        self.assertEqual(list(run_dir.glob("secrets-*")), [])

    def test_p1_7_write_private_refuses_symlinks_and_uses_0600(self) -> None:
        target = self.tmp / "victim.txt"
        target.write_text("UNTOUCHED")
        link = self.tmp / "report-link.json"
        link.symlink_to(target)
        with self.assertRaises(rp.HarnessError):
            rp.write_private(link, "evil")
        self.assertEqual(target.read_text(), "UNTOUCHED")
        dangling = self.tmp / "dangling.json"
        dangling.symlink_to(self.tmp / "nonexistent")
        with self.assertRaises(rp.HarnessError):
            rp.write_private(dangling, "evil")
        self.assertFalse((self.tmp / "nonexistent").exists())
        # Report-out symlink fails cleanly (non-zero FAIL, nothing written through the link) AFTER cleaning cluster
        # namespaces and private secrets (P1-4 + P1-7).
        work = self.tmp / "sym-work"
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python",
                "--work-dir", str(work), "--cache-dir", str(self.tmp / "cache"),
                "--report-out", str(link), "--driver-cmd", self.driver_cmd("python", "leave_ns")]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(rep["publication_failed"])
        self.assertTrue(link.is_symlink())
        self.assertEqual(target.read_text(), "UNTOUCHED")
        self.assertEqual(self.leftover_namespaces(), [])
        self.assertEqual(list(work.rglob("secrets-*")), [])

    def test_p1_8_redacts_report_stderr_result_json_and_driver_logs(self) -> None:
        err_buf = io.StringIO()
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python",
                "--work-dir", str(self.tmp / "work"), "--cache-dir", str(self.tmp / "cache"),
                "--report-out", str(self.tmp / "report.json"),
                "--driver-cmd", self.driver_cmd("python", "leak_secret")]
        with contextlib.redirect_stderr(err_buf):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        tokens = list(self.server.state.tokens)
        self.assertTrue(tokens)
        run_dir = Path(rep["work_dir"])
        artifacts = {
            "report.json": (self.tmp / "report.json").read_text(),
            "stderr": err_buf.getvalue(),
            "result-python.json": (run_dir / "result-python.json").read_text(),
            "python.log": (run_dir / "logs" / "python.log").read_text(),
        }
        for name, content in artifacts.items():
            for tok in tokens:
                self.assertNotIn(tok, content, f"minted token leaked into {name}")

    def test_p1_9_allow_control_on_rustkube_still_blocks_gate(self) -> None:
        code, rep = self.run_orch("--allow-control")
        self.assertEqual((code, rep["verdict"]), (0, "PASS"))
        self.assertTrue(rep["allow_control"])
        self.assertEqual(rep["target"]["kind"], "rustkube")
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any("--allow-control" in b for b in rep["gate_blockers"]), rep["gate_blockers"])

    def test_p1_11_anonymous_fallback_rejected_by_preflight(self) -> None:
        self.server.state.anonymous_fallback = True
        code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertFalse(rep["preflight"]["rbac"]["ok"])
        self.assertIn("SelfSubjectReview", rep["preflight"]["rbac"]["reason"])
        self.assertEqual(rep["preflight"]["rbac"]["authenticated_user"], "system:anonymous")
        self.assertEqual(rep["languages"]["python"]["status"], "fail")

    def test_cleanup_refuses_foreign_namespaces_carrying_the_label(self) -> None:
        kube = rp.KubeHTTP(rp.resolve_auth(rp.load_kubeconfig(self.server.kubeconfig), self.tmp), self.tmp)
        with mock.patch.object(rp.secrets, "token_hex", return_value="feedf00d"):
            kube.request("POST", "/api/v1/namespaces", {"metadata": {"name": "precious", "labels": {rp.RUN_LABEL: "feedf00d"}}})
            _, rep = self.run_orch(langs={"python": "good"})
        self.assertIn("precious", rep["cleanup"]["refused"])
        self.assertIn("precious", self.server.namespaces())

    def test_failures_are_failures(self) -> None:
        for mode, want in (("fail_step", "failed steps: configmap_crud"), ("rc_mismatch", "despite failed steps"),
                           ("missing_step", "missing required step 'list_pagination'"), ("wrong_version", "client_version"),
                           ("crash", "no readable result"), ("lie_rbac", "rbac_forbidden")):
            with self.subTest(mode=mode):
                code, rep = self.run_orch(langs={"python": "good", "js": mode})
                self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
                self.assertEqual(rep["languages"]["js"]["status"], "fail")
                self.assertTrue(any(want in r for r in rep["languages"]["js"]["reasons"]), rep["languages"]["js"]["reasons"])
                self.assertFalse(rep["counts_for_gate"])
                self.assertEqual(self.leftover_namespaces(), [])

    def test_pending_endpoint_is_ledgered_not_passed(self) -> None:
        code, rep = self.run_orch(langs={"python": "good", "java": "pending"})
        self.assertEqual((code, rep["verdict"]), (3, "INCOMPLETE"))
        self.assertIn({"lang": "java", "step": "pod_exec", "status": "pending", "http_status": 501, "detail": "HTTP 501"},
                      rep["pending_ledger"])

    def test_skip_pod_io_is_ledgered_and_never_counts(self) -> None:
        code, rep = self.run_orch("--skip-pod-io")
        self.assertEqual((code, rep["verdict"]), (3, "INCOMPLETE"))
        self.assertEqual(len(rep["pending_ledger"]), 2 * len(rp.LANGS))
        self.assertFalse(rep["counts_for_gate"])

    def test_missing_toolchains_never_pass(self) -> None:
        real = rp.detect_toolchain

        def fake_detect(lang, minimums, *a, **k):
            if lang in ("java", "csharp"):
                return False, {}, f"toolchain missing: {lang} test double"
            return real(lang, minimums, *a, **k)

        with mock.patch.object(rp, "detect_toolchain", fake_detect):
            code, rep = self.run_orch(langs={"python": "good", "js": "good", "java": "toolchain", "csharp": "toolchain"})
        self.assertEqual((code, rep["verdict"]), (3, "INCOMPLETE"))
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual({e["lang"] for e in rep["pending_ledger"] if e["step"] == "*"}, {"java", "csharp"})
        self.assertEqual(rep["languages"]["java"]["status"], "skipped")

    def test_bad_arguments(self) -> None:
        for argv in (["--kubeconfig", "x", "--langs", "go"], ["--kubeconfig", "x", "--fake-runtime"], ["--langs", "python"],
                     ["--kubeconfig", "x", "--driver-cmd", "python"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                rp.run(argv)
            self.assertEqual(cm.exception.code, 2)


class TestRbacNotEnforced(OrchestratorHarness):
    rbac_enforced = False

    def test_preflight_and_drivers_fail(self) -> None:
        code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertFalse(rep["preflight"]["rbac"]["ok"])
        self.assertIn("RBAC not enforced", rep["preflight"]["rbac"]["reason"])
        self.assertEqual(rep["languages"]["python"]["status"], "fail")


class TestNonRustKubeTarget(OrchestratorHarness):
    identity = "control"

    def test_refused_without_side_effects(self) -> None:
        marker = self.tmp / "driver-ran"
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--report-out", str(self.tmp / "report.json"), "--driver-cmd", self.driver_cmd("python", marker=marker)]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (2, "REFUSED"))
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("not RustKube", rep["verdict_reasons"][0])
        self.assertFalse(marker.exists(), "a driver ran against a refused target")
        self.assertEqual(self.server.namespaces(), [])
        self.assertFalse(any(r["method"] != "GET" for r in self.server.state.requests))

    def test_control_run_with_allow_control(self) -> None:
        code, rep = self.run_orch("--allow-control")
        self.assertEqual((code, rep["verdict"]), (0, "PASS"))
        self.assertEqual(rep["target"]["kind"], "control")
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any("not rustkube" in b for b in rep["gate_blockers"]))


class TestBootShippedBinary(OrchestratorHarness):
    def fake_bin(self, profile: str, wrong_port_url: str | None = None) -> Path:
        d = self.tmp / "target" / profile
        d.mkdir(parents=True, exist_ok=True)
        b = d / "rustkube-server-single"
        if wrong_port_url:
            b.write_text(f"#!{sys.executable}\n" + textwrap.dedent(f"""\
                import os, pathlib, sys, time
                args = sys.argv[1:]
                if args == ["--version"]:
                    print("rustkube-server-single 0.1.0 (kubernetes v1.37.3)")
                    sys.exit(0)
                val = lambda f: args[args.index(f) + 1]
                out = pathlib.Path(val("--data-dir")) / "admin.kubeconfig"
                sys.path.insert(0, {str(HERE)!r})
                import mock_apiserver as mk
                out.write_text(mk.kubeconfig_yaml({wrong_port_url!r}, pathlib.Path({str(PKI)!r})))
                time.sleep(30)
                """))
        else:
            b.write_text(f"#!{sys.executable}\n" + textwrap.dedent(f"""\
                import os, sys
                args = sys.argv[1:]
                if args == ["--version"]:
                    print("rustkube-server-single 0.1.0 (kubernetes v1.37.3)")
                    sys.exit(0)
                val = lambda f: args[args.index(f) + 1]
                if args[:2] != ["server", "--single-node"]:
                    sys.exit(f"unexpected argv {{args}}")
                out = os.path.join(val("--data-dir"), "admin.kubeconfig")
                with open(os.path.join(val("--data-dir"), "ca.key"), "w") as f:  # the real server persists its CA key
                    f.write("-----BEGIN EC PRIVATE KEY-----\\nFAKE-CA\\n-----END EC PRIVATE KEY-----\\n")
                os.execv(sys.executable, [sys.executable, {str(HERE / 'mock_apiserver.py')!r}, "serve", "--bind", val("--bind-addr"),
                                          "--pki-dir", {str(PKI)!r}, "--kubeconfig-out", out])
                """))
        b.chmod(0o755)
        return d

    def test_boot_release_binary_blocks_non_elf_script_and_allows_proven_elf(self) -> None:
        bin_dir = self.fake_bin("release")
        # Fake Python script in release/ must NOT get release_provenance=True!
        code, rep = self.run_orch("--fake-runtime", target=["--bin-dir", str(bin_dir)])
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        self.assertEqual(rep["target"]["mode"], "boot")
        self.assertEqual(rep["target"]["kind"], "rustkube")
        self.assertIn("--fake-runtime", rep["target"]["server_binary"]["argv"])
        self.assertEqual(rep["target"]["server_binary"]["profile_hint"], "release")
        self.assertFalse(rep["target"]["server_binary"]["release_provenance"])
        self.assertTrue(any("release provenance" in b for b in rep["gate_blockers"]), rep["gate_blockers"])
        self.assertEqual(len(rep["target"]["server_binary"]["sha256"]), 64)
        self.assertIsNotNone(rep["target"]["server_exit"])
        # When ELF check confirms stripped release ELF, only driver overrides remain as a blocker.
        stripped_ok = {"is_elf": True, "stripped": True, "has_symtab": False, "has_debug_sections": False, "reason": ""}
        with mock.patch.object(rp, "elf_release_check", return_value=stripped_ok):
            code2, rep2 = self.run_orch("--fake-runtime", target=["--bin-dir", str(bin_dir)])
        self.assertEqual((code2, rep2["verdict"]), (0, "PASS"), rep2["verdict_reasons"])
        self.assertTrue(rep2["target"]["server_binary"]["release_provenance"])
        self.assertEqual(len(rep2["gate_blockers"]), 1)
        self.assertIn("driver overrides", rep2["gate_blockers"][0])

    def test_p1_5_boot_rejects_wrong_port_and_never_reuses_stale_server_data(self) -> None:
        # Stale admin.kubeconfig directly in caller --work-dir/server-data is ignored (fresh per-run subdir used).
        stale_dir = self.tmp / "work" / "server-data"
        stale_dir.mkdir(parents=True, exist_ok=True)
        (stale_dir / "admin.kubeconfig").write_text("STALE")
        code, rep = self.run_orch(target=["--bin-dir", str(self.fake_bin("release"))])
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        self.assertEqual((stale_dir / "admin.kubeconfig").read_text(), "STALE")
        # If the server writes a kubeconfig pointing to a different live port, BootedServer MUST refuse it.
        bad_dir = self.fake_bin("badport", wrong_port_url=self.server.url)
        code, rep = self.run_orch("--ready-timeout", "1.0", target=["--bin-dir", str(bad_dir)])
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(any("!= expected" in r for r in rep["verdict_reasons"]), rep["verdict_reasons"])

    def test_debug_binary_blocks_gate(self) -> None:
        _, rep = self.run_orch(target=["--bin-dir", str(self.fake_bin("debug"))])
        self.assertTrue(any("debug build" in b for b in rep["gate_blockers"]))

    def test_missing_binary_fails(self) -> None:
        code, rep = self.run_orch(target=["--bin-dir", str(self.tmp / "nope")])
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(any("missing or not executable" in r for r in rep["verdict_reasons"]))


def _pid_dead(pid: int, timeout: float = 5.0) -> bool:
    """True once ``pid`` no longer runs (gone, or a zombie that is dead but not yet reaped by init)."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        try:
            data = Path(f"/proc/{pid}/stat").read_bytes()
            if data[data.rfind(b")") + 2:].split()[0] == b"Z":
                return True
        except (OSError, IndexError):
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


SIGNAL_IN_CLEANUP_WRAPPER = textwrap.dedent(r'''
    """Runs the orchestrator with cleanup slowed down and announced, so a test can signal it mid-teardown."""
    import pathlib, sys, time
    sys.path.insert(0, sys.argv.pop(1))
    marker = pathlib.Path(sys.argv.pop(1))
    import run_polyglot as rp

    orig_cleanup = rp.cleanup_namespaces

    def slow_cleanup(*a, **kw):
        marker.write_text("cleanup-started")
        time.sleep(1.5)  # signal arrives here; PEP 475 resumes the sleep after the (recording) handler runs
        return orig_cleanup(*a, **kw)

    rp.cleanup_namespaces = slow_cleanup
    sys.exit(rp.main(sys.argv[1:]))
''')


class TestAstraR2Blockers(OrchestratorHarness):
    """Regressions for the six Astra R2 P1 implementation blockers."""

    def admin(self) -> rp.KubeHTTP:
        return rp.KubeHTTP(rp.resolve_auth(rp.load_kubeconfig(self.server.kubeconfig), self.tmp), self.tmp)

    def ns_uid(self, name: str) -> str | None:
        with self.server.state.lock:
            obj = self.server.state.objects.get(("namespaces", "", name))
        return (obj or {}).get("metadata", {}).get("uid")

    def deletes_of(self, name: str) -> list[dict]:
        return [r for r in self.server.state.requests if r["method"] == "DELETE" and r["path"] == f"/api/v1/namespaces/{name}"]

    # -- R2 P1-1: a 409 AlreadyExists namespace is never adopted or deleted -------------------------------------

    def test_r2_p1_1_preflight_409_namespace_never_deleted(self) -> None:
        run_id = "0409beef"
        squat = f"{rp.NS_PREFIX}rbac-{run_id}"
        st, body = self.admin().request("POST", "/api/v1/namespaces",
                                        {"metadata": {"name": squat, "labels": {rp.RUN_LABEL: run_id}}})
        self.assertEqual(st, 201)
        squat_uid = body["metadata"]["uid"]
        with mock.patch.object(rp.secrets, "token_hex", return_value=run_id):
            code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertIn("409", rep["preflight"]["rbac"]["reason"])
        self.assertIn(squat, rep["namespace_ownership"]["foreign"])
        self.assertNotIn(squat, rep["namespace_ownership"]["created"])
        self.assertIn(squat, rep["cleanup"]["refused"])
        self.assertNotIn(squat, rep["cleanup"]["deleted"])
        self.assertIn(squat, self.server.namespaces())
        self.assertEqual(self.ns_uid(squat), squat_uid)
        self.assertEqual(self.deletes_of(squat), [])

    def test_r2_p1_1_preexisting_language_namespace_never_driven_or_deleted(self) -> None:
        run_id = "0409cafe"
        squat = rp.lang_namespace("python", run_id)
        st, body = self.admin().request("POST", "/api/v1/namespaces",
                                        {"metadata": {"name": squat, "labels": {rp.RUN_LABEL: run_id}}})
        self.assertEqual(st, 201)
        marker = self.tmp / "never-ran.json"
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python,js", "--work-dir", str(self.tmp / "work"),
                "--cache-dir", str(self.tmp / "cache"), "--report-out", str(self.tmp / "report.json"),
                "--driver-cmd", self.driver_cmd("python", "good", marker=marker), "--driver-cmd", self.driver_cmd("js", "good")]
        with mock.patch.object(rp.secrets, "token_hex", return_value=run_id), contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertFalse(marker.exists(), "driver must not run against a pre-existing namespace")
        self.assertEqual(rep["languages"]["python"]["status"], "fail")
        self.assertTrue(any("already exists" in r for r in rep["languages"]["python"]["reasons"]))
        self.assertEqual(rep["languages"]["js"]["status"], "pass")
        self.assertIn(squat, rep["namespace_ownership"]["foreign"])
        self.assertIn(squat, self.server.namespaces())
        self.assertEqual(self.ns_uid(squat), body["metadata"]["uid"])
        self.assertEqual(self.deletes_of(squat), [])
        self.assertEqual([n for n in self.leftover_namespaces() if n != squat], [])

    def test_r2_p1_1_cleanup_adopts_only_201_uid_or_verified_nonce(self) -> None:
        run_id = "abcd0123"
        kube = self.admin()

        def mk_ns(name: str, labels: dict) -> str:
            st, body = kube.request("POST", "/api/v1/namespaces", {"metadata": {"name": name, "labels": labels}})
            self.assertEqual(st, 201)
            return body["metadata"]["uid"]

        foreign = f"{rp.NS_PREFIX}rbac-{run_id}"
        unadopted = rp.lang_namespace("js", run_id)
        nonce_ok = rp.lang_namespace("java", run_id)
        nonce_bad = rp.lang_namespace("csharp", run_id)
        f_uid = mk_ns(foreign, {rp.RUN_LABEL: run_id})
        mk_ns(unadopted, {rp.RUN_LABEL: run_id})
        mk_ns(nonce_ok, {rp.RUN_LABEL: run_id, rp.NONCE_LABEL: "n0nce-0k"})
        mk_ns(nonce_bad, {rp.RUN_LABEL: run_id, rp.NONCE_LABEL: "someone-else"})
        out = rp.cleanup_namespaces(kube, run_id, {foreign: f_uid}, delete_timeout=2,
                                    uncertain={nonce_ok: "n0nce-0k", nonce_bad: "n0nce-0k"}, foreign={foreign})
        self.assertEqual(out["deleted"], [nonce_ok])
        for keep in (foreign, unadopted, nonce_bad):
            self.assertIn(keep, self.server.namespaces())
            self.assertEqual(self.deletes_of(keep), [])
        self.assertIn(foreign, out["refused"])
        self.assertIn(nonce_bad, out["refused"])
        self.assertEqual(out["unadopted"], [unadopted])
        self.assertFalse(out["ok"])
        ledger = rp.NamespaceLedger(nonce="x")
        ledger.record_foreign(foreign)
        ledger.record_created(foreign, f_uid)  # a driver's later claim cannot un-foreign a 409 namespace
        self.assertEqual(ledger.created, {})

    # -- R2 P1-2: process-group teardown continues after the leader exits ----------------------------------------

    def test_r2_p1_2_group_teardown_kills_grandchild_after_leader_exits_on_sigterm(self) -> None:
        pidfile = self.tmp / "grandchild.pid"
        grandchild = ("import os, signal, sys, time\n"
                      "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                      "open(sys.argv[1] + '.tmp', 'w').write(str(os.getpid()))\n"
                      "os.replace(sys.argv[1] + '.tmp', sys.argv[1])\n"
                      "time.sleep(120)\n")
        leader = ("import subprocess, sys, time\n"
                  "subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2]])\n"
                  "time.sleep(120)\n")
        proc = subprocess.Popen([sys.executable, "-c", leader, grandchild, str(pidfile)], start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Idempotent teardown (never a raw killpg after the test's own final reap: the PGID may be recycled).
        self.addCleanup(rp.stop_process_group, proc, 0.5, 5.0)
        deadline = time.monotonic() + 20
        while not pidfile.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(pidfile.is_file(), "grandchild never started")
        gpid = int(pidfile.read_text())
        self.assertEqual(os.getpgid(gpid), proc.pid)
        rc, gone = rp.stop_process_group(proc, grace=1.0, kill_wait=5.0)
        self.assertEqual(rc, -signal.SIGTERM, "leader should have exited on SIGTERM")
        self.assertTrue(gone, "process group must be gone after teardown")
        self.assertTrue(_pid_dead(gpid), "SIGTERM-ignoring grandchild survived after the leader exited")
        self.assertFalse(rp._process_group_alive(proc.pid))

    # -- R2 P1-3: a first SIGTERM/SIGINT during cleanup is never lost ---------------------------------------------

    def test_r2_p1_3_signal_during_cleanup_is_non_pass_and_128_plus_signum(self) -> None:
        wrapper = self.tmp / "signal_in_cleanup.py"
        wrapper.write_text(SIGNAL_IN_CLEANUP_WRAPPER)
        for sig in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(sig=sig.name):
                marker = self.tmp / f"cleanup-{sig.name}.marker"
                report_out = self.tmp / f"report-{sig.name}.json"
                work = self.tmp / f"work-{sig.name}"
                cmd = [sys.executable, str(wrapper), str(HERE), str(marker), "--kubeconfig", str(self.server.kubeconfig),
                       "--langs", "python", "--work-dir", str(work), "--cache-dir", str(self.tmp / "cache"),
                       "--report-out", str(report_out), "--driver-cmd", self.driver_cmd("python", "leave_ns")]
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                deadline = time.monotonic() + 30
                while not marker.is_file() and time.monotonic() < deadline and proc.poll() is None:
                    time.sleep(0.02)
                self.assertTrue(marker.is_file(), "cleanup never started")
                proc.send_signal(sig)
                _, stderr = proc.communicate(timeout=60)
                self.assertEqual(proc.returncode, 128 + sig, stderr)
                rep = json.loads(report_out.read_text())
                self.assertNotEqual(rep["verdict"], "PASS")
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertEqual(rep["interrupted"], {"signal": int(sig), "during": "teardown"})
                self.assertTrue(any(f"interrupted by signal {int(sig)} during teardown" in r for r in rep["verdict_reasons"]))
                self.assertFalse(rep["counts_for_gate"])
                # Teardown still finished: cluster cleaned (incl. the leftover driver namespace), secrets removed.
                self.assertTrue(rep["cleanup"]["ok"], rep["cleanup"])
                self.assertEqual(self.leftover_namespaces(), [])
                self.assertEqual(list(work.rglob("secrets-*")), [])

    # -- R2 P1-4: SDK temp credential files stay inside the private run directory --------------------------------

    def test_r2_p1_4_driver_env_pins_tmp_inside_private_run_dir(self) -> None:
        base = self.tmp / "run"
        base.mkdir(mode=0o700)
        d = rp.make_private_tmp(base)
        self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o700)
        with mock.patch.dict(os.environ, {"TMPDIR": "/tmp", "TMP": "/tmp", "TEMP": "/tmp"}):
            env = rp.driver_env(d)
        for k in ("TMPDIR", "TMP", "TEMP"):
            self.assertEqual(env[k], str(d), k)
        self.assertIn(f"-Djava.io.tmpdir={d}", env["JAVA_TOOL_OPTIONS"])
        with self.assertRaises(FileExistsError):
            rp.make_private_tmp(base)  # exclusive creation: never reuse a pre-made (possibly hostile) directory

        marker = self.tmp / "tmp-marker.json"
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--cache-dir", str(self.tmp / "cache"), "--report-out", str(self.tmp / "report.json"),
                "--driver-cmd", self.driver_cmd("python", "good", marker=marker)]
        with mock.patch.dict(os.environ, {"TMPDIR": str(self.tmp)}), contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        info = json.loads(marker.read_text())
        run_dir = Path(rep["work_dir"]).resolve()
        # The driver sees the pinned run dir through /proc/self/fd/<fd> (pass_fds); it reports the realpaths.
        drv_tmp = Path(info["gettempdir_real"])
        self.assertEqual(drv_tmp.parent.parent, run_dir, "driver TMPDIR must live in the run's private secrets dir")
        self.assertTrue(drv_tmp.parent.name.startswith("secrets-"))
        for k in ("TMPDIR", "TMP", "TEMP"):
            self.assertEqual(info["env_tmp"][k], info["gettempdir"])
            self.assertTrue(info["env_tmp"][k].startswith("/proc/self/fd/"), info["env_tmp"][k])
        self.assertEqual(info["tmp_mode"], "0o700")
        sdk_file = Path(info["sdk_temp_file_real"])
        self.assertTrue(str(sdk_file).startswith(str(run_dir) + os.sep))
        self.assertFalse(sdk_file.exists(), "SDK temp credential file must be removed with the run's secrets dir")
        self.assertFalse(drv_tmp.exists())
        self.assertEqual(list(self.tmp.glob("sdk-client-key-*")), [])

    # -- R2 P1-5: report publication redacts structurally and never writes invalid JSON ---------------------------

    def test_r2_p1_5_quoted_password_redaction_publishes_valid_json(self) -> None:
        obj = {"reason": 'invalid argument "password=example-text"', "nested": [{"d": 'token: "abcdefgh12345"'}]}
        # The R2 bug: regex redaction over serialized JSON eats the escaping backslash and breaks the document.
        with self.assertRaises(ValueError):
            json.loads(rp.redact(json.dumps(obj), []))
        out = self.tmp / "pub.json"
        out.write_text('{"verdict": "PASS"}\n')
        payload, parsed = rp.publish_json(out, obj, [])
        on_disk = json.loads(out.read_text())
        self.assertEqual(on_disk, parsed)
        self.assertEqual(on_disk["reason"], 'invalid argument "password=<redacted>"')
        self.assertNotIn("example-text", out.read_text())
        self.assertNotIn("abcdefgh12345", out.read_text())
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        self.assertEqual([p.name for p in self.tmp.glob(".pub.json.*")], [])
        # A payload that is not strict JSON (NaN) is rejected BEFORE the published report is touched.
        with self.assertRaises(ValueError):
            rp.publish_json(out, {"bad": float("nan")}, [])
        self.assertEqual(json.loads(out.read_text()), parsed)
        self.assertEqual([p.name for p in self.tmp.glob(".pub.json.*")], [])

        code, rep = self.run_orch(langs={"python": "quote_secret"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        text = (self.tmp / "report.json").read_text()
        disk = json.loads(text)  # must be valid JSON
        self.assertEqual(disk["verdict"], "FAIL")
        self.assertNotIn("example-text", text)
        crud = next(s for s in disk["languages"]["python"]["steps"] if s["name"] == "configmap_crud")
        self.assertEqual(crud["detail"], 'invalid argument "password=<redacted>"')
        result_text = (Path(rep["work_dir"]) / "result-python.json").read_text()
        self.assertNotIn("example-text", result_text)
        json.loads(result_text)

    # -- R2 P1-6: malformed driver results still clean up and publish FAIL ----------------------------------------

    def test_r2_p1_6_summarizer_is_total_over_malformed_steps(self) -> None:
        for bad in ({"status": "fail"}, {"name": None, "status": "fail"}, {"name": ["x"], "status": "fail"},
                    {"name": 7, "status": ["fail"]}):
            with self.subTest(bad=bad):
                res = good_result(ctx())
                res["steps"].append(bad)
                status, reasons = rp.summarize_language(1, res, rp.validate_result(res, ctx()))
                self.assertEqual(status, "fail")
                self.assertTrue(any("malformed step" in r for r in reasons), reasons)
                rp.ledger_entries("python", res)

    def test_r2_p1_6_malformed_driver_step_cleans_up_and_publishes_fail(self) -> None:
        (self.tmp / "report.json").write_text(json.dumps({"verdict": "PASS", "stale": True}))
        code, rep = self.run_orch(langs={"python": "malformed_step", "js": "good"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        disk = json.loads((self.tmp / "report.json").read_text())
        self.assertEqual(disk["verdict"], "FAIL")
        self.assertNotIn("stale", disk)
        self.assertEqual(rep["languages"]["python"]["status"], "fail")
        self.assertTrue(any("malformed step" in r for r in rep["languages"]["python"]["reasons"]))
        # The driver left its namespace behind; cleanup must still have deleted it.
        self.assertIn(rp.lang_namespace("python", rep["run_id"]), rep["cleanup"]["deleted"])
        self.assertTrue(rep["cleanup"]["ok"], rep["cleanup"])
        self.assertEqual(self.leftover_namespaces(), [])
        self.assertEqual(list(Path(rep["work_dir"]).glob("secrets-*")), [])

    def test_r2_p1_6_unexpected_summarizer_crash_still_runs_finish(self) -> None:
        (self.tmp / "report.json").write_text(json.dumps({"verdict": "PASS", "stale": True}))
        with mock.patch.object(rp, "summarize_language", side_effect=TypeError("boom")):
            code, rep = self.run_orch(langs={"python": "leave_ns", "js": "leave_ns"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertNotIn("stale", json.loads((self.tmp / "report.json").read_text()))
        for lang in ("python", "js"):
            self.assertEqual(rep["languages"][lang]["status"], "fail")
            self.assertTrue(any("TypeError: boom" in r for r in rep["languages"][lang]["reasons"]))
            self.assertIn(rp.lang_namespace(lang, rep["run_id"]), rep["cleanup"]["deleted"])
        self.assertEqual(self.leftover_namespaces(), [])
        with mock.patch.object(rp, "count_ready_nodes", side_effect=KeyError("harness bug")):
            code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(any("internal error: KeyError" in r for r in rep["verdict_reasons"]), rep["verdict_reasons"])
        self.assertTrue(rep["cleanup"]["ok"])
        self.assertEqual(self.leftover_namespaces(), [])


class TestAstraR3Blockers(OrchestratorHarness):
    """Regressions for the ten Astra R3 P1 implementation blockers."""

    def admin(self) -> rp.KubeHTTP:
        return rp.KubeHTTP(rp.resolve_auth(rp.load_kubeconfig(self.server.kubeconfig), self.tmp), self.tmp)

    def ns_uid(self, name: str) -> str | None:
        with self.server.state.lock:
            obj = self.server.state.objects.get(("namespaces", "", name))
        return (obj or {}).get("metadata", {}).get("uid")

    def deletes_of(self, name: str) -> list[dict]:
        return [r for r in self.server.state.requests if r["method"] == "DELETE" and r["path"] == f"/api/v1/namespaces/{name}"]

    def added_labels(self, name: str) -> list[dict]:
        with self.server.state.lock:
            return [dict(o["metadata"].get("labels") or {}) for (_, plural, _, typ, o) in self.server.state.events
                    if plural == "namespaces" and typ == "ADDED" and o["metadata"].get("name") == name]

    def spawn_group_with_sigterm_ignoring_grandchild(self) -> tuple[subprocess.Popen, int]:
        pidfile = self.tmp / f"grandchild-{len(list(self.tmp.glob('grandchild-*')))}.pid"
        grandchild = ("import os, signal, sys, time\n"
                      "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                      "open(sys.argv[1] + '.tmp', 'w').write(str(os.getpid()))\n"
                      "os.replace(sys.argv[1] + '.tmp', sys.argv[1])\n"
                      "time.sleep(120)\n")
        leader = ("import subprocess, sys, time\n"
                  "subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2]])\n"
                  "time.sleep(120)\n")
        proc = subprocess.Popen([sys.executable, "-c", leader, grandchild, str(pidfile)], start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Idempotent teardown (never a raw killpg after the test's own final reap: the PGID may be recycled).
        self.addCleanup(rp.stop_process_group, proc, 0.5, 5.0)
        deadline = time.monotonic() + 20
        while not pidfile.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(pidfile.is_file(), "grandchild never started")
        return proc, int(pidfile.read_text())

    # -- R3 P1-1: only 201 Created promotes a namespace to "created" ---------------------------------------------

    def test_r3_p1_1_preflight_200_never_promotes_namespace_to_created(self) -> None:
        run_id = "0200beef"
        squat = f"{rp.NS_PREFIX}rbac-{run_id}"
        st, body = self.admin().request("POST", "/api/v1/namespaces",
                                        {"metadata": {"name": squat, "labels": {rp.RUN_LABEL: run_id}}})
        self.assertEqual(st, 201)
        self.server.state.namespace_post_existing_status = 200  # a server answering 200 + the EXISTING object
        with mock.patch.object(rp.secrets, "token_hex", return_value=run_id):
            code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertIn("not 201 Created", rep["preflight"]["rbac"]["reason"])
        self.assertNotIn("namespace_uid", rep["preflight"]["rbac"])
        self.assertNotIn(squat, rep["namespace_ownership"]["created"])
        self.assertIn(squat, rep["namespace_ownership"]["uncertain"])
        self.assertIn(squat, rep["cleanup"]["refused"])  # no nonce label -> never adopted
        self.assertIn(squat, self.server.namespaces())
        self.assertEqual(self.ns_uid(squat), body["metadata"]["uid"])
        self.assertEqual(self.deletes_of(squat), [])

        # A fresh namespace created with 200 stays uncertain and is removed only through its nonce label.
        ledger = rp.NamespaceLedger(nonce="n0nce-200")
        self.server.state.namespace_post_existing_status = None
        self.server.state.namespace_create_status = 200
        res, path, tok = rp.preflight_rbac(self.admin(), rp.resolve_auth(rp.load_kubeconfig(self.server.kubeconfig), self.tmp),
                                           "0200cafe", self.tmp, self.tmp, ledger)
        fresh = f"{rp.NS_PREFIX}rbac-0200cafe"
        self.assertEqual((res["ok"], path, tok), (False, None, ""))
        self.assertEqual(ledger.created, {})
        self.assertEqual(ledger.uncertain, {fresh: "n0nce-200"})
        out = rp.cleanup_namespaces(self.admin(), "0200cafe", ledger.created, delete_timeout=2,
                                    uncertain=ledger.uncertain, foreign=ledger.foreign)
        self.assertEqual(out["deleted"], [fresh])
        self.assertTrue(out["ok"], out)

    # -- R3 P1-2: a driver killed right after creating its namespace leaves nothing behind -----------------------

    def test_r3_p1_2_driver_killed_after_namespace_create_is_cleaned_via_nonce(self) -> None:
        marker = self.tmp / "hang-marker.json"
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--cache-dir", str(self.tmp / "cache"), "--report-out", str(self.tmp / "report.json"),
                "--driver-timeout", "4", "--driver-cmd", self.driver_cmd("python", "create_then_hang", marker=marker)]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        ns = rp.lang_namespace("python", rep["run_id"])
        self.assertEqual(rep["languages"]["python"]["rc"], 124)
        self.assertIn(ns, rep["namespace_ownership"]["uncertain"])
        self.assertIn(ns, rep["cleanup"]["deleted"])
        self.assertTrue(rep["cleanup"]["ok"], rep["cleanup"])
        self.assertEqual(self.leftover_namespaces(), [])
        nonce = json.loads(marker.read_text())["nonce"]
        self.assertRegex(nonce or "", r"^[0-9a-f]{32}$")
        self.assertEqual([lb.get(rp.NONCE_LABEL) for lb in self.added_labels(ns)], [nonce])
        rbac_ns = f"{rp.NS_PREFIX}rbac-{rep['run_id']}"
        self.assertEqual([lb.get(rp.NONCE_LABEL) for lb in self.added_labels(rbac_ns)], [nonce])
        self.assertNotIn(nonce, (self.tmp / "report.json").read_text())

    def test_r3_p1_2_every_driver_labels_its_namespace_with_the_env_nonce(self) -> None:
        env = rp.driver_env(self.tmp, "feedc0de" * 4)
        self.assertEqual(env[rp.NONCE_ENV], "feedc0de" * 4)
        with mock.patch.dict(os.environ, {rp.NONCE_ENV: "ambient-must-not-leak"}):
            self.assertNotIn(rp.NONCE_ENV, rp.driver_env(self.tmp))
        create_call = {"python": r"NONCE_LABEL: ns_nonce\}", "js": r"\[NONCE_LABEL\]: nonce \}",
                       "java": r"NONCE_LABEL, nonce\)", "csharp": r"NonceLabel, nonce!\)"}
        for lang, rel in TestDriverSources.SOURCES.items():
            src = (HERE / rel).read_text()
            with self.subTest(lang=lang):
                self.assertIn(rp.NONCE_LABEL, src)
                self.assertIn(rp.NONCE_ENV, src)
                self.assertRegex(src, create_call[lang])

    # -- R3 P1-3: the leader stays unreaped until its group is empty; teardown is idempotent ---------------------

    def test_r3_p1_3_leader_unreaped_while_group_signalled_and_stop_is_idempotent(self) -> None:
        proc, gpid = self.spawn_group_with_sigterm_ignoring_grandchild()
        real_killpg = os.killpg
        calls: list[tuple[int, int, str | None]] = []

        def spy(pgid: int, sig: int) -> None:
            try:
                state = Path(f"/proc/{proc.pid}/stat").read_bytes()
                state_c = state[state.rfind(b")") + 2:].split()[0].decode()
            except OSError:
                state_c = None  # leader reaped: its PID (and PGID) could already be recycled
            calls.append((pgid, sig, state_c))
            real_killpg(pgid, sig)

        with mock.patch.object(rp.os, "killpg", side_effect=spy):
            first = rp.stop_process_group(proc, grace=1.0, kill_wait=5.0)
            n_calls = len(calls)
            second = rp.stop_process_group(proc, grace=1.0, kill_wait=5.0)
        self.assertEqual(first, (-signal.SIGTERM, True))
        self.assertTrue(_pid_dead(gpid), "SIGTERM-ignoring grandchild survived")
        self.assertTrue(calls)
        self.assertTrue(all(pg == proc.pid for pg, _, _ in calls))
        self.assertEqual([c for c in calls if c[2] is None], [], "a group was signalled after its leader was reaped")
        self.assertIn((proc.pid, signal.SIGKILL, "Z"), calls, "SIGKILL must reach the group while the leader is a zombie")
        self.assertEqual(second, first)
        self.assertEqual(len(calls), n_calls, "second teardown must not signal anything")
        with self.assertRaises(ChildProcessError):
            os.waitpid(proc.pid, os.WNOHANG)  # reaped exactly once

        # BootedServer.stop() is idempotent too (finish() and run()'s finally both call it).
        srv = rp.BootedServer.__new__(rp.BootedServer)
        srv.proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
        srv.group_gone, srv.stopped, srv.exit_code = True, False, None
        calls.clear()
        with mock.patch.object(rp.os, "killpg", side_effect=spy):
            rc1 = srv.stop()
            n_calls = len(calls)
            rc2 = srv.stop()
        self.assertEqual((rc1, rc2, srv.group_gone, len(calls)), (-signal.SIGTERM, -signal.SIGTERM, True, n_calls))

    def test_r3_p1_3_boot_exit_during_startup_is_torn_down_without_reaping_first(self) -> None:
        d = self.tmp / "target" / "release"
        d.mkdir(parents=True)
        b = d / "rustkube-server-single"
        b.write_text(f"#!{sys.executable}\nimport sys\n"
                     "if sys.argv[1:] == ['--version']:\n"
                     "    print('rustkube-server-single 0.1.0 (kubernetes v1.37.3)'); sys.exit(0)\n"
                     "sys.exit(3)\n")
        b.chmod(0o755)
        code, rep = self.run_orch("--ready-timeout", "10", langs={"python": "good"}, target=["--bin-dir", str(d)])
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(any("exited during startup" in r for r in rep["verdict_reasons"]), rep["verdict_reasons"])
        self.assertFalse(any("survived" in r for r in rep["verdict_reasons"]), rep["verdict_reasons"])

    # -- R3 P1-4: a finished driver's lingering descendants fail the run and are killed --------------------------

    def test_r3_p1_4_successful_driver_with_lingering_descendant_fails_and_is_killed(self) -> None:
        code, rep = self.run_orch(langs={"python": "orphan"})
        orphan = int((Path(rep["work_dir"]) / "orphan.pid").read_text())

        def _kill() -> None:  # only if it is still OUR orphan (never a recycled PID)
            with contextlib.suppress(OSError):
                if b"time.sleep(60)" in Path(f"/proc/{orphan}/cmdline").read_bytes():
                    os.kill(orphan, signal.SIGKILL)
        self.addCleanup(_kill)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(any("left descendant processes running" in e for e in rep["errors"]), rep["errors"])
        self.assertTrue(_pid_dead(orphan), "descendant of a finished driver kept running")
        self.assertEqual(rep["languages"]["python"]["status"], "fail")

    def test_r3_p1_4_timeout_keeps_group_teardown_failure_visible(self) -> None:
        log = self.tmp / "t.log"
        active: list[subprocess.Popen] = []
        errs: list[str] = []
        with mock.patch.object(rp, "stop_process_group", return_value=(None, False)):
            rc = rp._run_logged([sys.executable, "-c", "import time; time.sleep(30)"], self.tmp, log, 0.3,
                                dict(os.environ), active, errs)
        self.assertEqual(len(active), 1)
        proc = active[0]
        self.addCleanup(rp.stop_process_group, proc, 0.5, 5.0)  # idempotent teardown, never a raw killpg
        self.assertEqual(rc, 124)
        self.assertTrue(any("survived SIGTERM+SIGKILL teardown (timeout)" in e for e in errs), errs)
        self.assertIn("survived", log.read_text())
        # A real timeout tears the whole group down and only then forgets the process.
        active2: list[subprocess.Popen] = []
        rc = rp._run_logged([sys.executable, "-c", "import time; time.sleep(30)"], self.tmp, log, 0.3,
                            dict(os.environ), active2, errs[:0])
        self.assertEqual((rc, active2), (124, []))

    # -- R3 P1-5: credentials removed through pinned fds, before publication, with proof -------------------------

    def _pinned_pair(self, root: Path) -> tuple[rp.PinnedDir, rp.PinnedDir]:
        root.mkdir()
        rfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            parent = rp.make_pinned_dir(rfd, "run-", root)
        finally:
            os.close(rfd)
        child = rp.make_pinned_dir(parent.fd, "secrets-", parent.path)
        self.addCleanup(child.close)
        self.addCleanup(parent.close)
        return parent, child

    def test_r3_p1_5_remove_pinned_dir_is_fd_anchored_and_proven(self) -> None:
        victim = self.tmp / "victim.txt"
        victim.write_text("KEEP")
        parent, child = self._pinned_pair(self.tmp / "a")
        self.assertEqual(stat.S_IMODE(os.fstat(child.fd).st_mode), 0o700)
        base = child.base
        self.assertTrue(str(base).startswith("/proc/self/fd/"))
        (base / "deep" / "er").mkdir(parents=True)
        (base / "deep" / "er" / "client.key").write_text("k")
        (base / "kc").write_text("c")
        (base / "link-out").symlink_to(victim)
        (base / "dirlink-out").symlink_to(self.tmp)
        rp.remove_pinned_dir(parent, child)
        self.assertEqual(os.fstat(child.fd).st_nlink, 0)
        self.assertFalse(child.path.exists())
        self.assertEqual(victim.read_text(), "KEEP")
        rp.remove_pinned_dir(parent, child)  # idempotent

        # The entry was swapped for a decoy: the decoy is never removed, the failure is loud.
        parent, child = self._pinned_pair(self.tmp / "b")
        os.rename(child.path, child.path.with_name("moved-away"))
        child.path.mkdir()
        (child.path / "sentinel").write_text("decoy")
        with self.assertRaises(rp.HarnessError):
            rp.remove_pinned_dir(parent, child)
        self.assertEqual((child.path / "sentinel").read_text(), "decoy")

        # No proof (directory still linked after rmdir) -> failure.
        parent, child = self._pinned_pair(self.tmp / "c")
        with mock.patch.object(rp.os, "rmdir", return_value=None), self.assertRaises(rp.HarnessError) as cm:
            rp.remove_pinned_dir(parent, child)
        self.assertIn("st_nlink", str(cm.exception))

        # Descent refuses to cross into another mount (mount-ID change).
        parent, child = self._pinned_pair(self.tmp / "d")
        (child.base / "sub").mkdir()
        (child.base / "sub" / "f").write_text("x")
        with mock.patch.object(rp, "fd_mount_id", return_value=-12345), self.assertRaises(rp.HarnessError) as cm:
            rp.remove_pinned_dir(parent, child)
        self.assertIn("mount", str(cm.exception))
        self.assertTrue((child.path / "sub" / "f").exists())

    def test_r3_p1_5_swapped_run_dir_keeps_using_pinned_original_and_fails(self) -> None:
        code, rep = self.run_orch(langs={"python": "swap_run_dir"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(any("moved or replaced" in e for e in rep["errors"]), rep["errors"])
        decoy = Path(rep["work_dir"])
        moved = decoy.with_name(decoy.name + "-moved")
        self.assertEqual((decoy / "secrets-decoy" / "sentinel").read_text(), "not the run's")
        self.assertFalse((decoy / "result-python.json").exists(), "driver output followed the swapped pathname")
        self.assertTrue((moved / "result-python.json").is_file())
        self.assertTrue((moved / "logs" / "python.log").is_file())
        self.assertEqual(list(moved.glob("secrets-*")), [], "credentials left in the pinned (moved) run dir")
        self.assertTrue(rep["secrets_dir_removal"]["removed"])
        self.assertEqual(self.leftover_namespaces(), [])

    def test_r3_p1_5_pass_requires_credential_removal_before_publication(self) -> None:
        seen: list[list[str]] = []
        real = rp.dumps_redacted_json

        def spy(obj, *a, **kw):
            if isinstance(obj, dict) and obj.get("schema") == rp.REPORT_SCHEMA:
                seen.append([str(p) for p in (self.tmp / "work").rglob("secrets-*")])
            return real(obj, *a, **kw)

        with mock.patch.object(rp, "dumps_redacted_json", side_effect=spy):
            code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        self.assertEqual(rep["secrets_dir_removal"], {"removed": True})
        self.assertTrue(seen)
        self.assertEqual(seen, [[]] * len(seen), "report was finalized while credentials were still on disk")

        with mock.patch.object(rp, "remove_pinned_dir", side_effect=OSError(39, "Directory not empty")):
            code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["secrets_dir_removal"]["removed"], False)
        self.assertTrue(any("credential removal not confirmed" in r for r in rep["verdict_reasons"]), rep["verdict_reasons"])

    # -- R3 P1-6: a signal at any point up to the report commit is never lost ------------------------------------

    def _signal_self_once(self, fn):
        fired = []

        def wrapper(*a, **kw):
            if not fired:
                fired.append(True)
                os.kill(os.getpid(), signal.SIGTERM)
            return fn(*a, **kw)
        return wrapper, fired

    def test_r3_p1_6_sigterm_during_credential_removal_is_fail_128_plus_signum(self) -> None:
        wrapper, fired = self._signal_self_once(rp.remove_pinned_dir)
        with mock.patch.object(rp, "remove_pinned_dir", side_effect=wrapper):
            code, rep = self.run_orch(langs={"python": "good"})
        self.assertTrue(fired)
        self.assertEqual((code, rep["verdict"]), (128 + signal.SIGTERM, "FAIL"))
        self.assertEqual(rep["interrupted"], {"signal": int(signal.SIGTERM), "during": "teardown"})
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(rep["secrets_dir_removal"]["removed"])
        self.assertEqual(list((self.tmp / "work").rglob("secrets-*")), [])

    def test_r3_p1_6_sigterm_between_verdict_and_commit_is_never_lost(self) -> None:
        real = rp.dumps_redacted_json
        fired = []

        def spy(obj, *a, **kw):
            out = real(obj, *a, **kw)
            if not fired and isinstance(obj, dict) and obj.get("schema") == rp.REPORT_SCHEMA:
                fired.append(obj.get("verdict"))
                os.kill(os.getpid(), signal.SIGTERM)  # lands after the PASS verdict was computed and serialized
            return out

        with mock.patch.object(rp, "dumps_redacted_json", side_effect=spy):
            code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual(fired, ["PASS"])
        self.assertEqual((code, rep["verdict"]), (128 + signal.SIGTERM, "FAIL"))
        self.assertEqual(rep["interrupted"], {"signal": int(signal.SIGTERM), "during": "teardown"})
        self.assertFalse(rep["counts_for_gate"])

    # -- R3 P1-7: an unconfirmed commit never reports success ----------------------------------------------------

    def _fail_dir_fsync(self, target_dir: Path, times: int | None):
        real = os.fsync
        ino = target_dir.stat().st_ino
        hits = []

        def fake(fd: int) -> None:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode) and st.st_ino == ino and (times is None or len(hits) < times):
                hits.append(fd)
                raise OSError(5, "Input/output error (injected)")
            return real(fd)
        return mock.patch.object(rp.os, "fsync", side_effect=fake), hits

    def test_r3_p1_7_directory_fsync_failure_never_leaves_pass(self) -> None:
        out = self.tmp / "pub" / "r.json"
        out.parent.mkdir()
        patcher, hits = self._fail_dir_fsync(out.parent, None)
        with patcher, self.assertRaises(rp.PublishError):
            rp.write_private(out, '{"verdict": "PASS"}\n')
        self.assertTrue(hits)

        report = self.tmp / "report.json"
        report.write_text(json.dumps({"verdict": "PASS", "stale": True}))
        patcher, hits = self._fail_dir_fsync(self.tmp, 1)  # only the full report's commit fails
        with patcher:
            code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual(len(hits), 1)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(rep["publication_failed"])
        self.assertTrue(any("fsync" in r for r in rep["verdict_reasons"]), rep["verdict_reasons"])
        self.assertEqual(json.loads(report.read_text())["verdict"], "FAIL")

        report.write_text(json.dumps({"verdict": "PASS", "stale": True}))
        patcher, hits = self._fail_dir_fsync(self.tmp, None)  # the FAIL stub's commit fails as well
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--cache-dir", str(self.tmp / "cache"), "--report-out", str(report),
                "--driver-cmd", self.driver_cmd("python", "good")]
        with patcher, contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertGreaterEqual(len(hits), 2)
        self.assertFalse(report.exists() and json.loads(report.read_text()).get("verdict") == "PASS",
                         "a PASS report stayed on disk behind a non-zero exit")

    # -- R3 P1-8: credential-named keys are redacted as a whole --------------------------------------------------

    def test_r3_p1_8_credential_named_keys_redact_entire_value(self) -> None:
        obj = {"password": "synthetic-val", "Authorization": "Basic xyz", "nested": {"client-key-data": {"a": "b"},
               "certificate-authority-data": "LS0t", "private_key": ["k1"], "apiKey": 7, "clientSecret": "cs",
               "access_token": "at", "token": None},
               "restricted_list_secrets_status": 403, "restricted_list_secrets_reason": "Forbidden", "uid": "u-1"}
        red = rp.redact_obj(obj, [])
        self.assertEqual(red["password"], "<redacted>")
        self.assertEqual(red["Authorization"], "<redacted>")
        for k in ("client-key-data", "certificate-authority-data", "private_key", "apiKey", "clientSecret", "access_token"):
            self.assertEqual(red["nested"][k], "<redacted>", k)
        self.assertIsNone(red["nested"]["token"])
        self.assertEqual((red["restricted_list_secrets_status"], red["restricted_list_secrets_reason"], red["uid"]),
                         (403, "Forbidden", "u-1"))
        for k in ("restricted_list_secrets_names_user", "service_account", "message_names_user", "namespace_uid", "kind"):
            self.assertFalse(rp.sensitive_key(k), k)

        code, rep = self.run_orch(langs={"python": "nested_password"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        result_text = (Path(rep["work_dir"]) / "result-python.json").read_text()
        for text in ((self.tmp / "report.json").read_text(), result_text):
            for raw in ("synthetic-pw-value", "c3ludGg=", "synthetic-key-blob", "424242"):
                self.assertNotIn(raw, text)
        crud = next(s for s in rep["languages"]["python"]["steps"] if s["name"] == "configmap_crud")
        self.assertEqual(crud["evidence"]["request"]["password"], "<redacted>")
        self.assertEqual(crud["evidence"]["request"]["headers"]["Authorization"], "<redacted>")

    # -- R3 P1-9: a rejected driver result never stays on disk raw ----------------------------------------------

    def test_r3_p1_9_rejected_driver_result_is_removed_not_left_raw(self) -> None:
        for name, raw in (("nan", '{"steps": [], "password": "synthetic-raw-cred", "x": NaN}'),
                          ("inf", '{"steps": [], "y": -Infinity, "c": "synthetic-raw-cred"}'),
                          ("junk", 'not json at all synthetic-raw-cred'),
                          ("deep", "[" * 200000 + "]" * 200000)):
            with self.subTest(case=name):
                p = self.tmp / f"result-{name}.json"
                p.write_text(raw)
                with self.assertRaises(ValueError):
                    rp.redact_json_file_in_place(p, [])
                self.assertFalse(p.exists(), "rejected raw driver output left on disk")

        code, rep = self.run_orch(langs={"python": "nan_secret"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertFalse((Path(rep["work_dir"]) / "result-python.json").exists())
        self.assertIn("result_error", rep["languages"]["python"])
        self.assertNotIn("synthetic-raw-cred-0042", (self.tmp / "report.json").read_text())

    # -- R3 P1-10: malformed API responses / cleanup exceptions still publish FAIL -------------------------------

    def test_r3_p1_10_malformed_api_shapes_are_cleanup_errors_not_crashes(self) -> None:
        run_id = "bad0meta"
        kube = self.admin()
        name = rp.lang_namespace("python", run_id)
        st, body = kube.request("POST", "/api/v1/namespaces", {"metadata": {"name": name, "labels": {rp.RUN_LABEL: run_id}}})
        self.assertEqual(st, 201)
        self.server.state.malformed_get[f"/api/v1/namespaces/{name}"] = {"metadata": "oops"}
        self.server.state.malformed_get["/api/v1/namespaces"] = {"items": [{"metadata": "x"}, "y"]}
        unc = rp.lang_namespace("js", run_id)
        self.server.state.malformed_get[f"/api/v1/namespaces/{unc}"] = {"metadata": ["not", "an", "object"]}
        out = rp.cleanup_namespaces(kube, run_id, {name: body["metadata"]["uid"]}, delete_timeout=1,
                                    uncertain={unc: "n"})
        self.assertFalse(out["ok"])
        self.assertTrue(any("malformed" in e for e in out["errors"]), out["errors"])
        self.assertEqual(out["deleted"], [])
        self.assertIn(name, self.server.namespaces())

    def test_r3_p1_10_cleanup_exception_still_removes_credentials_and_publishes_fail(self) -> None:
        (self.tmp / "report.json").write_text(json.dumps({"verdict": "PASS", "stale": True}))
        boom = AttributeError("'str' object has no attribute 'get'")
        with mock.patch.object(rp, "cleanup_namespaces", side_effect=boom):
            code, rep = self.run_orch(langs={"python": "good"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertFalse(rep["cleanup"]["ok"])
        self.assertTrue(any("AttributeError" in e for e in rep["cleanup"]["errors"]), rep["cleanup"])
        disk = json.loads((self.tmp / "report.json").read_text())
        self.assertEqual(disk["verdict"], "FAIL")
        self.assertNotIn("stale", disk)
        self.assertTrue(rep["secrets_dir_removal"]["removed"])
        self.assertEqual(list((self.tmp / "work").rglob("secrets-*")), [])


class TestAstraR4Blockers(OrchestratorHarness):
    """Regressions for the in-scope Astra R4 P1 blockers (P1-3, P1-4) and the small R4 fixes kept with them."""

    def admin(self) -> rp.KubeHTTP:
        return rp.KubeHTTP(rp.resolve_auth(rp.load_kubeconfig(self.server.kubeconfig), self.tmp), self.tmp)

    def mk_owned(self, kube: rp.KubeHTTP, name: str, run_id: str) -> str:
        st, body = kube.request("POST", "/api/v1/namespaces", {"metadata": {"name": name, "labels": {rp.RUN_LABEL: run_id}}})
        self.assertEqual(st, 201)
        return body["metadata"]["uid"]

    # -- R4 P1-3: one cleanup exception never skips the remaining independent resources -------------------------

    def test_r4_p1_3_serviceaccount_transport_error_still_cleans_every_owned_namespace(self) -> None:
        run_id = "c1ea0003"
        kube = self.admin()
        a, b = rp.lang_namespace("python", run_id), rp.lang_namespace("js", run_id)
        uids = {a: self.mk_owned(kube, a, run_id), b: self.mk_owned(kube, b, run_id)}
        real = kube.request
        sa_path = f"/api/v1/namespaces/{a}/serviceaccounts/{rp.RBAC_SA}"

        def flaky(method, path, *rest, **kw):
            if method == "GET" and path == sa_path:
                raise ConnectionResetError(104, "Connection reset by peer (injected)")
            if method == "GET" and path == f"/api/v1/namespaces/{a}" and not flaky.hit:
                flaky.hit = True
                raise TimeoutError("read timed out (injected)")
            return real(method, path, *rest, **kw)
        flaky.hit = False
        with mock.patch.object(kube, "request", side_effect=flaky):
            out = rp.cleanup_namespaces(kube, run_id, dict(uids), [(a, rp.RBAC_SA, "sa-uid-1")], delete_timeout=2)
        self.assertFalse(out["ok"])
        self.assertTrue(any("serviceaccount" in e and "ConnectionResetError" in e for e in out["errors"]), out["errors"])
        self.assertTrue(any(f"cleanup namespace {a}" in e and "TimeoutError" in e for e in out["errors"]), out["errors"])
        self.assertEqual(out["deleted"], [b], "a failure on one resource skipped the independent others")
        self.assertNotIn(b, self.server.namespaces())
        self.assertEqual(rp.cleanup_namespaces(kube, run_id, {a: uids[a]}, delete_timeout=2)["deleted"], [a])

        # End to end: the first ServiceAccount GET fails; every owned namespace is still cleaned, the run FAILs.
        real_req = rp.KubeHTTP.request

        def sa_get_fails(self_, method, path, *rest, **kw):
            if method == "GET" and "/serviceaccounts/" in path:
                raise ConnectionResetError(104, "Connection reset by peer (injected)")
            return real_req(self_, method, path, *rest, **kw)
        with mock.patch.object(rp.KubeHTTP, "request", autospec=True, side_effect=sa_get_fails):
            code, rep = self.run_orch(langs={"python": "leave_ns", "js": "leave_ns"})
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertFalse(rep["cleanup"]["ok"])
        self.assertTrue(any("ConnectionResetError" in e for e in rep["cleanup"]["errors"]), rep["cleanup"])
        for lang in ("python", "js"):
            self.assertIn(rp.lang_namespace(lang, rep["run_id"]), rep["cleanup"]["deleted"])
        self.assertIn(f"{rp.NS_PREFIX}rbac-{rep['run_id']}", rep["cleanup"]["deleted"])
        self.assertEqual(self.leftover_namespaces(), [])
        self.assertTrue(rep["secrets_dir_removal"]["removed"])

    # -- R4 P1-4: boot credentials (admin kubeconfig, CA key) are removed before PASS is published ---------------

    def test_r4_p1_4_boot_server_data_removed_before_pass_is_published(self) -> None:
        bin_dir = TestBootShippedBinary.fake_bin(self, "release")
        seen: list[list[str]] = []
        real = rp.dumps_redacted_json
        creds = ("admin.kubeconfig", "ca.key", "server-data")

        def spy(obj, *a, **kw):
            if isinstance(obj, dict) and obj.get("schema") == rp.REPORT_SCHEMA:
                seen.append(sorted(str(p) for p in (self.tmp / "work").rglob("*") if p.name in creds))
            return real(obj, *a, **kw)

        with mock.patch.object(rp, "dumps_redacted_json", side_effect=spy):
            code, rep = self.run_orch(target=["--bin-dir", str(bin_dir)])
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        argv = rep["target"]["server_binary"]["argv"]
        data_dir = Path(argv[argv.index("--data-dir") + 1])
        self.assertTrue(data_dir.parent.name.startswith("secrets-"), "server data dir must live in the pinned secrets dir")
        self.assertEqual(data_dir.parent.parent, Path(rep["work_dir"]))
        self.assertEqual(rep["secrets_dir_removal"], {"removed": True})
        self.assertTrue(seen)
        self.assertEqual(seen, [[]] * len(seen), "report finalized while boot credentials were still on disk")
        self.assertEqual([p for p in (self.tmp / "work").rglob("*") if p.name in creds], [])

        # Removal of the secrets dir (and with it server-data) failing -> never PASS.
        with mock.patch.object(rp, "remove_pinned_dir", side_effect=OSError(39, "Directory not empty (injected)")):
            code, rep = self.run_orch(target=["--bin-dir", str(bin_dir)])
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertFalse(rep["secrets_dir_removal"]["removed"])
        self.assertTrue(any("credential removal not confirmed" in r for r in rep["verdict_reasons"]), rep["verdict_reasons"])

    # -- small R4 fixes kept with the in-scope blockers -----------------------------------------------------------

    def test_r4_p1_2_cleanup_needs_404_or_different_valid_uid_and_fails_on_present_owned_uid(self) -> None:
        run_id = "c1ea0002"
        kube = self.admin()
        for body in ({"metadata": {}}, {"metadata": {"uid": ""}}, {"metadata": {"uid": 7}}, {"metadata": {"uid": "  "}}):
            with self.subTest(body=body):
                name = rp.lang_namespace("java", run_id)
                uid = self.mk_owned(kube, name, run_id)
                self.server.state.malformed_get[f"/api/v1/namespaces/{name}"] = body
                out = rp.cleanup_namespaces(kube, run_id, {name: uid}, delete_timeout=1)
                self.server.state.malformed_get.clear()
                self.assertFalse(out["ok"], out)
                self.assertNotIn(name, out["already_gone"])
                self.assertIn(name, self.server.namespaces())
                rp.cleanup_namespaces(kube, run_id, {name: uid}, delete_timeout=2)  # really clean up for the next case
        # Owned UID still present with its run label stripped: refused AND cleanup fails.
        name = rp.lang_namespace("csharp", run_id)
        uid = self.mk_owned(kube, name, run_id)
        with self.server.state.lock:
            self.server.state.objects[("namespaces", "", name)]["metadata"]["labels"] = {}
        out = rp.cleanup_namespaces(kube, run_id, {name: uid}, delete_timeout=1)
        self.assertIn(name, out["refused"])
        self.assertFalse(out["ok"], out)
        self.assertEqual(rp._uid_gone(200, {"uid": "other"}, uid), True)
        self.assertEqual(rp._uid_gone(404, None, uid), True)
        self.assertIsNone(rp._uid_gone(200, {"uid": ""}, uid))
        self.assertIs(rp._uid_gone(200, {"uid": uid}, uid), False)

    def test_r4_p1_10_acronym_credential_keys_are_redacted(self) -> None:
        for k in ("IDToken", "DBPassword", "JWTSecret", "APIKey", "OAuthToken", "x-API-Token", "AWSSecretAccessKey"):
            self.assertTrue(rp.sensitive_key(k), k)
        self.assertEqual(rp.key_words("IDToken"), ["id", "token"])
        self.assertEqual(rp.key_words("DBPassword"), ["db", "password"])
        red = rp.redact_obj({"IDToken": "synthetic-idt", "nested": {"DBPassword": "synthetic-dbp", "JWTSecret": "synthetic-jwt"},
                             "IDs": [1, 2], "UID": "u-1"}, [])
        self.assertEqual((red["IDToken"], red["nested"]["DBPassword"], red["nested"]["JWTSecret"]),
                         ("<redacted>", "<redacted>", "<redacted>"))
        self.assertEqual((red["IDs"], red["UID"]), ([1, 2], "u-1"))

    def test_r4_p1_12_auto_work_dir_removed_through_pinned_fds_never_a_swapped_replacement(self) -> None:
        def run_auto() -> tuple[int, dict]:
            argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--cache-dir", str(self.tmp / "cache"),
                    "--report-out", str(self.tmp / "report.json"), "--driver-cmd", self.driver_cmd("python", "good")]
            with mock.patch.object(rp.tempfile, "gettempdir", return_value=str(self.tmp)), \
                    contextlib.redirect_stderr(io.StringIO()):
                return rp.run(argv)

        code, rep = run_auto()
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        self.assertEqual(rep["work_dir_removal"], {"removed": True})
        self.assertEqual(list(self.tmp.glob("rk-polyglot-*")), [])

        real = rp.remove_pinned_dir

        def swap_then_remove(parent, child):
            if child.name.startswith("rk-polyglot-"):  # the work dir is renamed away and replaced after every check
                os.rename(child.path, child.path.with_name("moved-away"))
                child.path.mkdir()
                (child.path / "sentinel").write_text("not the run's")
            return real(parent, child)
        with mock.patch.object(rp, "remove_pinned_dir", side_effect=swap_then_remove):
            code, rep = run_auto()
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])
        self.assertFalse(rep["work_dir_removal"]["removed"])
        self.assertIn("no longer is the pinned directory", rep["work_dir_removal"]["error"])
        [decoy] = list(self.tmp.glob("rk-polyglot-*"))
        self.assertEqual((decoy / "sentinel").read_text(), "not the run's")
        self.assertEqual(list((self.tmp / "moved-away").iterdir()), [], "the pinned original is emptied via its fd")

    def test_r4_p1_11_invalid_utf8_driver_result_is_rejected_and_removed(self) -> None:
        p = self.tmp / "result-python.json"
        p.write_bytes(b'{"schema": "x", "runtime": "CPython ' + bytes([0xFF]) + b' 3", "steps": []}')
        with self.assertRaises(ValueError):
            rp.redact_json_file_in_place(p, [])
        self.assertFalse(p.exists(), "a result that is not valid UTF-8 must be removed, never rewritten")


def find_pinned_python() -> tuple[str | None, str]:
    """An interpreter with kubernetes==<pin>: RK_POLYGLOT_PYTHON, the orchestrator's cached venv, or this one."""
    req = (HERE / "drivers/python/requirements.txt").read_bytes()
    cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "rustkube" / "client-libs-polyglot"
    candidates = [os.environ.get("RK_POLYGLOT_PYTHON"), str(cache / f"python-{hashlib.sha256(req).hexdigest()[:16]}" / "bin" / "python"),
                  sys.executable]
    seen = []
    for c in filter(None, candidates):
        if not Path(c).is_file():
            continue
        p = subprocess.run([c, "-I", "-c", "import kubernetes; print(kubernetes.__version__)"], capture_output=True, text=True)
        seen.append(f"{c}: {p.stdout.strip() or 'no kubernetes'}")
        if p.returncode == 0 and p.stdout.strip() == PINS["python"]:
            return c, ""
    return None, f"no interpreter with kubernetes=={PINS['python']} ({'; '.join(seen) or 'none found'}); run run_polyglot.py once or set RK_POLYGLOT_PYTHON"


class TestAstraR5Blockers(OrchestratorHarness):
    """Regressions for the in-scope Astra R5 P1 blockers: the driver-reported namespace UID binds its slot."""

    def admin(self) -> rp.KubeHTTP:
        return rp.KubeHTTP(rp.resolve_auth(rp.load_kubeconfig(self.server.kubeconfig), self.tmp), self.tmp)

    def ns_uid(self, name: str) -> str | None:
        with self.server.state.lock:
            obj = self.server.state.objects.get(("namespaces", "", name))
        return (obj or {}).get("metadata", {}).get("uid")

    def deletes_of(self, name: str) -> list[dict]:
        with self.server.state.lock:
            return [dict(r) for r in self.server.state.requests
                    if r["method"] == "DELETE" and r["path"] == f"/api/v1/namespaces/{name}"]

    def gets_of(self, name: str) -> int:
        with self.server.state.lock:
            return sum(1 for r in self.server.state.requests if r["method"] == "GET" and r["path"] == f"/api/v1/namespaces/{name}")

    def added_uids(self, name: str) -> list[str]:
        with self.server.state.lock:
            return [o["metadata"]["uid"] for (_, plural, _, typ, o) in self.server.state.events
                    if plural == "namespaces" and typ == "ADDED" and o["metadata"].get("name") == name]

    # -- R5 P1-1: a replacement recreated under the same name (same labels + nonce) is never adopted or deleted ----

    def test_r5_p1_1_replacement_with_original_labels_and_nonce_is_never_deleted(self) -> None:
        code, rep = self.run_orch(langs={"python": "recreate_after_delete"})
        ns = rp.lang_namespace("python", rep["run_id"])
        original, replacement = self.added_uids(ns)
        self.assertNotEqual(original, replacement)
        self.assertIn("ownership_note", rep["languages"]["python"])  # live UID differs: not promoted to created
        self.assertNotIn(ns, rep["namespace_ownership"]["created"])
        self.assertIn(ns, rep["namespace_ownership"]["driver_reported"])
        # The replacement survives; the only DELETE ever sent for this name is the driver's own, for the original UID.
        self.assertEqual(self.ns_uid(ns), replacement)
        self.assertEqual([d.get("delete_preconditions_uid") for d in self.deletes_of(ns)], [original])
        self.assertIn(ns, rep["cleanup"]["already_gone"])
        self.assertNotIn(ns, rep["cleanup"]["deleted"])
        # It carries this run's label without being provably ours: reported (never deleted) and cleanup fails.
        self.assertIn(ns, rep["cleanup"]["unadopted"])
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        self.assertNotIn(f"{rp.NS_PREFIX}rbac-{rep['run_id']}", self.server.namespaces())

        # Unit level: the reported UID constrains every delete for that name.
        run_id, nonce = "0r5c0001", "n0nce-r5"
        kube = self.admin()
        name = rp.lang_namespace("js", run_id)
        labels = {rp.RUN_LABEL: run_id, rp.NONCE_LABEL: nonce}
        st, body = kube.request("POST", "/api/v1/namespaces", {"metadata": {"name": name, "labels": labels}})
        self.assertEqual(st, 201)
        repl_uid = body["metadata"]["uid"]
        out = rp.cleanup_namespaces(kube, run_id, {}, delete_timeout=1, uncertain={name: nonce}, reported={name: "gone-uid-1"})
        self.assertEqual(self.ns_uid(name), repl_uid)
        self.assertEqual(self.deletes_of(name), [])
        self.assertIn(name, out["already_gone"])
        # A created UID that disagrees with the driver-reported one: neither is deleted, cleanup fails.
        out = rp.cleanup_namespaces(kube, run_id, {name: repl_uid}, delete_timeout=1, reported={name: "gone-uid-1"})
        self.assertFalse(out["ok"])
        self.assertIn(name, out["refused"])
        self.assertEqual(self.deletes_of(name), [])
        # The reported UID itself, live with this run's nonce + run label: deleted with preconditions.uid == that UID.
        out = rp.cleanup_namespaces(kube, run_id, {}, delete_timeout=2, uncertain={name: nonce}, reported={name: repl_uid})
        self.assertEqual(out["deleted"], [name])
        self.assertTrue(out["ok"], out)
        self.assertEqual([d.get("delete_preconditions_uid") for d in self.deletes_of(name)], [repl_uid])

    # -- R5 P1-2: the original UID, terminating after a 202 with its nonce label stripped, is awaited or FAILs ------

    def strip_nonce_on_delete(self, polls_before_gone: int | None) -> None:
        st = self.server.state
        st.delete_status_code = 202
        prefix = f"{rp.NS_PREFIX}python-"

        def hook(name: str, obj: dict) -> None:
            if name.startswith(prefix):
                obj["metadata"].setdefault("labels", {}).pop(rp.NONCE_LABEL, None)
                if polls_before_gone is None:
                    st.stuck_namespaces.add(name)
                else:
                    st.delete_polls_before_gone[name] = polls_before_gone
        st.namespace_delete_hook = hook

    def test_r5_p1_2_terminating_original_uid_with_stripped_nonce_is_awaited_until_gone(self) -> None:
        # GETs: ownership check, cleanup check, then two polls -- the 4th answers 404.
        self.strip_nonce_on_delete(4)
        code, rep = self.run_orch(langs={"python": "good"})
        ns = rp.lang_namespace("python", rep["run_id"])
        self.assertIn("ownership_note", rep["languages"]["python"])  # nonce already stripped: not promoted
        self.assertIn(ns, rep["namespace_ownership"]["driver_reported"])
        self.assertIn(ns, rep["cleanup"]["already_gone"])
        self.assertNotIn(ns, rep["cleanup"]["refused"])
        self.assertEqual(len(self.deletes_of(ns)), 1, "cleanup must never DELETE an unproven namespace, only wait")
        self.assertGreaterEqual(self.gets_of(ns), 4)
        self.assertEqual(self.leftover_namespaces(), [])
        self.assertEqual((code, rep["verdict"]), (0, "PASS"), rep["verdict_reasons"])

    def test_r5_p1_2_original_uid_still_present_with_stripped_nonce_fails_cleanup(self) -> None:
        self.strip_nonce_on_delete(None)
        code, rep = self.run_orch("--cleanup-timeout", "1", langs={"python": "good"})
        ns = rp.lang_namespace("python", rep["run_id"])
        (original,) = self.added_uids(ns)
        self.assertEqual(self.ns_uid(ns), original)  # still terminating, never deleted by cleanup
        self.assertEqual(len(self.deletes_of(ns)), 1)
        self.assertFalse(rep["cleanup"]["ok"])
        self.assertIn(ns, rep["cleanup"]["refused"])
        self.assertNotIn(ns, rep["cleanup"]["already_gone"])
        self.assertTrue(any(f"uid={original}" in e and "still present" in e for e in rep["cleanup"]["errors"]),
                        rep["cleanup"]["errors"])
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))


class TestAstraR6Blockers(OrchestratorHarness):
    """Regression for the in-scope Astra R6 P1 blocker: a SIGTERM landing between reading a creation UID and
    recording it in the ledger must never let cleanup adopt (and DELETE) a same-name, same-label replacement."""

    ns_uid = TestAstraR5Blockers.ns_uid
    deletes_of = TestAstraR5Blockers.deletes_of
    added_uids = TestAstraR5Blockers.added_uids

    def assert_replacement_untouched(self, code: int, rep: dict, ns: str, original: str, replacement: str) -> None:
        self.assertNotEqual(original, replacement)
        self.assertEqual((code, rep["verdict"]), (128 + signal.SIGTERM, "FAIL"))
        self.assertEqual(rep["interrupted"], {"signal": int(signal.SIGTERM), "during": "run"})
        self.assertEqual(self.ns_uid(ns), replacement, "the same-name, same-label replacement must survive cleanup")
        self.assertNotIn(replacement, [d.get("delete_preconditions_uid") for d in self.deletes_of(ns)])
        self.assertNotIn(ns, rep["cleanup"]["deleted"])
        self.assertIn(ns, rep["cleanup"]["already_gone"])

    def test_r6_p1_sigterm_right_after_driver_result_read_still_records_original_uid(self) -> None:
        real = rp.sanitize_driver_artifacts
        fired: list[str] = []

        def spy(*a, **kw):
            res = real(*a, **kw)
            result = res[0]
            uid = rp._owned_ns_uid_from_result(result, result.get("namespace")) if isinstance(result, dict) else None
            if not fired and uid:
                fired.append(uid)
                os.kill(os.getpid(), signal.SIGTERM)  # after the valid creation UID is read, before any ledger write
            return res

        real_recover = rp.recover_driver_result
        before_teardown: list[dict] = []

        def recover_spy(run_dir, lang, namespace, ledger, *a, **kw):
            before_teardown.append(dict(ledger.reported))  # what run_language itself bound, before teardown recovery
            return real_recover(run_dir, lang, namespace, ledger, *a, **kw)

        with mock.patch.object(rp, "sanitize_driver_artifacts", side_effect=spy), \
                mock.patch.object(rp, "recover_driver_result", side_effect=recover_spy):
            code, rep = self.run_orch(langs={"python": "recreate_after_delete"})
        ns = rp.lang_namespace("python", rep["run_id"])
        original, replacement = self.added_uids(ns)
        self.assertEqual(fired, [original])
        # run_language binds the UID in its own deferred section -- not merely via the R7 teardown recovery.
        self.assertEqual(before_teardown, [{ns: original}])
        self.assertIn(ns, rep["namespace_ownership"]["driver_reported"], "the original UID must be in the ledger")
        # The only DELETE ever sent for this name is the driver's own, for the original UID.
        self.assertEqual([d.get("delete_preconditions_uid") for d in self.deletes_of(ns)], [original])
        self.assert_replacement_untouched(code, rep, ns, original, replacement)

    def test_r6_p1_sigterm_right_after_preflight_201_still_records_original_uid(self) -> None:
        real = rp.KubeHTTP.request
        fired: list[str] = []

        def spy(kube, method, path, body=None, *a, **kw):
            st, resp = real(kube, method, path, body, *a, **kw)
            name = (body or {}).get("metadata", {}).get("name", "") if isinstance(body, dict) else ""
            if (not fired and method == "POST" and path == "/api/v1/namespaces" and st == 201
                    and name.startswith(rp.NS_PREFIX + "rbac-")):
                fired.append(resp["metadata"]["uid"])
                # The 201'd namespace is replaced under the same name with the SAME labels (run label + nonce) ...
                real(kube, "DELETE", f"/api/v1/namespaces/{name}", rp._delete_options_for_uid(fired[0]))
                real(kube, "POST", path, {"metadata": {"name": name, "labels": dict(body["metadata"]["labels"])}})
                os.kill(os.getpid(), signal.SIGTERM)  # ... and SIGTERM lands before the ledger write could run
            return st, resp

        with mock.patch.object(rp.KubeHTTP, "request", autospec=True, side_effect=spy):
            code, rep = self.run_orch(langs={"python": "good"})
        ns = f"{rp.NS_PREFIX}rbac-{rep['run_id']}"
        original, replacement = self.added_uids(ns)
        self.assertEqual(fired, [original])
        self.assertIn(ns, rep["namespace_ownership"]["created"], "the 201 UID must be in the ledger")
        self.assertEqual([d.get("delete_preconditions_uid") for d in self.deletes_of(ns)], [original])
        self.assert_replacement_untouched(code, rep, ns, original, replacement)


class TestAstraR7Blockers(OrchestratorHarness):
    """Regression for the in-scope Astra R7 P1 blocker: a SIGTERM landing at ENTRY to the signal-deferred section
    that reads a finished driver's result (so run_language never reads it) must not lose the creation UID --
    teardown recovers it from the result file and binds it before namespace cleanup."""

    ns_uid = TestAstraR5Blockers.ns_uid
    deletes_of = TestAstraR5Blockers.deletes_of
    added_uids = TestAstraR5Blockers.added_uids
    assert_replacement_untouched = TestAstraR6Blockers.assert_replacement_untouched

    def test_r7_p1_sigterm_at_deferred_section_entry_teardown_recovers_original_uid(self) -> None:
        real_deferred = rp._signals_deferred
        real_cleanup = rp.cleanup_namespaces
        fired: list[str] = []
        seen_reported: list[dict] = []

        def deferred_spy():
            caller = sys._getframe(1).f_code.co_name
            if not fired and caller == "run_language":
                fired.append(caller)
                # The driver has written its result and exited; the real SIGTERM is handled right here, BEFORE the
                # deferred section (and so before run_language reads the result or touches the ledger).
                os.kill(os.getpid(), signal.SIGTERM)
            return real_deferred()

        def cleanup_spy(*a, **kw):
            seen_reported.append(dict(kw.get("reported") or {}))
            return real_cleanup(*a, **kw)

        with mock.patch.object(rp, "_signals_deferred", new=deferred_spy), \
                mock.patch.object(rp, "cleanup_namespaces", side_effect=cleanup_spy):
            code, rep = self.run_orch(langs={"python": "recreate_after_delete"})
        ns = rp.lang_namespace("python", rep["run_id"])
        original, replacement = self.added_uids(ns)
        self.assertEqual(fired, ["run_language"])
        self.assertNotIn("python", rep["languages"], "run_language must have been interrupted before its result")
        # Teardown recovered the validated creation UID from the result file and bound it BEFORE cleanup ran.
        self.assertEqual(seen_reported, [{ns: original}])
        self.assertIn(ns, rep["namespace_ownership"]["driver_reported"])
        # The only DELETE ever sent for this name is the driver's own, for the original UID.
        self.assertEqual([d.get("delete_preconditions_uid") for d in self.deletes_of(ns)], [original])
        self.assert_replacement_untouched(code, rep, ns, original, replacement)

    def test_r8_p1_sigterm_recovery_keeps_uid_and_error_when_rewrite_hits_enospc(self) -> None:
        import errno as _errno

        real_deferred = rp._signals_deferred
        real_cleanup = rp.cleanup_namespaces
        real_write_private = rp.write_private
        fired: list[str] = []
        seen_reported: list[dict] = []
        enospc_hit: list[str] = []

        def deferred_spy():
            caller = sys._getframe(1).f_code.co_name
            if not fired and caller == "run_language":
                fired.append(caller)
                os.kill(os.getpid(), signal.SIGTERM)
            return real_deferred()

        def write_spy(path: Path, text: str, *a, **kw):
            if path.name == "result-python.json":
                enospc_hit.append(path.name)
                raise OSError(_errno.ENOSPC, "No space left on device")
            return real_write_private(path, text, *a, **kw)

        def cleanup_spy(*a, **kw):
            seen_reported.append(dict(kw.get("reported") or {}))
            return real_cleanup(*a, **kw)

        with mock.patch.object(rp, "_signals_deferred", new=deferred_spy), \
                mock.patch.object(rp, "write_private", side_effect=write_spy), \
                mock.patch.object(rp, "cleanup_namespaces", side_effect=cleanup_spy):
            code, rep = self.run_orch(langs={"python": "recreate_after_delete"})
        ns = rp.lang_namespace("python", rep["run_id"])
        original, replacement = self.added_uids(ns)
        self.assertEqual(fired, ["run_language"])
        self.assertEqual(enospc_hit, ["result-python.json"])
        # Even though rewriting the redacted result failed with ENOSPC, the validated creation UID was bound BEFORE
        # the rewrite, the sanitization error is preserved in the report, and the replacement namespace survives.
        self.assertEqual(seen_reported, [{ns: original}])
        self.assertIn(ns, rep["namespace_ownership"]["driver_reported"])
        self.assertTrue(
            any("No space left on device" in e and "driver result python sanitized at teardown" in e
                for e in rep["errors"]),
            rep["errors"],
        )
        self.assertEqual([d.get("delete_preconditions_uid") for d in self.deletes_of(ns)], [original])
        self.assert_replacement_untouched(code, rep, ns, original, replacement)

    def test_r9_p1_sigterm_inside_enospc_write_preserves_uid_and_sanitization_error(self) -> None:
        import errno as _errno

        real_cleanup = rp.cleanup_namespaces
        real_write_private = rp.write_private
        seen_reported: list[dict] = []
        fired: list[str] = []

        def write_spy(path: Path, text: str, *a, **kw):
            if not fired and path.name == "result-python.json":
                fired.append(path.name)
                os.kill(os.getpid(), signal.SIGTERM)
                raise OSError(_errno.ENOSPC, "No space left on device")
            return real_write_private(path, text, *a, **kw)

        def cleanup_spy(*a, **kw):
            seen_reported.append(dict(kw.get("reported") or {}))
            return real_cleanup(*a, **kw)

        with mock.patch.object(rp, "write_private", side_effect=write_spy), \
                mock.patch.object(rp, "cleanup_namespaces", side_effect=cleanup_spy):
            code, rep = self.run_orch(langs={"python": "recreate_after_delete"})
        ns = rp.lang_namespace("python", rep["run_id"])
        original, replacement = self.added_uids(ns)
        self.assertEqual(fired, ["result-python.json"])
        self.assertEqual(code, 128 + signal.SIGTERM)
        self.assertNotIn("python", rep["languages"], "deferred SIGTERM must unwind run_language on exit of deferred block")
        self.assertEqual(seen_reported, [{ns: original}])
        self.assertIn(ns, rep["namespace_ownership"]["driver_reported"])
        self.assertTrue(
            any("No space left on device" in e and "driver result python sanitized:" in e
                for e in rep["errors"]),
            rep["errors"],
        )
        self.assertEqual([d.get("delete_preconditions_uid") for d in self.deletes_of(ns)], [original])
        self.assert_replacement_untouched(code, rep, ns, original, replacement)

    def test_r10_p1_sigterm_and_enospc_on_log_rewrite_with_missing_result_preserves_error(self) -> None:
        import errno as _errno

        real_write_private = rp.write_private
        fired: list[str] = []

        def write_spy(path: Path, text: str, *a, **kw):
            if not fired and path.name == "python.log":
                fired.append(path.name)
                os.kill(os.getpid(), signal.SIGTERM)
                raise OSError(_errno.ENOSPC, "No space left on device")
            return real_write_private(path, text, *a, **kw)

        with mock.patch.object(rp, "write_private", side_effect=write_spy):
            code, rep = self.run_orch(langs={"python": "crash"})
        self.assertEqual(fired, ["python.log"])
        self.assertEqual(code, 128 + signal.SIGTERM)
        self.assertNotIn("python", rep["languages"], "deferred SIGTERM must unwind run_language on exit of deferred block")
        self.assertTrue(
            any("No space left on device" in e and "log redaction failed" in e and "driver result python sanitized:" in e
                for e in rep["errors"]),
            rep["errors"],
        )

    def test_r7_p1_teardown_recovery_binds_only_a_validated_creation_uid(self) -> None:
        ns = rp.lang_namespace("python", "0r7c0001")
        ev = {"namespace": ns, "uid": "u-orig", "http_status": 201, "nonce_label_verified": True}
        run_dir = self.tmp / "r7run"
        run_dir.mkdir()

        def recover(ledger: rp.NamespaceLedger, evidence: dict) -> str | None:
            result = {"namespace": ns, "steps": [{"name": "namespace_create", "status": "pass", "evidence": evidence}]}
            (run_dir / "result-python.json").write_text(json.dumps(result))
            uid, err = rp.recover_driver_result(run_dir, "python", ns, ledger, ["s3cret"])
            self.assertEqual(err, "")
            return uid

        ledger = rp.NamespaceLedger(nonce="n")
        self.assertEqual(recover(ledger, ev), "u-orig")
        self.assertEqual(ledger.reported, {ns: "u-orig"})
        recover(ledger, dict(ev, uid="u-other"))
        self.assertEqual(ledger.reported, {ns: "u-orig"}, "a recovered UID never overrides one already bound")
        for bad in (dict(ev, http_status=200), dict(ev, nonce_label_verified=False), dict(ev, namespace=ns + "x"),
                    dict(ev, uid=" ")):
            fresh = rp.NamespaceLedger(nonce="n")
            self.assertIsNone(recover(fresh, bad))
            self.assertEqual(fresh.reported, {}, bad)
        foreign = rp.NamespaceLedger(nonce="n", foreign={ns})
        self.assertIsNone(recover(foreign, ev))
        self.assertEqual(foreign.reported, {})
        # A missing result file is an error text, never an exception, and binds nothing.
        (run_dir / "result-python.json").unlink()
        fresh = rp.NamespaceLedger(nonce="n")
        uid, err = rp.recover_driver_result(run_dir, "python", ns, fresh, [])
        self.assertIsNone(uid)
        self.assertIn("FileNotFoundError", err)
        self.assertEqual(fresh.reported, {})


class TestPythonDriverContract(OrchestratorHarness):
    """The real Python driver (official client) against the mock, under the same -O level as this run."""

    def setUp(self) -> None:
        self.py, why = find_pinned_python()
        if self.py is None:
            self.skipTest(why)
        super().setUp()

    def real_cmd(self) -> str:
        opt = ["-O"] * sys.flags.optimize
        return "python=" + " ".join(shlex.quote(x) for x in [self.py, "-I", *opt, str(HERE / "drivers/python/driver.py")])

    def test_real_python_client_passes_every_step(self) -> None:
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--report-out", str(self.tmp / "report.json"), "--driver-cmd", self.real_cmd()]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        lang = rep["languages"]["python"]
        self.assertEqual((code, rep["verdict"], lang["status"]), (0, "PASS", "pass"),
                         [(s["name"], s["status"], s["detail"]) for s in lang["steps"] if s["status"] != "pass"])
        self.assertEqual(lang["client_version"], PINS["python"])
        self.assertEqual([s["name"] for s in lang["steps"]], list(rp.REQUIRED_STEPS))
        reqs = self.server.state.requests
        ctypes = {r["content_type"].split(";")[0] for r in reqs if r["method"] == "PATCH"}
        self.assertEqual(ctypes, {"application/merge-patch+json", "application/strategic-merge-patch+json", "application/apply-patch+yaml"})
        self.assertTrue(any(r["path"].endswith("/exec") for r in reqs))
        self.assertTrue(any("watch=true" in r["query"] and "resourceVersion=" in r["query"] for r in reqs))
        self.assertTrue(any(r["path"].startswith("/openapi/v3/api/v1") and "hash=" in r["query"] for r in reqs))
        self.assertTrue(any((r["user"] or "").startswith("system:serviceaccount:") and r["path"].endswith("/secrets") for r in reqs))
        self.assertEqual(self.leftover_namespaces(), [])

    def test_real_python_client_reports_rbac_hole(self) -> None:
        self.server.state.rbac_enforced = False
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--report-out", str(self.tmp / "report.json"), "--driver-cmd", self.real_cmd(), "--skip-pod-io"]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        rbac = next(s for s in rep["languages"]["python"]["steps"] if s["name"] == "rbac_forbidden")
        self.assertEqual(rbac["status"], "fail")
        self.assertIn("RBAC not enforced", rbac["detail"])

    def test_real_python_p1_2_stops_on_namespace_409_conflict(self) -> None:
        kube = rp.KubeHTTP(rp.resolve_auth(rp.load_kubeconfig(self.server.kubeconfig), self.tmp), self.tmp)
        colliding = rp.lang_namespace("python", "c0111de1")
        orig_run_language = rp.run_language
        created: list[int] = []

        def racing_run_language(*a, **kw):
            # The collision lands AFTER the orchestrator's pre-existence check (TOCTOU), so the driver itself must stop.
            st, _ = kube.request("POST", "/api/v1/namespaces", {"metadata": {"name": colliding, "labels": {"owner": "other"}}})
            created.append(st)
            return orig_run_language(*a, **kw)

        with mock.patch.object(rp.secrets, "token_hex", return_value="c0111de1"), \
                mock.patch.object(rp, "run_language", side_effect=racing_run_language):
            argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                    "--report-out", str(self.tmp / "report.json"), "--driver-cmd", self.real_cmd(), "--skip-pod-io"]
            with contextlib.redirect_stderr(io.StringIO()):
                code, rep = rp.run(argv)
        self.assertEqual(created, [201])
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        steps = {s["name"]: s for s in rep["languages"]["python"]["steps"]}
        self.assertEqual(steps["namespace_create"]["status"], "fail")
        self.assertEqual(steps["namespace_create"]["evidence"]["http_status"], 409)
        for dep in ("configmap_crud", "not_found_status", "list_pagination", "watch_resume",
                    "patch_merge", "patch_strategic", "patch_apply", "rbac_forbidden", "namespace_delete"):
            self.assertEqual(steps[dep]["status"], "fail", dep)
            self.assertIn("aborted: namespace_create", steps[dep]["detail"])
        # Colliding namespace MUST still exist and have zero mutations/deletes against it.
        self.assertIn(colliding, self.server.namespaces())
        self.assertFalse(any(r["method"] == "DELETE" and r["path"] == f"/api/v1/namespaces/{colliding}" for r in self.server.state.requests))
        self.assertFalse(any(r["path"].startswith(f"/api/v1/namespaces/{colliding}/configmaps") for r in self.server.state.requests))

    def test_real_python_p1_12_exec_requires_stdout_and_exit_zero(self) -> None:
        # Marker only on stderr -> must FAIL.
        self.server.state.exec_channel = 2
        self.server.state.exec_exit_code = 0
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work1"),
                "--report-out", str(self.tmp / "r1.json"), "--driver-cmd", self.real_cmd()]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        ex = next(s for s in rep["languages"]["python"]["steps"] if s["name"] == "pod_exec")
        self.assertEqual(ex["status"], "fail")
        self.assertIn("stdout", ex["detail"])

        # Marker on stdout, nonzero exit code -> must FAIL.
        self.server.state.exec_channel = 1
        self.server.state.exec_exit_code = 7
        argv2 = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work2"),
                 "--report-out", str(self.tmp / "r2.json"), "--driver-cmd", self.real_cmd()]
        with contextlib.redirect_stderr(io.StringIO()):
            code2, rep2 = rp.run(argv2)
        self.assertEqual((code2, rep2["verdict"]), (1, "FAIL"))
        ex2 = next(s for s in rep2["languages"]["python"]["steps"] if s["name"] == "pod_exec")
        self.assertEqual(ex2["status"], "fail")
        self.assertIn("7", ex2["detail"])

    def test_real_python_p1_13_pagination_fails_on_unterminated_continue(self) -> None:
        self.server.state.infinite_continue = True
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--report-out", str(self.tmp / "report.json"), "--driver-cmd", self.real_cmd(), "--skip-pod-io"]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        pg = next(s for s in rep["languages"]["python"]["steps"] if s["name"] == "list_pagination")
        self.assertEqual(pg["status"], "fail")
        self.assertIn("page cap", pg["detail"])

    def test_real_python_p1_14_not_found_checks_full_status_shape(self) -> None:
        # Missing apiVersion/kind/status even when reason=NotFound and code=404 -> must FAIL.
        self.server.state.malformed_404 = {"reason": "NotFound", "code": 404}
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--report-out", str(self.tmp / "report.json"), "--driver-cmd", self.real_cmd(), "--skip-pod-io"]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        nf = next(s for s in rep["languages"]["python"]["steps"] if s["name"] == "not_found_status")
        self.assertEqual(nf["status"], "fail")
        self.assertIn("404 NotFound Status", nf["detail"])

    def test_real_python_p1_15_openapi_rejects_cross_origin_url(self) -> None:
        self.server.state.openapi_v1_url = "//evil.example/steal"
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--report-out", str(self.tmp / "report.json"), "--driver-cmd", self.real_cmd(), "--skip-pod-io"]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        oa = next(s for s in rep["languages"]["python"]["steps"] if s["name"] == "openapi_v3")
        self.assertEqual(oa["status"], "fail")
        self.assertIn("serverRelativeURL", oa["detail"])

    def test_real_python_r3_p1_2_nonce_label_and_per_step_evidence_survive_a_kill(self) -> None:
        # The first request after namespace_create (configmap_crud's POST) hangs; --driver-timeout kills the driver.
        self.server.state.hang[("POST", "*/configmaps")] = 300
        argv = ["--kubeconfig", str(self.server.kubeconfig), "--langs", "python", "--work-dir", str(self.tmp / "work"),
                "--report-out", str(self.tmp / "report.json"), "--driver-cmd", self.real_cmd(), "--skip-pod-io",
                "--driver-timeout", "20"]
        with contextlib.redirect_stderr(io.StringIO()):
            code, rep = rp.run(argv)
        self.assertEqual((code, rep["verdict"]), (1, "FAIL"))
        lang = rep["languages"]["python"]
        self.assertEqual(lang["rc"], 124)
        ns = rp.lang_namespace("python", rep["run_id"])
        nc = [s for s in lang["steps"] if s["name"] == "namespace_create"]
        self.assertEqual([s["status"] for s in nc], ["pass"], "per-step result must survive the kill")
        self.assertIn(ns, rep["namespace_ownership"]["created"])
        self.assertIn(ns, rep["cleanup"]["deleted"])
        self.assertEqual(self.leftover_namespaces(), [])
        with self.server.state.lock:
            labels = {o["metadata"]["name"]: dict(o["metadata"].get("labels") or {})
                      for (_, plural, _, typ, o) in self.server.state.events if plural == "namespaces" and typ == "ADDED"}
        nonce = labels[f"{rp.NS_PREFIX}rbac-{rep['run_id']}"][rp.NONCE_LABEL]
        self.assertRegex(nonce, r"^[0-9a-f]{32}$")
        self.assertEqual(labels[ns].get(rp.NONCE_LABEL), nonce)

    def test_real_python_r3_p1_2_refuses_namespace_without_nonce(self) -> None:
        out = self.tmp / "res.json"
        ns = rp.lang_namespace("python", "0n0nce00")
        env = {k: v for k, v in os.environ.items() if k != rp.NONCE_ENV}
        env["TMPDIR"] = str(self.tmp)
        subprocess.run([self.py, "-I", str(HERE / "drivers/python/driver.py"), "--kubeconfig", str(self.server.kubeconfig),
                        "--namespace", ns, "--run-id", "0n0nce00", "--result-out", str(out), "--pod-image", "x",
                        "--skip-pod-io"], env=env, capture_output=True, timeout=180, check=False)
        nc = step(json.loads(out.read_text()), "namespace_create")
        self.assertEqual(nc["status"], "fail")
        self.assertIn(rp.NONCE_ENV, nc["detail"])
        self.assertNotIn(ns, self.server.namespaces())


if __name__ == "__main__":
    unittest.main()
