#!/usr/bin/env python3
"""Mutation check for tools/client-libs-polyglot: each key guard, reverted in a
throwaway copy of this directory, must make test_unit.py fail; the unmutated
copy must pass. Exit 0 only when every mutation is killed.

    python3 tools/client-libs-polyglot/mutation_check.py [-O|-OO] [--only NAME]
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

# (name, file, original text, mutated text)
MUTATIONS: list[tuple[str, str, str, str]] = [
    ("identity-check-accepts-anything", "run_polyglot.py",
     '    if isinstance(version, dict) and all(version.get(k) == v for k, v in RUSTKUBE_IDENTITY.items()):\n        return "rustkube"\n    return "other"',
     '    return "rustkube"'),
    ("refusal-branch-removed", "run_polyglot.py",
     'if kind != "rustkube" and not args.allow_control:', "if False:"),
    ("subset-of-languages-counts", "run_polyglot.py",
     "    if missing:\n        blockers.append(", "    if False:\n        blockers.append("),
    ("skipped-language-not-incomplete", "run_polyglot.py",
     'in ("pending", "skipped") for lang in requested) or report.get("pending_ledger")', 'in ("pending",) for lang in requested)'),
    ("missing-toolchain-reported-as-pass", "run_polyglot.py",
     'out.update(status="skipped", reasons=[why], steps=[])', 'out.update(status="pass", reasons=[], steps=[])'),
    ("rbac-evidence-not-enforced", "run_polyglot.py",
     '    if (ev.get("status") == 403 and ev.get("reason") == "Forbidden"\n'
     '            and ev.get("authenticated") is True\n'
     '            and ev.get("username") == want_user\n'
     '            and ev.get("username") != "system:anonymous"\n'
     '            and ev.get("message_names_user") is True):',
     '    if True:'),
    ("rbac-preflight-not-enforced", "run_polyglot.py",
     'elif st_s != 403 or reason != "Forbidden":', "elif False:"),
    ("client-version-pin-not-checked", "run_polyglot.py",
     'if result.get("client_version") != c.expected_client_version:', "if False:"),
    ("required-steps-not-checked", "run_polyglot.py",
     "        if name not in seen:\n            problems.append", "        if False:\n            problems.append"),
    ("rc-zero-with-failed-steps-accepted", "run_polyglot.py",
     "    elif rc == 0 and failed:", "    elif False:"),
    ("cleanup-deletes-foreign-namespaces", "run_polyglot.py",
     'return isinstance(name, str) and name.startswith(NS_PREFIX) and name.endswith("-" + run_id) and len(name) <= 63',
     "return isinstance(name, str)"),
    ("minted-token-not-redacted", "run_polyglot.py",
     '            text = text.replace(s, "<redacted>")', "            pass"),
    ("python-driver-hides-rbac-hole", "drivers/python/driver.py",
     '        raise StepFailed("RBAC not enforced: restricted identity listed secrets")',
     '        return {"status": 403, "reason": "Forbidden", "authenticated": True, "username": expected_rbac_user, "message_names_user": True}'),
    ("python-driver-wrong-patch-type", "drivers/python/driver.py",
     '{"labels": {"smp": "yes"}}},\n                                             _content_type=STRATEGIC)',
     '{"labels": {"smp": "yes"}}},\n                                             _content_type=MERGE)'),
    # Astra R1 P1-1 through P1-16 mutation kills
    ("p1-1-passes-raw-caller-kubeconfig", "run_polyglot.py",
     "                    lang_rep = run_language(lang, args, versions, overrides, run_id, identity, driver_kubeconfig,",
     "                    lang_rep = run_language(lang, args, versions, overrides, run_id, identity, kubeconfig,"),
    ("p1-2-cleanup-drops-preconditions-uid", "run_polyglot.py",
     '        d_st, _ = kube.request("DELETE", path, _delete_options_for_uid(expected_uid))',
     '        d_st, _ = kube.request("DELETE", path)'),
    ("p1-2-driver-continues-after-409", "drivers/python/driver.py",
     '        if not ns_state["created"] or not ns_state["uid"]:',
     "        if False:"),
    ("p1-3-cleanup-trusts-202-without-polling", "run_polyglot.py",
     "        gone_now = False\n        while True:",
     "        gone_now = True\n        while False:"),
    ("p1-4-sigterm-handler-removed", "run_polyglot.py",
     "        signal.signal(signal.SIGTERM, _on_signal)",
     "        pass"),
    ("p1-5-boot-skips-endpoint-port-check", "run_polyglot.py",
     '                        if u.scheme != "https" or u.hostname != "127.0.0.1" or u.port != self.port:',
     "                        if False:"),
    ("p1-6-chmods-caller-work-dir", "run_polyglot.py",
     "            os.fchmod(fd, 0o700)\n",
     "            os.fchmod(fd, 0o700)\n            os.chmod(parent_display, 0o700)\n"),
    ("p1-7-write-private-follows-symlink", "run_polyglot.py",
     "    if stat.S_ISLNK(st.st_mode):\n        raise HarnessError",
     "    if False:\n        raise HarnessError"),
    ("p1-8-driver-artifacts-not-redacted", "run_polyglot.py",
     '    text = redact(path.read_text(encoding="utf-8", errors="replace"), secrets_list)',
     '    text = path.read_text(encoding="utf-8", errors="replace")'),
    ("p1-9-allow-control-counts-for-gate", "run_polyglot.py",
     '    if report.get("allow_control"):\n        blockers.append(',
     "    if False:\n        blockers.append("),
    ("p1-10-relocated-unknown-binary-counts", "run_polyglot.py",
     '    elif tgt.get("mode") == "boot" and sb.get("release_provenance") is not True:',
     "    elif False:"),
    ("p1-11-preflight-accepts-anonymous-403", "run_polyglot.py",
     '    if st_ssr not in (200, 201) or actual_user != expected_user or actual_user == "system:anonymous":',
     "    if False:"),
    ("p1-12-pod-exec-accepts-nonzero-exit", "drivers/python/driver.py",
     '        check(type(exit_code) is int and exit_code == 0,',
     "        check(True,"),
    ("p1-13-pagination-ignores-continue-cap", "drivers/python/driver.py",
     '        check(not token, f"pagination hit page cap ({MAX_LIST_PAGES}) with non-empty continue token")',
     "        pass"),
    ("p1-14-not-found-ignores-status-shape", "drivers/python/driver.py",
     '                and api_ver == "v1"\n                and kind == "Status"\n                and st_field == "Failure"',
     "                and True"),
    ("p1-15-openapi-allows-cross-origin", "drivers/python/driver.py",
     '    check(rel.startswith("/") and not rel.startswith("//"), f"serverRelativeURL must start with single \'/\': {rel!r}")',
     "    pass"),
    ("p1-16-java-reads-compile-time-resource", "drivers/java/src/main/java/dev/rustkube/polyglot/Driver.java",
     '        "META-INF/maven/io.kubernetes/client-java/pom.properties",',
     '        "/polyglot.properties",'),
    # Astra R2 P1-1 through P1-6 mutation kills
    ("r2-p1-1-cleanup-adopts-labelled-namespaces", "run_polyglot.py",
     '            if name not in out["unadopted"]:\n                out["unadopted"].append(name)',
     '            targets[name] = meta.get("uid")\n            if False:\n                out["unadopted"].append(name)'),
    ("r2-p1-1-driver-claim-adopts-409-namespace", "run_polyglot.py",
     "        if name in self.foreign or not isinstance(uid, str) or not uid:",
     "        if not isinstance(uid, str) or not uid:"),
    ("r2-p1-2-teardown-stops-when-leader-exits", "run_polyglot.py",
     "        if not state:\n            break\n        try:\n            os.killpg(pgid, sig)",
     "        if _leader_exited(proc):\n            break\n        try:\n            os.killpg(pgid, sig)"),
    ("r2-p1-3-teardown-signal-dropped", "run_polyglot.py",
     "        cur = interruption()\n",
     "        cur = interrupted_signal\n"),
    ("r2-p1-4-driver-tmp-not-pinned", "run_polyglot.py",
     "    env.update(_tmp_env(tmp_dir))",
     "    pass"),
    ("r2-p1-5-redacts-serialized-json", "run_polyglot.py",
     "    payload = dumps_redacted_json(obj, secrets_list)\n    parsed = json.loads(payload)",
     "    payload = redact(json.dumps(obj, indent=2, sort_keys=True), secrets_list)\n    parsed = json.loads(payload)"),
    ("r2-p1-6-summarizer-trusts-step-name", "run_polyglot.py",
     '    return name if isinstance(name, str) and name else f"<malformed step #{idx}: name={name!r}>"[:200]',
     "    return name"),
    ("r2-p1-6-unexpected-error-skips-finish", "run_polyglot.py",
     "        except Exception as e:  # any harness bug: still clean the cluster and publish a FAIL report",
     "        except ZeroDivisionError as e:  # any harness bug: still clean the cluster and publish a FAIL report"),
    # Astra R3 P1-1 through P1-10 mutation kills
    ("r3-p1-1-preflight-200-promotes-created", "run_polyglot.py",
     "        elif st == 201 and isinstance(ns_uid, str) and ns_uid:\n            ledger.record_created(ns, ns_uid)",
     "        elif st in (200, 201) and isinstance(_dig(body, \"metadata\", \"uid\"), str):\n"
     "            ledger.record_created(ns, _dig(body, \"metadata\", \"uid\"))"),
    ("r3-p1-2-lang-ns-not-registered-before-driver", "run_polyglot.py",
     "                        ledger.uncertain[lang_ns] = ledger.nonce\n",
     "                        pass\n"),
    ("r3-p1-2-nonce-not-passed-to-drivers", "run_polyglot.py",
     "    if nonce:\n        env[NONCE_ENV] = nonce",
     "    if False:\n        env[NONCE_ENV] = nonce"),
    ("r3-p1-2-python-driver-omits-nonce-label", "drivers/python/driver.py",
     "                                                                               NONCE_LABEL: ns_nonce})))",
     "                                                                               })))"),
    ("r3-p1-2-python-driver-creates-without-nonce", "drivers/python/driver.py",
     "        check(bool(ns_nonce),",
     "        check(True,"),
    ("r3-p1-2-python-driver-result-only-at-end", "drivers/python/driver.py",
     "        write(a.result_out, result)  # evidence",
     "        pass  # evidence"),
    ("r3-p1-2-js-driver-omits-nonce-label", "drivers/js/driver.mjs",
     "LANG, [NONCE_LABEL]: nonce })", "LANG })"),
    ("r3-p1-2-java-driver-omits-nonce-label", "drivers/java/src/main/java/dev/rustkube/polyglot/Driver.java",
     'LANG, NONCE_LABEL, nonce)', "LANG)"),
    ("r3-p1-2-csharp-driver-omits-nonce-label", "drivers/csharp/Program.cs",
     "Lang, NonceLabel, nonce!)", "Lang)"),
    ("r3-p1-3-teardown-reaps-leader-early", "run_polyglot.py",
     "        while True:\n            state = alive()\n            if state is None:",
     "        while True:\n            proc.poll()\n            state = alive()\n            if state is None:"),
    ("r3-p1-3-stop-not-idempotent", "run_polyglot.py",
     "    done = getattr(proc, _TEARDOWN_DONE, None)\n    if done is not None:\n        return done\n",
     "    done = None\n"),
    ("r3-p1-3-boot-startup-reaps-leader", "run_polyglot.py",
     "                if _leader_exited(self.proc):  # never reap here",
     "                if self.proc.poll() is not None:  # never reap here"),
    ("r3-p1-4-lingering-descendants-ignored", "run_polyglot.py",
     "            lingering = _leader_unreaped(proc) and _process_group_alive(proc.pid)",
     "            lingering = False"),
    ("r3-p1-4-finished-driver-group-not-drained", "run_polyglot.py",
     '            rc, gone = drain(2.0, "after leader exit")',
     "            rc, gone = proc.wait(), True"),
    ("r3-p1-4-timeout-discards-teardown-failure", "run_polyglot.py",
     '                    drain(0.5, "timeout")',
     "                    stop_process_group(proc, grace=0.5)"),
    ("r3-p1-5-run-dir-not-pinned", "run_polyglot.py",
     "    run_dir, secrets_dir = run_pin.base, sec_pin.base",
     "    run_dir, secrets_dir = run_pin.path, sec_pin.path"),
    ("r3-p1-5-run-dir-swap-undetected", "run_polyglot.py",
     "        if st is None or not run_pin.is_at(st):",
     "        if False:"),
    ("r3-p1-5-removal-follows-swapped-entry", "run_polyglot.py",
     "    if not child.is_at(st):",
     "    if False:"),
    ("r3-p1-5-removal-unproven-nlink", "run_polyglot.py",
     "    if nlink != 0:",
     "    if False:"),
    ("r3-p1-5-removal-crosses-mounts", "run_polyglot.py",
     "            if mnt_id is not None and fd_mount_id(cfd) != mnt_id:",
     "            if False:"),
    ("r3-p1-5-pass-without-removal-proof", "run_polyglot.py",
     '    if creds.get("removed") is not True:',
     "    if False:"),
    ("r3-p1-5-credentials-removed-after-publication", "run_polyglot.py",
     '        remove_pinned_dir(run_pin, sec_pin)\n        report["secrets_dir_removal"] = {"removed": True}',
     '        report["secrets_dir_removal"] = {"removed": True}'),
    ("r3-p1-6-commit-skips-latch-recheck", "run_polyglot.py",
     "        if not self.still_valid():\n            raise _VerdictStale()",
     "        if False:\n            raise _VerdictStale()"),
    ("r3-p1-7-dir-fsync-error-suppressed", "run_polyglot.py",
     "            except OSError as e:\n                raise PublishError(",
     "            except OSError as e:\n                return path\n                raise PublishError("),
    ("r3-p1-7-failed-commit-keeps-pass", "run_polyglot.py",
     '            write_private(report_out, json.dumps(stub, indent=2, sort_keys=True) + "\\n", on_replaced=stub_ids.append)',
     "            pass"),
    ("r3-p1-8-credential-keys-not-redacted", "run_polyglot.py",
     '("<redacted>" if sensitive_key(k) and v is not None else redact_obj(v, secrets_list))',
     "(redact_obj(v, secrets_list))"),
    ("r3-p1-8-credential-key-words-ignored", "run_polyglot.py",
     "    if any(w in SENSITIVE_KEY_WORDS for w in",
     "    if False and any(w in SENSITIVE_KEY_WORDS for w in"),
    ("r3-p1-9-rejected-result-left-on-disk", "run_polyglot.py",
     "        _unlink_rejected(path)\n        if isinstance(e, Exception)",
     "        pass\n        if isinstance(e, Exception)"),
    ("r3-p1-10-malformed-metadata-crashes-cleanup", "run_polyglot.py",
     "    return meta if isinstance(meta, dict) else None",
     "    return meta"),
    ("r3-p1-10-finish-catches-only-transport-errors", "run_polyglot.py",
     "    except Exception as e:  # transport errors, malformed API responses and harness bugs alike fail cleanup",
     "    except (OSError, ssl.SSLError, http.client.HTTPException) as e:  # transport errors, malformed API responses and harness bugs alike fail cleanup"),
    # Astra R4 in-scope P1-3/P1-4 mutation kills (+ the small R4 fixes kept with them)
    ("r4-p1-3-serviceaccount-exception-aborts-cleanup", "run_polyglot.py",
     '        isolated(f"cleanup serviceaccount {sa_ns}/{sa_name}", lambda a=sa_ns, b=sa_name, c=sa_uid: clean_sa(a, b, c))',
     "        clean_sa(sa_ns, sa_name, sa_uid)"),
    ("r4-p1-3-namespace-exception-aborts-cleanup", "run_polyglot.py",
     '        isolated(f"cleanup namespace {ns}", lambda a=ns, b=targets[ns]: clean_target(a, b))',
     "        clean_target(ns, targets[ns])"),
    ("r4-p1-4-server-data-outside-secrets-dir", "run_polyglot.py",
     "                                          display_run_dir=run_pin.path, secrets_dir=secrets_dir,\n"
     "                                          display_secrets_dir=sec_pin.path)",
     "                                          display_run_dir=run_pin.path)"),
    ("r4-p1-2-missing-uid-counts-as-gone", "run_polyglot.py",
     '    cur = meta.get("uid")\n    if not _valid_uid(cur):\n        return None\n    return cur != expected_uid',
     '    cur = meta.get("uid")\n    return cur != expected_uid'),
    ("r4-p1-2-present-owned-uid-refused-silently", "run_polyglot.py",
     '            refuse(ns)\n            out["errors"].append(f"namespace {ns} (uid={expected_uid}) created by this run',
     '            refuse(ns)\n            [].append(f"namespace {ns} (uid={expected_uid}) created by this run'),
    ("r4-p1-10-acronym-boundary-ignored", "run_polyglot.py",
     '    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\\1 \\2", key)\n',
     "    s = key\n"),
    ("r4-p1-11-replacement-decoding", "run_polyglot.py",
     '        raw = path.read_bytes().decode("utf-8", errors="strict")',
     '        raw = path.read_bytes().decode("utf-8", errors="replace")'),
    ("r4-p1-12-work-dir-removed-by-pathname", "run_polyglot.py",
     "            remove_pinned_dir(work_parent_pin, work_pin)\n",
     "            shutil.rmtree(work, ignore_errors=True)\n"),
    # Astra R5 in-scope P1-1/P1-2 mutation kills: the driver-reported namespace UID binds its slot at cleanup
    ("r5-p1-1-unverified-driver-uid-discarded", "run_polyglot.py",
     "    ledger.reported.setdefault(namespace, uid)\n",
     "    pass\n"),
    ("r5-p1-1-reported-uid-not-passed-to-cleanup", "run_polyglot.py",
     "                uncertain=ledger.uncertain, foreign=ledger.foreign, reported=ledger.reported,",
     "                uncertain=ledger.uncertain, foreign=ledger.foreign,"),
    ("r5-p1-1-reported-slot-adopts-replacement-by-nonce", "run_polyglot.py",
     "        if ns in reported:\n            isolated(",
     "        if False:\n            isolated("),
    ("r5-p1-1-created-uid-overrides-reported-uid", "run_polyglot.py",
     "        elif ns in reported and reported[ns] != uid:",
     "        elif False:"),
    # Astra R6 P1: the driver-reported UID is recorded inside the signal-deferred section that reads the result
    ("r6-p1-reported-uid-recorded-after-signals-undeferred", "run_polyglot.py",
     '        with _signals_deferred():\n'
     '            result, result_error = sanitize_driver_artifacts(run_dir, lang, log, secret_values, on_parsed=_bind_lang,\n'
     '                                                             sanitization_problems=san_errs)\n'
     '            # Bound to the ledger BEFORE the latched signal is re-raised: a SIGTERM/SIGINT arriving between reading\n'
     '            # the result and this line can never leave the original creation UID unrecorded for cleanup.\n'
     '            created_uid = recorded_uid[0] or _record_reported_uid(ledger, out["namespace"], result)\n',
     '        with _signals_deferred():\n'
     '            result, result_error = sanitize_driver_artifacts(run_dir, lang, log, secret_values,\n'
     '                                                             sanitization_problems=san_errs)\n'
     '        created_uid = _record_reported_uid(ledger, out["namespace"], result)\n'),
    ("r6-p1-preflight-uid-recorded-after-signals-undeferred", "run_polyglot.py",
     "    with _signals_deferred():\n        st, body = kube.request(\"POST\", \"/api/v1/namespaces\"",
     "    if True:\n        st, body = kube.request(\"POST\", \"/api/v1/namespaces\""),
    # Astra R7 P1: teardown recovers a driver result run_language never read and binds its creation UID before cleanup
    ("r7-p1-teardown-recovery-discards-creation-uid", "run_polyglot.py",
     "    with _signals_deferred():\n"
     "        result, err = sanitize_driver_artifacts(run_dir, lang, None, secret_values, on_parsed=_bind,\n"
     "                                                sanitization_problems=sanitization_problems)\n"
     "        uid = recorded[0] or _record_reported_uid(ledger, namespace, result)\n"
     "    return uid, err",
     "    with _signals_deferred():\n"
     "        result, err = sanitize_driver_artifacts(run_dir, lang, None, secret_values,\n"
     "                                                sanitization_problems=sanitization_problems)\n"
     "        uid = None\n"
     "    return uid, err"),
    ("r7-p1-teardown-recovery-not-bound-to-ledger", "run_polyglot.py",
     'recover_driver_result(run_dir, lang, lang_namespace(lang, report["run_id"]), ledger, secret_values,\n'
     '                                  sanitization_problems=san_errs)',
     'recover_driver_result(run_dir, lang, lang_namespace(lang, report["run_id"]), None, secret_values,\n'
     '                                  sanitization_problems=san_errs)'),
    # Astra R8 P1: bind validated creation UID BEFORE rewriting the redacted result (survives ENOSPC on rewrite)
    ("r8-p1-uid-bound-after-result-rewrite", "run_polyglot.py",
     '        if on_parsed is not None:\n'
     '            on_parsed(redacted)\n'
     '        write_private(path, payload + "\\n")',
     '        write_private(path, payload + "\\n")\n'
     '        if on_parsed is not None:\n'
     '            on_parsed(redacted)'),
    # Astra R9 P1: record run_language sanitization error in shared teardown_errors before leaving deferred section
    ("r9-p1-run-language-sanitization-error-lost-on-sigterm", "run_polyglot.py",
     '            if san_errs and teardown_errors is not None:\n'
     '                teardown_errors.append(f"driver result {lang} sanitized: {\'; \'.join(san_errs)}")',
     '            pass'),
    # Astra R10 P1: missing-result FileNotFoundError must never mask log-redaction / stray-file sanitization errors
    ("r10-p1-missing-result-masks-log-redaction-error", "run_polyglot.py",
     '    if sanitization_problems is not None and problems:\n'
     '        sanitization_problems.append(redact("; ".join(problems), secret_values))',
     '    if sanitization_problems is not None and problems and missing_result is None:\n'
     '        sanitization_problems.append(redact("; ".join(problems), secret_values))'),
    ("r5-p1-2-present-original-uid-not-awaited", "run_polyglot.py",
     "        gone_now, detail = await_gone(path, uid, g_st)",
     '        gone_now, detail = True, ""'),
    ("r5-p1-2-present-original-uid-passes-silently", "run_polyglot.py",
     '            refuse(ns)\n            out["errors"].append(f"namespace {ns} (driver-reported uid={uid})',
     '            refuse(ns)\n            [].append(f"namespace {ns} (driver-reported uid={uid})'),
]


def run_suite(root: Path, opt: list[str], timeout: float) -> tuple[int, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    try:
        p = subprocess.run([sys.executable, *opt, "-m", "unittest", "discover", "-f", "-s", str(root), "-p", "test_unit.py"],
                           capture_output=True, text=True, timeout=timeout, env=env, cwd=root)
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    out = (p.stdout + p.stderr).strip().splitlines()
    first = [ln for ln in out if ln.startswith(("FAIL:", "ERROR:"))]
    return p.returncode, first[0] if first else (out[-1] if out else "")


def _run_one(work: Path, ignore, opt: list[str], timeout: float, item: tuple[str, str, str, str]) -> tuple[str, bool, str]:
    name, rel, old, new = item
    copy = work / name
    try:
        shutil.copytree(HERE, copy, ignore=ignore)
        target = copy / rel
        text = target.read_text()
        if text.count(old) != 1:
            return name, False, f"STALE: original text found {text.count(old)}x in {rel}"
        target.write_text(text.replace(old, new))
        t0 = time.monotonic()
        rc, why = run_suite(copy, opt, timeout)
        killed = rc != 0
        return name, killed, f"{'KILLED' if killed else 'SURVIVED'} rc={rc} ({time.monotonic() - t0:.0f}s) {why}"
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-O", dest="opt", action="store_const", const=["-O"], default=[])
    ap.add_argument("-OO", dest="opt", action="store_const", const=["-OO"])
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--timeout", type=float, default=600)
    ap.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    a = ap.parse_args()
    work = Path(tempfile.mkdtemp(prefix="rkpg-mutation-"))
    ignore = shutil.ignore_patterns("__pycache__", "node_modules", "target", "bin", "obj", "out")
    survivors = 0
    try:
        base = work / "baseline"
        shutil.copytree(HERE, base, ignore=ignore)
        t0 = time.monotonic()
        rc, why = run_suite(base, a.opt, a.timeout)
        print(f"baseline                               rc={rc} ({time.monotonic() - t0:.0f}s) {'OK' if rc == 0 else 'BROKEN: ' + why}", flush=True)
        if rc != 0:
            return 2
        selected = [m for m in MUTATIONS if not a.only or m[0] in a.only]
        workers = max(1, min(a.jobs, len(selected))) if selected else 1
        if workers == 1:
            results = [_run_one(work, ignore, a.opt, a.timeout, m) for m in selected]
        else:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                results = list(ex.map(lambda m: _run_one(work, ignore, a.opt, a.timeout, m), selected))
        for name, killed, msg in results:
            survivors += not killed
            print(f"{name:<38} {msg}", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"{survivors} surviving mutation(s)")
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())
