#!/usr/bin/env python3
"""test-client-libs-polyglot driver: official Python client (`kubernetes` on PyPI).

Runs the shared step list (run_polyglot.REQUIRED_STEPS) against --kubeconfig
and writes an rk-client-libs-polyglot-result/v1 JSON file to --result-out.
Exit 0 when no step failed (pending/skipped steps are judged by the
orchestrator), 1 when a step failed, 2 when the driver itself could not run.
No `assert` statements: the driver must behave the same under -O / -OO.

The namespace it creates carries the orchestrator's per-run secret nonce (env
RKPG_NAMESPACE_NONCE) as polyglot.rustkube.dev/run-nonce, and the result file is
rewritten atomically after every step, so a driver killed at any point still
leaves the orchestrator proof of what it created.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import platform
import re
import sys
import tempfile
import time
import traceback
from urllib.parse import parse_qsl, urljoin, urlsplit

SCHEMA = "rk-client-libs-polyglot-result/v1"
LANG = "python"
MANAGER = f"rk-polyglot-{LANG}"
RUN_LABEL = "polyglot.rustkube.dev/run-id"
NONCE_LABEL = "polyglot.rustkube.dev/run-nonce"
NONCE_ENV = "RKPG_NAMESPACE_NONCE"
RBAC_SA = "rkpg-noperm"
NS_PREFIX = "rkpg-"
MERGE = "application/merge-patch+json"
STRATEGIC = "application/strategic-merge-patch+json"
APPLY = "application/apply-patch+yaml"
PENDING_CODES = {405, 406, 415, 501}
ENDPOINT_404_STEPS = {"openapi_v3", "pod_logs", "pod_exec", "rbac_forbidden"}
MAX_LIST_PAGES = 10


class StepFailed(Exception):
    pass


class Skipped(Exception):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise StepFailed(msg)


def _effective_port(u) -> int:
    if u.port is not None:
        return u.port
    return 443 if u.scheme == "https" else 80


def validate_server_relative_url(base_server: str, rel: str) -> str:
    """Ensure ``rel`` is a same-origin server-relative URL (leading single ``/``, no authority/scheme change)."""
    check(isinstance(rel, str) and bool(rel), "serverRelativeURL is empty")
    check(not re.search(r"[\x00-\x20\x7f\\]", rel), f"serverRelativeURL contains illegal characters: {rel!r}")
    check(rel.startswith("/") and not rel.startswith("//"), f"serverRelativeURL must start with single '/': {rel!r}")
    parsed_rel = urlsplit(rel)
    check(not parsed_rel.scheme and not parsed_rel.netloc and not parsed_rel.fragment,
          f"serverRelativeURL must not set scheme/authority/fragment: {rel!r}")
    base = urlsplit(base_server.rstrip("/"))
    check(base.scheme in ("http", "https") and bool(base.hostname), f"invalid base server URL: {base_server!r}")
    base_origin = f"{base.scheme}://{base.netloc}"
    for candidate in (urljoin(base_origin, rel), base_server.rstrip("/") + rel):
        res = urlsplit(candidate)
        check(
            res.scheme.lower() == base.scheme.lower()
            and (res.hostname or "").lower() == (base.hostname or "").lower()
            and _effective_port(res) == _effective_port(base)
            and res.username is None
            and res.password is None
            and not res.fragment,
            f"serverRelativeURL {rel!r} resolved to different origin {candidate!r} (expected {base_origin!r})",
        )
    return rel


def now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kubeconfig", required=True)
    ap.add_argument("--restricted-kubeconfig", default="")
    ap.add_argument("--namespace", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--result-out", required=True)
    ap.add_argument("--pod-image", required=True)
    ap.add_argument("--expect-client-version", default="")
    ap.add_argument("--skip-pod-io", action="store_true")
    ap.add_argument("--pod-timeout", type=float, default=180.0)
    a = ap.parse_args()
    # The client writes client-key/cert temp files via `tempfile`; pin them to the orchestrator-provided private
    # TMPDIR (inside the run's 0700 secrets dir) so no admin private key can outlive the run outside it.
    if os.environ.get("TMPDIR"):
        tempfile.tempdir = os.environ["TMPDIR"]

    result = {"schema": SCHEMA, "lang": LANG, "client_library": "kubernetes", "client_version": None,
              "runtime": f"{platform.python_implementation()} {platform.python_version()}", "namespace": a.namespace,
              "run_id": a.run_id, "started_at": now(), "steps": []}
    try:
        import kubernetes
        from kubernetes import client, config, watch
        from kubernetes.client.exceptions import ApiException
        from kubernetes.stream import stream
    except ImportError as e:
        result["fatal"] = f"cannot import kubernetes client: {e}"
        write(a.result_out, result)
        return 2
    result["client_version"] = getattr(kubernetes, "__version__", None)

    api = config.new_client_from_config(config_file=a.kubeconfig)
    v1 = client.CoreV1Api(api)
    ns = a.namespace
    expected_rbac_user = f"system:serviceaccount:{NS_PREFIX}rbac-{a.run_id}:{RBAC_SA}"
    log_marker = f"rk-polyglot-log-{LANG}-{a.run_id}"
    exec_marker = f"rk-polyglot-exec-{LANG}-{a.run_id}"
    ns_state: dict[str, object] = {"created": False, "uid": None, "reason": ""}
    ns_nonce = os.environ.get(NONCE_ENV, "")

    def parse_error_body(e: Exception) -> tuple[int | None, dict]:
        if isinstance(e, ApiException):
            try:
                body = json.loads(e.body or "{}")
            except ValueError:
                body = {}
            return e.status, body if isinstance(body, dict) else {}
        return None, {}

    def http_error(e: Exception) -> tuple[int | None, str | None]:
        code, body = parse_error_body(e)
        reason = body.get("reason") if isinstance(body.get("reason"), str) else None
        return code, reason

    def require_owned_namespace() -> str:
        if not ns_state["created"] or not ns_state["uid"]:
            raise StepFailed(f"aborted: namespace_create did not create namespace {ns!r} ({ns_state['reason'] or 'not created'})")
        return str(ns_state["uid"])

    def run_step(name: str, fn) -> None:
        t0 = time.monotonic()
        rec = {"name": name, "status": "pass", "detail": "", "evidence": {}}
        try:
            rec["evidence"] = fn() or {}
        except Skipped as e:
            rec.update(status="skipped", detail=str(e))
        except Exception as e:  # noqa: BLE001 - every failure is recorded, never raised
            code, reason = http_error(e)
            pending = code in PENDING_CODES or (code == 404 and name in ENDPOINT_404_STEPS and reason != "NotFound")
            rec.update(status="pending" if pending else "fail",
                       detail=f"{type(e).__name__}: {str(e)[:800]}" if not isinstance(e, StepFailed) else str(e))
            rec["evidence"] = {"http_status": code, "reason": reason}
            if not isinstance(e, (StepFailed, ApiException)):
                rec["trace"] = traceback.format_exc()[-1500:]
            if name == "namespace_create":
                ns_state["reason"] = f"HTTP {code} {reason}" if code else str(e)
        rec["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
        result["steps"].append(rec)
        write(a.result_out, result)  # evidence (e.g. the namespace UID) survives a kill during any later step

    def meta(name: str, **labels: str) -> "client.V1ObjectMeta":
        return client.V1ObjectMeta(name=name, labels={RUN_LABEL: a.run_id, **labels})

    def raw_get(path: str, query: list | None = None) -> dict:
        validate_server_relative_url(api.configuration.host, path)
        method, url, headers, body, post = api.param_serialize(
            "GET", path, query_params=query or [], header_params={"Accept": "application/json"}, auth_settings=["BearerToken"])
        base = urlsplit(api.configuration.host)
        target = urlsplit(url)
        check(
            target.scheme.lower() == base.scheme.lower()
            and (target.hostname or "").lower() == (base.hostname or "").lower()
            and _effective_port(target) == _effective_port(base),
            f"refusing cross-origin request URL {url!r} (expected {api.configuration.host!r})",
        )
        resp = api.call_api(method, url, headers, body, post, _request_timeout=60)
        resp.read()
        if resp.status >= 400:
            raise ApiException(http_resp=resp)
        return json.loads(resp.data)

    # ---- steps -----------------------------------------------------------
    def s_version() -> dict:
        v = client.VersionApi(api).get_code()
        return {"gitCommit": v.git_commit, "compiler": v.compiler, "gitVersion": v.git_version}

    def s_discovery() -> dict:
        core = client.CoreApi(api).get_api_versions()
        groups = client.ApisApi(api).get_api_versions()
        res = v1.get_api_resources()
        apps = client.AppsV1Api(api).get_api_resources()
        ev = {"has_core_v1": "v1" in (core.versions or []),
              "has_apps": any(g.name == "apps" for g in groups.groups or []),
              "has_configmaps": any(r.name == "configmaps" for r in res.resources or []),
              "has_deployments": any(r.name == "deployments" for r in apps.resources or []),
              "group_count": len(groups.groups or [])}
        check(ev["has_core_v1"] and ev["has_apps"] and ev["has_configmaps"], f"discovery incomplete: {ev}")
        return ev

    def s_openapi() -> dict:
        index = raw_get("/openapi/v3")
        paths = index.get("paths") or {}
        rel = (paths.get("api/v1") or {}).get("serverRelativeURL")
        check(bool(rel), "openapi/v3 index has no api/v1 entry")
        validate_server_relative_url(api.configuration.host, rel)
        p, _, q = rel.partition("?")
        doc = raw_get(p, parse_qsl(q))
        schema = ((doc.get("components") or {}).get("schemas") or {}).get("io.k8s.api.core.v1.ConfigMap") or {}
        ok = "data" in (schema.get("properties") or {})
        check(ok, "ConfigMap schema missing from /openapi/v3/api/v1")
        return {"paths": len(paths), "configmap_schema": ok}

    def s_ns_create() -> dict:
        check(bool(ns_nonce), f"{NONCE_ENV} is not set: refusing to create a namespace the orchestrator could not "
                              "prove this run owns")
        resp = v1.create_namespace_with_http_info(client.V1Namespace(metadata=meta(ns, **{"polyglot.rustkube.dev/lang": LANG,
                                                                                          NONCE_LABEL: ns_nonce})))
        created, status = (resp[0], resp[1]) if isinstance(resp, tuple) else (resp.data, resp.status_code)
        md = created.metadata if created is not None else None
        uid = md.uid if md else None
        labels = (md.labels or {}) if md else {}
        # Positive creation evidence BEFORE any namespaced write: only ``201 Created`` proves THIS POST created it (a
        # ``200`` may hand back an existing namespace), and the returned object must carry OUR run's nonce label.
        check(status == 201, f"namespace create answered HTTP {status}, not 201 Created: refusing to adopt {ns!r}")
        check(md is not None and md.name == ns and isinstance(uid, str) and bool(uid.strip()),
              "namespace create returned no uid")
        check(labels.get(NONCE_LABEL) == ns_nonce and labels.get(RUN_LABEL) == a.run_id,
              f"namespace {ns!r} returned by create does not carry this run's nonce label: refusing to adopt it")
        ns_state["created"] = True
        ns_state["uid"] = uid
        return {"namespace": md.name, "uid": uid, "http_status": status, "nonce_label_verified": True}

    def s_crud() -> dict:
        require_owned_namespace()
        sel = "polyglot.rustkube.dev/crud=1"
        created = v1.create_namespaced_config_map(ns, client.V1ConfigMap(metadata=meta("crud", **{"polyglot.rustkube.dev/crud": "1"}), data={"a": "1"}))
        got = v1.read_namespaced_config_map("crud", ns)
        check(got.data == {"a": "1"}, f"read back data {got.data}")
        got.data = {"a": "2"}
        updated = v1.replace_namespaced_config_map("crud", ns, got)
        check(updated.data == {"a": "2"}, f"replace returned {updated.data}")
        check(updated.metadata.resource_version != created.metadata.resource_version, "resourceVersion unchanged by update")
        items = v1.list_namespaced_config_map(ns, label_selector=sel).items
        check([i.metadata.name for i in items] == ["crud"], f"label-selected list returned {[i.metadata.name for i in items]}")
        v1.delete_namespaced_config_map("crud", ns)
        try:
            v1.read_namespaced_config_map("crud", ns)
            raise StepFailed("configmap still readable after delete")
        except ApiException as e:
            check(e.status == 404, f"read after delete returned {e.status}")
        return {"created_rv": created.metadata.resource_version, "updated_rv": updated.metadata.resource_version, "deleted": True}

    def s_not_found() -> dict:
        require_owned_namespace()
        try:
            v1.read_namespaced_config_map("rkpg-does-not-exist", ns)
        except ApiException as e:
            http_code, body = parse_error_body(e)
            api_ver = body.get("apiVersion")
            kind = body.get("kind")
            st_field = body.get("status")
            reason = body.get("reason")
            body_code = body.get("code")
            check(
                http_code == 404
                and api_ver == "v1"
                and kind == "Status"
                and st_field == "Failure"
                and reason == "NotFound"
                and type(body_code) is int and body_code == 404,
                f"expected full 404 NotFound Status, got http={http_code} body={body!r}",
            )
            return {
                "status": http_code,
                "apiVersion": api_ver,
                "kind": kind,
                "status_field": st_field,
                "reason": reason,
                "code": body_code,
            }
        raise StepFailed("read of a missing configmap succeeded")

    def s_pagination() -> dict:
        require_owned_namespace()
        sel = "polyglot.rustkube.dev/page=1"
        for i in range(5):
            v1.create_namespaced_config_map(ns, client.V1ConfigMap(metadata=meta(f"page-{i}", **{"polyglot.rustkube.dev/page": "1"}), data={"i": str(i)}))
        names, pages, token = [], 0, None
        while pages < MAX_LIST_PAGES:
            kw = {"label_selector": sel, "limit": 2}
            if token:
                kw["_continue"] = token
            page = v1.list_namespaced_config_map(ns, **kw)
            pages += 1
            check(len(page.items) <= 2, f"page of {len(page.items)} items exceeds limit 2")
            names += [i.metadata.name for i in page.items]
            token = page.metadata._continue if page.metadata else None
            if not token:
                break
        check(not token, f"pagination hit page cap ({MAX_LIST_PAGES}) with non-empty continue token")
        check(sorted(names) == [f"page-{i}" for i in range(5)], f"paginated names {names}")
        return {"pages": pages, "items": len(names), "terminated": True}

    def s_watch() -> dict:
        require_owned_namespace()
        sel = "polyglot.rustkube.dev/watch=1"
        rv0 = v1.list_namespaced_config_map(ns, label_selector=sel).metadata.resource_version
        v1.create_namespaced_config_map(ns, client.V1ConfigMap(metadata=meta("watched", **{"polyglot.rustkube.dev/watch": "1"}), data={"v": "1"}))
        first, rv1 = None, None
        w = watch.Watch()
        for ev in w.stream(v1.list_namespaced_config_map, ns, label_selector=sel, resource_version=rv0, timeout_seconds=20):
            if ev["object"].metadata.name == "watched":
                first, rv1 = ev["type"], ev["object"].metadata.resource_version
                w.stop()
                break
        check(first == "ADDED" and bool(rv1), f"first watch event {first!r}")
        v1.patch_namespaced_config_map("watched", ns, {"data": {"v": "2"}}, _content_type=MERGE)
        resumed = None
        w2 = watch.Watch()
        for ev in w2.stream(v1.list_namespaced_config_map, ns, label_selector=sel, resource_version=rv1, timeout_seconds=20):
            if ev["object"].metadata.name == "watched":
                resumed = ev["type"]
                check((ev["object"].data or {}).get("v") == "2", f"resumed event carries {ev['object'].data}")
                w2.stop()
                break
        check(resumed == "MODIFIED", f"resumed watch from rv {rv1} saw {resumed!r}")
        return {"list_rv": rv0, "first_event_type": first, "resume_from_rv": rv1, "resumed_event_type": resumed}

    def s_patch_merge() -> dict:
        require_owned_namespace()
        v1.create_namespaced_config_map(ns, client.V1ConfigMap(metadata=meta("patched"), data={"a": "1", "b": "2"}))
        out = v1.patch_namespaced_config_map("patched", ns, {"data": {"b": None, "c": "3"}}, _content_type=MERGE)
        check(out.data == {"a": "1", "c": "3"}, f"merge patch result {out.data}")
        return {"content_type": MERGE, "verified": True}

    def s_patch_strategic() -> dict:
        require_owned_namespace()
        out = v1.patch_namespaced_config_map("patched", ns, {"data": {"a": None, "d": "4"}, "metadata": {"labels": {"smp": "yes"}}},
                                             _content_type=STRATEGIC)
        check(out.data == {"c": "3", "d": "4"} and (out.metadata.labels or {}).get("smp") == "yes", f"strategic patch result {out.data}")
        return {"content_type": STRATEGIC, "verified": True}

    def s_apply() -> dict:
        require_owned_namespace()
        body = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "applied", "namespace": ns}, "data": {"k": "v1"}}
        v1.patch_namespaced_config_map("applied", ns, body, field_manager=MANAGER, force=True, _content_type=APPLY)
        body["data"] = {"k": "v2"}
        out = v1.patch_namespaced_config_map("applied", ns, body, field_manager=MANAGER, force=True, _content_type=APPLY)
        check(out.data == {"k": "v2"}, f"apply result {out.data}")
        mine = [m for m in out.metadata.managed_fields or [] if m.manager == MANAGER]
        check(bool(mine) and mine[0].operation == "Apply", f"managedFields {[(m.manager, m.operation) for m in out.metadata.managed_fields or []]}")
        return {"content_type": APPLY, "manager": MANAGER, "operation": mine[0].operation}

    def s_rbac() -> dict:
        require_owned_namespace()
        check(bool(a.restricted_kubeconfig), "orchestrator supplied no restricted kubeconfig")
        r_api = config.new_client_from_config(config_file=a.restricted_kubeconfig)
        ssr = client.AuthenticationV1Api(r_api).create_self_subject_review(
            client.V1SelfSubjectReview(api_version="authentication.k8s.io/v1", kind="SelfSubjectReview")
        )
        user = ssr.status.user_info.username if ssr and ssr.status and ssr.status.user_info else None
        check(
            user == expected_rbac_user and user != "system:anonymous",
            f"SelfSubjectReview returned user={user!r}, expected {expected_rbac_user!r}",
        )
        try:
            client.CoreV1Api(r_api).list_namespaced_secret(ns)
        except ApiException as e:
            code, body = parse_error_body(e)
            reason = body.get("reason")
            msg = body.get("message") if isinstance(body.get("message"), str) else ""
            names_user = expected_rbac_user in msg and "system:anonymous" not in msg
            check(code == 403 and reason == "Forbidden", f"restricted list secrets returned {code} {reason}")
            check(names_user, f"403 Forbidden message did not identify {expected_rbac_user!r}: {msg!r}")
            return {
                "status": code,
                "reason": reason,
                "authenticated": True,
                "username": user,
                "message_names_user": True,
            }
        raise StepFailed("RBAC not enforced: restricted identity listed secrets")

    def s_pod_logs() -> dict:
        if a.skip_pod_io:
            raise Skipped("--skip-pod-io")
        require_owned_namespace()
        pod = client.V1Pod(metadata=meta("io"), spec=client.V1PodSpec(
            restart_policy="Never", termination_grace_period_seconds=0,
            containers=[client.V1Container(name="c", image=a.pod_image, command=["sh", "-c", f"echo {log_marker}; exec sleep 3600"])]))
        v1.create_namespaced_pod(ns, pod)
        deadline, phase = time.monotonic() + a.pod_timeout, None
        while time.monotonic() < deadline:
            phase = v1.read_namespaced_pod("io", ns).status.phase
            if phase == "Running":
                break
            time.sleep(1)
        check(phase == "Running", f"pod phase {phase!r} after {a.pod_timeout}s")
        text = ""
        for _ in range(30):
            text = v1.read_namespaced_pod_log("io", ns, container="c")
            if log_marker in text:
                return {"marker_found": True}
            time.sleep(1)
        raise StepFailed(f"log marker missing; got {text[-200:]!r}")

    def s_pod_exec() -> dict:
        if a.skip_pod_io:
            raise Skipped("--skip-pod-io")
        require_owned_namespace()
        ws = stream(v1.connect_get_namespaced_pod_exec, "io", ns, container="c", command=["sh", "-c", f"echo {exec_marker}"],
                    stderr=True, stdin=False, stdout=True, tty=False, _preload_content=False, _request_timeout=60)
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        deadline = time.monotonic() + 60.0
        try:
            while ws.is_open():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise StepFailed("exec timed out waiting for process exit")
                ws.update(timeout=min(1.0, rem))
                if ws.peek_stdout():
                    stdout_parts.append(ws.read_stdout())
                if ws.peek_stderr():
                    stderr_parts.append(ws.read_stderr())
            if ws.peek_stdout():
                stdout_parts.append(ws.read_stdout())
            if ws.peek_stderr():
                stderr_parts.append(ws.read_stderr())
            exit_code = ws.returncode
        finally:
            ws.close()
        stdout_text = "".join(stdout_parts)
        stderr_text = "".join(stderr_parts)
        check(type(exit_code) is int and exit_code == 0,
              f"exec exited with code {exit_code!r} (stdout={stdout_text[-200:]!r} stderr={stderr_text[-200:]!r})")
        check(exec_marker in stdout_text,
              f"exec marker missing from stdout (stdout={stdout_text[-200:]!r} stderr={stderr_text[-200:]!r})")
        return {"marker_found": True, "exit_code": exit_code}

    def s_ns_delete() -> dict:
        uid = require_owned_namespace()
        live = v1.read_namespace(ns)
        live_uid = live.metadata.uid if live.metadata else None
        live_labels = (live.metadata.labels or {}) if live.metadata else {}
        check(live_uid == uid, f"refusing to delete namespace {ns!r}: live uid {live_uid!r} != created uid {uid!r}")
        check(live_labels.get(RUN_LABEL) == a.run_id,
              f"refusing to delete namespace {ns!r}: run label {live_labels.get(RUN_LABEL)!r} != {a.run_id!r}")
        del_opts = client.V1DeleteOptions(api_version="v1", kind="DeleteOptions", preconditions=client.V1Preconditions(uid=uid))
        resp = v1.delete_namespace(ns, body=del_opts, _preload_content=False)
        status = getattr(resp, "status", None)
        body = json.loads(resp.data or b"{}")
        check(status in (200, 202), f"delete namespace HTTP {status}")
        return {"namespace": ns, "uid": uid, "accepted": True, "http_status": status, "kind": body.get("kind"),
                "phase": (body.get("status") or {}).get("phase") if isinstance(body.get("status"), dict) else None}

    for name, fn in (("version", s_version), ("discovery", s_discovery), ("openapi_v3", s_openapi),
                     ("namespace_create", s_ns_create), ("configmap_crud", s_crud), ("not_found_status", s_not_found),
                     ("list_pagination", s_pagination), ("watch_resume", s_watch), ("patch_merge", s_patch_merge),
                     ("patch_strategic", s_patch_strategic), ("patch_apply", s_apply), ("rbac_forbidden", s_rbac),
                     ("pod_logs", s_pod_logs), ("pod_exec", s_pod_exec), ("namespace_delete", s_ns_delete)):
        run_step(name, fn)
    result["finished_at"] = now()
    write(a.result_out, result)
    return 1 if any(s["status"] == "fail" for s in result["steps"]) else 0


def write(path: str, result: dict) -> None:
    """Atomically replace ``path`` (temp file in the same directory + ``os.replace``)."""
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, default=str)
            f.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


if __name__ == "__main__":
    sys.exit(main())
