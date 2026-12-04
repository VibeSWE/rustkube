from __future__ import annotations

from ..dsl import (
    CTRL,
    NODES,
    cap_jp,
    cm,
    ctr,
    deployment,
    err_has,
    has,
    http,
    jp,
    jp_absent,
    jp_len,
    jp_true,
    k,
    lacks,
    lines_eq,
    pending_pod,
    pod,
    wait_ready,
)

FINALIZER = "skew.rustkube.dev/hold"


def _chunk_list():
    return {"apiVersion": "v1", "kind": "List", "items": [cm(f"chunk-{i}", {"i": str(i)}, labels={"chunk": "yes"}) for i in range(7)]}


def _bogus(name: str) -> dict:
    o = cm(name, {"k": "v"})
    o["bogus"] = 1
    return o


def steps():
    page = "/api/v1/namespaces/${ns}/configmaps?labelSelector=chunk%3Dyes&limit=3"
    return [
        k("create-literal", "create", "configmap", "cm1", "--from-literal=a=1", "--from-literal=b=2", "-o", "json", parse="json",
          capture={"rv_cm1": cap_jp("metadata.resourceVersion")},
          checks=[jp("data", {"a": "1", "b": "2"}), jp_true("metadata.uid", bool, "uid assigned"), jp_true("metadata.resourceVersion", bool, "resourceVersion assigned")]),
        k("create-stdin", "create", "-f", "-", "-o", "name", stdin=cm("cm2", {"k": "v"}, labels={"tier": "web"}), checks=[lines_eq("configmap/cm2")]),
        k("create-secret", "create", "secret", "generic", "s1", "--from-literal=password=hunter2", "-o", "json", parse="json",
          checks=[jp("type", "Opaque"), jp("data.password", "aHVudGVyMg==")]),
        k("create-service", "create", "service", "clusterip", "svc1", "--tcp=80:8080", "-o", "json", parse="json",
          checks=[jp("spec.ports[0].targetPort", 8080), jp("spec.type", "ClusterIP"), jp_true("spec.clusterIP", bool, "clusterIP allocated")]),
        k("create-duplicate", "create", "configmap", "cm1", "--from-literal=a=1", rc=1, checks=[err_has('configmaps "cm1" already exists')]),
        k("get-json", "get", "configmap", "cm1", "-o", "json", parse="json", checks=[jp("metadata.name", "cm1"), jp("data.b", "2")]),
        k("get-yaml", "get", "configmap", "cm1", "-o", "yaml", checks=[has('a: "1"', "kind: ConfigMap")]),
        k("get-jsonpath", "get", "configmap", "cm1", "-o", "jsonpath={.data.a}", checks=[lines_eq("1")]),
        k("get-go-template", "get", "configmap", "cm1", "-o", "go-template={{.data.b}}", checks=[lines_eq("2")]),
        k("get-custom-columns", "get", "configmap", "cm1", "cm2", "-o", "custom-columns=NAME:.metadata.name,A:.data.a,K:.data.k"),
        k("get-label-selector", "get", "configmaps", "-l", "tier=web", "-o", "name", checks=[lines_eq("configmap/cm2")]),
        k("get-label-selector-set", "get", "configmaps", "-l", "tier in (web,db),tier!=db", "-o", "name", checks=[lines_eq("configmap/cm2")]),
        k("get-field-selector", "get", "configmaps", "--field-selector=metadata.name=cm1", "-o", "name", checks=[lines_eq("configmap/cm1")]),
        k("get-field-selector-bad", "get", "configmaps", "--field-selector=data.a=1", rc=1, checks=[err_has("BadRequest", '"data.a" is not a known field selector')]),
        k("get-not-found", "get", "configmap", "nope", rc=1, checks=[err_has('configmaps "nope" not found')]),
        k("get-ignore-not-found", "get", "configmap", "nope", "--ignore-not-found", checks=[lines_eq()]),
        k("get-table", "get", "configmaps", "cm1", "cm2"),
        k("get-multi-kind", "get", "configmap/cm1", "secret/s1", "-o", "name", checks=[lines_eq("configmap/cm1", "secret/s1")]),
        # Chunked lists: kubectl pages with limit/continue; the raw pages pin the server's continue protocol.
        k("create-list", "create", "-f", "-", "-o", "name", stdin=_chunk_list(), checks=[lines_eq(*[f"configmap/chunk-{i}" for i in range(7)])]),
        k("get-chunked", "get", "configmaps", "-l", "chunk=yes", "--chunk-size=2", "-o", "name", checks=[lines_eq(*[f"configmap/chunk-{i}" for i in range(7)])]),
        http("page-1", page, capture={"cont1": cap_jp("body.metadata.continue")},
             checks=[jp("status", 200), jp_len("body.items", 3), jp_absent("body.metadata.remainingItemCount"), jp_true("body.metadata.continue", bool, "continue token set")]),
        http("page-2", page + "&continue=${cont1}", capture={"cont2": cap_jp("body.metadata.continue")},
             checks=[jp_len("body.items", 3), jp("body.items[0].metadata.name", "chunk-3")]),
        http("page-3", page + "&continue=${cont2}", checks=[jp_len("body.items", 1), jp_absent("body.metadata.continue"), jp("body.items[0].metadata.name", "chunk-6")]),
        http("page-unfiltered-remaining", "/api/v1/namespaces/${ns}/configmaps?limit=1", filter=lambda d: {"status": d["status"], "n": len(d["body"]["items"]),
             "remaining": d["body"]["metadata"].get("remainingItemCount", 0) > 0, "continue": bool(d["body"]["metadata"].get("continue"))},
             checks=[jp_len("body.items", 1), jp_true("body.metadata.remainingItemCount", lambda n: n > 0, "remainingItemCount set without selectors")]),
        http("page-bad-continue", page + "&continue=garbage", rc=1, checks=[jp("status", 400), jp("body.reason", "BadRequest")]),
        # Replace (PUT) with and without a stale resourceVersion precondition.
        k("replace", "replace", "-f", "-", stdin=cm("cm1", {"a": "10"}), checks=[has("configmap/cm1 replaced")]),
        k("replace-verify", "get", "configmap", "cm1", "-o", "json", parse="json", checks=[jp("data", {"a": "10"})]),
        k("replace-stale-rv", "replace", "-f", "-", rc=1,
          stdin={**cm("cm1", {"a": "11"}), "metadata": {"name": "cm1", "resourceVersion": "${rv_cm1}"}},
          checks=[err_has("the object has been modified")]),
        k("replace-force", "replace", "--force", "-f", "-", stdin=cm("cm1", {"a": "12"}), checks=[has("configmap/cm1 replaced")]),
        # Server-side field validation (kubectl --validate maps to ?fieldValidation=).
        k("validate-strict", "create", "-f", "-", "--validate=strict", stdin=_bogus("bad1"), rc=1, checks=[err_has('unknown field "bogus"')]),
        k("validate-warn", "create", "-f", "-", "--validate=warn", stdin=_bogus("bad2"), checks=[has("configmap/bad2 created"), err_has('unknown field "bogus"')]),
        k("validate-ignore", "create", "-f", "-", "--validate=ignore", stdin=_bogus("bad3"), checks=[has("configmap/bad3 created"), lacks("bogus", where="err")]),
        k("validate-invalid-name", "create", "configmap", "Bad_Name", rc=1, checks=[err_has("Invalid value", "Bad_Name")]),
        k("dry-run-server", "create", "configmap", "dry", "--from-literal=x=1", "--dry-run=server", "-o", "json", parse="json",
          checks=[jp("data.x", "1"), jp_true("metadata.uid", bool, "dry-run assigns uid")]),
        k("dry-run-not-persisted", "get", "configmap", "dry", rc=1, checks=[err_has("not found")]),
        k("dry-run-client", "create", "configmap", "dry2", "--from-literal=x=1", "--dry-run=client", "-o", "json", parse="json", checks=[jp_absent("metadata.uid")]),
        # Delete variants.
        k("delete", "delete", "configmap", "cm2", checks=[has('configmap "cm2" deleted')]),
        k("delete-force", "delete", "configmap", "cm1", "--grace-period=0", "--force", checks=[has('configmap "cm1" force deleted'), err_has("Immediate deletion")]),
        k("delete-selector", "delete", "configmaps", "-l", "chunk=yes", checks=[has(*[f'configmap "chunk-{i}" deleted' for i in range(7)])]),
        k("delete-not-found", "delete", "configmap", "nope", rc=1, checks=[err_has('configmaps "nope" not found')]),
        k("delete-ignore-not-found", "delete", "configmap", "nope", "--ignore-not-found", checks=[lines_eq()]),
        k("delete-dry-run", "delete", "secret", "s1", "--dry-run=server", checks=[has('secret "s1" deleted', "(server dry run)")]),
        k("delete-dry-run-kept", "get", "secret", "s1", "-o", "name", checks=[lines_eq("secret/s1")]),
        # --cascade: orphan keeps the ReplicaSet, foreground waits for the garbage collector.
        k("cascade-create", "create", "-f", "-", stdin=deployment("cas", replicas=0), checks=[has("deployment.apps/cas created")]),
        k("cascade-rs-exists", "get", "replicasets", "-l", "app=cas", "-o", "name", requires=CTRL, retry=60, compare="rc",
          checks=[lambda r, c: (len(r.out.split()) == 1, "one ReplicaSet created")]),
        # orphan deletion waits for the garbage collector to drop the `orphan` finalizer.
        k("cascade-orphan", "delete", "deployment", "cas", "--cascade=orphan", requires=CTRL, timeout=70, checks=[has('deployment.apps "cas" deleted')]),
        k("cascade-orphan-rs-kept", "get", "replicasets", "-l", "app=cas", "-o", "json", parse="json", requires=CTRL,
          drop=["status", "metadata.annotations"],
          checks=[jp_len("items", 1), jp_absent("items[0].metadata.ownerReferences")]),
        k("cascade-foreground", "delete", "replicasets", "-l", "app=cas", "--cascade=foreground", "--timeout=60s", requires=CTRL, timeout=70,
          checks=[matches_rs_deleted()]),
        k("cascade-foreground-gone", "get", "replicasets", "-l", "app=cas", "-o", "name", requires=CTRL, retry=30, checks=[lines_eq()]),
        # Background cascade via ownerReferences between two plain objects.
        k("gc-owner", "create", "configmap", "owner", "-o", "json", parse="json", capture={"owner_uid": cap_jp("metadata.uid")}),
        k("gc-dependent", "create", "-f", "-", "-o", "name", checks=[lines_eq("configmap/dependent")],
          stdin={**cm("dependent"), "metadata": {"name": "dependent", "ownerReferences": [
              {"apiVersion": "v1", "kind": "ConfigMap", "name": "owner", "uid": "${owner_uid}"}]}}),
        k("gc-delete-owner", "delete", "configmap", "owner", checks=[has('configmap "owner" deleted')]),
        k("gc-dependent-collected", "get", "configmap", "dependent", rc=1, requires=CTRL, retry=60, checks=[err_has("not found")]),
        # Finalizers: DELETE only marks the object (deletionTimestamp); it goes once the finalizer is removed.
        k("fin-create", "create", "-f", "-", "-o", "json", parse="json",
          stdin={**cm("fin1", {"k": "v"}), "metadata": {"name": "fin1", "finalizers": [FINALIZER]}},
          checks=[jp("metadata.finalizers", [FINALIZER]), jp_absent("metadata.deletionTimestamp")]),
        k("fin-delete", "delete", "configmap", "fin1", "--wait=false", checks=[has('configmap "fin1" deleted')]),
        k("fin-terminating", "get", "configmap", "fin1", "-o", "json", parse="json",
          checks=[jp_true("metadata.deletionTimestamp", bool, "deletionTimestamp set"), jp("metadata.deletionGracePeriodSeconds", 0),
                  jp("metadata.finalizers", [FINALIZER]), jp("data", {"k": "v"})]),
        k("fin-update-while-terminating", "label", "configmap", "fin1", "still=here", checks=[has("configmap/fin1 labeled")]),
        k("fin-add-finalizer-rejected", "patch", "configmap", "fin1", "--type=json", "-p",
          '[{"op":"add","path":"/metadata/finalizers/-","value":"skew.rustkube.dev/late"}]', rc=1,
          checks=[err_has("Forbidden", "no new finalizers can be added if the object is being deleted")]),
        k("fin-delete-again", "delete", "configmap", "fin1", "--wait=false", checks=[has('configmap "fin1" deleted')]),
        k("fin-remove-finalizer", "patch", "configmap", "fin1", "--type=json", "-p", '[{"op":"remove","path":"/metadata/finalizers"}]',
          checks=[has("configmap/fin1 patched")]),
        k("fin-gone", "get", "configmap", "fin1", rc=1, retry=10, checks=[err_has('configmaps "fin1" not found')]),
        # Pod graceful deletion. An unscheduled pod has no kubelet to wait for: it is deleted at once.
        k("grace-pending-create", "create", "-f", "-", stdin=pending_pod("grace-pending"), checks=[has("pod/grace-pending created")]),
        k("grace-pending-delete", "delete", "pod", "grace-pending", "--grace-period=30", "--wait=false", checks=[has('pod "grace-pending" deleted')]),
        k("grace-pending-gone", "get", "pod", "grace-pending", rc=1, checks=[err_has('pods "grace-pending" not found')]),
        # A running pod is only marked: deletionTimestamp + deletionGracePeriodSeconds, then the kubelet finishes it.
        k("grace-pod-create", "create", "-f", "-", requires=NODES,
          stdin=pod("grace1", ctr("c", "sh", "-c", "trap '' TERM; sleep 3600"), terminationGracePeriodSeconds=120),
          checks=[has("pod/grace1 created")]),
        wait_ready("grace-pod-ready", "pod/grace1"),
        k("grace-pod-delete", "delete", "pod", "grace1", "--grace-period=60", "--wait=false", requires=NODES, checks=[has('pod "grace1" deleted')]),
        k("grace-pod-terminating", "get", "pod", "grace1", "-o", "json", parse="json", requires=NODES, compare="rc",
          checks=[jp_true("metadata.deletionTimestamp", bool, "deletionTimestamp set"), jp("metadata.deletionGracePeriodSeconds", 60)]),
        k("grace-pod-still-there", "get", "pod", "grace1", "-o", "name", requires=NODES, checks=[lines_eq("pod/grace1")]),
        # A second DELETE may shorten the grace period (never extend it). The API response is the
        # still-terminating Pod with the shorter deletionGracePeriodSeconds; how fast the kubelet
        # then finishes is node behaviour (a stop already in progress keeps its timeout), so the
        # final "gone" step allows the full original grace period.
        http("grace-pod-shorten", "/api/v1/namespaces/${ns}/pods/grace1", method="DELETE", requires=NODES, compare="rc",
             body={"apiVersion": "v1", "kind": "DeleteOptions", "gracePeriodSeconds": 1},
             checks=[jp("status", 200), jp("body.metadata.deletionGracePeriodSeconds", 1),
                     jp_true("body.metadata.deletionTimestamp", bool, "deletionTimestamp set")]),
        k("grace-pod-gone", "get", "pod", "grace1", rc=1, requires=NODES, retry=120, timeout=20, checks=[err_has('pods "grace1" not found')]),
    ]


def matches_rs_deleted():
    def f(r, ctx):
        return ("replicaset.apps" in r.out and "deleted" in r.out), "replicaset deleted"
    return f
