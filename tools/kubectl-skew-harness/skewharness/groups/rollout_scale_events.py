from __future__ import annotations

from ..dsl import (
    CTRL,
    NODES,
    bg_start,
    bg_stop,
    bg_wait,
    cap_jp,
    cm,
    crd_steps,
    deployment,
    err_has,
    has,
    jp,
    jp_true,
    k,
    lines_eq,
    widget,
)

TEMPLATE_IMAGE = "spec.template.spec.containers[0].image"
IMG_V2 = "registry.k8s.io/pause:3.9"


def _event(name: str, reason: str, note: str, target: str) -> dict:
    return {
        "apiVersion": "events.k8s.io/v1", "kind": "Event", "metadata": {"name": name},
        "eventTime": "2026-01-01T00:00:00.000000Z", "reportingController": "skew.rustkube.dev/harness", "reportingInstance": "harness",
        "action": "Testing", "reason": reason, "note": note, "type": "Normal",
        "regarding": {"apiVersion": "v1", "kind": "ConfigMap", "name": target, "namespace": "${ns}", "uid": "${ev1_uid}"},
    }


def _revisions(n: int):
    def f(r, ctx):
        rows = [ln.split()[0] for ln in r.out.strip().splitlines() if ln.split() and ln.split()[0].isdigit()]
        return len(rows) == n, f"{n} revisions in history" + ("" if len(rows) == n else f" (got {rows})")
    return f


def steps():
    return crd_steps() + [
        # API-level: scale subresource, pause/resume, restart annotation (no controllers needed).
        k("mk-deploy", "create", "-f", "-", stdin=deployment("rd1", replicas=2), checks=[has("deployment.apps/rd1 created")]),
        k("scale", "scale", "deployment/rd1", "--replicas=3", checks=[has("deployment.apps/rd1 scaled")]),
        k("get-scale", "get", "deployment", "rd1", "--subresource=scale", "-o", "json", parse="json",
          checks=[jp("kind", "Scale"), jp("apiVersion", "autoscaling/v1"), jp("spec.replicas", 3)], drop=["status"]),
        k("scale-precondition", "scale", "deployment/rd1", "--current-replicas=2", "--replicas=4", rc=1,
          checks=[err_has("Expected replicas to be 2, was 3")]),
        k("scale-dry-run", "scale", "deployment/rd1", "--replicas=9", "--dry-run=server", checks=[has("scaled (server dry run)")]),
        k("mk-widget", "create", "-f", "-", stdin=widget("rw1", replicas=1)),
        k("scale-crd", "scale", "skewwidget.${crdgroup}/rw1", "--replicas=5", checks=[has("skewwidget.${crdgroup}/rw1 scaled")]),
        k("get-scale-crd", "get", "skewwidget.${crdgroup}", "rw1", "--subresource=scale", "-o", "json", parse="json",
          checks=[jp("kind", "Scale"), jp("spec.replicas", 5)]),
        k("pause", "rollout", "pause", "deployment/rd1", checks=[has("deployment.apps/rd1 paused")]),
        k("pause-again", "rollout", "pause", "deployment/rd1", rc=1, checks=[err_has("already paused")]),
        k("paused-spec", "get", "deployment", "rd1", "-o", "jsonpath={.spec.paused}", checks=[lines_eq("true")]),
        k("resume", "rollout", "resume", "deployment/rd1", checks=[has("deployment.apps/rd1 resumed")]),
        k("resume-again", "rollout", "resume", "deployment/rd1", rc=1, checks=[err_has("is not paused")]),
        # Controller-driven history / undo / restart.
        k("history-1", "rollout", "history", "deployment/rd1", requires=CTRL, retry=60, checks=[has("REVISION", "CHANGE-CAUSE"), _revisions(1)]),
        k("set-image", "set", "image", "deployment/rd1", f"app={IMG_V2}", checks=[has("image updated")]),
        k("history-2", "rollout", "history", "deployment/rd1", requires=CTRL, retry=60, checks=[_revisions(2)]),
        k("history-revision", "rollout", "history", "deployment/rd1", "--revision=2", requires=CTRL, checks=[has(IMG_V2)]),
        k("undo", "rollout", "undo", "deployment/rd1", "--to-revision=1", requires=CTRL, checks=[has("deployment.apps/rd1 rolled back")]),
        k("undo-image", "get", "deployment", "rd1", "-o", "json", parse="json", requires=CTRL, retry=30, drop=["status"],
          checks=[jp(TEMPLATE_IMAGE, "${img_pause}")]),
        k("history-3", "rollout", "history", "deployment/rd1", requires=CTRL, retry=60, checks=[_revisions(2), has("3")]),
        k("undo-missing-revision", "rollout", "undo", "deployment/rd1", "--to-revision=42", rc=1, requires=CTRL, checks=[err_has("unable to find specified revision")]),
        k("restart", "rollout", "restart", "deployment/rd1", checks=[has("deployment.apps/rd1 restarted")]),
        k("restart-annotation", "get", "deployment", "rd1", "-o", "json", parse="json", drop=["status"],
          checks=[jp_true("spec.template.metadata.annotations", lambda a: "kubectl.kubernetes.io/restartedAt" in a, "restartedAt annotation set")]),
        # Until the controller observes the new generation, kubectl prints
        # "Waiting for deployment spec update to be observed..." without a name.
        k("status-no-watch", "rollout", "status", "deployment/rd1", "--watch=false", requires=CTRL, retry=30, compare="rc", checks=[has("rd1")]),
        k("status-wait", "rollout", "status", "deployment/rd1", "--timeout=240s", requires=NODES, timeout=250, compare="rc",
          filter=lambda t: t.strip().splitlines()[-1] + "\n", checks=[has('deployment "rd1" successfully rolled out')]),
        k("rs-owned", "get", "replicasets", "-l", "app=rd1", "-o", "json", parse="json", requires=CTRL, compare="rc",
          checks=[jp_true("items", lambda it: it and all(i["metadata"]["ownerReferences"][0]["name"] == "rd1" for i in it), "ReplicaSets owned by rd1")]),
        # Events: API-level objects plus controller / scheduler / kubelet emitted ones.
        k("mk-target", "create", "-f", "-", "-o", "json", parse="json", stdin=cm("ev1"), capture={"ev1_uid": cap_jp("metadata.uid")}),
        k("mk-event", "create", "-f", "-", stdin=_event("ev1.skew", "SkewTest", "hello from the harness", "ev1"),
          checks=[has("event.events.k8s.io/ev1.skew created")]),
        k("events-for", "events", "--for=configmap/ev1", checks=[has("SkewTest", "hello from the harness")]),
        k("events-core-v1", "get", "events", "--field-selector=involvedObject.name=ev1", "-o", "json", parse="json",
          checks=[jp("items[0].reason", "SkewTest"), jp("items[0].message", "hello from the harness")]),
        k("events-types-filter", "events", "--for=configmap/ev1", "--types=Warning", checks=[err_has("No events found")]),
        k("describe-cm", "describe", "configmap", "ev1", checks=[has("Events:", "SkewTest")]),
        bg_start("events-watch", "events", "--watch", "--for=configmap/ev1"),
        bg_wait("events-watch-initial", "events-watch", until=lambda t: "SkewTest" in t),
        k("mk-event-2", "create", "-f", "-", stdin=_event("ev1.skew2", "SkewTestTwo", "second", "ev1")),
        bg_wait("events-watch-new", "events-watch", until=lambda t: "SkewTestTwo" in t),
        bg_stop("events-watch-stop", "events-watch", compare="none", checks=[has("SkewTest", "SkewTestTwo")]),
        k("events-controller", "events", "--for=deployment/rd1", requires=CTRL, retry=60, compare="rc", checks=[has("ScalingReplicaSet")]),
        k("events-scheduler-kubelet", "events", "--types=Normal", requires=NODES, retry=120, compare="rc", checks=[has("Scheduled", "Started")]),
        k("describe-deployment", "describe", "deployment", "rd1", compare="rc", checks=[has("Name:", "rd1", "Replicas:", "StrategyType:")]),
        k("describe-deployment-events", "describe", "deployment", "rd1", requires=CTRL, compare="rc", retry=30, checks=[has("ScalingReplicaSet")]),
        k("scale-to-zero", "scale", "deployment/rd1", "--replicas=0", checks=[has("scaled")]),
        k("pods-gone", "get", "pods", "-l", "app=rd1", "-o", "name", requires=CTRL, retry=120, checks=[lines_eq()]),
    ]
