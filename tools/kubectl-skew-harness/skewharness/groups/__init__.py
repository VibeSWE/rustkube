"""Capability-group registry.

Group names match the build-graph gates: ``<name>`` -> ``test-kubectl-<name>``
(``helm`` -> ``helm-chart-installs``). Every step declares the cluster features
it needs (``api`` / ``controllers`` / ``nodes``), so the same group runs against
a bare API server, an API server + controller-manager, or a full cluster, and
the transcript records which steps were skipped for the active profile.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ..dsl import API, CTRL
from ..engine import Step


@dataclass(frozen=True)
class Group:
    name: str
    short: str  # namespace / CRD-group fragment (<= 8 chars)
    node: str  # build-graph node this group gates
    summary: str
    build: Callable[[], list[Step]]
    client: str = "kubectl"  # kubectl: run once per kubectl minor; helm: once per helm major
    pod_lifecycle: bool = False
    uses_crd: bool = False
    requires: frozenset = API  # added to every step's own requirements


def _registry() -> dict[str, Group]:
    from . import (
        apply_client,
        apply_ssa,
        auth,
        crud,
        discovery,
        exec_attach_cp,
        helm,
        logs,
        patch_edit,
        port_forward_proxy,
        rollout_scale_events,
        table_negotiation,
        watch,
    )

    groups = [
        Group("discovery", "disc", "test-kubectl-discovery", "version, api-versions, api-resources, explain, /api /apis /openapi/v3, aggregated discovery + ETag, /openapi/v2, CRD discovery refresh", discovery.steps, uses_crd=True),
        Group("crud", "crud", "test-kubectl-crud", "create/get/list/replace/delete, output formats, selectors, chunked lists, field validation, cascade", crud.steps),
        Group("watch", "watch", "test-kubectl-watch", "get -w event order, raw watch resume from RV, WatchList bookmarks, kubectl wait", watch.steps, uses_crd=True),
        Group("table-and-negotiation", "tbl", "test-kubectl-table-and-negotiation", "server-side Table printing, PartialObjectMetadata, protobuf / 406 / gzip negotiation", table_negotiation.steps, uses_crd=True),
        Group("patch-edit", "patch", "test-kubectl-patch-edit", "json/merge/strategic patch, --subresource status/scale, edit round-trip + retry, label/annotate/set", patch_edit.steps, uses_crd=True),
        Group("apply-client", "capply", "test-kubectl-apply-client", "client-side 3-way apply, diff, view-last-applied, apply -k, standalone kustomize, prune", apply_client.steps),
        Group("apply-ssa", "ssa", "test-kubectl-apply-ssa", "server-side apply conflicts, --force-conflicts, CSA->SSA migration, diff --server-side", apply_ssa.steps),
        Group("auth", "auth", "test-kubectl-auth", "auth can-i (+--list), whoami, create token, token auth, impersonation, reconcile", auth.steps),
        Group("helm", "helm", "helm-chart-installs", "helm install --wait / upgrade / rollback / uninstall of a multi-Deployment chart, release Secrets, GC", helm.steps, client="helm", requires=CTRL),
        Group("logs", "logs", "test-kubectl-logs", "logs -c/--tail/--since/--timestamps/--previous/-f, follow across rotation", logs.steps, pod_lifecycle=True),
        Group("exec-attach-cp", "exec", "test-kubectl-exec-attach-cp", "exec rc/stdin half-close/TTY resize over WebSocket and SPDY, attach, cp 100 MiB", exec_attach_cp.steps, pod_lifecycle=True),
        Group("port-forward-proxy", "pfwd", "test-kubectl-port-forward-proxy", "kubectl proxy, port-forward pod/svc/deploy (WS + SPDY, concurrent streams), services/pods proxy", port_forward_proxy.steps, pod_lifecycle=True),
        Group("rollout-scale-events", "roll", "test-kubectl-rollout-scale-events", "rollout history/undo/restart/pause/status, scale subresource, events, describe", rollout_scale_events.steps, pod_lifecycle=True, uses_crd=True),
    ]
    return {g.name: g for g in groups}


GROUPS = _registry()
