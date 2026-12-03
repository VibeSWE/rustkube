from __future__ import annotations

from ..dsl import (
    cm,
    deployment,
    err_has,
    has,
    http,
    jp,
    jp_absent,
    jp_true,
    k,
    lacks,
    lines_eq,
    py,
)
from .apply_client import _write


def _owner(manager: str, field: str):
    """managedFields entry for `manager` owns data.<field>."""
    def pred(mfs):
        return any(m.get("manager") == manager and f"f:{field}" in (m.get("fieldsV1", {}).get("f:data") or {}) for m in mfs)
    return jp_true("metadata.managedFields", pred, f"{manager} owns .data.{field}")


def _not_owner(manager: str, field: str):
    def pred(mfs):
        return not any(m.get("manager") == manager and f"f:{field}" in (m.get("fieldsV1", {}).get("f:data") or {}) for m in mfs)
    return jp_true("metadata.managedFields", pred, f"{manager} no longer owns .data.{field}")


def steps():
    return [
        py("files", _write({
            "s1.json": cm("s1", {"a": "1", "b": "2"}),
            "s1-other.json": cm("s1", {"a": "other"}),
            "s1-b-only.json": cm("s1", {"b": "2"}),
            "s1-empty.json": cm("s1", {}),
            "s1-changed.json": cm("s1", {"b": "3"}),
            "m1-v1.json": cm("m1", {"x": "1", "y": "2"}),
            "m1-v2.json": cm("m1", {"x": "1"}),
            "bad.json": {**cm("bad"), "bogus": True},
            "dep.json": deployment("sd1", replicas=0),
        }), compare="none", parse="none"),
        k("ssa-create", "apply", "--server-side", "-f", "${work}/s1.json", checks=[has("configmap/s1 serverside-applied")]),
        k("ssa-managed-fields", "get", "configmap", "s1", "-o", "json", "--show-managed-fields", parse="json",
          checks=[jp("metadata.managedFields[0].manager", "kubectl"), jp("metadata.managedFields[0].operation", "Apply"),
                  jp("metadata.managedFields[0].fieldsType", "FieldsV1"), _owner("kubectl", "a"),
                  jp_absent("metadata.annotations")]),
        # managedFields are stored but hidden by `kubectl get` unless --show-managed-fields.
        k("ssa-managed-fields-hidden", "get", "configmap", "s1", "-o", "json", parse="json",
          checks=[jp_absent("metadata.managedFields"), jp("data", {"a": "1", "b": "2"})]),
        k("ssa-managed-fields-hidden-yaml", "get", "configmap", "s1", "-o", "yaml", checks=[lacks("managedFields"), has("name: s1")]),
        k("ssa-managed-fields-shown-yaml", "get", "configmap", "s1", "-o", "yaml", "--show-managed-fields", checks=[has("managedFields:", "manager: kubectl", "operation: Apply")]),
        http("ssa-managed-fields-raw", "/api/v1/namespaces/${ns}/configmaps/s1",
             checks=[jp("status", 200), jp_true("body.metadata.managedFields", lambda m: any(x.get("manager") == "kubectl" for x in m), "API returns managedFields")]),
        k("ssa-reapply", "apply", "--server-side", "-f", "${work}/s1.json", checks=[has("configmap/s1 serverside-applied")]),
        k("ssa-conflict", "apply", "--server-side", "--field-manager=other", "-f", "${work}/s1-other.json", rc=1,
          checks=[err_has("Apply failed with 1 conflict", 'conflict with "kubectl"', ".data.a")]),
        k("ssa-force-conflicts", "apply", "--server-side", "--field-manager=other", "--force-conflicts", "-f", "${work}/s1-other.json",
          checks=[has("configmap/s1 serverside-applied")]),
        k("ssa-force-verify", "get", "configmap", "s1", "-o", "json", "--show-managed-fields", parse="json",
          checks=[jp("data", {"a": "other", "b": "2"}), _owner("other", "a"), _not_owner("kubectl", "a"), _owner("kubectl", "b")]),
        k("ssa-shared-ownership", "apply", "--server-side", "--field-manager=third", "-f", "${work}/s1-b-only.json",
          checks=[has("serverside-applied")]),
        k("ssa-shared-verify", "get", "configmap", "s1", "-o", "json", "--show-managed-fields", parse="json", checks=[_owner("kubectl", "b"), _owner("third", "b")]),
        k("ssa-release-field", "apply", "--server-side", "-f", "${work}/s1-empty.json", checks=[has("serverside-applied")]),
        k("ssa-release-verify", "get", "configmap", "s1", "-o", "json", "--show-managed-fields", parse="json",
          checks=[jp("data", {"a": "other", "b": "2"}), _not_owner("kubectl", "b"), _owner("third", "b")]),
        k("ssa-remove-field", "apply", "--server-side", "--field-manager=third", "-f", "${work}/s1-empty.json", checks=[has("serverside-applied")]),
        k("ssa-remove-verify", "get", "configmap", "s1", "-o", "json", parse="json", checks=[jp("data", {"a": "other"})]),
        k("ssa-diff-changed", "diff", "--server-side", "--field-manager=other", "--force-conflicts", "-f", "${work}/s1-changed.json", rc=1,
          checks=[has("+  b: \"3\"")]),
        k("ssa-diff-unchanged", "diff", "--server-side", "--field-manager=other", "-f", "${work}/s1-other.json", checks=[lines_eq()]),
        k("ssa-dry-run", "apply", "--server-side", "--field-manager=other", "--dry-run=server", "-f", "${work}/s1-changed.json", "-o", "json", parse="json",
          checks=[jp("data", {"b": "3"})]),
        k("ssa-dry-run-not-persisted", "get", "configmap", "s1", "-o", "jsonpath={.data}", checks=[lines_eq('{"a":"other"}')]),
        k("ssa-strict-validation", "apply", "--server-side", "-f", "${work}/bad.json", rc=1, checks=[err_has("bogus")]),
        k("ssa-deployment", "apply", "--server-side", "-f", "${work}/dep.json", checks=[has("deployment.apps/sd1 serverside-applied")]),
        k("ssa-deployment-defaults", "get", "deployment", "sd1", "-o", "json", parse="json", drop=["status"],
          checks=[jp("spec.strategy.type", "RollingUpdate"), jp("spec.template.spec.dnsPolicy", "ClusterFirst"),
                  jp("spec.template.spec.containers[0].terminationMessagePath", "/dev/termination-log")]),
        # Client-side apply -> server-side apply migration (kubectl upgrades CSA managedFields).
        k("migrate-csa-create", "apply", "-f", "${work}/m1-v1.json", checks=[has("configmap/m1 created")]),
        k("migrate-csa-managers", "get", "configmap", "m1", "-o", "json", "--show-managed-fields", parse="json",
          checks=[jp("metadata.managedFields[0].manager", "kubectl-client-side-apply"), jp("metadata.managedFields[0].operation", "Update")]),
        k("migrate-to-ssa", "apply", "--server-side", "-f", "${work}/m1-v2.json", checks=[has("configmap/m1 serverside-applied")]),
        k("migrate-verify", "get", "configmap", "m1", "-o", "json", "--show-managed-fields", parse="json",
          checks=[jp("data", {"x": "1"}), jp_true("metadata.managedFields", lambda m: sorted((x["manager"], x["operation"]) for x in m) == [("kubectl", "Apply"), ("kubectl-last-applied", "Apply")],
                                                     "CSA manager migrated to kubectl + kubectl-last-applied (both Apply)")]),
        k("migrate-back-to-csa", "apply", "-f", "${work}/m1-v1.json", rc=None, compare="full"),
    ]
