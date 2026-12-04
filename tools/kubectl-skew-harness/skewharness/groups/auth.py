from __future__ import annotations

import base64
import json
from pathlib import Path

from ..dsl import cap_re, cm, err_has, has, jp, jp_has, k, lines_eq, py
from ..engine import Res

SA = "system:serviceaccount:${ns}:reader"


def _claims(var: str):
    def f(ctx) -> Res:
        tok = ctx.vars[var]
        payload = tok.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        k8s = claims.get("kubernetes.io", {})
        out = {
            "sub": claims.get("sub"),
            "lifetime": claims.get("exp", 0) - claims.get("iat", 0),
            "has_nbf": "nbf" in claims,
            "aud": claims.get("aud"),
            "serviceaccount": k8s.get("serviceaccount", {}).get("name"),
            "namespace": k8s.get("namespace"),
        }
        return Res(0, json.dumps(out), data=out)
    return f


def _token_kubeconfig(ctx) -> Res:
    """A kubeconfig with only the server, its CA and the reader's bearer token."""
    raw = ctx.run_kubectl("config", "view", "--raw", "--minify", "--flatten", "-o", "json", check=True)
    cfg = json.loads(raw.out)
    cfg["users"] = [{"name": "reader", "user": {"token": ctx.vars["token"]}}]
    cfg["contexts"][0]["context"]["user"] = "reader"
    p = Path(ctx.work) / "reader.kubeconfig"
    p.write_text(json.dumps(cfg))
    p.chmod(0o600)
    ctx.vars["reader_kc"] = str(p)
    return Res(0)


def _ssar(verb: str, resource: str) -> dict:
    return {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
            "spec": {"resourceAttributes": {"namespace": "${ns}", "verb": verb, "resource": resource}}}


def _role(name: str) -> dict:
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": name, "namespace": "${ns}"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}]}


DROP_EXTRA = ["status.userInfo.extra"]


def steps():
    return [
        k("mk-sa", "create", "serviceaccount", "reader", checks=[has("serviceaccount/reader created")]),
        k("mk-role", "create", "role", "cm-reader", "--verb=get,list,watch", "--resource=configmaps", checks=[has("role.rbac.authorization.k8s.io/cm-reader created")]),
        k("mk-rolebinding", "create", "rolebinding", "reader-cm", "--role=cm-reader", "--serviceaccount=${ns}:reader",
          checks=[has("rolebinding.rbac.authorization.k8s.io/reader-cm created")]),
        k("mk-cm", "create", "-f", "-", stdin=cm("ac1", {"k": "v"})),
        # can-i (SelfSubjectAccessReview / SubjectAccessReview via impersonation)
        k("can-i-admin", "auth", "can-i", "list", "configmaps", checks=[lines_eq("yes")]),
        k("can-i-admin-everything", "auth", "can-i", "*", "*", "--all-namespaces", checks=[lines_eq("yes")]),
        k("can-i-sa-list", "auth", "can-i", "list", "configmaps", "--as=" + SA, checks=[lines_eq("yes")]),
        k("can-i-sa-get-named", "auth", "can-i", "get", "configmaps/ac1", "--as=" + SA, checks=[lines_eq("yes")]),
        k("can-i-sa-delete", "auth", "can-i", "delete", "configmaps", "--as=" + SA, rc=1, checks=[lines_eq("no")]),
        k("can-i-sa-secrets", "auth", "can-i", "list", "secrets", "--as=" + SA, rc=1, checks=[lines_eq("no")]),
        k("can-i-sa-exec", "auth", "can-i", "create", "pods", "--subresource=exec", "--as=" + SA, rc=1, checks=[lines_eq("no")]),
        k("can-i-sa-impersonate", "auth", "can-i", "impersonate", "users", "--as=" + SA, rc=1, checks=[lines_eq("no")]),
        k("can-i-quiet", "auth", "can-i", "delete", "configmaps", "--as=" + SA, "--quiet", rc=1, checks=[lines_eq()]),
        k("can-i-list", "auth", "can-i", "--list", "--as=" + SA, checks=[has("configmaps", "[get list watch]", "selfsubjectreviews.authentication.k8s.io")]),
        k("can-i-list-json", "auth", "can-i", "--list", "--as=" + SA, "-o", "json", parse="json", min_minor=37, rc=None, compare="rc"),
        k("ssar-create", "create", "-f", "-", "-o", "json", parse="json", stdin=_ssar("list", "configmaps"),
          checks=[jp("status.allowed", True)]),
        # whoami (SelfSubjectReview). `extra` carries per-credential ids, so it is dropped.
        k("whoami-admin", "auth", "whoami", "-o", "json", parse="json", drop=DROP_EXTRA,
          checks=[jp("kind", "SelfSubjectReview"), jp_has("status.userInfo.groups", "system:authenticated")]),
        k("whoami-as-sa", "auth", "whoami", "--as=" + SA, "-o", "json", parse="json", drop=DROP_EXTRA,
          checks=[jp("status.userInfo.username", SA), jp_has("status.userInfo.groups", "system:serviceaccounts:${ns}")]),
        k("whoami-as-user-groups", "auth", "whoami", "--as=jane", "--as-group=devs", "--as-group=qa", checks=[has("jane", "devs", "qa")]),
        # TokenRequest (kubectl create token) and bearer-token authentication.
        k("create-token", "create", "token", "reader", "--duration=10m", capture={"token": cap_re(r"(eyJ\S+)")}, checks=[has("eyJ")]),
        py("token-claims", _claims("token"), parse="json", filter=lambda d: {k_: v for k_, v in d.items() if k_ != "aud"},
           checks=[jp("sub", SA), jp("lifetime", 600), jp("serviceaccount", "reader"), jp("namespace", "${ns}")]),
        k("create-token-audience", "create", "token", "reader", "--audience=skew-test", "--duration=10m", capture={"token_aud": cap_re(r"(eyJ\S+)")}),
        py("token-audience-claims", _claims("token_aud"), parse="json", checks=[jp("aud", ["skew-test"])]),
        k("create-token-missing-sa", "create", "token", "nobody", rc=1, checks=[err_has('serviceaccounts "nobody" not found')]),
        py("reader-kubeconfig", _token_kubeconfig, compare="none", parse="none"),
        k("token-whoami", "auth", "whoami", "-o", "json", parse="json", kubeconfig="reader_kc", drop=DROP_EXTRA,
          checks=[jp("status.userInfo.username", SA)]),
        k("token-get-allowed", "get", "configmap", "ac1", "-o", "name", kubeconfig="reader_kc", checks=[lines_eq("configmap/ac1")]),
        k("token-delete-forbidden", "delete", "configmap", "ac1", kubeconfig="reader_kc", rc=1,
          checks=[err_has("Forbidden", f'User "{SA}" cannot delete resource "configmaps" in API group "" in the namespace "${{ns}}"')]),
        k("token-secrets-forbidden", "get", "secrets", kubeconfig="reader_kc", rc=1, checks=[err_has("cannot list resource \"secrets\"")]),
        k("token-impersonation-denied", "get", "configmaps", "--as=jane", kubeconfig="reader_kc", rc=1,
          checks=[err_has("Forbidden", "impersonate")]),
        k("bad-token", "get", "configmaps", "--token=not-a-real-token", kubeconfig="reader_kc", rc=1, checks=[err_has("Unauthorized")]),
        # Impersonation as admin is evaluated against the impersonated identity.
        k("as-nobody-forbidden", "get", "configmaps", "--as=nobody", rc=1, checks=[err_has('User "nobody" cannot list resource "configmaps"')]),
        k("as-nobody-masters", "get", "configmap", "ac1", "--as=nobody", "--as-group=system:masters", "-o", "name", checks=[lines_eq("configmap/ac1")]),
        k("as-uid", "auth", "whoami", "--as=jane", "--as-uid=1234", "-o", "json", parse="json", drop=DROP_EXTRA, checks=[jp("status.userInfo.uid", "1234")]),
        # --as-user-extra (Impersonate-Extra-*): only the impersonated extras reach the request, so `extra` is compared whole.
        k("as-user-extra", "auth", "whoami", "--as=jane", "--as-user-extra=reason=testing", "--as-user-extra=reason=second",
          "--as-user-extra=team=skew", "-o", "json", parse="json",
          checks=[jp("status.userInfo.username", "jane"), jp("status.userInfo.extra", {"reason": ["testing", "second"], "team": ["skew"]})]),
        k("as-user-extra-denied", "get", "configmaps", "--as=" + SA, "--as-user-extra=reason=x", kubeconfig="reader_kc", rc=1,
          checks=[err_has("Forbidden", "cannot impersonate resource")]),
        # auth reconcile
        k("reconcile-create", "auth", "reconcile", "-f", "-", stdin=_role("reconciled"), checks=[has("role.rbac.authorization.k8s.io/reconciled reconciled")]),
        k("reconcile-again", "auth", "reconcile", "-f", "-", stdin=_role("reconciled"), checks=[has("reconciled")]),
        k("reconcile-verify", "get", "role", "reconciled", "-o", "json", parse="json", checks=[jp("rules[0].verbs", ["get", "list"])]),
    ]

