"""Unit tests for normalisation and diffing (stdlib unittest; pytest-compatible).

    python3 -m unittest discover -s tools/kubectl-skew-harness/tests
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from skewharness.diffing import diff_step, diff_transcripts, json_diff, text_diff
from skewharness.dsl import get_path
from skewharness.groups import GROUPS
from skewharness.normalize import Normalizer, normalize_tables, parse_json_stream

UID_A = "0b6f6c55-3a6f-4c1e-9d7e-1f2a3b4c5d6e"
UID_B = "9f8e7d6c-5b4a-4321-8fed-cba987654321"


def cm(uid=UID_A, rv="4711", ts="2026-12-03T19:06:25Z", ns="rk-skew-crud-137"):
    return {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {
            "name": "cm1", "namespace": ns, "uid": uid, "resourceVersion": rv, "creationTimestamp": ts,
            "managedFields": [{"manager": "kubectl-create", "operation": "Update", "apiVersion": "v1", "time": ts,
                               "fieldsType": "FieldsV1", "fieldsV1": {"f:data": {"f:a": {}}}}],
        },
        "data": {"a": "1"},
    }


class JsonNormalisation(unittest.TestCase):
    def norm(self):
        return Normalizer([("rk-skew-crud-137", "<ns>")])

    def test_uid_rv_timestamps_namespace(self):
        out = self.norm().json(cm())
        m = out["metadata"]
        self.assertEqual(m["uid"], "<uid:1>")
        self.assertEqual(m["resourceVersion"], "<rv>")
        self.assertEqual(m["creationTimestamp"], "<timestamp>")
        self.assertEqual(m["namespace"], "<ns>")
        self.assertEqual(m["managedFields"][0]["time"], "<timestamp>")
        # Everything else in managedFields is kept: it is part of the SSA contract.
        self.assertEqual(m["managedFields"][0]["fieldsV1"], {"f:data": {"f:a": {}}})
        self.assertEqual(m["managedFields"][0]["manager"], "kubectl-create")
        self.assertEqual(out["data"], {"a": "1"})

    def test_two_servers_normalise_identically(self):
        upstream = cm(uid=UID_A, rv="812", ts="2026-12-03T19:06:25Z", ns="rk-skew-crud-137")
        rustkube = cm(uid=UID_B, rv="1000000000042", ts="2027-01-01T00:00:00.123456Z", ns="ci-crud-137")
        a = Normalizer([("rk-skew-crud-137", "<ns>")]).json(upstream)
        b = Normalizer([("ci-crud-137", "<ns>")]).json(rustkube)
        self.assertEqual(json_diff(a, b), [])

    def test_uid_identity_preserved_across_references_and_steps(self):
        n = self.norm()
        owner = n.json(cm(uid=UID_A))
        dep = n.json({"metadata": {"uid": UID_B, "ownerReferences": [{"kind": "ConfigMap", "name": "cm1", "uid": UID_A}]}})
        self.assertEqual(owner["metadata"]["uid"], "<uid:1>")
        self.assertEqual(dep["metadata"]["uid"], "<uid:2>")
        self.assertEqual(dep["metadata"]["ownerReferences"][0]["uid"], "<uid:1>")
        # The same uid printed in text later keeps its number.
        self.assertIn("<uid:1>", n.text(f"uid: {UID_A}\n"))

    def test_rv_rank_mode_preserves_order_not_value(self):
        events = [{"type": "ADDED", "object": {"metadata": {"resourceVersion": "100"}}},
                  {"type": "MODIFIED", "object": {"metadata": {"resourceVersion": "205"}}},
                  {"type": "DELETED", "object": {"metadata": {"resourceVersion": "999"}}}]
        out = self.norm().docs(events, rv_mode="rank")
        self.assertEqual([e["object"]["metadata"]["resourceVersion"] for e in out], ["RV#1", "RV#2", "RV#3"])
        big = [{"object": {"metadata": {"resourceVersion": str(10**12 + i)}}} for i in (5, 9, 70)]
        self.assertEqual([e["object"]["metadata"]["resourceVersion"] for e in self.norm().docs(big)], ["RV#1", "RV#2", "RV#3"])

    def test_server_generated_values(self):
        svc = {"spec": {"clusterIP": "10.43.12.7", "clusterIPs": ["10.43.12.7"], "ports": [{"port": 80, "nodePort": 31234}]},
               "status": {"podIP": "10.42.0.5", "podIPs": [{"ip": "10.42.0.5"}], "hostIP": "192.168.1.2",
                          "containerStatuses": [{"containerID": "containerd://abc", "imageID": "sha256:def"}]}}
        out = self.norm().json(svc)
        self.assertEqual(out["spec"]["clusterIP"], "<ip>")
        self.assertEqual(out["spec"]["clusterIPs"], ["<ip>"])
        self.assertEqual(out["spec"]["ports"][0], {"port": 80, "nodePort": "<port>"})
        self.assertEqual(out["status"]["podIPs"], [{"ip": "<ip>"}])
        self.assertEqual(out["status"]["hostIP"], "<ip>")
        self.assertEqual(out["status"]["containerStatuses"][0], {"containerID": "<container-id>", "imageID": "<image-id>"})
        headless = self.norm().json({"spec": {"clusterIP": "None"}})
        self.assertEqual(headless["spec"]["clusterIP"], "None")

    def test_deterministic_defaults_are_kept(self):
        pod = {"spec": {"dnsPolicy": "ClusterFirst", "restartPolicy": "Always", "schedulerName": "default-scheduler",
                        "containers": [{"terminationMessagePath": "/dev/termination-log", "imagePullPolicy": "IfNotPresent"}]}}
        self.assertEqual(self.norm().json(pod), pod)

    def test_generated_names_and_hashes(self):
        n = self.norm()
        pod = {"metadata": {"name": "web-7d9c8b6f4-x2kqp", "generateName": "web-7d9c8b6f4-", "labels": {"pod-template-hash": "7d9c8b6f4"}}}
        out = n.json(pod)
        self.assertEqual(out["metadata"]["labels"]["pod-template-hash"], "<hash>")
        self.assertEqual(out["metadata"]["name"], "web-<hash>-<rand>")
        self.assertIn("pod/web-<hash>-<rand>", n.text("pod/web-7d9c8b6f4-x2kqp\n"))
        self.assertEqual(Normalizer().text("replicaset.apps/web-5d4c7b9f8 scaled\n").strip(), "replicaset.apps/web-<hash> scaled")

    def test_last_applied_annotation_is_normalised_inside(self):
        inner = json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "a", "namespace": "rk-skew-crud-137"}, "data": {"a": "1"}})
        out = self.norm().json({"metadata": {"annotations": {"kubectl.kubernetes.io/last-applied-configuration": inner + "\n"}}})
        got = json.loads(out["metadata"]["annotations"]["kubectl.kubernetes.io/last-applied-configuration"])
        self.assertEqual(got["metadata"]["namespace"], "<ns>")

    def test_drop_paths_apply_to_list_items(self):
        lst = {"kind": "List", "items": [{"metadata": {"name": "x"}, "status": {"replicas": 1}}]}
        out = self.norm().json(lst, drop=["status"])
        self.assertNotIn("status", out["items"][0])

    def test_managed_fields_set_keys_and_sa_volumes(self):
        mf = {"metadata": {"managedFields": [{"fieldsV1": {"f:status": {"f:podIPs": {'k:{"ip":"10.42.0.134"}': {".": {}}}}}}]},
              "spec": {"volumes": [{"name": "kube-api-access-8zp2l"}]}}
        out = self.norm().json(mf)
        self.assertEqual(list(out["metadata"]["managedFields"][0]["fieldsV1"]["f:status"]["f:podIPs"]), ['k:{"ip":"<ip>"}'])
        self.assertEqual(out["spec"]["volumes"][0]["name"], "kube-api-access-<rand>")

    def test_jwt_and_continue(self):
        out = self.norm().json({"status": {"token": "eyJhbGciOi.eyJzdWIiOi.c2ln"}, "metadata": {"continue": "eyJ2IjoibWV0YS5r"}})
        self.assertEqual(out["status"]["token"], "<token>")
        self.assertEqual(out["metadata"]["continue"], "<continue>")
        self.assertEqual(self.norm().text("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig-_x\n"), "<jwt>\n")


class TextNormalisation(unittest.TestCase):
    def test_yaml_lines(self):
        y = ('metadata:\n  creationTimestamp: "2026-12-03T19:06:25Z"\n  resourceVersion: "4711"\n'
             f"  uid: {UID_A}\n  namespace: rk-x\n")
        out = Normalizer([("rk-x", "<ns>")]).text(y)
        self.assertEqual(out, 'metadata:\n  creationTimestamp: "<timestamp>"\n  resourceVersion: "<rv>"\n  uid: <uid:1>\n  namespace: <ns>\n')

    def test_table_age_column_and_realignment(self):
        a = "NAME   DATA   AGE\ncm1    2      5s\ncm2    1      12m\n"
        b = "NAME   DATA   AGE\ncm1    2      3d4h\ncm2    1      0s\n"
        self.assertEqual(Normalizer().text(a), Normalizer().text(b))
        self.assertIn("<age>", Normalizer().text(a))

    def test_table_rerender_is_identity_for_stable_columns(self):
        t = "NAME           TYPE     DATA   AGE\nverylongname   Opaque   1      <age>\nx              Opaque   10     <age>\n"
        self.assertEqual(normalize_tables(t), t)

    def test_cluster_ip_column(self):
        t = "NAME   TYPE        CLUSTER-IP     EXTERNAL-IP   PORT(S)   AGE\nts1    ClusterIP   10.43.120.17   <none>        80/TCP    1s\n"
        out = Normalizer().text(t)
        self.assertIn("<ip>", out)
        self.assertNotIn("10.43", out)

    def test_describe_events_table_and_rfc1123(self):
        d = ("Start Time:   Thu, 03 Dec 2026 19:06:25 +0000\nEvents:\n"
             "  Type    Reason  Age   From     Message\n  ----    ------  ----  ----     -------\n"
             "  Normal  Pulled  10s   kubelet  pulled\n")
        out = Normalizer().text(d)
        self.assertIn("<timestamp>", out)
        self.assertIn("<age>", out)
        self.assertNotIn("10s", out)

    def test_helm_and_go_time_formats(self):
        out = Normalizer().text("LAST DEPLOYED: Thu Dec  3 19:06:25 2026\nupdated: 2026-12-03 19:06:25.123456789 +0000 UTC\n")
        self.assertEqual(out, "LAST DEPLOYED: <timestamp>\nupdated: <timestamp>\n")

    def test_kubectl_diff_tmp_dirs_and_ports(self):
        out = Normalizer().text("diff -u -N /tmp/x/LIVE-123456/v1.ConfigMap.ns.a1 /tmp/x/MERGED-98765/v1.ConfigMap.ns.a1\n"
                                "Forwarding from 127.0.0.1:41234 -> 8080\n")
        self.assertEqual(out, "diff -u -N <tmp>/LIVE/v1.ConfigMap.ns.a1 <tmp>/MERGED/v1.ConfigMap.ns.a1\nForwarding from 127.0.0.1:<port> -> 8080\n")

    def test_substitutions_do_not_break_table_alignment(self):
        # Two runs: different IP widths, namespace names and ages -> identical text.
        a = ("NAME   TYPE        CLUSTER-IP     EXTERNAL-IP   PORT(S)   AGE   SELECTOR\n"
             "ts1    ClusterIP   10.43.120.17   <none>        80/TCP    1s    app=ts1\n")
        b = ("NAME   TYPE        CLUSTER-IP   EXTERNAL-IP   PORT(S)   AGE    SELECTOR\n"
             "ts1    ClusterIP   10.43.1.7    <none>        80/TCP    12m    app=ts1\n")
        self.assertEqual(Normalizer().text(a), Normalizer().text(b))
        n1 = Normalizer([("rk-skew-tbl-137", "<ns>")]).text("NAME              STATUS   AGE\nrk-skew-tbl-137   Active   2s\n")
        n2 = Normalizer([("ci-tbl-137", "<ns>")]).text("NAME         STATUS   AGE\nci-tbl-137   Active   4s\n")
        self.assertEqual(n1, n2)
        self.assertEqual(n1, "NAME   STATUS   AGE\n<ns>   Active   <age>\n")

    def test_headless_table_filter(self):
        from skewharness.normalize import headless_table
        self.assertEqual(headless_table("t1    2     1s\nt2    1     13m\n"), "t1   2   <age>\nt2   1   <age>\n")

    def test_json_table_age_cells(self):
        t = {"kind": "Table", "columnDefinitions": [{"name": "Name"}, {"name": "Data"}, {"name": "Age"}], "rows": [{"cells": ["cm1", 2, "3s"]}]}
        self.assertEqual(Normalizer().json({"body": t})["body"]["rows"][0]["cells"], ["cm1", 2, "<age>"])

    def test_edit_temp_file_and_diff_header_times(self):
        out = Normalizer().text("You can run `kubectl replace -f /w/tmp/kubectl-edit-1762352786.json` to try\n"
                                "--- /w/LIVE-1/v1.ConfigMap.ns.a1\t2026-12-03 19:45:25.797409467 +0000\n")
        self.assertEqual(out, "You can run `kubectl replace -f /w/tmp/kubectl-edit-<n>.json` to try\n--- <tmp>/LIVE/v1.ConfigMap.ns.a1\t<timestamp>\n")

    def test_versions_are_not_mistaken_for_ips(self):
        self.assertEqual(Normalizer().text("Client Version: v1.37.3\n"), "Client Version: v1.37.3\n")


class Diffing(unittest.TestCase):
    def test_json_diff_paths(self):
        d = json_diff({"a": {"b": [1, 2]}, "c": 1}, {"a": {"b": [1, 3]}, "d": 1})
        self.assertEqual(d, ["/a/b/1: expected 2 got 3", '/c: expected 1 got <missing>', '/d: expected <missing> got 1'])

    def test_text_diff(self):
        self.assertEqual(text_diff("x\n", "x\n", "s"), [])
        self.assertTrue(any(line.startswith("-y") for line in text_diff("x\ny\n", "x\nz\n", "s")))

    def test_step_compare_modes(self):
        exp = {"id": "s", "rc": 0, "stdout": "a", "stderr": "warn", "compare": "full", "status": "pass"}
        self.assertEqual(diff_step(exp, {**exp}), [])
        self.assertTrue(diff_step(exp, {**exp, "stderr": "other"}))
        so = {**exp, "compare": "stdout"}
        self.assertEqual(diff_step(so, {**so, "stderr": "other"}), [])
        rc = {**exp, "compare": "rc"}
        self.assertEqual(diff_step(rc, {**rc, "stdout": "b"}), [])
        self.assertEqual(diff_step(rc, {**rc, "rc": 1}), ["rc: expected 0 got 1"])
        # A different compare mode means a different harness version: reported.
        self.assertTrue(diff_step(exp, so))

    def test_transcript_missing_steps(self):
        e = {"steps": [{"id": "a", "rc": 0}, {"id": "b", "rc": 0}]}
        a = {"steps": [{"id": "a", "rc": 0}, {"id": "c", "rc": 0}]}
        self.assertEqual(diff_transcripts(e, a), ["[b] missing from actual", "[c] unexpected step"])


class Misc(unittest.TestCase):
    def test_json_stream(self):
        self.assertEqual(parse_json_stream('{"a":1}\n{"b":\n 2}{"c":3}'), [{"a": 1}, {"b": 2}, {"c": 3}])

    def test_get_path(self):
        o = {"items": [{"metadata": {"name": "x", "annotations": {"a.b/c": "v"}}}, {"metadata": {"name": "y"}}]}
        self.assertEqual(get_path(o, "items[1].metadata.name"), "y")
        self.assertEqual(get_path(o, "items[*].metadata.name"), ["x", "y"])
        self.assertEqual(get_path(o, "items[0].metadata.annotations.a\\.b/c"), "v")
        self.assertEqual(get_path([{"n": 1}], "[0].n"), 1)

    def test_group_names_match_build_graph(self):
        expected = {"discovery", "crud", "watch", "table-and-negotiation", "patch-edit", "apply-client", "apply-ssa", "auth", "helm",
                    "logs", "exec-attach-cp", "port-forward-proxy", "rollout-scale-events"}
        self.assertEqual(set(GROUPS), expected)
        graph = Path(__file__).resolve().parents[3] / "docs" / "build-graph" / "graph.yaml"
        if graph.exists():
            text = graph.read_text()
            for g in GROUPS.values():
                self.assertIn(f"- id: {g.node}\n", text, g.node)

    def test_step_ids_unique(self):
        for g in GROUPS.values():
            ids = [s.id for s in g.build()]
            self.assertEqual(len(ids), len(set(ids)), f"{g.name}: duplicate step ids {[i for i in ids if ids.count(i) > 1]}")


if __name__ == "__main__":
    unittest.main()
