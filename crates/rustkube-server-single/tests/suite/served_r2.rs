//! Served-surface R2: what clients can read and store through the kinds the
//! shipped server newly serves, exercised through [`SingleNodeServer::start`]
//! (the construction path of the release binary's `main`) over HTTPS.

use rustkube_server_single::AgentJoin;
use rustkube_server_single::node_role::{
    KEY_NODE_ROLE_MIGRATION_MARKER, NODE_ROLE_V1_VOLUME_ATTACHMENTS, default_volume_attachment_rule,
};
use serde_json::{Value, json};

use super::*;

/// One HTTPS identity (client certificate) against a running server.
struct Https {
    addr: SocketAddr,
    ca: String,
    cert: String,
    key: String,
}

impl Https {
    fn new(handle: &ServerHandle, user: &str, groups: &[&str]) -> Self {
        let cert = handle
            .pki()
            .issue_client_cert(user, groups.iter().map(|g| (*g).to_owned()).collect())
            .unwrap();
        Self {
            addr: handle.local_addr(),
            ca: handle.pki().ca_cert_pem().to_owned(),
            cert: cert.cert_pem.clone(),
            key: cert.key_pem.to_string(),
        }
    }

    fn admin(handle: &ServerHandle) -> Self {
        Self::new(
            handle,
            "served-r2-admin",
            &["system:masters", "system:authenticated"],
        )
    }

    fn node(handle: &ServerHandle, node: &str) -> Self {
        Self::new(
            handle,
            &format!("system:node:{node}"),
            &["system:nodes", "system:authenticated"],
        )
    }

    async fn send(&self, method: &str, path: &str, body: Option<&Value>) -> Reply {
        let bytes = body.map_or_else(Bytes::new, |b| Bytes::from(b.to_string()));
        let (code, headers, body) = raw_https_exchange_body(
            self.addr,
            method,
            path,
            &self.ca,
            Some((&self.cert, &self.key)),
            &[
                ("accept", "application/json"),
                ("content-type", "application/json"),
            ],
            bytes,
        )
        .await
        .unwrap();
        let text = String::from_utf8_lossy(&body).into_owned();
        Reply {
            code,
            warnings: headers
                .get_all("warning")
                .iter()
                .map(|v| v.to_str().unwrap_or_default().to_owned())
                .collect(),
            json: serde_json::from_str(&text).unwrap_or(Value::Null),
            text,
        }
    }

    async fn get(&self, path: &str) -> Reply {
        self.send("GET", path, None).await
    }

    async fn post(&self, path: &str, body: &Value) -> Reply {
        self.send("POST", path, Some(body)).await
    }

    async fn put(&self, path: &str, body: &Value) -> Reply {
        self.send("PUT", path, Some(body)).await
    }

    async fn delete(&self, path: &str) -> Reply {
        self.send("DELETE", path, None).await
    }
}

/// A decoded HTTPS reply.
#[derive(Debug)]
struct Reply {
    code: u16,
    warnings: Vec<String>,
    json: Value,
    text: String,
}

impl Reply {
    #[track_caller]
    fn expect(self, code: u16) -> Self {
        assert_eq!(self.code, code, "{}", self.text);
        self
    }

    fn message(&self) -> &str {
        self.json["message"].as_str().unwrap_or_default()
    }
}

const VA: &str = "/apis/storage.k8s.io/v1/volumeattachments";

fn volume_attachment(name: &str, node: &str) -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1",
        "kind": "VolumeAttachment",
        "metadata": {"name": name},
        "spec": {
            "attacher": "csi.example.com",
            "nodeName": node,
            "source": {"persistentVolumeName": format!("pv-{name}")},
        },
    })
}

/// Two attachments on two nodes: each kubelet identity in `kubelets` reads
/// exactly its own node's attachment.
async fn assert_attachment_reads_follow_node(
    handle: &ServerHandle,
    a: &str,
    b: &str,
    kubelets: &[&str],
) {
    let admin = Https::admin(handle);
    admin
        .post(VA, &volume_attachment("va-a", a))
        .await
        .expect(201);
    admin
        .post(VA, &volume_attachment("va-b", b))
        .await
        .expect(201);
    for (node, own, other) in [(a, "va-a", "va-b"), (b, "va-b", "va-a")] {
        if !kubelets.contains(&node) {
            continue;
        }
        let kubelet = Https::node(handle, node);
        let got = kubelet.get(&format!("{VA}/{own}")).await.expect(200);
        assert_eq!(got.json["spec"]["nodeName"], node);
        let denied = kubelet.get(&format!("{VA}/{other}")).await;
        assert_eq!(
            denied.code, 403,
            "{node} must not read {other}, attached to another node: {}",
            denied.text
        );
        assert_eq!(kubelet.get(&format!("{VA}/absent")).await.code, 403);
        assert_eq!(kubelet.get(VA).await.code, 403, "list");
        assert_eq!(kubelet.get(&format!("{VA}?watch=true")).await.code, 403);
        assert_eq!(kubelet.get(&format!("{VA}/{own}/status")).await.code, 403);
        assert_eq!(kubelet.delete(&format!("{VA}/{own}")).await.code, 403);
    }
    // Re-attachment is a new object (spec is immutable): deleting an
    // attachment withdraws the read.
    admin.delete(&format!("{VA}/va-a")).await.expect(200);
    assert_eq!(
        Https::node(handle, a).get(&format!("{VA}/va-a")).await.code,
        403
    );
}

/// [R2 P0-1] Remote-agent mode (every `system:node:*` identity is decided by
/// the Node authorizer): a kubelet `get`s only the VolumeAttachments whose
/// `spec.nodeName` is its own node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r2_f1_agent_join_kubelet_reads_only_its_own_volume_attachments() {
    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "node-a");
    cfg.agent_join = Some(AgentJoin::default());
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    assert_attachment_reads_follow_node(&handle, "node-a", "node-b", &["node-a", "node-b"]).await;
    handle.shutdown().await.unwrap();
}

/// [R2 P0-1] Single-node mode (`ClusterRole/system:node` bound to the local
/// kubelet): a fresh install's role carries no `volumeattachments` grant and
/// the local kubelet reads only its own node's attachments; an upgraded
/// store loses exactly the shipped default rule once, keeps an
/// administrator-written rule, and never touches the role again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r2_f1_single_node_role_is_narrow_on_install_and_narrowed_once_on_upgrade() {
    let dir = TempDir::new().unwrap();
    let node = "node-a";
    let handle1 = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    let remote1 = RemoteClient::from_kubeconfig_file(handle1.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());
    let node_role = |remote: RemoteClient| {
        let admin_ctx = admin_ctx.clone();
        async move {
            remote
                .get_typed::<CrObj>(
                    &admin_ctx,
                    NamespaceScope::Cluster,
                    "system:node",
                    &GetOptions::default(),
                )
                .await
                .unwrap()
        }
    };
    let mentions_attachments = |rules: &[rk_api_rbac::PolicyRule]| {
        rules.iter().any(|r| {
            r.resources
                .iter()
                .any(|x| x.starts_with("volumeattachments"))
        })
    };

    // Fresh install.
    let fresh = node_role(remote1.clone()).await;
    assert!(
        !mentions_attachments(fresh.0.rules.as_deref().unwrap_or_default()),
        "fresh ClusterRole/system:node must not grant volumeattachments"
    );
    assert_eq!(
        stored_value(handle1.store(), KEY_NODE_ROLE_MIGRATION_MARKER)
            .await
            .as_deref(),
        Some(NODE_ROLE_V1_VOLUME_ATTACHMENTS)
    );
    // Only the local kubelet identity is served in single-node mode.
    assert_attachment_reads_follow_node(&handle1, node, "node-b", &[node]).await;
    assert_eq!(
        Https::node(&handle1, "node-b")
            .get(&format!("{VA}/va-b"))
            .await
            .code,
        403,
        "a foreign node identity reads nothing"
    );

    // Recreate the pre-R2 store: the shipped default rule, an administrator's
    // own (different) rule, and no node-role marker.
    let admin_rule = rule(
        &["get"],
        "storage.k8s.io",
        &["volumeattachments"],
        &["va-b"],
    );
    let mut cr = node_role(remote1.clone()).await;
    let rules = cr.0.rules.get_or_insert_with(Vec::new);
    let narrow = rules.clone();
    rules.push(default_volume_attachment_rule());
    rules.push(admin_rule.clone());
    remote1
        .update_typed(&admin_ctx, &cr, &UpdateOptions::default())
        .await
        .unwrap();
    let kubelet = Https::node(&handle1, node);
    let admin = Https::admin(&handle1);
    admin
        .post(VA, &volume_attachment("va-c", "node-c"))
        .await
        .expect(201);
    wait_until(
        "the pre-R2 role lets the kubelet read every attachment",
        || {
            let kubelet = &kubelet;
            async move { kubelet.get(&format!("{VA}/va-c")).await.code == 200 }
        },
    )
    .await;
    handle1
        .store()
        .txn(TxnRequest::delete(KEY_NODE_ROLE_MIGRATION_MARKER, None))
        .await
        .unwrap();
    handle1.shutdown().await.unwrap();

    // Upgrade: exactly the shipped rule is removed, once.
    let handle2 = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    let remote2 = RemoteClient::from_kubeconfig_file(handle2.kubeconfig_path()).unwrap();
    let mut migrated = node_role(remote2.clone()).await;
    let mut expected = narrow.clone();
    expected.push(admin_rule.clone());
    assert_eq!(migrated.0.rules.clone().unwrap_or_default(), expected);
    assert_eq!(
        stored_value(handle2.store(), KEY_NODE_ROLE_MIGRATION_MARKER)
            .await
            .as_deref(),
        Some(NODE_ROLE_V1_VOLUME_ATTACHMENTS)
    );
    let kubelet = Https::node(&handle2, node);
    assert_eq!(
        kubelet.get(&format!("{VA}/va-c")).await.code,
        403,
        "another node's attachment is denied after the upgrade"
    );
    kubelet.get(&format!("{VA}/va-b")).await.expect(200);

    // After the marker an administrator's re-added grant is theirs to keep.
    migrated
        .0
        .rules
        .get_or_insert_with(Vec::new)
        .push(default_volume_attachment_rule());
    let readded = migrated.0.rules.clone().unwrap_or_default();
    remote2
        .update_typed(&admin_ctx, &migrated, &UpdateOptions::default())
        .await
        .unwrap();
    handle2.shutdown().await.unwrap();
    let handle3 = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    let remote3 = RemoteClient::from_kubeconfig_file(handle3.kubeconfig_path()).unwrap();
    assert_eq!(
        node_role(remote3).await.0.rules.unwrap_or_default(),
        readded,
        "a marked store is never narrowed again"
    );
    handle3.shutdown().await.unwrap();
}

/// [R2 P1-7, P1-11, P1-14] Live HTTPS server (`SingleNodeServer::start`):
/// RuntimeClass Pod admission (overhead + scheduling + missing class),
/// StorageClass PVC defaulting & resize enforcement, and HTTP `Warning`
/// headers on create and update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r2_f7_f11_f14_live_server_runtimeclass_storageclass_and_warnings() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "node-a"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);

    // Finding 7: RuntimeClass admission over HTTPS.
    let pods = "/api/v1/namespaces/default/pods";
    let missing = admin
        .post(
            pods,
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "no-rc"},
                "spec": {
                    "runtimeClassName": "missing-rc",
                    "containers": [{"name": "c", "image": "busybox"}],
                },
            }),
        )
        .await
        .expect(403);
    assert!(
        missing
            .message()
            .contains("RuntimeClass \"missing-rc\" not found")
    );

    let rc_reply = admin
        .post(
            "/apis/node.k8s.io/v1/runtimeclasses",
            &json!({
                "apiVersion": "node.k8s.io/v1",
                "kind": "RuntimeClass",
                "metadata": {"name": "gvisor"},
                "handler": "runsc",
                "overhead": {"podFixed": {"cpu": "250m"}},
                "scheduling": {
                    "nodeSelector": {"beta.kubernetes.io/os": "linux", "sandbox": "gvisor"},
                    "tolerations": [{"key": "sandbox", "operator": "Exists", "effect": "NoSchedule"}],
                },
            }),
        )
        .await
        .expect(201);
    assert!(
        rc_reply
            .warnings
            .iter()
            .any(|w| w.contains("deprecated since v1.14")),
        "expected RuntimeClass Warning header: {:?}",
        rc_reply.warnings
    );

    let pod = admin
        .post(
            pods,
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "rc-pod"},
                "spec": {
                    "runtimeClassName": "gvisor",
                    "containers": [{"name": "c", "image": "busybox"}],
                },
            }),
        )
        .await
        .expect(201);
    assert_eq!(pod.json["spec"]["overhead"], json!({"cpu": "250m"}));
    assert_eq!(pod.json["spec"]["nodeSelector"]["sandbox"], json!("gvisor"));

    // Finding 11: DefaultStorageClass + PersistentVolumeClaimResize over HTTPS.
    let sc_reply = admin
        .post(
            "/apis/storage.k8s.io/v1/storageclasses",
            &json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass",
                "metadata": {
                    "name": "default-sc",
                    "annotations": {"storageclass.kubernetes.io/is-default-class": "true"},
                },
                "provisioner": "csi.example.com",
                "allowVolumeExpansion": false,
                "allowedTopologies": [{
                    "matchLabelExpressions": [{
                        "key": "failure-domain.beta.kubernetes.io/zone",
                        "values": ["z1"],
                    }]
                }],
            }),
        )
        .await
        .expect(201);
    assert!(
        sc_reply
            .warnings
            .iter()
            .any(|w| w.contains("deprecated since v1.17")),
        "expected StorageClass Warning header: {:?}",
        sc_reply.warnings
    );

    let pvcs = "/api/v1/namespaces/default/persistentvolumeclaims";
    let pvc = admin
        .post(
            pvcs,
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "claim-default"},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }),
        )
        .await
        .expect(201);
    assert_eq!(pvc.json["spec"]["storageClassName"], json!("default-sc"));

    let mut st = pvc.json.clone();
    st["status"] = json!({"phase": "Bound", "capacity": {"storage": "1Gi"}});
    let mut bound = admin
        .put(&format!("{pvcs}/claim-default/status"), &st)
        .await
        .expect(200)
        .json;
    bound["spec"]["resources"]["requests"]["storage"] = json!("2Gi");
    let denied_resize = admin
        .put(&format!("{pvcs}/claim-default"), &bound)
        .await
        .expect(403);
    assert!(
        denied_resize
            .message()
            .contains("storageclass that provisions the pvc must support resize")
    );

    // Finding 14: CSIDriver + Job HTTP Warning headers on create and update.
    let drv_reply = admin
        .post(
            "/apis/storage.k8s.io/v1/csidrivers",
            &json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "CSIDriver",
                "metadata": {"name": "warn.csi.example.com"},
                "spec": {"tokenRequests": [{"audience": "aud-1"}]},
            }),
        )
        .await
        .expect(201);
    assert!(
        drv_reply
            .warnings
            .iter()
            .any(|w| w.contains("spec.serviceAccountTokenInSecrets is unset")),
        "expected CSIDriver Warning header: {:?}",
        drv_reply.warnings
    );
    let mut drv = drv_reply.json;
    drv["spec"]["tokenRequests"] = json!([{"audience": "aud-2"}]);
    let drv_upd = admin
        .put(
            "/apis/storage.k8s.io/v1/csidrivers/warn.csi.example.com",
            &drv,
        )
        .await
        .expect(200);
    assert!(
        drv_upd
            .warnings
            .iter()
            .any(|w| w.contains("spec.serviceAccountTokenInSecrets is unset")),
        "expected CSIDriver update Warning header: {:?}",
        drv_upd.warnings
    );

    let job_reply = admin
        .post(
            "/apis/batch/v1/namespaces/default/jobs",
            &json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {"name": "dotted.job"},
                "spec": {
                    "template": {
                        "spec": {
                            "restartPolicy": "Never",
                            "containers": [{"name": "c", "image": "busybox"}],
                        }
                    }
                },
            }),
        )
        .await
        .expect(201);
    assert!(
        job_reply
            .warnings
            .iter()
            .any(|w| w.contains("metadata.name: this is used in Pod names and hostnames")),
        "expected dotted Job Warning header: {:?}",
        job_reply.warnings
    );

    handle.shutdown().await.unwrap();
}

/// [R2 P1-12] VolumeAttributesClass receives `kubernetes.io/vac-protection` on
/// creation, remains protected while referenced by a PVC, and is released and
/// deleted by the protection controller once unused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r2_f12_vac_protection_holds_in_use_and_releases_when_unused() {
    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "node-a");
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);

    let vacs = "/apis/storage.k8s.io/v1/volumeattributesclasses";
    let pvcs = "/api/v1/namespaces/default/persistentvolumeclaims";

    let vac = admin
        .post(
            vacs,
            &json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "VolumeAttributesClass",
                "metadata": {"name": "gold-iops"},
                "driverName": "csi.example.com",
                "parameters": {"iops": "3000"},
            }),
        )
        .await
        .expect(201);
    assert_eq!(
        vac.json["metadata"]["finalizers"],
        json!(["kubernetes.io/vac-protection"])
    );

    // Create a PVC referencing the VAC.
    admin
        .post(
            pvcs,
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "pvc-uses-vac"},
                "spec": {
                    "volumeAttributesClassName": "gold-iops",
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }),
        )
        .await
        .expect(201);

    // Delete the VAC while referenced: it must stay alive with deletionTimestamp.
    admin.delete(&format!("{vacs}/gold-iops")).await.expect(200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let held = admin.get(&format!("{vacs}/gold-iops")).await.expect(200);
    assert!(
        held.json["metadata"]["deletionTimestamp"].is_string(),
        "VAC must have deletionTimestamp while held: {}",
        held.text
    );
    assert_eq!(
        held.json["metadata"]["finalizers"],
        json!(["kubernetes.io/vac-protection"])
    );

    // Delete the PVC (no pod uses it, so pvc-protection releases it too); once
    // unused, vac-protection removes the finalizer and the VAC is gone.
    admin
        .delete(&format!("{pvcs}/pvc-uses-vac"))
        .await
        .expect(200);
    wait_until(
        "VAC protection controller to release unused VolumeAttributesClass",
        || {
            let admin = &admin;
            async move { admin.get(&format!("{vacs}/gold-iops")).await.code == 404 }
        },
    )
    .await;

    handle.shutdown().await.unwrap();
}

/// [R2 P1-13] Live HTTPS kubelet `serviceaccounts/token` request for a
/// CSIDriver-declared audience succeeds for inline and PVC-backed CSI Pods and
/// fails with 403 for an undeclared audience.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r2_f13_kubelet_token_request_for_csi_driver_audience() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "node-a"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let kubelet = Https::node(&handle, "node-a");

    admin
        .post(
            "/apis/storage.k8s.io/v1/csidrivers",
            &json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "CSIDriver",
                "metadata": {"name": "csi.example.com"},
                "spec": {
                    "tokenRequests": [{"audience": "csi-aud.example.com"}],
                    "serviceAccountTokenInSecrets": true,
                },
            }),
        )
        .await
        .expect(201);

    let inline_pod = admin
        .post(
            "/api/v1/namespaces/default/pods",
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "inline-csi"},
                "spec": {
                    "nodeName": "node-a",
                    "containers": [{"name": "c", "image": "busybox"}],
                    "volumes": [{"name": "v", "csi": {"driver": "csi.example.com"}}],
                },
            }),
        )
        .await
        .expect(201)
        .json;

    admin
        .post(
            "/api/v1/persistentvolumes",
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolume",
                "metadata": {"name": "pv-csi"},
                "spec": {
                    "capacity": {"storage": "1Gi"},
                    "accessModes": ["ReadWriteOnce"],
                    "csi": {"driver": "csi.example.com", "volumeHandle": "h-1"},
                },
            }),
        )
        .await
        .expect(201);
    admin
        .post(
            "/api/v1/namespaces/default/persistentvolumeclaims",
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "pvc-csi"},
                "spec": {
                    "volumeName": "pv-csi",
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }),
        )
        .await
        .expect(201);
    let pvc_pod = admin
        .post(
            "/api/v1/namespaces/default/pods",
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "pvc-csi"},
                "spec": {
                    "nodeName": "node-a",
                    "containers": [{"name": "c", "image": "busybox"}],
                    "volumes": [{
                        "name": "data",
                        "persistentVolumeClaim": {"claimName": "pvc-csi"},
                    }],
                },
            }),
        )
        .await
        .expect(201)
        .json;

    let token_url = "/api/v1/namespaces/default/serviceaccounts/default/token";
    for pod in [&inline_pod, &pvc_pod] {
        let req = |aud: &str| {
            json!({
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenRequest",
                "spec": {
                    "audiences": [aud],
                    "boundObjectRef": {
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "name": pod["metadata"]["name"],
                        "uid": pod["metadata"]["uid"],
                    },
                },
            })
        };
        let ok_reply = kubelet
            .post(token_url, &req("csi-aud.example.com"))
            .await
            .expect(201);
        assert!(
            ok_reply.json["status"]["token"]
                .as_str()
                .is_some_and(|t| !t.is_empty()),
            "expected minted token: {}",
            ok_reply.text
        );

        let denied = kubelet
            .post(token_url, &req("other-aud.example.com"))
            .await
            .expect(403);
        assert!(
            denied
                .message()
                .contains("not authorized to request tokens for audience"),
            "{}",
            denied.text
        );
    }

    handle.shutdown().await.unwrap();
}
