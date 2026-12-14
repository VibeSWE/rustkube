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
pub(super) struct Https {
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

    pub(super) fn admin(handle: &ServerHandle) -> Self {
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

    pub(super) async fn get(&self, path: &str) -> Reply {
        self.send("GET", path, None).await
    }

    pub(super) async fn post(&self, path: &str, body: &Value) -> Reply {
        self.send("POST", path, Some(body)).await
    }

    /// Sends only an HTTP/1.1 POST header declaring `content_len` bytes and reads
    /// the server's immediate response (avoids the HTTP/1.1 client write-vs-close
    /// race when the server rejects an oversized `Content-Length` with `413`).
    pub(super) async fn post_declared_len(&self, path: &str, content_len: usize) -> Reply {
        let head = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: localhost\r\n\
             Accept: application/json\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {content_len}\r\n\
             Connection: close\r\n\r\n"
        );
        let (code, raw) = raw_tls_exchange_bytes(
            self.addr,
            &self.ca,
            Some((&self.cert, &self.key)),
            head.as_bytes(),
            Duration::from_secs(10),
            true,
        )
        .await
        .unwrap();
        let body = raw
            .split_once("\r\n\r\n")
            .map_or(raw.as_str(), |(_, b)| b)
            .to_owned();
        Reply {
            code,
            warnings: Vec::new(),
            json: serde_json::from_str(&body).unwrap_or(Value::Null),
            text: body,
        }
    }

    pub(super) async fn put(&self, path: &str, body: &Value) -> Reply {
        self.send("PUT", path, Some(body)).await
    }

    pub(super) async fn delete(&self, path: &str) -> Reply {
        self.send("DELETE", path, None).await
    }
}

/// A decoded HTTPS reply.
#[derive(Debug)]
pub(super) struct Reply {
    pub(super) code: u16,
    warnings: Vec<String>,
    pub(super) json: Value,
    pub(super) text: String,
}

impl Reply {
    #[track_caller]
    pub(super) fn expect(self, code: u16) -> Self {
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

/// [R3 P0-1] Replacing a CRD (plural A) with a new CRD sharing `(group,
/// version, kind)` (plural B) reconciles the GC registry, retires plural A's
/// monitor, gates plural B's monitor until its initial list completes, and
/// NEVER deletes a live dependent of an owner in plural B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r3_p0_1_gc_crd_plural_replacement_keeps_live_dependent() {
    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "node-a");
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);

    let make_crd = |plural: &str, singular: &str| {
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": format!("{plural}.r3gc.example.com")},
            "spec": {
                "group": "r3gc.example.com",
                "scope": "Namespaced",
                "names": {
                    "plural": plural,
                    "singular": singular,
                    "kind": "Widget"
                },
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {"openAPIV3Schema": {"type": "object"}}
                }]
            }
        })
    };

    let crds = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    let plural_a = "/apis/r3gc.example.com/v1/namespaces/default/widgetas";
    let plural_b = "/apis/r3gc.example.com/v1/namespaces/default/widgetbs";
    let cms = "/api/v1/namespaces/default/configmaps";

    // 1. Create CRD v1 (plural A) and verify it is served AND registered in GC
    //    discovery (proved deterministically by GC collecting a canary owned
    //    by a nonexistent Widget while only plural A exists).
    admin
        .post(crds, &make_crd("widgetas", "widgeta"))
        .await
        .expect(201);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if admin.get(plural_a).await.code == 200 {
            break;
        }
        assert!(Instant::now() < deadline, "CRD v1 (widgetas) never served");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    admin
        .post(
            cms,
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "plural-a-sync-canary",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "r3gc.example.com/v1",
                        "kind": "Widget",
                        "name": "no-such-widget-a",
                        "uid": "deadbeef-dead-4eef-8ead-deadbeef0000",
                    }]
                }
            }),
        )
        .await
        .expect(201);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if admin.get(&format!("{cms}/plural-a-sync-canary")).await.code == 404 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "GC never synced CRD v1 (widgetas) into discovery"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 2. Delete CRD v1 (plural A) and wait until retired (404).
    admin
        .delete(&format!("{crds}/widgetas.r3gc.example.com"))
        .await
        .expect(200);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if admin.get(plural_a).await.code == 404 {
            break;
        }
        assert!(Instant::now() < deadline, "CRD v1 (widgetas) never retired");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 3. Establish CRD v2 (same GVK `r3gc.example.com/v1 Widget`, plural B).
    admin
        .post(crds, &make_crd("widgetbs", "widgetb"))
        .await
        .expect(201);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if admin.get(plural_b).await.code == 200 {
            break;
        }
        assert!(Instant::now() < deadline, "CRD v2 (widgetbs) never served");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 4. Create live owner in plural B + a temporary ConfigMap owner + a
    //    dependent ConfigMap owned by BOTH. Deleting `temp-owner` forces GC's
    //    `attempt_to_delete` / `classify` to live-GET `live-owner` via
    //    `lookup_kind("r3gc.example.com/v1", "Widget")`: if retired `widgetas`
    //    remained ahead of `widgetbs`, GC would get 404, classify `live-owner`
    //    as Absent, and delete `live-dependent`!
    let owner_b = admin
        .post(
            plural_b,
            &json!({
                "apiVersion": "r3gc.example.com/v1",
                "kind": "Widget",
                "metadata": {"name": "live-owner", "namespace": "default"}
            }),
        )
        .await
        .expect(201)
        .json;
    let owner_uid = owner_b["metadata"]["uid"].as_str().unwrap().to_owned();

    let temp_owner = admin
        .post(
            cms,
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "temp-owner", "namespace": "default"}
            }),
        )
        .await
        .expect(201)
        .json;
    let temp_uid = temp_owner["metadata"]["uid"].as_str().unwrap().to_owned();

    admin
        .post(
            cms,
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "live-dependent",
                    "namespace": "default",
                    "ownerReferences": [
                        {
                            "apiVersion": "r3gc.example.com/v1",
                            "kind": "Widget",
                            "name": "live-owner",
                            "uid": owner_uid,
                        },
                        {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "name": "temp-owner",
                            "uid": temp_uid,
                        }
                    ]
                }
            }),
        )
        .await
        .expect(201);

    // Delete `temp-owner` so GC runs `classify` on `live-dependent` and must
    // strip ONLY `temp-owner` while keeping `live-dependent` alive because
    // `live-owner` is live on replacement plural B.
    admin.delete(&format!("{cms}/temp-owner")).await.expect(200);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let cur = admin.get(&format!("{cms}/live-dependent")).await;
        assert_eq!(
            cur.code, 200,
            "GC falsely deleted live dependent through retired CRD plural: {}",
            cur.text
        );
        let refs = cur.json["metadata"]["ownerReferences"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if refs.len() == 1 && refs[0]["uid"] == json!(owner_uid) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "GC never pruned temp-owner from live-dependent: {cur:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Deleting the replacement owner in plural B MUST now trigger GC deletion.
    admin
        .delete(&format!("{plural_b}/live-owner"))
        .await
        .expect(200);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if admin.get(&format!("{cms}/live-dependent")).await.code == 404 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "GC did not collect dependent after replacement owner deletion"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    handle.shutdown().await.unwrap();
}

/// [R3 P1-5] An R1-era `VolumeAttachment` persisted with an empty
/// `spec.source.inlineVolumeSpec` and a finalizer can be cleanly deleted after
/// a server restart by issuing DELETE and removing the finalizer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r3_p1_5_r1_volume_attachment_empty_inline_spec_upgrade_deletion() {
    let dir = TempDir::new().unwrap();

    // Boot 1: seed an R1-era VolumeAttachment directly into durable storage.
    {
        let handle = SingleNodeServer::start(durable_cfg(dir.path(), "node-a"))
            .await
            .unwrap();
        let mut legacy_va = rk_api_storage::VolumeAttachment::default();
        legacy_va.metadata.name = "r1-empty-inline-va".to_owned();
        legacy_va.metadata.uid = "55555555-5555-4555-8555-555555555555".to_owned();
        legacy_va.metadata.finalizers = vec!["external-attacher/r1-csi".to_owned()];
        legacy_va.spec.attacher = "csi.example.com".to_owned();
        legacy_va.spec.node_name = "node-a".to_owned();
        legacy_va.spec.source.inline_volume_spec = Some(Box::default());

        let key = rk_apiserver::registry::VOLUMEATTACHMENTS.key("", "r1-empty-inline-va");
        let mut buf = Vec::new();
        rk_wire::encode_protobuf(&legacy_va, &mut buf).unwrap();
        rk_store_api::KvStore::txn(
            handle.store(),
            rk_store_api::TxnRequest::put(key.into_bytes(), buf),
        )
        .await
        .unwrap();
        handle.shutdown().await.unwrap();
    }

    // Boot 2: restarted server — DELETE sets deletionTimestamp, then removing
    // the finalizer completes deletion cleanly.
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "node-a"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let url = format!("{VA}/r1-empty-inline-va");

    // Non-deleting update removing the finalizer is still rejected.
    let mut live = admin.get(&url).await.expect(200).json;
    live["metadata"]["finalizers"] = json!([]);
    admin.put(&url, &live).await.expect(422);

    // Issue DELETE -> sets deletionTimestamp while finalizer holds object.
    admin.delete(&url).await.expect(200);
    let mut deleting = admin.get(&url).await.expect(200).json;
    assert!(
        deleting["metadata"]["deletionTimestamp"].is_string(),
        "expected deletionTimestamp: {deleting}"
    );

    // Remove the finalizer on the deleting object with unchanged spec -> 200!
    deleting["metadata"]["finalizers"] = json!([]);
    admin.put(&url, &deleting).await.expect(200);

    // Verify completed deletion.
    admin.get(&url).await.expect(404);
    handle.shutdown().await.unwrap();
}

/// [R3 P1-7] The in-process storage-protection controllers reconcile normally
/// via their revocable RBAC `ClusterRole` + `ClusterRoleBinding`, and an
/// external HTTPS request authenticated as
/// `system:controller:storage-protection-controller` WITHOUT that binding is
/// denied (`403 Forbidden`), including across restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r3_p1_7_storage_protection_reconciles_and_external_https_without_rbac_denied() {
    use rustkube_server_single::authz::ROLE_STORAGE_PROTECTION;
    use rustkube_server_single::storage_protection::STORAGE_PROTECTION_USER;

    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "node-a");
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);
    let sp_https = Https::new(&handle, STORAGE_PROTECTION_USER, &["system:authenticated"]);

    // 1. Storage-protection controller reconciles normally: adds
    //    `kubernetes.io/vac-protection` to a VolumeAttributesClass and removes
    //    `kubernetes.io/pvc-protection` when an unused PVC is deleted.
    let pvcs = "/api/v1/namespaces/default/persistentvolumeclaims";
    let vacs = "/apis/storage.k8s.io/v1/volumeattributesclasses";
    admin
        .post(
            vacs,
            &json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "VolumeAttributesClass",
                "metadata": {"name": "sp-vac"},
                "driverName": "csi.example.com",
                "parameters": {"iops": "100"},
            }),
        )
        .await
        .expect(201);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let cur = admin.get(&format!("{vacs}/sp-vac")).await.expect(200).json;
        let has_fin = cur["metadata"]["finalizers"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f == "kubernetes.io/vac-protection"));
        if has_fin {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "vac-protection controller did not add finalizer: {cur}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    admin
        .post(
            pvcs,
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "sp-pvc"},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                }
            }),
        )
        .await
        .expect(201);
    admin.delete(&format!("{pvcs}/sp-pvc")).await.expect(200);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if admin.get(&format!("{pvcs}/sp-pvc")).await.code == 404 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "pvc-protection controller did not remove finalizer on unused deleting PVC"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Create another PVC so external HTTPS probes have a live target.
    admin
        .post(
            pvcs,
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "sp-pvc-target"},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                }
            }),
        )
        .await
        .expect(201);

    // 2. Delete the revocable ClusterRoleBinding for the storage-protection
    //    controller: external HTTPS requests authenticated as that identity
    //    MUST now be denied with 403 Forbidden (no hard-coded bypass!).
    admin
        .delete(&format!(
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{ROLE_STORAGE_PROTECTION}"
        ))
        .await
        .expect(200);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let r = sp_https.get(&format!("{pvcs}/sp-pvc-target")).await;
        if r.code == 403 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "external HTTPS as storage-protection user was not denied after deleting ClusterRoleBinding: {} {}",
            r.code,
            r.text
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let pvc_body = admin
        .get(&format!("{pvcs}/sp-pvc-target"))
        .await
        .expect(200)
        .json;
    sp_https
        .put(&format!("{pvcs}/sp-pvc-target"), &pvc_body)
        .await
        .expect(403);
    sp_https.get(vacs).await.expect(403);

    handle.shutdown().await.unwrap();

    // 3. Restart on the same store: the deleted ClusterRoleBinding is NOT
    //    resurrected, and external HTTPS remains 403 Forbidden.
    let mut cfg2 = durable_cfg(dir.path(), "node-a");
    cfg2.enable_controllers = true;
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let admin2 = Https::admin(&handle2);
    let sp_https2 = Https::new(&handle2, STORAGE_PROTECTION_USER, &["system:authenticated"]);
    admin2
        .get(&format!(
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{ROLE_STORAGE_PROTECTION}"
        ))
        .await
        .expect(404);
    sp_https2
        .get(&format!("{pvcs}/sp-pvc-target"))
        .await
        .expect(403);
    handle2.shutdown().await.unwrap();
}

/// [R3 P2-1] `/api/v1/componentstatuses` reports live per-component health for
/// `scheduler`, `controller-manager`, and `etcd-0`, and reports
/// `controller-manager` unhealthy when disabled (`--no-controllers`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r3_p2_1_componentstatuses_live_health() {
    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "node-a");
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);
    let list = admin
        .get("/api/v1/componentstatuses")
        .await
        .expect(200)
        .json;
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 3, "{list}");
    for name in ["controller-manager", "etcd-0", "scheduler"] {
        let item = items
            .iter()
            .find(|c| c["metadata"]["name"] == name)
            .unwrap_or_else(|| panic!("missing {name} in {list}"));
        assert_eq!(item["conditions"][0]["status"], json!("True"), "{item}");
    }
    handle.shutdown().await.unwrap();

    let dir2 = TempDir::new().unwrap();
    let mut cfg2 = durable_cfg(dir2.path(), "node-a");
    cfg2.enable_controllers = false;
    let handle2 = SingleNodeServer::start(cfg2).await.unwrap();
    let admin2 = Https::admin(&handle2);
    let cm = admin2
        .get("/api/v1/componentstatuses/controller-manager")
        .await
        .expect(200)
        .json;
    assert_eq!(cm["conditions"][0]["status"], json!("False"), "{cm}");
    let sched = admin2
        .get("/api/v1/componentstatuses/scheduler")
        .await
        .expect(200)
        .json;
    assert_eq!(sched["conditions"][0]["status"], json!("True"), "{sched}");
    let etcd = admin2
        .get("/api/v1/componentstatuses/etcd-0")
        .await
        .expect(200)
        .json;
    assert_eq!(etcd["conditions"][0]["status"], json!("True"), "{etcd}");
    handle2.shutdown().await.unwrap();
}

/// Astra R6 P1 (rk-csi-local): the PV reclaim marker is rejected on create
/// by the served API itself (`ApiKind::validate` on the HTTPS create path),
/// not only by the `validate_pv_create` helper: a real `POST
/// /api/v1/persistentvolumes` of an otherwise valid PV carrying
/// `local.csi.rustkube.io/reclaim-in-progress` is `422` on
/// `metadata.annotations` and stores nothing; the same PV without the marker
/// is `201`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_r6_pv_create_with_reclaim_marker_is_422_over_https() {
    use rk_apiserver::kind::PV_RECLAIM_IN_PROGRESS_ANNOTATION;

    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "node-a"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let mut pv = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolume",
        "metadata": {
            "name": "pv-premarked",
            "annotations": {"example.com/note": "kept"},
        },
        "spec": {
            "capacity": {"storage": "1Gi"},
            "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": "Delete",
            "csi": {"driver": "csi.example.com", "volumeHandle": "h-premarked"},
        },
    });
    let annotations = pv["metadata"]["annotations"].as_object_mut().unwrap();
    annotations.insert(
        PV_RECLAIM_IN_PROGRESS_ANNOTATION.to_owned(),
        json!("node-a:1"),
    );

    let rejected = admin.post("/api/v1/persistentvolumes", &pv).await;
    assert_eq!(rejected.code, 422, "{}", rejected.text);
    assert_eq!(
        rejected.json["reason"],
        json!("Invalid"),
        "{}",
        rejected.text
    );
    assert!(
        rejected.text.contains("metadata.annotations"),
        "{}",
        rejected.text
    );
    assert!(
        rejected.text.contains(PV_RECLAIM_IN_PROGRESS_ANNOTATION),
        "{}",
        rejected.text
    );
    admin
        .get("/api/v1/persistentvolumes/pv-premarked")
        .await
        .expect(404);

    // The marker is the only problem: the same PV without it is created.
    pv["metadata"]["annotations"]
        .as_object_mut()
        .unwrap()
        .remove(PV_RECLAIM_IN_PROGRESS_ANNOTATION);
    let created = admin
        .post("/api/v1/persistentvolumes", &pv)
        .await
        .expect(201)
        .json;
    assert_eq!(
        created["metadata"]["annotations"]["example.com/note"],
        json!("kept"),
        "{created}"
    );
    assert!(
        created["metadata"]["annotations"]
            .get(PV_RECLAIM_IN_PROGRESS_ANNOTATION)
            .is_none(),
        "{created}"
    );
    admin
        .get("/api/v1/persistentvolumes/pv-premarked")
        .await
        .expect(200);
    handle.shutdown().await.unwrap();
}

/// LEAK-2 shipped-server proof over HTTPS (`SingleNodeServer::start` with
/// `enable_controllers = true`):
/// 1. Discovery serves deletable `v1/events` and `events.k8s.io/v1/events`.
/// 2. Real client requests: GC ignores Events in both groups (an Event with
///    `ownerReferences` pointing to a deleted ConfigMap survives while a
///    sibling ConfigMap dependent is garbage-collected, matching upstream
///    `pkg/controller/garbagecollector/graph_builder.go:255,411-421`).
/// 3. Namespace deletion still removes Events in both groups (matching
///    upstream `pkg/controller/namespace/deletion/namespaced_resources_deleter.go:510-588`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_leak2_gc_ignores_events_while_namespace_deletion_removes_them() {
    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "node-a");
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);

    // 1. Discovery confirms both v1/events and events.k8s.io/v1/events are served.
    for path in ["/api/v1", "/apis/events.k8s.io/v1"] {
        let disc = admin.get(path).await.expect(200).json;
        let has_events = disc["resources"].as_array().is_some_and(|rs| {
            rs.iter().any(|r| {
                r["name"] == "events"
                    && r["verbs"].as_array().is_some_and(|vs| {
                        ["list", "watch", "delete"]
                            .iter()
                            .all(|need| vs.iter().any(|v| v == need))
                    })
            })
        });
        assert!(
            has_events,
            "discovery at {path} missing deletable/listable/watchable events: {disc}"
        );
    }

    // 2. Real client requests: Event dependents survive owner deletion while a
    //    control ConfigMap dependent is garbage-collected.
    let cms = "/api/v1/namespaces/default/configmaps";
    let owner = admin
        .post(
            cms,
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "leak2-owner", "namespace": "default"},
            }),
        )
        .await
        .expect(201)
        .json;
    let owner_uid = owner["metadata"]["uid"].as_str().unwrap().to_owned();
    let owner_refs = json!([{
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "name": "leak2-owner",
        "uid": owner_uid,
    }]);

    admin
        .post(
            cms,
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "leak2-dep-cm",
                    "namespace": "default",
                    "ownerReferences": owner_refs,
                },
            }),
        )
        .await
        .expect(201);

    admin
        .post(
            "/api/v1/namespaces/default/events",
            &json!({
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": {
                    "name": "leak2-ev-core",
                    "namespace": "default",
                    "ownerReferences": owner_refs,
                },
                "involvedObject": {"kind": "ConfigMap", "name": "leak2-owner", "namespace": "default"},
                "reason": "Leak2Test",
                "message": "core v1 event owned by ConfigMap",
                "type": "Normal",
                "eventTime": "2026-01-01T00:00:00.000000Z",
                "reportingComponent": "leak2-test",
                "reportingInstance": "inst-1",
                "action": "Test",
            }),
        )
        .await
        .expect(201);

    admin
        .post(
            "/apis/events.k8s.io/v1/namespaces/default/events",
            &json!({
                "apiVersion": "events.k8s.io/v1",
                "kind": "Event",
                "metadata": {
                    "name": "leak2-ev-k8s",
                    "namespace": "default",
                    "ownerReferences": owner_refs,
                },
                "regarding": {"kind": "ConfigMap", "name": "leak2-owner", "namespace": "default"},
                "reason": "Leak2Test",
                "note": "events.k8s.io/v1 event owned by ConfigMap",
                "type": "Normal",
                "eventTime": "2026-01-01T00:00:00.000000Z",
                "reportingController": "leak2-test",
                "reportingInstance": "inst-1",
                "action": "Test",
            }),
        )
        .await
        .expect(201);

    admin
        .delete(&format!("{cms}/leak2-owner"))
        .await
        .expect(200);

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if admin.get(&format!("{cms}/leak2-dep-cm")).await.code == 404 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "GC did not collect control ConfigMap dependent leak2-dep-cm"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Give GC a quiet window to prove neither Event is collected.
    tokio::time::sleep(Duration::from_millis(500)).await;
    admin
        .get("/api/v1/namespaces/default/events/leak2-ev-core")
        .await
        .expect(200);
    admin
        .get("/apis/events.k8s.io/v1/namespaces/default/events/leak2-ev-k8s")
        .await
        .expect(200);

    // 3. Namespace deletion still removes Events in both groups.
    admin
        .post(
            "/api/v1/namespaces",
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "leak2-ns-del"}}),
        )
        .await
        .expect(201);
    admin
        .post(
            "/api/v1/namespaces/leak2-ns-del/events",
            &json!({
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": {"name": "ns-ev-core", "namespace": "leak2-ns-del"},
                "involvedObject": {"kind": "ConfigMap", "name": "ns-cm", "namespace": "leak2-ns-del"},
                "reason": "Leak2NsDel",
                "message": "core event inside terminating namespace",
                "type": "Normal",
                "eventTime": "2026-01-01T00:00:00.000000Z",
                "reportingComponent": "leak2-test",
                "reportingInstance": "inst-1",
                "action": "Test",
            }),
        )
        .await
        .expect(201);
    admin
        .post(
            "/apis/events.k8s.io/v1/namespaces/leak2-ns-del/events",
            &json!({
                "apiVersion": "events.k8s.io/v1",
                "kind": "Event",
                "metadata": {"name": "ns-ev-k8s", "namespace": "leak2-ns-del"},
                "regarding": {"kind": "ConfigMap", "name": "ns-cm", "namespace": "leak2-ns-del"},
                "reason": "Leak2NsDel",
                "note": "events.k8s.io event inside terminating namespace",
                "type": "Normal",
                "eventTime": "2026-01-01T00:00:00.000000Z",
                "reportingController": "leak2-test",
                "reportingInstance": "inst-1",
                "action": "Test",
            }),
        )
        .await
        .expect(201);

    admin
        .delete("/api/v1/namespaces/leak2-ns-del")
        .await
        .expect(200);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if admin.get("/api/v1/namespaces/leak2-ns-del").await.code == 404 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "namespace leak2-ns-del never finalized"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Recreate namespace and verify neither old Event remained in storage.
    admin
        .post(
            "/api/v1/namespaces",
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "leak2-ns-del"}}),
        )
        .await
        .expect(201);
    for path in [
        "/api/v1/namespaces/leak2-ns-del/events",
        "/apis/events.k8s.io/v1/namespaces/leak2-ns-del/events",
    ] {
        let list = admin.get(path).await.expect(200).json;
        let items = list["items"].as_array().unwrap();
        assert!(
            items.is_empty(),
            "stale events survived namespace deletion at {path}: {list}"
        );
    }

    handle.shutdown().await.unwrap();
}

/// F-157 (rc6): the reservation of the worker settings ConfigMap
/// (`kube-system/rustkube-node-config`, which joining workers trust for their
/// host network) holds on an ordinary HTTP collection `POST`, whose URL
/// carries no object name for authorization to check. An identity granted
/// `create` on `kube-system` ConfigMaps is rejected on the decoded name and
/// nothing is stored, while its other ConfigMaps, the server's own publication
/// and `system:masters` break-glass keep working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f157_reserved_node_config_rejects_an_ordinary_collection_create() {
    use rustkube_server_single::node_config::{NAME, NAMESPACE};

    let dir = TempDir::new().unwrap();
    let mut cfg = durable_cfg(dir.path(), "f157-node");
    cfg.agent_join = Some(AgentJoin::default());
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);
    let cms = format!("/api/v1/namespaces/{NAMESPACE}/configmaps");
    let named = format!("{cms}/{NAME}");

    // The publisher's own create at startup.
    let published = admin.get(&named).await.expect(200);
    assert_eq!(
        published.json["metadata"]["labels"]["rustkube.io/addon"], "node-config",
        "{}",
        published.text
    );

    // An ordinary writer of kube-system ConfigMaps.
    let rbac = format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{NAMESPACE}");
    admin
        .post(
            &format!("{rbac}/roles"),
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "f157-cm-writer"},
                "rules": [{"apiGroups": [""], "resources": ["configmaps"],
                           "verbs": ["create", "get"]}],
            }),
        )
        .await
        .expect(201);
    admin
        .post(
            &format!("{rbac}/rolebindings"),
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "f157-cm-writer"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role",
                            "name": "f157-cm-writer"},
                "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User",
                              "name": "f157-writer"}],
            }),
        )
        .await
        .expect(201);
    let writer = Https::new(&handle, "f157-writer", &["system:authenticated"]);

    // The reserved object is absent (break-glass delete) before the writer
    // tries to create it first.
    admin.delete(&named).await.expect(200);
    let forged = |dns: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": NAME, "namespace": NAMESPACE},
            "data": {"clusterDNS": dns, "clusterDomain": "cluster.local",
                     "clusterCIDR": "198.51.100.0/24", "nodeCIDRMaskSize": "28"},
        })
    };
    let denied = writer.post(&cms, &forged("192.0.2.53")).await;
    assert_eq!(
        denied.code, 403,
        "an ordinary writer created the reserved {NAMESPACE}/{NAME} by collection POST: {}",
        denied.text
    );
    let stored = admin.get(&named).await;
    assert_eq!(
        stored.code, 404,
        "nothing stored by the denied create: {}",
        stored.text
    );

    // Its ordinary ConfigMaps still work, and so does break-glass.
    writer
        .post(
            &cms,
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "f157-ordinary"},
                "data": {"k": "v"},
            }),
        )
        .await
        .expect(201);
    admin.post(&cms, &forged("192.0.2.10")).await.expect(201);

    handle.shutdown().await.unwrap();
}

/// V1-pvc-validation: shipped-server parity with upstream v1.37.3
/// `ValidatePersistentVolumeClaim` / `ValidatePersistentVolumeClaimSpec` /
/// `ValidatePersistentVolumeClaimUpdate`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v1_pvc_validation_parity_through_shipped_server() {
    let dir = TempDir::new().unwrap();
    let cfg = durable_cfg(dir.path(), "v1-pvc-val");
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);
    let pvcs = "/api/v1/namespaces/default/persistentvolumeclaims";

    // 1. Bogus accessModes returns 422 Invalid with exact spec.accessModes cause.
    let bad_mode = admin
        .post(
            pvcs,
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "badpvc-mode"},
                "spec": {
                    "accessModes": ["Bogus"],
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }),
        )
        .await;
    assert_eq!(bad_mode.code, 422, "{}", bad_mode.text);
    assert_eq!(bad_mode.json["reason"], "Invalid", "{}", bad_mode.text);
    let causes = bad_mode.json["details"]["causes"].as_array().unwrap();
    assert!(
        causes
            .iter()
            .any(|c| c["field"] == "spec.accessModes" && c["reason"] == "FieldValueNotSupported"),
        "{}",
        bad_mode.text
    );

    // 2. Missing accessModes and missing storage request return 422 Invalid with both causes.
    let empty_spec = admin
        .post(
            pvcs,
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "badpvc-empty"},
                "spec": {},
            }),
        )
        .await;
    assert_eq!(empty_spec.code, 422, "{}", empty_spec.text);
    assert_eq!(empty_spec.json["reason"], "Invalid", "{}", empty_spec.text);
    let causes = empty_spec.json["details"]["causes"].as_array().unwrap();
    assert!(
        causes
            .iter()
            .any(|c| c["field"] == "spec.accessModes" && c["reason"] == "FieldValueRequired"),
        "{}",
        empty_spec.text
    );
    assert!(
        causes.iter().any(|c| c["field"] == "spec.resources[storage]"
            && c["reason"] == "FieldValueRequired"),
        "{}",
        empty_spec.text
    );

    // 3. Mismatched dataSource and dataSourceRef return 422 Invalid.
    let mismatch_ds = admin
        .post(
            pvcs,
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "badpvc-ds"},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                    "dataSource": {"kind": "PersistentVolumeClaim", "name": "src-a"},
                    "dataSourceRef": {"kind": "PersistentVolumeClaim", "name": "src-b"},
                },
            }),
        )
        .await;
    assert_eq!(mismatch_ds.code, 422, "{}", mismatch_ds.text);
    assert_eq!(
        mismatch_ds.json["reason"], "Invalid",
        "{}",
        mismatch_ds.text
    );
    assert!(
        mismatch_ds.message().contains("must match dataSourceRef"),
        "{}",
        mismatch_ds.text
    );

    // 4. Valid PVC with beta storage-class annotation: changing annotation is rejected,
    //    upgrading to matching spec.storageClassName (even dropping annotation) succeeds.
    let mut valid = admin
        .post(
            pvcs,
            &json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {
                    "name": "goodpvc",
                    "annotations": {"volume.beta.kubernetes.io/storage-class": "gold"},
                },
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }),
        )
        .await
        .expect(201)
        .json;
    let mut bad_ann = valid.clone();
    bad_ann["metadata"]["annotations"]["volume.beta.kubernetes.io/storage-class"] = json!("silver");
    let r = admin.put(&format!("{pvcs}/goodpvc"), &bad_ann).await;
    assert_eq!(r.code, 422, "{}", r.text);
    assert_eq!(r.json["reason"], "Invalid", "{}", r.text);

    valid["metadata"]["annotations"]
        .as_object_mut()
        .unwrap()
        .remove("volume.beta.kubernetes.io/storage-class");
    valid["spec"]["storageClassName"] = json!("gold");
    let upgraded = admin
        .put(&format!("{pvcs}/goodpvc"), &valid)
        .await
        .expect(200)
        .json;
    assert_eq!(upgraded["spec"]["storageClassName"], "gold");

    handle.shutdown().await.unwrap();
}

/// N2-csr-certificate: shipped-server parity with upstream v1.37.3
/// `validateCertificate` on `PUT .../certificatesigningrequests/<name>/status`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n2_csr_certificate_validation_parity_through_shipped_server() {
    let dir = TempDir::new().unwrap();
    let cfg = durable_cfg(dir.path(), "n2-csr-cert");
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);
    let csrs = "/apis/certificates.k8s.io/v1/certificatesigningrequests";

    let csr_gen = rk_authn::generate_node_client_csr("n2-node").unwrap();
    let req_b64 = base64_std(csr_gen.csr_pem.as_bytes());
    let created = admin
        .post(
            csrs,
            &json!({
                "apiVersion": "certificates.k8s.io/v1",
                "kind": "CertificateSigningRequest",
                "metadata": {"name": "n2-cert-test"},
                "spec": {
                    "request": req_b64,
                    "signerName": "example.com/signer",
                    "usages": ["client auth"],
                },
            }),
        )
        .await
        .expect(201)
        .json;

    let mut approved = created.clone();
    approved["status"] = json!({
        "conditions": [{"type": "Approved", "status": "True", "reason": "Test"}],
    });
    let approved = admin
        .put(&format!("{csrs}/n2-cert-test/approval"), &approved)
        .await
        .expect(200)
        .json;

    // Malformed PEM certificate (truncated DER `MIIB`, exact regression case).
    let bad_pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    let bad_cert_b64 = base64_std(bad_pem.as_bytes());
    let mut bad_status = approved.clone();
    bad_status["status"]["certificate"] = json!(bad_cert_b64);
    let r = admin
        .put(&format!("{csrs}/n2-cert-test/status"), &bad_status)
        .await;
    assert_eq!(r.code, 422, "{}", r.text);
    assert_eq!(r.json["reason"], "Invalid", "{}", r.text);
    let causes = r.json["details"]["causes"].as_array().unwrap();
    assert!(
        causes
            .iter()
            .any(|c| c["field"] == "status.certificate" && c["reason"] == "FieldValueInvalid"),
        "{}",
        r.text
    );
    assert!(r.message().contains("<certificate data>"), "{}", r.text);

    // Ensure malformed certificate was NOT persisted.
    let current = admin
        .get(&format!("{csrs}/n2-cert-test"))
        .await
        .expect(200)
        .json;
    assert!(
        current["status"]["certificate"]
            .as_str()
            .is_none_or(str::is_empty),
        "{current}"
    );

    // Valid PEM X.509 certificate succeeds.
    let ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig::default(),
        &rk_authn::SystemClock,
    )
    .unwrap();
    let signed = ca
        .sign_public_key(
            &rk_authn::LeafCertSpec::client("n2-node", vec![]),
            &csr_gen.public_key,
            &rk_authn::SystemClock,
        )
        .unwrap();
    let good_b64 = base64_std(signed.cert_pem.as_bytes());
    let mut good_status = current;
    good_status["status"]["certificate"] = json!(good_b64);
    let ok = admin
        .put(&format!("{csrs}/n2-cert-test/status"), &good_status)
        .await
        .expect(200)
        .json;
    assert_eq!(ok["status"]["certificate"], good_b64);

    handle.shutdown().await.unwrap();
}

/// N3-csr-signer: shipped-server parity with upstream v1.37.3
/// `ValidateSignerName` on `POST .../certificatesigningrequests`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n3_csr_signer_validation_parity_through_shipped_server() {
    let dir = TempDir::new().unwrap();
    let cfg = durable_cfg(dir.path(), "n3-csr-signer");
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);
    let csrs = "/apis/certificates.k8s.io/v1/certificatesigningrequests";

    let csr_gen = rk_authn::generate_node_client_csr("n3-node").unwrap();
    let req_b64 = base64_std(csr_gen.csr_pem.as_bytes());

    for (name, signer, want_substr) in [
        (
            "bad-upper",
            "Example.COM/foo",
            r#"validating label "Example""#,
        ),
        (
            "bad-single-seg",
            "localhost/foo",
            "should be a domain with at least two segments separated by dots",
        ),
        (
            "bad-extra-slash",
            "example.com/a/b",
            "must be a fully qualified domain and path",
        ),
        (
            "bad-legacy",
            "kubernetes.io/legacy-unknown",
            "the legacy signerName is not allowed via this API version",
        ),
    ] {
        let r = admin
            .post(
                csrs,
                &json!({
                    "apiVersion": "certificates.k8s.io/v1",
                    "kind": "CertificateSigningRequest",
                    "metadata": {"name": name},
                    "spec": {
                        "request": req_b64,
                        "signerName": signer,
                        "usages": ["client auth"],
                    },
                }),
            )
            .await;
        assert_eq!(r.code, 422, "{name} ({signer}): {}", r.text);
        assert_eq!(r.json["reason"], "Invalid", "{name} ({signer}): {}", r.text);
        let causes = r.json["details"]["causes"].as_array().unwrap();
        assert!(
            causes
                .iter()
                .any(|c| c["field"] == "spec.signerName" && c["reason"] == "FieldValueInvalid"),
            "{name} ({signer}): {}",
            r.text
        );
        assert!(
            r.message().contains(want_substr),
            "{name} ({signer}): expected `{want_substr}` in {}",
            r.text
        );
    }

    handle.shutdown().await.unwrap();
}
