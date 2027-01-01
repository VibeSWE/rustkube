//! REST controllers in the shipped server: the storage commit histogram, v11
//! RBAC migration, PVC protection, Job/CronJob, CSR signing, HPA and quota.

use super::*;

// ---------------------------------------------------------------------------
// Production storage commit histogram (`etcd_request_duration_seconds`): the
// shadow-soak control-plane gate (`tools/shadow-soak/shadow_soak.py`
// `commit_histogram`) reads the write operations of this histogram from the
// shipped server's `/metrics`.
// ---------------------------------------------------------------------------

/// The write `operation` labels the soak harness folds into commit latency.
const COMMIT_OPERATIONS: [&str; 4] = ["create", "update", "delete", "txn"];

/// One `name{k="v",...} value` exposition line (label values without `,`/`"`).
fn prom_line(line: &str) -> Option<(&str, BTreeMap<&str, &str>, &str)> {
    if line.starts_with('#') {
        return None;
    }
    let (series, value) = line.rsplit_once(' ')?;
    let (name, labels) = match series.split_once('{') {
        Some((n, rest)) => (n, rest.strip_suffix('}')?),
        None => (series, ""),
    };
    let mut map = BTreeMap::new();
    for kv in labels.split(',').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=')?;
        map.insert(k, v.strip_prefix('"')?.strip_suffix('"')?);
    }
    Some((name, map, value))
}

/// Committed-write histogram of `resource` in group `""`, summed over
/// [`COMMIT_OPERATIONS`] exactly as the soak harness sums it: `(count,
/// cumulative buckets by bound with "+Inf" last, sum)`. Asserts every
/// per-series invariant the harness relies on (cumulative buckets, `+Inf`
/// bucket == `_count`, finite non-negative `_sum`).
fn commit_hist(body: &str, resource: &str) -> (u64, Vec<(String, u64)>, f64) {
    let base = "etcd_request_duration_seconds";
    let mut count = 0u64;
    let mut sum = 0f64;
    let mut buckets: BTreeMap<String, u64> = BTreeMap::new();
    type SeriesHistogram = (Vec<(f64, u64)>, Option<u64>);
    let mut per_series: BTreeMap<String, SeriesHistogram> = BTreeMap::new();
    for (name, labels, value) in body.lines().filter_map(prom_line) {
        let Some(suffix) = name.strip_prefix(base) else {
            continue;
        };
        let op = labels.get("operation").copied().unwrap_or("");
        if labels.get("group").copied() != Some("")
            || labels.get("resource").copied() != Some(resource)
            || !COMMIT_OPERATIONS.contains(&op)
        {
            continue;
        }
        match suffix {
            "_bucket" => {
                let le = labels.get("le").copied().expect("bucket without le");
                let v: u64 = value.parse().expect("integer bucket count");
                let bound = if le == "+Inf" {
                    f64::INFINITY
                } else {
                    le.parse::<f64>().expect("numeric le")
                };
                per_series
                    .entry(op.to_owned())
                    .or_default()
                    .0
                    .push((bound, v));
                *buckets.entry(le.to_owned()).or_default() += v;
            }
            "_count" => {
                let v: u64 = value.parse().expect("integer _count");
                per_series.entry(op.to_owned()).or_default().1 = Some(v);
                count += v;
            }
            "_sum" => {
                let v: f64 = value.parse().expect("numeric _sum");
                assert!(
                    v.is_finite() && v >= 0.0,
                    "{op} _sum {v} must be finite >= 0"
                );
                sum += v;
            }
            _ => {}
        }
    }
    for (op, (mut rows, series_count)) in per_series {
        rows.sort_by(|a, b| a.0.total_cmp(&b.0));
        assert!(
            rows.last().is_some_and(|r| r.0.is_infinite()),
            "{op}: no +Inf bucket"
        );
        assert!(
            rows.windows(2).all(|w| w[0].1 <= w[1].1),
            "{op}: buckets must be cumulative: {rows:?}"
        );
        let inf = rows.last().map(|r| r.1);
        assert_eq!(inf, series_count, "{op}: +Inf bucket must equal _count");
    }
    let mut ordered: Vec<(String, u64)> = buckets.into_iter().collect();
    ordered.sort_by(|a, b| {
        let key = |s: &str| {
            if s == "+Inf" {
                f64::INFINITY
            } else {
                s.parse::<f64>().unwrap_or(f64::NAN)
            }
        };
        key(&a.0).total_cmp(&key(&b.0))
    });
    (count, ordered, sum)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_commit_histogram_is_served_on_metrics_for_real_writes() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig::for_tests(dir.path());
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let kc_yaml = std::fs::read_to_string(handle.kubeconfig_path()).unwrap();
    let kc = rk_authn::AdminKubeconfig::parse_yaml(&kc_yaml).unwrap();
    let creds = Some((kc.client_cert_pem.as_str(), kc.client_key_pem.as_str()));
    let addr = handle.local_addr();

    let (code, before) = raw_https_get(addr, "/metrics", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200, "/metrics: {before}");
    let (count_before, _, _) = commit_hist(&before, "configmaps");

    // Real committed writes over HTTPS: create, update (PUT), delete.
    let path = "/api/v1/namespaces/default/configmaps";
    let (code, body) = raw_https_post_json(
        addr,
        path,
        &kc.ca_cert_pem,
        creds,
        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"commit-hist-probe"},"data":{"k":"v1"}}"#,
    )
    .await;
    assert_eq!(code, 201, "ConfigMap create must commit: {body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rv = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let update = format!(
        r#"{{"apiVersion":"v1","kind":"ConfigMap","metadata":{{"name":"commit-hist-probe","resourceVersion":"{rv}"}},"data":{{"k":"v2"}}}}"#
    );
    let (code, body) = raw_https_http1_write(
        addr,
        "PUT",
        &format!("{path}/commit-hist-probe"),
        "application/json",
        &kc.ca_cert_pem,
        creds,
        &update,
    )
    .await;
    assert_eq!(code, 200, "ConfigMap update must commit: {body}");
    let (code, body) = raw_https_request(
        addr,
        "DELETE",
        &format!("{path}/commit-hist-probe"),
        &kc.ca_cert_pem,
        creds,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(code, 200, "ConfigMap delete must commit: {body}");

    let (code, after) = raw_https_get(addr, "/metrics", &kc.ca_cert_pem, creds).await;
    assert_eq!(code, 200, "/metrics: {after}");
    assert!(
        after.contains("# TYPE etcd_request_duration_seconds histogram"),
        "etcd_request_duration_seconds must be exported as a histogram"
    );
    // (A delete may commit as a single-key `delete` or as a multi-key `txn`
    // with its companion keys; both are commit operations the gate counts.)
    for op in ["create", "update"] {
        let series = format!(
            "etcd_request_duration_seconds_count{{operation=\"{op}\",group=\"\",resource=\"configmaps\"}}"
        );
        assert!(
            after.lines().any(|l| l.starts_with(&series)),
            "committed {op} must be recorded as {series}"
        );
    }
    let (count_after, buckets, sum) = commit_hist(&after, "configmaps");
    assert!(
        count_after >= count_before + 3,
        "3 committed writes must advance the commit count ({count_before} -> {count_after})"
    );
    assert!(sum > 0.0, "_sum must carry the measured commit latency");
    assert!(buckets.len() > 1, "finite buckets and +Inf: {buckets:?}");
    assert!(
        buckets.iter().any(|b| b.0 == "0.25"),
        "the shipped commit histogram must carry the exact le=\"0.25\" SLO bucket: {buckets:?}"
    );
    assert_eq!(buckets.last().map(|b| b.0.as_str()), Some("+Inf"));
    assert_eq!(buckets.last().map(|b| b.1), Some(count_after));
    assert!(
        buckets.windows(2).all(|w| w[0].1 <= w[1].1),
        "summed buckets must stay cumulative: {buckets:?}"
    );
    handle.shutdown().await.unwrap();
}

/// rk-controllers-rest: the additive controller-manager grants
/// (`system:rk-controller-manager:controllers-rest`) are created by a fresh
/// bootstrap, granted exactly once (`v11-controllers-rest`) to a store that
/// recorded the previous (`v10-device-taint-eviction`) migration, never rewrite
/// the main role, and
/// are never recreated after an administrator deletes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_v11_migration_grants_the_additive_role_exactly_once() {
    use rustkube_server_single::authz::{
        KEY_RBAC_MIGRATION_MARKER, MIGRATION_V10_DEVICE_TAINT_EVICTION, ROLE_CONTROLLER_MANAGER,
        controller_manager_cluster_role, controller_manager_rest_cluster_role,
    };
    use rustkube_server_single::rbac_migration::latest_marker;
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let ctx = RequestContext::new(Identity::apiserver());

    // 1. Fresh boot: both objects, the exact compiled rules, latest marker.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(rest_rbac_exists(&remote).await, (true, true));
    let role = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            rustkube_server_single::authz::ROLE_CONTROLLER_MANAGER_REST,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(role.0.rules, controller_manager_rest_cluster_role().rules);
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(latest_marker().to_vec())
    );

    // 2. Rewind to a store of the previous release: no additive objects,
    //    marker v10, and a main role an administrator narrowed.
    delete_rest_rbac(&remote).await;
    let mut main = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    let mut narrowed = controller_manager_cluster_role().rules.unwrap();
    narrowed.truncate(2);
    main.0.rules = Some(narrowed.clone());
    remote
        .update_typed(&ctx, &main, &UpdateOptions::default())
        .await
        .unwrap();
    h.store()
        .txn(TxnRequest::put(
            KEY_RBAC_MIGRATION_MARKER,
            MIGRATION_V10_DEVICE_TAINT_EVICTION.to_vec(),
        ))
        .await
        .unwrap();
    h.shutdown().await.unwrap();

    // 3. Upgrade boot: granted once; the administrator's main role is kept.
    let h = SingleNodeServer::start(durable()).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    assert_eq!(rest_rbac_exists(&remote).await, (true, true));
    let main = remote
        .get_typed::<CrObj>(
            &ctx,
            NamespaceScope::Cluster,
            ROLE_CONTROLLER_MANAGER,
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        main.0.rules,
        Some(narrowed),
        "main role must not be rewritten"
    );
    assert_eq!(
        stored_value(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
        Some(latest_marker().to_vec())
    );

    // 4. An administrator's deletion survives every later restart.
    delete_rest_rbac(&remote).await;
    h.shutdown().await.unwrap();
    for _ in 0..2 {
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        assert_eq!(rest_rbac_exists(&remote).await, (false, false));
        h.shutdown().await.unwrap();
    }
}

type JobObj = rk_controller_manager::Kube<rk_api_batch::Job>;
type CronJobObj = rk_controller_manager::Kube<rk_api_batch::CronJob>;

/// rk-controllers-rest (data safety): in the shipped server a
/// PersistentVolumeClaim carries `kubernetes.io/pvc-protection` from its
/// first revision (admission), a claim used by a scheduled pod survives
/// `delete` (it only gets a `deletionTimestamp`) until that pod is gone,
/// and only then the protection controller releases it. A PersistentVolume
/// gets `kubernetes.io/pv-protection` the same way and an unbound one is
/// released on delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_pvc_in_use_survives_delete_until_its_pod_is_gone() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let node = cfg.node_name.clone();
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());
    let storage = || {
        let mut m = BTreeMap::new();
        m.insert(
            "storage".to_owned(),
            Quantity::new(1 << 30, Format::BinarySI),
        );
        m
    };

    let pvc = PvcObj(PersistentVolumeClaim {
        type_meta: PersistentVolumeClaim::type_meta(),
        metadata: ObjectMeta {
            name: "data".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeClaimSpec {
            access_modes: vec!["ReadWriteOnce".to_owned()],
            resources: VolumeResourceRequirements {
                requests: Some(storage()),
                ..VolumeResourceRequirements::default()
            },
            ..PersistentVolumeClaimSpec::default()
        },
        ..PersistentVolumeClaim::default()
    });
    let created = remote
        .create_typed(&ctx, &pvc, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        created.0.metadata.finalizers,
        ["kubernetes.io/pvc-protection"],
        "admission must add the finalizer on create"
    );

    // A pod bound to the node that mounts the claim.
    let mut pod = sample_pod("default", "consumer");
    pod.0.spec.node_name.clone_from(&node);
    pod.0.spec.volumes = vec![Volume {
        name: "data".to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: "data".to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    }];
    remote
        .create_typed(&ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    // Let the protection controller's pod informer see the consumer first.
    tokio::time::sleep(Duration::from_millis(500)).await;

    remote
        .delete_typed::<PvcObj>(&ctx, ns(), "data", &DeleteOptions::default())
        .await
        .unwrap();
    // In use: it stays, terminating, for as long as the pod exists.
    for _ in 0..15 {
        let cur = remote
            .get_typed::<PvcObj>(&ctx, ns(), "data", &GetOptions::default())
            .await
            .expect("a PVC in use must survive delete");
        assert!(cur.0.metadata.deletion_timestamp.is_some());
        assert_eq!(cur.0.metadata.finalizers, ["kubernetes.io/pvc-protection"]);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Pod gone (force delete) => the claim is released.
    let force = DeleteOptions {
        grace_period_seconds: Some(0),
        ..DeleteOptions::default()
    };
    remote
        .delete_typed::<PodObj>(&ctx, ns(), "consumer", &force)
        .await
        .unwrap();
    eventually(
        "PVC released after its pod is gone",
        Duration::from_secs(20),
        || async {
            match remote
                .get_typed::<PvcObj>(&ctx, ns(), "data", &GetOptions::default())
                .await
            {
                Err(e) if e.is_not_found() => Some(()),
                _ => None,
            }
        },
    )
    .await;

    // PersistentVolume: finalizer from admission, released when unbound.
    let mut pv = rk_api_core::PersistentVolume::default();
    pv.metadata.name = "pv-a".to_owned();
    pv.spec.capacity = Some(storage());
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.persistent_volume_source.host_path =
        Some(Box::new(rk_api_core::HostPathVolumeSource {
            path: "/tmp/pv-a".to_owned(),
            type_: None,
        }));
    let created = remote
        .create_typed(
            &ctx,
            &rk_controller_manager::Kube::new(pv),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        created.0.metadata.finalizers,
        ["kubernetes.io/pv-protection"]
    );
    remote
        .delete_typed::<PvObj>(
            &ctx,
            NamespaceScope::Cluster,
            "pv-a",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    eventually("unbound PV released", Duration::from_secs(20), || async {
        match remote
            .get_typed::<PvObj>(
                &ctx,
                NamespaceScope::Cluster,
                "pv-a",
                &GetOptions::default(),
            )
            .await
        {
            Err(e) if e.is_not_found() => Some(()),
            _ => None,
        }
    })
    .await;
    h.shutdown().await.unwrap();
}

/// rk-controllers-rest: the shipped server runs the Job and CronJob
/// controllers under the controller-manager identity (RBAC from the
/// additive role): a Job gets its pod and status, and a CronJob creates its
/// first Job at the next schedule time and records it in its status.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_cronjob_and_job_controllers_run_in_the_shipped_server() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());
    let template = || {
        let mut t = rk_api_core::PodTemplateSpec::default();
        t.spec.restart_policy = "Never".to_owned();
        t.spec.containers = Some(vec![Container {
            name: "c".to_owned(),
            image: "busybox:1.36".to_owned(),
            ..Container::default()
        }]);
        t
    };

    let mut job = rk_api_batch::Job::default();
    job.metadata.name = "one".to_owned();
    job.metadata.namespace = "default".to_owned();
    job.spec.template = template();
    let created = remote
        .create_typed(
            &ctx,
            &rk_controller_manager::Kube::new(job),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let uid = created.0.metadata.uid.clone();
    assert_eq!(
        created
            .0
            .spec
            .selector
            .as_ref()
            .and_then(|s| s.match_labels.as_ref()),
        Some(&BTreeMap::from([(
            "batch.kubernetes.io/controller-uid".to_owned(),
            uid
        )])),
        "the apiserver generates the Job selector"
    );
    eventually(
        "Job controller starts the Job",
        Duration::from_secs(20),
        || async {
            let j = remote
                .get_typed::<JobObj>(&ctx, ns(), "one", &GetOptions::default())
                .await
                .ok()?;
            j.0.status.start_time.is_some().then_some(())
        },
    )
    .await;

    let mut cj = rk_api_batch::CronJob::default();
    cj.metadata.name = "tick".to_owned();
    cj.metadata.namespace = "default".to_owned();
    cj.spec.schedule = "* * * * *".to_owned();
    cj.spec.job_template.spec.template = template();
    remote
        .create_typed(
            &ctx,
            &rk_controller_manager::Kube::new(cj),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let active = eventually(
        "CronJob creates a Job at its next schedule time",
        Duration::from_secs(80),
        || async {
            let cj = remote
                .get_typed::<CronJobObj>(&ctx, ns(), "tick", &GetOptions::default())
                .await
                .ok()?;
            cj.0.status.last_schedule_time?;
            cj.0.status.active.first().cloned()
        },
    )
    .await;
    assert!(active.name.starts_with("tick-"), "{}", active.name);
    let job = remote
        .get_typed::<JobObj>(&ctx, ns(), &active.name, &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(job.0.metadata.uid, active.uid);
    let owner = &job.0.metadata.owner_references[0];
    assert_eq!(
        (owner.kind.as_str(), owner.name.as_str()),
        ("CronJob", "tick")
    );
    assert_eq!(owner.controller, Some(true));
    h.shutdown().await.unwrap();
}

/// rk-controllers-rest (exit criterion "CSR approval for kubelet serving
/// certs"), in the shipped server without agent-join:
///
/// * an approved `kubernetes.io/kubelet-serving` request is signed by the
///   cluster CA (upstream `csrsigning`);
/// * an approved serving request that is not a valid kubelet serving CSR
///   (no SAN) gets `Failed` and no certificate;
/// * a `kube-apiserver-client-kubelet` request created by somebody who is
///   neither the node itself nor a bootstrap token is left unapproved by
///   the approver (upstream `csrapproving`: no recognizer matches);
/// * `CertificateSubjectRestriction` refuses a `kube-apiserver-client`
///   request for `system:masters` at create.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_kubelet_serving_csr_is_signed_once_approved() {
    use rk_api_certificates::CertificateSigningRequestCondition;
    const SERVING: &str = "kubernetes.io/kubelet-serving";
    const SERVING_USAGES: &[&str] = &["digital signature", "server auth"];
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let get = |name: &'static str| {
        let (remote, ctx) = (remote.clone(), ctx.clone());
        async move {
            remote
                .get_typed::<CsrObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
                .await
                .unwrap()
        }
    };
    let approve = |mut csr: CsrObj| {
        let (remote, ctx) = (remote.clone(), ctx.clone());
        async move {
            csr.0
                .status
                .conditions
                .push(CertificateSigningRequestCondition {
                    type_: "Approved".to_owned(),
                    status: "True".to_owned(),
                    reason: "KubectlApprove".to_owned(),
                    message: "This CSR was approved by kubectl certificate approve.".to_owned(),
                    ..CertificateSigningRequestCondition::default()
                });
            let target = ObjectRef::cluster(CsrObj::gvr(), csr.0.metadata.name.clone());
            remote
                .update_subresource_typed(
                    &ctx,
                    &target,
                    &Subresource::Custom("approval".to_owned()),
                    &csr,
                    &UpdateOptions::default(),
                )
                .await
                .unwrap()
        }
    };

    // 1. Valid serving request: approved by the admin, signed by the signer.
    let created = remote
        .create_typed(
            &ctx,
            &csr_object(
                "serving",
                SERVING,
                SERVING_USAGES,
                node_csr_pem("node-a", true),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        get("serving").await.0.status.conditions.is_empty(),
        "serving requests are never auto-approved"
    );
    approve(created).await;
    let pem = eventually(
        "serving certificate issued",
        Duration::from_secs(20),
        || async { get("serving").await.0.status.certificate },
    )
    .await;
    let cert = rk_authn::parse_certificate(
        &rk_authn::decode_pem_all(core::str::from_utf8(&pem).unwrap(), "CERTIFICATE").unwrap()[0],
    )
    .unwrap();
    assert_eq!(cert.subject_cn.as_deref(), Some("system:node:node-a"));

    // 2. Approved but not a kubelet serving CSR (no SAN): Failed, unsigned.
    let created = remote
        .create_typed(
            &ctx,
            &csr_object(
                "no-san",
                SERVING,
                SERVING_USAGES,
                node_csr_pem("node-a", false),
            ),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    approve(created).await;
    let failed = eventually(
        "invalid serving request fails",
        Duration::from_secs(20),
        || async {
            let c = get("no-san").await;
            c.0.status
                .conditions
                .iter()
                .any(|c| c.type_ == "Failed")
                .then_some(c)
        },
    )
    .await;
    assert!(failed.0.status.certificate.is_none());

    // 3. A node client request by a requester WITHOUT `nodeclient` /
    //    `selfnodeclient` RBAC permission: SAR denies it and the approver
    //    leaves it pending.
    let mut cr_csr = rk_api_rbac::ClusterRole::default();
    cr_csr.metadata.name = "test-csr-only".to_owned();
    cr_csr.rules = Some(vec![rk_api_rbac::PolicyRule {
        verbs: Some(vec!["create".to_owned(), "get".to_owned()]),
        api_groups: vec!["certificates.k8s.io".to_owned()],
        resources: vec!["certificatesigningrequests".to_owned()],
        ..rk_api_rbac::PolicyRule::default()
    }]);
    remote
        .create_typed(&ctx, &CrObj(cr_csr), &CreateOptions::default())
        .await
        .unwrap();
    let mut crb_csr = rk_api_rbac::ClusterRoleBinding::default();
    crb_csr.metadata.name = "test-csr-only".to_owned();
    crb_csr.role_ref = rk_api_rbac::RoleRef {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "ClusterRole".to_owned(),
        name: "test-csr-only".to_owned(),
    };
    crb_csr.subjects = vec![rk_api_rbac::Subject {
        kind: "User".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: "unprivileged-csr-user".to_owned(),
        namespace: String::new(),
    }];
    remote
        .create_typed(&ctx, &CrbObj(crb_csr), &CreateOptions::default())
        .await
        .unwrap();
    let unpriv_leaf = h
        .pki()
        .issue_client_cert("unprivileged-csr-user", Vec::new())
        .unwrap();
    let unpriv_kc = rk_authn::AdminKubeconfig {
        cluster_name: "rk".to_owned(),
        server_url: h.server_url().to_owned(),
        context_name: "ctx".to_owned(),
        user_name: "unprivileged-csr-user".to_owned(),
        ca_cert_pem: h.pki().ca_cert_pem().to_owned(),
        client_cert_pem: unpriv_leaf.cert_pem,
        client_key_pem: unpriv_leaf.key_pem,
    };
    let unpriv_kc_path = dir.path().join("unpriv.kubeconfig");
    std::fs::write(&unpriv_kc_path, unpriv_kc.to_yaml().unwrap()).unwrap();
    let unpriv = RemoteClient::from_kubeconfig_file(&unpriv_kc_path).unwrap();
    eventually(
        "RBAC syncs unprivileged CSR role",
        Duration::from_secs(10),
        || async {
            unpriv
                .create_typed(
                    &ctx,
                    &csr_object(
                        "not-the-node",
                        "kubernetes.io/kube-apiserver-client-kubelet",
                        &["digital signature", "client auth"],
                        node_csr_pem("node-a", false),
                    ),
                    &CreateOptions::default(),
                )
                .await
                .ok()
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let pending = get("not-the-node").await;
    assert!(
        pending.0.status.conditions.is_empty(),
        "{:?}",
        pending.0.status
    );
    assert!(pending.0.status.certificate.is_none());

    // 4. CertificateSubjectRestriction.
    let masters = rk_authn::generate_csr("root", &["system:masters".to_owned()])
        .unwrap()
        .csr_pem
        .into_bytes();
    let err = remote
        .create_typed(
            &ctx,
            &csr_object(
                "masters",
                "kubernetes.io/kube-apiserver-client",
                &["digital signature", "client auth"],
                masters,
            ),
            &CreateOptions::default(),
        )
        .await
        .expect_err("system:masters client CSR must be refused");
    assert!(err.is_forbidden(), "{err}");
    assert!(
        err.to_string()
            .contains("system:masters group is not allowed"),
        "{err}"
    );
    h.shutdown().await.unwrap();
}

/// rk-controllers-rest (exit criterion: HPA scales on resource and external
/// metrics): the HPA controller of the shipped server scales a Deployment
/// up and down through the real `/scale` subresource — first on a CPU
/// utilization target, then (after a spec update) on an external metric —
/// and records `desiredReplicas`, `currentMetrics` and its conditions. The
/// metrics APIs are fed through [`ServerConfig::hpa_metrics`]; everything
/// else (the `autoscaling/v2` kind, RBAC of the controller identity,
/// Deployment / ReplicaSet controllers, kubelet readiness) is the server's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_hpa_scales_a_deployment_on_resource_and_external_metrics() {
    use rk_api_autoscaling::autoscaling_v2 as v2;
    use rk_controller_manager::Kube;
    use rk_controller_manager::podautoscaler::metrics::{
        MetricsFetch, MetricsFetchFuture, MetricsQuery,
    };

    #[derive(Default)]
    struct Feed {
        pods: Vec<String>,
        cpu_milli: i64,
        external_milli: i64,
        queries: Vec<MetricsQuery>,
    }
    let feed = Arc::new(std::sync::Mutex::new(Feed::default()));
    let fetch = {
        let feed = Arc::clone(&feed);
        MetricsFetch::new(move |q: MetricsQuery| {
            let feed = Arc::clone(&feed);
            let fut: MetricsFetchFuture = Box::pin(async move {
                let mut feed = feed.lock().unwrap();
                feed.queries.push(q.clone());
                // Samples newer than any readiness transition: a pod inside
                // its CPU initialisation period is not discounted.
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let ts = rk_api_meta::Time::from_unix_seconds(i64::try_from(secs).unwrap() + 120)
                    .to_string();
                match (q.group, q.path.as_str()) {
                    ("metrics.k8s.io", "pods") => Ok(feed
                        .pods
                        .iter()
                        .map(|name| {
                            serde_json::json!({
                                "metadata": {"name": name, "namespace": q.namespace},
                                "timestamp": ts,
                                "window": "30s",
                                "containers": [{
                                    "name": "c",
                                    "usage": {"cpu": format!("{}m", feed.cpu_milli)},
                                }],
                            })
                        })
                        .collect()),
                    ("external.metrics.k8s.io", "queue-depth") => Ok(vec![serde_json::json!({
                        "metricName": "queue-depth",
                        "timestamp": ts,
                        "value": format!("{}m", feed.external_milli),
                    })]),
                    other => Err(format!("unexpected metrics query {other:?}")),
                }
            });
            fut
        })
    };

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    cfg.hpa_metrics = Some(fetch);
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());

    let labels = BTreeMap::from([("app".to_owned(), "web".to_owned())]);
    let mut dep = rk_api_apps::Deployment::default();
    dep.metadata.name = "web".to_owned();
    dep.metadata.namespace = "default".to_owned();
    dep.spec.replicas = Some(1);
    dep.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
        match_labels: Some(labels.clone()),
        ..rk_api_meta::LabelSelector::default()
    }));
    dep.spec.template.metadata.labels = Some(labels);
    let mut c = Container {
        name: "c".to_owned(),
        image: "busybox:1.36".to_owned(),
        ..Container::default()
    };
    c.resources.requests = Some(BTreeMap::from([(
        "cpu".to_owned(),
        Quantity::new_milli(100, Format::DecimalSI),
    )]));
    dep.spec.template.spec.containers = Some(vec![c]);
    remote
        .create_typed(&ctx, &Kube::new(dep), &CreateOptions::default())
        .await
        .unwrap();

    // Keeps the feed's pod list equal to the Deployment's Ready pods and
    // returns (spec.replicas, ready pods).
    let observe = || async {
        let pods = remote
            .list_typed::<PodObj>(&ctx, ns(), &ListOptions::default())
            .await
            .unwrap();
        let ready: Vec<String> = pods
            .items
            .iter()
            .filter(|p| p.0.status.phase == "Running" && pod_is_ready(&p.0))
            .filter(|p| p.0.metadata.deletion_timestamp.is_none())
            .map(|p| p.0.metadata.name.clone())
            .collect();
        let n = ready.len();
        feed.lock().unwrap().pods = ready;
        let dep = remote
            .get_typed::<Kube<rk_api_apps::Deployment>>(&ctx, ns(), "web", &GetOptions::default())
            .await
            .unwrap();
        (dep.0.spec.replicas.unwrap_or(0), n)
    };
    let get_hpa = || async {
        remote
            .get_typed::<Kube<v2::HorizontalPodAutoscaler>>(
                &ctx,
                ns(),
                "web",
                &GetOptions::default(),
            )
            .await
            .unwrap()
            .0
    };
    let condition = |hpa: &v2::HorizontalPodAutoscaler, type_: &str| {
        hpa.status
            .conditions
            .iter()
            .find(|c| c.type_ == type_)
            .map(|c| (c.status.clone(), c.reason.clone()))
    };
    eventually(
        "the first pod is Ready",
        Duration::from_secs(30),
        || async { (observe().await == (1, 1)).then_some(()) },
    )
    .await;

    // --- resource metric: 200m used of a 100m request, 50% target -> 4.
    feed.lock().unwrap().cpu_milli = 200;
    let mut hpa = v2::HorizontalPodAutoscaler::default();
    hpa.metadata.name = "web".to_owned();
    hpa.metadata.namespace = "default".to_owned();
    hpa.spec.scale_target_ref = v2::CrossVersionObjectReference {
        api_version: "apps/v1".to_owned(),
        kind: "Deployment".to_owned(),
        name: "web".to_owned(),
    };
    hpa.spec.min_replicas = Some(1);
    hpa.spec.max_replicas = 4;
    hpa.spec.metrics = vec![v2::MetricSpec {
        type_: "Resource".to_owned(),
        resource: Some(Box::new(v2::ResourceMetricSource {
            name: "cpu".to_owned(),
            target: v2::MetricTarget {
                type_: "Utilization".to_owned(),
                average_utilization: Some(50),
                ..v2::MetricTarget::default()
            },
        })),
        ..v2::MetricSpec::default()
    }];
    // Scale down without the 5 minute stabilisation window.
    hpa.spec.behavior = Some(Box::new(v2::HorizontalPodAutoscalerBehavior {
        scale_up: None,
        scale_down: Some(Box::new(v2::HPAScalingRules {
            stabilization_window_seconds: Some(0),
            ..v2::HPAScalingRules::default()
        })),
    }));
    let created = remote
        .create_typed(&ctx, &Kube::new(hpa), &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        created
            .0
            .spec
            .behavior
            .as_ref()
            .unwrap()
            .scale_up
            .as_ref()
            .unwrap()
            .policies
            .as_ref()
            .unwrap()
            .len(),
        2,
        "the apiserver defaults behavior.scaleUp"
    );
    eventually("HPA scales up on CPU", Duration::from_secs(40), || async {
        (observe().await.0 == 4).then_some(())
    })
    .await;
    let got = eventually(
        "HPA status after the scale-up",
        Duration::from_secs(20),
        || async {
            let hpa = get_hpa().await;
            (hpa.status.desired_replicas == 4).then_some(hpa)
        },
    )
    .await;
    assert_eq!(
        condition(&got, "ScalingActive"),
        Some(("True".to_owned(), "ValidMetricFound".to_owned()))
    );
    assert_eq!(
        condition(&got, "AbleToScale").map(|c| c.0),
        Some("True".to_owned())
    );
    assert!(got.status.last_scale_time.is_some());
    let metric = got.status.current_metrics.as_ref().unwrap()[0]
        .resource
        .clone()
        .unwrap();
    assert_eq!(metric.current.average_utilization, Some(200));
    eventually("four Ready pods", Duration::from_secs(40), || async {
        (observe().await == (4, 4)).then_some(())
    })
    .await;

    // --- 10m used: 10% of the request -> back to minReplicas.
    feed.lock().unwrap().cpu_milli = 10;
    eventually(
        "HPA scales down on CPU",
        Duration::from_secs(60),
        || async { (observe().await.0 == 1).then_some(()) },
    )
    .await;
    eventually("one Ready pod", Duration::from_secs(40), || async {
        (observe().await == (1, 1)).then_some(())
    })
    .await;

    // --- external metric (AverageValue 10): 35 -> 4 replicas, 5 -> 1.
    feed.lock().unwrap().external_milli = 35_000;
    let mut hpa = get_hpa().await;
    hpa.spec.metrics = vec![v2::MetricSpec {
        type_: "External".to_owned(),
        external: Some(Box::new(v2::ExternalMetricSource {
            metric: v2::MetricIdentifier {
                name: "queue-depth".to_owned(),
                selector: None,
            },
            target: v2::MetricTarget {
                type_: "AverageValue".to_owned(),
                average_value: Some(Quantity::new_milli(10_000, Format::DecimalSI)),
                ..v2::MetricTarget::default()
            },
        })),
        ..v2::MetricSpec::default()
    }];
    remote
        .update_typed(&ctx, &Kube::new(hpa), &UpdateOptions::default())
        .await
        .unwrap();
    eventually(
        "HPA scales up on the external metric",
        Duration::from_secs(40),
        || async { (observe().await.0 == 4).then_some(()) },
    )
    .await;
    let got = eventually(
        "HPA status for the external metric",
        Duration::from_secs(20),
        || async {
            let hpa = get_hpa().await;
            hpa.status
                .current_metrics
                .as_ref()
                .is_some_and(|m| m.first().is_some_and(|m| m.type_ == "External"))
                .then_some(hpa)
        },
    )
    .await;
    let external = got.status.current_metrics.as_ref().unwrap()[0]
        .external
        .clone()
        .unwrap();
    assert_eq!(external.metric.name, "queue-depth");
    assert!(external.current.average_value.is_some());
    feed.lock().unwrap().external_milli = 5_000;
    eventually(
        "HPA scales down on the external metric",
        Duration::from_secs(60),
        || async { (observe().await.0 == 1).then_some(()) },
    )
    .await;

    // The controller queried exactly the two metrics APIs, in the HPA's
    // namespace, with the Deployment's selector.
    let queries = std::mem::take(&mut feed.lock().unwrap().queries);
    assert!(queries.iter().any(|q| q.group == "metrics.k8s.io"
        && q.namespace == "default"
        && q.path == "pods"
        && q.label_selector == "app=web"));
    assert!(
        queries
            .iter()
            .any(|q| q.group == "external.metrics.k8s.io" && q.path == "queue-depth")
    );
    h.shutdown().await.unwrap();
}

/// rk-controllers-rest: the shipped server runs the ResourceQuota
/// controller under its upstream `kube-system/resourcequota-controller`
/// ServiceAccount identity (V20 `system:controller:resourcequota-controller`
/// role). A new quota gets
/// `status.hard` and the namespace's current usage; creating and deleting
/// counted objects moves `status.used` — pods and their requests, a legacy
/// object count (`configmaps`), and a `count/<resource>.<group>` of a kind
/// the controller has no cache for (`count/replicasets.apps`).
///
/// F-241: the expected `configmaps` count is always the namespace's live
/// one. The root-CA publisher creates `kube-root-ca.crt` in `default`
/// asynchronously after start, under CPU contention after the quota's first
/// status, so a count fixed at the first status never matches again. The
/// test creates a `late-arrival` config map after the first status to pin
/// exactly that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_resourcequota_status_tracks_usage() {
    use std::collections::BTreeSet;

    use rk_controller_manager::Kube;
    type QuotaObj = Kube<rk_api_core::ResourceQuota>;
    type CmObj = Kube<rk_api_core::ConfigMap>;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());
    let q = |s: &str| rk_api_meta::Quantity::parse(s).unwrap();

    let mut quota = rk_api_core::ResourceQuota::default();
    quota.metadata.name = "team".to_owned();
    quota.metadata.namespace = "default".to_owned();
    quota.spec.hard = Some(BTreeMap::from([
        ("pods".to_owned(), q("10")),
        ("requests.cpu".to_owned(), q("4")),
        ("configmaps".to_owned(), q("20")),
        ("count/replicasets.apps".to_owned(), q("5")),
    ]));
    remote
        .create_typed(&ctx, &Kube::new(quota), &CreateOptions::default())
        .await
        .unwrap();
    let used = || async {
        let rq = remote
            .get_typed::<QuotaObj>(&ctx, ns(), "team", &GetOptions::default())
            .await
            .ok()?;
        (rq.0.status.hard == rq.0.spec.hard).then_some(())?;
        let used = rq.0.status.used?;
        let get = |name: &str| used.get(name).map(|v| v.as_str().to_owned());
        Some((
            get("pods")?,
            get("requests.cpu")?,
            get("configmaps")?,
            get("count/replicasets.apps")?,
        ))
    };
    // The config maps in `default` now, and their count as `status.used`
    // spells it.
    let live_cms = || async {
        let names: BTreeSet<String> = remote
            .list_typed::<CmObj>(&ctx, ns(), &ListOptions::default())
            .await
            .ok()?
            .items
            .into_iter()
            .map(|c| c.0.metadata.name)
            .collect();
        let count = names.len().to_string();
        Some((names, count))
    };
    let (pods, cpu, _, rss) = eventually(
        "the quota gets its first status, counting every config map",
        Duration::from_secs(20),
        || async {
            let u = used().await?;
            (u.2 == live_cms().await?.1).then_some(u)
        },
    )
    .await;
    assert_eq!((pods.as_str(), cpu.as_str(), rss.as_str()), ("0", "0", "0"));

    let create_cm = |name: &str| {
        let mut cm = rk_api_core::ConfigMap::default();
        name.clone_into(&mut cm.metadata.name);
        cm.metadata.namespace = "default".to_owned();
        let (remote, ctx) = (&remote, &ctx);
        async move {
            remote
                .create_typed(ctx, &Kube::new(cm), &CreateOptions::default())
                .await
                .unwrap();
        }
    };
    // Stands for a config map someone else (e.g. the root-CA publisher)
    // creates after the quota's first status.
    create_cm("late-arrival").await;
    create_cm("counted").await;
    let mut pod = rk_api_core::Pod::default();
    pod.metadata.name = "counted".to_owned();
    pod.metadata.namespace = "default".to_owned();
    let mut c = Container {
        name: "c".to_owned(),
        image: "busybox:1.36".to_owned(),
        ..Container::default()
    };
    c.resources.requests = Some(BTreeMap::from([("cpu".to_owned(), q("500m"))]));
    pod.spec.containers = Some(vec![c.clone()]);
    remote
        .create_typed(&ctx, &Kube::new(pod), &CreateOptions::default())
        .await
        .unwrap();
    let labels = BTreeMap::from([("app".to_owned(), "counted".to_owned())]);
    let mut rs = rk_api_apps::ReplicaSet::default();
    rs.metadata.name = "counted".to_owned();
    rs.metadata.namespace = "default".to_owned();
    rs.spec.replicas = Some(0);
    rs.spec.selector = Some(Box::new(rk_api_meta::LabelSelector {
        match_labels: Some(labels.clone()),
        ..Default::default()
    }));
    rs.spec.template.metadata.labels = Some(labels);
    rs.spec.template.spec.containers = Some(vec![c]);
    remote
        .create_typed(&ctx, &Kube::new(rs), &CreateOptions::default())
        .await
        .unwrap();
    eventually(
        "status.used counts the new pod, config map and replica set",
        Duration::from_secs(40),
        || async {
            let (names, cms) = live_cms().await?;
            let want = ("1", "500m", cms.as_str(), "1");
            let (pods, cpu, used_cms, rss) = used().await?;
            (names.contains("counted")
                && names.contains("late-arrival")
                && (pods.as_str(), cpu.as_str(), used_cms.as_str(), rss.as_str()) == want)
                .then_some(())
        },
    )
    .await;

    remote
        .delete_typed::<CmObj>(&ctx, ns(), "counted", &DeleteOptions::default())
        .await
        .unwrap();
    eventually(
        "deleting the config map replenishes the quota",
        Duration::from_secs(20),
        || async {
            let (names, cms) = live_cms().await?;
            (!names.contains("counted") && used().await?.2 == cms).then_some(())
        },
    )
    .await;
    h.shutdown().await.unwrap();
}

/// Regression for conformance
/// `[sig-api-machinery] ResourceQuota should apply changes to a resourcequota status`:
/// `resourcequota-controller` must start and reconcile `/status` resets even with
/// DRA `ResourceClaim` quota tracking enabled, and must count `resource.k8s.io/v1`
/// `ResourceClaim` objects and per-device-class devices through RBAC.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_resourcequota_status_reset_and_dra_usage() {
    use rk_api_resource::{
        DeviceClaim, DeviceRequest, ExactDeviceRequest, ResourceClaim, ResourceClaimSpec,
    };
    use rk_controller_manager::Kube;
    type QuotaObj = Kube<rk_api_core::ResourceQuota>;
    type ClaimObj = Kube<ResourceClaim>;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let ns = || NamespaceScope::Namespaced("default".to_owned());
    let q = |s: &str| rk_api_meta::Quantity::parse(s).unwrap();

    // 1. Create a ResourceQuota, overwrite its /status to diverge from spec.hard,
    //    and verify resourcequota-controller resets status.hard back to spec.hard.
    let mut quota = rk_api_core::ResourceQuota::default();
    quota.metadata.name = "status-reset".to_owned();
    quota.metadata.namespace = "default".to_owned();
    quota.spec.hard = Some(BTreeMap::from([("cpu".to_owned(), q("500m"))]));
    remote
        .create_typed(&ctx, &Kube::new(quota), &CreateOptions::default())
        .await
        .unwrap();

    let mut current = eventually(
        "status-reset quota gets its initial status",
        Duration::from_secs(10),
        || async {
            let rq = remote
                .get_typed::<QuotaObj>(&ctx, ns(), "status-reset", &GetOptions::default())
                .await
                .ok()?;
            (rq.0.status.hard.as_ref()?.get("cpu")?.as_str() == "500m").then_some(rq)
        },
    )
    .await;

    current.0.status.hard = Some(BTreeMap::from([("cpu".to_owned(), q("1"))]));
    let updated = remote
        .update_status(&ctx, &current, &UpdateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        updated
            .0
            .status
            .hard
            .as_ref()
            .and_then(|h| h.get("cpu"))
            .map(rk_api_meta::Quantity::as_str),
        Some("1")
    );

    eventually(
        "resourcequota-controller resets diverged status.hard back to spec.hard",
        Duration::from_secs(10),
        || async {
            let rq = remote
                .get_typed::<QuotaObj>(&ctx, ns(), "status-reset", &GetOptions::default())
                .await
                .ok()?;
            (rq.0.status.hard.as_ref()?.get("cpu")?.as_str() == "500m").then_some(())
        },
    )
    .await;

    // 2. DRA ResourceClaim quota tracking (object count + per-device-class devices).
    let dev_key = "gpu.example.com.deviceclass.resource.k8s.io/devices";
    let count_key = "count/resourceclaims.resource.k8s.io";
    let mut dra_quota = rk_api_core::ResourceQuota::default();
    dra_quota.metadata.name = "dra-quota".to_owned();
    dra_quota.metadata.namespace = "default".to_owned();
    dra_quota.spec.hard = Some(BTreeMap::from([
        (count_key.to_owned(), q("5")),
        (dev_key.to_owned(), q("8")),
    ]));
    remote
        .create_typed(&ctx, &Kube::new(dra_quota), &CreateOptions::default())
        .await
        .unwrap();

    let mut claim = ResourceClaim::default();
    claim.metadata.name = "gpu-claim".to_owned();
    claim.metadata.namespace = "default".to_owned();
    claim.spec = ResourceClaimSpec {
        devices: DeviceClaim {
            requests: Some(vec![DeviceRequest {
                name: "gpu".to_owned(),
                exactly: Some(Box::new(ExactDeviceRequest {
                    device_class_name: "gpu.example.com".to_owned(),
                    allocation_mode: "ExactCount".to_owned(),
                    count: 2,
                    ..ExactDeviceRequest::default()
                })),
                ..DeviceRequest::default()
            }]),
            ..DeviceClaim::default()
        },
    };
    remote
        .create_typed(&ctx, &Kube::new(claim), &CreateOptions::default())
        .await
        .unwrap();

    eventually(
        "resourcequota-controller counts DRA ResourceClaim and devices",
        Duration::from_secs(10),
        || async {
            let rq = remote
                .get_typed::<QuotaObj>(&ctx, ns(), "dra-quota", &GetOptions::default())
                .await
                .ok()?;
            let used = rq.0.status.used?;
            (used.get(count_key)?.as_str() == "1" && used.get(dev_key)?.as_str() == "2")
                .then_some(())
        },
    )
    .await;

    remote
        .delete_typed::<ClaimObj>(&ctx, ns(), "gpu-claim", &DeleteOptions::default())
        .await
        .unwrap();

    eventually(
        "deleting DRA ResourceClaim replenishes DRA quota",
        Duration::from_secs(10),
        || async {
            let rq = remote
                .get_typed::<QuotaObj>(&ctx, ns(), "dra-quota", &GetOptions::default())
                .await
                .ok()?;
            let used = rq.0.status.used?;
            (used.get(count_key)?.as_str() == "0" && used.get(dev_key)?.as_str() == "0")
                .then_some(())
        },
    )
    .await;

    h.shutdown().await.unwrap();
}
