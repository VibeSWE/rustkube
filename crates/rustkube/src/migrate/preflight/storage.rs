//! Snapshot inventory extraction and preflight checks for local-path PVs,
//! ownership handoff (with old-writer fencing), `hostPath` volumes, legacy
//! ServiceAccount tokens (including rollback blockers), K3s `HelmChart`s, and
//! duplicate provisioner ownership.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use rk_api_core::{Container, EphemeralContainer, PodSpec, VolumeMount};
use rk_apiserver::kind::types::{
    APIService, CronJob, DaemonSet, Deployment, Job, Node, PersistentVolume, Pod, PodTemplate,
    ReplicaSet, ReplicationController, Secret, StatefulSet, StorageClass,
};
use rk_apiserver::registry::{self, ResourceId};
use rk_csi_local::DRIVER_NAME;
use rk_csi_local::local_path::{
    CTX_ORIGIN, CTX_PATH, LOCAL_PATH_PROVISIONER, OWNERSHIP_HANDOFF_ANNOTATION,
    PROVISIONED_BY_ANNOTATION,
};
use rustkube_server_single::csi::K3S_LOCAL_PATH_ROOT;
use rustkube_server_single::csi_provisioner::{
    ANN_BETA_DEFAULT_CLASS, ANN_DEFAULT_CLASS, PROVISIONERS, STORAGE_CLASS_LOCAL_PATH,
};
use rustkube_server_single::redact::{redact_text, redact_value};
use serde_json::{Value, json};

use crate::migrate::adopted_pv::is_adopted_local_path;
use crate::migrate::export_convert::{check_local_path_identity, single_hostname_node};
use crate::migrate::import_kms::ENC_PREFIX;
use crate::migrate::plan::{
    HELM_CATTLE_GROUP, LEGACY_TOKEN_TYPE, Plan, decode_typed, legacy_sa_token, normalize_secret,
    split_rest,
};
use crate::migrate::source::Source;

use super::kernel_mounts::{self, KernelInterfaceMount};
use super::registry::ImageUsage;
use super::{Check, Status};

const K3S_CATTLE_GROUP: &str = "k3s.cattle.io";
pub(super) const K3S_METRICS_SERVER_NAMESPACE: &str = "kube-system";
pub(super) const K3S_METRICS_SERVER_NAME: &str = "metrics-server";

/// Extracted, read-only, secret-free inventory of a loaded snapshot.
#[derive(Default)]
pub(super) struct SnapshotInventory {
    pub(super) nodes: Vec<NodeInfo>,
    pub(super) stale_pods: Vec<StalePodInfo>,
    pub(super) api_services: Vec<ApiServiceInfo>,
    pub(super) metrics_server_deployment: bool,
    pub(super) pvs: Vec<PvInfo>,
    pub(super) storage_classes: Vec<StorageClassInfo>,
    pub(super) host_paths: Vec<HostPathInfo>,
    pub(super) kernel_interface_mounts: Vec<KernelInterfaceMount>,
    pub(super) images: Vec<ImageUsage>,
    pub(super) provisioner_workloads: Vec<ProvisionerWorkload>,
    pub(super) legacy_sa_tokens: Vec<LegacySaTokenInfo>,
    pub(super) encrypted_keys: u64,
    pub(super) encrypted_secrets: u64,
    pub(super) k3s_extra_crds: Vec<String>,
    pub(super) helm_rejected_keys: Vec<String>,
}

/// Non-secret metadata for one preserved Node object in the snapshot.
#[derive(Clone, Debug)]
pub(super) struct NodeInfo {
    pub(super) name: String,
    pub(super) uid: String,
    pub(super) ready_status: Option<String>,
    pub(super) last_heartbeat_time: Option<String>,
    pub(super) kubelet_version: String,
}

/// Non-secret metadata for one imported Pod in a terminal, unknown, or
/// in-progress creation state (`Failed`, `Unknown`, `ContainerStatusUnknown`,
/// or `ContainerCreating`).
#[derive(Clone, Debug)]
pub(super) struct StalePodInfo {
    pub(super) namespace: String,
    pub(super) name: String,
    pub(super) phase: String,
    pub(super) reason: String,
    pub(super) node_name: String,
    pub(super) creation_timestamp: String,
    pub(super) owner_kind: String,
    pub(super) owner_name: String,
}

/// Non-secret metadata for one remote (service-backed) `APIService` in the snapshot.
#[derive(Clone, Debug)]
pub(super) struct ApiServiceInfo {
    pub(super) name: String,
    pub(super) group: String,
    pub(super) version: String,
    pub(super) service_namespace: String,
    pub(super) service_name: String,
    pub(super) service_port: Option<i32>,
    pub(super) insecure_skip_tls_verify: bool,
    pub(super) has_ca_bundle: bool,
}

/// Non-secret metadata for one PersistentVolume.
#[derive(Clone, Debug)]
pub(super) struct PvInfo {
    pub(super) name: String,
    pub(super) storage_class: String,
    pub(super) provisioned_by: String,
    pub(super) reclaim_policy: String,
    pub(super) source_form: &'static str,
    pub(super) path: String,
    pub(super) host_path_type: String,
    pub(super) is_local_path: bool,
    pub(super) is_adopted_csi: bool,
    pub(super) node_affinity: Result<String, String>,
    pub(super) identity_err: Option<String>,
    pub(super) claim: String,
    pub(super) ownership_handoff: bool,
    pub(super) holds_data: bool,
}

#[derive(Clone, Debug)]
pub(super) struct StorageClassInfo {
    pub(super) name: String,
    pub(super) provisioner: String,
    pub(super) reclaim_policy: String,
    pub(super) is_default: bool,
}

#[derive(Clone, Debug)]
pub(super) struct HostPathInfo {
    pub(super) kind: &'static str,
    pub(super) namespace: String,
    pub(super) name: String,
    pub(super) volume_name: String,
    pub(super) path: String,
    pub(super) host_path_type: String,
    pub(super) is_local_path_pv: bool,
    pub(super) k3s_managed_path: bool,
    pub(super) sensitive_path: bool,
    pub(super) read_only: Option<bool>,
}

#[derive(Clone, Debug)]
pub(super) struct ProvisionerWorkload {
    pub(super) kind: &'static str,
    pub(super) namespace: String,
    pub(super) name: String,
    pub(super) active: bool,
    pub(super) reason: &'static str,
}

#[derive(Clone, Debug)]
pub(super) struct LegacySaTokenInfo {
    pub(super) namespace: String,
    pub(super) name: String,
    pub(super) populated: bool,
    pub(super) immutable: bool,
}

/// Inputs for storage/workload/secret preflight evaluation.
pub(super) struct StorageInput<'a> {
    pub(super) plan: &'a Plan,
    pub(super) inv: &'a SnapshotInventory,
    pub(super) node_name: Option<&'a str>,
    pub(super) data_dir: Option<&'a Path>,
    pub(super) adopt_k3s_local_path: bool,
    pub(super) k3s_storage_root: Option<&'a Path>,
    pub(super) local_path_roots: &'a [PathBuf],
    pub(super) no_local_csi: bool,
    pub(super) old_writers_stopped: bool,
    pub(super) reissue_legacy_sa_tokens: bool,
    pub(super) check_local_host: bool,
}

/// Extracts workload, PV, StorageClass, hostPath, image, and legacy SA token
/// metadata before KMS sealing. Never retains secret values.
#[allow(clippy::too_many_lines)]
pub(super) fn extract_inventory(src: &Source, plan: &Plan) -> SnapshotInventory {
    let mut inv = SnapshotInventory::default();
    scan_source_secrets_and_encrypted(src, &mut inv);
    for entry in &plan.entries {
        let Ok(key) = core::str::from_utf8(&entry.key) else {
            continue;
        };
        if key.starts_with(registry::APISERVICES.prefix) {
            if let Ok((api_svc, _)) = decode_typed::<APIService>(&entry.value) {
                record_api_service(&api_svc, &mut inv);
            }
            continue;
        }
        let Some(def) = crate::migrate::plan::builtin_def(key) else {
            continue;
        };
        match def.id {
            ResourceId::Nodes => {
                if let Ok((node, _)) = decode_typed::<Node>(&entry.value) {
                    record_node(&node, &mut inv);
                }
            }
            ResourceId::PersistentVolumes => {
                if let Ok((pv, _)) = decode_typed::<PersistentVolume>(&entry.value) {
                    record_pv(&pv, &mut inv);
                }
            }
            ResourceId::StorageClasses => {
                if let Ok((sc, _)) = decode_typed::<StorageClass>(&entry.value) {
                    record_storage_class(&sc, &mut inv);
                }
            }
            ResourceId::Pods => {
                if let Ok((pod, _)) = decode_typed::<Pod>(&entry.value) {
                    record_stale_pod(&pod, &mut inv);
                    let active = !matches!(pod.status.phase.as_str(), "Succeeded" | "Failed");
                    record_pod_spec(
                        "Pod",
                        &pod.metadata.namespace,
                        &pod.metadata.name,
                        pod.metadata.labels.as_ref(),
                        &pod.spec,
                        active,
                        &mut inv,
                    );
                }
            }
            ResourceId::Deployments => {
                if let Ok((d, _)) = decode_typed::<Deployment>(&entry.value) {
                    if d.metadata.namespace == K3S_METRICS_SERVER_NAMESPACE
                        && d.metadata.name == K3S_METRICS_SERVER_NAME
                    {
                        inv.metrics_server_deployment = true;
                    }
                    let active = d.spec.replicas.unwrap_or(1) > 0;
                    record_pod_spec(
                        "Deployment",
                        &d.metadata.namespace,
                        &d.metadata.name,
                        d.metadata.labels.as_ref(),
                        &d.spec.template.spec,
                        active,
                        &mut inv,
                    );
                }
            }
            ResourceId::DaemonSets => {
                if let Ok((d, _)) = decode_typed::<DaemonSet>(&entry.value) {
                    record_pod_spec(
                        "DaemonSet",
                        &d.metadata.namespace,
                        &d.metadata.name,
                        d.metadata.labels.as_ref(),
                        &d.spec.template.spec,
                        true,
                        &mut inv,
                    );
                }
            }
            ResourceId::StatefulSets => {
                if let Ok((s, _)) = decode_typed::<StatefulSet>(&entry.value) {
                    let active = s.spec.replicas.unwrap_or(1) > 0;
                    record_pod_spec(
                        "StatefulSet",
                        &s.metadata.namespace,
                        &s.metadata.name,
                        s.metadata.labels.as_ref(),
                        &s.spec.template.spec,
                        active,
                        &mut inv,
                    );
                }
            }
            ResourceId::ReplicaSets => {
                if let Ok((r, _)) = decode_typed::<ReplicaSet>(&entry.value) {
                    let active = r.spec.replicas.unwrap_or(1) > 0;
                    record_pod_spec(
                        "ReplicaSet",
                        &r.metadata.namespace,
                        &r.metadata.name,
                        r.metadata.labels.as_ref(),
                        &r.spec.template.spec,
                        active,
                        &mut inv,
                    );
                }
            }
            ResourceId::ReplicationControllers => {
                if let Ok((r, _)) = decode_typed::<ReplicationController>(&entry.value) {
                    let active = r.spec.replicas.unwrap_or(1) > 0;
                    if let Some(tpl) = r.spec.template.as_deref() {
                        record_pod_spec(
                            "ReplicationController",
                            &r.metadata.namespace,
                            &r.metadata.name,
                            r.metadata.labels.as_ref(),
                            &tpl.spec,
                            active,
                            &mut inv,
                        );
                    }
                }
            }
            ResourceId::Jobs => {
                if let Ok((j, _)) = decode_typed::<Job>(&entry.value) {
                    record_pod_spec(
                        "Job",
                        &j.metadata.namespace,
                        &j.metadata.name,
                        j.metadata.labels.as_ref(),
                        &j.spec.template.spec,
                        false,
                        &mut inv,
                    );
                }
            }
            ResourceId::CronJobs => {
                if let Ok((c, _)) = decode_typed::<CronJob>(&entry.value) {
                    record_pod_spec(
                        "CronJob",
                        &c.metadata.namespace,
                        &c.metadata.name,
                        c.metadata.labels.as_ref(),
                        &c.spec.job_template.spec.template.spec,
                        false,
                        &mut inv,
                    );
                }
            }
            ResourceId::PodTemplates => {
                if let Ok((t, _)) = decode_typed::<PodTemplate>(&entry.value) {
                    record_pod_spec(
                        "PodTemplate",
                        &t.metadata.namespace,
                        &t.metadata.name,
                        t.metadata.labels.as_ref(),
                        &t.template.spec,
                        false,
                        &mut inv,
                    );
                }
            }
            _ => {}
        }
    }

    for crd in &plan.report.crds {
        if crd.ends_with(&format!(".{K3S_CATTLE_GROUP}")) {
            inv.k3s_extra_crds.push(crd.clone());
        }
    }
    for rej in &plan.report.rejects {
        if rej.key.contains(HELM_CATTLE_GROUP) {
            inv.helm_rejected_keys.push(rej.key.clone());
        }
    }

    inv.nodes.sort_by(|a, b| a.name.cmp(&b.name));
    inv.api_services.sort_by(|a, b| a.name.cmp(&b.name));
    inv.pvs.sort_by(|a, b| a.name.cmp(&b.name));
    inv.storage_classes.sort_by(|a, b| a.name.cmp(&b.name));
    inv.host_paths.sort_by(|a, b| {
        (
            a.path.as_str(),
            a.kind,
            a.namespace.as_str(),
            a.name.as_str(),
            a.volume_name.as_str(),
        )
            .cmp(&(
                b.path.as_str(),
                b.kind,
                b.namespace.as_str(),
                b.name.as_str(),
                b.volume_name.as_str(),
            ))
    });
    kernel_mounts::sort_mounts(&mut inv.kernel_interface_mounts);
    inv.images
        .sort_by(|a, b| (&a.workload, &a.image).cmp(&(&b.workload, &b.image)));
    inv.provisioner_workloads.sort_by(|a, b| {
        (a.kind, a.namespace.as_str(), a.name.as_str()).cmp(&(
            b.kind,
            b.namespace.as_str(),
            b.name.as_str(),
        ))
    });
    inv.legacy_sa_tokens
        .sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    inv.k3s_extra_crds.sort();
    inv.helm_rejected_keys.sort();
    inv
}

fn scan_source_secrets_and_encrypted(src: &Source, inv: &mut SnapshotInventory) {
    let sec_prefix = registry::SECRETS.prefix;
    for kv in &src.kvs {
        let Ok(key) = core::str::from_utf8(&kv.key) else {
            continue;
        };
        if kv.value.starts_with(ENC_PREFIX) {
            inv.encrypted_keys += 1;
            if key.starts_with(sec_prefix) {
                inv.encrypted_secrets += 1;
            }
            continue;
        }
        let Some(rest) = key.strip_prefix(sec_prefix) else {
            continue;
        };
        let Ok((ns, name)) = split_rest(rest, true) else {
            continue;
        };
        let Ok((mut sec, _)) = decode_typed::<Secret>(&kv.value) else {
            continue;
        };
        if sec.type_ != LEGACY_TOKEN_TYPE {
            continue;
        }
        normalize_secret(&mut sec);
        inv.legacy_sa_tokens.push(LegacySaTokenInfo {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            populated: legacy_sa_token(&sec),
            immutable: sec.immutable == Some(true),
        });
    }
}

pub(super) fn record_stale_pod(pod: &Pod, inv: &mut SnapshotInventory) {
    let phase = pod.status.phase.as_str();
    let container_reason = pod
        .status
        .init_container_statuses
        .iter()
        .chain(pod.status.container_statuses.iter())
        .find_map(|cs| {
            if let Some(w) = &cs.state.waiting {
                if w.reason == "ContainerCreating" {
                    return Some("ContainerCreating");
                }
            }
            if let Some(t) = &cs.state.terminated {
                if t.reason == "ContainerStatusUnknown" {
                    return Some("ContainerStatusUnknown");
                }
            }
            None
        });
    let reason = if let Some(r) = container_reason {
        r
    } else if matches!(phase, "Failed" | "Unknown") {
        if !pod.status.reason.is_empty() {
            pod.status.reason.as_str()
        } else {
            phase
        }
    } else {
        return;
    };
    let (owner_kind, owner_name) = pod.metadata.owner_references.first().map_or_else(
        || (String::new(), String::new()),
        |o| (o.kind.clone(), o.name.clone()),
    );
    let creation_timestamp = if pod.metadata.creation_timestamp == rk_api_meta::Time::default() {
        String::new()
    } else {
        let mut buf = Vec::with_capacity(32);
        pod.metadata.creation_timestamp.write_rfc3339(&mut buf);
        String::from_utf8(buf).unwrap_or_default()
    };
    inv.stale_pods.push(StalePodInfo {
        namespace: pod.metadata.namespace.clone(),
        name: pod.metadata.name.clone(),
        phase: phase.to_owned(),
        reason: reason.to_owned(),
        node_name: pod.spec.node_name.clone(),
        creation_timestamp,
        owner_kind,
        owner_name,
    });
}

fn record_node(node: &Node, inv: &mut SnapshotInventory) {
    let ready = node.status.conditions.iter().find(|c| c.type_ == "Ready");
    let ready_status = ready.map(|c| c.status.clone()).filter(|s| !s.is_empty());
    let last_heartbeat_time = ready
        .filter(|c| !c.last_heartbeat_time.is_zero())
        .map(|c| c.last_heartbeat_time.to_string());
    inv.nodes.push(NodeInfo {
        name: node.metadata.name.clone(),
        uid: node.metadata.uid.clone(),
        ready_status,
        last_heartbeat_time,
        kubelet_version: redact_text(&node.status.node_info.kubelet_version).into_owned(),
    });
}

fn record_api_service(api_svc: &APIService, inv: &mut SnapshotInventory) {
    let Some(svc) = api_svc.spec.service.as_deref() else {
        return;
    };
    let has_ca_bundle = api_svc
        .spec
        .ca_bundle
        .as_deref()
        .is_some_and(|b| !b.is_empty());
    inv.api_services.push(ApiServiceInfo {
        name: api_svc.metadata.name.clone(),
        group: api_svc.spec.group.clone(),
        version: api_svc.spec.version.clone(),
        service_namespace: svc.namespace.clone(),
        service_name: svc.name.clone(),
        service_port: svc.port,
        insecure_skip_tls_verify: api_svc.spec.insecure_skip_tls_verify,
        has_ca_bundle,
    });
}

fn record_pv(pv: &PersistentVolume, inv: &mut SnapshotInventory) {
    let anns = pv.metadata.annotations.as_ref();
    let provisioned_by = anns
        .and_then(|a| a.get(PROVISIONED_BY_ANNOTATION))
        .cloned()
        .unwrap_or_default();
    let ownership_handoff = anns
        .and_then(|a| a.get(OWNERSHIP_HANDOFF_ANNOTATION))
        .is_some_and(|v| v == "true");
    let reclaim_policy = if pv.spec.persistent_volume_reclaim_policy.is_empty() {
        "<unset>".to_owned()
    } else {
        pv.spec.persistent_volume_reclaim_policy.clone()
    };
    let is_lp = is_adopted_local_path(pv);
    let src = &pv.spec.persistent_volume_source;
    let (source_form, path, host_path_type, is_adopted_csi, holds_data) =
        if let Some(hp) = src.host_path.as_deref() {
            (
                "hostPath",
                hp.path.clone(),
                hp.type_.clone().unwrap_or_default(),
                false,
                true,
            )
        } else if let Some(local) = src.local.as_deref() {
            ("local", local.path.clone(), String::new(), false, true)
        } else if let Some(csi) = src.csi.as_deref() {
            let adopted = csi.driver == DRIVER_NAME
                && csi
                    .volume_attributes
                    .as_ref()
                    .and_then(|a| a.get(CTX_ORIGIN))
                    .is_some_and(|v| v == "local-path");
            let p = csi
                .volume_attributes
                .as_ref()
                .and_then(|a| a.get(CTX_PATH))
                .cloned()
                .unwrap_or_default();
            ("csi", p, String::new(), adopted, true)
        } else {
            ("other", String::new(), String::new(), false, true)
        };

    if source_form == "hostPath" {
        inv.host_paths.push(HostPathInfo {
            kind: "PersistentVolume",
            namespace: String::new(),
            name: pv.metadata.name.clone(),
            volume_name: String::new(),
            path: redact_text(&path).into_owned(),
            host_path_type: host_path_type.clone(),
            is_local_path_pv: is_lp,
            k3s_managed_path: is_k3s_managed_path(&path),
            sensitive_path: is_sensitive_host_path(&path),
            read_only: None,
        });
    }

    let claim = pv
        .spec
        .claim_ref
        .as_ref()
        .filter(|c| !c.name.is_empty())
        .map(|c| {
            if c.namespace.is_empty() {
                c.name.clone()
            } else {
                format!("{}/{}", c.namespace, c.name)
            }
        })
        .unwrap_or_default();

    let identity_err = if is_lp && !path.is_empty() {
        check_local_path_identity(pv, &path).err()
    } else {
        None
    };

    inv.pvs.push(PvInfo {
        name: pv.metadata.name.clone(),
        storage_class: if pv.spec.storage_class_name.is_empty() {
            "<none>".to_owned()
        } else {
            pv.spec.storage_class_name.clone()
        },
        provisioned_by,
        reclaim_policy,
        source_form,
        path,
        host_path_type,
        is_local_path: is_lp,
        is_adopted_csi,
        node_affinity: single_hostname_node(pv),
        identity_err,
        claim,
        ownership_handoff,
        holds_data,
    });
}

fn record_storage_class(sc: &StorageClass, inv: &mut SnapshotInventory) {
    let anns = sc.metadata.annotations.as_ref();
    let is_default = anns
        .and_then(|a| {
            a.get(ANN_DEFAULT_CLASS)
                .or_else(|| a.get(ANN_BETA_DEFAULT_CLASS))
        })
        .is_some_and(|v| v == "true");
    inv.storage_classes.push(StorageClassInfo {
        name: sc.metadata.name.clone(),
        provisioner: sc.provisioner.clone(),
        reclaim_policy: sc
            .reclaim_policy
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Delete".to_owned()),
        is_default,
    });
}

fn record_pod_spec(
    kind: &'static str,
    ns: &str,
    name: &str,
    labels: Option<&BTreeMap<String, String>>,
    spec: &PodSpec,
    active: bool,
    inv: &mut SnapshotInventory,
) {
    let workload = if ns.is_empty() {
        format!("{kind} {name}")
    } else {
        format!("{kind} {ns}/{name}")
    };

    let mut mounts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut is_prov_image = false;

    for c in spec
        .containers
        .iter()
        .flatten()
        .chain(&spec.init_containers)
    {
        collect_container(
            c,
            &workload,
            &mut mounts,
            &mut is_prov_image,
            &mut inv.images,
        );
    }
    for ec in &spec.ephemeral_containers {
        collect_ephemeral(
            ec,
            &workload,
            &mut mounts,
            &mut is_prov_image,
            &mut inv.images,
        );
    }

    for vol in &spec.volumes {
        if let Some(hp) = vol.volume_source.host_path.as_deref() {
            let ro = mounts
                .get(vol.name.as_str())
                .map(|&(ro_c, rw_c)| ro_c > 0 && rw_c == 0);
            inv.host_paths.push(HostPathInfo {
                kind,
                namespace: ns.to_owned(),
                name: name.to_owned(),
                volume_name: vol.name.clone(),
                path: redact_text(&hp.path).into_owned(),
                host_path_type: hp.type_.clone().unwrap_or_default(),
                is_local_path_pv: false,
                k3s_managed_path: is_k3s_managed_path(&hp.path),
                sensitive_path: is_sensitive_host_path(&hp.path),
                read_only: ro,
            });
        }
    }

    kernel_mounts::collect_pod_spec(
        kind,
        ns,
        name,
        spec,
        active,
        &mut inv.kernel_interface_mounts,
    );

    if let Some(reason) =
        detect_provisioner_workload(name, labels, &spec.service_account_name, is_prov_image)
    {
        inv.provisioner_workloads.push(ProvisionerWorkload {
            kind,
            namespace: ns.to_owned(),
            name: name.to_owned(),
            active,
            reason,
        });
    }
}

fn collect_container<'a>(
    c: &'a Container,
    workload: &str,
    mounts: &mut BTreeMap<&'a str, (usize, usize)>,
    is_prov_image: &mut bool,
    images: &mut Vec<ImageUsage>,
) {
    if !c.image.is_empty() {
        if image_is_local_path_provisioner(&c.image) {
            *is_prov_image = true;
        }
        images.push(ImageUsage {
            workload: workload.to_owned(),
            image: c.image.clone(),
        });
    }
    record_mounts(&c.volume_mounts, mounts);
}

fn collect_ephemeral<'a>(
    c: &'a EphemeralContainer,
    workload: &str,
    mounts: &mut BTreeMap<&'a str, (usize, usize)>,
    is_prov_image: &mut bool,
    images: &mut Vec<ImageUsage>,
) {
    let common = &c.ephemeral_container_common;
    if !common.image.is_empty() {
        if image_is_local_path_provisioner(&common.image) {
            *is_prov_image = true;
        }
        images.push(ImageUsage {
            workload: workload.to_owned(),
            image: common.image.clone(),
        });
    }
    record_mounts(&common.volume_mounts, mounts);
}

fn record_mounts<'a>(list: &'a [VolumeMount], mounts: &mut BTreeMap<&'a str, (usize, usize)>) {
    for m in list {
        let entry = mounts.entry(m.name.as_str()).or_insert((0, 0));
        if m.read_only {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    }
}

fn image_is_local_path_provisioner(image: &str) -> bool {
    let lower = image.to_ascii_lowercase();
    let without_digest = lower.split_once('@').map_or(lower.as_str(), |(a, _)| a);
    let without_tag = match without_digest.rsplit_once(':') {
        Some((a, b)) if !b.contains('/') => a,
        _ => without_digest,
    };
    without_tag.ends_with("/local-path-provisioner") || without_tag == "local-path-provisioner"
}

fn detect_provisioner_workload(
    name: &str,
    labels: Option<&BTreeMap<String, String>>,
    sa_name: &str,
    is_prov_image: bool,
) -> Option<&'static str> {
    if is_prov_image {
        return Some("container image is local-path-provisioner");
    }
    if name.to_ascii_lowercase().contains("local-path-provisioner") {
        return Some("workload name contains local-path-provisioner");
    }
    if sa_name == "local-path-provisioner-service-account" {
        return Some("uses local-path-provisioner-service-account");
    }
    if let Some(l) = labels {
        let hit = ["app", "app.kubernetes.io/name"].iter().any(|k| {
            l.get(*k)
                .is_some_and(|v| v.eq_ignore_ascii_case("local-path-provisioner"))
        });
        if hit {
            return Some("labeled as local-path-provisioner");
        }
    }
    None
}

fn is_k3s_managed_path(path: &str) -> bool {
    const PREFIXES: [&str; 7] = [
        "/var/lib/rancher/k3s",
        "/etc/rancher/k3s",
        "/run/k3s",
        "/var/lib/kubelet",
        "/run/flannel",
        "/var/lib/cni",
        "/run/containerd",
    ];
    PREFIXES
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{p}/")))
}

fn is_sensitive_host_path(path: &str) -> bool {
    const EXACT: [&str; 6] = ["/", "/etc", "/proc", "/sys", "/dev", "/root"];
    if EXACT.contains(&path) {
        return true;
    }
    const PREFIXES: [&str; 3] = [
        "/var/run/docker.sock",
        "/run/k3s/containerd",
        "/var/lib/rancher/k3s/server/tls",
    ];
    PREFIXES
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{p}/")))
}

/// Evaluates all storage, workload, and secret checks when a snapshot is loaded.
pub(super) fn evaluate(input: &StorageInput<'_>) -> Vec<Check> {
    let mut out = vec![
        eval_pv_adoption_guard(input),
        eval_pv_node_affinity(input),
        eval_pv_adoption_opt_in(input),
        eval_pv_paths(input),
        eval_pv_ownership_handoff(input),
        eval_host_paths(input),
        kernel_mounts::evaluate(&input.inv.kernel_interface_mounts),
    ];
    out.extend(eval_legacy_sa_tokens(input));
    out.push(eval_helm_charts(input));
    out.push(eval_provisioners(input));
    out
}

/// Emits explicit `unverified` placeholders when no snapshot was loaded.
pub(super) fn unverified_without_snapshot() -> Vec<Check> {
    let mk = |id, cat, what| {
        Check::unverified(
            id,
            cat,
            format!("source snapshot not loaded; {what} could not be checked"),
            "pass a K3s source snapshot <SOURCE> to run this check",
            json!({ "snapshot_loaded": false }),
        )
    };
    vec![
        mk("pv.adoption_guard", "storage", "PV adoption guard"),
        mk("pv.node_affinity", "storage", "PV node affinity"),
        mk("pv.adoption_opt_in", "storage", "PV adoption opt-in"),
        mk("pv.paths", "storage", "PV host paths"),
        mk("pv.ownership_handoff", "storage", "PV ownership handoff"),
        mk("workloads.host_path", "workloads", "hostPath inventory"),
        mk(
            kernel_mounts::CHECK_ID,
            "workloads",
            "kernel-interface volume mounts",
        ),
        mk(
            "secrets.legacy_sa_tokens",
            "secrets",
            "legacy ServiceAccount tokens",
        ),
        mk(
            "workloads.helm_charts",
            "workloads",
            "K3s HelmChart objects",
        ),
        mk(
            "storage.provisioners",
            "storage",
            "duplicate provisioner ownership",
        ),
    ]
}

fn pv_inventory_json(pvs: &[PvInfo]) -> Vec<Value> {
    pvs.iter()
        .map(|pv| {
            json!({
                "name": pv.name,
                "storage_class": pv.storage_class,
                "provisioned_by": pv.provisioned_by,
                "reclaim_policy": pv.reclaim_policy,
                "source_form": pv.source_form,
                "path": pv.path,
                "host_path_type": pv.host_path_type,
                "claim": pv.claim,
                "is_local_path": pv.is_local_path,
                "ownership_handoff": pv.ownership_handoff,
            })
        })
        .collect()
}

fn eval_pv_adoption_guard(input: &StorageInput<'_>) -> Check {
    let issues = &input.plan.report.pv_adoption_issues;
    let inventory = pv_inventory_json(&input.inv.pvs);
    let items: Vec<Value> = issues
        .iter()
        .map(|i| {
            json!({
                "name": i.name,
                "storage_class": i.storage_class,
                "reclaim_policy": i.reclaim_policy,
                "source_form": i.source_form,
                "path": i.path,
                "reason": redact_text(&i.reason),
            })
        })
        .collect();
    if issues.is_empty() {
        return Check::new(
            Status::Pass,
            "pv.adoption_guard",
            "storage",
            format!(
                "all {} PersistentVolume(s) passed the local-path Retain/adoption guard",
                input.inv.pvs.len()
            ),
            "",
            json!({
                "pv_count": input.inv.pvs.len(),
                "pvs": inventory,
                "issues": [],
                "restored_exported_pvs": input.plan.report.restored_exported_pvs,
            }),
        );
    }
    let patch_hints: Vec<String> = issues
        .iter()
        .filter(|i| i.reclaim_policy != "Retain" && i.reason.contains("reclaimPolicy"))
        .map(|i| {
            format!(
                "kubectl patch pv {} -p '{{\"spec\":{{\"persistentVolumeReclaimPolicy\":\"Retain\"}}}}'",
                i.name
            )
        })
        .collect();
    let fix = if patch_hints.is_empty() {
        "fix or remove the failing PersistentVolume(s) in the source cluster and take a new \
         snapshot (--skip-rejects cannot override PV adoption failures)"
            .to_owned()
    } else {
        format!(
            "patch non-Retain PVs on K3s while bound, then re-snapshot (e.g. {}); also resolve \
             any unadoptable classless/marker issues",
            patch_hints.join("; ")
        )
    };
    Check::block(
        "pv.adoption_guard",
        "storage",
        format!(
            "{} PersistentVolume(s) failed the local-path Retain/adoption guard",
            issues.len()
        ),
        fix,
        json!({
            "pv_count": input.inv.pvs.len(),
            "pvs": inventory,
            "issues": items,
        }),
    )
}

fn eval_pv_node_affinity(input: &StorageInput<'_>) -> Check {
    let mut bad_affinity = Vec::new();
    let mut bad_identity = Vec::new();
    let mut other_node = Vec::new();

    for pv in &input.inv.pvs {
        if !pv.is_local_path && !pv.is_adopted_csi {
            continue;
        }
        match &pv.node_affinity {
            Ok(node) => {
                if let Some(target) = input.node_name {
                    if target != node {
                        other_node
                            .push(json!({ "name": pv.name, "node": node, "target_node": target }));
                    }
                }
            }
            Err(why) => {
                bad_affinity.push(json!({ "name": pv.name, "reason": why }));
            }
        }
        if let Some(err) = &pv.identity_err {
            bad_identity.push(json!({ "name": pv.name, "path": pv.path, "reason": err }));
        }
    }

    let details = json!({
        "invalid_node_affinity": bad_affinity,
        "identity_mismatches": bad_identity,
        "pinned_to_other_nodes": other_node,
        "target_node": input.node_name,
    });

    if !bad_affinity.is_empty() || !bad_identity.is_empty() {
        return Check::block(
            "pv.node_affinity",
            "storage",
            format!(
                "{} local-path PV(s) have missing/ambiguous node affinity and {} have directory \
                 identity mismatches",
                bad_affinity.len(),
                bad_identity.len()
            ),
            "pin every local-path PV to a single kubernetes.io/hostname via required nodeAffinity \
             and ensure its path matches its own PV/PVC name before taking the cutover snapshot",
            details,
        );
    }
    if !other_node.is_empty() {
        return Check::new(
            Status::Warn,
            "pv.node_affinity",
            "storage",
            format!(
                "{} local-path PV(s) are pinned to a node other than `{}`",
                other_node.len(),
                input.node_name.unwrap_or_default()
            ),
            "run preflight on each pinned node with its --node-name to verify its local directories",
            details,
        );
    }
    Check::new(
        Status::Pass,
        "pv.node_affinity",
        "storage",
        "all local-path PVs have valid single-node hostname affinity and directory identity",
        "",
        details,
    )
}

fn eval_pv_adoption_opt_in(input: &StorageInput<'_>) -> Check {
    let k3s_root = input
        .k3s_storage_root
        .unwrap_or_else(|| Path::new(K3S_LOCAL_PATH_ROOT));
    let local_pvs: Vec<&PvInfo> = input
        .inv
        .pvs
        .iter()
        .filter(|pv| pv.is_local_path || pv.is_adopted_csi)
        .collect();
    let private_root = input.data_dir.map(|d| d.join("local-path-provisioner"));

    let mut under_k3s = Vec::new();
    let mut outside_roots = Vec::new();
    for pv in &local_pvs {
        if pv.path.is_empty() {
            continue;
        }
        let p = Path::new(&pv.path);
        let in_k3s = path_within(p, k3s_root) || path_within(p, Path::new(K3S_LOCAL_PATH_ROOT));
        let in_private = private_root.as_deref().is_some_and(|r| path_within(p, r));
        let in_extra = input.local_path_roots.iter().any(|r| path_within(p, r));
        if in_k3s {
            under_k3s.push(pv.name.clone());
        } else if !in_private && !in_extra {
            outside_roots.push(json!({ "name": pv.name, "path": pv.path }));
        }
    }

    let k3s_root_exists = input.k3s_storage_root.is_some_and(Path::exists);
    let details = json!({
        "local_path_pv_count": local_pvs.len(),
        "adopt_k3s_local_path": input.adopt_k3s_local_path,
        "no_local_csi": input.no_local_csi,
        "k3s_storage_root": k3s_root.display().to_string(),
        "k3s_storage_root_inspected": input.k3s_storage_root.is_some(),
        "k3s_storage_root_exists": k3s_root_exists,
        "pvs_under_k3s_root": under_k3s,
        "pvs_outside_known_roots": outside_roots,
    });

    if input.no_local_csi && !local_pvs.is_empty() {
        return Check::block(
            "pv.adoption_opt_in",
            "storage",
            format!(
                "--no-local-csi is set, but {} local-path PV(s) require the built-in {DRIVER_NAME} driver for adoption",
                local_pvs.len()
            ),
            "remove --no-local-csi or migrate those PVs to an external CSI driver before cutover",
            details,
        );
    }
    if !under_k3s.is_empty() && !input.adopt_k3s_local_path {
        return Check::block(
            "pv.adoption_opt_in",
            "storage",
            format!(
                "{} local-path PV(s) live under K3s storage root {}, but --adopt-k3s-local-path is not enabled",
                under_k3s.len(),
                k3s_root.display()
            ),
            "start RustKube server/agent with --adopt-k3s-local-path (and re-run preflight with --adopt-k3s-local-path) after ensuring all PVs are Retain",
            details,
        );
    }
    if !outside_roots.is_empty() {
        return Check::block(
            "pv.adoption_opt_in",
            "storage",
            format!(
                "{} local-path PV(s) reside outside <data-dir>/local-path-provisioner and {}",
                outside_roots.len(),
                k3s_root.display()
            ),
            "relocate or supply the matching --k3s-storage-root / --local-path-root so the built-in driver can confine adoption to a configured root",
            details,
        );
    }
    if !input.adopt_k3s_local_path && !input.no_local_csi && k3s_root_exists {
        return Check::new(
            Status::Warn,
            "pv.adoption_opt_in",
            "storage",
            format!(
                "K3s storage root {} exists on disk while --adopt-k3s-local-path is off (0 local-path PVs in snapshot)",
                k3s_root.display()
            ),
            "verify no untracked K3s volumes remain there; pass --adopt-k3s-local-path only if adopting them",
            details,
        );
    }
    if input.adopt_k3s_local_path && under_k3s.is_empty() {
        return Check::new(
            Status::Warn,
            "pv.adoption_opt_in",
            "storage",
            "--adopt-k3s-local-path is set, but no snapshot PV points under the K3s storage root",
            "drop --adopt-k3s-local-path if no K3s local-path PVs need adoption",
            details,
        );
    }
    Check::new(
        Status::Pass,
        "pv.adoption_opt_in",
        "storage",
        if local_pvs.is_empty() {
            "no local-path PVs require adoption opt-in".to_owned()
        } else {
            format!(
                "adoption opt-in matches all {} local-path PV(s)",
                local_pvs.len()
            )
        },
        "",
        details,
    )
}

fn eval_pv_paths(input: &StorageInput<'_>) -> Check {
    let mut allowed_roots: Vec<&Path> = Vec::new();
    if let Some(r) = input.k3s_storage_root {
        allowed_roots.push(r);
    } else if input.check_local_host {
        allowed_roots.push(Path::new(K3S_LOCAL_PATH_ROOT));
    }
    let private_root = input.data_dir.map(|d| d.join("local-path-provisioner"));
    if let Some(r) = private_root.as_deref() {
        allowed_roots.push(r);
    }
    for r in input.local_path_roots {
        allowed_roots.push(r.as_path());
    }

    let mut failed = Vec::new();
    let mut unchecked = Vec::new();
    let mut checked = Vec::new();

    for pv in &input.inv.pvs {
        if !pv.is_local_path && !pv.is_adopted_csi {
            continue;
        }
        if !crate::migrate::plan::valid_clean_abs_pv_path(&pv.path) {
            failed.push(json!({ "name": pv.name, "path": pv.path, "state": "invalid_path" }));
            continue;
        }
        let Ok(pinned_node) = pv.node_affinity.as_deref() else {
            unchecked.push(json!({ "name": pv.name, "path": pv.path, "reason": "no valid single-node affinity" }));
            continue;
        };
        if input.node_name != Some(pinned_node) {
            let reason = if input.node_name.is_none() {
                "no --node-name supplied"
            } else {
                "pinned to a different node"
            };
            unchecked.push(
                json!({ "name": pv.name, "path": pv.path, "node": pinned_node, "reason": reason }),
            );
            continue;
        }
        let p = Path::new(&pv.path);
        let Some(root) = allowed_roots.iter().copied().find(|r| path_within(p, r)) else {
            unchecked.push(json!({
                "name": pv.name,
                "path": pv.path,
                "node": pinned_node,
                "reason": "no matching --k3s-storage-root / --local-path-root supplied",
            }));
            continue;
        };
        match inspect_confined_dir(root, p) {
            "dir" => checked.push(json!({ "name": pv.name, "path": pv.path, "state": "dir" })),
            state => failed.push(json!({ "name": pv.name, "path": pv.path, "state": state })),
        }
    }

    let pending_exported: Vec<Value> = input
        .plan
        .report
        .exported_pvs_pending_node_verification
        .iter()
        .map(|p| json!({ "name": p.name, "node": p.node, "path": p.path }))
        .collect();

    let details = json!({
        "checked_ok": checked,
        "failed": failed,
        "unchecked": unchecked,
        "exported_pvs_pending_node_verification": pending_exported,
    });

    if !failed.is_empty() {
        return Check::block(
            "pv.paths",
            "storage",
            format!(
                "{} local-path PV directory(ies) are missing, symlinked, invalid, or not directories",
                failed.len()
            ),
            "verify each PV's directory exists as a real non-symlink directory on its pinned node before cutover",
            details,
        );
    }
    if !unchecked.is_empty() || !pending_exported.is_empty() {
        return Check::unverified(
            "pv.paths",
            "storage",
            format!(
                "{} local-path PV directory(ies) and {} exported PV(s) were not verified on disk",
                unchecked.len(),
                pending_exported.len()
            ),
            "run on each pinned node with --node-name NODE and --k3s-storage-root PATH (or --local-path-root PATH)",
            details,
        );
    }
    Check::new(
        Status::Pass,
        "pv.paths",
        "storage",
        format!(
            "all {} local-path PV directory(ies) exist as real directories",
            checked.len()
        ),
        "",
        details,
    )
}

fn inspect_confined_dir(root: &Path, target: &Path) -> &'static str {
    let Ok(rel) = target.strip_prefix(root) else {
        return "outside_root";
    };
    let mut cur = root.to_path_buf();
    match std::fs::symlink_metadata(&cur) {
        Ok(m) if m.file_type().is_symlink() => return "symlink",
        Ok(m) if !m.is_dir() => return "not_dir",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return "missing",
        Err(_) => return "unreadable",
        Ok(_) => {}
    }
    for comp in rel.components() {
        if !matches!(comp, Component::Normal(_)) {
            return "invalid_path";
        }
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return "symlink",
            Ok(m) if !m.is_dir() => return "not_dir",
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return "missing",
            Err(_) => return "unreadable",
            Ok(_) => {}
        }
    }
    "dir"
}

fn eval_pv_ownership_handoff(input: &StorageInput<'_>) -> Check {
    let adoptable: Vec<&PvInfo> = input
        .inv
        .pvs
        .iter()
        .filter(|pv| pv.is_local_path || pv.is_adopted_csi)
        .collect();
    if adoptable.is_empty() {
        return Check::new(
            Status::Pass,
            "pv.ownership_handoff",
            "storage",
            "no adopted local-path PVs require ownership handoff",
            "",
            json!({ "adoptable_count": 0, "old_writers_stopped": input.old_writers_stopped }),
        );
    }

    let already_handed_off: Vec<&str> = adoptable
        .iter()
        .filter(|pv| pv.ownership_handoff)
        .map(|pv| pv.name.as_str())
        .collect();
    let pending: Vec<Value> = adoptable
        .iter()
        .filter(|pv| !pv.ownership_handoff)
        .map(|pv| {
            json!({
                "name": pv.name,
                "node": pv.node_affinity.as_deref().unwrap_or("<unknown>"),
                "path": pv.path,
            })
        })
        .collect();

    let details = json!({
        "adoptable_count": adoptable.len(),
        "already_handed_off": already_handed_off,
        "pending_handoff": pending,
        "old_writers_stopped": input.old_writers_stopped,
        "handoff_annotation": OWNERSHIP_HANDOFF_ANNOTATION,
        "fencing_verified_offline": false,
    });

    if !already_handed_off.is_empty() && !input.old_writers_stopped {
        return Check::block(
            "pv.ownership_handoff",
            "storage",
            format!(
                "{} adopted PV(s) already carry {OWNERSHIP_HANDOFF_ANNOTATION}=true while old \
                 writers are NOT confirmed stopped (two-writer corruption risk): {}",
                already_handed_off.len(),
                already_handed_off.join(", ")
            ),
            "stop and fence K3s (k3s/k3s-agent, containerd, all pod mount namespaces and host \
             processes) on every pinned node before starting RustKube, or remove the handoff \
             annotation while K3s is still running; do NOT run both clusters against these volumes",
            details,
        );
    }

    if !pending.is_empty() && !input.old_writers_stopped {
        // CRITICAL: do NOT advise setting ownership-handoff=true until old writers are stopped.
        return Check::unverified(
            "pv.ownership_handoff",
            "storage",
            format!(
                "{} adopted local-path PV(s) are awaiting ownership handoff, and old-writer \
                 fencing is NOT confirmed stopped",
                pending.len()
            ),
            "stop K3s/k3s-agent and verify every old writer (pods, containerd shims, and open \
             file descriptors across mount namespaces) is stopped and fenced first; only AFTER \
             old writers are stopped, re-run preflight with --old-writers-stopped to obtain \
             per-PV handoff steps",
            details,
        );
    }

    if !pending.is_empty() {
        let cmds: Vec<String> = adoptable
            .iter()
            .filter(|pv| !pv.ownership_handoff)
            .map(|pv| {
                format!(
                    "kubectl annotate pv {} {OWNERSHIP_HANDOFF_ANNOTATION}=true",
                    pv.name
                )
            })
            .collect();
        return Check::new(
            Status::Warn,
            "pv.ownership_handoff",
            "storage",
            format!(
                "{} adopted local-path PV(s) lack {OWNERSHIP_HANDOFF_ANNOTATION}=true (RustKube \
                 will hold mounts until explicitly annotated; --old-writers-stopped attested)",
                pending.len()
            ),
            format!(
                "only because you confirmed all old writers are stopped on every pinned node, \
                 apply after starting RustKube: {}",
                cmds.join("; ")
            ),
            details,
        );
    }

    Check::new(
        Status::Pass,
        "pv.ownership_handoff",
        "storage",
        format!(
            "all {} adopted local-path PV(s) carry {OWNERSHIP_HANDOFF_ANNOTATION}=true \
             (--old-writers-stopped attested; offline preflight cannot independently prove fencing)",
            adoptable.len()
        ),
        "",
        details,
    )
}

fn eval_host_paths(input: &StorageInput<'_>) -> Check {
    let items: Vec<Value> = input
        .inv
        .host_paths
        .iter()
        .map(|h| {
            json!({
                "kind": h.kind,
                "namespace": h.namespace,
                "name": h.name,
                "volume_name": h.volume_name,
                "path": h.path,
                "type": h.host_path_type,
                "is_local_path_pv": h.is_local_path_pv,
                "k3s_managed_path": h.k3s_managed_path,
                "sensitive_path": h.sensitive_path,
                "read_only": h.read_only,
            })
        })
        .collect();
    let workload_count = input
        .inv
        .host_paths
        .iter()
        .filter(|h| !h.is_local_path_pv)
        .count();
    let k3s_count = input
        .inv
        .host_paths
        .iter()
        .filter(|h| !h.is_local_path_pv && h.k3s_managed_path)
        .count();
    let details = json!({
        "total": input.inv.host_paths.len(),
        "workload_non_local_path_count": workload_count,
        "k3s_managed_path_count": k3s_count,
        "items": items,
    });
    if workload_count == 0 {
        return Check::new(
            Status::Pass,
            "workloads.host_path",
            "workloads",
            format!(
                "no non-local-path hostPath volumes found ({} total including local-path PVs)",
                input.inv.host_paths.len()
            ),
            "",
            details,
        );
    }
    let msg = if k3s_count > 0 {
        format!(
            "found {workload_count} non-local-path hostPath volume(s) (not included in \
             control-plane snapshots); {k3s_count} reference K3s/containerd-managed path(s) that \
             may not exist under RustKube"
        )
    } else {
        format!(
            "found {workload_count} non-local-path hostPath volume(s) (not included in \
             control-plane snapshots)"
        )
    };
    Check::new(
        Status::Warn,
        "workloads.host_path",
        "workloads",
        msg,
        "verify each hostPath exists with matching ownership/permissions on target nodes, back up \
         any stateful hostPath data separately, and update workloads referencing K3s-only sockets/paths",
        details,
    )
}

#[allow(clippy::too_many_lines)]
fn eval_legacy_sa_tokens(input: &StorageInput<'_>) -> Vec<Check> {
    let populated: Vec<&LegacySaTokenInfo> = input
        .inv
        .legacy_sa_tokens
        .iter()
        .filter(|t| t.populated)
        .collect();
    let unpopulated: Vec<&LegacySaTokenInfo> = input
        .inv
        .legacy_sa_tokens
        .iter()
        .filter(|t| !t.populated)
        .collect();
    let immutable_pop: Vec<&LegacySaTokenInfo> =
        populated.iter().copied().filter(|t| t.immutable).collect();

    let fmt_list = |xs: &[&LegacySaTokenInfo]| -> Vec<Value> {
        xs.iter()
            .map(|t| {
                json!({
                    "namespace": t.namespace,
                    "name": t.name,
                    "immutable": t.immutable,
                })
            })
            .collect()
    };

    let details = json!({
        "populated_count": populated.len(),
        "immutable_populated_count": immutable_pop.len(),
        "unpopulated_count": unpopulated.len(),
        "encrypted_secrets_uninspected": input.inv.encrypted_secrets,
        "reissue_legacy_sa_tokens": input.reissue_legacy_sa_tokens,
        "populated": fmt_list(&populated),
        "unpopulated": fmt_list(&unpopulated),
        "token_values_omitted": true,
    });

    if populated.is_empty() && input.inv.encrypted_secrets == 0 && unpopulated.is_empty() {
        return vec![Check::new(
            Status::Pass,
            "secrets.legacy_sa_tokens",
            "secrets",
            "no legacy ServiceAccount token Secrets found",
            "",
            details,
        )];
    }

    let mut checks = Vec::new();
    if !populated.is_empty() && !input.reissue_legacy_sa_tokens {
        checks.push(Check::block(
            "secrets.legacy_sa_tokens",
            "secrets",
            format!(
                "{} populated legacy ServiceAccount token Secret(s) block both import and rollback",
                populated.len()
            ),
            "migrate consumers to projected ServiceAccount tokens (TokenRequest) and delete the \
             populated Secrets before snapshotting (passing --reissue-legacy-sa-tokens unblocks \
             forward import for mutable Secrets only, but rollback via `migrate export-snapshot` \
             remains blocked once RustKube reissues them)",
            json!({
                "blocks_import": true,
                "blocks_rollback": true,
                "summary": details,
            }),
        ));
        return checks;
    }

    if !immutable_pop.is_empty() {
        checks.push(Check::block(
            "secrets.legacy_sa_tokens",
            "secrets",
            format!(
                "{} immutable populated legacy ServiceAccount token Secret(s) block import even \
                 with --reissue-legacy-sa-tokens",
                immutable_pop.len()
            ),
            "on the source cluster, replace each immutable Secret with projected tokens (or a \
             mutable Secret), roll consumers, delete the old Secret, and re-snapshot",
            json!({
                "blocks_import": true,
                "blocks_rollback": true,
                "summary": details,
            }),
        ));
    } else if !populated.is_empty() {
        checks.push(Check::new(
            Status::Warn,
            "secrets.legacy_sa_tokens",
            "secrets",
            format!(
                "{} mutable populated legacy ServiceAccount token Secret(s) will be cleared for \
                 reissue under --reissue-legacy-sa-tokens (consumers must be rolled)",
                populated.len()
            ),
            "roll every consumer reading these Secrets after cutover; prefer migrating to \
             projected ServiceAccount tokens instead",
            json!({
                "blocks_import": false,
                "blocks_rollback": true,
                "summary": details,
            }),
        ));
    } else if input.inv.encrypted_secrets > 0 {
        checks.push(Check::unverified(
            "secrets.legacy_sa_tokens",
            "secrets",
            format!(
                "{} Secret(s) are encrypted at rest (k8s:enc:) and could not be inspected for \
                 legacy ServiceAccount tokens",
                input.inv.encrypted_secrets
            ),
            "decrypt the source snapshot first (k3s secrets-encrypt disable && reencrypt) and re-run",
            details,
        ));
    } else {
        checks.push(Check::new(
            Status::Warn,
            "secrets.legacy_sa_tokens",
            "secrets",
            format!(
                "{} unpopulated legacy ServiceAccount token Secret(s) exist (RustKube's token \
                 controller may populate them, which would then block rollback)",
                unpopulated.len()
            ),
            "remove unused legacy ServiceAccount token Secrets or migrate consumers to projected tokens",
            details,
        ));
    }

    if !populated.is_empty() {
        // Explicit rollback blocker even when --reissue-legacy-sa-tokens is set.
        checks.push(Check::block(
            "secrets.legacy_sa_tokens_rollback",
            "secrets",
            format!(
                "{} populated legacy ServiceAccount token Secret(s) block rollback via `rustkube \
                 migrate export-snapshot` even under --reissue-legacy-sa-tokens (RustKube \
                 repopulates cleared Secrets with RustKube-signed tokens that K3s rejects)",
                populated.len()
            ),
            "to keep rollback available, replace populated legacy ServiceAccount token Secrets \
             with projected tokens, roll out all consumers, and delete the legacy Secrets before \
             cutover (and verify no external CI/scripts still depend on them)",
            json!({
                "blocks_import": false,
                "blocks_rollback": true,
                "reissue_legacy_sa_tokens": input.reissue_legacy_sa_tokens,
                "populated": fmt_list(&populated),
                "token_values_omitted": true,
            }),
        ));
    }
    checks
}

fn eval_helm_charts(input: &StorageInput<'_>) -> Check {
    let charts: Vec<Value> = input
        .plan
        .report
        .helm_charts
        .iter()
        .map(|h| {
            json!({
                "kind": h.kind,
                "namespace": h.namespace,
                "name": h.name,
                "chart": h.chart,
                "version": h.version,
                "repo": redact_value(&h.repo),
            })
        })
        .collect();
    let details = json!({
        "helm_chart_count": charts.len(),
        "helm_charts": charts,
        "helm_rejected_keys": input.inv.helm_rejected_keys,
        "k3s_cattle_crds": input.inv.k3s_extra_crds,
        "group": HELM_CATTLE_GROUP,
    });
    if charts.is_empty()
        && input.inv.helm_rejected_keys.is_empty()
        && input.inv.k3s_extra_crds.is_empty()
    {
        return Check::new(
            Status::Pass,
            "workloads.helm_charts",
            "workloads",
            "no K3s-only helm.cattle.io HelmChart/HelmChartConfig or k3s.cattle.io CRDs found",
            "",
            details,
        );
    }
    let mut parts = Vec::new();
    if !charts.is_empty() {
        parts.push(format!(
            "{} K3s HelmChart/HelmChartConfig object(s): {}",
            charts.len(),
            crate::migrate::HELM_CHART_WARNING
        ));
    }
    if !input.inv.helm_rejected_keys.is_empty() {
        parts.push(format!(
            "{} rejected/uncompiled helm.cattle.io key(s)",
            input.inv.helm_rejected_keys.len()
        ));
    }
    if !input.inv.k3s_extra_crds.is_empty() {
        parts.push(format!(
            "{} K3s-only {K3S_CATTLE_GROUP} CRD(s) ({}) have no controller in RustKube",
            input.inv.k3s_extra_crds.len(),
            input.inv.k3s_extra_crds.join(", ")
        ));
    }
    Check::new(
        Status::Warn,
        "workloads.helm_charts",
        "workloads",
        parts.join("; "),
        "manage existing releases directly with `helm` after cutover and remove obsolete \
         helm.cattle.io / k3s.cattle.io resources once verified",
        details,
    )
}

#[allow(clippy::too_many_lines)]
fn eval_provisioners(input: &StorageInput<'_>) -> Check {
    let active_prov: Vec<&ProvisionerWorkload> = input
        .inv
        .provisioner_workloads
        .iter()
        .filter(|w| w.active)
        .collect();
    let inactive_prov: Vec<&ProvisionerWorkload> = input
        .inv
        .provisioner_workloads
        .iter()
        .filter(|w| !w.active)
        .collect();
    let default_classes: Vec<&str> = input
        .inv
        .storage_classes
        .iter()
        .filter(|sc| sc.is_default)
        .map(|sc| sc.name.as_str())
        .collect();
    let has_local_path_class_conflict = input.inv.storage_classes.iter().any(|sc| {
        sc.name == STORAGE_CLASS_LOCAL_PATH && !PROVISIONERS.contains(&sc.provisioner.as_str())
    });
    let delete_classes: Vec<&str> = input
        .inv
        .storage_classes
        .iter()
        .filter(|sc| {
            PROVISIONERS.contains(&sc.provisioner.as_str()) && sc.reclaim_policy != "Retain"
        })
        .map(|sc| sc.name.as_str())
        .collect();
    let all_provisioners: BTreeSet<&str> = input
        .inv
        .storage_classes
        .iter()
        .map(|sc| sc.provisioner.as_str())
        .collect();

    let fmt_w = |xs: &[&ProvisionerWorkload]| -> Vec<Value> {
        xs.iter()
            .map(|w| {
                json!({
                    "kind": w.kind,
                    "namespace": w.namespace,
                    "name": w.name,
                    "active": w.active,
                    "reason": w.reason,
                })
            })
            .collect()
    };

    let details = json!({
        "builtin_local_csi_enabled": !input.no_local_csi,
        "builtin_provisioners": PROVISIONERS,
        "active_local_path_provisioner_workloads": fmt_w(&active_prov),
        "inactive_local_path_provisioner_workloads": fmt_w(&inactive_prov),
        "default_storage_classes": default_classes,
        "delete_reclaim_local_storage_classes": delete_classes,
        "storage_class_provisioners": all_provisioners,
    });

    if !active_prov.is_empty() && !input.no_local_csi {
        let names: Vec<String> = active_prov
            .iter()
            .map(|w| format!("{} {}/{}", w.kind, w.namespace, w.name))
            .collect();
        return Check::block(
            "storage.provisioners",
            "storage",
            format!(
                "duplicate provisioner ownership: active K3s local-path-provisioner workload(s) \
                 ({}) conflict with RustKube's built-in {DRIVER_NAME} provisioner (which also \
                 serves {LOCAL_PATH_PROVISIONER})",
                names.join(", ")
            ),
            "scale to 0 or delete the K3s local-path-provisioner workload(s) before taking the \
             cutover snapshot (or pass --no-local-csi if keeping the external provisioner)",
            details,
        );
    }

    let mut warnings = Vec::new();
    if !active_prov.is_empty() && input.no_local_csi {
        warnings.push(
            "external local-path-provisioner workload(s) present while --no-local-csi is set \
             (external provisioner retains ownership)"
                .to_owned(),
        );
    }
    if !inactive_prov.is_empty() {
        warnings.push(format!(
            "{} scaled-to-zero/inactive local-path-provisioner workload(s) remain in snapshot",
            inactive_prov.len()
        ));
    }
    if default_classes.len() > 1 {
        warnings.push(format!(
            "multiple default StorageClasses detected: {}",
            default_classes.join(", ")
        ));
    }
    if has_local_path_class_conflict {
        warnings.push(format!(
            "StorageClass `{STORAGE_CLASS_LOCAL_PATH}` uses non-local-path provisioner(s)"
        ));
    }
    if !delete_classes.is_empty() {
        warnings.push(format!(
            "local-path StorageClass(es) use reclaimPolicy=Delete for newly created PVCs: {}",
            delete_classes.join(", ")
        ));
    }

    if warnings.is_empty() {
        Check::new(
            Status::Pass,
            "storage.provisioners",
            "storage",
            "no duplicate provisioner ownership or default StorageClass conflicts detected",
            "",
            details,
        )
    } else {
        Check::new(
            Status::Warn,
            "storage.provisioners",
            "storage",
            warnings.join("; "),
            "keep only one active provisioner per StorageClass provisioner name and one default \
             StorageClass; patch StorageClass reclaimPolicy to Retain if new volumes must persist",
            details,
        )
    }
}

pub(super) fn path_within(child: &Path, parent: &Path) -> bool {
    let c: Vec<_> = child
        .components()
        .filter(|x| !matches!(x, Component::CurDir))
        .collect();
    let p: Vec<_> = parent
        .components()
        .filter(|x| !matches!(x, Component::CurDir))
        .collect();
    !p.is_empty() && c.len() >= p.len() && c.get(..p.len()) == Some(p.as_slice())
}
