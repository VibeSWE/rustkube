//! Synthetic control-plane pods used by upstream's `MetricsGrabber`.
//!
//! When `--controller-manager-port` / `--scheduler-port` are enabled, the server
//! maintains `kube-system/kube-controller-manager-<node>` and
//! `kube-system/kube-scheduler-<node>` (`hostNetwork`, `spec.nodeName=<node>`,
//! `Running` + `Ready=True` with a running container status). Upstream's
//! `MetricsGrabber` discovers them by name, probes pod logs through the kubelet
//! (`GetLogs(LimitBytes=1)`), and port-forwards to their control-plane metrics
//! ports. The kubelet ignores these pods (never starts a container/runtime
//! worker or evicts them), while the node streaming backend serves their
//! synthetic logs and dials loopback metrics directly.

use std::collections::BTreeMap;

use rk_api_core::core_v1 as v1;
use rk_api_meta::{ObjectMeta, Time, TypeMeta};
use rk_client_api::{
    CreateOptions, GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions,
};
use rk_kubelet::api::{PodObj, Typed};
use rk_kubelet::mirror_pod::CONTROL_PLANE_METRICS_ANNOTATION_KEY;

use crate::authz::controller_manager_identity;

/// Ensures the synthetic controller-manager and scheduler pods exist on `node_name`
/// for the enabled ports (`0` = disabled).
///
/// # Errors
/// Returns the first API/auth error string (callers log it without failing startup).
pub(crate) async fn ensure_control_plane_pods<C: RkClient>(
    client: &C,
    node_name: &str,
    controller_manager_port: u16,
    scheduler_port: u16,
) -> Result<(), String> {
    let ctx = RequestContext::new(controller_manager_identity())
        .with_user_agent("rustkube-control-plane-pods");
    if controller_manager_port != 0 {
        upsert_synthetic_pod(
            client,
            &ctx,
            node_name,
            "kube-controller-manager",
            controller_manager_port,
        )
        .await?;
    }
    if scheduler_port != 0 {
        upsert_synthetic_pod(client, &ctx, node_name, "kube-scheduler", scheduler_port).await?;
    }
    Ok(())
}

fn synthetic_pod(node_name: &str, component: &str, port: u16) -> v1::Pod {
    let name = format!("{component}-{node_name}");
    let mut labels = BTreeMap::new();
    labels.insert("component".to_owned(), component.to_owned());
    labels.insert("tier".to_owned(), "control-plane".to_owned());
    let mut annotations = BTreeMap::new();
    annotations.insert(
        CONTROL_PLANE_METRICS_ANNOTATION_KEY.to_owned(),
        "true".to_owned(),
    );
    annotations.insert(
        "rustkube.io/control-plane-port".to_owned(),
        port.to_string(),
    );
    v1::Pod {
        type_meta: TypeMeta {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
        },
        metadata: ObjectMeta {
            name,
            namespace: "kube-system".to_owned(),
            labels: Some(labels),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        spec: v1::PodSpec {
            host_network: true,
            node_name: node_name.to_owned(),
            restart_policy: "Always".to_owned(),
            automount_service_account_token: Some(false),
            containers: Some(vec![v1::Container {
                name: component.to_owned(),
                image: format!("registry.k8s.io/{component}:{}", rk_apiserver::KUBE_VERSION),
                ..v1::Container::default()
            }]),
            ..v1::PodSpec::default()
        },
        status: running_status(component, port),
    }
}

fn running_status(component: &str, port: u16) -> v1::PodStatus {
    let ready_condition = |ty: &str| v1::PodCondition {
        type_: ty.to_owned(),
        status: "True".to_owned(),
        ..v1::PodCondition::default()
    };
    v1::PodStatus {
        phase: "Running".to_owned(),
        conditions: vec![
            ready_condition("Initialized"),
            ready_condition("Ready"),
            ready_condition("ContainersReady"),
            ready_condition("PodScheduled"),
        ],
        host_ip: "127.0.0.1".to_owned(),
        pod_ip: "127.0.0.1".to_owned(),
        container_statuses: vec![v1::ContainerStatus {
            name: component.to_owned(),
            state: v1::ContainerState {
                running: Some(Box::new(v1::ContainerStateRunning {
                    started_at: Time::default(),
                })),
                ..v1::ContainerState::default()
            },
            ready: true,
            started: Some(true),
            image: format!("registry.k8s.io/{component}:{}", rk_apiserver::KUBE_VERSION),
            container_id: format!("synthetic://{component}-{port}"),
            ..v1::ContainerStatus::default()
        }],
        ..v1::PodStatus::default()
    }
}

async fn upsert_synthetic_pod<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node_name: &str,
    component: &str,
    port: u16,
) -> Result<(), String> {
    let desired = synthetic_pod(node_name, component, port);
    let name = desired.metadata.name.clone();
    let scope = NamespaceScope::Namespaced("kube-system".to_owned());
    let existing = match client
        .get_typed::<PodObj>(ctx, scope.clone(), &name, &GetOptions::default())
        .await
    {
        Ok(p) => Some(p.0),
        Err(e) if e.is_not_found() => None,
        Err(e) => return Err(format!("get synthetic pod {name}: {e}")),
    };
    let mut current = if let Some(existing) = existing {
        let mut merged = existing;
        // Pod specs are immutable; keep the existing spec and only refresh
        // metadata (for example listener port annotations on restart).
        if merged.metadata.labels != desired.metadata.labels
            || merged.metadata.annotations != desired.metadata.annotations
        {
            merged.metadata.labels = desired.metadata.labels.clone();
            merged.metadata.annotations = desired.metadata.annotations.clone();
            match client
                .update_typed::<PodObj>(ctx, &Typed(merged), &UpdateOptions::default())
                .await
            {
                Ok(p) => p.0,
                Err(e) if e.is_conflict() => {
                    // A concurrent update won; status is refreshed below.
                    let fresh = client
                        .get_typed::<PodObj>(ctx, scope.clone(), &name, &GetOptions::default())
                        .await
                        .map_err(|e| format!("get synthetic pod {name}: {e}"))?;
                    fresh.0
                }
                Err(e) => return Err(format!("update synthetic pod {name}: {e}")),
            }
        } else {
            merged
        }
    } else {
        match client
            .create_typed::<PodObj>(ctx, &Typed(desired.clone()), &CreateOptions::default())
            .await
        {
            Ok(p) => p.0,
            Err(e) if e.is_already_exists() => match client
                .get_typed::<PodObj>(ctx, scope.clone(), &name, &GetOptions::default())
                .await
            {
                Ok(p) => p.0,
                Err(e) => return Err(format!("get synthetic pod {name}: {e}")),
            },
            Err(e) => return Err(format!("create synthetic pod {name}: {e}")),
        }
    };
    if needs_status_update(&current) {
        current.status = running_status(component, port);
        client
            .update_status::<PodObj>(ctx, &Typed(current), &UpdateOptions::default())
            .await
            .map_err(|e| format!("update synthetic pod {name} status: {e}"))?;
    }
    Ok(())
}

fn needs_status_update(pod: &v1::Pod) -> bool {
    pod.status.phase != "Running"
        || !pod
            .status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True")
        || !pod
            .status
            .container_statuses
            .iter()
            .any(|c| c.state.running.is_some() && c.ready)
}

/// NodeLifecycle clears Ready on *all* pods during a node outage. These
/// synthetic pods have no kubelet worker to restore that condition. Recheck
/// the owning node and only repair the in-process listener pods on recovery.
pub(crate) fn reconcile_readiness<C: RkClient + Send + Sync + 'static>(
    client: C,
    config: &crate::config::ServerConfig,
    mut shutdown: rk_informer::ShutdownSignal,
) -> Option<tokio::task::JoinHandle<()>> {
    let components = [
        ("kube-controller-manager", config.controller_manager_port),
        ("kube-scheduler", config.scheduler_port),
    ];
    if components.iter().all(|(_, port)| *port == 0) {
        return None;
    }
    let node = config.node_name.clone();
    Some(tokio::spawn(async move {
        let ctx = RequestContext::new(controller_manager_identity())
            .with_user_agent("rustkube-control-plane-pods");
        let period = std::time::Duration::from_secs(30);
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                _ = tick.tick() => {}
            }
            let Ok(current) = client
                .get_typed::<rk_kubelet::api::NodeObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    &node,
                    &GetOptions::default(),
                )
                .await
            else {
                continue;
            };
            if !current
                .0
                .status
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True")
            {
                continue;
            }
            for (component, port) in components {
                if port == 0 {
                    continue;
                }
                let name = format!("{component}-{node}");
                let Ok(mut pod) = client
                    .get_typed::<PodObj>(
                        &ctx,
                        NamespaceScope::namespaced("kube-system"),
                        &name,
                        &GetOptions::default(),
                    )
                    .await
                else {
                    continue;
                };
                if restore_ready(&mut pod.0, &node, component) {
                    // An RV conflict or transient error retries on the next tick.
                    let _result = client
                        .update_status::<PodObj>(&ctx, &pod, &UpdateOptions::default())
                        .await;
                }
            }
        }
    }))
}

fn restore_ready(pod: &mut v1::Pod, node: &str, component: &str) -> bool {
    if pod.spec.node_name != node
        || pod.metadata.deletion_timestamp.is_some()
        || !pod.metadata.annotations.as_ref().is_some_and(|a| {
            a.get(CONTROL_PLANE_METRICS_ANNOTATION_KEY)
                .is_some_and(|s| s == "true")
        })
        || pod.status.phase != "Running"
        || !pod
            .status
            .container_statuses
            .iter()
            .any(|s| s.name == component && s.ready && s.state.running.is_some())
    {
        return false;
    }
    let Some(c) = pod
        .status
        .conditions
        .iter_mut()
        .find(|c| c.type_ == "Ready" && c.status == "False")
    else {
        return false;
    };
    "True".clone_into(&mut c.status);
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    c.last_transition_time = Time::from_unix_seconds(secs);
    true
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn node_recovery_only_repairs_a_running_local_mirror() {
        let mut pod = synthetic_pod("host", "kube-scheduler", 10259);
        assert!(!restore_ready(&mut pod, "host", "kube-scheduler"));
        pod.status
            .conditions
            .iter_mut()
            .find(|c| c.type_ == "Ready")
            .unwrap()
            .status = "False".into();
        assert!(!restore_ready(&mut pod, "other", "kube-scheduler"));
        let mut unmarked = pod.clone();
        unmarked.metadata.annotations = None;
        assert!(!restore_ready(&mut unmarked, "host", "kube-scheduler"));
        assert!(restore_ready(&mut pod, "host", "kube-scheduler"));
        assert!(!restore_ready(&mut pod, "host", "kube-scheduler"));
    }
}
