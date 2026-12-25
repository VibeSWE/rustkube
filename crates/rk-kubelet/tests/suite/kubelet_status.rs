//! KUBELET-STATUS conformance cluster: termination messages
//! (`File` / `FallbackToLogsOnError`, non-root non-default path), Service
//! environment variables (`enableServiceLinks`) and pod sysctls
//! (`SysctlForbidden` admission, sandbox hand-off).

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::ContainerScript;
use rk_kubelet::runtime::container_id;

use crate::harness::{Harness, NS, config, container, pod, status_of, wait_until};

const FALLBACK: &str = "FallbackToLogsOnError";

fn term_container(name: &str, path: &str, policy: &str) -> v1::Container {
    v1::Container {
        termination_message_path: path.to_owned(),
        termination_message_policy: policy.to_owned(),
        ..container(name)
    }
}

fn never_pod(name: &str, c: v1::Container) -> v1::Pod {
    let mut p = pod(name, vec![c]);
    "Never".clone_into(&mut p.spec.restart_policy);
    p
}

async fn terminated_message(h: &Harness, pod_name: &str, ctr: &str, phase: &str) -> String {
    wait_until(phase, Duration::from_secs(60), || {
        h.pod(pod_name).is_some_and(|p| p.status.phase == phase)
    })
    .await;
    let p = h.pod(pod_name).expect("pod");
    status_of(&p, ctr)
        .and_then(|s| s.state.terminated.clone())
        .expect("terminated")
        .message
}

/// Waits until the kubelet created the container's termination-message
/// file, then "writes" `data` into it from inside the container.
async fn container_writes(h: &Harness, uid: &str, file: &str, data: &[u8]) {
    wait_until("termination-message file", Duration::from_secs(30), || {
        h.vols
            .termination_logs()
            .contains(&(uid.to_owned(), file.to_owned()))
    })
    .await;
    h.vols.write_termination_log(uid, file, data);
}

#[tokio::test(start_paused = true)]
async fn termination_message_from_file_when_pod_succeeds_with_fallback_policy() {
    let h = Harness::start().await;
    h.vols.with_termination_log_mounts();
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(5), 0),
    );
    let created = h.create_pod(&never_pod(
        "term-ok",
        term_container("app", "/dev/termination-log", FALLBACK),
    ));
    let uid = created.metadata.uid.clone();
    container_writes(&h, &uid, "app.0", b"OK").await;
    assert_eq!(
        terminated_message(&h, "term-ok", "app", "Succeeded").await,
        "OK"
    );
    // The fresh file is bind-mounted read-write at terminationMessagePath.
    let cfg =
        h.rt.container_config(&container_id(&uid, "app", 0))
            .expect("config");
    let m = cfg
        .mounts
        .iter()
        .find(|m| m.container_path == "/dev/termination-log")
        .expect("termination-message mount");
    assert!(!m.read_only && m.kubelet_managed && m.sub_path.is_empty());
    assert!(
        m.host_path.ends_with("termination-log/app.0"),
        "{:?}",
        m.host_path
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn termination_message_empty_when_pod_succeeds_with_fallback_policy() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    h.create_pod(&never_pod(
        "term-empty",
        term_container("app", "/dev/termination-log", FALLBACK),
    ));
    // Exit 0 never falls back to the logs.
    assert_eq!(
        terminated_message(&h, "term-empty", "app", "Succeeded").await,
        ""
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn termination_message_from_log_output_on_error_with_fallback_policy() {
    let mut cfg = config();
    let logs = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-termlog-{}-fallback",
        std::process::id()
    ));
    std::fs::remove_dir_all(&logs).ok();
    cfg.log_root = logs.clone();
    let h = Harness::start_with(cfg).await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(5), 1),
    );
    let created = h.create_pod(&never_pod(
        "term-logs",
        term_container("app", "/dev/termination-log", FALLBACK),
    ));
    let uid = created.metadata.uid.clone();
    // The runtime writes `0.log` at create: seed it only after the
    // container exists, or the start path would count it (upstream
    // `calcRestartCountByLogDir`) and start attempt 1.
    wait_created(&h, &uid).await;
    // `echo -n DONE; /bin/false`: an unterminated tail is a `P` record.
    let dir = logs.join(format!("{NS}_term-logs_{uid}")).join("app");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("0.log"),
        b"2026-12-07T00:00:00.000000000Z stdout P DONE\n".as_slice(),
    )
    .unwrap();
    assert_eq!(
        terminated_message(&h, "term-logs", "app", "Failed").await,
        "DONE"
    );
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&logs).ok();
}

#[tokio::test(start_paused = true)]
async fn termination_message_non_root_non_default_path() {
    let h = Harness::start().await;
    h.vols.with_termination_log_mounts();
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(5), 0),
    );
    let mut c = term_container("app", "/dev/termination-custom-log", "File");
    c.security_context = Some(Box::new(v1::SecurityContext {
        run_as_user: Some(1000),
        ..v1::SecurityContext::default()
    }));
    let created = h.create_pod(&never_pod("term-nonroot", c));
    let uid = created.metadata.uid.clone();
    container_writes(&h, &uid, "app.0", b"DONE").await;
    assert_eq!(
        terminated_message(&h, "term-nonroot", "app", "Succeeded").await,
        "DONE"
    );
    let cfg =
        h.rt.container_config(&container_id(&uid, "app", 0))
            .expect("config");
    assert_eq!(cfg.security.uid, 1000);
    assert!(
        cfg.mounts
            .iter()
            .any(|m| m.container_path == "/dev/termination-custom-log" && !m.read_only)
    );
    assert!(
        !cfg.mounts
            .iter()
            .any(|m| m.container_path == "/dev/termination-log")
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn file_policy_never_reads_logs_and_restarts_get_fresh_files() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(2), 3),
    );
    let mut p = pod(
        "term-restart",
        vec![term_container("app", "/dev/termination-log", "File")],
    );
    p.spec.restart_policy = "OnFailure".to_owned();
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    container_writes(&h, &uid, "app.0", b"first").await;
    wait_until("restarted once", Duration::from_secs(60), || {
        h.pod("term-restart")
            .and_then(|p| status_of(&p, "app").map(|s| s.restart_count))
            .is_some_and(|n| n >= 1)
    })
    .await;
    let p = h.pod("term-restart").expect("pod");
    let last = status_of(&p, "app")
        .and_then(|s| s.last_state.terminated.clone())
        .expect("lastState.terminated");
    assert_eq!(last.message, "first");
    // Each incarnation gets its own (empty) file.
    assert!(
        h.vols
            .termination_logs()
            .contains(&(uid.clone(), "app.1".to_owned()))
    );
    h.kubelet.shutdown().await;
}

fn service(ns: &str, name: &str, ip: &str, ports: &[(&str, i32)]) -> v1::Service {
    let mut s = v1::Service::default();
    ns.clone_into(&mut s.metadata.namespace);
    name.clone_into(&mut s.metadata.name);
    ip.clone_into(&mut s.spec.cluster_ip);
    s.spec.ports = ports
        .iter()
        .map(|(n, p)| v1::ServicePort {
            name: (*n).to_owned(),
            port: *p,
            protocol: "TCP".to_owned(),
            ..v1::ServicePort::default()
        })
        .collect();
    s
}

fn env_of(h: &Harness, uid: &str) -> Vec<(String, String)> {
    h.rt.container_config(&container_id(uid, "app", 0))
        .expect("config")
        .env
}

fn get<'a>(env: &'a [(String, String)], k: &str) -> Option<&'a str> {
    env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

#[tokio::test(start_paused = true)]
async fn pods_get_service_environment_variables() {
    let mut cfg = config();
    cfg.kubernetes_service_host = Some("10.96.0.1".to_owned());
    cfg.kubernetes_service_port = Some(443);
    let h = Harness::start_with(cfg).await;
    h.api
        .create(&service(NS, "fooservice", "10.0.0.11", &[("", 8765)]))
        .expect("svc");
    h.api
        .create(&service(
            NS,
            "multi-port",
            "10.0.0.12",
            &[("http", 80), ("dns-udp", 53)],
        ))
        .expect("svc");
    // Headless and other-namespace Services never leak in.
    h.api
        .create(&service(NS, "headless", "None", &[("", 80)]))
        .expect("svc");
    h.api
        .create(&service("other", "elsewhere", "10.0.0.13", &[("", 80)]))
        .expect("svc");

    let created = h.create_pod(&pod("svc-env", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("app created", Duration::from_secs(30), || {
        h.rt.container_config(&container_id(&uid, "app", 0))
            .is_some()
    })
    .await;
    let env = env_of(&h, &uid);
    for (k, v) in [
        ("FOOSERVICE_SERVICE_HOST", "10.0.0.11"),
        ("FOOSERVICE_SERVICE_PORT", "8765"),
        ("FOOSERVICE_PORT", "tcp://10.0.0.11:8765"),
        ("FOOSERVICE_PORT_8765_TCP", "tcp://10.0.0.11:8765"),
        ("FOOSERVICE_PORT_8765_TCP_PROTO", "tcp"),
        ("FOOSERVICE_PORT_8765_TCP_PORT", "8765"),
        ("FOOSERVICE_PORT_8765_TCP_ADDR", "10.0.0.11"),
        ("MULTI_PORT_SERVICE_PORT", "80"),
        ("MULTI_PORT_SERVICE_PORT_HTTP", "80"),
        ("MULTI_PORT_SERVICE_PORT_DNS_UDP", "53"),
        ("MULTI_PORT_PORT_53_TCP_ADDR", "10.0.0.12"),
        ("KUBERNETES_SERVICE_HOST", "10.96.0.1"),
    ] {
        assert_eq!(get(&env, k), Some(v), "{k}");
    }
    assert!(!env.iter().any(|(k, _)| k.starts_with("HEADLESS_")));
    assert!(!env.iter().any(|(k, _)| k.starts_with("ELSEWHERE_")));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn enable_service_links_false_keeps_only_the_master_service() {
    let mut cfg = config();
    cfg.kubernetes_service_host = Some("10.96.0.1".to_owned());
    cfg.kubernetes_service_port = Some(443);
    let h = Harness::start_with(cfg).await;
    h.api
        .create(&service(NS, "fooservice", "10.0.0.11", &[("", 8765)]))
        .expect("svc");
    let mut p = pod("no-links", vec![container("app")]);
    p.spec.enable_service_links = Some(false);
    let mut app = container("app");
    // Explicit env always wins over service env.
    app.env = vec![v1::EnvVar {
        name: "KUBERNETES_SERVICE_PORT".to_owned(),
        value: "6443".to_owned(),
        ..v1::EnvVar::default()
    }];
    p.spec.containers = Some(vec![app]);
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until("app created", Duration::from_secs(30), || {
        h.rt.container_config(&container_id(&uid, "app", 0))
            .is_some()
    })
    .await;
    let env = env_of(&h, &uid);
    assert!(!env.iter().any(|(k, _)| k.starts_with("FOOSERVICE_")));
    assert_eq!(get(&env, "KUBERNETES_SERVICE_HOST"), Some("10.96.0.1"));
    assert_eq!(get(&env, "KUBERNETES_SERVICE_PORT"), Some("6443"));
    h.kubelet.shutdown().await;
}

fn sysctl_pod(name: &str, sysctls: &[(&str, &str)]) -> v1::Pod {
    let mut p = pod(name, vec![container("app")]);
    p.spec.security_context = Some(Box::new(v1::PodSecurityContext {
        sysctls: sysctls
            .iter()
            .map(|(n, v)| v1::Sysctl {
                name: (*n).to_owned(),
                value: (*v).to_owned(),
            })
            .collect(),
        ..v1::PodSecurityContext::default()
    }));
    p
}

#[tokio::test(start_paused = true)]
async fn safe_sysctls_reach_the_sandbox_request() {
    let h = Harness::start().await;
    let created = h.create_pod(&sysctl_pod("sysctl-ok", &[("kernel.shm_rmid_forced", "1")]));
    let uid = created.metadata.uid.clone();
    wait_until("sandbox", Duration::from_secs(30), || {
        h.rt.sandbox_request(&uid).is_some()
    })
    .await;
    assert_eq!(
        h.rt.sandbox_request(&uid).expect("sandbox").sysctls,
        vec![("kernel.shm_rmid_forced".to_owned(), "1".to_owned())]
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn unsafe_sysctls_are_rejected_with_sysctl_forbidden() {
    let h = Harness::start().await;
    let created = h.create_pod(&sysctl_pod(
        "sysctl-unsafe",
        &[
            ("kernel.shm_rmid_forced", "1"),
            ("kernel.core_pattern", "|/evil"),
        ],
    ));
    let uid = created.metadata.uid.clone();
    wait_until("Failed", Duration::from_secs(30), || {
        h.pod("sysctl-unsafe")
            .is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let p = h.pod("sysctl-unsafe").expect("pod");
    assert_eq!(p.status.reason, "SysctlForbidden");
    assert_eq!(
        p.status.message,
        "Pod was rejected: forbidden sysctl: \"kernel.core_pattern\" not allowlisted"
    );
    assert!(
        h.rt.sandbox_request(&uid).is_none(),
        "no sandbox for a rejected pod"
    );
    assert!(h.has_event("SysctlForbidden", "kernel.core_pattern"));

    // A network sysctl is refused for a hostNetwork pod.
    let mut hn = sysctl_pod("sysctl-hostnet", &[("net.ipv4.tcp_syncookies", "1")]);
    hn.spec.host_network = true;
    h.create_pod(&hn);
    wait_until("Failed", Duration::from_secs(30), || {
        h.pod("sysctl-hostnet")
            .is_some_and(|p| p.status.phase == "Failed" && p.status.reason == "SysctlForbidden")
    })
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn allowed_unsafe_sysctls_are_admitted() {
    let mut cfg = config();
    cfg.allowed_unsafe_sysctls = vec!["kernel.msg*".to_owned()];
    let h = Harness::start_with(cfg).await;
    let created = h.create_pod(&sysctl_pod("sysctl-allowed", &[("kernel.msgmax", "10000")]));
    let uid = created.metadata.uid.clone();
    wait_until("sandbox", Duration::from_secs(30), || {
        h.rt.sandbox_request(&uid).is_some()
    })
    .await;
    assert_eq!(
        h.rt.sandbox_request(&uid).expect("sandbox").sysctls,
        vec![("kernel.msgmax".to_owned(), "10000".to_owned())]
    );
    h.kubelet.shutdown().await;
}

/// Astra R1 #7: a failed one-shot `FallbackToLogsOnError` pod whose log is
/// still draining after the container exited never publishes its terminal
/// phase with a partial message: it waits (bounded) for the drain.
#[tokio::test(start_paused = true)]
async fn terminal_phase_waits_for_the_container_log_to_drain() {
    let mut cfg = config();
    let logs = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-termlog-{}-drain",
        std::process::id()
    ));
    std::fs::remove_dir_all(&logs).ok();
    cfg.log_root = logs.clone();
    let h = Harness::start_with(cfg).await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(5), 1),
    );
    let created = h.create_pod(&never_pod(
        "term-drain",
        term_container("app", "/dev/termination-log", FALLBACK),
    ));
    let uid = created.metadata.uid.clone();
    let id = container_id(&uid, "app", 0);
    h.rt.hold_log_drain(&id);
    // The runtime writes `0.log` at create: seed it only after the
    // container exists, or the start path would count it (upstream
    // `calcRestartCountByLogDir`) and start attempt 1.
    wait_until("app created", Duration::from_secs(30), || {
        h.rt.container_config(&id).is_some()
    })
    .await;
    let dir = logs.join(format!("{NS}_term-drain_{uid}")).join("app");
    std::fs::create_dir_all(&dir).unwrap();
    // Only part of the output has reached the log when the container exits.
    std::fs::write(
        dir.join("0.log"),
        b"2026-12-07T00:00:00.000000000Z stdout P DO\n".as_slice(),
    )
    .unwrap();
    // Well past the exit, still within the bounded drain wait.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let p = h.pod("term-drain").expect("pod");
    assert_ne!(p.status.phase, "Failed", "terminal phase published early");
    // The runtime finishes draining: the full output is the message.
    std::fs::write(
        dir.join("0.log"),
        b"2026-12-07T00:00:00.000000000Z stdout P DONE\n".as_slice(),
    )
    .unwrap();
    h.rt.finish_log_drain(&id);
    assert_eq!(
        terminated_message(&h, "term-drain", "app", "Failed").await,
        "DONE"
    );
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&logs).ok();
}

/// A pod whose container `app` mounts `subPath` / `subPathExpr` of the
/// `hostPath` directory `host` at `terminationMessagePath` (`File` policy).
fn term_volume_pod(name: &str, host: &std::path::Path, vm: v1::VolumeMount) -> v1::Pod {
    let mut c = term_container("app", "/dev/termination-log", "File");
    c.volume_mounts = vec![v1::VolumeMount {
        name: "tv".to_owned(),
        mount_path: "/dev/termination-log".to_owned(),
        ..vm
    }];
    let mut p = never_pod(name, c);
    p.spec.volumes = vec![v1::Volume {
        name: "tv".to_owned(),
        volume_source: v1::VolumeSource {
            host_path: Some(Box::new(v1::HostPathVolumeSource {
                path: host.to_string_lossy().into_owned(),
                type_: Some("Directory".to_owned()),
            })),
            ..v1::VolumeSource::default()
        },
    }];
    p
}

/// A fresh host directory holding `msg` = `from-volume`.
fn term_volume_host(tag: &str) -> std::path::PathBuf {
    let host = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-termvol-{tag}-{}",
        std::process::id()
    ));
    std::fs::remove_dir_all(&host).ok();
    std::fs::create_dir_all(&host).expect("create_dir_all");
    std::fs::write(host.join("msg"), b"from-volume").expect("write msg");
    host
}

async fn wait_created(h: &Harness, uid: &str) {
    wait_until("app created", Duration::from_secs(30), || {
        h.rt.container_config(&container_id(uid, "app", 0))
            .is_some()
    })
    .await;
}

/// Astra R1 #6: a volume mounted at `terminationMessagePath` shadows the
/// kubelet's own file (no second bind); the message is read from that
/// volume — where the container actually wrote — like upstream.
#[tokio::test(start_paused = true)]
async fn termination_message_from_volume_mounted_at_the_path() {
    let host = term_volume_host("plain");
    let h = Harness::start().await;
    h.vols.with_termination_log_mounts();
    h.vols.with_pinned_host_paths();
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(5), 0),
    );
    let created = h.create_pod(&term_volume_pod(
        "term-vol",
        &host,
        v1::VolumeMount {
            sub_path: "msg".to_owned(),
            ..v1::VolumeMount::default()
        },
    ));
    let uid = created.metadata.uid.clone();
    assert_eq!(
        terminated_message(&h, "term-vol", "app", "Succeeded").await,
        "from-volume"
    );
    let cfg =
        h.rt.container_config(&container_id(&uid, "app", 0))
            .expect("config");
    let at_path: Vec<_> = cfg
        .mounts
        .iter()
        .filter(|m| m.container_path == "/dev/termination-log")
        .collect();
    assert_eq!(at_path.len(), 1, "exactly one bind at the path");
    // Handed to the runtime pinned to the resolved file itself (its
    // identity is what the runtime verifies at bind time).
    assert!(at_path.iter().all(|m| m.sub_path.is_empty()
        && m.host_path == host.join("msg")
        && m.is_host_path
        && m.pinned_id().is_some()));
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&host).ok();
}

/// Astra R1 P1-2: a transient `list_containers` failure inside
/// `write_terminating_status` during teardown must NOT drop cached volume
/// handles or tear down the pod's volumes before the volume-backed
/// termination message is read; once published on retry, cached handles drop
/// before `vols.teardown`.
#[tokio::test(start_paused = true)]
async fn termination_message_from_volume_survives_list_containers_failure_during_teardown() {
    let host = term_volume_host("teardown-retry");
    let h = Harness::start().await;
    h.vols.with_termination_log_mounts();
    h.vols.with_pinned_host_paths();
    let mut p = term_volume_pod(
        "term-vol-retry",
        &host,
        v1::VolumeMount {
            sub_path: "msg".to_owned(),
            ..v1::VolumeMount::default()
        },
    );
    // Keep the API Pod around after deletion so we can inspect the published
    // terminating status once retry succeeds.
    p.metadata.finalizers.push("example.com/hold".to_owned());
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("pod Running", Duration::from_secs(30), || {
        h.pod("term-vol-retry")
            .is_some_and(|pod| pod.status.phase == "Running")
    })
    .await;

    // Arm `list_containers` failures once `stop_sandbox` runs for this pod so
    // `kill_pod` succeeds, `stop_sandbox` completes, and the ensuing
    // `write_terminating_status` listing fails (`messages_final == false`).
    // Without the `if !messages_final` guard, teardown would drop volume
    // handles and run `vols.teardown(&uid)` on this pass.
    h.rt.fail_list_containers_after_stop_sandbox(&uid, u32::MAX);
    h.api
        .delete::<v1::Pod>(NS, "term-vol-retry", Some(0))
        .expect("delete");
    wait_until(
        "write_terminating_status failed on list_containers",
        Duration::from_secs(30),
        || h.rt.list_containers_failures() >= 1,
    )
    .await;
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert!(
        !h.vols.teardowns().contains(&uid),
        "volumes must NOT be torn down while terminating status is not final"
    );

    // Allow `list_containers` to succeed again: retry reads the volume-backed
    // termination message, publishes it, drops all handles, and tears down.
    h.rt.fail_list_containers(0);
    wait_until(
        "volumes torn down after terminal status",
        Duration::from_secs(60),
        || h.vols.teardowns().contains(&uid),
    )
    .await;
    let pod_after = h.pod("term-vol-retry").expect("pod kept by finalizer");
    let msg = status_of(&pod_after, "app")
        .and_then(|s| s.state.terminated.clone())
        .expect("terminated")
        .message;
    assert_eq!(
        msg, "from-volume",
        "volume-backed termination message must survive teardown retry"
    );
    assert_eq!(
        h.vols.live_handles_at_teardown(&uid),
        Some(0),
        "cached handles must be dropped before vols.teardown"
    );
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&host).ok();
}

/// Creates a pod mounting `msg` of a fresh host directory at
/// `terminationMessagePath`, swaps the file (same name, new inode) after the
/// container was created — optionally restarting the kubelet — and returns
/// the published message.
async fn swapped_termination_file_message(name: &str, restart: bool) -> String {
    let host = term_volume_host(name);
    let mut h = Harness::start().await;
    h.vols.with_termination_log_mounts();
    h.vols.with_pinned_host_paths();
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(30), 0),
    );
    let created = h.create_pod(&term_volume_pod(
        name,
        &host,
        v1::VolumeMount {
            sub_path: "msg".to_owned(),
            ..v1::VolumeMount::default()
        },
    ));
    let uid = created.metadata.uid.clone();
    wait_created(&h, &uid).await;
    // The runtime was handed the recorded inode itself.
    let cfg =
        h.rt.container_config(&container_id(&uid, "app", 0))
            .expect("config");
    let ident = |f: &std::fs::File| {
        use std::os::unix::fs::MetadataExt as _;
        let md = f.metadata().expect("metadata");
        (md.dev(), md.ino())
    };
    // The original stays open, so its inode number cannot be reused.
    let orig = std::fs::File::open(host.join("msg")).expect("open msg");
    assert!(
        cfg.mounts
            .iter()
            .any(|m| m.container_path == "/dev/termination-log"
                && m.pinned_id() == Some(ident(&orig)))
    );
    std::fs::remove_file(host.join("msg")).expect("remove msg");
    std::fs::write(host.join("msg"), b"planted").expect("write planted");
    if restart {
        h.restart_kubelet().await;
    }
    let msg = terminated_message(&h, name, "app", "Succeeded").await;
    drop(orig);
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&host).ok();
    msg
}

/// Astra R2/R3 (R1 #6): the inode bind-mounted at `terminationMessagePath`
/// is pinned and recorded when the container is created; a file swapped in
/// at the same name afterwards is never read as the message — the pinned
/// (mounted) inode is read instead.
#[tokio::test(start_paused = true)]
async fn termination_message_volume_file_swapped_after_creation_is_not_read() {
    assert_eq!(
        swapped_termination_file_message("term-swap", false).await,
        "from-volume"
    );
}

/// Astra R2/R3 (R1 #6): after a kubelet restart the source is restored from
/// its durable record, whose recorded identity refuses the swapped file.
#[tokio::test(start_paused = true)]
async fn termination_message_volume_file_swapped_before_a_restart_is_refused() {
    let msg = swapped_termination_file_message("term-swap-rs", true).await;
    assert!(
        !msg.contains("planted") && msg.contains("replaced"),
        "{msg}"
    );
}

/// Astra R2 (R1 #6): a `subPathExpr` mount at `terminationMessagePath` is
/// recorded resolved, so a kubelet restart between creation and exit still
/// reads the message from where the container wrote.
#[tokio::test(start_paused = true)]
async fn termination_message_volume_with_sub_path_expr_survives_a_kubelet_restart() {
    let host = term_volume_host("expr");
    let mut h = Harness::start().await;
    h.vols.with_termination_log_mounts();
    h.vols.with_pinned_host_paths();
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(30), 0),
    );
    let mut p = term_volume_pod(
        "term-expr",
        &host,
        v1::VolumeMount {
            sub_path_expr: "$(SUB)".to_owned(),
            ..v1::VolumeMount::default()
        },
    );
    if let Some(c) = p.spec.containers.as_mut().and_then(|cs| cs.first_mut()) {
        c.env = vec![v1::EnvVar {
            name: "SUB".to_owned(),
            value: "msg".to_owned(),
            ..v1::EnvVar::default()
        }];
    }
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_created(&h, &uid).await;
    let cfg =
        h.rt.container_config(&container_id(&uid, "app", 0))
            .expect("config");
    assert!(
        cfg.mounts
            .iter()
            .any(|m| m.container_path == "/dev/termination-log" && m.host_path == host.join("msg"))
    );
    h.restart_kubelet().await;
    assert_eq!(
        terminated_message(&h, "term-expr", "app", "Succeeded").await,
        "from-volume"
    );
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&host).ok();
}

/// Astra R2 (R1 #7): cleanup of a deadline-exceeded pod honors the same
/// bounded log-drain wait as a terminal phase: its final status is never
/// published with a partial `FallbackToLogsOnError` message.
#[tokio::test(start_paused = true)]
async fn deadline_cleanup_waits_for_the_container_log_to_drain() {
    let mut cfg = config();
    let logs = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-termlog-{}-deadline",
        std::process::id()
    ));
    std::fs::remove_dir_all(&logs).ok();
    cfg.log_root = logs.clone();
    let h = Harness::start_with(cfg).await;
    let mut p = never_pod(
        "term-dl",
        term_container("app", "/dev/termination-log", FALLBACK),
    );
    p.spec.active_deadline_seconds = Some(20);
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    let id = container_id(&uid, "app", 0);
    h.rt.hold_log_drain(&id);
    // The runtime writes `0.log` at create: seed it only after the
    // container exists, or the start path would count it (upstream
    // `calcRestartCountByLogDir`) and start attempt 1.
    wait_created(&h, &uid).await;
    let dir = logs.join(format!("{NS}_term-dl_{uid}")).join("app");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("0.log"),
        b"2026-12-07T00:00:00.000000000Z stdout P DO\n".as_slice(),
    )
    .unwrap();
    // Past the deadline and the kill, within the bounded drain wait.
    tokio::time::sleep(Duration::from_secs(26)).await;
    let partial = h.api.history::<v1::Pod>(NS, "term-dl").iter().any(|p| {
        p.status.phase == "Failed"
            && status_of(p, "app")
                .and_then(|s| s.state.terminated.clone())
                .is_some_and(|t| t.message == "DO")
    });
    assert!(!partial, "terminal status published with a partial message");
    std::fs::write(
        dir.join("0.log"),
        b"2026-12-07T00:00:00.000000000Z stdout P DONE\n".as_slice(),
    )
    .unwrap();
    h.rt.finish_log_drain(&id);
    assert_eq!(
        terminated_message(&h, "term-dl", "app", "Failed").await,
        "DONE"
    );
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&logs).ok();
}

/// Astra R3 (R1 #7): a pod already gone from the API (no status left to
/// publish) still has its container logs kept until the runtime drained
/// them (bounded), never deleted mid-drain.
#[tokio::test(start_paused = true)]
async fn removed_pod_cleanup_waits_for_the_container_log_to_drain() {
    let mut cfg = config();
    let logs = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-termlog-{}-removed",
        std::process::id()
    ));
    std::fs::remove_dir_all(&logs).ok();
    cfg.log_root = logs.clone();
    let h = Harness::start_with(cfg).await;
    let created = h.create_pod(&pod("term-gone", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    let id = container_id(&uid, "app", 0);
    h.rt.hold_log_drain(&id);
    // The runtime writes `0.log` at create: seed it only after the
    // container exists, or the start path would count it (upstream
    // `calcRestartCountByLogDir`) and start attempt 1.
    wait_created(&h, &uid).await;
    let pod_logs = logs.join(format!("{NS}_term-gone_{uid}"));
    std::fs::create_dir_all(pod_logs.join("app")).unwrap();
    std::fs::write(
        pod_logs.join("app").join("0.log"),
        b"2026-12-07T00:00:00.000000000Z stdout P partial\n".as_slice(),
    )
    .unwrap();
    h.api
        .delete::<v1::Pod>(NS, "term-gone", Some(0))
        .expect("delete");
    wait_until("app stopped", Duration::from_secs(30), || {
        let cs = h.containers_named(&uid, "app");
        !cs.is_empty()
            && cs.iter().all(|c| {
                c.state == rk_kubelet::runtime::ContainerRunState::Exited
                    && c.logs_drained == Some(false)
            })
    })
    .await;
    // Within the bounded drain wait: logs and container records stay.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(h.pod("term-gone").is_none(), "API pod removed");
    assert!(pod_logs.exists(), "logs removed while still draining");
    assert!(h.ops_matching(&format!("remove_sandbox {uid}")).is_empty());
    h.rt.finish_log_drain(&id);
    wait_until("logs removed", Duration::from_secs(30), || {
        !pod_logs.exists()
    })
    .await;
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&logs).ok();
}

/// Astra R1 #9: the `default/kubernetes` Service is resolved from the API —
/// without a statically configured master endpoint, with
/// `enableServiceLinks: false` — and an IPv6 cluster IP is bracketed.
#[tokio::test(start_paused = true)]
async fn master_service_env_is_resolved_from_the_api() {
    let h = Harness::start_with(config()).await;
    h.api
        .create(&service(
            "default",
            "kubernetes",
            "fd00:10:96::1",
            &[("https", 443)],
        ))
        .expect("svc");
    let mut p = pod("master-env", vec![container("app")]);
    p.spec.enable_service_links = Some(false);
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until("app created", Duration::from_secs(30), || {
        h.rt.container_config(&container_id(&uid, "app", 0))
            .is_some()
    })
    .await;
    let env = env_of(&h, &uid);
    for (k, v) in [
        ("KUBERNETES_SERVICE_HOST", "fd00:10:96::1"),
        ("KUBERNETES_SERVICE_PORT", "443"),
        ("KUBERNETES_SERVICE_PORT_HTTPS", "443"),
        ("KUBERNETES_PORT", "tcp://[fd00:10:96::1]:443"),
        ("KUBERNETES_PORT_443_TCP", "tcp://[fd00:10:96::1]:443"),
        ("KUBERNETES_PORT_443_TCP_ADDR", "fd00:10:96::1"),
    ] {
        assert_eq!(get(&env, k), Some(v), "{k}");
    }
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn service_env_reads_from_service_informer_without_per_container_api_lists() {
    let h = Harness::start_with(config()).await;
    h.api
        .create(&service(
            "default",
            "kubernetes",
            "10.96.0.1",
            &[("https", 443)],
        ))
        .expect("master svc");
    h.api
        .create(&service(NS, "backend", "10.96.1.10", &[("http", 80)]))
        .expect("backend svc");

    // Wait for the kubelet's Service informer to sync and observe both Services.
    let svc_inf = h.kubelet.service_informer().expect("service informer");
    wait_until("service informer synced", Duration::from_secs(5), || {
        svc_inf.has_synced()
            && svc_inf.lister().get("default", "kubernetes").is_some()
            && svc_inf.lister().get(NS, "backend").is_some()
    })
    .await;

    let gets_before = h.api.count(rk_kubelet::fake::FakeVerb::Get, "services");
    let lists_before = h.api.count(rk_kubelet::fake::FakeVerb::List, "services");

    // Start two multi-container pods; neither should trigger direct Service GET or LIST.
    for name in ["p-one", "p-two"] {
        let created = h.create_pod(&pod(name, vec![container("c1"), container("c2")]));
        let uid = created.metadata.uid.clone();
        wait_until("containers created", Duration::from_secs(30), || {
            h.rt.container_config(&container_id(&uid, "c1", 0))
                .is_some()
                && h.rt
                    .container_config(&container_id(&uid, "c2", 0))
                    .is_some()
        })
        .await;
        let cfg =
            h.rt.container_config(&container_id(&uid, "c1", 0))
                .expect("c1 cfg");
        assert_eq!(get(&cfg.env, "KUBERNETES_SERVICE_HOST"), Some("10.96.0.1"));
        assert_eq!(get(&cfg.env, "BACKEND_SERVICE_HOST"), Some("10.96.1.10"));
    }

    assert_eq!(
        h.api.count(rk_kubelet::fake::FakeVerb::Get, "services"),
        gets_before,
        "service_env must not issue uncached GET default/kubernetes when informer is synced"
    );
    assert_eq!(
        h.api.count(rk_kubelet::fake::FakeVerb::List, "services"),
        lists_before,
        "service_env must not issue uncached LIST /services per container when informer is synced"
    );
    h.kubelet.shutdown().await;
}

/// F-286: on a host without `AppArmor`, the kubelet rejects a pod that
/// requires a profile (field or annotation, `RuntimeDefault` included) at
/// admission with upstream's reason and message, and starts nothing; a pod
/// with no profile or only `Unconfined` is admitted as usual.
#[tokio::test(start_paused = true)]
async fn apparmor_profiles_are_rejected_on_a_host_without_apparmor() {
    let mut cfg = config();
    cfg.apparmor_enabled = Some(false);
    let h = Harness::start_with(cfg).await;
    let annotated = |name: &str, value: &str| {
        let mut p = pod(name, vec![container("app")]);
        p.metadata.annotations = Some(std::collections::BTreeMap::from([(
            "container.apparmor.security.beta.kubernetes.io/app".to_owned(),
            value.to_owned(),
        )]));
        p
    };
    let mut field = pod("aa-field", vec![container("app")]);
    field.spec.security_context = Some(Box::new(v1::PodSecurityContext {
        app_armor_profile: Some(Box::new(v1::AppArmorProfile {
            type_: "Localhost".to_owned(),
            localhost_profile: Some("deny-write".to_owned()),
        })),
        ..v1::PodSecurityContext::default()
    }));
    let rejected = [
        h.create_pod(&annotated("aa-ann", "runtime/default")),
        h.create_pod(&field),
    ];
    let admitted = [
        h.create_pod(&pod("aa-none", vec![container("app")])),
        h.create_pod(&annotated("aa-unconfined", "unconfined")),
    ];
    for p in &rejected {
        let name = p.metadata.name.clone();
        wait_until("Failed", Duration::from_secs(30), || {
            h.pod(&name).is_some_and(|p| p.status.phase == "Failed")
        })
        .await;
        let got = h.pod(&name).expect("pod");
        assert_eq!(got.status.reason, "AppArmor");
        assert_eq!(
            got.status.message,
            "Pod was rejected: Cannot enforce AppArmor: AppArmor is not enabled on the host"
        );
        assert!(
            h.rt.sandbox_request(&p.metadata.uid).is_none(),
            "no sandbox for a rejected pod"
        );
    }
    assert!(h.has_event("AppArmor", "AppArmor is not enabled on the host"));
    for p in &admitted {
        let uid = p.metadata.uid.clone();
        wait_until("sandbox", Duration::from_secs(30), || {
            h.rt.sandbox_request(&uid).is_some()
        })
        .await;
    }
    h.kubelet.shutdown().await;
}

/// Upstream `declaredFeaturesAdmitHandler`: a pod that needs a feature this
/// node does not declare fails at admission and starts nothing; its share of
/// the node is given back.
#[tokio::test(start_paused = true)]
async fn a_pod_needing_an_undeclared_node_feature_is_rejected() {
    let h = Harness::start().await;
    let mut p = pod("isolated", vec![container("app")]);
    p.spec.pod_network = Some("Isolated".to_owned());
    let created = h.create_pod(&p);
    wait_until("Failed", Duration::from_secs(30), || {
        h.pod("isolated")
            .is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let got = h.pod("isolated").expect("pod");
    assert_eq!(got.status.reason, "PodFeatureUnsupported");
    assert_eq!(
        got.status.message,
        "Pod was rejected: Pod requires node features that are not available: NetworkIsolatedPods"
    );
    assert!(
        h.rt.sandbox_request(&created.metadata.uid).is_none(),
        "no sandbox for a rejected pod"
    );
    h.kubelet.shutdown().await;
}
