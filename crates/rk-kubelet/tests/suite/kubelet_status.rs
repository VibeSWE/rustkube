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
    p.spec.restart_policy = "Never".to_owned();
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
    s.metadata.namespace = ns.to_owned();
    s.metadata.name = name.to_owned();
    s.spec.cluster_ip = ip.to_owned();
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
