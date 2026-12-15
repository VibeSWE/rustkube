//! F-303 (rc12 Astra RC12-02): a container adopted across an upgrade that
//! requests a `Localhost` `AppArmor` profile keeps running only when its
//! init process is verified to run under that profile. An adopted older
//! runtime that cannot apply `Localhost` profiles gets the container
//! stopped (event + `RuntimeAppArmorUnavailable` node condition) and every
//! `Localhost` exec refused; containers with any other profile are never
//! checked or stopped.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::apparmor::exec_check;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::prior_checkpoint::PRIOR_FILE;
use rk_kubelet::runtime::{
    APPARMOR_CONDITION, AppArmorProfile, ContainerInfo, LocalhostAppArmorSupport,
};

use crate::harness::{Harness, NODE, config, container, pod, wait_until};

const PROFILE: &str = "rk-test";

fn localhost() -> AppArmorProfile {
    AppArmorProfile::Localhost(PROFILE.to_owned())
}

pub(super) fn localhost_ctx() -> Option<Box<v1::SecurityContext>> {
    Some(Box::new(v1::SecurityContext {
        app_armor_profile: Some(Box::new(v1::AppArmorProfile {
            type_: "Localhost".to_owned(),
            localhost_profile: Some(PROFILE.to_owned()),
        })),
        ..v1::SecurityContext::default()
    }))
}

/// A pod whose `app` container requests `localhost/rk-test` next to a
/// `plain` container without a profile.
fn mixed_pod(name: &str) -> v1::Pod {
    let mut app = container("app");
    app.security_context = localhost_ctx();
    pod(name, vec![app, container("plain")])
}

/// A pod with `RuntimeDefault` (never checked, F-289).
fn runtime_default_pod(name: &str) -> v1::Pod {
    let mut c = container("rd");
    c.security_context = Some(Box::new(v1::SecurityContext {
        app_armor_profile: Some(Box::new(v1::AppArmorProfile {
            type_: "RuntimeDefault".to_owned(),
            localhost_profile: None,
        })),
        ..v1::SecurityContext::default()
    }));
    pod(name, vec![c])
}

fn running(h: &Harness, uid: &str, name: &str) -> Option<ContainerInfo> {
    h.containers_named(uid, name)
        .into_iter()
        .rev()
        .find(ContainerInfo::is_running)
}

/// `(status, reason)` of the node's only `RuntimeAppArmorUnavailable`
/// entry; panics on a duplicate (the condition is upserted, never appended).
fn node_condition(h: &Harness) -> Option<(String, String)> {
    let n = h.api.get::<v1::Node>("", NODE)?;
    let mut it = n
        .status
        .conditions
        .iter()
        .filter(|c| c.type_ == APPARMOR_CONDITION);
    let first = it.next().map(|c| (c.status.clone(), c.reason.clone()));
    assert_eq!(
        it.count(),
        0,
        "one {APPARMOR_CONDITION} entry: {:?}",
        n.status.conditions
    );
    first
}

/// Starts an `AppArmor` host whose runtime applies `Localhost` profiles,
/// runs `mixed_pod("web")` and `runtime_default_pod("rd")`, and returns
/// `(web uid, rd uid)` once both run.
async fn running_pods(h: &Harness) -> (String, String) {
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Applies));
    let web = h.create_pod(&mixed_pod("web")).metadata.uid;
    let rd = h.create_pod(&runtime_default_pod("rd")).metadata.uid;
    wait_until("pods running", Duration::from_secs(30), || {
        ["web", "rd"]
            .iter()
            .all(|n| h.pod(n).is_some_and(|p| p.status.phase == "Running"))
    })
    .await;
    (web, rd)
}

async fn apparmor_harness() -> Harness {
    let mut cfg = config();
    cfg.apparmor_enabled = Some(true);
    Harness::start_with(cfg).await
}

/// F340-R3-12: the history write that must precede the stop of an
/// unconfined adopted container fails. Nothing is stopped then, and the
/// decision is kept: once writes succeed again the selected stop and its
/// replacement proceed (the original container never keeps running).
#[tokio::test(start_paused = true)]
async fn f340_r3_12_a_failed_history_write_keeps_the_mandatory_stop() {
    let store = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.apparmor_enabled = Some(true);
    cfg.checkpoints = Some(Arc::clone(&store));
    let mut h = Harness::start_with(cfg).await;
    let (web, _rd) = running_pods(&h).await;
    let app = running(&h, &web, "app").expect("app");
    h.kubelet.shutdown().await;
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Missing));
    h.rt.set_apparmor_label(&app.id, Some("unconfined"));
    // Allow the first synchronized acknowledgement of the loaded file
    // (shared by both pods). Fail the replacement write before the stop.
    store.fail_writes_of(PRIOR_FILE, 1);
    h.restart_kubelet().await;
    wait_until("stop decided", Duration::from_secs(60), || {
        h.has_event("AppArmorNotEnforced", "app")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        running(&h, &web, "app").map(|c| c.id),
        Some(app.id.clone()),
        "stopped without a durable replacement"
    );
    let saved = crate::f340_r8::read_entry(&store, &web, "app");
    assert_eq!(saved.current.id, app.id);
    assert!(!saved.replace && !saved.forced);
    store.fail_writes_of(PRIOR_FILE, u32::MAX);
    wait_until(
        "the selected stop proceeds",
        Duration::from_secs(120),
        || {
            h.has_event("Killing", "AppArmor")
                && running(&h, &web, "app").map(|c| c.id) != Some(app.id.clone())
        },
    )
    .await;
    h.kubelet.shutdown().await;
}

/// Row "rc11 runtime + new server": the adopted runtime cannot apply
/// `Localhost` profiles and the container runs unconfined. It is stopped
/// (`AppArmorNotEnforced` + `Killing`), its replacement fails with a
/// `CreateContainerError` naming `AppArmor`, the node condition is `True`,
/// a `Localhost` exec is refused while a non-`Localhost` exec still works,
/// and the `plain` / `RuntimeDefault` containers keep running untouched.
/// Once the runtime is restarted onto one that applies profiles, the
/// condition clears by itself and a confined replacement runs.
#[tokio::test(start_paused = true)]
async fn skewed_runtime_stops_unconfined_localhost_container_and_clears_after_restart() {
    let mut h = apparmor_harness().await;
    let (web, rd) = running_pods(&h).await;
    let app = running(&h, &web, "app").expect("app");
    let plain = running(&h, &web, "plain").expect("plain");
    let rd_c = running(&h, &rd, "rd").expect("rd");

    // Upgrade over an older runtime: it predates `Localhost` support, so
    // the container it started is unconfined.
    h.kubelet.shutdown().await;
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Missing));
    h.rt.set_apparmor_label(&app.id, Some("unconfined"));
    h.restart_kubelet().await;

    wait_until(
        "unconfined container stopped",
        Duration::from_secs(60),
        || {
            h.has_event("AppArmorNotEnforced", "app")
                && h.has_event("Killing", "AppArmor")
                && h.has_event(
                    "Failed",
                    "AppArmor profile localhost/rk-test cannot be applied",
                )
                && running(&h, &web, "app").is_none()
        },
    )
    .await;
    wait_until("node condition True", Duration::from_secs(60), || {
        node_condition(&h) == Some(("True".to_owned(), "AdoptedRuntimeLacksAppArmor".to_owned()))
    })
    .await;
    assert_eq!(
        running(&h, &web, "plain").map(|c| c.id),
        Some(plain.id.clone()),
        "the unprofiled container of the same pod is untouched"
    );
    assert_eq!(
        running(&h, &rd, "rd").map(|c| c.id),
        Some(rd_c.id.clone()),
        "a RuntimeDefault container is untouched"
    );
    let refused = exec_check(&*h.rt, &app.id, &localhost())
        .await
        .expect_err("Localhost exec refused");
    assert!(refused.contains("AppArmor"), "{refused}");
    assert!(refused.contains("--stop-runtime-on-exit"), "{refused}");
    exec_check(&*h.rt, &plain.id, &AppArmorProfile::Unset)
        .await
        .expect("exec into an unprofiled container works");
    exec_check(&*h.rt, &rd_c.id, &AppArmorProfile::RuntimeDefault)
        .await
        .expect("exec into a RuntimeDefault container works");

    // The runtime is restarted onto the new release.
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Applies));
    wait_until("confined replacement", Duration::from_secs(900), || {
        running(&h, &web, "app").is_some_and(|c| c.id != app.id)
            && node_condition(&h) == Some(("False".to_owned(), "RuntimeAppliesAppArmor".to_owned()))
    })
    .await;
    // Several node status syncs later: still exactly one entry, still False.
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        node_condition(&h),
        Some(("False".to_owned(), "RuntimeAppliesAppArmor".to_owned()))
    );
    let new_app = running(&h, &web, "app").expect("replacement");
    assert_eq!(
        h.rt.container_config(&new_app.id)
            .map(|c| c.security.apparmor_profile),
        Some(localhost())
    );
    exec_check(&*h.rt, &new_app.id, &localhost())
        .await
        .expect("exec into the confined replacement works");
    h.kubelet.shutdown().await;
}

/// Row "rc12 runtime + new server": the runtime applies `Localhost` and
/// the container's label matches. It keeps running (same ID, no event),
/// exec works, and the node condition is `False`.
#[tokio::test(start_paused = true)]
async fn capable_runtime_keeps_verified_localhost_container() {
    let mut h = apparmor_harness().await;
    let (web, _) = running_pods(&h).await;
    let app = running(&h, &web, "app").expect("app");
    h.restart_kubelet().await;
    wait_until("node condition False", Duration::from_secs(60), || {
        node_condition(&h) == Some(("False".to_owned(), "RuntimeAppliesAppArmor".to_owned()))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(running(&h, &web, "app").map(|c| c.id), Some(app.id.clone()));
    assert!(!h.has_event("AppArmorNotEnforced", ""));
    exec_check(&*h.rt, &app.id, &localhost())
        .await
        .expect("verified exec");
    h.kubelet.shutdown().await;
}

/// The capability probe has no definitive answer (it errored or the
/// runtime restarted mid-probe): adopt decides by the label alone (a
/// verified container keeps running, an unconfined one is stopped), every
/// `Localhost` exec is refused, non-`Localhost` exec still works, and the
/// node condition is never set `True`.
#[tokio::test(start_paused = true)]
async fn unknown_capability_decides_by_label_and_refuses_localhost_exec() {
    let mut h = apparmor_harness().await;
    let (web, _) = running_pods(&h).await;
    let second = h.create_pod(&mixed_pod("web2")).metadata.uid;
    wait_until("web2 running", Duration::from_secs(30), || {
        h.pod("web2").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let app = running(&h, &web, "app").expect("app");
    let plain = running(&h, &web, "plain").expect("plain");
    let bad = running(&h, &second, "app").expect("web2 app");

    h.kubelet.shutdown().await;
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Unknown(
        "probe timed out".to_owned(),
    )));
    h.rt.set_apparmor_label(&bad.id, Some("unconfined"));
    h.restart_kubelet().await;

    wait_until(
        "unverified container stopped",
        Duration::from_secs(60),
        || {
            h.has_event("AppArmorNotEnforced", "app")
                && running(&h, &second, "app").is_none_or(|c| c.id != bad.id)
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        running(&h, &web, "app").map(|c| c.id),
        Some(app.id.clone()),
        "a verified container keeps running while the capability is unknown"
    );
    let refused = exec_check(&*h.rt, &app.id, &localhost())
        .await
        .expect_err("Localhost exec refused while unknown");
    assert!(refused.contains("AppArmor"), "{refused}");
    exec_check(&*h.rt, &plain.id, &AppArmorProfile::Unset)
        .await
        .expect("non-Localhost exec works");
    assert_ne!(
        node_condition(&h).map(|c| c.0),
        Some("True".to_owned()),
        "no definitive answer never reports the runtime as lacking AppArmor"
    );
    h.kubelet.shutdown().await;
}

/// Transient label read failures are retried: two failures then a
/// verified label keeps the container; failures past the retry budget
/// stop it (unverifiable = fail closed).
#[tokio::test(start_paused = true)]
async fn label_read_failures_are_retried_then_fail_closed() {
    let mut h = apparmor_harness().await;
    let (web, _) = running_pods(&h).await;
    let app = running(&h, &web, "app").expect("app");

    h.kubelet.shutdown().await;
    h.rt.fail_apparmor_label_reads(2);
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(running(&h, &web, "app").map(|c| c.id), Some(app.id.clone()));
    assert!(!h.has_event("AppArmorNotEnforced", ""));

    h.kubelet.shutdown().await;
    h.rt.fail_apparmor_label_reads(u32::MAX);
    h.restart_kubelet().await;
    wait_until(
        "unverifiable container stopped",
        Duration::from_secs(60),
        || {
            h.has_event("AppArmorNotEnforced", "injected failure")
                && running(&h, &web, "app").is_none_or(|c| c.id != app.id)
        },
    )
    .await;
    h.rt.fail_apparmor_label_reads(0);
    h.kubelet.shutdown().await;
}

/// Upgrades `h` over an older runtime that cannot apply `Localhost`
/// profiles and that runs container `id` unconfined.
async fn upgrade_over_skewed_runtime(h: &mut Harness, id: &str) {
    h.kubelet.shutdown().await;
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Missing));
    h.rt.set_apparmor_label(id, Some("unconfined"));
    h.restart_kubelet().await;
}

/// The adopted, unconfined container `name` (ID `old`) was stopped and its
/// replacement refused; once the runtime applies profiles a confined
/// replacement runs.
async fn stopped_then_confined_replacement(h: &Harness, uid: &str, name: &str, old: &str) {
    wait_until(
        "unconfined container stopped",
        Duration::from_secs(60),
        || {
            h.has_event(
                "AppArmorNotEnforced",
                &format!("Container {name} is not confined"),
            ) && h.has_event("Killing", &format!("Container {name} is not confined"))
                && h.has_event(
                    "Failed",
                    "AppArmor profile localhost/rk-test cannot be applied",
                )
                && running(h, uid, name).is_none_or(|c| c.id != old)
        },
    )
    .await;
    let refused = exec_check(&*h.rt, old, &localhost())
        .await
        .expect_err("Localhost exec refused");
    assert!(refused.contains("AppArmor"), "{refused}");
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Applies));
    wait_until("confined replacement", Duration::from_secs(900), || {
        running(h, uid, name).is_some_and(|c| c.id != old)
    })
    .await;
    let new = running(h, uid, name).expect("replacement");
    assert_eq!(
        h.rt.container_config(&new.id)
            .map(|c| c.security.apparmor_profile),
        Some(localhost())
    );
}

/// Kind "init (running)": a regular init container still running when the
/// kubelet is upgraded over a skewed runtime is checked like an app
/// container: stopped, then re-run confined.
#[tokio::test(start_paused = true)]
async fn skewed_runtime_stops_unconfined_running_init_container() {
    let mut h = apparmor_harness().await;
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Applies));
    let mut init = container("setup");
    init.security_context = localhost_ctx();
    let mut p = pod("init", vec![container("main")]);
    p.spec.init_containers = vec![init];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("init running", Duration::from_secs(30), || {
        running(&h, &uid, "setup").is_some()
    })
    .await;
    let old = running(&h, &uid, "setup").expect("setup");
    upgrade_over_skewed_runtime(&mut h, &old.id).await;
    stopped_then_confined_replacement(&h, &uid, "setup", &old.id).await;
    assert!(
        running(&h, &uid, "main").is_none(),
        "init still blocks main"
    );
    h.kubelet.shutdown().await;
}

/// Kind "sidecar" (restartable init container): stopped, then replaced
/// confined, while the unprofiled app container keeps running.
#[tokio::test(start_paused = true)]
async fn skewed_runtime_stops_unconfined_sidecar() {
    let mut h = apparmor_harness().await;
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Applies));
    let mut proxy = container("proxy");
    proxy.restart_policy = Some("Always".to_owned());
    proxy.security_context = localhost_ctx();
    let mut p = pod("side", vec![container("main")]);
    p.spec.init_containers = vec![proxy];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("pod running", Duration::from_secs(30), || {
        h.pod("side").is_some_and(|p| p.status.phase == "Running")
            && running(&h, &uid, "main").is_some()
    })
    .await;
    let old = running(&h, &uid, "proxy").expect("proxy");
    let main = running(&h, &uid, "main").expect("main");
    upgrade_over_skewed_runtime(&mut h, &old.id).await;
    stopped_then_confined_replacement(&h, &uid, "proxy", &old.id).await;
    assert_eq!(
        running(&h, &uid, "main").map(|c| c.id),
        Some(main.id),
        "the unprofiled app container is untouched"
    );
    h.kubelet.shutdown().await;
}

/// Kind "ephemeral" (audit2 P1): a `kubectl debug` container requesting
/// `Localhost` is verified on adopt like any other kind. Over a capable
/// runtime it keeps running; over a skewed one it is stopped and, being
/// one-shot, never replaced, and a `Localhost` exec into it is refused.
#[tokio::test(start_paused = true)]
async fn adopted_ephemeral_container_is_verified_and_never_replaced() {
    let mut h = apparmor_harness().await;
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Applies));
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("web running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let mut p = h.pod("web").expect("web");
    p.spec.ephemeral_containers.push(v1::EphemeralContainer {
        ephemeral_container_common: v1::EphemeralContainerCommon {
            name: "debugger".to_owned(),
            image: "registry.local/debug:1.0".to_owned(),
            security_context: localhost_ctx(),
            ..v1::EphemeralContainerCommon::default()
        },
        target_container_name: String::new(),
    });
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("add debugger");
    wait_until("debugger running", Duration::from_secs(30), || {
        running(&h, &uid, "debugger").is_some()
    })
    .await;
    let dbg = running(&h, &uid, "debugger").expect("debugger");
    let app = running(&h, &uid, "app").expect("app");

    // Capable runtime: verified, kept.
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        running(&h, &uid, "debugger").map(|c| c.id),
        Some(dbg.id.clone())
    );
    assert!(!h.has_event("AppArmorNotEnforced", ""));
    exec_check(&*h.rt, &dbg.id, &localhost())
        .await
        .expect("verified exec");

    // Skewed runtime: stopped, never replaced.
    upgrade_over_skewed_runtime(&mut h, &dbg.id).await;
    wait_until(
        "unconfined debugger stopped",
        Duration::from_secs(60),
        || {
            h.has_event("AppArmorNotEnforced", "Container debugger is not confined")
                && h.has_event("Killing", "will not be restarted")
                && running(&h, &uid, "debugger").is_none()
        },
    )
    .await;
    let refused = exec_check(&*h.rt, &dbg.id, &localhost())
        .await
        .expect_err("Localhost exec refused");
    assert!(refused.contains("AppArmor"), "{refused}");
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Applies));
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        h.containers_named(&uid, "debugger").len(),
        1,
        "never replaced"
    );
    assert_eq!(h.ops_matching("start debugger").len(), 1);
    assert_eq!(
        running(&h, &uid, "app").map(|c| c.id),
        Some(app.id),
        "the pod's app container is untouched"
    );
    h.kubelet.shutdown().await;
}
