//! F-303 (rc12 Astra RC12-02): a container adopted across an upgrade that
//! requests a `Localhost` `AppArmor` profile keeps running only when its
//! init process is verified to run under that profile. An adopted older
//! runtime that cannot apply `Localhost` profiles gets the container
//! stopped (event + `RuntimeAppArmorUnavailable` node condition) and every
//! `Localhost` exec refused; containers with any other profile are never
//! checked or stopped.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::apparmor::exec_check;
use rk_kubelet::runtime::{
    APPARMOR_CONDITION, AppArmorProfile, ContainerInfo, LocalhostAppArmorSupport,
};

use crate::harness::{Harness, NODE, config, container, pod, wait_until};

const PROFILE: &str = "rk-test";

fn localhost() -> AppArmorProfile {
    AppArmorProfile::Localhost(PROFILE.to_owned())
}

/// A pod whose `app` container requests `localhost/rk-test` next to a
/// `plain` container without a profile.
fn mixed_pod(name: &str) -> v1::Pod {
    let mut app = container("app");
    app.security_context = Some(Box::new(v1::SecurityContext {
        app_armor_profile: Some(Box::new(v1::AppArmorProfile {
            type_: "Localhost".to_owned(),
            localhost_profile: Some(PROFILE.to_owned()),
        })),
        ..v1::SecurityContext::default()
    }));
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
