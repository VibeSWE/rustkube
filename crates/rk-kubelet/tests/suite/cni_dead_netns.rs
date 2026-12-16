//! `test-sonobuoy-quick` teardown blocker (module of the single `suite`
//! test binary): a sandbox netns pin whose `nsfs` bind mount is already
//! gone — only the empty mountpoint FILE left (`tmpfs`, `0x01021994`) —
//! must never wedge pod teardown. Stock plugins (`ptp`'s `ns.GetNS`) reject
//! such a `CNI_NETNS` with "unknown FS magic" on every retry; `rk-cni`
//! classifies the pin ONCE before the `DEL` chain and omits `CNI_NETNS`
//! for a detached pin, so each plugin runs once, IPAM is released, the CNI
//! journal record retired, and the sandbox stopped (pin unlinked) — for a
//! terminal `restartPolicy: Never` pod (`Failed` / `Succeeded`), its API
//! deletion, and the owned-runtime shutdown teardown (online and offline).
//!
//! `FakeRuntime::pin_netns_under` makes every pin a regular file: exactly
//! the detached-pin state (unprivileged tests cannot mount `nsfs`).

use std::path::PathBuf;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::{ContainerScript, FakeApiServer};
use rk_kubelet::runtime::{PodRuntime as _, SandboxConfig};

use crate::harness::{NS, container, pod, wait_until};
use crate::regressions_r5::api_ready;
use crate::regressions_r6::CniFixture;

/// `net-a`'s plugin replaced by a `ptp`-faithful one: `ADD` leases
/// 10.66.0.7; `DEL` releases the lease FIRST (like `ptp`'s
/// `ipam.ExecDel`), then — with `CNI_NETNS` set — requires the path to be
/// `nsfs` / `procfs` (`stat -f %t`) or missing, else fails with code 999
/// "unknown FS magic". Traces `COMMAND|CNI_NETNS` (`<unset>` when absent).
fn dead_pin_fixture(tag: &str) -> CniFixture {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = CniFixture::new(tag);
    let script = format!(
        r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "$CNI_COMMAND|${{CNI_NETNS-<unset>}}" >> "{trace}"
case "$CNI_COMMAND" in
ADD)
  : > "{lease}"
  echo '{{"cniVersion":"1.1.0","ips":[{{"address":"10.66.0.7/24"}}]}}'
  ;;
DEL)
  rm -f "{lease}"
  if [ -n "$CNI_NETNS" ]; then
    magic=$(stat -L -f -c %t "$CNI_NETNS" 2>/dev/null) || magic=missing
    case "$magic" in
      6e736673|9fa0|missing) ;;
      *) echo "{{\"cniVersion\":\"1.1.0\",\"code\":999,\"msg\":\"unknown FS magic on $CNI_NETNS: $magic\"}}"; exit 1 ;;
    esac
  fi
  ;;
esac
exit 0
"#,
        trace = fx.dir.join("trace.log").display(),
        lease = lease(&fx).display(),
    );
    let plugin = fx.dir.join("bin").join("plug-a");
    std::fs::write(&plugin, script).expect("plugin");
    std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    fx.rt.pin_netns_under(fx.dir.join("sandboxes"));
    fx
}

fn lease(fx: &CniFixture) -> PathBuf {
    fx.dir.join("lease")
}

fn pin(fx: &CniFixture, uid: &str) -> PathBuf {
    fx.dir.join("sandboxes").join(uid).join("net")
}

fn dels(fx: &CniFixture) -> Vec<String> {
    std::fs::read_to_string(fx.dir.join("trace.log"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("DEL|"))
        .map(str::to_owned)
        .collect()
}

fn phase(api: &FakeApiServer) -> String {
    api.get::<v1::Pod>(NS, "web")
        .map(|p| p.status.phase)
        .unwrap_or_default()
}

/// The network of `uid` was released although its pin was detached: no
/// `DEL` ever carried the detached pin (omitted up front — the plugin's
/// "unknown FS magic" never happened); later idempotent `DEL`s (the pin
/// is unlinked by then) omit it too. The lease and the committed journal
/// record are gone, the sandbox was stopped (pin unlinked) and no
/// teardown error was recorded.
fn assert_released_through_dead_pin(fx: &CniFixture, uid: &str) {
    let dels = dels(fx);
    assert!(
        !dels.is_empty() && dels.iter().all(|l| l == "DEL|<unset>"),
        "every DEL omits the detached pin: {dels:?}"
    );
    assert!(!lease(fx).exists(), "IPAM lease released");
    assert!(
        !fx.committed_record(uid).exists(),
        "committed CNI record retired"
    );
    assert!(!pin(fx, uid).exists(), "sandbox stopped: pin unlinked");
    assert!(
        !fx.has_event("FailedKillPod", "unknown FS magic"),
        "no teardown ever failed on the dead pin"
    );
}

/// A `restartPolicy: Never` pod whose container exits (`code`) reaches its
/// terminal phase with its network released through the dead pin.
async fn terminal_pod(fx: &CniFixture, code: i32, want: &str) -> String {
    fx.rt.script(
        "app",
        ContainerScript {
            exit_after: Some(Duration::from_millis(300)),
            exit_codes: vec![code],
            ..ContainerScript::default()
        },
    );
    let mut p = pod("web", vec![container("app")]);
    "Never".clone_into(&mut p.spec.restart_policy);
    let uid = fx.api.create(&p).expect("create").metadata.uid;
    wait_until(want, Duration::from_secs(60), || phase(&fx.api) == want).await;
    wait_until("network released", Duration::from_secs(60), || {
        !pin(fx, &uid).exists() && !lease(fx).exists()
    })
    .await;
    assert_released_through_dead_pin(fx, &uid);
    uid
}

/// The sonobuoy aggregator case: `Failed` (`restartPolicy: Never`) with a
/// dead netns pin — the teardown completes and the API deletion finishes
/// (it never stays `Failed` + deleting forever).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_never_pod_with_a_dead_netns_pin_is_torn_down_and_deleted() {
    let fx = dead_pin_fixture("dead-pin-failed");
    let k = fx.kubelet();
    k.start().await.expect("start");
    let uid = terminal_pod(&fx, 1, "Failed").await;

    fx.api.delete::<v1::Pod>(NS, "web", None).expect("delete");
    wait_until("deleted", Duration::from_secs(60), || {
        fx.api.get::<v1::Pod>(NS, "web").is_none()
    })
    .await;
    wait_until("sandbox removed", Duration::from_secs(30), || {
        fx.rt.sandbox_uids().iter().all(|u| *u != uid)
    })
    .await;
    assert_released_through_dead_pin(&fx, &uid);
    k.shutdown().await;
    k.teardown_all_pods_for_shutdown()
        .await
        .expect("shutdown teardown after deletion");
}

/// `Succeeded` (`restartPolicy: Never`): the completed pod keeps its
/// stopped sandbox (logs stay readable) and the owned-runtime shutdown
/// teardown that follows succeeds (the `DEL` replay omits the unlinked pin).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn succeeded_never_pod_with_a_dead_netns_pin_then_shutdown_teardown() {
    let fx = dead_pin_fixture("dead-pin-succeeded");
    let k = fx.kubelet();
    k.start().await.expect("start");
    let uid = terminal_pod(&fx, 0, "Succeeded").await;
    k.shutdown().await;
    k.teardown_all_pods_for_shutdown()
        .await
        .expect("shutdown teardown of a completed pod");
    assert!(fx.rt.sandbox_uids().is_empty(), "sandbox released");
    assert_released_through_dead_pin(&fx, &uid);
}

/// A running pod whose netns pin died under it: the owned-runtime
/// shutdown teardown (`rustkube server` SIGTERM) succeeds — with the
/// runtime alive, and offline with the runtime dead.
async fn shutdown_teardown_of_a_running_pod(tag: &str, dead_runtime: bool) {
    let fx = dead_pin_fixture(tag);
    let k = fx.kubelet();
    k.start().await.expect("start");
    let uid = fx
        .api
        .create(&pod("web", vec![container("app")]))
        .expect("create")
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(30), || api_ready(&fx.api)).await;
    assert!(pin(&fx, &uid).exists(), "pinned while running");
    assert!(lease(&fx).exists(), "leased while running");
    assert!(dels(&fx).is_empty(), "no DEL while running");
    k.shutdown().await;
    if dead_runtime {
        fx.rt.set_healthy(false);
    }
    let released = k
        .teardown_all_pods_for_shutdown()
        .await
        .expect("shutdown teardown must not fail on a dead netns pin");
    assert_eq!(released, 1);
    assert_released_through_dead_pin(&fx, &uid);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_runtime_shutdown_teardown_succeeds_with_a_dead_netns_pin() {
    shutdown_teardown_of_a_running_pod("dead-pin-shutdown", false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_shutdown_teardown_succeeds_with_a_dead_netns_pin() {
    shutdown_teardown_of_a_running_pod("dead-pin-offline", true).await;
}

/// The fake's pins never reach outside their root: a pod uid that is not
/// exactly one normal path component is refused by `create_sandbox`, the
/// sandbox is NOT published, nothing is created, and its `sandbox_netns`
/// is empty (refused by `ADD`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fake_netns_pins_refuse_uids_that_are_not_one_path_component() {
    let fx = dead_pin_fixture("dead-pin-uid");
    for bad in [
        "../escape",
        "a/b",
        "..",
        ".",
        "",
        "/abs",
        "nul\0uid",
        "trail/",
    ] {
        let res = fx
            .rt
            .create_sandbox(&SandboxConfig {
                pod_uid: bad.to_owned(),
                name: "web".to_owned(),
                namespace: NS.to_owned(),
                ..SandboxConfig::default()
            })
            .await;
        assert!(res.is_err(), "uid {bad:?} refused");
        assert!(
            fx.rt.sandbox_uids().iter().all(|u| u != bad),
            "uid {bad:?} never published"
        );
        assert_eq!(fx.rt.sandbox_netns(bad), PathBuf::new(), "{bad:?}");
    }
    assert!(!fx.dir.join("escape").exists(), "nothing created outside");
    assert!(!fx.dir.join("sandboxes").exists(), "nothing created inside");
    fx.rt
        .create_sandbox(&SandboxConfig {
            pod_uid: "good-uid".to_owned(),
            name: "web".to_owned(),
            namespace: NS.to_owned(),
            ..SandboxConfig::default()
        })
        .await
        .expect("a one-component uid is pinned");
    assert!(pin(&fx, "good-uid").is_file(), "pin created");
    assert_eq!(fx.rt.sandbox_uids(), vec!["good-uid".to_owned()]);
}

/// `<root>/<uid>` planted as a symlink to a directory OUTSIDE the pin root
/// is never followed: `create_sandbox` fails and does not publish the
/// sandbox, no `net` pin appears in the external directory, and
/// `stop_sandbox` / `remove_sandbox` never unlink an external `net`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fake_netns_pins_never_follow_a_symlinked_uid_directory() {
    let fx = dead_pin_fixture("dead-pin-uid-link");
    let root = fx.dir.join("sandboxes");
    std::fs::create_dir(&root).expect("pin root");

    // Create through a planted `<root>/<uid>` link.
    let outside = fx.dir.join("outside-create");
    std::fs::create_dir(&outside).expect("external dir");
    std::os::unix::fs::symlink(&outside, root.join("linked-uid")).expect("plant link");
    let res = fx
        .rt
        .create_sandbox(&SandboxConfig {
            pod_uid: "linked-uid".to_owned(),
            name: "web".to_owned(),
            namespace: NS.to_owned(),
            ..SandboxConfig::default()
        })
        .await;
    assert!(res.is_err(), "a symlinked uid directory is refused");
    assert!(
        fx.rt.sandbox_uids().iter().all(|u| u != "linked-uid"),
        "never published"
    );
    assert!(
        !outside.join("net").exists(),
        "no pin created in the external directory"
    );

    // Unpin through a planted `<root>/<uid>` link.
    let victim_dir = fx.dir.join("outside-remove");
    std::fs::create_dir(&victim_dir).expect("external dir");
    let victim = victim_dir.join("net");
    std::fs::write(&victim, b"keep").expect("external file");
    std::os::unix::fs::symlink(&victim_dir, root.join("victim-uid")).expect("plant link");
    fx.rt
        .stop_sandbox("victim-uid", Duration::ZERO)
        .await
        .expect("stop");
    let _absent = fx.rt.remove_sandbox("victim-uid").await.is_err();
    assert_eq!(
        std::fs::read(&victim).expect("external file kept"),
        b"keep",
        "no external `net` unlinked"
    );
}
