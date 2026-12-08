//! `v1/Event` emission (`Pulling`, `Pulled`, `Created`, `Started`, `Killing`,
//! `Unhealthy`, `BackOff`, `FailedSync`, …), best-effort like upstream's
//! `EventRecorder`: an event write failure never fails a pod sync.
//!
//! Events are **legacy core/v1** events exactly like upstream's
//! `client-go/tools/record` (`firstTimestamp` / `lastTimestamp` / `count`,
//! zero `eventTime`, `reportingComponent` / `reportingInstance`), which every
//! stock API server accepts: `pkg/apis/core/validation/events.go` only
//! demands `action` (and friends) for *new-style* events with `eventTime`
//! set, and checks `involvedObject.namespace` against the event namespace —
//! see [`validate_legacy_event`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rk_api_core::core_v1 as v1;
use rk_client_api::{CreateOptions, RequestContext, RkClient};

use crate::api::{Typed, system_time_ns, to_time};
use crate::clock::SharedClock;

/// Event reasons emitted by the kubelet.
pub mod reason {
    /// Image pull started.
    pub const PULLING: &str = "Pulling";
    /// Image pulled / already present.
    pub const PULLED: &str = "Pulled";
    /// Container created.
    pub const CREATED: &str = "Created";
    /// Container started.
    pub const STARTED: &str = "Started";
    /// Container being stopped.
    pub const KILLING: &str = "Killing";
    /// Probe failure.
    pub const UNHEALTHY: &str = "Unhealthy";
    /// Back-off restarting / pulling.
    pub const BACKOFF: &str = "BackOff";
    /// Generic failure (`Failed`: image pull, create, start).
    pub const FAILED: &str = "Failed";
    /// Pod sync error.
    pub const FAILED_SYNC: &str = "FailedSync";
    /// Volume setup error.
    pub const FAILED_MOUNT: &str = "FailedMount";
    /// CSI node expansion (`NodeExpandVolume`) succeeded.
    pub const FILE_SYSTEM_RESIZE_SUCCESSFUL: &str = "FileSystemResizeSuccessful";
    /// CSI node expansion skipped (read-only publication).
    pub const FILE_SYSTEM_RESIZE_FAILED: &str = "FileSystemResizeFailed";
    /// CSI node expansion of a running pod's volume failed.
    pub const VOLUME_RESIZE_FAILED: &str = "VolumeResizeFailed";
    /// Sandbox / network setup error.
    pub const FAILED_CREATE_SANDBOX: &str = "FailedCreatePodSandBox";
    /// `postStart` hook failed.
    pub const FAILED_POST_START_HOOK: &str = "FailedPostStartHook";
    /// `preStop` hook failed.
    pub const FAILED_PRE_STOP_HOOK: &str = "FailedPreStopHook";
    /// Sandbox stopped / vanished and is being recreated.
    pub const SANDBOX_CHANGED: &str = "SandboxChanged";
    /// Stopping / removing pod resources failed.
    pub const FAILED_KILL_POD: &str = "FailedKillPod";
    /// Node registered.
    pub const REGISTERED_NODE: &str = "RegisteredNode";
    /// Kubelet started.
    pub const STARTING: &str = "Starting";
    /// Pod admission rejected because `metadata.labels["kubernetes.io/os"]` does not match node OS
    /// (upstream `pkg/kubelet/lifecycle/predicate.go:44`).
    pub const POD_OS_SELECTOR_NODE_LABEL_DOES_NOT_MATCH: &str =
        "PodOSSelectorNodeLabelDoesNotMatch";
    /// Pod admission rejected because `spec.os.name` does not match node OS
    /// (upstream `pkg/kubelet/lifecycle/predicate.go:48`).
    pub const POD_OS_NOT_SUPPORTED: &str = "PodOSNotSupported";
}

/// `Normal` / `Warning`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventType {
    /// Informational.
    Normal,
    /// Something went wrong.
    Warning,
}

impl EventType {
    /// API string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Warning => "Warning",
        }
    }
}

/// Object an event is about.
#[derive(Clone, Debug, Default)]
pub struct EventTarget {
    /// Kind (`Pod` / `Node`).
    pub kind: &'static str,
    /// Namespace (`default` for cluster-scoped objects, like upstream).
    pub namespace: String,
    /// Name.
    pub name: String,
    /// UID.
    pub uid: String,
    /// `spec.containers{name}` / `spec.initContainers{name}`.
    pub field_path: String,
}

impl EventTarget {
    /// A pod (optionally narrowed to one container).
    #[must_use]
    pub fn pod(pod: &v1::Pod, field_path: impl Into<String>) -> Self {
        Self {
            kind: "Pod",
            namespace: pod.metadata.namespace.clone(),
            name: pod.metadata.name.clone(),
            uid: pod.metadata.uid.clone(),
            field_path: field_path.into(),
        }
    }

    /// The node.
    #[must_use]
    pub fn node(name: &str, uid: &str) -> Self {
        Self {
            kind: "Node",
            namespace: "default".to_owned(),
            name: name.to_owned(),
            uid: uid.to_owned(),
            field_path: String::new(),
        }
    }
}

/// Best-effort event recorder over [`RkClient`].
#[derive(Debug)]
pub struct EventRecorder<C> {
    client: Arc<C>,
    ctx: RequestContext,
    host: String,
    clock: SharedClock,
    seq: AtomicU64,
    sent: AtomicU64,
    failed: AtomicU64,
}

impl<C: RkClient> EventRecorder<C> {
    /// New recorder reporting as `kubelet` on `host`.
    #[must_use]
    pub fn new(client: Arc<C>, ctx: RequestContext, host: &str, clock: SharedClock) -> Self {
        Self {
            client,
            ctx,
            host: host.to_owned(),
            clock,
            seq: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        }
    }

    /// `(sent, failed)` counters.
    #[must_use]
    pub fn counters(&self) -> (u64, u64) {
        (
            self.sent.load(Ordering::Relaxed),
            self.failed.load(Ordering::Relaxed),
        )
    }

    /// Builds the event object (exposed for tests).
    #[must_use]
    pub fn build(
        &self,
        target: &EventTarget,
        ty: EventType,
        reason: &str,
        message: &str,
    ) -> v1::Event {
        let now = self.clock.now();
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut ev = v1::Event::default();
        ev.metadata.name = format!("{}.{:x}{seq:x}", target.name, system_time_ns(now));
        ev.metadata.namespace.clone_from(&target.namespace);
        ev.involved_object = v1::ObjectReference {
            kind: target.kind.to_owned(),
            namespace: if target.kind == "Pod" {
                target.namespace.clone()
            } else {
                String::new()
            },
            name: target.name.clone(),
            uid: target.uid.clone(),
            api_version: "v1".to_owned(),
            field_path: target.field_path.clone(),
            ..v1::ObjectReference::default()
        };
        ev.reason = reason.to_owned();
        // `action` is always set (bounded to the 128-byte API limit), so the
        // event validates even if a server or client stamps `eventTime`.
        ev.action = event_action(reason).to_owned();
        ev.message = message.to_owned();
        ev.source = v1::EventSource {
            component: "kubelet".to_owned(),
            host: self.host.clone(),
        };
        ev.first_timestamp = to_time(now);
        ev.last_timestamp = to_time(now);
        // Legacy event: `eventTime` stays zero (a set `eventTime` would make
        // the API server require `action` / `reportingController`).
        ev.count = 1;
        ev.type_ = ty.as_str().to_owned();
        ev.reporting_component = "kubelet".to_owned();
        ev.reporting_instance.clone_from(&self.host);
        ev
    }

    /// Records an event (errors are counted, never propagated).
    pub async fn record(&self, target: &EventTarget, ty: EventType, reason: &str, message: &str) {
        let ev = Typed(self.build(target, ty, reason, message));
        match self
            .client
            .create_typed(&self.ctx, &ev, &CreateOptions::default())
            .await
        {
            Ok(_) => self.sent.fetch_add(1, Ordering::Relaxed),
            Err(_) => self.failed.fetch_add(1, Ordering::Relaxed),
        };
    }
}

/// Max `action` length accepted by the API server.
pub const MAX_ACTION_LEN: usize = 128;

/// `action` of an event with `reason` (the reason itself, truncated to
/// [`MAX_ACTION_LEN`] on a char boundary; never empty).
#[must_use]
pub fn event_action(reason: &str) -> &str {
    if reason.is_empty() {
        return "Unknown";
    }
    let mut end = reason.len().min(MAX_ACTION_LEN);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.get(..end).unwrap_or("Unknown")
}

/// Mirrors upstream `ValidateEventCreate` (`pkg/apis/core/validation/events.go`)
/// for the fields the kubelet controls; returns the first violation.
///
/// # Errors
/// A human-readable description of the invalid field.
pub fn validate_legacy_event(ev: &v1::Event) -> Result<(), String> {
    if ev.reason.is_empty() {
        return Err("reason: Required value".to_owned());
    }
    if ev.event_time.is_zero() {
        let ns_ok = if ev.involved_object.namespace.is_empty() {
            ev.metadata.namespace.is_empty() || ev.metadata.namespace == "default"
        } else {
            ev.metadata.namespace == ev.involved_object.namespace
        };
        if !ns_ok {
            return Err("involvedObject.namespace: does not match event.namespace".to_owned());
        }
        return Ok(());
    }
    if ev.involved_object.namespace.is_empty()
        && ev.metadata.namespace != "default"
        && ev.metadata.namespace != "kube-system"
    {
        return Err("involvedObject.namespace: does not match event.namespace".to_owned());
    }
    if ev.reporting_component.is_empty() {
        return Err("reportingComponent: Required value".to_owned());
    }
    if ev.reporting_instance.is_empty() {
        return Err("reportingInstance: Required value".to_owned());
    }
    if ev.action.is_empty() {
        return Err("action: Required value".to_owned());
    }
    if ev.action.len() > 128 {
        return Err("action: Too long".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeApiServer;
    use rk_client_api::Identity;

    fn recorder() -> EventRecorder<FakeApiServer> {
        let clock: SharedClock = Arc::new(crate::clock::SystemClock);
        let api = FakeApiServer::new(Arc::clone(&clock));
        EventRecorder::new(
            Arc::new(api),
            RequestContext::new(Identity::node("n1").expect("id")),
            "n1",
            clock,
        )
    }

    #[test]
    fn emitted_events_pass_upstream_validation() {
        let r = recorder();
        let mut pod = v1::Pod::default();
        pod.metadata.name = "p".to_owned();
        pod.metadata.namespace = "team-a".to_owned();
        pod.metadata.uid = "u".to_owned();
        let pod_ev = r.build(
            &EventTarget::pod(&pod, "spec.containers{app}"),
            EventType::Warning,
            reason::FAILED_POST_START_HOOK,
            "PostStartHook failed",
        );
        assert!(pod_ev.event_time.is_zero(), "legacy event");
        assert_eq!(validate_legacy_event(&pod_ev), Ok(()));
        assert_eq!(
            pod_ev.action,
            reason::FAILED_POST_START_HOOK,
            "action assigned"
        );
        assert!(!pod_ev.first_timestamp.is_zero() && pod_ev.count == 1);
        let node_ev = r.build(
            &EventTarget::node("n1", "nu"),
            EventType::Normal,
            reason::STARTING,
            "Starting kubelet.",
        );
        assert_eq!(validate_legacy_event(&node_ev), Ok(()));

        // A new-style event (eventTime set) without `action` is what stock
        // API servers reject; built events always carry one.
        let mut stamped = pod_ev.clone();
        stamped.event_time = crate::api::to_micro_time(std::time::SystemTime::now());
        assert_eq!(
            validate_legacy_event(&stamped),
            Ok(()),
            "action is non-empty"
        );
        let mut bad = stamped.clone();
        bad.action.clear();
        assert_eq!(
            validate_legacy_event(&bad),
            Err("action: Required value".to_owned())
        );
    }

    #[test]
    fn every_built_event_has_a_bounded_non_empty_action() {
        let r = recorder();
        let long = "R".repeat(300);
        for why in [
            reason::UNHEALTHY,
            reason::KILLING,
            "",
            long.as_str(),
            "Ünïcödé",
        ] {
            let ev = r.build(&EventTarget::node("n1", "u"), EventType::Normal, why, "m");
            assert!(!ev.action.is_empty(), "{why:?}");
            assert!(ev.action.len() <= MAX_ACTION_LEN, "{why:?}");
        }
        assert_eq!(event_action(&"é".repeat(100)).len(), 128);
    }
}
