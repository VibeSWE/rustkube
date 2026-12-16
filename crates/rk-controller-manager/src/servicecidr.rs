//! Upstream `service-cidr-controller` (`networking.k8s.io/v1` `ServiceCIDR`):
//! manages `networking.k8s.io/service-cidr-finalizer` and the `Ready` status
//! condition, blocking deletion while any `IPAddress` object lies inside the
//! `ServiceCIDR`'s configured CIDR block(s).

use core::future::Future;
use core::net::IpAddr;
use std::time::Duration;

use rk_api_meta::{Condition, Time};
use rk_api_networking::{IPAddress, ServiceCIDR};
use rk_client_api::{RkClient, UpdateOptions};
use rk_controller_runtime::{
    ControllerError, ReconcileAction, ReconcileContext, Reconciler, WriteSink,
};
use rk_informer::{Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{ControllerContext, is_conflict, is_not_found};

/// Upstream controller name.
pub const CONTROLLER_NAME: &str = "service-cidr-controller";
/// Finalizer preventing deletion while `IPAddress` objects still belong to this CIDR.
pub const SERVICE_CIDR_FINALIZER: &str = "networking.k8s.io/service-cidr-finalizer";
/// Status condition type.
pub const CONDITION_READY: &str = "Ready";
/// Requeue interval while waiting for `IPAddress` objects to drain on deletion.
const DRAIN_REQUEUE: Duration = Duration::from_secs(2);

type ServiceCidrObj = Kube<ServiceCIDR>;
type IpAddressObj = Kube<IPAddress>;

/// Pure reconciliation decision for one `ServiceCIDR`.
#[derive(Clone, Debug, PartialEq)]
pub enum ServiceCidrAction {
    /// Already in desired state.
    NoOp,
    /// Add finalizer on the main object.
    AddFinalizer(ServiceCIDR),
    /// Update `status.conditions` (`Ready=True` or `Ready=False` Terminating).
    UpdateStatus {
        /// Updated object ready for `PUT …/status`.
        cidr: ServiceCIDR,
        /// `true` when deleting and blocked on active `IPAddress`es.
        requeue: bool,
    },
    /// All `IPAddress`es drained: remove `networking.k8s.io/service-cidr-finalizer`.
    RemoveFinalizer(ServiceCIDR),
    /// Deleting and `Ready=False` already recorded, still waiting on `IPAddress`es.
    WaitForDrain,
}

/// Returns `true` iff `ip_str` parses as an IP address inside `cidr_str` (IPv4 or IPv6).
#[must_use]
pub fn ip_in_cidr(ip_str: &str, cidr_str: &str) -> bool {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    let Some((net_str, bits_str)) = cidr_str.split_once('/') else {
        return false;
    };
    let Ok(net) = net_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = bits_str.parse::<u32>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(ip4), IpAddr::V4(net4)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(ip4) & mask) == (u32::from(net4) & mask)
        }
        (IpAddr::V6(ip6), IpAddr::V6(net6)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(ip6) & mask) == (u128::from(net6) & mask)
        }
        _ => false,
    }
}

/// Computes the next reconciliation action for `cidr` given all current `IPAddress`
/// names (`metadata.name` is the IP address string in `networking.k8s.io/v1`).
#[must_use]
pub fn plan_service_cidr(
    cidr: &ServiceCIDR,
    ip_addresses: &[String],
    now: Time,
) -> ServiceCidrAction {
    let has_finalizer = cidr
        .metadata
        .finalizers
        .iter()
        .any(|f| f == SERVICE_CIDR_FINALIZER);
    let deleting = cidr.metadata.deletion_timestamp.is_some();

    if !deleting {
        if !has_finalizer {
            let mut updated = cidr.clone();
            updated
                .metadata
                .finalizers
                .push(SERVICE_CIDR_FINALIZER.to_owned());
            return ServiceCidrAction::AddFinalizer(updated);
        }
        if !has_ready_condition(cidr, "True", "Ready") {
            let mut updated = cidr.clone();
            set_ready_condition(&mut updated, "True", "Ready", "ServiceCIDR is ready", now);
            return ServiceCidrAction::UpdateStatus {
                cidr: updated,
                requeue: false,
            };
        }
        return ServiceCidrAction::NoOp;
    }

    // Deleting: mark Ready=False first, then wait until no IPAddress falls in spec.cidrs.
    let in_use = ip_addresses
        .iter()
        .any(|ip| cidr.spec.cidrs.iter().any(|c| ip_in_cidr(ip, c)));

    if !has_ready_condition(cidr, "False", "Terminating") {
        let mut updated = cidr.clone();
        set_ready_condition(
            &mut updated,
            "False",
            "Terminating",
            "Kubernetes service CIDR is terminating",
            now,
        );
        return ServiceCidrAction::UpdateStatus {
            cidr: updated,
            requeue: in_use,
        };
    }

    if in_use {
        return ServiceCidrAction::WaitForDrain;
    }

    if has_finalizer {
        let mut updated = cidr.clone();
        updated
            .metadata
            .finalizers
            .retain(|f| f != SERVICE_CIDR_FINALIZER);
        return ServiceCidrAction::RemoveFinalizer(updated);
    }

    ServiceCidrAction::NoOp
}

fn has_ready_condition(cidr: &ServiceCIDR, status: &str, reason: &str) -> bool {
    cidr.status.conditions.iter().any(|c| {
        c.type_ == CONDITION_READY
            && c.status == status
            && c.reason == reason
            && c.observed_generation == cidr.metadata.generation
    })
}

fn set_ready_condition(
    cidr: &mut ServiceCIDR,
    status: &str,
    reason: &str,
    message: &str,
    now: Time,
) {
    let cond = Condition {
        type_: CONDITION_READY.to_owned(),
        status: status.to_owned(),
        observed_generation: cidr.metadata.generation,
        last_transition_time: now,
        reason: reason.to_owned(),
        message: message.to_owned(),
    };
    if let Some(existing) = cidr
        .status
        .conditions
        .iter_mut()
        .find(|c| c.type_ == CONDITION_READY)
    {
        *existing = cond;
    } else {
        cidr.status.conditions.push(cond);
    }
}

/// Controller reconciling `networking.k8s.io/v1` `ServiceCIDR` readiness and finalizers.
pub struct ServiceCidrController<C, S> {
    ctx: ControllerContext<C, S>,
    cidrs: Lister<ServiceCidrObj>,
    ips: Lister<IpAddressObj>,
}

impl<C, S> core::fmt::Debug for ServiceCidrController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceCidrController")
            .finish_non_exhaustive()
    }
}

impl<C, S> ServiceCidrController<C, S>
where
    C: RkClient + 'static,
    S: WriteSink + 'static,
{
    /// Constructs a [`ServiceCidrController`] backed by `ServiceCIDR` and `IPAddress` informers.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        cidr_informer: &SharedIndexInformer<ServiceCidrObj>,
        ip_informer: &SharedIndexInformer<IpAddressObj>,
    ) -> Self {
        Self {
            ctx,
            cidrs: cidr_informer.lister(),
            ips: ip_informer.lister(),
        }
    }

    async fn reconcile_impl(&self, key: ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let name = key.name();
        let Some(cidr_obj) = self.cidrs.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        let ips: Vec<String> = self
            .ips
            .list_all()
            .into_iter()
            .map(|ip| ip.0.metadata.name.clone())
            .collect();
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let now = Time::from_unix_seconds(now_secs);
        match plan_service_cidr(&cidr_obj.0, &ips, now) {
            ServiceCidrAction::NoOp => Ok(ReconcileAction::Done),
            ServiceCidrAction::WaitForDrain => Ok(ReconcileAction::RequeueAfter(DRAIN_REQUEUE)),
            ServiceCidrAction::AddFinalizer(updated)
            | ServiceCidrAction::RemoveFinalizer(updated) => {
                match self
                    .ctx
                    .sink
                    .update_typed(
                        &self.ctx.request,
                        &Kube::new(updated),
                        &UpdateOptions::default(),
                    )
                    .await
                {
                    Ok(_) => Ok(ReconcileAction::Done),
                    Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
                    Err(e) if is_conflict(&e) => {
                        Ok(ReconcileAction::RequeueAfter(Duration::from_millis(50)))
                    }
                    Err(e) => Err(ControllerError::reconcile(format!(
                        "update ServiceCIDR {name}: {e}"
                    ))),
                }
            }
            ServiceCidrAction::UpdateStatus { cidr, requeue } => {
                match self
                    .ctx
                    .sink
                    .update_status(
                        &self.ctx.request,
                        &Kube::new(cidr),
                        &UpdateOptions::default(),
                    )
                    .await
                {
                    Ok(_) => Ok(if requeue {
                        ReconcileAction::RequeueAfter(DRAIN_REQUEUE)
                    } else {
                        ReconcileAction::Done
                    }),
                    Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
                    Err(e) if is_conflict(&e) => {
                        Ok(ReconcileAction::RequeueAfter(Duration::from_millis(50)))
                    }
                    Err(e) => Err(ControllerError::reconcile(format!(
                        "update ServiceCIDR {name}/status: {e}"
                    ))),
                }
            }
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for ServiceCidrController<C, S>
where
    C: RkClient + 'static,
    S: WriteSink + 'static,
{
    fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> impl Future<Output = Result<ReconcileAction, ControllerError>> + Send {
        self.reconcile_impl(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_in_cidr_handles_ipv4_and_ipv6() {
        assert!(ip_in_cidr("10.96.0.10", "10.96.0.0/12"));
        assert!(!ip_in_cidr("10.128.0.1", "10.96.0.0/12"));
        assert!(ip_in_cidr("fd00:10:96::a", "fd00:10:96::/108"));
        assert!(!ip_in_cidr("fd00:10:97::a", "fd00:10:96::/108"));
        assert!(!ip_in_cidr("10.96.0.1", "fd00:10:96::/108"));
    }

    #[test]
    fn service_cidr_lifecycle_adds_finalizer_marks_ready_and_drains_on_delete() {
        let now = Time::from_unix_seconds(1_750_000_000);
        let mut cidr = ServiceCIDR::default();
        cidr.metadata.name = "extra".to_owned();
        cidr.metadata.generation = 1;
        cidr.spec.cidrs = vec!["10.96.0.0/16".to_owned()];

        // 1. Add finalizer.
        let cidr = match plan_service_cidr(&cidr, &[], now) {
            ServiceCidrAction::AddFinalizer(c) => c,
            other => panic!("expected AddFinalizer, got {other:?}"),
        };
        assert!(
            cidr.metadata
                .finalizers
                .contains(&SERVICE_CIDR_FINALIZER.to_owned())
        );

        // 2. Mark Ready=True.
        let cidr = match plan_service_cidr(&cidr, &[], now) {
            ServiceCidrAction::UpdateStatus {
                cidr: c,
                requeue: false,
            } => c,
            other => panic!("expected UpdateStatus Ready=True, got {other:?}"),
        };
        assert_eq!(plan_service_cidr(&cidr, &[], now), ServiceCidrAction::NoOp);

        // 3. Delete while an IPAddress is still inside the CIDR -> Ready=False, requeue.
        let mut deleting = cidr;
        deleting.metadata.deletion_timestamp = Some(now);
        let active_ips = vec!["10.96.0.5".to_owned()];
        let deleting = match plan_service_cidr(&deleting, &active_ips, now) {
            ServiceCidrAction::UpdateStatus {
                cidr: c,
                requeue: true,
            } => c,
            other => panic!("expected UpdateStatus Ready=False requeue, got {other:?}"),
        };
        assert_eq!(
            plan_service_cidr(&deleting, &active_ips, now),
            ServiceCidrAction::WaitForDrain
        );

        // 4. Once IPAddress is deleted, finalizer is removed.
        let cleaned = match plan_service_cidr(&deleting, &["10.97.0.5".to_owned()], now) {
            ServiceCidrAction::RemoveFinalizer(c) => c,
            other => panic!("expected RemoveFinalizer, got {other:?}"),
        };
        assert!(cleaned.metadata.finalizers.is_empty());
    }
}
