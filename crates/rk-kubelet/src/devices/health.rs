//! Health of allocated plugin devices in the container status (KEP-4680,
//! upstream `ManagerImpl.UpdateAllocatedResourcesStatus` and the update
//! channel fed by `genericDeviceUpdateCallback`).
//!
//! A device is `Healthy` unless the last list its plugin sent says otherwise.
//! That list outlives the plugin: one that disconnected, was removed after its
//! grace or has not listed its devices again yet leaves the last known health
//! in place. Nothing is checkpointed: after a kubelet restart the plugins
//! register again and report afresh.

use std::collections::{BTreeMap, BTreeSet};

use rk_api_core::core_v1 as v1;
use tokio::sync::watch;

use super::{DeviceManager, State};

/// Resource → its devices last listed as not healthy.
pub(super) type Unhealthy = BTreeMap<String, BTreeSet<String>>;

impl State {
    /// The pods holding one of `devices`. Pods whose containers are all
    /// stopped count too: their final status is still to be published.
    fn holders(&self, devices: &Unhealthy) -> Vec<String> {
        self.pods
            .iter()
            .filter(|(_, containers)| {
                containers.values().flatten().any(|(resource, entry)| {
                    devices
                        .get(resource)
                        .is_some_and(|ids| entry.ids.iter().any(|id| ids.contains(id)))
                })
            })
            .map(|(uid, _)| uid.clone())
            .collect()
    }
}

impl DeviceManager {
    /// Device-plugin part of `container`'s `allocatedResourcesStatus`: one
    /// entry per resource, started or not.
    pub(crate) fn resource_health(
        &self,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> Vec<v1::ResourceStatus> {
        let st = self.lock();
        let Some(held) = st
            .pods
            .get(&pod.metadata.uid)
            .and_then(|containers| containers.get(&container.name))
        else {
            return Vec::new();
        };
        held.iter()
            .map(|(name, entry)| {
                let unhealthy = st.unhealthy.get(name);
                let mut resources: Vec<v1::ResourceHealth> = entry
                    .ids
                    .iter()
                    .map(|id| v1::ResourceHealth {
                        resource_id: id.clone(),
                        health: if unhealthy.is_some_and(|ids| ids.contains(id)) {
                            "Unhealthy"
                        } else {
                            "Healthy"
                        }
                        .to_owned(),
                        message: None,
                    })
                    .collect();
                // A stable order: the same health never looks like a new status.
                resources.sort_by(|a, b| a.resource_id.cmp(&b.resource_id));
                v1::ResourceStatus {
                    name: name.clone(),
                    resources,
                }
            })
            .collect()
    }

    /// Takes over what the plugins list now and returns the pods holding a
    /// device whose health changed.
    pub(super) fn refresh_health(&self) -> Vec<String> {
        let listed: Vec<_> = self
            .plugins
            .resource_names()
            .into_iter()
            .filter_map(|name| {
                let resource = self.plugins.resource(&name)?;
                // Registered again, but its devices are not listed yet.
                (resource.capacity > 0).then_some((name, resource.unhealthy))
            })
            .collect();
        let mut st = self.lock();
        let mut changed = Unhealthy::new();
        for (name, unhealthy) in listed {
            let now: BTreeSet<String> = unhealthy.into_iter().collect();
            let before = st.unhealthy.remove(&name).unwrap_or_default();
            let differs: BTreeSet<String> = now.symmetric_difference(&before).cloned().collect();
            if !now.is_empty() {
                st.unhealthy.insert(name.clone(), now);
            }
            if !differs.is_empty() {
                changed.insert(name, differs);
            }
        }
        if changed.is_empty() {
            return Vec::new();
        }
        st.holders(&changed)
    }

    /// Follows the plugins' device lists until `shutdown` and calls `wake`
    /// with the pods whose status changes. `switched` announces that the
    /// plugin service started or stopped, so its lists come from elsewhere.
    pub(crate) async fn follow_health(
        &self,
        mut switched: watch::Receiver<u64>,
        wake: impl Fn(&[String]),
        mut shutdown: watch::Receiver<bool>,
    ) {
        loop {
            // Subscribed before the lists are read: no change is missed.
            switched.borrow_and_update();
            let mut lists = self.plugins.changes();
            loop {
                let pods = self.refresh_health();
                if !pods.is_empty() {
                    wake(&pods);
                }
                tokio::select! {
                    () = next_change(&mut lists) => {}
                    alive = switched.changed() => {
                        if alive.is_err() {
                            return;
                        }
                        break;
                    }
                    _ = shutdown.changed() => return,
                }
            }
        }
    }
}

/// Resolves on the next change; never without a service to change anything.
async fn next_change(lists: &mut Option<watch::Receiver<u64>>) {
    if let Some(rx) = lists {
        if rx.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests;
