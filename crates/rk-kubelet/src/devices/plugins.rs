//! [`DevicePlugins`] over the live registry: each call dials the resource's
//! plugin socket and is bounded by [`PLUGIN_CALL_TIMEOUT`].

use rk_device_plugin::api::{
    ALLOCATE, AllocateRequest, AllocateResponse, ContainerAllocateRequest,
    ContainerAllocateResponse, ContainerPreferredAllocationRequest, GET_PREFERRED_ALLOCATION,
    PRE_START_CONTAINER, PreStartContainerRequest, PreStartContainerResponse,
    PreferredAllocationRequest, PreferredAllocationResponse,
};

use super::{DeviceCall, DevicePlugins, PLUGIN_CALL_TIMEOUT, PluginResource, unregistered};

impl DevicePlugins for rk_device_plugin::DevicePluginManager {
    fn resource(&self, name: &str) -> Option<PluginResource> {
        let view = rk_device_plugin::DevicePluginManager::resource(self, name)?;
        Some(PluginResource {
            healthy: view.healthy_ids().map(str::to_owned).collect(),
            unhealthy: view.unhealthy_ids().map(str::to_owned).collect(),
            capacity: view.capacity(),
            usable: view.usable(),
            preferred_allocation: view.options.get_preferred_allocation_available,
            pre_start_required: view.options.pre_start_required,
        })
    }

    fn preferred<'a>(
        &'a self,
        resource: &'a str,
        req: ContainerPreferredAllocationRequest,
    ) -> DeviceCall<'a, Vec<String>> {
        Box::pin(async move {
            let ch = self
                .channel(resource)
                .ok_or_else(|| unregistered(resource))?;
            let req = PreferredAllocationRequest {
                container_requests: vec![req],
            };
            let resp: PreferredAllocationResponse = ch
                .unary(GET_PREFERRED_ALLOCATION, &req, PLUGIN_CALL_TIMEOUT)
                .await
                .map_err(|e| e.to_string())?;
            Ok(resp
                .container_responses
                .into_iter()
                .next()
                .map(|r| r.device_ids)
                .unwrap_or_default())
        })
    }

    fn allocate<'a>(
        &'a self,
        resource: &'a str,
        ids: Vec<String>,
    ) -> DeviceCall<'a, ContainerAllocateResponse> {
        Box::pin(async move {
            let ch = self
                .channel(resource)
                .ok_or_else(|| unregistered(resource))?;
            let req = AllocateRequest {
                container_requests: vec![ContainerAllocateRequest { devices_ids: ids }],
            };
            let resp: AllocateResponse = ch
                .unary(ALLOCATE, &req, PLUGIN_CALL_TIMEOUT)
                .await
                .map_err(|e| e.to_string())?;
            let n = resp.container_responses.len();
            let mut it = resp.container_responses.into_iter();
            match (it.next(), n) {
                (Some(one), 1) => Ok(one),
                _ => Err(format!(
                    "plugin returned {n} container responses for 1 request"
                )),
            }
        })
    }

    fn resource_names(&self) -> Vec<String> {
        self.resources().into_iter().map(|v| v.name).collect()
    }

    fn changes(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        Some(rk_device_plugin::DevicePluginManager::changes(self))
    }

    fn pre_start<'a>(&'a self, resource: &'a str, ids: Vec<String>) -> DeviceCall<'a, ()> {
        Box::pin(async move {
            let ch = self
                .channel(resource)
                .ok_or_else(|| unregistered(resource))?;
            let req = PreStartContainerRequest { devices_ids: ids };
            let _: PreStartContainerResponse = ch
                .unary(PRE_START_CONTAINER, &req, PLUGIN_CALL_TIMEOUT)
                .await
                .map_err(|e| e.to_string())?;
            Ok(())
        })
    }
}
