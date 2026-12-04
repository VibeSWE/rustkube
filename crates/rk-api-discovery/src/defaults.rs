//! `discovery.k8s.io/v1` defaulting: port of `SetDefaults_EndpointPort`
//! (Kubernetes v1.37.3); mirrors [`crate::discovery_v1::DEFAULTS`].

use crate::discovery_v1::{EndpointPort, EndpointSlice};

/// `SetDefaults_EndpointPort`: `name: ""`, `protocol: TCP`.
pub fn apply_defaults_endpoint_port(p: &mut EndpointPort) {
    p.name.get_or_insert_with(String::new);
    p.protocol.get_or_insert_with(|| "TCP".to_owned());
}

/// Every port of the slice.
pub fn apply_defaults_endpoint_slice(s: &mut EndpointSlice) {
    s.ports
        .iter_mut()
        .flatten()
        .for_each(apply_defaults_endpoint_port);
}
