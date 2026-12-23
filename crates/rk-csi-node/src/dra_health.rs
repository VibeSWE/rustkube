//! The optional DRA device health service
//! (`k8s.io/kubelet/pkg/apis/dra-health/{v1,v1alpha1}`, KEP-4680): a driver
//! streams the health of its devices to the kubelet. Both versions have the
//! same messages.

use crate::proto_message;

/// `PluginInfo.supported_versions` token for `dra-health/v1`.
pub const DRA_HEALTH_V1_SERVICE: &str = "v1.DRAResourceHealth";
/// `PluginInfo.supported_versions` token for `dra-health/v1alpha1`.
pub const DRA_HEALTH_V1ALPHA1_SERVICE: &str = "v1alpha1.DRAResourceHealth";

/// `HealthStatus.HEALTHY`.
pub const HEALTH_HEALTHY: i32 = 1;
/// `HealthStatus.UNHEALTHY`.
pub const HEALTH_UNHEALTHY: i32 = 2;

/// Version of the health service a driver serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraHealthVersion {
    /// `v1alpha1.DRAResourceHealth`.
    V1Alpha1,
    /// `v1.DRAResourceHealth`.
    V1,
}

impl DraHealthVersion {
    /// The newest version among a plugin's `supported_versions` (upstream
    /// `pickHealthService`); `None` when the driver has no health service.
    #[must_use]
    pub fn pick(supported: &[String]) -> Option<Self> {
        let has = |service: &str| supported.iter().any(|s| s == service);
        if has(DRA_HEALTH_V1_SERVICE) {
            Some(Self::V1)
        } else if has(DRA_HEALTH_V1ALPHA1_SERVICE) {
            Some(Self::V1Alpha1)
        } else {
            None
        }
    }

    /// Full gRPC method path of `NodeWatchResources`.
    #[must_use]
    pub const fn watch_method(self) -> &'static str {
        match self {
            Self::V1 => "/v1.DRAResourceHealth/NodeWatchResources",
            Self::V1Alpha1 => "/v1alpha1.DRAResourceHealth/NodeWatchResources",
        }
    }
}

proto_message! {
    /// `NodeWatchResourcesRequest {}`.
    NodeWatchResourcesRequest {}
}

proto_message! {
    /// `DeviceIdentifier`.
    DeviceIdentifier {
        /// The pool which contains the device.
        1 => pool_name: String = string,
        /// The device within the pool.
        2 => device_name: String = string,
    }
}

proto_message! {
    /// `DeviceHealth`.
    DeviceHealth {
        /// The device.
        1 => device: Option<DeviceIdentifier> = message,
        /// `HealthStatus` ([`HEALTH_HEALTHY`], [`HEALTH_UNHEALTHY`], else unknown).
        2 => health: i32 = int32,
        /// When the driver determined the health (Unix seconds).
        3 => last_updated_time: i64 = int64,
        /// Seconds the report stays valid (not positive: the kubelet's default).
        4 => health_check_timeout_seconds: i64 = int64,
        /// Details about the device's health.
        5 => message: String = string,
    }
}

proto_message! {
    /// `NodeWatchResourcesResponse`.
    NodeWatchResourcesResponse {
        /// Reported devices.
        1 => devices: Vec<DeviceHealth> = messages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Message as _;

    #[test]
    fn picks_the_newest_health_service() {
        let pick = |xs: &[&str]| {
            let xs: Vec<String> = xs.iter().map(|s| (*s).to_owned()).collect();
            DraHealthVersion::pick(&xs)
        };
        let (v1, alpha) = (DRA_HEALTH_V1_SERVICE, DRA_HEALTH_V1ALPHA1_SERVICE);
        assert_eq!(
            pick(&["v1.DRAPlugin", alpha, v1]),
            Some(DraHealthVersion::V1)
        );
        assert_eq!(pick(&[alpha]), Some(DraHealthVersion::V1Alpha1));
        assert_eq!(pick(&["v1.DRAPlugin"]), None);
    }

    /// Bytes as protoc encodes them from upstream's `api.proto`.
    #[test]
    fn report_matches_the_upstream_wire_format() {
        let report = NodeWatchResourcesResponse {
            devices: vec![DeviceHealth {
                device: Some(DeviceIdentifier {
                    pool_name: "p".to_owned(),
                    device_name: "d".to_owned(),
                }),
                health: HEALTH_UNHEALTHY,
                last_updated_time: 7,
                health_check_timeout_seconds: 30,
                message: "hot".to_owned(),
            }],
        };
        let wire = b"\x0a\x13\x0a\x06\x0a\x01p\x12\x01d\x10\x02\x18\x07\x20\x1e\x2a\x03hot";
        assert_eq!(report.encode_to_vec(), wire);
        assert_eq!(NodeWatchResourcesResponse::decode(wire).unwrap(), report);
    }
}
