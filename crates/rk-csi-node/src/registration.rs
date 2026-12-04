//! Kubelet plugin registration API (`k8s.io/kubelet/pkg/apis/pluginregistration/v1`,
//! proto package `pluginregistration`), served by every plugin's registration
//! socket in `plugins_registry` (e.g. stock `node-driver-registrar`).

use crate::proto_message;

/// `/pluginregistration.Registration/GetInfo`.
pub const REGISTRATION_GET_INFO: &str = "/pluginregistration.Registration/GetInfo";
/// `/pluginregistration.Registration/NotifyRegistrationStatus`.
pub const REGISTRATION_NOTIFY_STATUS: &str =
    "/pluginregistration.Registration/NotifyRegistrationStatus";

/// `PluginInfo.type` for CSI drivers.
pub const CSI_PLUGIN_TYPE: &str = "CSIPlugin";
/// `PluginInfo.type` for device plugins (not handled by this crate).
pub const DEVICE_PLUGIN_TYPE: &str = "DevicePlugin";
/// `PluginInfo.type` for DRA kubelet plugins (not handled by this crate).
pub const DRA_PLUGIN_TYPE: &str = "DRAPlugin";

proto_message! {
    /// `InfoRequest {}`.
    InfoRequest {}
}

proto_message! {
    /// `PluginInfo`.
    PluginInfo {
        /// Plugin type ([`CSI_PLUGIN_TYPE`]).
        1 => r#type: String = string,
        /// Plugin (CSI driver) name.
        2 => name: String = string,
        /// Service endpoint (CSI UDS path); empty means "this socket".
        3 => endpoint: String = string,
        /// Supported API versions (`["1.0.0"]` for CSI v1).
        4 => supported_versions: Vec<String> = strings,
    }
}

proto_message! {
    /// `RegistrationStatus`.
    RegistrationStatus {
        /// Whether the kubelet accepted the plugin.
        1 => plugin_registered: bool = boolean,
        /// Rejection reason.
        2 => error: String = string,
    }
}

proto_message! {
    /// `RegistrationStatusResponse {}`.
    RegistrationStatusResponse {}
}

/// Picks the highest supported CSI version with major version `1` from a
/// plugin's `supported_versions` (accepting `1`, `1.x`, `1.x.y`, with an
/// optional `v` prefix), mirroring upstream `highestSupportedVersion`.
#[must_use]
pub fn highest_supported_csi_version(versions: &[String]) -> Option<(u32, u32, u32)> {
    versions
        .iter()
        .filter_map(|v| parse_version(v))
        .filter(|&(major, _, _)| major == 1)
        .max()
}

fn parse_version(v: &str) -> Option<(u32, u32, u32)> {
    let v = v.trim();
    let v = v.strip_prefix('v').unwrap_or(v);
    let mut parts = v.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().map_or(Some(0), |p| p.parse().ok())?;
    let patch = parts.next().map_or(Some(0), |p| p.parse().ok())?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Message;

    #[test]
    fn plugin_info_roundtrip() {
        let info = PluginInfo {
            r#type: CSI_PLUGIN_TYPE.into(),
            name: "hostpath.csi.k8s.io".into(),
            endpoint: "/var/lib/kubelet/plugins/hostpath/csi.sock".into(),
            supported_versions: vec!["1.0.0".into()],
        };
        assert_eq!(PluginInfo::decode(&info.encode_to_vec()).unwrap(), info);
    }

    #[test]
    fn version_selection() {
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            highest_supported_csi_version(&v(&["1.0.0"])),
            Some((1, 0, 0))
        );
        assert_eq!(
            highest_supported_csi_version(&v(&["0.3.0", "v1.2", "1.10.1"])),
            Some((1, 10, 1))
        );
        assert_eq!(highest_supported_csi_version(&v(&["0.3.0", "2.0.0"])), None);
        assert_eq!(highest_supported_csi_version(&v(&["garbage", "1.x"])), None);
        assert_eq!(highest_supported_csi_version(&[]), None);
    }
}
