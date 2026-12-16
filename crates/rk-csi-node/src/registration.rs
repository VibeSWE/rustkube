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

/// A version parsed with Kubernetes `version.ParseGeneric` semantics
/// (apimachinery v0.37.3 `pkg/util/version`): two or more dot-separated
/// numeric components (the first without a leading zero), optionally
/// preceded by whitespace and a `v`, followed by uninterpreted data such as
/// build metadata (`1.2.0+vendor.1` is `1.2.0`). Ordered as upstream's
/// `compareInternal` for generic versions: component by component, a
/// missing component counting as zero (`1.2` equals `1.2.0`; `1.2.1` is
/// newer). Stored without trailing zero components, so the derived
/// equality and order are exactly that comparison.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CsiVersion(Vec<u64>);

impl CsiVersion {
    /// Parses `v` as `version.ParseGeneric` does; `None` where it fails.
    #[must_use]
    pub fn parse_generic(v: &str) -> Option<Self> {
        // `^\s*v?([0-9]+(?:\.[0-9]+)*)(.*)*$`, where RE2's `\s` is ASCII
        // whitespace and `.` never matches a newline.
        let rest = v.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let rest = rest.strip_prefix('v').unwrap_or(rest);
        let mut components = Vec::new();
        let mut tail = rest;
        loop {
            let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
            let (number, after) = tail.split_at(digits);
            if number.is_empty() {
                // The first component is mandatory; a dot followed by no
                // digit belongs to the uninterpreted tail.
                if components.is_empty() {
                    return None;
                }
                break;
            }
            if components.is_empty() && number.len() > 1 && number.starts_with('0') {
                return None;
            }
            components.push(number.parse::<u64>().ok()?);
            tail = after;
            match tail.strip_prefix('.') {
                Some(next) if next.bytes().next().is_some_and(|b| b.is_ascii_digit()) => {
                    tail = next;
                }
                _ => break,
            }
        }
        if components.len() < 2 || tail.contains('\n') {
            return None;
        }
        while components.last() == Some(&0) {
            components.pop();
        }
        Some(Self(components))
    }

    /// The major version (`0` for an all-zero version).
    #[must_use]
    pub fn major(&self) -> u64 {
        self.0.first().copied().unwrap_or(0)
    }
}

/// Kubernetes `version.HighestSupportedVersion` (used by v1.37.3
/// `csi_plugin.go` `validateVersions` for admission and for ordering a
/// duplicate registration): the highest entry of `supported_versions` that
/// parses with [`CsiVersion::parse_generic`] and has major version at most
/// `1`; `None` when there is none or the highest is not `1.x` (CSI `0.x` is
/// unsupported since Kubernetes v1.17). Unparsable entries are skipped, so a
/// mixed list such as `["1.0.0", "1.2.0+vendor.1"]` is `1.2.0`.
#[must_use]
pub fn highest_supported_csi_version(versions: &[String]) -> Option<CsiVersion> {
    let highest = versions
        .iter()
        .filter_map(|v| CsiVersion::parse_generic(v))
        .filter(|v| v.major() <= 1)
        .max()?;
    (highest.major() == 1).then_some(highest)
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
        let h = |s: &[&str]| highest_supported_csi_version(&v(s));
        let g = |s: &str| CsiVersion::parse_generic(s).expect(s);
        assert_eq!(h(&["1.0.0"]), Some(g("1.0.0")));
        assert_eq!(h(&["0.3.0", "v1.2", "1.10.1"]), Some(g("1.10.1")));
        assert_eq!(h(&["0.3.0", "2.0.0"]), None);
        assert_eq!(h(&["garbage", "1.x"]), None);
        assert_eq!(h(&[]), None);
        // F-321-A2-4-R9-3-R10: ParseGeneric keeps the numeric prefix and
        // ignores trailing build metadata, in any list position.
        assert_eq!(h(&["1.0.0", "1.2.0+vendor.1"]), Some(g("1.2.0")));
        assert_eq!(h(&["1.2.0+vendor.1", "1.0.0"]), Some(g("1.2")));
        assert_eq!(h(&["1.3.0-rc.1", "1.2.9"]), Some(g("1.3")));
        assert_eq!(h(&["1.2.0.1", "1.2.0"]), Some(g("1.2.0.1")));
        assert_eq!(h(&[" v1.4.0 ", "1.1.0"]), Some(g("1.4")));
        assert_eq!(h(&["0.3.0"]), None, "highest must be 1.x");
        assert_eq!(h(&["1", "1.1.0"]), Some(g("1.1")), "one component fails");
    }

    #[test]
    fn parse_generic_matches_apimachinery() {
        let p = CsiVersion::parse_generic;
        // Numeric component comparison, not lexical.
        assert!(p("1.10.0") > p("1.9.0"));
        assert!(p("1.2.1") > p("1.2"));
        assert_eq!(p("1.2"), p("1.2.0"));
        assert_eq!(
            p("1.02.0"),
            p("1.2.0"),
            "only the first component is zero-checked"
        );
        assert_eq!(p("1.2.0+vendor.1"), p("1.2.0"));
        assert_eq!(p("1.2a.3"), p("1.2"), "a non-digit ends the numbers");
        assert_eq!(p("1.2."), p("1.2"));
        assert_eq!(p("0.0"), p("0.0.0"));
        assert_eq!(p("01.2"), None);
        assert_eq!(p("1"), None);
        assert_eq!(p("V1.2"), None);
        assert_eq!(p(".1.2"), None);
        assert_eq!(p("1.2\nx"), None);
        assert_eq!(p("1.18446744073709551616"), None, "overflow");
        assert_eq!(p("1.2").map(|v| v.major()), Some(1));
    }
}
