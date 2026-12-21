//! Portable Kubernetes `mountPropagation` enum and authorization policy.

#![forbid(unsafe_code)]

/// Mount propagation, applied recursively (`MS_REC`), mapped from the
/// Kubernetes `mountPropagation` field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Propagation {
    /// `rprivate` — Kubernetes `None` (default).
    #[default]
    RPrivate,
    /// `rslave` — Kubernetes `HostToContainer`.
    RSlave,
    /// `rshared` — Kubernetes `Bidirectional` (CSI node plugins such as
    /// SeaweedFS).
    RShared,
}

/// Kubernetes `volumeMounts[].mountPropagation` (`core/v1.MountPropagationMode`),
/// the single mapping shared by the kubelet, its runtime adapters and
/// `rustkube-rt`. [`Self::propagation`] is the recursive kernel propagation
/// type each mode is published with:
///
/// | Kubernetes | [`Propagation`] | host -> container | container -> host |
/// | :--- | :--- | :---: | :---: |
/// | `None` (default) | [`Propagation::RPrivate`] | no | no |
/// | `HostToContainer` | [`Propagation::RSlave`] | yes | no |
/// | `Bidirectional` | [`Propagation::RShared`] | yes | yes |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MountPropagation {
    /// `None`: private binds, nothing propagates either way.
    #[default]
    None,
    /// `HostToContainer`: host mounts beneath the source propagate into the
    /// container; mounts made in the container never reach the host.
    HostToContainer,
    /// `Bidirectional`: as `HostToContainer`, and mounts made in the
    /// container beneath the volume propagate back to the host (CSI node
    /// plugins, FUSE mounters).
    Bidirectional,
}

impl MountPropagation {
    /// Parses the API value; an unset or empty field is `None` (the
    /// upstream default). Values are case-sensitive, like the API enum.
    #[must_use]
    pub fn parse(v: Option<&str>) -> Option<Self> {
        match v {
            None | Some("" | "None") => Some(Self::None),
            Some("HostToContainer") => Some(Self::HostToContainer),
            Some("Bidirectional") => Some(Self::Bidirectional),
            Some(_) => None,
        }
    }

    /// The API spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::HostToContainer => "HostToContainer",
            Self::Bidirectional => "Bidirectional",
        }
    }

    /// The recursive kernel propagation type of the published bind.
    #[must_use]
    pub const fn propagation(self) -> Propagation {
        match self {
            Self::None => Propagation::RPrivate,
            Self::HostToContainer => Propagation::RSlave,
            Self::Bidirectional => Propagation::RShared,
        }
    }

    /// Wire code (`0` / `1` / `2`), the CRI `MountPropagation` numbering.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::HostToContainer => 1,
            Self::Bidirectional => 2,
        }
    }

    /// Inverse of [`Self::code`]; unknown codes are `None` (fail closed).
    #[must_use]
    pub const fn from_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::None),
            1 => Some(Self::HostToContainer),
            2 => Some(Self::Bidirectional),
            _ => None,
        }
    }

    /// Authorizes `self` per upstream Kubernetes (`pkg/kubelet/kubelet_pods.go:468`
    /// & KEP-127 user namespaces) on Linux, and fails closed for any propagating
    /// mode on non-Linux hosts (which have no Linux mount-namespace propagation):
    /// * `None` (`rprivate`): always allowed;
    /// * `HostToContainer` (`rslave`): allowed on Linux except in pods with
    ///   `hostUsers: false`; rejected on non-Linux hosts;
    /// * `Bidirectional` (`rshared`): requires Linux, `securityContext.privileged: true`,
    ///   a writable mount, and `hostUsers: true`.
    ///
    /// # Errors
    /// The violated rule.
    pub const fn authorize(
        self,
        privileged: bool,
        read_only: bool,
        user_namespaced: bool,
    ) -> Result<(), &'static str> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (privileged, read_only, user_namespaced);
            return match self {
                Self::None => Ok(()),
                Self::HostToContainer | Self::Bidirectional => {
                    Err("is not supported on non-Linux hosts")
                }
            };
        }
        #[cfg(target_os = "linux")]
        match self {
            Self::Bidirectional if !privileged => Err(
                "is available only to privileged containers (late host submounts cannot be hardened with nodev,nosuid/ro,noexec)",
            ),
            Self::Bidirectional if read_only => Err(
                "is not allowed on a read-only mount (submounts propagated in later would not be read-only)",
            ),
            Self::HostToContainer | Self::Bidirectional if user_namespaced => Err(
                "is not allowed in a pod with hostUsers: false (submounts propagated in later would not be idmapped)",
            ),
            Self::None | Self::HostToContainer | Self::Bidirectional => Ok(()),
        }
    }
}
