//! Group/version/kind identity types.

/// Owned Kubernetes Group/Version/Kind identity.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Gvk {
    /// API group; the empty string denotes the core (`""`) group.
    pub group: String,
    /// API version such as `"v1"` or `"v1beta1"`.
    pub version: String,
    /// Resource kind such as `"Deployment"`.
    pub kind: String,
}

impl Gvk {
    /// Creates an owned GVK from string-like components.
    #[must_use]
    pub fn new(
        group: impl Into<String>,
        version: impl Into<String>,
        kind: impl Into<String>,
    ) -> Self {
        Self {
            group: group.into(),
            version: version.into(),
            kind: kind.into(),
        }
    }

    /// Returns a borrowed view of this GVK.
    #[must_use]
    pub fn as_ref(&self) -> GvkRef<'_> {
        GvkRef {
            group: &self.group,
            version: &self.version,
            kind: &self.kind,
        }
    }
}

impl<'a> From<&'a Gvk> for GvkRef<'a> {
    fn from(value: &'a Gvk) -> Self {
        value.as_ref()
    }
}

/// Borrowed Kubernetes Group/Version/Kind identity used as a lookup key.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GvkRef<'a> {
    /// API group; the empty string denotes the core group.
    pub group: &'a str,
    /// API version such as `"v1"`.
    pub version: &'a str,
    /// Resource kind such as `"Pod"`.
    pub kind: &'a str,
}

impl<'a> GvkRef<'a> {
    /// Creates a borrowed GVK reference.
    #[must_use]
    pub const fn new(group: &'a str, version: &'a str, kind: &'a str) -> Self {
        Self {
            group,
            version,
            kind,
        }
    }

    /// Converts this borrowed view into an owned [`Gvk`].
    #[must_use]
    pub fn to_owned_gvk(self) -> Gvk {
        Gvk::new(self.group, self.version, self.kind)
    }
}

impl From<GvkRef<'_>> for Gvk {
    fn from(value: GvkRef<'_>) -> Self {
        value.to_owned_gvk()
    }
}
