//! Borrowed, zero-copy authorization request attributes and [`Decision`].

use crate::SYSTEM_MASTERS;

/// Authorization decision (upstream `authorizer.Decision`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Decision {
    /// Explicitly denied; stops an authorizer chain.
    Deny = 0,
    /// No opinion; the next authorizer in the chain is consulted. A chain whose
    /// authorizers all return `NoOpinion` denies (default-deny).
    NoOpinion = 1,
    /// Explicitly allowed; stops an authorizer chain.
    Allow = 2,
}

const _: () = assert!(core::mem::size_of::<Decision>() == 1);

impl Decision {
    /// `true` only for [`Decision::Allow`].
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Authenticated user attributes evaluated by RBAC (upstream `user.Info`).
#[derive(Clone, Copy, Debug)]
pub struct UserInfo<'a> {
    /// Username (`alice`, `system:serviceaccount:ns:sa`, `system:node:n1`, …).
    pub name: &'a str,
    /// Group memberships, exactly as produced by authentication.
    pub groups: &'a [String],
}

const _: () = assert!(core::mem::size_of::<UserInfo<'static>>() <= 32);

impl<'a> UserInfo<'a> {
    /// Builds user attributes from a name and group list.
    #[must_use]
    pub const fn new(name: &'a str, groups: &'a [String]) -> Self {
        Self { name, groups }
    }

    /// `true` if the user is a member of `group`.
    #[must_use]
    pub fn in_group(&self, group: &str) -> bool {
        self.groups.iter().any(|g| g == group)
    }

    /// `true` if the user is a member of `system:masters` (RBAC bypass).
    #[must_use]
    pub fn is_privileged(&self) -> bool {
        self.in_group(SYSTEM_MASTERS)
    }
}

/// Resource request attributes (upstream `AttributesRecord` with
/// `ResourceRequest = true`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ResourceAttrs<'a> {
    /// API group (`""` for the legacy core group).
    pub group: &'a str,
    /// Plural resource (`pods`).
    pub resource: &'a str,
    /// Subresource (`log`, `status`, …) or `""`.
    pub subresource: &'a str,
    /// Object name or `""` (list / watch / create / deletecollection).
    pub name: &'a str,
}

const _: () = assert!(core::mem::size_of::<ResourceAttrs<'static>>() <= 64);

impl<'a> ResourceAttrs<'a> {
    /// Resource attributes with no subresource and no name.
    #[must_use]
    pub const fn new(group: &'a str, resource: &'a str) -> Self {
        Self {
            group,
            resource,
            subresource: "",
            name: "",
        }
    }

    /// Sets the subresource.
    #[must_use]
    pub const fn subresource(mut self, subresource: &'a str) -> Self {
        self.subresource = subresource;
        self
    }

    /// Sets the object name.
    #[must_use]
    pub const fn name(mut self, name: &'a str) -> Self {
        self.name = name;
        self
    }
}

/// What a request targets.
#[derive(Clone, Copy, Debug)]
pub enum Target<'a> {
    /// A resource request (`/api/...`, `/apis/...`).
    Resource(ResourceAttrs<'a>),
    /// A non-resource URL request (`/healthz`, `/metrics`, `/apis`, …).
    NonResource {
        /// Request path.
        path: &'a str,
    },
}

/// One authorization request (upstream `authorizer.Attributes`).
#[derive(Clone, Copy, Debug)]
pub struct AuthzRequest<'a> {
    /// Requesting user.
    pub user: UserInfo<'a>,
    /// Request verb (`get`, `list`, `watch`, `create`, …, or `post` / `put` for
    /// non-resource URLs).
    pub verb: &'a str,
    /// Request namespace, or `""` for cluster-scoped and non-resource requests.
    pub namespace: &'a str,
    /// Resource or non-resource target.
    pub target: Target<'a>,
}

const _: () = assert!(core::mem::size_of::<AuthzRequest<'static>>() <= 128);

impl<'a> AuthzRequest<'a> {
    /// A resource request.
    #[must_use]
    pub const fn resource(
        user: UserInfo<'a>,
        verb: &'a str,
        namespace: &'a str,
        attrs: ResourceAttrs<'a>,
    ) -> Self {
        Self {
            user,
            verb,
            namespace,
            target: Target::Resource(attrs),
        }
    }

    /// A non-resource URL request (always cluster-scoped).
    #[must_use]
    pub const fn non_resource(user: UserInfo<'a>, verb: &'a str, path: &'a str) -> Self {
        Self {
            user,
            verb,
            namespace: "",
            target: Target::NonResource { path },
        }
    }

    /// `true` for resource requests.
    #[must_use]
    pub const fn is_resource_request(&self) -> bool {
        matches!(self.target, Target::Resource(_))
    }
}
