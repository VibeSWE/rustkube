//! Compact `u16` RBAC verb bitset ([`VerbMask`]).
//!
//! The fifteen verbs Kubernetes itself authorizes plus the `*` wildcard fit in
//! exactly 16 bits. Custom verbs (non-resource `post` / `put`, CRD verbs, …) are
//! not representable here and are matched by interned symbol instead, so
//! matching stays upstream-exact for every verb string.

/// Compact bitset of well-known RBAC verbs (`u16`, one bit per verb).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerbMask(pub u16);

const _: () = assert!(core::mem::size_of::<VerbMask>() == 2);

impl VerbMask {
    /// No verbs.
    pub const EMPTY: Self = Self(0);
    /// `get`.
    pub const GET: Self = Self(1 << 0);
    /// `list`.
    pub const LIST: Self = Self(1 << 1);
    /// `watch`.
    pub const WATCH: Self = Self(1 << 2);
    /// `create`.
    pub const CREATE: Self = Self(1 << 3);
    /// `update`.
    pub const UPDATE: Self = Self(1 << 4);
    /// `patch`.
    pub const PATCH: Self = Self(1 << 5);
    /// `delete`.
    pub const DELETE: Self = Self(1 << 6);
    /// `deletecollection`.
    pub const DELETECOLLECTION: Self = Self(1 << 7);
    /// `proxy`.
    pub const PROXY: Self = Self(1 << 8);
    /// `impersonate`.
    pub const IMPERSONATE: Self = Self(1 << 9);
    /// `bind`.
    pub const BIND: Self = Self(1 << 10);
    /// `escalate`.
    pub const ESCALATE: Self = Self(1 << 11);
    /// `use`.
    pub const USE: Self = Self(1 << 12);
    /// `approve`.
    pub const APPROVE: Self = Self(1 << 13);
    /// `sign`.
    pub const SIGN: Self = Self(1 << 14);
    /// `*` (`rbacv1.VerbAll`): matches every verb, including custom ones.
    pub const ALL: Self = Self(1 << 15);

    /// Maps a well-known verb (or `*`) to its bit; `None` for custom verbs.
    #[must_use]
    pub fn from_verb(verb: &str) -> Option<Self> {
        Some(match verb {
            "get" => Self::GET,
            "list" => Self::LIST,
            "watch" => Self::WATCH,
            "create" => Self::CREATE,
            "update" => Self::UPDATE,
            "patch" => Self::PATCH,
            "delete" => Self::DELETE,
            "deletecollection" => Self::DELETECOLLECTION,
            "proxy" => Self::PROXY,
            "impersonate" => Self::IMPERSONATE,
            "bind" => Self::BIND,
            "escalate" => Self::ESCALATE,
            "use" => Self::USE,
            "approve" => Self::APPROVE,
            "sign" => Self::SIGN,
            "*" => Self::ALL,
            _ => return None,
        })
    }

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Set union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// `true` if any bit is shared.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// `true` if every bit of `other` is set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// `true` if no bit is set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The bits a rule must intersect to allow a request for `verb`:
    /// the verb's own bit (if well-known) plus [`VerbMask::ALL`].
    #[must_use]
    pub fn request_mask(verb: &str) -> Self {
        match Self::from_verb(verb) {
            Some(bit) => bit.union(Self::ALL),
            None => Self::ALL,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::VerbMask;

    #[test]
    fn every_known_verb_has_a_distinct_bit() {
        let verbs = [
            "get",
            "list",
            "watch",
            "create",
            "update",
            "patch",
            "delete",
            "deletecollection",
            "proxy",
            "impersonate",
            "bind",
            "escalate",
            "use",
            "approve",
            "sign",
            "*",
        ];
        let mut acc = VerbMask::EMPTY;
        for v in verbs {
            let bit = VerbMask::from_verb(v).unwrap();
            assert_eq!(bit.bits().count_ones(), 1, "{v}");
            assert!(!acc.intersects(bit), "{v} reuses a bit");
            acc = acc.union(bit);
        }
        assert_eq!(acc.bits(), u16::MAX);
        assert_eq!(VerbMask::from_verb("post"), None);
        assert_eq!(VerbMask::from_verb("GET"), None);
    }

    #[test]
    fn request_mask_always_includes_wildcard() {
        assert!(VerbMask::request_mask("get").contains(VerbMask::GET.union(VerbMask::ALL)));
        assert_eq!(VerbMask::request_mask("post"), VerbMask::ALL);
        assert_eq!(VerbMask::request_mask("*"), VerbMask::ALL);
        assert!(VerbMask::EMPTY.is_empty());
    }
}
