//! Linux POSIX ACL extended attributes: decoding the kernel's
//! `system.posix_acl_{access,default}` xattr format and predicting, per
//! `acl(5)` (kernel `posix_acl_create_masq`), exactly what `mkdir(2)` below a
//! directory carrying a default ACL produces.
//!
//! Used only to detect a parent default ACL that would strip requested bits,
//! and then to *prove* that a just-created directory is exactly what an
//! owner-read-only (`0400`) `mkdir(2)` below it produces (and not anything
//! swapped in) before the requested mode is re-applied (see
//! `crate::resolve`).

#![forbid(unsafe_code)]

use rustix::fd::BorrowedFd;
use rustix::fs;

use crate::error::Errno;

/// Access ACL xattr name.
pub(crate) const ACCESS: &str = "system.posix_acl_access";
/// Default ACL xattr name (directories only).
pub(crate) const DEFAULT: &str = "system.posix_acl_default";

/// `POSIX_ACL_XATTR_VERSION`.
const XATTR_VERSION: u32 = 2;
/// Size of one serialized `posix_acl_xattr_entry` (`tag: u16, perm: u16, id: u32`).
const ENTRY_LEN: usize = 8;
/// Largest ACL xattr read (511 entries); a larger one is treated as
/// unreadable, which only ever makes the caller leave a directory alone.
const MAX_XATTR_LEN: usize = 4 + 511 * ENTRY_LEN;

/// `ACL_USER_OBJ`.
pub(crate) const USER_OBJ: u16 = 0x01;
/// `ACL_USER`.
pub(crate) const USER: u16 = 0x02;
/// `ACL_GROUP_OBJ`.
pub(crate) const GROUP_OBJ: u16 = 0x04;
/// `ACL_GROUP`.
pub(crate) const GROUP: u16 = 0x08;
/// `ACL_MASK`.
pub(crate) const MASK: u16 = 0x10;
/// `ACL_OTHER`.
pub(crate) const OTHER: u16 = 0x20;

/// `ACL_READ | ACL_WRITE | ACL_EXECUTE`.
const PERM_MASK: u16 = 0o7;

/// One ACL entry. Field order gives the kernel's canonical sort order
/// (by tag, then id).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Entry {
    /// `ACL_*` tag.
    pub(crate) tag: u16,
    /// Qualifier (`ACL_UNDEFINED_ID` for the `*_OBJ`, `MASK` and `OTHER` tags).
    pub(crate) id: u32,
    /// `rwx` bits (`0..=7`).
    pub(crate) perm: u16,
}

/// A decoded, canonically sorted ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Acl(pub(crate) Vec<Entry>);

/// Decodes a `system.posix_acl_*` xattr value. `None` for any malformed
/// value (wrong version, truncated entry, unknown tag, perm above `rwx`).
pub(crate) fn parse(bytes: &[u8]) -> Option<Acl> {
    let (version, body) = bytes.split_first_chunk::<4>()?;
    if u32::from_le_bytes(*version) != XATTR_VERSION {
        return None;
    }
    let chunks = body.chunks_exact(ENTRY_LEN);
    if !chunks.remainder().is_empty() {
        return None;
    }
    let mut entries = Vec::with_capacity(body.len() / ENTRY_LEN);
    for chunk in chunks {
        let (tag, rest) = chunk.split_first_chunk::<2>()?;
        let (perm, rest) = rest.split_first_chunk::<2>()?;
        let (id, _) = rest.split_first_chunk::<4>()?;
        let tag = u16::from_le_bytes(*tag);
        let perm = u16::from_le_bytes(*perm);
        if !matches!(tag, USER_OBJ | USER | GROUP_OBJ | GROUP | MASK | OTHER) || perm > PERM_MASK {
            return None;
        }
        entries.push(Entry {
            tag,
            id: u32::from_le_bytes(*id),
            perm,
        });
    }
    entries.sort_unstable();
    Some(Acl(entries))
}

/// Reads and decodes the ACL xattr `name` of the (non-`O_PATH`) fd.
/// `Ok(None)` if it has none (`ENODATA`).
///
/// # Errors
/// The kernel's errno (`EOPNOTSUPP` without ACL support, ...), or `EINVAL`
/// for a value that does not decode.
pub(crate) fn read(fd: BorrowedFd<'_>, name: &str) -> Result<Option<Acl>, Errno> {
    let mut buf = vec![0_u8; MAX_XATTR_LEN];
    match fs::fgetxattr(fd, name, &mut buf) {
        Ok(len) => buf.get(..len).and_then(parse).map(Some).ok_or(Errno::INVAL),
        Err(Errno::NODATA) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// What `mkdir(parent, mode)` creates below a parent whose default ACL is
/// `default`, with the umask ignored as the kernel does whenever a default
/// ACL exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Inherited {
    /// The child's `rwx` mode bits (`0o777` subset of `mode`).
    pub(crate) perm_bits: u32,
    /// The child's access ACL; `None` when it is equivalent to the mode bits
    /// (the kernel then stores none).
    pub(crate) access: Option<Acl>,
}

/// `posix_acl_create_masq` (`acl(5)` "object creation and default ACLs"):
/// owner bits are masked by `ACL_USER_OBJ`, other bits by `ACL_OTHER`, and
/// group bits by `ACL_MASK` if present, else by `ACL_GROUP_OBJ`; the same
/// entries of the inherited access ACL are masked by `mode` in turn. `None`
/// for an ACL the kernel would reject (`EIO`: no `USER_OBJ`, `OTHER`, or
/// group-class entry).
pub(crate) fn inherit(default: &Acl, mode: u32) -> Option<Inherited> {
    let mut mode = u16::try_from(mode & 0o777).ok()?;
    let mut access = default.0.clone();
    let (mut user_obj, mut other, mut extended) = (false, false, false);
    let (mut group_obj, mut mask) = (None, None);
    for (i, entry) in access.iter_mut().enumerate() {
        match entry.tag {
            USER_OBJ => {
                user_obj = true;
                entry.perm &= (mode >> 6) & PERM_MASK;
                mode &= (entry.perm << 6) | !0o700;
            }
            USER | GROUP => extended = true,
            GROUP_OBJ => group_obj = Some(i),
            MASK => {
                mask = Some(i);
                extended = true;
            }
            OTHER => {
                other = true;
                entry.perm &= mode & PERM_MASK;
                mode &= entry.perm | !0o007;
            }
            _ => return None,
        }
    }
    if !user_obj || !other {
        return None;
    }
    let group_class = access.get_mut(mask.or(group_obj)?)?;
    group_class.perm &= (mode >> 3) & PERM_MASK;
    mode &= (group_class.perm << 3) | !0o070;
    Some(Inherited {
        perm_bits: u32::from(mode & 0o777),
        access: extended.then_some(Acl(access)),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{Acl, Entry, GROUP, GROUP_OBJ, MASK, OTHER, USER_OBJ, inherit, parse};

    const UNDEF: u32 = u32::MAX;

    fn encode(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut v = 2_u32.to_le_bytes().to_vec();
        for &(tag, perm, id) in entries {
            v.extend_from_slice(&tag.to_le_bytes());
            v.extend_from_slice(&perm.to_le_bytes());
            v.extend_from_slice(&id.to_le_bytes());
        }
        v
    }

    fn e(tag: u16, perm: u16, id: u32) -> Entry {
        Entry { tag, id, perm }
    }

    #[test]
    fn parse_rejects_malformed_values() {
        let ok = encode(&[
            (USER_OBJ, 7, UNDEF),
            (GROUP_OBJ, 5, UNDEF),
            (OTHER, 0, UNDEF),
        ]);
        assert!(parse(&ok).is_some());
        assert!(parse(&[]).is_none());
        let mut bad_version = ok.clone();
        if let Some(b) = bad_version.first_mut() {
            *b = 1;
        }
        assert!(parse(&bad_version).is_none());
        assert!(parse(ok.get(..ok.len() - 1).unwrap()).is_none());
        assert!(parse(&encode(&[(0x40, 7, UNDEF)])).is_none());
        assert!(parse(&encode(&[(USER_OBJ, 8, UNDEF)])).is_none());
    }

    /// Astra R3's exact example: `u::rwx,g::r-x,o::---` turns a `0770`
    /// request into `0750` with no stored access ACL; `g::---` into `0700`.
    #[test]
    fn minimal_default_acl_masks_mode() {
        let acl = |g| {
            parse(&encode(&[
                (OTHER, 0, UNDEF),
                (USER_OBJ, 7, UNDEF),
                (GROUP_OBJ, g, UNDEF),
            ]))
            .unwrap()
        };
        let got = inherit(&acl(5), 0o2770).unwrap();
        assert_eq!((got.perm_bits, got.access), (0o750, None));
        let got = inherit(&acl(0), 0o770).unwrap();
        assert_eq!((got.perm_bits, got.access), (0o700, None));
        let got = inherit(&acl(7), 0o750).unwrap();
        assert_eq!((got.perm_bits, got.access), (0o750, None));
    }

    /// With `ACL_MASK` the group class follows the mask (not
    /// `ACL_GROUP_OBJ`), and the inherited access ACL is stored.
    #[test]
    fn extended_default_acl_masks_via_mask_entry() {
        let def = parse(&encode(&[
            (USER_OBJ, 7, UNDEF),
            (GROUP_OBJ, 7, UNDEF),
            (GROUP, 7, 1234),
            (MASK, 5, UNDEF),
            (OTHER, 5, UNDEF),
        ]))
        .unwrap();
        let got = inherit(&def, 0o770).unwrap();
        assert_eq!(got.perm_bits, 0o750);
        assert_eq!(
            got.access,
            Some(Acl(vec![
                e(USER_OBJ, 7, UNDEF),
                e(GROUP_OBJ, 7, UNDEF),
                e(GROUP, 7, 1234),
                e(MASK, 5, UNDEF),
                e(OTHER, 0, UNDEF),
            ]))
        );
        let no_group_class = parse(&encode(&[(USER_OBJ, 7, UNDEF), (OTHER, 0, UNDEF)])).unwrap();
        assert!(inherit(&no_group_class, 0o770).is_none());
    }
}
