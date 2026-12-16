//! `/proc/self/mountinfo` parsing (`proc(5)`), used for crash reconstruction
//! and to refuse removing directories that are still mount points.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// One mountinfo line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountEntry {
    /// Mount id.
    pub mount_id: u64,
    /// Parent mount id.
    pub parent_id: u64,
    /// `major:minor`.
    pub major_minor: String,
    /// Root of the mount within its filesystem.
    pub root: PathBuf,
    /// Mount point.
    pub mount_point: PathBuf,
    /// Per-mount options.
    pub mount_options: String,
    /// Filesystem type.
    pub fs_type: String,
    /// Mount source.
    pub source: String,
    /// Per-superblock options.
    pub super_options: String,
}

/// Decodes mountinfo octal escapes (`\040` space, `\011` tab, `\012`
/// newline, `\134` backslash, and any other `\ooo` byte) on raw bytes.
/// Fast-paths inputs without any backslash to avoid allocating an intermediate
/// buffer.
fn unescape_bytes(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !bytes.contains(&b'\\') {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            if let Some(oct) = bytes.get(i + 1..i + 4) {
                if oct.iter().all(|c| (b'0'..=b'7').contains(c)) {
                    let v = oct
                        .iter()
                        .fold(0u32, |acc, c| acc * 8 + u32::from(c - b'0'));
                    if let Ok(v) = u8::try_from(v) {
                        out.push(v);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        out.push(b);
        i += 1;
    }
    Cow::Owned(out)
}

/// A mountinfo path field as a raw (possibly non-UTF-8) path.
fn path_field(field: &[u8]) -> PathBuf {
    match unescape_bytes(field) {
        Cow::Borrowed(b) => PathBuf::from(OsStr::from_bytes(b)),
        Cow::Owned(v) => PathBuf::from(OsString::from_vec(v)),
    }
}

/// A mountinfo text field (lossy: only paths must be byte-exact). Valid
/// UTF-8 (every real field) reuses the unescaped buffer instead of copying
/// it into a second allocation; the lossy fallback is unchanged.
fn text_field(field: &[u8]) -> String {
    match unescape_bytes(field) {
        Cow::Borrowed(b) => match std::str::from_utf8(b) {
            Ok(s) => s.to_owned(),
            Err(_) => String::from_utf8_lossy(b).into_owned(),
        },
        Cow::Owned(v) => match String::from_utf8(v) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        },
    }
}

/// Encodes a path for a mountinfo line (inverse of [`unescape_bytes`]).
#[cfg(test)]
fn escape(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        match c {
            ' ' => out.push_str("\\040"),
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            '\\' => out.push_str("\\134"),
            other => out.push(other),
        }
    }
    out
}

fn parse_line(line: &[u8]) -> Option<MountEntry> {
    let sep = line.windows(3).position(|w| w == b" - ")?;
    let (pre, post) = (line.get(..sep)?, line.get(sep + 3..)?);
    let mut f = pre.split(|&b| b == b' ');
    let mount_id = std::str::from_utf8(f.next()?).ok()?.parse().ok()?;
    let parent_id = std::str::from_utf8(f.next()?).ok()?.parse().ok()?;
    let major_minor = text_field(f.next()?);
    let root = path_field(f.next()?);
    let mount_point = path_field(f.next()?);
    let mount_options = text_field(f.next()?);
    // Remaining pre-separator fields are optional tags (shared:N, master:N).
    let mut p = post.split(|&b| b == b' ');
    let fs_type = text_field(p.next()?);
    let source = text_field(p.next().unwrap_or_default());
    let super_options = text_field(p.next().unwrap_or_default());
    Some(MountEntry {
        mount_id,
        parent_id,
        major_minor,
        root,
        mount_point,
        mount_options,
        fs_type,
        source,
        super_options,
    })
}

/// A parsed mount table snapshot.
#[derive(Debug, Default)]
pub struct MountTable {
    entries: Vec<MountEntry>,
    /// Indices into [`Self::entries`] sorted and deduplicated by `mount_point`,
    /// avoiding a second copy of every `PathBuf`.
    by_point: Vec<usize>,
    /// Points that are members only ([`Self::with_link_points`]): a node
    /// driver's symlink publications. They count as mount points for
    /// membership but never certify a mount identity ([`Self::mount_id_at`]).
    links: BTreeSet<PathBuf>,
}

fn build_index(entries: &[MountEntry]) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..entries.len()).collect();
    idx.sort_by(|&a, &b| match (entries.get(a), entries.get(b)) {
        (Some(ea), Some(eb)) => ea.mount_point.cmp(&eb.mount_point),
        _ => Ordering::Equal,
    });
    idx.dedup_by(|a, b| {
        entries.get(*a).map(|e| e.mount_point.as_path())
            == entries.get(*b).map(|e| e.mount_point.as_path())
    });
    idx
}

// Hand-written only to feed the test-only deep-copy counter; identical to
// `#[derive(Clone)]` otherwise.
impl Clone for MountTable {
    fn clone(&self) -> Self {
        #[cfg(test)]
        probe::note_entries_cloned(self.entries.len());
        Self {
            entries: self.entries.clone(),
            by_point: self.by_point.clone(),
            links: self.links.clone(),
        }
    }
}

/// Test-only counter of [`MountEntry`]s deep-copied by [`MountTable`]
/// clones (thread-local, so parallel tests never pollute each other).
#[cfg(test)]
pub(crate) mod probe {
    use std::cell::Cell;

    thread_local! {
        static ENTRIES_CLONED: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn note_entries_cloned(n: usize) {
        ENTRIES_CLONED.with(|c| c.set(c.get().saturating_add(n)));
    }

    /// Entries cloned since the last call (resets).
    pub(crate) fn take_entries_cloned() -> usize {
        ENTRIES_CLONED.with(|c| c.replace(0))
    }
}

impl MountTable {
    /// Parses mountinfo text, skipping malformed lines.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        Self::parse_bytes(text.as_bytes())
    }

    /// Parses raw `/proc/self/mountinfo` bytes, skipping malformed lines.
    /// Paths are decoded byte-exactly (octal escapes included), so one
    /// unrelated non-UTF-8 mount point never breaks the whole table.
    #[must_use]
    pub fn parse_bytes(raw: &[u8]) -> Self {
        // Reserve once instead of doubling: at most one entry per line. Real
        // lines are far longer than 16 bytes; that cap only bounds the
        // reservation for degenerate input (an under-estimate just grows).
        let lines = raw.iter().filter(|&&b| b == b'\n').count() + 1;
        let mut entries: Vec<MountEntry> = Vec::with_capacity(lines.min(raw.len() / 16 + 1));
        entries.extend(
            raw.split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
                .filter_map(parse_line),
        );
        let by_point = build_index(&entries);
        Self {
            entries,
            by_point,
            links: BTreeSet::new(),
        }
    }

    /// Entries in file order.
    #[must_use]
    pub fn entries(&self) -> &[MountEntry] {
        &self.entries
    }

    /// Whether `path` is a mount point.
    #[must_use]
    pub fn is_mount_point(&self, path: &Path) -> bool {
        self.by_point
            .binary_search_by(|&i| {
                self.entries
                    .get(i)
                    .map_or(Ordering::Less, |e| e.mount_point.as_path().cmp(path))
            })
            .is_ok()
    }

    /// The mount ID of the topmost mount at `path` (the last entry there:
    /// mountinfo lists a mount after the one it covers), `None` when
    /// `path` is not a mount point, or is one only by membership
    /// ([`Self::with_link_points`]: rc17 audit2 r9 R9-7,
    /// RC16FC-05-J-directory: a driver's recorded symlink path never
    /// certifies whatever directory may be there now).
    #[must_use]
    pub fn mount_id_at(&self, path: &Path) -> Option<u64> {
        if self.links.contains(path) {
            return None;
        }
        self.entries
            .iter()
            .rev()
            .find(|e| e.mount_point == path)
            .map(|e| e.mount_id)
    }

    /// A copy without the mount at `point` (after unmounting it).
    #[must_use]
    pub fn without(&self, point: &Path) -> Self {
        let entries: Vec<MountEntry> = self
            .entries
            .iter()
            .filter(|e| e.mount_point != point)
            .cloned()
            .collect();
        let by_point = build_index(&entries);
        let mut links = self.links.clone();
        links.remove(point);
        Self {
            entries,
            by_point,
            links,
        }
    }

    /// Synthesises a table from bare mount points (tests, simulations, and
    /// the built-in driver's symlink publications, which are verified by
    /// their link instead). Each entry carries the mount ID the path itself
    /// shows now (`statx`, not following a final symlink), so a synthetic
    /// entry never contradicts the descriptor a capture opens there (rc17
    /// audit2 RC16FC-05-J-capture); an unreadable path gets a synthetic ID
    /// no descriptor has.
    #[must_use]
    pub fn from_mount_points<I: IntoIterator<Item = PathBuf>>(points: I) -> Self {
        let entries: Vec<MountEntry> = points
            .into_iter()
            .zip(u64::MAX / 2..)
            .map(|(point, fallback)| Self::synthetic_entry(point, fallback))
            .collect();
        let by_point = build_index(&entries);
        Self {
            entries,
            by_point,
            links: BTreeSet::new(),
        }
    }

    fn synthetic_entry(mount_point: PathBuf, synthetic: u64) -> MountEntry {
        MountEntry {
            mount_id: path_mount_id(&mount_point).unwrap_or(synthetic),
            parent_id: 1,
            major_minor: "0:0".to_owned(),
            root: PathBuf::from("/"),
            mount_point,
            mount_options: "rw".to_owned(),
            fs_type: "fake".to_owned(),
            source: "fake".to_owned(),
            super_options: "rw".to_owned(),
        }
    }

    /// Adds mirrored mounts using the same descriptor-visible identities as
    /// [`Self::from_mount_points`]. Existing mounts and link-only membership
    /// take precedence. Rebuild the lookup index once for the whole batch.
    #[must_use]
    pub fn with_mount_points<I: IntoIterator<Item = PathBuf>>(mut self, extra: I) -> Self {
        let mut added = BTreeSet::new();
        let mut synthetic = self
            .entries
            .iter()
            .map(|e| e.mount_id)
            .max()
            .unwrap_or(0)
            .max(u64::MAX / 2);
        for point in extra {
            if !self.is_mount_point(&point) && added.insert(point.clone()) {
                synthetic = synthetic.saturating_add(1);
                self.entries.push(Self::synthetic_entry(point, synthetic));
            }
        }
        if !added.is_empty() {
            self.by_point = build_index(&self.entries);
        }
        self
    }

    /// This table plus a node driver's symlink publications `links`: mount
    /// points by membership only (observation and teardown see them), never
    /// a certified mount identity ([`Self::mount_id_at`]). A path the
    /// kernel table already lists keeps its real entry.
    #[must_use]
    pub fn with_link_points<I: IntoIterator<Item = PathBuf>>(mut self, links: I) -> Self {
        let fresh: Vec<PathBuf> = links
            .into_iter()
            .filter(|p| !self.is_mount_point(p))
            .collect();
        self.links.extend(fresh.iter().cloned());
        self.with_mount_points(fresh)
    }

    /// Mount points equal to or beneath `dir`.
    #[must_use]
    pub fn mounts_under(&self, dir: &Path) -> Vec<&Path> {
        // `Path::starts_with` is component-wise: `/a/pod` is not under `/a/p`.
        self.by_point
            .iter()
            .filter_map(|&i| self.entries.get(i))
            .map(|e| e.mount_point.as_path())
            .filter(|p| p.starts_with(dir))
            .collect()
    }
}

/// The mount ID `path` shows now (`statx(STATX_MNT_ID)`, final symlink
/// not followed).
fn path_mount_id(path: &Path) -> Option<u64> {
    use rk_mount::rustix::fs::{AtFlags, CWD, StatxFlags, statx};
    let x = statx(CWD, path, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MNT_ID).ok()?;
    (x.stx_mask & StatxFlags::MNT_ID.bits() != 0).then_some(x.stx_mnt_id)
}

/// Source of mount table snapshots (real `/proc/self/mountinfo` in
/// production, a fake in tests).
pub trait MountInfoSource: Send + Sync + 'static {
    /// Reads a fresh snapshot (blocking; called on the blocking pool).
    ///
    /// # Errors
    /// I/O failures.
    fn snapshot(&self) -> io::Result<MountTable>;
}

/// `/proc/self/mountinfo`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcSelfMountInfo;

impl MountInfoSource for ProcSelfMountInfo {
    fn snapshot(&self) -> io::Result<MountTable> {
        std::fs::read("/proc/self/mountinfo").map(|raw| MountTable::parse_bytes(&raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
36 22 98:0 /mnt1 /var/lib/kubelet/plugins/kubernetes.io/csi/d/abc/globalmount rw,noatime master:1 - ext3 /dev/root rw,errors=continue
37 22 0:50 / /var/lib/kubelet/pods/u1/volumes/kubernetes.io~csi/my\\040vol/mount rw - tmpfs tmpfs rw
garbage line
";

    #[test]
    fn mirrored_mount_points_preserve_identity_and_membership() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror = tmp.path().join("mirror");
        let link = tmp.path().join("link");
        std::fs::create_dir(&mirror).unwrap();
        std::os::unix::fs::symlink(&mirror, &link).unwrap();
        let id = path_mount_id(&mirror).expect("statx mount id");
        let table = MountTable::parse("10 1 0:1 / /existing rw - tmpfs tmpfs rw\n")
            .with_link_points([link.clone()])
            .with_mount_points([
                mirror.clone(),
                link.clone(),
                "/existing".into(),
                mirror.clone(),
            ]);
        assert_eq!(table.mount_id_at(&mirror), Some(id));
        assert_eq!(table.mount_id_at(Path::new("/existing")), Some(10));
        assert!(table.is_mount_point(&link));
        assert_eq!(table.mount_id_at(&link), None);
        assert_eq!(table.entries().len(), 3);
        assert_eq!(
            table.mounts_under(tmp.path()),
            [link.as_path(), mirror.as_path()]
        );
    }

    #[test]
    fn link_membership_is_distinct_from_the_indexed_kernel_mount() {
        let kernel = Path::new("/volumes/kernel");
        let link = Path::new("/volumes/link");
        let table = MountTable::parse("10 1 0:1 / /volumes/kernel rw - tmpfs tmpfs rw\n")
            .with_link_points([kernel.to_owned(), link.to_owned()]);
        assert_eq!(table.mount_id_at(kernel), Some(10));
        assert_eq!(table.mount_id_at(link), None);
        assert!(table.is_mount_point(link));
        assert_eq!(table.mounts_under(Path::new("/volumes")), [kernel, link]);
        let copy = table.clone().without(link);
        assert!(!copy.is_mount_point(link));
        assert_eq!(copy.mount_id_at(kernel), Some(10));
        assert!(table.is_mount_point(link));
    }

    #[test]
    fn parses_and_unescapes() {
        let t = MountTable::parse(SAMPLE);
        assert_eq!(t.entries().len(), 3);
        let e = &t.entries()[1];
        assert_eq!(e.mount_id, 36);
        assert_eq!(e.parent_id, 22);
        assert_eq!(e.fs_type, "ext3");
        assert_eq!(e.source, "/dev/root");
        assert!(t.is_mount_point(Path::new(
            "/var/lib/kubelet/pods/u1/volumes/kubernetes.io~csi/my vol/mount"
        )));
        assert!(!t.is_mount_point(Path::new("/var/lib/kubelet")));
        let under = t.mounts_under(Path::new("/var/lib/kubelet/pods"));
        assert_eq!(under.len(), 1);
        assert!(t.mounts_under(Path::new("/var/lib/kubelet/pod")).is_empty());
        assert_eq!(text_field(escape("a b\\c\td").as_bytes()), "a b\\c\td");
    }

    #[test]
    fn non_utf8_mount_points_do_not_break_the_table() {
        use std::os::unix::ffi::OsStrExt;
        let mut raw = b"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n".to_vec();
        // An unrelated mount whose path has a raw 0xff byte and an escaped
        // `\377` byte (both invalid UTF-8).
        raw.extend_from_slice(b"40 22 0:5 / /mnt/caf\xff/x\\377y rw - tmpfs tmpfs rw\n");
        raw.extend_from_slice(
            b"41 22 0:6 / /var/lib/kubelet/pods/u/volumes/kubernetes.io~csi/v/mount rw - fuse f rw\n",
        );
        let t = MountTable::parse_bytes(&raw);
        assert_eq!(t.entries().len(), 3);
        let odd = &t.entries()[1].mount_point;
        assert_eq!(odd.as_os_str().as_bytes(), b"/mnt/caf\xff/x\xffy");
        assert!(t.is_mount_point(Path::new(
            "/var/lib/kubelet/pods/u/volumes/kubernetes.io~csi/v/mount"
        )));
    }

    #[test]
    fn proc_self_mountinfo_has_root() {
        let t = ProcSelfMountInfo.snapshot().unwrap();
        assert!(!t.entries().is_empty());
    }
}
