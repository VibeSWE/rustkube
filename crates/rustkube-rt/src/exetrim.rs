//! Which mappings of this process hold only clean pages of its own executable
//! (F-096, see `rustkube_anchor::trim`).
//!
//! [`clean_exe_ranges`] selects, from `/proc/self/smaps`, every mapping that
//! * maps the executable: its path is exactly `readlink /proc/self/exe`,
//!   including a `" (deleted)"` suffix after an upgrade. The path is used, not
//!   the device and inode, because for an overlayfs file (a container root)
//!   `smaps` names the underlying device and inode while `stat` reports the
//!   overlay's, so the two never match;
//! * is private, readable and not writable (`r--p` or `r-xp`);
//! * reports `Anonymous: 0 kB`, so no page in it was ever copied-on-write.
//!
//! The last two conditions are what make the release safe; the path only
//! limits it to the executable. Dropping such a mapping's resident pages
//! (`MADV_DONTNEED`, [`crate::sys::release_clean_exe_pages`]) can only refault
//! the bytes the page cache holds for that file. A running executable cannot be
//! written (`ETXTBSY`), and a replaced one is a new inode. The relocated
//! `PT_GNU_RELRO` pages are read-only too (`r--p` after the loader's
//! `mprotect`), but every relocated page is a copy-on-write copy, so `Anonymous`
//! is non-zero and the mapping is never selected. Releasing those pages would
//! revert the relocations. Any field the parser cannot read excludes the
//! mapping.

/// `(start, len)` of every clean, read-only, private mapping of the file
/// named `exe` (as `/proc/<pid>/maps` names it) in `smaps` (a
/// `/proc/<pid>/smaps` document) with resident pages.
#[must_use]
pub fn clean_exe_ranges(smaps: &str, exe: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut cur: Option<Vma> = None;
    for line in smaps.lines() {
        if let Some(vma) = Vma::header(line, exe) {
            if let Some(done) = cur.replace(vma) {
                done.push_if_clean(&mut out);
            }
            continue;
        }
        let Some(vma) = cur.as_mut() else { continue };
        if let Some(kb) = field_kb(line, "Anonymous:") {
            vma.anon_kb = Some(kb);
        } else if let Some(kb) = field_kb(line, "Rss:") {
            vma.rss_kb = Some(kb);
        }
    }
    if let Some(done) = cur {
        done.push_if_clean(&mut out);
    }
    out
}

struct Vma {
    start: usize,
    len: usize,
    /// The executable, private, readable, not writable.
    candidate: bool,
    rss_kb: Option<u64>,
    anon_kb: Option<u64>,
}

impl Vma {
    /// Parses a mapping header `start-end perms offset dev inode [path]`;
    /// `None` for a field line.
    fn header(line: &str, exe: &str) -> Option<Self> {
        let (range, rest) = line.split_once(' ')?;
        let (start, end) = range.split_once('-')?;
        let start = usize::from_str_radix(start, 16).ok()?;
        let end = usize::from_str_radix(end, 16).ok()?;
        let (perms, rest) = rest.split_once(' ')?;
        let (_offset, rest) = rest.split_once(' ')?;
        let (dev, rest) = rest.split_once(' ')?;
        dev.split_once(':')?;
        // The inode, then space padding, then the path (which may hold spaces).
        let rest = rest.trim_start();
        let (inode, path) = rest.split_once(' ').unwrap_or((rest, ""));
        inode.parse::<u64>().ok()?;
        Some(Self {
            start,
            len: end.checked_sub(start)?,
            candidate: !exe.is_empty()
                && path.trim_start() == exe
                && matches!(perms, "r--p" | "r-xp"),
            rss_kb: None,
            anon_kb: None,
        })
    }

    fn push_if_clean(self, out: &mut Vec<(usize, usize)>) {
        let resident = self.rss_kb.is_some_and(|kb| kb > 0);
        if self.candidate && self.anon_kb.is_some() && resident /* DO-NOT-LAND negctl */ && self.len > 0 {
            out.push((self.start, self.len));
        }
    }
}

/// `n` of a `Name:   n kB` line.
fn field_kb(line: &str, name: &str) -> Option<u64> {
    let rest = line.strip_prefix(name)?.trim_start();
    rest.strip_suffix(" kB")?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = "/opt/rk bin/rustkube";

    fn vma(range: &str, perms: &str, path: &str, rss: u64, anon: Option<u64>) -> String {
        let anon = anon.map_or(String::new(), |a| format!("Anonymous:      {a} kB\n"));
        format!(
            "{range} {perms} 00000000 103:02 4242                       {path}\nSize:  4 kB\n\
             Rss:       {rss} kB\nPss:       1 kB\n{anon}VmFlags: rd mr mw me\n"
        )
    }

    #[test]
    fn selects_only_clean_read_only_exe_mappings() {
        let smaps = [
            // R segment (.rela.dyn, .rodata): clean -> selected.
            vma("5000-9000", "r--p", EXE, 12, Some(0)),
            // Text: clean -> selected.
            vma("9000-f000", "r-xp", EXE, 20, Some(0)),
            // RELRO: read-only but relocated (COW) -> never selected.
            vma("f000-11000", "r--p", EXE, 8, Some(8)),
            // .data/.bss: writable -> never.
            vma("11000-12000", "rw-p", EXE, 4, Some(0)),
            // Another file (libc), or a path that merely starts like ours -> never.
            vma("30000-31000", "r-xp", "/usr/lib/libc.so.6", 4, Some(0)),
            vma(
                "32000-33000",
                "r-xp",
                "/opt/rk bin/rustkube.old",
                4,
                Some(0),
            ),
            // Nothing resident -> nothing to release.
            vma("40000-41000", "r--p", EXE, 0, Some(0)),
            // No Anonymous field (unparsable) -> excluded.
            vma("50000-51000", "r-xp", EXE, 4, None),
            // A shared mapping of the file -> never.
            vma("60000-61000", "r--s", EXE, 4, Some(0)),
            // An anonymous mapping (no path) -> never.
            vma("70000-71000", "r--p", "", 4, Some(0)),
        ]
        .concat();
        assert_eq!(
            clean_exe_ranges(&smaps, EXE),
            vec![(0x5000, 0x4000), (0x9000, 0x6000)]
        );
    }

    #[test]
    fn a_replaced_executable_matches_by_its_deleted_name() {
        let gone = "/usr/local/bin/rustkube (deleted)";
        let smaps = vma("9000-f000", "r-xp", gone, 20, Some(0));
        assert_eq!(clean_exe_ranges(&smaps, gone), vec![(0x9000, 0x6000)]);
        assert!(clean_exe_ranges(&smaps, "/usr/local/bin/rustkube").is_empty());
    }

    #[test]
    fn garbage_selects_nothing() {
        assert!(clean_exe_ranges("", EXE).is_empty());
        assert!(clean_exe_ranges("Rss: 4 kB\nAnonymous: 0 kB\n", EXE).is_empty());
        let bad = format!("zz-10 r-xp 0 103:02 4242 {EXE}\nRss: 4 kB\nAnonymous: 0 kB\n");
        assert!(clean_exe_ranges(&bad, EXE).is_empty());
        let clean = vma("9000-f000", "r-xp", EXE, 20, Some(0));
        assert!(
            clean_exe_ranges(&clean, "").is_empty(),
            "no exe path, nothing"
        );
    }
}
