//! Which mappings of this process hold only clean pages of its own executable
//! (F-096, see `rustkube_anchor::trim`).
//!
//! [`clean_exe_ranges`] selects, from `/proc/self/smaps`, every mapping that
//! * maps the executable's inode (same device), private;
//! * is readable and not writable (`r--p` or `r-xp`);
//! * reports `Anonymous: 0 kB`, so no page in it was ever copied-on-write.
//!
//! Dropping such a mapping's resident pages (`MADV_DONTNEED`,
//! [`crate::sys::release_clean_exe_pages`]) can only refault identical bytes
//! from the page cache. A running executable cannot be written (`ETXTBSY`), and
//! a replaced one is a new inode. The selector is the safety condition itself,
//! not an ELF layout guess: the relocated `PT_GNU_RELRO` pages are read-only too
//! (`r--p` after the loader's `mprotect`), but every relocated page is a
//! copy-on-write copy, so `Anonymous` is non-zero and the mapping is never
//! selected. Releasing those pages would revert the relocations. Any field the
//! parser cannot read excludes the mapping.

/// `(start, len)` of every clean, read-only, private mapping of the file
/// `(dev_major, dev_minor, inode)` in `smaps` (a `/proc/<pid>/smaps` document)
/// with resident pages.
#[must_use]
pub fn clean_exe_ranges(smaps: &str, dev: (u32, u32), inode: u64) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut cur: Option<Vma> = None;
    for line in smaps.lines() {
        if let Some(vma) = Vma::header(line, dev, inode) {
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
    /// Executable inode, private, readable, not writable.
    candidate: bool,
    rss_kb: Option<u64>,
    anon_kb: Option<u64>,
}

impl Vma {
    /// Parses a mapping header `start-end perms offset major:minor inode [path]`;
    /// `None` for a field line.
    fn header(line: &str, dev: (u32, u32), inode: u64) -> Option<Self> {
        let mut f = line.split_ascii_whitespace();
        let (start, end) = f.next()?.split_once('-')?;
        let start = usize::from_str_radix(start, 16).ok()?;
        let end = usize::from_str_radix(end, 16).ok()?;
        let perms = f.next()?;
        let _offset = f.next()?;
        let (major, minor) = f.next()?.split_once(':')?;
        let ino = f.next()?.parse::<u64>().ok()?;
        let same_file = u32::from_str_radix(major, 16).ok() == Some(dev.0)
            && u32::from_str_radix(minor, 16).ok() == Some(dev.1)
            && ino == inode;
        Some(Self {
            start,
            len: end.checked_sub(start)?,
            candidate: same_file && matches!(perms, "r--p" | "r-xp"),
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

    const EXE: (u32, u32, u64) = (0x103, 0x2, 4_242);

    fn vma(range: &str, perms: &str, dev: &str, ino: u64, rss: u64, anon: Option<u64>) -> String {
        let anon = anon.map_or(String::new(), |a| format!("Anonymous:      {a} kB\n"));
        format!(
            "{range} {perms} 00000000 {dev} {ino}    /x/rustkube\nSize:  4 kB\nRss:       {rss} kB\n\
             Pss:       1 kB\n{anon}VmFlags: rd mr mw me\n"
        )
    }

    #[test]
    fn selects_only_clean_read_only_exe_mappings() {
        let smaps = [
            // R segment (.rela.dyn, .rodata): clean -> selected.
            vma("5000-9000", "r--p", "103:02", EXE.2, 12, Some(0)),
            // Text: clean -> selected.
            vma("9000-f000", "r-xp", "103:02", EXE.2, 20, Some(0)),
            // RELRO: read-only but relocated (COW) -> never selected.
            vma("f000-11000", "r--p", "103:02", EXE.2, 8, Some(8)),
            // .data/.bss: writable -> never.
            vma("11000-12000", "rw-p", "103:02", EXE.2, 4, Some(0)),
            // Same inode on another device -> another file.
            vma("20000-21000", "r-xp", "103:03", EXE.2, 4, Some(0)),
            // Another file (libc) -> never.
            vma("30000-31000", "r-xp", "103:02", 7, 4, Some(0)),
            // Nothing resident -> nothing to release.
            vma("40000-41000", "r--p", "103:02", EXE.2, 0, Some(0)),
            // No Anonymous field (unparsable) -> excluded.
            vma("50000-51000", "r-xp", "103:02", EXE.2, 4, None),
            // A shared mapping of the file -> never.
            vma("60000-61000", "r--s", "103:02", EXE.2, 4, Some(0)),
        ]
        .concat();
        assert_eq!(
            clean_exe_ranges(&smaps, (EXE.0, EXE.1), EXE.2),
            vec![(0x5000, 0x4000), (0x9000, 0x6000)]
        );
    }

    #[test]
    fn garbage_selects_nothing() {
        assert!(clean_exe_ranges("", (1, 2), 3).is_empty());
        assert!(clean_exe_ranges("Rss: 4 kB\nAnonymous: 0 kB\n", (1, 2), 3).is_empty());
        let bad = "zz-10 r-xp 0 103:02 4242 /x\nRss: 4 kB\nAnonymous: 0 kB\n";
        assert!(clean_exe_ranges(bad, (0x103, 2), 4_242).is_empty());
    }
}
