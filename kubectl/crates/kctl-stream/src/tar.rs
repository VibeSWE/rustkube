//! Safe POSIX ustar framing and streaming reader for `kubectl cp`.

use kctl_dyndoc::ScratchBuf;

use crate::error::{StreamError, StreamErrorKind, err_cold};

/// Size of one POSIX ustar header/data block in bytes.
pub const TAR_BLOCK_SIZE: usize = 512;
/// Default maximum accepted tar entry payload size (16 MiB).
pub const DEFAULT_MAX_TAR_ENTRY_SIZE: usize = 16 * 1024 * 1024;

const TAR_ZERO_BLOCK: [u8; TAR_BLOCK_SIZE] = [0u8; TAR_BLOCK_SIZE];

/// Tar entry kind derived from the ustar typeflag byte.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum TarEntryKind {
    /// Regular file (`'0'` or NUL typeflag).
    File,
    /// Directory (`'5'`).
    Directory,
    /// Symbolic link (`'2'`).
    Symlink,
    /// Hard link (`'1'`).
    HardLink,
    /// Any other typeflag byte.
    Other(u8),
}

const _: () = assert!(core::mem::size_of::<TarEntryKind>() <= 2);

/// Borrowed decoded tar entry referencing the reader's buffers.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TarEntryRef<'a> {
    /// Sanitized relative entry path.
    pub path: &'a str,
    /// Link target for symlink/hardlink entries.
    pub link_name: Option<&'a str>,
    /// Unix permission mode bits.
    pub mode: u32,
    /// Declared entry payload size in bytes.
    pub size: u64,
    /// Entry kind from the ustar typeflag.
    pub kind: TarEntryKind,
    /// Entry payload bytes (empty for directories and links).
    pub data: &'a [u8],
}

const _: () = assert!(core::mem::size_of::<TarEntryRef<'static>>() <= 80);

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':')
}

/// Rejects absolute paths, NUL bytes, backslashes, Windows drive prefixes,
/// and `..` components in a tar entry path.
///
/// # Errors
/// Returns [`StreamErrorKind::InvalidTarPath`] for any unsafe archive path.
pub fn sanitize_tar_path(path: &str) -> Result<&str, StreamError> {
    if path.is_empty() {
        return Err(err_cold(
            StreamErrorKind::InvalidTarPath,
            0,
            "empty tar path",
        ));
    }
    if path.as_bytes().contains(&0) {
        return Err(err_cold(
            StreamErrorKind::InvalidTarPath,
            0,
            "tar path contains NUL byte",
        ));
    }
    if path.starts_with('/') {
        return Err(err_cold(
            StreamErrorKind::InvalidTarPath,
            0,
            "tar path is absolute",
        ));
    }
    if path.as_bytes().contains(&b'\\') {
        return Err(err_cold(
            StreamErrorKind::InvalidTarPath,
            0,
            "tar path contains backslash separator",
        ));
    }
    if has_windows_drive_prefix(path) {
        return Err(err_cold(
            StreamErrorKind::InvalidTarPath,
            0,
            "tar path contains drive prefix",
        ));
    }
    for component in path.split('/') {
        if component == ".." {
            return Err(err_cold(
                StreamErrorKind::InvalidTarPath,
                0,
                "tar path contains parent traversal component",
            ));
        }
    }
    Ok(path)
}

/// Returns the number of NUL padding bytes needed after `size` data bytes.
#[must_use]
pub fn tar_padding_len(size: u64) -> usize {
    let remainder = size % TAR_BLOCK_SIZE_U64;
    if remainder == 0 {
        0
    } else {
        usize::try_from(TAR_BLOCK_SIZE_U64 - remainder).unwrap_or(0)
    }
}

const TAR_BLOCK_SIZE_U64: u64 = 512;
/// Maximum file size representable in 11-digit POSIX ustar octal (`8 GiB - 1`).
const MAX_USTAR_OCTAL_SIZE: u64 = 0o77_777_777_777;
/// Maximum buffered size of a GNU LongLink (`L`/`K`) or PAX (`x`/`g`) metadata payload.
const MAX_TAR_META_SIZE: usize = 64 * 1024;

/// Appends NUL padding bytes so a `size`-byte payload ends on a block boundary.
pub fn encode_tar_padding(size: u64, out: &mut ScratchBuf) {
    let padding = tar_padding_len(size);
    if let Some(slice) = TAR_ZERO_BLOCK.get(..padding) {
        out.push_bytes(slice);
    }
}

/// Appends the two zero blocks (1024 bytes) that terminate a tar archive.
pub fn encode_tar_end_of_archive(out: &mut ScratchBuf) {
    out.push_bytes(&TAR_ZERO_BLOCK);
    out.push_bytes(&TAR_ZERO_BLOCK);
}

/// Appends a POSIX ustar 512-byte header block for an entry.
///
/// The header carries deterministic `mtime = 0`, `uid = gid = 0`, and
/// `ustar\0` magic/version. Directory entries are emitted with typeflag `'5'`
/// and a trailing slash in the name.
///
/// # Errors
/// Returns [`StreamErrorKind::InvalidTarHeader`] for empty/NUL paths and
/// [`StreamErrorKind::PathTooLong`] when name/prefix cannot fit ustar limits.
pub fn encode_tar_header(
    path: &str,
    size: u64,
    mode: u32,
    is_dir: bool,
    out: &mut ScratchBuf,
) -> Result<(), StreamError> {
    let plan = plan_ustar_path(path, is_dir)?;
    let mut header = TAR_ZERO_BLOCK;
    put_slice(&mut header, 0, plan.name);
    if plan.append_slash {
        put_slice(&mut header, plan.name.len(), b"/");
    }
    put_slice(&mut header, 345, plan.prefix);
    write_octal_field(&mut header, 100, 8, 7, u64::from(mode & 0o7777));
    write_octal_field(&mut header, 108, 8, 7, 0);
    write_octal_field(&mut header, 116, 8, 7, 0);
    let stored_size = if is_dir { 0 } else { size };
    write_size_field(&mut header, 124, stored_size);
    write_octal_field(&mut header, 136, 12, 11, 0);
    put_slice(&mut header, 148, b"        ");
    set_byte(&mut header, 156, if is_dir { b'5' } else { b'0' });
    put_slice(&mut header, 257, b"ustar\0");
    put_slice(&mut header, 263, b"00");
    write_octal_field(&mut header, 329, 8, 7, 0);
    write_octal_field(&mut header, 337, 8, 7, 0);
    let checksum: u64 = header.iter().map(|&byte| u64::from(byte)).sum();
    write_octal_field(&mut header, 148, 8, 6, checksum);
    set_byte(&mut header, 155, b' ');
    out.push_bytes(&header);
    Ok(())
}

struct UstarPathPlan<'a> {
    prefix: &'a [u8],
    name: &'a [u8],
    append_slash: bool,
}

fn plan_ustar_path(path: &str, is_dir: bool) -> Result<UstarPathPlan<'_>, StreamError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(err_cold(
            StreamErrorKind::InvalidTarHeader,
            0,
            "tar entry path is empty",
        ));
    }
    if bytes.contains(&0) {
        return Err(err_cold(
            StreamErrorKind::InvalidTarHeader,
            0,
            "tar entry path contains NUL byte",
        ));
    }
    let append_slash = is_dir && bytes.last().copied() != Some(b'/');
    let extra = usize::from(append_slash);
    if bytes.len().saturating_add(extra) <= 100 {
        return Ok(UstarPathPlan {
            prefix: &[],
            name: bytes,
            append_slash,
        });
    }
    for (index, &byte) in bytes.iter().enumerate().rev() {
        if byte != b'/' || index == 0 {
            continue;
        }
        let prefix = bytes.get(..index).unwrap_or(&[]);
        let name = bytes.get(index.saturating_add(1)..).unwrap_or(&[]);
        if name.is_empty() {
            continue;
        }
        let name_len = name.len().saturating_add(extra);
        if prefix.len() <= 155 && name_len <= 100 {
            return Ok(UstarPathPlan {
                prefix,
                name,
                append_slash,
            });
        }
    }
    Err(err_cold(
        StreamErrorKind::PathTooLong,
        0,
        "tar path does not fit ustar name/prefix fields",
    ))
}

fn put_slice(dst: &mut [u8], offset: usize, src: &[u8]) {
    if let Some(field) = dst.get_mut(offset..offset.saturating_add(src.len())) {
        field.copy_from_slice(src);
    }
}

fn set_byte(dst: &mut [u8], offset: usize, value: u8) {
    if let Some(slot) = dst.get_mut(offset) {
        *slot = value;
    }
}

fn write_octal_field(dst: &mut [u8], offset: usize, field_len: usize, digits: usize, value: u64) {
    if let Some(field) = dst.get_mut(offset..offset.saturating_add(field_len)) {
        let mut remaining = value;
        for slot in field.iter_mut().take(digits).rev() {
            *slot = b'0'.saturating_add(u8::try_from(remaining & 7).unwrap_or(0));
            remaining >>= 3;
        }
        if let Some(nul) = field.get_mut(digits) {
            *nul = 0;
        }
    }
}

/// Encodes a 12-byte tar size field using standard octal for `< 8 GiB` and
/// GNU/POSIX base-256 binary (`0x80` prefix + 64-bit big-endian) for `>= 8 GiB`.
fn write_size_field(dst: &mut [u8], offset: usize, size: u64) {
    if size <= MAX_USTAR_OCTAL_SIZE {
        write_octal_field(dst, offset, 12, 11, size);
    } else {
        set_byte(dst, offset, 0x80);
        put_slice(dst, offset.saturating_add(4), &size.to_be_bytes());
    }
}

struct ParsedTarHeader {
    name_start: usize,
    name_end: usize,
    prefix_start: usize,
    prefix_end: usize,
    link_start: usize,
    link_end: usize,
    mode: u32,
    size: u64,
    typeflag: u8,
}

fn parse_tar_header(header: &[u8]) -> Result<ParsedTarHeader, StreamError> {
    if header.len() < TAR_BLOCK_SIZE {
        return Err(err_cold(
            StreamErrorKind::Truncated,
            0,
            "tar header shorter than 512 bytes",
        ));
    }
    let stored_checksum = parse_octal_field(header.get(148..156).unwrap_or(&[]))?;
    let mut computed: u64 = 0;
    for (index, &byte) in header.iter().take(TAR_BLOCK_SIZE).enumerate() {
        let value = if (148..156).contains(&index) {
            b' '
        } else {
            byte
        };
        computed = computed.wrapping_add(u64::from(value));
    }
    if stored_checksum != computed {
        return Err(err_cold(
            StreamErrorKind::InvalidTarChecksum,
            148,
            "tar header checksum mismatch",
        ));
    }
    let magic_full = header.get(257..265).unwrap_or(&[]);
    let is_posix_ustar = magic_full.get(..6) == Some(b"ustar\0");
    let is_oldgnu = magic_full == b"ustar  \0";
    if !is_posix_ustar && !is_oldgnu {
        return Err(err_cold(
            StreamErrorKind::InvalidTarHeader,
            257,
            "tar header is not POSIX ustar or GNU tar",
        ));
    }
    let mode_raw = parse_octal_field(header.get(100..108).unwrap_or(&[]))?;
    let mode = u32::try_from(mode_raw).map_err(|_error| {
        err_cold(
            StreamErrorKind::InvalidTarHeader,
            100,
            "tar mode field exceeds u32",
        )
    })?;
    let size = parse_size_field(header.get(124..136).unwrap_or(&[]))?;
    let typeflag = header.get(156).copied().unwrap_or(0);
    if !matches!(
        typeflag,
        0 | b'0' | b'1' | b'2' | b'5' | b'L' | b'K' | b'x' | b'g'
    ) {
        return Err(err_cold(
            StreamErrorKind::UnsupportedTarEntry,
            156,
            "tar entry type is not supported by safe reader",
        ));
    }
    let (name_start, name_end) = cstr_range(header, 0, 100);
    // Only POSIX ustar (`ustar\0`) stores a path prefix at 345..500; GNU oldgnu
    // (`ustar  \0`) stores atime/ctime there and must not be concatenated onto paths.
    let (prefix_start, prefix_end) = if is_posix_ustar {
        cstr_range(header, 345, 155)
    } else {
        (0, 0)
    };
    let (link_start, link_end) = cstr_range(header, 157, 100);
    Ok(ParsedTarHeader {
        name_start,
        name_end,
        prefix_start,
        prefix_end,
        link_start,
        link_end,
        mode,
        size,
        typeflag,
    })
}

fn parse_size_field(field: &[u8]) -> Result<u64, StreamError> {
    if let Some(&first) = field.first()
        && first & 0x80 != 0
    {
        // GNU base-256 non-negative encoding: high byte must be 0x80 (no negative
        // sizes) and bytes 1..4 must be zero so the value fits in u64.
        if first != 0x80 || field.len() != 12 {
            return Err(err_cold(
                StreamErrorKind::InvalidTarHeader,
                124,
                "invalid GNU base-256 tar size field",
            ));
        }
        if field.get(1..4).is_some_and(|hi| hi.iter().any(|&b| b != 0)) {
            return Err(err_cold(
                StreamErrorKind::InvalidTarHeader,
                124,
                "GNU base-256 tar size overflows u64",
            ));
        }
        let lo = field.get(4..12).unwrap_or(&[]);
        let mut iter = lo.iter().copied();
        let bytes = [
            iter.next().unwrap_or(0),
            iter.next().unwrap_or(0),
            iter.next().unwrap_or(0),
            iter.next().unwrap_or(0),
            iter.next().unwrap_or(0),
            iter.next().unwrap_or(0),
            iter.next().unwrap_or(0),
            iter.next().unwrap_or(0),
        ];
        return Ok(u64::from_be_bytes(bytes));
    }
    parse_octal_field(field)
}

fn cstr_range(header: &[u8], offset: usize, len: usize) -> (usize, usize) {
    let slice = header
        .get(offset..offset.saturating_add(len))
        .unwrap_or(&[]);
    let used = slice
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(slice.len());
    (offset, offset.saturating_add(used))
}

fn parse_octal_field(field: &[u8]) -> Result<u64, StreamError> {
    let mut value: u64 = 0;
    let mut saw_digit = false;
    let mut ended = false;
    for &byte in field {
        match byte {
            b'0'..=b'7' => {
                if ended {
                    return Err(err_cold(
                        StreamErrorKind::InvalidTarHeader,
                        0,
                        "tar octal field has digits after terminator",
                    ));
                }
                saw_digit = true;
                let digit = u64::from(byte.saturating_sub(b'0'));
                value = value
                    .checked_mul(8)
                    .and_then(|current| current.checked_add(digit))
                    .ok_or_else(|| {
                        err_cold(
                            StreamErrorKind::InvalidTarHeader,
                            0,
                            "tar octal field overflows u64",
                        )
                    })?;
            }
            b' ' | 0 => {
                if saw_digit {
                    ended = true;
                }
            }
            _ => {
                return Err(err_cold(
                    StreamErrorKind::InvalidTarHeader,
                    0,
                    "tar field contains non-octal byte",
                ));
            }
        }
    }
    if !saw_digit {
        return Err(err_cold(
            StreamErrorKind::InvalidTarHeader,
            0,
            "tar field has no octal digits",
        ));
    }
    Ok(value)
}

fn kind_from_typeflag(typeflag: u8) -> TarEntryKind {
    match typeflag {
        b'0' | 0 => TarEntryKind::File,
        b'5' => TarEntryKind::Directory,
        b'2' => TarEntryKind::Symlink,
        b'1' => TarEntryKind::HardLink,
        other => TarEntryKind::Other(other),
    }
}

const MAX_SYMLINK_STEPS: usize = 40;

fn normalize_tar_components(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    for component in path.split('/') {
        if !component.is_empty() && component != "." {
            out.push(component.to_owned());
        }
    }
    out
}

fn lookup_symlink<'a>(
    symlinks: &'a [(Vec<String>, Vec<String>)],
    path: &[String],
) -> Option<&'a [String]> {
    for (link_path, target) in symlinks {
        if link_path.as_slice() == path {
            return Some(target.as_slice());
        }
    }
    None
}

fn traverses_symlink(symlinks: &[(Vec<String>, Vec<String>)], path: &[String]) -> bool {
    if symlinks.is_empty() || path.len() <= 1 {
        return false;
    }
    let prefix_limit = path.len().saturating_sub(1);
    for len in 1..=prefix_limit {
        if let Some(prefix) = path.get(..len)
            && lookup_symlink(symlinks, prefix).is_some()
        {
            return true;
        }
    }
    false
}

fn symlink_target_escapes(
    symlinks: &[(Vec<String>, Vec<String>)],
    entry_components: &[String],
    target: &str,
) -> Option<Vec<String>> {
    if target.is_empty()
        || target.starts_with('/')
        || target.as_bytes().contains(&0)
        || target.as_bytes().contains(&b'\\')
        || has_windows_drive_prefix(target)
    {
        return None;
    }
    let parent_len = entry_components.len().saturating_sub(1);
    let mut current: Vec<String> = entry_components.get(..parent_len).unwrap_or(&[]).to_vec();
    let target_segs: Vec<String> = target
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(str::to_owned)
        .collect();
    let mut pending: Vec<String> = target_segs.iter().rev().cloned().collect();
    let mut steps = 0usize;
    while let Some(seg) = pending.pop() {
        steps = steps.saturating_add(1);
        if steps > MAX_SYMLINK_STEPS {
            return None;
        }
        if seg == ".." {
            current.pop()?;
            continue;
        }
        current.push(seg);
        if let Some(link_target) = lookup_symlink(symlinks, current.as_slice()) {
            let _ = current.pop();
            for expanded in link_target.iter().rev() {
                pending.push(expanded.clone());
            }
        }
    }
    Some(target_segs)
}

#[derive(Default)]
struct PaxOverrides {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
}

impl PaxOverrides {
    fn clear(&mut self) {
        self.path = None;
        self.linkpath = None;
        self.size = None;
    }
}

fn parse_pax_records(data: &[u8], dst: &mut PaxOverrides) -> Result<(), StreamError> {
    let mut pos = 0usize;
    while pos < data.len() {
        let rest = data.get(pos..).unwrap_or(&[]);
        let Some(space_rel) = rest.iter().position(|&b| b == b' ') else {
            return Err(err_cold(
                StreamErrorKind::InvalidTarHeader,
                0,
                "malformed PAX extended header record (missing space)",
            ));
        };
        let len_bytes = rest.get(..space_rel).unwrap_or(&[]);
        let len_str = core::str::from_utf8(len_bytes).map_err(|_error| {
            err_cold(
                StreamErrorKind::InvalidTarHeader,
                0,
                "PAX record length is not UTF-8",
            )
        })?;
        let record_len = len_str.parse::<usize>().map_err(|_error| {
            err_cold(
                StreamErrorKind::InvalidTarHeader,
                0,
                "invalid PAX record length",
            )
        })?;
        if record_len <= space_rel.saturating_add(2) || record_len > rest.len() {
            return Err(err_cold(
                StreamErrorKind::InvalidTarHeader,
                0,
                "PAX record length out of bounds",
            ));
        }
        let record = rest.get(..record_len).unwrap_or(&[]);
        if record.last().copied() != Some(b'\n') {
            return Err(err_cold(
                StreamErrorKind::InvalidTarHeader,
                0,
                "PAX record missing trailing newline",
            ));
        }
        let body_start = space_rel.saturating_add(1);
        let body_end = record_len.saturating_sub(1);
        let body = record.get(body_start..body_end).unwrap_or(&[]);
        let body_str = core::str::from_utf8(body).map_err(|_error| {
            err_cold(
                StreamErrorKind::InvalidTarHeader,
                0,
                "PAX record body is not valid UTF-8",
            )
        })?;
        let Some((key, value)) = body_str.split_once('=') else {
            return Err(err_cold(
                StreamErrorKind::InvalidTarHeader,
                0,
                "PAX record missing `=` separator",
            ));
        };
        match key {
            "path" => {
                dst.path = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                };
            }
            "linkpath" => {
                dst.linkpath = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                };
            }
            "size" => {
                if value.is_empty() {
                    dst.size = None;
                } else {
                    let parsed = value.parse::<u64>().map_err(|_error| {
                        err_cold(
                            StreamErrorKind::InvalidTarHeader,
                            0,
                            "invalid PAX size value",
                        )
                    })?;
                    dst.size = Some(parsed);
                }
            }
            _ => {}
        }
        pos = pos.saturating_add(record_len);
    }
    Ok(())
}

/// Split-tolerant streaming tar reader with checksum, GNU/PAX, and path-safety checks.
pub struct TarReader {
    max_entry_size: usize,
    buf: ScratchBuf,
    path_buf: String,
    link_buf: String,
    pending: PaxOverrides,
    global: PaxOverrides,
    seen_symlinks: Vec<(Vec<String>, Vec<String>)>,
    consumed: usize,
    finished: bool,
}

impl Default for TarReader {
    fn default() -> Self {
        Self::new()
    }
}

impl TarReader {
    /// Creates a reader with [`DEFAULT_MAX_TAR_ENTRY_SIZE`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_entry_size(DEFAULT_MAX_TAR_ENTRY_SIZE)
    }

    /// Creates a reader with a custom maximum entry payload size in bytes.
    #[must_use]
    pub fn with_max_entry_size(max_entry_size: usize) -> Self {
        Self {
            max_entry_size,
            buf: ScratchBuf::new(),
            path_buf: String::new(),
            link_buf: String::new(),
            pending: PaxOverrides::default(),
            global: PaxOverrides::default(),
            seen_symlinks: Vec::new(),
            consumed: 0,
            finished: false,
        }
    }

    /// Returns the configured maximum entry payload size.
    #[must_use]
    pub const fn max_entry_size(&self) -> usize {
        self.max_entry_size
    }

    /// Returns `true` after the end-of-archive zero block has been observed.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Returns the number of unread buffered bytes.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.consumed)
    }

    /// Drops all buffered bytes and resets end-of-archive state.
    pub fn clear(&mut self) {
        self.buf.reset();
        self.path_buf.clear();
        self.link_buf.clear();
        self.pending.clear();
        self.global.clear();
        self.seen_symlinks.clear();
        self.consumed = 0;
        self.finished = false;
    }

    /// Appends bytes from an arbitrary stream chunk, preserving incomplete entries.
    ///
    /// # Errors
    /// Currently always returns `Ok(())`; signature matches sibling decoders.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), StreamError> {
        self.compact();
        self.buf.push_bytes(chunk);
        Ok(())
    }

    /// Returns the next complete entry, or `None` when more bytes are needed or
    /// the archive end blocks were reached (check [`Self::is_finished`]).
    ///
    /// Supports POSIX ustar, GNU `oldgnu`, GNU LongLink (`L`/`K`), PAX extended
    /// headers (`x`/`g`), and GNU base-256 sizes while enforcing checksum and
    /// CVE path/symlink/hardlink safety on all resolved paths.
    ///
    /// # Errors
    /// Returns errors for corrupt checksums/headers, oversized entries, unsafe
    /// paths (`..`, absolute, NUL), escaping symlinks, and unsupported types.
    pub fn next_entry(&mut self) -> Result<Option<TarEntryRef<'_>>, StreamError> {
        loop {
            self.compact();
            if self.finished {
                return Ok(None);
            }
            {
                let bytes = self.buf.as_slice();
                if bytes.len() < TAR_BLOCK_SIZE {
                    return Ok(None);
                }
                let header = bytes.get(..TAR_BLOCK_SIZE).unwrap_or(&[]);
                if header.iter().all(|&byte| byte == 0) {
                    self.consumed = TAR_BLOCK_SIZE;
                    self.finished = true;
                    return Ok(None);
                }
            }
            let parsed = {
                let header = self.buf.as_slice().get(..TAR_BLOCK_SIZE).unwrap_or(&[]);
                parse_tar_header(header)?
            };
            if matches!(parsed.typeflag, b'L' | b'K' | b'x' | b'g') {
                if !self.consume_meta_entry(&parsed)? {
                    return Ok(None);
                }
                continue;
            }
            let effective_size = self
                .pending
                .size
                .or(self.global.size)
                .unwrap_or(parsed.size);
            let size_usize = usize::try_from(effective_size).map_err(|_error| {
                err_cold(
                    StreamErrorKind::FrameTooLarge,
                    124,
                    "tar entry size exceeds address space",
                )
            })?;
            if size_usize > self.max_entry_size {
                return Err(err_cold(
                    StreamErrorKind::FrameTooLarge,
                    124,
                    "tar entry exceeds maximum size",
                ));
            }
            let padded = size_usize
                .checked_add(tar_padding_len(effective_size))
                .ok_or_else(|| {
                    err_cold(
                        StreamErrorKind::FrameTooLarge,
                        124,
                        "tar entry size overflow",
                    )
                })?;
            let total = TAR_BLOCK_SIZE.checked_add(padded).ok_or_else(|| {
                err_cold(
                    StreamErrorKind::FrameTooLarge,
                    124,
                    "tar entry total size overflow",
                )
            })?;
            if self.buf.len() < total {
                return Ok(None);
            }
            let kind = kind_from_typeflag(parsed.typeflag);
            self.build_path_and_validate(&parsed)?;
            self.build_link_target(&parsed, kind)?;
            self.validate_and_track_entry(kind)?;
            self.pending.clear();
            self.consumed = total;
            let bytes = self.buf.as_slice();
            let data = bytes
                .get(TAR_BLOCK_SIZE..TAR_BLOCK_SIZE.saturating_add(size_usize))
                .unwrap_or(&[]);
            let link_name = if matches!(kind, TarEntryKind::Symlink | TarEntryKind::HardLink) {
                Some(self.link_buf.as_str())
            } else {
                None
            };
            return Ok(Some(TarEntryRef {
                path: self.path_buf.as_str(),
                link_name,
                mode: parsed.mode,
                size: effective_size,
                kind,
                data,
            }));
        }
    }

    fn consume_meta_entry(&mut self, parsed: &ParsedTarHeader) -> Result<bool, StreamError> {
        let size_usize = usize::try_from(parsed.size).map_err(|_error| {
            err_cold(
                StreamErrorKind::FrameTooLarge,
                124,
                "tar metadata entry size exceeds address space",
            )
        })?;
        if size_usize > MAX_TAR_META_SIZE {
            return Err(err_cold(
                StreamErrorKind::FrameTooLarge,
                124,
                "tar metadata entry exceeds maximum size",
            ));
        }
        let padded = size_usize
            .checked_add(tar_padding_len(parsed.size))
            .ok_or_else(|| {
                err_cold(
                    StreamErrorKind::FrameTooLarge,
                    124,
                    "tar metadata entry size overflow",
                )
            })?;
        let total = TAR_BLOCK_SIZE.checked_add(padded).ok_or_else(|| {
            err_cold(
                StreamErrorKind::FrameTooLarge,
                124,
                "tar metadata entry total size overflow",
            )
        })?;
        if self.buf.len() < total {
            return Ok(false);
        }
        let payload = self
            .buf
            .as_slice()
            .get(TAR_BLOCK_SIZE..TAR_BLOCK_SIZE.saturating_add(size_usize))
            .unwrap_or(&[]);
        match parsed.typeflag {
            b'L' => {
                let raw = core::str::from_utf8(payload).map_err(|_error| {
                    err_cold(
                        StreamErrorKind::InvalidTarHeader,
                        0,
                        "GNU LongName payload is not valid UTF-8",
                    )
                })?;
                self.pending.path = Some(raw.trim_end_matches('\0').to_owned());
            }
            b'K' => {
                let raw = core::str::from_utf8(payload).map_err(|_error| {
                    err_cold(
                        StreamErrorKind::InvalidTarHeader,
                        157,
                        "GNU LongLink payload is not valid UTF-8",
                    )
                })?;
                self.pending.linkpath = Some(raw.trim_end_matches('\0').to_owned());
            }
            b'x' => {
                let mut next = PaxOverrides::default();
                parse_pax_records(payload, &mut next)?;
                if next.path.is_some() {
                    self.pending.path = next.path;
                }
                if next.linkpath.is_some() {
                    self.pending.linkpath = next.linkpath;
                }
                if next.size.is_some() {
                    self.pending.size = next.size;
                }
            }
            b'g' => {
                let mut next = PaxOverrides::default();
                parse_pax_records(payload, &mut next)?;
                if next.path.is_some() {
                    self.global.path = next.path;
                }
                if next.linkpath.is_some() {
                    self.global.linkpath = next.linkpath;
                }
                if next.size.is_some() {
                    self.global.size = next.size;
                }
            }
            _ => {}
        }
        self.consumed = total;
        Ok(true)
    }

    fn build_path_and_validate(&mut self, parsed: &ParsedTarHeader) -> Result<(), StreamError> {
        self.path_buf.clear();
        if let Some(override_path) = self.pending.path.as_deref().or(self.global.path.as_deref()) {
            self.path_buf.push_str(override_path);
        } else {
            let bytes = self.buf.as_slice();
            if parsed.prefix_end > parsed.prefix_start {
                let prefix = bytes
                    .get(parsed.prefix_start..parsed.prefix_end)
                    .unwrap_or(&[]);
                let prefix_str = core::str::from_utf8(prefix).map_err(|_error| {
                    err_cold(
                        StreamErrorKind::InvalidTarHeader,
                        345,
                        "tar entry prefix is not valid UTF-8",
                    )
                })?;
                if !prefix_str.is_empty() {
                    self.path_buf.push_str(prefix_str);
                    self.path_buf.push('/');
                }
            }
            let name = bytes.get(parsed.name_start..parsed.name_end).unwrap_or(&[]);
            let name_str = core::str::from_utf8(name).map_err(|_error| {
                err_cold(
                    StreamErrorKind::InvalidTarHeader,
                    0,
                    "tar entry name is not valid UTF-8",
                )
            })?;
            self.path_buf.push_str(name_str);
        }
        sanitize_tar_path(self.path_buf.as_str())?;
        Ok(())
    }

    fn build_link_target(
        &mut self,
        parsed: &ParsedTarHeader,
        kind: TarEntryKind,
    ) -> Result<(), StreamError> {
        self.link_buf.clear();
        if !matches!(kind, TarEntryKind::Symlink | TarEntryKind::HardLink) {
            return Ok(());
        }
        if let Some(override_link) = self
            .pending
            .linkpath
            .as_deref()
            .or(self.global.linkpath.as_deref())
        {
            self.link_buf.push_str(override_link);
            return Ok(());
        }
        let raw = self
            .buf
            .as_slice()
            .get(parsed.link_start..parsed.link_end)
            .unwrap_or(&[]);
        let target = core::str::from_utf8(raw).map_err(|_error| {
            err_cold(
                StreamErrorKind::InvalidTarHeader,
                157,
                "tar link target is not valid UTF-8",
            )
        })?;
        self.link_buf.push_str(target);
        Ok(())
    }

    fn validate_and_track_entry(&mut self, kind: TarEntryKind) -> Result<(), StreamError> {
        let entry_components = normalize_tar_components(self.path_buf.as_str());
        if traverses_symlink(&self.seen_symlinks, &entry_components) {
            return Err(err_cold(
                StreamErrorKind::InvalidTarPath,
                0,
                "tar entry path traverses an earlier symlink",
            ));
        }
        if !matches!(kind, TarEntryKind::Symlink | TarEntryKind::HardLink) {
            if !entry_components.is_empty() {
                self.seen_symlinks
                    .retain(|(existing, _)| existing.as_slice() != entry_components.as_slice());
            }
            return Ok(());
        }
        if entry_components.is_empty() {
            return Err(err_cold(
                StreamErrorKind::InvalidTarPath,
                0,
                "tar link entry path resolves to destination root",
            ));
        }
        let target = self.link_buf.as_str();
        if matches!(kind, TarEntryKind::Symlink) {
            let Some(target_segs) =
                symlink_target_escapes(&self.seen_symlinks, &entry_components, target)
            else {
                return Err(err_cold(
                    StreamErrorKind::InvalidTarPath,
                    157,
                    "tar symlink target escapes destination root",
                ));
            };
            self.seen_symlinks
                .retain(|(existing, _)| existing.as_slice() != entry_components.as_slice());
            self.seen_symlinks.push((entry_components, target_segs));
        } else {
            if sanitize_tar_path(target).is_err() {
                return Err(err_cold(
                    StreamErrorKind::InvalidTarPath,
                    157,
                    "tar hardlink target is unsafe",
                ));
            }
            let target_components = normalize_tar_components(target);
            if target_components.is_empty()
                || traverses_symlink(&self.seen_symlinks, &target_components)
                || lookup_symlink(&self.seen_symlinks, &target_components).is_some()
            {
                return Err(err_cold(
                    StreamErrorKind::InvalidTarPath,
                    157,
                    "tar hardlink target traverses or references a symlink",
                ));
            }
            self.seen_symlinks
                .retain(|(existing, _)| existing.as_slice() != entry_components.as_slice());
        }
        Ok(())
    }

    fn compact(&mut self) {
        if self.consumed > 0 {
            let consumed = self.consumed.min(self.buf.len());
            self.buf.as_mut_vec().drain(..consumed);
            self.consumed = 0;
        }
    }
}
