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

/// Rejects absolute paths, NUL bytes, and `..` components in a tar entry path.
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
    write_octal_field(&mut header, 124, 12, 11, stored_size);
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
    let magic = header.get(257..263).unwrap_or(&[]);
    if !magic.starts_with(b"ustar") {
        return Err(err_cold(
            StreamErrorKind::InvalidTarHeader,
            257,
            "tar header is not POSIX ustar",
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
    let size = parse_octal_field(header.get(124..136).unwrap_or(&[]))?;
    let typeflag = header.get(156).copied().unwrap_or(0);
    if !matches!(typeflag, 0 | b'0' | b'1' | b'2' | b'5') {
        return Err(err_cold(
            StreamErrorKind::UnsupportedTarEntry,
            156,
            "tar entry type is not supported by safe reader",
        ));
    }
    let (name_start, name_end) = cstr_range(header, 0, 100);
    let (prefix_start, prefix_end) = cstr_range(header, 345, 155);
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

fn symlink_escapes(entry_path: &str, target: &str) -> bool {
    if target.is_empty() || target.starts_with('/') || target.as_bytes().contains(&0) {
        return true;
    }
    let mut components = 0usize;
    for component in entry_path.split('/') {
        if !component.is_empty() && component != "." {
            components = components.saturating_add(1);
        }
    }
    let mut depth = components.saturating_sub(1);
    for component in target.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return true;
                }
                depth = depth.saturating_sub(1);
            }
            _ => depth = depth.saturating_add(1),
        }
    }
    false
}

/// Split-tolerant streaming tar reader with checksum and path-safety checks.
pub struct TarReader {
    max_entry_size: usize,
    buf: ScratchBuf,
    path_buf: String,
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
    /// # Errors
    /// Returns errors for corrupt checksums/headers, oversized entries, unsafe
    /// paths (`..`, absolute, NUL), escaping symlinks, and unsupported types.
    pub fn next_entry(&mut self) -> Result<Option<TarEntryRef<'_>>, StreamError> {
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
        self.build_path_and_validate(&parsed)?;
        let size_usize = usize::try_from(parsed.size).map_err(|_error| {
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
            .checked_add(tar_padding_len(parsed.size))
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
        self.validate_link(&parsed, kind)?;
        self.consumed = total;
        let bytes = self.buf.as_slice();
        let data = bytes
            .get(TAR_BLOCK_SIZE..TAR_BLOCK_SIZE.saturating_add(size_usize))
            .unwrap_or(&[]);
        let link_name = if matches!(kind, TarEntryKind::Symlink | TarEntryKind::HardLink) {
            let raw = bytes.get(parsed.link_start..parsed.link_end).unwrap_or(&[]);
            Some(core::str::from_utf8(raw).map_err(|_error| {
                err_cold(
                    StreamErrorKind::InvalidTarHeader,
                    157,
                    "tar link target is not valid UTF-8",
                )
            })?)
        } else {
            None
        };
        Ok(Some(TarEntryRef {
            path: self.path_buf.as_str(),
            link_name,
            mode: parsed.mode,
            size: parsed.size,
            kind,
            data,
        }))
    }

    fn build_path_and_validate(&mut self, parsed: &ParsedTarHeader) -> Result<(), StreamError> {
        self.path_buf.clear();
        {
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

    fn validate_link(
        &self,
        parsed: &ParsedTarHeader,
        kind: TarEntryKind,
    ) -> Result<(), StreamError> {
        if !matches!(kind, TarEntryKind::Symlink | TarEntryKind::HardLink) {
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
        if matches!(kind, TarEntryKind::Symlink) {
            if symlink_escapes(self.path_buf.as_str(), target) {
                return Err(err_cold(
                    StreamErrorKind::InvalidTarPath,
                    157,
                    "tar symlink target escapes destination root",
                ));
            }
        } else if sanitize_tar_path(target).is_err() {
            return Err(err_cold(
                StreamErrorKind::InvalidTarPath,
                157,
                "tar hardlink target is unsafe",
            ));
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
