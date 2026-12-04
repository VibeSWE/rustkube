//! Little-endian, bounds-checked encode / decode helpers shared by every HA codec.
//!
//! The reader never panics, never indexes and never trusts a length field beyond the
//! bytes actually present (each codec's proptest feeds it arbitrary bytes).

use crate::codec::CodecError;

pub(crate) fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

pub(crate) fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// `len u32` + raw bytes.
pub(crate) fn put_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), CodecError> {
    let len = u32::try_from(b.len()).map_err(|_too_long| CodecError::TooLarge)?;
    put_u32(out, len);
    out.extend_from_slice(b);
    Ok(())
}

/// Appends the CRC32C of `out[start..]`.
pub(crate) fn seal_crc(out: &mut Vec<u8>, start: usize) {
    let crc = rk_wal::crc32c(out.get(start..).unwrap_or_default());
    put_u32(out, crc);
}

/// Splits `buf` into `(body, crc)` and verifies the trailing CRC32C over `body`.
pub(crate) fn check_crc(buf: &[u8]) -> Result<&[u8], CodecError> {
    let Some(split) = buf.len().checked_sub(4) else {
        return Err(CodecError::Truncated);
    };
    let (body, crc) = buf.split_at(split);
    let mut raw = [0u8; 4];
    raw.copy_from_slice(crc);
    if rk_wal::crc32c(body) != u32::from_le_bytes(raw) {
        return Err(CodecError::BadCrc);
    }
    Ok(body)
}

/// Cursor over a byte slice.
pub(crate) struct Rd<'a> {
    buf: &'a [u8],
}

impl<'a> Rd<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Rd { buf }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.buf.len() < n {
            return Err(CodecError::Truncated);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, CodecError> {
        let [b] = self.array::<1>()?;
        Ok(b)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], CodecError> {
        let n = usize::try_from(self.u32()?).map_err(|_too_long| CodecError::TooLarge)?;
        self.take(n)
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn finish(&self) -> Result<(), CodecError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }
}
