//! Minimal gogo-protobuf primitives for the well-known message bodies
//! (`Timestamp`, `Duration`, `Quantity`, `IntOrString`, raw bytes wrappers).
//!
//! Decoding mirrors the gogo-generated `Unmarshal` loops in
//! `k8s.io/apimachinery/pkg/apis/meta/v1/generated.pb.go`: field numbers are
//! `int32(key >> 3)` and must be positive, a varint may use at most ten bytes
//! (bits past 64 are dropped), and unknown fields (groups included, tracked
//! with a counter rather than recursion) are skipped.

use super::error::{Error, ErrorKind, err};

pub(crate) const WT_VARINT: u32 = 0;
pub(crate) const WT_I64: u32 = 1;
pub(crate) const WT_LEN: u32 = 2;
pub(crate) const WT_SGROUP: u32 = 3;
pub(crate) const WT_EGROUP: u32 = 4;
pub(crate) const WT_I32: u32 = 5;

#[cold]
#[inline(never)]
fn proto_err(what: &'static str) -> Error {
    err(ErrorKind::Proto, what)
}

/// Bytes needed to varint-encode `v`.
#[inline]
pub(crate) fn varint_len(v: u64) -> usize {
    (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
}

/// Bytes needed to varint-encode two's-complement signed `v`.
#[inline]
pub(crate) fn varint_i64_len(v: i64) -> usize {
    varint_len(u64::from_ne_bytes(v.to_ne_bytes()))
}

/// Appends `v` as a varint.
#[inline]
pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        let [lo, ..] = v.to_le_bytes();
        out.push(lo | 0x80);
        v >>= 7;
    }
    let [lo, ..] = v.to_le_bytes();
    out.push(lo);
}

/// Appends two's-complement signed `v` as a protobuf `int64` varint.
#[inline]
pub(crate) fn put_varint_i64(out: &mut Vec<u8>, v: i64) {
    put_varint(out, u64::from_ne_bytes(v.to_ne_bytes()));
}

/// Appends a length-delimited field (`key`, length, bytes).
#[inline]
pub(crate) fn put_bytes(out: &mut Vec<u8>, key: u8, b: &[u8]) {
    out.push(key);
    put_varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// Encoded size of a length-delimited field with a one-byte key.
#[inline]
pub(crate) fn bytes_len(n: usize) -> usize {
    1 + varint_len(n as u64) + n
}

/// Reads a varint at `*i` (ten bytes at most).
///
/// The 10th byte may only carry bit 63 (`0x00` or `0x01`): a larger value
/// would set bits beyond 64 (and a continuation bit makes it 11+ bytes), so
/// it is rejected as an overflow instead of silently dropping the high bits
/// (the same rule as `rk-wire`'s `read_varint_checked`).
#[inline]
pub(crate) fn read_varint(b: &[u8], i: &mut usize) -> Result<u64, Error> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let Some(&c) = b.get(*i) else {
            return Err(proto_err("unexpected EOF"));
        };
        *i += 1;
        if shift == 63 && c > 1 {
            return Err(proto_err("integer overflow"));
        }
        v |= u64::from(c & 0x7f) << shift;
        if c < 0x80 {
            return Ok(v);
        }
    }
    Err(proto_err("integer overflow"))
}

/// Reads a protobuf `int64` varint (two's-complement 64-bit).
#[inline]
pub(crate) fn read_varint_i64(b: &[u8], i: &mut usize) -> Result<i64, Error> {
    Ok(i64::from_ne_bytes(read_varint(b, i)?.to_ne_bytes()))
}

/// Reads a protobuf `int32` varint with gogo's low-32-bit truncation.
#[inline]
pub(crate) fn read_varint_i32(b: &[u8], i: &mut usize) -> Result<i32, Error> {
    let [b0, b1, b2, b3, ..] = read_varint(b, i)?.to_le_bytes();
    Ok(i32::from_le_bytes([b0, b1, b2, b3]))
}

/// Reads a length-delimited value at `*i`.
pub(crate) fn read_len<'b>(b: &'b [u8], i: &mut usize) -> Result<&'b [u8], Error> {
    let n = read_varint(b, i)?;
    // gogo: `int(msglen)` must be non-negative and `iNdEx + msglen` must not wrap.
    let n = usize::try_from(n)
        .ok()
        .filter(|&n| isize::try_from(n).is_ok())
        .ok_or_else(|| proto_err("negative length"))?;
    let end = i
        .checked_add(n)
        .ok_or_else(|| proto_err("negative length"))?;
    let s = b.get(*i..end).ok_or_else(|| proto_err("unexpected EOF"))?;
    *i = end;
    Ok(s)
}

fn skip_fixed(b: &[u8], i: &mut usize, n: usize) -> Result<(), Error> {
    *i = i
        .checked_add(n)
        .filter(|&e| e <= b.len())
        .ok_or_else(|| proto_err("unexpected EOF"))?;
    Ok(())
}

/// Skips one field of wire type `wt` (gogo `skipGenerated`).
pub(crate) fn skip_field(b: &[u8], i: &mut usize, wt: u32) -> Result<(), Error> {
    let mut depth = 0usize;
    let mut wt = wt;
    loop {
        match wt {
            WT_VARINT => {
                read_varint(b, i)?;
            }
            WT_I64 => skip_fixed(b, i, 8)?,
            WT_LEN => {
                read_len(b, i)?;
            }
            WT_I32 => skip_fixed(b, i, 4)?,
            WT_SGROUP => depth += 1,
            WT_EGROUP => {
                if depth == 0 {
                    return Err(proto_err("unexpected end group"));
                }
                depth -= 1;
            }
            _ => return Err(proto_err("illegal wireType")),
        }
        if depth == 0 {
            return Ok(());
        }
        let k = read_varint(b, i)?;
        wt = (k & 7) as u32;
    }
}

/// Fails unless the wire type is `want`.
#[inline]
pub(crate) fn expect(wt: u32, want: u32) -> Result<(), Error> {
    if wt == want {
        Ok(())
    } else {
        Err(proto_err("wrong wireType for field"))
    }
}

/// Iterates `(field number, wire type)` pairs of a message body, calling `f`
/// with the cursor positioned at the field value.
pub(crate) fn fields(
    b: &[u8],
    mut f: impl FnMut(u32, u32, &mut usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut i = 0;
    while i < b.len() {
        let k = read_varint(b, &mut i)?;
        let [b0, b1, b2, b3, ..] = (k >> 3).to_le_bytes();
        let tag = i32::from_le_bytes([b0, b1, b2, b3]);
        let [k0, ..] = k.to_le_bytes();
        let wt = u32::from(k0 & 7);
        if wt == WT_EGROUP {
            return Err(proto_err("wiretype end group for non-group"));
        }
        let Ok(tag) = u32::try_from(tag) else {
            return Err(proto_err("illegal tag"));
        };
        if tag == 0 {
            return Err(proto_err("illegal tag"));
        }
        f(tag, wt, &mut i)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_and_len() {
        for v in [0u64, 1, 127, 128, 300, u64::from(u32::MAX), u64::MAX] {
            let mut out = Vec::new();
            put_varint(&mut out, v);
            assert_eq!(out.len(), varint_len(v));
            let mut i = 0;
            assert_eq!(read_varint(&out, &mut i).unwrap(), v);
            assert_eq!(i, out.len());
        }
        let mut i = 0;
        assert!(read_varint(&[0xff; 11], &mut i).is_err());
        let mut i = 0;
        assert!(read_varint(&[0x80], &mut i).is_err());
        // A terminal 10th byte may only carry bit 63.
        let mut ten = [0xff_u8; 10];
        for (last, ok) in [(0x00, true), (0x01, true), (0x02, false), (0x7f, false)] {
            ten[9] = last;
            let mut i = 0;
            let r = read_varint(&ten, &mut i);
            assert_eq!(r.is_ok(), ok, "10th byte {last:#04x}");
            if ok {
                assert_eq!(i, 10);
            }
        }
        ten[9] = 0x01;
        let mut i = 0;
        assert_eq!(read_varint(&ten, &mut i).unwrap(), u64::MAX);
    }

    #[test]
    fn skips_groups_and_rejects_garbage() {
        // field 5 start-group, field 1 varint, end-group 5.
        let b = [0x08, 0x01, 0x2c];
        let mut i = 0;
        skip_field(&b, &mut i, WT_SGROUP).unwrap();
        assert_eq!(i, 3);
        let mut i = 0;
        assert!(skip_field(&[], &mut i, 7).is_err());
        assert!(fields(&[0x00], |_, _, _| Ok(())).is_err());
        assert!(fields(&[0x0c], |_, _, _| Ok(())).is_err());
    }
}
