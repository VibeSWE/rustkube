//! Pure-Rust standard base64 decoder and encoder for kubeconfig `*-data` fields.

use crate::error::{KubeconfigError, KubeconfigErrorKind, err_cold};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn invalid_base64(detail: &str) -> KubeconfigError {
    err_cold(KubeconfigErrorKind::InvalidBase64, detail)
}

fn b64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_char(value: u8) -> char {
    let index = usize::from(value & 0x3f);
    ALPHABET.get(index).map_or('A', |&byte| char::from(byte))
}

/// Decodes standard base64 (RFC 4648 alphabet) while ignoring ASCII whitespace.
///
/// Padding is validated when present; unpadded input is accepted as long as the length is not
/// congruent to `1 mod 4` and trailing bits are zero.
///
/// # Errors
/// Returns [`KubeconfigErrorKind::InvalidBase64`] for invalid characters, padding placement, or
/// non-zero trailing bits. Error details never echo input data.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, KubeconfigError> {
    let mut out = Vec::with_capacity(input.len().saturating_mul(3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut sextets: usize = 0;
    let mut pad: usize = 0;
    let mut seen_pad = false;
    for &byte in input.as_bytes() {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'=' => {
                seen_pad = true;
                pad += 1;
                if pad > 2 {
                    return Err(invalid_base64("base64 padding exceeds two characters"));
                }
            }
            _ => {
                if seen_pad {
                    return Err(invalid_base64("base64 data appears after padding"));
                }
                let Some(value) = b64_value(byte) else {
                    return Err(invalid_base64("base64 input contains an invalid character"));
                };
                sextets += 1;
                acc = (acc << 6) | u32::from(value);
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    let shift = bits;
                    let raw = u8::try_from((acc >> shift) & 0xff)
                        .map_err(|_err| invalid_base64("base64 byte overflow"))?;
                    out.push(raw);
                    acc = if bits == 0 {
                        0
                    } else {
                        acc & ((1u32 << bits) - 1)
                    };
                }
            }
        }
    }
    if seen_pad {
        let total = sextets.saturating_add(pad);
        if !total.is_multiple_of(4) {
            return Err(invalid_base64(
                "base64 padded length is not a multiple of four",
            ));
        }
        let expected_remainder = 4usize.saturating_sub(pad);
        if sextets % 4 != expected_remainder {
            return Err(invalid_base64(
                "base64 padding count does not match data length",
            ));
        }
    } else if sextets % 4 == 1 {
        return Err(invalid_base64("base64 length is invalid without padding"));
    }
    if bits >= 6 {
        return Err(invalid_base64("base64 input has a dangling sextet"));
    }
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if (acc & mask) != 0 {
            return Err(invalid_base64("base64 trailing bits are not zero"));
        }
    }
    Ok(out)
}

/// Encodes bytes as padded standard base64.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    let capacity = input.len().saturating_add(2) / 3 * 4;
    let mut out = String::with_capacity(capacity);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let &[a, b, c] = chunk else {
            continue;
        };
        let word = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.push(b64_char(u8::try_from((word >> 18) & 0x3f).unwrap_or(0)));
        out.push(b64_char(u8::try_from((word >> 12) & 0x3f).unwrap_or(0)));
        out.push(b64_char(u8::try_from((word >> 6) & 0x3f).unwrap_or(0)));
        out.push(b64_char(u8::try_from(word & 0x3f).unwrap_or(0)));
    }
    match chunks.remainder() {
        [a] => {
            let word = u32::from(*a) << 16;
            out.push(b64_char(u8::try_from((word >> 18) & 0x3f).unwrap_or(0)));
            out.push(b64_char(u8::try_from((word >> 12) & 0x3f).unwrap_or(0)));
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let word = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(b64_char(u8::try_from((word >> 18) & 0x3f).unwrap_or(0)));
            out.push(b64_char(u8::try_from((word >> 12) & 0x3f).unwrap_or(0)));
            out.push(b64_char(u8::try_from((word >> 6) & 0x3f).unwrap_or(0)));
            out.push('=');
        }
        _ => {}
    }
    out
}
