//! Allocation-free decimal integer formatting helpers.

use std::fmt;

use kctl_dyndoc::ScratchBuf;

/// Appends an unsigned integer's base-10 representation without allocating.
pub(crate) fn push_u128(mut value: u128, out: &mut ScratchBuf) {
    if value == 0 {
        out.push_byte(b'0');
        return;
    }
    let mut digits = [0u8; 40];
    let mut len = 0usize;
    while value > 0 {
        let digit = u8::try_from(value % 10).unwrap_or(0);
        value /= 10;
        let Some(slot) = digits.get_mut(len) else {
            break;
        };
        *slot = b'0' + digit;
        len += 1;
    }
    for slot in digits.iter().take(len).rev() {
        out.push_byte(*slot);
    }
}

/// Appends a signed 64-bit integer without allocating.
pub(crate) fn push_i64(value: i64, out: &mut ScratchBuf) {
    if value < 0 {
        out.push_byte(b'-');
    }
    push_u128(u128::from(value.unsigned_abs()), out);
}

/// Appends an unsigned 64-bit integer without allocating.
pub(crate) fn push_u64(value: u64, out: &mut ScratchBuf) {
    push_u128(u128::from(value), out);
}

/// `fmt::Write` adapter that appends UTF-8 fragments directly into a [`ScratchBuf`].
pub(crate) struct ScratchWriter<'a>(pub(crate) &'a mut ScratchBuf);

impl fmt::Write for ScratchWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.push_str(s);
        Ok(())
    }
}
