//! Reusable encode buffer (`AGENTS.md` template 4).

/// Capacity above which [`ScratchBuf::reset`] releases the buffer instead of
/// keeping it warm, so one huge LIST response never pins memory forever.
pub const SCRATCH_SHRINK_THRESHOLD: usize = 64 * 1024;

/// A reusable byte buffer for encoders: steady-state encoding into a warmed
/// `ScratchBuf` performs zero heap allocations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScratchBuf(Vec<u8>);

const _: () = assert!(core::mem::size_of::<ScratchBuf>() == 24);

impl ScratchBuf {
    /// An empty buffer (no allocation).
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// A buffer with `cap` bytes pre-reserved.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    /// Clears the contents, dropping the allocation when it grew past
    /// [`SCRATCH_SHRINK_THRESHOLD`].
    pub fn reset(&mut self) {
        self.0.clear();
        if self.0.capacity() > SCRATCH_SHRINK_THRESHOLD {
            self.0 = Vec::new();
        }
    }

    /// The underlying vector (encoders append to it).
    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }

    /// The bytes written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Number of bytes written.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when nothing has been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Current capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// Moves the bytes out, leaving an empty buffer.
    #[must_use]
    pub fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl AsRef<[u8]> for ScratchBuf {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_keeps_small_and_drops_large() {
        let mut b = ScratchBuf::with_capacity(16);
        b.as_mut_vec().extend_from_slice(b"abc");
        assert_eq!(b.as_slice(), b"abc");
        assert_eq!(b.len(), 3);
        b.reset();
        assert!(b.is_empty());
        assert!(b.capacity() >= 16);
        b.as_mut_vec().resize(SCRATCH_SHRINK_THRESHOLD + 1, 0);
        b.reset();
        assert_eq!(b.capacity(), 0);
        b.as_mut_vec().push(1);
        assert_eq!(b.take(), vec![1]);
        assert_eq!(ScratchBuf::new().as_ref(), b"");
    }
}
