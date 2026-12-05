//! Reusable byte scratch buffer with a 64 KiB retained-capacity cap.

/// Reusable byte buffer for TCP framing and upstream query remapping.
///
/// [`ScratchBuf::reset`] clears the buffer and releases its backing allocation
/// whenever capacity exceeds [`Self::MAX_RETAINED_CAPACITY`] (64 KiB) so
/// sporadic large TCP responses never permanently bloat RSS.
#[derive(Debug, Default)]
pub struct ScratchBuf(Vec<u8>);

const _: () = assert!(core::mem::size_of::<ScratchBuf>() <= 24);

impl ScratchBuf {
    /// Maximum capacity retained across [`Self::reset`] calls (`64 KiB`).
    pub const MAX_RETAINED_CAPACITY: usize = 64 * 1024;

    /// Creates an empty scratch buffer with zero initial allocation.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Creates a scratch buffer pre-sized for `capacity` bytes.
    #[inline]
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    /// Clears the buffer and drops oversized (> 64 KiB) allocations.
    #[inline]
    pub fn reset(&mut self) {
        self.reset_capped(Self::MAX_RETAINED_CAPACITY);
    }

    /// Clears the buffer and releases its backing allocation whenever capacity
    /// exceeds `max_retained` bytes.
    #[inline]
    pub fn reset_capped(&mut self, max_retained: usize) {
        self.0.clear();
        if self.0.capacity() > max_retained {
            self.0 = Vec::new();
        }
    }

    /// Resizes the buffer to `len` zeroed bytes, reusing existing capacity when possible.
    ///
    /// When `len <= Self::MAX_RETAINED_CAPACITY`, reserves exact capacity so
    /// growing up to `MAX_TCP_MESSAGE_LEN` (`65,535 B`) never overshoots the
    /// `64 KiB` retention ceiling and triggers churn on [`Self::reset`].
    #[inline]
    pub fn resize_zeroed(&mut self, len: usize) {
        self.0.clear();
        if len > self.0.capacity() && len <= Self::MAX_RETAINED_CAPACITY {
            self.0.reserve_exact(len);
        }
        self.0.resize(len, 0);
    }

    /// Borrows the current contents as a byte slice.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Borrows the current contents as a mutable byte slice.
    #[inline]
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Returns the current retained heap capacity in bytes.
    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }
}
