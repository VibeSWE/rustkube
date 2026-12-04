//! Shared loopback TCP framing, configurable RTT/Tailscale-jitter injection, and latency stats.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Minimum valid RPC frame payload length (rejects empty / tiny frames that could decode as
/// default-valued Raft messages such as `MsgHup`).
pub const MIN_FRAME_LEN: usize = 4;

/// Maximum single RPC frame accepted over the spike's loopback TCP transport (16 MiB).
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Default bounded read timeout for idle/stalled inbound peer TCP connections.
pub const INBOUND_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Configurable per-message network delay profile (models LAN + Tailscale jitter).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NetDelayProfile {
    /// Minimum one-way delay in microseconds (`500` µs one-way ≈ `1 ms` RTT).
    pub base_one_way_us: u64,
    /// Additional uniform pseudo-random one-way jitter in microseconds (`2500` µs ≈ `0..5 ms` RTT jitter).
    pub jitter_one_way_us: u64,
}

impl NetDelayProfile {
    /// Zero artificial network delay (raw loopback TCP).
    #[must_use]
    pub const fn loopback() -> Self {
        Self {
            base_one_way_us: 0,
            jitter_one_way_us: 0,
        }
    }

    /// 1 ms base LAN RTT + 0–5 ms simulated Tailscale jitter (0.5 ms base + 0..2.5 ms one-way).
    #[must_use]
    pub const fn lan_plus_tailscale_jitter() -> Self {
        Self {
            base_one_way_us: 500,
            jitter_one_way_us: 2_500,
        }
    }
}

/// Deterministic lock-free xorshift jitter generator for network delay injection.
#[derive(Debug)]
pub struct NetDelayInjector {
    profile: NetDelayProfile,
    rng_state: AtomicU64,
}

impl NetDelayInjector {
    /// Creates a new delay injector from `profile` and a non-zero seed.
    #[must_use]
    pub fn new(profile: NetDelayProfile, seed: u64) -> Arc<Self> {
        let init = if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        };
        Arc::new(Self {
            profile,
            rng_state: AtomicU64::new(init),
        })
    }

    /// Computes the next one-way delay duration.
    #[must_use]
    pub fn next_delay(&self) -> Duration {
        let base = self.profile.base_one_way_us;
        let jitter = self.profile.jitter_one_way_us;
        if base == 0 && jitter == 0 {
            return Duration::ZERO;
        }
        let extra = if jitter == 0 {
            0
        } else {
            let x = self.next_u64();
            x % (jitter + 1)
        };
        Duration::from_micros(base + extra)
    }

    /// Sleeps for the next injected one-way delay (no-op when profile is zero).
    pub async fn delay_one_way(&self) {
        let dur = self.next_delay();
        if !dur.is_zero() {
            tokio::time::sleep(dur).await;
        }
    }

    fn next_u64(&self) -> u64 {
        let mut prev = self.rng_state.load(Ordering::Relaxed);
        loop {
            let mut x = prev;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            match self.rng_state.compare_exchange_weak(
                prev,
                x,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return x,
                Err(actual) => prev = actual,
            }
        }
    }
}

/// Writes a length-prefixed frame (`[u32 BE len][payload]`) to `stream`.
///
/// Rejects payloads shorter than [`MIN_FRAME_LEN`] or larger than [`MAX_FRAME_LEN`].
pub async fn write_frame<W: AsyncWrite + Unpin>(stream: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() < MIN_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame shorter than MIN_FRAME_LEN",
        ));
    }
    if payload.len() > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds MAX_FRAME_LEN",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    Ok(())
}

/// Reads a length-prefixed frame (`[u32 BE len][payload]`) from `stream`.
///
/// Returns `Ok(None)` on clean EOF before the 4-byte length prefix.
/// Rejects `len < MIN_FRAME_LEN` (preventing zero-length frames from decoding as `MsgHup`)
/// and `len > MAX_FRAME_LEN`.
pub async fn read_frame<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < hdr.len() {
        let n = stream.read(&mut hdr[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated frame length header",
            ));
        }
        read_so_far += n;
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len < MIN_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame shorter than MIN_FRAME_LEN",
        ));
    }
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame exceeds MAX_FRAME_LEN",
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

/// Summary latency statistics in microseconds.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LatencyStats {
    /// Sample count.
    pub count: usize,
    /// Minimum observed latency (µs).
    pub min_us: u64,
    /// 50th percentile latency (µs).
    pub p50_us: u64,
    /// 95th percentile latency (µs).
    pub p95_us: u64,
    /// 99th percentile latency (µs).
    pub p99_us: u64,
    /// Maximum observed latency (µs).
    pub max_us: u64,
    /// Arithmetic mean latency (µs).
    pub mean_us: u64,
}

impl LatencyStats {
    /// Computes exact percentile statistics from a slice of microsecond samples.
    #[must_use]
    pub fn from_samples_us(samples: &[u64]) -> Self {
        if samples.is_empty() {
            return Self {
                count: 0,
                min_us: 0,
                p50_us: 0,
                p95_us: 0,
                p99_us: 0,
                max_us: 0,
                mean_us: 0,
            };
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let sum: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
        let count = sorted.len();
        let mean_us = (sum / (count as u128)) as u64;
        Self {
            count,
            min_us: sorted[0],
            p50_us: percentile(&sorted, 50),
            p95_us: percentile(&sorted, 95),
            p99_us: percentile(&sorted, 99),
            max_us: sorted[count - 1],
            mean_us,
        }
    }
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_mul(pct)).saturating_sub(1) / 100;
    let clamped = idx.min(sorted.len() - 1);
    sorted[clamped]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use proptest::prelude::*;
    use std::io::Cursor;

    #[tokio::test(flavor = "current_thread")]
    async fn read_frame_rejects_zero_and_tiny_lengths() {
        for bad_len in 0..MIN_FRAME_LEN as u32 {
            let mut wire = bad_len.to_be_bytes().to_vec();
            wire.extend(std::iter::repeat_n(0xAA, bad_len as usize));
            let mut cur = Cursor::new(wire);
            let err = read_frame(&mut cur)
                .await
                .expect_err("must reject len < MIN_FRAME_LEN");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        let too_big = (MAX_FRAME_LEN as u32 + 1).to_be_bytes().to_vec();
        let mut cur = Cursor::new(too_big);
        let err = read_frame(&mut cur)
            .await
            .expect_err("must reject len > MAX_FRAME_LEN");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn read_frame_clean_eof_and_truncated_header() {
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert_eq!(read_frame(&mut empty).await.expect("clean eof"), None);

        let mut short_hdr = Cursor::new(vec![0u8, 1, 2]);
        let err = read_frame(&mut short_hdr)
            .await
            .expect_err("truncated header must err");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn prop_frame_roundtrip_and_arbitrary_wire_safety(
            payload in prop::collection::vec(any::<u8>(), MIN_FRAME_LEN..4096),
            junk in prop::collection::vec(any::<u8>(), 0..512),
        ) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("rt");
            rt.block_on(async {
                // 1. Valid write_frame -> read_frame round-trip.
                let mut wire = Vec::new();
                write_frame(&mut wire, &payload).await.expect("write");
                let mut cur = Cursor::new(wire.clone());
                let decoded = read_frame(&mut cur).await.expect("read");
                prop_assert_eq!(decoded, Some(payload));
                prop_assert_eq!(read_frame(&mut cur).await.expect("eof"), None);

                // 2. Truncated frame must always return Err(UnexpectedEof), never Ok.
                let cut = wire.len() - 1;
                let mut trunc = Cursor::new(wire[..cut].to_vec());
                prop_assert!(read_frame(&mut trunc).await.is_err());

                // 3. Arbitrary wire bytes never panic and never return < MIN_FRAME_LEN.
                let mut junk_cur = Cursor::new(junk);
                if let Ok(Some(frame)) = read_frame(&mut junk_cur).await {
                    prop_assert!(frame.len() >= MIN_FRAME_LEN);
                    prop_assert!(frame.len() <= MAX_FRAME_LEN);
                }
                Ok(())
            })?;
        }
    }
}
