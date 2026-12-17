//! RFC 9110 §12.5.3 `Accept-Encoding` negotiation and bounded `zstd` / `gzip`
//! response compression for kubelet HTTP/1.1 endpoints (`/metrics`, `/metrics/resource`,
//! `/stats/summary`, and non-follow `/containerLogs`).

use std::io::{self, Write as _};

use bytes::Bytes;
use http::header::ACCEPT_ENCODING;
use tokio::sync::{mpsc, watch};

/// Minimum uncompressed payload size (bytes) compressed when `identity` is still
/// acceptable. Smaller bodies stay uncompressed unless the client rejects
/// `identity` (`identity;q=0`).
pub(crate) const COMPRESS_MIN_BYTES: usize = 512;

/// Chunk threshold at which the streaming log compressor flushes compressed
/// bytes downstream.
const STREAM_FLUSH_BYTES: usize = 16 * 1024;

/// Default zstd compression level (fast + ~88–93% reduction on Prometheus/JSON).
const ZSTD_LEVEL: i32 = 3;

/// Supported compressed content-codings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentEncoding {
    /// RFC 1952 gzip (`Content-Encoding: gzip`).
    Gzip,
    /// RFC 8878 Zstandard (`Content-Encoding: zstd`).
    Zstd,
}

impl ContentEncoding {
    /// Canonical `Content-Encoding` header token.
    pub(crate) const fn header_value(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        }
    }
}

/// Outcome of RFC 9110 §12.5.3 `Accept-Encoding` negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Negotiation {
    /// Serve uncompressed (`identity`).
    Identity,
    /// Compress with `encoding` when payload length `>= COMPRESS_MIN_BYTES` (or
    /// unconditionally when `force` is `true` because `identity` was rejected).
    Compress {
        encoding: ContentEncoding,
        force: bool,
    },
    /// Client rejected every supported coding including `identity` (`406`).
    NotAcceptable,
}

/// Parse an RFC 9110 `qvalue` parameter (`0.0..=1.0`); invalid values yield `0.0`.
fn parse_qvalue(raw: &str) -> f32 {
    raw.trim()
        .parse::<f32>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 1.0)
        .unwrap_or(0.0)
}

/// Negotiate `zstd` > `gzip`/`x-gzip` > `identity` across all `Accept-Encoding`
/// header lines in `headers` (RFC 9110 §12.5.3).
pub(crate) fn negotiate(headers: &http::HeaderMap) -> Negotiation {
    let mut values = headers.get_all(ACCEPT_ENCODING).iter().peekable();
    if values.peek().is_none() {
        return Negotiation::Identity;
    }

    let mut zstd_q: Option<f32> = None;
    let mut gzip_q: Option<f32> = None;
    let mut identity_q: Option<f32> = None;
    let mut star_q: Option<f32> = None;

    for val in values {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(',') {
            let mut params = part.split(';');
            let coding = params.next().unwrap_or("").trim();
            if coding.is_empty() {
                continue;
            }
            let mut q = 1.0_f32;
            for param in params {
                if let Some((k, v)) = param.trim().split_once('=') {
                    if k.trim().eq_ignore_ascii_case("q") {
                        q = parse_qvalue(v);
                    }
                }
            }
            if coding.eq_ignore_ascii_case("zstd") {
                zstd_q = Some(zstd_q.map_or(q, |prev| prev.max(q)));
            } else if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
                gzip_q = Some(gzip_q.map_or(q, |prev| prev.max(q)));
            } else if coding.eq_ignore_ascii_case("identity") {
                identity_q = Some(identity_q.map_or(q, |prev| prev.max(q)));
            } else if coding == "*" {
                star_q = Some(star_q.map_or(q, |prev| prev.max(q)));
            }
        }
    }

    let eff_zstd = zstd_q.or(star_q).unwrap_or(0.0);
    let eff_gzip = gzip_q.or(star_q).unwrap_or(0.0);
    let eff_identity = identity_q.or(star_q).unwrap_or(1.0);
    let can_identity = eff_identity > 0.0;

    // Prefer higher q; on ties prefer `zstd` over `gzip`.
    let best_compressed = if eff_zstd > 0.0 && eff_zstd >= eff_gzip {
        Some((ContentEncoding::Zstd, eff_zstd))
    } else if eff_gzip > 0.0 {
        Some((ContentEncoding::Gzip, eff_gzip))
    } else {
        None
    };

    if let Some((encoding, q_enc)) = best_compressed {
        // Honour an explicit client preference for `identity` over compressed codings.
        if identity_q.is_some() && eff_identity > q_enc {
            return Negotiation::Identity;
        }
        return Negotiation::Compress {
            encoding,
            force: !can_identity,
        };
    }

    if can_identity {
        Negotiation::Identity
    } else {
        Negotiation::NotAcceptable
    }
}

/// Compress `raw` in one shot using `encoding`.
#[allow(
    clippy::disallowed_methods,
    reason = "pre-existing one-shot zstd compression pending reusable CCtx migration"
)]
pub(crate) fn compress_bytes(raw: &[u8], encoding: ContentEncoding) -> io::Result<Vec<u8>> {
    match encoding {
        ContentEncoding::Zstd => zstd::bulk::compress(raw, ZSTD_LEVEL),
        ContentEncoding::Gzip => {
            let mut enc = flate2::write::GzEncoder::new(
                Vec::with_capacity(raw.len() / 4 + 64),
                flate2::Compression::default(),
            );
            enc.write_all(raw)?;
            enc.finish()
        }
    }
}

/// Apply `negotiation` to a complete response buffer, returning the wire payload
/// and the applied `ContentEncoding` (`None` when served uncompressed).
pub(crate) fn encode_payload(
    raw: Vec<u8>,
    negotiation: Negotiation,
) -> io::Result<(Bytes, Option<ContentEncoding>)> {
    match negotiation {
        Negotiation::Identity | Negotiation::NotAcceptable => Ok((Bytes::from(raw), None)),
        Negotiation::Compress { encoding, force } => {
            if !force && raw.len() < COMPRESS_MIN_BYTES {
                return Ok((Bytes::from(raw), None));
            }
            let compressed = compress_bytes(&raw, encoding)?;
            Ok((Bytes::from(compressed), Some(encoding)))
        }
    }
}

enum StreamEncoder {
    Zstd(zstd::stream::write::Encoder<'static, Vec<u8>>),
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
}

impl StreamEncoder {
    fn new(encoding: ContentEncoding) -> io::Result<Self> {
        match encoding {
            ContentEncoding::Zstd => {
                let enc = zstd::stream::write::Encoder::new(
                    Vec::with_capacity(STREAM_FLUSH_BYTES),
                    ZSTD_LEVEL,
                )?;
                Ok(Self::Zstd(enc))
            }
            ContentEncoding::Gzip => Ok(Self::Gzip(flate2::write::GzEncoder::new(
                Vec::with_capacity(STREAM_FLUSH_BYTES),
                flate2::Compression::default(),
            ))),
        }
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Zstd(enc) => enc.write_all(data),
            Self::Gzip(enc) => enc.write_all(data),
        }
    }

    fn flush_chunk(&mut self) -> io::Result<Bytes> {
        let buf = match self {
            Self::Zstd(enc) => {
                enc.flush()?;
                enc.get_mut()
            }
            Self::Gzip(enc) => {
                enc.flush()?;
                enc.get_mut()
            }
        };
        Ok(Bytes::from(core::mem::take(buf)))
    }

    fn finish(self) -> io::Result<Bytes> {
        let out = match self {
            Self::Zstd(enc) => enc.finish()?,
            Self::Gzip(enc) => enc.finish()?,
        };
        Ok(Bytes::from(out))
    }
}

/// Keep channel waits asynchronous and offload individual codec steps onto the
/// blocking pool so slow clients or long-lived follow streams never pin blocking
/// worker threads while waiting for log reads or downstream backpressure.
pub(crate) async fn pump_compressed_stream(
    initial: Bytes,
    mut rx: mpsc::Receiver<io::Result<Bytes>>,
    out_tx: mpsc::Sender<io::Result<Bytes>>,
    encoding: ContentEncoding,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut enc = match StreamEncoder::new(encoding) {
        Ok(enc) => enc,
        Err(error) => {
            drop(out_tx.send(Err(error)).await);
            return;
        }
    };
    let mut first = true;
    let mut pending = 0usize;
    let mut next = Some(Ok(initial));
    loop {
        if out_tx.is_closed() {
            return;
        }
        if *shutdown.borrow() {
            drop(
                out_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "stream interrupted by shutdown",
                    )))
                    .await,
            );
            return;
        }
        let item = match next.take() {
            Some(item) => Some(item),
            None => tokio::select! {
                biased;
                () = out_tx.closed() => return,
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        drop(
                            out_tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "stream interrupted by shutdown",
                                )))
                                .await,
                        );
                        return;
                    }
                    continue;
                }
                item = rx.recv() => item,
            },
        };
        let Some(chunk) = item else {
            match tokio::task::spawn_blocking(move || enc.finish()).await {
                Ok(Ok(tail)) if !tail.is_empty() => drop(out_tx.send(Ok(tail)).await),
                Ok(Ok(_)) => {}
                Ok(Err(error)) => drop(out_tx.send(Err(error)).await),
                Err(error) => drop(out_tx.send(Err(io::Error::other(error))).await),
            }
            return;
        };
        // Do not finalize a frame after an upstream read error.
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(error) => {
                drop(out_tx.send(Err(error)).await);
                return;
            }
        };
        let step = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            for part in chunk.chunks(STREAM_FLUSH_BYTES) {
                enc.write_all(part)?;
                pending += part.len();
                if first || pending >= STREAM_FLUSH_BYTES {
                    first = false;
                    let flushed = enc.flush_chunk()?;
                    if !flushed.is_empty() {
                        out.push(flushed);
                    }
                    pending = 0;
                }
            }
            Ok::<_, io::Error>((enc, first, pending, out))
        })
        .await;
        let (next_enc, next_first, next_pending, out) = match step {
            Ok(Ok(state)) => state,
            Ok(Err(error)) => {
                drop(out_tx.send(Err(error)).await);
                return;
            }
            Err(error) => {
                drop(out_tx.send(Err(io::Error::other(error))).await);
                return;
            }
        };
        enc = next_enc;
        first = next_first;
        pending = next_pending;
        for buf in out {
            if out_tx.send(Ok(buf)).await.is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use http::HeaderMap;
    use http::header::HeaderValue;

    use super::*;

    #[tokio::test]
    async fn first_flush_precedes_eof_and_read_errors_abort_the_frame() {
        for encoding in [ContentEncoding::Zstd, ContentEncoding::Gzip] {
            let (tx, rx) = mpsc::channel(1);
            let (out, mut wire) = mpsc::channel(1);
            let (_stop, shutdown) = watch::channel(false);
            let pump = tokio::spawn(pump_compressed_stream(
                Bytes::from_static(b"first line"),
                rx,
                out,
                encoding,
                shutdown,
            ));
            let first = tokio::time::timeout(std::time::Duration::from_secs(2), wire.recv())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(!first.is_empty());
            tx.send(Err(io::Error::other("read failed"))).await.unwrap();
            assert!(wire.recv().await.unwrap().is_err());
            pump.await.unwrap();
            assert!(wire.recv().await.is_none());
        }
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for v in values {
            map.append(ACCEPT_ENCODING, HeaderValue::from_str(v).unwrap());
        }
        map
    }

    #[test]
    fn negotiate_rfc9110_precedence_and_qvalues() {
        // Absent or empty header => identity.
        assert_eq!(negotiate(&HeaderMap::new()), Negotiation::Identity);
        assert_eq!(negotiate(&headers(&[""])), Negotiation::Identity);

        // `zstd` beats `gzip` at equal quality.
        assert_eq!(
            negotiate(&headers(&["gzip, zstd"])),
            Negotiation::Compress {
                encoding: ContentEncoding::Zstd,
                force: false
            }
        );
        assert_eq!(
            negotiate(&headers(&["zstd, gzip"])),
            Negotiation::Compress {
                encoding: ContentEncoding::Zstd,
                force: false
            }
        );

        // Multiple header lines are combined.
        assert_eq!(
            negotiate(&headers(&["gzip", "zstd"])),
            Negotiation::Compress {
                encoding: ContentEncoding::Zstd,
                force: false
            }
        );

        // Explicit higher q for gzip wins over zstd.
        assert_eq!(
            negotiate(&headers(&["zstd;q=0.5, gzip;q=0.9"])),
            Negotiation::Compress {
                encoding: ContentEncoding::Gzip,
                force: false
            }
        );

        // `x-gzip` alias maps to gzip.
        assert_eq!(
            negotiate(&headers(&["x-gzip"])),
            Negotiation::Compress {
                encoding: ContentEncoding::Gzip,
                force: false
            }
        );

        // `q=0` exclusions.
        assert_eq!(
            negotiate(&headers(&["zstd;q=0, gzip"])),
            Negotiation::Compress {
                encoding: ContentEncoding::Gzip,
                force: false
            }
        );
        assert_eq!(
            negotiate(&headers(&["zstd;q=0, *"])),
            Negotiation::Compress {
                encoding: ContentEncoding::Gzip,
                force: false
            }
        );
        assert_eq!(
            negotiate(&headers(&["zstd;q=0, gzip;q=0"])),
            Negotiation::Identity
        );

        // Explicit `identity` preference beats lower-q compressed coding.
        assert_eq!(
            negotiate(&headers(&["identity;q=1.0, zstd;q=0.5"])),
            Negotiation::Identity
        );

        // Rejecting `identity` forces compression even on small payloads.
        assert_eq!(
            negotiate(&headers(&["gzip, identity;q=0"])),
            Negotiation::Compress {
                encoding: ContentEncoding::Gzip,
                force: true
            }
        );
        assert_eq!(
            negotiate(&headers(&["zstd, *;q=0"])),
            Negotiation::Compress {
                encoding: ContentEncoding::Zstd,
                force: true
            }
        );

        // Rejecting everything => 406 Not Acceptable.
        assert_eq!(negotiate(&headers(&["*;q=0"])), Negotiation::NotAcceptable);
        assert_eq!(
            negotiate(&headers(&["identity;q=0"])),
            Negotiation::NotAcceptable
        );
        assert_eq!(
            negotiate(&headers(&["br, identity;q=0"])),
            Negotiation::NotAcceptable
        );
    }

    #[test]
    fn encode_payload_respects_threshold_and_force() {
        let small = vec![b'a'; COMPRESS_MIN_BYTES - 1];
        let (wire, enc) = encode_payload(
            small.clone(),
            Negotiation::Compress {
                encoding: ContentEncoding::Zstd,
                force: false,
            },
        )
        .unwrap();
        assert_eq!(enc, None);
        assert_eq!(wire.as_ref(), small.as_slice());

        // Forced compression compresses even small payloads.
        let (wire_forced, enc_forced) = encode_payload(
            small.clone(),
            Negotiation::Compress {
                encoding: ContentEncoding::Zstd,
                force: true,
            },
        )
        .unwrap();
        assert_eq!(enc_forced, Some(ContentEncoding::Zstd));
        let mut decoded = Vec::new();
        zstd::stream::read::Decoder::new(wire_forced.as_ref())
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, small);

        // Payloads >= threshold compress cleanly for both zstd and gzip.
        let big = b"node_cpu_usage_seconds_total 12.5\n".repeat(40);
        assert!(big.len() >= COMPRESS_MIN_BYTES);
        for encoding in [ContentEncoding::Zstd, ContentEncoding::Gzip] {
            let (wire, got) = encode_payload(
                big.clone(),
                Negotiation::Compress {
                    encoding,
                    force: false,
                },
            )
            .unwrap();
            assert_eq!(got, Some(encoding));
            assert!(wire.len() < big.len());
            let mut out = Vec::new();
            match encoding {
                ContentEncoding::Zstd => {
                    zstd::stream::read::Decoder::new(wire.as_ref())
                        .unwrap()
                        .read_to_end(&mut out)
                        .unwrap();
                }
                ContentEncoding::Gzip => {
                    flate2::read::MultiGzDecoder::new(wire.as_ref())
                        .read_to_end(&mut out)
                        .unwrap();
                }
            }
            assert_eq!(out, big);
        }
    }
}
